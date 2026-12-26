import os
import sys
import json
import time
from datetime import datetime

from supportutils_scrub.main import SCRIPT_VERSION, EXIT_ERROR, EXIT_WARNING
from supportutils_scrub.processor import BINARY_SA_PATTERN, FileProcessor, append_scrubbed, written
from supportutils_scrub.extractor import (
    copy_folder_to_scrubbed, walk_supportconfig, expand_nested_archives, remove_unfinished, unfinished,
)
from supportutils_scrub.verify import verify_scrubbed_folder
from supportutils_scrub.modes.check import show_verify, verify_exit
from supportutils_scrub.pipeline import (
    save_mappings_or_exit,
    warn_private_ip, init_scrubbers,
    learn_names, read_names, extract_serials, extract_sids, rename_extraction_paths, dataset_paths,
    PhaseTimer,
    input_class,
    slowest_files_report, report_format_mismatches, chain_seed,
    build_chain, chain_mappings, coverage, replace_secrets, drop_unscrubbed, capture_byte_order, with_readers,
)
from supportutils_scrub.audit import (
    print_enc_note, audit_record, write_audit_log, write_report, own_path,
)


def run_folder_mode(args, logger):
    try:
        _scrub_folders(args, logger)
    finally:
        # what was not scrubbed must not stay behind under a _scrubbed name
        remove_unfinished()


def _scrub_folders(args, logger):
    verbose_flag = args.verbose

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    quiet = getattr(args, 'quiet', False)
    err = sys.stderr

    config = args._preloaded_config
    dataset_dir = config.dataset_dir

    if quiet:
        print(f"supportutils-scrub v{SCRIPT_VERSION} — scrubbing IPs, hostnames, domains, "
              f"usernames, MACs, IPv6, serials", file=err)
        warn_private_ip(config, file=err)
    else:
        warn_private_ip(config)

    mappings, keyword_scrubber, _ip, _mac, _ipv6 = init_scrubbers(args, config, logger)
    if not quiet and args.mappings:
        print(f"[✓] Dataset mapping loaded from: {args.mappings} ")
    if not quiet and keyword_scrubber is None and (args.keywords or args.keyword_file):
        print("[!] Keyword obfuscation disabled (no keywords loaded)")

    timer = PhaseTimer(echo=verbose_flag)
    # Several directories in one run share one pool and one mapping: the
    # discover/replay pre-pass coordinates every fake across all of them,
    # which separate concurrent runs could not (each would allocate from
    # the same pools blind and the last mapping written would win).
    # An input already named *_scrubbed is scrubbed in place: it is the
    # user's own tree, so an interrupt or a failed file must never delete it.
    sources = [p.rstrip('/') for p in args.supportconfig_path]
    scrubbed_paths = [append_scrubbed(p) for p in sources]
    copied = [sp != src for sp, src in zip(scrubbed_paths, sources)]

    failed = []
    try:
        for src_path in args.supportconfig_path:
            _files, sp = copy_folder_to_scrubbed(src_path, failed)
            if not quiet and sp in unfinished:
                print(f"[✓] Folder copied to: {sp}")
    except Exception as e:
        print(f"[!] Error copying folder: {e}", file=sys.stderr)
        raise
    timer.mark('copy')

    for sp in scrubbed_paths:
        expand_nested_archives(sp, logger, failed=failed)
    # names are learned from the supportconfigs first, then from crm_report
    # and hb_report bundles, so a system's own capture numbers its hosts
    trees = [walk_supportconfig(sp) for sp in scrubbed_paths]
    rank = sorted(range(len(trees)), key=lambda i: input_class(trees[i]))
    report_files = [f for i in rank for f in trees[i]]
    timer.mark('unpack-nested')

    found = read_names(report_files, args)
    domain_dict, tld_map, username_dict, hostname_dict = learn_names(
        report_files, args, mappings, config, roots=scrubbed_paths, found=found)

    want_report = bool(getattr(args, 'report', False)) or bool(getattr(args, 'report_file', None))
    input_basename = os.path.basename(args.supportconfig_path[0].rstrip('/'))
    dataset_path, audit_path, report_path = dataset_paths(
        dataset_dir, timestamp, hostname_dict, input_name=input_basename, report=want_report)
    if args.report_file:
        report_path = args.report_file

    config.proc_net_byte_order = capture_byte_order(report_files)

    serial_dict = extract_serials(report_files, mappings, config=config, found=found)
    # SID discovery is NOT gated on is_sc: crm_report/hb_report bundles carry
    # rsc_SAP_<SID> and /usr/sap/<SID> too, and discovery is SAP-context-specific.
    sid_dict = extract_sids(report_files, mappings, config=config, found=found)
    timer.mark('pre-scan')

    seed = chain_seed(mappings, hostname_dict, domain_dict, username_dict,
                      serial_dict, sid_dict, keyword_scrubber)
    file_processor = FileProcessor(config, build_chain(seed, config),
                                   profile=getattr(args, 'profile', False),
                                   decompress=getattr(args, 'unpacked', False))

    total_files = len(report_files)
    jobs = getattr(args, 'jobs', 1) or 1
    profile = getattr(args, 'profile', False)

    if jobs > 1 and total_files > 1 and not profile:
        from supportutils_scrub.parallel import scrub_in_parallel
        if not quiet:
            logger.info(f"Scrubbing with {jobs} worker processes...")
        else:
            err.write(f"  Scrubbing {total_files} files with {jobs} workers...\n")
            err.flush()
        dataset_dict, hits, file_times = scrub_in_parallel(
            report_files, seed, config, jobs, logger,
            verbose=verbose_flag, include_ldap=True,
            decompress=getattr(args, 'unpacked', False), failed=failed)
        dataset_dict['tld_map'] = tld_map
        chain = build_chain(dataset_dict, config, deterministic=True)
    else:
        if not quiet:
            logger.info("Scrubbing:")
        hits, file_times = {}, []
        for file_idx, report_file in enumerate(report_files, 1):
            basename = os.path.basename(report_file)
            if quiet:
                err.write(f"\r  Scrubbing {file_idx}/{total_files} {basename:<60}")
                err.flush()
                _saved_stdout = sys.stdout
                sys.stdout = err
            elif not BINARY_SA_PATTERN.match(basename):
                print(f"        {basename}")
            t0 = time.perf_counter()
            try:
                if not file_processor.process_file(report_file, logger, verbose_flag):
                    failed.append(report_file)
                elif file_processor.hits:
                    hits[written(report_file)] = file_processor.hits
            finally:
                file_times.append((basename, time.perf_counter() - t0))
                if quiet:
                    sys.stdout = _saved_stdout
        if quiet:
            err.write(f"\r  Scrubbing {total_files}/{total_files} done.{' ' * 60}\n")
            err.flush()

        chain = file_processor.scrubbers
        dataset_dict = chain_mappings(chain, mappings, tld_map)
    replace_secrets(report_files, chain, config, jobs, logger, failed, hits)
    timer.mark('scrub')
    removal_failed = False
    for sp, was_copied in zip(scrubbed_paths, copied):
        mine = [f for f in failed if f.startswith(sp + os.sep)]
        removal_failed |= not drop_unscrubbed(mine, sp, copied=was_copied)
    mismatches = sum(report_format_mismatches(sp) for sp in scrubbed_paths)
    # every kind of tree: a plain folder's names hold hosts and accounts too
    covered = []
    for i, sp in enumerate(scrubbed_paths):
        renames = []
        scrubbed_paths[i] = rename_extraction_paths(
            sp, chain, config, renames=renames, live=scrubbed_paths[:i] + scrubbed_paths[i + 1:])
        covered.append(coverage(hits, sp, dict(renames)))
    dataset_dict = chain_mappings(chain, dataset_dict)
    unfinished.clear()      # scrubbed: a later error does not take the output away
    if verbose_flag and file_times:
        report = slowest_files_report(file_times)
        if report:
            print(report, file=sys.stderr)

    if profile:
        print(file_processor.format_profile(), file=sys.stderr if quiet else sys.stdout)

    saved_mapping_path = save_mappings_or_exit(args, dataset_path, dataset_dict)
    audit_path = own_path(audit_path)
    if report_path and not args.report_file:
        report_path = own_path(report_path)

    if verbose_flag and not quiet:
        print("\n--- Obfuscated Mapping Preview ---")
        print(json.dumps(dataset_dict, indent=4))

    _non_scrubber = {'subnet', 'state', 'ipv6_subnet', 'tld_map'}
    counts = {k: len(v) for k, v in dataset_dict.items()
              if isinstance(v, dict) and k not in _non_scrubber}
    subnet_count = len(dataset_dict.get('subnet', {}))
    ipv6_subnet_count = len(dataset_dict.get('ipv6_subnet', {}))
    total_files_scrubbed = len(report_files)
    total_obfuscations = sum(counts.values()) + subnet_count + ipv6_subnet_count

    out = sys.stderr if quiet else sys.stdout

    print("\n------------------------------------------------------------", file=out)
    print(" Obfuscation Summary", file=out)
    print("------------------------------------------------------------", file=out)
    print(f"| Files obfuscated          : {total_files_scrubbed}", file=out)
    print(f"| Usernames obfuscated      : {counts.get('user', 0)}", file=out)
    print(f"| IP addresses obfuscated   : {counts.get('ip', 0)}", file=out)
    print(f"| IPv4 subnets obfuscated   : {subnet_count}", file=out)
    print(f"| MAC addresses obfuscated  : {counts.get('mac', 0)}", file=out)
    print(f"| Domains obfuscated        : {counts.get('domain', 0)}", file=out)
    print(f"| Hostnames obfuscated      : {counts.get('hostname', 0)}", file=out)
    print(f"| IPv6 addresses obfuscated : {counts.get('ipv6', 0)}", file=out)
    print(f"| IPv6 subnets obfuscated   : {ipv6_subnet_count}", file=out)
    if keyword_scrubber:
        print(f"| Keywords obfuscated       : {counts.get('keyword', 0)}", file=out)
    print(f"| Serials/UUIDs obfuscated  : {counts.get('serial', 0)}", file=out)
    print(f"| Emails obfuscated         : {counts.get('email', 0)}", file=out)
    print(f"| Passwords obfuscated      : {counts.get('password', 0)}", file=out)
    print(f"| Cloud tokens obfuscated   : {counts.get('cloud_token', 0)}", file=out)
    print(f"| Total obfuscation entries : {total_obfuscations}", file=out)
    if not quiet:
        for sp in scrubbed_paths:
            print(f"| Output folder             : {sp}", file=out)
    if saved_mapping_path:
        print(f"| Mapping file              : {saved_mapping_path}", file=out)
        if getattr(args, '_enc_passphrase', None):
            print_enc_note(saved_mapping_path, file=out)
    if args.keyword_file and keyword_scrubber:
        print(f"| Keyword file              : {args.keyword_file}", file=out)
    print(f"| Audit log                 : {audit_path}", file=out)
    if failed:
        print(f"| Files NOT scrubbed        : {len(failed)}", file=out)
    print("------------------------------------------------------------\n", file=out)

    verify_findings = None
    if getattr(args, 'verify', False):
        verify_findings = []
        # one pool over every folder
        for found in with_readers(args, lambda jobs: verify_scrubbed_folder(
                scrubbed_paths, dataset_dict,
                original_folder=args.supportconfig_path, config=config,
                check_allowlist=True, check_patterns=True,
                check_identity=True, jobs=jobs)):
            verify_findings += found
        show_verify(verify_findings, args, out=out)
        timer.mark('verify')
    if verbose_flag:
        print(timer.table(), file=sys.stderr)
    else:
        print(timer.summary(), file=sys.stderr)

    if quiet:
        for sp in scrubbed_paths:          # one line per input, input order
            print(sp)

    reported = True
    if report_path:
        folder_report = [{'input': os.path.abspath(src_path),
                          'output': os.path.abspath(sp),
                          'files_total': len(walk_supportconfig(sp)), 'file_hits': held}
                         for src_path, sp, held in zip(args.supportconfig_path, scrubbed_paths, covered)]
        reported = write_report(report_path, folder_report, SCRIPT_VERSION,
                                verify_findings=verify_findings)

    record = audit_record('folder',
        inputs  = [{'path': os.path.abspath(p), 'sha256': 'n/a (directory)'}
                   for p in args.supportconfig_path],
        outputs = [{'path': os.path.abspath(sp), 'sha256': 'n/a (directory)'}
                   for sp in scrubbed_paths],
        mapping_path = saved_mapping_path, args = args, version = SCRIPT_VERSION)
    write_audit_log(audit_path, record)

    if removal_failed:
        sys.exit(EXIT_ERROR)
    code = max(verify_exit(verify_findings),
               EXIT_WARNING if failed or mismatches or not reported else 0)
    if code:
        sys.exit(code)
