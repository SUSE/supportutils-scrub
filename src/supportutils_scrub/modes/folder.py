import os
import sys
import re
import json
import time
import shutil
import signal
from datetime import datetime

from supportutils_scrub.main import (
    SCRIPT_VERSION, EXIT_ERROR, EXIT_WARNING, EXIT_VERIFY_FAIL,
)
from supportutils_scrub.processor import FileProcessor, append_scrubbed
from supportutils_scrub.extractor import (
    copy_folder_to_scrubbed, walk_supportconfig, expand_nested_archives,
)
from supportutils_scrub.verify import verify_scrubbed_folder
from supportutils_scrub.pipeline import (
    save_mappings_or_exit,
    warn_private_ip, init_scrubbers, is_supportconfig_folder,
    extract_and_map_domains, extract_hostnames,
    extract_hostnames_from_adopted_paths, extract_usernames,
    extract_serials, extract_sids, rename_extraction_paths, dataset_paths, PhaseTimer,
    input_class,
    slowest_files_report, report_format_mismatches, split_names, chain_seed,
    build_chain, chain_mappings, drop_unscrubbed, capture_byte_order,
)
from supportutils_scrub.audit import (
    print_enc_note, audit_record, write_audit_log, write_report,
)


def run_folder_mode(args, logger):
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

    def _cleanup_on_signal(signum, frame):
        try:
            # Stop pool workers first: os._exit skips executor shutdown, and
            # orphaned workers would keep scrubbing into the tree we delete.
            import multiprocessing
            for child in multiprocessing.active_children():
                try:
                    child.terminate()
                except Exception:
                    pass
            ours = [sp for sp, c in zip(scrubbed_paths, copied) if c]
            sys.stderr.write(f"\n[!] Interrupted — removing partial output {ours}\n")
            sys.stderr.flush()
            for sp in ours:
                if os.path.exists(sp):
                    shutil.rmtree(sp, ignore_errors=True)
        except Exception:
            pass
        os._exit(1)
    signal.signal(signal.SIGINT,  _cleanup_on_signal)
    signal.signal(signal.SIGTERM, _cleanup_on_signal)

    try:
        for src_path in args.supportconfig_path:
            _files, sp = copy_folder_to_scrubbed(src_path)
            if not quiet:
                print(f"[✓] Folder copied to: {sp}")
    except Exception as e:
        print(f"[!] Error copying folder: {e}")
        raise
    timer.mark('copy')

    for sp in scrubbed_paths:
        expand_nested_archives(sp, logger)
    # names are learned from the supportconfigs first, then from crm_report
    # and hb_report bundles, so a system's own capture numbers its hosts
    trees = [walk_supportconfig(sp) for sp in scrubbed_paths]
    rank = sorted(range(len(trees)), key=lambda i: input_class(trees[i]))
    report_files = [f for i in rank for f in trees[i]]
    timer.mark('unpack-nested')

    is_sc = is_supportconfig_folder(report_files)
    scan_files = report_files if is_sc else []

    domain_dict, tld_map = extract_and_map_domains(scan_files, split_names(args.domain), mappings)
    username_dict = extract_usernames(scan_files, split_names(args.username), mappings)

    additional_hostnames = split_names(args.hostname)
    # adopted-node names live in the tree structure, not the primary
    # network.txt; harvested regardless of is_sc so plain crm_report/hb_report
    # bundles get their node dirs mapped too (collector-adoption bypass fix)
    for sp in scrubbed_paths:
        additional_hostnames.extend(
            extract_hostnames_from_adopted_paths(sp, config=config))
    # every file, not only a supportconfig's: a crm_report names its
    # members in members.txt and cib.xml
    hostname_dict = extract_hostnames(report_files, additional_hostnames, mappings,
                                      config=config)

    want_report = bool(getattr(args, 'report', False)) or bool(getattr(args, 'report_file', None))
    input_basename = os.path.basename(args.supportconfig_path[0].rstrip('/'))
    dataset_path, audit_path, report_path = dataset_paths(
        dataset_dir, timestamp, hostname_dict, input_name=input_basename, report=want_report)
    if args.report_file:
        report_path = args.report_file

    # Rename regardless of is_sc: --hostname/--domain seeding must scrub
    # path names of plain folders (hb_reports etc.) too, not only
    # supportconfigs. No-op when nothing was learned or seeded.
    renames = []
    scrubbed_paths = [rename_extraction_paths(sp, hostname_dict,
                                              domain_dict=domain_dict,
                                              config=config, renames=renames)
                      for sp in scrubbed_paths]
    report_files = [f for i in rank for f in walk_supportconfig(scrubbed_paths[i])]
    config.proc_net_byte_order = capture_byte_order(report_files)

    # The serial pre-scan reads supportconfig files; the --mappings serials
    # apply to any tree.
    serial_dict = (extract_serials(report_files, mappings, config=config) if is_sc
                   else dict(mappings.get('serial', {})))
    # SID discovery is NOT gated on is_sc: crm_report/hb_report bundles carry
    # rsc_SAP_<SID> and /usr/sap/<SID> too, and discovery is SAP-context-specific.
    sid_dict = extract_sids(report_files, mappings, config=config)
    timer.mark('pre-scan')

    seed = chain_seed(mappings, hostname_dict, domain_dict, username_dict,
                      serial_dict, sid_dict, keyword_scrubber)
    file_processor = FileProcessor(config, build_chain(seed, config),
                                   profile=getattr(args, 'profile', False),
                                   decompress=getattr(args, 'unpacked', False))

    total_files = len(report_files)
    jobs = getattr(args, 'jobs', 1) or 1
    profile = getattr(args, 'profile', False)
    failed = []

    if jobs > 1 and total_files > 1 and not profile:
        from supportutils_scrub.parallel import scrub_in_parallel
        if not quiet:
            logger.info(f"Scrubbing with {jobs} worker processes...")
        else:
            err.write(f"  Scrubbing {total_files} files with {jobs} workers...\n")
            err.flush()
        dataset_dict, _hits, file_times = scrub_in_parallel(
            report_files, seed, config, jobs, logger,
            verbose=verbose_flag, include_ldap=True,
            decompress=getattr(args, 'unpacked', False), failed=failed)
        dataset_dict['tld_map'] = tld_map
    else:
        if not quiet:
            logger.info("Scrubbing:")
        file_times = []
        _devnull = open(os.devnull, 'w') if quiet else None
        try:
            for file_idx, report_file in enumerate(report_files, 1):
                basename = os.path.basename(report_file)
                if quiet:
                    err.write(f"\r  Scrubbing {file_idx}/{total_files} {basename:<60}")
                    err.flush()
                    _saved_stdout = sys.stdout
                    sys.stdout = _devnull
                elif not re.match(r"^sa\d{8}(\.xz)?$", basename):
                    print(f"        {basename}")
                t0 = time.perf_counter()
                try:
                    if not file_processor.process_file(report_file, logger, verbose_flag):
                        failed.append(report_file)
                finally:
                    file_times.append((basename, time.perf_counter() - t0))
                    if quiet:
                        sys.stdout = _saved_stdout
            if quiet:
                err.write(f"\r  Scrubbing {total_files}/{total_files} done.{' ' * 60}\n")
                err.flush()
        finally:
            if _devnull is not None:
                _devnull.close()

        dataset_dict = chain_mappings(file_processor.scrubbers, mappings, tld_map)
    combined_mappings_for_verify = dataset_dict
    timer.mark('scrub')
    removal_failed = False
    for sp, was_copied in zip(scrubbed_paths, copied):
        mine = [f for f in failed if f.startswith(sp + os.sep)]
        removal_failed |= not drop_unscrubbed(mine, sp, copied=was_copied)
    mismatches = sum(report_format_mismatches(sp) for sp in scrubbed_paths)
    if verbose_flag and file_times:
        report = slowest_files_report(file_times)
        if report:
            print(report, file=sys.stderr)

    if profile:
        print(file_processor.format_profile(), file=sys.stderr if quiet else sys.stdout)

    saved_mapping_path = save_mappings_or_exit(args, dataset_path, dataset_dict)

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
            print_enc_note(saved_mapping_path)
    if args.keyword_file and keyword_scrubber:
        print(f"| Keyword file              : {args.keyword_file}", file=out)
    print(f"| Audit log                 : {audit_path}", file=out)
    if failed:
        print(f"| Files NOT scrubbed        : {len(failed)}", file=out)
    print("------------------------------------------------------------\n", file=out)

    verify_findings = []
    if getattr(args, 'verify', False):
        # one pool over every folder
        for found in verify_scrubbed_folder(
                scrubbed_paths, combined_mappings_for_verify,
                original_folder=args.supportconfig_path, config=config,
                check_allowlist=True, check_patterns=True,
                check_identity=True, jobs=getattr(args, 'jobs', 1)):
            verify_findings += found
        vout = out
        if verify_findings:
            print(f"[!] VERIFY: {len(verify_findings)} potential leak(s) found in scrubbed output:", file=vout)
            for f in verify_findings[:20]:
                print(f"    {f['file']}:{f['line']}  [{f['category']}]  {f['value']!r}", file=vout)
            if len(verify_findings) > 20:
                print(f"    ... and {len(verify_findings)-20} more (see --report for full details)", file=vout)
        else:
            print("[✓] VERIFY: No sensitive data found in scrubbed output.", file=vout)
        timer.mark('verify')
    if verbose_flag:
        print(timer.table(), file=sys.stderr)
    else:
        print(timer.summary(), file=sys.stderr)

    if quiet:
        for sp in scrubbed_paths:          # one line per input, input order
            print(sp)

    if report_path:
        folder_report = [{'input': os.path.abspath(src_path),
                          'output': os.path.abspath(sp),
                          'files_total': len(walk_supportconfig(sp))}
                         for src_path, sp in zip(args.supportconfig_path, scrubbed_paths)]
        write_report(report_path, folder_report, SCRIPT_VERSION,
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
    if verify_findings:
        sys.exit(EXIT_VERIFY_FAIL)
    if failed or mismatches:
        sys.exit(EXIT_WARNING)
