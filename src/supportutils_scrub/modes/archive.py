import os
import sys
import re
import json
import time
import shutil
import signal
import pwd
import tempfile
from datetime import datetime

from supportutils_scrub.main import (
    SCRIPT_VERSION, EXIT_OK, EXIT_ERROR, EXIT_WARNING, EXIT_VERIFY_FAIL,
)
from supportutils_scrub.processor import (
    FileProcessor, scrubbed_output_name, append_scrubbed,
)
from supportutils_scrub.extractor import (
    extract_supportconfig, create_txz, walk_supportconfig,
    copy_folder_to_scrubbed, strip_archive_ext, is_archive_path,
    expand_nested_archives,
)
from supportutils_scrub.pcap_rewrite import rewrite_pcaps_with_tcprewrite, PcapRewriteError
from supportutils_scrub.verify import verify_scrubbed_folder
from supportutils_scrub.pipeline import (
    save_mappings_or_exit,
    warn_private_ip, init_scrubbers, extract_and_map_domains, extract_hostnames,
    extract_hostnames_from_adopted_paths,
    extract_usernames, extract_serials, extract_sids, rename_extraction_paths,
    scrub_name, dataset_paths, PhaseTimer, slowest_files_report,
    report_format_mismatches, split_names, chain_seed, build_chain,
    chain_mappings, drop_unscrubbed, is_pcap, capture_byte_order, input_class,
)
from supportutils_scrub.modes.file import scrub_loose_file
from supportutils_scrub.audit import (
    load_mappings_file, get_secure_tmp_base,
    print_enc_note, sha256_file, audit_record, write_audit_log, write_report,
)


def _scrub_files(report_files, seed, args, config, logger, verbose_flag,
                 current_mappings, tld_map, failed, include_ldap=True):
    """Scrub report_files on one chain, or across the worker pool with
    --jobs. Returns the updated mappings, {path: scrubbers whose mapping
    grew} and [(basename, seconds)]."""
    jobs = getattr(args, 'jobs', 1) or 1
    profile = getattr(args, 'profile', False)
    if jobs > 1 and len(report_files) > 1 and not profile:
        from supportutils_scrub.parallel import scrub_in_parallel
        logger.info(f"Scrubbing with {jobs} worker processes...")
        updated, hits, file_times = scrub_in_parallel(
            report_files, seed, config, jobs, logger,
            verbose=verbose_flag, include_ldap=include_ldap,
            decompress=getattr(args, 'unpacked', False), failed=failed)
        updated['tld_map'] = tld_map
        return updated, hits, file_times

    file_processor = FileProcessor(config, build_chain(seed, config, include_ldap=include_ldap),
                                   profile=profile,
                                   decompress=getattr(args, 'unpacked', False))
    logger.info("Scrubbing:")
    hits, file_times = {}, []
    for report_file in report_files:
        basename = os.path.basename(report_file)
        if not re.match(r"^sa\d{8}(\.xz)?$", basename) and not getattr(args, 'quiet', False):
            print(f"        {basename}")
        before = {s.name: len(s.mapping) for s in file_processor.scrubbers}
        t0 = time.perf_counter()
        if not file_processor.process_file(report_file, logger, verbose_flag):
            failed.append(report_file)
        file_times.append((basename, time.perf_counter() - t0))
        grew = [name for name, prev in before.items()
                if len(file_processor[name].mapping) > prev]
        if grew:
            hits[report_file] = grew
    if profile:
        print(file_processor.format_profile())
    return chain_mappings(file_processor.scrubbers, current_mappings, tld_map), hits, file_times


class _Tree:
    """A folder or archive input of a run: its working tree, then its output."""

    def __init__(self, src, extract_base):
        self.src = src
        self.base = extract_base
        self.own_base = False           # base made for this input alone
        self.is_dir = os.path.isdir(src)
        if self.is_dir:
            self.work = append_scrubbed(src.rstrip('/'))
        else:
            # where extract_supportconfig puts it, known before it starts:
            # an interrupt mid-extraction must not leave a raw tree
            self.work = os.path.join(extract_base or os.path.dirname(src),
                                     append_scrubbed(strip_archive_ext(os.path.basename(src))))
        # False: a folder already named *_scrubbed, scrubbed in place; it is
        # the user's own tree and is never removed
        self.copied = self.work != src.rstrip('/')
        self.keep = False               # True once the working tree is the output
        self.kind = 2
        self.files = []
        self.renames = []
        self.hits = {}
        self.problems = {}
        self.output = None
        self.findings = []


def _scrub_trees(paths, current_mappings, args, config, keyword_scrubber,
                 logger, verbose_flag, failed_inputs):
    """Scrub every folder and archive input of a run as one set.

    All of them are unpacked before any is scrubbed, and their names are
    learned in one pre-scan: a name a later input teaches is replaced in an
    earlier one too, which a run that scrubbed one input after the other
    could not do. Supportconfigs are pre-scanned first, then crm_report and
    hb_report bundles, then other trees, so a system's own capture numbers
    its hosts. Then one scrub over all their files (the biggest first),
    the archives packed one after the other, and one verify over all of them.

    Returns the updated mappings and a stats dict per input that was
    written; an input that failed goes to failed_inputs."""
    extract_base = get_secure_tmp_base() if getattr(args, 'secure_tmp', False) else None
    unpacked = getattr(args, 'unpacked', False)
    timer = PhaseTimer(echo=verbose_flag)

    trees, taken = [], {}
    for src in paths:
        t = _Tree(src, extract_base)
        if os.path.abspath(t.work) in taken and not t.is_dir:
            # two archives of one name (each node's hb_report.tar.bz2):
            # this one is unpacked in a folder of its own
            t = _Tree(src, tempfile.mkdtemp(prefix='supportutils-scrub-',
                                            dir=extract_base or os.path.dirname(os.path.abspath(src))))
            t.own_base = True
        if os.path.abspath(t.work) in taken:
            print(f"[!] {src} is the same folder as {taken[os.path.abspath(t.work)]}: "
                  "skipped", file=sys.stderr)
            failed_inputs.append(src)
            continue
        taken[os.path.abspath(t.work)] = src
        trees.append(t)
    created = list(trees)               # cleaned up even after one drops out

    _prev_sigint = signal.getsignal(signal.SIGINT)
    _prev_sigterm = signal.getsignal(signal.SIGTERM)

    def _cleanup_on_signal(signum, frame):
        try:
            # Stop pool workers first: os._exit skips executor shutdown, and
            # orphaned workers would keep scrubbing into the trees we delete.
            import multiprocessing
            for child in multiprocessing.active_children():
                try:
                    child.terminate()
                except Exception:
                    pass
            # an output already written (a folder, --unpacked) stays
            ours = [t for t in created if t.copied and not t.keep]
            sys.stderr.write(f"\n[!] Interrupted — cleaning up {[t.work for t in ours]}\n")
            sys.stderr.flush()
            for t in ours:
                if os.path.exists(t.work):
                    shutil.rmtree(t.work, ignore_errors=True)
                if t.own_base:
                    shutil.rmtree(t.base, ignore_errors=True)
        except Exception:
            pass
        os._exit(1)
    signal.signal(signal.SIGINT, _cleanup_on_signal)
    signal.signal(signal.SIGTERM, _cleanup_on_signal)

    def unpack(t):
        if t.is_dir:
            _files, t.work = copy_folder_to_scrubbed(t.src)
        else:
            _files, t.work = extract_supportconfig(t.src, logger, extract_base=t.base)
        expand_nested_archives(t.work, logger)
        t.kind = input_class(walk_supportconfig(t.work))

    def write(t):
        if t.is_dir:
            t.keep = True
            t.output = t.work
            return
        name = scrub_name(strip_archive_ext(os.path.basename(t.src)),
                          hostname_dict, domain_dict=domain_dict)
        out_dir = getattr(args, 'output_dir', None) or os.path.dirname(os.path.abspath(t.src))
        os.makedirs(out_dir, exist_ok=True)
        if unpacked:
            # --unpacked: the scrubbed folder is the output; no repack. Move
            # it out of tmpfs (--secure-tmp) or into --output-dir if needed.
            dest = os.path.join(out_dir, append_scrubbed(name))
            if os.path.abspath(dest) != os.path.abspath(t.work):
                if os.path.exists(dest):
                    print(f"[!] Replacing existing output folder: {dest}")
                    shutil.rmtree(dest)
                shutil.move(t.work, dest)
                t.work = dest
            t.keep = True
            t.output = t.work
        else:
            t.output = os.path.join(out_dir, append_scrubbed(name) + ".txz")
            create_txz(t.work, t.output)

    def each(fn, items):
        """fn on every tree; the trees it failed on."""
        bad = []
        for t in items:
            try:
                fn(t)
            except Exception as e:
                print(f"[!] Failed to process {t.src}: {e}", file=sys.stderr)
                failed_inputs.append(t.src)
                bad.append(t)
        return bad

    updated = current_mappings
    try:
        # One at a time, here: on threads an interrupt removed a tree while
        # a thread was still writing raw files into it, for under a second
        # gained (xz and bzip2 decode in their own processes already).
        for t in each(unpack, trees):
            trees.remove(t)
            if t.copied and os.path.exists(t.work):
                shutil.rmtree(t.work, ignore_errors=True)
        timer.mark('extract')
        if not trees:
            return current_mappings, []
        trees.sort(key=lambda t: t.kind)
        if verbose_flag:
            files = [f for t in trees for f in walk_supportconfig(t.work)]
            try:
                total_mb = sum(os.path.getsize(p) for p in files) / (1024 * 1024)
            except OSError:
                total_mb = 0
            print(f"[i] debug: {len(trees)} input(s), {len(files)} files, {total_mb:.0f} MB, "
                  f"jobs={getattr(args, 'jobs', 1)} of {os.cpu_count()} CPUs, "
                  f"workdirs={[t.work for t in trees]}", file=sys.stderr)

        files = [f for t in trees for f in walk_supportconfig(t.work)]
        domain_dict, tld_map = extract_and_map_domains(files, split_names(args.domain),
                                                       current_mappings)
        username_dict = extract_usernames(files, split_names(args.username), current_mappings)
        additional_hostnames = split_names(args.hostname)
        # collector-adoption bypass fix: node names carried by tree structure
        for t in trees:
            additional_hostnames.extend(
                extract_hostnames_from_adopted_paths(t.work, config=config))
        hostname_dict = extract_hostnames(files, additional_hostnames, current_mappings,
                                          config=config)

        for t in trees:
            t.work = rename_extraction_paths(t.work, hostname_dict, domain_dict=domain_dict,
                                             config=config, renames=t.renames,
                                             live=[o.work for o in trees if o is not t])
            t.files = walk_supportconfig(t.work)
        renames = [r for t in trees for r in t.renames]
        if renames and not getattr(args, 'quiet', False):
            print(f"[i] {len(renames)} path(s) renamed: a name carrying a hostname "
                  "or a domain is obfuscated like the text is"
                  + ("" if verbose_flag else " (--verbose lists them)"))
            if verbose_flag:
                for old, new in renames:
                    print(f"        {old} -> {new}")
        files = [f for t in trees for f in t.files]
        serial_dict = extract_serials(files, current_mappings, config=config)
        sid_dict = extract_sids(files, current_mappings, config=config)
        timer.mark('pre-scan')

        # The /proc/net rows of proc.txt are read in the byte order of their
        # capture: an s390x capture beside an x86_64 one is scrubbed in a
        # pool of its own, on the mapping the first one left.
        groups = {}
        for t in trees:
            groups.setdefault(capture_byte_order(t.files), []).extend(t.files)
        # a tree that does not say (a crm_report) goes with the one order
        # the others say, as folder mode reads it
        known = [order for order in groups if order]
        if len(known) == 1 and None in groups:
            groups[known[0]].extend(groups.pop(None))
        failed, hits, file_times = [], {}, []
        seed = chain_seed(current_mappings, hostname_dict, domain_dict, username_dict,
                          serial_dict, sid_dict, keyword_scrubber)
        updated = current_mappings
        for order, group in groups.items():
            config.proc_net_byte_order = order
            if updated is not current_mappings:
                seed = dict(updated)    # what the group before left
            updated, h, ft = _scrub_files(group, seed, args, config, logger, verbose_flag,
                                          updated, tld_map, failed)
            hits.update(h)
            file_times.extend(ft)
        timer.mark('scrub')
        for t in trees:
            prefix = t.work + os.sep
            mine = [f for f in failed if f.startswith(prefix)]
            t.hits = {os.path.basename(p): h for p, h in hits.items() if p.startswith(prefix)}
            t.problems = {'failed': mine,
                          'dropped_ok': drop_unscrubbed(mine, t.work, copied=t.copied),
                          'mismatches': report_format_mismatches(t.work)}
        if verbose_flag and file_times:
            report = slowest_files_report(file_times)
            if report:
                print(report, file=sys.stderr)

        # one at a time: xz -T0 packs each one on every core already, and
        # side by side they were slower
        for t in each(write, trees):
            trees.remove(t)
        for t in trees:
            kind = "folder" if t.keep else "archive"
            print(f"[✓] Scrubbed {kind} written to: {t.output}")
        timer.mark('move' if unpacked else 'repack')

        if getattr(args, 'verify', False) and trees:
            def verify(group):
                return verify_scrubbed_folder(
                    [t.work for t in group], updated,
                    original_folder=[t.src if t.is_dir else None for t in group],
                    config=config, check_allowlist=True, check_patterns=True,
                    check_identity=True, jobs=getattr(args, 'jobs', 1))
            try:
                found = verify(trees)
            except Exception as e:
                # one pool for all of them: find which input it was, so
                # only that one fails
                print(f"[!] Verify failed ({e}); verifying each input on its own",
                      file=sys.stderr)
                found = []
                for t in list(trees):
                    try:
                        found.append(verify([t])[0])
                    except Exception as e:
                        print(f"[!] Verify failed for {t.src}: {e}", file=sys.stderr)
                        failed_inputs.append(t.src)
                        trees.remove(t)
            for t, findings in zip(trees, found):
                t.findings = findings
                name = f" {os.path.basename(t.output)}:" if len(trees) > 1 else ""
                if findings:
                    print(f"[!] VERIFY:{name} {len(findings)} potential leak(s) found in scrubbed output:")
                    for f in findings[:20]:
                        print(f"    {f['file']}:{f['line']}  [{f['category']}]  {f['value']!r}")
                    if len(findings) > 20:
                        print(f"    ... and {len(findings)-20} more (see --report for full details)")
                else:
                    print(f"[✓] VERIFY:{name} No sensitive data found in scrubbed output.")
            timer.mark('verify')
    finally:
        signal.signal(signal.SIGINT, _prev_sigint)
        signal.signal(signal.SIGTERM, _prev_sigterm)
        for t in created:
            if not t.keep and t.copied and os.path.exists(t.work):
                try:
                    shutil.rmtree(t.work)
                except Exception as e:
                    print(f"[!] Could not remove temp folder {t.work}: {e}")
            if t.own_base:
                try:
                    os.rmdir(t.base)        # empty unless the output is in it
                except OSError:
                    pass
        if verbose_flag:
            print(timer.table(), file=sys.stderr)
        else:
            print(timer.summary(), file=sys.stderr)

    all_stats = []
    for t in trees:
        try:
            stat = os.stat(t.output)
            owner = pwd.getpwuid(stat.st_uid).pw_name
            if os.path.isdir(t.output):
                size_mb = sum(os.path.getsize(p) for p in walk_supportconfig(t.output)) / (1024 * 1024)
            else:
                size_mb = stat.st_size / (1024 * 1024)
        except Exception:
            size_mb, owner = 0, "unknown"
        all_stats.append({
            'archive_path': t.src,
            'output_path': t.output,
            'files': len(t.files),
            'size_mb': size_mb,
            'owner': owner,
            'report_data': {
                'input': t.src,
                'output': t.output,
                'files_total': len(t.files),
                'file_hits': t.hits,
                'renames': [{'from': old, 'to': new} for old, new in t.renames],
            },
            'verify_findings': t.findings,
            'problems': t.problems,
        })
    return updated, all_stats


def process_one_folder(folder_path, current_mappings, args, config, keyword_scrubber, logger, verbose_flag):
    """Scrub a directory to <name>_scrubbed/ (original untouched)."""
    failed = []
    mappings, stats = _scrub_trees([folder_path], current_mappings, args, config,
                                   keyword_scrubber, logger, verbose_flag, failed)
    if failed:
        raise Exception(f"could not scrub {folder_path}")
    return mappings, stats[0]


def process_one_file(file_path, current_mappings, args, config, keyword_scrubber, logger, verbose_flag):
    """Scrub a loose file to <name>_scrubbed<ext> exactly as file mode does,
    on the run's shared mapping."""
    out_path, updated_mappings, _fp = scrub_loose_file(
        file_path, current_mappings, args, config, keyword_scrubber, logger, verbose_flag)
    print(f"[✓] Scrubbed file written to: {out_path}")

    stats = {
        'archive_path': file_path, 'output_path': out_path, 'files': 1,
        'size_mb': (os.path.getsize(out_path) / (1024 * 1024)) if os.path.exists(out_path) else 0,
        'owner': 'unknown',
        'report_data': {'input': file_path, 'output': out_path, 'files_total': 1, 'file_hits': {}},
        'verify_findings': [],
    }
    return updated_mappings, stats


def _process_one_input(path, current_mappings, args, config, keyword_scrubber, logger, verbose_flag):
    """Scrub an input that is not a folder or an archive (those go through
    _scrub_trees together)."""
    if os.path.isfile(path):
        return process_one_file(path, current_mappings, args, config, keyword_scrubber, logger, verbose_flag)
    raise Exception(f"Unsupported input (not a folder, archive, or file): {path}")


def run_archive_mode(paths, args, logger):
    verbose_flag = args.verbose

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    config = args._preloaded_config
    dataset_dir = config.dataset_dir
    warn_private_ip(config, file=sys.stderr if getattr(args, 'quiet', False) else None)

    if args.rewrite_pcap:
        if not args.pcap_in:
            print("[!] --rewrite-pcap needs --pcap-in PCAP(s)")
            sys.exit(2)
        if not args.mappings:
            print("[!] --rewrite-pcap requires --mappings to provide subnet data")
            sys.exit(2)
        mapping_src_path = args.mappings
        try:
            mappings_for_pcap = load_mappings_file(mapping_src_path)
        except SystemExit:
            raise
        except Exception as e:
            print(f"[!] Failed to read mappings for pcap rewrite from {mapping_src_path}: {e}")
            sys.exit(2)
        try:
            rewrite_pcaps_with_tcprewrite(
                mappings_for_pcap, args.pcap_in, args.pcap_out_dir or '.',
                tcprewrite=args.tcprewrite_path,
                print_cmd=args.print_tcprewrite,
                logger=logger,
            )
        except PcapRewriteError as e:
            print(f"[!] {e}", file=sys.stderr)
            sys.exit(EXIT_WARNING)

    # det_key, keyword pseudonyms and the keyword file come from the same
    # place as in every other mode
    current_mappings, keyword_scrubber, _ip, _mac, _ipv6 = init_scrubbers(args, config, logger)
    if args.mappings:
        print(f"[✓] Dataset mapping loaded from: {args.mappings} ")
    if keyword_scrubber is None and (args.keywords or args.keyword_file):
        print("[!] Keyword obfuscation disabled (no keywords loaded)")

    all_stats = []

    # Captures go last: they are rewritten with the mapping every text
    # input of this run has built.
    pcaps = [p for p in paths if os.path.isfile(p) and is_pcap(p)]
    failed_archives = []
    trees = [p for p in paths if p not in pcaps and (os.path.isdir(p) or is_archive_path(p))]
    if trees:
        try:
            current_mappings, all_stats = _scrub_trees(
                trees, current_mappings, args, config, keyword_scrubber, logger, verbose_flag,
                failed_archives)
        except Exception as e:
            # a shared step failed: none of them was written
            print(f"[!] Failed to process {', '.join(trees)}: {e}", file=sys.stderr)
            failed_archives.extend(p for p in trees if p not in failed_archives)
        if failed_archives and len(paths) == 1:
            sys.exit(EXIT_ERROR)
    # loose files last, on the mapping every tree has built
    for i, archive_path in enumerate(paths):
        if archive_path in pcaps or archive_path in trees:
            continue
        if len(paths) > 1:
            print(f"\n[{i+1}/{len(paths)}] Processing: {os.path.basename(archive_path)}")
        try:
            current_mappings, stats = _process_one_input(
                archive_path, current_mappings, args, config, keyword_scrubber, logger, verbose_flag
            )
            all_stats.append(stats)
        except Exception as e:
            print(f"[!] Failed to process {archive_path}: {e}", file=sys.stderr)
            failed_archives.append(archive_path)
            if len(paths) == 1:
                sys.exit(EXIT_ERROR)

    all_stats.sort(key=lambda st: paths.index(st['archive_path']))
    pcap_outputs, failed_pcaps = _rewrite_pcaps(pcaps, current_mappings, args, logger)

    problems = [s.get('problems') or {} for s in all_stats]
    unscrubbed = [f for p in problems for f in p.get('failed', [])]
    removal_failed = any(not p.get('dropped_ok', True) for p in problems)
    mismatches = sum(p.get('mismatches', 0) for p in problems)

    all_verify_findings = []
    for s in all_stats:
        all_verify_findings.extend(s.get('verify_findings', []))

    if all_verify_findings:
        verify_exit = EXIT_VERIFY_FAIL
    else:
        verify_exit = EXIT_OK

    hostname_dict_final = current_mappings.get('hostname', {})
    want_report = bool(getattr(args, 'report', False)) or bool(getattr(args, 'report_file', None))
    input_basename = os.path.basename(paths[0].rstrip('/')) if paths else ''
    dataset_path, audit_path, report_path = dataset_paths(
        dataset_dir, timestamp, hostname_dict_final, input_name=input_basename, report=want_report)
    if args.report_file:
        report_path = args.report_file

    if report_path:
        archives_report = [s['report_data'] for s in all_stats]
        write_report(report_path, archives_report, SCRIPT_VERSION,
                     verify_findings=all_verify_findings)

    saved_mapping_path = save_mappings_or_exit(args, dataset_path, current_mappings)
    if saved_mapping_path:
        print(f"[✓] Mapping file saved to:       {saved_mapping_path}")

    if verbose_flag:
        print("\n--- Obfuscated Mapping Preview ---")
        print(json.dumps(current_mappings, indent=4))

    total_files_scrubbed = sum(s['files'] for s in all_stats)
    total_obfuscations = sum(
        len(current_mappings.get(k, {}))
        for k in ('user', 'ip', 'mac', 'domain', 'hostname', 'ipv6',
                   'keyword', 'subnet', 'ipv6_subnet', 'serial',
                   'email', 'password', 'cloud_token')
    )

    print("\n------------------------------------------------------------")
    if len(paths) > 1:
        print(f" Combined Obfuscation Summary ({len(paths)} archives)")
    else:
        print(" Obfuscation Summary")
    print("------------------------------------------------------------")
    print(f"| Files obfuscated          : {total_files_scrubbed}")
    print(f"| Usernames obfuscated      : {len(current_mappings.get('user', {}))}")
    print(f"| IP addresses obfuscated   : {len(current_mappings.get('ip', {}))}")
    print(f"| IPv4 subnets obfuscated   : {len(current_mappings.get('subnet', {}))}")
    print(f"| MAC addresses obfuscated  : {len(current_mappings.get('mac', {}))}")
    print(f"| Domains obfuscated        : {len(current_mappings.get('domain', {}))}")
    print(f"| Hostnames obfuscated      : {len(current_mappings.get('hostname', {}))}")
    print(f"| IPv6 addresses obfuscated : {len(current_mappings.get('ipv6', {}))}")
    print(f"| IPv6 subnets obfuscated   : {len(current_mappings.get('ipv6_subnet', {}))}")
    if keyword_scrubber:
        print(f"| Keywords obfuscated       : {len(current_mappings.get('keyword', {}))}")
    print(f"| Serials/UUIDs obfuscated  : {len(current_mappings.get('serial', {}))}")
    print(f"| Emails obfuscated         : {len(current_mappings.get('email', {}))}")
    print(f"| Passwords obfuscated      : {len(current_mappings.get('password', {}))}")
    print(f"| Cloud tokens obfuscated   : {len(current_mappings.get('cloud_token', {}))}")
    print(f"| Total obfuscation entries : {total_obfuscations}")
    if len(all_stats) == 1:
        stats = all_stats[0]
        print(f"| Size                      : {stats['size_mb']:.2f} MB")
        print(f"| Owner                     : {stats['owner']}")
    for stats in all_stats:
        print(f"| Output archive            : {stats['output_path']}")
    for out in pcap_outputs:
        print(f"| Output pcap               : {out}")
    if saved_mapping_path:
        print(f"| Mapping file              : {saved_mapping_path}")
        if getattr(args, '_enc_passphrase', None):
            print_enc_note(saved_mapping_path)
    if args.keyword_file and keyword_scrubber:
        print(f"| Keyword file              : {args.keyword_file}")
    print(f"| Audit log                 : {audit_path}")
    if failed_archives:
        print(f"| FAILED archives           : {len(failed_archives)}")
        for fa in failed_archives:
            print(f"|   - {fa}")
    if unscrubbed:
        print(f"| Files NOT scrubbed        : {len(unscrubbed)}"
              + (" (removed from the output)" if not removal_failed else ""))
    if failed_pcaps:
        print(f"| FAILED pcaps (not written): {len(failed_pcaps)}")
        for fp in failed_pcaps:
            print(f"|   - {fp}")
    print("------------------------------------------------------------\n")

    record = audit_record('archive',
        inputs  = [{'path': os.path.abspath(p), 'sha256': sha256_file(p)} for p in paths],
        outputs = [{'path': s['output_path'], 'sha256': sha256_file(s['output_path'])} for s in all_stats]
                + [{'path': p, 'sha256': sha256_file(p)} for p in pcap_outputs],
        mapping_path = saved_mapping_path, args = args, version = SCRIPT_VERSION)
    write_audit_log(audit_path, record)

    if failed_archives or removal_failed:
        sys.exit(EXIT_ERROR)
    if verify_exit == EXIT_VERIFY_FAIL:
        sys.exit(EXIT_VERIFY_FAIL)
    if unscrubbed or mismatches or failed_pcaps:
        sys.exit(EXIT_WARNING)


def _pcap_out_dir(args, pcap):
    given = getattr(args, 'pcap_out_dir', None)
    if given:
        return given
    return getattr(args, 'output_dir', None) or os.path.dirname(os.path.abspath(pcap))


def _rewrite_pcaps(pcaps, mappings, args, logger):
    """Rewrite each capture with the mapping this run built. A capture that
    could not be rewritten (no tcprewrite, no IPv4 subnet to map, a tcprewrite
    error) gets no output at all. Returns (written paths, failed inputs)."""
    outputs, failed = [], []
    for pcap in pcaps:
        out_dir = _pcap_out_dir(args, pcap)
        base = os.path.basename(pcap)
        if not os.path.splitext(base)[1]:
            base += '.pcap'          # the name pcap_rewrite gives it
        written = os.path.join(out_dir, scrubbed_output_name(base))
        final = os.path.join(out_dir, scrubbed_output_name(
            scrub_name(base, mappings.get('hostname', {}),
                       domain_dict=mappings.get('domain', {}))))
        if os.path.abspath(pcap) in (os.path.abspath(written), os.path.abspath(final)):
            print(f"[!] {os.path.basename(pcap)}: already named _scrubbed; rename "
                  f"it, its rewrite would land on the input", file=sys.stderr)
            failed.append(pcap)
            continue
        # a stale output from an earlier run must not pass for this one
        for p in {written, final}:
            if os.path.lexists(p):
                os.remove(p)
        try:
            rewrite_pcaps_with_tcprewrite(
                mappings, [pcap], out_dir,
                tcprewrite=getattr(args, 'tcprewrite_path', None) or 'tcprewrite',
                print_cmd=getattr(args, 'print_tcprewrite', False), logger=logger)
            reason = None if os.path.exists(written) else "tcprewrite wrote nothing"
        except Exception as e:      # PcapRewriteError: no tcprewrite, or it failed
            reason = str(e) or type(e).__name__
        if reason:
            print(f"[!] {os.path.basename(pcap)}: not rewritten ({reason}); "
                  f"no scrubbed capture was written", file=sys.stderr)
            failed.append(pcap)
            continue
        if final != written:
            os.replace(written, final)
        outputs.append(final)
    return outputs, failed
