import os
import sys
import json
import time
import shutil
import pwd
import tempfile
from datetime import datetime

from supportutils_scrub.main import (
    SCRIPT_VERSION, EXIT_ERROR, EXIT_WARNING,
)
from supportutils_scrub.processor import (
    BINARY_SA_PATTERN, FileProcessor, append_scrubbed, written,
)
from supportutils_scrub.extractor import (
    extract_supportconfig, create_txz, walk_supportconfig,
    copy_folder_to_scrubbed, strip_archive_ext, is_archive_path,
    expand_nested_archives, remove_unfinished, unfinished,
)
from supportutils_scrub.ip_scrubber import IN_NAME_RE
from supportutils_scrub.pcap_rewrite import _dest_paths, rewrite_pcaps_with_tcprewrite
from supportutils_scrub.verify import verify_scrubbed_folder
from supportutils_scrub.modes.check import show_verify, verify_exit
from supportutils_scrub.pipeline import (
    save_mappings_or_exit,
    warn_private_ip, init_scrubbers, learn_mappings, learn_names, read_names,
    extract_serials, extract_sids, rename_extraction_paths,
    scrub_name, dataset_paths, PhaseTimer, slowest_files_report,
    report_format_mismatches, chain_seed, build_chain, coverage,
    chain_mappings, drop_unscrubbed, is_pcap, capture_byte_order, input_class, free_name, with_readers,
    replace_secrets,
)
from supportutils_scrub.modes.file import scrub_loose_file
from supportutils_scrub.audit import (
    load_mappings_file, get_secure_tmp_base,
    print_enc_note, sha256_file, audit_record, write_audit_log, write_report, own_path,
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
        if not BINARY_SA_PATTERN.match(basename) and not getattr(args, 'quiet', False):
            print(f"        {basename}")
        t0 = time.perf_counter()
        if not file_processor.process_file(report_file, logger, verbose_flag):
            failed.append(report_file)
        elif file_processor.hits:
            hits[written(report_file)] = file_processor.hits
        file_times.append((basename, time.perf_counter() - t0))
    if profile:
        print(file_processor.format_profile())
    return chain_mappings(file_processor.scrubbers, current_mappings, tld_map), hits, file_times


def _secrets(mappings):
    """How many values are known that are learned only while a file is scrubbed."""
    return sum(len(mappings.get(k, ())) for k in ('password', 'cloud_token', 'auth'))


class _Tree:
    """A folder or archive input of a run: its working tree, then its output."""

    def __init__(self, src, extract_base):
        self.src = src
        self.is_dir = os.path.isdir(src)
        if self.is_dir:
            self.work = self.base = append_scrubbed(src.rstrip('/'))
        else:
            # In a folder of its own: another archive of this name (each
            # node's hb_report.tar.bz2), in this run or in one beside it,
            # would be unpacked into the same tree.
            self.base = tempfile.mkdtemp(prefix='supportutils-scrub-',
                                         dir=extract_base or os.path.dirname(os.path.abspath(src)))
            unfinished.add(self.base)
            # where extract_supportconfig puts it
            self.work = os.path.join(self.base, append_scrubbed(strip_archive_ext(os.path.basename(src))))
        # False: a folder already named *_scrubbed, scrubbed in place; it is
        # the user's own tree and is never removed
        self.copied = self.work != src.rstrip('/')
        self.kind = 2
        self.files = []
        self.renames = []
        self.hits = {}
        self.problems = {}
        self.lost = []                  # files that were not copied or unpacked
        self.output = None
        self.findings = []


def _scrub_trees(paths, current_mappings, args, config, keyword_scrubber,
                 logger, verbose_flag, failed_inputs, loose=None, save=lambda mappings: None,
                 scrub_loose=lambda mappings: mappings):
    """Scrub every folder and archive input of a run as one set.

    All of them are unpacked before any is scrubbed, and their names are
    learned in one pre-scan: a name a later input teaches is replaced in an
    earlier one too, which a run that scrubbed one input after the other
    could not do. Supportconfigs are pre-scanned first, then crm_report and
    hb_report bundles, then other trees, so a system's own capture numbers
    its hosts. Then one scrub over all their files (the biggest first),
    the archives packed one after the other, and one verify over all of them.
    The names of the loose files are learned too. scrub_loose scrubs these on the
    mapping of the trees, before what they say of a secret is replaced in the trees.

    Returns the updated mappings and a stats dict per input that was
    written; an input that failed goes to failed_inputs."""
    extract_base = getattr(args, 'output_dir', None)
    if getattr(args, 'secure_tmp', False):
        extract_base = get_secure_tmp_base()
    elif extract_base:
        os.makedirs(extract_base, exist_ok=True)
    unpacked = getattr(args, 'unpacked', False)
    timer = PhaseTimer(echo=verbose_flag)

    loose = loose or []
    trees = []
    for src in paths:
        try:
            trees.append(_Tree(src, extract_base))
        except OSError as e:
            print(f"[!] Failed to process {src}: {e}", file=sys.stderr)
            failed_inputs.append(src)

    def unpack(t):
        if t.is_dir:
            _files, t.work = copy_folder_to_scrubbed(t.src, t.lost)
        else:
            _files, t.work = extract_supportconfig(t.src, logger, extract_base=t.base, failed=t.lost)
        expand_nested_archives(t.work, logger, failed=t.lost)
        t.kind = input_class(walk_supportconfig(t.work))

    def write(t):
        if t.is_dir:
            unfinished.discard(t.work)
            t.output = t.work
            return
        base = strip_archive_ext(os.path.basename(t.src))
        out_dir = getattr(args, 'output_dir', None) or os.path.dirname(os.path.abspath(t.src))
        written = {os.path.abspath(o.output or o.work) for o in trees if o is not t}
        name = free_name(scrub_name(base, chain, config), lambda n: os.path.abspath(os.path.join(
            out_dir, append_scrubbed(n) + ('' if unpacked else '.txz'))) in written)
        os.makedirs(out_dir, exist_ok=True)
        if unpacked:
            # --unpacked: the scrubbed folder is the output; no repack. Move
            # it out of tmpfs (--secure-tmp) or into --output-dir if needed.
            dest = os.path.join(out_dir, append_scrubbed(name))
            if os.path.exists(dest):
                print(f"[!] Replacing existing output folder: {dest}")
                shutil.rmtree(dest)
            unfinished.add(dest)        # a move to another file system is a copy
            shutil.move(t.work, dest)
            unfinished.discard(dest)
            t.output = t.work = dest
        else:
            t.output = os.path.join(out_dir, append_scrubbed(name) + ".txz")
            in_place = os.path.abspath(t.output) == os.path.abspath(t.src)
            if in_place:
                print(f"[!] {t.src} is named like an output: its own output replaces it", file=sys.stderr)
            create_txz(t.work, t.output,
                       tell=not in_place and (name != base or getattr(args, 'output_dir', None)))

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
            remove_unfinished(t.base)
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
        found = read_names(files, args)
        found.add(read_names(loose, args, loose=True))
        domain_dict, tld_map, username_dict, hostname_dict = learn_names(
            files + loose, args, current_mappings, config,
            roots=[t.work for t in trees], found=found)

        for t in trees:
            t.files = walk_supportconfig(t.work)
        serial_dict = extract_serials(files + loose, current_mappings, config=config, found=found)
        sid_dict = extract_sids(files + loose, current_mappings, config=config, found=found)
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
        updated = scrub_loose(updated)
        jobs = getattr(args, 'jobs', 1)
        chain = build_chain(updated, config, deterministic=jobs > 1, include_ldap=False)
        replace_secrets(files, chain, config, jobs, logger, failed, hits)
        timer.mark('scrub')
        for t in trees:
            work = t.work
            mine = [f for f in failed if f.startswith(work + os.sep)]
            if not t.copied:            # in place: what is left there is raw
                mine, t.lost = mine + t.lost, []
            t.problems = {'failed': mine + t.lost,
                          'dropped_ok': drop_unscrubbed(mine, t.work, copied=t.copied),
                          'mismatches': report_format_mismatches(t.work)}
            t.work = rename_extraction_paths(t.work, chain, config, renames=t.renames,
                                             live=[o.work for o in trees if o is not t])
            t.hits = coverage(hits, work, dict(t.renames))
        renames = [r for t in trees for r in t.renames]
        if renames and not getattr(args, 'quiet', False):
            print(f"[i] {len(renames)} path(s) renamed: a name is obfuscated like the text is"
                  + ("" if verbose_flag else " (--verbose lists them)"))
            if verbose_flag:
                for old, new in renames:
                    print(f"        {old} -> {new}")
        if verbose_flag and file_times:
            report = slowest_files_report(file_times)
            if report:
                print(report, file=sys.stderr)

        def put(t):
            write(t)
            save(chain_mappings(chain, updated))    # nobody can decode an output without it

        # one at a time: xz -T0 packs each one on every core already, and
        # side by side they were slower
        for t in each(put, trees):
            trees.remove(t)
        updated = chain_mappings(chain, updated)
        for t in trees:
            kind = "folder" if t.is_dir or unpacked else "archive"
            print(f"[✓] Scrubbed {kind} written to: {t.output}")
        timer.mark('move' if unpacked else 'repack')

        if getattr(args, 'verify', False) and trees:
            def verify(group):
                return with_readers(args, lambda jobs: verify_scrubbed_folder(
                    [t.work for t in group], updated,
                    original_folder=[t.src if t.is_dir else None for t in group],
                    config=config, check_allowlist=True, check_patterns=True,
                    check_identity=True, jobs=jobs))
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
                show_verify(findings, args,
                            f" {os.path.basename(t.output)}:" if len(trees) > 1 else "")
            timer.mark('verify')
    finally:
        remove_unfinished()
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


def process_one_file(file_path, current_mappings, args, config, keyword_scrubber, logger, verbose_flag, save):
    """Scrub a loose file to <name>_scrubbed<ext> exactly as file mode does,
    on the run's shared mapping."""
    out_path, updated_mappings, fp = scrub_loose_file(
        file_path, current_mappings, args, config, keyword_scrubber, logger, verbose_flag)
    print(f"[✓] Scrubbed file written to: {out_path}")
    save(updated_mappings)
    findings = []
    if getattr(args, 'verify', False):
        findings = with_readers(args, lambda jobs: verify_scrubbed_folder(
            out_path, updated_mappings, config=config, jobs=jobs))
        show_verify(findings, args)

    stats = {
        'archive_path': file_path, 'output_path': out_path, 'files': 1,
        'size_mb': (os.path.getsize(out_path) / (1024 * 1024)) if os.path.exists(out_path) else 0,
        'owner': 'unknown',
        'report_data': {'input': file_path, 'output': out_path, 'files_total': 1,
                        'file_hits': {os.path.basename(out_path): sorted(fp.hits)} if fp.hits else {}},
        'verify_findings': findings,
    }
    return updated_mappings, stats


def _process_one_input(path, current_mappings, args, config, keyword_scrubber, logger, verbose_flag, save):
    """Scrub an input that is not a folder or an archive (those go through
    _scrub_trees together)."""
    if os.path.isfile(path):
        return process_one_file(path, current_mappings, args, config, keyword_scrubber, logger, verbose_flag, save)
    raise Exception(f"Unsupported input (not a folder, archive, or file): {path}")


def run_archive_mode(paths, args, logger):
    verbose_flag = args.verbose

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    config = args._preloaded_config
    dataset_dir = config.dataset_dir
    warn_private_ip(config, file=sys.stderr if getattr(args, 'quiet', False) else None)

    rewritten = []
    if args.rewrite_pcap:
        if not args.pcap_in:
            print("[!] --rewrite-pcap needs --pcap-in PCAP(s)")
            sys.exit(EXIT_ERROR)
        if not args.mappings:
            print("[!] --rewrite-pcap requires --mappings to provide subnet data")
            sys.exit(EXIT_ERROR)
        mapping_src_path = args.mappings
        try:
            mappings_for_pcap = load_mappings_file(mapping_src_path)
        except SystemExit:
            raise
        except Exception as e:
            print(f"[!] Failed to read mappings for pcap rewrite from {mapping_src_path}: {e}")
            sys.exit(EXIT_ERROR)
        rewritten, bad = _rewrite_pcaps(args.pcap_in, mappings_for_pcap, args, logger, '.')
        if bad:
            sys.exit(EXIT_ERROR)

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
    loose = [p for p in paths if p not in pcaps + trees and os.path.isfile(p)]
    want_report = bool(getattr(args, 'report', False)) or bool(getattr(args, 'report_file', None))
    names = []

    def save(mappings, last=False):
        """Written with the first output, and again when a later one added to it."""
        again = bool(names)
        if not again:
            names.extend(dataset_paths(
                dataset_dir, timestamp, mappings.get('hostname', {}),
                input_name=os.path.basename(paths[0].rstrip('/')) if paths else '', report=want_report))
        if args.no_mappings and not last:
            return None
        saved = save_mappings_or_exit(args, names[0], mappings, again)
        if saved:
            names[0] = saved[:-4] if saved.endswith('.enc') else saved
        return saved

    todo = [(i, p) for i, p in enumerate(paths, 1) if p not in pcaps + trees]
    loose_stats = []

    def scrub_loose(mappings):
        nonlocal current_mappings
        current_mappings = mappings
        while todo:
            i, path = todo.pop(0)
            if len(paths) > 1:
                print(f"\n[{i}/{len(paths)}] Processing: {os.path.basename(path)}")
            try:
                current_mappings, stats = _process_one_input(
                    path, current_mappings, args, config, keyword_scrubber, logger, verbose_flag, save)
                stats['secrets'] = _secrets(current_mappings)
                loose_stats.append(stats)
            except Exception as e:
                print(f"[!] Failed to process {path}: {e}", file=sys.stderr)
                failed_archives.append(path)
                if len(paths) == 1:
                    sys.exit(EXIT_ERROR)
        return current_mappings

    if trees:
        try:
            current_mappings, all_stats = _scrub_trees(
                trees, current_mappings, args, config, keyword_scrubber, logger, verbose_flag,
                failed_archives, loose, save, scrub_loose)
        except Exception as e:
            # a shared step failed: none of them was written
            print(f"[!] Failed to process {', '.join(trees)}: {e}", file=sys.stderr)
            failed_archives.extend(p for p in trees if p not in failed_archives)
        if failed_archives and len(paths) == 1:
            sys.exit(EXIT_ERROR)
    if todo and loose:                  # else read with the trees
        # what the last file names is replaced in the first one too
        learn_mappings(loose, args, current_mappings, config,
                       read_names(loose, args, loose=True))
    current_mappings = scrub_loose(current_mappings)
    all_stats += loose_stats
    stale = [s for s in loose_stats if s['secrets'] < _secrets(current_mappings)]       # a later one named a secret
    chain = build_chain(current_mappings, config) if stale else ()
    for s in stale[:]:
        out, bad, held = s['output_path'], [], {}
        replace_secrets([out], chain, config, 1, logger, bad, held)
        if bad:
            drop_unscrubbed(bad, os.path.dirname(out), copied=os.path.abspath(out) != os.path.abspath(s['archive_path']))
            failed_archives.append(s['archive_path'])
            all_stats.remove(s)
            stale.remove(s)
        elif held:
            was = s['report_data']['file_hits']
            was[os.path.basename(out)] = sorted(held[out].union(was.get(os.path.basename(out), ())))

    all_stats.sort(key=lambda st: paths.index(st['archive_path']))
    pcap_outputs, failed_pcaps = _rewrite_pcaps(
        pcaps, current_mappings, args, logger, taken=rewritten + [s['output_path'] for s in all_stats])

    if getattr(args, 'verify', False):
        for s in stale:
            s['verify_findings'] = with_readers(args, lambda jobs: verify_scrubbed_folder(
                s['output_path'], current_mappings, config=config, jobs=jobs))
            show_verify(s['verify_findings'], args, f" {os.path.basename(s['output_path'])}:")

    problems = [s.get('problems') or {} for s in all_stats]
    unscrubbed = [f for p in problems for f in p.get('failed', [])]
    removal_failed = any(not p.get('dropped_ok', True) for p in problems)
    mismatches = sum(p.get('mismatches', 0) for p in problems)

    all_verify_findings = _verify_pcaps(rewritten + pcap_outputs, current_mappings, args)
    for s in all_stats:
        all_verify_findings.extend(s.get('verify_findings', []))

    saved_mapping_path = save(current_mappings, last=True)
    _path, audit_path, report_path = names
    audit_path = own_path(audit_path)
    if args.report_file:
        report_path = args.report_file
    elif report_path:
        report_path = own_path(report_path)

    reported = not report_path or write_report(
        report_path, [s['report_data'] for s in all_stats], SCRIPT_VERSION,
        verify_findings=all_verify_findings if getattr(args, 'verify', False) else None)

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

    if failed_archives or removal_failed or len(failed_pcaps) == len(paths):
        sys.exit(EXIT_ERROR)
    code = max(verify_exit(all_verify_findings),
               EXIT_WARNING if unscrubbed or mismatches or failed_pcaps or not reported else 0)
    if code:
        sys.exit(code)


def _pcap_out_dir(args, pcap, default=None):
    given = getattr(args, 'pcap_out_dir', None)
    if given:
        return given
    return getattr(args, 'output_dir', None) or default or os.path.dirname(os.path.abspath(pcap))


def _rewrite_pcaps(pcaps, mappings, args, logger, default_dir=None, taken=()):
    """Rewrite each capture with the mapping this run built. A capture that
    could not be rewritten (no tcprewrite, no IPv4 subnet to map, a tcprewrite
    error) gets no output at all. taken: other outputs of the run.
    Returns (written paths, failed inputs)."""
    outputs, failed = [], []
    config = args._preloaded_config
    config.seen_addresses = dict.fromkeys([*getattr(config, 'seen_addresses', ()),
                                           *IN_NAME_RE.findall('\n'.join(pcaps))])
    chain = build_chain(mappings, config) if pcaps else ()
    for pcap in pcaps:
        out_dir = _pcap_out_dir(args, pcap, default_dir)
        name = scrub_name(os.path.basename(pcap), chain, config)
        _tmp, final = _dest_paths(out_dir, name, [*taken, *outputs])
        if os.path.abspath(pcap) == os.path.abspath(final):
            print(f"[!] {os.path.basename(pcap)}: already named _scrubbed; rename "
                  f"it, its rewrite would land on the input", file=sys.stderr)
            failed.append(pcap)
            continue
        try:
            # a stale output from an earlier run must not pass for this one
            if os.path.lexists(final):
                if name != os.path.basename(pcap) or getattr(args, 'output_dir', None):
                    print(f"[!] Replacing existing output: {final}", file=sys.stderr)
                os.remove(final)
            rewrite_pcaps_with_tcprewrite(
                mappings, [pcap], out_dir,
                tcprewrite=getattr(args, 'tcprewrite_path', None) or 'tcprewrite',
                print_cmd=getattr(args, 'print_tcprewrite', False), logger=logger, output=final)
            reason = None if os.path.exists(final) else "tcprewrite wrote nothing"
        except Exception as e:      # PcapRewriteError: no tcprewrite, or it failed
            reason = str(e) or type(e).__name__
        if reason:
            print(f"[!] {os.path.basename(pcap)}: not rewritten ({reason}); "
                  f"no scrubbed capture was written", file=sys.stderr)
            failed.append(pcap)
            continue
        outputs.append(final)
    if pcaps:
        mappings.update(chain_mappings(chain, mappings))    # an address in a name
    return outputs, failed


def _verify_pcaps(outputs, mappings, args):
    """With --verify, what of the mapping is still in the captures written.
    Their payload stays, and encrypted it is full of things that look like
    an address: nothing else is looked for."""
    findings = []
    for out in outputs if getattr(args, 'verify', False) else ():
        found = with_readers(args, lambda jobs: verify_scrubbed_folder(
            out, mappings, config=args._preloaded_config,
            check_allowlist=False, check_patterns=False, jobs=jobs))
        show_verify(found, args, f" {os.path.basename(out)}:")
        findings += found
    return findings


def rewrite_only(mappings, args, logger):
    """--rewrite-pcap with a mapping and no other input. Returns the exit code."""
    outputs, failed = _rewrite_pcaps(args.pcap_in, mappings, args, logger, '.')
    findings = _verify_pcaps(outputs, mappings, args)
    reported = True
    if getattr(args, 'report', False) and outputs:
        path = args.report_file or own_path(dataset_paths(
            args._preloaded_config.dataset_dir, datetime.now().strftime("%Y%m%d_%H%M%S"), report=True)[2])
        reported = write_report(path, [{'output': out} for out in outputs], SCRIPT_VERSION,
                                verify_findings=findings if args.verify else None)
    if failed:
        return EXIT_ERROR
    return max(verify_exit(findings), 0 if reported else EXIT_WARNING)
