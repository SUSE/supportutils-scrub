import os
import sys
import json
import mmap
import shutil
import tempfile
from datetime import datetime

from supportutils_scrub.main import SCRIPT_VERSION, EXIT_WARNING
from supportutils_scrub.extractor import remove_unfinished, unfinished
from supportutils_scrub.processor import (
    FileProcessor, single_file_compression, scrubbed_output_name,
    strip_compression_ext, compression_magic_ok, looks_binary, is_binary_head,
    text_probe,
)
from supportutils_scrub.pipeline import (
    save_mappings_or_exit,
    warn_private_ip, init_scrubbers, scrub_name, free_name,
    learn_mappings, read_names, dataset_paths, build_chain, chain_mappings, is_pcap, with_readers,
    secret_processor,
)
from supportutils_scrub.audit import (
    print_enc_note, sha256_file, audit_record, write_audit_log, write_report, own_path,
)
from supportutils_scrub.modes.check import show_verify, verify_exit
from supportutils_scrub.verify import verify_scrubbed_folder


class ScrubRefused(Exception):
    """The file was not scrubbed and no output was left behind."""


def _copy_as_learned(src, dst, learned):
    """Up to the last line src had when its names were learned: its os.stat() then, or None."""
    name = os.path.basename(src)
    with open(src, 'rb') as f, open(dst, 'w+b') as out:
        shutil.copyfileobj(f, out)
        out.flush()
        size, now = learned and learned.st_size, out.tell()
        if learned and (now < size or not os.path.samestat(learned, os.fstat(f.fileno()))):
            raise ScrubRefused(f"{name}: another file, or cut, since its names were learned: run it again")
        if size and size < now:
            with mmap.mmap(out.fileno(), size) as m:
                size = 0 if single_file_compression(name) else m.rfind(b'\n') + 1
            if not size:        # to cut it here may leave half a name
                raise ScrubRefused(f"{name}: is still being written: run it again when it is complete, or scrub a copy")
            out.truncate(size)


def scrub_loose_file(input_path, mappings, args, config, keyword_scrubber,
                     logger, verbose_flag):
    """Scrub one loose file to <name>_scrubbed<ext>, next to it or in
    --output-dir. mappings hold the names of the whole run (learn_mappings):
    learned from this file alone, a package's name would be a host.

    Returns (output_path, mappings, file_processor); raises ScrubRefused."""
    name = os.path.basename(input_path)
    comp = single_file_compression(name)
    drop_ext = False

    # Cheap streaming checks before anything is read whole or copied: a
    # payload that is not text is refused up front; a name that lies about
    # the content is scrubbed as the plain text it really is and the
    # misleading extension is dropped from the output name.
    if comp:
        ext, opener = comp
        if not compression_magic_ok(input_path, ext):
            if looks_binary(input_path):
                raise ScrubRefused(f"{name}: neither a {ext[1:]} stream nor text "
                                   f"— nothing to scrub")
            print(f"[!] {name}: not a {ext[1:]} stream despite "
                  f"the extension — scrubbed as plain text")
            drop_ext, comp = True, None
        else:
            try:
                with opener(input_path, 'rb') as f:
                    head = text_probe(f.read)
            except MemoryError:
                raise
            except Exception:
                head = b''  # damaged head; the salvage path decides later
            if is_binary_head(head):
                raise ScrubRefused(f"{name}: {ext[1:]} payload is not text "
                                   f"— nothing to scrub")
    elif is_pcap(input_path):
        raise ScrubRefused(f"{name}: packet capture — pass it next to the "
                           f"supportconfig it belongs to, or use --rewrite-pcap "
                           f"--mappings FILE --pcap-in {name}")
    elif looks_binary(input_path):
        # process_file would leave it as is, and the copy would ship byte
        # for byte under a _scrubbed name
        raise ScrubRefused(f"{name}: binary content, not text — nothing to scrub")

    unpacked = getattr(args, 'unpacked', False)
    seed = dict(mappings, keyword=keyword_scrubber.keyword_dict if keyword_scrubber else {})
    # a loose file has no uname line beside it: its own rows say (or an
    # earlier input of this run would)
    config.proc_net_byte_order = None
    file_processor = FileProcessor(config, build_chain(seed, config), decompress=unpacked)
    file_processor.input_path = os.path.abspath(input_path)

    out_base = scrub_name(name, file_processor.scrubbers, config)
    if drop_ext:
        out_base = strip_compression_ext(out_base)
    out_dir = getattr(args, 'output_dir', None) or os.path.dirname(os.path.abspath(input_path))
    os.makedirs(out_dir, exist_ok=True)
    # A compressed output keeps its extension here even with --unpacked;
    # FileProcessor(decompress=True) converts it and drops the extension.
    written = vars(args).setdefault('_written', set())      # by this run
    plain = strip_compression_ext if unpacked else str
    out_base = free_name(out_base, lambda n: plain(os.path.join(out_dir, scrubbed_output_name(n))) in written)
    output_path = os.path.join(out_dir, scrubbed_output_name(out_base))
    written.add(plain(output_path))

    in_place = os.path.abspath(output_path) == os.path.abspath(input_path)
    if in_place:
        print(f"[!] {input_path} is named like an output: it is scrubbed in place, not copied", file=sys.stderr)
    if in_place and os.path.islink(input_path):
        raise ScrubRefused(f"{name}: a link, and named like an output - give the file it leads to")

    if in_place and comp and unpacked:
        # decompress=True would convert — and delete — the input file itself.
        raise ScrubRefused(f"{name} already carries _scrubbed and --unpacked would "
                           f"replace the input with its unpacked form — rename "
                           f"the input or drop --unpacked")

    # The scrub runs in place on a copy carrying the output name, so
    # compressed payloads go through the streaming segment machinery instead
    # of being read whole. The copy is made in a folder of its own: input
    # bytes never stand under a _scrubbed name in the output folder.
    tmp = None if in_place else tempfile.mkdtemp(prefix='.scrub-', dir=out_dir)
    if tmp:
        unfinished.add(tmp)
    try:
        path = os.path.join(tmp or out_dir, os.path.basename(output_path))
        if tmp:
            _copy_as_learned(input_path, path, vars(args).get('_learned', {}).get(input_path))
        logger.info(f"Scrubbing file: {os.path.basename(path)}")
        if not file_processor.process_file(path, logger, verbose_flag):
            raise ScrubRefused(f"Scrubbing failed for {input_path} — no output "
                               f"written (see messages above)")
        if not os.path.exists(path):
            # --unpacked converted the copy to plain, dropping the extension
            path = strip_compression_ext(path)
        again = secret_processor(file_processor.scrubbers, config)
        if again:
            if not again.process_file(path, logger):
                raise ScrubRefused(f"Scrubbing failed for {input_path}: no output written (see messages above)")
            file_processor.hits |= again.hits
        output_path = os.path.join(out_dir, os.path.basename(path))
        if tmp:
            if os.path.exists(output_path) and (getattr(args, 'output_dir', None)
                                                or scrub_name(name, file_processor.scrubbers, config) != name):
                print(f"[!] Replacing existing output: {output_path}", file=sys.stderr)
            os.replace(path, output_path)
    finally:
        remove_unfinished(tmp)

    return output_path, chain_mappings(file_processor.scrubbers, mappings), file_processor


def run_file_mode(args, logger):
    verbose_flag = args.verbose
    input_path = args.supportconfig_path[0]

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    config = args._preloaded_config
    dataset_path, audit_path, report_path = dataset_paths(
        config.dataset_dir, timestamp, report=getattr(args, 'report', False))
    report_path = getattr(args, 'report_file', None) or report_path
    warn_private_ip(config)

    mappings, keyword_scrubber, _ip, _mac, _ipv6 = init_scrubbers(args, config, logger)

    if args.mappings:
        print(f"[✓] Dataset mapping loaded from: {args.mappings} ")
    if keyword_scrubber is None and (args.keywords or args.keyword_file):
        print("[!] Keyword obfuscation disabled (no keywords loaded)")

    learn_mappings([input_path], args, mappings, config, read_names([input_path], args, loose=True))
    try:
        output_path, dataset_dict, file_processor = scrub_loose_file(
            input_path, mappings, args, config, keyword_scrubber, logger, verbose_flag)
    except ScrubRefused as e:
        print(f"[!] {e}")
        sys.exit(1)

    print(f"[✓] Scrubbed file written to: {output_path}")

    saved_mapping_path = save_mappings_or_exit(args, dataset_path, dataset_dict)
    audit_path = own_path(audit_path)
    if report_path and not args.report_file:
        report_path = own_path(report_path)

    if verbose_flag:
        print("\n--- Obfuscated Mapping Preview ---")
        print(json.dumps(dataset_dict, indent=4))

    counts = {s.name: len(s.mapping) for s in file_processor.scrubbers}
    subnet_count = len(dataset_dict.get('subnet', {}))
    ipv6_subnet_count = len(dataset_dict.get('ipv6_subnet', {}))
    total_obfuscations = sum(counts.values()) + subnet_count + ipv6_subnet_count

    print("\n------------------------------------------------------------")
    print(" Obfuscation Summary")
    print("------------------------------------------------------------")
    print(f"| Usernames obfuscated      : {counts.get('user', 0)}")
    print(f"| IP addresses obfuscated   : {counts.get('ip', 0)}")
    print(f"| IPv4 subnets obfuscated   : {subnet_count}")
    print(f"| MAC addresses obfuscated  : {counts.get('mac', 0)}")
    print(f"| Domains obfuscated        : {counts.get('domain', 0)}")
    print(f"| Hostnames obfuscated      : {counts.get('hostname', 0)}")
    print(f"| IPv6 addresses obfuscated : {counts.get('ipv6', 0)}")
    print(f"| IPv6 subnets obfuscated   : {ipv6_subnet_count}")
    if keyword_scrubber:
        print(f"| Keywords obfuscated       : {counts.get('keyword', 0)}")
    if file_processor['email']:
        print(f"| Emails obfuscated         : {counts.get('email', 0)}")
    if file_processor['password']:
        print(f"| Passwords obfuscated      : {counts.get('password', 0)}")
    if file_processor['cloud_token']:
        print(f"| Cloud tokens obfuscated   : {counts.get('cloud_token', 0)}")
    print(f"| Total obfuscation entries : {total_obfuscations}")
    print(f"| Output file               : {output_path}")
    if saved_mapping_path:
        print(f"| Mapping file              : {saved_mapping_path}")
        if getattr(args, '_enc_passphrase', None):
            print_enc_note(saved_mapping_path)
    if args.keyword_file and keyword_scrubber:
        print(f"| Keyword file              : {args.keyword_file}")
    print(f"| Audit log                 : {audit_path}")
    print("------------------------------------------------------------\n")

    findings = None
    if getattr(args, 'verify', False):
        findings = with_readers(args, lambda jobs: verify_scrubbed_folder(
            output_path, dataset_dict, config=config, jobs=jobs))
        show_verify(findings, args)
    code = verify_exit(findings)
    if report_path and not write_report(
            report_path, [{'input': os.path.abspath(input_path),
                           'output': os.path.abspath(output_path), 'files_total': 1,
                           'file_hits': {os.path.basename(output_path): sorted(file_processor.hits)}
                           if file_processor.hits else {}}],
            SCRIPT_VERSION, verify_findings=findings):
        code = max(code, EXIT_WARNING)

    record = audit_record('file',
        inputs  = [{'path': os.path.abspath(input_path),  'sha256': sha256_file(input_path)}],
        outputs = [{'path': os.path.abspath(output_path), 'sha256': sha256_file(output_path)}],
        mapping_path = saved_mapping_path, args = args, version = SCRIPT_VERSION)
    write_audit_log(audit_path, record)
    if code:
        sys.exit(code)
