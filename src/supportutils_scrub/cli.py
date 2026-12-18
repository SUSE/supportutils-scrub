import sys
import os
import json
import argparse
import shlex

from supportutils_scrub.main import SCRIPT_VERSION, SCRIPT_DATE, EXIT_ERROR
from supportutils_scrub.config import DEFAULT_CONFIG_PATH
from supportutils_scrub.config_reader import ConfigReader
from supportutils_scrub.supportutils_scrub_logger import SupportutilsScrubLogger
from supportutils_scrub.audit import get_encryption_passphrase, load_mappings_file
from supportutils_scrub.pcap_rewrite import rewrite_pcaps_with_tcprewrite, PcapRewriteError
from supportutils_scrub.extractor import is_archive_path
from supportutils_scrub.pipeline import is_pcap


def print_header(file=None):
    if file is None:
        file = sys.stdout
    print("\n"+"=" * 77, file=file)
    print("          Obfuscation Utility - supportutils-scrub", file=file)
    print("                      Version : {:<12}".format(SCRIPT_VERSION), file=file)
    print("                 Release Date : {:<12}".format(SCRIPT_DATE), file=file)
    print(file=file)
    print(" supportutils-scrub masks sensitive information from SUSE supportconfig", file=file)
    print(" tarballs, directories, plain files, and network captures. It replaces", file=file)
    print(" IPv4/IPv6 addresses, MAC addresses, domain names, hostnames, usernames,", file=file)
    print(" hardware serials, UUIDs, email addresses, passwords, and cloud tokens", file=file)
    print(" (AWS/Azure/GCE) consistently across all files in the archive.", file=file)
    print(" Mappings are saved to /var/tmp/obfuscation_HOSTNAME_TIMESTAMP_mappings.json", file=file)
    print(" (or .json.enc with --encrypt-mappings) and can be reused across runs", file=file)
    print(" with --mappings to keep values consistent across multiple archives.", file=file)
    print("=" * 77 + "\n", file=file)


def print_footer(file=None):
    if file is None:
        file = sys.stdout
    print(" The obfuscated supportconfig has been successfully created. Please review", file=file)
    print(" its contents to ensure that all sensitive information has been properly", file=file)
    print(" obfuscated. Use --verify to perform a multi-layer post-scrub scan for", file=file)
    print(" remaining sensitive data. If some values were not obfuscated automatically,", file=file)
    print(" use --keywords or --keyword-file to add them manually.", file=file)
    print("=" * 77 + "\n", file=file)


def parse_args():
    # allow_abbrev=False: a prefix such as --host would otherwise reach the
    # audit log verbatim, since its redaction matches full option names
    parser = argparse.ArgumentParser(
        description="Obfuscate SUSE supportconfig archives by masking sensitive data.",
        allow_abbrev=False,
    )

    parser.add_argument("supportconfig_path", nargs="*", help="Path(s) to .txz/.tgz archive(s), a folder, a plain file, or '-' for stdin. Multiple archives are processed sequentially with shared mappings.")
    parser.add_argument("--config", default=None,
                        help=f"Path to config file (default: {DEFAULT_CONFIG_PATH})")
    parser.add_argument("--verbose", action="store_true",
                        help="Enable verbose logging")
    parser.add_argument("--mappings", help="JSON or encrypted *.json.enc mapping file from a prior run. Prompts for passphrase when the file is encrypted.")
    parser.add_argument("--username", help="Additional usernames to obfuscate")
    parser.add_argument("--domain", help="Additional domains to obfuscate")
    parser.add_argument("--hostname", help="Additional hostnames to obfuscate")
    parser.add_argument("--keyword-file", help="File containing keywords to obfuscate")
    parser.add_argument("--keywords", help="Additional keywords to obfuscate")
    parser.add_argument("--rewrite-pcap", action="store_true",
               help="Rewrite one or more pcap files using mappings (IPv4/IPv6 subnet-aware).")
    parser.add_argument("--pcap-in", nargs="+", metavar="PCAP",
               help="Input pcap(s) to rewrite (requires --rewrite-pcap).")
    parser.add_argument("--pcap-out-dir", default=None, metavar="DIR",
               help="Directory for rewritten pcaps (default: current dir for --rewrite-pcap, "
                    "next to the capture when it is a positional input).")
    parser.add_argument("--print-tcprewrite", action="store_true",
               help="Print the exact tcprewrite commands executed.")
    parser.add_argument("--tcprewrite-path", default="tcprewrite",
               help="Path to tcprewrite binary (default: 'tcprewrite').")
    parser.add_argument("--secure-tmp", action="store_true",
        help="Extract archives to /dev/shm (tmpfs) to prevent sensitive data touching persistent storage.")
    parser.add_argument("--encrypt-mappings", action="store_true",
        help="Encrypt the mapping file with a passphrase (requires 'cryptography' package).")
    parser.add_argument("--no-mappings", action="store_true",
        help="Do not write a mapping file. Obfuscation cannot be reused across runs.")
    parser.add_argument("--decrypt-mappings", metavar="FILE",
        help="Decrypt and print an encrypted mapping file (*.json.enc) then exit.")
    parser.add_argument("--quiet", action="store_true",
        help="Suppress banner and per-file listing. Errors still go to stderr.")
    parser.add_argument("--output-dir", metavar="DIR",
        help="Directory for scrubbed output archives. Default: same directory as input.")
    parser.add_argument("--report", action="store_true",
        help="Write a JSON coverage/verify report. Path auto-generated next to the mapping file unless --report-file is given.")
    parser.add_argument("--report-file", metavar="FILE", default=None,
        help="Explicit path for the JSON report (implies --report).")
    parser.add_argument("--verify", action="store_true",
        help="After scrubbing, re-scan the output for remaining sensitive data. "
             "Checks: mapping values, IP/MAC allowlists, emails, secrets/keys, "
             "LDAP DNs, Kerberos principals, and (in folder mode) system identity "
             "from the original. Exit 3 if leaks found. Implies --report: every "
             "finding is in the JSON report (not with --no-mappings or "
             "encrypted mappings).")
    parser.add_argument("--verify-output", metavar="PATH", default=None,
        help="Scrub nothing: check an already scrubbed folder or archive, of this "
             "tool or another one, against --mappings (the mapping a run of this "
             "tool saved for the same original). An original folder given as input "
             "adds the system identity check. Exit 3 if leaks found.")
    parser.add_argument("--verify-mapping-only", action="store_true",
        help="With --verify-output: only look for the mapping's real values. The "
             "address allowlists and pattern checks expect this tool's own "
             "pseudonyms and would report another tool's.")
    parser.add_argument("--jobs", "-j", metavar="N", default="1",
        help="Scrub files across N worker processes (use 'auto' for all CPUs). "
             "Default 1 (serial). Parallel mode uses deterministic hash-based "
             "fake values, so obfuscated values differ from serial mode but stay "
             "consistent across the archive.")
    parser.add_argument("--profile", action="store_true",
        help="Measure and print where scrub time is spent (per-scrubber totals, "
             "throughput, and the slowest files). Use to find bottlenecks.")
    parser.add_argument("--stream", action="store_true",
        help="Streaming stdin mode: buffer the first 500 lines to build entity maps, "
             "then scrub and flush each subsequent line immediately. "
             "Use for live pipes such as: journalctl -f | supportutils-scrub --stream. "
             "Hostnames, domains, users and SIDs first seen after the bootstrap "
             "window are not learned; declare them with --hostname/--domain/--username.")
    parser.add_argument("--preload", action="store_true",
        help="Learn names (hostnames, domains, users, serials, SIDs) from EVERY "
             "input, write the mapping (in place with --mappings), and scrub "
             "nothing. Run it over all captures of a case first, so each "
             "per-capture scrub starts with the complete name set.")
    parser.add_argument("--unpacked", action="store_true",
        help="Leave the scrubbed output fully unpacked: archives are not repacked "
             "into a _scrubbed.txz (the _scrubbed/ folder is the output) and "
             "compressed files (.gz/.xz/.bz2) are written back plain.")

    return parser.parse_args()


def main():
    env_opts = os.environ.get('SUPPORTUTILS_SCRUB_OPTS', '')
    if env_opts:
        try:
            sys.argv[1:1] = shlex.split(env_opts)
        except ValueError:
            print('[!] Warning: could not parse SUPPORTUTILS_SCRUB_OPTS', file=sys.stderr)

    args = parse_args()

    if args.report_file:
        args.report = True
    if str(args.jobs).lower() == 'auto':
        args.jobs = os.cpu_count() or 1
    else:
        try:
            args.jobs = max(1, int(args.jobs))
        except (TypeError, ValueError):
            print("[!] --jobs must be an integer or 'auto'; using 1.", file=sys.stderr)
            args.jobs = 1

    if not args.decrypt_mappings and len(args.supportconfig_path) == 1 \
            and args.supportconfig_path[0].endswith('.json.enc'):
        args.decrypt_mappings = args.supportconfig_path[0]

    if args.decrypt_mappings:
        import getpass
        enc_file = args.decrypt_mappings
        try:
            from cryptography.fernet import Fernet
        except ImportError:
            print("[!] Package 'cryptography' is required. Install with: pip install cryptography", file=sys.stderr)
            sys.exit(1)
        import base64, hashlib
        passphrase = getpass.getpass(f"Passphrase for {enc_file}: ").encode('utf-8')
        try:
            key = base64.urlsafe_b64encode(
                hashlib.scrypt(passphrase, salt=b'supportutils-scrub-v1',
                               n=16384, r=8, p=1, dklen=32)
            )
            with open(enc_file, 'rb') as f:
                data = json.loads(Fernet(key).decrypt(f.read()))
            print(json.dumps(data, indent=2))
        except Exception:
            print("[!] Decryption failed. Wrong passphrase or corrupted file.", file=sys.stderr)
            sys.exit(1)
        return

    verbose_flag = args.verbose
    logger = SupportutilsScrubLogger(log_level="verbose" if verbose_flag else "normal")

    if args.config and not os.path.isfile(args.config):
        print(f"[!] Configuration file not found: {args.config}", file=sys.stderr)
        sys.exit(2)
    _early_config_reader = ConfigReader(DEFAULT_CONFIG_PATH)
    _early_config = _early_config_reader.read_config(args.config)
    args.secure_tmp       = args.secure_tmp       or _early_config.secure_tmp
    args.encrypt_mappings = args.encrypt_mappings or _early_config.encrypt_mappings
    args._preloaded_config = _early_config
    if args.encrypt_mappings and args.no_mappings:
        print("[!] --encrypt-mappings and --no-mappings are mutually exclusive.", file=sys.stderr)
        sys.exit(1)

    # preload rewrites --mappings in place: an encrypted one stays encrypted
    if args.preload and args.mappings and args.mappings.endswith('.enc'):
        args.encrypt_mappings = True

    # the screen shows 20 findings; the report has all of them. It holds the
    # values it found in plain text, so with no mapping or an encrypted one
    # it is written only when asked for.
    if args.verify and not args.no_mappings and not args.encrypt_mappings:
        args.report = True

    if args.encrypt_mappings and not args.no_mappings:
        # checked before any scrubbing: finding out after the run would
        # leave only a choice between no mapping and a plaintext one
        try:
            import cryptography.fernet  # noqa: F401
        except ImportError:
            print("[!] --encrypt-mappings needs the Python 'cryptography' package.\n"
                  "    Install it (zypper in python3-cryptography, or pip install "
                  "cryptography) or drop the option.", file=sys.stderr)
            sys.exit(2)
        try:
            args._enc_passphrase = get_encryption_passphrase()
        except RuntimeError as e:
            print(f"[!] {e}", file=sys.stderr)
            sys.exit(1)
    else:
        args._enc_passphrase = None

    paths = args.supportconfig_path

    if args.verify_output:
        from supportutils_scrub.modes.check import run_check_mode
        run_check_mode(args, logger)
        return

    if getattr(args, 'preload', False):
        if not paths:
            print("[!] --preload needs at least one input", file=sys.stderr)
            sys.exit(2)
        from supportutils_scrub.modes.preload import run_preload_mode
        run_preload_mode(args, logger)
        return

    # ahead of the stdin test: from cron or a script stdin is not a tty, and
    # a pcap-only run must not turn into an empty stdin scrub
    if args.rewrite_pcap and not paths:
        if not args.mappings or not args.pcap_in:
            print("[!] For --rewrite-pcap without a supportconfig, provide --mappings and --pcap-in", file=sys.stderr)
            sys.exit(2)
        if not getattr(args, 'quiet', False):
            print_header()
        mappings = load_mappings_file(args.mappings)
        try:
            rewrite_pcaps_with_tcprewrite(
                mappings, args.pcap_in, args.pcap_out_dir or '.',
                tcprewrite=args.tcprewrite_path,
                print_cmd=args.print_tcprewrite,
                logger=logger,
            )
        except PcapRewriteError as e:
            print(f"[!] {e}", file=sys.stderr)
            sys.exit(2)
        print_footer()
        return

    is_stdin = (len(paths) == 0 and not sys.stdin.isatty()) \
               or (len(paths) == 1 and paths[0] == '-')
    # a capture among the inputs is rewritten by archive mode with the run's
    # mapping, whatever else is given and in whatever order
    has_pcap = any(os.path.isfile(p) and is_pcap(p) for p in paths)
    is_folder = not has_pcap and len(paths) >= 1 and all(os.path.isdir(p) for p in paths)
    is_file = (not has_pcap and len(paths) == 1
               and os.path.isfile(paths[0])
               and not is_archive_path(paths[0]))

    if args.rewrite_pcap and (is_stdin or is_file or is_folder):
        print("[!] --rewrite-pcap is not supported with stdin, a folder or a single "
              "plain file. Scrub first, then run: --rewrite-pcap --mappings MAP "
              "--pcap-in PCAP...", file=sys.stderr)
        sys.exit(2)

    if is_stdin:
        from supportutils_scrub.modes.stdin import run_stdin_mode
        print_header(file=sys.stderr)
        run_stdin_mode(args, logger)
        print_footer(file=sys.stderr)
        return

    if is_file:
        from supportutils_scrub.modes.file import run_file_mode
        if not getattr(args, 'quiet', False):
            print_header()
        run_file_mode(args, logger)
        print_footer()
        return

    if is_folder:
        from supportutils_scrub.modes.folder import run_folder_mode
        if not getattr(args, 'quiet', False):
            print_header()
        run_folder_mode(args, logger)
        print_footer(file=sys.stderr if getattr(args, 'quiet', False) else None)
        return

    if not getattr(args, 'quiet', False):
        print_header()

    if not paths:
        print("[!] No input specified. Provide a .txz/.tgz archive, folder, plain file, or '-' for stdin.", file=sys.stderr)
        sys.exit(2)

    from supportutils_scrub.modes.archive import run_archive_mode
    run_archive_mode(paths, args, logger)

    print_footer()
