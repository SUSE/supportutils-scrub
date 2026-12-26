"""--verify-output: check an already scrubbed tree or archive, scrub nothing.

The output of any run, of this tool or of another one, is checked against a
mapping: every real value the mapping holds must be gone from it. For the
output of another tool the mapping is the one a run of this tool on the same
original saved; that mapping is the list of what a scrub of that original
has to remove, whoever did the scrubbing.
"""

import os
import sys
from collections import Counter
from datetime import datetime

from supportutils_scrub.audit import load_mappings_file, write_report
from supportutils_scrub.main import SCRIPT_VERSION, EXIT_ERROR, EXIT_OK, EXIT_VERIFY_FAIL, EXIT_WARNING
from supportutils_scrub.pipeline import dataset_paths, with_readers
from supportutils_scrub.processor import append_scrubbed
from supportutils_scrub.unlisted import CATEGORIES
from supportutils_scrub.verify import verify_scrubbed_folder


def summarise(findings):
    """[(category, findings, occurrences, distinct values, files)], most first."""
    rows = {}
    for f in findings:
        r = rows.setdefault(str(f['category']), [0, 0, set(), set()])
        r[0] += 1
        r[1] += f.get('count', 1)
        r[2].add(f['value'])
        r[3].add(f['file'])
    return sorted(((c, r[0], r[1], len(r[2]), len(r[3])) for c, r in rows.items()),
                  key=lambda row: -row[2])


# the hint after the first findings: is there a report with all of them
MORE = {True: 'the report has all of them', False: '--report-file writes them all'}


def print_findings(findings, title, out=None, first=20, more='the report has all of them'):
    """The title, the findings per category, then the first few values: each
    once, and a category with few of them is not lost behind a long one."""
    out = out or sys.stdout
    print(title, file=out)
    print(f"    {'category':<34}{'findings':>10}{'occurrences':>13}{'values':>8}{'files':>7}",
          file=out)
    for category, n, occ, values, files in summarise(findings):
        print(f"    {category:<34}{n:>10}{occ:>13}{values:>8}{files:>7}", file=out)
    rows = {}
    for f in findings:
        row = rows.setdefault((str(f['category']), f['value']), [0, f"{f['file']}:{f['line']}"])
        row[0] += f.get('count', 1)
    # the categories take turns for a place in the list
    size, listed = Counter(), []
    for row in rows.items():
        size[row[0][0]] += 1
        listed.append((size[row[0][0]], row))
    shown = [row for _turn, row in sorted(listed, key=lambda r: r[0])[:first]]
    for (category, value), (n, place) in sorted(shown, key=lambda r: (size[r[0][0]], r[0][0])):
        print(f"    {n:>6}x  [{category}]  {value!r}  {place}", file=out)
    if first and len(listed) > first:
        print(f"    ... and {len(listed) - first} more values: {more}", file=out)
    if any(category in CATEGORIES for category in size):
        print("    This run did not know what is listed as 'unlisted'. If one is confidential, "
              "scrub the\n    original again and give it with --hostname, --domain, --username "
              "or --keywords.", file=out)


def show_verify(findings, args, name='', out=None):
    """What --verify says at the end of a scrub."""
    if findings:
        print_findings(findings, f"[!] VERIFY:{name} {len(findings)} potential leak(s) found "
                                 "in scrubbed output:",
                       out=out, more=MORE[bool(getattr(args, 'report', False))])
    else:
        print(f"[\u2713] VERIFY:{name} No sensitive data found in scrubbed output.",
              file=out or sys.stdout)


def verify_exit(findings):
    """A name or password the run did not know may be an ordinary word, so these alone
    are a warning: supportconfig deletes what fails to verify."""
    if not findings:
        return EXIT_OK
    return EXIT_WARNING if all(f['category'] in CATEGORIES for f in findings) else EXIT_VERIFY_FAIL


def run_check_mode(args, logger):
    target = args.verify_output.rstrip('/')
    if not os.path.exists(target):
        print(f"[!] --verify-output: no such file or directory: {target}", file=sys.stderr)
        sys.exit(EXIT_ERROR)
    if not args.mappings:
        print("[!] --verify-output needs --mappings: the mapping a run of this tool "
              "saved for the same original.", file=sys.stderr)
        sys.exit(EXIT_ERROR)
    originals = args.supportconfig_path
    if len(originals) > 1 or any(not os.path.isdir(p) or append_scrubbed(p.rstrip('/')) == p.rstrip('/')
                                 for p in originals):
        print("[!] --verify-output checks one output, and takes the folder of its original at most, not: "
              + ' '.join(originals), file=sys.stderr)
        sys.exit(EXIT_ERROR)
    mappings = load_mappings_file(args.mappings)
    mapping_only = getattr(args, 'verify_mapping_only', False)
    findings = with_readers(args, lambda jobs: verify_scrubbed_folder(
        target, mappings, original_folder=originals[0] if originals else None,
        config=args._preloaded_config,
        check_allowlist=not mapping_only, check_patterns=not mapping_only,
        check_identity=bool(originals), jobs=jobs))

    out = sys.stdout
    if not findings:
        print(f"[\u2713] VERIFY: no sensitive data found in {target}", file=out)
    else:
        print_findings(findings, f"[!] VERIFY: {len(findings)} finding(s) in {target}", out=out,
                       first=0 if getattr(args, 'quiet', False) else 20,
                       more='--report-file writes them all')
    code = verify_exit(findings)
    if args.report:
        report_path = args.report_file or dataset_paths(
            args._preloaded_config.dataset_dir, datetime.now().strftime("%Y%m%d_%H%M%S"), report=True)[2]
        if write_report(report_path, [{'input': os.path.abspath(target)}], SCRIPT_VERSION,
                        verify_findings=findings):
            print(f"    Report: {report_path}", file=out)
        else:
            code = max(code, EXIT_WARNING)
    if code:
        sys.exit(code)
