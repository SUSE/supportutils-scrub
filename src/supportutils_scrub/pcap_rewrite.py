# pcap_rewrite.py

import ipaddress
import shutil
import subprocess
import os

from supportutils_scrub.extractor import remove_unfinished, unfinished
from supportutils_scrub.pipeline import free_name
from supportutils_scrub.processor import scrubbed_output_name


class PcapRewriteError(RuntimeError):
    pass


def _only_ipv4_pairs(subnet_dict):
    """Return [(src_cidr, dst_cidr), ...] for valid IPv4 CIDR pairs only."""
    pairs = []
    if not subnet_dict:
        return pairs
    for src, dst in subnet_dict.items():
        try:
            s = ipaddress.ip_network(src, strict=False)
            d = ipaddress.ip_network(dst, strict=False)
            if s.version == 4 and d.version == 4 and s.prefixlen == d.prefixlen:
                pairs.append((str(s), str(d)))
        except Exception:
            continue
    return pairs

def _host_pairs(ip_map, subnet_pairs):
    """/32 pairs for addresses the scrub mapped one by one (outside every
    learned subnet), which the subnet rules alone would leave real."""
    nets = [ipaddress.ip_network(s) for s, _ in subnet_pairs]
    pairs = []
    for src, dst in (ip_map or {}).items():
        try:
            s = ipaddress.ip_address(src)
            d = ipaddress.ip_address(dst)
        except ValueError:
            continue
        if s.version != 4 or d.version != 4 or s == d or any(s in n for n in nets):
            continue
        pairs.append((f"{s}/32", f"{d}/32"))
    return pairs

def _sort_most_specific_first(pairs):
    def keyfn(item):
        net = ipaddress.ip_network(item[0], strict=False)
        return (net.prefixlen, item[0], item[1])
    return sorted(pairs, key=keyfn, reverse=True)

def _rules_table_lines(pairs):
    """Build aligned lines 'SRC -> DST' for printing."""
    if not pairs:
        return []
    left_w = max(len(a) for a, _ in pairs)
    lines = []
    for a, b in pairs:
        lines.append(f"  {a.ljust(left_w)}  ->  {b}")
    return lines

def _compose_ipmap_arg(pairs):
    """Return 'a:b,c:d,...' string for --srcipmap/--dstipmap."""
    return ",".join([f"{a}:{b}" for a, b in pairs])

def _dest_paths(out_dir, fin, taken=()):
    base = os.path.basename(fin)
    if not os.path.splitext(base)[1]:
        base += ".pcap"
    taken = {os.path.abspath(path) for path in taken}
    base = free_name(base, lambda n: os.path.abspath(os.path.join(out_dir, scrubbed_output_name(n))) in taken)
    fout = os.path.join(out_dir, scrubbed_output_name(base))
    tmp  = f"{fout}.tmp"
    return tmp, fout

def rewrite_pcaps_with_tcprewrite(mappings, pcap_inputs, out_dir, *, tcprewrite="tcprewrite", print_cmd=False, logger=None,
                                  output=None):
    """Rewrite PCAPs using IPv4 subnet mappings (most-specific first).
    output: where a single one goes."""
    os.makedirs(out_dir, exist_ok=True)

    v4_pairs = _only_ipv4_pairs(mappings.get("subnet") or {})
    v4_pairs += _host_pairs(mappings.get("ip"), v4_pairs)
    v4_rules = _sort_most_specific_first(v4_pairs)

    print("\n[INFO] Using --rewrite-pcap: original pcaps will remain untouched;")
    print("       rewritten copies are saved with suffix _scrubbed.pcap in the chosen output directory.\n")

    print("=== PCAP rewrite mode (IPv4 only) ===")
    print(f"- Input files      : {', '.join(os.path.basename(x) for x in pcap_inputs)}")
    print(f"- Output directory : {os.path.abspath(out_dir)}")
    print(f"- IPv4 rules found : {len(v4_rules)}\n")

    # tcprewrite has no MAC or IPv6 map we drive here: say so loudly rather
    # than hand back a capture that looks scrubbed
    for kind, label in (("mac", "MAC addresses"), ("ipv6", "IPv6 addresses")):
        left = len(mappings.get(kind) or {})
        if left:
            print(f"[!] WARNING: {left} {label} from the mapping are NOT rewritten "
                  f"in the pcap; they stay real in the output.")

    if not v4_rules:
        raise PcapRewriteError("no IPv4 address in the mapping, so no capture was written")

    print("IPv4 subnet rewrite rules (most-specific first):")
    for line in _rules_table_lines(v4_rules):
        print(line)
    print()

    ipmap = _compose_ipmap_arg(v4_rules)

    done = []
    for fin in pcap_inputs:
        fout = output or _dest_paths(out_dir, fin, done)[1]
        tmp = f"{fout}.{os.getpid()}.tmp"           # of this run alone
        done.append(fout)

        if print_cmd:
            print("tcprewrite command:")
            print(f"  {tcprewrite} \\")
            print(f"    --srcipmap={ipmap} \\")
            print(f"    --dstipmap={ipmap} \\")
            print(f"    -i {fin} \\")
            print(f"    -o {tmp}\n")

        cmd = [
            tcprewrite,
            f"--srcipmap={ipmap}",
            f"--dstipmap={ipmap}",
            "-i", fin,
            "-o", tmp,
        ]

        unfinished.add(tmp)
        try:
            subprocess.run(cmd, check=True)
            os.replace(tmp, fout)
        except (subprocess.CalledProcessError, OSError) as e:
            if isinstance(e, FileNotFoundError):
                raise PcapRewriteError(f"tcprewrite not found ({tcprewrite}): install "
                                       f"tcpreplay or use --tcprewrite-path") from e
            raise PcapRewriteError(f"tcprewrite failed on {fin}: {e}") from e
        finally:
            remove_unfinished(tmp)
        try:
            shutil.copystat(fin, fout)
            os.chmod(fout, 0o644)
        except Exception:
            pass

        print(f"[✓] Rewrote pcap file:: {fout}\n")
