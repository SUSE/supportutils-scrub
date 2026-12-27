"""Addresses in the kernel's /proc/net tables, written as hex digits.

proc.txt carries /proc/net/tcp, route, if_inet6 and the rest with every
address as hex: 203.0.113.10 is 0A7100CB on a little-endian machine and
CB00710A on s390x, 2001:db8::1 is B80D0120000000000000000001000000 in tcp6
and 20010db8000000000000000000000001 in if_inet6. The dotted and colon
patterns never saw those, so they survived every scrub. Each address now gets
the decision and the fake its text form gets, written back in the same width,
case and byte order; nothing else in a row changes.

Rows below follow the kernel's seq_printf formats (net/ipv4/tcp_ipv4.c,
udp.c, raw.c, ping.c, fib_trie.c; net/ipv6/datagram.c, tcp_ipv6.c, ip6_fib.c,
addrconf.c, mcast.c, anycast.c). Addresses are documentation ranges only.
"""

import ipaddress
import logging
import json
import os

import pytest

from supportutils_scrub import parallel
from supportutils_scrub.ip_scrubber import _PROC_V4_HINTS, proc_spans
from supportutils_scrub.ipv6_scrubber import _PROC_V6_HINTS
from supportutils_scrub.modes import folder as folder_mode
from supportutils_scrub.pipeline import build_chain, capture_byte_order
from supportutils_scrub.processor import FileProcessor
from supportutils_scrub.scrub_config import ScrubConfig
from supportutils_scrub.verify import verify_scrubbed_folder

from test_fastsub import takes_linear_time
from test_known_secrets import scrubbed
from test_parallel_scheduling import _Inline


class _Logger:
    def info(self, msg): pass
    def warning(self, msg): pass
    def error(self, msg): pass


SOCK_HEAD = ("  sl  local_address rem_address   st tx_queue rx_queue tr "
             "tm->when retrnsmt   uid  timeout inode")
ROUTE_HEAD = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT"
UNAME_S390X = ("Linux node1 6.4.0-150600.23.25-default #1 SMP PREEMPT_DYNAMIC "
               "Wed Oct 30 06:03:14 UTC 2024 (a1b2c3d) s390x s390x s390x GNU/Linux")
UNAME_X86 = UNAME_S390X.replace("s390x", "x86_64")
MAPPED_LE = "0000000000000000FFFF0000"

# table -> (rows, [(token as written, real address, form)]). Every byte of the
# rows outside the listed tokens must come back unchanged.
TABLES = {
    "tcp": ("   0: 0A7100CB:0016 637100CB:D431 01 00000000:00000000 02:000A7F2B "
            "00000000     0        0 10037 2 0000000000000000 20 4 30 10 -1\n"
            "   1: 0100007F:0019 00000000:0000 0A 00000000:00000000 00:00000000 "
            "00000000     0        0 10038 1 0000000000000000 100 0 0 10 0",
            [("0A7100CB", "203.0.113.10", "v4"), ("637100CB", "203.0.113.99", "v4")]),
    "udp": ("  512: 0A7100CB:007B 00000000:0000 07 00000000:00000000 00:00000000 "
            "00000000     0        0 21012 2 0000000000000000 0",
            [("0A7100CB", "203.0.113.10", "v4")]),
    "udplite": ("  513: 637100CB:1F90 0A7100CB:1F91 01 00000000:00000000 00:00000000 "
                "00000000     0        0 21013 2 0000000000000000 0",
                [("637100CB", "203.0.113.99", "v4"), ("0A7100CB", "203.0.113.10", "v4")]),
    "raw": ("   1: 0A7100CB:0001 00000000:0000 07 00000000:00000000 00:00000000 "
            "00000000     0        0 31220 2 0000000000000000 0",
            [("0A7100CB", "203.0.113.10", "v4")]),
    "icmp": ("   70: 0A7100CB:0007 637100CB:0000 07 00000000:00000000 00:00000000 "
             "00000000  1000        0 41222 2 0000000000000000 0",
             [("0A7100CB", "203.0.113.10", "v4"), ("637100CB", "203.0.113.99", "v4")]),
    # the Mask column (00FFFFFF, 00000000) is never touched
    "route": ("eth0\t007100CB\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"
              "eth0\t00000000\t017100CB\t0003\t0\t0\t100\t00000000\t0\t0\t0",
              [("007100CB", "203.0.113.0", "v4"), ("017100CB", "203.0.113.1", "v4")]),
    "tcp6": ("   0: B80D0120000077000000000010000000:0016 "
             "B80D0120000077000000000099000000:C001 01 00000000:00000000 "
             "02:00000A7F 00000000     0        0 50211 2 0000000000000000 20 4 31 10 -1\n"
             "   1: 0000000000000000FFFF00000A7100CB:0050 "
             "00000000000000000000000001000000:0000 0A 00000000:00000000 00:00000000 "
             "00000000     0        0 50212 1 0000000000000000 100 0 0 10 0",
             [("B80D0120000077000000000010000000", "2001:db8:77::10", "v6"),
              ("B80D0120000077000000000099000000", "2001:db8:77::99", "v6"),
              (MAPPED_LE + "0A7100CB", "203.0.113.10", "mapped")]),
    "udp6": ("  700: B80D0120000077000000000010000000:0223 "
             "00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 "
             "00000000     0        0 50300 2 0000000000000000 0",
             [("B80D0120000077000000000010000000", "2001:db8:77::10", "v6")]),
    "udplite6": ("  701: B80D0120000077000000000099000000:1F90 "
                 "B80D0120000077000000000010000000:1F91 01 00000000:00000000 00:00000000 "
                 "00000000     0        0 50301 2 0000000000000000 0",
                 [("B80D0120000077000000000099000000", "2001:db8:77::99", "v6"),
                  ("B80D0120000077000000000010000000", "2001:db8:77::10", "v6")]),
    "raw6": ("   58: B80D0120000077000000000010000000:003A "
             "00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 "
             "00000000     0        0 50302 2 0000000000000000 0",
             [("B80D0120000077000000000010000000", "2001:db8:77::10", "v6")]),
    "icmp6": ("   58: B80D0120000077000000000010000000:0000 "
              "B80D0120000077000000000099000000:0000 07 00000000:00000000 00:00000000 "
              "00000000  1000        0 50303 2 0000000000000000 0",
              [("B80D0120000077000000000010000000", "2001:db8:77::10", "v6"),
               ("B80D0120000077000000000099000000", "2001:db8:77::99", "v6")]),
    "ipv6_route": ("20010db8007700000000000000000000 40 00000000000000000000000000000000 00 "
                   "00000000000000000000000000000000 00000100 00000001 00000000 00000001     eth0\n"
                   "00000000000000000000000000000000 00 00000000000000000000000000000000 00 "
                   "20010db8007700000000000000000001 00000400 00000001 00000000 00000003     eth0\n"
                   "ff000000000000000000000000000000 08 00000000000000000000000000000000 00 "
                   "00000000000000000000000000000000 00000100 00000002 00000000 00000001     eth0",
                   [("20010db8007700000000000000000000", "2001:db8:77::", "net"),
                    ("20010db8007700000000000000000001", "2001:db8:77::1", "net")]),
    "if_inet6": ("20010db8007700000000000000000010 02 40 00 80     eth0\n"
                 "00000000000000000000000000000001 01 80 10 80       lo",
                 [("20010db8007700000000000000000010", "2001:db8:77::10", "net")]),
    # real igmp6 rows hold only multicast groups (left); the unicast row is
    # the row shape, so the table is proven to be read
    "igmp6": ("2    eth0            ff020000000000000000000000000001     1 0000000C 0\n"
              "2    eth0            20010db8007700000000000000000010     1 00000004 0",
              [("20010db8007700000000000000000010", "2001:db8:77::10", "net")]),
    "anycast6": ("2    eth0            20010db8007700000000000000000000     1",
                 [("20010db8007700000000000000000000", "2001:db8:77::", "net")]),
}


def _swap(b):
    return b"".join(b[i:i + 4][::-1] for i in range(0, len(b), 4))


def _enc(addr, form, little=True):
    """addr as the table writes it (independent of the code under test)."""
    if form == "mapped":
        return (MAPPED_LE if little else "00000000000000000000FFFF") + _enc(addr, "v4", little)
    b = ipaddress.ip_address(addr).packed
    if form == "net":
        return b.hex()
    if form == "be4":                          # through ntohl: never swapped
        return b.hex().upper()
    return (_swap(b) if little else b).hex().upper()


def _section(table, rows):
    head = ROUTE_HEAD if table == "route" else SOCK_HEAD
    if table in ("ipv6_route", "if_inet6", "igmp6", "anycast6"):
        head = None
    head = MORE_HEADS.get(table, head)
    return ("#==[ Configuration File ]===========================#\n"
            f"# /proc/net/{table}\n" + (head + "\n" if head else "") + rows + "\n")


def _chain(cfg=None):
    cfg = cfg or ScrubConfig()
    return FileProcessor(cfg, build_chain({}, cfg))


def _scrub(text, fp=None, name="proc.txt"):
    fp = fp or _chain()
    return fp._scrub_content(text, name, _Logger()), fp


LINK_LOCAL = "fe80000000000000505400fffe123456"


def _link_local_fake(fp):
    fake = ipaddress.IPv6Address(_fake(fp, "fe80::5054:ff:fe12:3456"))
    assert fake in ipaddress.IPv6Network("fe80::/64")
    return fake.packed.hex()


def _fake(fp, addr):
    m = fp["ip"].mapping if "." in addr else fp["ipv6"].mapping
    return m[addr]


def _expected(text, tokens, fp, little=True):
    for tok, real, form in tokens:
        text = text.replace(tok, _enc(_fake(fp, real), form, little))
    return text


@pytest.mark.parametrize("end", ["\n", "\r\n"])
@pytest.mark.parametrize("table", sorted(TABLES))
def test_each_table_gets_the_fake_in_its_own_form(table, end):
    rows, tokens = TABLES[table]
    text = _section(table, rows).replace("\n", end)
    out, fp = _scrub(text)
    want = _expected(text, tokens, fp)
    assert want != text
    assert out == want
    for tok, _real, _form in tokens:
        assert tok not in out


def test_an_address_only_in_hex_is_in_the_mapping_serial_and_parallel(tmp_path, monkeypatch):
    text = _section("tcp", TABLES["tcp"][0])
    out, fp = _scrub(text)
    assert "203.0.113.10" in fp["ip"].mapping

    p = tmp_path / "proc.txt"
    p.write_text(text)
    (tmp_path / "other.txt").write_text("nothing here\n")
    monkeypatch.setattr(parallel, "ProcessPoolExecutor", _Inline)
    merged, _hits, _t = parallel.scrub_in_parallel(
        [str(p), str(tmp_path / "other.txt")], {}, ScrubConfig(), 2,
        logging.getLogger("t"))
    # discover() yields it, so the parent allocates it in file order: the
    # same fake the serial path gives
    assert merged["ip"]["203.0.113.10"] == fp["ip"].mapping["203.0.113.10"]
    assert p.read_text().endswith(out)


def _tree_dotted_and_hex(tmp_path):
    (tmp_path / "messages.txt").write_text(
        "node1 sshd[1]: from 203.0.113.10 port 22 and 2001:db8:77::10\n")
    (tmp_path / "proc.txt").write_text(_section("tcp", TABLES["tcp"][0])
                                       + _section("tcp6", TABLES["tcp6"][0]))
    return [str(tmp_path / "messages.txt"), str(tmp_path / "proc.txt")]


def _hex_back(text, form, little=True):
    """The addresses the first tcp / tcp6 row of text now holds."""
    for line in text.splitlines():
        if line.startswith("   0: "):
            tok = line.split()[1].split(":")[0]
            if len(tok) == 8 and form == "v4":
                return str(ipaddress.IPv4Address(_swap(bytes.fromhex(tok)) if little
                                                 else bytes.fromhex(tok)))
            if len(tok) == 32 and form == "v6":
                return str(ipaddress.IPv6Address(_swap(bytes.fromhex(tok))))


@pytest.mark.parametrize("jobs", [1, 2])
def test_dotted_in_one_file_and_hex_in_another_get_one_fake(tmp_path, monkeypatch, jobs):
    files = _tree_dotted_and_hex(tmp_path)
    if jobs == 1:
        fp = _chain()
        for f in files:
            assert fp.process_file(f, _Logger(), False)
        v4, v6 = fp["ip"].mapping["203.0.113.10"], fp["ipv6"].mapping["2001:db8:77::10"]
    else:
        monkeypatch.setattr(parallel, "ProcessPoolExecutor", _Inline)
        merged, _h, _t = parallel.scrub_in_parallel(files, {}, ScrubConfig(), jobs,
                                                    logging.getLogger("t"))
        v4, v6 = merged["ip"]["203.0.113.10"], merged["ipv6"]["2001:db8:77::10"]
    msgs = open(files[0]).read()
    proc = open(files[1]).read()
    assert v4 in msgs and v6 in msgs
    assert _hex_back(proc, "v4") == v4
    assert _hex_back(proc, "v6") == v6
    assert "0A7100CB" not in proc and "B80D0120000077000000000010000000" not in proc


def test_a_standalone_proc_net_file_another_collector_copied():
    for table in ("tcp", "route", "tcp6", "if_inet6"):
        rows, tokens = TABLES[table]
        text = (ROUTE_HEAD if table == "route" else SOCK_HEAD) + "\n" + rows + "\n"
        if table == "if_inet6":
            text = rows + "\n"                     # the file starts on a row
        out, fp = _scrub(text, name=table)
        assert out == _expected(text, tokens, fp) != text


def test_rows_split_from_their_header_across_chunks(tmp_path, monkeypatch):
    filler = "".join(f"node1 app[{i}]: worker {i} talked to 192.0.2.{i % 250}\n"
                     for i in range(400))
    section = _section("tcp", TABLES["tcp"][0])
    head, rows = section.split(SOCK_HEAD + "\n")
    p = tmp_path / "proc.txt"
    p.write_text(filler + head + SOCK_HEAD + "\n" + rows + filler)
    cut = len((filler + head + SOCK_HEAD + "\n").encode())
    size = p.stat().st_size
    monkeypatch.setattr(parallel, "ProcessPoolExecutor", _Inline)
    monkeypatch.setattr(parallel, "_CHUNK_THRESHOLD", 1024)
    # the second chunk starts ON a row, with its header in the first one
    monkeypatch.setattr(parallel, "_chunk_bounds", lambda path, jobs: [(0, cut), (cut, size)])
    _Inline.submitted.clear()
    merged, _h, _t = parallel.scrub_in_parallel([str(p)], {}, ScrubConfig(), 2,
                                                logging.getLogger("t"))
    assert _Inline.submitted.count("_scrub_chunk") == 2
    body = p.read_text()
    fake = merged["ip"]["203.0.113.10"]
    assert "0A7100CB" not in body and "637100CB" not in body
    assert _enc(fake, "v4") + ":0016" in body


def test_capture_byte_order_comes_from_the_uname_line(tmp_path):
    def env(name, line):
        d = tmp_path / name
        d.mkdir()
        (d / "basic-environment.txt").write_text(f"#==[ Command ]===#\n# /bin/uname -a\n{line}\n")
        return str(d / "basic-environment.txt")
    big, little = env("a", UNAME_S390X), env("b", UNAME_X86)
    other = env("c", UNAME_X86.replace("x86_64", "mips"))
    assert capture_byte_order([big]) == "big"
    assert capture_byte_order([little, str(tmp_path / "proc.txt")]) == "little"
    assert capture_byte_order([big, little]) is None        # disagree: rows decide
    assert capture_byte_order([other]) is None
    assert capture_byte_order([]) is None


BE_ROWS = ("   0: CB00710A:0016 CB007163:D431 01 00000000:00000000 02:000A7F2B "
           "00000000     0        0 10037 2 0000000000000000 20 4 30 10 -1")


def test_big_endian_rows_with_the_capture_saying_s390x():
    cfg = ScrubConfig()
    cfg.proc_net_byte_order = "big"
    text = _section("tcp", BE_ROWS)
    out, fp = _scrub(text, _chain(cfg))
    # read little-endian this would be 10.113.0.203, private, and left
    assert "10.113.0.203" not in fp["ip"].mapping
    assert out == text.replace("CB00710A", _enc(_fake(fp, "203.0.113.10"), "v4", False)) \
                      .replace("CB007163", _enc(_fake(fp, "203.0.113.99"), "v4", False))


def test_big_endian_rows_known_from_their_own_loopback_and_mask():
    for evidence in ("   1: 7F000001:0019 00000000:0000 0A 00000000:00000000 00:00000000 "
                     "00000000     0        0 10038 1 0000000000000000 100 0 0 10 0",
                     None):
        text = _section("tcp", BE_ROWS + ("\n" + evidence if evidence else ""))
        if evidence is None:
            text += _section("route", "eth0\tCB007100\t00000000\t0001\t0\t0\t100\tFFFFFF00\t0\t0\t0")
        out, fp = _scrub(text)
        assert "203.0.113.10" in fp["ip"].mapping
        assert "CB00710A" not in out
        assert evidence or "\tFFFFFF00\t" in out           # the Mask is never touched


def _capture(tmp_path, uname, proc_rows):
    d = tmp_path / "capture"
    d.mkdir()
    (d / "basic-environment.txt").write_text(f"#==[ Command ]===#\n# /bin/uname -a\n{uname}\n")
    filler = "".join(f"node1 app[{i}]: worker {i} done\n" for i in range(300))
    (d / "proc.txt").write_text(filler + _section("tcp", proc_rows) + filler)
    return d


def _folder_args(path, tmp_path, jobs):
    from test_folder_mode_multi import _args
    return _args([path], tmp_path, jobs=jobs)


@pytest.mark.parametrize("jobs", [1, 2])
def test_s390x_capture_through_folder_mode(tmp_path, monkeypatch, jobs):
    import json
    d = _capture(tmp_path, UNAME_S390X, BE_ROWS)
    monkeypatch.setattr(parallel, "ProcessPoolExecutor", _Inline)
    monkeypatch.setattr(parallel, "_CHUNK_THRESHOLD", 1024)   # proc.txt is chunked
    monkeypatch.setattr(parallel, "_CHUNK_MIN", 2048)
    _Inline.submitted.clear()
    args = _folder_args(d, tmp_path, jobs)
    args._preloaded_config = ScrubConfig(dataset_dir=str(tmp_path / "ds"))
    folder_mode.run_folder_mode(args, _Logger())
    if jobs > 1:
        assert _Inline.submitted.count("_discover_chunk") >= 2
    body = (tmp_path / "capture_scrubbed" / "proc.txt").read_text()
    ds = tmp_path / "ds"
    m = json.load(open(ds / [f for f in os.listdir(ds) if f.endswith("_mappings.json")][0]))
    assert "CB00710A" not in body
    assert _enc(m["ip"]["203.0.113.10"], "v4", little=False) + ":0016" in body
    assert "10.113.0.203" not in m["ip"]


def test_s390x_capture_through_the_archive_tree_scrub(tmp_path, monkeypatch):
    from supportutils_scrub.modes import archive
    d = _capture(tmp_path, UNAME_S390X, BE_ROWS)
    monkeypatch.setattr(parallel, "ProcessPoolExecutor", _Inline)
    cfg = ScrubConfig(dataset_dir=str(tmp_path / "ds"))
    args = _folder_args(d, tmp_path, 2)
    mappings, _stats = archive._scrub_trees([str(d)], {}, args, cfg, None,
                                            _Logger(), False, [])
    body = (tmp_path / "capture_scrubbed" / "proc.txt").read_text()
    assert "CB00710A" not in body
    assert _enc(mappings["ip"]["203.0.113.10"], "v4", little=False) in body


def test_private_left_by_default_and_scrubbed_on_request():
    rows = ("   0: 281E140A:0016 00000000:0000 0A 00000000:00000000 00:00000000 "
            "00000000     0        0 10037 1 0000000000000000 100 0 0 10 0\n"
            "   1: 0100007F:0019 00000000:0000 0A 00000000:00000000 00:00000000 "
            "00000000     0        0 10038 1 0000000000000000 100 0 0 10 0\n"
            "   2: 00000000:006F 00000000:0000 0A 00000000:00000000 00:00000000 "
            "00000000     0        0 10039 1 0000000000000000 100 0 0 10 0\n"
            "   3: 010000E0:14E9 00000000:0000 07 00000000:00000000 00:00000000 "
            "00000000     0        0 10040 1 0000000000000000 100 0 0 10 0")
    text = (_section("udp", rows)
            + _section("route", "eth0\t001E140A\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0")
            + _section("if_inet6", "fe80000000000000505400fffe123456 02 40 20 80     eth0\n"
                                   "00000000000000000000000000000001 01 80 10 80       lo")
            + _section("igmp6", "2    eth0            ff020000000000000000000000000001     1 0000000C 0"))
    out, fp = _scrub(text)
    # 10.20.30.40, zeros, loopback, multicast stay; the link-local address holds the MAC
    assert out == text.replace(LINK_LOCAL, _link_local_fake(fp)) != text
    cfg = ScrubConfig(obfuscate_private_ip=True)
    out, fp = _scrub(text, _chain(cfg))
    assert "281E140A" not in out and "001E140A" not in out
    assert "fe80000000000000505400fffe123456" not in out
    for keep in ("0100007F:0019", "00000000:006F", "010000E0:14E9", "\t00FFFFFF\t",
                 "00000000000000000000000000000001 01 80", "ff020000000000000000000000000001"):
        assert keep in out
    # the route network and the host in it keep their offset
    assert _fake(fp, "10.20.30.0").endswith(".0")
    assert _fake(fp, "10.20.30.40") == _fake(fp, "10.20.30.0")[:-1] + "40"


def test_ipv4_mapped_in_tcp6_follows_the_ipv4_policy():
    rows = ("   1: 0000000000000000FFFF00000A7100CB:0050 0000000000000000FFFF0000281E140A:C350 "
            "01 00000000:00000000 00:00000000 00000000     0        0 50212 1 "
            "0000000000000000 100 0 0 10 0")
    out, fp = _scrub(_section("tcp6", rows))
    assert MAPPED_LE + _enc(_fake(fp, "203.0.113.10"), "v4") + ":0050" in out
    assert "0000000000000000FFFF0000281E140A:C350" in out    # private: left
    assert not fp["ipv6"].mapping                              # never an IPv6 fake


def test_a_second_scrub_tracks_the_dotted_form():
    """IPv6 fakes are recognised and left, as in the colon form. A dotted
    IPv4 fake is mapped again on a second pass (a real address can equal a
    fake, so the IPv4 scrubber never skips one); the hex form does exactly
    what the dotted form does, so the two never drift apart."""
    text = ("from 203.0.113.10\n" + _section("tcp", TABLES["tcp"][0])
            + _section("tcp6", TABLES["tcp6"][0]) + _section("if_inet6", TABLES["if_inet6"][0]))
    fp = _chain()
    once, _ = _scrub(text, fp)
    twice, _ = _scrub(once, fp)
    v4_first = _fake(fp, "203.0.113.10")
    v4_second = _fake(fp, v4_first)
    assert "from " + v4_second in twice
    assert _enc(v4_second, "v4") + ":0016" in twice
    # everything but the IPv4 fakes is the same as after the first pass
    for line_once, line_twice in zip(once.splitlines(), twice.splitlines()):
        if "B80D0120" in line_once or "20010db8" in line_once or line_once.startswith("#"):
            assert line_once == line_twice
        assert len(line_once) == len(line_twice)
    assert once.count("\n") == twice.count("\n")


@pytest.mark.parametrize("line", [
    "2026-01-01T12:00:00+00:00 node1 app[7]: session 0A7100CB opened for 637100CB:0016\n",
    "  eth0: 1234567    8901    0    0    0     0          0         0  7654321    3210    0    0    0     0       0          0\n",
    "00000a1b 00000000 00000003 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000\n",
    "0000000000000000: 00000002 00000000 00010000 0001 01 23456 /run/systemd/notify\n",
    "20010db8007700000000000000000010  /etc/machine-id\n",
    "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n",
])
def test_look_alike_lines_are_left(line):
    text = "#==[ Configuration File ]===#\n# /proc/net/softnet_stat\n" + line
    out, _fp = _scrub(text, _chain(ScrubConfig(obfuscate_private_ip=True)))
    assert out == text


def _verify(tmp_path, rows, mapping):
    d = tmp_path / "out"
    d.mkdir()
    (d / "proc.txt").write_text(rows)
    found = verify_scrubbed_folder(str(d), mapping, check_allowlist=False,
                                   check_patterns=False, check_identity=False, jobs=1)
    return {(f["category"], f["value"].upper()) for f in found}


@pytest.mark.parametrize("token,real", [
    ("0A7100CB", "203.0.113.10"),                              # little-endian
    ("CB00710A", "203.0.113.10"),                              # big-endian
    (MAPPED_LE + "0A7100CB", "203.0.113.10"),
    ("B80D0120000077000000000010000000", "2001:db8:77::10"),   # tcp6, little-endian
    ("20010db8007700000000000000000010", "2001:db8:77::10"),   # tcp6 big, if_inet6
])
def test_verify_reports_a_real_address_left_in_hex(tmp_path, token, real):
    kind = "IPv4" if "." in real else "IPv6"
    if len(token) == 8:
        rows = _section("tcp", f"   0: {token}:0016 00000000:0000 0A 00000000:00000000 "
                               "00:00000000 00000000     0        0 1 1 0000000000000000 100 0 0 10 0")
    elif token.islower():
        rows = _section("if_inet6", f"{token} 02 40 00 80     eth0")
    else:
        rows = _section("tcp6", f"   0: {token}:0016 00000000000000000000000000000000:0000 0A "
                                "00000000:00000000 00:00000000 00000000     0        0 1 1 "
                                "0000000000000000 100 0 0 10 0")
    mapping = {"ip": {"203.0.113.10": "198.16.1.10"},
               "ipv6": {"2001:db8:77::10": "2001:db8::10"}}
    assert (f"{kind} address in hex", token.upper()) in _verify(tmp_path, rows, mapping)


def test_verify_leaves_counters_and_fakes(tmp_path):
    rows = ("00000a1b 0A7100CB 00000003 00000000\n"            # softnet_stat: counters
            + _section("tcp", "   0: 0A0110C6:0016 00000000:0000 0A 00000000:00000000 "
                              "00:00000000 00000000     0        0 1 1 0000000000000000 100 0 0 10 0"))
    mapping = {"ip": {"203.0.113.10": "198.16.1.10"}}
    assert _verify(tmp_path, rows, mapping) == set()


def test_verify_leaves_a_fake_whose_hex_is_a_real_address_the_other_way_round(tmp_path):
    # 198.16.0.10 written little-endian is 0A0010C6, which is also how a
    # big-endian machine writes 10.0.16.198 (a private address the mapping
    # holds with obfuscate_private_ip): the tree is clean all the same
    rows = _section("tcp", "   0: 0A0010C6:0016 00000000:0000 0A 00000000:00000000 "
                           "00:00000000 00000000     0        0 1 1 0000000000000000 100 0 0 10 0")
    mapping = {"ip": {"203.0.113.10": "198.16.0.10", "10.0.16.198": "198.16.0.99"}}
    assert _verify(tmp_path, rows, mapping) == set()


# --- the other tables: IPVS, multicast filters and multicast routing --------
# Each row is built with the kernel's own format string (the length modifiers
# Python has no use for dropped): net/netfilter/ipvs/ip_vs_ctl.c and
# ip_vs_conn.c (through ntohl: network order on every machine), net/ipv4/
# igmp.c (ntohl, lowercase, 0x), net/ipv6/mcast.c (%pi6), net/ipv4/ipmr.c
# (a __be32 printed as is: machine order, like tcp). 233.252.0.1 is the
# documentation multicast group (RFC 5771), ff02::16 a well-known one.

MORE_HEADS = {
    "ip_vs": ("IP Virtual Server version 1.2.1 (size=4096)\n"
              "Prot LocalAddress:Port Scheduler Flags\n"
              "  -> RemoteAddress:Port Forward Weight ActiveConn InActConn"),
    "ip_vs_conn": "Pro FromIP   FPrt ToIP     TPrt DestIP   DPrt State       Expires PEName PEData",
    "ip_vs_conn_sync": "Pro FromIP   FPrt ToIP     TPrt DestIP   DPrt State       Origin Expires",
    "mcfilter": "Idx Device        MCA        SRC    INC    EXC",
    "mcfilter6": ("Idx Device                Multicast Address                   "
                  "Source Address    INC    EXC"),
    "ip_mr_vif": "Interface      BytesIn  PktsIn  BytesOut PktsOut Flags Local    Remote",
    "ip_mr_cache": "Group    Origin   Iif     Pkts    Bytes    Wrong Oifs",
}

SVC = "%s  %08X:%04X %s %s "                       # then "persistent %d %08X" or nothing
DEST = "  -> %08X:%04X      %-7s %-6d %-10d %-10d"
CONN = "%-3s %08X %04X %08X %04X %s %04X %-11s %7u%s"
CONN_SYNC = "%-3s %08X %04X %08X %04X %s %04X %-11s %-6s %7u"
CONN6, CONN_SYNC6 = CONN.replace("%08X", "%s"), CONN_SYNC.replace("%08X", "%s")  # %pI6 rows
# log text long enough that rows are found by the line hints (a short text
# is matched whole)
PAD = "".join(f"2026-01-01T12:00:{i % 60:02d}.000000+00:00 node1 app[{i}]: done\n"
              for i in range(400))
MCF = "%3d %6.6s 0x%08x 0x%08x %6u %6u"
MCF6 = "%3d %6.6s %s %s %6u %6u"
VIF = "%2d %-10s %8d %7d  %8d %7d %05X %08X %08X"
MFC = "%08X %08X %-3d"
MFC_RES = " %8u %8u %8u"
OIF = " %2d:%-3d"

MORE = {
    "ip_vs": ("\n".join([
        SVC % ("TCP", 0xCB00710A, 80, "rr", ""),
        DEST % (0xCB007114, 80, "Masq", 1, 0, 0),
        DEST % (0xCB007115, 80, "Route", 2, 3, 12),
        SVC % ("UDP", 0xCB00710B, 53, "wlc", "ops ") + "persistent %d %08X" % (300, 0xFFFFFFFF),
        DEST % (0xCB007116, 53, "Tunnel", 1, 0, 0),
        "FWM  %08X %s %s" % (1, "rr", ""),              # a firewall mark, not an address
        DEST % (0xCB007114, 0, "Local", 1, 0, 0)]),
        [("CB00710A", "203.0.113.10", "be4"), ("CB007114", "203.0.113.20", "be4"),
         ("CB007115", "203.0.113.21", "be4"), ("CB00710B", "203.0.113.11", "be4"),
         ("CB007116", "203.0.113.22", "be4")]),
    "ip_vs_conn": ("\n".join([
        CONN % ("TCP", 0xC6336405, 0xD431, 0xCB00710A, 80, "%08X" % 0xCB007114, 80,
                "ESTABLISHED", 899, ""),
        CONN % ("UDP", 0xC6336406, 53, 0xCB00710B, 53, "%08X" % 0xCB007116, 53, "UDP", 299, ""),
        CONN % ("IP", 0xC6336407, 0, 0xCB00710A, 0, "%08X" % 0xCB007115, 0, "NONE", 59,
                " sip 7e3a")]),
        [("C6336405", "198.51.100.5", "be4"), ("C6336406", "198.51.100.6", "be4"),
         ("C6336407", "198.51.100.7", "be4"), ("CB00710A", "203.0.113.10", "be4"),
         ("CB007114", "203.0.113.20", "be4"), ("CB00710B", "203.0.113.11", "be4"),
         ("CB007116", "203.0.113.22", "be4"), ("CB007115", "203.0.113.21", "be4")]),
    "ip_vs_conn_sync": ("\n".join([
        CONN_SYNC % ("TCP", 0xC6336405, 0xD431, 0xCB00710A, 80, "%08X" % 0xCB007114, 80,
                     "ESTABLISHED", "LOCAL", 899),
        CONN_SYNC % ("SCTP", 0xC6336407, 0xD433, 0xCB00710A, 80, "%08X" % 0xCB007115, 80,
                     "C-ECHOED", "SYNC", 59)]),
        [("C6336405", "198.51.100.5", "be4"), ("C6336407", "198.51.100.7", "be4"),
         ("CB00710A", "203.0.113.10", "be4"), ("CB007114", "203.0.113.20", "be4"),
         ("CB007115", "203.0.113.21", "be4")]),
    # the group (MCA) column is multicast and stays
    "mcfilter": ("\n".join([
        MCF % (2, "eth0", 0xE9FC0001, 0xCB00710A, 1, 0),
        MCF % (3, "bond0.100", 0xE9FC0001, 0xC6336405, 0, 1)]),
        [("cb00710a", "203.0.113.10", "net"), ("c6336405", "198.51.100.5", "net")]),
    "mcfilter6": (MCF6 % (2, "eth0", "ff020000000000000000000000000016",
                          "20010db8007700000000000000000010", 1, 0),
                  [("20010db8007700000000000000000010", "2001:db8:77::10", "net")]),
    # flags 08000: VIFF_STATIC, a vif added by another socket than mrouted's
    "ip_mr_vif": ("\n".join([
        VIF % (0, "eth0", 1500, 10, 3000, 20, 0, 0x0A7100CB, 0),
        VIF % (1, "tunl0", 0, 0, 0, 0, 1, 0x0A7100CB, 0x637100CB),
        VIF % (2, "eth1", 0, 0, 0, 0, 0x8000, 0x0B7100CB, 0)]),
        [("0A7100CB", "203.0.113.10", "v4"), ("637100CB", "203.0.113.99", "v4"),
         ("0B7100CB", "203.0.113.11", "v4")]),
    # the group column (233.252.0.1 little-endian) stays; (*,G) has origin 0
    "ip_mr_cache": ("\n".join([
        MFC % (0x0100FCE9, 0x0A7100CB, 0) + MFC_RES % (5, 500, 0) + OIF % (1, 1),
        MFC % (0x0100FCE9, 0x637100CB, 1) + MFC_RES % (0, 0, 0),
        MFC % (0x0100FCE9, 0, 0) + MFC_RES % (2, 200, 1) + OIF % (1, 1) + OIF % (2, 1)]),
        [("0A7100CB", "203.0.113.10", "v4"), ("637100CB", "203.0.113.99", "v4")]),
}


@pytest.mark.parametrize("end", ["\n", "\r\n"])
@pytest.mark.parametrize("stripped", [False, True])
@pytest.mark.parametrize("table", sorted(MORE))
def test_each_other_table_gets_the_fake_in_its_own_form(table, stripped, end):
    rows, tokens = MORE[table]
    if stripped:                                   # a collector that drops line-end blanks
        rows = "\n".join(line.rstrip() for line in rows.split("\n"))
    text = _section(table, rows).replace("\n", end)
    out, fp = _scrub(text)
    want = _expected(text, tokens, fp)
    assert want != text
    assert out == want
    for tok, _real, _form in tokens:
        assert tok not in out


@pytest.mark.parametrize("table", ["ip_vs", "ip_vs_conn", "ip_vs_conn_sync", "mcfilter"])
def test_network_order_tables_are_the_same_on_every_machine(table):
    rows, tokens = MORE[table]
    text = _section(table, rows)
    outs = []
    for order in ("little", "big"):
        cfg = ScrubConfig()
        cfg.proc_net_byte_order = order
        out, fp = _scrub(text, _chain(cfg))
        assert out == _expected(text, tokens, fp)
        outs.append(out)
    assert outs[0] == outs[1]


def test_multicast_routing_tables_follow_the_capture_byte_order():
    cfg = ScrubConfig()
    cfg.proc_net_byte_order = "big"
    text = (_section("ip_mr_vif", VIF % (1, "tunl0", 0, 0, 0, 0, 1, 0xCB00710A, 0xCB007163))
            + _section("ip_mr_cache", MFC % (0xE9FC0001, 0xCB00710A, 0) + MFC_RES % (5, 500, 0)))
    out, fp = _scrub(text, _chain(cfg))
    assert "10.113.0.203" not in fp["ip"].mapping
    want = text.replace("CB00710A", _enc(_fake(fp, "203.0.113.10"), "v4", False)) \
               .replace("CB007163", _enc(_fake(fp, "203.0.113.99"), "v4", False))
    assert out == want != text
    assert "E9FC0001 " in out                     # the group


def test_other_tables_keep_groups_masks_marks_and_private_hosts():
    text = (_section("ip_vs", "\n".join([
                SVC % ("TCP", 0x0A141E28, 80, "rr", "") + "persistent %d %08X" % (300, 0xFFFFFF00),
                DEST % (0x0A141E29, 80, "Masq", 1, 0, 0),
                "FWM  %08X %s %s" % (0xCB00710A, "rr", "")]))
            + _section("ip_vs_conn", CONN % ("TCP", 0x0A141E2A, 0xD431, 0x0A141E28, 80,
                                             "%08X" % 0x0A141E29, 80, "ESTABLISHED", 899, ""))
            + _section("mcfilter", MCF % (2, "eth0", 0xE9FC0001, 0x0A141E2A, 1, 0))
            + _section("mcfilter6", MCF6 % (2, "eth0", "ff020000000000000000000000000016",
                                            "fe80000000000000505400fffe123456", 1, 0))
            + _section("ip_mr_vif", VIF % (0, "eth0", 1, 1, 1, 1, 0, 0x2A1E140A, 0))
            + _section("ip_mr_cache", MFC % (0x0100FCE9, 0x2A1E140A, 0) + MFC_RES % (1, 1, 0)))
    out, fp = _scrub(text)
    assert out == text.replace(LINK_LOCAL, _link_local_fake(fp)) != text    # 10.20.30.x, groups, zeros
    out, _fp = _scrub(text, _chain(ScrubConfig(obfuscate_private_ip=True)))
    for gone in ("0A141E28:0050", "0A141E29:0050", "0A141E2A D431", "0x0a141e2a",
                 "fe80000000000000505400fffe123456", "00000 2A1E140A", "0100FCE9 2A1E140A"):
        assert gone not in out
    for keep in ("persistent 300 FFFFFF00", "FWM  CB00710A rr", "0xe9fc0001",
                 "ff020000000000000000000000000016", "\n0100FCE9 ", " 00000000\n"):
        assert keep in out


@pytest.mark.parametrize("table", ["ip_vs_conn", "mcfilter", "ip_mr_cache"])
def test_an_address_only_in_another_table_is_in_the_mapping_serial_and_parallel(
        tmp_path, monkeypatch, table):
    rows, tokens = MORE[table]
    text = _section(table, rows)
    out, fp = _scrub(text)
    real = tokens[0][1]
    assert real in fp["ip"].mapping
    p = tmp_path / "proc.txt"
    p.write_text(text)
    (tmp_path / "other.txt").write_text("nothing here\n")
    monkeypatch.setattr(parallel, "ProcessPoolExecutor", _Inline)
    merged, _hits, _t = parallel.scrub_in_parallel(
        [str(p), str(tmp_path / "other.txt")], {}, ScrubConfig(), 2, logging.getLogger("t"))
    assert merged["ip"][real] == fp["ip"].mapping[real]
    assert p.read_text().endswith(out)


def test_other_tables_as_standalone_files_without_their_header():
    for table in sorted(MORE):
        rows, tokens = MORE[table]
        text = rows + "\n"                          # the file starts on a row
        out, fp = _scrub(text, name=table)
        assert out == _expected(text, tokens, fp) != text, table


def test_ipvs_rows_of_ipv6_services_go_through_the_colon_form():
    full = "2001:0db8:0077:0000:0000:0000:0000:00%s"
    text = (_section("ip_vs", "\n".join([
                "%s  [%s]:%04X %s %s " % ("TCP", full % "10", 80, "rr", ""),
                "  -> [%s]:%04X      %-7s %-6d %-10d %-10d" % (full % "20", 80, "Masq", 1, 0, 0)]))
            # an IPv4 client of an IPv6 real server: the server is %pI6
            + _section("ip_vs_conn", CONN % ("TCP", 0xC6336405, 0xD431, 0xCB00710A, 80,
                                             full % "20", 80, "ESTABLISHED", 899, ""))
            # an IPv4 real server of an IPv6 service: %08X after two %pI6
            + _section("ip_vs_conn", CONN6 % ("TCP", full % "30", 0xD432, full % "10", 80,
                                              "%08X" % 0xCB007117, 80, "ESTABLISHED", 899, ""))
            + _section("ip_vs_conn_sync", CONN_SYNC6 % ("UDP", full % "30", 0xD433, full % "10",
                                                        53, "%08X" % 0xCB007118, 53, "UDP",
                                                        "SYNC", 299)))
    for text in (text, PAD + text + PAD):           # matched whole, and by the hints
        out, fp = _scrub(text)
        assert "2001:0db8:0077" not in out
        assert "C6336405" not in out and "CB00710A" not in out
        assert _enc(_fake(fp, "198.51.100.5"), "be4") + " D431 " in out
        assert " %s 0050 ESTABLISHED" % _enc(_fake(fp, "203.0.113.23"), "be4") in out
        assert " %s 0035 UDP" % _enc(_fake(fp, "203.0.113.24"), "be4") in out
    assert proc_spans(text, _PROC_V4_HINTS) is not None


@pytest.mark.parametrize("line", [
    "TCP  connection to 0A7100CB:0050 reset\n",
    "UDP 0A7100CB 0035 dropped by the filter\n",
    "  -> 0A7100CB:0050 sent\n",
    "Jan  1 12:00:00 node1 kernel: TCP C6336405 D431 CB00710A 0050 CB007114 0050 ESTABLISHED 899\n",
    "  2   eth0 0xe9fc0001 0xcb00710a flags 0x3\n",
    " 0 eth0 1500 10 3000 20 0A7100CB 637100CB\n",
    "0A7100CB 637100CB\n",
    "0A7100CB 637100CB 0A7100CB 637100CB\n",
    # /proc/net/ip_vs_stats: "%8LX %8LX %8LX %16LX %16LX", hex counters
    "%8X %8X %8X %16X %16X\n" % (0x0A7100CB, 0x637100CB, 0x3, 0x234, 0x190),
    # /proc/net/softnet_stat is lowercase
    " ".join(["%08x" % v for v in (0xa1b, 0x0a7100cb, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)]) + "\n",
])
def test_look_alikes_of_the_other_tables_are_left(line):
    text = "#==[ Configuration File ]===#\n# /proc/net/ip_vs_stats\n" + line
    out, _fp = _scrub(text, _chain(ScrubConfig(obfuscate_private_ip=True)))
    assert out == text


@pytest.mark.parametrize("table,token", [
    ("ip_vs", "CB00710A"), ("ip_vs", "CB007114"),          # service, real server
    ("ip_vs_conn", "C6336405"), ("ip_vs_conn", "CB00710B"), ("ip_vs_conn", "CB007116"),
    ("ip_vs_conn_sync", "CB007115"),
    ("mcfilter", "cb00710a"), ("mcfilter6", "20010db8007700000000000000000010"),
    ("ip_mr_vif", "0A7100CB"), ("ip_mr_vif", "637100CB"), ("ip_mr_vif", "0B7100CB"),
    ("ip_mr_cache", "637100CB"),
])
def test_verify_reports_a_real_address_left_in_another_table(tmp_path, table, token):
    rows, tokens = MORE[table]
    real = [r for t, r, _f in tokens if t == token][0]
    mapping = {"ip": {r: "198.16.1.%d" % i for i, (t, r, _f) in enumerate(tokens) if "." in r},
               "ipv6": {"2001:db8:77::10": "2001:db8::10"}}
    kind = "IPv4" if "." in real else "IPv6"
    found = _verify(tmp_path, _section(table, rows), mapping)
    assert (f"{kind} address in hex", token.upper()) in found


@pytest.mark.parametrize("table,row", [
    ("ip_vs_conn", CONN6 % ("TCP", "2001:0db8:0077:0000:0000:0000:0000:0030", 0xD432,
                            "2001:0db8:0077:0000:0000:0000:0000:0010", 80,
                            "%08X" % 0xCB007117, 80, "ESTABLISHED", 899, "")),
    ("ip_vs_conn_sync", CONN_SYNC6 % ("IP_50", "2001:0db8:0077:0000:0000:0000:0000:0030", 0,
                                      "2001:0db8:0077:0000:0000:0000:0000:0010", 0,
                                      "%08X" % 0xCB007117, 0, "NONE", "LOCAL", 59)),
])
def test_verify_reports_an_ipv4_real_server_of_an_ipv6_service(tmp_path, table, row):
    found = _verify(tmp_path, _section(table, row), {"ip": {"203.0.113.23": "198.16.1.23"}})
    assert ("IPv4 address in hex", "CB007117") in found


def test_verify_leaves_hex_counters_and_groups_of_the_other_tables(tmp_path):
    mapping = {"ip": {"203.0.113.10": "198.16.1.10", "203.0.113.99": "198.16.1.99",
                      "233.252.0.1": "233.252.0.1"}}
    rows = (_section("ip_vs_stats", "%8X %8X %8X %16X %16X" % (0x0A7100CB, 0x637100CB, 3,
                                                                0xCB00710A, 0x190))
            + " ".join(["%08x" % v for v in (0xa1b, 0x0a7100cb, 0xcb00710a, 0xcb007163,
                                              0, 0, 0, 0, 0, 0, 0, 0, 0)]) + "\n"
            + _section("tcp", "   0: 0A0110C6:0016 00000000:0000 0A 0A7100CB:637100CB "
                              "02:CB00710A 637100CB     0        0 1 1 0000000000000000 100 0 0 10 0"))
    assert _verify(tmp_path, rows, mapping) == set()


def test_rows_between_log_lines_of_either_date_style():
    # enough log text that the rows are found by the line hints (a short
    # text is matched whole): a log line is passed over by its date, a row
    # right after one is still read
    iso = "".join(f"2026-01-01T12:00:{i % 60:02d}.000000+00:00 node1 app[{i}]: done\n"
                  for i in range(400))
    classic = "".join(f"Jan  1 12:00:{i % 60:02d} node1 app[{i}]: done\n" for i in range(400))
    parts, tokens = [], []
    for table in ("tcp", "route", "tcp6", "if_inet6", "mcfilter6"):
        rows, toks = (TABLES.get(table) or MORE[table])
        parts.append(_section(table, rows))
        tokens += toks
    for table in sorted(set(MORE) - {"mcfilter6"}):
        rows, toks = MORE[table]
        parts.append(_section(table, rows))
        tokens += toks
    text = iso + "".join(p + (classic if i % 2 else iso) for i, p in enumerate(parts))
    assert proc_spans(text, _PROC_V4_HINTS) is not None
    assert proc_spans(text, _PROC_V6_HINTS) is not None
    out, fp = _scrub(text)
    assert out == _expected(text, tokens, fp) != text


@pytest.mark.parametrize("table", sorted(MORE))
def test_a_file_that_starts_on_a_row_of_another_table_before_log_text(table):
    # the hints start with the newline before a row: the first line has none
    rows, tokens = MORE[table]
    text = rows + "\n" + PAD
    assert proc_spans(text, _PROC_V4_HINTS if table != "mcfilter6" else _PROC_V6_HINTS) is not None
    out, fp = _scrub(text, name=table)
    assert out == _expected(text, tokens, fp) != text


# chronyc tracking in ntp.txt writes its source's IPv4 address as hex too,
# in network order on every machine
def _tracking(refid, name):
    return ("#==[ Command ]======================================#\n"
            "# /usr/bin/chronyc -n tracking\n"
            f"Reference ID    : {refid} ({name})\n"
            "Stratum         : 3\n")


@pytest.mark.parametrize("name", ["203.0.113.10", "ntp1.example.com"])
def test_chrony_reference_id_gets_the_fake_of_its_source(name):
    text = _tracking("CB00710A", name)
    out, fp = _scrub(text, name="ntp.txt")
    fake = _fake(fp, "203.0.113.10")
    assert f"Reference ID    : {_enc(fake, 'be4')} (" in out
    assert "CB00710A" not in out and "203.0.113.10" not in out


@pytest.mark.parametrize("refid,name", [
    ("50484330", "PHC0"),                  # a reference clock: its name in ASCII
    ("47505300", "GPS"),
    ("5A8B3F2C", "2001:db8:77::10"),       # an IPv6 source: a hash
    ("00000000", ""),
])
def test_chrony_reference_clocks_and_hashes_are_left(refid, name):
    text = _tracking(refid, name)
    out, _fp = _scrub(text, name="ntp.txt")
    assert f"Reference ID    : {refid} (" in out


def test_verify_reports_a_real_address_left_in_a_chrony_reference_id(tmp_path):
    found = _verify(tmp_path, "head\n" + _tracking("CB00710A", "198.16.1.10"),
                    {"ip": {"203.0.113.10": "198.16.1.10"}})
    assert ("IPv4 address in hex", "CB00710A") in found


@pytest.mark.parametrize("jobs", [1, 2])
def test_s390x_and_x86_captures_in_one_run_keep_their_own_byte_order(tmp_path, monkeypatch, jobs):
    # one archive-mode run over both: each capture's rows are read in its
    # own order, and the address gets one fake in both
    from supportutils_scrub.modes import archive
    monkeypatch.setattr(parallel, "ProcessPoolExecutor", _Inline)
    _capture(tmp_path, UNAME_S390X, BE_ROWS).rename(tmp_path / "capture_s390x")
    x86 = _capture(tmp_path, UNAME_X86, BE_ROWS.replace("CB00710A", "0A7100CB"))
    from test_review_modes import _args
    args = _args([x86], tmp_path, jobs=jobs,
                 cfg=ScrubConfig(dataset_dir=str(tmp_path / "ds"), use_key_words_file=False))
    archive.run_archive_mode([str(tmp_path / "capture_s390x"), str(x86)], args, _Logger())
    parallel._CTX.clear()
    import json
    ds = tmp_path / "ds"
    m = json.load(open(ds / [f for f in os.listdir(ds) if f.endswith("_mappings.json")][0]))
    fake = m["ip"]["203.0.113.10"]
    big = (tmp_path / "capture_s390x_scrubbed" / "proc.txt").read_text()
    little = (tmp_path / "capture_scrubbed" / "proc.txt").read_text()
    assert _enc(fake, "v4", little=False) + ":0016" in big and "CB00710A" not in big
    assert _enc(fake, "v4") + ":0016" in little and "0A7100CB" not in little


ROUTES = ["eth0\t00000000\t017100CB\t0003\t0\t0\t0\t00000000\t0\t0\t0", "eth0\t007100CB\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0"]


@pytest.mark.parametrize("lead", ["Dec 20 09:00:11 web01 waagent[1201]: ", "2026-12-20T09:00:11.123456+01:00 web01 waagent[1201]: ",
                                  "2026-12-20 09:00:11,123 INFO Daemon ", "[  12.345678] ", ""])
@pytest.mark.parametrize("tab", ["\t", "#011", "\\t"])
def test_a_route_behind_a_log_prefix(tmp_path, lead, tab):
    text = "".join(f"{lead}{line}\n" for line in [ROUTE_HEAD, *ROUTES]).replace("\t", tab)
    for text in (text, PAD + text + PAD):
        out, fp = _scrub(text, name="messages.txt")
        gate, net = (_enc(_fake(fp, ip), "v4") for ip in ("203.0.113.1", "203.0.113.0"))
        assert out == text.replace("017100CB", gate).replace("007100CB", net)
        assert fp["ip"].subnet_dict == {"203.0.113.0/24": _fake(fp, "203.0.113.0") + "/24"}
    for name, text, found in ("left", text, {"017100CB"}), ("done", out, set()):
        (tmp_path / name).mkdir()
        assert {v for _c, v in _verify(tmp_path / name, text, {"ip": {"203.0.113.1": "198.16.0.1"}})} == found


@pytest.mark.parametrize("mask, gate", [("00FFFFFF", "0302010A"), ("FFFFFF00", "0A010203")])
def test_verify_reports_a_route_no_mapping_knows(tmp_path, mask, gate):
    row = "Dec 20 09:00:11 localhost waagent[1201]: eth0\t%s\t%s\t0003\t0\t0\t0\t%s\t0\t0\t0\n"

    def found(text):
        (tmp_path / "messages.txt").write_text(text)
        return [(f["category"], f["value"], f["line"]) for f in verify_scrubbed_folder(
            str(tmp_path), {}, config=ScrubConfig(obfuscate_private_ip=True), check_identity=False, jobs=1)]
    assert found(row % ("00000000", "00000000", mask) + row % ("00000000", gate, "00000000")) == [("unlisted IPv4", gate, 2)]
    # a pseudonym in either order, where no mask says which it is
    for fake in ("050010C6", "C6100005"):
        assert found(row % ("00000000", fake, "00000000")) == []


@pytest.mark.parametrize("line", ["app:\t016433C6\t0003\t0\t0\t0\t00000000\t0\n", "a\t00000000\t016433C6\t0003\tx\t0\t0\t00000000\t0\n",
                                  "eth0 00000000 016433C6 0003 0 0 0 00000000 0\n"])
def test_what_only_looks_like_a_route_is_left(line):
    assert _scrub(line, name="messages.txt")[0] == line


def test_a_long_line_of_tabs_and_digits_takes_linear_time():
    s = _chain()["ip"]
    for text in "\t00000000" * 40_000, "\t00000000\t016433C6\t0003\t0\t0\t0" * 9000, "\t0\t" + "1" * 200_000, "#01100000000" * 30_000, "fw 7.1 bc " * 30_000, "fw 7.1.1.1" + " " * 200_000 + "bc", "1-2-3-4 " * 30_000:
        assert takes_linear_time(s.scrub, text), text[:20]


@pytest.mark.parametrize("jobs", [1, 4])
@pytest.mark.parametrize("uname, row", [
    (UNAME_S390X, "eth0\t00000000\tCB007101\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"),
    (UNAME_X86, "eth0\t00000000\t017100CB\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"),
    (UNAME_S390X, "   0: 00000000000000000000FFFFCB007101:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 "
                  "00000000     0        0 10037 1 0000000000000000 100 0 0 10 0\n")])
def test_a_row_that_does_not_show_its_byte_order_is_known_before(tmp_path, uname, row, jobs):
    files = {"a.txt": "nat64 64:ff9b::cb00:7101 up\n", "basic-environment.txt": uname + "\n", "proc.txt": "head\n" + row}
    out = scrubbed(tmp_path, files, jobs=jobs)
    [mapping] = [json.loads(p.read_text()) for p in (tmp_path / "ds").glob("*_mappings.json")]
    assert mapping["ip"] == {"203.0.113.1": "198.16.0.1"} and len(mapping["subnet"]) == 1
    assert "64:ff9b::c610:1 up" in out["a.txt"]


def test_a_row_of_an_output_that_does_not_show_its_byte_order(tmp_path):
    row = "eth0\t00000000\t010010C6\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
    text = "# INFO: Sensitive information in this file has been obfuscated by supportutils-scrub.\n# processed by supportutils-scrub\n" + row
    assert scrubbed(tmp_path, {"proc.txt": text})["proc.txt"].endswith(row)
