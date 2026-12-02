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
import os

import pytest

from supportutils_scrub import parallel
from supportutils_scrub.modes import folder as folder_mode
from supportutils_scrub.pipeline import build_chain, capture_byte_order
from supportutils_scrub.processor import FileProcessor
from supportutils_scrub.scrub_config import ScrubConfig
from supportutils_scrub.verify import verify_scrubbed_folder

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
    return (_swap(b) if little else b).hex().upper()


def _section(table, rows):
    head = ROUTE_HEAD if table == "route" else SOCK_HEAD
    if table in ("ipv6_route", "if_inet6", "igmp6", "anycast6"):
        head = None
    return ("#==[ Configuration File ]===========================#\n"
            f"# /proc/net/{table}\n" + (head + "\n" if head else "") + rows + "\n")


def _chain(cfg=None):
    cfg = cfg or ScrubConfig()
    return FileProcessor(cfg, build_chain({}, cfg))


def _scrub(text, fp=None, name="proc.txt"):
    fp = fp or _chain()
    return fp._scrub_content(text, name, _Logger()), fp


def _fake(fp, addr):
    m = fp["ip"].mapping if "." in addr else fp["ipv6"].mapping
    return m[addr]


def _expected(text, tokens, fp, little=True):
    for tok, real, form in tokens:
        text = text.replace(tok, _enc(_fake(fp, real), form, little))
    return text


@pytest.mark.parametrize("table", sorted(TABLES))
def test_each_table_gets_the_fake_in_its_own_form(table):
    rows, tokens = TABLES[table]
    text = _section(table, rows)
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
    mappings, _stats = archive.process_one_folder(str(d), {}, args, cfg, None,
                                                  _Logger(), False)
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
    out, _fp = _scrub(text)
    assert out == text                     # 10.20.30.40, link-local, zeros, loopback, multicast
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
