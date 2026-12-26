"""A plain binary file must never be rewritten as text, nor ship as it is.

Folder mode probed for binary content only inside the compressed branch, so
a file whose name carries no compression extension went straight to the text
path: it was read with errors='ignore', which drops every byte that is not
valid UTF-8, and written back with the scrub banner in front. A packet
capture came out of that with its magic gone and a fifth of its bytes
missing. Later it was left as it was, with every address and name in it. It
is removed now.

No em dashes, by project convention.
"""

import gzip
import os
import time

import pytest

from supportutils_scrub import processor
from supportutils_scrub.scrub_config import ScrubConfig
from supportutils_scrub.processor import FileProcessor, looks_binary, _SCRUB_INFO_HEADER
from supportutils_scrub.ip_scrubber import IPScrubber


class _FakeLogger:
    def __init__(self):
        self.errors = []

    def info(self, msg):
        pass

    def warning(self, msg):
        pass

    def error(self, msg):
        self.errors.append(msg)


def _scrub(path):
    cfg = ScrubConfig(obfuscate_private_ip=True, obfuscate_public_ip=True)
    logger = _FakeLogger()
    FileProcessor(cfg, [IPScrubber(cfg, mappings={})]).process_file(str(path), logger, False)
    return logger


#: a little-endian pcap header (magic d4c3b2a1, v2.4, LINKTYPE_ETHERNET)
#: followed by one packet record carrying an IPv4 address in its payload
PCAP_HEAD = (b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00" + b"\x00" * 8 +
             b"\xff\xff\x00\x00\x01\x00\x00\x00")
#: a packet whose payload carries ASCII the scrubbers match, which is what a
#: real capture looks like: a TFTP request naming a path that embeds the
#: server address, next to raw bytes that are not valid UTF-8
PCAP_REC = (b"\x00\x11\x22\x33\x50\x00\x00\x00\x50\x00\x00\x00" +
            b"\xff\xfe\x00\x01\x08\x00\x45\x00" +
            b"\x00\x01(tftp,10.179.147.203)/SLE15_SP7/core.elf\x00octet\x00" +
            b"\x00\xd4\xc3\xb2\xa1\xfe\xff")


def _pcap_bytes():
    return PCAP_HEAD + PCAP_REC * 4


class TestBinaryIsRemoved:
    @pytest.mark.parametrize("name", ["capture.pcap", "boot.pcapng", "core.db",
                                      "state.db", "disk.img", "notes.gz"])
    def test_a_binary_file_leaves_the_output(self, tmp_path, capsys, name):
        path = tmp_path / name
        path.write_bytes(_pcap_bytes())
        _scrub(path)
        assert not path.exists()
        assert f"{name} [binary] (removed)" in capsys.readouterr().out

    @pytest.mark.parametrize("data", [b"\xfa\x16\x3e\x12\x34\x56", b"\x40\xf2\xe9\x5c\xa1\xb3", bytes(range(1, 256))])
    def test_one_without_a_zero_byte(self, tmp_path, data):
        """/proc/device-tree on ppc64 has the MAC address of a card as six bytes."""
        path = tmp_path / "local-mac-address"
        path.write_bytes(data)
        _scrub(path)
        assert not path.exists()

    def test_a_big_endian_capture_is_recognised_too(self, tmp_path):
        path = tmp_path / "other.pcap"
        path.write_bytes(b"\xa1\xb2\xc3\xd4\x00\x02\x00\x04" + b"\x00" * 200)
        _scrub(path)
        assert not path.exists()

    @pytest.mark.parametrize("name", ["vmcore.01", "vmcore-part2", "core.4711", "core",
                                      "core.app.1000." + "0a" * 16 + ".4711.1766325126000000.lz4"])
    def test_a_part_of_a_dump_is_removed_as_one(self, tmp_path, capsys, name):
        """Only the first part of a split dump has the header, and nothing
        in the standard library reads lz4."""
        path = tmp_path / name
        path.write_bytes(b"\x04\x22\x4d\x18\x00\x01\x00\x02\x00\x03\x00\x04\x00\x05" * 40)
        assert not _scrub(path).errors and not path.exists()
        assert f"{name} [memory dump] (removed)" in capsys.readouterr().out

    def test_one_that_cannot_be_removed_is_a_failure(self, tmp_path, monkeypatch):
        path = tmp_path / "capture.pcap"
        path.write_bytes(_pcap_bytes())
        cfg = ScrubConfig()

        def refuse(_path):
            raise PermissionError(13, "Permission denied")
        monkeypatch.setattr(os, "remove", refuse)
        assert not FileProcessor(cfg, []).process_file(str(path), _FakeLogger(), False)

    def test_dry_run_does_not_touch_it(self, tmp_path):
        path = tmp_path / "capture.pcap"
        path.write_bytes(_pcap_bytes())
        before = path.read_bytes()

        cfg = ScrubConfig(obfuscate_private_ip=True, obfuscate_public_ip=True)
        FileProcessor(cfg, [IPScrubber(cfg, mappings={})]).process_file(
            str(path), _FakeLogger(), False, dry_run=True)

        assert path.read_bytes() == before


class TestTextIsStillScrubbed:
    @pytest.mark.parametrize("line", [
        b"8=FIX.4.4\x019=65\x0135=A\x0149=EXA\x0156=8.8.8.8\x01", b"\xee\xf8\xe8\xe1\xea\xe0 \xf1\xe5\xf2\xe8 8.8.8.8",
        b"\x1b[0;32m  OK  \x1b[0m 8.8.8.8\x07"], ids=["fields", "cp1251", "console"])
    def test_a_log_with_other_bytes(self, tmp_path, line):
        path = tmp_path / "app.log"
        path.write_bytes((line + b"\n") * 50)
        _scrub(path)
        line = line.replace(b"8.8.8.8", b"198.16.0.8").replace(b"\x1b[0;32m", b"").replace(b"\x1b[0m", b"")
        assert path.read_bytes().count(line) == 50

    def test_a_plain_log_is_scrubbed_and_gets_the_banner(self, tmp_path):
        path = tmp_path / "messages"
        path.write_text("Sep  9 07:38:28 host sshd: accepted from 8.8.8.8\n")

        _scrub(path)

        body = path.read_text()
        assert "8.8.8.8" not in body
        assert body.startswith(_SCRUB_INFO_HEADER[:4])

    def test_a_long_text_file_with_no_nul_bytes_is_still_text(self, tmp_path):
        path = tmp_path / "big.txt"
        path.write_text(("10.0.0.1 line of a log\n" * 5000))

        _scrub(path)

        assert "10.0.0.1" not in path.read_text()

    def test_utf8_text_is_not_mistaken_for_binary(self, tmp_path):
        path = tmp_path / "notes.txt"
        path.write_text("hostname aaa, IP 8.8.8.8, note: Grusse aus Munchen\n")

        _scrub(path)

        assert "8.8.8.8" not in path.read_text()


def test_the_probe_itself_agrees(tmp_path):
    b = tmp_path / "x.pcap"
    b.write_bytes(_pcap_bytes())
    t = tmp_path / "x.txt"
    t.write_text("plain text, no NUL here\n")
    assert looks_binary(str(b)) is True
    assert looks_binary(str(t)) is False


def test_strings_with_a_zero_between_them_are_text():
    from supportutils_scrub.processor import drop_binary_lines
    for text in ("ibm,opal-xive-vc\0IBM,opal-xics\0IBM,ppc-xics\0IBM,x\0", "\0" * 4096 + "Dec 22 web01\n",
                 "\0\n\x1b[1m\x0f\x1b[32m\x0fdone\x1b[m\x0f ok\x1b[m\x0f\n"):
        assert drop_binary_lines(text) == text


LOG = b"".join(b"Dec 23 10:%02d:%02d web01 app[1]: request from 8.8.8.8 took %d ms\n" % (i // 60, i % 60, i)
               for i in range(3000))
# logrotate's copytruncate leaves a hole as long as the old log when the
# program goes on writing at its old position
HOLE = b"\0" * 300000


@pytest.mark.parametrize("name", ["app.log", "app.log.gz"])
@pytest.mark.parametrize("data", [
    HOLE + LOG, HOLE + LOG[:200], LOG.replace(b" 10:0", b"\0 10:0", 9), LOG.replace(b"\n", b"\r\0\n"),
    HOLE[:99] + LOG.replace(b"app", b"\xee\xf8\xe8\xe1\xea\xe0"), HOLE[:99] + LOG.replace(b"app", b"\x90\xda\x91\xb1\x83G\x83\x89\x81[")],
    ids=["hole", "short", "console", "telnet", "cp1251", "shift-jis"])
def test_a_log_with_zero_bytes_is_scrubbed(tmp_path, monkeypatch, name, data):
    monkeypatch.setattr(processor, "_SEG_BYTES", 100000)
    path = tmp_path / name
    path.write_bytes(gzip.compress(data) if name.endswith("gz") else data)
    assert not _scrub(path).errors
    body = gzip.decompress(path.read_bytes()) if name.endswith("gz") else path.read_bytes()
    assert b"8.8.8.8" not in body and body.count(b"\n") > 1 and body.count(b"\0") == data.count(b"\0")


@pytest.mark.parametrize("name", ["state", "state.gz"])
@pytest.mark.parametrize("data", [HOLE + _pcap_bytes(), HOLE, HOLE + b"pts/1\0web01\0", b"name\0value\0" * 9,
                                  HOLE[:9] + (bytes(range(128, 256)) + b"\n\1\2\3") * 99],
                         ids=["pcap", "zeros", "lastlog", "strings", "picture"])
def test_a_binary_file_with_a_hole_is_not_a_log(tmp_path, name, data):
    path = tmp_path / name
    path.write_bytes(gzip.compress(data) if name.endswith("gz") else data)
    _scrub(path)
    assert not path.exists()


def test_a_line_of_many_segments_takes_linear_time(monkeypatch):
    import io
    data = b"\0" * 40000000 + b"\nend" * 5000
    start = time.process_time()
    parts = list(processor._iter_line_segments(io.BytesIO(data).read, 20000))
    assert time.process_time() - start < 2 and b"".join(parts) == data and len(parts) == 2
    assert list(processor._iter_line_segments(io.BytesIO(b"end\n\n" * 9).read, 20000)) == [b"end\n\n" * 9]
