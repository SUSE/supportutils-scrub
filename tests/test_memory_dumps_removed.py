"""Kernel dumps and application cores do not reach the output.

A dump holds whatever was in memory and cannot be scrubbed. It is removed like
any other binary file and named on the terminal. The text beside it is
scrubbed, also in an archive that carries one (a getappcore bundle, a kdump
tar)."""

import gzip
import io
import lzma
import os
import random
import tarfile
from types import SimpleNamespace

import pytest

from supportutils_scrub import extractor, parallel, processor
from supportutils_scrub.extractor import walk_supportconfig
from supportutils_scrub.ip_scrubber import IPScrubber
from supportutils_scrub.modes import folder as folder_mode
from supportutils_scrub.scrub_config import ScrubConfig

IP = b"198.51.100.77"
#: text a scrub would rewrite if it ever read a dump as text
BAIT = b"peer 198.51.100.77 said hello to 203.0.113.9\n" * 40


def _gzip(data):
    """gzip.compress(data, mtime=0), which Python 3.6 does not take."""
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode='wb', mtime=0) as fh:
        fh.write(data)
    return buf.getvalue()


class _Logger:
    def __init__(self):
        self.errors = []

    def info(self, msg):
        pass

    warning = info

    def error(self, msg):
        self.errors.append(msg)


def _elf_core(order="little", e_type=4):
    """A 64-bit ELF header of the given byte order and e_type, bytes that are
    no text, then text a scrubber would match."""
    ident = b"\x7fELF" + bytes([2, 1 if order == "little" else 2, 1, 0]) + b"\x00" * 8
    return ident + e_type.to_bytes(2, order) + (62).to_bytes(2, order) + b"\x00\xff\xfe" * 32 + BAIT


MAKEDUMPFILE = b"makedumpfile\x00\x00\x00\x00" + b"\x00\x00\x00\x01" * 4 + b"\x00" * 64 + BAIT
KDUMP = b"KDUMP   \x06\x00\x00\x00" + b"\x00" * 64 + BAIT


def _tar_bytes(members, mode="w"):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode=mode) as tar:
        for name, payload in members:
            info = tarfile.TarInfo(name)
            info.size = len(payload)
            tar.addfile(info, io.BytesIO(payload))
    return buf.getvalue()


def _case_tree(src):
    """A case folder with a loose core and vmcore, a getappcore bundle, a
    kdump tar, a tar of logs and a note."""
    src.mkdir()
    (src / "core.1234").write_bytes(_elf_core())
    (src / "vmcore").write_bytes(MAKEDUMPFILE)
    (src / "bundle.tbz").write_bytes(_tar_bytes([
        ("opencore.ini", b"[core]\nhost = 198.51.100.77\n"), ("root/core.1234", _elf_core())], "w:bz2"))
    (src / "crash.tar.gz").write_bytes(_tar_bytes([
        ("day/vmcore-dmesg.txt", b"[ 12.5] eth0: link up, peer 198.51.100.77\n"), ("day/vmcore", MAKEDUMPFILE)],
        "w:gz"))
    (src / "logs.tar").write_bytes(_tar_bytes([("messages", b"sshd: accepted from 198.51.100.77\n")]))
    (src / "notes.txt").write_text("contact 198.51.100.77 about it\n")
    return src


def _run_folder_mode(src, tmp_path, capture, jobs):
    """The output folder and what the terminal showed."""
    cfg = ScrubConfig(obfuscate_private_ip=True, dataset_dir=str(tmp_path / "ds"))
    folder_mode.run_folder_mode(SimpleNamespace(
        verbose=False, supportconfig_path=[str(src)], mappings=None, keywords=None, keyword_file=None, domain=None,
        username=None, hostname=None, unpacked=False, no_mappings=False, quiet=True, jobs=jobs, report=False,
        report_file=None, profile=False, verify=False, encrypt_mappings=False, secure_tmp=None, config=None,
        _preloaded_config=cfg, _enc_passphrase=None), _Logger())
    said = capture.readouterr()
    return said.out.strip().splitlines()[-1], said.out + said.err


def _process(path):
    logger = _Logger()
    cfg = ScrubConfig(obfuscate_private_ip=True)
    ok = processor.FileProcessor(cfg, [IPScrubber(cfg, mappings={})]).process_file(str(path), logger, False)
    return ok and not logger.errors


@pytest.mark.parametrize("jobs", [1, 2])
def test_dumps_leave_the_output_and_the_text_beside_them_is_scrubbed(tmp_path, capsys, monkeypatch, jobs):
    # a real dump is far above the size from which a file is cut into pieces
    monkeypatch.setattr(parallel, "_CHUNK_THRESHOLD", 64)
    monkeypatch.setattr(parallel, "_CHUNK_MIN", 32)
    src = _case_tree(tmp_path / "case")
    before = {p: open(p, "rb").read() for p in walk_supportconfig(str(src))}
    out, said = _run_folder_mode(src, tmp_path, capsys, jobs)
    texts = {os.path.relpath(p, out): open(p, "rb").read() for p in walk_supportconfig(out)}
    assert set(texts) == {"bundle/opencore.ini", "crash/day/vmcore-dmesg.txt", "logs/messages", "notes.txt"}
    assert not [n for n, text in texts.items() if IP in text]
    assert {p: open(p, "rb").read() for p in walk_supportconfig(str(src))} == before
    if jobs == 1:                       # what a worker prints is not captured here
        assert said.count("core.1234 [memory dump] (removed)") == said.count("vmcore [memory dump] (removed)") == 2


def test_compressed_dumps_are_removed_and_never_staged_as_text(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(parallel, "_COMPRESSED_CHUNK_THRESHOLD", 1024)
    staged, stage = [], parallel._stage_compressed
    monkeypatch.setattr(parallel, "_stage_compressed", lambda path, comp, logger: staged.append(
        os.path.basename(path)) or stage(path, comp, logger))
    rng = random.Random(1)
    noise = rng.getrandbits(8 * 65536).to_bytes(65536, "little")
    src = tmp_path / "case"
    src.mkdir()
    (src / "vmcore.xz").write_bytes(lzma.compress(MAKEDUMPFILE + noise))
    (src / "core.4321.gz").write_bytes(_gzip(_elf_core() + noise))
    (src / "messages.xz").write_bytes(lzma.compress("".join(
        f"line {i} peer 198.51.100.77 id {rng.random()}\n" for i in range(4000)).encode()))
    out, _said = _run_folder_mode(src, tmp_path, capsys, jobs=2)
    assert os.listdir(out) == ["messages.xz"] == staged
    text = lzma.open(os.path.join(out, "messages.xz")).read()
    assert IP not in text and b"line 3999 peer" in text


@pytest.mark.parametrize("name,payload", [
    ("messages.txt", _elf_core()), ("a", _elf_core("big")), ("b.log", MAKEDUMPFILE), ("c", KDUMP),
    ("vmcore.gz", _gzip(KDUMP)), ("core.1.gz", MAKEDUMPFILE), ("upload.tar", _tar_bytes([("vmcore", KDUMP)])),
])
def test_a_dump_is_known_by_its_head(tmp_path, capsys, name, payload):
    path = tmp_path / name
    path.write_bytes(payload)
    assert _process(path) and not path.exists()
    assert f"{name} [{'binary' if name == 'upload.tar' else 'memory dump'}] (removed)" in capsys.readouterr().out


@pytest.mark.parametrize("payload", [
    _elf_core("little", e_type=2), _elf_core("big", e_type=3),          # a program, a library
    b"\x7fELF", b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00" + b"\x00" * 40, b"KDUMP  \n" + b"x" * 40,
    b"makedumpfile: saving to /var/crash/vmcore\n", b"KDUMP   enabled on this node since boot\n", b"",
])
def test_other_heads_are_none(payload):
    assert not processor.is_dump_head(payload)


def test_a_log_line_naming_the_dump_tool_is_scrubbed(tmp_path):
    path = tmp_path / "kdump.log"
    path.write_text("makedumpfile: saving to 198.51.100.77:/var/crash\n")
    assert _process(path) and "saving to" in path.read_text() and "198.51.100.77" not in path.read_text()


class TestExpandNestedArchives:
    @pytest.mark.parametrize("name,data", [
        ("upload.tar", _tar_bytes([("readme", b"notes\n"), ("vmcore", MAKEDUMPFILE * 50)])[:4096]),
        ("upload.tar.gz", _tar_bytes([("vmcore", MAKEDUMPFILE + bytes(range(256)) * 400)], "w:gz")[:900]),
        ("logs.tar", _tar_bytes([("messages", BAIT * 9)])[:2048]),
    ])
    def test_a_damaged_archive_is_removed_and_named_whatever_it_carries(self, tmp_path, name, data):
        (tmp_path / name).write_bytes(data)
        logger, failed = _Logger(), []
        assert extractor.expand_nested_archives(str(tmp_path), logger, failed=failed) == 0
        assert os.listdir(str(tmp_path)) == [] and failed == [str(tmp_path / name)]
        assert len(logger.errors) == 1 and name in logger.errors[0]

    def test_a_short_extraction_is_not_trusted(self, tmp_path, monkeypatch):
        (tmp_path / "crash.tar").write_bytes(_tar_bytes([("dmesg.txt", b"text\n" * 9)]))
        extract = tarfile.TarFile.extract

        def cut(self, member, path="", **kw):
            extract(self, member, path, **kw)
            os.truncate(os.path.join(path, member.name), 10)
        monkeypatch.setattr(tarfile.TarFile, "extract", cut)
        logger = _Logger()
        assert extractor.expand_nested_archives(str(tmp_path), logger) == 0
        assert os.listdir(str(tmp_path)) == [] and "10 of 45 bytes" in logger.errors[0]

    def test_a_member_under_an_unsafe_path_is_named(self, tmp_path):
        (tmp_path / "logs.tar").write_bytes(_tar_bytes([
            ("../escape.txt", b"text\n"), ("/etc/passwd", b"root:x:0:0\n"), ("messages", b"a log line\n")]))
        logger, failed = _Logger(), []
        assert extractor.expand_nested_archives(str(tmp_path), logger, failed=failed) == 1
        assert os.listdir(str(tmp_path)) == ["logs"] and logger.errors == []
        assert sorted(os.listdir(str(tmp_path / "logs"))) == ["etc", "messages"]
        assert failed == ["../escape.txt"]

    def test_the_second_of_two_copies_at_one_path_counts(self, tmp_path):
        (tmp_path / "logs.tar").write_bytes(_tar_bytes([("messages", b"first\n"), ("messages", b"second\n")]))
        assert extractor.expand_nested_archives(str(tmp_path), _Logger()) == 1
        assert (tmp_path / "logs" / "messages").read_bytes() == b"second\n"


def test_one_archive_suffix_list_for_every_module():
    assert extractor._NESTED_ARCHIVE_SUFFIXES is processor._ARCHIVE_NAME_SUFFIXES
    assert extractor._ARCHIVE_SUFFIXES is processor._TAR_SUFFIXES
