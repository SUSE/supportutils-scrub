"""Dated text sar comes out plain in a tree, with or without --unpacked.

A scrubbed archive is compressed as a whole, so a sar20250101.xz inside it
was compressed twice: once as the file, once with the archive. Measured on
12 sar days (40 MB of text) packed the way the tool packs its own archive:
1.61 MB either way, so compressing each file first only cost time.
The file is written back as sar20250101; a plain sibling
of that name still keeps the compressed one as it is. Every other
compressed log keeps its name and format, and so does a sar file given
alone on the command line (its output name is its contract).
"""

import bz2
import gzip
import lzma

import pytest

from supportutils_scrub.processor import (FileProcessor, _SCRUB_INFO_HEADER,
                                          compression_magic_ok)

from test_compressed_chunking import _case, _run
from test_file_mode import _run as _run_file
from test_parallel_scheduling import _Inline

SAR = "Linux 6.4.0 (h)  01/01/25  _x86_64_  (8 CPU)\n00:10:01  all  3.00\n"


class _Logger:
    def info(self, msg):
        pass

    warning = error = info


@pytest.mark.parametrize("ext, opener", [(".xz", lzma.open), (".gz", gzip.open),
                                         (".bz2", bz2.open)])
def test_dated_sar_is_written_plain_even_when_nothing_was_scrubbed(tmp_path, ext, opener):
    p = tmp_path / ("sar20250101" + ext)
    with opener(p, "wt") as fh:
        fh.write(SAR)

    assert FileProcessor(None, []).process_file(str(p), _Logger(), False)

    assert not p.exists()
    assert (tmp_path / "sar20250101").read_text() == SAR


def test_other_compressed_logs_keep_name_and_format(tmp_path):
    for name in ("messages-20250101.xz", "sar.xz", "sar20250101.log.xz"):
        p = tmp_path / name
        with lzma.open(p, "wt") as fh:
            fh.write(SAR)
        FileProcessor(None, []).process_file(str(p), _Logger(), False)
        assert compression_magic_ok(str(p), ".xz"), name


def test_big_dated_sar_scrubbed_across_workers_is_written_plain(tmp_path, monkeypatch):
    p = _case(tmp_path, name="sar20260820.xz")
    _run(tmp_path, [p], monkeypatch)
    assert _Inline.submitted.count("_scrub_chunk") >= 2      # the staged path
    plain = tmp_path / "sar20260820"
    assert plain.exists() and not p.exists()
    body = plain.read_text()
    assert body.startswith(_SCRUB_INFO_HEADER) and "8.8.8.8" not in body


def test_a_sar_file_given_alone_keeps_its_output_name(tmp_path):
    p = tmp_path / "sar20250101.xz"
    with lzma.open(p, "wt") as fh:
        fh.write(SAR + "client 8.8.8.8\n")

    _run_file(p, tmp_path)

    out = tmp_path / "sar20250101_scrubbed.xz"
    assert compression_magic_ok(str(out), ".xz")
    assert not (tmp_path / "sar20250101_scrubbed").exists()
