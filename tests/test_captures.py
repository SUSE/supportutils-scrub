"""Packet captures: where they go, what is left in them, and what a failure leaves."""
import glob
import json
import os
import signal
import time

import pytest

from test_unfinished_runs import LOGIN, packed, run, start, tree

CAP = b"\xd4\xc3\xb2\xa1" + b"\0" * 20
MAP = {"subnet": {"203.0.113.0/24": "198.16.0.0/24"}, "user": {"jdoesmith": "user1"}}


@pytest.fixture
def tool(tmp_path):
    """Stands in for tcprewrite: the capture as it is, or what END says."""
    path = tmp_path / "tcprewrite"
    path.write_text('#!/bin/sh\nfor a; do case "$prev" in -i) in=$a;; -o) out=$a;; esac; prev=$a; done\n'
                    'cat "$in" > "$out"\neval "$END"\n')
    path.chmod(0o755)
    (tmp_path / "map.json").write_text(json.dumps(MAP))
    return ["--tcprewrite-path", path]


def cap(path, data=b""):
    path.parent.mkdir(exist_ok=True)
    path.write_bytes(CAP + data)
    return path


@pytest.mark.parametrize("alone", [False, True])
@pytest.mark.parametrize("payload, expected", [(b"USER jdoesmith", 3), (b"\x17\x03\x03 1.2.3.4 a@b.com", 0)])
def test_a_capture_is_verified_with_the_mapping(tmp_path, tool, alone, payload, expected):
    a = cap(tmp_path / "a.cap", payload)
    given = ["--rewrite-pcap", "--mappings", "map.json", "--pcap-in", a]
    if not alone:
        (tmp_path / "messages").write_text(LOGIN % "jdoesmith")
        given = [a, tmp_path / "messages"]
    code, out, err = run(tmp_path, "--verify", *given + tool)
    assert code == expected and os.path.exists(str(tmp_path / "a_scrubbed.cap")), out + err


@pytest.mark.parametrize("option", ["--output-dir", "--pcap-out-dir"])
def test_a_capture_goes_to_the_folder_given(tmp_path, tool, option):
    a = cap(tmp_path / "in" / "a.cap")
    for given in (["--rewrite-pcap", "--mappings", "map.json", "--pcap-in"], ["--mappings", "map.json"]):
        assert run(tmp_path, option, "out", *tool + given + [a])[0] == 0
        assert os.listdir(str(tmp_path / "out")) == ["a_scrubbed.cap"] and glob.glob(str(tmp_path / "**/a_s*"), recursive=True) != []
        os.remove(str(tmp_path / "out" / "a_scrubbed.cap"))
    assert os.listdir(str(tmp_path / "in")) == ["a.cap"]


def test_a_capture_does_not_replace_the_output_of_a_log(tmp_path, tool):
    log = tree(tmp_path / "n1", net=LOGIN % "jdoesmith") / "net.txt"
    code, _out, err = run(tmp_path, "--output-dir", "out", *tool + [log, cap(tmp_path / "n2" / "net.txt")])
    assert code == 0 and sorted(os.listdir(str(tmp_path / "out"))) == ["net_1_scrubbed.txt", "net_scrubbed.txt"], err


@pytest.mark.parametrize("beside, expected", [(False, 1), (True, 2)])
def test_a_capture_that_cannot_be_rewritten(tmp_path, tool, beside, expected):
    (tmp_path / "messages").write_text(LOGIN % "jdoesmith")
    given = ["--mappings", "map.json"] + tool + [cap(tmp_path / "a.cap")] + [tmp_path / "messages"][:beside]
    assert run(tmp_path, *given, END="exit 1")[0] == expected
    assert glob.glob(str(tmp_path / "a_scrubbed*")) == []


@pytest.mark.parametrize("end", ["exec sleep 30", "exit 1"], ids=["interrupted", "failed"])
def test_a_capture_that_is_not_finished_leaves_nothing(tmp_path, tool, end):
    p = start(tmp_path, "--rewrite-pcap", "--mappings", "map.json", "--pcap-in", cap(tmp_path / "a.cap"), *tool, END=end)
    while p.poll() is None and not glob.glob(str(tmp_path / "a_scrubbed*")):
        time.sleep(0.005)
    p.send_signal(signal.SIGTERM)
    p.communicate(timeout=60)
    assert p.returncode == 1 and glob.glob(str(tmp_path / "a_scrubbed*")) == []


def test_a_capture_after_a_preload_has_its_addresses(tmp_path, tool):
    (tmp_path / "messages").write_text(LOGIN % "jdoesmith")
    assert run(tmp_path, "--preload", "--mappings", "case.json", tmp_path / "messages")[0] == 0
    code, out, err = run(tmp_path, "--rewrite-pcap", "--mappings", "case.json", "--pcap-in", cap(tmp_path / "a.cap"), *tool)
    assert code == 0 and "203.0.113.0/24" in out, err


def test_an_output_that_is_replaced_is_named(tmp_path, tool):
    log = tree(tmp_path / "n1", messages=LOGIN % "jdoesmith") / "messages.txt"
    given = [cap(tmp_path / "a.cap"), log, packed(tmp_path / "x.tgz", tree(tmp_path / "x", a="x\n"))]
    names = ["a_scrubbed.cap", "messages_scrubbed.txt", "x_scrubbed.txz"]
    for expected in ([], names):
        _code, _out, err = run(tmp_path, "--output-dir", "out", *given + tool)
        assert [n for n in names if "Replacing existing output: out/" + n in err] == expected
