"""What a run leaves behind when it cannot finish, and that no output, no
mapping file and no keyword is lost without a word. Real runs of the command."""

import bz2
import contextlib
import errno
import glob
import gzip
import json
import lzma
import multiprocessing
import os
import resource
import shutil
import signal
import subprocess
import sys
import tarfile
import time
from types import SimpleNamespace

import pytest

from supportutils_scrub import audit, extractor, pipeline

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASIC = "#==[ Command ]===#\n# /bin/uname -a\nLinux dbalpha 6.4.0-150600-default #1 SMP x86_64\n"
LOGIN = "2026-12-21T14:52:06+00:00 dbalpha sshd[2]: Accepted password for %s from 203.0.113.8 port 4 ssh2\n"
LIMIT = 1 << 20


def start(tmp_path, *args, limit=None, command=(os.path.join(ROOT, "bin", "supportutils-scrub"),),
          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, cwd=None, ignored=(), **env):
    def prepare():
        # the tests may run in the background or under nohup themselves
        for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGQUIT):
            signal.signal(sig, signal.SIG_IGN if sig in ignored else signal.SIG_DFL)
        if limit:       # a file that may not grow any more: what a full disk does to a write
            resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))
    (tmp_path / "ds").mkdir(exist_ok=True)
    conf = tmp_path / "scrub.conf"
    conf.write_text("dataset_dir = %s\nuse_key_words_file = no\n" % (tmp_path / "ds"))
    env = dict({k: v for k, v in os.environ.items() if k != "SUPPORTUTILS_SCRUB_OPTS"}, **env)
    return subprocess.Popen(
        [sys.executable] + list(command) + ["--config", str(conf)] + [str(a) for a in args],
        cwd=str(cwd or tmp_path), env=env, stdin=stdin, stdout=stdout, stderr=subprocess.PIPE,
        universal_newlines=True, preexec_fn=prepare)


def run(tmp_path, *args, **kw):
    p = start(tmp_path, *args, **kw)
    out, err = p.communicate(timeout=60)
    return p.returncode, out, err


def tree(folder, **files):
    folder.mkdir(parents=True)
    for name, text in files.items():
        (folder / (name + ".txt")).write_text(text)
    return folder


def packed(path, folder):
    with tarfile.open(str(path), "w:" + str(path).rsplit(".", 1)[1].replace("txz", "xz").replace("tgz", "gz")) as t:
        t.add(str(folder), folder.name)
    return path


def left(tmp_path):
    return [p for kind in ("**/*_scrubbed*", "**/*_scrubbed*/**/*", ".scrub-*", ".scrub-*/*")
            for p in glob.glob(str(tmp_path / kind), recursive=True)]


@pytest.mark.parametrize("where", ["copy", "archive", "nested", "scrub", "unpacked"])
def test_a_full_disk_ends_the_run_without_an_output(tmp_path, where):
    big = LOGIN % "jdoesmith" * 20000
    src = tree(tmp_path / "scc_dbalpha_1", basic=BASIC, messages=big if where in ("copy", "archive") else "x\n")
    opts = []
    if where == "nested":
        packed(src / "more.tgz", tree(tmp_path / "more", messages=big))
    elif where == "scrub":
        # fits as it is, but not with the replacements
        (src / "messages.txt").write_text("8.8.8.8\n" * (LIMIT // 8 - 1000))
    elif where == "unpacked":
        with gzip.open(str(src / "messages.gz"), "wt") as f:
            f.write(big)
        opts = ["--unpacked"]
    elif where == "archive":
        src = packed(tmp_path / "scc_dbalpha_1.txz", src)
    code, _out, err = run(tmp_path, *opts + [src], limit=LIMIT)
    assert code == 1, err
    assert left(tmp_path) == []


@pytest.mark.parametrize("sig", [signal.SIGTERM, signal.SIGHUP, signal.SIGINT, signal.SIGQUIT, signal.SIGXCPU])
@pytest.mark.parametrize("kind", ["file", "folder", "many files"])
def test_an_interrupted_run_leaves_no_raw_copy(tmp_path, kind, sig):
    big = LOGIN % "jdoesmith" * 60000
    if kind == "file":
        src = tmp_path / "messages"
        src.write_text(big)
    elif kind == "many files":
        src = tree(tmp_path / "logs", **{"log%d" % i: LOGIN % "jdoesmith" for i in range(4000)})
    else:
        src = tree(tmp_path / "scc_dbalpha_1", basic=BASIC, messages=big)
    p = start(tmp_path, src)
    while p.poll() is None and not [f for f in left(tmp_path) if os.path.isfile(f)]:
        time.sleep(0.005)
    p.send_signal(sig)
    if kind == "many files":        # and again while it cleans up
        time.sleep(0.03)
        p.send_signal(sig)
    _out, err = p.communicate(timeout=60)
    assert p.returncode == 1, err
    assert left(tmp_path) == []


@pytest.mark.parametrize("stage", ["tmp/*-ctx-*", "*.txz.*tmp"])
def test_an_interrupted_run_leaves_no_file_with_real_names(tmp_path, stage):
    (tmp_path / "tmp").mkdir()
    src = tree(tmp_path / "scc_dbalpha_1", basic=BASIC,
               **{"log%d" % i: LOGIN % "jdoesmith" * 4000 for i in range(8)})
    p = start(tmp_path, "--jobs", 2, "--verify", packed(tmp_path / "scc_dbalpha_1.txz", src),
              TMPDIR=str(tmp_path / "tmp"))
    while p.poll() is None and not glob.glob(str(tmp_path / stage)):
        time.sleep(0.002)
    p.send_signal(signal.SIGTERM)
    _out, err = p.communicate(timeout=60)
    assert p.returncode == 1, err
    assert [f for kind in ("tmp/*", "*.tmp", "supportutils-scrub-*") for f in glob.glob(str(tmp_path / kind))] == []


def test_an_interrupted_preload_leaves_no_raw_copy(tmp_path):
    name = "log%d_" % os.getpid()
    src = tree(tmp_path / "logs", **{name + str(i): LOGIN % "jdoesmith" for i in range(4000)})
    copies = os.path.join(audit.get_secure_tmp_base(), "scrub-preload-*", "**", name + "*")
    p = start(tmp_path, "--preload", packed(tmp_path / "logs.txz", src))
    while p.poll() is None and len(glob.glob(copies, recursive=True)) < 3500:
        time.sleep(0.005)
    for _twice in range(2):
        p.send_signal(signal.SIGTERM)
        time.sleep(0.02)
    p.communicate(timeout=60)
    assert p.returncode == 1 and glob.glob(copies, recursive=True) == []


def test_secure_tmp_is_for_the_files_of_the_workers_too(tmp_path):
    (tmp_path / "tmp").mkdir()
    src = tree(tmp_path / "logs", **{"log%d" % i: LOGIN % "jdoesmith" * 2000 for i in range(8)})
    p = start(tmp_path, "--secure-tmp", "--jobs", 2, src, TMPDIR=str(tmp_path / "tmp"))
    seen = set()
    while p.poll() is None:
        seen.update(os.listdir(str(tmp_path / "tmp")))
        time.sleep(0.002)
    p.communicate()
    assert p.returncode == 0 and seen == set()


def test_a_second_run_on_one_folder_is_refused(tmp_path):
    src = tree(tmp_path / "logs", **{"log%d" % i: LOGIN % "jdoesmith" * 300 for i in range(200)})
    first = start(tmp_path, src)
    while first.poll() is None and not left(tmp_path):
        time.sleep(0.005)
    code, _out, err = run(tmp_path, src)
    assert code == 1 and "another run" in err
    _out, err = first.communicate(timeout=60)
    out = glob.glob(str(tmp_path / "logs_scrubbed" / "*"))
    assert first.returncode == 0 and len(out) == 200, err
    assert not [f for f in out if "jdoesmith" in open(f).read()]


@pytest.mark.parametrize("order", [1, -1])
def test_a_folder_given_with_its_last_output_is_scrubbed_once(tmp_path, order):
    src = tree(tmp_path / "logs", a=LOGIN % "jdoesmith")
    assert run(tmp_path, src)[0] == 0
    (src / "b.txt").write_text(LOGIN % "arosenberg")
    code, _out, err = run(tmp_path, *[src, str(src) + "_scrubbed"][::order])
    assert code == 0 and "logs_scrubbed is the output of" in err
    assert sorted(os.listdir(str(src) + "_scrubbed")) == ["a.txt", "b.txt"]
    assert (tmp_path / "logs_scrubbed" / "a.txt").read_text().count("# INFO") == 1


@pytest.mark.parametrize("inside, given", [("", "."), ("sub", ".."), ("sub", "../")])
def test_a_folder_given_from_inside_it(tmp_path, inside, given):
    src = tree(tmp_path / "logs", a=LOGIN % "jdoesmith")
    (src / "sub").mkdir()
    code, out, err = run(tmp_path, "--quiet", given, cwd=src / inside)
    assert (code, out) == (0, str(src) + "_scrubbed\n"), err
    assert sorted(os.listdir(str(src))) == ["a.txt", "sub"]


@pytest.mark.skipif(os.getuid() == 0, reason="root may replace it")
def test_an_old_output_that_cannot_be_replaced_ends_the_run(tmp_path):
    src = tree(tmp_path / "logs_jdoesmith", a=LOGIN % "jdoesmith")
    old = tree(tmp_path / "logs_user1_scrubbed", a="old\n")
    old.chmod(0o555)
    try:
        code, _out, err = run(tmp_path, src)
    finally:
        old.chmod(0o755)
    assert code == 1 and "logs_user1_scrubbed" in err
    assert not (tmp_path / "logs_jdoesmith_scrubbed").exists()


def test_a_name_that_gets_too_long_is_cut(tmp_path):
    src = tree(tmp_path / "logs", **{"jdoe-" + "x" * 246: LOGIN % "jdoe"})
    assert run(tmp_path, src)[0] == 0
    [name] = os.listdir(str(tmp_path / "logs_scrubbed"))
    assert "jdoe" not in name and name.endswith("xxx.txt")


def test_two_inputs_that_get_one_name_give_two_outputs(tmp_path):
    a = tree(tmp_path / "logs_jdoesmith", a=LOGIN % "jdoesmith")
    b = tree(tmp_path / "logs_JDOESMITH", b=LOGIN % "jdoesmith")
    for _again in range(2):
        assert run(tmp_path, a, b)[0] == 0
        assert sorted(os.path.relpath(f, str(tmp_path)) for f in left(tmp_path) if os.path.isfile(f)) == [
            "logs_user1_1_scrubbed/b.txt", "logs_user1_scrubbed/a.txt"]


@pytest.mark.parametrize("order", [1, -1])
def test_an_archive_and_a_folder_of_one_name_give_two_outputs(tmp_path, order):
    src = tree(tmp_path / "case", a="x\n")
    txz = packed(tmp_path / "case.txz", tree(tmp_path / "n2" / "case", b="y\n"))
    code, _out, err = run(tmp_path, "--unpacked", *[src, txz][::order])
    assert code == 0, err
    assert sorted(p.name for p in tmp_path.glob("case*_scrubbed/*")) == ["a.txt", "b.txt"]


@pytest.mark.parametrize("order", [1, -1])
def test_a_log_and_a_packed_log_of_one_name_give_two_outputs(tmp_path, order):
    (tmp_path / "app.log").write_text("one\n")
    with gzip.open(str(tmp_path / "app.log.gz"), "wt") as f:
        f.write("two\n")
    code, _out, err = run(tmp_path, "--unpacked", *["app.log", "app.log.gz"][::order])
    assert code == 0, err
    assert sorted(p.read_text() for p in tmp_path.glob("app*_scrubbed.log")) == ["one\n", "two\n"]


@pytest.mark.parametrize("kind", ["archive", "file"])
def test_the_same_name_from_two_nodes_in_one_output_folder(tmp_path, kind):
    inputs = []
    for node in ("n1", "n2"):
        src = tree(tmp_path / node / "hb_report", messages=LOGIN % "jdoesmith" + node + "\n")
        inputs.append(packed(tmp_path / node / "hb_report.txz", src) if kind == "archive" else src / "messages.txt")
    code, _out, err = run(tmp_path, "--output-dir", tmp_path / "out", *inputs)
    assert code == 0, err
    names = sorted(os.listdir(str(tmp_path / "out")))
    assert names == (["hb_report_1_scrubbed.txz", "hb_report_scrubbed.txz"] if kind == "archive"
                     else ["messages_1_scrubbed.txt", "messages_scrubbed.txt"])


def test_an_input_given_twice_is_scrubbed_once(tmp_path):
    src = tree(tmp_path / "logs", a=LOGIN % "jdoesmith")
    code, out, _err = run(tmp_path, "--quiet", src, str(src) + "/")
    assert code == 0 and out.split() == [str(src) + "_scrubbed"]
    assert "user1" in (tmp_path / "logs_scrubbed" / "a.txt").read_text()


def test_an_output_of_another_run_is_not_replaced_without_a_word(tmp_path):
    for user, said in (("jdoesmith", False), ("arosenberg", True)):
        log = tmp_path / (user + ".log")
        log.write_text(LOGIN % user)
        code, _out, err = run(tmp_path, log)
        assert code == 0 and ("Replacing existing output" in err) == said


def test_runs_of_the_same_second_keep_their_mappings(tmp_path):
    args = SimpleNamespace(no_mappings=False, mappings=None)
    first = pipeline.dataset_paths(str(tmp_path), "20260101_000000", report=True)
    # started side by side, and one after the other
    audit.save_mappings(args, first[0], {"n": 1})
    saved = audit.save_mappings(args, first[0], {"n": 2})
    then = pipeline.dataset_paths(str(tmp_path), "20260101_000000", report=True)
    assert not set(first) & set(then)
    audit.save_mappings(args, then[0], {"n": 3})
    assert saved != first[0] and glob.glob(str(tmp_path / "obfuscation_*_mappings.json"))
    assert sorted(json.load(open(p))["n"] for p in glob.glob(str(tmp_path / "*_mappings.json"))) == [1, 2, 3]


@pytest.mark.parametrize("data", [b"alphaproj\nM\xfcllerwerk\n", b"\xef\xbb\xbfalphaproj\r\nM\xc3\xbcllerwerk\r\n"],
                         ids=["ansi", "bom"])
def test_a_keyword_file_saved_on_windows_is_read(tmp_path, data):
    (tmp_path / "kw.txt").write_bytes(data)
    (tmp_path / "note").write_text("plan for alphaproj at M\u00fcllerwerk\n", encoding="utf-8")
    assert run(tmp_path, "--keyword-file", tmp_path / "kw.txt", tmp_path / "note")[0] == 0
    assert "plan for keyword_1 at keyword_2" in (tmp_path / "note_scrubbed").read_text()


@pytest.mark.parametrize("opts, env", [(["--keyword-file", "mistyped"], {}),
                                       ([], {"SUPPORTUTILS_SCRUB_OPTS": '--keywords "alphaproj'})])
def test_keywords_that_cannot_be_read_end_the_run(tmp_path, opts, env):
    (tmp_path / "note").write_text("plan for alphaproj\n")
    code, _out, err = run(tmp_path, *opts + [tmp_path / "note"], **env)
    assert code == 1 and ("mistyped" in err or "SUPPORTUTILS_SCRUB_OPTS" in err)
    assert left(tmp_path) == []


@pytest.mark.parametrize("pack", [False, True], ids=["folder", "archive"])
def test_a_nested_archive_that_is_cut_is_a_warning(tmp_path, pack):
    src = tree(tmp_path / "logs", a="x\n")
    packed(src / "more.tgz", tree(tmp_path / "more", messages=LOGIN % "jdoesmith"))
    os.truncate(str(src / "more.tgz"), 60)
    assert run(tmp_path, packed(tmp_path / "logs.txz", src) if pack else src)[0] == 2


@pytest.mark.parametrize("beside", [False, True], ids=["alone", "beside an archive"])
@pytest.mark.parametrize("kind", ["file", "folder", "link", "pipe", "member", "nested member", "preload", "nested preload"])
def test_what_is_left_out_is_named_and_a_warning(tmp_path, kind, beside):
    src = given = tree(tmp_path / "logs", a="x\n")
    more = tree(tmp_path / "more", b="y\n")
    opts = ["--preload"] if "preload" in kind else []
    if beside:
        opts.append(packed(tmp_path / "x.tgz", tree(tmp_path / "x", a="x\n")))
    if kind in ("file", "folder"):
        if os.getuid() == 0:
            pytest.skip("root may read it")
        (more if kind == "folder" else more / "b.txt").rename(src / "gone")
        (src / "gone").chmod(0)
    elif kind == "link":
        os.symlink(str(more), str(src / "gone"))
    elif kind == "pipe":
        os.mkfifo(str(src / "gone"))
    else:
        nested = kind.startswith("nested")
        with tarfile.open(str((src if nested else tmp_path) / "case.tgz"), "w:gz") as t:
            t.add(str(src / "a.txt"), "case/a.txt")
            t.add(str(more / "b.txt"), "case/../../gone")
        given = src if nested else tmp_path / "case.tgz"
    try:
        code, _out, err = run(tmp_path, *opts + [given])
    finally:
        if kind == "folder":
            (src / "gone").chmod(0o755)
    assert code == 2 and "gone" in err


def test_members_with_absolute_names_are_unpacked(tmp_path):
    src = tree(tmp_path / "logs", a="x\n")
    with tarfile.open(str(src / "cluster.tgz"), "w:gz") as t:        # tar -P
        member = t.gettarinfo(str(src / "a.txt"))
        member.name = "/var/log/cluster.log"
        member.size = 0
        t.addfile(member)
    assert run(tmp_path, src)[0] == 0
    assert (tmp_path / "logs_scrubbed" / "cluster" / "var" / "log" / "cluster.log").exists()


def test_a_read_only_log_is_scrubbed(tmp_path):
    src = tree(tmp_path / "logs", audit=LOGIN % "jdoesmith")
    (src / "audit.txt").chmod(0o400)
    assert run(tmp_path, src)[0] == 0
    assert "user1" in (tmp_path / "logs_scrubbed" / "audit.txt").read_text()


def test_a_folder_without_write_permission_loses_its_names_too(tmp_path):
    src = tree(tmp_path / "logs", jdoesmith=LOGIN % "jdoesmith")
    src.chmod(0o555)
    try:
        assert run(tmp_path, src)[0] == 0
        assert os.listdir(str(tmp_path / "logs_scrubbed")) == ["user1.txt"]
    finally:
        src.chmod(0o755)


def test_quiet_prints_the_output_folder_alone(tmp_path):
    src = tree(tmp_path / "logs", a="x\n")
    os.symlink("nowhere", str(src / "gone"))
    code, out, _err = run(tmp_path, "--quiet", src)
    assert (code, out) == (0, str(src) + "_scrubbed\n")


@pytest.mark.parametrize("beside", [False, True], ids=["alone", "beside an archive"])
def test_a_quoted_ticket_teaches_its_names(tmp_path, beside):
    ticket = tmp_path / "ticket"
    ticket.write_text("   Static hostname: dbalpha\n         Icon name: computer-vm\ndbalpha is up\n")
    more = [packed(tmp_path / "x.tgz", tree(tmp_path / "x", a="x\n"))] if beside else []
    assert run(tmp_path, ticket, *more)[0] == 0
    assert "host-1 is up" in (tmp_path / "ticket_scrubbed").read_text()


@pytest.mark.parametrize("pack", [False, True], ids=["folder", "archive"])
def test_an_address_in_a_file_name_is_in_the_mapping(tmp_path, pack):
    src = tree(tmp_path / "logs", **{"trace_203.0.113.77": "x\n"})
    run(tmp_path, packed(tmp_path / "logs.tgz", src) if pack else src)
    [saved] = glob.glob(str(tmp_path / "ds" / "*_mappings.json"))
    assert json.load(open(saved))["ip"] == {"203.0.113.77": "198.16.0.77"}


# the command, with a worker that is killed at its first task: what the
# kernel does when the memory runs out
KILLED = """
import os, signal, sys
sys.path.insert(0, %r)
from supportutils_scrub import %s as module
real = module.%s
def killed(payload):
    try:
        os.close(os.open("died", os.O_CREAT | os.O_EXCL))
    except FileExistsError:
        return real(payload)
    os.kill(os.getpid(), signal.SIGKILL)
module.%s = killed
from concurrent.futures import ProcessPoolExecutor as Pool
submit = Pool.submit
def slowly(pool, task, *args):
    future = submit(pool, task, *args)
    if %r and task is killed:
        future.exception()          # the next task meets a pool that is broken already
    return future
Pool.submit = slowly
from supportutils_scrub.main import main
main()
"""


@pytest.mark.skipif(multiprocessing.get_start_method() != "fork", reason="the worker is not made here")
@pytest.mark.parametrize("pack", [False, True], ids=["folder", "archive"])
@pytest.mark.parametrize("module, task", [("verify", "_scan_batch"), ("parallel", "_scrub_batch"), ("parallel", "_learn_batch")])
@pytest.mark.parametrize("slow", [False, True], ids=["fast", "slow"])
def test_a_worker_that_dies_does_not_take_the_output_along(tmp_path, module, task, pack, slow):
    key = "-----BEGIN PRIVATE KEY-----\n" + "MIIEvQIBAD\n"
    src = tree(tmp_path / "logs", **{"log%d" % i: LOGIN % "jdoesmith" + key for i in range(40)})
    src = packed(tmp_path / "logs.tgz", src) if pack else src
    command = ["-c", KILLED % (os.path.join(ROOT, "src"), module, task, task, slow)]
    code, _out, err = run(tmp_path, "--jobs", 2, "--verify", src, command=command)
    assert os.path.exists(str(tmp_path / "died"))
    for txz in tmp_path.glob("logs_scrubbed.txz"):
        with tarfile.open(str(txz)) as t:
            t.extractall(str(tmp_path))
    out = glob.glob(str(tmp_path / "logs_scrubbed" / "*"))
    assert not [f for f in out if "jdoesmith" in open(f).read()]
    assert "fewer --jobs" in err, err
    if module == "verify":
        # nothing was checked, or the key without its end was found
        assert code == (3 if pack else 1) and len(out) == 40, err
    else:
        assert code == 1 and out == [], err


def test_two_runs_on_one_archive_do_not_share_a_folder(tmp_path):
    src = packed(tmp_path / "logs.tgz", tree(tmp_path / "logs", **{"log%d" % i: LOGIN % "jdoesmith" * 50 for i in range(200)}))
    runs = [start(tmp_path, "--unpacked", "--output-dir", tmp_path / name, src) for name in ("one", "two")]
    for name, p in zip(("one", "two"), runs):
        _out, err = p.communicate(timeout=60)
        out = glob.glob(str(tmp_path / name / "logs_scrubbed" / "*"))
        assert p.returncode == 0 and len(out) == 200, err
        assert not [f for f in out if "jdoesmith" in open(f).read()]


@pytest.mark.parametrize("opts", [["-"], ["--stream"]])
def test_utf_16_on_standard_input_is_refused_as_in_a_file(tmp_path, opts):
    (tmp_path / "log").write_bytes((LOGIN % "jdoesmith").encode("utf-16"))
    with open(str(tmp_path / "log"), "rb") as f:
        code, out, err = run(tmp_path, *opts, stdin=f)
    assert (code, out) == (1, "") and "not text" in err


@pytest.mark.parametrize("opts", [["--quiet"], ["--jobs", 2], ["--quiet", "--jobs", 2]])
def test_a_removed_file_is_named(tmp_path, opts):
    src = tree(tmp_path / "logs", a="x\n", b="y\n")
    (src / "login.log").write_bytes((LOGIN % "jdoesmith").encode("utf-16"))
    (src / "vmcore").write_bytes(b"KDUMP   \x06\0\0\0" + b"\0" * 64)
    code, out, err = run(tmp_path, *opts + [src])
    assert code == 0 and "login.log [binary] (removed)" in out + err and "vmcore [memory dump] (removed)" in out + err
    if "--quiet" in opts:
        assert out == str(src) + "_scrubbed\n"


@pytest.mark.parametrize("link", [False, True])
def test_a_mapping_that_cannot_be_written_stays_as_it_was(tmp_path, link):
    case = tmp_path / "case.json"
    case.write_text(json.dumps({"user": {"name%05d" % i: "user%d" % i for i in range(9000)}}, indent=4))
    before, given = case.read_bytes(), case
    if link:
        given = tmp_path / "link.json"
        given.symlink_to("case.json")
    src = tree(tmp_path / "logs", messages=LOGIN % "jdoesmith")
    preload = ["--preload", "--mappings", given, src]
    code, _out, err = run(tmp_path, *preload, limit=len(before) // 2)
    assert code == 1 and "not saved" in err
    assert case.read_bytes() == before and len(list(tmp_path.glob("*.json*"))) == 1 + link
    assert run(tmp_path, *preload)[0] == 0
    assert "jdoesmith" in json.loads(case.read_text())["user"] and given.is_symlink() == link
    assert case.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize("ext, nested", [("txz", False), ("tgz", False), ("tbz", False), ("txz", True), ("tgz", True),
                                         ("tar", True)])
def test_a_tar_that_was_cut_off_or_damaged_is_a_warning(tmp_path, ext, nested):
    src = tree(tmp_path / "logs", **{"log%d" % i: LOGIN % "jdoesmith" * 40 for i in range(9)})
    whole = packed(tmp_path / "whole.tar", src).read_bytes()
    with tarfile.open(str(tmp_path / "whole.tar")) as t:
        member = t.getmembers()[4]
    damaged = bytearray(whole)
    damaged[member.offset + 10] ^= 255
    opener = {"txz": lzma.open, "tgz": gzip.open, "tbz": bz2.open, "tar": open}[ext]
    for data, expected in ((whole, 0), (whole + b"\0" * 30000, 0), (whole[:member.offset], 2),
                           (whole[:member.offset + 90], 2), (bytes(damaged), 2 if nested else 1)):
        given = tmp_path / ("given." + ext)
        if nested:
            shutil.rmtree(str(tmp_path / "case"), ignore_errors=True)
            given = tree(tmp_path / "case", a="x\n") / ("given." + ext)
        with opener(str(given), "wb") as f:
            f.write(data)
        code, _out, err = run(tmp_path, tmp_path / "case" if nested else given)
        assert code == expected and (not code or "given" in err), err
        assert "falling back" not in err or expected == 1


@pytest.mark.parametrize("nested", [False, True])
def test_a_tgz_whose_checksum_is_wrong_is_damaged(tmp_path, nested):
    """It stands behind the end mark of the tar, where nobody had read on."""
    src = tree(tmp_path / "logs", a=LOGIN % "jdoesmith")
    given = (tree(tmp_path / "case", x="x\n") if nested else tmp_path) / "given.tgz"
    given.write_bytes(gzip.compress(packed(tmp_path / "whole.tar", src).read_bytes()))
    data = bytearray(given.read_bytes())
    data[-6] ^= 1
    given.write_bytes(data)
    code, _out, err = run(tmp_path, tmp_path / "case" if nested else given)
    assert code == (2 if nested else 1) and "given" in err and "CRC" in err, err
    assert [f for f in left(tmp_path) if "given" in f or "a.txt" in f] == []


@pytest.mark.parametrize("nested", [False, True])
def test_a_second_name_of_a_file_in_an_archive_is_kept_or_named(tmp_path, nested):
    more = tree(tmp_path / "more", a=LOGIN % "jdoesmith")
    os.link(str(more / "a.txt"), str(more / "b.txt"))
    src = tree(tmp_path / "case", x="x\n")
    given = (src if nested else tmp_path) / "more.tgz"
    with tarfile.open(str(given), "w:gz") as t:
        t.add(str(more), "more")
        gone = tarfile.TarInfo("more/gone.txt")
        gone.type, gone.linkname = tarfile.LNKTYPE, "more/not_packed.txt"
        t.addfile(gone)
    code, _out, err = run(tmp_path, "--unpacked", src if nested else given)
    assert code == 2, err
    out = {os.path.basename(f): open(f).read() for f in left(tmp_path) if os.path.isfile(f)}
    assert out["a.txt"] == out["b.txt"] and "user1" in out["a.txt"] and "gone.txt" not in out


def test_a_run_under_nohup_outlives_its_terminal(tmp_path):
    src = tree(tmp_path / "logs", **{"log%d" % i: LOGIN % "jdoesmith" * 300 for i in range(50)})
    p = start(tmp_path, src, ignored=[signal.SIGHUP])
    while p.poll() is None and not left(tmp_path):
        time.sleep(0.005)
    p.send_signal(signal.SIGHUP)
    _out, err = p.communicate(timeout=60)
    assert p.returncode == 0 and len(os.listdir(str(tmp_path / "logs_scrubbed"))) == 50, err


def test_the_workers_of_a_killed_run_end(tmp_path):
    src = tree(tmp_path / "logs", **{"log%d" % i: LOGIN % "jdoesmith" * 3000 for i in range(60)})
    p = start(tmp_path, "--jobs", 3, src, TMPDIR=str(tmp_path / "ds"))
    while p.poll() is None and not glob.glob(str(tmp_path / "ds" / "*ctx*")):
        time.sleep(0.005)
    p.kill()
    p.communicate(timeout=60)           # its pipes are closed when the last worker is gone
    assert run(tmp_path, src)[0] == 0


def test_a_run_that_is_ended_twice_leaves_no_raw_copy(tmp_path, monkeypatch, capsys):
    # the signal came after the folder had its last name
    tree(tmp_path / "logs_scrubbed.scrubtmp", a="x\n")
    monkeypatch.setattr(extractor, "unfinished", {str(tmp_path / "logs_scrubbed")})
    extractor.remove_unfinished()
    assert os.listdir(str(tmp_path)) == [] and capsys.readouterr().err == ""


def test_a_copy_that_comes_late_is_removed_too(tmp_path, monkeypatch):
    folder, rmdir = tree(tmp_path / "logs_scrubbed", a=LOGIN), os.rmdir
    inside = os.open(str(folder), os.O_RDONLY)

    def late(*args, **kw):      # a thread was in the middle of creating it when the folder got its other name
        monkeypatch.setattr(os, "rmdir", rmdir)
        os.close(os.open("b.txt", os.O_CREAT | os.O_WRONLY, dir_fd=inside))
        return rmdir(*args, **kw)
    monkeypatch.setattr(os, "rmdir", late)
    monkeypatch.setattr(extractor, "unfinished", {str(folder)})
    extractor.remove_unfinished()
    os.close(inside)
    assert left(tmp_path) == []


def test_a_raw_copy_that_cannot_be_removed_is_named(tmp_path, monkeypatch, capsys):
    copy = str(tree(tmp_path / "logs_scrubbed", a="x\n"))
    monkeypatch.setattr(extractor.shutil, "rmtree", lambda *a, **k: None)
    monkeypatch.setattr(extractor, "unfinished", {copy})
    extractor.remove_unfinished()
    assert copy in capsys.readouterr().err


def test_a_raw_copy_is_closed_to_others(tmp_path):
    src = tree(tmp_path / "logs", **{"log%d" % i: LOGIN % "jdoesmith" for i in range(3000)})
    (src / "private").mkdir()
    (src / "private").chmod(0o750)
    p, seen = start(tmp_path, src, stdout=subprocess.DEVNULL), set()
    while p.poll() is None:
        with contextlib.suppress(OSError):
            seen.add(os.stat(str(tmp_path / "logs_scrubbed")).st_mode & 0o777)
        with contextlib.suppress(OSError):
            seen.add(os.stat(str(tmp_path / "logs_scrubbed" / "private")).st_mode & 0o007)
        time.sleep(0.001)
    _out, err = p.communicate()
    assert p.returncode == 0 and seen <= {0o700, 0, src.stat().st_mode & 0o777} and 0o700 in seen, err
    assert (tmp_path / "logs_scrubbed" / "private").stat().st_mode & 0o777 == 0o750


def test_an_output_is_never_without_its_mapping(tmp_path):
    src = packed(tmp_path / "logs.tgz", tree(tmp_path / "logs", **{"log%d" % i: LOGIN % "jdoesmith" * 300 for i in range(60)}))
    p = start(tmp_path, "--verify", src)
    while p.poll() is None and not (tmp_path / "logs_scrubbed.txz").exists():
        time.sleep(0.002)
    time.sleep(0.05)
    p.send_signal(signal.SIGTERM)
    p.communicate(timeout=60)
    assert p.returncode == 1 and (tmp_path / "logs_scrubbed.txz").exists()
    [saved] = glob.glob(str(tmp_path / "ds" / "*_mappings.json"))
    assert json.load(open(saved))["user"] == {"jdoesmith": "user1"}


def test_an_interrupted_stream_leaves_its_mapping(tmp_path):
    p = start(tmp_path, "-", "--stream", stdin=subprocess.PIPE)
    p.stdin.write(LOGIN % "jdoesmith")
    p.stdin.flush()
    assert "user1" in p.stdout.readline()
    for _twice in range(2):
        p.send_signal(signal.SIGINT)
        time.sleep(0.01)
    _out, err = p.communicate(timeout=60)
    [saved] = glob.glob(str(tmp_path / "ds" / "*_mappings.json"))
    assert p.returncode == 130 and json.load(open(saved))["user"] == {"jdoesmith": "user1"}, err


ENDED = """import os, signal, sys
sys.path.insert(0, %r)
from supportutils_scrub import cli
from supportutils_scrub.modes import archive
real, calls = archive.%s, []
def ended(*args, **kw):
    calls.append(args)
    if len(calls) == %d:
        os.kill(os.getpid(), signal.SIGINT)
    return real(*args, **kw)
archive.%s = ended
cli.main()
"""


@pytest.mark.parametrize("ext, at, nth", [("txz", "create_txz", 2), ("log", "verify_scrubbed_folder", 1)])
def test_an_output_that_stays_has_its_mapping(tmp_path, ext, at, nth):
    srcs = [tmp_path / ("scc_node%d.%s" % (i, ext)) for i in (1, 2)]
    for src in srcs:
        if ext == "log":
            src.write_text(LOGIN % "jdoesmith")
        else:
            packed(src, tree(tmp_path / src.stem, basic=BASIC, messages=LOGIN % "jdoesmith"))
    code, _out, err = run(tmp_path, "--verify", *srcs, command=("-c", ENDED % (os.path.join(ROOT, "src"), at, nth, at)))
    assert code != 0 and len(glob.glob(str(tmp_path / ("*_scrubbed." + ext)))) == 1, err
    [saved] = glob.glob(str(tmp_path / "ds" / "*_mappings.json"))
    assert json.load(open(saved))["user"] == {"jdoesmith": "user1"}


def test_a_move_to_another_file_system_that_is_cut_leaves_nothing(tmp_path):
    src = packed(tmp_path / "logs.txz", tree(tmp_path / "logs", **{"log%d" % i: LOGIN % "jdoesmith" for i in range(3000)}))
    if os.stat(audit.get_secure_tmp_base()).st_dev == os.stat(str(tmp_path)).st_dev:
        pytest.skip("one file system")
    p = start(tmp_path, "--secure-tmp", "--unpacked", src, stdout=subprocess.DEVNULL)
    while p.poll() is None and not glob.glob(str(tmp_path / "logs_scrubbed" / "*")):
        time.sleep(0.0005)
    p.send_signal(signal.SIGTERM)
    p.communicate(timeout=60)
    assert p.returncode == 1 and left(tmp_path) == []


def test_a_folder_scrubbed_in_place_stays_when_the_run_is_ended(tmp_path):
    src = tree(tmp_path / "logs_scrubbed", **{"log%d" % i: LOGIN % "jdoesmith" * 300 for i in range(100)})
    p = start(tmp_path, src)
    while "in place" not in p.stderr.readline():
        pass
    p.send_signal(signal.SIGTERM)
    p.communicate(timeout=60)
    assert p.returncode == 1 and len(list(src.glob("log*"))) == 100


def test_a_full_disk_does_not_cut_a_file_scrubbed_in_place(tmp_path):
    src = tree(tmp_path / "logs_scrubbed", messages="8.8.8.8\n" * (LIMIT // 8 - 1000))
    before = (src / "messages.txt").read_text()
    assert run(tmp_path, src, limit=LIMIT)[0] == 1
    assert (src / "messages.txt").read_text() == before and os.listdir(str(src)) == ["messages.txt"]


@pytest.mark.parametrize("kind", ["link", "folder"])
def test_what_stays_raw_in_place_is_named(tmp_path, kind):
    if kind == "folder" and os.getuid() == 0:
        pytest.skip("root may read it")
    src = tree(tmp_path / "logs_scrubbed", a=LOGIN % "jdoesmith")
    more = tree(tmp_path / "more", b=LOGIN % "jdoesmith")
    if kind == "link":
        os.symlink(str(more / "b.txt"), str(src / "gone"))
    else:
        more.rename(src / "gone")
        (src / "gone").chmod(0)
    try:
        code, _out, err = run(tmp_path, src)
    finally:
        if kind == "folder":
            (src / "gone").chmod(0o755)
    assert (code, "gone" in err) == (1, True), err
    assert ("jdoesmith" in (src / "a.txt").read_text()) == (kind == "folder")
    assert "jdoesmith" in (more / "b.txt" if kind == "link" else src / "gone" / "b.txt").read_text()


def test_an_archive_that_cannot_be_unpacked_in_place_is_named_as_removed(tmp_path):
    src = tree(tmp_path / "logs_scrubbed", a="x\n")
    packed(src / "more.tgz", tree(tmp_path / "more", messages=LOGIN % "jdoesmith"))
    os.truncate(str(src / "more.tgz"), 60)
    code, _out, err = run(tmp_path, src)
    assert code == 2 and "removed from the output:\n      more.tgz" in err and not (src / "more.tgz").exists()


@pytest.mark.skipif(os.getuid() == 0, reason="root may rename it")
def test_a_name_that_cannot_be_replaced_ends_the_run(tmp_path):
    sub = tree(tmp_path / "logs_scrubbed" / "sub", jdoesmith="up\n")
    (tmp_path / "logs_scrubbed" / "auth.txt").write_text(LOGIN % "jdoesmith")
    sub.chmod(0o555)
    try:
        code, _out, err = run(tmp_path, tmp_path / "logs_scrubbed")
    finally:
        sub.chmod(0o755)
    assert code == 1 and "jdoesmith" in err


@pytest.mark.parametrize("name", ["case_scrubbed.log", "case_scrubbed.txz"])
def test_an_input_named_like_an_output_is_named(tmp_path, name):
    (tmp_path / "case_scrubbed.log").write_text(LOGIN % "jdoesmith")
    packed(tmp_path / "case_scrubbed.txz", tree(tmp_path / "case", a="x\n"))
    code, _out, err = run(tmp_path, tmp_path / name)
    assert code == 0 and "named like an output" in err and "Replacing existing" not in err


def test_a_file_system_without_locks_stops_nothing(tmp_path, monkeypatch):

    def flock(*_a):
        raise OSError(errno.ENOLCK, "No locks available")
    monkeypatch.setattr(extractor.fcntl, "flock", flock)
    assert len(extractor.copy_folder_to_scrubbed(str(tree(tmp_path / "logs", a="x\n")))[0]) == 1


def test_an_encrypted_mapping_that_cannot_be_written_stays_as_it_was(tmp_path):
    pytest.importorskip("cryptography")
    save = ("import sys; sys.path.insert(0, %r); from supportutils_scrub.translator import Translator; "
            "Translator.save_datasets_encrypted('case.json', {'user': {'name%%05d' %% i: 'user%%d' %% i for i in range(9000)}}, 'pw')"
            % os.path.join(ROOT, "src"))
    assert run(tmp_path, command=("-c", save))[0] == 0
    before = (tmp_path / "case.json.enc").read_bytes()
    assert run(tmp_path, command=("-c", save), limit=len(before) // 2)[0] == 1
    assert (tmp_path / "case.json.enc").read_bytes() == before


def test_a_worker_ends_when_the_signal_comes_while_it_waits(tmp_path):
    """Python runs a handler only when the main thread goes on, and one that waits for work does not."""
    (tmp_path / "t.py").write_text("""
import multiprocessing, signal, sys, threading
from supportutils_scrub import cli
def work():
    threading.Timer(.3, lambda: signal.pthread_kill(threading.get_ident(), signal.SIGTERM)).start()
    queue.get()
cli._clean_up_on_signals()
context = multiprocessing.get_context('fork')
queue = context.Queue()
worker = context.Process(target=work)
worker.start()
worker.join(10)
alive = worker.is_alive()
if alive:
    worker.terminate()
    worker.join(1)
    if worker.is_alive():
        import os
        os.kill(worker.pid, signal.SIGKILL)
sys.exit(alive)
""")
    env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src"))
    assert subprocess.run([sys.executable, str(tmp_path / "t.py")], env=env, timeout=60).returncode == 0


def test_a_temporary_path_is_known_before_it_is_there(tmp_path, monkeypatch):
    seen, mkdir = [], os.mkdir
    monkeypatch.setattr(os, "mkdir", lambda path, *mode: seen.append(path in extractor.unfinished) or mkdir(path, *mode))
    path = extractor.temporary_folder("x-", str(tmp_path))
    assert seen == [True] and os.stat(path).st_mode & 0o777 == 0o700 and os.path.dirname(path) == str(tmp_path)
    extractor.remove_unfinished(path)
    assert not os.path.exists(path) and path not in extractor.unfinished
    # a path from tempfile is there before anybody can note it
    for folder, _, files in os.walk(os.path.join(ROOT, "src")):
        for name in files:
            if name.endswith(".py"):
                with open(os.path.join(folder, name), encoding="utf-8") as f:
                    assert not {"mkstemp(", "mkdtemp("} & set(f.read().replace("tempfile.", " ").replace("(", "( ").split()), name


def test_a_run_ends_when_a_worker_is_killed_in_the_middle_of_its_work(tmp_path):
    """It may have held the lock of the results: on Python 3.6 the run waited for ever."""
    (tmp_path / "t.py").write_text("""
import os, signal, sys
from supportutils_scrub import cli, parallel
def held(_):
    pool._result_queue._wlock.acquire()
    os.kill(os.getpid(), signal.SIGKILL)
cli._clean_up_on_signals()
pool = parallel.ProcessPoolExecutor(max_workers=3)
try:
    with pool:
        pool.submit(held, 1).result()
except RuntimeError as e:
    sys.exit('was killed' not in str(e))
""")
    env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src"))
    assert subprocess.run([sys.executable, str(tmp_path / "t.py")], env=env, timeout=30).returncode == 0


@pytest.mark.skipif(not shutil.which("zstd"), reason="zstd is not installed")
def test_an_interrupted_verify_leaves_no_unpacked_file(tmp_path):
    """A .zst in an archive is written out for zstd, and what is verified may be an original."""
    text = "".join(LOGIN % ("jdoe%x" % (i * 7919)) for i in range(300000))
    (tmp_path / "messages").write_text(text)
    subprocess.run(["zstd", "-q", "--rm", str(tmp_path / "messages")], check=True)
    (tmp_path / "in").mkdir()
    with tarfile.open(str(tmp_path / "in" / "logs.tar"), "w") as t:
        t.add(str(tmp_path / "messages.zst"), "messages.zst")
    (tmp_path / "tmp").mkdir()
    (tmp_path / "m.json").write_text(json.dumps({"user": {"jdoe0": "user1"}}))
    args = "--mappings", tmp_path / "m.json", "--verify-output", tmp_path / "in"
    p = start(tmp_path, *args, TMPDIR=str(tmp_path / "tmp"))
    seen = set()
    end = time.time() + 1.5
    while p.poll() is None and time.time() < end:
        seen.update(os.listdir(str(tmp_path / "tmp")))
        time.sleep(0.002)
    assert p.poll() is None
    p.send_signal(signal.SIGTERM)
    p.communicate(timeout=60)
    assert p.returncode == 1 and not seen and os.listdir(str(tmp_path / "tmp")) == []
    (tmp_path / "messages.zst").unlink()
    (tmp_path / "in" / "logs.tar").unlink()
    (tmp_path / "messages").write_text("ssh jdoe0@x\n")
    subprocess.run(["zstd", "-q", "--rm", str(tmp_path / "messages")], check=True)
    with tarfile.open(str(tmp_path / "in" / "logs.tar"), "w") as t:
        t.add(str(tmp_path / "messages.zst"), "messages.zst")
    code, out, err = run(tmp_path, *args)
    assert code == 3 and "jdoe0" in out + err


def test_a_worker_leaves_a_signal_that_the_run_ignores(tmp_path):
    """kill of the whole group, under trap '' TERM"""
    (tmp_path / "t.py").write_text("""
import signal, sys
from supportutils_scrub import cli, parallel
signal.signal(signal.SIGTERM, signal.SIG_IGN)
cli._clean_up_on_signals()
def found():
    return signal.getsignal(signal.SIGTERM)
with parallel.ProcessPoolExecutor(max_workers=1) as pool:
    sys.exit(pool.submit(found).result() != signal.SIG_IGN)
""")
    env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src"))
    assert subprocess.run([sys.executable, str(tmp_path / "t.py")], env=env, timeout=30).returncode == 0
