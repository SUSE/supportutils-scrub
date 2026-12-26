"""How a run ends: its exit code, what it says and which report it writes.
Real runs of the command."""

import json
import lzma
import os
import subprocess
import sys

import pytest

from test_review_modes import _PCAP, _stub_tcprewrite
from test_unfinished_runs import LOGIN, ROOT, packed, run, start, tree

LINE = LOGIN % "jdoesmith"
NOT_ROOT = pytest.mark.skipif(os.getuid() == 0, reason="root may do that")
INPUTS = pytest.mark.parametrize("given", ["logs", "a.log", "logs.tgz"])


def inputs(tmp_path):
    (tmp_path / "a.log").write_text(LINE)
    packed(tmp_path / "logs.tgz", tree(tmp_path / "logs", messages=LINE))
    (tmp_path / "map.json").write_text(json.dumps({"hostname": {"dbalpha": "host-1"}}))


def closed(*fds):
    return ("-c", "import os, sys\nfor fd in %r: os.close(fd)\n"
                  "os.execv(sys.executable, [sys.executable] + sys.argv[1:])" % (fds,),
            os.path.join(ROOT, "bin", "supportutils-scrub"))


@pytest.mark.parametrize("opts, env", [
    (["--nosuch", "logs"], {}), (["logs"], {"SUPPORTUTILS_SCRUB_OPTS": "--nosuch"}),
    (["--config", "gone.conf", "logs"], {}), (["--preload"], {}), (["--rewrite-pcap"], {}),
    (["--rewrite-pcap", "logs"], {}), (["--verify-output", "gone"], {}), (["--verify-output", "logs"], {}),
    (["--mappings", "map.json", "--verify-output", "logs", "logs", "ds"], {}),
    (["--mappings", "map.json", "--verify-output", "logs", "logs.tgz"], {}),
    (["--mappings", "map.json", "--verify-output", "logs", "gone"], {})])
def test_a_wrong_call_is_an_error(tmp_path, opts, env):
    inputs(tmp_path)
    code, _out, err = run(tmp_path, *opts, **env)
    assert code == 1 and err and not (tmp_path / "logs_scrubbed").exists()


@pytest.mark.parametrize("opts, env", [
    (["logs"], {"SUPPORTUTILS_SCRUB_OPTS": "--nosuch"}), (["logs"], {"SUPPORTUTILS_SCRUB_OPTS": "'"}),
    (["--config", "gone.conf", "logs"], {}), (["gone"], {}),
    (["logs"], {"SUPPORTUTILS_SCRUB_OPTS": "--mappings logs.tgz"}),
    (["logs"], {"SUPPORTUTILS_SCRUB_OPTS": "--encrypt-mappings --no-mappings"})])
def test_supportconfig_does_not_pack_what_a_failed_run_left(tmp_path, opts, env):
    """It calls with --quiet, and packs the original data on any code but 0, 2 and 3."""
    inputs(tmp_path)
    code, out, err = run(tmp_path, "--quiet", *opts, **env)
    assert code == 3 and not out and err and not (tmp_path / "logs_scrubbed").exists()


@pytest.mark.parametrize("end", ["raise ValueError('x')", "raise KeyboardInterrupt", "import nosuch"])
@pytest.mark.parametrize("opts, code", [(["--quiet"], 3), ([], 1)])
@pytest.mark.parametrize("when", ["import", "run"])
def test_a_crash_ends_like_any_other_failure(tmp_path, end, opts, code, when):
    if when == "import" and "Value" in end:
        pytest.skip("python itself ends with 1")
    package = tmp_path / "src" / "supportutils_scrub"
    (tmp_path / "bin").mkdir()
    package.mkdir(parents=True)
    script = tmp_path / "bin" / "supportutils-scrub"
    with open(os.path.join(ROOT, "bin", "supportutils-scrub")) as f:
        script.write_text(f.read())
    with open(os.path.join(ROOT, "src", "supportutils_scrub", "main.py")) as f:
        (package / "main.py").write_text(end + "\n" if when == "import" else f.read())
    (package / "__init__.py").write_text("")
    (package / "cli.py").write_text("def main():\n    %s\n" % end)
    assert subprocess.run([sys.executable, str(script), *opts, "logs"], stderr=subprocess.PIPE).returncode == code


@NOT_ROOT
def test_a_configuration_that_cannot_be_read_ends_the_run(tmp_path):
    inputs(tmp_path)
    conf = tmp_path / "mine.conf"
    conf.write_text("obfuscate_private_ip = yes\n")
    conf.chmod(0)
    code, _out, err = run(tmp_path, "--config", conf, "logs")
    assert code == 1 and str(conf) in err and not (tmp_path / "logs_scrubbed").exists()


@INPUTS
def test_a_report_that_cannot_be_written_is_a_warning(tmp_path, given):
    inputs(tmp_path)
    code, _out, err = run(tmp_path, "--report-file", "map.json/r.json", given)
    assert code == 2 and "map.json/r.json" in err


def test_a_report_replaces_only_a_report(tmp_path):
    inputs(tmp_path)
    before = (tmp_path / "logs.tgz").read_bytes()
    code, _out, err = run(tmp_path, "--report-file", "logs.tgz", "a.log")       # its name was left out
    assert code == 2 and "logs.tgz" in err and (tmp_path / "logs.tgz").read_bytes() == before
    assert [run(tmp_path, "--report-file", "r.json", "a.log")[0] for _twice in "ab"] == [0, 0]


def test_runs_of_one_second_keep_their_reports(tmp_path):
    inputs(tmp_path)
    clock = ("import os, sys, time; sys.path.insert(0, %r); from supportutils_scrub import cli; "
             "from supportutils_scrub.modes import file, folder, archive\n"
             "class Now: now = staticmethod(lambda: __import__('datetime').datetime(2026, 12, 24, 12))\n"
             "file.datetime = folder.datetime = archive.datetime = Now\n"
             "sys.argv[0] = 'supportutils-scrub'; cli.main()" % os.path.join(ROOT, "src"))
    (tmp_path / "b.log").write_text(LINE)
    runs = [start(tmp_path, "--report", given, command=("-c", clock)) for given in ("logs", "a.log", "b.log")]
    assert [(p.communicate(timeout=60), p.returncode)[1] for p in runs] == [0, 0, 0]
    assert [len(list((tmp_path / "ds").glob("*" + kind))) for kind in ("_mappings.json", "_report.json", "_audit.json")] == [3, 3, 3]


@pytest.mark.parametrize("given", [["logs", "my.cnf"], ["logs.tgz", "my.cnf"], ["a.log", "my.cnf"]])
def test_a_secret_that_a_later_file_names_is_looked_for_in_every_output(tmp_path, given):
    line = LINE + "rejected Xy12_geheim_77 as too old\n"
    (tmp_path / "a.log").write_text(line)
    packed(tmp_path / "logs.tgz", tree(tmp_path / "logs", messages=line))
    (tmp_path / "my.cnf").write_text("[client]\nuser=jdoesmith\npassword=Xy12_geheim_77\n")
    code, out, err = run(tmp_path, "--verify", *given)
    assert code == 3 and "Xy12_geheim_77" in out, err


@INPUTS
def test_a_report_without_verify_claims_none(tmp_path, given):
    inputs(tmp_path)
    code, _out, _err = run(tmp_path, "--report", given)
    [report] = (tmp_path / "ds").glob("*_report.json")
    assert code == 0 and "verify" not in json.loads(report.read_text())


def test_a_check_writes_its_report(tmp_path):
    inputs(tmp_path)
    check = ["--verify-output", "logs", "--mappings", "map.json"]
    code, out, _err = run(tmp_path, "--report", *check)
    [report] = (tmp_path / "ds").glob("*_report.json")
    assert code == 3 and str(report) in out
    assert json.loads(report.read_text())["verify"]["total_findings"]
    (tmp_path / "map.json").write_text("{}")
    (tmp_path / "logs" / "messages.txt").write_text("up\n")
    assert run(tmp_path, "--report-file", "map.json/r.json", *check)[0] == 2


def test_stdin_says_that_it_writes_no_report(tmp_path):
    p = start(tmp_path, "--report-file", "r.json", "-", stdin=subprocess.PIPE)
    _out, err = p.communicate("up\n", timeout=60)
    assert p.returncode == 2 and "--report" in err and not (tmp_path / "r.json").exists()


@pytest.mark.parametrize("others", [[], ["a.log"]])
def test_output_dir_and_a_folder(tmp_path, others):
    inputs(tmp_path)
    code, _out, err = run(tmp_path, "--output-dir", "out", "logs", *others)
    assert code == 0 and "--output-dir" in err and (tmp_path / "logs_scrubbed").is_dir()


@NOT_ROOT
def test_an_archive_in_a_folder_that_cannot_be_written(tmp_path):
    inputs(tmp_path)
    mount = tmp_path / "mount"
    mount.mkdir()
    (tmp_path / "logs.tgz").rename(mount / "logs.tgz")
    mount.chmod(0o500)
    code, _out, err = run(tmp_path, "--output-dir", "new/out", mount / "logs.tgz")
    mount.chmod(0o700)
    assert code == 0, err
    assert os.listdir(str(tmp_path / "new" / "out")) == ["logs_scrubbed.txz"]


def test_a_folder_scrubbed_in_place_is_named(tmp_path):
    src = tree(tmp_path / "logs_scrubbed", messages=LINE)
    code, out, err = run(tmp_path, "--quiet", src)
    assert code == 0 and out == "%s\n" % src
    assert "in place" in err and "jdoesmith" not in (src / "messages.txt").read_text()


@pytest.mark.parametrize("fds", [(1,), (2,), (1, 2)])
def test_a_run_without_standard_output(tmp_path, fds):
    inputs(tmp_path)
    assert run(tmp_path, "logs", command=closed(*fds))[0] == 0
    assert (tmp_path / "logs_scrubbed" / "messages.txt").exists()


def test_no_message_in_the_scrubbed_text(tmp_path):
    p = start(tmp_path, "-", stdin=subprocess.PIPE, command=closed(2))
    assert p.communicate("up\n", timeout=60)[0] == "up\n" and p.returncode == 0


def test_a_capture_with_nothing_to_map_is_not_a_success(tmp_path):
    inputs(tmp_path)
    (tmp_path / "a.cap").write_bytes(_PCAP)
    tool = ["--tcprewrite-path", _stub_tcprewrite(tmp_path)]
    code, out, err = run(tmp_path, "--rewrite-pcap", "--mappings", "map.json", "--pcap-in", "a.cap", *tool)
    assert code == 1 and "IPv4" in err and "success" not in out
    (tmp_path / "a.log").write_text("up\n")
    code, _out, err = run(tmp_path, "a.log", "a.cap", *tool)
    assert code == 2 and "a.cap" in err and "IPv4" in err
    assert not (tmp_path / "a_scrubbed.cap").exists()


@NOT_ROOT
def test_a_report_to_a_device(tmp_path):
    inputs(tmp_path)
    assert run(tmp_path, "--report-file", os.devnull, "logs")[0] == 0


@pytest.mark.parametrize("jobs", [1, 2])
@INPUTS
def test_the_report_says_what_each_file_held(tmp_path, given, jobs):
    (tmp_path / "logs").mkdir()
    for name in ("var/dbalpha/messages", "var/dbalpha/more"):
        (tmp_path / "logs" / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / "logs" / name).write_text(LINE)
    with lzma.open(str(tmp_path / "logs" / "sar20261221.xz"), "wt") as f:       # written plain
        f.write(LINE)
    (tmp_path / "logs" / "uptime").write_text("up\n")
    packed(tmp_path / "logs.tgz", tmp_path / "logs")
    (tmp_path / "a.log").write_text(LINE)
    code, _out, err = run(tmp_path, "--report", "--jobs", jobs, given)
    [report] = (tmp_path / "ds").glob("*_report.json")
    [one] = json.loads(report.read_text())["archives"]
    held = ["hostname", "ip", "user"]
    assert code == 0, err
    assert one["file_hits"] == ({"a_scrubbed.log": held} if given == "a.log" else
                                {"var/host-1/messages": held, "var/host-1/more": held, "sar20261221": held})


@pytest.mark.parametrize("jobs, hosts", [("1", "hosts"), ("2", "network.txt")])
def test_a_person_whom_an_address_names_is_reported(tmp_path, jobs, hosts):
    (tmp_path / "logs").mkdir()
    for name, text in [(hosts, "# /etc/hosts\n192.0.2.7 web07.corp.example.net web07\n"), ("basic-environment.txt", "\n"),
                       ("app.log", "mueller called jschmidt\n"),
                       ("mail", "to=<mueller@example.net>, cc=<jschmidt@mx01.example.org>\n")]:
        (tmp_path / "logs" / name).write_text(text)
    code, out, err = run(tmp_path, "--verify", "--jobs", jobs, "logs")
    assert code == 2 and "mueller" in out and "jschmidt" not in out, out + err
    [mapping] = (tmp_path / "ds").glob("*_mappings.json")
    code, out, err = run(tmp_path, "--verify-output", "logs_scrubbed", "--mappings", str(mapping))
    assert code == 2 and "mueller" in out and "jschmidt" not in out, out + err
