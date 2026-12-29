"""A secret learned behind its name is replaced in every other text as well,
when it is long and looks random."""

import bz2
import gzip
import json
import lzma
import os
import re
import subprocess
import sys

import pytest

from supportutils_scrub import parallel, processor
from supportutils_scrub.modes import archive, folder
from supportutils_scrub.password_scrubber import looks_random
from supportutils_scrub.processor import _SCRUB_INFO_HEADER, FileProcessor
from supportutils_scrub.scrub_config import ScrubConfig
from supportutils_scrub.verify import verify_scrubbed_folder

from test_every_mode_learns import in_mode, packed, tree
from test_fastsub import takes_linear_time
from test_review_modes import _args, _Logger, _mappings_file, _saved_mapping

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KEY, GUID = "7411_02_demo_15_6_prod-key1_main", "0a1b2c3d-1111-4222-8333-445566778899"
TOKEN, COOKIE = "Zq8xT2vLk9Wm4RbY7nPc3HsD6fGj1KtA", "k3x9q2mz7p1v5t8w4r6y"
# a run with it gives the same pseudonyms whatever --jobs is
SEED = {"det_key": "00" * 16, "state": {"hashed": True}}
CASE = {
    "a/y2log.txt": f"<sysconfig_value>{KEY}</sysconfig_value>\nup\n",
    "basic-environment.txt": f"<name>{KEY}</name> old_{KEY}.bak x{KEY} {KEY}2 {KEY.upper()}\n",
    "boot.txt": f"Agent with Device ID [{GUID}] was connected\nid {GUID}\\n{GUID}\n",
    "calls.log": f"sent {TOKEN}, session {COOKIE}\n",
    "words.txt": "Basesystem_Module_15_SP6_x86_64 Sommerwind Winter7Haus correcthorsebatterystaple2026\n",
    "zz/etc.txt": f'X_ACTIVATION_KEY="{KEY}"\nrocommunity {GUID} localhost\nAuthorization: Bearer {TOKEN}\n'
                  f"Cookie: sid={COOKIE}\n"
                  "DB_PASSWORD=Basesystem_Module_15_SP6_x86_64\nAPP_PASSWORD=Sommerwind\nMY_PASSWORD=Winter7Haus\n"
                  "ALT_PASSWORD=correcthorsebatterystaple2026\n"}


def scrubbed(tmp_path, files, name="case", **kw):
    kw = kw if "mappings" in kw else dict(kw, mappings=_mappings_file(tmp_path, SEED))
    folder.run_folder_mode(_args([tree(tmp_path / name, files)], tmp_path, **kw), _Logger())
    return {f: (tmp_path / (name + "_scrubbed") / f).read_bytes().decode() for f in files}


def test_a_password_behind_the_login_end_to_end(tmp_path):
    """The secret stayed behind the pseudonym of the login, and --verify said nothing."""
    text = ("Dec 27 10:32:11 h1 app[7]: db user=jdoesmith:Geheim77x\nDec 27 10:32:12 h1 app[7]: user=system_u:system_r:unconfined_t:s0 ok\n"
            "x --user jdoesmith:Geheim77x h\nproxy-passwd= proxy-user=\n/var/lib/hdb/QX4/hdbdaemon@30000.pid\n"
            "/usr/lib64/firefox/browser/features/pictureinpicture@mozilla.org.xpi\n"
            "/usr/share/gnome-shell/extensions/window-list@gnome-shell-extensions.gcampax.github.com/metadata.json\n")
    out = scrubbed(tmp_path, {"messages.txt": text, "etc.txt": "db_user=ajroe:Geheim88y\n",
                                   "pod.txt": "command:\n- app\n- --user\n- jdoesmith:Geheim77x\n- x\napp --user \\\n  ajroe:Geheim88y\n"
                                              'a0="x" a1="--user" a2="jdoesmith:Geheim77x"\nx --user "Jane Doe:Geheim99z"\n'})
    log, conf = out["messages.txt"], out["etc.txt"]
    for name in "jdoesmith", "ajroe", "Geheim", "Jane":
        assert name not in log + conf + out["pod.txt"]
    assert log.count("scrubbed_pass_") == 2 and "user=system_u:system_r:" in log
    assert log.endswith(text.partition(" h\n")[2])
    assert not verify_scrubbed_folder(str(tmp_path / "case_scrubbed"), {}, check_identity=False, jobs=1)
    doubt = scrubbed(tmp_path, {"messages.txt": "Dec 27 10:32:11 h1 app[7]: db user=jdoesmith:sommerwind\n"}, "doubt")
    assert "sommerwind" in doubt["messages.txt"]
    found = verify_scrubbed_folder(str(tmp_path / "doubt_scrubbed"), {}, check_identity=False, jobs=1)
    assert [(f["category"], f["value"]) for f in found] == [("unlisted password", "sommerwind")]


def secrets(mapping):
    return {**mapping.get("cloud_token", {}), **mapping.get("auth", {}), **mapping["password"]}


@pytest.mark.parametrize("value", [
    KEY, GUID, GUID.upper(), TOKEN, COOKIE, "9f86d081884c7d65", "Xk9#mPq2$vLw7Z", "1-9f86d081884c7d659a2feaa0c55ad015",
    "qT7+xW2/bN9kLm4RvY8zPc3HsD6fGj1K", "web01-9f86d081884c7d659a2feaa0c55ad015",
    "sdW/eSenMJlOUEj/ZcDHj9uSXw0+GiG8j7XQ0ObbKNU=", "/sWeSenMJlOUEj7ZcDHj9uSXw0+GiG8j7XQ0ObbK", "libWeSenMJlOUEj7ZcDHj9uSXw0GiG8j7XQ0ObbKNUs=",
    "h1l19f.rkz81snjwofmhlla", "1a2345.7rkz81snjwofmhll", "VK7JG-NPHT2-C97JM-9MPG4-3V66T", "a1b2-c3d4-e5f6-a7b8-c9d0"])
def test_long_and_random(value):
    assert looks_random(value)


@pytest.mark.parametrize("value", [
    "Basesystem_Module_15_SP6_x86_64", "sle-module-basesystem15-sp6-pool", "SUSE-Linux-Enterprise-Server-15-SP5", "Winter7Haus",
    "correcthorsebatterystaple", "correcthorsebatterystaple2026", "Sommer2026Winterwind", "Xk9#mPq2$v", "123456789012345678",
    "/var/lib/app/9f86d081884c7d65", "data/9f86d081884c7d65/key", "9f86d081884c7d659a2f.conf", "9f86d081884c7d659a2f.example.com",
    "https://192.0.2.7/9f86d081884c7d65", "5.14.21-150500.55.19-default", "6.4.0-150600.23.g9f86d08a1-default", "python311-base-3.11.4",
    "2026-12-26T19:18:25Z", "20261226T191825Z", "2026_12_26_19_18_db1", "4096000000MiB", "720h30m15s10ms", "192.168.100.200:8080",
    "192-168-100-200-eth0", "0000:00:1f.6-pci-1", "15-SP6-x86_64-Pool-15", "0x7ffd1234ab5678cd", "aes256gcm16-prfsha256-ecp256",
    "ecdsa-sha2-nistp256-cert-v01@openssh.com", "rsc_SAPHana_S01_HDB00", "60-persistent-storage-scsi3", "aaaaaaaa1111",
    "00000000-0000-0000-0000-000000000000", "host-12.dom1.aab", "email_40544ee7fe02@scrubbed.local", "scrubbed_pass_40544ee7fe02",
    "a phrase of 9f86d081884c7d65 words", "SapS4HanaDb01", "libQt6Core5Compat6", "kernel-default-9f86d081", "", "x",
    "/usr/include/c++/13/bits/Stdexcept", "usr/share/doc/packages/gtk2+/README", "data/c++/9f86d081884c7d65a2f0", "srv/App2/config/Main/value=",
    "python.site3packagesabc", "150600.23g4f86d0818defa", "system.containersslice1", "node1-node2-node3-node4", "eth0-ens1-bond-br12-vlan",
    "100g-200g-400g-800g", "db1a-db1b-db2a-db2b", "2026-1226-1918-25ab", "SLES-15SP-6x86-Pool", "west1-east2-north-south", "10ge-25ge-40gb-1tbs",
    "svc_backup_2024", "WEB01SAPPRD$", "gitlab+deploy-token-12345", "jenkins-deploy-user2", "robot$proj+builder01"])
def test_a_name_a_number_or_in_doubt(value):
    assert not looks_random(value)


def test_the_rule_is_linear():
    for text in "a1" * 20_000, "/" * 40_000, "ab/" * 20_000, "1h" * 20_000, "_1" * 20_000, "7411_1" * 9000, "aA" * 20_000, "a1b2-" * 9000, "aB3+/" * 9000:
        assert takes_linear_time(looks_random, text), text[:9]


def test_what_only_the_last_file_names_is_replaced_in_all(tmp_path):
    one, four = (scrubbed(tmp_path, CASE, f"case{jobs}", jobs=jobs) for jobs in (1, 4))
    assert one == four
    fakes = secrets(json.loads(next((tmp_path / "ds").glob("*_mappings.json")).read_text()))
    key, guid, token, cookie = (fakes[v] for v in (KEY, GUID, TOKEN, COOKIE))
    head = _SCRUB_INFO_HEADER
    assert one["a/y2log.txt"] == f"{head}<sysconfig_value>{key}</sysconfig_value>\nup\n"
    # but not as a part of a longer word
    assert one["basic-environment.txt"] == f"{head}<name>{key}</name> old_{key}.bak x{KEY} {KEY}2 {KEY.upper()}\n"
    assert one["boot.txt"] == f"{head}Agent with Device ID [{guid}] was connected\nid {guid}\\n{guid}\n"
    assert one["calls.log"] == f"{head}sent {token}, session {cookie}\n"
    assert one["words.txt"] == CASE["words.txt"]
    assert one["zz/etc.txt"].startswith(f'{head}X_ACTIVATION_KEY="{key}"\nrocommunity {guid} localhost\nAuthorization: Bearer {token}\n')


@pytest.mark.parametrize("jobs", [1, 4])
def test_a_guid_and_hex_digits_are_the_same_in_either_case(tmp_path, jobs):
    hexa = "9F86D081884C7D659A2FEAA0C55AD015"
    files = {"a.txt": f"Device ID [{GUID.upper()}]\nkey {hexa.lower()} read, {TOKEN.lower()}\n",
             "zz.txt": f"rocommunity {GUID} localhost\nAPI_TOKEN={hexa}\nDB_PASSWORD={TOKEN}\n"}
    out = scrubbed(tmp_path, files, jobs=jobs, mappings=None)
    known = secrets(_saved_mapping(tmp_path))
    assert out["a.txt"] == f"{_SCRUB_INFO_HEADER}Device ID [{known[GUID]}]\nkey {known[hexa]} read, {TOKEN.lower()}\n"


def test_verify_finds_a_guid_in_the_other_case(tmp_path):
    mapping = {"password": {GUID: "scrubbed_pass_1", TOKEN: "scrubbed_pass_2", "abc123": "scrubbed_pass_3"},
               "auth": {"9F86D081884C7D659A2FEAA0C55AD015": "SCRUBBED_SECRET_1"}}
    src = tree(tmp_path / "out", {"a.txt": f"{GUID.upper()}\n{TOKEN.lower()} ABC123\n9f86d081884c7d659a2feaa0c55ad015\n"})
    found = verify_scrubbed_folder(str(src), mapping, config=ScrubConfig(), jobs=1)
    assert sorted((f["category"], f["line"]) for f in found) == [("credential", 3), ("password", 1)], found


@pytest.mark.parametrize("jobs", [1, 4])
def test_a_token_that_is_the_login_of_a_url(tmp_path, jobs):
    token = "b7f3c9d2e8a14f60915c3d7e2b8a4f61"
    out = scrubbed(tmp_path, {"a.txt": f"using {token} now, buildservice01 said\n",
                              "zz.txt": f"baseurl=https://{token}@git.example.com/repo\nurl=https://buildservice01@git.example.com/repo\n"}, jobs=jobs)
    assert re.search(r"\nusing SCRUBBED_LOGIN_\w+ now, buildservice01 said\n$", out["a.txt"])


def test_a_big_log_is_read_in_pieces(tmp_path, monkeypatch):
    """The first pass reads it in pieces too when there are more jobs."""
    monkeypatch.setattr(processor, "_SEG_BYTES", 4096)
    real, sizes = processor.SecretProcessor._run_chain, []

    def run(self, text, *a):
        sizes.append(len(text))
        return real(self, text, *a)
    monkeypatch.setattr(processor.SecretProcessor, "_run_chain", run)
    log = f"row {KEY}\n" * 500
    out = scrubbed(tmp_path, {"a.log": log, "z.txt": f"X_KEY={KEY}\n"})
    assert KEY not in out["a.log"] and out["a.log"].count("\n") == 500 + _SCRUB_INFO_HEADER.count("\n")
    assert len(log) > 3 * 4096 and max(sizes) <= 2 * 4096


HEXED = f"app\0{KEY}".encode().hex().upper()
BIG = {"a.log": f"row caf\u00e9 {KEY}\r\n" * 900 + "up\n" * 9000 + f"type=PROCTITLE msg=audit(1.2:3): proctitle={HEXED}\n" + KEY,
       "b.log": "up 1\n" * 9000, "web.log": f"2026-01-01T10:00:01 192.0.2.7 {KEY}\n" * 900, "z.txt": f"X_KEY={KEY}\n"}


def test_several_processes_share_a_big_log(tmp_path, monkeypatch):
    alone = scrubbed(tmp_path, BIG, "alone", jobs=1)
    monkeypatch.setattr(parallel, "_CHUNK_THRESHOLD", 4096)
    real, log = parallel._replace_chunk, tmp_path / "chunks"
    log.write_text("")

    def chunk(payload):
        with open(log, "a") as f:
            f.write(os.path.basename(payload[0]) + "\n")
        return real(payload)
    chunk.__name__ = chunk.__qualname__ = "_replace_chunk"
    chunk.__module__ = parallel.__name__
    monkeypatch.setattr(parallel, "_replace_chunk", chunk)
    shared = scrubbed(tmp_path, BIG, "shared", jobs=4)
    assert shared == alone and KEY not in "".join(shared.values()) and HEXED not in shared["a.log"]
    assert shared["b.log"] == BIG["b.log"]
    assert all(shared[n].count("# INFO") == 1 for n in ("a.log", "web.log"))
    assert all(log.read_text().count(n) > 5 for n in ("a.log", "b.log", "web.log"))
    assert sorted(p.name for p in (tmp_path / "shared_scrubbed").iterdir()) == sorted(BIG)


def test_a_big_log_with_a_piece_that_fails_does_not_ship(tmp_path, monkeypatch):
    monkeypatch.setattr(parallel, "_CHUNK_THRESHOLD", 4096)
    real = processor.SecretProcessor._scrub_content

    def flaky(self, text, basename, logger):
        if basename == "a.log" and text.endswith(KEY):
            raise ValueError("no")
        return real(self, text, basename, logger)
    monkeypatch.setattr(processor.SecretProcessor, "_scrub_content", flaky)
    with pytest.raises(SystemExit) as stop:
        scrubbed(tmp_path, BIG, jobs=4)
    assert stop.value.code
    assert sorted(p.name for p in (tmp_path / "case_scrubbed").iterdir()) == sorted(set(BIG) - {"a.log"})


@pytest.mark.parametrize("jobs", [1, 4])
def test_verify_finds_nothing(tmp_path, jobs):
    files = {k: v for k, v in CASE.items() if k != "words.txt"}
    files["zz/etc.txt"] = files["zz/etc.txt"].split("DB_PASSWORD")[0]
    files["basic-environment.txt"] = f"<name>{KEY}</name>\n"
    # as the audit system writes a command
    files["audit.log"] = "type=PROCTITLE msg=audit(1.2:3): proctitle=%s\n" % f"app\0{KEY}".encode().hex().upper()
    scrubbed(tmp_path, files, jobs=jobs, mappings=None)
    assert verify_scrubbed_folder(str(tmp_path / "case_scrubbed"), _saved_mapping(tmp_path), config=ScrubConfig(), jobs=1) == []


@pytest.mark.parametrize("jobs", [1, 4])
def test_a_mapping_from_an_earlier_run_counts_as_learned(tmp_path, jobs):
    old = {"password": {KEY: "scrubbed_pass_7", "Sommerwind": "scrubbed_pass_8"}, "cloud_token": {TOKEN: "SCRUBBED_BEARER_3", COOKIE: "SCRUBBED_ACCOUNT_4"}}
    out = scrubbed(tmp_path, {"a.txt": f"{KEY} Sommerwind {TOKEN} {COOKIE} scrubbed_pass_7\n", "b.txt": "up\n"},
                   jobs=jobs, mappings=_mappings_file(tmp_path, old))
    assert out == {"a.txt": f"{_SCRUB_INFO_HEADER}scrubbed_pass_7 Sommerwind SCRUBBED_BEARER_3 {COOKIE} scrubbed_pass_7\n", "b.txt": "up\n"}


@pytest.mark.parametrize("switch, stays", [("obfuscate_password", KEY), ("obfuscate_http_auth", COOKIE)])
def test_a_secret_stays_when_its_kind_does(tmp_path, switch, stays):
    old = {"password": {KEY: "scrubbed_pass_7"}, "auth": {COOKIE: "SCRUBBED_COOKIE_4"}}
    config = ScrubConfig(dataset_dir=str(tmp_path / "ds"), **{switch: False})
    out = scrubbed(tmp_path, {"a.txt": f"{KEY} {COOKIE}\n"}, mappings=_mappings_file(tmp_path, old), cfg=config)
    assert stays in out["a.txt"] and ({KEY, COOKIE} - {stays}).pop() not in out["a.txt"]


@pytest.mark.parametrize("jobs", [1, 4])
def test_a_secret_that_holds_a_name_or_a_serial_number(tmp_path, jobs):
    """In the other file the passes behind the one for passwords have changed it."""
    key = "7411_02_QX4_15_6_dbalpha-key1_9f86d081884c"
    serial = "1a2b3c4d-1111-4222-8333-9a8b7c6d5e4f"
    out = scrubbed(tmp_path, {"a.txt": f"use {key} and tok-9f86d081884c7d659a2f-{serial}.\n",
                              "z.txt": f"/usr/sap/QX4/D00\nX_KEY={key}\nAPI_TOKEN=tok-9f86d081884c7d659a2f-{serial}\nmachine id: {serial}\n"
                                       "Dec 22 10:00:01 dbalpha sshd[11]: Accepted publickey for root from 192.0.2.5 port 22 ssh2\n"}, jobs=jobs)
    assert re.search(r"\nuse scrubbed_pass_\w+ and scrubbed_pass_\w+\.\n$", out["a.txt"])


@pytest.mark.parametrize("jobs", [1, 4])
def test_compressed_logs_and_bytes_that_are_no_text(tmp_path, monkeypatch, jobs):
    monkeypatch.setattr(processor, "_SEG_BYTES", 4096)
    log = (f"row caf\u00e9 {KEY}\r\n" * 2000).encode("latin-1")
    files = {"a.log.gz": gzip.compress(log), "b.log.xz": lzma.compress(log), "c.log.bz2": bz2.compress(log), "d.log": log,
             "sar20261221.xz": lzma.compress(log), "e.log.gz": gzip.compress(b"up\n"), "z.txt": f"X_KEY={KEY}\n"}
    src = tree(tmp_path / "case", files)
    folder.run_folder_mode(_args([src], tmp_path, jobs=jobs), _Logger())
    out = tmp_path / "case_scrubbed"
    fake = _saved_mapping(tmp_path)["password"][KEY].encode()
    for name, unpack in ("a.log.gz", gzip.decompress), ("b.log.xz", lzma.decompress), ("c.log.bz2", bz2.decompress), ("d.log", bytes), ("sar20261221", bytes):
        assert unpack((out / name).read_bytes()) == _SCRUB_INFO_HEADER.encode() + log.replace(KEY.encode(), fake), name
    assert (out / "e.log.gz").read_bytes() == files["e.log.gz"]
    assert sorted(p.name for p in out.iterdir()) == sorted(set(files) - {"sar20261221.xz"} | {"sar20261221"})


@pytest.mark.parametrize("mode", ["file", "folder", "stdin"])
def test_further_on_in_the_same_text(tmp_path, monkeypatch, mode):
    out = in_mode(mode, tmp_path, monkeypatch, "app.log", f"key {KEY} read\nX_KEY={KEY}\n{KEY}\nhost 192.0.2.7\n")
    assert KEY not in out and out.count("scrubbed_pass_1") == 3 and out.count("# INFO") <= 1


@pytest.mark.parametrize("order", [1, -1])
@pytest.mark.parametrize("jobs", [1, 4])
def test_an_archive_and_loose_files_share_their_secrets(tmp_path, order, jobs):
    src = packed(tmp_path / "case7.txz", tree(tmp_path / "in" / "case7", {"a.txt": f"{KEY} {TOKEN}\n", "etc.txt": f"rocommunity {GUID}\n"}))
    logs = tree(tmp_path / "logs", {"a.log": f"{KEY} {GUID} {TOKEN}\n", "b.log": f"X_KEY={KEY}\n", "c.log": f"Authorization: Bearer {TOKEN}\n{GUID}\n"})
    paths = [src, *sorted(logs.iterdir())][::order]
    out = tmp_path / "out"
    archive.run_archive_mode([str(p) for p in paths], _args(paths, tmp_path, output_dir=str(out), unpacked=True, verify=True, jobs=jobs), _Logger())
    known = secrets(_saved_mapping(tmp_path))
    key, guid, token = (known[v] for v in (KEY, GUID, TOKEN))
    assert (out / "case7_scrubbed" / "a.txt").read_text() == f"{_SCRUB_INFO_HEADER}{key} {token}\n"
    assert (out / "a_scrubbed.log").read_text() == f"{_SCRUB_INFO_HEADER}{key} {guid} {token}\n"
    assert (out / "c_scrubbed.log").read_text().endswith(f"\n{guid}\n")


@pytest.mark.parametrize("beside", [False, True])
def test_a_text_that_cannot_be_written_again_does_not_ship(tmp_path, monkeypatch, beside):
    real = FileProcessor.process_file

    def flaky(self, path, *a, **kw):
        return False if isinstance(self, processor.SecretProcessor) and path.endswith(("a.log", "a_scrubbed.log")) else real(self, path, *a, **kw)
    monkeypatch.setattr(FileProcessor, "process_file", flaky)
    logs = tree(tmp_path / "logs", {"a.log": f"{KEY}\n", "b.log": f"X_KEY={KEY}\n"})
    with pytest.raises(SystemExit) as stop:
        if beside:
            paths = sorted(logs.iterdir())
            archive.run_archive_mode([str(p) for p in paths], _args(paths, tmp_path), _Logger())
        else:
            folder.run_folder_mode(_args([logs], tmp_path), _Logger())
    out = logs if beside else tmp_path / "logs_scrubbed"
    assert stop.value.code and not list(out.glob("a_scrubbed.log" if beside else "a.log"))
    assert (logs / "a.log").exists() and list(out.glob("b*"))


def test_without_one_no_text_is_read_again(tmp_path, monkeypatch):
    """The login of a registered system is none: the first pass finds it everywhere."""
    monkeypatch.setattr(processor.SecretProcessor, "process_file", lambda *a: 1 / 0)
    login = "SCC_9f86d081884c7d659a2feaa0c55ad015"
    out = scrubbed(tmp_path, {"a.txt": "Sommerwind\n", "b.txt": "password=Sommerwind\n", "c.txt": f"sent {login}\n",
                              "d.txt": f"baseurl=https://{login}@git.example.com/repo\n"})
    assert out["a.txt"] == "Sommerwind\n" and login not in out["c.txt"] + out["d.txt"]


def test_the_report_says_what_was_replaced(tmp_path):
    scrubbed(tmp_path, {"a.txt": f"{KEY}\n", "b.txt": f"{COOKIE}\n", "c.txt": f"X_KEY={KEY}\nCookie: a={COOKIE}\n"}, report=True)
    [report] = (tmp_path / "ds").glob("*_report.json")
    assert json.loads(report.read_text())["archives"][0]["file_hits"] == {"a.txt": ["password"], "b.txt": ["auth"], "c.txt": ["auth", "password"]}


@pytest.mark.parametrize("jobs", ["1", "4"])
def test_from_the_command_line(tmp_path, jobs):
    """With the logger of the tool, which Python 3.6 cannot send to a worker."""
    src = tree(tmp_path / "case", CASE)
    env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src"))
    done = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "supportutils-scrub"), str(src), "--jobs", jobs, "--no-mappings"],
                          env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
    assert done.returncode == 0, done.stderr
    assert f"<sysconfig_value>{KEY}<" not in (tmp_path / "case_scrubbed" / "a" / "y2log.txt").read_text()
