"""The name of a file or a folder gets the rules its text gets: an account, a
keyword or an address in it is replaced, a name supportconfig gave stays."""

import lzma
import re
import tarfile

import pytest

from supportutils_scrub import verify
from supportutils_scrub.modes import archive, folder
from supportutils_scrub.modes import file as file_mode
from supportutils_scrub.learn import Names
from supportutils_scrub.pipeline import build_chain, scrub_name
from supportutils_scrub.scrub_config import ScrubConfig
from supportutils_scrub.verify import verify_scrubbed_folder

from test_review_modes import _args, _Logger, _saved_mapping

NO_USER = "#==[ Command ]======================================#\n# /usr/bin/id %s\nid: no such user\n"
LOGIN = "Dec 22 10:00:01 dbalpha sshd[11]: Accepted publickey for jdoesmith from 203.0.113.10 port 22 ssh2\n"
CAPTURE = {
    "basic-environment.txt": "Linux dbalpha 5.14.21-150500.55-default #1 SMP\n",
    "messages.txt": LOGIN, "ldap.txt": "ldap\n", "docker.txt": "none\n",
    "podman-jdoesmith.txt": NO_USER % "jdoesmith", "podman-root.txt": NO_USER % "root",
    "notes-jdoesmith.txt": "none\n", "samba.txt": "none\n",
    "podman/jdoesmith-container-app1.txt": "app1\n",
    "updates-curl-trace_203.0.113.10.txt": "none\n",
    "plugin-zebraproj.txt": "zebraproj\n", "zebraproj/dbalpha.log.xz": lzma.compress(b"up\n"),
}
SEEDS = {"keywords": "zebraproj", "username": "ldap,samba"}


def capture(tmp_path):
    root = tmp_path / "in" / "scc_dbalpha_zebraproj_261222"
    for name, text in CAPTURE.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_bytes(text if isinstance(text, bytes) else text.encode())
    return root


def names(root):
    return sorted(str(p.relative_to(root)) for p in root.rglob("*") if p.is_file())


@pytest.mark.parametrize("mode", ["folder", "archive", "txz"])
def test_the_names_in_a_capture(tmp_path, mode):
    src = capture(tmp_path)
    if mode == "txz":
        with tarfile.open(str(src) + ".txz", "w:xz") as t:
            t.add(str(src), arcname=src.name)
        src = tmp_path / "in" / (src.name + ".txz")
    args = _args([src], tmp_path, verify=True, **SEEDS)
    if mode == "folder":
        folder.run_folder_mode(args, _Logger())
    else:
        archive.run_archive_mode([str(src)], args, _Logger())
    [out] = [p for p in src.parent.iterdir() if "_scrubbed" in p.name]
    assert out.name.startswith("scc_host-1_keyword_1_261222_scrubbed")
    if mode == "txz":
        with tarfile.open(str(out)) as t:
            t.extractall(str(tmp_path / "out"))
        [out] = (tmp_path / "out").iterdir()
    learned = _saved_mapping(tmp_path)
    user, address = learned["user"]["jdoesmith"], learned["ip"]["203.0.113.10"]
    assert names(out) == sorted([
        "basic-environment.txt", "messages.txt", "ldap.txt", "docker.txt", "podman-root.txt",
        "samba.txt", f"notes-{user}.txt", f"podman-{user}.txt", f"podman/{user}-container-app1.txt",
        f"updates-curl-trace_{address}.txt", "plugin-keyword_1.txt", "keyword_1/host-1.log.xz"])


HOSTS = ["web17.corp.example.com.log", "web18.corp.example.com/messages", "old/web19.corp.example.com_20261222.log.1",
         "messages-web20.corp.example.com", "messages_web21.corp.example.com"]


@pytest.mark.parametrize("mode", ["folder", "archive", "txz", "jobs"] + HOSTS)
def test_the_full_name_of_a_host_only_a_file_or_folder_name_shows(tmp_path, mode):
    """A log server keeps a file or a folder for each machine."""
    src = tmp_path / "in" / "web16.corp.example.com"
    for name in HOSTS:
        (src / name).parent.mkdir(parents=True, exist_ok=True)
        (src / name).write_text("up\n")
    given = [src / mode] if mode in HOSTS else [src]
    if mode == "txz":
        given = [tmp_path / "in" / "web16.corp.example.com.txz"]
        with tarfile.open(str(given[0]), "w:xz") as t:
            t.add(str(src), arcname=src.name)
    args = _args(given, tmp_path, verify=True, jobs=2 if mode == "jobs" else 1)
    if mode in HOSTS and not given[0].is_dir():
        file_mode.run_file_mode(args, _Logger())
    elif mode in ("archive", "txz"):
        archive.run_archive_mode([str(p) for p in given], args, _Logger())
    else:
        folder.run_folder_mode(args, _Logger())
    [out] = [p for p in given[0].parent.iterdir() if "_scrubbed" in p.name]
    if mode == "txz":
        with tarfile.open(str(out)) as t:
            assert not [n for n in t.getnames() if "example" in n]
    else:
        assert "example" not in out.name + "".join(str(p.relative_to(out)) for p in out.rglob("*"))
    assert ("corp.example.com" in _saved_mapping(tmp_path)["domain"]) is (mode != HOSTS[1])      # its folder is not in the output


@pytest.mark.parametrize("name", ["web18/x.txt", "old/web18/x.txt", "web18_old/x.txt", "web18.log_scrubbed/x.txt", "web18_scrubbed.txt", "messages-web18_scrubbed"])
@pytest.mark.parametrize("form", ["folder", "txz", "file"])
def test_a_host_only_the_name_of_a_folder_shows_is_reported(tmp_path, name, form):
    (tmp_path / "case7" / name).parent.mkdir(parents=True)
    (tmp_path / "case7" / name).write_text("up\n")
    given = tmp_path / "case7"
    if form == "file":
        given = given / name
    if form == "txz":
        given = tmp_path / "case7.txz"
        with tarfile.open(str(given), "w:xz") as t:
            t.add(str(tmp_path / "case7"), arcname="case7")
    found = verify_scrubbed_folder(str(given), {"hostname": {"web17": "host-1"}}, config=ScrubConfig())
    assert [(f["category"], f["value"]) for f in found] == ([] if form == "file" and "/" in name else [("unlisted host name", "web18")])


def test_a_host_only_the_name_of_an_archive_shows_is_reported(tmp_path):
    (tmp_path / "x.txt").write_text("up\n")
    with tarfile.open(str(tmp_path / "web18.txz"), "w:xz") as t:
        t.add(str(tmp_path / "x.txt"), arcname="x.txt")
    found = verify_scrubbed_folder(str(tmp_path / "web18.txz"), {"hostname": {"web17": "host-1"}}, config=ScrubConfig())
    assert [(f["category"], f["value"]) for f in found] == [("unlisted host name", "web18")]


def test_what_stands_in_front_of_a_host_in_a_name_stays(tmp_path):
    src = tmp_path / "case7"
    for name in ("messages-web17.corp.example.com", "ssl-access-web17.corp.example.com.log", "home/jdoesmith/web17", "home/j_doe/notes.txt"):
        (src / name).parent.mkdir(parents=True, exist_ok=True)
        (src / name).write_text("Dec 22 10:00:01 web17 sshd[1]: Server listening on 0.0.0.0 port 22.\n")
    folder.run_folder_mode(_args([src], tmp_path), _Logger())
    learned = _saved_mapping(tmp_path)
    fake, homes = "host-1." + learned["domain"]["corp.example.com"], learned["user"]
    assert names(tmp_path / "case7_scrubbed") == sorted([
        f"messages-{fake}", f"ssl-access-{fake}.log", f"{homes['home/jdoesmith']}/host-1", f"{homes['home/j_doe']}/notes.txt"])
    with tarfile.open(str(tmp_path / "x.txz"), "w:xz") as t:
        t.add(str(src), arcname="case7")
    for given in (src, tmp_path / "x.txz"):
        found = verify_scrubbed_folder(str(given), {"user": homes}, config=ScrubConfig(), check_patterns=False)
        assert {f["value"] for f in found} == {"home/jdoesmith", "home/j_doe"}


@pytest.mark.parametrize("given, path", [
    ("case7", "home/jdoesmith/.bash_history"), ("case7", "web01/home/jdoesmith/x"), ("case7", "home/jdoesmith/"),
    ("home", "jdoesmith/.bash_history"), ("home", "jdoesmith/x"), ("home", "jdoesmith/"),
    ("case7", "home/home/jdoesmith/x"), ("home", "home/jdoesmith/x"), ("case7", "home/EXCORP/jdoesmith/x"), ("home", "EXCORP/jdoesmith/x"), ("case7", "home/corp.example.org/jdoesmith/x"),
    ("case7", "var/spool/cron/tabs/jdoesmith"), ("case7", "var/spool/mail/jdoesmith"), ("case7", "run/faillock/jdoesmith"),
    ("var", "spool/mail/jdoesmith"), ("case7", "web17.example.org/"), ("case7", "usr/sap/QX4/D00/work/dev_w0"), ("usr", "sap/QX4/D00/x")])
@pytest.mark.parametrize("form", ["folder", "txz", "txz in a folder", "jobs"])
def test_the_account_whose_home_or_file_is_in_the_output(tmp_path, given, path, form):
    src = tmp_path / "in" / given
    for name in (path, "etc/x.conf"):
        (src / name if path.endswith("/") else (src / name).parent).mkdir(parents=True, exist_ok=True)
        if not (src / name).is_dir():
            (src / name).write_text("up\n")
    if "txz" in form:
        with tarfile.open(str(tmp_path / "x.txz"), "w:xz") as t:
            t.add(str(src), arcname=given)
        src = tmp_path / "x.txz"
        if form != "txz":
            src = tmp_path / "all"
            src.mkdir()
            (tmp_path / "x.txz").rename(src / "x.txz")
    args = _args([src], tmp_path, jobs=2 if form == "jobs" else 1)
    args._preloaded_config.obfuscate_sap_sid = True
    if form == "txz":
        archive.run_archive_mode([str(src)], args, _Logger())
        [out] = tmp_path.glob("*_scrubbed.txz")
        with tarfile.open(str(out)) as t:
            left = t.getnames()
    else:
        folder.run_folder_mode(args, _Logger())
        [out] = src.parent.glob("*_scrubbed")
        left = [str(p.relative_to(out)) for p in out.rglob("*")]
    assert len(left) >= 3 and not re.findall("jdoe|EXCORP|example|QX4", "\n".join(left))


def test_a_folder_home_of_a_program_has_no_accounts(tmp_path):
    src = tmp_path / "case7"
    files = ["pages/home/index.tsx", "src/app/home/home.component.ts", "views/home/HomePage.vue"]
    for name in files:
        (src / name).parent.mkdir(parents=True)
        (src / name).write_text("up\n")
    folder.run_folder_mode(_args([src], tmp_path), _Logger())
    assert names(tmp_path / "case7_scrubbed") == files


@pytest.mark.parametrize("given", ["case7/home", "home", "home_scrubbed", "case7/Users"])
def test_an_account_only_the_name_of_its_home_shows_is_reported(tmp_path, given):
    (tmp_path / given / "jdoesmith").mkdir(parents=True)
    (tmp_path / given / "user1").mkdir()
    for known in {}, {"user": {"home/jdoesmith": "home/user1"}}:
        found = verify_scrubbed_folder(str(tmp_path / given.split("/")[0]), known, config=ScrubConfig())
        assert [f["category"] for f in found] == ["username in file name" if known else "unlisted user name"]


def test_the_first_word_of_a_name_is_no_setting(tmp_path):
    src = tmp_path / "case8"
    src.mkdir()
    for name in ("search_label.mod", "host_conf.aug", "remote_add.tcl", "hosts_access.aug", "server_web18.cfg"):
        (src / name).write_text("up\n")
    folder.run_folder_mode(_args([src], tmp_path), _Logger())
    learned = _saved_mapping(tmp_path)
    assert not learned["domain"] and not learned["hostname"]


def test_an_account_only_a_file_name_shows_is_learned(tmp_path):
    src = capture(tmp_path)
    (src / "messages.txt").write_text("none\n")
    (src / "etc.txt").write_text("owner jdoesmith\n")
    folder.run_folder_mode(_args([src], tmp_path), _Logger())
    [out] = [p for p in src.parent.iterdir() if "_scrubbed" in p.name]
    assert "jdoesmith" not in "".join(names(out)) + (out / "etc.txt").read_text()


@pytest.mark.parametrize("jobs", [1, 2])
def test_an_address_only_a_file_name_shows_is_replaced(tmp_path, monkeypatch, jobs):
    monkeypatch.setattr(verify, "_SAFE_IPV4_ALWAYS", verify._SAFE_IPV4_ALWAYS[:-3])
    src = tmp_path / "scc_web01"
    for name in ("203.0.113.20.log-20261223", "203.0.113.19.log.1", "203.0.113.21-messages/a.log",
                 "fw1-203.0.113.22.log", "log.203.0.113.23", "messages-1.2.3.4", "jre-8.0.5.41.txt"):
        (src / name).parent.mkdir(parents=True, exist_ok=True)
        (src / name).write_text("up\n")
    (src / "plugin.txt").write_text("fw1-203.0.113.22.log jre-8.0.5.41.txt\n")
    found = verify_scrubbed_folder(str(src), {}, config=ScrubConfig(), check_patterns=False)
    assert [f["value"] for f in found if f["category"] == "unlisted IPv4 in file name"] == [
        "203.0.113.21", "203.0.113.19", "203.0.113.20", "203.0.113.22", "203.0.113.23", "1.2.3.4"]
    folder.run_folder_mode(_args([src], tmp_path, jobs=jobs, verify=True), _Logger())
    [out] = [p for p in tmp_path.iterdir() if "_scrubbed" in p.name]
    fake = _saved_mapping(tmp_path)["ip"]
    assert names(out) == sorted([
        f"{fake['203.0.113.20']}.log-20261223", f"{fake['203.0.113.19']}.log.1", f"{fake['203.0.113.21']}-messages/a.log",
        f"fw1-{fake['203.0.113.22']}.log", f"log.{fake['203.0.113.23']}", f"messages-{fake['1.2.3.4']}",
        "jre-8.0.5.41.txt", "plugin.txt"])
    assert f"fw1-{fake['203.0.113.22']}.log jre-8.0.5.41.txt\n" in (out / "plugin.txt").read_text()


def test_the_name_of_a_capture_of_packets(tmp_path, monkeypatch):
    monkeypatch.setattr(archive, "rewrite_pcaps_with_tcprewrite", lambda *a, **kw: open(kw["output"], "wb").close())
    src = capture(tmp_path)
    pcap = tmp_path / "in" / "fw1-203.0.113.22.pcap"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + bytes(20))
    archive.run_archive_mode([str(src), str(pcap)], _args([src, pcap], tmp_path), _Logger())
    assert (pcap.parent / f"fw1-{_saved_mapping(tmp_path)['ip']['203.0.113.22']}_scrubbed.pcap").exists()


def test_a_podman_file_nobody_captured_teaches_nothing():
    found = Names([("podman-notes.txt", "to do\n"), ("podman-root.txt", NO_USER % "root")])
    assert not found.users


def test_the_name_of_a_file_given_on_its_own(tmp_path):
    log = tmp_path / "jdoesmith-zebraproj_203.0.113.10.log.xz"
    log.write_bytes(lzma.compress(LOGIN.encode()))
    file_mode.run_file_mode(_args([log], tmp_path, **SEEDS), _Logger())
    learned = _saved_mapping(tmp_path)
    user, address = learned["user"]["jdoesmith"], learned["ip"]["203.0.113.10"]
    out = tmp_path / f"{user}-keyword_1_{address}_scrubbed.log.xz"
    assert b"Accepted publickey" in lzma.decompress(out.read_bytes())


@pytest.mark.parametrize("name, scrubbed", [
    ("podman-jdoesmith@corp.example.com.txt", "podman-email_1@scrubbed.local.txt"),
    ("jdoesmith@corp.example.com.eml", "email_1@scrubbed.local.eml"),
    ("dbalpha.example.org.1.gz", "host-1.dom1.aaa.1.gz"), ("log.log", "log.log"),
    ("messages-dbalpha", "messages-host-1"), ("host-1.log", "host-1.log"), ("notes.xz", "notes.xz"),
    ("ifcfg-enx525400a1b2c3", "ifcfg-enx001a2b000000"), ("PRD_dbalpha.trc", "HA1_host-1.trc"),
    ("dbalpha_scrubbed.log", "host-1_scrubbed.log"), ("network.txt", "network.txt"),
])
def test_a_name_keeps_its_ending(name, scrubbed):
    seed = {"hostname": {"dbalpha": "host-1"}, "domain": {"example.org": "dom1.aaa"},
            "keyword": {"log.": "keyword_1", "xz": "keyword_2", "bed": "keyword_3", "network": "keyword_4"}, "sid": {"PRD": "HA1"}}
    config = ScrubConfig(obfuscate_sap_sid=True)
    assert scrub_name(name, build_chain(seed, config), config) == scrubbed


@pytest.mark.parametrize("off, kept", [
    ("obfuscate_hostname", "dbalpha"), ("obfuscate_username", "jdoesmith")])
def test_a_switch_counts_for_names_too(off, kept):
    config = ScrubConfig(**{off: False})
    chain = build_chain({"hostname": {"dbalpha": "host-1"}, "user": {"jdoesmith": "user1"}}, config)
    assert kept in scrub_name("dbalpha-jdoesmith.log", chain, config)


def test_verify_reads_a_name_the_same_way(tmp_path):
    src = capture(tmp_path)
    found = verify_scrubbed_folder(str(src), {"user": {"ldap": "user1", "jdoesmith": "user2"}},
                                   config=ScrubConfig(), check_patterns=False, check_allowlist=False)
    in_names = {(f["file"], f["value"]) for f in found if f["category"] == "username in file name"}
    assert in_names == {(name, "jdoesmith") for name in CAPTURE if "jdoesmith" in name}
