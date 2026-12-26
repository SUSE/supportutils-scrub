"""A name is learned the same way in every mode: from a cluster report, a log
folder, one file, standard input or a preload."""

import gzip
import io
import json
import lzma
import os
import re
import shutil
import sys
import tarfile
from functools import partial
from ipaddress import ip_network

import pytest

from supportutils_scrub import learn, pipeline
from supportutils_scrub.learn import Names
from supportutils_scrub.modes import archive, folder, preload, stdin
from supportutils_scrub.modes import file as file_mode
from supportutils_scrub.processor import plain_text
from supportutils_scrub.scrub_config import ScrubConfig
from supportutils_scrub.scrubber import bare_lines
from supportutils_scrub.unlisted import unlisted_names
from supportutils_scrub.username_scrubber import UsernameScrubber
from supportutils_scrub.verify import verify_scrubbed_folder

from test_review_modes import _args, _Logger, _mappings_file, _saved_mapping
from test_verify_names import HOST_LOGS, HOST_SETTINGS, HOST_TOOLS

LOG = ("Dec 22 10:00:01 dbalpha sshd[11]: Accepted publickey for jdoesmith from 192.0.2.5 port 22 ssh2\n"
       "Dec 22 10:00:02 dbalpha kernel: nasgamma.ad.example.lab:/vol/a mounted\n")
NOTE = "dbalpha and nasgamma.ad.example.lab are down, ask jdoesmith\n"


def leaks(*texts):
    return [n for n in ("dbalpha", "jdoesmith", "nasgamma", "example") for t in texts if n in t.lower()]


def tree(root, files):
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text if isinstance(text, bytes) else text.encode())
    return root


def packed(path, src):
    with tarfile.open(str(path), "w:xz") as t:
        t.add(str(src), arcname=src.name)
    return path


def texts(root):
    return [str(p.relative_to(root)) for p in root.rglob("*")] + [
        (gzip.decompress(p.read_bytes()) if p.suffix == ".gz" else p.read_bytes()).decode()
        for p in root.rglob("*") if p.is_file()]


REPORT = {"members.txt": "dbalpha dbbeta\n", "analysis.txt": NOTE + "dbbeta fenced\n",
          "dbalpha/journal.log": LOG, "dbbeta/sysinfo.txt": "Linux dbbeta 5.14.21-150500.55-default #1 SMP\n"}
ROTATED = {"messages-20261221.gz": gzip.compress(LOG.encode()), "notes.txt": NOTE}


@pytest.mark.parametrize("name", ["messages", "app.log", "messages-20261222.xz", "cut.log.xz"])
def test_one_file(tmp_path, name):
    data = lzma.compress((LOG + NOTE).encode()) if name.endswith(".xz") else (LOG + NOTE).encode()
    (tmp_path / name).write_bytes(data[:-20] if name.startswith("cut") else data)
    file_mode.run_file_mode(_args([tmp_path / name], tmp_path), _Logger())
    [out] = [p for p in tmp_path.iterdir() if "_scrubbed" in p.name]
    body = out.read_bytes()
    if out.name.endswith(".xz"):
        body = lzma.decompress(body)
    assert b"sshd[11]: Accepted publickey" in body and not leaks(body.decode())


def test_the_network_file_of_a_supportconfig_on_its_own(tmp_path):
    (tmp_path / "network.txt").write_text(
        "#==[ Configuration File ]===#\n# /etc/hosts\n10.1.1.1 dbalpha.example.rz dbalpha\n\n"
        "#==[ Configuration File ]===#\n# /etc/resolv.conf\nsearch example.rz\n\ndbalpha: up\n")
    file_mode.run_file_mode(_args([tmp_path / "network.txt"], tmp_path), _Logger())
    assert not leaks((tmp_path / "network_scrubbed.txt").read_text())


def piped(tmp_path, monkeypatch, text):
    sent = []
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(text.encode())))
    monkeypatch.setattr(stdin, "_emit", sent.append)
    stdin.run_stdin_mode(_args([], tmp_path, stream=False), _Logger())
    return "".join(sent)


def test_standard_input(tmp_path, monkeypatch):
    out = piped(tmp_path, monkeypatch, LOG + NOTE)
    assert "sshd[11]" in out and not leaks(out)


def test_known_addresses_of_standard_input(tmp_path, monkeypatch):
    out = piped(tmp_path, monkeypatch, "link/ether 52:54:00:9a:bc:de brd x\n5254009abcde up\n"
                "from 203.0.113.8 port 22\nsyslog-203.0.113.8.log\n")
    assert "9abcde" not in out and "203.0.113" not in out


def in_mode(mode, tmp_path, monkeypatch, name, text):
    if mode == "stdin":
        return piped(tmp_path, monkeypatch, text)
    if mode == "file":
        file_mode.run_file_mode(_args(list(tree(tmp_path, {name: text}).glob(name)), tmp_path), _Logger())
        [out] = tmp_path.glob("*_scrubbed*")
        return out.read_text()
    folder.run_folder_mode(_args([tree(tmp_path / "case7", {name: text})], tmp_path), _Logger())
    return (tmp_path / "case7_scrubbed" / name).read_text()


def found(word):
    """word as grep --color shows it."""
    return f"\x1b[01;31m\x1b[K{word}\x1b[m\x1b[K"


SESSION = (
    "\x1b7\x1b]2;jdoesmith@dbalpha:~\x07\x1b]1;dbalpha\x07\x1b8jdoesmith@dbalpha:~> sudo -i\n"
    "\x1b7\x1b]2;root@dbalpha:~\x07\x1b]1;dbalpha\x07\x1b8\x1b[1m\x1b[31mdbalpha:~ # \x1b(B\x1b[mgrep -i pass /etc/app.conf\n"
    f"db_{found('pass')}word = Winter7Haus\n  \"{found('pass')}phrase\": \"Winter7Haus\",\n"
    f"Dec 22 10:00:01 dbalpha sshd[9]: {found('Accepted pass')}word for mvonstein from 192.0.2.7 port 22 ssh2\n"
    "Dec 22 10:00:01 dbalpha app[9]: #033[36mAccepted#033[0m password for ohagen from 192.0.2.7 #033[36mpassword#033[0m=Winter7Haus\n"
    '{"log":"\\u001b[36mAccepted\\u001b[0m password for kbrandt from 192.0.2.7 port 22 ssh2\\n"}\n'
    "\x1b[2;5Hdbalpha\x1b[2;20Hmvonstein\x1b[2;40Hup\ndbalpha is up, ask jdoesmith, mvonstein, ohagen or kbrandt\n")


@pytest.mark.parametrize("mode", ["file", "folder", "stdin"])
def test_a_session_with_colours_and_window_titles(tmp_path, monkeypatch, mode):
    """They stand between the words, where no rule expects them."""
    out = in_mode(mode, tmp_path, monkeypatch, "session.log", SESSION)
    assert not re.findall("alpha|smith|stein|hagen|brandt|Winter|\x1b|#033|u001b", out)
    assert re.search(r"\ndb_password = \S+\n  \"passphrase\": \"\S+\",\n", out)
    assert re.search(r"\nhost-1 user\d up\nhost-1 is up, ask user\d, user\d, user\d or user\d\n", out)


@pytest.mark.parametrize("beside", [False, True])
@pytest.mark.parametrize("begun", ["", "Dec 23 12:00:09 dbalpha sshd[2]: Accepted password for mvon"])
def test_a_log_that_grows_while_its_names_are_learned(tmp_path, monkeypatch, beside, begun):
    """The lines that came later name people nobody has learned."""
    line = "Dec 23 12:00:09 dbalpha sshd[2]: Accepted password for %s from 192.0.2.7 port 22 ssh2\n"
    log = tree(tmp_path, {"messages": line % "jdoesmith" * 40 + begun}) / "messages"

    def read(*args, **kw):
        found = pipeline.read_names(*args, **kw)
        if kw.get("loose"):
            with open(str(log), "a") as f:
                f.write((line % "mvonstein")[len(begun):])
        return found
    monkeypatch.setattr(archive if beside else file_mode, "read_names", read)
    if beside:
        archive.run_archive_mode([str(tree(tmp_path / "case7", {"x.txt": "x\n"})), str(log)], _args([log], tmp_path), _Logger())
    else:
        file_mode.run_file_mode(_args([log], tmp_path), _Logger())
    body = (tmp_path / "messages_scrubbed").read_text()
    assert body.count("sshd[2]") == 40 and "mvon" not in body


CONTAINER = "2026-12-22T10:00:01.123456789Z stdout F "
LEADS = ["/etc/x:", "./a/x:12:", "etc/x-12-", "app.conf:", "app.conf:3:", "12:", "     3\t", "+", "-", "< ", "> ", "> > ", "x.txt:+"]


@pytest.mark.parametrize("mode", ["file", "folder", "stdin"])
@pytest.mark.parametrize("lead", LEADS)
def test_what_grep_cat_diff_and_a_mail_write_in_front_of_a_line(tmp_path, monkeypatch, mode, lead):
    lines = ["mvonstein:x:1007:100:Kim Brandt:/home/mvonstein:/bin/bash", "server ntp21 iburst", "AllowUsers jdoesmith",
             "nas21:/vol/data /srv nfs defaults 0 0", "    auth_pass Winter7Haus", "sshpass -p Winter8Haus scp /x root@192.0.2.7:/x"]
    out = in_mode(mode, tmp_path, monkeypatch, "notes.txt", "up\n" + "".join(lead + line + "\n" for line in lines)
                  + "ntp21 and nas21 are down, ask jdoesmith, mvonstein or Kim Brandt\n")
    assert not re.findall("smith|stein|Brandt|ntp21|nas21|Winter", out) and out.count("\n" + lead) == 6
    assert re.search(r"\nhost-\d and host-\d are down, ask user\d, user\d or user\d\n", out)


@pytest.mark.parametrize("mode", ["file", "folder", "stdin"])
@pytest.mark.parametrize("lead", [*LEADS, "/var/log/messages:", "messages:", "messages-20261221.xz:", "messages:7:", "messages-7-", "7-", "  7  ", "    "])
def test_the_lines_of_a_log_behind_such_a_lead(tmp_path, monkeypatch, mode, lead):
    out = in_mode(mode, tmp_path, monkeypatch, "notes.txt", "\n".join(lead + line for line in (
        "Dec 23 10:00:01 dbalpha sshd[7]: Accepted password for jdoesmith from 192.0.2.7 port 22 ssh2",
        "2026-12-23T10:00:01.123456+01:00 dbgamma sshd[7]: Accepted password for mvonstein from 192.0.2.7 port 22 ssh2",
        "dbalpha and dbgamma are down, ask jdoesmith or mvonstein\n")))
    assert not re.findall("alpha|gamma|smith|stein", out) and lead + "host-1 and host-2 are down, ask user1 or user2" in out


@pytest.mark.parametrize("mode", ["file", "folder", "stdin"])
@pytest.mark.parametrize("lead", [*LEADS, CONTAINER, ">> ", ">>> ", " ", "    ", "\t", "      3 "])
def test_a_session_and_the_rows_of_password_files_behind_such_a_lead(tmp_path, monkeypatch, mode, lead):
    lines = ["jdoesmith@dbalpha:~> cat .pgpass", "db21:5432:shop:mvonstein:Winter7Haus", "[mail.example.org]:587 kbrandt:Winter8Haus",
             "dbgamma:~ # cat ipsec.secrets", 'anna.lang : EAP "Winter9Haus"', "12 SHA256 ASCII:Winter5Haus"]
    out = in_mode(mode, tmp_path, monkeypatch, "notes.txt", "up\n" + "".join(lead + line + "\n" for line in lines)
                  + "dbalpha and dbgamma are down, ask jdoesmith, mvonstein, kbrandt or anna.lang\n")
    assert not re.findall("alpha|gamma|smith|stein|brandt|lang|Winter", out) and out.count("\n" + lead) >= 6


@pytest.mark.parametrize("line", [
    "/sys/devices/pci0000:00/0000:00:08.1/sound", "/proc/irq/4/AMDI0010:02", "/dev/disk/by-path/pci-0000:00:1f.2-ata-1",
    "- name: x", "-rw-r--r-- 1 root root 5 2026-12-24 15:11 /a", "12:34:56 up 3 days", "https://a/b:c"])
def test_what_is_no_such_lead(line):
    assert bare_lines(line + "\n") == ("", [])


def test_the_commands_of_a_log_are_searched_in_one_go(monkeypatch):
    searched, search = [], learn._in_places
    monkeypatch.setattr(learn, "_in_places", lambda text, places: searched.append(text) or search(text, places))
    log = "".join(f"Dec 24 10:00:{n:02} web01 cron[{n}]: (root) CMD (ssh jupiter ls{n % 3 or ''})\n" for n in range(40))
    assert {name for name, _ in learn.hosts_in_commands(log + "x sudo: joe : COMMAND=/bin/ping mars")} == {"jupiter", "mars"}
    assert [text.count("\n") for text in searched] == [3]


def test_a_scrubbed_text_behind_such_a_lead_stays(tmp_path, monkeypatch):
    text = "/var/log/messages:Dec 23 10:00:01 dbalpha sshd[7]: Accepted password for jdoesmith from 203.0.113.7 port 22 ssh2\n"
    first = in_mode("file", tmp_path / "a", monkeypatch, "notes.txt", text)
    again = in_mode("file", tmp_path / "b", monkeypatch, "notes.txt", first)
    assert again.split("\n")[-2:] == first.split("\n")[-2:] != text.split("\n")


def _cut(log, line):
    log.write_text(line)


def _replaced(log, line):
    log.rename(log.with_name("old"))
    log.write_text(line * 99)


def _written_on(log, line):
    with open(str(log), "a") as f:
        f.write(line)


@pytest.mark.parametrize("name, text, change", [
    ("messages", LOG, _cut), ("messages", LOG, _replaced),
    ("app.json", '{"events":[{"user":"jdoes', _written_on),                 # no line is complete
    ("messages.xz", lzma.compress(LOG.encode())[:-20], _written_on)])
def test_a_file_that_is_another_one_meanwhile_is_refused(tmp_path, monkeypatch, capsys, name, text, change):
    log = tree(tmp_path, {name: text}) / name

    def read(*args, **kw):
        found = pipeline.read_names(*args, **kw)
        change(log, "Dec 23 12:00:09 x sshd[2]: Accepted password for mvonstein from 192.0.2.7 port 22 ssh2\n")
        return found
    monkeypatch.setattr(file_mode, "read_names", read)
    with pytest.raises(SystemExit) as e:
        file_mode.run_file_mode(_args([log], tmp_path), _Logger())
    assert e.value.code == 1 and "again" in capsys.readouterr().out and not list(tmp_path.glob("*_scrubbed*"))


@pytest.mark.parametrize("mode", ["file", "folder", "stdin"])
def test_a_name_that_looks_like_a_pseudonym_is_given_to_nobody_else(tmp_path, monkeypatch, mode):
    out = in_mode(mode, tmp_path, monkeypatch, "messages", "".join(
        f"Dec 23 12:00:09 {host} sshd[2]: Accepted password for {login} from 192.0.2.7 port 22 ssh2\n"
        for host, login in (("dbalpha", "jdoesmith"), ("host-1", "user1"), ("host-2", "user3"))))
    rows = [(line.split()[3], line.split()[8]) for line in out.splitlines() if " sshd[2]" in line]
    assert len({host for host, _ in rows}) == len({login for _, login in rows}) == 3, rows


@pytest.mark.parametrize("mode", ["file", "folder", "stdin"])
def test_a_name_that_looks_like_a_pseudonym_stays_free_without_a_login_too(tmp_path, monkeypatch, mode):
    out = in_mode(mode, tmp_path, monkeypatch, "messages",
                  "Dec 23 12:00:09 dbalpha sshd[2]: Accepted password for jdoesmith from 192.0.2.7 port 22 ssh2\n"
                  "Dec 23 12:00:10 dbalpha app[3]: ask user1 on host-1\n")
    assert " host-2 sshd[2]: Accepted password for user2 from " in out and out.endswith(" host-2 app[3]: ask user1 on host-1\n")


@pytest.mark.parametrize("mode", ["file", "folder", "stdin"])
@pytest.mark.parametrize("switch, more, login, system", [
    (True, "", "user1", ""), (True, "/usr/sap/QX4/D00\n", "ha1adm", "/usr/sap/HA1/D00\n"),
    (False, "", "user1", ""), (False, "/usr/sap/QX4/D00\n", "qx4adm", "/usr/sap/QX4/D00\n")])
def test_the_administrator_of_an_sap_system(tmp_path, monkeypatch, mode, switch, more, login, system):
    """Goes with the system ID, and is an account like any other where nothing says that QX4 is a system."""
    monkeypatch.setattr("test_review_modes.ScrubConfig", partial(ScrubConfig, obfuscate_sap_sid=switch))
    out = in_mode(mode, tmp_path, monkeypatch, "messages",
                  "Dec 23 12:00:00 dbalpha sshd[1]: Accepted publickey for qx4adm from 192.0.2.7 port 22 ssh2\n"
                  "Dec 23 12:01:01 dbalpha CRON[2]: (qx4adm) CMD (/home/qx4adm/bin/check.sh)\n" + more)
    assert f"for {login} from" in out and f"({login}) CMD (/home/{login}/" in out and out.endswith(system)


@pytest.mark.parametrize("switch", [True, False])
def test_an_administrator_whose_system_id_is_reserved_is_a_login(tmp_path, switch):
    args = _args([tree(tmp_path / "case7", {"x.txt": "Accepted publickey for devadm from 192.0.2.7 port 22 ssh2\n/usr/sap/DEV/D00\n"})],
                 tmp_path)
    args._preloaded_config.obfuscate_sap_sid = switch
    folder.run_folder_mode(args, _Logger())
    out = (tmp_path / "case7_scrubbed" / "x.txt").read_text()
    assert "for user1 from" in out and "/usr/sap/DEV/D00" in out


def test_verify_knows_the_administrator_that_stays(tmp_path):
    """And its system ID, also where the login stands in a command or a URL.
    Another account that is put back is still reported."""
    args = _args([tree(tmp_path / "case7", {
        "pam.txt": "# /etc/passwd\nqx4adm:x:1001:79:SAP admin:/home/qx4adm:/bin/sh\njdoesmith:x:1002:100::/home/jdoesmith:/bin/sh\n",
        "x.txt": "Accepted publickey for qx4adm from 192.0.2.7 port 22 ssh2\n/usr/sap/QX4/D00\nsu - QX4\nQX4:30015 up\nServer 'QX4', Line 9: up\n<lrm_rsc_op operation_key=\"qx4_Database_monitor_0\" operation=\"monitor\"/>\n"
                 "curl -u qx4adm:Geheim77x https://repo.example.com/ https://qx4adm:Geheim78x@repo.example.com/\n"})], tmp_path)
    folder.run_folder_mode(args, _Logger())
    out, maps = tmp_path / "case7_scrubbed", _saved_mapping(tmp_path)
    assert "\nqx4adm:x:1001:79:SAP admin:/home/qx4adm:" in (out / "pam.txt").read_text()
    assert "Geheim" not in (out / "x.txt").read_text()
    check = partial(verify_scrubbed_folder, str(out), maps, jobs=1)
    assert check(config=ScrubConfig()) == []
    assert {f["value"] for f in check(config=ScrubConfig(obfuscate_sap_sid=True))} >= {"QX4", "qx4adm"}
    with open(str(out / "x.txt"), "a") as f:
        f.write("Accepted publickey for kbrandt from 198.16.0.7 port 22 ssh2\n")
    assert [f["value"] for f in check(config=ScrubConfig())] == ["kbrandt"]


LOGIN = "Accepted publickey for qx4adm from 192.0.2.7 port 22 ssh2\n"


def test_the_administrator_has_one_name_in_the_runs_of_a_mapping(tmp_path):
    first, second = (tree(tmp_path / name, {"x.txt": text}) for name, text in (("a", LOGIN + "/usr/sap/QX4/D00\n"), ("b", LOGIN)))
    folder.run_folder_mode(_args([first], tmp_path), _Logger())
    folder.run_folder_mode(_args([second], tmp_path, mappings=_mappings_file(tmp_path, _saved_mapping(tmp_path))), _Logger())
    assert "for qx4adm from" in (tmp_path / "b_scrubbed" / "x.txt").read_text()


@pytest.mark.parametrize("order", [("a", "b"), ("b", "a")])
@pytest.mark.parametrize("known", [{}, {"user": {"qx4adm": "user7"}}])
def test_a_preload_keeps_the_administrator_in_any_order(tmp_path, order, known):
    """Unless an earlier run has replaced it."""
    texts = {"a": LOGIN + "/usr/sap/QX4/D00\n", "b": LOGIN + LOGIN.replace("qx4adm", "jdoesmith")}
    preload.run_preload_mode(_args([tree(tmp_path / name, {"x.txt": texts[name]}) for name in order], tmp_path,
                                   mappings=_mappings_file(tmp_path, known), preload=True), _Logger())
    with open(str(tmp_path / "in_mappings.json")) as f:
        learned = json.load(f)
    assert learned["state"]["kept_sids"] == ["QX4"]
    assert learned["user"].pop("jdoesmith") and learned["user"] == known.get("user", {})


def test_a_system_id_that_stays_is_no_host_and_no_login(tmp_path, monkeypatch):
    """Not for a line that has it where one can stand."""
    text = "/usr/sap/QX4/D00\nServer 'QX4', Line 9: up\n{\"--host\": \"QX4\"}\nAccepted password for QX4 from 198.16.0.7 port 22 ssh2\n"
    assert in_mode("folder", tmp_path, monkeypatch, "x.txt", text).endswith(text)


@pytest.mark.parametrize("line, stays", [
    ("dm-3 alias KIM_D01 size=10G", False), ("LUN KIM_G01", False), ("KIM_J00 KIM_W02", False),
    ("KIM_HDB00", True), ("/usr/sap/KIM/D01", True), ("SAPKIM_00.service", True), ("KIM_D01 rsc_SAP_KIM_ERS10", True)])
def test_a_login_stays_only_beside_what_nothing_but_sap_has(tmp_path, monkeypatch, line, stays):
    out = in_mode("file", tmp_path, monkeypatch, "x.log", "Accepted password for kimadm from 192.0.2.7 port 22 ssh2\n" + line + "\n")
    assert ("for kimadm from" in out) == stays and out.endswith(line + "\n")


@pytest.mark.parametrize("mode", ["file", "folder", "stdin"])
def test_the_names_an_audit_log_holds_in_hex(tmp_path, monkeypatch, mode):
    said = "ssh\0mvonstein@web07\0uptime".encode().hex().upper()
    out = in_mode(mode, tmp_path, monkeypatch, "audit.log",
                  f"type=PROCTITLE msg=audit(1.1:4): proctitle={said}\nweb07 is up, ask mvonstein\n")
    assert out.endswith("host-1 is up, ask user1\n") and said not in out


HOSTS = "127.0.0.1 localhost\n10.1.1.1 dbalpha.example.rz dbalpha\n10.1.1.2 nasgamma  # the mail relay\n"


@pytest.mark.parametrize("text", [
    "#==[ Configuration File ]===#\n# /etc/hosts\n" + HOSTS + "\n#==[ Command ]===#\n# /bin/uptime\nup\n",
    "#==[ Command ]===#\n# /bin/hostname\ndbalpha\n\ndbalpha is up\n",
    "10.1.1.1 dbalpha.example.rz dbalpha\n192.0.2.1 is alive\ndbalpha is up\n",
    "   Static hostname: dbalpha\n         Icon name: computer-vm\ndbalpha is up\n",
    "dbalpha.example.rz.  3600  IN  A  10.1.1.1\ndbalpha is up\n",
])
def test_what_a_ticket_quotes_teaches_its_names(tmp_path, monkeypatch, text):
    out = piped(tmp_path, monkeypatch, text)
    assert not leaks(out) and out.count("alive") == text.count("alive")
    assert " up\n" in out or "\nup\n" in out


@pytest.mark.parametrize("text", [
    "OTHER DEALINGS IN THE SOFTWARE.\nCHANGES IN VERSION 1.2\nCHANGES IN A FILE\n",
    "dev.example.com.  3600  IN  A  192.0.2.5\ncorp.example.com.  3600  IN  A  192.0.2.6\n/dev/sda1 of corp\n",
])
def test_ordinary_words_in_the_form_of_a_dns_record_are_no_hosts(tmp_path, monkeypatch, text):
    assert piped(tmp_path, monkeypatch, text).split("\n")[-2] == text.split("\n")[-2]


def test_the_records_of_a_domain_teach_it_and_no_host(tmp_path, monkeypatch):
    out = piped(tmp_path, monkeypatch, "acmenet.lan.  3600  IN  NS  ns1.acmenet.lan.\nacmenet in a lan\n")
    assert out.startswith("dom1.aaa.  3600") and out.endswith("dom1.aaa.\nacmenet in a lan\n")


def test_the_system_s_own_files_teach_their_names(tmp_path):
    src = tree(tmp_path / "case7", {"etc/hosts": HOSTS, "etc/hostname": "dbalpha\n", "a.txt": NOTE})
    folder.run_folder_mode(_args([src], tmp_path), _Logger())
    assert not leaks(*(t for t in texts(tmp_path / "case7_scrubbed") if "are down, ask" not in t))


@pytest.mark.parametrize("files", [REPORT, ROTATED], ids=["report", "rotated"])
@pytest.mark.parametrize("mode", ["folder", "archive"])
def test_a_folder_that_is_no_supportconfig(tmp_path, files, mode):
    src = tree(tmp_path / "in" / "case7", files)
    if mode == "folder":
        folder.run_folder_mode(_args([src], tmp_path), _Logger())
    else:
        archive.run_archive_mode([str(src)], _args([src], tmp_path), _Logger())
    out = texts(tmp_path / "in" / "case7_scrubbed")
    assert any("are down, ask" in t for t in out)
    assert not leaks(*out) and "dbbeta" not in "".join(out)


def test_system_files_without_the_heading_of_supportconfig(tmp_path):
    src = tree(tmp_path / "case7", {"etc/crontab": "15 2 * * * jdoesmith /opt/x\n", "etc/hosts.allow": "sshd : web07\n",
                                    "etc/cron.d/erp": "@daily msmith /opt/y\n", "a.txt": "jdoesmith msmith web07\n"})
    folder.run_folder_mode(_args([src], tmp_path), _Logger())
    assert not [t for t in texts(tmp_path / "case7_scrubbed") if re.search("smith|web07", t)]


def test_a_loose_log_teaches_the_archive_beside_it(tmp_path):
    src = tree(tmp_path / "case7", {"notes.txt": NOTE})
    log = tree(tmp_path, {"messages": LOG}) / "messages"
    archive.run_archive_mode([str(src), str(log)], _args([src, log], tmp_path), _Logger())
    assert not leaks(*texts(tmp_path / "case7_scrubbed"), (tmp_path / "messages_scrubbed").read_text())


def test_several_loose_files_share_their_names(tmp_path):
    """And what only the later one says: 192-0-2-5 is an address, a guest has the name of a package."""
    guest = " Id   Name            State\n 1    opensuse-leap   running\n"
    files = tree(tmp_path, {"kvm.txt": guest, "notes.txt": NOTE + "vip-192-0-2-5\n", "rpm.txt": "openSUSE-Leap-release   openSUSE Leap 15.6   15.6-1\n", "zz.log": LOG})
    paths = sorted(files.iterdir())
    archive.run_archive_mode([str(p) for p in paths], _args(paths, tmp_path), _Logger())
    assert not leaks(*(p.read_text() for p in tmp_path.glob("*_scrubbed.*")))
    assert guest in (tmp_path / "kvm_scrubbed.txt").read_text()
    assert "\nvip-198-16-0-5\n" in (tmp_path / "notes_scrubbed.txt").read_text()


def test_a_preload_goes_on_without_an_input_it_cannot_read(tmp_path, capsys):
    log = tree(tmp_path, {"messages": LOG}) / "messages"
    with pytest.raises(SystemExit) as stop:
        preload.run_preload_mode(_args([tmp_path / "gone.txz", log], tmp_path), _Logger())
    assert stop.value.code == 2 and "gone.txz" in capsys.readouterr().err
    assert "dbalpha" in _saved_mapping(tmp_path)["hostname"]


def test_a_preload_nests_the_networks_of_all_inputs(tmp_path):
    (tmp_path / "a.txt").write_text("inet 203.0.113.70/26 brd 203.0.113.127 scope global eth0\n")
    (tmp_path / "b.txt").write_text("203.0.113.0/24 dev eth1 proto kernel scope link src 203.0.113.9\n")
    preload.run_preload_mode(_args([tmp_path / "a.txt", tmp_path / "b.txt"], tmp_path), _Logger())
    nets = {k: ip_network(v) for k, v in _saved_mapping(tmp_path)["subnet"].items()}
    assert set(nets) == {"203.0.113.0/24", "203.0.113.64/26"}
    assert nets["203.0.113.64/26"].network_address in nets["203.0.113.0/24"]


@pytest.mark.parametrize("packed_too", [True, False], ids=["archive", "folder"])
def test_a_preload_reads_nested_archives_and_rotated_logs(tmp_path, packed_too):
    inner = tree(tmp_path / "logs", ROTATED)
    outer = tree(tmp_path / "case7", {"readme.txt": "see logs\n"})
    packed(outer / "logs.txz", inner)
    if packed_too:
        outer = packed(tmp_path / "case7.txz", outer)
    before = texts(tmp_path / "logs")
    preload.run_preload_mode(_args([outer], tmp_path), _Logger())
    assert (tmp_path / "case7" / "logs.txz").is_file() and texts(tmp_path / "logs") == before
    learned = _saved_mapping(tmp_path)
    assert "dbalpha" in learned["hostname"] and "jdoesmith" in learned["user"]
    assert "nasgamma.ad.example.lab" in learned["domain"]


CIB = '<cib epoch="10">\n <nodes>\n  <node id="1" uname="erpnodea"/>\n </nodes>\n</cib>\n'
COROSYNC = "nodelist {\n    node {\n        ring0_addr: 192.0.2.21\n        name: erpnodea\n    }\n}\n"


QUORUM = ("Membership information\n----------------------\n    Nodeid      Votes%s Name\n"
          "         1          1%s erpnodea (local)\n         2          1%s erpnodeb\n\n")
SHOWATTR = ("Global cib-time                 maintenance\n--------------------------------------------\n"
            "global Tue Dec 22 10:00:01 2026 false\n\nHosts    clone_state roles            site\n"
            "-----------------------------------------\nerpnodea PROMOTED    4:P:master1:mast NBG\n"
            "erpnodeb DEMOTED     4:S:master1:mast FRA\n\n")
OCFS2 = ("node:\n\tip_port = 7777\n\tip_address = 192.0.2.21\n\tnumber = 0\n\tname = erpnodea\n\tcluster = ocfs2\n\n"
         "cluster:\n\tnode_count = 1\n\tname = ocfs2\n")
# what SAP's own tools print
INSTANCES = ("hostname, instanceNr, httpPort, httpsPort, startPriority, features, dispstatus\n"
             "erpnodea, 0, 50013, 50014, 0.3, HDB|HDB_WORKER, GREEN\nerpnodeb, 1, 50113, 50114, 3, ABAP|GATEWAY, GREEN\n")
LANDSCAPE = ("| Host     | Host   | Host   | Failover |\n|          | Active | Status | Status   |\n"
             "| -------- | ------ | ------ | -------- |\n| erpnodea | yes    | ok     |          |\n| erpnodeb | no     | ok     |          |\n")
REPLICATION = ("| Database | Host     | Port  | Service Name | Site Name | Secondary | Secondary |\n"
               "|          |          |       |              |           | Host      | Port      |\n"
               "| -------- | -------- | ----- | ------------ | --------- | --------- | --------- |\n"
               "| SYSTEMDB | erpnodea | 30001 | nameserver   | SITEA     | erpnodeb  |     30001 |\n")


@pytest.mark.parametrize("name,text", [
    ("cib-before.xml", CIB), ("node2-corosync.conf", COROSYNC), ("status.txt", "Node List:\n  * Online: [ erpnodea ]\n"),
    ("crm.txt", "node 1: erpnodea \\\n        attributes hana_ha1_site=NBG\nnode 2: erpnodeb\nprimitive x y\n"),
    ("crm.txt", "node erpnodea:normal\nnode erpnodeb \\\n\tattributes standby=off\n"),
    ("quorum.txt", QUORUM % ("", "", "")), ("quorum.txt", QUORUM % ("    Qdevice", "    A,V,NMW", "         NR")),
    ("cluster.conf", OCFS2), ("sap.txt", INSTANCES), ("sap.txt", LANDSCAPE), ("sap.txt", REPLICATION),
    ("sr.txt", SHOWATTR), ("status.txt", "  * GuestOnline: [ erpguest@erpnodea ]\n"),
    ("k8s.txt", "NAME       STATUS   ROLES                AGE   VERSION\nerpnodea   Ready    control-plane,etcd   10d   v1.28.3+rke2r1\n"
                "erpnodeb   Ready    <none>               10d   v1.28.3+rke2r1\n"),
])
def test_a_cluster_file_under_any_name(tmp_path, monkeypatch, name, text):
    (tmp_path / name).write_text(text)
    file_mode.run_file_mode(_args([tmp_path / name], tmp_path), _Logger())
    [out] = [p for p in tmp_path.iterdir() if "_scrubbed" in p.name]
    assert not re.search("erpnode|erpguest", out.read_text() + piped(tmp_path, monkeypatch, text))


@pytest.mark.parametrize("text", [
    "node 0 cpus: 0 1 2\nnode 0 size: 128 MB\nnode distances:\nnode   0   1 \nnode version\n", "NAME      READY   STATUS    RESTARTS   AGE\nwebshop   1/1     Running   0          2d\n",
    "    Nodeid      Votes Name\n\n         1          1 fullname\n", "Hosts file\n----------\nfullname x\n",
])
def test_a_table_that_lists_no_node(text):
    assert not Names([("ha.txt", text)], loose=True).hosts


def test_a_sar_text_on_its_own(tmp_path):
    src = tree(tmp_path, {"sar20261221": "Linux 6.4.0-150600.21-default (dbalpha) \t12/21/26 \t_x86_64_\t(4 CPU)\n\n"
                                         "00:00:01        CPU     %user\n00:10:01        all      0.10\n"})
    file_mode.run_file_mode(_args([src / "sar20261221"], tmp_path), _Logger())
    [out] = [p for p in tmp_path.iterdir() if "_scrubbed" in p.name]
    assert "(host-1)" in out.read_text()


def test_a_log_that_starts_with_a_hole(tmp_path, monkeypatch):
    hole = "\0" * 300000
    tree(tmp_path / "logs", {"app.log": hole + LOG, "old.log.gz": gzip.compress((hole + LOG).encode()), "n.txt": NOTE})
    args = _args([tmp_path / "logs"], tmp_path)
    folder.run_folder_mode(args, _Logger())
    [out] = [p for p in tmp_path.iterdir() if p.name.startswith("logs_scrubbed")]
    assert sorted(p.name for p in out.iterdir()) == ["app.log", "n.txt", "old.log.gz"]
    assert not leaks(*texts(out))
    assert not leaks(piped(tmp_path, monkeypatch, hole + LOG + NOTE))


STAMPS = ["Dec 22 10:00:01", "2026-12-22T10:00:01.123456+01:00", "Tue 2026-12-22 10:00:01 CET", "1766394001.123456",
          "[    5.123456]", "2026-12-22 10:00:01", "2026-12-22 10:00:01.123", "<30>Dec 22 10:00:01",
          "<30>1 2026-12-22T10:00:01.123456Z", "Dec 22 2026 10:00:01"]


@pytest.mark.parametrize("stamp", STAMPS)
def test_who_wrote_a_log_line(stamp):
    for tag in ("sshd[11]: x", "kernel: x"):
        assert set(Names([("app.log", f"{stamp} erpnode {tag}\n")]).hosts) == {"erpnode"}
    assert not Names([("app.log", f"{stamp} sshd[11]: x\n{stamp} INFO main[1]: x\n{stamp} Starting nginx[1]: ok\n")]).hosts


@pytest.mark.parametrize("line", [
    '{ "__CURSOR" : "s=0a", "_HOSTNAME" : "erpnode", "MESSAGE" : "x" }', '\t"_HOSTNAME" : "erpnode",', "    _HOSTNAME=erpnode",
    "<30>1 2026-12-22T10:00:01.123456Z erpnode app 11 - - x",
])
def test_who_wrote_a_journal_record(line):
    assert set(Names([("j.txt", line + "\n")]).hosts) == {"erpnode"}


@pytest.mark.parametrize("line", [
    "%s erpnode %%SW_MATM-4-MACFLAP_NOTIF: Host 0011.2233.4455 in vlan 10 is flapping", "%s erpnode 1234: %%SYS-5-CONFIG_I: x",
    "%s erpnode 1234: Dec 22 10:00:01.123: %%LINK-3-UPDOWN: Interface x"])
def test_a_switch_that_logs_to_this_machine(line):
    assert set(Names([("messages.txt", line % "Dec 22 10:00:01" + "\n")]).hosts) == {"erpnode"}


def test_a_text_with_the_line_ends_of_windows():
    text = "USER        PID TTY      CMD\njdoesmith  2817 pts/0    -bash\nserver web07\n"
    names = Names([("putty.log", text.replace("\n", "\r\n"))], loose=True)
    assert (names.users, set(names.hosts)) == (["jdoesmith"], {"web07"})


def test_the_name_systemd_gives_the_machine():
    for line in ("[Tue Dec 22 10:00:01 2026] systemd[1]: Set hostname to <erpnode>.", "Hostname set to <erpnode.example.lab>"):
        names = Names([("boot.txt", "#==[ Command ]====#\n" + line + "\n")])
        assert list(names.hosts) == ["erpnode"] and set(names.domains) <= {"example.lab"}


def test_a_host_that_looks_like_a_pseudonym():
    text = "192.0.2.7 dom01.example.lab dom01\n192.0.2.8 host-07\n192.0.2.9 host-7 dom1 user07\n"
    assert set(Names([("hosts", text)]).hosts) == {"dom01", "host-07", "user07"}


@pytest.mark.parametrize("base", ["indexserver_erp07.30003.000.trc", "nameserver_alert_erp07.trc", "sssd_example.rz.log"])
def test_a_name_in_the_name_of_a_log(base):
    names = Names([(base, "x\n")])
    assert list(names.hosts) == ["erp07"] or names.domains == {"example.rz"}


@pytest.mark.parametrize("text", [
    "cert-authority ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI", "no-port-forwarding,no-pty,restrict ssh-rsa AAAAB3NzaC1yc2EAAAADA", "no-user-rc,no-X11-forwarding ssh-rsa AAAAB3",
    "  @{PROC}/net/tcp6 r,", "  /proc/*/net/if_inet6 r,", "a0 > b1.2: Flags of the program", "host = 0x55d0c0", '"host": {"id": 7}, "name": "x-7"'])
def test_what_looks_like_the_place_of_a_host(text):
    assert not Names([("notes.txt", "up\n" + text + "\n")]).hosts


def test_what_is_no_host_in_a_log():
    stamp = "2026-12-21T14:52:06.123456+01:00 "
    container = "#==[ Command ]===#\n# /usr/bin/podman logs --timestamps 0a1b\n" + "".join(
        stamp + line + "\n" for line in ("       Node name: 'consul-1'", "Running from: /usr/share/jenkins/jenkins.war",
                                         "connected by oracle-client/19.3.0.0 of 192.0.2.7",
                                         "Caused by: java.net.ConnectException: Connection refused"))
    y2log = "2026-12-21 10:00:01 <1> %s(2543) [Ruby] lib/x.rb:12 done\n"
    names = Names([("root-container-0a1b.txt", container), ("y2log.txt", y2log % "linux" + y2log % "dbalpha")])
    assert set(names.hosts) | set(names.stamped) == {"dbalpha"}


@pytest.mark.parametrize("prefix", ["CET shopdb jdoesmith [1240]", "CET shopdb jdoesmith [1240] ", "CET [1240] shopdb ", "SAST shopdb [1240]"])
@pytest.mark.parametrize("level", ["ERROR", "LOG", "DEBUG1"])
def test_a_database_in_the_log_of_postgresql_is_no_host(prefix, level):
    line = f"2026-12-23 10:00:02.123 {prefix}{level}:  statement: select 1\n"
    names = Names([("postgresql-2026-12-23.log", line * 3)])
    assert not names.hosts and not names.stamped


SECRETS = "password = %s\nhttps://%s@localhost/a\nto=<%s@example.org>\naws AKIA%s\ndn: CN=%s,DC=example,DC=org\n"
SAP = {"network.txt": "    link/ether 52:54:00:ab:cd:ef brd ff:ff:ff:ff:ff:ff\n    inet 203.0.113.7/24 brd 203.0.113.255 eth0\n"
                      "    inet 192.168.7.5/24 eth1\n    inet6 2001:db8:1:2::7/64\n    inet6 fe80::5054:ff:feab:cdef/64\n"
                      "fe80::5054:ff:fe77:8899 dev eth0\nfe80::8c3f:12ab:34cd:56ef dev enx525400aabbcc\n",
       "hardware.txt": "\tSerial Number: VMX7Q42K9\n\tUUID: 4c4c4544-0042-3510-8056-b4c04f4e3132\n",
       "sap.txt": "/usr/sap/PRD/HDB00\nprdadm 11 1 0 hdbdaemon\n/usr/sap/QAS/D01\n",
       "pam.txt": "# /usr/bin/getent passwd\nannabeta@example.org:*:20001:100::/home/annabeta@example.org:/bin/bash\n",
       "log/203.0.113.9.log": "nothing\n",
       "app.conf": SECRETS % ("Sunfl0wer9x", "kbergmann9", "ops.anna", "QWERTZUIOP234567", "Erika Muster"),
       "messages": "Dec 22 10:00:01 dbalpha sshd[1]: Accepted password for jdoesmith from 203.0.113.8 port 5 ssh2\n"
                   "curl -u jdoesmith:Tr0ub4dorQ8z https://web01.example.org/ password=Tr0ub4dorQ8z\n"}


@pytest.mark.parametrize("private", [True, False])
@pytest.mark.parametrize("known", [True, False])
@pytest.mark.parametrize("jobs", [1, 2])
def test_a_scrubbed_folder_scrubbed_again_stays_as_it_is(tmp_path, monkeypatch, jobs, known, private):
    """With the mapping of the first run and without; a new file next to it
    gets pseudonyms that stand for nothing else."""
    monkeypatch.setattr(pipeline, "_PRESCAN_SEG_BYTES", 400)      # a big file has its header in the first piece only
    first = tree(tmp_path / "in" / "case7", dict(REPORT, **{"etc/hosts": HOSTS}, **SAP))
    config = ScrubConfig(dataset_dir=str(tmp_path / "ds"), obfuscate_private_ip=private, obfuscate_sap_sid=True)
    folder.run_folder_mode(_args([first], tmp_path, jobs=jobs, cfg=config), _Logger())
    mapping = _mappings_file(tmp_path, _saved_mapping(tmp_path)) if known else None
    again = tmp_path / "in" / "case8"
    (tmp_path / "in" / "case7_scrubbed").rename(again)
    tree(again, {"new/hardware.txt": "\tSerial Number: QX7R2M9PL4\n", "new/app.conf":
                 SECRETS % ("Tul1pGarden7", "hfeldmann8", "ops.bert", "ASDFGHJKLM765432", "Bert Beispiel"), "new/messages":
                 "Dec 22 10:00:01 dbgamma sshd[1]: Accepted password for asmith9 from 198.51.100.8 port 5 ssh2\n"
                 "/usr/sap/ERP/D02 link/ether 52:54:00:12:34:56 inet6 2001:db8:9:2::7/64\n"})
    folder.run_folder_mode(_args([again], tmp_path, jobs=jobs, mappings=mapping, cfg=config), _Logger())
    done = tmp_path / "in" / "case8_scrubbed"
    new = "".join(texts(done / "new"))
    shutil.rmtree(str(again / "new"))
    shutil.rmtree(str(done / "new"))
    before, after = (sorted(t[t.rfind("#---"):] for t in texts(root)) for root in (again, done))
    assert before == after and "host-1 and host-3.sub_0.dom1.aaa are down, ask user2" in "".join(after)
    fakes = re.findall(r"SERIAL_\d+|\b(?:host-|user|HA)\d+|198\.\d+\.\d+|00:1A[\w:]+|3fff:[\w:]+"
                       r"|(?:email|scrubbed_pass|SCRUBBED_[A-Z_]+|cn)_\w+", new)
    assert len(set(fakes)) == 12 and not [f for f in fakes if re.search(re.escape(f) + r"\b", "".join(before))], new


@pytest.mark.parametrize("jobs", [1, 2])
def test_a_network_card_is_known_in_every_file_and_notation(tmp_path, jobs):
    src = tree(tmp_path / "in" / "case7", {
        "a/udev.txt": "E: ID_NET_NAME_MAC=enx525400abcdef\n", "b/x.txt": "id 525400ABCDEF 5254.00ab.cdef\n",
        "a/boot.txt": "r8152 1-1:1.0 enx5254a1b2c3d4: renamed from eth0\n", "b/y.txt": "usb-Realtek_5254a1b2c3d4-if00\n",
        "a/route.txt": "default via fe80::5054:ccff:feb2:c3d4 dev eth0\n", "b/z.txt": "profile 5254ccb2c3d4\n",
        "network.txt": "    link/ether 52:54:00:ab:cd:ef brd ff:ff:ff:ff:ff:ff\n"})
    folder.run_folder_mode(_args([src], tmp_path, jobs=jobs), _Logger())
    out = "".join(texts(tmp_path / "in" / "case7_scrubbed")).lower()
    assert "id_net_name_mac=enx001a2b" in out and "5254" not in out


def test_the_names_of_a_partition_and_of_a_guest():
    names = Names([("hardware.txt", "Partition Name                             : web01_prd\nLPAR Name:            LPARPRD1\n"
                                    "VM00 Name:            ZGUEST07\nVM00 Control Program: z/VM    7.2.0\nLPAR Name:            PROD\n")])
    assert set(names.hosts) == {"web01_prd", "LPARPRD1", "ZGUEST07"}


@pytest.mark.parametrize("base,line,hosts", [
    ("nfs.txt", "/export  clientpc05(rw,sync) 192.0.2.0/24(ro) @lab(ro) clientpc06(ro)", "clientpc05 clientpc06"),
    ("drbd.txt", "  on drbdpeer02 {", "drbdpeer02"),
    ("dhcp.txt", '  client-hostname "LAPTOP-JDOESMITH";', "LAPTOP-JDOESMITH"),
    ("dhcp.txt", "host pc-jdoesmith { hardware ethernet 02:00:00:00:00:01; }", "pc-jdoesmith"),
    ("ntp.txt", "server timesrv02 iburst", "timesrv02"),
    ("lvm.txt", '\tcreation_host = "tmplhost8"\t# Linux tmplhost8 5.14', "tmplhost8"),
    ("kvm.txt", " 1    sapvm07       running", "sapvm07"),
    ("kvm.txt", "<domain type='kvm' id='1'>\n  <name>sapvm07</name>", "sapvm07"),
    ("kvm.txt", "<network>\n  <name>net-01</name>", ""),
    ("kvm.txt", " 2    sles15sp7     running", ""),
    ("etc.txt", 'the server "utf-8"', ""),
    ("email.txt", "relayhost = [mailgw07]:25", "mailgw07"),
    ("haproxy.txt", "    server appsrv11 192.0.2.5:80 check", "appsrv11"),
    ("smt.txt", "| 1 | 0123456789abcdef0123456789abcdef | clientsrv31 | 2026-12-22 | SUSE Linux |", "clientsrv31"),
    ("y2log.txt", "@@ -1,2 +1 @@\n-192.0.2.8 oldsap01 oldsap02\n 192.0.2.9 x\n", "oldsap01 oldsap02"),
    ("boot.txt", "systemd[1]: Hostname set to <oldhost9>.", "oldhost9"),
    ("print.txt", "server timesrv02 iburst\non drbdpeer02 {", "timesrv02 drbdpeer02"),
])
def test_the_other_machines_a_file_names(base, line, hosts):
    assert set(Names([(base, line + "\n")]).hosts) == set(hosts.split())


@pytest.mark.parametrize("line", HOST_LOGS)
def test_another_machine_in_a_log(line):
    """web07 cannot be a word, so it need not be reported and typed in."""
    text = "2026-12-22T10:00:01+01:00 erpnode " + line.replace("jupiter", "web07") + "\n"
    assert set(Names([("messages.txt", text)]).hosts) - {"erpnode"} == {"web07"}


@pytest.mark.parametrize("line", HOST_TOOLS)
def test_another_machine_in_what_a_tool_prints(line):
    assert "web07" in Names([("session.log", line.replace("jupiter", "web07") + "\n")]).hosts


@pytest.mark.parametrize("line", [
    "web07:~ # ls", "web07:~/bin # ls", "jdoesmith@web07:~> ls", "jdoesmith@web07:/srv/data> ls", "jdoesmith@web07:~$ ls",
    "root@web07:~# ls", "[jdoesmith@web07 ~]$ ls", "[root@web07 log]# ls", "jdoesmith@web07 ~ $ ls",
    "web07:prdadm 52> ls", "web07:prdadm> ls", "\x1b[1m\x1b[31mweb07:~ #\x1b[m ls", "\x1b[?2004hweb07:~ # ls",
    "\x1b]0;jdoesmith@web07:~\x07jdoesmith@web07:~> ls", "(base) [jdoesmith@web07 ~]$ ls", "(venv) jdoesmith@web07:~/x> ls",
    "10:00:01 [jdoesmith@web07 ~]$ ls", "[10:00:01] jdoesmith@web07:~$ ls", "jdoesmith@web07 ~/src (main)> ls", "jdoesmith@web07:~/src (main *)$ ls"])
def test_a_prompt_names_the_person_and_the_machine(line):
    """What a recorded session shows in front of every command."""
    for host in ("web07", "jupiter"):
        names = Names([("session.log", plain_text("\n" + line.replace("web07", host) + "\n"))])
        assert (set(names.hosts), {*map(UsernameScrubber.account, names.users)}) == (
            {host}, {"jdoesmith"} if "jdoesmith" in line else set())
        assert not [user for user in names.users if "@" in user]
    assert "prdadm" not in line or list(names.sids) == ["PRD"]


@pytest.mark.parametrize("prompt", ["web07:~ # ", "root@web07:~# ", "[root@web07 ~]# ", "jdoesmith@web07:~> ", "\x1b[1m\x1b[31mweb07:~ #\x1b[m "])
@pytest.mark.parametrize("typed, shown", [("cat /etc/hosts", "127.0.0.1 localhost\n192.0.2.6 jupiter\n"), ("hostname", "jupiter\n"),
                                          ("sudo cat /etc/hosts", "192.0.2.6 jupiter # x\n"), ("cat /etc/HOSTNAME", "jupiter\n")])
def test_a_file_shown_in_a_session(prompt, typed, shown):
    text = f"{prompt}{typed}\n{shown}{prompt}ip neigh\n192.0.2.9 dev eth7 lladdr 02:00:00:00:00:01 REACHABLE\nstop\n"
    assert set(Names([("session.log", plain_text(text))]).hosts) == {"web07", "jupiter"}


@pytest.mark.parametrize("line", ["web07 login: ", "web07 login: root", "web07 login: mvonstein", "web07 login: [123.456789] watchdog: x",
                                  "192.0.2.9,[web07]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI"])
def test_a_console_and_a_known_host(line):
    assert set(Names([("notes.txt", "up\n" + line + "\n")]).hosts) == {"web07"}


@pytest.mark.parametrize("answer", ["Password: ", "Password:\nLast login: Tue Dec 22 09:58:12 on ttyS0"])
def test_who_logs_in_at_the_console_of_a_host_of_one_word(answer):
    text = "Welcome to SUSE Linux Enterprise Server 15 SP5\n\n\njupiter login: jdoesmith\n%s\n"
    names = Names([("notes.txt", text % answer)])
    assert set(names.hosts) == {"jupiter"} and names.users == ["jdoesmith"]
    for line in ("SSH login: disabled\nPassword: x\n", "Last login: never\nPassword expires: never\n", "ftp login: \n", "localhost login: root\nPassword: \n"):
        names = Names([("notes.txt", "up\n" + line)])
        assert not names.hosts and not names.users, line


@pytest.mark.parametrize("line", ["path:/usr/bin # x", "linux:~ # ls", "rescue:~ # ls", "root@localhost:~# ls", "user@host:~$ ls",
                                  "root@server:~# ls", "root@machine:~# ls", "root@ubuntu:~# ls", "PATH=/opt/x-1/bin:~/bin:$PATH", "x-1: 52> y", "a:b 5> c", "<jdoe@web07> x"])
def test_what_is_no_prompt(line):
    names = Names([("session.log", line + "\n")])
    assert not names.hosts and not names.users


@pytest.mark.parametrize("stamp", ["2026/12/23 10:00:01 [error] 12#12: *1 ", "[Wed Dec 23 10:00:01.123456 2026] [core:error] [pid 7] ",
                                   "23-Dec-2026 10:00:01.123 SEVERE [main] ", "[2026-12-23 10:00:01,123] ERROR ", "(2026-12-23 10:00:01): [be] ",
                                   '{"level":"error","time":"2026-12-23T10:00:01Z","msg":"', 'time="2026-12-23T10:00:01Z" level=error msg="'])
def test_the_log_of_a_server_in_a_folder(stamp):
    names = Names([("app.log", stamp + "user=jdoesmith from 192.0.2.5\nUnknownHostException: web07\n\tserver_name = web08\n")])
    assert set(names.hosts) == {"web07", "web08"} and names.users == ["jdoesmith"]


def test_a_date_above_what_is_no_log():
    names = Names([("web.txt", "Wed Dec 23 10:00:01 CET 2026\nuser = svcshop\nserver_name = web07\n")])
    assert set(names.hosts) == {"web07"} and not names.users


@pytest.mark.parametrize("line", HOST_SETTINGS)
def test_another_machine_in_a_setting(line):
    text = "#==[ Command ]====#\n" + line + "\n"
    for loose in (False, True):
        assert "web07" in Names([("etc.txt", re.sub("(?i)jupiter", "web07", text))], loose).hosts
        assert not Names([("etc.txt", text)], loose).hosts


@pytest.mark.parametrize("text", [
    'type=EXECVE msg=audit(1766473262.001:9001): argc=2 a0="ssh" a1="jdoesmith@web07"',
    'type=EXECVE msg=audit(1766473262.001:9001): argc=4 a0="ssh" a1="-i" a2=/root/a key a3="jdoesmith@web07"',
    'type=PROCTITLE msg=audit(1766473262.001:9001): proctitle=ssh\t-v\tjdoesmith@web07',
    '"Path": "rsync",\n"Args": [\n    "-a",\n    "/data",\n    "jdoesmith@web07:/backup"\n]'])
def test_a_command_that_is_a_list_of_its_words(text):
    names = Names([("security-audit.txt", text + "\n")])
    assert (set(names.hosts), names.users) == ({"web07"}, ["jdoesmith@web07"])


@pytest.mark.parametrize("base", ["ssh.txt", "sssd.txt", "boot.txt", "messages_config.txt", "systemd-status.txt"])
def test_a_setting_in_a_file_that_holds_a_log_as_well(base):
    text = "#==[ Configuration File ]===#\n# /etc/x.conf\nserver_name = web07\n"
    assert set(Names([(base, text)]).hosts) == {"web07"}


def test_a_setting_that_names_no_host():
    text = ("character_set_server=utf8\ncollation_server = utf8_general_ci\n./configure --host=x86_64-suse-linux-gnu\n"
            "CHOST=i686-w64-mingw32\nVolume=db-data1:/var/lib/mysql\n192.0.2.9   0x1    0x2   00:1a:2b:00:00:02   *   eth0\n"
            'KERNEL=="loop-control", OPTIONS+="static_node=loop-control"\n'
            "service/kube-system/rke2-coredns\nproxies=http://localhost:8080,foo-1\n/^Reply-To-1:/ {print}\n"
            "sed -e 's/^Message-ID:/x/'\npath: ^[a-zA-Z0-9:/_-]+$\nsource: salt://manager_org_1/x-1/init.sls\n"
            "master=br-lan\nslave-type=bridge\n")
    assert not Names([("etc.txt", text)]).hosts and not Names([("etc.txt", text)], loose=True).hosts


@pytest.mark.parametrize("name", ["nfs-server", "salt-master", "mail-server", "Zabbix-Proxy", "prod-db", "nfs-server-7"])
def test_a_machine_called_like_a_unit_leaves_the_unit_its_name(name):
    text = f"{name}:/export /home nfs defaults 0 0\nmaster: {name}\n\tproxy_pass http://{name}:8080;\n"
    kept = [] if name.endswith(("r", "y")) else [name]
    assert list(Names([("etc.txt", text)]).hosts) == list(Names([("etc.txt", text)], loose=True).hosts) == kept


def test_who_prints():
    text = ("system default destination: laser7\n"
            "laser7-12               lschmidt         1024   Mon 21 Dec 2026 10:00:00 AM CET\n"
            "laser7-13               root             1024   Mon 21 Dec 2026 10:00:00 AM CET\n")
    assert Names([("print.txt", text)]).users == ["lschmidt"]
    assert Names([("etc.txt", text)]).users == []


@pytest.mark.parametrize("loose", [False, True])
def test_the_domain_in_an_iscsi_name_is_spelled_backwards(loose):
    names = Names([("fs-iscsi.txt", "InitiatorName=iqn.2026-01.com.example.corp:jupiter\n"
                   "ip-192.0.2.1:3260-iscsi-iqn.2026-01.com.example.lan:x-lun-0\n")], loose=loose)
    assert not names.domains


@pytest.mark.parametrize("given", [
    ["Example Trading GmbH", "Jane Doesmith", "+49 911 5550100"], ["Example Trading Co., Ltd.", "Jane Q. Doesmith Jr.", "+1 (555) 010-0199"],
    ["Example S.A.", "Dr. Jane Doesmith", "+49 911 5550100"]])
def test_whom_supportconfig_was_given_as_the_contact(tmp_path, given):
    src = tree(tmp_path / "scc_x", {
        "basic-environment.txt": "Company:\t %s\nTerminal ID: 7\nName:\t\t%s\nPhone:\t   %s\n" % tuple(given),
        "summary.xml": "<customer>\n  <company>%s</company>\n  <contact>%s</contact>\n  <phone>%s</phone>\n" % tuple(given),
        "supportconfig.txt": "Command with Args: /sbin/supportconfig -Q -O %s -N %s -P %s -M 7\n" % tuple(given),
        "web.txt": "subject=C = DE, O = \"%s\", CN = x\n" % given[0]})
    folder.run_folder_mode(_args([src], tmp_path), _Logger())
    out = texts(tmp_path / "scc_x_scrubbed")
    assert len(out) == 8
    assert not [n for n in given for t in out if n in t], out
    assert not [f for f, text in zip(sorted(os.listdir(str(src))), out[4:]) for f in unlisted_names(f, text, set())]


@pytest.mark.parametrize("text", [
    r'{"log":"{\"host\":\"db21\",\"msg\":\"up\"}\n","stream":"stdout"}', '{"host":{"name":"db21"},"message":"up"}',
    '{"agent":{"id":"7","hostname":"db21"},"message":"up"}', "<remote_syslog>db21</remote_syslog>", "<nis_server>db21</nis_server>",
    "<ldap_server>db21</ldap_server>", "<ntp_server>db21</ntp_server>", "<kdc>db21</kdc>", "jdbc:oracle:thin:@//db21:1521/x",
    "Server=db21;Database=x;User Id=user1;", "Server=db21,1433;Database=x", "Server=db21\\INST1,1433;Database=x", r"Data Source=db21\SQLEXPRESS;Initial Catalog=x", "SERVERNODE=db21:30015;UID=user1", "Driver=HDBODBC;ServerNode=db21:30015",
    "machine db21 login user1 password x", '#4  0x000055 in go (host=0x55d0c0 "db21", port=22) at a.c:3',
    '#5  0x000055 in go (host=host@entry=0x55d0c0 "db21", port=22) at a.c:3', 'host = 0x55d0c0 "db21"',
    r'{"log":"{\"host\":{\"ip\":\"x\",\"name\":\"db21\"}}\n","stream":"stdout"}', '{ "host": { "name": "db21" } }',
    '{\n  "host": {\n    "id": 7,\n    "name": "db21"\n  }\n}', "    db21.45678 > 192.0.2.7.443: Flags [S], cksum 0x1 (correct), seq 1, length 0"])
def test_places_that_name_a_machine(text):
    assert list(Names([("notes.txt", "up\n" + text + "\n")]).hosts) == ["db21"]
    assert [n for _, n in unlisted_names("notes.txt", text.replace("db21", "jupiter"), set())] == ["jupiter"]


@pytest.mark.parametrize("text", [
    '{"user":{"name":"jdoesmith"},"message":"up"}', '$["username"=>"jdoesmith", "uid"=>1004]', '{"user":{"username":"jdoesmith","groups":["x"]}}',
    "jdoesmith PS 2026-12-22 0 99999 7 -1 (Password set, SHA512 crypt.)", "jdoesmith P 12/22/2026 0 99999 7 -1",
    "jdoesmith LK 2026-12-22 0 99999 7 -1 (Password locked.)", "jdoesmith:\nWhen                Type  Source                  Valid\n",
    "machine db21 login jdoesmith password x", '#4  0x000055 in go (user=0x55d0c0 "jdoesmith", port=22) at a.c:3'])
def test_places_that_name_a_login(text):
    assert Names([("notes.txt", "up\n" + text + "\n")]).users == ["jdoesmith"]


ACCOUNT = ("<user>\n  <fullname>%s</fullname>\n  <home>/x</home>\n  <uid>%d</uid>\n"
           "  <username>%s</username>\n</user>\n")


def test_the_persons_in_an_autoyast_profile():
    text = ACCOUNT % ("Jane Doesmith", 1004, "jdoesmith") + ACCOUNT % ("User for polkitd", 499, "polkitd")
    assert Names([("y2log.txt", text)]).users == ["jdoesmith", "Jane Doesmith"]
    text = '1 <1> linux(9) [Ruby] x.rb:1 {"username"=>"jdoesmith", "fullname"=>"Jane Doesmith", "uid"=>1004}\n'
    assert Names([("y2log.txt", text)]).users == ["jdoesmith", "Jane Doesmith"]
    text = ACCOUNT % ("Janet", 1004, "user1") + ACCOUNT % ("SSH daemon", 482, "sshd")
    assert [name for _, name in unlisted_names("y2log.txt", text, set())] == ["Janet"]


def test_a_title_in_a_documentation_is_no_person():
    text = '"documentation":"<p><fullname>Lake Formation</fullname> <p>The user <user>jdoe</user> of it</p>"\n'
    assert Names([("x.json", text)]).users == [] == [*unlisted_names("x.json", text, set())]


def test_a_contact_of_one_word_may_be_an_ordinary_one():
    names = Names([("basic-environment.txt", "Company:\t Target\nName:\t\tSupport\nPhone:\t   4711\n")])
    assert not names.users


@pytest.mark.parametrize("line", [
    r"const RED = '\u001b[31m', RESET = '\u001b[0m';", r'BOLD = "\u001b[1m" + "\u001b[4m"', r'CODE = "\u001b[{}m"', r'CLEAR = "\u001b[2J\u001b[H"',
    r'{"error": "\u001b[31m", "reset": "\u001b[0m"}'])
def test_the_colours_a_program_names_stay(line):
    assert plain_text(line) == line and plain_text(line.replace("u001b[", "u001b[32mOK")).count("u001b") < line.count("u001b")


HMC = "hmc0=x=0;HscName=9000CR9*1234567;HscHostName=%s;HscIPAddr=192.0.2.9;"


@pytest.mark.parametrize("base", ["hardware.txt", "trace.out"])
def test_the_console_that_manages_a_power_system(base):
    names = Names([(base, f"x\n{HMC % 'ab-hmc-one'}\n04/12 10:00 {HMC % 'hmc7.example.org'}\n")])
    assert set(names.hosts) == {"ab-hmc-one"} and "hmc7.example.org" in names.runs and "example.org" in names.domains
    for word in "console", "localhost", "none", "host-3", "":
        assert not Names([(base, f"x\n{HMC % word}\n")]).hosts, word
    assert [n for _, n in unlisted_names(base, HMC % "jupiter", set())] == ["jupiter"]


AWS, AZURE, SPACE = "210987654321", "1a2b3c4d-1111-4222-8333-9a8b7c6d5e4f", "00112233-4455-6677-8899-aabbccddeeff"
CLOUD = {"a.txt": f"queue {AWS}/q1 {AWS}\nstarted at 555666777888 us, size 987654321098\nid {AZURE.upper()} x {SPACE}\n"
                  "dev-mapper-vg_HB1\\x2dS01_data.device\nroot@ab-hmc-one   *   rw\n",
         "b.txt": f'| Detected cloud provider account ID from AWS: "{AWS}"\n{{"key":"subscription","value":"{AZURE}"}}\n'
                  f"./start.sh src/main.py --workspaceId {SPACE} --x\n/usr/sap/S01/D00\n{HMC % 'ab-hmc-one'}\n"
                  "tenant=00000000-0000-0000-0000-000000000000\n"}


def scrubbed_cloud(tmp_path, name, **kw):
    kw.setdefault("cfg", ScrubConfig(dataset_dir=str(tmp_path / "ds"), obfuscate_sap_sid=True))
    folder.run_folder_mode(_args([tree(tmp_path / name, CLOUD)], tmp_path, **kw), _Logger())
    return [(tmp_path / (name + "_scrubbed") / f).read_text() for f in CLOUD]


def test_what_only_the_second_file_names_is_replaced_in_the_first(tmp_path):
    one, four = (scrubbed_cloud(tmp_path, f"case{jobs}", jobs=jobs) for jobs in (1, 4))
    assert one == four
    assert one[0].endswith("queue SCRUBBED_ACCOUNT_1/q1 SCRUBBED_ACCOUNT_1\nstarted at 555666777888 us, size 987654321098\n"
                           "id SCRUBBED_ACCOUNT_2 x SCRUBBED_ACCOUNT_3\n"
                           "dev-mapper-vg_HB1\\x2dHA1_data.device\nroot@host-1   *   rw\n")
    assert "tenant=00000000-0000-0000-0000-000000000000\n" in one[1] and "SERIAL_0;HscHostName=host-1;" in one[1]
    assert not re.findall(f"(?i){AWS}|{AZURE}|{SPACE}|S01|ab-hmc|1234567;", "".join(one))


@pytest.mark.parametrize("jobs", [1, 4])
def test_an_account_keeps_the_name_the_mapping_has(tmp_path, jobs):
    mapping = _mappings_file(tmp_path, {"cloud_token": {AZURE.upper(): "SCRUBBED_ACCOUNT_0123456789ab", "x" * 40: "SCRUBBED_BEARER_1"}})
    out = scrubbed_cloud(tmp_path, "case1", jobs=jobs, mappings=mapping)
    assert "queue SCRUBBED_ACCOUNT_3/q1" in out[0] and "id SCRUBBED_ACCOUNT_0123456789ab x SCRUBBED_ACCOUNT_4\n" in out[0]
    assert '"value":"SCRUBBED_ACCOUNT_0123456789ab"' in out[1]


@pytest.mark.parametrize("jobs", [1, 4])
def test_a_preload_teaches_the_accounts_of_all_inputs(tmp_path, jobs):
    first, second = (tree(tmp_path / name, {name: CLOUD[name], "x.txt": "x\n"}) for name in CLOUD)
    preload.run_preload_mode(_args([first, second], tmp_path), _Logger())
    learned = _saved_mapping(tmp_path)
    assert list(learned["cloud_token"]) == [AWS, AZURE, SPACE]
    folder.run_folder_mode(_args([first], tmp_path, jobs=jobs, mappings=_mappings_file(tmp_path, learned)), _Logger())
    out = (tmp_path / "a.txt_scrubbed" / "a.txt").read_text()
    assert f"queue {learned['cloud_token'][AWS]}/q1" in out and not re.findall(f"(?i){AZURE}|{SPACE}", out)


@pytest.mark.parametrize("mode", ["file", "folder", "stdin"])
def test_an_account_among_the_repeated_lines_of_a_log(tmp_path, monkeypatch, mode):
    """A line that differs in its numbers alone is not read, unless one is known."""
    row = "Dec 22 10:00:01 dbalpha app[7]: %s %s of the queue is worked on, wait\n"
    rows = [row % ("item", 100000000000 + i) for i in range(2000)] + [row % ("item", AWS), row % ("item", AWS + "us")]
    out = in_mode(mode, tmp_path, monkeypatch, "app.log", "".join(rows) + f"account-id: {AWS}\n")
    assert AWS not in out and " item SCRUBBED_ACCOUNT_1 of" in out and " item SCRUBBED_ACCOUNT_1us of" in out and " item 100000001999 of" in out
    rows = [row % ("owner-id:", 100000000000 + i) for i in range(2000)]
    assert len(Names([("app.log", "".join(rows))]).accounts) == 2000


def test_the_accounts_stay_when_tokens_do(tmp_path):
    config = ScrubConfig(dataset_dir=str(tmp_path / "ds"), obfuscate_token=False)
    out = scrubbed_cloud(tmp_path, "case1", cfg=config)
    assert f"queue {AWS}/q1" in out[0] and not _saved_mapping(tmp_path).get("cloud_token")


@pytest.mark.parametrize("with_mapping", [True, False])
def test_verify_finds_what_is_put_back(tmp_path, with_mapping):
    scrubbed_cloud(tmp_path, "case1")
    out, maps = tmp_path / "case1_scrubbed", _saved_mapping(tmp_path) if with_mapping else {}
    assert not verify_scrubbed_folder(str(out), maps, config=ScrubConfig(obfuscate_sap_sid=True), jobs=1)
    tree(out, CLOUD)
    found = [(f["file"], f["value"].lower()) for f in verify_scrubbed_folder(str(out), maps, config=ScrubConfig(obfuscate_sap_sid=True), jobs=1)]
    everywhere = [("a.txt", v) for v in (AWS, AZURE, SPACE, "s01", "ab-hmc-one")] if with_mapping else []
    for name, value in everywhere + [("b.txt", v) for v in ("ab-hmc-one", AWS, AZURE, SPACE)]:
        assert [v for f, v in found if f == name and value in v], (name, value, found)


@pytest.mark.parametrize("jobs", [1, 4])
def test_verify_knows_an_account_beside_a_letter_and_the_guids_of_nobody(tmp_path, jobs):
    zeros, ones = "00000000-0000-0000-0000-000000000000", "ffffffff-ffff-ffff-ffff-ffffffffffff"
    text = f"bucket backup{AWS}eu\nvm-{AZURE.upper()}_x\nboot id {zeros} {ones} {'0' * 12}\n"
    maps = {"cloud_token": {n: f"SCRUBBED_ACCOUNT_{i}" for i, n in enumerate((AWS, AZURE, zeros, ones, "0" * 12), 1)}}
    top = tree(tmp_path / "case", {"a.txt": text, "b.txt": f"email_{AWS}@scrubbed.local 1{AWS} {AWS}1\n"})
    found = verify_scrubbed_folder(str(top), maps, config=ScrubConfig(), jobs=jobs)
    assert [(f["file"], f["category"], f["value"]) for f in found] == [("a.txt", "cloud token", AWS), ("a.txt", "cloud token", AZURE.upper())]
    folder.run_folder_mode(_args([str(top)], tmp_path, jobs=jobs, mappings=_mappings_file(tmp_path, maps)), _Logger())
    out = (tmp_path / "case_scrubbed" / "a.txt").read_text()
    assert out.endswith(text.replace(AWS, "SCRUBBED_ACCOUNT_1").replace(AZURE.upper(), "SCRUBBED_ACCOUNT_2"))


def test_the_azure_account_an_agent_names(tmp_path):
    top = tree(tmp_path / "case", {"a.txt": f"id {AZURE} x\n", "b.txt": f'| Detected cloud provider account ID from Azure: "{AZURE}"\n'})
    assert [f["file"] for f in verify_scrubbed_folder(str(top), {}, config=ScrubConfig(), jobs=1)] == ["b.txt"]
    folder.run_folder_mode(_args([str(top)], tmp_path), _Logger())
    assert "id SCRUBBED_ACCOUNT_1 x" in (tmp_path / "case_scrubbed" / "a.txt").read_text()
