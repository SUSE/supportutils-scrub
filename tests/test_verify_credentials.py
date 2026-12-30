"""verify.py mirrors the password scrubber (a pattern change is a two-file
change): the residual scan must flag every credential form the scrubber
now replaces, or a scrub that missed one passes verification."""

import os
from types import SimpleNamespace

import pytest

from supportutils_scrub.password_scrubber import PasswordScrubber
from supportutils_scrub.unlisted import CATEGORIES
from supportutils_scrub.verify import verify_scrubbed_folder

from test_password_forms import FILES, PW, ROWS, SHIPPED

SECRET = "Qx7~vB2mK9pLd4RtZ0aWcE1sYn6Uf8Hj3Gk5"


def _findings(tmp_path, name, text):
    d = tmp_path / "scrubbed"
    d.mkdir(exist_ok=True)
    (d / name).write_text(text)
    return [f for f in verify_scrubbed_folder(str(d), {}, check_identity=False, jobs=1)
            if f["category"] not in CATEGORIES]


def test_attribute_pair_credential_is_flagged(tmp_path):
    f = _findings(tmp_path, "cib.xml",
                  f'<nvpair id="a2" name="passwd" value="{SECRET}"/>\n')
    assert any(SECRET in x["value"] for x in f), f


def test_secret_with_symbols_is_flagged_whole(tmp_path):
    f = _findings(tmp_path, "ha.txt", f"params passwd={SECRET} ssl=1\n")
    assert any(SECRET in x["value"] for x in f), f


def test_scrubbed_forms_are_not_flagged(tmp_path):
    f = _findings(tmp_path, "cib.xml",
                  '<nvpair name="passwd" value="scrubbed_pass_1"/>\n'
                  'password=scrubbed_pass_2\n')
    assert not [x for x in f if x["category"] == "password value"], f


def test_keys_that_only_end_in_a_secret_word_are_not_flagged(tmp_path):
    f = _findings(tmp_path, "mixed.txt",
                  "Speculative Store Bypass: Mitigation: Speculative Store Bypass disabled\n"
                  "/sys/devices/system/cpu/vulnerabilities/spec_store_bypass:Mitigation: x\n"
                  "dbadm ALL=(ALL) NOPASSWD: CMD_ONE, CMD_TWO\n"
                  'POSTFIX_MAP_LIST="virtual sasl_passwd:600 relay"\n'
                  "  local pwd='~'\n"
                  'ImportCredential="agetty.*" "login.*"\n'
                  "LoadCredential=tls.key:/etc/ssl/private/key.pem\n"
                  "ConditionCredential=|sysusers.extra\n"
                  '    password            = "(null)"\n'
                  "pass it with the --set-credential= switch.\n")
    assert not [x for x in f if x["category"] == "password value"], f


def test_the_same_shapes_with_a_secret_are_still_flagged(tmp_path):
    lines = [f"SetCredential=db.password:{SECRET}", f"bypass_password={SECRET}",
             f"sasl_passwd: {SECRET}", f"--password={SECRET}"]
    for i, line in enumerate(lines):
        f = _findings(tmp_path, f"s{i}.txt", line + "\n")
        assert [x for x in f if x["category"] == "password value"], line


def test_an_rpm_version_with_a_git_tail_is_not_an_address(tmp_path):
    d = tmp_path / "scrubbed"
    d.mkdir()
    (d / "rpm.txt").write_text(
        "libnuma1      SUSE Linux Enterprise 15    2.0.14.20.g4ee5e0c-150400.1.24\n"
        "route via 10.20.30.50.\n")
    f = verify_scrubbed_folder(str(d), {}, check_identity=False, jobs=1,
                               config=SimpleNamespace(obfuscate_private_ip=True, obfuscate_mac=True))
    assert [x["value"] for x in f if x["category"] == "unlisted IPv4"] == ["10.20.30.50"], f


def test_a_placeholder_an_older_run_mapped_is_not_searched(tmp_path):
    d = tmp_path / "scrubbed"
    d.mkdir()
    (d / "sysfs.txt").write_text('    password = "(null)"\n')
    (d / "updates.txt").write_text("2026-01-01|command|root@host-3|zypper in x\n"
                                   f"left {SECRET}\n")
    maps = {"password": {"(null)": "scrubbed_pass_1", SECRET: "scrubbed_pass_2"},
            "cloud_token": {"root@host-3": "SCRUBBED_SSH_COMMENT_1"}}
    f = verify_scrubbed_folder(str(d), maps, check_identity=False, jobs=1)
    assert [x["value"] for x in f if x["category"] in ("password", "cloud token")] == [SECRET], f


@pytest.mark.parametrize("held", [{}, {"0x12345678": "scrubbed_pass_1", "0x1a2b3c4d5e class": "scrubbed_pass_2"}])
def test_the_address_of_a_token_is_no_leak_in_any_form(tmp_path, held):
    d = tmp_path / "scrubbed"
    d.mkdir()
    s = PasswordScrubber(mappings={"password": held})
    for i, text in enumerate(["x --token 0x12345678\n", "Creating, token = 0x12345678\nDestroying, token = 0x12345678\n",
                              "lib_token= 0x1a2b3c4d5e class id=1\n", "<token>0x12345678</token>\n",
                              'x.c:13 [mod]f =_ "x token = %pK\\012"\ny.c:14 [mod]g =_ "y addr %pK\\012"\n']):
        (d / f"{i}.txt").write_text(s.scrub(text))
    assert not verify_scrubbed_folder(str(d), {"password": s.mapping}, check_identity=False, jobs=1)
    assert s.mapping == held


def test_exemptions_do_not_cover_a_real_value(tmp_path):
    lines = ["s3cmd --access-key= Qx7vB2mK9pLd", "PWD=~Qx7vB2mK9pLd",
             "ldap_passwd: 0451", "mfa_bypass=Qx7vB2mK9pLd"]
    for i, line in enumerate(lines):
        f = _findings(tmp_path, f"e{i}.txt", line + "\n")
        assert [x for x in f if x["category"] == "password value"], line


def test_a_mapped_secret_shaped_like_a_variable_is_still_searched(tmp_path):
    d = tmp_path / "scrubbed"
    d.mkdir()
    (d / "cmd.txt").write_text("curl -u user1:$Winter2026 https://repo.example.com/\n")
    f = verify_scrubbed_folder(str(d), {"auth": {"$Winter2026": "SCRUBBED_SECRET_1"}},
                               check_identity=False, jobs=1)
    assert [x["value"] for x in f if x["category"] == "credential"] == ["$Winter2026"], f


def test_cpu_vulnerability_states_are_not_secrets(tmp_path):
    f = _findings(tmp_path, "cpu.txt",
                  "/sys/devices/system/cpu/vulnerabilities/spec_store_bypass:Not affected\n"
                  "Spec store bypass: Not affected\n"
                  "Speculative Store Bypass: Vulnerable\n")
    assert not [x for x in f if x["category"] == "password value"], f


@pytest.mark.parametrize("line", [
    "psk=%s", "\tauth_pass %s", "rocommunity %s", "DB_PASS=%s", "community = %s",
    "ipmitool -H h -U admin -P %s sel list", "snmpget -v3 -u bob -A %s h", "SAPPASS: $%s",
    "cache redis://:%s@cache.example.com:6379/0", "AUTHORIZATION: BEARER %s",
    "Endpoint=sb://x/;SharedAccessKey=%s", "client-key-data: %s", "key ASIA0123456789ABCDEF",
    "root:$6$salt$%s:19000::",
])
def test_what_a_scrubber_would_still_replace_is_reported_once(tmp_path, line):
    secret = "Qx7avB2mK9pLd4RtZ0aWcE1sYn6Uf8Hj3Gk5"
    text = "first line\n%s\nlast\n" % (line.replace("%s", secret))
    f = _findings(tmp_path, "x.txt", text)
    assert [x["line"] for x in f] == [2], f
    assert secret in f[0]["value"] or "ASIA" in f[0]["value"], f


def test_a_secret_that_is_part_of_another_one_is_reported_too(tmp_path):
    f = _findings(tmp_path, "x.txt", "redis://:Qx7avB2mK9@h/0 redis://:Qx7avB2m@h/1\n")
    assert [x["value"].rsplit(":", 1)[1] for x in f] == ["Qx7avB2mK9", "Qx7avB2m"], f


@pytest.mark.parametrize("line", [
    "psk=scrubbed_pass_1", "redis://:SCRUBBED_SECRET_1@h/0", "https://user1@example.com/", "https://git@example.com/x",
    "client-key-data: SCRUBBED_PRIVKEY_1", "https://updates.example.com/x?SCRUBBED_TOKEN_1", "PWD=/root",
    "Authorization: Basic SCRUBBED_BASIC_1", "password=$DB_PASS", "password := scrubbed_pass_1", "password: |2-",
    "https://example.com/?password=scrubbed_pass_1&x=1", 'accesskey="s"',
    "Defaults listpw=never", "Defaults verifypw=all", 'password = b"scrubbed_pass_1"', r'{"x": "password=\\\"scrubbed_pass_1\\\""}',
    r'expect -c "expect \"New password:\"; send \"scrubbed_pass_1\r\""', "call Log('Token = ' . a:token . ', ')",
    "user=x|password=scrubbed_pass_1|host=y", "https://example.com/cb?token=scrubbed_pass_1#top", "sed -i 's|password=.*|password=scrubbed_pass_1|' x",
    "SetCredential=mysql.x:scrubbed_pass_1", "Authorization: PVEAPIToken=scrubbed_pass_1", "Authorization: Token token=scrubbed_pass_1", "bindpw :scrubbed_pass_1",
    "Relay bypass: Normal",
])
def test_what_a_scrubber_leaves_is_not_reported(tmp_path, line):
    assert _findings(tmp_path, "x.txt", line + "\n") == []


def test_a_key_block_of_another_kind_is_flagged(tmp_path):
    f = _findings(tmp_path, "x.txt", "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nlQdGBF\n")
    assert [x["category"] for x in f] == ["private key"], f


@pytest.mark.parametrize("kind", ["PRIVATE KEY", "CERTIFICATE"])
def test_a_key_without_its_beginning_is_flagged(tmp_path, kind):
    rows, end = "aB3+" * 16 + "\n" + "aB3+" * 5 + "Q==\n", "-----END %s-----\n" % kind
    f = _findings(tmp_path, "x.txt", "# tail -n 3 x\n" + rows + end)
    assert [(x["category"], x["line"]) for x in f] == [(kind.lower(), 4)], f
    f = _findings(tmp_path, "x.txt", "-----BEGIN %s-----\n" % kind + rows + end + "x\n" + end)
    assert [(x["category"], x["line"]) for x in f] == [(kind.lower(), 1)], f
    for body in ("SCRUBBED_PRIVKEY_1\n", "-----BEGIN %s-----\nSCRUBBED_CERT_1\n" % kind, "the end of a key is\n", ""):
        assert _findings(tmp_path, "x.txt", body + end) == [], body


def test_a_certificate_is_flagged(tmp_path):
    text = "x\n-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n"
    f = _findings(tmp_path, "x.txt", text % "MIIDdTCCAl2gAwIBAgIUEx")
    assert [(x["category"], x["line"]) for x in f] == [("certificate", 2)], f
    assert _findings(tmp_path, "x.txt", text % "SCRUBBED_CERT_1") == []
    assert _findings(tmp_path, "x.txt", '"-----BEGIN CERTIFICATE-----SCRUBBED_CERT_1-----END CERTIFICATE-----"\nx\n') == []
    assert _findings(tmp_path, "x.txt", text % "\nSCRUBBED_CERT_1") == []


@pytest.mark.parametrize("line", [
    "grep -c '-----BEGIN CERTIFICATE-----' x.pem", "awk '/-----BEGIN CERTIFICATE-----/{n++} n == 1' x.pem",
    "sed -n '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/p' x.pem", 'CERT_FOOTER = "-----BEGIN CERTIFICATE-----"',
    'salt x x509.write_pem "-----BEGIN CERTIFICATE-----MIIGMzCC BBugA..." path=/x',
])
def test_a_command_that_names_the_marker_is_no_certificate(tmp_path, line):
    assert _findings(tmp_path, "x.txt", line + "\nnext line\n") == []
    f = _findings(tmp_path, "x.txt", '"-----BEGIN PRIVATE KEY-----\\n" .\n"%s"\n' % ("aB3+" * 16))
    assert [x["category"] for x in f] == ["private key"], f


def test_random_bytes_of_a_binary_file_are_no_password(tmp_path):
    d = tmp_path / "scrubbed"
    d.mkdir()
    (d / "x.bin").write_bytes(b"\0\x01\x02 7Pw=\x1b\x07q\xd3\xa3]Cb\0\0_CMDLINE=sshpass -p hunter2x ssh h\0" * 3)
    f = verify_scrubbed_folder(str(d), {}, check_identity=False, jobs=1)
    assert [(x["value"], x["count"]) for x in f] == [("_CMDLINE=sshpass -p hunter2x", 3)], f


@pytest.mark.parametrize("line", [
    "root_password_sha2 = " + "0a1b2c3d" * 8, "mka-cak=00112233445566778899aabbccddeeff", "[gsm]\npin=73914711", "nsSymmetricKey:: " + PW,
    "nsSymmetricKey:: scrubbed_pass_1\n " + PW * 3, "password admin " + PW, "$ActionLibdbiPassword " + PW, '{default_pass, <<"%s">>}' % PW,
    "primaryauth " + PW, "tls-key-file-pass " + PW, "198.51.100.4:1812   %s   3" % PW, "allow admin:" + PW, 'joe  *  "%s"  *' % PW, '"joe" "%s"' % PW,
    "set mailserver mail.example.com username joe password " + PW])
def test_a_password_in_a_config_file_is_reported_once(tmp_path, line):
    f = _findings(tmp_path, "etc.txt", line + "\n")
    assert [(x["category"], x["line"]) for x in f] == [("password value", line.count("\n") + 1)], f


@pytest.mark.parametrize("path, text", FILES + ROWS)
@pytest.mark.parametrize("alone", [True, False])
def test_the_rows_of_a_file_are_reported(tmp_path, path, text, alone):
    word = "Sommerwind"
    text = text.replace("%s7", "%s77") % word + "\n"
    name, text = (path.lstrip("/"), text) if alone else ("etc.txt", "#==[ Configuration File ]==#\n# %s\n%s" % (path, text))
    (tmp_path / "scrubbed" / name).parent.mkdir(parents=True)
    f = [x for x in _findings(tmp_path, name, text) if x["category"] == "password value"]
    assert len(f) == 1 and word in f[0]["value"], f


@pytest.mark.parametrize("text", SHIPPED)
def test_what_a_file_is_shipped_with_is_not_reported(tmp_path, text):
    path = text[2:text.index("\n")].lstrip("/")
    (tmp_path / "scrubbed" / path).parent.mkdir(parents=True)
    f = _findings(tmp_path, path, text.partition("\n")[2]) + _findings(tmp_path, "etc.txt", text)
    assert not [x for x in f if x["category"] == "password value"], f
