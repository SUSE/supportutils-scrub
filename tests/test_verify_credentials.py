"""verify.py mirrors the password scrubber (a pattern change is a two-file
change): the residual scan must flag every credential form the scrubber
now replaces, or a scrub that missed one passes verification."""

import os
from types import SimpleNamespace

from supportutils_scrub.verify import verify_scrubbed_folder

SECRET = "Qx7~vB2mK9pLd4RtZ0aWcE1sYn6Uf8Hj3Gk5"


def _findings(tmp_path, name, text):
    d = tmp_path / "scrubbed"
    d.mkdir(exist_ok=True)
    (d / name).write_text(text)
    return verify_scrubbed_folder(str(d), {}, check_identity=False, jobs=1)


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


def test_exemptions_do_not_cover_a_real_value(tmp_path):
    lines = ["s3cmd --access-key= Qx7vB2mK9pLd", "PWD=~Qx7vB2mK9pLd",
             "ldap_passwd: 0451", "mfa_bypass=Qx7vB2mK9pLd"]
    for i, line in enumerate(lines):
        f = _findings(tmp_path, f"e{i}.txt", line + "\n")
        assert [x for x in f if x["category"] == "password value"], line


def test_a_mapped_secret_shaped_like_a_variable_is_still_searched(tmp_path):
    d = tmp_path / "scrubbed"
    d.mkdir()
    (d / "cmd.txt").write_text("curl -u jdoe:$Winter2026 https://repo.example.com/\n")
    f = verify_scrubbed_folder(str(d), {"auth": {"$Winter2026": "SCRUBBED_SECRET_1"}},
                               check_identity=False, jobs=1)
    assert [x["value"] for x in f if x["category"] == "credential"] == ["$Winter2026"], f


def test_cpu_vulnerability_states_are_not_secrets(tmp_path):
    f = _findings(tmp_path, "cpu.txt",
                  "/sys/devices/system/cpu/vulnerabilities/spec_store_bypass:Not affected\n"
                  "Spec store bypass: Not affected\n"
                  "Speculative Store Bypass: Vulnerable\n")
    assert not [x for x in f if x["category"] == "password value"], f
