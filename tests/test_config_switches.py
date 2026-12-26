"""Each category switch in the config file: off keeps the value and verify
does not report it, the default still scrubs it."""

import logging
from pathlib import Path

import pytest

from supportutils_scrub.config_reader import ConfigReader
from supportutils_scrub.pipeline import build_chain
from supportutils_scrub.processor import FileProcessor
from supportutils_scrub.scrub_config import ScrubConfig
from supportutils_scrub.unlisted import CATEGORIES
from supportutils_scrub.verify import verify_scrubbed_folder

CASES = [
    ('obfuscate_email', 'contact jdoe@vendor.example today\n', 'jdoe@vendor.example', {}),
    ('obfuscate_password', 'db_password=Qx7vB2mK9pLd\n', 'Qx7vB2mK9pLd', {}),
    ('obfuscate_token', 'key AKIAQX7VB2MK9PLD4RTZ\n', 'AKIAQX7VB2MK9PLD4RTZ', {}),
    # base64 of jdoe:Qx7vB2mK9pLd. In a URL, user:pw@host still goes to the
    # email pass with this switch off.
    ('obfuscate_http_auth', 'Authorization: Basic amRvZTpReDd2QjJtSzlwTGQ=\n', 'amRvZTpReDd2QjJtSzlwTGQ=', {}),
    ('obfuscate_ldap', 'binddn cn=jdoe,ou=staff,dc=vendor,dc=example\n', 'cn=jdoe', {}),
    ('obfuscate_sap_sid', 'cd /usr/sap/QX1/HDB00\n', 'QX1', {'sid': {'QX1': 'S01'}}),
]


def _run(tmp_path, switch, text, seed, value='no'):
    conf = tmp_path / 'scrub.conf'
    conf.write_text(f'{switch} = {value}\n' if switch else '\n')
    cfg = ConfigReader(str(conf)).read_config()
    chain = build_chain(dict(seed), cfg)
    out = FileProcessor(cfg, chain).process_text(text, logging.getLogger('t'), False)
    d = tmp_path / 'out'
    d.mkdir(exist_ok=True)
    (d / 'f.txt').write_text(out)
    mappings = {s.name: dict(s.mapping) for s in chain}
    findings = verify_scrubbed_folder(str(d), mappings, config=cfg,
                                      check_identity=False, jobs=1)
    # no pre-scan here, so verify knows none of the names
    return out, [f for f in findings if f['category'] not in CATEGORIES]


@pytest.mark.parametrize('switch,text,value,seed', CASES)
def test_switched_off_the_value_stays_and_verify_is_clean(tmp_path, switch, text, value, seed):
    out, findings = _run(tmp_path, switch, text, seed)
    assert value in out
    assert findings == []


@pytest.mark.parametrize('switch', ['obfuscate_password', 'obfuscate_token', 'obfuscate_http_auth'])
def test_switched_off_no_word_is_taken_for_a_password(tmp_path, switch):
    d = tmp_path / 'case'
    d.mkdir()
    (d / 'notes.txt').write_text('the password of the switch is Qx7vB2mK9pLd now\n')
    found = {on: verify_scrubbed_folder(str(d), {}, config=ScrubConfig(**{switch: on}), check_identity=False, jobs=1) for on in (True, False)}
    assert [f['category'] for f in found[True]] == ['unlisted password'] and found[False] == []


@pytest.mark.parametrize('switch,text,value,seed', [c for c in CASES if c[0] != 'obfuscate_sap_sid'])
def test_by_default_the_value_is_scrubbed(tmp_path, switch, text, value, seed):
    out, findings = _run(tmp_path, None, text, seed)
    assert value not in out, out


def test_a_sap_system_id_is_scrubbed_only_when_it_is_switched_on(tmp_path):
    text, seed = 'cd /usr/sap/QX1/HDB00\n', {'sid': {'QX1': 'S01'}}
    assert _run(tmp_path, None, text, seed) == (text, [])
    out, findings = _run(tmp_path, 'obfuscate_sap_sid', text, seed, 'yes')
    assert 'QX1' not in out and findings == []


def test_the_shipped_configuration_has_the_defaults_of_the_program():
    shipped = ConfigReader(str(Path(__file__).parents[1] / 'config/supportutils-scrub.conf')).read_config()
    assert vars(shipped) == vars(ScrubConfig())
    assert not shipped.obfuscate_sap_sid


def test_with_email_off_a_url_login_that_is_an_address_is_still_a_credential(tmp_path):
    text = 'https://jdoe@corp.example:Qx7vB2mK9pLd@repo.example.com/x\n'
    out, findings = _run(tmp_path, 'obfuscate_email', text, {})
    assert 'Qx7vB2mK9pLd' not in out and 'jdoe@corp.example' not in out, out


def test_with_http_auth_off_a_url_password_stays_and_its_host_is_not_an_address(tmp_path):
    text = 'https://jdoe:Qx7vB2mK9pLd@repo.vendor.example/x\n'
    out, findings = _run(tmp_path, 'obfuscate_http_auth', text, {})
    assert 'jdoe:Qx7vB2mK9pLd@' in out and 'scrubbed.local' not in out, out
    assert findings == []


def test_with_email_off_a_kerberos_principal_is_not_reported(tmp_path):
    out, findings = _run(tmp_path, 'obfuscate_email', 'principal jdoe@CORP.EXAMPLE\n', {})
    assert 'jdoe@CORP.EXAMPLE' in out
    assert findings == []


def test_a_switch_also_silences_its_findings_in_a_binary_file(tmp_path):
    conf = tmp_path / 'scrub.conf'
    conf.write_text('obfuscate_email = no\n')
    cfg = ConfigReader(str(conf)).read_config()
    d = tmp_path / 'bin'
    d.mkdir()
    (d / 'blob.dat').write_bytes(b'\x00\x01\x02 jdoe@vendor.example \x00\xff' * 50)
    assert verify_scrubbed_folder(str(d), {}, config=cfg, check_identity=False, jobs=1) == []
    assert verify_scrubbed_folder(str(d), {}, check_identity=False, jobs=1) != []


def test_by_default_a_url_password_the_credential_pass_misses_is_scrubbed(tmp_path):
    out, findings = _run(tmp_path, None, 'redis://:Qx7vB2mK9pLd@cache.vendor.example:6379/0\n', {})
    assert 'Qx7vB2mK9pLd' not in out, out


def test_by_default_verify_reports_a_url_password_left_in(tmp_path):
    d = tmp_path / 'left'
    d.mkdir()
    (d / 'f.txt').write_text('see https://jdoe:Qx7vB2mK9pLd@repo.vendor.example/x\n')
    f = verify_scrubbed_folder(str(d), {}, check_identity=False, jobs=1)
    assert any('Qx7vB2mK9pLd' in x['value'] for x in f), f


def test_with_tokens_off_a_certificate_stays_and_is_not_reported(tmp_path):
    text = '-----BEGIN CERTIFICATE-----\n' + 'MIIDdTCCAl2gAwIBAgIUExampleA' * 9 + '\n-----END CERTIFICATE-----\n'
    out, findings = _run(tmp_path, 'obfuscate_token', text, {})
    assert text in out and findings == []


def test_with_tokens_off_a_token_secret_is_not_reported_and_with_passwords_off_it_is(tmp_path):
    text = 'aws_secret_access_key = Qx7vB2mK9pLdQx7vB2mK9pLdQx7vB2mK9pLdQx7v\n'
    out, findings = _run(tmp_path, 'obfuscate_token', text, {})
    assert 'Qx7vB2mK9pLd' in out and findings == []
    d = tmp_path / 'left'
    d.mkdir()
    (d / 'f.txt').write_text(text)
    conf = tmp_path / 'pw.conf'
    conf.write_text('obfuscate_password = no\n')
    cfg = ConfigReader(str(conf)).read_config()
    f = verify_scrubbed_folder(str(d), {}, config=cfg, check_identity=False, jobs=1)
    assert [x['category'] for x in f] == ['token value'], f


def test_with_serials_off_the_identity_check_does_not_report_them(tmp_path):
    orig = tmp_path / 'orig'
    orig.mkdir()
    (orig / 'hardware.txt').write_text('\tSerial Number: QXSN0123456789\n')
    out = tmp_path / 'scrubbed'
    out.mkdir()
    (out / 'hardware.txt').write_text('\tSerial Number: QXSN0123456789\n')
    conf = tmp_path / 'off.conf'
    conf.write_text('obfuscate_serial = no\n')
    cfg = ConfigReader(str(conf)).read_config()
    assert verify_scrubbed_folder(str(out), {}, original_folder=str(orig), config=cfg, jobs=1) == []
    assert verify_scrubbed_folder(str(out), {}, original_folder=str(orig), jobs=1) != []


NETWORK = """#==[ Command ]===#
# /sbin/ip addr
    link/ether 52:54:00:12:34:56 brd ff:ff:ff:ff:ff:ff
    inet 192.0.2.9/24 scope global eth0
    inet6 2001:db8:1::9/64 scope global
    inet6 2001:db8:1:20::25/64 scope global
#==[ Configuration File ]===#
# /etc/resolv.conf
search corp.example.lab
"""


@pytest.mark.parametrize('setting, value', [
    ('obfuscate_public_ip', '192.0.2.9'), ('obfuscate_mac', '52:54:00:12:34:56'), ('obfuscate_ipv6', '2001:db8:1::9'),
    ('obfuscate_ipv6', '2001:db8:1:20::25'),          # as long as a MAC
    ('obfuscate_domain', 'corp.example.lab'), ('obfuscate_hostname', 'webserver01'), ('hostname_preserve', 'webserver01')])
def test_the_identity_check_keeps_to_the_switches(tmp_path, setting, value):
    orig, out = tmp_path / 'orig', tmp_path / 'out'
    orig.mkdir()
    out.mkdir()
    (orig / 'network.txt').write_text(NETWORK)
    (orig / 'basic-environment.txt').write_text('Linux webserver01 6.4.0 x86_64\n')
    (out / 'a.txt').write_text(value + '\n')
    cfg = ScrubConfig()
    found = verify_scrubbed_folder(str(out), {}, original_folder=str(orig), config=cfg, jobs=1)
    assert ('system identity', value) in [(f['category'], f['value']) for f in found]
    setattr(cfg, setting, value if setting == 'hostname_preserve' else False)
    assert verify_scrubbed_folder(str(out), {}, original_folder=str(orig), config=cfg, jobs=1) == []


@pytest.mark.parametrize('setting, kind, value', [
    ('obfuscate_public_ip', 'ip', '192.0.2.9'), ('obfuscate_mac', 'mac', '52:54:00:12:34:56'),
    ('obfuscate_ipv6', 'ipv6', '2001:db8:1::9'), ('obfuscate_private_ip', 'ipv6', 'fd12:3456:789a:1::25')])
def test_what_a_switch_leaves_in_may_be_in_the_mapping_of_an_earlier_run(tmp_path, setting, kind, value):
    (tmp_path / 'a.txt').write_text(value + '\n')
    cfg = ScrubConfig()
    for on in (True, False):
        setattr(cfg, setting, on)
        found = verify_scrubbed_folder(str(tmp_path), {kind: {value: 'fake'}}, config=cfg, jobs=1)
        assert bool(found) is on, found


def test_the_domain_a_switch_leaves_in_may_stand_in_an_ldap_name(tmp_path):
    cfg = ScrubConfig()
    for name, on, left in (("ou=ou_1,dc=acmewest,dc=com", True, True), ("ou=ou_1,dc=acmewest,dc=com", False, False),
                           ("ou=Payroll,dc=acmewest,dc=com", False, True)):
        (tmp_path / 'a.txt').write_text('base ' + name + '\n')
        cfg.obfuscate_domain = on
        found = verify_scrubbed_folder(str(tmp_path), {}, config=cfg, jobs=1)
        assert bool(found) is left, (name, on, found)


def test_the_pseudonyms_of_a_first_scrub_are_no_identity(tmp_path):
    for d in ('orig', 'out'):
        (tmp_path / d).mkdir()
        (tmp_path / d / 'basic-environment.txt').write_text('Linux hostname_12 6.4.0 x86_64\n')
        (tmp_path / d / 'network.txt').write_text(
            '# /sbin/ip addr\n    link/ether 00:1A:2B:00:00:0C brd ff:ff:ff:ff:ff:ff\n    inet 198.16.0.9/24 scope global eth0\n'
            '    inet6 3fff:0:1:20::25/64 scope global\n# /etc/resolv.conf\nsearch sub_0.dom2.aab\nnameserver 100.80.0.53\n')
        (tmp_path / d / 'hardware.txt').write_text(
            'System Information\n\tSerial Number: SERIAL_10\n\tUUID: 00000000-0000-0000-0000-00000000000c\n')
    assert verify_scrubbed_folder(str(tmp_path / 'out'), {}, original_folder=str(tmp_path / 'orig'), jobs=1) == []
