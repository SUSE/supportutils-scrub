"""Each category switch in the config file: off keeps the value and verify
does not report it, the default still scrubs it."""

import logging

import pytest

from supportutils_scrub.config_reader import ConfigReader
from supportutils_scrub.pipeline import build_chain
from supportutils_scrub.processor import FileProcessor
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


def _run(tmp_path, switch, text, seed):
    conf = tmp_path / 'scrub.conf'
    conf.write_text(f'{switch} = no\n' if switch else '\n')
    cfg = ConfigReader(str(conf)).read_config()
    chain = build_chain(dict(seed), cfg)
    out = FileProcessor(cfg, chain).process_text(text, logging.getLogger('t'), False)
    d = tmp_path / 'out'
    d.mkdir(exist_ok=True)
    (d / 'f.txt').write_text(out)
    mappings = {s.name: dict(s.mapping) for s in chain}
    findings = verify_scrubbed_folder(str(d), mappings, config=cfg,
                                      check_identity=False, jobs=1)
    return out, findings


@pytest.mark.parametrize('switch,text,value,seed', CASES)
def test_switched_off_the_value_stays_and_verify_is_clean(tmp_path, switch, text, value, seed):
    out, findings = _run(tmp_path, switch, text, seed)
    assert value in out
    assert findings == []


@pytest.mark.parametrize('switch,text,value,seed', CASES)
def test_by_default_the_value_is_scrubbed(tmp_path, switch, text, value, seed):
    out, findings = _run(tmp_path, None, text, seed)
    assert value not in out, out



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
