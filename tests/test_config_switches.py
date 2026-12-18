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

