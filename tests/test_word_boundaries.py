"""What may stand beside a known name: the end of an escape in front of it,
a dash behind a domain, the parts of a file name around an address."""

import pytest

from supportutils_scrub import verify as V
from supportutils_scrub.learn import Names
from supportutils_scrub.pipeline import build_chain, name_scrubber
from supportutils_scrub.processor import FileProcessor, drop_codes
from supportutils_scrub.scrub_config import ScrubConfig

SEED = {
    'ip': {'203.0.113.17': '198.16.0.17'},
    'ipv6': {'2a00:1450:4001:81b::200e': '2001:db8::1'},
    'mac': {'52:54:00:ab:cd:ef': '00:1A:2B:00:00:01'},
    'domain': {'corp.example.com': 'dom1.aaa', 'acmead': 'dom2'},
    'hostname': {'web01': 'host-1'},
    'user': {'jweberling': 'user1'},
}
NAMES = ['203.0.113.17', '2a00:1450:4001:81b::200e', '52:54:00:ab:cd:ef', 'corp.example.com',
         'ACMEAD', 'web01', 'jweberling']
ESCAPES = [r'\n', r'\r', r'\t', '%0A', '%2F', '%3D', '#012', '#011', r'\u003c', r'\x2d',
           ' \x1b[32m', ' \x1b[0;1m', ' \x1b[01;31m\x1b[K']


def _seed():
    return {k: dict(v) for k, v in SEED.items()}


def _scrub(text):
    cfg = ScrubConfig()
    return FileProcessor(cfg, build_chain(_seed(), cfg)).process_text(text, None, False)


def _reported(tmp_path, text):
    (tmp_path / 'a.txt').write_text(text)
    return {f['value'].lower() for f in V.verify_scrubbed_folder(
        str(tmp_path), _seed(), config=ScrubConfig(), check_patterns=False)}


@pytest.mark.parametrize('escape', ESCAPES)
def test_a_name_behind_an_escape_is_replaced_and_reported(tmp_path, escape):
    text = ''.join('out: up%s%s end\n' % (escape, name) for name in NAMES)
    out = _scrub(text).split('\n')
    for name, line in zip(NAMES, out):
        assert name.lower() not in line.lower(), line
        assert line.startswith('out: up' + drop_codes(escape)), line
    assert _reported(tmp_path, text) >= {n.lower() for n in NAMES}


@pytest.mark.parametrize('text', [
    '/var/log/apache2/shop.corp.example.com-access_log', 'corp.example.com-0001/fullchain.pem',
    r'RewriteCond %{HTTP_HOST} !^shop\.corp\.example\.com$ [NC]', r'"domain=shop\\\\.corp\\\\.example\\\\.com"', 'cred_shop_corp_example_com'])
def test_a_domain_with_a_dash_behind_it_or_escaped_dots(tmp_path, text):
    out = _scrub(text + '\n')
    assert 'example' not in out and 'dom1' in out, out
    assert _reported(tmp_path, text + '\n')


def test_a_longer_word_is_another_name(tmp_path):
    text = 'xcorp.example.com corp.example.community corp.example.com2 myjweberling web012 aweb01\n'
    assert _scrub(text) == text
    assert not _reported(tmp_path, text)


@pytest.mark.parametrize('name', [
    '203.0.113.17.log', '203.0.113.17.1', '203.0.113.17-20261221.xz', 'syslog-203.0.113.17.log', 'fw_203.0.113.17.trc',
    'known_hosts.203.0.113.17', '203.0.113.17.2026-12-23.log', '203.0.113.17.20261223.gz', 'dump-203.0.113.17.443.txt'])
def test_a_known_address_inside_a_file_name(tmp_path, name):
    """rsyslog writes a file per sender."""
    cfg = ScrubConfig()
    want = name.replace('203.0.113.17', '198.16.0.17')
    assert _scrub('-rw-r--r-- 1 root root 5 %s\n' % name) == '-rw-r--r-- 1 root root 5 %s\n' % want
    assert name_scrubber(build_chain(_seed(), cfg), cfg)(name) == want
    assert _reported(tmp_path, name + '\n') == {'203.0.113.17'}


def test_an_address_in_front_of_a_date(tmp_path):
    (tmp_path / 'a.txt').write_text('hosts/45.67.89.7.2026-12-23.log lib-45.67.89.7.2026-12-23 45.67.89.7.2026-1\n')
    found = V.verify_scrubbed_folder(str(tmp_path), {}, config=ScrubConfig())
    assert [f['value'] for f in found if f['category'] == 'unlisted IPv4'] == ['45.67.89.7']
    assert _scrub('hosts/45.67.89.7.2026-12-23.log\n') == 'hosts/198.16.1.7.2026-12-23.log\n'


def test_an_unknown_one_there_is_a_version():
    text = 'bnx2x-e2-7.13.21.0.fw libfoo-7.2.3.2-1.1.x86_64 1.203.0.113.17 203.0.114.17.5 203.0.113.17.5.6\n'
    assert _scrub(text) == text


@pytest.mark.parametrize('dash', [r'\x2d', '--', r'\x2d\x2d'])
def test_the_dash_of_a_name_in_a_unit_or_a_device_name(tmp_path, dash):
    """systemd writes net-nfs\\x2dsrv01-export.mount, LVM vg--nfs--srv01-root."""
    seed = {'hostname': {'nfs-srv01': 'host-1'}, 'domain': {'corp-lab.example.com': 'dom1.aaa'},
            'user': {'anna-maria': 'user1'}, 'keyword': {'proj-zeta': 'keyword_1'}}
    unit = '  data-%s-export.mount loaded\n'
    text = ''.join(unit % name.replace('-', dash) for name in
                   ('nfs-srv01', 'db01.corp-lab.example.com', 'anna-maria', 'proj-zeta'))
    cfg = ScrubConfig()
    out = FileProcessor(cfg, build_chain({k: dict(v) for k, v in seed.items()}, cfg)).process_text(text, None, False)
    assert out == ''.join(unit % fake for fake in ('host-1', 'db01.dom1.aaa', 'user1', 'keyword_1'))
    (tmp_path / 'a.txt').write_text(text)
    assert len(V.verify_scrubbed_folder(str(tmp_path), seed, config=cfg, check_patterns=False)) == 4


def test_a_unit_name_teaches_no_part_of_a_name():
    names = Names([('systemd.txt', '  data-nfs\\x2dsrv01.corp\\x2dlab.example.com.mount loaded\n')])
    assert not [n for n in list(names.hosts) + list(names.domains) if 'x2d' in n]
    assert 'corp-lab.example.com' in names.domains


def test_an_escape_is_no_part_of_the_name_behind_it():
    text = ''.join("x[1]: {'out': 'up%sweb01.corp.example.com'}\n" % e for e in ESCAPES if e != r'\x2d')
    assert set(Names([('messages.txt', text)]).runs) == {'web01.corp.example.com'}
    from supportutils_scrub.unlisted import unlisted_names
    text = ''.join('x%shost-1.sub_0.dom1.aaa x%spc4711.dom1.aaa\n' % (e, e) for e in ESCAPES if e != r'\x2d')
    assert {name for _, name in unlisted_names('messages.txt', text, set())} == {'pc4711'}
    share = 'mount \\\\\\\\nas01.corp.example.com\\\\data'
    assert set(Names([('messages.txt', share)]).runs) == {'nas01.corp.example.com'}
