import io
import json
import os
import sys
from types import SimpleNamespace

import pytest

from supportutils_scrub import audit, cli
from supportutils_scrub.audit import _redacted_argv
from supportutils_scrub.translator import Translator
from supportutils_scrub.config_reader import ConfigReader
from supportutils_scrub.scrub_config import ScrubConfig


@pytest.fixture
def conf(tmp_path):
    # never the host's /etc conf: it may turn on encrypt_mappings and prompt
    c = tmp_path / 'empty.conf'
    c.write_text('')
    return ['--config', str(c)]


def _main(monkeypatch, argv):
    monkeypatch.setattr(sys, 'argv', ['supportutils-scrub'] + argv)
    monkeypatch.delenv('SUPPORTUTILS_SCRUB_OPTS', raising=False)
    with pytest.raises(SystemExit) as e:
        cli.main()
    return e.value.code


@pytest.mark.parametrize('val,want', [('true', True), ('On', True), ('1', True),
                                      ('false', False), ('OFF', False), ('0', False)])
def test_boolean_spellings(val, want):
    assert ScrubConfig.from_dict({'obfuscate_mac': val}).obfuscate_mac is want


def test_unknown_boolean_keeps_default(capsys):
    assert ScrubConfig.from_dict({'obfuscate_mac': 'maybe'}).obfuscate_mac is True
    assert 'obfuscate_mac' in capsys.readouterr().err


def test_section_header_and_bad_line_do_not_drop_later_keys(tmp_path, capsys):
    conf = tmp_path / 'scrub.conf'
    conf.write_text('[main]\nobfuscate_domain = no   # keep off\n'
                    'garbage line\nobfuscate_mac = false\n')
    cfg = ConfigReader('/nonexistent').read_config(str(conf))
    assert cfg.obfuscate_domain is False
    assert cfg.obfuscate_mac is False
    assert 'garbage line' in capsys.readouterr().err


def test_explicit_missing_config_is_an_error(monkeypatch, tmp_path):
    assert _main(monkeypatch, ['--config', str(tmp_path / 'typo.conf'),
                               str(tmp_path)]) == 1


def test_option_prefixes_are_rejected(monkeypatch):
    monkeypatch.setattr(sys, 'argv', ['supportutils-scrub', '--host',
                                      'node1.example.com', 'x.txz'])
    with pytest.raises(SystemExit):
        cli.parse_args()


def test_audit_argv_redacts_both_forms():
    assert _redacted_argv(['--hostname=node1.example.com', '--domain',
                           'example.com', 'x.txz']) == \
        ['--hostname=<redacted>', '--domain', '<redacted>', 'x.txz']


def test_encrypt_without_cryptography_stops_before_scrubbing(monkeypatch, tmp_path, conf):
    monkeypatch.setitem(sys.modules, 'cryptography', None)
    assert _main(monkeypatch, conf + ['--encrypt-mappings', str(tmp_path)]) == 1


def _save_args(**kw):
    return SimpleNamespace(**{"no_mappings": False, "_enc_passphrase": None, **kw})


def test_failed_encryption_never_writes_plaintext(monkeypatch, tmp_path):
    def boom(*a):
        raise RuntimeError('no')
    monkeypatch.setattr(Translator, 'save_datasets_encrypted', boom)
    dest = tmp_path / 'm.json'
    with pytest.raises(RuntimeError):
        audit.save_mappings(_save_args(_enc_passphrase='x' * 8), str(dest), {'ip': {}})
    assert not dest.exists()


def test_failed_plain_save_raises(tmp_path):
    (tmp_path / 'f').write_text('')
    with pytest.raises(OSError):
        audit.save_mappings(_save_args(), str(tmp_path / 'f' / 'm.json'), {})


def test_mapping_is_created_private(tmp_path):
    old = os.umask(0)
    try:
        Translator.save_datasets(str(tmp_path / 'new.json'), {})
        existing = tmp_path / 'old.json'
        existing.write_text('{}')
        existing.chmod(0o644)
        Translator.save_datasets(str(existing), {})
    finally:
        os.umask(old)
    assert (tmp_path / 'new.json').stat().st_mode & 0o777 == 0o600
    assert existing.stat().st_mode & 0o777 == 0o600


def test_pcap_only_run_with_piped_stdin_rewrites_the_pcap(monkeypatch, tmp_path, conf):
    import io
    from supportutils_scrub.modes import archive
    m = tmp_path / 'm.json'
    m.write_text('{}')
    calls = []
    monkeypatch.setattr(archive, 'rewrite_pcaps_with_tcprewrite',
                        lambda *a, **k: calls.append(a) or open(k['output'], 'wb').close())
    monkeypatch.setattr(sys, 'stdin', io.StringIO(''))
    monkeypatch.setattr(sys, 'argv', ['supportutils-scrub', *conf, '--rewrite-pcap', '--quiet',
                                      '--mappings', str(m), '--pcap-in', 'a.pcap', '--output-dir', str(tmp_path)])
    monkeypatch.delenv('SUPPORTUTILS_SCRUB_OPTS', raising=False)
    cli.main()
    assert calls and calls[0][1] == ['a.pcap']


def test_pcap_rewrite_with_a_folder_is_refused(monkeypatch, tmp_path, conf, capsys):
    assert _main(monkeypatch, conf + [str(tmp_path), '--rewrite-pcap',
                                      '--pcap-in', 'a.pcap']) == 1
    assert 'not supported' in capsys.readouterr().err


def test_missing_tcprewrite_is_a_clear_error_and_leaves_no_output(tmp_path):
    from supportutils_scrub.pcap_rewrite import (PcapRewriteError,
                                                 rewrite_pcaps_with_tcprewrite)
    pcap = tmp_path / 'a.pcap'
    pcap.write_bytes(b'')
    out = tmp_path / 'out'
    with pytest.raises(PcapRewriteError, match='tcprewrite not found'):
        rewrite_pcaps_with_tcprewrite(
            {'subnet': {'198.51.100.0/24': '198.18.0.0/24'}}, [str(pcap)],
            str(out), tcprewrite=str(tmp_path / 'no-tcprewrite'))
    assert os.listdir(out) == []


def test_addresses_mapped_outside_a_subnet_get_host_rules():
    from supportutils_scrub.pcap_rewrite import _host_pairs
    pairs = _host_pairs({'203.0.113.5': '198.18.1.5', '198.51.100.7': '198.18.0.7',
                         '2001:db8::1': '2001:db8::2'},
                        [('198.51.100.0/24', '198.18.0.0/24')])
    assert pairs == [('203.0.113.5/32', '198.18.1.5/32')]


class _Logger:
    def __getattr__(self, name):
        return lambda *a, **k: None


def _stdin_args(tmp_path, mapping=None, **kw):
    m = None
    if mapping is not None:
        m = tmp_path / 'in.json'
        m.write_text(json.dumps(mapping))
    ns = SimpleNamespace(
        verbose=False, mappings=str(m) if m else None, keywords=None,
        keyword_file=None, domain=None, username=None, hostname=None,
        no_mappings=False, _enc_passphrase=None, stream=False,
        _preloaded_config=ScrubConfig(dataset_dir=str(tmp_path / 'ds'), obfuscate_sap_sid=True))
    for k, v in kw.items():
        setattr(ns, k, v)
    return ns


def _feed(monkeypatch, data, close=True):
    r, w = os.pipe()
    os.write(w, data)
    if close:
        os.close(w)
    monkeypatch.setattr(sys, 'stdin', os.fdopen(r, 'r'))
    return w


def _saved(tmp_path):
    import glob
    [p] = glob.glob(str(tmp_path / 'ds' / '*mappings.json'))
    return json.load(open(p))


def test_stdin_applies_and_keeps_sid_mapping(monkeypatch, tmp_path, capsysbinary):
    from supportutils_scrub.modes import stdin as stdin_mode
    _feed(monkeypatch, b'SAPSYSTEMNAME = QAB\nbad byte \xff here\n')
    stdin_mode.run_stdin_mode(_stdin_args(tmp_path, {'sid': {'QAB': 'HA1'}}), _Logger())
    out = capsysbinary.readouterr().out
    assert b'SAPSYSTEMNAME = HA1' in out and b'\xff' in out
    assert _saved(tmp_path)['sid'] == {'QAB': 'HA1'}


def test_stream_bootstrap_gets_the_whole_burst(monkeypatch, tmp_path, capsysbinary):
    import threading
    from supportutils_scrub.modes import stdin as stdin_mode
    monkeypatch.setattr(stdin_mode, '_STREAM_BOOTSTRAP_SECS', 0.2)
    seen = []
    orig = stdin_mode._prepare
    monkeypatch.setattr(stdin_mode, '_prepare',
                        lambda a, c, text, *r: seen.append(text) or orig(a, c, text, *r))
    w = _feed(monkeypatch, b'one\ntwo\nthree\n', close=False)
    threading.Timer(0.6, os.close, [w]).start()
    stdin_mode.run_stdin_mode(_stdin_args(tmp_path, stream=True), _Logger())
    assert seen == ['one\ntwo\nthree\n']


@pytest.mark.parametrize('exc,code', [(KeyboardInterrupt, 130), (BrokenPipeError, None)])
def test_interrupted_stdin_still_saves_the_mapping(monkeypatch, tmp_path, exc, code,
                                                   capsysbinary):
    from supportutils_scrub.modes import stdin as stdin_mode

    def stop(text):
        raise exc
    monkeypatch.setattr(stdin_mode, '_emit', stop)
    _feed(monkeypatch, b'SAPSYSTEMNAME = QAB\n')
    if code:
        with pytest.raises(SystemExit) as e:
            stdin_mode.run_stdin_mode(_stdin_args(tmp_path), _Logger())
        assert e.value.code == code
    else:
        stdin_mode.run_stdin_mode(_stdin_args(tmp_path), _Logger())
    assert 'QAB' in _saved(tmp_path)['sid']


@pytest.mark.parametrize('crm', [False, True])
def test_preload_of_an_archive_learns_no_extraction_folder_name(tmp_path, crm):
    import tarfile
    from test_preload import _node, _args, _Logger as _PLogger
    from supportutils_scrub.modes import preload as preload_mode
    a = _node(tmp_path, 'nodea', ['nodea'])
    if crm:   # a crm_report: cib.xml at the top marks the dir as a node
        (a / 'cib.xml').write_text('<cib/>')
    arc = tmp_path / 'scc_nodea_260821.txz'
    with tarfile.open(arc, 'w:xz') as t:
        t.add(a, arcname=a.name)
    mapping = tmp_path / 'shared.json'
    preload_mode.run_preload_mode(_args([arc], mapping, tmp_path), _PLogger())
    assert not [h for h in json.load(open(mapping))['hostname'] if 'scrubbed' in h]


def test_preload_keeps_an_encrypted_mapping_encrypted(monkeypatch, tmp_path):
    pytest.importorskip('cryptography')    # an optional package
    import getpass
    from test_preload import _node, _args, _Logger as _PLogger
    from supportutils_scrub.modes import preload as preload_mode
    pw = 'example-passphrase'
    Translator.save_datasets_encrypted(str(tmp_path / 'case.json'), {}, pw)
    enc = tmp_path / 'case.json.enc'
    monkeypatch.setattr(getpass, 'getpass', lambda *a: pw)
    a = _node(tmp_path, 'nodea', ['nodea', 'peer1'])
    preload_mode.run_preload_mode(_args([a], enc, tmp_path, _enc_passphrase=pw),
                                  _PLogger())
    assert not (tmp_path / 'case.json').exists()
    assert 'peer1' in audit.load_mappings_file(str(enc))['hostname']


def test_a_scrub_with_an_encrypted_mapping_encrypts_its_own(monkeypatch, tmp_path, conf):
    pytest.importorskip('cryptography')
    import getpass
    pw = 'example-passphrase'
    Translator.save_datasets_encrypted(str(tmp_path / 'case.json'), {'user': {'jdoesmith': 'user1'}}, pw)
    monkeypatch.setattr(getpass, 'getpass', lambda *a: pw)
    (tmp_path / 'empty.conf').write_text('dataset_dir = %s\n' % (tmp_path / 'ds'))
    (tmp_path / 'x.log').write_text('nothing\n')
    monkeypatch.setattr(sys, 'argv', ['x', *conf, '--mappings', str(tmp_path / 'case.json.enc'), str(tmp_path / 'x.log')])
    monkeypatch.delenv('SUPPORTUTILS_SCRUB_OPTS', raising=False)
    cli.main()
    assert [p.suffix for p in (tmp_path / 'ds').glob('*_mappings*')] == ['.enc']


@pytest.mark.parametrize('conf_line, mapping', [('', 'case.json.enc'), ('encrypt_mappings = yes\n', 'case.json')])
def test_a_run_that_writes_no_mapping_asks_for_no_new_passphrase(monkeypatch, tmp_path, conf_line, mapping):
    pytest.importorskip('cryptography')
    import getpass
    from supportutils_scrub.modes import archive
    asked = []
    Translator.save_datasets(str(tmp_path / 'case.json'), {})
    Translator.save_datasets_encrypted(str(tmp_path / 'case.json'), {}, 'example-passphrase')
    monkeypatch.setattr(getpass, 'getpass', lambda *a: asked.append(a) or 'example-passphrase')
    monkeypatch.setattr(archive, 'rewrite_pcaps_with_tcprewrite', lambda *a, **k: open(k['output'], 'wb').close())
    (tmp_path / 'x.conf').write_text('dataset_dir = %s\n' % tmp_path + conf_line)
    monkeypatch.setattr(sys, 'argv', ['x', '--config', str(tmp_path / 'x.conf'), '--mappings', str(tmp_path / mapping),
                                      '--rewrite-pcap', '--pcap-in', 'a.pcap', '--output-dir', str(tmp_path)])
    monkeypatch.delenv('SUPPORTUTILS_SCRUB_OPTS', raising=False)
    cli.main()
    assert len(asked) == mapping.endswith('.enc')


def test_relative_mapping_path_is_saved(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    Translator.save_datasets('rel.json', {})
    assert (tmp_path / 'rel.json').exists()


def test_stdin_stops_output_when_a_scrubber_fails(monkeypatch, tmp_path, capsysbinary):
    from supportutils_scrub.modes import stdin as stdin_mode
    from supportutils_scrub.processor import FileProcessor, ScrubError

    def boom(self, *a, **k):
        raise ScrubError("ip scrub failed")
    monkeypatch.setattr(FileProcessor, 'process_text', boom)
    _feed(monkeypatch, b'peer 203.0.113.7 ok\n')
    with pytest.raises(SystemExit) as e:
        stdin_mode.run_stdin_mode(_stdin_args(tmp_path), _Logger())
    assert e.value.code == 1
    assert b'203.0.113.7' not in capsysbinary.readouterr().out


@pytest.mark.parametrize('order', ['pcap_first', 'pcap_last', 'pcap_alone'])
def test_a_positional_pcap_goes_to_archive_mode(monkeypatch, tmp_path, conf, order):
    from supportutils_scrub.modes import archive
    pcap = tmp_path / 'network.cap'
    pcap.write_bytes(b'\xd4\xc3\xb2\xa1' + b'\0' * 20)
    sc = tmp_path / 'scc_node1_260101_1200'
    sc.mkdir()
    paths = {'pcap_first': [str(pcap), str(sc)], 'pcap_last': [str(sc), str(pcap)],
             'pcap_alone': [str(pcap)]}[order]
    seen = []
    monkeypatch.setattr(archive, 'run_archive_mode',
                        lambda p, *a, **k: (seen.append(p), sys.exit(0)))
    monkeypatch.setattr(sys, 'stdin', io.StringIO(''))
    assert _main(monkeypatch, conf + paths) == 0
    assert seen == [paths]


def _stream(monkeypatch, tmp_path, capsysbinary, *pieces, gap=.2, **opts):
    """What --stream makes of pieces that arrive one after the other."""
    import threading
    import time
    from supportutils_scrub.modes import stdin as stdin_mode
    monkeypatch.setattr(stdin_mode, '_STREAM_BOOTSTRAP_SECS', 0.05)
    w = _feed(monkeypatch, pieces[0], close=False)

    def feed():
        for piece in pieces[1:]:
            time.sleep(gap)
            os.write(w, piece)
        os.close(w)
    threading.Thread(target=feed).start()
    stdin_mode.run_stdin_mode(_stdin_args(tmp_path, stream=True, **opts), _Logger())
    return capsysbinary.readouterr().out.decode()


_SSH = 'Dec 21 14:52:06 dbalpha sshd[7]: Accepted publickey for %s from %s port 22 ssh2\n'


def test_a_stream_goes_on_learning(monkeypatch, tmp_path, capsysbinary):
    lines = [_SSH % who for who in (('aberg', '203.0.113.9'), ('kpetrov', '203.0.113.70'),
                                    ('aberg', '203.0.113.9'), ('kpetrov', '203.0.113.70'))]
    mail = 'mail from %s\n'
    lines[0] += mail % 'one@corp.example.com'
    lines[1] += mail % 'two@corp.example.com'
    lines[2] += 'kpetrov left\n' + mail % 'one@corp.example.com'
    out = _stream(monkeypatch, tmp_path, capsysbinary, *(line.encode() for line in lines)).split('\n')
    assert out[0] == out[4] and out[2] == out[7] and out[0] != out[2]
    assert out[5] == 'user2 left' and out[1] == out[6] != out[3]
    assert not [line for line in out if 'aberg' in line or 'kpetrov' in line or 'corp.example' in line]
    assert {line.split()[3] for line in out if 'sshd' in line} == {'host-1'}
    saved = _saved(tmp_path)
    assert saved['user'] == {'aberg': 'user1', 'kpetrov': 'user2'} and len(saved['ip']) == 2


def test_a_stream_learns_a_name_it_has_only_seen_before(monkeypatch, tmp_path, capsysbinary):
    out = _stream(monkeypatch, tmp_path, capsysbinary, b'lost db.sapnet\n', b'search db.sapnet\n', b'lost db.sapnet\n')
    assert out.split('\n')[1:3] == ['search dom1.aaa', 'lost dom1.aaa']


def test_a_stream_knows_later_what_an_ipv6_address_shows(monkeypatch, tmp_path, capsysbinary):
    inside = b'inet6 2001:db8:70:11:198:51:100:23/64 scope global\n'
    out = _stream(monkeypatch, tmp_path, capsysbinary, inside, b'inet 198.51.100.23/24 scope global\n', inside, inside).split('\n')
    assert out[1] == 'inet 198.16.0.23/24 scope global' and out[2] == out[3] and ':198:16:0:23/64' in out[2]
    assert _saved(tmp_path)['ipv6']['2001:db8:70:11:198:51:100:23'].endswith(':198:16:0:23')


@pytest.mark.parametrize('pieces', [
    ['one\nHEAD\n', 'BODY\n' * 3, 'BODY\n' * 3 + 'END\ntwo\n'],
    ['one\nHEAD\n' + 'BODY\n' * 3 + 'END', '\ntwo\n']])         # server.key without a last newline
def test_a_stream_keeps_a_key_block_together(monkeypatch, tmp_path, capsysbinary, pieces):
    key = {'HEAD': '-----BEGIN RSA PRIVATE KEY-----', 'BODY': 'MIIEQx7vB2mK9pLd', 'END': '-----END RSA PRIVATE KEY-----'}
    for name, line in key.items():
        pieces = [piece.replace(name, line) for piece in pieces]
    out = _stream(monkeypatch, tmp_path, capsysbinary, b'up\n', *(piece.encode() for piece in pieces))
    assert 'MIIE' not in out and out.startswith('up\none\n') and out.endswith('two\n')


@pytest.mark.parametrize('left, pieces', [
    ('525400a1b2c3', ['card 52:54:00:a1:b2:c3 up\n', 'port 525400a1b2c3 seen\n']),
    ('525400a1b2c3', ['card 52:54:00:a1:b2:c3 is port 525400a1b2c3\n']),
    ('203_0_113_7', ['peer 203.0.113.7 up\n', 'wrote 203_0_113_7.log\n']),
    ('203_0_113_7', [_SSH % ('kpetrov', '203.0.113.7'), _SSH % ('aberg', '198.51.100.4'), 'wrote 203_0_113_7.log\n']),
    ('jdoesmith', ['workgroup = NORDWIND\n', 'opened /home/NORDWIND/jdoesmith/.profile\n', 'quota of jdoesmith exceeded\n']),
    ('dbnode7', ['lost dbnode7.prod.sapnet\n', 'search prod.sapnet\n', 'lost dbnode7.prod.sapnet\n', 'dbnode7 is back\n']),
    ('app36', ['search corp.rzx\n', 'lost app36.prod.rzx\n', 'app36 is back\n']),
    ('Xq00001Zw7k', ['- name: DB_PASSWORD\n', '  value: Xq00001Zw7k\n'])])
def test_a_stream_remembers_the_pieces_before(monkeypatch, tmp_path, capsysbinary, left, pieces):
    out = _stream(monkeypatch, tmp_path, capsysbinary, b'up\n', *(piece.encode() for piece in pieces)).split('\n')
    assert left not in out[-2] and len(out) == len(pieces) + 2


@pytest.mark.parametrize('limit, pieces', [
    (('_KEY_SECS', .05), ['up\n', 'no -----BEGIN x\n', 'a\n', 'b\n', 'c\n']),
    (('_KEY_LINES', 2), ['up\n', 'no -----BEGIN x\na\n', 'b\n', 'c\n']),
    (('_KEY_LINES', 9), ['up\n'] + ['no -----BEGIN x\n%d\n' % i for i in range(4)])])
def test_a_stream_does_not_wait_for_a_key_without_an_end(monkeypatch, tmp_path, capsysbinary, limit, pieces):
    from supportutils_scrub.modes import stdin as stdin_mode
    monkeypatch.setattr(stdin_mode, *limit)
    seen = _emitted(monkeypatch)
    _stream(monkeypatch, tmp_path, capsysbinary, *(line.encode() for line in ''.join(pieces).splitlines(True)))
    assert [text for text in seen if text] == pieces


def _emitted(monkeypatch):
    from supportutils_scrub.modes import stdin as stdin_mode
    seen, emit = [], stdin_mode._emit
    monkeypatch.setattr(stdin_mode, '_emit', lambda text: seen.append(text) or emit(text))
    return seen


def test_the_first_window_of_a_stream_ends_in_time(monkeypatch, tmp_path, capsysbinary):
    seen = _emitted(monkeypatch)
    _stream(monkeypatch, tmp_path, capsysbinary, *[b'up\n'] * 40, gap=.01)
    assert len([text for text in seen if text]) > 1


def test_a_write_that_takes_a_part_loses_nothing(monkeypatch):
    from supportutils_scrub.modes import stdin as stdin_mode
    got = []
    out = SimpleNamespace(write=lambda data: got.append(bytes(data[:3])) or len(got[-1]), flush=lambda: None)
    with monkeypatch.context() as m:
        m.setattr(sys, 'stdout', SimpleNamespace(buffer=out))
        stdin_mode._emit('J\u00fcrg is up\n')
    assert b''.join(got).decode() == 'J\u00fcrg is up\n'


@pytest.mark.parametrize('head', [b'%PDF-1.7\n', b'\x1f\x9d\x90', b'\x1f\x8b\x08', b'\xff\xfeu\0p\0'])
@pytest.mark.parametrize('stream', [False, True])
def test_a_binary_file_on_stdin_is_refused(monkeypatch, tmp_path, capsysbinary, head, stream):
    from supportutils_scrub.modes import stdin as stdin_mode
    monkeypatch.setattr(stdin_mode, '_STREAM_BOOTSTRAP_SECS', 0.05)
    _feed(monkeypatch, head + b'jdoesmith\n')
    with pytest.raises(SystemExit) as e:
        stdin_mode.run_stdin_mode(_stdin_args(tmp_path, stream=stream), _Logger())
    assert e.value.code == 1 and capsysbinary.readouterr().out == b''


def test_a_stream_warns_once(monkeypatch, tmp_path, capsysbinary, caplog):
    with caplog.at_level('WARNING'):
        _stream(monkeypatch, tmp_path, capsysbinary, *([(_SSH % (n, '203.0.113.9')).encode() for n in ('aberg', 'kpetrov')]),
                username='admin', domain='suse.com', hostname='localhost')
    assert caplog.text.count('--username') == caplog.text.count('--domain') == caplog.text.count('--hostname') == 1
