"""A line of a log that repeats another but for its time and process is not
read again. The result has to be the one of a run that reads them all.
"""

import random
from argparse import Namespace
from types import SimpleNamespace

import pytest

from supportutils_scrub import listings, verify as V
from supportutils_scrub.hostname_scrubber import HostnameScrubber
from supportutils_scrub.keyword_scrubber import KeywordScrubber
from supportutils_scrub.learn import Names
from supportutils_scrub.pipeline import build_chain, chain_mappings, chain_seed, learn_names
from supportutils_scrub.processor import FileProcessor
from supportutils_scrub.scrub_config import ScrubConfig

LOG = SimpleNamespace(info=print, error=print, warning=print)
ARGS = Namespace(domain=None, username=None, hostname=None)
PLAIN = ['CRON[%d]: pam_unix(crond:session): session opened for user root by (uid=0)', 'systemd[%d]: Started Session of root.',
         'kernel: device eth0 left promiscuous mode', 'postfix/qmgr[%d]: queue is empty']


def _log(lines, times=1200, iso=False, host='srvweb07', seed=1):
    """The lines among many that repeat, every line at its own time."""
    rnd = random.Random(seed)
    rows = [rnd.choice(PLAIN) for _ in range(times)]
    for at, line in zip(sorted(rnd.sample(range(times), len(lines))), lines):
        rows[at] = line
    out = []
    for n, row in enumerate(rows):
        stamp = '2026-12-%02dT%02d:%02d:%02d.%06d+01:00' % (10 + n // 900 % 9, n // 60 % 24, n % 60, n % 59, n * 37) if iso \
            else 'Dec %2d %02d:%02d:%02d' % (1 + n // 900 % 28, n // 60 % 24, n % 60, n % 59)
        out.append('%s %s %s' % (stamp, host, row % rnd.randrange(300, 99999) if '%d' in row else row))
    return '\n'.join(['# /var/log/messages'] + out) + '\n'


def _run(tmp_path, monkeypatch, text, name='messages.txt', extra=None, cut=True):
    """(mapping, output, findings) of all three steps."""
    d = tmp_path / ('cut' if cut else 'all')
    d.mkdir()
    (d / name).write_text(text)
    with monkeypatch.context() as patch:
        if not cut:
            patch.setattr(listings, 'shorten', lambda *a, **k: None)
        config, maps = ScrubConfig(), {}
        domains, tlds, users, hosts = learn_names([str(d / name)], ARGS, maps, config)
        chain = build_chain(chain_seed(maps, hosts, domains, users, extra or {}, {}, None), config)
        out = FileProcessor(config, chain).process_text(text, LOG, False)
        (d / name).write_text(out)
        known = chain_mappings(chain, maps, tlds)
        found = V.verify_scrubbed_folder(str(d), dict(known, det_key=None), config=config)
    known = {k: v for k, v in known.items() if k not in ('det_key', 'state')}
    return known, out, [(f['line'], f['category'], f['value'], f.get('count')) for f in found]


def _same(tmp_path, monkeypatch, text, **more):
    assert listings.shorten(text) or 'BEGIN' in text
    a = _run(tmp_path, monkeypatch, text, **more)
    b = _run(tmp_path, monkeypatch, text, cut=False, **more)
    assert a == b
    return a


@pytest.mark.parametrize('iso', [False, True])
def test_most_lines_are_cut(iso):
    text = _log([], iso=iso)
    short = listings.shorten(text)
    assert short and len(short.text) < len(text) // 4
    assert short.restore(short.text, None) == text


@pytest.mark.parametrize('iso', [False, True])
def test_every_repeat_is_scrubbed_with_its_own_time(tmp_path, monkeypatch, iso):
    line = 'sshd[%d]: Accepted password for jdoe7 from 203.0.113.9 port 22 ssh2'
    text = _log([line] * 30, iso=iso)
    _maps, out, _ = _same(tmp_path, monkeypatch, text)
    assert 'jdoe7' not in out and '203.0.113.9' not in out and 'srvweb07' not in out
    assert [row.split(' ')[:1 if iso else 3] for row in out.split('\n')[-20:-1]] == [row.split(' ')[:1 if iso else 3] for row in text.split('\n')[-20:-1]]
    assert sorted(row.split('[')[1].split(']')[0] for row in out.split('\n') if 'sshd[' in row) == \
        sorted(row.split('[')[1].split(']')[0] for row in text.split('\n') if 'sshd[' in row)


@pytest.mark.parametrize('lines', [
    ['app[7]: password:', 'app[7]: Winter2026x', 'app[7]: Winter2026x'],
    ['app[7]: Winter2026x', 'app[7]: enter', 'app[7]: password:', 'app[7]: Winter2026x'],
    ['app: users:', 'app:   - kbauer3', 'app:   - mroth4', 'app:   - kbauer3', 'app: hosts:', 'app:   - kbauer3'],
    ['app: listening on 1874', 'app: call from 1874'], ['curl: https://srv7.acme.example/x', 'curl: https://srv7.acme.example/x'],
    ['DHCPACK of 203.0.113.7 from 203.0.113.8'] * 3 + ['app: token=abcdefabcdefabcdef0123456789abcdef'] * 3,
    ['rsyslogd: Dec  1 00:00:00 srvdb08 su: x'] * 4, ['app[12]: child [12] of [13]'] * 5,
    ['app: -----BEGIN PRIVATE KEY-----', 'app: MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw', 'app: -----END PRIVATE KEY-----'],
    ['sudo:  kbauer3 : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/bin/ls'] * 6])
def test_lines_that_say_more(tmp_path, monkeypatch, lines):
    _same(tmp_path, monkeypatch, _log(lines))
    for name in ('boot.txt', 'app.log'):
        (tmp_path / name).mkdir()
        _same(tmp_path / name, monkeypatch, _log(lines, seed=5), name=name)


def test_the_text_behind_a_line(tmp_path, monkeypatch):
    rows = _log(['app[7]: failed to start'] * 40).split('\n')
    rows = [row + '\n\tat login=kbauer%d' % n if n % 7 == 3 else row for n, row in enumerate(rows)]
    _same(tmp_path, monkeypatch, '\n'.join(rows))


@pytest.mark.parametrize('keyword', ['Dec', '12', '00:0', '7[4', '1]', 'root', 'uid=0', '02 srv'])
def test_a_keyword_in_the_time_or_the_process(monkeypatch, keyword):
    text = _log(['su[%d]: x'] * 30)
    done = []
    for cut in (True, False):
        with monkeypatch.context() as patch:
            if not cut:
                patch.setattr(listings, 'shorten', lambda *a, **k: None)
            chain = [HostnameScrubber({'srvweb07': 'host-1'}), KeywordScrubber(cmd_keywords=[keyword])]
            done.append(FileProcessor(ScrubConfig(), chain).process_text(text, LOG, False))
    assert done[0] == done[1]


@pytest.mark.parametrize('times', [1, 2, 3, 4])
def test_a_host_is_counted_as_before(monkeypatch, times):
    text = _log([], iso=True) + ''.join('2026-12-24T10:00:0%d+01:00 srvdb0%d systemd[1]: Started x\n' % (n, times) for n in range(times))
    short = Names([('boot.txt', text)])
    monkeypatch.setattr(listings, 'shorten', lambda *a, **k: None)
    whole = Names([('boot.txt', text)])
    assert HostnameScrubber.syslog_hosts_from_counts(short.stamped) == HostnameScrubber.syslog_hosts_from_counts(whole.stamped)
    assert (short.hosts, short.users, short.domains) == (whole.hosts, whole.users, whole.domains)


def test_findings_in_repeated_lines_do_not_make_all_be_read(tmp_path, monkeypatch):
    read = []
    scan = V._scan_piece
    monkeypatch.setattr(V, '_scan_piece', lambda text, *a: read.append(len(text)) or scan(text, *a))
    text = _log(['app[%d]: call for jane.roe@corp.example.com'] * 25, times=2000, host='host-1')
    (tmp_path / 'messages.txt').write_text(text)
    found = V.verify_scrubbed_folder(str(tmp_path), {}, config=ScrubConfig())
    assert sum(f['category'] == 'email address' for f in found) == 25
    assert sum(read) < len(text) // 2


def test_random_logs(tmp_path, monkeypatch):
    rnd = random.Random(11)
    pool = ['sshd[%d]: Failed password for invalid user kb{n} from 203.0.113.{n} port 4{n}22 ssh2', 'app: node srvdb{n} joined',
            'su[%d]: (to root) mroth{n} on pts/0', 'app[%d]: password=Win{n}ter!x', 'app:   key: v{n}', 'app[%d]: next:', 'app[%d]: srvdb{n}',
            'dhcpd: DHCPACK on 198.51.100.{n} to 52:54:00:aa:bb:{n} via eth0', 'named[%d]: zone corp{n}.example.com/IN: loaded',
            "CIFS: VFS: \\\\\\\\fs{n}.example.org has not responded", 'winbindd[%d]: CORP{n}\\\\kb{n} logged in', 'x {n}']
    for turn in range(25):
        lines = [rnd.choice(pool).replace('{n}', str(rnd.randrange(10, 14))) for _ in range(160)]
        (tmp_path / str(turn)).mkdir()
        _same(tmp_path / str(turn), monkeypatch, _log(lines, iso=turn % 2, seed=turn))
