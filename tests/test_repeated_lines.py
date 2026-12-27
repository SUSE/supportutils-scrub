"""A line of a log that repeats another but for its time and process is not
read again. The result has to be the one of a run that reads them all.
"""

import random
import re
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


NUMBERS = ['kernel: [%d.%06d] eth0: rx %d tx %d', 'app[%d]: took %d ms, 12.%dkB in %d files (%d of %d)', 'cron: at 2026-01-01 10:%d:%d rc=%d',
           'kernel: audit: type=1400 audit(17%d.%d:%d): pid=%d uid=%d', 'app[%d]: size <%d>, "%d" 0x%d, done.']


def _numbered(line, rnd):
    while '%' in line:
        line = line.replace('%06d', '%d', 1).replace('%d', str(rnd.randrange(10, 100)), 1)
    return line


def _numbered_log(lines, seed=3, times=1500):
    rnd = random.Random(seed)
    return _log([_numbered(rnd.choice(NUMBERS), rnd) for _ in range(times)] + [_numbered(line, rnd) for line in lines], times=2 * times, seed=seed)


def test_a_line_with_other_numbers_repeats_one():
    text = _numbered_log([])
    long, short = listings.shorten(text), listings.shorten(text, numbers=True)
    assert len(short.text) < len(text) // 10 and (long is None or len(long.text) > len(text) // 3)
    assert short.restore(short.text, None) == text


@pytest.mark.parametrize('line', [
    'app[7]: call %d to 203.0.113.9 took %d ms from srvdb08.acme.example, 12.%dkB', 'app: node srvdb%d joined', 'app: 203.0.113.%d is up',
    'sshd[%d]: Accepted password for 4711%d from 203.0.113.9 port %d ssh2', 'su: (to 4711%d) 4712%d on pts/0', 'app[%d]: password=48291%d',
    'app[%d]: password=0000%d', 'app[%d]: AccountId=4829134829%d', 'app[%d]: Serial Number: 482913%d', 'sudo:   4711%d : TTY=pts/0 ; USER=root ; COMMAND=/bin/ls',
    'app[%d]: 52:54:00:aa:bb:%d is 2001:db8::7:%d', 'app: https://jane:Winter%d@web.acme.example:80%d/%d', 'app[%d]: d0%d and i%d in /home/x%d',
    'app[%d]: mail 48%d@acme.example', 'CIFS: VFS: \\\\srv%d has not responded in %d seconds', 'app[%d]: peer=CB0071%d:0016',
    'app: jdoe7 has %d of %d', 'app[%d]:  %d jdoe7 %d', 'app: %d', 'app[%d]: login %d', 'app: at 10:%d:%d jdoe7 10.%d.7.%d'])
def test_a_line_whose_numbers_say_more(tmp_path, monkeypatch, line):
    lines = [line] * 60 + ['sshd[9]: Accepted password for jdoe7 from 203.0.113.9 port 22 ssh2']
    for name in ('messages.txt', 'app.log'):
        (tmp_path / name).mkdir()
        _same(tmp_path / name, monkeypatch, _numbered_log(lines), name=name)


@pytest.mark.parametrize('known', ['55', '1234', '55 files', '12.55', 'rc=55', '10:55'])
def test_a_number_that_is_known(monkeypatch, known):
    text = _numbered_log(['app: rx 1234'] * 5)
    done = []
    for cut in (True, False):
        with monkeypatch.context() as patch:
            if not cut:
                patch.setattr(listings, 'shorten', lambda *a, **k: None)
            done.append(FileProcessor(ScrubConfig(), [KeywordScrubber(cmd_keywords=[known])]).process_text(text, LOG, False))
    assert done[0] == done[1]


def test_a_control_character_is_no_digit():
    text = _numbered_log([]) + ''.join(f'Dec  4 23:59:0{i} srvweb07 app: call to srvdb{c}.acme.example\n' for i, c in enumerate('\x012\x00'))
    assert 'srvdb2.acme.example' in listings.shorten(text, numbers=True).text


@pytest.mark.parametrize('lines', [
    ['app: enter', 'app: Winter2026x', 'app: password:', 'app: Winter2026x'],       # behind a line that leads on
    ['app: hosts:', 'app:   - alpha', 'app:   - Winter2026x', 'app: users:', 'app:   - beta', 'app:   - Winter2026x'],   # a row of a list
    ['app: node \u0436\u0443\u043a up', 'app: node Winter2026x up', 'app: node \u0434\u0443\u0431 up', 'app: node Winter2026x up']])
def test_what_is_read_again(lines):
    text = _numbered_log([]) + ''.join(f'Dec  4 23:59:0{i} srvweb07 {line}\n' for i, line in enumerate(lines + ['kernel: up']))
    short = listings.shorten(text, numbers=True).text
    if 'node' in text:
        assert '\u0436\u0443\u043a' in short and '\u0434\u0443\u0431' in short and short.count('Winter') == 1
    else:
        assert short.count('Winter') == 2


def test_a_number_that_was_changed():
    text = _numbered_log(['app: rx %d'] * 9)
    short = listings.shorten(text, numbers=True)
    first = re.search(r'app: rx \d\d\n', short.text).group()
    assert short.restore(short.text.replace(first, 'app: rx 7\n'), None) is None
    assert short.restore(short.text.replace(first, first.replace('rx', 'user_1')), None) == text.replace('app: rx', 'app: user_1')


def test_random_logs_with_numbers(tmp_path, monkeypatch):
    rnd = random.Random(12)
    words = ['%d', '%d', '%d', '4711', 'jdoe7', 'srvdb%d', 'user', 'for', '203.0.113.%d', 'port', 'password', 'uid=%d', '(%d)', '[%d]', '"%d"', 'x=%d,',
             'took', '%d.%d', '%dms', 'acme.example', 'id', '10:%d:%d', '-', ':', '%d:', '/%d', '%d/%d', 'S/N', 'key', 'from', 'host']
    for turn in range(40):
        lines = [rnd.choice(['app[%d]: ', 'app: ', 'sshd[%d]: ']) + ' '.join(rnd.choice(words) for _ in range(rnd.randrange(2, 9))) for _ in range(40)]
        (tmp_path / str(turn)).mkdir()
        _same(tmp_path / str(turn), monkeypatch, _numbered_log(lines * 5, seed=turn, times=900))


def test_a_shape_is_remembered_but_not_for_another_character():
    # both are a ? in the shape: the blanks begin a row that goes with the line above, the signs do not
    text = '\n'.join(f'Dec 26 10:{n // 60:02}:{n % 60:02} web01 {"up" if n % 2 else "down"}\nDec 26 10:00:00 web01 a:%s{"b" * 40}'
                     for n in range(900)) + '\n'
    signs, blanks = text.replace('%s', '\u20ac\u20ac'), text.replace('%s', '\u2003\u2003')
    listings._shapes.clear()
    alone = listings.shorten(signs, numbers=True).text
    listings._shapes.clear()
    assert listings.shorten(blanks, numbers=True).text.count('\n') > alone.count('\n')
    assert listings.shorten(signs, numbers=True).text == alone


def test_the_remembered_shapes_do_not_pile_up(monkeypatch):
    monkeypatch.setattr(listings, '_MAX_SHAPES', 10)
    text = _log([], iso=True)
    words = '\n'.join(re.sub('[0-9]', '', f'{n:b}'.replace('1', 'x').replace('0', 'y')) for n in range(200))
    assert listings.shorten(text + words + '\n', numbers=True) and len(listings._shapes) <= 10


def test_a_line_that_differs_where_the_first_was_changed_is_read():
    lines = ['Dec 26 10:00:00 web01 app: rx 1', 'Dec 26 10:00:01 web01 app: rx 2', 'end']
    ends = [len(lines[0]), len(lines[0]) + 1 + len(lines[1])]
    rows = listings.Rows('\n'.join(lines), [ends], [[0]])
    changed = rows.text.replace('web01', 'host-1')
    assert rows.restore(changed, None) == '\n'.join(lines).replace('web01', 'host-1')
    rows = listings.Rows('\n'.join(lines).replace('01 web01', '01 web02'), [ends], [[0]])
    assert rows.restore(changed, None) is None


def test_no_line_is_studied_where_too_few_can_repeat(monkeypatch):
    """A log of nothing but new lines is read at the speed of any other text."""
    rnd = random.Random(7)
    word = lambda: ''.join(rnd.choice('abcdefghijklmnop') for _ in range(9))
    new = ['Dec 20 09:%02d:11 web01 app[%d]: %s %s %s' % (n % 60, n, word(), word(), word()) for n in range(3000)]
    same = ['Dec 20 09:%02d:11 web01 app[%d]: session %d opened' % (n % 60, n + 1000, n + 1000) for n in range(700)]
    studied = []
    study = listings._study
    monkeypatch.setattr(listings, '_study', lambda row: studied.append(row) or study(row))
    monkeypatch.setattr(listings, '_shapes', {})
    assert listings._short_rows('\n'.join(new) + '\n') is None and not studied
    assert listings._short_rows('\n'.join(new + same) + '\n') is not None and studied
