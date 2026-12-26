"""The rows of /sys and /proc that show nothing new are not read again.

A supportconfig holds more than 100,000 of them. The result has to be the one
of a run that reads them all.
"""

import random
import re
from types import SimpleNamespace

import pytest

from supportutils_scrub import listings, verify as V
from supportutils_scrub.hostname_scrubber import HostnameScrubber
from supportutils_scrub.keyword_scrubber import KeywordScrubber
from supportutils_scrub.learn import Names
from supportutils_scrub.mac_scrubber import MACScrubber
from supportutils_scrub.pipeline import build_chain, chain_mappings
from supportutils_scrub.processor import FileProcessor
from supportutils_scrub.scrub_config import ScrubConfig

LOG = SimpleNamespace(info=print, error=print, warning=print)
STAMP = '-r--r--r-- 1 root root 4096 2026-12-24 15:11 '


def _rows(ls=False, extra=()):
    rows = ['/sys/devices/virtual/block/loop%d/mq/%d/%s' % (n, cpu, leaf) for n in range(20) for cpu in range(8)
            for leaf in ('cpu_list', 'nr_tags', 'nr_reserved_tags')]
    rows += ['/proc/%d/%s' % (pid, leaf) for pid in range(300, 420) for leaf in ('ns/net', 'fdinfo/0', 'status')]
    rows += extra
    return [STAMP + row for row in rows] if ls else rows


def _text(rows):
    return '#==[ Command ]===#\n# /bin/find /\n/etc/hosts\n' + '\n'.join(rows) + '\n/etc/web07.conf\n'


both = pytest.mark.parametrize('cut', [False, True])


def _read_all(monkeypatch, cut=False):
    if not cut:
        monkeypatch.setattr(listings, 'shorten', lambda *a, **k: None)


def _scrub(text, *scrubbers):
    return FileProcessor(ScrubConfig(), list(scrubbers)).process_text(text, LOG, False)


def _verify(tmp_path, text, maps):
    d = tmp_path / 'scrubbed'
    d.mkdir()
    (d / 'fs-files.txt').write_text(text)
    return [(f['line'], f['category'], f['value']) for f in V.verify_scrubbed_folder(str(d), maps, config=ScrubConfig())]


@pytest.mark.parametrize('ls', [False, True])
def test_most_rows_are_cut(ls):
    text = _text(_rows(ls))
    short = listings.shorten(text)
    assert len(short.text) < len(text) / 5
    assert set(re.split('[/ \n]', short.text)) >= set(re.split('[/ \n]', text))
    assert short.restore(short.text, None) == text


@both
@pytest.mark.parametrize('ls', [False, True])
@pytest.mark.parametrize('row', ['/sys/devices/virtual/block/loop3/web07', '/sys/class/web07/mq/3',
                                 '/proc/301/web07/status', '/sys/block/x -> ../devices/web07/loop3'])
def test_a_name_in_the_rows(monkeypatch, tmp_path, cut, ls, row):
    _read_all(monkeypatch, cut)
    # the second row has no part the first has not
    again = row.replace('/sys/', '/sys/devices/', 1)
    text = _text(_rows(ls, [row, '/sys/devices/x', again, '/proc/300/status', again]))
    scrubbed = _scrub(text, HostnameScrubber({'web07': 'host-1'}))
    assert scrubbed == text.replace('web07', 'host-1')
    lines = text.split('\n')
    assert [f for f in _verify(tmp_path, text, {'hostname': {'web07': 'host-1'}}) if f[1] == 'hostname'] == [
        (n, 'hostname', 'web07') for n, line in enumerate(lines, 1) if 'web07' in line]


@both
def test_the_line_behind_the_rows(monkeypatch, tmp_path, cut):
    _read_all(monkeypatch, cut)
    text = _text(_rows()) + 'x\npassword = Sommer2024\n'
    found = _verify(tmp_path, text, {'hostname': {'web07': 'host-1'}})
    assert {f[0] for f in found} == {text.count('\n') - 2, text.count('\n')}


@both
def test_a_card_in_the_rows(monkeypatch, cut):
    _read_all(monkeypatch, cut)
    rows = ['/sys/class/net/enx3cecef4a7bee/%s' % leaf for leaf in ('mtu', 'speed', 'duplex')]
    rows += ['/sys/devices/pci0/net/enx3cecef4a7bee/%s' % leaf for leaf in ('mtu', 'speed', 'duplex')]
    out = _scrub(_text(_rows(extra=rows)), MACScrubber(ScrubConfig()))
    assert '3cecef4a7bee' not in out and out.count('/net/enx001a2b') == 6


@both
@pytest.mark.parametrize('keyword', ['mq/7', '7/nr_tags', 'virtual/block/loop9', 'root 4096', '4096', '301', '15:11'])
def test_a_keyword_across_the_parts(monkeypatch, tmp_path, cut, keyword):
    _read_all(monkeypatch, cut)
    text = _text(_rows(True))
    out = _scrub(text, KeywordScrubber(mappings={'keyword': {keyword: 'keyword_1'}}))
    assert out == text.replace(keyword, 'keyword_1')
    found = _verify(tmp_path, text, {'keyword': {keyword: 'keyword_1'}})
    assert sum(value == keyword for _, _, value in found) == text.count(keyword)


@pytest.mark.parametrize('rows', [
    ['/sys/fs/home/jdoe/mq', '/sys/fs/jdoe', '/sys/fs/home/loop3/mq'], ['/sys/fs/x/10.1.1.9/mq', '/sys/fs/10.1.1.9'],
    ['/sys/fs/web08.example.com', '/sys/fs/web08.example.com/mq'], ['/sys/fs/EXAMPLE/mq', '/sys/fs/jroe', '/sys/fs/EXAMPLE/jroe']])
def test_the_same_names_are_learned(monkeypatch, rows):
    text = _text(_rows(extra=rows))
    cut = vars(Names([('fs-files.txt', text)]))
    _read_all(monkeypatch)
    assert cut == vars(Names([('fs-files.txt', text)]))


def test_other_rows_are_never_cut():
    owned = ['-rw-r--r-- 1 jdoe users 0 2026-12-24 15:11 /sys/block/loop3/mq'] * 9
    quoted = ['/sys/block/loop3 "x"', 'x /sys/block/loop3/mq', '/sys/block/loop3/mq=1', '/usr/lib/loop3/mq'] * 9
    text = _text(_rows(extra=['/sys/block/x'] + owned + quoted))
    short = listings.shorten(text)
    for row in set(owned + quoted):
        assert short.text.split('\n').count(row) == 9


@pytest.mark.parametrize('marker', ['-----BEGIN PRIVATE KEY-----', '-----END CERTIFICATE-----'])
def test_a_text_with_a_key_is_read(marker):
    # what stands beside it is replaced as a whole
    assert listings.shorten(_text(_rows(extra=[marker]))) is None


# a rule goes by what stands in front of the name, behind it or on the line above
BESIDE = [
    ('/proc/312/cwd -> /srv/jdoe', '/proc/313/fd/7 -> /run/sudo/ts/jdoe'),
    ('/proc/312/cwd -> /srv/jdoe', '/proc/313/fd/7 -> /var/lib/systemd/linger/jdoe'),
    ('/proc/312/cwd -> /mnt/nas-07', '/proc/313/cwd -> /net/nas-07'),
    ('/proc/312/cwd -> /mnt/nas-07', '/proc/313/cwd -> /root/.hdb/nas-07/data'),
    ('/proc/312/cwd -> /var/log/log.nas-07', '/proc/313/cwd -> /var/log/samba/log.nas-07'),
    ('/sys/qz/x -> nas-07:', '/sys/qz/x -> nas-07:/vol1'),
    ('/sys/qz/kdc:web07/x', '/sys/qz/kdc:web07'),
    ('/sys/qz/host0:corp.lan/x', '/sys/qz/host0:corp.lan'),
    ('/sys/class/token:', '/sys/class/token:/mq/3'),
    ('/sys/fs/web07/x', '/sys/fs/web07'),
]


@pytest.mark.parametrize('rows', BESIDE)
def test_what_stands_beside_a_name_says_more(monkeypatch, tmp_path, rows):
    text = _text(_rows(extra=['/sys/qz/' + part + '/x' for part in 'cwd fd ts sudo run net var lib systemd linger root .hdb data log samba mnt srv vol1 x'.split()] + list(rows)))
    got = []
    for cut in (True, False):
        with monkeypatch.context() as m:
            _read_all(m, cut)
            (tmp_path / str(cut)).mkdir()
            chain = build_chain({'hostname': {'mars': 'host-1'}, 'det_key': '00' * 16}, ScrubConfig())
            got.append((vars(Names([('fs-files.txt', text)])), _scrub(text, *chain), chain_mappings(chain, {}),
                        _verify(tmp_path / str(cut), text, {})))
    assert got[0] == got[1]


def test_the_row_behind_another_line_is_read():
    rows = _rows()
    short = listings.shorten(_text(rows + ['token:', rows[9], rows[8]]))
    assert 'token:\n' + rows[9] + '\n' in short.text


def test_a_keyword_in_the_spelling_of_lvm():
    rows = _rows(extra=['/sys/qz/foo--bar', '/sys/qz/data', '/sys/foo--bar/data'])
    out = _scrub(_text(rows), KeywordScrubber(mappings={'keyword': {'foo-bar/data': 'keyword_1'}}))
    assert '/sys/keyword_1\n' in out


def test_a_header_further_down_stays_there():
    # its place says whether the text was scrubbed before
    text = _text(_rows(extra=['# This file was processed by supportutils-scrub']))
    assert listings.shorten(text) is None


def test_a_file_that_ends_in_a_row(tmp_path):
    text = '\n' + '\n'.join(_rows())
    for i, end in enumerate(['', '\n', '\n/sys/new', '\n/sys/new\nweb07']):
        (tmp_path / str(i)).mkdir()
        found = _verify(tmp_path / str(i), text + end, {'hostname': {'web07': 'host-1'}})
        assert found == [((text + end).count('\n') + 1, 'hostname', 'web07')] * end.count('web07')


def test_a_listing_behind_the_marker_of_a_key(monkeypatch, tmp_path):
    head, rest = '-----BEGIN PRIVATE KEY-----\n', '\n'.join(_rows()) + '\nx\nweb07\n'
    monkeypatch.setattr(V, '_pieces', lambda read: [head.encode(), rest.encode()])
    got = []
    for cut in (True, False):
        with monkeypatch.context() as m:
            _read_all(m, cut)
            (tmp_path / str(cut)).mkdir()
            got.append(_verify(tmp_path / str(cut), head + rest, {'hostname': {'web07': 'host-1'}}))
    assert got[0] == got[1] != []


def test_the_lines_behind_a_trace(monkeypatch, tmp_path):
    trace = '=> Send SSL data, 63936 bytes (0xf9c0)\n' + ''.join('%04x: %s\n' % (n * 64, 'x' * 64) for n in range(999))
    got = []
    for cut in (True, False):
        with monkeypatch.context() as m:
            _read_all(m, cut)
            (tmp_path / str(cut)).mkdir()
            got.append(_verify(tmp_path / str(cut), trace + _text(_rows()) + 'ssh jdoe@mars\n', {}))
    assert got[0] == got[1] != []


def test_a_small_listing_is_read():
    assert listings.shorten('\n/sys/a/b' * 50 + '\n') is None


def test_random_names_in_random_rows(monkeypatch):
    rnd = random.Random(7)
    words = ['devices', 'loop1', 'mq', '0', '12', 'power', 'host0', 'web07', 'web07x', 'x-web07', 'jdoe', 'cpu3', '0000:00:18.3']
    whole = listings.shorten
    for _ in range(60):
        rows = [rnd.choice(('/sys/', '/proc/')) + '/'.join(rnd.choices(words[:rnd.randint(4, 13)], k=rnd.randint(1, 5))) for _ in range(400)]
        rows = [rnd.choice(('', '', '', STAMP)) + row for row in rows]
        for _ in range(9):
            rows.insert(rnd.randrange(400), rnd.choice(['', 'jdoe@web07', '# /bin/ls', '/', '/sys/', 'web07 /sys/power']))
        text = _text(rows)
        outs = []
        for f in (whole, lambda *a: None):
            monkeypatch.setattr(listings, 'shorten', f)
            outs.append(_scrub(text, KeywordScrubber(mappings={'keyword': {'jdoe': 'keyword_1', '12': 'keyword_2'}}), HostnameScrubber({'web07': 'host-1'})))
        assert outs[0] == outs[1]


def test_the_row_behind_a_telling_row_is_read():
    rows = _rows()
    short = listings.shorten(_text(rows + ['/sys/qz/token', rows[9], rows[8]]))
    assert '/sys/qz/token\n' + rows[9] + '\n' in short.text and rows[8] + '\n' not in short.text[-200:]
