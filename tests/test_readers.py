"""Without --jobs the scrub is one process, and what only reads, the search
for names and --verify, is shared by up to four. The result is the same."""

import contextlib
import io
import json
import multiprocessing
import os
import random
import tarfile
import tempfile

import pytest

from supportutils_scrub import cli, parallel, pipeline, verify as V
from supportutils_scrub.scrub_config import ScrubConfig


def _case(tmp_path, name):
    d = tmp_path / name / 'scc_web07_261224'
    d.mkdir(parents=True)
    (d / 'basic-environment.txt').write_text('#==[ Command ]==#\n# /bin/hostname\nweb07\n')
    for i in range(12):
        (d / ('messages-%d.txt' % i)).write_text(''.join(
            '2026-12-24T10:00:%02d+00:00 web07 sshd[%d]: Accepted password for jdoe%d from 192.0.2.%d port 22 ssh2\n'
            % (n % 60, n, n % 7 + i, n % 200 + 1) for n in range(300)))
    return d


def _run(tmp_path, monkeypatch, name, *options):
    d = _case(tmp_path, name)
    conf = tmp_path / name / 'c.conf'
    conf.write_text('dataset_dir = %s\n' % (tmp_path / name))
    monkeypatch.setattr('sys.argv', ['supportutils-scrub', str(d), '--config', str(conf), '--verify', *options])
    try:
        cli.main()
        code = 0
    except SystemExit as e:
        code = e.code or 0
    out = next(p for p in (tmp_path / name).iterdir() if p.is_dir() and '_scrubbed' in p.name)
    maps = json.loads(next((tmp_path / name).glob('*mappings.json')).read_text())
    del maps['det_key']         # made anew by each run
    return code, {p.name: p.read_text() for p in sorted(out.iterdir())}, maps


@pytest.fixture
def pools(monkeypatch):
    """The number of processes of each pool a run starts."""
    monkeypatch.setattr(cli, '_cpus', lambda: 16)
    started, pool = [], parallel.ProcessPoolExecutor

    def start(max_workers=None, **kw):
        started.append(max_workers)
        return pool(max_workers=max_workers, **kw)
    monkeypatch.setattr(parallel, 'ProcessPoolExecutor', start)
    return started


def test_what_only_reads_is_shared(tmp_path, monkeypatch, pools):
    shared = _run(tmp_path, monkeypatch, 'a')
    assert pools == [4, 4]
    assert _run(tmp_path, monkeypatch, 'b', '--jobs', '1') == shared
    assert pools == [4, 4]
    assert 'jdoe3' not in str(shared[1]) and len(shared[2]['user']) > 7


def test_no_more_than_there_are_cpus(tmp_path, monkeypatch, pools):
    monkeypatch.setattr(cli, '_cpus', lambda: 1)
    _run(tmp_path, monkeypatch, 'a')
    assert pools == []


@pytest.mark.parametrize('error', [OSError('no semaphores here'), RuntimeError('a worker process was killed'), PermissionError(1, 'fork')])
def test_one_process_where_no_others_can_be_started(tmp_path, monkeypatch, pools, error):
    whole = _run(tmp_path, monkeypatch, 'a', '--jobs', '1')

    def fail(**kw):
        raise error
    monkeypatch.setattr(parallel, 'ProcessPoolExecutor', fail)
    assert _run(tmp_path, monkeypatch, 'b') == whole


def test_who_asks_for_jobs_is_told(monkeypatch):
    def fail(jobs):
        raise RuntimeError('a worker process was killed')
    args = type('Args', (), {'jobs': 8, 'readers': None})
    with pytest.raises(RuntimeError):
        pipeline.with_readers(args, fail)


def _verify(path, jobs):
    return V.verify_scrubbed_folder(str(path), {'user': {'jdoe': 'user1'}}, config=ScrubConfig(), jobs=jobs)


def test_a_big_file_is_read_in_the_same_pieces(tmp_path, monkeypatch):
    monkeypatch.setattr(parallel, '_CHUNK_MIN', 4096)
    monkeypatch.setattr(V, '_PIECE', 4096)
    monkeypatch.setattr(V, '_BIN_BLOCK', 4096)
    monkeypatch.setattr(V, '_SPLIT_ABOVE', 20000)
    rnd = random.Random(5)
    # a host is named by a rule that needs two lines, or two places of one text
    lines = ['x' * 50, 'http://jupiter/x', 'Host: mars', 'ping venus', 'ssh jdoe@saturn', '127.0.0.1 pluto', 'x' * 9]
    text = ''.join(rnd.choice(lines) + '\n' for _ in range(6000))
    (tmp_path / 'big.log').write_text(text)
    (tmp_path / 'wtmp').write_bytes(b'\0' * 300 + text.replace('\n', '\0').encode())
    pieces = []
    monkeypatch.setattr(V, '_scan_piece', lambda text, *a, scan=V._scan_piece: (
        os.write(log, b'%d %d\n' % (len(text), hash(text))), scan(text, *a))[1])
    for jobs in (1, 3):
        log = os.open(str(tmp_path) + '.log', os.O_CREAT | os.O_TRUNC | os.O_RDWR | os.O_APPEND)
        found = _verify(tmp_path, jobs)
        with open(str(tmp_path) + '.log') as f:
            pieces.append((sorted(f), found))
    assert pieces[0] == pieces[1] and len(pieces[0][0]) > 50


def test_a_long_text_is_checked_for_values_and_for_names_at_the_same_time(tmp_path, monkeypatch):
    # the search for names leaves out a password that a pattern has reported
    text = 'x\n' * 600000 + 'password = Sommer2024x\nhttp://jupiter/x\nPassword: Winter2025x for mars\n'
    for name in ('a.txt', 'b.txt'):
        (tmp_path / name).write_text(text)
    log = os.open(str(tmp_path) + '.log', os.O_CREAT | os.O_RDWR | os.O_APPEND)
    for check in ('_scan_piece', 'unlisted_names'):
        monkeypatch.setattr(V, check, lambda *a, f=getattr(V, check), **kw: (
            os.write(log, b'%d\n' % os.getpid()), f(*a, **kw))[-1])
    shared = _verify(tmp_path, 4)
    assert shared == _verify(tmp_path, 1)
    assert {f['value'] for f in shared} >= {'jupiter'} and len(shared) > 3


def test_one_long_file_is_shared_too(tmp_path, pools):
    log = tmp_path / 'a.txt'
    log.write_text('x\n' * 600000 + 'ssh jdoe@mars\n')
    found = _verify(log, 4)
    assert pools == [4] and found == _verify(log, 1) != []


def test_a_log_given_alone_is_shared_too(tmp_path, monkeypatch, pools):
    (tmp_path / 'c.conf').write_text('dataset_dir = %s\n' % tmp_path)
    (tmp_path / 'messages').write_text('x\n' * 600000 + 'ssh jdoe@mars\n')
    for options in ([], ['--jobs', '1']):
        monkeypatch.setattr('sys.argv', ['supportutils-scrub', str(tmp_path / 'messages'), '--config',
                                         str(tmp_path / 'c.conf'), '--verify', *options])
        with contextlib.suppress(SystemExit):
            cli.main()
        assert pools == [4]


@pytest.mark.skipif(os.geteuid() == 0, reason='root reads every file')
def test_a_long_file_that_cannot_be_read_is_a_finding(tmp_path):
    for name in ('a.txt', 'b.txt'):
        (tmp_path / name).write_text('x\n' * 600000)
    (tmp_path / 'a.txt').chmod(0)
    assert [(f['file'], f['category']) for f in _verify(tmp_path, 4)] == [('a.txt', 'unreadable file')]


def test_a_damaged_archive_is_read_as_far_as_it_goes(tmp_path, monkeypatch):
    monkeypatch.setattr(V, '_BIN_BLOCK', 4096)
    monkeypatch.setattr(V, '_PIECE', 4096)
    rnd = random.Random(1)
    data = b''.join(b'%x jdoe\n' % rnd.getrandbits(200) for _ in range(9000))
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:gz') as tar:
        member = tarfile.TarInfo('scc/messages.txt')
        member.size = len(data)
        tar.addfile(member, io.BytesIO(data))
    for name in ('a.tgz', 'b.tgz'):
        (tmp_path / name).write_bytes(buf.getvalue()[:len(buf.getvalue()) // 2])
    found = _verify(tmp_path, 3)
    assert found == _verify(tmp_path, 1)
    assert len([f for f in found if f['value'] == 'jdoe']) > 1000


def test_no_process_stays_when_another_cannot_be_started(monkeypatch):
    forks, fork = [], os.fork

    def third_fails():
        forks.append(1)
        if len(forks) == 3:
            raise BlockingIOError(11, 'Resource temporarily unavailable')
        return fork()
    monkeypatch.setattr(os, 'fork', third_fails)
    with pytest.raises(OSError):
        with parallel.ProcessPoolExecutor(max_workers=4) as pool:
            for _ in range(4):
                pool.submit(parallel._ready)
    assert not multiprocessing.active_children()


@pytest.mark.skipif(os.geteuid() == 0, reason='root reads every file')
def test_an_unreadable_file_is_reported_once(tmp_path, monkeypatch):
    monkeypatch.setattr(pipeline, '_PRESCAN_SEG_BYTES', 1000)
    files = [str(tmp_path / name) for name in ('a.log', 'b.log')]
    for path in files:
        with open(path, 'w') as f:
            f.write('x\n' * 5000)
    os.chmod(files[0], 0)
    log = os.open(str(tmp_path / 'log'), os.O_CREAT | os.O_RDWR | os.O_APPEND)
    monkeypatch.setattr(pipeline.logging, 'error', lambda text: os.write(log, text.encode() + b'\n'))
    parallel.learn_in_parallel(files, 4)
    assert (tmp_path / 'log').read_text().count('\n') == 1


def test_no_real_name_is_written_to_a_temporary_file(tmp_path, monkeypatch):
    for name in 'abcd':
        (tmp_path / name).write_text('ssh jdoe\n')

    def fail(*a, **kw):
        raise AssertionError('a temporary file')
    monkeypatch.setattr(tempfile, 'mkstemp', fail)
    assert len(_verify(tmp_path, 3)) == 4


def test_the_processes_are_forks(monkeypatch):
    # they have what the run knows; another way to start them needs it in a file
    monkeypatch.setattr(multiprocessing, 'get_start_method', lambda *a, **kw: 'spawn')
    method, given = multiprocessing.get_start_method(), multiprocessing.get_context
    monkeypatch.setattr(multiprocessing, 'get_context', lambda m=None: given(m or method))
    with parallel.ProcessPoolExecutor(max_workers=1) as pool:
        V._CTX['here'] = 7
        try:
            assert pool.submit(_here).result() == 7
        finally:
            del V._CTX['here']


def _here():
    return V._CTX.get('here')


def test_jobs_without_a_number_is_told(tmp_path, monkeypatch, capsys):
    _run(tmp_path, monkeypatch, 'a', '--jobs=')
    assert "--jobs must be an integer or 'auto'" in capsys.readouterr().err
