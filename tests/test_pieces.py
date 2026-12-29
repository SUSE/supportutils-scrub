"""A text is worked on in pieces of a few megabytes, by as many processes as
the machine can spare."""
import os
import re

import pytest

from supportutils_scrub import cli, parallel, pipeline
from supportutils_scrub.learn import Names
from supportutils_scrub.processor import SCRUB_CUTS, _safe_cut, text_pieces

HEAD = '#==[ Command ]======================================#\n# /bin/rpm -qa\n'
LOG = ''.join('2026-01-01T10:%02d:%02d.1+01:00 web07 app[1]: up %d\n' % (i // 180, i // 3 % 60, i) for i in range(2000))
OLD_LOG = ''.join('Jan  1 10:%02d:%02d web07 app[1]: up %d\n' % (i // 180, i // 3 % 60, i) for i in range(2000))
SYS = ''.join('-rw-r--r--   1 root root 4096 2026-01-01 10:00 /sys/kernel/x%d\n' % i for i in range(2000))
SAR = '\n'.join('10:00:01        DEV       tps\n' + '10:00:01     dev8-0      0.17\n' * 40 for _ in range(90))


AUDIT = ''.join('%stype=%s msg=audit(1767261600.%03d:%d): pid=%d uid=0\n' % (node, kind, i % 1000, i, i)
                for i in range(900) for node in ['node=web07 ' * (i % 2)] for kind in ('SYSCALL', 'CWD', 'PROCTITLE'))
LSOF = 'COMMAND     PID   TID TASKCMD          USER   FD      TYPE             DEVICE SIZE/OFF       NODE NAME\n'
LSOF += ''.join('systemd   %5d                       jdoe%d  %s       REG              254,1    16384        128 /usr/lib/x%d\n'
                % (i, i % 7, ('cwd', 'mem', '12u', '3r')[i % 4], i) for i in range(900))


def _pieces(tmp_path, text, size=4000, limit=20000, **kw):
    path = tmp_path / 'x.txt'
    path.write_bytes(text.encode())
    data = path.read_bytes()
    ranges = text_pieces(str(path), size, limit, **kw)
    parts = [data[a:b].decode() for a, b in ranges]
    assert ''.join(parts) == text and len(parts) == len([p for p in parts if p] or [''])
    return parts


def test_a_piece_begins_at_a_heading(tmp_path):
    section = HEAD + 'jdoe  1001 a row that needs its heading\n\n' * 30
    parts = _pieces(tmp_path, section * 40)
    assert len(parts) > 5 and all(p.startswith(HEAD) for p in parts)


@pytest.mark.parametrize('log', [LOG, OLD_LOG])
def test_a_log_is_cut_between_two_seconds(tmp_path, log):
    parts = _pieces(tmp_path, log)
    times = [re.search(r'10:\d\d:\d\d', line).group() for p in parts for line in (p.split('\n')[0], p.split('\n')[-2])]
    assert len(parts) > 10 and all(a != b for a, b in zip(times[1::2], times[2::2]))


def test_a_listing_of_sys_is_cut_between_two_rows(tmp_path):
    parts = _pieces(tmp_path, HEAD + SYS)
    assert len(parts) > 10 and all(p.startswith('-rw-') for p in parts[1:])


def test_a_list_of_paths_is_cut_between_two(tmp_path):
    paths = ''.join('/usr/sap/ERP/D02/work/dev_w%d\n' % i for i in range(2000))
    parts = _pieces(tmp_path, HEAD + paths)
    assert len(parts) > 10 and all(p.startswith('/usr/') for p in parts[1:])


def test_an_audit_log_is_cut_for_the_scrub_between_two_events(tmp_path):
    assert _pieces(tmp_path, HEAD + AUDIT, limit=len(AUDIT) * 2) == [HEAD + AUDIT]
    parts = _pieces(tmp_path, HEAD + AUDIT, limit=len(AUDIT) * 2, places=SCRUB_CUTS)
    ids = [re.search(r':(\d+)\)', line).group(1) for p in parts for line in (p.split('\n')[2 * p.startswith(HEAD)], p.split('\n')[-2])]
    assert len(parts) > 10 and all(a != b for a, b in zip(ids[1::2], ids[2::2]))


def test_a_list_of_lsof_is_cut_for_the_scrub_and_keeps_its_heading_for_the_logins(tmp_path):
    assert _pieces(tmp_path, HEAD + LSOF, limit=len(LSOF) * 2) == [HEAD + LSOF]
    parts = _pieces(tmp_path, HEAD + LSOF, limit=len(LSOF) * 2, places=SCRUB_CUTS)
    assert len(parts) > 10 and all(p.startswith('systemd ') for p in parts[1:])


def test_a_login_far_behind_the_first_line_of_an_audit_log_is_learned(tmp_path, monkeypatch):
    """The first line says that acct= is a login."""
    monkeypatch.setattr(pipeline, '_LEARN_PIECE', 4000)
    log = tmp_path / 'collect.log'
    log.write_text('2026-01-01 10:00:00 audit records of the last week\n' + AUDIT
                   + "type=USER_AUTH msg=audit(1767261700.000:9999): pid=1 uid=0 msg='op=PAM:authentication acct=\"latecomer8\" res=success'\n")
    assert 'latecomer8' in Names(pipeline._text_segments([str(log)])).users


def test_a_list_of_lsof_in_one_line_takes_linear_time():
    from test_fastsub import takes_linear_time
    line = 'Jan  1 10:00:00 web07 salt: ' + 'java 1 root 1u REG 254,1 9 9 /x\\n' * 6000
    assert takes_linear_time(lambda text: _safe_cut(b'\nx 1 ' + text.encode() + b'\nup\n', 0, SCRUB_CUTS), line, limit=.1)


def test_a_table_of_sar_keeps_its_heading(tmp_path):
    parts = _pieces(tmp_path, SAR)
    assert len(parts) > 10 and all(p.startswith('10:00:01        DEV') for p in parts)


def test_a_listing_without_such_a_place_stays_whole_up_to_the_limit(tmp_path):
    rows = HEAD + ''.join('jdoe%d  x  1001\n\n' % i for i in range(900))
    assert _pieces(tmp_path, rows, limit=len(rows)) == [rows]
    parts = _pieces(tmp_path, rows * 5)
    assert max(map(len, parts)) <= 20000 and len(parts) >= 4 and all(p.endswith('\n') for p in parts)


def test_a_key_in_a_log_stays_whole(tmp_path):
    rows = ['2026-01-01T10:00:%02d.1 web07 app: %s\n' % (i, x) for i, x in enumerate(
        ['-----BEGIN RSA PRIVATE KEY-----', *['aB3+' * 16] * 40, '-----END RSA PRIVATE KEY-----'])]
    for lead in range(20, 60):
        parts = _pieces(tmp_path, LOG[:lead * 60] + ''.join(rows) + LOG)
        assert any(''.join(rows) in p for p in parts)


@pytest.mark.parametrize('text', ['', 'x', 'x' * 50000, 'x' * 50000 + '\n' + 'y' * 50000, LOG.replace('\n', '\r\n')])
def test_nothing_is_lost(tmp_path, text):
    _pieces(tmp_path, text)


def _case(tmp_path):
    (tmp_path / 'messages.txt').write_text(HEAD + LOG.replace('up 7', 'session opened for user jdoe7'))
    (tmp_path / 'etc.txt').write_text(''.join(HEAD + 'Host web%d.corp.example.com\n' % i + '# x\n' * 200 for i in range(90)))
    (tmp_path / 'env.txt').write_text('HOSTNAME=web07\n')
    return [str(tmp_path / n) for n in ('messages.txt', 'env.txt', 'etc.txt')]


def test_a_process_reads_its_own_share_only(tmp_path, monkeypatch):
    monkeypatch.setattr(pipeline, '_LEARN_PIECE', 4000)
    files = _case(tmp_path)
    log = os.open(str(tmp_path / 'log'), os.O_CREAT | os.O_RDWR | os.O_APPEND)
    monkeypatch.setattr(Names, 'read', lambda self, base, text, read=Names.read: (
        os.write(log, b'%d\n' % len(text)), read(self, base, text))[1])
    alone = Names(pipeline._text_segments(files))
    sizes = sorted(os.pread(log, 1 << 20, 0).split())
    os.ftruncate(log, 0)
    shared = parallel.learn_in_parallel(files, 3)
    assert sorted(os.pread(log, 1 << 20, 0).split()) == sizes and len(sizes) > 30
    assert vars(shared) == vars(alone)
    assert list(shared.runs) == list(alone.runs) and shared.users == alone.users and shared.users


def test_what_is_written_behind_a_log_is_read_too(tmp_path, monkeypatch):
    path = _case(tmp_path)[0]
    pieces = pipeline.learn_pieces(path)
    with open(path, 'a') as f:
        f.write('2026-01-02T10:00:01.1+01:00 web07 sshd[1]: Accepted password for late5 from 192.0.2.1 port 22 ssh2\n')
    base, text = pipeline.read_piece(path, *pieces[-1])
    assert 'late5' in text


# (CPUs, MB of memory, MB of text) -> processes
@pytest.mark.parametrize('cpus, memory, text, jobs', [
    (128, 1000000, 4000, 16), (16, 64000, 4000, 8), (8, 64000, 6, 3), (8, 1600, 4000, 3),
    (2, 64000, 4000, 1), (1, 64000, 4000, 1), (64, 300, 4000, 1), (64, 64000, 0, 1)])
def test_how_many_processes_a_run_takes(monkeypatch, cpus, memory, text, jobs):
    monkeypatch.setattr(pipeline, 'cpus', lambda: cpus)
    monkeypatch.setattr(pipeline, 'free_memory', lambda: memory * 1000000)
    assert pipeline.spare_jobs(text * 1000000) == jobs


def test_no_memory_figure_is_no_reason_to_stop(monkeypatch):
    monkeypatch.setattr(pipeline, 'cpus', lambda: 8)
    monkeypatch.setattr(pipeline, 'free_memory', lambda: None)
    assert pipeline.spare_jobs(1 << 30) == 1


def test_the_limit_of_a_container_counts(tmp_path, monkeypatch):
    (tmp_path / 'meminfo').write_text('MemTotal: 9000000 kB\nMemAvailable: 8000000 kB\n')
    (tmp_path / 'cgroup').write_text('0::/a/b\n')
    (tmp_path / 'fs' / 'a' / 'b').mkdir(parents=True)
    monkeypatch.setattr(pipeline, '_PROC', (str(tmp_path / 'meminfo'), str(tmp_path / 'cgroup'), str(tmp_path / 'fs')))
    assert pipeline.free_memory() == 8000000 * 1024
    (tmp_path / 'fs' / 'a' / 'b' / 'memory.max').write_text('max\n')
    (tmp_path / 'fs' / 'a' / 'memory.max').write_text('3000000\n')
    (tmp_path / 'fs' / 'a' / 'memory.current').write_text('1000000\n')
    assert pipeline.free_memory() == 2000000


def _big_run(tmp_path, monkeypatch, *options):
    d = tmp_path / 'scc_web07_260101_1200'
    d.mkdir()
    _case(d)
    conf = tmp_path / 'c.conf'
    conf.write_text('dataset_dir = %s\n' % tmp_path)
    monkeypatch.setattr(pipeline, 'spare_jobs', lambda size: 5)
    started, low, pool = [], [], parallel.ProcessPoolExecutor
    monkeypatch.setattr(parallel, 'ProcessPoolExecutor', lambda max_workers: started.append(max_workers) or pool(max_workers))
    monkeypatch.setattr(os, 'nice', low.append)
    monkeypatch.setattr('sys.argv', ['supportutils-scrub', str(d), '--config', str(conf), '--verify', *options])
    try:
        cli.main()
    except SystemExit as e:
        assert e.code in (0, 2, None)
    out = next(p for p in tmp_path.iterdir() if p.is_dir() and p.name.endswith('_scrubbed'))
    assert 'jdoe7' not in (out / 'messages.txt').read_text()
    return started, low


def test_a_run_takes_them_by_itself_and_lets_others_go_first(tmp_path, monkeypatch):
    assert _big_run(tmp_path, monkeypatch) == ([5, 5, 5], [10])


def test_who_says_how_many_gets_them(tmp_path, monkeypatch):
    assert _big_run(tmp_path, monkeypatch, '--jobs', '2') == ([2, 2, 2], [])


def test_where_no_process_can_be_started_one_does_it_all(tmp_path, monkeypatch):
    def fail(max_workers):
        raise OSError('no semaphores here')
    monkeypatch.setattr(parallel, 'ProcessPoolExecutor', fail)
    real = parallel.ProcessPoolExecutor
    started, _ = _big_run(tmp_path, monkeypatch)
    assert started == [5] and real is fail
