"""--verify writes the full report next to the mapping file: the screen
shows the counts per category and the first 20 findings only."""

import glob
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _run(tmp_path, *extra):
    src = tmp_path / 'case'
    src.mkdir()
    # a secret the scrubber does not know and verify does
    (src / 'cmd.txt').write_text('s3cmd --access-key= Qx7vB2mK9pLd\n')
    ds = tmp_path / 'ds'
    ds.mkdir()
    conf = tmp_path / 'scrub.conf'
    conf.write_text(f'dataset_dir = {ds}\nuse_key_words_file = no\n')
    env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, 'src'), PYTHONDONTWRITEBYTECODE='1')
    p = subprocess.run([sys.executable, os.path.join(ROOT, 'bin', 'supportutils-scrub'),
                        str(src), '--config', str(conf), '--verify', *extra],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       universal_newlines=True, env=env, cwd=str(tmp_path))
    return p, glob.glob(str(ds / '*_report.json'))


def test_verify_writes_every_finding_to_the_report(tmp_path):
    p, reports = _run(tmp_path)
    assert p.returncode == 3, p.stdout + p.stderr
    assert 'password value' in p.stdout
    assert len(reports) == 1
    data = json.load(open(reports[0]))
    assert data['verify']['total_findings'] == 1
    assert os.stat(reports[0]).st_mode & 0o777 == 0o600


def test_no_mappings_writes_no_report(tmp_path):
    p, reports = _run(tmp_path, '--no-mappings')
    assert p.returncode == 3, p.stdout + p.stderr
    assert reports == []
