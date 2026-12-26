"""--verify writes the full report next to the mapping file: the screen
shows the counts per category and the first 20 findings only."""

import glob
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


# a secret the scrubber leaves and verify knows: a key block cut short behind a few letters
KEY = '-----BEGIN RSA PRIVATE KEY-----\nMIIEQx7vB2\n'


def _run(tmp_path, *extra, inputs=('case',), text=KEY):
    (tmp_path / 'case').mkdir()
    (tmp_path / 'case' / 'cmd.txt').write_text(text)
    (tmp_path / 'cmd.txt').write_text(text)
    ds = tmp_path / 'ds'
    ds.mkdir()
    conf = tmp_path / 'scrub.conf'
    conf.write_text(f'dataset_dir = {ds}\nuse_key_words_file = no\n')
    env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, 'src'), PYTHONDONTWRITEBYTECODE='1')
    p = subprocess.run([sys.executable, os.path.join(ROOT, 'bin', 'supportutils-scrub'),
                        *inputs, '--config', str(conf), '--verify', *extra],
                       input=text, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       universal_newlines=True, env=env, cwd=str(tmp_path))
    return p, glob.glob(str(ds / '*_report.json'))


def test_verify_writes_every_finding_to_the_report(tmp_path):
    p, reports = _run(tmp_path)
    assert p.returncode == 3, p.stdout + p.stderr
    assert 'private key' in p.stdout
    assert len(reports) == 1
    data = json.load(open(reports[0]))
    assert data['verify']['total_findings'] == 1
    assert os.stat(reports[0]).st_mode & 0o777 == 0o600


def test_no_mappings_writes_no_report(tmp_path):
    p, reports = _run(tmp_path, '--no-mappings')
    assert p.returncode == 3, p.stdout + p.stderr
    assert reports == []


@pytest.mark.parametrize('inputs, found', [(('cmd.txt',), 1), (('case', 'cmd.txt'), 2)])
def test_a_file_given_on_its_own_is_verified(tmp_path, inputs, found):
    p, [report] = _run(tmp_path, inputs=inputs)
    assert p.returncode == 3, p.stdout + p.stderr
    assert 'private key' in p.stdout
    assert json.load(open(report))['verify']['total_findings'] == found


@pytest.mark.parametrize('inputs', [('cmd.txt',), ('case',), ('case', 'cmd.txt')])
def test_a_clean_verify_is_in_the_report(tmp_path, inputs):
    p, [report] = _run(tmp_path, inputs=inputs, text='nothing here\n')
    assert p.returncode == 0, p.stdout + p.stderr
    assert 'VERIFY: No sensitive data found' in p.stdout
    assert json.load(open(report))['verify'] == {'total_findings': 0, 'findings': []}


def test_stdin_says_that_it_verified_nothing(tmp_path):
    p, reports = _run(tmp_path, inputs=('-',))
    assert (p.returncode, reports) == (2, [])
    assert '--verify and --report need a file or a folder' in p.stderr
