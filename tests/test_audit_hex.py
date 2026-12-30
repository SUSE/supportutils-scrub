"""The audit system writes a value that holds a blank, a zero byte or a quote
in upper-case hex, and a socket address always: what a command line names
there is replaced like everywhere else, and verify reads it as well. So is a
file supportconfig added in base64."""

import base64
import re

import pytest

from supportutils_scrub.learn import Names
from supportutils_scrub.parallel import _discover_chunk
from supportutils_scrub.pipeline import build_chain, learn_peers
from supportutils_scrub.processor import FileProcessor, plain_text
from supportutils_scrub.scrub_config import ScrubConfig
from supportutils_scrub.verify import verify_scrubbed_folder

SEED = {'hostname': {'filer02': 'host-2'}, 'domain': {'corp.example.com': 'dom1.aaa'}, 'user': {'jdoe': 'user1'}}


def _hex(s):
    return s.encode().hex().upper()


def _scrub(text, name='security-audit.txt'):
    cfg = ScrubConfig()
    return FileProcessor(cfg, build_chain(SEED, cfg))._scrub_content(text, name, None)


def _said(line):
    return [bytes.fromhex(h).decode() for h in re.findall(r'=((?:[0-9A-F]{2}){4,})\b', line)]


@pytest.mark.parametrize('record,said,clean', [
    ('type=PROCTITLE msg=audit(1797952430.080:58): proctitle=%s', 'mount\0filer02:/vol1\0/mnt', 'mount\0host-2:/vol1\0/mnt'),
    ('type=USER_CMD msg=audit(1.2:3): pid=1 cmd=%s exe="/usr/bin/sudo"', 'ls /home/jdoe/my docs', 'ls /home/user1/my docs'),
    ("web audit[1512]: USER_CMD pid=1 msg='cwd=\"/\" cmd=%s terminal=pts/0'", 'ssh -l jdoe filer02.corp.example.com',
     'ssh -l user1 host-2.dom1.aaa'),
    ('audit: type=1327 audit(1.2:3): proctitle=%s', 'sshpass\0-p\0Tr0ub4dorQ8z\0ssh\0x', 'sshpass\0-p\0scrubbed_pass_1\0ssh\0x'),
    ('type=EXECVE msg=audit(1.2:3): argc=2 a0="cat" a1=%s', '/srv/JDOE "x"', '/srv/user1 "x"'),
    ('type=SOCKADDR msg=audit(1.2:3): saddr=%s', '\x01\0/home/jdoe/.sock\0\0', '\x01\0/home/user1/.sock\0\0'),
])
def test_a_name_in_a_hex_value_is_replaced(record, said, clean):
    line = record % _hex(said) + '\n'
    out = _scrub('first\n' + line + line)
    assert out == 'first\n' + (record % _hex(clean) + '\n') * 2, _said(out)
    assert _scrub(out) == out


@pytest.mark.parametrize('saddr,addr', [
    ('02000050%s0000000000000000', '08080404'), ('00020050%s0000000000000000', '08080404'),
    ('0A00005000000000%s00000000', '2A001450400108000000000000002004'),
])
def test_the_address_of_a_socket_is_replaced(saddr, addr):
    out = _scrub('type=SOCKADDR msg=audit(1.2:3): saddr=' + saddr % addr)
    head, tail = saddr.split('%s')
    assert addr not in out and re.search('saddr=%s[0-9A-F]{%d}%s$' % (head, len(addr), tail), out), out


@pytest.mark.parametrize('line', [
    'type=PROCTITLE msg=audit(1.2:3): proctitle=' + _hex('ls\0-l\0/tmp'), 'audit[1]: ses=4294967295 inode=41424344',
    'type=PROCTITLE msg=audit(1.2:3): proctitle=' + _hex('\u00fc') * 5 + 'FF', 'counter=' + _hex('ssh jdoe now'),
    'type=SOCKADDR msg=audit(1.2:3): saddr=100000000000000000000000',
])
def test_a_line_without_a_name_stays_as_it_is(line):
    assert _scrub(line) == line


def test_a_secret_with_a_blank_is_taken_whole():
    out = _scrub('type=USER_CMD msg=audit(1.2:3): cmd=' + _hex('mysql --password="Tr0ub4dor Q8z" db'))
    assert _said(out) == ['mysql --password="scrubbed_pass_1" db']


ROW = 'type=%s msg=audit(1767000000.123:77): %s'
MOUNT = 'mount -t cifs //filer02.corp.example.com/data /mnt -o username=jdoe,password=Falke12xq'
MOUNTED = 'mount -t cifs //host-2.dom1.aaa/data /mnt -o username=user1,password=scrubbed_pass_1'


def test_a_command_of_sudo_says_the_same_as_in_plain_text():
    row = ROW % ('USER_CMD', "pid=9 uid=1207 msg='cwd=\"/home/%s\" cmd=%s terminal=pts/0 res=success'\x1dUID=\"%s\"")
    text = '#==[ Log File ]===#\n# /var/log/audit/audit.log\nnode=filer02 ' + row % ('jdoe', _hex(MOUNT), 'jdoe') + '\n+ ' + MOUNT + '\n'
    assert _scrub(text, 'var-log-audit.log') == '#==[ Log File ]===#\n# /var/log/audit/audit.log\nnode=host-2 ' \
        + row % ('user1', _hex(MOUNTED), 'user1') + '\n+ ' + MOUNTED + '\n'


@pytest.mark.parametrize('front,said,clean', [
    ('a0="mount" a1="-o"', 'username=jdoe,password=Falke12 xq', 'username=user1,password=scrubbed_pass_1'),
    ('a0="curl" a1="-u"', 'jdoe:Falke12 xq', 'user1:scrubbed_pass_1'), ('a0="sshpass" a1="-p"', 'Falke12 xq', 'scrubbed_pass_1'),
    ('a0="sshpass" a1="-p"', 'Passwd 123', 'scrubbed_pass_1'),
    ('a0="sh" a1="-c"', 'mysql --password="Falke12 xq" -h filer02\nid', 'mysql --password="scrubbed_pass_1" -h host-2\nid'),
    ('a0="sh" a1="-c"', 'echo "it\'s"; ls /home/jdoe', 'echo "it\'s"; ls /home/user1'),
])
def test_an_argument_in_hex_is_read_behind_the_words_in_front_of_it(front, said, clean, tmp_path):
    """The word in front says what it is, and it stays in hex."""
    row = ROW % ('EXECVE', 'argc=4 ' + front + ' a2=%s a3="x"\n')
    out = _scrub(row % _hex(said))
    assert out == row % _hex(clean), _said(out)
    assert _scrub(out) == out
    (tmp_path / 'x.txt').write_text(row % _hex(said))
    assert verify_scrubbed_folder(str(tmp_path), SEED, check_identity=False, jobs=1)
    (tmp_path / 'x.txt').write_text(out)
    assert verify_scrubbed_folder(str(tmp_path), SEED, check_identity=False, jobs=1) == []


FIRE = 'mysql --password=Falke12xq -h filer02 shop'
FIRED = 'mysql --password=scrubbed_pass_1 -h host-2 shop'


@pytest.mark.parametrize('front,said,clean', [
    ('a0="ssh" a1="web7"', FIRE, FIRED), ('a0="/usr/bin/ssh" a1="-qp" a2="22" a3="-i" a4=%s a5="web7"' % _hex('/my key'), 'PGPASSWORD=Falke12xq psql -h filer02', 'PGPASSWORD=scrubbed_pass_1 psql -h host-2'),
    ('a0="bash" a1="-ec"', FIRE, FIRED), ('a0="su" a1="-" a2="web" a3="--command"', FIRE, FIRED), ('a0="su" a1="web"', '--command=' + FIRE, '--command=' + FIRED),
    ('a0="tmux" a1="new" a2="-d"', FIRE, FIRED),
    ('a0="crm" a1="configure"', 'primitive v ocf:x:y params passwd="Falke12xq" node=filer02', 'primitive v ocf:x:y params passwd="scrubbed_pass_1" node=host-2'),
    # one secret with a blank, not a command
    ('a0="mysql"', '--password=Falke12 x=q', '--password=scrubbed_pass_1'), ('a0="env"', 'PGPASSWORD=Falke12 xq', 'PGPASSWORD=scrubbed_pass_1'),
    ('a0="sshpass" a1="-p"', 'Falke12 x=q', 'scrubbed_pass_1'), ('a0="htpasswd" a1="-b" a2="/f" a3="jdoe"', 'Falke12 x=q', 'scrubbed_pass_1'),
    ('a0="ssh" a1="web7" a2="htpasswd" a3="-b" a4="/f" a5="jdoe"', 'Falke12 xq', 'scrubbed_pass_1'),
])
def test_a_command_line_in_an_argument_is_read_like_one(front, said, clean):
    row = ROW % ('EXECVE', 'argc=9 ' + front.replace('jdoe', '%s') + ' a9=%s\n')
    who = ('jdoe', 'user1') if 'jdoe' in front else ()
    out = _scrub(row % (*who[:1], _hex(said)))
    assert out == row % (*who[1:], _hex(clean)), _said(out)


def test_a_secret_that_looks_like_a_command_is_replaced_whole():
    row = ROW % ('EXECVE', 'argc=3 a0="sshpass" a1="-p" a2=%s\n')
    assert _scrub(row % _hex('Falke12 password=xq')) == row % 'scrubbed_pass_1'


@pytest.mark.parametrize('front', ['a0="ssh" a1="web7"', 'a0="sh" a1="-c"', 'a0="watch"'])
def test_an_address_in_an_argument_is_replaced_once(front):
    cfg = ScrubConfig()
    chain = build_chain(SEED, cfg)
    said = 'ip route add 198.51.100.0/24 via 192.0.2.1; ping 203.0.113.77'
    row = ROW % ('EXECVE', 'argc=3 ' + front + ' a2=%s\n')
    out = FileProcessor(cfg, chain)._scrub_content(said + '\n' + row % _hex(said), 'security-audit.txt', None)
    plain, coded = out.splitlines(True)
    assert coded == row % _hex(plain[:-1]) and plain[:-1] != said, _said(coded)
    ips = next(s for s in chain if s.name == 'ip').mapping
    assert not set(ips) & set(ips.values())


def test_verify_reads_an_argument_without_a_blank(tmp_path):
    """No blank is left in it when the secret that had one is replaced."""
    (tmp_path / 'x.txt').write_text(ROW % ('EXECVE', 'argc=3 a0="mount" a1="-o" a2=%s\n' % _hex('username=jdoe,password=scrubbed_pass_1')))
    assert [x['value'] for x in verify_scrubbed_folder(str(tmp_path), SEED, check_identity=False, jobs=1)] == ['jdoe']


@pytest.mark.parametrize('row', [
    # the numbers of a system call, though these would say "ss jdoe" and "  jdoe  "
    ROW % ('SYSCALL', 'arch=c000003e syscall=59 success=yes exit=0 a0=7373206A646F6520 a1=20206A646F652020 a2=0 a3=7373206A646F6520 items=2 comm="ssh"'),
    ROW % ('EXECVE', 'argc=3 a0="ls" a1=%s a2=%s' % (_hex('/srv/my\tdocs\n'), _hex('say "hi"'))),
    ROW % ('EXECVE', 'argc=3 a0="cat" a1=FFFE20FF a2="7373206A646F6520"'),
    'crash: argc=2 a0="x" a1=' + _hex('ssh jdoe now'), 'sha=' + _hex('ssh jdoe now'), '0: 0100007F:1F90 7373206A646F6520',
])
def test_what_is_no_text_or_says_nothing_stays(row):
    assert _scrub(row + '\n') == row + '\n'


def test_behind_the_numbers_of_a_system_call_the_values_are_read():
    row = ROW % ('SYSCALL', 'arch=c000003e syscall=59 a0=1 a1=2 a2=3 a3=4 items=2 comm=%s\n')
    assert _scrub(row % _hex('my jdoe')) == row % _hex('my user1')


LOGIN = ROW % ('USER_LOGIN', "pid=1 uid=0 msg='op=login acct=\"latecomer8\" exe=\"/usr/sbin/sshd\" res=success'\n")


@pytest.mark.parametrize('text', [LOGIN, 'node=web7 ' + LOGIN, '#==[ Log File ]===#\n# /var/log/audit/audit.log\n' + LOGIN, 'key = value\n' + LOGIN])
def test_a_login_is_learned_from_any_file_with_audit_records(text):
    assert Names([('var-log-audit.log', text)]).users == ['latecomer8']


@pytest.mark.parametrize('text', [
    'acct="monitoring"\n', 'type=x acct="monitoring"\n', LOGIN.replace('latecomer8', '(unknown user)'),
    # the account of a package
    LOGIN.replace('latecomer8', 'squid').replace('/usr/sbin/sshd', '/usr/sbin/useradd'), LOGIN.replace('latecomer8', 'root'),
    ROW % ('SERVICE_START', "pid=1 msg='unit=cron comm=\"systemd\"'\n") + 'user=monitoring\n',
])
def test_what_is_no_login_in_an_audit_log_is_not_learned(text):
    assert Names([('var-log-audit.log', text)]).users == []


@pytest.mark.parametrize('login', ['J\u00e4ger12', 'late comer8', 'CORP dom\\jdoe9'])
def test_a_login_in_hex_is_learned_and_replaced(login, tmp_path):
    row = LOGIN.replace('"latecomer8"', '%s')
    users = Names([('var-log-audit.log', plain_text(row % _hex(login)))]).users
    assert users == Names([('var-log-audit.log', row % ('"%s"' % login))]).users != []
    cfg, seed = ScrubConfig(), {'user': {login.split('\\')[-1]: 'user7'}}
    out = FileProcessor(cfg, build_chain(seed, cfg))._scrub_content(row % _hex(login), 'x.log', None)
    assert _said(out)[0].endswith('user7')
    (tmp_path / 'x.txt').write_text(row % _hex(login))
    assert verify_scrubbed_folder(str(tmp_path), seed, check_identity=False, jobs=1)


@pytest.mark.parametrize('said', ['(unknown user)', '(invalid user)', 'backup user', 'say "hi" now', 'one\nline', '\x7fELF\x01'])
def test_what_is_no_login_in_hex_is_not_learned(said):
    assert Names([('var-log-audit.log', plain_text(LOGIN.replace('"latecomer8"', _hex(said))))]).users == []


@pytest.mark.parametrize('command', ['curl -u jdoe:Falke12xq https://web7.corp.example.com/', 'ssh latejoe@db7.corp.example.com', 'ssh -l latejoe db7', MOUNT])
def test_a_command_in_hex_teaches_what_it_does_in_plain_text(command):
    def learned(text):
        names = Names([('var-log-audit.log', plain_text(text))])
        return set(names.users), set(names.hosts), names.domains
    said = learned('first\n' + command + '\n')
    assert any(said)
    assert learned(ROW % ('USER_CMD', 'cmd=%s terminal=pts/0\n' % _hex(command))) == said
    assert learned(ROW % ('PROCTITLE', 'proctitle=%s\n' % _hex(command.replace(' ', '\0')))) == said


def test_a_key_block_does_not_shift_the_commands():
    said = ['echo\0-----BEGIN PRIVATE KEY-----', 'uptime\0-p', 'echo\0-----END PRIVATE KEY-----', 'mail\0jdoe']
    out = _scrub(''.join('type=PROCTITLE msg=audit(1.2:%d): proctitle=%s\n' % (n, _hex(s)) for n, s in enumerate(said)))
    assert _said(out) == said[:3] + ['mail\0user1']


def test_names_and_addresses_only_the_hex_holds_are_learned(tmp_path):
    f = tmp_path / 'security-audit.txt'
    f.write_text('type=PROCTITLE msg=audit(1.2:3): proctitle=%s\n' % _hex('ping\0nas07.corp.example.com\x008.8.4.4'))
    assert learn_peers([str(f)], dict(SEED['domain']), {}, {}) == ['nas07']
    assert '8.8.4.4' in str(_discover_chunk((str(f), 0, f.stat().st_size, ScrubConfig())))


def test_verify_reads_the_hex(tmp_path):
    (tmp_path / 'x.txt').write_text('first\ntype=PROCTITLE msg=audit(1.2:3): proctitle=%s\n'
                                    % _hex('mount\0filer02:/vol1\x00-o\0password=Tr0ub4dorQ8z'))
    f = verify_scrubbed_folder(str(tmp_path), SEED, check_identity=False, jobs=1)
    assert [(x['line'], x['category']) for x in f] == [(2, 'hostname'), (2, 'password value')], f


def _added(data, name='app.json'):
    lines = [base64.b64encode(data[i:i + 45]).decode() for i in range(0, len(data), 45)]
    return '# /usr/bin/uuencode -m "/srv/%s" "%s"\nbegin-base64 644 %s\n%s====\n' % (
        name, name, name, ''.join(line + '\n' for line in lines))


APP = '{"db": "nas07.corp.example.com", "owner": "jdoe", "password": "Tr0ub4dorQ8z", "note": "' + 'x' * 90 + '"}\n'


def test_an_added_file_is_read_like_any_other(tmp_path):
    f = tmp_path / 'fs-files-additional.txt'
    f.write_text('#==[ Command ]===#\n' + _added(APP.encode()) + '\n#==[ Command ]===#\n' + _added(bytes(range(256)) * 9, 'x.db'))
    assert learn_peers([str(f)], dict(SEED['domain']), {}, {}) == ['nas07']
    found = {(x['category'], x['line']) for x in verify_scrubbed_folder(str(tmp_path), SEED, jobs=1)}
    assert found == {('username', 3), ('domain', 3), ('password value', 3)}
    out = _scrub(f.read_text(), f.name)
    assert '\n{"db": "nas07.dom1.aaa", "owner": "user1", "password": "scrubbed_pass_1", "note": "xx' in out
    assert '"x.db"\n[binary data removed by supportutils-scrub]\n' in out and 'base64' not in out


def test_an_added_file_that_is_cut_in_two():
    """--jobs takes a big file apart at any line."""
    lines = _added(APP.encode() * 99).splitlines(True)
    for i, k in ((2, 200), (3, 300), (50, 250), (100, len(lines) - 3)):
        out = ''.join(_scrub(''.join(part)) for part in (lines[:i], lines[i:k], lines[k:]))
        assert out.count('scrubbed_pass_1') > 95 and not re.search('(?m)^[A-Za-z0-9+/]{60}$', out), (i, out)
    for kept in ('Overview\n====\ntext\n', 'begin-base64 is a word\n', 'word\n', 'A' * 60 + '\ntext\n'):
        assert _scrub(kept) == kept
