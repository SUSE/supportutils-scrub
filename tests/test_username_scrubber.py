import re
import sys
import time

import pytest
from supportutils_scrub import username_scrubber as U
from supportutils_scrub.fastsub import fold
from supportutils_scrub.learn import Names, as_lines
from supportutils_scrub.pipeline import extract_usernames
from supportutils_scrub.scrub_config import ScrubConfig
from supportutils_scrub.username_scrubber import UsernameScrubber


class TestUsernameScrub:
    def test_username_replaced(self):
        s = UsernameScrubber({"jdoe": "user_0"})
        assert "user_0" in s.scrub("login by jdoe at 10:00")

    def test_system_users_excluded(self):
        excluded = UsernameScrubber.EXCLUDED_USERS
        assert "root" in excluded
        assert "nobody" in excluded
        assert "sshd" in excluded

    def test_empty_dict(self):
        s = UsernameScrubber({})
        assert s.scrub("anything") == "anything"

    def test_consistent(self):
        s = UsernameScrubber({"alice": "user_0"})
        result = s.scrub("alice logged in, alice logged out")
        assert result.count("user_0") == 2

    def test_mapping_property(self):
        s = UsernameScrubber({"x": "y"})
        assert s.mapping == {"x": "y"}


def test_a_name_ps_cuts_to_its_column_is_replaced():
    s = UsernameScrubber({"jdoesmith": "user1", "jdoe-adm": "user2"})
    assert s.scrub("jdoesmi+  1463     1  0.0 -bash") == "user1  1463     1  0.0 -bash"
    assert s.scrub("jdoe-ad+ x") == "jdoe-ad+ x"      # 8 characters fit
    assert s.mapping == {"jdoesmith": "user1", "jdoe-adm": "user2"}


def test_a_product_or_daemon_account_is_not_replaced():
    s = UsernameScrubber({"sles": "user1", "named": "user2"})
    text = 'ID="sles"\n/usr/sbin/named -u named\n'
    assert s.scrub(text) == text
    assert not UsernameScrubber.extract_usernames_from_text(
        "op=adding user acct=\"named\" exe=\"/usr/sbin/useradd\"\n"
        "Accepted publickey for sles from 192.0.2.7 port 44090 ssh2\n")


class TestCommonWordNames:
    """An account named like a system directory or a log word is left alone:
    replacing it as a word rewrote /boot/grub2 and "first boot" everywhere."""

    LINE = ("sshd[1234]: pam_unix(sshd:session): session opened for user boot by (uid=0)\n"
            "systemd[1]: Mounting /boot/grub2/i386-pc...\n"
            "Ignition firstboot: first boot of the image\n")

    def test_never_learned_from_a_log(self):
        assert "boot" not in UsernameScrubber.extract_usernames_from_text(self.LINE)
        assert "jdoe" in UsernameScrubber.extract_usernames_from_text(
            "session opened for user jdoe by (uid=0)")

    def test_an_older_mapping_does_not_replace_it(self):
        s = UsernameScrubber({"boot": "user1", "jdoe": "user2"})
        out = s.scrub(self.LINE + "login by jdoe\n")
        assert "/boot/grub2/i386-pc" in out and "first boot" in out
        assert "user1" not in out and "login by user2" in out


# one line or more for every rule
LOGIN_LINES = r""""ssh-keys": "jdoe:ssh-ed25519 AAAAC3NzaC1lZDI1NTE5\njdoe:sk-ssh-ed25519@openssh.com AAAAGnNr"
sshd[1]: pam_unix(sshd:session): session closed for user jdoe
su[1]: pam_unix(su:session): session opened for user root(uid=0) by jdoe(uid=1000)
systemd-logind[1]: New session 7 of user jdoe.
sshd[1]: Failed password for jdoe from 192.0.2.7 port 22 ssh2
sshd[1]: Connection closed by authenticating user jdoe 192.0.2.7 port 22 [preauth]
sshd[1]: User jdoe from 192.0.2.7 not allowed because not listed in AllowUsers
jdoe      1463  0.0  0.1 sshd: jdoe@pts/0
su: (to root) jdoe on pts/0
sudo[1]:  CORP\jdoe : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls
# /usr/bin/sudo -u jdoe podman ps
SUDO_USER=jdoe
CRON[1]: (jdoe) CMD (/usr/bin/true)
# mail jdoe 12
useradd[1]: new user: name=jdoe, UID=1000, GID=100, home=/srv/x, shell=/bin/bash
passwd[1]: password changed for jdoe
unix_chkpwd[1]: password check failed for user (jdoe)
polkitd[1]: Operator of unix-session:1 (owned by unix-user:jdoe)
type=LOGIN AUID="jdoe"
         UID: 1000 (jdoe)
 jdoe :1.42 user@1000.service
postfix/smtpd[1]: sasl_username=jdoe@corp.example.com
pam_sss(sshd:auth): received for user jdoe: 7 (Authentication failure)
pam_winbind(sshd:auth): user 'jdoe' granted access
pam_access(sshd:account): access denied for user `jdoe' from `192.0.2.7'
sshd[1]: error: PAM: User account has expired for jdoe from 192.0.2.7
Oracle Audit[1]: CLIENT USER:[4] 'jdoe' STATUS:[1] '0'
ilorest set X=False --user jdoe --password x
+ : jdoe : ALL
pam_vas: Authentication <succeeded> for <Active Directory> user: <jdoe> account: <jdoe> service: <sshd> reason: <>
winbindd: logon name: jdoe
bind dn uid=jdoe,ou=people
sssd: filter (sAMAccountName=jdoe)
//fs/x /mnt cifs username=jdoe,domain=CORP 0 0
node.session.auth.username = jdoe
primitive st stonith:x params ipaddr=192.0.2.9 login=jdoe
<nvpair id="a" name="login" value="jdoe"/>
AllowUsers	root jdoe@192.0.2.*    # only the office
Match User jdoe Address 192.0.2.0/24
simple_allow_users = jdoe
	valid users = CORP\jdoe, @staff, %S
sshd[1]: error: PAM: Authentication failure for jdoe from 192.0.2.7
sshd[1]: error: maximum authentication attempts exceeded for jdoe from 192.0.2.7 port 22 ssh2 [preauth]
sshd[1]: Starting session: command for jdoe from 192.0.2.7 port 22 id 0
sshd[1]: Timeout, client not responding from user jdoe 192.0.2.7 port 22
sshd[1]: User jdoe not allowed because account is locked
sshd[1]: User jdoe password has expired (password aged)
systemd[1]: run-1.scope: x (started as user jdoe (uid=1000, x))
MAIL=/var/spool/mail/jdoe
crontab[1]: (jdoe) RELOAD (tabs/jdoe)
login[1]: LOGIN ON tty1 BY jdoe
login[1]: FAILED LOGIN 1 FROM tty1 FOR jdoe, Authentication failure
usermod[1]: add 'jdoe' to group 'wheel'
passwd[1]: password for 'jdoe' changed by 'root'
passwd[1]: password changed - account=jdoe, uid=1005, by=0
gpasswd[1]: user jdoe added by root to group wheel
chage[1]: changed password expiry for jdoe
pkexec[1]: jdoe: Executing command [USER=root] [TTY=/dev/pts/0]
Mon Dec 22 10:00:01 2026 [pid 3] [jdoe] OK LOGIN: Client "192.0.2.7"
    <username>jdoe</username>
DISPLAYMANAGER_AUTOLOGIN="jdoe"
[auth_basic:error] [pid 7] AH01617: user jdoe: authentication failure for "/x": Password Mismatch
192.0.2.7 - jdoe [21/Dec/2026:08:12:12 +0100] "GET /x/ HTTP/1.1" 200 196
jdoe   -rw,soft   nas:/export/homes/jdoe
sshd[1]: Accepted password for CORP+jdoe from 192.0.2.7 port 22 ssh2
sshd[1]: Accepted password for CORP/jdoe from 192.0.2.7 port 22 ssh2
[authz_core:error] [pid 7] AH01631: user jdoe: authorization failure for "/x":
www.example.com 192.0.2.7 - jdoe [21/Dec/2026:08:12:12 +0100] "GET /x/ HTTP/1.1" 200 196 "-" "curl"
1671700801.123    200 192.0.2.7 TCP_MISS/200 1234 GET http://192.0.2.8/x jdoe HIER_DIRECT/192.0.2.8 text/html
Mon Dec 21 10:00:01 2026 1 192.0.2.7 1234 /srv/x b _ o r jdoe ftp 0 * c
proftpd[1]: host-1 (192.0.2.7[192.0.2.7]) - USER jdoe: Login successful.
pure-ftpd: (jdoe@192.0.2.7) [INFO] jdoe is now logged in
radiusd[1]: (5) Login OK: [jdoe] (from client localhost port 0)
openvpn[1]: TLS: Username/Password authentication succeeded for username 'jdoe'
openvpn[1]: jdoe/192.0.2.7:50000 MULTI_sva: pool returned IPv4=192.0.2.6
xrdp-sesman[1]: [INFO ] ++ created session (access granted): username jdoe, ip 192.0.2.7:50000 - socket: 12
krb5kdc[1](info): AS_REQ (8 etypes {18 17}) 192.0.2.7: NEEDED_PREAUTH: jdoe@CORP.LAB for krbtgt/CORP.LAB@CORP.LAB, x
krb5kdc[1](info): TGS_REQ (4 etypes {18 17}) 192.0.2.7: ISSUE: authtime 1, etypes {rep=18}, jdoe@CORP.LAB for host/x@CORP.LAB
adcli[1]: joining domain corp.lab failed: Couldn't authenticate as: jdoe@CORP.LAB
Default principal: jdoe@CORP.LAB
Default principal: jdoe/admin@CORP.LAB
kadmind[1]: Request: kadm5_init, jdoe/admin@CORP.LAB, success, client=jdoe/admin@CORP.LAB, service=kadmin/admin@CORP.LAB
sshd[1]: Authorized to root, krb5 principal jdoe/root@CORP.LAB (krb5_kuserok)
smbd[1]:   Auth: [SMB2,(null)] user [CORP]\[jdoe] at [Mon, 21 Dec 2026] with [NTLMv2] status [NT_STATUS_OK]
smbd[1]:   check_ntlm_password:  authentication for user [jdoe] -> [jdoe] -> [CORP\jdoe] succeeded
smbd[1]:   jdoe opened file data/x.doc read=Yes write=No (numopen=3)
dovecot: imap(jdoe)<12345><abc>: Logged out in=12 out=345
I [21/Dec/2026:10:00:01 +0100] [Job 12] Queued on "laser7" by "jdoe".
laser7 jdoe 12 [21/Dec/2026:10:00:01 +0100] total 1 - 192.0.2.7 x - -
# User@Host: jdoe[jdoe] @ localhost []  Id:    12
2026-12-22 10:00:03.123 CET shopdb jdoe [1241]ERROR:  deadlock detected
jdoe@host7:/data on /mnt/data type fuse.sshfs (rw,nosuid)
jdoe@files.example.org:/data    100G   12G   88G  12% /mnt/data
sshfs#CORP\\jdoe@host7:/home /mnt/h fuse defaults 0 0
data -fstype=fuse,rw :sshfs\#jdoe@host7\:/data
ExecStart=/usr/bin/sshfs -o reconnect jdoe@host7: /mnt
ExecStart=/usr/bin/curlftpfs -o rw,user=jdoe:x ftp.example.org /mnt
curlftpfs#ftp.example.org /mnt fuse rw,user=jdoe:x,uid=1000 0 0
data -fstype=fuse,rw,user=jdoe:x :curlftpfs\#ftp.example.org
permissions=user:jdoe:;
permissions=user:root:;user:jdoe:;
identity=CORP\\jdoe
user-name=jdoe
  <user username="jdoe" password="x" roles="manager"/>
[4711] 1671700801.1: Getting initial credentials for jdoe\@example.lab@EXAMPLE.LAB
ccms[1]: user jdoe logged in from host-1
C:\Users\jdoe>ssh root@192.0.2.7
PS C:\Users\jdoe\Downloads> dir
x.FileNotFoundException: C:\\Users\\jdoe\\AppData\\Local\\Temp\\x.jar (Access is denied)
file:///c:/users/jdoe/x.html
scp root@192.0.2.7:/x.txz /Users/jdoe/Downloads/
  /Users/jdoe/.ssh/config line 3
jdoe:$6$saltsalt$aB3aB3aB3aB3aB3aB3aB3aB3:19000:0:99999:7:::
jdoe:!$y$j9T$saltsalt$aB3aB3aB3aB3aB3aB3aB3aB3:19000:0:99999:7:::
jdoe:$apr1$saltsalt$aB3aB3aB3aB3aB3aB3aB3a
[mail.example.com]:587 jdoe:secret
db01:5432:shop:jdoe:secret
*:*:*:jdoe:secret
jdoe@web07:~/src main* $ ls
jdoe : EAP "secret"
"jdoe" : EAP "secret"
"jdoe" "SCRAM-SHA-256$4096:aB3aB3aB3aB3aB3a"
jdoe PS 2026-12-22 0 99999 7 -1 (Password set, SHA512 crypt.)
machine db21 login jdoe password x
#4  0x000055 in go (user=0x55d0c0 "jdoe", port=22) at a.c:3
#5  0x000055 in go (user_name=user_name@entry=0x55d0c0 "jdoe", port=22) at a.c:3
user = 0x55d0c0 "jdoe"
{"user":{"name":"jdoe"},"message":"up"}
{"log":"{\\"user\\":{\\"id\\":7,\\"name\\":\\"jdoe\\"}}\\n","stream":"stdout"}
{ "user": { "name": "jdoe" } }
$["username"=>"jdoe", "uid"=>1004]
xrdp-sesman[1]: [INFO ] Terminal Server Users group is disabled, allowing authentication for user jdoe
xrdp-sesman[1]: [INFO ] Starting X server on display 10 for user jdoe on display 10
ansible-user[1]: Invoked with name=jdoe password=NOT_LOGGING_PARAMETER state=present
ansible-ansible.builtin.user[1]: Invoked with state=present name=jdoe password=NOT_LOGGING_PARAMETER
tac_plus[1]: login query for 'jdoe' port ssh from 192.0.2.7 accepted
pam_winbind(sshd:auth)[1951]: user 'CORP+jdoe' granted access
pam_winbind(sshd:auth)[1951]: user 'CORP/jdoe' granted access
  getpwnam corp+jdoe
type=PATH msg=audit(1.1:2): item=0 name="/srv/x" ouid=1001 ogid=100 nametype=NORMAL OUID="jdoe" OGID="users"
type=SYSCALL msg=audit(1.1:3): auid=4294967295 uid=1006 gid=100 euid=1006 key=(null) ARCH=x86_64 AUID="unset" UID="jdoe" GID="users"
type=SYSCALL msg=audit(1.1:3): uid=0 euid=1006 fsuid=0 UID="root" EUID="jdoe" FSUID="root"
type=SYSCALL msg=audit(1.1:3): uid=0 euid=0 fsuid=1006 UID="root" EUID="root" FSUID="jdoe"
type=OBJ_PID msg=audit(1.1:3): opid=7 oauid=1006 ouid=0 ocomm="bash" OAUID="jdoe" OUID="root"
type=USER_MGMT msg=audit(1.1:3): pid=7 uid=0 auid=0 msg='op=changing name id=1006 exe="/usr/sbin/usermod" res=success' UID="root" AUID="root" ID="jdoe"
type=USER_LOGIN msg=audit(1.1:3): pid=7 uid=0 msg='op=login acct="jdoe" exe="/usr/sbin/sshd" res=success'
type=USER_AVC msg=audit(1.1:3): pid=7 uid=0 sauid=1006 hostname=? UID="root" SAUID="jdoe"
2026-12-22 08:31:00|command|jdoe@host-1|'zypper' 'in' 'vim'|
app[1]: tar -czf - /srv | ssh jdoe@web07 "cat > /x"
sending file to jdoe@web07:/data with scp done
0 3 * * * rsync -az /srv/x/ jdoe@web07::module
  ProxyJump jdoe@web07
alias x='ssh jdoe@web07'
0 1 * * * root ssh-copy-id jdoe@web07
AllowUser jdoe
DenyUser jdoe
    Require user @SYSTEM jdoe
//fs/x /mnt cifs credentials=/root/.c,uid=jdoe,vers=3.0 0 0
mount.cifs //fs/x /mnt -o username=CORP/jdoe,rw
//fs/x /mnt cifs user=corp.example.com/jdoe%x,uid=0 0 0
	valid users = CORP+jdoe @"CORP+Domain Users"
	valid users = CORP/jdoe @"CORP/Domain Users"
{"jdoe"=>{"uid"=>"jdoe", "homeDirectory"=>"/srv/x"}}
login as: jdoe
web07 login: jdoe
Using username "jdoe".
jdoe@web07's password:
(jdoe@web07) Password:
jdoe@web07: Permission denied (publickey,password).
debug1: Authenticating to web07:22 as 'jdoe'
debug1: Offering public key: jdoe@pc07 RSA SHA256:x agent
Authenticating with public key "jdoe@pc07" from agent
[sudo] password for jdoe:
[sudo] Passwort für jdoe:
[sudo] Mot de passe de jdoe :
Password for jdoe@CORP.EXAMPLE.COM:
Password for user jdoe:
Password for [CORP\jdoe]:
Enter jdoe's password:
Changing password for jdoe.
Changing password for user jdoe.
uid=1004(jdoe) gid=100(users) groups=100(users)
jdoe is not in the sudoers file.
User jdoe may run the following commands on web07:
Matching Defaults entries for jdoe on web07:
Sorry, user jdoe is not allowed to execute '/bin/ls' as root on web07.
Sorry, user jdoe may not run sudo on web07.
no crontab for jdoe
Name (web07:jdoe):
Name (web07:root): jdoe
331 Password required for jdoe.
230 User jdoe logged in.
"""
LOGIN_LOG_LINES = """\
su: pam_unix(su:auth): authentication failure; logname=jdoe uid=0
type=USER_AUTH acct="jdoe" exe="/usr/sbin/sshd"
sssd_nss: NCE/USER/corp/jdoe
passwd: pam_unix(passwd:chauthtok): new password for [jdoe]
type=USER_MGMT op=add acct="jdoe" exe="/usr/sbin/usermod"
sshd[1]: pam_unix(sshd:account): account jdoe has expired (account expired)
su: pam_unix(su:auth): authentication failure; ruser=jdoe rhost=  user=root
write(4, "user=jdoe\\nLogin: ok\\n", 20)
write(4, "user=jdoe\\n")
app[1]: login ok username=jdoe ip=192.0.2.7
"""


@pytest.mark.parametrize("lines,rules", [(LOGIN_LINES, U._LOGIN_LINES),
                                         (LOGIN_LOG_LINES, U._LOGIN_LOG_LINES)])
def test_every_login_line_teaches_the_login(lines, rules):
    for line in lines.splitlines():
        found = UsernameScrubber.extract_usernames_from_text(line, login_log=rules is not U._LOGIN_LINES)
        assert {UsernameScrubber.account(n) for n in found} == {"jdoe"}, line
    for needs, rx in rules:
        assert any(rx.search(line) for line in lines.splitlines()
                   if any(n in line for n in needs)), rx.pattern


@pytest.mark.parametrize("text", [
    "machine db21.example.org\n  login jdoe\n  password x\n", "machine db21\r\nlogin jdoe\r\npassword x\r\n", "machine db21  login  jdoe  password  x\n",
    '{\n  "user": {\n    "id": 7,\n    "name": "jdoe"\n  },\n  "host": {\n    "name": "db21"\n  }\n}\n'])
def test_a_login_on_a_line_of_its_own(text):
    assert UsernameScrubber.extract_usernames_from_text(as_lines(text)) == ["jdoe"]


@pytest.mark.parametrize("record", ['PATH ouid=1001 ogid=100 nametype=NORMAL\x1dOUID="jdoe" OGID="users"',
                                    'SYSCALL auid=4294967295 uid=1006 gid=100 key=(null)\x1dARCH=x86_64 AUID="unset" UID="jdoe"',
                                    'USER_START uid=1006 res=success\'\x1dUID="jdoe" AUID="unset"'])
def test_the_names_auditd_writes_behind_a_record(record):
    assert UsernameScrubber.extract_usernames_from_text("type=" + record + "\n") == ["jdoe"]


@pytest.mark.parametrize("line", [
    "sshd[1]: Failed password for invalid user jdoe from 192.0.2.7 port 22 ssh2",
    "sshd[1]: Disconnected from invalid user jdoe 192.0.2.7 port 22 [preauth]",
    'op=adding user acct="squid" exe="/usr/sbin/useradd"',
    "session opened for user pcpqa(uid=477) by (uid=0)",
    "pam_sss(sshd:auth): received for user sales1: 10 (User not known)\nuser=sales1",
    "session opened for user CORP\\root by (uid=0)",
    "app[1]: login ok username=HTTP/web07.example.com@EXAMPLE.COM ip=192.0.2.7",
    "smtpd[1]: SASL LOGIN authentication failed: x, sasl_username=sales1@example.net",
    "node.session.auth.username = iqn.1996-04.de.suse:01:1a2b3c",
    '"Destination": "/home/node/.n8n"',
    "# /bin/ps axwwo user,pid,cmd\nUSER PID CMD\nmessage+ 7 /bin/dbus-daemon\n"
    "systemd+ 8 /x/systemd-networkd\nkeadhcp 9 /usr/sbin/keadhcp4",
    "winbindd: logon name: not set",
    "pam_unix(vsftpd:auth): authentication failure; logname= uid=0 tty=ftp ruser=password rhost=192.0.2.9",
    "sshd[1]: Accepted password for iscsi from 192.0.2.7 port 22 ssh2",
    "sshd[1]: Accepted password for jan from 192.0.2.7 port 22 ssh2",
    '192.0.2.7 - backdoor [21/Dec/2026:08:12:12 +0100] "GET /x/ HTTP/1.1" 401 196',
    "software   -rw,soft   nas:/export/software\n", "0 3 * * * rsync -a /srv /mnt\n",
    "krb5kdc[1](info): AS_REQ (8 etypes {18 17}) 192.0.2.7: CLIENT_NOT_FOUND: sales1@CORP.LAB for krbtgt/CORP.LAB@CORP.LAB",
    "Default principal: host/web07.corp.lab@CORP.LAB", "service=kadmin/admin@CORP.LAB for kadmin/web07@CORP.LAB", "Default principal: WEB07$@CORP.LAB",
    "CPU  %USER  %NICE  %SYSTEM\nall  1.00  0.00  2.00\n", "@USER  PID  CMD\n1 sales1 x\n",
    "CHECKING GROUP/USER RIGHTS\n  OK\n", "A+UID PID\nsales1 7\n", "COMMAND PID TASKCMD USER FD\n" + " " * 40 + "a 7 b c d\n",
    "USER ACCOUNTS\n-------------\nEvery account is created here\n", "USER         SID\n---------- ------\nSALES1        123\n",
    "USER  PID COMMAND\nroot    1 init\nzzz ***Tue Dec 22 10:00:31 CET 2026\n",
    "USER  PID COMMAND\nroot    1 init\n2026-12-22 10:05:01 load 2.10, top processes:\n",
    "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\nend of report\n",
    *("2026-12-22T10:00:01 [Times: user=%s sys=0.01]" % n
      for n in ("0.00", "12.75", "1.2.3", "12ms", "0m0.120s", "2026-12-22", "1_000")),
    "pam_unix(sshd:session): session opened for user root(uid=1203411107) by (uid=1203411107)",
    "2026-12-22 10:00:01.123 CET   [1234]LOG:  database system is ready to accept connections",
    "tank/data@snap7:/x", "git@host7:/srv/x", "cc jroe7@host7:/x", "identity=/etc/ssl/x.key", "identity=host/web01", "anonymous-identity=anonymous", "permissions=user:root:;", "--identity=x7ab",
    "2026-12-22 10:00:01.123 CET [unknown] [unknown] [1234]LOG:  connection received: host=192.0.2.7 port=50000",
    '2026-12-22 10:00:01.123 CET shopdb sales1 [1234]FATAL:  password authentication failed for user "sales1"',
    "polkitd[1]: Operator of unix-session:1 (system bus name :1.7, owned by unix-user:1203411107)",
    "kernel: x: started for (uid=1203411107)",
    "ciphers with ssh aes128-gcm@openssh.com,chacha20-poly1305@openssh.com", "ssh root@web07 uptime",
    "tac_plus[1]: login query for 'sales1' port ssh from 192.0.2.7 rejected",
    "ansible-ansible.builtin.package[1]: Invoked with name=vim state=present",
    'type=PATH msg=audit(1.1:2): ouid=477 ogid=477 OUID="pcpqa" OGID="pcpqa"',
    'type=SYSCALL msg=audit(1.1:2): auid=1006 uid=477 euid=477\x1dARCH=x86_64 AUID="unset" UID="pcpqa" EUID="pcpqa"',
    'type=ADD_GROUP msg=audit(1.1:2): uid=0 msg=\'op=add-group id=1002 exe="/x" res=success\' UID="root" ID="erpteam"',
    "//fs/x /mnt cifs uid=1000,gid=100 0 0",
    *("app[1]: login user=%s x=1" % w for w in ("0x0", "0x55d0c0a1b2c0", "anonymous", "unset", "current", "any", "all", "everyone")),
    *('192.0.2.7 - %s [21/Dec/2026:08:12:12 +0100] "GET /x/ HTTP/1.1" 200 196' % w
      for w in ("mirror", "rmt", "kibana", "ops", "webmaster", "reader", "write")),
    # usage texts, samples, other programs and the accounts of a product
    "app[1]:   -u, --user=NAME  run as this user", "app[1]: usage: app [--local-user=<keyid>]", "usage: user=<privileged user name>", "app[1]: user=string", "app[1]: getpwnam failed",
    "containerd[1]: Failed fetch for manifest from registry.example.com", "app[1]: received for user input: x", "app[1]: Session data of user preferences",
    "app[1]: user interface logged in from cache", "#node.session.auth.username_in = username_in",
    '<user username="both" password="x" roles="tomcat,role1"/>', '<user username="role1" password="x" roles="role1"/>',
    "2026-12-22 10:00:01.123 CET susemanager spacewalk [1234]ERROR:  relation x does not exist",
    "polkitd[1]: Operator of unix-session:1 (owned by unix-user:gnome-remote-desktop)",
    # the pages of a web application, a manual, a program built on a Mac, a log level, other accounts
    '192.0.2.7 - - [21/Dec/2026:08:12:12 +0100] "GET /Users/Edit/17 HTTP/1.1" 200 196', "GET /Users/list HTTP/1.1",
    "cd /Users/you/project", "panic: /Users/mac/go/src/x.go:12", "[INFO]:Loading module:nfs4", "[debug]:x sales1:y",
    "sync L 2026-12-22 0 99999 7 -1", "tor LK 2026-12-22 -1 -1 -1 -1", "list NP 12/22/2026 0 99999 7 -1",
    "C:\\Users\\Public\\x", "C:\\Users\\Administrator>dir", "C:\\Users\\All Users\\x", "/Users/runner/work/1/s/x.js", "/Users/Shared/x",
    "GET /scim/v2/Users/jroe7", "//nas01/Users/jroe7/x", "C:\\Users\\<name>\\x", "/Users/username/x", "C:\\Users\\%USERNAME%\\x",
    "su[4]: (to hdbadm) root on none", "su[4]: (to ha1adm) root on none",
    # what else ends in a login or asks for a password
    "Last login: Never", "SSH login: disabled", "Allow login: true", "Password for wallet:", "Enter password for keyring:",
    "Enter your password:", "Changing password for root.", "[sudo] password for root:",
    "uid=477(pcpqa) gid=477(pcpqa) groups=477(pcpqa)", "root@web07's password:", "git@host7: Permission denied (publickey).",
])
def test_scanners_and_daemons_teach_nothing(line):
    assert UsernameScrubber.extract_usernames_from_text(line) == []


def test_a_local_account_is_one_sssd_does_not_know():
    text = ("pam_sss(sshd:auth): received for user jdoe: 10 (User not known)\n"
            "sshd[1]: Accepted password for jdoe from 192.0.2.7 port 22 ssh2\n")
    assert UsernameScrubber.extract_usernames_from_text(text) == ["jdoe"]


@pytest.mark.parametrize("text", [
    "      SESSION  UID USER SEAT  LEADER CLASS TTY   IDLE SINCE\n      4 1005 jdoe seat0 2101 user pts/0 no -\n",
    "USER       PID %CPU %MEM COMMAND\nroot 1 0.0 0.1 /sbin/init\njdoe 7 0.0 0.1 -bash\n\nps 1 x\n",
    "  PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND\n"
    "    1 root      20   0  225432  10232   8192 S 0.000 0.010   0:01.00 systemd\n"
    " 1234 jdoe      20   0  123456   1234   1234 S 0.000 0.010   0:00.01 bash\n",
    "UID          PID    PPID  C STIME TTY          TIME CMD\nroot           1       0  0 10:00 ?        00:00:01 /sbin/init\n"
    "jdoe          10       1  0 10:00 pts/0    00:00:00 -bash\n",
    "# /etc/crontab\n7 2 * * 1-5 jdoe /usr/bin/x\n", "# /etc/cron.d/x\nMAILTO=root\n@daily jdoe /usr/bin/x\n",
    # loginctl of SLES 12
    "       UID USER            \n      1000 jdoe            \n\n1 users listed.\n",
    "   SESSION        UID USER             SEAT            \n        12       1000 jdoe             seat0\n",
    "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n"
    "jdoe     pts/0    192.0.2.7        10:00    1.00s  0.02s  0.00s -bash\n",
    "USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU  WHAT\n"
    "jdoe              192.0.2.7        10:00    1:00m  0.00s  0.03s sshd: x [priv]\n",
])
def test_a_table_with_a_column_of_logins(text):
    assert UsernameScrubber.extract_usernames_from_text(text, login_log=False) == ["jdoe"]


def test_a_table_right_behind_another_is_read_once():
    table = "USER       PID CMD\njdoe         7 -bash\n"
    assert U._listed_users(table * 3 + "  PID USER CMD\n    7 jdoe -bash\n") == ["jdoe"] * 4


def test_a_dotless_i_is_no_other_letter():
    out = UsernameScrubber({"ay\u015fe y\u0131lmaz": "user1"}).scrub("Ay\u015fe Y\u0131lmaz, AY\u015eE YILMAZ")
    assert out == "user1, user1"


def test_an_apostrophe_belongs_to_the_login():
    found = UsernameScrubber.extract_usernames_from_text(
        "sshd[1]: Accepted password for CORP\\o'brien from 192.0.2.7 port 22 ssh2\n"
        "sshd[1]: pam_unix(sshd:session): session closed for user d'arcy\n"
        "sshd[1]: Accepted password for CORP\\-x from 192.0.2.7 port 22 ssh2\n")
    assert sorted(found) == ["CORP\\o'brien", "d'arcy"]
    assert UsernameScrubber({"o'brien": "user1"}).scrub("CORP\\O'Brien o'brien's") == "CORP\\user1 user1's"


def test_user_equals_is_read_in_a_login_log_only():
    assert UsernameScrubber.extract_usernames_from_text("user=jdoe") == ["jdoe"]
    assert UsernameScrubber.extract_usernames_from_text("user=jdoe", login_log=False) == []


def _learn(tmp_path, **files):
    paths = []
    for name, text in files.items():
        paths.append(tmp_path / (name.replace("_", "-") + ".txt"))
        paths[-1].write_text(text)
    return extract_usernames([str(p) for p in paths], [], {})


def test_the_forms_of_one_account_share_a_pseudonym(tmp_path):
    users = _learn(tmp_path, messages="sudo:  CORP\\jdoesmith : TTY=pts/0\n",
                   basic_health_check="# /bin/ps axwwo user,pid,cmd\nUSER PID CMD\n"
                   "jdoesmi+ 12 -bash\nCORP\\jd+ 13 -bash\nsvcback+ 14 /opt/run\n")
    out = UsernameScrubber(users).scrub(
        "CORP\\jdoesmith jdoesmith jdoesmi+ CORP\\jd+ svcback+ /home/CORP/jdoesmith")
    assert out == "user1 user1 user1 user1 user2 /home/CORP/user1"


def test_a_home_directory_is_replaced_in_the_path_only(tmp_path):
    users = _learn(tmp_path, fs="nfs1:/home/finance on /home/finance type nfs4\n/home/jdoe/.ssh\n"
                   "/home/lost+found\n/home/a-b\n")
    out = UsernameScrubber(users).scrub(
        "/home/finance home-finance.mount home-a\\x2db.mount the finance team; jdoe /home/lost+found")
    assert out == "/home/user2 home-user2.mount home-user3.mount the finance team; user1 /home/lost+found"


def test_a_home_below_a_domain_teaches_the_account(tmp_path):
    users = _learn(tmp_path, samba="# /etc/krb5.conf\nidmap config CORP : backend = rid\n",
                   fs="/home/CORP/jdoe/x\n/home/users/finance\n/home/john.doe/Documents\n")
    out = UsernameScrubber(users).scrub("/home/CORP/jdoe jdoe /home/users/finance /home/john.doe/Documents")
    assert out == "/home/CORP/user1 user1 /home/users/user2 /home/user3/Documents"


@pytest.mark.parametrize("domain", ["corp.example.com", "example.lan"])
def test_a_home_below_a_domain_that_is_replaced_before_it(tmp_path, domain):
    """Of a web hoster it may be /home/example.com/htdocs, so the name goes in the path alone."""
    users = _learn(tmp_path, fs=f"/home/{domain}/jdoe/bin\nHOME=/home/{domain}/x-roe\n")
    scrub = UsernameScrubber(users).scrub
    for path in (f"/home/{domain}/", "/home/sub_0.dom1.aaa/"):
        assert "jdoe" not in scrub(path + "jdoe/bin") and "roe" not in scrub(f"HOME={path}x-roe")
    assert scrub("/home/sub_0.dom1.aaa/jdoesmith jdoe") == "/home/sub_0.dom1.aaa/jdoesmith jdoe"


def test_a_login_with_two_slashes_is_no_home_below_a_domain(tmp_path):
    row = "dept/team/jdoe5:x:1001:100:Jane Roe:/srv/x:/bin/bash\n"
    out = UsernameScrubber(_learn(tmp_path, passwd="# /usr/bin/getent passwd\n" + row)).scrub(row)
    assert "jdoe5" not in out and "Roe" not in out
    # and an older mapping may hold another form of a home
    assert UsernameScrubber({"home/a.b/x7": "user2", "jdoe5": "user1"}).scrub("jdoe5") == "user1"


def test_a_folder_in_a_home_is_no_login(tmp_path):
    users = _learn(tmp_path, fs="/home/BACKUP/daily/x.tar\n/home/SAP/export/DATA\n")
    out = UsernameScrubber(users).scrub("/home/BACKUP/daily/x.tar run-parts /etc/cron.daily export PATH")
    assert out == "/home/user1/user2/x.tar run-parts /etc/cron.daily export PATH"


def test_a_number_a_home_directory_took_is_not_handed_out_again():
    saved = {"user": {"home/ckent": "home/user1"}}
    users = extract_usernames([], ["bwayne", "ckent"], saved)
    assert users["bwayne"] == "user2" and users["ckent"] == "user1"


def test_a_name_with_an_accent_is_searched_in_the_lowercase_copy():
    names = {"m\u00fcller": "user1", "\u010dapek": "user2", "jdoe": "user3"}
    s = UsernameScrubber(names)
    assert s._names._low
    assert s.scrub("M\u00dcLLER \u010capek m\u00fcllers /srv/JDOE") == "user1 user2 m\u00fcllers /srv/user3"
    # the copy says of every character what `re` says of it
    latin = "".join(map(chr, range(0xC0, 0x130)))
    every = [chr(c) for c in range(sys.maxunicode + 1) if not 0xD800 <= c < 0xE000]
    rx = re.compile("[%s]" % latin, re.I)
    assert [c for c in every if rx.match(c)] == [c for c in every if (fold(c) or c) in latin.lower()]


SAMBA = """# /usr/bin/testparm -sv
WARNING: The "syslog" option is deprecated
\tadmin users = cwhite, +staff

# /usr/bin/pdbedit -L
WARNING: The "syslog" option is deprecated
jdoe:1003:Jane Doe
ws0017$:1004:WS0017$
sql:1005:Package Sql
bgreen:4294967295:Müller-Green, Béla

# /usr/bin/wbinfo -u
Error looking up domain users
CORP\\ebrown
CORP\\sql
CORP\\krbtgt
CORP+fgray
hblack
guest

# /usr/bin/wbinfo -g
domain users
"""


def test_the_account_lists_of_samba_are_learned(tmp_path):
    users = _learn(tmp_path, samba=SAMBA, rpm="sql-tools 1.2\n",
                   modules="author: Jane Doe <x>\ndescription: package driver\n")
    assert set(users) == {"cwhite", "jdoe", "Jane Doe", "ws0017", "bgreen", "Müller-Green, Béla",
                          "CORP\\ebrown", "ebrown", "CORP\\sql", "CORP\\fgray", "fgray", "hblack"}
    out = UsernameScrubber(users).scrub("jane doe, /srv/JDOE CORP\\ebrown; the sql of CORP\\Sql Müller-Green, BÉLA")
    assert out == "{}, /srv/{} {}; the sql of {} {}".format(
        *(users[n] for n in ("Jane Doe", "jdoe", "ebrown", "CORP\\sql", "Müller-Green, Béla")))


@pytest.mark.parametrize("place", [
    "/var/spool/cron/tabs/", "/var/spool/mail/", "/var/lib/AccountsService/users/", "/var/lib/systemd/linger/",
    "/var/lib/sudo/lectured/", "/run/sudo/ts/", "/run/faillock/"])
def test_the_file_of_an_account_teaches_the_login(tmp_path, place):
    files = "".join(place + n + "\n" for n in ("jdoe", "postfix", "man", "cacti", "x/y", "CORP\\ebrown"))
    files += "-rw------- 1 x x 0 " + place + "j.roe\n/var/lib/sudo/lectured/1203411107\n# /var/spool/cron/tabs/cacti\n"
    assert set(_learn(tmp_path, fs_files=files, rpm="cacti   SUSE Linux Enterprise 15   1.2\n")) \
        == {"jdoe", "j.roe", "CORP\\ebrown", "ebrown"}


PASSWD = """\
root:x:0:0:root:/root:/bin/bash
ha1adm:x:1001:79:SAP System Administrator:/home/ha1adm:/bin/csh
jdoesmith:x:1002:100:Jane Doesmith,Room 12,555-0100:/home/jdoesmith:/bin/bash
CORP\\arosenberg:*:1838400001:70001:Rosenberg:/home/CORP/arosenberg:/bin/bash
qauser:x:1003:100:Backup User:/home/qauser:/bin/bash
svcback:x:1004:100:,,,:/home/svcback:/bin/bash
kbauer:x:501:100:Kim Bauer:/home/kbauer:/bin/bash
appd:x:501:100:App Daemon:/var/lib/appd:/bin/false
nobody:x:65534:65533:nobody:/var/lib/nobody:/bin/bash
"""


def test_the_full_name_and_the_phone_of_an_account():
    found = UsernameScrubber.extract_usernames_from_text(PASSWD, login_log=False)
    assert {n for n in found if not n.startswith("home/")} == {
        "jdoesmith", "Jane Doesmith", "CORP\\arosenberg", "qauser", "svcback", "kbauer", "Kim Bauer"}
    scrub = UsernameScrubber({"jdoesmith": "user1", "Jane Doesmith": "user2", "CORP\\arosenberg": "user3",
                              "arosenberg": "user3", "qauser": "user4", "svcback": "user5"}).scrub
    assert scrub(PASSWD).splitlines() == [
        PASSWD.splitlines()[0], PASSWD.splitlines()[1],
        "user1:x:1002:100:user1:/home/user1:/bin/bash",
        "user3:*:1838400001:70001:user3:/home/CORP/user3:/bin/bash",
        "user4:x:1003:100:user4:/home/user4:/bin/bash", "user5:x:1004:100:,,,:/home/user5:/bin/bash",
        *PASSWD.splitlines()[-3:]]
    assert scrub("From: Jane Doesmith <x>") == "From: user2 <x>"
    # jdoesmith@corp.example.com, which is an address
    row = "%s:*:1203471:1203400:%s:/home/x:/bin/bash\n"
    ours = "email_1@scrubbed.local"
    assert scrub(row % (ours, "Doesmith, Jane,Room 4711,555-0100")) == row % (ours, ours)
    assert scrub(row % (ours, "")) == row % (ours, "") and scrub(row % ("jroe", "Roe, Jo")) == row % ("jroe", "Roe, Jo")


@pytest.mark.parametrize("row", [
    "qx4adm:x:1001:79:SAP System Administrator:/home/qx4adm:/bin/csh", "ora7x:x:1001:79:Oracle Database Owner:/home/ora7x:/bin/csh"])
def test_the_account_of_a_product_belongs_to_no_person(row):
    login = row.split(":")[0]
    assert {n.replace("home/", "") for n in UsernameScrubber.extract_usernames_from_text(row + "\n", login_log=False)} == {login}


def test_the_group_of_an_account_is_no_login():
    """HOST:*:DATABASE:LOGIN:PASSWORD has the form of a row of getent."""
    found = UsernameScrubber.extract_usernames_from_text(
        "jdoesmith:*:1203411107:1203400513:Jane Doesmith:/home/jdoesmith:/bin/bash\ndomain users:*:1203400513:\n", login_log=False)
    assert found == ["jdoesmith", "Jane Doesmith", "home/jdoesmith"]


@pytest.mark.parametrize("lead", ["", "/etc/passwd:", "etc/passwd-12-", "passwd:3:", "    12\t", "+", "< ", "> > ", "  ", "      1 ",
                                  "2026-12-22T10:00:01.123456789Z stdout F ", "Dec 22 10:00:01 web07 app[7]: "])
def test_a_row_of_passwd_behind_the_file_name_of_grep(lead):
    row = lead + "jdoesmith:x:1002:100:Jane Doesmith,Room 12,555-0100:/home/jdoesmith:/bin/bash\n"
    found = UsernameScrubber.extract_usernames_from_text("up\n" + row, login_log=False)
    assert {n for n in found if not n.startswith("home/")} == {"jdoesmith", "Jane Doesmith"}
    scrub = UsernameScrubber({"jdoesmith": "user1", "Jane Doesmith": "user2"}).scrub
    assert scrub("up\n" + row) == "up\n" + lead + "user1:x:1002:100:user1:/home/user1:/bin/bash\n"


def test_a_login_ipcs_cut_to_its_column():
    row = "\n0x00000000 3          %-10.10s 600        524288     2          dest\n"
    scrub = UsernameScrubber({"max.mustermann": "user1", "home/anna.rosenbaum": "home/user2"}).scrub
    assert scrub(row % "max.mustermann") == row.replace("%-10.10s", "user1")
    assert scrub("max.muster " + row % "anna.rosenbaum") == "max.muster " + row % "anna.rosenbaum"


def test_the_name_in_front_of_an_address():
    text = ("to=<jane.roe@corp.example.net> cc=anna-lena.m.doe2@corp.example.org j.roe%40corp.example.net\n"
            # nobody, a word, SUSE's own, a message and a unit
            "info@corp.example.net mueller@corp.example.net user.name@corp.example.net mail.admin@corp.example.net kai.roe@suse.de\n"
            "message-id=<12.5.JavaMail.root@corp.example.net> org.x@corp.service\n")
    found = Names([("mail.txt", text)])
    assert [*found.mailboxes] == ["jane.roe", "anna-lena.m.doe2", "j.roe"] and not found.users
    assert "jane.roe" in extract_usernames([], [], {}, found)
    assert not extract_usernames([], [], {}, found, ScrubConfig(obfuscate_email=False))


def test_a_long_heading_takes_linear_time():
    start = time.process_time()
    assert U._listed_users("USER PID " * 8000 + "\njdoe 7 -bash\n") == ["jdoe"]
    assert time.process_time() - start < 2


@pytest.mark.parametrize("unit, end", [(": authentication failure; ", ""), ("unmapped user [", ""), ("@", " CLIENT_NOT_FOUND: a")])
def test_what_was_tried_in_a_long_line_takes_linear_time(unit, end):
    line = end + unit * (300_000 // len(unit))
    start = time.process_time()
    assert UsernameScrubber({"jdoe": "user1"}).scrub(line) == line
    assert time.process_time() - start < 2


@pytest.mark.parametrize("login", ["u00123", "471100", "0815abc", "svc_app", "4711-x"])
def test_a_login_with_digits(login):
    for line in ("user=%s", "x filter (&(uid=%s)(objectclass=posixAccount))"):
        assert UsernameScrubber.extract_usernames_from_text(line % login) == [login]


def test_a_login_that_is_a_personnel_number():
    text = ("sshd[1]: Accepted password for 10023456 from 192.0.2.7 port 1 ssh2\n"
            "pam_unix(sshd:session): session opened for user 1000 by (uid=0)\n")
    assert UsernameScrubber.extract_usernames_from_text(text) == ["10023456"]
    ps = "USER         PID %CPU COMMAND\n100999       711  0.0 /usr/bin/app\njdoesmith    712  0.0 bash\n"
    assert UsernameScrubber.extract_usernames_from_text(ps) == ["jdoesmith"]


@pytest.mark.parametrize("line", [
    "sshd[1]: Invalid user %s from 192.0.2.7 port 1", "sshd[1]: Failed password for invalid user %s from 192.0.2.7 port 1 ssh2",
    "sshd[1]: Connection closed by invalid user %s 192.0.2.7 port 1 [preauth]", "sshd[1]: input_userauth_request: invalid user %s [preauth]",
    "pam_sss(sshd:auth): received for user %s: 10 (User not known to the underlying authentication module)",
    "pam_sss(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.0.2.7 user=%s",
    "SASL LOGIN authentication failed: UGFzc3dvcmQ6, sasl_username=%s",
    '192.0.2.7 - %s [21/Dec/2026:08:12:12 +0100] "GET /x/ HTTP/1.1" 401 196',
    'www.example.com 192.0.2.7 - %s [21/Dec/2026:08:12:12 +0100] "GET /x/ HTTP/1.1" 401 196 "-" "curl"',
    "[auth_basic:error] [pid 7] AH01618: user %s not found: /x",
    "[authnz_ldap:info] [pid 7] AH01695: auth_ldap authenticate: user %s authentication failed; URI / [LDAP: ldap_simple_bind() failed]",
    r"check_ntlm_password:  Checking password for unmapped user [CORP]\[%s]@[PC7] with the new password interface",
    "krb5kdc[1](info): AS_REQ (1 etypes {18}) 192.0.2.7: CLIENT_NOT_FOUND: %s@CORP.LAB for krbtgt/CORP.LAB@CORP.LAB, x",
    "id: '%s': no such user", "id: \u2018%s\u2019: no such user", "su: user %s does not exist", "usermod: user '%s' does not exist",
    "sudo: unknown user: %s", "passwd: Unknown user name '%s'.", "chown: invalid user: '%s'", "chown: invalid user: '%s:users'",
])
def test_a_name_someone_only_tried(line):
    """It teaches nothing, but it may be a person's, or a password typed too early."""
    for scrub in (UsernameScrubber({}).scrub, UsernameScrubber({"kbauer": "user1"}).scrub):
        for tried in ("mmuster", "Tr0ub4dorQ8z", "max.muster", "jdoe@corp.example.net", "1234-5678!"):
            assert scrub(line % tried) == line % "user0" == scrub(line % "user0")
        for word in ("admin", "root", "oracle", "user7"):
            assert scrub(line % word) == line % word
    assert scrub(line % "kbauer") == line % "user1"


@pytest.mark.parametrize("line", [
    'raise Exception("unknown user: {}".format(user))', "useradd: invalid user name 'John.Doe'", "chown: invalid user: 'x:y'", "sshd[1]: Invalid user  from 192.0.2.7 port 1",
])
def test_no_name_is_tried_here(line):
    assert UsernameScrubber({}).scrub(line) == line


def test_a_given_login_that_is_an_everyday_word_is_refused_aloud(caplog):
    with caplog.at_level('WARNING'):
        assert list(extract_usernames([], ['admin', 'jdoe'], {})) == ['jdoe']
    assert '--username admin' in caplog.text and '--keywords' in caplog.text and 'jdoe' not in caplog.text
