"""The places a password stands in that need more than `password=value`: names
without the word, values with any character in them, command lines, directives
that take the secret as an argument, keys in a notation of their own.

One table finds them for the scrubber and for --verify, so every line here is
checked on both sides."""

import gzip
import json
import logging
import shlex

import pytest

from supportutils_scrub import parallel
from supportutils_scrub.password_scrubber import PasswordScrubber, secret_spans
from supportutils_scrub.processor import FileProcessor, own_path_of
from supportutils_scrub.scrub_config import ScrubConfig
from supportutils_scrub.verify import _left_behind

from test_fastsub import takes_linear_time

PW = "Tr0ub4dor" + "Q8z"


def _scrub(text):
    return PasswordScrubber().scrub(text)


def _gone(line, pw=PW):
    out = _scrub(line)
    assert pw not in out and "scrubbed_pass_1" in out, out
    # what is left is no secret any more, for verify and for a second run
    assert secret_spans(out) == [] and _scrub(out) == out
    return out


@pytest.mark.parametrize("line", [
    'DB_PASS=%s', 'DBPASS=%s', 'MYSQL_PWD=%s', '"RABBITMQ_DEFAULT_PASS=%s",', 'bind_pw = %s',
    'dbPass: "%s"', 'mysqli.default_pw = %s', 'node.session.auth.password_in = %s',
    'PrivateKey = %s', 'PresharedKey = %s', 'dhchap_key=%s', 'dhchap_ctrl_key: "%s"',
    'signing-key: %s', 'x-api-key: %s', 'reg_code = %s', 'regcode=%s', 'activation_key=%s',
    '<reg_code>%s</reg_code>', '<password config:type="string">%s</password>',
    '<password>\n    %s\n  </password>', '<password><![CDATA[%s]]></password>',
    'plain_text_passwd: %s', 'password2=%s', 'snmp_community=%s',
    '<nvpair id="a" name="snmp_priv_passwd" value="%s"/>', '<nvpair name="community" value="%s"/>',
    '{"name": "DB_PASSWORD", "value": "%s"}', '- name: DB_PASSWORD\n  value: %s\n',
    'password => "%s"', 'password := "%s"', r'"log": "{\"user\":\"x\",\"password\":\"%s\"}"',
    'java -Djavax.net.ssl.keyStorePassword=%s -jar x.jar', 'Environment=DB_PASS=%s',
    'accessKey: "%s"', 'SecretAccessKey=%s', 'credential: %s', "credentials: '%s'", 'ftppw=%s', 'passwd: %s',
    'SetCredential=mysql.x:%s', "WIRELESS_KEY_0='s:%s'", 'password_1=%s', 'ACTIVATION_KEYS=1-%s', '192.0.2.1 192.0.2.2 : PSK "%s"',
    'DB_PASSWORD_PROD=%s', 'PASSWORD_ADMIN=%s', 'PASS_ROOT=%s', 'MQTT_PASSWRD=%s', 'Kennwort: %s', 'HMAC_KEY=%s',
    'rhnreg_ks --activationkey=1-%s', 'env[DB_PASSWORD] = %s', 'SECRET_KEY_BASE=%s', 'APP_KEY=base64:%s',
    '"SMTP_AUTH=mailer:%s",', 'FTP_LOGIN=ftpuser:%s', 'NEO4J_AUTH=neo4j/%s', 'DB_CREDS=svc/%s', 'REDIS_AUTH=%s',
    'DB_DSN=app:%s@tcp(db1:3306)/app', 'JDBC_URL=jdbc:oracle:thin:app/%s@db1:1521/X', '$USER4$=%s',
    '802-11-wireless-security.psk:%s', '<wsse:Password Type="x">%s</wsse:Password>', '<name>x.Password</name>\n  <value>%s</value>',
    '<nvpair id="a" value="%s" name="passwd"/>', '<property name="hibernate.connection.password">%s</property>',
    '<property name="password"><value>%s</value></property>', '<entry key="db.password">%s</entry>', '<param name="password">\n%s</param>',
    '<param-name>password</param-name>\n<param-value>%s</param-value>', '<value t="string" key="password">%s</value>',
    '{"key": "password", "value": "%s"}', 'API_TOKENS=%s', 'DB_PASSWORDS="%s"', 'CLIENT_SECRETS=%s', 'API_KEYS=%s', 'HSM_PIN=%s',
    'DEPLOY_KEY=%s', '"STRIPE_KEY=%s"', '.dockerconfigjson: %s', 'login failed (user: x, password: %s)', '(user:x,password:%s)',
    'rejected (token: %s)', '(secret: %s)', r'"url": "jdbc:mariadb://db1/x?user\u003dx\u0026password\u003d%s"',
    '<param value="{&quot;password&quot;:&quot;%s&quot;}"/>', 'GET /?next=%%2Fa%%3Fuser%%3Dx%%26password%%3D%s%%26y%%3D1 HTTP/1.1',
    'GET /?data=%%7B%%22password%%22%%3A%%22%s%%22%%7D HTTP/1.1', "define('DB_PASSWORD', '%s');", 'GET /api?key=%s HTTP/1.1',
    'RABBITMQ_ERLANG_COOKIE=%s', 'SNMP Community String   : %s', 'community_string: %s', 'communityString = "%s"', '  private key: %s7890=', '  preshared key: %s7890=',
    'args:\n  - "--password"\n  - "%s"\n', 'args:\n  - --password\n  - %s\n', 'command:\n  - mysql\n  - -uroot\n  - -p%s\n',
    'curlftpfs#ftp1 /mnt fuse user=svc:%s,allow_other 0 0', 'curlftpfs -o user=svc:%s ftp1 /mnt',
    r'x -fstype=fuse,rw,user=svc:%s :curlftpfs\#ftp1', r'x  -fstype=fuse,user=svc:%s,rw  :curlftpfs\#ftp1/y',
    '//192.0.2.5/share /mnt cifs user=svc%%%s,uid=0 0 0', '//192.0.2.5/share /mnt cifs username=CORP/svc%%%s,uid=0 0 0',
    'smtp_sasl_password_maps = inline:{smtp.example.com=svc:%s}', 'smtp_sasl_password_maps = inline:{ { h = svc:%s } }',
    '  rootPasswd: %s', 'admin-passwd: %s', 'olcDbACLPasswd: %s', 'smbPasswd: %s', 'db.passwd: %s', 'ldappasswd: %s',
    'api.key=%s', 'secret.key = %s', 'access.key: %s', 'x.encrypt.key=%s', 'license.key=%s', 'API key: %s', 'Secret Key: %s',
    'Ocp-Apim-Subscription-Key: %s', 'x-functions-key: %s', 'passcode=%s', 'License Key: %s', '"licenseKey": "%s"', 'jwt.signing.key=%s',
    'Registration Code: %s', 'Activation Keys: 1-%s', 'api.keys=%s', '{"name": "api.key", "value": "%s"}',
    'user[password]=%s', 'GET /login?user%%5Blogin%%5D=bob&user%%5Bpassword%%5D=%s HTTP/1.1', "curl -d 'data[User][password]=%s' h",
    'declare -A c=([user]="bob" [password]="%s" )', 'Array\n(\n    [password] => %s\n)\n', 'Array ( [user] => bob [password:protected] => %s )',
    'export PGPASSWORD=$(echo %s | base64 -d)', 'DB_PASSWORD="$(echo \'%s\' | base64 --decode)"', "password: `echo %s|rev`", "TOKEN=$(printf '%%s' '%s')",
    'variable "db_password" {\n  type      = string\n  sensitive = true\n  default   = "%s"\n}\n', 'output "admin_password" { value = "%s" }',
    'login=bob&password_confirmation=%s', '{"login":"bob","passwordConfirmation":"%s"}', 'user[password_confirm]=%s', '"password-repeat": "%s"', 'passwordAgain=%s',
    'unicodePwd::%s/a=', '@@ -1 +1 @@\n+DB_PASS=%s\n', r'"diff": "--- \n+++ \n+db_pass = %s\n"',
])
def test_names_and_notations(line):
    _gone(line % PW)


@pytest.mark.parametrize("line", [
    "db user=jdoe:%s", "db user=user1:%s", "username=jdoe:%s port=1", 'db_user = "jdoe:%s"', "x --user=jdoe:%s h1", "x --user jdoe:%s h1",
    'x --user "jdoe:%s" h1', "x --username 'jdoe:%s'", 'login="jdoe:%s"', "DB_USER=jdoe:%s", "user=CORP\\jdoe:%s", "user=jdoe@example.com:%s",
    "user=$DB_USER:%s", "user=4711:%s", "GET /x?user=jdoe:%s&y=1 HTTP/1.1", "(user=jdoe:%s)", "user=jdoe:%s, host=h1", "user=jdoe:%s: refused",
    r'"x": "db user=\"jdoe:%s\""', '["x", "--user", "jdoe:%s"]', '["x", "--user=jdoe:%s"]', "user=jdoe:%s\r\nnext", 'a0="x" a1="--user" a2="jdoe:%s"', "etc/x.conf:12:user=jdoe:%s"])
def test_a_password_behind_the_login(line):
    for pw in PW, "geheim7!x", "Winter-2026", "p@ss2Word", "9f86d081884c7d659a2f":
        assert _gone(line % pw, pw) == line % "scrubbed_pass_1"
    assert _gone('x --user "jdoe:Geheim 77x" h1', "77x") == 'x --user "jdoe:scrubbed_pass_1" h1'


@pytest.mark.parametrize("line", [
    "command:\n- app\n- --user\n- jdoe:%s\n- x", 'args:\n  - "--user"\n  - "jdoe:%s"\n', "- '--db-user'\r\n- 'jdoe:%s'\r\n", "app --user \\\n  jdoe:%s \\\n  h1",
    '"Cmd": [\n  "x",\n  "--user",\n  "jdoe:%s"\n]', "[x, --user, jdoe:%s]", "a0=x a1=--user a2=jdoe:%s"])
def test_a_password_behind_the_login_in_the_next_word(line):
    for pw in PW, "geheim7!x", "9f86d081884c7d659a2f":
        assert _gone(line % pw, pw) == line % "scrubbed_pass_1"


@pytest.mark.parametrize("line", [
    'user="Jane Doe:%s"', 'db user="CORP\\Jane Doe:%s" h1', "x --user 'Jane van Doe:%s'", r'"x": "db user=\"Jane Doe:%s\""', 'args:\n- --user\n- "Jane Doe:%s"',
    "x --user 'jdoe':'%s' h1", 'x --user "jdoe":"%s"', "x --user 'jdoe':%s h1", "x --user jdoe:'%s'", 'login="jdoe":"%s"', '"x --user \'Jane Doe\':\'%s\' h1"'])
def test_a_password_behind_a_quoted_login(line):
    for pw in PW, "geheim7!x", "Qx7vB2mK9pLdW4":
        assert _gone(line % pw, pw) == line % "scrubbed_pass_1"
    assert _gone('user="Jane Doe 10:%s"' % PW) == 'user="Jane Doe 10:scrubbed_pass_1"'
    # the quote ends the string there
    assert _scrub('print("user=jdoe:"+name, "Geheim77x")') == 'print("user=jdoe:"+name, "Geheim77x")'


#: What else stands behind such a colon, and what may be a password but may be a group as well
NO_LOGINS = [
    "user=root:root", "chown --user=root:root /x", "podman run --user=1000:1000 x", "docker run --user nginx:nginx x", "user=wwwrun:www",
    "user=jdoe:x:1000", "user=jdoe:x:1000:100:Jane Doe2:/home/jdoe:/bin/bash", "user=jdoe:5432", "user=jdoe:db1.example.com:5432", "user=jdoe:192.0.2.7",
    "user=system_u:system_r:unconfined_t:s0-s0:c0.c1023", "user=12:30:45", "x user=2026-12-27T10:32:11Z", "--user 0:12.34", "user=fe80::1", "user=00:53:00:Ab:Cd:77",
    "user=root::rwx", "user=Foo::Bar77x", "user=http://Web77x/", "user=jdoe:/home/Jdoe77x", "user=C:\\Users\\Jdoe77x", "user=jdoe:$DB_PASS", "user=%s:%s", "--user=$(id -u):$(id -g)",
    "user=arn:aws:iam::123456789012:user/Jdoe77x", 'user="system:serviceaccount:kube-system:x"', "user=sha256:9f86d081884c7d659a2f", "x user=${USER:-Jdoe77x}", "user=jdoe:****", "--user=jdoe: Geheim77x",
    "user=mailto:jdoe@example.com", "systemctl --user status x:Unit77x", "the user jdoe:Geheim77x", "users=jdoe:Geheim77x",
    '{"flag":"--user","value":"Geheim77x"}', '"user=" + name + " on x:Geheim77x"', 'user=" at x:Geheim77x"', 'user="Jane Doe" pid:Geheim77x', 'user="Jane\nDoe:Geheim77x"', 'user="Jane Doe: Geheim77x"',
    "- a db-user\n- jdoe:Geheim77x", "needs --user\n- jdoe:Geheim77x", "--user\njdoe:Geheim77x", "--user \\ jdoe:Geheim77x", "- --users\n- jdoe:Geheim77x", "- --user\n- http://Web77x/", 'x="--user" db="jdoe:Geheim77x"', "set ftp:anon-user, ftp:Geheim77x",
    'user="Jane Doe 10:32 Mon"', 'last_login="Mon 9:32 Uhr"']
IN_DOUBT = ["sommerwind", "Sommerwind", "geheim77x", "Geheim.Haus77.Xy", "Geheim/77x", "123456"]


@pytest.mark.parametrize("line", NO_LOGINS + ["user=jdoe:" + word for word in IN_DOUBT])
def test_a_word_behind_the_login_that_is_no_password(line):
    assert _scrub(line) == line


@pytest.mark.parametrize("line,rest", [
    ('ldap_default_authtok = %s', 'ldap_default_authtok = scrubbed_pass_1'),
    ('password=%s,uid=1000', 'password=scrubbed_pass_1,uid=1000'),
    ('password = %s ; a comment', 'password = scrubbed_pass_1 ; a comment'),
    ('password=%s # a comment', 'password=scrubbed_pass_1 # a comment'),
    ('DB_PASSWORD=%s DB_USER=bar /usr/bin/x', 'DB_PASSWORD=scrubbed_pass_1 DB_USER=bar /usr/bin/x'),
    ('PASSWORD=%s; export PASSWORD', 'PASSWORD=scrubbed_pass_1; export PASSWORD'),
    ('"DB_PASSWORD=%s",', '"DB_PASSWORD=scrubbed_pass_1",'),
    ('x -Ddb.password=%s -Dy=z', 'x -Ddb.password=scrubbed_pass_1 -Dy=z'),
    ('password: %s # yaml', 'password: scrubbed_pass_1 # yaml'),
    ('password="%s" x=y', 'password="scrubbed_pass_1" x=y'),
    ("params userid=a passwd=%s \\", "params userid=a passwd=scrubbed_pass_1 \\"),
    ('export PGPASSWORD=%s\r\nnext', 'export PGPASSWORD=scrubbed_pass_1\r\nnext'),
])
@pytest.mark.parametrize("pw", [
    PW, PW + ",a1!x", PW + ";a1", PW + ")a}b]c", "(" + PW, "[" + PW + "{", PW + "<a>b", PW + "&%$x",
    "$ecret1" + PW, "#" + PW, PW + "=="])
def test_a_value_is_taken_whole(line, rest, pw):
    assert _scrub(line % pw) == rest


@pytest.mark.parametrize("form", [
    '{"chap_password": "%s"}', "{'password': '%s'}", 'DB_PASSWORD=%s', '<nvpair name="passwd" value="%s"/>',
    '<password>%s</password>', "sshpass -p '%s' x", "mysql -p'%s' x", 'curl -u "a:%s" x', 'rocommunity %s', "password: '%s'"])
def test_a_password_may_start_with_any_character(form):
    assert [c for c in "!#$%&()*+,-./:;=?@[]^_{|}~" if PW in _scrub(form % (c + PW))] == []


def test_quotes_and_blanks_in_a_value():
    assert _scrub('password = "a\\"b c" x') == 'password = "scrubbed_pass_1" x'
    assert _scrub('password = "a\\"') == 'password = "scrubbed_pass_1"'
    assert _scrub('password = two words\n') == 'password = scrubbed_pass_1\n'
    assert _scrub('password = it\'s "me"\n') == 'password = scrubbed_pass_1\n'
    assert _scrub('java --password="cut off') == 'java --password="scrubbed_pass_1'
    assert _scrub('password=""') == 'password=""'


COMMANDS = [
    'cibsecret set ipmi_node1 passwd %s', 'cibsecret set -C ipmi_node1 passwd %s', 'net rpc password bob %s -U adm', 'net ads password bob@EXAMPLE.COM %s',
    'net rpc user add bob %s', 'net user add bob %s', 'redis-cli config set requirepass %s', 'redis-cli -h h1 CONFIG SET masterauth %s', 'redis-cli auth %s',
    'redis-cli AUTH default %s', 'wpa_cli -i wlan0 set_network 0 psk %s', 'wpa_cli password 0 %s', 'isql -v HDBODBC SYSTEM %s', 'isql -v -b HDBODBC SYSTEM %s',
    'tsql -H h1 -p 1433 -U bob -P %s', 'sqsh -U bob -P %s -S srv', 'cqlsh -u bob -p %s h1', 'ilorest login h1 -u bob -p %s', 'bmc-config -h h1 -u bob -p %s -o',
    'esxcli -s h1 -u root -p %s system', 'ipmitool -H h1 -U ADMIN -k %s power', 'xuser -U w -u bob,%s -d QX1 set', 'sqlcli -d QX1 -u bob,%s', 'unrar x -p%s a.rar',
    'sapgenpse export_p12 -z %s x.p12', 'pk12util -i x.p12 -d . -W %s', 'pk12util -K %s -i x.p12', "ansible-vault encrypt_string '%s' --name x",
    'vault operator unseal %s', 'salt-call --local shadow.gen_password %s', 'storcli /c0 set securitykey=%s', 'MegaCli -CreateSecurityKey -SecurityKey %s -a0',
    '/usr/sbin/SUSEConnect -r %s -e a', 'registercloudguest --force-new -r %s',
    'redis-server --port 6379 --masterauth %s', 'vault server -dev -dev-root-token-id %s', 'app --listen :80 --basic-auth admin:%s',
    'mysql -uroot -p%s db', 'mysql -uroot -p=%s db', 'mysqldump --single-transaction -u root -p\'%s\' db',
    'sshpass -p %s ssh host', 'sshpass -p\'%s\' ssh host', 'hdbsql -u SYSTEM -p %s -d SYSTEMDB "select 1"',
    'fence_ipmilan -a 192.0.2.1 -l admin -p %s -P', 'fence_apc_snmp -a 192.0.2.9 -c %s -n 3', 'fence_ifmib -a 192.0.2.9 -c %s -n eth1 -o off',
    'fence_apc_snmp -a 192.0.2.9 -l bob -d usm -P %s -E des', 'hponcfg -u admin -p %s -w /tmp/x', 'bcp db.t in x -S srv -U sa -P %s', 'bcp db.t in x -U sa -P%s',
    'racadm set iDRAC.Users.2.Password %s', 'racadm config -g cfgUserAdmin -o cfgUserAdminPassword -i 2 %s', 'racadm config -g cfgOobSnmp -o cfgOobSnmpAgentCommunity %s', 'ipmitool -I lanplus -U ADMIN -P %s lan print',
    'curl -u admin:%s https://example.com/', 'curl -s --user "admin:%s" https://example.com/',
    'curl --proxy-user=admin:%s https://example.com/', "smbclient //nas/share -U 'EXAMPLE\\bob%%%s'",
    'net ads join -U Administrator%%%s', 'redis-cli -a %s ping', 'snmpwalk -v2c -c %s 192.0.2.1',
    'podman login -u bob -p %s registry.example.com', 'ldapsearch -x -D cn=admin -w%s',
    'sapcontrol -nr 00 -user hdbadm %s -function GetProcessList', 'saphostctrl -user sapadm %s -function Ping',
    'hdbuserstore SET DEFAULT db1:30015 SYSTEM %s', 'brbackup -u system/%s -t online',
    'sqlplus -s system/%s@PRD', 'x --new-password %s', 'x --token %s', 'x --secret-key "%s"',
    'openssl x -passin pass:%s -in a', 'openssl pkcs12 -export -in a -passout pass:%s', 'keytool -storepass %s -list',
    '"Cmd": ["mysqld", "--password", "%s"]', '["sshpass", "-p", "%s", "ssh"]',
    'type=EXECVE msg=audit(1766412960.123:77): argc=4 a0="sshpass" a1="-p" a2="%s" a3="ssh"',
    'type=EXECVE msg=audit(1766412960.123:78): argc=3 a0="x" a1="--password" a2="%s"',
    'curl -sku admin:%s https://192.0.2.7/api', 'ldapsearch -xw %s -b x', 'N=`mysql -u root -p%s -e x`',
    'mysql -e "a; b" -u root -p%s', 'mysql -u root \\\n  -p%s -e x', 'app --password \\\n  %s',
    '["podman", "login", "-u", "bob", "-p", "%s", "h"]', 'a0="net" a1="ads" a2="join" a3="-U" a4="admin%%%s"',
    'echo "bob:%s" | chpasswd', "bash -c echo 'bob:%s' | chpasswd", 'echo %s | passwd --stdin bob',
    'echo -n %s | sudo -S id', 'echo "%s" | cryptsetup open /dev/sda1 x', 'useradd -m -p %s evoss',
    'mysqladmin -u root password %s', 'htpasswd -b /etc/x/.htpasswd bob %s', 'htpasswd -nb bob %s',
    'zip -r -P %s /tmp/a.zip /etc', '7z a -p%s x.7z', 'spacecmd -u admin -p %s system_list',
    'mgr-sync -u admin -p %s refresh', 'lftp -u ftpuser,%s ftp1', 'dbmcli -d MAX -u control,%s db_state',
    'openssl enc -aes-256-cbc -k %s -in a -out b', 'rman target sys/%s@PRD', 'expdp system/%s full=y',
    'isql -S SYB1 -U sa -P %s', 'samba-tool user create max %s', 'samba-tool domain join x -U admin%%%s',
    'wbinfo -a CORP+bob%%%s', 'iscsiadm -m node -o update -n node.session.auth.password -v %s',
    'virsh set-user-password vm1 root %s', 'skopeo copy --src-creds bot:%s docker://h/a dir:a',
    'check_mysql -H db1 -u nagmon -p %s', 'check_http -H web1 -a nagmon:%s', 'check_snmp -H sw1 -C %s -o 1.3',
    '/usr/lib/nagios/plugins/check_snmp_storage.pl -H sw1 -C %s -m /',
    'ipmitool user set password 2 %s', 'transactional-update register -r %s', 'mongosh -u admin -p %s',
    'basic_ldap_auth -b "dc=x" -w "%s" -f uid=x h', 'db2 connect to PRD user db2prd using %s',
    'xfreerdp /u:bob /p:%s /v:h', 'ldappasswd -x -s %s uid=x', 'ssh-keygen -t rsa -N "%s" -f x',
    'dsmc set password %s', 'rabbitmqctl add_user bob %s', 'nmcli dev wifi connect x password %s',
    'crm resource param st1 set passwd %s', 'aws configure set aws_secret_access_key %s',
    'aws --profile a configure set default.aws_session_token %s', 'args:[mysqladmin ping -uroot -p%s]',
    'UserParameter=mysql.ping,mysqladmin -uzabbix -p%s ping',
    'htpasswd2 -b /etc/x/users bob %s', 'htpasswd -c -b /etc/x/users bob %s', 'htpasswd -b -B /etc/x/users bob %s',
    'htpasswd -B -C 10 -b /etc/x/users bob %s', 'mosquitto_passwd -b /etc/x/passwd bob %s', 'mariadb-admin -u root password %s',
    'mariadb-admin -u root -pOldPw1 password %s', 'virsh secret-set-value 5b9e1c3a-1111-4222-8333-0123456789ab %s',
    'virsh secret-set-value --secret 5b9e1c3a-1111-4222-8333-0123456789ab --base64 %s',
    'slappasswd -h {SSHA} -s %s', 'kdb5_util -r EXAMPLE.COM -P %s create -s', 'unzip -P %s x.zip', 'mosquitto_pub -h h -u bob -P %s -t x',
    'net-snmp-config --create-snmpv3-user -ro -A %s -a SHA bob', 'sapgenpse seclogin -p SAPSSLS.pse -x %s -O hdbadm',
    'doveadm pw -s SHA512-CRYPT -p %s', 'smbpasswd -w %s', 'smbpasswd -a bob %s', 'openssl dgst -sha256 -hmac %s x',
    'ncat --proxy-auth bob:%s h 22', 'nsupdate -y hmac-sha256:key1:%s x', 'dig -y key1:%s h', 'etcdctl --user root:%s get x',
    'pcs host auth n1 n2 -u hacluster -p %s', 'rabbitmqadmin -u app -p %s list queues', 'az login -u 1111 -p %s --tenant 2222',
    'ncftpget -u bob -p %s 192.0.2.5 . /x', 'dsmc query session -pa=%s', 'dsmadmc -id=admin -pa=%s q node',
    'smbclient //h/s %s -U bob', 'iscsiadm -m node --op=update --name node.session.auth.password --value=%s',
    'crm_resource --resource st --set-parameter passwd --parameter-value %s', 'crm_resource -r st -p passwd -v %s',
    'ipmitool -I open user set password 0x2 %s 20', 'ipmitool lan set 1 snmp %s', 'db2 "connect to PRD user db2prd using %s"',
    'db2 attach to x user db2prd using %s', 'rabbitmqctl authenticate_user bob %s', 'sentinel auth-pass mymaster %s',
    'nmcli con add type wifi ssid x wifi-sec.key-mgmt wpa-psk wifi-sec.psk %s', 'salt "*" shadow.set_password bob %s',
    'beam.smp -W w -setcookie %s -kernel x', 'kubeadm join h:6443 --certificate-key %s', 'ext_ldap_group_acl -D cn=x -w %s h',
    'echo %s | su - bob -c id', 'echo %s | docker login -u bob --password-stdin h', 'echo "%s" | helm registry login -u bob --password-stdin h',
    'echo %s | realm join -U admin example.com', 'echo -n %s | adcli join --stdin-password example.com', 'echo "%s" | saslpasswd2 -p -c bob',
    'echo %s | vncpasswd -f > /root/x', 'chpasswd <<< "bob:%s"', 'passwd --stdin bob <<< %s', 'printf "%%s\\n" "%s" | passwd --stdin bob',
    "printf '%s' | podman secret create db_pw -", "echo '%s' | gpg --batch --passphrase-fd 0 -d x.gpg", "echo '%s' | sudo --stdin id",
    'echo "%s" | openssl enc -d -aes-256-cbc -pass stdin -in x', "yes '%s' | passwd bob", 'echo %s | openssl passwd -6 -stdin',
    'echo -n %s | mkpasswd -m sha-512 -s', "gpg --passphrase-fd 0 -d x.gpg <<< '%s'", 'sudo -S id <<< "%s"',
    "echo %s | sudo -k -S id", "echo %s | sshfs -o password_stdin bob@h:/x /mnt", "yes '%s' | sudo -u bob -S id",
    'echo %s | ssh h "passwd --stdin bob"',
    'fence_aws -a AKIA1 -s %s -r eu-central-1 -o list', 'ipa-client-install --domain example.com -p admin -w %s -U',
    'ipa-server-install -r EXAMPLE.COM -p %s -U', 'ipa-server-install -r EXAMPLE.COM -a %s -U', 'ipa-replica-install -P admin -w %s',
    'oc login -u admin -p %s https://api.example.com:6443', 'ctr images pull -u bob:%s registry.example.com/x:1', 'ab -A bob:%s h/',
    'curl -b "SESSIONID=%s" https://example.com/', 'curl -s --cookie a=%s https://example.com/', 'curl --cert /etc/x.pem:%s https://example.com/',
    'curl -E /etc/x.pem:%s https://example.com/', 'curl --oauth2-bearer %s https://example.com/', 'curl -u :%s https://example.com/',
    'startrfc -3 -h h -s 00 -u BOB -p %s -c 000', 'rhnpush -u admin -p %s x.rpm', 'spacewalk-common-channels -u admin -p %s -l',
    'ipmi-sel -h 192.0.2.7 -u admin -p %s', 'smbcacls //h/s x -U bob%%%s',
    'db2 backup db PRD user db2prd using %s online', 'db2look -d PRD -e -i db2prd -w %s', 'db2move PRD export -u db2prd -p %s',
    'helm registry login -u bob -p %s h', 'x --password :%s',
    'echo %s | base64 -d > /etc/x', "echo -n 'bob:%s' | base64 -w0", 'mysql -uroot -p$(echo %s | openssl enc -d -a -k x) y', 'base64 -d <<< %s',
    'mount -t cifs //nas1/x /mnt -o rw,user=svc%%%s', 'mount.cifs //nas1/x /mnt -o username=CORP/svc%%%s', 'mount -o user=svc%%%s,rw -t cifs //nas1/x /mnt',
    'x -fstype=cifs,rw,user=svc%%%s ://nas1/x', 'iscsiadm -m discoverydb -t st -p h -o update -n discovery.sendtargets.auth.password_in -v %s',
    'rman target / catalog rman/%s@CAT', 'rman catalog=/ target system/%s', 'exp userid=app/%s file=x.dmp', 'imp app/%s@PRD full=y',
    'dgmgrl -silent sys/%s@PRD "show configuration"', 'check_oracle_health --connect=nagios/%s@//db1:1521/PRD --mode x',
    'iscsiadm -m node -o update --name=node.session.auth.password --value=%s', 'crm_resource -r st --set-parameter=passwd --parameter-value=%s',
]


@pytest.mark.parametrize("line", COMMANDS)
def test_command_lines(line):
    _gone(line % PW)
    _gone(line % "Sumwuflieder", "Sumwuflieder")


@pytest.mark.parametrize("form", ["audit", "json", "indented", "python", "yaml"])
def test_a_command_as_a_list_of_its_words(form):
    """What auditd, podman inspect, a Python log and cloud-init make of it."""
    for line in COMMANDS:
        if any(c in line for c in ('|', '`', '[', 'a0=', '\\\n', '<', 'db2 "', 'type wifi')):
            continue
        for pw in (PW, "Sumwuflieder", PW + ";a b|c"):
            words = [w.replace("PASS", pw) for w in shlex.split(line % "PASS")]
            text = {"audit": "type=EXECVE msg=audit(1.2:3): argc=%d " % len(words) + " ".join(
                        'a%d="%s"' % nw for nw in enumerate(words)),
                    "json": json.dumps({"Cmd": words}), "indented": json.dumps({"Cmd": words}, indent=5),
                    "python": "run(%r)" % words,
                    "yaml": "- [ %s ]" % ", ".join(repr(w) if set(w) & set(" ,'\"{}*") else w for w in words)}[form]
            assert pw not in _scrub(text), text


def test_a_command_with_tabs_between_its_words():
    """proctitle= of an audit record, whose zero bytes are tabs here."""
    for line in COMMANDS + ["openssl passwd -6 %s"]:
        if not any(c in line for c in ('|', '`', '[', 'a0=', '\\\n', '<', '"a; b"')):
            _gone("\t".join(shlex.split(line % PW)))


@pytest.mark.parametrize("form", [
    '"Path": "%s", "Args": %s,', '"Path": "/usr/bin/%s",\n        "Args": %s', '"Entrypoint": ["%s"],\n "Cmd": %s,',
    '"Cmd": %s, "Image": "h/x", "Volumes": null, "WorkingDir": "/", "Entrypoint": ["%s"]', '"Cmd": %s, "Entrypoint": "%s"'])
def test_a_program_told_apart_from_its_arguments(form):
    """podman and docker inspect."""
    for program, args in (("mysql", ["-uroot", "-p" + PW]), ("mysql", ["-p" + PW]), ("sshpass", ["-p", PW, "ssh", "h"]),
                          ("redis-cli", ["-a", PW]), ("curl", ["-u", "bob:" + PW, "https://example.com"])):
        for indent in (None, 4):
            words = json.dumps(args, indent=indent)
            text = form % ((words, program) if form.startswith('"Cmd') else (program, words))
            assert _scrub(text) == text.replace(PW, "scrubbed_pass_1")


def test_a_list_inside_a_string():
    """kubectl's last-applied-configuration"""
    for words in (["mysql", "-uroot", "-p" + PW], ["app", "--password", PW, "x"], ["sshpass", "-p", PW, "ssh"]):
        text = json.dumps({"last-applied": json.dumps({"command": words})})
        assert _scrub(text) == text.replace(PW, "scrubbed_pass_1")


@pytest.mark.parametrize("line", [
    'a0=mysql a1=-uroot a2=-p%s ', 'a0=mysqladmin a1=password a2=%s ', 'a0=sshpass a1=-p a2=%s a3=ssh ', 'a0=useradd a1=-p a2=%s a3=x '])
def test_audit_records_as_ausearch_writes_them(line):
    _gone('type=EXECVE msg=audit(12/23/2026 12:00:00.123:456) : argc=3 ' + line % PW)


@pytest.mark.parametrize("line", [
    "SET PASSWORD FOR 'u'@'%%' = PASSWORD('%s');", "ALTER USER u@localhost IDENTIFIED VIA mysql_native_password USING PASSWORD('%s');",
    "UPDATE mysql.user SET authentication_string=PASSWORD('%s') WHERE User='root';", "CREATE ROLE app LOGIN PASSWORD '%s';",
    "ALTER ROLE app WITH ENCRYPTED PASSWORD '%s';", "CREATE USER \"app user\" CREATEDB PASSWORD '%s';",
    "CREATE USER MAPPING FOR u SERVER s OPTIONS (user 'x', password '%s');", 'CONNECT SYSTEM PASSWORD "%s"',
    'CREATE RESTRICTED USER APP PASSWORD "%s" NO FORCE_FIRST_PASSWORD_CHANGE;', 'VALIDATE USER APP PASSWORD "%s"',
    'ALTER SYSTEM SET ENCRYPTION ROOT KEYS BACKUP PASSWORD "%s";', "CREATE USER IF NOT EXISTS 'app'@'%%' IDENTIFIED BY '%s';",
    "ALTER USER app IDENTIFIED BY VALUES '%s';", "mysql -uroot -e \"SET PASSWORD = PASSWORD('%s');\"",
    "CONNECT TO PRD USER db2prd USING %s;", '["db2", "connect to PRD user db2prd using %s"]',
    "connect system/%s", "connect target sys/%s;", "conn app/%s as sysdba", "connect auxiliary sys/%s@DUP;", 'echo "connect app/%s@PRD" > x.sql', 'exp \\"sys/%s@PRD as sysdba\\" file=x',
    "mysql -uroot -e \"SET PASSWORD FOR 'root'@'localhost' = '%s';\"", "set password for app@localhost='%s'", r'mysql -e "SET PASSWORD FOR \"a b\"@\"%%\" TO \"%s\""',
])
def test_statements(line):
    _gone(line % PW)
    _gone(line % "Sumwuflieder", "Sumwuflieder")


@pytest.mark.parametrize("line", [
    'echo -e "%s\\n%s" | passwd bob', 'printf "%s\\n%s\\n" | smbpasswd -a -s bob', '(echo %s; echo %s) | smbpasswd -s -a bob',
    "{ echo '%s'; echo '%s'; } | sudo passwd bob",
    'chpasswd <<EOF\nbob:%s\nmax:%s\nEOF\n', 'expect "*assword*" { send "%s\\r" }; expect "password:"; send "%s\\r"', 'expect -re "assword:" ; send -- "%s\\r" # %s',
    'expect "New password:"\nsend "%s\\r"\nexpect "Retype new password:"\nsend "%s\\r"\n',
    r'expect -c "spawn passwd bob; expect \"assword:\"; send \"%s\r\"; expect \"assword:\" { send -- \"%s\\n\" }"',
    'expect "Password for admin@EXAMPLE.COM: "; send "%s\\r"; expect "Enter passphrase for key"\nsend "%s\\r"'])
def test_a_password_that_is_typed(line):
    out = _scrub(line % (PW, "" if "#" in line else PW))
    assert PW not in out and secret_spans(out) == [], out
    if "send" in line:
        assert "send" in out and "\\r" in out


@pytest.mark.parametrize("command", [
    "passwd bob <<EOF", "smbpasswd -s -a bob << 'EOF' >/dev/null", "kinit admin <<EOF", "cryptsetup luksFormat /dev/sda1 <<EOF",
    "vncpasswd <<EOF", "docker login -u bob --password-stdin h <<EOF", "gpg --batch --passphrase-fd 0 -d x <<EOF",
    "cat <<EOF | sudo passwd --stdin bob", "sudo -S passwd bob <<-EOF",
])
def test_a_password_in_a_here_document(command):
    assert _gone(f"{command}\n{PW}\n\t{PW}\nEOF\nls -l\n") == f"{command}\nscrubbed_pass_1\n\tscrubbed_pass_1\nEOF\nls -l\n"
    assert _scrub(f"{command}\n{PW} x;y\nEOF\nls\n") == f"{command}\nscrubbed_pass_1\nEOF\nls\n"


def test_the_first_line_of_a_here_document_is_for_sudo():
    text = "sudo -S tee /etc/x <<EOF\n%s\nmode = 1\nEOF\n"
    assert _gone(text % PW) == text % "scrubbed_pass_1"
    assert _gone("cat <<EOF | chpasswd\nbob:%s\nEOF\n" % PW) == "cat <<EOF | chpasswd\nbob:scrubbed_pass_1\nEOF\n"


@pytest.mark.parametrize("line", [
    "[Server] A temporary password is generated for root@localhost: %s", "The generated password for the elastic built-in superuser is : %s",
    "Password for the [elastic] user successfully reset.\nNew value: %s\n", "Changed password for user x_y\nPASSWORD x_y = %s\n",
    "A temporary password is generated for root@localhost: %s\r\nx\r\n", "Password for the [elastic] user successfully reset.\r\nNew value: %s\r\n",
    "Password for the elastic user (reset with `bin/elasticsearch-reset-password -u elastic`):\n  %s\n\n",
    "Please use the following password to proceed to installation:\n\n%s\n\nThis may also be found at: /x\n",
    "web01 jenkins[7]: Please use the following password to proceed to installation:\nDec 23 12:00:00 web01 jenkins[7]: %s\n",
    "Generated Username [abcdef0123456789]\nGenerated Password [%s]\n",
    "ORACLE PASSWORD FOR SYS, SYSTEM AND PDBADMIN: %s\n",
    "# The random password set for the root user at Thu Jan 10 12:00:00 2013 (local time): %s\n",
    "A temporary password is provided for this session: %s", "Set the following 'random' passwords\n\nroot:%s\nbob:Ab1\n",
])
def test_the_first_password_a_server_prints(line):
    _gone(line % PW)
    _gone(line % "lhQpLELkjkrawaBoaz", "lhQpLELkjkrawaBoaz")


@pytest.mark.parametrize("call", [
    "PDO->__construct('mysql:host=db1;d...', 'shop', '%s')", "Connector->createPdoConnection('pgsql:host=db1', 'shop', '%s', Array)",
    "mysqli_connect('db1', 'shop', '%s', 'x')", "mysql_pconnect('db1', 'shop', '%s')", "mysqli->__construct('db1', 'shop', '%s', 'x')",
    "mysqli->real_connect('db1', 'shop', '%s')", "mysqli_real_connect(Object(mysqli), 'db1', 'shop', '%s', 'x', 3306)",
    "odbc_connect('shop', 'shop', '%s')", "oci_connect('shop', '%s', 'db1/x')", "oci_new_connect('shop', '%s')",
    "ldap_bind(Resource id #3, 'cn=app,dc=example,dc=com', '%s')", "ldap_bind(Object(LDAP\\Connection), 'cn=cn_1, '%s')",
    "ssh2_auth_password(Resource id #3, 'bob', '%s')", "ftp_login(Resource id #3, 'bob', '%s')", "imap_open('{mail:993/ssl}', 'bob', '%s')",
    "Driver\\PDOMySql\\Driver->connect(Array, 'shop', '%s', Array)", "Net\\SSH2->login('bob', '%s')",
])
def test_an_argument_in_a_php_stack_trace(call):
    _gone("Stack trace:\n#0 /srv/www/x.php(12): " + call % PW + "\n#1 {main}\n")
    _gone("Uncaught Exception in /srv/www/x.php:12\\nStack trace:\\n#0 /srv/www/x.php(12): " + call % PW + "\\n#1 {main}\\n")


def test_a_value_in_a_list_is_taken_without_what_is_around_it():
    text = json.dumps({"Cmd": ["curl", "-H", "password: %s" % PW, "-u", "bob:%s" % PW]})
    assert _scrub(text) == text.replace(PW, "scrubbed_pass_1")
    coded = "my %s" % PW
    text = 'type=EXECVE msg=audit(1.2:3): argc=5 a0="sshpass" a1="-p" a2=%s a3="ssh" a4="x"'
    assert _scrub(text % coded.encode().hex().upper()) == text % "scrubbed_pass_1"


def test_a_list_of_words_that_is_no_command_stays():
    for words in (["username", "password", "email"], ["pam", "passwd", "password-store", "sudo"], ["-u", "-p", "-h"],
                  ["mysql", "-p", "--host"], ["mysql", "-p$(PASS)"], ["curl", "-u", "$USER:$PASS"],
                  ["login", "username", "password", "submit"], ["create", "user", "name", "password", "email"],
                  ["neighbor", "peer", "password", "timers"], ["--user", "--password", "--host"], ["mysql", "--password", "--host"],
                  ["-u", "--password", "PASSWORD"], ["proxy", "-c", "config.json"], ["proxy", "sidecar", "-c", "x.yaml"]):
        for text in (json.dumps({"x": words}), json.dumps(words, indent=4), "%r" % words):
            assert _scrub(text) == text



@pytest.mark.parametrize("line", [
    'rocommunity %s 198.51.100.0/24', 'rwcommunity "%s"', 'com2sec notConfigUser default %s',
    'trap2sink 192.0.2.1 %s 162', '  auth_pass %s', '  shared-secret "%s";', 'requirepass %s',
    'neighbor 192.0.2.1 password %s', '  user admin insecure-password %s', 'user admin password %s groups g1',
    '  stats auth admin:%s', 'AuthLDAPBindPassword %s', 'SetEnv DB_PASSWORD "%s"', '#requirepass %s',
    'createUser bob SHA %s', 'key k { secret "%s"; };', 'bindpw %s', 'password_pbkdf2 root %s',
    'rootbindpw %s', 'OIDCClientSecret %s', 'SetEnv APP_SECRET "%s"', 'proxy_set_header X-Api-Key "%s";',
    'trapsess -v 3 -u t -l authPriv -a SHA -A %s 192.0.2.9', 'proxy -v 2c -c %s 192.0.2.5 .1.3',
    'defAuthPassphrase %s', 'defCommunity %s', 'authCommunity log,execute,net %s',
    ' ip ospf message-digest-key 1 md5 %s', ' ip ospf authentication-key %s', '  key-string %s',
    ' ip rip authentication string %s', 'MONITOR ups1@localhost 1 upsmon %s master',
    '*.* :ommysql:db1,Syslog,rsys,%s', 'smtp_sasl_password_maps = static:relay:%s',
    'com2secunix local default %s', '  http-request set-header X-API-Key %s', '  tcp-check send AUTH\\ %s\\r\\n',
    'acl snmppublic snmp_community %s', 'ALTER SYSTEM SET ENCRYPTION ROOT KEYS BACKUP PASSWORD %s;',
    'Selected etype info: etype aes256-cts, salt "%s", params ""',
    '<Server port="8005" shutdown="%s">', 'user app on >%s ~* +@all', 'totem {\n  crypto_cipher: aes256\n  key: %s\n}\n',
    'tls_keypw %s', '#tls_keypw base64:%s=', 'defAuthMasterKey 0x%s', 'defPrivMasterKey 0x%s', 'defPrivLocalizedKey 0x%s',
    # FRR
    ' area 0 virtual-link 192.0.2.1 authentication-key %s', ' area 0 virtual-link 192.0.2.1 message-digest-key 1 md5 %s',
    ' isis password clear %s', ' area-password md5 %s', ' domain-password clear %s', ' ip nhrp authentication %s', 'enable password 8 %s',
    # switches
    'enable secret 5 %s', 'username admin password 7 %s', 'username admin privilege 15 secret 0 %s', 'username admin password 5 %s role network-admin',
    'tacacs-server key %s', 'tacacs-server host 192.0.2.9 key 7 %s', 'radius-server host 192.0.2.9 auth-port 1812 acct-port 1813 key %s',
    'snmp-server community %s RO', 'snmp-server community "%s" unrestricted', 'snmp-server host 192.0.2.9 %s',
    'snmp-server host 192.0.2.9 traps version 2c %s', 'snmp-agent community read cipher %s', 'set snmp community %s authorization read-only',
    'snmp-server user bob grp v3 auth sha %s', 'crypto isakmp key %s address 192.0.2.1', 'ntp authentication-key 1 md5 %s',
    'standby 1 authentication %s', 'vrrp 1 authentication md5 key-string 7 %s',
])
def test_directives(line):
    _gone(line % PW)
    _gone(line % "Sumwuflieder", "Sumwuflieder")


@pytest.mark.parametrize("line", [
    'SessionCryptoPassphrase %s', '  SessionCryptoPassphrase "%s"', 'snmp_community %s', 'machine h\n\tlogin bob\n\tpassword %s\n',
    'machine h login bob account x password %s', 'php_admin_value mysqli.default_pw %s', 'mkpasswd -m sha-512 %s', 'openssl passwd -6 %s',
    'openssl passwd -1 -salt xyz %s', 'wpa_passphrase myssid %s', 'enable password %s', 'username admin secret %s', 'useradd -p $(openssl passwd -1 %s) bob'])
def test_a_word_behind_a_name_that_is_no_word_of_a_sentence(line):
    _gone(line % PW)


def test_the_keys_of_snmp_users():
    keys = "0x" + "0f1e2d3c" * 5, "0x" + "a1b2c3d4" * 4
    line = 'usmUser 1 3 0x80001f8880a1 "bob" "bob" NULL .1.3.6.1.6.3.10.1.1.3 %s .1.3.6.1.6.3.10.1.2.4 %s ""'
    assert _scrub(line % keys) == line % ("scrubbed_pass_1", "scrubbed_pass_2")
    line = 'SNMP-USER-BASED-SM-MIB::usmUserAuthProtocol = OID: .1.3.6.1.6.3.10.1.1.3 0x01'
    assert _scrub(line) == line


@pytest.mark.parametrize("line,pw", [
    ("x --new-password %s", "walbaba"), ("keytool -storepass %s -list", "changeit"), ('x --secret-key "%s"', "lunhomer"),
    ("alter user system identified by %s", "tiger"), ("x --token %s", "/1fbQvJkex5biOjZ"),
    ("sshpass -p %s ssh host", "-8hElo#v"), ("redis-cli -a %s ping", "*uQpG8"), ("app --password %s", "-8hElo#v"),
    ("DB_PASS=%s", "OehjA(r42"), ("activation_key=%s", "n(=5Gj"), ('dbPass: "%s"', "f(iG408dk"),
    ("echo 'bob:%s' | chpasswd", "a|b1c"), ('echo "%s" | cryptsetup open /dev/sda1 x', "a|b1c"),
    ("lftp -u ftpuser,%s ftp1", "S=7p4dy"), ("curl -u admin:%s https://example.com/", "nGt6?k,d=b"),
    ("bindpw %s", "V89i,stiSAra=UaK"), ("com2sec notConfigUser default %s", "n,g=hrw"), ("bindpw %s", "to|fnw"),
    ("rocommunity %s 198.51.100.0/24", "of.Rf8x"), ("DB_DSN=app:%s@tcp(db1:3306)/app", "9eERA:MX/c$a"),
    ("  pass: %s", "Sommerwind"), ('  pass: "%s"', "Sommerwind"), ("credentials: '%s'", "Sommerwind"), ("- pw: %s", "sommerwind"),
    ("user admin password %s groups g1", "is975b1gg;"), ("passwd: %s", "1%wz?n:gbk8Hn"), ("passwd: %s", "tyRioivBecw"),
    ("Secret Access Key: %s", "aB3/xY+z" * 5), ("ldap.bindpw: %s", "sommerwind"), ("rootpw: %s", "sommerwind"),
    ("login failed for bob with password: %s from 192.0.2.1", "sommerwind"), ("failed to verify password: %s for bob", "sommerwind"),
    ("could not validate token: %s", "abcdef"), ("failed to log in using password: %s now", "sommerwind"), ("bad token: %s not found", "abc123def"),
    ("https://example.com/x/token:%s", "abc123def"), ("'https://example.com/x/token': %s", "abc123def"),
    ("{url: https://example.com,token: %s horse battery}", "correct"), ("failed to verify password: %s user=bob", "Sommerwind"),
    ("failed to verify password: %s access denied", "geheim/1x"), ("failed to decrypt password: %s", "CarPool"),
    ('{"passwd": %s, "x": 1}', "Tr0ub4dorQ8z"), ("{passwd: %s, user: bob}", "geheim"), ("{passwd: %s}", "geheim1"), ("passwd: %s, user: bob", "geheim1"),
    ('{"smbpasswd": %s, "x": 1}', "Tr0ub4dorQ8z"), ('mysql --password "%s" shop', "the one"), ("rocommunity %s default", "/abc"),
    ("password: %s", '{{ "geheim" }}'), ("password: %s", "{{ x | default('geheim') }}"), ("password: %s", "{{ pillar.get('a:password', 'geheim') }}"),
    ("password=%s", "self"), ("password=%s", "var.x1y2"), ("password: %s", "my.secret!x"), ("password = %s", 'os.getenv("DB_PASSWORD", "geheim")'),
    ('connect(password="%s")', "self.password"), ("password = %s", 'md5("secret")'), ("password=%s", "%DB_PASSWORD"),
    ("{user=[bob], password=%s, x=[y]}", "[Geheim]"), ("token=%s", "[c4f1 e2d3]"), ("password=%s", "Mein.Passwort"), ("DB_PASS=%s", "x7.token"), ("bindpw %s", "my.secret"),
    ("x --secret %s", "geheim"), ("docker run -d img --secret %s", "geheim"), ("docker run --name a img --secret %s", "geheim"), ("clientSecret: %s", "erp-db-login"),
    ("passwordSecret: %s", "Geheim1"), ("mount -o name=x,secret=%s,uid=0", "geheim"), ("no such token: %s", "abc123"),
    ("password_secret = %s", "sommerwind"), ("GRAYLOG_PASSWORD_SECRET=%s", "sommerwind"), ("tlsSecret: %s", "c4f1e2d3b5a69788c4f1e2d3b5a69788"),
    ("docker run --privileged img --secret %s", "geheim"), ("docker run -d --name=app img --secret %s", "geheim"),
    ("podman run --no-hosts img --secret %s", "geheim"),
    ("smbpasswd -a bob '%s'", "&geheim"), ("smbpasswd -a bob %s 2>&1", "geheim"), ("bindpw %s", ">geheim"),
    ("password=%s", r"ab\ncd9"), ('"password": "%s"', r"ab\ncd"),
    ("password=%s", "(abc12X"), ("wifi-sec.psk %s", "(abc12X"), ("cib.psk %s", "geheim"), ("/etc/x.conf: psk %s", "(abc12X"),
    ("password = %s", "0x1234567890"), ("password: %s", "0x12345678"), ("psk=%s", "0x12345678"), ("lib_token= %s", "0x" + "1a2b3c4d5e" * 2), ("token = %s", "0x0x" + "1a2b3c4d5e" * 2),
    ("psk=%s", "0x" + "1a2b3c4d5e" * 4), ("x --token %s", "123456"), ("token = %s", "0x1a2bgeheim"), ("password=%s", "0x%xgeheim"), ("password=%s", "%d,geheim"), ("password=%s", "%geheim"),
    ("password = %s", "geheim 0x%x"), ("mount -o x,credentials=%s", "geheim"), ("https://example.com/?x=0&amp;password=%s", "geheim"), ("a;credentials=%s", "geheim"),
    ("x password=%s %%d tries", "Sommerwind:"), ("x password=%s 0x%%x", "Sommerwind:"), ('psk = "%s"', "%d Geheim99xQ zz"), ("password: %s", "%i Geheim88"),
    ("psk = %s", "%d geheim"), ("psk = %s", "0x%x Geheim99xQ"), ('psk = "%s"', "0x%x id=%d Geheim99xQ"), ("password=%s", "%pGeheim"), ("password=%s", "%p4geheim"),
    ("password=%s", "%c%geheim"), ("password=%s", "(%xgeheim"),
    ("live.password=%s", "linux1"), ("password=%s", "linux"), ("x.live.password=%s", "linux"), ("live.password: %s", "linux"), ("live.root_password=%s", "linux"),
    ("password=%s", "proxy-user="), ("password= %s", "geheim="), ("password= %s", "my-geheim=="), ("_password: %s", "str = Geheim77x"), ("_password: %s", "str = password77"), ("password: %s", "str geheim"),
    ("root_password: '%s'", "s"), ("#<Users::Password: %s>", "@value=geheim"), ("password=%s", "@value=nile"),
    ("isql -v -L300 MYDSN sa %s", "geheim"), ("isql -L300 -v MYDSN sa %s", "geheim"), ("isql -b -L MYDSN sa %s", "geheim"),
])
def test_passwords_that_look_like_something_else(line, pw):
    assert _scrub(line % pw).replace("scrubbed_pass_1", "%s").replace("%s;", "%s") == line.replace("%%", "%")


@pytest.mark.parametrize("line,out", [
    ('createUser bob SHA "first one" AES second1\n', 'createUser bob SHA "scrubbed_pass_1" AES scrubbed_pass_2\n'),
    ("dsmc set password first1 second1", "dsmc set password scrubbed_pass_1 scrubbed_pass_2"),
    ("niping -c -H /H/h1/S/3299/W/first1/H/h2/W/second1/H/h3 -S 3200", "niping -c -H /H/h1/S/3299/W/scrubbed_pass_1/H/h2/W/scrubbed_pass_2/H/h3 -S 3200"),
    ('ASHOST="/H/h1/S/sapdp99/W/first1/H/h2/P/second1"', 'ASHOST="/H/h1/S/sapdp99/W/scrubbed_pass_1/H/h2/P/scrubbed_pass_2"'),
    ("alter user bob identified by first1 replace second1;", "alter user bob identified by scrubbed_pass_1 replace scrubbed_pass_2;"),
    ("ALTER USER 'bob'@'h' IDENTIFIED BY 'first1' REPLACE 'second1';", "ALTER USER 'bob'@'h' IDENTIFIED BY 'scrubbed_pass_1' REPLACE 'scrubbed_pass_2';"),
    ("mariadb-admin -u root -pfirst1 password second1", "mariadb-admin -u root -pscrubbed_pass_1 password scrubbed_pass_2"),
    ("snmpget -v3 -u bob -a SHA -A first1 -x AES -X second1 h",
     "snmpget -v3 -u bob -a SHA -A scrubbed_pass_1 -x AES -X scrubbed_pass_2 h"),
    ("snmp-server user bob grp v3 auth md5 first1 priv aes 128 second1", "snmp-server user bob grp v3 auth md5 scrubbed_pass_1 priv aes 128 scrubbed_pass_2"),
    ("curl -u a:first1 -U b:second1 https://example.com/",
     "curl -u a:scrubbed_pass_1 -U b:scrubbed_pass_2 https://example.com/"),
])
def test_a_line_with_two_secrets(line, out):
    assert _scrub(line) == out


@pytest.mark.parametrize("line,out", [
    ("PGPASSWORD=%s psql -h db1 -U bob", "PGPASSWORD=scrubbed_pass_1 psql -h db1 -U bob"),
    ("mysql -p'it'\\''s %s' db", "mysql -p'scrubbed_pass_1' db"),
    ("password: 'it''s %s'", "password: 'scrubbed_pass_1'"),
    ("token: Bearer %s", "token: Bearer scrubbed_pass_1"),
    ("ALTER USER SYSTEM PASSWORD \"%s\"", "ALTER USER SYSTEM PASSWORD \"scrubbed_pass_1\""),
    ("CREATE USER 'x'@'%%' IDENTIFIED BY '%s'", "CREATE USER 'x'@'%%' IDENTIFIED BY 'scrubbed_pass_1'"),
    ("machine h login bob password %s", "machine h login bob password scrubbed_pass_1"),
    ("#3  0x0000564f in auth (user=0x55d0c0 \"bob\", password=0x55d0e0a1b2c3 \"%s\", n=1) at auth.c:3",
     "#3  0x0000564f in auth (user=0x55d0c0 \"bob\", password=0x55d0e0a1b2c3 \"scrubbed_pass_1\", n=1) at auth.c:3"),
    ("#4  0x0000564f in bind (ld=ld@entry=0x5, password=password@entry=0x55d0e0a1b2c3 \"%s\", n=1) at auth.c:3",
     "#4  0x0000564f in bind (ld=ld@entry=0x5, password=password@entry=0x55d0e0a1b2c3 \"scrubbed_pass_1\", n=1) at auth.c:3"),
    ("#5  bind (passwd=<optimized out>, passwd@entry=0x55d0e0a1b2c3 <buf> \"%s\") at auth.c:3",
     "#5  bind (passwd=<optimized out>, passwd@entry=0x55d0e0a1b2c3 <buf> \"scrubbed_pass_1\") at auth.c:3"),
    ("        passwd = 0x55d0e0a1b2c3 \"%s\"", "        passwd = 0x55d0e0a1b2c3 \"scrubbed_pass_1\""),
    ("bind_pw = @0x55d0e0a1b2c3: 0x55d0e0a1b2d4 \"%s\"", "bind_pw = @0x55d0e0a1b2c3: 0x55d0e0a1b2d4 \"scrubbed_pass_1\""),
    ("(user=x password=%s) failed", "(user=x password=scrubbed_pass_1) failed"),
    ('cmd="x --password=%s" y', 'cmd="x --password=scrubbed_pass_1" y'),
    ("trapsink -profile p 192.0.2.1:3162 %s", "trapsink -profile p 192.0.2.1:3162 scrubbed_pass_1"),
    ("mount -o rw,password=%s,noexec //h/s", "mount -o rw,password=scrubbed_pass_1,noexec //h/s"),
    ("https://example.com/?password=%s&x=1", "https://example.com/?password=scrubbed_pass_1&x=1"),
    ('connect system/"%s@x"@PRD', 'connect system/"scrubbed_pass_1"@PRD'),
    ("Driver={HDBODBC};UID=bob;PWD={%s;x@y z}}1};CS=PRD", "Driver={HDBODBC};UID=bob;PWD={scrubbed_pass_1};CS=PRD"),
    ("jdbc:sqlserver://db1:1433;user=bob;password={p@s;%s}", "jdbc:sqlserver://db1:1433;user=bob;password={scrubbed_pass_1}"),
    ("session[user]=bob&session[password]=%s&x=1 200", "session[user]=bob&session[password]=scrubbed_pass_1&x=1 200"),
    ("Array ( [password] => %s [x] => 1 )", "Array ( [password] => scrubbed_pass_1 [x] => 1 )"),
    ("/etc/app.ini:password = %s two", "/etc/app.ini:password = scrubbed_pass_1"),
    ("password=${DB_PASS:-%s}", "password=scrubbed_pass_1"),
    ("DB_PASSWORD=%s\\ xk\\ v /usr/bin/app", "DB_PASSWORD=scrubbed_pass_1 /usr/bin/app"),
    ("mysql -u root -p%s\\ xk9v shop", "mysql -u root -pscrubbed_pass_1 shop"),
    ("  user bob insecure-password %s\\ xk\\ v", "  user bob insecure-password scrubbed_pass_1"),
    ("  stats auth bob:%s\\ xk9v", "  stats auth bob:scrubbed_pass_1"),
    ("openssl rsa -passin pass:%s -passout pass:the", "openssl rsa -passin pass:scrubbed_pass_1 -passout pass:scrubbed_pass_2"),
    ("openssl x -passin pass: -pass pass:12 -k %s", "openssl x -passin scrubbed_pass_1 -pass pass:scrubbed_pass_2 -k scrubbed_pass_3"),
    ("echo 'bob:%s xk v' | chpasswd", "echo 'bob:scrubbed_pass_1' | chpasswd"),
    ('chpasswd <<< "bob:%s xk v"', 'chpasswd <<< "bob:scrubbed_pass_1"'), ('sqlplus "sys/%s as sysdba"', 'sqlplus "sys/scrubbed_pass_1 as sysdba"'),
    ("chpasswd <<EOF\nbob:%s xk v\nEOF\n", "chpasswd <<EOF\nbob:scrubbed_pass_1\nEOF\n"),
    ("chpasswd:\n  list:\n  - 'bob:%s xk v'\n", "chpasswd:\n  list:\n  - 'bob:scrubbed_pass_1'\n"),
    ("echo %s|kinit admin", "echo scrubbed_pass_1|kinit admin"), ("echo a1; echo %s | kinit x", "echo a1; echo scrubbed_pass_1 | kinit x"),
    ("printf '%%s\\n%%s\\n' '%s' 'b' | passwd bob", "printf '%%s\\n%%s\\n' 'scrubbed_pass_1' | passwd bob"),
    ("it can't connect with password='%s'", "it can't connect with password='scrubbed_pass_1'"),
    ('x: "bad password="%s"', 'x: "bad password="scrubbed_pass_1"'),
    ('bash -c "mysql -p\'%s\'" && echo "done"', 'bash -c "mysql -p\'scrubbed_pass_1\'" && echo "done"'),
    (r'{"log": "x password=\"%s\"", "stream": "stderr"}', r'{"log": "x password=\"scrubbed_pass_1\"", "stream": "stderr"}'),
    (r'{"log": "{\"x\": \"password=\\\"%s\\\"\"}", "y": 1}', r'{"log": "{\"x\": \"password=\\\"scrubbed_pass_1\\\"\"}", "y": 1}'),
    ("x \"-H 'token: %s'\" \"http://192.0.2.1/x\"", "x \"-H 'token: scrubbed_pass_1'\" \"http://192.0.2.1/x\""),
    ("token = dict(key=%s, secret=ab1)", "token = scrubbed_pass_1, secret=scrubbed_pass_2)"),
    ("mysql -e \"ALTER USER x IDENTIFIED BY '%s'\" \"a b\"", "mysql -e \"ALTER USER x IDENTIFIED BY 'scrubbed_pass_1'\" \"a b\""),
    ('"secret": ["%s", "ab1"], "x": ["y"]', '"secret": ["scrubbed_pass_1", "scrubbed_pass_2"], "x": ["y"]'),
    (r'{"log": "{\"secret\": [\"%s\", \"ab1\"], \"token\": {\"x\": 5}}\n"}', r'{"log": "{\"secret\": [\"scrubbed_pass_1\", \"scrubbed_pass_2\"], \"token\": {\"x\": 5}}\n"}'),
    ('"secret": [\n    "%s",\n    null\n  ]', '"secret": [\n    "scrubbed_pass_1",\n    null\n  ]'),
    ("{password: ['%s', 'ab1'], x: 1}", "{password: ['scrubbed_pass_1', 'scrubbed_pass_2'], x: 1}"),
    ('got token: {"access_token":"%s","expires_in":300}', 'got token: {"access_token":"scrubbed_pass_1","expires_in":300}'),
    ("credentials={'user': 'x', 'password': '%s'}", "credentials={'user': 'x', 'password': 'scrubbed_pass_1'}"),
    ('password: {"value": "%s"}', 'password: {"value": "scrubbed_pass_1"}'),
    (r'"app.conf": "host=db02\npassword=%s\nport=5432\n",', r'"app.conf": "host=db02\npassword=scrubbed_pass_1\nport=5432\n",'),
    (r'"x.conf": "auth_token = %s\r\nport = 5432\r\n"', r'"x.conf": "auth_token = scrubbed_pass_1\r\nport = 5432\r\n"'),
    (r'"x.conf": "password: |\n  %s\nport: 5432\n"', '"x.conf": "password: scrubbed_pass_1"'),
    ('["sh", "-c", "DB_PASSWORD=%s\\nls -l"]', '["sh", "-c", "DB_PASSWORD=scrubbed_pass_1\\nls -l"]'),
    ("Banner User:x CMD:isql -Ujdoe -P%s -w999 Area:Service Request (Build, Upgrade, CSR, no switch) x",
     "Banner User:x CMD:isql -Ujdoe -Pscrubbed_pass_1 -w999 Area:Service Request (Build, Upgrade, CSR, no switch) x"),
    ("isql -Ujdoe -P%s -w999 Area:Service Request (Build", "isql -Ujdoe -Pscrubbed_pass_1 -w999 Area:Service Request (Build"),
])
def test_the_rest_of_the_line_stays(line, out):
    out = out.replace("%%", "%")
    assert _scrub(line % PW) == out and _scrub(out) == out


@pytest.mark.parametrize("line,out", [
    ('{"password": 123456, "port": 5432}', '{"password": "scrubbed_pass_1", "port": 5432}'),
    (r'{\"db_password\": 123456}', r'{\"db_password\": \"scrubbed_pass_1\"}'), ("password: 123456", "password: scrubbed_pass_1"),
])
def test_a_number_in_json_gets_quotes(line, out):
    assert _scrub(line) == out and _scrub(out) == out


@pytest.mark.parametrize("line", [
    "[mail.example.com]:587 jdoe:%s", "[mail.example.com]:25 jdoe:%s", "[mail.example.com]:2525 jdoe:%s", "[mail.example.com]:2587 jdoe:%s", "[mail.example.com]:submission jdoe@example.com:%s", "db01:5432:shop:jdoe:%s",
    "*:*:*:jdoe:%s", ': RSA key.pem "%s"', 'carol : EAP "%s"', '"carol" : EAP "%s"', '192.0.2.1 jdoe : XAUTH "%s"', ': PIN %%smartcard "%s"'])
def test_the_rows_of_a_file_that_holds_only_passwords(line):
    for end in ("\n", "\r\n"):
        text = end.join(("# x", line, "", ""))
        assert _scrub(text % PW) == text % "scrubbed_pass_1"


@pytest.mark.parametrize("line", [
    "jdoe:*:1000:100:Jane Doe:/home/jdoe:/bin/bash", "jdoe:*:19000:0:99999:7:::", "users:*:100:jdoe",
    "[192.0.2.1]:587 open", 'sshd[1]: RSA key bits "2048" and more', "db01:5432:shop:jdoe"])
def test_what_only_looks_like_such_a_row(line):
    assert _scrub(line) == line


@pytest.mark.parametrize("text", [
    "root:$6$rounds=5000$" + "saltsalt$" + "aB3" * 28 + "ab:19000::",
    "user x password $5$saltsalt$" + "aB3" * 14 + "a",
    "x --password '$2y$10$" + "aB3" * 17 + "ab'",
    "\tenc cbc(aes) 0x00112233445566778899aabbccddeeff",
    "\tauth-trunc hmac(sha256) 0x00112233445566778899aabbccddeeff 128",
    "[client.admin]\n\tkey = AQ" + "00112233445566778899aB3aB3aB3aB3aB3aB3==",
    "Private-key-format: v1.3\nAlgorithm: 157 (HMAC_MD5)\nKey: QmFzZTY0U3ludGhldGlj\n",
    "# /etc/chrony.keys\n20 MD5 ASCII:%s\n21 %s\n\n#==[ next ]=====#\n" % (PW, PW),
    "# /etc/chrony.keys\r\n20 MD5 ASCII:%s\r\n21 %s\r\n\r\n" % (PW, PW), "x\r\n12 SHA256 ASCII:%s\r\n" % PW,
    "jdoe:{SHA}" + "aB3" * 9 + "=", "jdoe:{SSHA}" + "aB3" * 10 + "aB", "{SSHA}" + "aB3" * 10 + "aB\n", "# {SSHA512}" + "aB3" * 28 + "aB==",
    "jdoe:{PLAIN}%s:::::: x" % PW, "x {SMD5}" + "aB3" * 9 + "a==", "{PBKDF2-SHA256}10000$" + "aB3" * 7 + "$" + "aB3" * 14 + "a",
    "# the file alone\n1 SHA1 HEX:00112233445566778899\n 2 MD5 %s  # MD5 key\n10 AES128 HEX:00112233445566\n" % PW,
    "# ntp.keys\n1 M %s\n12 AES128CMAC %s\n13 AES-128-CMAC %s\n" % (PW, PW, PW),
    "nvme connect -t tcp --tls-key=NVMeTLSkey-1:01:" + "aB3" * 16 + ":", '"app" "md5' + "00112233445566" * 2 + '7788"',
    "PBKDF2 hash of your password is grub.pbkdf2.sha512.10000." + "00112233445566." * 2 + "7788",
    '"app" "SCRAM-SHA-256$4096:' + "aB3" * 7 + "a==$" + "aB3" * 14 + "a=:" + "aB3" * 14 + 'a="',
])
def test_keys_in_a_notation_of_their_own(text):
    out = _scrub(text)
    assert "scrubbed_pass_1" in out and secret_spans(out) == []
    for part in ("aB3aB3", "00112233445566", "QmFzZTY0", PW):
        assert part not in out


@pytest.mark.parametrize("line", [
    '<Server port="8005" shutdown="SHUTDOWN">',
    "PWD=/root", "OLDPWD=/home/x", "pwd=~", "First pass: Use", "pass: 3", "pass=12 fail=0", "bypass=1",
    "Spec store bypass: Mitigation; Speculative Store Bypass disabled", "ProxyPass /app http://192.0.2.1/",
    "password = $(cat /etc/x)", "password=`cat /etc/x`", 'password="${DB_PASS}"', "password=$1", "password=$dbPassword",
    "password=xxxxxxxx", "token = {", "password = [", "password: |", "PasswordAuthentication yes",
    "ssl_private-key: /etc/ssl/x.pem", "private-key = server.key", "community: public", "snmpwalk -v2c -c public h",
    "exit code: 1", "public key: ssh", "primary key=id", "xyz3Pw==", "abcpw=\n", "if password == other",
    "mysql -u root -p mydb", "mysql --port=3306", "ss -plnt", "mkdir -p /tmp/x", "snmpd -c /etc/snmp/snmpd.conf",
    "curl --user-agent a:b", "curl -s https://example.com/a:b", "net -U bob", "x --token-file /etc/x",
    "see --delete-secret-key maybe", "the --test-token option.", "use --new-token or --new-secret", "x --signing-key /Backup/a.pem",
    "The --set-credential= switch.", "x --storepass -v", "/etc/passwd:bob:x:1000", 'pass = decrypt("x")', "credentials = self._load(",
    "private_key = load_key(key_id, passphrase=None)", "pw = getpwuid(st.uid)", "x --owpass= -n 1", "x.Credentials: The",
    'credential = Login(b"a", b"b")', "private_key = random_bytes(12)", "rows have to be identified as trusted here", "tool --secret /run/x",
    "rocommunity public", "com2sec local localhost private", "snmp-server community public RO", "snmp-server host 192.0.2.9 version 2c public",
    "snmp-server host 192.0.2.9 version 3 priv bob", "snmp-server enable traps snmp authentication", "enable password authentication",
    "# enable password logins", "enable password (optional)", "username and password are required", "username and password (if any)", "username bob privilege 15",
    "username bob password policy", "fence_apc -a 192.0.2.9 -c apc> -n 3", "fence_ipmilan -P -a 192.0.2.9", "fence_apc_snmp -a 192.0.2.9 -c public -n 3",
    "the community string is x", "racadm set iDRAC.Users.2.Password", "racadm getconfig -g cfgOobSnmp -o cfgOobSnmpAgentCommunity | tee x",
    "bcp x in y -P", "hponcfg -w /tmp/x", "net ads password bob@EXAMPLE.COM -U adm", "net rpc user add bob -U adm", "net user info bob", "the isql utility is used",
    "isql -v HDBODBC", "redis-cli --no-auth-warning ping", "redis-cli auth", "redis-cli config get requirepass", "cibsecret set ipmi_node1 passwd",
    "cibsecret get ipmi_node1 passwd", "cibsecret stash ipmi_node1 passwd", "wpa_cli password 0", "wpa_cli set_network 0 ssid x", "unrar x -p a.rar", '[ -z "$x" ]',
    "sapgenpse export_p12 -z", "ansible-vault encrypt_string --name x", "vault operator unseal", "wget -W 5 x", "defAuthMasterKey 0x", "user in password file so that",
    "auth_passthrough on", "neighbor 192.0.2.1 remote-as 65000", "PublicKey = abc", "sig_key: 3B:2A",
    "$1$2$3$4$5$6", "Key: QmFzZTY0U3ludGhldGlj", "1 MD5 abc", "enc key 0x00112233445566",
    "accesskey=\"s\"", "token-type: jwt2", "reg_code:", "password=\nnext=1",
    "the disk is identified by its serial", "a user session identified by the PID", 'identified by "jamesh"', "identified as 'Linux'",
    "Xvnc -passwd /root/.vnc/passwd", "openssl x -passin env:PW", "openssl x -passin file:/root/pw",
    "cryptsetup --test-passphrase luksOpen /dev/sda1 x", "gpg --no-ask-password Foo", "grep -Pw 'a|b' x",
    "* gnutls [PSK]: Support server keys", "--community=[community]", "the literal password:</p><pre>",
    'local pwd="${PWD/#$HOME/~}"', "`systemd.import_credentials=no` on the kernel command line",
    "Failed password for root from 192.0.2.1 port 22 ssh2", "Failed password for invalid user admin",
    "[ $$(pwd) = %S ] && exit 9;", "x509: authtok): password changed", "check_mysql -H h -p 3306",
    "sasl_passwd:600", "/bin/login -p -- root", "mount //h/s -o credentials=/root/.smb,rw", "xx/abcPw=\"",
    'p = getpass("New password:")', "read -s -p 'New password: ' x", "cgi(['password=', 'port='])",
    "ptr = *(u32 *) 0xfffffffcab", "parse the token=, label=", "login and passwd are", "sg_emc_trespass: new",
    "GOOGLE_APPLICATION_CREDENTIALS=/path/to/key.json", "passwd: files sss", "passwd: compat",
    "bob ALL=(daemon) NOPASSWD:/usr/bin/whoami,/bin/ls", "%wheel ALL=(ALL) NOPASSWD: /usr/bin/zypper",
    "Defaults listpw=never", "vipw: fixed race condition", "driver_ipw: updated driver", "- mkpasswd: removed,",
    "bob ALL=(ALL) NOPASSWD: WEB_CMDS", "- htpasswd: bsc#1234567\n", "rootPasswd: true", "admin-passwd: not changed now",
    "* MasterPasswd: new lens to parse x1",
    "credential = DefaultCredential()", "auth-user-pass: add support for inline files", "SetCredential = [...];",
    '$env:APP_CREDENTIALS="C:\\path\\key.json"',
    "passwd: Module is unknown", "LoadCredential=tls.key:/etc/ssl/private/key.pem", "ImportCredential=agetty.*",
    "credentials: /root/.aws/credentials", "/etc/passwd:12:bob:x:1000:100::/home/bob:/bin/bash",
    "aws_secret_access_key = Qx7vB2mK9pLdQx7vB2mK9pLd", "set_client_credentials2: Added",
    '"private_key": "-----BEGIN PRIVATE KEY-----\\nMII"',
    "sshpass -e ssh -p 2222 bob@192.0.2.8 uptime", 'a0="sshpass" a1="-e" a2="ssh" a3="-p" a4="2222"',
    "mysqldump --all-databases > /b/x.sql && cp -pr /b/x.sql /c", "docker run --name mysql -p 3306:3306 x",
    "podman login registry.example.com && podman run -d -p 15000:5000 registry:2",
    "SUSEConnect --cleanup && rm -r /var/cache/zypp", "curl -sk https://example.com/a:b", "htpasswd -n bob",
    "neighbor 192.0.2.1 send-community both", "      Community: 65000:100 65000:200", "PASS: test_1 ok",
    "failed to get credentials: NoCredentialProviders: no valid providers in chain. Deprecated.",
    "SSLCipherSuite HIGH:!aNULL:!MD5:!PSK:!aECDH:!SRP", "PASSWORD_MIN_LEN=8", "PASS_MAX_DAYS 99999",
    "[[ $password =~ ^x ]]", '[ "$password" == "x" ]', "($password=~/^x/)", "if ($password=='x')",
    "app --password -h host", "mysql -p -h host", "app --password <password>", "echo hello | passwd",
    'echo "$PW" | passwd --stdin bob', "$USER1$=/usr/lib/nagios/plugins", "login with password disabled",
    '# MONITOR <system> <powervalue> <username> <password> ("master"|"slave")',
    "  check_ntlm_password:  Authentication for user [x] -> [x] FAILED with error NT_STATUS_WRONG_PASSWORD, authoritative=1",
    "  check_ntlm_password:  Checking password for unmapped user [X]\\[x]@[H] with the new password interface",
    "failed to call wbcCheckTrustCredentials: WBC_ERR_WINBIND_NOT_AVAILABLE", 'APACHE_SERVERTOKENS="ProductOnly"',
    "setup NETLOGON credentials: NT_STATUS_ACCESS_DENIED", "Could not fetch machine password: NT_STATUS_CANT_ACCESS_DOMAIN_INFO",
    "Failed to init credentials: Preauthentication failed", "Failed to init credentials: Cannot contact any KDC for realm 'X.Y'",
    "passwd: Authentication token manipulation error", "Failed to query password: Permission denied", "Failed to query password: Timer expired",
    "Enter password: ERROR 1045 (28000): Access denied for user 'x'@'h' (using password: YES)",
    "failed to fetch anonymous token: unexpected status: 403 Forbidden", "password: Operation not permitted",
    'monitor  -r 60 -e linkUpTrap "Generate linkUp" ifOperStatus != 2', "#run-credentials-user = root",
    "# password-db = passwd", "handlers[token] = handler", "[credentials] => Array", "[token] => App\\Token Object", "if token =~# '[a-z]'", "if token ==# 'fun'",
    "gnutls-serv --priority NORMAL:+ECDHE-PSK:+PSK:+SRP",
    "     queue_0_rx_xdp_pass: 0", "     rx0_xdp_pass: 123456", "parm:           lbpw:Load Balancing Per Watt (LBPW) support (int)",
    "/sys/module/amdgpu/parameters/lbpw=-1", "LU_USERPASSWORD = !!", "password: ~", 'password="[hidden]" token="[REDACTED]"',
    '{"token":"[FILTERED]"}', "password=[*****]",
    "user=bob last_login=2026-12-23T12:34:56Z status=ok", "last_login=12:34:56", "last_auth=2026-12-23T12:34:56+01:00", "pam_auth=sssd:x",
    "smtp_auth=login:plain", "require_auth=scram-sha-256:md5", "LAST_LOGIN=2026-12-23T12:34:56Z", "reading creds file:x",
    "creds and/or token missing", "invalid creds for/of user", "drop creds uid/gid mismatch", "CIFS: creds cifs.spnego:x",
    "/usr/bin/proxy -c proxy.conf", "/usr/sbin/snmpd -LS0-6d -Lf /dev/null -c snmpd.conf -p /run/snmpd.pid", "snmptrapd -c x.conf -A -Lsd",
    "curl -x http://proxy -X POST http://x/", "curl http://proxy -X POST -A Mozilla/5.0", "wget -e http_proxy=proxy -X /tmp",
    "docker run --name proxy -a stdout nginx -c nginx.conf", "net -a foo%bar", 'echo "$USER:$PASS" | chpasswd',
    'printf "%s\\n" "$PW" | passwd --stdin root', "printf '%s:%s' \"$u\" \"$p\" | chpasswd", "echo ${user}:${pass} | chpasswd",
    "  --password=PASSWORD  Password to use when connecting to server.", "      --password string            Password",
    "  -p, --password string   Password", "  --token TOKEN         the token to use", "      --secret-key SECRET_KEY   AWS secret key",
    "usage: foo [-h] [--password PASSWORD] [--api-key API_KEY] [--secret SECRET]", "password: required", "Token: expired", "token=expired",
    "secret: optional", "New password: Retype new password: passwd: password updated successfully",
    "BAD PASSWORD: it is based on a dictionary word", "BAD PASSWORD: The password is shorter than 8 characters",
    "Password: BAD PASSWORD: is too simple", "\tPower-On Password: Disabled", "    Power-on Password: 0x00 (Disabled)",
    "    Admin Password: 0x02 (Not Implemented)", "pam_unix(passwd:chauthtok): password changed for bob", "(gdm-password:auth)",
    "max_tokens=4096", "tokens = new_tokens[0:start] + rest", "def f(self, service: str, password: str) -> None:", "def f(password: bytes):",
    "@type tokens: L{int}", "a private key: For v4 keys we", "`crm_resource` - Pass set name and id to", "nmcli --show-secrets connection show x",
    "secrets = vault.secrets",  "tokens: none left", "imagePullSecrets: [{\"name\": \"regcred\"}]", "PRIMARY_KEY=id", "SSH_KEY=/root/.ssh/id_rsa",
    "RESET_PIN=17", "passwd sha512", "pam-password 1.1.5-150000.3.1", "send \"yes\\r\"", "user=12%,sys=3%",
    "GET /mount?user=bob%40example.com HTTP/1.1", "GET /x?userid=CORP/bob HTTP/1.1", "GET /x?key=name HTTP/1.1",
    "make target linux/amd64", "cp: target sys/kernel is not a directory", "bind mount target sys/fs/cgroup", "connect sys/fs/cgroup", "connect stdin/stdout", "exp odd/even", "connect / as sysdba", "connect to host/db1.example.com@EXAMPLE.COM",
    "target HTTP/web1.example.com@EXAMPLE.COM", "SET PASSWORD FOR 'bob'@'%' TO RANDOM", "how to set password for a user",
    "cookie=0x0, duration=12.3s, table=0", "the mkpasswd command is", '"Path": "/usr/bin/x", "Args": ["-p", "80"]', "crm_resource -p target-role -v Started",
    "htpasswd -c /etc/x/users bob", "smbpasswd -a bob", "dig -y key1 h", "db2 connect to PRD user db2prd",
    "The following password policies are available:\n  sha512-crypt\n", "[global]\npassword server = dc1\n", "Password for the root user (optional):\nRetype it:\n", "Use the following password for bob: the one of 2026",
    "a temporary password is required for bob: see\nhttps://example.com/x1", "The generated password is case-sensitive.",
    "The generated password for bob:\n\nusage: x\n", "The generated password for bob: see the mail", "Password for bob@EXAMPLE.COM: kinit: x",
    "#1 /x/y.php(9): mysqli_connect('db1', 'shop', NULL, 'x')", "#1 /x/y.php(9): ldap_bind(Resource id #3)",
    "#0 /x/y.php(3): oci_connect('bob', Object(SensitiveParameterValue), 'db1')", "#0 /x/y.php(3): mysqli->connect('db1', 'bob', '')",
    "su - hdbadm <<EOF\nHDB info\nEOF\n", "sudo tee /etc/x <<EOF\nmode = 1\nEOF\n", "passwd bob <<EOF\n$PW\n$PW\nEOF\n",
    "yes | passwd bob", "yes n | rpm -e x", "yes $PW | passwd bob", "echo x1 | git hash-object --stdin", "echo x1 | grep -f - /etc/passwd",
    "yes y | cryptsetup luksFormat /dev/sda1 key", "echo $x | base64 -d", "password=$(echo $x|cut -d: -f2)", 'password="$(echo "a $x" | cut -d\' \' -f2)"',
    'echo -e "d /root/.ssh 0750 root root - $(ssh-add -L | base64 -w 0)" | base64 -w 0', "cat x | base64 -d", "echo x1 | sudo -u bob ls -l",
    "password:\n  type: string\n", "secret:\n  secretName: db1\n", "passwd:\n  users:\n", "password:\n- abc12345\n", "password: |-\nabc12345\n",
    "tls.key: |\n  -----BEGIN CERTIFICATE-----\n  MII\n", "  token:\n  file: /x\n", "secret:\n    - abc12345\n",
    "admin_password:\n  user.present\n", "    passwd:\n        x\n",
    '- value: abc12345\n  name: A\n- name: DB_PASSWORD\n  valueFrom: b\n- value: abc12345\n  name: B\n', "value: abc12345\nspec:\n  name: db_password\n",
    '[{"value": "abc12345"}, {"name": "DB_PASSWORD"}, {"value": "abc12345"}]', "- value: abc12345\n  user:\n    name: db_password\n",
    ".BI \\-\\-secret \\ args", ".B \\-\\-token\\-secret={ SECRET[,COUNTER] | @FILENAME }", "the name: password, a word", "key: password, or none\nvalue 5\n",
    "ssl.key=/path", "cache.key=abc12345", "primary key: id123456", "foreign key = abc12345", "public key: abc12345", "key: abc12345",
    "The API key: see the manual", "Session key: aes256-cts-hmac-sha1-96", "master.key: OK", "server/private.key: PEM RSA key", "license key: none yet", "api.key=/etc/x.key",
    'variable "db_password" {\n  type = string\n}\nvariable "zone" {\n  default = "a1"\n}\n', 'output "admin_password" {\n  value = "${var.pw}"\n}\n',
    'password_confirm: true', '{"password_confirmation":["can\'t be blank"]}', "openssl rsa -in x -passout env:PW -out y", "openssl rsa -in x -passout stdin -out y",
    "SAPROUTER=/H/h1/S/3299/H/h2/S/3200", "/H/h1/W//H/h2", "/srv/h/x1/w/y1/z",
    "Private-Key: (2048 bit, 2 primes)", "RSA Private-Key: (2048 bit, 2 primes)", "    Private-Key: (256 bit)",
    "Loaded cert 'x signing key: 3fb077b6cebc6ff2522e1c148c57c777c788e3e7'", "session key: 128 bits", "activation keys: are sent", "area code: a1b2c3d4", "user: [:name, :pw1, :pw2, :root_pw, :autologin]",
    "set(name='Credential A',\n    value='Failure b')\nset(name='Credential A',\n", "x(  name='a',\n    value='abc12345')\n    name='password'\n",
    "curl -b /tmp/jar -E /etc/x.pem https://example.com/a:b=c", "curl --negotiate -u : https://example.com/", "fence_xenapi -s https://h1 -o list",
    "ipa-client-install -p admin -U", "tail -s 5 x", "ab -A 5 -P 6 h/a:b", "ctr run --user 1000:1000 docker.io/library/x:1 y",
    "sudo tee /etc/x <<< 'mode = 1'", "cat >>/etc/passwd <<< 'bob:x:1000:'",
    "with passwd bob <<EOF\nyou can\n", "cat >>/etc/passwd <<EOF\nabc1\nEOF\n", "cat <<EOF >passwd\nabc1\nEOF\n",
    "Token::next", "  return parser::token::PAIR;", "x = Token::Reader2::open", "token ::= '.'",
    'print "Token: ", $x, "\\n";', '[b"Password:", b"Username:"]', '<b id="Credential="><i class="x">', '"password: "} | {9;"XYZ"}',
    "bob ALL=(ALL) PASSWD: ALL", "%wheel ALL = PASSWD : ALL , NOPASSWD : /usr/bin/apt-get", "bob ALL=(ALL) PASSWD: WEB_CMDS",
    "username:passwd:UID:GID:full_name:directory:shell", "- vipw: SElinux context x", "* Passwd: Refactor of x", "- chpasswd: bsc#1234567",
    '"passwd": opts.pop("mysql.password", None),', "'compass': 0x263C,", "sg_emc_trespass: Y1", r"\-\-password=\fR",
    "{SHA} and {SSHA} are the schemes", "{MD5}: %s", "\\usepackage{SHA}[abcdefghijklmnopqrstuvw]", "{PLAIN} text",
    "#4  auth (password=password@entry=0x7ffc12345678, n=1) at auth.c:3", "#4  auth (passwd=<optimized out>, passwd@entry=0x7ffc12345678) at auth.c:3",
    "#3  auth (user=0x55d0c0 \"bob\", passwd=<optimized out>, secret=<error reading variable: x>) at auth.c:3", "    pw = <optimized out>",
    "#4  0x0000564f in auth (host=0x0, password=0x7ffc12345678, token=0x7ffc12345679) at auth.c:3", "    password = <error: Cannot access memory at 0x8>",
    "Invoked with name=user1 password=NOT_LOGGING_PARAMETER update_password=on_create password_lock=None", "update_password=always",
    '"password": "VALUE_SPECIFIED_IN_NO_LOG_PARAMETER"', "- password: XXX-REDACTED-XXX", "token: REDACTED", "    password: DATA+OMITTED",
    r'msg="failed to fetch oauth token: Post \"https://auth.example.com/token\": dial tcp 192.0.2.9:443: connect: connection refused"',
    'cannot fetch token: Post "https://login.example.com/oauth2/token": context deadline exceeded', "Get https://auth.example.com/token: EOF",
    'Post "https://login.example.com/oauth2/token": x509: certificate signed by unknown authority',
    'failed to list *v1.Secret: secrets is forbidden: User "x" cannot list resource "secrets"', "Failed to watch *v1.Secret: Unauthorized",
    'failed to get secret: secrets "db" not found', "failed to load token: open /var/lib/x/token: no such file or directory",
    "error verifying token: token contains an invalid number of segments", "error verifying token: signature is invalid",
    "could not get token: [Errno 111] Connection refused", "Failed to get password: java.net.ConnectException: Connection refused",
    "unable to read password: EOF", "Unable to renew the token: HTTP 503 from x", "failed to parse secret: asn1: structure error: tags do not match",
    "rejected token: rpc error: code = Unauthenticated", "login error: password: no password supplied",
    'validating token: tokenreviews.authentication.k8s.io is forbidden: User "x" cannot create resource "tokenreviews"',
    "cp: cannot stat '/etc/passwd': No such file or directory", "bash: 'passwd': command not found", "passwd: user1, user2 not found",
    "# Note that if you set a bindpw you should check the permissions of this file", "# The rootpw directive", "see slapd.conf: rootpw is not set",
    "# bindpw should not be readable", "ldapsearch -D cn=admin -W -x",
    "WARNING! Using --password via the CLI is insecure. Use --password-stdin.", "mysqldump: [Warning] the --password option is deprecated",
    "error: --password requires an argument", "error: argument -p/--password: expected one argument", "mech-dump handles --password arguments for sites",
    'login_password: "{{ vault_db_password }}"', "- password: {{ salt['pillar.get']('mysql:password') }}", "password: ${{ secrets.DB_PASSWORD }}",
    "password: {{ .Values.auth.password | quote }}", 'self.password = os.environ["DB_PASSWORD"]', "  password = var.db_password",
    "conn = connect(user=user, password=self.password)", "command=/usr/bin/app --password=%(ENV_DB_PASSWORD)s", "password=%DB_PASSWORD%",
    '"passwd": data.gr_passwd,', '"password": config["password"],', "$x->password = $this->password;", "password = os.getenv('DB_PASSWORD')",
    "password: process.env.DB_PASSWORD,", "password = module.db.admin_password",
    "password = opts.get('password')", "password=self.password.strip(),", "podman run -d --replace --name app -e A=b --secret erp-db x",
    'password = getpass("Password: ")', "--password=$OCF_RESKEY_test_passwd",
    "podman run -d --secret erp-db,type=env,target=DB_PASSWORD x", "podman run --secret=erp-db,type=mount,mode=0400 x", "docker build --secret id=npmrc,src=/x .",
    "docker service create --name redis --secret my_secret_data redis", '["podman", "run", "--rm", "--secret", "erp-db", "x"]',
    '{"CreateCommand": [\n  "podman",\n  "run",\n  "--secret",\n  "erp-db,type=env"\n]}', "Error: no such secret: erp-db",
    "x type=cifs user=svc:group and user=bob:x",
    "Secret=erp-db,type=env,target=DB_PASSWORD", "existingSecret: erp-db-login", '  passwordSecret: "erp-db-login"', "secretName: web-tls",
    "      DB_PASSWORD:  <set to the key 'password' in secret 'erp-db-login'>  Optional: false",
    "smbpasswd -a bob; systemctl restart smb", "smbpasswd -a bob 2>&1 | tee x.log", "smbpasswd -a bob <<EOF", "htpasswd -b /etc/x bob; ls -l",
    "samba-tool user create bob; ls -l", "rabbitmqctl add_user bob 2>&1", "mysqladmin -u root password 2>&1", "mysql -u root --password 2>/dev/null",
    "mysqldump --password >/tmp/x", "hdbsql -u x -p 2>&1",
    '{"password": ["This field is required.", "invalid"]}', r'\"secret\":{\"defaultMode\":420,\"secretName\":\"web-tls\"}', r'"x": "password=\nport=5432\n"',
    '"logins": {"password": 12, "publickey": 40}', "passwd: 12", '"credentials": ["login", "password"]',
    'Failed to get token: {"error": "invalid_client"} (401)', r'x="secret={\"id\": 5}"', "server=h;password={0}", 'f"token={token}"', '<ADD_USER PASSWORD="{1}">',
    "- {name: certs, secret: {secretName: web-tls}}", 'openssl x -passout "pass:$PW" -passin pass:${PW}',
    "nss_base_passwd\tou=ou_1,DC=dom1,DC=aaa?one", "rfc/reject_expired_passwd = 0", "log_passwd = 1", "validate_password = ON", "secure_password=off",
    # a temporary file whose random name ends in a key word
    "info: Reading cluster configuration file /var/lib/pacemaker/cib/cib.AbCpSk (digest: /var/lib/pacemaker/cib/cib.GhIjKl)",
    # formats, and the addresses they print behind token
    r'drivers/x.c:12 [mod]f =_ "x password = 0x%04x\012"', r'"  lib_token= 0x%x class id=%hd"', r'"Address of the context token:  0x%x \n"', "psk = addr: 0x%04x",
    "password = addr: 0x%04x", 'password="0x%lx"', "x password=0x%x, flags=0x%x", r'"token = %d\n"', "password = %08x", "token: %p", "token 0x%x:0x%x",
    "lib_token= 0x1a2b3c4d5e class id=1", "lib_token=0x0x1a2b3c4d5e1 class id=1", "library token = 0x0x1a2b3c4d5e1f, class id = 0x12.", "Creating, token = 0x12345678", "\tChange Token: 0x12345678", "token=0xffff8881a2b3c4d5, x", "(token: 0x12345678)",
    r'drivers/x.c:13 [mod]f =_ "x token = %pK\012"', r'"x token = %pI4:%d\n"', "token = %px", "token = %pM", "token = %pISpc", "token = %*ph", "token = %5.2f",
    "token = %c%c", "token = 0x%x%s", "token = %d%s", "token = [0x%x]", "token = (%x)", "token = 0x%x!", "password = %.*s", "token = %d, id=%d",
    "x psk = addr: 0x%04x", "lib_token= 0x%x class id=%hd", "psk = 0x%x (%s)",
    "x --token 0x12345678", "token 0x12345678", "<token>0x12345678</token>", '<x name="token" value="0x12345678"/>', '["x", "--token", "0x12345678"]',
    # a credentials file in a URL that is part of another text
    '<message type="error">[x|https://updates.example.com/repoindex.xml?cookies=0&amp;credentials=Basesystem_Module_15_SP6_x86_64&quot;: x</message>',
    "&quot;https://updates.example.com/r?cookies=0&amp;amp;credentials=SUSE_x86_64&quot;", "https://updates.example.com/r?cookies=0&amp;credentials=SUSE_x86_64",
    "https://updates.example.com/r%3Fcookies%3D0%26credentials=SUSE_x86_64", r'"https://updates.example.com/r?cookies=0\u0026credentials=SUSE_x86_64"',
    # an empty value and the next key, the password every live image has, a type in Python, a field of Ruby with nothing in it
    "proxy-passwd= proxy-user=", "x proxy-passwd= proxy-user=bob", "linux initrd=x live.password=linux quiet", "live.password=linux",
    "        self._password: str = password", "def f(user, password: str = password, x=1):", "#<Users::Password: @value=nil>",
    "x CMD:ps -P 12 Area:x", "x:isql -w999 (Build, Upgrade)", "recommand:isql -P x",
])
def test_lines_that_stay(line):
    assert _scrub(line) == line


@pytest.mark.parametrize("line, value", [
    ("Creating, token = %s", "0x12345678"), ("x --token %s", "0x12345678"), ("lib_token= %s id=1", "0x1a2b3c4d5e class"), ('["x", "--token", "%s"]', "0x12345678"),
])
def test_an_address_that_an_older_mapping_holds(line, value):
    s = PasswordScrubber(mappings={"password": {value: "scrubbed_pass_7"}})
    assert s.scrub(line % value) == line % "scrubbed_pass_7"
    assert s.scrub("token = 0x87654321") == "token = 0x87654321"


@pytest.mark.parametrize("text", [
    '- {name: DB_PASSWORD, value: "%s"}', "- {name: DB_PASSWORD, value: %s}", "- { value: %s, name: DB_PASSWORD }", "Name=DB_PASSWORD,Value=%s",
    '- value: "%s"\n  name: DB_PASSWORD\n', "- value: %s\n  type: a\n  name: DB_PASSWORD\n", "- value: |-\n    %s\n  name: DB_PASSWORD\n",
    '{"environment":[{"value":"%s","name":"DB_PASSWORD"}]}', '[{\n  "value": "%s",\n  "name": "DB_PASSWORD"\n}]',
    r'"x": "[{\"value\":\"%s\",\"name\":\"DB_PASSWORD\"}]"', "- name: DB_PASSWORD\n  value: %s\n- name: B\n  value: b\n",
    "- name: A\n  value: a\n- value: %s\n  name: DB_PASSWORD\n- value: b\n  name: B\n",
    # parameters of Azure, outputs of Terraform
    '{"adminPassword": {"value": "%s"}, "b": {"value": "b"}}', r'"x": "{\"adminPassword\":{\"value\":\"%s\"}}"',
    '"db_password": {\n  "sensitive": true,\n  "type": "string",\n  "value": "%s"\n},\n"b": {"value": "b"}',
])
def test_the_value_of_a_name_before_or_behind_it(text):
    assert _gone(text % PW) == text % "scrubbed_pass_1"


@pytest.mark.parametrize("text", [
    "stringData:\n  password: |-\n    %s\n  user: bob\n", "  db_password: >-\n    %s", "password:\n  %s\n", "- token: |  # x\n    %s\r\n", "password: |2-\n   %s\n",
    'api_key:\n  "%s"\n', "'secret':\n    '%s',\n", '  "db_password": |-\n    %s\n', "- name: DB_PASSWORD\n  value: >-\n    %s\n", "  passphrase: |+\n     correct horse %s\n",
])
def test_the_value_on_the_line_below(text):
    out = _gone(text % PW)
    assert out == text.replace("correct horse ", "") % "scrubbed_pass_1"


@pytest.mark.parametrize("text", [
    "chpasswd:\n  list: |\n    root:%s\n    bob:%s\n  expire: false\n", "chpasswd:\n  expire: false\n  list:\n  - root:%s\n  - 'bob:%s'\n",
])
def test_the_password_list_of_cloud_init(text):
    assert _gone(text % (PW, PW)) == text % ("scrubbed_pass_1", "scrubbed_pass_1")


def test_verify_and_the_scrubber_agree():
    from supportutils_scrub.verify import _find_secrets
    stays = next(m for m in test_lines_that_stay.pytestmark if m.name == 'parametrize').args[1]
    # a key pair and an AWS key are the token scrubber's
    assert [line for line in stays if '\n' not in line and list(_find_secrets(line))] == [
        "aws_secret_access_key = Qx7vB2mK9pLdQx7vB2mK9pLd", '"private_key": "-----BEGIN PRIVATE KEY-----\\nMII"']
    for line in ("PASS=abc1 x", "db_pass: %s" % PW, "private-key = %s" % PW, "credentials: %s" % PW, "password=~%s" % PW,
                 "userPassword:: %s" % PW, "passwd: Sommerwind", 'password=\\"%s\\"' % PW, "password = b'%s'" % PW):
        assert list(_find_secrets(line)), line
    for line in ("+bindpw %s", "/etc/ldap.conf:bindpw %s", "ldapsearch -x -w %s"):
        assert list(_find_secrets(line % "Sommerwind")), line
    assert not list(_find_secrets("ldap -W " * 9))
    assert takes_linear_time(lambda text: list(_find_secrets(text)), "ldap -W " * 40_000)
    assert not list(_find_secrets('bindpw "scrubbed_pass_1", b=2'))


def test_one_long_line_takes_linear_time():
    import time
    n = 200_000
    for unit in ("password=x ", 'password="', "mysql -", "--a-", "$1$", "pw=(", "x=password=", "password=" + " " * 50,
                 'name="password" ', "stats auth ", "sshpass a ", '"password=', "password=a,", ")", ",;",
                 ":ommysql:a,b,c,", "X_CREDS=a:", "X_LOGIN=a:", "curl -u a:", "--password (", "echo a\\na", "\\n- -p", 'value="a" name="password" ',
                 '"Path":"a","Args":["b"', '\\"a\\",[', "assword:send ", "password%3d", "<x name='password'>", "identified by ", "a0=x a1=-p",
                 "password:\n  ", "- value: a\n  name: password\n", "- [ mysql, -p, ", "passwd <<A\n", "a\\ ", "api key: ",
                 "/H/a/W/a", ";password={", "password]=x&", "password=$(echo a|", "set password for ", "connect a/", 'output "password" {', "assword for ",
                 "--[sqlplus -s ", "app --password " + "," * 150_000, "\\\n -p", "docker run -a" + "\\" * 12 + "b --secret x ", "echo a|", "echo 'a:|' | chpasswd ", "mysqladmin a ", 'value=--a-"password":DHHC-1:00:', '"password=$6$a*) 0xauthorization=["',
                 "a0=", "\n" + " " * 199_980 + "masterauth ", "\necho" + " -echo" * 5000 + "|passwd" + "\n" * 160_000, "${a/", "user=a:", "user=a:b;", "user=a:b@", 'user="a:b', 'user="a:b" ', "--user a:Geheim77x ", "- --user\n- a:Geheim77x\n", "- --user\n", "--user \\\n", "--user " + " " * 999, "--user\", " + "\n" * 999, "'user=\"" + "a " * 99, "user='a':'b", "user='a':'b' ", "--user" + "\\" * 9999, "?user=a:b&", "user =", "login" + " " * 999, "user=a:" + "Ab1!" * 40_000 + ":", "0x%x a ", "%d a=%d ", "%d:"):
        assert takes_linear_time(secret_spans, "password=" + unit * (n // len(unit))), unit
    for unit in ("secret ", "user a password b "):
        assert takes_linear_time(secret_spans, unit * (500_000 // len(unit)), 4), unit
    start = time.process_time()
    secret_spans('\\"docker\\", \\"run\\", ' + '\\"-e\\", \\"A=1\\", ' * 12 + '\\"x\\", \\"--secret\\", \\"dbpass\\"')
    assert time.process_time() - start < 1


@pytest.mark.parametrize("quote", ["'", '"', ""])
def test_what_can_only_be_a_password_behind_p_of_any_script(quote):
    line = f"sh /root/install/install-master.sh -s HA3 -i 10 -p {quote}Winter7@2026{quote} -n web01"
    out = PasswordScrubber().scrub(line)
    assert "Winter7" not in out and out.endswith(f"{quote} -n web01"), out


@pytest.mark.parametrize("line", [
    "run.sh -p '8080:80' x", "run.sh -p '/Srv/data1' x", "run.sh -p 'Release2026' x", "run.sh -p Web07@Host1 x",
    "ps -p '1234' x", "$token = lc($Token7);", "x: if (lc($token) eq 1)", "run.sh -p Web07@Host1/x y", "run.sh --no-p Winter7@2026 x", 'mkdir -p "$Dir1/@x" x', "nft -p 'Tcp7 @all' x", "run.sh -p '${Pw1}@x' x", "run.sh -p 'Pw7@x' x"])
def test_another_value_behind_p_of_a_script(line):
    assert PasswordScrubber().scrub(line) == line


# --- rows without a word for it, which the file they are in explains -------

_KEY = "Qx7vB2mK9pLdRt" * 5


@pytest.mark.parametrize("line", [
    "root_password_sha2 = " + "0a1b2c3d" * 8, "#root_password_sha2=" + "0a1b2c3d" * 8, "password_sha256: " + "0a1b2c3d" * 8,
    "mka-cak=00112233445566778899aabbccddeeff", "[macsec]\nmka-cak-flags=0\nmka-cak=00112233445566778899aabbccddeeff\nmka-ckn=0011\n",
    "macsec.mka-cak:       00112233445566778899aabbccddeeff", "  mka_cak=00112233445566778899aabbccddeeff",
])
def test_digits_behind_a_name(line):
    out = _scrub(line)
    assert "0a1b2c3d" not in out and "00112233" not in out and "scrubbed_pass_1" in out, out
    assert secret_spans(out) == [] and _scrub(out) == out
    assert "mka-ckn" not in line or "mka-ckn=0011\n" in out and "flags=0" in out


@pytest.mark.parametrize("line", [
    "password admin %s", "  password admin %s  ", "#password admin %s", "# password admin %s", 'password "admin" "%s"', "password admin '%s'",
    'set superusers="admin"\npassword admin %s\n', "$ActionLibdbiPassword %s", "#$ActionLibdbiPassword %s", "$ActionLibdbiPassword %s # of the database",
    '{default_pass, <<"%s">>}', '[{rabbit,[{default_user,<<"joe">>},{default_pass, <<"%s">>},{loopback_users,[]}]}].', '%% {default_pass, <<"%s">>},',
    '{default_pass,<<"%s">>}', "{ default_pass , << \"%s\" >> }", '{default_pass,\n   <<"%s">>}', '{ssl_options, [{password,  "%s"}]}', "{'password',\"%s\"}",
    "primaryauth %s", "primaryauth '%s'", "# primaryauth %s", "primaryauth: %s", "tls-key-file-pass %s", 'tls-key-file-pass "%s"', "#tls-key-file-pass %s",
    "tls-client-key-file-pass %s", "valkey-cli config set primaryauth %s", "redis-cli -h db1 CONFIG SET tls-key-file-pass %s",
])
def test_directives_and_tuples(line):
    _gone(line.replace("%s", PW).replace("%%", "%"))


@pytest.mark.parametrize("line", [
    "primaryauth sommerwind", "tls-key-file-pass sommerwind", "$ActionLibdbiPassword sommerwind", '{default_pass, <<"sommerwind">>}',
    'set superusers="admin"\n\nmenuentry "x" {\n}\npassword admin sommerwind\n', "set mailserver mail.example.com username joe password sommerwind",
])
def test_a_plain_word_where_only_a_password_stands(line):
    _gone(line, "sommerwind")


@pytest.mark.parametrize("line", [
    "nsSymmetricKey:: %s", "dse.ldif:nsSymmetricKey:: %s", "nsSymmetricKey: %s", "nsSymmetricKey::%s", "nssymmetrickey:: %s"])
@pytest.mark.parametrize("end", ["\n", "\r\n"])
def test_a_key_that_goes_on_in_the_next_lines(line, end):
    rows = ["dn: cn=AES,cn=encrypted attribute keys,cn=database1", line % _KEY[:62], " " + _KEY, " " + _KEY[:20] + "==", "cn: AES", ""]
    out = _scrub(end.join(rows))
    assert not any(_KEY[i:i + 12] in out for i in range(14)), out
    assert out.startswith(rows[0] + end) and out.endswith(end + "cn: AES" + end)
    assert out.count("\n") == len(rows) - 1 and secret_spans(out) == [] and _scrub(out) == out


_MONIT = "set httpd port 2812 and\n    use address localhost  # only from localhost\n"
FILES = [
    ("/etc/monitrc", _MONIT + "    allow localhost\n    allow admin:%s\n"),
    ("/etc/monitrc", _MONIT + "    allow 10.0.0.0/8\n    allow @users\n    #allow admin:%s7 read-only\n"),
    ("/etc/monitrc", "set httpd port 2812 allow localhost allow admin:%s\n"),
    ("/etc/monitrc", _MONIT + '    ALLOW "admin":"%s"\n'),
    ("/etc/monit.d/mail", "set mailserver mail.example.com username joe password %s\n"),
    ("/etc/monitrc", 'set mailserver mail.example.com port 587\n    username "joe" password "%s"\n    using tls\n'),
    ("/etc/monitrc", "# set mailserver mail.example.com username joe password %s7 using tlsv12\n"),
    ("/etc/monitrc", _MONIT + "check host db1 with address 192.0.2.7\n  if failed port 3306 protocol mysql username joe password %s then alert\n"),
    ("/etc/ppp/chap-secrets", '# client\tserver\tsecret\t\t\tIP addresses\njoe  *  "%s"  *\n'),
    ("/etc/ppp/chap-secrets", "# Secrets for authentication using CHAP\n# client  server  secret  IP addresses\njoe\tisp\t%s\n"),
    ("/etc/ppp/pap-secrets", '#client server secret IP addresses\n"joe smith" * \'%s\' 192.0.2.7 192.0.2.8\n'),
    ("/etc/raddb/server", "# server[:port]\tshared_secret\ttimeout (s)\n198.51.100.4   %s   3\n"),
    ("/etc/pam_radius_auth.conf", "# server[:port] shared_secret timeout(s) source_ip\nradius1.example.com:1645 %s\n"),
    ("/etc/pam_radius_auth.conf", "#server[:port] shared_secret timeout(s)\n[2001:db8::7]:1812 %s 3 192.0.2.9\n"),
]


@pytest.mark.parametrize("path, text", FILES)
@pytest.mark.parametrize("pw", ["sommerwind", PW])
def test_the_rows_of_a_file(path, text, pw):
    section = "#==[ Configuration File ]====#\n# %s\n%s\n#==[ Command ]====#\n# /bin/x\n"
    # what a comment may give as an example is no password
    if "%s7" in text:
        text = text.replace("%s7", "%s")
        pw = pw if pw == PW else pw + "7"
    out = _gone(section % (path, text % pw), pw)
    assert out == (section % (path, text)).replace("%s", "scrubbed_pass_1")
    # in a file of its own the text says what it is
    assert _scrub(text % pw) == text % "scrubbed_pass_1"
    assert _scrub(text.replace("\n", "\r\n") % pw) == text.replace("\n", "\r\n") % "scrubbed_pass_1"


# with nothing around them but the heading or the name of the file
ROWS = [
    ("/etc/ppp/chap-secrets", 'joe  *  "%s"  *'), ("/etc/ppp/chap-secrets", "joe  *  %s  *"), ("/etc/ppp/pap-secrets", "joe\t*\t%s"),
    ("/etc/ppp/pap-secrets", '"joe"\tisp\t"%s"\t-'), ("/etc/pam_radius_auth.conf", "198.51.100.4:1812   %s   3"),
    ("/etc/raddb/server", "radius1 %s 3"), ("/etc/pgbouncer/userlist.txt", '"joe" "%s"'), ("/etc/pgbouncer/userlist.txt", '  "joe smith"\t"%s"'),
    ("/etc/monitrc", "allow admin:%s"), ("/etc/ppp/chap-secrets.rpmsave", "joe * %s *"),
]


@pytest.mark.parametrize("path, row", ROWS)
@pytest.mark.parametrize("pw", ["Sommerwind", "Winter Wind", PW])
def test_a_row_that_only_the_name_of_its_file_explains(path, row, pw):
    if " " in pw and '"%s' not in row:
        return
    assert _scrub("# %s\n%s\n" % (path, row % pw)) == "# %s\n%s\n" % (path, row % "scrubbed_pass_1")
    s = PasswordScrubber()
    s.path = "/tmp/upload" + path
    out = s.scrub(row % pw + "\n")
    assert out == row % "scrubbed_pass_1" + "\n"
    assert secret_spans(out, path=path) == [] and len(secret_spans(row % pw, path=path)) == 1


@pytest.mark.parametrize("line", [
    "allow admin:%s", "  allow admin:%s read-only  # x", "# allow admin:%s", "allow admin:%s and", "/etc/monitrc:  allow admin:%s",
    'joe  *  "%s"  *', "joe * %s *", '#joe * "%s" *', "joe\t*\t%s\t192.0.2.0/24", "198.51.100.4:1812   %s   3", "#radius1:1645 %s 3",
    '"joe" "%s"', '; the users\n"joe" "%s"\n\n"app" "md5' + "00112233445566" * 2 + '7788"',
])
def test_a_row_that_its_own_form_explains(line):
    _gone(line % PW)


@pytest.mark.parametrize("text", [
    "[gsm]\napn=internet\npin=%s\n", "[connection]\nid=x\n\n[gsm]\npin = %s\n\n[ipv4]\nmethod=auto\n", "[gsm]\r\n#pin=%s\r\n",
    "[802-1x]\neap=tls;\npin=%s\npin-flags=0\n", "gsm.pin:       %s", "nmcli c modify x gsm.pin %s", "gsm.pin=%s"])
def test_the_pin_of_a_card(text):
    out = _scrub(text % "7391")
    assert out == text % "scrubbed_pass_1" and secret_spans(out) == []


SHIPPED = [
    "# /etc/monitrc\n" + _MONIT + "    allow localhost        # allow localhost to connect to the server and\n"
    "    allow admin:monit      # require user 'admin' with password 'monit'\n    #with ssl {            # enable SSL/TLS\n",
    "# /etc/monitrc\n# set httpd port 2812 and\n#    allow admin:monit      # require user 'admin' with password 'monit'\n",
    "# /etc/monitrc\n# set mailserver mail.example.com,  # primary\n#    username linux password secret\n",
    "# /etc/monitrc\n" + _MONIT + "  allow 10.0.0.0/8\n  allow @users\n  allow md5 /etc/htpasswd user1\n  allow fd00:1:2::7\n  allow 2001:db8::/32\n  allow [::1]\n",
    "# /etc/ppp/chap-secrets\n# Secrets for authentication using CHAP\n# client\tserver\tsecret\t\t\tIP addresses\n\n",
    '# /etc/ppp/pap-secrets\n# INBOUND connections\n# Every regular user can use PPP and has to use passwords from /etc/passwd\n*\thostname\t""\t*\n'
    'guest\thostname\t"*"\t-\n# OUTBOUND connections\n#user * password *\n#\t*\tpassword\n#"hostname" * "password"\njoe * @/etc/ppp/pw *\n',
    "# /etc/pam_radius_auth.conf\n#  If the port is 0 it is looked up in /etc/services\n# server[:port]\tshared_secret\ttimeout (s)\n127.0.0.1\tsecret\t1\n"
    "other-server\tother-secret\t3\n#[2001:db8::4]:1812 other-secret 3\n# having localhost in your radius configuration is a Good Thing.\n",
    "# /etc/redis/redis.conf\n# primaryauth <primary-password>\n# tls-key-file-pass secret\n#\n# tls-client-key-file-pass secret\n",
    '# /etc/rabbitmq/rabbitmq.config\n%%  {default_user, <<"guest">>},\n%%  {default_pass, <<"guest">>},\n',
    "# /etc/pgbouncer/userlist.txt\n;\"marko\" \"asdasd\"\n\"app\" \"\"\n",
]


@pytest.mark.parametrize("text", SHIPPED)
def test_what_a_file_is_shipped_with(text):
    assert _scrub(text) == text and _scrub(text.partition("\n")[2]) == text.partition("\n")[2]


@pytest.mark.parametrize("line", [
    "password admin is not set", "password for joe", "password reset required", "Password complexity enabled", "password required pam_unix.so",
    "password sufficient pam_krb5.so", "password optional pam_Krb5Auth.so", "Password expired Thursday24", "password --stdin joe", "password policy violation", "allow from all", "Allow from 192.0.2.0/24", "allow localhost", "allow 10.0.0.0/8",
    "allow @users", "allow md5 /etc/htpasswd user1", "allow udp:5353", "allow user:bob", "allow role:cve-2026-1234", "allow httpd_t self:process signal;",
    "allow fd00:1:2::7", "allow db1.example.com:8080", "GET /?pin=7391 HTTP/1.1", "kernel: gpio: pin=7391", "pin=7391", "[gpio]\npin=7391\n",
    "[gsm]\napn=x\n[gpio]\npin=7391\n", "[gsm]\npin-flags=1\n#==[ Command ]===#\npin=7391\n", "gsm.pin: --", "gsm.pin-flags: 0 (none)",
    "-rw-r----- 1 root root 412 userlist.txt", "/etc/pgbouncer/userlist.txt", "/etc/ppp/chap-secrets\njoe * Sommerwind *\n",
    "# /etc/ppp/chap-secrets - File not found\n", "# /etc/ppp/options\njoe * Sommerwind *\n", "* * * * * root /usr/bin/x", "0 * Release2026x * 1", '"joe" "Sommerwind"',
    '"en_US" "Deutsch"', 'Option "XkbLayout" "de"\n"Driver" "Intel810Dri"\nEndSection\n', "db1:1812 LISTEN 3", "udp 0 0 0.0.0.0:1812 0.0.0.0:*", "{password, Password}", '{"name", "x"}',
    '{default_user, <<"Falke77xq">>}', '{bypass, "x1"}', "primaryauth is needed", "the primaryauth directive", "tls-key-file-pass <password>",
    "nsSymmetricKey", "nsSymmetricKey: ", "( 2.16.840.1 NAME 'nsSymmetricKey' DESC 'Netscape defined attribute type' )", "$ActionLibdbiPassword",
    "username joe password policy", "username joe password reset by root", "set mailserver mail.example.com port 25", "mka-ckn=00112233", "mka-cak-flags=0",
    "root_password_sha2 =", "# /etc/raddb/server\n\n# /etc/hosts\n192.0.2.7 db1\n", "# /etc/ppp/pap-secrets\n#==[ Command ]==#\na b c\n",
    "# client  server  secret  IP addresses\n\nEach row of this file names a client.\nIt has three\nmore of them.\n", "# server[:port] shared_secret\nis the first line.\nIt ends\n",
    "nsSymmetricKey: \ncn: AES", "# client  server  secret  IP addresses",
])
def test_rows_and_words_that_stay(line):
    assert _scrub(line) == line and secret_spans(line) == []


def test_the_rows_of_a_file_in_linear_time():
    for unit in ("allow a:", "allow a:b ", "set httpd ", "set mailserver username a ", "username a password ", "# client server secret ", "# client server secret\na b c d\n", "a * b ", "a:1812 b ",
                 '"a" "b" ', '"a" "', "{password,", "{pass", "{" * 50, "{'a", "[gsm]", "gsm.pin ", "nsSymmetricKey:: a", "password a ", "\\ ", "# server[:port] "):
        for path in ("", "/etc/ppp/chap-secrets", "/etc/monitrc", "/etc/raddb/server", "/etc/pgbouncer/userlist.txt"):
            text = "".join((unit * (50_000 // len(unit)), " " * 50_000, (unit + "\n") * (50_000 // len(unit))))
            assert takes_linear_time(lambda text: secret_spans(text, path=path), text), (unit, path)


@pytest.mark.parametrize('path, row', [
    ('etc/ppp/chap-secrets', 'joe  *  %s  *\n'), ('etc/ppp/chap-secrets', 'joe  ppp7  %s\n'), ('etc/raddb/server', '192.0.2.4   %s   3\n'),
    ('etc/pgbouncer/userlist.txt', '"joe" "%s"\n'), ('etc/monit.d/web', 'allow joe:%s\n'), ('chap-secrets_scrubbed', 'joe  *  %s  *\n')])
@pytest.mark.parametrize('zipped', [False, True])
def test_a_file_of_its_own_is_known_by_its_name(tmp_path, path, row, zipped):
    """An uploaded /etc has no headings; the next file has another name."""
    fp = FileProcessor(ScrubConfig(), [PasswordScrubber()])
    file, other = tmp_path / path, tmp_path / 'notes'
    file.parent.mkdir(parents=True, exist_ok=True)
    text = (row % 'sommerwind').encode()
    if zipped:
        file = file.with_name(file.name + '.gz')
    file.write_bytes(gzip.compress(text) if zipped else text)
    other.write_bytes(text)
    for p in (file, other):
        assert fp.process_file(str(p), logging.getLogger(), False)
    assert b'sommerwind' not in (gzip.decompress(file.read_bytes()) if zipped else file.read_bytes())
    assert other.read_bytes() == text


def test_a_piece_of_a_big_file_is_not_taken_for_the_file_before(tmp_path, monkeypatch):
    fp = FileProcessor(ScrubConfig(), [PasswordScrubber()])
    monkeypatch.setattr(parallel, '_get_ctx', lambda ctx: (fp, {}, logging.getLogger(), False))
    monkeypatch.setattr(parallel, '_map_diffs', lambda fp, keys: ({}, None))
    changed = {}
    for name in ('chap-secrets', 'notes'):
        (tmp_path / name).write_text('joe  *  sommerwind  *\n')
        changed[name] = parallel._scrub_chunk(('', str(tmp_path / name), 0, 0, 22))[3]
    assert changed == {'chap-secrets': True, 'notes': False}


@pytest.mark.parametrize("path, row", [
    ("/etc/ppp/chap-secrets", "joe * %s laptop"), ("/etc/ppp/chap-secrets", 'joe\tisp\t"%s"\tjoespc'), ("/etc/ppp/chap-secrets", "joe * %s pc-joe pc-ann 192.0.2.4"),
    ("/etc/ppp/chap-secrets.1", "joe * %s laptop"), ("/etc/pam_radius_auth.conf.sample", "radius1 %s 3"),
    ("/etc/raddb/server", "radius1:1812 %s 3 192.0.2.9 blue"), ("/etc/raddb/server", "radius1:1812 %s 3 192.0.2.9 2001:db8::9"),
    ("/etc/raddb/server", "radius1 %s 0.5"), ("/etc/raddb/server", "radius1 %s 3s"), ("/etc/raddb/server", "radius1,radius2 %s 3")])
@pytest.mark.parametrize("pw", ["sommerwind", PW])
def test_a_row_of_a_known_file_with_any_columns_behind(path, row, pw):
    assert _scrub("# %s\n%s\n" % (path, row % pw)) == "# %s\n%s\n" % (path, row % "scrubbed_pass_1")
    assert len(secret_spans(row % pw + "\n", path=path)) == 1


def test_an_old_row_in_a_comment():
    text = "# /etc/ppp/chap-secrets\n# client server secret\n# see the manual\n#joe isp %s\n"
    assert _scrub(text % PW) == text % "scrubbed_pass_1"


@pytest.mark.parametrize("line", [
    '{error,{invalid_token,"syntax error"}}', '{bad_password,"wrong"}', '{test_pass, "10 of 12"}', '{Opt_pass, "pass=%s"}',
    "P * sapS4P01 *", "P * SAPprd01 3299", "KT * SAPprd01 3299", "allow proto:TLSv1.3", "allow role:Admin2_x", "allow s3:GetObject2", "allow nvme:Nvme0n1",
    "password mismatch 0x8009030C", "password encryption scram-SHA-256", "password type EAP-MSCHAPv2", "nsSymmetricKey: not found", "$ rootpw --help"])
def test_what_only_looks_like_a_row(line):
    assert _scrub(line + "\n") == line + "\n"


def test_one_long_line_in_linear_time():
    assert takes_linear_time(lambda text: secret_spans(text), "set httpd\n" + "allow a:b " * 40000)


@pytest.mark.parametrize("name, called", [
    ("/x/chap-secrets", "/x/chap-secrets"), ("/x/chap-secrets_1_scrubbed", "/x/chap-secrets"), ("/x/userlist_2_scrubbed.txt.gz", "/x/userlist.txt"),
    ("/x/chap-secrets.gz.scrubplain", "/x/chap-secrets"), ("/x/monit.d/web_1", "/x/monit.d/web_1")])
def test_what_a_file_was_called(name, called):
    assert own_path_of(name) == called
    if called.endswith("chap-secrets"):
        assert _left_behind("joe * sommerwind *\n", name)[0]
