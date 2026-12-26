import time

import pytest

from supportutils_scrub.auth_scrubber import AuthScrubber
from supportutils_scrub.cloud_token_scrubber import CloudTokenScrubber
from supportutils_scrub.email_scrubber import EmailScrubber
from supportutils_scrub.ldap_dn_scrubber import LdapDnScrubber
from supportutils_scrub.password_scrubber import PasswordScrubber

# Built at runtime so no string in this file looks like a checked-in secret.
_PW = "Sup3r" + "S3cretValue"


@pytest.mark.parametrize("line", [
    '{"password": "%s"}',
    '<password>%s</password>',
    'db_password=%s',
    'MYSQL_ROOT_PASSWORD=%s',
    'wpa_passphrase=%s',
    'SECRET_KEY=%s',
    'system_token=%s',
    '"Token": "%s"',
    'bindpw %s',
    'ldapsearch -x -D cn=admin,dc=example,dc=com -w %s',
    'ldapsearch --bindpw %s -x',
    'password=%s,uid=1000,vers=3.0',
    'userPassword:: %s',
    'password: {SSHA}%s',
])
def test_secret_key_forms(line):
    out = PasswordScrubber().scrub(line % _PW)
    assert _PW not in out and "scrubbed_pass_" in out


def test_short_and_spaced_values():
    s = PasswordScrubber()
    assert "hunter2" not in s.scrub("password=hunter2")
    out = s.scrub('password = "correct horse battery staple"')
    assert out.startswith('password = "scrubbed_pass_') and out.endswith('"')
    assert "horse" not in out


def test_mount_options_survive():
    out = PasswordScrubber().scrub("username=bob,password=%s,uid=1000,vers=3.0" % _PW)
    assert out.endswith(",uid=1000,vers=3.0")


@pytest.mark.parametrize("line", [
    "sshd: pam_unix(passwd:chauthtok): password changed for jdoe",
    "passwd: password changed.",
    "pam_unix(gdm-password:auth): authentication failure",
    "password=********",
    "password=$DB_PASS",
    "password= *REMOVED BY SUPPORTCONFIG*",
    "password: null",
    "mount -o credentials=/etc/samba/cred.txt,uid=0 //nas/s /mnt",
    "grep -w foo x; ping -w 5 host",
    "ALL=(ALL) NOPASSWD: ALL",
    "passwd: files sss",
    "token: 5000",
    '{"password": "", "user": "bob"}',
    "baseurl=https://updates.example.com/r?credentials=SUSE_x86_64",
    # supportconfig's "grep pam_sss /etc/pam.d/*": the file name ends in a
    # secret word and grep's ':' follows it, but what comes next is the PAM
    # module type, its control and its module
    "/etc/pam.d/common-password:password\trequired\tpam_sss.so\tuse_authtok",
    "/etc/pam.d/common-password:-password optional pam_gnome_keyring.so",
    "/etc/pam.d/gdm-password:auth requisite pam_nologin.so",
    "/etc/pam.d/gdm-password:session\t[success=ok default=ignore]\tpam_sss.so",
    "/etc/pam.d/gdm-password:account include common-account",
])
def test_not_a_secret_is_untouched(line):
    assert PasswordScrubber().scrub(line) == line


def test_pam_lines_keep_their_columns_and_secrets_next_to_them_still_go():
    text = ("/etc/pam.d/common-password:password\trequired\tpam_sss.so\tuse_authtok\n"
            "/etc/sssd/sssd.conf:ldap_default_authtok = %s\n"
            "/etc/app/db.ini:password = %s\n"
            "password: %s\n"
            "bindpw %s\n" % ((_PW,) * 4))
    out = PasswordScrubber().scrub(text)
    assert _PW not in out
    assert out.startswith("/etc/pam.d/common-password:password\trequired\tpam_sss.so\tuse_authtok\n")


_KEY_BODY = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC" + "AbCdEfGhIjKl"


def test_aws_json_secret():
    secret = "wJalrXUtnFEMIK7MDENG" + "bPxRfiCYEXAMPLEKEY"
    out = CloudTokenScrubber().scrub('{"SecretAccessKey": "%s"}' % secret)
    assert secret not in out


def test_gcp_private_key_json():
    line = ('"private_key": "-----BEGIN PRIVATE KEY-----\\n%s\\n'
            '-----END PRIVATE KEY-----\\n",' % _KEY_BODY)
    out = CloudTokenScrubber().scrub(line)
    assert _KEY_BODY not in out and out.endswith('",')


@pytest.mark.parametrize("kind", ["", "RSA ", "EC ", "OPENSSH ", "ENCRYPTED "])
def test_pem_private_key_body(kind):
    text = (f"-----BEGIN {kind}PRIVATE KEY-----\n{_KEY_BODY}\n{_KEY_BODY}\n"
            f"-----END {kind}PRIVATE KEY-----\n")
    out = CloudTokenScrubber().scrub(text)
    assert _KEY_BODY not in out
    assert out.startswith(f"-----BEGIN {kind}PRIVATE KEY-----\nSCRUBBED_PRIVKEY_")
    assert out.endswith(f"\n-----END {kind}PRIVATE KEY-----\n")


def test_azure_shared_access_key():
    key = "AbCdEfGhIjKlMnOpQrSt" + "UvWxYz0123456789abcdE="
    s = CloudTokenScrubber()
    assert key not in s.scrub(f"Endpoint=sb://ns.example.com/;SharedAccessKey={key}")
    assert key not in s.scrub(f"accountkey={key}")


def test_url_password_with_at_sign():
    out = AuthScrubber().scrub("http_proxy=http://jdoe:P@ssw0rd@203.0.113.9:3128/")
    assert "ssw0rd" not in out and "jdoe" not in out
    assert out.endswith("@203.0.113.9:3128/")


def test_digest_username():
    out = AuthScrubber().scrub('Authorization: Digest username="jdoe", realm="example.com"')
    assert '"jdoe"' not in out and 'realm="example.com"' in out


_SCC = "SCC_" + "0123456789abcdef" * 2


def test_zypp_credentials_in_updates_txt():
    token = "opaque" + "Token0123"
    text = ("#==[ Configuration File ]===========================#\n"
            "# /etc/zypp/credentials.d/SCCcredentials\n"
            f"username={_SCC}\n"
            "password= *REMOVED BY SUPPORTCONFIG*\n"
            f"system_token={token}\n\n"
            "#==[ Configuration File ]===========================#\n"
            "# /etc/zypp/credentials.d/SUSE_Linux_Enterprise_Server_x86_64\n"
            "username=svcuser\n"
            "password= *REMOVED BY SUPPORTCONFIG*\n\n"
            "#==[ Command ]======================================#\n"
            "username=notacredential\n")
    out = PasswordScrubber().scrub(AuthScrubber().scrub(text))
    assert _SCC not in out and token not in out and "svcuser" not in out
    assert out.count("password= *REMOVED BY SUPPORTCONFIG*") == 2
    assert "username=SCRUBBED_LOGIN_1\n" in out
    assert "username=notacredential" in out


def test_scc_login_anywhere_same_pseudonym():
    s = AuthScrubber()
    a = s.scrub(f"Registered as {_SCC}")
    b = s.scrub(f"login: {_SCC}")
    assert _SCC not in a + b and a.split()[-1] == b.split()[-1]


def test_dn_value_with_spaces_and_escapes():
    s = LdapDnScrubber()
    out = s.scrub("dn: CN=John Smith,OU=Payroll Team,DC=corp,DC=test")
    assert "Smith" not in out and "Team" not in out and out.endswith(",DC=corp,DC=test")
    out = s.scrub("CN=Smith\\, John,OU=Users,DC=corp,DC=test")
    assert "Smith" not in out and "John" not in out and ",DC=corp" in out


def test_dn_as_openssl_prints_it():
    out = LdapDnScrubber().scrub("subject=C = DE, O = x, OU = Payroll Team, CN = John Smith\nissuer=CN = host-1\n")
    assert out == "subject=C = DE, O = x, OU = ou_1, CN = cn_2\nissuer=CN = host-1\n"


@pytest.mark.parametrize("line,out", [
    ("base o=nwtrade,c=de", "base o=ou_1,c=de"), ("BASE\tO=NWTRADE", "BASE\tO=ou_1"),
    ("namingContexts: dc=nwtrade", "namingContexts: dc=ou_1"), ("<bind_dn>o=nwtrade</bind_dn>", "<bind_dn>o=ou_1</bind_dn>"),
    ("binddn cn=proxy,ou=staff,o=nwtrade,c=de", "binddn cn=cn_1,ou=ou_2,o=ou_3,c=de"),
    ("nss_base_passwd ou=staff,o=nwtrade?one", "nss_base_passwd ou=ou_1,o=ou_2?one"),
    ('suffix "dc=nwtrade"\nrootdn "cn=Manager,dc=nwtrade"', 'suffix "dc=ou_2"\nrootdn "cn=cn_1,dc=ou_2"'),
    ("[(&(uid=x)(objectclass=posixAccount))][ou=staff,o=Nwtrade AG,c=de].", "[(&(uid=x)(objectclass=posixAccount))][ou=ou_1,o=ou_2,c=de]."),
    ("to [dc=nwtrade] of dn: ou=staff,o=users,o=nwtrade", "to [dc=ou_2] of dn: ou=ou_1,o=users,o=ou_2"),
    ("ldapsearch -b o=nwtrade -D cn=admin,o=nwtrade -x", "ldapsearch -b o=ou_2 -D cn=cn_1,o=ou_2 -x"),
    ('AuthLDAPURL "ldap://host-1:389/o=nwtrade?cn?sub"', 'AuthLDAPURL "ldap://host-1:389/o=ou_1?cn?sub"'),
    ("by dn.base=uid=x,o=nwtrade write by * read", "by dn.base=uid=x,o=ou_1 write by * read"),
])
def test_the_organisation_of_a_dn(line, out):
    s = LdapDnScrubber()
    assert s.scrub(line) == out == s.scrub(out)


@pytest.mark.parametrize("line", [
    "chmod u=rwx,g=rx,o=rx /srv/base", "these: g=o, o=g, o=u.", "kubectl get pods -o=wide,c=1", "o=- 1 2 IN IP4 198.16.0.1", "PROTO=TCP proto=17,c=1 x=1,o=1,c=1", "datacenter dc=dc1 rack=r1",
    "base dc=dom1,dc=aaa", "ou=ou_1,dc=dom1, dc=aaa", "subject=CN=host-1,O=Example Trading GmbH,C=DE", 'k=rsa; "t=y; o=~;"',
])
def test_what_else_is_called_o_or_dc(line):
    assert LdapDnScrubber().scrub(line) == line


@pytest.mark.parametrize("line", [
    "# /etc/openldap/slapd.d/cn=config/olcDatabase={1}mdb.ldif", "589 cn=config.ldif", "slapd.d/cn=config/cn=schema/cn={3}inetorgperson.ldif",
    "dn: cn={0}core,cn=schema,cn=config", "dn: cn=module{0},cn=config", "suffix cn=Monitor",
    "olcAccess: {0}to * by dn.exact=gidNumber=0+uidNumber=0,cn=peercred,cn=external,cn=auth manage by * break",
])
def test_the_names_of_openldap_itself(line):
    assert LdapDnScrubber().scrub(line) == line


@pytest.mark.parametrize("line,out", [
    ("by dn.exact=cn=admin,ou=staff read by * none", "by dn.exact=cn=cn_1,ou=ou_2 read by * none"),
    ("  by dn.exact=cn=John Smith write\n  by * read", "  by dn.exact=cn=cn_1 write\n  by * read"),
    ("[(&(cn=payroll)(objectClass=group))][dc=dom1,dc=aaa]", "[(&(cn=cn_1)(objectClass=group))][dc=dom1,dc=aaa]"),
    ("cn=John Smith (Payroll) [x],ou=staff  \r\n", "cn=cn_1,ou=ou_2  \r\n"), ("cn = f(a, x)", "cn = cn_1, x)"),
    ("cn=John Smith (HR\\, North),ou=staff", "cn=cn_1,ou=ou_2"), ("(cn=John Smith (HR)", "(cn=cn_1"),
])
def test_where_a_dn_ends(line, out):
    assert LdapDnScrubber().scrub(line) == out


def test_a_dn_in_a_long_line_takes_linear_time():
    start = time.process_time()
    for text in ("cn=x" + " " * 30000 + "y", "cn=x" + "(a " * 9000, "ou=x,o=" * 4000, "base " * 6000, "o=." * 9000, "[" * 30000 + "o=x"):
        LdapDnScrubber().scrub(text)
    assert time.process_time() - start < 5


def test_dn_new_pseudonyms_kept():
    text = "CN=host-1,OU=user3,DC=corp,DC=test"
    assert LdapDnScrubber().scrub(text) == text


@pytest.mark.parametrize("line,addr", [
    ("mail sent to jdoe@corp.example.", "jdoe@corp.example"),
    ("from email_alerts@corp.example", "email_alerts@corp.example"),
    ("cc a@corp.example", "a@corp.example"),
])
def test_email_forms(line, addr):
    assert addr not in EmailScrubber().scrub(line)


def test_email_sentence_dot_kept():
    assert EmailScrubber().scrub("to jdoe@corp.example.").endswith("@scrubbed.local.")


def test_email_pseudonym_untouched():
    for text in ("email_3@scrubbed.local", "SCRUBBED_LOGIN_1@repo.corp.example"):
        assert EmailScrubber().scrub(text) == text


def test_a_certificate_cn_the_domain_scrubber_keeps_is_kept():
    s = LdapDnScrubber()
    assert s.scrub("*   subject: CN=updates.suse.com") == "*   subject: CN=updates.suse.com"
    assert "rmt.example.com" not in s.scrub("*   subject: CN=rmt.example.com")
