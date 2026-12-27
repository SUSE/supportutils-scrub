import base64

import pytest

from supportutils_scrub.auth_scrubber import AuthScrubber
from supportutils_scrub.email_scrubber import EmailScrubber
from supportutils_scrub.username_scrubber import UsernameScrubber

from test_fastsub import takes_linear_time

# Built at runtime so no string in this file looks like a checked-in secret.
_LOGIN = "a.tester@corp.invalid"
_SECRET = "s3cr3t" + "T0kenValue"


def _b64(s):
    return base64.b64encode(s.encode()).decode()


def _decode(text):
    """Pull the Basic blob out of a scrubbed line and decode it."""
    blob = text.split("Basic ")[1].split('"')[0].split()[0]
    return base64.b64decode(blob).decode()


def _make(**kw):
    return AuthScrubber(mappings={}, **kw)


class TestBasicHeader:
    def test_full_credential_is_removed(self):
        s = _make()
        out = s.scrub(f"Authorization: Basic {_b64(_LOGIN + ':' + _SECRET)}")
        assert _SECRET not in out
        assert _LOGIN not in out
        assert _b64(_LOGIN + ":" + _SECRET) not in out

    def test_json_access_log_form(self):
        """The form a reverse-proxy access log writes; the quote between the
        key and the colon is what older patterns tripped on."""
        s = _make()
        line = '{"status":200,"authorization":"Basic %s"}' % _b64(_LOGIN + ":" + _SECRET)
        out = s.scrub(line)
        assert _SECRET not in out
        assert out.startswith('{"status":200,')

    def test_proxy_authorization(self):
        s = _make()
        out = s.scrub(f"Proxy-Authorization: Basic {_b64(_LOGIN + ':' + _SECRET)}")
        assert _SECRET not in out

    def test_empty_password_stays_empty(self):
        """The trailing colon is diagnostic: it is how an engineer sees a
        client sending a username with no password. It must survive."""
        s = _make()
        out = s.scrub(f"Authorization: Basic {_b64(_LOGIN + ':')}")
        assert _LOGIN not in out
        assert _decode(out).endswith(":")
        assert len(_decode(out).split(":")) == 2

    def test_non_empty_password_stays_non_empty(self):
        s = _make()
        out = s.scrub(f"Authorization: Basic {_b64(_LOGIN + ':' + _SECRET)}")
        login, _, secret = _decode(out).partition(":")
        assert login and secret

    def test_empty_and_full_remain_distinguishable(self):
        """The whole point: the two states must not collapse onto one value."""
        s = _make()
        empty = s.scrub(f'"authorization":"Basic {_b64(_LOGIN + ":")}"')
        full = s.scrub(f'"authorization":"Basic {_b64(_LOGIN + ":" + _SECRET)}"')
        assert empty != full
        assert _decode(empty) != _decode(full)

    def test_same_credential_maps_consistently(self):
        s = _make()
        line = f"Authorization: Basic {_b64(_LOGIN + ':' + _SECRET)}"
        assert s.scrub(line) == s.scrub(line)

    def test_output_is_still_a_parseable_basic_header(self):
        """Downstream log tooling keeps working: the value is still base64 of
        a login:secret pair, just not a real one."""
        s = _make()
        out = s.scrub(f"Authorization: Basic {_b64(_LOGIN + ':' + _SECRET)}")
        assert ":" in _decode(out)

    def test_undecodable_blob_fails_closed(self):
        """Not parseable as a credential, but it sits in an auth header, so it
        is replaced rather than passed through."""
        s = _make()
        out = s.scrub("Authorization: Basic ////////////")
        assert "////////////" not in out
        assert "SCRUBBED_" in out

    def test_already_scrubbed_value_is_left_alone(self):
        s = _make()
        once = s.scrub(f"Authorization: Basic {_b64(_LOGIN + ':' + _SECRET)}")
        assert s.scrub(once) == once

    def test_bearer_in_json_form(self):
        s = _make()
        token = "B" * 40
        out = s.scrub('{"authorization":"Bearer %s"}' % token)
        assert token not in out

    def test_www_authenticate_challenge_untouched(self):
        """A challenge carries no credential."""
        s = _make()
        line = 'WWW-Authenticate: Basic realm="artifactory"'
        assert s.scrub(line) == line

    def test_prose_is_untouched(self):
        s = _make()
        line = "Basic INSTALLATION steps are described below"
        assert s.scrub(line) == line


class TestUrlUserinfo:
    def test_user_and_password_removed(self):
        s = _make()
        out = s.scrub("baseurl=https://tuser:hunter2pw@repo.corp.invalid/x/")
        assert "hunter2pw" not in out
        assert "tuser" not in out
        assert "@repo.corp.invalid/x/" in out
        out = _make().scrub("http_proxy=http://proxyuser:hunter2pw@proxy1:3128")
        assert out == "http_proxy=http://SCRUBBED_LOGIN_1:SCRUBBED_SECRET_2@proxy1:3128"

    def test_bare_username_is_pseudonymised_not_deleted(self):
        """Whether the URL carries a username at all is the diagnosis in a
        credential-precedence failure, so the '@' must stay."""
        s = _make()
        out = s.scrub("baseurl=https://tuser@repo.corp.invalid/x/")
        assert "tuser" not in out
        assert "@repo.corp.invalid/x/" in out
        assert out.count("@") == 1
        assert s.scrub("sshfs#tuser@repo7:/x /mnt fuse") == "sshfs#SCRUBBED_LOGIN_1@repo7:/x /mnt fuse"

    def test_url_without_userinfo_untouched(self):
        s = _make()
        line = "baseurl=https://repo.corp.invalid/x/"
        assert s.scrub(line) == line

    def test_public_login_untouched(self):
        s = _make()
        line = "git clone https://git@github.com/foo/bar"
        assert s.scrub(line) == line

    def test_at_in_path_does_not_extend_the_match(self):
        s = _make()
        line = "https://repo.corp.invalid/api/v1/user@example/list"
        assert s.scrub(line) == line

    def test_empty_password_in_url_stays_empty(self):
        s = _make()
        out = s.scrub("https://tuser:@repo.corp.invalid/x/")
        assert "tuser" not in out
        assert ":@repo.corp.invalid" in out


class TestDelegation:
    def test_login_matches_the_email_scrubber(self):
        """The address inside the header and the same address in clear text
        must land on one pseudonym, or they cannot be correlated."""
        em = EmailScrubber(mappings={})
        s = _make(email_scrubber=em)
        plain = em.scrub(f"contact: {_LOGIN}")
        out = s.scrub(f"Authorization: Basic {_b64(_LOGIN + ':' + _SECRET)}")
        pseudonym = em.mapping[_LOGIN]
        assert pseudonym in plain
        assert _decode(out).startswith(pseudonym)

    def test_login_matches_the_username_scrubber(self):
        us = UsernameScrubber({"tuser": "scrubbed_user_7"})
        s = _make(username_scrubber=us)
        out = s.scrub(f"Authorization: Basic {_b64('tuser:' + _SECRET)}")
        assert _decode(out).startswith("scrubbed_user_7")

    def test_a_pseudonym_is_not_replaced_again(self):
        s = _make(username_scrubber=UsernameScrubber({"tuser": "user7"}))
        out = s.scrub(f"Authorization: Basic {_b64('tuser:' + _SECRET)}")
        assert _decode(out).startswith("user7:") and s.scrub(out) == out

    @pytest.mark.parametrize("login,fake", [
        ("anna.schmidt", "SCRUBBED_LOGIN_1"), ("schmidt.anna", "SCRUBBED_LOGIN_1"), ("svc-schmidt", "SCRUBBED_LOGIN_1"),
        ("CORP\\schmidt", "user7"), ("schmidt@corp", "user7"), ("CORP\\svc-schmidt", "SCRUBBED_LOGIN_1"),
    ])
    def test_a_login_is_replaced_as_a_whole(self, login, fake):
        s = _make(username_scrubber=UsernameScrubber({"schmidt": "user7"}))
        assert s.scrub(f"https://{login}@example.com/ https://{login}:@example.com/") == f"https://{fake}@example.com/ https://{fake}:@example.com/"

    def test_falls_back_without_delegates(self):
        s = _make()
        out = s.scrub(f"Authorization: Basic {_b64('tuser:' + _SECRET)}")
        assert "tuser" not in out
        assert _decode(out).startswith("SCRUBBED_LOGIN_")


class TestMapping:
    def test_mapping_is_exposed_for_persistence(self):
        s = _make()
        s.scrub(f"Authorization: Basic {_b64(_LOGIN + ':' + _SECRET)}")
        assert s.mapping
        assert _SECRET in s.mapping

    def test_mapping_is_reloaded(self):
        first = _make()
        line = f"Authorization: Basic {_b64(_LOGIN + ':' + _SECRET)}"
        out = first.scrub(line)
        second = AuthScrubber(mappings={"auth": first.mapping})
        assert second.scrub(line) == out

    def test_deterministic_mode_is_process_stable(self):
        line = f"Authorization: Basic {_b64(_LOGIN + ':' + _SECRET)}"
        a = AuthScrubber(mappings={}, deterministic=True)
        b = AuthScrubber(mappings={}, deterministic=True)
        assert a.scrub(line) == b.scrub(line)


class TestChainOrder:
    """The auth scrubber runs immediately before the email scrubber, and the
    two interact in both directions. Unit tests pass either way, so these
    guard the wiring rather than the classes."""

    @staticmethod
    def _chain(text):
        em = EmailScrubber(mappings={})
        au = AuthScrubber(mappings={}, email_scrubber=em)
        return em.scrub(au.scrub(text))

    def test_email_does_not_reswallow_a_url_login(self):
        """"SCRUBBED_LOGIN_1@host" matches EMAIL_RE exactly. If email were
        allowed to take it, the login and the host would collapse into one
        pseudonym and the host would never reach the domain scrubber."""
        out = self._chain("baseurl=https://tuser@repo.corp.invalid/x/")
        assert "tuser" not in out
        assert "@repo.corp.invalid/x/" in out

    def test_email_does_not_reswallow_a_url_secret(self):
        out = self._chain("baseurl=https://tuser:hunter2pw@repo.corp.invalid/x/")
        assert "hunter2pw" not in out
        assert "@repo.corp.invalid/x/" in out

    def test_url_host_is_left_for_the_domain_scrubber(self):
        out = self._chain("https://tuser@repo.corp.invalid/x/")
        assert "repo.corp.invalid" in out

    def test_header_login_still_matches_plain_text(self):
        em = EmailScrubber(mappings={})
        au = AuthScrubber(mappings={}, email_scrubber=em)
        header = au.scrub(f"Authorization: Basic {_b64(_LOGIN + ':' + _SECRET)}")
        plain = em.scrub(f"owner: {_LOGIN}")
        assert em.mapping[_LOGIN] in plain
        assert _decode(header).startswith(em.mapping[_LOGIN])


class TestVerifyCatchesLeaks:
    """The detector must fail on an unscrubbed credential and pass on a
    scrubbed one, otherwise it cannot be used as proof."""

    def test_detector_flags_a_real_credential(self):
        from supportutils_scrub.verify import _BASIC_CRED_RE, _basic_is_credential
        line = f"Authorization: Basic {_b64(_LOGIN + ':' + _SECRET)}"
        m = _BASIC_CRED_RE.search(line)
        assert m and _basic_is_credential(m.group(1))

    def test_detector_passes_scrubbed_output(self):
        from supportutils_scrub.verify import _BASIC_CRED_RE, _basic_is_credential
        out = _make().scrub(f"Authorization: Basic {_b64(_LOGIN + ':' + _SECRET)}")
        m = _BASIC_CRED_RE.search(out)
        assert m and not _basic_is_credential(m.group(1))

    def test_detector_passes_wholesale_replacement(self):
        from supportutils_scrub.verify import _BASIC_CRED_RE, _basic_is_credential
        out = _make().scrub("Authorization: Basic ////////////")
        m = _BASIC_CRED_RE.search(out)
        assert m is None or not _basic_is_credential(m.group(1))


@pytest.mark.parametrize("line", [
    "REDIS_URL=redis://:%s@cache.example.com:6379/0", "'Authorization': 'Bearer %s'",
    'map[Authorization:["Bearer %s"]]', '{\\"authorization\\":\\"Bearer %s\\"}',
    'RequestHeader set Authorization "Bearer %s"', 'SetEnv HTTP_AUTHORIZATION "Bearer %s"', "-H Authorization:\\ Bearer\\ %s",
    "Authorization: token %s", "Authorization: ApiKey %s", "Proxy-Authorization: NTLM TlRMTVNTUAAD%s",
    '--proxy-user "bob:%s"', "proxy-user = bob:%s", "ProxyUser = bob:%s", 'PROXY_USER="bob:%s"', '# /root/.curlrc\nuser = "bob:%s"', 'user = "bob:%s"\n',
    "# /root/.curlrc\nsilent\nuser = bob:%s\n", "# /root/.curlrc\n-u bob:%s\n\n#==[ next ]=#\n", "# /root/.curlrc\n--user bob:%s\n",
    "curl -H 'Authorization: %s' http://192.0.2.5/", "Authorization: GenieKey %s", '"authorization":"SSWS 00%s"', "authorization=%s", "Authorization: 0x%s",
    "Authorization: Token token=%s", 'authorization: bearer token="%s"', "Authorization: ApiKey key=%s",
    "Authorization: AWS4-HMAC-SHA256 Credential=AKIDX/%s/aws4_request, SignedHeaders=host", "PROXY:192.0.2.1:x:22,proxyauth=bob:%s",
    "DeviceURI smb://CORP/bob:%s@192.0.2.1/p", "> Cookie: a=b; JSESSIONID=%s; lang=en", '"cookie":"sid=%s"',
    "< set-cookie: XSRF-TOKEN=%s; path=/; secure", "Set-Cookie: s=%s", '"Cookie":["SESSIONID=%s"],', '"Set-Cookie": [\n  "a=b; Path=/",\n  "SESSIONID=%s; Path=/"\n]',
    '\\"Cookie\\":[\\"SESSIONID=%s\\"]', "map[Accept:[*/*] Cookie:[SESSIONID=%s; b=c] X:[y]]", "('Set-Cookie', 'SESSIONID=%s; Path=/')", '"Cookie"=>"SESSIONID=%s"',
    'proxy-user = "BOB:%s"', "wsrep_sst_auth=SST:%s", "proxy_user=$USER:%s", "cache_peer h1 parent 3128 0 login=123456:%s",
    '"GET /app/orders;jsessionid=%s?x=1 HTTP/1.1" 200 12', '"GET /cart.php?a=1&PHPSESSID=%s HTTP/1.1" 200 12', "https://example.com/x?session_id=%s&y=1",
    "GET /webgui;sap-contextid=SID%%3aANON%%3aapp1_PRD_00%%3a%s-ATT", "http srv1/web1 0/0/0/1/1 200 27 JSESSIONID=%s - --VN 1/1/0/0/0 0/0",
    "cache_peer p.example.com parent 3128 0 login=bob:%s", 'wsrep_sst_auth="bob:%s"',
    "netroot=iscsi:bob:%s@192.0.2.1::3260::iqn.2026-01.com.example:x",
    "https_proxy=bob:%s@proxy.example.com:3128", "curl -x bob:%s@proxy1:3128 https://example.com/", 'curl --proxy "bob:%s@proxy1:3128" h',
    "Authorization: Bearer token-ab1cd:%s", '"Authorization": "Token bob:%s"',
    "curlftpfs#bob:%s@ftp1 /mnt/x fuse _netdev 0 0", "curlftpfs bob:%s@ftp1 /mnt/x", "x -fstype=fuse :curlftpfs\\#bob:%s@ftp1",
    '["curl", "-x", "bob:%s@proxy1:3128", "h"]', 'a0="curl" a1="-x" a2="bob:%s@proxy1:3128"', '{"proxy": "bob:%s@proxy1:3128"}',
    "http-request set-header Authorization Bearer\\ %s", "http-request set-header Authorization GenieKey\\ %s",
    '"Accept"=>"*/*", "Authorization"=>"Bearer %s"', "('Accept', '*/*'), ('Authorization', 'Bearer %s')",
    "(b'authorization', b'Bearer %s')", '{"name":"Authorization","value":"Bearer %s"}', '{"name":"Authorization","value":"%s"}',
    "- name: Authorization\n  value: Bearer %s", "{name: Authorization, value: Bearer %s}", 'RequestHeader set Authorization "%s"',
])
def test_a_secret_in_another_notation_is_replaced(line):
    out = _make().scrub(line % _SECRET + "\n")
    assert _SECRET not in out and "bob" not in out and "SCRUBBED_" in out, out
    assert _make().scrub(out) == out


@pytest.mark.parametrize("line", [
    "cache_peer p parent 3128 0 login=PASS", "login=NEGOTIATE:proxy.example.com", "user = 1000:1000",
    'user = "1000:1000"', "https_proxy=proxy.example.com:3128", '"auth": "required"', "User=daemon:daemon",
    "netroot=iscsi:192.0.2.1::::iqn.2026-01.com.example:x", "Authorization: token expired",
    "the authorization token was revoked", "Authorization: Negotiate", "redis://cache.example.com:6379/0",
    "authorization: 0 is not authorized, 1 is authorized", "Authorization: required", 'Authorization: Digest username="", realm="x1y2z3a4"',
    "250-AUTH PLAIN LOGIN OAUTHBEARER", "250 AUTH LOGIN PLAIN XOAUTH2", "cookie=0x2b5e9c81, duration=12.345678s", "magic cookie: 12345678",
    "Set-Cookie: a=b; path=/abcdefgh; domain=example.com; expires=Fri, 01-Jan-2038 00:00:00 GMT; SameSite=Lax",
    "no_auth=1", "smb://nas/share/a:b", "Cookie: Mangle function=pointers1", "cookie=0x1234,in_port=1,actions=resubmit(,1)", '"cookie":["a word"]',
    "PROXY_USER=$USER:$PASS", "$PROXY_USER = $CPAN::Config->{proxy_user};", "print header(-cookie=>[$cookie1,$cookie2]);",
    "useradd -u 1000:100 bob", "docker run -u 1000:1000 x curl http://h1/", "curl -o x http://h1/ && podman run -u 1000:1000 x",
    "curl http://h1/ | docker run -i -u bob:users x", 'curl -u "$USER:$PASS" http://h1/', "curl -u : --negotiate http://h1/", "curl -HAccept:x -HUser:abc http://h1/",
    "jdbc:sqlserver://db1:1433;databaseName=x;user=bob;password=p@ss;encrypt=true", "jdbc:sqlserver://db1;userName=bob@EXAMPLE.COM;password={p@s;s}",
    "capture cookie JSESSIONID len 32", "stickysession=JSESSIONID|jsessionid nofailover=On", "New session session_id=c12345678 of x", "GET /x?session_id=17 HTTP/1.1",
    "the authorization basic principles are", "about authorization, basic concepts1 and", "Basic FileSystemNotes1234", "Basic Only", "- name: Authorization\n  value: Basic",
    "authorization 'org.freedesktop.login1.power-off'", "SET SESSION AUTHORIZATION 'appuser01';", "authorization\n\nvalue: 12 of token2use", "SQL_CS_AUTHORIZATION   => 0x00000002", '["authorization", "x-amz-content-sha256"]',
    "curl -x proxy1:3128 https://example.com/", "bash -x a:b c@d", "the proxy: bob@example.com:22 x", "ProxyServer::main(@ARGV);",
    "< 334 UGFzc3dvcmQ6\n> *\n< 501 5.7.0 aborted\n", "size: 334\n> total\nabcdefgh\n", "x 1334 \n> dGVzdA==\n", "size: 334\ndGVzdA==\n",
    "proxyuser:x:1000:100::/home/proxyuser:/bin/bash",
])
def test_a_line_without_a_credential_stays(line):
    assert _make().scrub(line) == line


@pytest.mark.parametrize("line", [
    '"Cookie":["SESSIONID=%s"]}},"headers":{"X":["a=bcdefghij"]}', "map[Cookie:[SESSIONID=%s] Host:[a=bcdefghij]]", '"Cookie":"SESSIONID=%s","uri":"/?y=abcdefgh1"',
    r'\"Cookie\":[\"SESSIONID=%s\"],\"X\":[\"a=bcdefghij\"]', "GET /x;jsessionid=%s?y=abcdefgh1 HTTP/1.1",
])
def test_only_the_session_is_replaced(line):
    assert _make().scrub(line % _SECRET) == line % "SCRUBBED_COOKIE_1"


@pytest.mark.parametrize("line", [
    "(root) CMD (curl -u %s:pw https://example.com/a)", "curl --user %s:pw https://example.com/", "curl -sku '%s:p w' https://example.com/",
    "curl -u%s:pw https://example.com/", '''curl -H "X: a; b" -d '{"a":"b|c"}' -u "%s:pw" https://example.com/''', 'sh -c "curl -u %s:pw https://example.com/"',
    'a0="curl" a1="-u" a2="%s:pw" a3="https://example.com/"', '["curl", "-s", "-u", "%s:pw"]', r'[\"curl\",\"-u\",\"%s:pw\"]',
    '"Cmd": [\n  "curl",\n  "-u",\n  "%s:pw"\n]', "curl http://h1/?a&b -u %s:1000", "etcdctl --user %s:pw member list", "curl -u '%s:' ftp://example.com/",
])
def test_the_login_behind_curls_option_is_replaced(line):
    for login in ("support", "CORP\\bob", "BOB", "1000"):
        assert _make().scrub(line % login) == line % "SCRUBBED_LOGIN_1"


@pytest.mark.parametrize("line", ["db user=%s:Geheim77x", "x --user %s:Geheim77x h1", 'login="%s:Geheim77x"', '["x", "--user", "%s:Geheim77x"]', "username='%s:Geheim 77x'",
                                  'a0="x" a1="--user" a2="%s:Geheim77x"', "a0=x a1=--user a2=%s:Geheim77x", '"Cmd": [\n  "x",\n  "--user",\n  "%s:Geheim77x"\n]', "[x, --user, %s:Geheim77x]",
                                  "- --user\n- %s:Geheim77x", "x --user \\\n %s:Geheim77x", "x --user '%s':'Geheim77x'"])
def test_the_login_in_front_of_a_password_is_replaced(line):
    for login in ("support", "CORP\\bob", "BOB", "4711", "bob@example.com"):
        assert _make().scrub(line % login) == line % "SCRUBBED_LOGIN_1"
    for login in ("SCRUBBED_LOGIN_1", "user1", "$USER"):
        assert _make().scrub(line % login) == line % login


@pytest.mark.parametrize("line", ["user=root:root", "x --user nginx:nginx", "user=bob:x:1000", "user=system_u:system_r:x_t:s0", "user=bob:sommerwind"])
def test_the_login_in_front_of_another_word_stays(line):
    assert _make().scrub(line) == line


def test_a_login_of_two_words_is_replaced():
    for line in 'user="%s:Geheim77x"', 'curl --user "%s:Geheim77x"', "x --user '%s':'Geheim77x'":
        assert _make().scrub(line % "Jane Doe") == line % "SCRUBBED_LOGIN_1"


def test_the_login_curl_reports_is_replaced():
    line = "== Info: Proxy auth using Basic with user 'bob'"
    assert _make().scrub(line) == line.replace("bob", "SCRUBBED_LOGIN_1")


@pytest.mark.parametrize("url", [
    "https://hooks.slack.com/services/%s", "https://a.webhook.office.com/webhookb2/%s", "https://discord.com/api/webhooks/1/%s",
    "https://api.telegram.org/bot12:%s", "https://events.pagerduty.com/integration/%s/enqueue"])
def test_the_address_of_a_webhook_is_a_credential(url):
    line = 'HOOK="%s" next' % (url % _SECRET)
    out = _make().scrub(line)
    assert _SECRET not in out and out.startswith('HOOK="https://') and out.endswith('SCRUBBED_SECRET_1" next')
    assert _make().scrub(out) == out
    page = 'see https://api.slack.com/messaging/webhooks and https://discord.com/api/docs'
    assert _make().scrub(page) == page


def test_a_login_in_base64_is_replaced():
    pair = _b64("bob:" + _SECRET)
    for line, blob in (("_auth=%s", pair), ("//registry.example.com/:_auth = \"%s\"", pair),
                       ("http-request set-header Authorization Basic\\ %s", pair), ("- name: Authorization\n  value: Basic %s", pair),
                       ('"Accept"=>"*/*", "Authorization"=>"Basic %s"', pair), ("[('Authorization', 'Basic %s')]", pair),
                       ('[{"value":"Basic %s","name":"Authorization"}]', pair), ('"GET / HTTP/1.1" 200 12 "basic %s"', pair),
                       ("- ---- 1/1/0/0/0 0/0 {Basic %s|curl} \"GET / HTTP/1.1\"", pair),
                       ("> mail[192.0.2.1]:25: AUTH PLAIN %s", _b64("\0bob\0" + _SECRET)), ("AUTH LOGIN %s", _b64("bob@example.com"))):
        out = _make().scrub(line % blob)
        assert blob not in out and out.startswith(line.partition("%")[0]), out


@pytest.mark.parametrize("ask,answer", [
    ("web01 postfix/smtpd[7]: > h1[192.0.2.30]: ", "web01 postfix/smtpd[7]: < h1[192.0.2.30]: "), ("< ", "> "), ("", ""),
    ("  SMTP<< ", "  SMTP>> "), ("x smtpd[7]: > h1[192.0.2.30]: ", "x smtpd[9]: connect from h2[192.0.2.31]\nx smtpd[7]: < h1[192.0.2.30]: "),
])
def test_the_answers_of_an_smtp_login_are_replaced(ask, answer):
    text = f"{ask}334 VXNlcm5hbWU6\n{answer}%s\n{ask}334 UGFzc3dvcmQ6\r\n{answer}%s\r\n{ask}235 2.7.0 ok\n{ask}334 \n{answer}%s\n"
    out = _make().scrub(text % (_b64("bob"), _b64(_SECRET), _b64("\0bob\0" + _SECRET)))
    assert out == text % ("SCRUBBED_SECRET_1", "SCRUBBED_SECRET_2", "SCRUBBED_SECRET_3")


def test_a_registry_login_is_replaced_part_by_part():
    out = _make().scrub('{"auths": {"r.example.com": {"auth": "%s"}}}' % _b64("bob:" + _SECRET))
    assert base64.b64decode(out.split('"')[-2]).decode() == "SCRUBBED_LOGIN_1:SCRUBBED_SECRET_2"


def test_one_long_line_takes_linear_time():
    for unit in ("proxy=", "netroot=iscsi:", "proxy=a:", "login=a", "login=a:", "user \"a:", "authorization=token ", "://", "digest username=",
                 "authorization=", "authorization=a1", "basic a", 'authorization","value":"', "334 \n", "334 abcdefgh\n> ", "curl -u ", 'curl "', "curl &",
                 'cookie:["a=b",', "jsessionid=", "://a;user=", "a." * 60_000 + "://", "sshfs#", "proxy" + " " * 199_000, "\nproxy_user" + "\t" * 199_000,
                 "\nuser" + "\t" * 199_000, "\n# /root/.curlrc\nuser" + "\t" * 199_000 + ":", "cookie: a=b;" + "a-" * 51_000):
        assert takes_linear_time(_make().scrub, "authorization: " + unit * (200_000 // len(unit)) + "%"), unit
