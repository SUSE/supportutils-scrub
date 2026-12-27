# auth_scrubber.py
#
# HTTP credentials. Two shapes carry them into a capture and neither was
# recognised by the other scrubbers:
#
#     Authorization: Basic <base64 of "user:password">
#     scheme://user:password@host/path
#
# The base64 form is the dangerous one. It matches no token pattern (it is
# just base64), it decodes to a live credential, and a reverse-proxy access
# log records it on every single request, so one log file can carry thousands
# of copies of a working password or API token.
#
# Both shapes are scrubbed PART BY PART instead of being replaced wholesale,
# because the structure is diagnostic while the value never is. Whether the
# password field is empty, and whether a URL carries a username at all, are
# precisely the facts needed to explain a failing authentication sequence.
# So "user:" keeps its visibly-empty password and "user:pw" does not:
#
#     base64("user:")    -> base64("SCRUBBED_LOGIN_1:")
#     base64("user:pw")  -> base64("SCRUBBED_LOGIN_1:SCRUBBED_SECRET_1")
#     https://user@host  -> https://SCRUBBED_LOGIN_1@host
#
# A blanket replacement would remove the credential and the diagnosis with it.

import base64
import binascii
import re

from supportutils_scrub.fastsub import _edited, fold, gsub
from supportutils_scrub.password_scrubber import login_pairs
from supportutils_scrub.scrubber import Scrubber, is_pseudonym


# Anchored on the header name, so a bare "Basic <word>" in prose is never
# touched. What stands between the name and the value is what matters here:
# JSON access logs write {"authorization":"Basic ..."}, and a pattern expecting
# `Authorization:` never matches it because of the quote. Ruby writes =>,
# Kubernetes {"name":"Authorization","value":"Basic ..."}, Apache and nginx a
# blank and a quote, and haproxy escapes the blank in the value.
_BEHIND_NAME = r'(?:\\*["\'])?(?:\s*[:=]>?|,?\s{0,99}(?:\\*["\'])?value(?:\\*["\'])?\s*[:=])\\?\s*\[?(?:b?\\*["\'])?'
_BLANK = r'[ \t]+(?:["\']|(?=[\w-]+\\[ \t]))'
# Python's headers are pairs. "token" and "negotiate" are words of a sentence
# as well, so they need a value that looks like one.
_AUTH_VALUE_RE = re.compile(
    r'(?i)((?:proxy-)?authorization(?:' + _BEHIND_NAME + '|' + _BLANK + r'|["\'],\s*b?["\']))'
    r'(basic|bearer|(?:token|apikey|negotiate)(?=\\?[ \t]+(?:[^\s"\']*\d|[^\s"\']{20})))(\\?[ \t]+(?:[\w-]{1,30}=(?:\\*["\'])?(?=\w))?)'
    r'([A-Za-z0-9+/._~-]+(?::[\w+/.~-]+)*={0,2})'
)

# Authorization: x, and Authorization: GenieKey x. With only a blank it has to
# be a header that is set: SET SESSION AUTHORIZATION 'x' names a login.
# (?=(x))\2 is an x that is not tried again letter by letter.
_RAW_AUTH_RE = re.compile(
    r'(?i)((?:proxy-)?authorization(?:' + _BEHIND_NAME + r'|(?<=(?:set|add|der)[ \t]authorization)' + _BLANK + r')'
    r'(?:(?!(?:basic|bearer|digest|negotiate|ntlm|apikey|token)\b)[a-z][\w-]{1,30}\\?[ \t]+)?)'
    r'(?!0x[\da-f]{1,8}\b|[\w-]+=scrubbed_)(?=[^\s"\'\\]{0,99}\d)(?=[^\s"\'\\]{0,99}[a-z])(?=([\w+/.~=-]{8,2000}))\2(?=["\'\s,\\]|\Z)')
# The session in a request or an answer: Cookie: a=b; c=d, Set-Cookie: a=b; Path=/
# Go logs the values of a header as a list: "Cookie":["a=b"], map[Cookie:[a=b]]
_COOKIE_RE = re.compile(
    r'(?i)\bcookie(?:(?:\\*["\'])?(?::|=>)|["\'],)[ \t]*(?:\[(?:(?:\s{0,99}\\*["\'][^\n"\'\\]*\\*["\'],?)+|[^\]\n]+)'
    r'|(?:\\*["\'])?(?=[^\s=;"\']{1,99}=)[^\n"\'\\]+)')
_COOKIE_PAIR_RE = re.compile(
    r'(?i)(\b(?!(?:path|domain|expires|max-age|samesite|version|comment|priority)=)[^\s=;,:"\']{1,200}=)(?!>)([^\s;,"\'\\]{8,})')
# and in an address, or in haproxy's log
_SESSION_RE = re.compile(
    r'(?i)(\b(?:jsessionid|phpsessid|sap-contextid|(?<=[;?&])session_?id)=)([\w.!%~-]{8,})')
# base64 of a login, or of \0login\0password
_SMTP_AUTH_RE = re.compile(r'(\bAUTH[ \t]+(?:PLAIN|LOGIN)[ \t]+)([A-Za-z0-9+/]{8,}={0,2})(?![\w+/=-])')

# "334 UGFzc3dvcmQ6" asks for the password, and the client answers in base64 on
# the next line; another connection of the mail server may come in between
_SMTP_ANSWER_RE = re.compile(
    r'(?m)(\b334 (?:[A-Za-z0-9+/]{8,}={0,2})?[ \t\r]*\n(?:[^\n]{0,300}\n){0,2}?(?:[^\n]{0,200}[<>:])?[ \t]*)'
    r'((?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=|[A-Za-z0-9+/]{4}))(?=[ \t\r]*$)')

# RFC 3986 userinfo. Neither class crosses '/', so the match cannot run past
# the authority into a path or query containing '@'. The password may hold an
# unencoded '@' (P@ssw0rd): the userinfo ends at the last '@' before the path.
# /etc/fstab (and with a backslash an autofs map) names the file system in
# place of the scheme. JDBC's sqlserver://host:1433;user=a;password=p@ss has
# parameters there and no login.
_URL_CRED_RE = re.compile(
    r'(?i)(\bsmb://[\w.-]{1,99}/(?=[^\s/:@]{1,99}:[^\s/]{1,99}@)|(?<=[a-z0-9+.-])://(?![^\s/@]*;(?:user|password)\w*=)'
    r'|\b(?:curlftpfs|sshfs)(?:\\?#|[ \t])(?=[^\s/]{0,999}@))'
    # a login may be an address itself: https://jdoe@example.com:pw@host/
    # and redis has none: redis://:pw@host/
    r'([^\s/:"\'<>]*)'
    r'(?::([^\s/"\'<>]*))?'
    r'@'
)

# login:password without a scheme: curl's configuration (YaST writes the proxy's
# there), SMT's, squid, Galera, dracut's iSCSI root, a proxy variable
_PAIR_RE = re.compile(
    r'(?i)(proxy[-_]?user[ \t]*(?:(?:=|:(?=[ \t"\']))[ \t]*|(?<=[ \t]))["\']?|\nuser[ \t]*(?:=[ \t]*|(?<=[ \t]))"'
    r'|\blogin=|\bproxyauth=|\bwsrep_sst_auth[ \t]*=[ \t]*["\']?)([^\s:"\'/]{1,256}):([^\s"\']+)')
_PROXY_PAIR_RE = re.compile(
    r'(?i)(\bnetroot=iscsi:|(?:proxy["\']?(?=[ \t=:,])|\bcurl\b[^\n|;]{0,99}?[ \t"\']-x["\']?)[ \t]*(?:[=:,][ \t]*)?(?:a\d+=)?["\']?)'
    r'([^\s:"\'/@=,][^\s:"\'/@]{0,255}):([^\s"\'/]{1,512})(?=@)')
# there without quotes, and with -u
_CURLRC_RE = re.compile(r'(?m)^# \S*/\.curlrc\n(?:(?!#==\[).*\n?)*')
_CURLRC_LOGIN_RE = re.compile(r'(?im)^([ \t]*-{0,2}(?:u|user|proxy-user)[ \t]*(?:[=:][ \t]*|(?<=[ \t]))["\']?)([^\s:"\']{1,256}):([^\s"\']+)')
# base64 of a login and its password: a registry's in containers' auth.json and
# in an .npmrc, and "Basic x" where nothing names the header, as in an access log
_LOGIN_PAIR_RE = re.compile(
    r'("auth"\s*:\s*"|_auth[ \t]*=[ \t]*"?|\b[Bb]asic\\?[ \t]+(?=[\w+/=]{8}))([A-Za-z0-9+/]{4,}={0,2})(?![\w+/=-])')
_CURL_LOGIN_RE = re.compile(r"(\bauth using \w+ with user ')([^'\n]+)(?=')")
# curl -u login:x up to the next command, also as a list of its words. The
# password pass takes what stands behind the colon.
_CURL_RE = re.compile(r'\b(?:curl|etcdctl)\b(?:["\'],\s{0,99}\\?["\']|[^\n|;&"\']+|&(?!&)|"[^"\n]*"|\'[^\'\n]*\')*')
_CURL_USER_RE = re.compile(
    r'([ \t"\'](?:-[fgiklnsvSLNZ#]{0,9}[uU]|--(?:proxy-)?user)(?:\\?["\'],?\s{0,99}(?:a\d+=)?|[ \t=]+)?\\?["\']?)'
    r'([^\s:"\'$%<>{}\\][^\s:"\'$%<>{}]{0,255})(?=:(?!//))')
# whoever has the address of a webhook can post to it
_HOOK_RE = re.compile(
    r'(?i)((?:hooks\.slack\.com/\w+/|\.webhook\.office\.com/\w+/|\bdiscord(?:app)?\.com/api/(?:v\d+/)?webhooks/'
    r'|api\.telegram\.org/bot(?=\d)|events\.pagerduty\.com/integration/))([^\s"\'<>?#\\]+)')
# base64 of "NTLMSSP": the domain, the user and the workstation are in it
_NTLM_RE = re.compile(r'TlRMTVNTUA[A-Za-z0-9+/]+={0,2}')

_DIGEST_USER_RE = re.compile(r'(?i)(\bdigest[ \t][^\n]{0,500}?\busername\s*=\s*")([^"]+)(")')

# SUSE Customer Center system logins, wherever they appear (SUSEConnect,
# zypper, logs), and the username= of a zypp credentials file that
# supportconfig copies into updates.txt. Its sed masks password= only.
SCC_LOGIN_RE = re.compile(r'\bSCC_[0-9A-Fa-f]{16,}(?![0-9A-Za-z_])')
_ZYPP_CREDS_RE = re.compile(
    r'(?m)^# /etc/zypp/credentials\.d/\S+\n(?:(?!#==\[).*\n?)*')
_CREDS_USER_RE = re.compile(r'(?im)^(username[ \t]*=[ \t]*)(\S+)')

# Conventional, non-secret logins that identify a protocol rather than a
# person. Skipped only when no password accompanies them.
_PUBLIC_LOGINS = frozenset({'git', 'anonymous', 'ftp'})

# Values already replaced by this or another scrubber; re-scrubbing them would
# allocate a second pseudonym for a pseudonym.
_ALREADY_SCRUBBED = ('SCRUBBED_', 'scrubbed_', 'email_')


def _decoded(blob):
    """The printable text that blob is the base64 of, or None."""
    try:
        text = base64.b64decode(blob, validate=True).decode('utf-8')
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    return text if text.replace('\0', '').isprintable() else None


def _login_pair(blob):
    """The "user:password" that blob is the base64 of, or None."""
    decoded = _decoded(blob)
    return decoded if decoded and ':' in decoded and '\0' not in decoded else None


class AuthScrubber(Scrubber):
    name = 'auth'
    """Replaces HTTP Basic/Bearer credentials and URL userinfo."""

    def __init__(self, mappings=None, deterministic=False,
                 email_scrubber=None, username_scrubber=None):
        self.auth_dict = dict(mappings.get('auth', {})) if mappings else {}
        self._counter = len(self.auth_dict)
        self.deterministic = deterministic
        # Delegates keep an identity consistent with the same identity written
        # in clear elsewhere in the capture. The address inside a Basic header
        # and the address in a repo config must land on one pseudonym, or an
        # engineer cannot tell they are the same account.
        self._email = email_scrubber
        self._user = username_scrubber

    @property
    def mapping(self):
        return self.auth_dict

    def _get_fake(self, real_value, prefix):
        """Return a consistent fake value for a real one."""
        return self._pseudonym('SCRUBBED_' + prefix, real_value)

    def _scrub_login(self, user):
        """Pseudonymise a credential username, reusing a sibling scrubber's
        mapping when that scrubber already knows the identity."""
        if not user or user.startswith(_ALREADY_SCRUBBED) or is_pseudonym(user):
            return user
        if self._email is not None:
            fake = self._email.scrub(user)
            if is_pseudonym(fake):
                return fake
        if self._user is not None:
            # CORP\jdoe is jdoe, but a known schmidt is only a part of schmidt.anna
            fake = self._user.scrub(self._user.account(user))
            if is_pseudonym(fake) and '.' not in fake:
                return fake
        return self._get_fake(user, 'LOGIN')

    def _replace_login(self, m):
        return m.group(1) + self._scrub_login(m.group(2))

    def _scrub_secret(self, secret):
        if secret.startswith(_ALREADY_SCRUBBED):
            return secret
        return self._get_fake(secret, 'SECRET')

    def _replace_pair(self, m):
        lead, user, secret = m.groups()
        # squid's login=NEGOTIATE:proxy, user = 1000:1000, $USER:$PASS
        if (user == 'NEGOTIATE' or (user + secret).isdigit() or user[0] == '$' and secret[0] in '$:'
                or user.startswith(_ALREADY_SCRUBBED)):
            return m.group(0)
        return lead + (user if user == '*' else self._scrub_login(user)) + ':' + self._scrub_secret(secret)

    def _replace_session(self, m):
        if m.group(2).startswith(_ALREADY_SCRUBBED):
            return m.group(0)
        return m.group(1) + self._get_fake(m.group(2), 'COOKIE')

    def _basic(self, blob):
        """Re-encode a Basic credential with both halves scrubbed.

        Fails closed: anything that does not decode to a printable
        "user:password" pair is replaced wholesale, because an undecodable
        blob sitting in an Authorization header is far more likely to be a
        credential we could not parse than a false positive.
        """
        if blob.startswith(_ALREADY_SCRUBBED):
            return blob
        decoded = _login_pair(blob)
        if decoded is None:
            return self._get_fake(blob, 'BASIC')

        user, _, secret = decoded.partition(':')
        # An empty password stays empty. That trailing colon is the entire
        # diagnosis when a client sends a username with no password and the
        # server answers 401 (or, after enough of them, 403).
        clean = self._scrub_login(user) + ':'
        if secret:
            clean += self._scrub_secret(secret)
        return base64.b64encode(clean.encode('utf-8')).decode('ascii')

    def _replace_header(self, m):
        prefix, scheme, gap, blob = m.group(1), m.group(2), m.group(3), m.group(4)
        if scheme.lower() == 'basic':
            return prefix + scheme + gap + self._basic(blob)
        if blob.startswith(_ALREADY_SCRUBBED):
            return m.group(0)
        return prefix + scheme + gap + self._get_fake(blob, 'BEARER')

    def _replace_url(self, m):
        scheme, user, secret = m.group(1), m.group(2), m.group(3)
        if user.startswith(_ALREADY_SCRUBBED):
            return m.group(0)
        if secret is None and user.lower() in _PUBLIC_LOGINS:
            return m.group(0)
        out = scheme + self._scrub_login(user)
        if secret is not None:
            # "user:@host" keeps its empty password for the same reason the
            # Basic form does.
            out += ':' + (self._scrub_secret(secret) if secret else '')
        return out + '@'

    def scrub(self, text):
        """Replace HTTP credentials in text. Returns scrubbed text."""
        text = gsub(_NTLM_RE, lambda m: self._get_fake(m.group(0), 'NTLM'), text)
        text = gsub(_PAIR_RE, self._replace_pair, text)
        if text.startswith('user'):                # a .curlrc of its own
            text = _PAIR_RE.sub(self._replace_pair, '\n' + text, 1)[1:]
        text = gsub(_PROXY_PAIR_RE, self._replace_pair, text)
        text = gsub(_CURLRC_RE, lambda s: _CURLRC_LOGIN_RE.sub(self._replace_pair, s.group()), text)
        text = gsub(_CURL_LOGIN_RE, self._replace_login, text)
        text = gsub(_CURL_RE, lambda c: _CURL_USER_RE.sub(self._replace_login, c.group()), text)
        # as behind curl: the password pass takes the other half
        text = _edited(text, [(start, end, self._scrub_login(text[start:end]))
                              for (start, end), _, certain in sorted(login_pairs(text)) if certain and text[start] not in '$%{'])
        text = gsub(_LOGIN_PAIR_RE,
            lambda m: m.group(1) + (self._basic(m.group(2)) if _login_pair(m.group(2)) else m.group(2)), text)
        text = gsub(_COOKIE_RE, lambda c: _COOKIE_PAIR_RE.sub(self._replace_session, c.group()), text)
        text = gsub(_SESSION_RE, self._replace_session, text)
        for rx in (_SMTP_AUTH_RE, _SMTP_ANSWER_RE):
            text = gsub(rx, lambda m: m.group(1) + self._get_fake(m.group(2), 'SECRET') if _decoded(m.group(2)) else m.group(), text)
        if 'authorization' in (fold(text) or text.lower()):
            text = gsub(_AUTH_VALUE_RE, self._replace_header, text)
            text = gsub(_RAW_AUTH_RE, lambda m: m.group(1) + self._scrub_secret(m.group(2)), text)
            text = gsub(_DIGEST_USER_RE, 
                lambda m: m.group(1) + self._scrub_login(m.group(2)) + m.group(3), text)
        text = gsub(_URL_CRED_RE, self._replace_url, text)
        if '://' in text:
            text = gsub(_HOOK_RE, lambda m: m.group(1) + self._scrub_secret(m.group(2)), text)
        if '/etc/zypp/credentials.d/' in text:
            text = gsub(_ZYPP_CREDS_RE, 
                lambda s: _CREDS_USER_RE.sub(
                    lambda m: m.group(1) + self._scrub_login(m.group(2)), s.group(0)),
                text)
        if 'SCC_' in text:
            text = gsub(SCC_LOGIN_RE, lambda m: self._scrub_login(m.group(0)), text)
        return text
