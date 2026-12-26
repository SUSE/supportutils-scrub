# cloud_token_scrubber.py

import re
from supportutils_scrub.fastsub import WordList, _edited, fold, giter, gsub
from supportutils_scrub.scrubber import FAKE_RE, Scrubber, is_pseudonym


_JWT_RE = re.compile(
    r'(eyJ[A-Za-z0-9_-]{10,9999}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+)'
)

_AWS_ACCESS_KEY_RE = re.compile(r'(AKIA[0-9A-Z]{16})')
_AWS_TEMP_KEY_RE = re.compile(r'(ASIA[0-9A-Z]{16})')
_AWS_SECRET_RE = re.compile(
    r'(?i)((?:aws_secret_access_key|SecretAccessKey|aws_session_token|SessionToken)'
    r'["\']?\s*[:=]\s*["\']?)([A-Za-z0-9+/=_-]{20,})'
)

_AZURE_CONNSTR_RE = re.compile(
    r'(?i)((?:AccountKey|SharedAccessKey)\s*=\s*)([A-Za-z0-9+/=]{20,})'
)
_AZURE_SAS_RE = re.compile(
    r'([?&](?:sig|sv|se|sp|spr|srt|ss)=)([A-Za-z0-9%+/=]{20,})'
)

# The whole query is the token, without a name: every updates.suse.com
# repository URL of a system registered with SCC (166 characters and more; a
# page title or a UUID is shorter).
_URL_TOKEN_RE = re.compile(
    r'(https?://[^\s?"\'<>|]{1,2000}\?)(?=[A-Za-z_-]*\d)([A-Za-z0-9_-]{64,}={0,2})(?![A-Za-z0-9_=%-])'
)

_GCP_PRIVKEY_RE = re.compile(
    r'("private_key"\s*:\s*")(-----BEGIN[^"]+)"'
)

# The body of a private key, or of a certificate: that names its owner, the
# company and the hosts. The BEGIN/END lines stay so the kind is still visible.
# On the removed side of a diff a sixth dash stands in front of the END line.
PEM_KIND = (r'(?:[A-Z0-9 ]*(?:PRIVATE KEY(?: BLOCK)?|PUBLIC KEY BLOCK|CERTIFICATE(?: REQUEST)?)'
            r'|X509 CRL|PKCS7|CMS|OpenVPN Static key V\d)')
_PEM_RE = re.compile(
    r'(-----BEGIN (' + PEM_KIND + r')-----)((?:[^-]|-(?!----))*)(?=-?-----END ' + PEM_KIND + '-----)')
# more than the lines of one: two that were cut off, and what stands between them
_TEXT_ROW_RE = re.compile(r'\n(?![A-Z][\w-]{1,30}: )(?![^\n]*[A-Za-z0-9+/]{16})(?:[^\s]+[ \t]+){4}\S')
# the rows of one that head, tail or a limit on the length cut off
_NO_END_RE = re.compile(
    r'(-----BEGIN (' + PEM_KIND + r')-----)((?:\r?\n[A-Z][\w-]{1,30}: [^\n]{0,200}){0,5}'
    r'(?:(?:\s|\\[nr])+[A-Za-z0-9+/]{16,}={0,2}(?![^\s\\"\']))+)')
_NO_BEGIN_RE = re.compile(
    r'(?m)(?<![A-Za-z0-9+/]{40}\n)(?<![A-Za-z0-9+/]{40}\r\n)^((?:[ \t]{0,20}[A-Za-z0-9+/]{40,76}\r?\n)+'
    r'(?:[ \t]{0,20}[A-Za-z0-9+/]{1,76}={0,2}\r?\n)?)(?=[ \t]{0,20}-----END (' + PEM_KIND + ')-----)')
# a row of one behind the stamp of a log
_MARK_RE = re.compile(r'-----(BEGIN|END) (' + PEM_KIND + r')-----')
LOGGED_ROW_RE = re.compile(r'(?m)^[^\n]{1,400}?(?<![\w+/=.-])([A-Za-z0-9+/]{40,76}={0,2})[ \t]*\r?$')
# and the last one, or one that was cut off
_LAST_ROW_RE = re.compile(
    r'[ \t]*\r?\n[^\n]{1,400}?(?<![\w+/=.-])([A-Za-z0-9+/]{1,76}={0,2})[ \t]*\r?(?:\n(?=[^\n]{1,400}-----END )|\Z)')
# sed '/-----BEGIN X-----/,/-----END X-----/p', "between -----BEGIN X----- and",
# -----BEGIN X-----MIIC...: what goes on like this is no key, unless a line of one
# follows after all
_NAMED_RE = re.compile(r'(?:[\s\\]|(?<=\\)[nr])*(?:[^\w\s\\+]|\Z)|[ \t]+[a-z]+[ ,.]|[\w+/\s]{0,60}\.\.\.')
_KEY_LINE_RE = re.compile(r'(?<![A-Za-z0-9+/])[A-Za-z0-9+][A-Za-z0-9+/]{31,}')
# kubeconfig: the same in base64
_CLIENT_KEY_RE = re.compile(r'(client-key-data["\']?:\s*["\']?)([A-Za-z0-9+/]{16,}={0,2})')
# the private numbers of a key as openssl -text and certtool print them, a key
# of klist -K, and the private parts of a JSON web key
_KEY_TEXT_RE = re.compile(
    r'(?i)(\b(?:priv(?:ate[ -]?(?:key|exponent))?|prime[12]|exp(?:onent)?[12]|coefficient):\s{1,99})'
    r'([0-9a-f]{2}(?::\s{0,99}[0-9a-f]{2}\b){15,})')
# and one as PuTTY and ssh.com save it
_SAVED_KEY_RE = re.compile(
    r'((?:\bPrivate-Lines: \d+|---- BEGIN SSH2 (?:ENCRYPTED )?PRIVATE KEY ----)\r?\n)'
    r'((?:[A-Z][\w-]*: [^\n]*\n)*(?:[A-Za-z0-9+/]{4,76}={0,2}\r?\n)*[A-Za-z0-9+/]{4,76}={0,2}(?!\S))')
_KEYTAB_RE = re.compile(r'(@[\w.-]{1,255}[ \t]+(?:\([\w.:-]{1,99}\)[ \t]+)?\(0x)([0-9a-f]{32,64})(?=\))')
_JWK_RE = re.compile(r'\{(?=[^{}]*\bkty\b)[^{}]*\}')
_JWK_PART_RE = re.compile(r'(\b(?:d[pq]?|p|qi?|k)\\?["\']\s*:\s*\\?["\'])(?!SCRUBBED_)([\w-]{20,})')
# such a block in base64 as a whole, or its body alone on one line. A last line
# below 40 letters holds nothing but the END marker.
_ENCODED_RE = re.compile(
    r'(?<![A-Za-z0-9+/])(?:LS0tLS1CRUdJTi[A-Za-z0-9+/]{40,}(?:\r?\n[ \t]*[A-Za-z0-9+/]{40,}(?![^\s=]))*|MII[A-Za-z0-9+/]{200,})={0,2}')

_BEARER_RE = re.compile(
    r'(?i)((?:Bearer|X-Auth-Token)\s+|(?:Authorization|token)\s*[:=]\s*(?:Bearer\s+)?["\']?)'
    r'([A-Za-z0-9._+/=-]{40,})'
)

_IDENTITY_TAG_RE = re.compile(
    r'(<identity>|identity:\s*)(eyJ[A-Za-z0-9_+/=-]{20,})'
)

# Tokens that say what they are with their first letters: GitHub, npm, GitLab,
# Docker Hub, Vault, Slack, Google, Dynatrace, Grafana, Hugging Face, PyPI,
# Stripe, age.
_PREFIXED_RE = re.compile(
    r'(?<![A-Za-z0-9])(?:(?:ghp_|gho_|ghs_|npm_)[A-Za-z0-9]{36,}|github_pat_\w{40,}'
    r'|(?:glpat-|glrt-|dckr_pat_|hvs\.|xox[abeprs]-|ya29\.)[\w-]{20,}|AIza[\w-]{35}'
    r'|dt0c01\.[A-Z0-9]{24}\.[A-Z0-9]{64}|glsa_[A-Za-z0-9]{32}_[0-9a-f]{8}|hf_[A-Za-z0-9]{34,}'
    r'|pypi-AgE[\w-]{50,}|sk_live_[A-Za-z0-9]{20,}|AGE-SECRET-KEY-1[0-9A-Z]{58})')
# What a node joins a cluster of k3s or RKE2 with, and a login of Rancher
_CLUSTER_RE = re.compile(
    r'(?<![A-Za-z0-9])(?:K10[0-9a-f]{64}::[^\s"\'<>,;&]{4,}|(?:token|kubeconfig)-[\w.-]{1,60}:[a-z0-9]{54}(?![A-Za-z0-9]))')

# Public key comments (user@host) identify accounts and foreign hosts that
# the hostname scrubber can't learn from this system's /etc/hosts. They go up
# to the end of the line, AutoYaST's </authorized_key>, or the \\n between the
# keys of a cloud's metadata.
_SSH_PUBKEY_RE = re.compile(
    r'\b((?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp\d+)(?:-cert-v\d\d)?(?:@openssh\.com)?\s+[A-Za-z0-9+/=]{40,})'
    r'[ \t]+(?!SCRUBBED_)((?:[ \t]*(?!</|\\[nr])[^\s"\'])+)'
)
# the same comment in their files
_SAVED_COMMENT_RE = re.compile(
    r'((?:\nEncryption: \S+\r?\n|---- BEGIN SSH2 PUBLIC KEY ----\r?\n(?:Subject: [^\n]*\n)?)Comment: "?)(?!SCRUBBED_)([^"\r\n]+)')
# and in what PuTTY and ssh -v print; a path is a file's
_OFFERED_KEY_RE = re.compile(
    r'(\b(?:Offering public key: |Server accepts key: |Will attempt key: |Authenticating with public key "))(?!/)'
    r'([^"\n]{1,200}?)(?= (?:RSA|DSA|ECDSA|ED25519)\S* SHA256:|")')

# Whose cloud this is: the number of an AWS account, the subscription, the
# tenant and the workspace of Azure.
_GUID = r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}'
# "account ID from AWS: ", but not "account ID lookup took (": that is a time
_IDS = r'[ _-]?ids?(?:[ \t]+(?:from|for|of|in|on)[ \t]+[a-z]\w{0,19}(?=[ \t]*[:=("\'\[]|[ \t]+is\b))?(?:[ \t]+is\b)?'
_GAP = r'(?:[^\w\s]|%(?:3[ad]|2[02])|[ \t]{1,40}(?![ \t])){1,6}'
_TO = r'(?:</\w{1,20})?' + _GAP + '(?:value' + _GAP + ')?'
_ACCOUNT_RES = (
    re.compile(r'(?i)(\barn(?::|%3A)aws[\w-]*(?:(?::|%3A)[\w-]*){2}(?::|%3A))(\d{12})(?!\d)'),
    re.compile('(?i)((?:account|owner)' + _IDS + _TO + r')(\d{12})(?!\d)'),
    re.compile(r'(?i)((?:(?:subscription|tenant|workspace)(?:' + _IDS + ')?|account' + _IDS + ')' + _TO
               + r'|subscriptions(?:\\{0,3}/|%2F))(' + _GUID + ')'),
)
_ACCOUNT_RE = re.compile(r'(?i)\d{12}|' + _GUID)
# the same everywhere: no account, that of all private logins at Microsoft, its services
_NOBODYS = {'0' * 12, 'ffffffff-ffff-ffff-ffff-ffffffffffff',
            '9188040d-6c67-4c5b-b112-36a304b66dad', 'f8cdef31-a31e-4b4a-93e4-5f571e91255a'}

# The fingerprint of a key: whoever holds the public key, as GitHub publishes
# it for an account, knows whose it is.
_FINGERPRINT_RE = re.compile(
    r'\b(SHA256:|MD5:)((?:[0-9a-f]{2}:){15,31}[0-9a-f]{2}\b|[A-Za-z0-9+/]{43}(?![A-Za-z0-9+/=]))')

# what the hostname and domain passes make of a host: host-3, host-3.dom2.com
_FAKE_HOST_RE = re.compile(
    r'(?:host-\d+|hostname_\d+)(?:(?:\.(?:sub_\d+|dom\d+|domain_\d+))+\.[A-Za-z]{2,24})?',
    re.IGNORECASE)


def is_nobodys(number):
    return number.lower() in _NOBODYS or FAKE_RE.fullmatch(number) is not None


def is_account(value):
    return _ACCOUNT_RE.fullmatch(value) is not None and not is_nobodys(value)


def accounts_in(text):
    """{number: None} of the cloud accounts the text names."""
    return {m.group(2).lower(): None for rx in _ACCOUNT_RES for m in giter(rx, text) if not is_nobodys(m.group(2))}


def is_scrubbed_comment(comment):
    """True for a key comment the hostname pass already took the real part
    out of: root@host-3, or a pseudonym on both sides. root@localhost has none."""
    user, _, host = comment.rpartition('@')
    return ((host == 'localhost' or _FAKE_HOST_RE.fullmatch(host) is not None)
            and (user in ('', 'root') or is_pseudonym(user)))


def is_no_key(body):
    """True for what stands behind a BEGIN line that is only named, or whose key is replaced."""
    return is_pseudonym(body.strip()) or _KEY_LINE_RE.search(body) is None and (
        _NAMED_RE.match(body) is not None or 'SCRUBBED_' in body)


def _logged_keys(text):
    """(PEM_KIND, [(start, end) of a row]) of the keys behind the stamps of a log. Up to
    five lines may stand between their rows: the key's own headers, other programs'."""
    marks = [*giter(_MARK_RE, text)]
    for before, m, after in zip([None] + marks, marks, marks[1:] + [None]):
        stamp = text[text.rfind('\n', 0, m.start()) + 1:m.start()].strip()
        if m.group(1) == 'BEGIN':
            near = m.end(), min(after.start() if after else len(text), m.end() + 20_000)
        elif before and before.group(1) == 'BEGIN':
            continue
        else:
            near = max(before.end() if before else 0, m.start() - 20_000), m.start()
        found = [row.span(1) for row in LOGGED_ROW_RE.finditer(text, *near)] if stamp else []
        rows, at = [], m.start()
        for row in found if m.group(1) == 'BEGIN' else reversed(found):
            if text.count('\n', *sorted((at, row[0]))) > 6:
                break
            rows.append(row)
            at = row[0]
        if rows:
            last = _LAST_ROW_RE.match(text, max(rows)[1])
            yield m.group(2), sorted(rows + [last.span(1)] if last else rows)


class CloudTokenScrubber(Scrubber):
    name = 'cloud_token'
    """
    Detects and replaces cloud provider tokens, keys, and credentials
    from AWS, Azure, and GCE/GCP.
    """

    def __init__(self, mappings=None, deterministic=False, auth=None):
        self.token_dict = dict(mappings.get('cloud_token', {})) if mappings else {}
        self._counter = len(self.token_dict)
        self.deterministic = deterministic
        self._auth = auth
        self._size = -1

    @property
    def mapping(self):
        return self.token_dict

    def _get_fake(self, real_value, prefix='TOKEN'):
        """Return a consistent fake token for a real one."""
        if is_pseudonym(real_value):        # hashed, it is as long as a key of AWS
            return real_value
        # the auth scrubber gives numbers to those in a header
        if prefix == 'BEARER' and self._auth and real_value not in self.token_dict:
            return self._auth._get_fake(real_value, prefix)
        return self._pseudonym('SCRUBBED_' + prefix, real_value)

    def name_account(self, number):
        # Azure writes them in either case; an older mapping has them as they stood
        same = next((n for n in (number, number.lower(), number.upper()) if n in self.token_dict), number.lower())
        return self._get_fake(same, 'ACCOUNT')

    def _replace_accounts(self, text):
        for rx in _ACCOUNT_RES:
            text = gsub(rx, lambda m: m.group() if is_nobodys(m.group(2)) else m.group(1) + self.name_account(m.group(2)), text)
        if self._size != len(self.token_dict):
            self._size = len(self.token_dict)
            self._numbers = {n.lower(): fake for n, fake in self.token_dict.items() if is_account(n)}
            self._list = WordList(self._numbers, frozenset('0123456789'), end=r'(?!\d)')
        return self._list.sub(lambda word, found: self._numbers[word], text)

    def _replace_body(self, body, kind):
        key = body.strip()
        return body.replace(key, self._get_fake(key, 'PRIVKEY' if re.search('PRIVATE|Static', kind) else 'CERT'))

    def _replace_pem(self, m):
        if is_no_key(m.group(3)) or _TEXT_ROW_RE.search(m.group(3)):
            return m.group(0)
        return m.group(1) + self._replace_body(m.group(3), m.group(2))

    def _replace_key(self, m):
        return m.group(1) + self._get_fake(m.group(2), 'PRIVKEY')

    def scrub(self, text):
        """Replace cloud tokens in text. Returns scrubbed text.

        Each pattern is gated by a cheap substring check so we don't run nine
        regexes over every file — most files contain none of these markers.
        """
        # The lowered copy is only needed for the gate checks; drop it before
        # the subs run so peak memory is not one full extra copy of the text.
        tl = fold(text) or text.lower()
        has_jwt = 'eyj' in tl
        has_aws_secret = any(k in tl for k in ('aws_secret_access_key',
                                               'secretaccesskey',
                                               'aws_session_token',
                                               'sessiontoken'))
        has_account_key = 'accountkey' in tl or 'sharedaccesskey' in tl
        has_sas = 'sig=' in tl or 'sv=' in tl or 'srt=' in tl
        has_bearer = ('bearer' in tl or 'authorization' in tl
                      or 'x-auth-token' in tl or 'token' in tl)
        del tl

        if has_jwt:
            text = gsub(_JWT_RE, 
                lambda m: self._get_fake(m.group(1), 'JWT'), text)
            text = gsub(_IDENTITY_TAG_RE, 
                lambda m: m.group(1) + self._get_fake(m.group(2), 'JWT'), text)

        if 'AKIA' in text:
            text = gsub(_AWS_ACCESS_KEY_RE, 
                lambda m: self._get_fake(m.group(1), 'AWS_KEY'), text)

        if 'ASIA' in text:
            text = gsub(_AWS_TEMP_KEY_RE, 
                lambda m: self._get_fake(m.group(1), 'AWS_TEMP'), text)

        if has_aws_secret:
            text = gsub(_AWS_SECRET_RE, 
                lambda m: m.group(1) + self._get_fake(m.group(2), 'AWS_SECRET'), text)

        if has_account_key:
            text = gsub(_AZURE_CONNSTR_RE, 
                lambda m: m.group(1) + self._get_fake(m.group(2), 'AZURE_KEY'), text)

        if has_sas:
            text = gsub(_AZURE_SAS_RE, 
                lambda m: m.group(1) + self._get_fake(m.group(2), 'AZURE_SAS'), text)

        if '://' in text:
            text = gsub(_URL_TOKEN_RE,
                lambda m: m.group(0) if is_pseudonym(m.group(2))
                else m.group(1) + self._get_fake(m.group(2)), text)

        for rx in (_PREFIXED_RE, _CLUSTER_RE):
            text = gsub(rx, lambda m: self._get_fake(m.group()), text)
        text = self._replace_accounts(text)
        text = gsub(_FINGERPRINT_RE, lambda m: m.group(1) + self._get_fake(m.group(2), 'FINGERPRINT'), text)

        if '"private_key"' in text:
            text = gsub(_GCP_PRIVKEY_RE, 
                lambda m: m.group(1) + self._get_fake(m.group(2), 'GCP_PRIVKEY') + '"', text)

        edits = []
        for kind, rows in _logged_keys(text):
            fake = self._replace_body('\n'.join(text[s:e] for s, e in rows), kind)
            edits += [(s, e, fake) for s, e in rows]
        text = _edited(text, edits)
        if '-----BEGIN ' in text:
            text = gsub(_PEM_RE, self._replace_pem, text)
            text = gsub(_NO_END_RE, self._replace_pem, text)
        if '-----END ' in text:
            text = gsub(_NO_BEGIN_RE, lambda m: self._replace_body(*m.groups()), text)
        if 'client-key-data' in text:
            text = gsub(_CLIENT_KEY_RE,
                lambda m: m.group(1) + self._get_fake(m.group(2), 'PRIVKEY'), text)
        text = gsub(_ENCODED_RE, lambda m: self._get_fake(m.group(), 'CERT'), text)

        for rx in (_KEY_TEXT_RE, _SAVED_KEY_RE, _KEYTAB_RE):
            text = gsub(rx, self._replace_key, text)
        if 'kty' in text:
            text = gsub(_JWK_RE, lambda m: _JWK_PART_RE.sub(self._replace_key, m.group()), text)

        if has_bearer:
            text = gsub(_BEARER_RE, 
                lambda m: m.group(1) + self._get_fake(m.group(2), 'BEARER'), text)

        if 'ssh-rsa' in text or 'ssh-ed25519' in text or 'ecdsa-sha2-' in text or 'ssh-dss' in text:
            text = gsub(_SSH_PUBKEY_RE,
                lambda m: m.group(0) if is_scrubbed_comment(m.group(2))
                else m.group(1) + ' ' + self._get_fake(m.group(2), 'SSH_COMMENT'), text)
        for rx in (_SAVED_COMMENT_RE, _OFFERED_KEY_RE):
            text = gsub(rx, lambda m: m.group(0) if is_scrubbed_comment(m.group(2))
                        else m.group(1) + self._get_fake(m.group(2), 'SSH_COMMENT'), text)
        return text
