# verify.py
import base64
import bisect
import contextlib
import functools
import os
import re
import shutil
import ipaddress

import tarfile
from supportutils_scrub import fastsub, listings
from supportutils_scrub.processor import (
    single_file_compression, own_path_of, compression_magic_ok,
    looks_binary, is_binary_head, is_archive_name, audit_plain, decode_files, drop_codes, text_probe,
    _ZstdPipe, _ZST_TAR_SUFFIXES,
)
from supportutils_scrub.auth_scrubber import AuthScrubber
from supportutils_scrub.cloud_token_scrubber import (
    LOGGED_ROW_RE, PEM_KIND, CloudTokenScrubber, is_account, is_nobodys, is_no_key, is_scrubbed_comment,
)
from supportutils_scrub.domain_scrubber import DOT_FORMS, is_preserved_domain, _VALID_TLDS
from supportutils_scrub.email_scrubber import EMAIL_RE, address, is_public_address, is_url_password
from supportutils_scrub.hostname_scrubber import is_service, preserved_hostnames
from supportutils_scrub.ip_scrubber import (
    BEFORE_DATE, BEHIND_WORD, IN_NAME_RE, PROC_ROUTE_RE, ROUTE_HINTS, IPScrubber, _WITH_PORT, _quad_starts,
    is_version, proc_net_little, proc_rows, proc_spans, swap_words,
)
from supportutils_scrub.ipv6_scrubber import (
    CANDIDATE_V6, MULTICAST, WELL_KNOWN, _EUI64_RE, _V6_HINTS, IPv6Scrubber, _address, _split_port, ipv4_in,
)
from supportutils_scrub.ldap_dn_scrubber import _is_safe_ad_value
from supportutils_scrub.learn import apart, name_parts
from supportutils_scrub.mac_scrubber import GROUP_OF_HOST, MACScrubber, joined_forms, macs_in, no_card
from supportutils_scrub.password_scrubber import (
    _OPEN_QUOTE_RE, _POINTER_RE, _SMALL_RE, _is_placeholder, _not_a_secret, any_case, closes, is_error_text, is_kept, is_message, is_pam_rule,
    is_no_token, is_reference, names_file, secret_spans,
)
from supportutils_scrub.scrubber import AFTER_ESCAPE, AT_SIGNS, FAKE_RE, dash_forms, in_pseudonym, is_pseudonym
from supportutils_scrub.serial_scrubber import spellings, stands_out
from supportutils_scrub.trie_re import build_trie_pattern
from supportutils_scrub.unlisted import DOMAIN, HOST, SECRET, USER, named_alike, named_in_addresses, unlisted_names
from supportutils_scrub.username_scrubber import UsernameScrubber

# (mapping section, label, match mode, minimum length). The minimum follows
# what each scrubber itself replaces: keywords at any length, names from 3.
_CATEGORIES = [
    ('ip',          'IPv4 address',  'ip',          6),
    ('ipv6',        'IPv6 address',  'ipv6',        6),
    ('mac',         'MAC address',   'mac',         6),
    ('domain',      'domain',        'domain',      4),
    ('hostname',    'hostname',      'word_i',      3),
    ('user',        'username',      'word',        3),
    ('keyword',     'keyword',       'substring_i', 1),
    ('serial',      'serial/UUID',   'substring_i', 6),
    ('sid',         'SAP SID',       'sid',         3),
    ('ldap_dn',     'LDAP name',     'rdn',         3),
    ('email',       'email address', 'substring_i', 6),
    ('password',    'password',      'secret',      6),
    ('auth',        'credential',    'secret',      6),
    ('cloud_token', 'cloud token',   'secret',      6),
]

# Names verify alone ignores; the SUSE domains the scrubber leaves alone are
# checked with is_preserved_domain.
_SAFE_DOMAIN_VALUES = {
    'microsoft.com', 'microsoft.net',   # upstream vendor
    'windowsupdate.com', 'windows.com',
    'digicert.com', 'verisign.com',      # certificate authorities
    'globalsign.com', 'comodo.com',
}

# ---------------------------------------------------------------------------
# 1. IP allowlist — structural guarantee
# ---------------------------------------------------------------------------
# After scrubbing, every IPv4 in the output must be in one of these safe ranges.
# Anything else is flagged as a potential leak.
# Deliberately not the scrubber's pattern: verify must see what the scrubber
# misses. A sentence dot, an underscore and a dash range ("a-b") end an
# address; a package name before a dash ("nftables-1.4.4.2"), a further dotted
# number (an OID), "+" after it or a git-describe tail ("2.0.14.20.g4ee5e0c",
# 1.9.4.0.git, an rpm version) do not.
_OCTET = r'(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)'
_IPV4 = rf'{_OCTET}\.{_OCTET}\.{_OCTET}\.{_OCTET}'
_IP_LEFT = rf'(?:(?<![A-Za-z0-9.])(?<![A-Za-z]-)|(?<=\.\.)|{BEHIND_WORD}|{AFTER_ESCAPE})'
_IP_RIGHT = rf'(?![A-Za-z0-9+]|\.(?!{BEFORE_DATE})\d|\.g[0-9a-f]{{6,}}|\.(?:fw|git)\b|-(?!{_IPV4}))'
_IP_RE = re.compile(rf'({_IP_LEFT}{_IPV4}{_IP_RIGHT}|{_WITH_PORT})')
# a global or a unique local IPv6 address outside the ranges for documentation
_V6_RE = re.compile(
    r'(?i)(?:(?<![0-9a-z_:.])|(?<=\.\.))(?!2001:0?db8:|3fff:|fc00::(?![0-9a-f]))'
    r'(?:[23][0-9a-f]{3}|(f[cd][0-9a-f]{2})):[0-9a-f:]*[0-9a-f:](?![0-9a-z_])')

# Fake pools used by ip_scrubber
_FAKE_POOLS = [
    ipaddress.IPv4Network('198.16.0.0/12'),      # public pool
    ipaddress.IPv4Network('100.79.0.0/16'),       # link-local pool
    ipaddress.IPv4Network('100.80.0.0/12'),       # 10.x pool
    ipaddress.IPv4Network('100.96.0.0/12'),       # 172.16.x pool
    ipaddress.IPv4Network('100.112.0.0/12'),      # 192.168.x pool
]

_SAFE_IPV4_ALWAYS = _FAKE_POOLS + [
    # Well-known safe addresses
    ipaddress.IPv4Network('127.0.0.0/8'),         # loopback
    ipaddress.IPv4Network('0.0.0.0/8'),           # unspecified, 0.0.0.255 is a mask
    ipaddress.IPv4Network('255.255.255.255/32'),  # broadcast
    ipaddress.IPv4Network('224.0.0.0/4'),         # multicast
    # All subnet masks (255.x.x.x are never real host IPs)
    ipaddress.IPv4Network('255.0.0.0/8'),
    # IANA special-purpose / documentation ranges
    ipaddress.IPv4Network('192.0.0.0/24'),        # IANA IPv4 special purpose
    ipaddress.IPv4Network('192.0.2.0/24'),        # TEST-NET-1
    ipaddress.IPv4Network('198.51.100.0/24'),     # TEST-NET-2
    ipaddress.IPv4Network('203.0.113.0/24'),      # TEST-NET-3
]

# Private/link-local ranges — safe when obfuscate_private_ip is disabled
_SAFE_IPV4_PRIVATE = [
    ipaddress.IPv4Network('10.0.0.0/8'),
    ipaddress.IPv4Network('172.16.0.0/12'),
    ipaddress.IPv4Network('192.168.0.0/16'),
    ipaddress.IPv4Network('169.254.0.0/16'),
]


def _build_safe_ipv4_nets(obfuscate_private_ip=False, obfuscate_public_ip=True):
    """Build the safe IPv4 list, including private ranges if they are not being scrubbed."""
    nets = list(_SAFE_IPV4_ALWAYS)
    if not obfuscate_private_ip:
        nets.extend(_SAFE_IPV4_PRIVATE)
    if not obfuscate_public_ip:
        # everything outside the private ranges is left as it is on purpose
        public = [ipaddress.IPv4Network('0.0.0.0/0')]
        for priv in _SAFE_IPV4_PRIVATE:
            public = [p for net in public
                      for p in (net.address_exclude(priv) if priv.network_address in net else [net])]
        nets.extend(public)
    return nets


def _is_safe_ipv4(ip_str, safe_nets):
    """Return True if the IPv4 address is in a known-safe range."""
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return True  # not a valid IP, ignore
    return any(addr in net for net in safe_nets)


_looks_like_version_context = is_version
# 1.2.3-45.67.8.9.x86_64.rpm, |1.2.3-45.67.8.9|noarch|, '[libfoo 15-SP6 1.2.3-45.67.8.9]'
_PACKAGE_RE = re.compile(r'(?:(?<=[ |-])|(\d\d-SP\d ))\d[\w.+~]*\.[\w.+~]*-\Z')
_ARCH_RE = re.compile(r'[.|](?:x86_64|noarch|aarch64|ppc64le|s390x|i[3-6]86|src)\b')


def _is_release(line, start, end):
    """Whether the four numbers at line[start:end] are the release of a package."""
    m = _PACKAGE_RE.search(line, max(0, start - 60), start)
    return bool(m and (m.group(1) or _ARCH_RE.match(line, end)))


# ---------------------------------------------------------------------------
# 2. MAC OUI allowlist
# ---------------------------------------------------------------------------
_FAKE_MAC_OUI = '00:1a:2b'  # fake OUI used by mac_scrubber


def _is_safe_mac(mac_str):
    """Return True if the MAC uses the fake OUI prefix or names no card."""
    normalized = mac_str.lower().replace('-', ':')
    return normalized.startswith((_FAKE_MAC_OUI, GROUP_OF_HOST)) or no_card(normalized)


# what follows the first group of an address, or of a time
_V6_TAIL_RE = re.compile(r':[0-9A-Fa-f:]{4,}')


def _near(ip, ctx):
    """Whether ip is a real address of the mapping, or of a network of one."""
    return ip in ctx['ips'] or ip.rpartition('.')[0] in ctx['networks'] and not FAKE_RE.fullmatch(ip)


def _may_hold(tail, ctx):
    """Whether an IPv6 address that ends in tail, maybe with a port, may hold such an address."""
    groups = [int(g[:5] or '0', 16) for g in tail.split(':')]          # a port has five digits, a checksum thousands
    return any(_near('%x.%x.%x.%x' % tuple(four), ctx) or _near('%d.%d.%d.%d' % (*divmod(four[2], 256), *divmod(four[3], 256)), ctx)
               for four in (([0, 0] + groups)[-4:], ([0, 0, 0] + groups)[-5:-1]))


def _real_addresses(text, ctx, check_mac):
    """[(position, category, value)] of the addresses that are none of ours,
    without those _IP_RE finds."""
    found = [(pos, 'unlisted MAC', mac) for pos, mac in macs_in(text)
             if not _is_safe_mac(mac)] if check_mac else []
    if ctx.get('ips') and ctx['check_ipv6'] and \
            any(_may_hold(tail, ctx) for tail in set(_V6_TAIL_RE.findall(text))):
        for m in fastsub.iter_spans(CANDIDATE_V6, text, fastsub.hint_spans(text, _V6_HINTS)):
            ip = _split_port(m)[0] if m.group(1).count(':') > 1 else None
            if ip and ip not in MULTICAST and any(ipv4_in(ip, ctx['ips'].__contains__, lambda v4: _near(v4, ctx))):
                found.append((m.start(1), 'IPv4 address in IPv6', m.group(1)))
    if not ctx['check_allowlist']:
        return found
    if ctx['check_ipv6']:
        if check_mac:
            found += [(m.start(), 'unlisted MAC', m.group())
                      for m in fastsub.giter(_EUI64_RE, text)]
        for m in fastsub.iter_spans(_V6_RE, text, fastsub.hint_spans(text, _V6_HINTS)):
            ip = _address(m.group()) or _address(m.group().rpartition(':')[0])
            if ip and ip not in WELL_KNOWN and (ctx['check_private'] or not m.group(1)):
                found.append((m.start(), 'unlisted IPv6', m.group()))
    for start, end, ip, _back in IPScrubber._spelled(
            text, _quad_starts(text), ctx['networks'].__contains__):
        if not ctx['is_safe'](ip):
            found.append((start, 'unlisted IPv4', text[start:end]))
    routes = proc_rows(PROC_ROUTE_RE, text, proc_spans(text, ROUTE_HINTS))
    little = bool(routes) and proc_net_little(text, None)
    for m in routes:
        for g in (1, 2):
            b = bytes.fromhex(m.group(g))
            ip, other = (str(ipaddress.IPv4Address(o)) for o in ((b[::-1], b) if little else (b, b[::-1])))
            # no row may say which order it is
            if not ctx['is_safe'](ip) and not FAKE_RE.fullmatch(other):
                found.append((m.start(g), 'unlisted IPv4', m.group(g)))
    return sorted(found)


# ---------------------------------------------------------------------------
# 3. Pattern scanning independent of mappings
# ---------------------------------------------------------------------------
# Well-known safe email-like patterns (not real addresses / not customer data)
_SAFE_EMAIL_DOMAINS = {
    'example.com', 'example.org', 'example.net',
    'localhost', 'localhost.localdomain',
    'microfocus.com',                            # vendor legacy
    'kernel.org', 'linux.it', 'vger.kernel.org',# kernel upstream
    'gnu.org', 'fsf.org', 'gcc.gnu.org',        # GNU/FSF
    'redhat.com', 'fedoraproject.org',           # upstream
    'debian.org', 'ubuntu.com', 'canonical.com', # upstream
    'apache.org', 'mozilla.org',                 # upstream
    'sourceforge.net', 'github.com', 'gitlab.com',
    'googlegroups.com', 'lists.sf.net',
}

# Systemd unit suffixes — name@instance.service is not an email
_SYSTEMD_SUFFIXES = ('.service', '.socket', '.timer', '.target', '.mount',
                     '.slice', '.scope', '.path', '.device',
                     '.catalog')

# NFS/system default pseudo-domains
_SAFE_EMAIL_DOMAINS.update({
    'defaultv4iddomain.com',   # NFS idmapd default
    'localdomain',
    'scrubbed.local',          # our own fake email domain
})

# Independent of the password scrubber: any key whose name ends in a secret
# word (db_password, MYSQL_ROOT_PASSWORD, SecretAccessKey, system_token, ...),
# quoted or not, with a value of any length. (The first letter by itself: the
# words are tried at every letter of a name, and in any case that is dear.)
_SECRET_NAME = (r'[\w.-]*(?=(?-i:[PpSs\u017fTtAaCc]))(?:pass(?:word|wd|phrase)?|pwd|pw|secret|secret[_-]?key'
                r'|token|authtok|api[_-]?key|access[_-]?key|private[_-]?key|credentials?)')
_SECRET_VALUE = (r'(?:[ubr]?\\*"(?P<dq>[^"\n]*)"|[ubr]?\\*\'(?P<sq>[^\'\n]*)\''
                 r'|(?P<u>(?:[^\s"\'`,;&|#<>(){}\[\]\\]|\\(?![rn]))+))')

_SECRET_PATTERNS = [
    (re.compile(r'-----BEGIN ' + PEM_KIND + r'-----(?!SCRUBBED_)'), 'private key'),     # or a certificate
    (re.compile(r'AKIA[0-9A-Z]{16}'), 'AWS access key'),
    # (what only begins like one is taken as well, without a value: one match, not a try at every eyJ in it)
    (re.compile(r'eyJ[A-Za-z0-9_-]{10,}(?P<u>(?:\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+)?)'), 'JWT token'),
    (re.compile(rf'(?i)(?<![\w.-])["\']?(?P<name>{_SECRET_NAME})["\']?\s*(?P<sep>::(?=[ \t])|:=|:(?!:)|=(?!~[ \t/"\']))\s*(?:(?<=credential=)[\w.-]+:\s*)?{_SECRET_VALUE}'),
     'password value'),
    (re.compile(rf'(?i)<(?P<tag>{_SECRET_NAME})>(?P<u>[^<\n]+)</'), 'password value'),
    (re.compile(rf'(?i)name\s*=\s*(["\'])(?P<tag>{_SECRET_NAME})\1[^>]{{0,1000}}?value\s*=\s*(["\'])(?P<u>[^"\'<>]*)\3'),
     'password value'),
    # "if you set a bindpw you should", "The rootpw directive"
    (re.compile(r'(?i)(?<![\w.-])(?:bindpw|rootpw)\s+[:=]?(?P<u>(?!\W?(?-i:[a-z]+)\W?(?:\s|$))\S+)'), 'password value'),
    (re.compile(r'(?i)\bsecret\s+"?(?P<u>[A-Za-z0-9+/]{16,}={0,2})"?\s*;'), 'password value'),
    (re.compile(r'(?i)\bldap\w*\s(?:[^\n]{0,1000}?\s)?(?-i:-w)\s+(?P<u>[^\s-]\S*)'), 'password value'),
    # /etc/zypp/credentials.d: the SCC login is a credential in its own right
    (re.compile(r'(?i)\busername\s*=\s*(?P<u>SCC_[0-9a-f]+)'), 'SCC credential'),
]
_SECRET_HINTS = ('pass', 'pw', 'secret', 'token', 'key', 'authtok', 'credential',
                 '-----begin', '-----end ', 'akia', 'eyj', 'scc_', ' -w ')
_SECRET_PLACEHOLDER_RE = re.compile(
    r'(?i)\*.*|\$.*|%.*|<.*|\{\{.*|/.*|none|null|nil|n/a|yes|no|true|false|on|off|x+|-+')


def _secret_value(m):
    gd = m.groupdict()
    for k in ('dq', 'sq', 'u'):
        if gd.get(k) is not None:
            return gd[k]
    return None


def _is_real_secret(val, sep=None):
    v = val.strip().rstrip(',;').strip('"\'').rstrip('\\')
    # C prints a NULL string as (null)
    if not v or _SECRET_PLACEHOLDER_RE.fullmatch(v.strip('()[]')) or is_pseudonym(v) or _is_placeholder(v):
        return False
    # "passwd: password changed", "pam_unix(passwd:chauthtok)": prose
    if sep == ':' and v.isalpha() and v.islower():
        return False
    return True


# the token pass takes these, so obfuscate_token decides about them
_TOKEN_NAMES = frozenset({'aws_secret_access_key', 'secretaccesskey', 'aws_session_token',
                          'sessiontoken', 'private_key'})
# C prints a NULL string as (null)
_C_NULL_RE = re.compile(r'[(\[](?:null|none|nil)[)\]]', re.IGNORECASE)
# systemd's ImportCredential=, LoadCredential=, ConditionCredential= and
# AssertCredential= name a credential (a glob, an id:path, a test);
# SetCredential= carries one and stays checked.
_CREDENTIAL_REFS = ('importcredential', 'loadcredential', 'conditioncredential',
                    'assertcredential')


def _not_a_secret_name(name, m, val):
    """Keys that end in a secret word without being one: the CPU's "Spec
    store bypass: Mitigation", sudoers' NOPASSWD: tag, postfix's
    sasl_passwd:600 (a map and its mode), the shell's pwd='~', a systemd
    credential reference, and "--set-credential= switch." (an option named in
    prose, its value empty)."""
    v = (val or '').strip('"\'')
    if name.endswith(('nopasswd', 'xdp_pass', 'compass', 'surpass', 'trespass', 'lbpw', 'ntlm_password', 'oem_password')) \
            or name in _CREDENTIAL_REFS or name in ('listpw', 'verifypw'):
        return True
    if name.endswith('bypass') and re.match(r'[A-Za-z]+\b', v):
        return True
    if name == 'accesskey' and len(v) == 1:             # a key on the keyboard, in HTML
        return True
    if name in ('pwd', 'oldpwd') and (v == '~' or v.startswith('~/')):
        return True
    sep = m.groupdict().get('sep')
    after = sep is not None and m.string[m.end('sep'):m.end('sep') + 1] in (' ', '\t')
    if name.endswith('passwd') and sep == ':' and not after \
            and re.fullmatch(r'[0-7]{3,4}', v):
        return True
    return name.startswith('-') and after and re.fullmatch(r'[a-z]+[.,;:]?|-+[A-Za-z][\w-]*', v) is not None


# behind the BEGIN of a key: the rest of the line and the next one that is not empty
# the last row of one, in front of its END line
_ROW_RE = re.compile(r'(?m)^[ \t]{0,20}[A-Za-z0-9+/]{4,76}={0,2}\r?\n\Z')
_END_RE = re.compile('-----END ' + PEM_KIND + '-----')
_BODY_RE = re.compile(
    r'[^\n]{0,500}(?:\n[^\n]{1,400}[ \t](?:(?:Proc-Type|DEK-Info): [^\n]*)?(?=\n)){0,3}(?:\n\s{0,99}[^\n]{0,500})?')
# "First pass: 100%", private-key = server.key
_LOOSE_RE = re.compile(r'(?:pass|pwd?|credentials?|key)\Z')


def _is_text(line, m):
    """True when the scrubber takes what stands behind a name and its separator for text."""
    start, end = m.span('name')
    pos, head = m.start(m.lastgroup), line[max(0, start - 1000):start]
    if line[end - 6:end].lower() == 'secret' and is_kept(line, end - 6, pos, m.end(m.lastgroup)):
        return True
    if m.lastgroup != 'u':
        return line[end] not in '"\'' and closes(line, pos, _OPEN_QUOTE_RE.search(line, m.end('sep'), pos).group(), head)
    # grep's "/etc/pam.d/common-password:-password optional ...": a file name, then a PAM
    # rule. "logins": {"password": 12}. "passwd: Sommerwind" may be a password.
    return is_reference(line, pos) or m.group('sep') == ':' and (
        is_pam_rule(line, pos) or is_error_text(line, pos, head)
        or _SMALL_RE.fullmatch(m.group('u')) is not None and (line[end] in '"\'\\' or line[end - 6:end].lower() == 'passwd')
        or not line[pos:pos + 200].strip().isalpha()
        and is_message(line, start, end, m.end('sep'), len(line) - line.endswith('\n')))


def _find_secrets(line):
    low = fastsub._fold(line)
    for pat, label in _SECRET_PATTERNS:
        needed = fastsub.plan(pat).required
        if low and needed and not any(literal in low for literal in needed):
            continue
        for m in pat.finditer(line):
            val = _secret_value(m)
            sep = m.groupdict().get('sep')
            if val is not None and not _is_real_secret(val, sep) or sep and _is_text(line, m):
                continue
            if val and sep and _POINTER_RE.match(line, line.find(val, m.end('sep'))):
                continue                           # gdb's address: _left_behind() reads what follows
            name = (m.groupdict().get('name') or '').lower()
            if _LOOSE_RE.search(name) and (name == 'private_key' or name not in _TOKEN_NAMES) and val:
                rest = line[m.start('u'):m.start('u') + 200].strip() if m.groupdict().get('u') else val
                if _not_a_secret(name, val, sep) or _not_a_secret(name, rest, sep):
                    continue
            if name == 'passwd' and line[m.start() - 1:m.start()] == '/':
                continue                           # grep -n bob /etc/passwd
            if (name or (m.groupdict().get('tag') or '').lower()).endswith('token') and val and is_no_token(val.strip('"\'')):
                continue
            if name.endswith('credentials') and names_file(line, m.end('name') - len('credentials')):
                continue
            if _not_a_secret_name(name, m, val):
                continue
            if label == 'password value' and name in _TOKEN_NAMES:
                label = 'token value'
            yield label, m


# Behind its own patterns, verify asks the scrubbers what they would still
# replace. In a file of a finished scrub that is nothing; a file the scrub
# never touched, or one of an older version, has it.
def _credentials(text):
    """{value: category} for the credential and token scrubbers."""
    values = {}
    for cls, category in ((AuthScrubber, 'credential'), (CloudTokenScrubber, 'token value')):
        scrubber = cls()
        scrubber.scrub(text)
        values.update((v, category) for v in scrubber.mapping if not is_pseudonym(v))
    return values


def _left_behind(text, path=''):
    """[(start, end)] of what a piece of the file path still holds for the password
    scrubber, and of the values above, wherever they stand."""
    values = [v for v in _credentials(text) if '\n' not in v]
    return secret_spans(text, path=own_path_of(path)), [m.span() for m in fastsub.giter(
        re.compile(build_trie_pattern(values)), text, fastsub.literals(values))] if values else []


# An HTTP Basic credential that survived scrubbing. The scrubbed form is still
# valid base64 of "login:secret", so the test cannot be "does it decode" — it
# is whether both halves are pseudonyms a scrubber allocates.
# The trailing lookahead stops the base64 class from matching the leading
# letters of a wholesale replacement such as "Basic SCRUBBED_BASIC_1".
_BASIC_CRED_RE = re.compile(
    r'(?i)(?:proxy-)?authorization"?\s*[:=]\s*"?basic[ \t]+'
    r'([A-Za-z0-9+/]+={0,2})(?![A-Za-z0-9+/=_-])'
)


def _basic_is_credential(blob):
    """True when a Basic blob still carries a real login.

    Anything that does not decode to printable "login:secret" is left alone:
    the scrubber replaces undecodable blobs wholesale, so a non-decoding value
    here is noise rather than a leak, and flagging it would fire on every file.
    """
    try:
        decoded = base64.b64decode(blob, validate=True).decode('utf-8')
    except Exception:
        return False
    if ':' not in decoded or not decoded.isprintable():
        return False
    login, _, secret = decoded.partition(':')
    return not (is_pseudonym(login) and is_pseudonym(secret))


# LDAP / Kerberos patterns. Values may hold spaces ("CN=John Smith"); a DN
# needs a DC= part, which keeps certificate subjects (CN, O, C) out.
_LDAP_DN_RE = re.compile(
    r'(?<![A-Za-z])(?:CN|OU|DC|O|L|ST|C)=[^,=\n]+(?:,\s*(?:CN|OU|DC|O|L|ST|C)=[^,=\n]+){2,}',
    re.IGNORECASE)
_DN_PART_RE = re.compile(r'(?i)(?<![A-Za-z])(CN|OU|DC)=([^,=\n]+)')
_SAFE_DC_VALUES = {'example', 'local', 'localdomain', 'test', 'invalid'}
# our own DC=dom1,DC=aaa: the made-up TLD is neither a real one nor a pseudonym
_FAKE_DC_RE = re.compile(r'(?i)(?<![A-Za-z])DC=(?:dom|domain_)\d+\s*,\s*DC=[a-z]{3}(?![\w-])')


def _dn_is_leak(dn, check_domain=True):
    if 'sysdb' in dn.lower():
        return False
    parts = _DN_PART_RE.findall(_FAKE_DC_RE.sub('DC=dom1', dn))
    if not any(t.upper() == 'DC' for t, _ in parts):
        return False
    for typ, val in parts:
        val = val.strip().strip('"\'>)')
        if typ.upper() == 'DC':
            if not check_domain:
                continue
            val = re.match(r'[\w-]*', val).group(0).lower()
            if val in _VALID_TLDS or val in _SAFE_DC_VALUES or is_service(val):
                continue
        elif _is_safe_ad_value(val):
            continue
        if not val or is_pseudonym(val) or is_preserved_domain(val):
            continue
        return True
    return False


# Require local part >= 3 alphanumeric chars, realm looks like an FQDN
# (at least one dot). Avoids binary garbage like "HEH@HHEHP" that happens
# to look like user@REALM but has no domain structure.
_KERBEROS_RE = re.compile(
    r'(?<![A-Za-z0-9@])([A-Za-z][A-Za-z0-9]{2,})@([A-Z][A-Z0-9-]*(?:\.[A-Z][A-Z0-9-]*)+)', re.ASCII)


# ---------------------------------------------------------------------------
# 4. Reverse identity extraction
# ---------------------------------------------------------------------------

def _extract_identity_from_original(original_folder, config=None):
    """
    Parse key supportconfig files from the ORIGINAL (unscrubbed) folder to build
    a set of identity tokens: hostname, FQDN, IPs, MACs, DNS servers, NTP servers,
    NFS servers, serial numbers, domain names, without what the config leaves in.
    Returns a set of strings to check for in the scrubbed output.
    """
    def on(kind):
        return getattr(config, 'obfuscate_' + kind, True)

    identity = set()
    if not original_folder or not os.path.isdir(original_folder):
        return identity

    # basic-environment.txt: hostname, FQDN
    hosts = set()
    if on('hostname'):
        _parse_basic_environment(original_folder, hosts)
    identity |= hosts
    # network.txt: IPs, MACs, DNS, domains
    network = set()
    _parse_network_txt(original_folder, network)
    identity.update(t for t in network if on(
        'mac' if t.count(':') == 5 and len(t) == 17 and '::' not in t else 'ipv6' if ':' in t
        else 'public_ip' if _IP_RE.fullmatch(t) else 'domain'))
    # hardware.txt: serial numbers
    if on('serial'):
        _parse_hardware_txt(original_folder, identity)

    # Filter out tokens that would cause false positives
    # - Must be 8+ chars to avoid generic words (Name, Domain, Service, etc.),
    #   but for the host itself
    # - Must not be a common English word or field label
    _generic_words = {
        'name', 'domain', 'service', 'server', 'system', 'network', 'default',
        'address', 'version', 'type', 'none', 'true', 'false', 'enabled',
        'disabled', 'unknown', 'localhost', 'specified', 'available',
        'not specified', 'to be filled', 'not available', 'tracking',
        'internet', 'ethernet', 'loopback', 'broadcast', 'multicast',
        'protocol', 'interface', 'hardware', 'software', 'firmware',
        'configuration', 'information', 'description', 'manufacturer',
        'product name', 'serial number', 'asset tag',
    }
    # IPs/MACs that are safe and should not be tracked as identity
    _safe_identity_prefixes = (
        '127.', '0.0.', '255.', '224.', '::1', 'fe80:', 'ff0',  # loopback, broadcast, multicast, link-local, IPv6 multicast
        '10.', '172.16.', '172.17.', '172.18.', '172.19.',
        '172.20.', '172.21.', '172.22.', '172.23.', '172.24.',
        '172.25.', '172.26.', '172.27.', '172.28.', '172.29.',
        '172.30.', '172.31.',
        '192.168.', '169.254.',  # private, link-local
        '3fff:',  # ours
    )
    # Local/mDNS domains that are not sensitive customer data
    _safe_identity_suffixes = ('.box', '.local', '.localdomain', '.arpa')
    filtered = set()
    kept = preserved_hostnames(config)
    for t in identity:
        # Strip surrounding quotes
        least = 3 if t in hosts else 8
        t = t.strip("'\"")
        if len(t) < least or is_pseudonym(t) or _FAKE_HW_RE.match(t) \
                or _IP_RE.fullmatch(t) and _is_safe_ipv4(t, _FAKE_POOLS):
            continue
        tl = t.lower()
        if tl in _generic_words or tl in kept:
            continue
        if t.isdigit():
            continue
        # Skip safe/private IPs and link-local/ULA IPv6
        if any(t.startswith(p) for p in _safe_identity_prefixes) or _ULA_RE.match(t):
            continue
        # Skip local/mDNS/ARPA domains
        if ('.' + tl).endswith(_safe_identity_suffixes):
            continue
        # Skip vendor/infrastructure domains
        if t.lower() in _SAFE_DOMAIN_VALUES or is_preserved_domain(t):
            continue
        filtered.add(t)
    return filtered


_ULA_RE = re.compile(r'(?i)fd[0-9a-f]{2}:')


def _safe_read(filepath):
    """Read a file returning empty string on error."""
    try:
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            return f.read()
    except Exception:
        return ''


def _parse_basic_environment(folder, identity):
    path = os.path.join(folder, 'basic-environment.txt')
    text = _safe_read(path)
    if not text:
        return
    # Hostname from "Linux <hostname> <kernel>" line
    for m in re.finditer(r'^Linux\s+(\S+)\s+', text, re.MULTILINE):
        hostname = m.group(1)
        identity.add(hostname)
        if '.' in hostname:
            identity.add(hostname.split('.')[0])  # short name
    # /etc/hostname section
    in_section = False
    for line in text.splitlines():
        if '# /etc/hostname' in line:
            in_section = True
            continue
        if in_section and line.startswith('#'):
            in_section = False
            continue
        if in_section:
            stripped = line.strip()
            if stripped:
                identity.add(stripped)


def _parse_network_txt(folder, identity):
    path = os.path.join(folder, 'network.txt')
    text = _safe_read(path)
    if not text:
        return
    # Extract IPs from ip addr output
    for m in re.finditer(r'inet6?\s+([0-9a-fA-F:.]+)(?:/\d+)?', text):
        identity.add(m.group(1))
    # Extract MACs from link/ether
    for m in re.finditer(r'link/ether\s+([0-9a-fA-F:]{17})', text):
        identity.add(m.group(1))
    # DNS servers from /etc/resolv.conf (only in resolv.conf section)
    in_resolv = False
    for line in text.splitlines():
        if '# /etc/resolv.conf' in line or '# resolv.conf' in line:
            in_resolv = True
            continue
        if in_resolv and line.startswith('#') and line.strip() != '#':
            in_resolv = False
        if in_resolv:
            m = re.match(r'^\s*nameserver\s+(\S+)', line)
            if m:
                identity.add(m.group(1))
            # search/domain only at line start (not inside /etc/services entries)
            m = re.match(r'^\s*(?:search|domain)\s+(.+)', line)
            if m:
                for domain in m.group(1).split():
                    # skip port/protocol patterns and bracketed names
                    if re.match(r'^\d+/(tcp|udp)$', domain):
                        continue
                    if domain.startswith('[') or domain.startswith('#'):
                        continue
                    identity.add(domain)


def _parse_hardware_txt(folder, identity):
    path = os.path.join(folder, 'hardware.txt')
    text = _safe_read(path)
    if not text:
        return
    # dmidecode serial numbers
    for m in re.finditer(r'Serial Number:[ \t]+(\S+)', text):
        val = m.group(1)
        if val.lower() not in ('not', 'none', 'n/a', 'to', 'be', 'filled'):
            identity.add(val)
    # UUID
    for m in re.finditer(r'UUID:[ \t]+(\S+)', text):
        identity.add(m.group(1))


# ---------------------------------------------------------------------------
# Core: build terms from mappings
# ---------------------------------------------------------------------------

# Fakes that are not word pseudonyms: the MAC scrubber's OUI, zeroed UUIDs.
_FAKE_HW_RE = re.compile(r'(?i)00:1a:2b:|00000000-0000-')

# Names too common to search for at 3 characters; the username scrubber never
# replaces the system words either.
_GENERIC_NAMES = (UsernameScrubber.COMMON_WORDS | UsernameScrubber.EXCLUDED_USERS
                  | {'localhost', 'linux', 'host', 'node', 'server', 'domain',
                     'name', 'none', 'null', 'true', 'false'})

_ALNUM_L, _ALNUM_R = rf'(?:(?<![A-Za-z0-9])|{AFTER_ESCAPE})', r'(?![A-Za-z0-9])'

# An IPv4 address in a /proc/net table, written as hex digits, is known by
# what the table puts around it, so a counter or a pointer that happens to
# hold the same digits is not taken for it. Each place is one lookbehind
# (one width each) and a lookahead over the address and what follows it:
_H8, _H4 = '[0-9A-Fa-f]{8}', '[0-9A-Fa-f]{4}'
_LINE = r'(?<![^\n])'                        # at a line start
_HEX8_PLACES = (
    # before its port (tcp, udp, ..., ip_vs) or a tab (route), as a log writes it
    r'(?:(?<![0-9A-Za-z])|(?<=#011)|(?<=\\t))(?=%s(?::%s(?![0-9A-Za-z])|\t|#011|\\t))' % (_H8, _H4),
    # ip_vs_conn(_sync) "%-3s %08X %04X %08X %04X %08X %04X": client,
    # virtual, real server after the protocol; an IPv4 real server of an
    # IPv6 service comes after a %pI6 client and virtual
    ) + tuple(r'(?<=%s%s%s)(?=%s %s )' % (_LINE, proto, lead, _H8, _H4)
              for proto in ('TCP ', 'UDP ', 'SCTP ', 'ICMP ', 'IP  ',
                            r'IP_\d ', r'IP_\d\d ', r'IP_\d\d\d ')
              for lead in ['', _H8 + ' ' + _H4 + ' ', (_H8 + ' ' + _H4 + ' ') * 2,
                           (_H4 + '(?::%s){7} %s ' % (_H4, _H4)) * 2]) + (
    # ip_mr_cache "%08X %08X %-3hd %8lu %8lu %8lu": the origin after the group
    r'(?<=%s%s )(?=%s -?\d{1,5} +\d+ +\d+ +\d+)' % (_LINE, _H8, _H8),
    # ip_mr_vif "... %05X %08X %08X": local, remote after the 000XX or
    # 080XX (VIFF_STATIC) flags
    r'(?<= 0[08]0[0-9A-Fa-f]{2} )(?=%s %s(?![^\n]))' % (_H8, _H8),
    r'(?<= 0[08]0[0-9A-Fa-f]{2} %s )(?=%s(?![^\n]))' % (_H8, _H8),
    # chronyc tracking "Reference ID    : %08X (%s)"
    r'(?<=%sReference ID    : )(?=%s \()' % (_LINE, _H8),
    # mcfilter "%3d %6.6s 0x%08x 0x%08x %6lu %6lu": the source, for an
    # ifindex of 3 to 10 digits
    ) + tuple(r'(?<=%s%s [^\n]{6} 0x%s 0x)(?=%s +\d+ +\d+(?![^\n]))' % (_LINE, idx, _H8, _H8)
              for idx in [r'[ \d]{2}\d'] + [r'\d{%d}' % n for n in range(4, 11)])

# mode -> (left boundary, right boundary, case-insensitive)
_MODES = {
    'ip':          (rf'(?:(?<!\d)|{AFTER_ESCAPE})(?<!\d\.)', r'(?=(?:\.\d{1,8})?(?!\d|\.\d))', False),
    'ipv6':        (rf'(?:(?<![0-9A-Fa-f:])|{AFTER_ESCAPE})', r'(?![0-9A-Fa-f]|:[0-9A-Fa-f])', True),
    # in groups of four digits it may be the half of an address
    'mac':         (rf'(?:(?<![0-9A-Fa-f])(?!(?<=[0-9A-Fa-f:]{{2}}:)\w{{4}}:)|{AFTER_ESCAPE})', r'(?![0-9A-Fa-f])', True),
    'domain':      (rf'(?:(?<![A-Za-z0-9-])|{AFTER_ESCAPE})', r'(?![A-Za-z0-9])', True),
    'word':        (_ALNUM_L, _ALNUM_R, False),
    'word_i':      (_ALNUM_L, _ALNUM_R, True),
    'sid':         (_ALNUM_L, _ALNUM_R, False),
    'rdn':         (r'(?:(?<=\bcn=)|(?<=\bou=)|(?<=\bdc=))', _ALNUM_R, True),    # ou=sudoers, not every "sudoers"
    'secret':      (_ALNUM_L, _ALNUM_R, False),
    'account':     (rf'(?:(?<!\d)|{AFTER_ESCAPE})', r'(?!\d)', True),      # as the scrub: backup210987654321eu
    'substring_i': ('', '', True),
    # an address in a /proc/net table, written as hex digits (see above);
    # the places are tried only where 8 hex digits start (a pattern run over
    # all of a text, as by line, would try them at every character)
    'hex8':        ('(?=%s)(?:%s)' % (_H8, '|'.join(_HEX8_PLACES)), '', True),
    'hex32':       (r'(?<![0-9A-Za-z])', r'(?![0-9A-Za-z])', True),
}


def _hex_forms(addr):
    """How the /proc/net tables write addr: in the order of either kind of
    machine, and an IPv4 one also as ::ffff:a.b.c.d in tcp6 (lowercase)."""
    try:
        b = ipaddress.ip_address(addr).packed
    except ValueError:
        return set()
    forms = [b]
    if len(b) == 4:
        forms.append(bytes(10) + b'\xff\xff' + b)
    return {f.hex() for f in forms} | {swap_words(f).hex() for f in forms}


def _collect_terms(mappings: dict):
    """({mode: set of terms}, {term: label}): what the mapping check looks for."""
    fakes = set()
    for key, _, _, _ in _CATEGORIES:
        fakes.update(v for v in (mappings.get(key) or {}).values() if isinstance(v, str))
    # a fake in one byte order can be a real address in the other
    fake_hex = set()
    for key in ('ip', 'ipv6'):
        for v in (mappings.get(key) or {}).values():
            fake_hex |= _hex_forms(v) if isinstance(v, str) else set()

    by_mode = {}
    labels = {}
    for key, label, mode, min_len in _CATEGORIES:
        for real_val in mappings.get(key) or {}:
            if not isinstance(real_val, str) or len(real_val) < min_len:
                continue
            low = real_val.lower()
            if low in _SAFE_DOMAIN_VALUES:
                continue
            # only a domain entry: a keyword or user that merely ends in
            # .suse.de is still the operator's and still verified
            if key == 'domain' and is_preserved_domain(real_val):
                continue
            if real_val in fakes or is_pseudonym(real_val) or _FAKE_HW_RE.match(real_val):
                continue
            if mode in ('word', 'word_i') and low in _GENERIC_NAMES:
                continue
            if key == 'serial' and not stands_out(real_val):
                continue
            # a lowercase word in the password map is prose the scrubber caught
            if mode == 'secret' and real_val.isalpha() and (real_val.islower() or real_val.isupper()):
                continue
            # what an older run learned by mistake: (null), root@host-3
            if (key == 'password' and (_C_NULL_RE.fullmatch(real_val) or _is_placeholder(real_val))) \
                    or (key == 'cloud_token' and (is_scrubbed_comment(real_val) or is_nobodys(real_val))):
                continue
            terms = [real_val]
            if mode == 'secret' and '\n' in real_val.strip():      # a key: one of its lines tells of a copy
                terms = [t for t in [max(real_val.split(), key=len)] if len(t) >= 32]
            if mode == 'sid':
                terms += ['SAP' + real_val, low + 'adm']
            if mode == 'mac':
                if no_card(low):
                    continue
                terms += joined_forms(real_val)
            if key == 'domain':
                terms += [real_val.replace('.', dot) for dot in DOT_FORMS if '.' in real_val]
            if key == 'user' and len(real_val) > 8:
                terms.append(real_val[:7] + '+')        # as ps cuts it
            if key in ('hostname', 'domain', 'user', 'keyword'):
                terms += dash_forms(real_val)
            if key == 'serial':
                terms += spellings(real_val)
            how = ('account' if key == 'cloud_token' and is_account(real_val)
                   else 'word_i' if mode == 'secret' and any_case(real_val) else mode)
            for t in terms:
                t = fastsub.key(t) if _MODES[how][2] else t
                by_mode.setdefault(how, set()).add(t)
                labels.setdefault(t, label)
            if mode in ('ip', 'ipv6'):
                for t in _hex_forms(real_val) - fake_hex:
                    by_mode.setdefault('hex8' if len(t) == 8 else 'hex32', set()).add(t)
                    labels.setdefault(t, label + ' in hex')
    return by_mode, labels


def _as_one(found):
    """What one pattern for all of the terms found makes of them: the leftmost, the
    longest of those starting there, and on from its end."""
    spans, end = [], 0
    for s, e in sorted(found, key=lambda se: (se[0], -se[1])):
        if s >= end:
            spans.append((s, e))
            end = e
    return spans


class _Terms:
    """The terms of one match mode.

    `rx` is the mode's one pattern: left boundary, a trie of the terms,
    right boundary. find() returns exactly the spans rx.finditer returns,
    without walking the text with it where it can be avoided: a pattern that
    starts with a lookbehind, or is case-insensitive, is tried by `re` at
    every character, and a mapping holds thousands of terms."""

    def __init__(self, mode, terms):
        self.mode = mode
        self.terms = terms
        left, right, self.ci = _MODES[mode]
        self._rx = None
        # A term holding a line end can never sit inside one line, except
        # as the line's very end: such a list is matched line by line, as
        # it always was.
        self.by_line = any('\n' in t or '\r' in t for t in terms)
        plain = fastsub.foldable(terms)
        # {a run of letters and digits: [(term, all of its runs)]}, but for
        # those that loose_runs may cut short, for the modes in which a term
        # starts and ends where such a run does
        self._by_run = {}
        if plain and not self.by_line and mode not in ('ip', 'ipv6', 'mac', 'account', 'substring_i'):
            for t in terms:
                runs = {run for run in fastsub.runs(fastsub._fold(t)) if len(run) < 99}
                self._by_run.setdefault(max(runs, key=len), []).append((t, runs))
        flags = re.IGNORECASE if self.ci else 0
        self._left = re.compile(left, flags) if left else None
        self._right = re.compile(right, flags)
        self._tail = None           # compiled when first needed, see _scan
        self._plain = plain
        self._first = fastsub.literals(terms) if plain else None
        # Addresses, matched anywhere in the text (no boundaries): every one
        # holds an '@', which is rare. Around each '@' the text is compared
        # with the terms that have theirs at the same place, by a slice and
        # a set lookup, so the pattern for ten thousand addresses is never
        # even compiled.
        self._at = None
        if plain and not left and not right and not self.by_line:
            with_at = [t for t in terms if '@' in t]
            rest = [t for t in terms if '@' not in t]
            rest_first = fastsub.literals(rest) if rest else ()
            if with_at and rest_first is not None:
                # offset of the '@' -> what stands before it in some term
                # -> lengths of those terms, longest first
                self._at = set(with_at)
                self._at_local = {}
                for t in with_at:
                    k = t.index('@')
                    self._at_local.setdefault(k, {}).setdefault(t[:k], set()).add(len(t))
                self._at_local = sorted(
                    (k, {local: sorted(sizes, reverse=True) for local, sizes in by_local.items()})
                    for k, by_local in self._at_local.items())
                self._rest_first = rest_first
                self._rest_rx = re.compile(
                    '(?:' + build_trie_pattern(rest) + ')',
                    re.IGNORECASE if self.ci else 0) if rest else None

    @property
    def rx(self):
        if self._rx is None:
            left, right, ci = _MODES[self.mode]
            self._rx = re.compile(left + '(?:' + build_trie_pattern(self.terms) + ')' + right,
                                  re.IGNORECASE if ci else 0)
        return self._rx

    def _around_at(self, text, low):
        """find() for a list of addresses, or None when '@' is too frequent."""
        hay = low if self.ci else text
        # one '@' costs a slice per place a term has its own; beyond one in
        # 256 characters the pattern over the whole text is the cheaper way
        if fastsub._count(low, ('@',), len(low) >> 8) < 0 or \
                (self._rest_first and fastsub._count(low, self._rest_first, len(low) >> 5) < 0):
            return None
        found = []                           # every occurrence of a term
        terms = self._at
        for i in fastsub._positions(low, ('@',)):
            for k, by_local in self._at_local:
                start = i - k
                if start < 0:
                    break                    # the offsets only grow from here
                sizes = by_local.get(hay[start:i])
                if sizes:
                    for size in sizes:
                        if hay[start:start + size] in terms:
                            found.append((start, start + size))
        if self._rest_rx is not None:
            match = self._rest_rx.match
            for pos in fastsub._positions(low, self._rest_first):
                m = match(text, pos)
                if m is not None:
                    found.append(m.span())
        return _as_one(found)

    def _by_runs(self, text, low, runs):
        """find() for names: only one that has all of its runs of letters and
        digits in the text is searched. None when these are too many."""
        there = [t for run in runs if run in self._by_run for t, its in self._by_run[run] if its <= runs]
        if len(there) > 99:
            return None
        hay = low if self.ci else text
        found = []
        for t in there:
            i = hay.find(t)
            while i != -1:
                if self._left.match(text, i) and self._right.match(text, i + len(t)):
                    found.append((i, i + len(t)))
                i = hay.find(t, i + 1)
        return _as_one(found)

    def _candidates(self, low):
        """Sorted positions a match can start at, or None when there are
        too many for that to pay off."""
        if self._first is None:
            return None
        n = fastsub._count(low, self._first, len(low) >> 5)
        if n < 0:
            return None
        return fastsub._positions(low, self._first) if n else []

    def _scan(self, hay):
        """find() by the pattern without its lookbehind and without
        IGNORECASE (hay is the lowercase copy for a case-insensitive mode):
        it starts with the terms' first characters, so `re` skips every
        position holding none of them. The lookbehind is applied here."""
        if self._tail is None:
            _left, right, _ci = _MODES[self.mode]
            self._tail = re.compile('(?:' + build_trie_pattern(self.terms) + ')' + right)
        spans = []
        i = 0
        search = self._tail.search
        left = self._left.match if self._left is not None else None
        while True:
            m = search(hay, i)
            if m is None:
                return spans
            s = m.start()
            if left is not None and left(hay, s) is None:
                i = s + 1                 # what the lookbehind does in rx
                continue
            i = m.end()
            spans.append((s, i))

    def find(self, text, low, runs=None):
        """[(start, end)] of every match of rx in text, in order. low is
        fastsub.fold(text), or None; runs is fastsub.loose_runs(text, low)."""
        if self.by_line:
            spans = []
            start = 0
            size = len(text)
            while start < size:
                nl = text.find('\n', start)
                end = size if nl == -1 else nl + 1
                spans.extend((start + m.start(), start + m.end())
                             for m in self.rx.finditer(text[start:end]))
                start = end
            return spans
        if low is not None:
            if self._by_run and runs:
                spans = self._by_runs(text, low, runs)
                if spans is not None:
                    return spans
            if self._at is not None:
                spans = self._around_at(text, low)
                if spans is not None:
                    return spans
            cand = self._candidates(low)
            if cand is not None:
                return [m.span() for m in fastsub.iter_at(self.rx, text, cand)]
            if self._plain:
                return self._scan(low if self.ci else text)
        return [m.span() for m in self.rx.finditer(text)]


def _build_matchers(mappings: dict):
    """([_Terms per match mode], {term: label}) for the mapping check."""
    by_mode, labels = _collect_terms(mappings)
    return [_Terms(mode, terms) for mode, terms in by_mode.items()], labels


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

# How the scan works. The checks themselves are the per-line code they always
# were (_line_findings). What changed is where they run: a file is read in
# line-aligned pieces, a piece is searched as a whole for the few things a
# check needs to fire at all (a dotted number, a run of hex octets, an '@', a
# secret word, a mapping term), and only the lines that hold one are handed
# to the per-line code. A piece the lowercase copy cannot stand in for is
# scanned line by line, as before.

_PIECE = 8 * 1024 * 1024           # text is scanned in pieces of about this size
_SPLIT_ABOVE = 1024 * 1024         # a plain text above this is shared out, by piece and by check
_BIN_BLOCK = 8 * 1024 * 1024

# where a finding sorts within its line: the order the checks run in
_R_MAP, _R_IP, _R_MAC, _R_EMAIL, _R_KRB, _R_PEM, _R_SECRET, _R_BASIC, _R_DN, _R_IDENT = range(10)

# It starts with a literal, so `re` jumps to it: an IPv4 holds two octets
# between dots.
_QUAD_HINT = re.compile(r'\.\d{1,3}\.\d{1,3}\.')


def _normal_newlines(text):
    """Line ends as a text-mode read gives them: \r\n and a lone \r are \n."""
    if '\r' in text:
        return text.replace('\r\n', '\n').replace('\r', '\n')
    return text


def _in_line(found, start, size):
    """What of found, sorted by position, lies in a line."""
    return found[bisect.bisect_left(found, (start,)):bisect.bisect_left(found, (start + size,))] if found else ()


def _line_findings(line, lineno, ctx, out, text, line_start, addresses, left):
    """The checks that need no mapping, on one line. Appends (key, line
    number, category, value) to out; returns a private key header found on
    this line (it is a leak only if the line after it was not replaced).
    addresses (_real_addresses) and left (_left_behind) are what was found in
    all of text."""
    def add(rank, category, value):
        out.append(((lineno, rank, len(out)), lineno, category, value))

    pem = None
    if ctx['check_allowlist']:
        for m in fastsub.iter_at(_IP_RE, line, _quad_starts(line)):
            ip_str = m.group(1)
            if ctx['is_safe'](ip_str):
                continue
            if line[m.end():m.end() + 13].lower() == '.in-addr.arpa' and \
                    ctx['is_safe']('.'.join(reversed(ip_str.split('.')))):
                continue
            if _looks_like_version_context(line, m.start(), ctx['ips'].__contains__) or line.startswith('.jar', m.end()) \
                    or _is_release(line, m.start(), m.end()):
                continue
            add(_R_IP, 'unlisted IPv4', ip_str)

    for _, category, value in _in_line(addresses, line_start, len(line)):
        add(_R_MAC, category, value)

    if ctx['check_patterns']:
        if any(at in line for at in AT_SIGNS):
            for m in EMAIL_RE.finditer(line):
                email = address(m)
                if any(email.endswith(sfx) for sfx in _SYSTEMD_SUFFIXES):
                    continue
                local, domain = email.split('@', 1)
                domain = domain.lower()
                if domain not in _SAFE_EMAIL_DOMAINS \
                        and not is_preserved_domain(domain) \
                        and not is_pseudonym(local) \
                        and not is_url_password(line, m.start(1)) \
                        and not is_public_address(text, line_start + m.start(1), email):
                    add(_R_EMAIL, 'email address', email)

            for m in _KERBEROS_RE.finditer(line):
                realm = m.group(2)
                if is_pseudonym(realm) or is_preserved_domain(realm):
                    continue
                add(_R_KRB, 'Kerberos principal', m.group(0))

        low = line.lower()
        found = []
        if any(h in low for h in _SECRET_HINTS):
            for label, m in _find_secrets(line):
                snippet = m.group(0).strip()[:80]
                if label == 'private key':
                    body, end, _ = _BODY_RE.match(text, line_start + m.end()).group().partition('-----')
                    if not (body.strip() or end) or not is_no_key(body):
                        pem = snippet
                elif not ctx.get('binary') or _readable(snippet):
                    add(_R_SECRET, label, snippet)
                    found.append(m.span())

            m = _END_RE.search(line)
            if m and _is_cut_off(text, line_start):
                add(_R_SECRET, _pem_kind(m.group()), m.group())

        if 'asic' in line and 'uthorization' in line:
            snippet = line.strip()[:80]
            for m in _BASIC_CRED_RE.finditer(line):
                if _basic_is_credential(m.group(1)):
                    add(_R_BASIC, 'HTTP Basic credential', snippet)
                    found.append(m.span())

        spans, values = left
        if spans or values:
            more = [(s - line_start, e - line_start, 'password value')
                    for s, e in _in_line(spans, line_start, len(line))]
            at = {text[s:e]: s - line_start for s, e in reversed(_in_line(values, line_start, len(line)))}
            if at:
                for v, category in _credentials(line).items():
                    s = at[v] if v in at else line.find(v)
                    more.append((s, s + len(v), category))
            found.sort(reverse=True)
            end = 0                                 # what lies in front of it is reported
            for s, e, category in sorted(more):
                while found and found[-1][0] <= s:
                    end = max(end, found.pop()[1])
                if s >= end and not (ctx.get('binary') and not _readable(line[s:e])):
                    add(_R_SECRET, category, line[max(0, s - 40):e].strip()[:80])
                    end = e

        if 'dc=' in low:
            for m in _LDAP_DN_RE.finditer(line):
                if _dn_is_leak(m.group(0), ctx.get('check_domain', True)):
                    add(_R_DN, 'LDAP DN', m.group(0).strip()[:80])
    return pem


def _readable(value):
    """False for "Pw=" and what follows it among the bytes of a program."""
    return value.isprintable() and fastsub._is_ascii(value)


def _is_cut_off(text, end):
    """True when the rows of a key stand in front of its END line at end, and no
    BEGIN is in reach of a long key."""
    near = max(0, end - 20_000)
    return (_ROW_RE.search(text, max(0, end - 99), end) or LOGGED_ROW_RE.search(text, max(0, end - 999), end)) and \
        text.rfind('-----BEGIN ', near, end) <= text.rfind('-----END ', near, end)


def _pem_kind(marker):
    return 'private key' if re.search('PRIVATE|Static', marker) else 'certificate'


def _pem_item(pem, next_lineno):
    """The finding for a key header whose body was not replaced. It is
    reported for the header's line and sorts where the line after it is
    looked at."""
    lineno, snippet = pem
    return ((next_lineno, _R_PEM, 0), lineno, _pem_kind(snippet), snippet)


def _scan_piece_by_line(text, ctx, base, pem, check_mac):
    """One piece, every check on every line. The reference the fast path
    has to agree with, and its fallback."""
    out = []
    labels = ctx['labels']
    ident = ctx['identity_lower']
    addresses = _real_addresses(text, ctx, check_mac)
    left = _left_behind(text, ctx.get('path', '')) if ctx['check_patterns'] else None
    lineno = base
    start, size = 0, len(text)
    while start < size:
        nl = text.find('\n', start)
        end = size if nl == -1 else nl + 1
        line = text[start:end]
        line_start, start = start, end
        lineno += 1
        for mi, terms in enumerate(ctx['matchers']):
            for m in terms.rx.finditer(line):
                val = m.group(0)
                label = labels.get(fastsub.key(val) if terms.ci else val)
                if label == 'IPv4 address' and _looks_like_version_context(line, m.start(), ctx['ips'].__contains__) \
                        or in_pseudonym(line, *m.span()):
                    continue
                # a module author mapped where it was written elsewhere
                if label == 'email address' and is_public_address(text, line_start + m.start(), val):
                    continue
                out.append(((lineno, _R_MAP, mi, m.start()), lineno, label, val))
        if pem is not None:
            if not is_pseudonym(line.strip()):
                out.append(_pem_item(pem, lineno))
            pem = None
        found = _line_findings(line, lineno, ctx, out, text, line_start, addresses, left)
        if found is not None:
            pem = (lineno, found)
        if ident:
            line_lower = line.lower()
            for ti, (token, token_low) in enumerate(ident.items()):
                if token_low in line_lower:
                    out.append(((lineno, _R_IDENT, ti), lineno, 'system identity', token))
    return out, lineno - base, pem


def _scan_piece(text, ctx, base, pem, check_mac):
    """Findings of one piece of text that starts and ends at a line end.

    base: lines of the file before this piece. pem: (line number, snippet)
    of a private key header on the last line before it, or None. Returns
    ([(key, line number, category, value)], lines in the piece, pem)."""
    low = fastsub.fold(text)
    if low is None:
        return _scan_piece_by_line(text, ctx, base, pem, check_mac)
    out = []
    size = len(text)
    labels = ctx['labels']
    find, rfind, count = text.find, text.rfind, text.count

    # line number of a position, counted on from the last one asked for
    at = [0, base + 1, 0]

    def line_of(pos):
        """(start of the line holding pos, its number)"""
        if pos < at[2]:
            at[:] = 0, base + 1, 0
        start = rfind('\n', at[2], pos) + 1
        if start:
            at[1] += count('\n', at[0], start)
            at[0] = start
        at[2] = pos
        return at[0], at[1]

    # 1. mapping terms
    runs = fastsub.loose_runs(text, low)
    for mi, terms in enumerate(ctx['matchers']):
        for s, e in terms.find(text, low, runs):
            val = text[s:e]
            label = labels.get(fastsub.key(val) if terms.ci else val)
            start, lineno = line_of(s)
            if label == 'IPv4 address' and _looks_like_version_context(text, s, ctx['ips'].__contains__) or in_pseudonym(text, s, e):
                continue
            if label == 'email address' and is_public_address(text, s, val):
                continue
            out.append(((lineno, _R_MAP, mi, s - start), lineno, label, val))

    # 2. the lines one of the other checks can fire on
    hits = []
    if ctx['check_allowlist']:
        hits.extend(m.start() for m in _QUAD_HINT.finditer(text))
    addresses = _real_addresses(text, ctx, check_mac)
    hits.extend(pos for pos, _, _ in addresses)
    left = None
    if ctx['check_patterns']:
        left = _left_behind(text, ctx.get('path', ''))
        hits.extend(fastsub._positions(text, (*AT_SIGNS, 'uthorization')))
        hits.extend(fastsub._positions(low, _SECRET_HINTS + ('dc=',)))
        hits.extend(s for s, _ in left[0] + left[1])
    hits.sort()

    if pem is not None and size:
        nl = find('\n')
        if not is_pseudonym(text[:size if nl == -1 else nl + 1].strip()):
            out.append(_pem_item(pem, base + 1))
        pem = None

    end = 0
    for pos in hits:
        if pos < end:
            continue
        start, lineno = line_of(pos)
        nl = find('\n', pos)
        end = size if nl == -1 else nl + 1
        found = _line_findings(text[start:end], lineno, ctx, out, text, start, addresses, left)
        if found is not None:
            if end >= size:
                pem = (lineno, found)        # the next line is in the next piece
            else:
                nl = find('\n', end)
                if not is_pseudonym(text[end:size if nl == -1 else nl + 1].strip()):
                    out.append(_pem_item((lineno, found), lineno + 1))

    # 3. identity tokens of the original
    for ti, (token, token_low) in enumerate(ctx['identity_lower'].items()):
        last = -1
        for pos in fastsub._positions(low, (token_low,)):
            start, lineno = line_of(pos)
            if start != last:
                last = start
                out.append(((lineno, _R_IDENT, ti), lineno, 'system identity', token))

    lines = count('\n') + (1 if size and not text.endswith('\n') else 0)
    return out, lines, pem


def _pieces(read, size=None):
    """Bytes from read(n) in pieces that end at a line end, of about size."""
    carry = b''
    while True:
        block = read(size or _PIECE)
        if not block:
            break
        buf = carry + block if carry else block
        cut = buf.rfind(b'\n')
        if cut == -1:
            # no \n: a lone \r ends a line too, unless it is the last byte
            # read (the \n of a \r\n may be the next one)
            cut = buf.rfind(b'\r', 0, len(buf) - 1)
        if cut == -1:
            carry = buf
            continue
        yield buf[:cut + 1]
        carry = buf[cut + 1:]
    if carry:
        yield carry


class _TextScan:
    """The scan of one text, fed piece by piece."""

    def __init__(self, ctx, check_mac, path=''):
        self.ctx, self.check_mac, self.path = ctx and dict(ctx, path=path), check_mac, path
        self.items = []
        self.names = {}                      # (category, name): [line, how often]
        self.lines = 0
        self.pem = None
        self.first_line_replaced = None      # is_pseudonym() of the first line
        self.half = None                     # 'values' or 'names': look for these only

    def feed(self, data):
        text = audit_plain(drop_codes(decode_files(_normal_newlines(data.decode('utf-8', 'ignore')))))
        if not text:
            return
        if self.first_line_replaced is None:
            nl = text.find('\n')
            self.first_line_replaced = is_pseudonym(
                text[:len(text) if nl == -1 else nl + 1].strip())
        # inside a key or a trace of curl a line belongs to those above it
        listing = None if self.pem or ' SSL data, ' in text else listings.shorten(text, self.ctx['spanning'])
        found = listing and self._scan_short(listing)
        out, names, n, self.pem = found or self._scan(text)
        self.add_names(names)
        self.items.extend(out)
        self.lines += n

    def _scan(self, text, repeats=None):
        out, names, n, pem = [], {}, 0, None
        try:
            if self.half != 'names':
                out, n, pem = _scan_piece(text, self.ctx, self.lines, self.pem, self.check_mac)
            if self.half != 'values' and self.ctx['check_patterns']:
                names = unlisted_names(self.path, text, self.ctx['known'], self.ctx['alike'], self.ctx['persons'], repeats)
        finally:
            fastsub.forget()
        return out, _unsaid(names, out), n, pem

    def _scan_short(self, listing):
        """_scan() of the text of a listing, or None if a finding is in its rows."""
        repeats = listing.repeats()
        out, names, n, pem = self._scan(listing.text, repeats)

        def line(number):
            at = listing.line(number - self.lines)
            return at and at + self.lines

        if pem:
            return None
        if any(line(item[1]) is None for item in out):
            listing = listing.without({item[1] - self.lines for item in out})
            return listing and self._scan_short(listing)
        if repeats is None and any(line(at + self.lines) is None or listing.holds(name) for (_, name), (at, _) in names.items()):
            return None
        out = [((line(key[0]), *key[1:]), line(at), *rest) for key, at, *rest in out]
        names = {key: (listing.at(at), count) for key, (at, count) in names.items()}
        return out, names, n + listing.cut, None

    def add_names(self, names):
        """The names of a text that follows."""
        for key, (line, n) in names.items():
            self.names.setdefault(key, [line and line + self.lines, 0])[1] += n


def _unsaid(names, items):
    """names without the passwords that a pattern has found: they end the
    value it reports."""
    said = {item[-1].rstrip('"\'')[-8:] for item in items}
    return {k: v for k, v in names.items() if k[0] != SECRET or k[1][-8:] not in said}


def _binary_pieces(read):
    """The bytes of a binary stream in pieces that end at a line end or,
    where 8 MiB hold none, at a zero byte; failing both, anywhere."""
    carry = b''
    while True:
        block = read(_BIN_BLOCK)
        if not block:
            break
        buf = carry + block if carry else block
        cut = buf.rfind(b'\n')
        if cut == -1:
            cut = buf.rfind(b'\0')
        if cut == -1:
            cut = len(buf) - 1
        yield buf[:cut + 1]
        carry = buf[cut + 1:]
    if carry:
        yield carry


# Packed data and UTF-16 text: no value would ever be found in these bytes.
_PACKED = (b'\x1f\x8b', b'\x1f\x9d', b'BZh', b'\xfd7zXZ\0', b'\x28\xb5\x2f\xfd', b'\x04\x22\x4d\x18',
           b'PK\x03\x04', b'7z\xbc\xaf', b'Rar!', b'%PDF', b'\xff\xfe', b'\xfe\xff')


def _binary_hits(pieces, ctx, check_mac, counts, start=0):
    """What the checks find in a binary stream, counted per (category, value).

    The scrub removes a journal or a wtmp, so one that is there holds its
    real values. Its bytes are decoded like text (what
    does not decode is dropped) and go through the same checks, piece by
    piece, with a zero byte ending a line as a line end does: such a file
    is fields of text between zero bytes. A line number would mean nothing,
    so a value is reported once with the number of times it was seen. A piece of nothing but zero bytes
    (a sparse lastlog is gigabytes of them) is not decoded at all."""
    ctx = dict(ctx, binary=True)
    for piece in pieces:
        if not start and piece.startswith(_PACKED):
            raise OSError('packed data or UTF-16 text')
        start += 1
        if piece.count(0) == len(piece):
            continue
        text = _normal_newlines(piece.decode('utf-8', 'ignore')).replace('\0', '\n')
        try:
            items, _lines, _pem = _scan_piece(text, ctx, 0, None, check_mac)
        finally:
            fastsub.forget()
        for _key, _lineno, category, value in items:
            key = (category, value)
            counts[key] = counts.get(key, 0) + 1


class _Prepended:
    """read(n) that gives back the bytes already read from f, then f's."""

    def __init__(self, head, f):
        self._head, self._f = head, f

    def read(self, n):
        if self._head:
            data, self._head = self._head, b''
            return data
        return self._f.read(n)


def _is_binary_file(path, fname, comp):
    """A file the scrub does not rewrite as text: an archive, or a plain
    file whose head is not text."""
    if comp:
        return False
    return is_archive_name(fname) or looks_binary(path)


_NEST_MAX = 4                      # archives inside archives, this deep
_HAND_OVER_MAX = 64 * 1024 * 1024  # a bigger member is scanned where the archive is read
_IN_FLIGHT_MAX = 256 * 1024 * 1024 # member bytes handed to the pool and not scanned yet


def _scan_tar(rel, tar, ctx, depth, out, hand_over=None):
    """The members of an open tar, read as a stream: each regular file is
    scanned like a file of the tree and reported as <archive>!/<member>. A
    real name left in a member's path is a finding as well. Findings go to
    out as they are made, so what was read before a damaged spot is kept.

    hand_over(mrel, name, data, depth): given the bytes of a member, returns
    something that stands in out for that member's findings until they are
    there (the pool scans the members of a big archive side by side)."""
    seen_parts, folders = set(), {}
    for member in tar:
        mrel = rel + '!/' + member.name
        names = '/'.join((member.name, member.linkname, member.uname, member.gname))
        for part in names.split('/') + re.findall(r'(?<![^/])home/[^/]+', names):
            if part and (member.isdir() or part != os.path.basename(member.name)):
                folders.setdefault(part, mrel)
            if part and part not in seen_parts:
                seen_parts.add(part)
                for label, val in _name_hits(part, ctx):
                    out.append({'file': mrel, 'line': 0,
                                'category': f'{label} in file name', 'value': val})
        if member.isfile():
            name = os.path.basename(member.name)
            data = None
            if hand_over is not None and member.size <= _HAND_OVER_MAX:
                # when the archive is damaged here, what can be read is scanned below
                with contextlib.suppress(Exception):
                    data = tar.extractfile(member).read()
            if data is None:
                out.extend(_scan_stream(mrel, name, tar.extractfile(member), ctx, depth))
            else:
                out.append(hand_over(mrel, name, data, depth))
    out += _folder_names(folders, ctx)
    # a damaged header or a second archive: tarfile takes both for the end
    if any(data.strip(b'\0') for data in iter(lambda: tar.fileobj.read(1 << 20), b'')):
        raise OSError('data behind the last member that can be read')


def _unreadable(rel, e):
    return {'file': rel, 'line': 0, 'category': 'unreadable file',
            'value': f'{type(e).__name__}: {e}'[:80]}


def _scan_stream(rel, fname, f, ctx, depth):
    """Every finding of one archive member, read from the stream f."""
    check_mac = ctx['check_allowlist'] and ctx['check_mac'] \
        and fname not in MACScrubber.skip_files
    scan = _TextScan(ctx, check_mac, rel)
    counts = {}
    if is_archive_name(fname) and depth < _NEST_MAX:
        nested = []
        try:
            if fname.lower().endswith(_ZST_TAR_SUFFIXES):
                raise OSError("a .tar.zst inside an archive is not read")
            with tarfile.open(fileobj=f, mode='r|*') as tar:
                _scan_tar(rel, tar, ctx, depth + 1, nested)
        except Exception as e:
            # the stream cannot be read again as plain bytes: say so
            nested.append(_unreadable(rel, e))
        return nested
    try:
        comp = single_file_compression(fname)
        if comp and comp[1] is _ZstdPipe:       # zstd(1) wants a file
            import tempfile
            plain = tempfile.TemporaryFile()    # without a name: it is gone when the process is
            shutil.copyfileobj(f, plain)
            plain.seek(0)
            f = plain
        src = comp[1](f, 'rb') if comp else f
        head = text_probe(src.read)
        read = _Prepended(head, src).read
        if is_binary_head(head):
            _binary_hits(_binary_pieces(read), ctx, check_mac, counts)
        else:
            for piece in _pieces(read):
                scan.feed(piece)
    except Exception as e:
        # what verify could not read to the end it has not verified
        return _file_findings(rel, scan, counts, f'{type(e).__name__}: {e}'[:80])
    return _file_findings(rel, scan, counts, None)


def _scan_archive_file(rel, fpath, fname, ctx, hand_over=None):
    """A tar archive in the tree, by its members; None when it is not one
    after all (nothing in it could be read as a tar). An archive that
    breaks off part way keeps the findings of the members before the
    damage and is reported as not read to its end."""
    out = []
    opened = False
    try:
        if fname.lower().endswith(_ZST_TAR_SUFFIXES):
            with single_file_compression('x.zst')[1](fpath, 'rb') as z, \
                    tarfile.open(fileobj=z, mode='r|') as tar:
                opened = True
                _scan_tar(rel, tar, ctx, 1, out)
        else:
            with tarfile.open(fpath, 'r:*') as tar:
                opened = True
                _scan_tar(rel, tar, ctx, 1, out, hand_over)
    except Exception as e:
        if not opened and isinstance(e, tarfile.ReadError):
            return None
        out.append(_unreadable(rel, e))
    return out


def _scan_one_file(fpath_fname, scan_ctx):
    """Every finding of one file, in the order of its lines."""
    fpath, fname = fpath_fname
    rel = _rel(fpath, scan_ctx['folder_path'])
    if is_archive_name(fname):
        # A scrubbed tree holds its archives unpacked. One that is still
        # packed (the output of another tool or an older version) is read
        # member by member: as a file it is compressed bytes in which
        # nothing would ever be found.
        found = _scan_archive_file(rel, fpath, fname, scan_ctx)
        if found is not None:
            return found
    comp = single_file_compression(fname)
    # A name that lies about its content must still be scanned: reading it
    # through the decompressor would raise and silently skip the file.
    if comp and not compression_magic_ok(fpath, comp[0]):
        comp = None
    check_mac = scan_ctx['check_allowlist'] and scan_ctx['check_mac'] \
        and fname not in MACScrubber.skip_files
    scan = _TextScan(scan_ctx, check_mac, fpath)
    counts = {}
    error = None
    try:
        if _is_binary_file(fpath, fname, comp):
            with open(fpath, 'rb') as f:
                _binary_hits(_binary_pieces(f.read), scan_ctx, check_mac, counts)
        else:
            with (comp[1] if comp else open)(fpath, 'rb') as f:
                head = text_probe(f.read) if comp else b''
                read = _Prepended(head, f).read
                if comp and is_binary_head(head):
                    # a compressed wtmp, dump or image: its bytes, not lines
                    _binary_hits(_binary_pieces(read), scan_ctx, check_mac, counts)
                else:
                    for piece in _pieces(read):
                        scan.feed(piece)
    except Exception as e:
        # a file verify cannot read to the end is not a file it has verified
        error = f'{type(e).__name__}: {e}'[:80]
    return _file_findings(rel, scan, counts, error)


def _file_findings(rel, scan, counts, error):
    items = list(scan.items)
    if scan.pem is not None:
        items.append(_pem_item(scan.pem, scan.lines + 1))
    items.sort(key=lambda it: it[0])
    out = [{'file': rel, 'line': lineno, 'category': category, 'value': value}
           for _key, lineno, category, value in items]
    out += [{'file': rel, 'line': line, 'category': category, 'value': value, 'count': n}
            for (category, value), (line, n) in scan.names.items()]
    out.sort(key=lambda f: f['line'])
    for (category, value), n in sorted(counts.items(), key=lambda kv: (str(kv[0][0]), kv[0][1])):
        out.append({'file': rel, 'line': 0, 'category': f'{category} in binary file',
                    'value': value, 'count': n})
    if error is not None:
        out.append({'file': rel, 'line': scan.lines, 'category': 'unreadable file',
                    'value': error})
    return out


# --- the pool ---------------------------------------------------------------

# What a scan needs. It is filled before the pool starts, and a fork has it:
# it holds the real names of the mapping, so it is not written to a file.
_CTX = {}


def _name_hits(name, ctx):
    """The mapping check and _real_addresses for the part of a file or directory
    name that can hold a value."""
    labels = ctx['labels']
    name = name_parts(name)[1]
    low = fastsub._fold(name)
    runs = fastsub.loose_runs(name, low) if ctx['matchers'] and low is not None else None
    for terms in ctx['matchers']:
        for s, e in terms.find(name, low, runs):
            val = name[s:e]
            label = labels.get(fastsub.key(val) if terms.ci else val)
            if label == 'IPv4 address' and _looks_like_version_context(name, s, ctx['ips'].__contains__) or in_pseudonym(name, s, e):
                continue
            yield label, val
    if ctx['check_allowlist']:
        for ip in sorted({*_IP_RE.findall(name), *IN_NAME_RE.findall(name)}):
            if not ctx['is_safe'](ip):
                yield 'unlisted IPv4', ip
        for _pos, label, val in _real_addresses(name, ctx, ctx['check_mac']):
            yield label, val


def _folder_names(rels, ctx):
    """What no mapping knows in the names of folders. rels: {name: its path}.
    /home/NAME is the name of an account. The name of a file is read with its text."""
    names = list(rels) if ctx['check_patterns'] else []
    text = '\n'.join('# ' + re.sub(r'\s', ' ', name if name[0] == '/' else apart(name)) for name in names)
    return [{'file': rels[names[line - 1]], 'line': 0, 'category': category, 'value': value}
            for (category, value), (line, _) in unlisted_names('', text, ctx['known'], ctx['alike'], ctx['persons']).items()] if names else []


def _prepare_ctx(ctx):
    """Add what is built from the mapping. Returns ctx."""
    ctx['matchers'], ctx['labels'] = _build_matchers(ctx['mappings'])
    ctx['spanning'] = [term for found in (*ctx['mappings'].values(), ctx['identity_lower']) for term in found
                       if '/' in term or ' ' in term or '\n' in term or listings.in_time(term)]
    ctx['ips'] = set(ctx['mappings'].get('ip', ())).difference(ctx['mappings'].get('ip', {}).values())
    ctx['networks'] = {ip.rsplit('.', 1)[0] for ip in ctx['mappings'].get('ip', ())}
    hosts, domains = ctx['mappings'].get('hostname', ()), ctx['mappings'].get('domain', ())
    ctx['alike'] = named_alike(hosts, domains)
    ctx['persons'] = named_in_addresses(ctx['mappings'].get('email', ()), ctx['own'], domains)
    ctx['is_safe'] = functools.lru_cache(maxsize=4096)(lambda ip: _is_safe_ipv4(ip, ctx['safe_nets']))
    return ctx


def _scan_batch(batch):
    return [_scan_one_file(item, _CTX) for item in batch]


def _scan_member(payload):
    """One archive member the parent read out of its archive."""
    import io
    mrel, name, data, depth = payload
    return _scan_stream(mrel, name, io.BytesIO(data), _CTX, depth)


def _read_range(path, start, end):
    with open(path, 'rb') as f:
        f.seek(start)
        return f.read(end - start)


def _scan_text_range(payload):
    """One half of the checks on one of the _ranges() of a big plain file.
    Line numbers count from the range's start; the parent adds what came before."""
    fpath, fname, start, end, half = payload
    check_mac = _CTX['check_allowlist'] and _CTX['check_mac'] \
        and fname not in MACScrubber.skip_files
    scan = _TextScan(_CTX, check_mac, fpath)
    scan.half = half
    error = None
    try:
        scan.feed(_read_range(fpath, start, end))
    except Exception as e:
        error = f'{type(e).__name__}: {e}'[:80]
    return scan.items, scan.names, scan.lines, scan.pem, scan.first_line_replaced, error


def _scan_binary_range(payload):
    fpath, fname, start, end = payload
    check_mac = _CTX['check_allowlist'] and _CTX['check_mac'] \
        and fname not in MACScrubber.skip_files
    counts = {}
    try:
        _binary_hits([_read_range(fpath, start, end)], _CTX, check_mac, counts, start)
    except Exception as e:
        return counts, f'{type(e).__name__}: {e}'[:80]
    return counts, None


def _ranges(path, pieces):
    """The (start, end) of the pieces that one process reads a file in: what
    is found does not depend on the number of processes."""
    ends = [0]
    with open(path, 'rb') as f:
        for piece in pieces(f.read):
            ends.append(ends[-1] + len(piece))
    return list(zip(ends, ends[1:]))


def _join_halves(values, names):
    items, _names, lines, pem, first_replaced, error = values
    return items, _unsaid(names[1], items), lines, pem, first_replaced, error or names[-1]


def _merge_text_ranges(rel, parts):
    """The findings of a file scanned in ranges, as one scan would give them."""
    scan = _TextScan(None, False)
    error = None
    for items, names, lines, pem, first_replaced, err in parts:
        if scan.pem is not None and lines:
            if not first_replaced:
                scan.items.append(_pem_item(scan.pem, scan.lines + 1))
            scan.pem = None
        base = scan.lines
        for key, lineno, category, value in items:
            scan.items.append(((key[0] + base,) + key[1:], lineno + base, category, value))
        scan.add_names(names)
        if pem is not None:
            scan.pem = (pem[0] + base, pem[1])
        scan.lines += lines
        error = error or err
    return _file_findings(rel, scan, {}, error)


def _rel(fpath, roots):
    """fpath relative to the folder of roots it lies in."""
    for root in roots:
        if fpath.startswith(root.rstrip(os.sep) + os.sep):
            return os.path.relpath(fpath, root)
    return os.path.relpath(fpath, roots[0])


# A category the config switched off is left in on purpose: neither its
# mapping section nor the checks for it may report it.
_SWITCHES = {
    'obfuscate_hostname':  (('hostname',), ('hostname', HOST)),
    'obfuscate_domain':    (('domain',), ('domain', DOMAIN)),
    'obfuscate_username':  (('user',), ('username', USER)),
    'obfuscate_serial':    (('serial',), ('serial/UUID',)),
    'obfuscate_email':     (('email',), ('email address', 'Kerberos principal')),
    'obfuscate_password':  (('password',), ('password', 'password value', SECRET)),
    'obfuscate_token':     (('cloud_token',), ('cloud token', 'AWS access key', 'JWT token',
                                               'private key', 'certificate', 'token value', SECRET)),
    'obfuscate_http_auth': (('auth',), ('credential', 'HTTP Basic credential', 'SCC credential', SECRET)),
    'obfuscate_ldap':      (('ldap_dn',), ('LDAP name', 'LDAP DN')),
    'obfuscate_sap_sid':   (('sid',), ('SAP SID',)),
    'obfuscate_mac':       (('mac',), ('MAC address', 'unlisted MAC')),
    'obfuscate_ipv6':      (('ipv6',), ('IPv6 address', 'unlisted IPv6')),
}


def verify_scrubbed_folder(folder_path, mappings, original_folder=None,
                           config=None,
                           check_allowlist=True, check_patterns=True,
                           check_identity=True, jobs=None):
    """
    Walk folder_path and check every file for remaining sensitive data.

    Verification layers:
      1. Mapping-based   — check that known real values from mappings are gone
      2. IP allowlist    — every IPv4 must be in a known-safe range
      3. MAC allowlist   — every MAC must use the fake OUI (00:1A:2B)
      4. Pattern scan    — detect emails, secrets, keys, LDAP DNs, Kerberos principals,
                           and names no mapping knows (unlisted.py): one finding
                           per name and file, with a count
      5. Identity check  — if original_folder provided, extract system identity
                           and verify none of those tokens remain

    A binary file (a journal, wtmp, a dump, an image) is not read as lines:
    its bytes go through the same checks, and each value found is one
    finding, "<kind> in binary file", with a count.

    Args:
        config: dict from config_reader; used to check obfuscate_private_ip setting.
                When private IP obfuscation is disabled, private IPs are safe.

    Returns list of findings:
        [{'file': str, 'line': int, 'category': str, 'value': str}, ...]
    in the order of the files and, within a file, of its lines.

    folder_path may be a list of folders, checked in one pool: then
    original_folder is a list as well (None for a folder without one), the
    identity check looks for the tokens of every original in every folder,
    and the result is one list of findings per folder.
    """
    import sys
    from supportutils_scrub.parallel import (
        _BATCHES_PER_WORKER, ProcessPoolExecutor, _balanced_batches, _size)

    off_keys, off_labels = set(), set()
    for name, (keys, labels) in _SWITCHES.items():
        if config is not None and not getattr(config, name, True):
            off_keys.update(keys)
            off_labels.update(labels)
    sids = mappings.get('sid') or {}
    kept = set() if 'sid' not in off_keys else set((mappings.get('state') or {}).get('kept_sids') or ())
    admins = {sid.lower() + 'adm' for sid in (*sids, *kept)}
    mappings = {k: v for k, v in mappings.items() if k not in off_keys}
    if kept:        # curl -u qx4adm:... is no reason to look for it everywhere
        for key in ('auth', 'password'):
            mappings[key] = {v: fake for v, fake in (mappings.get(key) or {}).items() if v.lower() not in admins}

    many = isinstance(folder_path, (list, tuple))
    roots = list(folder_path) if many else [folder_path]
    originals = [o for o in (original_folder if many else [original_folder]) or () if o]
    findings = [[] for _ in roots]

    # Build IP allowlist based on config
    obfuscate_private, obfuscate_public = False, True
    if config:
        obfuscate_private = config.obfuscate_private_ip
        obfuscate_public = getattr(config, 'obfuscate_public_ip', True)
    safe_nets = _build_safe_ipv4_nets(obfuscate_private_ip=obfuscate_private,
                                      obfuscate_public_ip=obfuscate_public)
    # an earlier run may have replaced what this one leaves
    leaves = IPv6Scrubber(config)._skip_scope
    mappings['ipv6'] = {ip: fake for ip, fake in (mappings.get('ipv6') or {}).items()
                        if not (_address(ip) and leaves(_address(ip)))}
    if not obfuscate_public:
        mappings['ip'] = {ip: fake for ip, fake in (mappings.get('ip') or {}).items()
                          if not _is_safe_ipv4(ip, safe_nets)}

    # --- Layer 5: identity tokens from original ---
    identity_tokens = set()
    if check_identity and originals:
        for original in originals:
            identity_tokens |= _extract_identity_from_original(
                original, config)
        # Remove tokens that are already in mappings (avoid double-reporting)
        all_mapped = set()
        for key in ('ip', 'ipv6', 'mac', 'domain', 'hostname', 'user', 'serial', 'keyword'):
            all_mapped.update(mappings.get(key, {}).keys())
        identity_tokens -= all_mapped
        # erp01 is looked for as a word, like a host of the mapping
        short = {t for t in identity_tokens if len(t) < 8}
        identity_tokens -= short
        mappings['hostname'] = dict(mappings.get('hostname') or {}, **dict.fromkeys(short))

    # only what the mapping check reads: the rest of a mapping (pool
    # cursors, the pseudonym key) has no business in a worker
    scan_ctx = _prepare_ctx({
        'folder_path': roots,
        'mappings': {key: dict(mappings.get(key) or {}) for key, _, _, _ in _CATEGORIES},
        'check_allowlist': check_allowlist,
        'check_mac': getattr(config, 'obfuscate_mac', True) if config else True,
        'check_ipv6': getattr(config, 'obfuscate_ipv6', True) if config else True,
        'check_domain': getattr(config, 'obfuscate_domain', True) if config else True,
        'check_private': obfuscate_private,
        'check_patterns': check_patterns,
        'safe_nets': safe_nets,
        # the names that are looked for as such, or kept on purpose
        'known': preserved_hostnames(config) | {
            str(name).lower() for key in ('hostname', 'domain', 'user', 'keyword', 'ldap_dn')
            for name in mappings.get(key) or ()} | admins
        # as they are written: a host may be called ha1
        | kept | {sid.lower() for sid in kept} | {fake for sid, fake in sids.items() if fake != sid},
        'own': (mappings.get('state') or {}).get('own_domains') or (),
        # sorted: the order findings on one line come out in
        'identity_lower': {t: fastsub.key(t) for t in sorted(identity_tokens)},
    })

    # a real name left in a file or directory name leaks as well
    def check_name(i, name, rel):
        for label, val in _name_hits(name, scan_ctx):
            findings[i].append({'file': rel, 'line': 0,
                                'category': f'{label} in file name', 'value': val})

    file_list = []
    tree_of = {}                        # path -> index of its folder
    if not many and os.path.isfile(folder_path):
        # one file (a scrubbed archive, a single log) instead of a tree
        file_list.append((folder_path, os.path.basename(folder_path)))
        tree_of[folder_path] = 0
        check_name(0, os.path.basename(folder_path), os.path.basename(folder_path))
        if is_archive_name(folder_path):
            findings[0] += _folder_names({os.path.basename(folder_path): os.path.basename(folder_path)}, scan_ctx)
        roots[0] = os.path.dirname(os.path.abspath(folder_path))
    for i, top in enumerate(roots if not file_list else ()):
        own = os.path.basename(os.path.abspath(top))
        check_name(i, own, own)
        unread, folders = [], {own: own}
        for root, dirs, files in os.walk(top, onerror=unread.append):
            # in name order, not the file system's: the report is the same
            # on every machine
            dirs.sort()
            files.sort()
            home = os.path.basename(root) in ('home', 'home_scrubbed', 'Users')
            for name in dirs + files:
                path = os.path.join(root, name)
                for part in [name] + (os.readlink(path).split('/') if os.path.islink(path) else []):
                    check_name(i, 'home/' * (home and part is name) + part, os.path.relpath(path, top))
                    if part and (part is not name or name in dirs):
                        folders.setdefault('/home/' * (home and part is name) + part, os.path.relpath(path, top))
            for fname in files:
                fpath = os.path.join(root, fname)
                if os.path.islink(fpath) or not os.path.isfile(fpath):
                    continue
                file_list.append((fpath, fname))
                tree_of[fpath] = i
        findings[i] += _folder_names(folders, scan_ctx)
        findings[i] += [_unreadable(os.path.relpath(e.filename, top), e) for e in unread]

    total_files = len(file_list)
    workers = max(1, jobs) if jobs else min(8, os.cpu_count() or 4)
    per_file = {}                       # path -> its findings

    def progress(done):
        sys.stderr.write(f"\r  Verifying {done}/{total_files}")
        sys.stderr.flush()

    if workers == 1 or total_files <= 1 and sum(_size(path) for path, _ in file_list) <= _SPLIT_ABOVE:
        for done, item in enumerate(file_list, 1):
            per_file[item[0]] = _scan_one_file(item, scan_ctx)
            progress(done)
    else:
        # The scan is CPU-bound, so processes. A big file is split into the
        # pieces one process reads, and of a text the two halves of the checks
        # run at the same time, so one file does not keep the others waiting.
        _CTX.update(scan_ctx)               # the workers are forks
        try:
            small, text_parts, bin_parts, archives = [], {}, {}, []
            with ProcessPoolExecutor(max_workers=workers) as pool:
                for item in file_list:
                    fpath, fname = item
                    try:
                        size = os.path.getsize(fpath)
                    except OSError:
                        size = 0
                    comp = single_file_compression(fname)
                    if is_archive_name(fname) and size > 2 * _BIN_BLOCK:
                        # A big archive is read here, member by member, and
                        # its members are scanned across the pool. (As byte
                        # ranges it would be compressed data nothing is
                        # ever found in.)
                        archives.append(item)
                    elif size <= _SPLIT_ABOVE or is_archive_name(fname) or not os.access(fpath, os.R_OK) \
                            or (comp and compression_magic_ok(fpath, comp[0])):
                        small.append(item)
                    elif not _is_binary_file(fpath, fname, None):
                        text_parts[fpath] = [
                            [pool.submit(_scan_text_range, (fpath, fname, start, end, half)) for half in ('values', 'names')]
                            for start, end in _ranges(fpath, _pieces)]
                    elif size <= 2 * _BIN_BLOCK:
                        small.append(item)
                    else:
                        bin_parts[fpath] = [
                            pool.submit(_scan_binary_range, (fpath, fname, start, end))
                            for start, end in _ranges(fpath, _binary_pieces)]
                batch_futures = [(batch, pool.submit(_scan_batch, batch))
                                 for batch in _balanced_batches(
                                     small, workers * _BATCHES_PER_WORKER, lambda item: _size(item[0]))]
                done = 0
                for fpath, fname in archives:
                    rel = _rel(fpath, roots)
                    in_flight = []                  # (future, bytes) not known done

                    def hand_over(mrel, name, data, depth):
                        # no more member bytes in the pool's queue than
                        # _IN_FLIGHT_MAX: wait for the oldest first
                        while in_flight and sum(n for _f, n in in_flight) > _IN_FLIGHT_MAX:
                            in_flight.pop(0)[0].result()
                        future = pool.submit(_scan_member, (mrel, name, data, depth))
                        in_flight.append((future, len(data)))
                        return future

                    found = _scan_archive_file(rel, fpath, fname, scan_ctx, hand_over)
                    if found is None:               # not a tar after all
                        found = _scan_one_file((fpath, fname), scan_ctx)
                    merged = []
                    for item in found:
                        if isinstance(item, dict):
                            merged.append(item)
                        else:
                            merged.extend(item.result())
                    per_file[fpath] = merged
                    done += 1
                    progress(done)
                for fpath, futures in text_parts.items():
                    rel = _rel(fpath, roots)
                    per_file[fpath] = _merge_text_ranges(
                        rel, [_join_halves(values.result(), names.result()) for values, names in futures])
                    done += 1
                    progress(done)
                for fpath, futures in bin_parts.items():
                    rel = _rel(fpath, roots)
                    counts, error = {}, None
                    for f in futures:
                        part, err = f.result()
                        error = error or err
                        for key, n in part.items():
                            counts[key] = counts.get(key, 0) + n
                    per_file[fpath] = _file_findings(rel, _TextScan(None, False), counts, error)
                    done += 1
                    progress(done)
                for batch, future in batch_futures:
                    for item, found in zip(batch, future.result()):
                        per_file[item[0]] = found
                    done += len(batch)
                    progress(done)
        finally:
            _CTX.clear()

    for fpath, _fname in file_list:
        findings[tree_of[fpath]].extend(per_file.get(fpath, ()))

    sys.stderr.write(f"\r  Verifying {total_files}/{total_files} done.{' ' * 60}\n")
    sys.stderr.flush()

    # Deduplicate: same file+line+category+value
    unique = []
    for found in findings:
        seen = set()
        unique.append([])
        for f in found:
            key = (f['file'], f['line'], f['category'], f['value'])
            if re.sub(r' in (?:file name|binary file)$', '', f['category']) in off_labels:
                continue
            if key not in seen:
                seen.add(key)
                unique[-1].append(f)

    return unique if many else unique[0]
