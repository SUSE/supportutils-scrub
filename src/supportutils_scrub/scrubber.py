import re

from abc import ABC, abstractmethod

from supportutils_scrub.det import dhash


class Scrubber(ABC):
    name: str = ''
    skip_files: frozenset = frozenset()
    others: tuple = ()      # mappings that may hold the same secret

    def _pseudonym(self, word, value):
        """The one the secret has, or word_N. A worker does not know what the
        others met: there a hash names the secret, and the word the place."""
        fake = next((known[value] for known in (self.mapping, *self.others) if value in known), None)
        if self.deterministic:
            hashed = f"{word}_{dhash(value)}"
            if not fake or fake[-12:] == hashed[-12:]:
                fake = hashed
        elif not fake:
            self._counter += 1
            fake = f"{word}_{self._counter}"
        self.mapping[value] = fake
        return fake

    @abstractmethod
    def scrub(self, text: str) -> str:
        ...

    @property
    @abstractmethod
    def mapping(self) -> dict:
        ...


# The @ of an address, as a URL (once or more), JSON, HTML and Perl write it.
AT_SIGNS = '@', '%40', '%2540', '%252540', '\\u0040', '\\x40', '&#64;', '&#x40;', '&commat;'
AT = r'(?:\\{0,4}@{1,2}|\\{0,3}(?:' + '|'.join(map(re.escape, AT_SIGNS[1:])) + '))'

# Every pseudonym a scrubber hands out, old forms and new (pipeline._FORMS):
# a value matching this is already scrubbed and must not be scrubbed again,
# nor reported by verify as a leak.
_NAMES = 'hostname_', 'host-', 'user_?', 'domain_', 'dom', 'sub_'
_ID = r'(?:[0-9a-f]{12}|\d+)'
_MARKED = (rf'keyword_\d+|cn_{_ID}|ou_{_ID}|email_{_ID}{AT}scrubbed\.local'
           rf'|scrubbed_pass_{_ID}|SCRUBBED_[A-Z_]{{2,20}}_{_ID}|SERIAL_\d+')
PSEUDONYM_RE = re.compile(
    # none starts with a 0: dom01 and host-07 are real hosts
    rf'(?:(?:{"|".join(_NAMES)})(?:0|[1-9]\d*)(?!\d)|{_MARKED})(?:\.[A-Za-z0-9_-]+)*', re.IGNORECASE)


# An escape in front of a name ends in a letter or a digit that is not part of
# the name: "root\njdoe", %2Fweb01, #012web01 (rsyslog), \u003cjdoe,
# system\x2dweb01 (systemd), ESC[32mweb01, ESC[Kweb01 (grep; k in a lowercase copy).
AFTER_ESCAPE = (r'(?<=\\[nrt])|(?<=%[0-9A-Fa-f]{2})|(?<=#0[0-3][0-7])|(?<=\\x[0-9A-Fa-f]{2})'
                r'|(?<=\\u[0-9A-Fa-f]{4})|(?<=[\[;\d]m)|(?<=\x1b\[[Kk])')


# A colon in front of an address ends a label ("addr:", "ifname=eth0:", "IPv6:")
# when its word holds a letter that is no hex digit, else a group of an IPv6
# address.
AFTER_LABEL = '(?<=:)(?:' + '|'.join(r'(?<=[G-Zg-z_]\w{%d}:)' % n for n in range(9)) + ')'


_ZEROS = bytes(48 if chr(c) in '0123456789ABCDEFabcdef' else c for c in range(256))


def hex_zeros(text):
    """text as bytes in which every hex digit is a 0: a run of them can be
    searched as a literal."""
    return text.encode('latin-1', 'replace').translate(_ZEROS)


_STAMP = r'(?:20\d\d-\d\d-\d\d[T ]|[A-Z][a-z]{2} [ \d]\d )\d\d:\d\d:\d\d'
# how a prompt or a row of a file with passwords begins, which may be indented
_ROW = (r'(?:[\w.\\-]{1,99}@[\w.-]{1,99}[ :]|[\w.-]{1,99}:~|\[[\w.\\-]{1,99}[@\]]|\d{1,5} (?:MD5|SHA\d*|AES\w*|M)\s'
        r'|(?![\da-f]{2,4}:[\da-f]{2}[:.])[^\s:"\'<]{1,99}:[^\s:]{1,99}:[^\s:]|[\w.@-]{1,99} : (?:[A-Z]{3,5}|PKCS\d+) )')
_LEAD_RE = re.compile(
    # most lines are those of a log, which have no lead, unless it is a container's
    r'\n(?=[^\n])(?!' + _STAMP + r'(?:[.,]\d{1,9})?(?:Z|[+-]\d\d:?\d\d)? (?!std(?:out|err) ))(?:(?!/(?:sys|proc|dev|devices)/)(?=[\w./+@-]{1,999}[:-])(?:(?:(?:\.{0,2}/|[\w.+@-]{1,99}/)[^\s:]{1,999}?|[\w.+@-]{1,99}\.(?:conf|cfg|cnf|ini|ya?ml|xml|json|txt|log|out|sh|env)'
    r'|passwd|shadow|hosts|fstab|sudoers|exports)(?::(?:\d{1,9}:)?|-\d{1,9}-)|[\w.+@-]{1,255}?(?::(?:\d{1,9}:)?|-(?:\d{1,9}-)?)(?=' + _STAMP + '))'
    r'|[ \t]{0,20}(?![ \t])(?:\d{1,9}(?:\t|:(?!\d\d(?! (?:MD5|SHA|AES|M ))))|(?:\d{1,9}[-: \t][ \t]{0,20}(?![ \t]))?(?<=[-: \t])(?=' + _STAMP + r'|(?<=[ \t])' + _ROW + '))'
    r'|\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-]\d\d:\d\d) std(?:out|err) [FP] '                         # of a container
    r'|(?:\+|-(?! \S))(?![-+]|[r-][w-][xsS-])|[<>!]{1,9} ){1,9}([^\n]+)')


def bare_lines(text):
    """The lines of text as they were before grep wrote its file name in front of
    them, cat -n a number, diff a sign or a mail its >, and where they are: [(in
    these lines, in text)]."""
    lines, starts, size = [], [], 0
    for m in _LEAD_RE.finditer('\n' + text):
        lines.append('\n' + m.group(1))
        starts.append((size, m.start(1) - 1))
        size += len(lines[-1])
    return ''.join(lines) + '\n' * bool(lines), starts


def dash_forms(name):
    """How systemd (\\x2d) and LVM (--) write name in that of a unit or a device."""
    return [name.replace('-', dash) for dash in ('\\x2d', '--', '\\x2d\\x2d')] if '-' in name else []


# A machine at Amazon and what belongs to it. PSEUDONYM_RE does not know them:
# it is searched in every text, and SERIAL_3 is found without.
CLOUD_KINDS = 'i', 'vpc', 'subnet', 'eni', 'sg', 'vol', 'eipalloc', 'rtb', 'igw'
_KIND_RE = re.compile(r'(?i)\A(?:' + '|'.join(CLOUD_KINDS) + ')-(?=SERIAL_)')


def bare(fake):
    """SERIAL_3 of i-SERIAL_3."""
    return _KIND_RE.sub('', fake)


def is_pseudonym(value: str) -> bool:
    return PSEUDONYM_RE.fullmatch(bare(value)) is not None


# As they stand in a text, and the fake addresses. A longer number than these
# is a name's own: the keyword 4711 in user4711. Each form starts with a
# literal, so that `re` jumps to it.
FAKE_RE = re.compile(
    '|'.join([r'dom(?:ain_)?\d+\.a[a-z]{2}', r'DOM\d+\.A[A-Z]{2}', *(name + r'\d{1,3}(?!\d)' for name in _NAMES)])
    + rf'|{_MARKED}|198\.(?:1[6-9]|2\d|3[01])\.\d{{1,3}}\.\d{{1,3}}'
    r'|100\.(?:79|[89]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}|0{8}(?:-0{4}){3}-0{8}[0-9a-f]{4}'
    r'|3fff:[0-9a-f:]{2,34}|fe80:[0-9a-f:]{2,34}|21a:2bff:fe[0-9a-f]{2}:[0-9a-f]{4}'
    r'|00([:-]?)1[Aa]\1(?:2[Bb])(?:\1[0-9A-Fa-f]{2}){3}|001[Aa]\.2[Bb][0-9A-Fa-f]{2}\.[0-9A-Fa-f]{4}')
_WORD = frozenset('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-@.:%')


def in_pseudonym(text, start, end):
    """Whether text[start:end] is a part of a pseudonym and no name: the host
    fe02 in email_40544ee7fe02@scrubbed.local."""
    if text[start - 1:start] not in _WORD:
        m = text[end:end + 1] in _WORD and FAKE_RE.match(text, start)
        return bool(m) and m.end() > end
    first = max(start - 40, 0)
    for m in FAKE_RE.finditer(text, max(first, text.rfind(' ', first, start) + 1), end + 30):
        if m.start() > start:
            break
        if m.end() >= end:
            return m.end() - m.start() > end - start
    return False
