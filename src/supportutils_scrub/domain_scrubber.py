# domain_scrubber.py

import re
from typing import Dict, Iterable, List, Set
from supportutils_scrub.fastsub import ALNUM, LETTERS, WordList, forget, giter, gsub, key
from supportutils_scrub.scrubber import AFTER_ESCAPE, Scrubber, dash_forms
from supportutils_scrub.trie_re import build_trie_pattern

LABEL = r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)"
# The underscore in the lookbehind keeps an underscored filename from being read
# as a domain starting at its last word: pam_unix.so must not yield "unix.so".
# A domain label is never preceded by an underscore, and the SRV form
# (_ldap._tcp.example.com) starts with one, so its parent is still learned.
DOMAIN_RE = re.compile(rf"(?<![A-Za-z0-9_-])({LABEL}(?:\.{LABEL})+)(?![A-Za-z0-9-])", re.IGNORECASE)

# A DOMAIN_RE match is made of these characters only, and its two lookarounds
# reject on a subset of them, so they never decide anything past the end of a
# maximal run: matching each distinct run alone finds exactly the matches of
# the whole text, in the same first-seen order. A log repeats the same few
# names, numbers and timestamps millions of times, so the pattern runs on a
# few thousand runs instead of on every byte. The four non-ASCII letters are
# the ones [A-Za-z] takes under IGNORECASE.
_RUN_BYTES = (b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
              b"0123456789_.-")
_RUN_SPLIT = bytes(c if c in _RUN_BYTES else 32 for c in range(256))
_FOLDED_LETTERS = '\u0130\u0131\u017f\u212a'
_RUN_RE = re.compile("[A-Za-z0-9_.\\-" + _FOLDED_LETTERS + "]+")
_RUN_WINDOW = 4 << 20
# the first letter of a TLD as written: K (U+212A) lower-cases to k
_DOT_LETTER = re.compile("\\.[A-Za-z\u212a]")


# %20 and %C3%BC are escapes, %ADMINS is a group in sudoers
_ESCAPE_END_RE = re.compile(r'\\(?:[nrt]|x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4})|%[0-7][0-9A-Fa-f]'
                            r'|(?<=%[0-9A-Fa-f]{2})%[0-9A-Fa-f]{2}|#0[0-3][0-7]|[\[;]\d*[mK]')


def name_start(text: str, pos: int) -> int:
    """pos, or the end of the escape a name found at pos begins with: web01 in
    "up\\nweb01.example.com" and %2Fweb01, not nweb01."""
    before = text[pos - 1:pos]
    if not before or before not in '\\%#[;':
        return pos
    m = _ESCAPE_END_RE.match(text, pos - 1)
    # \\nas01 is a Windows share
    if not m or before == '\\' and text[pos - 2:pos - 1] == '\\' \
            or before in '[;' and '\x1b[' not in text[max(pos - 12, 0):pos]:
        return pos
    return m.end()


def _dotted_runs(text: str, tld_only: bool = False) -> Dict[str, None]:
    """The distinct runs of domain characters in text that hold a dot, in
    first-seen order; with tld_only, only those where a letter follows a
    dot (without one no label can be a TLD, so the run holds no domain an
    untrusted text may give). The text is taken in windows cut after a
    newline, which no run holds."""
    runs: Dict[str, None] = {}
    pos, size = 0, len(text)
    while pos < size:
        end = size
        if size - pos > _RUN_WINDOW:
            end = text.find('\n', pos + _RUN_WINDOW) + 1 or size
        piece = text[pos:end]
        pos = end
        # ('replace' puts one '?' for a letter outside ASCII)
        raw = piece.encode('ascii', 'replace').translate(_RUN_SPLIT)
        if any(c in piece for c in _FOLDED_LETTERS):
            for word in dict.fromkeys(_RUN_RE.findall(piece)):
                if '.' in word and not (tld_only and not _DOT_LETTER.search(word)):
                    runs[word] = None
            continue
        if not tld_only:
            for chunk in dict.fromkeys(raw.split()):
                if b'.' in chunk:
                    runs[chunk.decode('ascii')] = None
            continue
        # from one dot-and-letter to the next: a log is mostly words,
        # numbers and time stamps, and those are never looked at
        done = 0
        rfind, find = raw.rfind, raw.find
        # (the same places in piece and in raw)
        for hit in _DOT_LETTER.finditer(piece):
            at = hit.start()
            if at < done:
                continue                 # still inside the run just taken
            done = find(b' ', at)
            if done < 0:
                done = len(raw)
            runs[raw[name_start(piece, rfind(b' ', 0, at) + 1):done].decode('ascii')] = None
    # iqn.2001-04.com.example.lan is no name under .lan
    return {run: None for run in runs if not _STORAGE_NAME_RE.search(run)}


_DC_RE = re.compile(r'(DC=[A-Za-z0-9-]+(?:,\s*DC=[A-Za-z0-9-]+)+)', re.IGNORECASE)

_SINGLE_LABEL_BAN = {
    "local", "localhost", "internal", "intranet", "corp", "lan", "home",
    "net", "org", "com", "edu", "gov", "mil", "int", "arpa"
}

# The cloud instance-metadata service, the domain half of the hostname rule:
# every instance of that cloud resolves it, it names a service and not a
# customer, and rewriting it costs the reader the context that the line is
# about the metadata server. Filtered when learned AND at scrub time, so a
# mapping file written before this rule cannot bring it back.
PRESERVED_DOMAINS = frozenset({"metadata.google.internal", "google.internal"})

# SUSE's own domains name the vendor, never the customer: rpm signatures,
# registry and update URLs in every capture. Kept with all their sub-domains,
# so registry.suse.com is not given a top-level pseudonym of its own. The
# scrubber had this list until the 67332ba rewrite dropped it; verify and the
# email scrubber read it from here.
VENDOR_DOMAINS = frozenset({"suse.com", "suse.de", "suse.cz", "suse.net",
                            "suse.org", "opensuse.org", "opensuse.com",
                            "novell.com", "susecloud.net"})

# Country-code TLDs that are also file extensions carried by every capture:
# shared objects, libtool archives and Python scripts. Deliberately only these
# three. Extensions that collide with a TLD a customer plausibly uses (.in, .co,
# .it, .ch, .is, .pl, .md) stay learnable, because renaming a README is cosmetic
# while missing a real domain is a leak. See _is_valid_domain.
_EXTENSION_TLDS = frozenset({"so", "la", "py"})

# Second-level registries: example.co.uk is the customer's domain, co.uk is
# everybody's, and learning it would rewrite every unrelated *.co.uk.
_PUBLIC_SUFFIXES = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "ltd.uk", "plc.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "com.br", "net.br", "org.br", "gov.br",
    "co.nz", "net.nz", "org.nz", "govt.nz",
    "co.za", "org.za", "gov.za",
    "co.in", "net.in", "org.in", "gov.in", "ac.in",
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
    "com.mx", "com.ar", "com.tr", "co.kr", "or.kr", "com.sg", "com.hk",
    "com.tw", "co.il", "co.id", "com.my", "com.ph", "co.th",
})

_VALID_TLDS = frozenset({
    "com", "org", "net", "edu", "gov", "mil", "int", "arpa",
    "io", "co", "biz", "info", "name", "mobi", "tel", "cat", "jobs", "pro",
    "aero", "coop", "museum", "travel",
    "cloud", "tech", "dev", "app", "ai", "online", "digital", "global",
    "email", "zone", "host", "data", "software",
    "asia", "tel", "xxx", "post",
    "box", "local", "lan", "internal", "home", "corp", "intranet",
    "us", "eu",
    "ac", "ad", "ae", "af", "ag", "al", "am", "ao", "ar", "at", "au", "az",
    "ba", "bb", "bd", "be", "bf", "bg", "bh", "bi", "bj", "bm", "bn", "bo",
    "br", "bs", "bt", "bw", "by", "bz",
    "ca", "cd", "cf", "cg", "ch", "ci", "ck", "cl", "cm", "cn", "cr",
    "cu", "cv", "cy", "cz",
    "de", "dj", "dk", "dm", "do", "dz",
    "ec", "ee", "eg", "er", "es", "et",
    "fi", "fj", "fo", "fr",
    "ga", "gd", "ge", "gh", "gm", "gn", "gr", "gt", "gw", "gy",
    "hk", "hn", "hr", "ht", "hu",
    "id", "ie", "il", "in", "iq", "ir", "is", "it",
    "jm", "jo", "jp",
    "ke", "kg", "kh", "km", "kn", "kp", "kr", "kw", "kz",
    "la", "lb", "lc", "li", "lk", "lr", "ls", "lt", "lu", "lv", "ly",
    "ma", "mc", "md", "me", "mg", "mk", "ml", "mm", "mn", "mr", "mt", "mu",
    "mv", "mw", "mx", "my", "mz",
    "na", "ne", "ng", "ni", "nl", "no", "np", "nr", "nz",
    "om",
    "pa", "pe", "ph", "pk", "pl", "pt", "pw", "py",
    "qa",
    "ro", "rs", "ru", "rw",
    "sa", "sb", "sc", "sd", "se", "sg", "si", "sk", "sl", "sm", "sn", "so",
    "sr", "ss", "st", "sv", "sy", "sz",
    "td", "tg", "th", "tj", "tl", "tm", "tn", "to", "tr", "tt", "tv", "tz",
    "ua", "ug", "uk", "uy", "uz",
    "va", "vc", "ve", "vn", "vu",
    "ws",
    "ye",
    "za", "zm", "zw",
})

def _norm(d: str) -> str:
    return d.strip().rstrip(".").lower()

def is_preserved_domain(d: str) -> bool:
    d = _norm(d)
    if d in PRESERVED_DOMAINS:
        return True
    return any(d == v or d.endswith("." + v) for v in VENDOR_DOMAINS)

def _labels_count(d: str) -> int:
    return _norm(d).count(".") + 1

_IPV4_SHAPE = re.compile(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")
_LABEL_CHARS = re.compile(r"[a-zA-Z0-9-]+")
_ANY_LETTERS = re.compile(r"(?:[^\W_]|-)+")

def _is_valid_domain(d: str, trusted: bool = False) -> bool:
    """trusted: the domain comes from an authoritative source (resolv.conf
    search list, /etc/hosts FQDN), so skip the public-TLD whitelist — internal
    TLDs like .rz would otherwise never be learned and leak wholesale."""
    d = _norm(d)
    if "." not in d or len(d) > 253:
        return False
    # Every test here only rejects, so their order is free. The TLD lookup
    # goes first: a log is full of decimals, versions and file names, and
    # this one set lookup drops nearly all of them.
    if not trusted and d.rsplit(".", 1)[1] not in _VALID_TLDS:
        return False
    if d in _SINGLE_LABEL_BAN or d in _PUBLIC_SUFFIXES:
        return False
    if _IPV4_SHAPE.match(d):
        return False
    parts = d.split(".")
    for p in parts:
        if not p or len(p) > 63:
            return False
        if p.startswith("-") or p.endswith("-"):
            return False
        if not (_ANY_LETTERS if trusted else _LABEL_CHARS).fullmatch(p):
            return False
    # no top level domain is a number: 2.12 is a version or half an address
    if parts[-1].isdigit():
        return False
    # A few country-code TLDs are also common file extensions, and a capture
    # holds far more of those files than it does Somali, Lao or Papua New
    # Guinean domains. A bare name.so is the filename, so learning it renames
    # every shared object, libtool archive and Python script in the report.
    # Only the two-label form is refused: www.example.so is still learned.
    if not trusted and len(parts) == 2 and parts[-1].lower() in _EXTENSION_TLDS:
        return False
    return True

def is_windows_domain(name: str) -> bool:
    """True for a domain of one word (EXAMPLE of EXAMPLE\\jdoe) that is not a
    word of every network. With a backslash (dst\\) it is too short to be
    replaced wherever it stands."""
    name = name[:-1] if name.endswith('\\') else name
    return re.fullmatch(r"[\w-]{2,}", name) is not None and name.lower() not in _SINGLE_LABEL_BAN

def spellings(domain: str) -> List[str]:
    """müller.example, and xn--mller-kva.example as DNS writes it."""
    try:
        return [domain, domain.encode('idna').decode('ascii')]
    except UnicodeError:
        return [domain]

def _sort_specific_first(domains: Iterable[str], trusted: bool = False) -> List[str]:
    """Sort domains most-specific first (by label count, then length)."""
    uniq = {_norm(d) for d in domains if _is_valid_domain(d, trusted)}
    return sorted(uniq, key=lambda s: (_labels_count(s), len(s)), reverse=True)

def _dc_to_domain(dc_str: str) -> str:
    return '.'.join(re.findall(r'(?i)DC=([A-Za-z0-9-]+)', dc_str)).lower()

def _domain_to_dc(domain: str) -> str:
    return ','.join(f'DC={label}' for label in domain.split('.'))

# every DC= pattern below starts with this literal
_DC_FIRST = ('dc=',)


# The name of an iSCSI or NVMe target spells its owner's domain backwards:
# iqn.2001-04.com.example:disk1
_STORAGE_NAME_RE = re.compile(r'(?i)([in]qn\.\d{4}-\d\d\.)([\w-]+(?:\.[\w-]+)+)')


# how else a domain is written: repo_example_com, repo\.example\.com, whose backslashes docker inspect doubles
DOT_FORMS = ('_', *('\\' * n + '.' for n in range(1, 5)))


def _backwards(name):
    return '.'.join(reversed(name.split('.')))

# The servers of ntpq -p, which cuts a name to 15 characters, and of chronyc
# sources, which puts a '>' behind what is left: first label, the rest.
CUT_NAME_RE = re.compile(r'(\n(?:[ *+#ox.-](?=\S+ +\S+ +\d+ [-ulmbs] +\S+ +\d+ +\d+ )|[\^=#][-*+x?~ ] (?=\S+> )))'
                         r'([\w-]+)([\w.-]*)')
# What w and last cut to 16 characters, and netstat to 23 with the port.
_CUT_PEER_RE = re.compile(r'((?:pts/\d+|ssh:notty) +(?=\S{16} )|\b(?:tcp|udp)6? +\d+ +\d+ +(?:\S+ +)??(?=\S{23} ))'
                          r'([\w-]+)([\w.-]*)')


class DomainScrubber(Scrubber):
    name = 'domain'

    def __init__(self, domain_dict: Dict[str, str]):
        # trusted=True: entries were validated when learned; re-filtering here
        # against the TLD whitelist would silently drop internal-TLD mappings.
        self.domain_dict: Dict[str, str] = {
            _norm(real): fake
            for real, fake in (domain_dict or {}).items()
            if (_is_valid_domain(real, trusted=True) or is_windows_domain(real))
            and not is_preserved_domain(real)
        }
        words = self._words = {key(real): fake for real, fake in self.domain_dict.items()
                               if '.' not in real and real[-1] != '\\'}
        # EXAMPLE-DC01 and log.wb-EXAMPLE hold it too
        self._word_list = WordList(words, LETTERS)
        short = self._short = {real[:-1]: fake[:-1] for real, fake in self.domain_dict.items() if real[-1] == '\\'}
        self._short_re = short and re.compile(
            r'(?i)(?:(?<![a-z0-9])|' + AFTER_ESCAPE + ')(?:' + build_trie_pattern(short) + r')(?=\\|\]\\\[)'
            r'|(?:(?<=workgroup = )|(?<=idmap config )|(?<=domain=)|(?<=\[domain/))(?:' + build_trie_pattern(short) + r')(?![\w.-])')

        # Also match encoded forms (credential file names and similar turn
        # repo.example.com into repo_example_com, a regular expression in a
        # configuration into repo\\.example\\.com); replace with the fake
        # encoded the same way.
        self._scrub_lookup: Dict[str, str] = {
            key(real): fake for real, fake in self.domain_dict.items() if '.' in real}
        for real, fake in list(self._scrub_lookup.items()):
            for dot in DOT_FORMS:
                self._scrub_lookup.setdefault(real.replace('.', dot), fake.replace('.', dot))
            for form in dash_forms(real):
                self._scrub_lookup.setdefault(form, fake)
        # The most specific wins, and a known suffix inside an undiscovered
        # subdomain is found as well.
        self._names = WordList(self._scrub_lookup, ALNUM | {'-'})
        self._dc_dict = None

    def _build_dc(self):
        """The patterns of the DC= passes, for the first text that needs them."""
        self._dc_dict: Dict[str, str] = {}
        for real, fake in self.domain_dict.items():
            self._dc_dict[_domain_to_dc(real).lower()] = _domain_to_dc(fake)
        if self._dc_dict:
            # "DC=example, DC=com" is the same DN; the lookahead keeps
            # DC=example,DC=community from matching as DC=example,DC=com
            dc_trie = build_trie_pattern(self._dc_dict).replace(",", r",\s*")
            self._dc_re = re.compile(rf'{dc_trie}(?![A-Za-z0-9-])', re.IGNORECASE)
        else:
            self._dc_re = None

        _tld_like = {'com', 'org', 'net', 'edu', 'gov', 'mil', 'int', 'arpa',
                     'local', 'lan', 'internal', 'corp', 'intranet'}
        self._dc_label_dict: Dict[str, str] = {}
        for real, fake in self.domain_dict.items():
            real_first = real.split('.', 1)[0]
            fake_first = fake.split('.', 1)[0]
            if len(real_first) >= 4 and real_first.lower() not in _tld_like:
                self._dc_label_dict[real_first.lower()] = fake_first
        if self._dc_label_dict:
            self._dc_label_re = re.compile(rf'(?i)\bDC=({build_trie_pattern(self._dc_label_dict)})\b')
        else:
            self._dc_label_re = None

        _MIN_PREFIX = 8
        prefix_to_fake: Dict[str, str] = {}
        for real_first_lower, fake_first in self._dc_label_dict.items():
            for length in range(_MIN_PREFIX, len(real_first_lower)):
                prefix_to_fake.setdefault(real_first_lower[:length], fake_first)
        self._dc_prefix_dict = prefix_to_fake
        if prefix_to_fake:
            self._dc_prefix_re = re.compile(rf'(?i)\bDC=({build_trie_pattern(prefix_to_fake)})(?![A-Za-z0-9-])')
        else:
            self._dc_prefix_re = None

    @property
    def mapping(self):
        return self.domain_dict

    def scrub(self, text: str) -> str:
        def _replacer(name, found):
            fake = self._scrub_lookup.get(name) or self._words.get(name) or self._short.get(name, found)
            # a Kerberos realm is the domain in capitals and its case
            # matters, so a name written in capitals stays in capitals
            return fake.upper() if found.isupper() else fake
        def _uncut(m):
            rest = key(m.group(3)).strip('.')
            if rest and any(d != rest and d.startswith(rest) for d in self._scrub_lookup):
                return m.group(1) + m.group(2) + '.'
            return m.group()
        if self._scrub_lookup:
            text = gsub(_CUT_PEER_RE, _uncut, gsub(CUT_NAME_RE, _uncut, text))
            text = self._names.sub(_replacer, text)
            text = gsub(_STORAGE_NAME_RE, lambda m: m.group(1) + _backwards(
                self._names.sub(_replacer, _backwards(m.group(2)))), text)
        text = self._word_list.sub(_replacer, text)
        if self._short:
            text = gsub(self._short_re, lambda m: _replacer(key(m.group()), m.group()), text)

        # The DC= passes only matter for LDAP/AD distinguished names. Skip all
        # three (each a full-text scan) when no DC= component is present. The
        # four case variants avoid text.lower(), which copies the whole file.
        if 'dc=' in text or 'DC=' in text or 'Dc=' in text or 'dC=' in text:
            if self._dc_dict is None:
                self._build_dc()
            if self._dc_re:
                text = gsub(
                    self._dc_re,
                    lambda m: self._dc_dict.get(key(re.sub(r',\s*', ',', m.group(0))),
                                                m.group(0)),
                    text, first=_DC_FIRST
                )

            if self._dc_label_re:
                text = gsub(
                    self._dc_label_re,
                    lambda m: 'DC=' + self._dc_label_dict[key(m.group(1))],
                    text, first=_DC_FIRST
                )

            if self._dc_prefix_re:
                text = gsub(
                    self._dc_prefix_re,
                    lambda m: 'DC=' + self._dc_prefix_dict[key(m.group(1))],
                    text, first=_DC_FIRST
                )

        return text


    @staticmethod
    def extract_domains_from_text(text: str, trusted: bool = False, public: Iterable[str] = ()) -> List[str]:
        """Extract valid domains from text, including parent domains, but not
        those of a public name."""
        if not text:
            return []

        all_domain_parts = set()
        # untrusted, the last label has to be a known TLD, so a run with no
        # dot before a letter (a decimal, a version, the seconds of a time
        # stamp) holds no domain and is left out
        for run in _dotted_runs(text, tld_only=not trusted):
            for raw in DOMAIN_RE.findall(run):
                fqdn = _norm(raw)
                if fqdn in public or not _is_valid_domain(fqdn, trusted):
                    continue

                all_domain_parts.add(fqdn)
                parts = fqdn.split('.')

                for i in range(1, len(parts) - 1):
                    parent_domain = '.'.join(parts[i:])
                    if _is_valid_domain(parent_domain, trusted):
                        all_domain_parts.add(parent_domain)

        # giter goes to the places that say DC= instead of trying the
        # case-insensitive pattern at every character
        for m in giter(_DC_RE, text):
            domain = _dc_to_domain(m.group(1))
            if _is_valid_domain(domain, trusted):
                DomainScrubber._add_domain_and_parents(domain, all_domain_parts)
        forget()

        return _sort_specific_first(all_domain_parts, trusted)

    @staticmethod
    def extract_domains_from_file_section(file_handle, section_start: str,
                                          trusted: bool = False) -> List[str]:
        """Extract domains from a specific section of a file, stopping at the next section header."""
        all_domains = set()
        in_section = False
        try:
            file_handle.seek(0)
            for line in file_handle:
                stripped_line = line.strip()
                if stripped_line == section_start:
                    in_section = True
                    continue

                # not at the first '#': supportconfig -l keeps the comments
                if in_section and stripped_line.startswith("#==["):
                    break

                if in_section:
                    content = line.split("#", 1)[0]
                    all_domains.update(
                        DomainScrubber.extract_domains_from_text(content, trusted))
        except Exception:

            pass
        return _sort_specific_first(all_domains, trusted)

    @staticmethod
    def _add_domain_and_parents(domain: str, out: Set[str]) -> None:
        """Add a domain and all its parent domains to out."""
        if not domain:
            return
        d = domain.strip().lower().strip(".")
        if not d or "." not in d:
            return
        labels = d.split(".")
        for i in range(len(labels) - 1):
            parent = ".".join(labels[i:])
            if parent not in _PUBLIC_SUFFIXES:
                out.add(parent)


