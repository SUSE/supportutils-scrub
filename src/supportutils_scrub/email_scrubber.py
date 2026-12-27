# email_scrubber.py
import re
from supportutils_scrub.fastsub import gsub, key
from supportutils_scrub.scrubber import AT, Scrubber, is_pseudonym
from supportutils_scrub.domain_scrubber import is_preserved_domain

# %20, %3C, %3D and others that no address holds (%2B is a +)
_ESCAPE = r'(?:[01][0-9A-Fa-f]|2[02689CFcf]|3[A-Fa-f]|5[B-Db-d]|7[B-Db-d])'
_PERCENT = '%(?!(?:25)*' + _ESCAPE + ')'
# o'brien, but not the quote of b'jane@example.com'
_APOSTROPHE = r"(?<=[^\W\d_])(?<!(?<![\w.])[bfnruBFNRU])\\{0,2}'(?=[^\W\d_])"
_CHARS = r'[\w.+-]*(?:(?:' + _PERCENT + '|' + _APOSTROPHE + r')[\w.+-]*)*'
# where an address may begin: behind an escape as well
START = (r'(?<![\w.%+-](?<!%' + _ESCAPE + ')(?<!%25' + _ESCAPE + r'))'
         r'(?:(?!\w)(?<!\\)(?:[\w.+-]|' + _PERCENT + '))*')
# also as a regular expression spells it: /^jane\.roe@corp\.example\.com$/
EMAIL_RE = re.compile(
    # a quick look first: most words do not end at an @
    START + r'(?=[\w.+-]*(?:=[\w.+-]*)?[@&%\\\'])'
    # the return address of a list: bounces+12-jane=example.com@lists.example.net
    r'((?:[\w.]+[+-][\w.+-]*=(?=(?:[\w-]+\.)+(?:com|net|org|edu|gov|info|biz|[a-z]{2})@))?'
    r'\w(?:' + _CHARS + r'(?:\\{1,4}\.' + _CHARS + r')*\w)?(?P<at>' + AT + r')'
    r'[^\W_][\w.-]*(?:\\{1,4}\.[\w.-]*)*\\{0,4}\.(?!(?:conf|tmp)(?![^\W_]))[^\W\d_]{2,})'
    # What follows is not part of the address: the '.' of a sentence, .p12, -old, %3E
    r'(?![^\W_])'
)
_ESCAPED_DOT_RE = re.compile(r'\\+\.')


def address(m):
    """The address EMAIL_RE matched, as it is without the escapes."""
    at = m.start('at') - m.start(1)
    return _ESCAPED_DOT_RE.sub('.', m.group(1)[:at] + '@' + m.group(1)[at + len(m.group('at')):])


_SKIP_SUFFIXES = (
    '.service', '.socket', '.timer', '.target', '.mount',
    '.slice', '.scope', '.path', '.device',
    '.catalog',  
)

_SAFE_DOMAINS = {'localhost', 'localhost.localdomain', 'localdomain'}

# Not a mailbox: OpenSSH's algorithm names (chacha20-poly1305@openssh.com),
# gettext's locale variants (en@quot.mo), journal files
# (system@<32 hex>-<seq>.journal).
_NOT_MAILBOX_DOMAINS = {'openssh.com', 'libssh.org'}
_LOCALE_RE = re.compile(
    r'[a-z]{2,3}(?:_[A-Z]{2})?@(?:quot|boldquot|latin|cyrillic|euro|valencia'
    r'|ijekavian|ijekavianlatin|shaw|saaho|iqtelif|devanagari)\.g?[mp]o$')
_JOURNAL_RE = re.compile(r'[0-9a-f]{32}-')
# hdbdaemon@30000.pid, uyuni-server@0.service-0.ctr
_INSTANCE_RE = re.compile(r'\d+\.(?:pid|(?:service|socket|timer|target|mount|slice|scope|path|device)(?:-\d+)?\.(?:pid|ctr))\Z')
# the extensions a package brings, which are named like an address
_EXTENSIONS_RE = re.compile(
    r'(?<![\w.~/-])/?usr/(?:lib(?:64)?/firefox/browser/features/(?=[^\s/]{1,200}\.xpi(?![\w.-]))|share/gnome-shell/extensions/(?=[^\s/]{1,200}/))')
# modinfo pads its field names to 16 columns
_MODINFO_AUTHOR_RE = re.compile(r'author: {9}\S')
_INTREE_RE = re.compile(r'\nintree: +Y\n')
_RECORD_WINDOW = 16384
_URL_PASSWORD_RE = re.compile(r'://[^\s/@:]*:$')


def is_url_password(text, start):
    """The password@host of scheme://user:password@host. With
    obfuscate_http_auth = no it is left to that switch, the host to the
    domain scrubber; otherwise the email pass is the net for a URL the HTTP
    credential pass does not take (redis://:password@host)."""
    return _URL_PASSWORD_RE.search(text, max(0, start - 256), start) is not None


def _in_tree_module_author(text, line_start):
    """An author line of modinfo's record of a module built with the kernel
    (intree: Y): a kernel developer's published address. A module built
    out of the tree can be the customer's own, and its author with it."""
    if not _MODINFO_AUTHOR_RE.match(text, line_start):
        return False
    top = text.rfind('\nfilename:', max(0, line_start - _RECORD_WINDOW), line_start)
    if top < 0 or '\n\n' in text[top:line_start]:
        return False
    end = line_start + _RECORD_WINDOW
    for stop in ('\n\n', '\nfilename:', '\n#'):
        i = text.find(stop, line_start, end)
        if i >= 0:
            end = i
    return _INTREE_RE.search(text, top, end + 1) is not None


def is_public_address(text, start, email):
    """True for an address at text[start] that is no one's private data."""
    domain = email.partition('@')[2].lower()
    if domain in _NOT_MAILBOX_DOMAINS or _LOCALE_RE.match(email) or _JOURNAL_RE.match(domain) or _INSTANCE_RE.match(domain):
        return True
    if text[start - 1:start] == '/' and any(m.end() == start for m in _EXTENSIONS_RE.finditer(text, max(0, start - 50), start + 256)):
        return True
    return _in_tree_module_author(text, text.rfind('\n', max(0, start - _RECORD_WINDOW), start) + 1)


def is_private(m, email, replaced=()):
    """Whether the address EMAIL_RE matched is someone's, and a scrub replaces it."""
    local, _, domain = email.partition('@')
    domain = domain.lower()
    return not (email.endswith(_SKIP_SUFFIXES) or is_pseudonym(email) or is_pseudonym(local)
                # SUSE addresses are public: module authors, packagers, the
                # security team. The domain is not scrubbed either.
                or domain in _SAFE_DOMAINS or is_preserved_domain(domain)
                # nor is the domain of these, unless the run knows it from elsewhere
                or is_public_address(m.string, m.start(1), email) and not ('.' + domain).endswith(replaced))


# A local part that is already a pseudonym is left alone. URL userinfo is
# scrubbed earlier in the chain, and "SCRUBBED_LOGIN_1@repo.example.com" then
# matches EMAIL_RE exactly — re-scrubbing it as a whole would collapse a login
# and the host it authenticates against into one value and take the host out
# of the domain scrubber's hands.


class EmailScrubber(Scrubber):
    name = 'email'
    """Finds and replaces email addresses consistently """

    def __init__(self, mappings=None, deterministic=False, keep_url_passwords=False):
        self.keep_url_passwords = keep_url_passwords
        self.email_dict = dict(mappings.get('email', {})) if mappings else {}
        self._counter = len(self.email_dict)
        self.deterministic = deterministic
        self._replaced = tuple('.' + d.lower() for d in (mappings or {}).get('domain') or () if '.' in d)

    @property
    def mapping(self):
        return self.email_dict

    def _get_fake_email(self, real_email):
        """Return a consistent fake email for a real one."""
        if real_email not in self.email_dict:       # version 1.14.1 kept them as they stood
            real_email = key(real_email)
        if real_email in self.email_dict:
            return self.email_dict[real_email]
        if self.deterministic:
            from supportutils_scrub.det import dhash
            fake = f"email_{dhash(real_email)}@scrubbed.local"
        else:
            self._counter += 1
            fake = f"email_{self._counter}@scrubbed.local"
        self.email_dict[real_email] = fake
        return fake

    def scrub(self, text):
        """Replace all real email addresses in text. Returns scrubbed text."""
        def _replace(m):
            found, email = m.group(1), address(m)
            if not is_private(m, email, self._replaced) \
                    or self.keep_url_passwords and is_url_password(m.string, m.start(1)):
                return found
            fake = self._get_fake_email(email)
            escaped = _ESCAPED_DOT_RE.search(found)
            if escaped:
                fake = fake.replace('.', escaped.group())
            return fake.replace('@', m.group('at'))

        return gsub(EMAIL_RE, lambda m: m.group()[:m.start(1) - m.start()] + _replace(m), text)
