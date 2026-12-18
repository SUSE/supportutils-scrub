# email_scrubber.py
import re
from supportutils_scrub.fastsub import gsub
from supportutils_scrub.scrubber import Scrubber, is_pseudonym
from supportutils_scrub.domain_scrubber import is_preserved_domain

EMAIL_RE = re.compile(
    r'(?<![A-Za-z0-9._%+-])'
    r'([A-Za-z0-9](?:[A-Za-z0-9._%+-]*[A-Za-z0-9])?@[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,})'
    # A '.' ending the sentence is not part of the address.
    r'(?![A-Za-z0-9_%+-]|\.[A-Za-z0-9])'
)

_SKIP_SUFFIXES = (
    '.service', '.socket', '.timer', '.target', '.mount',
    '.slice', '.scope', '.path', '.device', '.conf', '.tmp',
    '.catalog',  
)

_SAFE_DOMAINS = {
    'example.com', 'example.org', 'example.net',
    'localhost', 'localhost.localdomain', 'localdomain',
}

# Not a mailbox: OpenSSH's algorithm names (chacha20-poly1305@openssh.com),
# gettext's locale variants (en@quot.mo), journal files
# (system@<32 hex>-<seq>.journal).
_NOT_MAILBOX_DOMAINS = {'openssh.com', 'libssh.org'}
_LOCALE_RE = re.compile(
    r'[a-z]{2,3}(?:_[A-Z]{2})?@(?:quot|boldquot|latin|cyrillic|euro|valencia'
    r'|ijekavian|ijekavianlatin|shaw|saaho|iqtelif|devanagari)\.g?[mp]o$')
_JOURNAL_RE = re.compile(r'[0-9a-f]{32}-')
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
    if domain in _NOT_MAILBOX_DOMAINS or _LOCALE_RE.match(email) or _JOURNAL_RE.match(domain):
        return True
    return _in_tree_module_author(text, text.rfind('\n', 0, start) + 1)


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

    @property
    def mapping(self):
        return self.email_dict

    def _get_fake_email(self, real_email):
        """Return a consistent fake email for a real one."""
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
        if '@' not in text:
            return text

        def _replace(m):
            email = m.group(1)
            if any(email.endswith(s) for s in _SKIP_SUFFIXES):
                return email
            local, _, domain = email.partition('@')
            if is_pseudonym(email) or is_pseudonym(local):
                return email
            domain = domain.lower()
            # SUSE addresses are public: module authors, packagers, the
            # security team. The domain is not scrubbed either.
            if domain in _SAFE_DOMAINS or is_preserved_domain(domain):
                return email
            if is_public_address(m.string, m.start(1), email):
                return email
            if self.keep_url_passwords and is_url_password(m.string, m.start(1)):
                return email
            return self._get_fake_email(email)

        return gsub(EMAIL_RE, lambda m: _replace(m), text)
