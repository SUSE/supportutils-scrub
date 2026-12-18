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
_LOCALE_RE = re.compile(r'[a-z]{2,3}(?:_[A-Z]{2})?@[a-z]+\.g?[mp]o$')
_JOURNAL_RE = re.compile(r'[0-9a-f]{32}-')
# modinfo's author field: the published address of a kernel module's author.
# Only that field: an "Author:" in a script header can be the customer's admin.
_MODINFO_AUTHOR_RE = re.compile(r'author:[ \t]')


def is_public_address(text, start, email):
    """True for an address at text[start] that is no one's private data."""
    domain = email.partition('@')[2].lower()
    if domain in _NOT_MAILBOX_DOMAINS or _LOCALE_RE.match(email) or _JOURNAL_RE.match(domain):
        return True
    return _MODINFO_AUTHOR_RE.match(text, text.rfind('\n', 0, start) + 1) is not None


# A local part that is already a pseudonym is left alone. URL userinfo is
# scrubbed earlier in the chain, and "SCRUBBED_LOGIN_1@repo.example.com" then
# matches EMAIL_RE exactly — re-scrubbing it as a whole would collapse a login
# and the host it authenticates against into one value and take the host out
# of the domain scrubber's hands.


class EmailScrubber(Scrubber):
    name = 'email'
    """Finds and replaces email addresses consistently """

    def __init__(self, mappings=None, deterministic=False):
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
            return self._get_fake_email(email)

        return gsub(EMAIL_RE, lambda m: _replace(m), text)
