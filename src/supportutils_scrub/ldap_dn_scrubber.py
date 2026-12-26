import re
from typing import Dict, Optional
from supportutils_scrub.fastsub import gsub
from supportutils_scrub.domain_scrubber import is_preserved_domain
from supportutils_scrub.scrubber import Scrubber, is_pseudonym

_LDAP_SAFE_VALUES = {
    'aggregate', 'schema', 'configuration', 'sites', 'subnets', 'servers',
    'services', 'partitions', 'builtin', 'users', 'computers', 'system',
    'container', 'config', 'domain', 'default', 'deleted objects',
    'lostandfound', 'ntds quotas', 'ntds settings', 'ntds site settings',
    'adminsdholder', 'foreign security principals', 'keys', 'program data',
    'managed service accounts', 'tpm devices', 'well-known security principals',
    'certificate publishers', 'enterprise admins', 'domain admins',
    'schema admins', 'domain controllers', 'rid manager$', 'display specifiers',
    'enterprise read-only domain controllers', 'read-only domain controllers',
    'extended-rights', 'file replication service', 'dfsr-globalsettings',
    'group policy container', 'policies', 'adrm', 'dns', 'microsoftdns',
    'directory service', 'site settings', 'rpc services', 'windows nt',
    'top', 'organizationalunit', 'person', 'user', 'group', 'computer',
    # OpenLDAP's own, and how it names a login without a password
    'monitor', 'subschema', 'peercred', 'external', 'auth', 'gssapi',
}

_AZURE_REGIONS = {
    'east-us', 'east-us-2', 'west-us', 'west-us-2', 'west-us-3',
    'central-us', 'north-central-us', 'south-central-us', 'west-central-us',
    'north-europe', 'west-europe', 'uk-south', 'uk-west', 'france-central',
    'germany-west-central', 'switzerland-north', 'norway-east', 'sweden-central',
    'east-asia', 'southeast-asia', 'japan-east', 'japan-west', 'korea-central',
    'australia-east', 'australia-southeast', 'canada-central', 'canada-east',
    'brazil-south', 'south-africa-north', 'uae-north', 'india-central',
    'azure-west-europe', 'azure-east-us', 'azure-north-europe',
}

# The whole RDN value: spaces included (CN=John Smith), escaped commas
# (CN=Smith\, John) and pairs of brackets, up to the next separator, the end of
# the line, the next part of a path or the right of an access rule.
_RIGHT = r'(?:manage|write|read|search|compare|auth|disclose|none)(?: by |$)'
_WORD = r'(?:\\.|\((?:\\.|[^\\,+\n"()])*\)?|\[(?:\\.|[^][\\,+\n"])*\]?|/(?!\w+=)|[^]\\/ \t\r\n,+"<>;?()[])+'
_CN_OU_RE = re.compile(rf'(?im)\b((?:CN|OU) ?= ?)({_WORD}(?:[ \t]+(?!{_RIGHT}){_WORD})*)')
# The organisation and a dc= without a second one. chmod, SDP and Cassandra
# have them too, so a country follows or a part or the name of a DN stands in
# front. In capitals they are a certificate's.
_ORG_WORD = r"(?:\\.|[\w.&/%-]|'(?=\w))+"
_ORG_RE = re.compile(rf'(?m)(?<![\w-])([oO]=|[dD][cC]=(?![\w-]+, ?[dD][cC]=))'
                     rf'({_ORG_WORD}(?: (?!-|\w+=|{_RIGHT}){_ORG_WORD}){{0,9}})')
_DN_RE = re.compile(r'(?:\b(?:(?:cn|ou|uid)=[^,=\n"]+|o=[^,=\n"]{4,}), ?'
                    r'|(?i:base|suffix|context|dn|-b)\w*["\']?[ \t]*(?:[=:][ \t]*)?["\'[>]?'
                    r'|://[^/\s"]*/|\[)\Z')
_COUNTRY_RE = re.compile(r', ?c=[A-Za-z]{2}\b')


def _is_safe_ad_value(val: str) -> bool:
    v = re.sub(r'\.ldif$', '', val.lower().strip())
    # {0}core and module{0} of cn=config
    if v in _LDAP_SAFE_VALUES or v in _AZURE_REGIONS or re.match(r'(?:module)?\{-?\d+\}', v):
        return True
    if v.endswith('$') and v[:-1] in _LDAP_SAFE_VALUES:
        return True
    return False


class LdapDnScrubber(Scrubber):
    """Anonymize CN=/OU= values in LDAP DN strings, and O= where it is one.

    DC= is handled upstream by DomainScrubber, which leaves a lone one; this
    scrubber only rewrites values that are neither safe AD schema terms nor
    already fake.
    """

    name = 'ldap_dn'

    def __init__(self, mappings: Optional[Dict] = None, deterministic: bool = False, username_scrubber=None):
        stored = (mappings or {}).get('ldap_dn', {}) or {}
        self.ldap_dict: Dict[str, str] = {k.lower(): v for k, v in stored.items()}
        self._counter = len(self.ldap_dict)
        self.deterministic = deterministic
        self._user = username_scrubber

    @property
    def mapping(self):
        return self.ldap_dict

    def _fake_for(self, real_val: str, typ: str) -> str:
        key = real_val.lower()
        if self._user and key in self._user._lookup and key not in self.ldap_dict:
            return self._user._lookup[key]
        return self._pseudonym(typ, key)

    def scrub(self, text: str) -> str:
        def _repl(m):
            typ, val = m.group(1), m.group(2).strip()
            if not val or _is_safe_ad_value(val) or is_pseudonym(val):
                return m.group(0)
            # a certificate subject's CN=updates.suse.com: the domain scrubber
            # keeps that name everywhere else, so it stays here too
            if '.' in val and ' ' not in val and is_preserved_domain(val):
                return m.group(0)
            return typ + self._fake_for(val, 'cn' if typ[0] in 'cC' else 'ou')

        def _org(m):
            if _DN_RE.search(m.string, max(0, m.start() - 120), m.start()) or _COUNTRY_RE.match(m.string, m.end()):
                return _repl(m)
            return m.group(0)

        return gsub(_ORG_RE, _org, gsub(_CN_OU_RE, _repl, text))
