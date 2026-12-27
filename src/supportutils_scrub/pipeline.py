# pipeline.py — shared extraction, mapping, and scrubber-init helpers

from supportutils_scrub import fastsub
from supportutils_scrub.processor import (
    _iter_line_segments, compressed_opener, compression_magic_ok, text_pieces,
    is_binary_head, looks_binary, plain_text, single_file_compression,
    text_probe, written, SecretProcessor, _CONFIG_GATES, _SCRUB_INFO_HEADER,
)
import glob
import os
import sys
import re
import time
import logging
import shutil
from itertools import count
from supportutils_scrub.config import _CANDIDATES as _CONFIG_PATHS
from supportutils_scrub.extractor import unfinished
from supportutils_scrub.scrub_config import ScrubConfig
from supportutils_scrub.ip_scrubber import IN_NAME_RE, IPScrubber
from supportutils_scrub.domain_scrubber import (
    DOMAIN_RE, DomainScrubber, _is_valid_domain, is_preserved_domain, is_windows_domain, spellings,
)
from supportutils_scrub.hostname_scrubber import (
    SERVICE_WORDS, HostnameScrubber, is_host_label, preserved_hostnames,
)
from supportutils_scrub.keyword_scrubber import KeywordScrubber
from supportutils_scrub.auth_scrubber import SCC_LOGIN_RE
from supportutils_scrub.password_scrubber import looks_random
from supportutils_scrub.scrubber import FAKE_RE, is_pseudonym
from supportutils_scrub.learn import HOMES_RE, Names, apart, etc_path, name_parts
from supportutils_scrub.username_scrubber import UsernameScrubber
from supportutils_scrub.mac_scrubber import MACScrubber
from supportutils_scrub.ipv6_scrubber import IPv6Scrubber
from supportutils_scrub.serial_scrubber import SerialScrubber
from supportutils_scrub.sid_scrubber import SIDScrubber, _valid
from supportutils_scrub.audit import load_mappings_file, save_mappings


def warn_private_ip(config, file=None):
    out = file or sys.stdout
    if not config.obfuscate_private_ip:
        print("[!] WARNING: Private IP obfuscation is DISABLED.", file=out)
        print("    Only public IP addresses will be obfuscated.", file=out)
        print("    To also obfuscate private IPs (10.x, 172.16.x, 192.168.x),", file=out)
        # the admin override, never the vendor file under /usr/etc
        print(f"    set 'obfuscate_private_ip = yes' in {_CONFIG_PATHS[0]}", file=out)
        print(file=out)


#: the pseudonyms a new mapping hands out (host-1, user1, dom1.<tld>); a
#: mapping that already holds the older forms keeps them, so one case never
#: mixes two. host-N because the kernel names SCSI adapters host0, host1 ...
#: and dom from 1 because Xen calls its control domain dom0.
_FORMS = {'hostname': ('host-{}', 'hostname_{}', re.compile(r'^hostname_\d+$')),
          'user': ('user{}', 'user_{}', re.compile(r'^user_\d+$')),
          'domain': ('dom{}', 'domain_{}', re.compile(r'^domain_\d+\.'))}


def _known(mappings):
    """Every real name and every pseudonym the mapping holds, lower case."""
    out = set()
    for name, sec in (mappings or {}).items():
        if isinstance(sec, dict):
            for k, v in sec.items():
                out.add(str(k).lower())
                out.add(str(v).lower())
                # dom1 of dom1.aaa is what a DN shows (DC=dom1): a later
                # dom1.aab would read as the same domain there
                if name == 'domain':
                    out.add(str(v).split('.', 1)[0].lower())
                # home/user3 took the number 3
                elif name == 'user':
                    out.add(str(v).rsplit('/', 1)[-1].lower())
    return out


class _Pseudonyms:
    """Hands out the next pseudonym of one kind. It is never a name or a
    pseudonym the mapping already knows (a host really called host-3 makes
    the counter skip 3), and a number is never handed out twice. A mapping
    that holds the older forms in any of the three kinds keeps the older
    forms for all of them."""

    def __init__(self, kind, section, mappings):
        new, old, _old_re = _FORMS[kind]
        legacy = any(_FORMS[k][2].match(str(v))
                     for k in _FORMS
                     for sec in ((mappings or {}).get(k) or {}, section if k == kind else {})
                     if isinstance(sec, dict) for v in sec.values())
        self.form = old if legacy else new
        # the older forms counted from the section size; kept, so a case
        # scrubbed before keeps numbering as it did
        self.n = len(section) if legacy else 1
        self.known = _known(mappings) | {str(k).lower() for k in section} \
            | {str(v).lower() for v in section.values()}

    def reserve(self, names):
        """The real names this run is about to map: none becomes a pseudonym."""
        self.known.update(str(n).lower() for n in names)

    def next(self, suffix=''):
        while True:
            base = self.form.format(self.n)
            self.n += 1
            if base.lower() not in self.known and (base + suffix).lower() not in self.known:
                self.known.add(base.lower())
                self.known.add((base + suffix).lower())
                return base


def _next_fake_tld(counter):
    letters = 'abcdefghijklmnopqrstuvwxyz'
    a, b, c = counter // 676, (counter // 26) % 26, counter % 26
    return letters[a] + letters[b] + letters[c]


def build_hierarchical_domain_map(all_domains, existing_mappings, taken=()):
    """taken: the pseudonyms a capture scrubbed before holds; they stay."""
    if taken:
        all_domains = {d for d in all_domains if not is_pseudonym(d)}
    valid_domains = {d for d in all_domains
                     if '.' in d and not is_preserved_domain(d)}
    # label count first (parents before children), then the name: a tie
    # that fell back to set order varied with the per-process hash seed
    sorted_domains = sorted(valid_domains, key=lambda d: (len(d.split('.')), d))

    domain_dict = existing_mappings.get('domain', {})
    tld_map = existing_mappings.get('tld_map', {})
    names = _Pseudonyms('domain', domain_dict, existing_mappings)
    names.reserve([*sorted_domains, *taken])
    # sub-domain pseudonyms continue past those the mapping holds: a fresh
    # count per run gave two sub-domains one pseudonym
    used_subs = {str(v).lower() for v in domain_dict.values()}
    sub_domain_counter = 0
    # an older mapping's entry for a preserved domain is dropped here, so it
    # is not saved again; its pseudonym stays reserved for this run above
    for d in [d for d in domain_dict if is_preserved_domain(d)]:
        del domain_dict[d]

    for domain in sorted_domains:
        if domain in domain_dict:
            continue
        parts = domain.split('.')
        parent_domain = '.'.join(parts[1:])

        if parent_domain in domain_dict:
            while f"sub_{sub_domain_counter}.{domain_dict[parent_domain]}".lower() in used_subs:
                sub_domain_counter += 1
            domain_dict[domain] = f"sub_{sub_domain_counter}.{domain_dict[parent_domain]}"
            used_subs.add(domain_dict[domain].lower())
            sub_domain_counter += 1
        else:
            real_tld = parts[-1].lower()
            if real_tld not in tld_map:
                used = {*taken, *tld_map.values()}
                tld_map[real_tld] = next(t for t in map(_next_fake_tld, count(len(tld_map))) if t not in used)
            fake_tld = tld_map[real_tld]
            domain_dict[domain] = f"{names.next('.' + fake_tld)}.{fake_tld}"

    # EXAMPLE is what Windows calls example.com
    for word in sorted({d.lower() for d in all_domains if is_windows_domain(d)} - set(domain_dict)):
        end = '\\' if word.endswith('\\') else ''
        full = min((d for d in domain_dict if d.startswith(word.rstrip('\\') + '.')),
                   key=lambda d: (d.count('.'), d), default=None)
        short = domain_dict[full].split('.', 1)[0] if full else None
        domain_dict[word] = (short if short and short not in domain_dict.values() else names.next()) + end

    return domain_dict, tld_map


def extract_and_map_domains(report_files, additional_domains, mappings, found=None):
    found = found or Names(_text_segments(report_files))
    own = set()
    for domain in additional_domains:
        # *.example.com and @example.com mean the domain
        domain = domain.lstrip('*.@')
        if is_preserved_domain(domain):
            logging.warning(f"--domain {domain}: a SUSE or cloud metadata "
                            "domain is never scrubbed; use --keywords to "
                            "scrub it anyway")
        elif not (_is_valid_domain(domain, trusted=True) or is_windows_domain(domain)):
            logging.warning(f"--domain {domain}: not a domain name, so it is "
                            "not replaced; use --keywords to replace it as "
                            "it stands")
        for name in spellings(domain):
            DomainScrubber._add_domain_and_parents(name, own)
    all_domains = found.domains | own

    files_to_scan = {
        'network.txt': ['# /etc/hosts', '# /etc/resolv.conf', '# /etc/HOSTNAME', '# /bin/hostname',
                        '# /bin/nmcli', '# /usr/bin/nmcli'],
        'nfs.txt': ['# /bin/egrep'],
        'ntp.txt': ['# /etc/ntp.conf', '# /etc/chrony.conf'],
        'sssd.txt': ['# /etc/sssd/sssd.conf'],
    }
    # Authoritative domain declarations: exempt from the public-TLD whitelist
    # so internal TLDs (e.g. .rz) are learned too.
    trusted_sections = {'# /etc/hosts', '# /etc/resolv.conf', '# /etc/HOSTNAME',
                        '# /bin/hostname'}
    for file_path in report_files:
        basename = os.path.basename(file_path)
        if basename in files_to_scan:
            try:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    for section in files_to_scan[basename]:
                        domains = DomainScrubber.extract_domains_from_file_section(
                            f, section, trusted=section in trusted_sections)
                        all_domains.update(domains)
                        if section in trusted_sections:
                            own.update(domains)
            except Exception as e:
                logging.error(f"Error reading file {file_path}: {e}")

    all_domains.discard('localhost.localdomain')
    all_domains |= found.under_own_tlds(own)
    return build_hierarchical_domain_map(all_domains, mappings, found.taken)


def _reader(f):
    """f.read for a stream that may be cut off: what comes before the damage."""
    read1 = getattr(f, 'read1', f.read)

    def read(n):
        parts = []
        try:
            while n > 0:
                parts.append(read1(min(n, 1 << 20)))
                if not parts[-1]:
                    break
                n -= len(parts[-1])
        except MemoryError:
            raise
        except Exception:
            pass
        return b''.join(parts)
    return read


def learn_pieces(path):
    """The (start, end) of the pieces a plain text is read in. The last one
    ends where the file does by then: a log goes on growing."""
    pieces = text_pieces(path, min(_LEARN_PIECE, _PRESCAN_SEG_BYTES), _PRESCAN_SEG_BYTES)
    return pieces[:-1] + [(pieces[-1][0], None)]


def read_piece(path, start, end):
    """(base name, text) of a piece of a plain text."""
    with open(path, 'rb') as f:
        head = etc_path(path) and f'# {etc_path(path)}\n'
        if start and b'processed by supportutils-scrub' in f.read(1000):
            head = _SCRUB_INFO_HEADER
        f.seek(start)
        text = f.read(-1 if end is None else end - start).decode('utf-8', 'ignore')
    return os.path.basename(path), head + plain_text(text)


def _text_segments(report_files):
    """(base name, text) of the text files, in pieces; a compressed log is
    read as the log it is."""
    for path in report_files:
        base, opener = os.path.basename(path), open
        comp = single_file_compression(base)
        if comp and compression_magic_ok(path, comp[0]):
            base, opener = base[:-len(comp[0])], comp[1]
        elif looks_binary(path):
            continue
        try:
            if opener is open:
                for start, end in learn_pieces(path):
                    yield read_piece(path, start, end)
                    fastsub.forget()
                continue
            with opener(path, 'rb') as f:
                if is_binary_head(text_probe(_reader(f))):
                    continue
            with opener(path, 'rb') as f:
                head = etc_path(path) and f'# {etc_path(path)}\n'
                for seg in _iter_line_segments(_reader(f), _PRESCAN_SEG_BYTES):
                    yield base, head + plain_text(seg.decode('utf-8', 'ignore'))
                    fastsub.forget()
                    if b'processed by supportutils-scrub' in seg[:1000]:
                        head = _SCRUB_INFO_HEADER
        except MemoryError:
            raise
        except Exception as e:
            logging.error(f"Error reading file {path}: {e}")


def learn_peers(report_files, domain_dict, tld_map, mappings, found=None):
    """The hosts any file names in a learned domain, by their first label.
    A label that would be a word elsewhere too (portal.corp.example.com) is
    added to domain_dict instead and replaced in the full name only."""
    known = {d for d in domain_dict if '.' in d}
    if not known:
        return []
    names = {d for d in known if d.split('.', 1)[1] in known}
    for run in (found or Names(_text_segments(report_files))).runs:
        for name in DOMAIN_RE.findall(run):
            if len(name) > 253:     # longer than a DNS name can be
                continue
            labels = name.lower().split('.')
            # web01.corp.example.com.crt and web01.corp.example.com-server.crt end at the domain
            while len(labels) > 2:
                if any('.'.join(labels[i:]) in known for i in range(1, len(labels) - 1)):
                    names.add('.'.join(labels))
                    break
                last, dash, _ = labels.pop().rpartition('-')
                if dash:
                    labels.append(last)
    parents = {n.split('.', i)[i] for n in names | known for i in range(1, n.count('.'))}
    hosts, subs = [], set()
    for name in sorted(names):
        label, rest = name.split('.', 1)
        if name not in parents:
            if is_host_label(label):
                hosts.append(label)
                name = rest
            elif label in SERVICE_WORDS:
                name = rest
        while name not in known and '.' in name:
            subs.add(name)
            name = name.split('.', 1)[1]
    build_hierarchical_domain_map(subs, dict(mappings, domain=domain_dict, tld_map=tld_map))
    return hosts


def extract_hostnames(report_files, additional_hostnames, mappings, config=None, found=None):
    # Preserved product strings (uyuni-server family, loopback names, the
    # cloud metadata aliases) are dropped HERE, at the single source of the
    # working dict: a legacy mapping file recorded before the preserve rule
    # existed must not resurrect them, in text scrubbing OR in file/dir
    # renaming. The config carries the operator's own hostname_preserve
    # list, which is worth nothing if it does not reach this point.
    _preserved = preserved_hostnames(config)
    raw = mappings.get('hostname', {})
    hostname_dict = {k: v for k, v in raw.items()
                     if k.strip() and k.lower() not in _preserved}
    names = _Pseudonyms('hostname', raw, mappings)
    all_hostnames = []

    for f in report_files:
        if 'network.txt' in f:
            all_hostnames.extend(HostnameScrubber.extract_hostnames_from_hosts(f))
            all_hostnames.extend(HostnameScrubber.extract_hostnames_from_hostname_section(f))
        if os.path.basename(f) == 'dns.txt':
            all_hostnames.extend(HostnameScrubber.extract_hostnames_from_zones(f))

    # A clustered system knows the names of hosts it did not capture, and a
    # log its writer. Those names appear nowhere in this node's own identity
    # files, so without this they are never learned and survive into the
    # scrubbed output.
    found = found or Names(_text_segments(report_files))
    kept = kept_sids(found, mappings, config)
    all_hostnames.extend(h for h in found.hosts if h not in kept)
    all_hostnames.extend(sorted(HostnameScrubber.syslog_hosts_from_counts(found.stamped)))
    found.own_domains(all_hostnames)
    all_hostnames.extend(additional_hostnames)
    if found.taken:
        all_hostnames = [h for h in all_hostnames if not is_pseudonym(h)]
    names.reserve([*all_hostnames, *found.taken, *found.alike])
    # the scrub matches case-insensitively, so WEB01 is the host web01 is
    known = {k.lower(): v for k, v in hostname_dict.items()}
    for h in all_hostnames:
        # however a name arrived here -- harvested, seeded with --hostname, or
        # carried in from an older mapping file -- a preserved one is never
        # given a mapping, because a mapping is what renames files later.
        if not h.strip() or h.lower() in _preserved or h.lower() in known:
            continue
        # a dotted name shares its short label's pseudonym, so a directory
        # named by FQDN and the bare host in the text read as one host
        short = h.split('.', 1)[0]
        if short != h and _plausible_hostname(short, _preserved):
            if short.lower() not in known:
                hostname_dict[short] = known[short.lower()] = names.next()
            hostname_dict[h] = known[h.lower()] = known[short.lower()]
        else:
            hostname_dict[h] = known[h.lower()] = names.next()
    return hostname_dict


# Collector-adoption bypass fix: node identities carried by DIRECTORY
# STRUCTURE never reach hostname_dict when they are absent from the primary
# host's network.txt (crm_report per-node dirs, nested supportconfigs whose
# hosts file does not list themselves). Confirmed leaks twice in the field:
# a crm_report node dir and an adopted MLM supportconfig both kept the real
# customer FQDN in their directory name while file contents were scrubbed.
_NODE_DIR_MARKERS = ("sysinfo.txt", "cib.xml", "ha-log.txt", "pengine")
_SCC_DIR_RE = re.compile(r"^scc_([A-Za-z][A-Za-z0-9._-]*?)(?:_\d{6}[_\d]*)?$")
_UNAME_LINE_RE = re.compile(r"^Linux\s+([A-Za-z][A-Za-z0-9._-]*)", re.M)


def _plausible_hostname(name, preserved):
    return (len(name) >= 3 and any(c.isalpha() for c in name)
            and name.lower() not in preserved
            and not name.lower().endswith((".txt", ".log", ".xml", ".gz")))


def extract_hostnames_from_adopted_paths(root, config=None):
    """Harvest node names from tree STRUCTURE: crm_report node dirs (the dir
    basename IS the node name), nested scc_<host>_<stamp> dirs, and every
    nested basic-environment.txt uname line. For dotted names the short first
    label is harvested too, so bare-shortname mentions map consistently."""
    preserved = preserved_hostnames(config)
    found = []

    def _add(name):
        if _plausible_hostname(name, preserved):
            found.append(name)
            if "." in name:
                short = name.split(".", 1)[0]
                if _plausible_hostname(short, preserved):
                    found.append(short)

    for base, dirs, files in os.walk(root):
        fset = set(files) | set(dirs)
        # the root is our <name>_scrubbed copy or extraction folder, not a
        # node dir, even with cib.xml at its top
        if base != root and any(m in fset for m in _NODE_DIR_MARKERS):
            _add(os.path.basename(base))
        for d in dirs:
            m = _SCC_DIR_RE.match(d)
            if m:
                _add(m.group(1))
        if "basic-environment.txt" in files:
            try:
                with open(os.path.join(base, "basic-environment.txt"),
                          encoding="utf-8", errors="ignore") as fh:
                    m = _UNAME_LINE_RE.search(fh.read(65536))
                if m:
                    _add(m.group(1))
            except OSError:
                pass
    # longest first so FQDNs map before their short forms
    return sorted(set(found), key=len, reverse=True)


#: the machine field of `uname -a`. Measured on real captures: x86_64 and
#: ppc64le write 127.0.0.1 into /proc/net/tcp as 0100007F, s390x as 7F000001.
_ARCH_BYTE_ORDER = {'x86_64': 'little', 'aarch64': 'little', 'ppc64le': 'little',
                    's390x': 'big'}


def capture_byte_order(report_files):
    """'little' or 'big': the byte order the /proc/net tables of these files
    were written in, from the uname line of basic-environment.txt. None when
    no file says, or two captures disagree: the rows themselves decide then
    (ip_scrubber.proc_net_little)."""
    found = set()
    for f in report_files:
        if os.path.basename(f) != 'basic-environment.txt':
            continue
        try:
            with open(f, encoding='utf-8', errors='ignore') as fh:
                text = fh.read(65536)
        except OSError:
            continue
        m = _UNAME_LINE_RE.search(text)
        if m:
            words = text[m.start():].split('\n', 1)[0].split()[3:]
            found.update(_ARCH_BYTE_ORDER[w] for w in words if w in _ARCH_BYTE_ORDER)
    return found.pop() if len(found) == 1 else None


def _package_words(report_files, suse=False):
    """The words of the package and the module list: a domain has accounts
    named sql, update or security. The author of a module is a person.
    suse: of SUSE's packages alone, not of a customer's nordwind-config."""
    lists = [f for f in report_files
             if os.path.basename(f) in (('rpm.txt',) if suse else ('rpm.txt', 'modules.txt'))]
    words = set()
    for _base, text in _text_segments(lists):
        if suse:
            text = '\n'.join(re.findall(r'(?m)^(\S+)[ \t]+(?:open)?SUSE ', text))
            for parts in (name.split('-') for name in text.lower().split()):
                words.update('-'.join(parts[i:j]) for j in range(2, len(parts) + 1) for i in range(j - 1))
        words.update(re.findall('[a-z0-9]+', re.sub(r'(?m)^author:.*', '', text).lower()))
    return words


def kept_sids(found, mappings, config):
    """The SAP systems that keep their names, in this run and in those before it."""
    if config is None or getattr(config, 'obfuscate_sap_sid', False):
        return set()
    return {*filter(_valid, (*found.systems, *found.agents)), *((mappings.get('state') or {}).get('kept_sids') or ())}


def without_admins(users, sids):
    """The users that are not the account of one of these SAP systems."""
    admins = {sid.lower() + 'adm' for sid in sids}
    return [u for u in users if UsernameScrubber.account(u.rsplit('/', 1)[-1]).lower() not in admins]


def extract_usernames(report_files, additional_usernames, mappings, found=None, config=None):
    for name in additional_usernames:
        if name.lower() in UsernameScrubber.COMMON_WORDS:
            logging.warning(f"--username {name}: an everyday word, so it is not "
                            "replaced; use --keywords to replace it anyway")
    additional_usernames = [n for n in additional_usernames if n.lower() not in UsernameScrubber.COMMON_WORDS]
    username_dict = mappings.get('user', {})
    for k in [k for k in username_dict if not k.strip()]:
        del username_dict[k]
    names = _Pseudonyms('user', username_dict, mappings)
    all_usernames, words = [], set()

    for f in report_files:
        if 'pam.txt' in f:
            sections = ['# /usr/bin/getent passwd', '# /etc/passwd']
            all_usernames.extend(UsernameScrubber.extract_usernames_from_section(f, sections))
    found = found or Names(_text_segments(report_files))
    # /home/CORP/jdoe is an account when CORP is a domain, else two folders
    domains = {'home/' + d.lower() for d in (*found.domains, *found.words)}
    for u in found.users:
        top, _, name = u.rpartition('/')
        if '/' in top and top != 'home/users':
            if top.lower() in domains:
                u = name
            else:
                all_usernames.append(top)
        all_usernames.append(u)
    if getattr(config, 'obfuscate_email', True):
        all_usernames += found.mailboxes

    def ordinary(name):
        return all(w in words or UsernameScrubber._is_excluded(w)
                   for w in re.split(r'[\s,]+', name.lower()))

    if found.samba:
        words = _package_words(report_files)
        all_usernames.extend(n for n in found.samba if '\\' in n or not ordinary(n))
    # prdadm goes with PRD: the SID scrubber's, or it stays like the SID
    sids = kept = kept_sids(found, mappings, config)
    if config is None or getattr(config, 'obfuscate_sap_sid', False):
        sids = filter(_valid, (*found.sids, *found.agents, *(mappings.get('sid') or ())))
    all_usernames = [u for u in without_admins(all_usernames, sids) if u not in kept]
    all_usernames.extend(additional_usernames)
    if found.taken:
        # an address is learned without its domain from a home directory
        accounts = [(u, UsernameScrubber.account(u.rsplit('/', 1)[-1])) for u in all_usernames]
        all_usernames = [u for u, name in accounts
                         if not is_pseudonym(name) and not is_pseudonym(name + '@scrubbed.local')]
    names.reserve([*all_usernames, *found.taken, *found.alike])
    known = {k.lower(): v for k, v in username_dict.items()}

    def add(name, fake):
        if name.lower() not in known:
            username_dict[name] = known[name.lower()] = fake

    # whole names first: a cut one (svcback+) or a directory (home/jdoe) is
    # an account of its own only when no line names it in full
    for u in sorted(dict.fromkeys(all_usernames),
                    key=lambda n: (n.startswith('home/'), n.endswith('+'))):
        low = u.lower()
        if not u.strip() or low in known:
            continue
        if low.startswith('home/'):
            above = u[:u.rindex('/')]
            if low.rsplit('/', 1)[1] not in known:
                add(u, known.get(above.lower(), above) + '/' + names.next())
        elif low.endswith('+'):
            add(u, next((v for k, v in known.items() if k.startswith(low[:-1])), None)
                or names.next())
        else:
            # CORP\jdoe, jdoe@corp.example.com and jdoe are one account
            account = UsernameScrubber.account(u)
            fake = known.get(account.lower()) or known.get('home/' + account.lower(), '')[5:] \
                or names.next()
            if account and (account == u or not ordinary(account)):
                add(account, fake)
            add(u, fake)
    return username_dict


#: Pre-scans read in line-aligned segments of this size: nearly every
#: discovery pattern matches within one line, and a multi-hundred-MB
#: pacemaker.log no longer lands whole in the parent's memory.
_PRESCAN_SEG_BYTES = 8 * 1024 * 1024
_LEARN_PIECE = 2 * 1024 * 1024      # of a plain text, where one ends well


def extract_serials(report_files, mappings, config=None, found=None):
    if config is not None and not getattr(config, 'obfuscate_serial', True):
        return dict(mappings.get('serial', {}))
    scrubber = SerialScrubber(mappings=mappings)
    scrubber.take((found or Names(_text_segments(report_files))).serials)
    return scrubber.serial_dict


def extract_sids(report_files, mappings, reclaim_agent=False, config=None, found=None):
    """The SAP System IDs the files name, crm_reports too: the scrub pass then
    substitutes the SID across ALL files.
    reclaim_agent: the Diagnostics Agent takes its SID back from a fake the
    mapping holds (--preload, before anything is scrubbed)."""
    if config is not None and not getattr(config, 'obfuscate_sap_sid', False):
        return dict(mappings.get('sid', {}))
    scrubber = SIDScrubber(mappings=mappings, reclaim_agent=reclaim_agent)
    found = found or Names(_text_segments(report_files))
    scrubber.take(found.sids, found.agents, found.taken)
    return scrubber.sid_dict


_PROC = ('/proc/meminfo', '/proc/self/cgroup', '/sys/fs/cgroup')


def cpus():
    """How many CPUs this process may use."""
    return len(os.sched_getaffinity(0))


def free_memory():
    """The bytes that are free, for this container too; None: not known."""
    meminfo, cgroup, top = _PROC
    try:
        with open(meminfo) as f:
            free = int(re.search(r'MemAvailable: *(\d+)', f.read()).group(1)) * 1024
    except (OSError, AttributeError):
        return None
    try:
        with open(cgroup) as f:
            group = re.search('^0::(.*)', f.read(), re.M).group(1)
    except (OSError, AttributeError):
        group = '/'
    while True:         # each level may have a limit of its own
        try:
            with open(top + group + '/memory.max') as f, open(top + group + '/memory.current') as g:
                free = min(free, int(f.read()) - int(g.read()))
        except (OSError, ValueError):       # none: "max"
            pass
        if group in ('/', ''):
            return max(0, free)
        group = os.path.dirname(group)


def spare_jobs(size):
    """How many processes may scrub size bytes of text on a machine that has
    other work to do: half of the CPUs, 500 MB of memory for each, no fewer
    than 2 MB of text each, 16 at most."""
    return max(1, min(cpus() // 2, (free_memory() or 0) // 500000000, size // 2000000, 16))


def _choose_jobs(args, report_files):
    """Without --jobs, as many as the machine can spare, behind all else that runs."""
    size = 0
    for path in report_files:
        try:
            size += os.path.getsize(path) * (8 if single_file_compression(os.path.basename(path)) else 1)
        except OSError:
            pass
    jobs = spare_jobs(size)
    if jobs > args.jobs:
        if args.jobs == 1:
            os.nice(10)
        args.jobs, args.readers = jobs, max(jobs, args.readers)


def with_readers(args, work):
    """work(n) for what only reads and may be shared by n processes. When nobody
    asked for --jobs and the system does not let them run, one does it."""
    readers = getattr(args, 'readers', None)
    if not readers:
        return work(getattr(args, 'jobs', 1) or 1)
    try:
        return work(readers)
    except (OSError, RuntimeError) as e:
        logging.info(f"Going on in one process: {e}")
        args.jobs = args.readers = 1
        return work(1)


def read_names(report_files, args, loose=False):
    """What the texts of the files name; loose as in Names."""
    if loose:       # a log may go on growing, and what comes later is not learned
        vars(args).setdefault('_learned', {}).update((f, os.stat(f)) for f in report_files)

    if getattr(args, 'readers', None):
        _choose_jobs(args, report_files)

    def read(jobs):
        if jobs > 1 and len(report_files) > 1:
            from supportutils_scrub.parallel import learn_in_parallel
            return learn_in_parallel(report_files, jobs, loose)
        return Names(_text_segments(report_files), loose)
    return with_readers(args, read)


def _learn_paths(found, files, roots):
    """What the paths of the files and folders name, from the folder that was given
    on: a log server names the logs of a machine after it."""
    tops = {os.path.join(os.path.abspath(root), ''): len(os.path.dirname(os.path.abspath(root))) for root in roots}

    def below(path):
        start = next((n for top, n in tops.items() if path.startswith(top)), len(os.path.dirname(path)))
        return re.sub('^(/[^/]+)_scrubbed(?=/)', r'\1', path[start:])

    folders = {below(os.path.join(d, name)) for top in tops for d, names, _ in os.walk(top) for name in names}
    files = {below(os.path.abspath(f)) for f in files}
    # in /home an account has a folder, in /var/spool/mail a file
    whole = Names([('', '\n'.join(sorted(folders | {f for f in files if os.path.basename(f)[0] == '.'})))])
    found.users += whole.users
    found.sids.update(whole.sids)
    found.systems |= whole.systems
    found.agents |= whole.agents
    found.serials.update(whole.serials)
    found.samba += Names([('', '\n'.join(sorted(f[max(f.find('/var/'), f.find('/run/'), 0):] for f in files)))]).samba
    hosts, parts = {h.lower() for h in found.hosts}, {part for path in folders | files for part in path.split('/')}
    found.add(Names([('', '\n'.join('# ' + apart(part, hosts) for part in sorted(parts)))]))


def learn_names(report_files, args, mappings, config=None, roots=(), found=None):
    """The domains, their TLDs, the users and the hosts of a run, each with
    its pseudonym. Every mode learns here. roots: the trees the files are in;
    found: what read_names() said, of these files or of more."""
    found = found or read_names(report_files, args)
    _learn_paths(found, report_files, roots)
    if config is not None:
        named = IN_NAME_RE.findall('\n'.join(report_files))
        if found.taken:
            found.taken.update(filter(FAKE_RE.fullmatch, named))
        found.addresses.update(dict.fromkeys(ip for ip in named if ip not in found.taken))
        config.seen_addresses = found.addresses
        config.seen_macs = found.macs
        config.taken = found.taken
    given = split_names(args.domain)
    hosts = split_names(args.hostname)
    kept = preserved_hostnames(config)
    for name in hosts:
        if name.lower() in kept:
            logging.warning(f"--hostname {name}: on the list of names that are never "
                            "replaced; use --keywords to replace it anyway")
    adopted = [h for root in roots for h in extract_hostnames_from_adopted_paths(root, config=config)]
    for name in hosts + adopted:
        if '.' in name:
            found.place(name)
    domain_dict, tld_map = extract_and_map_domains(report_files, given, mappings, found)
    username_dict = extract_usernames(report_files, split_names(args.username), mappings, found, config)
    hosts += learn_peers(report_files, domain_dict, tld_map, mappings, found) + adopted
    # db7.example.com and db7.example.org: the domain says which one it is
    for i, (short, _, rest) in enumerate(h.partition('.') for h in hosts):
        if rest.lower() in domain_dict and _plausible_hostname(short, kept):
            hosts[i] = short
    # 192.0.2.11 web01.example web01: a host in a domain of one word
    own = {h.lower() for f in report_files if 'network.txt' in f
           for h in HostnameScrubber.extract_hostnames_from_hosts(f)}
    for d in domain_dict:
        host, _, rest = d.partition('.')
        if rest and '.' not in rest and host in own:
            found.words.setdefault(rest)
    suse = _package_words(report_files, suse=True)
    # nginx' upstream php-fpm, a guest called opensuse-leap
    for host in [h for h in found.hosts if '-' in h and h.lower() in suse]:
        del found.hosts[host]
    words = found.windows_domains()
    if words:
        packages = _package_words(report_files)
        words = [w for w in words if w.lower() not in (suse if found.words[w] else packages)]
    given = [d for d in given if '.' not in d]
    known = {w.lower() for w in (*given, *domain_dict)}
    words += given + [w for w in found.short_domains() if w[:-1].lower() not in known]
    build_hierarchical_domain_map(words, dict(mappings, domain=domain_dict, tld_map=tld_map),
                                  found.taken)
    hostname_dict = extract_hostnames(report_files, hosts, mappings, config, found)
    if found.accounts and getattr(config, 'obfuscate_token', True):
        token = next(s for s in build_chain(mappings, config) if s.name == 'cloud_token')
        for number in found.accounts:
            token.name_account(number)
        mappings['cloud_token'] = token.mapping
    # verify looks for mueller when mueller@corp.example.com was replaced
    state = mappings.get('state') or {}
    mappings['state'] = dict(state, own_domains=sorted(found.own.union(state.get('own_domains') or ())))
    kept = kept_sids(found, mappings, config)
    if kept:
        mappings['state']['kept_sids'] = sorted(kept)
    return domain_dict, tld_map, username_dict, hostname_dict


def learn_mappings(report_files, args, mappings, config, found, roots=(), reclaim_agent=False):
    """Adds all that the files name to the mappings, before any is scrubbed."""
    mappings.update(zip(('domain', 'tld_map', 'user', 'hostname'),
                        learn_names(report_files, args, mappings, config, roots, found)))
    mappings['serial'] = extract_serials(report_files, mappings, config, found)
    mappings['sid'] = extract_sids(report_files, mappings, reclaim_agent, config, found)


def _keyword_file(args, config):
    if args.keyword_file:
        return args.keyword_file
    path = getattr(config, 'key_words_file', None)
    if not getattr(config, 'use_key_words_file', False) or not path:
        return None
    if os.path.isfile(path):
        return path
    # the shipped default path is opt-in: an admin drops a file there to use
    # it, so its absence is normal and not worth a line on every run
    if path == ScrubConfig().key_words_file:
        return None
    print(f"[!] key_words_file not found: {path} (use_key_words_file is set)",
          file=sys.stderr)
    return None


def load_keywords(args, config, mappings, logger):
    cmd_keywords = []
    if args.keywords:
        cmd_keywords = [kw.strip() for kw in re.split(r'[,\s;]+', args.keywords.strip()) if kw.strip()]

    # The mapping's keywords keep their pseudonyms; only new ones are numbered.
    try:
        scrubber = KeywordScrubber(keyword_file=_keyword_file(args, config),
                                   cmd_keywords=list(dict.fromkeys(cmd_keywords)),
                                   mappings=mappings)
        return scrubber if scrubber.is_loaded() else None
    except Exception as e:
        logger.error(f"Keywords cannot be read: {e}")
        sys.exit(1)


def init_scrubbers(args, config, logger):
    mappings = {}
    if args.mappings:
        mappings = load_mappings_file(args.mappings)
    from supportutils_scrub import det as _det
    _det.ensure_key(mappings)
    keyword_scrubber = load_keywords(args, config, mappings, logger)

    try:
        ip_scrubber = IPScrubber(config, mappings=mappings)
        mac_scrubber = MACScrubber(config, mappings=mappings)
        ipv6_scrubber = IPv6Scrubber(config, mappings=mappings, mac=mac_scrubber)
    except Exception as e:
        logger.error(f"Error initializing scrubbers: {e}")
        sys.exit(1)

    return mappings, keyword_scrubber, ip_scrubber, mac_scrubber, ipv6_scrubber


def save_mappings_or_exit(args, dataset_path, dataset_dict, again=False):
    """save_mappings raises rather than fall back to plaintext; a run whose
    mapping was not written has failed."""
    from supportutils_scrub.main import EXIT_ERROR
    try:
        return save_mappings(args, dataset_path, dataset_dict, again)
    except Exception as e:
        print(f"[!] Mapping file could not be written: {e}", file=sys.stderr)
        sys.exit(EXIT_ERROR)


def split_names(value):
    return re.split(r'[,\s;]+', value) if value else []


def chain_seed(mappings, hostname_dict, domain_dict, username_dict,
               serial_dict, sid_dict, keyword_scrubber):
    """The mappings plus this run's learned dicts: what build_chain needs."""
    seed = dict(mappings)
    seed.update(hostname=hostname_dict, domain=domain_dict, user=username_dict,
                serial=serial_dict, sid=sid_dict,
                keyword=keyword_scrubber.keyword_dict if keyword_scrubber else {})
    return seed


_NUMBER_RE = re.compile(r'(?:email|pass|cn|ou|[A-Z])_(\d{1,6})(?=[@%]|$)')


def build_chain(seed, config, deterministic=False, include_ldap=True):
    """The scrubber chain every mode runs, serial or --jobs, in this order."""
    from supportutils_scrub.email_scrubber import EmailScrubber
    from supportutils_scrub.auth_scrubber import AuthScrubber
    from supportutils_scrub.password_scrubber import PasswordScrubber
    from supportutils_scrub.cloud_token_scrubber import CloudTokenScrubber
    from supportutils_scrub.ldap_dn_scrubber import LdapDnScrubber

    deterministic = deterministic or (seed.get('state') or {}).get('hashed', False)
    keyword = None
    if seed.get('keyword'):
        keyword = KeywordScrubber(mappings={'keyword': seed['keyword']})

    serial = None
    if getattr(config, 'obfuscate_serial', True):
        serial = SerialScrubber(mappings=seed)
        serial.serial_dict = dict(seed.get('serial') or {})

    sid = SIDScrubber(mappings=seed)
    sid.sid_dict = dict(seed.get('sid') or {})

    # Named so the auth scrubber can delegate to them: a login it decodes out
    # of a Basic header has to land on the same pseudonym as the same identity
    # written in clear elsewhere in the capture.
    email = EmailScrubber(mappings=seed, deterministic=deterministic,
                          keep_url_passwords=not getattr(config, 'obfuscate_http_auth', True))
    username = UsernameScrubber(dict(seed.get('user') or {}))
    # Ahead of the email scrubber on purpose: in a URL the userinfo and host
    # together (user@host) match an email address exactly, so if email ran
    # first it would swallow both and the login would stop being
    # distinguishable from the host it authenticates against.
    auth = AuthScrubber(mappings=seed, deterministic=deterministic,
                        email_scrubber=email if getattr(config, 'obfuscate_email', True) else None,
                        username_scrubber=username)

    mac = MACScrubber(config, mappings=seed, deterministic=deterministic)
    ip = IPScrubber(config, mappings=seed)
    ip.learn_named()
    chain = [
        ip,
        IPv6Scrubber(config, mappings=seed, deterministic=deterministic, mac=mac,
                     ip=ip if _CONFIG_GATES['ip'](config) else None),
        mac,
        auth,
        # Email must run before keyword/hostname/domain: once the domain part
        # is rewritten the address no longer matches EMAIL_RE and the local
        # part (often firstname.lastname) would survive.
        email,
        keyword,
        HostnameScrubber(dict(seed.get('hostname') or {}), config=config),
        DomainScrubber(dict(seed.get('domain') or {})),
    ]
    if include_ldap:
        chain.append(LdapDnScrubber(mappings=seed, deterministic=deterministic, username_scrubber=username))
    password = PasswordScrubber(mappings=seed, deterministic=deterministic)
    token = CloudTokenScrubber(mappings=seed, deterministic=deterministic,
                               auth=auth if getattr(config, 'obfuscate_http_auth', True) else None)
    for s in (auth, password, token):       # what a worker finds itself the others do not know
        s.others = [dict(o.mapping) if deterministic else o.mapping for o in (auth, password, token)]
    chain += [username, password, token, serial, sid]
    # A number the mapping or an output scrubbed again holds is somebody's. The
    # bearer tokens of an older mapping are not in the section of auth.
    for s in chain if not deterministic else ():
        if hasattr(s, '_counter'):
            used = *s.mapping.values(), *(seed.get('cloud_token') or {}).values(), *getattr(config, 'taken', ())
            s._counter = max([s._counter, *(int(n) for v in used for n in _NUMBER_RE.findall(v))])
    return [s for s in chain if s is not None]


def merge_state(*states):
    """Pool cursors and the like: a later one wins, an empty one never wipes a loaded one."""
    out = {}
    for st in states:
        out.update(st or {})
    return out


def chain_mappings(scrubbers, base, tld_map=None):
    """The mapping a run saves: what it started from plus what the chain
    holds now. A section the chain did not run this time (serial with
    obfuscate_serial = no, ldap) is kept as loaded."""
    from supportutils_scrub import det as _det
    by_name = {s.name: s for s in scrubbers}
    out = dict(base)
    for s in scrubbers:
        out[s.name] = dict(s.mapping)
    ip_s, v6_s = by_name.get('ip'), by_name.get('ipv6')
    if ip_s is not None:
        out['subnet'] = dict(ip_s.subnet_dict)
    if v6_s is not None:
        out['ipv6_subnet'] = v6_s.subnet_map
    out['state'] = merge_state(base.get('state'), getattr(ip_s, 'state', None),
                               getattr(v6_s, 'state', None))
    if tld_map is not None:
        out['tld_map'] = tld_map
    if _det.current_key():
        out[_det.KEY_FIELD] = _det.current_key()
    return out


# a cloud account, and what only tells whose a key is
_NO_SECRET_RE = re.compile(r'SCRUBBED_(?:ACCOUNT|CERT|FINGERPRINT|SSH_COMMENT)_')


def secret_processor(chain, config):
    """What replaces the long, random secrets the chain knows wherever they stand; None
    when there are none. They are known only when all is scrubbed: to look for
    them before takes as long as the scrub."""
    chain = [s for s in chain if _CONFIG_GATES.get(s.name, lambda cfg: True)(config)]
    secrets = {}
    for name in 'password', 'auth', 'cloud_token':
        i = next((i for i, s in enumerate(chain) if s.name == name), len(chain))
        known = [(value, fake) for s in chain[i:i + 1] for value, fake in s.mapping.items()
                 if not _NO_SECRET_RE.match(fake) and looks_random(value)
                 and not SCC_LOGIN_RE.fullmatch(value)]     # the first pass finds it everywhere, and most systems have one
        # as the scrubbers behind this one leave it where it was not found
        text = '\n'.join(value for value, _ in known)
        for s in chain[i + 1:] if known else ():
            if s.name in _IN_NAMES:
                text = s.scrub(text)
        for (value, fake), left in zip(known, text.split('\n')):
            secrets.setdefault(value, (name, fake))
            if looks_random(left):
                secrets.setdefault(left, (name, fake))
    return SecretProcessor(config, secrets) if secrets else None


def replace_secrets(files, chain, config, jobs, logger, failed, hits):
    """The second pass over the scrubbed files, for those secrets alone. failed and hits
    as in scrub_in_parallel()."""
    processor = secret_processor(chain, config)
    if not processor:
        return
    lost = set(failed)
    files = [f for f in dict.fromkeys(map(written, files)) if f not in lost and os.path.isfile(f)]
    if jobs > 1 and len(files) > 1:
        from supportutils_scrub.parallel import replace_in_parallel
        done = replace_in_parallel(processor, files, jobs, logger)
    else:
        done = ((f, processor.process_file(f, logger), processor.hits) for f in files)
    for path, ok, names in done:
        if not ok:
            failed.append(path)
        elif names:
            hits[path] = hits.get(path, set()) | names


def drop_unscrubbed(failed, root, copied=True, file=None):
    """Remove the files a run could not scrub so they never ship raw.

    Returns False when one could not be removed, or when the tree is the
    user's own input (re-scrubbed in place), where nothing is deleted."""
    if not failed:
        return True
    out = file or sys.stderr
    # an archive that could not be unpacked is gone already
    ok = copied or not any(map(os.path.lexists, failed))
    if ok:
        print(f"[!] {len(failed)} file(s) could not be scrubbed and were "
              f"removed from the output:", file=out)
    else:
        failed = [path for path in failed if os.path.lexists(path)]
        print(f"[!] {len(failed)} file(s) could not be scrubbed; the input was "
              f"scrubbed in place, so they were left as they are - do not share it:",
              file=out)
    for path in failed:
        if copied and os.path.lexists(path):
            try:
                os.remove(path)
            except OSError as e:
                print(f"      could not remove it: {e}", file=out)
                ok = False
        print(f"      {os.path.relpath(path, root)}", file=out)
    return ok


_PCAP_MAGIC = {b'\xa1\xb2\xc3\xd4', b'\xd4\xc3\xb2\xa1',     # pcap, usec
               b'\xa1\xb2\x3c\x4d', b'\x4d\x3c\xb2\xa1',     # pcap, nsec
               b'\x0a\x0d\x0d\x0a'}                          # pcapng


def is_pcap(path):
    try:
        with open(path, 'rb') as f:
            return f.read(4) in _PCAP_MAGIC
    except OSError:
        return False


class PhaseTimer:
    """Wall-clock time per pipeline phase. The one-line summary shows where
    a run actually spends its time: only the scrub (and verify) phases scale
    with --jobs; extract/copy/pre-scan/repack are serial and bound the total
    no matter how many workers are configured.

    With echo=True (--verbose) each mark is printed to stderr as it happens,
    so a stalled run shows which phase it is stuck in."""

    def __init__(self, echo=False):
        self._t0 = time.perf_counter()
        self._start = self._t0
        self.phases = []
        self.echo = echo

    def mark(self, name):
        now = time.perf_counter()
        self.phases.append((name, now - self._t0))
        self._t0 = now
        if self.echo:
            print(f"[i] {name}: {self.phases[-1][1]:.1f}s (elapsed {now - self._start:.1f}s)",
                  file=sys.stderr)

    def summary(self):
        total = sum(s for _, s in self.phases)
        parts = [f"{n} {s:.1f}s" for n, s in self.phases if s >= 0.05]
        parts.append(f"total {total:.1f}s")
        return "[i] Phase times: " + " | ".join(parts)

    def table(self):
        """Multi-line phase breakdown with shares and peak memory (--verbose)."""
        total = sum(s for _, s in self.phases) or 1e-9
        lines = ["", " Phase performance", " " + "-" * 38,
                 f" {'phase':<16}{'seconds':>10}{'share':>10}",
                 " " + "-" * 38]
        for name, secs in self.phases:
            lines.append(f" {name:<16}{secs:>10.1f}{100 * secs / total:>9.1f}%")
        lines.append(" " + "-" * 38)
        lines.append(f" {'total':<16}{total:>10.1f}")
        try:
            import resource
            rss_self = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024
            rss_kids = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss / 1024
            lines.append(f" peak memory: {rss_self:.0f} MB main"
                         f" / {rss_kids:.0f} MB largest child (workers, xz)")
        except Exception:
            pass
        lines.append("")
        return "\n".join(lines)


def slowest_files_report(file_times, top=10):
    """Lines naming the files the scrub phase spent the most time on
    (--verbose). file_times: [(basename, seconds)]."""
    worst = sorted(file_times, key=lambda x: x[1], reverse=True)[:top]
    worst = [(base, secs) for base, secs in worst if secs >= 0.1]
    if not worst:
        return ""
    lines = ["[i] Slowest files (scrub):"]
    for base, secs in worst:
        lines.append(f"      {secs:>8.2f}s  {base}")
    return "\n".join(lines)


def report_format_mismatches(root, file=None):
    """Check the scrubbed tree for names that lie about their content and warn.

    Postcondition of every run: no file carries a .gz/.xz/.bz2 extension its
    content does not match, so a consumer that follows the extension can always
    read it. Scrubbing never creates such a file (see
    processor.FileProcessor._process_compressed); this catches the leftovers —
    a mismatch whose honest name was already taken, or a rewrite we refused."""
    from supportutils_scrub.processor import find_format_mismatches
    out = file or sys.stderr
    bad = find_format_mismatches(root)
    if not bad:
        return 0
    print(f"[!] FORMAT: {len(bad)} file(s) carry a compression extension their "
          f"content does not match:", file=out)
    for path, ext in bad[:10]:
        print(f"      {os.path.relpath(path, root)} (not a {ext[1:]} stream)", file=out)
    if len(bad) > 10:
        print(f"      ... and {len(bad) - 10} more", file=out)
    return len(bad)


# What a name can hold. A password is only known by the text around it.
_IN_NAMES = {'ip', 'ipv6', 'mac', 'email', 'keyword', 'hostname', 'domain', 'user', 'serial', 'sid'}


def name_scrubber(chain, config):
    """The callable that renames one file or directory.

    A name gets EXACTLY the rules the content gets: the run's own chain, in
    its order, so a name cannot be rewritten by something the text would
    have left alone. The plain str.replace this used to do had no
    boundaries, so a host called 'work' turned network.txt into
    nethostname_9.txt, and it was case-sensitive, so MYHOST_logs kept a name
    the content no longer used.
    """
    steps = [s for s in chain if s.name in _IN_NAMES
             and _CONFIG_GATES.get(s.name, lambda cfg: True)(config)]

    def scrub(name, folder=''):
        prefix, stem, ending = name_parts(name)
        home = HOMES_RE.search(folder)      # an account may be known by its directory only
        if home:
            stem = f"/home{home.group(1) or ''}/{stem}"
        for s in steps:
            stem = s.scrub(stem)
        return prefix + stem.rpartition('/')[2] + ending

    return scrub


def scrub_name(name, chain, config):
    """One name, for callers that rename a single artifact."""
    return name_scrubber(chain, config)(name)


def dataset_paths(dataset_dir, timestamp, hostname_dict=None, input_name=None, report=False):
    host_tag = ''
    if hostname_dict and input_name:
        for real, fake in sorted(hostname_dict.items(), key=lambda x: len(x[0]), reverse=True):
            short = real.split('.')[0]
            if real in input_name or short in input_name:
                host_tag = f"_{fake}"
                break
    base = f"obfuscation{host_tag}_{timestamp}"
    if glob.glob(glob.escape(os.path.join(dataset_dir, base)) + '_*.json*'):
        base += f"_{os.getpid()}"           # an earlier run of the same second
    mapping_path = os.path.join(dataset_dir, f"{base}_mappings.json")
    audit_path   = os.path.join(dataset_dir, f"{base}_audit.json")
    report_path  = os.path.join(dataset_dir, f"{base}_report.json") if report else None
    return mapping_path, audit_path, report_path


def free_name(name, taken):
    """name, or name_1 when that is taken: testhost.log and TESTHOST.log both
    scrub to host-1.log, and one would replace the other."""
    comp = compressed_opener(name)
    tail = comp[0] if comp else ''
    stem, ext = os.path.splitext(name[:len(name) - len(tail)])
    if stem.lower().endswith('_scrubbed'):
        stem, ext = stem[:-len('_scrubbed')], stem[-len('_scrubbed'):] + ext
    n = 0
    while taken(name):
        n += 1
        name = f"{stem}_{n}{ext}{tail}"
    return name


def rename_extraction_paths(clean_folder_path, chain, config, rename_top=True,
                            renames=None, live=()):
    """Rename every path a scrubbed name changes, and record what changed.
    Done after the scrub, which picks its rules for some files by name.

    `renames` is an optional list the caller passes in to receive (old, new)
    pairs, relative to the tree where that reads naturally: a rename that is
    never reported leaves the operator looking for a file the output no
    longer has under that name.

    `live`: the working trees of the run's other inputs. A folder in the way
    of the top-level rename is a leftover and is removed, unless it is one
    of them: then the rename takes a free name.
    """
    scrub_one = name_scrubber(chain, config)

    def note(root, old, new):
        if renames is None:
            return
        rel = os.path.relpath(root, clean_folder_path)
        prefix = "" if rel == "." else rel + os.sep
        renames.append((prefix + old, prefix + new))

    def free(root, name):
        # A pseudonym may be longer than the name it stands for. The end of
        # a file name says what it is.
        name = os.fsdecode(os.fsencode(name)[-250:])
        return free_name(name, lambda n: os.path.lexists(os.path.join(root, n)))

    was = {clean_folder_path: clean_folder_path}        # the path before any name in it was replaced
    for root, dirs, files in os.walk(clean_folder_path, topdown=True):
        # dirs must be updated in place or the walk descends into the old
        # (renamed-away) path and silently skips everything below it.
        for i, d in enumerate(dirs):
            scrubbed = scrub_one(d, was[root])
            if scrubbed != d:
                scrubbed = free(root, scrubbed)
                os.rename(os.path.join(root, d), os.path.join(root, scrubbed))
                note(root, d, scrubbed)
                dirs[i] = scrubbed
            was[os.path.join(root, dirs[i])] = os.path.join(was[root], d)
        for f in files:
            scrubbed = scrub_one(f, was[root])
            if scrubbed != f:
                scrubbed = free(root, scrubbed)
                os.rename(os.path.join(root, f), os.path.join(root, scrubbed))
                note(root, f, scrubbed)
    if not rename_top:
        return clean_folder_path
    parent   = os.path.dirname(clean_folder_path)
    basename = os.path.basename(clean_folder_path)
    scrubbed_basename = scrub_one(basename)
    if scrubbed_basename != basename:
        others = {os.path.abspath(p) for p in live}
        new_path = os.path.join(parent, free_name(
            scrubbed_basename, lambda n: os.path.abspath(os.path.join(parent, n)) in others))
        if os.path.exists(new_path):
            print(f"[!] Replacing existing output: {new_path}", file=sys.stderr)
            shutil.rmtree(new_path)
        os.rename(clean_folder_path, new_path)
        if clean_folder_path in unfinished:
            unfinished.remove(clean_folder_path)
            unfinished.add(new_path)
        return new_path
    return clean_folder_path


_CLUSTER_REPORT_FILES = {'cib.xml', 'ha-log.txt', 'crm_mon.txt', 'members.txt',
                         'sysinfo.txt', 'analysis.txt'}


def coverage(hits, root, renames):
    """{file of the output: what was replaced in it}, for --report."""
    out = {}
    for path in sorted(hits):
        if path.startswith(root + os.sep):
            now = ''
            for part in os.path.relpath(path, root).split(os.sep):
                now = os.path.join(now, part)
                now = renames.get(now, now)
            out[now] = sorted(hits[path])
    return out


def input_class(file_list):
    """0 for a supportconfig, 1 for a crm_report or hb_report, 2 for any
    other tree: a run learns names in this order, so the systems' own
    captures number the hosts and take the first subnets."""
    names = {os.path.basename(f) for f in file_list}
    if 'basic-environment.txt' in names:
        return 0
    return 1 if names & _CLUSTER_REPORT_FILES else 2
