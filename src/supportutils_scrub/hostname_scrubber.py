# hostname_scrubber.py

import re
from collections import Counter
from supportutils_scrub.scrubber import Scrubber, dash_forms
from supportutils_scrub.fastsub import LETTERS, WordList, giter, gsub, key
from supportutils_scrub.domain_scrubber import CUT_NAME_RE, is_preserved_domain
from supportutils_scrub.username_scrubber import ROLE_WORDS, UsernameScrubber

# not the first group of an IPv6 address
_NFS_SERVER_RE = re.compile(r'nfs: server ([\w][\w.-]*)(?![\w.-]|:[0-9A-Fa-f:])')
# An RFC 5424 line: its time stamp at the start of a line, then the host.
# "At the start of a line" is spelled as the newline before it, because the
# search for one fixed character is many times faster than trying ^ at
# every position of a log that has no such line; the first line of the text
# has no newline before it and is matched on its own.
# The program follows the host, with its PID or one of those that log without:
# in a container's log the stamp is followed by any text ("Caused by: ").
_TAG = r'(?:[\w./@()+-]+\[\d+\]|kernel|sudo|su|rsyslogd|systemd|multipathd|haproxy):[ \t]'
_SYSLOG_STAMP = r'\d{4}-\d{2}-\d{2}T[\d:.+-]+[ \t]+([\w][\w-]*)(?=[ \t]+' + _TAG + ')'
_SYSLOG_FIRST_RE = re.compile(_SYSLOG_STAMP)
_SYSLOG_NEXT_RE = re.compile(r'\n' + _SYSLOG_STAMP)

# One line is enough where the program follows the host: syslog and journalctl
# in all their time formats, corosync's and pacemaker's own logs ("Dec 22
# 10:00:01 [1187] web01 corosync notice  [TOTEM ]"), zypper and YaST ("<1>
# web01(1463) [zypp]"), uname -a and the heading of a sar report, and switches
# that log to this machine ("sw01 1234: Dec 22 10:00:01.123: %LINK-3-UPDOWN: ").
_LOG_HOST = r'([A-Za-z0-9][\w.-]*)'
# PostgreSQL has its database and login there: "2026-12-22 10:00:01.123 CET shop jdoe [1187]LOG:  "
_NO_LEVEL = r'[ \t]+(?!(?:INFO|WARN(?:ING)?|ERROR|DEBUG|FATAL)\b|[A-Z]+\d?:  )'
_LOG_STAMP = (r'(?:<\d{1,3}>(?:1 )?)?(?:[A-Z][a-z]{2} )?(?:20\d\d-\d\d-\d\d[T ]\d\S+(?: [A-Z]{3,5})?'
              r'|[A-Z][a-z]{2} [ \d]\d (?:20\d\d )?\d\d:\d\d:\d\d(?:\.\d+)?|\d{10}\.\d{6}|\[ *\d+\.\d{6}\])')
_LOG_HOST_RE = re.compile(
    r'\n(?:' + _LOG_STAMP + r'[ \t]+'
    r'(?:\[\d+\][ \t]+' + _LOG_HOST + _NO_LEVEL
    + r'(?:[\w./@()+-]+:[ \t]|corosync[ \t]+\w+[ \t]+\[)|' + _LOG_HOST + _NO_LEVEL
    + r'(?:' + _TAG + r'|[\w./@()+-]+:?[ \t]+\[\d+\](?=[: \t])(?![ \t]*[A-Z]+\d?:  )|corosync[ \t]+\w+[ \t]+\['
    r'|(?:[\d:][\d: ]*)?(?:[.*]?[A-Z][a-z]{2} [ \d]\d [\d:.]+(?: [A-Z]{3,4})?: )?%[A-Z][\w-]*-\d-\w+:))'
    r'|<\d{1,3}>1 20\S+ ' + _LOG_HOST + r'(?: \S+){3} [\[-]'
    r'|20\d\d-\d\d-\d\d \d\d:\d\d:\d\d <\d> ' + _LOG_HOST + r'\(\d+\) \['
    r'|Linux ' + _LOG_HOST + r' \d+\.\d\S* #\d'
    r'|Linux \d\S+ \(' + _LOG_HOST + r'\)[ \t]+\d)')
_LOG_LEVELS = {"info", "notice", "debug", "warn", "warning", "error", "err", "crit",
               "critical", "alert", "emerg", "fatal", "severe", "trace", "stdout", "stderr"}
# what an installation, a rescue system, an image and a manual call the machine
_INSTALLER = frozenset("alpine arch builder centos computer debian devel example fedora gentoo install kube leap linux "
                       "machine minikube nodename redhat rescue source tumbleweed ubuntu vagrant".split())
# what a container says behind the stamp of its log
_ACTIONS = {"starting", "started", "stopping", "stopped", "restarting", "reloading", "running", "killing", "killed"}
_TIME_ZONES = frozenset("UTC GMT CET CEST MEZ MESZ EET EEST WET WEST BST IST MSK EST EDT CST CDT MST MDT PST PDT "
                        "JST KST HKT SGT AEST AEDT".split())
_JOURNAL_HOST_RE = re.compile(r'_HOSTNAME(?<!\w_HOSTNAME)["\']?[ \t]*[=:][ \t]*["\']?' + _LOG_HOST)
_SET_HOST_RE = re.compile(r'(?:Hostname set|Set hostname) to <' + _LOG_HOST + '>')


def logged_hosts(text):
    """The hosts, as written, that wrote the log lines of text."""
    return [''.join(groups) for groups in dict.fromkeys(_LOG_HOST_RE.findall('\n' + text))] \
        + (_JOURNAL_HOST_RE.findall(text) if '_HOSTNAME' in text else []) \
        + (_SET_HOST_RE.findall(text) if ' to <' in text else [])


# The names in a BIND zone file, first label only: the owner of an address
# record and the target of a PTR record are hosts, every other owner or
# target may be an alias or the name of a service.
_ZONE_HOST_RE = re.compile(
    r'(?i)^([a-z0-9][\w-]*)(?:\.[\w.-]*)?[ \t]+(?:\d\w*[ \t]+)?(?:IN[ \t]+)?(?:\d\w*[ \t]+)?'
    r'(?:A[ \t]+\d{1,3}\.\d|AAAA[ \t]+[0-9a-f]*:)'
    r'|\bPTR[ \t]+([a-z0-9][\w-]*)')
BIND_ZONE_RE = re.compile(r'(?:^|[{;])[ \t]*zone\s+"?([^"\s{;]+)', re.MULTILINE)
_ZONE_NAME_RE = re.compile(
    r'(?i)^([a-z0-9][\w-]*)(?:\.[\w.-]*)?[ \t]+(?:\d\w*[ \t]+)?(?:IN[ \t]+)?(?:\d\w*[ \t]+)?'
    r'(?=(?:CNAME|NS|MX|SRV|TXT|HINFO|SSHFP|DS)[ \t]+\S)'
    r'|\b(?:SOA|NS|CNAME|MX[ \t]+\d+|SRV[ \t]+\d+[ \t]+\d+[ \t]+\d+)[ \t]+([a-z0-9][\w-]*)')


def _syslog_hosts(text):
    """The host of every RFC 5424 line of text, in order, as ^stamp with
    re.MULTILINE finds them."""
    first = _SYSLOG_FIRST_RE.match(text)
    if not first:
        return _SYSLOG_NEXT_RE.findall(text)
    return [first.group(1)] + _SYSLOG_NEXT_RE.findall(text, first.end())

# Loopback names that never identify anyone.
LOOPBACK_HOSTNAMES = {
    "localhost", "ipv6-localhost", "ipv6-loopback",
    "ipv6-localnet", "ipv6-mcastprefix", "ipv6-allnodes",
    "ipv6-allrouters", "ipv6-allhosts",
    "ip6-localhost", "ip6-loopback",
    "ip6-localnet", "ip6-mcastprefix", "ip6-allnodes",
    "ip6-allrouters", "ip6-allhosts",
}

# Hostnames that identify a PRODUCT, not a customer. Containerized SUSE
# Multi-Linux Manager / Uyuni creates its podman containers with these
# literal names on every installation (mgradm defaults), so they appear as
# real hostnames in container captures. Obfuscating them destroys the
# product context of paths and logs while protecting nothing: every
# deployment in the world shares them.
PRODUCT_DEFAULT_HOSTNAMES = {
    # the product name itself: a host literally named 'uyuni' would, once
    # learned, corrupt every uyuni-* package and path name via the token
    # boundary match
    "uyuni",
    # mgradm server-side containers
    "uyuni-server", "uyuni-db", "uyuni-hub-xmlrpc", "uyuni-hub",
    # proxy pod containers
    "uyuni-proxy", "uyuni-proxy-httpd", "uyuni-proxy-salt-broker",
    "uyuni-proxy-squid", "uyuni-proxy-ssh", "uyuni-proxy-tftpd",
}

# Never scrubbed, PERIOD: excluded from automatic learning AND filtered out
# of any hostname mapping at scrub time, so entries carried in from legacy
# mapping files (or passed as additional hostnames) cannot resurrect them.
# The config key `hostname_preserve` (comma-separated) EXTENDS this set;
# nothing can remove the built-ins.
# The cloud instance-metadata service, which every instance of a given cloud
# shares. GCE writes "169.254.169.254 metadata.google.internal metadata" into
# /etc/hosts, so the bare word is harvested as a hostname, and from there it
# renames public_cloud/metadata.txt to hostname_N.txt: the file loses the name
# every reader and every tool knows it by, and nothing is protected, because
# the name identifies a service rather than a customer.
#
# This set is OR'd into WELL_KNOWN_HOSTNAMES only. It must NOT join
# PRODUCT_DEFAULT_HOSTNAMES: that set is also the scrub regex's protected
# branch, which matches case-insensitively and would then protect the
# 'metadata' inside a customer host named metadata-01 from being scrubbed.
CLOUD_METADATA_HOSTNAMES = {
    "metadata", "metadata.google.internal",
}

# Addresses that only ever serve instance metadata. Every name on such a line
# is an alias of that service, so nothing on it is learned.
METADATA_ADDRESSES = {"169.254.169.254", "fd00:ec2::254"}

# Service aliases (/etc/hosts: "192.0.2.10 ldap.example.com ldap"). They name
# a role every site has, not a host, and once learned they rewrite ldap_uri,
# /var/spool/mail and http_proxy and rename ldap.txt. Never learned from the
# hosts file or the cluster; the counterpart of UsernameScrubber.COMMON_WORDS.
SERVICE_WORDS = {
    "ldap", "ldaps", "mail", "mailhost", "smtp", "imap", "imaps", "pop",
    "pop3", "proxy", "ntp", "dns", "www", "ftp", "http", "https", "backup",
    "db", "sql", "nfs", "kdc", "kerberos", "gateway", "router", "loghost",
    "syslog", "relay", "mirror", "repo", "time", "timehost", "print",
    "printer", "vpn", "radius", "samba", "cifs", "iscsi", "ipa", "puppet",
    "rmt", "smt", "susemanager", "ec2", "s3", "route53",
    # a keyword in front of :/path, where the host of a mount stands
    "unix-listen", "unix-connect", "unix-client", "unix-sendto", "unix-recv", "unix-recvfrom",
    "docker-archive", "oci-archive", "cups-pdf", "cups-brf", "overlay2",
}

# a device, a program or a version with its number: eth0, node3, php8,
# login1, x86-64; a hash; [a-zA-Z0-9]; a cloud region
_NUMBERED_RE = re.compile(
    r'(?:eth|en[opsx]\w*|wlan|bond|team|br|vlan|vxlan|lo|tun|tap|ib|host|node|dev|disk|part|port'
    r'|link|usb|pcie?|cpu|apache|postgres\w*|php|python|ruby|java|tpm|grub|lvm|krb|yast|oauth|sha|md'
    r'|ttys?|[sv]d[a-z]|dm|nvme\w*|raid|login|hostname|user|session|test|tier|input|vm|zone|ipv?'
    r'|rke|sles?|sp|rhel|el|v|x|i|s|log4j|core|level|step|utf|iso|latin|cp)-?(?:0|[1-9]\d*)x?(?:-\d+)*(?:-?sp\d+)?'
    r'|[0-9a-f]{8,}(?:-[0-9a-f]+)*|0x[0-9a-f]+|(?:a-[zf]|0-9|_)+'
    r'|(?:us|eu|ap|sa|ca|me|af|il|mx|cn)(?:-[a-z]+)+-\d')


WELL_KNOWN_HOSTNAMES = (LOOPBACK_HOSTNAMES | PRODUCT_DEFAULT_HOSTNAMES
                        | CLOUD_METADATA_HOSTNAMES)


def is_service(low):
    """A word for what runs there on every system: ldap, nfs-server, salt-master.
    A unit or a package has the same name."""
    if re.fullmatch('.+-(?:server|client|master|agent|proxy)', low):
        return all(map(is_service, low.split('-')))
    return low in SERVICE_WORDS or low in ROLE_WORDS \
        or low in UsernameScrubber.COMMON_WORDS or low in UsernameScrubber.EXCLUDED_USERS


def is_host_label(label, plain=False):
    """True when a DNS label can be replaced as a word wherever it stands:
    it has a digit or an inner '-' (web01, build-box), or plain says that a
    word alone (jupiter) is known to be a host."""
    low = label.lower()
    if low in WELL_KNOWN_HOSTNAMES or is_service(low):
        return False
    if _NUMBERED_RE.fullmatch(low) or not re.fullmatch(r'(?=[^a-z]*[a-z])[a-z0-9][\w-]*[a-z0-9]', low):
        return False
    return len(low) >= 3 and bool(re.search(r'\d|-', low)) or plain and len(low) >= 4


def _logged_host(name):
    """False for what else can follow the time stamp of a log line: the
    first number of an address, a level, a service, an account, a time zone."""
    return re.search('[A-Za-z]', name) is not None and name not in _TIME_ZONES \
        and name.lower() not in SERVICE_WORDS | ROLE_WORDS | UsernameScrubber.EXCLUDED_USERS \
        | _LOG_LEVELS | _INSTALLER | _ACTIONS


def preserved_hostnames(config=None):
    """The full preserve set: built-ins plus the config's hostname_preserve
    extension, lowercased."""
    extra = ""
    if config is not None:
        extra = getattr(config, "hostname_preserve", "") or ""
    names = {n.strip().lower() for n in extra.split(",") if n.strip()}
    return {n.lower() for n in WELL_KNOWN_HOSTNAMES} | names


# What a cluster writes about its nodes, see cluster_names()
_CIB_NODE_RE = re.compile(r'<node\b[^>]{0,999}\buname="([^"]+)"')
_NODE_STATUS = (re.compile(r'(?m)^[ \t]*\*\s*Node\s+(\w[\w.-]*)\s*:'), re.compile(r'(?m)^[ \t]*Node\s+(\w[\w.-]*)\s+\(\d+\)'))
_MEMBERS_RE = re.compile(r'(?m)^[ \t]*(?:\*[ \t]*)?(?:(?:Guest|Remote)?(?:Online|OFFLINE)|Standby)\s*:\s*\[([^\]]{0,4000})\]')
_SBD_SLOT_RE = re.compile(r'(?m)^\d+\t([\w.-]+)\t(?:clear|test|reset|off|exit|crashdump)\b')
_HANA_VHOST_RE = re.compile(r'\bhana_\w{3}_vhost(?:" value="|\s*[:=]\s*"?)([\w.-]+)')
_FENCED_RE = re.compile(r'\bpcmk_host_(?:list|map)(?:=|"[^>\n]{0,99}?\bvalue=)(?:"([^"\n]*)|([\w.,:;-]+))')
_CRMSH_NODE_RE = re.compile(r'(?m)^node (?:\d+: ([\w.-]+)|([\w.-]+)(?=:| \\$))(?::\w+)?(?=[ \t]*\\?$)')


class HostnameScrubber(Scrubber):
    name = 'hostname'

    def __init__(self, hostname_dict, config=None):
        # Enforce the preserve set at SCRUB time, not only at learn time: a
        # legacy mapping file may already contain e.g. uyuni-server from a
        # run before the product-name rule existed, and shared mappings are
        # reused across re-scrubs. Dropped here, such an entry neither
        # rewrites text nor reappears in the mapping written back out.
        preserved = preserved_hostnames(config)
        hostname_dict = {k: v for k, v in (hostname_dict or {}).items()
                         if k.lower() not in preserved}
        self.hostname_dict = hostname_dict
        self._lookup = {key(k): v for k, v in hostname_dict.items()}
        for k, v in list(self._lookup.items()):
            self._lookup.update(dict.fromkeys(dash_forms(k), v))
        # Boundaries: \b is not enough, underscore must count as a
        # boundary or the hostname survives inside SAP instance profile
        # tokens (DAA_SMDA98_<host>) and scc_<host>_<date> path names,
        # and a leading digit must too (HANA traces glue a timestamp
        # straight onto the hostname). In front of a digit sibling hosts
        # (web01 vs web012) stay distinct.
        # Case-insensitive: NetBIOS/SAP contexts uppercase the hostname.
        #
        # Product strings (uyuni-server) are in the same list, so a learned
        # host named 'server' cannot corrupt them, while a learned uyuni-site7
        # still wins over the bare product prefix because it is longer.
        self._names = WordList(PRODUCT_DEFAULT_HOSTNAMES.union(self._lookup), LETTERS)

    @property
    def mapping(self):
        return self.hostname_dict

    def scrub(self, text):
        if not self._lookup:
            return text

        def _uncut(m):
            label, end = key(m.group(2)), m.end()
            if not m.group(3) and label not in self._lookup and (len(label) == 15 or m.string[end:end + 1] == '>'):
                for name, fake in self._lookup.items():
                    if name.startswith(label):
                        return m.group(1) + fake
            return m.group()

        return self._names.sub(self._lookup.get, gsub(CUT_NAME_RE, _uncut, text))


    @staticmethod
    def hosts_names(lines):
        """The names, as written, in lines of /etc/hosts."""
        # Lowercased: /etc/hosts is written by hand and by cloud agents, and
        # 'Metadata' must be excluded exactly as 'metadata' is.
        excluded = {n.lower() for n in WELL_KNOWN_HOSTNAMES} | SERVICE_WORDS
        names = []
        for line in lines:
            fields = line.split('#')[0].split()
            if fields and fields[0].lower() in METADATA_ADDRESSES:
                # every name on this line is an alias of the cloud's
                # metadata service, not a host anyone owns
                continue
            if any('.' in f and is_preserved_domain(f) for f in fields[1:]):
                # smt-ec2.susecloud.net smt-ec2, registry.suse.com:
                # a SUSE server pinned here, its aliases are SUSE's too
                continue
            names += [f for f in fields[1:]
                      if (len(f.split('.')[0]) >= 4 or is_host_label(f.split('.')[0]))
                      and f.split('.')[0].lower() not in excluded]
        return names

    @staticmethod
    def extract_hostnames_from_hosts(file_path):
        section = []
        with open(file_path, encoding='utf-8', errors='ignore') as file:
            in_hosts_section = False
            for line in file:
                if line.startswith('# /etc/hosts'):
                    in_hosts_section = True
                    continue
                if line.startswith('# /etc/host.conf') or (
                        in_hosts_section and line.startswith('#==[')):
                    break
                if in_hosts_section:
                    section.append(line)
        return [n.split('.')[0] for n in HostnameScrubber.hosts_names(section)]

    @staticmethod
    def extract_hostnames_from_hostname_section(file_path):
        hostnames = []
        excluded_hostnames = {n.lower() for n in WELL_KNOWN_HOSTNAMES}
        with open(file_path, encoding='utf-8', errors='ignore') as file:
            in_hostname_section = False
            for line in file:
                if line.startswith(('# /bin/hostname', '# /etc/HOSTNAME')):
                    in_hostname_section = True
                    continue
                if line.startswith('#==['):
                    in_hostname_section = False
                if in_hostname_section:
                    if line.strip() == "" or line.startswith('#'):
                        continue

                    hostname = line.strip()
                    short_name = hostname.split('.')[0]
                    if short_name.lower() not in excluded_hostnames:
                        hostnames.append(short_name)

                    in_hostname_section = False
        return hostnames

    @staticmethod
    def extract_hostnames_from_zones(file_path):
        """Hosts in the zone files supportconfig copies into dns.txt."""
        with open(file_path, encoding='utf-8', errors='ignore') as f:
            text = f.read()
        # example.com. IN A 192.0.2.80: the zone itself, a domain
        zones = {z.split('.', 1)[0].lower() for z in BIND_ZONE_RE.findall(text)}
        found = {}
        for line in text.split('\n'):
            line = line.split(';', 1)[0]
            for rx, plain in ((_ZONE_HOST_RE, True), (_ZONE_NAME_RE, False)):
                for m in rx.finditer(line):
                    name = m.group(1) or m.group(2)
                    if is_host_label(name, plain) and name.lower() not in zones:
                        found[name] = None
        return list(found)

    @staticmethod
    def cluster_names(text, members=False):
        """Hostnames the CLUSTER names, from its own record of its membership.

        Hostnames are otherwise learned from a node's own identity files, so a
        clustered system leaks its peers: a member that was never captured
        appears in no captured node's /etc/hosts, is never learned, and its
        real name survives wherever the captured nodes' configuration mentions
        it. Measured on a support corpus: 4 of 38 clustered cases, 15 names.

        Four places a cluster states who belongs to it, all narrow on purpose:
        the CIB node table, the status output's node list, the bracketed
        online/offline lines, and the corosync nodelist. Anything that could
        equally be a resource id, an address or a cluster name is left alone;
        over-harvesting would replace text that is not a host and make the
        scrubbed capture harder to read than the leak it prevents.

        members: text is the members.txt of a crm_report, node names only.
        """
        excluded = WELL_KNOWN_HOSTNAMES
        found = []

        def take(name):
            name = (name or "").strip()
            short = name.split(".")[0]
            if len(short) < 4 and not is_host_label(short) \
                    or short in excluded or short.lower() in SERVICE_WORDS:
                return
            if not re.fullmatch(r"(?=[^A-Za-z]*[A-Za-z])\w[\w-]*", short):
                return                       # an address, not a name
            found.append(name)

        for name in re.sub(r'(?m)^#.*', '', text).split() if members else ():
            take(name)
        # the CIB's own node table
        for m in giter(_CIB_NODE_RE, text):
            take(m.group(1))
        # status output. The bullet is required: the same tool prints "Node
        # List:" and "Node Attributes:" as section headings, and a pattern
        # reading "Node <word>:" harvested List and Attributes from a real
        # capture. The parenthesised form carries a node id instead.
        for rx in _NODE_STATUS:
            for m in giter(rx, text):
                take(m.group(1))
        # bracketed membership lines, bulleted in current output and bare in
        # older versions
        for m in giter(_MEMBERS_RE, text):
            # erpguest@web01: where a guest runs
            for word in re.split(r'[\s@]+', m.group(1)):
                take(word)
        # who had a slot on the sbd device; the virtual host of an SAP HANA node
        for m in sorted([*giter(_SBD_SLOT_RE, text), *giter(_HANA_VHOST_RE, text)], key=lambda m: m.start()):
            take(m.group(1))
        # the nodes a fencing device reaches, and its names for them
        for m in giter(_FENCED_RE, text):
            for word in re.split(r'[\s,:;]+', m.group(1) or m.group(2)):
                take(word)
        # crmsh's own way to write them
        for m in giter(_CRMSH_NODE_RE, text):
            take(m.group(1) or m.group(2))
        # corosync nodelist, scoped: `name:` outside it means many things
        end = 0
        for block in re.finditer(r"nodelist\s*\{", text):
            if block.end() < end:
                continue
            end = text.find("\n}", block.end())
            if end == -1:
                break
            for m in re.finditer(r"^[ \t]*(?:ring\d+_addr|name)\s*:\s*(\S+)",
                                 text[block.end():end], re.MULTILINE):
                take(m.group(1))

        return list(dict.fromkeys(found))

    @staticmethod
    def extract_hostnames_from_text(text, syslog_counts=None):
        """Extract hostnames from NFS server lines and RFC 5424 syslog timestamps.

        When one document is scanned in segments, pass the same dict as
        syslog_counts on every call: occurrence counts accumulate there instead
        of being thresholded per segment (a host mentioned three times across
        two segments would otherwise be missed), and the caller collects the
        result via syslog_hosts_from_counts() after the last segment."""
        excluded = WELL_KNOWN_HOSTNAMES
        hostnames = set()

        for name in dict.fromkeys(_NFS_SERVER_RE.findall(text)):
            short = name.split('.')[0]
            if len(short) >= 3 and short not in excluded and _logged_host(short):
                hostnames.add(short)

        counts = {} if syslog_counts is None else syslog_counts
        # one host stamps every line of its log: count the names in one
        # pass, then judge each distinct name once
        for h, seen in Counter(_syslog_hosts(text)).items():
            if len(h) >= 3 and h not in excluded and _logged_host(h):
                counts[h] = counts.get(h, 0) + seen
        if syslog_counts is None:
            hostnames |= HostnameScrubber.syslog_hosts_from_counts(counts)

        return list(hostnames)

    @staticmethod
    def syslog_hosts_from_counts(counts):
        """Hosts seen in enough RFC 5424 lines to count as this system's."""
        return {h for h, count in counts.items() if count >= 3}
