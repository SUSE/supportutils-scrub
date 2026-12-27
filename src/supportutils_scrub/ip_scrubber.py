# ip_scrubber.py

import re
from ipaddress import IPv4Address, IPv4Network, ip_network
from itertools import chain
from supportutils_scrub.fastsub import _edited, giter, iter_at, line_spans
from supportutils_scrub.scrubber import AFTER_ESCAPE, FAKE_RE, Scrubber, hex_zeros

OCTET = r'(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)'
QUAD = rf'{OCTET}\.{OCTET}\.{OCTET}\.{OCTET}'
# ip-203.0.113.8:3260-iscsi- is how udev names a disk of an iSCSI target.
# Any other word before a dash is a package: name-1.2.3.4. The rest is an option
# (mysql -h203.0.113.8) and what ntpq -p thinks of a server (x203.0.113.8).
BEHIND_WORD = r'(?<=\bip-)|(?<=\bvip-)|(?<=[\s"\']-[hH])|(?<=(?<![^\n])[-xo.])'
_BEFORE = rf'(?:(?<![A-Za-z0-9.\-])|(?<=\.\.)|{BEHIND_WORD}|{AFTER_ESCAPE})'
# rsyslog writes a file per sender and day: 203.0.113.8.2026-12-23.log
BEFORE_DATE = r'(?:19|20)\d\d-[01]\d-[0-3]\d(?!\d)'
# A trailing '.' ends a sentence; '.x' continues a version, OID or hostname.
_AFTER = rf'(?![A-Za-z0-9\-+])(?!\.(?!{BEFORE_DATE})[A-Za-z0-9])'
# not the first digits of 203.0.113.5/203.0.113.5:9092 or of a netmask
_PREFIX = r'/(?P<pfx>\d{1,2})(?!\w|\.\d)'
# tcpdump and rpcinfo write the port behind one more dot, the application id of
# DB2 the time of the connection behind that: 203.0.113.8.51236.261223051301
_WITH_PORT = (rf'(?:(?<![\w.\-]){QUAD}(?=\.[\w-]+ > [\w.:-]+: )|(?<= > ){QUAD}(?=\.[\w-]+: )'
              rf'|(?<=(?:tcp|udp) {{7}}){QUAD}(?=\.\d{{1,3}}\.\d{{1,3}} )'
              rf'|(?<![\w.\-]){QUAD}(?=\.\d{{1,5}}\.\d{{12}}(?!\d)))')
# an address or a version: syslog-203.0.113.8.log.1, bnx2x-e2-7.13.21.0.fw
_MAYBE = rf'(?<!\d)(?<!\d\.){QUAD}(?=(?:\.\d{{1,8}})?(?!\d|\.\d))'
CIDR_RE = re.compile(
    rf'(?:{_BEFORE}(?P<ip>{QUAD})'
    # "a.b.c.d-e.f.g.h" ranges (iptables --src-range, dhcp pools)
    rf'(?:-(?P<ip2>{QUAD}))?'
    rf'{_AFTER}'
    rf'(?:{_PREFIX})?'
    rf'|(?P<port>{_WITH_PORT})|{_MAYBE})'
)
# The name of a file or a folder starts with an address (203.0.113.8.log-20261223)
# or has one behind a word. Few versions begin with 10 or more than 19.
IN_NAME_RE = re.compile(
    rf'(?<![\w.-]){QUAD}(?!\d|\.\d)'
    rf'|(?:(?<=\blog[.-])|(?<=syslog[.-])|(?<=messages[.-])|(?=(?:10|[2-9]\d|\d{{3}})\.)){_MAYBE}')

# Like CIDR_RE but the /prefix is mandatory — for the subnet-learning pre-pass,
# so it only yields actual CIDR subnets instead of iterating every bare IP.
CIDR_SUBNET_RE = re.compile(
    rf'{_BEFORE}'
    rf'(?P<ip>{QUAD})'
    rf'{_AFTER}{_PREFIX}'
)

# 3 or 4 reversed octets of a PTR name, scrubbed as the forward address. YaST
# calls the file of the zone pri.113.0.203.in-addr.arpa; 0-26.113.0.203 is a
# part of it (RFC 2317).
REV_RE = re.compile(
    r'(?:(?<![A-Za-z0-9\-])(?<!\d\.)|(?<=\d-\d\.)|(?<=\d-\d\d\.)|(?<=\d-\d{3}\.))'
    rf'(?P<rev>(?:{OCTET}\.){{2,3}}{OCTET})'
    r'(?=\.in-addr\.arpa(?![A-Za-z0-9\-]))',
    re.IGNORECASE)

# Three octets stand for a network: the '203.0.113.%' of a grant, the
# 203.0.113.*(ro) of exports, 203.0.113/24 in named.conf (the first group),
# "sshd: 203.0.113." in hosts.allow, the zone files db.203.0.113 and 113.0.203.rev.
_NET = rf'{OCTET}\.{OCTET}\.{OCTET}'
_NET_RE = re.compile(
    rf'(?<![\w./\-])({_NET})(?=\.%|\.\*\((?:r[ow]|a?sync)|/(?:[89]|[12]\d|3[0-2])(?![\w/]|\.\d))'
    rf'|(?<![\w.\-]){_NET}(?=\.(?:[*\s"\',;)]|\Z|(?:zone|rev|db|hosts)\b))'
    rf'|(?<=\bdb\.){_NET}(?!\w|\.\d)')
_INSIDE = frozenset('0123456789.')         # none of them starts there, but behind "db."
# Such a dot ends a sentence as well. It ends a network in the list behind these
# words, or when an address of it was seen. A plain word ends the list of a
# daemon, of exports and of saprouttab: "sshd: OpenSSH 9.6.1. compiled with".
_DAEMON = r'(?:ALL|EXCEPT|portmap|[\w.-]*(?<!e)d)'
_ACL_RE = re.compile(
    r'[ \t]*(?![ \t])(?:(?:(?:hosts[ _](?:allow|deny)|(?:allow|deny)[ _]hosts)[ \t]*='
    r'|(?:Allow|Deny)Users[ \t]|Match[ \t].*?Address[ \t]|[-+][ \t]*:[^:]*:|.*?\bfrom=")(.*)'
    rf'|(?:{_DAEMON}(?:[ ,]+{_DAEMON})*[ \t]*:|/\S*[ \t]|K?[DPST][ \t])'
    r'((?:[ \t,]*(?!(?!localhost)[A-Z]*[a-z][A-Za-z]*(?!\S))[^\s,]+)*))')
# Here it needs no dot
_ALLOW_RES = (
    re.compile(r'(?m)^[ \t]*(?:(?:[Aa]llow|[Dd]eny) from|[Rr]equire (?:not )?ip)[ \t](.*)'
               r'|^Connect:(\S+)|^([\d.]+)[ \t]+(?:RELAY|REJECT|DISCARD)\b'),
    re.compile(r'\b(?:HOST|ACCESS|CANCEL)=(\S+)|(?:NO_PROXY|no_proxy|nonProxyHosts)=("[^"\n]*|\S+)'))
_ALLOWED_RE = re.compile(rf'(?<![\w.\-]){_NET}(?!\w|\.\d)')

# Every address, range, subnet and reversed PTR name holds two octets between
# dots. The hint starts with a literal, so `re` jumps from dot to dot. Its groups
# say how long the octet in front is, unless an escape (%20, \x20) may end in it.
_QUAD_HINT = re.compile(r'\.(?=\d{1,3}\.\d{1,3}(?:\.|/[1-3]?\d(?![\w/])))'
                        r'(?:(?<=[^\w%#]\d\.)()|(?<=[^\w%#]\d\d\.)()|(?<=[^\w%#]\d{3}\.)()|)')

# 203-0-113-7.static.example.net, 203_0_113_7.log: an address when one of its
# network was seen. Providers write it backwards as well.
_DASHED_RE = re.compile(
    rf'(?<!\d)(?<!\d[-_]){OCTET}([-_]){OCTET}\1{OCTET}\1{OCTET}(?!\d|[-_]\d)')
_DASH_HINTS = re.compile(r'-(?=\d{1,3}-\d{1,3}-\d)'), re.compile(r'_(?=\d{1,3}_\d{1,3}_\d)')
# ^203\.0\.113\.7$ in a regular expression, and the network ^203\.0\.113\.
_ESCAPED_RE = re.compile(
    rf'(?:(?<![\w.\\])|(?<=\\b)){OCTET}(\\{{1,4}}\.){OCTET}\1{OCTET}(?:\1{OCTET}(?!\w|\1\d)|(?=\1(?!\d)))')
_ESCAPED_HINT = re.compile(r'\\\\{0,3}\.\d{1,3}\\{1,4}\.\d')


def _in_front(hint, text):
    """Where the octet in front of each hit of hint can start."""
    return [p for m in hint.finditer(text) for p in range(max(m.start() - 3, 0), m.start())]


def _quad_starts(text):
    """Where one can start: in front of such a dot, or behind it when the dot
    belongs to a name (known_hosts.203.0.113.8)."""
    starts = []
    for m in _QUAD_HINT.finditer(text):
        dot, digits = m.start(), m.lastindex
        starts += (dot - digits, dot + 1) if digits else range(max(dot - 3, 0), dot + 2)
    return starts


SPECIALS = {
    "0.0.0.0", "127.0.0.1", "127.0.0.0", "127.255.255.255", "255.255.255.255",
}
# Contiguous-ones netmasks (255.255.254.0, ...) identify nothing, and 255/8
# never holds real hosts. Scrubbing them only desyncs "addr/mask" forms.
SPECIALS.update(str(IPv4Network((0, p)).netmask) for p in range(8, 33))

# "...version: " context before a dotted number means it's a version, not an IP,
# also as a udev attribute (ATTR{bios_version}=="2.4.1.0"), dmidecode's
# "Firmware Revision: ", what a driver says of itself, MQ's VRMF(9.2.0.5), the
# home of a database and the bvr3.5.2.1 of a modalias.
_VERSION_CTX_RE = re.compile(
    r'(?:\b|_)(?:ver(?:sion)?|rev(?:ision)?|build|release|vrmf\(|product/|scsi driver|bvr'
    r'|(?:core module|ethernet driver) \w+)\}?[\s:="\']*$', re.IGNORECASE)
# "BIOS 2.4.1.7", "Firmware 9.12.1.2", "fw 7.13.21.0 bc 7.16.6.0". An address may
# stand there too (a firewall is called fw), and most versions begin with less
# than 20: in doubt it is one.
_FIRMWARE_CTX_RE = re.compile(
    r'\b(?:(?:bios|firmware)|(?:fw|version:?)\s+\d[\d.]* bc|(fw))\s+$', re.IGNORECASE)
_SMALL_QUAD_RE = re.compile(
    rf'(?!10\.)1?\d(?:\.{OCTET}){{3}}'
    r'(?!\d|[-:/]\d|[ \t,]+(?:(?:[ds]?port|from|to|dst|netmask|via)\b|-?>))', re.IGNORECASE)
# and what says quickly that there is no such word
_VERSION_WORD_RE = re.compile('ver|rev|build|release|vrmf|product|module|bvr|bios|firmware|fw')
# ( 2.5.4.4 NAME ( 'sn' 'surname' ): the number of a type in an LDAP schema
_OID_RE = re.compile(r'[\d.]+ (?:NAME|DESC) ')


def is_version(text, start, known=lambda ip: False):
    """Whether the four numbers at text[start] are a version, or an OID.
    known: whether the run knows an address, which is none behind "Firmware"."""
    before = text[max(0, start - 30):start].rpartition('\n')[2]
    if _VERSION_WORD_RE.search(before.lower()):
        if _VERSION_CTX_RE.search(before.rstrip()):
            return True
        word = _FIRMWARE_CTX_RE.search(before)
        m = _SMALL_QUAD_RE.match(text, start) if word else None
        if m and not known(m.group()) and (not word.group(1) or text.startswith(' bc ', m.end())):
            return True
    return bool(_OID_RE.match(text, start))


# --- the kernel's /proc/net tables -------------------------------------------
# proc.txt carries them with every address written as hex digits, which the
# dotted and colon patterns never see. Rows are found by their shape, never by
# the "# /proc/net/tcp" line above them: a big file is scrubbed in line-aligned
# pieces, and a header and its rows can land in different ones. The formats
# are the kernel's seq_printf calls (net/ipv4/tcp_ipv4.c, udp.c, raw.c,
# ping.c, fib_trie.c; net/ipv6/datagram.c, tcp_ipv6.c).
#
# tcp, udp, udplite, raw, icmp and their IPv6 twins:
#   "%4d: %08X:%04X %08X:%04X %02X %08X:%08X ..."
# An IPv4 address is one __be32 printed as a number, so its bytes come out in
# the machine's order; an IPv6 address is four of them, each the same way.
PROC_SOCK_RE = re.compile(
    r'^ *\d+: ([0-9A-F]{32}|[0-9A-F]{8}):[0-9A-F]{4} ([0-9A-F]{32}|[0-9A-F]{8}):[0-9A-F]{4}'
    r' [0-9A-F]{2} [0-9A-F]{8}:[0-9A-F]{8} ', re.M)
# route: "%s\t%08X\t%08X\t%04X\t%d\t%u\t%d\t%08X\t..." Destination, Gateway, Mask.
# A log has more in front of it, and rsyslog and JSON write a tab in their own way.
PROC_ROUTE_RE = re.compile(
    r'\t([0-9A-F]{8})\t([0-9A-F]{8})\t[0-9A-F]{4}\t-?\d+\t\d+\t-?\d+\t([0-9A-F]{8})\t'
    .replace(r'\t', r'(?:\t|#011|\\t)'))
ROUTE_HINTS = tuple(re.compile(tab + '[0-9A-F]{8}' + tab) for tab in (r'\t', '#011', r'\\t'))
# The other tables (net/ipv4/ipmr.c, igmp.c, net/netfilter/ipvs/ip_vs_ctl.c,
# ip_vs_conn.c). Every group of a pattern is a host address; a multicast
# group column, a netmask or a firewall mark is never a group.
# ip_mr_vif: "%2td %-10s %8ld %7ld  %8ld %7ld %05X %08X %08X", local and
# remote, a __be32 printed as is (machine order, like tcp). The flags are
# the vifc_flags byte, plus VIFF_STATIC (0x8000) for a vif added by another
# socket than the routing daemon's (vif_add), so that column is 000XX or 080XX.
_PROC_MR_VIF_RE = re.compile(
    r'^ *\d+ \S+ +-?\d+ +-?\d+  +-?\d+ +-?\d+ 0[08]0[0-9A-F]{2} ([0-9A-F]{8}) ([0-9A-F]{8})[ \r]*$',
    re.M)
# ip_mr_cache: "%08X %08X %-3hd", " %8lu %8lu %8lu", then " %2d:%-3d" per
# output interface: group, origin, both machine order.
_PROC_MR_CACHE_RE = re.compile(
    r'^[0-9A-F]{8} ([0-9A-F]{8}) -?\d{1,5} +\d+ +\d+ +\d+(?: +\d+:\d+)*[ \r]*$', re.M)
# The rest go through ntohl: network order on every machine, never swapped.
# ip_vs, a service and its real servers (an IPv6 one is [%pI6], the colon form):
#   "%s  %08X:%04X %s %s " then "persistent %d %08X" (a netmask) or nothing
#   "  -> %08X:%04X      %-7s %-6d %-10d %-10d"
_IPVS_PROTO = r'(?:TCP|UDP|SCTP|ICMP|ICMPv6|IP|IP_\d+)'
_PROC_IPVS_RE = re.compile(
    r'^(?:' + _IPVS_PROTO + r'  ([0-9A-F]{8}):[0-9A-F]{4} [a-z][a-z0-9_]*(?: +ops)?'
    r'(?: +persistent \d+ [0-9A-F]{8})?'
    r'|  -> ([0-9A-F]{8}):[0-9A-F]{4} +(?:Local|Tunnel|Route|Masq) +-?\d+ +-?\d+ +-?\d+)[ \r]*$',
    re.M)
# ip_vs_conn "%-3s %08X %04X %08X %04X %s %04X %-11s %7u%s" and ip_vs_conn_sync
# "... %-11s %-6s %7u": client, virtual, real server. The real server's family
# is its own (cp->daf): an IPv4 one of an IPv6 service is %08X after two
# %pI6, an IPv6 one %pI6 after two %08X. A %pI6 column is the colon form's.
_IPVS_V6 = r'[0-9a-f]{4}(?::[0-9a-f]{4}){7}'
_PROC_IPVS_CONN_RE = re.compile(
    r'^' + _IPVS_PROTO + r' +(?:([0-9A-F]{8}) [0-9A-F]{4} ([0-9A-F]{8})|'
    + _IPVS_V6 + r' [0-9A-F]{4} ' + _IPVS_V6 + r') [0-9A-F]{4}'
    r' (?:([0-9A-F]{8})|' + _IPVS_V6 + r') [0-9A-F]{4} \S+ +(?:(?:LOCAL|SYNC) +)?\d+',
    re.M)
# mcfilter: "%3d %6.6s 0x%08x 0x%08x %6lu %6lu", group and source, lowercase
_PROC_MCFILTER_RE = re.compile(
    r'^ *\d+ +\S+ 0x[0-9a-f]{8} 0x([0-9a-f]{8}) +\d+ +\d+[ \r]*$', re.M)
# chronyc tracking (ntp.txt): "Reference ID    : %08X (%s)", an IPv4 source
# in network order, then its dotted form or name. A reference clock's ID is
# its name in ASCII, 50484330 (PHC0), and an IPv6 source's a hash with the
# colon form beside it: both left (_chrony_refids).
_CHRONY_REFID_RE = re.compile(r'^Reference ID    : ([0-9A-F]{8}) \(([^():\n]*)\)', re.M)
# (pattern, written in machine order, upper case)
_PROC_V4_MORE = ((_PROC_MR_VIF_RE, True, True), (_PROC_MR_CACHE_RE, True, True),
                 (_PROC_IPVS_RE, False, True), (_PROC_IPVS_CONN_RE, False, True),
                 (_PROC_MCFILTER_RE, False, False))
# Each hint starts with a literal, so `re` jumps to it: every row above
# but route's starts a line, so one hint jumps from line to line. A log
# line, which starts with its date (2026-01-01T... or Jan  1 ...), is passed
# over in one step: no row starts like that. Measured over 200 MB of syslog:
# 0.16 s for this hint (the socket rows alone took 0.17 s without the date
# step), where the row patterns walked at every character cost 1.1 s each.
_NOT_A_LOG_LINE = r'(?!\d{4}-|[A-Z][a-z][a-z] )'
_PROC_V4_HINTS = (re.compile(
    r'\n' + _NOT_A_LOG_LINE + r'(?: *(?:\d+(?:: [0-9A-F]{8}'  # tcp, udp, ...
    r'| +\S+ +(?:0x|-?\d+ +-?\d+  ))'                       # mcfilter, ip_mr_vif
    r'|-> [0-9A-F]{8}:)'                                      # ip_vs real server
    r'|[0-9A-F]{8} [0-9A-F]{8} '                              # ip_mr_cache
    r'|(?:TCP|UDP|SCTP|ICMP|IP)\S* +(?:[0-9A-F]{8}[: ]|[0-9a-f]{4}:))'),  # ip_vs, ip_vs_conn
    re.compile(r'\nReference ID    : '), *ROUTE_HINTS)
# ::ffff:a.b.c.d in a tcp6 row, little- and big-endian: the IPv4 word follows
_MAPPED = {True: '0000000000000000FFFF0000', False: '00000000000000000000FFFF'}
# PXE asks for a file named after its address, then after less and less of it
_PXE_RE = re.compile(r'(?:pxelinux\.cfg/|grub\.cfg-)([0-9A-F]{4,8})(?![\w.-])')
_LOOPBACK_HEX = {'0100007F': True, '00000000000000000000000001000000': True,
                 '7F000001': False, '00000000000000000000000000000001': False}


def _chrony_refids(text, spans):
    return [m for m in proc_rows(_CHRONY_REFID_RE, text, spans)
            if bytes.fromhex(m.group(1)).rstrip(b'\0').decode('latin-1') != m.group(2)]


def proc_spans(text, hints, digits=8):
    """hint_spans for hints that may start with the newline before a row:
    a hit counts where it ends, which is always on the row's own line.
    digits: how long an address in these rows is, which few files hold."""
    if b'0' * digits not in hex_zeros(text):
        return []
    budget = len(text) >> 7
    ends = []
    for h in hints:
        ends.extend(m.end() - 1 for m in h.finditer(text))
        if len(ends) > budget:
            return None
    ends.sort()
    return line_spans(text, ends)


def proc_rows(rx, text, spans):
    """rx matches on the line spans proc_spans found (None: all of text). A
    hint that starts with the newline before a row misses the first line,
    so a row is also tried at the very start."""
    if spans is None:
        return list(rx.finditer(text))
    rows = []
    if not spans or spans[0][0] != 0:
        m = rx.match(text)
        if m:
            rows.append(m)
    for start, end in spans:
        rows.extend(rx.finditer(text, start, end))
    return rows


def swap_words(b):
    """Bytes as the machine printed them, from network order or back: each
    32-bit word reversed (one word for IPv4, four for IPv6)."""
    return b''.join(b[i:i + 4][::-1] for i in range(0, len(b), 4))


def _contiguous(mask):
    inv = ~mask & 0xFFFFFFFF
    return inv & (inv + 1) == 0


def _shown_orders(text):
    """Whether little-endian, as each row says that shows it."""
    spans = proc_spans(text, _PROC_V4_HINTS)
    votes = set()
    for m in proc_rows(PROC_SOCK_RE, text, spans):
        votes.update(_LOOPBACK_HEX[t] for t in m.group(1, 2) if t in _LOOPBACK_HEX)
    for m in proc_rows(PROC_ROUTE_RE, text, spans):
        mask = int(m.group(3), 16)
        swapped = int.from_bytes(mask.to_bytes(4, 'little'), 'big')
        if _contiguous(mask) != _contiguous(swapped):
            votes.add(_contiguous(swapped))
    return votes


def proc_net_little(text, config):
    """Whether the /proc/net rows in text were written little-endian.

    The capture says first (pipeline.capture_byte_order: the uname line of
    basic-environment.txt, set on config per tree). Without it the rows say:
    127.0.0.1 or ::1 as a socket address, or a route Mask that is a netmask in
    one order only. Unknown is little-endian (x86_64, aarch64, ppc64le),
    never "leave it": a public address read in the wrong order can look
    private and be skipped."""
    known = getattr(config, 'proc_net_byte_order', None)
    if known in ('little', 'big'):
        return known == 'little'
    return _shown_orders(text) != {False}


def _undashed(dashed, known):
    """(address, backwards) of 203-0-113-7, or None: it is one when an address
    of its network was seen."""
    octets = dashed.split('-')
    for back in (False, True):
        ip = '.'.join(octets[::-1] if back else octets)
        if known(ip.rpartition('.')[0]) and not ip.startswith(('0.', '127.', '255.')):
            return ip, back


class IPScrubber(Scrubber):
    name = 'ip'

    def __init__(self, config, mappings=None):
        mappings = mappings or {}
        self.ip_dict = mappings.get('ip', {})
        self.config = config
        self.subnet_dict = dict(mappings.get('subnet', {}))
        self.category_pools = {
            'public':      IPv4Network(self.config.public_pool),
            'priv10':      IPv4Network(self.config.pool_10),
            'priv172':     IPv4Network(self.config.pool_172),
            'priv192_168': IPv4Network(self.config.pool_192_168),
            'linklocal':   IPv4Network(self.config.pool_169_254),
        }
        self._seen = getattr(config, 'seen_addresses', ())
        self.see()
        self._exhausted_pools = set()   # (category, prefixlen)
        self._pool_cursor = {}
        for key in self.category_pools:
            cursor_key = f'pool_cursor_{key}'
            self._pool_cursor[key] = int(mappings.get('state', {}).get(cursor_key, 0))

        self._sanitize_ip_map()
        # The fakes of an earlier run: an output scrubbed again keeps them.
        fakes = {*self.ip_dict.values(), *getattr(config, 'taken', ())}
        self._loaded = fakes.difference(self._seen)

        # prefix index: {prefixlen: {network_addr_int: fake_net}} + masks, so a
        # lookup is O(distinct prefix lengths) instead of O(all subnets).
        self._prefix_index = {}
        self._prefix_masks = []
        # /24 slots taken, per pool: slot numbers are pool-relative.
        self._used_slots = {cat: set() for cat in self.category_pools}
        self._taken = None   # fake IPs in use, built on the first fallback
        # Addresses that are never replaced (loopback, multicast, netmasks,
        # a range the config leaves alone). Most addresses in a log are
        # private ones repeated on every line, and without this each
        # repeat is parsed and classified again.
        self._untouched = set()
        for k, v in list(self.subnet_dict.items()):
            try:
                real_net = IPv4Network(k)
                fake_net = IPv4Network(v)
            except ValueError:
                del self.subnet_dict[k]
                continue
            cat = self._classify_ip(str(real_net.network_address))
            pool = self.category_pools[cat]
            # Older runs clamped nets larger than the pool, so their hosts
            # spilled out of it. Never reuse such an entry.
            if fake_net.prefixlen != real_net.prefixlen or fake_net.prefixlen < pool.prefixlen \
                    or fake_net.network_address not in pool:
                del self.subnet_dict[k]
                continue
            self._index_net(real_net, fake_net)
            slot_start = (int(fake_net.network_address) - int(pool.network_address)) // 256
            slot_count = max(1, fake_net.num_addresses // 256)
            self._used_slots[cat].update(range(slot_start, slot_start + slot_count))
        # A kept fake whose subnet entry was dropped still owns its /24.
        for ip in map(IPv4Address, filter(re.compile(QUAD).fullmatch, fakes)):
            for cat, pool in self.category_pools.items():
                if ip in pool:
                    self._used_slots[cat].add((int(ip) - int(pool.network_address)) // 256)
        self._learn_networks()
        self._first_slots = {cat: set(used) for cat, used in self._used_slots.items()}

    def _sanitize_ip_map(self):
        for k, v in list(self.ip_dict.items()):
            try:
                ok = (k not in SPECIALS and
                      IPv4Address(v) in self.category_pools[self._classify_ip(k)])
            except ValueError:
                ok = False
            if not ok:
                del self.ip_dict[k]

    def _classify_ip(self, ip: str) -> str:
        """Classify an IP into a pool category."""
        try:
            parts = ip.split('.')
            a = int(parts[0])
            b = int(parts[1]) if len(parts) > 1 else 0

            if a == 169 and b == 254:
                return 'linklocal'

            if a == 10:
                return 'priv10'
            if a == 172 and 16 <= b <= 31:
                return 'priv172'
            if a == 192 and b == 168:
                return 'priv192_168'

            return 'public'
        except:
            return 'public'

    _PRIVATE_NETS = [
        IPv4Network('10.0.0.0/8'),
        IPv4Network('172.16.0.0/12'),
        IPv4Network('192.168.0.0/16'),
        IPv4Network('127.0.0.0/8'),
        IPv4Network('169.254.0.0/16'),
    ]

    def _is_private(self, ip_str):
        """Return True if IP is RFC1918 private, loopback, or link-local."""
        try:
            ip = IPv4Address(ip_str)
            return any(ip in net for net in self._PRIVATE_NETS)
        except:
            return False

    def _wants(self, ip_str):
        """The config gate: is this an address we were asked to obfuscate?"""
        if ip_str.startswith('0.') or ip_str in self._loaded:
            return False
        if self._is_private(ip_str):
            return self.config.obfuscate_private_ip
        return self.config.obfuscate_public_ip

    def _alloc_fake_subnet_from_pool(self, cat_key: str, prefixlen: int) -> IPv4Network:
        """Allocate a fake subnet from the specified pool, using a /24 slot for overlap checking."""
        pool = self.category_pools[cat_key]
        used = self._used_slots[cat_key]

        # Once a (category, prefixlen) pool is full it stays full (subnets are
        # never freed). Short-circuit so we don't rescan every slot per IP.
        if (cat_key, prefixlen) in self._exhausted_pools:
            raise RuntimeError(f"Pool {pool} exhausted for /{prefixlen}")

        step  = 2 ** (32 - prefixlen)
        start = int(pool.network_address)
        end   = int(pool.broadcast_address) + 1

        cursor = self._pool_cursor.get(cat_key, 0)
        slot_count = max(1, step // 256)
        travelled = 0
        while travelled < end - start:
            base = start + ((cursor // step) * step)
            if base >= end:
                cursor = 0
                base = start
            slot_start = (base - start) // 256
            if not any(s in used for s in range(slot_start, slot_start + slot_count)):
                used.update(range(slot_start, slot_start + slot_count))
                self._pool_cursor[cat_key] = (base - start) + step
                return IPv4Network((base, prefixlen))
            # Overlap is tracked per /24, so a taken /24 is taken for every
            # smaller net inside it: the next candidate that can be free is
            # the first one of the next /24 (the same one stepping net by
            # net reaches, after up to 256 checks of the same slot).
            skip = max(step, 256 - (base - start) % 256)
            cursor = (base - start) + skip
            travelled += skip

        self._exhausted_pools.add((cat_key, prefixlen))
        raise RuntimeError(f"Pool {pool} exhausted for /{prefixlen}")

    def _ensure_fake_subnet(self, real_net: IPv4Network):
        start, pfx = int(real_net.network_address), real_net.prefixlen
        if start in self._prefix_index.get(pfx, ()):
            return
        if not self._wants(str(real_net.network_address)):
            return
        cat = self._classify_ip(str(real_net.network_address))
        pool = self.category_pools[cat]
        # A real net larger than its pool has no faithful fake: leave it
        # unlearned and its hosts get mapped per inferred subnet.
        if pfx < pool.prefixlen:
            return
        for plen, mask in self._prefix_masks:
            around = self._prefix_index[plen].get(start & mask) if plen < pfx else None
            if around is not None:
                fake_net = IPv4Network((int(around.network_address) + (start & ~mask), pfx))
                break
        else:
            if pfx < 24 and cat in self._SMALL_POOLS and \
                    len(self._used_slots[cat]) + (1 << 24 - pfx) > pool.num_addresses >> 9:
                return
            fake_net = self._alloc_fake_subnet_from_pool(cat, pfx)
        self._index_net(real_net, fake_net)
        self.subnet_dict[str(real_net)] = str(fake_net)

    # These hold less than what they stand for. A list of blocked countries
    # must not use them up: wide networks get half of them.
    _SMALL_POOLS = ('public', 'priv10')

    def _learn_networks(self):
        """The networks all texts name, before the first address is replaced:
        a wide one first, so that a network inside it stays inside. What does
        not fit into half of the pool is left out, the widest first."""
        named = (c.split('/') for c in self._seen if '/' in c)
        nets = [ip_network(c, strict=False)
                for c in self._discover_cidrs('', (), ((ip, int(pfx)) for ip, pfx in named))]
        room = {cat: self.category_pools[cat].num_addresses >> 1 for cat in self._SMALL_POOLS}
        chosen = []
        for net in sorted(dict.fromkeys(nets), key=lambda n: n.prefixlen, reverse=True):
            cat = self._classify_ip(str(net.network_address))
            if cat in room:
                room[cat] -= net.num_addresses
            if room.get(cat, 0) >= 0:
                chosen.append(str(net))
        self._learn_cidrs(sorted(chosen, key=lambda c: int(c.rsplit('/', 1)[1])))

    def learn_named(self):
        """The networks of the addresses the texts name, before the first is
        replaced, too: the same whichever text comes first, whatever --jobs is."""
        self._learn_cidrs(self._discover_cidrs('', (), (
            (ip, self._inferred_prefix(ip)) for ip in self.named()
            if '/' not in ip and self._map_in_subnets(ip) is None)))

    def _discover_cidrs(self, text, starts, extra=()):
        """'ip/pfx' of the subnets text writes, then of extra (ip, pfx)."""
        starts = [p for p in starts if '/' in text[p + 7:p + 16]]
        seen = set()
        pairs = chain(((m.group('ip'), int(m.group('pfx')))
                       for m in iter_at(CIDR_SUBNET_RE, text, starts)), extra)
        for ip, pfx in pairs:
            key = f"{ip}/{pfx}"
            if key in seen or pfx in (0, 32) or pfx > 32:
                continue
            ip_obj = IPv4Address(ip)
            if ip_obj.is_loopback or ip_obj.is_multicast or ip in SPECIALS:
                continue
            if self._wants(ip):
                seen.add(key)
                yield key

    def _learn_cidrs(self, cidrs):
        for cidr in cidrs:
            try:
                self._ensure_fake_subnet(ip_network(cidr, strict=False))
            except (ValueError, RuntimeError):
                pass

    def _index_net(self, real_net, fake_net):
        if real_net.prefixlen not in self._prefix_index:
            self._prefix_index[real_net.prefixlen] = {}
            self._prefix_masks = [
                (plen, (~0 << (32 - plen)) & 0xFFFFFFFF)
                for plen in sorted(self._prefix_index, reverse=True)
            ]
        self._prefix_index[real_net.prefixlen][int(real_net.network_address)] = fake_net

    def _map_in_subnets(self, ip_str):
        """Map an IP to its fake equivalent by offset within its known subnet.

        Most-specific-first via a prefix index: for each distinct prefix length
        we mask the IP and do a dict lookup, so this is O(#prefix lengths) per
        IP rather than O(#subnets).
        """
        try:
            ip_int = int(IPv4Address(ip_str))
        except Exception:
            return None

        for plen, mask in self._prefix_masks:
            net_int = ip_int & mask
            fake_net = self._prefix_index[plen].get(net_int)
            if fake_net is not None:
                off = ip_int - net_int
                return str(IPv4Address(int(fake_net.network_address) + off))
        return None

    def _inferred_prefix(self, ip_str):
        return max(self.config.default_infer_prefixlen, self.category_pools[self._classify_ip(ip_str)].prefixlen)

    def _scrub_token(self, ip_str, pfx_str):
        suffix = f"/{pfx_str}" if pfx_str else ""
        cached = self.ip_dict.get(ip_str)
        if cached is not None:
            return cached + suffix
        if ip_str in self._untouched:
            return ip_str + suffix
        try:
            ip_obj = IPv4Address(ip_str)
        except ValueError:
            return ip_str + suffix
        if (ip_obj.is_loopback or ip_obj.is_multicast or ip_str in SPECIALS
                or not self._wants(ip_str)):
            self._untouched.add(ip_str)
            return ip_str + suffix

        fake = self._map_in_subnets(ip_str)
        if fake is None:
            self._learn_cidrs([f"{ip_str}/{self._inferred_prefix(ip_str)}"])
            fake = self._map_in_subnets(ip_str)
        if fake is None or fake in (self._taken or ()):
            fake = self._fallback_fake(ip_str, self.category_pools[self._classify_ip(ip_str)])
        self.ip_dict[ip_str] = fake
        if self._taken is not None:
            self._taken.add(fake)
        return fake + suffix

    def _fallback_fake(self, ip_str, pool):
        # No free /24 is left in the pool, so fakes have to share slots. Probe
        # from a hashed slot to an address no other real IP was given, outside
        # the networks the texts name unless those (or an old mapping) fill
        # half of the pool.
        import hashlib
        if self._taken is None:
            self._taken = set(self.ip_dict.values())
            self._shared = {}
            for cat, p in self.category_pools.items():
                slots, first = range(p.num_addresses // 256), self._first_slots[cat]
                self._shared[cat] = slots if 2 * len(first) > len(slots) else sorted(set(slots) - first)
        net_part, host = ip_str.rsplit('.', 1)
        h = int(hashlib.md5(net_part.encode()).hexdigest()[:8], 16)
        pool_start = int(pool.network_address)
        slots = self._shared[self._classify_ip(ip_str)]
        for i in range(256 * len(slots)):
            slot = slots[(h + (int(host) + i) // 256) % len(slots)]
            fake = str(IPv4Address(pool_start + slot * 256 + (int(host) + i) % 256))
            if fake not in self._taken:
                break
        return fake         # one that two share when none is left

    @staticmethod
    def _iter_matches(text, starts, known=lambda ip: False):
        """CIDR_RE matches that are addresses, not versions. Shared by scrub
        and discover so both make identical decisions."""
        for m in iter_at(CIDR_RE, text, starts):
            if not is_version(text, m.start(), known):
                yield m

    @staticmethod
    def addresses(text):
        """The addresses in text, and address/prefix where it has one, without
        what may be a version: a dict, in the order discover() has them. What
        only the other texts can tell stays as it is written, for named():
        203-0-113-7, and the hex digits of a row that shows no byte order."""
        starts = _quad_starts(text)
        nets, fields = IPScrubber._proc_fields(text, None)
        shown = not fields or _shown_orders(text)
        found = dict.fromkeys(f"{ip}/{pfx}" for ip, pfx in nets if shown)
        for start, end, ip, swap, _upper in fields:
            found[ip if shown or not swap or FAKE_RE.fullmatch(ip) else text[start:end]] = None
        for _start, _end, ip, _back in IPScrubber._spelled(text, starts):
            found[ip] = None
        for m in IPScrubber._iter_matches(text, starts):
            ip, ip2, port, pfx = m.group('ip', 'ip2', 'port', 'pfx')
            found[ip or port] = None
            if ip2:
                found[ip2] = None
            if pfx:
                found[f"{ip2 or ip}/{pfx}"] = None
        found.pop(None, None)
        return found

    @staticmethod
    def _spelled(text, starts, known=None):
        """(start, end, address, backwards) of what is written in another way
        than a.b.c.d. known: whether an address of a network, given as its
        three octets, was seen. Without it one with dashes keeps them."""
        found = []
        for rx in _DASH_HINTS:
            for m in iter_at(_DASHED_RE, text, _in_front(rx, text)):
                dashed = m.group().replace('_', '-')
                ip = _undashed(dashed, known) if known else (dashed, False)
                if ip:
                    found.append((*m.span(), *ip))
        known = known or (lambda net: False)
        for m in iter_at(_ESCAPED_RE, text, _in_front(_ESCAPED_HINT, text)):
            octets = m.group().split(m.group(1))
            if len(octets) == 3:
                if not (known('.'.join(octets)) or octets[0] == '10' or int(octets[0]) > 19):
                    continue
                octets.append('0')
            if not is_version(text, m.start()):
                found.append((*m.span(), '.'.join(octets), False))
        if 'in-addr' in text or 'IN-ADDR' in text:
            for m in iter_at(REV_RE, text, starts):
                rev = m.group('rev').split('.')
                found.append((*m.span(), '.'.join(rev[::-1] + ['0'] * (4 - len(rev))), True))
        end = 0
        starts = [p for p in starts if text[p - 1:p] not in _INSIDE or text[p - 3:p] == 'db.']
        for m in iter_at(_NET_RE, text, starts):
            net = m.group()
            back = '.'.join(net.split('.')[::-1])
            if m.start() >= end:        # once: a line can hold a whole report
                [(start, end)] = line_spans(text, [m.start()])
                acl = _ACL_RE.match(text, start, end)
            if is_version(text, m.start()):
                continue
            if m.group(1) or known(net) or acl and m.start() in range(*acl.span(acl.lastindex)):
                found.append((*m.span(), net + '.0', False))
            elif known(back):
                found.append((*m.span(), back + '.0', True))
        for line in chain.from_iterable(giter(rx, text) for rx in _ALLOW_RES):
            found += [(*m.span(), m.group() + '.0', False)
                      for m in _ALLOWED_RE.finditer(text, *line.span(line.lastindex))]
        return sorted(dict((f[:2], f) for f in found).values())

    def see(self):
        """More addresses were seen (config.seen_addresses has grown)."""
        self._named = None      # what named() returns
        self._nets = ()         # their first three octets
        self._near = ()         # and those of the addresses in the mapping

    def named(self):
        """What addresses() found in all the texts, as addresses."""
        if self._named is None:
            big = getattr(self.config, 'proc_net_byte_order', None) == 'big'
            seen = []
            for ip in self._seen:
                if '.' not in ip and '-' not in ip:
                    b = bytes.fromhex(ip)
                    ip = str(IPv4Address(b if big else b[::-1]))
                seen.append(ip)
            self._nets = {ip.rsplit('.', 1)[0] for ip in seen if '-' not in ip}
            self._near = self._nets.union(ip.rsplit('.', 1)[0] for ip in self.ip_dict)
            seen = (_undashed(ip, self._nets.__contains__) if '-' in ip else (ip,) for ip in seen)
            self._named = dict.fromkeys(ip[0] for ip in seen if ip)
        return self._named

    def _known_net(self, net):
        self.named()
        return net in self._nets

    def knows(self, ip):
        return ip in self.ip_dict or ip in self.named()

    def near(self, ip):
        """Whether the run knows ip or another address of its network."""
        return self.knows(ip) or ip.rpartition('.')[0] in self._near

    def inside(self, ip):
        """The fake of an address that stands inside another value, or None
        when the run knows neither it nor its network, or leaves it."""
        if self.knows(ip):
            fake = self._scrub_token(ip, None)
            return fake if fake != ip else None
        # it goes into no mapping: "Firmware 9.12.1.2" would be an address then
        return self._map_in_subnets(ip) if self.near(ip) and self._wants(ip) else None

    def _replace_match(self, m):
        if m.group('port'):
            return self._scrub_token(m.group('port'), None)
        if not m.group('ip'):
            ip = m.group()
            return self._scrub_token(ip, None) if self.knows(ip) else ip
        if not m.group('ip2'):
            return self._scrub_token(m.group('ip'), m.group('pfx'))
        return (self._scrub_token(m.group('ip'), None) + '-' +
                self._scrub_token(m.group('ip2'), m.group('pfx')))

    @staticmethod
    def _proc_fields(text, config):
        """The IPv4 addresses of the /proc/net rows in text: ([(network,
        prefixlen)] of the route table, [(start, end, address, swapped,
        upper case)] of every field, in text order). Shared by scrub and
        discover so both make identical decisions."""
        spans = proc_spans(text, _PROC_V4_HINTS)
        socks = proc_rows(PROC_SOCK_RE, text, spans)
        routes = proc_rows(PROC_ROUTE_RE, text, spans)
        more = [(proc_rows(rx, text, spans), machine, upper)
                for rx, machine, upper in _PROC_V4_MORE]
        refids = _chrony_refids(text, spans)
        pxe = list(giter(_PXE_RE, text))
        if not socks and not routes and not refids and not pxe and not any(
                rows for rows, _m, _u in more):
            return (), ()
        little = proc_net_little(text, config)
        # before the order is known either is one, and no other row looks like it
        mapped = _MAPPED[little] if config else tuple(_MAPPED.values())
        nets, fields = [], []

        def addr(tok, swap):
            b = bytes.fromhex(tok)
            return str(IPv4Address(swap_words(b) if swap else b))

        def add(start, tok, machine, upper):
            if tok != '00000000':
                swap = machine and little
                fields.append((start, start + 8, addr(tok, swap), swap, upper))

        for m in socks:
            for g in (1, 2):
                start, tok = m.start(g), m.group(g)
                if len(tok) == 32:
                    # ::ffff:a.b.c.d follows the IPv4 policy and mapping
                    if not tok.startswith(mapped):
                        continue
                    start, tok = start + 24, tok[24:]
                add(start, tok, True, True)
        for m in routes:
            # Destination and Mask are the network `ip route` writes as
            # a.b.c.d/nn, learned first so its fake is the same; the Mask
            # itself is never touched.
            try:
                pfx = IPv4Network('0.0.0.0/' + addr(m.group(3), little)).prefixlen
                nets.append((addr(m.group(1), little), pfx))
            except ValueError:
                pass
            for g in (1, 2):
                add(m.start(g), m.group(g), True, True)
        for rows, machine, upper in more:
            for m in rows:
                for g in range(1, m.re.groups + 1):
                    if m.group(g) is not None:
                        add(m.start(g), m.group(g), machine, upper)
        for m in refids:
            add(m.start(1), m.group(1), False, True)
        fields += [(*m.span(1), addr(m.group(1).ljust(8, '0'), False), False, True) for m in pxe]
        fields.sort()
        return nets, fields

    def _replace_proc(self, text, fields):
        """Each field's fake, in the field's width, case and byte order.
        Same length, so line spans found before stay valid."""
        edits = []
        for start, end, ip, swap, upper in fields:
            fake = self._scrub_token(ip, None)
            if fake != ip:
                b = IPv4Address(fake).packed
                h = (swap_words(b) if swap else b).hex()[:end - start]
                edits.append((start, end, h.upper() if upper else h))
        return _edited(text, edits)

    def scrub_text(self, text):
        """Two-pass scrub: learn subnets, then replace IPs subnet-aware."""
        starts = _quad_starts(text)
        nets, fields = self._proc_fields(text, self.config)
        spelled = self._spelled(text, starts, self._known_net)
        if not starts and not fields and not spelled:
            return text, self.ip_dict, self.subnet_dict, self.state
        self._learn_cidrs(self._discover_cidrs(text, starts, nets))
        if fields:
            text = self._replace_proc(text, fields)
        if spelled:
            edits = []
            for start, end, ip, back in spelled:
                sep = re.split(r'\d+', text[start:end])[1]
                fake = self._scrub_token(ip, None).split('.')[:text.count(sep, start, end) + 1]
                edits.append((start, end, sep.join(fake[::-1] if back else fake)))
            text = _edited(text, edits)
            starts = _quad_starts(text)
        text = _edited(text, [(m.start(), m.end(), self._replace_match(m))
                              for m in self._iter_matches(text, starts, self.knows)])
        return text, self.ip_dict, self.subnet_dict, self.state

    def discover(self, text):
        """Read-only discovery half of learn(): returns (cidrs, tokens).

        cidrs are 'ip/pfx' strings and tokens are (ip, pfx) pairs, each in
        first-seen order and deduplicated. Filtering is shared with
        scrub_text; nothing touches allocation state, so this can run in
        parallel workers and be replayed in the parent."""
        starts = _quad_starts(text)
        nets, fields = self._proc_fields(text, self.config)
        spelled = self._spelled(text, starts, self._known_net)
        if not starts and not fields and not spelled:
            return [], []
        cidrs = list(self._discover_cidrs(text, starts, nets))
        tokens = []
        seen = set()

        def add(tok):
            if tok not in seen:
                seen.add(tok)
                tokens.append(tok)

        # in the order scrub_text allocates: the hex fields before the rest
        for _start, _end, ip, _swap, _upper in fields:
            add((ip, None))
        for _start, _end, ip, _back in spelled:
            add((ip, None))
        for m in self._iter_matches(text, starts, self.knows):
            if m.group('ip2'):
                add((m.group('ip'), None))
                add((m.group('ip2'), m.group('pfx')))
            elif m.group('ip') or m.group('port'):
                add((m.group('ip') or m.group('port'), m.group('pfx')))
            elif m.group() in self.named():
                add((m.group(), None))
        return cidrs, tokens

    def replay(self, cidrs, tokens):
        """Allocation half of learn(): apply one file's discover() output.

        Repeated (ip, pfx) pairs are pure cache hits in _scrub_token, so the
        dedup in discover() does not change the resulting maps."""
        self._learn_cidrs(cidrs)
        for ip, pfx in tokens:
            self._scrub_token(ip, pfx)

    def learn(self, text):
        """Discover IPs/subnets and allocate fakes without rebuilding the string.
        Same per-match filters and allocation decisions as scrub_text, so the
        maps it builds are identical — but with no output-string cost."""
        cidrs, tokens = self.discover(text)
        self.replay(cidrs, tokens)

    @property
    def mapping(self):
        return self.ip_dict

    @property
    def state(self):
        return {f'pool_cursor_{k}': v for k, v in self._pool_cursor.items()}

    def scrub(self, text):
        new_text, _, _, _ = self.scrub_text(text)
        return new_text
