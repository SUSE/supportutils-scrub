# ipv6_scrubber.py


import re
import ipaddress
from typing import Dict, Match, Optional
from supportutils_scrub.det import dhash
from supportutils_scrub.fastsub import _edited, giter, gsub, hint_spans, sub_spans
from supportutils_scrub.ip_scrubber import (
    BEHIND_WORD, PROC_SOCK_RE, QUAD, _NOT_A_LOG_LINE, proc_net_little, proc_rows, proc_spans, swap_words)
from supportutils_scrub.scrubber import AFTER_ESCAPE, AFTER_LABEL, FAKE_RE, Scrubber

# two dots in a row are none of the address: strongSwan writes here...there
CANDIDATE_V6 = re.compile(
    r"(?:(?<![A-Za-z0-9:_%])(?<!:\.)(?!(?<=#)0[0-3][0-7])|" + "|".join((AFTER_LABEL, AFTER_ESCAPE, BEHIND_WORD)) + ")"
    r"([0-9A-Fa-f:]+(?:\.[0-9A-Fa-f:]+)*(?:(?<=[0-9A-Fa-f])|(?<=::)))(?:/(\d{1,3}))?(?![A-Za-z0-9_])")
# netstat, tcpdump, rpcinfo and DB2 write the port right behind the address
_PORT_RE = re.compile(r'(?:[:.]\d{1,5}|\.\d{1,3}\.\d{1,3}|\.\d{1,5}\.\d{12})$')
_SOCKET_ROWS = ('tcp', 'udp', 'raw', 'ESTAB', 'LISTEN', 'UNCONN', 'TIME-WAIT')    # netstat, ss
# CANDIDATE_V6 matches every number and timestamp, and the replacement
# callback hands all of those back unchanged: it only acts on a token that
# holds '::' beside a digit (not zypp::media) or at least six colons. Either
# one shows up as one of these
# (the second: four colons with nothing but hex digits and dots between).
_V6_HINTS = (re.compile(r'::(?:[0-9A-Fa-f]|(?<=[0-9A-Fa-f]::))'),
             re.compile(r':[0-9A-Fa-f.]*:[0-9A-Fa-f.]*:[0-9A-Fa-f.]*:'))
_AF_INET6_RE = re.compile(r'(\[AF_INET6\])([0-9A-Fa-f:]+):(\d{1,5})\b')
# The name of an address or a zone in reverse DNS, a digit per label. Up to
# 2001:db8::/32 the zones are those every name server answers for itself.
_REVERSE_RE = re.compile(
    r'(?:(?<![0-9A-Za-z-])|' + AFTER_ESCAPE + r')(?!8\.b\.d\.0\.1\.0\.0\.2\.ip6)'
    r'((?:[0-9a-f]\.){8,32})(ip6\.(?:arpa|int))(?![\w-])', re.I)

UNSPECIFIED = ipaddress.IPv6Network("::/128")
LOOPBACK    = ipaddress.IPv6Network("::1/128")
MULTICAST   = ipaddress.IPv6Network("ff00::/8")
LINK_LOCAL  = ipaddress.IPv6Network("fe80::/10")
ULA         = ipaddress.IPv6Network("fc00::/7")
# global unicast, Teredo, 6to4 and SOLICITED, as rules and gai.conf name them
WELL_KNOWN  = {ipaddress.IPv6Address(a) for a in ("2000::", "2001::", "2002::", "ff02::1:ff00:0")}
# the group of every address that ends in the same three octets
SOLICITED   = ipaddress.IPv6Network("ff02::1:ff00:0/104")

# Fakes come from documentation space only (RFC 9637, up to version 1.14.1
# also RFC 3849), never from ranges that real data keeps unscrubbed (ULA,
# link-local).
FAKE_POOL = ipaddress.IPv6Network("3fff::/20")
GLOBAL_UNICAST = ipaddress.IPv6Network("2000::/3")
# ::ffff:0:a.b.c.d and the prefix of NAT64 beside the usual ones
_MAY_HOLD_IPV4 = (GLOBAL_UNICAST, LINK_LOCAL, ULA, ipaddress.IPv6Network("::/64"), ipaddress.IPv6Network("64:ff9b::/32"))

# The /proc/net tables that print an address with %pi6: 32 lowercase hex
# digits in network order, on every architecture (net/ipv6/ip6_fib.c,
# addrconf.c, mcast.c, anycast.c). tcp6 and the other socket tables are
# PROC_SOCK_RE, shared with the IPv4 scrubber.
# ipv6_route: "%pi6 %02x %pi6 %02x %pi6 %08x %08x %08x %08x %8s"
_PROC_V6_ROUTE_RE = re.compile(
    r'^([0-9a-f]{32}) [0-9a-f]{2} ([0-9a-f]{32}) [0-9a-f]{2} ([0-9a-f]{32})'
    r' [0-9a-f]{8} [0-9a-f]{8} [0-9a-f]{8} [0-9a-f]{8} ', re.M)
# if_inet6: "%pi6 %02x %02x %02x %02x %8s" (ifindex, prefix length, scope, flags)
_PROC_IF_INET6_RE = re.compile(
    r'^([0-9a-f]{32}) [0-9a-f]{2,8} [0-9a-f]{2} [0-9a-f]{2} [0-9a-f]{2} +\S+[ \r]*$', re.M)
# igmp6: "%-4d %-15s %pi6 %5d %08X %ld", anycast6: "%-4d %-15s %pi6 %5d"
_PROC_MCAST6_RE = re.compile(
    r'^\d+ +\S+ +([0-9a-f]{32}) +\d+(?: [0-9A-F]{8} -?\d+)?[ \r]*$', re.M)
# mcfilter6: "%3d %6.6s %pi6 %pi6 %6lu %6lu", group and source: only the
# source is a host
_PROC_MCFILTER6_RE = re.compile(
    r'^ *\d+ +\S+ [0-9a-f]{32} ([0-9a-f]{32}) +\d+ +\d+[ \r]*$', re.M)
# Every row above starts a line; one hint for all of them, starting with
# that newline so `re` jumps from line to line (proc_rows tries the first
# line on its own), past a log line in one step. 0.16 s over 200 MB of
# syslog, 0.37 s before the date step.
_PROC_V6_HINTS = (re.compile(
    r'\n' + _NOT_A_LOG_LINE + r'(?: *\d+(?:: [0-9A-F]{32}'   # tcp6, udp6, ...
    r'| +\S+ +[0-9a-f]{32} )'                                # igmp6, anycast6, mcfilter6
    r'|[0-9a-f]{32} )'),)                                     # ipv6_route, if_inet6

# the lower half of an address made from a MAC that is not one of ours, also
# as /proc/net writes a link-local address
_EUI64_RE = re.compile(
    r'(?i)(?<=:)(?!0?21a:2bff)[0-9a-f]{1,4}:[0-9a-f]{0,2}ff:fe[0-9a-f]{2}:[0-9a-f]{1,4}(?![0-9a-f:])'
    r'|(?<![0-9a-z])fe80000000000000(?!021a2b)[0-9a-f]{6}fffe[0-9a-f]{6}(?![0-9a-z])')

_QUAD_RE = re.compile(QUAD)


def _mac_in(ip):
    """The MAC the lower half of ip was made from (EUI-64), or None."""
    b = ip.packed
    if b[11:13] == b'\xff\xfe':
        return ':'.join('%02x' % o for o in (b[8] ^ 2, b[9], b[10], b[13], b[14], b[15]))


def macs_behind(text):
    """The MACs that addresses in text were made from."""
    for m in giter(_EUI64_RE, text):
        half = m.group()
        yield _mac_in(ipaddress.IPv6Address('::' + half if ':' in half else int(half, 16)))


def _shows_its_mac(real, fake):
    """A mapping of version 1.14.1 or older copied the lower half."""
    mac = _mac_in(ipaddress.IPv6Address(real))
    return mac is not None and mac == _mac_in(ipaddress.IPv6Address(fake))


def ipv4_forms(ip):
    """What the lower half of ip would be as an IPv4 address: 198.51.100.23 of
    ...:198:51:100:23 (its digits are decimal ones, else ''), and of ...:c633:6417."""
    b = ip.packed
    decimal = '.'.join('%x' % (b[i] << 8 | b[i + 1]) for i in (8, 10, 12, 14))
    return decimal if _QUAD_RE.fullmatch(decimal) else '', '%d.%d.%d.%d' % tuple(b[12:])


def ipv4_in(ip, knows, near):
    """ipv4_forms(ip), each '' unless the run knows it, or another address of its
    network. A WWN or a version is no address, and fd00::100:5 may be any host."""
    decimal, in_hex = ipv4_forms(ip) if any(ip in net for net in _MAY_HOLD_IPV4) else ('', '')
    host = ip in LINK_LOCAL or ip in ULA or int(ip) >> 32 == 0
    return decimal if near(decimal) else '', in_hex if (knows if host else near)(in_hex) else ''


def _address(token):
    try:
        return ipaddress.IPv6Address(token)
    except ValueError:
        return None


def fakes_in(text):
    """The fakes in an output, and the MACs that stand in them."""
    for token in re.findall(r'\b(?:3fff:[0-9a-f:]+|fe80::\w+:\w+:\w+\b(?!:)|[0-9a-f:]{2,30}21a:2bff:fe\w+:\w+)', text):
        ip = _address(token)
        yield token
        yield ip and _mac_in(ip) or token
    for token in re.findall(r'\bfe80::[0-9a-f:]+\b', text):
        ip = _address(token)
        if ip and any(map(FAKE_RE.fullmatch, ipv4_forms(ip))):
            yield token


def _in_socket_row(m):
    return m.string.startswith(_SOCKET_ROWS, m.string.rfind('\n', 0, m.start()) + 1)


def _split_port(m):
    """(address, port with its separator) of a CANDIDATE_V6 match; an address
    alone has no port, and what is no address is None."""
    token, text = m.group(1), m.string
    whole = _address(token)
    port = _PORT_RE.search(token)
    cut = _address(token[:port.start()]) if port else None
    # 2001:db8::9:22 reads as an address too: one with a port in the lists of
    # sockets, a path of iSCSI and a line of Samba; also where the address
    # would be none a link has, or hold a MAC in the wrong place
    if cut and (whole is None or _mac_in(cut) or _in_socket_row(m)
                or text.startswith('-iscsi', m.end()) or text.endswith('[ipv6:', 0, m.start())
                or whole in LINK_LOCAL and int(whole) >> 64 & (1 << 54) - 1):
        return cut, port.group()
    return whole, ''


class IPv6Scrubber(Scrubber):
    name = 'ipv6'

    def __init__(self, config: Dict, mappings: Optional[Dict] = None, deterministic: bool = False,
                 mac=None, ip=None) -> None:
        self.config = config or {}
        self.deterministic = deterministic
        self.mac = mac
        self.ip = ip

        self.ipv6_map: Dict[str, str] = {
            real: fake for real, fake in (mappings or {}).get('ipv6', {}).items()
            if not (mac and mac.config.obfuscate_mac and _shows_its_mac(real, fake))}
        self.see()
        # Every fake we have emitted. The second sub pass (CANDIDATE_V6) sees
        # the AF_INET6 pass's own "fake:port" output; without this set it
        # would re-scrub our fakes into second-generation fakes and pollute
        # the mapping with fake->fake entries.
        taken = getattr(config, 'taken', ())        # by an output scrubbed again
        self._fakes = {*self.ipv6_map.values(), *taken}
        self._subnet_map: Dict[ipaddress.IPv6Network, ipaddress.IPv6Network] = {}
        for k, v in ((mappings or {}).get('ipv6_subnet', {}) or {}).items():
            try:
                self._subnet_map[ipaddress.IPv6Network(k)] = ipaddress.IPv6Network(v)
            except Exception:
                pass
        self._fake_nets = set(self._subnet_map.values())
        self._fake_nets.update(ipaddress.IPv6Network((int(ip) >> 80 << 80, 48))
                               for ip in map(_address, taken) if ip)
        self._lengths = sorted({48} | {n.prefixlen for n in self._subnet_map}, reverse=True)

        state = (mappings or {}).get('state', {})
        self._pool_cursor: int = int(state.get('ipv6_pool_cursor', 0))

    def _should_obfuscate(self) -> bool:
        return self.config.obfuscate_ipv6

    def _shows_ipv4(self, real, fake):
        known = {v4 for v4 in ipv4_in(ipaddress.IPv6Address(real), self.ip.knows, self.ip.near) if v4 and self.ip._wants(v4)}
        return bool(known) and not known.isdisjoint(ipv4_forms(ipaddress.IPv6Address(fake)))

    def see(self):
        """More IPv4 addresses were seen: a fake that shows one was made before,
        in a stream or by version 1.17 or older."""
        if self.ip:
            for real in [real for real, fake in self.ipv6_map.items() if self._shows_ipv4(real, fake)]:
                del self.ipv6_map[real]

    def _keeps_prefix(self, ip):
        if ip in LINK_LOCAL or ip in ULA:
            return not getattr(self.config, 'obfuscate_private_ip', True)
        return ip not in GLOBAL_UNICAST

    def _other_half(self, ip):
        """The lower half of the fake where the real one tells who it is: it
        holds a MAC or an IPv4 address of the run, or stands behind the prefix
        every link has. fe80::1 is any router."""
        if ip in SOLICITED:
            # as MACScrubber does with the group's MAC
            return ip.packed[8:13] + bytes.fromhex(dhash('%02x:%02x:%02x' % tuple(ip.packed[13:]), 3))
        if ip in MULTICAST:
            return None
        mac = _mac_in(ip)
        fake = self.mac._fake_for(mac) if mac and self.mac and self.config.obfuscate_mac else None
        if fake:
            b = bytes.fromhex(fake.replace(':', ''))
            return bytes([b[0] ^ 2]) + b[1:3] + b'\xff\xfe' + b[3:]
        if self.ip:
            decimal, in_hex = ipv4_in(ip, self.ip.knows, self.ip.near)
            fake = self.ip.inside(decimal)
            if fake:
                return bytes.fromhex(''.join(octet.zfill(4) for octet in fake.split('.')))
            fake = self.ip.inside(in_hex)
            if fake:
                return ip.packed[8:12] + ipaddress.IPv4Address(fake).packed
        if ip in LINK_LOCAL and int(ip) & 0xffffffffffffffff > 0xffff:
            return bytes(2) + bytes.fromhex(dhash(str(ip), 6))
        return None

    def _skip_scope(self, ip: ipaddress.IPv6Address) -> bool:
        if ip in UNSPECIFIED or ip in LOOPBACK or ip in WELL_KNOWN or ip in FAKE_POOL:
            return True
        return self._keeps_prefix(ip) and self._other_half(ip) is None

    def _new_fake_net(self, real):
        """A /48 of the pool. With --jobs it is a hash of the real one, so
        workers agree without talking to each other; there are 2**28."""
        start = int(FAKE_POOL.network_address)
        if self.deterministic:
            return ipaddress.IPv6Network((start + (int(dhash(str(real), 8), 16) % (1 << 28) << 80), 48))
        while True:
            slot = (self._pool_cursor >> 80) % (1 << 28)
            self._pool_cursor = slot + 1 << 80
            fake = ipaddress.IPv6Network((start + (slot << 80), 48))
            if fake not in self._fake_nets:
                return fake

    def _in_fake_net(self, ip):
        """ip in the fake of its network: one an older mapping holds, else
        its /48, the site. All below that stays as it is, so an address stays
        in its subnet whichever of them was seen first."""
        for length in self._lengths:
            real = ipaddress.IPv6Network((int(ip) >> 128 - length << 128 - length, length))
            if real in self._subnet_map:
                break
        else:
            real = ipaddress.IPv6Network((int(ip) >> 80 << 80, 48))
            self._subnet_map[real] = self._new_fake_net(real)
            self._fake_nets.add(self._subnet_map[real])
        offset = int(ip) - int(real.network_address)
        return ipaddress.IPv6Address(int(self._subnet_map[real].network_address) + offset).packed

    def _fake_for(self, ip):
        """Return (and cache) the fake address for a validated real IPv6."""
        fake = self.ipv6_map.get(str(ip))
        if fake:
            return fake
        half = self._other_half(ip)
        b = ip.packed if self._keeps_prefix(ip) else self._in_fake_net(ip)
        if half and b[8:] == ip.packed[8:]:
            b = b[:8] + half
        fake = str(ipaddress.IPv6Address(b))
        if '.' in fake:         # so writes Python 3.13 what was ::ffff:c633:6417
            fake = '::ffff:%x:%x' % (b[12] << 8 | b[13], b[14] << 8 | b[15])
        self.ipv6_map[str(ip)] = fake
        self._fakes.add(fake)
        return fake

    def _cut_by_netstat(self, m):
        """2001:db8:77:1234:20:443 in a row of netstat: an address cut to make
        room for its port."""
        token = m.group(1)
        if token.count(':') < 4 or not _in_socket_row(m):
            return None
        head, _, port = token.rpartition(':')
        ip = _address(head + '::')
        if ip is None or self._skip_scope(ip):
            return None
        fake = ipaddress.IPv6Address(self._fake_for(ip)).exploded.split(':')
        return ':'.join(['%x' % int(g, 16) for g in fake[:head.count(':') + 1]] + [port])

    def _scrub_proc(self, text):
        """The addresses of the /proc/net rows in text, each given the fake
        its colon form gets, in the field's width, case and byte order."""
        spans = proc_spans(text, _PROC_V6_HINTS, 32)
        fields = []         # (start, machine byte order)
        for m in proc_rows(PROC_SOCK_RE, text, spans):
            fields.extend((m.start(g), True) for g in (1, 2) if len(m.group(g)) == 32)
        for m in proc_rows(_PROC_V6_ROUTE_RE, text, spans):
            fields += [(m.start(g), False) for g in (1, 2, 3)]
        for rx in (_PROC_IF_INET6_RE, _PROC_MCAST6_RE, _PROC_MCFILTER6_RE):
            fields.extend((m.start(1), False) for m in proc_rows(rx, text, spans))
        little = None
        edits = []
        for start, machine in sorted(fields):
            tok = text[start:start + 32]
            if tok == '0' * 32:
                continue
            swap = False
            if machine:
                if little is None:
                    little = proc_net_little(text, self.config)
                swap = little
            b = bytes.fromhex(tok)
            ip = ipaddress.IPv6Address(swap_words(b) if swap else b)
            # ::ffff:a.b.c.d is the IPv4 scrubber's, which came before
            if self._skip_scope(ip) or str(ip) in self._fakes:
                continue
            b = ipaddress.IPv6Address(self._fake_for(ip)).packed
            new = (swap_words(b) if swap else b).hex()
            edits.append((start, start + 32, new.upper() if machine else new))
        return _edited(text, edits)

    def scrub_text(self, text: str):
        """Scrub all IPv6 addresses in text. Returns (new_text, ipv6_map, ipv6_subnet_map, state)."""
        if not self._should_obfuscate() or not text:
            return text, dict(self.ipv6_map), self.subnet_map, self.state
        text = self._scrub_proc(text)

        def repl(m: Match) -> str:
            token, pfx = m.group(1), m.group(2)
            # Cheap reject before the costly parse: addresses of IPv4 and
            # times match as well. An IPv6 address has '::' or seven colons,
            # six in front of an embedded IPv4 address, one more with a port.
            if '::' not in token and not 6 <= token.count(':') <= 8:
                return self._cut_by_netstat(m) or m.group(0)
            ip, port = _split_port(m)
            if ip is None:
                return self._cut_by_netstat(m) or m.group(0)
            # what the AF_INET6 pass wrote is not scrubbed again: its port
            # would merge into the address
            if self._skip_scope(ip) or str(ip) in self._fakes or _PORT_RE.sub('', token) in self._fakes:
                return m.group(0)
            return self._fake_for(ip) + port + (f"/{pfx}" if pfx else '')

        def repl_af_inet6(m: Match) -> str:
            prefix, addr, port = m.group(1), m.group(2), m.group(3)
            try:
                ip = ipaddress.IPv6Address(addr)
            except Exception:
                return m.group(0)
            if self._skip_scope(ip):
                return m.group(0)
            return f"{prefix}{self._fake_for(ip)}:{port}"

        def repl_reverse(m):
            digits = m.group(1)[::2]
            ip = ipaddress.IPv6Address(int(digits[::-1].ljust(32, '0'), 16))
            if self._skip_scope(ip):
                return m.group(0)
            fake = ipaddress.IPv6Address(self._fake_for(ip)).packed.hex()
            fake = '.'.join(fake[:len(digits)][::-1]) + '.'
            return (fake.upper() if digits == digits.upper() else fake) + m.group(2)

        new_text = gsub(_REVERSE_RE, repl_reverse, gsub(_AF_INET6_RE, repl_af_inet6, text))
        spans = hint_spans(new_text, _V6_HINTS)
        if spans is None:
            spans = [(0, len(new_text))]
        new_text = sub_spans(CANDIDATE_V6, repl, new_text, spans)
        return new_text, dict(self.ipv6_map), self.subnet_map, self.state

    @property
    def mapping(self):
        return dict(self.ipv6_map)

    @property
    def subnet_map(self):
        return {str(k): str(v) for k, v in self._subnet_map.items()}

    @property
    def state(self):
        return {'ipv6_pool_cursor': self._pool_cursor}

    def scrub(self, text):
        new_text, _, _, _ = self.scrub_text(text)
        return new_text
