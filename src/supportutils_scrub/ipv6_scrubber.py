# ipv6_scrubber.py


import re
import ipaddress
from typing import Dict, Tuple, List, Iterable, Match, Optional
from supportutils_scrub.fastsub import _edited, gsub, hint_spans, sub_spans
from supportutils_scrub.ip_scrubber import (
    PROC_SOCK_RE, _NOT_A_LOG_LINE, proc_net_little, proc_rows, proc_spans, swap_words)
from supportutils_scrub.scrubber import Scrubber

CANDIDATE_V6 = re.compile(r"(?<![A-Za-z0-9:_-])([0-9A-Fa-f:.]*(?:[0-9A-Fa-f]|::))(?:/(\d{1,3}))?(?![A-Za-z0-9_-])(?!:[0-9A-Fa-f])")
# CANDIDATE_V6 matches every number and timestamp, and the replacement
# callback hands all of those back unchanged: it only acts on a token that
# holds '::' or at least six colons. Either one shows up as one of these
# (the second: four colons with nothing but hex digits and dots between).
_V6_HINTS = (re.compile(r'::'),
             re.compile(r':[0-9A-Fa-f.]*:[0-9A-Fa-f.]*:[0-9A-Fa-f.]*:'))
_AF_INET6_RE = re.compile(r'(\[AF_INET6\])([0-9A-Fa-f:]+):(\d{1,5})\b')

UNSPECIFIED = ipaddress.IPv6Network("::/128")
LOOPBACK    = ipaddress.IPv6Network("::1/128")
MULTICAST   = ipaddress.IPv6Network("ff00::/8")
LINK_LOCAL  = ipaddress.IPv6Network("fe80::/10")
ULA         = ipaddress.IPv6Network("fc00::/7")

# Fakes come from documentation space only (RFC 3849, RFC 9637), never from
# ranges that real data keeps unscrubbed (ULA, link-local). /48s get their
# own pool so a hashed /64 can never land inside a /48 fake.
FAKE_POOL_DB8 = ipaddress.IPv6Network("2001:db8::/32")
FAKE_POOL_48  = ipaddress.IPv6Network("3fff::/20")
GLOBAL_UNICAST = ipaddress.IPv6Network("2000::/3")

# The /proc/net tables that print an address with %pi6: 32 lowercase hex
# digits in network order, on every architecture (net/ipv6/ip6_fib.c,
# addrconf.c, mcast.c, anycast.c). tcp6 and the other socket tables are
# PROC_SOCK_RE, shared with the IPv4 scrubber.
# ipv6_route: "%pi6 %02x %pi6 %02x %pi6 %08x %08x %08x %08x %8s"
_PROC_V6_ROUTE_RE = re.compile(
    r'^([0-9a-f]{32}) ([0-9a-f]{2}) ([0-9a-f]{32}) ([0-9a-f]{2}) ([0-9a-f]{32})'
    r' [0-9a-f]{8} [0-9a-f]{8} [0-9a-f]{8} [0-9a-f]{8} ', re.M)
# if_inet6: "%pi6 %02x %02x %02x %02x %8s" (ifindex, prefix length, scope, flags)
_PROC_IF_INET6_RE = re.compile(
    r'^([0-9a-f]{32}) [0-9a-f]{2,8} ([0-9a-f]{2}) [0-9a-f]{2} [0-9a-f]{2} +\S+ *$', re.M)
# igmp6: "%-4d %-15s %pi6 %5d %08X %ld", anycast6: "%-4d %-15s %pi6 %5d"
_PROC_MCAST6_RE = re.compile(
    r'^\d+ +\S+ +([0-9a-f]{32}) +\d+(?: [0-9A-F]{8} -?\d+)? *$', re.M)
# mcfilter6: "%3d %6.6s %pi6 %pi6 %6lu %6lu", group and source: only the
# source is a host
_PROC_MCFILTER6_RE = re.compile(
    r'^ *\d+ +\S+ [0-9a-f]{32} ([0-9a-f]{32}) +\d+ +\d+ *$', re.M)
# Every row above starts a line; one hint for all of them, starting with
# that newline so `re` jumps from line to line (proc_rows tries the first
# line on its own), past a log line in one step. 0.16 s over 200 MB of
# syslog, 0.37 s before the date step.
_PROC_V6_HINTS = (re.compile(
    r'\n' + _NOT_A_LOG_LINE + r'(?: *\d+(?:: [0-9A-F]{32}'   # tcp6, udp6, ...
    r'| +\S+ +[0-9a-f]{32} )'                                # igmp6, anycast6, mcfilter6
    r'|[0-9a-f]{32} )'),)                                     # ipv6_route, if_inet6


class IPv6Scrubber(Scrubber):
    name = 'ipv6'

    def __init__(self, config: Dict, mappings: Optional[Dict] = None, deterministic: bool = False) -> None:
        self.config = config or {}
        self.deterministic = deterministic

        self.ipv6_map: Dict[str, str] = dict((mappings or {}).get('ipv6', {}))
        # Every fake we have emitted. The second sub pass (CANDIDATE_V6) sees
        # the AF_INET6 pass's own "fake:port" output; without this set it
        # would re-scrub our fakes into second-generation fakes and pollute
        # the mapping with fake->fake entries.
        self._fakes = set(self.ipv6_map.values())
        self._subnet_map: Dict[ipaddress.IPv6Network, ipaddress.IPv6Network] = {}
        for k, v in ((mappings or {}).get('ipv6_subnet', {}) or {}).items():
            try:
                self._subnet_map[ipaddress.IPv6Network(k)] = ipaddress.IPv6Network(v)
            except Exception:
                pass
        # Deterministic (--jobs) workers look up only the subnets every worker
        # starts with, so a fake never depends on what one worker saw first.
        self._preloaded = sorted(self._subnet_map.items(),
                                 key=lambda kv: kv[0].prefixlen, reverse=True)

        state = (mappings or {}).get('state', {})
        self._pool_cursor: int = int(state.get('ipv6_pool_cursor', 0))

    def _should_obfuscate(self) -> bool:
        return self.config.obfuscate_ipv6

    def _skip_scope(self, ip: ipaddress.IPv6Address) -> bool:
        if ip in UNSPECIFIED or ip in LOOPBACK or ip in MULTICAST:
            return True
        obfuscate_private = getattr(self.config, 'obfuscate_private_ip', True)
        if ip in LINK_LOCAL or ip in ULA:
            return not obfuscate_private
        if ip in GLOBAL_UNICAST:
            return False
        return True


    def _pick_pool(self, prefixlen: int) -> ipaddress.IPv6Network:

        return FAKE_POOL_48 if prefixlen <= 48 else FAKE_POOL_DB8

    def _alloc_fake_subnet(self, prefixlen: int) -> ipaddress.IPv6Network:
        pool = self._pick_pool(prefixlen)

        if prefixlen < pool.prefixlen:
            prefixlen = pool.prefixlen

        step  = 1 << (128 - prefixlen)
        start = int(pool.network_address)
        end   = int(pool.broadcast_address) + 1

        cur = self._pool_cursor
        tried = 0
        while tried < ((end - start) // step):
            base = start + ((cur // step) * step)
            if base >= end:
                cur = 0
                base = start
            cand = ipaddress.IPv6Network((base, prefixlen))
            if not any(cand.overlaps(n) for n in self._subnet_map.values()):
                self._pool_cursor = (base - start) + step
                return cand
            cur += step
            tried += 1

        raise RuntimeError(f"IPv6 fake pool {pool} exhausted for /{prefixlen}")


    def _alloc_fake_subnet_det(self, real_net: ipaddress.IPv6Network) -> ipaddress.IPv6Network:
        """Allocate a fake subnet as a pure hash of the real subnet, so parallel
        workers produce identical mappings without coordination. The fake pools
        are huge (>=2^28 slots) so collisions are negligible."""
        from supportutils_scrub.det import dhash
        prefixlen = real_net.prefixlen
        pool = self._pick_pool(prefixlen)
        if prefixlen < pool.prefixlen:
            prefixlen = pool.prefixlen
        host_bits = 128 - prefixlen
        slot_count = 1 << (prefixlen - pool.prefixlen)
        h = int(dhash(str(real_net), 8), 16) % slot_count
        base = int(pool.network_address) + (h << host_bits)
        return ipaddress.IPv6Network((base, prefixlen))

    def _get_or_create_fake_subnet(self, real_net: ipaddress.IPv6Network) -> ipaddress.IPv6Network:
        if real_net in self._subnet_map:
            return self._subnet_map[real_net]
        if self.deterministic:
            fake = self._alloc_fake_subnet_det(real_net)
        else:
            fake = self._alloc_fake_subnet(real_net.prefixlen)
        self._subnet_map[real_net] = fake
        return fake

    def _choose_mapping_prefix(self, ip: ipaddress.IPv6Address, explicit_pfx: Optional[int]) -> int:
        """Prefer explicit prefix but never broader than /48; default to /64.
        Deterministic mode always anchors at /48 so an address maps the same
        whether or not a worker saw its route."""
        if self.deterministic:
            return 48
        if explicit_pfx is not None and 0 <= explicit_pfx <= 128:
            return max(48, explicit_pfx)
        return 64

    def _map_in_known_subnets(self, ip: ipaddress.IPv6Address) -> Optional[str]:
        known = self._preloaded if self.deterministic else sorted(
            self._subnet_map.items(), key=lambda kv: kv[0].prefixlen, reverse=True)
        for real, fake in known:
            if ip in real:
                offset = int(ip) - int(real.network_address)
                return str(ipaddress.IPv6Address(int(fake.network_address) + offset))
        return None

    def _fake_for(self, ip, explicit_pfx=None):
        """Return (and cache) the fake address for a validated real IPv6."""
        fake = self.ipv6_map.get(str(ip))
        if fake:
            return fake
        fake = self._map_in_known_subnets(ip)
        if not fake:
            anchor_pfx = self._choose_mapping_prefix(ip, explicit_pfx)
            real_subnet = ipaddress.IPv6Network((int(ip) & ~((1 << (128 - anchor_pfx)) - 1), anchor_pfx))
            fake_subnet = self._get_or_create_fake_subnet(real_subnet)
            host_off = int(ip) - int(real_subnet.network_address)
            fake = str(ipaddress.IPv6Address(int(fake_subnet.network_address) + host_off))
        self.ipv6_map[str(ip)] = fake
        self._fakes.add(fake)
        return fake

    def _scrub_proc(self, text):
        """The addresses of the /proc/net rows in text, each given the fake
        its colon form gets, in the field's width, case and byte order."""
        spans = proc_spans(text, _PROC_V6_HINTS)
        fields = []         # (start, prefix length or None, machine byte order)
        for m in proc_rows(PROC_SOCK_RE, text, spans):
            fields.extend((m.start(g), None, True) for g in (1, 2) if len(m.group(g)) == 32)
        for m in proc_rows(_PROC_V6_ROUTE_RE, text, spans):
            fields += [(m.start(1), int(m.group(2), 16), False),
                       (m.start(3), int(m.group(4), 16), False), (m.start(5), None, False)]
        for m in proc_rows(_PROC_IF_INET6_RE, text, spans):
            fields.append((m.start(1), int(m.group(2), 16), False))
        for rx in (_PROC_MCAST6_RE, _PROC_MCFILTER6_RE):
            fields.extend((m.start(1), None, False) for m in proc_rows(rx, text, spans))
        little = None
        edits = []
        for start, pfx, machine in sorted(fields, key=lambda f: f[0]):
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
            # ::ffff:a.b.c.d is outside 2000::/3: the IPv4 scrubber's
            if self._skip_scope(ip) or str(ip) in self._fakes:
                continue
            b = ipaddress.IPv6Address(self._fake_for(ip, pfx)).packed
            new = (swap_words(b) if swap else b).hex()
            edits.append((start, start + 32, new.upper() if machine else new))
        return _edited(text, edits)

    def scrub_text(self, text: str):
        """Scrub all IPv6 addresses in text. Returns (new_text, ipv6_map, ipv6_subnet_map, state)."""
        if not self._should_obfuscate() or not text:
            return text, dict(self.ipv6_map), self.subnet_map, self.state
        text = self._scrub_proc(text)

        def repl(m: Match) -> str:
            token = m.group(0)
            # Cheap reject before the costly parse: IPv4 addresses and timestamps
            # match the candidate regex but are not IPv6. Every valid IPv6 text
            # form has '::', or exactly 7 colons, or 6 colons + an embedded IPv4
            # dotted quad — so this never drops a real address.
            c = token.count(':')
            has_dc = '::' in token
            has_dot = '.' in token
            # Never re-scrub our own output: the AF_INET6 pass emits
            # "fake:port", which this pass would otherwise parse as a fresh
            # address (the port merges into the last hextet) and map the
            # fake to a second-generation fake.
            if token in self._fakes:
                return token
            head, _, tail = token.rpartition(':')
            if tail.isdigit() and head in self._fakes:
                return token
            if not has_dc and c == 8 and not has_dot:
                # Full-form address glued to a bare port (urllib3 logs:
                # "connection (1): 2600:...:41ee:443"). Nine hex groups are
                # never a valid address, so split off the port and scrub the
                # first eight.
                if tail.isdigit() and int(tail) <= 65535:
                    try:
                        ip = ipaddress.IPv6Address(head)
                    except Exception:
                        return token
                    if self._skip_scope(ip):
                        return token
                    return f"{self._fake_for(ip)}:{tail}"
                return token
            if not has_dc and c != 7 and not (c == 6 and has_dot):
                return token
            pfx_s = m.group(2)
            try:
                iface = ipaddress.IPv6Interface(token) if pfx_s else ipaddress.IPv6Interface(f"{token}/128")
                ip = iface.ip
                explicit_pfx = iface.network.prefixlen if pfx_s else None
            except Exception:
                return token

            if self._skip_scope(ip):
                return token

            fake_s = self._fake_for(ip, explicit_pfx)
            return f"{fake_s}/{explicit_pfx}" if explicit_pfx is not None else fake_s

        def repl_af_inet6(m: Match) -> str:
            prefix, addr, port = m.group(1), m.group(2), m.group(3)
            try:
                ip = ipaddress.IPv6Address(addr)
            except Exception:
                return m.group(0)
            if self._skip_scope(ip):
                return m.group(0)
            return f"{prefix}{self._fake_for(ip)}:{port}"

        new_text = gsub(_AF_INET6_RE, repl_af_inet6, text)
        spans = hint_spans(new_text, _V6_HINTS)
        if spans is None:
            new_text = CANDIDATE_V6.sub(repl, new_text)
        elif spans:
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

    @staticmethod
    def extract_ipv6(text: str) -> List[str]:
        """Extract valid IPv6 literals from text."""
        if not text:
            return []
        found: List[str] = []
        for m in CANDIDATE_V6.finditer(text):
            token = m.group(0)
            try:
                ipaddress.IPv6Interface(token)
            except Exception:
                try:
                    ipaddress.IPv6Address(m.group(1))
                except Exception:
                    continue
            found.append(token)
        return found
