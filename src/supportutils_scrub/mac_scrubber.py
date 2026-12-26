# mac_scrubber.py

import re
from heapq import merge
from supportutils_scrub.det import dhash
from supportutils_scrub.fastsub import giter, gsub, hint_spans, iter_at, iter_spans, sub_at, sub_spans
from supportutils_scrub.scrubber import AFTER_ESCAPE, AFTER_LABEL, Scrubber, hex_zeros

# Six octets or more between one separator, taken whole: _places() says where
# in them the MACs are. 2026-12-22-15-16-00-00 is a date (an ISO 9660 UUID).
# dhcpd writes the type of the hardware in front, 1 for Ethernet, udev the
# numbers of an input device: 5/82/185:.
_RUN_RE = re.compile(
    r'(?:(?<![0-9A-Fa-f])(?:(?<!:)(?<!\d{4}-)|(?<=[^\w:.-]1:)|(?<=/\w\w\w:)|(?<=/\w{4}:)|' + AFTER_LABEL + ')|' + AFTER_ESCAPE + ')'
    r'([0-9A-Fa-f]{2}([:-])[0-9A-Fa-f]{2}(?:\2[0-9A-Fa-f]{2}){4,})'
    r'(?![0-9A-Fa-f]|:(?::|[0-9A-Fa-f]{1,4}(?![0-9A-Za-z]))|-[0-9A-Fa-f]{2}(?![0-9A-Za-z]))')
# Its first separator, which four more octets follow. Each hint starts with a
# literal, so `re` jumps from one to the next.
RUN_HINTS = re.compile(r':(?=(?:[0-9A-Fa-f]{2}:){4})'), re.compile(r'-(?=(?:[0-9A-Fa-f]{2}-){4})')
# Without leading zeros, as ether_ntoa(), arpwatch, dhclient and ip (the id of a
# bridge) write it: octets of one digit and of two. The first is even in a card.
_SHORT_RE = re.compile(
    r'(?i)(?:(?<![0-9a-z:])|' + AFTER_ESCAPE + r')((?:(?<=[^\w.-])1:)?)'
    r'(?=(?:[0-9a-f]{2}:)+[0-9a-f]\b|(?:[0-9a-f]:)+[0-9a-f]{2}:)'
    r'([0-9a-f]?[02468ace]:(?:[0-9a-f]{1,2}:){4}[0-9a-f]{1,2})(?![0-9a-z]|:[0-9a-z:])')
_SHORT_HINT = re.compile(r':(?:[0-9A-Fa-f]{1,2}:){4}'), (-2, -1)
# The same address as twelve digits, known by what stands before it: systemd's
# interface names, a bridge id, an UEFI path or a mac key, lscfg, sysfs.
_JOINED_RE = re.compile(
    r'((?<![0-9A-Za-z])(?:enx|wlx|wwx|[0-9a-f]000\.)'
    r'|(?<![A-Za-z])mac(?:[ _-]?addr(?:ess)?)?["\']?[ \t]*[(:=][ \t]*["\']?'
    r'|network address\.{2,}|phys_port_id[}"= ]{1,6})'
    r'([0-9a-f]{12})(?![0-9a-z])', re.IGNORECASE)
# A switch writes it in three groups of four, a letter of hex tells it from a
# number.
_DOTTED_RE = re.compile(
    r'(?i)(?<![\w.-])()(?=[0-9.]*[a-f])([0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4})(?![\w-]|\.\w)')
_DOTTED_HINT = re.compile(r'\.[0-9A-Fa-f]{4}\.')
# The address of a group is the same on every machine: multicast, spanning
# tree and LLDP, Cisco's, PTP. The one exception is GROUP_OF_HOST, the group
# of all IPv6 addresses with the three octets that follow; zeros name no host.
_GROUPS = ('01:00:5e', '33:33:00', '01:80:c2', '01:00:0c', '01:1b:19', '33:33:ff:00:00:00')
GROUP_OF_HOST = '33:33:ff:'
_JOINED_GROUP_RE = re.compile(r'(?i)(?<![0-9a-z])()(3333ff[0-9a-f]{6})(?![0-9a-z])')
# Hyper-V and Azure make the GUID of a card of its MAC, twice over
_VMBUS_RE = re.compile(r'(?i)(?<![0-9a-f])([0-9a-f]{4})([0-9a-f]{4})(-|\\x2d)([0-9a-f]{4})\3\1\3\2\3\4\1\2(?![0-9a-f])')
_VMBUS_HINTS = tuple(re.compile(r'%s([0-9A-Fa-f]{4})(?:%s[0-9A-Fa-f]{4}){2}%s\1' % (d, d, d)) for d in ('-', r'\\x2d'))
# What may be a known MAC in one of its joined_forms(), not as half of an address
_DIGITS_RE = re.compile(r'(?i)(?:(?<![0-9a-f])|' + AFTER_ESCAPE + r')[0-9a-f]{4}(?:[0-9a-f]{8}(?:[0-9a-f]{4})?'
                        r'|\.[0-9a-f]{4}\.[0-9a-f]{4}|(?<![0-9a-f:]{2}:[0-9a-f]{4})(?::[0-9a-f]{4}){3})(?![0-9a-f])')
# in hex_zeros(), with the digits of an escape in front, or behind a label
_DIGIT_HINTS = ((re.compile(b'0' * 12), (0, 2, 3, 4)), (re.compile(br'\.0000\.'), (-4, 1)),
                (re.compile(b':0000:0000:'), (-4, 1)))
# The kernel shows the Ethernet header of a martian packet in bytes, with the
# same as text behind them
_HEADER_RE = re.compile(r'(ll header: 0{8}: )((?:[0-9a-f]{2} ){6})((?:[0-9a-f]{2} ){6})((?:[0-9a-f]{2} ?)+).*')
# dhclient writes its DUID without leading zeros
_DUID_RE = re.compile(r'(?i)(dhcp6\.(?:client|server)-id )([0-9a-f]{1,2}(?::[0-9a-f]{1,2}){7,})')
# dhcpd.leases writes a client id (01 and the MAC) in characters and escapes
_LEASE_ID_RE = re.compile(r'(?m)^([ \t]*(?:server-d)?uid ")(?:[^"\\\n]|\\.)*"')
# openssl breaks a signature into rows, and the last one may have six octets
_ROW_RE = re.compile(r':(?:[0-9A-Fa-f]{2}:){7}[ \t\r]*\n[ \t]*\Z')


def _places(m):
    """The octets of a run that make up its MACs, six indices each."""
    o = m.group(1).lower().split(m.group(2))
    n = len(o)
    if _ROW_RE.search(m.string[max(0, m.start() - 60):m.start()]):
        return []
    if n == 6:
        return [range(6)]
    if n == 7 and (o[0] == '01' or m.string[max(0, m.start() - 1):m.start()].isalpha()):
        return [range(1, 7)]                       # DHCP client-id, PXE's BOOTIF; "MAC:"
    if n == 8 and m.group(2) == '-' and o[:2] == ['00', '00']:
        return [range(2, 8)]                       # lspci's Device Serial Number
    if n == 8 and (m.group(2) == '-' or o[3:5] == ['ff', 'fe']):
        return [(0, 1, 2, 5, 6, 7)]                # the same, and EUI-64
    if n == 14 and m.string.endswith(('MAC=', 'll header: '), 0, m.start()):
        return [range(6), range(6, 12)]            # iptables, a martian: dst, src, type
    if n == 20 and o[4:12] == ['fe', '80'] + ['00'] * 6:
        return [(12, 13, 14, 17, 18, 19)]          # InfiniBand: the port's GUID
    # a DUID (LL, LLT), alone or behind ff and an IAID (RFC 4361)
    k = 5 if n > 14 and o[0] == 'ff' else 0
    if n - k == 10 and o[k:k + 4] == ['00', '03', '00', '01']:
        return [range(k + 4, n)]
    if n - k == 14 and o[k:k + 4] == ['00', '01', '00', '01']:
        return [range(k + 8, n)]
    return []


def no_card(mac):
    """Whether mac is a group or a mask: 01:00:00:00:00:00, ff:ff:ff:00:00:00."""
    return mac.startswith(_GROUPS) or mac.count('00') + mac.count('ff') > 4


def joined_forms(mac):
    """mac as twelve digits, as switches write it, as EUI-64 and as the GUID of
    an InfiniBand port and of a RoCE card, these also in groups of four."""
    d = re.sub('[:-]', '', mac.lower())
    if len(set(d)) < 5:                            # 020000000001 stands in many a number
        return ()
    guids = d[:6] + '0300' + d[6:], '%02x%sfffe%s' % (int(d[:2], 16) ^ 2, d[2:6], d[6:])
    return (d, '.'.join((d[:4], d[4:8], d[8:])), d[:6] + 'fffe' + d[6:]) + guids \
        + tuple(':'.join(re.findall('....', g)) for g in guids)


def _dotted(text):
    return iter_spans(_DOTTED_RE, text, hint_spans(text, (_DOTTED_HINT,)))


def _starts(text, hint, offsets):
    """Where a match can start, seen from where hint matches."""
    return (m.start() + n for m in hint.finditer(text) for n in offsets)


def _run_starts(text):
    return merge(*(_starts(text, hint, (-2,)) for hint in RUN_HINTS))


def _pad(m):
    return m.group(1) + re.sub(r'\b\w\b', r'0\g<0>', m.group(2))


def cards_in(text):
    """(position, six octets) of every MAC that shows as one by itself."""
    for m in iter_at(_RUN_RE, text, _run_starts(text)):
        o = m.group(1).split(m.group(2))
        for place in _places(m):
            yield m.start() + 3 * place[0], m.group(2).join(o[i] for i in place)
    for m in iter_spans(_VMBUS_RE, text, hint_spans(text, _VMBUS_HINTS)):
        yield m.start(), ':'.join(re.findall('..', m.group(1) + m.group(2) + m.group(4)))
    for m in _dotted(text):
        yield m.start(2), ':'.join(re.findall('..', m.group(2).replace('.', '')))
    for m in iter_at(_SHORT_RE, text, _starts(text, *_SHORT_HINT)):
        yield m.start(2), _pad(m)[len(m.group(1)):]
    for m in giter(_HEADER_RE, text):
        for g in (2, 3):
            yield m.start(g), ':'.join(m.group(g).split())


def macs_in(text):
    """(position, six octets) of every MAC written in text."""
    yield from cards_in(text)
    for rx in (_JOINED_RE, _JOINED_GROUP_RE):
        for m in giter(rx, text):
            yield m.start(2), ':'.join(re.findall('..', m.group(2)))


class MACScrubber(Scrubber):
    name = 'mac'
    skip_files = frozenset(['modules.txt'])

    def __init__(self, config, mappings=None, deterministic=False):
        self.mac_dict = {k.lower().replace('-', ':'): v for k, v in (mappings.get('mac', {}) if mappings else {}).items()}
        self.config = config
        self.deterministic = deterministic
        self._fakes = {v.upper() for v in (*self.mac_dict.values(), *getattr(config, 'taken', ()))}
        # --jobs workers avoid only the fakes they all start with; anything
        # learned in one worker would make the fake depend on file order. So
        # each gives all the cards of the run theirs, in the same order.
        self._base_fakes = set(self._fakes)
        self._given = {}
        for mac in sorted(getattr(config, 'seen_macs', ())) if deterministic else ():
            self._given[mac] = self._generate_fake_mac(mac)
            self._base_fakes.add(self._given[mac])
        self._known = {}
        self.see([*self.mac_dict, *getattr(config, 'seen_macs', ())])

    def see(self, macs):
        """Known from now on in their joined_forms() too."""
        self._known.update((form, (mac, i)) for mac in macs if not no_card(mac)
                           for i, form in enumerate(joined_forms(mac)))
        self._stems = frozenset(form[:4] for form in self._known)

    @property
    def mapping(self):
        return self.mac_dict

    def _generate_fake_mac(self, original=None):
        # The fake OUI leaves 24 bits, so a hash collides after a few thousand
        # MACs: step to the next candidate until no other real MAC holds it.
        taken = self._base_fakes if self.deterministic else self._fakes
        i = 0
        while True:
            if self.deterministic and original is not None:
                h = dhash(original if i == 0 else f"{original}#{i}", 3).upper()
                fake = f"00:1A:2B:{h[0:2]}:{h[2:4]}:{h[4:6]}"
            else:
                count = (len(self.mac_dict) + i) & 0xFFFFFF
                fake = f"00:1A:2B:{count >> 16:02X}:{(count >> 8) & 0xFF:02X}:{count & 0xFF:02X}"
            if fake not in taken:
                return fake
            i += 1

    def _fake_for(self, mac):
        mac = mac.lower()
        if no_card(mac):
            return None
        fake = self.mac_dict.get(mac)
        if fake is None:
            if mac.upper() in self._fakes:
                return mac.upper()              # an output scrubbed again keeps them
            if mac.startswith(GROUP_OF_HOST):
                fake = (GROUP_OF_HOST + ':'.join(re.findall('..', dhash(mac[9:], 3)))).upper()
            else:
                fake = self._given.get(mac) or self._generate_fake_mac(mac)
            self.mac_dict[mac] = fake
            self._fakes.add(fake)
        return fake

    def _replace_run(self, m):
        sep = m.group(2)
        octets = m.group(1).split(sep)
        low = m.group(1).lower().split(sep)
        for place in _places(m):
            fake = self._fake_for(':'.join(low[i] for i in place))
            if fake:
                for i, o in zip(place, fake.split(':')):
                    octets[i] = o
                if place[0] > 8 and low[1:5] == low[-4:]:      # the IAID is the MAC's tail
                    octets[1:5] = octets[-4:]
        return sep.join(octets)

    def _replace_joined(self, m):
        digits = m.group(2)
        fake = self._fake_for(':'.join(re.findall('..', digits.replace('.', ''))))
        if not fake:
            return m.group(0)
        fake = ('.' if '.' in digits else '').join(re.findall('....', fake.replace(':', '')))
        return m.group(1) + (fake.lower() if digits == digits.lower() else fake)

    def _replace_vmbus(self, m):
        a, b, sep, c = m.groups()
        fake = self._fake_for(':'.join(re.findall('..', a + b + c)))
        if not fake:
            return m.group(0)
        a, b, c = re.findall('....', fake.replace(':', '').lower())
        return sep.join((a + b, c, a, b, c + a + b))

    def _replace_header(self, m):
        macs = [':'.join(m.group(g).split()) for g in (2, 3)]
        macs = [(self._fake_for(mac) or mac).lower().replace(':', ' ') for mac in macs]
        return m.group(1) + ' '.join(macs + [m.group(4).rstrip()])

    def _replace_known(self, m):
        digits = m.group(0)
        mac, i = self._known.get(digits.lower(), (None, 0))
        if mac is None:
            return digits
        fake = joined_forms(self._fake_for(mac))[i]
        return fake if digits == digits.lower() else fake.upper()

    def scrub(self, text: str) -> str:
        if not self.config.obfuscate_mac:
            return text
        text = gsub(_LEASE_ID_RE, r'\1"', text)
        text = gsub(_DUID_RE, _pad, text)
        text = sub_at(_SHORT_RE, _pad, text, _starts(text, *_SHORT_HINT))
        text = gsub(_HEADER_RE, self._replace_header, text)
        for rx in (_JOINED_RE, _JOINED_GROUP_RE):
            text = gsub(rx, self._replace_joined, text)
        spans = hint_spans(text, (_DOTTED_HINT,))
        text = _DOTTED_RE.sub(self._replace_joined, text) if spans is None else sub_spans(
            _DOTTED_RE, self._replace_joined, text, spans)
        spans = hint_spans(text, _VMBUS_HINTS)
        text = _VMBUS_RE.sub(self._replace_vmbus, text) if spans is None else sub_spans(
            _VMBUS_RE, self._replace_vmbus, text, spans)
        # a search per beginning is dearer than one for all when there are many
        if len(self._stems) > 20:
            zeros = hex_zeros(text)
            text = sub_at(_DIGITS_RE, self._replace_known, text, merge(*(_starts(zeros, *h) for h in _DIGIT_HINTS)))
        elif self._known:
            text = gsub(_DIGITS_RE, self._replace_known, text, first=self._stems)
        return sub_at(_RUN_RE, self._replace_run, text, _run_starts(text))
