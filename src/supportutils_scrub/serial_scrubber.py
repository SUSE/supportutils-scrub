# serial_scrubber.py
import re
from itertools import chain
from supportutils_scrub.cloud_token_scrubber import _GUID, _IDS, _TO
from supportutils_scrub.fastsub import ALNUM, WordList, _edited, fold, giter, iter_at, key
from supportutils_scrub.scrubber import CLOUD_KINDS, FAKE_RE, Scrubber, bare, dash_forms

_SKIP_VALUES = frozenset({
    '', 'not specified', 'not present', 'unknown', 'n/a', 'none',
    'to be filled by o.e.m.', 'default string', 'invalid',
    '0000000000', '00000000000000000000',
    'chassis serial number', 'system serial number',
    'base board serial number', 'not applicable',
    'not available', 'no asset information', '"not available"',
    '"no asset information"', '"none"', 'no dimm', 'no asset tag',
    'not provided', 'not set', 'not installed', 'not defined', 'undefined',
    'empty', 'oem', 'o.e.m.', '0123456789', '123456789',
})

# What a number may follow without a gap: IBM,02..., nvmexpress:12345678...,
# and that of a disk its type: scsi-3600a..., wwn-0x600a..., in a unit scsi\\x2d3600a...
_FRONT = (r'(?<=IBM,02)|(?<=nvmexpress:[0-9a-f]{8})'
          r'|(?:(?<=(?<![a-z0-9])3)|(?<=\\x2d3)|(?<=(?<![a-z0-9])0x)|(?<=\\x2d0x))'
          r'(?=(?:[0-9a-f]{16}){1,2}(?![a-z0-9]))')

_NULL_UUID_RE = re.compile(r'^0{8}-0{4}-0{4}-0{4}-0{12}$')
_UUID_RE      = re.compile(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')
_CERT_RE      = re.compile(r'\d+ \(0x[0-9a-f]+\)')      # Serial Number: 4096 (0x1000)

# Serials are matched as SUBSTRINGS across the whole capture, so a short or
# punctuation-only DMI placeholder is catastrophic: "Serial Number: -" (a common
# empty-field placeholder) would turn every hyphen in the capture -- dates, RPM
# versions, iSCSI IQNs -- into SERIAL_N. A real serial / asset tag / part number is
# several alphanumeric characters, so require at least this many alphanumerics and
# reject values that carry no alphanumeric content at all.
_MIN_SERIAL_ALNUM = 4

_LABELED_RE = re.compile(
    r'^(?P<prefix>\s*(?:Serial\s+Number|Hardware\s+Serial|Part\s+Number|(?:Product\s+)?(?:Asset\s+Tag|UUID))[ \t]*:[ \t]*)'
    r'(?P<value>\S[^\n]*)$',
    re.IGNORECASE | re.MULTILINE,
)
# The same from hwinfo, ipmitool, ethtool, nvme, multipath, hdparm, lspci, lsusb,
# udev, sysfs, the X server, the kernel, smartd, hostnamectl and the tools of the
# RAID controllers. The one of a USB root hub is its PCI address, which stays.
_OTHER_RE = re.compile(
    r'(?i)(?:serial(?:(?: id)?:(?= ")|  +:|[ _]?n(?:umber|o)"?[. ]*[:=]|_short=|(?:_?num)? +=(?= ")|(?<=iserial) +[1-9]\d* )'
    r'|: serial = (?:\d\d )?|_(?:scsi|ident)_serial=|machine id:|\nsn +[:=]|vendor sn +:| s/n:|\(sn:)'
    r'[ \t]*"?(?P<value>(?!drive-)(?=[a-z-]*\d)[a-z0-9-]{7,})(?=["\s,)]|\Z)(?! \(0x)')

# IBM Power in lscfg and lparcfg (behind 02) and in location codes, IBM Z in /proc/sysinfo
_IBM_RE = re.compile(r'(?:Serial N(?:o|umber)\.{2,}|serial_number=IBM,(?:02)?|Sequence Code: +'
                     r'|\bHscName=[^\s;*]{1,20}\*'                                            # of its management console
                     r'|\bU(?:[5789]|E(?:MX|NZ|SL))\w{1,3}\.\w{3}\.(?=\w{7}\b))(?P<value>\w{5,})')
# of a guest in its XML, on the command line of qemu, from libvirtd and in the
# audit log; of a NetApp filer, an NVMe disk (behind which nvme list shows how full
# it is, df and pvs something else) or host; the number of a Windows domain
_NOTED_RE = re.compile(
    r"(?:<serial>|<entry name='serial'>|:sn\.|<uuid>|nvmexpress:uuid:|\bS-1-5-21-"
    r"|(?<![\w-])-uuid |,serial=|matching uuid '|name='[^'\n]{0,99}' uuid='?"
    r'|"serial":"|\[VU\] Vendor specific: |vm="[^"\n]{0,99}" uuid='
    r'|/dev/nvme\d+n\d+ +(?=[^\n]{0,120}B / )(?:/dev/ng\d+n\d+ +)?)'
    r'(?P<value>(?<=-21-)\d{1,10}-\d{1,10}-\d{1,10}|(?=[A-Za-z-]*\d)[A-Za-z0-9-]{8,})')
# A machine at Amazon and what belongs to it, in any text: i-, 17 hex digits (8 in
# the old ones), of which a word or a date is not made. An image (ami-) is often
# public. NVMe shows a volume without its dash, LVM with two. In front may be an
# escape (\n, %2F), which is written so that the pattern still starts with a literal.
_KIND = '(?:' + '|'.join(CLOUD_KINDS) + ')-'
_HEX = r'(?=[a-f]*\d)(?=\d*[a-f])[0-9a-f]'
_AWS_RE = re.compile(
    rf'(?<![^\\][a-z])(?<!\\[a-mo-qsu-z])(?P<value>(?:{_KIND}-?|vol){_HEX}{{17}}|{_KIND}SERIAL_\d+'
    r'|vol[0-9a-f]{8}(?=[ \t]{1,40}Amazon Elastic Block Store)'
    rf'|(?<![\w-]){_KIND}{_HEX}{{8}}(?![\w-]))(?![A-Za-z0-9])')
_EBS_RE = re.compile(r'Block(?:_Store_| Store[ \t]{1,40})(?P<value>vol[0-9a-f]{8})(?![A-Za-z0-9])')
# the same in hex, in the name the kernel makes of the number and the model
_NVME_RE = re.compile(r'nvme\.1d0f-(?P<value>766f6c(?:(?:3\d|6[1-6]){17}|(?:3\d|6[1-6]){8}))(?![0-9a-f])')
_KIND_RE = re.compile(rf'({_KIND}|vol)([0-9a-f]{{17}}|[0-9a-f]{{8}})')
# one of any cloud behind a word for it: Azure's is a UUID, Google's a number
_ID = rf'(?P<value>{_KIND}(?:[0-9a-f]{{17}}|[0-9a-f]{{8}})|{_GUID}|\d{{16,20}}|SERIAL_\d+)'
_MACHINE_RE = re.compile(
    rf'(?i)(?:(?:instance|(?<![a-z])vm){_IDS}{_TO}|\binstances?(?:\\{{0,3}}/|%2F|(?<=cloud-instances)-)(?:id[ \t:=]{{1,4}})?)'
    rf'{_ID}(?![a-z0-9-])')
# and in the file where cloud-init keeps it, behind the path of that
_ID_FILES = {'instance-id', 'previous-instance-id'}
_FILE_RE = re.compile(rf'(?i)/(?:previous-)?instance-id[ \t]*\n{_ID}(?=[ \t]*(?:\n|\Z))')
# In the metadata of Google it is only called id: in the section of the instance, or
# beside a key that nothing else has. The licences and the disks have ids too.
_BESIDE = (r'(?:(?:machine-?[tT]ype|cpu-?[pP]latform|maintenance-?[eE]vent|guest-?[aA]ttributes|preempted)\b'
           r'|zone[^\w\n]{1,12}projects/|kind[^\w\n]{1,12}compute#instance\b)')
_NUMBER = r'id[^\w\n]{1,12}(?P<value>\d{16,20})(?!\d)'
# the lines of the same level, up to the next id
_ROWS = rf'[^\n]*(?:\n(?P=at)(?![ \t]*$|---|#|<?(?:id\b|{_BESIDE}))[^\n]*){{0,30}}\n(?P=at)<?'
# the same in JSON, where what is in braces of its own is passed over
_KEYS = rf'(?:(?!"(?:id\\{{0,3}}"|{_BESIDE}))[^{{}}]|\{{(?:[^{{}}]|\{{[^{{}}]*\}})*\}}){{0,4000}}"'
_GOOGLE_RES = (
    re.compile(rf'(?m)^(?P<at>[ \t]*)<?{_NUMBER}(?={_ROWS}{_BESIDE})'),
    re.compile(rf'(?m)^(?P<at>[ \t]*)<?{_BESIDE}{_ROWS}{_NUMBER}'),
    re.compile(r'(?m)^(?P<at>[ \t]*)<?instance[:>][ \t]*\n(?P<in>(?P=at)[ \t]+)(?=\S)'
               rf'(?:(?!<?id\b)[^\n]*\n(?P=in)){{0,30}}<?{_NUMBER}'),
    re.compile(rf'"{_NUMBER}(?={_KEYS}{_BESIDE})'),
    re.compile(rf'"(?:{_BESIDE}|instance\\{{0,3}}"\s{{0,9}}:\s{{0,9}}\{{){_KEYS}{_NUMBER}'),
)
# hwinfo shows the SMBIOS table as bytes as well, with the serial number in it;
# the UUID is in type 1, and what a vendor puts into its own types is unknown
_SMBIOS_RE = re.compile(r'(----- SMBIOS Structure Table [^\n]{0,60}\n)(?:  [0-9a-f]+  [^\n]*\n)+')
_SMBIOS_TYPE_RE = re.compile(r'(\n  type 0x(?:01|[89a-f][0-9a-f]) \[0x[0-9a-f]{4}\]:)(?: [0-9a-f]{2})+')

# what a label of _LABELED_RE begins with, lowercase
_LABEL_STARTS = ('serial', 'asset', 'part', 'uuid', 'product', 'hardware')


def _labeled(text):
    """The labelled values of text: the matches of _LABELED_RE, each started
    at the line its label is on.

    _LABELED_RE has nothing literal at its start (a line start, then any
    blank space), so `re` tries it at every character of a hardware listing.
    A match can only begin on a line whose first word starts a label, which
    a substring search finds; the pattern is then matched at those lines
    alone. (Run over the whole text, a match may start some blank lines
    earlier; its label, value and end are the same.)"""
    low = fold(text)
    if low is None:
        return _LABELED_RE.finditer(text)
    starts = set()
    for word in _LABEL_STARTS:
        i = low.find(word)
        while i != -1:
            line = text.rfind('\n', 0, i) + 1
            if line == i or text[line:i].isspace():
                starts.add(line)
            i = low.find(word, i + 1)
    return iter_at(_LABELED_RE, text, sorted(starts))


def _is_skip(value: str) -> bool:
    v = value.strip().lower()
    if v in _SKIP_VALUES:
        return True
    if _NULL_UUID_RE.match(value.strip()):
        return True
    # Placeholder / non-serial values ("-", ".", "0", "  "): too few alphanumeric
    # characters to be a real identifier, and dangerous to substring-replace.
    alnum = re.sub(r'[^A-Za-z0-9]', '', value)
    if len(alnum) < _MIN_SERIAL_ALNUM:
        return True
    # 00000000, FFFFFFFF: a blank field, and a run every UUID and hex dump has
    if len(set(alnum.lower())) == 1:
        return True
    return _CERT_RE.fullmatch(value.strip()) is not None


def _places(text):
    return chain(_labeled(text), *(giter(rx, text) for rx in (
        _OTHER_RE, _IBM_RE, _NOTED_RE, _AWS_RE, _EBS_RE, _NVME_RE, _MACHINE_RE, _FILE_RE, *_GOOGLE_RES)))


def _value(m):
    value = m.group('value').strip()
    if m.re is _NVME_RE:
        return bytes.fromhex(value).decode()
    return value.replace('--', '-') if m.re is _AWS_RE else value


# Where "UUID:" is the machine's, not a file system's
_UUID_FILES = {'basic-environment.txt', 'boot.txt', 'hardware.txt', 'systemd.txt', 'udev.txt',
               'nvme.txt', 'fs-smartmon.txt', 'mpio.txt', 'lparcfg'}


def serial_numbers(text, base='', loose=True):
    """{serial number, asset tag, UUID or cloud ID of a machine: None} of the text of the
    file base; loose: it came without the files around it."""
    if base in _ID_FILES:
        text = re.sub(r'\A(?:\s|#[^\n]*\n)*', '/instance-id\n', text)
    uuids = loose or base in _UUID_FILES or 'DMI type' in text
    return {_value(m): None for m in _places(text)
            if not _is_skip(m.group('value'))
            and (uuids or m.re is not _LABELED_RE or 'uuid' not in m.group('prefix').lower())}


def spellings(value):
    """How else a text may write value: as a part of the name of a unit or a device,
    a volume also without its dash and in hex."""
    m = _KIND_RE.fullmatch(value.lower())
    if not m or m.group(1) not in ('vol', 'vol-'):
        return dash_forms(value)
    joined, dashed = 'vol' + m.group(2), 'vol-' + m.group(2)
    return [joined, dashed, *dash_forms(dashed), joined.encode().hex()]


def _spelled(mapping):
    """mapping in lowercase and with every spelling of its keys."""
    out = {key(k): v for k, v in mapping.items()}
    for k, v in list(out.items()):
        for form in spellings(k):
            out.setdefault(form, v)
    return out


def stands_out(value):
    """Whether value is a serial number wherever it stands. An asset tag may
    be Dell, 10042 or Amazon EC2 as well, and the memory of a guest has the
    number 00000001: those only go behind their label."""
    chars = re.sub(r'[\W_]', '', value)
    digits = len(re.findall(r'\d', chars))
    if len(set(chars.lower())) < 5:
        return False
    if re.search(r'\s', value):
        return digits > 5
    return len(chars) > 5 and (0 < digits < len(chars) or digits > 6
                               or not re.search('[AEIOUYaeiouy0-9]', chars))


class SerialScrubber(Scrubber):
    name = 'serial'
    """Scrubs hardware serial numbers and system UUIDs from supportconfig files"""

    def __init__(self, mappings: dict = None):
        self.serial_dict: dict = {}
        if mappings:
            self.serial_dict = dict(mappings.get('serial', {}))
        self._counter = len(self.serial_dict)
        self._size = -1

    @property
    def mapping(self):
        return self.serial_dict

    def pre_scan(self, text: str) -> None:
        self.take(serial_numbers(text))

    def take(self, values) -> None:
        # an output scrubbed again keeps its pseudonyms
        kept = {v for v in values if FAKE_RE.fullmatch(bare(v))}
        taken = set(map(bare, kept.union(self.serial_dict.values())))
        known = _spelled(self.serial_dict)
        for value in values:
            if value in self.serial_dict or value in kept:
                continue
            fake = known.get(key(value))
            if not fake:
                while bare(self._make_fake(value, self._counter)) in taken:
                    self._counter += 1
                fake = self._make_fake(value, self._counter)
                self._counter += 1
                for form in _spelled({value: fake}):
                    known.setdefault(form, fake)
            self.serial_dict[value] = fake

    def _make_fake(self, value: str, idx: int) -> str:
        if _UUID_RE.match(value.strip()):
            return f'00000000-0000-0000-0000-{idx:012x}'
        kind = _KIND_RE.fullmatch(value.lower())
        return f'{kind.group(1).rstrip("-")}-SERIAL_{idx}' if kind else f'SERIAL_{idx}'

    def scrub(self, text: str) -> str:
        if 'SMBIOS Structure Table' in text:
            text = _SMBIOS_RE.sub(r'\1  (removed)\n', text)
            text = _SMBIOS_TYPE_RE.sub(r'\1 (removed)', text)
        if not self.serial_dict:
            return text
        # Rebuilt lazily because pre_scan keeps adding entries between scrubs.
        if self._size != len(self.serial_dict):
            self._size = len(self.serial_dict)
            self._words = {k: v for k, v in self.serial_dict.items() if not stands_out(k)}
            self._lookup = _spelled({k: v for k, v in self.serial_dict.items() if k not in self._words})
            self._list = WordList(self._lookup, ALNUM, _FRONT)
        if self._words:
            found = {m.start('value'): m.group('value').strip() for m in _places(text)}
            text = _edited(text, [(i, i + len(v), self._words[v])
                                  for i, v in sorted(found.items()) if v in self._words])
        return self._list.sub(lambda word, found: self._lookup[word], text)
