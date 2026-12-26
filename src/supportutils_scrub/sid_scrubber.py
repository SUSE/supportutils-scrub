# sid_scrubber.py
#
# Scrubs SAP System IDs (SIDs) -- e.g. "SEP" -- from supportconfig / crm_report
# data. A SID leaks pervasively: as the bare token, in /usr/sap/<SID>, /sapmnt/<SID>,
# SAP<SID> env/profile names, pacemaker resources (rsc_SAP_<SID>_D00) and the
# <sid>adm system user. supportutils-scrub historically did not scrub it, so a real
# customer SID survived into "scrubbed" output (found on SFSC01846075: SEP in 56+ files).
#
# Safety: a SID is only 3 chars, so scrubbing every 3-letter uppercase token would be
# catastrophic. We therefore DISCOVER SIDs only from strong, SAP-specific contexts and
# skip SAP's reserved words; then we substitute the discovered SID everywhere it appears.
import re
from supportutils_scrub.fastsub import gsub, literals
from supportutils_scrub.scrubber import AFTER_ESCAPE, Scrubber, in_pseudonym

_SID = r'[A-Z][A-Z0-9]{2}'
_LEFT = r'(?:(?<![A-Za-z0-9])|' + AFTER_ESCAPE + ')'

# SAP forbids these as SIDs (reserved). Several are also common all-caps tokens that
# would be false positives -- never treat them as a customer SID.
_RESERVED = frozenset({
    'ADD', 'ALL', 'AND', 'ANY', 'ASC', 'AUX', 'AVG', 'BIN', 'BIT', 'CDC', 'COM',
    'CON', 'DBA', 'DBM', 'DEV', 'EPS', 'FOR', 'GID', 'IBM', 'INT', 'KEY', 'LOG',
    'LPT', 'MAX', 'MIN', 'MON', 'NIX', 'NOT', 'NUL', 'OFF', 'OLD', 'OMS', 'OUT',
    'PAD', 'PRN', 'RAW', 'REF', 'ROW', 'SAP', 'SET', 'SGA', 'SHG', 'SID', 'SQL',
    'SUM', 'SYS', 'TMP', 'TOP', 'UID', 'USE', 'USR', 'VAR', 'ADM', 'ALT', 'TBD',
})

# Files that show the systems, by their name or a part of it. In others the
# last form of _DISCOVERY can be anything (ABC_D00).
_SAP_FILES = ('basic-environment.txt', 'ha.txt', 'systemd.txt', 'ps.txt', 'fs-diskio.txt',
              'open-files.txt', 'cib.xml')
_SAP_NAMES = ('sap', 'crm', 'hana', 'pacemaker')

# Strong, SAP-specific discovery contexts. A 3-char token must appear in one of these
# to be treated as a real SID (deliberately conservative). SAPCAR_721, SAPJVM_8,
# SAPGUI_7 and SAPEXE_100 are programs.
_DISCOVERY = [
    re.compile(r'/usr/sap/(' + _SID + r')(?![A-Za-z0-9])'),
    re.compile(r'/sapmnt/(' + _SID + r')(?![A-Za-z0-9])'),
    re.compile(r'SAPSYSTEMNAME\s*[=:]\s*(' + _SID + r')'),
    re.compile(r'\brsc_[A-Za-z]*SAP[A-Za-z]*_(' + _SID + r')_'),
    re.compile(r'\bSAP(?!(?:CAR|EXE|GUI|JVM)_)(' + _SID + r')_'),
    re.compile(r'\b(' + _SID + r')_(?:D|ASCS|ERS|SCS|HDB|J|W|G)\d\d\b'),
]

# A cluster log names its SAP resources on every line: millions of matches
# for a handful of SIDs, and one step of Python per match took minutes on a
# large case. For discovery only the distinct SIDs count, so the patterns
# are run by findall, and in a form that STARTS with their fixed text: the
# engine then jumps from one occurrence of that text to the next instead of
# trying \b at every character. The same matches, spelled differently:
#   \bLIT...   is  LIT(?<!\wLIT)...   (no word character before LIT)
#   \b(SID)_X  is  _(?<=\b(SID)_)X    (the SID is read back from the "_")
_SCAN = [
    _DISCOVERY[0],
    _DISCOVERY[1],
    _DISCOVERY[2],
    re.compile(r'rsc_(?<!\wrsc_)[A-Za-z]*SAP[A-Za-z]*_(' + _SID + r')_'),
    re.compile(r'SAP(?<!\wSAP)(?!(?:CAR|EXE|GUI|JVM)_)(' + _SID + r')_'),
    re.compile(r'_(?<=\b(' + _SID + r')_)(?:D|ASCS|ERS|SCS|HDB|J|W|G)\d\d\b'),
]


def _discovered(text, scan=_SCAN):
    """The SIDs the _DISCOVERY patterns find in text, without the repeats:
    per pattern in first-seen order, the patterns in their order."""
    found = []
    for rx in scan:
        found += dict.fromkeys(rx.findall(text))
    return found


# The SAP Diagnostics Agent (DAA by default) runs as its own SID with an SMDA<nn>
# instance. It is monitoring infrastructure, not the customer's system, and the
# agent read as a workload once its SID was renamed, so its SID and its <sid>adm
# user are not scrubbed: the mapping maps the agent's SID to itself, so every
# later input of the run knows it, even one that never shows the SMDA instance.
# A SID is one system, so it keeps one name in a run: a fake the run already
# gave it (an earlier input was scrubbed with it) stays when a later input
# shows the agent. --preload names a run's SIDs before anything is scrubbed,
# so there the agent takes its SID back from any fake (reclaim_agent).
_AGENT = [
    re.compile(r'/usr/sap/(' + _SID + r')/SMDA\d\d(?![A-Za-z0-9])'),
    re.compile(r'(?<![A-Za-z0-9])(' + _SID + r')_SMDA\d\d(?![A-Za-z0-9])'),
]


# the same two, each starting with its fixed text (see _SCAN)
_AGENT_SCAN = [
    _AGENT[0],
    re.compile(r'_SMDA(?<=(?<![A-Za-z0-9])(' + _SID + r')_SMDA)\d\d(?![A-Za-z0-9])'),
]


def _agents(text: str) -> set:
    return {sid for rx in _AGENT_SCAN for sid in rx.findall(text)}


def sids_in(text, base='', loose=True):
    """(the SIDs, those of a Diagnostics Agent) in the text of the file base;
    loose: it came without the files around it."""
    low = base.lower()
    if loose or low in _SAP_FILES or any(part in low for part in _SAP_NAMES):
        return _discovered(text), _agents(text)
    if 'SAP' in text or '/sapmnt/' in text or '/usr/sap/' in text:
        return _discovered(text, _SCAN[:-1]), _agents(text)
    return (), ()


# KIM_D01 may be a disk as well; a login must not stay readable for that
_SYSTEM = [*_SCAN[:-1], re.compile(r'_(?<=\b(' + _SID + r')_)(?:ASCS|ERS|SCS|HDB)\d\d\b')]


def systems_in(text, sids):
    """Those of the sids that text names in a form that only SAP has."""
    return set(sids).intersection(_discovered(text, _SYSTEM)) if sids else set()


FAKE_SID_RE = re.compile(r'HA[1-9]|H\d\d')


def _valid(sid: str) -> bool:
    return sid.upper() not in _RESERVED


class SIDScrubber(Scrubber):
    name = 'sid'

    def __init__(self, mappings: dict = None, reclaim_agent: bool = False):
        self.sid_dict: dict = {}
        if mappings:
            self.sid_dict = dict(mappings.get('sid', {}))
        self._counter = len(self.sid_dict)
        # names the run already holds: an input may be scrubbed with them
        self._kept = set() if reclaim_agent else set(self.sid_dict)
        self._compiled = {}     # tuple of SIDs -> (pattern, start literals)

    @property
    def mapping(self):
        return self.sid_dict

    def _fake(self, idx: int) -> str:
        # Valid 3-char SIDs matching the project's placeholder style: HA1, HA2, ...
        return f'HA{idx + 1}' if idx < 9 else f'H{idx + 1:02d}'

    def pre_scan(self, text: str) -> None:
        self.take(*sids_in(text))

    def take(self, sids, agents, used=()) -> None:
        for sid in agents:
            if sid not in self._kept:
                self.sid_dict[sid] = sid
        found = [sid.upper() for sid in sids]
        found = [s for s in dict.fromkeys(found) if _valid(s)]
        # a fake is never a real SID nor one already handed out, or two
        # systems would read as one
        taken = set(self.sid_dict).union(self.sid_dict.values(), found, used)
        for sid in found:
            if sid in self.sid_dict:
                continue
            fake = self._fake(self._counter)
            while fake in taken:
                self._counter += 1
                fake = self._fake(self._counter)
            self._counter += 1
            self.sid_dict[sid] = fake
            taken.add(fake)

    def learn(self, text: str) -> None:   # parity with the parallel learn pre-pass
        self.pre_scan(text)

    def scrub(self, text: str) -> str:
        # One pass, so a fake that is also a real SID (PRD -> HA1 next to a
        # real HA1) is never rewritten a second time. Underscore counts as a
        # boundary, so the standalone branch catches SEP, SEP_D00,
        # /usr/sap/SEP and rsc_SAP_SEP_D00. An agent maps to itself.
        sids = [s for s, fake in self.sid_dict.items() if fake != s]
        if not sids:
            return text
        key = tuple(sids)
        if key not in self._compiled:
            alt = '|'.join(re.escape(s) for s in sorted(sids, key=len, reverse=True))
            rx = re.compile(r'SAP(?P<sap>' + alt + r')(?![A-Za-z0-9])'
                            r'|' + _LEFT + r'(?:(?P<adm>' + alt.lower() + r')adm'
                            r'|(?P<sid>' + alt + r'))(?![A-Za-z0-9])'
                            # hana_prx_roles, lpa_prx_lpt and a database's account
                            r'|(?:(?<=hana_)|(?<=lpa_)|(?<=' + _LEFT + r'ora)(?!cle)|(?<=' + _LEFT + r'db2)'
                            r'|(?<=' + _LEFT + r'syb)(?!ase))(?P<low>' + alt.lower() + r')(?![A-Za-z0-9])')
            # a match starts with SAP<SID> or with the SID in either case
            self._compiled[key] = (rx, literals(
                [s for s in sids] + ['sap' + s for s in sids]))
        rx, first = self._compiled[key]

        def _sub(m):
            if in_pseudonym(m.string, *m.span()):
                return m.group()
            if m.group('sap'):
                return 'SAP' + self.sid_dict[m.group('sap')]
            if m.group('low'):
                return self.sid_dict[m.group('low').upper()].lower()
            if m.group('adm'):
                return self.sid_dict[m.group('adm').upper()].lower() + 'adm'
            return self.sid_dict[m.group('sid')]
        return gsub(rx, _sub, text, first=first)
