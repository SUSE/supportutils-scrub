# listings.py -- the rows of a listing and the lines of a log that show nothing new
#
# A supportconfig can hold 100,000 of them, half of its text. The names
# in them are the kernel's and repeat: /sys/block/loop7/mq/3/cpu_list has no
# part that did not stand in a row above. A rule finds a name in such a row by
# the part it is in, so it has found it above. These rows are cut out before a
# text is read and put back behind it; when the scrub replaced a part, every
# row with this part is scrubbed as well. A row that may say more than its
# parts is read: one with a link out of the tree, or behind another line.
#
# Four of five lines of a system log repeat another one but for the time and the
# process they begin with. They are cut out as well, and get what the scrub made
# of the first of them.

import re
from array import array
from bisect import bisect_left
from collections import Counter
from itertools import chain

_PATH = r'/(?:sys|proc)/[\w./:+~-]*'
_ROW_RE = re.compile(
    r'\n(?:[-dlcbps][r-][w-][xsS-][r-][w-][xsS-][r-][w-][xtT-][.+]? +\d+ root root +(?:\d+, *)?\d+ \d{4}-\d\d-\d\d \d\d:\d\d )?'
    + _PATH + r'(?: -> (?!/)[\w./:+~-]+)?(?=\n)')
# Parts that a row is always read for: an address or a dotted name, what may be
# a Windows domain, a word that says what comes next, and a ':' that does so,
# which the one in 0000:00:18.3 and target0:0:0 does not.
_TELLS_RE = re.compile(
    r'(?!\.\. ?\Z).*\..*\.|[A-Z][A-Z0-9-]* ?\Z|by-'
    r'|(?i:homes?|users?|hosts?|domains?|nodes?|servers?|mail|cron|tabs|profiles?|spool|sap\w*'
    r'|sudo|ts|lectured|faillock|linger|samba|\.hdb|.*(?:token|bearer|passw|secret|pwd).*) ?\Z'
    r'|(?=[^:]*:)(?![^:]*(?::(?:[\dA-Fa-f.]{1,7}|[A-Za-z]*-\d+))+ ?\Z)')
_WORTH = 200

_LOG_RE = re.compile(
    r'\n(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d{1,9})?(?:Z|[+-]\d\d:?\d\d)?|[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d(?:\.\d{1,9})?)'
    r'( +[^ \n]+)(?:([^\n\[]*)\[(\d{1,7})\])?([^\n]*)(?=\n)')
# The line behind one that ends so is read: it may be what this one speaks of.
_LEADS_RE = re.compile(
    r'(?i)(?:[^\w.)\]}>;!/%*]|(?:pass\w*|pwd|secret|token|key|users?|login|hosts?|domain|name|for|by|from|to|is))[\s"\']*\Z')
# a row of a list or a block, which is what the line above makes of it
_BELOW_RE = re.compile(r':?(?:\s\s|\s*[-*\t"\'}\]])')
# what a term looks like that can lie in the time or the process, or across their end
_IN_TIME_RE = re.compile(r'(?i)[\d:.,+\[\] tz-]{1,40}|jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec')
_ACROSS_RE = re.compile(r'(?i)[\dz:.+-]*[\dz] |.*(?:\[\d|\d\])')
_LOG_WORTH = 1 << 16


def _parts(row):
    return row.replace(' ', '/').split('/')


def _places(row):
    """_parts() of a row; the last one of a path has a blank behind it."""
    return (row + ' ').replace(' ', ' /').split('/')[:-1]


def _spelled(text):
    return text.lower().replace('--', '-')      # LVM doubles the '-' of a name


def shorten(text, terms=()):
    """The text without these rows, as a Listing; None when that is not worth it,
    or when one of the terms is in it that more than one part can hold."""
    listed = text.count('/sys/') + text.count('/proc/') >= _WORTH
    if not listed and len(text) < _LOG_WORTH:
        return None
    # beside the marker of a key every line may be a part of it, and the place
    # of a header says whether the text was scrubbed before
    if '-----BEGIN ' in text or '-----END ' in text or text.find('processed by supportutils-scrub', 1000) != -1:
        return None
    terms = list(terms)
    return listed and _short_listing(text, terms) or _short_log(text, terms)


def _short_listing(text, terms):
    seen, known, cuts = set(), set(), []        # known: all in front of a name was seen
    end = -1
    for m in _ROW_RE.finditer(text):
        front, _, name = m.group().rpartition('/')
        first, end = m.start() != end, m.end()
        if first or name + ' ' not in seen or front not in known:
            parts = _places(m.group()[1:])
            if first or not seen.issuperset(parts):
                seen.update(part for part in parts if not _TELLS_RE.match(part))
                if parts[-1] not in seen and parts[-1].count('.') < 2:
                    end = -1                    # it may speak of the next row
                continue
            known.add(front)
        if cuts and cuts[-1][1] == m.start():
            cuts[-1][1] = m.end()
        else:
            cuts.append([*m.span()])
    if sum(b - a for a, b in cuts) < len(text) >> 3:
        return None
    listing = Listing(text, cuts, seen)
    for term in terms:
        if '\n' in term or ('/' in term or ' ' in term) and listing.holds(term):
            return None
    return listing


def in_time(term):
    """Whether term may be in the time or the process of a line, or across their end."""
    return _IN_TIME_RE.fullmatch(term) or _ACROSS_RE.match(term)


def _short_log(text, terms=(), keep=frozenset()):
    """keep: where the lines begin whose repeats are read."""
    if len(text) < _LOG_WORTH:
        return None
    ask = [term.lower() for term in terms if _IN_TIME_RE.fullmatch(term)]
    if any('\n' in term or _ACROSS_RE.match(term) for term in terms):
        return None
    seen, hosts = {}, {}
    cuts, firsts, frames = [], [], []       # firsts: where the line begins that one repeats
    end, above, plain, waits = -1, None, False, None
    for m in _LOG_RE.finditer(text):
        time, *line, process, said = m.groups()
        start, stop = m.span()
        behind = start == end
        if waits:
            if behind:                      # the line in front of another text is read
                a, b, first = waits
                if cuts and cuts[-1][1] == a:
                    cuts[-1][1] = b
                    firsts[-1].append(first)
                else:
                    cuts.append([a, b])
                    firsts.append(array('q', [first]))
                if ask:
                    frames.append(text[a:b])
            waits = None
        end = stop
        host = line[0]
        line = host, line[1], said
        key = (above, line) if _BELOW_RE.match(said) else line
        above = line
        first = seen.get(key)
        if first is None:
            seen[key] = start + 1, _LEADS_RE.search(said[-30:]) is None
            plain = seen[key][1]
        else:
            first, leads_nowhere = first
            if behind and plain and hosts[host] > 2 and first not in keep:
                waits = start, stop, first
                plain = leads_nowhere
                continue
            plain = leads_nowhere
        hosts[host] = hosts.get(host, 0) + 1                # three lines make a host known
    if sum(b - a for a, b in cuts) < len(text) >> 3:
        return None
    if ask:
        frames = '\n'.join('%s [%s]' % m.group(1, 4) for m in _LOG_RE.finditer(''.join(frames) + '\n')).lower()
        if any(term in frames for term in ask):
            return None
    return Log(text, cuts, firsts, keep)


class Listing:
    def __init__(self, text, cuts, parts):
        self.mark = '/sys/.'
        while self.mark in text:
            self.mark += '.'
        ends = [0, *(end for _, end in cuts)]
        self.kept = [text[a:b] for a, b in zip(ends, [*(start for start, _ in cuts), len(text)])]
        self.rows = [text[start:end] for start, end in cuts]
        self.text = ('\n' + self.mark).join(self.kept)
        self.cut = sum(run.count('\n') - 1 for run in self.rows)     # lines
        self._parts = _spelled('/'.join(parts))
        self._lines = self.text.split('\n')
        self._at = None
        self._ends = ends

    def _is_first(self, n):
        """Whether others were cut for line n of the short form."""
        return _ROW_RE.match('\n' + self._lines[n - 1] + '\n')

    def without(self, lines):
        """This listing with the repeats of these lines, or None."""
        return None

    def repeats(self):
        """{line of the short form: how many like it were cut out}, or None when
        the rows that were cut are not like one."""
        return None

    def holds(self, term):
        """Whether term may stand in a row that was cut out."""
        return max(_parts(_spelled(term)), key=len) in self._parts

    def restore(self, text, scrub):
        """What becomes of the whole text when its short form becomes text, or
        None. scrub() is asked for the rows that hold what was replaced."""
        done = text.split('\n' + self.mark)
        if len(done) != len(self.kept):
            return None
        new = set()
        for before, after in zip(self.kept, done):
            if before == after:
                continue
            before, after = before.split('\n'), after.split('\n')
            if len(before) != len(after):
                return None
            for a, b in zip(before, after):
                if a != b and _ROW_RE.match('\n' + a + '\n'):
                    a, b = _parts(a), _parts(b)
                    if len(a) != len(b):
                        return None
                    new.update(x for x, y in zip(a, b) if x != y)
        rows = self.rows
        if new:
            lines = [run.split('\n') for run in rows]
            at = [(i, j) for i, run in enumerate(lines) for j, row in enumerate(run) if not new.isdisjoint(_parts(row))]
            fixed = scrub('\n'.join([lines[i][j] for i, j in at])).split('\n') if at else at
            if len(fixed) != len(at):
                return None
            for (i, j), row in zip(at, fixed):
                lines[i][j] = row
            rows = ['\n'.join(run) for run in lines]
        out = [done[0]]
        for run, after in zip(rows, done[1:]):
            out += run, after
        return ''.join(out)

    def at(self, n):
        """The number a line of the short form has in the whole text."""
        if self._at is None:
            self._at, self._more, more = [], [0], 0
            marks = [i for i, line in enumerate(self._lines, 1) if line == self.mark]
            for at, run in zip(marks, self.rows):
                more += run.count('\n') - 1
                self._at.append(at)
                self._more.append(more)
        return n + self._more[bisect_left(self._at, n)]

    def line(self, n):
        """at(), or None for a row that others were cut for."""
        return None if n > 0 and self._is_first(n) else self.at(n)


class Log(Listing):
    """The same for the lines of a log."""

    def __init__(self, text, cuts, firsts, keep):
        super().__init__(text, cuts, ())
        self.whole, self.firsts, self.keep = text, firsts, keep
        self._repeats = None

    def repeats(self):
        if self._repeats is None:
            times = Counter(chain.from_iterable(self.firsts))
            self._begins, self._repeats, n = {}, {}, 1
            for start, kept in zip(self._ends, self.kept):
                # a kept part begins with the end of the marker's line
                for line in kept.split('\n'):
                    if start in times:
                        self._begins[n] = start
                        self._repeats[n] = times[start]
                    start += len(line) + 1
                    n += 1
        return self._repeats

    def _is_first(self, n):
        return n in self.repeats()

    def without(self, lines):
        self.repeats()
        return _short_log(self.whole, keep=self.keep.union(self._begins[n] for n in lines if n in self._begins))

    def restore(self, text, scrub):
        done = text.split('\n' + self.mark)
        if len(done) != len(self.kept):
            return None
        firsts = set().union(*self.firsts)
        new = {}                                # what stands in front of the process, and behind it
        for start, before, after in zip(self._ends, self.kept, done):
            if before == after:
                continue
            before, after = before.split('\n'), after.split('\n')
            if len(before) != len(after):
                return None
            for a, b in zip(before, after):
                if a != b and start in firsts:
                    time, process = _LOG_RE.match('\n' + a + '\n').group(1, 4)
                    if not b.startswith(time + ' '):
                        return None
                    front, middle, behind = b[len(time):], '', ''
                    if process:
                        front, middle, behind = front.partition('[%s]' % process)
                        if not middle or '[' in front:
                            return None
                    new[start] = front, behind
                start += len(a) + 1
        out = [done[0]]
        for run, firsts, after in zip(self.rows, self.firsts, done[1:]):
            if not new.keys().isdisjoint(firsts):
                lines = []
                for m, first in zip(_LOG_RE.finditer(run + '\n'), firsts):
                    if first in new:
                        front, behind = new[first]
                        time, process = m.group(1, 4)
                        lines.append('\n%s%s%s%s' % (time, front, '[%s]' % process if process else '', behind))
                    else:
                        lines.append(m.group())
                run = ''.join(lines)
            out += run, after
        return ''.join(out)
