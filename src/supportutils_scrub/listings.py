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
# of the first of them. With numbers, nearly all do: a line then repeats one that
# has other numbers in the same places, which are no part of a name and do not
# stand behind a word for a login or a secret. verify does without: it checks this.

import re
from array import array
from bisect import bisect_left
from collections import Counter, defaultdict
from functools import lru_cache
from itertools import accumulate, chain
from operator import itemgetter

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

_LOG = (r'\n(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d{1,9})?(?:Z|[+-]\d\d:?\d\d)?|[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d(?:\.\d{1,9})?%s)'
        r'( +[^ \n]+)(?:([^\n\[]*)\[(\d{1,7})\])?([^\n]*)(?=\n)')
_LOG_RE = re.compile(_LOG % '')
_TIMED_RE = re.compile(_LOG % r'|\d\d:\d\d:\d\d')       # the rows of sar too
# The line behind one that ends so is read: it may be what this one speaks of.
_LEADS_RE = re.compile(
    r'(?i)(?:[^\w.)\]}>;!/%*]|(?:pass\w*|pwd|secret|token|key|users?|login|hosts?|domain|name|for|by|from|to|is))[\s"\']*\Z')
# a row of a list or a block, which is what the line above makes of it
_BELOW_RE = re.compile(r'(?: ?[^\s:]*:)?(?:\s\s|\s*[-*\t"\'}\]])')
# what a term looks like that can lie in the time or the process, or across their end
_IN_TIME_RE = re.compile(r'(?i)[\d:.,+\[\] tz-]{1,40}|jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec')
_ACROSS_RE = re.compile(r'(?i)[\dz:.+-]*[\dz] |.*(?:\[\d|\d\])')
_LOG_WORTH = 1 << 16

# A number or a time that stands alone, without its unit
_NUMBER_RE = re.compile(
    r'(?<![^\s=(\[,;|<>"\'#])(\d{4}-\d\d-\d\d(?:[T ]\d\d:\d\d:\d\d(?:[.,]\d{1,9})?(?:Z|[+-]\d\d:?\d\d)?)?|\d\d:\d\d:\d\d(?:[.,]\d{1,9})?|\d+(?:\.\d+)?)'
    r'(?:[kKMGT]?i?B|[mnu]?s)?(?![^\s=)\],;|<>"\'%.:])(?![.:][^\s])'
    r'|(?<=audit\()(\d+\.\d+:\d+)(?=\))|(?<= port )(\d+:\d+)(?=:)|(?<= session-)(\d+)(?=\.scope)', re.A)
_NAMED_RE = re.compile(
    r'(?i)pass|pwd|secret|token|credential|key|\bpin\b|code|seria|\bs/?n\b|user|log[io]n|logname|acc(?:oun)?t\b|account|sudo|\bsu\b|customer|phone')
_COUNTED = (' port ', ' Session ', ' session ', ' pid ', ' session-')
# a term that a number can be in, or a part of one
_NUMERIC_RE = re.compile(r'(?:\A|[\s=(\[,;|<>"\'#])\d+(?:\.\d+)?(?:[kmgt]?i?b|[mnu]?s)?(?:\Z|[\s=)\],;|<>"\'%]|[.:](?:\Z|\s))')
_ADDRESS_RE = re.compile(r'[\da-f]*(?:[:.][\da-f]*){3,}(?:/\d+)?')
_NO_DIGITS = bytes(48 if 48 <= c < 58 else c for c in range(256))        # to 0


def _parts(row):
    return row.replace(' ', '/').split('/')


def _places(row):
    """_parts() of a row; the last one of a path has a blank behind it."""
    return (row + ' ').replace(' ', ' /').split('/')[:-1]


def _spelled(text):
    return text.lower().replace('--', '-')      # LVM doubles the '-' of a name


def shorten(text, terms=(), numbers=False):
    """The text without these rows, as a Listing; None when that is not worth it,
    or when one of the terms is in it that more than one part can hold.
    numbers: a line of a log repeats one with other numbers."""
    listed = text.count('/sys/') + text.count('/proc/') >= _WORTH
    if not listed and len(text) < _LOG_WORTH:
        return None
    # beside the marker of a key every line may be a part of it, and the place
    # of a header says whether the text was scrubbed before
    if '-----BEGIN ' in text or '-----END ' in text or text.find('processed by supportutils-scrub', 1000) != -1:
        return None
    terms = list(terms)
    return listed and _short_listing(text, terms) or (_short_rows if numbers else _short_log)(text, terms)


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


def _study(row):
    """What the shape of a line says of every line like it: (what takes its host
    and the digits that must be the same out of it, whether it goes on with the
    line above, whether it leads nowhere). None for what is no line of a log."""
    m = _TIMED_RE.match('\n' + row + '\n')
    if not m:
        return None
    said, at = m.group(5), m.start(5) - 1
    free = [(0, m.end(1) - 1)]
    if m.group(4):
        free.append((m.start(4) - 1, m.end(4) - 1))
    for n in _NUMBER_RE.finditer(said):
        start, stop = n.span(n.lastindex)
        if said.endswith(_COUNTED, 0, start) or not _NAMED_RE.search(said, max(0, start - 30), start):
            free.append((at + start, at + stop))
    host = slice(m.start(2) - 1, m.end(2) - 1)
    same = []
    for (_, start), (stop, _) in zip(free, free[1:] + [(len(row), 0)]):
        digits = [d.start() for d in re.finditer('[0-9]', row[start:stop])]
        if digits:
            same.append(slice(start + digits[0], start + digits[-1] + 1))
    # of one place itemgetter makes no tuple
    return itemgetter(host, *same or [host]), bool(_BELOW_RE.match(said)), not _LEADS_RE.search(said[-30:])


# {shape of a line: what _study() says of it}: the pieces of a log share theirs
_shapes = {}
_MAX_SHAPES = 1 << 14


@lru_cache(1 << 16)
def _is_numeric(term):
    term = term.lower()
    return bool(re.search('[0-9]', term) and not _ADDRESS_RE.fullmatch(term)
                and (in_time(term) or _NUMERIC_RE.search(term)))


def _lines_with(terms, text):
    """Where the lines begin that hold a term which a number can be a part of."""
    terms = {term.lower() for term in filter(_is_numeric, terms)}
    low = text.lower() if terms else ''
    return {text.rfind('\n', 0, m.start()) + 1 for term in terms if term in low
            for m in re.finditer(re.escape(term), text, re.I)}


def _short_rows(text, terms=()):
    """_short_log() where a line repeats one with other numbers."""
    if len(text) < _LOG_WORTH or any('\n' in term for term in terms):
        return None
    try:
        shape, shapes, odd = text.encode('latin-1'), _shapes, False
    except UnicodeEncodeError:              # a ? can be any character: such a shape is this text's own
        shape, shapes, odd = text.encode('latin-1', 'replace'), {}, True
    shape = shape.translate(_NO_DIGITS)
    if b'00:00:00' not in shape:
        return None
    rows, forms = text.split('\n'), shape.split(b'\n')
    if sum(map(len, set(forms))) > len(text) - (len(text) >> 3):    # a line repeats one of its shape
        return None
    ends = list(accumulate(map(len, rows)))         # without the line ends
    read = _lines_with(terms, text)
    hosts, known = {}, set()                # known: three lines make a host known
    seen = defaultdict(dict)
    cuts, firsts = [], []                   # firsts: where the line begins that one repeats
    above, plain, waits, last = None, False, None, -1
    for i, (row, form) in enumerate(zip(rows, forms)):
        try:
            says = shapes[form]
        except KeyError:
            says = shapes[form] = _study(row)
        if says is None or not i:
            plain, waits = False, None
            continue
        if waits is not None:               # the line in front of another text is read
            if last != i - 2:
                cuts.append(i - 1)
                firsts.append([])
            firsts[-1].append(waits)
            last, waits = i - 1, None
        pick, below, nowhere = says
        key = pick(row)
        host = key[0]
        if read and ends[i - 1] + i in read or odd and b'?' in form:
            key = row
        line = (above, key) if below else key
        above = pick, key
        alike = seen[pick]
        first = alike.get(line)
        if first is None:
            alike[line] = ends[i - 1] + i
        elif plain and host in known:
            waits = first
        if waits is None and host not in known:
            hosts[host] = hosts.get(host, 0) + 1
            if hosts[host] > 2:
                known.add(host)
        plain = nowhere
    if len(shapes) > _MAX_SHAPES:
        shapes.clear()
    cuts = [[ends[i - 1] + i - 1, ends[i + len(run) - 1] + i + len(run) - 1] for i, run in zip(cuts, firsts)]
    if sum(b - a for a, b in cuts) < len(text) >> 3:
        return None
    return Rows(text, cuts, firsts)


def _plan(before, after):
    """What was changed in before, as [(start, end, what stands there now, what
    did before)]: so a line with other numbers is made. None: a number was changed."""
    old, new = ([m.span(m.lastindex) for m in _NUMBER_RE.finditer(row)] for row in (before, after))
    if [before[a:b] for a, b in old] != [after[a:b] for a, b in new]:
        return None
    plan, end, stop = [], 0, 0
    for (a, b), (c, d) in zip(old + [(len(before),) * 2], new + [(len(after),) * 2]):
        if before[end:a] != after[stop:c]:
            plan.append((end, a, after[stop:c], before[end:a]))
        end, stop = b, d
    return plan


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


class Rows(Listing):
    """The same where a line repeats one with other numbers."""

    def __init__(self, text, cuts, firsts):
        super().__init__(text, cuts, ())
        self.firsts = firsts

    def restore(self, text, scrub):
        done = text.split('\n' + self.mark)
        if len(done) != len(self.kept):
            return None
        firsts, plans = set().union(*self.firsts), {}
        for start, before, after in zip(self._ends, self.kept, done):
            if before != after:
                before, after = before.split('\n'), after.split('\n')
                if len(before) != len(after):
                    return None
                for a, b in zip(before, after):
                    if a != b and start in firsts:
                        plans[start] = _plan(a, b)
                    start += len(a) + 1
        out = [done[0]]
        for run, firsts, after in zip(self.rows, self.firsts, done[1:]):
            if not plans.keys().isdisjoint(firsts):
                rows = run.split('\n')
                for i, first in enumerate(firsts, 1):
                    if first in plans:
                        if plans[first] is None:
                            return None
                        row, end, made = rows[i], 0, []
                        for a, b, new, was in plans[first]:
                            if row[a:b] != was:             # more than its numbers is not the same
                                return None
                            made += row[end:a], new
                            end = b
                        rows[i] = ''.join(made) + row[end:]
                run = '\n'.join(rows)
            out += run, after
        return ''.join(out)
