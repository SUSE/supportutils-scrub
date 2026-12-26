# fastsub.py -- run a regex only where it can match.
#
# Python's `re` walks the text one position at a time unless the pattern
# starts with a plain literal, so a pattern like (?i)(?:password|token)...
# costs 10-50 MB/s whether or not the text holds a single secret. A plain
# substring search (str.find, str.count) runs at about 2 GB/s. This module
# reads a compiled pattern's parse tree once and derives, when it can:
#
#   first     literals one of which every match STARTS with
#   required  literals one of which every match CONTAINS
#   one_line  the pattern cannot consume a newline
#
# gsub() then gives exactly the result of pattern.sub(repl, text) while only
# running the pattern
#   - at the positions where a `first` literal occurs (any pattern), or
#   - on the lines that hold a `required` literal (one_line patterns),
# and not at all when no literal occurs. Whenever nothing can be derived or
# the literals are too frequent to pay off, it falls back to pattern.sub. The
# pattern itself
# is never changed, so the result is the same by construction and the choice
# is only about speed.
#
# The parse tree comes from the private re parser; if that is missing or
# changes shape, every plan is simply "fall back".

import io
import re

try:                                    # Python 3.11+
    from re import _parser as _sre_parse, _constants as _c
except ImportError:                     # Python 3.6 - 3.10
    import sre_parse as _sre_parse
    import sre_constants as _c

from supportutils_scrub.scrubber import AFTER_ESCAPE, in_pseudonym
from supportutils_scrub.trie_re import build_trie_pattern

_MAX_SET = 64          # strings one exact set may hold while being built
_MAX_NEEDLES = 20      # literals worth a pass each over the text
# The non-ASCII characters `re` takes for an ASCII letter when it ignores
# case, as a literal and inside a class such as [A-Za-z0-9]: dotted capital I
# and dotless i for i, long s for s, the Kelvin sign for k. There are exactly
# these four (tests/test_fastsub.py asks the running `re` about every code
# point). In the lowercase copy each becomes its letter, so the copy says
# what a case-insensitive pattern would see. The first is also the one
# character lower() makes longer.
_IRREGULAR = (('\u0130', 'i'), ('\u0131', 'i'), ('\u017f', 's'), ('\u212a', 'k'))

_ZERO_WIDTH = {_c.AT, _c.ASSERT, _c.ASSERT_NOT}
_REPEATS = {_c.MAX_REPEAT, _c.MIN_REPEAT}
if hasattr(_c, 'POSSESSIVE_REPEAT'):
    _REPEATS.add(_c.POSSESSIVE_REPEAT)
_ATOMIC = getattr(_c, 'ATOMIC_GROUP', None)


if hasattr(str, 'isascii'):
    _is_ascii = str.isascii
else:                                    # Python 3.6
    def _is_ascii(s):
        try:
            s.encode('ascii')
        except UnicodeEncodeError:
            return False
        return True


def fold(text):
    """A lowercase copy of text with the same indices: an ASCII literal
    occurs in it exactly where a case-insensitive pattern would match that
    literal in text. (None is kept for a length that does not come out the
    same; no known character does that.) The last result is remembered: a
    chain of passes that change nothing keeps handing the same object over."""
    if _aside and text is _aside[0]:
        _fold_memo[:] = _aside
        del _aside[:]
    if text is _fold_memo[0]:
        return _fold_memo[1]
    if _fold_memo[0] and len(text) < min(_MEMO_MIN, len(_fold_memo[0]) // 2):
        # a value handed over by a callback: not worth displacing the file
        return _fold(text)
    low = _fold(text)
    _aside[:] = _fold_memo if _fold_memo[0] and len(text) < len(_fold_memo[0]) // 2 else ()
    _fold_memo[:] = text, low, {}, None, None, 0
    return low


def _fold(text):
    if _is_ascii(text):
        low = text.lower()
    else:
        for ch, letter in _IRREGULAR:
            if ch in text:
                text = text.replace(ch, letter)
        # Block by block. lower() on a text with one non-ASCII character
        # goes character by character through a work buffer of 12 bytes per
        # character (a 32 MB segment: 128 MB touched); a block cut out of
        # it that holds none is plain ASCII again and takes the fast path.
        # A log with a few stray bytes is all but made of such blocks.
        low = ''.join([text[i:i + _FOLD_BLOCK].lower()
                       for i in range(0, len(text), _FOLD_BLOCK)])
        if len(low) != len(text):
            low = None
    return low


def foldable(words):
    """True when a lowercase copy says of every letter of the words what a
    case-insensitive pattern would say: ASCII and the Latin letters."""
    return all(ch < '\x80' or '\xc0' <= ch < '\u0130' for ch in set(''.join(words)))


# text, its lowercase copy, {literal: its places in that copy, or how many},
# its words, those in pieces, and how often they would have helped so far
_fold_memo = [None, None, {}, None, None, 0]
# the same of a longer text while a part of it is read
_aside = []


# Greek letters with two lowercase forms: the s at the end of a word, those of
# mathematics, and the micro sign, which is an m
_TWINS = str.maketrans('\u00b5\u03c2\u03d0\u03d1\u03d5\u03d6\u03f0\u03f1\u03f5',
                       '\u03bc\u03c3\u03b2\u03b8\u03c6\u03c0\u03ba\u03c1\u03b5')


def key(matched):
    """The lowercase form of what a case-insensitive pattern matched, as the
    word list it was built from spells it. lower() is not that for the four
    characters above: `re` matches a dotless i for the i of a name, and
    lower() leaves it a dotless i, which no list holds."""
    low = _fold(matched)
    low = matched.lower() if low is None else low
    return low if _is_ascii(low) else low.translate(_TWINS)


_MEMO_MIN = 4096
_FOLD_BLOCK = 1 << 16


def forget():
    """Drop the remembered text (it can be tens of MB)."""
    del _aside[:]
    _fold_memo[:] = None, None, {}, None, None, 0


# --- pattern analysis -------------------------------------------------------

def _sub_items(av):
    """The inner sequence of a SUBPATTERN node, across re versions."""
    return av[-1]


def _product(a, b):
    out = {x + y for x in a for y in b}
    return out if len(out) <= _MAX_SET else None


def _exact(op, av):
    """The finite set of lowercase strings a node can match, or None."""
    if op in _ZERO_WIDTH:
        return {''}
    if op is _c.LITERAL:
        return {chr(av).lower()} if av < 128 else None
    if op is _c.IN:
        out = set()
        for iop, iav in av:
            if iop is not _c.LITERAL or iav >= 128:
                return None
            out.add(chr(iav).lower())
        return out if len(out) <= 4 else None
    if op is _c.BRANCH:
        out = set()
        for alt in av[1]:
            s = _exact_seq(alt)
            if s is None:
                return None
            out |= s
        return out if len(out) <= _MAX_SET else None
    if op is _c.SUBPATTERN or op is _ATOMIC:
        return _exact_seq(_sub_items(av) if op is _c.SUBPATTERN else av)
    if op in _REPEATS:
        lo, hi, sub = av
        if (lo, hi) == (0, 1):
            s = _exact_seq(sub)
            return None if s is None else s | {''}
        if lo == hi == 1:
            return _exact_seq(sub)
    return None


def _exact_seq(seq):
    cur = {''}
    for op, av in seq:
        s = _exact(op, av)
        if s is None:
            return None
        cur = _product(cur, s)
        if cur is None:
            return None
    return cur


def _score(s):
    return (min(len(x) for x in s), '.' not in s, -len(s))    # a dot is on every line


def _runs(seq):
    """(index, set) for each maximal run of exact nodes in a sequence."""
    runs = []
    cur, start = None, 0
    for i, (op, av) in enumerate(seq):
        s = _exact(op, av)
        nxt = None if s is None else (_product(cur, s) if cur is not None else s)
        if nxt is None:
            if cur is not None:
                runs.append((start, cur))
            # an exact node that only overflowed the product starts a new run
            cur, start = (s, i) if s is not None else (None, i + 1)
        else:
            if cur is None:
                start = i
            cur = nxt
    if cur is not None:
        runs.append((start, cur))
    return runs


def _required(seq):
    """Literals one of which every match of seq contains, or None."""
    best = None
    for _i, s in _runs(seq):
        if '' in s:
            continue
        if best is None or _score(s) > _score(best):
            best = s
    for op, av in seq:
        s = None
        if op is _c.BRANCH:
            s = set()
            for alt in av[1]:
                r = _required(alt)
                if r is None:
                    s = None
                    break
                s |= r
        elif op is _c.SUBPATTERN:
            s = _required(_sub_items(av))
        elif op is _ATOMIC:
            s = _required(av)
        elif op in _REPEATS and av[0] >= 1:
            s = _required(av[2])
        elif op is _c.ASSERT and av[0] > 0:
            s = _required(av[1])
        if s and len(s) <= _MAX_SET and (best is None or _score(s) > _score(best)):
            best = s
    return best


def _first(seq):
    """Literals one of which every match of seq starts with, or None."""
    if not seq:
        return None
    runs = _runs(seq)
    if runs and runs[0][0] == 0 and '' not in runs[0][1]:
        return runs[0][1]
    # leading zero-width nodes, then one non-exact node we can look into
    i = 0
    while i < len(seq) and seq[i][0] in _ZERO_WIDTH:
        i += 1
    if i >= len(seq):
        return None
    op, av = seq[i]
    if op is _c.SUBPATTERN:
        return _first(list(_sub_items(av)))
    if op is _ATOMIC:
        return _first(list(av))
    if op is _c.BRANCH:
        out = set()
        for alt in av[1]:
            f = _first(list(alt))
            if f is None:
                return None
            out |= f
        return out if len(out) <= _MAX_SET else None
    if op in _REPEATS and av[0] >= 1:
        return _first(list(av[2]))
    return None


def _in_has_newline(items):
    negate = False
    hit = False
    for iop, iav in items:
        if iop is _c.NEGATE:
            negate = True
        elif iop is _c.LITERAL:
            hit = hit or iav == 10
        elif iop is _c.RANGE:
            hit = hit or iav[0] <= 10 <= iav[1]
        elif iop is _c.CATEGORY:
            if iav in (_c.CATEGORY_DIGIT, _c.CATEGORY_WORD, _c.CATEGORY_NOT_SPACE):
                pass
            else:                        # \s, \D, \W and anything unknown
                hit = True
        else:
            hit = True
    return hit != negate


def _crosses_lines(seq, flags, anchors_only=False):
    """True when a match of seq could consume a newline, or when matching it
    against one line alone could differ from matching it in the full text.
    anchors_only: seq sits in a lookaround that sees at most the newline
    ending the line, so only an end-of-text anchor can tell the two apart."""
    for op, av in seq:
        if op is _c.AT:
            if av is _c.AT_END_STRING:
                return True
            if av is _c.AT_END and not flags & re.MULTILINE:
                return True
        elif op is _c.BRANCH:
            if any(_crosses_lines(alt, flags, anchors_only) for alt in av[1]):
                return True
        elif op is _c.SUBPATTERN:
            f = flags
            if len(av) == 4:
                f = (flags | av[1]) & ~av[2]
            if _crosses_lines(_sub_items(av), f, anchors_only):
                return True
        elif op is _ATOMIC:
            if _crosses_lines(av, flags, anchors_only):
                return True
        elif op in _REPEATS:
            if _crosses_lines(av[2], flags, anchors_only):
                return True
        elif op in (_c.ASSERT, _c.ASSERT_NOT):
            direction, sub = av
            # A lookbehind sees the real text. A lookahead sees its line and
            # the newline that ends it: one character far it may match
            # anything, further it must stay on the line.
            narrow = direction < 0 or sub.getwidth()[1] <= 1
            if _crosses_lines(sub, flags, anchors_only or narrow):
                return True
        elif op is _c.GROUPREF_EXISTS:
            if any(b is not None and _crosses_lines(b, flags, anchors_only)
                   for b in av[1:]):
                return True
        elif anchors_only or op is _c.GROUPREF:
            pass
        elif op is _c.LITERAL:
            if av == 10:
                return True
        elif op is _c.NOT_LITERAL:
            if av != 10:
                return True
        elif op is _c.ANY:
            if flags & re.DOTALL:
                return True
        elif op is _c.IN:
            if _in_has_newline(av):
                return True
        else:
            return True
    return False


_STEM = 4


def _stems(needles):
    """Literals sharing their first _STEM characters, replaced by what they
    have in common: one pass over the text instead of one each. Whatever
    starts with or contains the longer literal does so with the shorter."""
    groups = {}
    for n in needles:
        groups.setdefault(n[:_STEM], []).append(n)
    out = set()
    for key, group in groups.items():
        if len(key) < _STEM or len(group) == 1:
            out.update(group)
            continue
        common = min(group)
        last = max(group)
        i = 0
        while i < len(common) and common[i] == last[i]:
            i += 1
        out.add(common[:i])
    return out


def _clean(needles, prefix_only):
    """Drop a literal another one already implies; None when not worth it."""
    if not needles or '' in needles:
        return None
    needles = _stems(needles)
    keep = []
    for n in sorted(needles, key=len):
        if prefix_only:
            implied = any(n.startswith(k) for k in keep)
        else:
            implied = any(k in n for k in keep)
        if not implied:
            keep.append(n)
            if len(keep) > _MAX_NEEDLES:
                return None
    return tuple(sorted(keep))


def literals(words):
    """Lowercase start literals for a pattern built from a word list, or
    None when they cannot serve (a non-ASCII word, an empty one, too many)."""
    words = {w.lower() for w in words}
    if not words or '' in words or max(''.join(words)) > '\x7f':
        return None
    first = _clean(words, True)
    # A long list (hundreds of accounts) usually shares a few beginnings:
    # the longest ones that fit are still where every match starts.
    for k in (6, 5, 4, 3, 2):
        if first is not None:
            break
        if all(len(w) >= k for w in words):
            first = _clean({w[:k] for w in words}, True)
    return first


class Plan:
    __slots__ = ('first', 'required', 'one_line', 'jumps', 'runs')

    def __init__(self, first=None, required=None, one_line=False, jumps=False):
        self.first = first
        self.required = required
        self.one_line = one_line
        self.jumps = jumps              # `re` goes from one start to the next by itself
        # of every literal the longest run of letters
        self.runs = [max(_RUN_RE.findall(n) or [''], key=len) for n in required or first or ()]


_NO_PLAN = Plan()
_plans = {}             # by id(): a pattern's hash is worked out from all its code each time


def plan(rx):
    """The Plan for a compiled pattern (cached)."""
    known = _plans.get(id(rx))
    if known is None:
        try:
            p = _analyse(rx)
        except Exception:
            p = _NO_PLAN
        known = _plans[id(rx)] = p, rx           # which keeps the id its own
    return known[0]


def _analyse(rx):
    if not isinstance(rx.pattern, str) or rx.flags & (re.LOCALE | re.VERBOSE):
        return _NO_PLAN
    tree = _sre_parse.parse(rx.pattern, rx.flags)
    state = getattr(tree, 'state', None) or getattr(tree, 'pattern')
    flags = state.flags
    seq = list(tree)
    if tree.getwidth()[0] < 1:
        return _NO_PLAN                 # could match the empty string
    first = _clean(_first(seq), True)
    required = _clean(_required(seq), False)
    op, av = seq[0]
    while op is _c.SUBPATTERN and not av[1] and _sub_items(av):
        op, av = _sub_items(av)[0]
    jumps = op is _c.LITERAL and not flags & re.IGNORECASE
    return Plan(first, required, not _crosses_lines(seq, flags), jumps)


# --- substitution -----------------------------------------------------------

def _counts(low):
    """{literal: where it occurs, or how often} for low; kept with the remembered
    text so the patterns of one pass, and passes that change nothing, look once."""
    return _fold_memo[2] if low is _fold_memo[1] else {}


# Once so many literals were looked for in one text, a list of its words says
# faster of most others that they are not in it.
_MANY = 20
_MAX_WORDS = 1 << 18
_LETTERS = bytes(c if 97 <= c <= 122 else 32 for c in range(256))
_MARKS = '0123456789!"#$%&\'()*+,-./:;<=>?@[\\]^_`{|}~'
_RUN_RE = re.compile('[a-z]{1,64}|[' + re.escape(_MARKS) + ']')
# ... and what stands between digits, slashes and line ends: words with their
# marks and blanks (a blank as \x7f, since split() cuts there)
_BETWEEN = frozenset(map(chr, range(32))) | set('/0123456789')
_PIECES = bytes(32 if chr(c) in _BETWEEN else 127 if c == 32 else c for c in range(256))
_PIECE_RE = re.compile('[!-.:-\x7f]{1,64}')
_literal_runs = {}


def _distinct(low, table):
    """What is left between the blanks of low behind table, each once in one
    string; None when that is too much, as in base64, or no shorter than low."""
    found, size = set(), 0
    for i in range(0, len(low), _FOLD_BLOCK):
        # 64 more, for one that crosses the end of the block
        more = set(low[i:i + _FOLD_BLOCK + 64].encode('utf-8', 'replace').translate(table).split()) - found
        found |= more
        size += sum(map(len, more))
        if len(found) > _MAX_WORDS or size > max(i, 1 << 21) >> 2:
            return None
    return b' '.join(found).decode('utf-8', 'replace')


def _words(low, pieces=None):
    """The distinct runs of letters in low and the other characters it holds, in
    one string: a few percent of its length. low itself when they are too many."""
    words = _distinct(low if pieces is None else pieces, _LETTERS)
    # the marks first: they are asked for most
    return low if words is None else ''.join(filter(low.__contains__, _MARKS)) + words


def lacks(low, literal):
    """True when the words of low (see fold) say that it does not hold the
    literal in any case. False says nothing."""
    if low is None or low is not _fold_memo[1]:
        return False
    if _fold_memo[5] < _MANY:
        _fold_memo[5] += 1
        if _fold_memo[5] == _MANY:
            _fold_memo[4] = _distinct(low, _PIECES)
            _fold_memo[3] = _fold_memo[3] or _words(low, _fold_memo[4])
    words, pieces = _fold_memo[3:5]
    if words is None:
        return False
    if literal not in _literal_runs:
        low_ = literal.lower()
        _literal_runs[literal] = _RUN_RE.findall(low_), _PIECE_RE.findall(low_.replace(' ', '\x7f'))
    runs_, pieces_ = _literal_runs[literal]
    for run in runs_:
        if run not in words:
            return True
    if pieces is not None:
        for piece in pieces_:
            if piece not in pieces:
                return True
    return False


_KEEP = 2048


def _places(low, literal):
    """Where the literal occurs in low, or only how often when that is too often
    to keep."""
    at, i = [], low.find(literal)
    while i != -1:
        if len(at) == _KEEP:
            return _KEEP + low.count(literal, i)
        at.append(i)
        i = low.find(literal, i + 1)
    return at


def _count(low, needles, budget):
    """Occurrences of all needles, or -1 once they exceed budget."""
    total = 0
    seen = _counts(low)
    for n in needles:
        at = seen.get(n)
        if at is None:
            at = seen[n] = () if lacks(low, n) else _places(low, n)
        total += at if isinstance(at, int) else len(at)
        if total > budget:
            return -1
    return total


_ALNUMS = bytes(c if 97 <= c <= 122 or 48 <= c <= 57 else 32 for c in range(256))
_GAP_RE = re.compile('[^a-z0-9]')


def runs(low):
    """The distinct runs of letters and digits in low, as bytes, and an empty
    one. None when they are too many."""
    found, i = {b''}, 0
    while i < len(low):
        gap = _GAP_RE.search(low, i + _FOLD_BLOCK)
        end = gap.start() if gap else len(low)
        found.update(low[i:end].encode('utf-8', 'replace').translate(_ALNUMS).split())
        if len(found) > _MAX_WORDS:
            return None
        i = end
    return found


def loose_runs(text, low):
    """runs(low), with what is left of one behind an escape (AFTER_ESCAPE) or
    a 0x that it may begin with; behind the m of a colour, which may stand
    anywhere in it, 99 characters at most. None too for a text with a
    character that is a letter only where case is ignored."""
    found = None if any(ch in text for ch, _ in _IRREGULAR) else runs(low)
    if found is not None:
        joined = b' ' + b' '.join(found)
        if low is _fold_memo[1]:
            _fold_memo[3] = _words(''.join(filter(low.__contains__, _MARKS)) + joined.decode())
        for rx in (rb' (?:[nrtmk]|0x|x[0-9a-f]{2}|u[0-9a-f]{4}|[0-9a-f]{2})([a-z0-9]+)', rb' 0[0-3][0-7]([a-z0-9]+)',
                   rb'm(?<=\dm)(?=([a-z0-9]{1,99}))'):
            found.update(re.findall(rx, joined))
    return found


def _positions(low, needles):
    """Where the needles occur, ascending. A position two needles share is
    listed twice; the walkers below pass over a repeat. (A set to drop them
    cost more memory than the text when a literal was on every line.)"""
    hits = []
    add = hits.append
    find = low.find
    seen = _counts(low)
    for n in needles:
        at = seen.get(n)
        if at is None:
            at = seen[n] = () if lacks(low, n) else _places(low, n)
        if not isinstance(at, int):
            hits += at
            continue
        i = find(n)
        while i != -1:
            add(i)
            i = find(n, i + 1)
    hits.sort()
    return hits


def line_spans(text, positions):
    """(start, end) of each line holding one of the sorted positions; end is
    past the line's newline."""
    spans = []
    end = 0
    rfind, find, size = text.rfind, text.find, len(text)
    for p in positions:
        if p < end:
            continue
        start = rfind('\n', 0, p) + 1
        nl = find('\n', p)
        end = size if nl == -1 else nl + 1
        spans.append((start, end))
    return spans


def _apply(repl, m):
    return repl(m) if callable(repl) else m.expand(repl)


def _rebuild(text, edits):
    out = io.StringIO()         # a list of the pieces took more memory than the text
    pos = 0
    for start, end, new in edits:
        out.write(text[pos:start])
        out.write(new)
        pos = end
    out.write(text[pos:])
    return out.getvalue()


def _edited(text, edits):
    """text with the (start, end, replacement) edits applied; text itself
    when they change nothing.

    When text is the remembered one, its lowercase copy and its words are
    carried over by the same edits instead of being worked out again: lower()
    on a text with non-ASCII characters goes character by character, and a
    chain of passes that each replace something paid for it every time."""
    edits = [e for e in edits if text[e[0]:e[1]] != e[2]]
    if not edits:
        return text
    new = _rebuild(text, edits)
    if _aside and text is _aside[0]:
        fold(text)
    _text, low, _seen, words, pieces, asked = _fold_memo
    if text is _text and low is not None:
        if not all(_is_ascii(r) for _, _, r in edits):
            return new
        low = _rebuild(low, ((start, end, r.lower()) for start, end, r in edits))
        if words is not None:
            # the replacements, with what they join on to
            more, moved, size = set(), 0, len(low)
            for start, end, r in edits:
                a = start + moved
                b = a + len(r)
                moved = b - end
                least, most = max(a - 64, 0), min(b + 64, size)
                while a > least and low[a - 1] not in _BETWEEN:
                    a -= 1
                while b < most and low[b] not in _BETWEEN:
                    b += 1
                more.add(low[a:b])
            more = ' '.join(more)
            words = _words(more) + ' ' + words
            more = _distinct(more, _PIECES) if pieces is not None else None
            pieces = None if more is None else pieces + ' ' + more
        _fold_memo[:] = new, low, {}, words, pieces, asked
    return new


def sub_at(rx, repl, text, positions):
    """pattern.sub for a pattern whose matches can only start at one of the
    sorted positions."""
    edits = []
    pos = 0
    match = rx.match
    for p in positions:
        if p < pos:
            continue
        m = match(text, p)
        if m is None:
            pos = p + 1                  # also passes over a repeat of p
            continue
        pos = m.end()
        edits.append((p, pos, _apply(repl, m)))
    return _edited(text, edits)


def sub_spans(rx, repl, text, spans):
    """pattern.sub restricted to the given line spans, for a pattern that
    cannot match across a line end."""
    edits = []
    finditer = rx.finditer
    for start, end in spans:
        for m in finditer(text, start, end):
            edits.append((m.start(), m.end(), _apply(repl, m)))
    return _edited(text, edits)


def hint_spans(text, hints):
    """Line spans holding a match of one of the hint patterns, or None when
    there are so many that walking the whole text is cheaper. A hint is a
    cheap pattern (it starts with a literal) that every match of the real
    pattern contains."""
    budget = len(text) >> 7
    positions = []
    for h in hints:
        positions.extend(m.start() for m in h.finditer(text))
        if len(positions) > budget:
            return None
    positions.sort()
    return line_spans(text, positions)


def iter_spans(rx, text, spans):
    """pattern.finditer over the line spans (None: the whole text)."""
    if spans is None:
        return rx.finditer(text)
    return _iter_spans(rx, text, spans)


def _iter_spans(rx, text, spans):
    finditer = rx.finditer
    for start, end in spans:
        for m in finditer(text, start, end):
            yield m


def _route(rx, text, first, required, one_line, jumps=False):
    """How to walk text for rx: ('none',), ('at', positions),
    ('spans', spans) or ('all',)."""
    if first is None and required is None:
        return ('all',)
    low = fold(text)
    if low is None:
        return ('all',)
    size = len(text)
    if required is not None and required != first:
        n = _count(low, required, size >> 7)
        if n == 0:
            return ('none',)
        if n > 0 and first is None and one_line:
            return ('spans', line_spans(text, _positions(low, required)))
    else:
        n = None
    if first is not None:
        # One hit per 32 characters is where a position-by-position walk of
        # the whole text stops being the slower way, one per 1000 where `re`
        # jumps.
        k = _count(low, first, size >> (10 if jumps else 5))
        if k == 0:
            return ('none',)
        if k > 0:
            return ('at', _positions(low, first))
        if n is not None and n > 0 and one_line:
            return ('spans', line_spans(text, _positions(low, required)))
    return ('all',)


LETTERS = frozenset('abcdefghijklmnopqrstuvwxyz')
ALNUM = LETTERS | frozenset('0123456789')
_behind_escape = re.compile(AFTER_ESCAPE).match


class WordList:
    """The words of a list, in any case, behind none of `behind` (but an escape
    may end there), in front of no letter or digit and not in a pseudonym.

    The list is searched in the lowercase copy of a text (see fold), by a
    pattern that starts with the words' first characters: `re` skips every
    position that does not hold one of them instead of trying the pattern
    there. What stands in front is looked at here: a candidate behind one of
    `behind` is passed over and the search goes on one character further, which
    is what the lookbehind does inside the pattern.

    front: what else than an escape a word may follow, as a pattern of no width.
    end: what may not follow it, when that is not any letter or digit."""

    def __init__(self, words, behind, front=None, end='(?![a-z0-9])'):
        self._behind = behind
        self._end = end
        self._escape = AFTER_ESCAPE + ('|' + front if front else '')
        self._front = re.compile(front, re.IGNORECASE).match if front else lambda low, s: None
        self._first = literals(words)
        self._trie = build_trie_pattern(words)
        self._rx = self._low = None
        if self._trie and foldable(words):
            self._low = re.compile('(?:' + self._trie + ')' + end)
            self._words = list(words)

    def sub(self, repl, text):
        """repl(word, found): a word of the list, and how text spells it."""
        if not self._trie:
            return text
        low = fold(text) if self._low else None
        if low is None:
            if self._rx is None:
                self._rx = re.compile('(?:(?<![' + ''.join(sorted(self._behind)) + '])|' + self._escape + ')(?:' + self._trie
                                      + ')' + self._end, re.IGNORECASE)
            return gsub(self._rx, lambda m: m.group() if in_pseudonym(m.string, *m.span())
                        else repl(key(m.group()), m.group()), text, first=self._first)
        # but a text holds only a few of them
        there = self._words
        if len(low) > 64 * len(there):
            there = [w for w in there if not lacks(low, w)]
        starts = None
        if len(there) <= _MAX_NEEDLES and _count(low, there, len(low) >> 5) >= 0:
            starts = iter(_positions(low, there))
        edits = []
        i = 0
        while True:
            if starts is None:
                m = self._low.search(low, i)
            else:
                m = None
                for p in starts:
                    m = self._low.match(low, p) if p >= i else None
                    if m:
                        break
            if m is None:
                break
            s = m.start()
            if s and low[s - 1] in self._behind and not _behind_escape(low, s) and not self._front(low, s):
                i = s + 1
                continue
            i = m.end()
            if not in_pseudonym(text, s, i):
                edits.append((s, i, repl(low[s:i], text[s:i])))
        return _edited(text, edits)


def _ruled_out(p, text):
    """True when the words of text say so of every literal of a Plan: most
    patterns have nothing to find in a small file."""
    if text is not _fold_memo[0] or _fold_memo[3] is None or not p.runs:
        return False
    for run in p.runs:
        if run in _fold_memo[3]:
            return False
    return True


def gsub(rx, repl, text, first=None):
    """pattern.sub(repl, text), skipping the parts of text rx cannot match.

    first: lowercase literals one of which every match starts with, for a
    pattern built at run time from a word list (the caller knows its words;
    a big alternation is not worth analysing)."""
    if first is not None:
        if len(first) > _MAX_NEEDLES:
            return rx.sub(repl, text)
        route = _route(rx, text, first, None, False)
    else:
        p = plan(rx)
        if _ruled_out(p, text):
            return text
        route = _route(rx, text, p.first, p.required, p.one_line, p.jumps)
    how = route[0]
    if how == 'none':
        return text
    if how == 'at':
        return sub_at(rx, repl, text, route[1])
    if how == 'spans':
        return sub_spans(rx, repl, text, route[1])
    return rx.sub(repl, text)


def giter(rx, text, *first):
    """pattern.finditer(text), skipping the parts of text rx cannot match.
    first: as for gsub, of a pattern made for one text; no plan is kept."""
    p = Plan(*first) if first else plan(rx)
    if _ruled_out(p, text):
        return iter(())
    route = _route(rx, text, p.first, p.required, p.one_line, p.jumps)
    how = route[0]
    if how == 'none':
        return iter(())
    if how == 'at':
        return iter_at(rx, text, route[1])
    if how == 'spans':
        return _iter_spans(rx, text, route[1])
    return rx.finditer(text)


def walk(rx, text):
    """rx.finditer(text) by its start literals, however often they occur: for
    a pattern so big that trying it at every position is never cheaper. text
    is searched as it is, so a pattern that ignores case needs fold(text)."""
    first = plan(rx).first
    if first is None:
        return rx.finditer(text)
    return iter_at(rx, text, _positions(text, first))


def iter_at(rx, text, positions):
    pos = 0
    match = rx.match
    for p in positions:
        if p < pos:
            continue
        m = match(text, p)
        if m is None:
            pos = p + 1                  # also passes over a repeat of p
        else:
            pos = m.end()
            yield m
