# trie_re.py — build a prefix-trie regex from many literal strings.
#
# A flat alternation `a|b|c|...` makes Python's `re` try every alternative at
# every position (O(N) per position, lots of backtracking). Factoring the
# strings into a trie and emitting `(?:...)` groups + character classes lets the
# C regex engine dispatch on the next character, which is dramatically faster for
# large keyword sets — while matching exactly the same set of strings.

import re
from itertools import groupby
from operator import itemgetter
from os.path import commonprefix


def _pattern(words):
    """words: sorted, each once."""
    alt = []
    cc = []
    for _, group in groupby(filter(None, words), itemgetter(0)):
        group = list(group)
        if len(group) > 1:
            run = commonprefix([group[0], group[-1]])
            alt.append(re.escape(run) + _pattern([w[len(run):] for w in group]))
        elif len(group[0]) > 1:
            alt.append(re.escape(group[0]))
        else:
            cc.append(re.escape(group[0]))

    if cc:
        alt.append(cc[0] if len(cc) == 1 else "[" + "".join(cc) + "]")

    result = alt[0] if len(alt) == 1 else "(?:" + "|".join(alt) + ")"
    return result if words[0] else "(?:" + result + ")?"


def build_trie_pattern(words):
    """Return a regex string matching exactly the given literal words."""
    # an empty word would match at every position
    words = sorted({w for w in words if w})
    return _pattern(words) if words else None
