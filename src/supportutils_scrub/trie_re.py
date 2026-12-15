# trie_re.py — build a prefix-trie regex from many literal strings.
#
# A flat alternation `a|b|c|...` makes Python's `re` try every alternative at
# every position (O(N) per position, lots of backtracking). Factoring the
# strings into a trie and emitting `(?:...)` groups + character classes lets the
# C regex engine dispatch on the next character, which is dramatically faster for
# large keyword sets — while matching exactly the same set of strings.

import re


def _pattern(node):
    # Leaf (only the end-marker): caller emits this branch as a bare character.
    if "" in node and len(node) == 1:
        return None

    alt = []
    cc = []
    optional = False
    for ch in sorted(k for k in node if k != ""):
        # A chain of single children is one literal: recursing once per
        # character went past the recursion limit on a term of 1000 or so
        # characters (a token, a key). Each branch still starts with its
        # own character, so the order of the alternatives changes nothing.
        child, run = node[ch], re.escape(ch)
        while len(child) == 1 and "" not in child:
            (c, child), = child.items()
            run += re.escape(c)
        rec = _pattern(child)
        if rec is None and run == re.escape(ch):
            cc.append(run)
        else:
            alt.append(run + (rec or ""))
    if "" in node:
        optional = True

    if cc:
        alt.append(cc[0] if len(cc) == 1 else "[" + "".join(cc) + "]")

    result = alt[0] if len(alt) == 1 else "(?:" + "|".join(alt) + ")"
    if optional:
        result = "(?:" + result + ")?"
    return result


def build_trie_pattern(words):
    """Return a regex string matching exactly the given literal words."""
    root = {}
    for word in words:
        # an empty word would match at every position
        if not word:
            continue
        node = root
        for ch in word:
            node = node.setdefault(ch, {})
        node[""] = None
    if not root:
        return None
    return _pattern(root)
