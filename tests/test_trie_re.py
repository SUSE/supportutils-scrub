import random
import re
import string

from supportutils_scrub.trie_re import build_trie_pattern


def test_matches_what_a_longest_first_alternation_matches():
    rnd = random.Random(7)
    for _ in range(500):
        alpha = rnd.choice(["ab", "a.b-", string.ascii_lowercase[:5]])
        words = {"".join(rnd.choice(alpha) for _ in range(rnd.randint(1, 8)))
                 for _ in range(rnd.randint(1, 12))}
        trie = re.compile(build_trie_pattern(words))
        flat = re.compile("|".join(re.escape(w) for w in sorted(words, key=len, reverse=True)))
        for _ in range(10):
            text = "".join(rnd.choice(alpha + " ") for _ in range(30))
            assert [m.span() for m in trie.finditer(text)] == \
                [m.span() for m in flat.finditer(text)]


def test_a_term_of_thousands_of_characters():
    # a token or key in the mapping once went past the recursion limit
    words = ["k" + "x" * 5000, "k" + "x" * 4999 + "y", "zz"]
    rx = re.compile(build_trie_pattern(words))
    assert all(rx.fullmatch(w) for w in words)
    assert not rx.fullmatch("k" + "x" * 10)
