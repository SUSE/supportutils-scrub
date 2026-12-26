"""The hierarchical domain map is a pure function of the set of domains, and
the accounts of pam.txt are numbered in its order.

Ties in the sort (same label count) used to fall back to set iteration
order, which depends on the per-process hash seed: the same capture got
'com' -> aaa in one run and 'lan' -> aaa in the next."""

import random

from supportutils_scrub.pipeline import build_hierarchical_domain_map, extract_usernames

DOMAINS = ["internal.lan", "example.com", "corp.example.com", "gateway.internal.lan",
           "dbserver.corp.example.com", "appnode1.corp.example.com", "zeta.org", "alpha.net"]


def test_same_domains_any_order_same_map():
    maps = set()
    for seed in range(12):
        order = list(DOMAINS)
        random.Random(seed).shuffle(order)
        d, t = build_hierarchical_domain_map(order, {})
        maps.add((tuple(sorted(d.items())), tuple(sorted(t.items()))))
    assert len(maps) == 1


def test_letters_an_output_holds_stand_for_no_other_top_level_domain():
    assert build_hierarchical_domain_map({"zeta.org"}, {}, {"dom1", "aaa"}) == ({"zeta.org": "dom2.aab"}, {"org": "aab"})


def test_accounts_are_numbered_in_the_order_of_the_file(tmp_path):
    names = ["zeta%02d" % (7 * i % 20) for i in range(20)]
    (tmp_path / "pam.txt").write_text("# /usr/bin/getent passwd\n" + "".join(
        "%s:x:%d:100::/home/%s:/bin/bash\n" % (name, 2000 + i, name) for i, name in enumerate(names)))
    assert list(extract_usernames([str(tmp_path / "pam.txt")], [], {}).items()) == [
        (name, "user%d" % i) for i, name in enumerate(names, 1)]
