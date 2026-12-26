"""The pseudonyms a new mapping hands out: host-1, user1, dom1.<tld>.

host-N because the kernel names SCSI adapters host0, host1 ... (thousands of
lines in an Azure capture); dom from 1 because Xen calls its control domain
dom0. A mapping that holds the older forms keeps them. A pseudonym is never a
name the mapping knows, and a pseudonym read back from scrubbed text is never
learned as a new real name."""
import re

import pytest

from supportutils_scrub.pipeline import (build_chain, build_hierarchical_domain_map, chain_mappings,
                                         extract_hostnames, extract_usernames)
from supportutils_scrub.scrub_config import ScrubConfig
from supportutils_scrub.verify import verify_scrubbed_folder


def test_a_new_mapping_uses_the_short_forms():
    m = {}
    hosts = extract_hostnames([], ["alpha", "beta"], m)
    assert sorted(hosts.values()) == ["host-1", "host-2"]
    users = extract_usernames([], ["jdoe", "asmith"], m)
    assert sorted(users.values()) == ["user1", "user2"]
    doms, tld = build_hierarchical_domain_map({"corp.example", "a.corp.example"}, {})
    assert doms["corp.example"] == "dom1." + tld["example"]
    assert doms["a.corp.example"].endswith("." + doms["corp.example"])


def test_a_mapping_with_the_older_forms_keeps_them():
    m = {"hostname": {"alpha": "hostname_0"}, "user": {"jdoe": "user_0"}}
    hosts = extract_hostnames([], ["alpha", "beta"], m)
    assert hosts == {"alpha": "hostname_0", "beta": "hostname_1"}
    users = extract_usernames([], ["jdoe", "asmith"], m)
    assert users == {"jdoe": "user_0", "asmith": "user_1"}
    doms, _ = build_hierarchical_domain_map({"corp.example"}, {"domain": {"x.test": "domain_0.aaa"},
                                                               "tld_map": {"test": "aaa"}})
    assert doms["corp.example"].startswith("domain_1.")


def test_a_real_name_shaped_like_a_pseudonym_is_never_handed_out():
    m = {}
    hosts = extract_hostnames([], ["host-1", "alpha"], m)
    assert hosts["host-1"] != "host-1"
    assert "host-1" not in hosts.values()
    assert len(set(hosts.values())) == 2
    users = extract_usernames([], ["user1", "jdoe"], {})
    assert "user1" not in users.values() and len(set(users.values())) == 2


def test_a_real_name_spelled_like_a_pseudonym_is_still_mapped():
    # mapping beats skipping: a real account user1 must never survive as
    # if it were the pseudonym of another account (prep drops chain pairs)
    m = {"user": {"jdoe": "user1"}, "sid": {"PRD": "HA1"}}
    users = extract_usernames([], ["user1", "asmith"], m)
    assert users["user1"] not in ("user1",) and len(set(users.values())) == 3
    hosts = extract_hostnames([], ["ha1", "alpha"], dict(m))
    assert set(hosts) == {"ha1", "alpha"}


def test_one_case_never_mixes_forms():
    m = {"hostname": {"alpha": "hostname_0"}}
    users = extract_usernames([], ["jdoe"], m)
    assert users["jdoe"] == "user_0"


def test_sub_domains_continue_past_the_mapping():
    m = {"domain": {"corp.example": "dom1.aaa", "a.corp.example": "sub_0.dom1.aaa"},
         "tld_map": {"example": "aaa"}}
    doms, _ = build_hierarchical_domain_map({"corp.example", "b.corp.example"}, m)
    assert doms["b.corp.example"] != "sub_0.dom1.aaa"


def test_numbers_continue_past_what_the_mapping_holds():
    m = {"hostname": {"alpha": "host-1", "beta": "host-2"}}
    hosts = extract_hostnames([], ["gamma"], m)
    assert hosts["gamma"] == "host-3"


HASHED = "40544ee7fe02"         # in place of the number: --jobs, a mapping made by --preload
NAMES_ONLY = ScrubConfig(obfuscate_public_ip=False, obfuscate_ipv6=False, obfuscate_mac=False)


def scrubbed(text, config=NAMES_ONLY, saved=None, **mapping):
    chain = build_chain(mapping, config)
    for s in chain:
        text = s.scrub(text)
    if saved is not None:
        saved.update(chain_mappings(chain, mapping))
    return text


@pytest.mark.parametrize("kind", ["hostname", "domain", "user", "keyword"])
@pytest.mark.parametrize("fake", [
    "email_1@scrubbed.local", "email_%s@scrubbed.local" % HASHED, "email_%s%%40scrubbed.local" % HASHED,
    "scrubbed_pass_1", "scrubbed_pass_" + HASHED, "SCRUBBED_LOGIN_1", "SCRUBBED_AWS_KEY_" + HASHED,
    "keyword_12", "host-12", "hostname_3", "user1", "user_2", "cn_1", "ou_" + HASHED, "SERIAL_12",
    "dom1.aaa", "sub_0.dom1.aab", "DOM1.AAA", "domain_1.aaa", "198.16.0.8", "100.80.12.1",
    "3fff:0:1:beef:12:34ff:fe56:78d1", "3fff:0:1:beef::d1", "fe80::21a:2bff:fed1:beef",
    "00:1A:2B:D1:BE:EF", "00-1a-2b-fe-02-d1", "001a.2bfe.02d1", "001a2bfe02d1",
    "00000000-0000-0000-0000-00000000000a"])
def test_a_name_inside_a_pseudonym_is_none(tmp_path, fake, kind):
    """The host fe02 in email_40544ee7fe02@scrubbed.local, the login dom1."""
    words = re.findall("[a-z0-9]+", fake.lower())
    names = {n for w in words for n in [w, *re.findall("[a-z]+|[0-9]+|(?<=[0-9])[a-z]\\w*", w)]} - {fake}
    text = '= %s =\n"%s" (%s)\n' % (fake, fake, fake)
    (tmp_path / "a.txt").write_text(text)
    for name in sorted(names):
        mapping = {kind: {name: "zz"}}
        assert (name, scrubbed(text, **mapping)) == (name, text)
        found = verify_scrubbed_folder(str(tmp_path), mapping, config=NAMES_ONLY, check_allowlist=False, jobs=1)
        assert not [f for f in found if f["line"]]


@pytest.mark.parametrize("text,out", [
    ("host-1.corp.example.com", "host-1.dom1.aaa"), ("user1@web01 email_1@web01", "user1@host-9 email_1@host-9"),
    ("web01-host-1 host-1-web01", "host-9-host-1 host-1-host-9"), ("0102web01", "0102host-9"),
    ("hostname_web01 dom1.web01", "hostname_host-9 dom1.host-9"), ("cn_1_jdoe host-1.jdoe", "cn_1_user9 host-1.user9"),
    ("host-3 user3", "host-9 user9"), ("user4711 4711", "userkeyword_9 keyword_9"),
])
def test_a_name_beside_a_pseudonym_is_replaced(text, out):
    assert scrubbed(text, hostname={"web01": "host-9", "host-3": "host-9"}, domain={"corp.example.com": "dom1.aaa"},
                    user={"jdoe": "user9", "user3": "user9"}, keyword={"4711": "keyword_9"}) == out


def test_a_sid_like_the_kind_of_a_token_or_the_top_of_a_domain():
    text = "SCRUBBED_AWS_KEY_1 SCRUBBED_AZURE_SAS_2 cifs/HOST-1.DOM1.AAA "
    assert scrubbed(text + "AWS SAS AAA", sid={"AWS": "HB1", "SAS": "HB2", "AAA": "HB3"}) == text + "HB1 HB2 HB3"


TOKEN = "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJ0ZXN0LmxvY2FsIn0.Zq3vT8kLm2RwHd5sG1jKp6Mn8bV5cXz2"


@pytest.mark.parametrize("text,out", [
    ("https://jdoe:%s@web01/ curl -u jdoe:%s http://web01/ password=%s" % (("Hx7vQ2mK9pLd",) * 3),
     "https://user9:SCRUBBED_SECRET_1@host-9/ curl -u user9:SCRUBBED_SECRET_1 http://host-9/ password=SCRUBBED_SECRET_1"),
    ("token: %s\nAuthorization: Bearer %s\ngot %s" % ((TOKEN,) * 3),
     "token: SCRUBBED_BEARER_1\nAuthorization: Bearer SCRUBBED_BEARER_1\ngot SCRUBBED_BEARER_1"),
    ("https://anna.beta%40example.org:@web01/ Anna.Beta@example.org anna.beta@EXAMPLE.org",
     "https://email_1%40scrubbed.local:@host-9/ email_1@scrubbed.local email_1@scrubbed.local"),
    ("jdoe logged in CN=JDoe,OU=People", "user9 logged in CN=user9,OU=ou_1"),
])
def test_a_value_has_one_pseudonym_wherever_it_stands(text, out):
    assert scrubbed(text, hostname={"web01": "host-9"}, user={"jdoe": "user9"}) == out


@pytest.mark.parametrize("line", ["export AWS_SESSION_TOKEN=", "aws_secret_access_key = "])
def test_a_hashed_pseudonym_is_no_key_of_aws(line):
    """Though it is as long as one."""
    saved, secret = {}, "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b"
    out = scrubbed(line + secret, NAMES_ONLY, saved, state={"hashed": True})
    assert [*saved["password"], *saved["cloud_token"]] == [secret]
    assert scrubbed(out, state={"hashed": True}) == out


def test_a_hashed_pseudonym_is_the_same_whatever_came_before():
    """A worker takes the files in an order of its own."""
    rows = ["https://svcbackup7@localhost/", "https://x:svcbackup7@localhost/", "Authorization: Bearer svcbackup7",
            "dn: CN=Nordlicht,DC=local", "dn: OU=Nordlicht,DC=local", "got " + TOKEN, "Authorization: Bearer " + TOKEN]
    saved, hashed = {}, {"hashed": True}
    first = scrubbed("\n".join(rows), saved=saved, state=hashed).split("\n")
    assert "https://SCRUBBED_LOGIN_" in first[0] and "OU=ou_" in first[4]
    assert scrubbed("\n".join(rows[::-1]), state=hashed).split("\n")[::-1] == first
    assert scrubbed("\n".join(rows[::-1]), **saved).split("\n")[::-1] == first
    numbered = {"svcbackup7": "SCRUBBED_LOGIN_3"}
    assert scrubbed("https://x:svcbackup7@web01 password=svcbackup7", auth=numbered, user={"x": "user1"}, state=hashed) \
        == "https://user1:SCRUBBED_LOGIN_3@web01 password=SCRUBBED_LOGIN_3"


SECOND = """inet 203.0.113.7/24 brd 203.0.113.255 log-203.0.113.7.log 7.113.0.203.in-addr.arpa
inet 192.168.1.5/24 via 172.16.3.4
inet6 2001:db8:1:2::7/64 [2001:db8:1:2::7]:443 fe80::5054:ff:feab:cdef/64 fd00:1:2::5054:ff:feab:cdef
link/ether 52:54:00:ab:cd:ef enx525400abcdef 5254.00ab.cdef 52-54-00-ab-cd-ef 33:33:ff:ab:cd:ef 3333ffabcdef
mail anna.beta@example.org password=Tr0ub4dorQ8z https://jdoe:Hx7vQ2mK9pLd@web01.example.org/x
"""


@pytest.mark.parametrize("hashed", [False, True])
@pytest.mark.parametrize("private", [False, True])
def test_an_output_scrubbed_again_with_its_mapping_stays(private, hashed):
    config, mapping, again = ScrubConfig(obfuscate_private_ip=private), {}, {}
    first = scrubbed(SECOND, config, mapping, hostname={"web01": "host-1"}, domain={"example.org": "dom1.aaa"},
                     state={"hashed": hashed})
    assert (scrubbed(first, config, again, **mapping), again) == (first, mapping)
    # a real address that a fake of that run looks like
    mapping["ip"]["198.16.0.7"] = "198.16.9.7"
    assert scrubbed("inet 198.16.0.7", config, **mapping) == "inet 198.16.9.7"
