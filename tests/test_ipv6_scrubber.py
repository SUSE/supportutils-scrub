import re
from ipaddress import IPv4Address, IPv6Address, IPv6Interface, IPv6Network

import pytest
from supportutils_scrub.ip_scrubber import IPScrubber
from supportutils_scrub.ipv6_scrubber import IPv6Scrubber, fakes_in
from supportutils_scrub.mac_scrubber import MACScrubber
from supportutils_scrub.scrub_config import ScrubConfig

from test_fastsub import takes_linear_time


def _make(enabled=True, private=True):
    cfg = ScrubConfig(obfuscate_ipv6=enabled, obfuscate_private_ip=private)
    return IPv6Scrubber(cfg, mappings={})


class TestIPv6Scrub:
    def test_global_unicast_replaced(self):
        s = _make()
        result = s.scrub("addr 2001:0db8:85a3::8a2e:0370:7334 ok")
        assert "2001:0db8:85a3" not in result.lower()

    def test_disabled_passthrough(self):
        s = _make(enabled=False)
        addr = "2001:db8::1"
        assert addr in s.scrub(f"host {addr}")

    def test_loopback_preserved(self):
        s = _make()
        assert "::1" in s.scrub("localhost ::1")

    def test_same_addr_consistent(self):
        s = _make()
        text = "a 2001:db8::1 b 2001:db8::1"
        result = s.scrub(text)
        parts = result.split()
        assert parts[1] == parts[3]

    def test_mapping_populated(self):
        s = _make()
        s.scrub("host 2001:db8::1")
        assert len(s.mapping) >= 1

    def test_subnet_map_property(self):
        s = _make()
        s.scrub("net 2001:db8::/32")
        assert isinstance(s.subnet_map, dict)

    def test_state_property(self):
        s = _make()
        s.scrub("host 2001:db8::1")
        assert 'ipv6_pool_cursor' in s.state

    def test_trailing_double_colon_matched(self):
        s = _make()
        out = s.scrub("route 2600:1901:0:7018::/64 via gw")
        assert "2600:1901:0:7018" not in out

    def test_trailing_double_colon_no_prefix(self):
        s = _make()
        out = s.scrub("peer 2600:1901:0:7018::")
        assert "2600:1901:0:7018" not in out

    def test_bare_double_colon_preserved(self):
        s = _make()
        out = s.scrub("unspec ::")
        assert "::" in out

    def test_ula_obfuscated_when_private_on(self):
        s = _make(private=True)
        out = s.scrub("mesh fd12:3456:789a::1")
        assert "fd12:3456:789a::1" not in out

    def test_ula_preserved_when_private_off(self):
        s = _make(private=False)
        assert "fd12:3456:789a::1" in s.scrub("mesh fd12:3456:789a::1")

    def test_link_local_obfuscated_when_private_on(self):
        s = _make(private=True)
        out = s.scrub("iface fe80::1")
        assert "fe80::1" not in out

    def test_link_local_preserved_when_private_off(self):
        s = _make(private=False)
        assert "fe80::1" in s.scrub("iface fe80::1")


NIC = "52:54:00:9a:bc:de"
FORMS = """link/ether 52:54:00:9a:bc:de brd ff:ff:ff:ff:ff:ff
inet6 fe80::5054:ff:fe9a:bcde/64 scope link
inet6 2001:db8:77:3:5054:ff:fe9a:bcde/64 scope global dynamic
inet6 fd12:3456:789a::5054:ff:fe9a:bcde/64 scope global
local 2001:db8:77:3:5054:ff:fe9a:bcde/128 dev lo
ntpd: Listen normally on 5 eth0 [fe80::5054:ff:fe9a:bcde%2]:123
fe80000000000000505400fffe9abcde 02 40 20 80     eth0
"""


def _with_mac(deterministic=False, mappings=None, **cfg):
    cfg = ScrubConfig(**cfg)
    mac = MACScrubber(cfg, mappings=mappings or {}, deterministic=deterministic)
    return IPv6Scrubber(cfg, mappings=mappings or {}, deterministic=deterministic, mac=mac), mac


def _eui64(mac):
    b = bytes.fromhex(mac.replace(":", ""))
    return "%x:%x:%x:%x" % tuple(int.from_bytes(x, "big") for x in (
        bytes([b[0] ^ 2, b[1]]), bytes([b[2], 0xff]), bytes([0xfe, b[3]]), b[4:]))


@pytest.mark.parametrize("det", [False, True])
@pytest.mark.parametrize("private", [False, True])
def test_an_address_made_from_a_mac_follows_the_fake_of_that_mac(det, private):
    v6, mac = _with_mac(det, obfuscate_private_ip=private)
    out = mac.scrub(v6.scrub(FORMS)).lower()
    fake = _eui64(mac.mapping[NIC])
    assert "9a:bcde" not in out and "9abcde" not in out and NIC not in out
    assert out.count(fake) == 5
    assert "fe80000000000000" + "".join("%04x" % int(g, 16) for g in fake.split(":")) in out or private
    if not private:
        assert out.count("fe80::" + fake) == 2 and "fd12:3456:789a:0:" + fake in out


def test_a_link_local_address_without_a_mac_gets_another_id():
    text = "fe80::a1b2:c3d4:e5f6:1234%eth0 fe80::a1b2:c3d4:e5f6:1234 fe80::a1b2:c3d4:e5f6:99 fe80::1 fe80::/64"
    for det in (False, True):
        v6, _ = _with_mac(det)
        a, b, c, *rest = v6.scrub(text).split()
        assert a == b + "%eth0" and b != c and rest == ["fe80::1", "fe80::/64"]
        for new in (b, c):
            assert IPv6Address(new) in IPv6Network("fe80::/80") and new not in text
        assert v6.scrub(v6.scrub(text)) == v6.scrub(text)
        assert set(v6.mapping) == {"fe80::a1b2:c3d4:e5f6:1234", "fe80::a1b2:c3d4:e5f6:99"}


def test_the_group_of_an_address_does_not_show_its_last_octets():
    v6, _ = _with_mac()
    out = v6.scrub("inet6 ff02::1:ff9a:bcde\ninet6 ff02::1\ninet6 ff02::1:3\n"
                   "2    eth0            ff0200000000000000000001ff9abcde     1 00000004 0\n")
    assert "9a:bcde" not in out and "9abcde" not in out
    group = IPv6Address(out.split()[1])
    assert group in IPv6Network("ff02::1:ff00:0/104") and group.packed.hex() in out
    assert "ff02::1\n" in out and "ff02::1:3\n" in out


def test_macs_that_stay_stay_in_the_address_too():
    v6, _ = _with_mac(obfuscate_mac=False)
    assert "fd12:3456:789a::5054:ff:fe9a:bcde" in v6.scrub(FORMS)
    v6, _ = _with_mac(obfuscate_ipv6=False)
    assert v6.scrub(FORMS) == FORMS


def test_the_mapping_of_an_older_version_does_not_bring_the_mac_back():
    old = {"ipv6": {"2001:db8:77:3:5054:ff:fe9a:bcde": "2001:db8::5054:ff:fe9a:bcde",
                    "2001:db8:77:3::7": "2001:db8::7"}}
    v6, _ = _with_mac(mappings=old)
    assert "9a:bcde" not in v6.scrub(FORMS)
    assert v6.scrub("2001:db8:77:3::7") == "2001:db8::7"


def _reverse(addr, nibbles=32):
    return ".".join(reversed(IPv6Address(addr).packed.hex()[:nibbles])) + "."


@pytest.mark.parametrize("det", [False, True])
def test_a_reverse_dns_name_is_the_same_address(det):
    v6, _ = _with_mac(det)
    host, link = "2001:db8:77:3:5054:ff:fe9a:bcde", "fe80::5054:ff:fe9a:bcde"
    out = v6.scrub(f"{host} {link}\n{_reverse(host)}ip6.arpa IN PTR web\n*.{_reverse(link)}IP6.ARPA\n"
                   f'zone "{_reverse(host, 16)}ip6.arpa" in {{\nzone "{_reverse(host, 12)}ip6.arpa" in {{\n').lower()
    host, link = v6.mapping[host], v6.mapping[link]
    assert f"{_reverse(host)}ip6.arpa in ptr web\n*.{_reverse(link)}ip6.arpa\n" in out
    assert f'zone "{_reverse(host, 16)}ip6.arpa"' in out
    assert "7.7.0.0.8.b.d.0.1.0.0.2" not in out


def test_the_empty_zones_of_a_name_server_stay():
    v6, _ = _with_mac()
    text = "".join(f"automatic empty zone: {z}IP6.ARPA\n" for z in (
        "0." * 32, "1." + "0." * 31, "D.F.", "8.E.F.", "9.E.F.", "A.E.F.", "B.E.F.", "8.B.D.0.1.0.0.2."))
    assert v6.scrub(text) == text and not v6.mapping


A, B = "2001:db8:77:3::9", "2001:db8:77:3::a1"


@pytest.mark.parametrize("det", [False, True])
@pytest.mark.parametrize("line", [
    "tcp    ESTAB  0      0      %s:22    %s:51234   users:((sshd))",
    "haproxy[812]: %s:51234 [23/Dec/2026:10:00:00.000] www~ app/%s:51235 200",
    "IP6 %s.51234 > %s.443: Flags [S], seq 1",
    "    100003    3    tcp6      %s.8.1    nfs        %s.0.111",
    "udp  UNCONN %s:domain %s:bootps", "APPID: %s.51236.261223051301\nAPPID: %s.51237.261223051302",
    '@ IN TXT "v=spf1 ip6:%s/128 ip6:%s -all"',
    "helo=<[IPv6:%s]> remote host [ipv6:%s:445]",
    "DNS:web, IP Address:%s, IP Address:%s",
    "ip6 saddr %s-%s accept",
    "by-path/ip-%s:3260-iscsi-iqn.2026-01.com.example ip-%s-lun-0",
    "looking for peer configs matching %s[%%any]...%s[%%any]", "range %s...%s.", "pool %s..%s",
    "psql -h%s -d x\nx%s  .GPS.  1 u",
])
def test_an_address_beside_a_port_a_label_or_a_dash(det, line):
    v6, _ = _with_mac(det)
    out = v6.scrub(line % (A, B))
    assert out == line % (v6.scrub(A), v6.scrub(B)) and A not in out and B not in out
    assert v6.scrub(out) == out


@pytest.mark.parametrize("det", [False, True])
def test_a_port_does_not_hide_the_mac_in_an_address(det):
    text = "".join(f"{a}::5054:ff:fe9a:bcde{port}\n" for a in ("fe80", "2001:db8")
                   for port in (":546", ":51234", ".546", ".8.1"))
    v6, mac = _with_mac(det)
    out = v6.scrub(text + "2001:db8:77:3:5054:ff:fe9a:bcde:443\n")
    assert "9a:bcde" not in out and "5054" not in out
    assert out.count(_eui64(mac.mapping[NIC])) == 9 and out.count(":546\n") == 2


def test_an_address_netstat_cut_to_make_room_for_the_port():
    v6, _ = _with_mac()
    out = v6.scrub("tcp6       0      0 2001:db8:77:1234:20:443 2001:db8:77:1234:2:51234 ESTABLISHED\n"
                   "x 2001:db8:77:1234:20::\n")
    a, b = out.split()[3:5]
    assert "db8:77" not in out and a.endswith(":1234:20:443") and b.endswith(":1234:2:51234")
    assert a[:-4] + "::" == out.split()[-1]


@pytest.mark.parametrize("text", [
    "2026:12:23 10:00:00", "std::a::b-1", "ABC::DEF-1.0", "udp6 0 0 :::546 :::*", "[::1]:631 ::1.631",
    "ip6 daddr 2000::/3 accept", "label 2002::/16 2 label 2001::/32 6",
    "-A INPUT -d ff02::1:ff00:0/104 -p ipv6-icmp -j ACCEPT",
])
def test_what_is_no_host_stays(text):
    v6, _ = _with_mac()
    assert v6.scrub(text) == text and not v6.mapping


@pytest.mark.parametrize("det", [False, True])
def test_the_addresses_of_a_site_stay_in_its_networks(det):
    v6, _ = _with_mac(det)
    host, lease, gw, net, site = v6.scrub(
        "2001:db8:77:3::9/64 2001:db8:77:3::a1/128 2001:db8:77:3::1 2001:db8:77:3::/64 2001:db8:77::/48").split()
    assert IPv6Network(net).subnet_of(IPv6Network(site)) if hasattr(IPv6Network, "subnet_of") else True
    for a in (host, lease, gw):
        assert IPv6Address(a.split("/")[0]) in IPv6Network(net)


def test_many_networks_take_linear_time():
    text = "".join("from 2001:%x:%x::7\n" % (0x1000 + i // 1000, i % 1000) for i in range(8000))
    assert takes_linear_time(lambda text: _with_mac()[0].scrub(text), text)     # an old one knows half of them


def test_a_line_of_dots_and_colons_takes_linear_time():
    import time
    v6, _ = _with_mac()
    text = "::1 " + "." * 20000 + " " + ":." * 10000
    start = time.process_time()
    assert v6.scrub(text) == text
    assert time.process_time() - start < 2


@pytest.mark.parametrize('macs', [True, False])
def test_a_mapping_that_shows_a_mac_is_kept_only_when_macs_stay(macs):
    cfg = ScrubConfig(obfuscate_mac=macs)
    old = {'ipv6': {'2a02:db8:77:1:5054:ff:fea1:b2c3': '3fff::5054:ff:fea1:b2c3'}}
    assert bool(IPv6Scrubber(cfg, mappings=old, mac=MACScrubber(cfg, mappings={})).ipv6_map) != macs


INNER = "198.51.100.23"


def _with_ip(seen=(INNER,), mappings=None, **cfg):
    cfg = ScrubConfig(**cfg)
    cfg.seen_addresses = dict.fromkeys(seen)
    ip = IPScrubber(cfg, mappings=mappings or {})
    return IPv6Scrubber(cfg, mappings=mappings or {}, ip=ip, mac=MACScrubber(cfg, mappings={})), ip


def _written(ip):
    """ip as an IPv6 address holds it: in decimal groups, in hex."""
    return ip.replace(".", ":"), "%x:%x" % tuple(int.from_bytes(IPv4Address(ip).packed[i:i + 2], "big") for i in (0, 2))


@pytest.mark.parametrize("form", [
    "2001:db8:70:11:{0}", "2001:db8:70:11::{1}", "::{1}", "64:ff9b::{1}", "::ffff:0:{1}", "fd12:3456:789a::{0}", "fd12:3456:789a::{1}",
    "fe80::5efe:{1}", "fe80::{0}", "fe80::{1}", "::ffff:{1}"])
def test_an_ipv4_address_inside_gets_its_fake_there(form):
    v6, ip = _with_ip()
    real, fake = form.format(*_written(INNER)), form.format(*_written("198.16.0.23"))
    out = v6.scrub(f"inet6 {real}/64 scope global\nfrom [{real}]:443\n")
    assert ip.mapping == {INNER: "198.16.0.23"}
    text, again = re.fullmatch(r"inet6 (\S+)/64 scope global\nfrom \[(\S+)\]:443\n", out).groups()
    ip = IPv6Address(text)      # str() of it differs between versions of Python
    assert ip.packed[8:] == IPv6Address(fake).packed[8:] and text == again
    assert form.startswith(("2001", "fd")) or ip == IPv6Address(fake)
    assert v6.scrub(out) == out
    # nor does another run take it for a new one
    cfg = ScrubConfig()
    cfg.taken = set(fakes_in(out))
    again = IPv6Scrubber(cfg, mappings={}, ip=IPScrubber(cfg, mappings={}), mac=MACScrubber(cfg, mappings={}))
    assert again.scrub(out) == out


@pytest.mark.parametrize("text", [
    "2001:db8:0:0:1:2:3:4", "2001:db8::198:51:101:24", "2001:db8::c633:6518", "2001:db8::198:51:100:1ab", "2001:db8::198:51:100:23:9"])
def test_an_ipv4_address_the_run_does_not_know_is_none(text):
    v6, ip = _with_ip()
    assert int(IPv6Address(v6.scrub(text))) & 0xffffffffffffffff == int(IPv6Address(text)) & 0xffffffffffffffff
    assert not ip.mapping


def test_what_no_known_address_stands_in_stays():
    text = "::c633:6518 64:ff9b::102:304 ::1 :: 64:ff9b::/96 10:20:30:40:50:60:70:80 zypp::media 12:51:100:23"
    v6, _ip = _with_ip()
    assert v6.scrub(text) == text


@pytest.mark.parametrize("seen, text", [
    ("12.34.56.1", "port_name 50:06:01:60:12:34:56:78 wwn 0x5006016012345678"), ("12.34.56.78", "50:06:01:60:12:34:56:78 20:12:00:34:12:34:56:78"),
    ("12.34.56.1", "version 1:2:3:4:12:34:56:9"), ("1.0.0.1", "fd00:1::100:5 ::100:5"), ("10.0.0.1", "port_name c0:50:76:09:10:00:00:05")])
def test_a_wwn_or_a_host_number_holds_no_neighbour(seen, text):
    for private in False, True:
        v6, ip = _with_ip([seen], obfuscate_private_ip=private)
        ip.learn_named()
        assert v6.scrub(text) == text or private and "fd00" in text


def test_an_ipv4_address_that_stays_stays_inside_too():
    text = "fd12:3456:789a::10:1:2:3 64:ff9b::a01:203"
    v6, _ip = _with_ip(["10.1.2.3"], obfuscate_private_ip=False)
    assert v6.scrub(text) == text
    v6, ip = _with_ip(["10.1.2.3"], obfuscate_private_ip=True)
    out = v6.scrub(text)
    assert ip.mapping and "10:1:2:3" not in out and "a01:203" not in out
    v6, _ip = _with_ip(obfuscate_public_ip=False)
    assert "198:51:100:23" in v6.scrub("fd12:3456:789a::198:51:100:23")


def test_neighbours_stay_neighbours_inside():
    v6, ip = _with_ip([INNER, "198.51.100.24"])
    out = v6.scrub("2001:db8:70:11:198:51:100:23 2001:db8:70:11:198:51:100:24 2001:db8:70:11::1").split()
    nets = {IPv6Address(a).packed[:8] for a in out}
    assert len(nets) == 1
    assert [a.split(":")[-4:] for a in out[:2]] == [ip.mapping[r].split(".") for r in (INNER, "198.51.100.24")]


def test_a_neighbour_that_stands_nowhere_else_comes_along():
    v6, ip = _with_ip()
    nets = [IPv6Interface(a).network for a in v6.scrub(
        "2001:db8:70:11:198:51:100:23/112 2001:db8:70:11:198:51:100:0/112 2001:db8:70:11:198:51:100:24/112 "
        "64:ff9b::c633:6400/120 64:ff9b::c633:6417/120").split()]
    assert nets[0] == nets[1] == nets[2] and nets[0].network_address.packed[8:] == bytes([1, 0x98, 0, 0x16, 0, 0, 0, 0])
    assert nets[3] == nets[4] == IPv6Network("64:ff9b::c610:0/120")
    assert set(ip.subnet_dict) == {"198.51.100.0/24"}


def test_a_neighbour_outside_the_networks_of_the_run_takes_none():
    v6, ip = _with_ip([INNER, INNER + "/28"])
    assert v6.scrub("64:ff9b::c633:6417 64:ff9b::c633:6418 64:ff9b::c633:6464") == "64:ff9b::c610:7 64:ff9b::c610:8 64:ff9b::c633:6464"
    assert set(ip.subnet_dict) == {"198.51.100.16/28"}


def test_the_tables_of_the_kernel_agree():
    v6, _ip = _with_ip()
    real = IPv6Address("2001:db8:70:11:198:51:100:23")
    out = v6.scrub(f"{real}\n{real.packed.hex()} 02 40 00 80     eth0\n").split()
    assert IPv6Address(out[0]).packed.hex() == out[1] and "0198005101000023" not in out[1]


def test_a_mapping_that_shows_an_ipv4_address_is_not_kept():
    old = {"ip": {INNER: "198.16.0.23"}, "ipv6": {"2001:db8:70:11:198:51:100:23": "3fff::11:198:51:100:23", "2001:db8:70::7": "3fff::7"},
           "ipv6_subnet": {"2001:db8:70::/48": "3fff::/48"}}
    old["subnet"] = {"198.51.100.0/24": "198.16.0.0/24"}
    old["ipv6"]["2001:db8:70:11:198:51:100:24"] = "3fff::11:198:51:100:24"
    v6, _ip = _with_ip((), old)
    assert v6.scrub("2001:db8:70:11:198:51:100:23 2001:db8:70::7") == "3fff::11:198:16:0:23 3fff::7"
    assert v6.scrub("2001:db8:70:11:198:51:100:24") == "3fff::11:198:16:0:24"
