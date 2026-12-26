import re
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network

import pytest

from supportutils_scrub.det import dhash
from supportutils_scrub.ip_scrubber import IPScrubber
from supportutils_scrub.ipv6_scrubber import IPv6Scrubber
from supportutils_scrub.mac_scrubber import MACScrubber
from supportutils_scrub.scrub_config import ScrubConfig
from supportutils_scrub.verify import _IP_RE


def _ip(private=True, public=True, mappings=None, seen=(), **kw):
    cfg = ScrubConfig(obfuscate_private_ip=private, obfuscate_public_ip=public, **kw)
    cfg.seen_addresses = seen
    return IPScrubber(cfg, mappings=mappings or {})


def test_sentence_dot_and_dash_ranges_are_scrubbed():
    s = _ip()
    out = s.scrub("Connected to 203.0.113.5.\n"
                  "range 203.0.113.10-203.0.113.20\n"
                  "--src-range 198.51.100.1-198.51.100.9\n")
    for real in ("203.0.113.5", "203.0.113.10", "203.0.113.20",
                 "198.51.100.1", "198.51.100.9"):
        assert real not in out
    assert f"{s.mapping['203.0.113.5']}.\n" in out
    assert f"{s.mapping['203.0.113.10']}-{s.mapping['203.0.113.20']}" in out


def test_reverse_dns_name_follows_forward_fake():
    s = _ip()
    out = s.scrub("198.51.100.22 is 22.100.51.198.in-addr.arpa.")
    fake = s.mapping['198.51.100.22']
    assert '.'.join(reversed(fake.split('.'))) + '.in-addr.arpa.' in out
    assert '22.100.51.198' not in out


def test_versions_and_continuations_are_left_alone():
    s = _ip()
    text = ("nftables-1.4.4.2 upower-1.90.7.13+git 1.2.3.4.5 1.2.3.4.el7 "
            "release 4.2.1.12 build 4.2.1.13")
    assert s.scrub(text) == text
    assert s.mapping == {}


@pytest.mark.parametrize("text,gone", [
    ("ip-203.0.113.44:3260-iscsi-iqn.2026-02.com.example:store-lun-3 -> ../../sdc", "203.0.113.44"),
    ('file "pri.113.0.203.in-addr.arpa";', "113.0.203"),
    ('zone "0-26.113.0.203.in-addr.arpa" {', "113.0.203"),
    ("-A INPUT -s 203.0.113.46/0 -j ACCEPT", "203.0.113.46"),
    ("this is a new release\n203.0.113.47 is up", "203.0.113.47"),
    ("primitive vip-203.0.113.48 IPaddr2", "203.0.113.48"),
    ("conn: 198.51.100.7[gw]...203.0.113.49[peer], range 203.0.113.49..203.0.113.60", "203.0.113."),
    ("IP 203.0.113.50.51234 > 203.0.113.51.443: Flags [S], seq 1", "203.0.113."),
    ("    203.0.113.50.ssh > 203.0.113.51.51234: Flags [P.]", "203.0.113."),
    ("IP 203.0.113.50.5353 > 224.0.0.251.5353: 0 PTR", "203.0.113."),
    ("    100003    3    tcp       203.0.113.51.8.1       nfs        superuser", "203.0.113."),
    ("APPHDL  : 0-12                 APPID: 203.0.113.77.51236.261223051301", "203.0.113."),
    ("RRQ from 192.0.2.1 filename pxelinux.cfg/CB007135", "CB007135"),
    ("filename pxelinux.cfg/CB00713", "CB00713"), ("filename pxelinux.cfg/CB0071", "CB0071"),
    ("filename boot/grub2/grub.cfg-CB007135", "CB007135"),
    ("mysqldump -h203.0.113.81 '-H203.0.113.82'", "203.0.113."),
    # the first column of ntpq -p says what became of a peer
    ("====\n-203.0.113.92  .GPS.  1 u\nx203.0.113.94  .GPS.  1 u\no203.0.113.95  .PPS.  0 l", "203.0.113."),
    # Java and the NFS client write host/address
    ("node 1 (203.0.113.5/203.0.113.5:9092), 203.0.113.9/203.0.113.10 tcp", "203.0.113."),
])
def test_an_address_behind_a_word(text, gone):
    assert gone not in _ip().scrub(text)


@pytest.mark.parametrize("line", [
    "sshd: 203.0.113.", "ALL: 203.0.113. EXCEPT 203.0.113.7", "vsftpd, in.tftpd: 127.0.0.1 203.0.113.",
    "  hosts allow = 203.0.113. 127.", "hosts deny=203.0.113.", "Allow from 203.0.113", "Deny from 203.0.113.",
    "Require ip 203.0.113 192.0.2.4", "Require not ip 203.0.113", "Allow from 203.0.113.*", "from=\"203.0.113.*\"",
    "GRANT ALL ON db.* TO 'app'@'203.0.113.%'", "AllowUsers jdoe@203.0.113.*", "Match User x Address 203.0.113.*,192.0.2.*",
    'acl "lan" { 203.0.113/24; 203.0.113/25; };', "/srv/export 203.0.113.*(ro,sync)", "/srv/export   192.0.2.7,203.0.113.*",
    '"/srv/a b" \\\n  203.0.113.*(rw)', "\t\t203.0.113.*(sync,wdelay,hide)",
    "P TP=* HOST=203.0.113.*,local ACCESS=203.0.113.*", "P 203.0.113.* * 3299", "Connect:203.0.113\tRELAY",
    "203.0.113 REJECT", "+ : @admins : 203.0.113.", 'NO_PROXY="localhost, 203.0.113."',
])
def test_a_network_written_as_three_octets(line):
    text = line + "\nfile \"master/db.203.0.113\"; 203.0.113.zone db.113.0.203 113.0.203.rev\n"
    s = _ip(seen=IPScrubber.addresses(text))
    out = s.scrub(text)
    assert "203.0.113" not in out and "113.0.203" not in out
    net = s.mapping["203.0.113.0"].rsplit(".", 1)[0]
    back = ".".join(reversed(net.split(".")))
    assert f'"master/db.{net}"; {net}.zone db.{back} {back}.rev\n' in out
    learned = _ip(seen=IPScrubber.addresses(text))
    learned.learn(text)
    assert dict(learned.mapping, **s.mapping) == learned.mapping


def test_a_report_in_one_line_takes_linear_time():
    import time
    for text in ("Upgrade to 1.2.3. " * 6000, " " * 40_000 + "1.2.3. ", "rpcbind " * 40 + "1.2.3. "):
        start = time.process_time()
        assert _ip().scrub(text) == text
        assert time.process_time() - start < 2


def test_three_octets_of_an_address_seen_elsewhere():
    s = _ip(seen=IPScrubber.addresses("Accepted publickey for x from 203.0.113.8 port 22"))
    assert s.scrub('"db.203.0.113" 203.0.113.') == '"db.198.16.0" 198.16.0.'
    assert s.scrub("15.4.2. db.5.14.21 5.14.21.zone") == "15.4.2. db.5.14.21 5.14.21.zone"


def test_a_known_address_with_dashes_or_underscores():
    text = ("from 203.0.113.77\nhost-203-0-113-77 203_0_113_77.log 203-0-113-9.static.example.org\n"
            "2026-12-22-10 1-2-3-4 203-0-113-77-1 203-0_113-77 1203-0-113-77\n")
    out = _ip(seen=IPScrubber.addresses(text)).scrub(text).split("\n")
    fake = out[0].split()[1]
    assert out[1] == "host-%s %s.log %s-9.static.example.org" % (
        fake.replace(".", "-"), fake.replace(".", "_"), fake.replace(".", "-")[:-3])
    assert out[2] == text.split("\n")[2]


@pytest.mark.parametrize("text", [
    r"allow ^203\.0\.113\.77$", r"RewriteCond %{REMOTE_ADDR} !^203\.0\.113\.", r"/^203\.0\.113\.(7|8)$/ REJECT",
    r"grep '\b203\.0\.113\.77\b'", r'{"re": "^203\\.0\\.113\\.\\d+$"}',
])
def test_an_address_in_a_regular_expression(text):
    s = _ip(seen=IPScrubber.addresses(text))
    out = s.scrub(text)
    assert out == re.sub(r"203(\\+)\.0\\+\.113", r"198\1.16\1.0", text) != text


@pytest.mark.parametrize("text", [
    "[    2.1] Emulex LightPulse Fibre Channel SCSI driver 14.2.0.10",
    "[    2.1] QLogic FastLinQ 4xxxx Core Module qed 8.37.0.20",
    "ORACLE_HOME=/u01/app/oracle/product/12.2.0.1/dbhome_1", "Installation(Installation1) VRMF(9.2.0.5) QMgr(QM1)",
    "attributetype ( 2.5.4.4 NAME ( 'sn' 'surname' )", "olcObjectClasses: {4}( 2.5.6.6 NAME 'person'",
    "Updated to 15.4.2. All 5.14.21. fine", "Require version 1.2.3 of it", "requires foo == 1.2.3.*", "sshd: 1.2.3.4.5",
    "allow from all", "Require all granted", "4.12.14.122.37 > 4.12.14.122.12", "grub.cfg-01-52-54-00", "/a/grub.cfg/BEEF.txt",
    "-x1.2.3.4 a-h1.2.3.4 x1.2.3.4\n.1.3.6.1.4 a", "1.2.3.4.51236.2612230513011 1.2.3.4.512361.261223051301",
    r"kernel 5\.14\.21\. ^1\.3\.6\.1\.4\.1$ libx\.so\.1\.2\.3\.4 version 1\.2\.3\.4",
    "sshd: OpenSSH 9.6.1. compiled with OpenSSL 3.1.4.", "installed: kernel-default 5.14.21. reboot required",
    "Deprecated: Function f() is deprecated since version 8.2.0. Use g()", "mysqld: ready for connections. Version 8.0.36.",
    "/usr/bin/foo needs 1.2.3. of it", "gcc 7.5.0/lib 1.2.3/4 1.2.3/24/x", "PATH=/opt/1.2.3/24 HOST=web01 foo 1.2.3.",
    "python >= 3.6.1.*(x86)",
])
def test_a_version_or_a_word_is_no_address(text):
    s = _ip(seen=IPScrubber.addresses(text))
    assert s.scrub(text) == text and not s.mapping and not IPScrubber.addresses(text)


def test_verify_sees_an_address_in_front_of_a_port():
    found = _IP_RE.findall("IP 203.0.113.50.51234 > 203.0.113.51.ssh: x a...203.0.113.52[ tcp       203.0.113.53.8.1       nfs "
                           "1.2.3.4.5 1.3.6.1.4.1.8072 4.12.14.122-37 203.0.113.54.51236.261223051301")
    assert found == ["203.0.113.50", "203.0.113.51", "203.0.113.52", "203.0.113.53", "203.0.113.54"]


def test_verify_sees_an_address_behind_the_word_ip():
    found = _IP_RE.findall("ip-203.0.113.44:3260-iscsi vip-203.0.113.45 gzip-1.2.3.4 vip-1.2.3.4.5\nx203.0.113.46 -h203.0.113.47")
    assert found == ["203.0.113.44", "203.0.113.45", "203.0.113.46", "203.0.113.47"]


def test_ips_in_paths_are_scrubbed():
    s = _ip()
    out = s.scrub("/var/lib/nfs/sm/198.51.100.21 "
                  "http://repo.example.com/mirror/198.51.100.22/x")
    assert "198.51.100.21" not in out and "198.51.100.22" not in out


@pytest.mark.parametrize("text", [
    "/srv 198.51.100.0/255.255.255.0(rw)", "node (198.51.100.5/198.51.100.5:9092)", "198.51.100.5/2026-12-23",
    "net 198.51.100.0/24. Next",
])
def test_what_stands_behind_the_slash_may_be_no_prefix(text):
    s = _ip(seen=IPScrubber.addresses(text))
    assert "198.51.100." not in s.scrub(text) and list(s.subnet_dict) == ["198.51.100.0/24"]


def test_learn_then_scrub_allocates_nothing_new():
    text = ("203.0.113.5. 203.0.113.10-203.0.113.20 22.100.51.198.in-addr.arpa "
            "/srv/198.51.100.7 192.0.2.0/24 syslog-192.0.2.8.log.1")
    s = _ip(seen=("192.0.2.8",))
    s.learn(text)
    learned = dict(s.mapping)
    s.scrub(text)
    assert s.mapping == learned


def test_net_larger_than_pool_never_leaves_the_pool():
    s = _ip()
    out = s.scrub("128.0.0.0/1 via 192.0.2.1\n"
                  "10.0.0.0/8 10.200.1.1 10.16.0.5 172.20.131.5\n"
                  "100.64.0.0/10 100.64.3.4")
    assert "192.0.2.1" not in out
    for real, fake in s.mapping.items():
        assert IPv4Address(fake) in s.category_pools[s._classify_ip(real)], (real, fake)
    assert len(set(s.mapping.values())) == len(s.mapping)


def test_bad_entries_from_an_old_mapping_are_dropped():
    s = _ip(mappings={'subnet': {'10.0.0.0/8': '100.80.0.0/12'},
                      'ip': {'10.200.1.1': '101.24.1.1'}})
    assert s.subnet_dict == {}
    assert IPv4Address(s._scrub_token('10.200.1.1', None)) in IPv4Network('100.80.0.0/12')

    # a kept host fake keeps its /24 even though its subnet entry went
    s = _ip(mappings={'subnet': {'10.0.0.0/8': '100.80.0.0/12'},
                      'ip': {'10.0.0.5': '100.80.0.5'},
                      'state': {'pool_cursor_priv10': 0}})
    assert s.scrub("10.3.7.5") != "100.80.0.5"


def test_failed_big_allocation_does_not_exhaust_small_ones():
    s = _ip(public_pool='198.18.0.0/22')       # four /24 slots
    s.scrub("192.0.2.0/24 198.51.100.0/24 203.0.113.0/24")
    s._learn_cidrs(["198.51.0.0/23"])          # no aligned /23 left
    s.scrub("192.0.3.7")
    assert s.subnet_dict['192.0.3.0/24'] == '198.18.3.0/24'
    assert s.mapping['192.0.3.7'] == '198.18.3.7'


def test_exhausted_pool_fallback_never_shares_a_fake():
    s = _ip(public_pool='198.18.0.0/24')       # a single /24 slot
    s.scrub("198.51.15.7 198.51.30.7 198.51.45.7 198.51.60.7")
    fakes = list(s.mapping.values())
    assert len(set(fakes)) == 4
    assert all(IPv4Address(f) in IPv4Network('198.18.0.0/24') for f in fakes)


def test_strangers_stay_out_of_a_network_the_texts_name():
    s = _ip(public_pool='198.18.0.0/22', seen=("203.0.113.0/24",))
    for n in range(99):
        s.scrub(f"198.51.{n}.7")
    own = IPv4Network(s.subnet_dict["203.0.113.0/24"])
    assert not [fake for fake in s.mapping.values() if IPv4Address(fake) in own]
    assert s.scrub("203.0.113.7") == str(own[7])


def test_the_mapping_of_a_run_with_many_strangers_leaves_room_for_more():
    old = _ip(public_pool='198.18.0.0/22')
    old.scrub("198.51.0.7 198.51.1.7 198.51.2.7")
    s = _ip(mappings={'ip': old.mapping, 'subnet': old.subnet_dict}, public_pool='198.18.0.0/22')
    real = [f"198.51.{n}.{h}" for n in range(3, 6) for h in range(1, 255)]
    assert len(set(s.scrub(" ".join(real)).split())) == len(real)


def test_slots_are_per_pool():
    s = _ip(mappings={'subnet': {'203.0.113.0/24': '198.16.0.0/24'}})
    assert s.scrub("10.1.1.1") == "100.80.0.1"


def test_public_ip_gate():
    s = _ip(private=True, public=False)
    out = s.scrub("8.8.8.8 10.1.1.1 192.0.2.0/24")
    assert "8.8.8.8" in out and "192.0.2.0/24" in out
    assert "10.1.1.1" not in out
    assert not any(k.startswith('192.0.2.') for k in s.subnet_dict)


def test_state_reflects_loaded_cursor_without_scrubbing():
    s = _ip(mappings={'state': {'pool_cursor_public': 4096}})
    assert s.state['pool_cursor_public'] == 4096


def _v6(deterministic=False):
    cfg = ScrubConfig(obfuscate_ipv6=True, obfuscate_private_ip=False)
    return IPv6Scrubber(cfg, mappings={}, deterministic=deterministic)


def test_ipv6_det_fake_does_not_depend_on_what_was_seen_first():
    host = "2001:db8:1:2::5"
    a = _v6(deterministic=True)
    a.scrub("route 2001:db8:1::/48 via fe80::1")
    b = _v6(deterministic=True)
    c = _v6(deterministic=True)
    c.scrub("prefix 2001:db8:1:2::/64")
    assert a.scrub(host) == b.scrub(host) == c.scrub(host)


def test_ipv6_fakes_never_come_from_ula():
    for det in (False, True):
        s = _v6(deterministic=det)
        out = s.scrub("route 2001:db8:1::/48 host 2001:db8:5:6::7 keep fd00::1")
        assert "fd00::1" in out
        for fake in s.mapping.values():
            addr = IPv6Address(fake)
            assert addr in IPv6Network("3fff::/20") or addr in IPv6Network("2001:db8::/32")
            assert addr not in IPv6Network("fc00::/7")


def _mac(deterministic=False, mappings=None):
    return MACScrubber(ScrubConfig(obfuscate_mac=True), mappings=mappings or {},
                       deterministic=deterministic)


def test_macs_inside_longer_colon_runs_are_scrubbed():
    s = _mac()
    out = s.scrub("IN=eth0 MAC=52:54:00:12:34:56:52:54:00:ab:cd:ef:08:00 SRC=\n"
                  "client-id 01:52:54:00:12:34:57\n"
                  "duid 00:03:00:01:52:54:00:12:34:58\n"
                  "duid 00:01:00:01:2a:3b:4c:5d:52:54:00:12:34:59\n").lower()
    for real in ("52:54:00:12:34:56", "52:54:00:ab:cd:ef", "52:54:00:12:34:57",
                 "52:54:00:12:34:58", "52:54:00:12:34:59"):
        assert real not in out
        assert s.mapping[real].lower() in out
    assert ":08:00 src=" in out
    assert "client-id 01:00:1a:2b:" in out
    assert "duid 00:03:00:01:00:1a:2b:" in out


def test_other_hex_runs_are_left_alone():
    text = ("fe80::5054:ff:fe12:3456 2001:db8:0:0:0:0:0:1 12:34:56 "
            "MD5:de:ad:be:ef:00:11:22:33:44:55:66:77:88:99:aa:bb "
            "01:02:03:04:05:06:07:08 02:52:54:00:12:34:56 "
            "MAC=52:54:00:12:34:56:08:00")
    s = _mac()
    assert s.scrub(text) == text
    assert s.mapping == {}


def test_mac_fake_collision_is_resolved():
    real = "52:54:00:12:34:56"
    h = dhash(real, 3).upper()
    taken = f"00:1A:2B:{h[0:2]}:{h[2:4]}:{h[4:6]}"
    s = _mac(deterministic=True, mappings={'mac': {'52:54:00:00:00:01': taken}})
    s.scrub(real)
    assert s.mapping[real] not in (taken, real)

    s = _mac(mappings={'mac': {'52:54:00:00:00:01': '00:1A:2B:00:00:01'}})
    s.scrub(real)
    assert s.mapping[real] != '00:1A:2B:00:00:01'


def _nets(text, **kw):
    """The scrubber as a run has it: the networks of all texts come first."""
    return _ip(seen=IPScrubber.addresses(text), **kw)


@pytest.mark.parametrize("text", [
    # an address alone in a log, then its network
    "listening on 203.0.113.77\ninet 203.0.113.77/26 brd 203.0.113.127\ndefault via 203.0.113.65\n203.0.113.64/26 dev eth0\n",
    # a rule for a part of the network
    "inet 198.51.100.10/23 brd 198.51.101.255\ndefault via 198.51.101.1\n198.51.100.0/23 dev eth1\n-s 198.51.101.0/24 -j ACCEPT\n",
    "inet 10.1.2.3/16 brd 10.1.255.255\n10.1.200.7\n10.1.200.0/22 dev x\n10.1.0.0/16 dev eth0\n",
])
def test_an_address_stays_in_its_network(text):
    import ipaddress
    s = _nets(text)
    out = s.scrub(text)
    net = ipaddress.ip_interface(out.split("inet ")[1].split()[0]).network
    for real, fake in s.mapping.items():
        assert IPv4Address(fake) in net, (real, fake, net)
    assert out.split("brd ")[1].split()[0] == str(net.broadcast_address)


def test_a_list_of_networks_does_not_use_up_the_pool():
    text = "".join(f"{n}.0.0.0/12 drop\n" for n in range(20, 60)) + "inet 203.0.113.7/24\n"
    s = _nets(text)
    assert s.subnet_dict == {"203.0.113.0/24": "198.16.0.0/24"}
    assert s.scrub("203.0.113.7") == "198.16.0.7"


def test_a_host_seen_late_does_not_get_the_fake_of_another():
    s = _ip(public_pool='198.18.0.0/24')       # a single /24 slot
    for text in ("198.51.15.7", "198.51.30.7", "198.51.15.8", "198.51.15.9"):
        s.scrub(text)
    assert len(set(s.mapping.values())) == 4
