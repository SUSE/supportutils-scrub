from ipaddress import IPv6Address

import pytest
from supportutils_scrub.ipv6_scrubber import IPv6Scrubber
from supportutils_scrub.learn import Names
from supportutils_scrub.mac_scrubber import MACScrubber
from supportutils_scrub.scrub_config import ScrubConfig


def _make(enabled=True):
    cfg = ScrubConfig(obfuscate_mac=enabled)
    return MACScrubber(cfg, mappings={})


class TestMACScrub:
    def test_mac_replaced(self):
        s = _make()
        result = s.scrub("eth0 AA:BB:CC:DD:EE:FF up")
        assert "AA:BB:CC:DD:EE:FF" not in result
        assert "aa:bb:cc:dd:ee:ff" in s.mapping

    def test_a_card_behind_the_numbers_of_an_input_device(self):
        assert _make().scrub("E: LIBINPUT_DEVICE_GROUP=5/82/185:52:54:00:9a:bc:de\n") \
            == "E: LIBINPUT_DEVICE_GROUP=5/82/185:00:1A:2B:00:00:00\n"
        for kept in ("route 2001:db8:52:54:00:9a:bc:de/64", "x/2001:52:54:00:9a:bc:de:1"):
            assert _make().scrub(kept) == kept

    def test_disabled_passthrough(self):
        s = _make(enabled=False)
        text = "eth0 AA:BB:CC:DD:EE:FF"
        assert "AA:BB:CC:DD:EE:FF" in s.scrub(text)

    def test_broadcast_preserved(self):
        s = _make()
        assert "ff:ff:ff:ff:ff:ff" in s.scrub("bcast ff:ff:ff:ff:ff:ff").lower()

    def test_zero_mac_preserved(self):
        s = _make()
        assert "00:00:00:00:00:00" in s.scrub("none 00:00:00:00:00:00")

    def test_consistent_replacement(self):
        s = _make()
        result = s.scrub("a AA:BB:CC:DD:EE:FF b AA:BB:CC:DD:EE:FF")
        fake = s.mapping["aa:bb:cc:dd:ee:ff"]
        assert result.count(fake) == 2

    def test_hyphen_separator(self):
        s = _make()
        result = s.scrub("id AA-BB-CC-DD-EE-FF")
        assert "AA-BB-CC-DD-EE-FF" not in result

    def test_skip_files(self):
        # the signatures of the kernel modules
        assert MACScrubber.skip_files == {'modules.txt'}

    def test_what_is_no_mac_in_the_audit_log(self):
        fp = ':'.join('%02x' % (n * 37 % 256) for n in range(32))
        text = (f"type=CRYPTO_KEY_USER msg='op=destroy kind=server fp=SHA256:{fp} direction=? spid=1'\n"
                "res 0: cs:Connected ro:Primary/Secondary 5C4B9A8E9F1A1D2C:0000000000000000:1:1:0:1:0:0:0\n")
        assert _make().scrub(text) == text

    def test_joined_digits_behind_the_words_that_announce_a_mac(self):
        s = _make()
        out = s.scrub("E: ID_NET_NAME_MAC=enx5254009abcde\n"
                      "sys-subsystem-net-devices-enx5254009abcde.device\n"
                      "br0\t\t8000.5254009abcde\tno\t\teth0\n"
                      "Boot0001* PXE PciRoot(0x0)/Pci(0x3,0x0)/MAC(5254009ABCDE,1)\n"
                      '"macAddress": "5254009ABCDE"\n'
                      "        Network Address.............5254009ABCDE\n"
                      'ATTR{phys_port_id}=="5254009abcde"\n')
        assert "9abcde" not in out.lower()
        assert list(s.mapping) == ["52:54:00:9a:bc:de"]
        fake = s.mapping["52:54:00:9a:bc:de"].replace(":", "")
        assert out.count(fake.lower()) == 4 and out.count(fake) == 3

    def test_other_digits_of_that_length_stay(self):
        text = ("commit 5254009abcde\n1234.525400912345 s\nenx5254009abcdef\n"
                "sha 8000.5254009abcdef0\nmachine 5254009abcde\n")
        assert _make().scrub(text) == text

    def test_a_label_and_a_colon_before_or_after(self):
        s = _make()
        out = s.scrub("own address as source address (addr:52:54:00:9a:bc:de, vlan:0)\n"
                      "ifname=eth0:52:54:00:9a:bc:de rd.neednet=1\n"
                      "MAC:52:54:00:9a:bc:de\narp: 52:54:00:9a:bc:de: moved\n"
                      "fd00:0:11:22:33:44:55:66 db8:11:22:33:44:55:66\n")
        assert "9a:bc:de" not in out and "fd00:0:11:22:33:44:55:66 db8:11:22:33:44:55:66" in out
        assert list(s.mapping) == ["52:54:00:9a:bc:de"]

    def test_the_two_separators_are_one_mac(self):
        s = _make()
        s.scrub("52:54:00:9a:bc:de 52-54-00-9A-BC-DE")
        assert list(s.mapping) == ["52:54:00:9a:bc:de"]
        old = MACScrubber(ScrubConfig(), mappings={"mac": {"52-54-00-9A-BC-DE": "00:1A:2B:00:00:07"}})
        assert old.scrub("52:54:00:9a:bc:de") == "00:1A:2B:00:00:07"

    def test_dashed_runs_are_taken_whole(self):
        s = _make()
        out = s.scrub("BOOTIF=01-52-54-00-9a-bc-de\n"
                      "Device Serial Number 52-54-00-ff-ff-9a-bc-de\n"
                      "Device Serial Number 00-00-52-54-00-9a-bc-de\n"
                      'UUID="2026-12-22-15-16-00-00"\n')
        assert list(s.mapping) == ["52:54:00:9a:bc:de"]
        assert out == ("BOOTIF=01-00-1A-2B-00-00-00\n"
                       "Device Serial Number 00-1A-2B-ff-ff-00-00-00\n"
                       "Device Serial Number 00-00-00-1A-2B-00-00-00\n"
                       'UUID="2026-12-22-15-16-00-00"\n')

    def test_a_dhcp_client_id_of_rfc_4361(self):
        s = _make()
        out = s.scrub("ff:00:9a:bc:de:00:01:00:01:2a:3b:4c:5d:52:54:00:9a:bc:de")
        assert list(s.mapping) == ["52:54:00:9a:bc:de"]
        assert out == "ff:2B:00:00:00:00:01:00:01:2a:3b:4c:5d:00:1A:2B:00:00:00"

    def test_the_client_ids_of_a_dhcp_server(self):
        out = _make().scrub('lease 192.0.2.7 {\n  uid "\\001RT\\000\\232\\274\\"\\336";\n}\n'
                            'server-duid "\\000\\001\\000\\001RT";\n')
        assert out == 'lease 192.0.2.7 {\n  uid "";\n}\nserver-duid "";\n'


def test_the_address_of_a_group_is_no_card():
    text = ("link  01:00:5e:00:00:01\nlink  33:33:00:00:00:01 static\nto 01:80:c2:00:00:0e, 01:00:0c:cc:cc:cc\n"
            "link  33:33:ff:00:00:00 users 2\n"
            "2    eth0            1     0     333300000001\n2    eth0            1     0     01005e000001\n")
    s = _make()
    assert s.scrub(text) == text and not s.mapping
    # the address of a Windows load balancer holds an IP address
    assert "cb:00:71:0a" not in s.scrub("lladdr 03:bf:cb:00:71:0a REACHABLE")


@pytest.mark.parametrize("text", [
    "-A FORWARD -d 01:00:00:00:00:00/01:00:00:00:00:00 -j DROP", "dl_dst=01:80:c2:00:00:00/ff:ff:ff:ff:ff:f0 actions=drop",
    "ether saddr & FF:FF:FF:00:00:00 != 00:00:00:00:00:00 drop", "-s 0:0:0:0:0:0/ff:ff:ff:0:0:0", "vif1.0 fe:ff:ff:ff:ff:ff"])
def test_a_mask_is_no_card(text):
    from supportutils_scrub.verify import _real_addresses
    s = _make()
    assert s.scrub(text) == text and not s.mapping
    assert not _real_addresses(text, {"check_allowlist": False}, True)


def test_the_last_row_of_a_signature_is_no_card():
    text = ("    Signature Value:\n        " + ":".join("%02x" % (n * 37 % 256) for n in range(24)) + "\n").replace("75:", "75:\n        ")
    assert text.count("\n") == 3 and _make().scrub(text) == text
    assert _make().scrub("52:54:00:9a:bc:de:\n  52:54:00:9a:bc:df\n") == "00:1A:2B:00:00:00:\n  00:1A:2B:00:00:01\n"


@pytest.mark.parametrize("det", [False, True])
def test_the_group_of_a_cards_address_shows_no_octet_of_the_card(det):
    cfg = ScrubConfig()
    s = MACScrubber(cfg, mappings={}, deterministic=det)
    v6 = IPv6Scrubber(cfg, mappings={}, deterministic=det, mac=s)
    link, _, joined, group = s.scrub(v6.scrub("33:33:ff:9a:bc:de eth0 3333ff9abcde ff02::1:ff9a:bcde")).split()
    assert link.lower().startswith("33:33:ff:") and link.lower() != "33:33:ff:9a:bc:de"
    assert joined == link.lower().replace(":", "") == "3333" + IPv6Address(group).packed.hex()[-8:]


_KNOWN = ("E: ID_SERIAL=ASIX_AX88179_%(join)s\nE: ID_SERIAL_SHORT=%(join)s\nusb 1-3: SerialNumber: %(join)s\n"
          "node 5f1a2b3c-1111-11ee-8333-%(low)s port %(dots)s wwn eui.%(eui)s if 0x%(low)s\n"
          "iqn.2004-01.com.example:%(low)s\n")


@pytest.mark.parametrize("det", [False, True])
def test_a_card_seen_elsewhere_is_replaced_in_every_notation(det):
    cfg = ScrubConfig()
    cfg.seen_macs = frozenset({"00:0e:c6:aa:bb:01"})
    s = MACScrubber(cfg, mappings={}, deterministic=det)
    out = s.scrub(_KNOWN % dict(join="000EC6AABB01", low="000ec6aabb01", dots="000e.c6aa.bb01", eui="000ec6fffeaabb01"))
    fake = s.mapping["00:0e:c6:aa:bb:01"].replace(":", "")
    low = fake.lower()
    assert out == _KNOWN % dict(join=fake, low=low, dots=".".join((low[:4], low[4:8], low[8:])),
                                eui=low[:6] + "fffe" + low[6:])


def test_digits_that_are_part_of_a_longer_word_stay():
    s = MACScrubber(ScrubConfig(), mappings={"mac": {"00:0e:c6:aa:bb:01": "00:1A:2B:00:00:07"}})
    text = "a000ec6aabb01 000ec6aabb01f 000ec6aabb012 1000e.c6aa.bb01 000ec6fffeaabb01a 000EC6AABB02\n"
    assert s.scrub(text) == text


@pytest.mark.parametrize("dash", ["-", "\\x2d"])
def test_the_guid_hyper_v_makes_of_a_mac(dash):
    guid = dash.join(("000d3af8", "6fe0", "000d", "3af8", "6fe0000d3af8"))
    s = _make()
    out = s.scrub("hv_netvsc %s eth0: VF slot 1 added\nE: PARTUUID=5f1a2b3c-1111-11ee-8333-111122223333\n" % guid)
    low = s.mapping["00:0d:3a:f8:6f:e0"].replace(":", "").lower()
    a, b, c = low[:4], low[4:8], low[8:]
    assert out == "hv_netvsc %s eth0: VF slot 1 added\nE: PARTUUID=5f1a2b3c-1111-11ee-8333-111122223333\n" % (
        dash.join((a + b, c, a, b, c + a + b)))


@pytest.mark.parametrize("text, shown", [
    ('subclass "known" 1:52:54:00:9a:bc:de;', 'subclass "known" 1:00:1A:2B:00:00:00;'),
    ("dhcp-client-identifier 1:52:54:00:9a:bc:de;", "dhcp-client-identifier 1:00:1A:2B:00:00:00;"),
    ("ll header: 00000000: ff ff ff ff ff ff 52 54 00 9a bc de 08 06        ......RT....",
     "ll header: 00000000: ff ff ff ff ff ff 00 1a 2b 00 00 00 08 06"),
    ("ll header: 00000000: 52 54 00 9a bc de 52 54 00 9a bc df 81 00 00 05  RT....RT........",
     "ll header: 00000000: 00 1a 2b 00 00 00 00 1a 2b 00 00 01 81 00 00 05"),
    ("ll header: ff:ff:ff:ff:ff:ff:52:54:00:9a:bc:de:08:06", "ll header: ff:ff:ff:ff:ff:ff:00:1A:2B:00:00:00:08:06"),
])
def test_a_card_behind_its_hardware_type_and_in_the_header_of_a_martian(text, shown):
    from supportutils_scrub.mac_scrubber import macs_in
    assert _make().scrub(text) == shown
    assert "52:54:00:9a:bc:de" in {mac for _, mac in macs_in(text)}


@pytest.mark.parametrize("text", ["02:52:54:00:9a:bc:de x", "a 11:52:54:00:9a:bc:de", "1:52:54:00:9a:bc"])
def test_seven_octets_are_no_card(text):
    assert _make().scrub(text) == text


@pytest.mark.parametrize("text", [
    "bridge_id 8000.%s designated_root 8000.%s", "arpwatch: flip flop 192.0.2.17 %s (%s) eth0",
    "option dhcp-client-identifier 1:%s;", "-s %s -j DROP", "IF-MIB::ifPhysAddress.2 = STRING: %s"])
def test_a_card_without_leading_zeros(text):
    from supportutils_scrub.mac_scrubber import macs_in
    n = text.count("%s")
    for mac, full in (("0:50:56:a:b:d", "00:50:56:0a:0b:0d"), ("52:54:0:12:34:56", "52:54:00:12:34:56"), ("0:c:29:1:2:3", "00:0c:29:01:02:03")):
        assert _make().scrub(text % ((mac,) * n)) == text % (("00:1A:2B:00:00:00",) * n)
        assert [mac for _, mac in macs_in(text % ((mac,) * n))] == [full] * n


@pytest.mark.parametrize("text", [
    "1:80:c2:0:0:0", "33:33:0:0:0:1", "0:0:0:0:0:0", "sd 2:0:0:0: 10:20:30", "getopts a:b:c:d:e:f: opt", "boxblur=2:1:4:5:3:7",
    "2001:db8:0:1:2:3:4:5", "0:50:56:a:b", "0:50:56:a:b:c:d", "0:50:56:a:b:c::", "x0:50:56:a:b:c", "0:50:56:a:b:cx",
    "eth0-1:0:50:56:a:b:c"])
def test_short_groups_that_are_no_card(text):
    assert _make().scrub(text) == text


def test_a_card_in_the_notation_of_a_switch():
    from supportutils_scrub.mac_scrubber import macs_in
    s = _make()
    assert s.scrub("MACFLAP_NOTIF: Host 5254.009a.bcde in vlan 10, client (5254.009A.BCDF)") \
        == "MACFLAP_NOTIF: Host 001a.2b00.0000 in vlan 10, client (001A.2B00.0001)"
    assert [mac for _, mac in macs_in("Host 5254.009a.bcde.")] == ["52:54:00:9a:bc:de"]
    text = "1234.5678.9012 5254.009a.bcde.1 v5254.009a.bcde a.5254.009a.bcde 5254.009a.bcde-1 5254.009a.bcd"
    assert s.scrub(text) == text


def test_the_id_dhclient_gives_itself():
    out = _make().scrub("  option dhcp6.client-id 0:1:0:1:2a:b:de:f0:52:54:0:9a:bc:de;")
    assert out == "  option dhcp6.client-id 00:01:00:01:2a:0b:de:f0:00:1A:2B:00:00:00;"
    assert _make().scrub(out) == out


def test_no_two_cards_get_the_same_pseudonym_from_the_workers():
    macs = ["52:54:%02x:%02x:%02x:%02x" % (n % 7, n >> 8, n % 256, n * 31 % 256) for n in range(12000)]
    config = ScrubConfig()
    config.seen_macs = set(macs)
    one, other = (MACScrubber(config, mappings={}, deterministic=True) for _ in range(2))
    one.scrub("\n".join(macs))
    other.scrub("\n".join(reversed(macs)))
    assert one.mapping == other.mapping
    assert len(set(one.mapping.values())) == 12000


@pytest.mark.parametrize("vendors", [1, 30])       # beyond 20 the hints find the lines
@pytest.mark.parametrize("text, want", [
    ("Node GUID: 0x3cecef03009abcde", "Node GUID: 0x001a2b0300000000"),
    ("tap3cecef9abcde: <UP>", "tap001a2b000000: <UP>"),
    ("host \x1b[32m3cec.ef9a.bcde", "host \x1b[32m001a.2b00.0000"),
    ("node_guid:\t\t\t3cec:ef03:009a:bcde", "node_guid:\t\t\t001a:2b03:0000:0000"),
    # bnxt_re, irdma and rxe make theirs as IPv6 does
    ("0: rxe0: node_type ca node_guid 3eec:efff:fe9a:bcde", "0: rxe0: node_type ca node_guid 021a:2bff:fe00:0000"),
    ("mlx5_0/node_guid:3cec:ef03:009a:bcde", "mlx5_0/node_guid:001a:2b03:0000:0000"),
    ("rxe0/node_guid:3eec:efff:fe9a:bcde", "rxe0/node_guid:021a:2bff:fe00:0000"),
    ("inet6 2001:db8:1:2:3eec:efff:fe9a:bcde/64 fe80::3eec:efff:fe9a:bcde", None)])
def test_a_known_card_behind_letters_and_in_groups_of_four(text, want, vendors):
    config = ScrubConfig()
    config.seen_macs = ["3c:ec:ef:9a:bc:de"] + ["%02x:16:3e:9a:bc:de" % (4 * n) for n in range(20, 19 + vendors)]
    rest = "\n" + "nothing here\n" * 99
    assert MACScrubber(config, mappings={}).scrub(text + rest) == (want or text) + rest


@pytest.mark.parametrize("det", [False, True])
def test_the_address_of_an_infiniband_port_and_its_guid(det):
    text = "link/infiniband 80:00:02:08:fe:80:00:00:00:00:00:00:3c:ec:ef:03:00:9a:bc:de brd 00:ff:ff:ff:ff:12:40:1b:" \
           "ff:ff:00:00:00:00:00:00:ff:ff:ff:ff\n\t\tPort GUID: 0x3cecef03009abcde\n"
    config = ScrubConfig()
    config.seen_macs = Names([("network.txt", text)]).macs
    assert config.seen_macs == {"3c:ec:ef:9a:bc:de"}
    s = MACScrubber(config, mappings={}, deterministic=det)
    out = s.scrub(text)
    fake = s.mapping["3c:ec:ef:9a:bc:de"].lower().split(":")
    assert "80:00:02:08:fe:80:00:00:00:00:00:00:%s:03:00:%s brd" % (":".join(fake[:3]), ":".join(fake[3:])) in out.lower()
    assert "Port GUID: 0x%s0300%s\n" % ("".join(fake[:3]), "".join(fake[3:])) in out
    sha1 = "Fingerprint=" + ":".join("%02X" % (n * 37 % 256) for n in range(20))
    assert s.scrub(sha1) == sha1
