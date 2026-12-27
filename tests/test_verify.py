import pytest
from supportutils_scrub.verify import (
    _is_safe_ipv4,
    _looks_like_version_context,
    _build_safe_ipv4_nets,
    _IP_RE,
    verify_scrubbed_folder,
)


class TestSafeIPv4:
    def test_real_cloudflare_not_safe(self):
        nets = _build_safe_ipv4_nets(obfuscate_private_ip=True)
        assert not _is_safe_ipv4("1.1.1.1", nets)

    def test_real_akamai_not_safe(self):
        nets = _build_safe_ipv4_nets(obfuscate_private_ip=True)
        assert not _is_safe_ipv4("2.16.1.2", nets)

    def test_fake_public_pool_safe(self):
        nets = _build_safe_ipv4_nets(obfuscate_private_ip=True)
        assert _is_safe_ipv4("198.16.1.2", nets)

    def test_loopback_safe(self):
        nets = _build_safe_ipv4_nets(obfuscate_private_ip=True)
        assert _is_safe_ipv4("127.0.0.1", nets)

    def test_private_safe_when_not_scrubbing(self):
        nets = _build_safe_ipv4_nets(obfuscate_private_ip=False)
        assert _is_safe_ipv4("10.0.0.1", nets)


class TestVersionContext:
    def test_version_keyword_suppresses(self):
        line = "kernel version 2.25.1.0"
        m = next(_IP_RE.finditer(line))
        assert _looks_like_version_context(line, m.start())

    def test_ver_keyword_suppresses(self):
        line = "ver: 1.0.8.177"
        m = next(_IP_RE.finditer(line))
        assert _looks_like_version_context(line, m.start())

    def test_nameserver_not_version(self):
        line = "nameserver 1.1.1.1"
        m = next(_IP_RE.finditer(line))
        assert not _looks_like_version_context(line, m.start())

    def test_release_keyword_suppresses(self):
        line = "release 16.0.0.4"
        m = next(_IP_RE.finditer(line))
        assert _looks_like_version_context(line, m.start())

    @pytest.mark.parametrize("line", [
        '    ATTR{bios_version}=="2.4.1.0"',      # udevadm info -a
        '    ATTRS{firmware_version}=="2.4.1.0"',
        '\tFirmware Revision: 2.4.1.0',          # dmidecode
    ])
    def test_udev_attribute_and_revision_suppress(self, line):
        m = next(_IP_RE.finditer(line))
        assert _looks_like_version_context(line, m.start())

    @pytest.mark.parametrize("line, known, unknown", [
        ("BIOS 9.12.1.2 09/13/2023", 1, 0), ("fw 9.12.1.2 bc 7.16.6.0", 1, 0), ("fw 9.12.1.2", 1, 1), ("Firmware 9.12.1.2 port 22", 1, 1), ("Firmware 9.12.1.2 -> x", 1, 1),
        ("dmi:bvnVendor:bvr9.12.1.2:bd09/13/2023:", 0, 0),
    ])
    def test_a_firmware_version_is_reported_when_the_run_knew_the_address(self, tmp_path, line, known, unknown):
        (tmp_path / "a.txt").write_text(line + "\n")
        for ips, count in ({"9.12.1.2": "198.16.0.2"}, known), ({}, unknown):
            found = verify_scrubbed_folder(str(tmp_path), {"ip": ips}, check_identity=False, jobs=1)
            assert {f["value"] for f in found} == ({"9.12.1.2"} if count else set()), found

    def test_plain_ip_not_version(self):
        line = "gateway 8.8.8.8"
        m = next(_IP_RE.finditer(line))
        assert not _looks_like_version_context(line, m.start())


class TestIPBoundary:
    def test_rpm_version_with_plus_not_matched(self):
        line = "upower-lang 1.90.7.13+git.4f1ef04-160000.2.2"
        assert list(_IP_RE.finditer(line)) == []

    def test_rpm_version_space_separated_with_plus(self):
        line = "tuned 2.25.1.0+git.889387b-16000"
        assert list(_IP_RE.finditer(line)) == []

    def test_real_ip_before_slash_still_matches(self):
        line = "gateway 192.168.1.1/24"
        hits = [m.group(1) for m in _IP_RE.finditer(line)]
        assert "192.168.1.1" in hits


class TestKerberosRegex:
    def test_binary_garbage_rejected(self):
        from supportutils_scrub.verify import _KERBEROS_RE
        for junk in ("HtAHEH@HHEHP", "HEH@HUHP", "HEH@HEHE", "HtPhH@HHHH"):
            assert _KERBEROS_RE.search(junk) is None, junk

    def test_real_principal_matches(self):
        from supportutils_scrub.verify import _KERBEROS_RE
        for real in ("admin@EXAMPLE.COM", "krbtgt@AD.EXAMPLE.LOCAL"):
            assert _KERBEROS_RE.search(real) is not None, real


@pytest.mark.parametrize("section, real, text", [
    ("ldap_dn", "sudoers", "# /etc/sudoers\nldap_sudo_search_base = ou=ou_1,dc=dom1,dc=aaa\n"),
    ("ldap_dn", "accounts", "Description=Accounts Service\nAcOn=Accounts\n"),
    ("ldap_dn", "opensuse", "issuer=C = DE, O = openSUSE, CN = host-1\nissuer=O=openSUSE\n"),
    ("password", "00:00:00:00:00:00", "link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n"),
    ("mac", "02:00:00:00:00:01", "UUID=5f1a2b3c-1111-11ee-8333-020000000001\n"),
    ("host", "", "firmware:       bnx2x/bnx2x-e2-7.13.21.0.fw\n"),
    ("host", "", "irqbalance  SUSE Linux 16  1.9.4.0.git+f8b8cdd-160000.2.2\n"),
    ("host", "", "ring kiq_0.2.1.0 uses VM\nip access-list permit 100.80.0.0 0.0.0.255\n"),
])
def test_ordinary_text_is_no_leak(tmp_path, section, real, text):
    (tmp_path / "a.txt").write_text(text)
    assert verify_scrubbed_folder(str(tmp_path), {section: {real: "x"}}, jobs=1) == []


def test_an_ldap_name_and_every_notation_of_a_mac_are_searched_for(tmp_path):
    (tmp_path / "a.txt").write_text("CN=sudoers,DC=x\nsuffix dc=sudoers\n000ec6aabb01 000e.c6aa.bb01 000ec6fffeaabb01\n")
    maps = {"ldap_dn": {"sudoers": "ou_1"}, "mac": {"00:0e:c6:aa:bb:01": "00:1A:2B:00:00:00"}}
    found = verify_scrubbed_folder(str(tmp_path), maps, jobs=1)
    assert [f["value"] for f in found if f["category"] != "unlisted MAC"] \
        == ["sudoers", "sudoers", "000ec6aabb01", "000e.c6aa.bb01", "000ec6fffeaabb01"]
