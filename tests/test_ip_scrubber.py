import pytest
from supportutils_scrub.ip_scrubber import IPScrubber
from supportutils_scrub.scrub_config import ScrubConfig


def _make(private=True):
    cfg = ScrubConfig(obfuscate_private_ip=private, obfuscate_public_ip=True)
    return IPScrubber(cfg, mappings={})


class TestPublicIP:
    def test_public_ip_replaced(self):
        s = _make()
        result = s.scrub("server 8.8.8.8 ok")
        assert "8.8.8.8" not in result
        assert "8.8.8.8" in s.mapping

    def test_multiple_ips_get_different_fakes(self):
        s = _make()
        result = s.scrub("dns 8.8.8.8 and 1.1.1.1")
        assert s.mapping["8.8.8.8"] != s.mapping["1.1.1.1"]

    def test_same_ip_same_fake(self):
        s = _make()
        result = s.scrub("a 8.8.8.8 b 8.8.8.8")
        fake = s.mapping["8.8.8.8"]
        assert result.count(fake) == 2

    def test_cidr_preserved(self):
        s = _make()
        result = s.scrub("net 10.0.0.0/24 here")
        assert "/24" in result


class TestPrivateIP:
    def test_private_skipped_by_default(self):
        s = _make(private=False)
        result = s.scrub("host 192.168.1.1 ok")
        assert "192.168.1.1" in result

    def test_private_replaced_when_enabled(self):
        s = _make(private=True)
        result = s.scrub("host 192.168.1.1 ok")
        assert "192.168.1.1" not in result

    def test_10_range(self):
        s = _make(private=True)
        result = s.scrub("gw 10.0.0.1")
        assert "10.0.0.1" not in result

    def test_172_range(self):
        s = _make(private=True)
        result = s.scrub("gw 172.16.5.1")
        assert "172.16.5.1" not in result


class TestSpecialIPs:
    def test_loopback_preserved(self):
        s = _make()
        assert "127.0.0.1" in s.scrub("localhost 127.0.0.1")

    def test_broadcast_preserved(self):
        s = _make()
        assert "255.255.255.255" in s.scrub("bcast 255.255.255.255")

    def test_zeros_preserved(self):
        s = _make()
        assert "0.0.0.0" in s.scrub("bind 0.0.0.0")


class TestVersionStringFalsePositives:
    """Regression: version strings like 0.8.9.0 must not be scrubbed."""

    def test_leading_zero_octet(self):
        s = _make()
        text = "libmodplug1 SUSE Linux Enterprise 12 0.8.9.0+git20170610"
        assert "0.8.9.0" in s.scrub(text)
        assert "0.8.9.0" not in s.mapping

    def test_version_prefix(self):
        s = _make()
        text = "version 3.2.1.0 installed"
        assert "3.2.1.0" in s.scrub(text)

    def test_real_ip_after_version(self):
        s = _make()
        text = "version 3.2.1.0 server 8.8.8.8"
        result = s.scrub(text)
        assert "3.2.1.0" in result
        assert "8.8.8.8" not in result

    @pytest.mark.parametrize("line", [
        '    ATTR{bios_version}=="2.4.1.0"',      # udevadm info -a in udev.txt
        '    ATTRS{firmware_version}=="2.4.1.0"',
        '\tFirmware Revision: 2.4.1.0',          # dmidecode
        'E: MODALIAS=dmi:bvnVendor:bvr2.4.1.0:bd01/01/2025:',
    ])
    def test_firmware_versions(self, line):
        s = _make()
        assert s.scrub(line) == line
        assert not s.mapping

    @pytest.mark.parametrize("line", [
        "BIOS 2.4.1.7 09/13/2023", "BIOS Version: 2.4.1.7", "Firmware 9.12.1.2 loaded", "firmware version: 9.12.1.2",
        "FW version 9.12.1.2", "bnx2x: fw 7.13.21.0 bc 7.16.6.0", "firmware-version: 7.13.21.0 bc 7.16.6.0",
        "BIOS 2.4.1.7, portable", "Firmware 9.12.1.2 - viable", "BIOS 2.4.1.7\nport 22 is up",
    ])
    def test_a_version_behind_its_word(self, line):
        s = _make(private=True)
        assert s.scrub(line) == line
        assert not s.mapping and not s.discover(line)[1] and not IPScrubber.addresses(line)

    @pytest.mark.parametrize("line", [
        "firmware server 198.51.100.7", "fw 198.51.100.7 port 22", "fw 198.51.100.7", "fw 9.12.1.2 dropped it",
        "BIOS update from 198.51.100.7", "fw=198.51.100.7", "fw=9.12.1.2 bc 7", "Firmware 198.51.100.7 is down",
        "firmware 9.12.1.2/24", "firmware 9.12.1.2:443", "firmware 9.12.1.2 port 443", "Firmware 9.12.1.2 to 203.0.113.9",
        "fw 9.12.1.2 dst 203.0.113.9", "bc 9.12.1.2", "bios: 198.51.100.7",
        "firmware 9.12.1.2, port 443", "Firmware 9.12.1.2  port 22", "Firmware 9.12.1.2 dport 22", "Firmware 9.12.1.2 sport 22",
        "Firmware 9.12.1.2 netmask 255.255.255.0", "Firmware 9.12.1.2 -> 203.0.113.9", "Firmware 9.12.1.2 > 203.0.113.9",
        "Firmware 9.12.1.2 TO 203.0.113.9", "Firmware 9.12.1.2 via 203.0.113.9", "mybios 9.12.1.2", "BIOS 10.1.2.3",
    ])
    def test_an_address_behind_such_a_word(self, line):
        s = _make(private=True)
        assert "198.51.100.7" not in s.scrub(line) and "9.12.1.2" not in s.scrub(line) and "10.1.2.3" not in s.scrub(line)
        assert s.mapping

    def test_a_range_behind_such_a_word(self):
        s = _make()
        assert s.scrub("firmware 9.12.1.2-9.12.1.9 allowed") == "firmware 198.16.0.2-198.16.0.9 allowed"

    def test_a_version_that_stands_elsewhere_as_an_address(self):
        other = "Accepted publickey for root from 9.12.1.2 port 22\n"
        line = "Firmware 9.12.1.2 loaded, dmi:bvnVendor:bvr9.12.1.2:bd09/13/2023:\n"
        s = _make()
        s._seen = IPScrubber.addresses(line + other)
        assert s.scrub(line) == line.replace("9.12.1.2 ", s.mapping["9.12.1.2"] + " ")


class TestSubnetAwareness:
    def test_same_subnet_ips_stay_together(self):
        s = _make(private=True)
        text = "gw 10.0.0.1/24 host 10.0.0.50"
        s.scrub(text)
        fake_gw = s.mapping.get("10.0.0.1")
        fake_host = s.mapping.get("10.0.0.50")
        if fake_gw and fake_host:
            # same /24 prefix
            assert fake_gw.rsplit('.', 1)[0] == fake_host.rsplit('.', 1)[0]

    def test_mapping_property(self):
        s = _make()
        s.scrub("test 8.8.8.8")
        assert isinstance(s.mapping, dict)
        assert len(s.mapping) >= 1

    def test_state_property(self):
        s = _make()
        s.scrub("test 8.8.8.8")
        assert isinstance(s.state, dict)
