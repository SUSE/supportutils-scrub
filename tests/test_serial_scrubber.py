import pytest
from supportutils_scrub.serial_scrubber import SerialScrubber


def _make():
    return SerialScrubber(mappings={})


class TestSerialScrub:
    def test_serial_number_replaced(self):
        s = _make()
        s.pre_scan("Serial Number: ABC12345XYZ")
        result = s.scrub("Serial Number: ABC12345XYZ")
        assert "ABC12345XYZ" not in result

    def test_uuid_replaced(self):
        s = _make()
        uuid = "550e8400-e29b-41d4-a716-446655440000"
        s.pre_scan(f"UUID: {uuid}")
        result = s.scrub(f"UUID: {uuid}")
        assert uuid not in result

    def test_not_specified_skipped(self):
        s = _make()
        s.pre_scan("Serial Number: Not Specified")
        assert len(s.mapping) == 0

    def test_null_uuid_skipped(self):
        s = _make()
        s.pre_scan("UUID: 00000000-0000-0000-0000-000000000000")
        assert len(s.mapping) == 0

    def test_mapping_property(self):
        s = _make()
        s.pre_scan("Serial Number: REAL123")
        assert isinstance(s.mapping, dict)

    def test_dash_placeholder_skipped(self):
        # DMI empty-field placeholder: "Serial Number: -" must NOT become a serial,
        # or every hyphen in the capture gets substring-replaced.
        s = _make()
        s.pre_scan("Serial Number: -")
        s.pre_scan("Asset Tag: -")
        assert len(s.mapping) == 0

    def test_dash_placeholder_does_not_corrupt_hyphens(self):
        s = _make()
        s.pre_scan("Serial Number: -")
        text = ("2026-07-16T00:47 kernel-default-6.4.0-150600 "
                "iqn.2009-04.com.example:target")
        assert s.scrub(text) == text          # nothing altered

    def test_short_or_punctuation_values_skipped(self):
        for placeholder in ("-", ".", "0", "AB", "12", "--", "   ", "N/A"):
            s = _make()
            s.pre_scan(f"Serial Number: {placeholder}")
            assert len(s.mapping) == 0, placeholder

    def test_real_serial_still_scrubbed(self):
        # the guard must not suppress genuine serials (>= 4 alphanumerics)
        s = _make()
        s.pre_scan("Part Number: ABC-123-XYZ")
        assert s.scrub("Part Number: ABC-123-XYZ") != "Part Number: ABC-123-XYZ"

    def test_a_blank_field_does_not_take_the_next_line(self):
        text = ("Base Board Information\n\tSerial Number:               \n\tAsset Tag:       \n\tFeatures:\n"
                "Chassis Information\n\tAsset Tag:\n\tBoot-up State: Safe\n")
        s = _make()
        s.pre_scan(text)
        assert not s.mapping

    @pytest.mark.parametrize("line", [
        "E: ID_SERIAL_SHORT=%s", "E: ID_SCSI_SERIAL=%s", "sn        : %s", '    Serial: "%s"', '  Serial ID: "%s"',
        " Product Serial        : %s", " Board Serial          : %s", " Chassis Serial        : %s",
        "\t\t[SN] Serial number: %s", "Serial number:        %s", "[    3.141592] usb 1-3: SerialNumber: %s",
        "      Machine ID: %s", "  iSerial                 3 %s", '    serialnum           = "%s"',
        "smartd[1870]: Device: /dev/sda [SAT], ST2000NM0055-1V4104, S/N:%s, WWN:5-000c50-0a4b2c3d4, FW:SN04",
        "\tVendor SN                                 : %s", "Dec 23 10:00:00 | sdb: serial = %s", "E: SCSI_IDENT_SERIAL=%s",
        " Model=ST2000NM0055-1V4104, FwRev=SN04, SerialNo=%s", "Serial No       : %s", "Serial Number = %s", "SN = %s",
        "   Controller Serial Number                 : %s", "Smart Array P408i-a SR Gen10 in Slot 0 (Embedded)  (sn: %s)",
        " Product Asset Tag     : %s", "[    10.123] (II) modeset(0): Serial No: %s", "  Hardware Serial: %s",
        '    serial              = "%s      "', '    serial_num          = "%s"'])
    def test_other_tools_than_dmidecode(self, line):
        s = _make()
        s.pre_scan("x\n" + line % "S64FNE0R603103" + "\n")
        assert s.scrub("ata-DISK_00A07_S64FNE0R603103 -> ../../sda") == "ata-DISK_00A07_SERIAL_0 -> ../../sda"

    @pytest.mark.parametrize("line", [
        "\tVendor SN                                 : %s", "Dec 23 10:00:00 | sdc: serial = 50 %s", " Product Serial        : %s",
        '    Serial: "%s"', "Serial No       : %s"])
    def test_a_serial_number_of_seven_characters(self, line):
        s = _make()
        s.pre_scan("x\n" + line % "5XJ7K2M" + "\n")
        assert s.scrub(line % "5XJ7K2M") == line % "SERIAL_0"

    @pytest.mark.parametrize("line", [
        "usb usb1: SerialNumber: 0000:00:14.0", "E: ID_SERIAL_SHORT=0000:05:00.0", "E: ID_SERIAL_SHORT=28754-0000:00:07.7",
        "E: ID_SERIAL_SHORT=noserial", '  Serial ID: "0000:05:00.0"', "usb 1-3: New USB device strings: Mfr=1, SerialNumber=3",
        "serial: /devices/pnp0/00:03", "Serial: 8250/16550 driver, 32 ports", "sn : ", "serial = yes",
        "E: ID_SERIAL_SHORT=drive-scsi0-0-0-0", "session Machine ID: %m", "        Serial Number: 4096 (0x1000)",
        "        Serial Number: 1234567890 (0x499602d2)", "\tserial = 2026122301",
        "/dev/nvme1n1   196608000   1024 196606976    1% /srv/data", "  /dev/nvme2n1   vgdata01 lvm2 a--  <512.00g    0",
        "search --no-floppy --fs-uuid 1a2b3c4d-1111-4222-8333-9a8b7c6d5e4f", "root=UUID=1a2b3c4d-1111-4222-8333-9a8b7c6d5e4f",
        "mdadm --assemble --uuid 1a2b3c4d:11114222:83339a8b:7c6d5e4f", "blkid --uuid 1a2b3c4d-1111-4222-8333-9a8b7c6d5e4f",
        "  iSerial                 0", "  iSerial                 1 0000:00:14.0"])
    def test_what_is_no_serial_number(self, line):
        s = _make()
        s.pre_scan("x\n" + line + "\ny\n")
        assert not s.mapping


def test_a_uuid_in_capitals():
    s = _make()
    s.pre_scan("\tUUID: 1a2b3c4d-1111-4222-8333-9a8b7c6d5e4f\n")
    assert s.scrub("SMBIOS UUID 1A2B3C4D-1111-4222-8333-9A8B7C6D5E4F") == "SMBIOS UUID " + s.mapping[
        "1a2b3c4d-1111-4222-8333-9a8b7c6d5e4f"]


@pytest.mark.parametrize('escape', ['#011', '#012', '\\n', '\\t', '%2F'])
def test_a_serial_behind_an_escape(escape):
    s = _make()
    s.take(['i-0a1b2c3d4e5f60718'])
    assert s.scrub('STOPPINGINSTANCES' + escape + 'i-0a1b2c3d4e5f60718 x') == 'STOPPINGINSTANCES' + escape + 'SERIAL_0 x'


def test_the_vital_data_of_a_card_begin_with_the_number_of_the_server():
    s = _make()
    text = "\t\t\t[VU] Vendor specific: 7X12345678LNVX0P3\n\t\t\t[V1] Vendor specific: 7X12345678 rev 2\n"
    s.pre_scan(text)
    assert s.scrub(text) == "\t\t\t[VU] Vendor specific: SERIAL_0\n\t\t\t[V1] Vendor specific: 7X12345678 rev 2\n"


def test_the_raw_bytes_of_the_smbios_table_go():
    out = _make().scrub("""\
----- SMBIOS Structure Table 0xf5220 - 0xf53c1 -----
  f5220  01 1b 00 01 01 02 03 04 4d 3c 2b 1a 11 11 22 42  "........M<+...\"B"
  f5230  83 33 9a 8b 7c 6d 5e 4f 06 00 00 41 42 43 31 32  ".3..|m^O...ABC12"
----- SMBIOS Structure Table end -----
  type 0x00 [0x0000]: 00 18 00 00 01 02
       str1: "SeaBIOS"
  type 0x01 [0x0100]: 01 1b 00 01 01 02 03 04 4d 3c 2b 1a 11 11 22 42 83 33 9a 8b 7c 6d 5e 4f 06
       str1: "QEMU"
""")
    assert "4d 3c" not in out and "ABC12" not in out
    assert "type 0x00 [0x0000]: 00 18 00 00 01 02\n" in out and 'str1: "QEMU"' in out


def test_headings_in_one_line_take_linear_time():
    import time
    start = time.process_time()
    _make().scrub("----- SMBIOS Structure Table " * 15000 + "\n")
    assert time.process_time() - start < 2


@pytest.mark.parametrize("line", [
    "      Machine/Cabinet Serial No...21ABCD7", "serial_number=IBM,0221ABCD7", "        Serial Number...............21ABCD7"])
def test_an_ibm_power_system(line):
    s = _make()
    s.pre_scan("x\n" + line + "\n")
    assert s.scrub("fcs0 U8286.42A.21ABCD7-V3-C2-T1") == "fcs0 U8286.42A.SERIAL_0-V3-C2-T1"
    assert "21ABCD7" not in s.scrub(line)


def test_the_management_console_of_a_power_system():
    s = _make()
    s.pre_scan("hmc0=x=0;HscName=9000CR9*1234567;HscHostName=ab-hmc-one;HscIPAddr=192.0.2.9;\nHscName=V1.2*aaaaaaa1;HscName=;\n")
    assert list(s.mapping) == ["1234567", "aaaaaaa1"]
    assert s.scrub("HscName=9000CR9*1234567;x 9000-CR9*1234567 12345678") == "HscName=9000CR9*SERIAL_0;x 9000-CR9*SERIAL_0 12345678"


def test_the_enclosure_in_an_ibm_location_code():
    s = _make()
    s.pre_scan("  ent0             U78D3.ND1.WZS0ABC-P0-C5-T1  4-Port Gigabit Ethernet PCI-Express Adapter\n")
    assert s.scrub("U78D3.ND1.WZS0ABC-P1-C14") == "U78D3.ND1.SERIAL_0-P1-C14"


def test_an_ibm_z_system():
    s = _make()
    s.pre_scan("Type:                 2964\nSequence Code:        00000000000DEAD7\nPlant:                02\n")
    assert s.scrub("Sequence Code: 00000000000DEAD7") == "Sequence Code: SERIAL_0"


def test_every_file_is_read_for_serial_numbers(tmp_path):
    from supportutils_scrub.pipeline import extract_serials
    for name in ("udev.txt", "messages.txt", "sysfs.txt", "lparcfg"):
        f = tmp_path / name
        f.write_text("Serial Number:    S64FNE0R603105\n")
        assert list(extract_serials([str(f)], {})) == ["S64FNE0R603105"], name


def test_the_uuid_of_the_machine_and_not_of_a_file_system(tmp_path):
    from supportutils_scrub.pipeline import extract_serials
    text = "UUID: 1a2b3c4d-1111-4222-8333-9a8b7c6d5e4f\n"
    for name, body, want in (("hardware.txt", text, 1), ("fs-diskio.txt", text, 0),
                             ("notes.txt", "Handle 0x0100, DMI type 1, 27 bytes\n" + text, 1)):
        (tmp_path / name).write_text(body)
        assert len(extract_serials([str(tmp_path / name)], {})) == want, name


@pytest.mark.parametrize("tag,line", [
    ("10042", "sshd[10042]: connect to port 10042 failed"), ("Dell", "Manufacturer: Dell Inc."),
    ("Amazon EC2", "Manufacturer: Amazon EC2"), ("Rack12", None), ("5XJ7K2M", None), ("HGKWDRT", None),
    ("00000001", "irq mask 00000000,00000001, ata1.00: status 00000001"),
    ("VMware-56 4d 1a 2b 3c 4d 5e 6f-70 81 92 a3 b4 c5 d6 e7", None), ("1012345", None)])
def test_an_asset_tag_that_is_a_word_is_replaced_in_its_place(tag, line):
    s = _make()
    s.pre_scan(f"\tAsset Tag: {tag}\n")
    assert s.scrub(f"x\n\tAsset Tag: {tag}\n") == "x\n\tAsset Tag: SERIAL_0\n"
    assert s.scrub(line or f"see {tag}.") == (line or "see SERIAL_0.")


def test_verify_does_not_look_for_such_a_word(tmp_path):
    from supportutils_scrub.verify import verify_scrubbed_folder
    (tmp_path / "a.txt").write_text("sshd[1004210]: Manufacturer: Amazon EC2 5XJ7K2M\n"
                                    "UUID: 00000000-0000-0000-0000-000000000001\n")
    found = verify_scrubbed_folder(str(tmp_path), {"serial": {
        "Amazon EC2": "SERIAL_0", "5XJ7K2M": "SERIAL_1", "00000001": "SERIAL_2"}}, check_identity=False)
    assert [f["value"] for f in found] == ["5XJ7K2M"]


@pytest.mark.parametrize("line", [
    "      <serial>%s</serial>", "      <entry name='serial'>%s</entry>", "Target: iqn.1992-08.com.netapp:sn.%s:vs.3 (non-flash)",
    "/dev/nvme0n1          /dev/ng0n1            %s       Example SSD 970          1         512.11  GB / 512.11  GB",
    "/dev/nvme0n1     %s       Example SSD 970          1         512.11  GB / 512.11  GB",
    "-smbios type=1,manufacturer=KVM,serial=%s,sku=x", '-device \'{"driver":"virtio-blk-pci","id":"virtio-disk0","serial":"%s"}\''])
def test_the_serial_number_of_a_disk_of_a_guest_or_a_filer(line):
    s = _make()
    s.pre_scan("x\n" + line % "84189c1a2b3c" + "\n")
    assert s.scrub(line % "84189C1A2B3C") == line % "SERIAL_0"


@pytest.mark.parametrize("line", [
    "  <uuid>%s</uuid>", "nqn.2014-08.org.nvmexpress:uuid:%s", "-uuid %s \\", "qemu-system-x86_64 -S -uuid %s -smbios type=1",
    "type=VIRT_CONTROL msg=audit(1766473262.004:9004): pid=1 msg='virt=kvm op=start vm=\"web01\" uuid=%s vm-pid=6120",
    "libvirtd[1420]: Domain id=3 name='web01' uuid=%s is tainted: high-privileges",
    "libvirtd[1420]: Domain not found: no domain with matching uuid '%s' (web01)"])
def test_the_uuid_of_a_guest_and_of_an_nvme_host(line):
    s, uuid = _make(), "1a2b3c4d-1111-4222-8333-9a8b7c6d5e4f"
    s.pre_scan("x\n" + line % uuid + "\n")
    assert s.scrub(uuid) == s.mapping[uuid]


def test_the_number_of_a_windows_domain():
    s = _make()
    s.pre_scan("SID for domain EXA is: S-1-5-21-1234567890-2345678901-3456789012\n")
    assert s.scrub("objectSID=S-1-5-21-1234567890-2345678901-3456789012-1107, S-1-5-32-544") \
        == "objectSID=S-1-5-21-SERIAL_0-1107, S-1-5-32-544"


def test_a_serial_number_glued_into_an_nqn():
    s = _make()
    s.pre_scan("x\nsn        : S64FNE0R603103\n")
    assert s.scrub("NQN=nqn.2014.08.org.nvmexpress:144d144dS64FNE0R603103      SAMSUNG") \
        == "NQN=nqn.2014.08.org.nvmexpress:144d144dSERIAL_0      SAMSUNG"


@pytest.mark.parametrize('line', [
    'scsi-3%s-part1 -> ../../sda', 'PUR-L001 (3%s) dm-7', 'wwn-0x%s', 'ID_SERIAL=3%s', 'lu id: 0x%s, S/N: x',
    'dev-disk-by\\x2did-scsi\\x2d3%s\\x2dpart2.device', '<udev-id>scsi-3%s</udev-id>', 'dm-uuid-mpath-3%s', 'eui.%s'])
def test_the_number_of_a_disk_behind_its_type(line):
    s = _make()
    s.take(['600a0980aa1b2c3ddd1122ff33445566', 'ABCDEF1234'])
    assert s.scrub(line % '600a0980aa1b2c3ddd1122ff33445566') == line % 'SERIAL_0'
    assert s.scrub('3ABCDEF1234 0xABCDEF1234 a3600a0980aa1b2c3ddd1122ff33445566') == \
        '3ABCDEF1234 0xABCDEF1234 a3600a0980aa1b2c3ddd1122ff33445566'
