import re

import pytest
from supportutils_scrub.learn import Names
from supportutils_scrub.modes import folder
from supportutils_scrub.scrub_config import ScrubConfig
from supportutils_scrub.scrubber import is_pseudonym
from supportutils_scrub.serial_scrubber import SerialScrubber, serial_numbers
from supportutils_scrub.verify import verify_scrubbed_folder

from test_every_mode_learns import tree
from test_review_modes import _args, _Logger, _mappings_file, _saved_mapping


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
    assert s.scrub('STOPPINGINSTANCES' + escape + 'i-0a1b2c3d4e5f60718 x') == 'STOPPINGINSTANCES' + escape + 'i-SERIAL_0 x'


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


AWS, VM, GOOGLE = 'i-0c5f7a1e9b3d2468f', '5d8e2b17-1c2d-4e3f-9a8b-7c6d5e4f3a2b', '7318264905518273645'


def ids(text):
    return list(serial_numbers('x\n' + text + '\n'))


@pytest.mark.parametrize('line', [
    'instance-id: %s', '"instanceId" : "%s"', '/var/lib/cloud/instances/%s/user-data.txt',
    'cloud-init[812]: init instance %s done', 'arn:aws:ec2:eu-central-1:x:instance/%s', 'sem_%s_x', r'\"instance\":\"%s\"',
    'x%%2F%s%%2Fy', 'web01:%s;web02', r'"log": "a\n%s\tb"', 'STOPPING#012%s x'])
def test_the_id_of_a_machine_at_amazon(line):
    s = _make()
    s.pre_scan(line % AWS)
    assert s.scrub(line % AWS + ' ' + AWS.upper()) == line % 'i-SERIAL_0' + ' i-SERIAL_0'


@pytest.mark.parametrize('kind', ['i', 'vpc', 'subnet', 'eni', 'sg', 'vol', 'eipalloc', 'rtb', 'igw'])
def test_what_belongs_to_it_keeps_its_kind(kind):
    s = _make()
    text = f'use {kind}-0c5f7a1e9b3d2468f and {kind}-1a2b3c4d.'
    s.pre_scan(text)
    assert s.scrub(text) == f'use {kind}-SERIAL_0 and {kind}-SERIAL_1.'


def test_words_that_look_like_the_id_of_a_machine_stay():
    text = ('for i-0 in x; vol-1 sg-persist subnet-manager eni-config i-20261227 vol-20261227101112123 i-deadbeef\n'
            'ami-0c5f7a1e9b3d2468f ami-1a2b3c4d sg-1a2b3c4 i-1a2b3c4d5 rtb-manager-1.2 multi-1a2b3c4d api-i-1a2b3c4d\n'
            'commit 1a2b3c4d5e6f1a2b3c4d5e6f1a2b3c4d5e6f1a2b kernel-1a2b3c4d v1.2-3-g1a2b3c4d sg3_utils-1.47-1a2b3c4d\n'
            f'vol-{VM} UUID=1a2b3c4d-1111-4222-8333-9a8b7c6d5e4f / xfs\nsize {GOOGLE}\nid: {GOOGLE}\n"id": {GOOGLE},\n'
            f'"vmImageId": "{VM}", "extensionId": "{VM}", id: {VM}\ninstance-id: iid-datasource-none\n'
            'instance id 00 of PRD\n"instanceId": "00000000-0000-0000-0000-000000000000"\nvm id: 12\n'
            'instance_id: web01\n/usr/sap/instances/1234567890\n')
    assert ids(text) == []


@pytest.mark.parametrize('line', [
    '"vmId": "%s"', 'vmId: %s', '<vmId>%s</vmId>', r'{\"vmId\":\"%s\"}', 'AZURE_VM_ID=%s', 'instance-id: %s', 'VM ID is %s',
    '/var/lib/cloud/instances/%s/sem'])
def test_the_id_of_a_machine_at_azure(line):
    s = _make()
    s.pre_scan(line % VM)
    assert s.scrub(line % VM.upper()) == line % '00000000-0000-0000-0000-000000000000'
    s.pre_scan(line % '00000000-0000-0000-0000-000000000007')       # a pseudonym
    assert list(s.mapping) == [VM]


INSTANCE = """{"attributes":{"x":"y"},"disks":[{"index":0,"z":{"a":1}}],"hostname":"web01","id":%s,
"licenses":[{"id":"5926592092274602096"}],"machineType":"projects/1/machineTypes/n1","tags":["a"]}"""


@pytest.mark.parametrize('text', [
    'instance-id: %s', 'GCE_INSTANCE_ID=%s', '"instance_id":"%s"', '/var/lib/cloud/instances/%s/', 'instance/id %s',
    'x/zones/europe-west1-b/instances/%s',
    'instance:\n  attributes:\n    id: 5926592092274602096\n  licenses:\n  - id: 5926592092274602096\n  id: %s\nproject:\n  id: 1234567890123456789',
    '  <instance>\n    <name>web01</name>\n    <id>%s</id>\n  </instance>',
    "cpuPlatform: Intel\ndisks:\n- boot: true\nid: '%s'\nkind: compute#instance",
    "id: '%s'\nkind: compute#instance", 'name: web01\nid: %s\nzone: projects/1/zones/europe-west1-b',
    'machine-type: n1\nid: %s', INSTANCE, INSTANCE.replace('"', r'\"'), '{"instance":' + INSTANCE + ',"project":{"id":1234567890123456789}}',
    '{"instance": {"id": %s, "name": "web01"}}', '{"cpuPlatform":"Intel","id":%s}',
    '{\n  "id": %s,\n  "name": "web01",\n  "zone": "projects/1/zones/europe-west1-b"\n}'])
def test_the_id_of_a_machine_at_google(text):
    assert ids(text % GOOGLE) == [GOOGLE]


@pytest.mark.parametrize('text', [
    "id: '%s'\nkind: compute#disk\nzone: https://www.googleapis.com/x", "id: '%s'\nkind: compute#instanceTemplate",
    'id: %s\n\nmachine-type: n1', 'machine-type: n1\n#==[ Command ]===#\nid: %s', 'machine-type: n1\n---\nid: %s',
    '[{"id":%s},{"machineType":"n1"}]', '{"machineType":"n1","disk":{"id":%s}}', 'instance:\n  name: web01\nid: %s',
    '{"instance":{"name":"web01"},"id":%s}', '  id: %s\nmachine-type: n1', 'machine-type: n1\nprevious id: %s'])
def test_a_number_beside_another_instance_stays(text):
    assert ids(text % GOOGLE) == []


def test_the_asset_tag_and_the_disk_are_not_given_a_second_name():
    s = _make()
    s.pre_scan(f'\tSerial Number: ec25d8e2-1c2d-4e3f-9a8b-7c6d5e4f3a2b\n\tAsset Tag: {AWS}\ninstance-id: {AWS}\n'
               'vol0a1b2c3d4e5f60718 x vol-0a1b2c3d4e5f60718\n')
    assert s.scrub(f'{AWS} Store_vol0a1b2c3d4e5f60718-part1 vol-0a1b2c3d4e5f60718') == \
        'i-SERIAL_1 Store_vol-SERIAL_2-part1 vol-SERIAL_2'


def test_an_older_mapping_keeps_the_name_of_a_machine():
    s = SerialScrubber(mappings={'serial': {AWS: 'SERIAL_4', 'vol0a1b2c3d4e5f60718': 'SERIAL_2'}})
    s.pre_scan(f'{AWS} vol-0a1b2c3d4e5f60718 sg-1a2b3c4d')
    assert s.scrub(f'{AWS} vol-0a1b2c3d4e5f60718 sg-1a2b3c4d') == 'SERIAL_4 SERIAL_2 sg-SERIAL_3'


def test_the_names_in_an_output_scrubbed_again_are_not_given_twice():
    s = _make()
    text = '\tAsset Tag: i-SERIAL_0\n/x/vol-SERIAL_1 instance-id: SERIAL_2\n'
    s.pre_scan(text + f'{AWS}\n')
    assert s.scrub(text + AWS) == text + 'i-SERIAL_3'


@pytest.mark.parametrize('text', [
    f'"id":{GOOGLE},{{' * 20000, f'"id":{GOOGLE},{{}}' * 20000, '"instance":{' * 40000, '"machineType":{"a":1},' * 20000,
    f'id: {GOOGLE}\n' * 20000, f'id: {GOOGLE}\n' + ' a: 1\n' * 100000, 'machine-type: x\n' * 30000, 'instance:\n ' * 40000,
    ''.join(' ' * (i % 200) + f'id: {GOOGLE}\n' for i in range(10000)), 'instance id ' * 40000, 'i-' * 200000, ' ' * 400000,
    '"id":' + '{' * 400000, 'vol' + '0a' * 200000, '/instance-id' + ' ' * 400000, '/instance-id\n' * 40000,
    'vol1a2b3c4d ' * 40000, 'Amazon Elastic Block Store' + ' ' * 400000, 'nvme.1d0f-766f6c' + '30' * 200000])
def test_the_search_for_the_id_of_a_machine_takes_linear_time(text):
    import time
    start = time.process_time()
    serial_numbers(text + '\nmachineType "instance": id compute#instance\n')
    assert time.process_time() - start < 2


CLOUD = {'a.txt': f'started {AWS} in vpc-1a2b3c4d\n/var/lib/cloud/instances/{AWS}/user-data.txt\n{VM.upper()} {GOOGLE}\n'
                  'i-0 vol-1 sg-persist subnet-manager eni-config ami-0fedcba9876543210\n',
         'b.txt': f'instance-id: {AWS}\n"vpcId" : "vpc-1a2b3c4d"\n"vmId": "{VM}"\ninstance:\n  id: {GOOGLE}\n',
         f'cloud/instances/{AWS}/log.txt': 'nothing\n', 'cloud/vol-0a1b2c3d4e5f60718.txt': 'nothing\n'}


def _scrubbed_cloud(tmp_path, jobs, **kw):
    folder.run_folder_mode(_args([tree(tmp_path / f'case{jobs}', CLOUD)], tmp_path, jobs=jobs, **kw), _Logger())
    root = tmp_path / f'case{jobs}_scrubbed'
    return root, {str(p.relative_to(root)): p.read_text() for p in sorted(root.rglob('*')) if p.is_file()}


def test_the_id_of_a_machine_has_one_name_in_every_file_and_path(tmp_path):
    root, one = _scrubbed_cloud(tmp_path, 1)
    assert _scrubbed_cloud(tmp_path / 'four', 4)[1] == one
    first = re.search(r'started (i-SERIAL_\d+) in (vpc-SERIAL_\d+)\n/var/lib/cloud/instances/(.*)/user-data.txt\n(0{8}-\S+) (SERIAL_\d+)\n'
                      r'i-0 vol-1 sg-persist subnet-manager eni-config ami-0fedcba9876543210\n', one['a.txt'])
    machine, vpc, again, vm, google = first.groups()
    assert machine == again and len({machine[2:], vpc[4:], google}) == 3
    assert one['b.txt'].endswith(f'instance-id: {machine}\n"vpcId" : "{vpc}"\n"vmId": "{vm}"\ninstance:\n  id: {google}\n')
    assert f'cloud/instances/{machine}/log.txt' in one and [n for n in one if re.fullmatch(r'cloud/vol-SERIAL_\d+\.txt', n)]
    mapping = _saved_mapping(tmp_path)
    assert mapping['serial'][AWS] == machine and not verify_scrubbed_folder(str(root), mapping)
    (root / 'c.txt').write_text(f'{AWS}\n{VM}\n{GOOGLE}\n')
    assert {f['value'] for f in verify_scrubbed_folder(str(root), mapping)} == {AWS, VM, GOOGLE}


@pytest.mark.parametrize('jobs', [1, 4])
def test_the_id_of_a_machine_keeps_the_name_the_mapping_has(tmp_path, jobs):
    known = {AWS: 'i-SERIAL_7', VM: '00000000-0000-0000-0000-000000000008', GOOGLE: 'SERIAL_9'}
    _, out = _scrubbed_cloud(tmp_path, jobs, mappings=_mappings_file(tmp_path, {'serial': known}))
    assert 'started i-SERIAL_7 in vpc-SERIAL_' in out['a.txt'] and f'{known[VM]} SERIAL_9\n' in out['a.txt']
    assert 'cloud/instances/i-SERIAL_7/log.txt' in out


def test_with_serial_numbers_off_the_id_of_a_machine_stays(tmp_path):
    _, out = _scrubbed_cloud(tmp_path, 1, cfg=ScrubConfig(dataset_dir=str(tmp_path / 'ds'), obfuscate_serial=False))
    assert out['a.txt'].endswith(CLOUD['a.txt'])


VOL, HEX = 'vol-0a1b2c3d4e5f60718', '766f6c3061316232633364346535663630373138'
UNIT, UNIT_VM = VOL.replace('-', '\\x2d'), VM.replace('-', '\\x2d')
EBS = f'nvme-nvme.1d0f-{HEX}-416d617a6f6e20456c617374696320426c6f636b2053746f7265-00000001'
SPELLED = {
    'systemd.txt': f'var-lib-kubelet-plugins-kubernetes.io-aws\\x2debs-mounts-aws-eu\\x2dcentral\\x2d1a-{UNIT}.mount loaded active mounted\n'
                   f'var-lib-cloud-instances-{UNIT_VM}.mount loaded\nvar-lib-cloud-instances-i\\x2d0c5f7a1e9b3d2468f.mount loaded\n',
    'lvm.txt': '/dev/mapper/vgdata-vol--0a1b2c3d4e5f60718 10G\n',
    'udev.txt': f'{EBS} -> ../../nvme0n1\nE: ID_WWN={EBS[5:]}\n'}


@pytest.mark.parametrize('jobs', [1, 4])
def test_an_id_goes_in_every_way_it_is_spelled(tmp_path, jobs):
    folder.run_folder_mode(_args([tree(tmp_path / 'case', SPELLED)], tmp_path, jobs=jobs), _Logger())
    root, mapping = tmp_path / 'case_scrubbed', _saved_mapping(tmp_path)
    vol, vm, aws = (mapping['serial'][v] for v in (VOL, VM, AWS))
    out = {name: (root / name).read_text() for name in SPELLED}
    assert f'\\x2d1a-{vol}.mount' in out['systemd.txt'] and f'instances-{vm}.mount' in out['systemd.txt']
    assert f'instances-{aws}.mount' in out['systemd.txt'] and out['lvm.txt'].endswith(f'/vgdata-{vol} 10G\n')
    assert out['udev.txt'].count(f'nvme.1d0f-{vol}-416d61') == 2
    assert not verify_scrubbed_folder(str(root), mapping)
    for left in (UNIT, UNIT_VM, 'vol--0a1b2c3d4e5f60718', HEX):
        (root / 'left.txt').write_text(f'x-{left}-x\n')
        assert [f['value'] for f in verify_scrubbed_folder(str(root), mapping)] == [left]


@pytest.mark.parametrize('line', [f'/dev/mapper/vgdata-{VOL.replace("-", "--")}', EBS, EBS.replace('-', '\\x2d'), UNIT])
def test_a_volume_that_is_only_spelled_otherwise(line):
    s = _make()
    s.take(Names([('a.txt', line + '\n')]).serials)
    assert list(s.mapping) in ([VOL], [VOL.replace('-', '')])
    assert s.scrub(line).count('vol-SERIAL_0') == 1 and s.scrub(VOL) == 'vol-SERIAL_0'


def test_the_disk_of_another_vendor_in_hex_stays():
    assert ids(f'nvme.144d-{HEX}-53616d-00000001\nnvme.1d0f-415753303132333435363738394142434445-416d-00000001') == []


@pytest.mark.parametrize('jobs', [1, 4])
@pytest.mark.parametrize('value', [VM, GOOGLE])
@pytest.mark.parametrize('files', [
    {'var/lib/cloud/instances/%s/boot-finished': 'done\n'}, {'var/lib/cloud/data/instance-id': '%s\n'},
    {'var/lib/cloud/data/previous-instance-id': '%s'},
    {'cloud.txt': '#==[ Configuration File ]===========================#\n# /var/lib/cloud/data/instance-id\n%s\n\n'}])
def test_an_id_that_only_cloud_init_holds(tmp_path, files, value, jobs):
    files = {name.replace('%s', value): text.replace('%s', value) for name, text in files.items()}
    folder.run_folder_mode(_args([tree(tmp_path / 'case', dict(files, **{'x.txt': f'x {value}\n'}))], tmp_path, jobs=jobs), _Logger())
    root, fake = tmp_path / 'case_scrubbed', _saved_mapping(tmp_path)['serial'][value]
    out = {str(p.relative_to(root)): p.read_text() for p in root.rglob('*') if p.is_file()}
    assert out['x.txt'].endswith(f'x {fake}\n') and value not in str(out)


def test_what_else_stands_behind_such_a_heading_stays():
    assert ids(f'# /var/lib/cloud/data/instance-id\n{VM} / xfs\n# /var/lib/cloud/data/instance-id - File not found\n{VM}\n'
               f'# /etc/instance-ids\n{GOOGLE}\n# /x/instance-id\n\n{GOOGLE}\n/x/instance-id\nweb01\n') == []
    assert list(serial_numbers(f'\niid-datasource-none\n{VM}\n', 'instance-id')) == []
    done = f'\n#---\n# INFO: Sensitive information\n#---\n\n{VM}\n'
    assert list(serial_numbers(done, 'instance-id')) == [VM] and not serial_numbers(done, 'x.txt')


@pytest.mark.parametrize('known,fake,line', [
    (VM.upper(), '00000000-0000-0000-0000-000000000000', f'"vmId": "{VM}"'), (AWS, 'i-SERIAL_0', f'instance-id: {AWS.upper()}'),
    ('Rack12', 'SERIAL_0', 'Asset Tag: RACK12')])
def test_a_machine_keeps_its_name_when_it_is_written_in_the_other_case(known, fake, line):
    s = SerialScrubber(mappings={'serial': {known: fake}})
    s.pre_scan(f'{line}\nAsset Tag: {known}\nSerial Number: ABC12345XYZ\n')
    assert set(s.mapping.values()) == {fake, 'SERIAL_1'}
    assert s.scrub(f'{line}\nAsset Tag: {known}') == f'{line.replace(known.swapcase(), fake).replace("RACK12", fake)}\nAsset Tag: {fake}'


@pytest.mark.parametrize('fake', ['i', 'vpc', 'subnet', 'eni', 'sg', 'vol', 'eipalloc', 'rtb', 'igw'])
def test_the_pseudonym_of_an_id_is_no_finding(tmp_path, fake):
    (tmp_path / 'x.txt').write_text(f'{{"user":"{fake}-SERIAL_0","action":"start"}}\nweb01 login: {fake}-SERIAL_12\n')
    assert not [f for f in verify_scrubbed_folder(str(tmp_path), {}) if 'SERIAL' in f['value']]
    assert is_pseudonym(f'{fake}-SERIAL_0') and not is_pseudonym(f'x{fake}-SERIAL_0') and not is_pseudonym(f'{fake}-1a2b3c4d')


@pytest.mark.parametrize('line', [
    'nvme0n1 259:0 %s Amazon Elastic Block Store', 'ID_SERIAL=Amazon_Elastic_Block_Store_%s_1', 'Amazon Elastic Block Store   %s',
    'nvme-Amazon_Elastic_Block_Store_%s -> ../../nvme0n1',
    '/dev/nvme0n1     %s          Amazon Elastic Block Store               1           8.59  GB /   8.59  GB'])
def test_an_old_volume_without_its_dash(line):
    old = 'vol1a2b3c4d'
    for text in (line % old, f'{line % old}\nattached vol-1a2b3c4d', f'attached vol-1a2b3c4d\n{line % old}'):
        s = _make()
        s.pre_scan('x\n' + text + '\n')
        assert s.scrub(f'{line % old} vol-1a2b3c4d vol--1a2b3c4d') == line % 'vol-SERIAL_0' + ' vol-SERIAL_0' * 2
    s = _make()
    s.pre_scan('attached vol-1a2b3c4d')
    assert s.scrub(line % old) == line % 'vol-SERIAL_0'


def test_a_word_like_an_old_volume_stays():
    assert ids('vol1a2b3c4d x\nmy_vol1a2b3c4d_1\nBlock_Store_volume1\nvol12345678 x\n'
               'vol1 Amazon Elastic Block Store\nBlock_Store_vol1a2b3c4d5\n') == []
