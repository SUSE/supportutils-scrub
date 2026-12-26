import base64
import gzip
from types import SimpleNamespace

import pytest

from supportutils_scrub.verify import verify_scrubbed_folder

PRIVATE_ON = SimpleNamespace(obfuscate_private_ip=True, obfuscate_mac=True)


def _verify(tmp_path, files, maps=None, config=None, **kw):
    d = tmp_path / "scrubbed"
    for name, text in files.items():
        p = d / name
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(text, bytes):
            p.write_bytes(text)
        else:
            p.write_text(text)
    kw.setdefault("check_identity", False)
    return verify_scrubbed_folder(str(d), maps or {}, config=config, jobs=1, **kw)


def _values(findings, category=None):
    return {f["value"] for f in findings if category is None or f["category"] == category}


def test_ip_at_sentence_end_and_in_a_range_is_found(tmp_path):
    f = _verify(tmp_path, {"a.txt": "Connection from 10.20.30.40.\n"
                                     "range 10.20.30.50-10.20.30.60\n"},
                {"ip": {"10.20.30.40": "100.80.0.40"}}, config=PRIVATE_ON)
    assert "10.20.30.40" in _values(f, "IPv4 address")
    assert {"10.20.30.50", "10.20.30.60"} <= _values(f, "unlisted IPv4")


def test_versions_and_oids_are_not_ips(tmp_path):
    f = _verify(tmp_path, {"a.txt": "nftables-1.4.4.2\nupower 1.90.7.13+git\n"
                                     "oid 1.3.6.1.4.1.311\nrelease 4.2.1.12\n"
                                     "rev 1.2.3.4\nkernel 4.12.14.122-37\n"},
                config=PRIVATE_ON)
    assert not _values(f, "unlisted IPv4"), f


def test_the_release_of_a_package_is_no_address(tmp_path):
    f = _verify(tmp_path, {"a.txt": "# 2026-01-02 10:00:01 libfoo-1.2.3-45.67.8.9.x86_64.rpm installed ok\n"
                                     "2026-01-02 10:00:01|install|libfoo|1.2-45.67.8.9|noarch||repo\n"
                                     "at '[libfoo-devel 15-SP6 1.23.45-45.67.89.1]' requires a libfoo\n"})
    assert not _values(f, "unlisted IPv4"), f


def test_an_address_behind_a_version_or_a_number_is_found(tmp_path):
    f = _verify(tmp_path, {"a.txt": "app-1.2.3-45.67.89.7.log\nport 22-45.67.89.8 x\n1.2.3-45.67.89.9|jupiter\n"
                                     "45.67.89.10|x86_64\nSLES 15-SP6 45.67.89.11\n"})
    assert _values(f, "unlisted IPv4") == {"45.67.89.%d" % i for i in (7, 8, 9, 10, 11)}


def test_mac_inside_a_longer_run_is_found(tmp_path):
    f = _verify(tmp_path, {"fw.txt": (
        "IN=eth0 MAC=52:54:00:12:34:56:52:54:00:ab:cd:ef:08:00 SRC=x\n"
        "client-id 01:52:54:00:aa:bb:cc\n"
        "duid 00:03:00:01:52:54:00:dd:ee:ff\n"
        "Modulus:\n    00:c3:a4:5b:11:22:33:44:55:66:77:88:99:aa:bb:\n")},
        config=PRIVATE_ON)
    assert _values(f, "unlisted MAC") == {
        "52:54:00:12:34:56", "52:54:00:ab:cd:ef",
        "52:54:00:aa:bb:cc", "52:54:00:dd:ee:ff"}


def test_a_mac_without_separators_or_behind_a_label_is_found(tmp_path):
    f = _verify(tmp_path, {"net.txt": (
        "altname enx525400aabb01\nbr0\t\t8000.525400aabb02\tno\n"
        "own address (addr:52:54:00:aa:bb:03, vlan:0)\nifname=eth0:52:54:00:aa:bb:04\n"
        "BOOTIF=01-52-54-00-aa-bb-05\niSerial 3 525400AABB06\n"
        'UUID="2026-12-22-15-16-00-00"\nenx001a2b000001\n')},
        {"mac": {"52:54:00:aa:bb:06": "00:1A:2B:00:00:06"}}, config=PRIVATE_ON)
    assert _values(f, "unlisted MAC") == {
        "52:54:00:aa:bb:01", "52:54:00:aa:bb:02", "52:54:00:aa:bb:03",
        "52:54:00:aa:bb:04", "52-54-00-aa-bb-05"}
    assert _values(f, "MAC address") == {"525400AABB06"}


@pytest.mark.parametrize("ipv6, address", [(True, {"3eec:efff:fe9a:bcde"}), (False, set())])
def test_the_guid_of_a_card_in_groups_of_four_is_found(tmp_path, ipv6, address):
    config = SimpleNamespace(obfuscate_private_ip=False, obfuscate_mac=True, obfuscate_ipv6=ipv6)
    f = _verify(tmp_path, {"ib.txt": (
        "node_guid 3cec:ef03:009a:bcde node_guid 3eec:efff:fe9a:bcdf\n"
        "rxe0/node_guid:021a:2bff:fe00:0000\ninet6 fe80::3eec:efff:fe9a:bcde/64\n")},
        {"mac": {"3c:ec:ef:9a:bc:de": "00:1A:2B:00:00:00", "3c:ec:ef:9a:bc:df": "00:1A:2B:00:00:01"}}, config=config)
    assert _values(f, "MAC address") == {"3cec:ef03:009a:bcde", "3eec:efff:fe9a:bcdf"}
    assert _values(f, "unlisted MAC") == address


def test_mac_not_reported_where_the_scrubber_leaves_macs_on_purpose(tmp_path):
    files = {"modules.txt": "sig:\t\t3B:2A:01:00:FF:7C\n"}
    assert not _verify(tmp_path, files, config=PRIVATE_ON)
    off = SimpleNamespace(obfuscate_private_ip=False, obfuscate_mac=False)
    assert not _verify(tmp_path, {"net.txt": "link/ether 52:54:00:12:34:56\n"}, config=off)


def test_secret_forms_the_password_scrubber_does_not_know(tmp_path):
    lines = [
        '{"password": "Sup3rS3cretValue"}',
        '<password>Sup3rS3cretValue</password>',
        'db_password=Sup3rS3cretValue',
        'MYSQL_ROOT_PASSWORD=Sup3rS3cretValue',
        'SECRET_KEY=Zx9Qw8Er7Ty6Ui5Op4As3Df2Gh',
        'bindpw Sup3rS3cretValue',
        'ldapsearch -x -D cn=admin -w Sup3rS3cretValue',
        '{"SecretAccessKey": "wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY"}',
        '{"Token": "IQoJb3JpZ2luX2VjEXAMPLE"}',
        'password=hunter2',
        'password="two words"',
        'system_token=0123456789abcdef',
        'username=SCC_0123456789abcdef',
        '-----BEGIN RSA PRIVATE KEY-----',
    ]
    f = _verify(tmp_path, {"conf.txt": "\n".join(lines) + "\n"})
    assert {x["line"] for x in f} == set(range(1, len(lines) + 1)), f


def test_clean_output_is_quiet(tmp_path):
    blob = base64.b64encode(b"user1:SCRUBBED_SECRET_3").decode()
    lines = [
        'pam_unix(passwd:chauthtok): password changed for user1',
        'passwd: password changed.',
        '/etc/pam.d/common-password:-password optional pam_gnome_keyring.so',
        '/etc/pam.d/common-password:password required pam_sss.so use_authtok',
        'PasswordAuthentication no',
        'PWD=/root',
        'password=$DB_PASS',
        'password=********',
        'password = *REMOVED BY SUPPORTCONFIG*',
        'password=scrubbed_pass_1 auth_token=SCRUBBED_TOKEN_2',
        'SECRET_KEY=SCRUBBED_SECRET_4',
        '-----BEGIN CERTIFICATE-----',
        'SCRUBBED_CERT_1',
        f'Authorization: Basic {blob}',
        'repo https://user1:SCRUBBED_SECRET_3@git.dom1.example/r.git',
        'member: CN=Users,DC=dom1,DC=example',
        'server: CN=cn_3,OU=Servers,DC=dom1,DC=test',
        'Subject: C=DE, ST=Bavaria, L=Nuernberg, O=SUSE, CN=www.dom1.aaa',
        'principal host-1@DOM1.EXAMPLE',
    ]
    f = _verify(tmp_path, {"messages.txt": "\n".join(lines) + "\n"})
    assert not f, f


def test_dn_with_a_name_left_in_it_is_found(tmp_path):
    f = _verify(tmp_path, {"a.txt": "dn: CN=cn_1 Smith,OU=ou_2,DC=dom1,DC=example\n"})
    assert _values(f, "LDAP DN")


def test_kerberos_realm_with_a_dash(tmp_path):
    f = _verify(tmp_path, {"krb5.txt": "default_principal admin@AD-CORP.EXAMPLE.COM\n"})
    assert "admin@AD-CORP.EXAMPLE.COM" in _values(f, "Kerberos principal")


def test_every_mapping_section_and_short_values_are_checked(tmp_path):
    maps = {"password": {"Sup3rS3cretValue": "scrubbed_pass_1", "changed": "scrubbed_pass_2"},
            "email": {"jdoe@corp.example": "email_1@scrubbed.local"},
            "ldap_dn": {"john": "cn_1"},
            "sid": {"PRD": "HA1"},
            "keyword": {"ACME": "keyword_1"},
            "hostname": {"db01": "host-1", "admin": "host-2"},
            "user": {"jdoe": "user1"}}
    f = _verify(tmp_path, {"a.txt": "x Sup3rS3cretValue\nmail jdoe@corp.example\n"
                                     "CN=John Smith\n/usr/sap/PRD prdadm SAPPRD_\n"
                                     "ACME db01 jdoe_backup\npassword changed by admin\n"},
                maps)
    assert {"Sup3rS3cretValue", "jdoe@corp.example", "John", "PRD", "prdadm",
            "SAPPRD", "ACME", "db01", "jdoe"} <= _values(f)
    assert {x["line"] for x in f} == {1, 2, 3, 4, 5}, f


def test_sar_text_file_compressed_file_and_file_names_are_checked(tmp_path):
    maps = {"hostname": {"dbnode01": "host-1"}}
    f = _verify(tmp_path, {"sar20261117": "Linux 6.4 (dbnode01) 11/17/26\n",
                           "old.log.gz": gzip.compress(b"dbnode01 boot\n"),
                           "dbnode01/notes.txt": "nothing\n"}, maps)
    assert {"sar20261117", "old.log.gz", "dbnode01"} <= {x["file"] for x in f}, f


def test_unreadable_file_is_reported(tmp_path):
    f = _verify(tmp_path, {"cut.log.gz": gzip.compress(b"line\n" * 1000)[:-30]})
    assert [x for x in f if x["category"] == "unreadable file"], f


def test_ipv6_fake_is_not_taken_for_a_real_key(tmp_path):
    maps = {"ipv6": {"2001:db8::1": "2001:db8:0:1::1", "2001:db8:5::7": "2001:db8::10"}}
    f = _verify(tmp_path, {"a.txt": "addr 2001:db8::10/64\naddr 2001:db8:0:1::1\n"}, maps)
    assert not f, f
    f = _verify(tmp_path, {"b.txt": "addr 2001:db8:5::7/64\n"}, maps)
    assert _values(f, "IPv6 address") == {"2001:db8:5::7"}


def test_identity_does_not_skip_hosts_named_fd(tmp_path):
    orig = tmp_path / "orig"
    orig.mkdir()
    (orig / "basic-environment.txt").write_text("Linux fdserver01 6.4.0 x86_64\n")
    f = _verify(tmp_path, {"a.txt": "up on fdserver01\n"},
                original_folder=str(orig), check_identity=True)
    assert "fdserver01" in _values(f, "system identity")


@pytest.mark.parametrize("host", ["jupiter", "erp01"])
def test_a_short_host_is_part_of_the_identity(tmp_path, host):
    orig = tmp_path / "orig"
    orig.mkdir()
    (orig / "basic-environment.txt").write_text(f"Linux {host} 6.4.0 x86_64\n")
    f = _verify(tmp_path, {"a.txt": f"up on {host}\n{host}ial\n"}, original_folder=str(orig), check_identity=True)
    assert [(x["value"], x["line"]) for x in f] == [(host, 1)]
    (orig / "basic-environment.txt").write_text("Linux linux 6.4.0 x86_64\n")
    assert not _verify(tmp_path, {"a.txt": "linux\n"}, original_folder=str(orig), check_identity=True)


def test_a_copy_of_a_certificate_is_found_in_another_wrapping(tmp_path):
    lines = ["aB3+" * 16, "cD5/" * 16, "eF7="]
    maps = {"cloud_token": {"\n".join(lines): "SCRUBBED_CERT_1"}}
    f = _verify(tmp_path, {"a.txt": "x\n    " + "\n    ".join(lines) + "\n"}, maps)
    assert [x["line"] for x in f] == [2], f


def test_trie_terms_match_like_single_terms(tmp_path):
    maps = {"hostname": {f"node{i:04d}x": f"host-{i}" for i in range(2000)},
            "ip": {f"203.0.113.{i}": f"198.16.0.{i}" for i in range(1, 200)}}
    line = "node0042x node00420x 203.0.113.17 203.0.113.170 x203.0.113.18\n"
    assert {(x["category"], x["value"]) for x in _verify(tmp_path, {"a.txt": line}, maps)} == {
        ("hostname", "node0042x"), ("IPv4 address", "203.0.113.17"),
        ("IPv4 address", "203.0.113.170"), ("IPv4 address", "203.0.113.18")}


def test_public_ips_kept_on_purpose_are_not_findings():
    from supportutils_scrub.verify import _build_safe_ipv4_nets, _is_safe_ipv4
    nets = _build_safe_ipv4_nets(obfuscate_private_ip=True, obfuscate_public_ip=False)
    assert _is_safe_ipv4("8.8.8.8", nets)
    assert not _is_safe_ipv4("10.1.2.3", nets)
    assert not _is_safe_ipv4("192.168.1.1", nets)
    nets = _build_safe_ipv4_nets()
    assert not _is_safe_ipv4("8.8.8.8", nets)


def test_verify_reads_a_zst_log(tmp_path):
    import shutil, subprocess
    if not shutil.which('zstd'):
        import pytest
        pytest.skip('no zstd')
    from supportutils_scrub.verify import verify_scrubbed_folder
    log = tmp_path / 'messages-20260101'
    log.write_text('peer realnode01 ok\n')
    subprocess.run(['zstd', '-q', '--rm', str(log)], check=True)
    found = verify_scrubbed_folder(str(tmp_path), {'hostname': {'realnode01': 'host-1'}})
    assert any(f['value'] == 'realnode01' for f in found)


def test_scrubbed_shapes_are_quiet_and_real_ones_are_not(tmp_path):
    from supportutils_scrub.verify import verify_scrubbed_folder
    (tmp_path / 'ok.txt').write_text(
        "query: 9.0.16.198.in-addr.arpa IN PTR\n"
        "corosync token: 3000\n"
        "url /product/?credentials=SCCcredentials\n"
        "-----BEGIN RSA PRIVATE KEY-----\nSCRUBBED_PRIVKEY_1\n-----END RSA PRIVATE KEY-----\n")
    (tmp_path / 'bad.txt').write_text(
        "query: 7.113.0.8.in-addr.arpa IN PTR\n"
        "api token: Zx9Qw8Er7Ty6\n"
        "url /x?password=Zx9Qw8Er7Ty6\n"
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAexample\n")
    found = verify_scrubbed_folder(str(tmp_path), {}, check_allowlist=True, check_patterns=True)
    assert {f['file'] for f in found} == {'bad.txt'}
    assert {f['line'] for f in found} == {1, 2, 3, 4}


def test_an_ipv6_address_that_is_none_of_ours_is_found(tmp_path):
    text = ("src 2a00:1450:4001:81b::200e/64 dev eth0\ntcp 0 0 2a00:1450:4001:81b::5:443 x\n"
            "own 3fff:0:5:3::9 2001:db8:77::1 fe80::1 ff02::1\nrule 2000::/3 2001::/32 2002::/16 fc00::/7\n"
            "#label 2001:0::/32   7\n"
            "peer 2a00:1450:4001:81b::6[a]...2a00:1450:4001:81b::7[b]\n"
            "pub:u:2048:1:89ABCDEF01234567:1512404000::::::e:\n2026:12:22 std::vector 4096:SHA256\n"
            "ula fd12:3456:789a::5\n")
    config = SimpleNamespace(obfuscate_private_ip=False, obfuscate_mac=True, obfuscate_ipv6=True)
    found = {"2a00:1450:4001:81b::200e", "2a00:1450:4001:81b::5:443", "2a00:1450:4001:81b::6",
             "2a00:1450:4001:81b::7"}
    assert _values(_verify(tmp_path, {"net.txt": text}, config=config)) == found
    config.obfuscate_private_ip = True
    assert _values(_verify(tmp_path, {}, config=config)) == found | {"fd12:3456:789a::5"}
    config.obfuscate_ipv6 = False
    assert not _verify(tmp_path, {}, config=config)


def test_a_mac_in_an_address_is_no_finding_with_ipv6_switched_off(tmp_path):
    text = "inet6 fe80::5054:ff:fe9a:bcde/64 scope link\n"
    config = SimpleNamespace(obfuscate_private_ip=False, obfuscate_mac=True, obfuscate_ipv6=True)
    assert _values(_verify(tmp_path, {"net.txt": text}, config=config)) == {"5054:ff:fe9a:bcde"}
    config.obfuscate_ipv6 = False
    assert not _verify(tmp_path, {}, config=config)


def test_an_address_in_another_spelling_is_found(tmp_path):
    maps = {"ip": {"45.67.89.7": "198.16.0.7"}}
    f = _verify(tmp_path, {"named.txt": (
        'file "master/db.45.67.89";\nsshd: 45.67.89.\n45.67.89.%\nzone "89.67.45.in-addr.arpa"\n'
        "IP 45.67.89.5.51234 > 198.16.0.5.443: Flags\n"
        'file "db.198.16.0"; 0.16.198.in-addr.arpa\nkernel 5.14.21. 15.4.2.*\n')},
        maps, config=PRIVATE_ON)
    assert _values(f, "unlisted IPv4") == {"45.67.89", "89.67.45", "45.67.89.5"}


def test_versions_a_driver_or_a_schema_names_are_no_addresses(tmp_path):
    f = _verify(tmp_path, {"a.txt": "Emulex LightPulse Fibre Channel SCSI driver 14.2.0.10\n"
                                     "Installation(Installation1) VRMF(9.2.0.5)\n( 2.5.4.4 NAME ( 'sn' 'surname' )\n"})
    assert not _values(f, "unlisted IPv4"), f


def test_a_log_behind_a_hole_is_read(tmp_path):
    data = b"\0" * 300000 + b"Dec 23 10:00:01 web01 app[1]: up\n" * 3
    f = _verify(tmp_path, {"a.log": data, "b.log.gz": gzip.compress(data)}, {"hostname": {"web01": "hostname_0"}})
    assert {(x["file"], x["line"], x["category"]) for x in f} >= {
        (name, line, "hostname") for name in ("a.log", "b.log.gz") for line in (1, 3)}
