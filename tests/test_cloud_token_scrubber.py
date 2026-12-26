import base64
import re

import pytest
from supportutils_scrub.cloud_token_scrubber import CloudTokenScrubber
from supportutils_scrub.password_scrubber import PasswordScrubber
from supportutils_scrub.pipeline import build_chain
from supportutils_scrub.scrub_config import ScrubConfig

from test_fastsub import takes_linear_time
from test_verify_credentials import _findings

# Build test keys at runtime to avoid triggering GitHub secret scanning
_AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"
_AWS_TEMP_KEY = "ASIA" + "IOSFODNN7EXAMPLE"


def _make():
    return CloudTokenScrubber(mappings={})


class TestCloudTokenScrub:
    def test_aws_access_key(self):
        s = _make()
        result = s.scrub(f"key {_AWS_KEY}")
        assert _AWS_KEY not in result
        assert "SCRUBBED_" in result

    def test_aws_temp_key(self):
        s = _make()
        result = s.scrub(f"temp {_AWS_TEMP_KEY}")
        assert _AWS_TEMP_KEY not in result

    def test_bearer_token(self):
        s = _make()
        long_token = "A" * 50
        result = s.scrub(f"Authorization: Bearer {long_token}")
        assert long_token not in result

    def test_normal_text_untouched(self):
        s = _make()
        text = "no tokens here, just words"
        assert s.scrub(text) == text

    def test_mapping_populated(self):
        s = _make()
        s.scrub(f"key {_AWS_KEY}")
        assert len(s.mapping) >= 1


KEY = "ssh-ed25519 " + "A" * 68


def test_a_key_comment_the_hostname_pass_already_scrubbed_is_kept():
    s = _make()
    for comment in ("root@host-3", "root@localhost"):
        assert s.scrub(f"{KEY} {comment}") == f"{KEY} {comment}"
    assert s.mapping == {}
    out = s.scrub(f"{KEY} jdoe@host-3")
    assert "jdoe" not in out and "SCRUBBED_SSH_COMMENT_" in out


def test_a_key_comment_stops_at_an_xml_tag():
    out = _make().scrub(f"<authorized_key>{KEY} jdoe@example.com</authorized_key>")
    assert out.endswith("</authorized_key>") and "jdoe" not in out


@pytest.mark.parametrize('comment', ['<jdoe@buildhost>', 'root@host-3.payroll-db', 'jdoe@host-3'])
def test_a_real_key_comment_is_scrubbed(comment):
    out = _make().scrub(f"{KEY} {comment}")
    assert comment not in out and "SCRUBBED_SSH_COMMENT_" in out


@pytest.mark.parametrize('kind', [
    'ssh-ed25519', 'sk-ssh-ed25519@openssh.com', 'sk-ecdsa-sha2-nistp256@openssh.com', 'ssh-rsa-cert-v01@openssh.com',
])
def test_a_key_comment_goes_up_to_the_end_of_the_line(kind):
    key = kind + ' ' + 'A' * 68
    assert _make().scrub(f"{key} Jane Q Placeholder, laptop 7 \nnext\n") == f"{key} SCRUBBED_SSH_COMMENT_1 \nnext\n"
    # the metadata of a cloud: all keys in one string
    assert _make().scrub(rf'"bob:{key} jane@laptop7\nkim:{key} kim@laptop8"') \
        == rf'"bob:{key} SCRUBBED_SSH_COMMENT_1\nkim:{key} SCRUBBED_SSH_COMMENT_2"'


def test_a_fully_scrubbed_host_in_a_key_comment_is_kept():
    assert _make().scrub(f"{KEY} root@host-3.dom2.com") == f"{KEY} root@host-3.dom2.com"


def test_a_query_that_is_only_a_token():
    url = "https://updates.example.com/SUSE/x86_64/update?"
    s = CloudTokenScrubber()
    assert s.scrub("baseurl=" + url + "aB3" * 24) == "baseurl=" + url + "SCRUBBED_TOKEN_1"
    for kept in ("credentials=SCCcredentials", "SCRUBBED_TOKEN_1", "id=" + "a1" * 20,
                 "how-do-i-configure-the-network-bridge", "123e4567-e89b-12d3-a456-426614174000",
                 "release-notes-for-version-15-of-the-example-product"):
        assert s.scrub(url + kept) == url + kept


@pytest.mark.parametrize('text', [
    'client-key-data: %s', '"client-key-data": "%s"',
    '-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n%s\n-----END PGP PRIVATE KEY BLOCK-----',
    '-----BEGIN OpenVPN Static key V1-----\n%s\n-----END OpenVPN Static key V1-----',
    '------BEGIN PRIVATE KEY-----\n%s\n------END PRIVATE KEY-----\n+-----BEGIN PRIVATE KEY-----',
    '-----BEGIN PRIVATE KEY-----\n%s\n-----END EC PRIVATE KEY-----',
])
def test_a_private_key_in_another_notation_is_replaced(text):
    key = "aB3" * 14
    out = _make().scrub(text % key)
    assert out == text % "SCRUBBED_PRIVKEY_1" and _make().scrub(out) == out


ROWS = "\n".join(("%02d" % n + "aB3+" * 16)[:64] for n in range(12))


@pytest.mark.parametrize("text", [
    "-----BEGIN RSA PRIVATE KEY-----\n%s\n# the next command\n" % ROWS[:300],
    "-----BEGIN OPENSSH PRIVATE KEY-----\n%s" % ROWS,
    "-----BEGIN PRIVATE KEY-----\r\n%s\r\n" % ROWS.replace("\n", "\r\n"),
    "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00FF\n\n%s\n" % ROWS,
    'key="-----BEGIN PRIVATE KEY-----\\n%s' % ROWS.replace("\n", "\\n"),
    "# tail -n 8 /var/log/x\n%s\n-----END RSA PRIVATE KEY-----\ndone\n" % ROWS,
    "%sxY==\r\n-----END PRIVATE KEY-----\r\n" % (ROWS + "\n").replace("\n", "\r\n"),
])
def test_a_key_that_was_cut_off_is_replaced(text):
    out = CloudTokenScrubber().scrub(text)
    assert "aB3+" not in out and out.count("SCRUBBED_PRIVKEY_1") == 1, out
    assert [w for w in ("# the next command", "/var/log/x\n", "\ndone\n") if w in text and w not in out] == []
    assert CloudTokenScrubber().scrub(out) == out


@pytest.mark.parametrize("kind", ["RSA PRIVATE KEY", "CERTIFICATE"])
def test_the_text_between_two_keys_that_were_cut_off_stays(kind):
    text = f"-----BEGIN {kind}-----\n{ROWS[:194]}\nweb07:~ # tail -4 y.pem of the server\n{ROWS[:194]}\n-----END {kind}-----\n"
    out = CloudTokenScrubber().scrub(text)
    assert "aB3+" not in out and "web07:~ # tail -4 y.pem of the server" in out and out.count("SCRUBBED_") == 2


def test_rows_without_a_marker_stay():
    for text in (ROWS + "\n", "-----BEGIN CERTIFICATE-----\nno rows here\n", "a word\n-----END CERTIFICATE-----\n",
                 ROWS + "\nthe checksums of the images\n-----END CERTIFICATE-----\n",
                 "-----BEGIN PRIVATE KEY-----\nis how a key begins, and these are images:\n" + ROWS + "\n"):
        assert CloudTokenScrubber().scrub(text) == text


def test_a_private_key_as_openssl_prints_it_is_replaced():
    lines = ''.join('    %s:\n' % ':'.join(['4f', 'a0', 'c3'] * 5) for _ in range(3))
    text = ('Private-Key: (2048 bit, 2 primes)\nmodulus:\n' + lines + 'publicExponent: 65537 (0x10001)\nprivateExponent:\n%s\n    prime1:\n%s:\r\n'
            'priv:\n%s\npub:\n' + lines + 'ASN1 OID: prime256v1\n')
    out = _make().scrub(text % (lines + '    4f', lines + '    4f:a0', lines.replace('4f', '00') + '    bb'))
    assert out == text % ('    SCRUBBED_PRIVKEY_1', '    SCRUBBED_PRIVKEY_2', '    SCRUBBED_PRIVKEY_3'), out
    assert PasswordScrubber().scrub(text) == text and _make().scrub(out) == out


@pytest.mark.parametrize('q', ['"', "'", '\\"'])
def test_the_private_part_of_a_json_web_key_is_replaced(q):
    text = '{"kty":"RSA","n":"%s","d":"%%s","dp" : "%%s","e":"AQAB"} {"k":"%s"} {"k":"%%s","alg":"HS256","kty":"oct"}' % ('aB3-_' * 9, 'aB3-_' * 9)
    text = text.replace('"', q)
    out = _make().scrub(text % ('cD4-_' * 9, 'eF5-_' * 9, 'gH6-_' * 9))
    assert out == text % ('SCRUBBED_PRIVKEY_1', 'SCRUBBED_PRIVKEY_2', 'SCRUBBED_PRIVKEY_3'), out
    assert _make().scrub(out) == out


def test_the_key_that_klist_prints_is_replaced():
    for line in ('   2 host/host-1.example.com@EXAMPLE.COM (aes256-cts-hmac-sha1-96)  (0x%s)', '   1    2 host/x@EXAMPLE.COM (0x%s)',
                 '   2 12/23/26 12:00:00 HTTP/x@EXAMPLE.COM (DEPRECATED:arcfour-hmac)  (0x%s)'):
        assert _make().scrub(line % ('ab12' * 8)) == line % 'SCRUBBED_PRIVKEY_1'
    for kept in ('mpatha (0x%s) dm-0' % ('ab12' * 8), 'a@b (0x10001)', 'priv:\n  a word\n', 'prime1: 7\n    aa\n', '{"kty":"EC","d":"short"}'):
        assert _make().scrub(kept) == kept


CERT = '\n'.join('MIIDdTCCAl2gAwIBAgIUExample0'[:28] + 'aB3+' * 9 for _ in range(12))


@pytest.mark.parametrize('kind', ['CERTIFICATE', 'TRUSTED CERTIFICATE', 'CERTIFICATE REQUEST', 'X509 CRL', 'PKCS7',
                                  'PGP PUBLIC KEY BLOCK'])
def test_a_certificate_is_replaced(kind):
    """It names the company and the hosts, for whoever decodes it."""
    text = f'ca: |\n  -----BEGIN {kind}-----\n  %s\n  -----END {kind}-----\n'
    out = _make().scrub(text % CERT.replace('\n', '\n  '))
    assert out == text % 'SCRUBBED_CERT_1' and _make().scrub(out) == out


@pytest.mark.parametrize('line', [
    "sed -n '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/p' x.pem",
    'echo "-----BEGIN CERTIFICATE-----" > x.pem; echo "$c" >> x.pem; echo "-----END CERTIFICATE-----" >> x.pem',
    r"printf -- '-----BEGIN CERTIFICATE-----\n%s\n-----END CERTIFICATE-----\n' $c", r'-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----',
    r'^-----BEGIN PRIVATE KEY-----[\s\S]+-----END PRIVATE KEY-----$', 'between -----BEGIN CERTIFICATE----- and -----END CERTIFICATE-----',
])
def test_a_line_that_only_names_the_markers_stays(line):
    assert _make().scrub(line) == line


def test_a_key_in_the_strings_of_a_program_is_replaced():
    key = '"-----BEGIN PRIVATE KEY-----\\n" .\n  "%s\\n" .\n  "-----END PRIVATE KEY-----"' % ('aB3+' * 16)
    assert 'aB3' not in _make().scrub(key)


@pytest.mark.parametrize('line', [
    'certificate-authority-data: %s', '"tls.crt": "%s"', '<ds:X509Certificate>%s</ds:X509Certificate>', 'privateKey=%s',
])
def test_a_certificate_or_key_without_its_frame_is_replaced(line):
    pem = f'-----BEGIN CERTIFICATE-----\n{CERT}\n-----END CERTIFICATE-----\n'
    short = f'-----BEGIN PRIVATE KEY-----\n{"aB3+" * 16}\n-----END PRIVATE KEY-----\n'
    for value in (base64.b64encode(pem.encode()).decode(), CERT.replace('\n', '') + '==', base64.b64encode(short.encode()).decode()):
        out = _make().scrub(line % value)
        assert out == line % 'SCRUBBED_CERT_1' and _make().scrub(out) == out


def test_a_key_in_base64_is_replaced_with_all_its_lines():
    pem = f'-----BEGIN PRIVATE KEY-----\n{"aB3+" * 16}\n-----END PRIVATE KEY-----\n'
    lines = base64.encodebytes(pem.encode()).decode().replace('\n', '\n  ')
    out = _make().scrub('content: |\n  ' + lines + 'path: /etc/x\n')
    assert out == 'content: |\n  SCRUBBED_CERT_1\n  LS0tLQo=\n  path: /etc/x\n', out


def test_key_blocks_without_an_end_take_linear_time():
    for unit in ("-----BEGIN PRIVATE KEY-----\nMII\n", ROWS + "\n", "-----END PRIVATE KEY-----\n" + ROWS + "\n\n",
                 "-----BEGIN PRIVATE KEY-----\nA-b: C-d: E-f: " + "aB3+" * 9 + "-", "-----BEGIN PRIVATE KEY-----\n" + ROWS + "_", "priv:\n", "priv:\n00:", '{"kty":', "{ kty ", "@a (0x", "eyJhbGciOiJIUz" * 12_000 + ".eyJ "):
        assert takes_linear_time(_make().scrub, unit * (330_000 // len(unit))), unit


@pytest.mark.parametrize('token', [
    'ghp_' + 'aB3' * 12, 'ghs_' + 'aB3' * 12, 'github_pat_' + 'aB3' * 7 + 'x_' + 'aB3' * 19, 'glpat-' + 'aB-3' * 5,
    'dckr_pat_' + 'aB3_' * 7, 'xoxb-' + '123456789012-' * 2 + 'aB3' * 8, 'hvs.' + 'aB3-' * 8, 'npm_' + 'aB3' * 12,
    'AIza' + 'aB3-_' * 7, 'dt0c01.' + 'AB3' * 8 + '.' + 'AB3' * 21 + 'A', 'glrt-' + 'aB-3' * 5, 'glsa_' + 'aB3d' * 8 + '_' + 'ab12' * 2,
    'hf_' + 'aB' * 17, 'pypi-AgE' + 'aB3_' * 20, 'sk_live_' + 'aB3' * 8, 'ya29.' + 'aB3-_' * 8, 'AGE-SECRET-KEY-1' + 'AB3' * 19 + 'Q',
    'K10' + 'ab12' * 16 + '::server:aB3$x!', 'K10' + 'ab12' * 16 + '::ab1cd2.ab1cd2ab1cd2', 'token-ab1cd:' + 'ab1' * 18,
    'kubeconfig-user-ab1cd:' + 'ab1' * 18,
])
def test_a_token_is_known_by_its_first_letters(token):
    for text in ('git clone failed for %s\n', 'X="%s",', 'https://git.example.com/?t=%s&x=1', 'sudo: bob : COMMAND=/bin/x %s'):
        assert _make().scrub(text % token) == text % 'SCRUBBED_TOKEN_1'


@pytest.mark.parametrize('text', [
    'npm_config_registry_of_the_company_and_more=1', 'npm_package_dependencies_example_library', 'ghp_short', 'xox-xox-xoxo',
    'the github_pat_ prefix', 'glpat-<your token>', 'hvs.example.com', 'lib/AIzawa/readme', 'x' + 'ghp_' + 'aB3' * 12,
    'hf_hub_download_of_the_example_model', 'pypi-server-2.1', 'ya29.example.com', 'glsa_202312', 'sk_live_key', 'K10::server:x',
    'secret/default-token-ab1cd: ok', 'kubeconfig-user-ab1cd:admin',
])
def test_a_word_that_starts_like_a_token_stays(text):
    assert _make().scrub(text) == text


@pytest.mark.parametrize('print_', ['SHA256:' + 'aB3' * 14 + 'Q', 'SHA256:' + '2b:bc:' * 15 + '2b:bc', 'MD5:' + '2b:bc:' * 7 + '2b:bc'])
def test_the_fingerprint_of_a_key_leads_to_its_owner(print_):
    """The public keys of an account are published, with GitHub for example."""
    line = 'Accepted publickey for user1 from 192.0.2.7 port 1 ssh2: RSA %s'
    kind = print_.partition(':')[0]
    assert _make().scrub(line % print_) == line % (kind + ':SCRUBBED_FINGERPRINT_1')
    for kept in ('sha256:' + 'ab' * 32, 'SHA256: checksum', 'SHA256:AAAA'):
        assert _make().scrub(kept) == kept


@pytest.mark.parametrize('line', [
    'arn:aws:iam::%s:role/ha', 'arn:aws-cn:ec2:eu-central-1:%s:instance/i-0123456789abcdef0', '"AccountId" : "%s",', 'account-id: %s',
    'owner-id: %s', '"OwnerId": "%s"', 'https://h.example.com/arn%%3Aaws%%3Acloudformation%%3Aus-east-1%%3A%s%%3Astack/x',
    'INFO | (pkg/util/cloudproviders/cloudproviders.go:60 in DetectX) | Detected cloud provider account ID from AWS: "%s"',
    'Account ID is %s', 'account id = %s', 'AWS_ACCOUNT_ID=%s', '"awsAccountId":"%s"',
    'Account ID          : %s', 'AccountId:                 "%s"', 'account ID from EC2 is %s', 'Account ID for AWS   = %s', 'Account IDs: %s',
    '"OwnerIds": ["%s"]', 'x?accountId%%3D%s&y', 'x?accountId%%3D%%22%s%%22', '<key>accountId</key><value>%s</value>',
])
def test_the_number_of_an_aws_account(line):
    assert _make().scrub(line % '123456789012') == line % 'SCRUBBED_ACCOUNT_1'


@pytest.mark.parametrize('line', [
    'params subscriptionId=%s', '<nvpair id="x-tenantId" name="tenantId" value="%s"/>', '"subscription_id": "%s"',
    '/subscriptions/%s/resourceGroups/rg1/providers', 'tenant=%s',
    './start.sh src/main.py --workspaceId %s --x', '{"key":"subscription","value":"%s"}', r'{\"key\": \"tenantId\", \"value\": \"%s\"}',
    'AZURE_TENANT_ID=%s', 'https://portal.example.com/?r=%%2Fsubscriptions%%2F%s%%2Fx',
    'INFO | (pkg/util/cloudproviders/cloudproviders.go:60 in DetectX) | Detected cloud provider account ID from Azure: "%s"',
    'Tenant ID is %s', 'Subscription ID from metadata: %s', 'Tenant ID          : %s', 'Tenant IDs: %s', 'x?subscriptionId%%3D%s&y',
    r'"\/subscriptions\/%s\/x"', '<key>tenantId</key><value>%s</value>', '"accountId": "%s"',
])
def test_the_subscription_and_the_tenant_of_azure(line):
    assert _make().scrub(line % '1a2b3c4d-1111-4222-8333-9a8b7c6d5e4f') == line % 'SCRUBBED_ACCOUNT_1'
    for nobodys in ('00000000-0000-0000-0000-000000000000', 'FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF', '9188040d-6c67-4c5b-b112-36a304b66dad'):
        s = _make()
        assert s.scrub(line % nobodys) == line % nobodys and not s.mapping


def test_a_known_account_goes_wherever_it_stands():
    s = _make()
    text = 'https://sqs.example.com/123456789012/q1 1123456789012 x\naccount-id: 123456789012\n'
    assert s.scrub(text) == text.replace('/123456789012', '/SCRUBBED_ACCOUNT_1').replace(': 123456789012', ': SCRUBBED_ACCOUNT_1')
    assert s.scrub('id 123456789012') == 'id SCRUBBED_ACCOUNT_1'
    assert s.scrub('"tenant": "1a2b3c4d-1111-4222-8333-9a8b7c6d5e4f"') == '"tenant": "SCRUBBED_ACCOUNT_2"'
    assert s.scrub('vm-1A2B3C4D-1111-4222-8333-9A8B7C6D5E4F_x tenant=1A2B3C4D-1111-4222-8333-9A8B7C6D5E4F') \
        == 'vm-SCRUBBED_ACCOUNT_2_x tenant=SCRUBBED_ACCOUNT_2'
    assert s.scrub('x-123456789012us/q backup123456789012eu 123456789012Z') \
        == 'x-SCRUBBED_ACCOUNT_1us/q backupSCRUBBED_ACCOUNT_1eu SCRUBBED_ACCOUNT_1Z'
    assert s.scrub('email_123456789012@scrubbed.local') == 'email_123456789012@scrubbed.local'


def test_other_numbers_and_uuids_stay():
    text = ('account 123456789012 x\narn:aws:s3:::bucket\nUUID=1a2b3c4d-1111-4222-8333-9a8b7c6d5e4f / xfs\n'
            'subscription-manager 1.2\naccount id=123456789012345\naccount id 7 is locked since 123456789012 us\n'
            'account id missing at 202612261200\nthe owner idles, size 123456789012\nworkspace 3 1a2b3c4d-1111-4222-8333-9a8b7c6d5e4f\n'
            'Account ID lookup took (555666777888 us)\naccount id last changed at: 202612261200\naccount id for AWS 202612261200\n'
            'the tenant moved from disk: 1a2b3c4d-1111-4222-8333-9a8b7c6d5e4f\nowner id: 1a2b3c4d-1111-4222-8333-9a8b7c6d5e4f\n')
    assert _make().scrub(text) == text


def test_what_an_older_mapping_took_for_an_account():
    nobodys = ['00000000-0000-0000-0000-000000000000', '0' * 12, 'FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF', '9188040d-6c67-4c5b-b112-36a304b66dad']
    s = CloudTokenScrubber(mappings={'cloud_token': {n: f'SCRUBBED_ACCOUNT_{i}' for i, n in enumerate(nobodys, 1)}})
    text = ''.join(f'boot id {n} ok\n' for n in nobodys)
    assert s.scrub(text) == text


@pytest.mark.parametrize('deterministic', [False, True])
def test_a_bearer_token_has_one_pseudonym_of_its_own(deterministic):
    """The auth scrubber replaces the one in a header, this one the others."""
    a, b, c = "Zq3vT8kLm2" * 5, "Mn8bV5cXz2" * 5, "Hd5sG1jKp6" * 5
    text = f"Authorization: Bearer {a}\ntried (Bearer {b}), then (Bearer {a}), (Bearer {c})\n"
    for s in build_chain({'cloud_token': {c: 'SCRUBBED_BEARER_1'}}, ScrubConfig(), deterministic):
        text = s.scrub(text)
    one, other, again, known = re.findall(r"SCRUBBED_\w+", text)
    assert one == again != other != known == 'SCRUBBED_BEARER_1' != one


@pytest.mark.parametrize("line", [
    'Authenticating with public key "%s" from agent', "debug1: Offering public key: %s RSA SHA256:x agent",
    "debug1: Server accepts key: %s ED25519-SK SHA256:x agent", "debug1: Will attempt key: %s ECDSA SHA256:x agent"])
def test_the_comment_of_a_key_a_client_offers(line):
    for comment in ("jdoe07 laptop", "jdoe07-key-20250101", "jdoe07@pc07"):
        assert CloudTokenScrubber().scrub(line % comment) == line % "SCRUBBED_SSH_COMMENT_1"
    for kept in ("/home/user1/.ssh/id_rsa", "user1@host-1", "SCRUBBED_SSH_COMMENT_1"):
        assert CloudTokenScrubber().scrub(line % kept) == line % kept


SAVED_ROWS = "NBwKPmfDFGcghuVBJJ+zl9drvrarUZ93f0v8EugOb7HXejBt8OuUlIJEmenNqm/A\nVwAdgOgmaLPLPNCeL2pDy77pi/Eg6A==\n"


@pytest.mark.parametrize("key, out", [
    ("PuTTY-User-Key-File-2: ssh-rsa\nEncryption: none\nComment: jdoe@web07\nPublic-Lines: 1\nAAAAB3NzaC1yc2EAAAADAQAB\nPrivate-Lines: 2\n" + SAVED_ROWS
     + "Private-MAC: 11f6ad8ec52a2984abaafd7c3b516503785c2072\n",
     "PuTTY-User-Key-File-2: ssh-rsa\nEncryption: none\nComment: SCRUBBED_SSH_COMMENT_2\nPublic-Lines: 1\nAAAAB3NzaC1yc2EAAAADAQAB\n"
     "Private-Lines: 2\nSCRUBBED_PRIVKEY_1\nPrivate-MAC: 11f6ad8ec52a2984abaafd7c3b516503785c2072\n"),
    ("---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----\nSubject: jdoe\nComment: \"2048-bit rsa, jdoe@web07, Thu Dec 24 2026\"\n" + SAVED_ROWS
     + "---- END SSH2 ENCRYPTED PRIVATE KEY ----\n",
     "---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----\nSCRUBBED_PRIVKEY_1\n---- END SSH2 ENCRYPTED PRIVATE KEY ----\n"),
    ("---- BEGIN SSH2 PUBLIC KEY ----\nComment: \"2048-bit RSA, converted by jdoe@web07 from OpenSSH\"\n" + SAVED_ROWS + "---- END SSH2 PUBLIC KEY ----\n",
     "---- BEGIN SSH2 PUBLIC KEY ----\nComment: \"SCRUBBED_SSH_COMMENT_1\"\n" + SAVED_ROWS + "---- END SSH2 PUBLIC KEY ----\n"),
])
@pytest.mark.parametrize("end", ["\n", "\r\n"])
def test_a_key_as_putty_and_ssh_com_save_it(key, out, end):
    scrubbed = CloudTokenScrubber().scrub("x\n" + key.replace("\n", end) + "Next line\n")
    assert scrubbed == "x\n" + out.replace("\n", end) + "Next line\n"
    assert CloudTokenScrubber().scrub(scrubbed) == scrubbed


STAMP = 'Dec 24 10:00:%02d web01 deploy.sh[812]: '
LOGGED = ['-----BEGIN PRIVATE KEY-----', *ROWS.split('\n'), 'aB3+xQ==', '-----END PRIVATE KEY-----']


def _logged(rows, stamp=STAMP):
    return ''.join((stamp % n if '%' in stamp else stamp) + row + '\n' for n, row in enumerate(rows))


@pytest.mark.parametrize('stamp', [STAMP, '[Tue Dec 22 10:00:%02d.123456 2026] [ssl:info] [pid 4711] ', 'web01 app | '])
@pytest.mark.parametrize('rows, kept', [
    (LOGGED, 2), (LOGGED[:7], 1), (LOGGED[4:], 1),                                   # whole, or cut off at one end
    (LOGGED[:5] + ['sshd starts now on port 22'] + LOGGED[5:], 3), ([LOGGED[0], 'Proc-Type: 4,ENCRYPTED', ''] + LOGGED[1:], 4),
])
def test_a_key_behind_the_stamps_of_a_log_is_replaced(rows, kept, stamp, tmp_path):
    text = 'the first line of it\n' + _logged(rows, stamp) + stamp.replace('%02d', '59') + 'all is done\n'
    out = _make().scrub(text)
    assert 'aB3+' not in out and out.count('\n') == text.count('\n') and out.endswith('all is done\n')
    assert out.count('SCRUBBED_PRIVKEY_1\n') == len(rows) - kept and _make().scrub(out) == out
    assert 'private key' in str(_findings(tmp_path, 'a.txt', text)) and 'key' not in str(_findings(tmp_path, 'a.txt', out))


def test_a_log_that_only_names_the_markers_stays():
    text = _logged(['wrote -----BEGIN PRIVATE KEY-----', 'and the rows', 'the name of the image', '-----END PRIVATE KEY-----', 'x'])
    assert _make().scrub(text) == text
