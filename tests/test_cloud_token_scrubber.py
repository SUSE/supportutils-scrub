import pytest
from supportutils_scrub.cloud_token_scrubber import CloudTokenScrubber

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
    assert s.scrub(f"{KEY} root@host-3") == f"{KEY} root@host-3"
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


def test_a_fully_scrubbed_host_in_a_key_comment_is_kept():
    assert _make().scrub(f"{KEY} root@host-3.dom2.com") == f"{KEY} root@host-3.dom2.com"
