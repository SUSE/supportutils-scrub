import pytest
from supportutils_scrub.email_scrubber import EmailScrubber


def _make():
    return EmailScrubber(mappings={})


class TestEmailScrub:
    def test_email_replaced(self):
        s = _make()
        result = s.scrub("contact admin@company.com please")
        assert "admin@company.com" not in result
        assert "@scrubbed.local" in result

    def test_safe_domain_preserved(self):
        s = _make()
        result = s.scrub("test user@example.com here")
        assert "user@example.com" in result

    def test_catalog_suffix_skipped(self):
        """Regression: .catalog files look like emails but aren't."""
        s = _make()
        text = "file 1234567890abcdef.catalog loaded"
        result = s.scrub(text)
        assert ".catalog" in result
        assert "@scrubbed" not in result

    def test_systemd_unit_skipped(self):
        s = _make()
        for suffix in ['.service', '.socket', '.timer', '.target', '.mount']:
            text = f"unit foo@bar{suffix} active"
            result = s.scrub(text)
            assert suffix in result

    def test_consistent_replacement(self):
        s = _make()
        text = "from bob@corp.com to bob@corp.com"
        result = s.scrub(text)
        parts = [p for p in result.split() if "@scrubbed" in p]
        assert len(parts) == 2
        assert parts[0] == parts[1]

    def test_mapping_populated(self):
        s = _make()
        s.scrub("mail alice@test.org")
        assert "alice@test.org" in s.mapping


def test_suse_addresses_are_kept_customer_ones_are_not():
    from supportutils_scrub.email_scrubber import EmailScrubber
    out = EmailScrubber().scrub(
        "author: Jane Doe <jdoe@suse.de>\nsigner: <security@suse.com>\n"
        "owner: admin@corp.example.net")
    assert "jdoe@suse.de" in out
    assert "security@suse.com" in out
    assert "admin@corp.example.net" not in out


def test_a_module_author_and_non_mailboxes_are_kept():
    from supportutils_scrub.email_scrubber import EmailScrubber
    s = EmailScrubber(mappings={})
    text = ('author:         Jane Doe <jdoe@vendor.example>\n'
            'cipher=chacha20-poly1305@openssh.com ksize=256\n'
            '-rw-r--r-- 1 root root 12 en@quot.mo\n'
            '/run/log/journal/x/system@8b524a40fbbb493a9b6d14e67eb7303b-00000000011cb59d-0006605c2a7b3b9b.journal\n')
    assert s.scrub(text) == text
    assert 'jdoe@vendor.example' not in s.scrub('# Author: jdoe@vendor.example\n')


def test_verify_skips_a_module_author_the_mapping_lists(tmp_path):
    from supportutils_scrub.verify import verify_scrubbed_folder
    d = tmp_path / 'out'
    d.mkdir()
    (d / 'modules.txt').write_text('author:         Jane Doe <jdoe@vendor.example>\n'
                                   'note jdoe@vendor.example\n')
    maps = {'email': {'jdoe@vendor.example': 'email_7@scrubbed.local'}}
    f = verify_scrubbed_folder(str(d), maps, check_identity=False, jobs=1)
    assert [(x['line'], x['category']) for x in f] == [(2, 'email address')], f
