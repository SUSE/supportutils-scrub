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



RECORD = ("#==[ Command ]======================================#\n"
          "# /sbin/modinfo ahci\n"
          "filename:       /lib/modules/6.4.0-1-default/kernel/drivers/ata/ahci.ko.zst\n"
          "license:        GPL\n"
          "author:         Jane Roe <jroe@vendor.example>\n"
          "srcversion:     0123456789ABCDEF\n"
          "intree:         Y\n"
          "name:           ahci\n\n")


def test_an_in_tree_module_author_is_kept():
    assert EmailScrubber(mappings={}).scrub(RECORD) == RECORD


@pytest.mark.parametrize('text', [
    RECORD.replace('intree:         Y\n', ''),               # built out of the tree
    'author:         Jane Roe <jroe@vendor.example>\n',      # no modinfo record
    'author: Jane Roe <jroe@vendor.example>\n',              # a YAML or a script header
    '# Author: jroe@vendor.example\n',
])
def test_any_other_author_is_scrubbed(text):
    assert 'jroe@vendor.example' not in EmailScrubber(mappings={}).scrub(text)


def test_names_that_are_no_mailbox_are_kept():
    text = ('cipher=chacha20-poly1305@openssh.com ksize=256\n'
            '-rw-r--r-- 1 root root 12 en@quot.mo\n'
            '/run/log/journal/x/system@8b524a40fbbb493a9b6d14e67eb7303b-00000000011cb59d-0006605c2a7b3b9b.journal\n')
    assert EmailScrubber(mappings={}).scrub(text) == text
    assert 'li@vendor.mo' not in EmailScrubber(mappings={}).scrub('li@vendor.mo')


def test_verify_reports_an_author_only_outside_an_in_tree_record(tmp_path):
    from supportutils_scrub.verify import verify_scrubbed_folder
    d = tmp_path / 'out'
    d.mkdir()
    (d / 'modules.txt').write_text(RECORD + 'note jroe@vendor.example\n')
    maps = {'email': {'jroe@vendor.example': 'email_7@scrubbed.local'}}
    f = verify_scrubbed_folder(str(d), maps, check_identity=False, jobs=1)
    assert sorted({(x['line'], x['category']) for x in f}) == [(10, 'email address')], f
