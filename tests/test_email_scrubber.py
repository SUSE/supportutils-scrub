import pytest
from supportutils_scrub.email_scrubber import EmailScrubber

from test_fastsub import takes_linear_time


def _make():
    return EmailScrubber(mappings={})


class TestEmailScrub:
    def test_email_replaced(self):
        s = _make()
        result = s.scrub("contact admin@company.com please")
        assert "admin@company.com" not in result
        assert "@scrubbed.local" in result

    def test_safe_domain_preserved(self):
        text = "test root@localhost.localdomain here"
        assert _make().scrub(text) == text

    def test_an_address_of_the_documentation_goes_as_a_whole(self):
        """The domain scrubber replaces example.com: admin@dom1.aaa was left."""
        assert _make().scrub("admin@example.com, x@example.org") == "email_1@scrubbed.local, email_2@scrubbed.local"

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
    assert EmailScrubber(mappings={'domain': {'dor.example': 'dom1.aaa', 'EXAMPLE': 'dom2'}}).scrub(RECORD) == RECORD


@pytest.mark.parametrize('domain', ['vendor.example', 'Vendor.example', 'lab.vendor.example'])
def test_an_in_tree_module_author_goes_with_a_replaced_domain(domain):
    """The domain scrubber made jroe@dom1.aaa of it."""
    out = EmailScrubber(mappings={'domain': {'vendor.example': 'dom1.aaa'}}).scrub(RECORD.replace('vendor.example', domain))
    assert out == RECORD.replace('jroe@vendor.example', 'email_1@scrubbed.local')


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


def test_an_address_in_a_url_or_with_an_unusual_first_letter(tmp_path):
    from supportutils_scrub.verify import verify_scrubbed_folder
    text = ('jdoe@corp.example.net\nGET /reset?mail=jdoe%40corp.example.net&cc=a%40corp.example.net\n'
            'to=<_jroe@corp.example.net>\nto=<\u00fcnal@corp.example.net>\n')
    (tmp_path / 'mail.txt').write_text(text, encoding='utf-8')
    f = verify_scrubbed_folder(str(tmp_path), {}, check_identity=False, jobs=1)
    assert [x['line'] for x in f if x['category'] == 'email address'] == [1, 2, 2, 3, 4], f
    assert EmailScrubber().scrub(text) == (
        'email_1@scrubbed.local\nGET /reset?mail=email_1%40scrubbed.local&cc=email_2%40scrubbed.local\n'
        'to=<email_3@scrubbed.local>\nto=<email_4@scrubbed.local>\n')


@pytest.mark.parametrize("tail", [".p12", ".7z", ".bz2", ".1", ".20261225", ".2345:1766390400", ".conf", ".tmp", ".x", ".abcd1",
                                  "%3E", "%26lang=de", "%20x", "%", "-old", "-2026", "_old", "_2026", "+x"])
def test_what_follows_does_not_hide_an_address(tail):
    assert EmailScrubber().scrub("/x/jdoe@example.com%s y" % tail) == "/x/email_1@scrubbed.local%s y" % tail


@pytest.mark.parametrize("lead", ["%3C", "%20", "%22", "%26u%3D", "%253C", "x=/a%3Fu%3D", "+", "-", "--", ".", "%", "a%2C"])
def test_what_stands_in_front_does_not_hide_an_address(lead):
    assert EmailScrubber().scrub("a " + lead + "jdoe@example.com b") == "a " + lead + "email_1@scrubbed.local b"


@pytest.mark.parametrize("at", ["%40", "%2540", "%252540", r"\u0040", r"\\u0040", r"\x40", r"\@", r"\\@", "@@", "&#64;", "&#x40;", "&commat;"])
def test_the_at_sign_has_many_spellings(at, tmp_path):
    from supportutils_scrub.scrubber import is_pseudonym
    from supportutils_scrub.verify import verify_scrubbed_folder
    text = "x=jdoe" + at + "example.com; jdoe@example.com\n"
    out = EmailScrubber().scrub(text)
    assert out == "x=email_1" + at + "scrubbed.local; email_1@scrubbed.local\n"
    assert is_pseudonym("email_1" + at + "scrubbed.local") and EmailScrubber().scrub(out) == out
    (tmp_path / "access").write_text("x=jdoe" + at + "corp.example.net\n")
    assert "jdoe@corp.example.net" in [x["value"] for x in verify_scrubbed_folder(str(tmp_path), {}, check_identity=False, jobs=1)]
    (tmp_path / "access").write_text(out)
    assert not verify_scrubbed_folder(str(tmp_path), {}, check_identity=False, jobs=1)


def test_an_apostrophe_in_a_name():
    s = EmailScrubber()
    assert s.scrub("to=<sean.o'brien@example.com> d'angelo@example.com 'it\\'s o\\'brien@example.com'") == (
        "to=<email_1@scrubbed.local> email_2@scrubbed.local 'it\\'s email_3@scrubbed.local'")
    # a quote is none, nor the b of Python's bytes
    for text in ("b'jdoe@example.com'", "x='jdoe@example.com','jdoe@example.com'", "u'jdoe@example.com' N'jdoe@example.com'"):
        assert EmailScrubber().scrub(text) == text.replace('jdoe@example.com', 'email_1@scrubbed.local')


def test_several_addresses_in_a_url():
    text = "to=%s%%2C%s%%3B%s%%26cc%%3D%s"
    assert EmailScrubber().scrub(text % ("jane@example.com", "bob@example.org", "jane%40example.com", "bob%2Bx%40example.org")) == \
        text % ("email_1@scrubbed.local", "email_2@scrubbed.local", "email_1%40scrubbed.local", "email_3%40scrubbed.local")


def test_the_return_address_of_a_list_names_who_got_it():
    text = "from=<bounces+12-jane=example.com@em.example.net> from=<list-bounce-bob=mail.example.org@example.net> user=anna.li@example.com"
    assert EmailScrubber().scrub(text) == "from=<email_1@scrubbed.local> from=<email_2@scrubbed.local> user=email_3@scrubbed.local"


@pytest.mark.parametrize("unit", ["a%3C", "%3C", ".a", "-a", "a\\.", "%", "a@", "a@b.", "a%40", "@", "\\@", "a@b.cd-", "a-b=c.com", "a=", "%25"])
def test_a_long_line_takes_linear_time(unit):
    assert takes_linear_time(EmailScrubber().scrub, "x@y.zz " + unit * (200_000 // len(unit)) + "@"), unit


def test_a_version_or_a_unit_is_no_address():
    text = ("lodash@4.17.21 getty@tty1.service.8 openvpn@client.conf root@192.0.2.1 memcpy@GLIBC_2.14 a@b.timer.d/x.conf "
            "openvpn@client.conf-old openvpn@client.conf_old kernel@6.4.rc1 user@1000.service-x")
    assert EmailScrubber().scrub(text) == text


@pytest.mark.parametrize("path", [
    "/var/lib/hdb/QX4/hdbdaemon@30000.pid", "/run/uyuni-server@0.service-0.ctr", "rm x@1.socket.pid;", "/run/x@0.service-0.ctr-id",
    "/usr/lib64/firefox/browser/features/pictureinpicture@mozilla.org.xpi", "x /usr/lib/firefox/browser/features/formautofill@mozilla.org.xpi",
    "/usr/share/gnome-shell/extensions/window-list@gnome-shell-extensions.gcampax.github.com/metadata.json",
    "-rw-r--r-- root/root 12 usr/share/gnome-shell/extensions/window-list@gnome-shell-extensions.gcampax.github.com/x.js"])
def test_a_file_name_is_no_address(path, tmp_path):
    from supportutils_scrub.verify import verify_scrubbed_folder
    assert EmailScrubber().scrub(path) == path
    (tmp_path / "rpm.txt").write_text(path + "\n")
    assert not verify_scrubbed_folder(str(tmp_path), {}, check_identity=False, jobs=1)


@pytest.mark.parametrize("path", [
    "/home/%s/.ssh", "/var/spool/mail/%s", "/home/jdoe/.local/share/gnome-shell/extensions/%s/x.js", "/home/jdoe/usr/share/gnome-shell/extensions/%s/x.js",
    "/usr/share/gnome-shell/%s/x.js", "/usr/share/gnome-shell/extensions/x/%s", "/usr/lib64/firefox/browser/features/%s",
    "/usr/lib64/firefox/browser/features/x.xpi mailto:%s", "/srv/firefox/browser/features/%s.xpi", "/srv/%s.pid"])
def test_an_address_in_a_path_is_one(path):
    out = EmailScrubber().scrub(path % "jdoe@example.com")
    assert "example.com" not in out and out.startswith(path.partition("%")[0] + "email_1@scrubbed.local")


def test_an_address_in_the_name_of_an_archive_is_one():
    assert EmailScrubber().scrub("/srv/backup/jdoe@example.com.tar.gz") == "/srv/backup/email_1@scrubbed.local"
    # a domain of digits, and what a unit is not called
    for address in "jdoe@163.com", "jdoe@4711.example.com", "jdoe@30000.example.pid", "jdoe@0.service-0.example.com":
        assert EmailScrubber().scrub("to " + address) == "to email_1@scrubbed.local"


def test_an_address_in_a_regular_expression(tmp_path):
    from supportutils_scrub.verify import verify_scrubbed_folder
    text = ('jane.roe@crm.example.net\n/^jane\\.roe@crm\\.example\\.net$/ OK\n"/bob@crm\\\\.example\\\\.net/"\n'
            'C:\\.x a@b\\.c user@host\\.service$ jane\\.roe@\n')
    (tmp_path / 'access').write_text(text)
    f = verify_scrubbed_folder(str(tmp_path), {}, check_identity=False, jobs=1)
    assert [x['line'] for x in f if x['category'] == 'email address'] == [1, 2, 3], f
    out = EmailScrubber().scrub(text)
    assert out == ('email_1@scrubbed.local\n/^email_1@scrubbed\\.local$/ OK\n"/email_2@scrubbed\\\\.local/"\n'
                   'C:\\.x a@b\\.c user@host\\.service$ jane\\.roe@\n')
    assert EmailScrubber().scrub(out) == out
