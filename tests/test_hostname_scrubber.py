import pytest
from supportutils_scrub.hostname_scrubber import HostnameScrubber


class TestHostnameScrub:
    def test_hostname_replaced(self):
        s = HostnameScrubber({"myserver": "hostname_0"})
        assert "hostname_0" in s.scrub("host myserver is up")

    def test_multiple_hostnames(self):
        s = HostnameScrubber({"host1": "hostname_0", "host2": "hostname_1"})
        result = s.scrub("host1 talks to host2")
        assert "host1" not in result
        assert "host2" not in result

    def test_word_boundary(self):
        s = HostnameScrubber({"test": "hostname_0"})
        result = s.scrub("testing test tested")
        # "test" should match only the standalone word
        assert "hostname_0" in result

    def test_empty_dict(self):
        s = HostnameScrubber({})
        assert s.scrub("anything") == "anything"

    def test_mapping_property(self):
        s = HostnameScrubber({"a": "b"})
        assert s.mapping == {"a": "b"}


def test_product_default_hostnames_never_learned(tmp_path):
    """uyuni-server / uyuni-db etc. are the mgradm container defaults on
    EVERY Multi-Linux Manager installation: real hostnames in a container
    capture, but product identity, not customer identity. They must never
    be auto-learned as scrub targets (an operator can still pass them
    explicitly via additional hostnames)."""
    from supportutils_scrub.hostname_scrubber import (HostnameScrubber,
                                                      WELL_KNOWN_HOSTNAMES)
    assert {"uyuni-server", "uyuni-db", "uyuni-proxy"} <= WELL_KNOWN_HOSTNAMES

    f = tmp_path / "network.txt"
    f.write_text(
        "# /etc/hosts\n"
        "127.0.0.1 localhost\n"
        "10.0.0.5 uyuni-server uyuni-server.mgr.internal\n"
        "10.0.0.6 uyuni-db\n"
        "10.0.0.7 susemgr01 susemgr01.customer.example\n"
        "# /etc/host.conf\n")
    learned = HostnameScrubber.extract_hostnames_from_hosts(str(f))
    assert "susemgr01" in learned                 # real customer host: learned
    assert "uyuni-server" not in learned          # product default: kept
    assert "uyuni-db" not in learned
    assert "localhost" not in learned


def test_product_default_not_learned_from_text():
    from supportutils_scrub.hostname_scrubber import HostnameScrubber
    text = ("2026-07-14T02:05:01+00:00 uyuni-server systemd[1]: started\n"
            "2026-07-14T02:05:02+00:00 uyuni-server taskomatic: run\n"
            "2026-07-14T02:05:03+00:00 uyuni-server taskomatic: done\n"
            "2026-07-14T02:06:01+00:00 custhost42 sshd[9]: session\n"
            "2026-07-14T02:06:02+00:00 custhost42 sshd[9]: session\n"
            "2026-07-14T02:06:03+00:00 custhost42 sshd[9]: session\n")
    learned = HostnameScrubber.extract_hostnames_from_text(text)
    assert "custhost42" in learned
    assert "uyuni-server" not in learned


def test_syslog_counts_accumulate_across_segments():
    """Segment-wise scans share one counts dict, so a host whose three
    mentions straddle a segment boundary is still learned."""
    from supportutils_scrub.hostname_scrubber import HostnameScrubber
    seg_a = ("2026-07-14T02:05:01+00:00 custhost42 sshd[9]: session\n"
             "2026-07-14T02:05:02+00:00 custhost42 sshd[9]: session\n")
    seg_b = "2026-07-14T02:06:01+00:00 custhost42 sshd[9]: session\n"

    # Thresholded per call, neither segment alone reaches three mentions.
    assert "custhost42" not in HostnameScrubber.extract_hostnames_from_text(seg_a)

    counts = {}
    learned = set()
    for seg in (seg_a, seg_b):
        learned |= set(HostnameScrubber.extract_hostnames_from_text(
            seg, syslog_counts=counts))
    learned |= HostnameScrubber.syslog_hosts_from_counts(counts)
    assert "custhost42" in learned


def test_preserved_strings_never_scrubbed_even_from_legacy_mapping():
    """The absolute guarantee: uyuni-server/db/proxy and friends are never
    rewritten, even when a legacy shared-mapping file already contains them
    as scrub targets (mappings are reused across re-scrubs)."""
    from supportutils_scrub.hostname_scrubber import HostnameScrubber
    legacy = {"uyuni-server": "hostname_10", "uyuni-db": "hostname_11",
              "custhost42": "hostname_12"}
    s = HostnameScrubber(legacy)
    out = s.scrub("uyuni-server-container-80056a0c on custhost42 with uyuni-db")
    assert "uyuni-server-container-80056a0c" in out     # untouched
    assert "uyuni-db" in out
    assert "custhost42" not in out                      # real host still scrubbed
    assert "hostname_12" in out
    # and the dropped entries do not reappear in the mapping written out
    assert "uyuni-server" not in s.mapping
    assert "custhost42" in s.mapping


def test_preserved_strings_not_corrupted_by_substring_hosts():
    """A learned hostname that is a boundary-substring of a preserved string
    (host literally named 'server') must not corrupt 'uyuni-server'."""
    from supportutils_scrub.hostname_scrubber import HostnameScrubber
    s = HostnameScrubber({"server": "hostname_0", "uyuni": "hostname_1"})
    out = s.scrub("uyuni-server started; server rebooted; uyuni node up; "
                  "uyuni-common-libs installed")
    assert "uyuni-server started" in out                # preserved intact
    assert "hostname_0 rebooted" in out                 # bare 'server' scrubbed
    assert "uyuni node up" in out                       # product name preserved
    assert "uyuni-common-libs installed" in out         # package names intact


def test_literal_sentinel_in_input_does_not_break_restore():
    """A literal \\x00PRESERVEDn\\x00 in the input (NULs can reach scrub():
    looks_binary probes only the file head, chunked --jobs files not at all)
    must not raise IndexError in the single-pass restore — that would void
    the whole hostname pass for the file."""
    from supportutils_scrub.hostname_scrubber import HostnameScrubber
    s = HostnameScrubber({"server": "hostname_0"})
    text = "uyuni-server up; \x00PRESERVED99\x00 raw; server down"
    out = s.scrub(text)
    assert "uyuni-server up" in out
    assert "\x00PRESERVED99\x00 raw" in out              # left as-is, no crash
    assert "hostname_0 down" in out


def test_dense_preserved_occurrences_restored_exactly():
    """Many sentinels (the case the O(text) restore exists for) all restore
    to their own occurrence, including >9 indices where a greedy-digit bug
    would garble PRESERVED1 vs PRESERVED10."""
    from supportutils_scrub.hostname_scrubber import HostnameScrubber
    s = HostnameScrubber({"server": "hostname_0"})
    line = "uyuni-server ok; server bad; "
    out = s.scrub(line * 25)
    assert out == "uyuni-server ok; hostname_0 bad; " * 25


def test_preserved_strings_case_insensitive():
    from supportutils_scrub.hostname_scrubber import HostnameScrubber
    s = HostnameScrubber({"UYUNI-SERVER": "hostname_9"})
    assert s.scrub("UYUNI-SERVER and Uyuni-Server") == \
        "UYUNI-SERVER and Uyuni-Server"


def test_hostname_preserve_config_extends_set():
    from supportutils_scrub.hostname_scrubber import (HostnameScrubber,
                                                      preserved_hostnames)

    class _Cfg:
        hostname_preserve = "mycorp-gateway, Another-Name"

    names = preserved_hostnames(_Cfg())
    assert "mycorp-gateway" in names and "another-name" in names
    assert "uyuni-server" in names                      # built-ins always kept
    s = HostnameScrubber({"mycorp-gateway": "hostname_5"}, config=_Cfg())
    assert s.scrub("mycorp-gateway up") == "mycorp-gateway up"


def test_scrub_name_preserves_product_dir_names():
    """File/dir RENAMING is a separate code path from text scrubbing; the
    preserve guarantee must hold there too, including against legacy mapping
    entries and substring corruption (the served-path regression: the
    uyuni-server container dir came back as hostname_N even though text
    scrubbing preserved the name)."""
    from supportutils_scrub.pipeline import build_chain, scrub_name
    from supportutils_scrub.scrub_config import ScrubConfig
    config = ScrubConfig()
    legacy = build_chain({"hostname": {"uyuni-server": "hostname_10", "server": "hostname_0",
                                       "custhost42": "hostname_12"}}, config)
    assert scrub_name("uyuni-server-container-80056a0c", legacy, config) == \
        "uyuni-server-container-80056a0c"
    assert scrub_name("custhost42-report.txz", legacy, config) == \
        "hostname_12-report.txz"


def test_extract_hostnames_drops_legacy_preserved_entries(tmp_path):
    from supportutils_scrub.pipeline import extract_hostnames
    mappings = {"hostname": {"uyuni-server": "hostname_10",
                             "custhost42": "hostname_12"}}
    d = extract_hostnames([], [], mappings)
    assert "uyuni-server" not in d
    assert d["custhost42"] == "hostname_12"
    # counter continuity: a NEW hostname gets a number past the legacy ones
    d2 = extract_hostnames([], ["newhost77"], mappings)
    assert d2["newhost77"] != "hostname_10"     # never reuses a dropped alias
