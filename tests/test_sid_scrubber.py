"""SID scrubber: discover SAP System IDs from strong contexts and substitute them
everywhere, without touching random 3-letter uppercase tokens."""
import pytest

from supportutils_scrub.sid_scrubber import SIDScrubber


def _scrub(text):
    s = SIDScrubber()
    s.pre_scan(text)
    return s, s.scrub(text)


def test_discovers_from_usr_sap_and_scrubs_all_forms():
    text = (
        "/usr/sap/QX4/SYS/profile\n"
        "SAPSYSTEMNAME=QX4\n"
        "resource rsc_SAP_QX4_D00 monitor\n"
        "profile QX4_D00_host\n"
        "dir /sapmnt/QX4\n"
        "user qx4adm home /home/qx4adm\n"
        "env SAPQX4_something\n"
        "bare token QX4 here\n"
    )
    s, out = _scrub(text)
    assert s.sid_dict == {'QX4': 'HA1'}
    # every SID form is gone
    assert 'QX4' not in out
    assert 'qx4adm' not in out
    # and replaced coherently
    assert '/usr/sap/HA1/' in out
    assert 'rsc_SAP_HA1_D00' in out
    assert 'HA1_D00_host' in out
    assert '/sapmnt/HA1' in out
    assert 'ha1adm' in out
    assert 'SAPHA1_something' in out


def test_reserved_words_are_never_treated_as_sid():
    # SAP / SYS / TMP are reserved; a path using them must NOT be scrubbed
    text = "/usr/sap/SYS/exe\n/usr/sap/tmp\nSAPSYSTEMNAME=SAP\n"
    s, out = _scrub(text)
    assert s.sid_dict == {}
    assert out == text


def test_does_not_touch_random_uppercase_tokens():
    # No SAP context anywhere -> nothing discovered, nothing changed
    text = "CPU TCP ABC XYZ load average; the DEV team saw a GID mismatch on RAW disks\n"
    s, out = _scrub(text)
    assert s.sid_dict == {}
    assert out == text


def test_multiple_sids_get_distinct_fakes():
    text = "/usr/sap/QX4/x\n/usr/sap/QAS/y\nrsc_SAP_PRD_D01 up\n"
    s, out = _scrub(text)
    assert set(s.sid_dict) == {'QX4', 'QAS', 'PRD'}
    assert len(set(s.sid_dict.values())) == 3          # all distinct
    for real in ('QX4', 'QAS', 'PRD'):
        assert real not in out


def test_standalone_sid_needs_a_discovery_context_first():
    # A bare 3-letter token with NO strong context is left alone...
    assert _scrub("the QX4 value\n")[0].sid_dict == {}
    # ...but once discovered via /usr/sap, every bare occurrence is scrubbed
    s, out = _scrub("/usr/sap/QX4\nlater the QX4 value recurs\n")
    assert 'QX4' not in out and out.count('HA1') == 2


def test_sidadm_alone_does_not_invent_a_sid():
    # 'sysadm'/'gradm' style words must not be mistaken for <sid>adm
    text = "sysadm logged in; gradm policy loaded\n"
    s, out = _scrub(text)
    assert s.sid_dict == {}
    assert out == text


# The SAP Diagnostics Agent runs as its own SID with an SMDA<nn> instance; it is
# monitoring infrastructure, so its SID and its <sid>adm user stay as they are.
AGENT_PS = ("daaadm 14123 13988 1.1 /usr/sap/DAA/SMDA98/exe/jstart -appTrc -nodeId=0 "
            "pf=/usr/sap/DAA/SYS/profile/DAA_SMDA98_host1\n"
            "prdadm 4069 1 hdbindexserver -port 30040 /usr/sap/PRD/HDB00\n")


def test_the_diagnostics_agent_and_its_user_are_never_scrubbed():
    s, out = _scrub(AGENT_PS + "SAPDAA_98.service loaded active running\n")
    # the agent maps to itself, so the next input of the run knows it too
    assert s.sid_dict == {'DAA': 'DAA', 'PRD': 'HA1'}
    assert '/usr/sap/DAA/SMDA98/exe/jstart' in out and 'DAA_SMDA98_host1' in out
    assert 'daaadm' in out and 'SAPDAA_98' in out
    # the system's own SID is still scrubbed
    assert 'prdadm' not in out and 'ha1adm' in out and '/usr/sap/HA1/HDB00' in out


def test_an_agent_seen_in_a_later_file_is_dropped_from_what_was_learned(tmp_path):
    from supportutils_scrub.pipeline import extract_sids
    first = tmp_path / 'systemd.txt'
    first.write_text("SAPDAA_98.service loaded active running\nSAPPRD_00.service\n")
    later = tmp_path / 'open-files.txt'
    later.write_text("jstart 14123 daaadm /usr/sap/DAA/SMDA98/exe/jstart\n")
    assert extract_sids([str(first), str(later)], {}) == {'DAA': 'DAA', 'PRD': 'HA1'}


def test_the_preload_takes_the_agent_back_from_an_older_mapping():
    # --preload names the run's SIDs before any capture is scrubbed
    s = SIDScrubber(mappings={'sid': {'DAA': 'HA1', 'PRD': 'HA2'}}, reclaim_agent=True)
    s.pre_scan(AGENT_PS)
    assert s.sid_dict == {'DAA': 'DAA', 'PRD': 'HA2'}
    assert 'daaadm' in s.scrub(AGENT_PS)


def test_a_known_agent_is_never_learned_again():
    s = SIDScrubber(mappings={'sid': {'DAA': 'DAA'}})
    s.pre_scan("SAPDAA_98.service loaded active running\n/usr/sap/DAA/SYS/global\n")
    assert s.sid_dict == {'DAA': 'DAA'}
    assert s.scrub("daaadm SAPDAA_98 /usr/sap/DAA/SYS") == "daaadm SAPDAA_98 /usr/sap/DAA/SYS"


def test_a_sid_named_earlier_in_the_run_keeps_its_name_where_the_agent_shows(tmp_path):
    # chained inputs without --preload: the first is scrubbed before the
    # second shows the SID is the agent's, so the second follows the first
    from supportutils_scrub.pipeline import extract_sids
    first = tmp_path / 'sapsysinfo_host-a.txt'
    first.write_text("SAPDAA_98.service loaded active running\n/usr/sap/DAA/SYS/global\n"
                     "daaadm 4021 1 sapstartsrv\n")
    later = tmp_path / 'ps.txt'
    later.write_text(AGENT_PS)
    m = {}
    m['sid'] = extract_sids([str(first)], m)
    out1 = SIDScrubber(mappings=m).scrub(first.read_text())
    m['sid'] = extract_sids([str(later)], m)
    out2 = SIDScrubber(mappings=m).scrub(later.read_text())
    fake = m['sid']['DAA']
    assert fake != 'DAA'
    assert f'SAP{fake}_98' in out1 and f'/usr/sap/{fake}/SYS' in out1 and f'{fake.lower()}adm' in out1
    assert f'/usr/sap/{fake}/SMDA98' in out2 and f'{fake}_SMDA98_host1' in out2
    assert 'DAA' not in out2 and 'daaadm' not in out2


def test_a_sid_in_lower_case():
    s = SIDScrubber(mappings={'sid': {'PRX': 'HA1', 'CLE': 'HA2'}})
    assert s.scrub('hana_prx_roles lpa_prx_lpt=30 oraprx:x: db2prx sybprx') \
        == 'hana_ha1_roles lpa_ha1_lpt=30 oraha1:x: db2ha1 sybha1'
    kept = 'prx oracle hana_prxa_x myoraprx foraprx'
    assert s.scrub(kept) == kept


def test_every_file_is_read_for_sids(tmp_path):
    from supportutils_scrub.pipeline import extract_sids
    (tmp_path / 'messages.txt').write_text(
        "mount: /hana/shared/PRD on /usr/sap/PRD\nSAPCAR_721-80000935.EXE SAPJVM_8 SAPGUI_770 SAPEXE_100-1.SAR\n"
        "module ABC_D00 loaded\n")
    assert list(extract_sids([str(tmp_path / 'messages.txt')], {})) == ['PRD']
    (tmp_path / 'ha.txt').write_text("Started ABC_D00 on node1\n")
    assert list(extract_sids([str(tmp_path / 'ha.txt')], {})) == ['ABC']


@pytest.mark.parametrize('text', [
    r'dev-mapper-vg_HB1\x2d%s_data.device', r'dev-disk-by\x2did-dm\x2dname\x2dvg_HB1\x2d%s_data1.device', r'run-user\x2dSAP%s.mount',
    r'srv\x2d%sadm.slice', r'home-ora%s.mount x\x2dora%s.mount', 'cd /x\\n%s\\n', 'path=%2F%s%2Fx', 'app[7]: up#012%s down'])
def test_a_sid_behind_an_escape(text):
    s = SIDScrubber(mappings={'sid': {'S01': 'HA1'}})
    low = 'adm.' in text or 'ora' in text
    old, new = ('s01', 'ha1') if low else ('S01', 'HA1')
    assert s.scrub(text.replace('%s', old)) == text.replace('%s', new)


def test_a_word_that_only_holds_a_sid_stays():
    s = SIDScrubber(mappings={'sid': {'S01': 'HA1', 'OLL': 'HA2', 'ATA': 'HA3'}})
    kept = r'vgdS01 x\x2dS01A a\x2dbS01 dS01_data d\x2ddata\x2ds01admin rollover \x2ddATA'
    assert s.scrub(kept) == kept
