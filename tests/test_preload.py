"""--preload: learn every capture's names before any capture is scrubbed.

A case is scrubbed one capture at a time with a shared mapping, so the
first capture is scrubbed knowing only its own names. A peer that only the
second capture names (its hosts file, its cluster records, a loose log)
survives into the first capture's scrubbed output. The preload pass walks
every input, learns hostnames, domains, users, serials and SIDs, writes the
shared mapping, and touches no file. The per-capture scrubs then start with
the complete name set.
"""

import json
import pytest
import os
import tarfile
from types import SimpleNamespace

from supportutils_scrub.scrub_config import ScrubConfig
from supportutils_scrub.modes import preload as preload_mode


class _Logger:
    def info(self, msg): pass
    def warning(self, msg): pass
    def error(self, msg): pass


def _node(tmp_path, name, hosts, extra=None):
    d = tmp_path / f"scc_{name}_260821"
    d.mkdir()
    (d / "basic-environment.txt").write_text("# /bin/uname -a\nLinux x\n")
    (d / "network.txt").write_text("# /etc/hosts\n127.0.0.1 localhost\n"
                                   + "".join(f"10.0.0.{i} {h}\n" for i, h in
                                             enumerate(hosts, 10))
                                   + "# /etc/host.conf\n")
    for fname, text in (extra or {}).items():
        (d / fname).write_text(text)
    return d


def _args(paths, mapping, tmp_path, **kw):
    cfg = ScrubConfig(obfuscate_private_ip=True, obfuscate_public_ip=True,
                      dataset_dir=str(tmp_path / "ds"))
    ns = SimpleNamespace(verbose=False, supportconfig_path=[str(p) for p in paths],
                         mappings=str(mapping), keywords=None, keyword_file=None,
                         domain=None, username=None, hostname=None, unpacked=False,
                         no_mappings=False, quiet=True, preload=True,
                         _preloaded_config=cfg, _enc_passphrase=None,
                         encrypt_mappings=False, secure_tmp=None)
    for k, v in kw.items():
        setattr(ns, k, v)
    return ns


def _snapshot(root):
    out = {}
    for dp, _dn, fn in os.walk(root):
        for f in fn:
            p = os.path.join(dp, f)
            out[p] = (os.path.getmtime(p), open(p, "rb").read())
    return out


def test_preload_learns_names_from_every_capture_and_touches_nothing(tmp_path):
    a = _node(tmp_path, "nodea", ["nodea"])
    b = _node(tmp_path, "nodeb", ["nodea", "nodeb"],
              {"ha.txt": "  * Online: [ nodea nodeb nodec ]\n"})
    mapping = tmp_path / "shared.json"
    before = _snapshot(tmp_path)

    preload_mode.run_preload_mode(_args([a, b], mapping, tmp_path), _Logger())

    m = json.load(open(mapping))
    assert {"nodea", "nodeb", "nodec"} <= set(m["hostname"])
    assert m.get("det_key")
    assert _snapshot(tmp_path) == dict(
        before, **{str(mapping): _snapshot(tmp_path)[str(mapping)]})


def test_preload_is_idempotent_and_keeps_existing_fakes(tmp_path):
    a = _node(tmp_path, "nodea", ["nodea"])
    mapping = tmp_path / "shared.json"
    preload_mode.run_preload_mode(_args([a], mapping, tmp_path), _Logger())
    first = json.load(open(mapping))
    b = _node(tmp_path, "nodeb", ["nodeb"])
    preload_mode.run_preload_mode(_args([a, b], mapping, tmp_path), _Logger())
    second = json.load(open(mapping))
    assert second["hostname"]["nodea"] == first["hostname"]["nodea"]
    assert second["det_key"] == first["det_key"]
    assert "nodeb" in second["hostname"]


def test_preload_reads_archives_too(tmp_path):
    a = _node(tmp_path, "nodea", ["nodea", "peer-in-archive"])
    arc = tmp_path / "scc_nodea_260821.txz"
    with tarfile.open(arc, "w:xz") as t:
        t.add(a, arcname=a.name)
    mapping = tmp_path / "shared.json"
    preload_mode.run_preload_mode(_args([arc], mapping, tmp_path), _Logger())
    m = json.load(open(mapping))
    assert "peer-in-archive" in m["hostname"]
    assert not [p for p in tmp_path.iterdir() if "scrubbed" in p.name]


def test_preload_reads_loose_files(tmp_path):
    loose = tmp_path / "customer-notes.log"
    loose.write_text("".join(f"2026-08-21T10:00:0{i}+02:00 standalone-host kernel: boot\n"
                            for i in range(3)))   # the syslog extractor wants three lines
    mapping = tmp_path / "shared.json"
    preload_mode.run_preload_mode(_args([loose], mapping, tmp_path), _Logger())
    m = json.load(open(mapping))
    assert "standalone-host" in m["hostname"]


# A SAP Diagnostics Agent whose SMDA instance only one capture shows: a
# sapsysinfo names its SID through its unit, its user and /usr/sap/<SID>/SYS,
# the supportconfig's ps.txt shows /usr/sap/<SID>/SMDA98. Whatever the input
# order, the SID gets one name in every capture of the case.
_SAPSYSINFO = ("SAPSYSTEMNAME = PRD\n"
               "/usr/sap/PRD/HDB00/exe/sapstartsrv pf=/usr/sap/PRD/SYS/profile/PRD_HDB00_host-a\n"
               "/usr/sap/DAA/SYS/global/security\n"
               "SAPDAA_98.service loaded active running\n"
               "daaadm 4021 1 sapstartsrv\n"
               "CPU and DNS checks passed\n")
_AGENT_PS = ("daaadm 14123 1 /usr/sap/DAA/SMDA98/exe/jstart "
             "pf=/usr/sap/DAA/SYS/profile/DAA_SMDA98_host-a\n"
             "prdadm 4069 1 hdbindexserver\n")
_SYSTEMD = "SAPDAA_98.service loaded active running\nSAPPRD_00.service loaded active running\n"


@pytest.mark.parametrize("sap_first", [True, False])
def test_a_sid_keeps_one_name_in_every_capture_of_the_case(tmp_path, sap_first):
    from supportutils_scrub.pipeline import extract_sids
    from supportutils_scrub.extractor import walk_supportconfig
    from supportutils_scrub.sid_scrubber import SIDScrubber
    sap = tmp_path / "sapsysinfo_host-a.txt"
    sap.write_text(_SAPSYSINFO)
    sc = _node(tmp_path, "host-a", ["host-a"],
               {"ps.txt": _AGENT_PS, "systemd.txt": _SYSTEMD})
    mapping = tmp_path / "shared.json"
    inputs = [sap, sc] if sap_first else [sc, sap]
    args = _args(inputs, mapping, tmp_path)
    args._preloaded_config.obfuscate_sap_sid = True
    preload_mode.run_preload_mode(args, _Logger())

    # then each capture is scrubbed on its own with the shared mapping, and
    # what its run learned is saved for the next one
    m = json.load(open(mapping))
    out = {}
    for p in inputs:
        files = [str(p)] if p == sap else walk_supportconfig(str(p))
        m["sid"] = extract_sids(files, m)
        s = SIDScrubber(mappings=m)
        out[p] = "".join(s.scrub(open(f).read()) for f in sorted(files))

    fake = m["sid"]["PRD"]
    for text in out.values():
        assert "PRD" not in text and "prdadm" not in text
        assert f"SAP{fake}_00" in text or f"SAPSYSTEMNAME = {fake}" in text
    # the agent is left alone in all of its forms, in both captures
    assert "SAPDAA_98.service" in out[sap] and "daaadm" in out[sap]
    assert "/usr/sap/DAA/SYS/global" in out[sap]
    assert "/usr/sap/DAA/SMDA98/exe/jstart" in out[sc] and "SAPDAA_98.service" in out[sc]
    assert "CPU and DNS checks passed" in out[sap]


def test_two_captures_scrubbed_after_a_preload_agree(tmp_path):
    """A capture is scrubbed without knowing what the one before met."""
    from test_review_modes import _args as _run_args
    from supportutils_scrub.modes import folder as folder_mode
    caps = [_node(tmp_path, name, [name], {'mail.txt': text}) for name, text in (
        ('nodea', '52:54:00:12:34:56 anna.beta@corp.example.com 203.0.113.7 password=Tr0ub4dorQ8z\n'),
        ('nodeb', '52:54:00:12:34:99 carl.delta@corp.example.com anna.beta@corp.example.com 198.51.100.7 203.0.113.7 '
                  'password=Hx7vQ2mK9pLd\n'))]
    mapping = tmp_path / 'case.json'
    preload_mode.run_preload_mode(_args(caps, mapping, tmp_path), _Logger())
    first, second = [], []
    for cap, got in zip(caps, (first, second)):
        folder_mode.run_folder_mode(_run_args([cap], tmp_path, mappings=str(mapping)), _Logger())
        [out] = tmp_path.glob('*_scrubbed/mail.txt')
        got += out.read_text().split('\n')[-2].split()
        out.unlink()
    assert first[1:3] == [second[2], second[4]] and len({*first, *second}) == 8


def test_a_preload_saves_addresses_cards_and_keywords(tmp_path):
    node = _node(tmp_path, 'nodea', ['nodea'], {'mail.txt': 'card 52:54:00:12:34:56 peer 203.0.113.7 Falkenhorst\n'})
    mapping = tmp_path / 'case.json'
    preload_mode.run_preload_mode(_args([node], mapping, tmp_path, keywords='Falkenhorst'), _Logger())
    saved = json.loads(mapping.read_text())
    assert '203.0.113.7' in saved['ip'] and '52:54:00:12:34:56' in saved['mac'] and list(saved['keyword']) == ['falkenhorst']
