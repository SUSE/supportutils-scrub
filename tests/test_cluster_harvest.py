"""Cluster membership is a hostname source.

Hostnames are learned from a node's own identity files: /etc/hosts and the
hostname section of network.txt. A clustered system therefore leaks its
PEERS: a cluster member that was never captured appears in no captured
node's hosts file, so it is never learned, and its real name survives into
the scrubbed output wherever the captured nodes' cluster configuration
mentions it.

Measured on a real corpus before this was written: of 56 drawable cluster
views in scrub-mode cases, 24 carried at least one unreplaced name. On one
case the mapping held 11 names while two cluster members, present only in
the other nodes' configuration, were absent from it entirely.

The cluster states its own membership in several places, and those are the
sources this adds.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "src"))

from supportutils_scrub.hostname_scrubber import HostnameScrubber as H
from supportutils_scrub.learn import Names

from test_fastsub import takes_linear_time

HA_TXT = """#==[ Command ]======================================#
# /usr/sbin/crm_mon -A -1
Cluster Summary:
  * Stack: corosync
  * Current DC: acweulx1696 (version 2.1.5) - partition with quorum

Node List:
  * Node acweulx1696: online
  * Node acweulx1705: online
  * Node acweulx1723: standby

#==[ Command ]======================================#
# /usr/sbin/cibadmin -Q
<cib crm_feature_set="3.16.1" update-origin="acweulx1696">
  <configuration>
    <nodes>
      <node id="1" uname="acweulx1696"/>
      <node id="2" uname="acweulx1705"/>
      <node id="3" uname="acweulx1723"/>
    </nodes>
  </configuration>
</cib>

#==[ Configuration File ]===========================#
# /etc/corosync/corosync.conf
nodelist {
    node {
        ring0_addr: acweulx1696
        nodeid: 1
    }
    node {
        ring0_addr: acweulx1705
        nodeid: 2
    }
}
"""


def test_every_cluster_member_is_learned():
    got = set(H.cluster_names(HA_TXT))
    assert {"acweulx1696", "acweulx1705", "acweulx1723"} <= got


def test_a_peer_named_only_in_the_configuration_is_learned():
    """The exact shape of the leak: the capturing node is in its own hosts
    file, the other two are not, and only the cluster config names them."""
    got = set(H.cluster_names(HA_TXT))
    assert "acweulx1705" in got and "acweulx1723" in got


def test_the_online_bracket_form_is_read():
    text = ("Online: [ nodealpha nodebeta ]\n"
            "OFFLINE: [ nodegamma ]\n")
    got = set(H.cluster_names(text))
    assert got == {"nodealpha", "nodebeta", "nodegamma"}


def test_short_names_are_returned_like_the_other_extractors():
    text = '<node id="1" uname="nodealpha.example.com"/>\n'
    assert list(Names([("ha.txt", text)]).hosts) == ["nodealpha"]


def test_well_known_names_are_never_harvested():
    """The same exclusion set the other extractors use, not a second opinion
    about what counts as a real host."""
    text = "Online: [ localhost ip6-localhost ]\n"
    got = set(H.cluster_names(text))
    assert got == set()


def test_addresses_and_ids_are_not_mistaken_for_names():
    """ring0_addr is often an address, and a resource id is not a host."""
    text = ("nodelist {\n  node {\n    ring0_addr: 10.0.0.5\n"
            "    nodeid: 1\n  }\n}\n"
            "primitive rsc_ip_HDB ocf:heartbeat:IPaddr2\n"
            "  params ip=10.0.0.9\n")
    got = set(H.cluster_names(text))
    assert got == set()


def test_a_name_of_hex_digits_is_no_address():
    text = ('Node List:\n  * Node db01: online\n  * Online: [ dc02 fe80 ad1 ]\n'
            '<node id="4" uname="cafe"/>\nnodelist {\n  node {\n    ring0_addr: be04\n'
            '    ring1_addr: fe80::1\n    ring1_addr: 192.0.2.7\n  }\n}\n')
    assert H.cluster_names(text) == ['cafe', 'db01', 'dc02', 'fe80', 'ad1', 'be04']


def test_a_name_outside_a_nodelist_block_is_not_taken():
    """`name:` appears all over a cluster configuration; only the one inside
    the corosync nodelist identifies a host."""
    text = ("totem {\n  cluster_name: production\n}\n"
            "nodelist {\n  node {\n    name: nodealpha\n  }\n}\n")
    got = set(H.cluster_names(text))
    assert got == {"nodealpha"}


# ---- shapes taken from a real capture, which the first draft got wrong ----

REAL_SHAPE = """Cluster Summary:
  * Current DC: peerhosta (version 2.1.7) - partition with quorum

Node List:
  * Node peerhostb: online:
  * Node peerhostc: online:

Node Attributes:
  * Node: peerhostb:

  * Online: [ peerhostb peerhostc peerhosta ]
  * OFFLINE: [ peerhostd ]
"""


def test_the_status_headings_are_not_hostnames():
    """Found on a real capture: crm_mon prints "Node List:" and "Node
    Attributes:" as section headings, and a pattern reading "Node <word>:"
    harvested List and Attributes as if they were hosts. Replacing those two
    words throughout a capture would have been worse than the leak."""
    got = set(H.cluster_names(REAL_SHAPE))
    assert "List" not in got and "Attributes" not in got


def test_the_bulleted_membership_line_is_read():
    """The bracket form carries a bullet in real output; the first draft
    anchored at the start of the line and matched none of them."""
    got = set(H.cluster_names(REAL_SHAPE))
    assert {"peerhosta", "peerhostb", "peerhostc", "peerhostd"} <= got


def test_the_parenthesised_node_form_still_works():
    text = "Node peerhosta (1): online\n"
    got = set(H.cluster_names(text))
    assert got == {"peerhosta"}


def test_guests_old_slots_and_names_with_a_digit_in_front():
    text = ('<node id="1" uname="1node3"/>\n  * Node 2node4: online:\n  * GuestOnline: [ guestnode1 ]\n'
            '  * RemoteOFFLINE: [ farnode7 ]\n0\tsbdnode5\tclear\t\n1\t10.1.1.1\ttest\t2node4\n'
            '<nvpair id="n-1" name="hana_ha1_vhost" value="vhana02"/>\n    * hana_ha1_vhost       \t: vhana03\n'
            '  * Online: [ 10.1.1.1 12345 ]\n')
    assert set(H.cluster_names(text)) == {
        "1node3", "2node4", "guestnode1", "farnode7", "sbdnode5", "vhana02", "vhana03"}


def test_the_hosts_a_fencing_device_reaches():
    text = ('<nvpair id="s-1-pcmk_host_list" name="pcmk_host_list" value="dbn1,dbn2 extnode9"/>\n'
            'primitive st1 stonith:fence_x params pcmk_host_map="node5:1;node6:vm-node6" pcmk_delay_max=15 \\\n'
            '  st2: pcmk_host_list=guest7 pcmk_delay_base=5\n')
    assert H.cluster_names(text) == ["dbn1", "dbn2", "extnode9", "node5", "node6", "vm-node6", "guest7"]


def test_the_nodes_of_every_nodelist():
    conf = "totem {\n}\nnodelist {\n  node {\n    ring0_addr: %s\n  }\n}\n"
    assert H.cluster_names(conf % "dbalpha" + "quorum {\n}\n" + conf % "dbbeta") == ["dbalpha", "dbbeta"]


@pytest.mark.parametrize("unit", [" ", "\t", "Online: [ a\n", "nodelist {\n", "<node a ", "* Node ", "node 1: a "])
def test_cluster_names_take_linear_time(unit):
    assert takes_linear_time(H.cluster_names, unit * (200000 // len(unit)))
