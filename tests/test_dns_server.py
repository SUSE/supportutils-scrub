"""The supportconfig of a BIND server: dns.txt holds zone files, keys and the
binary journals next to them."""

import pytest

from supportutils_scrub.password_scrubber import PasswordScrubber
from supportutils_scrub.pipeline import (build_chain, extract_and_map_domains,
                                         extract_hostnames, learn_peers)
from supportutils_scrub.processor import FileProcessor, looks_binary
from supportutils_scrub.scrub_config import ScrubConfig

KEY = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo="
DNS = ("""#==[ Command ]======================================#
# /bin/systemctl status named.service
Dec 22 15:13:55 ns-alpha named[1364]: running

#==[ Configuration File ]===========================#
# /etc/named.conf
zone "." in {
zone "localhost" in {
zone "example.lab" in {
zone "2.0.192.in-addr.arpa" in {

# /var/lib/named/dyn/managed-keys.bind.jnl
""" + ";BIND LOG V9\n" + "\x00\x00\x01\x10\x0flaptop-smithers\x07example\x03lab\x00\x00\x01"
       "\x0alaptop-amy\x07example\x03lab\x00\x00\x01" * 20 + """

# /var/lib/named/master/example.lab
; PTR records for the servers
@		IN SOA		ns-alpha.	root.ns-alpha. (
example.lab.	IN NS		ns-alpha.example.lab.
ns-alpha.example.lab.	IN A		192.0.2.10
example.lab.	IN A		192.0.2.80
buildbox	3600	IN	A	192.0.2.11
test		IN A		192.0.2.12
mail		IN CNAME	buildbox
salt		IN A		192.0.2.14
status		IN CNAME	web77
linux		IN A		192.0.2.13
12		IN PTR		storebox.example.lab.
A.ROOT-SERVERS.NET.      3600000      A     198.41.0.4

# /var/lib/named/rndc.key
	secret \"""" + KEY + """\";
""")


class _Log:
    def info(self, msg):
        pass
    warning = error = info


def test_names_are_learned_from_the_zones(tmp_path):
    f = tmp_path / "dns.txt"
    f.write_text(DNS)
    domains, _ = extract_and_map_domains([str(f)], [], {})
    assert set(domains) == {"example.lab"}
    assert set(extract_hostnames([str(f)], [], {})) == {
        "ns-alpha", "buildbox", "storebox", "web77"}


@pytest.mark.parametrize("line", [
    'zone "acme.rz" in {', 'zone acme.rz {', 'zone "ACME.RZ." IN\n{', 'view "x" { zone "_msdcs.acme.rz" { type slave; }; };'])
@pytest.mark.parametrize("name", ["named.conf", "etc.txt"])
def test_a_zone_is_learned_where_it_is_declared(tmp_path, name, line):
    (tmp_path / name).write_text(line + '\nzone "." in {\nzone "2.0.192.in-addr.arpa" in {\n')
    assert set(extract_and_map_domains([str(tmp_path / name)], [], {})[0]) == {"acme.rz"}


@pytest.mark.parametrize("banner", ["#==[", "#____["])         # the second is that of ldap.txt
def test_dns_txt_is_scrubbed_despite_an_embedded_journal(tmp_path, banner):
    f = tmp_path / "dns.txt"
    f.write_text(DNS.replace("#==[", banner, 1))
    assert f.read_text().startswith(banner)
    assert not looks_binary(str(f))
    seed = {"domain": extract_and_map_domains([str(f)], [], {})[0],
            "hostname": extract_hostnames([str(f)], [], {})}
    cfg = ScrubConfig()
    assert FileProcessor(cfg, build_chain(seed, cfg)).process_file(str(f), _Log(), False)
    out = f.read_text()
    for real in ("smithers", "laptop-amy", "ns-alpha", "buildbox", "storebox", "example.lab", KEY):
        assert real not in out
    assert "[binary data removed by supportutils-scrub]" in out and "\x00" not in out
    assert "\nstatus" in out and "\nlinux" in out
    assert not looks_binary(str(f))


def test_a_bind_key_in_one_line():
    out = PasswordScrubber().scrub('key k { algorithm hmac-sha256; secret "%s"; };' % KEY)
    assert out == 'key k { algorithm hmac-sha256; secret "scrubbed_pass_1"; };'


def test_peers_in_a_learned_domain_are_learned(tmp_path):
    f = tmp_path / "messages.txt"
    f.write_text("controller srvad02.emea.example.lab, /etc/ssl/web88.example.lab.crt\n"
                 "portal.example.lab www.example.lab node3.example.lab web9.example.com\n"
                 "[DC=dc7,DC=example,DC=lab]\n")
    domains, tlds = extract_and_map_domains([], ["example.lab"], {})
    assert sorted(learn_peers([str(f)], domains, tlds, {})) == ["dc7", "srvad02", "web88"]
    # a word is replaced in the full name only
    assert set(domains) == {"example.lab", "emea.example.lab", "node3.example.lab", "portal.example.lab"}
