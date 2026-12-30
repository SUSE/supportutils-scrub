"""A capture names more domains than the one in resolv.conf: the AD realm, the
update server, the log target, a mount, the Windows domain."""

import lzma
import re
from argparse import Namespace

import pytest

from supportutils_scrub import parallel, pipeline
from supportutils_scrub.domain_scrubber import DomainScrubber
from supportutils_scrub.hostname_scrubber import HostnameScrubber
from supportutils_scrub.learn import Names
from supportutils_scrub.pipeline import (build_chain, chain_seed, learn_names,
                                         rename_extraction_paths)
from supportutils_scrub.processor import FileProcessor
from supportutils_scrub.scrub_config import ScrubConfig
from supportutils_scrub.supportutils_scrub_logger import SupportutilsScrubLogger

from test_fastsub import takes_linear_time

ARGS = Namespace(domain=None, username=None, hostname=None)


def learn(tmp_path, files, args=ARGS):
    paths = []
    for name, text in files.items():
        (tmp_path / name).write_text(text)
        paths.append(str(tmp_path / name))
    return learn_names(paths, args, {}, ScrubConfig())


def scrub(tmp_path, text, name="etc.txt", args=ARGS):
    domains, _tlds, users, hosts = learn(tmp_path, {name: text}, args)
    config = ScrubConfig()
    chain = build_chain(chain_seed({}, hosts, domains, users, {}, {}, None), config)
    path = tmp_path / name
    assert FileProcessor(config, chain).process_file(str(path), SupportutilsScrubLogger(), False)
    return path.read_text()


@pytest.mark.parametrize("line", [
    "default_realm = AD.EXAMPLE.LAB", "default_realm = AD.EXAMPLE.PL", "ldap_krb5_realm = AD.EXAMPLE.IN",
    "[realms]\n AD.EXAMPLE.PL = {\n",
    "\t\tkdc = srvkdc04.ad.example.lab",
    "  AD.EXAMPLE.LAB = {",
    ".ad.example.lab = AD.EXAMPLE.LAB",
    "[domain/ad.example.lab]",
    "\tpassword server = srvkdc04.ad.example.lab, *",
    "krb5_server = _srv_, srvkdc04.ad.example.lab",
    "url: https://srvrmt01.ad.example.lab",
    "baseurl=http://mirror:Secr3t@srvrmt01.ad.example.lab:8080/SLES?arch=x86_64",
    "*.* @@siemcol8.ad.example.lab:6514",
    'action(type="omfwd" target="siemcol8.ad.example.lab" port="6514")',
    "relayhost = [mailout.ad.example.lab]:587",
    'NO_PROXY="localhost, 127.0.0.1, .ad.example.lab"',
    "server ntp7.ad.example.lab iburst",
    "nasbox11.ad.example.lab:/vol/a /data nfs4 rw 0 0",
    "data -rw,soft nasbox11.ad.example.lab:/vol/a",
    "//filer02.ad.example.lab/share /mnt cifs credentials=/root/.smb 0 0",
    "IP4.DOMAIN[1]:                          ad.example.lab",
    "    DNS Domain: ad.example.lab",
    "NETCONFIG_DNS_STATIC_SEARCHLIST='ad.example.lab'",
    "      <domain>ad.example.lab</domain>",
    "kernel.domainname = ad.example.lab",
    '    option domain-search "ad.example.lab";',
    "ldap_search_base = dc=ad,dc=example,dc=lab",
    "ring0_addr: dbnode7.ad.example.lab",
])
def test_a_domain_is_learned_from_the_setting_that_names_it(tmp_path, line):
    # TLD nobody registered: only the setting says it is a domain
    out = scrub(tmp_path, line + "\nweb07.ad.example.lab: ok; (ad.example.lab)\n")
    assert "example" not in out.lower() and "web07" not in out


@pytest.mark.parametrize("line", [
    "*.* @siemcol8", "*.info;mail.none;authpriv.none  @siemcol8:514", "& @@(o,z9)siemcol8:6514",
    'action(type="omfwd" target="siemcol8")', "siemcol8:/vol/a /data nfs4 rw 0 0",
    "2026-12-22 10:00:01 mount siemcol8:/vol/a failed", "//siemcol8/share /mnt cifs guest 0 0",
    "url: https://siemcol8:8443/x",
    "sapstartsrv pf=/usr/sap/HA1/SYS/profile/HA1_ASCS01_siemcol8 -D", "/sapmnt/HA1/profile/HA1_D02_siemcol8.1",
    "START_PROFILE=/sapmnt/HA1/profile/HA1_HDB10_siemcol8",
    "rdisp/msserv_router = /H/siemcol8/S/3299/H/192.0.2.9/S/3299",
    "postfix/smtp[2]: connect to siemcol8[192.0.2.25]:25: Connection timed out",
    "curlftpfs#bob:x1@siemcol8 /mnt fuse _netdev 0 0", "curlftpfs#siemcol8 /mnt fuse _netdev 0 0", "curlftpfs bob:x1@siemcol8 /mnt", "x -fstype=fuse :curlftpfs\\#bob:x1@siemcol8",
])
def test_a_server_named_without_its_domain_is_a_host(tmp_path, line):
    assert list(learn(tmp_path, {"etc.txt": line + "\n"})[3]) == ["siemcol8"]


@pytest.mark.parametrize("name", [
    "srvweb07.branch.example.org", "portal.branch.example.org", "branch.example.co.uk",
    "www.example.de", "www.example.pl", "example.net", "SRVWEB07.EXAMPLE.ORG", "srvweb07.example.cloud",
    "srvweb07.example.org.crt", "access.www.example.org.log",
    "backup.example.lan", "mail.branch.example.internal", "sales.example.corp", "mail-server.example.cloud",
    "/var/log/apache2/shop.example.com-access_log", "example.com-access_log-20261222.gz", "srvweb07.example.de-server.crt",
    "live/example.org-0001/fullchain.pem", "www.example.de_443.conf", "shop.de-fra.example.net-error_log",
    r"~^srvweb07\.branch\.example\.org$", r"(?:www\.)?example\.net", r'"-e","domain=srvweb07\\.example\\.net"',
])
def test_a_public_name_is_learned_wherever_it_stands(tmp_path, name):
    out = scrub(tmp_path, f"cannot open <{name}> (no route)\n", name="messages.txt")
    assert "example" not in out.lower() and "srvweb07" not in out.lower()


@pytest.mark.parametrize("line", [
    "sssd[2]: Trying to resolve SRV record of '_ldap._tcp.acmepart.local'",
    "winbindd[2]: Failed to resolve _ldap._tcp.dc._msdcs.acmepart.intern",
    "postfix/smtp[2]: connect to acmepart.de[192.0.2.25]:25: Connection timed out",
    "postfix/smtp[2]: connect to acmepart.de[2001:db8::25]:25: Network is unreachable",
    "[domain/acmepart.lab]", "sssd[be[acmepart.lab]][2]: Backend is offline", "[realms]\n\tACMEPART.LAB = {",
    'zone "acmepart.lab" IN {', "X509v3 Subject Alternative Name: DNS:acmepart.lab",
    "postfix/smtp[2]: Name service error for name=acmepart.de type=MX: Host not found",
    "named[2]: client 192.0.2.7#3333: query (cache) 'acmepart.lan/A/IN' denied",
    "named[2]: zone acmepart.corp/IN: refresh: retry limit exceeded",
    "sshd[2]: reverse mapping checking getaddrinfo for app36.acmepart.rz [192.0.2.36] failed.",
    "\t.acmepart.corp = AD.EXAMPLE.ORG", "/export *.acmepart.lan(ro)", 'FROM_HEADER="acmepart.lab"',
    " auth_to_local = RULE:[1:$1@$0](.*@ACMEPART.LAB)s/@.*//", '            "DnsSearch": [\n                "acmepart.lab"\n',
    "# /proc/sys/kernel/domainname\nacmepart.lab\n", "NetworkManager[1]: dhcp4 (eth0): option domain_name => 'acmepart.lab'"])
def test_a_domain_of_two_labels_is_learned_from_a_log(tmp_path, line):
    assert "acmepart" not in scrub(tmp_path, line + "\n", name="messages.txt").lower()


@pytest.mark.parametrize("name, text", [
    ("network.txt", "#==[ Configuration File ]===#\n# /etc/resolv.conf\nsearch acme.rz\n"), ("resolv.conf", "search acme.rz\n"),
    ("hosts", "192.0.2.7 web01.acme.rz web01\n"), ("messages.txt", "Dec 22 10:00:01 web01.acme.rz sshd[1]: x\n")])
def test_another_domain_under_the_system_s_own_internal_tld(tmp_path, name, text):
    out = learn(tmp_path, {name: text, "app.log": "app: db77.acmeprod.rz is down, see x.y.z\n"})[0]
    assert {"acme.rz", "acmeprod.rz"} <= set(out) and not [d for d in out if not d.endswith(".rz")]


@pytest.mark.parametrize("domain", ["acme.rz", "acme.my-net"])
def test_a_known_domain_in_front_of_a_dash(tmp_path, domain):
    out = scrub(tmp_path, f"search {domain}\ncrm.{domain}-server.crt srvweb07.{domain}-20261222.pem srvweb08.{domain}\n",
                name="resolv.conf")
    assert not [name for name in ("crm", "srvweb", "acme") if name in out]


def test_a_host_known_by_its_address_makes_no_top_level_domain(tmp_path):
    files = {"corosync.conf": "nodelist {\n node {\n  ring0_addr: 10.0.2.12\n }\n}\n",
             "messages.txt": "Dec 22 10:00:01 10.0.2.12 sshd[1]: x\nDec 22 10:00:02 web01.acme.rz sshd[1]: x\n",
             "rpm.txt": "ruby2.5-4.3.12.1.x86_64\npython3-3.12\nlibfoo-1.4-150000.3.12.1.noarch\napp-1.2.12\n"}
    for name, text in files.items():
        (tmp_path / name).write_text(text)
    maps = {}
    out = learn_names([str(tmp_path / name) for name in files], ARGS, maps, ScrubConfig())[0]
    assert set(out) == {"acme.rz"}
    assert maps["state"]["own_domains"] == ["acme.rz"]


def test_a_name_in_a_setting_makes_no_top_level_domain(tmp_path):
    out = learn(tmp_path, {"etc.txt": "url = https://srv7.acme.get/\n", "app.log": "value = os.environ.get('HOME')\n"})[0]
    assert set(out) == {"acme.get"}


def test_a_host_in_a_domain_of_one_word(tmp_path):
    files = {"network.txt": "#==[ Configuration File ]===#\n# /etc/hosts\n192.0.2.11 web01.acmesec web01\n",
             "fstab.txt": "//fs10.lan/share /mnt cifs guest 0 0\n"}
    domains, _tlds, _users, hosts = learn(tmp_path, files)
    chain = build_chain({"hostname": hosts, "domain": domains}, ScrubConfig())
    text = "myhostname web01.acmesec, db02.acmesec; CIFS: VFS: \\\\fs10 has not responded\n"
    out = FileProcessor(ScrubConfig(), chain).process_text(text, None, False)
    assert "acmesec" not in out and "fs10" not in out, out


ORDINARY = """\
Documentation=https://www.freedesktop.org/software/systemd/man/latest/
See https://docs.kernel.org/ and https://systemd.io/ or bugzilla.redhat.com
REFERENCES=https://me.sap.com/notes/1410736 https://launchpad.support.sap.com/#/notes/1410736 https://help.sap.com/docs
see https://www.ibm.com/docs/en and https://www.dell.com/support, get https://get.helm.sh/helm-v3.17.0-linux-amd64.tar.gz
pool 2.suse.pool.ntp.org iburst
baseurl=https://updates.suse.com/SUSE/Updates
/lib64/libfoo.so libQt5Core-5.15.so foo-1.conf.in boot.local after.local README.md
org.freedesktop.login1 org.kde.plasma.systemmonitor.net com.example.net
net.ipv4.conf.all.mc = 0
kernel.io_uring_disabled = 0
server config.conf 10.0.0.1:80
hosts allow = trusted.hosts
help.html.de po.manifest.fr README.de setup.pl 5.3.18.de
hwinfo.drivers = {
except pywintypes.com_error as error: req.local_file_path
rc.local nfs.conf.local sshd.local host.docker.internal
coredns.kube-system.svc.cluster.local _ipp._tcp.local spring.home
/etc/ash.ashrc.local /etc/bash.bashrc.local /etc/csh.login.local cpu.stat.local memory.events.local vnd.dtg.local
http://localhost:9090/ http://[::1]/ file:///etc/hosts.allow unix:///run/x.sock ext://sys.stdout
location ~ ^(.+\\.php)(/.*)$ { } ^README\\.de$ (jpg|\\.info)$ [.\\]net\\. \\d+\\.\\d+\\.com
sshd.service:3: Unknown key a.service:/etc
SystemCallFilter=@system-service @file-system @raw-io
messagebus:x:499:499:User for D-Bus:/run/dbus:/usr/bin/false
server e.g. the one in basic-config.cmake.in
config-file:/etc/x.conf log-dir:/var/log/x pid-file:/run/x.pid
pool 4 'default.rgw.buckets.data' replicated size 3
KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org
Offer: sntrup4591761x25519-sha512@tinyssh.org
rd.lvm.lv=system/root google.golang.org/grpc.(*ClientConn).Invoke go.etcd.io/etcd/client/v3
Post "https://rancher-webhook.cattle-system.svc:443/v1/webhook": no endpoints available
# /etc/cloud/cloud-init.cfg.org
/etc/issue.net /etc/auto.net README.org TODO.org
ExecStart=/bin/sh -c '/usr/bin/podman run -v var-log:/var/log:z --volume="srv-www:/srv/www" x'
"Binds": [ "node-exporter:/etc/node-exporter:ro" ],
                "db-data:/var/lib/postgresql/data"
      - db-data:/var/lib/mysql
ExecStart=/usr/bin/socat UNIX-LISTEN:/run/foo.sock,fork,mode=0660 unix-connect:/run/bar.sock
skopeo copy docker-archive:/tmp/x.tar oci-archive:/tmp/y.tar
device for PDF: cups-pdf:/x
Mounts denied: overlay2:/var/lib/docker/x
file "master/%s.zone";
    server = rpcServer.getServer(timeout=timeout)
    host = parsed.hostname
  File "/usr/lib/python3.6/site-packages/foo/cfg.py", line 15, in load
    url = settings.base
  server: {{ pillar.proxy.id }}
  server: ${spring.cloud.id}:8080
/usr/share/gnupg/help.de.txt /usr/share/licenses/x/license.fr.txt /usr/share/cockpit/base1/po.de.js.gz /usr/share/man/man5/snmpd.internal.5.gz
/usr/share/man/man1/CA.pl.1ssl.gz /usr/share/info/grub-dev.info.gz /usr/lib/systemd/catalog/systemd.pl.catalog
/usr/share/man/man7/systemd.net-naming-scheme.7.gz foo.service-old x86_64.rpm-tmp app.help.de-DE.json x.y.eu-west-1 a.us-gov-east-1 a.sock.local_address
/root/.cargo/registry/src/index.crates.io-6f17d22bba15001f/tokio-1.38.0/src/lib.rs
"""


def test_a_file_a_setting_or_a_project_is_no_domain(tmp_path):
    domains, _tlds, _users, hosts = learn(tmp_path, {
        "etc.txt": ORDINARY,
        "modules.txt": "author:         Jane Roe <jroe@cs.example.edu>\n"})
    assert (domains, hosts) == ({}, {})


def test_the_page_of_a_vendor_does_not_make_the_vendor_the_customer():
    assert Names([("notes.txt", "https://me.sap.com/notes/1 https://www.ibm.com/docs\n")], loose=True).domains == set()
    assert Names([("notes.txt", "https://me.sap.com/notes/1 app7.sap.com\n")], loose=True).domains >= {"sap.com"}


def test_the_windows_domain_of_a_login_with_pam_vas(tmp_path):
    out = scrub(tmp_path, "Dec 22 10:00:01 web01 sshd[7]: pam_vas: Authentication <succeeded> for <Active Directory> "
                "user: <kbauer3> account: <ACMENET\\kbauer3> service: <sshd> reason: <>\n"
                "Dec 23 00:00:01 web01 logwatch[8]:   ACMENET\\mroth4: 2 Times\n", name="messages.txt")
    assert not [name for name in ("ACMENET", "kbauer3") if name in out], out


def test_the_system_s_own_domain_may_be_a_well_known_one(tmp_path):
    assert "kernel.org" in learn(tmp_path, {
        "network.txt": "#==[ Configuration File ]===#\n# /etc/resolv.conf\nsearch kernel.org\n"})[0]


def test_the_windows_domain_goes_with_and_without_its_accounts(tmp_path):
    out = scrub(tmp_path, "\tworkgroup = NWTRADE\n//fs/s /mnt cifs rw,domain=NWTRADE 0 0\n"
                          "winbindd[1]: nwtrade+x failed\n", name="samba.txt")
    assert "nwtrade" not in out.lower()
    log = "2026-12-21T10:00:01+01:00 web01 su[1]: (to root) NWSALES\\jdoesmith on pts/0\nNWSALES: ok\n"
    assert "nwsales" not in scrub(tmp_path, log, name="messages.txt").lower()


@pytest.mark.parametrize("line", [
    "smbd[1]: Auth: [SMB2,(null)] user [NWSALES]\\[jdoesmith] at [Wed, 23 Dec 2026 10:00:01.123456 CET] with [NTLMv2]",
    "auth_param ntlm program /usr/bin/ntlm_auth --helper-protocol=squid-2.5-ntlmssp --domain=NWSALES",
    "//fs/s /mnt cifs username=jdoesmith,dom=NWSALES 0 0", "AllowGroups wheel NWSALES\\linux-admins",
    "require_membership_of = NWSALES\\linux-admins", "NWSALES\\jdoesmith@host7:/x /mnt fuse.sshfs x 0 0", "ssh NWSALES\\\\jdoesmith@host7 id",
])
def test_the_windows_domain_of_a_login_or_a_group(tmp_path, line):
    out = scrub(tmp_path, line + "\nNWSALES: ok\n", name="messages.txt").lower()
    assert "nwsales" not in out and "jdoesmith" not in out


@pytest.mark.parametrize("text", [
    "# /usr/bin/getent passwd\nNWSALES\\jdoesmith:*:1838400001:70001::/srv/x:/bin/bash",
    "# /usr/bin/ps aux\nUSER         PID %CPU COMMAND\nNWSALES\\jdoesmith  77 0.0 bash",
    "# /etc/crontab\n0 3 * * * NWSALES\\jdoesmith /usr/bin/x", 'type=USER_AUTH acct="NWSALES\\jdoesmith" exe="/x"',
    "su[1]: pam_unix(su:session): session opened for user NWSALES\\jdoesmith(uid=1838400001) by (uid=0)",
    "//fs/s /mnt cifs username=NWSALES\\jdoesmith,uid=0 0 0", "//fs/s /mnt cifs username=nwsales/jdoesmith,uid=0 0 0"])
def test_the_separator_may_be_another_one(tmp_path, text):
    """As winbind separator of smb.conf sets it, and mount.cifs takes a slash."""
    for separator in "\\+/":
        out = scrub(tmp_path, text.replace("\\", separator) + "\njdoesmith NWSALES\n", name="messages.txt")
        assert "jdoesmith" not in out and "nwsales" not in out.lower(), out


def test_the_windows_domain_shares_the_pseudonym_of_its_realm(tmp_path):
    out = scrub(tmp_path, "\tworkgroup = EXAMPLE\n\trealm = EXAMPLE.LAB\nEXAMPLE-DC01 log.wb-EXAMPLE\n"
                          "web07.branch.example.lab\n", name="samba.txt")
    assert "example" not in out.lower() and "branch" not in out
    assert "workgroup = DOM1\n" in out and "realm = DOM1.AAA\n" in out


def test_two_windows_domains_have_two_pseudonyms(tmp_path):
    domains = learn(tmp_path, {"samba.txt": "\tworkgroup = ACMEWEST\n\trealm = ACMEWEST.EXAMPLE.ORG\n"
                                            "\tidmap config NORDWERK : backend = ad\n"
                                            "NORDWERK.EXAMPLE.NET = {\n"})[0]
    assert domains["acmewest"] == domains["acmewest.example.org"].split(".")[0]
    assert len({domains["acmewest"], domains["nordwerk"]}) == 2


@pytest.mark.parametrize("text", ["[domain/ACMEGROUP]\n", 'NETCONFIG_DNS_STATIC_SEARCHLIST="acmegroup"\n'])
def test_a_one_word_domain_of_sssd_and_netconfig(tmp_path, text):
    assert "acmegroup" not in scrub(tmp_path, text + "sssd_ACMEGROUP.log be[ACMEGROUP]\n").lower()


def test_a_one_word_domain_can_be_given(tmp_path):
    args = Namespace(domain="NWTRADE", username=None, hostname=None)
    assert "nwtrade" not in scrub(tmp_path, "NWTRADE: joined, nwtrade.\n", args=args).lower()


@pytest.mark.parametrize("text", [
    "\tworkgroup = WORKGROUP\n", "\tworkgroup = SAMBA\n", "\tworkgroup = NWTRADE\n",
    "# /usr/bin/wbinfo --trusted-domains\nBUILTIN\n\n", "search local\n",
    "# /etc/resolv.conf\nsearch site\n", "# /etc/resolv.conf\nsearch localdomain\n",
    "# /etc/resolv.conf\ndomain mgmt\n", "[domain/default]\n", "[domain/LDAP]\n",
    "x: AllowGroups admins\\nPermitRootLogin no\n", "x: AllowGroups admins\\n\\n# x\n", "AllowGroups domain\\ users\n",
])
def test_a_windows_domain_that_is_an_ordinary_word_stays(tmp_path, text):
    domains, _tlds, _users, hosts = learn(
        tmp_path, {"samba.txt": text, "rpm.txt": "nwtrade-tools      SUSE Linux Enterprise 15      1.0\n"})
    assert (domains, hosts) == ({}, {})


def test_a_package_of_the_customer_s_own_does_not_keep_the_windows_domain(tmp_path):
    domains = learn(tmp_path, {
        "samba.txt": "\tworkgroup = NWTRADE\n", "modules.txt": "description: nwtrade driver\n",
        "rpm.txt": "nwtrade-config     (none)                        1.0-1\n"})[0]
    assert "nwtrade" in domains


def test_a_machine_called_like_a_package_leaves_the_package_its_name(tmp_path):
    hosts = learn(tmp_path, {
        "web.txt": "\tproxy_pass http://php-fpm;\n\tproxy_pass http://shop-front;\n", "kvm.txt": " 1    opensuse-leap   running\n",
        "rpm.txt": "php-fpm    SUSE Linux Enterprise 15    8.0\nopenSUSE-Leap-release    openSUSE Leap 15.6    15.6\n"
                   "shop-front    (none)    1.0-1\n"})[3]
    assert list(hosts) == ["shop-front"]


def test_the_update_server_leaves_its_file_name_and_its_trace(tmp_path):
    tree = tmp_path / "scc"
    tree.mkdir()
    for server in ("srvrmt01.ad.example.lab", "rmt.ad.example.lab:4443", "scc.suse.com"):
        (tree / f"updates-curl-trace_{server}.txt").write_text(f"=> Send header\n0000: Host: {server}\n")
    files = [str(p) for p in tree.iterdir()]
    domains, _tlds, _users, hosts = learn_names(files, ARGS, {}, ScrubConfig())
    assert list(hosts) == ["srvrmt01"]
    chain = build_chain({"hostname": hosts, "domain": domains}, ScrubConfig())
    rename_extraction_paths(str(tree), chain, ScrubConfig(), rename_top=False)
    names = sorted(p.name for p in tree.iterdir())
    assert len(names) == 3 and "example" not in "".join(names)
    assert "updates-curl-trace_scc.suse.com.txt" in names and any("_rmt." in n for n in names)


def rows(data):
    return "".join(f"{i:04x}: {data[i:i + 64]}\n" for i in range(0, len(data), 64))


TRACE = ("*  subject: CN=suma.example.org\n<= Recv SSL data, 5 bytes (0x5)\n" + rows("....z")
         + "<= Recv SSL data, 2210 bytes (0x8a2)\n"
         + rows("...U....suma.example.org0..\"0...*.H" + "." * 21 + "suma.example.org0")
         + "=> Send header, 98 bytes (0x62)\n0000: GET /XMLRPC HTTP/1.1\n0016: Host: suma.example.org\n"
         + "<= Recv data, 90 bytes (0x5a)\n"
         + rows('{"url":"https://' + "a" * 32 + '/","next":"suma.example.org","done":true}')
         + "== Info: Connection #0 to host suma.example.org left intact\n")


def test_the_curl_trace_keeps_no_raw_rows_and_no_cut_names(tmp_path):
    out = scrub(tmp_path, TRACE, name="updates-curl-trace_suma.example.org.txt")
    assert "example" not in out and "exa" not in out
    assert "Recv SSL data, 2210 bytes" in out and '","done":true}' in out
    assert "GET /XMLRPC" in out


def test_a_listing_is_read_with_its_heading(tmp_path, monkeypatch):
    monkeypatch.setattr(pipeline, "_PRESCAN_SEG_BYTES", 4096)
    logins = ["jdoesmith" + c for c in "abcdefghijklmnop"]
    (tmp_path / "x.txt").write_text("a line of a log\n" * 240 + "\nUSER         PID TTY      CMD\n"
                                    + "".join(login + "  2817 pts/0    -bash\n" for login in logins))
    assert Names(pipeline._text_segments([str(tmp_path / "x.txt")])).users == logins


def test_several_processes_learn_what_one_does(tmp_path, monkeypatch):
    monkeypatch.setattr(pipeline, "_PRESCAN_SEG_BYTES", 4096)
    monkeypatch.setattr(parallel, "_COMPRESSED_CHUNK_THRESHOLD", 100)
    log = "".join(f"2026-12-21T10:00:01+01:00 srv{i % 7} su: (to root) jdoe{i} on pts/0 "
                  f"from pc{i % 11}.site{i % 5}.example.org\n" for i in range(600))
    (tmp_path / "messages.txt").write_text(log)
    (tmp_path / "old.log.xz").write_bytes(lzma.compress(log.replace("srv", "old").encode()))
    (tmp_path / "modules.txt").write_text("author: Jane Roe <jroe@cs.example.edu>\n")
    (tmp_path / "samba.txt").write_text("workgroup = NWTRADE\nrealm = AD.EXAMPLE.LAB\n")
    files = sorted(str(p) for p in tmp_path.iterdir())
    one = learn_names(files, Namespace(jobs=1, **vars(ARGS)), {}, ScrubConfig())
    several = learn_names(files, Namespace(jobs=3, **vars(ARGS)), {}, ScrubConfig())
    assert list(map(dict, one)) == list(map(dict, several))
    assert {"srv3", "old6", "pc10"} <= set(one[3]) and {"example.org", "nwtrade"} <= set(one[0])
    assert "example.edu" not in one[0] and len(one[2]) == 600


def test_a_time_stamped_file_is_read_as_a_log_whatever_its_name(tmp_path):
    _domains, _tlds, users, hosts = learn(tmp_path, {
        "queue.out": "2026-12-21T10:00:01+01:00 srvqueue worker[7]: started, user=jdoesmith\n",
        "kern.out": "Dec 22 10:00:01 nfs: server filer02 not responding\n",
        "notes.txt": "nfs: server names are in the wiki, set user=somebody\n"})
    assert (sorted(hosts), list(users)) == (["filer02", "srvqueue"], ["jdoesmith"])


def test_a_scrubbed_file_teaches_no_pseudonym(tmp_path):
    text = ("Dec 22 10:00:01 host-3 sshd[1]: from host-4.dom1.aaa\nurl = https://host-5.dom2.aab/\n"
            "workgroup = DOM1\nrealm = DOM1.AAA\n")
    assert learn(tmp_path, {"messages.txt": text}) == ({}, {}, {}, {})


def test_names_ntpq_and_chronyc_cut():
    domains = {"corp.example.com": "sub_0.dom1.aaa", "example.com": "dom1.aaa"}
    text = ("     remote           refid      st t when poll reach   delay   offset  jitter\n"
            "*ts9.corp.exampl 192.0.2.1        2 u   33   64  377    0.210    0.012   0.020\n"
            "+0.opensuse.pool 192.0.2.2        2 u   33   64  377    0.210    0.012   0.020\n"
            " timeserver-emea .GPS.            1 u   33   64  377    0.210    0.012   0.020\n"
            "^* ts9.corp.e>                   2   6   377    32   -12us[  -15us] +/-   12ms\n"
            "^- ts9.corp.example.com          2   6   377    32   -12us[  -15us] +/-   12ms\n"
            "ts9.corp.e> x\n")
    out = DomainScrubber(domains).scrub(HostnameScrubber({"timeserver-emea01": "host-2"}).scrub(text)).split("\n")
    assert out[1].startswith("*ts9. 192") and out[2].startswith("+0.opensuse.pool ")
    assert out[3].startswith(" host-2 .GPS.") and out[4].startswith("^* ts9.> ")
    assert out[5].startswith("^- ts9.sub_0.dom1.aaa ") and out[6] == "ts9.corp.e> x"


CUT = """\
root     pts/0    pc4711.corp.exam 08:01    1.00s  0.11s  0.01s -bash
root     pts/0        pc4712.corp.exam Wed Dec 23 08:01   still logged in
tcp        0      0 host-1:ssh              pc4713.corp.examp:51514 ESTABLISHED
tcp        0      0 pc4714.corp.example:ssh 192.0.2.9:51514         ESTABLISHED
"""


def test_names_w_last_and_netstat_cut(tmp_path):
    out = scrub(tmp_path, "search corp.example.com\n" + CUT, name="resolv.conf")
    assert re.findall(r" host-\d+(\.\S*)", out) == [".", ".", ".:51514", ".:ssh"]
    out = scrub(tmp_path, CUT)
    assert "pc471" not in out and "corp" not in out


def test_two_given_hosts_with_one_short_name_stay_apart(tmp_path):
    args = Namespace(domain=None, username=None, hostname="db7.example.lab,DB7.corp.example.com,db.example.lab")
    out = scrub(tmp_path, "db7.example.lab db7.corp.example.com db.example.lab db", args=args)
    up, down, short, word = out.splitlines()[-1].split(" ")
    assert up.split(".")[0] == down.split(".")[0] == "host-1" and up != down
    assert (short, word) == ("host-2", "db")


def test_a_given_host_that_is_never_replaced_is_said(caplog):
    with caplog.at_level('WARNING'):
        hosts = learn_names([], Namespace(domain=None, username=None, hostname='localhost,db01'), {}, ScrubConfig())[3]
    assert list(hosts) == ['db01']
    assert '--hostname localhost' in caplog.text and '--keywords' in caplog.text and 'db01' not in caplog.text


def test_a_windows_domain_of_three_letters_goes_where_it_is_one(tmp_path):
    kept = "kernel: DROP IN=eth0 SRC=10.0.0.1 DST=10.0.0.2 LEN=40\nTZ rule: DST starts in March\n"
    out = scrub(tmp_path, "\tworkgroup = DST\n\tidmap config dst : backend = rid\nlogin DST\\kbauer3 and dst\\\\mroth4\n"
                "drwxr-xr-x 5 root DST\\domain-users 0 /srv\n" + kept)
    assert kept in out
    assert "workgroup = DOM1\n" in out and "idmap config dom1 : backend" in out
    assert "login DOM1\\" in out and " and dom1\\\\" in out and " root DOM1\\domain-users" in out


def test_a_given_domain_of_three_letters_goes_everywhere(tmp_path):
    args = Namespace(domain="dst", username=None, hostname=None)
    assert "DST" not in scrub(tmp_path, "login DST\\kbauer3\nthe DST server\n", args=args)


def test_a_second_run_keeps_the_pseudonym_of_a_short_domain(tmp_path):
    (tmp_path / "samba.txt").write_text("\tworkgroup = DST\n")
    mappings = {}
    for _ in range(2):
        mappings["domain"], mappings["tld_map"], mappings["user"], mappings["hostname"] = learn_names(
            [str(tmp_path / "samba.txt")], ARGS, mappings, ScrubConfig())
        assert mappings["domain"] == {"dst\\": "dom1\\"}


@pytest.mark.parametrize("line, gone", [
    ("sshd[7]: pam_access(sshd:account): access denied for user `kbauer3' from `192.0.2.7'", "kbauer3"),
    ("sshd[7]: error: PAM: User account has expired for kbauer3 from 192.0.2.7", "kbauer3"),
    ("ilorest set X=False --nologo --user kbauer3 --password Secret77x _uses_shell=True", "kbauer3"),
    ("Oracle Audit[1]: DATABASE USER:[1] '/' CLIENT USER:[7] 'kbauer3' STATUS:[1] '0'", "kbauer3"),
    ("Oracle Audit[1]: SESSIONID:[1] '7' USERHOST:[8] 'srvdb077' CLIENT ADDRESS:[0] ''", "srvdb077"),
    ("ansible-user: Invoked with name=u7 comment=Erika_Mustermann uid=3662 shell=/bin/bash", "Erika_Mustermann"),
    ("ansible-user: Invoked with name=u7 comment=Erika Mustermann uid=3662 shell=/bin/bash", "Erika Mustermann"),
    ("+ : kbauer3 : ALL", "kbauer3"), ("- : ALL EXCEPT wheel kbauer3 : ALL", "kbauer3"), ("+ : ACMENET\\r100-srv-admins root : ALL", "r100-srv-admins"),
])
def test_a_name_in_a_log_goes_in_every_file(tmp_path, line, gone):
    out = scrub(tmp_path, line + "\nlater: " + gone + " again\n", name="messages.txt")
    assert gone not in out, out


def test_ordinary_words_in_those_places_stay(tmp_path):
    text = ("+ : ALL EXCEPT root wheel : LOCAL\nx: Invoked with name=a comment=Managed by Ansible uid=1 b=2\n"
            "DATABASE USER:[1] '/' CLIENT USER:[6] 'oracle' USERHOST:[9] 'localhost' x\n")
    assert scrub(tmp_path, text, name="messages.txt").endswith(text)


AUDIT = ("type=USER_LOGIN msg=audit(1767000000.123:78): pid=9 uid=0 auid=1207 ses=3 msg='op=login id=1207 "
         "exe=\"/usr/sbin/sshd\" %s terminal=ssh res=success'")
KRB5 = "# /etc/krb5.conf\n[realms]\n STORCH.LAN = {\n  %s\n }\n"
# a host or a domain, whatever it ends in
INSIDE = [
    AUDIT % "hostname=web01.acmepart.{} addr=198.51.100.7", AUDIT % "hostname=? addr=web01.acmepart.{}",
    AUDIT % "hostname=acmepart.{} addr=?", AUDIT.replace("ssh res", "ssh, res") % "hostname=web01.acmepart.{}, addr=?,",
    "node=web01.acmepart.{} " + AUDIT % "hostname=? addr=?",
    "[domain_realm]\n .acmepart.{} = STORCH.LAN", "[domain_realm]\n\tacmepart.{}=STORCH.LAN",
    "[domain_realm]\n # ours\n\n .storch.lan = STORCH.LAN\n web01.acmepart.{} = STORCH\n[logging]",
    "[domain_realm]\n#.acmepart.{} = STORCH.LAN", "[domain_realm]\n .storch.lan = acmepart.{}", "[domain_realm]\n storch = acmepart.{}",
    KRB5 % "kdc = web01.acmepart.{}:88", KRB5 % "admin_server = web01.acmepart.{}", KRB5 % "default_domain = acmepart.{}",
    KRB5 % "master_kdc = web01.acmepart.{}", KRB5 % "kpasswd_server = web01.acmepart.{}",
    KRB5 % "kdc = tcp/web01.acmepart.{}", KRB5 % "kdc = udp/web01.acmepart.{}:88", KRB5 % "kdc = http/web01.acmepart.{}",
    KRB5 % "kdc = https://web01.acmepart.{}/KdcProxy", KRB5 % "kdc = [2001:db8::1]:88 web01.acmepart.{}  # see krb5.conf",
    KRB5 % "default_domain = node.acmepart.{}", "krb5_server = kdc1, web01.acmepart.{} ; the second is new",
    "ad_server = _srv_, web01.acmepart.{}", "krb5_server = web01.acmepart.{}", "krb5_kpasswd = web01.acmepart.{}",
    "ldap_uri = ldaps://a1.storch.lan, ldaps://web01.acmepart.{}:636", "ad_domain = acmepart.{}", "krb5_realm = acmepart.{}",
    "default_domain_suffix = acmepart.{}", "domain_resolution_order = storch.lan, acmepart.{}", "[domain/acmepart.{}]",
    "search storch.lan acmepart.{}\nnameserver 198.51.100.1", "domain acmepart.{}\nnameserver 198.51.100.1",
    "nameserver 198.51.100.1\nsearch acmepart.{} storch.lan", "# /etc/resolv.conf\n# ours\nsearch storch.lan acmepart.{}", "kernel.domainname = acmepart.{}",
    "NETCONFIG_DNS_STATIC_SEARCHLIST='storch.lan acmepart.{}'", 'option domain-search "storch.lan", "acmepart.{}";',
    "relayhost = [web01.acmepart.{}]:587", "myhostname = web01.acmepart.{}",
    "Host mail\n  HostName web01.acmepart.{}", "<VirtualHost *:80>\n  ServerName acmepart.{}:80",
]


@pytest.mark.parametrize("ending", ["prod", "test", "domain", "example"])
@pytest.mark.parametrize("line", INSIDE)
def test_where_only_a_host_or_a_domain_stands_its_ending_does_not_matter(tmp_path, line, ending):
    files = {"etc.txt": line.replace("{}", ending) + "\n", "app.log": f"db: wait for db7.acmepart.{ending} (ACMEPART.{ending.upper()})\n"}
    domains, _tlds, users, hosts = learn(tmp_path, files)
    chain = build_chain(chain_seed({}, hosts, domains, users, {}, {}, None), ScrubConfig())
    out = [FileProcessor(ScrubConfig(), chain).process_text(text, None, False) for text in files.values()]
    assert not [text for text in out if "acmepart" in text.lower()], out
    fake = domains[f"acmepart.{ending}"]
    assert fake in out[0] and fake.upper() in out[1], out


def test_ordinary_words_with_such_an_ending_stay(tmp_path):
    lines = ["run unit.test, read config.prod and file.domain", "com.acmepart.test.Main org.acmepart.Login1.domain", "up 5.3.test",
             "x: hostname=unit.test addr=file.domain", "node=config.prod type=x", "x: addr=unit.test terminal=1",
             AUDIT % "hostname=? addr=?", AUDIT % "hostname=jupiter addr=198.51.100.7", AUDIT % "hostname=0f3c9a7be21d addr=2001:db8::7",
             AUDIT % "hostname=localhost.localdomain addr=127.0.0.1", AUDIT % "hostname=registry.suse.com addr=?",
             # a line that is no row of the section ends it
             "[domain_realm]", " .suse.com = SUSE.COM", "# see config.prod, unit.test = 1 and file.domain", "Up: unit.test", "unit.test = config.prod",
             "[logging]", "  kdc = FILE:/var/log/krb5/krb5kdc.log", "  admin_server = FILE:/var/log/krb5/kadmind.log",
             "domain = args.domain", "server = self.server", "x = cfg.default_domain", "search file.domain now", "found",
             '  File "/usr/lib/python3.6/site-packages/x/y.py", line 7, in z', "    default_domain = config.domain",
             "HostName lookup of file.domain", "#relayhost = [gateway.my.domain]", "ServerName is file.domain",
             # a comment, a sentence or code behind a key that holds nothing but hosts
             'NETCONFIG_DNS_STATIC_SEARCHLIST=""  # goes to resolv.conf', "relayhost = [198.51.100.7]:587  # maps are in transport.db, see main.cf",
             "krb5_server = kdc1   # siehe krb5.conf", "ad_server = _srv_ ; sssd.conf is managed by salt", "kdc = # krb5.conf",
             "default_realm: missing in krb5.conf", "kdc = FILE:krb5kdc.log", "Domain-name is in dhcpd.conf",
             "default_domain = config.domain", "  default_domain = self.domain", "default_domain = self.krb.domain", "default_realm = cfg.realm",
             "admin_server = conf.server", "default_domain = <%= node.domain %>", "default_domain = node.domain", "kdc = %(krb.server)s",
             "default_realm = first.realm or second.realm"]
    domains, _tlds, _users, _hosts = learn(tmp_path, {"etc.txt": "\n".join(lines) + "\n"})
    assert domains == {}


def test_a_comment_behind_a_host_is_read_as_before(tmp_path):
    text = "kdc = web01.acmepart.domain  # was db7.storch.lan, see krb5.conf and config.domain\n"
    domains, _tlds, _users, _hosts = learn(tmp_path, {"etc.txt": text})
    assert set(domains) == {"acmepart.domain", "storch.lan"}


@pytest.mark.parametrize("line", ["hostname=" * 15000, "hostname=" + "a." * 60000, "node=" + "a-" * 60000, "hostname=a.b addr=" * 8000,
                                  "[domain_realm]\n" * 9000, "[domain_realm]" + "\n#" * 50000 + "\n!", "[domain_realm]\n" + "a." * 60000,
                                  "HostName " + " " * 90000, "\nHostName " + "a." * 60000 + "!", "\noptions " * 12000,
                                  ("[domain_realm]\\n .a.corp = A.CORP\\n " + "x" * 160) * 2000 + "\nno row", "[domain_realm] " * 5000 + "\n" + "x" * 100000,
                                  "kdc = a.b" * 12000, "kdc = tcp/" * 12000, "\nkdc = " + "a" * 100000])
def test_the_places_of_a_domain_take_linear_time(line):
    assert takes_linear_time(lambda text: Names([("etc.txt", text)]), line)
