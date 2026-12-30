# learn.py -- the domains, hosts and accounts the texts of a run name

import re
from bisect import bisect_right
from itertools import chain, islice

from supportutils_scrub import fastsub, listings
from supportutils_scrub.cloud_token_scrubber import accounts_in
from supportutils_scrub.domain_scrubber import (
    LABEL, _DC_RE, _PUBLIC_SUFFIXES, _VALID_TLDS, DomainScrubber, _dc_to_domain, _dotted_runs,
    _is_valid_domain, is_preserved_domain, is_windows_domain, name_start,
)
from supportutils_scrub.email_scrubber import EMAIL_RE, address, is_private
from supportutils_scrub.hostname_scrubber import (
    WELL_KNOWN_HOSTNAMES, HostnameScrubber, _logged_host, is_host_label, logged_hosts,
)
from supportutils_scrub.ip_scrubber import IPScrubber
from supportutils_scrub.ipv6_scrubber import fakes_in, macs_behind
from supportutils_scrub.mac_scrubber import macs_in
from supportutils_scrub.password_scrubber import _word_lists
from supportutils_scrub.scrubber import FAKE_RE, PSEUDONYM_RE, bare_lines, is_pseudonym
from supportutils_scrub.serial_scrubber import serial_numbers
from supportutils_scrub.sid_scrubber import FAKE_SID_RE, sids_in, systems_in
from supportutils_scrub.username_scrubber import _LOGIN_LINES, DOMAIN_RE, LOGIN_LOGS, UsernameScrubber, _logins, is_full_name

# Named by the software itself in every capture: the home pages in the unit
# files, the public time servers, the certificate authorities. Only the
# system's own resolv.conf or hosts file (or --domain) makes one of them the
# customer's. SAP or IBM may be the customer: only their public pages.
PUBLIC_DOMAINS = frozenset("""
    0pointer.de apache.org cattle.io cert-manager.io cluster.local clusterlabs.org containerd.io
    containo.us coreos.com crates.io debian.org docker.com docker.internal docker.io etcd.io facebook.com
    fedoraproject.org freedesktop.org fwupd.org github.com gitlab.com gnome.org gnu.org golang.org
    google.com google.internal googletagmanager.com helm.sh iana.org ietf.org isc.org issihosts.com
    java.net jetstack.io k8s.io kde.org kernel.org kubernetes.io launchpad.net lencr.org
    letsencrypt.org libssh.org libvirt.org linkedin.com longhorn.io lvm.lv mariadb.com
    microsoft.com mozilla.org netfilter.org nio.ch ntp.org oasis-open.org opencontainers.org
    openssh.com openssl.org postfix.org postgresql.org projectcalico.org prometheus.io python.org
    qemu.org quay.io rancher.academy rancher.com redhat.com root-servers.net rsyslog.com
    saltproject.io samba.org sourceforge.net systemd.io systemd.net tinyssh.org traefik.io twitter.com
    ubuntu.com w3.org wikipedia.org wistia.com x.org xenproject.org xkcd.com
    help.sap.com launchpad.support.sap.com me.sap.com support.sap.com www.sap.com bugreport.java.com
    dev.mysql.com docs.oracle.com www.dell.com www.hpe.com www.ibm.com www.intel.com www.vmware.com
""".split())

# example.com is a domain wherever it stands. Under a country or in a private
# net it takes a name in front (www.example.de: a README.de is a file), under
# the rest that name has to be a host's (web01.example.cloud).
_GENERIC = frozenset('com net org edu gov mil eu'.split())
_PUBLIC = frozenset("""
    ae ar asia at au be bg biz br by ca ch cl cn co cz de dk ee eg es fi fr gr hk hr hu ie il io
    it jp ke kr kz li lt lu lv ma mx ng nl nz pe ph pl pt qa ro rs ru sa se sg si sk th tr tw ua
    uk us uy ve vn za
""".split())
_PRIVATE = frozenset(
    'corp intern internal intra intranet lab lan local localdomain priv private'.split())
_COUNTRY = _PUBLIC | _PRIVATE
_OTHER = (_VALID_TLDS | frozenset("""
    ag bank bayern berlin cologne company dmz gmbh group hamburg immo koeln loc localnet network
    ruhr saarland services shop site solutions store swiss systems tirol wien xyz
""".split())) - _GENERIC - _COUNTRY - {'arpa', 'la', 'py', 'so'}
# org.freedesktop.login1, com.example.app, application/vnd.dtg.local
_REVERSED = frozenset('com net org edu gov io vnd'.split())
_FILE_ENDINGS = frozenset("""
    7z a am ashrc automount bak bashrc bz2 c cc cer cf cfg cmake cnf conf cpp crl crt cshrc csr css csv
    d db der desktop device eml err events gif gz h hosts htm html img in ini iso jar java jks js json
    key kml kshrc la lock log login m4 manifest map md mo mount msg new o old orig out p12 p7b pub
    path pc pdf pem pfx php pid pl pm png po profile ps1 py pyc rb repo rpm rpmnew rpmorig rpmsave
    rules scope service sh shrc slice snap so sock socket spec sql sqlite stat svg swap swp sys tar
    target tgz timer tmp toml txt txz values war xml xsd xsl xz yaml yml zip zone zshrc zst
""".split())
# without those that are a TLD as well, but example.com.zone is a zone file
FILE_ENDINGS = _FILE_ENDINGS - _OTHER - _COUNTRY | {'zone'}
# /etc/issue.net, README.org, a copy called passwd.org, help.de.txt
_FILE_NAMES = frozenset("""
    after auto boot ca changelog common-account common-auth common-password common-session copying crontab
    eula exports faq fstab group halt help hosts index install issue jail license makefile manual messages news
    notes passwd po profile rc readme services session shadow snmpd strings sudoers system systemd todo
""".split())
# what supportconfig has called its files and folders, 2014 to 2026
_STANDARD_NAMES = frozenset("""
    basic-environment basic-health-check basic-health-report boot bpf chkconfig cimom crash cron
    dbus dhcp dns docker drbd email env etc evms fs-autofs fs-btrfs fs-diskio fs-files
    fs-files-additional fs-gfs2 fs-iscsi fs-smartmon fs-softraid ha haproxy hardware ib
    kernel-livepatch kvm ldap livepatch lvm lxc memory messages messages_config
    messages_localwarn modules mpio network nfs ntp nvme ocfs2 open-files pam plymouth podman
    plugin-rmt plugin-salt plugin-susemanager ppc64 print proc psp rpm rpm-verify samba sar security-apparmor security-audit
    security-selinux shell_history slert slp smt ssh sssd summary supportconfig sysconfig sysfs
    systemd systemd-status transactional-update tuned udev updates updates-daemon web x xen
    y2log
""".split())

_NAME = LABEL + r'(?:\.' + LABEL + r')+'
# not up to an underscore: kernel.io_uring_disabled
_NAME_RE = re.compile(r'(?<![\w-])' + _NAME + r'(?![\w-])')
# shop.example.com-access_log, www.example.de_ssl.conf, but not help.de-DE, s3.eu-west-1 nor sock.local_address
_TAIL_RE = re.compile(r'(?i)(\.(?:' + '|'.join(sorted(_GENERIC | _COUNTRY)) + r'))'
                      r'(?:-(?=\d|[a-z]{3})(?!(?:gov-)?(?:central|north|south|east|west)\w*-\d)'
                      r'|_(?=\d|(?:access|error)[_.]|(?:ssl|cert|chain|key)(?![a-z])))')
# --host=x86_64-suse-linux
_CPU = r'(?:x86_64|i\d86|aarch64|arm\w*|s390x?|p(?:ower)?pc\w*|riscv64)'
_HOST = r'([A-Za-z0-9][\w.-]*)'
_WORD = r'([A-Za-z0-9](?:[\w-]*[A-Za-z0-9])?)'


def _compiled(*rxs):
    return tuple(map(re.compile, rxs))


# Where only a host can stand, in any file. Names.place() learns a name with a
# digit, a dash or a dot; one that may be an ordinary word (jupiter) is left
# to --verify, because what is learned is replaced in every file.
_PLACES = _compiled(
    r'://(?<!file://)(?<!unix://)(?<!npipe://)(?<!extension://)(?<!salt://)(?<!\bext://)(?:[^\s/@"\'<>]{1,200}@)?' + _HOST + r'(?![\w%.{$<-])',
    r'(?:<\w[^<>]{0,400}?\s|\baction\((?:[^()]{0,999}?\s)?)[Tt]arget="' + _HOST + r'"',    # but AppArmor's is a program
    r'/profile/[A-Z][A-Z0-9]{2}_[A-Z]{1,7}\d\d_([A-Za-z0-9][\w-]*)',        # of an SAP instance
    r'/HDB\d\d/' + _HOST + r'/(?:trace|sec|lock)\b',
    r'(?<![A-Za-z])/H/' + _HOST,                                            # an SAP router string
    r'\bcurlftpfs(?:\\?#|[ \t](?=\S{1,200}@))(?:[^\s/@"\'<>]{1,200}@)?' + _HOST,
    r'(?:LPAR|VM\d\d|Partition) Name *: +' + _HOST,                         # IBM Power and Z
    r'\bHscHostName=' + _HOST,                                              # the console of an IBM Power server
    r'<(?:hostname|(?:nis|ldap|ntp|smb|nfs)_server|remote_syslog|kdc)>' + _HOST + r'</',
    r'(?i)(?:(?<![a-z.])|(?<=\b(?:pg|as|ms|gw)))(?:host(?:[._]?name)?|node(?<!_node))'
    r'(?:=["\']?|\\{0,3}["\']?[ \t]*(?::|=>)[ \t]*\\{0,3}["\'])(?!0x[\da-f]{4}|' + _CPU + r'-)' + _WORD + r'(?![\w.%(/\[-])',
    r'"(?:host|node)\\{0,3}": ?\{\s*(?:[^{}]{0,200}?,\s*)?\\{0,3}"(?:host)?name\\{0,3}": ?\\{0,3}"' + _WORD + r'\\{0,3}"',
    r'\bhost(?:_?name)?(?:=\w{1,60}@entry)? ?= ?0x[\da-f]{4,16} "' + _HOST + r'"',                  # gdb
    r'(?m)\b(?:on host|hostname is) ' + _HOST + r'(?=[,:;)]| \(wp \d| / |[ \t]*$)', r"\bpartner '" + _HOST + r":[\w-]+'",
    r'\(host ' + _HOST + ', service ', r'DISPLAY=' + _WORD + r':\d',
    r'\b(?:[Hh]ost(?: ?name)?|[Ss]erver) (?:(?:to|at|on) )?["\'<\[]{1,2}' + _HOST + r'(?::\d{2,5})?["\'>\]]',
    r'\borg\.linux-iscsi\.' + _WORD + r'\.',                                 # targetcli makes the name of a target from it
    r'/\.hdb/' + _HOST + r'/', r'\bDNS:' + _WORD + r'(?![\w.-])', r'\bset-hostname ' + _WORD + r'(?![\w./-])',
    # of databases and SAP
    r"\bUSERHOST:\[\d+\] '" + _HOST + "'",
    r'(?:\(HOST ?= ?|creation_host = ")' + _WORD + r'(?=[) "])', r'(?:\'@\'|`@`)' + _HOST + r'[\'`]', r'\] @ ' + _WORD + r' \[',
    r'\bjdbc:oracle:thin:[^\s@]{0,99}@//' + _HOST, r'\b[Ss](?:ERVERNODE|erver[Nn]ode)=' + _HOST + r':\d',
    r'\b(?:Server|Data Source)=(?:tcp:)?' + _HOST + r'(?=(?:\\{1,2}[\w$]{1,16})?(?:,\d+)?;)', r'\bmachine ' + _HOST + r'(?=\s+login\s)',
    r'(?:hdbuserstore on|HostError from) ' + _HOST + r':\d', r'\bdb server : \[' + _HOST + r'\]',
    r'(?<![\w.-])([\w.-]+) -> \[[\w-]+\] ([\w.-]+)',                                              # wbinfo --dc-info
    r'(?m)^' + _HOST + r' - \S+ \[[^]\n]{1,40}\] "',                                     # a web server's log
    r'/samba/(?:old/)?log\.(?!(?:smbd|nmbd|winbindd|wb|samba|smb|nmb|ctdb|rpcd|smbclient)\b)' + _WORD,
    # the prompt of a console, but not "SSH login: disabled"
    r'(?m)^' + _HOST + r' login: (?=[ \t]*$|\[[ \d]+\.\d|root\b|(?<=\d login: )\S+[ \t]*$)',
)
# The same, but a plain word there says nothing: //fs01/share, a section of
# sssd.conf and its name in sssd's log, a certificate, a realm of krb5.conf.
_NAMES = _compiled(
    r'//(?<![\w.:/\\]//)' + _HOST + r'/(?=\w)',
    r'\[domain/' + _HOST + r'\]', r'\bbe\[' + _HOST + r'\]',
    r'\b(?:CN ?= ?|DNS:)(?:\*\.)?(' + _NAME + r')(?![\w@-])',
    r'(?m)^[ \t]*([A-Z0-9-]+(?:\.[A-Z0-9-]+)+) = [{.]',
    r'\bzone\s+["\']?(?:_[\w-]+\.)?(' + _NAME + r')\.?["\']?(?:\s+(?i:in))?\s*\{',
    r'@(?<=[\w$*]@)([A-Z0-9-]+(?:\.[A-Z0-9-]+)+)(?![\w.-])',
    r'"DnsSearch": \[\s{0,99}"(' + _NAME + r')"', r'\b(?:domain_(?:name|search)|fqdn_fqdn|nis_domain) => \'(' + _NAME + r')\'',
    r'\n[ \t]*(?:HostName|ServerName)[ \t]+(' + _NAME + r')(?::\d+)?[ \t]*(?=\n)',                      # ssh_config, Apache
    # of an audit record
    r'\bhostname=(?:(' + _NAME + r')|[^\s,]{1,300}),? addr=(?:(' + _NAME + r')|[^\s,]{1,300}),? terminal=',
    r'\bnode=(' + _NAME + r') type=\w{1,40} msg=audit\(',
)
# What a daemon writes about other machines.
_LOG_PLACES = _compiled(
    r'\brhost=' + _HOST,
    r' from ' + _HOST + r'(?= port \d| not allowed because| on disk\b| is not (?:authori|allowed))',
    r'\b(?:logged in from|[Cc]omputer name:|hostname from dhcp:) ' + _HOST,
    r'\b(?:[Ss]erver|[Pp]roxy|[Bb]roker|[Nn]ode|[Hh]ost) ' + _HOST + r':\d{2,5}\b',
    r'\]@\[' + _HOST + r'\]', r'\[' + _HOST + r'\] Peer Connection ', r'\bconnect to [\d.]+:\d+ \(' + _HOST + r'\)',
    r'(?<![\w/.}*-])/net/' + _HOST,
    r'(?m)\b(?:[Cc]onnect(?:ion)?|request|notification|accepted|failure for \S+) from ' + _HOST
    + r'(?=:\d|\[|[ \t]*\(|[ \t]*$| for /)',
    r'\b[Cc]onnect(?:ion|ed|ing)? to (?:(?:host|MASTER) )?' + _HOST
    + r'(?=:\d|\[\d| \(\d|,? (?:at |TCP |UDP )?port \d| \d+ port \[| closed(?: by remote host|\.(?!\S))|\.\nEscape character| \[[\d.]+\] port \d'
    r'| failed \(Error NT_|: (?:Connection (?:refused|timed out)|No route to host|Network is unreachable))',
    r'\bConnection (?:reset|closed) by ' + _HOST + r' port \d', r'\b[Aa]uthenticat(?:ing|ed) to ' + _HOST + r'(?=:\d| \()',
    r'\bApplying options for ' + _HOST + r'(?!\S)', r'\b[Pp]ublic key:? "?[\w.\\-]{1,64}@' + _HOST,
    r'\bLast (?:failed )?login: [A-Z][a-z]{2} [^\n]{10,40}? from ' + _HOST,
    r'\b(?:run the following commands|may not run sudo|Matching Defaults entries for \S{1,99}'
    r'|is not allowed to (?:execute|run) [^\n]{1,999}? as \S{1,99}) on ' + _HOST + r'(?<!\.)',    # sudo
    r'\bName \(' + _HOST + r':[\w.\\@-]+\): ',                                                  # ftp
    r'\bto (?:SMTP host:|the host|host:|host, port:) ' + _HOST + r'(?=, (?:port:? )?\d|; nested )',
    r'(?m)\b(?:[Cc]onnect(?:ion)? to|[Rr]esolve) (?:host|server) ' + _HOST + r'(?=[:,]|[ \t]*$)',
    r'\bfor server nfs@' + _HOST,
    r'\bserver ' + _HOST + r' (?=not (?:responding|in)\b|OK\b)',
    r'(?m)\b[Rr]esolv(?:e|ing) (?:(?:host(?: ?(?:name|address))?|address(?: of| for)?)[: ]+["\'\u2018]?|A{1,4} record of \'|["\'`])'
    + _HOST + r'(?=["\'\u2019:,]|[ \t]*$)',
    r'\b[Ll]ookup (?:(?:or connection check )?of )?["\']?' + _HOST + r'(?=["\']? (?:on \S+:\d|failed\b)|: no such host)',
    r'(?:UnknownHostException: |ENOTFOUND |[Uu]nknown (?:MySQL server )?host )["\']?' + _HOST,
    r'(?<![\w./-])(?!getaddrinfo\b)' + _HOST + r'(?:/\w+| \d+)?: (?:Name or service not known|Temporary failure in name resolution'
    r'|No address associated with|[Uu]nknown host\b)',
    r"\bserver can't find " + _HOST + ': ', r'(?<![\w.-])' + _HOST + r' could not be resolved \(\d+: ',
    r'\blookup failure for: ' + _HOST, r'\bhostname ' + _HOST + r' (?:does not resolve to|verification failed)',
    r'\bHost ' + _HOST + r' (?:is not allowed to|not found: \d)', r'\bUnable to notify ' + _HOST + ', giving up',
    r'\bgetaddrinfo for ' + _HOST + r'(?: \[| failed)', r'\bmaps to ' + _HOST + ', but this ',
    r'\bin upstream "' + _HOST, r"\w@" + _HOST + r"(?:: Permission denied \(|'s password:)",
    r"\b(?:Permanently added '\[?|of host '\[?|[Hh]ost key for \[?(?=\S{1,300} has changed))" + _HOST,
    r'\bCommunicationException: ' + _HOST + r':\d', r' on ' + _HOST + r' with PID \d+ \(',
    r'"(?:hostAndPort|syncSource|primary|target|me)": ?"' + _HOST + r':\d{4,5}"',                  # MongoDB
    r'(?:\bMember|\[Galera\]|\bState transfer (?:to|from)) \d+\.\d+ \(' + _HOST + r'\)',
    r'(?<![\w.-])' + _HOST + r':\d+ \(id: -?\d+ rack: ',                                           # Kafka, Hadoop
    r'\bCall From ' + _HOST + r'/(?:\d+\.){3}\d+ to ' + _HOST + r':\d', r'\bhost (?:is: "|= (?=[\w.-]+/\d))' + _HOST,
    r'\bworkstation \[' + _HOST + r'\]',
    r'(?::[0-9A-Fa-f]{2}){5} \(' + _HOST + r'\) via ', r'(?m)\bDHCPACK\([^\s()]+\) \S+ \S+ ' + _HOST + r'[ \t]*$',
    r' ' + _HOST + r' \((?:ipv[46]:|[\d.]{7,15}\) connect to )', r'\bhelo=<' + _HOST + r'>', r'\bname=' + _HOST + r' type=[A-Z]+: ',
    r'\(' + _HOST + r'\): query\b', r'\b(?:[Ss]ource|replaced with) [\da-fA-F.:]{7,39} \(' + _HOST + r'\)',
    r'(?<=[\s"\'=(])\\\\' + _HOST + r'(?=\\\w| (?:[Ss]end|has|[Ee]rror|[Ss]erver)\b)',
    r'\bLOGIN[^\n]{1,80}? FROM ' + _HOST, r'\(from client ' + _HOST + r' ',
    r'\bServer [\w.-]+/' + _HOST + r' is (?:going )?(?:UP|DOWN)\b',
    r"\bDomain id=\d+ name='" + _HOST, r'\bqemu-\d+-' + _WORD,
    # of pacemaker
    r'(?:\bN|luster n)ode ' + _HOST + r'(?= (?:state is|is (?:unclean|now|online|offline|pending|lost)|was|will be|for fencing|left)\b)',
    r'(?m)\b(?:operation(?: for)?|action \d+: \w+|recorded for \w+ of) \S+ (?:locally )?on ' + _HOST + r'(?=:| at |[ \t]*$)',
    r'\b(?:pacemaker-schedulerd|pengine)\b[^\n]{0,99} \* [A-Z]\S* +\S+ +\( +(?:\w+ -> \w+ (?=\w))?' + _HOST
    + r'(?: -> (?:\w+ )?' + _HOST + r')? \)',
    r'\bFence \(\w+\) ' + _HOST, r"\bOperation '\w+' targeting " + _HOST + r' (?:by|on) ' + _HOST,
    r'\bSetting [\w-]+\[' + _HOST + r'\]',
    r'\bserver: ' + _HOST + r', request:',
    r'\bhaproxy\[\d+\]: [^\n]{0,300}? [\w.~-]+/' + _HOST + r' (?:-?\d+/){2}',
    r'\bcrm\([\w.-]+/' + _HOST + r'\)',
    r'(?:kernel: (?:\[[ \d.]+\] ?)?|\] )drbd [\w.-]+(?:/\d+ drbd\d+)? (?:[\w-]+:)?' + _HOST + ': ',
    # of zabbix, Ruby, wget, tcpdump and squid
    r'\b(?:from|to) \[\[?' + _HOST + r'\]?:\d{4,5}\]', r'\bconnect\(2\) for "' + _HOST + '" port ',
    r'\bResolving ' + _HOST + r'(?: \([^)\s]{1,253}\))?\.\.\. (?:failed: [NTU]|[\d.:a-f]{4})',
    r'\bConnecting to ' + _HOST + r'(?: \([^)\s]{1,253}\))?\|',
    r'(?:\bIP6? |, length \d+: )(?:' + _HOST + r'|\S+)\.[\w-]+ > (?:' + _HOST + r'|\S+)\.[\w-]+: ',
    r'\n[ \t]+(?:' + _HOST + r'|\S+)\.[\w-]+ > (?:' + _HOST + r'|\S+)\.[\w-]+: (?:Flags \[|UDP, |\[(?:bad )?udp )',
    r'(?:\bIP6? |, length \d+: |\n[ \t]+)(?:' + _HOST + r'|\S+) > (?:' + _HOST + r'|\S+): (?:ICMP|VRRPv|ESP\(|AH\(|GREv|igmp |OSPFv|PIMv)',
    r'\bwho-has ' + _HOST + r'(?: \([\w:]+\))? tell ' + _HOST + ',', r'\bReply ' + _HOST + ' is-at ',
    r'\bDetected (?:DEAD|REVIVED) \w+: ' + _HOST, r'\bTCP connection to ' + _HOST + r'/\d+ failed',
    # what ping, fping, traceroute, mtr, arp, host, nslookup, dig, nmap, showmount, chronyc and ntpdate print
    r'\bPING ' + _HOST + r' ?\(', r'\b(?:bytes f|F)rom ' + _HOST + r'(?: \([\da-fA-F.:]+\))?:? icmp_seq', r'(?<=--- )' + _HOST + ' ping statistics',
    r'\btrace(?:route|path)6? to ' + _HOST + r' \(',
    r'(?m)^[ \d]\d +(?:\* +){0,2}' + _HOST + r' \([\da-fA-F.:]+\) +\d+\.\d+ ms\b', r'\|-- ' + _HOST + r' +\d+\.\d+%',
    r'(?m)^[ \d]\d\??: +' + _HOST + r' +\d+\.\d*[0-9]ms\b',
    r'(?m)^' + _HOST + r'(?: is (?:alive|unreachable)[ \t]*$| +: \[\d+\], \d+ bytes| \([\d.]+\) at <incomplete>| +\(incomplete\) )',
    r'(?<![\w.-])' + _HOST + r' (?:has (?:IPv6 )?address [\da-f]|mail is handled by \d)',
    r'(?:\bdomain name pointer |\.arpa\tname = )' + _HOST + r'(?<!\.)', r';; SERVER: \S+#\d+\(' + _HOST + r'\)',
    r'\b(?:Name|Server):[ \t]+' + _HOST + r'(?=\nAddress(?:es)?:[ \t])', r'\b(?:scan report|Export list) for ' + _HOST,
    r'\bReference ID +: [\dA-F.:]+ \((?![A-Z\d]{1,4}\))' + _HOST + r'\)', r'\bserver ' + _HOST + r', stratum \d',
    # mail servers and crm_mon
    r'\bReceived: from ' + _HOST, r'\((?:HELO|EHLO|helo=) ?' + _HOST + r'\)', r'(?m)^220[ -]' + _HOST + r' (?:E?SMTP|LMTP)\b',
    r'\bby ' + _HOST + r' \((?:Postfix|Exim|Sendmail|Cyrus|Dovecot|\d+\.\d+\.\d+/)',
    r'\bCurrent DC: ' + _HOST + r' \(', r'\bNode ' + _HOST + r': (?:online|offline|OFFLINE|standby|pending|maintenance|UNCLEAN)\b',
    r'\((?:ocf|stonith|systemd|service|lsb):[\w./:-]+\):[ \t]+(?:FAILED )?(?:\w+ing|\w+ed|Master|Slave|FAILED) ' + _HOST, r'\bis running on: ' + _HOST,
    # the domains
    r'(?i:\b(?:realm|forest|domain(?: name)?):? )["\'<\[]?(' + _NAME + r')(?![\w-])',
)
# On a command line, in a file or behind COMMAND= or cmd= in a log. An option
# with its argument, if it has one: -i id_rsa, -p 22, -o Port=22
_OPTION = (r'(?:--?|\+)\w[\w-]*(?:=\S*)?(?:(?<= -[iIlFoJWOQbcmeE])[ \t]+[^\s-]\S*'
           r'|(?<! -[iIlFoJWOQbcmeE])[ \t]+(?:[\d~/.]\S*|[^\W\d]\w*=\S*|(?:do|dont|want|connect)\b))?')
# The programs that take a host, and what may stand in front of it: options, the type of a DNS record
_TO = (r'(?:ssh(?:-copy-id|-keyscan)?|ping6?|arping|fping6?|telnet|nslookup|traceroute6?|tracepath6?|mtr|nmap|ncat|showmount'
       r'|rpcinfo|ntpdate|sntp)')
_ARGUMENT = (r' [ \t]*(?:' + _OPTION + r'[ \t]+){0,9}(?:(?i:a|aaaa|any|cname|mx|ns|ptr|soa|srv|txt)[ \t]+)?(?:[\w.\\+-]*@)?(?!\d>)'
             + _HOST + r'(?![^\s"\'`>|;&)])')
_ARGS = r' (?:[^\n|;&]{0,200} )?'
_COMMANDS = _compiled(
    # behind its path, an operator, a prompt or the times of ps, or with an option: "ssh access" is none
    r'(?:(?:(?<=bin/)|(?<=[;&|>$] )|(?<=[;&|])|(?<=\]# )|(?<=cmd=)|(?<=AND=)|(?<=CMD \()|(?<=\$\()|(?<=-c )|(?<=-c ["\'])'
    r'|(?<=; do )|(?<=; then )|(?<=\d:\d\d )|(?<=sudo )|(?<=exec )|(?<=Command ))' + _TO + r'|(?<![\w.-])(?:' + _TO + r'|nc|dig)(?= [-+@]))' + _ARGUMENT,
    r'(?:(?<=bin/)|(?<=cmd=)|(?<=CMD \())(?:host|dig|nc|rsh)' + _ARGUMENT,
    r'\b(?:mysql\w*|mariadb[\w-]{0,60}|psql|pg_\w+|redis-cli|ldap\w+|\w{0,60}_ldap_\w+|check[\w.-]{0,60}|hdbsql|ipmitool|mosquitto_\w+)'
    r'(?:[ \t][^\n|;&]{0,200})? -[hH][ \t]?' + _WORD + r'(?![\w./(-])',
    r' --?(?:(?:[\w-]{1,20}-)?(?:host(?:name)?|server)|[a-z]{1,20}[Hh]ost(?:[Nn]ame)?)[= \t](?!' + _CPU + r'-)' + _WORD
    + r'(?![\w./(-]|  )',
    r'\b(?:fence_\w+' + _ARGS + '-a|hdbsql' + _ARGS + '-n|smbclient' + _ARGS + r'-L|zabbix_\w+' + _ARGS + '-[zs]|sqlcmd' + _ARGS
    + r'-S)[ \t]?(?:tcp:|//)?' + _HOST,
    r'\brsync' + _ARGS + r'(?:[\w.-]+@)?' + _HOST + r'::\w', r'\b(?:curl|wget|nc)' + _ARGS + _HOST + r':\d{2,5}(?![\w.:])',
    r'\bsnmp\w+ (?:-\w(?:[^\s-]\S*|[ \t]+[^\s-]\S*)[ \t]+){1,9}' + _HOST + r'(?=[ :])',
    r'\b(?:crm|pcs) (?:-\S+ ){0,9}(?:node|cluster) (?:(?:un)?standby|online|maintenance|ready|fence|delete|clearstate) ' + _HOST,
    r' -[LR][ \t]?(?:[\w.*]+:)?\d+:' + _HOST + r':\d', r' -se(?:=|rvername[= ])' + _WORD + r'(?![\w./(-])',
    r' -connect[= ]' + _HOST + r':\d',
    r' -D[\w.]*(?:[Hh]ost|[Nn]ode|[Ss]erver)(?:[Nn]ame)?=' + _WORD + r'(?![\w./(-])',
    r'@(?<=[\w:]@)' + _WORD + r'(?::[/~]|:\d{2,5}\b|\|)',
    r'(?:ssh|scp|sftp|rsync) [^\n]{0,200}\w@' + _WORD + r'(?![\w.-])',
)
_COMMAND_RE = re.compile(r'\b(?:COMMAND=|cmd=|CMD \()[^\n]+')
# In configuration files, and in what a command prints.
_SETTINGS = _compiled(
    r'(?im)(?:(?:host(?:_?name)?|(?<!connection\.)(?!master=[\w.-]{1,36}\nslave-type=)masters?|kdc|node\.name)["\']?[ \t]*[=:]'
    r'|(?:(?<!set[_-])(?<!collation[_-])server(?:_?name)?'
    r'|certname|node_name|(?<!no[_ ])proxy|hostname_option|dhclient6?_client_id)["\']?[ \t]*=)'
    r'[ \t]*["\']?(?!' + _CPU + r'-)' + _WORD + r'(?::\d{2,5})?["\']?[;,]?[ \t]*$',
    r'\bHostname: ' + _WORD + r'[ \t]+Domain:', r'\bTotal Memory: [^\n]{1,60}\n[ \t]*Name: ' + _WORD,         # YaST, docker
    r': Linux ' + _HOST + r' \d+\.\d+\.\d\S* #\d',
    r'<[Hh]ost [^>\n]{0,99}?\bname=["\']' + _WORD + r'["\']', r'\bproxyName="' + _WORD + '"',             # libvirt, Tomcat
    r'\b(?:(?:tcp|udp)6?|network|syslog)\("' + _WORD + r'"(?=\s+\w+\(|\);? ?\})', r':omrelp:' + _WORD, r'\binet6?:' + _WORD + r':\w',
    r'(?<=[{;] )server ' + _WORD + r'(?=(?::\d+)?(?:;| (?:backup|down|weight=|max_fails=)))',                # nginx
    r'\bip=(?:[\d.]*:){4}' + _WORD + r':', r'\bnfsroot=' + _WORD + r':/',
    r'(?:(?<=[, \t])mounthost|:rm)=' + _WORD + r'(?=[,:\s])',
    r'(?<=[, \t])(?:backup-?volfile-servers?|mon_addr)=' + _HOST + (r'(?:(?::\d+)?[:/]' + _HOST + ')?') * 4,
    r'\|[ \t]+' + _WORD + r'\|\d{3}, patch \d', r'\bInst Info : \w+ - \w+ - ' + _WORD + ' - ',              # lssap, saphostctrl
    r'(?<![\w./-])(?:host/' + _HOST + r'/\w+=|service/' + _HOST + r'/3\d{4}/|mapping/' + _HOST + r'=[\w-]+/' + _HOST + ')',
    r'\bSAP\w{0,30}HOST\w{0,30}, string, ' + _WORD,                                       # HANA's scripts, sapcontrol
    r'\bsmb://[^/\s"\']+/' + _WORD + r'/',
    r'(?:client-hostname|host-name|server-name)[ \t]+"([^"\n]+)"', r'(?m)\b(?:smtps?|relay|lmtp):\[?' + _WORD + r'(?=\]|:\d|[ \t]*$)',
    r"<domain type='[^>\n]{1,200}>\s{0,20}<name>([^<\n]+)</name>", r'<(?:address|host|server)>' + _WORD + r'</',
    r'(?:pts/\d+|ssh:notty)[ \t]+(?:(?:\d{4}-\d\d-\d\d|[A-Z][a-z]{2} [ \d]\d) \d\d:\d\d \(' + _HOST + r'\)'      # who, w, last
    r'|' + _HOST + r'[ \t]+(?:(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)[ \d]|\d\d:\d\d |\d\d[A-Z][a-z]{2}\d\d ))',
    r'(?m)^' + _HOST + r'(?:[ \t]+ether[ \t]+(?:[\da-fA-F]{2}:){5}| \([\d.]+\) at [\da-fA-F:]{17} \[ether\])',     # arp
    r'\bTCP (?:' + _HOST + r':[\w-]+->)?' + _HOST + r':[\w-]+ \([A-Z]',                                         # lsof
    r'\bname=' + _WORD + r':\d+ UUID=',
)
# more names that are no plain word. Each in one way only: a line that does not
# match in the end is tried in all of them
_MORE = r'(?:[ \t]+[^\s\d.*?]*[\d.*?]\S*){0,99}'
# The same at the start of a line, as '\n': `re` jumps to it, where it tries ^
# at every character, and these hold nothing rare that could say where to look.
# No row starts with a blank: giving one back would only try them all again.
_ROWS = _compiled('\\n(?:[ \t]*(?![ \t])(?:' + '|'.join((
    r'(?:HOST|[Hh]ost(?:Name)?)' + _MORE + r'[ \t]+' + _WORD + '(?=' + _MORE + r'[ \t]*\n)',
    r'server[ \t]+' + _HOST + r'[ \t]+' + _HOST + r':\d+\b',                                # haproxy
    r'(?:server|peer|pool)[ \t]+(?![ \t]|[\w \t]+ = )' + _HOST + r'(?:[ \t]*(?=[\n;])|[ \t]+(?:\S{1,200}:\d+|i?burst|prefer|trust|(?:auto_)?offline|nts'
    r'|xleave|noselect|require|copy|ipv[46]|autokey|preempt|true|backup|down|(?:(?:min|max)(?:poll|delay\w*|samples|sources|stratum)'
    r'|(?:nts)?port|version|key|mode|ttl|offset|asymmetry|filter|polltarget|presend|extfield|certset|weight|max_\w+|fail_timeout)'
    r'[ \t=]+[\w.+-]*\d)\b)',                                                               # chrony, ntpd, nginx
    r'(?:kdc|admin_server|kpasswd_server|relayhost|netbios (?:name|aliases)|ProxyJump|ServerName'
    r'|trap2?sink|informsink|router_id|visible_hostname|sysname|BrowsePoll|Require (?:not )?host|Match Host'
    r'|verify-x509-name|ypserver|cache_peer|(?:replica|slave)of|HOMEHOST|CLIENT_NAME|smtp_server)'
    r'(?:[ \t]*=[ \t]*|[ \t]+(?![ \t]|[\w \t]+ = ))["\[]?(?:[\w.-]+@)?' + _WORD + r'(?=[]":, \t\n])',      # not Samba's kdc enable fast = Yes
    r'(?:Allow|Deny|(?i:tcpserveraddress|nodename))[ \t]+' + _WORD + r'[ \t]*(?=\n)',       # cupsd, dsm.sys
    r'domain[ \t]+\S+[ \t]+server[ \t]+' + _WORD,                                           # yp.conf
    r'log[ \t]+' + _WORD + r'(?::\d+)?[ \t]+(?:len[ \t]+\d+[ \t]+)?local\d',                # haproxy
    r'(?:server\.\d+[ \t]*=[ \t]*|(?:Local|Remote)Forward[ \t]+\S+[ \t]+)' + _WORD + r':\d',  # ZooKeeper, ssh
    r'r[ow]community6?[ \t]+\S+[ \t]+(?!default\b)' + _WORD + r'(?=[ \t\n])',               # snmpd
    r'remote[ \t]+' + _WORD + r'(?:[ \t]+\d{2,5})?(?:[ \t]+(?:udp|tcp)\S*)?[ \t]*(?=\n)',   # openvpn
    r'(?:host|on)[ \t]+' + _HOST + r'[ \t]*[{;]',                                           # dhcpd, drbd, csync2
    r'(?:(?:tcp|udp)6?|(?:(?:tcp|udp)[ \t]+)?(?:ESTAB|LISTEN|UNCONN|CLOSING|LAST-ACK|SYN-\w+|\w+-WAIT(?:-\d)?))'
    r'[ \t]+\d+[ \t]+\d+[ \t]+(?:(?!localhost)' + _HOST + r':[\w*-]+|\S+)[ \t]+'
    r'(?:(?!localhost)' + _HOST + r':[\w*-]+(?=[ \t\n]))?', r'default[ \t]+' + _HOST + r'[ \t]+0\.0\.0\.0[ \t]+U',      # netstat, route
    r'(?<=[ \t])' + _WORD + r' role:[A-Z]', r'\* [\w:.-]+_\d+ on ' + _HOST + r' [\'"]',     # drbdadm, crm_mon
    # typed at a prompt, in a crontab or a history
    r'(?:(?:(?:[\d*/,-]+[ \t]+){3}(?:[\w*/,-]+[ \t]+){2}|@[a-z]+[ \t]+)(?:[\w-]+[ \t]+)?|\d+[ \t]+|[\w.@-]+:[~/]\S* # )?'
    + _TO + _ARGUMENT,
)) + ')|' + '|'.join((
    r'v[234] [0-9a-fA-F]{8,32} +[0-9a-f]+ +\d+ ' + _HOST + r'(?=\n)',                # /proc/net/nfsfs/servers
    r'\|[^|\n]*\|[ \t]*' + _WORD + r'[ \t]*\|[ \t]*\d{4}-\d\d-\d\d[ T]',             # rmt-cli
    r'[\^=][*+?x~ -][ \t]+' + _WORD + r'(?:[ \t]+\d+){3}[ \t]',                      # chronyc sources
    r'[ *+#ox.-]' + _WORD + r'[ \t]+\S+[ \t]+\d+[ \t]+[ulmb-][ \t]+\d',              # ntpq -p
    r' (?:\d+|-) +' + _HOST + r' +(?:running|idle|paused|shut off|in shutdown|crashed|pmsuspended)(?=\n)',
    r'"' + _WORD + r'(?:#[0-9A-Fa-f]{2})?"[ \t]+(?:[0-9a-f]{8} "(?:' + _WORD + r'")?|\d{9,} )',   # Samba's browse.dat, wins.dat
)) + ')')
# Several of them, with or without a port. The ones that hold a dot are found elsewhere.
_LISTS = _compiled(
    r'\b(?:ServerAlias|Allow from|Deny from)([ \t][^\n]+)', r'\bserver_name([ \t][^\n;=]{1,999});',
    r'(?i)(?:no[_ ]proxy|allowed_hosts|serveractive|bootstrap[._-]servers|zookeeper[._]connect'
    r'|hosts[_ ](?:allow|deny)|mon[_ ](?:host|initial[_ ]members)'
    r'|(?:(?<=static)|(?<=\bad)|(?<=ldap)|(?<=krb5)|(?<=ipa)|(?<=backup))_servers?)["\']?[ \t]*[=:][ \t]*["\']?([^\n"\';]+)',
    r'\bgcomm://([^\n"\']+)', r'\bpreferred server list: "([^\n"]+)', r'\n[Ss]erver[ \t]*=([^\n,]*,[^\n]+)',
    r'\b(?:netbios aliases|password server|mydestination|(?:smtp_)?fallback_relay|Host_Alias[ \t]+\w+)[ \t]*=([^\n]+)',
    r'\n(?:Fallback)?NTP=([^\n]+)',
    r'(?:"ExtraHosts":|"insecure-registries":|\bregistries =) ?\[([^][]{1,9999})\]', r'\bInsecure Registries:((?:\n {2,}\S+(?=\n))+)',
    r'\[\w*hostname_resolution\]((?:\n[^\[#\n][^\n]*)+)', r'\nHA(?:Active|Primary)?Nodes?:([^\n]+)',              # HANA, sapcontrol
    r'\b(?:seed_|unicast\.)hosts:[ \t]*(\[[^][\n]+\]|(?:\n[ \t]*- \S+(?=\n))+)',                # Elasticsearch
    r'\n[ \t]*(?:host_name|parents)[ \t]+([\w.,-]+)[ \t]*(?=\n)',                               # Nagios
    r'(?<=ed) Keys:((?:\n[\w.-]+(?=\n))+)',      # salt-key -L
    r'\n[+-] ?:[^:\n]+:([^\n]+)', r'\n(?:Match )?Host((?:[ \t]+[\w.*?!-]+)+)[ \t]*\n[ \t]+[A-Z][A-Za-z]+[ \t]',  # access.conf, ssh_config
    r'(?:(?:(?<=BROK)|(?<=SERV)|(?<=MEMB)|(?<=PE))ERS=|HOSTS=|NODES=|POINTS=)["\']?([^\n"\';]+)',
)
# The same in any file: mongodb://a:27017,b:27017/, jdbc:sap://a:30015;b:30015/
_LOG_LISTS = _compiled(
    r'://(?:[^\s/@"\'<>]{1,200}@)?((?:[\w.-]+(?::\d+)?[,;])+[\w.-]+(?::\d+(?=[/?"\'\s])|(?=/)))', r' ENV : ([\w.-]+:\d[^\n@]*)',
    r'\bhdbuserstore [^\n]{0,99}?(?i:set) \S+ ["\']?([\w.:;,-]+)', r'\ballowed hosts: "([^"\n]+)',
    # known_hosts and authorized_keys
    r'\n(?!(?:cert-authority|restrict|verify-required|(?:no-)?(?:pty|port-forwarding|agent-forwarding|X11-forwarding|user-rc|touch-required))[, ])([\w.:,\[\]*?!-]{1,999}) (?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-[\w-]+|sk-\S{1,60}) AAAA',
    r'\bfrom="([^"\n]{1,999})"[^\n]{0,300}? (?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-[\w-]+|sk-\S{1,60}) AAAA',
)
# the clients in /etc/exports, of exportfs and of showmount
_EXPORTS = _compiled(
    r'(?m)^((?:/\S*)?[ \t]+[^\s(]+\((?:[\w=,:.-]*(?:sync|_check|_squash|fsid=|sec=)|r[ow]\))[^\n]*)',
    r'\nExport list for [^\n]+:((?:\n/[^\n]*)+)', r'\nAll mount points on [^\n]+:((?:\n[^\n:]+:/[^\n]*)+)')
_ITEM_RE = re.compile(r'(?<![^\s,;\["\'])' + _HOST + r'(?=\]?(?::[\d.]+)?(?:[\s,;("\']|:/|\Z))')
_HOSTS_FILE_RE = re.compile(r'(?m)^# /etc/hosts(?:\.allow|\.deny)?\n((?:(?!#==\[).*\n)*)')
_HOSTS_ROW_RE = re.compile(r'(?m)^(?:[\da-f:.]+[ \t]|[^#\s:][^:\n]*:)([^:#\n]+)')
# Other machines, by the file supportconfig puts them into
_PEERS = {base: re.compile(rx) for base, rx in {
    'smt.txt': r'\|[ \t]*[0-9a-f]{32}[ \t]*\|[ \t]*' + _HOST,
    # what an update would change in /etc/hosts
    'y2log.txt': r'\n[-+](?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f]*:[0-9a-f:]+)[ \t]+([\w.-]+(?:[ \t]+[\w.-]+)*)',
}.items()}
# The nodes of a cluster as corosync-quorumtool, SAPHanaSR-showAttr, kubectl, OCFS2 and
# SAP's own tools list them: a word of the heading, the rows of the table, the name in a row.
_NODE_TABLES = tuple((word, re.compile(table), re.compile(name)) for word, table, name in (
    ('Nodeid', r'(?m)^[ \t]*Nodeid[ \t]+Votes(?:[ \t]+Qdevice)?[ \t]+Name[ \t]*((?:\n[ \t]*\d[^\n]*)+)',
     r'\n[ \t]*\d+[ \t]+\d+[ \t]+(?:(?:A|NA|NR)[\w,]*[ \t]+)?(?!Qdevice)([\w.-]+)'),
    ('clone_state', r'(?m)^Hosts?[ \t](?=[^\n]*\bclone_state\b)[^\n]*\n-+[ \t]*((?:\n[^\s-][^\n]*)+)', r'\n([\w.-]+)'),
    ('ROLES', r'(?m)^NAME[ \t]+STATUS[ \t]+ROLES[ \t][^\n]*((?:\n\S[^\n]*)+)', r'\n([\w.-]+)'),
    ('ip_port', r'(?m)^node:((?:\n[ \t]+\w+ = [^\n]*)+)', r'\n[ \t]+name = ([\w.-]+)'),
    ('instanceNr', r'(?m)^hostname, instanceNr, [^\n]*((?:\n[\w.-]+, \d+, [^\n]*)+)', r'\n([\w.-]+)'),
    # in front of the column with the port, or whether it is active
    ('| Host ', r'(?m)^(?=(?:\|[^\n]*)?\| Host )[^\n]*(?:\n\|[^\n]*){1,3}?\n\| -[- |]*((?:\n\|[^\n]*)+)',
     r'\| +([\w.-]+) +(?=\| +(?:3\d{4}|yes|no) )'),
))
_PRINT_JOB_RE = re.compile(r'\n[\w.-]+-\d+ +(\S+) +\d+ +(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) ')
# in an AutoYaST profile, which lists the accounts of the system as well
PERSON = r'<fullname>([^<\n]+)</(?=(?:(?!<uid>\d{1,3}<|</?user>)[\s\S]){0,2000}</user>)'
# whom supportconfig -O -N -P named, in basic-environment.txt and in summary.xml
_CONTACT_RE = re.compile(r'\n(?:Company:\t |Name:\t\t|Phone:\t   )(\S[^\n]*)|<(?:company|contact|phone)>([^<\n]+)</|"fullname"=>"([^"\n]+)"|\bInvoked with [^\n]{0,500}?\bcomment=(?!\w+ by )([^=\n]{3,60}) \w+=|'
                         + PERSON)
# jane.roe@corp.example.com; one word (info@corp.example.com) may be anything
_FIRST_LAST_RE = re.compile(r'((?:[^\W\d_]+(?:-[^\W\d_]+)?\.){1,3}[^\W\d_]{2,}(?:-[^\W\d_]+)?\d{0,3})(?:\+[^@]*)?@')
# The mailbox, the crontab or another file of an account, which may be a package's.
_ITS_FILE_RE = re.compile(
    r'(?<![\w/.-])/(?:var/spool/(?:mail|cron/tabs)|var/lib/(?:AccountsService/users|systemd/linger)|run/faillock'
    r'|(?:var/lib|run)/sudo/(?:ts|lectured)(?!/\d+\b))/((?:[\w.-]+\\{1,2}(?=\w\w)(?!n[A-Z]))?[\w.-]+)(?![\w/-])')
# The folder of the homes, or of a domain in it, at the end of a path. The top of a tree may be a copy.
HOMES_RE = re.compile(r'(?:/|\A)home(?:_scrubbed)?(/[^/]+)?\Z')
_IPV6 = r'(?:[0-9A-Fa-f:]{0,37}::[0-9A-Fa-f:]{0,37}|(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4})'
# What follows a host: nas:/vol, which other words do as well, and
# mx.example.org[192.0.2.25]:25, web01.example.org [192.0.2.7], named's example.lan/A/IN,
# web01/192.0.2.7:9092 of Java
_MOUNTED_RE = re.compile(r'(?<=[\w)])(?<![_-]dir)(?<![_-]pid)(?<![_-]file)(?<![_-]path)(?<![_-]socket):/'
                         r'(?:(?![/\s])|(?=[ \t]+(?:/|on /|\d|nfs|ceph)))')
_AFTER_HOST = _compiled(
    r'\[(?<=[\w ]\[)(?:\d{1,3}(?:\.\d{1,3}){3}|' + _IPV6 + r')\]', r'(?<=[\w.])(?:/[A-Z]{1,10})?/IN\b',
    r'/(?=[\d<\[a-f])(?<=\w/)(?:(?:\d{1,3}(?:\.\d{1,3}){3}|<unresolved>):\d\d|\[?(?:[\da-f]{1,4}:){7}[\da-f]{1,4}\b)',
    r':5(?<=\w:5)\d{3}/(?=[a-z])', r'(?<=\w):(?:3300|6789):/')                        # registry1:5000/app, a mount of Ceph
_HOST_END_RE = re.compile(r'(?:(?<![\w.@/:\\^-])|(?<= R:))(?:' + _HOST + r'(?:\(\d+\))?|(' + _NAME + r') )\Z')
# mon1:6789,mon2:6789:/ and nas01(1),nas02(2):/vol
_LIST_END_RE = re.compile(r'(?<![\w.@/:\\,()-])(?:' + _HOST + r'(?::\d+|\(\d+\))?,)+\Z')
# but not the last word of a full name in passwd, nor a container's volume
_PASSWD_RE = re.compile(r'[^:\s]+:[^:\s]*:\d+:\d+:')
_VOLUME_RE = re.compile(r'(?:(?:-v|--volume|^Volume)[ =]["\']?|^[ \t]*- ["\']?|(?:"Binds": \[|^)[ \t]*")\Z')
_VOLUME_END_RE = re.compile(r':/[^\s:"\',]*:[A-Za-z]')
# *.info @log:514, a second target after it and a property filter
_LOG_TARGET_RE = re.compile(r'(?<=[ \t])@@?(?:\([^)\s]*\))?' + _HOST + r'(?=[\s:;]|$)')
_SELECTOR_RE = re.compile(r'[ \t]*(?:&|:\w.*|[\w*,;!=/.-]*\.[\w*!=]+(?:;.*)?)[ \t]+-?\Z')

# The last word of a key whose value is a host or a domain: krb5_realm,
# NETCONFIG_DNS_STATIC_SEARCHLIST, IP4.DOMAIN[1], "password server".
_KEYS = (r'(?:from_header|realm|domain(?:[ -]?name)?|search(?:list)?|kdc|server(?:name|alias)?|host(?:name)?'
         r'|proxy|ur[il]|master|peer|pool|remote|origin|destination|registry|endpoint'
         r'|addr(?:ess)?)(?:e?s)?')
_KEY_RE = re.compile(_KEYS + r'\Z')
_KEY_TAILS = frozenset(w[-3:] for w in """
    realm domain name search list kdc server alias host proxy url uri master peer pool remote
    origin destination registry endpoint addr address from_header
""".split() for w in (w, w + 's', w + 'es'))
# These hold nothing else, so there config.domain is no attribute and mx.zone no file.
_SURE_KEYS = frozenset("""
    kdc master_kdc primary_kdc admin_server kpasswd_server default_domain default_realm
    ad_domain ad_enabled_domains ad_hostname ad_server ad_backup_server default_domain_suffix dns_discovery_domain
    domain_resolution_order dyndns_server ipa_domain ipa_hostname ipa_server ipa_backup_server krb5_backup_kpasswd
    krb5_backup_server krb5_kpasswd krb5_realm krb5_server ldap_krb5_realm ldap_sasl_realm
    dnsdomain domain-name kernel.domainname masquerade_domains mydomain myhostname
    netconfig_dns_static_searchlist relayhost
""".split())
# but code, a comment and a sentence stand behind them as well
_HOST_WORD_RE = re.compile(r'(?:\w+://)?(?:\[[^\s\]]+\]|[!*]?[\w.-]+)(?::\d+)?(?:/\S*)?')
_OVER_RE = re.compile(r'(?<![\w./-])(?:tcp|udp|https?)/(?=\w)')               # kdc = tcp/web01.example.com
_COMMENT_RE = re.compile(r'(?:^|\s)[#;]')
_ATTRIBUTE_RE = re.compile(
    r'(?:self|cls|this)\.|(?:args?|cfg|conf|config|ctx|data|item|local|module|node|opts?|options|params|parsed|request'
    r'|settings|values|var)\.[\w-]+\Z')
_SIGN_RE = re.compile('[=:>]')
_DIRECTIVE_RE = re.compile(
    r'[ \t]*(?![ \t])(?:(?:option|export|set|send|supersede|prepend|append)[ \t]+)?(?:[\w-]{1,60}[_-])?'
    + _KEYS + r'[ \t]', re.I)
_VALUE_RE = re.compile(r'(?<![\w.@/\\-])(?:\*?\.)?(' + _NAME + r')\.?(?=[\s:/,;"\'<>)\[\]{}|]|$)')
_TEMPLATE_RE = re.compile(r'[{$%#]\{[^{}]*\}')
_REALM_RE = re.compile(r'[ \t]*[A-Z0-9-]+(?:\.[A-Z0-9-]+)+[ \t]*$')
# in krb5.conf, up to a line that is none of its rows
_REALMS_RE = re.compile(r'\[domain_realm\][^\n[]*((?:\n[ \t]*(?:(?:;|#(?!==\[| /))[^\n]*|[^\s=#;[]+[ \t]*=[^\n]*)?(?=\n))+)')
_REALMS_ROW_RE = re.compile(r'\n[ \t#;]*\.?([\w.-]+)[ \t]*=[ \t]*([\w.-]+)[ \t]*(?=\n|\Z)')

# A Windows domain is one word, and so may be a realm or a search domain.
_ONE_WORD_RE = re.compile(
    r'(?i)(?:\b|_)(?:workgroup|default_realm|searchlist|kernel\.domainname)[ \t]*=[ \t]*["\']?([\w-]+)(?![\w.-])'
    r'|\[domain/([\w-]+)\]'
    r'|\bidmap config[ \t]+([\w-]+)(?![\w.-])'
    r'|\baccount: <([\w-]{2,15})\\{1,2}(?=\w)'                               # pam_vas
    r'|\b(?:cifs|ntlm_auth)\b[^\n]{0,300}[ \t,(-]dom(?:ain)?=([\w-]+)(?![\w.-])'
    r'|\b(?:(?:allow|deny)groups[ \t][^\n#]{0,300}?|require[_-]membership[_-]of[ \t]*=[ \t]*["\']?)'
    r'(?<![\w.-])([\w-]{2,15})\\{1,2}(?=\w)(?-i:(?![nrt](?![a-z])))')
_LISTED_WORDS_RE = re.compile(
    r'(?m)^# \S*(?:wbinfo --(?:own-domain|trusted-domains)|/(?:resolv\.conf|defaultdomain|domainname))\n'
    r'((?:(?!#==\[).*\n)*?)(?=\n|#==\[|\Z)')
_SEARCH_RE = re.compile(r'\n(?:search|domain)((?:[ \t]+[\w-]+(?:\.[\w-]+)+)+)[ \t]*(?=\n)')
# in resolv.conf
_SEARCH_LISTS = (
    re.compile(r'\n(?:search|domain)([ \t][\w. \t-]+)(?=\n(?:nameserver|options)[ \t])'),
    re.compile(r'\n(?:nameserver|options)[ \t][^\n]{1,300}\n(?:search|domain)([ \t][\w. \t-]+)(?=\n)'),
)
_NO_DOMAIN = frozenset("""
    workgroup mygroup samba builtin none null false site localdomain priv intra intern infra mgmt
    development default files implicit_files shadowutils
""".split())

# What a text without a supportconfig around it says about hosts by its form:
# lines of /etc/hosts, the records of a zone, the system's own name.
_OWN_FILES = {'hosts': 'hosts', 'lmhosts': 'hosts', 'hostname': 'name', 'HOSTNAME': 'name', 'minion_id': 'name'}
_OWN_SECTION_RE = re.compile(r'# /(?:etc|bin)/(?:samba/|salt/)?(hosts|lmhosts|hostname|HOSTNAME|minion_id)(?=[ \t]*$|[ \t]+-)')
_OWN_NAME_RE = re.compile(
    r'[ \t]*(?:(?:Static|Transient) hostname:|HOSTNAME=)[ \t]*["\']?([\w.-]+)'
    r'|;?([A-Za-z0-9][\w.-]*)[ \t]+(?:\d+[ \t]+)?IN[ \t]+(?:(SOA|NS|MX)\b|(?:CNAME|TXT|HINFO|SSHFP)\b|A(?:AAA)?(?=\s*$|\s+[\da-f]*[:.\d]))')
_ADDRESS_RE = re.compile(r'\d{1,3}(?:\.\d{1,3}){3}|' + _IPV6)

# These hold the settings of a daemon besides its log
_LOGS_AND_SETTINGS = ('boot.txt', 'messages_config.txt', 'ssh.txt', 'sssd.txt', 'systemd-status.txt')
_STAMP_RE = re.compile(r'\d{4}-\d\d-\d\d[T ]\d\d:\d\d|[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d ')
# nginx, Apache, Tomcat, Kafka and JSON: a server prints its settings into such
# a log, so both are read
_SERVER_STAMP_RE = re.compile(
    r'(?:[\[(](?:[A-Z][a-z]{2} [A-Z][a-z]{2} [ \d]\d|\d{4}[/-]\d\d[/-]\d\d)|\d{4}/\d\d/\d\d|\d\d-[A-Z][a-z]{2}-\d{4}'
    r'|(?:\{[^\n]*"@?(?:time(?:stamp)?|ts)": ?|time=|ts=)"?\d{4}-\d\d-\d\d)[T ]\d\d:\d\d')
_TRACE_FILE_RE = re.compile(r'updates-curl-trace_([A-Za-z][\w.-]*?)(?::\d+)?\.txt')
# indexserver_web01.30003.000.trc and nameserver_alert_web01.trc of SAP HANA,
# sssd_example.lab.log
_HANA_FILE_RE = re.compile(r'[a-z]+_(?:(?:alert_)?([A-Za-z0-9-]+)\.\d{5}\.\S+|alert_([A-Za-z0-9-]+)\.\w+)')
_SSSD_FILE_RE = re.compile(r'sssd_([\w-]+(?:\.[\w-]+)+?)\.log\S*')
_CLUSTER_FILES = ('ha.txt', 'cib.xml', 'crm_mon', 'members.txt', 'corosync.conf')


# a '_' that is not a pseudonym's: keyword_1
_GAP_RE = re.compile(r'(?<!email)_(?!\d)|(?<!sub)(?<!hostname)(?<!keyword)(?<!domain)(?<!email)(?<!user)_')


def name_parts(name):
    """(prefix, stem, ending) of a file or folder name. Only the stem can hold
    a customer's value: the endings and the marker say how a file is read,
    podman- is what supportconfig puts in front of an account, and its
    ldap.txt is not about an account called ldap."""
    prefix = 'podman-' if name.startswith('podman-') else ''
    stem, ending = name[len(prefix):], ''
    while True:
        base, _, ext = stem.rpartition('.')
        if base and ext.lower() in FILE_ENDINGS:
            stem, ending = base, f'.{ext}{ending}'
        elif stem.lower().endswith('_scrubbed'):
            stem, ending = stem[:-9], stem[-9:] + ending
        elif stem in _STANDARD_NAMES:
            return prefix + stem, '', ending
        else:
            return prefix, stem, ending


def apart(name, hosts=()):
    """The words between the '_' of a file's name, which no host has, and what
    stands behind the dash of messages-web01.example.com."""
    def lead(m):
        words = m.group().split('-')
        # but web-01 is a host, whatever web.txt is
        cut = 1 if words[0].lower() in _FILE_NAMES | _STANDARD_NAMES and not re.match(r'\d{1,3}\Z', words[1]) else next(
            (i for i in range(1, len(words)) if '-'.join(words[i:]).lower() in hosts), 0)
        return '-'.join(words[:cut]) + ' # ' * bool(cut) + '-'.join(words[cut:])
    return _GAP_RE.sub(' # ', re.sub(r'(?<![\w.-])[\w-]+-[\w-]+(?=\.|\Z)', lead, name))


def _domains_of(name):
    """The domains a host name lies in, or the name itself when none is above
    it (example.com, example.co.uk)."""
    labels = name.lower().split('.')
    # rancher-webhook.cattle-system.svc is a service in Kubernetes
    if len(name) > 253 or labels[-1] in ('svc', 'arpa') \
            or any('.'.join(labels[i:]) in PUBLIC_DOMAINS for i in range(len(labels) - 1)):
        return []
    above = ['.'.join(labels[i:]) for i in range(1, len(labels) - 1)]
    return [d for d in [d for d in above if d not in _PUBLIC_SUFFIXES] or ['.'.join(labels)]
            if _is_valid_domain(d, trusted=True) and not is_preserved_domain(d)]


# _ldap._tcp.example.lan and .example.lan have a name in front
_BELOW_RE = re.compile(r'(?i)(?:(?<![\w.-])|_(?:tcp|udp|tls|msdcs))\.\Z')


def domains_by_shape(run):
    """The domains in a dotted run that its form alone makes one."""
    out = []
    for m in _NAME_RE.finditer(run):
        labels = m.group().lower().split('.')
        below = len(labels) > 2 or labels[0] not in _FILE_ENDINGS and _BELOW_RE.search(run, max(m.start() - 7, 0), m.start())
        # www.example.com.crt, web01.example.com.20261222.log, cloud.cfg.org
        while len(labels) > 2 and (labels[-1][0].isdigit() or labels[-1] in FILE_ENDINGS
                                   or labels[-2] in _FILE_ENDINGS and labels[-1] not in _GENERIC - {'org'}):
            labels.pop()
        tld = labels[-1]
        if labels[0] in _REVERSED or not re.search('[a-z]', labels[-2]) \
                or len(labels) == 2 and (labels[0] in _FILE_NAMES or m.group().endswith('.info.gz')):
            continue
        if tld in _GENERIC or below and (
                tld in _COUNTRY or tld in _OTHER and ('-' in labels[0] or is_host_label(labels[0]))):
            out += _domains_of('.'.join(labels))
    cut = run if out else _TAIL_RE.sub(r'\1 ', run)
    return out if cut == run else domains_by_shape(cut)


def _is_file_name(name):
    ending = name.rsplit('.', 1)[-1]
    # but EXAMPLE.PL is a realm
    return ending.lower() in _FILE_ENDINGS and not (name.isupper() and ending.lower() in _VALID_TLDS)


def _line_before(text, pos):
    start = max(pos - 300, 0)
    return text[max(text.rfind('\n', start, pos) + 1, start):pos]


def _in_places(text, places):
    """(name, where it starts) for what stands in these places."""
    for rx in places:
        for m in rx.finditer(text) if rx in _ROWS else fastsub.giter(rx, text):
            for i in range(1, rx.groups + 1):
                if m.group(i) and not _ADDRESS_RE.match(text, m.start(i)):
                    start = name_start(text, m.start(i))
                    yield text[start:m.end(i)], start


def _in_front(text, marks):
    """The same for what stands in front of these."""
    for rx in marks:
        for m in fastsub.giter(rx, text):
            before = _line_before(text, m.start())
            name = _HOST_END_RE.search(before)
            if name and not _is_file_name(name.group(name.lastindex)) and not _PASSWD_RE.match(before) \
                    and not _VOLUME_RE.search(before, 0, name.start()) \
                    and not _VOLUME_END_RE.match(text, m.start()):
                at = m.start() - len(before)
                yield name.group(name.lastindex), at + name.start(name.lastindex)
                more = _LIST_END_RE.search(before, 0, name.start())
                yield from _in_lists(text, [(at + more.start(), at + more.end())] if more else ())


def _in_lists(text, spans):
    """And for the items of these lists."""
    for start, end in spans:
        for m in _ITEM_RE.finditer(text[start:end]):
            yield m.group(1), start + m.start(1)


def hosts_in_places(text):
    yield from _in_places(text, _PLACES + _LOG_PLACES)
    yield from _in_front(text, _AFTER_HOST)
    yield from _in_lists(text, [m.span(1) for rx in _LOG_LISTS for m in fastsub.giter(rx, text)])
    for m in fastsub.giter(_LOG_TARGET_RE, text):
        if _SELECTOR_RE.match(_line_before(text, m.start())):
            yield m.group(1), m.start(1)


def hosts_in_commands(text):
    """The hosts in the commands of a log. (Cron's stand there thousands of times.)"""
    return _in_places('\n'.join({m.group(): None for m in fastsub.giter(_COMMAND_RE, text)}), _COMMANDS)


def hosts_in_settings(text):
    lists = [m.span(1) for rx in _LISTS for m in fastsub.giter(rx, text)]
    if any(word in text for word in ('xport', 'mount points', '(rw', '(ro)', '(ro,', '_squash')):
        lists += [m.span(1) for rx in _EXPORTS for m in fastsub.giter(rx, text)]
    for m in _HOSTS_FILE_RE.finditer(text) if '# /etc/hosts' in text else ():
        lists += [row.span(1) for row in _HOSTS_ROW_RE.finditer(text, *m.span(1))]
    yield from _in_places(text, _SETTINGS + _COMMANDS + _ROWS)
    yield from _in_lists(text, lists)


def _named_in_places(text):
    for name, _ in _in_places(text, _NAMES):
        yield name
    for name, _ in _in_front(text, [_MOUNTED_RE]):
        yield name
    for m in fastsub.giter(_REALMS_RE, text):
        for row in _REALMS_ROW_RE.findall(m.group(1)):
            yield from (name for name in row if '.' in name)
    for rx in _SEARCH_LISTS:
        for m in fastsub.giter(rx, text):
            yield from (name for name in m.group(1).split() if '.' in name)


def _only_hosts(value):
    """Where value, a list of hosts and domains, ends; 0 when it holds other words."""
    value = _COMMENT_RE.split(value, 1)[0]
    for words in map(str.split, re.split('[,;"\']', value)):
        if not all(_HOST_WORD_RE.fullmatch(w) and (len(words) == 1 or re.search('[.[]', w)) for w in words):
            return 0
    return len(value)


def _named_in_settings(text):
    """The names in the values of the lines that set a host or a domain. A
    line that starts with a number is a log's, one below a File is Python's."""
    lines = text.split('\n')
    for above, line in zip(lines, lines[1:]):
        if '.' not in line or line[:1].isdigit() or above.startswith('  File "'):
            continue
        m = _SIGN_RE.search(line, 0, 121)
        key = line[:m.start()].rstrip('"\' \t0123456789[]').lower() if m else ''
        sure = key.lstrip() in _SURE_KEYS
        if not sure and (key[-3:] not in _KEY_TAILS or not _KEY_RE.search(key)):
            # .ad.example.com = AD.EXAMPLE.COM
            if '.' in key and _REALM_RE.match(line, m.end()):
                yield line[m.end():].strip()
            words = [w[-3:].lower() for w in line.split(None, 2)[:2]]
            m = None if _KEY_TAILS.isdisjoint(words) else _DIRECTIVE_RE.match(line)
            if not m:
                continue
            sure = m.group().split()[-1].lower() in ('domain-name', 'domain-search')
        value = _TEMPLATE_RE.sub(' ', line[m.end():m.end() + 4000])
        end = 0
        if sure:
            value = _OVER_RE.sub(' ', value)
            end = _only_hosts(value)
        for m in _VALUE_RE.finditer(value):
            name = m.group(1)
            # parsed.hostname is an attribute, .rgw. a pool of Ceph
            if m.end() <= end and not _ATTRIBUTE_RE.match(name) \
                    or not _is_file_name(name) and not _KEY_RE.search(name) and '.rgw.' not in '.' + name:
                yield name


def etc_path(path):
    """The path of a file of /etc: supportconfig writes it above the text."""
    m = re.match(r'.*/etc(?:_scrubbed)?(?=/)', path)
    return '/etc' + path[m.end():] if m else ''


_SPELLED_RE = re.compile(r'\r\n|\\x2d|\\\.|\\{2,4}\.')


def as_lines(text):
    """text the way the readers below take it: every line between two ends, also
    those of Windows, the '-' in a unit name of systemd and the '.' in a regular
    expression as such."""
    edits = [(*m.span(), m.group()[-1].replace('d', '-')) for m in fastsub.giter(_SPELLED_RE, text)]
    return fastsub._edited(text, [(0, 0, '\n'), *edits, (len(text), len(text), '\n')])


# argc=2 a0="ssh" a1="web07" of an EXECVE record, the tabs of a PROCTITLE one
_RECORD_RE = re.compile(r'\b(?:argc=\d{1,9}( a0=[^\n]+)|proctitle=([^\t\n]{1,200}\t[^\n]+))')
_ARGUMENT_RE = re.compile(r' a\d+(?:\[\d+\])?="?(.*?)"?(?= a\d+(?:_len|\[\d+\])?=|\Z)')
# in front of the first word of docker's Cmd, Args and Entrypoint
_DOCKER_RE = re.compile(r'(?i)\b(?:cmd|args|entrypoint|(?:create)?command)[\\"\']{0,2}:?\s{0,9}\[\s{0,99}[\\"\']{0,2}')


def as_commands(text):
    """The commands of text that are lists of their words, a line each as someone
    would type it, and where they are: [(in these lines, in text)]."""
    found = [(m.start(), ' '.join(_ARGUMENT_RE.findall(m.group(1))) if m.group(1) else m.group(2).replace('\t', ' '))
             for m in fastsub.giter(_RECORD_RE, text)]
    heads = {m.end() for m in fastsub.giter(_DOCKER_RE, text)}
    lines, words = _word_lists(text) if heads else ('', ())
    for m in re.finditer(r'\n\+ ([^\n]+)', lines):
        at, first, last, _ = words[bisect_right(words, (m.start(),))]
        if text[first:last] in ('Args', 'Cmd'):             # behind the program
            found.append((first, lines[m.start(1):at] + lines[at + last - first + 1:m.end()]))
        elif first in heads:
            found.append((first, m.group(1)))
    # the script of sh -c is one word there
    found += [(first, '-c ' + text[first:last].replace('\\n', '; ')) for at, first, last, _ in words if lines.endswith(' -c', 0, at - 1)]
    starts, size = [], 0
    for at, command in found:
        starts.append((size, at))
        size += len(command) + 2
    return ''.join('\n' + command + '\n' for _, command in found), starts


# What a terminal shows in front of a command: web07:~ # ls, jdoe@web07:/srv> ls,
# [jdoe@web07 ~]$ ls, jdoe@web07 ~ $ ls, web07:prdadm 52> ls.
_PROMPT_RE = re.compile(
    r'\n(?:\([\w.+-]{1,60}\) )?(?:\[?\d\d:\d\d:\d\d\]? )?(?:'                      # (venv) 10:00:01 in front
    r'\[?([\w.\\-]+)@([\w.-]+)(?:[ :][~/][^#$%>\x00- ]*(?: \([^()\n]{1,60}\))?| [^]\n]{1,200}\]) ?[#$%>]'
    r'|([\w.-]+)(?::~[^\s#]* #|:((?:\w{3}adm|(?:ora|db2|syb)\w{3})(?: \d+)?)>))(?=\s)')
_FAILLOCK_RE = re.compile(r'\n([\w.\\@-]+):\n(?=When +Type +Source)')
# a host of one word and whom it asks for the password
_CONSOLE_RE = re.compile(r'\n([\w.-]+) login: ([\w.\\@-]+)[ \t]*\n(?=Password: *\n|Passwort: *\n)')
_SHOWN_RE = re.compile(r' (?:sudo )?(?:cat /etc/(?:samba/)?(hosts|lmhosts|hostname|HOSTNAME)|(hostname)(?: -[fs])?)[ \t]*\n')


class Names:
    """What the texts of a run name, collected in one pass over them.

    loose: a file or a stream given on its own. No other file says what it
    names, so it is read as a log, and any name with a known TLD is a domain."""

    def __init__(self, texts=(), loose=False):
        self.loose = loose
        self.runs = {}              # the distinct dotted names
        self.domains = set()
        self.own = set()            # the domains the system itself is in
        self.words = {}             # domains of one word: named by a setting
        self.taken = set()          # the pseudonyms of an earlier run
        self.alike = set()          # names that look like one: a real host-1
        self.hosts = {}
        self.users = []
        self.samba = []             # accounts of a domain or of a package
        self.mailboxes = {}         # jane.roe of the addresses a scrub replaces
        self.stamped = {}           # the hosts of log lines: how often
        self.addresses = {}         # IPv4, and address/prefix
        self.macs = set()
        self.serials = {}
        self.sids = {}
        self.systems = set()        # of the sids, those that are nothing else
        self.agents = set()         # the SIDs of the SAP Diagnostics Agent
        self.accounts = {}          # the numbers of cloud accounts
        for base, text in texts:
            self.read(base, text)
            fastsub.forget()

    def add(self, other):
        """What another pass found in texts that follow."""
        for run, plain in other.runs.items():
            self.runs[run] = self.runs.get(run) or plain
        self.domains |= other.domains
        self.own |= other.own
        for word, sure in other.words.items():
            self.words[word] = self.words.get(word) or sure
        self.taken |= other.taken
        self.alike |= other.alike
        self.hosts.update(other.hosts)
        self.users += other.users
        self.samba += other.samba
        self.mailboxes.update(other.mailboxes)
        self.addresses.update(other.addresses)
        self.macs |= other.macs
        self.serials.update(other.serials)
        self.sids.update(other.sids)
        self.systems |= other.systems
        self.agents |= other.agents
        self.accounts.update(other.accounts)
        for host, n in other.stamped.items():
            self.stamped[host] = self.stamped.get(host, 0) + n

    def place(self, name):
        """A name from where only a host or a domain can stand."""
        if '.' in name:
            for found in _NAME_RE.findall(name):
                labels = found.lower().split('.')
                if labels[0] not in _REVERSED and re.match('[a-z][a-z0-9-]', labels[-1]) \
                        and not is_pseudonym(labels[-2]):
                    self.runs.setdefault(found, True)
                    self.domains.update(_domains_of(found))
                    if len(labels) == 2 and labels[1] in _PRIVATE and is_host_label(labels[0]):
                        self.words.setdefault(labels[0])        # nas01.local
        elif is_host_label(name) and not is_pseudonym(name):
            self.hosts[name] = None

    def host(self, name):
        """A name that is a host's, with or without its domain."""
        label, _, rest = name.partition('.')
        if rest.lower() in _GENERIC | _PUBLIC:
            return self.place(name)
        if '.' in rest:
            self.place(name)
            if not rest.rpartition('.')[2].isdigit():       # 10.0.2.12 is no host in 0.2.12
                self.own.add(rest.lower())
        elif rest and not is_pseudonym(name):
            self.words.setdefault(rest)
        if len(label) >= 3 and _logged_host(label) and label.lower() not in WELL_KNOWN_HOSTNAMES \
                and not is_preserved_domain(name) and not is_pseudonym(label):
            self.hosts[label] = None

    def own_names(self, base, text):
        own = _OWN_FILES.get(base)
        for line in text.split('\n'):
            if line.startswith('#'):
                section = _OWN_SECTION_RE.match(line)
                if section:
                    own = _OWN_FILES[section.group(1)]
                elif line.startswith('#==['):
                    own = None
                continue
            m = _OWN_NAME_RE.match(line)
            words = line.split()
            if m:
                name = (m.group(1) or m.group(2)).rstrip('.')
                label = name.split('.')[0]
                # example.com. IN MX, dev.example.com. IN A
                if m.group(1) or not m.group(3) and is_host_label(label, plain=True) \
                        and label.lower() not in _PRIVATE:
                    self.host(name)
                elif '.' in name:
                    self.place(name)
            elif own == 'name' and len(words) == 1:
                self.host(words[0])
                own = None
            elif len(words) > 1 and _ADDRESS_RE.fullmatch(words[0]):
                for name in HostnameScrubber.hosts_names([line]):
                    # "10.1.1.1 is alive", an access log
                    if own or name == words[1] and not _is_file_name(name) and (
                            is_host_label(name) or name.count('.') > 1 and _NAME_RE.fullmatch(name)):
                        self.host(name)

    def read_lines(self, base, text):
        log = self.loose or base.startswith(LOGIN_LOGS) or _STAMP_RE.match(text, 1) is not None
        login_log = log or _SERVER_STAMP_RE.match(text, 1) is not None
        commands = as_commands(text)[0]
        # before the text, which would have to be folded again behind them
        typed = [*hosts_in_settings(commands)] if commands else []
        self.read_names(base, text, login_log, commands)
        for name in dict.fromkeys(name for name, _ in hosts_in_places(text)):
            self.place(name)
        settings = self.loose or not log or base in _LOGS_AND_SETTINGS
        found = hosts_in_settings(text) if settings else hosts_in_commands(text)
        for name in dict.fromkeys(name for name, _ in chain(found, typed)):
            if not _is_file_name(name):
                self.place(name)

    def read(self, base, text, numbers=True):
        listing = listings.shorten(text, numbers=numbers)
        users, hosts, stamped = len(self.users), len(self.hosts), dict(self.stamped)
        whole, text = text, as_lines(listing.text if listing else text)
        for lines in filter(None, (bare_lines(text)[0], text)):
            self.read_lines(base, lines)
        raw = listing.text if listing else whole
        # ^203\.0\.113\. is a network, 203.0.113. alone may be a version
        addresses = IPScrubber.addresses(raw if '\\.' in raw else text)
        done = 'processed by supportutils-scrub' in text[:1000]
        macs = {*macs_behind(text), *(mac.lower().replace('-', ':') for _, mac in macs_in(text))}
        sids, agents = sids_in(text, base, self.loose)
        if done:
            fakes = {v for v in (*addresses, *macs) if FAKE_RE.fullmatch(v.partition('/')[0])}
            fakes.update(filter(FAKE_SID_RE.fullmatch, sids), fakes_in(text))
            self.taken |= fakes
            addresses, macs, sids = ([v for v in found if v not in fakes] for found in (addresses, macs, sids))
        self.addresses.update(dict.fromkeys(addresses))
        self.macs.update(macs)
        serials = serial_numbers(text, base, self.loose)
        self.serials.update(serials)
        if listing and numbers and any(map(str.isdigit, (*self.users[users:], *serials, *islice(self.hosts, hosts, None)))):
            del self.users[users:]          # the numbers of the lines that were not read may be names too
            self.stamped = stamped
            return self.read(base, whole, False)
        self.sids.update(dict.fromkeys(sids))
        self.systems |= systems_in(text, sids)
        self.agents.update(agents)
        self.accounts.update(accounts_in(whole if listing else text))

    def read_names(self, base, text, log=False, commands=''):
        typed = _logins(commands, _LOGIN_LINES) if commands else ()
        fakes = self.taken if 'processed by supportutils-scrub' in text[:1000] else self.alike
        for m in fastsub.giter(PSEUDONYM_RE, text):
            fakes.update(m.group().split('.'))
        for run in _dotted_runs(text, tld_only=True):
            if not self.runs.get(run):
                # modules.txt names the authors of the drivers
                self.runs[run] = base != 'modules.txt'
                if self.runs[run]:
                    self.domains.update(domains_by_shape(run))
        if self.loose:
            self.domains.update(d for d in DomainScrubber.extract_domains_from_text(text, public=PUBLIC_DOMAINS)
                                if _domains_of(d))
        if self.loose or base in _OWN_FILES or '# /etc/samba/lmhosts' in text:
            self.own_names(base, text)
        for m in fastsub.giter(_DC_RE, text):
            self.place(_dc_to_domain(m.group(1)))
        for name in dict.fromkeys(chain(_named_in_places(text), _named_in_settings(text))):
            self.place(name)
        for rx in _PEERS.values() if self.loose else filter(None, [_PEERS.get(base)]):
            for m in rx.finditer(text):
                for name in m.group(1).split():
                    self.place(name)

        for name in logged_hosts(text):
            self.host(name)
        for word, table, row in _NODE_TABLES:
            for m in table.finditer(text) if word in text else ():
                for name in row.findall(m.group(1)):
                    self.host(name)
        if log:
            for host in HostnameScrubber.extract_hostnames_from_text(text, syslog_counts=self.stamped):
                self.hosts[host] = None
        if self.loose or base.startswith(_CLUSTER_FILES) or 'Online: [ ' in text or 'OFFLINE: [ ' in text:
            for name in HostnameScrubber.cluster_names(text, members=base == 'members.txt'):
                self.host(name)
        m = _TRACE_FILE_RE.fullmatch(base)
        if m:
            self.place(m.group(1))
            if is_host_label(m.group(1).split('.')[0], plain=True):
                self.host(m.group(1))

        m = _HANA_FILE_RE.fullmatch(base)
        if m:
            self.host(m.group(m.lastindex))
        m = _SSSD_FILE_RE.fullmatch(base)
        if m:
            self.place(m.group(1))

        users = UsernameScrubber.extract_usernames_from_text(text, login_log=log)
        prompts = [*fastsub.giter(_PROMPT_RE, text)]
        for m, after in zip(prompts, prompts[1:] + [None]):
            user, host = m.group(1) or '', m.group(2) or m.group(3)
            if is_host_label(host.split('.')[0], plain=True):
                self.host(host)
            if not UsernameScrubber._is_excluded(user):
                users.append(user)
            if (m.group(4) or '')[3:6] == 'adm':
                self.sids[m.group(4)[:3].upper()] = None
            shown = _SHOWN_RE.match(text, m.end())
            if shown:
                self.own_names(shown.group(shown.lastindex), text[shown.end():after and after.start()])
        typed = [*typed, *(m.group(1) for m in fastsub.giter(_FAILLOCK_RE, text))]
        for m in fastsub.giter(_CONSOLE_RE, text):
            if is_host_label(m.group(1).split('.')[0], plain=True):
                self.host(m.group(1))
            typed = [*typed, m.group(2)]
        users += [u for u in typed if not UsernameScrubber._is_excluded(u)]
        prefix, stem, _ = name_parts(base)
        if prefix and '\n#==[ ' in text[:200] and not UsernameScrubber._is_excluded(stem):
            users.append(stem)
        if base == 'print.txt':
            users += [u for u in _PRINT_JOB_RE.findall(text) if not UsernameScrubber._is_excluded(u)]
        # one word may be an ordinary one and is left to --verify
        for m in fastsub.giter(EMAIL_RE, text):
            email = address(m)
            name = _FIRST_LAST_RE.match(email)
            if name and name.group(1) not in self.mailboxes and is_private(m, email) \
                    and not all(map(UsernameScrubber._is_excluded, name.group(1).split('.'))):
                self.mailboxes[name.group(1)] = None
        users += [who for who in (m.group(m.lastindex).rstrip(' .') for m in fastsub.giter(_CONTACT_RE, text))
                  if is_full_name(who.replace('_', ' ')) or len(re.findall(r'\d', who)) > 5]
        listed = UsernameScrubber.extract_usernames_from_samba(text) if base == 'samba.txt' else []
        listed += [m.group(1) for m in fastsub.giter(_ITS_FILE_RE, text) if not UsernameScrubber._is_excluded(m.group(1))]
        self.users += users
        self.samba += listed
        for login in users + listed:
            m = DOMAIN_RE.match(login)
            if m or '\\' in login:
                self.words.setdefault(m.group()[:-1] if m else login.split('\\', 1)[0])
        for m in fastsub.giter(_ONE_WORD_RE, text):
            self.words[m.group(m.lastindex)] = True
        for m in fastsub.giter(_SEARCH_RE, text):
            self.own.update(m.group(1).lower().split())
        for m in fastsub.giter(_LISTED_WORDS_RE, text):
            for row in re.findall(r'(?m)^(?:search|domain)((?:[ \t]+[\w.-]+)+)[ \t]*$|^([\w.-]+)[ \t]*$', m.group(1)):
                words = ' '.join(row).split()
                for word in words:
                    if '.' in word:
                        self.place(word)
                    elif len(words) == 1:       # one of several is left to --verify
                        self.words[word] = True

    def own_domains(self, hosts):
        """Adds what stands behind the names of the system's hosts: corp.example.com."""
        hosts = {h.partition('.')[0].lower() for h in hosts}
        self.own.update(rest for label, _, rest in (run.lower().partition('.') for run in self.runs)
                        if label in hosts and '.' in rest and not rest.rpartition('.')[2].isdigit())

    def under_own_tlds(self, domains):
        """The domains under an internal top level domain the system itself is
        in: app36.prod.rz when resolv.conf says corp.rz. domains: more of its own."""
        own = {d.rsplit('.', 1)[1] for d in (*self.own, *domains) if '.' in d} - (_GENERIC | _COUNTRY | _OTHER)
        return {d for run in (self.runs if own else ()) for name in _NAME_RE.findall(run)
                if name.count('.') > 1 and name.rsplit('.', 1)[1].lower() in own
                for d in _domains_of(name)}

    def windows_domains(self):
        return [w for w in self.words if is_windows_domain(w) and is_host_label(w, plain=True)
                and w.lower() not in _NO_DOMAIN | _VALID_TLDS and not is_pseudonym(w.lower())]

    def short_domains(self):
        """DST of DST\\jdoe: also a word of its own, so replaced only where a domain stands."""
        return [w + '\\' for w in self.words if re.fullmatch('[A-Za-z]{3}', w) and is_windows_domain(w)
                and w.lower() not in _NO_DOMAIN | _VALID_TLDS]
