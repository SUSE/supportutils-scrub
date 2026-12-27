# unlisted.py -- the names and passwords in a scrubbed text that the run did not know

import os
import re
from bisect import bisect_right
from collections import Counter
from functools import lru_cache

from supportutils_scrub import fastsub
from supportutils_scrub.domain_scrubber import _backwards, is_preserved_domain, is_windows_domain, name_start
from supportutils_scrub.email_scrubber import START
from supportutils_scrub.hostname_scrubber import (
    SERVICE_WORDS, WELL_KNOWN_HOSTNAMES, HostnameScrubber, _NUMBERED_RE, is_host_label, is_service,
)
from supportutils_scrub.learn import (
    _MOUNTED_RE, _NO_DOMAIN, PERSON, Names, _in_front, _line_before, apart, as_commands, as_lines, etc_path,
    hosts_in_places, hosts_in_settings,
)
from supportutils_scrub.password_scrubber import _is_placeholder, login_pairs
from supportutils_scrub.processor import join_trace_rows
from supportutils_scrub.scrubber import AT, bare_lines, is_pseudonym
from supportutils_scrub.trie_re import build_trie_pattern
from supportutils_scrub.username_scrubber import ROLE_WORDS, UsernameScrubber, _SERVICE_NAME_RE

CATEGORIES = HOST, USER, DOMAIN, COMPANY, SECRET = (
    'unlisted host name', 'unlisted user name', 'unlisted domain', 'unlisted company or contact', 'unlisted password')


def _compiled(table):
    return {category: tuple(map(re.compile, rxs)) for category, rxs in table.items()}


# whoever made the storage, or the certificate, not whoever runs it
_VENDOR = (
    r'(?i:com\.(?:3par(?:data)?|broadcom|cisco|compellent|datacore|dell|emc|emulex|equallogic|fujitsu|hitachi'
    r'|hpe?|huawei|ibm|infinidat|intel|kioxia|lefthandnetworks|lenovo(?:emc)?|micron|microsoft|nec|netapp|nimblestorage'
    r'|nutanix|open-e|oracle|purestorage|qnap|qsan|redhat|samsung|seagate|solidigm|starwindsoftware|sun|synology'
    r'|vmware|wdc)|de\.suse|io\.(?:k8s|systemd)'
    r'|jp\.co\.(?:fujitsu|hitachi|nec)|org\.(?:debian|freenas|linux-iscsi|nvmexpress|open-iscsi'
    r'|openstack|qemu|truenas))')
_PUBLIC_CA = (
    r"(?i:let's encrypt|internet security research|digicert|sectigo|comodo|globalsign|geotrust"
    r'|thawte|verisign|entrust|godaddy|the usertrust|starfield|identrust|quovadis|swisssign|d-trust|t-systems'
    r'|amazon|google|microsoft|vmware|(?:open)?suse|ha web konsole|kubernetes|system:|etcd|rancher|dynamiclistener'
    # what openssl and Apache put into a certificate
    r'|internet widgits|default c(?:ity|ompany)|some-?(?:state|city|organization))')
_TOOLS = 'user(?:add|mod|del)|passwd|chage|chfn|chsh'        # whose last word is an account
_CORP = r'(?:[A-Z][A-Z0-9-]+[+/])?'                          # CORP\jdoe is found wherever it stands
# initrd-%c.service of mdmon@initrd-%c.service, a template of systemd. A ':' in it is a bus address's, not scp's.
_IN_UNIT = (r'(?:[\w.\\${}%-]|:(?=\d|[\da-f]{2}[:.]\d)){1,255}?\.(?:service|socket|target|timer|mount|automount|path|slice|scope'
            r'|device|swap)(?!\w|-\w|\.(?!d/)\w)')
_NO_UNIT = r"(?<!\bmsg='unit=)"                                   # audit writes it without the ending
# Only a name can stand here, but it may be an ordinary word, so a scrub does
# not learn from these: a person has to say which of them are confidential.
# The places of the hosts are in learn.py.
_PLACES = _compiled({
    HOST: (
        # in front of a replaced domain
        r'(?<![\w-])([A-Za-z0-9][\w-]{0,62})\.(?:(?:sub|SUB)_\d+\.){0,6}(?:dom|DOM)(?:ain_)?\d+\.[A-Za-z]{3}(?!\w)',
        # where other words stand as well: jupiter:/vol, //jupiter/share
        r'(?<![\w.@/:\\$-])([A-Za-z0-9][\w-]*):/(?=[\w \t][^\n]{0,300}[ \t](?:nfs|glusterfs|ceph))',
        r'(?:[ \t]\(|(?<=\ba\d)="|\bmounting )([A-Za-z0-9][\w-]*):/(?=\w)', r'\b(?:scp|rsync)[ \t][^\n]{0,200}?[ \t]([A-Za-z0-9][\w-]*):(?=~|/(?!/))',
        r'(?m)^(?:[\w*./&-]+|automountInformation:)[ \t]+(?:-(?!v[ \t])[\w=,.]{1,200}[ \t]+)?([A-Za-z0-9][\w-]*):/(?=\w)',      # autofs
        r'(?<![\w.:/\\])//([A-Za-z0-9][\w-]*)/(?=\w[^\n]{0,300}(?:cifs|smb))',
        r'(?:cifs|smbclient)[ \t][^\n]{0,100}?//([A-Za-z0-9][\w-]*)/(?=\w)',
        # of an iSCSI target or initiator
        r'(?:iqn|nqn)\.\d{4}-\d\d\.(?:(?!' + _VENDOR + r'[.:])[\w.-]{1,223}:(?:\d\d:)?|de\.suse:01:(?![0-9a-f]+(?![\w.-])))'
        r'([A-Za-z0-9][\w.-]*)(?![\w:-])',
    ),
    USER: (
        r'(?<![\w\\./-])(?:(?:dom|DOM)(?:ain_)?\d+(?:\\{1,2}|\+)|DOM\d+/)([\w.-]*\w)',
        r'(?<![\w\\./:%-])(?!BUILTIN\\|AUTHORITY\\)[A-Z][A-Z0-9-]{2,14}\\{1,2}(?![nrtx0])'
        r'([A-Za-z][\w.-]+\w)(?![\w\\])',
        r'(?i)(?<![a-z])(?<!# )(?:user(?:_?name)?|principal_?name|certificate id)["\']?(?:[ \t]*[:=][ \t]*|[ \t]+)'
        r'["\']([\w.\\@-]+)["\']', r'\brole "([^"\n]+)" (?:does|is|cannot)\b',
        r'\(USER=([^()\s]+)\)', r'\buser (\S+) is not (?:authorized|allowed)\b', r'\borig_to=<([^<>\s]+)>', PERSON,
        r':ommysql:[^,\n]{1,99},[^,\n]{1,99},([^,\n]+),',
        r'["\'](?:[A-Z0-9_]+_)?USER(?:NAME)?=([A-Za-z_][\w.-]*)["\']',
        r'(?m)^[ \t]*(?:\w*(?:USER|USERNAME|_AUTOLOGIN)[ \t]*[=:]|(?:[\w.-]*[._]|NU)?[Uu]ser(?:_?name)?[ \t]*[=:]|User[ \t]'
        r'|[Ll]ogin(?: name)?:|Enter user-name:)'
        r'[ \t]*["\']?([A-Za-z_][\w.-]*)["\']?[ \t]*$',
        # postfix's maps
        r'(?m)^[\w.+-]*@[\w.-]+[ \t]+([A-Za-z][\w.-]*)[ \t]*$', r'(?m)^(?!(?:kinit|mailx?|ssh|sftp)[ \t])([A-Za-z][\w.-]*)[ \t]+email_\w+@[\w.-]+(?!\S)',
        r'\bsu(?:\[\d+\])?: \(to ([\w.-]+)\)',
        r'(?:802-1x\.identity:|connection\.permissions:[ \t]+user:)[ \t]*([\w.-]+)',
        r'(?m)^([^\s:]+):[^\s:]{0,200}:\d{4,}:\d+:[^:\n]*:/(?!\d{1,3}(?!\S))',      # no 3fff:1:2345:6::/64
        # in front of a replaced host (stonith_admin.12@host-1 is a process) or an address
        r'(?<![^/]/)' + START + _NO_UNIT + r'(?![\w.+-]*\.\d+@)([A-Za-z_][\w.+-]*)["\'`]?' + AT + '(?!' + _IN_UNIT + ')'
        r'["\'`]?(?:(?:[\w-]+\.){0,6}(?:host-|hostname_|dom(?:ain_)?)\d+(?![^\W_])|\[?(?:\d{1,3}\.){3}\d{1,3}(?![\w.])|\[[\da-f:]+\])',
        # the full name of an account
        r'(?m)^(?!\w{3}adm:|nobody:)[^\s:]+:[^\s:]{0,200}:\d{4,}:\d+:'
        r'([^:,\n]{1,100})[^:\n]{0,200}:/',
        r'uid=\d{4,}\(([^()\n]{1,100})\)',
        r'(?<!\w)(?:su -l?|runuser -[lu]|sudo -u|gpasswd -[ad]|crontab -u)[ \t]+' + _CORP + r'([A-Za-z_][\w.-]*)',
        # by its path or typed at a prompt
        r'(?m)(?:(?:\bs?bin/|(?<=~ # )|(?<=\]# )|(?<=[\w~]> )|(?<=[\w~\]]\$ ))(?:id[ \t]|(?:finger|groups|kinit|smbpasswd|getent passwd|loginctl \w+-linger|' + _TOOLS + r')[ \t])[ \t]*'
        r'|(?<![\w/.-])(?:' + _TOOLS + r')[ \t]+(?=-))(?:--?\w\S*[ \t]+(?:[^\s;|&-]\S*[ \t]+){0,2}){0,9}'
        + _CORP + r'([A-Za-z_][\w.-]*)(?=[ \t]*(?:$|[;|&)"\']|\d?>))',
        r'\bchown(?:[ \t]+-\S+){0,9}[ \t]+' + _CORP + r'([A-Za-z_][\w.-]*)(?=:\w|:?[ \t]+/)',
        r'\bsetfacl[ \t][^\n]{0,200}?\bu(?:ser)?:' + _CORP + r'([A-Za-z_][\w.-]*):',
        r'(?m)\buser(?:add|mod)[ \t](?!-r[ \t])[^\n]{0,200}?(?:-c|--comment)[ \t=]+'
        r'(?:["\']([^"\'\n]+)["\']|([A-Z][^\n-]{0,99}?)(?=[ \t]+(?:-|[\w.-]+[ \t]*$)))',
        r'(?m)\buser ([A-Z][A-Z0-9_]{2,11})$',                                          # of SAP
        # on a command line
        r'\b(?:mysql\w*|mariadb[\w-]*|psql|pg_\w+|curl|lftp|smbclient|rpcclient|hdbsql|check[\w.-]*|ldap\w+|ipmitool'
        r'|realm (?:join|leave)|adcli|net (?:ads|rpc)|pam_tally2?|lastlog|faillog|pdbedit)'
        r'(?:[ \t][^\n|;&]{0,200})? -[uU][ \t]?["\']?(?:[\w.-]+/)?([A-Za-z_][\w.-]*)',
        r'\bldapsearch[ \t][^\n|;&]{0,500}? uid=([A-Za-z_][\w.-]*)', r'\bmachine[ \t]+\S+[ \t]+login[ \t]+([\w.@-]+)',
        r'(?m)^(?:\[[\w.-]+\]:\w+[ \t]+|[^:\s]+:[^:\s]+:[^:\s]+:)([A-Za-z_][\w.@+-]*):scrubbed_pass_',
        r'\bfence_\w+ (?:[^\n|;&]{0,200} )?-l ?([A-Za-z_][\w.-]*)',
        r'(?<!ctl)(?<!-run)(?<!install) --user(?:name)?[= \t]["\']?([A-Za-z_][\w.-]*)',
        r'(?:\bsqlplus[ \t]+(?:-\S+[ \t]+){0,9}["\']?|\bjdbc:oracle:\w+:)([A-Za-z_][\w.-]*)/',
        r'\b(?:U(?:ID|id)=(?=[^;=\s-]+;)|User I[Dd]=)([A-Za-z_][\w.\\@-]*)', r'="-u" a\d+="([\w.\\@-]+)',
        r'\bname=([\w.-]+),secret(?:file)?=', r'\bpostgres: ([\w.-]+) [\w.-]+ (?:\[local\]|[\da-f.:]+\(\d+\)) ',
        r'\bkey "([^"\s]+)" not found in map', r'\bautomountKey[:=][ \t]*([\w.-]+)', r'\bacct="([^"()?\s]+)"',
        r'<(?:acl_target id="|proxy_user(?:name)?>|user_name>)([^"<\n]+)', r'(?i)(?:\b|_)identity=["\']([^"\'\n]+)["\']',
    ),
    DOMAIN: (r'(?:iqn|nqn)\.\d{4}-\d\d\.((?:[\w-]+\.)*[\w-]+)',
             r'(?:\bworkgroup|(?:(?<=oin)|(?<=oined)|(?<=dded)|(?<= for)|(?<=trusted)|(?<= our)) domain)'
             r' ([A-Z][A-Z0-9-]{1,14})(?![\w.-])',
             r"(?:\bNIS server for domain '|<nis_domain>|\bnis_domain => '|_NIS_STATIC_DOMAIN(?:_\d+)?=[\"'])([\w-]+)(?=[\"'<])",
             r'(?<![\w\\./:-])(?!BUILTIN\\|AUTHORITY\\)([A-Z][A-Z0-9-]{2,14})\\{1,2}(?![nrtx0])[A-Za-z][\w.-]+\w(?![\w\\])',
             r'(?:user|is:|to|became) \[([A-Z][A-Z0-9-]{1,14})\]\\\[(?=\w)',                    # Samba
             r'\b_tcp\.(?!Default-First-Site-Name\b)([\w-]+)\._sites\b'),                    # of Active Directory
    COMPANY: (
        r'(?:(?:[Ss]ubject|[Ii]ssuer)[=:]|\[C ?= ?[A-Z]{2},)[^\n]{0,300}?\bO ?= ?("[^"\n]{1,200}"|[^],;/\n]{1,200})',
        r'(?:[Ss]ubject|[Ii]ssuer)[=:](?![^\n]{0,300}?\bO ?= ?"?' + _PUBLIC_CA + r')[^\n]{0,300}?\bL ?= ?([^,;/\n]{1,99})',
        r'(?<![\w.-])([^\W\d_a-z](?:[^\W\d]|[.\'-])*(?: (?:[^\W\d]|[.\'-])+){0,2} [^\W\d_a-z](?:[^\W\d]|[.\'-])*) <email_\w+@',
        r'\bInvoked with [^\n]{0,500}?\bcomment=([^=\n]{3,60}) \w+=', r'"cn"=>"([^"\n]+)"',
        r'<(?:company|contact|phone|storeid|terminalid)>([^<\n]+)<',
    ),
})
# A host beside its address, which is private or stands for one, and in a sentence.
# Where many words can stand, only a name with a digit is reported; NiPConnect2 and
# ListenAddress are none.
_IP = (r'(?:(?:10|(?:172|198)(?=\.(?:1[6-9]|2\d|3[01])\.)|100(?=\.(?:79|[89]\d|1[01]\d|12[0-7])\.)|192(?=\.168\.))\.'
       r'(?:\d{1,3}\.){2}\d{1,3}|3fff:[\da-f:]{1,35})(?![.-]?\w)')
_NAME, _NAME_1 = (r'(?<![\w.@/:\\$%+-])(?![A-Za-z0-9-]*[a-z]\d?[A-Z]+[a-z])(' + digit + '[A-Za-z][A-Za-z0-9-]*)'
                  for digit in ('', r'(?=[A-Za-z-]*\d)'))
_BESIDE = tuple(map(re.compile, (
    _NAME + r'[ \t]?[(\[<]' + _IP + r'[)\]>]', r'(?<![\w.])' + _IP + r'[ \t]?\(' + _NAME + r'\)',
    r'(?<![\w.])' + _IP + r'[ \t]*(?:->|=)[ \t]*["\']?' + _NAME + r'(?![\w./:-])',
    r'(?m)^[ \t]*(?:\|[ \t]*)?["\']?(?!\w*addr)' + _NAME + r'["\']?(?:[ \t]+' + _IP + r'[ \t]*$|[ \t]*[,;|][ \t]*["\']?' + _IP + ')',
    r'(?m)^[ \t]*' + _IP + r'[ \t]+' + _NAME + r'(?=(?:[ \t]+[A-Za-z][\w.-]*){0,2}[ \t]*$)',
    _NAME_1 + r'["\']?(?:[ \t]*(?:[=:,;|/]|->)[ \t]*|[ \t]+)["\']?' + _IP,
    r'(?<![\w.])' + _IP + r'(?:/\d\d?|:\d{1,5})?["\']?(?:[ \t]*(?:[=:,;|]|->)[ \t]*|[ \t]+)\(?["\']?' + _NAME_1 + r'(?![\w./:-])',
    r'\b(?i:host|server|machine|node|reach|connect(?:ion|ed|ing)? (?:to|from|with)|log(?:ged|in)? ?in(?:to| to| on)?) (?:(?:host|server) )?["\']?'
    + _NAME_1 + r'(?!\.?[\w/:=-])')))
# What else stands there, also with a number: settings, interfaces, states
_NO_HOST = frozenset("""
    accepted addr alive allowed answered any arp assigned banned bgp bind blocked bootp bound broadcast cni connected
    connecting connection dead denied destination dhcp dns docker down dropped dst dummy em endpoint established expired
    failed for forwarded gateway gre gw hop hosts http https icmp iface inet interface ipaddr l2tp lan
    lease leased link listen listener listening loopback machine members multicast nameserver nat neighbor neighbour netmask new nfs
    nfsv nic ntp offer offered old option ospf peer peers ping pod port ppp prefix range reachable received refused rejected
    reply request requested resolved resolver responded responding restrict ring route sent server servers sit smb snat
    source src subnet tcp tls tlsv trying type udp unicast unreachable unresolved using veth via vip virbr virtual vlan vnet vrrp wan
    was wg with
""".split())
# A password where the scrubber knows no place for one: a word of small and capital letters and
# digits on a line that speaks of a password, behind -p or <<<; one with a digit right behind "password".
# A web page has a new token for every reader (supportconfig records one of scc.suse.com).
_CHAR, _END = r'[^\s"\'<>(){}\[\],;|\\`/=%s]', r'(?![^\s"\',;)}\]|<\\`])'
_MIXED, _PLAIN = (''.join('(?=%s{0,63}?%s)' % (char, kind) for kind in kinds) + '(' + char + '{8,64})' + _END
                  for char, kinds in ((_CHAR % '', (r'\d', '[A-Z]', '[a-z]')), (_CHAR % '-', (r'\d', '[A-Za-z]'))))
_SECRETS = tuple(map(re.compile, (
    r'(?i:(?<!scrubbed_)(?<!scrubbed_aws_)(?:passw(?:or)?[dt]|passphrase|passcode|(?<![a-z])(?:pass|pwd?)(?![a-z]|=/)|secret|credential|community|psk'
    r'|token(?!" (?:content|value)=")))'
    r'(?=[^\n]{0,143}?\d)(?=[^\n]{0,143}?[A-Z])[^\n]{0,80}?(?:(?<=\\)[nrt]|(?<![\w./+=@$%#\\-]))' + _MIXED,
    # but not the option behind /etc/vnc/tls.key
    r'(?i:key|auth|login|(?<![a-z])pin)["\']?[ \t=:]{1,3}(?!(?<=\.key )-[A-Za-z\d]+ /)["\']?(?:0x)?' + _MIXED,
    r'(?<![\w-])--?(?:[kKwWxXz]|ap|xp|pw)[ \t=]+["\']?' + _MIXED, r'(?<![\w`|-])-(?:hp|[pP])[ \t=]*["\']?' + _MIXED,
    r'(?:<<<|<\([ \t]*echo[ \t])[ \t]*["\']?' + _MIXED,
    r'(?i:passw(?:or)?d|passphrase|secret|psk|community)["\']?[ \t]+["\']?' + _PLAIN)))
# A number, a cache of Kerberos.
_NO_SECRET_RE = re.compile(r'0x[\da-fA-F]{1,16}$|(?:KEYRING|persistent):|[\w@.-]+\.(?:service|socket|path|target|timer|mount|slice|scope|device)$')
# What is no password behind a login: a group, a row of passwd, a SELinux context, a port, a time or an
# address, a host. Behind the option of a container (and of chown) stands the group, whatever it is called.
_GROUP_RE = re.compile(r'(?:adm|asm(?:admin|dba|oper)|audio|cdrom|dialout|disk|floppy|haclient|input|kmem|kvm|libvirt|lock|maildrop|modem|nogroup|oinstall|oper'
                       r'|plugdev|postdrop|render|sgx|shadow|ssh_keys|systemd-(?:coredump|journal)|tape|trusted|tty|utmp|video)\Z'
                       r'|.\Z|[x*!]?:\d|\w+_r:|-?\d{1,5}\Z|(?=[^:.]*[:.])[\da-fA-F:.TZ+-]+\Z|(?:[a-z\d-]+\.)+[a-z]{2,}\Z|(?:pts/|tty)\d')
_OWNER_RE = re.compile(r'(?<![\w.-])(?:podman|docker|nerdctl|buildah|crictl|runc|crun|kubectl|chown)(?=["\'\s])')
_USER_OPTION_RE = re.compile(r'(?<![\w-])--?user["\'\s=]*\Z')
_COMMAND_END_RE = re.compile(r'[|;&]|(?<![\\,])\n(?![ \t]*-[ \t])')
# the commas of a list, the a0= of an audit record, the dash of an item in YAML
_LISTED_RE = re.compile(r',(?=[\s"\'])|\ba\d+=|(?<=\n)[ \t]*-(?=[ \t])')
_RUN_RE = re.compile(r'\s["\']?(?:run|exec|create)(?=["\'\s])["\']?')
_WORD = r'\s+(?!["\']?-)(?:[^\s"\']|"[^"]*"|\'[^\']*\')+'
# the image stands right behind "run", the program behind another word that is no option
_INSIDE_RE = re.compile(r'\A' + _WORD + r'(?=\s)|' + _WORD + _WORD + r'(?=\s)')
_PORT_RE = re.compile(r':\d{1,5}\Z')


def _of_container(lead):
    """True when lead ends with the --user of a container or of chown, not with that of the program in it."""
    command = _LISTED_RE.sub(' ', _COMMAND_END_RE.split(lead)[-1].replace('\\', ''))
    if not _USER_OPTION_RE.search(command, max(0, len(command) - 99)) or not _OWNER_RE.search(command):
        return False
    run = _RUN_RE.search(command)
    return not (run and _INSIDE_RE.search(command[run.end():]))


# The hosts of a rule in sudoers and what follows them; "log file = /x" is Samba's.
_HOSTS = r'[\w./-]+(?![\w./-])(?:[ \t]*,[ \t]*[\w./-]+)*'
_SUDO = r'[ \t]*=[ \t]*(?:\([^()\n]*\)[ \t]+[A-Z!/]|(?:NO)?(?:PASSWD|EXEC|SETENV|LOG_\w+|MAIL|FOLLOW|INTERCEPT):|ALL\b|(?:(?<=\d=)|(?<=\d = ))/)'
# The rows of a table, read as in learn.py.
_ROWS = {category: re.compile('\\n(?:' + '|'.join(rxs) + ')') for category, rxs in {
    HOST: (r'%?[\w.\\-]+[ \t]+(' + _HOSTS + ')' + _SUDO, r'%[\w.\\-]+[ \t]+(' + _HOSTS + ')[ \t]*=[ \t]*/',
           # df, and the prompt jupiter:/srv #
           r'([A-Za-z0-9][\w-]*):/(?:\S*(?:[ \t]+[\d.]+[KMGTPE]?i?){3}[ \t]+\d+%[ \t]+/|[\w./-]* # (?=\S))'),
    USER: (
        r'[-dlbcps][r-][w-][xsS-][r-][w-][xsS-][r-][w-][xtT-][.+@]?[ \t]+\d+[ \t]+(?!\d+[ \t])(\S+)[ \t]+\S',
        r'0x[0-9a-f]{8}[ \t]+\d+[ \t]+([A-Za-z_][\w.-]*)[ \t]+\d{3,4}[ \t]',                                    # ipcs
        r'[ \t]+su[ \t]+([\w.-]+)[ \t]+[\w.-]+(?=\n)',                                                          # logrotate
        r'[ \t]*(?=\S)(?:user[ \t]+([\w.-]+)[ \t]+(?:insecure-)?password[ \t]|stats[ \t]+auth[ \t]+([\w.-]+):'         # haproxy
        r'|(?:r[ow]user|createUser)[ \t]+(?:-[es][ \t]+\S+[ \t]+)?([\w.-]+)'                                    # snmpd
        r'|@?(' + _CORP + r'[\w.\\-]+(?![\w.\\-])(?:[ \t]*,[ \t]*[\w.\\-]+)*)(?:[ \t]+(?:(?:soft|hard|-)[ \t]+(?:as|chroot|core|cpu|data|fsize|locks|max(?:sys)?logins'
        r'|memlock|msgqueue|nice|nofile|nonewprivs|nproc|priority|rss|rtprio|sigpending|stack)\b'
        r'|(?:pts/\d+|tty\d+|:\d+)[ \t]|ALL[ \t]*=|' + _HOSTS + _SUDO + r')|(?: [\w.-]+){0,5}:[x*!]?:\d+:([\w.,\\@+/-]+)(?=\n)))',
    ),
    DOMAIN: (r'[ \t]*zone[ \t]+"([^"\n]+)"',),
    COMPANY: (r'(?:Company:\t |Name:\t\t|Phone:\t   |Store ID:\t|Terminal ID: )(\S[^\n]*)',
              r'(?:export[ \t]+)?\w*COMPANY\w*=["\']?([^"\'\n]+)', r'sys(?:contact|location)[ \t]+([^<\n]+)',
              # of hostnamectl and of a printer
              r'[ \t]*Pretty hostname: ([^\n]+)', r'[ \t]*Location: ([^\n]+)(?=\n[ \t]*Machine ID: )',
              r'[ \t]*Deployment: ([^\n]+)(?=\n[ \t]*(?:Location|Machine ID): )',
              r'(?:Info|Location) ([^\n]+)(?=\n(?:Location|MakeModel|DeviceURI) )'),
}.items()}
# several logins, in access.conf, sudoers, ldap.conf, a crontab and AutoYaST
_LOGIN_LISTS = _compiled({USER: (
    r'\n[+-] ?:([^:\n]+):', r'\bUser_Alias[ \t]+\w+[ \t]*=([^\n#]+)', r'\bnss_initgroups_ignoreusers[ \t]+([^\n]+)',
    r'\nMAILTO[ \t]*=([^\n]+)', r'<userlist>([^<\n]+)</', r'\bauth_to_local_names[ \t]*=[ \t]*\{([^}]{1,999})\}',
)})[USER]
# jdoe@db21, which nothing else may name
_LOGIN_AT_RE = re.compile(
    r'(?<![^/]/)' + START + _NO_UNIT + r'(?![\w.+-]*\.\d+@|SYSTEMDB@)([A-Za-z_][\w.-]*)(?:\+[\w.+-]*)?@(?!dev-disk-by|' + _IN_UNIT + r')(?!(?:'
    # a level in sudo.conf, a locale, a terminal, a database, a frame of gdb, a symbol, an interface, an object of Java
    r'priority|debug|euro|latin|cyrillic|(?:bold)?quot|valencia|pts|notty|template\d|entry|plt|got|[A-Z]+_[\d_]+'
    r'|(?:if|eth|em|bond|br|team|vlan|wlan|ib|wg|tun|tap)\d+|en[opsx]\w*\d|(?=[a-f]*\d)[0-9a-f]{5,})(?![\w-]))'
    r'([A-Za-z][\w-]*)(?!:(?!/)|[\w@-]|\.\w)')
_SEARCH_LISTS = (
    re.compile(r'\n(?:search|domain)([ \t][\w. \t-]+)(?=\n(?:nameserver|options)[ \t])'),
    re.compile(r'\n(?:nameserver|options)[ \t][^\n]{1,300}\n(?:search|domain)([ \t][\w. \t-]+)(?=\n)'),
)
_ORDINARY = {w.lower() for w in WELL_KNOWN_HOSTNAMES | SERVICE_WORDS | ROLE_WORDS
             | UsernameScrubber.COMMON_WORDS | UsernameScrubber.EXCLUDED_USERS} | frozenset("""
    all and any auto bar disabled domain-0 dynamic example except false foo fqdn from groups known
    localdomain myhost myserver no nodes none not null off offline on or sapsys self site some
    nslookup this true unknown yes your xorg dba sdba realtime pulse-rt backend myproxy unix upstream webproxy
    geeko buildhost serveradmin mailaddr mailto cache_mgr adminemail admin_email notification_email_from devicescan relayhost
    author maintainer contact sender recipient abuse address list bugs set ssl kube virt rke2
    stdout stderr timeout second scrubbed.local bsmtp ftn obsrepo scalemail servername sword the
""".split())
# The first words of names everywhere (license.example.com), that disclose nothing
_SERVICES = frozenset("""
    accounts alert alerts analytics android archives artifact artifacts backups base beta billing blog blogs board builds
    catalog central cert certificate certificates certs change changes checkout clients code collab community conference
    confluence content corp cups devel developer developers development devices devops directory documentation domains event
    exchange explore extranet feedback feeds finance forums frontend gate graph graphite guide helpdesk hosting hostmaster
    identity image infra ingress integration inventory invoice issue jira jobs keys launch launchpad learn learning legacy
    library license licenses licensing link links lists load maintenance manage maps market marketing meet meeting members
    message messages mirrors newsletter no-reply noreply notes notification notifications older operation operations order
    orders origin packages page pages partners patch patches payment payments people phone photo photos platform play policy
    power preview process product products profile query radio recovery redirect reference register release releases reporting
    repository request research reserved resource resources rest review route sample sandbox save schedule school secure servers
    service-desk servicedesk sessions signup soc social solutions source sources spare speed standard start statistics stream
    style submit support survey swift sync sysadmins syslinux systems task tasks tech telephone template tool track tracker
    tracking traffic transport travel vcenter version view virtual voice voip vote warehouse watch weather window wireless
    workflow workspace
""".split())
# What is left of a name next to a pseudonym: cache_sub_0, host-1-bkp
_OURS_RE = re.compile(r'(?<![a-z0-9])(?:(?:host-|hostname_|user_?|sub_|dom|domain_|keyword_)(?:0|[1-9]\d*)'
                      r'|email_(?:[0-9a-f]{12}|\d+))(?![a-z0-9])')
_AROUND = frozenset("""
    backup bak bkp bond cache cluster curl data ext idrac ilo int ipmi krb5 mgmt nfs oob priv san sssd stor timestamps
    trace updates vip
""".split())
_VENDOR_RE = re.compile(_VENDOR + r'(?:\..*)?\Z')
_PUBLIC_CA_RE = re.compile(r'\W?' + _PUBLIC_CA)
# snmpd.conf as net-snmp and SLES deliver it
_SAMPLE_CONTACT_RE = re.compile(r'(?:unknown|server room|sysadmin|root|me|right here)\b')
# whose author is no contact of the customer
_NOTICE_RE = re.compile(r'(?i)copyright|\(c\)|\bauthor|written by')

# The path that supportconfig and systemctl cat write above a file
_HEADING_RE = re.compile(r'\n#(?:==\[| (/[^\n]+)(?=\n))')
_ABOVE_RE = re.compile(r'#==\[|# (?:/\S*/)?(systemctl) ')
_PACKAGED_RE = re.compile(r'/(?:usr/)?lib/(?:systemd|(udev/rules\.d))/\S*\Z')
_AS_SHIPPED_RE = re.compile(r'\n(?:[ \t]*[#;]|User[ \t]*=)([^\n]*)')
_FONTS_END_RE, _TARGET_RE = re.compile('</fontconfig>'), re.compile(r'\btarget="([^"\n]*)"')


def _of_packages(text):
    """The spans of what a package has written: the rules of udev, the comments and the accounts
    of units below /usr/lib. An administrator's are in /etc, also those of a copy."""
    heads = [*fastsub.giter(_HEADING_RE, text)]
    listed, ours = False, True          # by systemctl cat, with an empty line between the files; below one of a package
    for m, after in zip(heads, heads[1:] + [None]):
        if not m.group(1):
            listed = ours = False
            continue
        line = _line_before(text, m.start())
        above, packaged = _ABOVE_RE.match(line), _PACKAGED_RE.match(m.group(1))
        listed = listed or above is not None and above.group(1) is not None
        ours = packaged is not None and (above is not None or not line and (listed or ours))
        if ours:
            end = after.start() if after else len(text)
            if packaged.group(1):
                yield m.end(), end
            else:
                yield from (row.span(1) for row in _AS_SHIPPED_RE.finditer(text, m.end(), end))


def _targets(text):
    """And of the targets in a file of fontconfig: a font or a pattern."""
    last = 0
    for m in fastsub.giter(_FONTS_END_RE, text):
        start = text.rfind('<fontconfig>', last, m.start())
        last = m.end()
        if start != -1:
            yield from (target.span(1) for target in _TARGET_RE.finditer(text, start, last))


def _without(text, spans):
    return fastsub._edited(text, [(start, end, re.sub(r'[^\n]', '#', text[start:end])) for start, end in spans])


def _is_identifier(value):
    """rsc_SAPHana_S01_HDB00: at least three words, none of them random."""
    words = re.split('[_-]', value)
    return len(words) > 2 and words[0].islower() and not any(
        re.search('[a-z]', w) and re.search('[A-Z]', w) and re.search(r'\d', w) for w in words)


def _says_nothing(category, value):
    """A pseudonym, or a word that is found on every system."""
    if category == SECRET:
        return _is_placeholder(value) or _NO_SECRET_RE.match(value) is not None or _is_identifier(value) \
            or all(is_pseudonym(w) for w in re.split('[@:]', value) if w)
    low = value.lower()
    if is_pseudonym(low) or not re.search(r'[^\W\d_]', low) and (
            category in (HOST, DOMAIN) or len(re.findall(r'\d', low)) < 6):
        return True
    rest = _OURS_RE.sub('', low)
    if rest != low and category != COMPANY and all(
            len(w) < 3 or w.isdigit() or w in _ORDINARY or w in _AROUND for w in re.split(r'[\W_]+', rest)):
        return True
    if category == HOST:
        # no host has a '_' in its name, but YOUR_SERVER and proxy_host have
        return len(low) < 3 or low in _ORDINARY or is_service(low) or _NUMBERED_RE.fullmatch(low) is not None \
            or low.startswith('dev-disk-by') \
            or '_' in low and all(w in _ORDINARY for w in low.split('_'))
    if category == USER:
        return low in _ORDINARY or UsernameScrubber._is_excluded(value) or _SERVICE_NAME_RE.match(low) is not None
    if category == DOMAIN:
        return low in _ORDINARY or low in _NO_DOMAIN or low.endswith('.arpa') or is_preserved_domain(low) \
            or low == 'localhost.localdomain' \
            or _VENDOR_RE.match(low) is not None or is_pseudonym(_backwards(low))
    return _PUBLIC_CA_RE.match(low) is not None or _SAMPLE_CONTACT_RE.match(low) is not None


# linux-gnu-64 is no machine beside linux-01, nor service-12 beside server01
_COMMON = tuple(w for w in _ORDINARY if len(w) > 3)


def _first(words):
    """The words as start literals for giter, or None. (Of a long list the words of
    the text rule most out.)"""
    words = {w.lower() for w in words}
    return None if '' in words or not fastsub.foldable(words) else tuple(words)


def _top(name, domains):
    """The topmost of domains that name is in."""
    while name.partition('.')[2] in domains:
        name = name.partition('.')[2]
    return name


def _one_word_hosts(hosts, domains):
    """jupiter, when jupiter.corp.example.com is one of the names under domains. When
    one of the hosts has its full name there, only what is in the same domain."""
    domains, hosts = {d.lower() for d in domains}, {h.partition('.')[0].lower() for h in hosts}
    full = {d for d in domains if d.partition('.')[2] in domains}
    own = {_top(d, domains) for d in full if d.partition('.')[0] in hosts}
    full -= {d.partition('.')[2] for d in domains}
    words = {d.partition('.')[0] for d in full if (_top(d, domains) in own if own else not _VENDOR_RE.match(_backwards(d)))}
    return {w for w in words if w not in _SERVICES and is_host_label(w, plain=True) and not _says_nothing(HOST, w)}


def named_in_addresses(addresses, own, domains):
    """mueller of mueller@corp.example.com, for one of the system's own domains, and jdoe5
    of any address, each with its runs of letters and digits."""
    domains = {d.lower() for d in domains}
    own, names = {_top(d, domains) for d in own}, set()
    for address in addresses:
        name, _, domain = address.lower().partition('@')
        name = re.split('[+%]', name)[0]
        if len(name) > 3 and (name[-1].isdigit() or _top(domain, domains) in own) and name not in _SERVICES \
                and not _says_nothing(USER, name):
            names.add(name)
    return {name: fastsub.runs(name) for name in names}


def named_alike(hosts, domains=()):
    """Patterns for the names built like one of hosts, each with what these begin with
    (or None): erp-db01 beside erp-web02, sapprd02 and sappqa01 beside sapprd01. And
    for the hosts that domains show with a name of one word."""
    forms = Counter()
    for low in map(str.lower, hosts):
        if not re.fullmatch(r'(?=\D*\d)[a-z\d-]{5,}', low) or _says_nothing(HOST, low):
            continue
        rest = low
        while rest.partition('-')[0] in _ORDINARY:          # test- of test-erp-web02
            rest = rest.partition('-')[2]
        scheme = not rest.startswith(_COMMON) and re.fullmatch(r'(\d*[a-z][a-z\d]*-|[a-z]{4})[a-z\d-]*?(\d+)', rest)
        form = low[:-len(rest)] + '*'.join(scheme.groups()) if scheme else low
        forms[re.sub(r'\d', '0', form)] += 1
    short = _one_word_hosts(hosts, domains)
    forms = [form for form, _ in forms.most_common(99)]
    rxs = []
    for some in [f for f in forms if f[0] == '0'], [f for f in forms if f[0] != '0']:
        if some:
            words = build_trie_pattern(some).replace('0', r'\d').replace(r'\*', r'(?:[a-z\d-]{0,30}[a-z]-?)?')
            rxs.append((words + r'(?![a-z\d]|\.\d)', _first(re.split('[*0]', form)[0] for form in some)))
    if short:
        rxs.append((build_trie_pattern(short) + r'(?![\w-])', _first(short)))
    return [(re.compile('(?i)' + rx), first) for rx, first in rxs]


def _learned(names, places):
    """What a scrub of the scrubbed text would learn."""
    for name, _ in places:
        names.place(name)
    words = [w for w in names.words
             if is_windows_domain(w) and w.lower() not in _ORDINARY | _NO_DOMAIN]
    return {HOST: [*names.hosts, *HostnameScrubber.syslog_hosts_from_counts(names.stamped)],
            USER: map(UsernameScrubber.account, names.users + names.samba), DOMAIN: [*names.domains, *words]}


def unlisted_names(path, text, known, alike=(), persons=(), repeats=None):
    """{(category, name): [line, how often]} for a file. Line 0 is its name.
    known: the names another check looks for, in lower case, and the SIDs the run
    gave. alike: named_alike() of its hosts, persons: named_in_addresses().
    repeats: {line: how many like it were cut out of text}."""
    # to the readers the name of the file is a comment
    base = os.path.basename(path).replace('_scrubbed', '')
    head = as_lines(f'# {etc_path(path) or apart(base)}')[:-1]
    text = as_lines(join_trace_rows(text))
    if not etc_path(path):
        text = _without(text, _of_packages(text))
    text = fastsub._edited(_without(text, _targets(text)), [(0, 0, head)])
    commands, starts = as_commands(text)
    bare, at = bare_lines(text)
    read = Names()
    for lines in filter(None, (bare, text)):
        read.read_names(base, lines, True, commands)
        read.own_names(base, lines)
    size = len(text)
    starts += [(len(commands) + n, pos) for n, pos in at]
    commands += bare
    if commands:
        text = fastsub._edited(text, [(size, size, commands)])
    found, seen_at, spots = {}, set(), []

    @lru_cache(maxsize=None)
    def reported(category, value):
        """The name to report, or None. Asked before the search for its place, which takes longer."""
        if category == USER and value.lower() not in known:        # home/jdoe may be
            value = UsernameScrubber.account(value).rsplit('/', 1)[-1]
        return None if value in known or value.lower() in known or _says_nothing(category, value) else value

    def add(category, value, pos):
        value = value.strip(' \t."\'')
        name = reported(category, value)
        if name is None:
            return
        if pos > size:                      # in a command that is a list of its words
            begin = starts[bisect_right(starts, (pos - size, size)) - 1][1]
            pos = max(text.find(value, begin, min(begin + 99999, size)), begin)
        if (category, value, pos) in seen_at:           # by another rule
            return
        seen_at.add((category, value, pos))
        seen = found.setdefault((category, name), [pos, 0])
        seen[0] = min(seen[0], pos)
        seen[1] += 1
        if repeats:
            spots.append((pos, seen))

    places = [*hosts_in_places(text), *hosts_in_settings(text)]
    # jupiter,mars:/vol and jupiter(1): only servers are listed so
    places += [(name, at) for name, at in _in_front(text, [_MOUNTED_RE]) if text[at - 1] == ',' or text[at + len(name)] in ',(']
    for category, names in _learned(read, places).items():
        names = {n for n in names if n and not is_pseudonym(n)}
        if names:
            rx = re.compile(r'(?i)(?<![A-Za-z0-9])(?:' + build_trie_pattern(names) + r')(?![A-Za-z0-9])')
            for m in fastsub.giter(rx, text, _first(names)):
                add(category, m.group(), m.start())
    for category in _ROWS:
        matches = [m for rx in (*_PLACES[category], _ROWS[category]) for m in fastsub.giter(rx, text)]
        for m in matches:
            start, end = m.span(m.lastindex)
            if category == COMPANY and _NOTICE_RE.search(_line_before(text, end)):
                continue
            # (the n of EXAMPLE\nwilson is no escape's)
            start = start if category == USER else name_start(text, start)
            # the members of a group; a company may be "Example, Inc."
            for value in text[start:end].split('\n' if category == COMPANY else ','):
                add(category, value, start)
    for rx in _LOGIN_LISTS:
        for m in fastsub.giter(rx, text):
            for login in re.finditer(r'(?<![^\s,"\'])[A-Za-z_][\w.\\+@-]*(?![^\s,"\'])', m.group(1)):
                add(USER, login.group(), m.start(1) + login.start())
    for name, start in places:
        if '.' not in name:
            add(HOST, name, start)
    for rx in _BESIDE:
        for m in fastsub.giter(rx, text):
            low = m.group(1).lower()
            if low not in _NO_HOST and re.sub(r'(?<!\d)\d$', '', low) not in _NO_HOST:
                add(HOST, m.group(1), m.start(1))
    for rx in _SECRETS:
        for m in fastsub.giter(rx, text):
            add(SECRET, m.group(1), m.start(1))
    for (first, last), (start, end), certain in login_pairs(text):
        login, word = text[first:last].lower(), _PORT_RE.sub('', text[start:end])
        if not (certain or word.lower() == login or word.lower() in _ORDINARY or login.isdigit() and word.isdigit()
                or _GROUP_RE.match(word) or _of_container(text[max(0, first - 999):first])):
            add(SECRET, word, start)
    for m in fastsub.giter(_LOGIN_AT_RE, text):
        add(USER, m.group(1), m.start(1))
        add(DOMAIN if re.match('[A-Z]+$', m.group(2)) else HOST, m.group(2), m.start(2))
    # of thousands of them a text holds a few
    low = fastsub.fold(text) if persons else None
    there = fastsub.runs(low) if low is not None else None
    there = [name for name in persons if there is None or persons[name] <= there]
    if there:
        rx = re.compile('(?i)(?<![A-Za-z0-9])(?:' + build_trie_pattern(there) + ')(?![A-Za-z0-9])')
        for m in fastsub.giter(rx, text, _first(there)):
            add(USER, m.group(), m.start())
    for rx, first in alike:
        for m in fastsub.giter(rx, text, first):
            if text[m.start() - 1].lower() not in fastsub.ALNUM | {'.', '-'}:
                add(HOST, m.group(), m.start())
    for rx in _SEARCH_LISTS:
        for m in fastsub.giter(rx, text):
            for word in re.findall(r'(?<!\S)[\w-]+(?!\S)', m.group(1)):
                add(DOMAIN, word, m.start(1))

    line, at = -1, 0
    for pos, seen in sorted(spots, key=lambda spot: spot[0]):
        line += text.count('\n', at, pos)
        at = pos
        seen[1] += repeats.get(line, 0)
    line, at = -1, 0
    for seen in sorted(found.values()):
        line += text.count('\n', at, seen[0])
        at = seen[0]
        seen[0] = line
    return found
