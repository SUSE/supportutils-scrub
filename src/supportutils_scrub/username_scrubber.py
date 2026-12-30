# username_scrubber.py

import re
from supportutils_scrub.fastsub import ALNUM, WordList, fold, giter, gsub, key, lacks
from supportutils_scrub.scrubber import Scrubber, dash_forms, is_pseudonym

# Words that name a role, a product or a network and not a person or a host:
# the accounts packages create, shared accounts, the usual DNS names of
# services. A supportconfig is full of them, and some are the names of its
# files. Neither learned as a login nor from a DNS name; --username and
# --hostname still take them.
ROLE_WORDS = {
    "access", "account", "accounts", "active", "administrator", "agent",
    "amavis", "ansible", "apache", "api", "app", "apps", "archive", "assets",
    "audio", "audit", "auth", "autoconfig", "autodiscover", "bank", "batch",
    "bridge", "brlapi", "build", "cache", "calendar", "ceph", "cephadm",
    "chat", "clamav", "client", "cloud", "cluster", "cockpit-ws",
    "cockpit-wsinstance", "colord", "common", "company", "compute", "config",
    "connect", "console", "consul", "container", "control", "controller",
    "core", "couchdb", "crash", "cron", "customer", "cyrus", "dashboard",
    "database", "db2fenc1", "db2inst1", "demo", "deploy", "desktop", "dhcp",
    "dhcpd", "dirsrv", "disk", "docker", "dockeruser", "docs", "documents",
    "domain", "double-bounce", "dovecot", "dovenull", "download", "downloads",
    "stonith", "fence", "fencing", "ipmi", "ilo", "idrac", "bmc", "iscsi",
    "initiator", "target", "chap", "cifs", "smb", "samba", "nas", "nfs", "mount",
    "drbd", "e-mail", "edge", "elasticsearch", "email", "enabled", "env",
    "epmd", "etcd", "events", "external", "file", "files", "firebird",
    "firewall", "forum", "frr", "fwupd-refresh", "gdm-greeter", "geoclue",
    "git", "gitlab", "gitlab-runner", "global", "grafana", "grid", "group",
    "hana", "haproxy", "hardware", "help", "host", "hostname", "http", "httpd",
    "https", "icinga", "icingaweb2", "images", "index", "influxdb", "info",
    "install", "internal", "intranet", "issues", "java", "jenkins", "jump",
    "k3s", "k8s", "kafka", "keepalived", "keycloak", "krbtgt", "kubernetes",
    "lab", "lan", "language", "ldap", "libvirt", "lightdm", "lighttpd",
    "linux", "live", "log", "login", "logs", "lost", "mailman", "main",
    "management", "manager", "manual", "master", "memcached", "memory",
    "metrics", "mktex", "mobile", "modules", "mongod", "mongodb", "monitor",
    "monitoring", "mpio", "music", "mysql", "nagios", "network", "news",
    "nginx", "node", "office", "online", "open", "opendkim", "opensuse",
    "operator", "oracle", "pam", "partner", "pcp", "pdns", "pegasus", "pesign",
    "pictures", "pipewire", "plymouth", "podman", "pool", "portal", "postgres",
    "postmaster", "primary", "print", "printer", "private", "prod",
    "production", "project", "projects", "prometheus", "public", "puppet",
    "python", "quagga", "queue", "rabbitmq", "radiusd", "radvd", "rancher",
    "read-only", "redis", "registry", "remote", "replica", "report", "reports",
    "root", "sales", "sap", "scan", "scheduler", "scripts", "search",
    "secondary", "security", "sensor", "server", "services", "session",
    "share", "shared", "shop", "single", "slave", "slert", "slp", "smart",
    "software", "spamd", "splunk", "squid", "ssh", "sssd", "staff", "stage",
    "staging", "standby", "static", "stats", "status", "storage", "store",
    "stunnel", "suma", "support", "suse", "switch", "sysconfig", "sysfs",
    "systemd", "tape", "team", "telegraf", "temp", "terminal", "testing",
    "ticket", "tickets", "tomcat", "tools", "training", "transactional-update",
    "transfer", "tuned", "tunnel", "udev", "ulimit", "unbound", "unknown",
    "update", "updates", "upload", "username", "uyuni", "vault", "video",
    "vmail", "web", "webmail", "wiki", "windows", "work", "worker", "wpad",
    "www", "x11", "xrdp", "yum", "zabbixs", "zone", "zookeeper",
    "dav", "elastic", "kibana", "member", "mirror", "munin", "ops", "proxy",
    "read", "reader", "repo", "rmt", "site", "smt", "subscriber", "svc",
    "sysadmin", "webadmin", "webdav", "webmaster", "write", "writer",
    "aide", "anoncvs", "caddy", "containers", "munge", "node_exporter",
    "openattic", "slurm", "student",
    "calico", "cilium", "cockpit", "gnome-remote-desktop", "kubernetes-admin",
    "robot", "role1", "spacewalk", "susemanager", "trento", "username_in",
}
# Someone may be called Jan or May, but then every time stamp is too.
DATE_WORDS = frozenset("jan feb mar apr may jun jul aug sep oct nov dec "
                       "mon tue wed thu fri sat sun".split())

_NOBODY = (r"(?!(?i:public|default|all users|shared|runner|travis|circleci|distiller|vsts|containeradmin"
           r"|you|(?:your_?)?user_?name|your_?(?:name|user))\b)")
# useradd and groupadd write acct= for the account of a package
_ACCT = r'acct="([^"()?]+)"(?! exe="/usr/s?bin/(?:user(?:add|del)|group(?:add|mod|del))")'
# Lines that name a login, as (texts one of which the line holds, pattern).
# <login> is NAME, DOMAIN\NAME or NAME@REALM. Only a program writes these, so
# they are looked for in every file. "invalid user X" is left out on purpose:
# X is what a scanner tried, often an everyday word.
_LOGIN_LINES = (
    (("session opened for", "session closed for"),
     r"\bsession (?:opened|closed) for (?:local )?user <login>(?!\(uid=\d{1,3}\))(?=[(\s]|$)"),
    (("(uid=",), r"\b(?:by|as user) <login> ?\(uid=\d{4,}[,)]"),
    ((" of user ", " of User "), r"\b[Ss]ession '?c?\d+'? of [Uu]ser '?<login>"),
    ((" for ",), r"\b(?:(?:Accepted|Failed|Postponed|Partial) (?:none|password|publickey|hostbased|(?:keyboard|gssapi)-\S+)"
                 r"|Authentication failure|attempts exceeded|Starting session: \S[^\n]{0,80}?) for (?!(?:invalid|illegal) user )<login> from "),
    (("authenticating user ", "Disconnected from user ", "responding from user "),
     r"\b(?:authenticating|Disconnected from|responding from) user <login> \S+ port \d"),
    ((" not allowed because ", " password has expired"),
     r": User <login> (?:(?:from \S+ )?not allowed because|password has expired) "),
    (("sshd",), r"\bsshd(?:-session)?: <login>(?: \[priv\]|@(?:pts/|notty))"),
    (("(to ",), r"\bsu(?:\[\d+\])?: (?:FAILED SU )?\(to \S+\) <login> on "),
    # the person, not sudo's USER=, which is the target account
    (("sudo",), r"\bsudo(?:\[\d+\])?:\s+<login>\s+: "),
    (("/sudo -u ",), r"^# \S*/sudo -u <login> podman"),
    (("SUDO_USER=", "LOGNAME=", "MAIL="),
     r"^(?:(?:SUDO_USER|LOGNAME)=|MAIL=/var/(?:spool/)?mail/)<login>(?=;|$)"),
    (("cron", "CRON"), r"\b(?:cron|crond|crontab|CRON)(?:\[\d+\])?: \(<login>\) [A-Z]{3}"),
    (("LOGIN ",), r"\b(?:LOGIN ON \S+ BY|FAILED LOGIN [^\n]{1,60}? FOR) <login>"),
    (("'",), r"\b(?:usermod|useradd|userdel|passwd|chsh|chfn)(?:\[\d+\])?: "
             r"(?:(?:add|delete|lock|unlock|changed?)(?: user)?|password for) '<login>'"),
    (("account=",), r"\baccount=<login>, uid=\d{4,},"),
    (("gpasswd", "chage"), r"\b(?:gpasswd(?:\[\d+\])?: user|chage(?:\[\d+\])?: changed \S[^\n]{0,40}? for) <login>"),
    (("pkexec",), r"\bpkexec(?:\[\d+\])?: <login>: Executing command"),
    (("] OK ",), r"\[<login>\] OK (?:LOGIN|UPLOAD|DOWNLOAD|DELETE)\b"),
    (("AH016",), r"\bAH016(?:17|31): user <login>: auth(?:entication|orization) failure"),
    # a web server's log; a name that was refused is what someone tried
    (("] \"",), r"^(?:\S+ ){2,3}<login> \[\d\d/[A-Z][a-z]{2}/\d{4}:\d[^\]]*\] \"[^\n]*?\" (?!401)\d{3} "),
    ((" HIER_",), r" <login> HIER_[A-Z_]+/"),
    ((" ftp 0 ",), r" [ab] [CUT_]+ [iod] r <login> ftp 0 "),
    ((": Login successful",), r"\bUSER <login>: Login successful"),
    ((" is now logged in",), r"\] <login> is now logged in"),
    (("Login OK: [",), r"\bLogin OK: \[<login>[\]/]"),
    (("openvpn",), r"\bopenvpn[\w@.-]{0,99}(?:\[\d+\])?: <login>/\d{1,3}(?:\.\d{1,3}){3}:\d"),
    (("for username '",), r"\bsucceeded for username '<login>'"),
    (("access granted",), r"\baccess granted\): username <login>, ip "),
    (("NEEDED_PREAUTH: ", "ISSUE: "), r"(?:NEEDED_PREAUTH: |, )<login> for \S+@[A-Z]"),
    (("authenticate as: ", "Default principal: ", "initial credentials for "),
     r"\b(?:authenticate as:|Default principal:|initial credentials for) <login>(?=[:\s]|$)"),
    (("/admin@", "/root@"), r"(?<![\w./@\\-])(?!kadmin/)<login>/(?:admin|root)@[A-Z]"),
    (("] user [",), r"\buser \[([\w.-]*\]\\\[<login>)\]"),
    (("] -> [",), r"\bfor user \[<login>\] -> \[[^\n]{0,200}?\] (?:succeeded|FAILED with error NT_STATUS_WRONG)"),
    ((" opened file ",), r"\s<login> opened file [^\n]{0,1000} read=(?:Yes|No)\b"),
    (("dovecot: ",), r"\bdovecot: [\w-]+\(<login>\)"),
    (("Queued on \"",), r"\bQueued on \"[^\"\n]*\" by \"<login>\""),
    (("] total ",), r"^\S+ <login> \d+ \[[^\]\n]*\] total "),
    (("# User@Host: ",), r"^# User@Host: <login>\["),
    # PostgreSQL's log as SUSE sets it up, '%m %d %u [%p]'; with FATAL the name may be one that was tried
    (("]LOG:  ", "]ERROR:  "), r"^\d{4}-\d\d-\d\d \S+ \S+ \S+ <login> \[\d+\](?:LOG|ERROR):  "),
    (("<user ",), r"<user (?:user)?name=\"<login>\""),
    # a connection of NetworkManager
    (("permissions=user:",), r"[=;]user:<login>:(?=;)"),
    (("identity=", "user-name="), r"^(?:(?:anonymous-)?identity|user-name)=<login>$"),
    # auto.home; data nas:/vol/data is not about an account
    ((":/",), r"^([\w.-]+)[ \t]+(?:-\S+[ \t]+)?[\w.-]+:/(?=(?:\S*/)?(?:homes?|users)/)\S*/\1[ \t]*$"),
    (("# mail ",), r"^# mail <login> \d"),
    (("new user: name=",), r"new user: name=<login>, UID=\d{4,}\b"),
    ((":ssh-", ":ecdsa-", ":sk-"), r"(?:^|[\"\s]|\\n)([\w.-]+)(?=:(?:sk-)?(?:ssh|ecdsa)-\S{1,99} AAAA)"),
    (("<username>", "_AUTOLOGIN="), r"(?:<username>|^\w*_AUTOLOGIN=\"?)<login>(?=[<\"\s]|$)"),
    (("password changed for ",), r"\bpassword changed for <login>"),
    (("password check failed for user (",), r"password check failed for user \(<login>\)"),
    (("unix-user:",), r"\bunix-user:(?!\d+\b)<login>"),
    (('AUID="', " auid="), r'\b(?:AUID="|auid=)(?!unset\b)(?=[A-Za-z_])<login>(?="| )'),
    ((" UID: ",), r"^\s+(?:Owner )?UID: \d{4,} \(<login>\)"),
    ((" user@",), r" <login>\s+:\d+\.\d+\s+user@\d{4,}\.service"),
    # what a scanner tries at the mail server fails
    (("sasl_username=", "user=<", " from=<"),
     r"^(?!.*\bauth(?:entication)? failed).*?\b(?<!-)(?:sasl_username=|user=<|uid=\d+ from=<)<login>(?=[>,]|\s*$)"),
    (("received for user ", "Access denied for user "), r"\b(?:received|Access denied) for user <login>: \d"),
    (("pam_winbind(",), r"\bpam_winbind\([^)]{0,80}\)(?:\[\d+\])?: user '<login>'"),
    (("pam_vas",), r"\bpam_vas: [^\n]{0,99}? user: <<login>>"),
    (("pam_access(",), r"\bpam_access\([^)]{0,80}\)(?:\[\d+\])?: access denied for user [`']<login>'"),
    (("account has expired for ",), r"\bUser account has expired for <login> from "),
    (("CLIENT USER:[",), r"\bCLIENT USER:\[\d+\] '<login>'"),                                              # Oracle
    (("--password",), r"(?<!\S)--user(?:name)?[= ]<login> --password\b"),
    (("+ :", "- :", "+:", "-:"), r"^[+-] ?: ?(?P<list>[^:\n]+):"),                                          # access.conf
    (("getpwnam ",), r"\bgetpwnam (?:[\w.-]+\+)?<login>$"),
    ((" logged in from ",), r"\buser '?<login>'? logged in from "),
    ((" for user ",), r"\bxrdp[\w-]{0,30}(?:\[\d+\])?: [^\n]{0,200} for user <login>(?= on |$)"),
    (("Invoked with ",), r"\bansible-[\w.]*\buser(?:\[\d+\])?:? Invoked with (?:[^\n]{0,1000} )?name=<login>(?= |$)"),
    (("login query for ",), r"\blogin query for '<login>' port [^\n]{0,200} accepted"),
    (("|command|",), r"^[^|\n]+\|command\|<login>\|"),
    # of a terminal on Windows or a Mac, whose path may also be the page of a web application
    (("\\Users\\", "\\users\\", "/Users/", ":/users/"),
     r"(?:\b[A-Za-z]:|/mnt/[a-z]|/cygdrive/[a-z])[\\/]{1,4}[Uu]sers[\\/]{1,4}" + _NOBODY
     + r"([\w.-]+(?: [\w.-]+(?=[\\/>]))?)(?![\w.-])"),
    (("/Users/",), r"(?<![\w./:-])/Users/" + _NOBODY
     + r"([\w.-]+)/(?:Library|Desktop|Documents|Downloads|Movies|Music|Pictures|\.\w)"),
    # the rows of shadow and htpasswd, sasl_passwd, .pgpass, ipsec.secrets and PgBouncer
    ((":$", ":!$", ":!!$", ":{SHA}", ":{SSHA}"), r"^<login>:!{0,2}(?:\$\w{1,6}\$|\{S?SHA\})[^\s:]{8,}(?::\d|\s*$)"),
    (("]:",), r"^\[[\w.-]+\]:(?:\d{2,5}|smtps?|submissions?)[ \t]+<login>:\S"),
    ((":5432:", ":*:"), r"^\S+:(?:5432|\*):(?!\d+:\d+:)[^:\s]+:<login>:\S"),
    ((" : EAP ", " : XAUTH ", " : NTLM "), r'^(?:\S+[ \t]+)?"?<login>"? : (?:EAP|XAUTH|NTLM) "'),
    (('" "SCRAM-SHA-', '" "md5'), r'^"<login>" "(?:SCRAM-SHA-|md5[0-9a-f]{32}")'),
    ((" PS ", " P ", " LK ", " L "),            # passwd -S; of the list of all (-a) those of the system are locked
     r"^<login> (?:PS?|LK?(?=[^(\n]{9,60}\()) (?:\d{4}-\d\d-\d\d|\d\d/\d\d/\d{4}) -?\d+ -?\d+ -?\d+ -?\d+"),
    (("=0x", "= 0x"), r'\buser(?:_?name)?(?:=\w{1,60}@entry)? ?= ?0x[0-9a-f]{4,16} "<login>"'),            # gdb
    (('"username"=>',), r'"username"=>"<login>"'),
    # auditd writes these behind a 0x1d
    (('UID="',), r'\b([eos]?|fs|[so]a)uid=\d{4,} (?=[^\n]{0,900}\b(?i:\1)UID="(?P<list>[^\s"]+)")'),
    # a record of the audit log, whatever the file is called
    (('acct="',), r'^(?:node=\S+ )?type=\S+ msg=audit\([^\n]*?[ \']' + _ACCT),
    ((' ID="',), r'^(?!type=(?:\w+_GROUP|GRP_))[^\n]{0,900}?[ \']id=\d{4,} [^\n]{0,900} ID="<login>"'),
    (('"uid"=>"',), r'"uid"=>"<login>"'),
    # not a cipher such as aes128-gcm@openssh.com
    (("ssh ", "ssh-copy-id ", "scp ", "sftp ", "rsync ", "sshfs ", "ProxyJump "),
     r"(?<![\w.@/:=+,-])(?=[\w.-]+(?:\\{1,2}[\w.-]*)?@(?!(?:openssh|libssh)\.)[\w-])<login>(?=[:\s\"']|$)"),
    # mounted with sshfs, in df and in fstab
    ((":/", ":~"), r"^([\w.\\-]+(?:@[\w.-]+)?)@[\w.-]+:[/~]"),
    (("sshfs#", "sshfs\\#"), r"\bsshfs\\?#([\w.\\-]+)@"),
    (("logon name: ", "Setting name ["),
     r"(?:\blogon name: (?!not set$)|\bSetting name \[)<login>(?=\]|\s|$)"),
    (("uid=", "sAMAccountName=", "memberUid="), r"(?<![\w.-])uid=<login>(?=,\s*(?:ou|cn|dc|o)=)"),
    # not PAM's "opened for user jdoe(uid=1203411107) by (uid=1203411107)"
    (("uid=", "sAMAccountName=", "memberUid="),
     r"(?<!\w)\((?:uid|sAMAccountName|memberUid)=(?!(?<= \(uid=)\d+\))<login>\)"),
    (("cifs", "curlftpfs"), r"[\s(,](?:user(?:name)?|c?r?uid)=(?!\d+(?:[\s,)]|$)|[\w.-]+/)<login>"),
    (("cifs",), r"[\s(,]user(?:name)?=(?P<domain>[\w.-]+)/(?P<name>[\w.-]*\w)"),
    (("auth.username",), r"\bauth\.username(?:_in)?\s*=\s*(?!iqn\.|eui\.|naa\.)<login>"),
    (("params ",), r"\s(?:login|username|userid)=\"?<login>"),
    (("nvpair",), r"\bname=\"(?:login|username|userid)\" value=\"<login>"),
    (("AllowUser", "DenyUser"), r"^\s*(?:Allow|Deny)Users?\s+(?P<list>[^#]+)"),
    (("Require user",), r"^\s*Require user\s+(?P<list>[^#]+)"),
    (("Match User",), r"^\s*Match User\s+(?P<list>\S+)"),
    (("simple_",), r"^\s*simple_(?:allow|deny)_users\s*=\s*(?P<list>[^#]+)"),
    (("valid users", "admin users", "read list", "write list", "force user"),
     r"^\s*(?:(?:in)?valid users|admin users|(?:read|write) list|force user)\s*=\s*(?P<list>[^#;]+)"),
    # what a recorded session shows: PuTTY, a console, ssh, sudo, kinit, psql, smbclient, passwd, id, ftp
    (("login as: ", " login: "), r"^(?:login as|(?=\S*\d)[\w.-]+ login): <login>\s*$"),
    (("Using username ",), r"\bUsing username \"<login>\""),
    (("'s password:", ": Permission denied ("), r"(?<![\w.@-])([\w.\\-]+)@[\w.-]+(?:'s password:|: Permission denied \()"),
    (("assword", " code", "OTP", "PIN"), r"^\(([\w.\\-]+)@[\w.-]+\) \S[^\n]{0,80}: ?$"),
    (("Authenticating to ",), r"\bAuthenticating to \S+ as '<login>'"),
    (("ublic key",), r"\b(?:Offering public key: |Authenticating with public key \")([\w.\\-]+)@\w"),
    (("[sudo] ",), r"\[sudo\] (?:[^\W\d]+ ){2,5}<login> ?:"),
    (("Password for ",), r"\bPassword for (?:user |\[|(?=\S+@\w))<login>(?=\]?:)"),
    (("Enter ",), r"\bEnter <login>'s password:"),
    (("Changing password for ",), r"\bChanging password for (?:user )?<login>\.$"),
    (("uid=",), r"\buid=\d{4,}\(<login>\) gid=\d"),
    ((" is not in the sudoers file",), r"(?<!\S)<login> is not in the sudoers file"),
    ((" may run the following ", " may not run sudo ", " is not allowed to ", "Matching Defaults entries for "),
     r"\b(?:User|Sorry, user|Matching Defaults entries for) <login>(?= (?:may (?:run the following|not run sudo) "
     r"|is not allowed to (?:execute|run) |on \S+:))"),
    (("no crontab for ",), r"\bno crontab for <login>$"),
    (("Name (",), r"^Name \([\w.-]+:<login>\):"),
    (("Name (",), r"^Name \([\w.-]+:[\w.\\-]+\): <login>\s*$"),
    (("331 ", "230 "), r"^(?:331 Password required for|230 User) <login>\b"),
)
# Too loose for a configuration file, where user= names a service account.
_LOGIN_LOG_LINES = (
    # (ruser= alone may be what a scanner tried, "http-passwd= http-user= ignore-length" is a list of wget's options)
    (("user", "logname"),
     r"(?:user(?<![A-Za-z]user)\s*=(?!(?:(?<=d= http-user=)|(?<=d= proxy-user=)) )\s*'?|logname(?<![A-Za-z]logname)\s*=\s*'?|user(?<![\w.]user)_?name=['\"]?"
     r"|ruser=(?<![A-Za-z]ruser=)(?=\S{1,99} rhost=\S* +user=))(?!\w+_u:\w+_r:)<login>"),
    (('acct="',), r'\b' + _ACCT),
    (("NCE/USER/", "nce/user/"), r"(?i:NCE/USER)/[^/]+/<login>"),
    (("pam_unix(",), r"pam_unix\([^)]{1,80}\):.{0,200}?\[([A-Za-z0-9._-]+)\]"),
    (("pam_unix(",),
     r"pam_unix\([^)]{1,80}\): (?:account|expired password for user) <login> (?:has expired|\()"),
)


# What may stand on several lines: ~/.netrc and JSON, also in a string of JSON
_LOGIN_BLOCKS = (
    re.compile(r'(?m)^[ \t]*machine[ \t]+\S+\s+login[ \t]+(\S+)'),
    re.compile(r'"user\\{0,3}": ?\{\s*(?:[^{}]{0,200}?,\s*)?\\{0,3}"(?:user)?name\\{0,3}": ?\\{0,3}"([\w.@\\-]+?)\\{0,3}"'),
)


# in front of NAME when smb.conf sets another separator; HTTP/web01 is a service
_DOMAIN = r"(?!(?:HTTP|LDAP|DNS|CIFS|NFS|HOST)/)[A-Z][A-Z0-9-]+[+/](?=\w)"
DOMAIN_RE = re.compile(r"\A" + _DOMAIN)


def _compiled(lines):
    # DOMAIN\NAME, DOMAIN+NAME or DOMAIN/NAME; NAME\nLogin is a line end
    # written out
    login = (r"((?:[\w.-]+\\{1,2}(?=[\w.@-][\w'])(?!n[A-Z])|" + _DOMAIN + r")?"
             r"(?:[\w.@-]|(?<=\w)'(?=\w))*\w)(?!\w|\\{1,2}(?![nrt](?![a-z])|[\"']))")
    # `re` jumps from one "sshd" to the next, but it tries \bsshd at every character
    lead = re.compile(r"^(?:(\\b)|\(\?<!(\[[^]]+\]|\\w)\))((?:[\w= ]|\\\()+)(?![?*+{])")
    def literal_first(m):
        return m.group(3) + ("(?<=" + m.group(1) if m.group(1) else "(?<!" + m.group(2)) + m.group(3) + ")"
    return tuple((needs, re.compile(lead.sub(literal_first, p).replace("<login>", login))) for needs, p in lines)


_LOGIN_LINES = _compiled(_LOGIN_LINES)
_LOGIN_LOG_LINES = _compiled(_LOGIN_LOG_LINES)
# the logs those are read in
LOGIN_LOGS = ('messages', 'security-', 'sssd.txt', 'boot.txt', 'ssh.txt', 'systemd-status.txt',
              'journal.log', 'ha-log', 'pacemaker.log')
_NO_SUCH_USER_RE = re.compile(r'received for user (\S+): 10 ')
# with the level above the account in winbind's and sssd's /home/DOMAIN/NAME
_HOME_RE = re.compile(r'/home/(?!home/)((?:[A-Z][A-Z0-9-]+|[\w-]+(?:\.[\w-]+){2,}|users'
                      r'|[\w-]+\.(?:com|net|org|eu|ad|corp|intern|internal|intra|lab|lan|local))/(?=\w))?'
                      r'([A-Za-z0-9_][\w.-]*)(/\.)?')
# and when the name of the domain is replaced
_BELOW_RE = re.compile(r'(/home/[\w-]+(?:\.[\w-]+)+/)([\w.-]*\w)')
# the rows of a crontab that name the account
_CRON_RE = re.compile(r'(?m)^# /etc/cron(?:tab|\.d/\S+)\n((?:(?!#==\[).*\n)*)')
_CRON_ROW_RE = re.compile(
    r'(?m)^[ \t]*(?:@\w+|[\d*/,-]+(?:[ \t]+[\w*/,-]+){4})[ \t]+((?:' + _DOMAIN + r')?[A-Za-z_][\w.\\-]*)[ \t]+\S')

# The accounts of a domain, one a line: NAME:UID:Full Name, a computer with a $
# behind its name, and DOMAIN\NAME with the separator smb.conf sets.
_SAMBA_LIST_RE = re.compile(r'(?m)^# \S*/(pdbedit -L|wbinfo -u)\n((?:.+\n)*)')
_PDBEDIT_RE = re.compile(r'(?m)^([^\s:]+?)(\$?):\d+:(.*)$')
_WBINFO_RE = re.compile(
    r"(?m)^(?:([\w.-]+)[\\/+]([^\s:\\/+][^:\\/+\n]*)|([\w.-]+(?:[ '][\w.-]+)?)\$?)$")
_FULL_NAME_RE = re.compile(r"[^\W\d_][\w .,'()/&-]*[\w)]$")
# NAME:x:1000:100:Full Name,Room 12,555-0100:/home/NAME, of getent with a '*'.
# SLES 9 gave a person the uid 500. grep's file name or another lead may stand in front.
_PASSWD_RE = re.compile(
    r'(?m)(?:^(?=[^:\n]{1,99}:)|(?<=[: \t+<>!-])(?=[^:\s]{1,99}:))((?![-+<>! \t]|\d+[\t-]|[\w.+@-]*/\S*-\d+-)[^:\n]{1,99})(?::x:|:\*:)'
    r'(?!6553[45]:)(?:\d{4,}|[5-9]\d\d(?=:\d+:[^:\n]*:/home/)):\d+:([^:\n]*)(?=:/)')
# ipcs -a shows 10 characters of an owner
_IPCS_RE = re.compile(r'(\n0x[0-9a-f]{8} \d+ +)(\S{10})(?= +\d{1,4} )')
# user=0.00, user=12ms and user=0m0.120s are the time something took
_NUMBER_RE = re.compile(r'(?!\d+$)(?:\d+m)?[\W\d_]+(?:[mun]?s|[mh])?')
# What someone only tried to log in with teaches nothing: "support" would be
# replaced in every file. It may be a person's name all the same, or a password
# typed too early, so it becomes user0 where it stands.
_TRIED_RES = (
    re.compile(r'(nvalid user )(\S[^\n]{0,99}?)( from | \S+ port \d| \[preauth\])'),
    re.compile(r'(: received for user )(\S+)(: 10 )'),
    re.compile(r'(: authentication failure; [^\n]{0,500}? r?user=|\bsasl_username=)([^\s,;]+)()'),
    re.compile(r'(?m)^((?:\S+ ){2,3})(\S+)( \[[^\]\n]{20,30}\] "[^\n]*?" 401 )'),
    re.compile(r'(AH01618: user )(\S+)( not found)'),
    re.compile(r'(auth_ldap authenticate: user )(\S+)( authentication failed)'),
    re.compile(r'(\bunmapped user \[[^]\n]{0,99}\]\\\[)([^]\n]+)(\])'),
    re.compile(r'(CLIENT_NOT_FOUND: )(\S+)(@[^\s@]+ for )'),
    re.compile(r"([\'\u2018])([^\s\'\u2019]+)([\'\u2019]: no such user\b)"),
    re.compile(r"(\b(?:[Uu]nknown user(?: name)?|invalid user):? [\'\u2018]?)([^\s:\x22{\'\u2019]+)((?::\S*)?[\'\u2019]?\.?$)", re.M),
    re.compile(r"(\buser [\'\u2018]?)([^\s\'\u2019]+)([\'\u2019]? does not exist\b)"),
)


# the full name of an account that software made
_SERVICE_NAME_RE = re.compile(r'(?i)(?:sap|oracle|database|db2|sybase|hana|systemd|anonymous)\b[\w ]*\b(?:admin\w*|owner|user|killer)\Z')


def is_full_name(name):
    """True for Jane Doe, which is replaced in every file, but not for "Backup User"."""
    return ' ' in name and _FULL_NAME_RE.match(name) is not None and not _SERVICE_NAME_RE.match(name) \
        and not all(map(UsernameScrubber._is_excluded, name.split()))


def _logins(text, rules):
    """What the rules find. Only the lines that hold a rule's text are given
    to its pattern."""
    out = []
    low = fold(text)
    for needs, rx in rules:
        for need in needs:
            pos = -1 if lacks(low, need) else text.find(need)
            while pos != -1:
                end = text.find('\n', pos)
                if end == -1:
                    end = len(text)
                for m in rx.finditer(text[text.rfind('\n', 0, pos) + 1:end]):
                    if 'list' in rx.groupindex:
                        out += [w.replace('+', '\\') for w in re.split(r'[\s,]+', m.group('list'))
                                if re.match(r'(?:' + _DOMAIN + r'|[\w.\\-]+\+)?[\w.\\-]+(?:@|$)', w)]
                    elif 'domain' in rx.groupindex:
                        out.append(m.group('domain') + '\\' + m.group('name'))
                    else:                               # Samba writes [CORP]\[jdoe]
                        out.append(m.group(1).replace('+', '\\').replace(']\\[', '\\').lstrip('\\'))
                pos = text.find(need, end)
    return out


# the heading of what ps, top, lsof, loginctl and w print
_USER_COLUMN_RE = re.compile(r'U(?:SER(?<!\SUSER)|ID(?<!\SUID))(?=[ \t]+[A-Z%])')
_HEADING_RE = re.compile(r'[A-Z%@+/ \t]+')
_LISTED_RE = re.compile(r"(?:" + _DOMAIN + r")?[\w.@\\+$'-]+")
# What tells a row of those lists from the line behind the last one: the number
# under PID or UID, or the terminal of w, which leaves it out for ssh in SLES 16.
_ROW_MARK_RE = re.compile(r'(?:pts/|:)?\d+|tty\w+|\d+(?:\.\d+){3}')


def _listed_users(text):
    """The USER column of those lists. An account its own command names
    (squid: /usr/sbin/squid -FC) is a daemon's, not a person's."""
    out, end = [], 0
    for m in giter(_USER_COLUMN_RE, text):
        if m.start() < end:                             # UID and USER in one heading
            continue
        start, end = text.rfind('\n', 0, m.start()) + 1, text.find('\n', m.end())
        if end == -1:
            break
        heading = text[start:end]
        columns = heading.split()
        head = 'USER' if 'USER' in columns else 'UID'
        mark = next((c for c in ('PID', 'UID', 'TTY') if c in columns and c != head), None)
        if not mark or not _HEADING_RE.fullmatch(heading):
            continue
        col, mark = columns.index(head), columns.index(mark)
        # lsof leaves columns in front of the login empty and sets it flush right
        edge = heading.index(head) + len(head) if 'TASKCMD' in columns else None
        row_end = end
        while row_end != -1:
            start, row_end = row_end + 1, text.find('\n', row_end + 1)
            row = text[start:row_end if row_end != -1 else len(text)]
            fields = row.split(None, len(columns))
            if len(fields) <= max(col, mark) or not _ROW_MARK_RE.fullmatch(fields[mark]):
                break
            login = (row[:edge].split() or [''])[-1] if edge else fields[col]
            if not _LISTED_RE.fullmatch(login):         # an example in a manual
                break
            name = UsernameScrubber.account(login).rstrip('+').lower()
            if not name.isdigit() \
                    and name not in re.sub(r'/home/[^/\s]+', '', row.replace(login, '', 1)).lower():
                out.append(login)
    return out


class UsernameScrubber(Scrubber):
    name = 'user'

    EXCLUDED_USERS = {
        "root", "bin", "daemon", "lp", "mail", "news", "uucp", "games", "man",
        "wwwrun", "ftp", "nobody", "messagebus", "systemd-timesync", "uuidd",
        "at", "polkitd", "rpc", "nscd", "sshd", "statd", "ntp", "vnc", "hacluster",
        "ssm-user", "hapadm", "sapadm", "postfix", "pimuser", "rtkit", "pulse",
        "daaadm", "ubroker", "openslp", "scard", "ftpsecure", "cwagent", "aoc",
        "systemd-network", "tftp", "srvGeoClue", "flatpak", "mysql", "usbmux",
        "avahi", "dnsmasq", "nm-openconnect", "nm-openvpn", "sddm",
        "svn", "citrixlog", "salt", "dockremap", "chrony", "laptop", "qemu", "tss",
        "wsdd", "gdm", "zabbix", "vscan", "lldpd", "?", "(unknown)",
        "uid", "gid", "pid", "sudo", "su", "login", "session", "auth",
    }

    # An account may carry the name of a system directory or an everyday log
    # word ("boot"). Replacing it as a whole word rewrites /boot/grub2 and
    # "first boot" in every file, so such a name is never learned, and one
    # an older mapping file carries is not replaced either.
    COMMON_WORDS = {
        "boot", "etc", "home", "opt", "srv", "tmp", "usr", "var", "proc", "sys",
        "dev", "run", "mnt", "media", "lib", "lib64", "sbin", "efi", "grub",
        "grub2", "kernel", "system", "default", "local", "user", "users",
        "guest", "test", "data", "backup", "admin", "service", "snapshots",
        # of access.conf, and its group
        "except", "wheel",
        # BIND's account, its program and an everyday word
        "named",
        # the login of the SLES cloud images is also the ID in os-release
        "sles", "suse", "opensuse",
        "not", "none", "null", "nil", "undefined", "true", "false", "yes", "userid", "sdb",
        "all", "any", "anonymous", "current", "everyone", "unset",
        # in a usage text, a sample or a message
        "both", "empty", "failed", "interface", "invalid", "missing", "name",
        "object", "password", "required", "string", "token", "value",
    }

    def __init__(self, username_dict):
        self.username_dict = username_dict
        # Lowercased and matched case-insensitively with only letters and
        # digits as neighbours: EXAMPLE\JDOE, Jdoe, backup_jdoe.tar and
        # /home/jdoe_old all carry the account.
        self._lookup = {key(k): v for k, v in username_dict.items()
                        if key(k) not in self.COMMON_WORDS}
        for k, v in list(self._lookup.items()):
            if k.startswith('home/'):
                # its mount unit, home-jdoe.mount
                self._lookup[k.replace('-', '\\x2d').replace('/', '-')] = v.replace('/', '-')
                continue
            for form in dash_forms(k):
                self._lookup.setdefault(form, v)
            if len(k) > 8:
                # ps and top cut a name that does not fit their 8 columns to
                # 7 characters and a '+'
                self._lookup.setdefault(k[:7] + '+', v)
        homes = (k.split('/') + v.split('/') for k, v in self._lookup.items()
                 if k.startswith('home/') and k.count('/') == v.count('/') == 2)
        self._below = {name: fake for _, domain, name, _, _, fake in homes if '.' in domain}
        self._cut = {key(k)[:10]: v for k, v in username_dict.items() if len(k) > 10 and not k.startswith('home/')}
        self._names = WordList(self._lookup, ALNUM)

    @property
    def mapping(self):
        return self.username_dict

    def _about(self, m):
        """The row of an account without the person's name, room and phone."""
        login = m.group(1)                              # or already email_1@scrubbed.local
        fake = login if is_pseudonym(login) else self._lookup.get(key(self.account(login)))
        return m.group()[:m.start(2) - m.start()] + fake if fake and re.search(r'\w', m.group(2)) else m.group()

    def _tried(self, m):
        lead, name, rest = m.groups()
        if is_pseudonym(name) or self._is_excluded(name) or key(self.account(name)) in self._lookup:
            return m.group()
        return lead + 'user0' + rest

    def scrub(self, text):
        for rx in _TRIED_RES:
            text = gsub(rx, self._tried, text)
        if not self._lookup:
            return text
        text = gsub(_PASSWD_RE, self._about, text)
        if self._below:
            text = gsub(_BELOW_RE, lambda m: m.group(1) + self._below.get(key(m.group(2)), m.group(2)), text)
        if self._cut:
            text = gsub(_IPCS_RE, lambda m: m.group(1) + self._cut.get(key(m.group(2)), m.group(2)), text)
        return self._names.sub(self._lookup.get, text)

    @staticmethod
    def account(login):
        """The account of a login: jdoe for CORP\\jdoe, CORP+jdoe, CORP/jdoe,
        jdoe@corp.example.com and jdoe\\@corp.example.com@CORP."""
        return DOMAIN_RE.sub('', login).replace('\\@', '@').rsplit('\\', 1)[-1].split('@', 1)[0].rstrip('.')

    @staticmethod
    def _is_excluded(username):
        username = UsernameScrubber.account(username).lstrip('_')       # _chrony
        low = username.lower()
        # a personnel number may be a login, but 1000 stands everywhere, and so
        # does the null pointer of a backtrace: user=0x0
        if not 3 <= len(username) <= 256 or username[0] == '-' or username.isdigit() and len(username) < 6 or re.fullmatch('0x[0-9a-f]+', low):
            return True
        if username in UsernameScrubber.EXCLUDED_USERS or low.startswith('systemd-'):
            return True
        if low in UsernameScrubber.COMMON_WORDS or low in ROLE_WORDS or low in DATE_WORDS:
            return True
        # of SAP: ha1adm is a pseudonym, hdbadm the one of every manual
        if re.fullmatch(r'(?:ha[1-9]|h\d\d|hdb|sys)adm', low):
            return True
        # message+ is messagebus in the user column of ps
        return low.endswith('+') and any(
            n.startswith(low[:-1]) for n in UsernameScrubber.EXCLUDED_USERS | ROLE_WORDS)

    @staticmethod
    def extract_usernames_from_section(file_name, section_starts):
        """Extract non-excluded usernames from /etc/passwd style sections."""
        usernames = []
        try:
            with open(file_name, 'r', encoding='utf-8', errors='ignore') as file:
                in_section = False
                for line in file:
                    stripped_line = line.strip()
                    if stripped_line in section_starts:
                        in_section = True
                        continue

                    if in_section:
                        if not stripped_line or stripped_line.startswith("#"):
                            in_section = False
                            continue

                        parts = stripped_line.split(':')
                        if parts:
                            username = parts[0]
                            try:
                                if int(parts[2]) < 1000:
                                    continue
                            except (IndexError, ValueError):
                                pass
                            if not UsernameScrubber._is_excluded(username):
                                usernames.append(username)
        except IOError:
            pass 
        
        return usernames

    @staticmethod
    def extract_usernames_from_samba(text):
        """The logins and full names in the account lists of samba.txt."""
        found = []
        for command, rows in _SAMBA_LIST_RE.findall(text):
            if command == 'wbinfo -u':
                found += [domain + '\\' + name if domain else single
                          for domain, name, single in _WBINFO_RE.findall(rows)]
                continue
            for name, computer, person in _PDBEDIT_RE.findall(rows):
                found.append(name)
                if not computer and _FULL_NAME_RE.match(person):
                    found.append(person)
        return [n for n in dict.fromkeys(found) if not UsernameScrubber._is_excluded(n)]

    @staticmethod
    def extract_usernames_from_text(text, login_log=True):
        """The logins text names, as written, in the order found. One known
        only by its directory comes as home/NAME: /home/software is no
        account, so that name is replaced in the path alone. login_log: text
        is a log in which user= and acct= name a login."""
        rules = _LOGIN_LINES + _LOGIN_LOG_LINES if login_log else _LOGIN_LINES
        found = _logins(text, rules)
        found += (m.group(1) for rx in _LOGIN_BLOCKS for m in giter(rx, text))
        found += _listed_users(text)
        for rows in _CRON_RE.findall(text) if '# /etc/cron' in text else ():
            found += _CRON_ROW_RE.findall(rows)
        if 'received for user ' in text:
            # sssd's code 10: someone tried it, or it is a local account
            tried = set(_NO_SUCH_USER_RE.findall(text))
            tried -= set(_logins(text, [r for r in _LOGIN_LINES if 'received for user ' not in r[0]]))
            found = [n for n in found if n not in tried]
        for m in giter(_PASSWD_RE, text):
            login, person = m.group(1), m.group(2).split(',')[0]
            if not UsernameScrubber._is_excluded(login):
                found.append(login)
                if is_full_name(person):
                    found.append(person)
        paths = []
        if '/home/' in text:
            for above, name, dot_file in dict.fromkeys(_HOME_RE.findall(text)):
                name = name.rstrip('.')
                if dot_file and not above:
                    found.append(name)
                else:
                    paths.append('home/' + above + name)
        return [n for n in dict.fromkeys(found + paths)
                if not UsernameScrubber._is_excluded(n.rsplit('/', 1)[-1]) and not _NUMBER_RE.fullmatch(n)]
