"""--verify reports the names the run did not know.

The search for the names of the mapping cannot see a name that was never
learned. These stand where only a host, an account, a domain or a company can
stand, and none of them is a pseudonym.
"""

import io
import tarfile
from base64 import b64encode
from types import SimpleNamespace

import pytest

from supportutils_scrub import fastsub, parallel, verify as V
from supportutils_scrub.modes.check import print_findings, show_verify, verify_exit
from supportutils_scrub.processor import _SCRUB_INFO_HEADER
from supportutils_scrub.scrub_config import ScrubConfig
from supportutils_scrub.unlisted import named_alike, named_in_addresses, unlisted_names

from test_fastsub import takes_linear_time
from test_password_forms import IN_DOUBT, NO_LOGINS

HOST, USER, SECRET = 'unlisted host name', 'unlisted user name', 'unlisted password'
DOMAIN, COMPANY = 'unlisted domain', 'unlisted company or contact'
LOG = '2026-12-21T14:52:06+00:00 host-1 '


def _verify(tmp_path, files, maps=None, jobs=1, **kw):
    d = tmp_path / 'scrubbed'
    d.mkdir(exist_ok=True)
    for name, text in files.items():
        (d / name).write_text(text)
    return V.verify_scrubbed_folder(str(d), maps or {}, config=ScrubConfig(**kw), jobs=jobs)


def _names(findings):
    return [(f['category'], f['value']) for f in findings]


LEFT = [
    ('messages.txt', LOG + 'kernel: nfs: server filer3.sub_0.dom1.aaa not responding', HOST, 'filer3'),
    ('messages.txt', LOG + 'kernel: nfs: server www.berlin.dom1.aaa not responding', HOST, 'berlin'),
    ('web.txt', 'SSLCertificateFile /etc/apache2/ssl.crt/crm.dom1.aaa-server.crt', HOST, 'crm'),
    ('updates.txt', 'url=http://jupiter:8080/repo', HOST, 'jupiter'),
    ('nfs.txt', 'jupiter:/export /mnt nfs4 rw,hard 0 0', HOST, 'jupiter'),
    ('fs-autofs.txt', 'data -rw,soft jupiter:/export/data', HOST, 'jupiter'),
    ('fs-diskio.txt', '//jupiter/share on /mnt type cifs (rw)', HOST, 'jupiter'),
    ('etc.txt', 'SAPGLOBALHOST = jupiter', HOST, 'jupiter'),
    ('etc.txt', 'master: jupiter', HOST, 'jupiter'),
    ('messages.txt', LOG + 'sshd[2]: pam_unix(sshd:auth): authentication failure; '
                           'rhost=jupiter  user=user1', HOST, 'jupiter'),
    ('ssh.txt', 'Host jupiter\n  Port 22', HOST, 'jupiter'),
    ('ntp.txt', 'server jupiter iburst', HOST, 'jupiter'),
    ('haproxy.txt', '    server jupiter 198.16.0.4:80 check', HOST, 'jupiter'),
    ('dev_w0', 'A  ThPerformDeleteThread: user JDOESMITH', USER, 'JDOESMITH'),
    ('messages.txt', '2026-12-21T14:52:06+00:00 host-1 x[1]: up hana_prd_01.SUB_0.DOM1.AAA', HOST, 'hana_prd_01'),
    ('nfs.txt', '# /etc/exports\n/srv  host-2(rw,sync) jupiter(rw,sync,no_subtree_check)', HOST, 'jupiter'),
    ('nfs.txt', '# /usr/sbin/exportfs -v\n/srv/a/long/path\n\t\tjupiter(sync,wdelay,hide,sec=sys,rw)', HOST, 'jupiter'),
    ('dhcp.txt', '  client-hostname "jupiter";', HOST, 'jupiter'),
    ('drbd.txt', '  on jupiter {', HOST, 'jupiter'),
    ('cron.txt', 'rsync -a /srv user1@jupiter:/srv', HOST, 'jupiter'),
    # nothing else explains these
    ('app.log', 'login as jdoesmith@jupiter failed', USER, 'jdoesmith'),
    ('app.log', 'login as jdoesmith@jupiter failed', HOST, 'jupiter'),
    ('app.log', 'ask root@jupiter, or user1', HOST, 'jupiter'),
    ('app.log', 'connected as jdoesmith@localhost', USER, 'jdoesmith'),
    ('app.log', 'ticket of jdoesmith@EXA has expired.', DOMAIN, 'EXA'),
    ('kvm.txt', ' 3    jupiter    running', HOST, 'jupiter'),
    ('console.log', 'jupiter login: ', HOST, 'jupiter'),
    ('console.log', 'jupiter login: root', HOST, 'jupiter'),
    ('console.log', 'jupiter login: [12345.678901] watchdog: BUG: soft lockup - CPU#3 stuck', HOST, 'jupiter'),
    ('known_hosts', 'jupiter ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI', HOST, 'jupiter'),
    ('known_hosts', '198.16.0.9,[jupiter]:2222 ecdsa-sha2-nistp256 AAAAE2VjZHNh', HOST, 'jupiter'),
    ('ssh.txt', 'no-pty,from="198.16.0.0/24,jupiter" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI', HOST, 'jupiter'),
    ('kvm.txt', "<domain type='kvm' id='3'> <name>jupiter</name>", HOST, 'jupiter'),
    ('ha.txt', 'pf=/usr/sap/HA1/SYS/profile/HA1_ASCS00_jupiter -D', HOST, 'jupiter'),
    ('cron.txt', '-rw------- 1 jdoesmith users 80 Dec 21 14:51 crontab', USER, 'jdoesmith'),
    ('cron.txt', 'MAILTO=jdoesmith', USER, 'jdoesmith'),
    ('samba.txt', 'valid users = dom1\\jdoesmith', USER, 'jdoesmith'),
    ('etc.txt', 'jdoesmith ALL=(ALL) NOPASSWD: ALL', USER, 'jdoesmith'),
    ('etc.txt', 'user1, jdoesmith host-1, host-2 = (root) ALL', USER, 'jdoesmith'),
    ('etc.txt', 'jdoesmith host-1 = /usr/bin/rpm', USER, 'jdoesmith'),
    ('etc.txt', 'user1 host-1, jupiter = (root) NOPASSWD: ALL', HOST, 'jupiter'),
    ('etc.txt', 'user1 jupiter=NOPASSWD: /usr/bin/rpm', HOST, 'jupiter'),
    ('etc.txt', '%wheel jupiter = /usr/bin/rpm', HOST, 'jupiter'),
    ('etc.txt', 'jdoesmith  soft  nofile  4096', USER, 'jdoesmith'),
    ('etc.txt', 'jdoesmith:x:1001:100::/srv/data:/bin/bash', USER, 'jdoesmith'),
    ('etc.txt', 'user1:x:1001:100:Jane Doesmith,Room 4:/home/user1:/bin/bash', USER, 'Jane Doesmith'),
    ('etc.txt', 'user1:x:1001:100:Doesmith:/home/user1:/bin/bash', USER, 'Doesmith'),
    ('etc.txt', 'wheel:x:488:user1,jdoesmith', USER, 'jdoesmith'),
    ('etc.txt', 'uid=1001(jdoesmith) gid=100(users)', USER, 'jdoesmith'),
    ('basic-health-check.txt', 'jdoesmith pts/0    198.16.0.7    Mon Dec 21 14:52   still logged in',
     USER, 'jdoesmith'),
    ('etc.txt', 'su - jdoesmith -c id', USER, 'jdoesmith'),
    # what a scrub learns by itself is a name here too
    ('messages.txt', LOG + 'sshd[2]: Failed password for jdoesmith from 198.16.0.8 port 4 ssh2',
     USER, 'jdoesmith'),
    ('etc.txt', 'relayhost = [mx7.example.org]:587', DOMAIN, 'example.org'),
    ('etc.txt', 'https://host-1.example.org/x', DOMAIN, 'example.org'),
    ('fs-iscsi.txt', 'InitiatorName=iqn.2026-01.com.example.corp:host-1', DOMAIN, 'com.example.corp'),
    ('dns.txt', 'zone "example.lab" in {', DOMAIN, 'example.lab'),
    ('samba.txt', 'workgroup = EXA', DOMAIN, 'EXA'),
    ('etc.txt', '%EXA\\\\user1 ALL=(ALL) ALL', DOMAIN, 'EXA'),
    ('basic-environment.txt', 'uid=1203400500(EXA\\Administrator) gid=100(users)', DOMAIN, 'EXA'),
    ('log.smbd', '  check_ntlm_password:  Checking password for unmapped user [EXA]\\[user0]@[host-1] with', DOMAIN, 'EXA'),
    ('updates.txt', '*  subject: C=DE; O=Example Trading GmbH; CN=host-1.dom1.aaa',
     COMPANY, 'Example Trading GmbH'),
    ('basic-environment.txt', 'Company:\t Example Trading GmbH', COMPANY, 'Example Trading GmbH'),
    ('summary.xml', '<contact>Jane Doesmith</contact>', COMPANY, 'Jane Doesmith'),
]

HOST_LOGS = r'''postfix/smtp[1]: 4F2A1: to=<root@localhost>, relay=jupiter[198.16.0.9]:25, status=sent
postfix/smtpd[1]: disconnect from jupiter[198.16.0.10]
dhcpd[1]: DHCPACK on 198.16.0.44 to 00:1A:2B:00:00:07 (jupiter) via eth0
kernel: CIFS: VFS: \\jupiter has not responded in 180 seconds. Reconnecting...
kernel: CIFS: VFS: \\jupiter Send error in SessSetup = -13
kernel: CIFS: Attempting to mount \\jupiter\data
rpc.mountd[1]: authenticated mount request from jupiter:871 for /export (/export)
sshd[1]: Failed password for root from jupiter port 40022 ssh2
smbd[1]: jupiter (ipv4:198.16.0.46:445) connect to service data initially as user nobody
rsyncd[1]: connect from jupiter (198.16.0.47)
rsyslogd: cannot connect to jupiter:514: Connection refused [v8.2406.0]
pacemaker-controld[1]: notice: Node jupiter state is now lost
login[1]: FAILED LOGIN 1 FROM jupiter FOR root, Authentication failure
chronyd[1]: Could not resolve address of jupiter
systemd[1]: Hostname set to <jupiter>.
sshd[1]: User root from jupiter not allowed because not listed in AllowUsers
sshd[1]: error: PAM: Authentication failure for root from jupiter
radiusd[1]: (5) Login OK: [user1] (from client jupiter port 0)
kernel: lockd: server jupiter not responding, still trying
automount[1]: >> mount.nfs: Failed to resolve server jupiter: Name or service not known
automount[1]: lookup_mount: lookup(ldap): couldn't connect to server jupiter
app[1]: ssh: Could not resolve hostname jupiter: Name or service not known
app[1]: curl: (6) Could not resolve host: jupiter
app[1]: ping: jupiter: Temporary failure in name resolution
app[1]: java.net.UnknownHostException: jupiter
app[1]: dial tcp: lookup jupiter on 198.16.0.53:53: no such host
rsyslogd: cannot resolve hostname 'jupiter' [v8.2106.0 try https://www.rsyslog.com/e/2027 ]
salt-minion[1]: [ERROR   ] DNS lookup or connection check of 'jupiter' failed
salt-master[1]: [INFO    ] Authentication accepted from jupiter
rpc.gssd[1]: WARNING: Failed to create krb5 context for user with uid 1000 for server nfs@jupiter
postfix/smtpd[1]: NOQUEUE: reject: RCPT from unknown[198.16.0.9]: 554 5.7.1 Relay access denied; proto=ESMTP helo=<jupiter>
postfix/smtp[1]: warning: host jupiter[198.16.0.9]:25 greeted me with my own hostname host-1
postfix/smtp[1]: 4F2A1: relay=none, status=deferred (Name service error for name=jupiter type=A: Host not found)
dnsmasq-dhcp[1]: DHCPACK(br0) 198.16.0.44 00:1A:2B:00:00:07 jupiter
named[1]: client @0x7f 198.16.0.9#5000 (jupiter): query (cache) 'jupiter/A/IN' denied
named[1]: client @0x7f 198.16.0.9#5000 (jupiter): query: jupiter IN A + (198.16.0.1)
chronyd[1]: Source 198.16.0.9 replaced with 198.16.0.10 (jupiter)
libvirtd[1]: Domain id=1 name='jupiter' uuid=x is tainted: host-cpu
systemd-machined[1]: New machine qemu-1-jupiter.
systemd[1]: Started machine-qemu\x2d1\x2djupiter.scope.
pacemaker-attrd[1]: notice: Setting master-rsc_x[jupiter]: (unset) -> 100
pacemaker-schedulerd[1]: notice:  * Move       rsc_ip     ( host-1 -> jupiter )
pacemaker-schedulerd[1]: notice:  * Move       rsc_ip     ( jupiter -> host-1 )
pacemaker-schedulerd[1]: notice:  * Stop       rsc_ip     (           jupiter )  due to node availability
pacemaker-schedulerd[1]: notice:  * Promote    rsc_db:0   ( Unpromoted -> Promoted jupiter )
pacemaker-schedulerd[1]: notice:  * Fence (reboot) jupiter 'peer is no longer part of the cluster'
pacemaker-schedulerd[1]: warning: Cluster node jupiter will be fenced: peer is no longer part of the cluster
pacemaker-controld[1]: notice: Initiating start operation rsc_ip_start_0 on jupiter
pacemaker-controld[1]: notice: Result of start operation for rsc_ip on jupiter: ok
pacemaker-fenced[1]: notice: Operation 'reboot' targeting jupiter by host-1 for pacemaker-controld.12@host-1.abc: OK
sbd[1]: /dev/sda1:  notice: servant_md: Received command test from jupiter on disk
haproxy[1]: Server be_app/jupiter is DOWN, reason: Layer4 connection problem
smbd[1]:   Auth: [SMB2,(null)] user [DOM1]\[user1] status [NT_STATUS_OK] workstation [jupiter] remote host [ipv4:198.16.0.9:5]
app[1]: Connection to jupiter:8080 refused
sudo: user1 : TTY=pts/0 ; PWD=/home/user1 ; USER=root ; COMMAND=/usr/bin/ssh -v jupiter uptime
sudo: user1 : TTY=pts/0 ; PWD=/home/user1 ; USER=root ; COMMAND=/usr/bin/ssh root@jupiter uptime
sudo: user1 : TTY=pts/0 ; PWD=/home/user1 ; USER=root ; COMMAND=/bin/sh -c ssh jupiter uptime
audit: USER_CMD pid=1 uid=1000 msg='cwd="/root" cmd=ssh jupiter uptime exe="/usr/bin/sudo" terminal=pts/0 res=success'
audit: USER_CMD pid=1 uid=1000 msg='cwd="/root" cmd=psql -h jupiter shop exe="/usr/bin/sudo" terminal=pts/0 res=success'
audit: EXECVE argc=2 a0="ssh" a1="user1@jupiter"
audit: EXECVE argc=4 a0="ping" a1="-c" a2="1" a3="jupiter"
audit: EXECVE argc=3 a0="/usr/bin/ssh" a1="jupiter" a2="uptime"
mysqld[1]: Access denied for user 'root'@'jupiter' (using password: YES)
nginx[1]: *5 connect() failed, client: 198.16.0.9, server: jupiter, request: "GET / HTTP/1.1"
haproxy[1]: 198.16.0.9:50000 [22/Dec/2026:10:00:01.123] fe_main be_app/jupiter 0/0/1/2/3 200 1234 - - ----
hdbnameserver[1]: remoteHostError from jupiter:30001
disp+work[1]: C  Connected to db server : [jupiter] server_type='HDB'
smbd[1]: reopened /var/log/samba/log.jupiter
app[1]: McAfee Agent: connecting to ePO server jupiter:443
app[1]: ConnectToCloud failed: host-2.dom1.aaa:443 via proxy jupiter:8080
smbd[1]:   check_ntlm_password:  Checking password for unmapped user [DOM1]\[user1]@[jupiter] with the new password interface
smbd[1]:   jupiter (198.16.0.46) connect to service data initially as user nobody
xrdp[1]: [INFO ] Client computer name: jupiter
ccms[1]: user user1 logged in from jupiter
filebeat[1]: {"log.level":"error","host.name":"jupiter","message":"x"}
apache2[1]: AH00957: HTTP: attempt to connect to 198.16.0.9:8080 (jupiter) failed
mount[1]: mount error: could not resolve address for jupiter: Unknown error
mount[1]: mount.nfs4: mounting jupiter:/data failed, reason given by server: No such file or directory
automount[1]: mounted indirect on /net/jupiter with timeout 600, freq 150 seconds
bpcd[1]: connection from jupiter is not authorized
nsrexecd[1]: server jupiter not in list of servers
NetworkManager[1]: <info>  [1766390522.1] policy: set-hostname: set hostname to 'jupiter' (from address lookup)
NetworkManager[1]: <info>  [1766390522.1] dhcp4 (eth0): option host_name => 'jupiter'
wicked[1]: eth0: hostname from dhcp: jupiter
systemd-hostnamed[1]: requested by ':1.7' (uid=1001 pid=22 comm="hostnamectl set-hostname jupiter")
zabbix_agentd[1]: no active checks on server [jupiter:10051]: host [host-1] not found
zabbix_agentd[1]: no active checks on server [host-1:10051]: host [jupiter] not found
openvpn[1]: [jupiter] Peer Connection Initiated with [AF_INET]198.16.0.9:1194
k3s[1]: E1222 10:00:01.1 1 controller.go:1] "Unable to register node" err="x" node="jupiter"
pacemaker-fenced[1]: notice: Operation 'reboot' targeting jupiter on host-1 for stonith-api.1@host-1.1a2b: OK
sudo: user1 : TTY=pts/0 ; PWD=/home/user1 ; USER=root ; COMMAND=/usr/bin/mysql -h jupiter -uuser1 shop
sync.sh[1]: ssh: connect to host jupiter port 22: Connection refused
sync.sh[1]: curl: (7) Failed to connect to jupiter port 443 after 3 ms: Connection refused
sync.sh[1]: Connection to jupiter closed by remote host.
sync.sh[1]: Warning: Permanently added 'jupiter' (ED25519) to the list of known hosts.
sync.sh[1]: The authenticity of host 'jupiter (198.16.0.9)' can't be established.
sync.sh[1]: root@jupiter: Permission denied (publickey,password).
sync.sh[1]: wget: unable to resolve host address ‘jupiter’
sync.sh[1]: rsync: getaddrinfo: jupiter 873: Name or service not known
sync.sh[1]: ** server can't find jupiter: NXDOMAIN
sync.sh[1]: Host jupiter not found: 3(NXDOMAIN)
sync.sh[1]: psql: error: connection to server at "jupiter" (198.16.0.9), port 5432 failed: Connection refused
sync.sh[1]: ERROR 2003 (HY000): Can't connect to MySQL server on 'jupiter:3306' (111)
sshd[1]: reverse mapping checking getaddrinfo for jupiter [198.16.0.9] failed.
sshd[1]: Address 198.16.0.9 maps to jupiter, but this does not map back to the address.
postfix/smtpd[1]: warning: hostname jupiter does not resolve to address 198.16.0.9: Name or service not known
nrpe[1]: Host jupiter is not allowed to talk to us!
zabbix_agentd[1]: connection from "198.16.0.9" rejected, allowed hosts: "jupiter"
sm-notify[1]: Unable to notify jupiter, giving up
nginx[1]: host not found in upstream "jupiter" in /etc/nginx/conf.d/shop.conf:12
nginx[1]: *1 jupiter could not be resolved (3: Host not found), client: 198.16.0.9
apache2[1]: AH00898: DNS lookup failure for: jupiter returned by /shop
mysqld[1]: [Galera] Member 1.0 (jupiter) synced with group.
mysqld[1]: [Galera] 0.0 (host-1): State transfer from 1.0 (jupiter) complete.
mongod[1]: {"c":"CONNPOOL","msg":"Connecting","attr":{"hostAndPort":"jupiter:27017"}}
redis-server[1]: * Connecting to MASTER jupiter:6379
java[1]: Starting App v1.4 using Java 17.0.13 on jupiter with PID 2215 (/app.jar started by root in /)
java[1]: javax.mail.MessagingException: Could not connect to SMTP host: jupiter, port: 25
java[1]: MailConnectException: Couldn't connect to host, port: jupiter, 25; timeout -1
java[1]: javax.naming.CommunicationException: jupiter:636 [Root exception is java.net.ConnectException]
java[1]: java.rmi.ConnectException: Connection refused to host: jupiter; nested exception is:
java[1]: Connection to node -1 (jupiter/198.16.0.9:9092) could not be established. Broker may not be available.
java[1]: Discovered group coordinator jupiter:9092 (id: 2147483646 rack: null)
java[1]: Opening socket connection to server jupiter/<unresolved>:2181.
java[1]: [id: 0x1, L:/198.16.0.1:5000 ! R:jupiter/198.16.0.9:8080] INACTIVE
java[1]: Call From jupiter/198.16.0.9 to host-1:8020 failed on connection exception: java.net.ConnectException
java[1]: Call From host-1/198.16.0.1 to jupiter:8020 failed on connection exception: java.net.ConnectException
java[1]: Host Details : local host is: "jupiter/198.16.0.9"; destination host is: "host-1":8020;
java[1]: STARTUP_MSG:   host = jupiter/198.16.0.9
zabbix_agentd[1]: failed to accept an incoming connection: connection from "198.16.0.9" rejected, allowed hosts: "host-2,jupiter"
app[1]: Connecting to mongodb://host-5:27017,jupiter:27017/crm failed
automount[1]: >> mount.nfs: mounting jupiter,host-2:/vol/sales failed, reason given by server: No such file or directory
M  *  LOCATION    SAP-Server jupiter_XYZ_00 on host jupiter (wp 0)
*  LOCATION    SAP-Gateway on host jupiter / sapgw00
M  *  ERROR       partner 'jupiter:sapgw00' not reached
*  ERROR       partner not reached (host jupiter, service sapgw00)
Connection parameters: TYPE=A DEST=XYZ ASHOST=jupiter SYSNR=00 PCS=1
audit: USER_CMD pid=1 uid=1000 msg='cwd="/root" cmd=nslookup jupiter exe="/usr/bin/sudo" terminal=pts/0 res=success'
CRON[1]: (root) CMD (ssh jupiter /opt/x.sh)
CRON[1]: (root) CMD (rsync -a jupiter::data/ /srv/data/)
sudo: user1 : TTY=pts/0 ; PWD=/home/user1 ; USER=root ; COMMAND=/usr/bin/telnet jupiter 1521
sudo: user1 : TTY=pts/0 ; PWD=/home/user1 ; USER=root ; COMMAND=/usr/bin/host -t srv jupiter
sudo: user1 : TTY=pts/0 ; PWD=/home/user1 ; USER=root ; COMMAND=/usr/bin/dig jupiter +short
sudo: user1 : TTY=pts/0 ; PWD=/home/user1 ; USER=root ; COMMAND=/usr/sbin/showmount -e jupiter
sudo: user1 : TTY=pts/0 ; PWD=/home/user1 ; USER=root ; COMMAND=/usr/bin/ssh-copy-id -i /root/.ssh/id_x.pub root@jupiter
sync.sh[1]: Connection to jupiter closed.
sync.sh[1]: Connection reset by jupiter port 22
sync.sh[1]: Connection closed by jupiter port 22
sync.sh[1]: Connected to jupiter (198.16.0.9).
sync.sh[1]: debug1: Connecting to jupiter [198.16.0.9] port 22.
sync.sh[1]: debug1: Authenticating to jupiter:22 as 'root'
sync.sh[1]: Authenticated to jupiter ([198.16.0.9]:22) using "publickey".
sync.sh[1]: debug1: /root/.ssh/config line 3: Applying options for jupiter
sync.sh[1]: debug1: Host '[jupiter]:2222' is known and matches the ED25519 host key.
sync.sh[1]: The authenticity of host '[jupiter]:2222 ([198.16.0.9]:2222)' can't be established.
sync.sh[1]: debug1: Offering public key: root@jupiter RSA SHA256:SCRUBBED_FINGERPRINT_1 agent
sync.sh[1]: Last login: Mon Dec 21 10:00:00 2026 from jupiter
sync.sh[1]: Last failed login: Mon Dec 21 10:00:00 CET 2026 from jupiter on ssh:notty
sync.sh[1]: Matching Defaults entries for user1 on jupiter:
sync.sh[1]: User user1 may run the following commands on jupiter:
sync.sh[1]: Sorry, user user1 is not allowed to execute '/bin/ls' as root on jupiter.
sync.sh[1]: Sorry, user user1 may not run sudo on jupiter.
sync.sh[1]: Name (jupiter:root): 
bash[1]: crm(live/jupiter)# status
kernel: drbd r0 jupiter: conn( Connecting -> Connected ) peer( Unknown -> Secondary )
kernel: [ 12.345678] drbd r0/0 drbd1 jupiter: pdsk( Outdated -> UpToDate )
rpc.mountd[1]: refused mount request from jupiter for /srv/data (/srv/data): no export entry
zabbix_agentd[1]: active check configuration update from [jupiter:10051] started to fail (cannot connect)
zabbix_agentd[1]: active checks on [host-2:10051]: cannot connect to [[jupiter]:10051]: [111] Connection refused
puppet-agent[1]: Failed to open TCP connection (Connection refused - connect(2) for "jupiter" port 8140)
sync.sh[1]: Resolving jupiter (jupiter)... 198.16.0.9
sync.sh[1]: Resolving jupiter... failed: Name or service not known.
sync.sh[1]: Connecting to jupiter (jupiter)|198.16.0.9|:80... connected.
tcpdump[1]: 10:00:01.123456 IP jupiter.ssh > 198.16.0.9.50522: Flags [P.], seq 1:109, ack 1, win 501, length 108
tcpdump[1]: 10:00:01.123456 IP 198.16.0.9.50522 > jupiter.domain: 4711+ A? x. (30)
tcpdump[1]: 10:00:01.123456 IP 198.16.0.9 > jupiter: ICMP echo request, id 1, seq 1, length 64
tcpdump[1]: 10:00:01.123456 IP jupiter > 198.16.0.9: VRRPv2, Advertisement, vrid 51, prio 101, authtype none, intvl 1s, length 20
tcpdump[1]: 10:00:01.123456 IP 198.16.0.9 > jupiter: ESP(spi=0x12345678,seq=0x1), length 116
tcpdump[1]: 10:00:01.123456 00:1a:2b:00:00:07 (oui Unknown) > 00:1a:2b:00:00:08, ethertype IPv4 (0x0800), length 74: jupiter.45678 > 198.16.0.9.https: Flags [S], seq 1
tcpdump[1]: 10:00:01.123456 ARP, Request who-has 198.16.0.9 tell jupiter, length 28
tcpdump[1]: 10:00:01.123456 ARP, Reply jupiter is-at 00:1a:2b:00:00:07 (oui Unknown), length 28
squid[1]: Detected DEAD Parent: jupiter
squid[1]: TCP connection to jupiter/3128 failed'''.split('\n')
HOST_SETTINGS = r'''relayhost = [jupiter]:25
jupiter:/export/home       100G   12G   88G  12% /home
jupiter:/var/log # ls
        kdc = jupiter:88
admin_server = jupiter:749
\tnetbios name = JUPITER
netbios aliases = JUPITER
server jupiter
peer jupiter
    server a jupiter:8080 check
    ServerName jupiter
    ServerAlias jupiter
(ADDRESS = (PROTOCOL = TCP)(HOST = jupiter)(PORT = 1527))
ServerActive=jupiter:10051
/export jupiter(rw)
/srv jupiter(rw,no_root_squash)
/srv jupiter(ro)
    ProxyJump jupiter
creation_host = "jupiter"\t# Linux host-1 6.4.0-default #1 SMP
^* jupiter                       2   6   377    33    +12us[  +18us] +/-   18ms
*jupiter         198.16.0.3       2 u   33   64  377    0.143    0.021   0.008
allowed_hosts=127.0.0.1,jupiter
no_proxy=localhost,127.0.0.1,jupiter
NO_PROXY="localhost, jupiter, host-2.dom1.aaa"
NETCONFIG_NTP_STATIC_SERVERS="host-1 jupiter"
DISPLAY=jupiter:10.0
trap2sink jupiter scrubbed_pass_1
/usr/sap/HA1/HDB10/jupiter/trace/nameserver.trc
jupiter -> [WALLDORF] host-2
host-1 -> [WALLDORF] jupiter
ad_server = jupiter, host-2.dom1.aaa
7 2 * * * root ssh backup@jupiter /usr/local/bin/x
2026-12-21 10:00:01|install|vim|9.1-1|x86_64|root@jupiter|repo|0a1b|
ARRAY /dev/md/0 metadata=1.2 name=jupiter:0 UUID=0a1b2c3d:4e5f6071:8293a4b5:c6d7e8f9
root     pts/0        jupiter            Mon Dec 21 10:00:01 2026   still logged in
root     pts/0    jupiter          10:00    1.00s  0.02s  0.00s -bash
url=jdbc:postgresql://jupiter:5432/shop
url=jdbc:oracle:thin:@jupiter:1521:ORCL
BROKER=amqp://user1:scrubbed_pass_1@jupiter:5672/
DeviceURI smb://DOM1/jupiter/queue1
KAFKA_BROKERS=host-2:9092,jupiter:9092
                "DB_HOST=jupiter",
LOG:  connection received: host=jupiter port=50000
Aborted connection 14 to db: 'shop' user: 'root' host: 'jupiter' (Got an error)
FATAL:  no pg_hba.conf entry for host "jupiter", user "root", database "shop"
{"attr":{"pid":1,"host":"jupiter"}}
# User@Host: root[root] @ jupiter [198.16.0.9]  Id:    12
data       jupiter:/vol/data
HOST    jupiter host-2.dom1.aaa
Host host-2 jupiter
    ServerAlias host-2 jupiter
jupiter - - [22/Dec/2026:10:00:03 +0100] "GET / HTTP/1.1" 200 1 "-" "curl"
      <hostname>jupiter</hostname>
        <address>jupiter</address>
*.* action(type="omfwd" Target="jupiter" Port="514")
action(type="omfwd"\n       Target="jupiter"\n       Port="514")
<fence_event action="reboot" target="jupiter" client="stonith-api" status="success"/>
*                   relay:[jupiter]
"JUPITER"                 40011003 "x"                           "DOM1"
"JUPITER#00" 1671700801 198.16.0.9 64R
B  Connect to HA1 as SAPABAP1 with hdbuserstore on jupiter:30015
"HOST-2"               c0001000 "JUPITER"                    "DOM1"
Export list for host-1:\n/export/data (everyone)\n/srv/home    host-2.dom1.aaa,jupiter
All mount points on host-1:\nhost-2:/export/data\njupiter:/srv/home
M  ThInit: running on host jupiter
  get_dc_list: preferred server list: "host-2.dom1.aaa, jupiter"
Failed Resource Actions:\n  * rsc_monitor_20000 on jupiter 'not running' (7): call=41, status='complete'
router_id jupiter
visible_hostname jupiter
sysname jupiter
certname = jupiter
wsrep_node_name = "jupiter"
wsrep_cluster_address = "gcomm://host-2,jupiter,198.16.0.5"
remote jupiter 1194
verify-x509-name "jupiter" name
proxy = jupiter:8080
  BrowsePoll jupiter:631
  Allow jupiter
    Deny from host-2 jupiter
    Require host jupiter
Match Host jupiter
    ProxyJump user1@jupiter
Host host-2 mars jupiter *.dom1.aaa\n    Port 22
Host_Alias WEB = host-2, jupiter
Server=198.16.0.5,jupiter
password server = host-2.dom1.aaa jupiter
netbios aliases = HOST-2 JUPITER
mydestination = $myhostname, localhost.$mydomain, jupiter
*	smtp:jupiter
*.* @@jupiter:514
*.info;mail.none @jupiter
laser|Laser7:rm=jupiter:rp=laser:
DHCLIENT_HOSTNAME_OPTION='jupiter'
DHCLIENT_CLIENT_ID='jupiter'
 No Proxy: jupiter,localhost
jupiter:5000/shop/api       1.4.2     0a1b2c3d4e5f   3 weeks ago   512MB
            "ExtraHosts": [\n                "host-2:198.16.0.8",\n                "jupiter:198.16.0.9"\n            ],
 Total Memory: 15.5GiB\n Name: jupiter\n ID: x
      <host name='jupiter' port='6789'/>
      <host mac='00:1A:2B:00:00:07' name='jupiter' ip='198.16.0.9'/>
root=/dev/nfs ip=198.16.0.9::198.16.0.1:255.255.255.0:jupiter:eth0:none nfsroot=host-2:/x quiet
root=/dev/nfs ip=dhcp nfsroot=jupiter:/srv/root quiet
jupiter:6789:/  /mnt/ceph  ceph  name=user1  0  0
host-2:/vol1  /mnt/gluster  glusterfs  defaults,backupvolfile-server=jupiter  0  0
            X509v3 Subject Alternative Name: DNS:host-2.dom1.aaa, DNS:jupiter, IP Address:198.16.0.9
DATA FILE       : /usr/sap/HA1/home/.hdb/jupiter/SSFS_HDB.DAT
 HA1|  10|       HDB10|        jupiter|753, patch 1036, changelist 2183478|          /usr/sap/HA1/HDB10/exe
v4 CB0071F7  801   1 jupiter
[    12.346] Current Operating System: Linux jupiter 5.14.21-150500.55.91-default #1 SMP PREEMPT_DYNAMIC
root 1601 0.0 ssh -N -L 5432:jupiter:5432 user1@host-2
0 2 * * * /usr/bin/mysqldump -h jupiter -u user1 shop
*/5 * * * * user1 /opt/x/check_db.pl -H jupiter
0 1 * * * nc -z jupiter 443 || logger down
0 1 * * * ping -c1 jupiter >/dev/null
0 1 * * * ssh -i /root/.ssh/id_x jupiter /opt/x.sh
0 1 * * * /usr/bin/ssh -q -i id_x -l user1 jupiter /opt/x.sh
0 1 * * * ping -I eth0 -c 1 jupiter
0 1 * * * scp /tmp/x jupiter:/data/
0 1 * * * /opt/x/run --server jupiter
/usr/bin/mount.cifs //jupiter/data /mnt -o user=user1
/opt/tivoli/tsm/client/ba/bin/dsmc sched -se=jupiter
java -Xmx2048m -Dcom.example.node=jupiter -jar x.jar
            "Cmd": [\n                "psql",\n                "-h",\n                "jupiter"\n            ],
        "Path": "/usr/bin/mysql", "Args": [ "-h", "jupiter" ],
+ : user1 : jupiter 198.16.0.3
r0 role:Primary\n  disk:UpToDate\n  jupiter role:Secondary
  host jupiter;
| SCRUBBED_LOGIN_1 | jupiter | 2026-12-01 10:00:00 | 2026-12-22 08:00:00 | SLES/15.5/x86_64 |
Target: iqn.2003-01.org.linux-iscsi.jupiter.x8664:sn.0a1b2c3d4e5f
automountInformation: -rw jupiter:/export/home/user1
1001 cwd DIR 0,40 512 2 /home/user1/x (jupiter:/export/home/user1)
2026-12-20 10:00:01 <1> host-1(4242) [Ruby] network/dns.rb(write):100 Hostname: jupiter Domain: dom1.aaa
@daily root ssh jupiter uptime
0 3 * * mon-fri ntpdate jupiter
0 2 * * * root scp /tmp/a host-2:/tmp/ && ssh jupiter /bin/true
*/5 * * * * root showmount -e jupiter 2>/dev/null
*/5 * * * * root sh -c "ping -M do -s 1472 -c 1 jupiter"
            "Cmd": [\n                "/bin/sh",\n                "-c",\n                "ssh jupiter uptime"\n            ],
ExecStart=/bin/bash -c 'while true; do ssh jupiter uptime; sleep 60; done'
ExecStart=/bin/sh -c 'if [ -e /x ]; then ssh jupiter uptime; fi'
  1001  ssh jupiter
host-1:~ # telnet jupiter 25
root      1601  0.0  0.1  12345   678 ?        S    10:00   0:00 ssh jupiter -N
    ProxyCommand ssh -W %h:%p jupiter
    ProxyCommand ssh jupiter nc %h %p
    ProxyCommand nc -X connect -x jupiter:8080 %h %p
0 1 * * * ipmitool -I lanplus -H jupiter -U user1 chassis status
0 1 * * * fence_ipmilan -a jupiter -l user1 -S /root/pw.sh -o status
0 1 * * * hdbsql -n jupiter:30015 -U BACKUP "select 1"
0 1 * * * openssl s_client -connect jupiter:443
0 1 * * * smbclient -L //jupiter -N
0 1 * * * rpcinfo -p jupiter
0 1 * * * snmpwalk -v 2c -c scrubbed_pass_1 jupiter sysDescr
0 1 * * * curl -s jupiter:8080/health
0 1 * * * hdbnsutil -sr_register --remoteHost=jupiter --remoteInstance=00
0 1 * * * sapcontrol -host jupiter -nr 00 -function GetProcessList
0 1 * * * crm node standby jupiter
0 1 * * * zabbix_sender -z jupiter -k x -o 1
0 1 * * * sqlcmd -S tcp:jupiter,1433 -E -Q "select 1"
server jupiter nts
server jupiter xleave
pool jupiter maxsources 3
server jupiter version 3
    server jupiter;
    server jupiter weight=5 max_fails=3;
upstream shop { server host-2; server jupiter backup; }
    server_name host-2 jupiter;
destination logs { udp("jupiter" port(514)); };
destination logs { network("jupiter"); };
*.* :omrelp:jupiter:2514
\thosts allow = 127. jupiter EXCEPT 198.16.0.9
mon_initial_members = host-2, jupiter
mon host = host-2,jupiter
smtpd_milters = inet:jupiter:11332
smtp_fallback_relay = [host-2]:587, [jupiter]:587
 Insecure Registries:\n  jupiter:5000\n  127.0.0.0/8\n Live Restore Enabled: false
    "insecure-registries": ["host-2:5000", "jupiter:5000"],
registries = ['host-2:5000', 'jupiter:5000']
spring.kafka.bootstrap-servers=host-2:9092,jupiter:9092
discovery.seed_hosts: ["host-2", "jupiter:9300"]
discovery.seed_hosts:\n   - host-2\n   - jupiter:9300
node.name: jupiter
domain dom1 server jupiter
    log jupiter:514 local0
server.1=jupiter:2888:3888
    LocalForward 5432 jupiter:5432
    <Connector port="8080" proxyName="jupiter" proxyPort="443"/>
      <Host name="jupiter"  appBase="webapps">
   TCPServeraddress   jupiter
   NODename           jupiter
CLIENT_NAME = jupiter
\thost_name\thost-2,jupiter
\tparents\tjupiter
server = host-2:9997, jupiter:9997
HOMEHOST jupiter
0 1 * * * PGHOST=jupiter pg_dump shop
   smtp_server jupiter
rocommunity scrubbed_pass_1 jupiter
NTP=host-2 jupiter
  server-name "jupiter";
 Inst Info : HA1 - 01 - jupiter - 753, patch 1200, changelist 2188822
[system_replication_hostname_resolution]\n198.16.0.9 = jupiter\n[system_replication]
HANodes: host-2, jupiter
send host-name "jupiter";
root     pts/0    jupiter          Tue10    1.00s  0.11s  0.01s -bash
root     pts/0    jupiter          21Dec26  1.00s  0.11s  0.01s -bash
root     ssh:notty    jupiter          Wed Dec 23 08:01 - 08:01  (00:00)
tcp        0      0 host-1:ssh              jupiter:51514           ESTABLISHED
udp        0      0 jupiter:ntp             0.0.0.0:*
jupiter                  ether   52:54:00:aa:bb:cc   C                     eth0
jupiter (198.16.0.9) at 52:54:00:aa:bb:cc [ether] on eth0
default         jupiter         0.0.0.0         UG    0      0        0 eth0
sshd    1234 root    3u  IPv4  12345      0t0  TCP host-1:ssh->jupiter:51514 (ESTABLISHED)
host/jupiter/hostActualRoles=worker
service/jupiter/30007/SHIPPED_LOG_POSITION_TIME=2026-12-22 10:00:01
mapping/host-1=SITEB/jupiter
primary_masters=jupiter
SAPLOCALHOST, string, jupiter
host-2,jupiter,host-3:/ /mnt/ceph ceph name=admin,_netdev 0 0
jupiter,host-2:/ on /mnt/ceph type ceph (rw,relatime,name=admin,acl)
host-2:6789,jupiter:6789,host-3:6789:/ on /mnt/ceph type ceph (rw,relatime)
admin@.cephfs=/ /mnt/ceph ceph mon_addr=host-2:6789/jupiter:6789,_netdev 0 0
jupiter:/ /mnt nfs4 defaults 0 0
sales  -ro  jupiter,host-2:/vol/sales
plans  -ro  host-2(1),jupiter(2),host-3(3):/vol/plans
plans  -ro  host-2(1),jupiter(2):/vol/plans
host-3:/gv0 /mnt/gv0 glusterfs defaults,_netdev,backup-volfile-servers=host-4:jupiter 0 0
mongo.uri=mongodb://host-5:27017,jupiter:27017/crm?replicaSet=rs0
pg.url=jdbc:postgresql://host-6,jupiter/crm
hana.url=jdbc:sap://host-7:30015;jupiter:30015/
KEY DEFAULT\n  ENV : host-8:30013;jupiter:30013
 12  hdbuserstore SET DEFAULT "host-8:30013;jupiter:30013@XYZ" SYSTEM scrubbed_pass_1
discovery.zen.ping.unicast.hosts: ["host-2", "jupiter"]'''.split('\n')
# what is typed and pasted into a ticket
HOST_TOOLS = r'''PING jupiter (198.16.0.9) 56(84) bytes of data.
PING jupiter(jupiter (3fff::9)) 56 data bytes
64 bytes from jupiter (198.16.0.9): icmp_seq=1 ttl=64 time=0.345 ms
From jupiter (3fff::9) icmp_seq=1 Destination unreachable: Address unreachable
--- jupiter ping statistics ---
jupiter is alive
jupiter : [0], 64 bytes, 0.34 ms (0.34 avg, 0% loss)
traceroute to jupiter (198.16.0.9), 30 hops max, 60 byte packets
 2  * jupiter (198.16.0.9)  0.345 ms *
12:  jupiter                                               0.345ms reached
  1.|-- jupiter                    0.0%    10    0.3   0.4   0.2   0.6   0.1
jupiter has address 198.16.0.9
jupiter has IPv6 address 3fff::9
jupiter mail is handled by 10 host-1.
9.0.16.198.in-addr.arpa domain name pointer jupiter.
9.0.16.198.in-addr.arpa\tname = jupiter.
Name:\tjupiter\nAddress: 198.16.0.9
Server:\t\tjupiter\nAddress:\t198.16.0.9#53
;; SERVER: 198.16.0.53#53(jupiter) (UDP)
;; SERVER: 3fff::53#53(jupiter)
jupiter (198.16.0.9) at 00:1A:2B:00:00:07 [ether] on eth0
jupiter (198.16.0.9) at <incomplete> on eth0
jupiter                  ether   00:1A:2B:00:00:07   C                     eth0
jupiter                          (incomplete)                              eth0
Nmap scan report for jupiter (198.16.0.9)
Nmap scan report for jupiter
Export list for jupiter:
Client connecting to jupiter, TCP port 5001
Connecting to host jupiter, port 5201
Connection to jupiter failed (Error NT_STATUS_IO_TIMEOUT)
lpstat: Unable to connect to jupiter: Connection refused
connect to jupiter (198.16.0.9): No route to host
Received: from jupiter (jupiter [198.16.0.9])
Received: from unknown (HELO jupiter) (198.16.0.9)
\tby jupiter (Postfix) with ESMTP id 4F2A1
220 jupiter ESMTP Postfix
Reference ID    : C6100009 (jupiter)
Reference ID    : 198.16.0.9 (jupiter)
server jupiter, stratum 2, offset 0.000123, delay 0.02567
ESTAB      0      0            host-1:ssh             jupiter:51514
tcp   LISTEN 0      128          jupiter:http             0.0.0.0:*
Current DC: jupiter (version 2.1.2+20211124-150400.1) - partition with quorum
Node jupiter: standby
  * Node jupiter: online:
  * Online: [ host-1 jupiter ]
 rsc_ip\t(ocf::heartbeat:IPaddr2):\t Started jupiter
  * rsc_ip\t(ocf:heartbeat:IPaddr2):\t Stopping jupiter
  * stonith-sbd\t(stonith:external/sbd):\t Started jupiter
resource rsc_ip is running on: jupiter'''.split('\n')
_USER_LINES = r'''User=jdoesmith
login: jdoesmith
login name: jdoesmith
Enter user-name: jdoesmith
host-1:~ # id jdoesmith
user1@host-1:~> finger jdoesmith
DB_USER=jdoesmith
PGUSER="jdoesmith"
DISPLAYMANAGER_AUTOLOGIN="jdoesmith"
  User jdoesmith
    Require user jdoesmith
jdoesmith hard core unlimited
802-1x.identity:                        jdoesmith
connection.permissions:                 user:jdoesmith
            "User": "jdoesmith",
                "DB_USER=jdoesmith",
<user><fullname>jdoesmith</fullname><username>user1</username></user>
  su jdoesmith users
NUUser = jdoesmith
smbclient -L //host-1 -U DOM1/jdoesmith%scrubbed_pass_1
ldapsearch -x -H ldap://host-1 -w scrubbed_pass_1 uid=jdoesmith
[host-1.dom1.aaa]:587 jdoesmith:scrubbed_pass_1
host-1:5432:shop:jdoesmith:scrubbed_pass_1
machine host-1.dom1.aaa login jdoesmith password scrubbed_pass_1
*.info :ommysql:host-1,Syslog,jdoesmith,scrubbed_pass_1
    auth_to_local_names = { jdoesmith = jd }
Aborted connection 14 to db: 'shop' user: 'jdoesmith' host: 'localhost' (Got an error)
ERROR:  role "jdoesmith" does not exist
{"attr":{"principalName":"jdoesmith"}}
username: jdoesmith
 Username: jdoesmith
  USER: jdoesmith
server.satellite.http_proxy_username = jdoesmith
+ : jdoesmith : host-1
- : ALL EXCEPT root jdoesmith : ALL
      <acl_target id="jdoesmith">
    <proxy_user>jdoesmith</proxy_user>
    <userlist>root,jdoesmith</userlist>
0 2 * * * /usr/bin/mysqldump -h host-1 -u jdoesmith shop
0 2 * * * /usr/bin/mysql -h host-1 -ujdoesmith shop
0 1 * * * ipmitool -I lanplus -H host-1 -U jdoesmith chassis status
0 1 * * * fence_ipmilan -a host-1 -l jdoesmith -o status
lftp -u jdoesmith,scrubbed_pass_1 sftp://host-1 -e quit
sqlplus jdoesmith/scrubbed_pass_1@ORCL @/opt/run.sql
db.url=jdbc:oracle:thin:jdoesmith/scrubbed_pass_1@198.16.0.9:1521/shop
dsn=Driver=HDBODBC;ServerNode=198.16.0.9:30015;UID=jdoesmith;PWD=scrubbed_pass_1
mssql=Data Source=198.16.0.9;Initial Catalog=shop;User ID=jdoesmith;Password=scrubbed_pass_1
/usr/bin/python3 /opt/collect.py --user jdoesmith
"Entrypoint": [ "psql", "-U", "jdoesmith", "shop" ],
type=EXECVE msg=audit(1.1:2): argc=3 a0="curl" a1="-u" a2="jdoesmith:scrubbed_pass_1"
host-1:6789:/  /mnt/ceph  ceph  name=jdoesmith,secret=scrubbed_pass_1  0  0
//host-1/x /mnt cifs credentials=/root/.c,uid=jdoesmith,vers=3.0 0 0
    Require user @SYSTEM jdoesmith
AllowUser jdoesmith
DenyUser jdoesmith
email_1@scrubbed.local	jdoesmith
@dom1.aaa	jdoesmith
jdoesmith	email_1@scrubbed.local
    user jdoesmith insecure-password scrubbed_pass_1
    stats auth jdoesmith:scrubbed_pass_1
nss_initgroups_ignoreusers root,ldap,jdoesmith
0x00000000 32768      jdoesmith  600        524288     2          dest
postgres  1800  0.0 postgres: jdoesmith shop 198.16.0.7(53211) idle
MAILTO=email_1@scrubbed.local,jdoesmith
rwuser jdoesmith
rouser jdoesmith priv
createUser jdoesmith SHA scrubbed_pass_1 AES
WIRELESS_WPA_IDENTITY='jdoesmith'
        identity="jdoesmith"
User_Alias OPS = user1, jdoesmith
	valid users = DOM1+jdoesmith
-rw-r--r-- 1 DOM1/jdoesmith DOM1/domain_users 12 Dec 22 10:00 /srv/x
DOM1\domain admins:x:70002:DOM1\jdoesmith
job of jdoesmith@host-1 done
to jdoesmith@host-1.sub_0.dom1.aaa-old
back up to jdoesmith@198.16.0.7 and
GRANT ALL ON shop.* TO 'jdoesmith'@'host-1'
GET /x?u=%3Djdoesmith%40host-1 HTTP/1.1
From: "jdoesmith"@dom1.aaa
staff:x:1700:user1,EXA+jdoesmith
staff:x:1700:EXA/jdoesmith,user1
EXA\domain admins:x:70002:EXA\jdoesmith
EXA\allowed rodc password replication group:x:70571:jdoesmith
EXA+jdoesmith ALL=(ALL) ALL
EXA/jdoesmith hard nofile 65536
EXA+jdoesmith pts/0 198.16.0.7 Mon Dec 21 08:12 - 09:00 (00:48)
chown EXA/jdoesmith /srv/x
host-1:~ # id EXA+jdoesmith
su - EXA/jdoesmith
owner EXA\jdoesmith
automountKey: jdoesmith
jdoesmith:!:1001:100::/srv:/bin/sh'''.split('\n')
_USER_LOGS = r'''vsftpd[1]: [jdoesmith] OK LOGIN: Client "198.16.0.9"
mysqld[1]: Access denied for user 'jdoesmith'@'localhost' (using password: YES)
postgres[1]: FATAL:  password authentication failed for user "jdoesmith"
su: (to jdoesmith) root on pts/0
sshd[1]: Accepted certificate ID "jdoesmith" (serial 0) signed by ED25519 CA SHA256:x via /etc/ssh/ca.pub
postfix/local[1]: 4F2A1: to=<root@host-1>, orig_to=<jdoesmith>, relay=local, status=sent
hdbindexserver[1]: user JDOESMITH is not authorized
sudo[1]:  user1 : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/usr/bin/chage -l jdoesmith
sudo[1]:  user1 : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/usr/sbin/usermod -c "Jane" -aG wheel jdoesmith
sudo[1]:  user1 : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/usr/bin/id jdoesmith
sudo[1]:  user1 : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/usr/bin/setfacl -R -m g:users:r,u:jdoesmith:rwx /srv
sudo[1]:  user1 : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/usr/sbin/realm join -v -U jdoesmith dom1.aaa
sudo[1]:  user1 : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/usr/bin/net ads join -U jdoesmith%scrubbed_pass_1
sudo[1]:  user1 : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/usr/bin/gpasswd -a jdoesmith wheel
sudo[1]:  user1 : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/usr/bin/loginctl enable-linger jdoesmith
sudo[1]:  user1 : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/usr/bin/smbpasswd -a jdoesmith
sudo[1]:  user1 : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/usr/bin/getent passwd jdoesmith
sudo[1]:  user1 : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/usr/bin/kinit jdoesmith
sudo[1]:  user1 : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/sbin/pam_tally2 -r -u jdoesmith
CROND[1]: (root) CMD (passwd -S jdoesmith | mail root)
CROND[1]: (root) CMD (chown -R jdoesmith:users /srv)
CROND[1]: (root) CMD (chown --quiet jdoesmith /srv)
CROND[1]: (root) CMD (crontab -u jdoesmith -l 2>/dev/null)
CROND[1]: (root) CMD (chage -M 90 jdoesmith 2>/dev/null)
nginx[1]: *5 user "jdoesmith": password mismatch, client: 198.16.0.9
automount[1]: key "jdoesmith" not found in map source(s).
audit[1]: ADD_USER pid=1 uid=0 msg='op=adding user acct="jdoesmith" exe="/usr/sbin/useradd" res=success'''.split('\n')
HOST_SETTINGS, HOST_TOOLS = ([line.replace('\\t', '\t').replace('\\n', '\n') for line in lines] for lines in (HOST_SETTINGS, HOST_TOOLS))
LEFT += [('messages.txt', LOG + line, HOST, 'jupiter') for line in HOST_LOGS]
LEFT += [('etc.txt', line, HOST, 'JUPITER' if 'JUP' in line else 'jupiter') for line in HOST_SETTINGS]
LEFT += [('session.log', line, HOST, 'jupiter') for line in HOST_TOOLS]
# beside its address, and in a sentence
LEFT += [('notes.txt', line, HOST, 'JUPITER' if 'JUP' in line else 'jupiter' if 'jup' in line else 'db21') for line in (
    'the server jupiter (198.16.0.9) hangs', 'from JUPITER [10.1.1.9]', 'jupiter<192.168.1.9>', 'jupiter (3fff::9)', '10.1.1.9 (jupiter)',
    '198.16.0.9   jupiter', '10.1.1.9\tjupiter', '10.1.1.9 jupiter backup',
    'jupiter   10.1.1.9', '"jupiter";"10.1.1.9";"up"', 'jupiter,10.1.1.9,up', '| jupiter | 10.1.1.9 | up |', '10.1.1.9 -> jupiter', '10.1.1.9 = jupiter', 'db21 (10.1.1.9)', 'db21 198.16.0.9', 'db21: 172.16.1.9',
    'db21,100.80.0.9,up', '| db21 | 10.1.1.9 | up |', '"db21": "10.1.1.9"', 'db21 = 10.1.1.9', 'db21/10.1.1.9', '10.1.1.9 -> db21',
    '10.1.1.9 = db21', '10.1.1.9/24 db21', '10.1.1.9;db21;up', 'web 10.1.1.9:443 db21', 'the host db21 is down', 'node "db21" is offline',
    'Unable to connect to db21', 'Lost connection to host db21.', 'Cannot reach db21', 'I logged in to db21 again')]
LEFT += [('samba.txt', '# /etc/samba/lmhosts\n198.16.0.14 JUPITER#20\n', HOST, 'JUPITER'),
         ('notes.txt', 'SUSE Linux Enterprise Server\n\njupiter login: \n', HOST, 'jupiter'),
         ('oracle.log', '(CONNECT_DATA=(SID=ORCL)(CID=(PROGRAM=sqlplus)(HOST=host-1)(USER=jdoesmith)))', USER, 'jdoesmith'),
         ('network.txt', '# /etc/hosts.allow\nsshd: host-2 jupiter\n', HOST, 'jupiter'),
         ('network.txt', '# /etc/hosts\n198.16.0.14 kai\n', HOST, 'kai')]
LEFT += [('messages.txt', LOG + line, DOMAIN, 'example.lab' if 'example' in line.lower() else 'EXA') for line in (
    'sssd_be[1]: Backend is offline; Cannot find KDC for realm "EXAMPLE.LAB"', 'realmd[1]: * Using domain name: example.lab',
    'adcli[1]: joining domain example.lab failed', "adcli[1]: Couldn't authenticate as: user1@EXAMPLE.LAB",
    'nmbd[1]:   HOST-1 is now a local master browser for workgroup EXA on subnet 198.16.0.10',
    'winbindd[1]:   Could not fetch our SID - did we join domain EXA?')]
LEFT += [('etc.txt', line, USER, 'jdoesmith') for line in _USER_LINES]
LEFT += [('dns.txt', 'jupiter\tIN HINFO "PC" "Linux"', HOST, 'jupiter'),
         ('plugin-susemanager.txt', '# /etc/salt/minion_id\njupiter\n', HOST, 'jupiter'),
         ('etc.txt', 'kernel_cmdline="rd.iscsi.initiator=iqn.2010-06.aac.dom10:jupiter"', HOST, 'jupiter'),
         ('fs-iscsi.txt', 'InitiatorName=iqn.1996-04.de.suse:01:jupiter', HOST, 'jupiter'),
         ('fs-iscsi.txt', 'Target: iqn.2010-06.aac.dom13:jupiter.lun_7', HOST, 'jupiter.lun_7'),
         ('plugin-susemanager.txt', 'Accepted Keys:\nhost-2.dom1.aaa\njupiter\nDenied Keys:\nUnaccepted Keys:', HOST, 'jupiter'),
         ('sssd.txt', "   *  Trying to resolve SRV record of '_ldap._tcp.Jupiter._sites.dom1.aaa'", DOMAIN, 'Jupiter'),
         ('docker.txt', '"maintainer": "Jane Doesmith <email_1@scrubbed.local>",', COMPANY, 'Jane Doesmith'),
         ('samba.txt', 'valid users = @"DOM1+Payroll North"', USER, 'Payroll'),
         ('etc.txt', '# /etc/sudoers\n%ABLESALES\\linux-admins ALL=(ALL) ALL', DOMAIN, 'ABLESALES'),
         ('basic-environment.txt', ' Pretty hostname: Example Street 7', COMPANY, 'Example Street 7'),
         ('basic-environment.txt', '        Location: Rack 7, Example Street\n      Machine ID: SERIAL_1', COMPANY, 'Rack 7, Example Street'),
         ('basic-environment.txt', '      Deployment: Example Street 7\n        Location: Rack 7', COMPANY, 'Example Street 7'),
         ('print.txt', '<Printer laser7>\nLocation Room 7, Example Street\nDeviceURI usb://x', COMPANY, 'Room 7, Example Street'),
         ('web.txt', 'subject=C = DE, L = Exampletown, O = Example Trading GmbH, CN = host-1', COMPANY, 'Exampletown'),
         ('security-audit.txt', 'type=EXECVE msg=audit(1.1:2): argc=4 a0="mount" a1="-t" a2="nfs" a3="jupiter:/vol"', HOST, 'jupiter'),
         ('messages.txt', LOG + "ypbind[1]: NIS server for domain 'jupiter' not responding", DOMAIN, 'jupiter'),
         ('y2log.txt', '    <nis_domain>jupiter</nis_domain>', DOMAIN, 'jupiter'),
         ('network.txt', 'NETCONFIG_NIS_STATIC_DOMAIN="jupiter"', DOMAIN, 'jupiter'),
         ('network.txt', "NETCONFIG_NIS_STATIC_DOMAIN_2='jupiter'", DOMAIN, 'jupiter'),
         ('env.txt', 'export COMPANY="Example Trading GmbH"', COMPANY, 'Example Trading GmbH'),
         ('messages.txt', LOG + 'charon[1]: 09[IKE] IKE_SA x[3] established between 198.16.0.1[host-1]...198.16.0.2'
          '[C=DE, O=Example Trading GmbH, CN=host-2]', COMPANY, 'Example Trading GmbH'),
         ('etc.txt', 'syscontact Jane Doesmith <email_1@scrubbed.local>', COMPANY, 'Jane Doesmith'),
         ('etc.txt', 'syslocation Rack 7, Example Street', COMPANY, 'Rack 7, Example Street'),
         ('messages.txt', LOG + 'ansible-user[1]: Invoked with name=user1 comment=Jane Doesmith state=present', COMPANY, 'Jane Doesmith'),
         ('y2log.txt', '{"user1"=>{"uid"=>"user1", "cn"=>"Jane Doesmith"}}', COMPANY, 'Jane Doesmith')]
LEFT += [('messages.txt', LOG + line, USER, 'JDOESMITH' if 'JDOE' in line else 'jdoesmith') for line in _USER_LOGS]
LEFT += [('messages.txt', LOG + 'sudo[1]:  user1 : USER=root ; COMMAND=/usr/sbin/' + command, USER, 'Jane Doesmith') for command in (
    'usermod -c "Jane Doesmith" user2', 'useradd -m -c Jane Doesmith user2', 'useradd --comment=\'Jane Doesmith\' -m user2')]
LEFT += [('network.txt', 'search sub_0.dom1.aaa jupiter\nnameserver 198.16.0.53', DOMAIN, 'jupiter'),
         ('network.txt', 'nameserver 127.0.0.53\noptions edns0 trust-ad\nsearch jupiter sub_0.dom1.aaa', DOMAIN, 'jupiter')]
LEFT += [(fname, line.replace('{}', ending), DOMAIN, 'acmepart.' + ending) for ending in ('prod', 'test', 'domain') for fname, line in (
    ('audit.log', "type=USER_LOGIN msg=audit(1767000000.123:78): msg='op=login hostname=acmepart.{} addr=? terminal=ssh res=success'"),
    ('etc.txt', '[domain_realm]\n .acmepart.{} = DOM1.AAA'), ('etc.txt', '  kdc = acmepart.{}'), ('etc.txt', '  kdc = tcp/acmepart.{}:88'), ('etc.txt', 'ad_server = _srv_, acmepart.{}'),
    ('network.txt', 'nameserver 198.16.0.53\nsearch dom1.aaa acmepart.{}'))]


@pytest.mark.parametrize('fname, line, category, name', LEFT)
def test_a_name_the_run_did_not_learn_is_reported(tmp_path, fname, line, category, name):
    findings = _verify(tmp_path, {fname: '#==[ Command ]====#\n' + line + '\n'})
    assert (category, name.lower()) in [(c, v.lower()) for c, v in _names(findings)]
    assert {f['line'] for f in findings if f['value'].lower() == name.lower()} == {2 + line.split(name)[0].count('\n')}


CLEAN = r"""host-1:~ # ls
pacemaker-fenced[1]: notice: Client stonith_admin.12@host-1 wants to fence (off) host-1, pacemaker-controld.7@host-1.1a2b
all@debug or subsystem@priority[,subsyste@priority] LANG=de_DE@euro en@quot root@c578426817f6 nginx@sha256:0a1b
wg-quick@wg0 eth0.100@eth0    UP   user@domain user1@pts/0 user1@notty getty@tty1.service systemd-fsck@dev-sda1.service
#5  0x000055 in go (task=task@entry=0x55d0c0, len=<optimized out>) at a.c:3  malloc@plt SSL_new@OPENSSL_3 memcpy@GLIBC_2.14
org.example.core.StandardContext@1f2e3d4 a.b.Session@c0ffee1 SYSTEMDB@HA1 user+extension@domain postgres@template1 LOG:
postfix/cleanup[1]: 4F2A1: message-id=<20261222080012.4F2A1@host-1> root@host-1 git@host-1:/srv user1@host-1 host/host-1@DOM1.AAA
//DOM1/share /mnt smb://DOM1/pool
# /usr/sbin/useradd -r -c Chrony Daemon -d /var/lib/chrony -U chrony -s /usr/sbin/nologin
# /etc/hostname file is send (same to SLES-11).
#
DHCLIENT6_FQDN_ENABLED=""
# variables, e.g.: NETCONFIG_NIS_STATIC_DOMAIN_1="second".
## This will be used if none is given in the obs://obsrepo/platform URI
#  http://servername/server-info (requires that mod_info.c be loaded).
# KeepAliveTimeout: Number of seconds to wait for the next request from the
# same client on the same connection.
# User "john" should get access from ipv4 net/mask
# the user 'sword' is given access to games (through membership of
#  flags=F user=ftn argv=/usr/lib/ifmail/ifmail -r $nexthop ($recipient)
#  flags=Fq. user=bsmtp argv=/usr/local/sbin/bsmtp -f $sender $nexthop $recipient
#  flags=R user=scalemail argv=/usr/lib/scalemail/bin/scalemail-store
	tls priority = NORMAL:-VERS-SSL3.0
	kdc enable fast = Yes
	kdc force enable rc4 weak session keys = No
	server schannel require seal = Yes
user1@host-1:~> psql
[user1@host-1 ~]$ id
kinit email_1@scrubbed.local
login as: user1
Last login: Never
SSH login: disabled
Allow login: true
Connection to server closed.
Connected to D-Bus.
2026-12-21T14:52:06+00:00 host-1 sshd[2]: Failed password for user1 from 198.16.0.8 port 4 ssh2
%BUILTIN\\administrators ALL=(ALL) ALL
s/[A-Z0-9]\[foo]/x/
ServerAdmin email_1@scrubbed.local
MAILADDR email_1@scrubbed.local
cache_mgr email_1@scrubbed.local
2026-12-21T14:52:06+00:00 host-1 sshd[2]: Failed password for invalid user admin from 198.16.0.8 port 4 ssh2
2026-12-21T14:52:06+00:00 host-1 su[4]: (to hdbadm) root on none
2026-12-21T14:52:06+00:00 host-1 kernel: nfs: server www.sub_0.dom1.aaa not responding
http://host-3:8080/x ldap://localhost/ https://proxy:3128/ http://server/ chrome-extension://abcdefgh/x
Registry: https://localhost.localdomain:5000/v2/
       Copy this into system.local.conf or system.d/*.conf if you want to
https://www.suse.com/ http://download.opensuse.org/ https://www.kernel.org/doc
host-2:/export /mnt nfs4 rw 0 0
//host-2/share on /mnt type cifs (rw)
PATH=/usr/bin:/bin   ioctl(rw) lmdb:/etc/postfix/x
HOSTNAME=host-1
SERVER = yes
use_host = no
Host *
  Server: Apache
server host-1 iburst
server YOUR_SERVER
http://backend/ http://upstream:8080/x http://unix/ http://webproxy:3128 http://proxy_host/ smb://
type=AVC msg=audit(1734858002.123:457): apparmor="DENIED" operation="exec" profile="smbd" name="/usr/lib64/samba/samba-dcerpcd" pid=13 target="samba-dcerpcd"
nfs-server:/export /mnt nfs4 rw 0 0
master: salt-master
User=munge
User=_chrony
User=node_exporter
 1464  1463  0.0  0.6  33764  5772 S    00:00:00 (sd-pam)
<input data-center-target="index" x>
/var/log/samba/log.smbd /var/log/samba/log.wb-DOM1 /var/log/samba/old/log.nmbd
rsc-role="Promoted" role "Started" user = "root"
    server web 198.16.0.4:80 check
  on host-1 {
/srv *(rw,sync) host-2(ro) @clients(rw)
user1@host-2:/srv root@localhost:/x
 1    host-1    running
-rw-r--r-- 1 root root 80 Dec 21 14:51 x
-rw-r--r-- 1 hdbadm sapsys 80 Dec 21 14:51 x
-rw-r--r-- 1 1001 100 80 Dec 21 14:51 x
MAILTO=root
dom1\user1 BUILTIN\users NT AUTHORITY\system
root ALL=(ALL) ALL
user1 host-1 = (root) ALL
app[1]: uid=ab12cd34; UID=af1a2b3c-1111; x
sudo[1]:  user1 : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/usr/bin/chown -R root:root /srv
sudo[1]:  user1 : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/usr/bin/id
sudo[1]:  user1 : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/usr/bin/passwd -S user1
setting /usr/bin/passwd to root:shadow 4755. (wrong permissions 0755)
app[1]: file /usr/bin/passwd is missing, use the useradd command
app[1]: chown failed: transaction id jupiter
passwd - update the authentication tokens
passwd -S shows you what the state of it is right now
Defaults secure_path=/usr/sbin:/usr/bin
log file = /var/log/samba/log.%m
template homedir = /home/%D/%U
    local dirs=($(ls /srv)) names=()
set prefix=(hd0,gpt2)/boot/grub2
%wheel ALL=(ALL) ALL
* soft nofile 4096
@users - nproc 100
user1:x:1001:100:user1:/home/user1:/bin/bash
hdbadm:x:1002:79:SAP HANA Database System Administrator:/usr/sap/HA1/home:/bin/sh
nobody:x:65534:65534:nobody:/var/lib/nobody:/bin/bash
wheel:x:488:user1,root,hdbadm
uid=1001(user1) gid=100(users)
user1 pts/0    198.16.0.7    Mon Dec 21 14:52   still logged in
su - hdbadm -c id
sudo -u postgres psql
rsync -a /x rsync://host-1/mod
0 2 * * * ssh email_1@scrubbed.local cat
InitiatorName=iqn.2026-01.aaa.dom1.sub_0:host-1 iqn.1996-04.de.suse:01:abc iqn.1992-08.com.netapp:sn.1 iqn.2019-03.io.k8s:x iqn.1990-07.com.emulex:x nqn.2014-08.org.nvmexpress:uuid:x
zone "0.0.127.in-addr.arpa" in {
zone "localhost" in {
zone "sub_0.dom1.aaa" in {
zone "." in {
dom2.aab.       IN A    198.16.0.80
workgroup = WORKGROUP
realm = SUB_0.DOM1.AAA
*  issuer: C=US; O=Let's Encrypt; CN=R11
Name: systemd
pf=/usr/sap/HA1/SYS/profile/HA1_ASCS00_host-4 -D
connection.master:                      br-ex
DISPLAYMANAGER_XSERVER="Xorg"
@dba hard nofile 1048576
-rw------- 1 root root 160 2026-12-21 10:00 cache_sub_0.dom1.aaa.ldb
-rw------- 1 root root 160 2026-12-21 10:00 timestamps_sub_0.dom1.aaa.ldb
# /var/log/sssd/sssd_sub_0.dom1.aaa.log
bash 2345 1001 cwd DIR 8,2 4096 123 /home/email_1@scrubbed.local
curl http://host-1-bkp/x http://host-1-mgmt/
nvme-subsys0 - NQN=nqn.1994-11.com.samsung:nvme:PM9A3:2.5-inch:SERIAL_1
db_user = spacewalk
subject=C = DE, O = HA Web Konsole, CN = host-1
issuer=C = US, O = "Starfield Technologies, Inc.", CN = x
issuer=C = US, ST = Utah, L = Lehi, O = "DigiCert, Inc.", OU = ou_1, CN = cn_1
InitiatorName=iqn.1996-04.de.suse:01:0a1b2c3d4e5f
Location: https://host-1.dom1.aaa/x
Location: /login
* Mon Dec 21 2026 packager@suse.com
# (C) 2014 Jane Doesmith <email_3@scrubbed.local>
# Written by Jane Doesmith <email_3@scrubbed.local>
2026-12-21T14:52:06+00:00 host-1 kernel: pps_core: Copyright 2005-2007 Jane Doesmith <email_1@scrubbed.local>
SystemCallFilter=@system-service sethostname
smtp.dom2.aab email_1@scrubbed.local:scrubbed_pass_1
complete -A hostname ping telnet \
	traceroute nslookup
KERNEL=="fuse", MODE="0666", OPTIONS+="static_node=fuse"
198.16.0.144   0x1         0x2         00:1a:2b:00:00:02     *        eth0
user2:x:1003:500:SAP Database Administrator:/oracle/PRD:/bin/csh
<network>
  <name>ovs-network</name>
  <uuid>00000000-0000-4000-8000-000000000001</uuid>
2026-12-21T14:52:06+00:00 host-1 postfix/smtpd[1]: connect from unknown[198.16.0.10]
2026-12-21T14:52:06+00:00 host-1 postfix/smtpd[1]: connect from localhost[127.0.0.1]
2026-12-21T14:52:06+00:00 host-1 mysqld[1]: Access denied for user 'root'@'localhost' (using password: YES)
2026-12-21T14:52:06+00:00 host-1 app[1]: "\\nfoo\\tbar" cannot connect to server: timeout
/usr/sap/HA1/HDB10/exe/hdbindexserver /usr/sap/HA1/HDB10/host-1/trace/x.trc
no_proxy=localhost,127.0.0.1,.dom1.aaa,198.16.0.0/16,169.254.169.254
search for a name
User=root
USER=root
User name
server {
DISPLAY=:0
DISPLAY=localhost:10.0
^* host-3                        2   6   377    33    +12us[  +18us] +/-   18ms
*host-3          198.16.0.3       2 u   33   64  377    0.143    0.021   0.008
802-1x.identity:                        --
docker run -v data:/data nginx
tcp        0      0 localhost.localdom:smtp *:*                     LISTEN      0          35841      1722/master
root      1234  0.0  0.1  12345  6789 pts/0    Ssl  08:01   0:00 /usr/bin/x
default         _gateway        0.0.0.0         UG    100    0        0 eth0
/^Reply-To:/ {print}
    log stdout local0
server_name _;
2026-12-21T14:52:06+00:00 host-1 app[1]: connect to server failed
Last login: Never
SSH login: disabled
Resolving dependencies...
Resolving package dependencies (this may take a while)...
kernel: drbd r0/0 drbd1: disk( Diskless -> Attaching )
kernel: drbd r0: Starting worker thread (from drbdsetup [12])
10:00:01.123456 IP6 fe80::1.546 > ff02::1:2.547: dhcp6 solicit
|1|c2FsdA==|aGFzaA== ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI email_1@scrubbed.local
  check_ntlm_password:  Authentication for user [user1] -> [user1] FAILED with error NT_STATUS_WRONG_PASSWORD
dns1=10.1.1.53 gw1: 10.1.1.1 vip1 10.1.1.4 ring0 = 10.1.1.2 type1/10.1.1.3 docker0 172.17.0.1 virbr0 | 192.168.122.1
    "IPv4Address": "172.17.0.2/16", "gateway4": "10.1.1.1" IPADDR_0='10.1.1.9/24' eth1 10.1.1.9/24 10.1.1.9/24 eth0 10.1.1.9 -> ens192
mount -t nfs4 10.1.1.9:/vol /mnt; address (10.1.1.9) gateway [10.1.1.1] peer (198.16.0.9) neighbour <10.1.1.2> TCP [10.1.1.9]:22 via (10.1.1.9)
corosync[1]: [TOTEM ] The network interface [10.1.1.9] is now up. SRC=10.1.1.9 DST=10.1.1.1 LEN=60 10.1.1.9 (unknown) 10.1.1.9 (primary)
10.1.1.9 unreachable
198.16.0.9 is alive
10.1.1.9    reachable
198.16.0.9: Success
***LOG Q0I=> NiPConnect2: 10.1.1.9:3300: connect (111: Connection refused) [/bas/753/src/base/ni/nixxi.cpp 3285]
ListenAddress 10.1.1.9
Listen 10.1.1.9
bindaddress 10.1.1.9
bindnetaddr: 198.16.0.0
interfaces = 198.16.0.9
| 10.1.1.9 | running |
libdb-4_8 10.1.2.3-150000.4 x2 version 10.1.1.9.4 usr1/10.1.1.9.gz
	label fan3 "System FAN2"
	server smb3 encryption algorithms = AES-128-GCM
Reference ID    : 50484330 (PHC0)
Reference ID    : 47505300 (GPS)
Unable to connect to server. Connected to database. Lost connection to backend. host unreachable, node offline, connect to port1 log in to tty1
"""


@pytest.mark.parametrize('line', [
    'the password of the switch is %s now', 'Password reset for bob: new one %s', 'mytool --set passwd %s', 'mytool -p %s h1', "mytool -u bob -p'%s'", 'mytool -P "%s"',
    'mytool login %s', 'the password:\\n%s\\n', 'mytool <<< %s', 'mytool -f <(echo %s)', 'accesskey 0x%s', 'root pw: use %s, please', 'PIN of the token is "%s"', 'community %s on sw1'])
def test_a_word_that_looks_like_a_password(line):
    for word in 'Qx7vB2mK9pLd', 'Suse1234!', 'Tr0ub4dor&3', 'aB3$x.Y_z-9', 'Superuser12', 'user12@Home', 'Winter-2024!', 'My_Secret_2024', 'x9_Kq_7bTz':
        found = unlisted_names('notes.txt', line % word + '\n', set())
        assert [k for k in found if k[0] == SECRET] == [(SECRET, word)], found


@pytest.mark.parametrize('line', [
    'a secret geheim123 for it', 'passwd sommer2026\n', 'the community "hidden7x9" of it'])
def test_a_plain_word_with_digits_right_behind_password(line):
    assert [k[0] for k in unlisted_names('notes.txt', line, set())] == [SECRET]


@pytest.mark.parametrize('line', [
    'password scrubbed_pass_12', 'token: scrubbed_token_7 of host-12', '-p scrubbed_pass_3', 'passed to V4L2Buffer2Type', 'to bypass WPA3Personal',
    'cram-hmac-alg shared-secret after-sb-0pri', 'mount -o username=user13,password=scrubbed_pass_15,domain=DOM36,uid=0', 'the password is too short',
    'password hash SHA512', 'Failed password for user12 from 198.16.0.9 port 51514 ssh2', 'credentialmanager.cc(init_globalCredentials):152 global',
    'ssh -p 2222 host-1', 'Key ID 70af9e8139db7c82', 'KeyRing.cc(readSignatureKeyId):306', 'pam_unix(sshd:auth): authentication failure', 'secret /run/Secrets2/x',
    'sudo[1]: user1 : TTY=pts/0 ; PWD=/home/user1 ; USER=root ; COMMAND=/usr/sbin/crm resource cleanup rsc_SAPHana_S01_HDB00',
    'Password for user1@DOM1.AAA expired', 'kinit: Password for user12@DOM1.AAA: ', 'Password incorrect for host/host-1.dom1.aaa@DOM1.AAA', 'the password user1234 x',
    'Credentials cache: KEYRING:persistent:0:0', "Credentials cache keyring 'persistent:0:krb_ccache_x9YzQ1a' not found", 'token 0x7F3AB9C1',
    '  run-credentials-serial\\x2dgetty\\x40ttyS0.service.mount loaded active mounted /run/credentials/serial-getty@ttyS0.service',
    'After="blockdev@dev-disk-by\\\\x2duuid\\\\x2d1234\\\\x2dDF9B.target" "run-credentials-x.mount" "a\\\\x2dDF9B.target"', r'no credentials for DOM1\Jane2Doe here',
    '<nvpair name="passwd" value="scrubbed_pass_3" id="rsc_st_ipmi_S01_n1-instance_attributes-passwd"/>', 'secret my_app_key2 x',
    'stonith -t external/ipmi userid=user1 passwd=scrubbed_pass_3 -T status rsc_SAPHana_S01_HDB00',
    '2680: ="csrf-token" content="Qx7vB2mK9pLdQx7vB2mK9pLd"', '1340: ty_token" value="Qx7vB2mK9pLd==" />', 'PasswordAuthentication yes', 'token=%{TOKEN}', 'password="$dbPassword"', 'community public', 'pwm1Enable2 x'])
def test_no_word_that_looks_like_a_password(line):
    assert [k for k in unlisted_names('notes.txt', line + '\n', set()) if k[0] == SECRET] == []


@pytest.mark.parametrize('word', IN_DOUBT)
def test_a_word_behind_the_login_that_may_be_a_password(word):
    for line in 'db user=user1:%s', 'x --user "user1:%s" h', '["x", "--user", "user1:%s"]', "login='user1:%s'":
        found = unlisted_names('notes.txt', line % word + '\n', set())
        assert [k for k in found if k[0] == SECRET] == [(SECRET, word)] or 'login' in line and (SECRET, word) in found, found
    # behind the option of a container stands the group
    for line in 'podman run -d --user user1:%s x', '["docker", "run", "--user", "user1:%s", "x"]', 'chown --user=user1:%s /x':
        assert [k for k in unlisted_names('notes.txt', line % word + '\n', set()) if k[0] == SECRET] == []
    for line in 'podman ps; x --user user1:%s', 'podman ps | x --user user1:%s':
        assert [k for k in unlisted_names('notes.txt', line % word + '\n', set()) if k[0] == SECRET] == [(SECRET, word)]


@pytest.mark.parametrize('line', [
    'Dec 27 10:32:11 h1 podman[7]: db user=user1:%s failed', 'Dec 27 10:32:11 h1 podman[7]: x --user user1:%s', 'Dec 27 10:32:11 h1 podman: x --user user1:%s',
    'podman run x db_user=user1:%s', 'docker run x wget --user user1:%s', 'docker run --rm -v /a:/b x wget --user user1:%s', '["docker", "exec", "x", "wget", "--user", "user1:%s"]',
    'ls /var/lib/docker/x --user user1:%s', '- docker\n- run\n- x\n- wget\n- --user\n- user1:%s'])
def test_a_word_behind_the_login_of_another_program_than_the_container(line):
    found = unlisted_names('notes.txt', line % 'sommerwind' + '\n', set())
    assert [k for k in found if k[0] == SECRET] == [(SECRET, 'sommerwind')]


@pytest.mark.parametrize('line', [
    '/usr/bin/docker run -d -v /a:/b --name x -e "A=b c d" --user user1:%s x', 'podman --root /x run --label a,b --user "user1:%s" x', 'docker exec -it --user=user1:%s x sh',
    'docker run -d \\\n  --name x \\\n  --user user1:%s \\\n  x', 'a0="docker" a1="run" a2="-v" a3="/a:/b" a4="--user" a5="user1:%s" a6="x"', '"Cmd": [\n  "docker",\n  "run",\n  "--user",\n  "user1:%s"\n]',
    '- podman\n- run\n- --user\n- user1:%s\n- x', '"x": "[\\"docker\\", \\"run\\", \\"--user\\", \\"user1:%s\\"]"', 'Dec 27 10:32:11 h1 sudo[7]: bob : COMMAND=/usr/bin/podman run --user user1:%s x'])
def test_the_group_behind_the_option_of_a_container(line):
    assert [k for k in unlisted_names('notes.txt', line % 'sommerwind' + '\n', set()) if k[0] == SECRET] == []


@pytest.mark.parametrize('group','''nogroup haclient asmadmin asmdba asmoper maildrop postdrop systemd-journal systemd-coredump trusted dialout input
                                   render kmem cdrom ssh_keys sgx lock modem'''.split())
def test_a_group_of_the_system_is_no_password(group):
    for line in 'x --user nobody:%s', 'user=nobody:%s':
        assert [k for k in unlisted_names('notes.txt', line % group + '\n', set()) if k[0] == SECRET] == []
        assert (SECRET, group + '7x') in unlisted_names('notes.txt', line % (group + '7x') + '\n', set())


def test_a_password_behind_the_login_is_reported_once(tmp_path):
    assert _names(_verify(tmp_path, {'a.txt': 'db user=user1:Qx7vB2mK9pLd\n'})) == [('password value', 'db user=user1:Qx7vB2mK9pLd')]


@pytest.mark.parametrize('line', NO_LOGINS + [
    'user=user1:scrubbed_pass_2', 'user=user1:users', 'user=oracle:dba', 'user=oracle:oinstall', 'user=user1:host-1:5432', 'user=user1:host-1.sub_0.dom1.aaa', 'user=user1:pts/0'])
def test_a_word_behind_the_login_that_is_known_is_none(line):
    assert [k for k in unlisted_names('notes.txt', line + '\n', set()) if k[0] == SECRET] == []


def test_a_password_that_the_patterns_know_is_reported_once(tmp_path):
    found = _verify(tmp_path, {'a.txt': '{"password": "Qx7vB2mK9pLd"}\nx --password Qx7vB2mK9pLe y\nmysql -u root -pQx7vB2mK9pLf db\n'
                                        'secret: Qx7vB2mK9pLg\nthe password is Qx7vB2mK9pLh\n'})
    assert [(f['line'], f['category']) for f in found] == [(n, 'password value') for n in (1, 2, 3, 4)] + [(5, SECRET)]


@pytest.mark.parametrize('fname', ['etc.txt', 'samba.txt', 'messages.txt'])
def test_a_scrubbed_file_is_clean(tmp_path, fname):
    assert _names(_verify(tmp_path, {fname: CLEAN})) == []


def test_the_header_of_a_scrub_and_the_pseudonym_in_a_file_name_are_clean(tmp_path):
    assert _names(_verify(tmp_path, {'members.txt': _SCRUB_INFO_HEADER + 'host-1 host-2\n',
                                     'updates-curl-trace_host-2.txt': 'x\n'})) == []


def test_a_name_is_reported_once_per_file_with_its_count(tmp_path):
    findings = _verify(tmp_path, {'a.txt': 'x\n' + 'http://jupiter/x\n' * 3, 'b.txt': 'http://jupiter/x\n',
                                 'c.txt': 'x\nargc=3 a0="ssh" a1="-v" a2="jupiter"\n'})
    assert [(f['file'], f['line'], f['value'], f['count']) for f in findings] == [
        ('a.txt', 2, 'jupiter', 3), ('b.txt', 1, 'jupiter', 1), ('c.txt', 2, 'jupiter', 1)]


def test_a_name_behind_the_file_name_of_grep_is_reported_once_in_its_line(tmp_path):
    found = _verify(tmp_path, {'x.txt': 'up\n/etc/x.conf:7:server jupiter iburst\n+server saturn iburst\n  5\tserver venus\n'})
    assert [(f['line'], f['value'], f['count']) for f in found] == [(2, 'jupiter', 1), (3, 'saturn', 1), (4, 'venus', 1)]


def test_a_known_name_is_not_reported_twice(tmp_path):
    findings = _verify(tmp_path, {'a.txt': 'http://jupiter/x\n'}, {'hostname': {'Jupiter': 'host-1'}})
    assert _names(findings) == [('hostname', 'jupiter')]


@pytest.mark.parametrize('known, name', [
    ('erp-web02', 'erp-db01'), ('ERP-web02', 'erp-app-db11'), ('erp-web02', 'ERP-17'), ('sapprd01', 'sapprd02'),
    ('sapprd01', 'sappqa17'), ('web01', 'web02'), ('erp01-app02', 'erp03-db11'), ('l1234app01', 'l1299app07'),
    ('erp01-prd', 'erp02-prd'), ('test-erp-web02', 'test-erp-db01'),
])
def test_a_name_built_like_a_known_host_is_reported(tmp_path, known, name):
    findings = _verify(tmp_path, {'messages.txt': LOG + f'app[1]: /srv/{name}: gave up on {name}, (1)\n'},
                       {'hostname': {known: 'host-1'}})
    assert [(f['category'], f['value'], f['count']) for f in findings] == [(HOST, name, 2)]


@pytest.mark.parametrize('line, said', [
    ('kolibri,sub_1.sub_0.dom1.aaa,198.16.0.17', ['kolibri']), ('node kolibri is slow', ['kolibri']), ('Kolibri: up', ['Kolibri']),
    ('docs corp www mail are words, kolibris and kolibri-x too', []), ('kolibri.sub_0.dom1.aaa', ['kolibri']),
    ('No such file or directory: LICENSE of the user community', []), ('the wombat is slow', ['wombat'])])
def test_the_first_word_of_a_name_that_was_replaced_is_a_host_too(tmp_path, line, said):
    names = ['kolibri.corp.example.com', 'corp.example.com', 'example.com', 'www.example.com', 'mail.example.com', 'license.example.com',
             'directory.corp.example.com', 'wombat.oracle.com', 'community.oracle.com', 'oracle.com', 'wombat.example.org', 'example.org']
    known = {name: f'sub_{n}.dom1.aaa' for n, name in enumerate(names)}
    assert [f['value'] for f in _verify(tmp_path, {'x.txt': f'up\n{line}\n'}, {'domain': known})] == said
    # with a host of its own, the domains of others say nothing
    known['web01.prod.example.com'] = known['prod.example.com'] = 'sub_12.dom1.aaa'
    assert [f['value'] for f in _verify(tmp_path, {'x.txt': f'up\n{line}\n'}, {'domain': known, 'hostname': {'web01': 'host-1'}})] \
        == [name for name in said if name != 'wombat']


def test_the_first_words_of_a_vendors_names_are_no_hosts():
    assert named_alike([], ['wombat.oracle.com', 'oracle.com']) == []
    assert named_alike([], ['syslinux.zytor.com', 'zytor.com', 'android.googlesource.com', 'googlesource.com']) == []
    assert named_alike([], ['wombat.example.com', 'example.com'])


@pytest.mark.parametrize('known, line', [
    ('erp-web02', 'erp-2026-12-24 erp-web002 erp-web-3.2.01 erp-web-11.4 xerp-web03 erp-web03x erp-x.db04'),
    ('node1', 'node2 node-22'), ('linux-01', 'linux-gnu-64 linux-arm64'), ('sles15sp6', 'sles12sp5 sles-16'),
    ('db2', 'db1 db11'), ('server01', 'service-12 serviceaccount-12'), ('fileserver01', 'file10 files-12'),
    ('kube-node01', 'kube-proxy-x7k42'), ('test-erp-web02', 'test-12 erp-12'), ('web-01', 'web-worker-12'),
    ('host-db01', 'host-7 host-12'), ('jupiter', 'jupiter2'), ('mail.example.com', 'mail1.example-com'),
])
def test_a_word_that_only_begins_like_a_known_host_is_not(tmp_path, known, line):
    assert _verify(tmp_path, {'messages.txt': LOG + f'app[1]: {line}\n'}, {'hostname': {known: 'host-1'}}) == []


def test_the_operator_keeps_a_name(tmp_path):
    assert _verify(tmp_path, {'a.txt': 'http://jupiter/x\n'}, hostname_preserve='jupiter') == []


def test_a_big_file_and_an_archive_member_are_read_too(tmp_path, monkeypatch):
    monkeypatch.setattr(parallel, '_CHUNK_MIN', 4096)
    monkeypatch.setattr(V, '_PIECE', 4096)
    monkeypatch.setattr(V, '_SPLIT_ABOVE', 20000)
    files = {'a.txt': ('x' * 60 + '\n') * 700 + 'http://jupiter/x\n' + ('x' * 60 + '\n') * 700
             + 'http://jupiter/x\n', 'b.txt': 'x\n'}
    serial = _verify(tmp_path, files)
    assert [(f['file'], f['line'], f['count']) for f in serial] == [('a.txt', 701, 2)]
    assert _verify(tmp_path, files, jobs=2) == serial
    with tarfile.open(str(tmp_path / 'x.tgz'), 'w:gz') as tar:
        tar.add(str(tmp_path / 'scrubbed' / 'a.txt'), 'scc/a.txt')
    found = V.verify_scrubbed_folder(str(tmp_path / 'x.tgz'), {}, config=ScrubConfig(), jobs=1)
    assert [(f['line'], f['value'], f['count']) for f in found] == [(701, 'jupiter', 2)]


def test_only_the_mapping_can_be_checked(tmp_path):
    (tmp_path / 'a.txt').write_text('http://jupiter/x\n')
    assert V.verify_scrubbed_folder(str(tmp_path), {}, check_allowlist=False, check_patterns=False,
                                    jobs=1) == []


@pytest.mark.parametrize('switch, section, line', [
    ('obfuscate_hostname', 'hostname', 'http://jupiter/ http://mars9/x'),
    ('obfuscate_username', 'user', 'su - jdoesmith; su - jupiter'),
    ('obfuscate_domain', 'domain', 'zone "example.lab" in {\nx jupiter y'),
])
def test_what_is_switched_off_is_not_reported(tmp_path, switch, section, line):
    files, maps = {'a.txt': line + '\n'}, {section: {'jupiter': 'x'}}
    assert _verify(tmp_path, files, maps)
    assert _verify(tmp_path, files, maps, **{switch: False}) == []


def test_unknown_names_alone_are_a_warning():
    name = {'file': 'a.txt', 'line': 1, 'category': HOST, 'value': 'jupiter', 'count': 1}
    address = dict(name, category='unlisted IPv4', value='192.0.2.1')
    assert [verify_exit(f) for f in (None, [], [name], [name, address])] == [0, 0, 2, 3]


def test_the_listing_shows_each_value_once_and_every_category(tmp_path):
    many = [{'file': 'a.txt', 'line': i, 'category': 'unlisted IPv4', 'value': f'192.0.2.{i % 30}'}
            for i in range(60)]
    name = {'file': 'z.txt', 'line': 7, 'category': HOST, 'value': 'jupiter', 'count': 3}
    out = io.StringIO()
    print_findings(many + [name], 'title', out=out)
    lines = out.getvalue().splitlines()
    first = next(i for i, line in enumerate(lines) if 'z.txt:7' in line)
    assert "3x  [unlisted host name]  'jupiter'" in lines[first]
    assert "2x  [unlisted IPv4]  '192.0.2.0'" in lines[first + 1]
    assert '11 more values' in out.getvalue()


def test_the_name_in_front_of_a_replaced_address(tmp_path):
    fake = 'email_1@scrubbed.local'
    maps = {'state': {'own_domains': ['corp.example.net']}, 'domain': dict.fromkeys(['corp.example.net', 'example.net', 'example.org'], 'dom1.aaa'),
            'email': dict.fromkeys(['mueller@example.net', 'jroe+news@mail.example.net', 'info@example.net',
                                    'jdoe5@corp.example.org', 'her@corp.example.org', 'user2@corp.example.org',
                                    'alerts@example.net', 'servers@corp.example.net', 'no-reply@example.net', 'reg@example.net'], fake)}
    found = _verify(tmp_path, {'app.log': 'job of Mueller done by jdoe5\ninfo: send this to her, jroe_x or user2\n'
                                          '2 alerts: servers down, no-reply, reg 0x7\n'}, maps)
    assert sorted(_names(found)) == [(USER, 'Mueller'), (USER, 'jdoe5'), (USER, 'jroe')], found
    assert [f['line'] for f in found if f['value'] == 'jroe'] == [2]


def test_the_listing_leaves_room_for_what_is_no_name():
    rows = [{'file': 'a.txt', 'line': i, 'category': HOST, 'value': f'jupiter{i}', 'count': 1} for i in range(25)]
    rows += [{'file': 'b.txt', 'line': i, 'category': 'password value', 'value': f'x{i}: 0'} for i in range(32)]
    out = io.StringIO()
    print_findings(rows, 'title', out=out)
    assert out.getvalue().count('[password value]') == 10 and out.getvalue().count(f'[{HOST}]') == 10


def test_a_file_of_etc_without_the_heading_of_supportconfig(tmp_path):
    (tmp_path / 'scrubbed/etc').mkdir(parents=True)
    found = _verify(tmp_path, {'etc/hosts.allow': 'sshd : jupiter\n', 'etc/crontab': '5 2 * * * jdoesmith /opt/x\n'})
    assert sorted(_names(found)) == [(HOST, 'jupiter'), (USER, 'jdoesmith')], found
    assert {f['line'] for f in found} == {1}
    with tarfile.open(str(tmp_path / 'scrubbed/a.tgz'), 'w:gz') as tar:
        tar.add(str(tmp_path / 'scrubbed/etc'), 'x/etc')
    assert len(_verify(tmp_path, {})) == 4


@pytest.mark.parametrize('line', ['iqn.2020-01.' * 10000, '3fff:' * 20000, 'user_name=' + 'a' * 120000, '\nsearch' + ' ' * 40000 + '!',
                                  'erp-' * 30000, 'eyJ' * 40000, 'a@b' + '-c' * 60000, 'a@b-%c$' * 20000, '</fontconfig>' * 9000, '\n# /usr/lib/systemd/x' * 6000, 'name="password" ' * 8000, '(USER=' * 15000,
                                  'orig_to=<' * 20000, 'UID=' * 30000, ' '.join('AKIA%016d' % i for i in range(30000)), '5m' * 90000,
                                  ''.join('Authorization: Basic %s x\n' % b64encode(b'max%d:geheim' % i).decode() for i in range(8000)),
                                  'podman --user a:bc ' * 8000, 'podman run "a ' * 9000 + '--user a:bc', "docker run a' --user a:bcd " * 5000, 'podman, ' * 20 + '- --user\n- a:bcd\n' * 6000, 'x user=a:b' + ':' * 120000 + '_', 'x user=a:' + 'b.' * 60000 + '1', '/usr/share/gnome-shell/extensions/a@b.cd' * 4000],
                         ids=['iqn', 'address', 'login', 'search', 'host', 'token', 'unit', 'units', 'fonts', 'headings', 'tag', 'oracle', 'mail', 'db2', 'keys', 'colour', 'credentials', 'groups', 'runs', 'quotes', 'items', 'colons', 'dots', 'extensions'])
def test_one_long_line_takes_linear_time(tmp_path, line):
    assert takes_linear_time(
        lambda text: _verify(tmp_path, {'messages.txt': LOG + text + '\n'}, {'hostname': {'erp-web02': 'host-1'}}), line)


def test_a_contact_that_ends_in_a_backslash(tmp_path):
    found = _verify(tmp_path, {'basic-environment.txt': 'Phone:\t   +49 30 1234567\\\n'})
    assert _names(found) == [(COMPANY, '+49 30 1234567\\')]


@pytest.mark.parametrize('line, category, value', [
    ('Phone:\t   +49 (0)30 123 45 67', COMPANY, '+49 (0)30 123 45 67'), ('Store ID:\t00471100', COMPANY, '00471100'),
    ('Phone:\t   1234', COMPANY, None), ('Host 20261224', HOST, None),
    (LOG + 'sshd[1]: Accepted publickey for 0815471 from 198.16.0.4 port 22 ssh2', USER, '0815471'),
    (LOG + 'sshd[1]: Accepted publickey for 1000 from 198.16.0.4 port 22 ssh2', USER, None),
    ('drwxr-xr-x 3 165536 165536 4096 Dec 22 10:00 storage', USER, None)])
def test_a_number_that_names_somebody(tmp_path, line, category, value):
    found = _names(_verify(tmp_path, {'basic-environment.txt': line + '\n'}))
    assert (category, value) in found if value else not found


def test_the_way_to_scrub_an_unknown_name_is_told():
    out = io.StringIO()
    name = {'file': 'a.txt', 'line': 1, 'category': HOST, 'value': 'jupiter', 'count': 1}
    show_verify([name], SimpleNamespace(report=True), out=out)
    assert '--hostname' in out.getvalue() and '--keywords' in out.getvalue()
    out = io.StringIO()
    show_verify([dict(name, category='unlisted IPv4')], SimpleNamespace(report=True), out=out)
    assert '--hostname' not in out.getvalue()


def test_names_like_many_hosts_are_looked_for_by_their_beginnings():
    hosts = [a + b + '-db01' for a in 'abcdefg' for b in 'xyz'] + ['2nd-db01']
    alike = named_alike(hosts, ['jupiter.corp.example.com', 'corp.example.com'])
    assert [len(first or ()) for _, first in alike] == [0, 21, 1]           # a digit is nothing to look for
    found = unlisted_names('messages.txt', 'x AX-db07 y 3nd-db02, zz-db01 jupiter bx-db01x', set(hosts), alike)
    assert {name for _, name in found} == {'AX-db07', '3nd-db02', 'jupiter'}


@pytest.mark.parametrize('line', [
    '  `-PUR402C-ASM-G1-L001 (dm-141)', '  |-PUR402C-ASM-G1-L001 (dm-141)',
    'After=systemd-ask-password-console.service YaST2-Second-Stage.service', 'ask-password.path autofs-Mount7@home.service',
    'kernel: Linux version 6.4.0-150700.53.25-default (geeko@buildhost) (gcc (SUSE Linux) 7.5.0)',
    '    $token = lc($token);', '    my $password = trim($line);', '/opt/agent/modules/com.oracle.glcm.common-logging_13.9.4.2.jar (stat: x)', 'binddn cn=user1,ou=ou_1,dc=ldap,DC=dom1,DC=aaa',
    'Before="systemd-fsck@dev-disk-by\\x2dpath-pci\\x2d0000:84:00.0.service"',
    'Before="growpart@dev-disk-by\\\\x2dpath-pci\\\\x2d0000:84:00.0\\\\x2dpart1.target"'])
def test_what_every_system_has_is_no_finding(tmp_path, line):
    assert _names(_verify(tmp_path, {'etc.txt': line + '\n'})) == []


def _found(text, known=(), alike=()):
    return {(category, name) for category, name in unlisted_names('etc.txt', text, set(known), alike)}


CONF, CAT = '#==[ Configuration File ]===========================#\n# %s\n', "#==[ Command ]===#\n# /usr/bin/systemctl cat 'x'\n# %s\n"
UNIT, RULES = '/usr/lib/systemd/system/x.service', '/usr/lib/udev/rules.d/63-x.rules'


@pytest.mark.parametrize('line', [
    r'Before="blockdev@dev-mapper-system\\x2droot.target"', r'"blockdev@dev-mapper-system\\\\x2droot.target"',
    'ENV{SYSTEMD_WANTS}+="mdmonitor@$env{MD_DEVICE}.service"', 'TEST=="/etc/initrd-release", ENV{SYSTEMD_WANTS}+="mdmon@initrd-%c.service"',
    'ENV{SYSTEMD_WANTS}="configure-printer@usb-$env{BUSNUM}-$env{DEVNUM}.service"', 'systemd[1]: supportdemo@host-1.service: Deactivated',
    'systemd[1]: some-unit-name@host-4:12-0000:65:00.0-2147:0.service', 'systemd[1]: some-unit-name@host-4:12-0000:af:00.0.service: up',
    "audit: SERVICE_START msg='unit=getty@tty1 comm=\"systemd\"", "msg='unit=backup-run@host-1 comm=\"systemd\"", '/x/demo@host-1.service.d/a.conf'])
def test_the_name_of_a_template_unit_is_no_login(line):
    assert _found(line + '\n') == set()


@pytest.mark.parametrize('line, names', [
    ('ask jdoesmith@db21.', {'jdoesmith', 'db21'}), ('scp x.service jdoesmith@db21:x.service', {'jdoesmith', 'db21'}),
    ('scp x.service jdoesmith@host-1:db.service', {'jdoesmith'}), ('jdoesmith@host-1:/srv/x.service', {'jdoesmith'}),
    ('jdoesmith@host-1.service-desk', {'jdoesmith'}), ('jdoesmith@host-1 runs x.service', {'jdoesmith'}), ('unit x, jdoesmith@db21 comm', {'jdoesmith', 'db21'}), ('level=info unit=jdoesmith@db21 msg=login', {'jdoesmith', 'db21'}),
    ('# jdoesmith@db21 did this', {'jdoesmith', 'db21'}), ('ENV{SYSTEMD_WANTS}+="x@%k.service", RUN+="/usr/bin/ssh jdoesmith@db21"', {'jdoesmith', 'db21'})])
def test_a_login_beside_a_unit_is_one(line, names):
    assert {name for _, name in _found(line + '\n')} == names


def test_the_options_of_wget_in_a_completion_name_no_login():
    line = 'http-passwd= http-user= ignore-length \\\n proxy-passwd= proxy-user= random-wait \\\n'
    assert unlisted_names('x.txt', line, set()) == {}
    for real in 'http-passwd= http-user=jdoesmith', 'http-user= jdoesmith', 'http-passwd=x http-user= jdoesmith':
        assert (USER, 'jdoesmith') in unlisted_names('x.txt', real + '\n', set())


def test_the_account_in_a_unit_that_a_package_brings():
    user = '[Service]\nUser=demoagent\n'
    for head in CAT, CONF, '%.0s\n# ' + UNIT + '\n':
        assert _found(head % UNIT + user) == set()
    assert _found('# ' + UNIT + '\n' + user) == set()
    for first in UNIT, '/etc/systemd/system/x.service':
        assert _found(CAT % first + '[Unit]\n\n# ' + UNIT + '.d/a.conf\n' + user) == set()
    # in what an administrator adds to it or copies
    jdoe = '[Service]\nUser=jdoesmith\n'
    for text in (CAT % '/etc/systemd/system/x.service' + jdoe, CAT % UNIT + user + '\n# /etc/systemd/system/x.service.d/a.conf\n' + jdoe,
                 CAT % UNIT + user + '# /etc/systemd/system/x.service.d/a.conf\n' + jdoe, CAT % UNIT + user + '\n' + CONF % '/etc/x.conf' + jdoe,
                 CONF % '/etc/systemd/system/x.service' + '# ' + UNIT + '\n' + jdoe, CONF % '/etc/x.service' + '# like\n# ' + UNIT + '\n' + jdoe,
                 CAT % UNIT + user + '\n# /etc/systemd/system/x.service.d/our settings.conf\n' + jdoe,
                 # what an administrator writes below an empty line
                 CONF % '/etc/systemd/system/x.service' + '\n# ' + UNIT + '\n' + jdoe, CONF % '/etc/init.d/boot.local' + '\n# ' + UNIT + '\n' + jdoe,
                 '# /etc/x.service\n\n# ' + UNIT + '\n' + jdoe, CONF % '/usr/lib/systemd/systemd-x --all' + jdoe,
                 CAT % '/usr/local/lib/systemd/system/x.service' + jdoe, jdoe):
        assert _found(text) == {(USER, 'jdoesmith')}, text
    assert _found(CAT % UNIT + 'ExecStart=/usr/bin/ssh jdoesmith@db21\n') == {(USER, 'jdoesmith'), (HOST, 'db21')}
    # the file itself in a tree
    copy = '# ' + UNIT + '\n' + jdoe
    assert {name for _, name in unlisted_names('scc/etc/systemd/system/x.service', copy, set())} == {'jdoesmith'}


def test_the_rules_of_udev_that_a_package_brings():
    names = ['fuse.corp.example.com', 'corp.example.com', 'example.com']
    alike = named_alike([], names)
    rules = 'KERNEL=="fuse[0-9]", MODE="0660"\n# Demo Sm@rtScan Slim\n#   Jane Roe <email_0123456789ab@scrubbed.local>\n'
    assert _found(CONF % RULES + rules, alike=alike) == _found(CONF % RULES[4:] + rules, alike=alike) == set()
    assert _found(CONF % '/etc/udev/rules.d/63-x.rules' + rules, alike=alike) == {
        (HOST, 'fuse'), (HOST, 'rtScan'), (COMPANY, 'Jane Roe')}
    assert _found(CONF % RULES + rules + '\n' + CONF % '/etc/x.conf' + 'jdoesmith@db21\n', alike=alike) == {(USER, 'jdoesmith'), (HOST, 'db21')}


def test_the_target_in_a_file_of_fontconfig():
    fonts = '<!DOCTYPE fontconfig SYSTEM "urn:fontconfig:fonts.dtd">\n<fontconfig>\n <match target="%s">\n  <test target="pattern" name="x"/>\n </match>\n</fontconfig>\n'
    for target in 'font', 'pattern', 'scan':
        assert _found(fonts % target) == set()
    hosts = '<rules>\n <match target="jupiter">\n</rules>\n'
    for text in hosts, fonts % 'font' + hosts, hosts + fonts % 'font', '<fontconfig>\n#==[ Command ]===#\n' + hosts + fonts % 'scan':
        assert _found(text) == {(HOST, 'jupiter')}, text


def test_a_name_of_dbus_is_no_domain():
    assert _found('<allow send_destination="net.hadess.SensorProxy"\n  send_interface="net.hadess.SensorProxy"/>\n') == set()
    assert _found('<allow send_destination="web01.example.de"/>\n') == {(DOMAIN, 'example.de')}


@pytest.mark.parametrize('line', [
    '# [user@laptopA ~]$ ssh -v -N -T -L 5901:localhost:5901 remoteB', '# ask jdoesmith@db21', '; Jane Roe <email_0123456789ab@scrubbed.local>',
    '  # the server jupiter (198.16.0.9)'])
def test_a_comment_that_a_package_brings(line):
    assert _found(CAT % UNIT + '[Unit]\n' + line + '\n') == set()
    assert _found(CAT % '/etc/systemd/system/x.service' + '[Unit]\n' + line + '\n')
    assert _found(line + '\n')


def test_an_option_behind_a_key_file_is_no_password():
    assert _found('ExecStart=/usr/bin/x11vnc -X509Key /etc/vnc/tls.key -X509Cert /etc/vnc/tls.cert\n') == set()
    assert _found('x11vnc -inetd -sslkey /etc/vnc/tls.key -x509cert /etc/vnc/tls.cert\n') == set()
    for line in 'tool -i id.key -tQx7vB2mK9pLd', 'tool --key /etc/r.key -aQx7vB2mK9pLd ping', 'db.key Qx7vB2mK9pLd', 'db.key = -Qx7vB2mK9pLd', 'the key -Qx7vB2mK9pLd':
        assert [category for category, _ in _found(line + '\n')] == [SECRET], line


@pytest.mark.parametrize('ours', ['scrubbed_pass_4b210a3bc123', 'SCRUBBED_SECRET_1', 'SCRUBBED_TOKEN_1', 'SCRUBBED_AWS_SECRET_1'])
def test_our_own_name_does_not_speak_of_a_password(ours):
    assert _found('Device ID [%s] was connected to [0a1b2c3d-1e2f-41a2-83b4-445566a7788b.Prod]\n' % ours) == set()
    for line in 'the pass is [Qx7vB2mK9pLd]', '%s, the secret is Qx7vB2mK9pLd' % ours, 'my_aws_secret then Qx7vB2mK9pLd':
        assert _found(line + '\n') == {(SECRET, 'Qx7vB2mK9pLd')}, line


@pytest.mark.parametrize('switch', [True, False])
def test_the_name_a_run_gave_to_an_sap_system(tmp_path, switch):
    text = 'su - HA1\n/opt/run --sid HA1 --app --user HA1 --host HA1\n'
    assert _verify(tmp_path, {'a.txt': text}, {'sid': {'S01': 'HA1'}}, obfuscate_sap_sid=switch) == []
    # one that it did not replace, one that it left, and hosts
    for maps in {'sid': {'S01': 'HA2'}}, {}, {'sid': {'HA1': 'HA1'}}:
        assert (USER, 'HA1') in _names(_verify(tmp_path, {'a.txt': text}, maps, obfuscate_sap_sid=switch)), maps
    assert (HOST, 'ha1') in _names(_verify(tmp_path, {'a.txt': 'ask jdoesmith@ha1\n'}, {'sid': {'S01': 'HA1'}}, obfuscate_sap_sid=switch))


@pytest.mark.parametrize('line', ['mysql -PWinter7ab', 'connect to 13.9.4.2 x', 'cn=user1,dc=ldap,DC=jupiter,DC=com'])
def test_the_real_thing_beside_it_is_one(tmp_path, line):
    assert _verify(tmp_path, {'etc.txt': line + '\n'})


def test_a_text_is_not_read_once_for_each_of_thousands_of_addresses(monkeypatch):
    persons = named_in_addresses([f'jroe{n:04}@corp.example.com' for n in range(3000)], (), ())
    text = 'copied 7 of 0815 files\n' * 9000 + 'removed /srv/jroe0042 and JROE2999, not xjroe0001\n'
    looked_for = []
    places = fastsub._places
    monkeypatch.setattr(fastsub, '_places', lambda low, literal: looked_for.append(literal) or places(low, literal))
    assert unlisted_names('etc.txt', text, (), (), persons) == {
        (USER, 'jroe0042'): [9001, 1], (USER, 'JROE2999'): [9001, 1]}
    assert len(looked_for) < 300


def test_the_route_of_an_ipv6_network_is_no_account():
    assert _found('3fff:cf0:1234:12::/64 dev eth0 proto kernel\n2001:db8:1234:12::/64\n') == set()
    assert _found('jdoesmith:x:1000:100::/home/x:/bin/sh\nkarlottab:x:1001:100::/:/bin/sh\n') == {(USER, 'jdoesmith'), (USER, 'karlottab')}
