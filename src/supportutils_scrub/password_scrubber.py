# password_scrubber.py
#
# A secret is found by what stands around it: a name (password=x), an option
# (sshpass -p x), a directive (rocommunity x) or a notation of its own
# ($6$salt$hash). secret_spans() says where they are. The scrubber replaces
# what it lists and --verify reports what it still lists, so the two cannot
# drift apart.
import re
from bisect import bisect_right
from itertools import chain
from supportutils_scrub.fastsub import _edited, fold, giter, walk
from supportutils_scrub.scrubber import FAKE_RE, Scrubber, bare_lines, is_pseudonym
from supportutils_scrub.serial_scrubber import _UUID_RE, stands_out

#: Names whose VALUE is a credential wherever it appears. Kept to secrets:
#: an account or an application id is an identifier and is handled by the
#: username and keyword paths, and over-scrubbing a configuration makes it
#: unreadable, which is its own kind of damage. Any word prefix counts
#: (db_password, MYSQL_ROOT_PASSWORD, system_token, wpa_passphrase), which is
#: why the patterns carry no leading \b.
_SECRET_NAMES = (r'password|passwd|passwrd|pswd|passwort|kennwort|passphrase|passcode|secret[_-]?key|secret'
                 r'|token[_-]id(?<=root[_-]token[_-]id)|token|authtok|psk'
                 r'|redis(?:cli)?_auth|masterauth|primaryauth|cak(?<=mka[_-]cak)|basic-auth(?<=--basic-auth)|dockerconfigjson'
                 r'|key(?:(?<=apikey)|(?<=api[_-]key))|pw(?:(?<=bindpw)|(?<=rootpw))')

#: Names that are also ordinary words or name a file, so that their values
#: face more exceptions (_not_a_secret). A key and a code need the word in
#: front of them, looked back for behind the literal the text is searched for.
#: A kernel names its certificates "x signing key: 3fb0...".
_LOOSE_NAMES = (
    r'pass(?<!bypass)(?<!compass)(?<!surpass)(?<!trespass)(?<!xdp_pass)|pwd?|community(?:[ _-]?string)?|credentials?(?![_-]user)'
    r'|erlang_cookie'
    r'|key(?:(?<=(?:api|app|wep)[ ._-]key)|(?<=(?:auth|hmac)[ ._-]key)|(?<=crypt[ ._-]key)|(?<=(?:access|master|secret|shared)[ ._-]key)'
    r'|(?<=(?:account|license|private|session|storage)[ ._-]key)|(?<=signing[._-]key)|(?<=functions[ ._-]key)'
    r'|(?<=(?:activation|encryption)[ ._-]key)|(?<=subscription[ ._-]key)|(?<=(?:access|client|master|shared)key)'
    r'|(?<=(?:account|license|private|session|signing|storage)key)|(?<=(?:activation|encryption)key)'
    r'|(?<=securitykey)|(?<=localizedkey)|(?<=dhchap_key)|(?<=dhchap_ctrl_key)|(?<=wireless_key)|(?<=certificate-key)|(?=[ \t]*[=:][ \t]*aq[a-z0-9+/]{36,40}={0,2}))'
    r'|keys(?:(?<=activation[ ._-]keys)|(?<=api[ ._-]keys))'
    r'|code(?:(?<=regcode)|(?<=reg[ ._-]code)|(?<=registrationcode)|(?<=registration[ ._-]code))'
    # DEPLOY_KEY=, API_TOKENS= of an environment, and ?key= of a URL
    r'|(?P<any>(?:key(?:(?<=_key)|(?<=[?&]key))|_pin|(?:password|(?<!server)token|secret)s)(?==))')

#: A name in the lowercase copy of a text, and the separator when it is
#: key=value or key: value, the shape a configuration file uses, with the key
#: optionally quoted the way JSON writes it. '::' is LDIF's base64 separator.
#: Behind a blank, the words that go on after "password" in a sentence or a
#: log are passed over here: "Failed password for" is on every other line of
#: an ssh log.
_PASSWORD_RE = re.compile(
    r'(?m)(?P<name>(?:' + _SECRET_NAMES + r'|(?P<loose>' + _LOOSE_NAMES + r'))'
    r'(?:[_-]?(?:in|out|hash|old|new|value|base|pbkdf2|(?:en)?crypt(?:ed)?|confirm(?:ation)?|repeat|again)|[_-]?\d{1,2}'
    r'|[_-]?sha(?:(?<=password[_-]sha)|(?<=passwordsha))\d{1,3}'
    r'|(?:[_-](?:prod|dev|test|qa|int|root|admin|system|user|sap\w{0,4}|master|repl\w{0,8})|_db)\d{0,2}(?![a-z0-9_-]))?)'
    r'(?:(?:(?P<kq>\\*["\']|&quot;|%22)[\]}]?|(?P<index>(?::[\w\\:]{1,99})?\]|%5d)(?=[ \t]*=[^=\n]))?[ \t]*'
    r'(?P<sep>=>|:=|::?|=(?!=[ \t"\'$#?]|~[ \t/"\'$#?])|%3[ad]|\\u003[ad])[ \t]*'
    r'|(?=["\'\\>\r(,}]|$|[ \t](?![ \t]*(?:for|from|changed|check|expire[ds]?|authentication|file|is|was|has'
    r'|not|to|and|or|in|on|of|with|the|by)(?=[.,;:)]*(?:[ \t\r]|$)))))')
#: name="passwd" value="...", which is how a cluster configuration carries
#: the credentials its fencing agents authenticate with, and how a container's
#: environment is listed in JSON and YAML. The value may also stand in front.
#: iscsiadm's --name=x --value=y is a directive.
_NAME_LEAD_RE = re.compile(r'(?i)(?<!-)\b(?:name|key)\\*["\']?\s*[=:]\s*\\*["\']?\Z')
_ATTR_PAIR_RE = re.compile(
    r'(?i)(?=\\*["\']|[ \t\r]*[\n,])(?:(?!\bname\b|\n[ \t]*-[ \t])[^<>{}]){0,400}?\b(value)\\*["\']?\s*[=:][ \t]*')
_VALUE_RE = re.compile(r'(?i)\b(value)\\*["\']?\s*[=:][ \t]*')
_NEXT_ITEM_RE = re.compile(r'[<>{}()]|\n[ \t]*-[ \t]')
#: <password type="x">value</password>, <property name="password">value</property>
_TAG_LEAD_RE = re.compile(r'<(?:[\w.-]+:)?\Z')
_TAG_RE = re.compile(r'<([\w:.-]+)[ \t\n][^<>]*\Z')
_WRAPPED_RE = re.compile(r'<([\w:.-]{1,60})[^<>]*>([^<]*)</\1>\Z')
#: "password":"x" within an attribute, a URL or another string
_ENCODED_RE = re.compile(r'(?:&quot;|%22|\\u0022)?((?:(?!%2[26]|\\u002[26])[^\s"\'<>&])+)')
#: PASSWORD 'x' and PASSWORD('x') of a statement
_QUOTED_LEAD_RE = re.compile(r'(?:[ \t]+|[ \t]*\([ \t]*)(?=["\'])')
#: password USER x, of GRUB 2
_GRUB_USER_RE = re.compile(r'[ \t]+(["\']?)(?!-|(?:mismatch|encryption|type|error|failure|hash|policy|method|algorithm|is|was|for)\b)[\w.@-]+\1[ \t]+(?=\S)')
#: define('DB_PASSWORD', 'x')
_DEFINE_RE = re.compile(r'\bdefine\([ \t]*["\']\Z')
#: YAML's block (|, >- and so on) behind a key, or a line break as Salt writes one
_BELOW_RE = re.compile(r'(?:(?P<block>[|>])[-+\d]{0,2})?[ \t\r]*(?:#[^\n]{0,200})?\n([ \t]+)["\']?(\S[^\n]*)')
#: A sentence, a nested key, the user.present of a Salt state
_NO_WORD_RE = re.compile(r'[ \t]|:\Z|\A(?:.|[a-z_]+\.[a-z_]+)\Z')
_YAML_ITEM_RE = re.compile(r'[ \t]*-[ \t]+["\']?\Z')
_YAML_NEXT_RE = re.compile(r'["\']?[ \t]*\r?\n[ \t]*-[ \t]+(?=\S)')
_ENDED_RE = re.compile(r'["\']*[ \t]*;')
#: unicodePwd::IgBhADEA, without the blank that LDIF does not ask for
_LDIF_RE = re.compile(r'(?m)(?=[^\d=\n]{0,99}[\d=])[A-Za-z0-9+/]{8,}={0,2}[ \t\r]*$')
#: The next word of a command line, element of an array or a# of an audit record
_NEXT_ARG_RE = re.compile(
    r'[ \t]+(?:\\\n[ \t]*)?|\\*["\'](?:,\s*|[ \t]+)(?:a\d+=(?=["\'0-9A-F])|(?=\\*["\']))')

#: "bindpw value": the first word of the line, blanks, the secret
_DIRECTIVES = frozenset((
    'bindpw rootpw rootbindpw auth_pass requirepass shared-secret cachemgr_passwd'
    ' rocommunity rwcommunity rocommunity6 rwcommunity6 trapcommunity'
    ' defcommunity defauthpassphrase defprivpassphrase defpassphrase'
    ' defauthmasterkey defprivmasterkey defauthlocalizedkey defprivlocalizedkey tls_keypw'
    ' authldapbindpassword oidcclientsecret oidccryptopassphrase'
    ' primaryauth tls-key-file-pass tls-client-key-file-pass actionlibdbipassword').split())
#: What makes the word after "password" one: FRR, SQL, Apache, .netrc, HAProxy,
#: and the commands that take it as an argument
_BEFORE_RE = re.compile(
    r'(?i)(?:\bneighbor[ \t]+\S+|\b(?P<set>SetEnv|proxy_set_header|fastcgi_param|php_(?:admin_)?value|RequestHeader[ \t]+set'
    r'|http-(?:request|response)[ \t]+(?:set|add)-header|acl[ \t]+\S+)|\bkeys[ \t]+backup'
    r'|\blogin[ \t]+(?!(?:with|by|via|using|and|or|the)\b)\S+(?:[ \t]+account[ \t]+\S+)?'
    r'|(?P<command>\b(?:(?:mysql|mariadb-)admin\b|nmcli\b|ipmitool\b.*[ \t]set|crm\b.*[ \t]set|dsmc[ \t]+set'
    r'|crm_(?:resource|attribute)\b)[^|;]*?)'
    r'|\b(?:create|alter)[ \t]+(?:user|role)[ \t]+\S+(?:[ \t]+with)?|(?P<user>^[ \t]*user[ \t]+\S+))[ \t=]+\Z')
#: what it names is not the word right behind it: ipmitool user set password 2 x,
#: iscsiadm -n node.session.auth.password -v x
_SKIP_RE = re.compile(r'(?:\d{1,2}|0x[0-9a-f]{1,2}|(?:-v|--(?:parameter-)?value)(?=[ \t=]))[ \t=]+(?=\S)')
_BEFORE_WORDS = frozenset(('neighbor', 'login', 'setenv', 'proxy_set_header', 'fastcgi_param', 'php_value', 'php_admin_value',
                           'requestheader', 'user', 'role', 'set', 'set-header', 'add-header',
                           'acl', 'backup'))
_BEFORE_COMMANDS = ('mysqladmin', 'mariadb-admin', 'nmcli', 'crm_')
#: How many words stand between a command and the password it is named after:
#: virsh set-user-password VM USER x, htpasswd -b FILE USER x
_WORDS_BETWEEN = {'set-user-password': 2, 'htpasswd': 2, 'htpasswd2': 2, 'mosquitto_passwd': 2, 'smbpasswd': 1,
                  'shadow.set_password': 1, 'shadow.gen_password': 0, 'wpa_passphrase': 1, 'mkpasswd': 0}
_FLAGS_RE = re.compile(r'(?:[ \t]+-(?:(?:m|salt|C)[ \t]+\S{1,99}|\w+))*')
#: No keys: "chpasswd: x" is a program that says something, "NOPASSWD: x" a rule of sudo
_PROGRAMS = frozenset('chpasswd gpasswd htpasswd mkpasswd slappasswd smbpasswd yppasswd NOPASSWD'.split())
_SUDO_TAG_RE = re.compile(r'=[ \t]*(?:\([^()\n]*\)[ \t]*)?PASSWD\Z')
#: "password": 123456, a number that JSON takes without quotes
_QUOTED_KEY_RE = re.compile(r'(\\*["\'])[ \t]*:[ \t]*\Z')
#: More of them, unless one word follows: passwd, vipw, but not db_passwd, ldappw or ftpPw
_TOOL_RE = re.compile(r'(?:(?<!_)(?i:passwd)|(?i:[a-z](?<!db)(?<!(?:bind|ldap|root|user))(?<!admin)pw)(?<![a-z]P[wW]))\Z')

#: The start of a line that is one pair to its end, also behind grep's file name
_LINE_LEAD_RE = re.compile(
    r'(?:/[^\s:]+:(?:\d+:)?)?[ \t]*(?:[#;]+[ \t]*)?(?:-[ \t]+)?'
    r'(?:(?:export|set|setenv|declare -x)[ \t]+)?\Z')
_WORDS_RE = re.compile(r'[\w \t#./-]*\Z')
#: Where the value of such a line ends early: a comment, ';', the next pair
_CUT_RE = re.compile(
    r'(?<![ \t,;])(?:[ \t]+[#;]|;(?=[ \t]|$)|[ \t,;]+(?=[\w.-]+=(?!=))|,[ \t]*(?=[\w.-]+:[ \t]))')
_SHELL_RE = re.compile(r'[ \t](?:--?[A-Za-z]|/\w|[|&<>])')
_NEXT_PAIR_RE = re.compile(r'(?<![,;])[,;]+(?=[\w.-]+=(?!=))')

_QUOTE_RE = re.compile(r'[ubrUBR]?(\\*["\'])')
_OPEN_QUOTE_RE = re.compile(r'\\*["\']\Z')
#: "bob:secret with blanks"
_LOGIN_LEAD_RE = re.compile(r'(\\*["\'])[\w.@+-]{1,99}:\Z')
#: a string to its closing quote: \" and "" stand for the quote itself
_STRING_RE = {q: re.compile(r'[^%s\\\n]*(?:(?:\\.|%s%s)[^%s\\\n]*)*' % ((q,) * 4)) for q in '"\''}
#: 'it'\''s' and "ab"cd are one word of a command line
_GLUED_RE = re.compile(r'(?=[\w$]|\\?["\'])(?:\\.|\'[^\'\n]*\'|"[^"\n]*"|[^\s\'"\\])*')
#: What ends an unquoted value in a list is what opened its item. A {SSHA}
#: scheme tag is part of the value, and so is a blank behind a backslash.
_ENDS = {'': '', ',': ',', ';': ';', '&': '&#', '?': '&#', '(': ',)', '[': ',\\]', '{': ',}',
         '<': '<', '>': '<', '|': '|', '"': ',;<>)}\\]', "'": ',;<>)}\\]'}
_TOKEN_RE = {k: re.compile(r'(?:\{\w[\w-]*\})?[^\s%s]*(?:(?<=\S\\)[ \t][^\s%s]*)*' % (v, v)) for k, v in _ENDS.items()}
_CLOSERS = {')': '(', ']': '[', '}': '{', '>': '<'}
#: ODBC and JDBC: a value that holds ; is in braces, a brace in it is doubled
_BRACED_RE = re.compile(r'\{(?! )([^{}\n]*(?:\}\}[^{}\n]*)*)\}(?=[;"\']|\s*\Z)')

_WORD = '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_.-'
_BACK = 1000            # how much of its line in front of a secret is looked at

# Commands that take the secret behind an option without a name for it. Found
# by the option: a list of all the commands would be searched for in vain in
# every file. The third field says what part of the argument is the secret:
# all of it, all but only when attached ('-p' alone asks for the password),
# what follows a character, or the argument after it (2). More options with
# another part follow.
_OPTION_RE = re.compile(
    r'[ \t"\']-(?P<opt>-(?:(?:proxy-)?user|proxy-auth|cookie|cert|oauth2-bearer)(?![\w-])|(?:user|hmac)(?![\w-])'
    r'|(?P<flags>[fgiklnsvxLNSZ#]{1,9}(?=[uw]))?[aAcpPrRuUwX]|[bCEkKNsWxyz](?![\w-]))')
_COMMANDS = (
    (r'(?:mysql|mariadb)[\w-]*|7z[ar]?|(?:un)?rar', 'p', 'attached'),
    (r'fence_(?:aws|aliyun)', 's', ''),
    (r'fence_(?:\w*snmp|ifmib|ibmblade|cisco_mds|emerson|intelmodular|ipdu)', 'c p P', ''),
    (r'sshpass|hdbsql|fence_\w+|mongo\w*|cqlsh|spacecmd|mgr-sync|racadm|hponcfg|ilorest|bmc-config|esxcli|rdesktop|user(?:add|mod)|pcs|rabbitmqadmin|az|ncftp\w*|doveadm'
     r'|startrfc|rhnpush|spacewalk-(?:common-channels|clone-by-date)|ipmi(?:power|-\w+)|db2move'
     # their port is a number, that of the other checks is always -p
     r'|check_(?:mysql|pgsql)\w*(?!.{0,200}[ \t]-p[ \t]*\d+(?!\S))'
     r'|(?:podman|docker|buildah|skopeo|nerdctl|oc|helm[ \t]+registry)(?:[ \t]+|["\'][, \t]+(?:a\d+=)?["\'])login', 'p', ''),
    (r'ipa-(?!client)\w+-install', 'p a w', ''),
    (r'ipmitool', 'P k', ''),
    (r'[it]sql|sqsh|sqlcmd|bcp|(?:un)?zip|mosquitto_\w+|kdb5_util', 'P', ''),
    (r'ssh-keygen', 'N P', ''),
    (r'SUSEConnect|registercloudguest|transactional-update[ \t]+register', 'r', ''),
    (r'(?:redis|valkey)-cli', 'a', ''),
    (r'check_snmp[\w.]*', 'C A X x', ''),
    # the proxy of snmpd.conf, not one of a web server
    (r'snmp(?!d\b|trapd\b)\w+|net-snmp-(?:create-v3-user|config)|trapsess|proxy(?=[ \t]+(?:-Cn[ \t]+\S+[ \t]+)?-v)', 'c A X', ''),
    (r'ldappasswd', 'a s w', ''),
    (r'ldap\w+|(?:basic|ext)_ldap_\w+|ds(?:conf|idm|ctl)|kadmin|smbpasswd|ipa-client-install|db2look', 'w', ''),
    (r'openssl[ \t]+[\w-]+', 'k K hmac', ''),
    (r'slappasswd', 's', ''),
    (r'sapgenpse', 'x z', ''),
    (r'pk12util', 'K W', ''),
    (r'curl|etcdctl|ctr(?!.{0,200}[ \t](?:run|exec)\b)', 'u U E -user -proxy-user -cert', ':', 'b -cookie', '=', '-oauth2-bearer', ''),
    (r'ab', 'A P', ':'),
    (r'ncat', '-proxy-auth', ':'),
    (r'nsupdate|dig', 'y', ':'),
    (r'dsm(?:adm)?c', 'p', '='),
    (r'check_http', 'a', ':'),
    (r'lftp|dbmcli|sqlcli|loadercli|xuser', 'u', ','),
    (r'smb(?:client|get|cacls|cquotas|tree)|rpcclient|winexe|wmic|samba-tool|net', 'U -user', '%'),
    (r'wbinfo', 'U a', '%'),
    (r'br(?:backup|archive|restore|recover|connect|space|tools)', 'u', '/'),
    (r'sapcontrol|saphostctrl', 'user', 2),
)
#: What may stand in front of the letter in one word: curl -sku, ldapsearch -xw
_FLAGS = {':': 'fgiklnsvSLNZ#', 'w': 'xLZvn'}
_COMMAND_RE = re.compile(
    r'(?i)(?:(?<![^\s/"\'(\[=`,])|(?<=\bcmd:)|(?<=\bcommand:))(?:' + '|'.join('(%s)' % c[0] for c in _COMMANDS) + r')(?=[\s"\'])')

_COMMAND_HINTS = ('sql', 'mariadb', 'sshpass', 'fence_', 'login', 'ipmi', 'connect', 'cloudguest', '-cli', 'snmp',
                  'ldap', 'curl', 'client', 'winexe', 'wmic', 'net ', 'net"', 'brbackup', 'brarchive', 'brre', 'brspace', 'brtools',
                  'sapcontrol', 'saphostctrl', '7z', 'mongo', 'spacecmd', 'mgr-sync', 'racadm', 'hponcfg', 'ilorest', 'bmc-config', 'esxcli', 'cqlsh', 'sqsh', 'bcp', 'rdesktop', 'useradd',
                  'usermod', 'zip', 'ssh-keygen', 'transactional', 'trapsess', 'proxy', 'dsconf', 'dsidm', 'dsctl',
                  'ipa-', 'ctr ', 'ctr"', 'ab ', 'ab"', 'startrfc', 'rhnpush', 'spacewalk', 'db2',
                  'kadmin', 'openssl', 'check_http', 'lftp', 'dbmcli', 'loadercli', 'xuser', 'pk12util', 'rar ', 'rar"', 'smb', 'samba-tool', 'wbinfo', 'pcs ', 'pcs"', 'rabbitmqadmin',
                  'az ', 'az"', 'ncftp', 'doveadm', 'mosquitto', 'kdb5_util', 'passwd', 'sapgenpse', 'etcdctl', 'ncat', 'nsupdate',
                  'dig ', 'dig"', 'dsm')

# Secrets with no name and no option in front of them.
_BLANK_SECRET_RE = re.compile(
    r'(?im)^[ \t]*(?:#[ \t]*)?(?:masterauth|com2sec(?:6|unix)?[ \t]+(?:-Cn[ \t]+\S+[ \t]+)?\S+[ \t]+\S+'
    r'|(?=trap|inform)[a-z2]{4,6}sink(?:[ \t]+-\w+[ \t]+\S+)*[ \t]+[^\s-]\S*'
    r'|authCommunity[ \t]+[\w,]+|MONITOR[ \t]+[^\s-]\S*[ \t]+\d+[ \t]+[^\s-]\S*)[ \t]+(?=\S)'
    r'|^[ \t]*(?:stats[ \t]+auth[ \t]+[^\s:]+:|tcp-check[ \t]+send[ \t]+AUTH\\ )(?=\S)')
#: The configuration of a router or switch, FRR's too. Behind "enable password" a sentence may
#: go on: there the secret has its kind in front of it (0, 5, 7), or its line ends.
_ROUTER_RE = re.compile(
    r'(?m)^[ \t]*(?:[#!][ \t]*)?(?:'
    r'(?:enable|username[ \t]+(?!(?:and|or)\b)\S+(?:[ \t]+(?:privilege|role)[ \t]+\S+)?)[ \t]+(?:password|secret)'
    r'(?=[ \t]+(?:(?:\d|sha512)[ \t]|(?=[a-z]*[^\sa-z(])\S+[ \t\r]*$))'
    r'|(?:radius|tacacs)-server(?:[ \t]+host[ \t]+\S+(?:[ \t]+[\w-]+[ \t]+\d+)*)?[ \t]+key'
    r'|(?:set[ \t]+snmp|snmp-(?:server|agent))[ \t]+community(?:[ \t]+(?:read|write))?(?:[ \t]+(?:cipher|simple))?'
    r'|snmp-server[ \t]+host[ \t]+\S+(?:[ \t]+(?:trap|inform)s?)?(?:[ \t]+version[ \t]+(?:1|2c))?(?![ \t]+(?:version|traps?|informs?|vrf)\b)'
    r'|crypto[ \t]+isakmp[ \t]+key|ntp[ \t]+authentication-key[ \t]+\d+[ \t]+md5|ip[ \t]+nhrp[ \t]+authentication'
    r'|(?:standby|vrrp)[ \t]+\d+[ \t]+authentication(?![ \t]+md5[ \t]+key-chain)(?:[ \t]+text|[ \t]+md5[ \t]+key-string)?'
    r'|(?:ip[ \t]+ospf|area[ \t]+\S+[ \t]+virtual-link[ \t]+\S+)[ \t]+(?:authentication-key|message-digest-key[ \t]+\d+[ \t]+md5)'
    r'|(?:isis[ \t]+password|(?:area|domain)-password)[ \t]+(?:clear|md5)|ip[ \t]+rip[ \t]+authentication[ \t]+string|key-string'
    r')(?:[ \t]+(?:\d|sha512)(?=[ \t]))?[ \t]+(?=\S)')
#: The next word of a command, not the next command or a redirection
_NEXT_WORD = r'(?<![;|&])[ \t]+(?=[^\s-])(?![12&]?[<>]|[;|&])'
#: The word after these words of a command line
_ARGUMENT_RE = re.compile(
    r'(?i)\b(?:samba-tool[ \t]+user[ \t]+(?:create|add)[ \t]+\S{1,99}'
    r'|rabbitmqctl[ \t][^\n|;]{0,99}?(?:add_user|change_password|authenticate_user)[ \t]+\S{1,99}'
    r'|(?:db2[ \t]["\']?(?:connect|attach|backup|restore)[ \t][^\n|;]{0,99}?|connect to \S{1,99})[ \t]user[ \t]+\S{1,99}[ \t]+using'
    r'|smbclient[ \t]+["\']?(?://|\\\\)\S{1,200}|dsmc[ \t]+set[ \t]+pa\w*[ \t]+\S{1,99}|sentinel[ \t]+auth-pass[ \t]+\S{1,99}'
    r'|ipmitool[ \t][^\n|;]{0,99}?lan[ \t]+set[ \t]+\d{1,2}[ \t]+snmp|racadm[ \t][^\n|;]{0,199}?(?:password|community)(?:[ \t]+-i[ \t]+\d{1,2})?'
    r'|setcookie|secret-set-value[ \t]+(?:--secret[ \t]+)?[\w-]{1,99}(?:[ \t]+--base64)?'
    r'|aws[ \t][^\n|;]{0,99}?configure[ \t]+set[ \t]+\S{0,99}(?:secret_access_key|session_token))' + _NEXT_WORD)
#: The same: more than 20 beginnings in one pattern are not searched for (fastsub.py)
#: (isql -v DSN USER x of unixODBC: the one of Sybase has other capital options than -L, and no words behind them.)
_ARGUMENT2_RE = re.compile(
    r'(?i)\b(?:cibsecret(?:[ \t]+-\S+)*[ \t]+set(?:[ \t]+-\S+)*(?:[ \t]+[^\s-]\S{0,99}){2}|ansible-vault[ \t]+encrypt_string|vault[ \t]+operator[ \t]+unseal'
    r'|net[ \t]+(?:(?:rpc|ads)[ \t]+password|(?:rpc[ \t]+)?user[ \t]+add)[ \t]+[^\s-]\S{0,99}|isql(?:[ \t]+-(?-i:[a-z\dL])\w*)+(?:[ \t]+[^\s-]\S{0,99}){2}'
    r'|(?:redis|valkey)-cli[ \t](?:[^\n|;]{0,99}?[ \t])?(?:config[ \t]+set[ \t]+(?:requirepass|masterauth|primaryauth|tls-(?:client-)?key-file-pass)|auth(?:[ \t]+[^\s-]\S{0,99}(?=[ \t]+[^\s;|&<>-]))?)'
    r'|wpa_cli[ \t][^\n|;]{0,99}?(?:set_network[ \t]+\d+[ \t]+(?:psk|password)|password[ \t]+\d+))' + _NEXT_WORD)
#: What reads a password from its input: these commands, and any other by its option
_READERS = (r'(?<!etc/)(?:(?:(?:ch|ht|mk|smb|vnc)passwd|saslpasswd2|kinit|cryptsetup|openssl[ \t]+passwd|gpg-preset-passphrase'
            r'|sudo(?:[ \t]+-\w+(?:[ \t]+[^\s|-]\S*)?){0,3}?[ \t]+(?:-\w*S|--stdin))\b|passwd[ \t]+(?=[^\s|;&>]))')
_STDIN = r'(?:password[-_]stdin|--passphrase-fd[ \t=]+0|-pass(?:in|out)?[ \t]+stdin|secret[ \t]+create)\b'
#: echo secret | passwd --stdin bob, echo bob:secret | chpasswd, printf "%s\n" secret | ...
_PIPED_RE = re.compile(
    r'\b(?:echo|yes|printf(?:[ \t]+(?:"[^"%\n]{0,9}%s[^"\n]{0,20}"|\'[^\'%\n]{0,9}%s[^\'\n]{0,20}\')(?=[ \t]+[^\s|]))?)(?:[ \t]+-\w+){0,3}[ \t]+'
    r'(?=(?P<said>"[^"\n]{1,200}"|\'[^\'\n]{1,200}\'|[^\n|;&]{0,199}[^\s|;&)])[ \t;)}]*\|[ \t]*'
    r'(?:sudo[ \t]+|ssh[ \t][^\n|]{1,99}?[ \t"\'])?(?:[\w./-]{0,60}/)?'
    r'(?:' + _READERS + r'|su[ \t]|(?:realm|adcli|net[ \t]+ads)[ \t]+join|(?:openssl[ \t]+(?:enc|base64)|base64)\b|[^\n|]{0,99}' + _STDIN + '))'
    r'(?:["\']?[\w.-]+:(?=[^\n]{0,200}?\|[ \t\w./-]{0,80}chpasswd))?')
#: passwd --stdin bob <<< secret
_HERE_RE = re.compile(
    r'(?:\bchpasswd[^\n<]{0,80}<<<[ \t]*["\']?[\w.-]{1,99}:|(?:\b(?:' + _READERS + r'|su\b|base64\b)|' + _STDIN + r')[^\n<]{0,80}<<<[ \t]*)(?=\S)')
#: passwd bob <<EOF, cat <<EOF | passwd --stdin bob: the lines up to EOF
_DOC_RE = re.compile(
    r'<<-?[ \t]*["\']?(?P<word>[A-Za-z_]\w{0,40})["\']?[^\n]{0,80}(?=\n(?:[^\n]{0,200}\n){0,20}[ \t]*(?P=word)[ \t\r]*(?:\n|\Z))')
_READS_RE = re.compile(r'\b' + _READERS + '|' + _STDIN)
#: echo -e "secret\nsecret" | passwd bob, (echo secret; echo secret) | ...
_TWICE_RE = re.compile(
    r'\b(?:(?:echo(?:[ \t]+-\w+){1,3}|printf)[ \t]+(?=["\'](?P<a>[^"\'\\\n]{1,99})\\n(?P=a)(?:\\n)?["\'][ \t]*\|)'
    r'|echo[ \t]+(?=(?P<b>[^\s;]{1,99})[ \t]*(?:;|&&)[ \t]*echo[ \t]+(?P=b)[ \t;]*[)}][ \t]*\|))')
#: expect "Password: " { send "secret\r" }
_TYPED_RE = re.compile(
    r'(?i)ass(?:word|phrase)(?: for[^"\'\n]{1,99})?[^\w\n]{0,20}\n?[ \t]{0,40}(?:exp_)?send(?:[ \t]+-{1,2}\w*)*[ \t]+'
    r'(?=\\*["\'][^"\'\n]{1,200}\\[rn]\\*["\'])')
#: The password a server made up and wrote to its log: MySQL, Oracle, Elasticsearch, NiFi, Jenkins
_PRINTED_RE = re.compile(
    r'(?im)(?:temporary password is (?:generated|provided) for|random password set for|generated password for|oracle password for sys)\b'
    r'[^\n]{1,99}?: (?=\S+\s?$)|^(?-i:PASSWORD) \w{1,40} = |generated password \['
    r'|password for the (?:\[\w{1,40}\] user successfully reset\.\r?\n[^\n]{0,99}?new value: |\w{1,40} user \(reset [^\n]{1,99}\):\s{1,99})'
    r'|following password to proceed to installation:\s{1,99}(?:[^\n]{0,99}?\]:\s{1,99}){0,2}')
#: A call in a PHP stack trace: x.php(12): mysqli_connect('host', 'user', 'secret')
_CALL_RE = re.compile(
    r"\): (?:(?:\S{1,99}\('\w{2,9}:(?!//)|(?!oci_)\S{0,99}connect\((?:Object\(\S{1,99}, )?|mysqli->__construct\(|imap_open\()"
    r"(?:[^,\n]{0,99}, ){2}(?=')|(?:oci_\w{0,4}connect|\S{1,99}->(?:login|authenticate))\([^,\n]{1,99}, (?=')"
    r"|(?:ldap_bind|ftp_login|ssh2_auth_password)\([^\n]{1,300}?, (?='[^'\n]{1,99}'\)))")
#: cloud-init's list of accounts and passwords, and the one it prints, chpasswd <<EOF
_CHPASSWD_RE = re.compile(
    r'\bchpasswd(?::[ \t]*\n(?:[ \t]+expire:.*\n)?[ \t]+list:[ \t]*(?:\|[-+]?[ \t]*)?|[^\n<]{0,40}<<-?[ \t]*["\']?\w{1,40}["\']?)(?=\n)'
    r"|'random' passwords\n(?=\n)")
_ACCOUNT_RE = re.compile(r'\n[ \t]*(?:-[ \t]+)?["\']?[\w.-]+:(?=\S)')
#: The rows of files that hold nothing but passwords: sasl_passwd of postfix, .pgpass and ipsec.secrets
_ROW_RE = re.compile(
    r'(?m)^(?:\[[\w.-]{1,253}\]:(?:(?:25)?25|2?587|2?465|submissions?|smtps?)[ \t]+[^\s:]{1,99}:'
    r'|(?:[\w.*-]{1,253}|/[\w./-]{1,99}):(?:5432|\*):[^:\s]{1,99}:[^:\s]{1,99}:(?=(?:[^\s:\\]|\\.)+[ \t\r]*$)'
    r'|(?:[^\n":]|"[^\n"]{1,99}"){0,200}: (?:(?:RSA|ECDSA|PKCS8|P12|PIN)[ \t]+[^\s"]+|EAP|XAUTH|NTLM)[ \t]+(?="[^"\n]+"[ \t\r]*$))(?=\S)')

#: The rows of files that no word gives away. A file is told by its path, which supportconfig writes above
#: the text, or by a line of its own: the comment it is shipped with, a statement of monit.
_FIELD = r'''(?:"[^"\n]*"|'[^'\n]*'|(?![#"'])(?:\\.|[^\s\\])+)'''
_FROM = r'(?:\*|-|![\w.:/-]+|[\w.:/-]*[\d.][\w.:/-]*)'      # the address a client of pppd may have
_ALLOW = r'allow[ \t]+["\']?(?![\da-f]{0,4}:[\da-f]{0,4}:)[a-z_][\w.@+-]*["\']?:'
_COPY = r'(?:\.(?:rpm\w+|bak|old|orig|save|sample|txt|\d{1,2})|~)?'
#: its path, that path or the line in a text, the row up to the secret, what ends the rows behind the line, and
#: the row where the path says that nothing else can stand
_FILES = tuple((re.compile(r'(?i)(?:\A|/)(?:%s)%s\Z' % (name, _COPY)),
                re.compile(r'(?im)^(?:# /(?:\S*/)?(?:%s)%s[ \t\r]*$%s)' % (name, _COPY, line and '|' + line)), re.compile('(?im)' + row),
                re.compile(r'(?im)^(?![ \t]*(?:#(?!==\[| /).*)?\r?$|%s)' % row) if row[0] == '^' else None,
                re.compile('(?im)' + (more and more + '|') + row)) for name, line, row, more in (
    (r'(?:chap|pap)-secrets', r'#[ \t]*client[ \t]+server[ \t]+secret\b',
     r'^[ \t]*(?:{0}[ \t]+{0}[ \t]+(?={0}(?:[ \t]+{1})*[ \t]*(?:(?:--|#).*)?\r?$)|#[# \t]*{0}[ \t]+(?:\*[ \t]+|{0}[ \t]+(?={0}[ \t]+{1}[ \t\r]*$|\S*\d\S*[ \t\r]*$)))'
     r'(?=\S)(?!@/)'.format(_FIELD, _FROM), r'^[ \t]*{0}[ \t]+{0}[ \t]+(?=[^\s#])(?!@/)'.format(_FIELD)),
    (r'pam_radius_auth\.conf|raddb/server', r'#[ \t]*server\[:port\]',
     r'^[ \t]*(?:#[# \t]*(?=\S+[ \t]+\S+[ \t]+\d{1,3}[ \t\r]*$))?[\w.:[\]-]+[ \t]+(?=[^\s#]\S*(?:[ \t]+\d+(?:[ \t]+\S+){0,2})?[ \t]*(?:#.*)?\r?$)',
     r'^[ \t]*[\w.:,[\]-]+[ \t]+(?=[^\s#])'),
    (r'userlist\.txt', '', r'^[ \t]*(?:;[ \t]*)?"[^"\n]*"[ \t]+(?="(?!md5(?:[\da-f]{32}|scrubbed_)|SCRAM-SHA-256\$))', ''),
    (r'monitrc|monit(?:\.d|/conf\.d)?/[^/\s]+', r'[ \t]*(?:#[ \t]*)?set[ \t]+(?:httpd|mailserver)\b',
     r'(?<![\w.-])(?:' + _ALLOW + r'(?=[^\s:])|username[ \t]+' + _FIELD + r'[ \t]+password[ \t]+(?=\S))', ''),
))
_SECTION_END_RE = re.compile(r'\n#(?:==\[| /)')
#: The same without the name of the file, where the form of the row says it and the value is one for certain
_BARE_ROWS = tuple(map(re.compile, (
    r'(?im)^[ \t]*(?:#[ \t]*)?(?!allow[ \t]+(?:proto(?:col)?|role|group|host|port|type|action|nvme|s3|iam|ec2):)' + _ALLOW + r'(?=[^\s:]\S*(?:[ \t]+(?:read-?only|and))*[ \t]*(?:#|\r?$))',
    r'(?im)^[ \t]*(?:#[ \t]*)?[\w.:[\]-]{1,253}:(?:1812|1645)[ \t]+(?=\S+[ \t]+\d{1,3}[ \t\r]*$)',
    r'(?m)\*[ \t]+(?=[^\s*]\S*[ \t]+' + _FROM + r'[ \t\r]*$)')))        # joe * x *, looked for by its star
_STAR_LEAD_RE = re.compile(r'[ \t]*(?:#[ \t]*)?(?!(?:[PSD]|K[TDSP])[ \t])' + _FIELD + r'[ \t]+\Z')
#: the list of PgBouncer, and a line that it does not have
_ACCOUNTS_RE = _FILES[2][2]
_NO_ACCOUNTS_RE = re.compile(r'(?m)^(?![ \t]*(?:[#;].*)?\r?$|[ \t]*"[^"\n]*"[ \t]+"[^"\n]*"[ \t\r]*$)')
#: What these files are shipped with
_EXAMPLE_RE = re.compile(r'monit|(?:other-)?secret')
_PLAIN_RE = re.compile(r'[A-Za-z]+(?:[_-][A-Za-z]+)*')
_COMMENT_RE = re.compile(r'[ \t]*[#;%]')
#: {default_pass, <<"x">>} of RabbitMQ
_TUPLE_RE = re.compile(
    r"\{\s{0,9}'?(?!(?:bad|wrong|invalid|unknown|missing|expired|no|test)_)(?:[a-z]\w{0,40}_)?(?:pass(?:word|wd|phrase)?|pwd|secret|token)'?\s{0,9},\s{0,9}(?:<<\s{0,9})?(?=\")")
#: The PIN of a card in a file of NetworkManager, and as nmcli writes it
_PIN_RE = re.compile(
    r'(?i)(?<![\w-])(?:gsm|802-1x)(?:\][ \t\r]*\n(?:(?!\[|#==\[)[^\n]*\n){0,99}?[ \t]*(?:#[ \t]*)?pin[ \t]*=[ \t]*(?=\S)'
    r'|\.pin(?:[ \t]*[=:][ \t]*|[ \t]+)(?=\d{4,8}(?!\d)))')
#: The key of 389 Directory Server, and the lines it goes on in
_LDIF_KEY_RE = re.compile(r'(?i)(?<![\w.])nsSymmetricKey(?:;[\w-]{1,40}){0,9}::?[ \t]*(?P<val>(?![a-z]{1,9}(?:\s|\Z))\S+)')
_LDIF_MORE_RE = re.compile(r'[ \t\r]*\n (?P<val>[\w+/=]+)(?=[ \t\r]*(?:\n|\Z))')
#: What these places hold behind the name of an account
_PLACE_RE = re.compile(
    r'(?im)^\$USER\d{1,3}\$=(?=[^/\s])'                                 # Nagios
    r'|:om(?:my|pg)sql:(?:[^\s,]{1,99},){3}(?=\S)'                       # rsyslog
    r'|password_maps[ \t]*=[ \t]*(?:static:\{?|inline:[{ ]{1,9}[^\s=]{1,200}[ \t]*=[ \t]*)[^\s:]{1,99}:(?=\S)'         # postfix
    r'|creds(?:(?-i:(?<=CREDS)=)|(?:(?<=--creds)|(?<=-src-creds)|(?<=-dest-creds))[ \t=][ \t]*)["\']?[\w.@+-]{1,99}[:/](?=[^\s/])'     # skopeo --src-creds, DB_CREDS=
    r'|freerdp\S{0,9}[ \t][^\n|;]{0,200}?/p:(?=\S)'
    r'|(?-i:_(?:AUTH|LOGIN)=)["\']?(?:neo4j/|(?!\d)[\w.@+-]{1,99}:)(?=[^\s/])'
    r'|(?P<mount>\b(?:cifs|smb3|mount)[ \t,][^\n;|]{0,200}?\buser(?:name)?=[^\s,%=]{1,99}%'
    r'|(?:\bcurlftpfs\b[^\n]{0,200}?|-fstype=fuse\S{0,200}?)\buser=[^\s,:=]{1,99}:)(?=[^\s,%])'
    r'|^user[ \t]+\S+[ \t]+on[ \t]+(?:[^\s>#]\S*[ \t]+){0,9}[>#](?=\S)'      # redis
    r'|<Server[ \t][^>\n]{0,200}?[ \t]shutdown="(?!SHUTDOWN")(?=[^\s"])'     # tomcat
    r'|\betype \S{1,40} salt "(?=[^\s"])'                                   # Kerberos: realm and account
    r'|\b(?:variable|output)[ \t]+"[\w-]{0,99}(?:' + _SECRET_NAMES + r')"[ \t]*\{[^{}]{0,999}?\b(?:default|value)[ \t]*=[ \t]*(?=")'     # Terraform
    r'|\btotem[ \t]*\{[^}]{0,2000}?\n[ \t]*key:[ \t]*(?=\S)'             # corosync
    r'|(?-i:/H/[^/\s]{1,200}(?:/S/[\w-]{1,40})?/[WP]/)(?=(?P<hop>[^/\s"\',;]+))')          # saprouter
# A command as a list of its words: a0="mysql" a1="-psecret" of an audit record,
# ["mysql", "-psecret"] of a container, ['mysql', '-psecret'] of a Python log
# or \"mysql\", \"-psecret\" of a list that is part of a string
_ITEM = (r'(?:"[^"\\\n]*(?:\\.[^"\\\n]*)*"' r"|'[^'\\\n]*(?:\\.[^'\\\n]*)*'"
         r'|\\"[^"\\\n]*(?:\\\\(?:\\["\\]|[^"\\\n])[^"\\\n]*)*\\")')
_GAP = r'(?:\s|\\[nrt]){0,99}'
_LIST_RE = re.compile(
    r'(?<![^\s"])a0=(?:"[^"\n]*"|[^\s"]+)(?:[ \t]a\d+(?:_len=\d+[ \t]a\d+)?(?:\[\d+\])?=(?:"[^"\n]*"|[^\s"]+))+'
    r'|"(?:Args|Cmd)":\s{0,9}\[' + _GAP + _ITEM + r'(?:,' + _GAP + _ITEM + ')*'
    r'|\[(?:(?:[ \r\n]|\\[nr])' + _GAP + ')?' + _ITEM + r'(?:,' + _GAP + _ITEM + ')+')
#: "secret": ["x", "y"], "secret": {"type": "a", "value": "x"} of Azure and Terraform,
#: and what else is no value: "secret": {"name": "x"}, which has names of its own
_STRINGS_RE = re.compile(
    r'(\[' + _GAP + _ITEM + r'(?:,' + _GAP + _ITEM + r')*)'
    r'|\{(?:' + _GAP + _ITEM + r'\s{0,9}:\s{0,9}(?:' + _ITEM + r'|\w{1,20})\s{0,9},){0,5}?' + _GAP + r'\\*"value\\*"\s{0,9}:\s{0,9}(' + _ITEM + ')')
_NESTED_RE = re.compile(r'\[\s*\\*["\'\[\]{}]|\{\s*\\*["\'}]')
_OBJECT_RE = re.compile(r'\[?\s*\{\s*(?:\\*["\'](?!value\b)[^"\'\n]{1,99}["\']\s*:|(?!value\b)[\w.-]{1,99}:\s)')     # behind a name without quotes
#: [ mysql, -psecret ] of YAML, whose words need no quotes
_BARE = r'[^\s,"\'\[\]{}]+(?=[ \t]*[,\]])'
_FLOW_RE = re.compile(r'[:-] \[[ \t]*(?:' + _ITEM + '|' + _BARE + r')(?:,[ \t]*(?:' + _ITEM + '|' + _BARE + r')){1,99}[ \t]*\]?')
_ITEM_RE = re.compile(r'=(?:"([^"\n]*)"|([0-9A-F]+)(?!\S)|([^\s"]+))|(' + _ITEM + r')|(?<![^\s,\[])(' + _BARE + ')')
#: podman inspect tells the program apart from its arguments, in front of them
#: ("Path", "Args") or behind them ("Cmd", ..., "Entrypoint")
_PROGRAM_RE = re.compile(r'"(?:Path|Entrypoint)":\s{0,99}\[?\s{0,99}"([^"\\\n]{1,200})"[\s\],]{0,99}\Z')
_ENTRYPOINT_RE = re.compile(r'\s{0,99}\],[^\[\]]{0,999}?"Entrypoint":\s{0,99}\[?\s{0,99}"([^"\\\n]{1,200})"')
#: What a shell would take for the end of a word
_NO_SYNTAX = str.maketrans(dict.fromkeys(' \t\r\n;|&"\'`\\()[]{}', '_'))
_NO_END = str.maketrans(dict.fromkeys(' \t\r\n;|&"\'`\\()[]{}=:', '_'))
_XML_PAIR_RE = re.compile(r'(?i)</(?:param-)?name>\s{0,99}<((?:param-)?value)(?=>)')
_SECRET_END_RE = re.compile(r'(?:' + _SECRET_NAMES + r')\Z')
_SNMP_USER_RE = re.compile(
    r'(?i)(?:\b(?:createUser[ \t]+(?:-e[ \t]+\S+[ \t]+)?\S+|snmp-server[ \t]+user[ \t]+\S+[ \t]+\S+[ \t]+v3(?:[ \t]+encrypted)?[ \t]+auth)'
    r'[ \t]+(?:MD5|SHA\S*)|\.1\.3\.6\.1\.6\.3\.10\.1\.[12]\.\d{1,2}(?=[ \t]+0x[\da-f]{16}))[ \t]+(?=\S)')
#: In front of a second secret: createUser ... AES x, IDENTIFIED BY 'x' REPLACE 'y'
_SECOND_RE = re.compile(r'(?i)["\']?[ \t]+(?:priv[ \t]+)?(?:3?DES|AES\S*(?:[ \t]+(?:128|192|256)(?=[ \t]))?|replace)[ \t]+(?=\S)')
_SQL_RE = re.compile(
    r"(?im)(?:^[ \t]*identified[ \t]+by[ \t]+(?=')"
    r'|\b(?:user|role|to)[ \t]+(?!be[ \t])\S+[ \t]+identified[ \t]+(?:with[ \t]+\S+[ \t]+)?'
    r'(?:by|as(?=[ \t]+[\'"]))[ \t]+(?:(?:password|values)[ \t]+)?(?=\S)'
    r"|\b(?:create|alter)[ \t]+user[ \t][^\n;]{0,200}?[ \t]identified[ \t]+by[ \t]+(?=')"
    r'|\bset password for [^\n;=]{1,200}?(?:=|\bto\b)[ \t]*(?=\\*["\']))')
#: login/password of Oracle. As in "connect stdin/stdout" and "exp a/b" the words are ordinary ones,
#: they need the @ of a service behind it; host/x@REALM is a Kerberos principal.
_SQLPLUS_RE = re.compile(
    r'(?i)\b(?:(?:(?:sqlplus|expdp|impdp|sqlldr|dgmgrl)(?:[ \t]+-\S{1,40}){0,9}[ \t]+(?:userid=)?|(?:exp|imp)[ \t]+userid='
    r'|rman(?:[ \t]+\S{1,40}){0,9}?[ \t]+target[ \t=]+|jdbc:oracle:\w{1,9}:)[\\"\']{0,3}\w{1,99}/(?=[^\s/])'
    r'|(?:conn(?:ect)?(?:[ \t]+target)?|exp|imp|userid)[ \t=]+[\\"\']{0,3}sys(?:tem)?/(?=[^\s/]{1,99}(?!\S))'
    r'|(?:conn(?:ect)?|target|catalog|auxiliary|exp|imp|userid)[ \t=]+[\\"\']{0,3}(?!(?:host|http|nfs|cifs|ldap)/)\w{1,99}/'
    r'(?=[^\s/]\S{0,99}(?:@[\w/("]|[ \t]as[ \t]sys)))')
_DSN_RE = re.compile(r'@(?:tcp|unix)\(')
_DSN_LEAD_RE = re.compile(r'(?<![\w.-])[\w.-]+:(?!//)([^\s"\']+)\Z')
_USERSTORE_RE = re.compile(
    r'(?i)\bhdbuserstore\b[^\n;|]{0,80}?\bset["\']?(?:[ \t]+\S+){3}[ \t]+(?:a\d+=)?(?=\S)')
# ip xfrm state: "\tenc cbc(aes) 0x...", looked for by the end of the algorithm
_XFRM_RE = re.compile(r'\) (?=0x[0-9a-f]{8})')
_XFRM_LEAD_RE = re.compile(r'\n?[ \t]+(?:auth(?:-trunc)?|enc|aead)[ \t]')
# The hash of a password, wherever it stands: crypt(3), GRUB, NVMe in-band
# authentication. The scheme is looked at first, '$' alone is searched for.
_HASH_RE = re.compile(
    r'\$(?=(?:1|2[abxy]?|5|6|7|y|gy|sha1|apr1)\$)\w{1,4}\$'
    r'(?:[\w./=,+-]{1,64}\$){0,4}[A-Za-z0-9./+]{20,}={0,2}')
_GRUB_HASH_RE = re.compile(r'(?i)grub\.pbkdf2\.\w+\.\d+\.[0-9a-f.]{8,}')
_POSTGRES_HASH_RE = re.compile(
    r'\b(?:md5([0-9a-f]{32})|SCRAM-SHA-256\$\d{1,9}:([\w+/=]{8,99}\$[\w+/=]{8,99}:[\w+/=]{8,99}))(?![\w+/=.-])')
# with the scheme in front: slappasswd, htpasswd -s, the users of dovecot
_SCHEME_HASH_RE = re.compile(
    r'\{(?:S?SHA\d{0,3}|S?MD5|PBKDF2[\w-]{0,12}|ARGON2)\}[\w./+$=,-]{16,}|\{(?:PLAIN|CLEAR(?:TEXT)?)\}[^\s:"\']{3,}')
_DHCHAP_RE = re.compile(r'(?:DHHC|NVMeTLSkey)-1:\d\d:[A-Za-z0-9+/]{8,}={0,2}:?')
_DNSSEC_RE = re.compile(
    r'(?m)^(?:PrivateKey|PrivateExponent|Prime[12]|Exponent[12]|Coefficient|Key):[ \t]+'
    r'(?P<val>[A-Za-z0-9+/]{8,}={0,2})[ \t\r]*$')
_KEY_FILE_RE = re.compile(r'(?m)^# /etc/(?:chrony|ntp)\.keys\r?\n(?:(?!#==\[).*\n?)*')
_KEY_LINE_RE = re.compile(
    r'(?m)^[ \t]*\d+[ \t]+(?:[A-Z]\S*[ \t]+)?(?:(?:HEX|ASCII):)?(?P<val>[^\s#]\S*)[ \t\r]*$')
# and one of them without the name of the file above it
_KEY_ROW_RE = re.compile(
    r'(?m)^[ \t]*\d{1,5}(?:[ \t]+(?:MD5|SHA\d+|AES-?\d+(?:-?CMAC)?)[ \t]|[ \t]*[ \t]M[ \t](?=[ \t]*\w))[ \t]*'
    r'(?:(?:HEX|ASCII):)?(?P<val>[^\s#]\S{3,})[ \t\r]*(?:#.*)?$')

#: A PAM rule: the module type (a leading '-' tolerates a missing module),
#: then its control. supportconfig's "grep pam_sss /etc/pam.d/*" prints the
#: rule after the file name and a ':', so "common-password:password required"
#: reads like a key and its value.
_PAM_RULE_RE = re.compile(
    r'(?i)-?(?:auth|account|password|session)[ \t]+'
    r'(?:required|requisite|sufficient|optional|include|substack|\[)'
)


def is_pam_rule(text, pos):
    """True when a PAM rule starts at text[pos]."""
    return _PAM_RULE_RE.match(text, pos) is not None


# $Winter26 is no variable: a name mixes neither small letters with digits
# and ${X:-default} tells the default
_VAR_RE = re.compile(r'\$(?:\{[#!]?\w+(?:[^\w:=}-][^\n]{0,200})?\}|[A-Z_][A-Z0-9_]*(?!\w)|[A-Za-z_]+|\d)|%(?:\([\w.-]+\))?s|\\n')
#: {{ vault_db_password }}, self.password, os.environ["DB_PASSWORD"], but not {{ "x" }}, getenv("PW", "x"), my.password
_REFERENCE_RE = re.compile(
    r'(?i)(?:[a-z_]\w*\(\$\w+\)(?=;)|'                       # $token = lc($token);
    r'<(?:(?:value )?optimized out|error[^\n>]*)>|\$?\{\{(?:[^"\'{}]|\{\}|(?<!default)[\[(]["\'][^"\'\n]*["\'])*\}\}'
    r'|(?<!["\'])(?:(?:\$\w+(?=->)|self|this|cls|args?|opts?|options|params|config|cfg|conf|settings|credentials?|creds|data|var|local|module'
    r'|user|request|process)(?:(?:\.|->)\w+)*?(?:\.|->)\w*(?:' + _SECRET_NAMES + r')'
    r'|\$?[a-z_]\w*(?:(?:\.|->)\w+)*?'
    r'(?:\[|(?:(?<=get)|(?<=env)|(?<=pop)|(?<=getpass))\()["\'][\w.:-]*(?:' + _SECRET_NAMES + r')[: ]*["\'](?:,[ \t]*None)?[\])]))'
    r'(?=[\s,;)\]}"\'\\]|\.\w+\(|\Z)')
# PASSWORD, SECRET_KEY: --password PASSWORD of a help text; NOT_LOGGING_PARAMETER:
# what Ansible, Salt and kubectl write instead of a secret; {password}: a field of
# a format; \fR: a font of a man page
_NO_VALUE_RE = re.compile(
    r'[xX]{3,}|\[?[-*.]+\]?|[^\w\s]{1,2}|[|>][-+\d]{1,2}|\[(?:[a-z_ .-]+|[A-Z_ .-]+)\];?|</.*|0x[0-9a-fA-F]{0,2}'
    r'|\{(?:\d|\$?\w*(?:password|passwd|secret|token))\}|\(\d+(?: bit.*)?|Array|[\w\\]+ Object'
    r'|([%@]?)(?:[A-Z]{1,20}_){0,5}(?:PASSWORD|PASSWD|PASSPHRASE|TOKEN|SECRET|PARAMETER|(?:SECRET_?|API_?)KEY)(?:\1|\])'
    r'|(?:XXX-)?REDACTED(?:-XXX)?|DATA\+OMITTED|\\f[BIPR]|@\w+=nil>?')
#: 0x%04x, [%d:%d], %pK, %pI4 of the kernel
_FORMAT = (
    r'[(\[{]*(?:(?:0[xX])?%[-+#0-9.*]*(?:hh?|ll?|[jzt])?(?:[diouxXcsefg]|p(?:[iI][46S][a-z]{0,4}|OF[a-zA-Z]?|[SsBb][bR]|M[FR]|mR|[ku]s|a[dp]'
    r'|[uU][bBlL]|bl|G[fgpv]|t[RT][a-z]{0,3}|[dD]\d|[A-Za-z])?)[,:/.-]?)+[.,;:!)\]}]*')
_NEXT_FORMAT = r'(?:[\w.-]{1,40}[=:][ \t]*)?' + _FORMAT
_ADDR = r'\w{0,20}(?i:addr|address|ptr|pointer):[ \t]+'
#: What a program prints there, not what it printed: "0x%x class id=%d". Words behind a
#: format may be the rest of a password, but none begins with 0x%x.
_FORMAT_RE = re.compile(
    r'(?:' + _ADDR + r')?(?:(?=[(\[{]*0[xX]%)' + _FORMAT + r'(?:[ \t]+(?:' + _NEXT_FORMAT + r'|[a-z]+[.,;:]?))*'
    r'|' + _FORMAT + r'(?:[ \t]+' + _NEXT_FORMAT + r')*)(?:\\(?:[nrt]|0\d\d)?|["\'\s])*\Z')
#: psk = addr: 0x%x, where the value may end with the label
_LABELLED_RE = re.compile(_ADDR + _FORMAT + r'(?:[\s"\'\\]|\Z)')
#: "proxy-passwd= proxy-user=", the password that every live image has, "password: str = password" of Python
_UNSET_RE = re.compile(
    r'(?<=\w=[ \t])[a-z]+(?:[_-][a-z]+)+=(?!=)|(?<=live\.password=)(?<![\w.-]live\.password=)linux(?![^\s"\'])'
    r'|(?<=: )str[ \t]*=[ \t]*(?:[a-z_]*_)?(?:' + _SECRET_NAMES + r')(?=[ \t\r]*(?:[,)#\n]|\Z))')
#: The address of a token (some print 0x twice), or a number on a board; a key has more digits
_ADDRESS_RE = re.compile(r'(?:0[xX]){1,2}[0-9a-fA-F]{1,16}[.,;:)\]}]*(?:[\s"\'\\]|\Z)')
_NOT_SECRET = frozenset((
    'none null nil yes no y n on off 0 1 all true false bearer basic string required optional expired invalid missing disabled enabled'
    ' unset empty unknown undefined unchanged unauthorized eof always on_create str bytes bool int').split())
_SCHEME_RE = re.compile(r'(?i)(?:bearer|basic)[ \t]+(?=\S)')
#: $(echo x | base64 -d) says the secret itself, $(echo $x) does not
_SAID_RE = re.compile(r'(?:\$\(|`)(?:echo|printf)(?:[ \t]+(?:-\w+|["\']%s["\']))*[ \t]+(?=["\']?[^\s"\'`$|]+["\']?[ \t]*[|)`])')


def _is_placeholder(value):
    """True for a value that is not a secret: a boolean or null, ***, the
    *REMOVED BY SUPPORTCONFIG* marker, <password>, $VAR, $(command), an
    opening bracket, or a pseudonym.
    C prints a NULL string as (null): sysfs's password = "(null)"."""
    value = value.strip('"\'')
    return (value.strip('()[]').lower() in _NOT_SECRET or not value.strip('*')
            or value.startswith(('*REMOVED', '$(', '`', '-----BEGIN', '00:00:00:00:00:00', '<set to the key '))
            or (value.startswith('<') and value.endswith('>'))
            or _NO_VALUE_RE.fullmatch(value) is not None or _FORMAT_RE.match(value) is not None
            or value[:1] in '$%' and not _VAR_RE.sub('', value).strip(':;,/ "\'') or is_pseudonym(value.rstrip(')]}>')))


def is_reference(text, pos):
    """True when what stands at text[pos] names the place a secret comes from, is a format with its label or no value."""
    return any(rx.match(text, pos) for rx in (_REFERENCE_RE, _LABELLED_RE, _UNSET_RE))


def is_no_token(value):
    """True for the timeout or the address that "token: " may have behind it."""
    return value.isdigit() or _ADDRESS_RE.match(value) is not None


def names_file(text, pos):
    """True when "credentials" at text[pos] is the parameter of a repository URL
    that names a file, also where the URL is part of XML, JSON or another URL."""
    return text[max(0, pos - 6):pos].lower().endswith(('?', '&', 'amp;', '%3f', '%26', '\\u0026'))


#: The names under which podman, docker and Kubernetes keep a secret: --secret NAME,type=env, --secret id=x,
#: podman run -d --secret NAME, existingSecret: NAME. In "docker run image --secret x" the option is the image's,
#: and password_secret = x of Graylog is no name.
_KEPT_RE = re.compile(r'(?:id|source|src)=|[\w.-]+,(?:type|target|mode|uid|gid)=')
_KEEPER_RE = re.compile(
    r'[eE]xistingSecret|(?:[pP]assword|[tT]ls|[pP]ull|[cC]redentials?)Secret[\\"\' ]*:|\b[nN]o such secret')
_SEP = r'[\s"\',\\]+'
# options that take no word behind them
_ALONE = r'(?:--(?:rm|init|privileged|read-only|replace|detach|interactive|tty|quiet|no-[a-z-]+)|-[ditqP]+|-[^\s"\',\\=]+=[^\s"\',\\]*)' + _SEP
_CONTAINER_RE = re.compile(
    r'\b(?:podman|docker|nerdctl)%s(?:(?:container|service|run|create|build)%s)+'
    r'(?:-[^\s"\',\\]+%s|(?!%s)-[^\s"\',\\]+%s[^\s"\',\\-][^\s"\',\\]*%s)*--\Z' % (_SEP, _SEP, _SEP, _ALONE, _SEP, _SEP))
_LABEL_RE = re.compile(r'(?![a-z]*\d[a-z0-9]{15})[a-z0-9][a-z0-9_.-]*')


def is_kept(text, start, pos, end):
    """True when text[pos:end] behind the word "secret" at text[start] is the name of one."""
    option = text.endswith('--', 0, start)
    if _KEPT_RE.match(text, pos):
        return option or start == 0 or text[start - 1] == '\n'
    return _LABEL_RE.fullmatch(text, pos, end) is not None and (
        _CONTAINER_RE.search(text, max(0, start - 300), start) if option
        else _KEEPER_RE.search(text, max(0, start - 12), pos)) is not None


# "Failed to init credentials: Preauthentication failed"
_ERROR_RE = re.compile(
    r'(?i)(?:NT_STATUS|WERR|WBC_ERR)_\w+|error \d+ \(|(?:(?:pre-?)?authentication|permission|operation|connection|access|input/output|invalid|cannot'
    r"|can't|could|checking|unauthorized|forbidden|unexpected|failed|failure|error|unable|unknown|no such|not found|clock skew"
    r'|client not|server not|kdc|module is|resource temp|read-only file|system error|generic error|decrypt integrity|rpc error'
    r'|ticket|timed? ?out|matching credential|re-?type|re-?enter|passwd|it is|is too|(?:bad|no|the|wrong) password|[\w.]+ is forbidden: user)(?=[ \t:]+["A-Za-z])')
#: "failed to fetch oauth token: " and "https://x/token: " go on with the reason, "failed for bob with password: " does not
_FAILED_RE = re.compile(
    r"(?i)\b(?:fail(?:ed|ure)?|unable|cannot|can't|could(?: not|n't)|error)(?: to| in| while| when)? "
    r"(?:acquir|authenticat|check|creat|decod|decrypt|delet|determin|exchang|extract|fetch|find|generat|get|import|issu|list|load"
    r"|mount|obtain|pars|process|quer|read|refresh|renew|request|resolv|retriev|sav|set|sign|stor|updat|validat|verify|watch|writ)\w*"
    r"(?: (?!with|for|using|user)[\w.-]+){0,4} \*?\Z|\w://[^\s\"',]*\Z")
_REASON_RE = re.compile(
    r"[A-Za-z]+:?[ \t]+(?![\w.-]+=|(?:at|by|for|from|in|of|on|used|with)\b)[\"'/\\<*A-Za-z]|HTTP[ /]|[45]\d\d [A-Z][a-z]"
    r"|[(<\[][\"'\w]+ |[\w.]*(?:Exception|Error|Pool)[:(]|(?:x509|oauth2|asn1|[a-z-]+/[a-z-]+): ")


def is_error_text(text, pos, head):
    """True when the text of an error stands at text[pos], not a value: it begins like one, or
    like a reason, and head, what is in front of the name, says what failed."""
    return (_ERROR_RE.match(text, pos) is not None
            or _REASON_RE.match(text, pos) is not None and _FAILED_RE.search(head[-300:]) is not None)


def is_message(text, start, end, pos, eol):
    """True when the word text[start:end] in front of a ':' is no key: "passwd: password
    changed", "vipw: fixed ...", sudo's NOPASSWD:. pos is behind the ':'."""
    word = text[start:end]
    return (_TOOL_RE.search(word) is not None and not _QUOTE_RE.match(text[pos:pos + 99].lstrip(' \t'))
            and (word in _PROGRAMS and text[end] == ':' or _SUDO_TAG_RE.search(text, max(0, start - 99), end) is not None
                 or not _ONE_WORD_RE.match(text, pos, eol)))


def closes(text, pos, quote, head):
    """True when the quote in front of pos ends a string that head opened: getpass("Password: ")"""
    return head.count(quote) % 2 == 1 and text[pos:pos + 1] in '\n \t,;:)]}>'


#: Where the next command starts: sshpass -e ssh -p 2222, a | b, not "a; b"
_NEXT_COMMAND_RE = re.compile(r'[|;]|&&|[ \t"\'](?:ssh|scp|sftp|rsync)(?=[ \t"\']|\Z)')
_QUOTED_RE = re.compile(r'"[^"\n]*"|\'[^\'\n]*\'')
_PORTS_RE = re.compile(r'\d+:\d+(?:/\w+)?')
_SMALL_RE = re.compile(r'\d{1,3}(?:\.\d+)?%?|\d+:\d+')
_PATH = r'~(?:/|\Z)|/(?:etc|var|usr|opt|srv|run|tmp|home|root|proc|sys|dev|mnt|boot|s?bin|lib\w*)\b'
_ELSEWHERE_RE = re.compile(_PATH + r'|(?:file|env|fd):|stdin\Z')
_FILE_RE = re.compile(
    r'(?i)' + _PATH + r'|[a-z][a-z0-9+.-]*://|[a-z]:\\|[a-z_.]{3,}\((?:b?["\')\[*]|\d+[,)]|[a-z_.]*(?:[,)=(\[]|\Z))|(?:pkcs11|file|env|tpm2?):|.*\.(?:pem|key|p12|pfx|jks|crt|cer|pub|gpg)\Z')
_ONE_WORD_RE = re.compile(
    r'(?=[ \t]*[A-Za-z]*(?:[^A-Za-z\s]|[a-z][A-Z]))(?:[ \t]+[^\s(/]\S*|[^\s:()/][^\s:()]*)(?<![.,;])[ \t]*'
    r'(?:\r?\Z|[}\]]|,[ \t]*(?:\r?\Z|\\*["\']?[\w.-]+\\*["\']?:))')         # {passwd: x, user: bob}
_AWS_RE = re.compile(r'[A-Za-z0-9+/=_-]{20}')
_PROSE = (
    r'(?:an?|and|arg(?:uments?)?|as|at|by|can(?:not)?|command|described|directive|expect(?:s|ed)|file(?:name)?|flag|for|from|given|has'
    r'|here|if|in|instead|into|is|its|key|may|mode|must|name|needs|not|of|only|on|options?|or|parameter|path|requires?|respectively'
    r'|should|string|switch|takes?|that|the|this|together|to|username(?:/password)?|using|value|via|was|when|which|will|with)[.,;:)]*')
_PROSE_RE = re.compile(r'/(?:[a-z\d._-]*|[\w.-]+/.*)|' + _PROSE)
#: "the --password option is", "# bindpw should not be", mysqladmin password 2>&1
_SENTENCE_RE = re.compile(_PROSE + r'[ \t]+[a-z]+\b|[12&]>[&/\w]')
#: What stands behind an option that got no value: the next option, <password>, a redirection
_NO_ARGUMENT_RE = re.compile(r'-+(?:[A-Za-z][\w-]*(?:=.*)?)?\Z|<|[12&]?>')
_NEXT_OPTION_RE = re.compile(r'--[a-z][a-z-]*|-[A-Za-z]')
#: What an unnamed option of these is called: pam_unix(passwd:chauthtok)
_PAM_TYPES = frozenset(('auth', 'account', 'session', 'password', 'chauthtok', 'setcred'))
_RANDOM_RE = re.compile(r'(?!(?i:aes|sha|rsa|hmac)\d*-)(?=\D*\d)(?=[^A-Za-z]*[A-Za-z])(?!\d+\.\d)(?:[^\s/]{8,}|[\w+/]{16,}={1,2}|[\w+/]{40})\Z')
#: Options that take no secret, and those that take nothing else
_FLAG_RE = re.compile(r'-(?:no|ask|verify|test|with|without|enable|disable|delete|remove|unset|show|same)-')
_SECRET_OPTIONS = frozenset(('password', 'passwd', 'passphrase', 'pass', 'bindpw'))

#: What a value with digits is as well: a version, a package or an algorithm, a time span, a path, a file, a host
_NAMED_SO_RE = re.compile(
    r'(?i)\d\.\d|x86[_-]?64|aarch64|ppc64|s390x|noarch|i[3-6]86|(?<![a-z\d])sp\d(?![a-z\d])|(?:aes|sha|gcm|ecp|rsa|curve)[_-]?\d\d'
    r'|\A(?:\d+(?:[dhmsu]|[mnu]s))+\Z|\.(?:[a-z]{2,9}|[ch]|bz2|mp[34]|7z|so\.\d+)\Z')
_PATH_LIKE_RE = re.compile(r'(?i)\A(?:[/~.]|lib)|(?:\A|/)[a-z_.-]{3,}(?:/|\Z)')
#: What no path is, unless none of its parts is random: /usr/include/c++/13/README
_BASE64_RE = re.compile(r'(?=.{24})(?=.*[+=])(?=.*\d)(?=.*[a-z])(?=.*[A-Z])[A-Za-z\d+/]+={0,2}\Z')
#: h1l19f.rkz81snjwofmhlla: what a node joins a cluster of kubeadm with
_KUBEADM_RE = re.compile(r'(?=\d*[a-z])(?=(?:[a-z.]*\d+){3})[a-z\d]{6}\.(?=[a-z]*\d)(?=\d*[a-z])[a-z\d]{16}\Z')
_GROUPS_RE = re.compile(r'[A-Za-z\d]{4}(?:-[A-Za-z\d]{4}){3,}\Z|[A-Za-z\d]{5}(?:-[A-Za-z\d]{5}){3,}\Z')
_BOTH_RE = re.compile(r'\d[A-Za-z]|[A-Za-z]\d')
_TURNS_RE = re.compile(r'\d[A-Za-z]+\d|[A-Za-z]\d+[A-Za-z]')
#: 7411_02_demo_15_6_key1: an activation key begins with the number of its organisation, not with a year or an address
_ACTIVATION_RE = re.compile(r'(?!(?:19|20)\d\d|(?:\d{1,3}[_-]){3}\d)\d{3,}[_-][\w-]*\Z')
_HEX_RE = re.compile(r'[\dA-Fa-f-]{12,}\Z', re.ASCII)
_KIND_RE = re.compile(r'[A-Z]?[a-z]+|[A-Z]+|\d+|[^A-Za-z\d]')
_WORD_RE = re.compile(r'(?=.*[aeiouyAEIOUY])[A-Za-z]{3,}\Z')


def _is_mixed(run):
    """True when letters, capitals, digits and signs take turns in run more often than in a name."""
    kinds = _KIND_RE.findall(run)
    words = sum(len(k) for k in kinds if _WORD_RE.match(k))
    return (sum(k.isdigit() for k in kinds) > 3 or len(run) > 15 and 2.6 * len(kinds) >= len(run)
            or len(kinds) > 4 and 3 * words <= len(run))


def _in_groups(value):
    """True for VK7JG-NPHT2-C97JM-9MPG4-3V66T, but not for eth0-eth1-eth2-eth3 or 100g-200g-400g-800g."""
    groups = value.split('-')
    return (_GROUPS_RE.match(value) is not None and len({g[:2] for g in groups}) == len(groups)
            and 2 * sum(_BOTH_RE.search(g) is not None for g in groups) > len(groups) and any(map(_TURNS_RE.search, groups)))


def _is_path(value):
    return _PATH_LIKE_RE.search(value) is not None and not (
        _BASE64_RE.match(value) and any(_is_mixed(part) for part in re.findall(r'[^/=]{8,}', value)))


def any_case(value):
    """True for a GUID or a long key in hex digits: in the other case it is the same one."""
    return _HEX_RE.match(value) is not None


def looks_random(value):
    """True for a secret so long and random that it is one wherever it stands. In doubt it is a name."""
    value = FAKE_RE.sub('', value)
    if (len(value) < 12 or not _RANDOM_RE.match(value.replace('/', '+')) or not stands_out(value) or is_no_token(value)
            or _FILE_RE.match(value)):
        return False
    if _KUBEADM_RE.match(value):
        return True
    if _NAMED_SO_RE.search(value) or _is_path(value):
        return False
    runs = [run for run in re.findall(r'[^_.:,@=-]{8,}', value) if _is_mixed(run)]
    return (_UUID_RE.match(value) is not None or _in_groups(value) or 2 * sum(map(len, runs)) >= len(value)
            or _ACTIVATION_RE.match(value) is not None and len(re.findall(r'\d[A-Za-z]*(?![A-Za-z\d])', value)) > 3)


def _not_a_secret(word, value, sep, alone=False):
    """The exceptions for the loose names: a count, a path, a file name, a
    call, the default SNMP communities, and "First pass: Use ..."."""
    if (all(map(_SMALL_RE.fullmatch, value.split())) or _FILE_RE.match(value) or word in ('listpw', 'verifypw')
            or (word in ('key', 'keys', 'code') or word.endswith('.key') and sep == ':') and not _RANDOM_RE.match(value)):
        return True                                # "private key: For v4", "session key: aes256-cts", "master.key: OK"
    if word == 'accesskey' and len(value) == 1:    # HTML: a key on the keyboard
        return True
    if word in ('pwd', 'oldpwd'):
        return value.startswith('/')
    if 'community' in word and value in ('public', 'private'):
        return True
    if word.endswith(('secret_access_key', 'secretaccesskey')) and _AWS_RE.match(value):
        return True                                # the token pass takes it
    if sep != ':' or alone:
        return False
    words = value.split()
    return (words[0].rstrip('.,;:').isalpha() and (word in ('pass', 'pw', 'pwd', 'community') or 'credential' in word)
            or word == 'pass' and len(words) > 1 or len(words) > 3 and all(w.isalpha() for w in words))


# --- how far a value reaches ------------------------------------------------

# How far a value is measured before what ends it is looked for: a line of
# nothing but names would else be read to its end for each of them.
_FAR = 4096


def _string_end(text, pos, quote, eol, head):
    """Where the string ends that quote opened in front of pos. The end of
    the line when it is cut off."""
    end = -1
    if quote[0] != '\\':
        far = min(eol, pos + _FAR)
        end = _STRING_RE[quote].match(text, pos, far).end()
        if end == far:
            end = -1
    if end < 0:
        end = text.find(quote, pos, eol)
    if end < 0:
        return eol
    outer = _QUOTE_RE.match(text, end + len(quote), eol)
    if outer and (head.count(outer.group(1)) - head.count('\\' + outer.group(1))) % 2:
        return end                                 # bash -c "mysql -p'x'" "y"
    word = _GLUED_RE.match(text, end + len(quote), min(eol, end + _FAR))
    if word and word.end() > word.start():
        end = word.end()
        if text[end - 1] == quote:
            end -= 1
    return end


def _token_end(text, pos, eol, head, item='', far=_FAR, pairs=True):
    """The end of an unquoted value: at a blank or what ends the list it is
    in, without the quote and brackets that were opened in front of it."""
    end = _TOKEN_RE[item].match(text, pos, min(eol, pos + far)).end()
    if pairs and not item:
        pair = _NEXT_PAIR_RE.search(text, pos + 1, end)
        if pair:
            end = pair.start()
    value = text[pos:end]
    for q in '"\'`':
        i = value.find(q)
        if i > 0 and (head.count(q) % 2 or not value[i + 1:].strip('"\'`)]},;')):
            value = value[:i].rstrip('\\')
    if len(value) == far:
        return _token_end(text, pos, eol, head, item, eol, pairs)
    value = value.rstrip(',;') or value
    while value[-1:] in _CLOSERS and _CLOSERS[value[-1]] in head and _CLOSERS[value[-1]] not in value:
        value = value[:-1].rstrip(',;')
    return pos + len(value)


def _argument(text, pos, eol, head, item=''):
    """The span of one word at pos, quoted or not."""
    q = _QUOTE_RE.match(text, pos, eol)
    if q:
        return q.end(), _string_end(text, q.end(), q.group(1), eol, head)
    q = _LOGIN_LEAD_RE.search(head[-110:])
    return pos, _string_end(text, pos, q.group(1), eol, head) if q else _token_end(text, pos, eol, head, item, pairs=False)


def _line_end(text, pos, eol, shell):
    """The end of a value that has its line to itself, blanks included."""
    cut = _CUT_RE.search(text, pos + 1, eol)
    end = cut.start() if cut else eol
    if shell and _SHELL_RE.search(text, pos, end):
        return _token_end(text, pos, end, '')      # PGPASSWORD=x psql -h host
    value = text[pos:end].rstrip()
    if value.endswith((' \\', '\t\\')):
        value = value[:-1].rstrip()
    return pos + len(value)


def _below(text, pos, column):
    """The span of a value that stands on the next line, further in than its key."""
    m = _BELOW_RE.match(text, pos)
    value = m and m.group(3).rstrip(' \t\r"\',')
    if not m or len(m.group(2)) <= column or not m.group('block') and _NO_WORD_RE.search(value):
        return None
    return m.start(3), m.start(3) + len(value)


def _pair_value(text, m, lead, eol, own_line):
    """The span of the value of key=value, by what stands around the pair."""
    pos = m.end()
    below = m.group('sep') == ':' and (own_line or m.group('kq')) and _below(text, pos, len(lead))
    if below or pos >= eol:
        return below or None
    opened = None if m.group('kq') else _OPEN_QUOTE_RE.search(lead[-9:])
    q = _QUOTE_RE.match(text, pos, eol)
    if q and not m.group('kq') and closes(text, q.end(), q.group(1), lead):
        return None
    if opened:                                     # "DB_PASS=value"
        quote = opened.group()
        if not q:
            end = _string_end(text, pos, quote, eol, lead)
            cut = _CUT_RE.search(text, pos + 1, end)
            return pos, cut.start() if cut and text[cut.end() - 1] not in '#;' else end
    if q:
        return q.end(), _string_end(text, q.end(), q.group(1), eol, lead)
    if m.group('kq'):
        return pos, _token_end(text, pos, eol, lead, '"')
    if own_line:
        return pos, _line_end(text, pos, eol, pos - m.end('name') == 1)
    braced = _BRACED_RE.match(text, pos, eol)
    if braced:
        return braced.span(1)
    return pos, _token_end(text, pos, eol, lead, lead[-1:] if lead[-1:] in _ENDS else '')


def _written_end(text, pos, eol, head):
    """The end of the line of the value at pos, in a string that holds more of them: "password=x\\nport=1"."""
    end = text.find('\\n', pos, min(eol, pos + _FAR))
    if (end < 0 or text[end - 1] == '\\' or _QUOTE_RE.match(text, pos)
            or not ('\\n' in head or head.count('"') % 2 or head.count("'") % 2)
            or head.rstrip()[-1:] == ':' and not text[pos:end].strip(' |>+-')):         # YAML has it below
        return eol
    return end - 2 * text.endswith('\\r', pos, end)


def _element(text, tag, pos):
    """The span of the text of <tag ...>, which has to be closed again."""
    start = text.find('>', pos, pos + 400) + 1
    end = text.find('</' + tag, start, start + 9999)
    if not start or end < 0 or '<' in text[pos:start] or text[start - 2] == '/':
        return None
    body = text[start:end]
    start += len(body) - len(body.lstrip())
    body = body.strip()
    if body.startswith('<![CDATA[') and body.endswith(']]>'):
        return start + 9, start + len(body) - 3
    inner = _WRAPPED_RE.match(body)                # <property name="password"><value>x</value></property>
    if inner:
        return start + inner.start(2), start + inner.end(2)
    return None if '<' in body else (start, start + len(body))


def _column(text, pos):
    return pos - text.rfind('\n', max(0, pos - _BACK), pos)


def _attribute(text, lead, begin, pos):
    """The span of the value that belongs to name="password", which ends at pos."""
    start = begin + len(lead)
    value = _ATTR_PAIR_RE.match(text, pos) or [None, *_VALUE_RE.finditer(text, max(0, start - _BACK), start)][-1]
    if value:
        stop = text.find('\n', value.end())
        span = _below(text, value.end(), 0) or _argument(text, value.end(), len(text) if stop < 0 else stop, lead)
        between = text[span[1]:start]
        key = begin + _NAME_LEAD_RE.search(lead, max(0, len(lead) - 40)).start()
        if not _NEXT_ITEM_RE.search(between) and ('\n' not in between or _column(text, value.start(1)) == _column(text, key)):
            return span
    tag = _TAG_RE.search(lead[-300:])
    return _element(text, tag.group(1), pos) if tag else None


# --- where they are ---------------------------------------------------------

#: gdb writes the address of a string and the string, in the arguments of a frame the address may stand alone.
#: What an argument was at the start of the function has a name of its own.
_ENTRY_RE = re.compile(
    r'(?i)(?:' + _SECRET_NAMES + r'|pass|pwd?)\w{0,20}@entry=0x[0-9a-f]{4,16}(?: <[^>\n]*>)? "(?=[^"\n])')
_POINTER_RE = re.compile(r'(?:\w{1,60}@entry=)?(?:@0x[0-9a-f]+: )?0x[0-9a-f]{4,16}(?: <[^>\n]*>)?(?: "((?:[^"\\\n]|\\[^\n])+)"|(?P<alone>[,)]))')
_FRAME_RE = re.compile(r'\s*#\d+ +(?:0x[0-9a-f]+ in )?[^\n(]{1,200}\(')


def _named(text, argv, known):
    """Secrets behind a name. argv: text is what _word_lists wrote. known: the values of an
    older mapping, which replaced the address of a token as well."""
    done = eol = -1
    low = fold(text) or text
    for m in walk(_PASSWORD_RE, low):
        s, e = m.span('name')
        if s < done:
            continue
        name, loose, sep = m.group('name'), m.group('loose'), m.group('sep') or ' '
        if argv and text[e:e + 1] == ' ':
            sep = ' '                              # ":x" is the next word
        prefix = low[max(0, s - 100):s]
        prefix = prefix[len(prefix.rstrip(_WORD)):]
        if prefix.endswith('scrubbed_'):
            continue                               # scrubbed_pass_1:
        if sep == ':' and (prefix.endswith(('ntlm_', 'oem_')) or text[s:e] == 'PSK' and text[m.end('sep'):m.end('sep') + 1] not in (
                ' ', '\t', '"', "'")):
            continue                               # Samba's check_ntlm_password:  Checking, !PSK:!aECDH
        before = low[max(0, s - len(prefix) - 3):s - len(prefix)]
        if loose and (len(prefix) > 80 or before[-1:] in ('+', '/') and not before.endswith(('\n+', '\\n+'))):
            continue                               # the end of a base64 text, no new line of a diff
        if m.group('any') and not (text[s:e].isupper() or text[s - 1] in '?&'):
            continue
        if eol < e:
            eol = text.find('\n', e)
            if eol < 0:
                eol = len(text)
        if sep == ':' and is_message(text, s - len(prefix), m.end('loose') if loose else e, m.end('sep'), eol):
            continue
        far = max(0, s - _BACK)
        begin = text.rfind('\n', far, s) + 1 or far
        lead = text[begin:s - len(prefix)]
        whole = begin == 0 or text[begin - 1] == '\n'
        if m.group('index'):
            if sep == '=>' or lead.endswith(('env[', 'value[')):    # PHP's print_r and configuration
                lead = lead[:-1]
            elif text[m.end('index')] == '=':      # a form: user[password]=x&y=z
                lead += '&'
            else:
                continue                           # handlers[token] = handler
        word, span, first = prefix + name, None, False
        if sep == ' ' and word[:2] == '-p' and word[-1].isdigit():
            continue                               # mysqladmin -pOldPw1 password x
        if sep != ' ':
            first = whole and _LINE_LEAD_RE.match(lead) is not None
            if sep == '::' and m.end() == m.end('sep') and not (first and _LDIF_RE.match(text, m.end())):
                continue                           # Token::next
            if loose in ('credential', 'credentials'):
                if (loose[-1] == 's' and (lead[-1:] in ('?', '&') or names_file(text, s)) or text[m.end():m.end() + 2].strip('"\'')[:1] == '/'
                        or prefix in ('load', 'import', 'condition', 'assert')):
                    continue                       # they name a file, also in a repository URL
                if lead[-1:] not in ('"', "'"):
                    lead += ','                    # a mount option
            strings = _STRINGS_RE.match(text, m.end())
            for item in _ITEM_RE.finditer(text, *strings.span(strings.lastindex)) if strings else ():
                quote = 1 + (text[item.start()] == '\\')
                start, end = item.start() + quote, item.end() - quote
                value = text[start:end]            # a sentence says what is wrong with it
                if not (re.search(r'\s', value) or _is_placeholder(value) or loose and _not_a_secret(word, value, sep)):
                    yield start, end
            if strings or (_NESTED_RE if m.group('kq') else _OBJECT_RE).match(text, m.end()):
                continue
            own = first and lead[-1:] != ',' and prefix[:1] != '-' or whole and sep == '=' and text[e] in ' \t' and _WORDS_RE.match(lead)
            if m.group('kq') in ('&quot;', '%22') or sep[0] in '%\\':
                value, sep = _ENCODED_RE.match(text, m.end(), eol), '='
                span = value and value.span(1)
            else:
                span = _pair_value(text, m, lead, _written_end(text, m.end(), eol, text[begin:m.end()]), own)
        elif lead[-1:] in ('<', ':') and _TAG_LEAD_RE.search(lead[-60:]):
            span = _element(text, text[text.rfind('<', 0, s) + 1:e], e)
        elif _NAME_LEAD_RE.search(lead[-40:]):
            span = _attribute(text, lead, begin, e)
        elif prefix[:1] == '-' and not is_pam_rule(text, s) and not _FLAG_RE.search(word) and text[s] != 'P':
            arg = _NEXT_ARG_RE.match(text, e) or _YAML_ITEM_RE.match(lead) and _YAML_NEXT_RE.match(text, e)
            if arg:
                stop = eol if arg.end() <= eol else text.find('\n', arg.end())
                span = _argument(text, arg.end(), _written_end(text, arg.end(), len(text) if stop < 0 else stop, lead), lead)
        elif _DEFINE_RE.search(lead[-20:]):
            arg = _NEXT_ARG_RE.match(text, e, eol)
            span = arg and _argument(text, arg.end(), eol, lead)
        elif text[e:e + 1] in (' ', '\t', '('):
            if name == 'password' and whole and not argv and not prefix:
                span = _of_grub(text, lead, s, e, eol)
            if not span and name == 'password' and prefix in ('', 'old_'):
                span = _statement(text, lead, e, eol)
            if not span and text[e] != '(':
                span = _directive(text, m, word, lead, eol, whole, argv)
        if not span:
            continue
        start, end = span
        pointer = _POINTER_RE.match(text, start, eol)
        if pointer and pointer.group(1):
            start, end = pointer.span(1)
        elif pointer and _FRAME_RE.match(lead):
            continue
        scheme = _SCHEME_RE.match(text, start, end)
        if scheme:
            start = scheme.end()
        said = _SAID_RE.match(text, start, eol)
        if said:
            start, end = _argument(text, said.end(), eol, '(`', '|')
        value = text[start:end]
        if word.startswith('setcredential') and ':' in value:
            start += value.index(':') + 1          # id:value
            value = text[start:end]
        if sep == ' ' and value.startswith('pass:') and value[5:]:
            start, prefix, loose = start + 5, '', None      # openssl's pass:x is one, whatever x says
            value = text[start:end]
        if not value.strip() or _is_placeholder(value) or is_reference(text, start) or (
                name == 'secret' and is_kept(text, s, start, end)) or (loose and _not_a_secret(
                word, value, sep if start == m.end() or 'credential' in word else '=',
                first and ('credential' not in word or text[start - 1] in '"\'')
                and not re.search(r'\s', value) and not text[end:eol].strip('"\' \r'))) or (m.group('any') and not (
                _RANDOM_RE.match(value) or name[-1] == 's' or name == '_pin' and value.isdigit() and len(value) > 3)):
            skip = True
        elif name == 'token' and _ADDRESS_RE.match(value):
            skip = value not in known
        elif sep == ' ':
            # another option, or text about this one: "the --new-token option."
            bare = text[start - 1] in ' \t'
            option = _NO_ARGUMENT_RE.match(value) if bare else _NEXT_OPTION_RE.fullmatch(value)
            skip = bare and _SENTENCE_RE.match(text, start, eol) is not None or prefix[:1] == '-' and (
                option is not None or _ELSEWHERE_RE.match(value) is not None
                or word.lstrip('-') not in _SECRET_OPTIONS and _PROSE_RE.fullmatch(value) is not None)
        else:
            # corosync's "token: 3000" is a timeout in milliseconds,
            # "sasl_passwd:600" a file mode; "pam_unix(passwd:chauthtok)" and
            # "(gdm-password:auth)" are a PAM service and type, and
            # "/etc/pam.d/common-password:password required pam_sss.so" is
            # grep naming the file of a PAM rule. None of them is a key.
            # "The --set-credential= switch." is about an option.
            skip = (name == 'token' and value.isdigit()
                    or prefix[:1] == '-' and text[m.end('sep')] in ' \t' and (
                        _PROSE_RE.fullmatch(value) or _NO_ARGUMENT_RE.match(value)) is not None
                    or sep == ':' and start == m.end() and (
                        (name == 'passwd' or m.group('kq')) and _SMALL_RE.fullmatch(value) is not None
                        or value in _PAM_TYPES and text.startswith(')', end) or is_pam_rule(text, start) or is_error_text(text, start, lead)))
        if skip:
            if end - start > 200:
                done = end                         # do not measure it again and again
            continue
        done = end
        yield start, end


def _statement(text, lead, pos, eol):
    """The span of PASSWORD 'x', whose quote has to be closed again."""
    m = _QUOTED_LEAD_RE.match(text, pos, eol)
    if not m:
        return None
    quote = text[m.end()]
    if closes(text, m.end() + 1, quote, lead):
        return None                                # "the password " + x
    if text.startswith("'monit'", m.end()) and '#' in lead:
        return None                                # the comment that monitrc is shipped with
    start, end = _argument(text, m.end(), eol, lead)
    return (start, end) if text.startswith(quote, end) else None


def _of_grub(text, lead, start, pos, eol):
    """The span of the secret of "password USER secret", which has its line to itself."""
    if lead.strip(' \t#') or text[start] != 'p' or is_pam_rule(text, start):
        return None
    user = _GRUB_USER_RE.match(text, pos, eol)
    if not user:
        return None
    first, last = _argument(text, user.end(), eol, '')
    if text[last:eol].lstrip('"\'').strip()[:1] not in ('', '#'):
        return None
    value = text[first:last]
    known = is_certain(value) or is_pseudonym(value) or 'superusers' in text[max(0, start - _FAR):start]
    return (first, last) if known else None


def _behind(text, word, pos, eol, lead):
    """The span of the secret that stands some words behind a command: htpasswd -b FILE USER x"""
    flags = _FLAGS_RE.match(text, pos - 1, eol)
    count = _WORDS_BETWEEN.get(word, 0)
    if word.startswith(('ht', 'mosquitto')):
        if 'b' not in flags.group():
            return None
        count -= 'n' in flags.group()
    skip = re.compile(r'(?:[ \t]+[^\s-]\S*){%d}' % count + _NEXT_WORD).match(text, flags.end(), eol)
    if not skip:
        return None
    start, end = _argument(text, skip.end(), eol, lead)
    if word in ('passwd', 'mkpasswd', 'wpa_passphrase') and start == skip.end() and not _RANDOM_RE.match(text[start:end]):
        return None                                # "the mkpasswd command"
    return start, end


def _directive(text, m, word, lead, eol, whole, argv):
    """The span of the secret behind "name secret" on a configuration line."""
    name = m.group('name')
    pos = _NEXT_ARG_RE.match(text, m.end('name'), eol).end()
    if whole and word in _DIRECTIVES and lead.strip(' \t#') == '$' * (word[:6] == 'action' and lead[-1:] == '$') or name == 'psk' and (
            lead.rstrip()[-1:] == ':' or '.' in word and lead[-1:] != '/'):     # /x/cib.AbCpSk is a file
        start, end = _argument(text, pos, eol, lead)
        return None if word[:4] == 'tls-' and is_example(text, start, end) else (start, end)
    if name == 'password_pbkdf2' and not lead.strip():
        user = _TOKEN_RE[''].match(text, pos, eol).end()
        blanks = _NEXT_ARG_RE.match(text, user, eol)
        return _argument(text, blanks.end(), eol, lead) if blanks else None
    if word in _WORDS_BETWEEN or word == 'passwd' and lead.rstrip().endswith('openssl'):
        return _behind(text, word, pos, eol, lead)
    if (whole and not argv and not lead.strip(' \t#') and '-' not in word and name != 'secret'
            and (not m.group('loose') or name == 'community') and not word.startswith('nss_base_')):
        start, end = _argument(text, pos, eol, lead)
        if (start > pos or _RANDOM_RE.match(text[start:end])) and not text[end:eol].strip('"\' ;\t\r'):
            return start, end                      # nothing but these two on the line
    lead = lead[-200:]
    before = _BEFORE_RE.search(lead) if _BEFORE_WORDS.intersection(lead.lower().split()[-4:]) \
        or any(c in lead for c in _BEFORE_COMMANDS) else None
    if before and argv and not before.group('command'):
        return None                                # ["login", "username", "password", "submit"]
    if before and before.group('command') and name != 'psk' or word.startswith(('node.session.auth.', 'discovery.sendtargets.auth.')):
        skip = _SKIP_RE.match(text, pos, eol)
        if not skip and (not before or text.startswith('-', pos) or 'crm_' in before.group()):
            return None
        return _argument(text, skip.end() if skip else pos, eol, lead)
    if name == 'secret' and not (before and before.group('set')):    # named.conf, rndc.key
        start, end = _argument(text, pos, eol, lead)
        return (start, end) if _ENDED_RE.match(text, end) and (start > pos or end - start > 15) else None
    if not before or name != 'password' and not before.group('set'):
        return None
    if text.startswith(('0 ', '7 ', '8 '), pos):   # FRR's kind of encryption
        pos += 2
    start, end = _argument(text, pos, eol, lead)
    if before.group('user') and text[end:eol].lstrip('"\',;').strip().partition(' ')[0] not in ('', 'groups'):
        return None                                # "user in password file so that"
    return start, end


_NO_OPERATORS = {ord(c): None for c in '|;&'}


def _optioned(text):
    """Secrets behind an option that does not say so."""
    eol, commands = -1, ()
    low = fold(text) or text
    for m in giter(_OPTION_RE, text):
        s, e = m.span()
        if eol < e:
            eol = text.find('\n', e)
            if eol < 0:
                eol = len(text)
            begin = text.rfind('\n', 0, s) + 1
            item = text[begin:s + 1] if _YAML_ITEM_RE.match(text, begin, s + 1) else '\n'
            for _ in range(20):                    # a line that goes on behind a backslash, a list of words in YAML
                above = text.rfind('\n', 0, max(0, begin - 1)) + 1
                if not begin or text[begin - 2:begin] != '\\\n' and not text.startswith(item, above):
                    break
                begin = above
            line = low[begin:eol].replace('\t', ' ')
            commands = [(c.end(), opts, part) for c in _COMMAND_RE.finditer(text, begin, eol)
                        for opts, part in zip(_COMMANDS[c.lastindex - 1][1::2], _COMMANDS[c.lastindex - 1][2::2])] \
                if any(w in line for w in _COMMAND_HINTS) else ()
            passed = 0
        while passed < len(commands) and commands[passed][0] <= s:
            passed += 1
        for end, opts, part in reversed(commands[max(0, passed - 6):passed]):
            opt, flags = m.group('opt', 'flags')
            if flags and not flags.strip(_FLAGS.get(part or opts, '')):
                opt = opt[-1]
            if s - end < _BACK and opt in opts.split() and not _NEXT_COMMAND_RE.search(
                    _QUOTED_RE.sub(lambda q: q.group().translate(_NO_OPERATORS), text[end:s])):
                span = _option_value(text, m, eol, part, text[max(begin, s - _BACK):s + 1])
                if span:
                    yield span
                break


def _option_value(text, m, eol, part, head):
    pos = m.end()
    quote = m.group()[0] if m.group()[0] in '"\'' else ''
    if text[pos:pos + 1] not in ('', ' ', '\t', '=' if part != 'attached' else '', quote):
        # attached: -pvalue, or the array element "-pvalue"
        span = (pos, _string_end(text, pos, quote, eol, head)) if quote else _argument(text, pos, eol, head)
    elif part == 'attached':
        return None
    else:
        arg = _NEXT_ARG_RE.match(text, pos, eol)
        span = _argument(text, arg.end() if arg else pos + 1, eol, head)
    if part == 2:
        arg = _NEXT_ARG_RE.match(text, span[1], eol)
        if not arg:
            return None
        span = _argument(text, arg.end(), eol, head)
    elif part and part != 'attached':
        i = text.find(part, *span)
        if i < 0:
            return None
        span = i + 1, span[1]
    value = text[span[0]:span[1]]
    if (not value or text[span[0] - 1] in ' \t' and _NO_ARGUMENT_RE.match(value) or _is_placeholder(value) or _PORTS_RE.fullmatch(value)
            or m.group('opt') == 'c' and (value in ('public', 'private') or _FILE_RE.match(value))):
        return None
    return span


#: user=bob:x, --user bob:x, "--user", "bob:x", looked for in a lowercase copy: `re` then jumps to the first word
_BOB = (r'(?P<quote>\\*["\'])?(?P<login>(?=\S)(?(quote)[^\r\n:"\'=/,;<>()\[\]|&]{1,99}|[^\s:"\'=/,;<>()\[\]|&]{1,99}))'
        r'(?P<shut>(?P=quote))?:(?=[^\s:/\\]|(?<=["\']:)\\)(?!(?:(?<= \d:)|(?<= \d\d:))\d\d\b)')
_LOGIN_RES = (
    re.compile(r'user(?=[=\s_n"\'\\,-])(?:[_-]?name)?(?:[ \t]*=[ \t]*|(?:(?<=-user)|(?<=-username))'
               r'(?:' + _NEXT_ARG_RE.pattern + r'|(?<=, --user),[ \t]+|' + _YAML_NEXT_RE.pattern + r')(?:a\d+=)?)' + _BOB),
    re.compile(r'login[ \t]*=[ \t]*' + _BOB))
#: the option has its item of a YAML list to itself
_OPTION_ITEM_RE = re.compile(r'-[ \t]+["\']?--?(?:\w+-)*\Z')
#: a kind of address, a digest, an account of Kubernetes, ${USER:-root}
_NO_LOGIN_RE = re.compile(r'(?:https?|ldaps?|file|mailto|urn|arn|sha\d+|md5|system|\$\{\w+)\Z')
_KINDS = tuple(map(re.compile, ('[a-z]', '[A-Z]', r'\d', r'[!#$%&*+?@^~]')))
#: a host, an address, or several words
_PARTS_RE = re.compile(r'.*[:/\\=]|(?:.*@)?(?:[\w-]+\.)+[A-Za-z]{2,}\Z')


def login_pairs(text):
    """(span of the login, span of the word behind it, whether that is a password for certain) of each user=bob:x.
    In doubt it is a group, a port, a host or the rest of a SELinux context."""
    low = fold(text) or text
    for rx in _LOGIN_RES:
        done = eol = -1
        for m in rx.finditer(low):
            if m.start() < done or _NO_LOGIN_RE.match(m.group('login')):
                continue
            if (m.group('shut') and ',' in text[m.start():m.start('login')]        # {"x":"--user","name":"x"}
                    or _YAML_NEXT_RE.search(text, m.start(), m.end()) and not _OPTION_ITEM_RE.search(text, max(0, m.start() - 40), m.start())):
                continue
            pos, quote = m.end(), '' if m.group('shut') else m.group('quote')
            if eol < pos:
                eol = text.find('\n', pos)
                if eol < 0:
                    eol = len(text)
            begin = max(0, pos - _BACK)
            head = text[max(begin, text.rfind('\n', begin, pos)):pos]
            own = None if quote else _QUOTE_RE.match(text, pos, eol)
            if own and head.count(own.group(1)) % 2 == 0:
                pos, quote = own.end(), own.group(1)
            end = _string_end(text, pos, quote, eol, head) if quote else _token_end(
                text, pos, eol, head, '&' if m.start() and text[m.start() - 1] in '?&' else '')
            done, value = end, text[pos:end].rstrip('.:')
            if value and not _is_placeholder(value):
                yield m.span('login'), (pos, pos + len(value)), is_certain(value)


def is_certain(value):
    """True for a value that is a password where one may stand."""
    return looks_random(value) or (
        len(value) > 5 and sum(kind.search(value) is not None for kind in _KINDS) > 2 and not _PARTS_RE.match(value))


def is_example(text, start, end):
    """True for a plain word in a comment, which the file was shipped with."""
    begin = text.rfind('\n', max(0, start - _BACK), start) + 1
    return (begin > 0 or start < _BACK) and _COMMENT_RE.match(text, begin) is not None \
        and _PLAIN_RE.fullmatch(text, start, end) is not None


def _in_files(text, path=''):
    """Secrets in the rows of _FILES. path: that of the text, when it is a file."""
    found = [(m, False) for rx in _BARE_ROWS for m in giter(rx, text)]
    for name, above, row, other, sure_row in _FILES:
        done = 0
        if path and name.search(path):
            found += [(m, True) for m in sure_row.finditer(text)]
            continue
        for m in giter(above, text):
            if m.start() >= done:
                named = text.startswith('# /', m.start())
                end = (_SECTION_END_RE if named or not other else other).search(text, m.end())
                done = end.start() if end else len(text)
                found += [(m, True) for m in (sure_row if named else row).finditer(text, m.start(), done)]
    if not _NO_ACCOUNTS_RE.search(text):
        found += [(m, False) for m in _ACCOUNTS_RE.finditer(text)]
    last = eol = -1
    for m, sure in found:
        pos = m.end()
        if not last <= pos <= eol:
            eol = text.find('\n', pos)
            eol = len(text) if eol < 0 else eol
        last = pos
        begin = max(0, pos - _BACK)
        lead = text[max(begin, text.rfind('\n', begin, pos) + 1):m.start()]
        if m.re is _BARE_ROWS[2] and not _STAR_LEAD_RE.match(lead):
            continue
        start, end = _argument(text, pos, eol, lead + m.group())
        value = text[start:end]
        if value and (sure or is_certain(value)) and not (
                _is_placeholder(value) or _EXAMPLE_RE.fullmatch(value) or is_example(text, start, end)):
            yield start, end


def _listed(text):
    """Secrets that a directive, a statement or their own notation shows."""
    for rx in (_ROW_RE, _BLANK_SECRET_RE, _ROUTER_RE, _ARGUMENT_RE, _ARGUMENT2_RE, _PIPED_RE, _HERE_RE, _TWICE_RE, _TYPED_RE, _PRINTED_RE, _CALL_RE, _PLACE_RE,
               _ENTRY_RE, _SNMP_USER_RE, _SQL_RE, _USERSTORE_RE, _SQLPLUS_RE, _XFRM_RE, _TUPLE_RE, _PIN_RE):
        done = eol = -1
        for m in giter(rx, text):
            if m.start() < done:
                continue
            pos = m.end()
            if eol < pos:
                eol = text.find('\n', pos)
                if eol < 0:
                    eol = len(text)
            begin = max(0, pos - _BACK)
            start, end = m.span('hop') if rx is _PLACE_RE and m.group('hop') else _argument(
                text, pos, eol, text[max(begin, text.rfind('\n', begin, pos)):pos], ',' if rx is _PLACE_RE and m.group('mount') else '')
            if rx is _SQLPLUS_RE and start == pos:
                at = text.rfind('@', start, end)
                end = end if at < 0 else at
            if rx is _PIPED_RE:                        # up to the pipe
                end = m.end('said') - (text[m.end('said') - 1] in '"\'')
            while rx is _TYPED_RE and text[end - 2:end] in ('\\r', '\\n'):
                end = start + len(text[start:end - 2].rstrip('\\'))
            done, value = end, text[start:end]
            if (not value or _is_placeholder(value) or value in ('public', 'private')
                    or rx is _XFRM_RE and not _XFRM_LEAD_RE.match(text, max(0, text.rfind('\n', max(0, start - 200), start)))
                    or rx is _TUPLE_RE and is_example(text, start, end)
                    or rx is _SQL_RE and start == pos and _PROSE_RE.fullmatch(value)
                    or rx is _PIPED_RE and '$(' in value and ' ' in value):
                continue
            yield start, end
            second = _SECOND_RE.match(text, end, eol) if rx in (_SNMP_USER_RE, _SQL_RE) else None
            if second:
                span = _argument(text, second.end(), eol, '')
                if not _is_placeholder(text[span[0]:span[1]]):
                    yield span
    yield from (span for _, span, certain in login_pairs(text) if certain)
    for m in giter(_XML_PAIR_RE, text):
        span = _element(text, m.group(1), m.end())
        if span and _SECRET_END_RE.search(text[max(0, m.start() - 40):m.start()].lower()) \
                and not _is_placeholder(text[slice(*span)]):
            yield span
    for m in giter(_CHPASSWD_RE, text):
        item = _ACCOUNT_RE.match(text, m.end())
        while item:
            eol = text.find('\n', item.end())
            if eol < 0:
                eol = len(text)
            span = _argument(text, item.end(), eol, item.group())
            if not _is_placeholder(text[slice(*span)]):
                yield span
            item = _ACCOUNT_RE.match(text, eol)
    for m in giter(_DOC_RE, text):
        command = text[max(m.start() - 200, text.rfind('\n', 0, m.start()) + 1):m.end()]
        reader, pos = _READS_RE.search(command), m.end() + 1
        for line in text[pos:pos + _FAR].split('\n') if reader else ():
            value, end = line.strip(), pos + len(line.rstrip())
            if value == m.group('word'):
                break
            if 'chpasswd' in command:
                value = value.partition(':')[2]
            if value and not _is_placeholder(value):
                yield end - len(value), end
            if reader.group()[:4] == 'sudo' and 'passwd' not in command:
                break                                  # the other lines are for the command
            pos += len(line) + 1
    for m in giter(_DSN_RE, text):
        lead = _DSN_LEAD_RE.search(text, max(0, m.start() - 300), m.start())
        if lead and not _is_placeholder(lead.group(1)):
            yield lead.span(1)
    for rx in (_HASH_RE, _SCHEME_HASH_RE, _GRUB_HASH_RE, _POSTGRES_HASH_RE, _DHCHAP_RE):
        for m in giter(rx, text):
            yield m.span(m.lastindex or 0)
    low = fold(text) or text.lower()
    if 'private-key-format:' in low:
        for m in giter(_DNSSEC_RE, text):
            yield m.span('val')
    for m in giter(_LDIF_KEY_RE, text):
        while m:
            if not _is_placeholder(m.group('val')):
                yield m.span('val')
            m = _LDIF_MORE_RE.match(text, m.end())
    for m in giter(_KEY_ROW_RE, text):
        if not is_pseudonym(m.group('val')):
            yield m.span('val')
    if '.keys' in low:
        for section in giter(_KEY_FILE_RE, text):
            for m in _KEY_LINE_RE.finditer(text, *section.span()):
                if not is_pseudonym(m.group('val')):
                    yield m.span('val')


def _word_lists(text):
    """The commands of text that are lists of their words, each written as a
    command line, and for each word where it is in them and in text."""
    lines, words, size = [], [], 0
    for m in chain(giter(_LIST_RE, text), giter(_FLOW_RE, text)):
        lines.append('\n+')
        size += 2
        program = text[m.start()] == '"' and (
            _PROGRAM_RE.search(text, max(0, m.start() - 300), m.start()) or _ENTRYPOINT_RE.match(text, m.end()))
        if program:
            lines.append(' ' + program.group(1))
            size += 1 + len(program.group(1))
        for item in _ITEM_RE.finditer(text, *m.span()):
            kind = item.lastindex
            start, end = item.span(kind)
            if kind == 4:
                quote = 1 + (text[start] == '\\')
                start, end = start + quote, end - quote
            word = text[start:end]
            if kind == 2 and len(word) % 2 == 0:
                word = bytes.fromhex(word).decode('utf-8', 'replace')
            word = word.replace('\\n', '\v\v')      # a script: a value ends with its line
            # 'password=' has no value, and none follows in the next word
            lines.append(' ' + word[:-1].translate(_NO_SYNTAX) + word[-1:].translate(_NO_END))
            words.append((size + 1, start, end, kind == 2))
            size += 1 + len(word)
    return ''.join(lines), words


def _find(text, known, argv=False, path=''):
    yield from _named(text, argv, known)
    yield from _optioned(text)
    yield from _listed(text)
    yield from _in_files(text, path)


def _in_lists(text, known):
    lines, words = _word_lists(text)
    starts = [w[0] for w in words]
    for start, end in _find(lines, known, True) if words else ():
        for i in range(bisect_right(starts, start) - 1, bisect_right(starts, end - 1)):
            at, first, last, coded = words[i]
            if coded:
                yield first, last
            else:
                begin, last = first + max(0, start - at), min(last, first + end - at)
                yield begin + len(text[begin:last]) - len(text[begin:last].lstrip()), last


def _behind_leads(text, known):
    lines, starts = bare_lines(text)
    for start, end in _find(lines, known) if lines else ():
        first, last = (starts[bisect_right(starts, (at, len(text))) - 1] for at in (start, end - 1))
        yield start - first[0] + first[1] - 1, end - last[0] + last[1] - 1


# behind -p of a script no table knows: with a sign, a digit and both kinds of letters, but not user@host
_ANY_SCRIPT_RE = re.compile(
    r'-p (?<=[ \t]-p )(["\']?)(?=[^\s"\']*\d)(?=[^\s"\']*[a-z])(?=[^\s"\']*[A-Z])(?=[^\s"\']*[@#!%&*?+^~])'
    r'(?!(?<!["\'])[\w.-]+@[A-Za-z])([\w@#!%&*?+^~.-]{8,64})\1(?![^\s"\';)])')


def secret_spans(text, known=(), path=''):
    """(start, end) of every secret in text, ascending and without overlap. path: that of
    the file, for one whose rows nothing else explains."""
    spans = []
    for start, end in sorted([*_find(text, known, path=path), *_in_lists(text, known), *_behind_leads(text, known),
                              *(m.span(2) for m in giter(_ANY_SCRIPT_RE, text))]):
        if spans and start < spans[-1][1]:
            spans[-1] = spans[-1][0], max(end, spans[-1][1])
        else:
            spans.append((start, end))
    return spans


class PasswordScrubber(Scrubber):
    name = 'password'
    """Finds and replaces password values """

    def __init__(self, mappings=None, deterministic=False):
        self.password_dict = dict(mappings.get('password', {})) if mappings else {}
        self._known = frozenset(self.password_dict)    # not what this run finds: the files come in any order
        self._counter = len(self.password_dict)
        self.deterministic = deterministic
        self.path = ''          # of the file that is scrubbed, or its name

    @property
    def mapping(self):
        return self.password_dict

    def _get_fake_password(self, real_value):
        """Returns fake password for a real one."""
        return self._pseudonym('scrubbed_pass', real_value)

    def scrub(self, text):
        """Replaces password values in text. Returns scrubbed text."""
        edits = []
        for start, end in secret_spans(text, self._known, self.path):
            fake = self._get_fake_password(text[start:end])
            key = text[start:end].isdigit() and _QUOTED_KEY_RE.search(text, max(0, start - 20), start)
            edits.append((start, end, key.group(1) + fake + key.group(1) if key else fake))
        return _edited(text, edits)
