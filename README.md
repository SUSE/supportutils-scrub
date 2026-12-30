# supportutils-scrub

**supportutils-scrub** is a Python-based tool designed to mask sensitive or unwanted information from SUSE supportconfig tarballs and network packet captures. This tool assists users and organizations in aligning with data protection policies, privacy requirements, and GDPR compliance standards.

## Features

- **Comprehensive Data Obfuscation**: Obfuscates IPv4/IPv6 addresses, MAC addresses, domain names, hostnames, usernames, hardware serial numbers, system UUIDs, and custom keywords — consistently across every file in the archive.
- **Subnet-Aware IP Mapping**: Maps whole subnets to fake subnets while preserving host offsets (e.g., gateway `.1` remains `.1`), maintaining meaningful routing and topology for troubleshooting. An address that only the name of a file or folder shows is replaced as well, unless it looks like a version (`tool-1.2.3.4.log`: a first number of 1 to 9 or 11 to 19 behind a word other than `log`, `syslog` or `messages`).
- **LDAP / SSSD DN Obfuscation** (v1.2+): Obfuscates LDAP distinguished names in `DC=` format (e.g. `DC=example,DC=com`) found in SSSD configurations. Fake domains preserve the DC= component count so the structure remains readable for support analysis. The `CN` and `OU` of a certificate are replaced as well, also in the form `CN = name` that openssl prints; its company (`O`) and town (`L`) are reported by `--verify`.
- **Hardware Serial Number / UUID Obfuscation** (v1.3+): Detects and replaces hardware serial numbers and system UUIDs from `dmidecode` output (`Serial Number:`, `UUID:`, `Asset Tag:`), the serial numbers `hwinfo`, `udevadm`, `smartctl`, `nvme`, `ipmitool`, `lspci`, `multipath`, the tools of RAID controllers and the kernel log print, those of virtual machines and storage targets, the machine ID, the ID of a machine at Amazon, Azure or Google and of the networks and disks that belong to it (`i-...`, `vpc-...`, `vol-...`), and the number of a Windows domain (`S-1-5-21-...`). Placeholder values like `Not Specified` are not touched. An asset tag that may be an ordinary word or number (`Dell`, `10042`) and a serial number like `00000001` are replaced behind their label only, all others in every file.
- **Email Address Obfuscation** (v1.3+): Detects and replaces email addresses consistently across all files. Systemd template units (e.g., `user@1000.service`) and the addresses of SUSE (`suse.com`, `suse.de`, `opensuse.org`) are preserved, as are the authors of the modules that belong to the kernel in the output of `modinfo`, unless the run replaces their domain. An address or a domain that a setting writes as a regular expression (`jane\.roe@corp\.example\.com`) is replaced too, and so is `jane.roe` wherever it stands alone. A name of one word (`doesmith@corp.example.com`) may be an ordinary word: `--verify` reports where one of the system's own domain is left.
- **Password Value Obfuscation** (v1.3+): Replaces password values in configuration lines (e.g., `password=secret123`, `DB_PASS: secret123`) while preserving the key prefix, those given to a command (`mysql -uroot -psecret123`, `curl -u user:secret123`, `echo secret123 | passwd --stdin bob`), also where an audit record, a container listing or a log has the command as a list of its words, and the first password that a database or service prints to its log. A value on the line after its key is found too, of a block of several lines only the first. A file that holds nothing but secrets is recognised by its rows: `.pgpass` (port 5432 or `*`), `ipsec.secrets`, `sasl_passwd` (with `[host]:port`), `chrony.keys` and `ntp.keys` (rows with the type of the key, `1 SHA1 ...`). `chap-secrets`, `pap-secrets`, `raddb/server`, `pam_radius_auth.conf`, the `userlist.txt` of PgBouncer and the files of monit are recognised by their name (v1.20+): in text from standard input they are not, unless a heading names the file. Values already redacted by supportconfig (`*REMOVED BY SUPPORTCONFIG*`) are skipped, and so is what is no secret itself: the name of a stored one (`existingSecret: erp-db`), a variable (`$DB_PASSWORD`, `self.password`), a word such as `none` or `on`, and a lower-case word in brackets (`[hidden]`). A long, random looking secret (from 12 characters, letters and digits) is replaced wherever it stands in the output once one file of the run has named it (v1.16+), a short one or a word only where it is named.
- **Cloud Token / Credential Obfuscation** (v1.4+): Detects and replaces AWS access keys (AKIA/ASIA), AWS secret keys, Azure connection strings and SAS tokens, GCP private keys, JWTs, bearer tokens, and tokens known by their first letters (GitHub, GitLab, npm, PyPI, Docker Hub, Vault, Slack, Google, Dynatrace, Grafana, Stripe, Rancher, RKE2, k3s and others), also the numbers of AWS accounts, Azure subscriptions and tenants, what tells whose an SSH key is (its comment and its fingerprint), and the body of certificates and private keys (PEM or base64, also when one end was cut off): a certificate names its owner, the company and the hosts to whoever decodes it.
- **Hosts**: The machine itself, the nodes of its cluster and the names in `/etc/hosts`, in DNS zones and in a shell prompt (`jdoe@jupiter:~>`) are learned whatever they look like. Another machine that a log, a setting, a listing or the output of a tool names (`rhost=`, `known_hosts`, `ProxyJump`, `ping`, a URL) is learned when its name has a digit, a dash or a domain (`web07`, `erp-db`): a learned name is replaced in every file, and one that is an ordinary word (`jupiter`) would take that word with it. `--verify` reports those, unless they stand in a sentence only (`cannot reach jupiter`), and `--hostname` replaces them. A machine called like a service or a package (`nfs-server`, `salt-master`) that only a log or a setting names is neither replaced nor reported: give it to `--hostname` too. NFS netgroups (`@build`) are not recognised. The names of files, folders and archives are read too: a machine that only such a name shows is replaced when it is written in full (`web17.corp.example.com.log`), a short one (`web18.log`) is not. `--verify` reports it when it looks like a machine of the run (`web17`).
- **Accounts**: The name of a home folder is replaced as well (`/home/jdoe`, `/Users/jdoe`, `C:\Users\jdoe`). With a login its owner goes too: the full name, room and phone in its `passwd` row, the name in an AutoYaST profile. So do the company, the contact and the phone number given to `supportconfig -O -N -P`; one of a single word (`Target`) is only reported by `--verify`. A name that someone only tried to log in with (`Invalid user x`) is not learned, and becomes `user0` where it stands. The account of a package or a product (`postgres`, `spacewalk`, `robot`) is neither replaced nor reported: give it to `--username` if it tells something.
- **Recorded Sessions and Excerpts**: The codes for colours, cursor and window title in a recorded terminal session cut names in two and are dropped from the output. Lines behind the file name that `grep` writes, the number of `cat -n`, the sign of `diff` or the `>` of a quoted mail are read like the lines themselves.
- **Not Recognised**: names that were given to something other than a machine, an account or a domain (shares, containers, printers, cluster resources, databases, volumes, groups, scripts) and free text (descriptions, comments, a login banner). When one of them says who or what is behind it, put it into the keyword file.
- **Flexible Input Modes** (v1.2+): Accepts `.txz`/`.tgz` supportconfigs, `crm_report`/`hb_report` `.tar.gz` archives, plain directories, single files, and stdin — making it easy to obfuscate the output of commands like `journalctl` directly in a pipeline.
- **Multi-Archive / Cluster Support** (v1.2+): Process multiple supportconfigs in one run with shared mappings, keeping values consistent across all HA cluster nodes.
- **PCAP Obfuscation**: Rewrites tcpdump captures using the same subnet-aware IP mappings via `tcprewrite`, ensuring logs and packet captures tell a consistent story.
- **Consistency Across Runs**: Mapping files (plain or encrypted) can be saved and reloaded to guarantee the same fake values are reused across different runs or supportconfigs.
- **Multi-Layer Post-Scrub Verification** (v1.3+): `--verify` performs a deep scan of the scrubbed output using six verification layers: (1) mapping-based checks, (2) IPv4 allowlist — flags any IP not in the fake pools, (3) MAC allowlist — flags any MAC not using the fake OUI, (4) pattern scan — detects emails, private keys, API tokens, JWTs, passwords, LDAP DNs, and Kerberos principals independent of the mapping, (5) identity extraction (folder mode) — parses the original supportconfig for hostname, IPs, MACs, DNS servers, and serials, then verifies none survive in the scrubbed output, (6) names and passwords the run did not know. Exits with code 3 if leaks are found.
- **Coverage & Verification Report** (v1.3+): `--report` writes a JSON file listing which files contained each data category and, when combined with `--verify`, includes the full list of verification findings — useful for compliance evidence and auditing.
- **Parallel Scrubbing** (v1.6+): `--jobs N` scrubs and verifies with N worker processes (`--jobs auto` uses all CPUs). On large supportconfigs this cuts total runtime roughly by the worker count; big files are split into chunks so a single huge `messages.txt` no longer pins one core.
- **Unpacked Output** (v1.6+): `--unpacked` skips the repack — the `_scrubbed/` folder is the output, and compressed files inside the tree are written back plain. Faster, much lower peak memory, and convenient for reviewing the result before sharing.
- **SAP System ID Obfuscation** (v1.6+): SAP SIDs are detected in paths (`/usr/sap/<SID>`, `/sapmnt/<SID>`), cluster resource names (`rsc_SAP_<SID>`), environment variables (`SAPSYSTEMNAME`), and `<sid>adm` usernames, and replaced consistently (`QX4` and `qx4adm` become `HA1` and `ha1adm`). Off by default since v1.17, switch it on with `obfuscate_sap_sid = yes`. An account like `qx4adm` is replaced in both cases where nothing else names the SID.
- **Binary Files Removed** (v1.9+): systemd journal files and `utmp`, `wtmp`, `btmp` and `lastlog` (also rotated and compressed) are binary: the scrub cannot rewrite them, and they hold the account names, host names and addresses it removes everywhere else. Like binary `sa` data they are removed from the output, and so is every other file inside an archive or folder that is not text: captures, databases, images, `zip` and `rpm` files, UTF-16 text and memory dumps (`vmcore`, `core.<pid>`). Each one is named on the terminal. A dump holds whatever was in memory, passwords and customer data included, and cannot be scrubbed: if support needs one, send it on its own. A log with a few zero bytes, or with a hole of them because it was truncated while a program was writing to it, is text and is scrubbed. A file that supportconfig added in base64 (`uuencode -m`) is decoded and scrubbed when it is text, and removed when it is not.
- **Check Any Output** (v1.9+): `--verify-output PATH --mappings MAP` scrubs nothing and checks an already scrubbed folder or archive, of this tool or another one.
- **Performance Diagnostics** (v1.6+): `--verbose` prints live phase times, the slowest files, and a final phase table with peak memory; `--profile` gives a per-scrubber timing breakdown.

## Installation

### 1. RPM Installation

The supportutils-scrub package is available from the Open Build Service. Choose the appropriate repository for your distribution:

#### openSUSE Leap 15.6 / SLE 15 SP6
```bash
zypper addrepo https://download.opensuse.org/repositories/home:ronald_pina/15.6/home:ronald_pina.repo
zypper refresh
zypper install supportutils-scrub
```

#### openSUSE Leap 15.X / SLE 15 SPX (Generic for any 15.x version)
Replace 15.X with your specific version (e.g., 15.5, 15.4, 15.3):
```bash
zypper addrepo https://download.opensuse.org/repositories/home:ronald_pina/15.X/home:ronald_pina.repo
zypper refresh
zypper install supportutils-scrub
```

#### Direct Downloads and Other Distributions
For direct RPM downloads or other distributions, visit the Open Build Service page:
[https://software.opensuse.org//download.html?project=home%3Aronald_pina&package=supportutils-scrub]

### 2. Install with pip

```bash
git clone https://github.com/openSUSE/supportutils-scrub
cd supportutils-scrub
pip install .
```

### 3. Using the Git folder

```bash
git clone https://github.com/openSUSE/supportutils-scrub
cd supportutils-scrub
export PYTHONPATH=$PWD/src:$PYTHONPATH
./bin/supportutils-scrub /var/log/scc_terminus_250814_1549.txz --verbose
```

## Usage

### Basic Supportconfig Obfuscation

```bash
supportutils-scrub /var/log/scc_terminus_250814_1549.txz \
     --verbose  \
     --domain "corp.example.com"  \
     --hostname "db-prod-01,app-server"  \
     --username "ron,jdoe"    \
     --keywords "ProjectX,CustomerBeta,SecretDevice"
```

**Output:**
```
=============================================================================
          Obfuscation Utility - supportutils-scrub
                      Version : 1.20
                 Release Date : 2026-12-31

 supportutils-scrub masks sensitive information from SUSE supportconfig
 tarballs, directories, plain files, and network captures. It replaces
 IPv4/IPv6 addresses, MAC addresses, domain names, hostnames, usernames,
 hardware serials, UUIDs, email addresses, passwords, and cloud tokens
 (AWS/Azure/GCE) consistently across all files in the archive.
 Mappings are saved to /var/tmp/obfuscation_HOSTNAME_TIMESTAMP_mappings.json
 (or .json.enc with --encrypt-mappings) and can be reused across runs
 with --mappings to keep values consistent across multiple archives.
=============================================================================

[✓] Archive extracted to: /var/log/supportutils-scrub-k3x9ab2c/scc_host-1_250814_1549_scrubbed
        basic-environment.txt
        basic-health-check.txt
        boot.txt
        network.txt
        sssd.txt
        [... additional files ...]

------------------------------------------------------------
 Obfuscation Summary
------------------------------------------------------------
| Files obfuscated          : 72
| Usernames obfuscated      : 1
| IP addresses obfuscated   : 20
| IPv4 subnets obfuscated   : 8
| MAC addresses obfuscated  : 86
| Domains obfuscated        : 7
| Hostnames obfuscated      : 2
| IPv6 addresses obfuscated : 44
| IPv6 subnets obfuscated   : 2
| Serials/UUIDs obfuscated  : 3
| Emails obfuscated         : 2
| Passwords obfuscated      : 1
| Cloud tokens obfuscated   : 0
| Keywords obfuscated       : 2
| Total obfuscation entries : 180
| Size                      : 1.97 MB
| Owner                     : root
| Output archive            : /var/log/scc_host-1_250814_1549_scrubbed.txz
| Mapping file              : /var/tmp/obfuscation_20250815_125900_mappings.json
| Audit log                 : /var/tmp/obfuscation_20250815_125900_audit.json
------------------------------------------------------------
```

> Note: The output archive filename has the real hostname replaced (e.g. `scc_terminus_...` → `scc_host-1_...`).

### Multi-Archive Mode — HA Clusters (v1.2+)

Pass all cluster archives in a single run — both node supportconfigs and the `crm_report`/`hb_report` `.tar.gz`. Mappings are chained so the same real value always maps to the same fake value across all archives:

```bash
supportutils-scrub scc_hana-t1_260222_2336.txz scc_hana-t2_260222_2337.txz crm_report-Mon-23-Feb-2026.tar.gz
```

Or reuse mappings from a previous run for consistency:

```bash
# Node 1 — creates the mapping file
supportutils-scrub scc_hana-t1_260222_2336.txz

# Node 2 + crm_report — reuse node 1 mappings
supportutils-scrub scc_hana-t2_260222_2337.txz crm_report-Mon-23-Feb-2026.tar.gz \
    --mappings /var/tmp/obfuscation_20260222_125900_mappings.json
```

### Stdin / Pipeline Mode (v1.2+)

Pipe any text through the scrubber using an existing mapping file. Useful for obfuscating live command output before sharing:

```bash
journalctl -u pacemaker --since "1 hour ago" \
  | supportutils-scrub - --mappings /var/tmp/obfuscation_20260309_142201_mappings.json \
  > pacemaker_scrubbed.log
```

### Streaming Mode — Live Pipes (v1.3+)

By default, stdin mode reads all input before producing any output (batch mode). This is correct for files but **blocks indefinitely** on a live source like `journalctl -f`.

Use `--stream` to scrub and flush the lines as they come. The first 500 lines, or those of the first 3 seconds, are read before any of them is written, so that the names in them are known:

```bash
# Live journal — scrub and flush each line in real time
journalctl -f | supportutils-scrub --stream --no-mappings

# Live pacemaker journal with explicit entities
journalctl -f -u pacemaker \
  | supportutils-scrub --stream \
      --hostname node1,node2 \
      --domain corp.example.com \
      --mappings /var/tmp/obfuscation_20260309_142201_mappings.json

# Feed scrubbed live logs directly to a local AI agent
journalctl -f \
  | supportutils-scrub --stream --no-mappings \
  | ai-agent --listen-stdin
```

> **Note:** After that window a name is replaced from the line on that shows it for certain, such as a login. Lines written before may hold it in a form that does not. Declare known hostnames, domains, and usernames with `--hostname`, `--domain`, `--username`, or give a mapping with `--mappings`, when using `--stream`.

### Single File Mode (v1.2+)

Scrub a single plain-text file. A `_scrubbed` copy is written next to the original. A binary file is refused. A log that goes on growing is taken up to the line it had when its names were learned; a compressed file that is still being written is refused:

```bash
supportutils-scrub /var/log/messages
# Output: /var/log/messages_scrubbed
```

Each real TLD (`.com`, `.net`, `.de`, ...) is mapped to a unique 3-letter sequence (`aaa`, `aab`, `aac`, ...) that is consistent across runs when reusing a mapping file.

### PCAP Obfuscation with tcprewrite

Pass a capture next to the supportconfig it belongs to and both are scrubbed
in one run. Inputs can come in any order; the supportconfigs and other text
inputs go first, then every capture (`.pcap`, `.pcapng`, `.cap`, recognised by
its content) is rewritten with the mapping the run built:

```bash
supportutils-scrub scc_myhost_250815_1259.txz network.cap
# -> scc_host-1_250815_1259_scrubbed.txz  network_scrubbed.cap
```

The rewritten capture goes next to the input (or to `--output-dir`, or
`--pcap-out-dir` when given). When a capture cannot be rewritten (`tcprewrite`
missing, no IPv4 subnet to map) no scrubbed copy is written and the run exits
with 2, or with 1 when it was the only input. A capture inside a supportconfig
or a folder is removed from the output like any binary file; give it as an
input of its own to get it rewritten.

Only the IPv4 addresses of the packets are replaced. What the packets carry
stays as it was sent: the names in DNS answers, logins, web pages. `--verify`
searches the rewritten captures for the real values of the mapping, so with
unencrypted traffic it nearly always ends with 3. Look at such a capture before
you send it.

To rewrite captures later with a saved mapping:

```bash
supportutils-scrub \
  --rewrite-pcap \
  --mappings /var/tmp/obfuscation_20250815_125900_mappings.json \
  --pcap-in /var/log/trace.pcap /var/log/trace2.pcap \
  --pcap-out-dir /var/log/ \
  --print-tcprewrite
```

```
=== PCAP rewrite mode (IPv4 only) ===
- Input files      : trace.pcap trace2.pcap
- Output directory : /var/log/
- IPv4 rules found : 22

IPv4 subnet rewrite rules (most-specific first):
  192.168.100.0/31  ->  100.112.2.0/31
  88.99.86.0/24     ->  198.18.4.0/24
  192.168.122.0/24  ->  100.112.1.0/24
  192.168.100.0/24  ->  100.112.0.0/24
  10.168.6.0/24     ->  100.80.4.0/24
  ...
[✓] Rewrote pcap file: /var/log/trace_scrubbed.pcap
```

**Requirements:** Install `tcprewrite` (package: `tcpreplay`). Prefer pcaps captured on a specific interface (e.g., `-i eth0`), not `-i any`.

## Command-Line Options

### Supportconfig Processing

- `supportconfig_path`: Path(s) to `.txz`/`.tgz` archive(s), a folder, a plain file, or `-` for stdin. Multiple archives share mappings.
- `--config PATH`: Path to configuration file (default: `/etc/supportutils-scrub/supportutils-scrub.conf`)
- `--verbose`: Enable verbose output
- `--quiet`: Suppress the startup banner and per-file listing. Errors and warnings still go to stderr. Useful when called from scripts or `supportconfig`. A run that fails ends with 3 instead of 1, because `supportconfig -j` packs the original data on 1.
- `--mappings FILE`: JSON or encrypted `*.json.enc` mapping file from a prior run. Prompts for passphrase automatically when the file is encrypted; the mapping of the new run is encrypted too.
- `--preload`: Learn names (hostnames, domains, users, serials, and SIDs when they are switched on) and networks from every input, write the mapping, and scrub nothing. With `--mappings FILE` the mapping goes to FILE. Run it over all captures of a case first so each later scrub with `--mappings` starts with the complete name set. A mail address, MAC address, password or token that only a later scrub meets gets the same pseudonym in every capture. New names and networks are numbered in each scrub: `host-7` of one capture may be another machine in the next.
- `--username USERNAMES`: Additional usernames to obfuscate (comma/semicolon/space-separated). Logins of two letters or of less than six digits (`4711`) are not learned, since they stand everywhere in a log: give them here. An everyday word (`admin`, `test`) is not replaced, and the run says so: use `--keywords` for it.
- `--hostname HOSTNAMES`: Additional hostnames to obfuscate
- `--domain DOMAINS`: Additional domains to obfuscate. A name with letters outside ASCII is replaced in its `xn--` form too. What is no domain name is reported and not replaced; give it to `--keywords`.
- `--keywords KEYWORDS`: Additional keywords to obfuscate
- `--keyword-file FILE`: File containing keywords to obfuscate (one per line). A `#` followed by a blank starts a comment; `#Falke` and `Summer#2026` are keywords. A file that is missing or cannot be read ends the run.
- `--output-dir DIR`: Write the scrubbed archives, files and captures to DIR instead of next to the input. The output of a folder always goes next to the folder.
- `--report`: Write a JSON coverage/verify report next to the mapping file. Includes coverage data and, with `--verify`, the full list of verification findings.
- `--verify`: Multi-layer post-scrub verification: mapping checks, IP/MAC allowlists, pattern scan (emails, secrets, keys), and identity extraction. Runs with `--jobs` workers. Prints the findings per category and the first 20 values, and implies `--report`: the report next to the mapping file lists all of them (not with `--no-mappings` or an encrypted mapping). Exits with code 3 if leaks are found, 2 if only names or passwords the run did not know are.
- `--verify-output PATH`: Scrub nothing; check an already scrubbed folder or archive against `--mappings`. With `--verify-mapping-only` only the mapping's real values are looked for (for the output of another tool). Exits as `--verify` does.
- `--jobs N`, `-j N`: Scrub and verify with N worker processes (`auto` = all CPUs). Without it the tool takes as many as the machine can spare: up to half of the CPUs and 16, with 500 MB of free memory and 2 MB of text for each, at a lower priority (`nice` 10). `--jobs 1` does everything in one process. With more than one process the fake values are deterministic and hash-based, so they differ from those of one process but stay consistent across the archive. Two fakes that end in the same twelve characters stand for the same value, and the mapping file lists one of them.
- `--unpacked`: Leave the scrubbed output fully unpacked — the `_scrubbed/` folder is the output, no `.txz` repack. Compressed files (`.gz`/`.xz`/`.bz2`) inside the tree are written back plain.
- `--profile`: Measure and print where scrub time is spent (per-scrubber totals, throughput, slowest files). Forces serial mode.
- `--report-file FILE`: As `--report`, but write to an explicit path (implies `--report`).
- `--stream`: Streaming stdin mode. Reads the first 500 lines, or those of the first 3 seconds, to learn the names in them, then scrubs and flushes the lines as they come and goes on learning. Required for live pipes such as `journalctl -f`. Without this flag, stdin mode waits for EOF before producing any output.

### PCAP Processing

- `--rewrite-pcap`: Enable PCAP rewriting mode
- `--pcap-in FILES`: Input PCAP file(s) to obfuscate
- `--pcap-out-dir DIR`: Output directory for obfuscated PCAPs (default: current directory)
- `--print-tcprewrite`: Print the exact tcprewrite command being executed
- `--tcprewrite-path PATH`: Path to the tcprewrite binary (default: `tcprewrite`)

### Security Options

- `--secure-tmp`: Extract archives to `/dev/shm` (RAM-backed tmpfs) so sensitive data never touches persistent storage. Falls back to `/var/tmp` with a warning if unavailable. Without it they are extracted next to the archive, or in `--output-dir`: use an output folder that only you can read. The extracted data is removed at the end, also when the run is interrupted or terminated; only after a `kill -9` it stays.
- `--encrypt-mappings`: Encrypt the mapping file with a passphrase (AES-128/Fernet). The file is saved as `*.json.enc`. Requires `pip install cryptography`. Also settable via `encrypt_mappings = yes` in the config file.
- `--no-mappings`: Do not write a mapping file. Use for one-shot obfuscation where the mapping file itself is a risk.
- `--decrypt-mappings FILE`: Decrypt and print an encrypted mapping file (`*.json.enc`) to stdout, then exit. Passing a `*.json.enc` file as a positional argument triggers decrypt mode automatically.

## Configuration File

Default: `/etc/supportutils-scrub/supportutils-scrub.conf`

```ini
# Obfuscation controls
obfuscate_private_ip = no     # Set 'yes' to also obfuscate private IPs (10.x, 172.16.x, 192.168.x, ULA, the fe80:: prefix)
obfuscate_public_ip = yes
obfuscate_domain = yes
obfuscate_username = yes
obfuscate_hostname = yes
obfuscate_mac = yes
obfuscate_ipv6 = yes
obfuscate_serial = yes
obfuscate_email = yes
obfuscate_password = yes
obfuscate_token = yes
obfuscate_http_auth = yes
obfuscate_ldap = yes
obfuscate_sap_sid = no        # Set 'yes' to also obfuscate SAP system IDs and <sid>adm

# Hostnames that must never be obfuscated (extends the built-in preserve set:
# localhost and product-default container names like uyuni-server)
# hostname_preserve = build-host,repo-mirror

# Security controls
secure_tmp = no               # Set 'yes' to extract to /dev/shm (RAM only)
encrypt_mappings = no         # Set 'yes' to encrypt the mapping file with a passphrase
```

**Note:** Private IP addresses are not obfuscated by default. The part of an IPv6 address that names one machine is replaced all the same: the host part of a link-local address (`fe80::5054:ff:feab:cdef`), and a MAC address inside any other. Addresses like `fe80::1`, which every network has, stay. `obfuscate_ipv6 = no` keeps them all.

## Mapping File Structure

The mapping file (`/var/tmp/obfuscation_*_mappings.json`) records every translation made during a run:

```json
{
    "ip": {
        "10.168.196.180": "100.80.0.180",
        "148.251.5.46": "198.18.0.46",
        "192.168.100.128": "100.112.0.128"
    },
    "domain": {
        "corp.example.com": "dom1.aaa",
        "sub.corp.example.com": "sub_0.dom1.aaa",
        "suse.net": "dom2.aab"
    },
    "user": {
        "ron": "user1",
        "admin": "user2"
    },
    "hostname": {
        "db-prod-01": "host-1",
        "app-server": "host-2"
    },
    "mac": {
        "52:54:00:9a:c4:ad": "00:1A:2B:00:00:00",
        "52:54:00:95:95:72": "00:1A:2B:00:00:01"
    },
    "ipv6": {
        "2a07:de40:a102:6::": "3fff:0:0:6::",
        "2a07:de40:a102:6:1618:77ff:fe43:a6bb": "3fff::6:21a:2bff:fe00:2"
    },
    "serial": {
        "ABC123XYZ456": "SERIAL_0",
        "12345678-abcd-ef12-3456-789012345678": "00000000-0000-0000-0000-000000000001"
    },
    "keyword": {},
    "email": {
        "admin@company.com": "email_1@scrubbed.local",
        "user@corp.example.com": "email_2@scrubbed.local"
    },
    "password": {
        "ce99185f0ff046d3": "scrubbed_pass_1"
    },
    "cloud_token": {
        "AKIA...EXAMPLE": "SCRUBBED_AWS_KEY_1"
    },
    "subnet": {
        "10.168.196.0/24": "100.80.0.0/24",
        "148.251.5.0/24": "198.18.0.0/24",
        "192.168.100.0/24": "100.112.0.0/24"
    },
    "tld_map": {
        "com": "aaa",
        "net": "aab",
        "de":  "aac"
    },
    "state": {
        "pool_cursor_public": 1792,
        "pool_cursor_priv10": 4352,
        "pool_cursor_priv172": 0,
        "pool_cursor_priv192_168": 514,
        "pool_cursor_linklocal": 0,
        "own_domains": ["corp.example.com"]
    },
    "ipv6_subnet": {
        "2a07:de40:a102::/48": "3fff::/48"
    }
}
```

**IMPORTANT:** Never share the mapping file with SUSE Support or any third party. It contains the translation between real and obfuscated data and must remain private.

## Audit Trail

After every run, an audit log is written to `/var/tmp/obfuscation_TIMESTAMP_audit.json` (mode 0600). It records:

```json
{
    "tool":         "supportutils-scrub",
    "version":      "1.4",
    "timestamp":    "2026-04-04T14:22:01Z",
    "operator":     "root",
    "hostname":     "myserver",
    "mode":         "archive",
    "inputs":  [{"path": "/var/log/scc_node1.txz",          "sha256": "e3b0c4..."}],
    "outputs": [{"path": "/var/log/scc_node1_scrubbed.txz", "sha256": "a665a4..."}],
    "cli_args":     ["--domain", "corp.example.com"],
    "mapping_file": "/var/tmp/obfuscation_20260309_142201_mappings.json"
}
```

This provides chain of custody: proof of who ran the tool, on which files, producing which output. The audit log and the report of `--report` hold real data (this host, the operator, file names, the options, what `--verify` found). Keep them with the mapping file and never send them with the scrubbed archive.

## Data Sovereignty and Security

- **Customer responsibility:** Always review the obfuscated output before sharing to confirm all sensitive data is properly masked.
- **Data sovereignty compliance:** This tool supports SUSE's commitment to digital sovereignty by letting customers control their sensitive data while still receiving technical support.
- **Keyword obfuscation:** Use `--keywords` or `--keyword-file` to remove additional sensitive strings not caught automatically.

## Security Hardening

For use in sensitive environments, the following optional security controls are available:

### Encrypted Mapping File

The mapping file maps every real value to its fake replacement — if leaked alongside the scrubbed archive, it fully reverses the obfuscation. Protect it:

```bash
supportutils-scrub /var/log/scc_node1.txz --encrypt-mappings
# Prompts for passphrase → writes obfuscation_*_mappings.json.enc
```

To reuse an encrypted mapping file for scrubbing another archive, pass it directly to `--mappings`. The tool detects the `.enc` extension and prompts for the passphrase. The mapping of the new run holds all of the old one, so it is encrypted too, and the tool asks for its passphrase first:

```bash
supportutils-scrub /var/log/scc_node2.txz \
    --mappings /var/tmp/obfuscation_20260309_142201_mappings.json.enc
# Mapping file encryption passphrase: (prompted, twice)
# Passphrase for ...: (prompted)
```

To inspect the encrypted file later, simply pass it to the tool:

```bash
supportutils-scrub /var/tmp/obfuscation_20260309_142201_mappings.json.enc
# or explicitly:
supportutils-scrub --decrypt-mappings /var/tmp/obfuscation_20260309_142201_mappings.json.enc
Passphrase for ...:
{ ... JSON output ... }
```

Settable in config: `encrypt_mappings = yes`

### RAM-Only Temporary Extraction

By default, archives are extracted to disk. Use `--secure-tmp` to extract to `/dev/shm` (tmpfs) so sensitive data stays in RAM only and is removed at the end, also when the run is interrupted:

```bash
supportutils-scrub /var/log/scc_node1.txz --secure-tmp
```

Settable in config: `secure_tmp = yes`

### No Mapping File

When a one-shot scrub is sufficient and no mapping file should exist on disk:

```bash
supportutils-scrub /var/log/scc_node1.txz --no-mappings
```

### Post-Scrub Verification (v1.3+)

After scrubbing, `--verify` performs a multi-layer scan of the output to detect remaining sensitive data:

1. **Mapping-based** — checks that all known real values were replaced
2. **IPv4 allowlist** — every IP in the output must be in a known-safe range (fake pools, loopback, multicast, documentation nets). Private IPs are safe when `obfuscate_private_ip = no`.
3. **MAC allowlist** — every MAC must use the fake OUI prefix (`00:1A:2B`). Broadcast (`ff:ff:ff:ff:ff:ff`) and null MACs are safe.
4. **Pattern scan** — detects emails, private keys, certificates, API tokens, JWTs, passwords, LDAP DNs, and Kerberos principals — independent of the mapping.
5. **Identity extraction** (folder mode) — parses `basic-environment.txt`, `network.txt`, and `hardware.txt` from the original to extract hostname, IPs, MACs, DNS servers, serial numbers, and UUIDs, then verifies none survive in the scrubbed output.
6. **Names and passwords the run did not know**: a scrub replaces the names it learned or was given, and the first check looks for those only. This one reports a host, account, domain or company name, a contact or a location wherever only such a name can stand (`Host`, `rhost=`, `server:/export`, the owner in `ls -l`, a certificate's subject, `syscontact`, `jdoe@db21`, `db21 10.1.1.9`), once per file, and as `unlisted password` a word of small and capital letters and digits on a line that speaks of a password or behind `-p`. It may be an ordinary word, so these findings alone exit 2. If one is confidential, scrub the original again with `--hostname`, `--domain`, `--username` or `--keywords`.

```bash
supportutils-scrub /var/log/scc_node1.txz --verify
# [✓] VERIFY: No sensitive data found in scrubbed output.
```

If leaks are found, the tool reports the exact file, line number, category, and value. Use `--report` to save the full findings list.

What the scan reads:

- **Binary files** in a tree that another tool or an older version wrote still hold whatever they held. Their bytes go through the same checks, with a zero byte ending a line as a line end does. A value is reported once per file as `<category> in binary file`, with the number of times it was seen.
- **Archives still packed** in such a tree are read member by member and reported as `<archive>!/<member>`, also inside one another.
- **Names** of files, directories and archive members.

#### Checking an output without scrubbing

`--verify-output` checks a folder or an archive that is already scrubbed, by this tool or by another one, against a mapping:

```bash
# the mapping is the one a run of this tool saved for the same original
supportutils-scrub --verify-output scc_node1_scrubbed --mappings /var/tmp/obfuscation_..._mappings.json --jobs 8
supportutils-scrub --verify-output other_tool_output.txz --mappings MAP.json --verify-mapping-only
```

It prints one row per category (findings, occurrences, distinct values, files) and exits as `--verify` does. `--verify-mapping-only` looks only for the mapping's real values: the address allowlists and pattern checks expect this tool's own pseudonyms and would report another tool's.

### Coverage & Verification Report (v1.3+)

Write a JSON report including coverage data and (with `--verify`) the full list of verification findings:

```bash
supportutils-scrub /var/log/scc_node1.txz \
    --verify --report-file /var/tmp/scrub_report_$(date +%Y%m%d).json
```

## Performance (v1.6+)

For large supportconfigs, run scrub and verify across multiple worker processes:

```bash
supportutils-scrub /var/log/scc_bignode.txz --jobs 8 --verify --secure-tmp
```

An archive with 20 MB of text takes about 9 seconds (scrub + verify) on a machine with four or more CPUs. Notes:

- Without `--jobs` the search for names, the scrub and `--verify` run in as many processes as the machine can spare (see `--jobs`). Extract and repack stay serial.
- A line of a log is read once: one that says the same with another time, process or other plain numbers gets what the first one got. `--verify` does not rely on the numbers and reads those lines.
- In the listings of `/sys` and `/proc`, which can be half of the text, a row is read again only when it shows a part that no row above it had, or one that was replaced.
- Since v1.8 each pattern is run only on the parts of a text that hold one of the literals it needs, with the same result as before: a 5.6 GB case folder that took 42 s on 48 workers took about 6 s. The versions after 1.14.1 read every text for the names of other machines, domains and accounts, which takes about five times the CPU of 1.14.1.
- Since v1.8 rewritten `.xz` and `.gz` logs and the repacked archive are compressed at level 2: faster to write, and the logs come out larger (measured: `.xz` 49 %, `.gz` 17 %).
- A folder input is copied by block clone where the filesystem offers one (XFS with reflink, btrfs), so large files the scrub never rewrites cost no I/O.
- `--unpacked` skips the xz repack entirely (the `_scrubbed/` folder is the output) and reduces peak memory several-fold — the repack is the most memory-hungry phase.
- `--secure-tmp` (tmpfs extraction) has no measurable performance cost; the pipeline is CPU-bound.
- Use `--verbose` to see live phase times, the slowest files, and a final phase table with peak memory; use `--profile` for a per-scrubber breakdown (forces serial mode).

## Disclaimer

supportutils-scrub is a best-effort obfuscation tool. It does not guarantee that all sensitive data has been removed from the output. The operator is responsible for reviewing the scrubbed output before sharing it with any third party. Use `--verify` to perform an automated post-scrub scan, but note that automated verification cannot detect all forms of sensitive data. SUSE accepts no liability for data disclosed in scrubbed archives.

## License

This program is free software; you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation; version 2 of the License.

## Author

Ronald Pina <ronald.pina@suse.com>

## See Also

- [supportconfig](https://github.com/openSUSE/supportutils)
- [tcpreplay/tcprewrite](https://tcpreplay.appneta.com/)
