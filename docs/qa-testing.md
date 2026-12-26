# Testing a supportutils-scrub maintenance update

For QA of an update on SLE 15 (released into `SUSE:SLE-15-SP1:Update`, used by
SP1 to SP7) and SLES 16. Every step is in `scripts/qa-smoke.sh`, which needs
no network and uses only made-up data in steps 1-4. Run it as root on the
updated system:

    zypper in supportutils-scrub supportutils tar xz
    bash qa-smoke.sh        # exit 0 = every step passed

Steps 5 and 6 run `supportconfig`, take a few minutes each, and are skipped
when supportconfig or its `-j` option is missing (supportutils older than
3.2.14, as on SP3 to SP5). The work folder under `/var/tmp/scrubqa.*` keeps a
real, unscrubbed supportconfig of the test machine; delete it afterwards.

## Steps and expected results

1. **Package.** `rpm -V supportutils-scrub` is clean, the man page is
   listed, `/etc/supportutils-scrub/supportutils-scrub.conf` exists (from
   SLES 16 on it is `/usr/etc/supportutils-scrub/supportutils-scrub.conf`). An
   update keeps a changed config file (`%config(noreplace)`).
2. **Starts on the system Python** (3.6 on SLE 15). `supportutils-scrub -h`
   exits 0 without a traceback. This is bsc#1269784: 1.5 needed Python 3.7.
3. **Made-up supportconfig.** `supportutils-scrub scc_qanode1_….txz --verify
   --jobs auto` exits 0 and writes `scc_<fake host>_…_scrubbed.txz`. None of
   the made-up hostnames, domain, IPv4/IPv6 addresses (also in the hex form of
   `/proc/net/tcp`), MAC or username is left in it. The mapping file
   `/var/tmp/obfuscation_*_mappings.json` has mode 600.
4. **Verify catches a leak.** `--verify-output` on the unscrubbed tree, with
   that mapping, exits 3.
5. **Real supportconfig.** `supportconfig` of the test machine, then
   `supportutils-scrub` on it: exit 0 (or 2, finished with warnings); the
   machine's hostname and MAC address are not in the output.
6. **`supportconfig -j`.** Exits 0, the tarball name no longer carries the
   hostname, hostname and MAC are gone, and the log has no "not scrubbed"
   warning. When the scrub fails, supportconfig deletes the collected data and
   exits 15 (the tool ends with 3 then).

Exit codes of the tool: 0 done, 1 error (3 with
`--quiet`), 2 done with warnings, or `--verify`
found only names or passwords the run did not know, 3 `--verify` found data that should have
been scrubbed. Binary files are not in the output.

Private addresses (10/8, 172.16/12, 192.168/16, fc00::/7) and the prefix
fe80::/10 are kept by default (`obfuscate_private_ip = no`); a test VM's own
10.0.2.15 staying in the output is expected. The host part of a link-local
address and a MAC address inside any IPv6 address are replaced all the same.

## openQA

`docs/openqa/supportutils_scrub.pm` is a test module for
os-autoinst-distri-opensuse (`tests/console/supportutils_scrub.pm`), in the
style of `tests/console/supportutils.pm`; it fetches the script as
`data/supportutils_scrub/qa-smoke.sh` and runs it on the serial console. It has
not been run in openQA yet.
