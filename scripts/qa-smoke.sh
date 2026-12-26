#!/bin/bash
# Smoke test of an installed supportutils-scrub package, for QA of a
# maintenance update: run as root on the system under test after the update is
# installed. Steps 1-4 take seconds and use a made-up capture; 5 and 6 run a
# real supportconfig of this machine (a few minutes each) and are skipped when
# supportconfig, or its -j option, is not there.
#
# Exit 0 when every step passes. Leaves its files in the printed work folder.
set -u
FAIL=0
ok()  { echo "PASS: $*"; }
bad() { echo "FAIL: $*"; FAIL=1; }
W=$(mktemp -d /var/tmp/scrubqa.XXXX) && cd "$W" || exit 1
echo "work folder: $W"

# 1. the package is installed whole
rpm -V supportutils-scrub && ok "rpm -V $(rpm -q supportutils-scrub)" || bad "rpm -V"
rpm -qd supportutils-scrub | grep -q 'man8/supportutils-scrub.8' && ok "man page listed" || bad "man page"
CONF=$(rpm -ql supportutils-scrub | grep '/supportutils-scrub\.conf$')      # in /usr/etc from SLES 16 on
test -f "$CONF" && ok "config file $CONF" || bad "no config file"

# 2. it starts on the system Python (bsc#1269784: 1.5 needed Python 3.7)
supportutils-scrub -h > help.log 2>&1; rc=$?
[ $rc = 0 ] && ! grep -q Traceback help.log && ok "starts on $(python3 -V 2>&1)" || { cat help.log; bad "-h exit $rc"; }

# 3. a made-up supportconfig: every value in SECRETS must be gone
C=scc_qanode1_261216_1200; mkdir $C
cat > $C/basic-environment.txt <<'EOF'
#==[ Command ]======================================#
# /bin/uname -a
Linux qanode1 6.4.0-150700.53.3-default #1 SMP x86_64 x86_64 x86_64 GNU/Linux
#==[ Command ]======================================#
# /bin/hostname -f
qanode1.corp.example.com
EOF
cat > $C/network.txt <<'EOF'
#==[ Configuration File ]===========================#
# /etc/hosts
203.0.113.10 qanode1.corp.example.com qanode1
203.0.113.11 qanode2.corp.example.com qanode2
#==[ Command ]======================================#
# /sbin/ip addr
    link/ether 52:54:00:ab:cd:ef brd ff:ff:ff:ff:ff:ff
    inet 203.0.113.10/24 scope global eth0
    inet6 2001:db8:77::10/64 scope global
EOF
cat > $C/pam.txt <<'EOF'
#==[ Configuration File ]===========================#
# /etc/passwd
qauser:x:1000:100:QA User:/home/qauser:/bin/bash
EOF
cat > $C/messages.txt <<'EOF'
#==[ Log File ]=====================================#
# /var/log/messages
2026-12-16T12:00:00+01:00 qanode1 sshd[1]: Accepted publickey for qauser from 203.0.113.99 port 22
EOF
# 203.0.113.10 and .99 as /proc/net/tcp writes them on x86_64
cat > $C/proc.txt <<'EOF'
#==[ Configuration File ]===========================#
# /proc/net/tcp
  sl  local_address rem_address   st
   0: 0A7100CB:0016 637100CB:D431 01 00000000:00000000 02:000A7F2B 00000000     0        0 10037 2 0000000000000000 20 4 30 10 -1
EOF
tar cJf $C.txz $C
SECRETS='qanode1|qanode2|corp\.example\.com|203\.0\.113\.|52:54:00:ab:cd:ef|2001:db8:77|qauser|0A7100CB|637100CB'

supportutils-scrub $C.txz --verify --jobs auto > scrub.log 2>&1; rc=$?
[ $rc = 0 ] && ok "scrub with --verify: exit 0" || { tail -5 scrub.log; bad "scrub exit $rc"; }
OUT=$(ls scc_*_scrubbed.txz 2>/dev/null | head -1)
if [ -n "$OUT" ]; then
    ok "output $OUT (hostname replaced in the name)"
    mkdir out && tar xJf "$OUT" -C out
    n=$(grep -rlE "$SECRETS" out | wc -l)
    [ "$n" = 0 ] && ok "no made-up value left" || { grep -rnE "$SECRETS" out | head; bad "$n file(s) still hold a value"; }
else
    bad "no scc_*_scrubbed.txz written"
fi
M=$(ls -t /var/tmp/obfuscation_*mappings.json 2>/dev/null | head -1)
[ -n "$M" ] && [ "$(stat -c %a "$M")" = 600 ] && ok "mapping file $M is mode 600" || bad "mapping file missing or not 600"

# 4. the safety net: verify must flag a tree that was not scrubbed (exit 3)
supportutils-scrub --verify-output $C --mappings "$M" --verify-mapping-only > verify.log 2>&1; rc=$?
[ $rc = 3 ] && ok "verify flags the unscrubbed tree: exit 3" || { tail -5 verify.log; bad "verify on unscrubbed tree: exit $rc, expected 3"; }

# values of this machine that must not survive a scrub of its supportconfig
H=$(cut -d. -f1 /proc/sys/kernel/hostname)
MAC=$(cat /sys/class/net/*/address 2>/dev/null | grep -v '^00:00:00:00:00:00' | head -1)
leftovers() {   # <label> <tarball>
    mkdir "$1" && tar xJf "$2" -C "$1" || { bad "$1: cannot unpack $2"; return; }
    case $H in localhost|linux|"") echo "SKIP: hostname '$H' is too generic to search for";;
        *) n=$(grep -rlw -- "$H" "$1" | wc -l)
           [ "$n" = 0 ] && ok "$1: hostname $H gone" || { grep -rlw -- "$H" "$1" | head -5; bad "$1: hostname $H in $n file(s)"; };;
    esac
    if [ -n "$MAC" ]; then
        n=$(grep -rli -- "$MAC" "$1" | wc -l)
        [ "$n" = 0 ] && ok "$1: MAC $MAC gone" || { grep -rli -- "$MAC" "$1" | head -5; bad "$1: MAC $MAC in $n file(s)"; }
    fi
}

# 5. a real supportconfig of this machine, scrubbed afterwards
if command -v supportconfig > /dev/null; then
    supportconfig -Q -R "$W/real" > supportconfig.log 2>&1
    T=$(ls "$W"/real/scc_*.txz 2>/dev/null | head -1)
    if [ -n "$T" ]; then
        supportutils-scrub "$T" --jobs auto > real.log 2>&1; rc=$?
        case $rc in 0|2) ok "real supportconfig scrubbed: exit $rc";; *) tail -5 real.log; bad "real scrub exit $rc";; esac
        S=$(ls "$W"/real/*_scrubbed.txz 2>/dev/null | head -1)
        [ -n "$S" ] && leftovers real-out "$S" || bad "no scrubbed tarball of the real supportconfig"
    else
        bad "supportconfig wrote no tarball"
    fi
else
    echo "SKIP: supportconfig not installed (steps 5 and 6)"
fi

# 6. supportconfig -j scrubs before it packs (supportutils 3.2.14 and later)
if command -v supportconfig > /dev/null && supportconfig -h 2>&1 | grep -q -- '-j Scrub'; then
    # supportconfig's exit code also reflects unrelated last steps (it is 1
    # where logger is missing), so the tarball and the log decide
    supportconfig -Q -j -R "$W/dash-j" > dash-j.log 2>&1; rc=$?
    T=$(ls "$W"/dash-j/scc_*.txz 2>/dev/null | head -1)
    # supportconfig only warns and packs the unscrubbed data when the scrub fails
    if grep -qi 'not scrubbed\|did not produce' dash-j.log; then
        grep -i 'scrub' dash-j.log | tail -3; bad "supportconfig -j packed without scrubbing"
    elif [ -n "$T" ]; then
        ok "supportconfig -j wrote $(basename "$T")"
        case $(basename "$T") in *"_${H}_"*) bad "supportconfig -j: hostname $H still in the tarball name";; esac
        leftovers dash-j-out "$T"
    else
        tail -5 dash-j.log; bad "supportconfig -j: exit $rc"
    fi
elif command -v supportconfig > /dev/null; then
    echo "SKIP: this supportconfig has no -j option"
fi

echo
[ $FAIL = 0 ] && echo "ALL STEPS PASSED" || echo "SOME STEPS FAILED"
exit $FAIL
