#!/bin/bash
# From a tag to the RPMs, and from the RPMs into the products.
#
#   scripts/release.sh check           build the RPM from this tree and test it, in a container of each product
#   scripts/release.sh build           put the tagged version into OBS and IBS, wait for the RPMs, then: test
#   scripts/release.sh test            fetch those RPMs, install and test each one in a container of its product
#   scripts/release.sh submit sle15    maintenance request for SLE 15 (IBS)
#   scripts/release.sh submit sles16   pull requests for SLES 16.0, 16.1 and main (src.suse.de)
#   scripts/release.sh status          builds, open requests and pull requests
#
# With -n a command prints what it would send and sends nothing. build and
# submit ask first, and submit takes only a build that has passed the test.
#
# Needs osc with a login for OBS and IBS, obs-service-source_validator, and
# podman or docker; for SLES 16 also git-obs and git-lfs. Works in
# /var/tmp/supportutils-scrub-VERSION, the RPMs are in rpms/ there.
set -u
trap 'exit 130' INT                     # osc catches Ctrl-C and returns, and the next step would run
cd "$(dirname "$0")/.." || exit 1
PKG=supportutils-scrub
OBS=https://api.opensuse.org
IBS=https://api.suse.de
SLE15=SUSE:SLE-15-SP1:Update            # SP2 to SP7 inherit from it
GITEA=gitea@src.suse.de
VERSION=$(sed -n 's/^Version:[[:space:]]*//p' specs/$PKG.spec)
TAG=v$VERSION
W=${WORK:-/var/tmp}/$PKG-$VERSION
ENGINE=$(command -v podman || command -v docker)
QA="How to test it: docs/qa-testing.md and scripts/qa-smoke.sh in the tarball."
DRY=
for arg; do
    shift
    if [ "$arg" = -n ]; then DRY=1; else set -- "$@" "$arg"; fi
done

# service, repository in it, container the RPM is tested in; the home project
# has no repository for 16.1
TARGETS=(
    "obs openSUSE_Tumbleweed registry.opensuse.org/opensuse/tumbleweed:latest"
    "obs 15.6 registry.suse.com/bci/bci-base:15.6"
    "obs 15.7 registry.suse.com/bci/bci-base:15.7"
    "obs 16.0 registry.suse.com/bci/bci-base:16.0"
    "obs 16.0 registry.suse.com/bci/bci-base:16.1"
    "ibs SUSE_SLE-15-SP1_Update registry.suse.com/bci/bci-base:15.7"
)

die()  { echo "[!] $*" >&2; exit 1; }
send() { echo "+ $*"; [ -n "$DRY" ] || "$@" || die "that failed"; }
ask()  {
    if [ -n "$DRY" ]; then echo "[?] $1"; return; fi
    yes=; read -rp "$1 [y/N] " yes; [ "$yes" = y ] || die "stopped, nothing more is sent"
}
me()   { osc -A "$1" whois | cut -d: -f1; }
pool() { git -C "$W/pool" "$@"; }
tarball()     { git archive --format=tar.gz --prefix="$PKG-$VERSION/" "$TAG"; }
spec()        { git show "$TAG:specs/$PKG.spec"; }
changes()     { git show "$TAG:specs/$PKG.changes"; }
has_version() { grep -qE "Update to version $VERSION\.?([^.0-9]|\$)" "$1"; }

place() {       # <obs|ibs>: api, project and package of it
    case $1 in
        obs) api=$OBS prj=home:$(me $OBS) pkg=$PKG;;
        # one project for each 1.x, so a PTF of the version before keeps its own
        ibs) api=$IBS prj=home:$(me $IBS):$PKG:update-$(cut -d. -f1,2 <<< "$VERSION") pkg=$PKG.SUSE_SLE-15-SP1_Update;;
    esac
    case $prj in home:|home::*) die "osc -A $api whois does not name your login";; esac
}

source_md5() {  # of the last commit there; none when that does not hold the files of the tag
    listing=$(osc -A "$api" api "/source/$prj/$pkg?expand=1")
    for file in tarball spec; do
        grep -q " md5=\"$($file | md5sum | cut -d' ' -f1)\"" <<< "$listing" || return
    done
    sed -n 's/^<directory.* srcmd5="\([0-9a-f]*\)".*/\1/p' <<< "$listing"
}

released() { osc -A $IBS cat $SLE15 $PKG $PKG.changes > "$W/theirs.changes" || die "no changelog in $SLE15"; }

# Our changelog entries that are not in the one of the product, in date order:
# what was released there may hold entries of others, and none may be lost.
merged() {      # <ours> <theirs>
    python3 - "$@" <<'PY'
import heapq, sys, time
SEP = '-' * 67 + '\n'
def lines(entry):
    return [line for line in entry.split('\n') if line.strip()]
def when(entry):
    word = entry.split()
    return time.strptime(' '.join(word[1:4] + word[5:6]), '%b %d %H:%M:%S %Y')
ours, theirs = (open(name, encoding='utf-8').read().split(SEP) for name in sys.argv[1:])
if ours.pop(0).strip() or theirs.pop(0).strip() or not theirs:
    sys.exit(sys.argv[2] + ' is no changelog')
# an entry is known by its date or its first line; two of ours have one date
dates = [lines(e)[0] for e in ours]
there = {line for e in theirs for line in lines(e)[:2]}
new = [e for e in ours if not there & set(lines(e)[dates.count(lines(e)[0]) > 1:2])]
sys.stdout.write(SEP + SEP.join(heapq.merge(new, theirs, key=when, reverse=True)))
PY
}

files() {       # <folder>: tarball, spec and changelog of the tag, for a product with $W/theirs.changes
    spec > "$W/ours.spec" && changes > "$W/ours.changes" && merged "$W/ours.changes" "$W/theirs.changes" > "$W/new.changes" ||
        die "cannot merge the changelogs"
    has_version "$W/new.changes" || die "another entry in $W/theirs.changes has the date of the one for $VERSION"
    there=$(sed -n 's/^Version:[[:space:]]*//p' "$1/$PKG.spec")
    [ "$(printf '%s\n' "$there" "$VERSION" | sort -V | tail -1)" = "$VERSION" ] || ask "$there is there. Go back to $VERSION?"
    if ! git cat-file -e "$(git hash-object "$1/$PKG.spec")" 2> /dev/null; then        # none of our versions
        diff -u "$1/$PKG.spec" "$W/ours.spec"
        ask "Somebody changed the spec there. Put ours in its place, as shown?"
    fi
    if diff "$1/$PKG.changes" "$W/new.changes" | grep '^<'; then
        ask "These lines of the changelog there would be gone. Go on?"
    fi
    rm -f "$1/$PKG"-*.tar.gz
    tarball > "$1/$PKG-$VERSION.tar.gz" && cp "$W/ours.spec" "$1/$PKG.spec" && cp "$W/new.changes" "$1/$PKG.changes" ||
        die "cannot write the files of $TAG"
}

prepare() {     # <obs|ibs>: a checkout with the files of the tag
    place "$1"
    echo "== $prj"
    rm -rf "${W:?}/$1"
    if [ "$1" = ibs ]; then
        released
        if ! osc -A $IBS ls "$prj" "$pkg" > /dev/null 2>&1; then
            ask "Create this project, a branch of $SLE15?"
            send osc -A $IBS mbranch $PKG "$prj"
            [ -n "$DRY" ] && { mkdir "$W/ibs"; return; }
        fi
    else
        changes > "$W/theirs.changes"
    fi
    osc -A "$api" co -o "$W/$1" "$prj" "$pkg" > /dev/null || die "cannot check out $prj/$pkg"
    [ ! -e "$W/$1/.osc/_frozenlink" ] ||
        die "$prj does not fit to the last release any more: osc -A $api repairlink $prj $pkg, then build again"
    files "$W/$1"
    ( cd "$W/$1" && osc -A "$api" addremove > /dev/null && osc -A "$api" service run source_validator && osc -A "$api" status ) ||
        die "the sources for $prj are not valid"
}

build() {
    git rev-parse -q --verify "refs/tags/$TAG^{commit}" > /dev/null || die "there is no tag $TAG"
    git show "$TAG:src/supportutils_scrub/main.py" | grep -q "SCRIPT_VERSION = \"$VERSION\"" && has_version <(changes | head -4) ||
        die "main.py or the newest changelog entry in $TAG is not for $VERSION"
    prepare obs
    prepare ibs
    ask "Commit these files of $TAG to OBS and IBS?"
    for service in obs ibs; do
        place $service
        ( cd "$W/$service" && send osc -A "$api" ci --noservice -m "Update to version $VERSION" ) || exit 1
    done
    [ -n "$DRY" ] && return
    sleep 30                            # until the schedulers have seen the commits
    for service in obs ibs; do
        place $service
        repos=()
        for target in "${TARGETS[@]}"; do
            read -r of repo _ <<< "$target"
            [ "$of" = $service ] && repos+=(-r "$repo")
        done
        osc -A "$api" results -w -F -a x86_64 "${repos[@]}" "$prj" "$pkg" || die "$prj does not build"
    done
    test_rpms
}

in_container() {        # <name> <image> <command>, in the background
    if "$ENGINE" run --rm --security-opt label=disable -v "$W:/release:ro" "$2" bash -c "$3" > "$W/$1.log" 2>&1 < /dev/null
    then echo "PASS  $1"
    else echo "FAIL  $1: $W/$1.log"; false
    fi &
    jobs+=($!)
}

all_passed() { ok=1; for job in "${jobs[@]}"; do wait "$job" || ok=; done; [ -n "$ok" ]; }

check() {
    git ls-files -coz --exclude-standard | tar --null --ignore-failed-read -cf "$W/tree.tar" -T - 2> /dev/null
    jobs=()
    for image in $(printf '%s\n' "${TARGETS[@]##* }" | sort -u); do
        in_container "check-$(basename "${image/:/-}")" "$image" "zypper -q -n --gpg-auto-import-keys in \
            python3 rpm-build tar gzip xz findutils grep && mkdir /w && tar xf /release/tree.tar -C /w && cd /w && scripts/ci-check.sh"
    done
    all_passed || die "not every check passed"
}

test_rpms() {
    rm -rf "$W/tested" "$W/rpms"
    # the one QA gets
    git show "$TAG:scripts/qa-smoke.sh" > "$W/qa-smoke.sh" || die "no scripts/qa-smoke.sh in $TAG"
    passed= jobs=()
    for target in "${TARGETS[@]}"; do
        read -r service repo _ <<< "$target"
        place "$service"
        md5=$(source_md5) || die "$prj does not hold the files of $TAG: scripts/release.sh build"
        osc -A "$api" getbinaries -d "$W/rpms/$service-$repo" "$prj" "$pkg" "$repo" x86_64 > /dev/null
        rpm=$(ls "$W/rpms/$service-$repo/"*.noarch.rpm 2> /dev/null) || die "no RPM in $prj, $repo"
        [[ $(rpm -qp --qf '%{DISTURL}' "$rpm" 2> /dev/null) == *"/$md5-"* ]] ||
            die "$prj, $repo: the RPM is not from the last commit, is it still building? scripts/release.sh status"
        passed+="$service $md5"$'\n'
    done
    for target in "${TARGETS[@]}"; do
        read -r service repo image <<< "$target"
        # supportutils is not in every repository; without it the smoke test leaves two steps out
        in_container "test-$service-$(basename "${image/:/-}")" "$image" "zypper -q -n --no-gpg-checks in /release/rpms/$service-$repo/*.noarch.rpm tar gzip xz findutils \
            && { zypper -q -n in supportutils; bash /release/qa-smoke.sh; }"
    done
    all_passed || die "not every RPM passed"
    printf '%s' "$passed" > "$W/tested" || die "cannot write $W/tested"
    echo "The RPMs are in $W/rpms. Next: scripts/release.sh submit sle15 and submit sles16"
}

tested() {      # <obs|ibs>
    place "$1"
    md5=$(source_md5) && grep -qx "$1 $md5" "$W/tested" 2> /dev/null ||
        die "$TAG in $prj has not passed the test: scripts/release.sh build, or test"
}

sle15() {
    tested ibs
    released
    has_version "$W/theirs.changes" && die "$SLE15 has $VERSION already"
    bugs=$(changes | diff "$W/theirs.changes" - | grep '^>' | grep -oE '(bsc|boo|jsc)#[A-Z0-9-]+' | sort -u | paste -sd ' ')
    [ -n "$bugs" ] || die "the new changelog entries name no bsc# or jsc#: maintenance does not take that"
    osc -A $IBS rq list -M -s new,review > "$W/requests" || die "cannot list your requests in IBS"
    open=$(awk -v p="/$PKG." -v to="release in $SLE15)" '/^[0-9]+ /{id=$1} index($0, p) && index($0, to){print id; exit}' "$W/requests")
    ask "Send $prj to maintenance for SLE 15 ($bugs)${open:+, in place of your open request $open}?"
    send osc -A $IBS mr "$prj" "$pkg" $SLE15 ${open:+-s "$open"} -m "Update $PKG to $VERSION ($bugs). $QA"
}

pull_requests() {       # yours that are open, in $W/pulls
    git-obs -G ibs pr list --source-owner "$login" "$@" "pool/$PKG" > "$W/pulls" 2> "$W/git-obs.log" ||
        die "git-obs cannot list your pull requests: $W/git-obs.log"
}

sles16() {
    tested obs
    login=$(me $IBS)
    pull_requests
    grep -E '^(ID|Title|Source|Target) ' "$W/pulls"
    ask "Open your pull requests for $VERSION, or put it into those that are open?"
    rm -rf "$W/pool"
    export GIT_LFS_SKIP_SMUDGE=1        # nobody needs the old tarballs here, and the pool does not have those of the fork
    git clone -q "$GITEA:pool/$PKG.git" "$W/pool" && pool remote add fork "$GITEA:$login/$PKG.git" && pool fetch -q fork ||
        die "cannot clone $PKG from $GITEA"
    pool lfs install --local > /dev/null && pool config lfs.allowincompletepush true || die "git-lfs is not installed"
    for product in "slfo-1.2 16.0" "slfo-1.3 16.1" "slfo-main main"; do
        read -r branch product <<< "$product"
        pool show "origin/$branch:$PKG.changes" > "$W/theirs.changes" || die "no changelog in $branch"
        has_version "$W/theirs.changes" && { echo "$branch has $VERSION already"; continue; }
        pull_requests --target-branch "$branch"
        read -r id head < <(awk '/^ID /{id=$3} /^Source .* branch: update-/{sub(/,$/, "", $5); print id, $5; exit}' "$W/pulls")
        head=${head:-update-$VERSION-$product}
        from=origin/$branch
        pool rev-parse -q --verify "refs/remotes/fork/$head" > /dev/null && from=fork/$head
        pool checkout -q -B "$head" "$from" && tarball > "$W/pool/$PKG-$VERSION.tar.gz" && pool add -f "$PKG-$VERSION.tar.gz" ||
            die "cannot check out $from"
        # a branch that has this version stays as it is: a reviewer may have added to it
        if ! pool diff --cached --quiet || ! pool merge-base --is-ancestor "origin/$branch" HEAD; then
            pool reset -q --hard
            pool merge -q --no-edit -X theirs "origin/$branch" ||
                die "$head and $branch do not fit together: merge them in $W/pool, push that to fork, then submit again"
            files "$W/pool"
            pool add -fA && pool commit -q -m "Update to version $VERSION" || die "cannot commit in $W/pool"
        fi
        send git -C "$W/pool" push -q fork "$head"
        if [ -n "$id" ]; then           # its text is the author's, only the version changes
            send git-obs -G ibs pr set --title "Update $PKG to $VERSION" "$id"
        else
            send git-obs -G ibs pr create --title "Update $PKG to $VERSION" \
                --description "The files of the tag, github.com/openSUSE/$PKG. Details are in the .changes. $QA" \
                --source-owner "$login" --source-repo $PKG --source-branch "$head" --target-owner pool --target-branch "$branch"
        fi
    done
}

status() {
    for service in obs ibs; do
        place $service
        echo "== $prj"
        osc -A "$api" results "$prj" "$pkg"
        osc -A "$api" rq list -M -s new,review | grep -B2 "/$PKG" | grep -E '^[0-9]+ |/'
    done
    echo "== pull requests for SLES 16"
    login=$(me $IBS)
    pull_requests
    grep -E '^(ID|URL|Title|Target) ' "$W/pulls"
}

case ${1:-} in check|build|test) [ -n "$ENGINE" ] || die "neither podman nor docker is here";; esac
mkdir -p "$W" && [ -O "$W" ] || die "$W is not your folder"
case $* in
    check)           check;;
    build)           build;;
    test)            test_rpms;;
    "submit sle15")  sle15;;
    "submit sles16") sles16;;
    status)          status;;
    *)               sed -n '2,/^set -u/{/^set -u/!s/^# \{0,1\}//p}' "scripts/${0##*/}"; exit 1;;
esac
