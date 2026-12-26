"""scripts/release.sh with stand-ins for osc, git-obs, docker and the git server: what it sends, and what it does not."""

import os
import shutil
import subprocess

import pytest

SCRIPT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts", "release.sh")
pytestmark = pytest.mark.skipif(not shutil.which("git"), reason="no git")

SEP = "-" * 67 + "\n"


def entry(date, text, who="A B <a@example.com>"):
    return "%s%s UTC 2026 - %s\n\n- %s\n\n" % (SEP, date, who, text)


NEW = entry("Thu Dec 24 10:00:00", "Update to version 1.15. (bsc#1)")
OLD = entry("Fri Dec 18 10:00:00", "Update to version 1.14")
FIRST = entry("Sun Feb 22 00:00:00", "Update to version 1.2")[:-1]
# the product has it under another date, and an entry of its own
THEIR_FIRST = FIRST.replace("Feb 22", "Feb 23")
THEIRS = entry("Wed Sep 16 10:48:08", "spec: add missing section", "C D <c@example.com>")
SPEC = "Name: supportutils-scrub\nVersion:        1.%s\n"

OSC = r'''#!/bin/bash
echo "osc $*" >> "$LOG"
case "$*" in
*whois*)       [ -z "$NO_LOGIN" ] && echo 'jdoe: "J Doe" <jdoe@example.com>';;
*" co "*)      mkdir -p "$5"; echo old | tee "$5/supportutils-scrub-1.2.tar.gz" > "$5/_constraints"
               cp "$THERE.spec" "$5/supportutils-scrub.spec"; cp "$THERE.changes" "$5/supportutils-scrub.changes";;
*" cat "*)     cat "$THERE.changes";;
*" ls "*)      exit ${NO_PROJECT:-0};;
*" api "*)     echo '<directory name="x" srcmd5="abc123">'; sed 's,.*,  <entry name="x" md5="&"/>,' "$LOG.md5";;
*" ci "*)      ls >> "$LOG"; cp supportutils-scrub.changes "$LOG.changes"
               md5sum supportutils-scrub-1.15.tar.gz supportutils-scrub.spec | cut -d' ' -f1 > "$LOG.md5";;
*getbinaries*) mkdir -p "$5"; touch "$5/supportutils-scrub-1.15-1.noarch.rpm";;
*"rq list"*)   to="-> SUSE:Maintenance (release in SUSE:SLE-15-SP1:Update)"
               [[ $* == *" -M "* ]] || printf '7  State:new  By:colleague\n  maintenance_incident: home:c/supportutils-scrub.SLE@1 %s\n' "$to"
               printf '6  State:new  By:x\n  maintenance_incident: home:x/other.SLE@1 %s\n' "$to"
               printf '8  State:new  By:x\n  maintenance_incident: home:x/supportutils-scrub.SLE@1 %s\n' "$to"
               exit ${NO_LIST:-0};;
esac
'''
GIT_OBS = r'''#!/bin/bash
echo "git-obs $*" >> "$LOG"
case "$*" in *"--target-branch slfo-1.2 "*)
    [ -z "$NO_LIST" ] || exit 1
    echo "ID          : pool/supportutils-scrub#4"
    echo "Source      : jdoe/supportutils-scrub, branch: fix-license, commit: 1"
    echo "ID          : pool/supportutils-scrub#5"
    echo "Source      : jdoe/supportutils-scrub, branch: update-1.14-16.0, commit: 1"
esac
'''
DOCKER = '#!/bin/sh\ncat "$WORK/supportutils-scrub-1.15/qa-smoke.sh" >> "$LOG"\nexit ${BROKEN:-0}\n'


@pytest.fixture
def release(tmp_path):
    repo, bin_, home = tmp_path / "repo", tmp_path / "bin", tmp_path / "home"
    for folder in (repo / "scripts", repo / "specs", repo / "src" / "supportutils_scrub", bin_, home):
        folder.mkdir(parents=True)
    for name, text in (("osc", OSC), ("git-obs", GIT_OBS), ("sleep", "#!/bin/sh\n"), ("docker", DOCKER), ("podman", DOCKER),
                       ("rpm", "#!/bin/sh\necho obs://build.example.com/x/${BUILT:-abc123}-supportutils-scrub\n")):
        (bin_ / name).write_text(text)
        (bin_ / name).chmod(0o755)
    (home / ".gitconfig").write_text('[user]\nname = A B\nemail = a@example.com\n'
                                     '[url "%s/server/"]\ninsteadOf = gitea@src.suse.de:\n' % tmp_path)
    log = tmp_path / "log"
    env = dict(os.environ, PATH="%s:%s" % (bin_, os.environ["PATH"]), LOG=str(log), WORK=str(tmp_path / "work"),
               THERE=str(tmp_path / "there"), HOME=str(home))

    def git(*args, cwd=repo):
        return subprocess.run(("git",) + args, cwd=str(cwd), check=True, env=dict(env, GIT_LFS_SKIP_SMUDGE="1"),
                              stdout=subprocess.PIPE, universal_newlines=True).stdout

    def commit(folder, message="x"):
        git("init", "-q", cwd=folder)
        git("add", "-A", cwd=folder)
        git("commit", "-qm", message, cwd=folder)

    def run(*args, answer="y\n" * 9, **more):
        log.write_text("")
        p = subprocess.run(["bash", "scripts/release.sh"] + list(args), cwd=str(repo), env=dict(env, **more), input=answer,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True, timeout=60)
        return p.returncode, p.stdout, log.read_text()

    shutil.copy(SCRIPT, str(repo / "scripts"))
    (repo / "scripts" / "qa-smoke.sh").write_text("smoke test of the tag\n")
    (repo / "specs" / "supportutils-scrub.spec").write_text(SPEC % 14)
    commit(repo)
    (repo / "specs" / "supportutils-scrub.spec").write_text(SPEC % 15)
    (repo / "specs" / "supportutils-scrub.changes").write_text(NEW + OLD + FIRST)
    (repo / "src" / "supportutils_scrub" / "main.py").write_text('SCRIPT_VERSION = "1.15"\n')
    commit(repo)
    git("tag", "v1.15")
    (tmp_path / "there.changes").write_text(THEIRS + THEIR_FIRST)
    (tmp_path / "there.spec").write_text(SPEC % 14)
    run.repo, run.log, run.git, run.commit, run.tmp = repo, log, git, commit, tmp_path
    return run


def sent(log):
    return [line for line in log.split("\n")
            if any(word in line.split() for word in ("ci", "mr", "mbranch", "create", "set"))]


def test_a_build_commits_the_files_of_the_tag_and_tests_the_rpms(release):
    (release.repo / "specs" / "supportutils-scrub.changes").write_text("not in the tag\n")
    (release.repo / "scripts" / "qa-smoke.sh").write_text("not in the tag\n")
    code, out, log = release("build")
    # 16.1 has no repository of its own there, its container gets the RPM of 16.0
    assert code == 0 and out.count("PASS ") == 6 and "16.1" in out and log.count("smoke test of the tag") == 6, out
    assert [line.split(" ci ")[0] for line in sent(log)] == ["osc -A https://api.opensuse.org", "osc -A https://api.suse.de"]
    # the tarball of the version before goes, a file this script does not know stays
    assert log.count("supportutils-scrub-1.15.tar.gz") == 2 and "supportutils-scrub-1.2.tar.gz" not in log
    assert log.count("_constraints") == 2
    # nothing that was released is lost, nothing is there twice, the newest is on top
    assert open(str(release.log) + ".changes").read() == NEW + OLD + THEIRS + THEIR_FIRST


def test_a_new_version_gets_its_own_project(release):
    code, out, log = release("build", NO_PROJECT="1")
    assert code == 0 and "mbranch supportutils-scrub home:jdoe:supportutils-scrub:update-1.15" in log, out


@pytest.mark.parametrize("args, answer", [(["-n", "build"], ""), (["build", "-n"], "y\n"), (["build"], "n\n"), (["build"], "")])
@pytest.mark.parametrize("env", [{}, {"NO_PROJECT": "1"}], ids=["project", "no project"])
def test_nothing_is_sent_without_a_yes(release, args, answer, env):
    _code, out, log = release(*args, answer=answer, **env)
    assert sent(log) == [], out


def test_a_version_without_its_tag_is_not_built(release):
    release.git("branch", "v1.15", "v1.15")
    release.git("tag", "-d", "v1.15")
    code, out, log = release("build")
    assert code == 1 and "v1.15" in out and sent(log) == []


@pytest.mark.parametrize("env", [{"BROKEN": "1"}, {"BUILT": "older"}], ids=["test fails", "old build"])
def test_only_a_tested_build_is_submitted(release, env):
    code, out, _log = release("build", **env)
    assert code == 1, out
    code, out, log = release("submit", "sle15")
    assert code == 1 and sent(log) == [], out
    assert release("test")[0] == 0
    code, out, log = release("submit", "sle15")
    [request] = sent(log)
    # in place of the own request, not of the colleague's
    assert code == 0 and "SUSE:SLE-15-SP1:Update" in request and "(bsc#1)" in request and "-s 8 " in request, out


def test_a_tag_that_was_moved_needs_a_new_build(release):
    assert release("build")[0] == 0
    release.git("commit", "-q", "--allow-empty", "-m", "one more fix")
    release.git("tag", "-f", "v1.15")
    for args in (["test"], ["submit", "sle15"], ["submit", "sles16"]):
        code, out, log = release(*args)
        assert code == 1 and "v1.15" in out and sent(log) == [], out
    assert release("build")[0] == 0 and release("submit", "sle15")[0] == 0


@pytest.mark.parametrize("change", ["spec", "changes"])
def test_what_others_changed_is_asked_about(release, change):
    there = release.tmp / ("there." + change)
    there.write_text(there.read_text() + "Requires: tcpreplay\n")
    if change == "changes":             # the entry of the same version, corrected there
        there.write_text((NEW + THEIR_FIRST).replace("(bsc#1)", "(bsc#1, bsc#2)"))
    code, out, log = release("build", answer="n\n")
    assert code == 1 and sent(log) == [] and ("tcpreplay" in out or "bsc#2" in out), out
    out = release("-n", "build")[1]
    assert "Somebody changed the spec" in out or "would be gone" in out, out


@pytest.mark.parametrize("changelog", ["", "<html>502</html>\n", NEW.replace("Update to version 1.15.", "Something") + FIRST])
def test_a_changelog_that_is_none_ends_the_build(release, changelog):
    if "Something" in changelog:        # another entry has the date of ours: ours is not lost
        (release.tmp / "there.changes").write_text(changelog)
        assert release("build")[0] == 1
        return
    (release.tmp / "there.changes").write_text(changelog)
    code, out, log = release("build")
    assert code == 1 and sent(log) == [], out


@pytest.fixture
def server(release):
    """The pool and the fork, with an open pull request for 16.0. The fork's tarballs are in no lfs store."""
    first, lfs = release.tmp / "first", shutil.which("git-lfs")
    first.mkdir()
    (first / "supportutils-scrub.changes").write_text(THEIRS + THEIR_FIRST)
    (first / "supportutils-scrub.spec").write_text(SPEC % 14)
    (first / "supportutils-scrub-1.2.tar.gz").write_text(
        "version https://git-lfs.github.com/spec/v1\noid sha256:%s\nsize 3\n" % ("1" * 64) if lfs else "old")
    if lfs:
        (first / ".gitattributes").write_text("*.tar.gz filter=lfs diff=lfs merge=lfs -text\n")
    release.commit(first)
    for branch in ("slfo-1.2", "slfo-1.3", "slfo-main", "update-1.14-16.0", "fix-license"):
        release.git("branch", branch, cwd=first)
    pool, fork = (release.tmp / "server" / owner / "supportutils-scrub.git" for owner in ("pool", "jdoe"))
    for bare in (pool, fork):
        release.git("clone", "-q", "--bare", str(first), str(bare))
    assert release("build")[0] == 0
    return pool, fork


BRANCHES = {"slfo-1.2": "update-1.14-16.0", "slfo-1.3": "update-1.15-16.1", "slfo-main": "update-1.15-main"}


def test_pull_requests_go_through_the_fork(release, server):
    pool, fork = server
    before = release.git("show-ref", cwd=pool)
    code, out, log = release("-n", "submit", "sles16")
    assert code == 0 and sent(log) == [] and release.git("show-ref", cwd=fork) == before, out

    for _ in range(2):          # a second run finds nothing new to commit
        code, out, log = release("submit", "sles16")
        assert code == 0, out
        # the open update for 16.0 gets the new version, the other two are new
        new = [line for line in sent(log) if "create" in line.split()]
        assert len(new) == 2 and "pool/supportutils-scrub#5" in sent(log)[0] and "1.15" in sent(log)[0], sent(log)
        assert "--source-branch update-1.15-16.1 --target-owner pool --target-branch slfo-1.3" in new[0]
        for branch in BRANCHES.values():
            assert release.git("log", "--format=%s", branch, cwd=fork) == "Update to version 1.15\nx\n"
            assert release.git("show", branch + ":supportutils-scrub.changes", cwd=fork) == NEW + OLD + THEIRS + THEIR_FIRST
            assert release.git("show", branch + ":supportutils-scrub.spec", cwd=fork) == SPEC % 15
            assert [f for f in release.git("ls-tree", "--name-only", branch, cwd=fork).split() if f[0] != "."] == [
                "supportutils-scrub-1.15.tar.gz", "supportutils-scrub.changes", "supportutils-scrub.spec"]
            if shutil.which("git-lfs"):
                assert "git-lfs" in release.git("show", branch + ":supportutils-scrub-1.15.tar.gz", cwd=fork)
    assert release.git("show-ref", cwd=pool) == before


def test_a_run_that_was_cut_off_goes_on_where_others_are_done(release, server):
    pool, fork = server
    assert release("submit", "sles16")[0] == 0
    # 16.0 is merged, a reviewer adds to the branch for 16.1, others add to main
    release.git("fetch", "-q", str(fork), "update-1.14-16.0:slfo-1.2", cwd=pool)
    for bare, branch, line in ((fork, BRANCHES["slfo-1.3"], "# by a reviewer\n"), (pool, "slfo-main", "# by others\n")):
        work = release.tmp / ("work-" + branch)
        release.git("clone", "-q", "-b", branch, str(bare), str(work))
        spec = work / "supportutils-scrub.spec"
        spec.write_text(spec.read_text() + line)
        release.commit(work, "one line more")
        release.git("push", "-q", "origin", branch, cwd=work)
    code, out, log = release("submit", "sles16", answer="y\nn\n")
    # what the reviewer added stays; what the others added is shown, and not replaced without a yes
    assert "by a reviewer" in release.git("show", BRANCHES["slfo-1.3"] + ":supportutils-scrub.spec", cwd=fork), out
    assert code == 1 and "by others" in out and not any("slfo-1.2 " in line for line in sent(log)), out
    assert "by others" not in release.git("show", BRANCHES["slfo-main"] + ":supportutils-scrub.spec", cwd=fork)
    code, out, log = release("submit", "sles16")
    assert code == 0 and release.git("show", BRANCHES["slfo-main"] + ":supportutils-scrub.spec", cwd=fork) == SPEC % 15, out


@pytest.mark.parametrize("product", ["sle15", "sles16"])
def test_a_list_that_cannot_be_read_is_not_taken_for_empty(release, server, product):
    code, out, log = release("submit", product, NO_LIST="1")
    assert code == 1 and sent(log) == [], out


def test_without_a_login_nothing_is_sent(release):
    code, out, log = release("build", NO_LOGIN="1")
    assert code == 1 and sent(log) == [], out
