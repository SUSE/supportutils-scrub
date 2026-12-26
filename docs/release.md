# Releasing a version

`scripts/release.sh` does the work. `build` and `submit` show what goes out and
ask first, `-n` prints it and sends nothing, and every step can be repeated.

1. Set the version in `specs/supportutils-scrub.spec`,
   `src/supportutils_scrub/main.py`, the man pages and the README, and add the
   entry to `specs/supportutils-scrub.changes`: its first line is
   `- Update to version 1.15`, and maintenance wants a bsc# or jsc# number in it.
2. `scripts/release.sh check` builds the RPM from the tree and tests it in
   containers of Tumbleweed, SLE 15 and SLES 16. Then commit, tag (`v1.15`)
   and push.
3. `scripts/release.sh build` commits the files of the tag to `home:<user>` in
   OBS and to `home:<user>:supportutils-scrub:update-1.15` in IBS, a branch of
   `SUSE:SLE-15-SP1:Update`, and waits for the RPMs. It fetches them to
   `/var/tmp/supportutils-scrub-1.15/rpms` and runs the `scripts/qa-smoke.sh`
   of the tag with each one in a container of its product (16.1 gets the RPM of
   16.0). `scripts/release.sh test` repeats the second half.
4. `scripts/release.sh submit sle15` sends the maintenance request,
   `scripts/release.sh submit sles16` the pull requests for 16.0, 16.1 and
   main. Both refuse a build that has not passed step 3 and leave out a product
   that has the version. A request or pull request of yours that is still open
   gets the new version.
5. `scripts/release.sh status` shows the builds and what is still open.

Changelog entries that others added to a product are kept: only entries that
are missing there go in, in the order of their dates. When somebody changed the
spec there, or a line of the changelog would be lost, the script shows it and
asks before it goes on.
