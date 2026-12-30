# extractor.py

import contextlib
import os
import sys
import fcntl
import shutil
import stat
import logging
import tarfile
import subprocess
import time
import uuid

from supportutils_scrub.processor import (COMPRESS_LEVEL, append_scrubbed, _zstd_open, stop_if_disk_full,
                                          _TAR_SUFFIXES, _ARCHIVE_NAME_SUFFIXES,
                                          _ZST_TAR_SUFFIXES)


# One suffix list for every module: compressed tars (a top-level input), and
# the same plus a plain .tar for archives nested inside one.
_ARCHIVE_SUFFIXES = _TAR_SUFFIXES


def strip_archive_ext(name: str) -> str:
    """Strip a tar archive extension (handles double extensions like .tar.bz2)."""
    low = name.lower()
    for suf in _ARCHIVE_NAME_SUFFIXES:
        if low.endswith(suf):
            return name[:-len(suf)]
    return os.path.splitext(name)[0]


def is_archive_path(path: str) -> bool:
    return path.lower().endswith(_ARCHIVE_SUFFIXES)


# No wrappers: their names tell what is below them. tar czf x.tgz /home
_SYSTEM_FOLDERS = frozenset(('etc', 'home', 'run', 'sapmnt', 'usr', 'var'))


def _common_top_level(members):
    """The single top-level directory that contains EVERY file member, or None.

    Only such a genuine wrapper (the scc_host_date/ folder of a normal
    supportconfig archive) may be stripped on extraction. The old logic took
    the FIRST member's first path component and basename-flattened every
    member that did not match it, so a multi-root archive (e.g. a bundle
    packed without a wrapper: spacewalk-debug/..., conf/..., logs) lost its
    whole directory structure on extract.
    """
    tops = set()
    for m in members:
        top = _top_of(m)
        if top is None:
            return None          # nothing to strip
        if top:
            tops.add(top)
    return tops.pop() if len(tops) == 1 else None


def _top_of(member):
    """What one member says about the wrapper: its top-level directory, ''
    when it says nothing (no name), None for a file at the archive root or
    a folder of the system."""
    name = (member.name or "").strip("/")
    if not name:
        return ''
    top = name.split("/", 1)[0]
    return None if top in _SYSTEM_FOLDERS or "/" not in name and not member.isdir() else top


def _member_relative_path(member, top_level):
    """Extraction path for a member: wrapper stripped when one exists,
    the member's own path PRESERVED otherwise (never basename-flattened)."""
    name = (member.name or "").lstrip("/")
    if top_level and name.startswith(top_level + "/"):
        return name[len(top_level) + 1:]
    return name


def _is_safe_path(target_dir: str, member_name: str) -> bool:
    """Return True if member_name extracts safely within target_dir."""
    norm = os.path.normpath(member_name)
    if os.path.isabs(norm) or norm == '..' or norm.startswith('..' + os.sep):
        return False
    target = os.path.realpath(target_dir)
    dest   = os.path.realpath(os.path.join(target_dir, member_name))
    return dest.startswith(target + os.sep) or dest == target

def extract_supportconfig(supportconfig_path, logger, extract_base=None, failed=None):
    """Extract Supportconfig files and return a list of  file """
    report_files = []

    low = supportconfig_path.lower()
    if os.path.isdir(supportconfig_path):
        report_files = walk_supportconfig(supportconfig_path)
    elif low.endswith(".txz") or low.endswith(".tar.xz"):
        report_files = extract_tgz_archive(supportconfig_path, logger, extract_base=extract_base, mode="r:xz", failed=failed)
    elif low.endswith(".tgz") or low.endswith(".tar.gz"):
        report_files = extract_tgz_archive(supportconfig_path, logger, extract_base=extract_base, mode="r:gz", failed=failed)
    elif low.endswith(".tbz") or low.endswith(".tbz2") or low.endswith(".tar.bz2"):
        report_files = extract_tgz_archive(supportconfig_path, logger, extract_base=extract_base, mode="r:bz2", failed=failed)
    else:
        print(f"[!] Unsupported file type: {supportconfig_path}")
        raise Exception(f"Unsupported file type: {supportconfig_path}")
    return report_files

# What must not stay behind when a run ends early: raw working copies and
# files with real names. On a signal cli.py removes them.
unfinished = set()


def temporary_path(prefix, folder, suffix=''):
    """A new path that is in `unfinished` before it exists: a signal may come right behind mkdir."""
    path = os.path.join(folder, prefix + uuid.uuid4().hex + suffix)
    unfinished.add(path)
    return path


def temporary_folder(prefix, folder):
    path = temporary_path(prefix, folder)
    os.mkdir(path, 0o700)
    return path


def remove_unfinished(*paths):
    """Remove those of these paths that are unfinished, or all that are."""
    for path in unfinished.intersection(paths) if paths else list(unfinished):
        # Threads or processes may still write into a tree. Under its new
        # name none of them can add a file, but one that the kernel was just
        # creating comes late. It has that name already when a signal ends
        # the run in the middle of this.
        gone = path + '.scrubtmp'
        with contextlib.suppress(OSError):
            os.rename(path, gone)
        for left in (gone, path):
            for wait in (0, .1, .2, .4, .8, 1.6):
                time.sleep(wait)
                shutil.rmtree(left, ignore_errors=True)
                with contextlib.suppress(OSError):
                    os.remove(left)     # when it is a file
                if not os.path.lexists(left):
                    break
            else:
                print(f"[!] Could not remove {left}: delete it, it holds real data", file=sys.stderr)
        unfinished.discard(path)


def walk_supportconfig(folder_path):
    """The files of a folder. Not a named pipe or a device: to open one
    waits for ever, or never ends."""
    report_files = []
    for root, dirs, files in os.walk(folder_path):
        # Sorted: fake values are allocated in first-seen order, and two
        # copies of one tree list their entries in different inode orders.
        # A sorted walk makes the mapping a pure function of the content.
        dirs.sort()
        report_files += [path for path in (os.path.join(root, f) for f in sorted(files))
                         if os.path.isfile(path)]
    return report_files


# Nested archives also include plain .tar and .tar.zst; tarfile 'r:*'
# auto-detects the rest.
_NESTED_ARCHIVE_SUFFIXES = _ARCHIVE_NAME_SUFFIXES


def _unzstd(src, dst):
    with _zstd_open(src, 'rb') as f, open(dst, 'wb') as out:
        shutil.copyfileobj(f, out)


def _extract(tar, member, path):
    """tar.extract without the archive's modes: a 0444 file or a 0555 dir
    would stop the scrub from rewriting it or extracting into it."""
    if hasattr(tarfile, 'data_filter'):
        tar.extract(member, path=path, filter='data')
        return
    tar.extract(member, path=path)
    target = os.path.join(path, member.name)
    mode = os.lstat(target).st_mode
    os.chmod(target, mode | (0o700 if member.isdir() else 0o600))


def _copy_link(folder, link, name):
    """A hard link becomes a copy of its file. False when that one was not
    extracted."""
    src = os.path.join(folder, link)
    if not (link and _is_safe_path(folder, link) and os.path.isfile(src) and not os.path.islink(src)):
        return False
    dst = os.path.join(folder, name)
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    shutil.copyfile(src, dst)
    return True


def _extract_verified(tar, dest, failed):
    """Extract tar into dest and check each regular file landed whole
    (its size on disk is the member's size). Raises on the first failure."""
    for member in tar:
        # Untrusted content: regular files and dirs only, no
        # symlinks/devices, no paths escaping dest.
        member.name = member.name.lstrip('/')
        if not (member.isfile() or member.isdir() or member.islnk()):
            continue
        if not _is_safe_path(dest, member.name):
            print(f"[!] Blocked unsafe path in archive: {member.name}", file=sys.stderr)
            failed.append(member.name)
            continue
        if member.islnk():
            if not _copy_link(dest, member.linkname.lstrip('/'), member.name):
                failed.append(member.name)
            continue
        _extract(tar, member, dest)
        if member.isfile():
            got = os.path.getsize(os.path.join(dest, member.name))
            if got != member.size:
                raise OSError(f"{member.name}: {got} of {member.size} bytes extracted")


def expand_nested_archives(root_dir, logger=None, max_depth=5, failed=None):
    """Unpack tar archives found anywhere under root_dir so their contents get
    scrubbed like regular files. Each archive is extracted into a sibling
    folder named after it (extension stripped) and then removed; the output
    stays unpacked. Repeats up to max_depth times for archives-in-archives.

    An archive that cannot be unpacked is removed: shipping it unscrubbed
    would leak whatever it contains.
    failed: an optional list that receives the removed ones, and what was
    not taken from the others.
    Returns the number of archives unpacked.
    """
    failed = [] if failed is None else failed
    unpacked = 0
    for _ in range(max_depth):
        archives = [p for p in walk_supportconfig(root_dir)
                    if p.lower().endswith(_NESTED_ARCHIVE_SUFFIXES)]
        if not archives:
            break
        for archive in archives:
            rel = os.path.relpath(archive, root_dir)
            dest = os.path.join(os.path.dirname(archive),
                                strip_archive_ext(os.path.basename(archive)))
            base_dest, n = dest, 1
            while os.path.exists(dest):
                dest = f"{base_dest}_{n}"
                n += 1
            created = False
            unzst = archive + '.scrubtmp' if archive.lower().endswith(_ZST_TAR_SUFFIXES) else None
            try:
                if unzst:
                    _unzstd(archive, unzst)
                with tarfile.open(unzst or archive, 'r:*', **_COPY_KW) as tar:
                    os.makedirs(dest)
                    created = True
                    # Members are written as the archive is read. Listing
                    # them all first decompressed a .txz twice: once to
                    # find the headers, once more from the start to
                    # extract.
                    _extract_verified(tar, dest, failed)
                    _check_whole(tar, archive, failed)
                if logger:
                    logger.info(f"Unpacked nested archive: {rel}")
                unpacked += 1
            except Exception as e:
                if created:
                    # dest did not exist before this archive. What a failed
                    # extraction wrote goes with it, as the message says: the
                    # members are written while the archive is read, so a
                    # truncated archive would otherwise leave its first half.
                    shutil.rmtree(dest, ignore_errors=True)
                stop_if_disk_full(e)
                if logger:
                    logger.error(f"Could not unpack nested archive {rel}: {e} — removed (cannot scrub its contents)")
                failed.append(archive)
            finally:
                if unzst and os.path.exists(unzst):
                    os.remove(unzst)
            try:
                os.remove(archive)
            except OSError as e:
                if logger:
                    logger.error(f"Failed to remove nested archive {rel}: {e}")
    return unpacked

# Extraction through an external decompressor when one is installed:
# Python's lzma/gzip/bz2 modules are single-threaded, and on a 128-core box
# the extract phase ran on one of them (22 s p99) while the repack already
# streamed through `xz -T0`. The tar is parsed by tarfile in stream mode, so
# wrapper stripping and the traversal guard are the same code as before.
#
# Per tar mode, the commands to try in order with the binary each needs.
# bzip2: lbzip2 decodes any stream on several threads, pbzip2 only a stream
# it wrote itself (measured on a 7 GB log tarball: bz2 module 71 s, pbzip2
# no faster, lbzip2 6 s). 16 threads: from there on the tar reader is the
# limit, more threads only cost memory.
_EXTERNAL_DECOMPRESS = True
_BZ2_THREADS = str(min(16, os.cpu_count() or 1))
_DECOMPRESSORS = {
    'r:xz': ((['xz', '-T0', '-dc'], 'xz'),),
    'r:gz': ((['pigz', '-dc'], 'pigz'),),
    'r:bz2': ((['lbzip2', '-dc', '-n', _BZ2_THREADS], 'lbzip2'),
              (['pbzip2', '-dc'], 'pbzip2')),
}

# Buffers of the tar reader. The defaults (a 64 KiB kernel pipe, 10 KiB tar
# blocks, 16 KiB file copies) made Python the slow end of the pipe: the same
# 7 GB tarball took 18 s to extract behind a decompressor that needs 2 s,
# and 6 s with these. tarfile has copybufsize from Python 3.7 on.
_STREAM_BYTES = 1 << 20


class _Member(tarfile.TarInfo):
    """tarfile takes a header it cannot read, or a file that was cut off
    between two members, for the end of an archive. That is a zero block."""

    @classmethod
    def fromtarfile(cls, tar):
        try:
            return super().fromtarfile(tar)
        except tarfile.InvalidHeaderError as e:
            raise tarfile.ReadError(f"damaged header: {e}")
        except tarfile.EOFHeaderError:
            # on to the end of the file: gzip has its checksum there
            while tar.fileobj.read(_STREAM_BYTES):
                pass
            tar.whole = True
            raise


def _check_whole(tar, archive, failed):
    if tar and not getattr(tar, 'whole', False):
        name = os.path.basename(archive)
        print(f"[!] {name} has no end mark: it was cut off, and what followed is missing", file=sys.stderr)
        failed.append(f'{name} (cut off)')


_COPY_KW = {'tarinfo': _Member}
if sys.version_info >= (3, 7):
    _COPY_KW['copybufsize'] = _STREAM_BYTES
_F_SETPIPE_SZ = getattr(fcntl, 'F_SETPIPE_SZ', 1031)


def _decompressor_cmd(mode):
    """The external decompressor command for `mode`, or None."""
    if not _EXTERNAL_DECOMPRESS:
        return None
    for cmd, binary in _DECOMPRESSORS.get(mode, ()):
        if shutil.which(binary):
            return cmd
    return None


def _stream_members(archive_path, cmd):
    """Yield (tar, member) over a tar stream fed by `cmd`; the tar object is
    needed to extract the current member. Caller consumes strictly in order.
    A stream read to its end behind a decompressor that failed raises: a
    damaged archive can end between two members, which tarfile takes for
    the end of the archive. A caller that stops early closes the generator."""
    with open(archive_path, 'rb') as src:
        proc = subprocess.Popen(cmd, stdin=src, stdout=subprocess.PIPE, bufsize=0)
        done = False
        try:
            try:
                fcntl.fcntl(proc.stdout, _F_SETPIPE_SZ, _STREAM_BYTES)
            except OSError:
                pass             # the pipe keeps its default size: slower, not wrong
            with tarfile.open(fileobj=proc.stdout, mode='r|', bufsize=_STREAM_BYTES,
                              **_COPY_KW) as tar:
                for member in tar:
                    yield tar, member
            done = True
        finally:
            proc.stdout.close()
            status = proc.wait()
            if done and status != 0:
                raise RuntimeError(f"{cmd[0]} exited with status {status}")


_NO_GUESS = object()


def _extract_streaming(archive_path, cmd, clean_folder_path, clean_folder_name,
                       tar_extract_base, failed):
    """One streamed pass where the archive has the usual single wrapper
    folder, which every supportconfig has. The wrapper to strip is decided
    by ALL members (_common_top_level) and a stream knows them only at its
    end, so the pass extracts under the wrapper its first member names and
    holds every later member against it. An archive that turns out to have
    no single wrapper is extracted once more from the start with nothing
    stripped: the tree two passes gave, at their cost. Decompressing twice
    to list first was half of the extraction time of every capture."""
    stripped = True
    while True:
        guess, skipped, clash = _NO_GUESS, 0, False
        del failed[:]
        tar, stream = None, _stream_members(archive_path, cmd)
        try:
            for tar, member in stream:
                top = _top_of(member)
                if stripped and top != '':
                    if guess is _NO_GUESS:
                        guess = top
                    elif guess is not None and top != guess:
                        clash = True
                        break
                top_level = guess if stripped and guess is not _NO_GUESS else None
                skipped += not _extract_top_member(tar, member, top_level, clean_folder_path,
                                                   clean_folder_name, tar_extract_base, failed)
        finally:
            stream.close()
        if not clash:
            _check_whole(tar, archive_path, failed)
            return skipped
        stripped = False
        shutil.rmtree(clean_folder_path, ignore_errors=True)
        os.makedirs(clean_folder_path, exist_ok=True)


def _extract_top_member(tar, member, top_level, clean_folder_path,
                        clean_folder_name, tar_extract_base, failed):
    """Extract one member of a top-level archive. Returns False for a FIFO,
    a device or any other member that is no file, dir or link: written out,
    it would hang the scrub on open(). A hard link becomes a copy of its
    target when that is a regular file already extracted; symlinks are
    skipped. failed receives the names of the files left out."""
    if member.issym():
        return True
    if not (member.isfile() or member.isdir() or member.islnk()):
        return False
    relative_path = _member_relative_path(member, top_level)
    if not relative_path:
        return True
    if not _is_safe_path(clean_folder_path, relative_path):
        print(f"[!] Blocked unsafe path in archive: {member.name}", file=sys.stderr)
        failed.append(member.name)
        return True
    if member.isdir():
        rel = relative_path.strip("/")
        # the wrapper maps to its own name, not to "": recreating it would
        # put an empty scc_host_date/ inside the output folder
        if rel and not (top_level and rel == top_level):
            # made with our own mode, not the archive's
            os.makedirs(os.path.join(clean_folder_path, rel), exist_ok=True)
        return True
    try:
        if member.islnk():
            link = _member_relative_path(tarfile.TarInfo(member.linkname), top_level)
            if not _copy_link(clean_folder_path, link, relative_path):
                failed.append(member.name)
            return True
        member.name = os.path.join(clean_folder_name, relative_path)
        _extract(tar, member, tar_extract_base)
    except Exception as e:
        stop_if_disk_full(e)
        logging.warning(f"Skipping {member.name}: {e}")
        failed.append(member.name)
    return True


def _report_skipped(logger, skipped):
    if skipped and logger:
        logger.warning(f"{skipped} archive member(s) skipped: FIFOs or device "
                       f"nodes, which hold no file content")


def extract_tgz_archive(archive_path, logger, extract_base=None, mode="r:gz", failed=None):
    """Extract a tar archive (gz/bz2/xz per `mode`) and return report files.
    failed: an optional empty list that receives the files left out."""
    failed = [] if failed is None else failed
    archive_dir = os.path.dirname(archive_path)
    base_name = os.path.basename(archive_path)
    base_name_no_ext = strip_archive_ext(base_name)
    clean_folder_name = append_scrubbed(base_name_no_ext)
    if extract_base:
        clean_folder_path = os.path.join(extract_base, clean_folder_name)
        tar_extract_base = extract_base
    else:
        clean_folder_path = os.path.join(archive_dir, clean_folder_name)
        tar_extract_base = archive_dir

    if os.path.exists(clean_folder_path):
        shutil.rmtree(clean_folder_path)

    os.makedirs(clean_folder_path, exist_ok=True)

    cmd = _decompressor_cmd(mode)
    if cmd:
        try:
            skipped = _extract_streaming(archive_path, cmd, clean_folder_path,
                                         clean_folder_name, tar_extract_base, failed)
            _report_skipped(logger, skipped)
            report_files = walk_supportconfig(clean_folder_path)
            print(f"[✓] Archive extracted ({cmd[0]}, multi-threaded) to: "
                  f"{clean_folder_path}")
            return report_files, clean_folder_path
        except Exception as e:
            # the Python path below is the fallback for anything the stream
            # cannot do; start over from an empty folder
            logging.warning(f"streaming extraction failed ({e}); "
                            "falling back to the Python extractor")
            shutil.rmtree(clean_folder_path, ignore_errors=True)
            os.makedirs(clean_folder_path, exist_ok=True)
            del failed[:]

    with tarfile.open(archive_path, mode, **_COPY_KW) as tar:
        members = tar.getmembers()
        top_level = _common_top_level(members)
        skipped = 0
        for member in members:
            skipped += not _extract_top_member(tar, member, top_level, clean_folder_path,
                                               clean_folder_name, tar_extract_base, failed)
        _report_skipped(logger, skipped)
        _check_whole(tar, archive_path, failed)

    report_files = walk_supportconfig(clean_folder_path)
    print(f"[✓] Archive extracted to: {clean_folder_path}")
    return report_files, clean_folder_path

def _anonymous_owner(info):
    # the invoking account's uid and name would otherwise go into every member
    info.uid = info.gid = 0
    info.uname = info.gname = ''
    return info


def create_txz(source_dir, output_filename, tell=False):
    """Pack source_dir into output_filename. Written under a temporary name
    of this run alone and renamed on success, so a failure part way never
    leaves a partial archive that looks complete. tell: say so when it
    replaces one, which may be another input's."""
    tmp = f"{output_filename}.{os.getpid()}.tmp"
    unfinished.add(tmp)
    arcname = os.path.basename(source_dir)
    try:
        xz_bin = shutil.which('xz')
        if xz_bin:
            # Stream an uncompressed tar into multithreaded `xz -T0` so all cores
            # are used. Python's lzma module is single-threaded; on a large
            # supportconfig this compression step dominates the runtime.
            with open(tmp, 'wb') as out_f:
                proc = subprocess.Popen([xz_bin, f'-{COMPRESS_LEVEL}', '-T0', '-c'],
                                        stdin=subprocess.PIPE, stdout=out_f)
                try:
                    with tarfile.open(fileobj=proc.stdin, mode='w|') as tar:
                        tar.add(source_dir, arcname=arcname, filter=_anonymous_owner)
                finally:
                    proc.stdin.close()
                    ret = proc.wait()
                if ret != 0:
                    raise RuntimeError(f"xz exited with status {ret} while writing {output_filename}")
        else:
            # Fallback: no xz binary available, use single-threaded lzma.
            with tarfile.open(tmp, 'w:xz', preset=COMPRESS_LEVEL) as tar:
                tar.add(source_dir, arcname=arcname, filter=_anonymous_owner)
        if tell and os.path.exists(output_filename):
            print(f"[!] Replacing existing output: {output_filename}", file=sys.stderr)
        os.replace(tmp, output_filename)
    finally:
        remove_unfinished(tmp)

_FICLONE = 0x40049409        # linux/fs.h: share the source's blocks, copy on write


def _clone_or_copy(src, dst):
    """shutil.copy2, through a block clone where the filesystem has one (XFS
    with reflink, btrfs): the copy is its own file, written to without
    touching the source, and a multi-GB lastlog or journal that the scrub
    never rewrites costs no I/O at all. Anything else is a plain copy."""
    # opening a FIFO would wait for a writer for ever, /dev/zero has no end;
    # a masked systemd unit is a link to /dev/null
    if not stat.S_ISREG(os.stat(src).st_mode) and os.path.realpath(src) != os.devnull:
        raise shutil.SpecialFileError("not a regular file")
    try:
        import fcntl
        with open(src, 'rb') as fsrc, open(dst, 'wb') as fdst:
            fcntl.ioctl(fdst.fileno(), _FICLONE, fsrc.fileno())
    except (ImportError, OSError):
        shutil.copy2(src, dst)
    else:
        shutil.copystat(src, dst)
    os.chmod(dst, os.stat(dst).st_mode | stat.S_IRUSR | stat.S_IWUSR)
    return dst


_locks = {}


def _lock(folder):
    """A second run would replace the working copy the first one is at. The
    lock goes with the process."""
    if folder in _locks:
        return
    fd = os.open(folder, os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        raise RuntimeError(f"another run is scrubbing {folder}")
    except OSError:                     # NFS, for one, has no such lock
        pass
    _locks[folder] = fd


def copy_folder_to_scrubbed(folder_path, failed=None):
    """copy folder_path to {folder_path}_scrubbed/ and return (file_list, scrubbed_path)

    A folder already named *_scrubbed is re-scrubbed in place instead of
    copied onto itself. failed: an optional list that receives the files and
    folders that could not be copied."""
    src = folder_path.rstrip('/')
    here = os.path.realpath(src) + os.sep
    scrubbed_path = append_scrubbed(src)
    _lock(src)
    if scrubbed_path == src:
        print(f"[!] {src} is named like an output: it is scrubbed in place, not copied", file=sys.stderr)

        def unreadable(e):
            raise e                     # what is in there would stay raw
        for _ in os.walk(src, onerror=unreadable):
            pass
        files = walk_supportconfig(scrubbed_path)
        if failed is not None:          # a link is not written through
            failed += [f for f in files if os.path.islink(f) and not os.path.realpath(f).startswith(here)]
        return files, scrubbed_path
    if os.path.lexists(scrubbed_path):
        shutil.rmtree(scrubbed_path)
    unfinished.add(scrubbed_path)       # not before: until here it is the user's

    # Copying is I/O-bound and copyfile releases the GIL (sendfile), so a
    # small thread pool beats copytree's one-file-at-a-time walk. Unreadable
    # files are skipped with a warning, same net effect as copytree's
    # collected shutil.Error.
    from concurrent.futures import ThreadPoolExecutor
    tasks, errors = [], []
    for root, dirs, files in os.walk(src, onerror=lambda e: errors.append((e.filename, e))):
        rel = os.path.relpath(root, src)
        dst_root = scrubbed_path if rel == '.' else os.path.join(scrubbed_path, rel)
        # a copy gets its own mode when it is complete: the top folder is
        # closed until then, the others are as closed as the ones they copy
        os.makedirs(dst_root, 0o700, exist_ok=True)
        if rel != '.':
            os.chmod(dst_root, stat.S_IMODE(os.stat(root).st_mode) | stat.S_IRWXU)
        for d in dirs:
            path = os.path.join(root, d)
            if os.path.islink(path) and not (os.path.realpath(path) + os.sep).startswith(here):
                errors.append((path, "a link to another folder, give that one too"))
        for f in files:
            tasks.append((os.path.join(root, f), os.path.join(dst_root, f)))

    workers = min(16, max(4, os.cpu_count() or 4))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(_clone_or_copy, s, d) for s, d in tasks]
        for (s, _), fut in zip(tasks, futures):
            try:
                fut.result()
            except OSError as e:
                stop_if_disk_full(e)
                errors.append((s, e))
    for s, e in errors[:5]:
        print(f"[!] Could not copy {s}: {e}", file=sys.stderr)
    if len(errors) > 5:
        print(f"[!] ... and {len(errors) - 5} more could not be copied",
              file=sys.stderr)
    if failed is not None:
        failed += [s for s, _ in errors if os.path.exists(s)]       # not a link to nothing
    shutil.copystat(src, scrubbed_path)
    # files are renamed in it
    os.chmod(scrubbed_path, os.stat(scrubbed_path).st_mode | stat.S_IRWXU)
    return walk_supportconfig(scrubbed_path), scrubbed_path
