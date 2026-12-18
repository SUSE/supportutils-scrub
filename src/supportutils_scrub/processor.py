# processor.py

import os
import bz2
import gzip
import itertools
import lzma
import re
import shutil
import stat
import subprocess
import tarfile
import threading
import time
import zlib
from supportutils_scrub import fastsub
from supportutils_scrub.keyword_scrubber import KeywordScrubber
from supportutils_scrub.supportutils_scrub_logger import SupportutilsScrubLogger


BINARY_SA_PATTERN = re.compile(r"^sa\d{8}(\.xz)?$")
BINARY_OBJ_PATTERN = re.compile(r"^.*\.obj$", re.IGNORECASE)
# Dated text sar as sysstat compresses it (xz by default, gzip or bzip2 where
# its ZIP setting says so). In a tree it is written back plain, as
# sar20250101: the scrubbed archive is compressed as a whole, and compressing
# each sar file first bought nothing. Measured on 12 sar days (40 MB of
# text) packed the way create_txz packs: 1.61 MB either way.
SAR_COMPRESSED_PATTERN = re.compile(r'^sar\d{8}\.(xz|gz|bz2)$')
SAR_PLAIN_PATTERN = re.compile(r'^sar\d{8}$')


def writes_plain(decompress, base_name):
    """True when a compressed file of this name is written back plain, its
    compression extension dropped: every one under --unpacked, dated text
    sar always."""
    return bool(decompress or SAR_COMPRESSED_PATTERN.match(base_name))

# Single-file compressed logs (traces.gz, logging.xz, boot.log.bz2, ...).
# Tar archives are excluded: their payload is a tar stream, not text.
_TAR_SUFFIXES = ('.tar.gz', '.tgz', '.tar.xz', '.txz', '.tar.bz2', '.tbz', '.tbz2')
_COMPRESS_OPENERS = {'.gz': gzip.open, '.xz': lzma.open, '.bz2': bz2.open}
_COMPRESS_MAGIC = {'.gz': b'\x1f\x8b', '.xz': b'\xfd7zXZ\x00', '.bz2': b'BZh',
                   '.zst': b'\x28\xb5\x2f\xfd'}
# zstd archives nested in a supportconfig; never top-level inputs
_ZST_TAR_SUFFIXES = ('.tar.zst', '.tzst')

# What a rewritten .xz or .gz log, and the repacked archive, is compressed
# with. At the defaults (xz 6, gzip 9) a run spent more time compressing
# scrubbed logs than scrubbing them. Measured on a capture with 144 .xz and
# 22 .gz logs: level 2 made the .xz logs 49 % and the .gz logs 17 % larger
# (16 MB in a 5.8 GB tree). bzip2's level is a block size, not a speed, and
# stays.
COMPRESS_LEVEL = 2


def open_compressed_out(path, ext, opener):
    """(writable, underlying file or None) for a new compressed file. A .gz
    carries no name in its header: gzip.open(path) would record the
    temporary name, and the original name can hold the real hostname."""
    if ext == '.gz':
        fh = open(path, 'wb')
        return gzip.GzipFile(filename='', mode='wb', fileobj=fh,
                             compresslevel=COMPRESS_LEVEL), fh
    if ext == '.xz':
        return lzma.open(path, 'wb', preset=COMPRESS_LEVEL), None
    return opener(path, 'wb'), None


# How much of a payload is inspected (is_binary_head) before deciding
# it is binary and must not be text-scrubbed.
_TEXT_PROBE = 64 * 1024
_READ_CHUNK = 1024 * 1024

# Compressed payloads are scrubbed in line-aligned segments of this size, so
# peak memory is bounded by the segment (times the few copies re.sub makes),
# not by the uncompressed size. Compression ratios on rotated logs reach 28:1
# — a 120 MB salt master .xz held 3.3 GB, which as one str plus per-scrubber
# copies took a --jobs worker past 17 GB and the machine into the OOM killer.
_SEG_BYTES = 32 * 1024 * 1024


def _iter_line_segments(read, seg_bytes):
    """Yield decompressed bytes from read(n) in line-aligned segments of
    roughly seg_bytes. Splitting only at newlines keeps every scrubber's view
    intact (all patterns match within one line) and can never split a UTF-8
    sequence; a single line longer than a segment is yielded whole."""
    carry = b''
    while True:
        block = read(seg_bytes)
        if not block:
            break
        buf = carry + block
        cut = buf.rfind(b'\n')
        if cut == -1:
            carry = buf
            continue
        yield buf[:cut + 1]
        carry = buf[cut + 1:]
    if carry:
        yield carry


class _ZstdPipe:
    """zstd(1) behind the binary file interface the compressed path uses,
    for a Python without compression.zstd. A stream that does not decode
    raises on the read that reaches its end, like the stdlib openers."""

    def __init__(self, path, mode='rb'):
        exe = shutil.which('zstd')
        if not exe:
            raise OSError("no zstd decompressor here")
        self._reading = 'r' in mode
        if self._reading:
            self._proc = subprocess.Popen([exe, '-dcq', path], stdout=subprocess.PIPE,
                                          stderr=subprocess.DEVNULL)
            self._f = self._proc.stdout
        else:
            self._proc = subprocess.Popen([exe, '-qf', '-o', path], stdin=subprocess.PIPE,
                                          stderr=subprocess.DEVNULL)
            self._f = self._proc.stdin

    def read(self, n=-1):
        data = self._f.read(n)
        if n and not data and self._proc.wait() != 0:
            raise OSError("zstd stream does not decode")
        return data

    def write(self, data):
        return self._f.write(data)

    def close(self):
        if self._f.closed:
            return
        self._f.close()
        if self._reading:
            if self._proc.poll() is None:
                self._proc.kill()
            self._proc.wait()
        elif self._proc.wait() != 0:
            raise OSError(f"zstd exited with status {self._proc.returncode}")

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


try:
    from compression.zstd import open as _zstd_open
except ImportError:
    _zstd_open = _ZstdPipe


def single_file_compression(base_name):
    """compressed_opener(), plus ('.zst', opener) for a single-file .zst.

    .zst stays out of _COMPRESS_OPENERS: those openers are also used in
    text mode (verify), which the zstd pipe does not offer."""
    comp = compressed_opener(base_name)
    low = base_name.lower()
    if comp is None and low.endswith('.zst') and not low.endswith(_ZST_TAR_SUFFIXES):
        return '.zst', _zstd_open
    return comp


def compressed_opener(base_name):
    """Return (ext, open_func) for single-file compressed names, else None."""
    low = base_name.lower()
    if low.endswith(_TAR_SUFFIXES + _ZST_TAR_SUFFIXES):
        return None
    for ext, opener in _COMPRESS_OPENERS.items():
        if low.endswith(ext):
            return ext, opener
    return None


def compression_magic_ok(path, ext=None):
    """True when a file starts with the stream its extension declares.

    A name carrying no single-file compression extension is trivially OK."""
    if ext is None:
        comp = compressed_opener(os.path.basename(path))
        if not comp:
            return True
        ext = comp[0]
    magic = _COMPRESS_MAGIC[ext]
    try:
        with open(path, 'rb') as f:
            return f.read(len(magic)) == magic
    except OSError:
        return False


def find_format_mismatches(root):
    """Files under root whose name declares .gz/.xz/.bz2 but whose content is
    not that stream. Returns [(path, ext)].

    A scrub run must never leave one behind: a consumer that follows the
    extension gets a decoder error and skips the file, so its content silently
    disappears from the analysable set."""
    bad = []
    for dirpath, _dirs, files in os.walk(root):
        for name in files:
            comp = single_file_compression(name)
            if not comp:
                continue
            path = os.path.join(dirpath, name)
            if not compression_magic_ok(path, comp[0]):
                bad.append((path, comp[0]))
    return bad


def _new_decompressor(ext):
    if ext == '.zst':
        from compression.zstd import ZstdDecompressor
        return ZstdDecompressor()
    if ext == '.gz':
        return zlib.decompressobj(16 + zlib.MAX_WBITS)
    if ext == '.xz':
        return lzma.LZMADecompressor()
    return bz2.BZ2Decompressor()


def _salvage_decompressed(path, ext):
    """Bytes recoverable from a damaged stream: feed the raw file to an
    incremental decompressor and keep whatever it produced before it gave up.
    The stream openers discard their pending output when they hit the bad tail,
    so this is what keeps a truncated log scrubbable instead of untouchable.
    A multi-member file (concatenated gzip members, bz2 or xz streams) goes
    on with a fresh decompressor after each complete one."""
    if ext == '.zst' and _zstd_open is _ZstdPipe:
        # zstd(1) writes out every frame it decoded before the damage
        exe = shutil.which('zstd')
        return subprocess.run([exe, '-dcq', path], stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL).stdout if exe else b''
    dec = _new_decompressor(ext)
    out = []
    try:
        with open(path, 'rb') as f:
            data = f.read(_READ_CHUNK)
            while data:
                out.append(dec.decompress(data))
                if dec.eof:
                    data = dec.unused_data or f.read(_READ_CHUNK)
                    dec = _new_decompressor(ext)
                else:
                    data = f.read(_READ_CHUNK)
    except MemoryError:
        # Out of memory is not stream damage: pretending it is would rewrite
        # a healthy file from a partial (or empty) salvage.
        raise
    except Exception:
        pass
    if ext == '.gz':
        try:
            out.append(dec.flush())
        except MemoryError:
            raise
        except Exception:
            pass
    return b''.join(out)


# Heads that are never text, whatever else they hold: pcap (both byte orders,
# micro and nano), pcapng, ELF, gzip, xz, zstd, bzip2, SQLite, zip, a tar
# (ustar at offset 257), and a UTF-16 BOM: decoded as UTF-8 no scrubber would
# match it, so it stays a reported leave rather than a silent one.
_BINARY_MAGIC = (b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4', b'\x4d\x3c\xb2\xa1',
                 b'\xa1\xb2\x3c\x4d', b'\x0a\x0d\x0d\x0a', b'\x7fELF', b'\x1f\x8b',
                 b'\xfd7zXZ\x00', b'\x28\xb5\x2f\xfd', b'BZh', b'SQLite format 3\x00',
                 b'PK\x03\x04', b'\xff\xfe', b'\xfe\xff')
_CONTROL_BYTES = bytes(b for b in range(32) if b not in b'\t\n\v\f\r\b\x1b') + b'\x7f'


_NUL_RUN = re.compile(b'\x00+')
# A crash leaves a zero block or two in a log; a binary format scatters its
# NULs (padded integers, string terminators, UTF-16) all over the head.
_MAX_TEXT_NUL_RUNS = 4


def is_binary_head(head):
    """True when head (the first _TEXT_PROBE bytes) is not text.

    A NUL alone does not decide it: a crash leaves runs of zero blocks in
    messages or boot.log, and that log must still be scrubbed. A head is
    binary by its magic, when it holds nothing but NULs, when its NULs come
    in more than a few runs, or when one in twenty of the bytes between
    them is another control byte or invalid UTF-8."""
    if (head.startswith(_BINARY_MAGIC) or head[257:262] == b'ustar'
            or is_dump_head(head)):
        return True
    if b'\x00' not in head:
        return False
    rest = head.replace(b'\x00', b'')
    if not rest or len(_NUL_RUN.findall(head)) > _MAX_TEXT_NUL_RUNS:
        return True
    odd = (len(rest) - len(rest.translate(None, _CONTROL_BYTES))
           + rest.decode('utf-8', 'replace').count('\ufffd'))
    return odd * 20 > len(rest)


def looks_binary(path):
    """True when a file's head is not text (is_binary_head)."""
    try:
        with open(path, 'rb') as f:
            return is_binary_head(f.read(_TEXT_PROBE))
    except OSError:
        return False


# A systemd journal file and the login records (utmp, wtmp, btmp, lastlog
# and their rotated copies) are binary, so the scrub cannot rewrite them,
# and they are made of what it is there to remove: account names, host
# names, addresses. On one support case the journals and wtmp left in a
# scrubbed tree held the real user names 30,000 times and the real addresses
# 19,000 times, and lastlog the addresses of the last logins. Like binary sa
# data they are removed from the output. A journal is known by
# its header, whatever its name; a login record file by its name and by not
# being text (an empty btmp, or a text file called wtmp.txt, is not one).
_JOURNAL_MAGIC = b'LPKSHHRH'
_LOGIN_RECORD_NAME = re.compile(r'^(?:[ubw]tmp|lastlog)(?:$|[-._])')


def is_private_binary(head, base_name):
    """True for content the scrub removes because it cannot rewrite it.
    head: the first bytes of the file, or of its payload when compressed;
    base_name: its name without a compression extension."""
    if head.startswith(_JOURNAL_MAGIC):
        return True
    return bool(_LOGIN_RECORD_NAME.match(base_name)) and is_binary_head(head)


def _private_binary_file(path, base_name):
    try:
        with open(path, 'rb') as f:
            return is_private_binary(f.read(_TEXT_PROBE), base_name)
    except OSError:
        return False


# A kernel dump or an application core holds memory, not text: it is never
# scrubbed, rewritten or deleted. The head says what it is: the flattened
# makedumpfile format, the compressed kdump format, or an ELF core (a
# /proc/vmcore copy or an application core), whose e_type is 4 in the
# byte order its e_ident declares.
_DUMP_HEAD_BYTES = 20
_ELF_ET_CORE = 4


def _is_elf_core_head(head):
    """True when head is an ELF header whose e_type is ET_CORE."""
    if head[:4] != b'\x7fELF' or len(head) < 18:
        return False
    order = {1: 'little', 2: 'big'}.get(head[5])
    return bool(order) and int.from_bytes(head[16:18], order) == _ELF_ET_CORE


def is_dump_head(head):
    """True when head starts a kernel dump or an ELF core.

    Both kdump signatures are followed by binary fields: the flattened
    header pads its 16-byte signature with NUL bytes, and KDUMP plus three
    spaces is followed by an int32 header_version. A NUL within the head is
    required beside the signature, so a log line that merely starts with
    "makedumpfile: saving to ..." or "KDUMP   enabled ..." stays text."""
    head = head[:_DUMP_HEAD_BYTES]
    if head.startswith(b'makedumpfile') or head.startswith(b'KDUMP   '):
        return b'\x00' in head
    return _is_elf_core_head(head)


def is_memory_dump(path):
    """True when the file's head is a kernel dump or an ELF core."""
    try:
        with open(path, 'rb') as f:
            head = f.read(_DUMP_HEAD_BYTES)
    except OSError:
        return False
    return is_dump_head(head)


# The member listing stops after this many members without a hit, so a big
# dump-less archive is not walked to its end just to be told apart.
_DUMP_LISTING_CAP = 2000
# Tar archive names; only one that carries a dump survives the nested-archive
# pass, the rest are unpacked and removed.
_ARCHIVE_NAME_SUFFIXES = _TAR_SUFFIXES + _ZST_TAR_SUFFIXES + ('.tar',)


# A dump member may be stored compressed (vmcore.gz, vmcore.xz, core.<pid>.xz,
# the systemd-coredump core.<comm>.<uid>.<boot>.<pid>.<ts>.zst|xz|lz4). Its
# head is read through the matching decompressor, bounded on both sides:
# compressed input is fed block by block only until the head is out (a block
# format such as bz2 or lz4 emits nothing before a whole block is in, hence
# the cap well above one block), and never more than _DUMP_HEAD_BYTES come
# out, so a highly compressed payload cannot fill memory.
#
# The probe has three answers. UNKNOWN (no decompressor here, a stream that
# does not decode, memory refused) keeps an archive that failed to unpack:
# the scrub tool cannot always read a dump, but it must never destroy one.
_MEMBER_COMPRESSIONS = ('.gz', '.xz', '.bz2', '.zst', '.lz4')
_MEMBER_READ_BLOCK = 4096
_MEMBER_COMPRESSED_CAP = 8 * 1024 * 1024
_EXTERNAL_MEMBER_DECOMPRESSORS = {'.zst': ('zstd', '-dcq'), '.lz4': ('lz4', '-dcq')}
# xz declares its dictionary in the header; a crafted one asks for gigabytes
_LZMA_MEMLIMIT = 128 * 1024 * 1024
_DUMP_SIGNATURES = (b'makedumpfile', b'KDUMP   ', b'\x7fELF')

DUMP = 'dump'
NOT_A_DUMP = 'not-a-dump'
UNKNOWN = 'unknown'


def _read_available(raw, size):
    """Up to size bytes from an unbuffered member reader. A member cut short
    raises on a read that runs past its end without moving the position, so
    the read is retried with halved sizes and every byte before the damage
    is kept (in a stream, where the position cannot go back, the retry
    fails and the block is lost)."""
    out = []
    got = 0
    step = size
    while got < size and step > 0:
        try:
            block = raw.read(min(step, size - got))
        except MemoryError:
            raise
        except Exception:
            step //= 2
            continue
        if not block:
            break
        out.append(block)
        got += len(block)
    return b''.join(out)


def _member_blocks(raw, cap):
    """Compressed blocks from an unbuffered member reader, at most cap bytes
    in all, the partial block before a member cut short included."""
    got = 0
    while got < cap:
        block = _read_available(raw, min(_MEMBER_READ_BLOCK, cap - got))
        if not block:
            return
        got += len(block)
        yield block
        if len(block) < min(_MEMBER_READ_BLOCK, cap - got + len(block)):
            return                      # the member ends (or is cut short) here


class _BlockReader:
    """A read() over a block iterator, for decompressors that pull input."""

    def __init__(self, blocks):
        self._blocks = blocks
        self._buf = b''
        self.consumed = []              # every block handed out, in order

    def read(self, n=-1):
        while n < 0 or len(self._buf) < n:
            block = next(self._blocks, None)
            if block is None:
                break
            self.consumed.append(block)
            self._buf += block
        if n < 0:
            out, self._buf = self._buf, b''
        else:
            out, self._buf = self._buf[:n], self._buf[n:]
        return out


def _python_decompressor(suffix):
    """An object with decompress(data, max_length) and eof for suffix, the
    string 'zstandard' for that module's pull interface, or None."""
    if suffix == '.gz':
        return zlib.decompressobj(16 + zlib.MAX_WBITS)
    if suffix == '.xz':
        return lzma.LZMADecompressor(memlimit=_LZMA_MEMLIMIT)
    if suffix == '.bz2':
        return bz2.BZ2Decompressor()
    if suffix == '.zst':
        try:
            from compression import zstd
            return zstd.ZstdDecompressor()
        except ImportError:
            pass
        try:
            import zstandard  # noqa: F401
            return 'zstandard'
        except ImportError:
            pass
    if suffix == '.lz4':
        try:
            import lz4.frame
            return lz4.frame.LZ4FrameDecompressor()
        except ImportError:
            pass
    return None


def _python_decompressed_head(suffix, blocks, n):
    """(head, complete): the first n decompressed bytes and whether the
    stream ended cleanly within them, or None when no Python decompressor
    for suffix is available (blocks are then left unread). A decode error
    stops with what came out before it, complete False."""
    dec = _python_decompressor(suffix)
    if dec is None:
        return None
    out = b''
    if dec == 'zstandard':
        import zstandard
        source = _BlockReader(blocks)
        reader = zstandard.ZstdDecompressor().stream_reader(source)
        while len(out) < n:
            try:
                piece = reader.read(n - len(out))
            except Exception:
                return out, False
            if not piece:
                # An empty read only says the input ran out, which a frame
                # cut short does too. Whether the frame really ended is the
                # decoder's frame-end state over the same input; that input
                # gave fewer than n bytes, so the replay is bounded as well.
                try:
                    dobj = zstandard.ZstdDecompressor().decompressobj()
                    dobj.decompress(b''.join(source.consumed))
                    return out, bool(dobj.eof)
                except Exception:
                    return out, False
            out += piece
        return out, False
    for block in blocks:
        try:
            out += dec.decompress(block, n - len(out))
        except Exception:
            return out, False           # damaged, or memory refused
        if len(out) >= n:
            return out, False
        if getattr(dec, 'eof', False):
            return out, True
    return out, False


def _external_decompressed_head(suffix, prefix, n):
    """(head, complete) from the external decompressor for suffix, fed the
    member bytes already read into memory, or None when it is not installed.
    The tool is stopped as soon as n bytes are read; the feeder thread only
    ever touches the pipe, never the archive."""
    cmd = _EXTERNAL_MEMBER_DECOMPRESSORS.get(suffix)
    exe = shutil.which(cmd[0]) if cmd else None
    if not exe:
        return None
    proc = subprocess.Popen([exe, *cmd[1:]], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

    def _feed():
        try:
            proc.stdin.write(prefix)
        except (OSError, ValueError):
            pass                        # the tool was stopped: the pipe is closed
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass
    feeder = threading.Thread(target=_feed, daemon=True)
    feeder.start()
    complete = False
    try:
        head = proc.stdout.read(n)
        if len(head) < n:
            complete = proc.wait() == 0  # the tool ended: all it could write
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait()
        proc.stdout.close()
        feeder.join()                   # the dead tool's pipe fails any write
    return head, complete


def _head_verdict(head, check, complete):
    """DUMP, NOT_A_DUMP or UNKNOWN for a head that may be short: complete
    means head is all the payload there is."""
    if check(head):
        return DUMP
    if complete or len(head) >= _DUMP_HEAD_BYTES:
        return NOT_A_DUMP
    if any(sig.startswith(head) or head.startswith(sig) for sig in _DUMP_SIGNATURES):
        return UNKNOWN                  # nothing, or a dump signature cut short
    return NOT_A_DUMP                   # bytes no dump starts with


def dump_member_verdict(tar, member):
    """DUMP, NOT_A_DUMP or UNKNOWN for an archive member.

    opencore.ini, the marker a getappcore bundle carries beside its core,
    counts by name. Every other member counts by content, never by name
    alone: a name only picks the members whose head is read (the first
    bytes, bounded), so a text file called core.txt or vmcore-notes stays
    text and its archive is unpacked and scrubbed. A core* member counts
    when its head is an ELF core, a vmcore* member when its head is a
    kernel dump (makedumpfile, compressed kdump, or an ELF core). The raw
    head decides first, whatever the name says; a member stored compressed
    (.gz .xz .bz2 .zst .lz4) is then judged by its decompressed head.
    UNKNOWN when the head cannot be read or decoded here. Never raises. In
    a stream the member must be the current one."""
    if not member.isfile():
        return NOT_A_DUMP
    base = os.path.basename(member.name or '')
    if base == 'opencore.ini':
        return DUMP
    if member.size == 0:
        return NOT_A_DUMP
    if base.startswith('vmcore'):
        check = is_dump_head
    elif base.startswith('core'):
        check = _is_elf_core_head
    else:
        return NOT_A_DUMP
    suffix = next((s for s in _MEMBER_COMPRESSIONS if base.lower().endswith(s)), None)
    try:
        f = tar.extractfile(member)
        if f is None:
            return UNKNOWN
        # Through the unbuffered member reader: the buffered one fills a whole
        # block first and fails on a member cut short right after its head,
        # which is what a truncated upload of a dump looks like.
        raw = f.raw
        raw_head = _read_available(raw, _DUMP_HEAD_BYTES)
        raw_complete = len(raw_head) >= min(member.size, _DUMP_HEAD_BYTES)
        if check(raw_head):
            return DUMP                 # an uncompressed dump under any name
        if not suffix:
            return _head_verdict(raw_head, check, raw_complete)
        if not raw_complete and not raw_head:
            return UNKNOWN
        rest = (_member_blocks(raw, _MEMBER_COMPRESSED_CAP - len(raw_head))
                if len(raw_head) >= _DUMP_HEAD_BYTES else iter(()))
        blocks = itertools.chain([raw_head], rest)
        got = _python_decompressed_head(suffix, blocks, _DUMP_HEAD_BYTES)
        if got is None:
            # read into memory under the cap before the tool runs, so no
            # thread ever reads the archive
            got = _external_decompressed_head(suffix, b''.join(blocks),
                                              _DUMP_HEAD_BYTES)
        if got is None:
            return UNKNOWN              # no decompressor for it here
        head, complete = got
        if not head and not complete:
            return UNKNOWN              # does not decode
        return _head_verdict(head, check, complete)
    except Exception:                   # MemoryError included: never escapes
        return UNKNOWN


def is_dump_member(tar, member):
    """True when dump_member_verdict says DUMP."""
    return dump_member_verdict(tar, member) == DUMP


def archive_dump_member(path, limit=None):
    """The name of the first member that is a memory dump (is_dump_member),
    or None. The archive is read as a stream (never loaded whole), stopping
    at the first hit or after `limit` members (default _DUMP_LISTING_CAP).
    An archive that cannot be read proves nothing and yields None, from the
    point the damage starts. Never raises, MemoryError included."""
    if limit is None:
        limit = _DUMP_LISTING_CAP
    try:
        with tarfile.open(path, 'r|*') as tar:
            for count, member in enumerate(tar, 1):
                if is_dump_member(tar, member):
                    return member.name
                if count >= limit:
                    break
    except Exception:                   # MemoryError included
        pass
    return None


def is_archive_name(base_name):
    """True when a name declares a tar archive (compressed or plain)."""
    return base_name.lower().endswith(_ARCHIVE_NAME_SUFFIXES)


def read_compressed_text(path, ext, opener):
    """Decompress path and return (text, status):

        'ok'           text is the whole payload
        'truncated'    the stream ends early; text is what could be salvaged
        'not-a-stream' the name lies about the content; text is None
        'binary'       a valid stream, but the payload is not text; text is None

    Decoding uses surrogateescape so bytes that are not valid UTF-8 (a log line
    in some other encoding) survive the round trip instead of being dropped."""
    if not compression_magic_ok(path, ext):
        return None, 'not-a-stream'
    chunks = []
    status = 'ok'
    try:
        with opener(path, 'rb') as f:
            while True:
                chunk = f.read(_READ_CHUNK)
                if not chunk:
                    break
                chunks.append(chunk)
        data = b''.join(chunks)
    except MemoryError:
        # Out of memory must never be mistaken for a damaged stream: the
        # 'truncated' path rewrites the file from whatever salvage produced,
        # which on a memory-tight machine would truncate a healthy log.
        raise
    except Exception:
        # Damaged tail: keep what does decompress. The rest is unreadable for
        # every consumer anyway, and scrubbing the readable prefix beats
        # shipping it raw.
        status = 'truncated'
        data = _salvage_decompressed(path, ext)
    if is_binary_head(data[:_TEXT_PROBE]):
        return None, 'binary'
    return data.decode('utf-8', 'surrogateescape'), status


def write_compressed_text(path, ext, opener, text, logger, label=None):
    """Compress text back into path, atomically, and prove the result is a
    complete readable stream before it replaces the original.

    Returns True on success. On any failure path keeps its previous content and
    the reason is logged — a rewrite can never silently turn a compressed file
    into something that is not one."""
    label = label or os.path.basename(path)
    data = text.encode('utf-8', 'surrogateescape')
    tmp = path + '.scrubtmp'
    try:
        out, fh = open_compressed_out(tmp, ext, opener)
        try:
            out.write(data)
        finally:
            out.close()
            if fh:
                fh.close()

        read_back = 0
        with opener(tmp, 'rb') as check:
            while True:
                chunk = check.read(_READ_CHUNK)
                if not chunk:
                    break
                read_back += len(chunk)
        if read_back != len(data):
            raise ValueError(f"read back {read_back} of {len(data)} bytes")
        if not compression_magic_ok(tmp, ext):
            raise ValueError(f"result is not a {ext[1:]} stream")

        shutil.copymode(path, tmp)
        os.replace(tmp, path)
        return True
    except Exception as e:
        logger.error(f"{label}: left unchanged, could not write a valid "
                     f"{ext[1:]} stream: {e}")
        try:
            os.remove(tmp)
        except OSError:
            pass
        return False


def _gzip_header_names(path, ext):
    """True for a gzip whose (first) header carries FNAME or FCOMMENT, free
    text that can hold the real hostname; such a file is always rewritten."""
    if ext != '.gz':
        return False
    with open(path, 'rb') as f:
        head = f.read(4)
    return len(head) == 4 and bool(head[3] & 0x18)


def strip_compression_ext(name):
    """Drop a single-file compression extension (.gz/.xz/.bz2/.zst) if present."""
    comp = single_file_compression(os.path.basename(name))
    return name[:-len(comp[0])] if comp else name


def append_scrubbed(name):
    """Add the '_scrubbed' marker unless the name already carries it.

    Used for folder and archive base names; keeps re-runs on scrubbed
    output from doubling the marker."""
    return name if name.lower().endswith('_scrubbed') else name + '_scrubbed'


def scrubbed_output_name(path):
    """Canonical name for a scrubbed single-file output (see
    docs/naming-convention.md). '_scrubbed' goes before the file extension,
    a compression extension (.gz/.xz/.bz2) stays outermost, and a name that
    already carries the marker is returned unchanged.

        messages.log          -> messages_scrubbed.log
        messages.log.xz       -> messages_scrubbed.log.xz
        traces.gz             -> traces_scrubbed.gz
        messages              -> messages_scrubbed
        messages_scrubbed.log -> messages_scrubbed.log

    Directories and tar archives are named via append_scrubbed(); this
    covers every single-file output path."""
    comp = single_file_compression(os.path.basename(path))
    comp_ext = path[-len(comp[0]):] if comp else ''
    stem = path[:-len(comp_ext)] if comp_ext else path
    root, ext = os.path.splitext(stem)
    return append_scrubbed(root) + ext + comp_ext

_SCRUB_INFO_HEADER = (
    "#" + "-" * 93 + "\n"
    "# INFO: This file was processed by supportutils-scrub to remove sensitive data. Review before sharing.\n"
    "#" + "-" * 93 + "\n\n"
)

_CONFIG_GATES = {
    'ip':       lambda cfg: cfg.obfuscate_public_ip or cfg.obfuscate_private_ip,
    'ipv6':     lambda cfg: cfg.obfuscate_ipv6,
    'mac':      lambda cfg: cfg.obfuscate_mac,
    'hostname': lambda cfg: cfg.obfuscate_hostname,
    'domain':   lambda cfg: cfg.obfuscate_domain,
    'user':     lambda cfg: cfg.obfuscate_username,
    'email':       lambda cfg: getattr(cfg, 'obfuscate_email', True),
    'password':    lambda cfg: getattr(cfg, 'obfuscate_password', True),
    'cloud_token': lambda cfg: getattr(cfg, 'obfuscate_token', True),
    'auth':        lambda cfg: getattr(cfg, 'obfuscate_http_auth', True),
    'ldap_dn':     lambda cfg: getattr(cfg, 'obfuscate_ldap', True),
    'sid':         lambda cfg: getattr(cfg, 'obfuscate_sap_sid', True),
}


class ScrubError(Exception):
    """A scrubber failed on a file: that file must not be written as scrubbed."""


class FileProcessor:
    def __init__(self, config, scrubbers, profile=False, learn_only=False, decompress=False):
        self.config = config
        self.scrubbers = list(scrubbers)
        self._by_name = {s.name: s for s in self.scrubbers}

        # decompress (--unpacked): write compressed files (.gz/.xz/.bz2) back
        # plain, dropping the compression extension, instead of recompressing.
        self.decompress = decompress

        # learn_only: call each scrubber's learn() (discover/allocate without
        # rebuilding the text) instead of scrub(). For the parallel pre-pass,
        # which only needs the mappings. Intended for a single scrubber.
        self.learn_only = learn_only
        self.profile = profile
        # name -> {'time': seconds, 'bytes': total input bytes, 'calls': n}
        self.prof = {}
        # (basename, seconds, bytes) per file, slowest-first when reported
        self.file_prof = []

        for s in self.scrubbers:
            if isinstance(s, KeywordScrubber) and not s.is_loaded():
                s.load_keywords()

    def __getitem__(self, name):
        return self._by_name.get(name)

    def merge_profile(self, other_prof, other_file_prof=None):
        """Fold another FileProcessor's profile data (e.g. from a worker)."""
        for name, rec in other_prof.items():
            dst = self.prof.setdefault(name, {'time': 0.0, 'bytes': 0, 'calls': 0})
            dst['time'] += rec['time']
            dst['bytes'] += rec['bytes']
            dst['calls'] += rec['calls']
        if other_file_prof:
            self.file_prof.extend(other_file_prof)

    def format_profile(self, top_files=15):
        """Return a human-readable timing breakdown."""
        if not self.prof:
            return "No profile data collected."
        total = sum(r['time'] for r in self.prof.values()) or 1e-9
        lines = []
        lines.append("\n" + "=" * 64)
        lines.append(" Scrub profile — time per scrubber")
        lines.append("=" * 64)
        lines.append(f" {'scrubber':<14}{'seconds':>12}{'% total':>10}{'MB/s':>12}")
        lines.append("-" * 64)
        for name, r in sorted(self.prof.items(), key=lambda kv: kv[1]['time'], reverse=True):
            mbps = (r['bytes'] / (1024 * 1024)) / r['time'] if r['time'] > 0 else 0
            lines.append(f" {name:<14}{r['time']:>12.2f}{100*r['time']/total:>9.1f}%{mbps:>12.1f}")
        lines.append("-" * 64)
        lines.append(f" {'TOTAL':<14}{total:>12.2f}{100.0:>9.1f}%")
        if self.file_prof:
            lines.append("\n Slowest files:")
            for base, secs, nbytes in sorted(self.file_prof, key=lambda x: x[1], reverse=True)[:top_files]:
                lines.append(f"   {secs:>8.2f}s  {nbytes/(1024*1024):>8.1f} MB  {base}")
        lines.append("=" * 64 + "\n")
        return "\n".join(lines)

    def process_file(self, file_path, logger: SupportutilsScrubLogger, verbose_flag, dry_run=False):
        # dry_run: run scrubbers to populate mappings but never write or delete
        # files. Used by the parallel pre-pass to build IP/IPv6/MAC maps with
        # the exact same file handling as the real run.
        #
        # Returns False when the file needed a scrubbed rewrite and did not
        # get one (write failure, damaged beyond salvage, a scrubber that
        # raised, MemoryError included, processing error) — the file is then
        # left as it was and may still hold unscrubbed data. Never raises.
        # Deliberate leaves (binary payloads, dumps, FIFOs and other
        # non-regular files, sa/obj removal, nothing matched) return True.
        # Tree-walking callers ignore the result and rely on the logged
        # warnings; file mode uses it to refuse shipping a bad lone output.
        base_name = os.path.basename(file_path)

        # A FIFO or device node would block open() forever; a symlink is
        # written through to its target, which may lie outside the tree.
        try:
            regular = stat.S_ISREG(os.lstat(file_path).st_mode)
        except OSError as e:
            logger.error(f"Error processing file {file_path}: {e}")
            return False
        if not regular:
            if not dry_run:
                logger.info(f"{base_name}: not a regular file, left unchanged")
            return True

        # A kernel dump or a core is never probed as text, rewritten or
        # removed, whatever its name. Ahead of every other branch, the name
        # based sa/obj removal included.
        if is_memory_dump(file_path):
            if not dry_run:
                logger.info(f"{base_name}: memory dump, left unchanged (never scrubbed)")
            return True

        # A tar archive reaches the tree walk only when the nested-archive
        # pass left it whole because it carries a dump (a getappcore bundle,
        # a kdump tar). It is not text either; one that carries no dump falls
        # through to the binary report below.
        if is_archive_name(base_name) and archive_dump_member(file_path):
            if not dry_run:
                logger.info(f"{base_name}: archive carrying a memory dump, left whole (never scrubbed)")
            return True

        if BINARY_SA_PATTERN.match(base_name) or BINARY_OBJ_PATTERN.match(base_name):
            if dry_run:
                return True
            print(f"        {base_name} [binary] (removed)")
            try:
                os.remove(file_path)
            except Exception as e:
                print(f"[!] Failed to remove binary file {file_path}: {e} ")
            return True

        # A journal or a login record file: removed, like binary sa data.
        if single_file_compression(base_name) is None \
                and _private_binary_file(file_path, base_name):
            return dry_run or self._remove_private_binary(file_path, base_name)

        # A binary payload under a plain name. The compressed branch has
        # probed for this since it existed, but a file whose name carries no
        # compression extension reached the text path directly, where it was
        # decoded as text with the banner in front. A packet capture came back
        # from that with its magic gone and a fifth of its bytes missing; the
        # same would hold for a core dump, a database or a disk image. Left
        # unchanged and reported, like the unknown binary in
        # _process_compressed: rewriting it as text destroys it, and the
        # tree-wide report names it so the leave is never silent.
        if single_file_compression(base_name) is None and looks_binary(file_path):
            if not dry_run:
                logger.error(f"{base_name}: binary content, not text "
                             f"- left unchanged (a text scrub would destroy it)")
            return True

        # sar text takes the same paths as any log: the whole file is scrubbed
        # (sar -dp and -F print device-mapper names and mount points), and a
        # dated sar*.xz is written back plain (writes_plain).
        try:
            comp = single_file_compression(base_name)
            if comp and comp[1] is _ZstdPipe and not shutil.which('zstd'):
                if not dry_run:
                    logger.error(f"{base_name}: no zstd decompressor here - left as it "
                                 f"is, its content is NOT scrubbed")
                return False
            if comp:
                return self._process_compressed(file_path, base_name, comp[0], comp[1],
                                                logger, dry_run)
            return self._process_plain(file_path, base_name, logger, dry_run)
        except Exception as e:
            logger.error(f"Error processing file {file_path}: {str(e)}")
            return False

    def _process_plain(self, file_path, base_name, logger, dry_run):
        # Bytes that are not UTF-8 and CR/CRLF line ends go back as they came.
        with open(file_path, mode="r", encoding="utf-8", errors="surrogateescape",
                  newline="") as file:
            original_text = file.read()

        scrubbed_text = self._scrub_content(original_text, base_name, logger)

        if scrubbed_text != original_text and not dry_run:
            with open(file_path, mode="w", encoding="utf-8", errors="surrogateescape",
                      newline="") as out_f:
                out_f.write(_SCRUB_INFO_HEADER + scrubbed_text)
        return True

    def _process_compressed(self, file_path, base_name, ext, opener, logger, dry_run):
        """Scrub a single-file compressed log, keeping name and content in
        agreement: what goes back under a .gz/.xz/.bz2 name is always a valid
        stream of that format, or the file is not rewritten at all.

        Payloads larger than one segment are scrubbed in line-aligned
        segments (_SEG_BYTES), so peak memory is bounded by the segment size
        rather than the uncompressed size (see the _SEG_BYTES comment)."""
        # The parallel discovery pre-pass sees every file a second time; only
        # the pass that actually writes reports what it found.
        warn = logger.error if not dry_run else lambda msg: None

        if not compression_magic_ok(file_path, ext):
            if looks_binary(file_path):
                # Some other binary format under this name. Rewriting it as
                # text would destroy it, so leave it for the tree-wide
                # mismatch report to name.
                warn(f"{base_name}: neither a {ext[1:]} stream nor text — left unchanged")
                return True
            # The extension promises a stream the content does not have. Scrub
            # it as the plain text it really is, then drop the misleading
            # extension so consumers that follow the name can read it.
            warn(f"{base_name}: not a {ext[1:]} stream despite the extension — "
                 f"scrubbed as plain text")
            self._process_plain(file_path, base_name, logger, dry_run)
            if dry_run:
                return True
            plain_path = file_path[:-len(ext)]
            if os.path.exists(plain_path):
                logger.error(f"{base_name}: misleading name kept, "
                             f"{os.path.basename(plain_path)} already exists")
            else:
                os.rename(file_path, plain_path)
            return True

        outcome = self._scrub_compressed_stream(file_path, base_name, ext,
                                                opener, logger, dry_run, warn)
        if outcome == 'damaged':
            return self._scrub_compressed_salvage(file_path, base_name, ext,
                                                  opener, logger, dry_run, warn)
        return outcome != 'failed'

    def _scrub_compressed_stream(self, file_path, base_name, ext, opener,
                                 logger, dry_run, warn):
        """Scrub a healthy compressed stream, segment by segment. Returns
        'done', 'damaged' when the stream ends before its end-of-stream
        marker — the caller then redoes the file from what salvage recovers —
        or 'failed' when a scrubbed rewrite was needed but could not be
        written (the original is left in place, unscrubbed).

        MemoryError is never swallowed here: running out of memory must not
        be mistaken for a damaged stream, or a healthy file would be
        rewritten from a partial salvage."""
        stripped = base_name[:-len(ext)]
        try:
            with opener(file_path, 'rb') as f:
                first_seg = f.read(_SEG_BYTES)
                more = f.read(1)
        except MemoryError:
            raise
        except Exception:
            return 'damaged'

        if is_binary_head(first_seg[:_TEXT_PROBE]):
            if is_private_binary(first_seg[:_TEXT_PROBE], strip_compression_ext(base_name)):
                # a rotated, compressed wtmp or journal
                if not dry_run and not self._remove_private_binary(file_path, base_name):
                    return 'failed'
                return 'done'
            self._leave_binary_payload(first_seg, base_name, ext, logger, dry_run, warn)
            return 'done'

        if not more:
            # The whole payload fits in one segment (nearly every file):
            # whole-text scrub, semantics identical to the pre-streaming code.
            text = first_seg.decode('utf-8', 'surrogateescape')
            del first_seg
            scrubbed = self._scrub_content(text, stripped, logger)
            ok = self._finish_compressed(file_path, base_name, ext, opener,
                                         logger, dry_run, text, scrubbed,
                                         truncated=False)
            return 'done' if ok else 'failed'
        del first_seg

        damage = []

        def _guarded_read(f):
            def _read(n):
                try:
                    return f.read(n)
                except MemoryError:
                    raise
                except Exception:
                    damage.append(True)
                    return b''
            return _read

        # Pass 1 — learn. In learn_only mode every scrubber learns from every
        # segment. Otherwise only the IP scrubber pre-learns: its scrub is
        # two-pass (learn subnets, then replace), so segment-wise replacement
        # must see the whole payload's subnets first to make the decisions a
        # whole-file scrub would. Discover over all segments, then one replay
        # — replaying per segment would allocate a bare IP's inferred subnet
        # before a later segment's CIDR for it is known (the same
        # discover-then-replay split the --jobs pre-pass uses). Other
        # learners are deliberately left out: in parallel workers only
        # deterministic allocators may learn, and the serial counter-based
        # ones meet first occurrences in segment order anyway.
        ip = self._by_name.get('ip')
        pre_learn = (not self.learn_only and ip is not None
                     and _CONFIG_GATES['ip'](self.config)
                     and not (ip.skip_files and stripped in ip.skip_files))
        if self.learn_only or pre_learn:
            cidrs, tokens = [], []
            with opener(file_path, 'rb') as f:
                for seg in _iter_line_segments(_guarded_read(f), _SEG_BYTES):
                    text = seg.decode('utf-8', 'surrogateescape')
                    if self.learn_only:
                        self._scrub_content(text, stripped, logger)
                    else:
                        try:
                            c, t = ip.discover(text)
                            cidrs.extend(c)
                            tokens.extend(t)
                        except Exception as e:
                            logger.error(f"ip discover failed for {base_name}: {e}")
            if damage:
                return 'damaged'
            if pre_learn:
                try:
                    ip.replay(cidrs, tokens)
                except Exception as e:
                    logger.error(f"ip replay failed for {base_name}: {e}")
        if self.learn_only:
            return 'done'

        # Pass 2 — scrub and write. The temp file gets the info header up
        # front; if nothing changed it is simply discarded, so an untouched
        # file stays byte-identical.
        plain_path = file_path[:-len(ext)]
        # A plain sibling (boot.log next to boot.log.gz) must not be
        # overwritten by the decompressed copy; keep such files compressed.
        to_plain = (writes_plain(self.decompress, base_name)
                    and not os.path.exists(plain_path))
        tmp = (plain_path if to_plain else file_path) + '.scrubtmp'
        changed = False
        wrote = 0
        out_fh = gz_inner = None
        try:
            try:
                if not dry_run:
                    if to_plain:
                        out_fh = open(tmp, 'w', encoding='utf-8',
                                      errors='surrogateescape', newline='')
                        write = out_fh.write
                    elif ext == '.gz':
                        # no name in the header, as in write_compressed_text
                        out_fh = open(tmp, 'wb')
                        gz_inner = gzip.GzipFile(filename='', mode='wb',
                                                 fileobj=out_fh,
                                                 compresslevel=COMPRESS_LEVEL)
                        write = gz_inner.write
                    else:
                        out_fh, _ = open_compressed_out(tmp, ext, opener)
                        write = out_fh.write
                    if not to_plain:
                        header = _SCRUB_INFO_HEADER.encode('utf-8')
                        write(header)
                        wrote += len(header)

                with opener(file_path, 'rb') as f:
                    for seg in _iter_line_segments(_guarded_read(f), _SEG_BYTES):
                        text = seg.decode('utf-8', 'surrogateescape')
                        scrubbed = self._scrub_content(text, stripped, logger)
                        if scrubbed != text:
                            changed = True
                        del text
                        if dry_run:
                            continue
                        if to_plain:
                            write(scrubbed)
                        else:
                            data = scrubbed.encode('utf-8', 'surrogateescape')
                            write(data)
                            wrote += len(data)
            finally:
                if gz_inner is not None:
                    gz_inner.close()
                if out_fh is not None:
                    out_fh.close()

            if damage:
                self._remove_quietly(tmp)
                return 'damaged'
            if dry_run:
                return 'done'

            if to_plain:
                # --unpacked always converts; the header is prepended only
                # when something was scrubbed, as in the whole-text path.
                with open(tmp, 'rb') as src, open(plain_path, 'wb') as dst:
                    if changed:
                        dst.write(_SCRUB_INFO_HEADER.encode('utf-8'))
                    shutil.copyfileobj(src, dst)
                os.remove(tmp)
                os.remove(file_path)
                return 'done'

            if not changed and not _gzip_header_names(file_path, ext):
                os.remove(tmp)
                return 'done'

            # Prove the tmp is a complete readable stream before it replaces
            # the original — same contract as write_compressed_text.
            read_back = 0
            with opener(tmp, 'rb') as check:
                while True:
                    chunk = check.read(_READ_CHUNK)
                    if not chunk:
                        break
                    read_back += len(chunk)
            if read_back != wrote:
                raise ValueError(f"read back {read_back} of {wrote} bytes")
            if not compression_magic_ok(tmp, ext):
                raise ValueError(f"result is not a {ext[1:]} stream")
            shutil.copymode(file_path, tmp)
            os.replace(tmp, file_path)
            return 'done'
        except (MemoryError, ScrubError):
            self._remove_quietly(tmp)
            raise
        except Exception as e:
            self._remove_quietly(tmp)
            logger.error(f"{base_name}: left unchanged, could not write a "
                         f"valid {ext[1:]} stream: {e}")
            return 'failed'

    @staticmethod
    def _remove_private_binary(file_path, base_name):
        """Remove a journal or login record file. False when it could not
        be removed: it then still holds real names and must not ship."""
        print(f"        {base_name} [binary] (removed)")
        try:
            os.remove(file_path)
        except OSError as e:
            print(f"[!] Failed to remove binary file {file_path}: {e} ")
            return False
        return True

    @staticmethod
    def _leave_binary_payload(head, base_name, ext, logger, dry_run, warn):
        """A compressed payload that is not text is left unchanged: a dump or
        a core is reported at info like its plain counterpart, any other
        binary as before."""
        if is_dump_head(head[:_DUMP_HEAD_BYTES]):
            if not dry_run:
                logger.info(f"{base_name}: memory dump, left unchanged (never scrubbed)")
            return
        warn(f"{base_name}: {ext[1:]} payload is not text - left unchanged "
             f"(text-scrubbing it would destroy the payload)")

    @staticmethod
    def _remove_quietly(path):
        try:
            os.remove(path)
        except OSError:
            pass

    def _scrub_compressed_salvage(self, file_path, base_name, ext, opener,
                                  logger, dry_run, warn):
        """Damaged stream: keep what still decompresses and rewrite from it,
        whole. Salvage is bounded by what the broken stream yields and damage
        is rare, so the in-memory path is acceptable here."""
        data = _salvage_decompressed(file_path, ext)
        if not data:
            warn(f"{base_name}: {ext[1:]} stream is damaged and nothing could be "
                 f"decompressed — left as it is, its content is NOT scrubbed")
            return False
        if is_binary_head(data[:_TEXT_PROBE]):
            if is_private_binary(data[:_TEXT_PROBE], strip_compression_ext(base_name)):
                return dry_run or self._remove_private_binary(file_path, base_name)
            self._leave_binary_payload(data, base_name, ext, logger, dry_run, warn)
            return True
        text = data.decode('utf-8', 'surrogateescape')
        del data
        warn(f"{base_name}: {ext[1:]} stream ends before its end-of-stream "
             f"marker — rewritten from the {len(text)} bytes that could "
             f"be salvaged, the damaged tail is dropped")
        scrubbed = self._scrub_content(text, base_name[:-len(ext)], logger)
        return self._finish_compressed(file_path, base_name, ext, opener, logger,
                                       dry_run, text, scrubbed, truncated=True)

    def _finish_compressed(self, file_path, base_name, ext, opener, logger,
                           dry_run, original_text, scrubbed_text, truncated):
        """Whole-text write-out shared by the single-segment and salvage
        paths — the historical semantics, unchanged. Returns False when the
        rewrite was needed but could not be written."""
        if dry_run:
            return True

        plain_path = file_path[:-len(ext)]
        # A plain sibling (boot.log next to boot.log.gz) must not be
        # overwritten by the decompressed copy; keep such files
        # compressed instead.
        if writes_plain(self.decompress, base_name) and not os.path.exists(plain_path):
            header = _SCRUB_INFO_HEADER if scrubbed_text != original_text else ""
            with open(plain_path, mode="w", encoding="utf-8",
                      errors="surrogateescape", newline="") as out_f:
                out_f.write(header + scrubbed_text)
            os.remove(file_path)
        elif (scrubbed_text != original_text or truncated
              or _gzip_header_names(file_path, ext)):
            # A damaged file is rewritten even when nothing matched: what ships
            # is then a complete stream of content the scrubbers have seen, not
            # a tail no consumer can read and no scrubber has checked.
            changed = scrubbed_text != original_text or truncated
            return write_compressed_text(file_path, ext, opener,
                                         (_SCRUB_INFO_HEADER if changed else '')
                                         + scrubbed_text, logger, base_name)
        return True

    def _scrub_content(self, text, basename, logger):
        try:
            return self._run_chain(text, basename, logger)
        finally:
            # the lowercase copy the passes shared: tens of MB for a segment
            fastsub.forget()

    def _run_chain(self, text, basename, logger):
        if self.learn_only:
            for scrubber in self.scrubbers:
                gate = _CONFIG_GATES.get(scrubber.name)
                if gate and not gate(self.config):
                    continue
                if scrubber.skip_files and basename in scrubber.skip_files:
                    continue
                try:
                    learn = getattr(scrubber, 'learn', None)
                    if learn is not None:
                        learn(text)
                    else:
                        scrubber.scrub(text)
                except MemoryError:
                    raise
                except Exception as e:
                    raise ScrubError(f"{scrubber.name} learn failed for {basename}: {e}") from e
            return text

        if not self.profile:
            for scrubber in self.scrubbers:
                gate = _CONFIG_GATES.get(scrubber.name)
                if gate and not gate(self.config):
                    continue
                if scrubber.skip_files and basename in scrubber.skip_files:
                    continue
                try:
                    text = scrubber.scrub(text)
                except MemoryError:
                    raise
                except Exception as e:
                    raise ScrubError(f"{scrubber.name} scrub failed for {basename}: {e}") from e
            return text

        nbytes = len(text)
        file_total = 0.0
        for scrubber in self.scrubbers:
            gate = _CONFIG_GATES.get(scrubber.name)
            if gate and not gate(self.config):
                continue
            if scrubber.skip_files and basename in scrubber.skip_files:
                continue
            t0 = time.perf_counter()
            try:
                text = scrubber.scrub(text)
            except MemoryError:
                raise
            except Exception as e:
                raise ScrubError(f"{scrubber.name} scrub failed for {basename}: {e}") from e
            dt = time.perf_counter() - t0
            file_total += dt
            rec = self.prof.setdefault(scrubber.name, {'time': 0.0, 'bytes': 0, 'calls': 0})
            rec['time'] += dt
            rec['bytes'] += nbytes
            rec['calls'] += 1
        if file_total > 0:
            self.file_prof.append((basename, file_total, nbytes))
        return text

    def process_text(self, text, logger, verbose_flag):
        return self._scrub_content(text, "stdin", logger)
