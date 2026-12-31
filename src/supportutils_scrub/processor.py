# processor.py

import os
import base64
import bz2
import errno
import gzip
import io
import lzma
import re
import shutil
import socket
import stat
import subprocess
import time
import zlib
from supportutils_scrub import fastsub, listings
from supportutils_scrub.keyword_scrubber import KeywordScrubber
from supportutils_scrub.password_scrubber import _LOOSE_NAMES, _SECRET_NAMES, any_case
from supportutils_scrub.supportutils_scrub_logger import SupportutilsScrubLogger
from supportutils_scrub.username_scrubber import UsernameScrubber


# sysstat names its data saDD, or saYYYYMMDD when HISTORY is above 28, and
# compresses the older ones. The header holds the hostname.
BINARY_SA_PATTERN = re.compile(r"^sa\d{2}(?:\d{6})?(?:\.(?:xz|gz|bz2))?$")
BINARY_OBJ_PATTERN = re.compile(r"^.*\.obj$", re.IGNORECASE)
# Dated text sar as sysstat compresses it (xz by default, gzip or bzip2 where
# its ZIP setting says so). In a tree it is written back plain, as
# sar20250101: the scrubbed archive is compressed as a whole, and compressing
# each sar file first bought nothing. Measured on 12 sar days (40 MB of
# text) packed the way create_txz packs: 1.61 MB either way.
SAR_COMPRESSED_PATTERN = re.compile(r'^sar\d{8}\.(xz|gz|bz2)$')


_DISK_FULL = {errno.ENOSPC, errno.EDQUOT, errno.EFBIG}


def stop_if_disk_full(e):
    """Raise e again when the disk is full. A run that went on would drop file
    after file and still count as done: supportconfig then deletes the only
    copy."""
    if getattr(e, 'errno', None) in _DISK_FULL:
        raise e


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

# Compressed payloads, and plain files of more than eight segments, are
# scrubbed in line-aligned segments of this size, so
# peak memory is bounded by the segment (times the few copies re.sub makes),
# not by the uncompressed size. Compression ratios on rotated logs reach 28:1
# — a 120 MB salt master .xz held 3.3 GB, which as one str plus per-scrubber
# copies took a --jobs worker past 17 GB and the machine into the OOM killer.
_SEG_BYTES = 32 * 1024 * 1024


def line_cut(block):
    """Where to cut a text that goes on behind block: at a line end, for nearly
    all patterns match within one line and no UTF-8 sequence is split. An empty
    line near the end is the better place: a listing keeps its heading. A
    private key stays whole. 0: nowhere in block."""
    cut = (block.rfind(b'\n\n', len(block) // 8 * 7) + 1 or block.rfind(b'\n')) + 1
    near = max(0, cut - 16384)
    begin = block.rfind(b'-----BEGIN ', near, cut)
    if begin > block.rfind(b'-----END ', near, cut):
        cut = block.rfind(b'\n', 0, begin) + 1
    return cut


_STAMP = rb'(?:\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d|[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d )'
_SYS_ROW = rb'[-bcdlps][-rwxsStT]{9}[^\n]* /(?:sys|proc)/'
# In front of a heading of supportconfig, between two seconds of a log, two
# rows of ls -l /sys or of find / and two tables of sar
_SAFE_CUT_RE = re.compile(rb'\n(?=#==\[ )|\n(' + _STAMP + rb')[^\n]*\n(?!\1)(?=' + _STAMP + rb')|\n'
                          + _SYS_ROW + rb'[^\n]*\n(?=' + _SYS_ROW + rb')|\n/[^\s:]*\n(?=/[^\s:]*\n)|\n\r?\n(?=\d\d:\d\d:\d\d )')
_AUDIT_ROW = rb'(?:node=\S+ )?type=\S+ msg=audit\('
_AUDIT_CUT_RE = re.compile(rb'\n' + _AUDIT_ROW + rb'([\d.]+:\d+\))[^\n]*\n(?=' + _AUDIT_ROW + rb'(?!\1)[\d.]+:\d+\))')
_LSOF_ROW = (rb'\S+ +\d+ [^\n]* (?:cwd|rtd|txt|mem|DEL|\d+[a-zA-Z-]{0,2}) +'
             rb'(?:REG|DIR|CHR|BLK|FIFO|IPv[46]|unix|sock|a_inode|netlink|unknown) ')
_LSOF_CUT_RE = re.compile(rb'\n(?=' + _LSOF_ROW + rb')[^\n]*\n(?=' + _LSOF_ROW + rb')')
# (what a text with such a place holds, the place)
SAFE_CUTS = (b'\n', _SAFE_CUT_RE),
# who learns the logins needs the heading of lsof and the first line of a log
SCRUB_CUTS = SAFE_CUTS + ((b' msg=audit(', _AUDIT_CUT_RE), (b' REG ', _LSOF_CUT_RE))


def _safe_cut(block, start, places):
    """A place from start on where nothing behind it needs what is in front.
    Not in a private key. 0: nowhere."""
    for word, rx in places:
        for m in rx.finditer(block, start) if block.find(word, start) >= 0 else ():
            near = max(0, m.end() - 16384)
            if block.rfind(b'-----BEGIN ', near, m.end()) <= block.rfind(b'-----END ', near, m.end()):
                return m.end()
    return 0


def text_pieces(path, size, limit, places=SAFE_CUTS):
    """The (start, end) of the pieces a text is worked on in: of about size
    bytes, and more where a listing goes on, but no more than limit."""
    total = os.path.getsize(path)
    pieces, pos = [], 0
    with open(path, 'rb') as f:
        while total - pos > size:
            near = max(pos, pos + size - 16384)
            last = min(total, pos + limit)
            f.seek(near)
            block, start, end = b'', pos + size - near, 0
            while not end and near + len(block) < last:
                more = f.read(min(max(65536, len(block)), last - near - len(block)))
                if not more:
                    break
                block += more
                end = _safe_cut(block, start, places)
                # the two lines a place needs may not be whole yet
                start = max(start, block.rfind(b'\n', 0, max(0, block.rfind(b'\n'))))
            if end:
                end += near
            elif last == total:
                break
            else:
                near = max(pos, last - (1 << 20))
                f.seek(near)
                cut = line_cut(f.read(last - near))
                if not cut:
                    f.readline()
                end = near + cut if cut else f.tell()
            pieces.append((pos, end))
            pos = end
    if pos < total or not pieces:
        pieces.append((pos, total))
    return pieces


def _iter_line_segments(read, seg_bytes):
    """Yield decompressed bytes from read(n) in line-aligned segments of
    roughly seg_bytes; a single line longer than a segment is yielded whole.
    The last block is short and needs no cut."""
    carry = []
    while True:
        block = read(seg_bytes)
        if not block:
            break
        cut = line_cut(block) if len(block) == seg_bytes else 0
        if cut:
            yield b''.join(carry) + block[:cut]
            carry = []
        carry.append(block[cut:])
    if any(carry):
        yield b''.join(carry)


# logrotate's copytruncate leaves a hole as long as the old log where the
# program goes on writing at its old position. A sparse lastlog has holes of
# many gigabytes, so the search for the text behind one ends.
_MAX_HOLE = 1024 * 1024 * 1024


def text_probe(read):
    """The bytes is_binary_head() decides on: the first _TEXT_PROBE of read(n),
    or a zero and what stands behind the hole."""
    head = read(_TEXT_PROBE)
    hole = 0
    while head and hole < _MAX_HOLE and not head.strip(b'\0'):
        hole += len(head)
        head = read(_TEXT_PROBE)
    return b'\0' + head.lstrip(b'\0') + read(_TEXT_PROBE) if hole else head


class _ZstdPipe:
    """zstd(1) behind the binary file interface the compressed path uses,
    for a Python without compression.zstd. A stream that does not decode
    raises on the read that reaches its end, like the stdlib openers.
    path may be an open file to read from."""

    def __init__(self, path, mode='rb'):
        exe = shutil.which('zstd')
        if not exe:
            raise OSError("no zstd decompressor here")
        self._reading = 'r' in mode
        if self._reading:
            given = {'stdin': path} if hasattr(path, 'read') else {}
            self._proc = subprocess.Popen([exe, '-dcq'] + ([] if given else [path]), stdout=subprocess.PIPE,
                                          stderr=subprocess.DEVNULL, **given)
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
            if os.path.isfile(path) and not compression_magic_ok(path, comp[0]):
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
# match it.
_BINARY_MAGIC = (b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4', b'\x4d\x3c\xb2\xa1',
                 b'\xa1\xb2\x3c\x4d', b'\x0a\x0d\x0d\x0a', b'\x7fELF', b'\x1f\x8b',
                 b'\xfd7zXZ\x00', b'\x28\xb5\x2f\xfd', b'BZh', b'SQLite format 3\x00',
                 b'PK\x03\x04', b'%PDF', b'\x1f\x9d', b'\xff\xfe', b'\xfe\xff')
_CONTROL_BYTES = bytes(b for b in range(32) if b not in b'\t\n\v\f\r\b\x1b') + b'\x7f'


# A crash leaves a zero block or two in a log and a serial console a zero here
# and there, a telnet session one per line; a binary format scatters its NULs
# (padded integers, string terminators, UTF-16) all over the head.
_NUL_RUN = re.compile(b'(?<![\\x00\r\n])\\x00+(?![\\x00\r\n])')
_MAX_TEXT_NUL_RUNS = 4


def is_binary_head(head):
    """True when head (the first _TEXT_PROBE bytes) is not text.

    A NUL alone does not decide it: a crash leaves runs of zero blocks in
    messages or boot.log, and that log must still be scrubbed. A head is
    binary by its magic, when it holds nothing but NULs, when its NULs come
    in more than a few runs and one in a hundred bytes (behind a hole, as in
    lastlog, in any), or when one in twenty of the bytes between them is
    another control byte or invalid UTF-8. Lines without control bytes are
    text in another encoding, and in lines of UTF-8 a control byte may stand
    between two fields. Without a line end it is a value, like the six bytes
    of a MAC address in /proc/device-tree.

    A file supportconfig wrote is text whatever it embeds: it copies every
    file under /var/lib/named into dns.txt, binary journals included, and
    one of those kept the whole dns.txt from being scrubbed. ldap.txt and
    fs-iscsi.txt open with a '#____[' banner. See drop_binary_lines."""
    if head.startswith((b'#==[', b'#____', _SCRUB_INFO_HEADER.encode())):
        return False
    if (head.startswith(_BINARY_MAGIC) or head[257:262] == b'ustar'
            or is_dump_head(head)):
        return True
    rest = head.replace(b'\x00', b'')
    if b'\x00' in head:
        runs = len(_NUL_RUN.findall(head))
        if not rest or (runs > (1 if head[:1] == b'\0' else _MAX_TEXT_NUL_RUNS)
                        and runs * 100 > len(rest)):
            return True
    control = len(rest) - len(rest.translate(None, _CONTROL_BYTES))
    broken = rest.decode('utf-8', 'replace').count('\ufffd')
    if b'\n' in head and (control * 200 < len(rest)
                          or b'\x00' not in head and min(control, broken) * 20 < len(rest)):
        return False
    return (control + broken) * 20 > len(rest)


_CONTROL_RUN = re.compile('[%s]+' % re.escape(_CONTROL_BYTES.decode('latin-1')))
_BINARY_REMOVED = '[binary data removed by supportutils-scrub]'


def drop_binary_lines(text):
    """text without the binary files supportconfig copied into it. A zone
    journal in dns.txt or a gzipped targetcli backup in fs-iscsi.txt holds
    names in a form no scrubber matches. Such a line has a run of control
    bytes in every twenty characters, and so has what follows it: the length
    byte of a 10-letter label is a newline. The zero block a crash leaves in
    a log is a single run and stays, like strings with a zero between them."""
    if '\0' not in text:
        return text
    out, done = [], 0
    m = _CONTROL_RUN.search(text)
    while m:
        start = text.rfind('\n', 0, m.start()) + 1
        end = text.find('\n', m.start())
        if end == -1:
            end = len(text)
        line = text[start:end]
        runs = sum(r != '\0' for r in _CONTROL_RUN.findall(line))
        if done and start - done < 100 and '\n# ' not in text[done:start]:
            done = end
        elif '\0' in line and runs > 2 and runs * 20 > len(_CONTROL_RUN.sub('', line)):
            out += [text[done:start], _BINARY_REMOVED]
            done = end
        m = _CONTROL_RUN.search(text, end)
    return ''.join(out) + text[done:]


# supportconfig writes an added file that file(1) does not call text, any JSON
# among them, in base64 (uuencode -m): 60 characters a line. --jobs may cut
# through such a file.
_ENCODED_FILE_RE = re.compile(r'(?m)^begin-base64 \d+ [^\n]*\n((?:[A-Za-z0-9+/]{1,60}={0,2}\n)*)(?:====$|\Z)')
_ENCODED_REST_RE = re.compile(r'((?:[A-Za-z0-9+/]{60}\n)+(?:[A-Za-z0-9+/]{1,60}={0,2}\n)?)(====(?=\n))?')


def decode_files(text):
    """text with the files it holds in base64 as they are, or without them."""
    def plain(m):
        try:
            data = base64.b64decode(m.group(1))
        except ValueError:
            return _BINARY_REMOVED
        return _BINARY_REMOVED if is_binary_head(data[:_TEXT_PROBE]) else data.decode('utf-8', 'surrogateescape')
    rest = _ENCODED_REST_RE.match(text)
    if rest and (rest.group(2) or rest.end() == len(text) > 9999):
        text = plain(rest) + text[rest.end():]
    return fastsub.gsub(_ENCODED_FILE_RE, plain, text)


# curl --trace-ascii shows the TLS records as they are, certificates and all,
# and cuts everything into rows of 64 characters. No scrubber finds a name
# that goes on in the next row.
_TLS_ROWS_RE = re.compile(
    r'(?m)^((?:<=|=>) (?:Recv|Send) SSL data, [^\n]*\n)(?:[0-9a-f]{4,}: [^\n]*\n)+')
_ROW_CUT_RE = re.compile(r'(?<=\n([0-9a-f]{4}): [^\n]{64})\n([0-9a-f]{4}): ')


def join_trace_rows(text):
    """text with the rows of a curl trace joined, without its TLS records."""
    if ' SSL data, ' not in text:
        return text
    return _ROW_CUT_RE.sub(
        lambda m: '' if int(m.group(2), 16) - int(m.group(1), 16) == 64 else m.group(),
        _TLS_ROWS_RE.sub(r'\1', text))


# Colours, window titles and cursor moves stand between the words of a recorded
# session, where no rule expects them. rsyslog writes the escape as #033, JSON
# as \u001b. In quotes of its own it is the value a program gives to a colour.
_ESC = r'(?:\x1b|#033|\\{1,8}u001[bB])'
_QUOTED = r'(["\'](?:\\{1,8}u001[bB]\[[\d;?]*[A-Za-z])+(?=["\']))|'
_CODES_RE = re.compile(
    _QUOTED + _ESC + r'\[(?:[0-?]*[@I-Za-ceg-z~]|\d* q|!p)'
    r'|\x1b(?:\][^\x07\x1b\n]*(?:\x07|\x1b\\)|[Pk_^X][^\x07\x1b\n]*\x1b\\|[()*+][0-9A-Za-z]|[78=>cDEHMNOZ])')
_MOVES_RE = re.compile(r'(?m)' + _QUOTED + r'(^)?(?:' + _ESC + r'\[[\d;]*[A-Hdf])+')


def drop_codes(text):
    """text without the codes a terminal takes for itself."""
    lines = set()
    for esc in ('\x1b', '#033[', 'u001b[', 'u001B['):
        pos = text.find(esc)
        while pos != -1:
            end = text.find('\n', pos)
            end = len(text) if end == -1 else end
            lines.add((text.rfind('\n', 0, pos) + 1, end))
            pos = text.find(esc, end)
    out, last = [], 0
    for start, end in sorted(lines):
        line = _CODES_RE.sub(lambda m: m.group(1) or '', text[start:end])
        out += text[last:start], _MOVES_RE.sub(lambda m: m.group(1) or (' ' if m.group(2) is None else ''), line)
        last = end
    return ''.join(out) + text[last:] if out else text


# The audit system writes a value that holds a blank, a zero byte or a quote
# in upper-case hex (proctitle=, sudo's cmd=, an argument of EXECVE), and a
# socket address (saddr=) always.
_AUDIT_HEX_RE = re.compile(r'=((?:[0-9A-F]{2}){4,})(?![0-9A-Za-z])')
_ENCODED_FOR_RE = re.compile(r'[^!#-~]')
# the family is little endian or, on s390x, big endian
_SADDR_RE = re.compile(r'(?:0200|0002)[0-9A-F]{4}([0-9A-F]{8})[0-9A-F]{16}'
                       r'|(?:0A00|000A)[0-9A-F]{12}([0-9A-F]{32})[0-9A-F]{8}')
# A zero byte ends each argument of a command line. It becomes the tab, which
# every scrubber takes for a blank, and a value stays on one line.
_TO_LINE = str.maketrans('\0\t\n', '\t \v')
_FROM_LINE = str.maketrans('\t\v', '\0\n')


# An argument of EXECVE without quotes is in hex, whatever it says. What it is
# may stand in the one in front of it (-p, -u): the scrubbers read it in quotes
# like the others. The zero marks what goes back into hex, a second one says
# that the quotes in it became single ones. A script (behind -c or the host of
# ssh, or with a password= behind a blank) is a command line of its own and
# read alone; the x keeps it from them.
_ARG_HEX_RE = re.compile(r' a([1-9]\d*(?:\[\d+\])?=)((?:[0-9A-F]{2})+)(?!\S)')
_ARG_MARKED_RE = re.compile(r' a0(0?)([1-9]\d*(?:\[\d+\])?=)"([^"\n]*)"')
_ARG_SCRIPT_RE = re.compile(r' a0([1-9]\d*(?:\[\d+\])?=)(?!")x?')
_SCRIPT_LEAD_RE = re.compile(
    r' a\d+="(?:-[A-Za-z]*c|--command)"\Z'
    # its options, those with a value first
    r'| a0="(?:[^"\s]*/)?ssh"(?: a\d+="-\w{0,4}[BbcDEeFIiJLlmOoPpQRSWw]" a\d+=(?:"[^"\n-][^"\n]*"|[0-9A-F]+)| a\d+="-[^"\n]*")*'
    r' a\d+="[^"\n-][^"\n]*"\Z')
_SCRIPT_RE = re.compile(r'(?i)\A--command=|\s(?=[\w.-]{1,60}=)[\w.-]*?(?:' + _SECRET_NAMES + '|' + _LOOSE_NAMES + r')\w*=')


def _lines_with(text, word):
    found, at = [], text.find(word)
    while at != -1:
        found.append(at)
        at = text.find(word, at + len(word))
    return fastsub.line_spans(text, found)


def _audit_hex(text):
    """The hex values in the audit records of text."""
    for m in fastsub.iter_spans(_AUDIT_HEX_RE, text, _lines_with(text, 'audit')):
        # a0= to a3= of a system call are numbers
        before = text[max(0, m.start() - 150):m.start()].rpartition('\n')[2]
        if before[-3:-1] != ' a' or ' syscall=' not in before:
            yield m


def _args_plain(text, zero=''):
    """text with the hex arguments of its EXECVE records in quotes."""
    def plain(m):
        said = bytes.fromhex(m.group(2)).decode('utf-8', 'surrogateescape')
        if _SCRIPT_LEAD_RE.search(text, max(0, m.start() - 400), m.start()) or _SCRIPT_RE.search(said):
            return ' a' + zero + m.group(1) + zero.replace('0', 'x') + m.group(2)
        if '\v' in said or '"' in said and "'" in said:
            return m.group()
        return ' a' + zero * (1 + ('"' in said)) + m.group(1) + '"' + said.replace('"', "'").replace('\n', '\v') + '"'
    return fastsub.sub_spans(_ARG_HEX_RE, plain, text, [
        span for span in _lines_with(text, ' argc=') if text.find('audit', *span) != -1])


def _args_coded(text):
    """The arguments _args_plain(text, '0') put in quotes, in hex again."""
    def code(m):
        said = m.group(3).replace("'", '"') if m.group(1) else m.group(3)
        return ' a' + m.group(2) + said.replace('\v', '\n').encode('utf-8', 'surrogateescape').hex().upper()
    return fastsub.sub_spans(_ARG_MARKED_RE, code, text, _lines_with(text, ' argc='))


def _audit_says(code):
    """What a hex value of an audit record says; None for a plain number."""
    m = _SADDR_RE.match(code)
    if m:
        raw = bytes.fromhex(m.group(1) or m.group(2))
        return socket.inet_ntop(socket.AF_INET if m.group(1) else socket.AF_INET6, raw)
    said = bytes.fromhex(code).decode('utf-8', 'surrogateescape')
    return said.translate(_TO_LINE) if _ENCODED_FOR_RE.search(said) else None


def _audit_code(code, said):
    """The hex value that says said, in the form of code."""
    m = _SADDR_RE.match(code)
    if not m:
        return said.translate(_FROM_LINE).encode('utf-8', 'surrogateescape').hex().upper()
    group = m.lastindex
    try:
        raw = socket.inet_pton(socket.AF_INET if group == 1 else socket.AF_INET6, said)
    except OSError:                     # a keyword took part of the address
        raw = bytes(4 if group == 1 else 16)
    return code[:m.start(group)] + raw.hex().upper() + code[m.end(group):]


def audit_plain(text):
    """text with the hex values of its audit records spelled out."""
    def plain(m):
        said = _audit_says(m.group(1))
        # a login with a blank or an umlaut, in the quotes of the others
        if said and text.endswith('acct', 0, m.start()) and said.isprintable() and '"' not in said \
                and not all(map(UsernameScrubber._is_excluded, said.split())):
            return '"' + said + '"'
        return said or m.group(1)
    text = _args_plain(text)
    return fastsub._edited(text, [(*m.span(1), plain(m)) for m in _audit_hex(text)])


def plain_text(text):
    """text as the names in it are read: nothing encoded, cut up or coloured."""
    return audit_plain(join_trace_rows(drop_codes(decode_files(text))))


# udev makes the tag of a disk from its path, which stands on the line before
_PATH_TAG_RE = re.compile(r'(?<=ID_PATH_TAG=)[^\n=]*\bip-.*')


def _retag(text):
    """text with the tags of iSCSI disks made anew of the scrubbed paths."""
    def tag(m):
        end = max(text.rfind('\n', 0, m.start()), 0)
        path = text[text.rfind('\n', 0, end) + 1:end].partition('ID_PATH=')[2]
        return re.sub('[^0-9A-Za-z-]+', '_', path).strip('_')
    return fastsub.gsub(_PATH_TAG_RE, tag, text)


def looks_binary(path):
    """True when a file's head is not text (is_binary_head)."""
    try:
        with open(path, 'rb') as f:
            return is_binary_head(text_probe(f.read))
    except OSError:
        return False


def _is_sa_data(path, base_name):
    """sysstat's binary data, not a text log someone named sa01."""
    if not BINARY_SA_PATTERN.match(base_name):
        return False
    try:
        with open(path, 'rb') as f:
            return bool(compressed_opener(base_name)) or b'\0' in f.read(_TEXT_PROBE)
    except OSError:
        return True


# A kernel dump or an application core. The head says what it is: the
# flattened makedumpfile format, the compressed kdump format, or an ELF core
# (a /proc/vmcore copy or an application core), whose e_type is 4 in the
# byte order its e_ident declares.
_DUMP_HEAD_BYTES = 20
_ELF_ET_CORE = 4
# A dump also by its name: only the first part of a split one has the header,
# and a core that systemd-coredump stored as lz4 cannot be read here.
_DUMP_NAME_RE = re.compile(
    r'vmcore(?:$|[.-])|core(?:$|\.\d+$|\..+\.[0-9a-f]{32}\.\d+\.\d+(?:\.\w+)?$)')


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


_ARCHIVE_NAME_SUFFIXES = _TAR_SUFFIXES + _ZST_TAR_SUFFIXES + ('.tar',)


def is_archive_name(base_name):
    """True when a name declares a tar archive (compressed or plain)."""
    return base_name.lower().endswith(_ARCHIVE_NAME_SUFFIXES)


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
        stop_if_disk_full(e)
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


def written(path):
    """The name process_file left path under: a file written plain lost its extension."""
    return path if os.path.lexists(path) else strip_compression_ext(path)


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

def own_path_of(path):
    """What path was called before this tool named it: chap-secrets_1_scrubbed.gz is chap-secrets."""
    path = re.sub(r'\.scrubplain\Z', '', path)
    comp = single_file_compression(os.path.basename(path))
    return re.sub(r'(?:_\d+)?_scrubbed', '', path[:-len(comp[0])] if comp else path)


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
    'sid':         lambda cfg: getattr(cfg, 'obfuscate_sap_sid', False),
}


class ScrubError(Exception):
    """A scrubber failed on a file: that file must not be written as scrubbed."""


class FileProcessor:
    _header = _SCRUB_INFO_HEADER
    _whole = 8      # segments of a plain file that are read in one piece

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
        self.hits = set()       # the scrubbers that changed the last file
        self.input_path = ''    # what the file was called, when a copy of it is scrubbed

        for s in self.scrubbers:
            if isinstance(s, KeywordScrubber) and not s.is_loaded():
                s.load_keywords()

    def __getitem__(self, name):
        return self._by_name.get(name)

    def tell_path(self, path):
        """The rows of some files hold a password that only the name of the file gives away."""
        password = self['password']
        if password:
            password.path = own_path_of(path)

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
        # left as it was and may still hold unscrubbed data. Raises nothing
        # but a full disk.
        # Deliberate leaves (binary files, FIFOs and other non-regular
        # files, sa/obj removal, nothing matched) return True.
        # Tree-walking callers ignore the result and rely on the logged
        # warnings; file mode uses it to refuse shipping a bad lone output.
        self.hits = set()
        self.tell_path(self.input_path or file_path)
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

        if _is_sa_data(file_path, base_name) or BINARY_OBJ_PATTERN.match(base_name):
            return self._remove_binary(file_path, base_name, logger, dry_run)

        if single_file_compression(base_name) is None and looks_binary(file_path):
            return self._remove_binary(file_path, base_name, logger, dry_run)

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
            stop_if_disk_full(e)
            return False

    def _process_plain(self, file_path, base_name, logger, dry_run):
        # in one piece while memory allows it: a listing cut in two loses its heading
        if os.path.getsize(file_path) > self._whole * _SEG_BYTES:
            outcome = self._scrub_compressed_stream(file_path, base_name, '', open, logger, dry_run, logger.error)
            if outcome == 'damaged':
                logger.error(f"{base_name}: could not be read to its end - left as it "
                             f"is, its content is NOT scrubbed")
            return outcome == 'done'

        # Bytes that are not UTF-8 and CR/CRLF line ends go back as they came.
        with open(file_path, mode="r", encoding="utf-8", errors="surrogateescape",
                  newline="") as file:
            original_text = file.read()

        scrubbed_text = self._scrub_content(original_text, base_name, logger)

        if scrubbed_text != original_text and not dry_run:
            # in place, this may be the only copy: replaced when it is complete
            tmp = os.path.join(os.path.dirname(file_path), f".{os.getpid()}.scrubtmp")
            try:
                with open(tmp, mode="w", encoding="utf-8", errors="surrogateescape",
                          newline="") as out_f:
                    out_f.write(self._header + scrubbed_text)
                shutil.copymode(file_path, tmp)
                os.replace(tmp, file_path)
            finally:
                self._remove_quietly(tmp)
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
                return self._remove_binary(file_path, base_name, logger, dry_run)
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
        """Scrub a healthy compressed stream, segment by segment, or with ''
        for ext and open for opener a plain file. Returns
        'done', 'damaged' when the stream ends before its end-of-stream
        marker — the caller then redoes the file from what salvage recovers —
        or 'failed' when a scrubbed rewrite was needed but could not be
        written (the original is left in place, unscrubbed).

        MemoryError is never swallowed here: running out of memory must not
        be mistaken for a damaged stream, or a healthy file would be
        rewritten from a partial salvage."""
        stripped = base_name[:len(base_name) - len(ext)]
        try:
            with opener(file_path, 'rb') as f:
                first_seg = f.read(_SEG_BYTES)
                more = f.read(1)
                head = text_probe(io.BytesIO(first_seg).read)
                if more and not head.strip(b'\0'):
                    head = text_probe(f.read)
        except MemoryError:
            raise
        except Exception:
            return 'damaged'

        if is_binary_head(head):
            ok = self._remove_binary(file_path, base_name, logger, dry_run, first_seg)
            return 'done' if ok else 'failed'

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
                            c, t = ip.discover(audit_plain(text))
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
        to_plain = (ext and writes_plain(self.decompress, base_name)
                    and not os.path.exists(plain_path))
        tmp = os.path.join(os.path.dirname(file_path), f".{os.getpid()}.scrubtmp")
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
                        header = self._header.encode('utf-8')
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
                        dst.write(self._header.encode('utf-8'))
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
            if ext and not compression_magic_ok(tmp, ext):
                raise ValueError(f"result is not a {ext[1:]} stream")
            shutil.copymode(file_path, tmp)
            os.replace(tmp, file_path)
            return 'done'
        except (MemoryError, ScrubError):
            self._remove_quietly(tmp)
            raise
        except Exception as e:
            self._remove_quietly(tmp)
            logger.error(f"{base_name}: left unchanged, could not write "
                         f"{f'a valid {ext[1:]} stream' if ext else 'it'}: {e}")
            stop_if_disk_full(e)
            return 'failed'

    @staticmethod
    def _remove_binary(file_path, base_name, logger, dry_run, payload=b''):
        """A journal, wtmp, a packet capture, a database, a memory dump:
        rewritten as text it is destroyed, and as it is it holds the names and
        addresses the scrub removes. False when the file could not be
        removed."""
        if dry_run:
            return True
        dump = is_dump_head(payload) or is_memory_dump(file_path) or _DUMP_NAME_RE.match(base_name)
        print(f"        {base_name} [{'memory dump' if dump else 'binary'}] (removed)")
        try:
            os.remove(file_path)
        except OSError as e:
            print(f"[!] Failed to remove binary file {file_path}: {e} ")
            return False
        return True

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
        if is_binary_head(text_probe(io.BytesIO(data).read)):
            return self._remove_binary(file_path, base_name, logger, dry_run, data)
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
            header = self._header if scrubbed_text != original_text else ""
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
                                         (self._header if changed else '')
                                         + scrubbed_text, logger, base_name)
        return True

    def _scrub_content(self, text, basename, logger):
        try:
            text = join_trace_rows(drop_codes(drop_binary_lines(decode_files(text))))
            args = _args_plain(text, '0')
            done = self._run_chain(args, basename, logger)
            if args is text:
                return _retag(self._scrub_audit_hex(done, basename, logger))
            # the scripts first: what is in quotes has been read
            done = fastsub.sub_spans(_ARG_SCRIPT_RE, r' a\1', done, _lines_with(done, ' argc='))
            return _retag(_args_coded(self._scrub_audit_hex(done, basename, logger)))
        finally:
            # the lowercase copy the passes shared: tens of MB for a segment
            fastsub.forget()

    def _scrub_audit_hex(self, text, basename, logger):
        """The chain over what the audit records say in hex, all distinct
        values at once; only a value it changes is written anew."""
        found = [(*m.span(1), m.group(1)) for m in _audit_hex(text)]
        said = {}
        for _, _, code in found:
            if code not in said:
                said[code] = _audit_says(code)
        said = {code: line for code, line in said.items() if line}
        if not said:
            return text
        old = list(said.values())
        new = self._run_chain('\n'.join(old), basename, logger).split('\n')
        if len(new) != len(old):        # a key block taken as a whole
            new = [self._run_chain(line, basename, logger) for line in old]
        swap = {code: _audit_code(code, b) for code, a, b in zip(said, old, new) if a != b}
        return fastsub._edited(text, [(start, end, swap[code]) for start, end, code in found if code in swap])

    def _run_chain(self, text, basename, logger):
        if self.learn_only:         # takes less time than to look for repeats
            return self._run_scrubbers(text, basename, logger)
        terms = [term for s in self.scrubbers for term in s.mapping]
        for numbers in (True, False):
            listing = listings.shorten(text, terms, numbers)
            if listing:
                done = listing.restore(self._run_scrubbers(listing.text, basename, logger),
                                       lambda rows: self._run_scrubbers(rows, basename, logger))
                if done is not None:
                    return done
        return self._run_scrubbers(text, basename, logger)

    def _run_scrubbers(self, text, basename, logger):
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
                before = text
                try:
                    text = scrubber.scrub(text)
                except MemoryError:
                    raise
                except Exception as e:
                    raise ScrubError(f"{scrubber.name} scrub failed for {basename}: {e}") from e
                if text != before:
                    self.hits.add(scrubber.name)
            return text

        nbytes = len(text)
        file_total = 0.0
        for scrubber in self.scrubbers:
            gate = _CONFIG_GATES.get(scrubber.name)
            if gate and not gate(self.config):
                continue
            if scrubber.skip_files and basename in scrubber.skip_files:
                continue
            before = text
            t0 = time.perf_counter()
            try:
                text = scrubber.scrub(text)
            except MemoryError:
                raise
            except Exception as e:
                raise ScrubError(f"{scrubber.name} scrub failed for {basename}: {e}") from e
            dt = time.perf_counter() - t0
            if text != before:
                self.hits.add(scrubber.name)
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


class SecretProcessor(FileProcessor):
    """Replaces the secrets a run knows by now in what it has scrubbed, where no name
    stands in front of them. secrets: {value: (the scrubber that knows it, its pseudonym)}"""

    _whole = 1      # it needs no heading

    def __init__(self, config, secrets):
        super().__init__(config, ())
        self._secrets = secrets
        self._any_case = {fastsub.key(value): secrets[value] for value in sorted(secrets) if any_case(value)}
        self._list = fastsub.WordList([fastsub.key(value) for value in secrets], fastsub.ALNUM)

    def process_file(self, file_path, logger, verbose_flag=False, dry_run=False):
        comp = single_file_compression(os.path.basename(file_path))
        opener = comp[1] if comp and compression_magic_ok(file_path, comp[0]) else open
        header = FileProcessor._header.encode()
        try:
            with opener(file_path, 'rb') as f:
                self._header = '' if f.read(len(header)) == header else FileProcessor._header
        except Exception as e:
            logger.error(f"Error processing file {file_path}: {e}")
            return False
        return super().process_file(file_path, logger, verbose_flag, dry_run)

    def _scrub_content(self, text, basename, logger):
        try:
            return self._scrub_audit_hex(self._run_chain(text, basename, logger), basename, logger)
        finally:
            fastsub.forget()

    def _run_chain(self, text, basename, logger):
        def swap(word, found):
            known = self._secrets.get(found) or self._any_case.get(word)
            if not known:       # in another case it is another value
                return found
            name, fake = known
            self.hits.add(name)
            return fake
        return self._list.sub(swap, text)
