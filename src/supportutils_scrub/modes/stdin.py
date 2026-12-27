import io
import os
import re
import select
import signal
import sys
import json
import time
from datetime import datetime
from types import SimpleNamespace

from supportutils_scrub.cli import _on_signals
from supportutils_scrub.main import SCRIPT_VERSION, EXIT_ERROR, EXIT_WARNING
from supportutils_scrub.learn import Names
from supportutils_scrub.processor import FileProcessor, ScrubError, is_binary_head, plain_text, text_probe
from supportutils_scrub.pipeline import (
    warn_private_ip, init_scrubbers, build_chain, chain_mappings, chain_seed,
    learn_mappings, dataset_paths, secret_processor,
)
from supportutils_scrub.audit import (
    save_mappings, print_enc_note, audit_record, write_audit_log, own_path,
)


_STREAM_BOOTSTRAP      = 500
_STREAM_BOOTSTRAP_SECS = 3.0
_KEY_LINES             = 200        # of a private key
_KEY_SECS              = 1.0        # between two of them
_PIECE                 = 1 << 20
_LEARNED               = ('hostname', 'domain', 'user', 'serial', 'sid')
_KEY_END_RE            = re.compile(rb'-----END [^\n-]*-----')


def _open_key(buf):
    """Where the line starts that opens a key block without its end, or -1."""
    begin = buf.rfind(b'-----BEGIN ')
    if begin < 0 or _KEY_END_RE.search(buf, begin) or buf.count(b'\n', begin) >= _KEY_LINES:
        return -1
    start = buf.rfind(b'\n', 0, begin) + 1
    return begin if b'-----END ' in buf[start:begin] else start


def _pieces(fd):
    """The lines of a stream as they come, in pieces: first what fills the
    window, then what each read brings. A key block stays in one piece."""
    # os.read on the fd, never sys.stdin: a buffered readline would pull the
    # whole burst into Python's buffer and select() on the fd would then see
    # nothing left to read
    buf, lines, secs, wait = b'', _STREAM_BOOTSTRAP, _STREAM_BOOTSTRAP_SECS, _STREAM_BOOTSTRAP_SECS
    while True:
        chunk = os.read(fd, 65536)
        until = time.time() + secs
        while chunk:
            buf += chunk
            key = _open_key(buf)
            if time.time() >= until or buf.count(b'\n') >= lines or len(buf) > _PIECE:
                if key < 0:
                    break
                if key:                 # what stands before a key does not wait for its end
                    yield buf[:key]
                    buf, lines, key = buf[key:], 0, 0
            left = max(0, until - time.time())
            if not select.select([fd], [], [], _KEY_SECS if key >= 0 else min(left, wait))[0]:
                break
            chunk = os.read(fd, 65536)
        if not chunk:
            yield buf
            return
        cut = buf.rfind(b'\n') + 1
        end = _KEY_END_RE.search(buf, cut)      # of a key; its newline is still to come
        if end and b'-----BEGIN ' not in buf[cut:end.start()]:
            cut = end.end()
        start = time.time()
        yield buf[:cut]
        # what came while a piece was worked on is the next one
        buf, lines, secs, wait = buf[cut:], float('inf'), time.time() - start, .02


def _decode(data):
    return data.decode('utf-8', 'surrogateescape')


def _checked(data):
    """data, unless it is the UTF-16 text or the binary file that is refused
    when it is given by name: it would pass as it is."""
    head = text_probe(io.BytesIO(data).read)
    if is_binary_head(head):
        raise ScrubError('binary content, not text')
    return data


def _emit(text):
    out = sys.stdout.buffer
    data = memoryview(text.encode('utf-8', 'surrogateescape'))
    while data:         # with PYTHONUNBUFFERED=1 one write may take only a part
        data = data[out.write(data):]
    out.flush()


def _drop_stdout():
    # the reader went away (| head): send what is still buffered nowhere,
    # so interpreter shutdown does not fail flushing into the closed pipe
    try:
        fd = os.open(os.devnull, os.O_WRONLY)
        os.dup2(fd, sys.stdout.fileno())
    except (OSError, ValueError, AttributeError):
        pass


def _prepare(args, config, text, mappings, keyword_scrubber, found=None, processor=None):
    """The processor for the names of text or found: the one there is, unless
    they say a name it does not know."""
    kinds = (*_LEARNED, 'cloud_token')
    size = [len(mappings.get(k) or ()) for k in kinds]
    learn_mappings([], args, mappings, config, found or Names([('stdin', plain_text(text))], loose=True))
    if processor and size == [len(mappings.get(k) or ()) for k in kinds]:
        return processor
    re.purge()                          # the patterns of the names known before
    seed = chain_seed(mappings, *(mappings[k] for k in _LEARNED), keyword_scrubber)
    return FileProcessor(config, build_chain(seed, config))


def _live(fd, args, config, mappings, keyword_scrubber):
    """The pieces of a stream, each with its processor: a name is learned
    from the piece that says it first, before that piece is scrubbed."""
    heard, processor, known = set(), None, Names(loose=True)
    for piece in _pieces(fd):
        text = _decode(piece if processor else _checked(piece))
        found = Names([('stdin', plain_text(text))], loose=True)
        said = {(kind, name) for kind, names in vars(found).items()
                if kind not in ('loose', 'addresses', 'macs', 'stamped', 'alike') for name in names}
        known.add(found)
        known.users, known.samba = (list(dict.fromkeys(names)) for names in (known.users, known.samba))
        if processor:                           # their other spellings are replaced as well
            processor['ip'].see()
            processor['ipv6'].see()
            processor['mac'].see(found.macs)
        if processor is None or not said <= heard:
            if processor:
                mappings.update(chain_mappings(processor.scrubbers, mappings))
            processor = _prepare(args, config, text, mappings, keyword_scrubber, known, processor)
            # --hostname and the like are known now, and warned about
            args = SimpleNamespace(**dict(vars(args), hostname=None, domain=None, username=None))
            heard |= said
        yield text, processor


def run_stdin_mode(args, logger):
    verbose_flag = args.verbose
    err = sys.stderr

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    config = args._preloaded_config
    dataset_dir = config.dataset_dir
    dataset_path, audit_path, _ = dataset_paths(dataset_dir, timestamp)
    warn_private_ip(config, file=err)
    unchecked = getattr(args, 'verify', False) or getattr(args, 'report', False)
    if unchecked:
        print("[!] --verify and --report need a file or a folder: save the output and check it "
              "with --verify-output", file=err)

    mappings, keyword_scrubber, _ip, _mac, _ipv6 = init_scrubbers(args, config, logger)

    if args.mappings:
        print(f"[✓] Dataset mapping loaded from: {args.mappings} ", file=err)
    if keyword_scrubber is None and (args.keywords or args.keyword_file):
        print("[!] Keyword obfuscation disabled (no keywords loaded)", file=err)

    # Fakes already written to stdout can only be reversed with the mapping,
    # so it is saved however the input ends: EOF, Ctrl-C or a closed pipe.
    file_processor = None
    interrupted = False
    failed = False
    try:
        if getattr(args, 'stream', False):
            print(f"[i] Stream mode: collecting bootstrap (up to {_STREAM_BOOTSTRAP} lines "
                  f"or {_STREAM_BOOTSTRAP_SECS:.0f}s)...", file=err)
            last = ''       # a value may stand on the line behind its name
            for text, file_processor in _live(sys.stdin.fileno(), args, config, mappings, keyword_scrubber):
                seen = file_processor.process_text(last, logger, False)
                out = file_processor.process_text(last + text, logger, False)
                _emit(out[len(seen):] if out.startswith(seen) else file_processor.process_text(text, logger, False))
                last = text[text.rfind('\n', 0, -1) + 1:] if text.endswith('\n') else ''

        else:
            text = _decode(_checked(sys.stdin.buffer.read()))
            file_processor = _prepare(args, config, text, mappings, keyword_scrubber)
            text = file_processor.process_text(text, logger, verbose_flag)
            again = secret_processor(file_processor.scrubbers, config)
            _emit(again.process_text(text, logger, verbose_flag) if again else text)
    except KeyboardInterrupt:
        interrupted = True
    except BrokenPipeError:
        _drop_stdout()
    except (ScrubError, MemoryError) as e:
        # nothing more is written: the rest of the input would go out unscrubbed
        print(f"[!] Scrub failed, output stopped: {e}", file=sys.stderr)
        failed = True
    finally:
        if file_processor is not None:
            held = _on_signals(signal.SIG_IGN)          # a second Ctrl-C would take the mapping
            _finish(args, file_processor, mappings, keyword_scrubber,
                    dataset_path, audit_path, verbose_flag)
            for sig, handler in held.items():
                signal.signal(sig, handler)
    if interrupted:
        sys.exit(130)
    if failed:
        sys.exit(EXIT_ERROR)
    if unchecked:
        sys.exit(EXIT_WARNING)


def _finish(args, file_processor, mappings, keyword_scrubber,
            dataset_path, audit_path, verbose_flag):
    err = sys.stderr
    dataset_dict = chain_mappings(file_processor.scrubbers, mappings)

    try:
        saved_mapping_path = save_mappings(args, dataset_path, dataset_dict)
        audit_path = own_path(audit_path)
    except Exception as e:
        print(f"[!] Mapping file not saved: {e}", file=err)
        sys.exit(EXIT_ERROR)

    if verbose_flag:
        print("\n--- Obfuscated Mapping Preview ---", file=err)
        print(json.dumps(dataset_dict, indent=4), file=err)

    counts = {s.name: len(s.mapping) for s in file_processor.scrubbers}
    subnet_count = len(dataset_dict.get('subnet', {}))
    ipv6_subnet_count = len(dataset_dict.get('ipv6_subnet', {}))
    total_obfuscations = sum(counts.values()) + subnet_count + ipv6_subnet_count

    print("\n------------------------------------------------------------", file=err)
    print(" Obfuscation Summary", file=err)
    print("------------------------------------------------------------", file=err)
    print(f"| Usernames obfuscated      : {counts.get('user', 0)}", file=err)
    print(f"| IP addresses obfuscated   : {counts.get('ip', 0)}", file=err)
    print(f"| IPv4 subnets obfuscated   : {subnet_count}", file=err)
    print(f"| MAC addresses obfuscated  : {counts.get('mac', 0)}", file=err)
    print(f"| Domains obfuscated        : {counts.get('domain', 0)}", file=err)
    print(f"| Hostnames obfuscated      : {counts.get('hostname', 0)}", file=err)
    print(f"| IPv6 addresses obfuscated : {counts.get('ipv6', 0)}", file=err)
    print(f"| IPv6 subnets obfuscated   : {ipv6_subnet_count}", file=err)
    if keyword_scrubber:
        print(f"| Keywords obfuscated       : {counts.get('keyword', 0)}", file=err)
    if file_processor['email']:
        print(f"| Emails obfuscated         : {counts.get('email', 0)}", file=err)
    if file_processor['password']:
        print(f"| Passwords obfuscated      : {counts.get('password', 0)}", file=err)
    if file_processor['cloud_token']:
        print(f"| Cloud tokens obfuscated   : {counts.get('cloud_token', 0)}", file=err)
    print(f"| Total obfuscation entries : {total_obfuscations}", file=err)
    if saved_mapping_path:
        print(f"| Mapping file              : {saved_mapping_path}", file=err)
        if getattr(args, '_enc_passphrase', None):
            print_enc_note(saved_mapping_path, file=err)
    if args.keyword_file and keyword_scrubber:
        print(f"| Keyword file              : {args.keyword_file}", file=err)
    print(f"| Audit log                 : {audit_path}", file=err)
    print("------------------------------------------------------------\n", file=err)

    record = audit_record('stdin',
        inputs  = [{'path': 'stdin', 'sha256': 'n/a'}],
        outputs = [{'path': 'stdout', 'sha256': 'n/a'}],
        mapping_path = saved_mapping_path, args = args, version = SCRIPT_VERSION)
    write_audit_log(audit_path, record)
