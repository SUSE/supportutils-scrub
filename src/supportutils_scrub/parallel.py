# parallel.py — process-parallel search for names and scrubbing.
#
# Why processes and not threads: the scrub phase is CPU-bound regex and Python's
# `re` holds the GIL, so threads give no speedup. Why this particular shape: the
# scrubbers are a *chained* pipeline that allocates fake values lazily, so naive
# per-file parallelism would assign the same real value different fakes in
# different workers. The safe decomposition is:
#
#   1. Pre-pass builds the IPv4 maps. Subnet allocation needs global
#      coordination, so workers only *discover* candidate subnets/IPs
#      (IPScrubber.discover, read-only) and the parent replays the allocation
#      (IPScrubber.replay) in file order — same maps as a serial learn pass.
#   2. Frozen dict scrubbers (hostname/domain/username/serial/keyword) are pure
#      read-only and safe as-is.
#   3. The late lazy scrubbers (auth/email/password/cloud_token/ldap) run in workers
#      with deterministic=True so each worker independently produces the same
#      fake for the same input. Merging the per-worker dicts is then a union.
#
# Files larger than _CHUNK_THRESHOLD are split where nothing behind the cut
# needs what is in front of it (processor.text_pieces) and their chunks scrubbed by multiple workers, so one huge messages.txt no longer pins
# a single core. This is safe because by that point every mapping is either
# frozen or allocated deterministically.
#
# Workers get the frozen mappings through a mode-0600 pickle file loaded once
# per worker process (ProcessPoolExecutor has no initializer on Python 3.6),
# instead of pickling the multi-MB dict into every task.
#
# Without --jobs a run takes what the machine can spare (pipeline.spare_jobs);
# a small one is serial and does not use this module.

import concurrent.futures
import contextlib
import logging
import os
import sys
import time
import pickle
import itertools
import multiprocessing
import shutil
import signal
import tempfile
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures.process import BrokenProcessPool

from supportutils_scrub.extractor import remove_unfinished, temporary_path, unfinished
from supportutils_scrub.ip_scrubber import IPScrubber
from supportutils_scrub.learn import Names
from supportutils_scrub import pipeline
from supportutils_scrub.pipeline import _text_segments, build_chain, merge_state
import subprocess
from supportutils_scrub.processor import (
    FileProcessor, BINARY_SA_PATTERN, BINARY_OBJ_PATTERN, _SCRUB_INFO_HEADER,
    compressed_opener, compression_magic_ok,
    looks_binary, is_binary_head, text_probe, _gzip_header_names, written, COMPRESS_LEVEL, open_compressed_out, writes_plain,
    text_pieces, single_file_compression, stop_if_disk_full, SCRUB_CUTS,
)
from supportutils_scrub.supportutils_scrub_logger import SupportutilsScrubLogger
from supportutils_scrub.translator import open_private

_BATCHES_PER_WORKER = 8   # small-file tasks per worker
_CHUNK_THRESHOLD = 4 * 1024 * 1024
_CHUNK_MIN = 2 * 1024 * 1024
_CHUNK_MAX = 64 * 1024 * 1024      # a worker takes about eight times its piece of memory
# A compressed single-file log above this many bytes ON DISK is staged to a
# plain temporary file and scrubbed across the pool like any big file. Below
# it the in-worker streaming path (one task) is cheaper than the staging.
_COMPRESSED_CHUNK_THRESHOLD = 4 * 1024 * 1024
_STAGE_SUFFIX = '.scrubplain'
_STAGE_BLOCK = 8 * 1024 * 1024
_STAGE_MIN_FREE = 1 << 30          # stop staging below 1 GB free; fall back


def _build_chain(frozen, config, deterministic, include_ldap):
    return build_chain(frozen, config, deterministic=deterministic,
                       include_ldap=include_ldap)


# --- IPv4 discovery pre-pass (workers) -------------------------------------

_RUN = {}           # the config of the run and an IPScrubber, which the workers have as forks


class _IPDiscoverCollector:
    """Duck-typed 'ip' scrubber for FileProcessor(learn_only=True): records
    IPScrubber.discover() output per file instead of allocating, so the sar/
    binary file handling and config gates stay identical to a real learn."""
    name = 'ip'
    skip_files = frozenset()

    def __init__(self, config):
        # to make its tables of what the run knows takes longer than to read a piece of a text
        self._ip = IPScrubber(config, mappings={}) if config else _RUN['ip']
        self.current = None
        self.results = {}

    def learn(self, text):
        # Accumulate, not assign: large compressed files are streamed and
        # learn() fires once per segment of the same file.
        cidrs, tokens = self._ip.discover(text)
        prev = self.results.get(self.current)
        if prev is None:
            self.results[self.current] = (cidrs, tokens)
        else:
            prev[0].extend(cidrs)
            prev[1].extend(tokens)

    def scrub(self, text):
        return text

    @property
    def mapping(self):
        return {}


def _discover_batch(payload):
    batch, config, verbose = payload
    logger = SupportutilsScrubLogger(log_level="verbose" if verbose else "normal")
    collector = _IPDiscoverCollector(config)
    fp = FileProcessor(config or _RUN['config'], [collector], learn_only=True)
    for path in batch:
        collector.current = path
        try:
            fp.process_file(path, logger, verbose, dry_run=True)
        except Exception as e:
            logger.error(f"discover pre-pass failed for {path}: {e}")
    return collector.results


def _discover_chunk(payload):
    """Discovery for one line-aligned byte range of a large file. discover()
    is stateless, so per-chunk results concatenated in order are equivalent
    to whole-file discovery (replay dedups repeats via its cache)."""
    path, start, end, config = payload
    collector = _IPDiscoverCollector(config)
    with open(path, 'rb') as f:
        f.seek(start)
        data = f.read(end - start)
    FileProcessor(config or _RUN['config'], [collector], learn_only=True)._scrub_content(
        data.decode('utf-8', errors='surrogateescape'), os.path.basename(path), None)
    return collector.results.get(None, ([], []))


# --- worker-side context ----------------------------------------------------

# ctx_path -> (FileProcessor, base_keys, logger, verbose); each worker process
# builds its chain once from the pickle file and reuses it for every task.
_CTX = {}


def _get_ctx(ctx_path):
    ctx = _CTX.get(ctx_path)
    if ctx is None:
        with open(ctx_path, 'rb') as f:
            frozen, config, include_ldap, verbose, decompress = pickle.load(f)
        from supportutils_scrub import det as _det
        _det.set_key(frozen.get(_det.KEY_FIELD))
        logger = SupportutilsScrubLogger(log_level="verbose" if verbose else "normal")
        scrubbers = _build_chain(frozen, config, deterministic=True,
                                 include_ldap=include_ldap)
        fp = FileProcessor(config, scrubbers, decompress=decompress)
        base_keys = {s.name: frozenset(s.mapping) for s in fp.scrubbers}
        ctx = (fp, base_keys, logger, verbose)
        _CTX[ctx_path] = ctx
    return ctx


def _map_diffs(fp, base_keys):
    """Mappings added in this worker since the chain was built from frozen."""
    diffs = {}
    for s in fp.scrubbers:
        base = base_keys[s.name]
        cur = s.mapping
        if len(cur) != len(base):
            diffs[s.name] = {k: v for k, v in cur.items() if k not in base}
    ipv6_s = fp['ipv6']
    extra = {'ipv6_subnet': dict(ipv6_s.subnet_map) if ipv6_s else {}}
    return diffs, extra


def _scrub_batch(payload):
    """Worker entrypoint: scrub a batch of files in place, return maps + hits."""
    ctx_path, batch = payload
    fp, base_keys, logger, verbose = _get_ctx(ctx_path)

    hits = {}
    times = []
    failed = []
    # What process_file prints names a removed file. Standard output is the
    # parent's, which prints nothing but the output folder there with --quiet.
    saved_stdout = sys.stdout
    sys.stdout = sys.stderr
    try:
        for path in batch:
            t0 = time.perf_counter()
            if not fp.process_file(path, logger, verbose):
                failed.append(path)
            times.append((os.path.basename(path), time.perf_counter() - t0))
            if fp.hits:
                hits[path] = fp.hits
    finally:
        sys.stdout = saved_stdout

    diffs, extra = _map_diffs(fp, base_keys)
    return diffs, hits, extra, times, failed


def _scrub_chunk(payload):
    """Worker entrypoint: scrub one line-aligned byte range of a large file
    into a part file. The parent reassembles the parts in order."""
    ctx_path, path, idx, start, end = payload
    fp, base_keys, logger, verbose = _get_ctx(ctx_path)

    t0 = time.perf_counter()
    with open(path, 'rb') as f:
        f.seek(start)
        data = f.read(end - start)
    # surrogateescape: bytes that are not UTF-8 go back out as they came in
    text = data.decode('utf-8', errors='surrogateescape')

    fp.hits = set()
    fp.tell_path(path)
    scrubbed = fp._scrub_content(text, os.path.basename(path), logger)

    part_path = f"{path}.scrubpart{idx:05d}"
    with open(part_path, 'wb') as pf:
        pf.write(scrubbed.encode('utf-8', errors='surrogateescape'))

    diffs, extra = _map_diffs(fp, base_keys)
    return (path, idx, part_path, scrubbed != text, diffs, extra, fp.hits,
            time.perf_counter() - t0)


def _chunk_bounds(path, jobs):
    """The (start, end) byte ranges a big file is scrubbed in."""
    target = min(max(_CHUNK_MIN, os.path.getsize(path) // (jobs * 2) + 1), _CHUNK_MAX)
    return text_pieces(path, target, max(target, _CHUNK_MAX // 2), SCRUB_CUTS)


def _is_chunkable(path):
    base = os.path.basename(path)
    if (BINARY_SA_PATTERN.match(base) or BINARY_OBJ_PATTERN.match(base)
            or compressed_opener(base)):
        return False  # special-cased in process_file; leave whole
    try:
        if os.path.getsize(path) <= _CHUNK_THRESHOLD:
            return False
    except OSError:
        return False
    # Only text is split and scrubbed in pieces. A binary file would be
    # rewritten as text; unchunked it reaches process_file, which removes it.
    return not looks_binary(path)


def _assemble_chunks(path, parts, changed):
    """Join scrubbed part files back into path (header only when changed),
    mirroring process_file's write-only-if-changed behavior."""
    try:
        if changed:
            tmp = path + '.scrubtmp'
            # binary: a text-mode read would turn CRLF into LF
            with open(tmp, 'wb') as out:
                out.write(_SCRUB_INFO_HEADER.encode('utf-8'))
                for _, part_path in sorted(parts):
                    with open(part_path, 'rb') as pf:
                        shutil.copyfileobj(pf, out)
            os.replace(tmp, path)
    finally:
        for _, part_path in parts:
            try:
                os.remove(part_path)
            except OSError:
                pass


def _stageable_compressed(path):
    """(ext, opener) when this compressed log is worth staging for the pool:
    a healthy .gz/.xz/.bz2 stream above the threshold."""
    comp = compressed_opener(os.path.basename(path))
    if not comp:
        return None
    try:
        if os.path.getsize(path) <= _COMPRESSED_CHUNK_THRESHOLD:
            return None
    except OSError:
        return None
    if not compression_magic_ok(path, comp[0]):
        return None                     # misnamed: process_file handles it
    # Only a text payload is staged: a compressed binary file would be
    # decompressed, scrubbed as text and recompressed over itself.
    # Left to the in-worker stream path, which probes the same head.
    try:
        with comp[1](path, 'rb') as f:
            head = text_probe(f.read)
    except MemoryError:
        raise
    except Exception:
        return None                     # damaged: the stream path salvages
    if is_binary_head(head):
        return None
    return comp


def _free_bytes(path):
    try:
        st = os.statvfs(os.path.dirname(path) or '.')
        return st.f_bavail * st.f_frsize
    except OSError:
        return None


def _stage_compressed(path, comp, logger):
    """Decompress `path` into a plain sibling temp file, streaming. Returns
    the staged path, or None (damaged stream, no space): the caller then
    leaves the file to the in-worker streaming path, which salvages.

    Measured before: a multi-GB rotated log was excluded from chunking by
    name, so it was one task on one core whatever --jobs said; at ~2 MB/s
    per core a 3.3 GB payload took 27 minutes and set every scrub's p99."""
    ext, opener = comp
    staged = path + _STAGE_SUFFIX
    unfinished.add(staged)          # raw, and in place it stands in the user's folder
    try:
        with opener(path, 'rb') as src, open_private(staged, 'wb') as out:
            n = 0
            while True:
                block = src.read(_STAGE_BLOCK)
                if not block:
                    break
                out.write(block)
                n += 1
                if n % 32 == 0:          # every 256 MB: is there room?
                    free = _free_bytes(staged)
                    if free is not None and free < _STAGE_MIN_FREE:
                        raise OSError(f"{free >> 20} MB free; staging stopped")
    except MemoryError:
        raise
    except Exception as e:
        logger.warning(f"{os.path.basename(path)}: not staged for the pool "
                       f"({e}); scrubbed as a stream instead")
        try:
            os.remove(staged)
        except OSError:
            pass
        return None
    return staged


def _recompress(staged, path, ext, opener, logger):
    """Compress the staged plain result back into `path`, streaming, and
    prove the result is a complete stream of the format its name promises
    before it replaces the original (the write_compressed_text contract)."""
    tmp = path + '.scrubtmp'
    label = os.path.basename(path)
    try:
        size = os.path.getsize(staged)
        if ext == '.xz' and shutil.which('xz'):
            with open(staged, 'rb') as src, open(tmp, 'wb') as out:
                subprocess.run(['xz', f'-{COMPRESS_LEVEL}', '-T0', '-c'],
                               stdin=src, stdout=out, check=True)
        else:
            with open(staged, 'rb') as src:
                out, fh = open_compressed_out(tmp, ext, opener)
                try:
                    shutil.copyfileobj(src, out, _STAGE_BLOCK)
                finally:
                    out.close()
                    if fh:
                        fh.close()
        read_back = 0
        with opener(tmp, 'rb') as check:
            while True:
                block = check.read(_STAGE_BLOCK)
                if not block:
                    break
                read_back += len(block)
        if read_back != size:
            raise ValueError(f"read back {read_back} of {size} bytes")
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


def _finish_staged(path, staged, ext, opener, changed, decompress, logger):
    """Put the staged result where the file belongs: plain (under --unpacked
    and for dated sar, when no plain sibling exists) or recompressed. The original is never
    touched when the result could not be written. The staging file is
    removed on every path."""
    plain_path = path[:-len(ext)]
    try:
        if (writes_plain(decompress, os.path.basename(path))
                and not os.path.exists(plain_path)):
            os.replace(staged, plain_path)
            os.remove(path)
            return True
        if changed or _gzip_header_names(path, ext):
            return _recompress(staged, path, ext, opener, logger)
        return True
    finally:
        try:
            os.remove(staged)
        except OSError:
            pass


class ProcessPoolExecutor(concurrent.futures.ProcessPoolExecutor):
    """Its processes are forks: they have what the run knows. Says in plain
    words that a worker was killed, at whichever task it shows."""

    def __init__(self, max_workers):
        if sys.version_info < (3, 7):           # knows no other way
            super().__init__(max_workers)
        else:
            super().__init__(max_workers, mp_context=multiprocessing.get_context('fork'))

    def __exit__(self, kind, e, tb):
        # When a fork fails, nobody would ever end those that were started. When one
        # was killed the pool asks the others to end, and waits for each; one that
        # had just begun does not hear it.
        thread = getattr(self, '_executor_manager_thread', None) or getattr(self, '_queue_management_thread', None)
        broken = self._broken
        if broken or not (thread and thread.is_alive()):
            for worker in list((self._processes or {}).values()):
                with contextlib.suppress(ProcessLookupError):
                    if worker.is_alive():
                        os.kill(worker.pid, signal.SIGKILL)
                worker.join()
        if broken:
            # Up to Python 3.8 the pool sends its thread a last word, through a
            # lock that the killed one may have held, and what nobody reads any
            # more would keep the run from ending.
            thread.join()
            thread = self._queue_management_thread = None
            self._call_queue.cancel_join_thread()
        super().__exit__(kind, e, tb)
        if isinstance(e, BrokenProcessPool):
            raise RuntimeError("a worker process was killed, probably because the memory "
                               "ran out: run it again with fewer --jobs") from e


def _ready():
    return True


def _stop_if_broken(e):
    """Give up when the disk is full or a worker was killed: every task
    behind that one fails too, and almost nothing would be left to ship."""
    stop_if_disk_full(e)
    if isinstance(e, BrokenProcessPool):
        raise e


def _stage_one(path, logger):
    """(path to work on, staged-from info or None) for one input file."""
    comp = _stageable_compressed(path)
    staged = _stage_compressed(path, comp, logger) if comp else None
    if staged:
        return staged, (path, comp[0], comp[1])
    return path, None


def _finish_big(path, parts, changed, staged, decompress, logger):
    """Put one chunked file back together and, for a staged compressed log,
    put the result where the file belongs. False: the file is left as it
    was, unscrubbed."""
    try:
        _assemble_chunks(path, parts, changed)
    except Exception as e:
        logger.error(f"could not reassemble {path}: {e}")
        stop_if_disk_full(e)
        return False
    if staged is None:
        return True
    orig, ext, opener = staged
    return _finish_staged(orig, path, ext, opener, changed, decompress, logger)


def _size(path):
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def _balanced_batches(files, n, size=_size):
    """Split files into n buckets balanced by size (largest-first round-robin)."""
    buckets = [[] for _ in range(n)]
    loads = [0] * n
    for path in sorted(files, key=size, reverse=True):
        i = loads.index(min(loads))
        buckets[i].append(path)
        loads[i] += size(path)
    return [b for b in buckets if b]


def _replace_batch(batch):
    processor, logger = _RUN['secrets']
    return [(path, processor.process_file(path, logger), processor.hits) for path in batch]


def _replace_chunk(payload):
    """(the part file, or None when nothing in the piece changed, the scrubbers)."""
    path, idx, start, end = payload
    processor, logger = _RUN['secrets']
    with open(path, 'rb') as f:
        f.seek(start)
        text = f.read(end - start).decode('utf-8', errors='surrogateescape')
    processor.hits = set()
    done = processor._scrub_content(text, os.path.basename(path), logger)
    if done == text:
        return None, processor.hits
    part = f"{path}.scrubpart{idx:05d}"
    with open(part, 'wb') as f:
        f.write(done.encode('utf-8', errors='surrogateescape'))
    return part, processor.hits


def _join_chunks(path, bounds, parts):
    """Write path anew: its pieces, or the part file of those that changed."""
    if not any(parts):
        return
    tmp = path + '.scrubtmp'
    unfinished.add(tmp)
    try:
        with open(path, 'rb') as src, open(tmp, 'wb') as out:
            header = _SCRUB_INFO_HEADER.encode('utf-8')
            if src.read(len(header)) != header:
                out.write(header)
            for (start, end), part in zip(bounds, parts):
                if part:
                    with open(part, 'rb') as f:
                        shutil.copyfileobj(f, out, _STAGE_BLOCK)
                    continue
                src.seek(start)
                while start < end:
                    block = src.read(min(_STAGE_BLOCK, end - start))
                    if not block:
                        raise OSError("it became shorter")
                    out.write(block)
                    start += len(block)
        shutil.copymode(path, tmp)
        os.replace(tmp, path)
    finally:
        remove_unfinished(tmp)


def replace_in_parallel(processor, files, jobs, logger):
    """[(path, whether it is done, the scrubbers whose secrets it held)] of a SecretProcessor."""
    _RUN['secrets'] = processor, logger         # Python 3.6 cannot send a logger
    big = [f for f in files if not os.path.islink(f) and _is_chunkable(f)]
    temporary, out = [], []
    try:
        with ProcessPoolExecutor(max_workers=jobs) as pool:
            # it needs no heading: any line end will do
            size = [_CHUNK_THRESHOLD] * len(big)
            big = dict(zip(big, pool.map(text_pieces, big, size, size)))
            temporary += [f"{path}.scrubpart{i:05d}" for path in big for i in range(len(big[path]))]
            unfinished.update(temporary)
            chunks = {path: [pool.submit(_replace_chunk, (path, i, *b)) for i, b in enumerate(big[path])] for path in big}
            batches = _balanced_batches([f for f in files if f not in big], jobs * _BATCHES_PER_WORKER)
            small = [pool.submit(_replace_batch, batch) for batch in batches]
            for path, futures in chunks.items():
                hits, ok = set(), True
                try:
                    done = [future.result() for future in futures]
                    hits = set().union(*(names for _, names in done))
                    _join_chunks(path, big[path], [part for part, _ in done])
                except Exception as e:
                    logger.error(f"Error processing file {path}: {e}")
                    _stop_if_broken(e)
                    ok = False
                out.append((path, ok, hits))
            for future in small:
                out += future.result()
    finally:
        if temporary:
            remove_unfinished(*temporary)
    return out


def _learn_batch(payload):
    """[(place, what these pieces name)]: they follow one another."""
    place, pieces, loose = payload
    return [(place, Names((pipeline.read_piece(*piece) for piece in pieces), loose))]


def _learn_stream(payload):
    """The same for every parts-th segment of a compressed log."""
    i, path, part, parts, loose = payload
    return [((i, n), Names([segment], loose)) for n, segment in
            itertools.islice(enumerate(_text_segments([path])), part, None, parts)]


def _learn_tasks(report_files, jobs, loose):
    """(function, payload) for each share of the texts. Of a plain one a
    process reads its share only; a big compressed log it has to unpack, which
    costs little next to the search."""
    share = max(pipeline._LEARN_PIECE, sum(map(_size, report_files)) // (jobs * _BATCHES_PER_WORKER))
    pieces, size = [], 0
    for i, path in enumerate(report_files):
        try:
            comp = single_file_compression(path)
            if comp and compression_magic_ok(path, comp[0]):
                parts = jobs if _size(path) > _COMPRESSED_CHUNK_THRESHOLD else 1
                for part in range(parts):
                    yield _learn_stream, (i, path, part, parts, loose)
                if pieces:              # what a share holds follows one another
                    yield _learn_batch, (place, pieces, loose)
                    pieces, size = [], 0
                continue
            found = [] if looks_binary(path) else pipeline.learn_pieces(path)
        except OSError as e:
            logging.error(f"Error reading file {path}: {e}")
            continue
        for n, (start, end) in enumerate(found):
            if not pieces:
                place = i, n
            pieces.append((path, start, end))
            size += (_size(path) if end is None else end) - start
            if size >= share:
                yield _learn_batch, (place, pieces, loose)
                pieces, size = [], 0
    if pieces:
        yield _learn_batch, (place, pieces, loose)


def learn_in_parallel(report_files, jobs, loose=False):
    """Names(_text_segments(report_files), loose), read by several processes."""
    tasks = list(_learn_tasks(report_files, jobs, loose))
    with ProcessPoolExecutor(max_workers=jobs) as pool:
        futures = [pool.submit(work, payload) for work, payload in tasks]
        found = [names for future in futures for names in future.result()]
    # in the order one process reads them, so the pseudonyms are the same
    merged = Names(loose=loose)
    for _place, names in sorted(found, key=lambda f: f[0]):
        merged.add(names)
    return merged


def scrub_in_parallel(report_files, frozen_seed, config, jobs, logger,
                      verbose=False, include_ldap=True, decompress=False,
                      failed=None):
    """Scrub report_files across `jobs` processes.

    failed: an optional list that receives every path left unscrubbed (a
        file process_file gave up on, a chunk that failed, a staged log that
        could not be written back); the caller must not ship those.

    frozen_seed: a mappings dict pre-populated with the globally-coordinated
        maps (hostname/domain/user/serial/keyword and any --mappings seed for
        ip/ipv6/mac/email/...). This function adds the ip/ipv6/mac maps via a
        discover/replay pre-pass, then fans the full chain out to workers.

    Returns (merged_mappings, file_hits, file_times): file_hits is {path:
    {the scrubbers that changed it}}, file_times [(basename, wall
    seconds)] per scrubbed file (chunked files summed).
    """
    jobs = max(1, jobs)
    _RUN.update(config=config, ip=IPScrubber(config, mappings={}))
    # Side threads for work that is I/O or runs outside the interpreter lock
    # (decompressing, copying parts together, xz): done on the parent's one
    # thread it held the whole run back while the pool sat idle.
    with ProcessPoolExecutor(max_workers=jobs) as ex, \
            ThreadPoolExecutor(max_workers=min(8, jobs)) as side:
        # A fork copies only the calling thread, and a lock another thread
        # held at that moment (stdout, logging) would stay locked in the
        # child for good. So the workers are started here, before the first
        # side thread exists, and below no task is handed to the pool while
        # a side thread is at work (some Python versions start workers on
        # later submits): staging ends before discovery is submitted, and
        # every scrub task is submitted before the first file is finished.
        ex.submit(_ready).result()
        # --- Pre-pass: build the IPv4 maps (no writes) ----------------------
        # IPv4 fake pools are small so subnet allocation needs global
        # coordination: workers discover in parallel, the parent replays the
        # allocation in file order — identical maps to a serial learn pass.
        # IPv6 and MAC allocate deterministically in workers (see
        # _build_chain), so they need no pre-pass.
        ip = IPScrubber(config, mappings=frozen_seed)
        ip.learn_named()
        # Big compressed logs are staged plain and chunked like any big file.
        staged_map = {}          # staged path -> (original, ext, opener)
        work_files = []
        for work, staged_from in side.map(lambda p: _stage_one(p, logger),
                                          report_files):
            if staged_from:
                staged_map[work] = staged_from
            work_files.append(work)
        report_files = work_files

        def _big(p):
            return p in staged_map or _is_chunkable(p)

        disc_big = [p for p in report_files if _big(p)]
        disc_big_set = set(disc_big)
        disc_small = [p for p in report_files if p not in disc_big_set]

        disc_chunk_futs = {}  # path -> [future per chunk, in order]
        for path in disc_big:
            disc_chunk_futs[path] = [
                ex.submit(_discover_chunk, (path, start, end, None))
                for start, end in _chunk_bounds(path, jobs)]
        discovered = {}
        for results in ex.map(_discover_batch,
                              [(b, None, verbose)
                               for b in _balanced_batches(disc_small, jobs)]):
            discovered.update(results)
        for path, futs in disc_chunk_futs.items():
            cidrs, tokens = [], []
            try:
                for fut in futs:
                    c, t = fut.result()
                    cidrs.extend(c)
                    tokens.extend(t)
                discovered[path] = (cidrs, tokens)
            except Exception as e:
                logger.error(f"discover pre-pass failed for {path}: {e}")

        for path in report_files:
            if path in discovered:
                try:
                    ip.replay(*discovered[path])
                except Exception as e:
                    logger.error(f"pre-pass replay failed for {path}: {e}")

        frozen = dict(frozen_seed)
        from supportutils_scrub import det as _det
        if _det.current_key():
            frozen[_det.KEY_FIELD] = _det.current_key()
        frozen['ip'] = dict(ip.mapping)
        frozen['subnet'] = dict(ip.subnet_dict)
        frozen['state'] = merge_state(frozen_seed.get('state'), ip.state)
        frozen.setdefault('ipv6', dict(frozen_seed.get('ipv6', {})))
        frozen.setdefault('ipv6_subnet', dict(frozen_seed.get('ipv6_subnet', {})))
        frozen.setdefault('mac', dict(frozen_seed.get('mac', {})))

        # --- Parallel apply --------------------------------------------------
        big_files = [p for p in report_files if _big(p)]
        big_set = set(big_files)
        small_files = [p for p in report_files if p not in big_set]

        ctx_path = temporary_path('supportutils-scrub-ctx-', tempfile.gettempdir(), '.pkl')
        # det_key and the other plain values travel too
        merged = {k: dict(v) if isinstance(v, dict) else v for k, v in frozen.items()}
        unscrubbed = []
        file_hits = {}
        file_times = []
        chunk_times = {}  # path -> summed chunk seconds
        try:
            # the file holds real->fake mappings
            with os.fdopen(os.open(ctx_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as f:
                pickle.dump((frozen, config, include_ldap, verbose, decompress), f,
                            protocol=pickle.HIGHEST_PROTOCOL)

            # The critical path first: the chunks of the biggest files go in
            # before any small-file batch, or the pool (FIFO) hands every
            # worker a batch and the longest work waits for a free slot.
            chunk_parts = {}    # path -> [(idx, part_path)]
            chunk_changed = {}  # path -> bool
            chunk_failed = set()
            chunk_futures = []
            for path in big_files:
                for idx, (start, end) in enumerate(_chunk_bounds(path, jobs)):
                    unfinished.add(f"{path}.scrubpart{idx:05d}")
                    chunk_futures.append(
                        (path, ex.submit(_scrub_chunk, (ctx_path, path, idx, start, end))))

            # Many more tasks than workers: cost is content-dependent, not
            # byte-proportional (identical-size chunks measured at 2 min and
            # 80 min), so `jobs` byte-balanced buckets left the slowest bucket
            # setting the phase while the other workers idled. The per-task
            # overhead is a dict diff; the context is cached per worker.
            futures = []
            for batch in _balanced_batches(small_files, jobs * _BATCHES_PER_WORKER):
                futures.append((batch, ex.submit(_scrub_batch, (ctx_path, batch))))

            # The big files went in first, so their chunks come back while
            # the small files are still in work: each one is put back
            # together (and a staged log recompressed) on a side thread as
            # soon as its last chunk is in.
            chunk_results = []
            for fut_path, fut in chunk_futures:
                try:
                    res = fut.result()
                except Exception as e:
                    # the file stays unscrubbed: skip its assembly
                    logger.error(f"chunk scrub failed for {fut_path}: {e}")
                    _stop_if_broken(e)
                    chunk_failed.add(fut_path)
                    continue
                chunk_results.append(res)
                path, idx, part_path, changed = res[:4]
                chunk_parts.setdefault(path, []).append((idx, part_path))
                chunk_changed[path] = chunk_changed.get(path, False) or changed
            finishing = []
            for path in big_files:
                parts = chunk_parts.get(path, [])
                if path in chunk_failed:
                    # drop the parts that did come back; the file stays raw
                    finishing.append((path, side.submit(
                        _finish_big, path, parts, False, None, decompress, logger)))
                else:
                    finishing.append((path, side.submit(
                        _finish_big, path, parts, chunk_changed.get(path, False),
                        staged_map.get(path), decompress, logger)))

            for batch, fut in futures:
                try:
                    diffs, hits, extra, times, bad = fut.result()
                except Exception as e:
                    # how far the worker got is unknown: none of it ships
                    logger.error(f"scrub task failed for {len(batch)} file(s): {e}")
                    _stop_if_broken(e)
                    unscrubbed.extend(batch)
                    continue
                unscrubbed.extend(bad)
                for name, d in diffs.items():
                    merged.setdefault(name, {}).update(d)
                merged.setdefault('ipv6_subnet', {}).update(extra.get('ipv6_subnet', {}))
                file_hits.update(hits)
                file_times.extend(times)

            for path, idx, part_path, changed, diffs, extra, hits, secs in chunk_results:
                chunk_times[path] = chunk_times.get(path, 0.0) + secs
                for name, d in diffs.items():
                    merged.setdefault(name, {}).update(d)
                merged.setdefault('ipv6_subnet', {}).update(extra.get('ipv6_subnet', {}))
                if hits:
                    orig = staged_map[path][0] if path in staged_map else path
                    file_hits.setdefault(orig, set()).update(hits)

            for path, fut in finishing:
                try:
                    ok = fut.result() and path not in chunk_failed
                except Exception as e:
                    logger.error(f"could not finish {path}: {e}")
                    stop_if_disk_full(e)
                    ok = False
                if not ok:
                    # on failure the original is left untouched, i.e. raw
                    unscrubbed.append(staged_map[path][0] if path in staged_map else path)
        finally:
            for st in staged_map:
                try:
                    os.remove(st)
                except OSError:
                    pass
            remove_unfinished(ctx_path)

    for path, secs in chunk_times.items():
        name = os.path.basename(staged_map[path][0] if path in staged_map else path)
        file_times.append((name, secs))

    # IPv4 subnet/state are authoritative from the pre-pass; ipv6_subnet is
    # the union of the (deterministic, hence consistent) worker allocations.
    merged['subnet'] = frozen['subnet']
    merged['state'] = frozen['state']
    if failed is not None:
        failed.extend(unscrubbed)
    return merged, {written(p): h for p, h in file_hits.items() if p not in unscrubbed}, file_times
