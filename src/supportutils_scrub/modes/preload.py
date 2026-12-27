"""--preload: learn names from every input, write the shared mapping, scrub
nothing.

A multi-capture case is scrubbed one capture at a time with a shared
mapping, so the first capture is scrubbed knowing only its own names; a
peer that only a later capture names survives into the first capture's
output. This pass walks every input first (supportconfig trees, cluster
report dirs, archives, loose files), learns hostnames, domains, users, serials,
SIDs and networks, mints the run's pseudonym key, and saves the mapping.
The per-capture scrubs that follow start with the complete name set.

Read-only on its inputs: an archive is extracted into a private temporary
directory and removed afterwards; a folder is only read.
"""

import os
import sys
import tempfile

from supportutils_scrub import det
from supportutils_scrub.audit import get_secure_tmp_base, save_mappings
from supportutils_scrub.extractor import (_NESTED_ARCHIVE_SUFFIXES, expand_nested_archives,
                                          extract_supportconfig, is_archive_path,
                                          remove_unfinished, unfinished, walk_supportconfig)
from supportutils_scrub.ip_scrubber import IPScrubber
from supportutils_scrub.learn import Names
from supportutils_scrub.mac_scrubber import MACScrubber
from supportutils_scrub.main import EXIT_ERROR, EXIT_WARNING
from supportutils_scrub.pipeline import (
    dataset_paths, kept_sids, learn_mappings, load_keywords, read_names, without_admins,
)


def _nested_archives(folder, tmp):
    """tmp, with a link to each archive inside folder: they are unpacked
    there, an input is only read."""
    for path in walk_supportconfig(folder):
        if path.lower().endswith(_NESTED_ARCHIVE_SUFFIXES):
            link = os.path.join(tmp, os.path.relpath(path, folder))
            os.makedirs(os.path.dirname(link), exist_ok=True)
            os.symlink(os.path.abspath(path), link)
    return tmp


def _learn(path, mappings, args, config, logger, unread):
    """Adds what one input names to the mappings, and returns it."""
    lost = []
    tmp = tempfile.mkdtemp(prefix='scrub-preload-', dir=get_secure_tmp_base())
    unfinished.add(tmp)
    try:
        if os.path.isdir(path):
            roots = [path, _nested_archives(path, tmp)]
        elif is_archive_path(path):
            roots = [extract_supportconfig(path, logger, extract_base=tmp, failed=lost)[1]]
        else:
            roots = []
            open(path, 'rb').close()
        if roots:
            expand_nested_archives(roots[-1], logger, failed=lost)
        files = [f for root in roots for f in walk_supportconfig(root)] or [path]
        found = read_names(files, args, loose=not roots)
        learn_mappings(files, args, mappings, config, found, roots=roots, reclaim_agent=True)
        unread += [f"{path}: {os.path.basename(name)}" for name in lost]
        return found
    finally:
        remove_unfinished(tmp)


def run_preload_mode(args, logger):
    from supportutils_scrub.audit import load_mappings_file
    from supportutils_scrub.config import DEFAULT_CONFIG_PATH
    from supportutils_scrub.config_reader import ConfigReader
    # the operator's hostname_preserve list decides what is never given a
    # mapping, and this pass is what writes the mapping file
    config = getattr(args, '_preloaded_config', None) or \
        ConfigReader(DEFAULT_CONFIG_PATH).read_config(getattr(args, 'config', None))
    mappings = {}
    if args.mappings and os.path.exists(args.mappings):
        mappings = load_mappings_file(args.mappings)
    det.ensure_key(mappings)
    for kind in ('hostname', 'domain', 'user', 'serial', 'sid'):
        mappings.setdefault(kind, {})

    given = set(mappings['user'])
    unread, found = [], Names()
    for path in args.supportconfig_path:
        try:
            found.add(_learn(path, mappings, args, config, logger, unread))
        except Exception as e:
            logger.warning(f"preload: cannot read {path}: {e}")
            unread.append(path)
    # nor did the first input know the system that only the last one names
    stay = given.union(without_admins(mappings['user'], kept_sids(found, mappings, config)))
    mappings['user'] = {u: fake for u, fake in mappings['user'].items() if u in stay}
    # a domain only the last input declares has hosts in the first one
    learn_mappings([], args, mappings, config, found)
    networks = IPScrubber(config, mappings=mappings)
    networks.replay((), [(ip, None) for ip in networks.named() if '/' not in ip])
    mappings.update(subnet=networks.subnet_dict, ip=networks.ip_dict)
    if config.obfuscate_mac:
        cards = MACScrubber(config, mappings=mappings)
        for mac in sorted(found.macs):
            cards._fake_for(mac)
        mappings['mac'] = cards.mac_dict
    keywords = load_keywords(args, config, mappings, logger)
    if keywords:
        mappings['keyword'] = keywords.keyword_dict
    # hashed: each capture is scrubbed without knowing the cards, mail
    # addresses and passwords the one before met. A pseudonym made from the
    # value is the same in all of them, and no other value gets it.
    mappings['state'] = dict(mappings.get('state', {}), hashed=True, **networks.state)

    if det.current_key():
        mappings[det.KEY_FIELD] = det.current_key()
    if args.mappings:
        out = args.mappings
    else:
        from datetime import datetime
        cfg = getattr(args, '_preloaded_config', None)
        ds = getattr(cfg, 'dataset_dir', None) or get_secure_tmp_base()
        out = dataset_paths(ds, datetime.now().strftime('%Y%m%d_%H%M%S'))[0]
    err = sys.stderr
    if out.endswith('.enc'):
        # rewritten in place, so it stays encrypted; the saver adds .enc
        if not getattr(args, '_enc_passphrase', None):
            print(f"[!] {out} is encrypted: a passphrase is needed to rewrite it",
                  file=err)
            sys.exit(EXIT_ERROR)
        out = out[:-len('.enc')]
    try:
        out = save_mappings(args, out, mappings)
    except Exception as e:
        print(f"[!] Mapping file not saved: {e}", file=err)
        sys.exit(EXIT_ERROR)
    print(f"| Mapping file              : {out}", file=err)
    print(f"| Preload                   : {len(mappings['hostname'])} hostname(s), "
          f"{len(mappings['domain'])} domain(s), {len(mappings['user'])} user(s), "
          f"{len(mappings['sid'])} SID(s)", file=err)
    if unread:
        print(f"[!] Not read, their names are missing: {', '.join(unread)}", file=err)
        sys.exit(EXIT_WARNING)
    return out
