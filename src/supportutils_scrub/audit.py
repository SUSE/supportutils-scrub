# audit.py — mapping I/O, audit trail, reports

import contextlib
import os
import sys
import json
import hashlib
import pwd
import socket
from datetime import datetime, timezone
from supportutils_scrub.translator import Translator, open_private

_err = sys.stderr


def get_encryption_passphrase():
    import getpass
    passphrase = getpass.getpass("[*] Mapping file encryption passphrase: ")
    confirm    = getpass.getpass("[*] Confirm passphrase: ")
    if passphrase != confirm:
        print("[!] Passphrases do not match. Aborting.", file=_err)
        sys.exit(1)
    if len(passphrase) < 8:
        print("[!] Passphrase must be at least 8 characters.", file=_err)
        sys.exit(1)
    return passphrase


def get_secure_tmp_base():
    if os.path.exists('/dev/shm') and os.access('/dev/shm', os.W_OK):
        return '/dev/shm'
    print("[!] WARNING: /dev/shm not available, falling back to /var/tmp", file=_err)
    return '/var/tmp'


def print_enc_note(mapping_path, file=None):
    out = file or sys.stdout
    print("|   [encrypted] To decrypt:", file=out)
    print(f"|   supportutils-scrub --decrypt-mappings {mapping_path}", file=out)


def load_mappings_file(path):
    if path.endswith('.json.enc'):
        import getpass
        try:
            from cryptography.fernet import Fernet
        except ImportError:
            print("[!] Package 'cryptography' is required to load encrypted mappings.\n"
                  "    Install with: pip install cryptography")
            sys.exit(1)
        import base64, hashlib as _hl
        passphrase = getpass.getpass(f"Passphrase for {path}: ").encode('utf-8')
        try:
            key = base64.urlsafe_b64encode(
                _hl.scrypt(passphrase, salt=b'supportutils-scrub-v1',
                           n=16384, r=8, p=1, dklen=32))
            with open(path, 'rb') as f:
                return json.loads(Fernet(key).decrypt(f.read()))
        except Exception:
            print(f"[!] Failed to decrypt {path}. Wrong passphrase or corrupted file.", file=_err)
            sys.exit(1)
    try:
        with open(path, 'r') as f:
            return json.load(f)
    except FileNotFoundError:
        print(f"[!] Mapping file not found: {path}", file=sys.stderr)
        sys.exit(1)
    except json.JSONDecodeError as e:
        print(f"[!] Malformed mapping file {path}: {e}", file=sys.stderr)
        print("    Remove the --mappings flag or supply a valid JSON file.", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"[!] Failed to load mapping from {path}: {e}", file=sys.stderr)
        sys.exit(1)


def own_path(path, ext=''):
    """path, made for this run alone: a run that started in the same second
    has the same name, and without its mapping no output can be read back."""
    with contextlib.suppress(OSError):          # said by what writes it
        os.makedirs(os.path.dirname(path) or '.', exist_ok=True)
    try:
        os.close(os.open(path + ext, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    except FileExistsError:
        base, kind = path.rsplit('_', 1)
        path = f'{base}_{os.getpid()}_{kind}'
    except OSError:
        pass
    return path


def save_mappings(args, dataset_path, dataset_dict, again=False):
    if args.no_mappings:
        print("[!] Mapping file not written (--no-mappings).", file=_err)
        return None
    encrypt = getattr(args, '_enc_passphrase', None)
    if not getattr(args, 'preload', False) and not again:       # preload rewrites --mappings in place
        dataset_path = own_path(dataset_path, '.enc' if encrypt else '')
    # Raises on failure: never fall back to a plaintext mapping, and never
    # report a mapping that was not written.
    if encrypt:
        return Translator.save_datasets_encrypted(
            dataset_path, dataset_dict, args._enc_passphrase)
    Translator.save_datasets(dataset_path, dataset_dict)
    return dataset_path


def sha256_file(path):
    h = hashlib.sha256()
    try:
        with open(path, 'rb') as f:
            for chunk in iter(lambda: f.read(65536), b''):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return 'unavailable'


def write_audit_log(audit_path, record):
    try:
        with open_private(audit_path) as f:
            json.dump(record, f, indent=4)
    except Exception as e:
        print(f"[!] Could not write audit log: {e}", file=_err)


_SEEDED_OPTS = {'--hostname', '--domain', '--username', '--keywords',
                '--mappings', '--keyword-file'}


def _redacted_argv(argv):
    """The argv record without the values seeded into the scrub: those are
    the very hostnames and keywords being removed, and an audit record that
    quotes them is a leak of its own (CWE-532)."""
    out, skip = [], False
    for a in argv:
        if skip:
            out.append('<redacted>')
            skip = False
            continue
        opt, eq, _val = a.partition('=')
        if opt in _SEEDED_OPTS:
            if eq:
                out.append(opt + '=<redacted>')
            else:
                out.append(opt)
                skip = True
            continue
        out.append(a)
    return out


def audit_record(mode, inputs, outputs, mapping_path, args, version):
    try:
        operator = pwd.getpwuid(os.getuid()).pw_name
    except Exception:
        operator = os.environ.get('USER', os.environ.get('LOGNAME', 'unknown'))
    return {
        'tool':         'supportutils-scrub',
        'version':      version,
        'timestamp':    datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
        'operator':     operator,
        'hostname':     socket.gethostname(),
        'mode':         mode,
        'inputs':       inputs,
        'outputs':      outputs,
        'cli_args':     _redacted_argv(sys.argv[1:]),
        'mapping_file': mapping_path or 'none (--no-mappings)',
    }


def write_report(report_path, archives, version, verify_findings=None):
    data = {
        'tool':      'supportutils-scrub',
        'version':   version,
        'timestamp': datetime.now(timezone.utc).isoformat(timespec='seconds'),
        'hostname':  socket.gethostname(),
        'archives':  archives,
    }
    if verify_findings is not None:
        data['verify'] = {
            'total_findings': len(verify_findings),
            'findings': verify_findings,
        }
    try:
        if os.path.isfile(report_path) and os.path.getsize(report_path):
            with open(report_path, 'rb') as f:      # --report-file next.txz: the file name was left out
                if not f.read(99).startswith(b'{\n  "tool": "supportutils-scrub"'):
                    raise FileExistsError('it is not a report, so it is not overwritten')
        with open_private(report_path) as f:
            json.dump(data, f, indent=2)
        what = 'Report of every finding' if verify_findings else 'Coverage report'
        print(f"[✓] {what} written to:  {report_path}", file=_err)
        return True
    except Exception as e:
        print(f"[!] Could not write report to {report_path}: {e}", file=sys.stderr)
        return False
