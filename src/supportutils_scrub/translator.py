import contextlib
import os
import json
import stat

from supportutils_scrub.extractor import remove_unfinished, unfinished


def open_private(path, mode='w'):
    """Open for writing, created 0600 so the file is never readable by
    others, not even between create and chmod."""
    os.makedirs(os.path.dirname(path) or '.', exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    if stat.S_ISREG(os.fstat(fd).st_mode):          # not /dev/null
        os.fchmod(fd, 0o600)   # an existing file keeps its old mode otherwise
    return os.fdopen(fd, mode, **({} if 'b' in mode else {'encoding': 'utf-8'}))


@contextlib.contextmanager
def _new(path, mode='w'):
    """open_private() for a file that takes the place of the one at path only
    when it is complete: that one may be the mapping of a whole case."""
    path = os.path.realpath(path)
    tmp = f"{path}.{os.getpid()}.tmp"
    unfinished.add(tmp)
    try:
        with open_private(tmp, mode) as f:
            yield f
        os.replace(tmp, path)
    finally:
        remove_unfinished(tmp)


class Translator:

    @staticmethod
    def save_datasets(file_path, dataset_dict):
        with _new(file_path) as f:
            json.dump(dataset_dict, f, indent=4)

    @staticmethod
    def save_datasets_encrypted(file_path, dataset_dict, passphrase: str) -> str:
        """Encrypt and save dataset. Returns the path of the encrypted file."""
        try:
            from cryptography.fernet import Fernet
        except ImportError:
            raise RuntimeError(
                "Package 'cryptography' is required for --encrypt-mappings.\n"
                "Install with: pip install cryptography"
            )
        import base64
        import hashlib
        key = base64.urlsafe_b64encode(
            hashlib.scrypt(passphrase.encode('utf-8'), salt=b'supportutils-scrub-v1',
                           n=2**14, r=8, p=1, dklen=32)
        )
        token = Fernet(key).encrypt(json.dumps(dataset_dict).encode('utf-8'))
        enc_path = file_path + '.enc'
        with _new(enc_path, 'wb') as f:
            f.write(token)
        return enc_path

