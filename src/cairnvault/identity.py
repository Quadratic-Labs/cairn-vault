"""
A user's identity: one Ed25519 seed, kept in a passphrase-protected file.

The public key is the identity. The same seed signs events and, converted
to X25519, opens the vault keys wrapped to it.
"""

import base64
import json
import os
from dataclasses import dataclass
from pathlib import Path

from cairnvault import crypto
from cairnvault.errors import BadPassphrase, VaultError

_KEYFILE_AAD = b"cairnvault-keyfile-v1"


@dataclass(frozen=True)
class Identity:
    seed: bytes

    @classmethod
    def generate(cls) -> Identity:
        return cls(crypto.random_bytes(crypto.KEY_SIZE))

    @property
    def public_key(self) -> bytes:
        return crypto.public_key(self.seed)

    def sign(self, message: bytes) -> bytes:
        return crypto.sign(self.seed, message)

    def unseal(self, sealed: bytes) -> bytes:
        return crypto.unseal(self.seed, sealed)

    def __repr__(self) -> str:  # never print the seed
        return f"Identity({crypto.encode_public_key(self.public_key)})"

    # -- key file ---------------------------------------------------------

    def save(
        self,
        path: Path,
        passphrase: str,
        *,
        ops: int | None = None,
        mem: int | None = None,
        overwrite: bool = False,
    ) -> None:
        """Write the seed to `path`, encrypted under `passphrase`.

        Refuses to replace an existing file unless `overwrite` is set:
        losing a key file loses access.
        """
        ops = crypto.KDF_OPS if ops is None else ops
        mem = crypto.KDF_MEM if mem is None else mem
        salt = crypto.random_bytes(crypto.SALT_SIZE)
        key = crypto.stretch(passphrase, salt, ops, mem)
        nonce, ct = crypto.encrypt(key, self.seed, _KEYFILE_AAD)
        doc = {
            "v": 1,
            "public_key": crypto.encode_public_key(self.public_key),
            "kdf": "argon2id",
            "ops": ops,
            "mem": mem,
            "salt": _b64(salt),
            "nonce": _b64(nonce),
            "ct": _b64(ct),
        }
        path.parent.mkdir(parents=True, exist_ok=True)
        # Write beside the target, then move into place: the key file is
        # never half-written, and replacing it is atomic.
        target = path.with_name(path.name + ".new") if overwrite else path
        if overwrite:
            target.unlink(missing_ok=True)  # a leftover from an interrupted change
        try:
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            raise VaultError(f"key file already exists: {path}") from None
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(doc, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        if overwrite:
            os.replace(target, path)

    @classmethod
    def load(cls, path: Path, passphrase: str) -> Identity:
        doc = _read_keyfile(path)
        key = crypto.stretch(passphrase, _unb64(doc["salt"]), int(doc["ops"]), int(doc["mem"]))
        try:
            seed = crypto.decrypt(key, _unb64(doc["nonce"]), _unb64(doc["ct"]), _KEYFILE_AAD)
        except crypto.DecryptionError:
            raise BadPassphrase("wrong passphrase") from None
        return cls(seed)


def keyfile_public_key(path: Path) -> bytes:
    """The public key recorded in a key file; needs no passphrase."""
    return crypto.decode_public_key(_read_keyfile(path)["public_key"])


def _read_keyfile(path: Path) -> dict:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise VaultError(f"no key file at {path}; run `cairnvault keygen`") from None
    except ValueError as exc:
        raise VaultError(f"key file {path} is not valid JSON") from exc
    if not isinstance(doc, dict) or doc.get("v") != 1 or doc.get("kdf") != "argon2id":
        raise VaultError(f"key file {path} has an unsupported format")
    return doc


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _unb64(text: str) -> bytes:
    return base64.b64decode(text)
