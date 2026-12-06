"""Cryptographic primitives, all from libsodium (PyNaCl).

- signatures: Ed25519
- key wrapping: X25519 sealed boxes, to the Ed25519 key converted to X25519
- symmetric encryption: XChaCha20-Poly1305 with associated data
- hashing: BLAKE2b-256, domain-separated and length-prefixed
- passphrase stretching: Argon2id

Nothing here is specific to the store format.
"""

import base64
import hashlib
import secrets
import struct

from nacl import bindings as sodium
from nacl import pwhash
from nacl.exceptions import BadSignatureError, CryptoError
from nacl.public import SealedBox
from nacl.signing import SigningKey, VerifyKey

KEY_SIZE = 32
NONCE_SIZE = sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES  # 24
PUBLIC_KEY_SIZE = 32
SIGNATURE_SIZE = 64
SALT_SIZE = pwhash.argon2id.SALTBYTES

KDF_OPS = pwhash.argon2id.OPSLIMIT_MODERATE
KDF_MEM = pwhash.argon2id.MEMLIMIT_MODERATE

_PK_PREFIX = "cvpk-"


class DecryptionError(Exception):
    """Authentication failed: wrong key, wrong context, or altered data."""


def random_bytes(n: int) -> bytes:
    return secrets.token_bytes(n)


def digest(person: bytes, *parts: bytes) -> bytes:
    """BLAKE2b-256 of length-prefixed `parts`, personalised by `person`."""
    h = hashlib.blake2b(digest_size=32, person=person)
    for part in parts:
        h.update(struct.pack(">Q", len(part)))
        h.update(part)
    return h.digest()


# -- signatures ---------------------------------------------------------------


def public_key(seed: bytes) -> bytes:
    return bytes(SigningKey(seed).verify_key)


def sign(seed: bytes, message: bytes) -> bytes:
    return SigningKey(seed).sign(message).signature


def verify(pk: bytes, message: bytes, signature: bytes) -> bool:
    try:
        VerifyKey(pk).verify(message, signature)
    except BadSignatureError, CryptoError, ValueError, TypeError:
        return False
    return True


# -- key wrapping -------------------------------------------------------------


def seal(pk: bytes, plaintext: bytes) -> bytes:
    """Encrypt `plaintext` so that only the holder of `pk`'s seed reads it."""
    return SealedBox(VerifyKey(pk).to_curve25519_public_key()).encrypt(plaintext)


def unseal(seed: bytes, sealed: bytes) -> bytes:
    try:
        return SealedBox(SigningKey(seed).to_curve25519_private_key()).decrypt(sealed)
    except (CryptoError, ValueError, TypeError) as exc:
        raise DecryptionError("sealed box does not open") from exc


# -- symmetric encryption -----------------------------------------------------


def encrypt(key: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    """Return (nonce, ciphertext). The nonce is random; 192 bits never repeat."""
    nonce = random_bytes(NONCE_SIZE)
    ct = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(plaintext, aad, nonce, key)
    return nonce, ct


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    try:
        return sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(ciphertext, aad, nonce, key)
    except (CryptoError, ValueError, TypeError) as exc:
        raise DecryptionError("ciphertext does not authenticate") from exc


# -- passphrases --------------------------------------------------------------


def stretch(passphrase: str, salt: bytes, ops: int, mem: int) -> bytes:
    return pwhash.argon2id.kdf(
        KEY_SIZE, passphrase.encode("utf-8"), salt, opslimit=ops, memlimit=mem
    )


# -- public keys as text ------------------------------------------------------


def encode_public_key(pk: bytes) -> str:
    """Text form for exchange out of band; carries a 4-byte checksum."""
    check = digest(b"cv-pk-check", pk)[:4]
    return _PK_PREFIX + base64.b32encode(pk + check).decode().rstrip("=").lower()


def decode_public_key(text: str) -> bytes:
    text = text.strip()
    if not text.startswith(_PK_PREFIX):
        raise ValueError(f"not a CairnVault public key (expected {_PK_PREFIX}...)")
    body = text[len(_PK_PREFIX) :].upper()
    try:
        raw = base64.b32decode(body + "=" * (-len(body) % 8))
    except ValueError as exc:
        raise ValueError("public key is not valid base32") from exc
    if len(raw) != PUBLIC_KEY_SIZE + 4:
        raise ValueError("public key has the wrong length")
    pk, check = raw[:PUBLIC_KEY_SIZE], raw[PUBLIC_KEY_SIZE:]
    if digest(b"cv-pk-check", pk)[:4] != check:
        raise ValueError("public key checksum does not match (typo?)")
    return pk


def fingerprint(pk: bytes) -> str:
    """Short display form of a public key. Not a security boundary."""
    return encode_public_key(pk)[len(_PK_PREFIX) :][:10]


# -- recovery keys as text ----------------------------------------------------

_SK_PREFIX = "cvsk"
_SK_GROUP = 4


def encode_recovery_key(seed: bytes) -> str:
    """
    The seed in a form to write on paper: 14 groups of 4 characters.

    Base32 uses the letters and the digits 2 to 7, so 0, 1, 8 and 9 never
    appear. A 3-byte checksum catches copying mistakes.
    """
    check = digest(b"cv-sk-check", seed)[:3]
    body = base64.b32encode(seed + check).decode()  # 35 bytes: 56 characters, no padding
    groups = [body[i : i + _SK_GROUP] for i in range(0, len(body), _SK_GROUP)]
    return "-".join([_SK_PREFIX, *groups])


def decode_recovery_key(text: str) -> bytes:
    """Read a recovery key back; case, spaces, dashes and line breaks are free."""
    body = "".join(ch for ch in text.upper() if ch.isalnum())
    body = body.removeprefix(_SK_PREFIX.upper())
    if len(body) != 56:
        raise ValueError(f"a recovery key has 56 characters after 'cvsk', got {len(body)}")
    try:
        raw = base64.b32decode(body)
    except ValueError:
        raise ValueError(
            "the recovery key holds a character that is never used (0, 1, 8 or 9?)"
        ) from None
    seed, check = raw[:KEY_SIZE], raw[KEY_SIZE:]
    if digest(b"cv-sk-check", seed)[:3] != check:
        raise ValueError("the recovery key checksum does not match (copying mistake?)")
    return seed
