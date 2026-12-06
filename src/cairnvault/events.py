"""The signed event envelope, and the contexts that bind ciphertexts.

A CairnDB event's payload is ``{"body": bytes, "sig": bytes}``. The body
is a msgpack map and is signed as the exact bytes stored, so no
canonical re-encoding is ever needed::

    {"v": 1,
     "store":  store id (empty in the genesis event),
     "type":   event type,
     "signer": Ed25519 public key,
     "anchor": [commit number, chain hash] the signer had verified,
     "nonce":  8 random bytes (makes every event unique),
     "ts":     signer's clock, informational,
     "data":   type-specific map}

The anchor commits the signer to the history it saw: an event is valid
only on a log whose commits up to the anchor hash to the same value.
"""

import struct
from datetime import UTC, datetime
from typing import Any

import msgpack

from cairnvault import crypto
from cairnvault.identity import Identity

VERSION = 1
SIGN_CONTEXT = b"cairnvault-event-v1\x00"
ZERO_HASH = bytes(32)

GENESIS = "store.genesis"
USER_ADD = "user.add"
USER_REMOVE = "user.remove"
USER_SET_ADMIN = "user.set_admin"
VAULT_CREATE = "vault.create"
VAULT_GRANT = "vault.grant"
VAULT_REVOKE = "vault.revoke"
VAULT_ROTATE = "vault.rotate"
ENTRY_PUT = "entry.put"
ENTRY_DELETE = "entry.delete"


def build(
    identity: Identity,
    store_id: bytes,
    event_type: str,
    data: dict[str, Any],
    anchor: tuple[int, bytes],
) -> dict[str, bytes]:
    """Build and sign an event payload."""
    body = msgpack.packb(
        {
            "v": VERSION,
            "store": store_id,
            "type": event_type,
            "signer": identity.public_key,
            "anchor": [anchor[0], anchor[1]],
            "nonce": crypto.random_bytes(8),
            "ts": datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "data": data,
        },
        use_bin_type=True,
    )
    return {"body": body, "sig": identity.sign(SIGN_CONTEXT + body)}


def event_id(body: bytes) -> bytes:
    """Identity of an event; the genesis event's id is the store id."""
    return crypto.digest(b"cv-event", body)


def chain_hash(previous: bytes, number: int, commit: bytes) -> bytes:
    """Hash of the log through commit `number`, over the stored bytes."""
    return crypto.digest(b"cv-chain", previous, struct.pack(">Q", number), commit)


# -- vault keys ---------------------------------------------------------------


def wrap_key(pk: bytes, store_id: bytes, vault_id: bytes, epoch: int, key: bytes) -> bytes:
    """Seal a vault key to `pk`, naming inside the box what the key is for."""
    inner = msgpack.packb({"s": store_id, "v": vault_id, "e": epoch, "k": key}, use_bin_type=True)
    return crypto.seal(pk, inner)


def unwrap_key(
    identity: Identity, sealed: bytes, store_id: bytes, vault_id: bytes, epoch: int
) -> bytes:
    """Open a wrapped vault key; refuse one that was made for another place."""
    try:
        inner = msgpack.unpackb(identity.unseal(sealed), raw=False)
        key = inner["k"]
        context = (inner["s"], inner["v"], inner["e"])
    except crypto.DecryptionError:
        raise
    except Exception as exc:
        raise crypto.DecryptionError("wrapped key is malformed") from exc
    if context != (store_id, vault_id, epoch) or not isinstance(key, bytes) or len(key) != 32:
        raise crypto.DecryptionError("wrapped key belongs to another vault or epoch")
    return key


# -- associated data ----------------------------------------------------------


def entry_aad(store_id: bytes, vault_id: bytes, entry_id: bytes, epoch: int) -> bytes:
    return b"cv-entry\x00" + store_id + vault_id + entry_id + struct.pack(">Q", epoch)


def meta_aad(store_id: bytes, vault_id: bytes, epoch: int) -> bytes:
    return b"cv-meta\x00" + store_id + vault_id + struct.pack(">Q", epoch)


def previous_key_aad(store_id: bytes, vault_id: bytes, epoch: int) -> bytes:
    """For epoch `epoch - 1`'s key, encrypted under epoch `epoch`'s key."""
    return b"cv-prev\x00" + store_id + vault_id + struct.pack(">Q", epoch)
