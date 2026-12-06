"""Keep the identity unlocked between commands, in the OS keyring.

`cairnvault unlock` stores the seed in the operating system's credential
store (Windows Credential Manager, the Secret Service on Linux, the macOS
Keychain) with an expiry time; later commands read it instead of asking
for the passphrase. While unlocked, the seed is as safe as the desktop
session: anything running as the user can ask the keyring for it.

Needs the optional `keyring` package and a keyring backend; without
either, every command asks for the passphrase.
"""

import base64
import json
import time
from pathlib import Path

from cairnvault.errors import VaultError

SERVICE = "cairnvault"


def _keyring():
    try:
        import keyring
        import keyring.errors
    except ImportError:
        return None
    return keyring


def _account(home: Path) -> str:
    return str(home.resolve())


def remember(home: Path, seed: bytes, ttl_seconds: float) -> None:
    keyring = _keyring()
    if keyring is None:
        raise VaultError("unlock needs the `keyring` package: pip install 'cairnvault[keyring]'")
    doc = {"seed": base64.b64encode(seed).decode(), "expires": time.time() + ttl_seconds}
    try:
        keyring.set_password(SERVICE, _account(home), json.dumps(doc))
    except keyring.errors.KeyringError as exc:
        raise VaultError(f"no usable OS keyring: {exc}") from exc


def recall(home: Path) -> bytes | None:
    """The remembered seed, or None when absent, expired or unavailable."""
    keyring = _keyring()
    if keyring is None:
        return None
    try:
        raw = keyring.get_password(SERVICE, _account(home))
        if raw is None:
            return None
        doc = json.loads(raw)
        if time.time() >= float(doc["expires"]):
            forget(home)
            return None
        return base64.b64decode(doc["seed"])
    except Exception:  # noqa: BLE001
        return None


def forget(home: Path) -> bool:
    """Drop the remembered seed; True if there was one."""
    keyring = _keyring()
    if keyring is None:
        return False
    try:
        keyring.delete_password(SERVICE, _account(home))
    except Exception:  # noqa: BLE001
        return False
    return True
