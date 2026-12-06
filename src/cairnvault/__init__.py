"""CairnVault: a shared password manager on CairnDB, with no server.

Secrets are encrypted on the client; the bucket only holds ciphertext
and signed events. See `cairnvault.store.Store` for the library API and
`cairnvault.state` for the rules every client enforces at replay.
"""

from cairnvault.errors import (
    Ambiguous,
    BadPassphrase,
    ConcurrentChange,
    NoAccess,
    NotFound,
    Rejected,
    RollbackDetected,
    StoreMismatch,
    VaultError,
)
from cairnvault.identity import Identity
from cairnvault.store import EntryInfo, Store, VaultInfo, VersionInfo

__all__ = [
    "Ambiguous",
    "BadPassphrase",
    "ConcurrentChange",
    "EntryInfo",
    "Identity",
    "NoAccess",
    "NotFound",
    "Rejected",
    "RollbackDetected",
    "Store",
    "StoreMismatch",
    "VaultError",
    "VaultInfo",
    "VersionInfo",
]
