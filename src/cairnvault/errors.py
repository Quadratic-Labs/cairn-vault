"""Exception hierarchy for CairnVault."""


class VaultError(Exception):
    """Base class for every CairnVault error."""


class BadPassphrase(VaultError):
    """The passphrase does not open the key file."""


class Rejected(VaultError):
    """An event breaks a rule of the store and is ignored by every client."""


class ConcurrentChange(VaultError):
    """An event we wrote was rejected where it landed in the log.

    Another writer changed the store between our last sync and our write
    (for example a key rotation). The operation had no effect; sync and
    try again.
    """


class StoreMismatch(VaultError):
    """The bucket does not hold the store this client pinned."""


class RollbackDetected(VaultError):
    """The bucket no longer matches history this client already verified."""


class NoAccess(VaultError):
    """The current identity holds no key for the vault."""


class NotFound(VaultError):
    """No user, vault or entry matches the reference."""


class Ambiguous(VaultError):
    """More than one user, vault or entry matches the reference."""
