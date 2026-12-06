"""
What the window asks of a store, with no Qt in it.

Every method runs on the worker's event loop and returns a `Snapshot`:
plain, immutable data the window may read from its own thread.
"""

from dataclasses import dataclass
from typing import Any

from cairnvault import session
from cairnvault.errors import BadPassphrase, VaultError
from cairnvault.identity import Identity, keyfile_public_key
from cairnvault.profile import Profile
from cairnvault.state import User
from cairnvault.store import EntryInfo, Store, VaultInfo

WRITER_ROLES = ("owner", "writer")


@dataclass(frozen=True)
class Snapshot:
    alias: str
    store_name: str
    #: Our name in the store; None when our key is not one of its users.
    user: str | None
    head: int
    #: False when the bucket could not be reached and this is the local copy.
    online: bool
    #: The vaults we hold a key for.
    vaults: tuple[VaultInfo, ...]
    entries: tuple[EntryInfo, ...]
    warnings: tuple[str, ...]
    names: dict[bytes, str]
    #: Our public key, a user of the store or not.
    me: bytes = b""
    admin: bool = False
    #: The store's current users.
    users: tuple[User, ...] = ()

    def writable(self) -> list[VaultInfo]:
        return [v for v in self.vaults if v.role in WRITER_ROLES]

    def name(self, pk: bytes) -> str:
        return self.names.get(pk, "(unknown)")


class Service:
    def __init__(self, profile: Profile):
        self.profile = profile
        self.store: Store | None = None
        self.alias = ""

    async def open(self, alias: str | None, passphrase: str | None) -> Snapshot:
        """
        Unlock the key and open a store.

        Args:
            alias: the configured store; None for the default one
            passphrase: None to use the key `cairnvault unlock` left in
                the OS keyring

        Raises:
            BadPassphrase: wrong passphrase, or no usable key in the keyring
        """
        config = self.profile.load(alias)
        identity = self._identity(passphrase)
        await self.close()
        self.store = Store(config.storage, config.cache_path, identity, config.store_id)
        self.alias = config.alias
        try:
            return await self.refresh()
        except BaseException:
            await self.close()
            raise

    def _identity(self, passphrase: str | None) -> Identity:
        if passphrase is not None:
            return Identity.load(self.profile.keyfile, passphrase)
        public_key = keyfile_public_key(self.profile.keyfile)
        seed = session.recall(self.profile.home)
        if seed is None or Identity(seed).public_key != public_key:
            raise BadPassphrase("the key is locked")
        return Identity(seed)

    async def close(self) -> None:
        store, self.store = self.store, None
        if store is not None:
            await store.close()

    async def refresh(self) -> Snapshot:
        """Sync with the bucket; fall back to the local copy if it is out of reach."""
        store = self._store()
        try:
            await store.sync()
            online = True
        except VaultError:
            raise  # a rollback or a foreign store: never paper over those
        except Exception:  # noqa: BLE001 - any storage failure means "offline"
            store.load_cache()
            online = False
        return self._snapshot(online)

    async def save(
        self, vault_id: bytes, fields: dict[str, Any], entry_id: bytes | None = None
    ) -> Snapshot:
        await self._store().put_entry(vault_id, fields, entry_id)
        return self._snapshot(True)

    async def delete(self, vault_id: bytes, entry_id: bytes) -> Snapshot:
        await self._store().delete_entry(vault_id, entry_id)
        return self._snapshot(True)

    async def create_vault(self, name: str) -> Snapshot:
        await self._store().create_vault(name)
        return self._snapshot(True)

    # -- users and members ----------------------------------------------------

    async def add_user(self, name: str, pk: bytes, admin: bool) -> Snapshot:
        await self._store().add_user(name, pk, admin=admin)
        return self._snapshot(True)

    async def set_admin(self, pk: bytes, admin: bool) -> Snapshot:
        await self._store().set_admin(pk, admin)
        return self._snapshot(True)

    async def remove_user(self, pk: bytes) -> Snapshot:
        await self._store().remove_user(pk)
        return self._snapshot(True)

    async def grant(self, vault_id: bytes, pk: bytes, role: str) -> Snapshot:
        await self._store().grant(vault_id, pk, role)
        return self._snapshot(True)

    async def revoke(self, vault_id: bytes, pk: bytes) -> Snapshot:
        await self._store().revoke(vault_id, pk)
        return self._snapshot(True)

    async def rotate(self, vault_id: bytes) -> Snapshot:
        await self._store().rotate(vault_id)
        return self._snapshot(True)

    def _store(self) -> Store:
        if self.store is None:
            raise VaultError("the store is locked")
        return self.store

    def _snapshot(self, online: bool) -> Snapshot:
        store = self._store()
        me = store.me
        return Snapshot(
            alias=self.alias,
            store_name=store.state.store_name,
            user=me.name if me else None,
            head=store.state.head,
            online=online,
            vaults=tuple(v for v in store.vaults() if v.name is not None),
            entries=tuple(store.entries()),
            warnings=tuple(store.warnings()),
            names={u.pk: store.user_name(u.pk) for u in store.users(include_removed=True)},
            me=store.identity.public_key if store.identity else b"",
            admin=bool(me and me.admin),
            users=tuple(store.users()),
        )
