"""A store: one team's users, vaults and entries, on one CairnDB log.

`Store` is the client. It syncs the log into a local cache, folds it
through the state machine, and offers the operations a password manager
needs. Secret values are encrypted and decrypted here and nowhere else;
the bucket and the cache only ever hold ciphertext.

Writing follows one path (`_submit`): sync, build a signed event anchored
to the verified head, check it against the local state, and put it as
the next commit with put-if-absent. If another writer took that number,
start over from the new head. An event therefore always lands exactly
where it was checked, so what we write is never rejected by other clients.

Commits are written through the storage API rather than CairnDB's
Committer: the Committer parses the commits that won a race, and a
malformed commit object planted in the bucket would make it fail.
"""

import asyncio
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Self

import msgpack
from cairndb import (
    CairnDB,
    Commit,
    Event,
    EventType,
    SchemaVersion,
    SequenceNumber,
    Timestamp,
)

from cairnvault import crypto, events
from cairnvault.cache import Cache
from cairnvault.errors import (
    Ambiguous,
    ConcurrentChange,
    NoAccess,
    NotFound,
    Rejected,
    RollbackDetected,
    StoreMismatch,
    VaultError,
)
from cairnvault.identity import Identity
from cairnvault.state import ROLES, Activity, Entry, State, User, Vault, Version

LOG_NAME = "vault"
MIN_ID_PREFIX = 4
MAX_WRITE_ATTEMPTS = 20

#: Entry fields the tools know about; an entry may carry others.
FIELDS = ("title", "username", "password", "url", "notes")
SEARCHED_FIELDS = ("title", "username", "url", "notes")


@dataclass(frozen=True)
class VaultInfo:
    id: bytes
    name: str | None  # None when this identity holds no key for the vault
    role: str | None
    epoch: int
    members: dict[bytes, str]
    rotation_pending: bool
    entry_count: int

    @property
    def label(self) -> str:
        return self.name if self.name is not None else f"({self.id.hex()[:8]})"


@dataclass(frozen=True)
class EntryInfo:
    vault: VaultInfo
    id: bytes
    #: Decrypted fields; None when the ciphertext does not open.
    fields: dict[str, Any] | None
    versions: int
    updated: str
    author: bytes
    #: Former members who may have kept the current password.
    exposed_to: tuple[bytes, ...] = ()

    def get(self, name: str) -> str:
        value = (self.fields or {}).get(name, "")
        return value if isinstance(value, str) else ""

    @property
    def title(self) -> str:
        return self.get("title") if self.fields is not None else "(unreadable)"

    @property
    def path(self) -> str:
        return f"{self.vault.label}/{self.title}"


@dataclass(frozen=True)
class VersionInfo:
    seq: SequenceNumber
    ts: str
    author: bytes
    deleted: bool
    fields: dict[str, Any] | None


class Store:
    def __init__(
        self,
        storage: dict[str, Any],
        cache_path: Path | str,
        identity: Identity | None = None,
        store_id: bytes | None = None,
    ):
        """
        Args:
            storage: CairnDB storage configuration (``{"type": ..., ...}``)
            cache_path: local SQLite file caching the log
            identity: who we are; None gives a read-only view of the
                public structure (users, vaults, activity)
            store_id: the store this client trusts. The bucket must hold
                exactly that store; None only when creating one.
        """
        self.db = CairnDB.configure({"storage": storage})
        self.storage = self.db.log(LOG_NAME).storage
        self.cache = Cache(cache_path)
        self.identity = identity
        self.store_id = store_id
        self.state = State()
        self._cache_loaded = False
        # One Store may be shared by concurrent tasks (a UI, say): folding
        # and writing each run one at a time.
        self._sync_lock = asyncio.Lock()
        self._write_lock = asyncio.Lock()
        self._keys: dict[tuple[bytes, int], bytes] = {}

    @classmethod
    async def create(
        cls,
        storage: dict[str, Any],
        cache_path: Path | str,
        identity: Identity,
        *,
        name: str,
        admin_name: str,
    ) -> Self:
        """Found a new store in an empty bucket; `identity` is its first admin."""
        store = cls(storage, cache_path, identity)
        try:
            await store.sync()
            if store.state.head:
                raise VaultError("the bucket already holds a log; refusing to create a store")
            try:
                await store._submit(events.GENESIS, {"name": name, "admin_name": admin_name})
            except Rejected:
                raise VaultError(
                    "another writer claimed the bucket first; use a fresh one"
                ) from None
            store.store_id = store.state.store_id
        except BaseException:
            await store.close()
            raise
        return store

    async def close(self) -> None:
        self._keys.clear()
        self.cache.close()
        await self.db.close()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        await self.close()

    # -- sync -----------------------------------------------------------------

    def load_cache(self) -> None:
        """Fold the locally cached log (idempotent). Enough to read offline."""
        if not self._cache_loaded:
            for number, raw in self.cache.commits():
                self.state.apply_commit(number, raw)
            self._cache_loaded = True
            if self.state.head:
                self._check_store()

    async def restore(self, *, dry_run: bool = False) -> tuple[int, int]:
        """
        Put back into the bucket the commits it lost, from the local copy.

        Works on an empty bucket and on one that lost its tail. The
        commits are the original signed bytes, so the result is the same
        store, with the same id. Needs no identity: nothing is decrypted.

        Every commit the bucket still holds must equal the local one;
        otherwise nothing is written.

        Returns:
            (commits already in the bucket, commits missing from it). With
            `dry_run` the missing ones are counted but not written.
        """
        self.load_cache()
        if not self.state.head:
            raise VaultError("the local copy is empty: there is nothing to restore from")
        async with self._sync_lock:
            missing: list[tuple[int, bytes]] = []
            for number, raw in self.cache.commits():
                remote = await self.storage.get_commit(number)
                if remote is None:
                    missing.append((number, raw))
                elif remote != raw:
                    raise RollbackDetected(
                        f"commit {number} in the bucket differs from the local copy; "
                        "refusing to mix two histories"
                    )
            if not dry_run:
                for number, raw in missing:
                    if not await self.storage.put_commit(number, raw):
                        raise VaultError(
                            f"commit {number} appeared in the bucket during the restore; "
                            "someone else is writing to it"
                        )
            return self.state.head - len(missing), len(missing)

    async def sync(self) -> int:
        """Bring the state up to the bucket's tail; returns new commit count.

        Raises:
            RollbackDetected: the bucket lost or changed history we verified
            StoreMismatch: the bucket holds another store, or none
        """
        async with self._sync_lock:
            return await self._sync()

    async def _sync(self) -> int:
        self.load_cache()
        get_commit = self.storage.get_commit
        head = self.state.head
        if head and await get_commit(head) != self.cache.get(head):
            raise RollbackDetected(
                f"commit {head} in the bucket differs from the one this client verified; "
                "the bucket was rolled back or rewritten"
            )
        fetched = 0
        while (raw := await get_commit(self.state.head + 1)) is not None:
            number = self.state.head + 1
            self.state.apply_commit(number, raw)
            self.cache.add(number, raw)
            fetched += 1
        if self.state.head or self.store_id is not None:
            self._check_store()
        return fetched

    def _check_store(self) -> None:
        found = self.state.store_id
        if found is None:
            raise StoreMismatch("the bucket holds no CairnVault store")
        if self.store_id is not None and found != self.store_id:
            raise StoreMismatch(
                f"the bucket holds store {found.hex()}, not the trusted {self.store_id.hex()}"
            )

    async def _submit(
        self, event_type: str, data: dict[str, Any] | Callable[[], dict[str, Any]]
    ) -> SequenceNumber:
        """Sign and append one event; returns where it landed.

        `data` may be a function: it is called after each sync, so that
        data depending on the state (a key epoch, say) is rebuilt when
        another writer got in first.

        Raises:
            Rejected: the event breaks a rule of the store; nothing is written
            ConcurrentChange: the log stayed too busy to get a commit in
        """
        me = self._me()
        async with self._write_lock:
            for _ in range(MAX_WRITE_ATTEMPTS):
                await self.sync()
                state = self.state
                payload = events.build(
                    me,
                    state.store_id or b"",
                    event_type,
                    data() if callable(data) else data,
                    (state.head, state.chain[state.head]),
                )
                seq = SequenceNumber(state.head + 1, 0)
                state.check(payload, seq)
                if await self._put_commit(seq.commit, event_type, payload):
                    await self.sync()
                    return seq
        raise ConcurrentChange(f"could not append {event_type}: the log is too busy, try again")

    async def _put_commit(self, number: int, event_type: str, payload: Any) -> bool:
        """Put one event as commit `number`; False if the number is taken."""
        event = Event(EventType(event_type), Timestamp.now(), payload, SchemaVersion("1"))
        commit = Commit(number, Timestamp.now(), (event,))
        return await self.storage.put_commit(number, commit.to_msgpack())

    def _me(self) -> Identity:
        if self.identity is None:
            raise VaultError("this operation needs an unlocked identity")
        return self.identity

    def _sid(self) -> bytes:
        if self.state.store_id is None:
            raise StoreMismatch("the store is not synced yet")
        return self.state.store_id

    # -- users ----------------------------------------------------------------

    @property
    def me(self) -> User | None:
        """Our user record, or None if this key is not (or no longer) a user."""
        if self.identity is None:
            return None
        user = self.state.users.get(self.identity.public_key)
        return user if user is not None and user.active else None

    def users(self, include_removed: bool = False) -> list[User]:
        found = [u for u in self.state.users.values() if include_removed or u.active]
        return sorted(found, key=lambda u: u.name.casefold())

    def user(self, ref: str | bytes) -> User:
        """Find an active user by name, public key text, or fingerprint."""
        active = self.users()
        if isinstance(ref, bytes):
            matches = [u for u in active if u.pk == ref]
        elif ref.startswith("cvpk-"):
            pk = crypto.decode_public_key(ref)
            matches = [u for u in active if u.pk == pk]
        else:
            matches = [u for u in active if u.name.casefold() == ref.casefold()] or [
                u for u in active if crypto.fingerprint(u.pk) == ref.lower()
            ]
        if not matches:
            raise NotFound(f"no active user {ref if isinstance(ref, str) else ref.hex()!r}")
        return matches[0]

    def user_name(self, pk: bytes) -> str:
        """Display name of `pk`, marking removed and unknown keys."""
        user = self.state.users.get(pk)
        if user is None:
            return f"?{crypto.fingerprint(pk)}"
        return user.name if user.active else f"{user.name} (removed)"

    async def add_user(self, name: str, pk: bytes, *, admin: bool = False) -> None:
        await self._submit(events.USER_ADD, {"pk": pk, "name": name, "admin": admin})

    async def set_admin(self, ref: str | bytes, admin: bool) -> None:
        await self.sync()
        await self._submit(events.USER_SET_ADMIN, {"pk": self.user(ref).pk, "admin": admin})

    async def remove_user(self, ref: str | bytes) -> list[VaultInfo]:
        """Remove a user from the store and from every vault.

        Vault keys the user held are replaced where we own the vault.
        Returns the vaults still awaiting rotation by one of their owners.
        """
        await self.sync()
        pk = self.user(ref).pk
        await self._submit(events.USER_REMOVE, {"pk": pk})
        await self._rotate_pending()
        return [v for v in self.vaults() if v.rotation_pending]

    # -- vaults ---------------------------------------------------------------

    def vaults(self) -> list[VaultInfo]:
        infos = [self._vault_info(v) for v in self.state.vaults.values()]
        return sorted(infos, key=lambda v: (v.name is None, v.label.casefold()))

    def vault(self, ref: str | bytes) -> VaultInfo:
        """Find a vault by name or by a prefix of its id."""
        return self._vault_info(self._find_vault(ref))

    def _find_vault(self, ref: str | bytes) -> Vault:
        vaults = self.state.vaults
        if isinstance(ref, bytes):
            if ref not in vaults:
                raise NotFound(f"no vault {ref.hex()}")
            return vaults[ref]
        by_name = [
            v for v in vaults.values()
            if (self._vault_name(v) or "").casefold() == ref.casefold()
        ]  # fmt: skip
        matches = by_name or [
            v for v in vaults.values()
            if len(ref) >= MIN_ID_PREFIX and v.id.hex().startswith(ref.lower())
        ]  # fmt: skip
        if not matches:
            raise NotFound(f"no vault {ref!r}")
        if len(matches) > 1:
            ids = ", ".join(v.id.hex()[:8] for v in matches)
            raise Ambiguous(f"several vaults match {ref!r}; use an id: {ids}")
        return matches[0]

    def _vault_info(self, vault: Vault) -> VaultInfo:
        pk = self.identity.public_key if self.identity else None
        return VaultInfo(
            id=vault.id,
            name=self._vault_name(vault),
            role=vault.members.get(pk) if pk else None,
            epoch=vault.epoch,
            members=dict(vault.members),
            rotation_pending=vault.rotation_pending,
            entry_count=sum(1 for e in vault.entries.values() if e.live),
        )

    def _vault_name(self, vault: Vault) -> str | None:
        epoch, nonce, ct = vault.meta
        try:
            key = self._vault_key(vault, epoch)
            meta = msgpack.unpackb(
                crypto.decrypt(key, nonce, ct, events.meta_aad(self._sid(), vault.id, epoch)),
                raw=False,
            )
            name = meta["name"]
        except Exception:  # noqa: BLE001
            return None
        return name if isinstance(name, str) else None

    def _vault_key(self, vault: Vault, epoch: int | None = None) -> bytes:
        """The vault key of `epoch` (default: current).

        We unseal the newest key wrapped to us and walk the chain of
        previous keys back. A former member still reaches the epochs they
        once held, exactly as their kept copy of the key would.
        """
        epoch = vault.epoch if epoch is None else epoch
        if (key := self._keys.get((vault.id, epoch))) is not None:
            return key
        if self.identity is None:
            raise NoAccess("no identity is unlocked")
        pk, sid = self.identity.public_key, self._sid()
        newest = next((e for e in reversed(vault.epochs) if pk in e.wraps), None)
        if newest is None or newest.number < epoch:
            raise NoAccess(f"you hold no key for vault {vault.id.hex()[:8]}")
        try:
            number = newest.number
            key = events.unwrap_key(self.identity, newest.wraps[pk], sid, vault.id, number)
            self._keys[(vault.id, number)] = key
            while number > epoch:
                previous = vault.epochs[number - 1].previous
                assert previous is not None
                aad = events.previous_key_aad(sid, vault.id, number)
                key = crypto.decrypt(key, *previous, aad)
                number -= 1
                self._keys[(vault.id, number)] = key
        except crypto.DecryptionError as exc:
            raise NoAccess(
                f"the key of vault {vault.id.hex()[:8]} wrapped to you does not open ({exc})"
            ) from exc
        return key

    async def create_vault(self, name: str) -> bytes:
        """Create a vault we own; returns its id."""
        me = self._me()
        await self.sync()
        sid = self._sid()
        vault_id = crypto.random_bytes(16)
        key = crypto.random_bytes(crypto.KEY_SIZE)
        meta = msgpack.packb({"name": name}, use_bin_type=True)
        nonce, ct = crypto.encrypt(key, meta, events.meta_aad(sid, vault_id, 1))
        await self._submit(
            events.VAULT_CREATE,
            {
                "vault": vault_id,
                "wrap": events.wrap_key(me.public_key, sid, vault_id, 1, key),
                "meta": [nonce, ct],
            },
        )
        return vault_id

    async def grant(self, vault_ref: str | bytes, user_ref: str | bytes, role: str) -> None:
        """Give a user a role in a vault (or change it), with the current key."""
        if role not in ROLES:
            raise VaultError(f"role must be one of {', '.join(ROLES)}")
        await self.sync()
        vault, user = self._find_vault(vault_ref), self.user(user_ref)
        await self._ensure_rotated(vault)

        def data() -> dict[str, Any]:
            key, epoch = self._current_key(vault)
            return {
                "vault": vault.id,
                "pk": user.pk,
                "role": role,
                "epoch": epoch,
                "wrap": events.wrap_key(user.pk, self._sid(), vault.id, epoch, key),
            }

        await self._submit(events.VAULT_GRANT, data)

    async def revoke(self, vault_ref: str | bytes, user_ref: str | bytes) -> None:
        """Remove a member from a vault, then replace the vault key.

        The former member may have kept everything they could read:
        `exposed()` lists the entries whose password should now change.
        """
        await self.sync()
        vault = self._find_vault(vault_ref)
        # A removed user is no longer "active", so look the member up directly.
        pk = user_ref if isinstance(user_ref, bytes) else self.user(user_ref).pk
        await self._submit(events.VAULT_REVOKE, {"vault": vault.id, "pk": pk})
        if vault.rotation_pending and self._my_role(vault) == "owner":
            await self.rotate(vault.id)

    async def rotate(self, vault_ref: str | bytes) -> None:
        """Replace the vault key with a fresh one wrapped to current members."""
        await self.sync()
        vault = self._find_vault(vault_ref)
        sid = self._sid()
        new_key = crypto.random_bytes(crypto.KEY_SIZE)

        def data() -> dict[str, Any]:
            epoch = vault.epoch + 1
            aad = events.previous_key_aad(sid, vault.id, epoch)
            nonce, ct = crypto.encrypt(new_key, self._vault_key(vault), aad)
            wraps = [
                [pk, events.wrap_key(pk, sid, vault.id, epoch, new_key)]
                for pk in sorted(vault.members)
            ]
            return {"vault": vault.id, "epoch": epoch, "wraps": wraps, "prev": [nonce, ct]}

        await self._submit(events.VAULT_ROTATE, data)

    def _current_key(self, vault: Vault) -> tuple[bytes, int]:
        """The key to encrypt new data with, and its epoch."""
        if vault.rotation_pending:
            # A member left since we last looked: their key must go first.
            raise ConcurrentChange(
                f"a member just left vault {self._vault_info(vault).label}; try again"
            )
        return self._vault_key(vault), vault.epoch

    def _my_role(self, vault: Vault) -> str | None:
        return vault.members.get(self._me().public_key)

    async def _rotate_pending(self) -> None:
        for vault in list(self.state.vaults.values()):
            if vault.rotation_pending and self._my_role(vault) == "owner":
                await self.rotate(vault.id)

    async def _ensure_rotated(self, vault: Vault) -> None:
        """Never encrypt new data under a key a former member holds."""
        if not vault.rotation_pending:
            return
        if self._my_role(vault) != "owner":
            raise VaultError(
                f"vault {self._vault_info(vault).label} awaits a key rotation after a member "
                "left; ask one of its owners to run `cairnvault vault rotate`"
            )
        await self.rotate(vault.id)

    # -- entries --------------------------------------------------------------

    async def put_entry(
        self, vault_ref: str | bytes, fields: dict[str, Any], entry_id: bytes | None = None
    ) -> bytes:
        """Write a new entry, or a new version of `entry_id`; returns the id."""
        await self.sync()
        vault = self._find_vault(vault_ref)
        await self._ensure_rotated(vault)
        new_id = entry_id or crypto.random_bytes(16)
        plaintext = msgpack.packb(fields, use_bin_type=True)

        def data() -> dict[str, Any]:
            key, epoch = self._current_key(vault)
            aad = events.entry_aad(self._sid(), vault.id, new_id, epoch)
            nonce, ct = crypto.encrypt(key, plaintext, aad)
            return {"vault": vault.id, "entry": new_id, "epoch": epoch, "sealed": [nonce, ct]}

        await self._submit(events.ENTRY_PUT, data)
        return new_id

    async def delete_entry(self, vault_ref: str | bytes, entry_id: bytes) -> None:
        """Delete an entry. Its history stays in the log."""
        await self.sync()
        vault = self._find_vault(vault_ref)
        await self._submit(events.ENTRY_DELETE, {"vault": vault.id, "entry": entry_id})

    def entries(self, vault_ref: str | bytes | None = None) -> list[EntryInfo]:
        """Live entries of one vault, or of every vault we hold a key for."""
        if vault_ref is not None:
            vaults = [self._find_vault(vault_ref)]
            self._vault_key(vaults[0])  # raise NoAccess rather than list nothing
        else:
            vaults = [v for v in self.state.vaults.values() if self._readable(v)]
        found = [
            self._entry_info(vault, entry)
            for vault in vaults
            for entry in vault.entries.values()
            if entry.live
        ]
        return sorted(found, key=lambda e: e.path.casefold())

    def search(self, query: str) -> list[EntryInfo]:
        """Entries whose title, username, URL or notes contain `query`."""
        needle = query.casefold()
        return [
            e for e in self.entries()
            if any(needle in e.get(f).casefold() for f in SEARCHED_FIELDS)
        ]  # fmt: skip

    def entry(self, ref: str) -> EntryInfo:
        """Find one live entry by ``vault/title``, title, or id prefix."""
        candidates = self.entries()
        matches = [e for e in candidates if e.title.casefold() == ref.casefold()]
        if not matches and "/" in ref:
            vault_ref, _, title = ref.partition("/")
            try:
                vault_id = self._find_vault(vault_ref).id
            except NotFound:
                vault_id = None
            matches = [
                e for e in candidates
                if e.vault.id == vault_id and e.title.casefold() == title.casefold()
            ]  # fmt: skip
        if not matches and len(ref) >= MIN_ID_PREFIX:
            matches = [e for e in candidates if e.id.hex().startswith(ref.lower())]
        if not matches:
            raise NotFound(f"no entry {ref!r}")
        if len(matches) > 1:
            listing = ", ".join(f"{e.path} [{e.id.hex()[:8]}]" for e in matches)
            raise Ambiguous(f"several entries match {ref!r}: {listing}")
        return matches[0]

    def history(self, vault_ref: str | bytes, entry_id: bytes) -> list[VersionInfo]:
        """Every version of an entry, oldest first, deleted entries included."""
        vault = self._find_vault(vault_ref)
        entry = vault.entries.get(entry_id)
        if entry is None:
            raise NotFound(f"no entry {entry_id.hex()[:8]} in that vault")
        return [
            VersionInfo(v.seq, v.ts, v.author, v.deleted, self._open(vault, entry.id, v))
            for v in entry.versions
        ]

    def exposed(self, vault_ref: str | bytes | None = None) -> list[EntryInfo]:
        """Entries whose password a former member may still hold.

        An entry is exposed when its current password is the one that was
        current when a member was removed. Changing the password clears it.
        """
        return [e for e in self.entries(vault_ref) if e.exposed_to]

    def activity(self) -> list[Activity]:
        return list(self.state.activity)

    def warnings(self) -> list[str]:
        """What in the store's structure puts access at risk."""
        found = []
        admins = [u for u in self.users() if u.admin]
        if len(admins) == 1:
            found.append(
                f"{admins[0].name} is the only admin: if that key is lost, "
                "no user can be added or removed again"
            )
        for vault in self.vaults():
            if vault.rotation_pending:
                found.append(f"vault {vault.label} awaits a key rotation by one of its owners")
            owners = [pk for pk, role in vault.members.items() if role == "owner"]
            if len(owners) == 1:
                found.append(
                    f"vault {vault.label} has a single owner ({self.user_name(owners[0])}): "
                    "if that key is lost, nobody can grant access to it again"
                )
        return found

    def _readable(self, vault: Vault) -> bool:
        try:
            self._vault_key(vault)
        except NoAccess:
            return False
        return True

    def _open(self, vault: Vault, entry_id: bytes, version: Version) -> dict[str, Any] | None:
        """Decrypt one version; None for tombstones and unreadable data."""
        if version.deleted:
            return None
        try:
            key = self._vault_key(vault, version.epoch)
            aad = events.entry_aad(self._sid(), vault.id, entry_id, version.epoch)
            fields = msgpack.unpackb(crypto.decrypt(key, version.nonce, version.ct, aad), raw=False)
        except Exception:  # noqa: BLE001
            return None
        return fields if isinstance(fields, dict) else None

    def _entry_info(self, vault: Vault, entry: Entry) -> EntryInfo:
        current = entry.current
        fields = self._open(vault, entry.id, current)
        return EntryInfo(
            vault=self._vault_info(vault),
            id=entry.id,
            fields=fields,
            versions=len(entry.versions),
            updated=current.ts,
            author=current.author,
            exposed_to=self._exposed_to(vault, entry, fields),
        )

    def _exposed_to(
        self, vault: Vault, entry: Entry, fields: dict[str, Any] | None
    ) -> tuple[bytes, ...]:
        password = (fields or {}).get("password")
        if not password or not vault.revocations:
            return ()
        exposed: list[bytes] = []
        for revocation in vault.revocations:
            before = [v for v in entry.versions if v.seq < revocation.seq]
            if not before or before[-1].deleted:
                continue
            seen = self._open(vault, entry.id, before[-1])
            same = seen is not None and seen.get("password") == password
            if same and revocation.pk not in exposed:
                exposed.append(revocation.pk)
        return tuple(exposed)
