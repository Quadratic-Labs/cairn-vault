"""The store's state machine: every client folds the log through it.

There is no server, so nothing stops a holder of bucket credentials from
appending arbitrary events. Access control is therefore enforced here, at
replay: each event is checked against the state built from the events
before it, and an event that fails is ignored. The log is totally
ordered and the rules are deterministic, so every honest client reaches
the same state.

Rules, in short:

- the first event of commit 1 is the genesis; its hash is the store id
- every other event is signed by an active user of the store
- store admins manage users; each vault's owners manage its members
- only owners and writers of a vault write its entries
- wrapped keys and ciphertexts name the vault key epoch they use, and are
  rejected once that epoch is no longer current

Nothing in this module decrypts anything: it runs identically for
members and non-members of a vault.
"""

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import msgpack
from cairndb import Commit, SequenceNumber

from cairnvault import crypto, events
from cairnvault.errors import Rejected

ROLES = ("reader", "writer", "owner")
WRITE_ROLES = ("writer", "owner")

MAX_BODY_SIZE = 2 * 1024 * 1024
MAX_CIPHERTEXT_SIZE = 1024 * 1024
ID_SIZE = 16
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$")

Apply = Callable[[], None]


# -- state --------------------------------------------------------------------


@dataclass
class User:
    pk: bytes
    name: str
    admin: bool
    added: SequenceNumber
    removed: SequenceNumber | None = None

    @property
    def active(self) -> bool:
        return self.removed is None


@dataclass(frozen=True)
class Version:
    """One write of an entry. `deleted` marks a tombstone (no ciphertext)."""

    seq: SequenceNumber
    ts: str
    author: bytes
    epoch: int
    nonce: bytes = b""
    ct: bytes = b""
    deleted: bool = False


@dataclass
class Entry:
    id: bytes
    versions: list[Version]

    @property
    def current(self) -> Version:
        return self.versions[-1]

    @property
    def live(self) -> bool:
        return not self.current.deleted


@dataclass
class Epoch:
    """One generation of a vault key.

    `wraps` holds the key sealed to each member. `previous` holds the
    preceding epoch's key encrypted under this one, so a member holding
    the current key reads the whole history.
    """

    number: int
    wraps: dict[bytes, bytes]
    previous: tuple[bytes, bytes] | None = None


@dataclass(frozen=True)
class Revocation:
    seq: SequenceNumber
    pk: bytes


@dataclass
class Vault:
    id: bytes
    meta: tuple[int, bytes, bytes]  # (epoch, nonce, ciphertext) of the name
    members: dict[bytes, str]
    epochs: list[Epoch]
    entries: dict[bytes, Entry] = field(default_factory=dict)
    revocations: list[Revocation] = field(default_factory=list)
    #: A member left and the key they hold has not been replaced yet.
    rotation_pending: bool = False

    @property
    def epoch(self) -> int:
        return len(self.epochs)

    def owners(self) -> list[bytes]:
        return [pk for pk, role in self.members.items() if role == "owner"]

    def sole_owner(self, pk: bytes) -> bool:
        return self.owners() == [pk]


@dataclass
class Activity:
    """What happened to one event of the log, accepted or not."""

    seq: SequenceNumber
    type: str = "?"
    signer: bytes | None = None
    ts: str = ""
    ok: bool = False
    reason: str = ""
    vault: bytes | None = None
    entry: bytes | None = None
    subject: bytes | None = None  # the user an event is about
    id: bytes | None = None


class State:
    def __init__(self) -> None:
        self.store_id: bytes | None = None
        self.store_name: str = ""
        self.users: dict[bytes, User] = {}
        self.vaults: dict[bytes, Vault] = {}
        #: chain[n] is the hash of the log through commit n; chain[0] is zero.
        self.chain: list[bytes] = [events.ZERO_HASH]
        #: Ids of accepted events, to refuse replays.
        self.seen: set[bytes] = set()
        #: Rejection reason of correctly signed events that broke a rule.
        self.rejections: dict[bytes, str] = {}
        self.activity: list[Activity] = []

    @property
    def head(self) -> int:
        """Number of the last commit folded in (0 = nothing yet)."""
        return len(self.chain) - 1

    # -- folding ------------------------------------------------------------

    def apply_commit(self, number: int, raw: bytes) -> None:
        """Fold commit `number` in. Never raises on bad content."""
        if number != self.head + 1:
            raise ValueError(f"expected commit {self.head + 1}, got {number}")
        try:
            payloads: list[Any] = [e.payload for e in Commit.from_msgpack(raw).events]
        except Exception:  # noqa: BLE001
            payloads = []
            self.activity.append(
                Activity(SequenceNumber(number, 0), reason="unreadable commit object")
            )
        for index, payload in enumerate(payloads):
            # Positions come from the bucket's key, never from the content.
            act = Activity(SequenceNumber(number, index))
            self.activity.append(act)
            try:
                apply = self._validate(payload, act)
            except Rejected as exc:
                act.reason = str(exc)
                if act.id is not None and act.id not in self.seen:
                    self.rejections.setdefault(act.id, act.reason)
                continue
            apply()
            assert act.id is not None
            self.seen.add(act.id)
            act.ok = True
        self.chain.append(events.chain_hash(self.chain[-1], number, raw))

    def check(self, payload: dict[str, Any], seq: SequenceNumber) -> bytes:
        """Would `payload` be accepted at `seq`? Returns its id, or raises
        Rejected. Changes nothing."""
        act = Activity(seq)
        self._validate(payload, act)
        assert act.id is not None
        return act.id

    # -- validation ---------------------------------------------------------

    def _validate(self, payload: Any, act: Activity) -> Apply:
        try:
            return self._validate_unsafe(payload, act)
        except Rejected:
            raise
        except Exception as exc:  # hostile input must never crash a client
            raise Rejected(f"malformed event ({type(exc).__name__})") from exc

    def _validate_unsafe(self, payload: Any, act: Activity) -> Apply:
        _need(isinstance(payload, dict), "payload is not a map")
        raw = _bytes(payload, "body", max_size=MAX_BODY_SIZE)
        sig = _bytes(payload, "sig", size=crypto.SIGNATURE_SIZE)
        body = msgpack.unpackb(raw, raw=False)
        _need(isinstance(body, dict), "body is not a map")
        _need(body.get("v") == events.VERSION, "unsupported event version")

        signer = _bytes(body, "signer", size=crypto.PUBLIC_KEY_SIZE)
        _need(crypto.verify(signer, events.SIGN_CONTEXT + raw, sig), "bad signature")
        # From here on the event is authentic: `signer` wrote exactly `raw`.
        act.id = events.event_id(raw)
        act.signer = signer
        act.type = _str(body, "type", max_size=64)
        act.ts = _str(body, "ts", max_size=40)
        _need(act.id not in self.seen, "replayed event")

        anchor = body.get("anchor")
        _need(isinstance(anchor, list) and len(anchor) == 2, "malformed anchor")
        anchor_commit, anchor_hash = anchor
        _need(_is_int(anchor_commit) and isinstance(anchor_hash, bytes), "malformed anchor")
        _need(
            0 <= anchor_commit < act.seq.commit
            and anchor_commit <= self.head
            and self.chain[anchor_commit] == anchor_hash,
            "anchor does not match this log's history",
        )

        data = body.get("data")
        _need(isinstance(data, dict), "data is not a map")
        store = _bytes(body, "store", max_size=32)

        if act.type == events.GENESIS:
            _need(self.store_id is None and act.seq == SequenceNumber(1, 0), "genesis is not first")
            _need(store == b"", "genesis names a store")
            return self._genesis(act, data)

        _need(self.store_id is not None, "store has no genesis")
        _need(store == self.store_id, "event belongs to another store")
        user = self.users.get(signer)
        _need(user is not None and user.active, "signer is not an active user")
        handler = _HANDLERS.get(act.type)
        _need(handler is not None, f"unknown event type {act.type!r}")
        return handler(self, act, data)

    # Each handler checks everything first and returns the mutation; it
    # must not touch the state before returning.

    def _genesis(self, act: Activity, d: dict[str, Any]) -> Apply:
        name = _str(d, "name", max_size=128)
        admin_name = _name(d, "admin_name")
        signer, store_id = act.signer, act.id
        assert signer is not None and store_id is not None
        act.subject = signer

        def apply() -> None:
            self.store_id = store_id
            self.store_name = name
            self.users[signer] = User(signer, admin_name, admin=True, added=act.seq)

        return apply

    def _user_add(self, act: Activity, d: dict[str, Any]) -> Apply:
        self._need_admin(act)
        pk = _bytes(d, "pk", size=crypto.PUBLIC_KEY_SIZE)
        name = _name(d, "name")
        admin = _bool(d, "admin")
        act.subject = pk
        _need(pk not in self.users, "this key was already a user of the store")
        _need(
            all(u.name.casefold() != name.casefold() for u in self.users.values() if u.active),
            f"user name {name!r} is taken",
        )

        def apply() -> None:
            self.users[pk] = User(pk, name, admin=admin, added=act.seq)

        return apply

    def _user_remove(self, act: Activity, d: dict[str, Any]) -> Apply:
        self._need_admin(act)
        user = self._active_user(d, act)
        _need(not (user.admin and self._admin_count() == 1), "cannot remove the last admin")
        affected = [v for v in self.vaults.values() if user.pk in v.members]
        for vault in affected:
            _need(
                not (vault.sole_owner(user.pk) and len(vault.members) > 1),
                "user is the only owner of a shared vault; add another owner first",
            )

        def apply() -> None:
            user.removed = act.seq
            for vault in affected:
                self._drop_member(vault, user.pk, act.seq)

        return apply

    def _user_set_admin(self, act: Activity, d: dict[str, Any]) -> Apply:
        self._need_admin(act)
        user = self._active_user(d, act)
        admin = _bool(d, "admin")
        _need(admin or not user.admin or self._admin_count() > 1, "cannot demote the last admin")

        def apply() -> None:
            user.admin = admin

        return apply

    def _vault_create(self, act: Activity, d: dict[str, Any]) -> Apply:
        vault_id = _bytes(d, "vault", size=ID_SIZE)
        wrap = _bytes(d, "wrap", max_size=512)
        meta = _sealed(d, "meta", max_size=4096)
        act.vault = vault_id
        _need(vault_id not in self.vaults, "vault id is taken")
        signer = act.signer
        assert signer is not None

        def apply() -> None:
            self.vaults[vault_id] = Vault(
                id=vault_id,
                meta=(1, *meta),
                members={signer: "owner"},
                epochs=[Epoch(1, {signer: wrap})],
            )

        return apply

    def _vault_grant(self, act: Activity, d: dict[str, Any]) -> Apply:
        vault = self._vault(d, act)
        self._need_role(vault, act, ("owner",))
        user = self._active_user(d, act)
        role = _str(d, "role", max_size=16)
        _need(role in ROLES, f"unknown role {role!r}")
        epoch = _int(d, "epoch")
        wrap = _bytes(d, "wrap", max_size=512)
        _need(epoch == vault.epoch, "key was wrapped for a replaced epoch")
        _need(
            role == "owner" or not vault.sole_owner(user.pk),
            "cannot demote the last owner",
        )

        def apply() -> None:
            vault.members[user.pk] = role
            vault.epochs[-1].wraps[user.pk] = wrap

        return apply

    def _vault_revoke(self, act: Activity, d: dict[str, Any]) -> Apply:
        vault = self._vault(d, act)
        pk = _bytes(d, "pk", size=crypto.PUBLIC_KEY_SIZE)
        act.subject = pk
        _need(pk in vault.members, "user is not a member of the vault")
        if pk != act.signer:  # anyone may leave; only owners remove others
            self._need_role(vault, act, ("owner",))
        _need(not vault.sole_owner(pk), "cannot remove the last owner")

        def apply() -> None:
            self._drop_member(vault, pk, act.seq)

        return apply

    def _vault_rotate(self, act: Activity, d: dict[str, Any]) -> Apply:
        vault = self._vault(d, act)
        self._need_role(vault, act, ("owner",))
        epoch = _int(d, "epoch")
        _need(epoch == vault.epoch + 1, "rotation does not follow the current epoch")
        previous = _sealed(d, "prev", max_size=128)
        pairs = d.get("wraps")
        _need(isinstance(pairs, list), "wraps is not a list")
        wraps: dict[bytes, bytes] = {}
        for pair in pairs:
            _need(isinstance(pair, list) and len(pair) == 2, "malformed wrap")
            pk, wrap = pair
            _need(isinstance(pk, bytes) and isinstance(wrap, bytes), "malformed wrap")
            _need(len(wrap) <= 512 and pk not in wraps, "malformed wrap")
            wraps[pk] = wrap
        # Exactly the current members: a rotation that raced with a grant or
        # a removal is void and must be redone.
        _need(set(wraps) == set(vault.members), "new key is not wrapped to the current members")

        def apply() -> None:
            vault.epochs.append(Epoch(epoch, wraps, previous))
            vault.rotation_pending = False

        return apply

    def _entry_put(self, act: Activity, d: dict[str, Any]) -> Apply:
        vault = self._vault(d, act)
        self._need_role(vault, act, WRITE_ROLES)
        entry_id = _bytes(d, "entry", size=ID_SIZE)
        epoch = _int(d, "epoch")
        nonce, ct = _sealed(d, "sealed", max_size=MAX_CIPHERTEXT_SIZE)
        act.entry = entry_id
        _need(epoch == vault.epoch, "entry was encrypted under a replaced key")
        signer = act.signer
        assert signer is not None
        version = Version(act.seq, act.ts, signer, epoch, nonce, ct)

        def apply() -> None:
            entry = vault.entries.setdefault(entry_id, Entry(entry_id, []))
            entry.versions.append(version)

        return apply

    def _entry_delete(self, act: Activity, d: dict[str, Any]) -> Apply:
        vault = self._vault(d, act)
        self._need_role(vault, act, WRITE_ROLES)
        entry_id = _bytes(d, "entry", size=ID_SIZE)
        act.entry = entry_id
        entry = vault.entries.get(entry_id)
        _need(entry is not None and entry.live, "no such entry")
        signer = act.signer
        assert signer is not None and entry is not None
        version = Version(act.seq, act.ts, signer, vault.epoch, deleted=True)

        def apply() -> None:
            entry.versions.append(version)

        return apply

    # -- helpers --------------------------------------------------------------

    def _admin_count(self) -> int:
        return sum(1 for u in self.users.values() if u.active and u.admin)

    def _need_admin(self, act: Activity) -> None:
        assert act.signer is not None
        _need(self.users[act.signer].admin, "signer is not a store admin")

    def _need_role(self, vault: Vault, act: Activity, roles: tuple[str, ...]) -> None:
        assert act.signer is not None
        role = vault.members.get(act.signer)
        _need(role in roles, f"signer is not {' or '.join(roles)} of the vault")

    def _active_user(self, d: dict[str, Any], act: Activity) -> User:
        pk = _bytes(d, "pk", size=crypto.PUBLIC_KEY_SIZE)
        act.subject = pk
        user = self.users.get(pk)
        if user is None or not user.active:
            raise Rejected("no such active user")
        return user

    def _vault(self, d: dict[str, Any], act: Activity) -> Vault:
        vault_id = _bytes(d, "vault", size=ID_SIZE)
        act.vault = vault_id
        vault = self.vaults.get(vault_id)
        if vault is None:
            raise Rejected("no such vault")
        return vault

    @staticmethod
    def _drop_member(vault: Vault, pk: bytes, seq: SequenceNumber) -> None:
        del vault.members[pk]
        vault.revocations.append(Revocation(seq, pk))
        # Nobody left to protect the vault from, if it is now empty.
        vault.rotation_pending = bool(vault.members)


_HANDLERS: dict[str, Callable[[State, Activity, dict[str, Any]], Apply]] = {
    events.USER_ADD: State._user_add,
    events.USER_REMOVE: State._user_remove,
    events.USER_SET_ADMIN: State._user_set_admin,
    events.VAULT_CREATE: State._vault_create,
    events.VAULT_GRANT: State._vault_grant,
    events.VAULT_REVOKE: State._vault_revoke,
    events.VAULT_ROTATE: State._vault_rotate,
    events.ENTRY_PUT: State._entry_put,
    events.ENTRY_DELETE: State._entry_delete,
}


# -- field readers: every value in an event is untrusted ----------------------


def _need(condition: object, reason: str) -> None:
    if not condition:
        raise Rejected(reason)


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _bytes(d: dict[str, Any], key: str, *, size: int | None = None, max_size: int = 0) -> bytes:
    value = d.get(key)
    _need(isinstance(value, bytes), f"{key} is not bytes")
    if size is not None:
        _need(len(value) == size, f"{key} has the wrong size")
    else:
        _need(len(value) <= max_size, f"{key} is too large")
    return value


def _str(d: dict[str, Any], key: str, *, max_size: int) -> str:
    value = d.get(key)
    _need(isinstance(value, str) and len(value) <= max_size, f"{key} is not a short string")
    return value


def _name(d: dict[str, Any], key: str) -> str:
    value = d.get(key)
    _need(isinstance(value, str) and _NAME_RE.match(value), f"{key} is not a valid name")
    return value


def _int(d: dict[str, Any], key: str) -> int:
    value = d.get(key)
    _need(_is_int(value) and 0 < value < 2**62, f"{key} is not a positive integer")
    return value


def _bool(d: dict[str, Any], key: str) -> bool:
    value = d.get(key)
    _need(isinstance(value, bool), f"{key} is not a boolean")
    return value


def _sealed(d: dict[str, Any], key: str, *, max_size: int) -> tuple[bytes, bytes]:
    """A [nonce, ciphertext] pair."""
    value = d.get(key)
    _need(isinstance(value, list) and len(value) == 2, f"{key} is not a sealed value")
    nonce, ct = value
    _need(isinstance(nonce, bytes) and len(nonce) == crypto.NONCE_SIZE, f"{key} has a bad nonce")
    _need(isinstance(ct, bytes) and len(ct) <= max_size, f"{key} is too large")
    return nonce, ct
