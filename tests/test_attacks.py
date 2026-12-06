"""What a holder of bucket credentials can append, and why it changes nothing.

Each test writes events straight to the log, skipping the client-side
check, then asserts that an honest client ignores them.
"""

import msgpack

from cairnvault import crypto, events
from tests.conftest import append_payload, forge
from tests.test_store import LOGIN, team


def rejected(store, event_id: bytes) -> str:
    assert event_id not in store.state.seen
    return store.state.rejections[event_id]


async def seal_entry(store, vault_id, entry_id, key, epoch, fields):
    aad = events.entry_aad(store.state.store_id, vault_id, entry_id, epoch)
    nonce, ct = crypto.encrypt(key, msgpack.packb(fields), aad)
    return {"vault": vault_id, "entry": entry_id, "epoch": epoch, "sealed": [nonce, ct]}


async def test_stranger_cannot_write_anything(world):
    alice, _ = await team(world)
    eve = world.identity("eve")
    eid = await forge(
        alice, eve, events.USER_ADD, {"pk": eve.public_key, "name": "eve", "admin": True}
    )
    assert rejected(alice, eid) == "signer is not an active user"
    assert [u.name for u in alice.users()] == ["alice", "bob"]


async def test_user_cannot_promote_themselves_or_grant_themselves_a_vault(world):
    alice, _ = await team(world)
    bob, vault = world.identity("bob"), alice.vault("infra")

    eid = await forge(alice, bob, events.USER_SET_ADMIN, {"pk": bob.public_key, "admin": True})
    assert rejected(alice, eid) == "signer is not a store admin"

    wrap = events.wrap_key(bob.public_key, alice.state.store_id, vault.id, 1, bytes(32))
    eid = await forge(
        alice, bob, events.VAULT_GRANT,
        {"vault": vault.id, "pk": bob.public_key, "role": "owner", "epoch": 1, "wrap": wrap},
    )  # fmt: skip
    assert rejected(alice, eid) == "signer is not owner of the vault"
    assert alice.vault("infra").members == {world.pk("alice"): "owner"}


async def test_non_member_cannot_overwrite_or_delete_an_entry(world):
    alice, entry_id = await team(world)
    bob, vault = world.identity("bob"), alice.vault("infra")

    data = await seal_entry(alice, vault.id, entry_id, bytes(32), 1, {"title": "pwned"})
    eid = await forge(alice, bob, events.ENTRY_PUT, data)
    assert rejected(alice, eid) == "signer is not writer or owner of the vault"
    eid = await forge(alice, bob, events.ENTRY_DELETE, {"vault": vault.id, "entry": entry_id})
    assert rejected(alice, eid) == "signer is not writer or owner of the vault"
    assert alice.entry("GitHub").fields == LOGIN


async def test_altered_event_fails_its_signature(world):
    alice, _ = await team(world)
    payload = events.build(
        world.identity("alice"), alice.state.store_id, events.USER_ADD,
        {"pk": world.pk("eve"), "name": "carol", "admin": False},
        (alice.state.head, alice.state.chain[-1]),
    )  # fmt: skip
    body = msgpack.unpackb(payload["body"])
    body["data"]["admin"] = True
    await append_payload(alice, {"body": msgpack.packb(body), "sig": payload["sig"]})
    assert alice.state.activity[-1].reason == "bad signature"
    assert len(alice.users()) == 2


async def test_replayed_event_is_ignored(world):
    alice, _ = await team(world)
    await alice.grant("infra", "bob", "owner")
    grant = alice.cache.get(alice.state.head)
    await alice.revoke("infra", "bob")

    # Re-append the very bytes of the grant Alice signed earlier.
    from cairndb import Commit

    (old,) = Commit.from_msgpack(grant).events
    await append_payload(alice, old.payload)
    assert alice.state.activity[-1].reason == "replayed event"
    assert world.pk("bob") not in alice.vault("infra").members


async def test_event_signed_for_another_history_is_ignored(world):
    alice, _ = await team(world)
    me = world.identity("alice")
    data = {"pk": world.pk("carol"), "name": "carol", "admin": False}

    eid = await forge(alice, me, events.USER_ADD, data, anchor=(1, bytes(32)))
    assert rejected(alice, eid) == "anchor does not match this log's history"
    eid = await forge(alice, me, events.USER_ADD, data, anchor=(10**6, alice.state.chain[1]))
    assert rejected(alice, eid) == "anchor does not match this log's history"
    eid = await forge(alice, me, events.USER_ADD, data, store_id=bytes(32))
    assert rejected(alice, eid) == "event belongs to another store"


async def test_second_genesis_is_ignored(world):
    alice, _ = await team(world)
    eid = await forge(
        alice, world.identity("eve"), events.GENESIS,
        {"name": "Evil", "admin_name": "eve"}, store_id=b"",
    )  # fmt: skip
    assert rejected(alice, eid) == "genesis is not first"
    assert alice.state.store_id == world.store_id


async def test_stale_epoch_writes_are_ignored(world):
    alice, entry_id = await team(world)
    await alice.grant("infra", "bob", "writer")
    bob = await world.open("bob")
    vault = bob.vault("infra")
    old_key = bob._vault_key(bob._find_vault("infra"))
    await alice.rotate("infra")

    data = await seal_entry(bob, vault.id, entry_id, old_key, 1, LOGIN | {"password": "old-key"})
    eid = await forge(bob, world.identity("bob"), events.ENTRY_PUT, data)
    assert rejected(bob, eid) == "entry was encrypted under a replaced key"


async def test_rotation_must_cover_exactly_the_members(world):
    alice, _ = await team(world)
    await alice.grant("infra", "bob", "owner")
    bob, vault = world.identity("bob"), alice.vault("infra")
    sid = alice.state.store_id

    # Bob tries to rotate Alice out by wrapping the new key only to himself.
    key = crypto.random_bytes(32)
    nonce, ct = crypto.encrypt(key, bytes(32), events.previous_key_aad(sid, vault.id, 2))
    eid = await forge(
        alice, bob, events.VAULT_ROTATE,
        {"vault": vault.id, "epoch": 2, "prev": [nonce, ct],
         "wraps": [[bob.public_key, events.wrap_key(bob.public_key, sid, vault.id, 2, key)]]},
    )  # fmt: skip
    assert rejected(alice, eid) == "new key is not wrapped to the current members"
    assert alice.vault("infra").epoch == 1


async def test_ciphertext_moved_to_another_entry_does_not_open(world):
    alice, entry_id = await team(world)
    other = await alice.put_entry("infra", {"title": "Bank", "password": "b4nk"})
    vault = alice._find_vault("infra")
    stolen = vault.entries[entry_id].current

    # A writer copies GitHub's ciphertext over the Bank entry.
    await alice._submit(
        events.ENTRY_PUT,
        {"vault": vault.id, "entry": other, "epoch": 1, "sealed": [stolen.nonce, stolen.ct]},
    )
    bank = next(e for e in alice.entries("infra") if e.id == other)
    assert bank.fields is None and bank.title == "(unreadable)"
    assert alice.history("infra", other)[0].fields["password"] == "b4nk"


async def test_wrapped_key_from_another_vault_does_not_open(world):
    alice, _ = await team(world)
    other = await alice.create_vault("other")
    infra = alice._find_vault("infra")
    sid, bob = alice.state.store_id, world.pk("bob")

    # Alice (owner of both) hands Bob "infra" a wrap that names "other".
    wrap = events.wrap_key(bob, sid, other, 1, alice._vault_key(infra))
    await alice._submit(
        events.VAULT_GRANT,
        {"vault": infra.id, "pk": bob, "role": "reader", "epoch": 1, "wrap": wrap},
    )
    bob_store = await world.open("bob")
    assert bob_store.vault(infra.id).name is None
    assert bob_store.entries() == []


async def test_garbage_in_the_log_is_skipped(world):
    alice, _ = await team(world)
    for payload in ({}, {"body": b"\xc1", "sig": bytes(64)}, {"body": "text", "sig": 1}, []):
        await append_payload(alice, payload)
        assert not alice.state.activity[-1].ok

    # A commit object that is not a commit at all.
    number = alice.state.head + 1
    assert await alice.storage.put_commit(number, b"not msgpack \xff")
    await alice.sync()
    assert alice.state.activity[-1].reason == "unreadable commit object"

    # The store still works, and a new client agrees on the result.
    await alice.put_entry("infra", {"title": "after", "password": "p"})
    fresh = await world.open("alice", cache="fresh")
    assert fresh.entry("after").get("password") == "p"
    assert fresh.state.chain == alice.state.chain


async def test_malformed_fields_never_crash_the_fold(world):
    alice, _ = await team(world)
    me, vault = world.identity("alice"), alice.vault("infra")
    bad = [
        (events.USER_ADD, {"pk": b"short", "name": "x", "admin": False}),
        (events.USER_ADD, {"pk": world.pk("carol"), "name": "bad name!", "admin": False}),
        (events.USER_ADD, {"pk": world.pk("carol"), "name": "carol", "admin": 1}),
        (events.VAULT_GRANT, {"vault": vault.id, "pk": world.pk("bob"), "role": "god",
                              "epoch": 1, "wrap": b"w"}),
        (events.VAULT_GRANT, {"vault": vault.id, "pk": world.pk("bob"), "role": ["owner"],
                              "epoch": 1, "wrap": b"w"}),
        (events.VAULT_ROTATE, {"vault": vault.id, "epoch": 2, "wraps": "all", "prev": [b"", b""]}),
        (events.ENTRY_PUT, {"vault": vault.id, "entry": b"x" * 16, "epoch": True,
                            "sealed": [bytes(24), b""]}),
        (events.ENTRY_PUT, {"vault": vault.id, "entry": b"x" * 16, "epoch": 1,
                            "sealed": [b"short", b""]}),
        ("no.such.type", {}),
    ]  # fmt: skip
    for event_type, data in bad:
        eid = await forge(alice, me, event_type, data)
        assert eid in alice.state.rejections, (event_type, data)
    assert len(alice.users()) == 2 and alice.vault("infra").epoch == 1
