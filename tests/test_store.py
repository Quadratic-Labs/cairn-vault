"""End-to-end behaviour of the library on a filesystem bucket."""

import pytest

from cairnvault import (
    NoAccess,
    NotFound,
    Rejected,
    RollbackDetected,
    Store,
    StoreMismatch,
    VaultError,
)

LOGIN = {"title": "GitHub", "username": "ops", "password": "hunter2", "url": "https://github.com"}


async def team(world):
    """alice (admin) and bob, with alice owning vault "infra" holding LOGIN."""
    alice = await world.found("alice")
    await alice.add_user("bob", world.pk("bob"))
    await alice.create_vault("infra")
    entry_id = await alice.put_entry("infra", LOGIN)
    return alice, entry_id


async def test_owner_reads_back_what_they_wrote(world):
    alice, entry_id = await team(world)
    entry = alice.entry("infra/GitHub")
    assert entry.id == entry_id
    assert entry.fields == LOGIN
    assert alice.entry("github").id == entry_id
    assert alice.entry(entry_id.hex()[:6]).id == entry_id
    assert [e.title for e in alice.search("OPS")] == ["GitHub"]
    assert alice.search("hunter2") == []  # passwords are not searched


async def test_a_new_client_rebuilds_the_same_state_from_the_bucket(world):
    alice, _ = await team(world)
    again = await world.open("alice", cache="alice-laptop")
    assert again.entry("infra/GitHub").fields == LOGIN
    assert again.state.chain == alice.state.chain


async def test_nothing_secret_reaches_the_bucket_or_the_cache(world):
    await team(world)
    stored = b"".join(p.read_bytes() for p in world.root.rglob("*") if p.is_file())
    for secret in (b"hunter2", b"GitHub", b"github.com", b"infra", b"ops"):
        assert secret not in stored


async def test_a_user_without_a_grant_sees_the_vault_but_not_inside(world):
    await team(world)
    bob = await world.open("bob")
    (vault,) = bob.vaults()
    assert vault.name is None and vault.role is None and vault.entry_count == 1
    assert bob.entries() == []
    with pytest.raises(NoAccess):
        bob.entries(vault.id)


async def test_grant_gives_access_to_current_and_past_versions(world):
    alice, entry_id = await team(world)
    await alice.put_entry("infra", LOGIN | {"password": "s3cond"}, entry_id)
    await alice.rotate("infra")
    await alice.grant("infra", "bob", "reader")

    bob = await world.open("bob")
    assert bob.vault("infra").role == "reader"
    assert bob.entry("GitHub").get("password") == "s3cond"
    passwords = [v.fields["password"] for v in bob.history("infra", entry_id)]
    assert passwords == ["hunter2", "s3cond"]  # the first is from the previous key epoch


async def test_reader_cannot_write_writer_can(world):
    alice, entry_id = await team(world)
    await alice.grant("infra", "bob", "reader")
    bob = await world.open("bob")
    with pytest.raises(Rejected, match="not writer or owner"):
        await bob.put_entry("infra", {"title": "x"})

    await alice.grant("infra", "bob", "writer")
    await bob.put_entry("infra", LOGIN | {"password": "bobs"}, entry_id)
    await alice.sync()
    entry = alice.entry("GitHub")
    assert entry.get("password") == "bobs" and entry.versions == 2
    assert alice.user_name(entry.author) == "bob"
    with pytest.raises(Rejected, match="not owner"):
        await bob.grant("infra", "bob", "owner")


async def test_only_admins_manage_users(world):
    await team(world)
    bob = await world.open("bob")
    with pytest.raises(Rejected, match="not a store admin"):
        await bob.add_user("carol", world.pk("carol"))


async def test_user_names_and_keys_are_unique(world):
    alice, _ = await team(world)
    with pytest.raises(Rejected, match="taken"):
        await alice.add_user("BOB", world.pk("carol"))
    with pytest.raises(Rejected, match="already a user"):
        await alice.add_user("bobby", world.pk("bob"))


async def test_revoke_rotates_the_key_and_flags_exposed_passwords(world):
    alice, entry_id = await team(world)
    await alice.grant("infra", "bob", "writer")
    bob = await world.open("bob")
    assert bob.entry("GitHub").get("password") == "hunter2"

    await alice.revoke("infra", "bob")
    vault = alice.vault("infra")
    assert vault.epoch == 2 and not vault.rotation_pending
    assert world.pk("bob") not in vault.members

    # Bob knew this password: it must change.
    (exposed,) = alice.exposed()
    assert exposed.id == entry_id and exposed.exposed_to == (world.pk("bob"),)

    # An edit that keeps the password does not clear the flag; a new one does.
    await alice.put_entry("infra", LOGIN | {"notes": "rotated?"}, entry_id)
    assert len(alice.exposed()) == 1
    await alice.put_entry("infra", LOGIN | {"password": "fresh"}, entry_id)
    assert alice.exposed() == []

    # Bob still reads what he could before, and nothing written since.
    await bob.sync()
    seen = [v.fields and v.fields["password"] for v in bob.history(vault.id, entry_id)]
    assert seen == ["hunter2", None, None]
    with pytest.raises(NoAccess):
        await bob.put_entry(vault.id, {"title": "back"})


async def test_removing_a_user_revokes_every_vault_and_their_signature(world):
    alice, _ = await team(world)
    await alice.grant("infra", "bob", "owner")
    bob = await world.open("bob")

    pending = await alice.remove_user("bob")
    assert pending == [] and alice.vault("infra").epoch == 2
    assert [u.name for u in alice.users()] == ["alice"]
    with pytest.raises(Rejected, match="not an active user"):
        await bob.create_vault("mine")


async def test_last_admin_and_last_owner_cannot_go(world):
    alice, _ = await team(world)
    with pytest.raises(Rejected, match="last admin"):
        await alice.remove_user("alice")
    with pytest.raises(Rejected, match="last admin"):
        await alice.set_admin("alice", False)
    await alice.grant("infra", "bob", "reader")
    with pytest.raises(Rejected, match="last owner"):
        await alice.revoke("infra", "alice")
    with pytest.raises(Rejected, match="last owner"):
        await alice.grant("infra", "alice", "reader")
    await alice.set_admin("bob", True)
    with pytest.raises(Rejected, match="only owner of a shared vault"):
        await (await world.open("bob")).remove_user("alice")


async def test_a_member_who_is_not_owner_cannot_write_while_rotation_is_pending(world):
    alice, _ = await team(world)
    await alice.add_user("carol", world.pk("carol"), admin=True)
    await alice.grant("infra", "bob", "writer")
    await alice.grant("infra", "carol", "writer")
    carol = await world.open("carol")

    # Carol is a store admin but not an owner of the vault: she cannot rotate.
    pending = await carol.remove_user("bob")
    assert [v.name for v in pending] == ["infra"]
    with pytest.raises(VaultError, match="awaits a key rotation"):
        await carol.put_entry("infra", {"title": "new"})

    # The owner's next write rotates first.
    await alice.put_entry("infra", {"title": "new", "password": "p"})
    assert alice.vault("infra").epoch == 2 and not alice.vault("infra").rotation_pending
    await carol.sync()
    assert carol.entry("new").get("password") == "p"


async def test_delete_keeps_history(world):
    alice, entry_id = await team(world)
    await alice.delete_entry("infra", entry_id)
    assert alice.entries() == []
    with pytest.raises(NotFound):
        alice.entry("GitHub")
    history = alice.history("infra", entry_id)
    assert [v.deleted for v in history] == [False, True]
    assert history[0].fields == LOGIN


async def test_write_that_loses_a_race_with_a_rotation_is_redone_under_the_new_key(world):
    alice, entry_id = await team(world)
    await alice.grant("infra", "bob", "writer")
    bob = await world.open("bob")

    # Bob prepares a write on the state he sees; Alice rotates before it lands.
    real_sync, calls = bob.sync, 0

    async def sync_then_let_alice_rotate():
        nonlocal calls
        calls += 1
        result = await real_sync()
        if calls == 2:  # the sync of the first write attempt
            await alice.rotate("infra")
        return result

    bob.sync = sync_then_let_alice_rotate
    await bob.put_entry("infra", LOGIN | {"password": "bobs"}, entry_id)
    assert calls > 3  # the first attempt lost commit N+1 and was rebuilt

    await alice.sync()
    assert alice.entry("GitHub").get("password") == "bobs"
    current = alice._find_vault("infra").entries[entry_id].current
    assert current.epoch == 2 and alice.state.rejections == {}


async def test_two_clients_writing_at_once_both_land(world):
    import asyncio

    alice, _ = await team(world)
    await alice.grant("infra", "bob", "writer")
    bob = await world.open("bob")
    await asyncio.gather(
        *(alice.put_entry("infra", {"title": f"a{i}"}) for i in range(5)),
        *(bob.put_entry("infra", {"title": f"b{i}"}) for i in range(5)),
    )
    await alice.sync()
    assert len(alice.entries("infra")) == 11 and alice.state.rejections == {}


async def test_client_refuses_a_bucket_holding_another_store(world):
    await team(world)
    world.store_id = bytes(32)
    with pytest.raises(StoreMismatch):
        await world.open("alice", cache="fresh")


async def test_client_refuses_an_empty_bucket_when_it_expects_a_store(world):
    world.store_id = bytes(32)
    with pytest.raises(StoreMismatch):
        await world.open("alice")


async def test_create_refuses_a_bucket_that_already_has_a_log(world):
    await team(world)
    with pytest.raises(VaultError):
        await Store.create(
            world.storage, world.root / "x.sqlite", world.identity("eve"),
            name="Evil", admin_name="eve",
        )  # fmt: skip


async def test_rollback_of_the_bucket_is_detected(world):
    alice, _ = await team(world)
    commits = sorted((world.bucket / "logs" / "vault" / "log").glob("0*.msgpack"))
    commits[-1].unlink()
    with pytest.raises(RollbackDetected):
        await alice.sync()
    with pytest.raises(RollbackDetected):
        await world.open("alice")  # same cache, new process
    # Reads from the verified local copy still work.
    offline = Store(world.storage, world.root / "alice.sqlite", world.identity("alice"),
                    world.store_id)  # fmt: skip
    world.opened.append(offline)
    offline.load_cache()
    assert offline.entry("GitHub").fields == LOGIN
