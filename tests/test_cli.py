"""The command line, driven as a user would: two people, one bucket."""

import contextlib
import io
import json
import os
from unittest import mock

import pytest
from nacl import pwhash

from cairnvault import cli, clipboard, crypto, session


@pytest.fixture(autouse=True)
def fast_kdf(monkeypatch):
    monkeypatch.setattr(crypto, "KDF_OPS", pwhash.argon2id.OPSLIMIT_MIN)
    monkeypatch.setattr(crypto, "KDF_MEM", pwhash.argon2id.MEMLIMIT_MIN)
    monkeypatch.setattr(session, "recall", lambda home: None)  # never touch a real keyring


class Person:
    def __init__(self, root, name):
        self.name = name
        self.home = root / name
        self.env = {"CAIRNVAULT_HOME": str(self.home), "CAIRNVAULT_PASSPHRASE": f"pw-{name}"}

    def __call__(self, *args, ok=True):
        out = io.StringIO()
        with (
            mock.patch.dict(os.environ, self.env),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(out),
        ):
            try:
                code = cli.main([str(a) for a in args])
            except SystemExit as exc:  # argparse: usage errors and --help
                code = exc.code
        output = out.getvalue()
        assert (code == 0) == ok, output
        return output

    def keygen(self):
        return self("keygen").strip().splitlines()[-1]


@pytest.fixture
def people(tmp_path):
    alice, bob = Person(tmp_path, "alice"), Person(tmp_path, "bob")
    bucket = tmp_path / "bucket"
    alice.keygen()
    out = alice("init", "team", "--name", "Acme", "--as", "alice", "--path", bucket)
    store_id = out.strip().splitlines()[-1]
    bob_key = bob.keygen()
    assert "not a user yet" in bob("join", "team", "--store-id", store_id, "--path", bucket)
    alice("user", "add", "bob", bob_key)
    return alice, bob, bucket


def test_share_a_password_then_take_it_back(people):
    alice, bob, _ = people
    alice("vault", "create", "infra")
    alice("add", "infra", "GitHub", "-u", "ops", "--url", "https://github.com",
          "--password", "hunter2", "--set", "team=platform")  # fmt: skip
    assert "note: your key is not" not in bob("ls")
    assert "GitHub" not in bob("ls")
    assert "error: no vault 'infra'" in bob("ls", "infra", ok=False)

    alice("vault", "grant", "infra", "bob", "--role", "reader")
    assert "infra/GitHub" in bob("ls")
    shown = bob("get", "github")
    assert "hunter2" not in shown and "ops" in shown and "platform" in shown
    assert bob("get", "infra/GitHub", "-f", "password") == "hunter2\n"
    assert "hunter2" in bob("get", "github", "--show")
    assert "not writer or owner" in bob("edit", "github", "--notes", "x", ok=False)

    out = alice("vault", "revoke", "infra", "bob")
    assert "1 password(s) were readable by former members" in out
    assert "bob" in alice("exposed")
    assert "change it" in alice("get", "github")
    alice("edit", "github", "--generate", "--length", "32")
    assert "No exposed passwords" in alice("exposed")
    new = alice("get", "github", "-f", "password").strip()
    assert len(new) == 32 and new != "hunter2"

    assert "GitHub" not in bob("ls")
    history = alice("history", "github", "--show")
    assert "hunter2" in history and new in history
    log = alice("log")
    assert "vault.revoke" in log and "vault.rotate" in log and "IGNORED" not in log


def test_wrong_passphrase_and_missing_setup(people, tmp_path):
    alice, _, _ = people
    alice.env["CAIRNVAULT_PASSPHRASE"] = "nope"
    assert "error: wrong passphrase" in alice("ls", ok=False)
    stranger = Person(tmp_path, "carol")
    assert "run `cairnvault keygen`" in stranger("whoami", ok=False)
    stranger.keygen()
    assert "no store is configured" in stranger("ls", ok=False)


def test_join_refuses_a_wrong_store_id(people, tmp_path):
    _, _, bucket = people
    carol = Person(tmp_path, "carol")
    carol.keygen()
    out = carol("join", "team", "--store-id", "00" * 32, "--path", bucket, ok=False)
    assert "not the trusted" in out
    assert "no store is configured" in carol("status", ok=False)


def test_status_users_and_offline_reads(people):
    alice, bob, bucket = people
    alice("vault", "create", "infra")
    alice("add", "infra", "DB", "--generate")
    status = alice("status")
    assert "Acme [team]" in status and "alice (admin)" in status
    assert json.dumps(str(bucket)) in status
    users = alice("user", "ls")
    assert "alice" in users and "bob" in users and "cvpk-" in users
    assert "error: signer is not a store admin" in bob("user", "rm", "alice", ok=False)

    assert "infra/DB" in alice("--offline", "ls")
    assert "cannot run --offline" in alice("--offline", "add", "infra", "x", "-g", ok=False)
    assert "already has an entry titled" in alice("add", "infra", "db", "-g", ok=False)
    alice("rm", "db", "--yes")
    assert alice("ls") == ""


def test_status_warns_about_a_single_admin_and_single_owners(people):
    alice, bob, _ = people
    alice("vault", "create", "infra")
    status = alice("status")
    assert "! alice is the only admin" in status
    assert "! vault infra has a single owner (alice)" in status
    # Bob holds no key for the vault, so he sees it by id, but is still warned.
    assert "has a single owner (alice)" in bob("status")

    alice("user", "admin", "bob")
    alice("vault", "grant", "infra", "bob", "--role", "owner")
    status = alice("status")
    assert "only admin" not in status and "single owner" not in status


def test_removed_user_is_told_and_cannot_write(people):
    alice, bob, _ = people
    alice("user", "rm", "bob")
    assert "your key is not a user of this store" in bob("vault", "ls")
    assert "not an active user" in bob("vault", "create", "mine", ok=False)


def test_copy_goes_to_the_clipboard_and_schedules_a_clear(people, monkeypatch):
    alice, _, _ = people
    alice("vault", "create", "infra")
    alice("add", "infra", "DB", "--password", "pa55")
    copied, cleared = [], []
    monkeypatch.setattr(clipboard, "copy", copied.append)
    monkeypatch.setattr(clipboard, "clear_later", lambda text, s: cleared.append((text, s)))
    out = alice("get", "db", "--copy", "--clear-after", "5")
    assert copied == ["pa55"] and cleared == [("pa55", 5.0)]
    assert "pa55" not in out


def test_unlock_keeps_the_key_in_the_keyring_until_lock(people, monkeypatch):
    from typing import ClassVar

    import keyring
    from keyring.backend import KeyringBackend

    class Memory(KeyringBackend):
        priority = 1
        data: ClassVar[dict] = {}

        def get_password(self, service, username):
            return self.data.get((service, username))

        def set_password(self, service, username, password):
            self.data[(service, username)] = password

        def delete_password(self, service, username):
            del self.data[(service, username)]

    monkeypatch.undo()  # use the real session.recall, against a fake backend
    monkeypatch.setattr(crypto, "KDF_OPS", pwhash.argon2id.OPSLIMIT_MIN)
    previous = keyring.get_keyring()
    keyring.set_keyring(Memory())
    try:
        alice, _, _ = people
        alice("unlock", "--minutes", "5")
        alice.env["CAIRNVAULT_PASSPHRASE"] = "forgotten"
        assert "Acme" in alice("status")  # no passphrase needed
        alice("lock")
        assert "wrong passphrase" in alice("status", ok=False)

        alice.env["CAIRNVAULT_PASSPHRASE"] = "pw-alice"
        alice("unlock", "--minutes", "0")  # already expired
        alice.env["CAIRNVAULT_PASSPHRASE"] = "forgotten"
        assert "wrong passphrase" in alice("status", ok=False)
    finally:
        keyring.set_keyring(previous)


def test_local_files_follow_the_xdg_directories(tmp_path, monkeypatch):
    from cairnvault import profile

    monkeypatch.setattr(profile.sys, "platform", "linux")
    monkeypatch.delenv("CAIRNVAULT_HOME", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.setenv("XDG_DATA_HOME", "relative/is/ignored")
    p = profile.Profile()
    assert p.keyfile == tmp_path / ".config/cairnvault/identity.json"
    assert p.cache_path("team") == tmp_path / ".local/share/cairnvault/stores/team/cache.sqlite"

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    p = profile.Profile()
    assert p.save("team", {"type": "filesystem", "path": "x"}, bytes(32)).cache_path == (
        tmp_path / "data/cairnvault/stores/team/cache.sqlite"
    )
    assert (tmp_path / "cfg/cairnvault/stores/team/store.json").exists()

    monkeypatch.setenv("CAIRNVAULT_HOME", str(tmp_path / "one"))
    p = profile.Profile()
    assert p.home == p.data == tmp_path / "one"

    monkeypatch.delenv("CAIRNVAULT_HOME")
    monkeypatch.setattr(profile.sys, "platform", "win32")
    monkeypatch.setenv("APPDATA", str(tmp_path / "Roaming"))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "Local"))
    p = profile.Profile()
    assert p.home == tmp_path / "Roaming/cairnvault" and p.data == tmp_path / "Local/cairnvault"


def test_usage_errors_and_help(people):
    alice, _, _ = people
    assert "invalid choice" in alice("vault", "grant", "infra", "bob", "--role", "god", ok=False)
    assert "required" in alice("vault", ok=False)
    assert "usage: cairnvault" in alice(ok=False)
    for command in ([], ["get"], ["vault"], ["vault", "grant"], ["user", "add"]):
        assert "usage: cairnvault" in alice(*command, "--help")


def _answer(person, reply, *args, ok=True):
    with mock.patch("builtins.input", lambda prompt="": reply):
        return person(*args, ok=ok)


def test_rm_asks_before_deleting(people):
    alice, _, _ = people
    alice("vault", "create", "infra")
    alice("add", "infra", "DB", "-g")
    assert "not deleted" in _answer(alice, "n", "rm", "db", ok=False)
    assert "infra/DB" in alice("ls")
    assert "Deleted infra/DB" in _answer(alice, "y", "rm", "db")


def test_recovery_kit_rebuilds_the_key_file_elsewhere(people, tmp_path):
    alice, _, bucket = people
    alice("vault", "create", "infra")
    alice("add", "infra", "DB", "--password", "pa55")
    kit = alice("recovery-kit")
    key = next(line.strip() for line in kit.splitlines() if line.strip().startswith("cvsk-"))
    assert len(key.split("-")) == 15

    laptop = Person(tmp_path, "new-laptop")
    typo = key[:-1] + ("A" if key[-1] != "A" else "B")
    assert "checksum does not match" in _answer(laptop, typo, "recover", ok=False)
    assert "56 characters" in _answer(laptop, key[:-5], "recover", ok=False)
    assert "never used" in _answer(laptop, key.replace(key[5], "0"), "recover", ok=False)
    assert not (laptop.home / "identity.json").exists()

    # Typed back in lower case, with spaces instead of dashes.
    _answer(laptop, key.lower().replace("-", " "), "recover")
    assert laptop("whoami") == alice("whoami")
    assert "already exists" in _answer(laptop, key, "recover", ok=False)

    store_id = alice("status").split("Store id: ")[1].split()[0]
    assert "You are alice" in laptop("join", "team", "--store-id", store_id, "--path", bucket)
    assert laptop("get", "db", "-f", "password") == "pa55\n"


def test_passwd_changes_the_passphrase_and_keeps_the_key(people):
    alice, _, _ = people
    before = alice("whoami")
    alice.env["CAIRNVAULT_NEW_PASSPHRASE"] = "better"
    alice("passwd")
    assert "wrong passphrase" in alice("status", ok=False)
    alice.env["CAIRNVAULT_PASSPHRASE"] = "better"
    assert "alice (admin)" in alice("status")
    assert alice("whoami") == before
    assert [p.name for p in alice.home.glob("identity*")] == ["identity.json"]

    alice.env["CAIRNVAULT_PASSPHRASE"] = "not it"
    assert "wrong passphrase" in alice("passwd", ok=False)
    alice.env["CAIRNVAULT_PASSPHRASE"] = "better"
    assert "alice (admin)" in alice("status")


def _commits(bucket):
    return sorted((bucket / "logs" / "vault" / "log").glob("0*.msgpack"))


def test_restore_refills_a_bucket_from_the_local_copy(people, tmp_path):
    alice, bob, bucket = people
    alice("vault", "create", "infra")
    alice("vault", "grant", "infra", "bob")
    alice("add", "infra", "DB", "--password", "pa55")
    bob("sync")
    originals = {p.name: p.read_bytes() for p in _commits(bucket)}

    # The bucket loses its tail: clients that saw it refuse to go on.
    for path in _commits(bucket)[2:]:
        path.unlink()
    assert "rolled back or rewritten" in alice("ls", ok=False)
    assert "not restored" in _answer(alice, "n", "restore", ok=False)
    assert len(_commits(bucket)) == 2

    out = bob("restore", "--yes")  # any up-to-date member can do it; no passphrase involved
    assert "Bucket: 2 of them" in out and f"Restored {len(originals) - 2} commits" in out
    assert {p.name: p.read_bytes() for p in _commits(bucket)} == originals
    assert alice("get", "db", "-f", "password") == "pa55\n"
    assert "already holds everything" in alice("restore")

    # The bucket is lost entirely: restore into a new one and move everyone there.
    new_bucket = tmp_path / "bucket2"
    out = alice("restore", "--yes", "--path", new_bucket)
    assert "Bucket: 0 of them" in out and "now uses this bucket" in out
    assert {p.name: p.read_bytes() for p in _commits(new_bucket)} == originals
    alice("add", "infra", "New", "--password", "n3w")
    assert "New" not in bob("ls")  # still on the old bucket
    bob("relocate", "--path", new_bucket)
    assert bob("get", "new", "-f", "password") == "n3w\n"


def test_restore_and_relocate_refuse_a_bucket_with_another_history(people, tmp_path):
    alice, _, bucket = people
    eve = Person(tmp_path, "eve")
    eve.keygen()
    other = tmp_path / "other"
    eve("init", "evil", "--name", "Evil", "--as", "eve", "--path", other)

    assert "refusing to mix two histories" in alice("restore", "--yes", "--path", other, ok=False)
    assert "rolled back or rewritten" in alice("relocate", "--path", other, ok=False)
    assert "exactly one of --path or --storage" in alice("relocate", ok=False)
    assert json.dumps(str(bucket)) in alice("status")  # configuration untouched
    assert len(_commits(other)) == 1
