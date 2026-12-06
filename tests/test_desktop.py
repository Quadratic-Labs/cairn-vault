"""The desktop window, driven headless: Qt's offscreen platform, a real store."""

import os
import threading
import time

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PySide6")

from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import QApplication, QDialog

from cairnvault.desktop.app import EntryDialog, MainWindow, UnlockDialog
from cairnvault.desktop.people import AddUserDialog, MembersDialog, UsersDialog
from cairnvault.desktop.service import Service
from cairnvault.desktop.worker import Worker
from cairnvault.errors import BadPassphrase
from cairnvault.profile import Profile
from tests.test_cli import Person, fast_kdf  # noqa: F401 - autouse fixture


@pytest.fixture
def alice(tmp_path):
    alice = Person(tmp_path, "alice")
    alice.keygen()
    alice("init", "team", "--name", "Acme", "--as", "alice", "--path", tmp_path / "bucket")
    alice("vault", "create", "infra")
    alice("vault", "create", "web")
    alice("add", "infra", "Database", "-u", "admin", "--password", "s3cret", "--set", "port=5432")
    alice("add", "web", "Shop", "-u", "ops", "--password", "hunter2", "--url", "https://shop.test")
    return alice


@pytest.fixture
def desk(alice):
    app = QApplication.instance() or QApplication([])
    worker, service = Worker(), Service(Profile(alice.home))
    yield app, worker, service
    worker.stop(service.close)


def wait(app, condition, seconds=10):
    deadline = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < deadline, "timed out"
        app.processEvents()
        time.sleep(0.005)


def call(desk, job):
    """Run a service call through the worker; return its result or raise its error."""
    app, worker, _ = desk
    got = []
    worker.run(job, lambda value: got.append((value, threading.get_ident())), got.append)
    wait(app, lambda: got)
    if isinstance(got[0], Exception):
        raise got[0]
    value, thread = got[0]
    assert thread == threading.get_ident()  # delivered on the window's thread
    return value


def test_service_opens_reads_writes_and_refuses_a_wrong_passphrase(desk):
    _, _, service = desk
    with pytest.raises(BadPassphrase):
        call(desk, lambda: service.open(None, "nope"))
    with pytest.raises(BadPassphrase):  # nothing in the keyring
        call(desk, lambda: service.open(None, None))
    snapshot = call(desk, lambda: service.open("team", "pw-alice"))
    assert (snapshot.store_name, snapshot.user, snapshot.online) == ("Acme", "alice", True)
    assert [v.label for v in snapshot.vaults] == ["infra", "web"]
    assert [e.path for e in snapshot.entries] == ["infra/Database", "web/Shop"]
    assert any("only admin" in w for w in snapshot.warnings)

    infra = snapshot.vaults[0].id
    snapshot = call(desk, lambda: service.save(infra, {"title": "Cache", "password": "x"}))
    cache = next(e for e in snapshot.entries if e.title == "Cache")
    snapshot = call(desk, lambda: service.delete(infra, cache.id))
    assert [e.path for e in snapshot.entries] == ["infra/Database", "web/Shop"]


def test_service_reads_the_local_copy_when_the_bucket_is_out_of_reach(desk, monkeypatch):
    _, _, service = desk
    call(desk, lambda: service.open("team", "pw-alice"))

    async def unreachable(number):
        raise OSError("no network")

    monkeypatch.setattr(service.store.storage, "get_commit", unreachable)
    snapshot = call(desk, service.refresh)
    assert not snapshot.online and len(snapshot.entries) == 2


def test_window_lists_filters_copies_and_clears(desk):
    _app, worker, service = desk
    window = MainWindow(worker, service)
    window.show_snapshot(call(desk, lambda: service.open("team", "pw-alice")))
    window.show()
    assert "Acme" in window.windowTitle()
    assert "only admin" in window.banner.text()
    assert window.table.rowCount() == 2 and window.vaults.count() == 3

    window.search.setText("shop")
    assert window.table.rowCount() == 1
    window.table.selectRow(0)
    assert window.d_title.text() == "web/Shop" and window.d_open.isEnabled()
    assert window.d_password.echoMode() == window.d_password.EchoMode.Password

    window.copy_password()
    assert QGuiApplication.clipboard().text() == "hunter2"
    window._clear_clipboard()
    assert QGuiApplication.clipboard().text() == ""
    window.copy_username()
    assert QGuiApplication.clipboard().text() == "ops"

    window.search.clear()
    window.vaults.setCurrentRow(1)  # infra
    assert window.table.rowCount() == 1
    window.table.selectRow(0)
    assert window.d_other.text() == "port: 5432"
    window.close()
    assert window.snapshot is None and window.table.rowCount() == 0


def test_editing_keeps_custom_fields_and_refuses_a_duplicate_title(desk):
    app, worker, service = desk
    window = MainWindow(worker, service)
    window.show_snapshot(call(desk, lambda: service.open("team", "pw-alice")))
    database = window.snapshot.entries[0]

    dialog = EntryDialog(window.snapshot, database)
    dialog.username.setText("")
    dialog._generate()
    dialog._check()
    assert dialog.result() == QDialog.DialogCode.Accepted
    vault_id, fields = dialog.result_fields()
    assert fields["port"] == "5432" and "username" not in fields
    assert len(fields["password"]) == 24 and fields["password"] != "s3cret"

    dialog = EntryDialog(window.snapshot, vault_id=database.vault.id)
    dialog.title.setText("database")
    dialog._check()
    assert "already has an entry" in dialog.message.text()

    window._run(lambda: service.save(vault_id, fields, database.id), "Saving…")
    wait(app, lambda: window.snapshot.entries[0].versions == 2)
    assert window.snapshot.entries[0].get("password") == fields["password"]
    window.close()


def test_an_empty_store_says_so_and_a_vault_can_be_created(tmp_path):
    app = QApplication.instance() or QApplication([])
    bea = Person(tmp_path, "bea")
    bea.keygen()
    bea("init", "team", "--name", "Acme", "--as", "bea", "--path", tmp_path / "bucket")
    worker, service = Worker(), Service(Profile(bea.home))
    desk = (app, worker, service)
    try:
        window = MainWindow(worker, service)
        window.show_snapshot(call(desk, lambda: service.open(None, "pw-bea")))
        assert "create one with New vault" in window.banner.text()
        assert window.vault_action.isEnabled() and not window.new_action.isEnabled()
        window._run(lambda: service.create_vault("infra"), "Creating the vault…")
        wait(app, lambda: window.snapshot.vaults)
        assert window.vaults.item(1).text() == "infra (0)" and window.new_action.isEnabled()
        assert "create one" not in window.banner.text()
        window.close()
    finally:
        worker.stop(service.close)


def test_users_and_members_are_managed_from_the_window(desk, alice, tmp_path, monkeypatch):
    app, worker, service = desk
    bob = Person(tmp_path, "bob")
    bob_key = bob.keygen()
    window = MainWindow(worker, service)
    window.show_snapshot(call(desk, lambda: service.open("team", "pw-alice")))
    monkeypatch.setattr("cairnvault.desktop.people._Following.confirm", lambda *a: True)

    def settled():
        wait(app, window.ready)

    users = UsersDialog(window)
    assert users.own_key.text().startswith("cvpk-") and users.table.rowCount() == 1
    assert users.add_button.isEnabled() and not users.remove_button.isEnabled()

    adding = AddUserDialog(window.snapshot)
    adding.name.setText("bob")
    adding.key.setText(bob_key[:-8] + "aaaaaaaa")
    adding.check()
    assert "checksum" in adding.message.text()
    adding.key.setText(bob_key)
    adding.check()
    assert adding.result() == QDialog.DialogCode.Accepted
    window.run(lambda: service.add_user("bob", adding.pk, False), "Adding…")
    wait(app, lambda: users.table.rowCount() == 2)  # the open dialog follows the store
    settled()

    users.table.selectRow(1)
    assert users.admin_button.text() == "Make admin"
    users.toggle_admin()
    wait(app, lambda: window.snapshot.users[1].admin)
    settled()
    assert users.admin_button.text() == "Withdraw admin"

    members = MembersDialog(window, window.snapshot.vaults[0].id)
    assert members.vault.currentText() == "infra" and members.table.rowCount() == 1
    assert members.candidate.currentText() == "bob"
    members.add()
    wait(app, lambda: members.table.rowCount() == 2)
    settled()
    assert "infra/Database" in bob(
        "join", "team", "--store-id", _store_id(alice), "--path", tmp_path / "bucket"
    ) + bob("ls")

    members.table.selectRow(1)
    assert members.role.currentText() == "writer"
    members.role.setCurrentText("owner")
    members.set_role()
    wait(app, lambda: window.snapshot.vaults[0].members[adding.pk] == "owner")
    settled()
    assert not any("infra has a single owner" in w for w in window.snapshot.warnings)

    members.table.selectRow(1)
    members.revoke()
    wait(app, lambda: members.table.rowCount() == 1)
    settled()
    assert window.snapshot.vaults[0].epoch == 2  # the key was replaced
    assert "known to former members" in window.banner.text()
    assert "infra/Database" not in bob("ls")

    users.table.selectRow(1)
    users.remove()
    wait(app, lambda: users.table.rowCount() == 1)
    users.close()
    members.close()
    window.close()


def test_a_plain_user_sees_people_but_cannot_change_them(desk, alice, tmp_path):
    _, worker, _ = desk
    bob = Person(tmp_path, "bob")
    alice("user", "add", "bob", bob.keygen())
    alice("vault", "grant", "infra", "bob", "--role", "reader")
    bob("join", "team", "--store-id", _store_id(alice), "--path", tmp_path / "bucket")
    theirs = Service(Profile(bob.home))
    try:
        window = MainWindow(worker, theirs)
        window.show_snapshot(call(desk, lambda: theirs.open("team", "pw-bob")))
        users = UsersDialog(window)
        assert users.table.rowCount() == 2 and "Only store admins" in users.note.text()
        users.table.selectRow(0)
        assert not users.add_button.isEnabled() and not users.remove_button.isEnabled()
        members = MembersDialog(window)
        members.table.selectRow(0)
        assert "only its owners" in members.note.text()
        assert not members.add_button.isEnabled() and not members.revoke_button.isEnabled()
        users.close()
        members.close()
        window.close()
    finally:
        call(desk, theirs.close)


def _store_id(person):
    return person("status").split("Store id: ")[1].split()[0]


def test_unlock_dialog_reports_a_wrong_passphrase_then_opens(desk):
    app, worker, service = desk
    dialog = UnlockDialog(worker, service, None)
    assert dialog.stores.currentText() == "team"
    dialog.passphrase.setText("nope")
    dialog.attempt()
    wait(app, dialog.unlock.isEnabled)
    assert dialog.message.text() == "Wrong passphrase."
    dialog.passphrase.setText("pw-alice")
    dialog.attempt()
    wait(app, lambda: dialog.snapshot is not None)
    assert dialog.result() == QDialog.DialogCode.Accepted and dialog.passphrase.text() == ""


def test_storage_errors_survive_a_program_without_a_console(monkeypatch):
    import structlog

    from cairnvault.cli import quiet_storage_engine

    monkeypatch.setattr("sys.stdout", None)  # as under pythonw on Windows
    try:
        quiet_storage_engine(False)
        structlog.get_logger("cairndb").error("commit_read_failed")  # must not raise
    finally:
        structlog.reset_defaults()
