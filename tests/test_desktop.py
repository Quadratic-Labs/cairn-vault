"""The desktop window, driven headless: Qt's offscreen platform, a real store."""

import os
import threading
import time

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PySide6")

from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import QApplication, QDialog

from cairnvault.desktop.app import ALL, USERS, VAULT, MainWindow, UnlockDialog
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


@pytest.fixture
def window(desk, monkeypatch):
    """Alice's window, unlocked; confirmations answer yes."""
    app, worker, service = desk
    window = MainWindow(worker, service)
    monkeypatch.setattr(window, "confirm", lambda title, text: True)
    window.show_snapshot(call(desk, lambda: service.open("team", "pw-alice")))
    window.show()
    window.settle = lambda: wait(app, window.ready)
    yield window
    window.close()


def nav(window):
    return [window.nav.item(i).text() for i in range(window.nav.count())]


def vault_id(window, name):
    return next(v.id for v in window.snapshot.vaults if v.label == name)


def test_sidebar_chooses_what_the_body_lists(window):
    assert nav(window) == [
        "ENTRIES", "All entries  (2)", "infra  (1)", "web  (1)", "STORE", "Users  (1)",
    ]  # fmt: skip
    assert "only admin" in window.banner.text()
    assert window.title.text() == "All entries" and window.page() is window.entries
    assert window.entries.table.rowCount() == 2 and window.tabs.isHidden()
    assert window.entries.panel.isHidden()  # nothing is shown until a row is chosen

    window.nav.setCurrentRow(2)  # infra, by clicking the sidebar
    assert window.title.text() == "infra" and not window.tabs.isHidden()
    assert window.entries.table.rowCount() == 1
    assert window.entries.table.isColumnHidden(3)  # no vault column inside a vault
    window.tabs.setCurrentIndex(1)
    assert window.page() is window.members and window.members.table.rowCount() == 1

    window.nav.setCurrentRow(5)
    assert window.title.text() == "Users" and window.page() is window.users
    assert window.users.table.rowCount() == 1 and window.tabs.isHidden()


def test_choosing_an_entry_opens_its_panel_and_copies(window):
    entries = window.entries
    entries.search.setText("shop")
    assert entries.table.rowCount() == 1
    entries.table.selectRow(0)
    assert not entries.panel.isHidden() and entries.panel.title.text() == "Shop"
    assert entries.v_username.text() == "ops" and entries.v_open.isEnabled()
    assert entries.v_password.echoMode() == entries.v_password.EchoMode.Password

    entries.copy("password")
    assert QGuiApplication.clipboard().text() == "hunter2"
    window._clear_clipboard()
    assert QGuiApplication.clipboard().text() == ""
    entries.copy("username")
    assert QGuiApplication.clipboard().text() == "ops"

    entries.close_panel()
    assert entries.panel.isHidden() and entries.chosen() is None
    entries.search.clear()
    window.go(VAULT, vault_id(window, "infra"))
    entries.table.selectRow(0)
    assert entries.v_other.text() == "port: 5432"

    window.forget()
    assert window.snapshot is None and entries.table.rowCount() == 0 and entries.panel.isHidden()


def test_entries_are_created_edited_and_deleted_in_the_panel(window):
    app, entries = QApplication.instance(), window.entries
    window.go(VAULT, vault_id(window, "infra"))
    entries.new()
    assert entries.panel.title.text() == "New entry" and entries.f_vault.currentText() == "infra"
    entries.save()
    assert "needs a title" in entries.f_message.text()
    entries.f_title.setText("database")
    entries.save()
    assert "already has an entry" in entries.f_message.text()
    entries.f_title.setText("Cache")
    entries.generate()
    entries.save()
    wait(app, lambda: entries.table.rowCount() == 2)
    window.settle()
    assert entries.chosen().title == "Cache"  # the new entry is chosen and shown
    assert not entries.in_form and len(entries.v_password.text()) == 24

    entries.select(next(e.id for e in window.snapshot.entries if e.title == "Database"))
    entries.edit()
    assert entries.panel.title.text() == "Edit Database" and not entries.f_vault.isEnabled()
    entries.f_username.setText("")
    entries.f_password.setText("new-secret")
    entries.save()
    wait(app, lambda: entries.chosen() is not None and entries.chosen().versions == 2)
    window.settle()
    saved = entries.chosen().fields
    assert saved["port"] == "5432" and "username" not in saved and saved["password"] == "new-secret"

    entries.delete()
    wait(app, lambda: entries.table.rowCount() == 1)
    assert entries.panel.isHidden()


def test_a_failed_save_keeps_the_form(window, monkeypatch):
    app, entries = QApplication.instance(), window.entries
    shown = []
    monkeypatch.setattr("cairnvault.desktop.app.QMessageBox.warning", lambda *a: shown.append(a[2]))

    async def fails(*args):
        raise OSError("no network")

    monkeypatch.setattr(window.service, "save", fails)
    entries.new()
    entries.f_title.setText("Typed with care")
    entries.save()
    wait(app, lambda: shown)
    assert shown == ["no network"]
    assert entries.in_form and entries.f_title.text() == "Typed with care"
    assert entries.save_button.isEnabled()


def test_users_and_members_are_managed_in_their_pages(window, alice, tmp_path):
    app, users, members = QApplication.instance(), window.users, window.members
    bob = Person(tmp_path, "bob")
    bob_key = bob.keygen()
    bob("join", "team", "--store-id", _store_id(alice), "--path", tmp_path / "bucket")

    window.go(USERS)
    assert users.own_key.text().startswith("cvpk-") and users.add_button.isEnabled()
    users.new()
    users.f_name.setText("bob")
    users.f_key.setText(bob_key[:-8] + "aaaaaaaa")
    users.save()
    assert "checksum" in users.f_message.text()
    users.f_key.setText(bob_key)
    users.save()
    wait(app, lambda: users.table.rowCount() == 2)
    window.settle()
    assert users.panel.title.text() == "bob" and users.admin_button.text() == "Make admin"
    assert "Users  (2)" in nav(window)

    users.toggle_admin()
    wait(app, lambda: window.snapshot.users[1].admin)
    window.settle()
    assert users.admin_button.text() == "Withdraw admin"

    infra = vault_id(window, "infra")
    window.go(VAULT, infra, members=True)
    assert window.page() is members and members.table.rowCount() == 1
    members.new()
    assert members.f_user.currentText() == "bob" and members.f_role.currentText() == "writer"
    members.save()
    wait(app, lambda: members.table.rowCount() == 2)
    window.settle()
    assert members.panel.title.text() == "bob" and members.v_role.currentText() == "writer"
    assert "infra/Database" in bob("ls")

    members.v_role.setCurrentText("owner")
    members.set_role()
    wait(app, lambda: window.snapshot.vaults[0].members[members.chosen()[0]] == "owner")
    window.settle()
    assert not any("infra has a single owner" in w for w in window.snapshot.warnings)

    members.remove()
    wait(app, lambda: members.table.rowCount() == 1)
    window.settle()
    assert window.snapshot.vaults[0].epoch == 2  # the key was replaced
    assert "known to former members" in window.banner.text()
    assert "infra/Database" not in bob("ls")

    window.go(USERS)
    users.select(next(u.pk for u in window.snapshot.users if u.name == "bob"))
    users.remove()
    wait(app, lambda: users.table.rowCount() == 1)
    assert users.panel.isHidden()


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
        assert not window.entries.new_button.isEnabled()  # a reader writes nowhere
        window.go(USERS)
        window.users.table.selectRow(0)
        assert "Only store admins" in window.users.v_note.text()
        assert not window.users.add_button.isEnabled()
        assert not window.users.remove_button.isEnabled()
        window.go(VAULT, vault_id(window, "infra"), members=True)
        window.members.table.selectRow(0)
        assert "only its owners" in window.members.note.text()
        assert not window.members.add_button.isEnabled()
        assert not window.members.remove_button.isEnabled()
        window.close()
    finally:
        call(desk, theirs.close)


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
        assert window.vault_button.isEnabled() and not window.entries.new_button.isEnabled()
        window.run(lambda: service.create_vault("infra"), "Creating the vault…")
        wait(app, lambda: window.snapshot.vaults)
        assert "infra  (0)" in nav(window) and window.entries.new_button.isEnabled()
        assert "create one" not in window.banner.text()
        window.go(ALL)
        window.close()
    finally:
        worker.stop(service.close)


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
