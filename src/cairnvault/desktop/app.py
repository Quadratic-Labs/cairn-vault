"""The window itself: an unlock dialog, the entry list, and the entry editor."""

from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from PySide6.QtCore import Qt, QTimer, QUrl, Signal
from PySide6.QtGui import QAction, QCloseEvent, QDesktopServices, QGuiApplication, QKeySequence
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSpinBox,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QToolBar,
    QVBoxLayout,
    QWidget,
)

from cairnvault.cli import generate_password, quiet_storage_engine
from cairnvault.desktop.people import MembersDialog, UsersDialog
from cairnvault.desktop.service import Service, Snapshot
from cairnvault.desktop.worker import Worker
from cairnvault.errors import BadPassphrase, VaultError
from cairnvault.profile import Profile
from cairnvault.store import FIELDS, EntryInfo

CLIPBOARD_SECONDS = 30
REFRESH_SECONDS = 60
GENERATED_LENGTH = 24
COLUMNS = ("Title", "Username", "URL", "Vault", "Updated")
ROLE_ID = Qt.ItemDataRole.UserRole


def _password_field(text: str = "", *, read_only: bool = False) -> tuple[QLineEdit, QPushButton]:
    """A masked line and the button that reveals it."""
    line = QLineEdit(text)
    line.setEchoMode(QLineEdit.EchoMode.Password)
    line.setReadOnly(read_only)
    show = QPushButton("Show")
    show.setCheckable(True)
    show.toggled.connect(
        lambda on: line.setEchoMode(
            QLineEdit.EchoMode.Normal if on else QLineEdit.EchoMode.Password
        )
    )
    return line, show


def _row(*widgets: QWidget) -> QWidget:
    box = QWidget()
    layout = QHBoxLayout(box)
    layout.setContentsMargins(0, 0, 0, 0)
    for index, widget in enumerate(widgets):
        layout.addWidget(widget, 1 if index == 0 else 0)
    return box


# -- unlock -------------------------------------------------------------------


class UnlockDialog(QDialog):
    """Asks for the passphrase until a store opens; holds its first snapshot."""

    def __init__(self, worker: Worker, service: Service, alias: str | None):
        super().__init__()
        self.worker, self.service = worker, service
        self.snapshot: Snapshot | None = None
        self.setWindowTitle("Unlock CairnVault")
        self.setMinimumWidth(380)

        self.stores = QComboBox()
        self.stores.addItems(service.profile.aliases())
        chosen = alias or service.profile.default()
        if chosen:
            self.stores.setCurrentText(chosen)
        self.passphrase = QLineEdit()
        self.passphrase.setEchoMode(QLineEdit.EchoMode.Password)
        self.message = QLabel()
        self.message.setWordWrap(True)
        self.buttons = QDialogButtonBox()
        self.unlock = self.buttons.addButton("Unlock", QDialogButtonBox.ButtonRole.AcceptRole)
        self.buttons.addButton("Quit", QDialogButtonBox.ButtonRole.RejectRole)
        self.buttons.accepted.connect(self.attempt)
        self.buttons.rejected.connect(self.reject)

        form = QFormLayout(self)
        form.addRow("Store", self.stores)
        form.addRow("Passphrase", self.passphrase)
        form.addRow(self.message)
        form.addRow(self.buttons)
        self.passphrase.setFocus()

    def attempt(self) -> None:
        alias, passphrase = self.stores.currentText(), self.passphrase.text()
        self.set_busy(True, "Unlocking…")
        self.worker.run(lambda: self.service.open(alias, passphrase), self._opened, self._failed)

    def _opened(self, snapshot: Snapshot) -> None:
        self.snapshot = snapshot
        self.passphrase.clear()
        self.accept()

    def _failed(self, exc: Exception) -> None:
        self.set_busy(False, "Wrong passphrase." if isinstance(exc, BadPassphrase) else str(exc))
        self.passphrase.selectAll()
        self.passphrase.setFocus()

    def set_busy(self, busy: bool, message: str) -> None:
        self.unlock.setEnabled(not busy)
        self.passphrase.setEnabled(not busy)
        self.stores.setEnabled(not busy)
        self.message.setText(message)


# -- entry editor -------------------------------------------------------------


class EntryDialog(QDialog):
    """Create an entry, or write a new version of one."""

    def __init__(
        self,
        snapshot: Snapshot,
        entry: EntryInfo | None = None,
        vault_id: bytes | None = None,
        parent: QWidget | None = None,
    ):
        super().__init__(parent)
        self.snapshot, self.entry = snapshot, entry
        self.setWindowTitle("Edit entry" if entry else "New entry")
        self.setMinimumWidth(460)

        self.vault = QComboBox()
        choices = [entry.vault] if entry else snapshot.writable()
        for vault in choices:
            self.vault.addItem(vault.label, vault.id)
        if vault_id is not None and (index := self.vault.findData(vault_id)) >= 0:
            self.vault.setCurrentIndex(index)
        self.vault.setEnabled(entry is None)

        get = entry.get if entry else (lambda name: "")
        self.title = QLineEdit(get("title"))
        self.username = QLineEdit(get("username"))
        self.password, show = _password_field(get("password"))
        self.length = QSpinBox()
        self.length.setRange(8, 128)
        self.length.setValue(GENERATED_LENGTH)
        self.length.setToolTip("Length of a generated password")
        generate = QPushButton("Generate")
        generate.clicked.connect(self._generate)
        self.url = QLineEdit(get("url"))
        self.notes = QPlainTextEdit(get("notes"))
        self.notes.setTabChangesFocus(True)
        self.message = QLabel()
        self.message.setWordWrap(True)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self._check)
        buttons.rejected.connect(self.reject)

        form = QFormLayout(self)
        form.addRow("Vault", self.vault)
        form.addRow("Title", self.title)
        form.addRow("Username", self.username)
        form.addRow("Password", _row(self.password, show, self.length, generate))
        form.addRow("URL", self.url)
        form.addRow("Notes", self.notes)
        form.addRow(self.message)
        form.addRow(buttons)
        self.title.setFocus()

    def _generate(self) -> None:
        self.password.setText(generate_password(self.length.value()))

    def _check(self) -> None:
        title, vault_id = self.title.text().strip(), self.vault.currentData()
        if vault_id is None:
            self.message.setText("You can write to no vault.")
        elif not title:
            self.message.setText("An entry needs a title.")
        elif any(
            e.vault.id == vault_id
            and e.title.casefold() == title.casefold()
            and (self.entry is None or e.id != self.entry.id)
            for e in self.snapshot.entries
        ):
            self.message.setText(f"This vault already has an entry titled {title!r}.")
        else:
            self.accept()

    def result_fields(self) -> tuple[bytes, dict[str, Any]]:
        """The chosen vault and the fields to store; custom fields are kept."""
        fields = dict(self.entry.fields or {}) if self.entry else {}
        values = {
            "title": self.title.text().strip(),
            "username": self.username.text().strip(),
            "password": self.password.text(),
            "url": self.url.text().strip(),
            "notes": self.notes.toPlainText().strip(),
        }
        for name, value in values.items():
            if value or name in ("title", "password"):
                fields[name] = value
            else:
                fields.pop(name, None)
        return self.vault.currentData(), fields


# -- main window --------------------------------------------------------------


class MainWindow(QMainWindow):
    #: The snapshot, or whether a call to the store is running, has changed.
    changed = Signal()

    def __init__(self, worker: Worker, service: Service):
        super().__init__()
        self.worker, self.service = worker, service
        self.snapshot: Snapshot | None = None
        self.shown: list[EntryInfo] = []
        self.current: EntryInfo | None = None
        self.locked = False
        self._copied: str | None = None
        self._busy = False
        self.resize(1100, 640)

        self.search = QLineEdit()
        self.search.setPlaceholderText("Search title, username, URL, notes")
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(self._fill_table)

        toolbar = QToolBar()
        toolbar.setMovable(False)
        self.addToolBar(toolbar)
        self.new_action = self._action("New entry", QKeySequence.StandardKey.New, self.new_entry)
        self.vault_action = self._action("New vault", QKeySequence("Ctrl+Shift+N"), self.new_vault)
        self.sync_action = self._action("Sync", QKeySequence.StandardKey.Refresh, self.refresh)
        self.lock_action = self._action("Lock", QKeySequence("Ctrl+L"), self.lock)
        find = self._action("Find", QKeySequence.StandardKey.Find, self.search.setFocus)
        copy_user = self._action("Copy username", QKeySequence("Ctrl+B"), self.copy_username)
        copy_pass = self._action("Copy password", QKeySequence("Ctrl+Shift+C"), self.copy_password)
        toolbar.addAction(self.new_action)
        toolbar.addAction(self.vault_action)
        self.users_action = self._action("Users", QKeySequence("Ctrl+U"), self.manage_users)
        self.members_action = self._action("Members", QKeySequence("Ctrl+M"), self.manage_members)
        toolbar.addAction(self.users_action)
        toolbar.addAction(self.members_action)
        toolbar.addAction(self.sync_action)
        toolbar.addWidget(self.search)
        toolbar.addAction(self.lock_action)
        self.addActions([find, copy_user, copy_pass])

        self.banner = QLabel()
        self.banner.setWordWrap(True)
        self.banner.setTextFormat(Qt.TextFormat.PlainText)
        self.banner.setContentsMargins(8, 6, 8, 6)
        self.banner.setAutoFillBackground(True)
        self.banner.setBackgroundRole(self.banner.palette().ColorRole.ToolTipBase)
        self.banner.setForegroundRole(self.banner.palette().ColorRole.ToolTipText)

        self.vaults = QListWidget()
        self.vaults.currentRowChanged.connect(self._fill_table)

        self.table = QTableWidget(0, len(COLUMNS))
        self.table.setHorizontalHeaderLabels(COLUMNS)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().hide()
        self.table.setShowGrid(False)
        self.table.setAlternatingRowColors(True)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        for column in (0, 2):  # title and URL share what is left
            header.setSectionResizeMode(column, QHeaderView.ResizeMode.Stretch)
        self.table.itemSelectionChanged.connect(self._select)
        self.table.itemDoubleClicked.connect(lambda _item: self.copy_password())

        splitter = QSplitter()
        splitter.addWidget(self.vaults)
        splitter.addWidget(self.table)
        splitter.addWidget(self._detail_panel())
        splitter.setSizes([170, 560, 370])
        central = QWidget()
        layout = QVBoxLayout(central)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(self.banner)
        layout.addWidget(splitter, 1)
        self.setCentralWidget(central)

        self.place = QLabel()
        self.statusBar().addPermanentWidget(self.place)

        self._clipboard_timer = QTimer(self)
        self._clipboard_timer.setSingleShot(True)
        self._clipboard_timer.timeout.connect(self._clear_clipboard)
        self._refresh_timer = QTimer(self)
        self._refresh_timer.setInterval(REFRESH_SECONDS * 1000)
        self._refresh_timer.timeout.connect(lambda: self.refresh(quiet=True))

    def _action(self, text: str, shortcut: Any, handler: Callable[[], Any]) -> QAction:
        action = QAction(text, self)
        action.setShortcut(shortcut)
        action.setToolTip(f"{text} ({action.shortcut().toString()})")
        action.triggered.connect(lambda _checked=False: handler())
        return action

    def _detail_panel(self) -> QWidget:
        self.d_title = QLabel()
        font = self.d_title.font()
        font.setPointSizeF(font.pointSizeF() * 1.3)
        font.setBold(True)
        self.d_title.setFont(font)
        self.d_title.setWordWrap(True)
        self.d_title.setTextFormat(Qt.TextFormat.PlainText)
        self.d_username = QLineEdit()
        self.d_username.setReadOnly(True)
        user_copy = QPushButton("Copy")
        user_copy.clicked.connect(self.copy_username)
        self.d_password, self.d_show = _password_field(read_only=True)
        pass_copy = QPushButton("Copy")
        pass_copy.clicked.connect(self.copy_password)
        self.d_url = QLineEdit()
        self.d_url.setReadOnly(True)
        self.d_open = QPushButton("Open")
        self.d_open.clicked.connect(self._open_url)
        self.d_notes = QPlainTextEdit()
        self.d_notes.setReadOnly(True)
        self.d_other = QLabel()
        self.d_other.setWordWrap(True)
        self.d_other.setTextFormat(Qt.TextFormat.PlainText)
        self.d_other.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.d_updated = QLabel()
        self.d_updated.setWordWrap(True)
        self.d_exposed = QLabel()
        self.d_exposed.setWordWrap(True)
        self.d_exposed.setTextFormat(Qt.TextFormat.PlainText)
        self.edit_button = QPushButton("Edit")
        self.edit_button.clicked.connect(self.edit_entry)
        self.delete_button = QPushButton("Delete")
        self.delete_button.clicked.connect(self.delete_entry)

        self.detail = QWidget()
        form = QFormLayout(self.detail)
        form.addRow(self.d_title)
        form.addRow("Username", _row(self.d_username, user_copy))
        form.addRow("Password", _row(self.d_password, self.d_show, pass_copy))
        form.addRow("URL", _row(self.d_url, self.d_open))
        form.addRow("Notes", self.d_notes)
        form.addRow("Other", self.d_other)
        form.addRow("Updated", self.d_updated)
        form.addRow(self.d_exposed)
        buttons = QHBoxLayout()
        buttons.addStretch(1)
        buttons.addWidget(self.edit_button)
        buttons.addWidget(self.delete_button)
        form.addRow(buttons)
        self.detail.setEnabled(False)
        return self.detail

    # -- talking to the store ---------------------------------------------

    def _run(
        self, job: Callable[[], Awaitable[Snapshot]], message: str, *, quiet: bool = False
    ) -> None:
        if self._busy:
            return
        self._busy = True
        self._enable()
        self.statusBar().showMessage(message)

        def done(snapshot: Snapshot) -> None:
            self._busy = False
            self.statusBar().clearMessage()
            if not self.locked:
                self.show_snapshot(snapshot)

        def failed(exc: Exception) -> None:
            self._busy = False
            self._enable()
            self.statusBar().showMessage(f"Failed: {exc}", 15000)
            if not quiet or isinstance(exc, VaultError):
                QMessageBox.warning(self, "CairnVault", str(exc))

        self.worker.run(job, done, failed)

    def refresh(self, *, quiet: bool = False) -> None:
        if self.locked or (quiet and QApplication.activeModalWidget() is not None):
            return
        self._run(self.service.refresh, "Syncing…", quiet=quiet)

    def show_snapshot(self, snapshot: Snapshot) -> None:
        self.locked = False
        self.snapshot = snapshot
        self.setWindowTitle(f"{snapshot.store_name} [{snapshot.alias}] - CairnVault")
        who = snapshot.user or "not a user of this store"
        where = "" if snapshot.online else "  ·  OFFLINE, read only"
        self.place.setText(f"{who}  ·  commit {snapshot.head}{where}")

        notes = list(snapshot.warnings)
        if exposed := sum(1 for e in snapshot.entries if e.exposed_to):
            notes.insert(0, f"{exposed} password(s) are known to former members: change them")
        if snapshot.user is None:
            notes.insert(0, "your key is not a user of this store")
        elif not snapshot.vaults:
            notes.insert(0, "you can open no vault yet: create one with New vault")
        self.banner.setText("\n".join(f"⚠ {note}" for note in notes))
        self.banner.setVisible(bool(notes))

        chosen = self._vault_filter()
        self.vaults.blockSignals(True)
        self.vaults.clear()
        everything = QListWidgetItem(f"All vaults ({len(snapshot.entries)})")
        self.vaults.addItem(everything)
        for vault in snapshot.vaults:
            item = QListWidgetItem(f"{vault.label} ({vault.entry_count})")
            item.setData(ROLE_ID, vault.id)
            item.setToolTip(f"You are {vault.role} of this vault")
            self.vaults.addItem(item)
            if vault.id == chosen:
                self.vaults.setCurrentItem(item)
        if self.vaults.currentRow() < 0:
            self.vaults.setCurrentRow(0)
        self.vaults.blockSignals(False)
        self._fill_table()
        self._enable()
        self._refresh_timer.start()

    def _enable(self) -> None:
        online = self.snapshot is not None and self.snapshot.online and not self._busy
        self.new_action.setEnabled(online and bool(self.snapshot and self.snapshot.writable()))
        self.sync_action.setEnabled(not self._busy)
        self.vault_action.setEnabled(online and self.snapshot.user is not None)
        writable = online and self.current is not None and self.current.vault.role != "reader"
        self.edit_button.setEnabled(writable and self.current.fields is not None)
        self.delete_button.setEnabled(writable)
        self.users_action.setEnabled(self.snapshot is not None)
        self.members_action.setEnabled(bool(self.snapshot and self.snapshot.vaults))
        self.changed.emit()

    def ready(self) -> bool:
        """Whether a change can be sent to the store now."""
        return self.snapshot is not None and self.snapshot.online and not self._busy

    def run(self, job: Callable[[], Awaitable[Snapshot]], message: str) -> None:
        self._run(job, message)

    def manage_users(self) -> None:
        if self.snapshot is not None:
            UsersDialog(self).exec()

    def manage_members(self) -> None:
        if self.snapshot is not None and self.snapshot.vaults:
            MembersDialog(self, self._vault_filter()).exec()

    # -- the list -----------------------------------------------------------

    def _vault_filter(self) -> bytes | None:
        item = self.vaults.currentItem()
        return item.data(ROLE_ID) if item else None

    def _fill_table(self, *_: object) -> None:
        if self.snapshot is None:
            return
        keep = self.current.id if self.current else None
        vault_id, needle = self._vault_filter(), self.search.text().strip().casefold()
        self.shown = [
            e
            for e in self.snapshot.entries
            if (vault_id is None or e.vault.id == vault_id)
            and (
                not needle
                or any(needle in e.get(f).casefold() for f in ("title", "username", "url", "notes"))
            )
        ]
        self.table.blockSignals(True)
        self.table.setRowCount(len(self.shown))
        selected = -1
        for row, entry in enumerate(self.shown):
            title = ("⚠ " if entry.exposed_to else "") + entry.title
            cells = (title, entry.get("username"), entry.get("url"), entry.vault.label)
            for column, text in enumerate((*cells, entry.updated[:10])):
                self.table.setItem(row, column, QTableWidgetItem(text))
            if entry.id == keep:
                selected = row
        self.table.clearSelection()
        if selected >= 0:
            self.table.selectRow(selected)
        self.table.blockSignals(False)
        self._select()

    def _select(self) -> None:
        rows = self.table.selectionModel().selectedRows()
        entry = self.shown[rows[0].row()] if rows else None
        changed = entry is None or self.current is None or entry.id != self.current.id
        self.current = entry
        self.detail.setEnabled(entry is not None)
        if changed:
            self.d_show.setChecked(False)
        get = entry.get if entry else (lambda name: "")
        self.d_title.setText(entry.path if entry else "")
        self.d_username.setText(get("username"))
        self.d_password.setText(get("password"))
        self.d_url.setText(get("url"))
        self.d_open.setEnabled(get("url").startswith(("http://", "https://")))
        self.d_notes.setPlainText(get("notes"))
        other = {
            k: v for k, v in ((entry.fields or {}) if entry else {}).items() if k not in FIELDS
        }
        self.d_other.setText("\n".join(f"{name}: {other[name]}" for name in sorted(other)))
        self.d_updated.setText("")
        self.d_exposed.setText("")
        if entry and self.snapshot:
            name = self.snapshot.name(entry.author)
            self.d_updated.setText(f"{entry.updated} by {name} (version {entry.versions})")
            if entry.exposed_to:
                who = ", ".join(self.snapshot.name(pk) for pk in entry.exposed_to)
                self.d_exposed.setText(f"⚠ This password was readable by {who}: change it.")
        self._enable()

    # -- actions ------------------------------------------------------------

    def new_entry(self) -> None:
        if self.snapshot is None or not self.new_action.isEnabled():
            return
        dialog = EntryDialog(self.snapshot, vault_id=self._vault_filter(), parent=self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            vault_id, fields = dialog.result_fields()
            self._run(lambda: self.service.save(vault_id, fields), "Saving…")

    def new_vault(self) -> None:
        if not self.vault_action.isEnabled():
            return
        name, accepted = QInputDialog.getText(
            self, "New vault", "Name of the vault (you will be its owner):"
        )
        if accepted and name.strip():
            self._run(lambda: self.service.create_vault(name.strip()), "Creating the vault…")

    def edit_entry(self) -> None:
        entry = self.current
        if self.snapshot is None or entry is None:
            return
        dialog = EntryDialog(self.snapshot, entry, parent=self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            vault_id, fields = dialog.result_fields()
            if fields != entry.fields:
                self._run(lambda: self.service.save(vault_id, fields, entry.id), "Saving…")

    def delete_entry(self) -> None:
        entry = self.current
        if entry is None:
            return
        answer = QMessageBox.question(
            self,
            "Delete entry",
            f"Delete {entry.path}?\n\nIts history stays in the log.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer == QMessageBox.StandardButton.Yes:
            self._run(lambda: self.service.delete(entry.vault.id, entry.id), "Deleting…")

    def copy_username(self) -> None:
        self._copy("username", forget=False)

    def copy_password(self) -> None:
        self._copy("password", forget=True)

    def _copy(self, field: str, *, forget: bool) -> None:
        entry = self.current
        if entry is None or not entry.get(field):
            return
        value = entry.get(field)
        QGuiApplication.clipboard().setText(value)
        if forget:
            self._copied = value
            self._clipboard_timer.start(CLIPBOARD_SECONDS * 1000)
            note = f"; the clipboard clears in {CLIPBOARD_SECONDS}s"
        else:
            note = ""
        self.statusBar().showMessage(f"Copied the {field} of {entry.path}{note}.", 8000)

    def _clear_clipboard(self) -> None:
        """Empty the clipboard if it still holds the password we put there."""
        self._clipboard_timer.stop()
        clipboard = QGuiApplication.clipboard()
        if self._copied is not None and clipboard.text() == self._copied:
            clipboard.clear()
            self.statusBar().showMessage("Clipboard cleared.", 5000)
        self._copied = None

    def _open_url(self) -> None:
        url = self.d_url.text()
        if url.startswith(("http://", "https://")):
            QDesktopServices.openUrl(QUrl(url))

    def forget(self) -> None:
        """Drop everything decrypted from the window."""
        self.locked = True
        self._refresh_timer.stop()
        self._clear_clipboard()
        self.snapshot, self.shown, self.current = None, [], None
        self.search.clear()
        self.vaults.clear()
        self.table.setRowCount(0)
        self._select()

    def lock(self) -> None:
        self.forget()
        self.hide()
        self.worker.run(self.service.close, lambda _: None, lambda _exc: None)
        dialog = UnlockDialog(self.worker, self.service, self.service.alias or None)
        if dialog.exec() == QDialog.DialogCode.Accepted and dialog.snapshot is not None:
            self.show_snapshot(dialog.snapshot)
            self.show()
        else:
            QApplication.quit()

    def closeEvent(self, event: QCloseEvent) -> None:
        self.forget()
        super().closeEvent(event)


# -- start --------------------------------------------------------------------


def _first_snapshot(worker: Worker, service: Service, alias: str | None) -> Snapshot | None:
    """Open with the key from `cairnvault unlock` if there is one, else ask."""
    dialog = UnlockDialog(worker, service, alias)
    dialog.set_busy(True, "Opening…")
    worker.run(
        lambda: service.open(alias, None),
        dialog._opened,
        lambda exc: dialog.set_busy(False, "" if isinstance(exc, BadPassphrase) else str(exc)),
    )
    accepted = dialog.exec() == QDialog.DialogCode.Accepted
    return dialog.snapshot if accepted else None


def main(home: Path | None = None, alias: str | None = None) -> int:
    quiet_storage_engine(False)
    app = QApplication.instance() or QApplication([])
    app.setApplicationName("CairnVault")
    profile = Profile(home)
    try:
        if not profile.keyfile.exists():
            raise VaultError(f"There is no key file at {profile.keyfile}.")
        profile.load(alias)
    except VaultError as exc:
        QMessageBox.information(
            None,
            "CairnVault",
            f"{exc}\n\nSet up this machine from a terminal first:\n\n"
            "    cairnvault keygen\n    cairnvault init … or cairnvault join …",
        )
        return 1

    worker, service = Worker(), Service(profile)
    try:
        snapshot = _first_snapshot(worker, service, alias)
        if snapshot is None:
            return 0
        window = MainWindow(worker, service)
        window.show_snapshot(snapshot)
        window.show()
        return app.exec()
    finally:
        worker.stop(service.close)
