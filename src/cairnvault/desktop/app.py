"""The window: a sidebar to choose what to look at, and the page that shows it."""

from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QAction, QCloseEvent, QGuiApplication, QKeySequence
from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QStackedWidget,
    QTabBar,
    QVBoxLayout,
    QWidget,
)

from cairnvault.cli import quiet_storage_engine
from cairnvault.desktop.entries import EntriesPage
from cairnvault.desktop.people import MembersPage, UsersPage
from cairnvault.desktop.service import Service, Snapshot
from cairnvault.desktop.widgets import Page, heading, plain
from cairnvault.desktop.worker import Worker
from cairnvault.errors import BadPassphrase, VaultError
from cairnvault.profile import Profile

CLIPBOARD_SECONDS = 30
REFRESH_SECONDS = 60
ROLE_PLACE = Qt.ItemDataRole.UserRole
ALL, VAULT, USERS = "all", "vault", "users"
SIDEBAR_STYLE = """
QListWidget { background: transparent; border: none; outline: none; }
QListWidget::item { padding: 5px 8px; border-radius: 4px; }
QListWidget::item:selected { background: palette(highlight); color: palette(highlighted-text); }
"""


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


# -- main window --------------------------------------------------------------


class MainWindow(QMainWindow):
    def __init__(self, worker: Worker, service: Service):
        super().__init__()
        self.worker, self.service = worker, service
        self.snapshot: Snapshot | None = None
        self.locked = False
        #: What the body shows: (ALL | VAULT | USERS, vault id).
        self.place: tuple[str, bytes | None] = (ALL, None)
        self._copied: str | None = None
        self._busy = False
        self.resize(1180, 660)

        self.entries = EntriesPage(self)
        self.members = MembersPage(self)
        self.users = UsersPage(self)
        self.pages = QStackedWidget()
        for page in (self.entries, self.members, self.users):
            self.pages.addWidget(page)

        self.banner = plain()
        self.banner.setContentsMargins(8, 6, 8, 6)
        self.banner.setAutoFillBackground(True)
        self.banner.setBackgroundRole(self.banner.palette().ColorRole.ToolTipBase)
        self.banner.setForegroundRole(self.banner.palette().ColorRole.ToolTipText)
        self.title = heading(scale=1.5)
        self.subtitle = QLabel()
        self.subtitle.setEnabled(False)  # greyed
        self.tabs = QTabBar()
        self.tabs.addTab("Entries")
        self.tabs.addTab("Members")
        self.tabs.setDrawBase(False)
        self.tabs.currentChanged.connect(lambda _index: self._show_place())
        top = QHBoxLayout()
        top.addWidget(self.title)
        top.addWidget(self.subtitle, 1, Qt.AlignmentFlag.AlignBottom)
        top.addWidget(self.tabs)
        body = QWidget()
        column = QVBoxLayout(body)
        column.addWidget(self.banner)
        column.addLayout(top)
        column.addWidget(self.pages, 1)

        central = QWidget()
        layout = QHBoxLayout(central)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(self._sidebar())
        layout.addWidget(body, 1)
        self.setCentralWidget(central)

        self._shortcut(QKeySequence.StandardKey.New, self.new_entry)
        self._shortcut(QKeySequence("Ctrl+Shift+N"), self.new_vault)
        self._shortcut(QKeySequence.StandardKey.Find, self.find)
        self._shortcut(QKeySequence.StandardKey.Refresh, self.refresh)
        self._shortcut(QKeySequence("Ctrl+L"), self.lock)
        self._shortcut(QKeySequence("Ctrl+B"), lambda: self.entries.copy("username"))
        self._shortcut(QKeySequence("Ctrl+Shift+C"), lambda: self.entries.copy("password"))
        self._shortcut(QKeySequence(Qt.Key.Key_Escape), lambda: self.page().close_panel())

        self._clipboard_timer = QTimer(self)
        self._clipboard_timer.setSingleShot(True)
        self._clipboard_timer.timeout.connect(self._clear_clipboard)
        self._refresh_timer = QTimer(self)
        self._refresh_timer.setInterval(REFRESH_SECONDS * 1000)
        self._refresh_timer.timeout.connect(lambda: self.refresh(quiet=True))

    def _sidebar(self) -> QWidget:
        self.store_name = heading()
        self.store_name.setWordWrap(True)
        self.nav = QListWidget()
        self.nav.setStyleSheet(SIDEBAR_STYLE)
        self.nav.currentItemChanged.connect(self._nav_changed)
        self.vault_button = QPushButton("+  New vault")
        self.vault_button.setFlat(True)
        self.vault_button.setToolTip("New vault (Ctrl+Shift+N)")
        self.vault_button.clicked.connect(self.new_vault)
        self.identity = plain()
        self.sync_button = QPushButton("Sync")
        self.sync_button.setToolTip("Sync with the bucket (F5)")
        self.sync_button.clicked.connect(lambda: self.refresh())
        lock = QPushButton("Lock")
        lock.setToolTip("Lock (Ctrl+L)")
        lock.clicked.connect(self.lock)
        bottom = QHBoxLayout()
        bottom.addWidget(self.sync_button)
        bottom.addWidget(lock)

        sidebar = QWidget()
        sidebar.setFixedWidth(220)
        sidebar.setAutoFillBackground(True)
        sidebar.setBackgroundRole(sidebar.palette().ColorRole.AlternateBase)
        layout = QVBoxLayout(sidebar)
        layout.addWidget(self.store_name)
        layout.addWidget(self.nav, 1)
        layout.addWidget(self.vault_button)
        layout.addWidget(self.identity)
        layout.addLayout(bottom)
        return sidebar

    def _shortcut(self, keys: Any, handler: Callable[[], Any]) -> None:
        action = QAction(self)
        action.setShortcut(keys)
        action.triggered.connect(lambda _checked=False: handler())
        self.addAction(action)

    # -- talking to the store -----------------------------------------------

    def ready(self) -> bool:
        """Whether a change can be sent to the store now."""
        return self.snapshot is not None and self.snapshot.online and not self._busy

    def run(
        self,
        job: Callable[[], Awaitable[Snapshot]],
        message: str,
        *,
        then: Callable[[], None] | None = None,
        quiet: bool = False,
    ) -> None:
        """Send a call to the store; show its snapshot, then call `then`."""
        if self._busy:
            return
        self._set_busy(True)
        self.statusBar().showMessage(message)

        def done(snapshot: Snapshot) -> None:
            self._busy = False
            self.statusBar().clearMessage()
            if not self.locked:
                self.show_snapshot(snapshot)
                if then is not None:
                    then()

        def failed(exc: Exception) -> None:
            self._set_busy(False)
            self.statusBar().showMessage(f"Failed: {exc}", 15000)
            if not quiet or isinstance(exc, VaultError):
                QMessageBox.warning(self, "CairnVault", str(exc))

        self.worker.run(job, done, failed)

    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        self.sync_button.setEnabled(not busy)
        self.vault_button.setEnabled(self.ready() and self.snapshot.user is not None)
        self.page().refresh()

    def confirm(self, title: str, text: str) -> bool:
        answer = QMessageBox.question(
            self,
            title,
            text,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        return answer == QMessageBox.StandardButton.Yes

    def refresh(self, *, quiet: bool = False) -> None:
        # A background sync never interrupts a form being filled in.
        if self.locked or (quiet and (self.page().in_form or QApplication.activeModalWidget())):
            return
        self.run(self.service.refresh, "Syncing…", quiet=quiet)

    # -- what is shown --------------------------------------------------------

    def page(self) -> Page:
        return self.pages.currentWidget()

    def show_snapshot(self, snapshot: Snapshot) -> None:
        self.locked = False
        self._busy = False
        self.snapshot = snapshot
        self.setWindowTitle(f"{snapshot.store_name} - CairnVault")
        self.store_name.setText(snapshot.store_name)
        who = snapshot.user or "not a user of this store"
        role = " (admin)" if snapshot.admin else ""
        state = "" if snapshot.online else "\nOFFLINE: read only"
        self.identity.setText(f"{who}{role}\ncommit {snapshot.head}{state}")

        notes = list(snapshot.warnings)
        if exposed := sum(1 for e in snapshot.entries if e.exposed_to):
            notes.insert(0, f"{exposed} password(s) are known to former members: change them")
        if snapshot.user is None:
            notes.insert(0, "your key is not a user of this store: send an admin your public key")
        elif not snapshot.vaults:
            notes.insert(0, "you can open no vault yet: create one with New vault")
        self.banner.setText("\n".join(f"⚠ {note}" for note in notes))
        self.banner.setVisible(bool(notes))

        if self.place[0] == VAULT and all(v.id != self.place[1] for v in snapshot.vaults):
            self.place = (ALL, None)  # we lost access to the vault we were looking at
        self.nav.blockSignals(True)
        self.nav.clear()
        self._nav_header("ENTRIES")
        self._nav_item(f"All entries  ({len(snapshot.entries)})", (ALL, None))
        for vault in snapshot.vaults:
            mark = "⚠ " if vault.rotation_pending else ""
            item = self._nav_item(f"{mark}{vault.label}  ({vault.entry_count})", (VAULT, vault.id))
            item.setToolTip(f"You are {vault.role} of this vault")
        self._nav_header("STORE")
        self._nav_item(f"Users  ({len(snapshot.users)})", (USERS, None))
        self.nav.blockSignals(False)
        self._set_busy(False)
        self._show_place()
        self._refresh_timer.start()

    def _nav_header(self, text: str) -> None:
        item = QListWidgetItem(text)
        item.setFlags(Qt.ItemFlag.NoItemFlags)
        font = item.font()
        font.setPointSizeF(font.pointSizeF() * 0.85)
        font.setBold(True)
        item.setFont(font)
        self.nav.addItem(item)

    def _nav_item(self, text: str, place: tuple[str, bytes | None]) -> QListWidgetItem:
        item = QListWidgetItem(text)
        item.setData(ROLE_PLACE, place)
        self.nav.addItem(item)
        if place == self.place:
            self.nav.setCurrentItem(item)
        return item

    def _nav_changed(self, item: QListWidgetItem | None) -> None:
        place = item.data(ROLE_PLACE) if item else None
        if place is not None and tuple(place) != self.place:
            self.place = (place[0], place[1])
            self.tabs.blockSignals(True)
            self.tabs.setCurrentIndex(0)
            self.tabs.blockSignals(False)
            self._show_place()

    def go(self, kind: str, vault_id: bytes | None = None, *, members: bool = False) -> None:
        """Show all entries, one vault (its entries or its members), or the users."""
        self.place = (kind, vault_id)
        for index in range(self.nav.count()):
            if self.nav.item(index).data(ROLE_PLACE) == self.place:
                self.nav.blockSignals(True)
                self.nav.setCurrentRow(index)
                self.nav.blockSignals(False)
        self.tabs.blockSignals(True)
        self.tabs.setCurrentIndex(1 if members else 0)
        self.tabs.blockSignals(False)
        self._show_place()

    def _show_place(self) -> None:
        snapshot = self.snapshot
        if snapshot is None:
            return
        kind, vault_id = self.place
        vault = next((v for v in snapshot.vaults if v.id == vault_id), None)
        self.tabs.setVisible(kind == VAULT)
        if kind == USERS:
            self.title.setText("Users")
            self.subtitle.setText("Who may use this store")
            page: Page = self.users
        elif kind == VAULT and vault is not None:
            self.title.setText(vault.label)
            self.subtitle.setText(f"You are {vault.role} of this vault")
            self.tabs.setTabText(0, f"Entries ({vault.entry_count})")
            self.tabs.setTabText(1, f"Members ({len(vault.members)})")
            page = self.members if self.tabs.currentIndex() == 1 else self.entries
            self.entries.set_scope(vault.id)
            self.members.set_scope(vault.id)
        else:
            self.title.setText("All entries")
            self.subtitle.setText("Every vault you can open")
            self.entries.set_scope(None)
            page = self.entries
        self.pages.setCurrentWidget(page)
        page.refresh()

    # -- actions --------------------------------------------------------------

    def new_entry(self) -> None:
        if self.page() is not self.entries:
            self.go(*self.place)
        self.entries.new()

    def find(self) -> None:
        if self.page() is not self.entries:
            self.go(*self.place) if self.place[0] != USERS else self.go(ALL)
        self.entries.search.setFocus()
        self.entries.search.selectAll()

    def new_vault(self) -> None:
        if not self.vault_button.isEnabled():
            return
        name, accepted = QInputDialog.getText(
            self, "New vault", "Name of the vault (you will be its owner):"
        )
        name = name.strip()
        if accepted and name:
            self.run(lambda: self.service.create_vault(name), "Creating the vault…")

    def copy(self, text: str, what: str, *, secret: bool = False) -> None:
        """Put `text` on the clipboard; a secret is taken back after a while."""
        QGuiApplication.clipboard().setText(text)
        note = ""
        if secret:
            self._copied = text
            self._clipboard_timer.start(CLIPBOARD_SECONDS * 1000)
            note = f"; the clipboard clears in {CLIPBOARD_SECONDS}s"
        self.statusBar().showMessage(f"Copied {what}{note}.", 8000)

    def _clear_clipboard(self) -> None:
        """Empty the clipboard if it still holds the password we put there."""
        self._clipboard_timer.stop()
        clipboard = QGuiApplication.clipboard()
        if self._copied is not None and clipboard.text() == self._copied:
            clipboard.clear()
            self.statusBar().showMessage("Clipboard cleared.", 5000)
        self._copied = None

    def forget(self) -> None:
        """Drop everything decrypted from the window."""
        self.locked = True
        self._refresh_timer.stop()
        self._clear_clipboard()
        self.snapshot = None
        self.nav.clear()
        self.entries.search.clear()
        for page in (self.entries, self.members, self.users):
            page.selected_key, page.in_form = None, False
            page.refresh()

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
