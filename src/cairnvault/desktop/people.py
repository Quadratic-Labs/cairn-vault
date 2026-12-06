"""
Who is in the store, and who can open each vault.

Both dialogs stay open while a change is sent and redraw from the
window's next snapshot. The store decides what is allowed: a refusal
(the last admin, the last owner) comes back as its error message.
"""

from typing import Any

from PySide6.QtGui import QGuiApplication
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from cairnvault import crypto
from cairnvault.desktop.service import Snapshot
from cairnvault.state import User
from cairnvault.store import VaultInfo

ROLES = ("reader", "writer", "owner")


def _table(*columns: str) -> QTableWidget:
    table = QTableWidget(0, len(columns))
    table.setHorizontalHeaderLabels(columns)
    table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    table.verticalHeader().hide()
    table.setShowGrid(False)
    header = table.horizontalHeader()
    header.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
    header.setStretchLastSection(True)
    return table


def _fill(table: QTableWidget, rows: list[tuple[str, ...]], selected: int) -> None:
    table.blockSignals(True)
    table.setRowCount(len(rows))
    for row, cells in enumerate(rows):
        for column, text in enumerate(cells):
            table.setItem(row, column, QTableWidgetItem(text))
    table.clearSelection()
    if selected >= 0:
        table.selectRow(selected)
    table.blockSignals(False)


def _selected(table: QTableWidget) -> int:
    rows = table.selectionModel().selectedRows()
    return rows[0].row() if rows else -1


class _Following(QDialog):
    """A dialog redrawn whenever the window's snapshot or busy state changes."""

    def __init__(self, main: Any):
        super().__init__(main)
        self.main = main
        main.changed.connect(self.fill)

    def done(self, result: int) -> None:
        self.main.changed.disconnect(self.fill)
        super().done(result)

    def fill(self) -> None:
        raise NotImplementedError

    def confirm(self, title: str, text: str) -> bool:
        answer = QMessageBox.question(
            self,
            title,
            text,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        return answer == QMessageBox.StandardButton.Yes


# -- users --------------------------------------------------------------------


class AddUserDialog(QDialog):
    def __init__(self, snapshot: Snapshot, parent: QWidget | None = None):
        super().__init__(parent)
        self.snapshot = snapshot
        self.pk = b""
        self.setWindowTitle("Add user")
        self.setMinimumWidth(560)
        self.name = QLineEdit()
        self.key = QLineEdit()
        self.key.setPlaceholderText("cvpk-…  (they see it in Users, or with `cairnvault whoami`)")
        self.admin = QCheckBox("Store admin: may add and remove users")
        self.message = QLabel()
        self.message.setWordWrap(True)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.check)
        buttons.rejected.connect(self.reject)
        form = QFormLayout(self)
        form.addRow("Name", self.name)
        form.addRow("Public key", self.key)
        form.addRow(self.admin)
        form.addRow(self.message)
        form.addRow(buttons)

    def check(self) -> None:
        name = self.name.text().strip()
        try:
            pk = crypto.decode_public_key(self.key.text())
        except ValueError as exc:
            text = str(exc)
            self.message.setText(text[:1].upper() + text[1:] + ".")
            return
        if not name:
            self.message.setText("A user needs a name.")
        elif any(u.pk == pk for u in self.snapshot.users):
            self.message.setText(f"This key already belongs to {self.snapshot.name(pk)}.")
        elif any(u.name.casefold() == name.casefold() for u in self.snapshot.users):
            self.message.setText(f"There is already a user named {name}.")
        else:
            self.pk = pk
            self.accept()


class UsersDialog(_Following):
    def __init__(self, main: Any):
        super().__init__(main)
        self.setWindowTitle("Users")
        self.resize(760, 420)
        self.users: list[User] = []

        self.own_key = QLineEdit()
        self.own_key.setReadOnly(True)
        copy = QPushButton("Copy")
        copy.clicked.connect(lambda: QGuiApplication.clipboard().setText(self.own_key.text()))
        own = QHBoxLayout()
        own.addWidget(QLabel("Your public key"))
        own.addWidget(self.own_key, 1)
        own.addWidget(copy)

        self.table = _table("Name", "Role", "Public key")
        self.table.itemSelectionChanged.connect(self._enable)
        self.note = QLabel()
        self.note.setWordWrap(True)
        self.add_button = QPushButton("Add user…")
        self.add_button.clicked.connect(self.add)
        self.admin_button = QPushButton("Make admin")
        self.admin_button.clicked.connect(self.toggle_admin)
        self.remove_button = QPushButton("Remove…")
        self.remove_button.clicked.connect(self.remove)
        close = QPushButton("Close")
        close.clicked.connect(self.accept)
        buttons = QHBoxLayout()
        for button in (self.add_button, self.admin_button, self.remove_button):
            buttons.addWidget(button)
        buttons.addStretch(1)
        buttons.addWidget(close)

        layout = QVBoxLayout(self)
        layout.addLayout(own)
        layout.addWidget(self.table, 1)
        layout.addWidget(self.note)
        layout.addLayout(buttons)
        self.fill()

    def chosen(self) -> User | None:
        row = _selected(self.table)
        return self.users[row] if 0 <= row < len(self.users) else None

    def fill(self) -> None:
        snapshot: Snapshot | None = self.main.snapshot
        if snapshot is None:
            return
        keep = self.chosen()
        self.users = list(snapshot.users)
        self.own_key.setText(crypto.encode_public_key(snapshot.me))
        rows = [
            (
                u.name + ("  (you)" if u.pk == snapshot.me else ""),
                "admin" if u.admin else "user",
                crypto.encode_public_key(u.pk),
            )
            for u in self.users
        ]
        selected = next((i for i, u in enumerate(self.users) if keep and u.pk == keep.pk), -1)
        _fill(self.table, rows, selected)
        if snapshot.user is None:
            self.note.setText("Your key is not a user of this store: send an admin the key above.")
        elif not snapshot.admin:
            self.note.setText("Only store admins add and remove users.")
        else:
            self.note.setText("A new user opens no vault until an owner adds them in Members.")
        self._enable()

    def _enable(self) -> None:
        snapshot: Snapshot | None = self.main.snapshot
        allowed = bool(snapshot and snapshot.admin) and self.main.ready()
        user = self.chosen()
        self.add_button.setEnabled(allowed)
        self.admin_button.setEnabled(allowed and user is not None)
        self.admin_button.setText("Withdraw admin" if user and user.admin else "Make admin")
        self.remove_button.setEnabled(allowed and user is not None)

    def add(self) -> None:
        dialog = AddUserDialog(self.main.snapshot, self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            name, pk, admin = dialog.name.text().strip(), dialog.pk, dialog.admin.isChecked()
            self.main.run(lambda: self.main.service.add_user(name, pk, admin), "Adding the user…")

    def toggle_admin(self) -> None:
        user = self.chosen()
        if user is None:
            return
        pk, admin = user.pk, not user.admin
        if pk == self.main.snapshot.me and not self.confirm(
            "Withdraw admin", "Give up your own admin rights? Another admin must give them back."
        ):
            return
        self.main.run(lambda: self.main.service.set_admin(pk, admin), "Changing the role…")

    def remove(self) -> None:
        user = self.chosen()
        if user is None:
            return
        text = (
            f"Remove {user.name} from the store and from every vault?\n\n"
            "The keys of the vaults they could open are replaced, and the passwords "
            "they could read are flagged: they may have kept a copy, so change them."
        )
        if self.confirm("Remove user", text):
            pk = user.pk
            self.main.run(lambda: self.main.service.remove_user(pk), "Removing the user…")


# -- vault members ------------------------------------------------------------


class MembersDialog(_Following):
    def __init__(self, main: Any, vault_id: bytes | None = None):
        super().__init__(main)
        self.setWindowTitle("Vault members")
        self.resize(560, 440)
        self.members: list[tuple[bytes, str]] = []

        self.vault = QComboBox()
        for vault in main.snapshot.vaults:
            self.vault.addItem(vault.label, vault.id)
        if vault_id is not None and (index := self.vault.findData(vault_id)) >= 0:
            self.vault.setCurrentIndex(index)
        self.vault.currentIndexChanged.connect(self.fill)
        top = QHBoxLayout()
        top.addWidget(QLabel("Vault"))
        top.addWidget(self.vault, 1)

        self.table = _table("User", "Role")
        self.table.itemSelectionChanged.connect(self._enable)
        self.note = QLabel()
        self.note.setWordWrap(True)

        self.candidate = QComboBox()
        self.new_role = QComboBox()
        self.new_role.addItems(ROLES)
        self.new_role.setCurrentText("writer")
        self.add_button = QPushButton("Add member")
        self.add_button.clicked.connect(self.add)
        adding = QHBoxLayout()
        adding.addWidget(self.candidate, 1)
        adding.addWidget(self.new_role)
        adding.addWidget(self.add_button)

        self.role = QComboBox()
        self.role.addItems(ROLES)
        self.role_button = QPushButton("Set role")
        self.role_button.clicked.connect(self.set_role)
        self.revoke_button = QPushButton("Remove…")
        self.revoke_button.clicked.connect(self.revoke)
        self.rotate_button = QPushButton("Replace key")
        self.rotate_button.setToolTip("Give the vault a fresh key, wrapped to its current members")
        self.rotate_button.clicked.connect(self.rotate)
        close = QPushButton("Close")
        close.clicked.connect(self.accept)
        changing = QHBoxLayout()
        for widget in (self.role, self.role_button, self.revoke_button):
            changing.addWidget(widget)
        changing.addStretch(1)
        changing.addWidget(self.rotate_button)
        changing.addWidget(close)

        layout = QVBoxLayout(self)
        layout.addLayout(top)
        layout.addWidget(self.table, 1)
        layout.addLayout(adding)
        layout.addLayout(changing)
        layout.addWidget(self.note)
        self.fill()

    def current(self) -> VaultInfo | None:
        snapshot: Snapshot | None = self.main.snapshot
        chosen = self.vault.currentData()
        return next((v for v in snapshot.vaults if v.id == chosen), None) if snapshot else None

    def chosen(self) -> tuple[bytes, str] | None:
        row = _selected(self.table)
        return self.members[row] if 0 <= row < len(self.members) else None

    def fill(self) -> None:
        snapshot: Snapshot | None = self.main.snapshot
        vault = self.current()
        if snapshot is None or vault is None:
            return
        keep = self.chosen()
        self.members = sorted(vault.members.items(), key=lambda m: snapshot.name(m[0]).casefold())
        rows = [
            (snapshot.name(pk) + ("  (you)" if pk == snapshot.me else ""), role)
            for pk, role in self.members
        ]
        selected = next((i for i, m in enumerate(self.members) if keep and m[0] == keep[0]), -1)
        _fill(self.table, rows, selected)

        self.candidate.clear()
        for user in snapshot.users:
            if user.pk not in vault.members:
                self.candidate.addItem(user.name, user.pk)
        if vault.role != "owner":
            self.note.setText(
                f"You are {vault.role} of this vault: only its owners manage members."
            )
        elif vault.rotation_pending:
            self.note.setText("A member left this vault: replace its key before writing to it.")
        elif self.candidate.count() == 0:
            self.note.setText("Every user of the store is a member. Add people in Users first.")
        else:
            self.note.setText("")
        self._enable()

    def _enable(self) -> None:
        vault, member = self.current(), self.chosen()
        allowed = bool(vault and vault.role == "owner") and self.main.ready()
        self.add_button.setEnabled(allowed and self.candidate.count() > 0)
        self.role_button.setEnabled(allowed and member is not None)
        self.revoke_button.setEnabled(allowed and member is not None)
        self.rotate_button.setEnabled(allowed)
        if member is not None:
            self.role.setCurrentText(member[1])

    def add(self) -> None:
        vault, pk, role = self.current(), self.candidate.currentData(), self.new_role.currentText()
        if vault is not None and pk is not None:
            vault_id = vault.id
            self.main.run(lambda: self.main.service.grant(vault_id, pk, role), "Adding the member…")

    def set_role(self) -> None:
        vault, member, role = self.current(), self.chosen(), self.role.currentText()
        if vault is None or member is None or member[1] == role:
            return
        vault_id, pk = vault.id, member[0]
        self.main.run(lambda: self.main.service.grant(vault_id, pk, role), "Changing the role…")

    def revoke(self) -> None:
        vault, member = self.current(), self.chosen()
        if vault is None or member is None:
            return
        text = (
            f"Remove {self.main.snapshot.name(member[0])} from {vault.label}?\n\n"
            "The vault gets a new key, and the passwords they could read are flagged: "
            "they may have kept a copy, so change them."
        )
        if self.confirm("Remove member", text):
            vault_id, pk = vault.id, member[0]
            self.main.run(lambda: self.main.service.revoke(vault_id, pk), "Removing the member…")

    def rotate(self) -> None:
        vault = self.current()
        if vault is not None:
            vault_id = vault.id
            self.main.run(lambda: self.main.service.rotate(vault_id), "Replacing the key…")
