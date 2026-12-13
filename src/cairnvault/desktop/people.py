"""
Who is in the store, and who can open a vault.

The store decides what is allowed: a refusal (the last admin, the last
owner) comes back as its error message.
"""

from typing import Any

from PySide6.QtWidgets import QCheckBox, QComboBox, QFormLayout, QLabel, QLineEdit, QPushButton

from cairnvault import crypto
from cairnvault.desktop.service import Snapshot
from cairnvault.desktop.widgets import Page, buttons, plain, row
from cairnvault.state import User
from cairnvault.store import VaultInfo

ROLES = ("reader", "writer", "owner")
ROLE_HELP = "reader: reads  ·  writer: also edits entries  ·  owner: also manages members"


def _you(snapshot: Snapshot, pk: bytes) -> str:
    return "  (you)" if pk == snapshot.me else ""


# -- users --------------------------------------------------------------------


class UsersPage(Page):
    def __init__(self, main: Any):
        super().__init__(main, ("Name", "Role", "Public key"))
        self.own_key = QLineEdit()
        self.own_key.setReadOnly(True)
        copy_own = QPushButton("Copy")
        copy_own.clicked.connect(lambda: self.main.copy(self.own_key.text(), "your public key"))
        self.add_button = QPushButton("Add user")
        self.add_button.clicked.connect(self.new)
        self.bar.addWidget(QLabel("Your public key"))
        self.bar.addWidget(self.own_key, 1)
        self.bar.addWidget(copy_own)
        self.bar.addSpacing(16)
        self.bar.addWidget(self.add_button)

        self.v_role = plain()
        self.v_key = QLineEdit()
        self.v_key.setReadOnly(True)
        copy_key = QPushButton("Copy")
        copy_key.clicked.connect(lambda: self.main.copy(self.v_key.text(), "the public key"))
        self.v_vaults = plain()
        self.v_note = plain()
        self.admin_button = QPushButton("Make admin")
        self.admin_button.clicked.connect(self.toggle_admin)
        self.remove_button = QPushButton("Remove")
        self.remove_button.clicked.connect(self.remove)
        view = QFormLayout(self.view)
        view.setContentsMargins(0, 0, 0, 0)
        view.addRow("Role", self.v_role)
        view.addRow("Public key", row(self.v_key, copy_key))
        view.addRow("Vaults", self.v_vaults)
        view.addRow(self.v_note)
        view.addRow(buttons(self.admin_button, self.remove_button))

        self.f_name = QLineEdit()
        self.f_key = QLineEdit()
        self.f_key.setPlaceholderText("cvpk-…")
        self.f_admin = QCheckBox("Store admin: may add and remove users")
        self.f_message = plain()
        self.save_button = QPushButton("Add")
        self.save_button.clicked.connect(self.save)
        cancel = QPushButton("Cancel")
        cancel.clicked.connect(self.close_panel)
        form = QFormLayout(self.form)
        form.setContentsMargins(0, 0, 0, 0)
        form.addRow("Name", self.f_name)
        form.addRow("Public key", self.f_key)
        form.addRow(plain("They find their key on this page of their own window."))
        form.addRow(self.f_admin)
        form.addRow(plain("A new user opens no vault until an owner adds them to it."))
        form.addRow(self.f_message)
        form.addRow(buttons(self.save_button, cancel))

    def load(self, snapshot: Snapshot) -> list[User]:
        self.own_key.setText(crypto.encode_public_key(snapshot.me))
        return list(snapshot.users)

    def key(self, item: User) -> bytes:
        return item.pk

    def cells(self, snapshot: Snapshot, item: User) -> tuple[str, ...]:
        role = "admin" if item.admin else "user"
        return (item.name + _you(snapshot, item.pk), role, crypto.encode_public_key(item.pk))

    def title_of(self, snapshot: Snapshot, item: User) -> str:
        return item.name + _you(snapshot, item.pk)

    def show_item(self, snapshot: Snapshot, item: User) -> None:
        self.v_role.setText("Store admin: adds and removes users" if item.admin else "User")
        self.v_key.setText(crypto.encode_public_key(item.pk))
        # Only the vaults we can open have a name we can show.
        held = [
            f"{v.label} ({v.members[item.pk]})" for v in snapshot.vaults if item.pk in v.members
        ]
        self.v_vaults.setText(", ".join(held) or "none of the vaults you can open")
        self.v_note.setText("" if snapshot.admin else "Only store admins add and remove users.")

    def update_actions(self, snapshot: Snapshot, ready: bool) -> None:
        allowed, user = ready and snapshot.admin, self.chosen()
        self.add_button.setEnabled(allowed)
        self.save_button.setEnabled(allowed)
        self.admin_button.setEnabled(allowed and user is not None)
        self.admin_button.setText("Withdraw admin" if user and user.admin else "Make admin")
        self.remove_button.setEnabled(allowed and user is not None)

    def new(self) -> None:
        self.f_name.clear()
        self.f_key.clear()
        self.f_admin.setChecked(False)
        self.f_message.setText("")
        self.open_form("Add user")
        self.f_name.setFocus()

    def save(self) -> None:
        snapshot: Snapshot = self.main.snapshot
        name, admin = self.f_name.text().strip(), self.f_admin.isChecked()
        try:
            pk = crypto.decode_public_key(self.f_key.text())
        except ValueError as exc:
            text = str(exc)
            self.f_message.setText(text[:1].upper() + text[1:] + ".")
            return
        if not name:
            self.f_message.setText("A user needs a name.")
        elif any(u.pk == pk for u in snapshot.users):
            self.f_message.setText(f"This key already belongs to {snapshot.name(pk)}.")
        elif any(u.name.casefold() == name.casefold() for u in snapshot.users):
            self.f_message.setText(f"There is already a user named {name}.")
        else:
            self.f_message.setText("")
            self.main.run(
                lambda: self.main.service.add_user(name, pk, admin),
                "Adding the user…",
                then=lambda: self.select(pk),
            )

    def toggle_admin(self) -> None:
        user = self.chosen()
        if user is None:
            return
        pk, admin = user.pk, not user.admin
        if pk == self.main.snapshot.me and not self.main.confirm(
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
        if self.main.confirm("Remove user", text):
            pk = user.pk
            self.main.run(lambda: self.main.service.remove_user(pk), "Removing the user…")


# -- vault members ------------------------------------------------------------


class MembersPage(Page):
    """The members of one vault; an item is a (public key, role) pair."""

    def __init__(self, main: Any):
        super().__init__(main, ("User", "Role"))
        self.scope: bytes | None = None
        self.note = plain()
        self.rotate_button = QPushButton("Replace key")
        self.rotate_button.setToolTip("Give the vault a fresh key, wrapped to its current members")
        self.rotate_button.clicked.connect(self.rotate)
        self.add_button = QPushButton("Add member")
        self.add_button.clicked.connect(self.new)
        self.bar.addWidget(self.note, 1)
        self.bar.addWidget(self.rotate_button)
        self.bar.addWidget(self.add_button)

        self.v_role = QComboBox()
        self.v_role.addItems(ROLES)
        self.role_button = QPushButton("Set role")
        self.role_button.clicked.connect(self.set_role)
        self.remove_button = QPushButton("Remove from vault")
        self.remove_button.clicked.connect(self.remove)
        view = QFormLayout(self.view)
        view.setContentsMargins(0, 0, 0, 0)
        view.addRow("Role", row(self.v_role, self.role_button))
        view.addRow(plain(ROLE_HELP))
        view.addRow(buttons(self.remove_button))
        self._shown: tuple[bytes, str] | None = None

        self.f_user = QComboBox()
        self.f_role = QComboBox()
        self.f_role.addItems(ROLES)
        self.f_message = plain()
        self.save_button = QPushButton("Add")
        self.save_button.clicked.connect(self.save)
        cancel = QPushButton("Cancel")
        cancel.clicked.connect(self.close_panel)
        form = QFormLayout(self.form)
        form.setContentsMargins(0, 0, 0, 0)
        form.addRow("User", self.f_user)
        form.addRow("Role", self.f_role)
        form.addRow(plain(ROLE_HELP))
        form.addRow(self.f_message)
        form.addRow(buttons(self.save_button, cancel))

    def set_scope(self, vault_id: bytes | None) -> None:
        if vault_id != self.scope:
            self.scope = vault_id
            self.selected_key, self.in_form = None, False
        self.refresh()

    def vault(self) -> VaultInfo | None:
        snapshot: Snapshot | None = self.main.snapshot
        return next((v for v in snapshot.vaults if v.id == self.scope), None) if snapshot else None

    def candidates(self) -> list[User]:
        vault = self.vault()
        return [u for u in self.main.snapshot.users if vault and u.pk not in vault.members]

    def load(self, snapshot: Snapshot) -> list[tuple[bytes, str]]:
        vault = self.vault()
        if vault is None:
            return []
        return sorted(vault.members.items(), key=lambda m: snapshot.name(m[0]).casefold())

    def key(self, item: tuple[bytes, str]) -> bytes:
        return item[0]

    def cells(self, snapshot: Snapshot, item: tuple[bytes, str]) -> tuple[str, ...]:
        return (snapshot.name(item[0]) + _you(snapshot, item[0]), item[1])

    def title_of(self, snapshot: Snapshot, item: tuple[bytes, str]) -> str:
        return snapshot.name(item[0]) + _you(snapshot, item[0])

    def show_item(self, snapshot: Snapshot, item: tuple[bytes, str]) -> None:
        if item != self._shown:  # keep a role being chosen across refreshes
            self.v_role.setCurrentText(item[1])
            self._shown = item

    def update_actions(self, snapshot: Snapshot, ready: bool) -> None:
        vault, member = self.vault(), self.chosen()
        owner = vault is not None and vault.role == "owner"
        allowed = ready and owner
        if vault is None:
            self.note.setText("")
        elif not owner:
            self.note.setText(
                f"You are {vault.role} of this vault: only its owners manage members."
            )
        elif vault.rotation_pending:
            self.note.setText("⚠ A member left this vault: replace its key before writing to it.")
        elif not self.candidates():
            self.note.setText("Every user of the store is a member. Add people in Users first.")
        else:
            self.note.setText("")
        self.add_button.setEnabled(allowed and bool(self.candidates()))
        self.rotate_button.setEnabled(allowed)
        self.save_button.setEnabled(allowed)
        self.v_role.setEnabled(allowed)
        self.role_button.setEnabled(allowed and member is not None)
        self.remove_button.setEnabled(allowed and member is not None)

    def new(self) -> None:
        self.f_user.clear()
        for user in self.candidates():
            self.f_user.addItem(user.name, user.pk)
        self.f_role.setCurrentText("writer")
        self.f_message.setText("")
        self.open_form("Add member")

    def save(self) -> None:
        vault_id, pk, role = self.scope, self.f_user.currentData(), self.f_role.currentText()
        if vault_id is None or pk is None:
            self.f_message.setText("Choose a user.")
            return
        self.main.run(
            lambda: self.main.service.grant(vault_id, pk, role),
            "Adding the member…",
            then=lambda: self.select(pk),
        )

    def set_role(self) -> None:
        member, role, vault_id = self.chosen(), self.v_role.currentText(), self.scope
        if vault_id is None or member is None or member[1] == role:
            return
        pk = member[0]
        self.main.run(lambda: self.main.service.grant(vault_id, pk, role), "Changing the role…")

    def remove(self) -> None:
        member, vault = self.chosen(), self.vault()
        if vault is None or member is None:
            return
        text = (
            f"Remove {self.main.snapshot.name(member[0])} from {vault.label}?\n\n"
            "The vault gets a new key, and the passwords they could read are flagged: "
            "they may have kept a copy, so change them."
        )
        if self.main.confirm("Remove member", text):
            vault_id, pk = vault.id, member[0]
            self.main.run(lambda: self.main.service.revoke(vault_id, pk), "Removing the member…")

    def rotate(self) -> None:
        vault_id = self.scope
        if vault_id is not None:
            self.main.run(lambda: self.main.service.rotate(vault_id), "Replacing the key…")
