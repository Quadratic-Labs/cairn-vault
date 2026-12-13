"""The entries of one vault, or of all of them, and the panel to read or edit one."""

from typing import Any

from PySide6.QtCore import QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QComboBox,
    QFormLayout,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QSpinBox,
)

from cairnvault import crypto
from cairnvault.cli import generate_password
from cairnvault.desktop.service import Snapshot
from cairnvault.desktop.widgets import Page, buttons, password_field, plain, row
from cairnvault.store import FIELDS, EntryInfo

GENERATED_LENGTH = 24
SEARCHED = ("title", "username", "url", "notes")
VAULT_COLUMN = 3


class EntriesPage(Page):
    def __init__(self, main: Any):
        super().__init__(main, ("Title", "Username", "URL", "Vault", "Updated"), stretch=(0, 2))
        #: The vault listed; None for every vault we can open.
        self.scope: bytes | None = None
        #: The entry in the form; None while creating one.
        self.editing: EntryInfo | None = None
        self.new_id = b""

        self.search = QLineEdit()
        self.search.setPlaceholderText("Search title, username, URL, notes")
        self.search.setClearButtonEnabled(True)
        self.search.textChanged.connect(lambda _text: self.refresh())
        self.new_button = QPushButton("New entry")
        self.new_button.setToolTip("New entry (Ctrl+N)")
        self.new_button.clicked.connect(self.new)
        self.bar.addWidget(self.search, 1)
        self.bar.addWidget(self.new_button)
        self.table.itemDoubleClicked.connect(lambda _item: self.copy("password"))

        self._build_view()
        self._build_form()

    def set_scope(self, vault_id: bytes | None) -> None:
        if vault_id != self.scope:
            self.scope = vault_id
            self.selected_key, self.in_form = None, False
        self.table.setColumnHidden(VAULT_COLUMN, vault_id is not None)
        self.refresh()

    # -- the list -----------------------------------------------------------

    def load(self, snapshot: Snapshot) -> list[EntryInfo]:
        needle = self.search.text().strip().casefold()
        return [
            e
            for e in snapshot.entries
            if (self.scope is None or e.vault.id == self.scope)
            and (not needle or any(needle in e.get(f).casefold() for f in SEARCHED))
        ]

    def key(self, item: EntryInfo) -> bytes:
        return item.id

    def cells(self, snapshot: Snapshot, item: EntryInfo) -> tuple[str, ...]:
        title = ("⚠ " if item.exposed_to else "") + item.title
        return (title, item.get("username"), item.get("url"), item.vault.label, item.updated[:10])

    def title_of(self, snapshot: Snapshot, item: EntryInfo) -> str:
        return item.title

    # -- reading one --------------------------------------------------------

    def _build_view(self) -> None:
        self.v_vault = plain()
        self.v_username = QLineEdit()
        self.v_username.setReadOnly(True)
        copy_user = QPushButton("Copy")
        copy_user.setToolTip("Copy the username (Ctrl+B)")
        copy_user.clicked.connect(lambda: self.copy("username"))
        self.v_password, self.v_show = password_field(read_only=True)
        copy_pass = QPushButton("Copy")
        copy_pass.setToolTip("Copy the password (Ctrl+Shift+C, or double-click the row)")
        copy_pass.clicked.connect(lambda: self.copy("password"))
        self.v_url = QLineEdit()
        self.v_url.setReadOnly(True)
        self.v_open = QPushButton("Open")
        self.v_open.clicked.connect(self._open_url)
        self.v_notes = QPlainTextEdit()
        self.v_notes.setReadOnly(True)
        self.v_other = plain()
        self.v_updated = plain()
        self.v_exposed = plain()
        self.edit_button = QPushButton("Edit")
        self.edit_button.clicked.connect(self.edit)
        self.delete_button = QPushButton("Delete")
        self.delete_button.clicked.connect(self.delete)

        form = QFormLayout(self.view)
        form.setContentsMargins(0, 0, 0, 0)
        form.addRow("Vault", self.v_vault)
        form.addRow("Username", row(self.v_username, copy_user))
        form.addRow("Password", row(self.v_password, self.v_show, copy_pass))
        form.addRow("URL", row(self.v_url, self.v_open))
        form.addRow("Notes", self.v_notes)
        form.addRow("Other", self.v_other)
        form.addRow("Updated", self.v_updated)
        form.addRow(self.v_exposed)
        form.addRow(buttons(self.edit_button, self.delete_button))
        self._shown: bytes | None = None

    def show_item(self, snapshot: Snapshot, item: EntryInfo) -> None:
        if item.id != self._shown:  # never carry a revealed password to another entry
            self.v_show.setChecked(False)
            self._shown = item.id
        self.v_vault.setText(f"{item.vault.label}  (you are {item.vault.role})")
        self.v_username.setText(item.get("username"))
        self.v_password.setText(item.get("password"))
        self.v_url.setText(item.get("url"))
        self.v_open.setEnabled(item.get("url").startswith(("http://", "https://")))
        self.v_notes.setPlainText(item.get("notes"))
        other = {k: v for k, v in (item.fields or {}).items() if k not in FIELDS}
        self.v_other.setText("\n".join(f"{name}: {other[name]}" for name in sorted(other)))
        author = snapshot.name(item.author)
        self.v_updated.setText(f"{item.updated} by {author} (version {item.versions})")
        who = ", ".join(snapshot.name(pk) for pk in item.exposed_to)
        self.v_exposed.setText(f"⚠ This password was readable by {who}: change it." if who else "")

    def update_actions(self, snapshot: Snapshot, ready: bool) -> None:
        item = self.chosen()
        writable = ready and item is not None and item.vault.role != "reader"
        self.new_button.setEnabled(ready and bool(snapshot.writable()))
        self.edit_button.setEnabled(writable and item.fields is not None)
        self.delete_button.setEnabled(writable)
        self.save_button.setEnabled(ready)

    def copy(self, field: str) -> None:
        item = self.chosen()
        if item is not None and item.get(field):
            self.main.copy(
                item.get(field), f"the {field} of {item.path}", secret=field == "password"
            )

    def _open_url(self) -> None:
        url = self.v_url.text()
        if url.startswith(("http://", "https://")):
            QDesktopServices.openUrl(QUrl(url))

    def delete(self) -> None:
        item = self.chosen()
        if item is None or not self.main.confirm(
            "Delete entry", f"Delete {item.path}?\n\nIts history stays in the log."
        ):
            return
        vault_id, entry_id = item.vault.id, item.id
        self.main.run(lambda: self.main.service.delete(vault_id, entry_id), "Deleting…")

    # -- writing one --------------------------------------------------------

    def _build_form(self) -> None:
        self.f_vault = QComboBox()
        self.f_title = QLineEdit()
        self.f_username = QLineEdit()
        self.f_password, show = password_field()
        self.f_length = QSpinBox()
        self.f_length.setRange(8, 128)
        self.f_length.setValue(GENERATED_LENGTH)
        self.f_length.setToolTip("Length of a generated password")
        generate = QPushButton("Generate")
        generate.clicked.connect(self.generate)
        self.f_url = QLineEdit()
        self.f_notes = QPlainTextEdit()
        self.f_notes.setTabChangesFocus(True)
        self.f_message = plain()
        self.save_button = QPushButton("Save")
        self.save_button.setDefault(True)
        self.save_button.clicked.connect(self.save)
        cancel = QPushButton("Cancel")
        cancel.clicked.connect(self.cancel)

        form = QFormLayout(self.form)
        form.setContentsMargins(0, 0, 0, 0)
        form.addRow("Vault", self.f_vault)
        form.addRow("Title", self.f_title)
        form.addRow("Username", self.f_username)
        form.addRow("Password", row(self.f_password, show))
        form.addRow("", row(self.f_length, generate))
        form.addRow("URL", self.f_url)
        form.addRow("Notes", self.f_notes)
        form.addRow(self.f_message)
        form.addRow(buttons(self.save_button, cancel))
        self._f_show = show

    def _open(self, entry: EntryInfo | None) -> None:
        snapshot: Snapshot = self.main.snapshot
        self.editing = entry
        self.f_vault.clear()
        for vault in [entry.vault] if entry else snapshot.writable():
            self.f_vault.addItem(vault.label, vault.id)
        if entry is None and self.scope is not None:
            self.f_vault.setCurrentIndex(max(0, self.f_vault.findData(self.scope)))
        self.f_vault.setEnabled(entry is None)
        get = entry.get if entry else (lambda name: "")
        self.f_title.setText(get("title"))
        self.f_username.setText(get("username"))
        self.f_password.setText(get("password"))
        self._f_show.setChecked(False)
        self.f_url.setText(get("url"))
        self.f_notes.setPlainText(get("notes"))
        self.f_message.setText("")
        self.open_form(f"Edit {entry.title}" if entry else "New entry")
        self.f_title.setFocus()

    def new(self) -> None:
        if self.main.snapshot is not None and self.main.snapshot.writable():
            self.new_id = crypto.random_bytes(16)
            self._open(None)

    def edit(self) -> None:
        item = self.chosen()
        if item is not None and item.fields is not None:
            self._open(item)

    def cancel(self) -> None:
        self.in_form = False
        self._update()

    def generate(self) -> None:
        self.f_password.setText(generate_password(self.f_length.value()))

    def fields(self) -> dict[str, Any]:
        """What the form holds; custom fields of the edited entry are kept."""
        fields = dict(self.editing.fields or {}) if self.editing else {}
        values = {
            "title": self.f_title.text().strip(),
            "username": self.f_username.text().strip(),
            "password": self.f_password.text(),
            "url": self.f_url.text().strip(),
            "notes": self.f_notes.toPlainText().strip(),
        }
        for name, value in values.items():
            if value or name in ("title", "password"):
                fields[name] = value
            else:
                fields.pop(name, None)
        return fields

    def save(self) -> None:
        snapshot: Snapshot = self.main.snapshot
        vault_id, fields = self.f_vault.currentData(), self.fields()
        entry_id = self.editing.id if self.editing else self.new_id
        title = fields["title"]
        if vault_id is None:
            self.f_message.setText("You can write to no vault.")
        elif not title:
            self.f_message.setText("An entry needs a title.")
        elif any(
            e.vault.id == vault_id and e.id != entry_id and e.title.casefold() == title.casefold()
            for e in snapshot.entries
        ):
            self.f_message.setText(f"This vault already has an entry titled {title!r}.")
        elif self.editing is not None and fields == self.editing.fields:
            self.cancel()
        else:
            self.f_message.setText("")
            self.main.run(
                lambda: self.main.service.save(vault_id, fields, entry_id),
                "Saving…",
                then=lambda: self.select(entry_id),
            )
