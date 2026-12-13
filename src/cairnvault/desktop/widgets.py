"""
The building blocks of the window: a list page with a side panel.

Every page of the window has the same shape: a row of actions, a table,
and a panel on the right that stays hidden until a row is chosen or a
form is opened.
"""

from typing import Any

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QAbstractItemView,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QSplitter,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from cairnvault.desktop.service import Snapshot


def heading(text: str = "", scale: float = 1.3) -> QLabel:
    label = QLabel(text)
    font = label.font()
    font.setPointSizeF(font.pointSizeF() * scale)
    font.setBold(True)
    label.setFont(font)
    label.setTextFormat(Qt.TextFormat.PlainText)
    return label


def plain(text: str = "") -> QLabel:
    """A wrapping label that never interprets its text as markup."""
    label = QLabel(text)
    label.setWordWrap(True)
    label.setTextFormat(Qt.TextFormat.PlainText)
    return label


def password_field(text: str = "", *, read_only: bool = False) -> tuple[QLineEdit, QPushButton]:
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


def row(*widgets: QWidget) -> QWidget:
    """Widgets side by side; the first takes the spare room."""
    box = QWidget()
    layout = QHBoxLayout(box)
    layout.setContentsMargins(0, 0, 0, 0)
    for index, widget in enumerate(widgets):
        layout.addWidget(widget, 1 if index == 0 else 0)
    return box


def buttons(*widgets: QWidget) -> QHBoxLayout:
    """Buttons pushed to the right."""
    layout = QHBoxLayout()
    layout.addStretch(1)
    for widget in widgets:
        layout.addWidget(widget)
    return layout


class Panel(QFrame):
    """The side panel: a title, a close button, and one of several bodies."""

    closed = Signal()

    def __init__(self) -> None:
        super().__init__()
        self.setFrameShape(QFrame.Shape.StyledPanel)
        self.setMinimumWidth(340)
        self.title = heading()
        self.title.setWordWrap(True)
        close = QToolButton()
        close.setText("✕")
        close.setAutoRaise(True)
        close.setToolTip("Close (Esc)")
        close.clicked.connect(self.closed)
        top = QHBoxLayout()
        top.addWidget(self.title, 1)
        top.addWidget(close, 0, Qt.AlignmentFlag.AlignTop)
        self.bodies = QStackedWidget()
        layout = QVBoxLayout(self)
        layout.addLayout(top)
        layout.addWidget(self.bodies, 1)

    def add(self, body: QWidget) -> QWidget:
        self.bodies.addWidget(body)
        return body

    def display(self, body: QWidget, title: str) -> None:
        self.title.setText(title)
        self.bodies.setCurrentWidget(body)
        self.show()


class Page(QWidget):
    """
    A list of things, and a panel about the chosen one.

    The panel shows `view` for the chosen row, or `form` while something
    is being created or edited. A subclass builds both, and says what is
    listed (`load`, `key`, `cells`) and how one item is shown (`show_item`).
    """

    def __init__(self, main: Any, columns: tuple[str, ...], stretch: tuple[int, ...] = ()):
        super().__init__()
        self.main = main
        self.items: list[Any] = []
        #: Identifies the chosen row across refreshes, and a row yet to appear.
        self.selected_key: Any = None
        self.in_form = False

        self.bar = QHBoxLayout()
        self.table = QTableWidget(0, len(columns))
        self.table.setHorizontalHeaderLabels(columns)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.verticalHeader().hide()
        self.table.setShowGrid(False)
        self.table.setAlternatingRowColors(True)
        header = self.table.horizontalHeader()
        header.setHighlightSections(False)
        header.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        for column in stretch or (len(columns) - 1,):
            header.setSectionResizeMode(column, QHeaderView.ResizeMode.Stretch)
        self.table.itemSelectionChanged.connect(self._selection_changed)

        self.panel = Panel()
        self.panel.closed.connect(self.close_panel)
        self.view = self.panel.add(QWidget())
        self.form = self.panel.add(QWidget())
        self.panel.hide()

        splitter = QSplitter()
        splitter.addWidget(self.table)
        splitter.addWidget(self.panel)
        splitter.setChildrenCollapsible(False)
        splitter.setSizes([600, 380])
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addLayout(self.bar)
        layout.addWidget(splitter, 1)

    # -- for subclasses -----------------------------------------------------

    def load(self, snapshot: Snapshot) -> list[Any]:
        raise NotImplementedError

    def key(self, item: Any) -> Any:
        raise NotImplementedError

    def cells(self, snapshot: Snapshot, item: Any) -> tuple[str, ...]:
        raise NotImplementedError

    def title_of(self, snapshot: Snapshot, item: Any) -> str:
        raise NotImplementedError

    def show_item(self, snapshot: Snapshot, item: Any) -> None:
        """Fill `view` with one item."""
        raise NotImplementedError

    def update_actions(self, snapshot: Snapshot, ready: bool) -> None:
        """Enable what the user may do now; `ready` is False while a call runs."""

    # -- behaviour ----------------------------------------------------------

    def chosen(self) -> Any:
        rows = self.table.selectionModel().selectedRows()
        index = rows[0].row() if rows else -1
        return self.items[index] if 0 <= index < len(self.items) else None

    def select(self, key: Any) -> None:
        """Choose the row with this key, now or as soon as it is listed."""
        self.selected_key = key
        self.in_form = False
        self.refresh()

    def close_panel(self) -> None:
        self.selected_key = None
        self.in_form = False
        self.refresh()

    def open_form(self, title: str) -> None:
        self.in_form = True
        self.panel.display(self.form, title)
        self._update()

    def refresh(self) -> None:
        """Redraw from the window's snapshot, keeping the chosen row."""
        snapshot: Snapshot | None = self.main.snapshot
        self.items = self.load(snapshot) if snapshot else []
        index = next(
            (n for n, item in enumerate(self.items) if self.key(item) == self.selected_key), -1
        )
        self.table.blockSignals(True)
        self.table.setRowCount(len(self.items))
        for line, item in enumerate(self.items):
            for column, text in enumerate(self.cells(snapshot, item)):
                self.table.setItem(line, column, QTableWidgetItem(text))
        self.table.clearSelection()
        if index >= 0:
            self.table.selectRow(index)
        self.table.blockSignals(False)
        self._update()

    def _selection_changed(self) -> None:
        item = self.chosen()
        self.selected_key = self.key(item) if item is not None else None
        self.in_form = False
        self._update()

    def _update(self) -> None:
        snapshot: Snapshot | None = self.main.snapshot
        if snapshot is None:
            self.panel.hide()
            return
        if not self.in_form:
            item = self.chosen()
            if item is None:
                self.panel.hide()
            else:
                self.show_item(snapshot, item)
                self.panel.display(self.view, self.title_of(snapshot, item))
        self.update_actions(snapshot, self.main.ready())
