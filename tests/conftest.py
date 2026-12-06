"""Shared fixtures: a filesystem bucket and a few people around it."""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
import structlog

from cairnvault import Identity, Store, events

structlog.configure(wrapper_class=structlog.make_filtering_bound_logger(40))


@dataclass
class World:
    """One bucket; each person opens it with their own key and cache."""

    root: Path
    store_id: bytes | None = None
    people: dict[str, Identity] = field(default_factory=dict)
    opened: list[Store] = field(default_factory=list)

    @property
    def bucket(self) -> Path:
        return self.root / "bucket"

    @property
    def storage(self) -> dict[str, Any]:
        return {"type": "filesystem", "path": str(self.bucket)}

    def identity(self, name: str) -> Identity:
        return self.people.setdefault(name, Identity.generate())

    def pk(self, name: str) -> bytes:
        return self.identity(name).public_key

    async def found(self, name: str = "alice") -> Store:
        store = await Store.create(
            self.storage,
            self.root / f"{name}.sqlite",
            self.identity(name),
            name="Team",
            admin_name=name,
        )
        self.store_id = store.store_id
        self.opened.append(store)
        return store

    async def open(self, name: str, *, cache: str | None = None) -> Store:
        """A fresh client for `name` (a new process, as far as state goes)."""
        store = Store(
            self.storage,
            self.root / f"{cache or name}.sqlite",
            self.identity(name),
            self.store_id,
        )
        self.opened.append(store)
        await store.sync()
        return store

    async def close(self) -> None:
        for store in self.opened:
            try:
                await store.close()
            except Exception:  # noqa: BLE001, S110
                pass


@pytest.fixture
async def world(tmp_path: Path):
    w = World(tmp_path)
    yield w
    await w.close()


async def forge(
    store: Store,
    identity: Identity,
    event_type: str,
    data: dict[str, Any],
    *,
    anchor: tuple[int, bytes] | None = None,
    store_id: bytes | None = None,
) -> bytes:
    """Append an event without the client-side check, as an attacker with
    bucket credentials would. Returns the event id."""
    await store.sync()
    state = store.state
    payload = events.build(
        identity,
        state.store_id if store_id is None else store_id,
        event_type,
        data,
        anchor or (state.head, state.chain[state.head]),
    )
    await append_payload(store, payload)
    return events.event_id(payload["body"])


async def append_payload(store: Store, payload: Any, event_type: str = "x") -> None:
    await store.sync()
    assert await store._put_commit(store.state.head + 1, event_type, payload)
    await store.sync()
