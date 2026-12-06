"""
Runs the store off the window's thread.

The store is asynchronous and its local copy is a SQLite connection tied
to one thread, so every call to it goes through one event loop in one
background thread. Results come back to the window's thread as a signal.
"""

import asyncio
import threading
from collections.abc import Awaitable, Callable
from typing import Any

from PySide6.QtCore import QObject, Signal, Slot

Done = Callable[[Any], None]
Failed = Callable[[Exception], None]


class Worker(QObject):
    _finished = Signal(object, object)

    def __init__(self) -> None:
        super().__init__()
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._loop.run_forever, daemon=True)
        self._thread.start()
        # Emitted from the worker thread, delivered in this object's thread.
        self._finished.connect(self._deliver)

    @Slot(object, object)
    def _deliver(self, callback: Callable[[Any], None], value: Any) -> None:
        callback(value)

    def run(self, job: Callable[[], Awaitable[Any]], done: Done, failed: Failed) -> None:
        """Run `job` in the background, then call `done` or `failed` here."""

        async def task() -> None:
            try:
                result = await job()
            except Exception as exc:  # noqa: BLE001 - handed to the window, which reports it
                self._finished.emit(failed, exc)
            else:
                self._finished.emit(done, result)

        asyncio.run_coroutine_threadsafe(task(), self._loop)

    def stop(self, last: Callable[[], Awaitable[Any]]) -> None:
        """Run `last` to the end, then stop the thread."""
        try:
            asyncio.run_coroutine_threadsafe(last(), self._loop).result(timeout=10)
        finally:
            self._loop.call_soon_threadsafe(self._loop.stop)
            self._thread.join(timeout=10)
