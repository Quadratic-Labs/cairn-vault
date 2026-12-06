"""
What a user keeps on their machine.

::

    $XDG_CONFIG_HOME/cairnvault/   (default ~/.config/cairnvault)
        identity.json              the key file, encrypted by the passphrase
        config.json                {"default": "<alias>"}
        stores/<alias>/store.json  storage configuration and trusted store id

    $XDG_DATA_HOME/cairnvault/     (default ~/.local/share/cairnvault)
        stores/<alias>/cache.sqlite

On Windows the two roots are ``%APPDATA%\\cairnvault`` and
``%LOCALAPPDATA%\\cairnvault``. Setting ``$CAIRNVAULT_HOME`` puts
everything under that one directory instead.

Nothing here is secret except the seed inside the key file. The store id
in ``store.json`` is the trust anchor: the client refuses a bucket that
holds any other store.

The commit cache is data, not XDG cache: it is this client's record of
the history it verified, and deleting it gives up rollback detection
for the commits it held.
"""

import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cairnvault.errors import VaultError

_ALIAS_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


@dataclass(frozen=True)
class StoreConfig:
    alias: str
    storage: dict[str, Any]
    store_id: bytes
    cache_path: Path


def _base_dir(xdg_variable: str, windows_variable: str, default: str) -> Path:
    if sys.platform == "win32":
        root = os.environ.get(windows_variable)
        return Path(root) if root else Path.home() / "AppData" / default
    # The XDG specification says to ignore relative paths.
    root = os.environ.get(xdg_variable, "")
    return Path(root) if os.path.isabs(root) else Path.home() / default


def config_dir() -> Path:
    windows_default = "Roaming" if sys.platform == "win32" else ".config"
    return _base_dir("XDG_CONFIG_HOME", "APPDATA", windows_default) / "cairnvault"


def data_dir() -> Path:
    windows_default = "Local" if sys.platform == "win32" else ".local/share"
    return _base_dir("XDG_DATA_HOME", "LOCALAPPDATA", windows_default) / "cairnvault"


class Profile:
    def __init__(self, home: Path | None = None):
        """
        Args:
            home: keep configuration and data together under this directory
                (default: ``$CAIRNVAULT_HOME``, else the platform's
                separate configuration and data directories)
        """
        override = home or os.environ.get("CAIRNVAULT_HOME")
        #: Configuration: the key file and the store definitions.
        self.home = Path(override) if override else config_dir()
        #: Local copies of the logs.
        self.data = Path(override) if override else data_dir()

    @property
    def keyfile(self) -> Path:
        return self.home / "identity.json"

    def cache_path(self, alias: str) -> Path:
        self._dir(alias)  # validates the alias
        return self.data / "stores" / alias / "cache.sqlite"

    def aliases(self) -> list[str]:
        return sorted(p.parent.name for p in self.home.glob("stores/*/store.json"))

    def default(self) -> str | None:
        try:
            alias = json.loads((self.home / "config.json").read_text(encoding="utf-8"))["default"]
        except FileNotFoundError, ValueError, KeyError, TypeError:
            alias = None
        aliases = self.aliases()
        if alias in aliases:
            return alias
        return aliases[0] if len(aliases) == 1 else None

    def set_default(self, alias: str) -> None:
        self.load(alias)
        self.home.mkdir(parents=True, exist_ok=True)
        (self.home / "config.json").write_text(json.dumps({"default": alias}), encoding="utf-8")

    def exists(self, alias: str) -> bool:
        return (self._dir(alias) / "store.json").exists()

    def save(self, alias: str, storage: dict[str, Any], store_id: bytes) -> StoreConfig:
        directory = self._dir(alias)
        directory.mkdir(parents=True, exist_ok=True)
        doc = {"v": 1, "storage": storage, "store_id": store_id.hex()}
        (directory / "store.json").write_text(json.dumps(doc, indent=2), encoding="utf-8")
        if self.default() is None:
            self.set_default(alias)
        return self.load(alias)

    def load(self, alias: str | None = None) -> StoreConfig:
        alias = alias or self.default()
        if alias is None:
            known = ", ".join(self.aliases())
            raise VaultError(
                f"several stores are configured ({known}); pick one with --store"
                if known
                else "no store is configured; run `cairnvault init` or `cairnvault join`"
            )
        path = self._dir(alias) / "store.json"
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
            return StoreConfig(
                alias, dict(doc["storage"]), bytes.fromhex(doc["store_id"]), self.cache_path(alias)
            )
        except FileNotFoundError:
            raise VaultError(f"no store named {alias!r} is configured") from None
        except (ValueError, KeyError, TypeError) as exc:
            raise VaultError(f"{path} is not a valid store configuration") from exc

    def _dir(self, alias: str) -> Path:
        if not _ALIAS_RE.match(alias):
            raise VaultError(
                f"invalid store alias {alias!r}: use lowercase letters, digits, '.', '_' or '-'"
            )
        return self.home / "stores" / alias
