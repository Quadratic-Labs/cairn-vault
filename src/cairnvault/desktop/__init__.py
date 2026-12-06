"""
The desktop window: browse, search, copy, add and edit entries.

Needs the ``desktop`` extra (``pip install cairnvault[desktop]``), which
brings Qt. Keys, stores, users and vault members are still set up with
the ``cairnvault`` command.
"""

import argparse
import sys
from pathlib import Path


def run() -> None:
    """Entry point of ``cairnvault-desktop``."""
    parser = argparse.ArgumentParser(
        prog="cairnvault-desktop", description="The CairnVault desktop window."
    )
    parser.add_argument("--home", type=Path, help="profile directory (default: $CAIRNVAULT_HOME)")
    parser.add_argument("--store", "-s", help="store to open (default: the default store)")
    args = parser.parse_args()
    try:
        from cairnvault.desktop import app
    except ImportError as exc:
        if exc.name is None or not exc.name.startswith("PySide6"):
            raise
        sys.exit("The desktop window needs Qt: pip install 'cairnvault[desktop]'")
    sys.exit(app.main(args.home, args.store))
