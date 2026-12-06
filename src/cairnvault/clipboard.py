"""Copy a secret to the system clipboard, and clear it a little later.

Uses the platform's own tools: PowerShell on Windows (and from WSL),
`pbcopy` on macOS, `wl-copy`, `xclip` or `xsel` on Linux.

Clearing runs in a detached process that outlives the command. It clears
only if the clipboard still holds the secret, so that something the user
copied since is left alone; where the clipboard cannot be read back, it
clears unconditionally.
"""

import hashlib
import os
import platform
import shutil
import subprocess
import sys
import time

from cairnvault.errors import VaultError

_TIMEOUT = 10

# PowerShell rather than clip.exe: clip.exe guesses the input encoding and
# puts a stray byte-order mark or mangled characters in the clipboard.
_PS_SET = (
    "[Console]::InputEncoding=[Text.UTF8Encoding]::new($false); "
    "$t=[Console]::In.ReadToEnd(); "
    "if ($t.Length) { Set-Clipboard -Value $t } else { Set-Clipboard -Value $null }"
)
_PS_GET = "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); Get-Clipboard -Raw"


def _powershell() -> str | None:
    if platform.system() == "Windows":
        return shutil.which("powershell") or shutil.which("pwsh")
    if "microsoft" in platform.release().lower():  # WSL: use the Windows clipboard
        return shutil.which("powershell.exe") or shutil.which("pwsh.exe")
    return None


def _commands() -> tuple[list[str] | None, list[str] | None]:
    """(copy command reading UTF-8 on stdin, paste command writing UTF-8)."""
    if (powershell := _powershell()) is not None:
        base = [powershell, "-NoProfile", "-NonInteractive", "-Command"]
        return [*base, _PS_SET], [*base, _PS_GET]
    if platform.system() == "Darwin":
        return ["pbcopy"], ["pbpaste"]
    if os.environ.get("WAYLAND_DISPLAY") and shutil.which("wl-copy"):
        return ["wl-copy"], ["wl-paste", "--no-newline"]
    if shutil.which("xclip"):
        return ["xclip", "-selection", "clipboard"], ["xclip", "-selection", "clipboard", "-o"]
    if shutil.which("xsel"):
        return ["xsel", "--clipboard", "--input"], ["xsel", "--clipboard", "--output"]
    return None, None


def copy(text: str) -> None:
    command, _ = _commands()
    if command is None:
        raise VaultError("no clipboard tool found (install wl-clipboard, xclip or xsel)")
    try:
        # No pipes on the output: xclip keeps them open after it forks.
        subprocess.run(
            command,
            input=text.encode("utf-8"),
            check=True,
            timeout=_TIMEOUT,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise VaultError(f"could not copy to the clipboard: {exc}") from exc


def paste() -> str | None:
    """Clipboard text, or None when it cannot be read."""
    _, command = _commands()
    if command is None:
        return None
    try:
        out = subprocess.run(command, capture_output=True, check=True, timeout=_TIMEOUT).stdout
    except OSError, subprocess.SubprocessError:
        return None
    text = out.decode("utf-8", errors="replace")
    if _powershell() is not None:  # PowerShell ends its output with one line break
        text = text.removesuffix("\n").removesuffix("\r")
    return text


def _fingerprint(text: str) -> str:
    return hashlib.blake2b(text.encode("utf-8"), digest_size=16).hexdigest()


def clear_later(text: str, seconds: float) -> None:
    """Clear the clipboard after `seconds` if it still holds `text`.

    The helper process receives only a hash of the secret.
    """
    flags: dict = {}
    if platform.system() == "Windows":
        flags["creationflags"] = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        flags["start_new_session"] = True
    subprocess.Popen(
        [sys.executable, "-m", "cairnvault.clipboard", str(seconds), _fingerprint(text)],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        **flags,
    )


def _clear_if_unchanged(fingerprint: str) -> None:
    current = paste()
    if current is None or _fingerprint(current) == fingerprint:
        copy("")


if __name__ == "__main__":
    time.sleep(float(sys.argv[1]))
    _clear_if_unchanged(sys.argv[2])
