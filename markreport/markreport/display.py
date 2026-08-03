"""Colour + layout helpers.

Matches the markpeas house style (section/cmd_block) but with colour state
resolved once at import and overridable, so it also behaves when piped.
"""
from __future__ import annotations

import os
import re
import sys

from .constants import SECRET_KEYS

_ANSI_RE = re.compile(r"\033\[[0-9;]*m")

# Colour is ON only for a real TTY, and never when NO_COLOR is set.
_ENABLED = (
    sys.stdout.isatty()
    and "--no-color" not in sys.argv
    and not os.environ.get("NO_COLOR")
)


def set_color(enabled: bool) -> None:
    """Let the CLI force colour on/off after parsing args."""
    global _ENABLED
    _ENABLED = bool(enabled)


def colors_enabled() -> bool:
    return _ENABLED


def strip_ansi(s: str) -> str:
    return _ANSI_RE.sub("", s)


def vis(s: str) -> int:
    """Visible width, ignoring ANSI escapes — used for column padding."""
    return len(strip_ansi(s))


def trunc(s: str, width: int, ellipsis: str = "…") -> str:
    """Truncate to `width` visible columns, preserving nothing but plain text.

    Colour is re-applied by the caller; we only ever truncate uncoloured text,
    so an escape sequence can never be cut in half.
    """
    if vis(s) <= width:
        return s
    plain = strip_ansi(s)
    return plain[: max(0, width - len(ellipsis))] + ellipsis


def pad(s: str, width: int, align: str = "left", clip: bool = True) -> str:
    """ANSI-aware padding, with optional truncation to keep columns aligned."""
    if clip and vis(s) > width:
        s = trunc(s, width)
    gap = max(0, width - vis(s))
    if align == "right":
        return " " * gap + s
    if align == "center":
        left = gap // 2
        return " " * left + s + " " * (gap - left)
    return s + " " * gap


def _c(t: str, code: str) -> str:
    return t if not _ENABLED else f"\033[{code}m{t}\033[0m"


def RED(t): return _c(t, "1;31")
def YEL(t): return _c(t, "1;33")
def GRN(t): return _c(t, "1;32")
def CYN(t): return _c(t, "1;36")
def MAG(t): return _c(t, "1;35")
def WHT(t): return _c(t, "1;37")
def DIM(t): return _c(t, "90")


def section(title: str) -> None:
    bar = "─" * 60
    print("\n" + _c(f"╔{bar}╗", "1;96"))
    print(f"{_c('║', '1;96')}  {WHT(title)}")
    print(_c(f"╚{bar}╝", "1;96"))


def cmd_block(title: str, cmds) -> None:
    """Print a block of ready-to-run commands."""
    print(f"\n  {CYN('── ' + title)}")
    for c in cmds:
        print(f"    {DIM('$')} {c}")


def ok(msg: str) -> None:
    print(f"  {GRN('[+]')} {msg}")


def info(msg: str) -> None:
    print(f"  {CYN('[*]')} {msg}")


def warn(msg: str) -> None:
    print(f"  {YEL('[!]')} {msg}")


def err(msg: str) -> None:
    print(f"  {RED('[-]')} {msg}", file=sys.stderr)


def alarm(msg: str) -> None:
    """Loud, unmissable — used for 'you are leaving points on the table'."""
    bar = "!" * 64
    print(_c(f"\n  {bar}", "1;31"))
    for line in msg.splitlines():
        print(_c(f"  !! {line}", "1;31"))
    print(_c(f"  {bar}\n", "1;31"))


# ── secret masking ───────────────────────────────────────────────────────────
_SHOW_CREDS = False


def set_show_creds(show: bool) -> None:
    global _SHOW_CREDS
    _SHOW_CREDS = bool(show)


def is_secret_key(key: str) -> bool:
    k = (key or "").lower()
    return any(s in k for s in SECRET_KEYS)


def mask(value: str, key: str = "password") -> str:
    """Mask a credential for console output.

    An exam transcript is frequently tee'd to disk, so cleartext creds default
    to masked. --show-creds opts back in.
    """
    value = "" if value is None else str(value)
    if _SHOW_CREDS or not is_secret_key(key):
        return value
    if not value:
        return ""
    if len(value) <= 2:
        return "*" * len(value)
    return f"{value[0]}{'*' * (len(value) - 2)}{value[-1]}"
