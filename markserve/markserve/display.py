"""Colour + layout helpers. Colour auto-disables when piped or --no-color.

House style follows markpeas: section() draws a boxed heading, cmd_block()
prints ready-to-paste commands prefixed with a dim '$'.
"""
from __future__ import annotations

import re
import shutil
import sys

_ANSI_RE = re.compile(r"\033\[[0-9;]*m")
_COLOR = True


def set_color(enabled: bool) -> None:
    """Enable/disable colour globally for this process."""
    global _COLOR
    _COLOR = bool(enabled)


def color_enabled() -> bool:
    return _COLOR


def auto_color(no_color_flag: bool, stream=None) -> bool:
    """Decide colour once: off if --no-color, off if not a TTY."""
    stream = stream or sys.stdout
    if no_color_flag:
        return False
    try:
        return bool(stream.isatty())
    except Exception:
        return False


def vis(s: str) -> int:
    """Visible width, ANSI stripped — use this for padding, never len()."""
    return len(_ANSI_RE.sub("", s))


def strip_ansi(s: str) -> str:
    return _ANSI_RE.sub("", s)


def _c(t, code) -> str:
    return t if not _COLOR else f"\033[{code}m{t}\033[0m"


def RED(t): return _c(t, "1;31")
def YEL(t): return _c(t, "1;33")
def GRN(t): return _c(t, "1;32")
def CYN(t): return _c(t, "1;36")
def MAG(t): return _c(t, "1;35")
def WHT(t): return _c(t, "1;37")
def DIM(t): return _c(t, "90")


def cols(default: int = 100) -> int:
    try:
        return shutil.get_terminal_size((default, 24)).columns - 4
    except Exception:
        return default


def section(title: str) -> None:
    bar = "─" * 60
    print("\n" + _c(f"╔{bar}╗", "1;96"))
    print(f"{_c('║', '1;96')}  {WHT(title)}")
    print(_c(f"╚{bar}╝", "1;96"))


def cmd_block(title: str, cmds) -> None:
    """Print a block of ready-to-run commands."""
    print(f"\n  {CYN('── ' + title)}")
    for c in cmds:
        if c.startswith("#"):
            print(f"      {DIM(c)}")
        else:
            print(f"    {DIM('$')} {c}")


def kv(key: str, value: str, width: int = 10) -> None:
    print(f"  {DIM(key.ljust(width) + ':')}  {value}")


def ok(msg: str) -> None:
    print(f"  {GRN('[+]')} {msg}")


def warn(msg: str) -> None:
    print(f"  {YEL('[!]')} {msg}")


def bad(msg: str) -> None:
    print(f"  {RED('[-]')} {msg}")


def info(msg: str) -> None:
    print(f"  {DIM('[*]')} {msg}")


def banner(version: str) -> None:
    art = f"""
  ███╗   ███╗ █████╗ ██████╗ ██╗  ██╗███████╗███████╗██████╗ ██╗   ██╗███████╗
  ████╗ ████║██╔══██╗██╔══██╗██║ ██╔╝██╔════╝██╔════╝██╔══██╗██║   ██║██╔════╝
  ██╔████╔██║███████║██████╔╝█████╔╝ ███████╗█████╗  ██████╔╝██║   ██║█████╗
  ██║╚██╔╝██║██╔══██║██╔══██╗██╔═██╗ ╚════██║██╔══╝  ██╔══██╗╚██╗ ██╔╝██╔══╝
  ██║ ╚═╝ ██║██║  ██║██║  ██║██║  ██╗███████║███████╗██║  ██║ ╚████╔╝ ███████╗
  ╚═╝     ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝╚══════╝╚═╝  ╚═╝  ╚═══╝  ╚══════╝
  v{version}  —  OSCP file-transfer hub
"""
    print(_c(art, "96"))


def table(rows, headers) -> None:
    """Simple ANSI-safe padded table."""
    if not rows:
        return
    widths = [vis(h) for h in headers]
    for r in rows:
        for i, cell in enumerate(r):
            widths[i] = max(widths[i], vis(str(cell)))
    head = "  " + "  ".join(DIM(h) + " " * (widths[i] - vis(h)) for i, h in enumerate(headers))
    print(head)
    print("  " + DIM("─" * (sum(widths) + 2 * (len(widths) - 1))))
    for r in rows:
        line = "  " + "  ".join(str(c) + " " * (widths[i] - vis(str(c))) for i, c in enumerate(r))
        print(line)
