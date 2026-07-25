"""Colour + layout helpers (shared house style with markpeas/markserve).

Colour auto-disables when piped or when --no-color is passed. All padding uses
the ANSI-stripped width so coloured cells still line up.
"""
from __future__ import annotations

import re
import shutil
import sys

_ANSI_RE = re.compile(r"\033\[[0-9;]*m")
_COLOR = True


def set_color(enabled: bool) -> None:
    global _COLOR
    _COLOR = bool(enabled)


def color_enabled() -> bool:
    return _COLOR


def auto_color(no_color_flag: bool, stream=None) -> bool:
    stream = stream or sys.stdout
    if no_color_flag:
        return False
    try:
        return bool(stream.isatty())
    except Exception:
        return False


def vis(s: str) -> int:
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
    print(f"\n  {CYN('── ' + title)}")
    for c in cmds:
        if c.startswith("#"):
            print(f"      {DIM(c)}")
        else:
            print(f"    {DIM('$')} {c}")


def kv(key: str, value: str, width: int = 10) -> None:
    print(f"  {DIM(key.ljust(width) + ':')}  {value}")


def ok(msg: str) -> None:   print(f"  {GRN('[+]')} {msg}")
def warn(msg: str) -> None: print(f"  {YEL('[!]')} {msg}")
def bad(msg: str) -> None:  print(f"  {RED('[-]')} {msg}")
def info(msg: str) -> None: print(f"  {DIM('[*]')} {msg}")


def table(rows, headers) -> None:
    if not rows:
        return
    widths = [vis(h) for h in headers]
    for r in rows:
        for i, cell in enumerate(r):
            widths[i] = max(widths[i], vis(str(cell)))
    print("  " + "  ".join(DIM(h) + " " * (widths[i] - vis(h)) for i, h in enumerate(headers)))
    print("  " + DIM("─" * (sum(widths) + 2 * (len(widths) - 1))))
    for r in rows:
        print("  " + "  ".join(str(c) + " " * (widths[i] - vis(str(c)))
                               for i, c in enumerate(r)))


def banner(version: str) -> None:
    art = f"""
  ███╗   ███╗ █████╗ ██████╗ ██╗  ██╗███████╗ ██████╗ █████╗ ███╗   ██╗
  ████╗ ████║██╔══██╗██╔══██╗██║ ██╔╝██╔════╝██╔════╝██╔══██╗████╗  ██║
  ██╔████╔██║███████║██████╔╝█████╔╝ ███████╗██║     ███████║██╔██╗ ██║
  ██║╚██╔╝██║██╔══██║██╔══██╗██╔═██╗ ╚════██║██║     ██╔══██║██║╚██╗██║
  ██║ ╚═╝ ██║██║  ██║██║  ██║██║  ██╗███████║╚██████╗██║  ██║██║ ╚████║
  ╚═╝     ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
  v{version}  —  enumeration orchestrator, never an exploiter
"""
    print(_c(art, "96"))
