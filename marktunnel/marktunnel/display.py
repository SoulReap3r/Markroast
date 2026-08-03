"""Colour helpers and printers. Colour auto-disables when stdout is not a TTY.

Width is always measured with ANSI stripped so padded columns line up whether
or not colour is enabled.
"""
from __future__ import annotations

import re
import sys

from .constants import VERSION

_ANSI_RE = re.compile(r"\033\[[0-9;]*m")

# Module-level switch, flipped once by init_color() from cli/main.
_COLOR = sys.stdout.isatty() and "--no-color" not in sys.argv


def init_color(enabled: bool) -> None:
    global _COLOR
    _COLOR = bool(enabled)


def color_enabled() -> bool:
    return _COLOR


def vis(s: str) -> int:
    """Visible width of a string, ANSI escapes excluded."""
    return len(_ANSI_RE.sub("", s))


def pad(s: str, width: int) -> str:
    """Left-justify to `width` using the ANSI-stripped length."""
    return s + " " * max(0, width - vis(s))


def _c(t: str, code: str) -> str:
    return t if not _COLOR else f"\033[{code}m{t}\033[0m"


def RED(t): return _c(t, "1;31")
def YEL(t): return _c(t, "1;33")
def GRN(t): return _c(t, "1;32")
def CYN(t): return _c(t, "1;36")
def MAG(t): return _c(t, "1;35")
def WHT(t): return _c(t, "1;37")
def DIM(t): return _c(t, "90")


def banner() -> None:
    art = r"""
  ███╗   ███╗ █████╗ ██████╗ ██╗  ██╗████████╗██╗   ██╗███╗   ██╗███╗   ██╗███████╗██╗
  ████╗ ████║██╔══██╗██╔══██╗██║ ██╔╝╚══██╔══╝██║   ██║████╗  ██║████╗  ██║██╔════╝██║
  ██╔████╔██║███████║██████╔╝█████╔╝    ██║   ██║   ██║██╔██╗ ██║██╔██╗ ██║█████╗  ██║
  ██║╚██╔╝██║██╔══██║██╔══██╗██╔═██╗    ██║   ██║   ██║██║╚██╗██║██║╚██╗██║██╔══╝  ██║
  ██║ ╚═╝ ██║██║  ██║██║  ██║██║  ██╗   ██║   ╚██████╔╝██║ ╚████║██║ ╚████║███████╗███████╗
  ╚═╝     ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝   ╚═╝    ╚═════╝ ╚═╝  ╚═══╝╚═╝  ╚═══╝╚══════╝╚══════╝
"""
    print(_c(art, "1;96"))
    print(f"  {DIM('v' + VERSION)}  {WHT('pivoting / tunnelling orchestrator')}  {DIM('— OSCP')}\n")


def section(title: str) -> None:
    bar = "─" * 68
    print("\n" + _c(f"╔{bar}╗", "1;96"))
    print(f"{_c('║', '1;96')}  {WHT(title)}")
    print(_c(f"╚{bar}╝", "1;96"))


def sub(title: str) -> None:
    print(f"\n  {CYN('── ' + title)}")


def cmd_block(title: str, cmds) -> None:
    """Print a labelled block of ready-to-run commands (markpeas convention)."""
    print(f"\n  {CYN('── ' + title)}")
    for c in cmds:
        if not c.strip() or c.lstrip().startswith("#"):
            print(f"    {DIM(c)}")
        else:
            print(f"    {DIM('$')} {WHT(c)}")


def paired_block(tech, show_notes: bool = True) -> None:
    """Render a Technique: rationale, then ATTACKER and TARGET commands."""
    print()
    print(f"  {MAG('▌')} {WHT(tech.label)}")
    print(f"    {DIM('use this when')} {tech.when}")

    if tech.attacker:
        print(f"\n    {GRN('ATTACKER')} {DIM('(your box)')}")
        for c in tech.attacker:
            _cmd_line(c)
    if tech.target:
        print(f"\n    {YEL('TARGET')} {DIM('(the pivot host)')}")
        for c in tech.target:
            _cmd_line(c)
    if show_notes and tech.notes:
        print()
        for n in tech.notes:
            print(f"      {DIM('· ' + n)}")
    if tech.proxychains and tech.socks_port:
        print(f"\n      {CYN('→')} SOCKS5 on 127.0.0.1:{tech.socks_port} "
              f"{DIM('— verify with:')} marktunnel verify --port " + tech.socks_port)
    print(f"  {DIM('─' * 68)}")


def _cmd_line(c: str) -> None:
    if not c.strip():
        print()
    elif c.lstrip().startswith("#"):
        print(f"      {DIM(c)}")
    else:
        print(f"      {DIM('$')} {WHT(c)}")


def kv(key: str, value: str, width: int = 14) -> None:
    print(f"  {DIM(pad(key, width))} {value}")


def ok(msg: str) -> None:    print(f"  {GRN('[+]')} {msg}")
def warn(msg: str) -> None:  print(f"  {YEL('[!]')} {msg}")
def fail(msg: str) -> None:  print(f"  {RED('[-]')} {msg}")
def info(msg: str) -> None:  print(f"  {CYN('[*]')} {msg}")


def table(rows, headers) -> None:
    """Print an aligned table; widths computed on ANSI-stripped text."""
    if not rows:
        return
    widths = [vis(h) for h in headers]
    for r in rows:
        for i, cell in enumerate(r):
            widths[i] = max(widths[i], vis(str(cell)))
    print("  " + "  ".join(DIM(pad(h, widths[i])) for i, h in enumerate(headers)))
    print("  " + DIM("  ".join("─" * w for w in widths)))
    for r in rows:
        print("  " + "  ".join(pad(str(c), widths[i]) for i, c in enumerate(r)))
