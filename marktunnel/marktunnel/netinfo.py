"""Local interface discovery and subnet helpers.

Everything here uses shell=False argument lists with explicit timeouts and
distinguishes a command timeout from a genuinely empty result, so we never
report "no interfaces" when `ip addr` simply hung.
"""
from __future__ import annotations

import ipaddress
import re
import shutil
import socket
import subprocess

from .constants import PREFERRED_IFACES, SKIP_IFACES
from .models import Iface


class RunResult:
    """Result of a subprocess run. `timed_out` is distinct from empty output."""

    __slots__ = ("out", "err", "code", "timed_out", "missing")

    def __init__(self, out="", err="", code=-1, timed_out=False, missing=False):
        self.out = out
        self.err = err
        self.code = code
        self.timed_out = timed_out
        self.missing = missing

    @property
    def ok(self) -> bool:
        return self.code == 0 and not self.timed_out and not self.missing

    def __bool__(self) -> bool:
        return self.ok


def run(argv: list[str], timeout: float = 10.0) -> RunResult:
    """Run a command with shell=False. Never raises."""
    if not argv:
        return RunResult(missing=True)
    if shutil.which(argv[0]) is None:
        return RunResult(err=f"{argv[0]}: not found", missing=True)
    try:
        p = subprocess.run(
            argv,
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        return RunResult(out=(p.stdout or "").strip(),
                         err=(p.stderr or "").strip(),
                         code=p.returncode)
    except subprocess.TimeoutExpired:
        return RunResult(err=f"{argv[0]}: timed out after {timeout}s", timed_out=True)
    except (OSError, ValueError) as exc:
        return RunResult(err=f"{argv[0]}: {exc}", missing=True)


# ── interface discovery ──────────────────────────────────────────────────────

_IP_ADDR_IFACE = re.compile(r"^\d+:\s+([^:@]+)[:@]")
_IP_ADDR_INET = re.compile(r"^\s*inet\s+(\d+\.\d+\.\d+\.\d+)/(\d+)")
_IFCONFIG_IFACE = re.compile(r"^([A-Za-z0-9_.:-]+):?\s")
_IFCONFIG_INET = re.compile(r"\binet\s+(?:addr:)?(\d+\.\d+\.\d+\.\d+)")
_IFCONFIG_MASK = re.compile(r"\b(?:netmask|Mask:)\s*(?:0x([0-9a-fA-F]{8})|(\d+\.\d+\.\d+\.\d+))")


def _score(name: str, ip: str) -> int:
    """Rank an interface as an LHOST candidate. Higher is better."""
    name = name.strip()
    for i, pref in enumerate(PREFERRED_IFACES):
        if name == pref or name.startswith(pref):
            return 100 - i * 5
    if ip.startswith("127."):
        return 0
    if ip.startswith("169.254."):
        return 1
    return 20


def _parse_ip_addr(text: str) -> list[Iface]:
    out: list[Iface] = []
    current = ""
    for line in text.splitlines():
        m = _IP_ADDR_IFACE.match(line)
        if m:
            current = m.group(1).strip()
            continue
        m = _IP_ADDR_INET.match(line)
        if m and current:
            ip, bits = m.group(1), int(m.group(2))
            out.append(Iface(current, ip, _cidr(ip, bits), _score(current, ip)))
    return out


def _parse_ifconfig(text: str) -> list[Iface]:
    out: list[Iface] = []
    current = ""
    for line in text.splitlines():
        if line and not line[0].isspace():
            m = _IFCONFIG_IFACE.match(line)
            current = m.group(1).rstrip(":") if m else ""
        m = _IFCONFIG_INET.search(line)
        if m and current:
            ip = m.group(1)
            bits = 24
            mm = _IFCONFIG_MASK.search(line)
            if mm:
                try:
                    if mm.group(1):
                        mask = ".".join(str(int(mm.group(1)[i:i + 2], 16)) for i in (0, 2, 4, 6))
                    else:
                        mask = mm.group(2)
                    bits = ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen
                except Exception:
                    bits = 24
            out.append(Iface(current, ip, _cidr(ip, bits), _score(current, ip)))
    return out


def _cidr(ip: str, bits: int) -> str:
    try:
        return str(ipaddress.ip_network(f"{ip}/{bits}", strict=False))
    except Exception:
        return ""


def list_ifaces() -> tuple[list[Iface], str]:
    """Return (interfaces sorted best-first, error_note).

    error_note is non-empty only when discovery genuinely failed (command
    missing or timed out) — never when the box simply has no interfaces.
    """
    notes: list[str] = []

    r = run(["ip", "-o", "addr", "show"], timeout=8.0)
    if r.ok and r.out:
        ifaces = _parse_ip_addr(_deoneline(r.out))
        if ifaces:
            return _finish(ifaces), ""
    elif r.timed_out:
        notes.append(r.err)

    r = run(["ifconfig", "-a"], timeout=8.0)
    if r.ok and r.out:
        ifaces = _parse_ifconfig(r.out)
        if ifaces:
            return _finish(ifaces), ""
    elif r.timed_out:
        notes.append(r.err)

    # Last resort: whatever address the OS would route from.
    ip = _route_source_ip()
    if ip:
        # Usable, but ranked no higher than a plain physical NIC: it is a guess
        # from the default route, not a VPN interface.
        return [Iface("route", ip, _cidr(ip, 24), 20)], ""

    return [], "; ".join(notes) or "no interface source available (ip/ifconfig missing)"


def _deoneline(text: str) -> str:
    """`ip -o` prints one line per address with '\\' separators. Normalise it
    into the multi-line shape `_parse_ip_addr` expects."""
    lines = []
    for raw in text.splitlines():
        parts = raw.split("\\")
        head = parts[0].strip()
        m = re.match(r"^(\d+):\s+([^\s:]+)", head)
        if not m:
            lines.append(raw)
            continue
        lines.append(f"{m.group(1)}: {m.group(2)}: ")
        rest = head[m.end():].strip()
        for chunk in [rest] + [p.strip() for p in parts[1:]]:
            if chunk.startswith("inet "):
                lines.append("    " + chunk)
    return "\n".join(lines)


def _finish(ifaces: list[Iface]) -> list[Iface]:
    seen, out = set(), []
    for i in ifaces:
        if any(i.name.startswith(s) for s in SKIP_IFACES):
            continue
        key = (i.name, i.ip)
        if key in seen:
            continue
        seen.add(key)
        out.append(i)
    out.sort(key=lambda x: (-x.score, x.name))
    return out


def _route_source_ip() -> str:
    """Ask the OS which local address it would use to reach the internet.
    No packets are sent — a connected UDP socket only sets the route."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.settimeout(0.5)
        s.connect(("192.0.2.1", 53))     # TEST-NET-1, never routed
        return s.getsockname()[0]
    except Exception:
        return ""
    finally:
        s.close()


def detect_lhost() -> tuple[str, str, str]:
    """Return (ip, iface_name, note). ip is "" when nothing usable was found."""
    ifaces, err = list_ifaces()
    if not ifaces:
        return "", "", err
    best = ifaces[0]
    if best.score < 20:
        return "", "", "only loopback/link-local interfaces found"
    return best.ip, best.name, ""


# ── subnet helpers ───────────────────────────────────────────────────────────

def normalise_subnet(value: str) -> str:
    """Accept 10.10.1.5, 10.10.1.0/24 or 10.10.1. and return a CIDR string."""
    value = (value or "").strip()
    if not value:
        return ""
    if value.endswith("."):
        value += "0/24"
    try:
        if "/" in value:
            return str(ipaddress.ip_network(value, strict=False))
        return str(ipaddress.ip_network(f"{value}/24", strict=False))
    except ValueError:
        return ""


def hosts_of(cidr: str, limit: int = 4096) -> list[str]:
    """Usable host addresses in a CIDR, capped at `limit`."""
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return []
    if net.prefixlen >= 31:
        return [str(net.network_address)]
    return [str(h) for _, h in zip(range(limit), net.hosts())]


def is_ipv4(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value.strip())
        return True
    except Exception:
        return False


def guess_subnet_from(ip: str) -> str:
    """Given a pivot's internal IP, guess the /24 it lives on."""
    return normalise_subnet(ip) if is_ipv4(ip) else ""
