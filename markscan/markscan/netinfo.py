"""LHOST detection for generated commands. No attacker IP is ever hardcoded.

Preference: explicit --lhost → VPN interface (tun0/tap0/wg0/...) → the source
address the OS would use for an off-link destination → 127.0.0.1 as a visible
last resort.
"""
from __future__ import annotations

import re
import socket
import subprocess
from shutil import which

VPN_IFACES = ("tun0", "tun1", "tap0", "wg0", "ppp0", "utun0")
_IPV4 = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


def _run(cmd: list[str], timeout: float = 4.0) -> tuple[str, bool]:
    """(stdout, timed_out) — a timeout is never reported as an empty result."""
    if not cmd or not which(cmd[0]):
        return "", False
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
                           encoding="utf-8", errors="replace",
                           timeout=timeout, shell=False)
        return (r.stdout or ""), False
    except subprocess.TimeoutExpired:
        return "", True
    except Exception:
        return "", False


def interface_addrs() -> dict[str, str]:
    addrs: dict[str, str] = {}

    out, _ = _run(["ip", "-4", "-o", "addr", "show"])
    if out:
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[2] == "inet":
                addrs.setdefault(parts[1], parts[3].split("/")[0])
        if addrs:
            return addrs

    out, _ = _run(["ifconfig"])
    if out:
        current = ""
        for line in out.splitlines():
            if line and not line[0].isspace():
                current = line.split(":")[0].split()[0]
            elif "inet " in line and current:
                m = _IPV4.search(line.split("inet", 1)[1])
                if m:
                    addrs.setdefault(current, m.group(1))
    return addrs


def route_addr() -> str:
    """Local source address via a connected UDP socket — no packets are sent."""
    for probe in ("10.10.10.10", "8.8.8.8", "1.1.1.1"):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.settimeout(0.5)
            s.connect((probe, 53))
            ip = s.getsockname()[0]
            if ip and not ip.startswith("0."):
                return ip
        except Exception:
            continue
        finally:
            s.close()
    return ""


def detect_lhost(explicit: str = "") -> tuple[str, str]:
    if explicit:
        return explicit, "explicit"
    addrs = interface_addrs()
    for name in VPN_IFACES:
        if addrs.get(name):
            return addrs[name], name
    for name, ip in addrs.items():
        if name.startswith(("tun", "tap", "wg")):
            return ip, name
    ip = route_addr()
    if ip:
        return ip, "route"
    return "127.0.0.1", "fallback"
