"""Static data for markserve: defaults, payload inventory, transfer one-liners."""
from __future__ import annotations

import os

VERSION = "1.0"

# ── defaults ─────────────────────────────────────────────────────────────────
DEFAULT_HTTP_PORT = 8000
DEFAULT_TFTP_PORT = 69
DEFAULT_SMB_SHARE = "share"
DEFAULT_BIND = "0.0.0.0"

# Toolkit root: env override → ~/toolkit
TOOLKIT_ENV = "MARKSERVE_ROOT"


def default_root() -> str:
    env = os.environ.get(TOOLKIT_ENV)
    if env:
        return os.path.abspath(os.path.expanduser(env))
    return os.path.abspath(os.path.join(os.path.expanduser("~"), "toolkit"))


def default_logfile() -> str:
    return os.path.join(os.path.expanduser("~"), "loot", "markserve-transfers.log")


def default_upload_dir() -> str:
    return os.path.join(os.path.expanduser("~"), "loot", "uploads")


# Interfaces preferred when auto-detecting LHOST, most-preferred first.
VPN_IFACES = ("tun0", "tun1", "tap0", "wg0", "ppp0", "utun0")

# Read-size for hashing / streaming
CHUNK = 64 * 1024

# Upload guards
MAX_UPLOAD_BYTES = 512 * 1024 * 1024   # 512 MB — plenty for a memory dump

# ── payload inventory ────────────────────────────────────────────────────────
# (key, [accepted filename fragments], target OS, why, source URL)
PAYLOADS = [
    ("winPEAS.exe",  ["winpeasx64.exe", "winpeas.exe", "winpeasany.exe"], "win",
     "Windows privesc enumeration",
     "https://github.com/peass-ng/PEASS-ng/releases/latest"),
    ("winPEAS.bat",  ["winpeas.bat"], "win",
     "winPEAS fallback when .NET is blocked",
     "https://github.com/peass-ng/PEASS-ng/releases/latest"),
    ("linpeas.sh",   ["linpeas.sh"], "nix",
     "Linux privesc enumeration",
     "https://github.com/peass-ng/PEASS-ng/releases/latest/download/linpeas.sh"),
    ("chisel_linux_amd64",   ["chisel_linux_amd64", "chisel-linux-amd64", "chisel_amd64"], "nix",
     "pivot/port-forward client+server (Linux x64)",
     "https://github.com/jpillora/chisel/releases/latest"),
    ("chisel_linux_386",     ["chisel_linux_386", "chisel-linux-386"], "nix",
     "pivot (Linux x86 — old boxes)",
     "https://github.com/jpillora/chisel/releases/latest"),
    ("chisel_windows_amd64", ["chisel_windows_amd64", "chisel.exe", "chisel_win64.exe"], "win",
     "pivot (Windows x64)",
     "https://github.com/jpillora/chisel/releases/latest"),
    ("chisel_windows_386",   ["chisel_windows_386", "chisel_x86.exe"], "win",
     "pivot (Windows x86)",
     "https://github.com/jpillora/chisel/releases/latest"),
    ("PrintSpoofer64.exe", ["printspoofer64.exe", "printspoofer.exe"], "win",
     "SeImpersonate → SYSTEM (Server 2016/2019, Win10)",
     "https://github.com/itm4n/PrintSpoofer/releases/latest"),
    ("GodPotato.exe", ["godpotato", "godpotato-net4.exe"], "win",
     "SeImpersonate → SYSTEM (2012–2022, modern)",
     "https://github.com/BeichenDream/GodPotato/releases/latest"),
    ("nc.exe",  ["nc.exe", "nc64.exe"], "win",
     "Windows netcat for shells/transfers",
     "https://github.com/int0x33/nc.exe/"),
    ("socat",   ["socat"], "nix",
     "static socat — shell upgrade + relays",
     "https://github.com/andrew-d/static-binaries/raw/master/binaries/linux/x86_64/socat"),
    ("python-static", ["python2.7-static", "python3-static", "python-static"], "nix",
     "static python for TTY upgrade on minimal hosts",
     "https://github.com/andrew-d/static-binaries"),
    ("mimikatz.exe", ["mimikatz.exe", "mimikatz"], "win",
     "credential/ticket extraction once SYSTEM",
     "https://github.com/gentilkiwi/mimikatz/releases/latest"),
    ("SharpHound.exe", ["sharphound.exe", "sharphound.ps1"], "win",
     "AD collection for BloodHound",
     "https://github.com/SpecterOps/SharpHound/releases/latest"),
    ("pspy64", ["pspy64", "pspy32"], "nix",
     "watch root cron/processes without root",
     "https://github.com/DominicBreuker/pspy/releases/latest"),
]

# ── SMB ──────────────────────────────────────────────────────────────────────
SMB_NOTE = (
    "Modern Windows (2019/2022, Win10 1709+) refuses SMB1 and anonymous SMB2. "
    "Use -smb2support, and add -username/-password when the client still refuses "
    "guest access (Windows blocks guest auth to non-signed servers by default)."
)
