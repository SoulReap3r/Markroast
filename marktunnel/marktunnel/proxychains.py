"""Generate and validate a proxychains4.conf.

Rules: detect the real config path, always show a unified diff before writing,
never clobber without --force, always back up the original first.
"""
from __future__ import annotations

import difflib
import os
import re
import shutil
import time
from pathlib import Path

from .constants import PROXYCHAINS_PATHS, PROXYCHAINS_TEMPLATE, VERSION


def detect_path() -> tuple[str, list[str]]:
    """Return (chosen_path, all_existing_paths). chosen is "" if none exist."""
    existing = [p for p in PROXYCHAINS_PATHS if os.path.isfile(p)]
    return (existing[0] if existing else ""), existing


def default_target_path() -> str:
    """Where to write when nothing exists yet."""
    chosen, _ = detect_path()
    return chosen or PROXYCHAINS_PATHS[0]


def render(
    proxies: list[tuple[str, str, int]],
    chain_mode: str = "strict_chain",
    proxy_dns: bool = False,
    read_timeout: int = 15000,
    connect_timeout: int = 8000,
) -> str:
    """Render a config. `proxies` is a list of (type, host, port)."""
    if not proxies:
        proxies = [("socks5", "127.0.0.1", 1080)]
    lines = "\n".join(f"{t} {h} {p}" for t, h, p in proxies)
    return PROXYCHAINS_TEMPLATE.format(
        version=VERSION,
        port=proxies[0][2],
        chain_mode=chain_mode,
        dns_line=("proxy_dns" if proxy_dns else "# proxy_dns"),
        read_timeout=read_timeout,
        connect_timeout=connect_timeout,
        proxy_lines=lines,
    )


# ── validation ───────────────────────────────────────────────────────────────

_PROXY_RE = re.compile(
    r"^\s*(socks4|socks5|http|raw)\s+(\S+)\s+(\d+)\s*(\S+)?\s*(\S+)?\s*$", re.I
)
_CHAIN_MODES = ("strict_chain", "dynamic_chain", "random_chain", "round_robin_chain")


def parse(text: str) -> dict:
    """Extract the meaningful settings from an existing config."""
    proxies: list[tuple[str, str, int]] = []
    modes: list[str] = []
    proxy_dns = False
    in_list = False

    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        low = line.lower()
        if low.startswith("[proxylist]"):
            in_list = True
            continue
        if low in _CHAIN_MODES:
            modes.append(low)
            continue
        if low == "proxy_dns":
            proxy_dns = True
            continue
        if in_list:
            m = _PROXY_RE.match(line)
            if m:
                proxies.append((m.group(1).lower(), m.group(2), int(m.group(3))))
    return {"proxies": proxies, "modes": modes, "proxy_dns": proxy_dns}


def validate(text: str, expect_port: int | None = None) -> list[tuple[str, str]]:
    """Return a list of (level, message). level: ok | warn | fail."""
    issues: list[tuple[str, str]] = []
    conf = parse(text)

    if not conf["proxies"]:
        issues.append(("fail", "no proxy entries under [ProxyList] — "
                               "proxychains will refuse to run"))
    else:
        issues.append(("ok", f"{len(conf['proxies'])} proxy entr"
                             f"{'y' if len(conf['proxies']) == 1 else 'ies'} defined"))

    if not conf["modes"]:
        issues.append(("fail", "no chain mode enabled (strict_chain / dynamic_chain) — "
                               "uncomment exactly one"))
    elif len(conf["modes"]) > 1:
        issues.append(("fail", "more than one chain mode uncommented: "
                               + ", ".join(conf["modes"])))
    else:
        issues.append(("ok", f"chain mode: {conf['modes'][0]}"))

    if conf["proxy_dns"]:
        issues.append(("warn", "proxy_dns is enabled — every DNS lookup goes down the "
                               "tunnel. Comment it out if proxychains appears to hang."))

    for t, h, p in conf["proxies"]:
        if t == "socks4":
            issues.append(("warn", f"{h}:{p} is socks4 — no DNS or IPv6, and chisel/ssh "
                                   "both speak socks5. Prefer socks5."))
        if h not in ("127.0.0.1", "localhost", "::1"):
            issues.append(("warn", f"proxy host {h} is not loopback — intended?"))

    if expect_port is not None:
        if any(p == expect_port for _, _, p in conf["proxies"]):
            issues.append(("ok", f"port {expect_port} is present in the ProxyList"))
        else:
            issues.append(("fail", f"port {expect_port} is NOT in the ProxyList — "
                                   "your tunnel port and proxychains disagree"))
    return issues


# ── writing ──────────────────────────────────────────────────────────────────

def diff(old: str, new: str, path: str) -> list[str]:
    return list(difflib.unified_diff(
        old.splitlines(keepends=True),
        new.splitlines(keepends=True),
        fromfile=f"{path} (current)",
        tofile=f"{path} (proposed)",
        n=3,
    ))


def read(path: str) -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def backup(path: str) -> str:
    """Copy path to path.marktunnel-<ts>.bak. Returns the backup path or ""."""
    if not os.path.isfile(path):
        return ""
    dest = f"{path}.marktunnel-{time.strftime('%Y%m%d-%H%M%S')}.bak"
    try:
        shutil.copy2(path, dest)
        return dest
    except OSError:
        return ""


def write(path: str, content: str, force: bool) -> tuple[bool, str]:
    """Write the config. Returns (written, message).

    Refuses to overwrite an existing, differing file unless force is set.
    """
    p = Path(path)
    exists = p.is_file()
    current = read(path) if exists else ""

    if exists and current == content:
        return False, "file already matches the proposed content — nothing to do"
    if exists and not force:
        return False, (f"{path} exists and differs — refusing to clobber. "
                       "Re-run with --force (a timestamped backup is taken first).")

    bak = backup(path) if exists else ""
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    except PermissionError:
        return False, f"permission denied writing {path} — re-run with sudo"
    except OSError as exc:
        return False, f"could not write {path}: {exc}"

    msg = f"wrote {path}"
    if bak:
        msg += f"  (backup: {bak})"
    return True, msg
