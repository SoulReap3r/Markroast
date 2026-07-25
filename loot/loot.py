#!/usr/bin/env python3
"""Shared loot helper — used by markpeas, LFIRecon, marksploit.

Usage:
    from loot.loot import Loot
    loot = Loot(target="172.16.1.10")
    loot.finding("markpeas", "crit", "Kernel CVE-2021-4034", "PwnKit", cmds=[...])
    loot.cred("markpeas", "/etc/apache2/default-ssl.conf", "password", "`xxj31ZMTZzkVA")
    loot.save()
"""
from __future__ import annotations
import json, os, sys
from datetime import datetime
from pathlib import Path

LOOT_DIR = Path.home() / "loot"

# ─────────────────────────────────────────────────────────────────────────────
# colour — works standalone, no dependency on parent tool
# ─────────────────────────────────────────────────────────────────────────────
def _c(t, code):
    if not sys.stdout.isatty():
        return t
    return f"\033[{code}m{t}\033[0m"

def _grn(t): return _c(t, "1;32")
def _dim(t): return _c(t, "90")


class Loot:
    def __init__(self, target: str):
        self.target  = target
        self.path    = LOOT_DIR / f"{target}.json"
        self._data   = self._load()

    # ── internal ──────────────────────────────────────────────────────────────
    def _load(self) -> dict:
        LOOT_DIR.mkdir(parents=True, exist_ok=True)
        if self.path.exists():
            try:
                return json.loads(self.path.read_text(encoding="utf-8"))
            except Exception:
                pass
        return {
            "target":  self.target,
            "updated": "",
            "markpeas":   {"findings": [], "creds": []},
            "lfirecon":   {"lfi_paths": [], "rce_vectors": [], "creds": []},
            "marksploit": {"open_ports": [], "shares": [], "creds": [], "findings": []},
        }

    def _tool(self, tool: str) -> dict:
        if tool not in self._data:
            self._data[tool] = {"findings": [], "creds": []}
        return self._data[tool]

    def _already(self, tool: str, key: str, dedup_field: str, value: str) -> bool:
        return any(e.get(dedup_field) == value for e in self._tool(tool).get(key, []))

    # ── public API ────────────────────────────────────────────────────────────
    def finding(self, tool: str, level: str, label: str, detail: str = "", cmds: list = None):
        """Record a privesc / recon finding."""
        if self._already(tool, "findings", "label", label):
            return
        self._tool(tool).setdefault("findings", []).append({
            "level":  level,
            "label":  label,
            "detail": detail,
            "cmds":   cmds or [],
            "time":   _now(),
        })
        self._notify(f"[{level.upper()}] {label}")

    def cred(self, tool: str, source: str, key: str, value: str):
        """Record a discovered credential."""
        if self._already(tool, "creds", "value", value):
            return
        self._tool(tool).setdefault("creds", []).append({
            "source": source,
            "key":    key,
            "value":  value,
            "time":   _now(),
        })
        self._notify(f"cred  {key} = {value[:40]}  ({source})")

    def lfi_path(self, path: str, evidence: str = ""):
        """Record a confirmed LFI path (LFIRecon)."""
        if self._already("lfirecon", "lfi_paths", "path", path):
            return
        self._data["lfirecon"].setdefault("lfi_paths", []).append({
            "path": path, "evidence": evidence, "time": _now()
        })
        self._notify(f"LFI   {path}")

    def rce_vector(self, vector: str, url: str, method: str, confirmed: bool):
        """Record an RCE vector (LFIRecon)."""
        if self._already("lfirecon", "rce_vectors", "url", url):
            return
        self._data["lfirecon"].setdefault("rce_vectors", []).append({
            "vector": vector, "url": url, "method": method,
            "confirmed": confirmed, "time": _now()
        })
        self._notify(f"RCE   {vector}  {url[:60]}")

    def port(self, port: int, service: str, banner: str = ""):
        """Record an open port (marksploit)."""
        if self._already("marksploit", "open_ports", "port", str(port)):
            return
        self._data["marksploit"].setdefault("open_ports", []).append({
            "port": port, "service": service, "banner": banner, "time": _now()
        })

    def share(self, host: str, name: str, access: str = ""):
        """Record a network share (marksploit)."""
        key = f"{host}/{name}"
        if self._already("marksploit", "shares", "name", name):
            return
        self._data["marksploit"].setdefault("shares", []).append({
            "host": host, "name": name, "access": access, "time": _now()
        })
        self._notify(f"share {host}/{name}  [{access}]")

    def save(self):
        self._data["updated"] = _now()
        self.path.write_text(
            json.dumps(self._data, indent=2, ensure_ascii=False),
            encoding="utf-8"
        )

    def summary(self) -> str:
        lines = [f"  {_dim('loot →')} {self.path}"]
        for tool, section in self._data.items():
            if tool in ("target", "updated") or not isinstance(section, dict):
                continue
            counts = []
            for key, entries in section.items():
                if isinstance(entries, list) and entries:
                    counts.append(f"{len(entries)} {key}")
            if counts:
                lines.append(f"    {_dim(tool)}: {', '.join(counts)}")
        return "\n".join(lines)

    # ── internal ──────────────────────────────────────────────────────────────
    def _notify(self, msg: str):
        print(f"  {_grn('[+]')} saved to loot  {_dim(msg)}")
        self.save()


def _now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M")
