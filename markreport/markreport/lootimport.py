"""Ingest sibling-tool loot stores (~/loot/<target>.json) into the engagement.

markpeas / LFIRecon / marksploit all write the loot.py schema:

    {"target": ..., "markpeas": {"findings": [...], "creds": [...]},
     "lfirecon": {"lfi_paths": [...], "rce_vectors": [...], "creds": [...]},
     "marksploit": {"open_ports": [...], "shares": [...], ...}}

We map each section onto findings/creds on the matching machine. Matching is by
loot filename or ``target`` field against the machine name or IP.
"""
from __future__ import annotations

import json
from pathlib import Path

from .constants import LOOT_DIR
from .display import DIM, info, warn
from .models import Engagement
from .store import quarantine, safe_name

_SEVERITY = {"crit": "crit", "critical": "crit", "high": "high",
             "med": "med", "medium": "med", "low": "low", "info": "info"}


def loot_files(loot_dir: Path = None) -> list:
    d = Path(loot_dir) if loot_dir else LOOT_DIR
    if not d.is_dir():
        return []
    return sorted(p for p in d.glob("*.json") if p.is_file())


def _read_loot(path: Path):
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("loot root is not an object")
        return data
    except Exception as e:                                  # noqa: BLE001
        backup = quarantine(path)
        warn(f"corrupt loot store {path.name}: {e}")
        warn(f"backed up to {backup} — skipping (not discarded)")
        return None


def _match_machine(eng: Engagement, data: dict, path: Path) -> str | None:
    for candidate in (data.get("target"), path.stem):
        if not candidate:
            continue
        key = eng.resolve(candidate)
        if key:
            return key
        key = eng.resolve(safe_name(candidate).upper())
        if key:
            return key
    return None


def import_loot(eng: Engagement, machine: str = None, loot_dir: Path = None,
                create_missing: bool = False) -> dict:
    """Import all (or one machine's) loot. Returns counts."""
    stats = {"files": 0, "findings": 0, "creds": 0, "ports": 0,
             "skipped": 0, "unmatched": []}

    for path in loot_files(loot_dir):
        data = _read_loot(path)
        if data is None:
            stats["skipped"] += 1
            continue
        key = _match_machine(eng, data, path)
        if not key and create_missing:
            target = data.get("target") or path.stem
            key, _ = eng.add_machine(target, target, "standalone")
            info(f"auto-registered machine {key} from loot {path.name}")
        if not key:
            stats["unmatched"].append(data.get("target") or path.stem)
            continue
        if machine and eng.resolve(machine) != key:
            continue
        stats["files"] += 1

        for tool, section in data.items():
            if not isinstance(section, dict):
                continue
            for f in section.get("findings", []) or []:
                lvl = _SEVERITY.get(str(f.get("level", "info")).lower(), "info")
                if eng.add_finding(key, tool, lvl, f.get("label", ""),
                                   f.get("detail", ""), f.get("cmds") or []):
                    stats["findings"] += 1
            for c in section.get("creds", []) or []:
                if eng.add_cred(key, tool, c.get("source", ""),
                                c.get("key", "password"), c.get("value", "")):
                    stats["creds"] += 1
            for p in section.get("open_ports", []) or []:
                label = f"open port {p.get('port')}/{p.get('service', '?')}"
                if eng.add_finding(key, tool, "info", label, p.get("banner", "")):
                    stats["ports"] += 1
            for s in section.get("shares", []) or []:
                label = f"share //{s.get('host')}/{s.get('name')}"
                if eng.add_finding(key, tool, "med", label,
                                   f"access: {s.get('access', '')}"):
                    stats["findings"] += 1
            for lp in section.get("lfi_paths", []) or []:
                if eng.add_finding(key, tool, "high", f"LFI {lp.get('path')}",
                                   lp.get("evidence", "")):
                    stats["findings"] += 1
            for rv in section.get("rce_vectors", []) or []:
                lvl = "crit" if rv.get("confirmed") else "high"
                if eng.add_finding(key, tool, lvl,
                                   f"RCE {rv.get('vector')} {rv.get('url', '')}",
                                   f"method: {rv.get('method', '')}"):
                    stats["findings"] += 1

    return stats


def print_import_summary(stats: dict) -> None:
    print(f"  {DIM('loot files matched')} : {stats['files']}")
    print(f"  {DIM('findings imported')}  : {stats['findings']}")
    print(f"  {DIM('creds imported')}     : {stats['creds']}")
    print(f"  {DIM('ports imported')}     : {stats['ports']}")
    if stats["skipped"]:
        warn(f"{stats['skipped']} corrupt loot file(s) backed up and skipped")
    if stats["unmatched"]:
        warn("loot with no registered machine (use --create-missing): "
             + ", ".join(stats["unmatched"][:8]))
