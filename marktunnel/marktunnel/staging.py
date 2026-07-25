"""Payload staging awareness — is the binary you are about to `wget` even there?

Scans ~/toolkit (or --payload-dir) for the pivot binaries and reports which
platform builds are present or missing, with download URLs for the gaps.
"""
from __future__ import annotations

import os
from pathlib import Path

from .constants import STAGING_PATTERNS, STAGING_TOOLS
from .models import StagedTool

DEFAULT_DIRS = ("~/toolkit", "~/tools", "~/opt", "/opt/toolkit", "/usr/share/marktunnel")


def candidate_dirs(explicit: str = "") -> list[Path]:
    if explicit:
        return [Path(os.path.expanduser(explicit))]
    return [Path(os.path.expanduser(d)) for d in DEFAULT_DIRS]


def resolve_dir(explicit: str = "") -> tuple[Path | None, list[Path]]:
    """Return (first existing dir or None, all candidates considered)."""
    cands = candidate_dirs(explicit)
    for c in cands:
        if c.is_dir():
            return c, cands
    return None, cands


def _index(root: Path, max_files: int = 5000) -> list[Path]:
    """List files under root (depth-limited by the walk itself, capped)."""
    files: list[Path] = []
    try:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if not d.startswith(".")]
            for fn in filenames:
                files.append(Path(dirpath) / fn)
                if len(files) >= max_files:
                    return files
    except OSError:
        pass
    return files


def _matches(name: str, tool: str, platform: str) -> bool:
    """Does this filename look like `tool` built for `platform`?"""
    low = name.lower()
    if not any(frag in low for frag in STAGING_PATTERNS.get(tool, (tool,))):
        return False

    parts = [p for p in platform.lower().split("/") if p]
    windows = "windows" in parts
    is_exe = low.endswith(".exe")
    if windows != is_exe and (windows or is_exe):
        return False

    for part in parts:
        if part in ("linux", "windows"):
            continue
        if part == "amd64":
            if not any(a in low for a in ("amd64", "x64", "64", "x86_64")):
                return False
        elif part in ("386", "x86"):
            if not any(a in low for a in ("386", "x86", "32")):
                return False
        elif part in ("agent", "proxy"):
            if part not in low:
                return False
    return True


def scan(explicit: str = "") -> tuple[list[StagedTool], Path | None, list[Path]]:
    """Return (results, resolved_dir, candidate_dirs)."""
    root, cands = resolve_dir(explicit)
    files = _index(root) if root else []

    results: list[StagedTool] = []
    for tool, (_desc, platforms) in STAGING_TOOLS.items():
        for platform, url in platforms.items():
            hit = next((f for f in files if _matches(f.name, tool, platform)), None)
            results.append(StagedTool(
                tool=tool,
                platform=platform,
                present=hit is not None,
                path=str(hit) if hit else "",
                url=url,
            ))
    return results, root, cands


def missing_critical(results: list[StagedTool]) -> list[StagedTool]:
    """The builds you will actually miss during an AD pivot."""
    critical = {
        ("chisel", "linux/amd64"),
        ("chisel", "windows/amd64"),
        ("ligolo-ng", "agent/linux/amd64"),
        ("ligolo-ng", "agent/windows/amd64"),
        ("ligolo-ng", "proxy/linux/amd64"),
    }
    return [r for r in results if not r.present and (r.tool, r.platform) in critical]


def describe(tool: str) -> str:
    return STAGING_TOOLS.get(tool, ("", {}))[0]
