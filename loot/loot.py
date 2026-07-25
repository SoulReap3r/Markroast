#!/usr/bin/env python3
"""Shared loot helper — used by markpeas, LFIRecon, marksploit, markreport.

Usage:
    from loot.loot import Loot
    loot = Loot(target="172.16.1.10")
    loot.finding("markpeas", "crit", "Kernel CVE-2021-4034", "PwnKit", cmds=[...])
    loot.cred("markpeas", "/etc/apache2/default-ssl.conf", "password", "hunter2")
    loot.save()

Or as a context manager, which batches writes instead of rewriting the whole
file on every single event:

    with Loot("172.16.1.10") as loot:
        loot.finding(...)
"""
from __future__ import annotations
import json, os, re, sys, tempfile, threading
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = 1

# Overridable so the store can live somewhere other than ~/loot.
LOOT_DIR = Path(os.environ.get("LOOT_DIR", Path.home() / "loot"))

# Set LOOT_SHOW_CREDS=1 to print credential values. Off by default: an exam
# transcript is usually tee'd or script'd to disk, and echoing cleartext
# passwords into that log is a needless secret spill.
SHOW_CREDS = os.environ.get("LOOT_SHOW_CREDS", "") not in ("", "0", "false")

_GLOBAL_LOCK = threading.Lock()

# ─────────────────────────────────────────────────────────────────────────────
# colour — works standalone, no dependency on parent tool
# ─────────────────────────────────────────────────────────────────────────────
def _c(t, code):
    if not sys.stdout.isatty():
        return t
    return f"\033[{code}m{t}\033[0m"

def _grn(t): return _c(t, "1;32")
def _yel(t): return _c(t, "1;33")
def _dim(t): return _c(t, "90")


def _now() -> str:
    """UTC ISO-8601. Absolute, sortable, and unambiguous across VM/host clocks."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _replace_with_retry(src, dst, attempts: int = 12) -> None:
    """os.replace with bounded backoff.

    On Windows the rename fails with PermissionError (WinError 5) if any other
    process has the destination open -- which happens routinely when several
    mark* tools write the same loot file concurrently. Without a retry that
    write is simply lost.
    """
    import time as _time
    delay = 0.01
    for i in range(attempts):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if i == attempts - 1:
                raise
            _time.sleep(delay)
            delay = min(delay * 1.6, 0.4)


def safe_name(target: str) -> str:
    """Turn a target into a filename that is legal on Windows and can't escape
    LOOT_DIR. Targets are often URLs ('http://10.10.10.5/app'), and ':' is
    illegal on NTFS while '../' is traversal."""
    name = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", target or "unknown")
    name = re.sub(r"[^A-Za-z0-9._-]", "_", name).strip("._") or "unknown"
    return name[:120]


def _mask(value: str) -> str:
    if SHOW_CREDS:
        return value[:40]
    if not value:
        return ""
    if len(value) <= 2:
        return "*" * len(value)
    return f"{value[0]}{'*' * min(len(value) - 2, 10)}{value[-1]}  (set LOOT_SHOW_CREDS=1 to reveal)"


class Loot:
    def __init__(self, target: str, autosave: bool = True):
        self.target   = target
        self.path     = LOOT_DIR / f"{safe_name(target)}.json"
        self.autosave = autosave
        self._lock    = threading.RLock()
        self._dirty   = False
        self._data    = self._load()

    # ── context manager: batch writes ─────────────────────────────────────────
    def __enter__(self):
        self.autosave = False
        return self

    def __exit__(self, *exc):
        self.save()
        return False

    # ── internal ──────────────────────────────────────────────────────────────
    def _blank(self) -> dict:
        return {
            "schema":  SCHEMA,
            "target":  self.target,
            "updated": "",
            "markpeas":   {"findings": [], "creds": []},
            "lfirecon":   {"lfi_paths": [], "rce_vectors": [], "creds": []},
            "marksploit": {"open_ports": [], "shares": [], "creds": [], "findings": []},
        }

    def _load(self) -> dict:
        LOOT_DIR.mkdir(parents=True, exist_ok=True)
        if not self.path.exists():
            return self._blank()
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("loot file is not a JSON object")
            data.setdefault("schema", SCHEMA)
            return data
        except Exception as exc:
            # Never silently discard an engagement's findings. Preserve the
            # damaged file and say so loudly.
            backup = self.path.with_suffix(".json.corrupt")
            try:
                os.replace(self.path, backup)
                print(f"  {_yel('[!]')} loot file unreadable ({exc}); "
                      f"preserved as {backup} and starting fresh", file=sys.stderr)
            except OSError:
                print(f"  {_yel('[!]')} loot file unreadable ({exc}) and could not "
                      f"be backed up — NOT overwriting", file=sys.stderr)
                self.autosave = False
            return self._blank()

    def _tool(self, tool: str) -> dict:
        if tool not in self._data or not isinstance(self._data.get(tool), dict):
            self._data[tool] = {"findings": [], "creds": []}
        return self._data[tool]

    def _already(self, tool: str, key: str, fields: dict) -> bool:
        """Dedup on a composite key, comparing values as normalised strings."""
        want = {k: ("" if v is None else str(v)) for k, v in fields.items()}
        for e in self._tool(tool).get(key, []):
            if all(str(e.get(k, "")) == v for k, v in want.items()):
                return True
        return False

    # ── public API ────────────────────────────────────────────────────────────
    def finding(self, tool: str, level: str, label: str, detail: str = "",
                cmds: list | None = None):
        """Record a privesc / recon finding."""
        with self._lock:
            if self._already(tool, "findings", {"label": label}):
                return
            self._tool(tool).setdefault("findings", []).append({
                "level": level, "label": label, "detail": detail,
                "cmds": list(cmds or []), "time": _now(),
            })
        self._notify(f"[{level.upper()}] {label}")

    def cred(self, tool: str, source: str, key: str, value: str):
        """Record a discovered credential."""
        with self._lock:
            # Dedup on all three: the same password found via a second source is
            # new information (it tells you where else it leaked).
            if self._already(tool, "creds", {"source": source, "key": key, "value": value}):
                return
            self._tool(tool).setdefault("creds", []).append({
                "source": source, "key": key, "value": value, "time": _now(),
            })
        self._notify(f"cred  {key} = {_mask(value)}  ({source})")

    def lfi_path(self, path: str, evidence: str = ""):
        """Record a confirmed LFI path (LFIRecon)."""
        with self._lock:
            if self._already("lfirecon", "lfi_paths", {"path": path}):
                return
            self._tool("lfirecon").setdefault("lfi_paths", []).append({
                "path": path, "evidence": evidence, "time": _now()
            })
        self._notify(f"LFI   {path}")

    def rce_vector(self, vector: str, url: str, method: str, confirmed: bool):
        """Record an RCE vector (LFIRecon)."""
        with self._lock:
            if self._already("lfirecon", "rce_vectors", {"url": url, "vector": vector}):
                return
            self._tool("lfirecon").setdefault("rce_vectors", []).append({
                "vector": vector, "url": url, "method": method,
                "confirmed": confirmed, "time": _now()
            })
        self._notify(f"RCE   {vector}  {url[:60]}")

    def port(self, port: int, service: str, banner: str = "", host: str = ""):
        """Record an open port (marksploit / markscan)."""
        with self._lock:
            # Was comparing e["port"] (an int) against str(port), so this never
            # matched and every rescan appended duplicates forever.
            if self._already("marksploit", "open_ports",
                             {"port": port, "host": host or self.target}):
                return
            self._tool("marksploit").setdefault("open_ports", []).append({
                "host": host or self.target, "port": int(port),
                "service": service, "banner": banner, "time": _now()
            })
        self._maybe_save()

    def share(self, host: str, name: str, access: str = ""):
        """Record a network share (marksploit)."""
        with self._lock:
            # Dedup on host+name. Keying on name alone collapsed DC01/ADMIN$ and
            # FS02/ADMIN$ into one entry, losing shares across a subnet sweep.
            if self._already("marksploit", "shares", {"host": host, "name": name}):
                return
            self._tool("marksploit").setdefault("shares", []).append({
                "host": host, "name": name, "access": access, "time": _now()
            })
        self._notify(f"share {host}/{name}  [{access}]")

    def _merge_from_disk(self) -> None:
        """Fold any entries written by another process into our copy.

        Several mark* tools are meant to write the same loot file at once, but
        each holds its own in-memory snapshot, so a plain write is
        last-writer-wins and silently discards the other tools' findings.
        Re-read and union just before writing.
        """
        if not self.path.exists():
            return
        try:
            disk = json.loads(self.path.read_text(encoding="utf-8"))
        except Exception:
            return          # unreadable: _load already handled//backed it up
        if not isinstance(disk, dict):
            return
        for tool, section in disk.items():
            if not isinstance(section, dict):
                continue
            ours = self._tool(tool)
            for key, entries in section.items():
                if not isinstance(entries, list):
                    continue
                mine = ours.setdefault(key, [])
                # Compare on everything but the timestamp so the same finding
                # recorded twice doesn't accumulate.
                seen = {json.dumps({k: v for k, v in e.items() if k != "time"},
                                   sort_keys=True) for e in mine if isinstance(e, dict)}
                for e in entries:
                    if not isinstance(e, dict):
                        continue
                    sig = json.dumps({k: v for k, v in e.items() if k != "time"},
                                     sort_keys=True)
                    if sig not in seen:
                        seen.add(sig)
                        mine.append(e)

    def save(self):
        """Atomically persist the store, merging concurrent writers' entries."""
        with self._lock, _GLOBAL_LOCK:
            self._merge_from_disk()
            self._data["schema"]  = SCHEMA
            self._data["updated"] = _now()
            payload = json.dumps(self._data, indent=2, ensure_ascii=False)
            try:
                LOOT_DIR.mkdir(parents=True, exist_ok=True)
                # Write-then-rename: a crash or Ctrl-C mid-write leaves the
                # previous good file intact instead of a truncated one.
                fd, tmp = tempfile.mkstemp(dir=str(LOOT_DIR), prefix=".loot-", suffix=".tmp")
                try:
                    with os.fdopen(fd, "w", encoding="utf-8") as fh:
                        fh.write(payload)
                        fh.flush()
                        os.fsync(fh.fileno())
                    _replace_with_retry(tmp, self.path)
                    try:
                        os.chmod(self.path, 0o600)   # may hold cleartext creds
                    except OSError:
                        pass
                except BaseException:
                    try:
                        os.unlink(tmp)
                    except OSError:
                        pass
                    raise
                self._dirty = False
            except OSError as exc:
                print(f"  {_yel('[!]')} could not write loot file {self.path}: {exc}",
                      file=sys.stderr)

    def summary(self) -> str:
        lines = [f"  {_dim('loot →')} {self.path}"]
        for tool, section in self._data.items():
            if tool in ("target", "updated", "schema") or not isinstance(section, dict):
                continue
            counts = [f"{len(v)} {k}" for k, v in section.items()
                      if isinstance(v, list) and v]
            if counts:
                lines.append(f"    {_dim(tool)}: {', '.join(counts)}")
        return "\n".join(lines)

    # ── internal ──────────────────────────────────────────────────────────────
    def _maybe_save(self):
        self._dirty = True
        if self.autosave:
            self.save()

    def _notify(self, msg: str):
        print(f"  {_grn('[+]')} saved to loot  {_dim(msg)}")
        self._maybe_save()
