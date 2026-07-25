"""Atomic, locked, corruption-safe JSON engagement store.

Design notes (these are deliberate fixes to bugs in loot/loot.py):

* loot.py rewrites the whole file on *every* event, non-atomically, via
  ``path.write_text``. A Ctrl-C or a crash mid-write leaves a truncated file
  and the engagement's findings are gone. Here every write goes to
  ``<file>.tmp.<pid>``, is flushed + fsynced, then ``os.replace``d over the
  target — an atomic rename on both POSIX and Windows.

* loot.py does ``except Exception: pass`` when loading, so a corrupt store is
  silently replaced by an empty one. Here a store that fails to parse is moved
  aside to ``<file>.corrupt.<timestamp>`` and the user is warned loudly.

* Several tools write concurrently (markpeas, LFIRecon, marksploit, markreport).
  A cross-platform lock file guards the read-modify-write cycle.
"""
from __future__ import annotations

import errno
import json
import os
import re
import shutil
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from .constants import SCHEMA_VERSION


# ── time ─────────────────────────────────────────────────────────────────────
def utc_now() -> str:
    """Absolute UTC ISO-8601 with a Z suffix. Never relative."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_stamp() -> str:
    """Filename-safe UTC stamp: 20260725T134501Z."""
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


# ── name sanitising ──────────────────────────────────────────────────────────
_UNSAFE = re.compile(r"[^A-Za-z0-9._-]+")
_WIN_RESERVED = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}


def safe_name(raw: str, fallback: str = "unnamed") -> str:
    """Reduce an arbitrary target/machine name to a safe single path segment.

    Handles URLs (``http://host:8080/x`` -> ``http_host_8080_x``), Windows
    illegal characters (``:``), path traversal (``../../etc/passwd``), reserved
    device names, and leading dots.
    """
    raw = "" if raw is None else str(raw).strip()
    # Kill traversal outright before any other rewriting.
    raw = raw.replace("\\", "/")
    raw = "_".join(p for p in raw.split("/") if p not in ("", ".", ".."))
    name = _UNSAFE.sub("_", raw).strip("._-")
    name = re.sub(r"_{2,}", "_", name)
    if not name:
        return fallback
    if name.split(".")[0].upper() in _WIN_RESERVED:
        name = f"_{name}"
    return name[:120]


# ── locking ──────────────────────────────────────────────────────────────────
class FileLock:
    """Advisory cross-platform lock via exclusive-create of a sidecar file.

    Stdlib only: no fcntl/msvcrt divergence. Stale locks (older than
    ``stale_after``) are broken so a killed process cannot wedge the exam.
    """

    def __init__(self, target: Path, timeout: float = 10.0, stale_after: float = 60.0):
        self.lock_path = Path(str(target) + ".lock")
        self.timeout = timeout
        self.stale_after = stale_after
        self._fd = None

    def acquire(self) -> bool:
        deadline = time.time() + self.timeout
        while True:
            try:
                self._fd = os.open(
                    str(self.lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY
                )
                os.write(self._fd, str(os.getpid()).encode())
                return True
            except OSError as e:
                if e.errno not in (errno.EEXIST, errno.EACCES):
                    return False  # cannot lock at all — proceed unlocked
                try:
                    age = time.time() - self.lock_path.stat().st_mtime
                    if age > self.stale_after:
                        self.lock_path.unlink()
                        continue
                except OSError:
                    pass
                if time.time() >= deadline:
                    return False
                time.sleep(0.05)

    def release(self) -> None:
        if self._fd is not None:
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = None
        try:
            self.lock_path.unlink()
        except OSError:
            pass

    def __enter__(self):
        self.acquired = self.acquire()
        return self

    def __exit__(self, *exc):
        self.release()
        return False


# ── atomic write ─────────────────────────────────────────────────────────────
def _replace_with_retry(tmp: Path, path: Path, attempts: int = 30,
                        delay: float = 0.05) -> None:
    """os.replace, retried.

    On Windows the rename fails with ``WinError 5 / 32`` if *any* process has
    the destination open — a concurrent reader, an editor, or antivirus. That
    window is milliseconds, so a bounded retry closes it. The write itself
    stays atomic: the temp file is complete before the first attempt.
    """
    last = None
    for i in range(attempts):
        try:
            os.replace(tmp, path)
            return
        except PermissionError as e:   # WinError 5 (denied) / 32 (in use)
            last = e
            time.sleep(delay * (1 + i * 0.2))
        except OSError as e:
            last = e
            break
    raise OSError(
        f"could not commit {path} after {attempts} attempts ({last}). "
        f"Your data is intact in {tmp} — rename it over {path.name} to recover."
    ) from last


def atomic_write_json(path: Path, data: dict) -> None:
    """Serialise fully, then swap into place. Never leaves a partial file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(data, indent=2, ensure_ascii=False, sort_keys=False)
    tmp = Path(f"{path}.tmp.{os.getpid()}")
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(payload)
        fh.flush()
        os.fsync(fh.fileno())
    # If the swap ultimately fails we deliberately leave tmp on disk: it holds a
    # complete copy of the user's data, and the raised message points at it.
    _replace_with_retry(tmp, path)
    if tmp.exists():   # os.replace consumed it; belt-and-braces on odd filesystems
        try:
            tmp.unlink()
        except OSError:
            pass


def _stderr_red(text: str) -> str:
    """Colour only when stderr is a real terminal — keeps tee'd logs clean."""
    try:
        if sys.stderr.isatty() and not os.environ.get("NO_COLOR"):
            return f"\033[1;31m{text}\033[0m"
    except Exception:                                       # noqa: BLE001
        pass
    return text


def quarantine(path: Path) -> Path:
    """Move a corrupt store aside so it is recoverable, and never overwritten."""
    dest = Path(f"{path}.corrupt.{utc_stamp()}")
    try:
        shutil.copy2(path, dest)
    except OSError:
        try:
            dest.write_bytes(path.read_bytes())
        except OSError:
            pass
    return dest


def load_json(path: Path, default_factory):
    """Load JSON, quarantining and loudly reporting corruption.

    Returns ``(data, corrupt_backup_path_or_None)``. The caller decides how to
    surface the warning; the store is never silently discarded.
    """
    if not path.exists() or path.stat().st_size == 0:
        return default_factory(), None
    try:
        raw = path.read_text(encoding="utf-8")
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("store root is not a JSON object")
        return data, None
    except Exception as e:                                  # noqa: BLE001
        backup = quarantine(path)
        hdr = _stderr_red("[!!] CORRUPT STORE")
        print(
            f"\n  {hdr} {path}\n"
            f"       reason : {e}\n"
            f"       backup : {backup}\n"
            f"       A fresh store is being created. Your previous data is in the\n"
            f"       backup above - do NOT delete it. Recover with:\n"
            f"         python -m json.tool \"{backup}\"\n",
            file=sys.stderr,
        )
        return default_factory(), backup


class Store:
    """Read-modify-write engagement store with locking + atomic commit."""

    def __init__(self, path: Path, default_factory):
        self.path = Path(path)
        self._default_factory = default_factory
        self.corrupt_backup = None
        self.data, self.corrupt_backup = load_json(self.path, default_factory)
        self._migrate()

    def _migrate(self) -> None:
        ver = self.data.get("schema_version")
        if ver is None:
            # Pre-versioned store (or a fresh default). Stamp it.
            self.data["schema_version"] = SCHEMA_VERSION
        elif ver > SCHEMA_VERSION:
            print(
                f"  {_stderr_red('[!]')} store schema v{ver} is newer than this "
                f"markreport (v{SCHEMA_VERSION}); fields may be dropped on write.",
                file=sys.stderr,
            )
        # Ensure required top-level containers exist even on older stores.
        base = self._default_factory()
        for k, v in base.items():
            self.data.setdefault(k, v)

    def reload(self) -> None:
        self.data, backup = load_json(self.path, self._default_factory)
        if backup:
            self.corrupt_backup = backup
        self._migrate()

    def commit(self) -> None:
        self.data["schema_version"] = SCHEMA_VERSION
        self.data["updated"] = utc_now()
        atomic_write_json(self.path, self.data)

    def transaction(self):
        return _Transaction(self)


class _Transaction:
    """Lock, re-read (another tool may have written), mutate, commit, unlock."""

    def __init__(self, store: Store):
        self.store = store
        self._lock = FileLock(store.path)

    def __enter__(self) -> Store:
        self._locked = self._lock.acquire()
        if not self._locked:
            print(
                f"  {_stderr_red('[!]')} could not acquire lock on {self.store.path} "
                f"- proceeding without it (concurrent writes may be lost)",
                file=sys.stderr,
            )
        self.store.reload()
        return self.store

    def __exit__(self, exc_type, exc, tb):
        try:
            if exc_type is None:
                self.store.commit()
        finally:
            self._lock.release()
        return False
