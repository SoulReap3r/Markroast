"""Transfer log — every fetch/upload, timestamped, for the exam report.

Thread-safe: the HTTP server is threaded, so all shared state (the file
handle and the in-memory tail) is guarded by a single lock.
"""
from __future__ import annotations

import os
import threading
from datetime import datetime

from .models import Transfer

HEADER = "# when\tproto\tdirection\tclient\tpath\tbytes\tstatus"


class TransferLog:
    def __init__(self, path: str, echo=None):
        self.path = path
        self._lock = threading.Lock()
        self._records: list[Transfer] = []
        self._echo = echo            # callable(Transfer) for live console output
        self._fh = None
        self._open()

    def _open(self) -> None:
        if not self.path:
            return
        try:
            parent = os.path.dirname(os.path.abspath(self.path))
            if parent:
                os.makedirs(parent, exist_ok=True)
            new = not os.path.exists(self.path) or os.path.getsize(self.path) == 0
            self._fh = open(self.path, "a", encoding="utf-8", errors="replace")
            if new:
                self._fh.write(HEADER + "\n")
                self._fh.flush()
        except Exception:
            self._fh = None

    def record(self, proto: str, direction: str, client: str,
               path: str, size: int, status: str) -> Transfer:
        t = Transfer(
            when=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            proto=proto, direction=direction, client=client,
            path=path, size=int(size or 0), status=str(status),
        )
        with self._lock:
            self._records.append(t)
            if self._fh:
                try:
                    self._fh.write(t.as_line() + "\n")
                    self._fh.flush()
                except Exception:
                    pass
        if self._echo:
            try:
                self._echo(t)
            except Exception:
                pass
        return t

    def records(self) -> list[Transfer]:
        with self._lock:
            return list(self._records)

    def close(self) -> None:
        with self._lock:
            if self._fh:
                try:
                    self._fh.close()
                except Exception:
                    pass
                self._fh = None


def read_log(path: str) -> list[Transfer]:
    """Parse a saved transfer log back into records."""
    out: list[Transfer] = []
    if not path or not os.path.exists(path):
        return out
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.rstrip("\n")
                if not line or line.startswith("#"):
                    continue
                p = line.split("\t")
                if len(p) != 7:
                    continue
                try:
                    size = int(p[5])
                except ValueError:
                    size = 0
                out.append(Transfer(p[0], p[1], p[2], p[3], p[4], size, p[6]))
    except Exception:
        pass
    return out
