"""Optional integration with the shared loot findings store.

Import-guarded: markscan works exactly the same when loot/ is not present.
"""
from __future__ import annotations

import os
import sys

_LOOT_AVAILABLE = False
_Loot = None

try:
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
    from loot.loot import Loot as _Loot   # type: ignore
    _LOOT_AVAILABLE = True
except Exception:
    _LOOT_AVAILABLE = False
    _Loot = None


def available() -> bool:
    return _LOOT_AVAILABLE


def open_store(target: str):
    """Return a Loot instance or None. Never raises."""
    if not _LOOT_AVAILABLE or not target:
        return None
    try:
        return _Loot(target=target)
    except Exception:
        return None


def record_host(store, host, actions=None) -> int:
    """Write open ports (and the top suggestions) into the store.

    Returns the number of ports recorded.
    """
    if store is None:
        return 0
    count = 0
    for p in host.open_ports:
        try:
            store.port(p.number, p.service or "unknown", p.banner)
            count += 1
        except Exception:
            continue

    top = [a for a in (actions or []) if a.rank == 1][:5]
    for a in top:
        try:
            store.finding("markscan", "high" if a.port else "med",
                          f"{a.label} ({a.port}/{a.service})" if a.port else a.label,
                          a.why, a.cmds[:3])
        except Exception:
            continue

    try:
        store.save()
    except Exception:
        pass
    return count
