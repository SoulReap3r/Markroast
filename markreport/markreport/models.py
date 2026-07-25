"""Engagement data model — machines, proofs, steps, evidence, findings.

All mutation goes through ``Engagement`` which wraps the atomic ``Store``.
Every add is deduplicated on a *composite* key, not a single field: loot.py
deduped credentials on ``value`` alone, so the same password found on two
different hosts collapsed into one entry and the second host's provenance was
lost.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

from .constants import (
    DEFAULT_POINTS,
    ENGAGEMENT_DIR,
    EVIDENCE_DIR_NAME,
    MACHINE_TYPES,
    SCHEMA_VERSION,
    STATUS_RANK,
    STATUSES,
    STORE_NAME,
)
from .store import Store, safe_name, utc_now


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(131072), b""):
            h.update(chunk)
    return h.hexdigest()


def _default_store() -> dict:
    return {
        "schema_version": SCHEMA_VERSION,
        "engagement": "OSCP Exam",
        "candidate": "",
        "osid": "",
        "created": utc_now(),
        "updated": "",
        "machines": {},
    }


def _new_machine(name: str, ip: str, mtype: str, points: int, os_name: str = "") -> dict:
    return {
        "name": name,
        "ip": ip,
        "type": mtype,
        "points": points,
        "os": os_name,
        "status": "registered",
        "created": utc_now(),
        "proofs": [],      # {kind, value, time}
        "steps": [],       # {n, phase, command, output, note, time}
        "evidence": [],    # {file, kind, tag, sha256, bytes, time, source}
        "findings": [],    # {tool, level, label, detail, cmds, time}
        "creds": [],       # {tool, source, key, value, time}
        "notes": [],       # {text, time}
    }


class Engagement:
    """High-level API over the engagement store."""

    def __init__(self, root: Path = None):
        self.root = Path(root) if root else ENGAGEMENT_DIR
        self.root.mkdir(parents=True, exist_ok=True)
        self.evidence_dir = self.root / EVIDENCE_DIR_NAME
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        self.store = Store(self.root / STORE_NAME, _default_store)

    # ── accessors ────────────────────────────────────────────────────────────
    @property
    def data(self) -> dict:
        return self.store.data

    @property
    def machines(self) -> dict:
        return self.store.data.setdefault("machines", {})

    def resolve(self, name: str) -> str | None:
        """Map a user-typed name or IP onto a stored machine key."""
        if not name:
            return None
        key = safe_name(name).upper()
        if key in self.machines:
            return key
        for k, m in self.machines.items():
            if m.get("ip") == name or k.lower() == str(name).lower():
                return k
        return None

    def get(self, name: str) -> dict | None:
        key = self.resolve(name)
        return self.machines.get(key) if key else None

    def ordered(self) -> list:
        """Machines sorted AD-set last, then by name — matches report order."""
        return sorted(
            self.machines.values(),
            key=lambda m: (m.get("type") == "ad", m.get("name", "")),
        )

    # ── mutation (each opens its own atomic transaction) ──────────────────────
    def add_machine(self, name: str, ip: str, mtype: str = "standalone",
                    points: int = None, os_name: str = "") -> tuple:
        mtype = (mtype or "standalone").lower()
        if mtype not in MACHINE_TYPES:
            raise ValueError(f"type must be one of {MACHINE_TYPES}")
        key = safe_name(name, "MACHINE").upper()
        if points is None:
            points = DEFAULT_POINTS[mtype]
        with self.store.transaction() as st:
            machines = st.data.setdefault("machines", {})
            created = key not in machines
            if created:
                machines[key] = _new_machine(key, ip, mtype, int(points), os_name)
            else:
                m = machines[key]
                if ip:
                    m["ip"] = ip
                m["type"] = mtype
                m["points"] = int(points)
                if os_name:
                    m["os"] = os_name
        return key, created

    def set_status(self, name: str, status: str) -> str:
        if status not in STATUSES:
            raise ValueError(f"status must be one of {STATUSES}")
        key = self.resolve(name)
        if not key:
            raise KeyError(name)
        with self.store.transaction() as st:
            m = st.data["machines"][key]
            # Status is monotonic: recording an earlier phase never regresses it.
            if STATUS_RANK[status] > STATUS_RANK.get(m.get("status", "registered"), 0):
                m["status"] = status
        return key

    def add_proof(self, name: str, kind: str, value: str) -> tuple:
        """Record a local.txt / proof.txt value. Dedup key: (machine, kind)."""
        key = self.resolve(name)
        if not key:
            raise KeyError(name)
        value = (value or "").strip()
        with self.store.transaction() as st:
            m = st.data["machines"][key]
            proofs = m.setdefault("proofs", [])
            replaced = False
            for p in proofs:
                if p.get("kind") == kind:
                    replaced = p.get("value") != value
                    p["value"] = value
                    p["time"] = utc_now()
                    break
            else:
                proofs.append({"kind": kind, "value": value, "time": utc_now()})
            cur = m.get("status", "registered")
            if STATUS_RANK[kind] > STATUS_RANK.get(cur, 0):
                m["status"] = kind
        return key, replaced

    def add_evidence(self, name: str, path: Path, kind: str = "screenshot",
                     tag: str = "", source: str = "capture") -> tuple:
        """Register a file. Dedup key: (machine, sha256, tag)."""
        key = self.resolve(name)
        if not key:
            raise KeyError(name)
        path = Path(path)
        digest = sha256_file(path)
        try:
            rel = str(path.relative_to(self.root)).replace("\\", "/")
        except ValueError:
            rel = str(path).replace("\\", "/")
        with self.store.transaction() as st:
            m = st.data["machines"][key]
            ev = m.setdefault("evidence", [])
            for e in ev:
                if e.get("sha256") == digest and e.get("tag") == tag:
                    return key, e, False
            entry = {
                "file": rel,
                "kind": kind,
                "tag": tag,
                "sha256": digest,
                "bytes": path.stat().st_size,
                "source": source,
                "time": utc_now(),
            }
            ev.append(entry)
        return key, entry, True

    def add_step(self, name: str, command: str, output: str = "", note: str = "",
                 phase: str = "exploitation") -> tuple:
        """Append a reproducible step. Dedup key: (machine, phase, command, note)."""
        key = self.resolve(name)
        if not key:
            raise KeyError(name)
        with self.store.transaction() as st:
            m = st.data["machines"][key]
            steps = m.setdefault("steps", [])
            for s in steps:
                if (s.get("phase"), s.get("command"), s.get("note")) == (phase, command, note):
                    return key, s, False
            entry = {
                "n": len(steps) + 1,
                "phase": phase,
                "command": command,
                "output": output,
                "note": note,
                "time": utc_now(),
            }
            steps.append(entry)
        return key, entry, True

    def add_finding(self, name: str, tool: str, level: str, label: str,
                    detail: str = "", cmds: list = None) -> bool:
        """Dedup key: (tool, level, label)."""
        key = self.resolve(name)
        if not key:
            raise KeyError(name)
        with self.store.transaction() as st:
            f = st.data["machines"][key].setdefault("findings", [])
            if any((x.get("tool"), x.get("level"), x.get("label")) == (tool, level, label)
                   for x in f):
                return False
            f.append({"tool": tool, "level": level, "label": label,
                      "detail": detail, "cmds": cmds or [], "time": utc_now()})
        return True

    def add_cred(self, name: str, tool: str, source: str, ckey: str, value: str) -> bool:
        """Dedup key: (tool, source, key, value) — NOT value alone."""
        key = self.resolve(name)
        if not key:
            raise KeyError(name)
        with self.store.transaction() as st:
            creds = st.data["machines"][key].setdefault("creds", [])
            if any((c.get("tool"), c.get("source"), c.get("key"), c.get("value"))
                   == (tool, source, ckey, value) for c in creds):
                return False
            creds.append({"tool": tool, "source": source, "key": ckey,
                          "value": value, "time": utc_now()})
        return True

    def add_note(self, name: str, text: str) -> bool:
        key = self.resolve(name)
        if not key:
            raise KeyError(name)
        with self.store.transaction() as st:
            notes = st.data["machines"][key].setdefault("notes", [])
            if any(n.get("text") == text for n in notes):
                return False
            notes.append({"text": text, "time": utc_now()})
        return True

    def set_meta(self, **kw) -> None:
        with self.store.transaction() as st:
            for k, v in kw.items():
                if v is not None:
                    st.data[k] = v


# ── scoring / gap analysis ───────────────────────────────────────────────────
def proof_of(machine: dict, kind: str) -> dict | None:
    for p in machine.get("proofs", []):
        if p.get("kind") == kind:
            return p
    return None


def has_screenshot(machine: dict, kind: str) -> bool:
    """A flag is only worth points if a screenshot backs it."""
    want = kind.replace(".txt", "")
    for e in machine.get("evidence", []):
        if e.get("kind") != "screenshot":
            continue
        tag = (e.get("tag") or "").lower()
        if want in tag or kind in tag:
            return True
    return False


def machine_score(machine: dict) -> dict:
    """Points banked, and every evidence gap that would cost marks."""
    pts = int(machine.get("points", 0) or 0)
    local = proof_of(machine, "local.txt")
    root = proof_of(machine, "proof.txt")

    # OSCP: 10/20 for local on a standalone, full points for proof.txt.
    if machine.get("type") == "ad":
        banked = pts if root else 0
    else:
        banked = pts if root else (pts // 2 if local else 0)

    gaps = []
    for kind, p in (("local.txt", local), ("proof.txt", root)):
        if p and not has_screenshot(machine, kind):
            gaps.append(f"{kind} recorded ({p.get('value', '')[:8]}…) but NO SCREENSHOT")
        if p or kind == "local.txt" and machine.get("type") == "ad":
            continue   # AD member servers frequently have no local.txt at all
        if STATUS_RANK.get(machine.get("status", ""), 0) >= STATUS_RANK[kind]:
            gaps.append(f"status is '{machine.get('status')}' but {kind} value is MISSING")
    if not machine.get("steps"):
        gaps.append("no reproduction steps recorded — report will not be reproducible")
    return {"points": pts, "banked": banked, "gaps": gaps,
            "local": local, "root": root}


def scoreboard(eng: Engagement) -> dict:
    rows, banked, total, gaps = [], 0, 0, []
    for m in eng.ordered():
        sc = machine_score(m)
        rows.append((m, sc))
        banked += sc["banked"]
        total += sc["points"]
        for g in sc["gaps"]:
            gaps.append((m.get("name"), g))
    return {"rows": rows, "banked": banked, "total": total,
            "remaining": max(0, total - banked), "gaps": gaps}
