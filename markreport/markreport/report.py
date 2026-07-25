"""OSCP-template Markdown report rendering, plus optional PDF via pandoc."""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

from .constants import PASS_MARK, VERSION
from .display import DIM, cmd_block, info, ok, warn
from .models import Engagement, machine_score, proof_of, scoreboard
from .store import utc_now

_PHASE_ORDER = ["enumeration", "exploitation", "privesc", "post", "other"]
_PHASE_TITLE = {
    "enumeration": "Enumeration",
    "exploitation": "Initial Access / Exploitation",
    "privesc": "Privilege Escalation",
    "post": "Post-Exploitation",
    "other": "Additional Steps",
}


def _fence(text: str, lang: str = "") -> str:
    text = (text or "").rstrip()
    if not text:
        return ""
    # Never let target output break out of the fence.
    fence = "```"
    while fence in text:
        fence += "`"
    return f"{fence}{lang}\n{text}\n{fence}\n"


def _md_escape(s: str) -> str:
    return (s or "").replace("|", "\\|")


def _steps_by_phase(machine: dict) -> dict:
    out = {}
    for s in machine.get("steps", []):
        out.setdefault(s.get("phase", "other"), []).append(s)
    return out


def _evidence_for(machine: dict, kind: str) -> list:
    want = kind.replace(".txt", "")
    return [e for e in machine.get("evidence", [])
            if e.get("kind") == "screenshot"
            and (want in (e.get("tag") or "").lower()
                 or kind in (e.get("tag") or "").lower())]


def render_machine(m: dict, eng: Engagement) -> str:
    sc = machine_score(m)
    L = []
    kind = "Active Directory Set" if m.get("type") == "ad" else "Standalone"
    L.append(f"## {m.get('name')} — {m.get('ip', 'n/a')}\n")
    L.append("### Scope & Summary\n")
    L.append("| Field | Value |")
    L.append("| --- | --- |")
    L.append(f"| Hostname | {_md_escape(m.get('name'))} |")
    L.append(f"| IP address | {_md_escape(m.get('ip', 'n/a'))} |")
    L.append(f"| Type | {kind} |")
    L.append(f"| Operating system | {_md_escape(m.get('os') or 'not recorded')} |")
    L.append(f"| Points available | {sc['points']} |")
    L.append(f"| Points claimed | {sc['banked']} |")
    L.append(f"| Final status | {m.get('status', 'registered')} |")
    L.append(f"| First registered (UTC) | {m.get('created', '')} |")
    L.append("")

    local, root = sc["local"], sc["root"]
    L.append("### Proof of Compromise\n")
    L.append("| Flag | Value | Captured (UTC) |")
    L.append("| --- | --- | --- |")
    for label, p in (("local.txt", local), ("proof.txt", root)):
        if p:
            L.append(f"| `{label}` | `{p.get('value', '')}` | {p.get('time', '')} |")
        else:
            L.append(f"| `{label}` | *not obtained* | — |")
    L.append("")

    for label in ("local.txt", "proof.txt"):
        shots = _evidence_for(m, label)
        if not shots:
            if proof_of(m, label):
                L.append(f"> **EVIDENCE GAP:** `{label}` value was recorded but no "
                         f"screenshot is attached. Per the OSCP exam guide this flag "
                         f"will score **zero**. Attach one before submission.\n")
            continue
        for e in shots:
            L.append(f"**{label} — screenshot** (`{e.get('file')}`, "
                     f"SHA256 `{e.get('sha256', '')[:16]}…`, captured {e.get('time')})\n")
            L.append(f"![{m.get('name')} {label}]({e.get('file')})\n")

    findings = m.get("findings", [])
    if findings:
        L.append("### Findings (imported from toolchain)\n")
        L.append("| Severity | Finding | Detail | Source |")
        L.append("| --- | --- | --- | --- |")
        rank = {"crit": 0, "high": 1, "med": 2, "low": 3, "info": 4}
        for f in sorted(findings, key=lambda x: rank.get(x.get("level"), 9)):
            L.append(f"| {f.get('level', '').upper()} | {_md_escape(f.get('label'))} "
                     f"| {_md_escape(f.get('detail', ''))} | {f.get('tool', '')} |")
        L.append("")

    steps = _steps_by_phase(m)
    if steps:
        L.append("### Reproduction Steps\n")
        L.append("The following steps reproduce the compromise from a clean start.\n")
        n = 0
        seen = set()
        for phase in _PHASE_ORDER + [p for p in steps if p not in _PHASE_ORDER]:
            if phase in seen or phase not in steps:
                continue
            seen.add(phase)
            L.append(f"#### {_PHASE_TITLE.get(phase, phase.title())}\n")
            for s in steps[phase]:
                n += 1
                L.append(f"**Step {n} — {s.get('time', '')}**\n")
                if s.get("note"):
                    L.append(f"{s['note']}\n")
                if s.get("command"):
                    L.append(_fence(s["command"], "bash"))
                if s.get("output"):
                    L.append("Output (excerpt):\n")
                    L.append(_fence(s["output"]))
    else:
        L.append("### Reproduction Steps\n")
        L.append("> **EVIDENCE GAP:** no steps recorded. A report without "
                 "reproducible steps is not markable.\n")

    creds = m.get("creds", [])
    if creds:
        L.append("### Credentials Recovered\n")
        L.append("| Source | Key | Value |")
        L.append("| --- | --- | --- |")
        for c in creds:
            L.append(f"| {_md_escape(c.get('source', ''))} | {_md_escape(c.get('key', ''))} "
                     f"| `{_md_escape(c.get('value', ''))}` |")
        L.append("")

    other = [e for e in m.get("evidence", [])
             if e not in _evidence_for(m, "local.txt") + _evidence_for(m, "proof.txt")]
    if other:
        L.append("### Supporting Evidence\n")
        for e in other:
            L.append(f"**{e.get('tag') or e.get('kind')}** — `{e.get('file')}` "
                     f"(SHA256 `{e.get('sha256', '')[:16]}…`, {e.get('time')})\n")
            if e.get("kind") == "screenshot":
                L.append(f"![{e.get('tag')}]({e.get('file')})\n")

    notes = m.get("notes", [])
    if notes:
        L.append("### Notes\n")
        for nte in notes:
            L.append(f"- ({nte.get('time')}) {nte.get('text')}")
        L.append("")

    L.append("\\pagebreak\n")
    return "\n".join(L)


def render_markdown(eng: Engagement) -> str:
    sb = scoreboard(eng)
    d = eng.data
    L = []
    L.append("---")
    L.append(f'title: "{d.get("engagement", "OSCP Exam")} — Penetration Test Report"')
    L.append(f'author: "{d.get("candidate") or "OSCP Candidate"}'
             f'{" (OSID " + d["osid"] + ")" if d.get("osid") else ""}"')
    L.append(f'date: "{utc_now()}"')
    L.append("geometry: margin=2.5cm")
    L.append("toc: true")
    L.append("---\n")

    L.append(f"# {d.get('engagement', 'OSCP Exam')} — Penetration Test Report\n")
    L.append(f"*Generated by markreport v{VERSION} at {utc_now()} (all timestamps UTC).*\n")

    L.append("## Executive Summary\n")
    L.append(f"This report documents the compromise of {len(sb['rows'])} target "
             f"host(s). All timestamps are absolute UTC (ISO-8601). Every claimed "
             f"flag is accompanied by its screenshot evidence and the exact "
             f"commands required to reproduce it.\n")
    verdict = "**PASS threshold met**" if sb["banked"] >= PASS_MARK else "**below pass threshold**"
    L.append(f"Points claimed: **{sb['banked']} / {sb['total']}** "
             f"(pass mark {PASS_MARK}) — {verdict}.\n")

    L.append("## Scope\n")
    L.append("| Host | IP | Type | Points | Claimed | Status |")
    L.append("| --- | --- | --- | --- | --- | --- |")
    for m, sc in sb["rows"]:
        L.append(f"| {_md_escape(m.get('name'))} | {_md_escape(m.get('ip', ''))} "
                 f"| {m.get('type')} | {sc['points']} | {sc['banked']} "
                 f"| {m.get('status')} |")
    L.append(f"| **TOTAL** | | | **{sb['total']}** | **{sb['banked']}** | |")
    L.append("")

    if sb["gaps"]:
        L.append("## Evidence Gaps (REVIEW BEFORE SUBMISSION)\n")
        L.append("The following items would cost points if submitted as-is:\n")
        for name, g in sb["gaps"]:
            L.append(f"- **{name}**: {g}")
        L.append("")

    L.append("\\pagebreak\n")
    L.append("# Machine Reports\n")
    for m, _ in sb["rows"]:
        L.append(render_machine(m, eng))

    L.append("# Appendix — Evidence Integrity\n")
    L.append("All evidence files are SHA256-hashed at capture time.\n")
    L.append("| Host | File | Tag | SHA256 | Captured (UTC) |")
    L.append("| --- | --- | --- | --- | --- |")
    any_ev = False
    for m, _ in sb["rows"]:
        for e in m.get("evidence", []):
            any_ev = True
            L.append(f"| {m.get('name')} | `{e.get('file')}` | {e.get('tag', '')} "
                     f"| `{e.get('sha256', '')}` | {e.get('time')} |")
    if not any_ev:
        L.append("| — | *no evidence files registered* | | | |")
    L.append("")
    return "\n".join(L)


def write_report(eng: Engagement, out_path: Path = None) -> Path:
    out = Path(out_path) if out_path else eng.root / "report.md"
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = Path(f"{out}.tmp.{os.getpid()}")
    tmp.write_text(render_markdown(eng), encoding="utf-8", newline="\n")
    os.replace(tmp, out)
    return out


# ── PDF ──────────────────────────────────────────────────────────────────────
def pandoc_command(md: Path, pdf: Path, resource_dir: Path) -> list:
    return [
        "pandoc", str(md),
        "-o", str(pdf),
        "--from", "markdown+yaml_metadata_block+pipe_tables",
        "--resource-path", str(resource_dir),
        "--toc",
        "-V", "colorlinks=true",
        "-V", "geometry:margin=2.5cm",
    ]


def to_pdf(md: Path, pdf: Path = None, resource_dir: Path = None) -> tuple:
    """Convert with pandoc if present. Returns (ok, message)."""
    md = Path(md)
    pdf = Path(pdf) if pdf else md.with_suffix(".pdf")
    resource_dir = Path(resource_dir) if resource_dir else md.parent
    argv = pandoc_command(md, pdf, resource_dir)

    if not shutil.which("pandoc"):
        warn("pandoc not found on PATH — PDF not generated.")
        info("Install it (https://pandoc.org/installing.html) plus a LaTeX engine")
        info("  Windows: winget install --id JohnMacFarlane.Pandoc; "
             "winget install MiKTeX.MiKTeX")
        info("  Debian/Kali: sudo apt install -y pandoc texlive-latex-recommended "
             "texlive-fonts-recommended")
        cmd_block("then run exactly", [" ".join(f'"{a}"' if " " in a else a for a in argv)])
        return False, "pandoc missing"

    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=300)
    except Exception as e:                                  # noqa: BLE001
        warn(f"pandoc invocation failed: {e}")
        cmd_block("run manually", [" ".join(argv)])
        return False, str(e)

    if r.returncode != 0 or not pdf.exists():
        warn(f"pandoc exited {r.returncode} — no PDF produced.")
        print(DIM((r.stderr or "").strip()[:1200]))
        info("A LaTeX engine (pdflatex/xelatex) is usually the missing piece.")
        cmd_block("run manually to see full output", [" ".join(argv)])
        return False, (r.stderr or "").strip()[:400]

    ok(f"PDF written: {pdf}")
    return True, str(pdf)
