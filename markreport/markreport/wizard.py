"""Guided mode. Never runs when stdin is not a TTY or --auto is set."""
from __future__ import annotations

import sys

from .board import print_scoreboard
from .capture import backend_status
from .constants import DEFAULT_POINTS, MACHINE_TYPES, PROOF_KINDS
from .display import CYN, DIM, GRN, WHT, YEL, info, ok, section, warn
from .models import Engagement
from .report import to_pdf, write_report


def interactive() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()


def ask(prompt: str, default: str = "") -> str:
    suffix = f" {DIM('[' + default + ']')}" if default else ""
    try:
        val = input(f"  {CYN('?')} {prompt}{suffix}: ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        raise SystemExit(130)
    return val or default


def ask_yes(prompt: str, default: bool = True) -> bool:
    d = "Y/n" if default else "y/N"
    val = ask(f"{prompt} ({d})", "").lower()
    if not val:
        return default
    return val.startswith("y")


def run_wizard(eng: Engagement, args) -> int:
    if not interactive():
        warn("--wizard needs an interactive terminal; stdin/stdout is not a TTY.")
        info("Use the explicit subcommands instead, e.g.:")
        print(f"    {DIM('$')} markreport machine add -m MS01 -i 192.168.1.10 -T standalone")
        print(f"    {DIM('$')} markreport proof -m MS01 -k proof.txt -v <hash>")
        print(f"    {DIM('$')} markreport render -o report.md --pdf")
        return 2

    section("MARKREPORT WIZARD")
    print(f"  store: {DIM(str(eng.store.path))}\n")

    name = ask("engagement name", eng.data.get("engagement", "OSCP Exam"))
    cand = ask("candidate name", eng.data.get("candidate", ""))
    osid = ask("OSID", eng.data.get("osid", ""))
    eng.set_meta(engagement=name, candidate=cand, osid=osid)

    while ask_yes("register a machine?", not eng.machines):
        mname = ask("machine name (e.g. MS01)")
        if not mname:
            break
        ip = ask("IP address")
        mtype = ask(f"type {MACHINE_TYPES}", "standalone").lower()
        if mtype not in MACHINE_TYPES:
            mtype = "standalone"
        pts = ask("points", str(DEFAULT_POINTS[mtype]))
        os_name = ask("operating system (optional)", "")
        try:
            key, created = eng.add_machine(mname, ip, mtype, int(pts or 0), os_name)
        except ValueError as e:
            warn(str(e))
            continue
        ok(f"{'registered' if created else 'updated'} {key}")

        for kind in PROOF_KINDS:
            if ask_yes(f"do you have {kind} for {key}?", False):
                val = ask(f"{kind} value")
                if val:
                    eng.add_proof(key, kind, val)
                    ok(f"{kind} recorded for {key}")
                if ask_yes(f"import an existing {kind} screenshot?", False):
                    path = ask("path to png")
                    if path:
                        from pathlib import Path
                        from .cli import ingest_screenshot
                        ingest_screenshot(eng, key, kind.replace(".txt", ""), Path(path))

        while ask_yes(f"add a reproduction step for {key}?", True):
            phase = ask("phase (enumeration/exploitation/privesc/post)", "exploitation")
            cmdtxt = ask("command run")
            if not cmdtxt:
                break
            note = ask("note (what this achieved)", "")
            out = ask("output excerpt (optional)", "")
            eng.add_step(key, cmdtxt, out, note, phase)
            ok("step recorded")

    print_scoreboard(eng)

    section("SCREENSHOT BACKENDS")
    for nm, avail, why in backend_status():
        flag = GRN("OK  ") if avail else YEL("MISS")
        print(f"  {flag} {WHT(nm):<28} {DIM(why)}")

    if ask_yes("render the report now?", True):
        out = write_report(eng)
        ok(f"markdown written: {out}")
        if ask_yes("convert to PDF via pandoc?", True):
            to_pdf(out, resource_dir=eng.root)
    return 0
