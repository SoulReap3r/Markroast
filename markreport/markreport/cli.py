#!/usr/bin/env python3
"""markreport CLI — evidence capture and OSCP report generation."""
from __future__ import annotations

import argparse
import os
import shutil
import sys
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:                                           # noqa: BLE001
    pass

from .board import print_scoreboard
from .capture import backend_status, capture, evidence_filename
from .constants import (
    BANNER, DEFAULT_POINTS, ENGAGEMENT_DIR, LOOT_DIR, MACHINE_TYPES,
    PROOF_KINDS, STATUSES, VERSION,
)
from .display import (
    CYN, DIM, GRN, WHT, YEL, cmd_block, colors_enabled, err, info, mask,
    ok, section, set_color, set_show_creds, warn,
)
from .lootimport import import_loot, print_import_summary
from .models import Engagement
from .report import render_markdown, to_pdf, write_report
from .store import safe_name


# ── shared helpers ───────────────────────────────────────────────────────────
def ingest_screenshot(eng: Engagement, machine: str, tag: str, src: Path) -> int:
    """Copy an externally-taken screenshot into the evidence store."""
    src = Path(src).expanduser()
    if not src.is_file():
        err(f"no such file: {src}")
        return 1
    key = eng.resolve(machine)
    if not key:
        err(f"unknown machine '{machine}' — register it first: "
            f"markreport machine add -m {machine} -i <ip>")
        return 1
    dest = eng.evidence_dir / evidence_filename(key, tag, src.suffix or ".png")
    shutil.copy2(src, dest)
    _, entry, added = eng.add_evidence(key, dest, "screenshot", tag, source="import")
    ok(f"imported {src.name} -> {dest.name}")
    print(f"      {DIM('sha256')} {entry['sha256']}")
    if not added:
        warn("identical evidence already registered (deduped on machine+sha256+tag)")
    return 0


def _resolve_or_die(eng: Engagement, name: str) -> str:
    key = eng.resolve(name)
    if not key:
        err(f"unknown machine '{name}'. Registered: "
            f"{', '.join(sorted(eng.machines)) or '(none)'}")
        raise SystemExit(1)
    return key


def _read_maybe_file(value: str, from_file: str) -> str:
    if from_file:
        p = Path(from_file).expanduser()
        if not p.is_file():
            err(f"no such file: {p}")
            raise SystemExit(1)
        return p.read_text(encoding="utf-8", errors="replace")
    return value or ""


# ── subcommand handlers ──────────────────────────────────────────────────────
def cmd_machine(eng: Engagement, args) -> int:
    action = args.action or "list"

    if action == "list":
        section("MACHINES")
        if not eng.machines:
            info("none registered")
            return 0
        for m in eng.ordered():
            print(f"  {WHT(m['name']):<18} {m.get('ip', ''):<17} "
                  f"{m.get('type', ''):<12} {m.get('points')}pts  "
                  f"{CYN(m.get('status', ''))}  {DIM(m.get('os', ''))}")
        return 0

    if action == "add":
        if not args.machine:
            err("machine add requires -m/--machine")
            return 2
        pts = args.points if args.points is not None else DEFAULT_POINTS[args.type]
        key, created = eng.add_machine(args.machine, args.ip or "", args.type,
                                       pts, args.os or "")
        ok(f"{'registered' if created else 'updated'} {key}  "
           f"{args.ip or ''}  {args.type}  {pts}pts")
        if safe_name(args.machine, "M").upper() != str(args.machine).upper():
            info(f"name sanitised to '{key}' for safe filenames")
        return 0

    if action == "status":
        if not (args.machine and args.set):
            err("machine status requires -m/--machine and --set")
            return 2
        key = _resolve_or_die(eng, args.machine)
        eng.set_status(key, args.set)
        ok(f"{key} status -> {eng.get(key)['status']}")
        return 0

    err(f"unknown action '{action}'")
    return 2


def cmd_proof(eng: Engagement, args) -> int:
    key = _resolve_or_die(eng, args.machine)
    value = (args.value or "").strip()
    if args.from_file:
        value = _read_maybe_file("", args.from_file).strip().splitlines()[0].strip() \
            if _read_maybe_file("", args.from_file).strip() else ""
    if not value:
        err("no flag value given (use -v/--value or --from-file)")
        return 2
    if len(value) != 32 or not all(c in "0123456789abcdefABCDEF" for c in value):
        warn(f"'{value}' is not a 32-char hex string — OSCP flags normally are. "
             f"Recorded anyway; double-check you copied the whole hash.")
    _, replaced = eng.add_proof(key, args.kind, value)
    ok(f"{args.kind} recorded for {key}: {value}")
    if replaced:
        warn(f"this replaced a different previously-recorded {args.kind} value")
    m = eng.get(key)
    from .models import has_screenshot
    if not has_screenshot(m, args.kind):
        warn(f"{key} has NO {args.kind} screenshot yet — this flag scores ZERO "
             f"without one.")
        cmd_block("capture it now", [
            f"markreport shot -m {key} -t {args.kind.replace('.txt', '')}",
            f"markreport shot -m {key} -t {args.kind.replace('.txt', '')} --import <PATH>",
        ])
        print()
        info("remember: the screenshot must show the flag AND `ip a` / `ipconfig` "
             "in the same frame.")
    return 0


def cmd_shot(eng: Engagement, args) -> int:
    key = _resolve_or_die(eng, args.machine)
    if args.import_path:
        return ingest_screenshot(eng, key, args.tag, Path(args.import_path))

    dest = eng.evidence_dir / evidence_filename(key, args.tag)
    if args.delay:
        import time
        info(f"capturing in {args.delay}s — bring the proof window to the front")
        time.sleep(args.delay)
    good, backend, advice = capture(dest)
    if not good:
        err("screenshot capture failed")
        print(f"      {DIM(backend)}")
        for line in advice:
            print(f"      {YEL(line)}")
        return 1
    _, entry, added = eng.add_evidence(key, dest, "screenshot", args.tag,
                                       source=f"capture:{backend}")
    ok(f"captured via {backend}: {dest.name}")
    print(f"      {DIM('sha256')} {entry['sha256']}")
    if not added:
        warn("identical evidence already registered")
    return 0


def cmd_step(eng: Engagement, args) -> int:
    key = _resolve_or_die(eng, args.machine)
    output = _read_maybe_file(args.output, args.output_file)
    if args.max_output and len(output) > args.max_output:
        output = output[: args.max_output] + f"\n... [truncated at {args.max_output} bytes]"
    _, entry, added = eng.add_step(key, args.command, output, args.note or "", args.phase)
    if added:
        ok(f"step {entry['n']} ({entry['phase']}) recorded for {key}")
    else:
        info("identical step already recorded (deduped on machine+phase+command+note)")
    print(f"      {DIM('$')} {entry['command']}")
    return 0


def cmd_note(eng: Engagement, args) -> int:
    key = _resolve_or_die(eng, args.machine)
    if eng.add_note(key, args.text):
        ok(f"note added to {key}")
    else:
        info("note already present")
    return 0


def cmd_import(eng: Engagement, args) -> int:
    section("LOOT IMPORT")
    src = Path(args.loot_dir) if args.loot_dir else LOOT_DIR
    info(f"scanning {src}")
    if not src.is_dir():
        warn(f"{src} does not exist — nothing to import "
             f"(markpeas/LFIRecon/marksploit write there)")
        return 0
    stats = import_loot(eng, args.machine, src, args.create_missing)
    print_import_summary(stats)
    if stats["creds"]:
        info("credential values are masked in console output; use --show-creds to reveal")
    return 0


def cmd_status(eng: Engagement, args) -> int:
    gaps = print_scoreboard(eng, show_gaps=not args.no_gaps)
    if args.creds:
        section("CREDENTIALS")
        any_c = False
        for m in eng.ordered():
            for c in m.get("creds", []):
                any_c = True
                print(f"  {WHT(m['name']):<14} {c.get('key', ''):<12} "
                      f"{mask(c.get('value', ''), c.get('key', 'password')):<28} "
                      f"{DIM(c.get('source', ''))}")
        if not any_c:
            info("none recorded")
        elif not args.show_creds:
            info("values masked — re-run with --show-creds to reveal")
    return 1 if (gaps and args.strict) else 0


def cmd_render(eng: Engagement, args) -> int:
    if args.stdout:
        sys.stdout.write(render_markdown(eng))
        return 0
    out = Path(args.output).expanduser() if args.output else eng.root / "report.md"
    out = write_report(eng, out)
    ok(f"markdown report written: {out}")
    info(f"{len(eng.machines)} machine section(s), evidence paths are relative to "
         f"{eng.root}")
    gaps = print_scoreboard(eng)
    if args.pdf:
        section("PDF CONVERSION")
        to_pdf(out, args.pdf_output, eng.root)
    else:
        info("add --pdf to convert (or see `markreport doctor` for the pandoc command)")
    return 1 if (gaps and args.strict) else 0


def cmd_doctor(eng: Engagement, args) -> int:
    from .report import pandoc_command
    section("ENVIRONMENT CHECK")
    print(f"  {WHT('python'):<28} {sys.version.split()[0]}")
    print(f"  {WHT('engagement store'):<28} {eng.store.path}")
    print(f"  {WHT('evidence dir'):<28} {eng.evidence_dir}")
    print(f"  {WHT('loot dir'):<28} {LOOT_DIR} "
          f"{'' if LOOT_DIR.is_dir() else DIM('(absent)')}")
    print(f"  {WHT('colour'):<28} {'on' if colors_enabled() else 'off (not a tty/--no-color)'}")
    print()
    section("SCREENSHOT BACKENDS")
    for nm, avail, why in backend_status():
        print(f"  {(GRN('OK  ') if avail else YEL('MISS'))} {nm:<24} {DIM(why)}")
    print()
    section("PDF TOOLCHAIN")
    p = shutil.which("pandoc")
    print(f"  {(GRN('OK  ') if p else YEL('MISS'))} pandoc{' ' * 18} {DIM(p or 'not on PATH')}")
    md = eng.root / "report.md"
    cmd_block("pandoc command markreport would run",
              [" ".join(pandoc_command(md, md.with_suffix('.pdf'), eng.root))])
    print()
    return 0


# ── argument parsing ─────────────────────────────────────────────────────────
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="markreport",
        description="OSCP evidence capture and report generation. "
                    "Register machines, record flags and screenshots, log "
                    "reproducible steps, and render a submission-ready report.",
        epilog="Run `markreport --wizard` for guided mode, or `markreport doctor` "
               "to check your screenshot/PDF toolchain.",
    )
    p.add_argument("--version", action="version", version=f"markreport {VERSION}")
    p.add_argument("--wizard", action="store_true", help="Guided interactive mode.")
    p.add_argument("--root", metavar="DIR",
                   help=f"Engagement directory. Default: {ENGAGEMENT_DIR}")
    p.add_argument("--auto", action="store_true",
                   help="Never prompt, even on a TTY (safe for scripts/cron).")
    p.add_argument("--show-creds", action="store_true",
                   help="Reveal credential values in console output (default: masked).")
    p.add_argument("--no-color", action="store_true", help="Disable ANSI colour.")
    p.add_argument("--no-banner", action="store_true", help="Suppress the banner.")

    sub = p.add_subparsers(dest="cmd", metavar="COMMAND")

    # machine
    sp = sub.add_parser("machine", help="Register and manage exam machines.",
                        description="Register exam machines and move them through "
                                    "the lifecycle.")
    sp.add_argument("action", nargs="?", choices=("add", "list", "status"),
                    default="list", help="add | list | status (default: list)")
    sp.add_argument("-m", "--machine", help="Machine name, e.g. MS01.")
    sp.add_argument("-i", "--ip", help="IP address.")
    sp.add_argument("-T", "--type", choices=MACHINE_TYPES, default="standalone",
                    help="standalone or ad. Default: standalone.")
    sp.add_argument("-p", "--points", type=int,
                    help="Points available. Default: 20 standalone / 40 ad.")
    sp.add_argument("--os", help="Operating system, e.g. 'Windows Server 2019'.")
    sp.add_argument("--set", choices=STATUSES,
                    help="With `status`: set the lifecycle stage.")
    sp.set_defaults(func=cmd_machine)

    # proof
    sp = sub.add_parser("proof", help="Record a local.txt / proof.txt value.",
                        description="Record a flag hash against a machine. Warns "
                                    "loudly if no screenshot backs it.")
    sp.add_argument("-m", "--machine", required=True)
    sp.add_argument("-k", "--kind", choices=PROOF_KINDS, default="proof.txt",
                    help="Which flag. Default: proof.txt.")
    sp.add_argument("-v", "--value", help="The 32-char flag hash.")
    sp.add_argument("--from-file", metavar="PATH",
                    help="Read the flag value from a file (e.g. a saved cat output).")
    sp.set_defaults(func=cmd_proof)

    # shot
    sp = sub.add_parser("shot", help="Capture or import a screenshot.",
                        description="Capture the screen (mss / PIL / system tool) or "
                                    "ingest one taken elsewhere. Files are named "
                                    "<MACHINE>_<tag>_<UTC>.png and SHA256'd.")
    sp.add_argument("-m", "--machine", required=True)
    sp.add_argument("-t", "--tag", default="shot",
                    help="Tag, e.g. proof / local / foothold. Tags containing "
                         "'proof' or 'local' satisfy the flag-evidence check.")
    sp.add_argument("--import", dest="import_path", metavar="PATH",
                    help="Ingest an existing image instead of capturing "
                         "(use this when the shell is on a VM).")
    sp.add_argument("--delay", type=int, default=0,
                    help="Seconds to wait before capturing. Default: 0.")
    sp.set_defaults(func=cmd_shot)

    # step
    sp = sub.add_parser("step", help="Append a reproducible exploitation step.",
                        description="Record command + output excerpt + note so a "
                                    "third party can reproduce the compromise.")
    sp.add_argument("-m", "--machine", required=True)
    sp.add_argument("-c", "--command", required=True, help="The command that was run.")
    sp.add_argument("-o", "--output", default="", help="Output excerpt.")
    sp.add_argument("--output-file", metavar="PATH",
                    help="Read the output excerpt from a file (e.g. tee'd log).")
    sp.add_argument("-n", "--note", help="What this step achieved.")
    sp.add_argument("--phase", default="exploitation",
                    choices=("enumeration", "exploitation", "privesc", "post", "other"),
                    help="Report section. Default: exploitation.")
    sp.add_argument("--max-output", type=int, default=4000,
                    help="Truncate output excerpt to N bytes. Default: 4000.")
    sp.set_defaults(func=cmd_step)

    # note
    sp = sub.add_parser("note", help="Attach a free-text note to a machine.")
    sp.add_argument("-m", "--machine", required=True)
    sp.add_argument("text", help="Note text.")
    sp.set_defaults(func=cmd_note)

    # import
    sp = sub.add_parser("import", help="Import findings from ~/loot/<target>.json.",
                        description="Pull markpeas / LFIRecon / marksploit findings "
                                    "into the report automatically.")
    sp.add_argument("-m", "--machine", help="Only import for this machine.")
    sp.add_argument("--loot-dir", metavar="DIR", help=f"Default: {LOOT_DIR}")
    sp.add_argument("--create-missing", action="store_true",
                    help="Auto-register machines found in loot but not yet known.")
    sp.set_defaults(func=cmd_import)

    # status
    sp = sub.add_parser("status", help="Show the exam scoreboard and evidence gaps.",
                        description="Points banked vs remaining, plus a loud warning "
                                    "for any owned machine missing its proof screenshot.")
    sp.add_argument("--no-gaps", action="store_true", help="Hide the gap analysis.")
    sp.add_argument("--creds", action="store_true", help="Also list credentials (masked).")
    sp.add_argument("--strict", action="store_true",
                    help="Exit 1 if any evidence gap exists (useful in a pre-submit check).")
    sp.set_defaults(func=cmd_status)

    # render
    sp = sub.add_parser("render", help="Render the Markdown report (and optionally PDF).",
                        description="Emit an OSCP-template Markdown report with "
                                    "per-machine sections and embedded evidence.")
    sp.add_argument("-o", "--output", metavar="FILE",
                    help="Markdown output path. Default: <root>/report.md")
    sp.add_argument("--stdout", action="store_true", help="Write markdown to stdout.")
    sp.add_argument("--pdf", action="store_true", help="Also convert via pandoc.")
    sp.add_argument("--pdf-output", metavar="FILE", help="PDF output path.")
    sp.add_argument("--strict", action="store_true",
                    help="Exit 1 if any evidence gap exists.")
    sp.set_defaults(func=cmd_render)

    # doctor
    sp = sub.add_parser("doctor", help="Check screenshot backends and PDF toolchain.")
    sp.set_defaults(func=cmd_doctor)

    return p


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    set_color((not args.no_color) and sys.stdout.isatty()
              and not os.environ.get("NO_COLOR"))
    set_show_creds(args.show_creds)

    quiet = args.no_banner or getattr(args, "stdout", False) or not sys.stdout.isatty()
    if not quiet:
        print(BANNER.format(v=VERSION))

    try:
        eng = Engagement(Path(args.root).expanduser() if args.root else None)
    except OSError as e:
        err(f"cannot open engagement store: {e}")
        return 1

    if eng.store.corrupt_backup:
        warn(f"previous store was corrupt; a backup is at {eng.store.corrupt_backup}")

    if args.wizard:
        from .wizard import run_wizard
        if args.auto:
            warn("--wizard ignored because --auto was given")
        else:
            return run_wizard(eng, args)

    if not args.cmd:
        # Default view: the scoreboard. Never prompts.
        print_scoreboard(eng)
        print(f"  {DIM('run')} markreport --help  {DIM('for commands, or')} "
              f"markreport --wizard {DIM('for guided mode')}\n")
        return 0

    try:
        return args.func(eng, args)
    except KeyboardInterrupt:
        print()
        warn("interrupted — the store was not left in a partial state "
             "(writes are atomic)")
        return 130
    except (KeyError, ValueError, OSError) as e:
        err(str(e))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
