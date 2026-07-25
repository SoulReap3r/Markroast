"""Toolkit inventory — is the standard payload set actually on disk?

Matching is fragment-based and case-insensitive so 'winPEASx64.exe',
'winpeasx64.exe' and 'winPEASx64_2024.exe' all count as present.
"""
from __future__ import annotations

import os

from . import display as d
from .constants import PAYLOADS
from .models import InventoryItem, InventoryReport

OS_LABEL = {"win": "windows", "nix": "linux", "any": "any"}


def scan(root: str) -> InventoryReport:
    report = InventoryReport(root=os.path.abspath(root))

    files: list[tuple[str, str, int]] = []   # (lowername, fullpath, size)
    if os.path.isdir(root):
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [x for x in dirnames if not x.startswith(".")]
            for fn in filenames:
                full = os.path.join(dirpath, fn)
                try:
                    size = os.path.getsize(full)
                except OSError:
                    size = 0
                files.append((fn.lower(), full, size))

    for name, fragments, os_tag, why, url in PAYLOADS:
        item = InventoryItem(name=name, os=OS_LABEL.get(os_tag, os_tag), why=why, url=url)
        for lowname, full, size in files:
            if any(frag in lowname for frag in fragments):
                item.present = True
                item.found_as = os.path.relpath(full, report.root)
                item.size = size
                break
        report.items.append(item)

    return report


def _human(n: int) -> str:
    for unit in ("B", "K", "M", "G"):
        if n < 1024 or unit == "G":
            return f"{n:.0f}{unit}" if unit == "B" else f"{n:.1f}{unit}"
        n /= 1024.0
    return f"{n:.0f}"


def print_report(report: InventoryReport, exam: bool = False,
                 os_filter: str = "all") -> None:
    items = report.items
    if os_filter == "windows":
        items = [i for i in items if i.os in ("windows", "any")]
    elif os_filter == "linux":
        items = [i for i in items if i.os in ("linux", "any")]

    d.section("TOOLKIT INVENTORY")
    d.kv("root", report.root)
    if not os.path.isdir(report.root):
        d.bad("toolkit dir does not exist — create it and drop the payloads in:")
        d.cmd_block("setup", [
            f"mkdir -p {report.root}",
            f"export MARKSERVE_ROOT={report.root}",
        ])

    present = [i for i in items if i.present]
    missing = [i for i in items if not i.present]
    d.kv("status", f"{d.GRN(str(len(present)) + ' present')}  "
                   f"{d.YEL(str(len(missing)) + ' missing')}  "
                   f"of {len(items)}")
    print()

    if present:
        rows = [[d.GRN("[+]"), d.WHT(i.name), i.os, _human(i.size), d.DIM(i.found_as)]
                for i in present]
        d.table(rows, ["", "payload", "os", "size", "found as"])
        print()

    if missing:
        print(f"  {d.YEL('MISSING — fetch before the exam:')}")
        for i in missing:
            print(f"  {d.YEL('[-]')} {d.WHT(i.name):<24} {d.DIM(i.os):<10} {d.DIM(i.why)}")
            if not exam:
                print(f"       {d.CYN(i.url)}")
        print()
        if not exam:
            d.cmd_block("bulk fetch (run on the attacker box)", [
                f"mkdir -p {report.root} && cd {report.root}",
                "wget https://github.com/peass-ng/PEASS-ng/releases/latest/download/linpeas.sh",
                "wget https://github.com/peass-ng/PEASS-ng/releases/latest/download/winPEASx64.exe",
                "wget https://github.com/DominicBreuker/pspy/releases/latest/download/pspy64",
                "# chisel ships as .gz — gunzip and rename per arch:",
                "#   chisel_1.x_linux_amd64.gz  → chisel_linux_amd64",
                "#   chisel_1.x_windows_amd64.gz → chisel_windows_amd64.exe",
                "chmod +x linpeas.sh pspy64 chisel_* 2>/dev/null",
            ])

    if not missing:
        d.ok("full payload set present — you are ready to serve")
