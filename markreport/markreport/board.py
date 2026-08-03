"""The scoreboard — 'am I leaving points on the table?'"""
from __future__ import annotations

from .constants import PASS_MARK, STATUSES, STATUS_RANK
from .display import (
    CYN, DIM, GRN, MAG, RED, WHT, YEL,
    alarm, colors_enabled, info, pad, section, trunc, vis,
)
from .models import Engagement, has_screenshot, machine_score, proof_of, scoreboard

_STATUS_COLOR = {
    "registered": DIM,
    "enumerated": CYN,
    "foothold": YEL,
    "local.txt": YEL,
    "privesc": MAG,
    "proof.txt": GRN,
}


def progress_bar(machine: dict, width_each: int = 3) -> str:
    """Six-segment lifecycle bar, one segment per status."""
    rank = STATUS_RANK.get(machine.get("status", "registered"), 0)
    cells = []
    for i, _ in enumerate(STATUSES):
        cells.append(GRN("█" * width_each) if i <= rank else DIM("░" * width_each))
    return "".join(cells)


def print_scoreboard(eng: Engagement, show_gaps: bool = True) -> int:
    """Render the board. Returns the number of point-losing gaps found."""
    sb = scoreboard(eng)
    section("EXAM SCOREBOARD")

    if not sb["rows"]:
        info("no machines registered yet — start with:")
        print(f"    {DIM('$')} markreport machine add -m MS01 -i 192.168.1.10 "
              f"-T standalone")
        return 0

    hdr = (f"  {pad(WHT('MACHINE'), 16)}{pad(WHT('IP'), 17)}{pad(WHT('TYPE'), 12)}"
           f"{pad(WHT('PROGRESS'), 20)}{pad(WHT('LOCAL'), 8)}{pad(WHT('PROOF'), 8)}"
           f"{pad(WHT('SHOTS'), 7)}{pad(WHT('PTS'), 8)}")
    print()
    print(hdr)
    print(DIM("  " + "─" * (vis(hdr) - 2)))

    for m, sc in sb["rows"]:
        colf = _STATUS_COLOR.get(m.get("status", "registered"), DIM)
        local = proof_of(m, "local.txt")
        root = proof_of(m, "proof.txt")

        def cell(p, kind):
            if not p:
                return DIM("—")
            return GRN("YES") if has_screenshot(m, kind) else RED("NO-SS")

        shots = sum(1 for e in m.get("evidence", []) if e.get("kind") == "screenshot")
        pts = (GRN(f"{sc['banked']}/{sc['points']}") if sc["banked"] == sc["points"]
               else (YEL(f"{sc['banked']}/{sc['points']}") if sc["banked"]
                     else DIM(f"0/{sc['points']}")))
        print(f"  {pad(colf(trunc(m.get('name', ''), 15)), 16)}"
              f"{pad(m.get('ip', ''), 17)}"
              f"{pad(m.get('type', ''), 12)}"
              f"{pad(progress_bar(m), 20)}"
              f"{pad(cell(local, 'local.txt'), 8)}"
              f"{pad(cell(root, 'proof.txt'), 8)}"
              f"{pad(str(shots), 7)}"
              f"{pad(pts, 8)}")

    print(DIM("  " + "─" * (vis(hdr) - 2)))
    banked, total = sb["banked"], sb["total"]
    remaining = sb["remaining"]
    need = max(0, PASS_MARK - banked)

    bar_w = 50
    filled = int(bar_w * banked / max(1, total))
    mark = int(bar_w * PASS_MARK / max(1, total))
    bar = ""
    for i in range(bar_w):
        if i == mark:
            bar += YEL("|")
        elif i < filled:
            bar += GRN("█")
        else:
            bar += DIM("░")
    print(f"\n  {WHT('POINTS BANKED')}   {GRN(str(banked))} / {total}"
          f"    {WHT('REMAINING')} {YEL(str(remaining))}"
          f"    {WHT('PASS MARK')} {PASS_MARK}")
    print(f"  [{bar}]  {DIM('| = pass mark')}")
    if need:
        print(f"  {YEL('NEED')} {need} more point(s) to pass.")
    else:
        print(f"  {GRN('PASS THRESHOLD MET')} — now make sure the report survives review.")

    if show_gaps and sb["gaps"]:
        lines = ["POINTS ON THE TABLE — these will be marked ZERO as-is:"]
        for name, g in sb["gaps"]:
            lines.append(f"  {name}: {g}")
        lines.append("")
        lines.append("Fix screenshots with:  markreport shot -m <MACHINE> -t proof")
        lines.append("or ingest an existing: markreport shot -m <MACHINE> -t proof --import <PATH>")
        alarm("\n".join(lines))
    elif show_gaps:
        print(f"\n  {GRN('[+]')} no evidence gaps detected — every recorded flag has a "
              f"screenshot and steps.\n")

    return len(sb["gaps"])
