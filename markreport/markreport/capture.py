"""Screenshot capture with graceful, explicit degradation.

Backends are tried in order: mss -> PIL.ImageGrab -> a platform system tool.
If nothing works we tell the user exactly what to install or which command to
run, and return a reason — we never raise out of the CLI, and we never pretend
a capture succeeded.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

from .store import safe_name, utc_stamp


def evidence_filename(machine: str, tag: str, ext: str = ".png") -> str:
    """<MACHINE>_<tag>_<UTC timestamp>.png"""
    return f"{safe_name(machine, 'MACHINE').upper()}_{safe_name(tag, 'shot')}_{utc_stamp()}{ext}"


# ── backend probes ───────────────────────────────────────────────────────────
def _try_mss(dest: Path) -> tuple:
    try:
        import mss  # noqa: PLC0415
    except Exception as e:                                  # noqa: BLE001
        return False, f"mss not importable ({e})"
    try:
        with mss.mss() as sct:
            sct.shot(mon=-1, output=str(dest))   # -1 = all monitors stitched
        return dest.exists(), "mss"
    except Exception as e:                                  # noqa: BLE001
        return False, f"mss failed ({e})"


def _try_pil(dest: Path) -> tuple:
    try:
        from PIL import ImageGrab  # noqa: PLC0415
    except Exception as e:                                  # noqa: BLE001
        return False, f"PIL not importable ({e})"
    try:
        try:
            img = ImageGrab.grab(all_screens=True)   # Windows-only kwarg
        except TypeError:
            img = ImageGrab.grab()
        img.save(str(dest))
        return dest.exists(), "PIL.ImageGrab"
    except Exception as e:                                  # noqa: BLE001
        return False, f"PIL failed ({e})"


def _system_candidates(dest: Path) -> list:
    d = str(dest)
    if sys.platform.startswith("win"):
        ps = (
            "Add-Type -AssemblyName System.Windows.Forms,System.Drawing; "
            "$b=[System.Windows.Forms.SystemInformation]::VirtualScreen; "
            "$bmp=New-Object System.Drawing.Bitmap $b.Width,$b.Height; "
            "$g=[System.Drawing.Graphics]::FromImage($bmp); "
            "$g.CopyFromScreen($b.Left,$b.Top,0,0,$bmp.Size); "
            f"$bmp.Save('{d}')"
        )
        return [("powershell", ["powershell", "-NoProfile", "-Command", ps])]
    if sys.platform == "darwin":
        return [("screencapture", ["screencapture", "-x", d])]
    return [
        ("gnome-screenshot", ["gnome-screenshot", "-f", d]),
        ("scrot", ["scrot", "-o", d]),
        ("spectacle", ["spectacle", "-b", "-n", "-o", d]),
        ("import", ["import", "-window", "root", d]),
        ("grim", ["grim", d]),
        ("xwd", None),  # handled below via shell pipeline
    ]


def _try_system(dest: Path) -> tuple:
    tried = []
    for name, argv in _system_candidates(dest):
        if not shutil.which(name):
            tried.append(name)
            continue
        if argv is None:
            continue
        try:
            r = subprocess.run(argv, capture_output=True, timeout=30)
            if dest.exists() and dest.stat().st_size > 0:
                return True, name
            tried.append(f"{name}(rc={r.returncode})")
        except Exception as e:                              # noqa: BLE001
            tried.append(f"{name}({e})")
    return False, "no system screenshot tool succeeded; tried: " + ", ".join(tried or ["none"])


def capture(dest: Path) -> tuple:
    """Capture the full screen to ``dest``.

    Returns ``(ok, backend_or_reason, advice)`` — advice is a list of concrete
    remediation lines to print when ok is False.
    """
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    reasons = []
    for fn in (_try_mss, _try_pil, _try_system):
        ok, why = fn(dest)
        if ok:
            return True, why, []
        reasons.append(why)

    advice = [
        "no screenshot backend available. Any ONE of these fixes it:",
        "  pip install mss            # preferred, multi-monitor, pure-python",
        "  pip install pillow         # PIL.ImageGrab fallback",
    ]
    if sys.platform.startswith("linux"):
        advice.append("  sudo apt install -y gnome-screenshot   # or scrot / grim / imagemagick")
    advice.append("Or take the screenshot on the target VM and ingest it with:")
    advice.append(f"  markreport shot -m MACHINE -t proof --import /path/to/shot.png")
    return False, "; ".join(reasons), advice


def backend_status() -> list:
    """Human-readable availability of each backend, for `markreport doctor`."""
    rows = []
    try:
        import mss  # noqa: F401,PLC0415
        rows.append(("mss", True, "available"))
    except Exception as e:                                  # noqa: BLE001
        rows.append(("mss", False, f"missing — pip install mss ({e.__class__.__name__})"))
    try:
        from PIL import ImageGrab  # noqa: F401,PLC0415
        rows.append(("PIL.ImageGrab", True, "available"))
    except Exception:                                       # noqa: BLE001
        rows.append(("PIL.ImageGrab", False, "missing — pip install pillow"))
    found = [n for n, _ in _system_candidates(Path("x.png")) if shutil.which(n)]
    rows.append(("system tool", bool(found),
                 ", ".join(found) if found else "none on PATH"))
    return rows
