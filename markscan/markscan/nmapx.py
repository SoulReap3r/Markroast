"""nmap orchestration + XML parsing (stdlib xml.etree only).

Discipline enforced here:
  * subprocess with shell=False, arg lists, encoding utf-8/errors replace and an
    explicit timeout on EVERY call
  * a timeout is reported as TIMED OUT and never as "no results" — a stage that
    ran out of time still returns whatever XML nmap managed to write
  * nothing is ever executed against a host the user did not name
"""
from __future__ import annotations

import os
import shutil
import subprocess
import time
import xml.etree.ElementTree as ET

from .constants import (DEFAULT_TIMEOUT_DISCOVERY, DEFAULT_TIMEOUT_FULL,
                        DEFAULT_TIMEOUT_SCRIPT, DEFAULT_TIMEOUT_TOP,
                        EXAM_STAGE_TWEAKS, NMAP_STAGES)
from .models import Host, Port, ScanResult, StageResult

STAGE_TIMEOUTS = {
    "discovery": DEFAULT_TIMEOUT_DISCOVERY,
    "top": DEFAULT_TIMEOUT_TOP,
    "full": DEFAULT_TIMEOUT_FULL,
    "script": DEFAULT_TIMEOUT_SCRIPT,
}


def nmap_path() -> str:
    return shutil.which("nmap") or ""


def nmap_version() -> str:
    path = nmap_path()
    if not path:
        return ""
    try:
        r = subprocess.run([path, "--version"], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=10,
                           shell=False)
    except subprocess.TimeoutExpired:
        return "present (version check timed out)"
    except Exception:
        return "present"
    first = (r.stdout or "").splitlines()
    return first[0].strip() if first else "present"


def build_args(stage: str, targets: list[str], xml_out: str,
               ports: list[int] | None = None, exam: bool = False,
               extra: list[str] | None = None) -> list[str]:
    args = [nmap_path() or "nmap"]
    args += list(NMAP_STAGES.get(stage, []))
    if exam and stage in EXAM_STAGE_TWEAKS:
        # drop the aggressive rate flag, then apply the quiet one
        quiet = EXAM_STAGE_TWEAKS[stage]
        for i, tok in enumerate(list(args)):
            if tok == "--min-rate" and i + 1 < len(args):
                args[i + 1] = quiet[1]
                break
        args += ["-T2"]
    if stage == "script" and ports:
        args += ["-p", ",".join(str(p) for p in sorted(set(ports)))]
    if extra:
        args += list(extra)
    args += ["-oX", xml_out]
    args += list(targets)
    return args


def run_stage(stage: str, targets: list[str], outdir: str, ports=None,
              exam: bool = False, timeout: float | None = None,
              extra=None, echo=None) -> StageResult:
    """Run one nmap stage. Always returns a StageResult; never raises."""
    os.makedirs(outdir, exist_ok=True)
    safe = "-".join(t.replace("/", "_") for t in targets)[:40] or "scan"
    xml_out = os.path.join(outdir, f"{stage}-{safe}.xml")
    args = build_args(stage, targets, xml_out, ports=ports, exam=exam, extra=extra)
    res = StageResult(name=stage, xml_path=xml_out)

    if not nmap_path():
        res.stderr = "nmap not found on PATH"
        return res

    if echo:
        echo(" ".join(args))

    started = time.time()
    try:
        proc = subprocess.run(args, capture_output=True, text=True,
                              encoding="utf-8", errors="replace",
                              timeout=timeout or STAGE_TIMEOUTS.get(stage, 600),
                              shell=False)
        res.returncode = proc.returncode
        res.stdout = proc.stdout or ""
        res.stderr = proc.stderr or ""
        res.ok = proc.returncode == 0
    except subprocess.TimeoutExpired as exc:
        res.timed_out = True
        res.stdout = _decode(getattr(exc, "stdout", None))
        res.stderr = _decode(getattr(exc, "stderr", None))
    except FileNotFoundError:
        res.stderr = "nmap not found on PATH"
    except Exception as exc:                     # noqa: BLE001 - report, never crash
        res.stderr = f"{type(exc).__name__}: {exc}"
    res.duration = time.time() - started
    return res


def _decode(blob) -> str:
    if blob is None:
        return ""
    if isinstance(blob, bytes):
        return blob.decode("utf-8", "replace")
    return str(blob)


# ── XML parsing ──────────────────────────────────────────────────────────────
def parse_xml_file(path: str) -> tuple[ScanResult, str]:
    """Parse an nmap XML file. Returns (result, error_message).

    A partially-written XML (the usual outcome of a timeout) is repaired by
    appending the missing close tag before giving up.
    """
    result = ScanResult(source="nmap")
    if not path or not os.path.exists(path):
        return result, f"no XML at {path}"
    try:
        text = open(path, encoding="utf-8", errors="replace").read()
    except OSError as exc:
        return result, str(exc)
    if not text.strip():
        return result, "XML file is empty"

    root, err = _parse_text(text)
    if root is None:
        return result, err
    return parse_root(root), ""


def parse_xml_text(text: str) -> tuple[ScanResult, str]:
    root, err = _parse_text(text)
    if root is None:
        return ScanResult(source="nmap"), err
    return parse_root(root), ""


def _parse_text(text: str):
    try:
        return ET.fromstring(text), ""
    except ET.ParseError:
        pass
    # nmap killed mid-write: close the document and retry
    patched = text
    if "<nmaprun" in text and "</nmaprun>" not in text:
        cut = text.rfind("<host")
        end = text.rfind("</host>")
        if end > cut:
            patched = text[:end + len("</host>")] + "\n</nmaprun>"
        else:
            patched = (text[:cut] if cut > 0 else text) + "\n</nmaprun>"
    try:
        return ET.fromstring(patched), ""
    except ET.ParseError as exc:
        return None, f"malformed nmap XML: {exc}"


def parse_root(root) -> ScanResult:
    result = ScanResult(source="nmap")
    for hnode in root.findall("host"):
        host = _parse_host(hnode)
        if host:
            result.add(host)
    return result


def _parse_host(hnode) -> Host | None:
    addr = ""
    for anode in hnode.findall("address"):
        atype = anode.get("addrtype", "")
        if atype in ("ipv4", "ipv6"):
            addr = anode.get("addr", "")
            break
    if not addr:
        return None

    host = Host(address=addr)
    status = hnode.find("status")
    if status is not None:
        host.state = status.get("state", "up")

    hn_node = hnode.find("hostnames")
    if hn_node is not None:
        for hn in hn_node.findall("hostname"):
            name = hn.get("name", "")
            if name and name not in host.hostnames:
                host.hostnames.append(name)

    os_node = hnode.find("os")
    if os_node is not None:
        matches = os_node.findall("osmatch")
        if matches:
            host.os_guess = f"{matches[0].get('name','')} ({matches[0].get('accuracy','')}%)"

    ports_node = hnode.find("ports")
    if ports_node is not None:
        for pnode in ports_node.findall("port"):
            port = _parse_port(pnode)
            if port:
                host.ports.append(port)
    host.ports.sort(key=lambda x: (x.proto, x.number))
    return host


def _parse_port(pnode) -> Port | None:
    try:
        number = int(pnode.get("portid", "0"))
    except ValueError:
        return None
    if not number:
        return None
    port = Port(number=number, proto=pnode.get("protocol", "tcp"))

    state = pnode.find("state")
    if state is not None:
        port.state = state.get("state", "open")

    svc = pnode.find("service")
    if svc is not None:
        port.service = svc.get("name", "") or ""
        port.product = svc.get("product", "") or ""
        port.version = svc.get("version", "") or ""
        port.extra = svc.get("extrainfo", "") or ""
        if svc.get("tunnel") == "ssl" and port.service and not port.service.startswith("ssl/"):
            port.service = f"ssl/{port.service}"

    for snode in pnode.findall("script"):
        sid = snode.get("id", "")
        out = snode.get("output", "") or ""
        if sid:
            port.scripts[sid] = out.strip()
    return port


def hosts_up(result: ScanResult) -> list[str]:
    return [h.address for h in result.hosts if h.state == "up"]
