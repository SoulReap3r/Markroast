"""JSON report writing/loading so a scan can be analysed later or elsewhere."""
from __future__ import annotations

import json
import os
from datetime import datetime

from .models import Host, Port, ScanResult


def to_dict(result: ScanResult) -> dict:
    return {
        "generated": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "source": result.source,
        "notes": result.notes,
        "hosts": [
            {
                "address": h.address,
                "hostnames": h.hostnames,
                "state": h.state,
                "os": h.os_guess,
                "ports": [
                    {
                        "port": p.number,
                        "proto": p.proto,
                        "state": p.state,
                        "service": p.service,
                        "product": p.product,
                        "version": p.version,
                        "extra": p.extra,
                        "scripts": p.scripts,
                    }
                    for p in h.ports
                ],
            }
            for h in result.hosts
        ],
    }


def save_json(result: ScanResult, path: str) -> str:
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(to_dict(result), fh, indent=2, ensure_ascii=False)
    return path


def load_json(path: str) -> tuple[ScanResult, str]:
    result = ScanResult(source="import")
    if not os.path.exists(path):
        return result, f"no such file: {path}"
    try:
        data = json.loads(open(path, encoding="utf-8", errors="replace").read())
    except Exception as exc:
        return result, f"unreadable JSON: {exc}"
    result.source = data.get("source", "import")
    result.notes = list(data.get("notes", []))
    for hd in data.get("hosts", []):
        host = Host(address=hd.get("address", ""),
                    hostnames=list(hd.get("hostnames", [])),
                    state=hd.get("state", "up"),
                    os_guess=hd.get("os", ""))
        for pd in hd.get("ports", []):
            host.ports.append(Port(
                number=int(pd.get("port", 0) or 0),
                proto=pd.get("proto", "tcp"),
                state=pd.get("state", "open"),
                service=pd.get("service", ""),
                product=pd.get("product", ""),
                version=pd.get("version", ""),
                extra=pd.get("extra", ""),
                scripts=dict(pd.get("scripts", {})),
            ))
        if host.address:
            result.add(host)
    return result, ""
