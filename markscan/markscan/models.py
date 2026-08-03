"""Structured scan records."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Port:
    number: int
    proto: str = "tcp"
    state: str = "open"
    service: str = ""
    product: str = ""
    version: str = ""
    extra: str = ""
    scripts: dict = field(default_factory=dict)   # script id → output

    @property
    def banner(self) -> str:
        parts = [p for p in (self.product, self.version, self.extra) if p]
        return " ".join(parts)

    @property
    def label(self) -> str:
        name = self.service or "unknown"
        return f"{self.number}/{self.proto} {name}"


@dataclass
class Host:
    address: str
    hostnames: list = field(default_factory=list)
    state: str = "up"
    os_guess: str = ""
    ports: list = field(default_factory=list)     # list[Port]

    @property
    def open_ports(self) -> list:
        return [p for p in self.ports if p.state == "open"]

    def port(self, number: int):
        for p in self.ports:
            if p.number == number:
                return p
        return None

    def merge(self, other: "Host") -> None:
        """Fold a second observation of the same host into this one."""
        for hn in other.hostnames:
            if hn not in self.hostnames:
                self.hostnames.append(hn)
        if other.os_guess and not self.os_guess:
            self.os_guess = other.os_guess
        for p in other.ports:
            existing = self.port(p.number)
            if existing is None:
                self.ports.append(p)
                continue
            if p.service and not existing.service:
                existing.service = p.service
            if p.product and not existing.product:
                existing.product = p.product
            if p.version and not existing.version:
                existing.version = p.version
            if p.extra and not existing.extra:
                existing.extra = p.extra
            existing.scripts.update(p.scripts)
            if p.state == "open":
                existing.state = "open"
        self.ports.sort(key=lambda x: (x.proto, x.number))


@dataclass
class ScanResult:
    hosts: list = field(default_factory=list)     # list[Host]
    source: str = ""                              # nmap / connect / import
    notes: list = field(default_factory=list)

    def host(self, address: str):
        for h in self.hosts:
            if h.address == address:
                return h
        return None

    def add(self, host: Host) -> None:
        existing = self.host(host.address)
        if existing:
            existing.merge(host)
        else:
            self.hosts.append(host)

    def merge(self, other: "ScanResult") -> None:
        for h in other.hosts:
            self.add(h)
        for n in other.notes:
            if n not in self.notes:
                self.notes.append(n)


@dataclass
class Action:
    """A suggested NEXT COMMAND. markscan prints these; it never runs them."""
    rank: int              # 1 = highest exam value
    tool: str              # sibling tool or external binary
    label: str
    why: str
    cmds: list = field(default_factory=list)
    port: int = 0
    service: str = ""


@dataclass
class StageResult:
    """Outcome of one subprocess stage. Timeout is NOT the same as empty."""
    name: str
    ok: bool = False
    timed_out: bool = False
    returncode: int = -1
    stdout: str = ""
    stderr: str = ""
    xml_path: str = ""
    duration: float = 0.0

    @property
    def status(self) -> str:
        if self.timed_out:
            return "TIMED OUT"
        if self.ok:
            return "ok"
        return f"failed (rc={self.returncode})"
