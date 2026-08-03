"""Dataclasses shared across marktunnel."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Iface:
    """A local network interface discovered by netinfo."""
    name: str
    ip: str
    cidr: str = ""
    score: int = 0          # higher = better LHOST candidate

    def __str__(self) -> str:
        return f"{self.name} {self.ip}"


@dataclass
class Technique:
    """One pivoting technique rendered as a paired attacker/target command set."""
    key: str
    label: str
    when: str                                   # "use this when ..."
    attacker: list[str] = field(default_factory=list)
    target: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    proxychains: bool = False                   # does this yield a SOCKS proxy?
    socks_port: str = ""


@dataclass
class StagedTool:
    """A pivot binary that should be sitting in the payload directory."""
    tool: str
    platform: str
    present: bool
    path: str = ""
    url: str = ""


@dataclass
class ProbeResult:
    """Outcome of one connect attempt through the SOCKS proxy."""
    host: str
    port: int
    state: str          # open | closed | refused | filtered | proxy-error | timeout
    detail: str = ""
    banner: str = ""

    @property
    def is_open(self) -> bool:
        return self.state == "open"


@dataclass
class State:
    """Run-wide configuration, mirroring markpeas' State object."""
    lhost: str = "LHOST"
    lport: str = "1080"
    pivot: str = ""
    subnet: str = ""
    target: str = ""            # loot key
    exam: bool = False
    auto: bool = False
    payload_dir: str = ""
    _loot: object = field(default=None, repr=False)
    hosts: list = field(default_factory=list)   # discovered internal hosts

    def host_found(self, ip: str, detail: str = "", ports: list | None = None) -> None:
        """Record a live internal host, de-duplicated, and mirror it into loot."""
        if any(h[0] == ip for h in self.hosts):
            return
        self.hosts.append((ip, detail, ports or []))
        if self._loot:
            try:
                self._loot.finding(
                    "marktunnel", "high", f"internal host {ip}", detail,
                    [f"proxychains4 nmap -sT -Pn -n {ip}"],
                )
            except Exception:
                pass
