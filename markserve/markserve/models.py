"""Dataclasses shared across markserve modules."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class ServeConfig:
    root: str
    bind: str = "0.0.0.0"
    port: int = 8000
    lhost: str = ""
    username: str = ""
    password: str = ""
    upload_dir: str = ""
    allow_upload: bool = False
    logfile: str = ""
    tftp: bool = False
    tftp_port: int = 69
    tftp_write: bool = False
    exam: bool = False

    @property
    def auth_enabled(self) -> bool:
        return bool(self.username or self.password)


@dataclass
class Transfer:
    """One logged file movement, for the exam report timeline."""
    when: str
    proto: str          # http / tftp
    direction: str      # GET (to target) / PUT (loot back)
    client: str
    path: str
    size: int
    status: str

    def as_line(self) -> str:
        return (f"{self.when}\t{self.proto}\t{self.direction}\t{self.client}\t"
                f"{self.path}\t{self.size}\t{self.status}")


@dataclass
class InventoryItem:
    name: str
    os: str
    why: str
    url: str
    present: bool = False
    found_as: str = ""
    size: int = 0


@dataclass
class InventoryReport:
    root: str
    items: list = field(default_factory=list)

    @property
    def present(self) -> list:
        return [i for i in self.items if i.present]

    @property
    def missing(self) -> list:
        return [i for i in self.items if not i.present]
