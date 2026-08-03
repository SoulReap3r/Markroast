"""Static configuration for markreport."""
from __future__ import annotations

import os
from pathlib import Path

VERSION = "1.0.0"
SCHEMA_VERSION = 1

# Root of the evidence engagement store. Overridable for tests / alternate boxes.
ENGAGEMENT_DIR = Path(os.environ.get("MARKREPORT_HOME", str(Path.home() / "markreport")))
EVIDENCE_DIR_NAME = "evidence"
STORE_NAME = "engagement.json"

# Sibling-tool loot store written by markpeas / LFIRecon / marksploit.
LOOT_DIR = Path(os.environ.get("MARKREPORT_LOOT", str(Path.home() / "loot")))

# ── OSCP exam model ──────────────────────────────────────────────────────────
# 100 points total: 3 standalone @ 20, one 40-point AD set (3 hosts).
PASS_MARK = 70
TOTAL_POINTS = 100
DEFAULT_POINTS = {"standalone": 20, "ad": 40}
MACHINE_TYPES = ("standalone", "ad")

# Ordered lifecycle. Index = progress; used for the scoreboard and gap checks.
STATUSES = (
    "registered",
    "enumerated",
    "foothold",
    "local.txt",
    "privesc",
    "proof.txt",
)
STATUS_RANK = {s: i for i, s in enumerate(STATUSES)}

# Which statuses imply a flag must already have been captured on screen.
PROOF_KINDS = ("local.txt", "proof.txt")

# Flag hashes are 32 hex chars on OSCP boxes; we warn but never reject.
FLAG_LEN = 32

# Keys whose values are masked in console output unless --show-creds.
SECRET_KEYS = ("password", "pass", "pwd", "secret", "hash", "ntlm", "key", "token")

BANNER = r"""
  ███╗   ███╗ █████╗ ██████╗ ██╗  ██╗██████╗ ███████╗██████╗  ██████╗ ██████╗ ████████╗
  ████╗ ████║██╔══██╗██╔══██╗██║ ██╔╝██╔══██╗██╔════╝██╔══██╗██╔═══██╗██╔══██╗╚══██╔══╝
  ██╔████╔██║███████║██████╔╝█████╔╝ ██████╔╝█████╗  ██████╔╝██║   ██║██████╔╝   ██║
  ██║╚██╔╝██║██╔══██║██╔══██╗██╔═██╗ ██╔══██╗██╔══╝  ██╔═══╝ ██║   ██║██╔══██╗   ██║
  ██║ ╚═╝ ██║██║  ██║██║  ██║██║  ██╗██║  ██║███████╗██║     ╚██████╔╝██║  ██║   ██║
  ╚═╝     ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝╚═╝      ╚═════╝ ╚═╝  ╚═╝   ╚═╝
  v{v}  —  OSCP evidence capture & report generation
"""
