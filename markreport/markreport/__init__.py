"""markreport — OSCP evidence capture and report generation.

Absorbs and extends loot/loot.py: same engagement-store idea, but atomic,
locked, corruption-safe, schema-versioned, and aimed at producing the exam
report rather than just accumulating findings.
"""
from .constants import SCHEMA_VERSION, VERSION
from .models import Engagement, machine_score, scoreboard
from .store import Store, safe_name, utc_now

__version__ = VERSION
__all__ = [
    "Engagement", "Store", "safe_name", "utc_now",
    "machine_score", "scoreboard", "VERSION", "SCHEMA_VERSION",
]
