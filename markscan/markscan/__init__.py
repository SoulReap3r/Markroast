"""markscan — OSCP service enumeration orchestrator and next-command suggester.

Enumeration only. markscan never exploits anything: it wraps nmap, parses the
results, and prints the command you should run next.
"""

VERSION = "1.0"
