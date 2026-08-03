"""Static data: nmap stages, fallback port list, and the service playbook.

Command templates use literal tokens, never str.format, because many of the
commands legitimately contain braces:
    {IP} {PORT} {URL} {LHOST} {DOMAIN} {HOST}
"""
from __future__ import annotations

import os

VERSION = "1.0"

# ── defaults ─────────────────────────────────────────────────────────────────
DEFAULT_TIMEOUT_DISCOVERY = 120
DEFAULT_TIMEOUT_TOP = 600
DEFAULT_TIMEOUT_FULL = 1800
DEFAULT_TIMEOUT_SCRIPT = 900

DEFAULT_WORKERS = 200
DEFAULT_CONNECT_TIMEOUT = 0.6


def default_outdir() -> str:
    return os.path.join(os.path.expanduser("~"), "loot", "markscan")


# Tokens substituted into every command template.
TOKENS = ("{IP}", "{PORT}", "{URL}", "{LHOST}", "{DOMAIN}", "{HOST}")


def render(cmd: str, ip: str = "", port: int = 0, url: str = "",
           lhost: str = "", domain: str = "", host: str = "") -> str:
    return (cmd.replace("{IP}", ip or "TARGET")
               .replace("{PORT}", str(port or ""))
               .replace("{URL}", url or "")
               .replace("{LHOST}", lhost or "LHOST")
               .replace("{DOMAIN}", domain or "DOMAIN.LOCAL")
               .replace("{HOST}", host or ip or "TARGET"))


# ── fallback connect-scan port list (nmap top-ish, exam-weighted) ────────────
TOP_PORTS = [
    21, 22, 23, 25, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 123, 135, 137,
    139, 143, 161, 179, 199, 389, 427, 443, 444, 445, 464, 465, 500, 512, 513,
    514, 515, 543, 544, 548, 554, 587, 593, 623, 631, 636, 646, 873, 990, 993,
    995, 1025, 1026, 1027, 1028, 1029, 1080, 1099, 1110, 1194, 1214, 1241,
    1352, 1433, 1434, 1521, 1720, 1723, 1755, 1900, 2000, 2049, 2100, 2121,
    2181, 2375, 2376, 2379, 2483, 2484, 2638, 3000, 3128, 3268, 3269, 3306,
    3389, 3690, 4000, 4040, 4369, 4443, 4444, 4505, 4506, 4786, 4848, 5000,
    5001, 5009, 5051, 5060, 5061, 5222, 5432, 5555, 5601, 5631, 5632, 5666,
    5672, 5800, 5900, 5901, 5985, 5986, 6000, 6001, 6379, 6443, 6667, 6697,
    7000, 7001, 7070, 7077, 7199, 7443, 7474, 7777, 8000, 8001, 8008, 8009,
    8010, 8020, 8025, 8080, 8081, 8082, 8083, 8086, 8088, 8089, 8090, 8091,
    8140, 8180, 8200, 8222, 8291, 8333, 8443, 8500, 8530, 8531, 8600, 8686,
    8787, 8800, 8834, 8880, 8888, 8983, 9000, 9001, 9042, 9043, 9060, 9080,
    9090, 9091, 9100, 9200, 9300, 9389, 9418, 9443, 9595, 9999, 10000, 10250,
    11211, 11434, 15672, 16992, 16993, 20000, 27017, 27018, 27019, 28017,
    32768, 33060, 44818, 47001, 49152, 49153, 49154, 49155, 49156, 49157,
    50000, 50030, 50070, 54321, 61616, 62078,
]

# ── nmap availability ────────────────────────────────────────────────────────
NMAP_BINARIES = ("nmap",)

NMAP_STAGES = {
    "discovery": ["-sn", "-n", "-PE", "-PS21,22,80,135,139,443,445,3389", "-PA80,443"],
    "top":       ["-sT", "-n", "--top-ports", "1000", "--open"],
    "full":      ["-sT", "-n", "-p-", "--min-rate", "1000", "--open"],
    "script":    ["-sT", "-sCV", "-n", "--open"],
}

EXAM_STAGE_TWEAKS = {
    # keep the wire quiet-ish: no aggressive timing, no version intensity spike
    "full": ["--min-rate", "300"],
}

# ── service aliases: map an nmap service name onto a playbook key ────────────
SERVICE_TO_KEY = {
    "http": 80, "https": 443, "http-proxy": 80, "http-alt": 80, "https-alt": 443,
    "ssl/http": 443, "http-mgmt": 80, "ssl/https": 443,
    "microsoft-ds": 445, "netbios-ssn": 139, "smb": 445,
    "ms-wbt-server": 3389, "rdp": 3389,
    "kerberos-sec": 88, "kpasswd5": 88,
    "ldap": 389, "ldapssl": 636, "globalcatLDAP": 389, "globalcatLDAPssl": 389,
    "nfs": 2049, "rpcbind": 111, "mountd": 2049,
    "mysql": 3306, "postgresql": 5432, "redis": 6379, "mongodb": 27017,
    "ms-sql-s": 1433, "oracle-tns": 1521,
    "ftp": 21, "ssh": 22, "telnet": 23, "smtp": 25, "domain": 53,
    "snmp": 161, "pop3": 110, "imap": 143, "rsync": 873,
    "vnc": 5900, "wsman": 5985, "winrm": 5985,
    "java-rmi": 1099, "rmiregistry": 1099, "ajp13": 8009,
    "elasticsearch": 9200, "memcached": 11211, "docker": 2375,
    "ident": 113, "finger": 79, "irc": 6667, "rexec": 512, "rlogin": 513,
    "shell": 514, "printer": 515, "afp": 548, "ipp": 631, "x11": 6000,
}

HTTP_SERVICES = ("http", "https", "http-proxy", "http-alt", "https-alt",
                 "ssl/http", "http-mgmt", "ssl/https", "nagios-nsca")
HTTP_PORTS = {80, 443, 81, 591, 2082, 2087, 2095, 3000, 4443, 4848, 5000, 5601,
              7001, 7070, 7443, 8000, 8008, 8009, 8080, 8081, 8082, 8083, 8088,
              8090, 8180, 8443, 8500, 8834, 8880, 8888, 8983, 9000, 9080, 9090,
              9200, 9443, 10000, 15672, 50070}
TLS_PORTS = {443, 636, 993, 995, 3269, 4443, 5986, 8443, 9443, 7443}

AD_PORTS = {88, 389, 636, 3268, 3269, 464, 5985, 9389}

# Exam value weighting: rank 1 is the thing to do first.
RANK_LABEL = {1: "DO FIRST", 2: "HIGH", 3: "MEDIUM", 4: "LOW", 5: "IF STUCK"}
RANK_COLOR = {1: "1;31", 2: "1;33", 3: "1;36", 4: "90", 5: "90"}

BANNED_NOTE = (
    "AutoRecon is banned on the OSCP exam and sqlmap is banned entirely. "
    "markscan therefore only wraps nmap and prints the next command — it never "
    "chains into exploitation, and it never suggests sqlmap."
)
