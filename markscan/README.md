# markscan

**Service enumeration orchestrator — and the connective spine of the toolkit.**
markscan wraps nmap through the four stages you would run by hand, parses the
results into structured records, and then does the part that actually saves time:
it tells you, ranked by exam value, **what command to run next** — handing off to
your own sibling tools by name.

Stdlib only, Python 3.9+. Authorised lab / exam use.

---

## Rules of engagement

> **AutoRecon is banned on the OSCP exam. sqlmap is banned entirely.**

markscan is built around that constraint rather than against it. It **wraps nmap
and suggests**; it never chains into exploitation, never fires an exploit, and
never suggests sqlmap. Every command it prints is one you read, understand and
paste deliberately — which is also what makes the exam report writeable.

---

## Install

```bash
cd modularisation_lab/markscan
python3 -m markscan --help
```

Optional wrapper:

```bash
printf '#!/bin/sh\nexec python3 -m markscan "$@"\n' > ~/.local/bin/markscan
chmod +x ~/.local/bin/markscan
```

---

## Subcommands

### `scan` — staged orchestration

```bash
markscan scan -t 10.10.10.5
markscan scan -t 10.10.10.5 --exam            # gentler timing, terser output
markscan scan -t 10.10.10.0/24 --no-full      # sweep a subnet, skip -p-
markscan scan -t 10.10.10.5 --ports 1-65535 --json result.json
markscan scan -t 10.10.10.5 --no-nmap         # force the stdlib scanner
```

Stages:

1. **host discovery** — `-sn` with TCP/ICMP probes
2. **top-1000 TCP** — the fast picture
3. **full `-p-`** — started **in the background** the moment stage 2 ends
4. **`-sCV`** — version + NSE on everything found so far, running *while* `-p-` continues
5. **second `-sCV`** — only for ports the `-p-` sweep newly revealed

**If nmap is missing** (as on this workstation) every stage degrades to a pure-Python
concurrent TCP connect scanner with banner grabs — and says so loudly, because those
results are genuinely weaker: TCP only, no version detection, no NSE.

### `suggest` — the key feature

```bash
markscan suggest --import top-10.10.10.5.xml      # nmap XML from anywhere
markscan suggest --import result.json             # a saved markscan run
markscan suggest -t 10.10.10.5 --ports 22,80,445  # hand-typed
markscan suggest -t 10.10.10.5 --ports 80:http,8080:http --max-rank 2
```

`--import` means a scan run on Kali can be analysed here, offline. XML is parsed with
`xml.etree`; a **partially-written XML from a killed nmap is repaired and parsed**
rather than discarded.

Ranked handoffs, rank 1 = do this first:

| service | rank 1 handoff |
|---|---|
| 80 / 443 / any http | `webrecon -t URL` **and** `lfirecon -t 'URL?page=FUZZ'`, then feroxbuster |
| 445 / 139 | `marksploit -t IP -u guest -p ''`, `smbclient -L //IP -N`, smbmap |
| 88 + 389 (→ DC) | kerbrute userenum → `impacket-GetNPUsers` AS-REP → bloodhound-python |
| 389 / 636 / 3268 | anonymous `ldapsearch` bind, windapsearch |
| 2049 / 111 | `showmount -e`, mount, check `no_root_squash` |
| 161 | `snmpwalk -v2c -c public` (processes / args / users / software) |
| 3306 / 5432 / 6379 / 27017 | the respective client + empty-password NSE |
| 21 | anonymous FTP, then version → searchsploit |
| 22 | harvested creds/keys first; OpenSSH <7.7 user enum |
| 25 | VRFY / RCPT user enumeration → the userlist everything else needs |
| 5985 | `evil-winrm` the moment you hold a credential |
| 3389 | `xfreerdp`, including pass-the-hash |
| 2375 | unauthenticated Docker API = root on the host |

A host with Kerberos + LDAP + SMB is detected as a **domain controller** and gets the
AD attack path promoted above the per-port advice (including the two things that
silently waste an hour: `/etc/hosts` and clock skew).

### `ports` — quick stdlib connect scan

```bash
markscan ports -t 10.10.10.5
markscan ports -t 10.10.10.5 --ports 1-10000 --workers 400 -v
```

Concurrent `connect_ex` scan with light banner grabs (and a TLS handshake on TLS
ports to pull the certificate CN). Ends with the same suggestions.

### `tools` — what will actually run here?

```bash
markscan tools
```

Reports nmap plus ~25 external binaries and the sibling toolkit, so you know before
the exam which suggested commands you can actually execute.

---

## Attack board

Every host ends with a compact board — open ports, versions, and the single first
move per port — followed by the full ranked action list:

```
╔────────────────────────────────────────────────────────────╗
║  ATTACK BOARD — 10.10.10.5
╚────────────────────────────────────────────────────────────╝
  names   :  dc01.corp.local
  role    :  domain controller
  open    :  7 port(s)

  port  service        version                first move
  ────────────────────────────────────────────────────────────────────
  88    kerberos-sec   Microsoft Windows      kerbrute userenum -d corp.local --dc 10.10.10.5 ...
  445   microsoft-ds   Windows Server 2019    marksploit -t 10.10.10.5 -u guest -p ''
  ...
```

---

## loot integration

Open ports, services and banners are written to the shared findings store
(`~/loot/<target>.json`), along with the rank-1 suggestions, so `markreport` can
assemble the write-up. The import is **guarded** — markscan behaves identically
when `loot/` is absent. Disable with `--no-loot`.

---

## Design rules this tool follows

* **Non-interactive.** Flags only. No prompt loop, nothing reads stdin, works piped
  and under `nohup`.
* **Timeout ≠ empty.** Every `subprocess.run` uses `shell=False`, an argument list,
  `encoding="utf-8"`, `errors="replace"` and an explicit timeout — and a timed-out
  stage is reported as **`TIMED OUT — results are PARTIAL, not empty`**. When no
  ports are found *and* a stage timed out, markscan refuses to call the host clean.
  (This is exactly the bug that makes markpeas lie about SUID binaries.)
* **Concurrency.** `ThreadPoolExecutor` tasks own every object they touch and return
  values; results are collected in the calling thread. The one piece of genuinely
  shared state — the background `-p-` result — is guarded by a lock. No shared
  session objects across threads.
* **Colour discipline.** Off when piped or `--no-color`; padding uses ANSI-stripped width.
* **No hardcoded values.** LHOST is auto-detected (tun0 → VPN → route → loopback),
  the domain is inferred from hostnames and NSE output, and no target-specific
  string appears in the source.

## Layout

```
markscan/
├── README.md
├── requirements.txt
└── markscan/
    ├── __init__.py       version
    ├── __main__.py       python -m markscan
    ├── cli.py            argparse, subcommand dispatch
    ├── constants.py      stage flags, port list, service aliases, token render
    ├── models.py         Host / Port / ScanResult / Action / StageResult
    ├── display.py        colour, section(), cmd_block(), table()
    ├── netinfo.py        LHOST detection
    ├── nmapx.py          nmap invocation + XML parsing (incl. truncated XML)
    ├── tcpscan.py        stdlib concurrent connect scanner + discovery
    ├── orchestrator.py   the five-stage pipeline, background -p-
    ├── playbook.py       port → ranked next actions (the knowledge base)
    ├── suggest.py        service mapping, DC detection, attack board
    ├── reports.py        JSON save/load
    └── lootlink.py       guarded loot integration
```

## Scope

Written for the author's own OSCP lab and exam preparation. Scan only what you are
authorised to scan.
