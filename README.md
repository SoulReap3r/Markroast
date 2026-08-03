# mark* — OSCP toolkit

Thirteen tools that share one discipline: **enumerate, rank, and print the exact next
command — never exploit automatically.** That keeps everything here exam-legal
(AutoRecon and sqlmap are banned; a tool you wrote and can explain is not) and
keeps you in control of what actually gets fired at a target.

## The tools

| Tool | Phase | What it does |
|---|---|---|
| **markscan** | recon | Staged nmap orchestration (pure-Python fallback when nmap is absent) → ranked next commands that hand off to the tools below. The spine. |
| **markserve** | support | HTTP/TFTP transfer hub + upload endpoint for pulling loot back, with OS-tabbed one-liners and a transfer log. |
| **WebRecon** | web | Crawl, fingerprint, score which web attack is likely here. |
| **LFIRecon** | web | Deep LFI/RFI: traversal, wrappers, log poisoning, upload chains, `/proc` tricks, RCE confirmation. |
| **markprobe** | web | Burp-Intruder-in-CLI: field tamper + response diff for auth bypass / IDOR / logic bugs, plus an SSRF timing oracle. |
| **Marksploit** | AD/creds | Sprays credentials across 10 protocols via NetExec, then prints the impacket/BloodHound follow-ups. |
| **marktunnel** | pivot | Paired attacker/target commands for chisel, ligolo, ssh, plink, sshuttle. Writes proxychains config and **verifies the tunnel actually forwards traffic**. |
| **markpeas** | privesc | Linux privesc enumeration with confidence tiers and GTFOBins payloads. |
| **markpeas-win** | privesc | Windows privesc in native PowerShell 5.1, zero dependencies, fileless delivery. |
| **markkatz** | creds | Wizard on top of real mimikatz.exe — LSASS/SAM/DPAPI dumps, reformatted into clean per-user tables instead of a raw wall of text. Needs local admin. |
| **markroast** | creds | Wizard on top of real Rubeus.exe — Kerberoasting with RC4/AES hashes auto-split into separate hashcat-mode files, ranked cracking summary. No admin needed. |
| **markad** | creds | One-stop orchestrator: runs markroast then markkatz as a single guided walkthrough, branching on what it finds — cracked creds or local admin — and telling you the exact next command either way. |
| **markreport** | report | Evidence capture, flag tracking, screenshot management, submission-ready report. |
| **loot** | shared | Concurrency-safe findings store every tool writes into (`~/loot/<target>.json`). |

## Exam-day flow

```bash
# 1. Recon — and let it tell you what to do next
markscan scan -t 192.168.1.10
markscan suggest -t 192.168.1.10 --import scan.xml

# 2. Stand up transfers before you need them
markserve serve --upload
markserve cheatsheet          # copy the right one-liner per target OS

# 3. Web surface
webrecon -t http://192.168.1.10
lfirecon -t 'http://192.168.1.10/index.php?file=FUZZ' --auto
markprobe -u http://192.168.1.10/login -X POST --data 'user=admin&pass=FUZZ'

# 4. Credentials and AD
marksploit -t 192.168.1.0/24 -u users.txt -p passwords.txt

# any domain creds, no admin needed -- Kerberoast before you even try to escalate
powershell -ep bypass -f markroast.ps1 -Auto -Scope all -Wordlist rockyou.txt
# or run the whole roast -> creds walkthrough in one go:
powershell -ep bypass -f markad.ps1 -Auto -Wordlist rockyou.txt

# 5. Pivot to the internal set  (without this the AD points are unreachable)
marktunnel plan --subnet 172.16.5.0/24
marktunnel verify --proxy-host 127.0.0.1 --sweep 172.16.5.0/24

# 6. Privilege escalation  (--auto matters: a reverse shell has no TTY)
python3 markpeas.py --auto --json /tmp/mp.json
powershell -ep bypass -f markpeas-win.ps1 -Lhost 10.10.14.7

# once elevated: pull creds for lateral movement
powershell -ep bypass -f markkatz.ps1 -Auto -Module all

# 7. Evidence, continuously — not at hour 23
markreport proof -m MS01 -k proof.txt -v <hash>
markreport shot  -m MS01 -t proof
markreport status         # what's still missing evidence
markreport render --pdf
```

## Conventions

- `--auto` / non-TTY: every tool runs without prompting when stdin is not a
  terminal. Interactive menus are a convenience, never the only path.
- `--exam`: lower-noise output.
- `--no-color`: colour also auto-disables when piped.
- Subprocess calls use explicit timeouts and **distinguish a timeout from an
  empty result** — a check that could not run is never reported as clean.
- No hardcoded attacker IP anywhere; LHOST is detected from tun0 or passed in.

## Repository layout

`LFI/`, `Marksploit/`, `Web_Reccon/` and `markpeas-win/` are each their own git
repository with a GitHub remote — commit inside them, not here. Everything else
lives in this repo.

> **This repo has no remote.** `markpeas`, `markprobe`, `loot` and the four new
> tools exist only on this disk. Add a remote and push.

## Requirements

Python 3.9+. `LFIRecon`, `WebRecon` and `markprobe` need `requests` (plus
`beautifulsoup4` for WebRecon). `markscan`, `markserve`, `marktunnel`,
`markreport`, `markpeas` and `loot` are stdlib-only. `markreport` optionally
uses `mss`/`pillow` for screenshots and `pandoc` for PDF.

External binaries the tools *invoke or suggest* (install on Kali): `nmap`,
`netexec`/`crackmapexec`, `impacket`, `bloodhound-python`, `kerbrute`,
`chisel`, `ligolo-ng`, `hashcat`/`john`, SecLists.

## Scope

Authorized testing only — your own labs, HTB/PG, and the OSCP exam.
