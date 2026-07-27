# marktamper

Web field **tamper + response-diff + SSRF-timing** checker — the CLI version of
Burp Intruder + Comparer, plus an SSRF timing oracle, built for the **trust /
logic bugs that signature scanners miss**: auth-bypass, IDOR, value tampering,
empty-bind, and internal host/port scanning through an SSRF-able field.

> Authorized security testing / OSCP / HTB only. Detection only — no exploitation.

## Why it exists
Scanners find signature bugs (SQLi, XSS, known SSRF-with-callback). They are blind
to **trust** bugs — "this hidden field picks the auth server", "empty password =
valid login", "change userId to read other data", "set price=0". Those only exist
because a human designed the trust wrong, so only a human (or this tool's
auto-diff) notices. marktamper automates the manual loop: **baseline a normal
response → change one field → flag anything that differs.**

## How it works
Put the marker `FUZZ` where the payload goes (in `--data` for POST, or the URL).
marktamper auto-baselines with a junk value, then for every payload flags a change in:
**status · body length · a new Set-Cookie · a redirect · reflection** — or, in
`--ssrf` mode, classifies the **response time** into open / closed / filtered.

## Install (run anywhere on Kali)
```bash
git clone git@github.com:SoulReap3r/Client-Side-Trust.git
cd Client-Side-Trust
chmod +x install.sh && ./install.sh          # -> /usr/local/bin/marktamper
marktamper --wizard -u http://TARGET/login     # now works from any directory
```
(One dependency: `requests` — the installer adds it if missing.)

## Start here — the wizard (exam-friendly)
One command. It fetches the form, **flags the fields the server might trust** (hidden
`ldapuri`, `redirect`, `role`, `id`…), shows you the exact request, runs the checks,
and **explains every result in plain English** (a NEW-COOKIE = you're in):
```bash
marktamper.py --wizard -u http://TARGET/login
```
Just answer a couple of prompts (which field to tamper, a valid username). Everything
below is the manual/scriptable version once you know what you want.

## Usage

```bash
# Auth-bypass hunt on a login (built-in trust payloads incl. empty password)
marktamper.py -u http://T/login -X POST \
    --data 'username=VALIDUSER&password=FUZZ&ldapuri=ldap://10.0.0.2:389'

# IDOR — tamper a numeric id with a wordlist
marktamper.py -u 'http://T/blog/FUZZ' -X GET -w ids.txt

# SSRF internal scan via a controllable uri field (timing oracle)
marktamper.py -u http://T/login -X POST --ssrf \
    --data 'username=a&password=b&ldapuri=ldap://FUZZ:389' -w hosts.txt

# Authenticated testing + route through Burp
marktamper.py -u http://T/admin -X POST --data 'x=FUZZ' \
    -b 'session=abc' --proxy http://127.0.0.1:8080 -v
```

## Options
| Flag | Purpose |
|------|---------|
| `-u` / `--url` | target URL (may contain `FUZZ`) |
| `-X` / `--method` | HTTP method (default POST) |
| `--data` | body template; put `FUZZ` at the field to tamper |
| `-w` / `--wordlist` | payload values; omit to use built-in trust payloads |
| `-H` / `-b` | extra header / Cookie value (authenticated testing) |
| `--baseline` | explicit baseline value (default: a junk string) |
| `--len-tol` | body-size diff tolerance in bytes (default 25) |
| `--urlencode` | URL-encode each payload |
| `--ssrf` | SSRF timing-oracle mode |
| `--proxy` | route through Burp (`http://127.0.0.1:8080`) |
| `-v` | print every request, not just anomalies |

## Built-in trust payloads
Empty, single space, wildcard, privileged names (admin/root/guest), booleans and
numeric edges (true/false/0/-1/huge), null/None, and basic injection probes — the
values a human tries by hand when hunting an auth/logic bypass.

## Read the output
- `[HIT] '' -> NEW-COOKIE[...]` — the server accepted a tampered value and issued a
  session. That's your bypass.
- `[dif]` — a smaller difference (size/redirect) worth a look.
- `no differences` — the server re-validates this field; move on.
- SSRF: **OPEN** = service there · **CLOSED** = host up, port shut (fast RST) ·
  **filtered** = host down / dropped (slow).

## Proven
Auto-found the LDAP unauthenticated-bind bypass on HTB Alchemy's login (flagged the
empty-password payload as `NEW-COOKIE`), and mapped the internal `172.16.0.0/24`
segment via the SSRF timing mode.
