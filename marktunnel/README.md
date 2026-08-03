# marktunnel

Pivoting / tunnelling orchestrator for OSCP-style Active Directory sets.

The exam's 3-machine AD set sits behind a pivot. Without a working tunnel those
40 points are simply unreachable — and the usual failure mode is not "I do not
know chisel", it is pasting the wrong side of the command pair at 3am with a
stale LHOST in it.

marktunnel does **not** reimplement chisel or ligolo-ng. It orchestrates them:

- prints the **exact paired ATTACKER / TARGET commands** with your LHOST, ports
  and internal subnet already substituted in;
- generates and **validates** `proxychains4.conf`, with a unified diff, a
  backup, and no clobbering without `--force`;
- **verifies the tunnel actually works** — a pure-stdlib SOCKS5 client connects
  through your live proxy and sweeps the internal /24 concurrently.

That last part is the point. Everything else tells you what to type;
`verify` tells you whether it worked.

Python 3.9+. Standard library only — no `pip install`, not even PySocks.

---

## Install

```bash
git clone <this repo>
cd modularisation_lab/marktunnel
python -m marktunnel --help
```

Optional convenience:

```bash
echo 'alias marktunnel="python3 -m marktunnel"' >> ~/.zshrc
```

`~/toolkit/` (or `--payload-dir`) is where marktunnel expects your chisel and
ligolo binaries to live. `marktunnel stage` will tell you what is missing.

---

## Quick start

```bash
# 0. what is my VPN IP right now?
marktunnel ifaces

# 1. do I have the binaries I am about to need?
marktunnel stage

# 2. show me the paired commands for this pivot
marktunnel plan --pivot 10.10.1.7 --subnet 172.16.5.0/24

# 3. wire up proxychains for the SOCKS port I chose
marktunnel proxychains --port 1080 --write

# 4. prove the tunnel forwards traffic and find the AD hosts
marktunnel verify --port 1080 --sweep 172.16.5.0/24
```

Or let it walk you through the whole thing:

```bash
marktunnel wizard              # interactive
marktunnel wizard --auto       # same flow, zero prompts
```

---

## Decision table — "use this when…"

| Technique | Key | Use this when |
|---|---|---|
| chisel reverse SOCKS | `chisel-socks` | Default choice. Code exec on the pivot, can upload a binary, and you want the whole internal subnet via proxychains. |
| chisel reverse port-forward | `chisel-forward` | You need exactly one internal port (445 / 3389 / 1433) on your own loopback, so tools that hate SOCKS still work. |
| ligolo-ng agent + proxy | `ligolo` | Best experience. You get a real `tun` interface, so `nmap -sS`, ICMP and raw sockets all work. Needs `ip tuntap` + a host route. |
| `ssh -D` dynamic | `ssh-dynamic` | You already have SSH creds on the pivot. Zero upload, zero AV risk. |
| `ssh -L` local forward | `ssh-local` | SSH creds and you want one internal service on your loopback. |
| `ssh -R` remote forward | `ssh-remote` | The pivot cannot reach you on arbitrary ports, but it can SSH *to* you. |
| `plink.exe` | `plink` | Windows pivot, no chisel upload possible, but you have an SSH account on your own box. Signed PuTTY binary often survives AV. |
| `sshuttle` | `sshuttle` | SSH creds and you want transparent routing with no proxychains at all. TCP + DNS only, no ICMP. |
| `netsh portproxy` | `netsh` | Windows pivot, local admin, nothing uploadable, one TCP port. Persists in the registry — clean up. |

Show just one:

```bash
marktunnel plan --only ligolo --subnet 172.16.5.0/24
marktunnel plan --only chisel-socks,chisel-forward --forward-port 3389
```

---

## Commands

### `plan`

Emits every technique as a labelled block: the ATTACKER-side command, the
TARGET-side command, a one-line rationale, and the gotchas that actually cost
people time (the missing `ip route add` for ligolo; the `echo y |` plink needs
so it does not hang on the host-key prompt).

```bash
marktunnel plan --pivot 10.10.1.7 --subnet 172.16.5.0/24 \
                --port 1080 --chisel-port 8000 --ssh-user svc_backup
```

LHOST is auto-detected from `tun0`/`tap0` unless you pass `--lhost`.

### `proxychains`

```bash
marktunnel proxychains --port 1080              # show the diff, write nothing
marktunnel proxychains --port 1080 --write      # write it
marktunnel proxychains --port 1080 --write --force   # overwrite (backs up first)
marktunnel proxychains --check                  # validate what is already there
marktunnel proxychains --port 1080 --add socks5:127.0.0.1:1081   # chain two pivots
```

It detects the real config path (`/etc/proxychains4.conf`,
`/etc/proxychains.conf`, `/etc/proxychains-ng.conf`, …), always shows a unified
diff before touching anything, never overwrites without `--force`, and takes a
timestamped `.bak` when it does.

`--check` exits non-zero if the config is broken — e.g. no chain mode
uncommented, two chain modes uncommented, or the port in the file disagreeing
with the port your tunnel is actually on.

### `verify` — the differentiator

```bash
# is the proxy even alive and speaking SOCKS5?
marktunnel verify --port 1080

# can I reach one specific box through it?
marktunnel verify --port 1080 --target-host 172.16.5.10 --ports 445,3389,5985

# sweep the whole internal /24 through the tunnel
marktunnel verify --port 1080 --sweep 172.16.5.0/24 --threads 64 --timeout 3
```

A hand-rolled RFC 1928 SOCKS5 client performs the greeting and a real CONNECT,
then maps the reply byte honestly:

| Verdict | Meaning |
|---|---|
| `open` | CONNECT succeeded — the port is genuinely reachable through the tunnel |
| `refused` | SOCKS reply 0x05 — the target actively refused. Host is up, port is shut. |
| `filtered` | reply 0x03/0x04/0x06 — network/host unreachable or TTL expired |
| `closed` | reply 0x02 — the proxy's own ruleset blocked it |
| `proxy-error` | the **tunnel** is the problem, not the target |

`proxy-error` is deliberately a separate verdict: a dead tunnel is never
reported as a filtered target. If every probe comes back `proxy-error`, verify
says so explicitly rather than shrugging "no hosts found".

Hosts with three or more of 88/389/445/464/636/3268 open are flagged
**likely DC** — usually the box worth attacking first.

### `stage`

```bash
marktunnel stage
marktunnel stage --payload-dir /opt/pivots
```

Reports which builds (linux/windows, amd64/386, ligolo agent vs proxy) are
present or missing, with download URLs for the gaps, and exits non-zero when a
critical build is absent. Run it *before* the exam, not during it.

### `ifaces`

Parses `ip addr` / `ifconfig`, ranks interfaces as LHOST candidates (`tun0` and
`tap0` first), and shows which one would be used. There is no hardcoded
attacker IP anywhere in this tool.

---

## Non-interactive by design

Every feature is reachable without a prompt. The wizard is a convenience layer,
never the only path:

- if `stdin` is not a TTY, the wizard uses the default for every question and
  runs to completion;
- `--auto` forces that behaviour even on a TTY;
- colour auto-disables when stdout is not a TTY, or with `--no-color`, and all
  column widths are measured with ANSI escapes stripped so tables align either
  way;
- every subprocess call uses `shell=False` with an argument list, an explicit
  timeout, and `encoding="utf-8", errors="replace"` — and a timeout is reported
  as a timeout, never as an empty result.

So this works fine in a pipeline:

```bash
marktunnel plan --auto --no-color --subnet 172.16.5.0/24 > pivot-notes.txt
marktunnel verify --port 1080 --sweep 172.16.5.0/24 --no-color | tee sweep.log
```

Exit codes: `0` success, `1` a real negative (tunnel down, nothing found,
config invalid), `2` bad arguments, `130` interrupted.

---

## loot integration

If the sibling `loot/` module is importable, `--target` records every live
internal host you discover into `~/loot/<target>.json`, shared with markpeas,
LFIRecon and marksploit:

```bash
marktunnel verify --port 1080 --sweep 172.16.5.0/24 --target 10.10.11.5
```

The import is guarded — marktunnel works identically without it.

---

## Layout

```
marktunnel/
├── __init__.py       version
├── __main__.py       python -m marktunnel
├── cli.py            argparse, LHOST auto-detect, loot wiring
├── constants.py      ports, paths, tool metadata, rationale table
├── models.py         Iface, Technique, StagedTool, ProbeResult, State
├── display.py        colour, ANSI-aware padding, section/cmd_block/paired_block
├── netinfo.py        ip addr / ifconfig parsing, subnet maths, safe subprocess
├── techniques.py     the paired ATTACKER/TARGET command generator
├── proxychains.py    detect, render, validate, diff, backup, write
├── socks.py          RFC 1928 SOCKS5 client, probe + concurrent sweep
├── staging.py        ~/toolkit binary inventory
├── commands.py       subcommand implementations
└── wizard.py         guided mode (degrades to defaults when non-interactive)
```

---

## Scope

Written for authorised lab and certification use — the user's own OSCP prep,
HTB/PG machines, and engagements they have permission to test. It orchestrates
publicly documented, general-purpose tunnelling tools; point it only at
networks you are authorised to test.
