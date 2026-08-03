# markserve

**OSCP file-transfer hub.** Getting tools onto a target and loot back off it happens
roughly four times per box; across six exam boxes that is ~24 transfers, and every
fumbled one costs time you do not have. markserve makes that step boring.

Stdlib only, Python 3.9+. Authorised lab / exam use.

---

## What it does that `python3 -m http.server` cannot

| | `http.server` | markserve |
|---|---|---|
| serve files | yes | yes |
| **receive** files (exfil loot) | no | `PUT /name`, `POST /upload` |
| basic auth | no | `--auth user:pass` |
| path containment (symlink escape) | partial | realpath-checked on every request |
| transfer log for the report | no | timestamped, per-client, per-byte |
| TFTP | no | optional, stdlib sockets |
| the one-liner to paste on the target | no | `markserve cheatsheet` |

---

## Install

Nothing to install. Clone the folder and run it as a module:

```bash
cd modularisation_lab/markserve
python3 -m markserve --help
```

Optional convenience wrapper:

```bash
printf '#!/bin/sh\nexec python3 -m markserve "$@"\n' > ~/.local/bin/markserve
chmod +x ~/.local/bin/markserve
```

Point it at your curated payload directory:

```bash
export MARKSERVE_ROOT=~/toolkit      # default: ~/toolkit
```

---

## Subcommands

### `serve` — stand up the hub

```bash
markserve serve                                   # downloads only, port 8000
markserve serve --upload                          # + loot coming back
markserve serve --port 80 --upload --auth m:m     # authenticated
markserve serve --tftp --tftp-port 6969           # + TFTP (69 needs root)
markserve serve --bind 10.10.14.5 --duration 300  # bind one iface, stop after 5 min
```

On start it prints the URL with your **auto-detected** LHOST, the ready-to-paste
download commands for both target OSes, and then a live transfer feed:

```
2026-07-25 14:02:11  200  http →  10.10.10.5      /linpeas.sh  824512B
2026-07-25 14:07:48  201  http ←  10.10.10.5      loot.tar     2048000B
```

Uploads land in `~/loot/uploads/` (override with `--upload-dir`). Filenames from
the target are reduced to a single safe component — a hostile `../../etc/cron.d/x`
cannot escape.

### `cheatsheet` — the paste-ready one-liners

```bash
markserve cheatsheet                                   # everything
markserve cheatsheet --os windows                      # certutil / PS / bitsadmin / SMB / mshta
markserve cheatsheet --os linux --direction exfil      # getting loot back
markserve cheatsheet --file winPEASx64.exe --port 80
markserve cheatsheet --exam                            # one best command per technique
```

Covers, with LHOST/port already filled in:

* **Linux download** — wget, curl, `bash /dev/tcp`, python, php, perl, nc, base64 round-trip, tftp
* **Linux exfil** — curl POST/PUT/multipart, wget `--post-file`, nc, `/dev/tcp`, base64, scp
* **Windows download** — certutil, `Invoke-WebRequest`, `DownloadFile`, `DownloadString` (fileless),
  reflective `Assembly::Load`, bitsadmin, SMB copy / run-from-share, mshta, regsvr32, tftp
* **Windows exfil** — `WebClient.UploadFile`, `Invoke-RestMethod -Method Put`, `curl.exe -T`,
  `certreq -Post`, SMB copy back, certutil `-encode` base64, nc

### `smb` — impacket-smbserver, exactly right

```bash
markserve smb
markserve smb --share tools --auth m:m
```

Detects impacket (console script *or* importable module), then prints the
authenticated invocation first, because modern Windows blocks guest SMB2 auth to
unsigned servers — the single most common reason `impacket-smbserver share .`
"doesn't work". Also covers NTLMv2 capture and run-from-share.

### `inventory` — is the payload set actually there?

```bash
markserve inventory
markserve inventory --os windows
```

Checks for winPEAS (exe + bat), linpeas, chisel ×4 (linux/windows × 386/amd64),
PrintSpoofer, GodPotato, nc.exe, socat, static python, mimikatz, SharpHound,
pspy — and prints a source URL for everything missing, plus a bulk-fetch block.

### `log` — cite the transfer in your report

```bash
markserve log --tail 20
markserve log --client 10.10.10.5
```

Reads `~/loot/markserve-transfers.log` (tab-separated:
`when  proto  direction  client  path  bytes  status`), so the report can say
exactly when `winPEASx64.exe` landed on which host.

### `lhost` — what will it use as my IP?

```bash
markserve lhost
```

Lists every interface it can see and which one it picked. **No IP is hardcoded
anywhere in this tool.** Detection order: `--lhost` → `tun0`/`tun1`/`tap0`/`wg0`/…
→ the source address the kernel would use off-link (connected UDP socket, no
packets sent) → `127.0.0.1` with a warning.

---

## Design rules this tool follows

These are the bars the rest of the toolkit kept missing:

* **Non-interactive.** Every subcommand runs to completion from flags alone. There
  is no prompt loop and nothing reads stdin, so it works under `|`, `nohup`, cron,
  and in a pane you never focus.
* **subprocess discipline.** `shell=False`, argument lists, `encoding="utf-8"`,
  `errors="replace"`, an explicit `timeout` — and a timeout is reported as
  *"version check timed out"*, never as *"not installed"*. (This is the markpeas
  SUID bug: a 30s `find` that times out must not print "no SUID binaries found".)
* **Thread safety.** The HTTP server is threaded; the transfer log holds a lock
  around the file handle and the in-memory list. No shared mutable state without it.
* **Colour discipline.** Auto-off when piped or `--no-color`; all padding uses the
  ANSI-stripped width so coloured tables still line up.
* **No hardcoded values.** LHOST is detected, the toolkit root is configurable, and
  no target-specific string appears anywhere in the source.

## Layout

```
markserve/
├── README.md
├── requirements.txt
└── markserve/
    ├── __init__.py      version
    ├── __main__.py      python -m markserve
    ├── cli.py           argparse, subcommand dispatch
    ├── constants.py     defaults, payload inventory, SMB notes
    ├── models.py        ServeConfig / Transfer / InventoryItem
    ├── display.py       colour, section(), cmd_block(), table()
    ├── netinfo.py       LHOST + interface detection
    ├── httpd.py         hardened HTTP: containment, auth, upload
    ├── tftpd.py         RFC 1350 TFTP (RRQ always, WRQ opt-in)
    ├── translog.py      thread-safe transfer log
    ├── runner.py        serve orchestration + live feed + summary
    ├── cheatsheet.py    transfer one-liners, both OSes, both directions
    ├── inventory.py     payload set check
    └── smb.py           impacket detection + invocation
```

## Scope

Written for the author's own OSCP lab and exam preparation. Point it only at
systems you are authorised to test.
