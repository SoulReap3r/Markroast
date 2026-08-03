# markreport

**OSCP evidence capture and report generation.**

Candidates do not fail the OSCP because they cannot get shells. They fail
because the report is thin, the proof screenshot is missing, or the 24-hour
submission window closes with an unwritten document. Offensive Security awards
**zero points** for a machine whose flag has no screenshot showing the flag and
`ip a` / `ipconfig` **in the same frame** — even if you rooted it.

markreport is the evidence layer for the toolkit. It sits alongside
`markpeas`, `LFIRecon`, `marksploit` and `WebRecon`, absorbs their `~/loot/`
output, and turns the whole engagement into a submission-ready Markdown/PDF
report.

```
markpeas ─┐
LFIRecon ─┼─► ~/loot/<target>.json ─► markreport import ─┐
marksploit┘                                              ├─► report.md ─► report.pdf
                       markreport machine/proof/shot/step┘
```

---

## Install

Nothing to install. Python 3.9+, stdlib only for every core function.

```bash
cd modularisation_lab
python -m markreport --help
python -m markreport doctor     # check screenshot + PDF toolchain
```

Optional extras (see `requirements.txt`):

| Extra | Enables | Install |
| --- | --- | --- |
| `mss` | fast multi-monitor `markreport shot` | `pip install mss` |
| `pillow` | `PIL.ImageGrab` screenshot fallback | `pip install pillow` |
| `pandoc` + LaTeX | `markreport render --pdf` | `sudo apt install pandoc texlive-latex-recommended` |

If none are present markreport still works: it tells you exactly what to
install, and `shot --import` ingests screenshots you took elsewhere.

Optional shell alias:

```bash
alias markreport='python -m markreport'
```

---

## Where things live

```
~/markreport/                     # override with --root or $MARKREPORT_HOME
├── engagement.json               # the store (atomic, locked, schema-versioned)
├── evidence/
│   └── MS01_proof_20260725T211501Z.png
└── report.md / report.pdf
```

Evidence paths inside `report.md` are **relative**, so the whole `~/markreport`
directory can be zipped and moved and the images still resolve.

---

## The 24 hours of the exam — a worked walkthrough

### 00:00 — Set up before you touch a target

```bash
python -m markreport doctor
python -m markreport --wizard          # name, OSID, register all 6 machines
```

Or non-interactively:

```bash
mr() { python -m markreport "$@"; }

mr machine add -m MS01 -i 192.168.221.10 -T standalone --os "Ubuntu 20.04"
mr machine add -m MS02 -i 192.168.221.11 -T standalone
mr machine add -m MS03 -i 192.168.221.12 -T standalone
mr machine add -m MS01AD -i 192.168.221.20 -T ad -p 0     # AD hosts, points on the set
mr machine add -m MS02AD -i 192.168.221.21 -T ad -p 0
mr machine add -m DC01   -i 192.168.221.22 -T ad -p 40    # the 40-point AD set
mr status
```

> AD is scored as a 40-point *set* — all three hosts or nothing. Put the 40
> points on `DC01` and zero on the member servers so the scoreboard reflects
> reality rather than flattering you.

### 00:30 — Enumeration, logged as you go

Record the step **when you run it**, not at 22:00 from memory.

```bash
nmap -sC -sV -p- 192.168.221.10 -oN ms01_nmap.txt
mr step -m MS01 --phase enumeration \
        -c "nmap -sC -sV -p- 192.168.221.10" \
        --output-file ms01_nmap.txt \
        -n "Full TCP scan. 22/tcp OpenSSH 8.2, 80/tcp Apache 2.4.41."
mr machine status -m MS01 --set enumerated
```

`--output-file` reads a tee'd log directly and truncates to 4000 bytes
(`--max-output`) so the report stays readable.

### 02:15 — Foothold

```bash
mr step -m MS01 --phase exploitation \
        -c "curl -s 'http://192.168.221.10/upload.php' -F 'f=@shell.php'" \
        -n "Unauthenticated upload; no extension filtering. Yields www-data."
mr machine status -m MS01 --set foothold
```

### 02:40 — local.txt: the flag AND the screenshot

On the target shell, put the flag and your IP in one frame:

```
cat local.txt && ip a          # Linux
type local.txt & ipconfig      # Windows
```

Then, in the same order every time:

```bash
mr proof -m MS01 -k local.txt -v 8f14e45fceea167a5a36dedd4bea2543
mr shot  -m MS01 -t local                       # capture this screen now
# or, when the shell is on a VM and you screenshotted there:
mr shot  -m MS01 -t local --import ~/Pictures/ms01_local.png
```

`proof` deliberately shouts at you if no screenshot backs the flag. Any tag
containing `local` or `proof` satisfies the evidence check; the file is renamed
to `MS01_local_<UTC>.png` and SHA256'd on ingest.

### 04:00 — Privilege escalation, with markpeas feeding in

```bash
python markpeas/markpeas.py --exam          # writes ~/loot/192.168.221.10.json
mr import                                   # pulls its findings into MS01

mr step -m MS01 --phase privesc \
        -c "./pwnkit" \
        -o "# id\nuid=0(root) gid=0(root)" \
        -n "CVE-2021-4034 (PwnKit) against pkexec 0.105-26."
mr proof -m MS01 -k proof.txt -v 45c48cce2e2d7fbdea1afc51c7c6ad26
mr shot  -m MS01 -t proof
```

`import` matches loot files to machines by IP or hostname. Use
`--create-missing` to auto-register anything it finds that you have not.

### Every 2 hours — the "am I leaving points on the table" check

```bash
mr status
```

```
  MACHINE         IP               TYPE        PROGRESS            LOCAL   PROOF   SHOTS  PTS
  ──────────────────────────────────────────────────────────────────────────────────────────
  MS01            192.168.221.10   standalone  ██████████████████  YES     YES     2      20/20
  MS02            192.168.221.11   standalone  ████████████░░░░░░  NO-SS   —       0      10/20
  DC01            192.168.221.22   ad          ███░░░░░░░░░░░░░░░  —       —       0      0/40

  POINTS BANKED   30 / 100    REMAINING 70    PASS MARK 70
  [███████████████|███████████████████████████████████]  | = pass mark
  NEED 40 more point(s) to pass.

  !!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
  !! POINTS ON THE TABLE — these will be marked ZERO as-is:
  !!   MS02: local.txt recorded (8f14e45f…) but NO SCREENSHOT
  !!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
```

`NO-SS` is the killer: the flag is banked in your notes but will score nothing.
Fix it while the box is still up.

### 20:00 — Exam ends, reporting window begins

```bash
mr status --strict          # exits 1 while any gap remains
mr render -o ~/OSCP-Report.md --pdf
```

If pandoc is missing, markreport prints the exact command rather than failing:

```
  [!] pandoc not found on PATH — PDF not generated.
  ── then run exactly
    $ pandoc ~/OSCP-Report.md -o ~/OSCP-Report.pdf --from markdown+yaml_metadata_block+pipe_tables --resource-path ~/markreport --toc ...
```

### 22:00 — Review the rendered document

The report contains, per machine: scope table, proof-of-compromise table,
embedded screenshots, imported findings, phase-ordered reproduction steps with
commands and output, credentials, and an evidence-integrity appendix listing
every SHA256. Anything missing is rendered as an explicit
`> **EVIDENCE GAP:**` block — visible in the PDF, so you cannot skim past it.

Zip and submit:

```bash
cd ~ && 7z a OSCP-OS-XXXXX-Exam-Report.7z OSCP-Report.pdf markreport/evidence/
```

---

## Commands

| Command | Purpose |
| --- | --- |
| `machine add\|list\|status` | Register machines, set lifecycle stage |
| `proof` | Record a `local.txt` / `proof.txt` hash |
| `shot` | Capture or `--import` a screenshot, SHA256'd |
| `step` | Append a reproducible command + output + note |
| `note` | Free-text note against a machine |
| `import` | Pull `~/loot/*.json` from markpeas / LFIRecon / marksploit |
| `status` | Scoreboard, points banked vs remaining, evidence gaps |
| `render` | Markdown report, optionally PDF via pandoc |
| `doctor` | Screenshot backends and PDF toolchain check |

Lifecycle: `registered → enumerated → foothold → local.txt → privesc → proof.txt`.
Status is monotonic — recording an earlier phase never regresses a machine.

Scoring: standalone gives half points for `local.txt`, full for `proof.txt`;
an AD host scores only on `proof.txt`.

---

## Data integrity

markreport is a hardened rewrite of `loot/loot.py`. The specific problems it
does not reproduce:

| loot.py | markreport |
| --- | --- |
| `path.write_text(...)` on every event — Ctrl-C mid-write truncates the JSON | Serialise fully, `fsync`, then `os.replace` — atomic on POSIX and Windows |
| No locking, yet four tools write concurrently | Lock file around each read-modify-write, with stale-lock breaking |
| `except Exception: pass` on load — a corrupt store is silently replaced by an empty one | Corrupt store is copied to `<file>.corrupt.<UTC>` and reported loudly on stderr |
| `f"{target}.json"` — a URL target produces an illegal Windows path; `../` traverses | `safe_name()` strips traversal, illegal characters, and Windows reserved device names |
| Dedup on a single field (`value`) — the same password on two hosts collapses to one | Composite dedup keys: `(machine, kind)`, `(tool, source, key, value)`, `(machine, phase, command, note)`, `(machine, sha256, tag)` |
| No schema field | `schema_version` with a migration hook |
| Credentials printed in cleartext into a tee'd transcript | Masked by default; `--show-creds` to reveal |

Other guarantees:

- Never prompts when stdin/stdout is not a TTY, or with `--auto`.
- Colour auto-disables when piped or under `NO_COLOR`; padding is ANSI-aware.
- Timestamps are absolute UTC ISO-8601 (`2026-07-25T21:15:01Z`), never relative.
- `Ctrl-C` cannot leave a partial store.

---

## Programmatic use

```python
from markreport import Engagement, scoreboard

eng = Engagement()
eng.add_machine("MS01", "192.168.221.10", "standalone")
eng.add_step("MS01", "nmap -p- 192.168.221.10", note="Full scan", phase="enumeration")
eng.add_proof("MS01", "proof.txt", "45c48cce2e2d7fbdea1afc51c7c6ad26")
print(scoreboard(eng)["banked"])
```

Every mutator opens its own atomic, locked transaction, so it is safe to call
from another tool while `markreport status` is running.

---

## Scope

Built for authorised lab and certification work — the user's own OSCP prep and
exam report. Do not point it at systems you are not authorised to test.
