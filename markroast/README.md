# markroast

Kerberoasting wizard that sits on top of the **real Rubeus.exe** engine (GhostPack)
and turns its output into clean, ranked, hashcat-ready files. markroast doesn't
reimplement TGS ticket request/extraction — Rubeus already does that reliably —
it drives the engine and adds the part that actually saves time: **splitting
RC4 vs AES hashes into separate files**, since mixing encryption types in one
hashcat run silently wastes time on the mismatched hashes, plus a wizard, a
ranked summary, and optional auto-crack.

> **Requires an actual `Rubeus.exe` binary.** Authorized security testing,
> CTF, and OSCP/HTB lab environments only. Works as **any domain user** — no
> local admin needed, unlike markkatz.

---

## Quick start

```powershell
# Guided mode -- recon first, then pick a scope
powershell -ep bypass -f markroast.ps1 -Wizard

# Quiet recon: list Kerberoastable accounts, no tickets requested
powershell -ep bypass -f markroast.ps1 -Scope stats -RubeusPath C:\Tools\Rubeus.exe

# Roast everything, save results, auto-crack against a wordlist
powershell -ep bypass -f markroast.ps1 -Auto -Scope all -Wordlist rockyou.txt

# Roast one named account
powershell -ep bypass -f markroast.ps1 -Scope user -User svc_vmwaresso
```

If `-RubeusPath` is omitted, markroast looks for `Rubeus.exe` next to the
script, then on `PATH`.

## Options

| Flag | Purpose |
|------|---------|
| `-Wizard` | Interactive menu: stats-only / all / admincount=1 / single user |
| `-Scope <stats\|all\|admin\|user>` | Run non-interactively without the menu |
| `-User <samaccountname>` | Required when `-Scope user` |
| `-Auto` | Force non-interactive (implied automatically when stdin isn't a terminal) |
| `-RubeusPath <path>` | Path to `Rubeus.exe` |
| `-Json <path>` | Write results to a JSON file: `{ Accounts: [...], ModeFiles: {13100: "...", 19700: "..."}, UploadUrl: "..." }` — the `ModeFiles` map lets an orchestrator (e.g. markad) reconstruct the exact hashcat command per mode without re-deriving filenames itself |
| `-HashFile <base>` | Base name for exported hash files (default `markroast_hashes`) |
| `-Wordlist <path>` | If hashcat is on `PATH`, auto-crack every exported mode file and show cracked passwords in the summary |
| `-UploadUrl <url>` | If hashcat *isn't* available locally (the common case on a Windows target), print a ready-to-paste `iwr -Method Put` command per hash file pointing at this URL (e.g. your `markserve --upload` endpoint) instead of leaving the transfer step to you |
| `-Exam` | Trim low-signal output (hides PwdLastSet) |
| `-NoColor` | Disable ANSI colour |

## Scopes

| Scope | Rubeus command | Use when |
|-------|-----------------|----------|
| `stats` | `kerberoast /stats` | Always start here — free recon: how many accounts, what encryption types, when passwords were last set. No tickets requested, nothing logged as a ticket request. |
| `all` | `kerberoast /nowrap` | Broad sweep once you know it's worth it. |
| `admin` | `kerberoast /ldapfilter:admincount=1 /nowrap` | High-value accounts first — anything with `admincount=1` is protected/privileged. |
| `user` | `kerberoast /user:<name> /nowrap` | You already know the target (e.g. from `setspn -Q */*`). |

## Why the RC4/AES split matters

Rubeus returns whatever encryption type each account supports — often a mix
in the same run. Hashcat needs a **single mode per run** (`-m 13100` for RC4,
`-m 19600`/`-m 19700` for AES128/256); feed it a file with both and the
AES hashes just sit there un-cracked with no error. markroast:

- Detects each hash's real type from its `$krb5tgs$<N>$` prefix, not by
  trusting the account's advertised `Supported ETypes` (Windows Server 2019+
  DCs always return the account's actual max supported type regardless of
  what you ask for).
- Writes `markroast_hashes.m13100.txt`, `.m19700.txt`, etc. — one file per
  mode, only for modes that actually have hashes.
- Ranks **RC4 first** in the summary — it's orders of magnitude faster to
  crack than AES, so that's where cracking time should go first.

## Notes

- Kerberoasting needs **no privilege** — any authenticated domain account can
  request a TGS for any SPN account. That's the whole point of the attack,
  and why markroast doesn't do the elevation checks markkatz does.
- If parsing finds zero accounts, markroast prints the first lines of the
  raw Rubeus output so you can see what it's actually returning.
- `-Scope stats` costs nothing and reveals a lot before you commit to a full
  roast — password-age and encryption-type info narrows down which accounts
  are worth cracking before you even request a ticket.
- Complements [markkatz](../markkatz) — Kerberoasting needs no admin,
  markkatz's LSASS/SAM/DPAPI dumps need local admin. Use whichever fits your
  current access level.
