# markkatz

Credential-dump wizard that sits on top of the **real mimikatz.exe** engine and
turns its wall-of-text output into clean, per-user tables. markkatz doesn't
reimplement LSASS/SAM/DPAPI extraction — mimikatz already does that reliably —
it drives the engine and does the parsing, wizard UX, and formatting.

> **Requires an actual `mimikatz.exe` binary.** Authorized security testing,
> CTF, and OSCP/HTB lab environments only.

---

## Quick start

```powershell
# Guided mode -- picks the module for you, explains what each one needs
powershell -ep bypass -f markkatz.ps1 -Wizard

# Everything, non-interactively
powershell -ep bypass -f markkatz.ps1 -Auto -Module all

# One module, custom mimikatz path, save parsed results
powershell -ep bypass -f markkatz.ps1 -Module lsass -MimikatzPath C:\Tools\mimikatz\x64\mimikatz.exe -Json out.json

# Also auto-crack recovered NTLM hashes with hashcat, fold cracked passwords into the summary
powershell -ep bypass -f markkatz.ps1 -Auto -Wordlist rockyou.txt

# DCSync -- needs DA/replication rights on YOUR domain identity, NOT local admin
powershell -ep bypass -f markkatz.ps1 -Module dcsync -DcsyncUser krbtgt
```

If `-MimikatzPath` is omitted, markkatz looks for `mimikatz.exe` next to the
script, then on `PATH`.

## Options

| Flag | Purpose |
|------|---------|
| `-Wizard` | Interactive menu: choose LSASS / SAM / DPAPI / all / DCSync, with a one-line explanation of each |
| `-Module <lsass\|sam\|dpapi\|all\|dcsync>` | Run non-interactively without the menu |
| `-DcsyncUser <name>` | Account to sync (default `krbtgt`) when `-Module dcsync` |
| `-DcsyncAll` | Sync the whole domain instead of one account (large output) |
| `-Auto` | Force non-interactive (implied automatically when stdin isn't a terminal) |
| `-MimikatzPath <path>` | Path to `mimikatz.exe` |
| `-Json <path>` | Write parsed results (not raw mimikatz text) to a JSON file |
| `-Man` | Print the manual mimikatz/hashcat/transfer commands only; run nothing |
| `-Help`, `-h` | Print usage/options and exit; works standalone, no engine needed |
| `-Exam` | Trim low-signal output (hides SHA1 lines) |
| `-NoColor` | Disable ANSI colour |
| `-HashFile <path>` | Where to write recovered NTLM hashes (default `markkatz_hashes.txt` in cwd) |
| `-Wordlist <path>` | If hashcat is on `PATH`, auto-crack recovered hashes against this wordlist and show cracked passwords in the summary |
| `-UploadUrl <url>` | If hashcat *isn't* available locally, print a ready-to-paste `iwr -Method Put` command for the hash file pointing at this URL (e.g. your `markserve --upload` endpoint) |
| `-SkipChecks` | Skip the LSA Protection / Credential Guard / WDigest pre-checks |

## Pre-run environment checks

Before touching mimikatz, markkatz checks three things that otherwise produce
a confusing **zero-hit result that looks identical to "no creds cached":**

| Check | Registry / API | If enabled |
|-------|-----------------|------------|
| LSA Protection (RunAsPPL) | `HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\RunAsPPL` | sekurlsa can't open `lsass.exe` at all — needs mimikatz's signed driver (`!+` / `!processprotect`) or an offline `comsvcs.dll` minidump |
| Credential Guard | `LsaCfgFlags` / `Win32_DeviceGuard.SecurityServicesRunning` | LSASS secrets live in an isolated VBS container — **no mimikatz bypass exists**; look at DPAPI, files/registry, or Kerberos tickets instead |
| WDigest UseLogonCredential | `HKLM:\...\SecurityProviders\WDigest\UseLogonCredential` | If off (default since Win10/2012R2), cleartext won't show up even with a live session. If elevated and interactive, markkatz offers to flip it on for **future** logons |

Skip this pass with `-SkipChecks` if you already know the target's posture.

## Hash export + auto-crack

Any run that recovers NTLM hashes (LSASS or SAM) writes two files alongside
the JSON output:

- `markkatz_hashes.txt` — `user:ntlm`, ready for `hashcat -m 1000`
- `markkatz_hashes.pth.txt` — bare hash list, ready to paste into
  `crackmapexec smb <targets> -H (Get-Content markkatz_hashes.pth.txt)`

Pass `-Wordlist <path>` and, if `hashcat.exe` is on `PATH`, markkatz runs
`hashcat -m 1000` against the recovered hashes automatically and shows any
cracked cleartext password inline in the summary next to that hash.

## What each module pulls

| Module | mimikatz command | What you get |
|--------|-------------------|--------------|
| `lsass` | `sekurlsa::logonpasswords` | Per-user NTLM / SHA1 / cleartext password from live logon sessions. Cleartext needs WDigest/cached creds. |
| `sam` | `lsadump::sam` | Local account NTLM hashes from the SAM hive. Needs a local Administrator token. |
| `dpapi` | `sekurlsa::dpapi` | DPAPI master keys pulled straight from LSASS memory (no domain backup key needed) — feed the GUID/key into `dpapi::cred` to decrypt saved browser/wifi/RDP creds. |
| `dcsync` | `lsadump::dcsync /user:<name>` (or `/all /csv`) | Domain-wide account hashes via the MS-DRSR replication protocol. **Needs no local admin at all** — only requires *your domain identity* to have replication rights (Domain Admins/Enterprise Admins, or a delegated `Get-Changes`/`Get-Changes-All` grant) and network reach to a DC. `krbtgt` is golden-ticket material, flagged accordingly. |

`lsass`/`sam`/`dpapi`/`all` start with `privilege::debug` to grab `SeDebugPrivilege` first. `dcsync` skips that entirely — it never touches local LSASS memory, so the elevation checks and LSA Protection/Credential Guard/WDigest pre-checks are all skipped for it too, and a lightweight pre-check instead looks at whether your current token carries a Domain Admins/Enterprise Admins SID (well-known RID `-512`/`-519`). That check **cannot** see rights delegated directly via ACL without group membership — it's advance warning, not a hard gate, so DCSync still gets attempted either way.

## Summary — ranked next steps

Every run ends with a ranked summary, not just a dump:

- **Cleartext passwords** (highest value) → paired `crackmapexec`/`evil-winrm` one-liners per credential
- **NTLM hashes** (LSASS live sessions + local SAM) → pass-the-hash one-liners (`crackmapexec -H`, `impacket-psexec -hashes`)
- **DPAPI keys** → pointer to decrypt saved browser/wifi/RDP secrets with the recovered GUID + master key
- **DCSync hashes** → fold into the same pass-the-hash export/crack pipeline as SAM hashes, with `krbtgt` and `*Admin*` accounts flagged HIGH VALUE

If nothing came back, it tells you to try elevating (local admin / `SeDebugPrivilege`) and re-run instead of just silently reporting zero.

## Notes

- markkatz needs to run **elevated** (local Administrator) — it checks and
  warns if it isn't, since sekurlsa/lsadump both need `SeDebugPrivilege`.
- If parsing finds zero credentials, markkatz prints the first lines of the
  raw mimikatz output so you can see what it's actually returning (wrong
  architecture binary, blocked by AV, no cached sessions, etc.) rather than
  silently reporting "nothing found."
- Antivirus/EDR will very likely flag `mimikatz.exe` itself — that's expected
  and out of scope for this wrapper; bring your own evasion if the engagement
  needs it.
- Loot every NTLM/cleartext hit **before** you move laterally or escalate —
  they often unlock other machines.
