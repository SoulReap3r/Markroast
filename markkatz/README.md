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
```

If `-MimikatzPath` is omitted, markkatz looks for `mimikatz.exe` next to the
script, then on `PATH`.

## Options

| Flag | Purpose |
|------|---------|
| `-Wizard` | Interactive menu: choose LSASS / SAM / DPAPI / all, with a one-line explanation of each |
| `-Module <lsass\|sam\|dpapi\|all>` | Run non-interactively without the menu |
| `-Auto` | Force non-interactive (implied automatically when stdin isn't a terminal) |
| `-MimikatzPath <path>` | Path to `mimikatz.exe` |
| `-Json <path>` | Write parsed results (not raw mimikatz text) to a JSON file |
| `-Exam` | Trim low-signal output (hides SHA1 lines) |
| `-NoColor` | Disable ANSI colour |

## What each module pulls

| Module | mimikatz command | What you get |
|--------|-------------------|--------------|
| `lsass` | `sekurlsa::logonpasswords` | Per-user NTLM / SHA1 / cleartext password from live logon sessions. Cleartext needs WDigest/cached creds. |
| `sam` | `lsadump::sam` | Local account NTLM hashes from the SAM hive. Needs a local Administrator token. |
| `dpapi` | `sekurlsa::dpapi` | DPAPI master keys pulled straight from LSASS memory (no domain backup key needed) — feed the GUID/key into `dpapi::cred` to decrypt saved browser/wifi/RDP creds. |

Every run starts with `privilege::debug` to grab `SeDebugPrivilege` first.

## Summary — ranked next steps

Every run ends with a ranked summary, not just a dump:

- **Cleartext passwords** (highest value) → paired `crackmapexec`/`evil-winrm` one-liners per credential
- **NTLM hashes** (LSASS live sessions + local SAM) → pass-the-hash one-liners (`crackmapexec -H`, `impacket-psexec -hashes`)
- **DPAPI keys** → pointer to decrypt saved browser/wifi/RDP secrets with the recovered GUID + master key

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
