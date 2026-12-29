# Entra ID MFA Reset Tool

**[Reset-EntraMfa.ps1](Reset-EntraMfa.ps1)** removes a user's registered MFA and passwordless methods in Entra ID (except the password), optionally revokes sign-in sessions, and can issue a Temporary Access Pass so they can re-register.

It is PowerShell 5.1 / ISE compatible. On Windows it opens a WinForms GUI by default. Use `-Console` for the original-style menu, or pass `-UserPrincipalName` / `-CsvPath` for unattended runs.

## What it fixes

The original console script reported **Success even when the default MFA method was still registered**. Graph refuses to delete the default method until it is the last one remaining; the old `catch { }` swallowed that error.

| Problem | Result |
|---|---|
| Default method deleted first | Graph 400; method left in place while the script said Success |
| Silent `catch { }` on each delete | Partial failures looked like a full reset |
| Missing TAP, platform credential, QR PIN, external MFA, hardware OATH | Those methods survived the "reset" |
| `Revoke-MgUserSignInSession` without `User.RevokeSessions.All` or `Microsoft.Graph.Users.Actions` | Session revoke 403 / command not found |
| `Import-Csv` single data row in Windows PowerShell 5.1 | `.Count` / `[0]` treated the row as a scalar (or a string's first character) |
| Unordered `PSObject` hashtable | CSV column order jumped around |
| No preview, logging, or TAP | Helpdesk had to bounce between portals |

## Requirements

- Windows PowerShell 5.1+ (ISE is fine) or PowerShell 7+
- Microsoft.Graph modules (installed on first Connect if missing):
  - `Microsoft.Graph.Authentication`
  - `Microsoft.Graph.Users`
  - `Microsoft.Graph.Users.Actions`
  - `Microsoft.Graph.Identity.SignIns`
- Graph delegated permissions (admin consent):
  - `UserAuthenticationMethod.ReadWrite.All`
  - `User.Read.All`
  - `User.RevokeSessions.All`
- Entra role: **Authentication Administrator** (non-admins) or **Privileged Authentication Administrator** (including other admins)

## Usage

```powershell
# GUI (Windows)
.\Reset-EntraMfa.ps1

# Console menu (ISE / servers)
.\Reset-EntraMfa.ps1 -Console

# Preview a CSV without deleting anything
.\Reset-EntraMfa.ps1 -CsvPath .\samples\MfaReset.sample.csv -Preview

# Reset one user and issue a one-time TAP
.\Reset-EntraMfa.ps1 -UserPrincipalName jane@contoso.com -IssueTap -Force

# Built-in regression tests (no Graph tenant required)
.\Reset-EntraMfa.ps1 -SelfTest

# Offline UI rehearsal
.\Reset-EntraMfa.ps1 -DemoMode
```

## CSV import

Headers recognised (case-insensitive, first match wins):

`UserPrincipalName`, `UPN`, `Email`, `Mail`, `User`, `SignInName`, `Account`, `UserName`

If none of those exist, the **first column** is used and a warning is logged. Duplicate UPNs are merged. Lines starting with `#` are skipped. A one-row file is counted as one user (the PowerShell 5.1 pitfall).

See **[samples/MfaReset.sample.csv](samples/MfaReset.sample.csv)**.

## What gets removed

Password is never removed. Everything else Graph v1.0 (and hardware OATH on beta) can delete is removed, **default method last**:

Phone, Microsoft Authenticator, software OATH, FIDO2, email (SSPR), Windows Hello for Business, Temporary Access Pass, platform credential, QR code PIN, external MFA, hardware OATH.

Unknown `@odata.type` values are mapped to `/authentication/{type}Methods/{id}`.

## TAP

`-IssueTap` creates a TAP only after a **clean** reset (no remaining methods). Default lifetime is 60 minutes, one-time use. The pass is shown on screen, stored in the result CSV, and logged as a secret — delete the CSV when the user has signed in.

## Output

Each run writes:

- `MFA_Reset_yyyyMMdd_HHmmss.log` — activity log
- `MFA_Reset_Results_yyyyMMdd_HHmmss.csv` — one row per user (`Status`, methods removed/remaining, session revoke, TAP)

Default folder is Desktop, then My Documents, then `%TEMP%`. Override with `-OutputDirectory`.

Status values: `Success`, `Partial` (some methods could not be deleted), `Preview`, `Failed`.

## Safety

- Confirms before destructive resets unless `-Force`
- Refuses to reset the **signed-in operator** unless `-Force` (unattended) or `-AllowSelfReset` internally after confirmation
- Guest users: methods can be cleared; `revokeSignInSessions` does not apply to the home tenant
- Graph 429/503/409 are retried with backoff
- `-Preview` / `-WhatIf` / `-DryRun` only skip method deletes (logging and CSV still write)
