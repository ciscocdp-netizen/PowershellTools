# Computer account access review

Read-only Active Directory check of a **computer account**: the object itself, **access applied to it** (ACL on the computer and its OU), and **Kerberos delegation** on that object. Use it to see whether delegated or applied rights look problematic.

It does **not** retrieve passwords, hashes, tickets or certificates, change AD, or test access as the machine account.

Run it in **Windows PowerShell 5.1**. Live directory reads use LDAP/ADSI with the current Windows logon. `-SelfTest` needs no directory.

## Requirements

- Windows PowerShell 5.1 for a live run. `-SelfTest` also runs on PowerShell 7.
- GUI: Windows + WinForms. Keep `Invoke-ComputerAccountSecurityAssessment.Gui.ps1` beside the engine script.
- An account that can **read** the computer object and its security descriptor. The assessed computer does not need to be online.

## What each run checks

- Computer account configuration (UAC, SPNs, password age, shadow credentials)
- Security group membership
- Kerberos unconstrained / constrained / resource-based constrained delegation **on this object**
- Every write/control ACE on the **computer object** and its **OU**, with trustee names resolved
- Findings for unexpected trustees (helpdesk groups, Account Operators, Authenticated Users, individual users, RBCD). Domain Admins, Administrators, and SYSTEM are listed as expected and not flagged

## Usage

```powershell
# Windows GUI
.\Invoke-ComputerAccountSecurityAssessment.ps1 -Gui
.\Invoke-ComputerAccountSecurityAssessment.Gui.ps1

# Offline parser/helper smoke test (no AD)
.\Invoke-ComputerAccountSecurityAssessment.ps1 -SelfTest

# One account
.\Invoke-ComputerAccountSecurityAssessment.ps1 -Account 'MDDFHFM002VPM19$' -Domain 'OMI.COM'

# Bulk CSV
.\Invoke-ComputerAccountSecurityAssessment.ps1 -CsvPath .\samples\ComputerAccountAssessment.sample.csv `
    -OutputDirectory C:\Temp\MachineAssessment
```

## GUI

`Invoke-ComputerAccountSecurityAssessment.Gui.ps1` queues one or many computer names (type, paste, CSV, or Find AD).

- Domain, optional Directory DC (blank = current logon / discover), output folder, open HTML
- **Run queued assessment** starts `powershell.exe -File` so the window does not freeze
- Failure dialogs include the GUI version (must be **v4.1**). Copy **both** `.ps1` files
- Engine stdout and stderr are not redirected. Activity is `%TEMP%\casa-out-*.txt`

```powershell
.\Invoke-ComputerAccountSecurityAssessment.Gui.ps1 -SelfTest
```

## Output

Each run writes a timestamped folder with `Assessment.html` plus CSV tables. Open the HTML. **No findings is not proof the account is safe.** Partial / Error rows in Coverage are assessment gaps.

## Interpretation

- ACL rows are **candidate assignments**, not Windows effective-access. Deny ACEs, inheritance, and object type can change actual access.
- Unexpected GenericAll, WriteDACL, WriteOwner, Reset Password, `msDS-KeyCredentialLink`, or RBCD on the computer are the usual high-priority items.
- Privileged group membership (Domain Admins, Domain Controllers, Administrators, …) is still flagged when this computer is a member.

## Precautions

- Treat reports as sensitive incident evidence.
- Do not use this script to attempt authentication as the machine account or to dump secrets.
- Correlate with EDR and a separate IR workflow before making changes.

## Bugs fixed in this revision

- **LDAP found the domain but dropped objectSid.** DirectorySearcher often returns `objectSid` as a collection, not `[byte[]]`, so SID conversion failed after a successful bind. The engine now coerces SID bytes and, if needed, reads `objectSid` from the computer DN.
- **Applied AD access was hidden.** ACL scoring previously kept only ACEs whose trustee was already the computer or one of its groups, so delegated helpdesk / user / group control of the computer did not appear. The computer object and its OU now list every write/control trustee.
- **ADWS credential rejection.** Bind uses LDAP/ADSI first with the current Windows logon. ADWS is only a fallback.
- **GUI extra scans.** Events, domain-wide RBCD/gMSA, local Administrators, and certificate-template options are no longer on the form.
- **DC hostname indexing.** `'DC01.contoso.com'[0]` is `D`. Discovery now reads `HostName`/`Name` as whole strings.
- **`?#Requires` after a successful run.** The GUI strips leading UTF-8 BOMs; the engine file in git has none.
- **`'<' operator is reserved`.** The engine is 7-bit ASCII so Windows PowerShell 5.1 `-File` does not misread quotes.
- **GUI host crash on Run.** Stdout and stderr are not redirected; unhandled exceptions go to `%TEMP%\casa-gui-crash.log`.
- **`Unexpected attribute CmdletBinding`.** The engine binds CLI `$args` and `CASA_ENGINE_JSON` instead of `param()`.
