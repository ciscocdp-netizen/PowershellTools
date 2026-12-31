# Computer account security assessment

Read-only Active Directory **computer identity** assessment for incident response. The script inventories configuration, group membership, candidate writable directory ACLs, delegation / gMSA relationships, domain context, and optional Security events. It does **not** retrieve passwords, hashes, tickets or certificates, change AD, or test access as the machine account.

Run it in **Windows PowerShell 5.1** with the RSAT **ActiveDirectory** module. `-SelfTest` needs no directory and is safe anywhere the parser runs.

## Requirements

- Windows PowerShell 5.1 (live AD/event queries). Helper `-SelfTest` also runs on PowerShell 7.
- GUI: Windows + WinForms. Run `powershell.exe -STA` if the window does not appear. Keep `Invoke-ComputerAccountSecurityAssessment.Gui.ps1` beside the engine script.
- RSAT **ActiveDirectory PowerShell module** (`Get-Module -ListAvailable ActiveDirectory` in **powershell.exe** 5.1). AD Users and Computers (dsa.msc) can be installed without this module. Server: `Install-WindowsFeature RSAT-AD-PowerShell`.
- An account that can **read** the target domain (and, if requested, Security logs / local Administrators via CIM/WMI)

## Usage

```powershell
# Windows GUI — queue one or many accounts (CSV, paste, or AD search)
.\Invoke-ComputerAccountSecurityAssessment.ps1 -Gui
.\Invoke-ComputerAccountSecurityAssessment.Gui.ps1

# Interactive prompts
.\Invoke-ComputerAccountSecurityAssessment.ps1

# Offline parser/helper smoke test (no AD)
.\Invoke-ComputerAccountSecurityAssessment.ps1 -SelfTest -OpenReport

# Single account (SAM, DNS name, SID, GUID, DN, DOMAIN\SAM, or UPN)
.\Invoke-ComputerAccountSecurityAssessment.ps1 -Account 'GPDCCTM003VPM16$' -Domain 'dev.example.com'
.\Invoke-ComputerAccountSecurityAssessment.ps1 -Account 'app01.dev.example.com' -Domain 'dev.example.com'

# Events on named hosts (authorized DCs / destination servers only)
.\Invoke-ComputerAccountSecurityAssessment.ps1 -Account 'GPDCCTM003VPM16$' -Domain 'dev.example.com' `
    -IncludeEvents -EventHours 48 -EventComputer 'dc01.dev.example.com','server01.dev.example.com'

# Bulk CSV (Account, or Name / SamAccountName / ComputerName / DNSHostName)
.\Invoke-ComputerAccountSecurityAssessment.ps1 -CsvPath .\samples\ComputerAccountAssessment.sample.csv `
    -OutputDirectory C:\Temp\MachineAssessment
```

Optional switches: `-IncludeCertificateTemplates`, `-IncludeDomainWideScan` (domain-wide RBCD, gMSA, and OU/GPO ACLs — off by default because it can take minutes), `-AclSearchBase <DN>`, `-LocalAdminComputer <host>`, `-ExpectedSourceIP <ip>`, `-OpenReport`.

## GUI

`Invoke-ComputerAccountSecurityAssessment.Gui.ps1` is a WinForms queue for **one or many** computer accounts.

- Add a single name, paste a list, import CSV (`Account` / `Name` / `SamAccountName` / `ComputerName` / `DNSHostName`), or **Find AD**
- Domain, **Directory DC** (a domain controller with ADWS, not the assessed computer; blank = discover), output folder, Security events, certificate-template ACLs, optional domain-wide RBCD/gMSA/OU-GPO ACL scan (off by default), local Administrators hosts, and ACL search bases. If the specified DC is down or is the target host, the engine discovers another DC and continues directory analysis. The assessed computer does not need to be online.
- **Run queued assessment** starts Windows PowerShell 5.1 as a child process so the window does not freeze
- Progress follows `[n/N] Assessing` lines from the engine; **Cancel** kills the child process
- Engine stdout is not redirected. Stderr is read after the child exits (CLIXML is decoded). Activity comes from `%TEMP%\casa-out-*.txt`. If the GUI process itself dies, `%TEMP%\casa-gui-crash.log` has the exception
- The child is `powershell.exe -File <engine.ps1>` with **no extra bound parameters**. The GUI writes `%TEMP%\casa-args-*.json` and sets `CASA_ENGINE_JSON`. It also strips UTF-8 BOM prefixes from the engine file (`?#Requires` is a BOM). Failure dialogs include the GUI version (must be **v2.9**). Copy **both** `.ps1` files. A single-account run skips domain-wide RBCD, gMSA, and OU/GPO ACL enumeration unless that checkbox is on; the activity log shows `[HH:mm:ss]` stage lines so a long query is visible. The engine file is 7-bit ASCII: Windows PowerShell 5.1 `-File` without a BOM reads ANSI, and a UTF-8 em-dash byte `0x94` is a closing quote in that encoding.
- Double-click a finished row (or the context menu) to open `Assessment.html`. Ctrl+Enter runs the queue
- Distinguished names in ACL search bases and CSV are kept intact (not split on commas)
- `-SelfTest` on the GUI script checks queue/CSV/argument helpers and does not open a window

```powershell
.\Invoke-ComputerAccountSecurityAssessment.Gui.ps1 -SelfTest
```

## Output

Each run writes a timestamped folder under `MachineAccountAssessment` (or `-OutputDirectory`):

| File | Contents |
|------|----------|
| `Assessment.html` | Prioritized findings, coverage, configuration, memberships, ACL evidence, relationships, domain context, events |
| `Findings.csv` / `Coverage.csv` / … | The same tables, formula-injection escaped |
| `Assessment-Summary.csv` | One row per account in a bulk run |

Open `Assessment.html`. **No findings is not proof the account is safe.** Partial / Error / Not run rows in Coverage are assessment gaps.

## Interpretation

- ACL rows are **candidate assignments**, not Windows effective-access. Deny ACEs, inheritance, object type, SID history, SELF, and resource-domain groups can change actual access.
- Privileged group hits (Domain Admins, Domain Controllers, Enterprise Admins, Administrators, …) are review priorities. Domain Controllers membership on a non-DC is treated as Critical.
- `msDS-KeyCredentialLink` populated is flagged as shadow-credential evidence to validate (WHFB / WHfB keys can be legitimate).
- Event 4769 success is not proof a resource was accessed. IP “outside baseline” requires an analyst-supplied `-ExpectedSourceIP` list.

## Precautions

- Treat reports as sensitive incident evidence.
- Query only **authorized** DCs and destination hosts (`-EventComputer`, `-LocalAdminComputer`, `-AclSearchBase`).
- Do not use this script to attempt authentication as the machine account or to dump secrets.
- Correlate with EDR, directory replication, and a separate IR workflow before making changes.

## Bugs fixed in this revision

- **DC hostname indexing.** `'DC01.contoso.com'[0]` is `D`. Discovery now reads `HostName`/`Name` as whole strings.
- **DNS / GUID / UPN identities.** FQDNs no longer get `$` appended; GUIDs (with braces) and DNs are not treated as SAM names. `CN=APP01` without a comma is not a DN.
- **Invalid AD property names** abort the whole `Get-ADComputer` call. Unknown names are dropped and retried (same class of bug as `badPwdTime` vs `badPasswordTime`).
- **`nTSecurityDescriptor` as byte[] / SDDL** is converted instead of scoring every object as unread.
- **`-ResultSetSize` throws** when a query exceeds the cap. Scans now use `Select-Object -First` and record **Partial**.
- **`IPAddress.TryParse([ref]$null)`** is typed so `-ExpectedSourceIP` and event IP baselines do not fail to bind.
- **Output path on a non-filesystem provider** (for example `AD:`) no longer becomes `AD:\MachineAccountAssessment`.
- **Event XPath** is built as an `XmlDocument` so `<=` is escaped correctly; ticket encryption types accept `0x17`, `0x00000017`, and `23`.
- **Host lists** are unique case-insensitively. **CSV** accepts `Name` / `SamAccountName` / `ComputerName` as Account.
- **Well-known low-privilege SIDs** (Everyone, Authenticated Users, Users, Pre-Windows 2000 Compatible Access, Domain Computers) stay in ACL evidence but do not flood findings.
- **Domain Controllers (RID 516)** membership is Critical for non-DCs. **RODC** UAC and **KeyCredentialLink** are collected. Forest-root groups use `Get-ADForest`.
- **UAC bits** back `TrustedForDelegation` / `Enabled` when those calculated properties are missing.
- **GUI host crash on Run.** Copying the engine's stdout/stderr on a PowerShell `.NET` thread with `$ErrorActionPreference = 'Stop'` terminated the window with no error. Stdout is no longer redirected; stderr is copied in C#; unhandled exceptions go to `%TEMP%\casa-gui-crash.log`.
- **GUI `Unexpected attribute CmdletBinding`.** On the IR host, 5.1 `ParseFile` and `-File` reject `param()` in the engine script even when the GUI companion's `param()` works. The engine now binds CLI `$args` and `CASA_ENGINE_JSON` instead of `param()`.
- **`?#Requires` after a successful run.** A UTF-8 BOM (sometimes two) before `#Requires` is executed as a command. The GUI strips leading BOMs; the engine file in git has none.
- **Single-account run hung for minutes.** Domain-wide RBCD, gMSA, and OU/GPO ACL scans (`nTSecurityDescriptor` on up to 1000 objects, plus unindexed RBCD LDAP) ran on every assessment. They are now opt-in (`-IncludeDomainWideScan` / GUI checkbox). Stage lines go to the activity log. CIM local-admin queries time out after 8 seconds.
- **`'<' operator is reserved` after v2.6.** UTF-8 em-dashes in stage lines were read as ANSI by `powershell.exe -File` (no BOM). Byte `0x94` closed a string, so XPath `<=` and later `|` parsed as operators. The engine is ASCII-only; event XPath is concatenated single-quoted strings.
- **Assessment interrupted: Unable to contact the server (ADWS).** Directory analysis does not need the assessed computer online. A specified Directory DC that is down, or that is the target host, is skipped; the engine discovers another DC with ADWS and continues.
- **`The server has rejected the client credentials` on the LOGONSERVER NetBIOS name.** `Get-ADDomain -Server AZOMIVP2202` can fail Kerberos/NTLM to ADWS while `AZOMIVP2202.OMI.COM` or no `-Server` works. The engine now retries the FQDN, the DNS domain name, the default logon domain, then DC locator, and writes every attempt to the activity log.
