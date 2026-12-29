# PowershellTools

Collection of Windows administration scripts.

## Entra ID MFA reset

**[Reset-EntraMfa.ps1](Reset-EntraMfa.ps1)** resets MFA for Entra ID users: it removes registered authentication methods (except password), revokes sign-in sessions, and can issue a Temporary Access Pass.

- GUI on Windows; `-Console` menu for ISE; unattended `-UserPrincipalName` / `-CsvPath`
- Deletes the **default** method last (Graph will not delete it first)
- Phone, Authenticator, FIDO2, WHFB, TAP, platform credential, QR PIN, external MFA, hardware OATH
- CSV import, preview (`-Preview`), logging, result export
- `.\Reset-EntraMfa.ps1 -SelfTest` runs built-in regression tests without a tenant

See **[Reset-EntraMfa.md](Reset-EntraMfa.md)** for permissions, Entra roles, and CSV columns. Sample file: `samples/MfaReset.sample.csv`.

## Server inventory report

**[Get-ServerInventoryReport.ps1](Get-ServerInventoryReport.ps1)** combines AD computer reporting (UAC / last logon / password metadata, formatted Excel) with live ping, hardware, installed-software, and Windows-role inventory.

- Import a CSV of computer objects (full `Computers.csv` headers or a simple `Name` column)
- Choose the domain to query and which CSV column to key on (Name, DNSHostName, DN, ...)
- Or query Active Directory / pass computer names
- Output: Excel workbook from `ADComputerReportTemplateUAC.xlsx` plus CSV copies

See **[Get-ServerInventoryReport.md](Get-ServerInventoryReport.md)** for requirements, CSV columns, and examples. A tiny sample CSV is in `samples/Computers.sample.csv`.
