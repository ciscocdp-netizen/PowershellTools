# PowershellTools

Collection of Windows administration scripts.

## Expiring client secrets report

**[Get-ExpiringClientSecrets.ps1](Get-ExpiringClientSecrets.ps1)** scans Microsoft Entra ID app registrations for expiring OAuth client secrets (SAML / OIDC signing certificates are excluded), resolves application owners, and emails a branded HTML summary with Excel or CSV attachments.

- Header uses the Owens & Minor logo from `assets/owens-minor-logo.png` (CID-embedded, no external image host)
- Email body lists OAuth client secrets that expire in the next 10 days, then those that expired in the last 10 days
- Older expired secrets stay in a separate workbook (not in the email body)
- Preview locally with `.\Get-ExpiringClientSecrets.ps1 -DemoMode -SkipEmail`

Fill in the app registration `ClientId` / `ClientSecret` (or set `EXPIRING_SECRETS_CLIENT_ID` and `EXPIRING_SECRETS_CLIENT_SECRET`) before a production run. Do not commit secrets.

## Server inventory report

**[Get-ServerInventoryReport.ps1](Get-ServerInventoryReport.ps1)** combines AD computer reporting (UAC / last logon / password metadata, formatted Excel) with live ping, hardware, installed-software, and Windows-role inventory.

- Import a CSV of computer objects (full `Computers.csv` headers or a simple `Name` column)
- Choose the domain to query and which CSV column to key on (Name, DNSHostName, DN, ...)
- Or query Active Directory / pass computer names
- Output: Excel workbook from `ADComputerReportTemplateUAC.xlsx` plus CSV copies

See **[Get-ServerInventoryReport.md](Get-ServerInventoryReport.md)** for requirements, CSV columns, and examples. A tiny sample CSV is in `samples/Computers.sample.csv`.
