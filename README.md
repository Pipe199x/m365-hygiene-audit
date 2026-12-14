# M365 IT Hygiene Audit

A small, offline Python tool that checks a Microsoft 365 / Intune environment for the joiner-leaver and device-compliance gaps that most often cause security incidents in small organisations with dispersed teams.

It reads JSON exported from Microsoft Graph (plus an HR leavers list) and writes a one-page HTML report with a severity, a suggested action and an offboarding checklist for every finding. **Standard library only, runs locally: no personal data leaves the machine.**

> Built and tested on **synthetic, Graph-shaped sample data** (`sample_data/`, invented names on `example.org`). It has not yet been run against a live tenant.

**[View the sample report live](https://pipe199x.github.io/m365-hygiene-audit/)**

[![Sample report](docs/report.png)](https://pipe199x.github.io/m365-hygiene-audit/)

## Checks

| Check | Severity | Why it matters |
|---|---|---|
| Leaver still enabled | high | HR says the person left, but the Entra ID account can still sign in (offboarding) |
| No MFA registered | high | Active account without a strong authentication method |
| Non-compliant device | high | Intune `complianceState` is anything other than `compliant` |
| Unencrypted device | high | Disk encryption off: a lost laptop becomes a data breach |
| Inactive account | medium | No sign-in for 90+ days (or never): candidate for disabling |
| Stale device | medium | No Intune sync for 30+ days: lost, replaced or unmanaged |
| Outdated OS | medium | Below the minimum version set in `MIN_OS` (patching) |

Thresholds (`INACTIVE_DAYS`, `STALE_SYNC_DAYS`, `MIN_OS`) are constants at the top of `audit.py`.

## Run it

```bash
python test_audit.py                                   # self-check against sample_data
python audit.py --data sample_data --as-of 2026-12-14  # writes report.html
```

Exit code is `1` when any high-severity finding exists, so it can run as a scheduled task and alert on failure.

## Using real data (read-only)

Export these Graph endpoints to the file names below and point `--data` at that folder. Each needs only **read** permissions.

| File | Graph endpoint | Permission |
|---|---|---|
| `users.json` | `GET /v1.0/users?$select=displayName,userPrincipalName,accountEnabled,signInActivity` | `User.Read.All`, `AuditLog.Read.All` (sign-in activity needs Entra ID P1) |
| `mfa.json` | `GET /v1.0/reports/authenticationMethods/userRegistrationDetails` | `AuditLog.Read.All` |
| `devices.json` | `GET /v1.0/deviceManagement/managedDevices` | `DeviceManagementManagedDevices.Read.All` (needs Intune) |
| `leavers.csv` | From HR: `userPrincipalName,leaveDate` | n/a |

Both a raw Graph response (`{"value": [...]}`) and a plain JSON list work. Use raw Graph JSON (camelCase field names); SDK cmdlets like `Get-MgUser` return PascalCase objects that do not match. With the Microsoft Graph PowerShell SDK, for example:

```powershell
Connect-MgGraph -Scopes User.Read.All,AuditLog.Read.All,DeviceManagementManagedDevices.Read.All
Invoke-MgGraphRequest -Uri 'v1.0/users?$select=displayName,userPrincipalName,accountEnabled,signInActivity&$top=999' -OutputType Json | Out-File data/users.json -Encoding utf8
```

Limitation: the tool reads one response per file and does not follow `@odata.nextLink`, so tenants with more than one page of results need the pages merged first.

Keep real exports in `data/` (git-ignored) and never commit them.

## Design choices

- **Read-only and offline**: the tool never changes the tenant; actions stay with a human.
- **Privacy by design**: no network calls, no third-party packages, report stays on disk.
- **Reconciliation first**: comparing the HR record against system accounts catches what neither source shows alone.
