"""M365 IT hygiene audit: offboarding, access and device-compliance checks.

Reads Microsoft Graph-shaped JSON exports plus an HR leavers CSV and writes a
self-contained HTML report. Standard library only; runs fully offline, so no
personal data leaves the machine.

Usage: python audit.py --data sample_data [--as-of 2026-12-14] [--out report.html]
Exit code: 1 if any high-severity finding, else 0 (fits scheduled runs).
"""
import argparse
import csv
import html
import json
import sys
from datetime import date, datetime
from pathlib import Path

INACTIVE_DAYS = 90
STALE_SYNC_DAYS = 30
# Minimum OS versions; tune to your own patch policy.
MIN_OS = {"Windows": "10.0.22631", "iOS": "17.0", "macOS": "14.0", "Android": "13"}


def load_json(path):
    data = json.loads(Path(path).read_text(encoding="utf-8-sig"))  # tolerate PowerShell's BOM
    return data["value"] if isinstance(data, dict) else data  # Graph wraps lists in "value"


def parse_dt(s):
    return datetime.fromisoformat(s.replace("Z", "+00:00")).date() if s else None


def version_tuple(v):
    return tuple(int(p) for p in v.split(".") if p.isdigit())


def finding(sev, check, subject, detail, action):
    return {"severity": sev, "check": check, "subject": subject, "detail": detail, "action": action}


def check_users(users, mfa, leavers, as_of):
    out = []
    by_upn = {u["userPrincipalName"].lower(): u for u in users}
    for upn, left in leavers.items():
        u = by_upn.get(upn)
        if u and u.get("accountEnabled"):
            out.append(finding("high", "Leaver still enabled", upn,
                               f"Left on {left}, account still enabled",
                               "Run the offboarding checklist below"))
    mfa_ok = {m["userPrincipalName"].lower(): m.get("isMfaRegistered") for m in mfa}
    for upn, u in by_upn.items():
        if not u.get("accountEnabled") or upn in leavers:
            continue  # disabled, or already reported as a leaver
        last = parse_dt((u.get("signInActivity") or {}).get("lastSignInDateTime"))
        if last is None or (as_of - last).days > INACTIVE_DAYS:
            out.append(finding("medium", "Inactive account", upn,
                               f"Last sign-in: {last or 'never'}",
                               "Confirm with the line manager; disable if no longer needed"))
        if not mfa_ok.get(upn):
            out.append(finding("high", "No MFA registered", upn,
                               "No strong authentication method registered",
                               "Require MFA registration at next sign-in"))
    return out


def check_devices(devices, as_of):
    out = []
    for d in devices:
        name = f'{d["deviceName"]} ({d.get("userPrincipalName") or "unassigned"})'
        if d.get("complianceState") != "compliant":
            out.append(finding("high", "Non-compliant device", name,
                               f'complianceState = {d.get("complianceState")}',
                               "Review failing policies in Intune; block access until fixed"))
        if not d.get("isEncrypted"):
            out.append(finding("high", "Unencrypted device", name,
                               "Disk encryption off", "Enforce BitLocker/FileVault via policy"))
        last = parse_dt(d.get("lastSyncDateTime"))
        if last is None or (as_of - last).days > STALE_SYNC_DAYS:
            out.append(finding("medium", "Stale device", name, f"Last Intune sync: {last}",
                               "Contact the user; retire the device if lost or replaced"))
        minimum = MIN_OS.get(d.get("operatingSystem"))
        if minimum and version_tuple(d.get("osVersion", "0")) < version_tuple(minimum):
            out.append(finding("medium", "Outdated OS", name,
                               f'{d["operatingSystem"]} {d.get("osVersion")} < {minimum}',
                               "Schedule update/patch"))
    return out


OFFBOARDING = ["Block sign-in and revoke sessions", "Reset password and remove MFA methods",
               "Remove from groups, Teams and shared mailboxes", "Transfer OneDrive/mailbox ownership",
               "Wipe or retire Intune devices and collect equipment", "Remove licences after the retention period"]


def render(findings, as_of, source="input data"):
    rows = "".join(
        f'<tr class="{f["severity"]}"><td>{f["severity"]}</td><td>{html.escape(f["check"])}</td>'
        f'<td>{html.escape(f["subject"])}</td><td>{html.escape(f["detail"])}</td>'
        f'<td>{html.escape(f["action"])}</td></tr>' for f in findings)
    high = sum(f["severity"] == "high" for f in findings)
    checklist = "".join(f"<li>{s}</li>" for s in OFFBOARDING)
    return f"""<!doctype html><meta charset="utf-8"><title>M365 hygiene audit</title>
<style>body{{font:14px system-ui;margin:2rem;max-width:1100px}}table{{border-collapse:collapse;width:100%}}
td,th{{border:1px solid #ccc;padding:6px;text-align:left}}tr.high td:first-child{{color:#b00;font-weight:bold}}
tr.medium td:first-child{{color:#a60}}</style>
<h1>M365 IT hygiene audit</h1><p>As of {as_of}: {len(findings)} findings, {high} high severity.
Source: {html.escape(source)}.</p>
<table><tr><th>Severity</th><th>Check</th><th>Subject</th><th>Detail</th><th>Action</th></tr>{rows}</table>
<h2>Offboarding checklist (for each leaver still enabled)</h2><ol>{checklist}</ol>"""


def run(data_dir, as_of):
    d = Path(data_dir)
    with open(d / "leavers.csv", encoding="utf-8-sig", newline="") as f:  # Excel/PowerShell BOM-safe
        leavers = {r["userPrincipalName"].lower(): r["leaveDate"] for r in csv.DictReader(f)}
    findings = (check_users(load_json(d / "users.json"), load_json(d / "mfa.json"), leavers, as_of)
                + check_devices(load_json(d / "devices.json"), as_of))
    return sorted(findings, key=lambda f: (f["severity"] != "high", f["check"], f["subject"]))


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--data", required=True)
    p.add_argument("--as-of", type=date.fromisoformat, default=date.today())
    p.add_argument("--out", default="report.html")
    p.add_argument("--source", help="label shown in the report (default: the --data path)")
    a = p.parse_args()
    findings = run(a.data, a.as_of)
    Path(a.out).write_text(render(findings, a.as_of, a.source or a.data), encoding="utf-8")
    for f in findings:
        print(f'{f["severity"]:6} {f["check"]:22} {f["subject"]}')
    print(f"Report written to {a.out}")
    sys.exit(1 if any(f["severity"] == "high" for f in findings) else 0)


if __name__ == "__main__":
    main()
