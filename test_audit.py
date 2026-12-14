"""Self-check: python test_audit.py (asserts each check against sample_data)."""
from datetime import date

from audit import render, run

F = run("sample_data", date(2026, 12, 14))
got = {(f["check"], f["subject"]) for f in F}


def subjects(check):
    return {s for c, s in got if c == check}


assert subjects("Leaver still enabled") == {"ben.okafor@example.org", "james.wright@example.org"}  # chloe disabled: OK
assert subjects("Inactive account") == {"dmytro.koval@example.org", "farid.haddad@example.org"}
assert subjects("No MFA registered") == {"elena.petrova@example.org", "farid.haddad@example.org", "reception@example.org"}
assert subjects("Non-compliant device") == {"LT-003 (dmytro.koval@example.org)", "MB-005 (grace.osei@example.org)"}
assert subjects("Unencrypted device") == {"LT-003 (dmytro.koval@example.org)", "LT-008 (karin.visser@example.org)"}
assert subjects("Stale device") == {"LT-003 (dmytro.koval@example.org)", "LT-002 (ben.okafor@example.org)",
                                    "PH-007 (iryna.bondar@example.org)"}
assert subjects("Outdated OS") == {"LT-003 (dmytro.koval@example.org)", "MB-005 (grace.osei@example.org)",
                                   "PH-007 (iryna.bondar@example.org)"}
assert F[0]["severity"] == "high" and F[-1]["severity"] == "medium"  # high first
assert "<script" not in render([{"severity": "high", "check": "x", "subject": "<script>", "detail": "",
                                 "action": ""}], date(2026, 12, 14))  # HTML escaped
print(f"OK: {len(F)} findings, all checks pass")
