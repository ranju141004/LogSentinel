"""Export alerts and incident timelines to JSON / CSV with CSV formula-injection neutralization."""
from __future__ import annotations

import csv
import io
import json

ALERT_FIELDS = ["id", "rule_id", "title", "severity", "mitre_tactic", "mitre_technique", "src_ip", "username",
                "first_seen", "last_seen", "event_count", "status", "analyst_notes", "triage_notes"]
TIMELINE_FIELDS = ["ts", "log_source", "event_type", "src_ip", "username", "http_status", "message", "raw"]
_DANGEROUS = ("=", "+", "-", "@", "\t", "\r", "\n")


def sanitize_cell(value):
    """Neutralize spreadsheet formula injection (CWE-1236): prefix risky strings with a single quote."""
    if value is None:
        return ""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return value
    s = str(value)
    return "'" + s if s.startswith(_DANGEROUS) else s


def _to_csv(rows: list[dict], fields: list[str]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(fields)
    for r in rows:
        w.writerow([sanitize_cell(r.get(f)) for f in fields])
    return buf.getvalue()


def alerts_to_csv(alerts: list[dict]) -> str:
    return _to_csv(alerts, ALERT_FIELDS)


def alerts_to_json(alerts: list[dict]) -> str:
    return json.dumps(alerts, indent=2, default=str)


def build_timeline(alert: dict, evidence: list[dict]) -> list[dict]:
    return sorted(evidence, key=lambda e: (e["ts_epoch"], e.get("id", 0)))


def timeline_to_csv(evidence: list[dict]) -> str:
    return _to_csv(evidence, TIMELINE_FIELDS)


def incident_report_json(alert: dict, evidence: list[dict]) -> str:
    report = {"alert": alert, "timeline": [{k: e.get(k) for k in TIMELINE_FIELDS} for e in build_timeline(alert, evidence)]}
    return json.dumps(report, indent=2, default=str)


def incident_report_csv(alert: dict, evidence: list[dict]) -> str:
    return _to_csv([alert], ALERT_FIELDS) + "\n" + timeline_to_csv(build_timeline(alert, evidence))
