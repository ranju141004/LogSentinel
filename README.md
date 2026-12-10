# 🛡️ LogSentinel — Mini-SIEM & Log Detection Engine

A compact, production-structured SIEM built in **pure Python 3.12** (stdlib `sqlite3`/`re`/`ipaddress` + PyYAML, FastAPI, Streamlit, pandas).
It ingests SSH, web-server and Windows Security logs, normalizes them, runs **Sigma-style YAML detections** with a
**stateful sliding-window correlation engine**, and gives analysts a Streamlit SOC workbench plus a REST API.

> Designed for locked-down Windows hosts: **no scikit-learn, scipy, lxml or SQLAlchemy**, so no blocked C-extension DLLs.

## Architecture

```
 raw logs ──► parser.py ──► db.py (SQLite: events, alerts) ──► detector.py ──► alerts (upsert, deduped)
 (auth.log,   normalize,      indexed, parameterized           rules/*.yaml        │
  access.log, sanitize,                                        signature /         ▼
  Win CSV/JSON) validate IP                                    threshold /    Streamlit (app.py)
                                                               sequence       FastAPI  (api/main.py)
 simulator.py ─► synthetic attack chains ─────────────────────►               exporter.py (JSON/CSV)
```

## Quick start (Windows PowerShell)

```powershell
cd LogSentinel
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m pytest -q
python -m streamlit run app.py
# API (optional):
$env:LOGSENTINEL_API_KEY = "change-me"
python -m uvicorn api.main:app --port 8000
```

Then click **Load Sample Logs** or **Run Live Attack Simulation** in the sidebar.

## MITRE ATT&CK coverage

| Rule | Detection | Type | Severity | Tactic | Technique |
|------|-----------|------|----------|--------|-----------|
| RULE-001 | SSH/Logon brute force burst (5+ fails / 60 s / IP) | threshold | HIGH | Credential Access | T1110.001 |
| RULE-002 | Brute force → successful login (3+ fails then success / 300 s) | sequence | CRITICAL | Initial Access | T1078 |
| RULE-003 | sudo-to-root shell / su / setuid / shadow access | signature | HIGH | Privilege Escalation | T1548.003 |
| RULE-004 | SQL injection payload in URI | signature | HIGH | Initial Access | T1190 |
| RULE-005 | Directory / path traversal (incl. URL-encoded) | signature | MEDIUM | Discovery | T1083 |
| RULE-006 | Web enumeration / scanner burst (15+ 404s / 60 s) | threshold | MEDIUM | Reconnaissance | T1595.002 |

## Design highlights

- **Rule engine:** three rule types (`signature`, `threshold`, `sequence`) defined in YAML; schema-validated at load; regexes tested against raw **and double-URL-decoded** values to defeat encoding evasion.
- **Correlation:** per-(rule, key) deques give true sliding windows; cooldowns collapse a 100-line burst into **one** alert instead of alert storms.
- **False-positive control:** IP/CIDR allowlist (`suppression:`), signature grouping, analyst `FALSE_POSITIVE` status, and per-rule tuning notes.
- **Idempotent ingestion:** content fingerprints + `dedupe_key` upserts mean re-uploading a file never duplicates events or alerts, and never overwrites analyst status/notes.
- **Secure by design:** parameterized SQL only, control-character scrubbing, size limits, constant-time API-key compare, CSV formula-injection neutralization, no `unsafe_allow_html`. See `THREAT_MODEL.md`.

## REST API (header `X-API-Key`)

| Method | Path | Purpose |
|--------|------|---------|
| POST | `/ingest` | `{"log_text": "...", "year": 2026}` → parse + detect |
| POST | `/simulate` | generate and ingest an attack scenario |
| GET | `/events?q=&src_ip=&log_source=&start=&end=&limit=` | search normalized events |
| GET | `/alerts?severity=&status=` | triage queue |
| PATCH | `/alerts/{id}` | `{"status": "INVESTIGATING", "analyst_notes": "..."}` |
| GET | `/export?kind=alerts\|timeline&format=json\|csv&alert_id=` | incident export |

```powershell
curl.exe -H "X-API-Key: change-me" -X POST http://127.0.0.1:8000/simulate
```

## Adding a rule

Append to `rules/default_rules.yaml` (needs `rule_id, title, severity, mitre_tactic, mitre_technique, type, match, pattern, analyst_triage_notes`). Click *Load Sample Logs* again — detection re-runs over stored events.

## Limitations / next steps

Batch detection re-scans stored events per ingest (fine to ~10^6 events; stream/incremental windows next); single-node SQLite; syslog timestamps lack a year (defaults to current UTC year, overridable); add GeoIP enrichment, Sigma import and SOAR hooks.

## Resume bullets

- Built **LogSentinel**, a Python mini-SIEM with a YAML (Sigma-style) detection-as-code engine covering 6 MITRE ATT&CK techniques across SSH, web and Windows logs; stateful sliding-window correlation detects brute-force → account-compromise → privilege-escalation chains.
- Engineered an alert-fatigue reduction layer (cooldown grouping, IP/CIDR allowlisting, idempotent upserts) that collapses multi-hundred-event bursts into single actionable alerts.
- Delivered a Streamlit SOC workbench and authenticated FastAPI service with triage workflow, evidence drill-down, and incident export (JSON/CSV with CSV-injection neutralization).
- Threat-modeled the SIEM itself (STRIDE): log injection, DoS, auth, stored XSS; shipped 20 automated tests under an Application Control constraint with zero C-extension dependencies.
