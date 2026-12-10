# LogSentinel Threat Model (STRIDE)

**Assets:** event/alert database, detection rules, analyst decisions (alert status/notes), API key, analyst workstation.
**Trust boundaries:** (1) untrusted log sources/uploads → parser; (2) API clients → FastAPI; (3) stored data → Streamlit UI / exports (consumed by analysts and spreadsheet apps).
**Key principle:** *log content is attacker-controlled input* — an attacker chooses usernames, URIs and User-Agents that end up in the SIEM.

| STRIDE | Threat | Example | Mitigation in LogSentinel |
|--------|--------|---------|---------------------------|
| **S**poofing | Unauthenticated API use / key guessing | Anonymous `POST /ingest` to poison data | `X-API-Key` required on all data routes; `hmac.compare_digest`; key from env var (set a strong one — default is for dev only); bind uvicorn to localhost/behind TLS proxy |
| **S**poofing | Forged source IPs in log text | `src_ip` field containing junk | IPs validated with `ipaddress`; invalid → `NULL` |
| **T**ampering | **Log injection / log forging** | Username with `\n`/ANSI escapes to fake lines or hide events | Control chars replaced with `?`; per-line parsing (embedded newlines can't create events); field length caps |
| **T**ampering | **SQL injection into the SIEM DB** | `?q='; DROP TABLE events;--` | 100% parameterized queries; `LIKE` wildcards escaped; column names allow-listed; status values validated |
| **T**ampering | Analyst-state overwrite by re-ingest | Re-upload resets alert status | Upsert touches only `last_seen/event_count/evidence_ids` |
| **R**epudiation | Analyst denies status change | Alert closed as false positive without trace | Notes + status persisted; **gap:** no per-user audit trail (add auth + audit table) |
| **I**nformation disclosure | Sensitive data in logs/exports | Usernames, IPs in exports | Exports are explicit analyst actions; API requires key; keep DB file ACL'd; `.gitignore` excludes `*.db` |
| **I**nformation disclosure | Error leakage | Stack traces to client | FastAPI returns generic 4xx/validation errors only |
| **D**enial of service | **Oversized/malicious uploads** | 2 GB file, million-line flood | 5 MB cap in API and UI; pydantic `max_length`; line length caps; query `LIMIT` clamps |
| **D**enial of service | **ReDoS in rule regexes** | Crafted URI vs. nested quantifiers | Match input truncated to 4096 chars; shipped patterns avoid nested quantifiers; rules are admin-controlled YAML (review before deploy) |
| **D**enial of service | Alert storm / analyst fatigue | 10k scanner hits → 10k alerts | Cooldown grouping, thresholds, allowlist |
| **E**levation of privilege | Malicious rule file (`yaml.load` RCE) | Poisoned YAML | `yaml.safe_load` only; schema validation; no `eval`/`exec` anywhere |
| **E**levation of privilege | **Stored XSS** | `<script>` in User-Agent/URI rendered in dashboard | Streamlit `st.dataframe`/`st.write` escape content; `unsafe_allow_html` never used; API returns JSON with `nosniff`; control chars stripped |
| **E**levation of privilege | **CSV/formula injection** | URI `=HYPERLINK(...)` executed when analyst opens export in Excel | `exporter.sanitize_cell` prefixes `= + - @ \t \r \n` cells with `'` |

## Residual risks / roadmap
Single shared API key (move to per-user tokens + RBAC); no TLS termination in-app; SQLite file not encrypted at rest; no rate limiting on API (add reverse-proxy limits); detection evasion via logging gaps or low-and-slow attacks below thresholds (tune per environment).
