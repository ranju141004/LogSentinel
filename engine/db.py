"""Pure sqlite3 normalized event & alert store. Every query is parameterized."""
from __future__ import annotations

import hashlib
import json
import sqlite3
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Iterable

VALID_STATUSES = ("OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE")
VALID_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")

EVENT_COLS = ("ts", "ts_epoch", "log_source", "event_type", "host", "src_ip", "username",
              "target_user", "method", "uri", "http_status", "command", "message", "raw")

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT NOT NULL UNIQUE,
    ts TEXT NOT NULL,
    ts_epoch REAL NOT NULL,
    log_source TEXT NOT NULL,
    event_type TEXT NOT NULL,
    host TEXT, src_ip TEXT, username TEXT, target_user TEXT,
    method TEXT, uri TEXT, http_status INTEGER, command TEXT,
    message TEXT, raw TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts_epoch);
CREATE INDEX IF NOT EXISTS idx_events_src_ip ON events(src_ip);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type);
CREATE INDEX IF NOT EXISTS idx_events_source ON events(log_source);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    dedupe_key TEXT NOT NULL UNIQUE,
    rule_id TEXT NOT NULL, title TEXT NOT NULL, severity TEXT NOT NULL,
    mitre_tactic TEXT, mitre_technique TEXT,
    src_ip TEXT, username TEXT,
    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
    event_count INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'OPEN',
    analyst_notes TEXT NOT NULL DEFAULT '',
    triage_notes TEXT, description TEXT,
    evidence_ids TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_sev ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
CREATE INDEX IF NOT EXISTS idx_alerts_ip ON alerts(src_ip);
"""


def connect(path: str = "logsentinel.db") -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=30, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL")
    except sqlite3.DatabaseError:
        pass
    conn.executescript(SCHEMA)
    return conn


def iso_to_epoch(value: str) -> float:
    dt = datetime.fromisoformat(value.strip())
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _like_escape(s: str) -> str:
    return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def insert_events(conn: sqlite3.Connection, events: Iterable[dict]) -> int:
    """Insert normalized events; re-ingesting identical lines is idempotent. Returns rows added."""
    seen: Counter = Counter()
    rows = []
    for e in events:
        base = hashlib.sha256(f"{e['log_source']}|{e['raw']}".encode("utf-8", "replace")).hexdigest()
        seen[base] += 1
        rows.append((f"{base}:{seen[base]}",) + tuple(e.get(c) for c in EVENT_COLS))
    before = conn.total_changes
    conn.executemany(
        "INSERT OR IGNORE INTO events (fingerprint," + ",".join(EVENT_COLS) + ") VALUES (?," +
        ",".join("?" * len(EVENT_COLS)) + ")", rows)
    conn.commit()
    return conn.total_changes - before


def all_events(conn: sqlite3.Connection) -> list[dict]:
    return [dict(r) for r in conn.execute("SELECT * FROM events ORDER BY ts_epoch, id")]


def query_events(conn, keyword=None, src_ip=None, log_source=None, event_type=None,
                 start_epoch=None, end_epoch=None, limit=1000, offset=0) -> list[dict]:
    where, params = [], []
    if keyword:
        p = f"%{_like_escape(keyword)}%"
        where.append("(raw LIKE ? ESCAPE '\\' OR username LIKE ? ESCAPE '\\' OR uri LIKE ? ESCAPE '\\')")
        params += [p, p, p]
    if src_ip:
        where.append("src_ip = ?"); params.append(src_ip)
    if log_source:
        where.append("log_source = ?"); params.append(log_source)
    if event_type:
        where.append("event_type = ?"); params.append(event_type)
    if start_epoch is not None:
        where.append("ts_epoch >= ?"); params.append(float(start_epoch))
    if end_epoch is not None:
        where.append("ts_epoch <= ?"); params.append(float(end_epoch))
    sql = "SELECT * FROM events" + (" WHERE " + " AND ".join(where) if where else "")
    sql += " ORDER BY ts_epoch DESC, id DESC LIMIT ? OFFSET ?"
    params += [max(1, min(int(limit), 50000)), max(0, int(offset))]
    return [dict(r) for r in conn.execute(sql, params)]


def get_events_by_ids(conn, ids: list[int]) -> list[dict]:
    ids = [int(i) for i in ids][:500]
    if not ids:
        return []
    q = ",".join("?" * len(ids))
    return [dict(r) for r in conn.execute(
        f"SELECT * FROM events WHERE id IN ({q}) ORDER BY ts_epoch, id", ids)]


def insert_alerts(conn: sqlite3.Connection, alerts: Iterable[dict]) -> int:
    """Upsert alerts by dedupe_key (analyst status/notes are never overwritten). Returns new alerts."""
    before = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    now = datetime.now(timezone.utc).isoformat()
    for a in alerts:
        conn.execute(
            """INSERT INTO alerts (dedupe_key, rule_id, title, severity, mitre_tactic, mitre_technique,
                 src_ip, username, first_seen, last_seen, event_count, triage_notes, description,
                 evidence_ids, created_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(dedupe_key) DO UPDATE SET last_seen=excluded.last_seen,
                 event_count=excluded.event_count, evidence_ids=excluded.evidence_ids""",
            (a["dedupe_key"], a["rule_id"], a["title"], a["severity"], a.get("mitre_tactic"),
             a.get("mitre_technique"), a.get("src_ip"), a.get("username"), a["first_seen"],
             a["last_seen"], a["event_count"], a.get("triage_notes"), a.get("description"),
             json.dumps(a.get("evidence_ids", [])), now))
    conn.commit()
    return conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] - before


def _alert_row(r: sqlite3.Row) -> dict:
    d = dict(r)
    d["evidence_ids"] = json.loads(d.get("evidence_ids") or "[]")
    return d


def list_alerts(conn, severities=None, statuses=None, limit=1000) -> list[dict]:
    where, params = [], []
    if severities:
        where.append(f"severity IN ({','.join('?' * len(severities))})"); params += list(severities)
    if statuses:
        where.append(f"status IN ({','.join('?' * len(statuses))})"); params += list(statuses)
    sql = "SELECT * FROM alerts" + (" WHERE " + " AND ".join(where) if where else "")
    sql += (" ORDER BY CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 ELSE 3 END,"
            " first_seen DESC LIMIT ?")
    params.append(max(1, min(int(limit), 50000)))
    return [_alert_row(r) for r in conn.execute(sql, params)]


def get_alert(conn, alert_id: int) -> dict | None:
    r = conn.execute("SELECT * FROM alerts WHERE id = ?", (int(alert_id),)).fetchone()
    return _alert_row(r) if r else None


def update_alert(conn, alert_id: int, status: str | None = None, analyst_notes: str | None = None) -> bool:
    if status is not None and status not in VALID_STATUSES:
        raise ValueError(f"invalid status: {status}")
    sets, params = [], []
    if status is not None:
        sets.append("status = ?"); params.append(status)
    if analyst_notes is not None:
        sets.append("analyst_notes = ?"); params.append(analyst_notes[:5000])
    if not sets:
        return False
    params.append(int(alert_id))
    cur = conn.execute(f"UPDATE alerts SET {', '.join(sets)} WHERE id = ?", params)
    conn.commit()
    return cur.rowcount > 0


def stats(conn) -> dict[str, int]:
    one = lambda sql, p=(): conn.execute(sql, p).fetchone()[0]
    return {
        "total_events": one("SELECT COUNT(*) FROM events"),
        "total_alerts": one("SELECT COUNT(*) FROM alerts"),
        "open_alerts": one("SELECT COUNT(*) FROM alerts WHERE status = 'OPEN'"),
        "crit_high_alerts": one("SELECT COUNT(*) FROM alerts WHERE severity IN ('CRITICAL','HIGH') "
                                "AND status IN ('OPEN','INVESTIGATING')"),
    }


def top_ips(conn, limit=10) -> list[dict]:
    return [dict(r) for r in conn.execute(
        "SELECT src_ip, COUNT(*) AS alerts, SUM(event_count) AS events FROM alerts "
        "WHERE src_ip IS NOT NULL GROUP BY src_ip ORDER BY alerts DESC, events DESC LIMIT ?", (int(limit),))]


def events_over_time(conn) -> list[dict]:
    return [dict(r) for r in conn.execute(
        "SELECT substr(ts,1,16) AS minute, COUNT(*) AS events FROM events GROUP BY minute ORDER BY minute")]


def mitre_breakdown(conn) -> list[dict]:
    return [dict(r) for r in conn.execute(
        "SELECT mitre_technique, mitre_tactic, COUNT(*) AS alerts FROM alerts "
        "GROUP BY mitre_technique, mitre_tactic ORDER BY alerts DESC")]


def distinct_values(conn, column: str) -> list[str]:
    if column not in ("log_source", "event_type"):
        raise ValueError("column not allowed")
    return [r[0] for r in conn.execute(f"SELECT DISTINCT {column} FROM events ORDER BY 1")]


def clear(conn) -> None:
    conn.executescript("DELETE FROM events; DELETE FROM alerts; "
                       "DELETE FROM sqlite_sequence WHERE name IN ('events','alerts');")
    conn.commit()
