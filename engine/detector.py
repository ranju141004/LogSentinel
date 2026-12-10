"""Stateful sliding-window correlation engine + signature matcher driven by rules/default_rules.yaml."""
from __future__ import annotations

import ipaddress
import re
from collections import defaultdict, deque
from pathlib import Path
from urllib.parse import unquote_plus

import yaml

from . import db, parser

DEFAULT_RULES_PATH = Path(__file__).resolve().parent.parent / "rules" / "default_rules.yaml"
REQUIRED = ("rule_id", "title", "severity", "mitre_tactic", "mitre_technique", "type", "match",
            "pattern", "analyst_triage_notes")
MAX_EVIDENCE = 200
MAX_MATCH_LEN = 4096


class RuleError(ValueError):
    pass


class RuleSet:
    def __init__(self, rules, allow_ips=(), allow_cidrs=()):
        self.rules = rules
        self.allow_ips = {str(i) for i in allow_ips}
        self.allow_nets = [ipaddress.ip_network(c, strict=False) for c in allow_cidrs]

    def is_suppressed(self, ip) -> bool:
        if not ip:
            return False
        if ip in self.allow_ips:
            return True
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in n for n in self.allow_nets)


def load_rules(path=None) -> RuleSet:
    path = Path(path) if path else DEFAULT_RULES_PATH
    doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    rules = []
    for r in doc.get("rules", []):
        missing = [k for k in REQUIRED if k not in r]
        if missing:
            raise RuleError(f"{r.get('rule_id', '?')}: missing {missing}")
        if r["type"] not in ("signature", "threshold", "sequence"):
            raise RuleError(f"{r['rule_id']}: unknown type {r['type']}")
        if r["type"] in ("threshold", "sequence") and not all(k in r for k in ("threshold", "window_seconds")):
            raise RuleError(f"{r['rule_id']}: threshold/window_seconds required")
        if r["type"] == "sequence" and "success_match" not in r:
            raise RuleError(f"{r['rule_id']}: success_match required")
        r = dict(r)
        r["field"] = r.get("field", "message")
        r["group_by"] = r.get("group_by", "src_ip")
        r["_re"] = re.compile(r["pattern"], re.IGNORECASE | re.DOTALL)
        rules.append(r)
    sup = doc.get("suppression") or {}
    return RuleSet(rules, sup.get("allowlist_ips", []), sup.get("allowlist_cidrs", []))


def _variants(value) -> list[str]:
    s = str(value)[:MAX_MATCH_LEN]
    out, cur = [s], s
    for _ in range(2):  # catch double-encoded payloads
        nxt = unquote_plus(cur)
        if nxt == cur:
            break
        out.append(nxt)
        cur = nxt
    return out


def _match(cond: dict, ev: dict) -> bool:
    return all(ev.get(k) == v for k, v in cond.items())


def _pattern_hit(rule: dict, ev: dict) -> bool:
    val = ev.get(rule["field"])
    return val is not None and any(rule["_re"].search(v) for v in _variants(val))


def _build(rule: dict, evs: list[dict], key: str) -> dict:
    users = [e["username"] for e in evs if e.get("username")]
    first_id = evs[0].get("id", 0)
    return {
        "dedupe_key": f"{rule['rule_id']}|{key}|{first_id}",
        "rule_id": rule["rule_id"], "title": rule["title"], "severity": rule["severity"],
        "mitre_tactic": rule["mitre_tactic"], "mitre_technique": rule["mitre_technique"],
        "src_ip": evs[0].get("src_ip"), "username": users[-1] if users else None,
        "first_seen": evs[0]["ts"], "last_seen": evs[-1]["ts"], "event_count": len(evs),
        "evidence_ids": [e["id"] for e in evs if "id" in e][:MAX_EVIDENCE],
        "triage_notes": " ".join(str(rule["analyst_triage_notes"]).split()),
        "description": f"{rule['title']}: {len(evs)} event(s) from {key}",
        "_last_epoch": evs[-1]["ts_epoch"],
    }


def detect(events: list[dict], ruleset: RuleSet) -> list[dict]:
    """Run all rules over events (each needs ts_epoch; ids optional). Idempotent via dedupe_key."""
    evs = sorted(events, key=lambda e: (e["ts_epoch"], e.get("id", 0)))
    windows: dict = defaultdict(deque)
    cooldown: dict = {}
    open_sig: dict = {}
    alerts: list[dict] = []

    for ev in evs:
        t = ev["ts_epoch"]
        for rule in ruleset.rules:
            rid, rtype = rule["rule_id"], rule["type"]
            if ruleset.is_suppressed(ev.get("src_ip")):
                continue

            if rtype == "signature":
                if not (_match(rule["match"], ev) and _pattern_hit(rule, ev)):
                    continue
                key = ev.get("src_ip") or ev.get("username") or ev.get("host") or "unknown"
                cur = open_sig.get((rid, key))
                if cur and t - cur["_last_epoch"] <= rule.get("cooldown_seconds", 300):
                    cur["event_count"] += 1
                    cur["last_seen"], cur["_last_epoch"] = ev["ts"], t
                    if "id" in ev and len(cur["evidence_ids"]) < MAX_EVIDENCE:
                        cur["evidence_ids"].append(ev["id"])
                else:
                    a = _build(rule, [ev], key)
                    open_sig[(rid, key)] = a
                    alerts.append(a)
                continue

            key = ev.get(rule["group_by"])
            if not key:
                continue
            ck = (rid, key)
            win, span = windows[ck], rule["window_seconds"]

            if rtype == "threshold":
                if not (_match(rule["match"], ev) and _pattern_hit(rule, ev)) or t < cooldown.get(ck, 0):
                    continue
                win.append(ev)
                while win and t - win[0]["ts_epoch"] > span:
                    win.popleft()
                if len(win) >= rule["threshold"]:
                    alerts.append(_build(rule, list(win), key))
                    cooldown[ck] = t + span
                    win.clear()

            elif rtype == "sequence":
                if _match(rule["success_match"], ev) and _pattern_hit(rule, ev):
                    while win and t - win[0]["ts_epoch"] > span:
                        win.popleft()
                    if len(win) >= rule["threshold"] and t >= cooldown.get(ck, 0):
                        alerts.append(_build(rule, list(win) + [ev], key))
                        cooldown[ck] = t + span
                        win.clear()
                elif _match(rule["match"], ev):
                    win.append(ev)
                    while win and t - win[0]["ts_epoch"] > span:
                        win.popleft()
    return alerts


def run_detection(conn, ruleset: RuleSet | None = None) -> int:
    ruleset = ruleset or load_rules()
    return db.insert_alerts(conn, detect(db.all_events(conn), ruleset))


def ingest_and_detect(conn, text: str, ruleset: RuleSet | None = None, year: int | None = None) -> dict:
    events, skipped = parser.parse_text(text, year)
    inserted = db.insert_events(conn, events)
    new_alerts = run_detection(conn, ruleset)
    return {"parsed": len(events), "skipped": skipped, "inserted": inserted, "new_alerts": new_alerts}
