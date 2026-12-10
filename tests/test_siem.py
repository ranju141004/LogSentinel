"""LogSentinel test-suite: parsing, correlation windows, false-positive suppression, API auth, CSV injection."""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from engine import db, detector, exporter, parser, simulator  # noqa: E402

YEAR = 2026


def ssh_fail(sec, ip="203.0.113.5", user="root", minute=0):
    return f"Dec 10 10:{minute:02d}:{sec:02d} h sshd[1]: Failed password for {user} from {ip} port 4000 ssh2"


def ssh_ok(sec, ip="203.0.113.5", user="root", minute=0):
    return f"Dec 10 10:{minute:02d}:{sec:02d} h sshd[1]: Accepted password for {user} from {ip} port 4000 ssh2"


def web(sec, uri, status=200, ip="198.51.100.9"):
    return f'{ip} - - [10/Dec/2026:11:00:{sec:02d} +0000] "GET {uri} HTTP/1.1" {status} 100 "-" "ua"'


def run(lines, ruleset=None):
    evs, _ = parser.parse_text("\n".join(lines), YEAR)
    for i, e in enumerate(evs, 1):
        e["id"] = i
    return detector.detect(evs, ruleset or detector.load_rules())


def ids(alerts):
    return {a["rule_id"] for a in alerts}


# ---------------- parsing
def test_parse_ssh_failed_invalid_user():
    e = parser.parse_line("Dec 10 10:00:01 h sshd[9]: Failed password for invalid user admin from 1.2.3.4 port 22 ssh2", YEAR)
    assert (e["event_type"], e["src_ip"], e["username"]) == ("auth_failure", "1.2.3.4", "admin")


def test_parse_ssh_accepted_and_sudo():
    a = parser.parse_line(ssh_ok(1), YEAR)
    s = parser.parse_line("Dec 10 10:00:09 h sudo: bob : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/bash", YEAR)
    assert a["event_type"] == "auth_success"
    assert (s["event_type"], s["target_user"], s["command"]) == ("priv_escalation", "root", "/bin/bash")


def test_parse_access_log():
    e = parser.parse_line(web(5, "/x?a=1", 404), YEAR)
    assert (e["event_type"], e["http_status"], e["uri"], e["src_ip"]) == ("http_request", 404, "/x?a=1", "198.51.100.9")


def test_parse_windows_json_and_csv():
    j = parser.parse_line(json.dumps({"EventID": 4625, "TimeCreated": "2026-12-10T10:00:00Z",
                                      "TargetUserName": "admin", "IpAddress": "9.9.9.9"}), YEAR)
    assert (j["event_type"], j["src_ip"]) == ("auth_failure", "9.9.9.9")
    csv_text = "TimeCreated,EventID,TargetUserName,IpAddress\n2026-12-10T10:00:00Z,4624,bob,8.8.8.8\n"
    evs, skipped = parser.parse_text(csv_text)
    assert skipped == 0 and evs[0]["event_type"] == "auth_success"


def test_log_injection_control_chars_neutralized():
    e = parser.parse_line(ssh_fail(1, user="ro\x1b[31mot"), YEAR)
    assert "\x1b" not in e["raw"] and "\x1b" not in (e["username"] or "")


def test_garbage_lines_skipped():
    evs, skipped = parser.parse_text("not a log line\n{bad json\n", YEAR)
    assert evs == [] and skipped == 2


# ---------------- correlation
def test_bruteforce_fires_within_window():
    assert "RULE-001" in ids(run([ssh_fail(s) for s in (1, 5, 10, 20, 30)]))


def test_bruteforce_does_not_fire_outside_window():
    lines = [ssh_fail(s, minute=m) for m, s in ((0, 1), (0, 30), (1, 50), (2, 20), (3, 10))]
    assert "RULE-001" not in ids(run(lines))


def test_bruteforce_below_threshold_no_alert():
    assert ids(run([ssh_fail(s) for s in (1, 2, 3, 4)])) == set()


def test_failure_then_success_compromise():
    alerts = run([ssh_fail(1), ssh_fail(3), ssh_fail(5), ssh_ok(40)])
    a = [x for x in alerts if x["rule_id"] == "RULE-002"][0]
    assert a["severity"] == "CRITICAL" and a["mitre_technique"] == "T1078" and a["event_count"] == 4


def test_success_after_window_expires_no_compromise():
    alerts = run([ssh_fail(1), ssh_fail(3), ssh_fail(5), ssh_ok(10, minute=9)])
    assert "RULE-002" not in ids(alerts)


def test_false_positive_suppression_allowlisted_ip():
    lines = [ssh_fail(s, ip="10.0.0.5") for s in range(1, 9)] + [web(s, f"/n{s}", 404, ip="10.0.0.5") for s in range(20)]
    assert ids(run(lines)) == set()


def test_benign_sudo_not_flagged_but_root_shell_is():
    ok = "Dec 10 10:00:09 h sudo: alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/apt update"
    bad = "Dec 10 10:00:19 h sudo: svc : TTY=unknown ; PWD=/tmp ; USER=root ; COMMAND=/bin/bash"
    assert ids(run([ok])) == set()
    assert ids(run([bad])) == {"RULE-003"}


def test_sqli_and_encoded_traversal_and_scanner():
    assert "RULE-004" in ids(run([web(1, "/p?id=1%20UNION%20SELECT%20pw%20FROM%20u")]))
    assert "RULE-004" in ids(run([web(1, "/l?u=a'%20OR%201=1--")]))
    assert "RULE-005" in ids(run([web(1, "/s/%2e%2e/%2e%2e/etc/passwd")]))
    assert "RULE-006" in ids(run([web(s % 60, f"/x{s}", 404) for s in range(16)]))
    assert ids(run([web(1, "/products?id=42")])) == set()


def test_signature_cooldown_groups_repeated_hits():
    alerts = run([web(s, f"/p?id=1'%20OR%201=1--{s}") for s in range(1, 6)])
    sqli = [a for a in alerts if a["rule_id"] == "RULE-004"]
    assert len(sqli) == 1 and sqli[0]["event_count"] == 5


# ---------------- storage / pipeline
def test_pipeline_idempotent_and_sample_data_triggers_all_rules(tmp_path):
    conn = db.connect(str(tmp_path / "t.db"))
    for _ in range(2):
        for n in ("sample_auth.log", "sample_access.log"):
            detector.ingest_and_detect(conn, (ROOT / "sample_data" / n).read_text(), year=YEAR)
    fired = {a["rule_id"] for a in db.list_alerts(conn)}
    assert fired == {f"RULE-00{i}" for i in range(1, 7)}
    n_first = db.stats(conn)["total_alerts"]
    detector.run_detection(conn)
    assert db.stats(conn)["total_alerts"] == n_first
    assert len((ROOT / "sample_data" / "sample_auth.log").read_text().splitlines()) >= 40
    assert len((ROOT / "sample_data" / "sample_access.log").read_text().splitlines()) >= 40


def test_simulator_produces_attack_chain(tmp_path):
    conn = db.connect(str(tmp_path / "s.db"))
    detector.ingest_and_detect(conn, simulator.generate_log_text())
    fired = {a["rule_id"] for a in db.list_alerts(conn)}
    assert {"RULE-001", "RULE-002", "RULE-003", "RULE-004", "RULE-005", "RULE-006"} <= fired
    assert not any(a["src_ip"] == "10.0.0.5" for a in db.list_alerts(conn))


def test_sql_injection_in_search_is_parameterized(tmp_path):
    conn = db.connect(str(tmp_path / "p.db"))
    detector.ingest_and_detect(conn, ssh_fail(1), year=YEAR)
    assert db.query_events(conn, keyword="'; DROP TABLE events;--") == []
    assert len(db.query_events(conn)) == 1


def test_update_alert_validates_status(tmp_path):
    conn = db.connect(str(tmp_path / "u.db"))
    detector.ingest_and_detect(conn, "\n".join(ssh_fail(s) for s in range(1, 7)), year=YEAR)
    a = db.list_alerts(conn)[0]
    assert db.update_alert(conn, a["id"], "INVESTIGATING", "looking")
    assert db.get_alert(conn, a["id"])["status"] == "INVESTIGATING"
    with pytest.raises(ValueError):
        db.update_alert(conn, a["id"], "HACKED")


# ---------------- CSV injection
def test_csv_formula_injection_neutralized():
    for bad in ("=cmd|' /C calc'!A0", "+1+1", "-2+3", "@SUM(1)", "\t=1"):
        assert exporter.sanitize_cell(bad).startswith("'")
    assert exporter.sanitize_cell("normal") == "normal" and exporter.sanitize_cell(5) == 5
    out = exporter.alerts_to_csv([{"id": 1, "title": "=HYPERLINK(\"http://evil\")", "analyst_notes": "@x"}])
    assert "'=HYPERLINK" in out and "'@x" in out


# ---------------- API auth
def test_api_key_dependency(monkeypatch):
    from fastapi import HTTPException
    from api.main import require_api_key
    monkeypatch.setenv("LOGSENTINEL_API_KEY", "s3cret")
    require_api_key("s3cret")
    for bad in (None, "", "wrong"):
        with pytest.raises(HTTPException) as ei:
            require_api_key(bad)
        assert ei.value.status_code == 401


def test_api_endpoints_end_to_end(tmp_path, monkeypatch):
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient
    monkeypatch.setenv("LOGSENTINEL_API_KEY", "k")
    monkeypatch.setenv("LOGSENTINEL_DB", str(tmp_path / "api.db"))
    from api.main import app
    c = TestClient(app)
    assert c.get("/alerts").status_code == 401
    assert c.get("/alerts", headers={"X-API-Key": "bad"}).status_code == 401
    h = {"X-API-Key": "k"}
    assert c.post("/simulate", headers=h).json()["new_alerts"] >= 6
    alerts = c.get("/alerts", headers=h).json()
    assert c.patch(f"/alerts/{alerts[0]['id']}", headers=h, json={"status": "RESOLVED"}).json()["status"] == "RESOLVED"
    assert c.patch(f"/alerts/{alerts[0]['id']}", headers=h, json={"status": "NOPE"}).status_code == 422
    assert c.get("/export?format=csv", headers=h).headers["content-type"].startswith("text/csv")
