"""LogSentinel - Interactive Streamlit SOC Analyst Workbench."""
from __future__ import annotations

import os
from datetime import datetime, time, timezone
from pathlib import Path

import pandas as pd
import streamlit as st

from engine import db, detector, exporter, simulator

ROOT = Path(__file__).resolve().parent
DB_PATH = os.environ.get("LOGSENTINEL_DB", str(ROOT / "logsentinel.db"))
MAX_UPLOAD = 5_000_000

st.set_page_config(page_title="LogSentinel SOC Workbench", page_icon="🛡️", layout="wide")
conn = db.connect(DB_PATH)
ruleset = detector.load_rules()

# ----------------------------------------------------------------- sidebar
st.sidebar.title("🛡️ LogSentinel")
st.sidebar.caption("Mini-SIEM & Log Detection Engine")
if st.sidebar.button("📂 Load Sample Logs", use_container_width=True):
    total = {"parsed": 0, "new_alerts": 0}
    for name in ("sample_auth.log", "sample_access.log"):
        r = detector.ingest_and_detect(conn, (ROOT / "sample_data" / name).read_text(encoding="utf-8"),
                                       ruleset, year=2026)
        total["parsed"] += r["parsed"]; total["new_alerts"] += r["new_alerts"]
    st.sidebar.success(f"Parsed {total['parsed']} events, {total['new_alerts']} new alerts")
if st.sidebar.button("⚔️ Run Live Attack Simulation", use_container_width=True):
    r = detector.ingest_and_detect(conn, simulator.generate_log_text(), ruleset)
    st.sidebar.success(f"Simulated {r['parsed']} events, {r['new_alerts']} new alerts")
if st.sidebar.button("🗑️ Clear Database", use_container_width=True):
    db.clear(conn)
    st.sidebar.warning("Database cleared")
up = st.sidebar.file_uploader("Upload log file", type=["log", "txt", "csv", "json"])
if up is not None and st.sidebar.button("Ingest uploaded file", use_container_width=True):
    data = up.getvalue()
    if len(data) > MAX_UPLOAD:
        st.sidebar.error("File exceeds 5 MB limit")
    else:
        r = detector.ingest_and_detect(conn, data.decode("utf-8", errors="replace"), ruleset)
        st.sidebar.success(f"Parsed {r['parsed']} / skipped {r['skipped']} / {r['new_alerts']} new alerts")

tab1, tab2, tab3, tab4 = st.tabs(["📊 SOC Overview", "🚨 Alert Triage Queue", "🔎 Log Explorer", "📜 Detection Rules"])

# ----------------------------------------------------------------- tab 1
with tab1:
    s = db.stats(conn)
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Total Events", s["total_events"])
    c2.metric("Total Alerts", s["total_alerts"])
    c3.metric("Open Alerts", s["open_alerts"])
    c4.metric("Critical/High (active)", s["crit_high_alerts"])
    if s["total_events"] == 0:
        st.info("No data yet - use the sidebar to load sample logs or run the attack simulation.")
    left, right = st.columns(2)
    with left:
        st.subheader("Top Attacking IPs")
        ips = db.top_ips(conn)
        if ips:
            st.bar_chart(pd.DataFrame(ips).set_index("src_ip")["alerts"])
    with right:
        st.subheader("MITRE ATT&CK Technique Breakdown")
        mb = db.mitre_breakdown(conn)
        if mb:
            df = pd.DataFrame(mb)
            df["technique"] = df["mitre_technique"] + " (" + df["mitre_tactic"] + ")"
            st.bar_chart(df.set_index("technique")["alerts"])
    st.subheader("Events Over Time (per minute)")
    eot = db.events_over_time(conn)
    if eot:
        st.line_chart(pd.DataFrame(eot).set_index("minute")["events"])

# ----------------------------------------------------------------- tab 2
with tab2:
    f1, f2 = st.columns(2)
    sev = f1.multiselect("Severity", ["CRITICAL", "HIGH", "MEDIUM"], default=["CRITICAL", "HIGH", "MEDIUM"])
    stat = f2.multiselect("Status", list(db.VALID_STATUSES), default=list(db.VALID_STATUSES))
    alerts = db.list_alerts(conn, sev or None, stat or None)
    if not alerts:
        st.info("No alerts match the current filters.")
    else:
        view = pd.DataFrame(alerts)[["id", "severity", "status", "rule_id", "title", "src_ip", "username",
                                     "mitre_technique", "event_count", "first_seen"]]
        st.dataframe(view, use_container_width=True, hide_index=True)
        labels = {a["id"]: f"#{a['id']} [{a['severity']}] {a['rule_id']} - {a['src_ip'] or a['username'] or 'n/a'}" for a in alerts}
        sel = st.selectbox("Select alert to triage", list(labels), format_func=labels.get)
        alert = db.get_alert(conn, sel)
        st.markdown(f"### {alert['title']}")
        st.caption(f"{alert['mitre_tactic']} / {alert['mitre_technique']} - {alert['description']}")
        st.info("**Rule triage guidance:** " + (alert["triage_notes"] or "-"))
        with st.form(f"triage_{sel}"):
            new_status = st.selectbox("Status", list(db.VALID_STATUSES), index=db.VALID_STATUSES.index(alert["status"]))
            notes = st.text_area("Analyst notes", value=alert["analyst_notes"], max_chars=5000)
            if st.form_submit_button("Save triage update"):
                db.update_alert(conn, sel, new_status, notes)
                st.success("Alert updated")
                st.rerun()
        evidence = db.get_events_by_ids(conn, alert["evidence_ids"])
        st.markdown("**Correlated log evidence**")
        st.dataframe(pd.DataFrame(evidence)[["id", "ts", "log_source", "event_type", "src_ip", "username", "raw"]]
                     if evidence else pd.DataFrame(), use_container_width=True, hide_index=True)
        d1, d2, d3 = st.columns(3)
        d1.download_button("⬇ Incident report (JSON)", exporter.incident_report_json(alert, evidence),
                           f"incident_{sel}.json", "application/json")
        d2.download_button("⬇ Incident report (CSV)", exporter.incident_report_csv(alert, evidence),
                           f"incident_{sel}.csv", "text/csv")
        d3.download_button("⬇ All filtered alerts (CSV)", exporter.alerts_to_csv(alerts), "alerts.csv", "text/csv")

# ----------------------------------------------------------------- tab 3
with tab3:
    a, b, c = st.columns(3)
    kw = a.text_input("Keyword (raw / user / URI)", max_chars=200)
    ip = b.text_input("Source IP")
    src = c.selectbox("Log source", ["(all)"] + db.distinct_values(conn, "log_source"))
    use_range = st.checkbox("Filter by time range (UTC)")
    start_e = end_e = None
    if use_range:
        d = st.date_input("Date range", value=(datetime.now(timezone.utc).date(),) * 2)
        if isinstance(d, tuple) and len(d) == 2:
            start_e = datetime.combine(d[0], time.min, timezone.utc).timestamp()
            end_e = datetime.combine(d[1], time.max, timezone.utc).timestamp()
    rows = db.query_events(conn, keyword=kw or None, src_ip=ip.strip() or None,
                           log_source=None if src == "(all)" else src, start_epoch=start_e, end_epoch=end_e, limit=2000)
    st.caption(f"{len(rows)} events (max 2000 shown)")
    if rows:
        st.dataframe(pd.DataFrame(rows)[["id", "ts", "log_source", "event_type", "src_ip", "username",
                                         "http_status", "message"]], use_container_width=True, hide_index=True)

# ----------------------------------------------------------------- tab 4
with tab4:
    st.caption(f"Allowlisted IPs: {sorted(ruleset.allow_ips)} | CIDRs: {[str(n) for n in ruleset.allow_nets]}")
    st.dataframe(pd.DataFrame([{k: r.get(k) for k in ("rule_id", "title", "severity", "mitre_tactic", "mitre_technique",
                 "type", "threshold", "window_seconds")} for r in ruleset.rules]), use_container_width=True, hide_index=True)
    for r in ruleset.rules:
        with st.expander(f"{r['rule_id']} - {r['title']}"):
            st.write(r.get("description", ""))
            st.code(r["pattern"], language="regex")
            st.markdown("**Analyst tuning / triage notes:** " + " ".join(str(r["analyst_triage_notes"]).split()))
