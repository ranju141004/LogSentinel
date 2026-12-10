"""Multi-format log parser & normalizer: SSH auth.log, Nginx/Apache access logs, Windows Security CSV/JSON."""
from __future__ import annotations

import csv
import ipaddress
import json
import re
from datetime import datetime, timezone

_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
MAX_FIELD = 2000
MAX_LINE = 8000

SYSLOG_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"(?P<proc>[\w\-./]+?)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$")
FAILED_RE = re.compile(
    r"Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>[0-9a-fA-F:.]+) port (?P<port>\d+)")
ACCEPTED_RE = re.compile(
    r"Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<user>\S+) "
    r"from (?P<ip>[0-9a-fA-F:.]+) port (?P<port>\d+)")
INVALID_USER_RE = re.compile(r"Invalid user (?P<user>\S*) from (?P<ip>[0-9a-fA-F:.]+)")
SUDO_RE = re.compile(
    r"^\s*(?P<user>\S+)\s*:\s*(?:.*?TTY=(?P<tty>\S+)\s*;\s*)?(?:PWD=(?P<pwd>\S+)\s*;\s*)?"
    r"USER=(?P<target>\S+)\s*;\s*COMMAND=(?P<cmd>.*)$")
ACCESS_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+"(?P<method>[A-Z]+)\s+(?P<uri>\S+)'
    r'(?:\s+HTTP/[\d.]+)?"\s+(?P<status>\d{3})\s+(?P<size>\S+)(?:\s+"(?P<ref>[^"]*)"\s+"(?P<ua>[^"]*)")?')


def clean(value, maxlen: int = MAX_FIELD):
    """Neutralize control characters (log injection / terminal escape) and bound length."""
    if value is None:
        return None
    return _CTRL.sub("?", str(value))[:maxlen]


def valid_ip(value) -> str | None:
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return None


def make_event(dt: datetime, log_source: str, event_type: str, raw: str, **kw) -> dict:
    dt = dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    ev = {"ts": dt.isoformat(), "ts_epoch": dt.timestamp(), "log_source": log_source,
          "event_type": event_type, "raw": clean(raw, MAX_LINE)}
    for f in ("host", "username", "target_user", "method", "uri", "command", "message"):
        ev[f] = clean(kw.get(f))
    ev["src_ip"] = valid_ip(kw["src_ip"]) if kw.get("src_ip") else None
    try:
        ev["http_status"] = int(kw["http_status"]) if kw.get("http_status") is not None else None
    except (TypeError, ValueError):
        ev["http_status"] = None
    return ev


def parse_syslog_line(line: str, year: int) -> dict | None:
    m = SYSLOG_RE.match(line)
    if not m:
        return None
    try:
        dt = datetime.strptime(f"{year} {m['mon']} {m['day']} {m['time']}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None
    dt = dt.replace(tzinfo=timezone.utc)
    proc, msg, host = m["proc"], m["msg"], m["host"]
    base = dict(host=host, message=msg)
    if proc.startswith("sshd"):
        if (f := FAILED_RE.search(msg)):
            return make_event(dt, "ssh_auth", "auth_failure", line, src_ip=f["ip"], username=f["user"], **base)
        if (a := ACCEPTED_RE.search(msg)):
            return make_event(dt, "ssh_auth", "auth_success", line, src_ip=a["ip"], username=a["user"], **base)
        if (i := INVALID_USER_RE.search(msg)):
            return make_event(dt, "ssh_auth", "auth_invalid_user", line, src_ip=i["ip"], username=i["user"], **base)
        return make_event(dt, "ssh_auth", "ssh_other", line, **base)
    if proc == "sudo":
        s = SUDO_RE.match(msg)
        if s:
            return make_event(dt, "ssh_auth", "priv_escalation", line, username=s["user"],
                              target_user=s["target"], command=s["cmd"].strip(),
                              host=host, message=f"sudo TTY={s['tty'] or 'none'} USER={s['target']} COMMAND={s['cmd'].strip()}")
        return make_event(dt, "ssh_auth", "sudo_other", line, **base)
    return make_event(dt, "ssh_auth", "syslog", line, **base)


def parse_access_line(line: str) -> dict | None:
    m = ACCESS_RE.match(line)
    if not m:
        return None
    try:
        dt = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None
    user = None if m["user"] == "-" else m["user"]
    msg = f'{m["method"]} {m["uri"]} -> {m["status"]}' + (f' UA="{m["ua"]}"' if m["ua"] else "")
    return make_event(dt, "web_access", "http_request", line, src_ip=m["ip"], username=user,
                      method=m["method"], uri=m["uri"], http_status=m["status"], message=msg)


_WIN_TYPES = {4625: "auth_failure", 4624: "auth_success", 4672: "priv_assigned", 4688: "process_create"}


def parse_windows_record(rec: dict, raw: str) -> dict | None:
    r = {str(k).strip().lower(): v for k, v in rec.items()}
    ts = r.get("timecreated") or r.get("timestamp") or r.get("systemtime")
    try:
        eid = int(str(r.get("eventid", "")).strip())
        dt = datetime.fromisoformat(str(ts).strip().replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None
    ip = r.get("ipaddress") or r.get("sourcenetworkaddress") or r.get("sourceip")
    ip = None if ip in (None, "", "-", "::1") else ip
    user = r.get("targetusername") or r.get("username") or r.get("subjectusername")
    cmd = r.get("commandline") or r.get("newprocessname")
    texts = {4625: "Windows Event 4625: An account failed to log on",
             4624: "Windows Event 4624: An account was successfully logged on",
             4672: "Windows Event 4672: Special privileges assigned to new logon",
             4688: "Windows Event 4688: A new process has been created"}
    return make_event(dt, "windows_security", _WIN_TYPES.get(eid, "windows_event"), raw, src_ip=ip,
                      username=user, host=r.get("computer") or r.get("workstationname"), command=cmd,
                      message=texts.get(eid, f"Windows Event {eid}"))


def parse_line(line: str, year: int | None = None) -> dict | None:
    s = line.strip()
    if not s or len(s) > MAX_LINE * 4:
        return None
    year = year or datetime.now(timezone.utc).year
    if s.startswith("{"):
        try:
            rec = json.loads(s)
        except json.JSONDecodeError:
            return None
        return parse_windows_record(rec, s) if isinstance(rec, dict) else None
    return parse_access_line(s) or parse_syslog_line(s, year)


def parse_text(text: str, year: int | None = None) -> tuple[list[dict], int]:
    """Parse a blob of mixed log lines. Returns (events, skipped_line_count)."""
    lines = [ln for ln in text.splitlines() if ln.strip()]
    events: list[dict] = []
    skipped = 0
    if lines and "," in lines[0] and "eventid" in lines[0].lower() and not lines[0].lstrip().startswith("{"):
        header = next(csv.reader([lines[0]]))
        for ln in lines[1:]:
            try:
                row = next(csv.reader([ln]))
            except (csv.Error, StopIteration):
                skipped += 1
                continue
            ev = parse_windows_record(dict(zip(header, row)), ln)
            if ev: events.append(ev)
            else: skipped += 1
        return events, skipped
    for ln in lines:
        ev = parse_line(ln, year)
        if ev: events.append(ev)
        else: skipped += 1
    return events, skipped
