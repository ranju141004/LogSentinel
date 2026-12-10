"""Realistic attack-chain generator: benign baseline + multi-stage attacks, emitted as raw log lines."""
from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone

UAS = ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/124.0", "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) Safari/605.1.15",
       "Mozilla/5.0 (X11; Linux x86_64) Firefox/125.0"]
PAGES = ["/", "/index.html", "/products", "/products/42", "/login", "/about", "/static/app.js", "/static/site.css", "/api/v1/health"]


def _sys(dt, host, msg):
    return f"{dt:%b} {dt.day:>2} {dt:%H:%M:%S} {host} {msg}"


def _web(dt, ip, method, uri, status, size, ua):
    return f'{ip} - - [{dt:%d/%b/%Y:%H:%M:%S} +0000] "{method} {uri} HTTP/1.1" {status} {size} "-" "{ua}"'


def generate_lines(now: datetime | None = None, seed: int = 7) -> list[str]:
    rnd = random.Random(seed)
    now = (now or datetime.now(timezone.utc)).replace(microsecond=0)
    t0 = now - timedelta(minutes=12)
    host = "web01"
    out: list[tuple[datetime, str]] = []
    add = lambda dt, line: out.append((dt, line))

    # --- benign baseline ---
    for i in range(10):
        dt = t0 + timedelta(seconds=rnd.randint(0, 600))
        u, ip = rnd.choice([("alice", "10.0.0.21"), ("bob", "10.0.0.22")])
        add(dt, _sys(dt, host, f"sshd[{2000+i}]: Accepted publickey for {u} from {ip} port {rnd.randint(40000,60000)} ssh2"))
    dt = t0 + timedelta(seconds=90)
    add(dt, _sys(dt, host, "sshd[2100]: Failed password for bob from 10.0.0.22 port 51000 ssh2"))
    add(dt + timedelta(seconds=5), _sys(dt, host, "sshd[2100]: Accepted password for bob from 10.0.0.22 port 51000 ssh2"))
    dt = t0 + timedelta(seconds=200)
    add(dt, _sys(dt, host, "sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/apt update"))
    for _ in range(70):
        dt = t0 + timedelta(seconds=rnd.randint(0, 700))
        ip = f"198.18.{rnd.randint(0, 5)}.{rnd.randint(2, 250)}"
        status = rnd.choices([200, 304, 404], [80, 15, 5])[0]
        add(dt, _web(dt, ip, "GET", rnd.choice(PAGES), status, rnd.randint(300, 9000), rnd.choice(UAS)))

    # --- Attack 1: brute force -> successful compromise -> privilege escalation ---
    a = "203.0.113.50"
    base = t0 + timedelta(seconds=300)
    users = ["root", "admin", "test", "oracle", "ubuntu", "svc_backup", "postgres", "deploy"]
    for i, u in enumerate(users):
        dt = base + timedelta(seconds=i * 2)
        inv = "invalid user " if u not in ("root", "svc_backup") else ""
        add(dt, _sys(dt, host, f"sshd[3{i:03d}]: Failed password for {inv}{u} from {a} port {50000+i} ssh2"))
    dt = base + timedelta(seconds=22)
    add(dt, _sys(dt, host, f"sshd[3100]: Accepted password for svc_backup from {a} port 50123 ssh2"))
    dt = base + timedelta(seconds=41)
    add(dt, _sys(dt, host, "sudo: svc_backup : TTY=unknown ; PWD=/tmp ; USER=root ; COMMAND=/bin/bash"))

    # --- Attack 2: SQLi + traversal ---
    b = "198.51.100.23"
    base = t0 + timedelta(seconds=420)
    payloads = ["/products?id=1%20UNION%20SELECT%20username,password%20FROM%20users--", "/login?user=admin'%20OR%201=1--",
                "/search?q=1;SELECT%20SLEEP(5)--", "/products?id=1'%20OR%20'1'='1",
                "/download?file=../../../../etc/passwd", "/static/%2e%2e/%2e%2e/etc/passwd",
                "/download?file=..\\..\\windows\\win.ini"]
    for i, p in enumerate(payloads):
        dt = base + timedelta(seconds=i * 3)
        add(dt, _web(dt, b, "GET", p, rnd.choice([200, 403, 500]), rnd.randint(200, 5000), "sqlmap/1.7.2#stable"))

    # --- Attack 3: scanner burst (25 x 404 in ~30s) ---
    c = "192.0.2.77"
    base = t0 + timedelta(seconds=500)
    for i, w in enumerate(["admin", "backup", ".git/config", "wp-login.php", "phpmyadmin", "config.php", "old", "test", "db.sql",
                           ".env", "server-status", "cgi-bin/test", "console", "api/v2", "upload", "private", "tmp", "logs",
                           "dev", "staging", "backup.zip", "site.tar.gz", "xmlrpc.php", "admin.php", "login.php"]):
        dt = base + timedelta(seconds=int(i * 1.2))
        add(dt, _web(dt, c, "GET", f"/{w}", 404, 153, "gobuster/3.6"))

    # --- False-positive demo: allowlisted internal scanner (suppressed by rules) ---
    base = t0 + timedelta(seconds=560)
    for i in range(30):
        dt = base + timedelta(seconds=i)
        add(dt, _web(dt, "10.0.0.5", "GET", f"/scan/{i}", 404, 153, "Nessus"))

    out.sort(key=lambda x: x[0])
    return [line for _, line in out]


def generate_log_text(now: datetime | None = None, seed: int = 7) -> str:
    return "\n".join(generate_lines(now, seed)) + "\n"
