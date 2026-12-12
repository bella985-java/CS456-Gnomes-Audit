"""
Person C audit script - Requirement 3 (replay protection and logging),
against The Gnomes' Inventory Tracker (CS456 Mini Group Project 2).

Run from inside a fresh clone of the target repo (needs its venv + requests):

    venv/bin/python /path/to/test_person_c.py            (macOS/Linux)
    venv\\Scripts\\python path\\to\\test_person_c.py        (Windows)

Needs `requests` installed in the venv (pip install requests --break-system-packages
if missing).
"""
import os
import sqlite3
import subprocess
import sys
import tempfile
import time

import requests

USER, PASSWORD = "user1", "User1Pass!23"
ADMIN, ADMIN_PASSWORD = "admin", "AdminPass!23"
FAKE_IP = "203.0.113.9"
FORWARDED_IP = "198.51.100.7"
RESULTS = {}
TMP = tempfile.mkdtemp(prefix="gnomes_c_")


def section(title):
    print(f"\n=== {title} ===", flush=True)


def start_server(port, allow_demo_header):
    db = os.path.join(TMP, f"inv{port}.db")
    log = os.path.join(TMP, f"sec{port}.log")
    env = dict(
        os.environ,
        GNOMES_DB=db,
        PORT=str(port),
        GNOMES_SECURITY_LOG=log,
        GNOMES_ALLOW_DEMO_IP_HEADER="1" if allow_demo_header else "0",
        HOST="127.0.0.1",
    )
    subprocess.run([sys.executable, "-m", "app.seed", "--reset"], env=env, check=True, capture_output=True)
    proc = subprocess.Popen([sys.executable, "run.py"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"http://127.0.0.1:{port}"
    for _ in range(50):
        try:
            if requests.get(base + "/healthz", timeout=1).ok:
                return proc, base, db, log
        except requests.RequestException:
            time.sleep(0.2)
    proc.kill()
    raise SystemExit("server did not start")


def login(base, username=USER, password=PASSWORD):
    s = requests.Session()
    r = s.post(base + "/api/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return s, r.json()["csrf_token"], s.cookies.get("gnomes_sid")


def replay(base, sid, path="/api/items", headers=None):
    """Send ONLY the raw cookie value + given headers, as an attacker who captured
    the cookie (but not our browser's cookie jar) would. Bypasses `requests`'
    automatic handling of Set-Cookie deletion so a stale/killed session is
    actually retried rather than silently dropped."""
    return requests.get(base + path, cookies={"gnomes_sid": sid}, headers=headers or {})


def session_rows(db):
    return sqlite3.connect(db).execute("SELECT COUNT(*) FROM sessions").fetchone()[0]


def security_events(db, event_type):
    conn = sqlite3.connect(db)
    conn.row_factory = sqlite3.Row
    return conn.execute(
        "SELECT * FROM security_events WHERE event_type = ? ORDER BY id DESC", (event_type,)
    ).fetchall()


def main():
    # ---------------- server 1: GNOMES_ALLOW_DEMO_IP_HEADER=1 ----------------
    section("Starting server with GNOMES_ALLOW_DEMO_IP_HEADER=1")
    p1, base1, db1, log1 = start_server(8103, allow_demo_header=True)
    try:
        section("C1: normal login, GET /api/items")
        s, csrf, sid = login(base1)
        rows_before = session_rows(db1)
        r1 = replay(base1, sid)
        print(f"GET /api/items right after login: {r1.status_code}")
        RESULTS["C1_normal_login_200"] = "PASS" if r1.status_code == 200 else "FAIL"

        section("C2: replay with X-Demo-Client-IP: " + FAKE_IP)
        r2 = replay(base1, sid, headers={"X-Demo-Client-IP": FAKE_IP})
        rows_after = session_rows(db1)
        print(f"GET /api/items with spoofed IP header: {r2.status_code} {r2.text.strip()}")
        print(f"sessions rows before/after: {rows_before} -> {rows_after}")
        r3 = replay(base1, sid)
        print(f"retry same cookie, no header, right after: {r3.status_code}")
        RESULTS["C2_replay_rejected_and_session_killed"] = (
            "PASS" if r2.status_code == 401 and rows_after == rows_before - 1 and r3.status_code == 401
            else f"FAIL (mismatch_status={r2.status_code}, rows {rows_before}->{rows_after}, retry={r3.status_code})"
        )

        section("C3: session_replay_ip_mismatch logged (DB + logs/security.log)")
        events = security_events(db1, "session_replay_ip_mismatch")
        match = next((e for e in events if FAKE_IP in (e["ip_address"] or "") or FAKE_IP in (e["details"] or "")), None)
        print(f"security_events rows for session_replay_ip_mismatch: {len(events)}")
        if match:
            print(f"matching row: ip={match['ip_address']} details={match['details']}")
        with open(log1, encoding="utf-8") as f:
            log_text = f.read()
        in_log_file = "session_replay_ip_mismatch" in log_text and FAKE_IP in log_text
        print(f"logs/security.log also contains the event: {in_log_file}")
        admin_s, admin_csrf, _ = login(base1, ADMIN, ADMIN_PASSWORD)
        admin_r = admin_s.get(base1 + "/api/admin/security-log", params={"limit": 20})
        visible_to_admin = admin_r.status_code == 200 and any(
            e.get("event_type") == "session_replay_ip_mismatch" for e in admin_r.json()
        )
        print(f"visible via GET /api/admin/security-log as admin: {visible_to_admin}")
        RESULTS["C3_event_logged"] = "PASS" if (match and in_log_file and visible_to_admin) else "FAIL"
    finally:
        p1.kill()

    # ---------------- server 2: demo header flag OFF (default) ----------------
    section("Restarting WITHOUT GNOMES_ALLOW_DEMO_IP_HEADER (default)")
    p2, base2, db2, log2 = start_server(8104, allow_demo_header=False)
    try:
        section("C4: X-Demo-Client-IP / X-Forwarded-For are ignored when the flag is off")
        s2, csrf2, sid2 = login(base2)
        baseline = replay(base2, sid2).status_code
        spoofed = replay(
            base2, sid2, headers={"X-Demo-Client-IP": FAKE_IP, "X-Forwarded-For": FORWARDED_IP}
        ).status_code
        print(f"GET /api/items, no spoof headers: {baseline}")
        print(f"GET /api/items, with X-Demo-Client-IP + X-Forwarded-For set to different IPs: {spoofed}")
        RESULTS["C4_spoof_headers_ignored"] = "PASS" if baseline == 200 and spoofed == 200 else "FAIL"
    finally:
        p2.kill()

    section("SUMMARY")
    for k, v in RESULTS.items():
        print(f"{k}: {v}")


if __name__ == "__main__":
    main()
