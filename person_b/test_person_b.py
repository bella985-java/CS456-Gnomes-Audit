"""
Person B audit script - Requirement 2 (session expiration and logout) + the
"session never dies" attack, against The Gnomes' Inventory Tracker.

Run from inside a fresh clone of the target repo (needs its venv + requests):
    venv/bin/python /path/to/test_person_b.py            (macOS/Linux)
    venv\\Scripts\\python path\\to\\test_person_b.py        (Windows)

The script starts its OWN throwaway copies of the target server (ports 8101/8102,
temporary DBs) so it never touches your normal data/inventory.db. Total runtime
is about 4 minutes (the sliding-window test polls every 15 s for 3 minutes).
Optional: POLL_ROUNDS=4 for a quick run.
"""
import os
import re
import sqlite3
import subprocess
import sys
import tempfile
import time

import requests

USER, PASSWORD = "user1", "User1Pass!23"
WINDOW = 20                                     # GNOMES_INACTIVITY_SECONDS for the timeout tests
POLL_EVERY = 15                                 # seconds, under the 20 s window
POLL_ROUNDS = int(os.environ.get("POLL_ROUNDS", "12"))   # 12 x 15 s = 3 minutes
RESULTS = {}
TMP = tempfile.mkdtemp(prefix="gnomes_b_")


def section(t):
    print(f"\n=== {t} ===", flush=True)


def start_server(port, window):
    db = os.path.join(TMP, f"inv{port}.db")
    env = dict(os.environ, GNOMES_DB=db, PORT=str(port), GNOMES_INACTIVITY_SECONDS=str(window),
               GNOMES_SECURITY_LOG=os.path.join(TMP, f"sec{port}.log"), HOST="127.0.0.1")
    subprocess.run([sys.executable, "-m", "app.seed", "--reset"], env=env, check=True, capture_output=True)
    proc = subprocess.Popen([sys.executable, "run.py"], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"http://127.0.0.1:{port}"
    for _ in range(50):
        try:
            if requests.get(base + "/healthz", timeout=1).ok:
                return proc, base, db
        except requests.RequestException:
            time.sleep(0.2)
    proc.kill()
    raise SystemExit("server did not start")


def api_login(base):
    s = requests.Session()
    r = s.post(base + "/api/login", json={"username": USER, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return s, r.json()["csrf_token"], s.cookies.get("gnomes_sid")


def replay(base, sid, path="/api/items"):
    """Send ONLY the raw cookie value, as an attacker who captured it would."""
    return requests.get(base + path, cookies={"gnomes_sid": sid}, allow_redirects=False)


def session_rows(db):
    return sqlite3.connect(db).execute("SELECT COUNT(*) FROM sessions").fetchone()[0]


def main():
    # ---------------- server 1: default 300 s window, logout tests ----------------
    p1, base1, db1 = start_server(8101, 300)
    try:
        section("B1: API logout, then replay the old cookie")
        s, csrf, sid = api_login(base1)
        before = requests.get(base1 + "/api/items", cookies={"gnomes_sid": sid}).status_code
        rows_before = session_rows(db1)
        r = s.post(base1 + "/api/logout", headers={"X-CSRF-Token": csrf})
        after = replay(base1, sid)
        rows_after = session_rows(db1)
        print(f"GET /api/items before logout: {before}")
        print(f"POST /api/logout: {r.status_code} {r.text.strip()}")
        print(f"Set-Cookie on logout: {r.headers.get('Set-Cookie')}")
        print(f"replay old cookie GET /api/items: {after.status_code} {after.text.strip()}")
        print(f"sessions rows before/after logout: {rows_before} -> {rows_after}")
        RESULTS["B1_api_logout_replay_401"] = "PASS" if (before == 200 and r.status_code == 200 and after.status_code == 401 and rows_after == rows_before - 1) else "FAIL"
        # also replay on a write-ish and admin-free endpoint
        me = replay(base1, sid, "/api/me")
        print(f"replay old cookie GET /api/me: {me.status_code}")

        section("B2: web-UI logout (/login form, then POST /logout), then replay")
        w = requests.Session()
        page = w.get(base1 + "/login")
        tok = re.search(r'name="csrf_token" value="([^"]+)"', page.text).group(1)
        lr = w.post(base1 + "/login", data={"username": USER, "password": PASSWORD, "csrf_token": tok}, allow_redirects=False)
        wsid = w.cookies.get("gnomes_sid")
        home = w.get(base1 + "/")
        ctok = re.search(r'name="csrf_token" value="([^"]+)"', home.text).group(1)
        print(f"web login: {lr.status_code}, cookie issued: {bool(wsid)}")
        lo = w.post(base1 + "/logout", data={"csrf_token": ctok}, allow_redirects=False)
        print(f"web logout POST /logout: {lo.status_code} -> {lo.headers.get('Location')}")
        r1 = replay(base1, wsid, "/api/items")
        r2 = replay(base1, wsid, "/")
        print(f"replay cookie GET /api/items: {r1.status_code}; GET / (web page): {r2.status_code}")
        RESULTS["B2_web_logout_replay_401"] = "PASS" if (lr.status_code == 302 and lo.status_code == 302 and r1.status_code == 401 and r2.status_code == 401) else "FAIL"
    finally:
        p1.kill()

    # ---------------- server 2: 20 s window ----------------
    p2, base2, db2 = start_server(8102, WINDOW)
    try:
        section(f"B3: idle past the {WINDOW}s window, then request")
        s, csrf, sid = api_login(base2)
        ok = replay(base2, sid).status_code
        t0 = time.time()
        print(f"fresh session GET /api/items: {ok}; idling {WINDOW + 5}s ...", flush=True)
        time.sleep(WINDOW + 5)
        late = replay(base2, sid)
        print(f"after {time.time() - t0:.0f}s idle GET /api/items: {late.status_code} {late.text.strip()}")
        print(f"Set-Cookie on the 401 (cookie cleared?): {late.headers.get('Set-Cookie')}")
        print(f"sessions rows after expiry check: {session_rows(db2)}")
        again = replay(base2, sid).status_code
        print(f"second replay of same cookie: {again}")
        RESULTS["B3_idle_timeout_401"] = "PASS" if (ok == 200 and late.status_code == 401 and again == 401) else "FAIL"

        section(f"B4/B5: poll every {POLL_EVERY}s for {POLL_ROUNDS * POLL_EVERY}s (window is {WINDOW}s)")
        s, csrf, sid = api_login(base2)
        conn = sqlite3.connect(db2)
        created = conn.execute("SELECT created_at FROM sessions WHERE session_hash IS NOT NULL ORDER BY created_at DESC LIMIT 1").fetchone()[0]
        all_ok = True
        for i in range(1, POLL_ROUNDS + 1):
            time.sleep(POLL_EVERY)
            code = replay(base2, sid).status_code
            age = time.time() - created
            print(f"  poll {i:2d} at t={age:5.0f}s (session age = {age / WINDOW:.1f}x the idle window): {code}", flush=True)
            if code != 200:
                all_ok = False
                break
        RESULTS["B4_sliding_window_keeps_alive"] = "PASS" if all_ok else "FAIL"
        # B5: is there any absolute cap? Session is still valid well past the window with no re-authentication.
        total_age = time.time() - created
        last = replay(base2, sid).status_code
        print(f"final request after {total_age:.0f}s of session age: {last}")
        RESULTS["B5_attack_no_absolute_lifetime"] = (
            f"VULNERABLE: one session stayed valid {total_age:.0f}s ({total_age / WINDOW:.1f}x window) with polling only, no cap"
            if all_ok and last == 200 else "BLOCKED")
    finally:
        p2.kill()

    section("SUMMARY")
    for k, v in RESULTS.items():
        print(f"{k}: {v}")


if __name__ == "__main__":
    main()
