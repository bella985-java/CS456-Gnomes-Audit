"""
Person A audit script — Requirement 1 (session creation) + two attacks,
against The Gnomes' Inventory Tracker (CS456 Mini Group Project 2).

Usage:
    venv\\Scripts\\python test_person_a.py        (Windows, from inside their repo)
    venv/bin/python test_person_a.py              (macOS/Linux)

Requires the target server already running (./setup.sh / setup.ps1) and the
`requests` package (pip install requests --break-system-packages if missing).

Run this from inside the cloned target repo so the relative path to
data/inventory.db resolves correctly.
"""

import sqlite3
import time
import requests

BASE_URL = "http://localhost:8000"
DB_PATH = "data/inventory.db"
USERNAME = "user1"
PASSWORD = "User1Pass!23"


def login(session, username=USERNAME, password=PASSWORD):
    r = session.post(f"{BASE_URL}/api/login", json={"username": username, "password": password})
    return r


def section(title):
    print(f"\n=== {title} ===")


def main():
    results = {}

    # --- Requirement 1: session creation ---
    section("R1a: new random session ID each login")
    s1, s2 = requests.Session(), requests.Session()
    login(s1)
    login(s2)
    sid1 = s1.cookies.get("gnomes_sid")
    sid2 = s2.cookies.get("gnomes_sid")
    print(f"login 1 sid: {sid1}")
    print(f"login 2 sid: {sid2}")
    results["R1a_new_id_each_login"] = "PASS" if sid1 and sid2 and sid1 != sid2 else "FAIL"

    section("R1b: planted session id rejected (no fixation)")
    r = requests.post(f"{BASE_URL}/api/login", json={"username": USERNAME, "password": PASSWORD},
                       cookies={"gnomes_sid": "madeupvalue123"})
    sid3 = r.cookies.get("gnomes_sid")
    print(f"planted sid: madeupvalue123 -> after login: {sid3}")
    results["R1b_fixation_rejected"] = "PASS" if sid3 and sid3 != "madeupvalue123" else "FAIL"

    section("R1c: cookie flags (HttpOnly, SameSite)")
    s4 = requests.Session()
    r = login(s4)
    set_cookie_header = r.headers.get("Set-Cookie", "") or str(r.raw.headers.get_all("Set-Cookie"))
    print(f"Set-Cookie header(s): {set_cookie_header}")
    httponly_ok = "HttpOnly" in set_cookie_header
    samesite_ok = "SameSite=Strict" in set_cookie_header
    print(f"HttpOnly present: {httponly_ok}, SameSite=Strict present: {samesite_ok}")
    results["R1c_cookie_flags"] = "PASS" if httponly_ok and samesite_ok else "PARTIAL/FAIL"

    section("R1d: only a hash stored server-side")
    try:
        conn = sqlite3.connect(DB_PATH)
        rows = conn.execute("SELECT * FROM sessions").fetchall()
        print(f"sessions table rows: {rows}")
        raw_sids = {sid1, sid2, sid3}
        leaked = any(sid in str(row) for row in rows for sid in raw_sids if sid)
        results["R1d_only_hash_stored"] = "FAIL (raw sid found in DB)" if leaked else "PASS"
    except Exception as e:
        print(f"Could not read DB directly: {e}")
        results["R1d_only_hash_stored"] = "COULD NOT VERIFY"

    # --- Attack 1: unrestricted password guessing ---
    section("Attack 1: unrestricted password guessing")
    codes = []
    for i in range(100):
        r = requests.post(f"{BASE_URL}/api/login", json={"username": USERNAME, "password": f"wrong{i}"})
        codes.append(r.status_code)
    unique_codes = set(codes)
    print(f"100 bad logins -> status codes seen: {unique_codes} (count={len(codes)})")
    r_good = requests.post(f"{BASE_URL}/api/login", json={"username": USERNAME, "password": PASSWORD})
    print(f"correct login right after -> {r_good.status_code}")
    no_throttling = unique_codes == {401} and r_good.status_code == 200
    results["attack1_password_guessing"] = (
        "VULNERABLE (no throttling/lockout)" if no_throttling else "DEFENDED"
    )

    # --- Attack 2: stale second session after logout ---
    section("Attack 2: stale second session after logout")
    jarA, jarB = requests.Session(), requests.Session()
    rA = login(jarA)
    rB = login(jarB)
    csrfA = rA.json().get("csrf_token")
    jarA.post(f"{BASE_URL}/api/logout", headers={"X-CSRF-Token": csrfA})
    auth_a = jarA.get(f"{BASE_URL}/api/me").json().get("authenticated")
    auth_b = jarB.get(f"{BASE_URL}/api/me").json().get("authenticated")
    print(f"jarA (logged out) authenticated={auth_a}; jarB (still logged in) authenticated={auth_b}")
    results["attack2_stale_second_session"] = (
        "PASS (logout is session-scoped; jarB correctly independent)"
        if auth_a is False and auth_b is True
        else f"UNEXPECTED (jarA_authenticated={auth_a}, jarB_authenticated={auth_b})"
    )

    section("SUMMARY")
    for k, v in results.items():
        print(f"{k}: {v}")


if __name__ == "__main__":
    main()
