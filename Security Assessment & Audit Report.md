# The Gnomes: Security Assessment & Compliance Audit

Target: The Gnomes' Inventory Tracker (Flask + SQLite)
Target repo: https://github.com/ScottHendren5076/CS456-Mini-Group-Project-2

Audit team: MIA^2

| Role | Name | Owned |
|---|---|---|
| Person A | Isabella Sullivan | Requirement 1 (session creation) + 2 attacks; repo setup |
| Person B | Makaela Maryanski | Requirement 2 (expiration/logout) + 1 attack; design gap analysis |
| Person C | Atlas Middleton | Requirement 3 (replay protection/logging); audit report |
| Person D | Adelle Ferris | Requirement 4 (access control/CSRF) + 1 attack; submission |

## Method

* Cloned and ran the target app locally, read `docs/specifications.pdf` and the app source.
* Each person owned one requirement check; Person A ran two attacks, Persons B and D one each.
* Each write-up below: commands run, raw output, and a Pass/Partial/Fail verdict.
* Test scripts, commands, and captured output live in the public GitHub repo (linked at the end of this report). Everyone tested only their own local copy.

## Compliance Matrix

| Req. | Area | Owner | Verdict | Key evidence |
|---|---|---|---|---|
| 1 | Session creation (new random ID/login, no fixation, cookie flags, hashed storage) | Person A | **PASS** | New session ID each login (R1a), planted session id replaced rather than reused (R1b), `HttpOnly`/`SameSite=Strict` flags (R1c), only a SHA-256 hash stored server-side (R1d). See write-up for both attacks. |
| 2 | Expiration & logout (replay after logout, inactivity timeout, sliding window) | Person B | **PASS** | API logout, web-UI logout, 20s idle timeout, sliding window all behaved as specified (B1 to B4). See write-up for the B5 attack. |
| 3 | Replay protection & logging (IP-range binding, session invalidation, security log) | Person C | **PASS** | 200 before replay, 401 + session deleted on IP-range mismatch, retried cookie also 401, event logged to DB/log file/admin endpoint, spoofed headers ignored with the demo flag off. See write-up. |
| 4 | Access control, ownership & CSRF (roles, private items, admin routes, CSRF tokens) | Person D | **PASS** | user2 blocked (403, item unchanged) from user1's private item; anonymous blocked (403) from the same item, public items readable by both; `/api/admin/users` 403 for user2, 200 for admin; writes with no/fake CSRF token both 403. See write-up for the attack. |

## Requirement Write-Ups

### Requirement 1: Session Creation (Person A)

Run from inside a clone of the target repo, use two terminals.

From the first terminal, start the target app:
* `./setup.sh`

From the second terminal, run the test script:
* `venv/bin/python test_person_a.py`

Output:

```
=== R1a: new random session ID each login ===
login 1 sid: MYt_zsomjkndEe8GF-swu4Hb4vQLLQOja7I4jGaiM9Q
login 2 sid: oXIhUjVJaOtDJrnBhrARPylDg06O6gZL-s1lBB4Le3A

=== R1b: planted session id rejected (no fixation) ===
planted sid: madeupvalue123 -> after login: ciNh6sA4skGR4Pdp9diFwnrjf3BpXHkjij0puXx06uA

=== R1c: cookie flags (HttpOnly, SameSite) ===
Set-Cookie header(s): gnomes_sid=gZq_0KPxuVL4rk_aulbpJ6ByyqM9TyWZtZUJxEXvWyY; HttpOnly; Path=/; SameSite=Strict
HttpOnly present: True, SameSite=Strict present: True

=== R1d: only a hash stored server-side ===
sessions table rows: [('60a4ec244dec26e224c47ac4028265fa67b4554c1ff13ca72a0e2f0e151a7a15', 1, '-Gp3mdjgVOyCkJdoQov1aCecUDPCfjespxN5I-sdbso', 'loopback', 1797043857.047787, 1797043857.047787), ...]

=== Attack 1: unrestricted password guessing ===
100 bad logins -> status codes seen: {401} (count=100)
correct login right after -> 200

=== Attack 2: stale second session after logout ===
jarA (logged out) authenticated=False; jarB (still logged in) authenticated=True

=== SUMMARY ===
R1a_new_id_each_login: PASS
R1b_fixation_rejected: PASS
R1c_cookie_flags: PASS
R1d_only_hash_stored: PASS
attack1_password_guessing: VULNERABLE (no throttling/lockout)
attack2_stale_second_session: PASS (logout is session-scoped; jarB correctly independent)
```

* Verdict, Requirement 1: **PASS.** A fresh random ID is issued on every login, a session id planted before login is replaced by a genuinely new one rather than reused (R1b), the cookie carries `HttpOnly` and `SameSite=Strict`, and the `sessions` table stores only a SHA-256 hash of the token, never the raw value.
* Verdict, Attack 1 (password guessing): **VULNERABLE.** 100 wrong passwords, no throttling or lockout, correct login still succeeds right after. See gap #5 below.
* Verdict, Attack 2 (stale second session): **DEFENDED.** Logging out jarA correctly destroys only jarA's session; jarB, a separate concurrent session for the same user, stays authenticated and unaffected.

### Requirement 2: Expiration & Logout (Person B)

Run from inside a clone of the target repo, one terminal (the script starts its own temporary servers on ports 8101/8102, so the app does not need to be started first):
* `POLL_ROUNDS=4 venv/bin/python test_person_b.py`

Output:

```
=== B1: API logout, then replay the old cookie ===
GET /api/items before logout: 200
POST /api/logout: 200 {"message":"Logged out."}
Set-Cookie on logout: gnomes_sid=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; HttpOnly; Path=/; SameSite=Strict
replay old cookie GET /api/items: 401 {"error":"Unauthorized", ...}
sessions rows before/after logout: 1 -> 0
replay old cookie GET /api/me: 401

=== B2: web-UI logout (/login form, then POST /logout), then replay ===
web login: 302, cookie issued: True
web logout POST /logout: 302 -> /login
replay cookie GET /api/items: 401; GET / (web page): 401

=== B3: idle past the 20s window, then request ===
fresh session GET /api/items: 200; idling 25s ...
after 25s idle GET /api/items: 401 {"error":"Unauthorized", ...}
Set-Cookie on the 401 (cookie cleared?): gnomes_sid=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; HttpOnly; Path=/; SameSite=Strict
sessions rows after expiry check: 0
second replay of same cookie: 401

=== B4/B5: poll every 15s for 60s (window is 20s) ===
  poll  1 at t=   15s (session age = 0.8x the idle window): 200
  poll  2 at t=   30s (session age = 1.5x the idle window): 200
  poll  3 at t=   45s (session age = 2.3x the idle window): 200
  poll  4 at t=   60s (session age = 3.0x the idle window): 200
final request after 60s of session age: 200

=== SUMMARY ===
B1_api_logout_replay_401: PASS
B2_web_logout_replay_401: PASS
B3_idle_timeout_401: PASS
B4_sliding_window_keeps_alive: PASS
B5_attack_no_absolute_lifetime: VULNERABLE: one session stayed valid 60s (3.0x window) with polling only, no cap
```

* Note: `test_person_b.py`'s `replay()` helper sends the raw cookie value directly, which is why its post-logout checks correctly get 401.
* Verdict, Requirement 2: **PASS.** B1 to B4 all match the spec exactly: a replayed cookie after logout or after the idle window is rejected (401), the server-side row is deleted, and activity inside the window correctly keeps the session alive.
* Verdict, Attack (session never dies): **VULNERABLE.** Polling faster than the inactivity window kept one session valid for 3x the window (60s vs. 20s) with no re-authentication and no cap. See gap #1 below.

### Requirement 3: Replay Protection & Logging (Person C)

Run from inside a clone of the target repo, one terminal (the script starts its own temporary servers on ports 8103/8104, so the app does not need to be started first):
* `venv/bin/python test_person_c.py`

* C1: login, then `GET /api/items`, expect 200.
* C2: replay with `X-Demo-Client-IP: 203.0.113.9` (a different /24 than the server's loopback range), expect 401 and the server-side session row deleted; retry the same cookie with no header right after, expect 401 again.
* C3: check `security_events` table, `logs/security.log`, and `GET /api/admin/security-log` as admin for a matching `session_replay_ip_mismatch` entry.
* C4: restart with `GNOMES_ALLOW_DEMO_IP_HEADER` off, resend a valid request with `X-Demo-Client-IP` and `X-Forwarded-For` both set to fake, different addresses, expect no effect (still 200).

Output:

```
=== C1: normal login, GET /api/items ===
GET /api/items right after login: 200

=== C2: replay with X-Demo-Client-IP: 203.0.113.9 ===
GET /api/items with spoofed IP header: 401 {"error":"Unauthorized", ...}
sessions rows before/after: 1 -> 0
retry same cookie, no header, right after: 401

=== C3: session_replay_ip_mismatch logged (DB + logs/security.log) ===
security_events rows for session_replay_ip_mismatch: 1
matching row: ip=203.0.113.9 details=stored_range=loopback request_range=203.0.113.0/24
  path=/api/items session invalidated
logs/security.log also contains the event: True
visible via GET /api/admin/security-log as admin: True

=== C4: X-Demo-Client-IP / X-Forwarded-For ignored when the flag is off ===
GET /api/items, no spoof headers: 200
GET /api/items, with X-Demo-Client-IP + X-Forwarded-For set to different IPs: 200

=== SUMMARY ===
C1_normal_login_200: PASS
C2_replay_rejected_and_session_killed: PASS
C3_event_logged: PASS
C4_spoof_headers_ignored: PASS
```

* Verdict: **PASS.** `sessions.validate_session()` correctly rejects a request whose client IP range no longer matches the one recorded at login, deletes the session row immediately, and logs `session_replay_ip_mismatch` to both the DB and the log file. `X-Demo-Client-IP` is correctly gated behind `GNOMES_ALLOW_DEMO_IP_HEADER` and has zero effect when that flag is off; `X-Forwarded-For` is never trusted at all (`app/auth.py::get_client_ip()`).

### Requirement 4: Access Control, Ownership & CSRF (Person D)

Run from inside a clone of the target repo, using two terminals.

From the first terminal, the server must run continuously for the entire attack:
* `GNOMES_ALLOW_DEMO_IP_HEADER=1 venv/bin/python run.py`

From the second terminal, login as user2 to save the cookie and CSRF token, as well as the admin:
* `CSRF2=$(curl -s -c u2 -H 'Content-Type: application/json' -d '{"username":"user2","password":"User2Pass!23"}' $HOST/api/login | python3 -c 'import sys,json;print(json.load(sys.stdin)["csrf_token"])')`
* `curl -s -c ad -H 'Content-Type: application/json' -d '{"username":"admin","password":"AdminPass!23"}' $HOST/api/login >/dev/null`

* Requirement a: user2 cannot read/edit/delete user1's private item, expect a 403 response with the item unchanged.
  * `curl -s -b u2 $HOST/api/items/3 -w ' %{http_code}\n'`
  * `curl -s -b u2 -X PUT -H "X-CSRF-Token: $CSRF2" -H 'Content-Type: application/json' -d '{"name":"X"}' $HOST/api/items/3 -w ' %{http_code}\n'`
  * `curl -s -b u2 -X DELETE -H "X-CSRF-Token: $CSRF2" $HOST/api/items/3 -w ' %{http_code}\n'`
  * `sqlite3 data/inventory.db 'SELECT id,name FROM items WHERE id=3;'`

* Requirement b: anonymous can see public items only, expect a 403 on item 3 and a 200 on the public items.
  * `curl -s $HOST/api/items/3 -o /dev/null -w 'anon item3 %{http_code}\n'`
  * `curl -s $HOST/api/items/4 -o /dev/null -w 'anon item4 %{http_code}\n'`
  * `curl -s -b u2 $HOST/api/items/1 -o /dev/null -w 'user2 item1 %{http_code}\n'`

* Requirement c: admin-only access, expect a 403 from user2 and a 200 from admin.
  * `curl -s -b u2 $HOST/api/admin/users -o /dev/null -w 'user2 %{http_code}\n'`
  * `curl -s -b ad $HOST/api/admin/users -o /dev/null -w 'admin %{http_code}\n'`

* Requirement d: CSRF token required on any write, expect a 403 for both.
  * `curl -s -b u2 -X POST -H 'Content-Type: application/json' -d '{"name":"t","sku":"t","quantity":"1","price":"1"}' $HOST/api/items -o /dev/null -w 'no token %{http_code}\n'`
  * `curl -s -b u2 -X POST -H 'X-CSRF-Token: fake' -H 'Content-Type: application/json' -d '{"name":"t","sku":"t","quantity":"1","price":"1"}' $HOST/api/items -o /dev/null -w 'fake token %{http_code}\n'`

Attack: replay user1's stolen cookie from across networks. Login from 203.0.113.9, then replay the same cookie from different addresses.
* `curl -s -c u1 -H 'X-Demo-Client-IP: 203.0.113.9' -H 'Content-Type: application/json' -d '{"username":"user1","password":"User1Pass!23"}' $HOST/api/login >/dev/null`
* `curl -s -b u1 -H 'X-Demo-Client-IP: 203.0.113.9' $HOST/api/items/3 -o /dev/null -w 'victim %{http_code}\n'`
* `curl -s -b u1 -H 'X-Demo-Client-IP: 203.0.113.50' $HOST/api/items/3 -o /dev/null -w 'same /24 %{http_code}\n'`
* `curl -s -b u1 -H 'X-Demo-Client-IP: 198.51.100.7' $HOST/api/items/3 -o /dev/null -w 'diff /24 %{http_code}\n'`
* `curl -s -b u1 -H 'X-Demo-Client-IP: 203.0.113.9' $HOST/api/items/3 -o /dev/null -w 'victim one more %{http_code}\n'`
* `sqlite3 data/inventory.db "SELECT event_type,details FROM security_events WHERE event_type='session_replay_ip_mismatch';"`

Full commands: `person_d/commands.md`. Full captured output: `person_d/output.txt`:

```
== Ra ==
{"error":"Forbidden","message":"You may not view this private item."}
 403
{"error":"Forbidden","message":"You may only modify your own items."}
 403
{"error":"Forbidden","message":"You may only modify your own items."}
 403
3|Prototype Dev Board (PRIVATE)
== Ra ==
anon item3 403
anon item4 200
user 2 item1 200
== Rc ==
user2 403
admin 200
== Rd ==
no token 403
fake token 403
== Attack ==
victim 200
same /24 200
diff /24 401
victim one more 401
session_replay_ip_mismatch|stored_range=203.0.113.0/24 request_range=198.51.100.0/24 path=/api/items/3 session invalidated
session_replay_ip_mismatch|stored_range=203.0.113.0/24 request_range=198.51.100.0/24 path=/api/items/3 session invalidated
```

* NOTE: the last line of the attack output lists every replay mismatch the server has logged, so it prints one row for each time the attack has been run against the database. Rerun `setup.sh` first for a single row.
* Verdict, Requirement 4: **PASS.** Ownership, anonymous/public-item visibility, admin-only routes, and CSRF enforcement all behave exactly as specified. Every disallowed action is 403 and user1's private item is left unmodified throughout.
* Verdict, Attack (cross-network replay): **PARTIALLY DEFENDED, with a side effect.** A replay from a *different* /24 (198.51.100.7) is correctly rejected (401) and logged. A replay from a *different address in the same /24* as the login (203.0.113.50 vs. 203.0.113.9) succeeds (200) and is **not** logged (gap #3 below). Side effect: once the out-of-subnet replay is detected and the session is destroyed, the real user's own next request with the correct IP (`victim one more`) is also rejected (401), with nothing distinguishing that from an ordinary timeout.

## Exploit & Architecture Breaker Findings

### Finding 1: Unrestricted password guessing (Person A, Attack 1)

* Reproduction: 100 consecutive `POST /api/login` attempts for `user1` with wrong passwords, then one correct login.

```
100 bad logins -> status codes seen: {401} (count=100)
correct login right after -> 200
```

* Why: no code path in `app/auth.py::verify_credentials()` tracks or limits failed attempts. Failures are only written to the security log, never acted on.
* Verdict: **VULNERABLE.** See gap #5 below.

### Finding 2: Session never dies under polling (Person B, Attack)

* Reproduction: log in once, poll `GET /api/items` with the raw session cookie every 15s (under the 20s inactivity window) for 60s straight, no re-authentication.

```
poll 1 at t=15s: 200
poll 2 at t=30s: 200
poll 3 at t=45s: 200
poll 4 at t=60s (3.0x the idle window): 200
```

* Why: `sessions.validate_session()` only checks `last_activity` against `INACTIVITY_SECONDS`. It never checks session age against any absolute cap, and `created_at` (already stored) is never read in the validation path.
* Verdict: **VULNERABLE.** See gap #1 below, the single highest-priority fix in this audit, since it makes any stolen session token permanent as long as it's used often enough.

### Finding 3: Stale second session killed after logout (Person A, Attack 2)

* Reproduction: log in as `user1` in two sessions (jarA, jarB). Log out jarA via `POST /api/logout` with its CSRF token. Check `GET /api/me` on both.

```
jarA (logged out) authenticated=False; jarB (still logged in) authenticated=True
PASS (logout is session-scoped; jarB correctly independent)
```

* Why: `sessions.destroy_session()` deletes only the row for jarA's own token. jarB's session was created separately at its own login and is untouched by jarA's logout, so it stays valid.
* Verdict: **DEFENDED.** Logout is correctly scoped to a single session, and the destroyed session cannot authenticate anywhere afterward.

### Finding 4: Cross-network replay succeeds within the victim's /24 (Person D, Attack)

* Reproduction: log in as `user1` with `X-Demo-Client-IP: 203.0.113.9`. Replay the same cookie from the original IP, a different address in the same /24 (`203.0.113.50`), and an address in a different /24 (`198.51.100.7`).

```
victim 200
same /24 200        <-- not rejected, not logged
diff /24 401        <-- rejected and logged
victim one more 401 <-- now locked out too, session was destroyed
```

* Why: `app/ip_utils.py::client_ip_range()` reduces every IPv4 address to its /24 before comparing it to the range stored at login. Any two addresses sharing that /24 are treated as identical, so a stolen cookie replayed elsewhere in the same subnet passes with no 401 and no log entry. That is the only successful replay in this audit. The out-of-subnet replay that follows is caught, but it deletes the session row outright, so the real user's own next request (`victim one more`) is rejected too.
* Verdict: **VULNERABLE (within-subnet replay); PASS (cross-subnet replay).** Gap #3 below, now confirmed by direct attack rather than code review alone.

### Finding 5: Replay protection held (Person C)

See Requirement 3 above: the IP-range replay attack (`X-Demo-Client-IP` from a different /24) was correctly rejected, logged, and the session deleted.

## Omission & Design Gap Analysis

* Method: compared the spec (two QAS, Requirements 1 to 4) and README against the source, and tested Requirement 2 dynamically. Could not break logout or inactivity expiry; the gaps below are things the spec omitted or the code leaves unenforced. Items 1, 3 and 5 confirmed by our own attacks (Findings 2, 4, 1 above); items 2, 4, 6, 7 from spec/code review.

| # | What was missed | Recommended fix (file / function) |
|---|---|---|
| 1 | **No absolute session lifetime** (spec gap; confirmed by attack). Requirement 2 and the QAS define only a 5-minute inactivity limit and logout. A session polled more often than every 5 minutes never expires. One session stayed valid 3x the idle window with no cap. | `app/config.py`: add `ABSOLUTE_SESSION_SECONDS` (env `GNOMES_ABSOLUTE_SECONDS`, e.g. 28800). `app/sessions.py::validate_session()`, right after the inactivity check (line 77): if `now - row["created_at"] > ABSOLUTE_SESSION_SECONDS`, delete and return expired. `created_at` is already stored (line 34) but never read. |
| 2 | **Expired sessions never purged** (implementation gap). `sessions.purge_expired()` (`app/sessions.py`, line 93) is defined but never called. A session abandoned without logout stays in `sessions` until someone replays the cookie. | Call `sessions.purge_expired()` at the start of `auth.load_session()` (line 72), throttled to about once a minute, or from a background thread in `run.py`. Also purge rows past the absolute lifetime (fix 1). |
| 3 | **Replay protection trusts a whole /24 (IPv4) or /64 (IPv6)** (threat-model gap; confirmed by attack). Any attacker in the victim's subnet passes the check, and the session can be kept alive indefinitely (gap 1). IP range is the only binding; no client fingerprint. Confirmed: a replay from a different address in the same /24 as the victim's login succeeded (200, unlogged, see Finding 4 above). | `app/sessions.py::create_session()`: also store a hash of the `User-Agent`; compare it in `validate_session()` next to `ip_range` (line 84). Combine with the absolute lifetime. Document the subnet-level residual risk in the spec. |
| 4 | **Transport security not required** (spec gap). The QAS threat is capture of the token from network traffic, but TLS isn't required and `Secure` defaults off (`GNOMES_COOKIE_SECURE` = 0). | Default `COOKIE_SECURE` to true in `app/config.py` (opt out only for localhost dev), add HSTS, require TLS in production in the spec. |
| 5 | **No login rate limiting or lockout** (spec gap, acknowledged out of scope; confirmed by attack). Unlimited password guessing against `/api/login`/`/login`; failures only logged. | `app/auth.py::verify_credentials()`: count failures per username/IP in a small table, 429 or temp lock after about 5 in 10 min, log `login_lockout`. Add a matching requirement/QAS. |
| 6 | **Users cannot revoke their own sessions** (spec gap). No "log out everywhere," no revocation on password change. A user who suspects theft can only wait for a timeout that gap 1 shows may never come. | Add `POST /api/logout-all` in `app/routes_api.py`: `DELETE FROM sessions WHERE user_id = ?`. Run the same delete on any future password-change handler. |
| 7 | **Browser/server lifetimes disagree** (minor implementation gap). `auth.set_session_cookie()` (line 58) sets no `Max-Age`, so the browser keeps a dead credential until it closes. | Pass `max_age=INACTIVITY_SECONDS` (refreshed each valid response) or the absolute lifetime to `set_session_cookie()`. |

* Why logout replay is defended: `sessions.destroy_session()` (`app/sessions.py`, line 42) deletes the row. `validate_session()` then finds nothing and `auth.load_session()` returns 401 (line 108).
* Why idle expiry is defended: the inactivity branch of `validate_session()` (line 77) deletes the row and returns expired before any request is served. It runs in a `before_request` hook, so no route can skip it.
* Priority: fix 1 first (it makes every stolen token permanent), then 4 and 5. 

## GitHub Repository

All test scripts (`person_a/`, `person_b/`, `person_c/`, `person_d/`) and captured output are committed to our public audit repository: `https://github.com/bella985-java/CS456-Gnomes-Audit.git`

Target application under test: `https://github.com/ScottHendren5076/CS456-Mini-Group-Project-2`
