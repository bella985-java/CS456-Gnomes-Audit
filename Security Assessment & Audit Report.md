# Omission & Design Gap Analysis

Target: The Gnomes' Inventory Tracker (Flask + SQLite)

## Method

We compared the Gnomes' specification (two Quality Attribute Scenarios and Requirements 1-4) and README against their source code, and tested Requirement 2 dynamically on a local copy. We could not break logout or inactivity expiry; the weaknesses below are things the specification omitted or the code leaves unenforced. Item 1 was confirmed by an attack (reproduction steps are in Section e, with the script in our GitHub repository); items 2-7 come from specification and code review.

## Gaps and recommendations

| # | What was missed | Recommended fix (file / function) |
|---|---|---|
| 1 | **No absolute session lifetime** (spec gap; confirmed by our attack). Requirement 2 and the QAS define only a 5-minute inactivity limit and logout. A session polled more often than every 5 minutes never expires. In our test one session stayed valid for 9x the idle window with no cap. | In `app/config.py` add `ABSOLUTE_SESSION_SECONDS` (env `GNOMES_ABSOLUTE_SECONDS`, e.g. 28800). In `app/sessions.py::validate_session()`, right after the inactivity check (line 77), add: if `now - row["created_at"] > ABSOLUTE_SESSION_SECONDS`, delete the row, commit and return `SessionResult(False, "expired")`. `created_at` is already stored (line 34) but never read. Add the cap to Requirement 2 and the QAS response measure. |
| 2 | **Expired sessions are never purged** (implementation gap). `sessions.purge_expired()` (`app/sessions.py`, line 93) is defined but never called. A session abandoned without logout stays in the `sessions` table, with its CSRF token and IP range, until someone replays the cookie. Found by code review; not dynamically tested. | Call `sessions.purge_expired()` at the start of `auth.load_session()` (`app/auth.py`, line 72), throttled to about once a minute, or from a background thread started in `run.py`. Also make it delete rows past the absolute lifetime from recommendation 1. |
| 3 | **Replay protection trusts a whole /24 (IPv4) or /64 (IPv6)** (threat-model gap). The second QAS is about a captured token, but any attacker in the victim's subnet (shared Wi-Fi, campus or office network) passes the check, and the session can then be kept alive indefinitely (gap 1). IP range is the only binding; no client fingerprint. | In `app/sessions.py::create_session()` also store a hash of the `User-Agent`, and compare it in `validate_session()` next to the `ip_range` check (line 84). Combine with the absolute lifetime so a stolen token has a bounded useful life. Document the subnet-level residual risk in the spec. |
| 4 | **Transport security is not required** (spec gap). The QAS threat is capture of the token from network traffic, yet the specification does not require TLS, and the `Secure` cookie flag defaults to off (README: `GNOMES_COOKIE_SECURE` = 0). Over plain HTTP the token is readable by anyone on the path. | Default `COOKIE_SECURE` to true in `app/config.py` (opt out only for localhost development), add an HSTS header in the response hook, and add a spec requirement that production runs behind TLS. |
| 5 | **No login rate limiting or lockout** (spec gap; acknowledged in the README as out of scope). Unlimited password guessing against `/api/login` and `/login` is possible, and failures are only logged, not acted on. | In `app/auth.py::verify_credentials()` count failures per username and per IP in a small SQLite table and return 429 (or a temporary lock) after about 5 failures in 10 minutes, logging a `login_lockout` event in `security_log`. Add a matching requirement and QAS. |
| 6 | **Users cannot revoke their own sessions** (spec gap). There is no "log out everywhere" and no revocation of other sessions on password change (the README notes there is no password-change UI). A user who suspects theft can only wait for the timeout, which gap 1 shows may never come. | Add `POST /api/logout-all` in `app/routes_api.py` that runs `DELETE FROM sessions WHERE user_id = ?`, and run the same delete from any future password-change handler. |
| 7 | **Browser and server lifetimes disagree** (minor implementation gap). `auth.set_session_cookie()` (`app/auth.py`, line 58) sets no `Max-Age`, so the browser keeps a dead credential until it closes, long after the server dropped the session. | Pass `max_age=INACTIVITY_SECONDS` (refreshed on each valid response) or the absolute lifetime to `set_session_cookie()`. |

## Why the specified defenses held

**Logout replay:** `sessions.destroy_session()` (`app/sessions.py`, line 42), called by both logout routes, deletes the server-side row. `validate_session()` then finds no row for the token's SHA-256 hash and `auth.load_session()` aborts with 401 (`app/auth.py`, line 108).

**Idle expiry:** the inactivity branch of `validate_session()` (line 77) deletes the row and returns *expired* before any request is served, so the same cookie cannot be reused. Because validation happens in a `before_request` hook, no route can skip it.

## Priority
 
Fix 1 first (it makes every stolen token permanent), then 4 and 5. Fixes 1 and 2 are each about five lines of code.