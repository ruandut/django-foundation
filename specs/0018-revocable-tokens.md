# 0018 — Revocable sign-in tokens: the blacklist, and the refresh token in an HttpOnly cookie

- **Status:** Done (2026-12-24)
- **Depends on:** 0016 (two-factor sign-in), 0017 (secure by default); SimpleJWT's
  `token_blacklist`
- **Django apps:** `foundation.security`, `foundation.mfa`
- **Touches:** security / mfa / jobs / settings

## Why
A security audit of a project built on this package found that a signed-in session can't be
ended, and every project wired in the same way has the same gap:

- **Rotation revokes nothing.** Projects set `ROTATE_REFRESH_TOKENS` but not SimpleJWT's
  blacklist, so SimpleJWT skips blacklisting without a word. A rotated refresh token works for
  its full lifetime, and a stolen one can be refreshed forever.
- **Signing out only forgets.** There's no endpoint that ends a session; frontends clear their
  storage, and a copied refresh token keeps working.
- **A password change may not end sessions.** Only a project that set `CHECK_REVOKE_TOKEN` gets
  that, and the claim it adds puts a fingerprint of the password hash in every token.
- **The refresh token sits in JavaScript's reach.** `LoginView` and the 2FA step return it in
  JSON, so frontends keep it in `localStorage`, where any script on the page can read it. A
  compromised npm package would turn one moment of XSS into a session that never ends.

The fix belongs here, so every project gets it from one implementation.

## Scope
- In: the blacklist with blacklisting after rotation; a refresh serializer that locks the token,
  handles reuse (a short grace for tabs racing, otherwise every token of the account is
  blacklisted) and is used by a refresh view; a sign-out view; password changes blacklisting
  the account's tokens; the refresh token set as an HttpOnly cookie by `LoginView`, the 2FA step
  and refresh, and read only from there; CSRF checks on the routes that read the cookie; a daily
  Hatchet task that flushes expired tokens; a settings function and system checks.
- Out (later specs): a fixed upper limit on a session's length (an `auth_time` claim carried
  through rotation); a list of signed-in devices and "sign out everywhere" for the person;
  checking revocation on every request with an access token; websockets (the access token they
  take as a first message is unchanged).

## Design notes

### Settings
- `foundation.settings.tokens(env, *, debug=False, access=timedelta(minutes=15),
  refresh=timedelta(days=14))` returns:
  - `SIMPLE_JWT`: the two lifetimes, `ROTATE_REFRESH_TOKENS` and `BLACKLIST_AFTER_ROTATION` on,
    `TOKEN_REFRESH_SERIALIZER` set to `foundation.security.tokens.RefreshSerializer`. A project
    merges its own keys over it.
  - `REFRESH_COOKIE`: `{"name": "refresh_token", "path": "/api/auth/token/", "secure": https,
    "samesite": "Strict"}`, where `https` is read as in `security()` (`HTTPS`, default
    `not debug`), so a site served over plain http still gets a cookie the browser keeps. The
    path is where the project mounts its token routes; a project changes it if they live
    elsewhere.
  - `TOKEN_REUSE_GRACE_SECONDS`: 10.
  - `TOKEN_CSRF_HEADER`: `"X-Requested-With"`.
- `rest_framework_simplejwt.token_blacklist` goes in `INSTALLED_APPS` (the README's wiring and
  the upgrade steps say so). SimpleJWT's own migrations add its two tables.

### Issuing tokens
- One helper, `foundation.security.tokens.respond(response_data, refresh)`, builds every answer
  that hands out tokens: the body carries `access` only, and the refresh token goes in the
  cookie with `HttpOnly` and `Max-Age` the refresh lifetime. `LoginView`, `foundation.mfa`'s
  `LoginView` and the refresh view all use it. (`mfa` already imports `security`'s throttles;
  `security` keeps reaching `mfa` only through its services, guarded by `is_installed`.)
- Every token is minted through the serializer's `get_token`, so SimpleJWT records each one as
  an `OutstandingToken`.

### Refresh
- `foundation.security.views.RefreshView` (`POST`): reads the cookie, never a body field.
  Public (no authentication classes, `AllowAny`), throttled with `AuthThrottle`, CSRF-checked
  (below). Answers `{"access"}` and a new cookie; 401 with no or a bad cookie, and the cookie is
  cleared.
- `RefreshSerializer`, in one transaction, with the token's `OutstandingToken` row locked
  (`select_for_update`), so two requests with the same token can't both rotate it:
  - not blacklisted → SimpleJWT's rotation: the old token blacklisted, a new one outstanding;
  - blacklisted less than `TOKEN_REUSE_GRACE_SECONDS` ago → 401 with code `token_rotated`, and
    nothing else changes: another tab just won the race, and the browser already holds its new
    cookie, so the frontend retries once;
  - blacklisted longer ago → treated as stolen: every outstanding, unexpired refresh token of
    that user is blacklisted, and 401 with code `token_reused`. Every device signs in again.
  - user inactive → 401 (SimpleJWT checks it).

### Sign-out
- `foundation.security.views.LogoutView` (`POST`): blacklists the token in the cookie, if any
  and valid, and clears the cookie. Always 204, so it says nothing about the token. Public and
  CSRF-checked, so a stale access token can't stop someone signing out.

### CSRF on the cookie routes
Refresh and sign-out are the only routes that read the cookie, so only they need it:
- `SameSite=Strict` on the cookie;
- an `Origin` header, when present, must be the request's own origin (scheme and host as Django
  sees them, so behind a proxy `SECURE_PROXY_SSL_HEADER` matters) or one of
  `CSRF_TRUSTED_ORIGINS`, else 403;
- the `TOKEN_CSRF_HEADER` must be present, else 403: a page on another site can't send a custom
  header without a CORS preflight.
Every other endpoint keeps `Authorization: Bearer`, which a browser never adds on its own, so
it needs no CSRF token.

### Password changes
- A `pre_save` receiver on the user model, connected in `foundation.security`'s `ready()` when
  the blacklist is installed: when the stored password hash differs from the database's, every
  outstanding refresh token of that user is blacklisted after commit. That covers the admin,
  `changepassword`, `set_unusable_password` and any reset page a project adds. Access tokens
  already issued live out their lifetime.
- `CHECK_REVOKE_TOKEN` is no longer needed; the README says projects can turn it off (it puts a
  fingerprint of the password hash in every token).

### Cleanup
- `foundation.security.tasks.flush_expired_tokens`, in `TASKS` with a daily cron, runs
  SimpleJWT's `flushexpiredtokens`, which deletes outstanding and blacklisted rows whose tokens
  have expired. A sync task: `close_old_connections()` around it. The worker picks it up like
  the backups' tasks.

### System checks
- `foundation.E009`: `token_blacklist` isn't in `INSTALLED_APPS`.
- `foundation.E010`: `BLACKLIST_AFTER_ROTATION` or `ROTATE_REFRESH_TOKENS` is off.
- `foundation.W011`: `TOKEN_REFRESH_SERIALIZER` isn't `RefreshSerializer` (or a subclass), so
  reuse isn't handled.
- `foundation.E012`: `tokens()`'s settings (`REFRESH_COOKIE`) are missing.

### What a project changes (a minor version: breaking)
- Settings: `globals().update(foundation.tokens(env, debug=DEBUG))`, its own `SIMPLE_JWT` keys
  merged over the result, and `token_blacklist` installed. Then `migrate`.
- URLs: `token/refresh/` → `foundation.security.views.RefreshView`, and a new
  `token/logout/` → `LogoutView`, under the cookie's path.
- Frontend: tokens answers no longer carry `refresh`. Keep the access token in memory; on load,
  refresh once to get one (send the CSRF header); refresh with the cookie, not a body; call
  sign-out; delete any token kept in `localStorage`. Retry once on `token_rotated`; serialise
  refreshes across tabs with `navigator.locks` where it exists (it doesn't over plain http,
  where the grace covers the race).
- Everyone signs in again once: refresh tokens issued before the upgrade were never recorded
  and aren't in a cookie.

## Scenarios

### AT-0018-01 — Signing in sets the refresh cookie, not a refresh token in the answer
- Given an account without a second factor
- When I sign in with my password
- Then the answer has `access` and no `refresh`
- And it sets the refresh cookie: HttpOnly, SameSite=Strict, the configured path, and a
  Max-Age of the refresh lifetime

### AT-0018-02 — The second step of 2FA sets the cookie too
- Given an account with an authenticator app
- When I finish signing in with a code
- Then I get `access` and the refresh cookie, and no `refresh` in the answer

### AT-0018-03 — Refreshing reads the cookie and rotates it
- Given I'm signed in
- When I refresh
- Then I get a new access token and a new cookie
- And sending the old token again, after the grace, is refused

### AT-0018-04 — A refresh token in the body is ignored
- Given I'm signed in
- When I refresh with the token in the body and no cookie
- Then it's refused with 401

### AT-0018-05 — A reused refresh token signs the account out everywhere
- Given I'm signed in on two devices, and one device's token was rotated longer ago than the
  grace
- When that old token is sent
- Then it's refused with `token_reused`
- And neither device's current token refreshes any more

### AT-0018-06 — Two tabs refreshing at once don't sign me out
- Given two requests send the same refresh cookie at the same moment
- Then one rotates it, the other is told `token_rotated`
- And a retry with the new cookie succeeds, and I stay signed in

### AT-0018-07 — Signing out ends that session only
- Given I'm signed in on two devices
- When I sign out on one
- Then its cookie is cleared and a copy of its token is refused
- And the other device still refreshes

### AT-0018-08 — Signing out always answers the same
- When I sign out with no cookie, a garbled one or an already-blacklisted one
- Then I get 204 and the cookie is cleared

### AT-0018-09 — Changing my password signs out every session
- Given I'm signed in on two devices
- When my password is changed, by me or an admin, or made unusable
- Then neither device can refresh any more

### AT-0018-10 — Saving my account without a new password keeps my sessions
- Given I'm signed in
- When an admin changes my name or email
- Then I can still refresh

### AT-0018-11 — An inactive account can't refresh
- Given I'm signed in
- When an admin makes my account inactive
- Then refreshing is refused

### AT-0018-12 — Another site can't use the cookie
- Given I'm signed in
- When a refresh or sign-out arrives with another site's `Origin`, or without the CSRF header
- Then it's refused with 403, and my token is neither rotated nor blacklisted

### AT-0018-13 — A trusted origin is accepted
- Given the frontend runs on an origin listed in `CSRF_TRUSTED_ORIGINS`
- When it refreshes from there with the header
- Then it works

### AT-0018-14 — The cookie is Secure exactly when HTTPS is on
- With `HTTPS` on (or debug off and `HTTPS` unset), the cookie is `Secure`
- With `HTTPS=false`, it isn't, so a site served over plain http keeps it

### AT-0018-15 — Expired tokens are flushed daily
- Given an outstanding token and a blacklisted one that have expired, and one that hasn't
- When the cleanup task runs
- Then the expired rows are gone and the current token still refreshes

### AT-0018-16 — A project wired in wrong hears about it at startup
- Given a project without the blacklist installed, with blacklisting after rotation off, with
  another refresh serializer, or without `tokens()`'s settings
- When it runs `manage.py check`
- Then it gets E009, E010, W011 or E012, naming what to fix

### AT-0018-17 — Sign-in is still protected as before
- When I sign in without a solved captcha, or past the per-IP limit
- Then I'm refused as before, and no cookie is set

## Decisions
Ruan chose (2026-12-24), with the project that raised it (rent-tracker spec 0018):

- **Keep JWTs**, rather than moving the API to Django's sessions: once revocable they're as
  secure, and the projects on this package already use SimpleJWT, some over websockets.
- **SimpleJWT's `token_blacklist`** for revocation, rather than a session table of our own.
- **The refresh token in an HttpOnly cookie; the access token stays in memory** and in the
  `Authorization` header, so only refresh and sign-out need CSRF protection.
- **Built here**, so every project gets it.
- **Reuse ends every session of the account**, not only the one the token came from:
  simplest, and reuse outside the grace means theft.
- **Access tokens aren't checked against the blacklist**: one issued before a revoke lives up
  to its 15 minutes.
- **A fixed session limit** is a later spec.

This changes the architecture table's rule only in what it already allows (SimpleJWT, no
session auth for the API).

## Implementation notes
Built as designed. Key files:

- `src/foundation/settings.py`: `tokens()`.
- `src/foundation/security/services.py`: rotating (`rotate`, the row locked with
  `select_for_update`), signing out, `revoke_all`, the password-change receiver and the flush.
  The only code that writes the blacklist's rows.
- `src/foundation/security/tokens.py`: `RefreshSerializer`, `respond()` and clearing the
  cookie, and the CSRF check (`X-Requested-With`, then `Origin` against the request's own
  origin and `CSRF_TRUSTED_ORIGINS`, wildcards included as Django reads them).
- `src/foundation/security/views.py`: `LoginView` answers through `respond()`; new
  `RefreshView` and `LogoutView`. `foundation/mfa/views.py`'s `LoginView` uses `respond()`.
- `src/foundation/security/apps.py`: E009, E010, W011, E012; the `pre_save` receiver,
  connected only with the blacklist installed.
- `src/foundation/security/tasks.py`: `flush-expired-tokens`, cron `17 3 * * *` (UTC), in
  `TASKS` only with the blacklist installed.
- Tests: `tests/test_tokens.py` (AT-0018-01..17); `test_security.py` and `test_mfa.py` now
  refresh with the cookie.

Deviations and additions:

- **Only a token blacklisted by rotation counts as reused.** As written, any blacklisted
  token sent after the grace would end every session. That would make a password change, a
  sign-out or a reuse response end the *next* sign-in too: the other device, still holding its
  revoked cookie, refreshes an hour later and signs out the session just started. So tokens
  blacklisted by signing out, a password change or a reuse are also marked "revoked" in the
  cache (Postgres) for the refresh lifetime, and sending one again is plain 401
  `token_not_valid`. A mark lost to the cache's culling makes that token count as reused:
  more sign-outs, never fewer. AT-0018-05, 07 and 09 cover it.
- **A refresh refused as `token_rotated` leaves the cookie alone**; every other refusal clears
  it. Clearing it would delete the new cookie the winning tab just got.
- **A refresh token with no `OutstandingToken` row is refused** (`token_not_valid`): those
  were issued before the upgrade, or flushed.
- The tokens `LoginView` makes for someone who then owes a second factor are recorded as
  outstanding but never sent; the daily flush removes them once expired.
- A password hash Django upgrades on sign-in (a new hasher or iteration count) is a new hash,
  so it ends the account's other sessions once, after a Django upgrade.

Not tested: a real browser (the cookie's `SameSite`/`Path` handling and `navigator.locks`
are the browser's; tests check the `Set-Cookie` header and send cookies by hand), and a real
Hatchet server (the task runs through the SDK's `mock_run`, the cron is read from its config).
