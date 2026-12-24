# django-foundation

Reusable Django apps for the parts every internet-facing project needs: protection for its
sign-in routes, security headers, two-factor sign-in, background jobs and database backups. Install it once and
every project built on it shares the same fixes. For Django 6.1, DRF, SimpleJWT, Hatchet and
Postgres, with no Redis.

| App | What it gives you |
|---|---|
| `foundation.security` | An [ALTCHA](https://altcha.org) proof-of-work captcha on sign-in routes and the Django admin's login; rate limits per account and per IP; revocable sign-in tokens, the refresh token in an HttpOnly cookie, with sign-out; a Content Security Policy, Permissions-Policy and the other security headers; a Postgres cache table for all of it |
| `foundation.mfa` | Two-factor sign-in on [allauth.mfa](https://docs.allauth.org/en/latest/mfa/): each person adds an authenticator app, security keys or passkeys, and gets recovery codes; signing in (the API and the Django admin) then asks for one. Secrets encrypted at rest |
| `foundation.jobs` | One Hatchet client per process, task discovery (`TASKS = [...]` in each app's `tasks.py`) and `manage.py hatchet_worker` |
| `foundation.backups` | Scheduled `pg_dump` backups run by Hatchet, kept in a folder or Amazon S3 with retention; rolling the database back to one from Django admin, with the app in maintenance mode meanwhile |

## Installing

```bash
uv add "django-foundation @ https://github.com/ruandut/django-foundation/archive/refs/tags/v0.7.0.tar.gz"
```

Releases are listed on the repository's Releases page. A release tarball needs no `git` in the
image that builds your app. For S3 backups, add the
`s3` extra: `django-foundation[s3] @ …`.

**Upgrading:** move the tag in that URL, then do the **Upgrade steps** of every version after
yours, oldest first, from [Release notes](#release-notes) (or each version's GitHub Release).
`manage.py check` reports settings and middleware a version needs but a project lacks.

## Wiring it in

`settings.py`:

```python
import environ
from foundation import settings as foundation

env = environ.Env()
DEBUG = env.bool("DEBUG", default=False)  # off unless asked: debug loosens security

INSTALLED_APPS = [
    ...,
    "rest_framework",
    "rest_framework_simplejwt.token_blacklist",
    "django_altcha",
    "foundation.jobs",
    "foundation.security",
    "foundation.backups",   # optional
    "allauth",              # these four for two-factor sign-in (optional)
    "allauth.account",
    "allauth.mfa",
    "foundation.mfa",
    ...,
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    *foundation.SECURITY_MIDDLEWARE,   # above WhiteNoise
    *foundation.BACKUPS_MIDDLEWARE,    # if you use backups
    ...,
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    *foundation.MFA_MIDDLEWARE,        # if you use two-factor sign-in
    ...,
]

REST_FRAMEWORK = {
    ...,
    **foundation.rest_framework(env, debug=DEBUG),
}

# debug: secure cookies and HSTS are on unless DEBUG is (see "Security headers" below).
# secret_key: derive the captcha's key from it when ALTCHA_HMAC_KEY isn't set. Leave it out to
# make ALTCHA_HMAC_KEY required.
globals().update(foundation.security(env, debug=DEBUG, secret_key=SECRET_KEY))
# SIMPLE_JWT and the refresh token's cookie. Add SimpleJWT keys of your own by merging:
# SIMPLE_JWT = {**SIMPLE_JWT, "SIGNING_KEY": ...}
globals().update(foundation.tokens(env, debug=DEBUG))
globals().update(foundation.backups(env, media_root=MEDIA_ROOT, name="my-app"))
globals().update(foundation.mfa(env, issuer="My App"))  # shown in authenticator apps
HATCHET_WORKER_NAME = "my-app-worker"
```

Every helper returns plain settings, so anything can be changed afterwards, e.g.
`SECURE_CSP["img-src"].append("https://tiles.example.com")`. The environment variables they read
are listed at the top of [`foundation/settings.py`](src/foundation/settings.py).

`urls.py`:

```python
from foundation.security.login import protect_admin_login
from foundation.security.views import LoginView, LogoutView, RefreshView

protect_admin_login()  # the captcha on the Django admin's login

urlpatterns = [
    path("admin/", admin.site.urls),
    path("api/auth/", include("foundation.security.urls")),  # GET captcha/
    path("api/auth/token/", LoginView.as_view()),  # SimpleJWT behind the captcha (and 2FA)
    path("api/auth/token/refresh/", RefreshView.as_view()),  # under REFRESH_COOKIE's path
    path("api/auth/token/logout/", LogoutView.as_view()),
    path("api/auth/mfa/", include("foundation.mfa.urls")),  # two-factor sign-in
    ...,
]
```

Other views worth protecting take the `CaptchaProtected` mixin
(`foundation.security.views`), or call `foundation.security.captcha.verify(request)` and list
`with_defaults(AuthThrottle)` as their throttles.

DRF's throttles read their count and then write it, so requests sent together can all pass.
The package's own limits lock the count in Postgres first. For a limit of your own that has
to hold exactly, mix `ExactLimit` in before the DRF throttle:

```python
from foundation.security.throttling import ExactLimit


class ResetThrottle(ExactLimit, UserRateThrottle):
    scope = "reset"
```

### Security headers

Every page gets a Content Security Policy, Permissions-Policy, `X-Frame-Options: DENY`,
`X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin` and
`Cross-Origin-Opener-Policy: same-origin`, in debug too, so a policy violation shows up before
production. They come from Django's `SecurityMiddleware` and `foundation.SECURITY_MIDDLEWARE`
(which includes Django's `XFrameOptionsMiddleware`; listing that as well does no harm).
Permissions-Policy turns off the camera, microphone, location, payments and other browser
features the app doesn't use, and allows security keys and passkeys on the site's own pages
only.

Unless `DEBUG` is on, the session and CSRF cookies are also https-only and browsers get
`Strict-Transport-Security: max-age=31536000; includeSubDomains`. `HTTPS` overrides that either
way: `HTTPS=false` for a site served over plain http in production (sign-in breaks over http
otherwise: the browser drops https-only cookies), `HTTPS=true` to try it in debug. With
`includeSubDomains` every subdomain must be served over https too; a project that can't promise
that sets `SECURE_HSTS_INCLUDE_SUBDOMAINS = False` afterwards. Preloading is left
to the project (`SECURE_HSTS_PRELOAD = True`), and so is redirecting http to https: that's the
proxy's job, since healthchecks and internal calls use plain http.

Behind a proxy that ends TLS, set `NUM_PROXIES`: only then is its `X-Forwarded-Proto` trusted,
and without it Django sees every request as http and sends no HSTS.

`manage.py check` reports what's missing:

| Check | Means |
|---|---|
| `foundation.E004` | `foundation.security(...)`'s settings aren't applied |
| `foundation.E005` | `SecurityMiddleware` or an entry of `SECURITY_MIDDLEWARE` isn't in `MIDDLEWARE` |
| `foundation.W006` | `SECURITY_MIDDLEWARE` sits below WhiteNoise, so static files miss the headers |
| `foundation.W007` | HTTPS is on with no trusted proxy header; silence it if Django serves TLS itself |
| `foundation.W008` | Debug is on but cookies are https-only: `debug=DEBUG` probably wasn't passed |
| `foundation.E009` | `rest_framework_simplejwt.token_blacklist` isn't installed, so tokens can't be revoked |
| `foundation.E010` | `SIMPLE_JWT`'s `ROTATE_REFRESH_TOKENS` or `BLACKLIST_AFTER_ROTATION` is off |
| `foundation.W011` | `TOKEN_REFRESH_SERIALIZER` isn't `foundation.security.tokens.RefreshSerializer` (or a subclass), so reuse isn't caught |
| `foundation.E012` | `foundation.tokens(...)`'s settings (`REFRESH_COOKIE`, ...) aren't applied |
| `foundation.E013` | `DEFAULT_THROTTLE_RATES` has no rate for `auth`, `refresh` or `captcha`: merge `foundation.rest_framework(...)` |

### Sign-in tokens

`foundation.tokens(env, debug=DEBUG)` sets up SimpleJWT: access tokens for 15 minutes, refresh
tokens for 14 days (`access=` and `refresh=` change them), each refresh rotating the refresh
token and blacklisting the old one. Every answer that hands out tokens (`LoginView`, 2FA's
`login/`, refresh) carries `{"access"}` only; the refresh token goes in an HttpOnly,
`SameSite=Strict` cookie named `refresh_token`, sent only to `REFRESH_COOKIE["path"]`
(`/api/auth/token/`; change it if the token routes live elsewhere). It's `Secure` exactly when
the session cookie is (`HTTPS`, else on unless in debug).

| Route | Does |
|---|---|
| `POST token/refresh/` | reads the cookie (never the body): `{access}` and a new cookie; 401 otherwise |
| `POST token/logout/` | blacklists the cookie's token and clears the cookie; always 204 |

Both need an `X-Requested-With` header (`TOKEN_CSRF_HEADER`), and an `Origin`, when sent, of
the site itself or one of `CSRF_TRUSTED_ORIGINS`; otherwise 403. They share a per-IP limit of
their own, `THROTTLE_REFRESH` (60/min), apart from signing in's `THROTTLE_AUTH`, so page loads
and open tabs never use up anyone's sign-in attempts at the same address. Neither looks at a bearer
token. A refresh's 401 has a `code`:

- `token_rotated`: the token was refreshed less than 10 seconds ago
  (`TOKEN_REUSE_GRACE_SECONDS`), most likely by another tab. The browser already holds the new
  cookie: retry once.
- `token_reused`: it was refreshed longer ago, so a copy is being used. Every session of the
  account ends; everyone signs in again.
- `token_not_valid`, `no_active_account`: sign in again. The cookie is cleared.

A new password hash (the admin, `changepassword`, `set_unusable_password`, a reset page)
blacklists every refresh token of the account. Access tokens already issued live out their 15
minutes: they aren't checked against the blacklist. `CHECK_REVOKE_TOKEN` isn't needed. The
Hatchet task `flush-expired-tokens` deletes expired tokens' rows daily at 03:17 UTC.

The frontend keeps the access token in memory only, and on load refreshes once to get one. It
sends every refresh and sign-out with `credentials: "same-origin"` (or `"include"` from another
origin) and `X-Requested-With`, retries once on `token_rotated`, and where `navigator.locks`
exists (not over plain http) refreshes under a lock shared by its tabs.

### The frontend

The SPA renders the `altcha` widget (npm `altcha` v3) pointed at `/api/auth/captcha/`, with
`minDuration` a little above `CAPTCHA_MIN_SECONDS` (3.5 s for the default 3), and sends its
payload as `altcha` with the form, then fetches a new challenge after each attempt: each one
works once. With backups, a 503 `{"code": "maintenance"}` from the API means a rollback is
running: show a maintenance page, keep the session, and reload once `/api/health/` answers.

### Two-factor sign-in

`MFA_ENCRYPTION_KEY` is required: a Fernet key, made with
`python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())'`.
To rotate, put a new key first, comma-separated, and keep the old one after it. Security keys
are made for one domain: set `WEBAUTHN_RP_ID` to the site's (e.g. `app.example.com`) when
Django sees another host behind a proxy.

Under `api/auth/mfa/`, for the signed-in person (changes other than renaming take `password`,
and are limited per account at `THROTTLE_MFA`):

| Route | Does |
|---|---|
| `GET ""` | `{enabled, totp, keys: [{id, name, created_at, last_used_at}], recovery_codes: {left, total}}` |
| `POST totp/setup/` | `{secret, url, svg}`: show the QR code (`svg`), or the secret to type in |
| `POST totp/` `{code, password}` | turns the app on; 201 `{recovery_codes}` (a list with the first factor, else null) |
| `DELETE totp/` `{password}` | removes it |
| `POST keys/options/` | `{publicKey}` for `navigator.credentials.create` |
| `POST keys/` `{name, credential, password}` | adds the key; 201 `{id, name, recovery_codes}` |
| `PATCH`/`DELETE keys/<id>/` | `{name}` renames; `{password}` removes |
| `POST recovery-codes/` `{password}` | 10 new codes, replacing the old ones |

Recovery codes are only ever in the response that made them: show them then, once. Removing the
last app or key turns 2FA off and removes the codes.

Signing in: for someone with 2FA, `POST /api/auth/token/` answers
`{"mfa_required": true, "mfa_token": "…", "methods": ["totp", "webauthn", "recovery_codes"]}`
instead of tokens. Ask for a code (app or recovery), or for a key via
`POST api/auth/mfa/login/key-options/ {mfa_token}` and `navigator.credentials.get`; then
`POST api/auth/mfa/login/` with `{mfa_token, code}` or `{mfa_token, credential}` for
`{access}` and the refresh cookie (see "Sign-in tokens"). The token lasts 5 minutes, works once and dies if the password
changes; 5 wrong tries lock that account's second step for 15 minutes (403 `{"code": "locked"}`; `"expired"` means start again
with the password). The Django admin's login gets an "Authentication code" field for app or
recovery codes. A superuser turns off someone's 2FA by deleting their rows under MFA →
Authenticators in admin.

### Encrypting stored secrets

For secrets a project keeps in its own tables, such as another service's tokens, with a key of
their own (made like `MFA_ENCRYPTION_KEY`, and rotated the same way):

```python
# settings.py: refuses to start when the variable is missing or isn't a Fernet key
CREDENTIALS_ENCRYPTION_KEYS = foundation.encryption_keys(env, "CREDENTIALS_ENCRYPTION_KEY")

# where the secret is stored and read
from foundation import crypto

stored = crypto.encrypt(token, settings.CREDENTIALS_ENCRYPTION_KEYS)
token = crypto.decrypt(stored, settings.CREDENTIALS_ENCRYPTION_KEYS)
```

`decrypt` raises `cryptography.fernet.InvalidToken` when none of the keys fits.

### Backups in production

The image needs `pg_dump` and `pg_restore` at least as new as the Postgres server, and
`BACKUP_ROOT` (default `MEDIA_ROOT/backups`) on a volume. Start the worker once before adding
the first schedule, so Hatchet knows the backup task. Only superusers see backups in admin.

## Developing

Tests run against a real Postgres server, named by `DATABASE_URL` (by default
`postgres://postgres:postgres@localhost:5432/foundation`); pytest creates its own `test_`
database there:

```bash
uv sync
uv run pytest
uv run ruff check . && uv run ruff format --check .
```

The backup tests that run real `pg_dump`/`pg_restore` skip without them; on a Mac,
`brew install libpq` and run with `PG_DUMP=/opt/homebrew/opt/libpq/bin/pg_dump`.

`foundation.backups` uses the app label `backups`, not `foundation_backups`. Keep it that
way: its tables and migrations are named after it, so changing it would orphan existing
installs' backups.

## CI/CD

This package uses **trunk-based development**: `main` is the only long-lived branch, every change
reaches it through a short-lived branch and a pull request, and `main` is always green. Merging
doesn't release anything. A release is a separate, deliberate step, and projects only ever
install releases.

### Making a change

1. Branch from an up-to-date `main`: `spec/NNNN-short-name` for a feature (see
   [specs](specs/README.md)), or `fix/…`, `docs/…`, `chore/…`. Keep it small and short-lived.
2. Run the tests and ruff (above), push, and open a pull request into `main`. The template asks
   what kind of release the change needs, what projects must change, and what was tested.
3. CI must pass, and the branch must be up to date with `main` (press **Update branch** when it
   isn't). Code scanning comments on the pull request too, and every review thread must be
   resolved before it can merge.
4. Merge, and delete the branch.

### The pipeline

| Step | Workflow | What happens |
|---|---|---|
| Pull request | CI (`.github/workflows/ci.yml`) | `lint` (ruff) and `test` (pytest against Postgres 18), side by side. Both are required. |
| Pull request | CodeQL (GitHub's default setup) | Scans the change; findings show up as review comments. |
| Merge to `main` | CI | Runs again on `main`. |
| CI passes on `main` | Release (`.github/workflows/release.yml`) | If the version is new, releases it (below); otherwise does nothing. |
| Weekly, and on new advisories | Dependabot (`.github/dependabot.yml`) | Opens pull requests into `main`: grouped minor and patch updates, majors on their own, security fixes as soon as they're published. |

GitHub rulesets enforce it: `main` takes no direct pushes or force pushes, can't be deleted, and
only takes a pull request whose required checks pass; `v*` release tags can't be moved or
deleted. Actions are pinned to commit SHAs, and Dependabot keeps them current.

### Releasing

Releases follow [semantic versioning](https://semver.org), and the version is the one in
`pyproject.toml`. To release, bump it (and run `uv lock`) on a `release/X.Y.Z` branch, with the
install line above, and rename "Unreleased" below to the new version. Its **Upgrade steps** list
what projects must change, or say "none". Open its pull request into `main`, and merge it once
CI passes. When CI passes on that merge, Release sees a version with no `v<version>` tag yet: it
builds the wheel and sdist, tags the commit `vX.Y.Z`, and publishes a GitHub Release with both
attached, that version's notes from this README, and the merged pull requests. A README with no
notes for the version, or notes without upgrade steps, stops the release before it tags.
Merges that leave the version alone release nothing. If a release fails partway, **Run
workflow** on Release (from `main`) retries it. Projects then move their `uv add` URL to the new tag.

Pick the number by what changed since the last release:

- **patch** (`0.3.0` → `0.3.1`): fixes that ask nothing of projects;
- **minor** (`0.3.1` → `0.4.0`): new features, new dependencies, or anything a project must
  change. Say what below and in the pull request. Before 1.0, minor versions stand in for
  breaking changes.

A version such as `0.4.0rc1` is published as a pre-release, for trying a change in one project
first by pinning it. Never move or delete a published `v*` tag: projects pin them.

## Release notes

Each version starts with its **Upgrade steps**: what a project changes when it moves to that
version ("none" when nothing). Do them for every version after yours, oldest first. The same
notes open each version's GitHub Release.

### Unreleased

**Upgrade steps:** none for a project that merges `foundation.rest_framework(...)` into
`REST_FRAMEWORK`. One that sets `DEFAULT_THROTTLE_RATES` itself adds a `"refresh"` rate;
`manage.py check` reports it as `foundation.E013`.

**What changed**

- Refreshing and signing out have their own per-IP limit, `THROTTLE_REFRESH` (default
  60/min). They counted against signing in's 10/min, so a household or office behind one
  address, or a few reloads, could leave someone unable to sign in, and refreshes would fail
  with 429.
- New system check `foundation.E013`: a throttle scope the package uses has no rate.

### 0.7.0

Revocable sign-in tokens ([spec 0018](specs/0018-revocable-tokens.md)). Breaking: answers that
hand out tokens no longer carry `refresh`.

**Upgrade steps**

- [ ] Add `"rest_framework_simplejwt.token_blacklist"` to `INSTALLED_APPS`.
- [ ] In `settings.py`, after `foundation.security(...)`:
  `globals().update(foundation.tokens(env, debug=DEBUG))`. Then merge any `SIMPLE_JWT` keys of
  your own over it (`SIMPLE_JWT = {**SIMPLE_JWT, ...}`) instead of setting `SIMPLE_JWT` whole;
  drop `ROTATE_REFRESH_TOKENS`, lifetimes (pass `access=`/`refresh=` instead) and
  `CHECK_REVOKE_TOKEN`, which puts a fingerprint of the password hash in every token.
- [ ] In `urls.py`, point `token/refresh/` at `foundation.security.views.RefreshView` and add
  `path("api/auth/token/logout/", LogoutView.as_view())`, both under `REFRESH_COOKIE["path"]`
  (`/api/auth/token/`).
- [ ] Run `manage.py migrate` (SimpleJWT's two tables), then `manage.py check`.
- [ ] Frontend: read `access` only; keep it in memory and delete any token kept in
  `localStorage`. On load, refresh once to get an access token. Refresh and sign out with the
  cookie (`credentials`), an `X-Requested-With` header and no body; retry once on
  `token_rotated`; call `token/logout/` to sign out. See "Sign-in tokens".
- [ ] If the frontend is served from another origin, list it in `CSRF_TRUSTED_ORIGINS`.
- [ ] Restart the Hatchet worker, so it runs `flush-expired-tokens`.
- [ ] Expect everyone to sign in again once: refresh tokens issued before the upgrade were never
  recorded, and aren't in a cookie.

**What changed**

- Rotated refresh tokens are blacklisted. A rotated token sent again within 10 seconds is
  refused as `token_rotated`; later, as `token_reused`, and every session of the account ends.
- New sign-out endpoint, `LogoutView`. Changing a password ends every session.
- The refresh token lives in an HttpOnly cookie, out of JavaScript's reach, read only by
  `RefreshView` and `LogoutView`, which check `X-Requested-With` and `Origin`.
- New `foundation.tokens(...)`, a daily Hatchet task `flush-expired-tokens`, and system checks
  `foundation.E009`, `E010`, `W011` and `E012`.

### 0.6.0

**Upgrade steps:** none.

**What changed**

- New `foundation.crypto` and `foundation.encryption_keys(env, name)`, to encrypt a project's own
  stored secrets under their own key. Two-factor sign-in uses them too; its key and the secrets
  already stored stay as they are.

### 0.5.0

**Upgrade steps:** none. Someone between the password and the second factor during the deploy
starts again with their password. A project with its own lock around a throttle can drop it for
`foundation.security.throttling.ExactLimit`.

**What changed**

- Changing a password ends any sign-in waiting for its second factor: the token from the
  password step is refused as `"expired"`. Before, someone who had passed that step with the old
  password could still finish, given a valid second factor.
- The per-IP limits on the sign-in and captcha routes (`AuthThrottle`, `CaptchaThrottle`, and
  anything built on `IPRateThrottle`), and the per-account one on 2FA changes, hold when
  requests are sent together.
- New `foundation.security.throttling.ExactLimit`, which does the same for a project's throttles.
- A JSON body that isn't an object, such as `[]`, gets a 400 from the captcha check and the
  second step of signing in instead of a 500, and so does an `mfa_token` that isn't a string.

### 0.4.2

**Upgrade steps:** none.

**What changed**

- Security keys and passkeys work on pages served through Django. The Permissions-Policy
  header sent `publickey-credentials-get=()`, which made browsers refuse to sign in with one;
  it now allows them, and creating them, on the site's own pages (`=(self)`), not in frames
  from elsewhere.
- A GitHub Release's notes no longer break lines mid-sentence where the README wraps them.

### 0.4.1

**Upgrade steps:** none.

**What changed**

- Every version's notes now open with its **Upgrade steps**, and each GitHub Release carries
  them (from this README), above the list of merged pull requests.
- New system check `foundation.W008`: debug is on but cookies are https-only, which usually
  means `debug=DEBUG` wasn't passed to `foundation.security(...)` (see 0.4.0's steps).

### 0.4.0

Secure by default ([spec 0017](specs/0017-secure-by-default.md)): every security header on
unless in debug.

**Upgrade steps**

- [ ] Pass the project's `DEBUG` to `foundation.security(env, debug=DEBUG, ...)`. Left out,
  it counts as off: cookies are https-only, even on a dev server over http.
- [ ] On any production site served over plain http, set `HTTPS=false`, or sign-in breaks
  there (the browser drops https-only cookies).
- [ ] Make sure every subdomain of the site's domain is served over https, or set
  `SECURE_HSTS_INCLUDE_SUBDOMAINS = False` after `foundation.security(...)`.
- [ ] Behind a proxy that ends TLS, set `NUM_PROXIES`. If Django serves TLS itself, add
  `"foundation.W007"` to `SILENCED_SYSTEM_CHECKS`.
- [ ] Run `manage.py check` and fix what it reports.

**What changed**

- Unless debug is on, cookies are https-only and HSTS is sent without `HTTPS=true`; `HTTPS`
  now only overrides.
- HSTS covers subdomains (`includeSubDomains`). Not preloaded.
- `SECURITY_MIDDLEWARE` includes Django's `XFrameOptionsMiddleware`.
- New system checks `foundation.E004`, `E005`, `W006` and `W007` (see "Security headers").

### 0.3.1

**Upgrade steps:** none. The new static file ships with the package and is collected as usual.

**What changed**

Fixes "That was too quick" on the Django admin's login for someone who clicked Log in as soon
as the captcha said Verified. django-altcha's bundled widget spent its delay before fetching
the challenge, while `CAPTCHA_MIN_SECONDS` counts from the challenge's issue, so Verified could
come early. The widget now holds each challenge for `CAPTCHA_MIN_SECONDS` plus half a second
after it arrives (`foundation_security/captcha_wait.js`), so it says Verified a little later
and the click is taken. The SPA's widget and the API are unchanged.

### 0.3.0

**Upgrade steps**

- [ ] Run a Hatchet engine of at least v0.80: SDK 2's workers need it.
- [ ] Move the project's own Hatchet code to `hatchet-sdk` 2:
  - `task.run_no_wait(input)` is gone: use `task.run(input, wait_for_result=False)`.
  - `hatchet.cron` is now `hatchet.crons`; `crons.list(...)` returns a plain list (no
    `.rows`), and a `CronTrigger`'s id is `cron.id` (no `.metadata.id`).
  - `hatchet_sdk.clients.rest.exceptions.NotFoundException` is now `NotFoundError`.

**What changed**

Moves to `hatchet-sdk` 2 (`>=2.0.2,<3`). The package's own tasks, worker and backup crons are
migrated, and the environment variables (`HATCHET_CLIENT_TOKEN`, ...) are unchanged.

### 0.2.0

**Upgrade steps:** none. `django-allauth[mfa]` is now installed with the package; a project
that wants two-factor sign-in adds the apps, settings and URLs under "Two-factor sign-in".

**What changed**

Adds two-factor sign-in (`foundation.mfa`). `django-allauth[mfa]` is now a dependency of every
install; nothing changes for a project that doesn't add the 2FA apps, settings and URLs above.
