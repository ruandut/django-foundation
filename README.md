# django-foundation

Reusable Django apps for the parts every internet-facing project needs: protection for its
sign-in routes, security headers, two-factor sign-in, background jobs and database backups. Install it once and
every project built on it shares the same fixes. For Django 6.1, DRF, SimpleJWT, Hatchet and
Postgres, with no Redis.

| App | What it gives you |
|---|---|
| `foundation.security` | An [ALTCHA](https://altcha.org) proof-of-work captcha on sign-in routes and the Django admin's login; rate limits per account and per IP; a Content Security Policy, Permissions-Policy and the other security headers; a Postgres cache table for all of it |
| `foundation.mfa` | Two-factor sign-in on [allauth.mfa](https://docs.allauth.org/en/latest/mfa/): each person adds an authenticator app, security keys or passkeys, and gets recovery codes; signing in (the API and the Django admin) then asks for one. Secrets encrypted at rest |
| `foundation.jobs` | One Hatchet client per process, task discovery (`TASKS = [...]` in each app's `tasks.py`) and `manage.py hatchet_worker` |
| `foundation.backups` | Scheduled `pg_dump` backups run by Hatchet, kept in a folder or Amazon S3 with retention; rolling the database back to one from Django admin, with the app in maintenance mode meanwhile |

## Installing

```bash
uv add "django-foundation @ https://github.com/ruandut/django-foundation/archive/refs/tags/v0.3.1.tar.gz"
```

Releases are listed on the repository's Releases page. A release tarball needs no `git` in the
image that builds your app. For S3 backups, add the
`s3` extra: `django-foundation[s3] @ …`.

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
from foundation.security.views import LoginView

protect_admin_login()  # the captcha on the Django admin's login

urlpatterns = [
    path("admin/", admin.site.urls),
    path("api/auth/", include("foundation.security.urls")),  # GET captcha/
    path("api/auth/token/", LoginView.as_view()),  # SimpleJWT behind the captcha (and 2FA)
    path("api/auth/mfa/", include("foundation.mfa.urls")),  # two-factor sign-in
    ...,
]
```

Other views worth protecting take the `CaptchaProtected` mixin
(`foundation.security.views`), or call `foundation.security.captcha.verify(request)` and list
`with_defaults(AuthThrottle)` as their throttles.

### Security headers

Every page gets a Content Security Policy, Permissions-Policy, `X-Frame-Options: DENY`,
`X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin` and
`Cross-Origin-Opener-Policy: same-origin`, in debug too, so a policy violation shows up before
production. They come from Django's `SecurityMiddleware` and `foundation.SECURITY_MIDDLEWARE`
(which includes Django's `XFrameOptionsMiddleware`; listing that as well does no harm).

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
`{access, refresh}`. The token lasts 5 minutes and works once; 5 wrong tries lock that
account's second step for 15 minutes (403 `{"code": "locked"}`; `"expired"` means start again
with the password). The Django admin's login gets an "Authentication code" field for app or
recovery codes. A superuser turns off someone's 2FA by deleting their rows under MFA →
Authenticators in admin.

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
install line above and a section below for the new version, open its pull request into `main`,
and merge it once CI passes. When CI passes on that merge, Release sees a version with no
`v<version>` tag yet: it builds the wheel and sdist, tags the commit `vX.Y.Z`, and publishes a
GitHub Release with both attached and notes listing the merged pull requests. Merges that leave
the version alone release nothing. If a release fails partway, **Run workflow** on Release
(from `main`) retries it. Projects then move their `uv add` URL to the new tag.

Pick the number by what changed since the last release:

- **patch** (`0.3.0` → `0.3.1`): fixes that ask nothing of projects;
- **minor** (`0.3.1` → `0.4.0`): new features, new dependencies, or anything a project must
  change. Say what below and in the pull request. Before 1.0, minor versions stand in for
  breaking changes.

A version such as `0.4.0rc1` is published as a pre-release, for trying a change in one project
first by pinning it. Never move or delete a published `v*` tag: projects pin them.

## Release notes

### Unreleased

Secure by default ([spec 0017](specs/0017-secure-by-default.md)); a minor version.

- `foundation.security(env, debug=DEBUG, ...)` takes the project's `DEBUG`. Unless it's on,
  cookies are https-only and HSTS is sent, without `HTTPS=true`; `HTTPS` now only overrides.
  **Projects must:** pass `debug=DEBUG` (left out, it counts as off, and a dev server over http
  gets https-only cookies), and set `HTTPS=false` on any deploy served over plain http.
- HSTS covers subdomains (`includeSubDomains`). Before upgrading, make sure every subdomain is
  served over https, or set `SECURE_HSTS_INCLUDE_SUBDOMAINS = False` afterwards.
- `SECURITY_MIDDLEWARE` includes Django's `XFrameOptionsMiddleware`.
- New system checks `foundation.E004`, `E005`, `W006` and `W007` (see "Security headers").

### 0.3.1

Fixes "That was too quick" on the Django admin's login for someone who clicked Log in as soon
as the captcha said Verified. django-altcha's bundled widget spent its delay before fetching
the challenge, while `CAPTCHA_MIN_SECONDS` counts from the challenge's issue, so Verified could
come early. The widget now holds each challenge for `CAPTCHA_MIN_SECONDS` plus half a second
after it arrives (`foundation_security/captcha_wait.js`), so it says Verified a little later
and the click is taken. Projects change nothing; the new static file ships with the package
and is collected as usual. The SPA's widget and the API are unchanged.

### 0.3.0

Moves to `hatchet-sdk` 2 (`>=2.0.2,<3`). The package's own tasks, worker and backup crons are
migrated, and the environment variables (`HATCHET_CLIENT_TOKEN`, ...) are unchanged. A
project's own Hatchet code has to move with it; the changes the package needed were:

- `task.run_no_wait(input)` is gone: use `task.run(input, wait_for_result=False)`.
- `hatchet.cron` is now `hatchet.crons`; `crons.list(...)` returns a plain list (no `.rows`),
  and a `CronTrigger`'s id is `cron.id` (no `.metadata.id`).
- `hatchet_sdk.clients.rest.exceptions.NotFoundException` is now `NotFoundError`.

SDK 2's workers need a Hatchet engine of at least v0.80.

### 0.2.0

Adds two-factor sign-in (`foundation.mfa`). `django-allauth[mfa]` is now a dependency of every
install; nothing changes for a project that doesn't add the 2FA apps, settings and URLs above.
