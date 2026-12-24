# django-foundation

Reusable Django apps for what every internet-facing project needs: protection for its sign-in
routes, security headers, two-factor sign-in, background jobs and database backups. Projects
install it from a release tarball and wire it in through `foundation.settings`.

The [README](README.md) covers installing, wiring and commands; read it first. These are the
rules that aren't obvious from the code.

## Architecture (do not drift without discussing first)

| Concern | Use | Never use instead |
|---|---|---|
| Framework | Django 6.1, DRF, SimpleJWT | other API frameworks, session auth for the API |
| Python tooling | uv (`uv add`, `uv run`), ruff | pip, poetry, black/isort/flake8 |
| Background work, cron | Hatchet (`foundation.jobs`) | Celery, RQ, threads |
| Cache, rate limits, single-use tokens | The Postgres cache table (`foundation.security`) | Redis, local-memory caches |
| Captcha | ALTCHA proof of work | reCAPTCHA, hCaptcha, anything calling a third party |
| Two-factor | `allauth.mfa`'s models and authenticators, behind our own DRF views | django-otp, a TOTP model of our own |
| Database | Postgres | |

## A package, not a project

- Nothing in the package names a project that uses it. Examples say "my-app"; tests build a
  minimal project in `tests/`.
- Settings come from functions in `src/foundation/settings.py` that return plain dicts, so a
  project can change any value afterwards. A new environment variable is read there, listed in
  that module's docstring, and given a safe default or a clear `ImproperlyConfigured`.
- Middleware lists (`SECURITY_MIDDLEWARE`, ...) are exported from `foundation.settings` with a
  comment saying where they go.
- App labels and migrations are forever: installs already have tables named after them. Never
  rename a label (`backups` stays `backups`), and never edit a released migration; add one.
- An app that needs settings registers a system check that names what's missing (see
  `foundation/backups/apps.py`).
- A project that leaves an app out of `INSTALLED_APPS` must not break: other apps check
  `apps.is_installed(...)` before importing it.
- Behaviour a project sees (endpoints, response shapes, settings, env vars) is documented in the
  README in the same change. Breaking one is a new minor version and a line in the README.
- Every change a project must make goes in the README's "Unreleased" release notes, in the same
  change, as an **Upgrade steps** checkbox it can act on (code to paste, a variable to set).
  "**Upgrade steps:** none." when there are none. Where a check can catch a project that skipped
  a step, add a system check too: projects miss notes, not startup warnings.
- Dependencies are few. A new one needs a reason; optional features go in an extra
  (`[s3]`). When we lean on another library's internal modules (`allauth.mfa.*.internal`), its
  version is pinned to a minor range in `pyproject.toml` and our tests cover what we use.

## Secrets: nothing sensitive in the repo, ever

- No secret, password, token, key or real address is committed, in any file: code, tests,
  docs, examples or commit messages. Test values are invented (`SECRET_KEY = "tests-only"`).
- Settings have no fallback for secrets in production. A missing key fails loudly, except where
  the README documents a derivation (the captcha's key from `SECRET_KEY`).
- Secrets stored in the database (TOTP keys, recovery-code seeds) are encrypted
  with `foundation.crypto`, each kind under its own key. Nothing secret is logged or returned twice.
- Before any commit, read the staged diff for secrets.

## Code layout

- One Django app per concern under `src/foundation/`. Inside an app: `models.py`; `querysets.py`
  (a `QuerySet` per model, set with `as_manager()`); `services.py` (writes and workflows, the
  only place that mutates models); `serializers.py`; thin `views.py`; `urls.py`; `tasks.py`
  (`TASKS = [...]`); `admin.py`.
- Apps don't import each other's views. `security` may call `mfa`'s services, guarded by
  `apps.is_installed("foundation.mfa")`.
- Public sign-in routes use `foundation.security`'s throttles (`with_defaults(AuthThrottle)`);
  anything taking a password or a code is throttled per account as well.
- Hatchet tasks take Pydantic inputs carrying ids only, are enqueued in
  `transaction.on_commit`, and sync tasks call `close_old_connections()` around ORM work.
- Tests live in the top-level `tests/` as `test_<area>.py`, against real Postgres. External
  services are faked at their edge (moto for S3, a fake Hatchet client, a software WebAuthn
  authenticator), never by mocking our own code.

## Spec-driven workflow

Specs live in `specs/` (see `specs/README.md`). Ruan writes or approves a spec; then it is built.

A spec is done when, in the same change:
1. Every scenario has a passing test named `test_at_<spec>_<nn>_<what>`.
2. `uv run pytest` and `uv run ruff check . && uv run ruff format --check .` pass.
3. The spec's status is `Done` and its implementation notes are filled in.
4. `specs/README.md` and the README are updated, and this file if a rule changed.

If a spec conflicts with the architecture table or the rules above, stop and raise it first.

## Checking work

- Tests need Postgres at `DATABASE_URL` (default `postgres://postgres:postgres@localhost:5432/foundation`).
- Say plainly what wasn't tested (no real browser for WebAuthn, no real AWS, no real Hatchet
  server), and don't report an inferred cause as fact.

## CI/CD

We use **trunk-based development**: `main` is the only long-lived branch, every change reaches it
through a short-lived branch and a pull request, and `main` is always green and always
releasable. Releasing is a separate, deliberate step: a version bump. The README's "CI/CD"
section is the user-facing version of this.

### The flow

1. Cut a branch from an up-to-date `main`: `spec/NNNN-short-name` for a feature (the spec file's
   name, with its spec, code and tests), else `fix/…`, `docs/…`, `chore/…`; `release/X.Y.Z` for a
   release. Keep it small and short-lived: hours or days, not weeks.
2. Run `uv run pytest` and `uv run ruff check . && uv run ruff format --check .`, then push and
   open a pull request into `main`. Fill in the template's Release, Projects and Tested lines.
3. **CI** runs on the pull request. It must pass, and the branch must be up to date with `main`
   ("Update branch" when it isn't).
4. Merge (merge commits only). Delete the branch.
5. **CI** runs again on `main`. Nothing is released: projects pin tags.
6. **Release** when Ruan asks: a `release/X.Y.Z` pull request that bumps `version` in
   `pyproject.toml` (and `uv lock`), moves the README's install line to it and renames the
   release notes' "Unreleased" to it. Release copies that section, upgrade steps first, into the
   GitHub Release (`scripts/release_notes.py`), and refuses to tag without it.
   Once it merges and CI passes, Release sees a version with no `v<version>` tag, builds the
   wheel and sdist, tags the commit and publishes a GitHub Release with notes from the merged
   pull requests. Projects then move their `uv add` URL to the new tag.

### Workflows and automation

| What | Where | Runs on | Does |
|---|---|---|---|
| CI | `.github/workflows/ci.yml` | every pull request; pushes to `main` | `lint`: ruff check and format (only the `lint` dependency group). `test`: pytest against a Postgres 18 service, with the Postgres 18 client for `pg_dump`. A newer push to the same ref cancels the older run. |
| Release | `.github/workflows/release.yml` | CI passing on a push to `main`; "Run workflow" on `main` | Releases when the version is new; otherwise does nothing. Notes: the README's section for the version, then the merged pull requests. Pre-releases (`a`/`b`/`rc`/`.dev`) are marked as such. |
| Dependabot | `.github/dependabot.yml` | weekly; security advisories as they land | Pull requests into `main`: grouped minor and patch updates per ecosystem (uv, Actions), majors on their own. |
| CodeQL | GitHub's default setup (Settings → Code security) | pull requests into `main`; pushes to `main`; weekly | Code scanning. A finding is a review comment on the pull request, and unresolved comments block the merge. |

- **Actions are pinned to commit SHAs**, with the version in a comment (`@<sha> # v7.0.1`).
  Add new ones the same way; Dependabot keeps them current.
- A Dependabot pull request that widens a bound in `pyproject.toml` changes what projects get:
  read the library's changelog, and make sure the tests cover what we use of it (above all
  `allauth.mfa`'s internal modules).

### Rules on GitHub

Rulesets live on GitHub, not in the repo (Settings → Rules), with no one able to bypass them,
admins included:

- **Protect main**: requires a pull request (merge commits only, all review threads resolved,
  no approvals since Ruan works alone), the `lint` and `test` checks, and the branch up to date;
  blocks force pushes and deletion. The job names `lint` and `test` are its required checks:
  rename or add a required job only together with it, or every pull request waits forever.
- **Protect release tags**: `v*` tags can't be moved or deleted; creating them stays open for
  `release.yml`.

### Working rules

- Commit only when asked. Never push unless asked; never push to `main`.
- Never merge a pull request or turn on auto-merge unless Ruan asks.
- Bump the version only when Ruan asks, in its own `release/X.Y.Z` pull request; never tag by
  hand, and never move or delete a published tag: projects pin them.
- Patch for a fix that asks nothing of projects; minor for a new feature, a new dependency or
  anything a project must change (say what in the README and the pull request). Before 1.0,
  minor versions stand in for breaking changes.
