"""Settings for the foundation apps, as functions a project's settings.py calls.

    import environ
    from foundation import settings as foundation

    env = environ.Env()
    ...
    globals().update(foundation.security(env, debug=DEBUG, secret_key=SECRET_KEY))
    globals().update(foundation.tokens(env, debug=DEBUG))
    REST_FRAMEWORK = {..., **foundation.rest_framework(env, debug=DEBUG)}
    globals().update(foundation.backups(env, media_root=MEDIA_ROOT, name="my-app"))

Each returns plain settings, so a project can still change any of them afterwards, e.g.
SECURE_CSP["img-src"].append("https://tiles.example.com"). Environment variables they read:

    ALTCHA_HMAC_KEY   signs captcha challenges (openssl rand -hex 32)
    CAPTCHA_ENABLED   "false" skips captcha checks (the widget still runs)
    NUM_PROXIES       proxies in front of Django that append to X-Forwarded-For (default 0)
    HTTPS             secure cookies (the refresh token's too) and HSTS (with
                      includeSubDomains); on unless in debug, "false" for a site served over
                      plain http
    THROTTLE_ANON, THROTTLE_USER, THROTTLE_AUTH, THROTTLE_REFRESH, THROTTLE_CAPTCHA,
    THROTTLE_MFA      rates such as "10/min"
    MFA_ENCRYPTION_KEY   Fernet key(s) for 2FA secrets, comma-separated; the first encrypts
    WEBAUTHN_RP_ID    the domain security keys are made for (default: the request's host)
    BACKUP_ROOT, PG_DUMP, PG_RESTORE, AWS_S3_BACKUP_BUCKET, AWS_S3_BACKUP_PREFIX,
    AWS_S3_REGION, AWS_S3_ENDPOINT_URL, AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY
"""

import hashlib
import hmac
from datetime import timedelta
from pathlib import Path

from django.core.exceptions import ImproperlyConfigured
from django.utils.csp import CSP

SECURITY_MIDDLEWARE = [
    # Straight after django.middleware.security.SecurityMiddleware, and above WhiteNoise, so
    # the files it serves get these headers too. foundation.security's checks say when one is
    # missing or misplaced.
    "django.middleware.csp.ContentSecurityPolicyMiddleware",
    "foundation.security.middleware.PermissionsPolicyMiddleware",
    # Harmless if the project lists it as well: it leaves a header already set alone.
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

MFA_MIDDLEWARE = [
    # allauth.account refuses to start without it. After AuthenticationMiddleware.
    "allauth.account.middleware.AccountMiddleware",
]

BACKUPS_MIDDLEWARE = [
    # 503 for every request while a database rollback runs. Early, before anything that touches
    # the database: sessions, authentication.
    "foundation.backups.middleware.MaintenanceMiddleware",
]


def security(
    env, *, debug: bool = False, secret_key: str | None = None, csp: dict | None = None
) -> dict:
    """The cache, captcha and security-header settings.

    `debug`: the project's DEBUG. Off (the default), cookies are https-only and HSTS is sent;
    in debug they aren't, so a dev server works over http. HTTPS overrides it either way. Every
    other header is on regardless.
    `secret_key`: when given and ALTCHA_HMAC_KEY isn't set, the captcha's key is derived from
    it, so an install that predates ALTCHA_HMAC_KEY keeps working. Leave it out to make
    ALTCHA_HMAC_KEY required. `csp`: directives to add to the Content Security Policy's.
    """
    hmac_key = env("ALTCHA_HMAC_KEY", default="")
    if not hmac_key:
        if not secret_key:
            raise ImproperlyConfigured("Set ALTCHA_HMAC_KEY (openssl rand -hex 32).")
        hmac_key = hmac.new(secret_key.encode(), b"foundation.altcha", hashlib.sha256).hexdigest()

    policy = {
        "default-src": [CSP.SELF],
        "script-src": [CSP.SELF],
        # Inline styles stay allowed: React style props, Radix and the captcha widget all set
        # them, and inline CSS can't run code.
        "style-src": [CSP.SELF, CSP.UNSAFE_INLINE],
        # Files previewed from blob: URLs; the captcha solves in blob: workers.
        "img-src": [CSP.SELF, "data:", "blob:"],
        "font-src": [CSP.SELF, "data:"],
        "connect-src": [CSP.SELF],
        "worker-src": [CSP.SELF, "blob:"],
        "frame-src": [CSP.SELF, "blob:"],
        "object-src": [CSP.NONE],
        "base-uri": [CSP.SELF],
        "form-action": [CSP.SELF],
        "frame-ancestors": [CSP.NONE],
    }
    for directive, sources in (csp or {}).items():
        policy.setdefault(directive, []).extend(s for s in sources if s not in policy[directive])

    values = {
        # There's no Redis: the cache is a Postgres table (foundation.security's migration),
        # shared by every process. It holds rate-limit counters and used captcha challenges,
        # so it must not cull entries early: a culled challenge could be replayed.
        "CACHES": {
            "default": {
                "BACKEND": "django.core.cache.backends.db.DatabaseCache",
                "LOCATION": "django_cache",
                "OPTIONS": {"MAX_ENTRIES": 50_000},
            }
        },
        # --- Captcha: ALTCHA proof of work (foundation/security/captcha.py) ---
        "ALTCHA_VERIFICATION_ENABLED": env.bool("CAPTCHA_ENABLED", default=True),
        "ALTCHA_HMAC_KEY": hmac_key,
        "ALTCHA_CHALLENGE_EXPIRE": 20 * 60 * 1000,  # ms, altcha's recommended 20 minutes
        "CAPTCHA_CHALLENGE_URL": "/api/auth/captcha/",
        # A challenge can't be redeemed until this long after it was issued, however fast it's
        # solved. The SPA's widget must wait a little longer (its minDuration).
        "CAPTCHA_MIN_SECONDS": 3,
        # The solver tries up to this many SHA-256 hashes. A 2025 laptop does ~500k/s per
        # core, so CAPTCHA_MIN_SECONDS, not this, sets the wait.
        "CAPTCHA_MAX_NUMBER": 500_000,
        # --- Headers. SecurityMiddleware sends nosniff itself. ---
        "SECURE_CSP": policy,
        "SECURE_CROSS_ORIGIN_OPENER_POLICY": "same-origin",
        "SECURE_REFERRER_POLICY": "same-origin",
        "X_FRAME_OPTIONS": "DENY",
        "SESSION_COOKIE_HTTPONLY": True,
    }
    # Served over https (usually by a proxy in front) unless in debug; HTTPS says otherwise.
    # Cookies become https-only and browsers are told to stick to https, on every subdomain
    # too, so a sibling served over http can't plant cookies for this one. Redirecting http to
    # https is the proxy's job: healthchecks and the LAN use plain http (by IP, which HSTS never
    # covers). Not preloaded: that's a commitment for the whole domain, the project's to make.
    https = env.bool("HTTPS", default=not debug)
    values.update(
        SESSION_COOKIE_SECURE=https,
        CSRF_COOKIE_SECURE=https,
        SECURE_HSTS_SECONDS=60 * 60 * 24 * 365 if https else 0,
        SECURE_HSTS_INCLUDE_SUBDOMAINS=https,
    )
    if https and env.int("NUM_PROXIES", default=0):
        # Only trust the proxy's word that the request came over https when there is one.
        values["SECURE_PROXY_SSL_HEADER"] = ("HTTP_X_FORWARDED_PROTO", "https")
    return values


def tokens(
    env,
    *,
    debug: bool = False,
    access: timedelta = timedelta(minutes=15),
    refresh: timedelta = timedelta(days=14),
) -> dict:
    """SimpleJWT with revocable refresh tokens (foundation.security.tokens), and the cookie the
    refresh token travels in. Needs rest_framework_simplejwt.token_blacklist in INSTALLED_APPS.

    `debug`: as for security(); the cookie is https-only unless in debug, and HTTPS overrides.
    `access`, `refresh`: the tokens' lifetimes. Merge a project's own SIMPLE_JWT keys over the
    result: SIMPLE_JWT = {**SIMPLE_JWT, "SIGNING_KEY": ...}.
    """
    return {
        "SIMPLE_JWT": {
            "ACCESS_TOKEN_LIFETIME": access,
            "REFRESH_TOKEN_LIFETIME": refresh,
            # Each refresh hands out a new refresh token and blacklists the old one, so a
            # stolen one shows itself the moment either copy is used again.
            "ROTATE_REFRESH_TOKENS": True,
            "BLACKLIST_AFTER_ROTATION": True,
            "TOKEN_REFRESH_SERIALIZER": "foundation.security.tokens.RefreshSerializer",
        },
        # The refresh token lives only in this cookie, out of JavaScript's reach. Only the
        # routes under `path` receive it: mount the refresh and sign-out views there.
        "REFRESH_COOKIE": {
            "name": "refresh_token",
            "path": "/api/auth/token/",
            "secure": env.bool("HTTPS", default=not debug),
            "samesite": "Strict",
        },
        # A token rotated less than this many seconds ago was most likely raced by another tab:
        # refused as "token_rotated", without signing anyone out. Older, it was stolen.
        "TOKEN_REUSE_GRACE_SECONDS": 10,
        # Refresh and sign-out need this header: another site can't send one without CORS.
        "TOKEN_CSRF_HEADER": "X-Requested-With",
    }


def rest_framework(env, *, debug: bool = False, rates: dict | None = None) -> dict:
    """Throttling and rendering keys to merge into REST_FRAMEWORK.

    Every endpoint is limited per account once signed in, and per IP on the public routes
    (DRF checks permissions first, so other anonymous requests are refused before counting).
    Sign-in routes add the stricter "auth" limit (foundation.security.throttling.AuthThrottle);
    refreshing and signing out their own "refresh" limit.
    `rates`: extra scopes, e.g. {"password": "10/min"}.
    """
    values = {
        "DEFAULT_THROTTLE_CLASSES": [
            "rest_framework.throttling.AnonRateThrottle",
            "rest_framework.throttling.UserRateThrottle",
        ],
        "DEFAULT_THROTTLE_RATES": {
            "anon": env("THROTTLE_ANON", default="120/min"),
            "user": env("THROTTLE_USER", default="1200/min"),
            "auth": env("THROTTLE_AUTH", default="10/min"),
            # Per IP: refreshing and signing out (foundation.security.views.RefreshView).
            "refresh": env("THROTTLE_REFRESH", default="60/min"),
            "captcha": env("THROTTLE_CAPTCHA", default="30/min"),
            # Per account: 2FA changes that check the password (foundation.mfa).
            "mfa": env("THROTTLE_MFA", default="10/min"),
            **(rates or {}),
        },
        # How many proxies in front of Django append to X-Forwarded-For. 0 trusts only the
        # socket's address, which can't be spoofed. Too low and everyone shares the proxy's
        # limit; too high and clients can pick their own IP. Left unset, DRF trusts it whole.
        "NUM_PROXIES": env.int("NUM_PROXIES", default=0),
    }
    if not debug:
        # No browsable API in production: JSON only.
        values["DEFAULT_RENDERER_CLASSES"] = ["rest_framework.renderers.JSONRenderer"]
    return values


def encryption_keys(env, name: str) -> list[str]:
    """The Fernet keys in the variable `name`, comma-separated, for foundation.crypto. Give each
    kind of secret its own variable, so rotating one leaves the others alone."""
    from cryptography.fernet import Fernet

    keys = [k.strip() for k in env(name, default="").split(",") if k.strip()]
    if not keys:
        raise ImproperlyConfigured(
            f"Set {name}: python -c 'from cryptography.fernet import Fernet; "
            "print(Fernet.generate_key().decode())'"
        )
    for key in keys:
        try:
            Fernet(key)
        except ValueError as error:
            raise ImproperlyConfigured(f"{name} isn't a Fernet key.") from error
    return keys


def mfa(env, *, issuer: str) -> dict:
    """Two-factor sign-in settings (foundation.mfa, on allauth.mfa). `issuer` is the name people
    see in their authenticator app and when their browser asks for a security key."""
    return {
        # TOTP keys and recovery-code seeds are encrypted with these (foundation.mfa.crypto).
        # Put a new key first to rotate; keep the old ones after it until nothing uses them.
        "MFA_ENCRYPTION_KEYS": encryption_keys(env, "MFA_ENCRYPTION_KEY"),
        "MFA_ADAPTER": "foundation.mfa.adapter.MFAAdapter",
        "MFA_SUPPORTED_TYPES": ["totp", "recovery_codes", "webauthn"],
        "MFA_TOTP_ISSUER": issuer,
        # One 30-second step either side, for phones whose clocks drift. allauth still refuses
        # a code used once until it can no longer be valid.
        "MFA_TOTP_TOLERANCE": 1,
        "MFA_WEBAUTHN_RP_ID": env("WEBAUTHN_RP_ID", default=""),
        # Seconds a setup (the app's secret, a key's challenge) waits to be confirmed.
        "MFA_SETUP_TIMEOUT": 10 * 60,
        # Seconds the second step of signing in waits for a code or key, after the password.
        "MFA_LOGIN_TIMEOUT": 5 * 60,
        # Wrong codes or keys at sign-in before that account's second step locks, and for how
        # many seconds.
        "MFA_MAX_FAILURES": 5,
        "MFA_LOCKOUT_SECONDS": 15 * 60,
    }


def backups(env, *, media_root, name: str) -> dict:
    """Database backup settings (foundation.backups). `name` prefixes dump files and S3 keys;
    MEDIA_ROOT/backups is the default folder, so keep MEDIA_ROOT private (never served)."""
    pg_dump = env("PG_DUMP", default="") or "pg_dump"
    return {
        "BACKUP_ROOT": Path(env("BACKUP_ROOT", default="") or Path(media_root) / "backups"),
        "BACKUP_FILE_PREFIX": name,
        # Amazon S3, when AWS_S3_BACKUP_BUCKET is set. Empty keys use the AWS SDK's own chain
        # (an instance role, ~/.aws), which is how a server should run.
        "BACKUP_S3": {
            "bucket": env("AWS_S3_BACKUP_BUCKET", default=""),
            "prefix": env("AWS_S3_BACKUP_PREFIX", default="") or f"{name}/backups/",
            "region": env("AWS_S3_REGION", default="") or None,
            "endpoint_url": env("AWS_S3_ENDPOINT_URL", default="") or None,
            "access_key_id": env("AWS_ACCESS_KEY_ID", default="") or None,
            "secret_access_key": env("AWS_SECRET_ACCESS_KEY", default="") or None,
        },
        # At least the database server's major version.
        "PG_DUMP": pg_dump,
        # Next to PG_DUMP unless PG_RESTORE says otherwise.
        "PG_RESTORE": env("PG_RESTORE", default="")
        or (str(Path(pg_dump).with_name("pg_restore")) if "/" in pg_dump else "pg_restore"),
        "MAINTENANCE_MESSAGE": (
            "Down for maintenance while the data is restored from a backup. "
            "It will be back shortly."
        ),
    }
