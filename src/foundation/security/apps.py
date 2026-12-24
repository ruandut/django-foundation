from django.apps import AppConfig
from django.conf import settings
from django.core import checks

# Set by foundation.settings.security(); listed so a project that skipped it hears about it.
SETTINGS = ["CAPTCHA_CHALLENGE_URL", "CAPTCHA_MIN_SECONDS", "CAPTCHA_MAX_NUMBER"]
SECURITY = "django.middleware.security.SecurityMiddleware"
WHITENOISE = "whitenoise.middleware.WhiteNoiseMiddleware"
BLACKLIST = "rest_framework_simplejwt.token_blacklist"


class SecurityConfig(AppConfig):
    name = "foundation.security"
    label = "foundation_security"
    verbose_name = "Security"

    def ready(self):
        checks.register(check_settings)
        checks.register(check_middleware, checks.Tags.security)
        checks.register(check_proxy, checks.Tags.security)
        checks.register(check_debug, checks.Tags.security)
        checks.register(check_tokens, checks.Tags.security)
        checks.register(check_rates)

        from django.apps import apps

        if apps.is_installed(BLACKLIST):
            from django.contrib.auth import get_user_model
            from django.db.models.signals import pre_save

            from .services import revoke_on_password_change

            pre_save.connect(
                revoke_on_password_change,
                sender=get_user_model(),
                dispatch_uid="foundation.security.revoke_on_password_change",
            )


def check_settings(app_configs, **kwargs):
    missing = [name for name in SETTINGS if not hasattr(settings, name)]
    if not missing:
        return []
    return [
        checks.Error(
            f"foundation.security needs {', '.join(missing)}.",
            hint="Add globals().update(foundation.settings.security(env, debug=DEBUG, ...)) to "
            "settings.py.",
            id="foundation.E004",
        )
    ]


def check_middleware(app_configs, **kwargs):
    """Every header depends on a middleware the project lists; a missing one fails silently."""
    from foundation.settings import SECURITY_MIDDLEWARE

    middleware = list(settings.MIDDLEWARE)
    errors = []
    missing = [name for name in [SECURITY, *SECURITY_MIDDLEWARE] if name not in middleware]
    if missing:
        errors.append(
            checks.Error(
                f"MIDDLEWARE is missing {', '.join(missing)}, so pages go out without the "
                "security headers it sends.",
                hint="List django.middleware.security.SecurityMiddleware first, then "
                "*foundation.settings.SECURITY_MIDDLEWARE.",
                id="foundation.E005",
            )
        )
    if WHITENOISE in middleware:
        below = [
            name
            for name in SECURITY_MIDDLEWARE
            if name in middleware and middleware.index(name) > middleware.index(WHITENOISE)
        ]
        if below:
            errors.append(
                checks.Warning(
                    f"{', '.join(below)} come after WhiteNoise, so the files it serves go out "
                    "without their headers.",
                    hint="Move *foundation.settings.SECURITY_MIDDLEWARE above WhiteNoise.",
                    id="foundation.W006",
                )
            )
    return errors


def check_proxy(app_configs, **kwargs):
    """Django sends HSTS only on requests it believes came over https. Behind a proxy that ends
    TLS, that takes trusting X-Forwarded-Proto, which foundation does only with NUM_PROXIES."""
    if settings.DEBUG or not settings.SECURE_HSTS_SECONDS or settings.SECURE_PROXY_SSL_HEADER:
        return []
    return [
        checks.Warning(
            "HTTPS is on but X-Forwarded-Proto isn't trusted: behind a proxy that ends TLS, "
            "Django sees every request as http and never sends HSTS.",
            hint="Set NUM_PROXIES to the proxies in front of Django. If Django serves TLS "
            'itself, add "foundation.W007" to SILENCED_SYSTEM_CHECKS.',
            id="foundation.W007",
        )
    ]


def check_debug(app_configs, **kwargs):
    """In debug with https-only cookies, sign-in fails on a dev server over http. Usually it
    means security() wasn't given debug=DEBUG, so it took debug as off."""
    if not settings.DEBUG or not settings.SESSION_COOKIE_SECURE:
        return []
    return [
        checks.Warning(
            "DEBUG is on but cookies are https-only, so signing in over http won't work.",
            hint="Pass debug=DEBUG to foundation.settings.security(env, ...). If this dev "
            'server is served over https on purpose, add "foundation.W008" to '
            "SILENCED_SYSTEM_CHECKS.",
            id="foundation.W008",
        )
    ]


def check_tokens(app_configs, **kwargs):
    """Refresh tokens are revocable only with the blacklist, rotation and our serializer; the
    cookie they travel in needs tokens()'s settings."""
    from django.apps import apps
    from django.utils.module_loading import import_string
    from rest_framework_simplejwt.settings import api_settings

    errors = []
    if not apps.is_installed(BLACKLIST):
        errors.append(
            checks.Error(
                f"{BLACKLIST} isn't in INSTALLED_APPS, so refresh tokens can't be revoked: "
                "signing out, rotation and password changes leave them working.",
                hint=f'Add "{BLACKLIST}" to INSTALLED_APPS and run migrate.',
                id="foundation.E009",
            )
        )
    off = [
        name
        for name in ("ROTATE_REFRESH_TOKENS", "BLACKLIST_AFTER_ROTATION")
        if not getattr(api_settings, name)
    ]
    if off:
        errors.append(
            checks.Error(
                f"SIMPLE_JWT's {', '.join(off)} is off, so a refresh token works again after "
                "it's used.",
                hint="Start SIMPLE_JWT from foundation.settings.tokens(env, debug=DEBUG) and "
                "don't turn them off.",
                id="foundation.E010",
            )
        )
    from .tokens import RefreshSerializer

    serializer = api_settings.TOKEN_REFRESH_SERIALIZER
    try:
        serializer = import_string(serializer) if isinstance(serializer, str) else serializer
        ours = isinstance(serializer, type) and issubclass(serializer, RefreshSerializer)
    except ImportError:
        ours = False
    if not ours:
        errors.append(
            checks.Warning(
                "SIMPLE_JWT's TOKEN_REFRESH_SERIALIZER isn't "
                "foundation.security.tokens.RefreshSerializer, so a reused refresh token "
                "doesn't end the account's sessions, and tabs refreshing at once can race.",
                hint="Leave it as foundation.settings.tokens() sets it, or subclass "
                "RefreshSerializer.",
                id="foundation.W011",
            )
        )
    if not hasattr(settings, "REFRESH_COOKIE"):
        errors.append(
            checks.Error(
                "foundation.security needs REFRESH_COOKIE, TOKEN_REUSE_GRACE_SECONDS and "
                "TOKEN_CSRF_HEADER, for the refresh token's cookie.",
                hint="Add globals().update(foundation.settings.tokens(env, debug=DEBUG)) to "
                "settings.py.",
                id="foundation.E012",
            )
        )
    return errors


def check_rates(app_configs, **kwargs):
    """Every scope the package's throttles use needs a rate, or DRF fails the request."""
    from rest_framework.settings import api_settings

    missing = [
        scope
        for scope in ("auth", "refresh", "captcha")
        if scope not in api_settings.DEFAULT_THROTTLE_RATES
    ]
    if not missing:
        return []
    return [
        checks.Error(
            f"REST_FRAMEWORK's DEFAULT_THROTTLE_RATES has no rate for {', '.join(missing)}, so "
            "the routes limited by it fail.",
            hint="Merge **foundation.settings.rest_framework(env, debug=DEBUG) into "
            "REST_FRAMEWORK, and pass extra rates as rates={...} rather than replacing "
            "DEFAULT_THROTTLE_RATES.",
            id="foundation.E013",
        )
    ]
