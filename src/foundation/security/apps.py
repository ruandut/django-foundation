from django.apps import AppConfig
from django.conf import settings
from django.core import checks

# Set by foundation.settings.security(); listed so a project that skipped it hears about it.
SETTINGS = ["CAPTCHA_CHALLENGE_URL", "CAPTCHA_MIN_SECONDS", "CAPTCHA_MAX_NUMBER"]
SECURITY = "django.middleware.security.SecurityMiddleware"
WHITENOISE = "whitenoise.middleware.WhiteNoiseMiddleware"


class SecurityConfig(AppConfig):
    name = "foundation.security"
    label = "foundation_security"
    verbose_name = "Security"

    def ready(self):
        checks.register(check_settings)
        checks.register(check_middleware, checks.Tags.security)
        checks.register(check_proxy, checks.Tags.security)
        checks.register(check_debug, checks.Tags.security)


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
