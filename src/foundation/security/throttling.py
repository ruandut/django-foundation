"""Rate limits. DRF keeps the counters in the default cache, which is a Postgres table here
(there's no Redis), so they hold across every gunicorn worker and survive restarts.

Every API request already passes AnonRateThrottle (per IP) and UserRateThrottle (per account),
from foundation.settings.rest_framework(). The classes below add stricter per-IP limits to the
public sign-in routes; views list them on top of the defaults with `with_defaults`. They count
exactly (`ExactLimit`); DRF's own two can let a burst sent together past their limit.
"""

from django.db import connection, transaction
from rest_framework.settings import api_settings
from rest_framework.throttling import SimpleRateThrottle


class ExactLimit:
    """Mix in before a DRF throttle, which reads its count and then writes it: without the lock,
    requests sent together all see the old count and pass."""

    def allow_request(self, request, view):
        key = self.get_cache_key(request, view)
        if key is None:
            return True
        with transaction.atomic(), connection.cursor() as cursor:
            cursor.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", [key])
            return super().allow_request(request, view)


class IPRateThrottle(ExactLimit, SimpleRateThrottle):
    """Counts per client IP whether or not the request is signed in. The IP comes from
    REMOTE_ADDR, or X-Forwarded-For when NUM_PROXIES says how many proxies to trust."""

    def get_cache_key(self, request, view):
        return self.cache_format % {"scope": self.scope, "ident": self.get_ident(request)}


class AuthThrottle(IPRateThrottle):
    """Login, register, invitation lookups: password guessing and token probing."""

    scope = "auth"


class RefreshThrottle(IPRateThrottle):
    """Refreshing and signing out. Looser than "auth": every open tab refreshes on load and
    every 15 minutes, and a household or office shares one address. Guessing a refresh token is
    hopeless anyway; this only bounds the work."""

    scope = "refresh"


class CaptchaThrottle(IPRateThrottle):
    """Challenge requests. Cheap to serve, but nobody needs many."""

    scope = "captcha"


def with_defaults(*extra):
    return [*api_settings.DEFAULT_THROTTLE_CLASSES, *extra]
