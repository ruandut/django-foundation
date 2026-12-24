"""Revoking refresh tokens, on SimpleJWT's token_blacklist: rotating them, spotting reuse,
signing out and ending every session of an account. The only place that writes its rows.

A token blacklisted here for any reason other than rotation (signing out, a password change,
reuse) is also marked "revoked" in the cache for its remaining life, so sending it again is
simply refused: only a token blacklisted by rotation counts as reused. If a mark is lost (the
cache culls it), that token counts as reused instead: more sign-outs, never fewer.
"""

from datetime import timedelta
from functools import cache as memoize

from django.conf import settings
from django.core.cache import cache
from django.db import transaction
from django.utils import timezone
from rest_framework_simplejwt.exceptions import TokenError
from rest_framework_simplejwt.settings import api_settings
from rest_framework_simplejwt.token_blacklist.models import BlacklistedToken, OutstandingToken
from rest_framework_simplejwt.tokens import RefreshToken

INVALID = "token_not_valid"
ROTATED = "token_rotated"
REUSED = "token_reused"
INACTIVE = "no_active_account"

MESSAGES = {
    INVALID: "Sign in again.",
    ROTATED: "This token was just refreshed elsewhere. Retry with the new cookie.",
    REUSED: "This token was used before. Every session of this account has ended; sign in again.",
    INACTIVE: "No active account found for the given token.",
}


class Refused(Exception):
    def __init__(self, code: str):
        super().__init__(MESSAGES[code])
        self.code = code
        self.message = MESSAGES[code]


@memoize
def _unchecked(token_class):
    """`token_class`, checking signature, expiry and type but not the blacklist: rotate() reads
    the blacklist itself, under a lock, to tell a race from a reuse."""
    return type(f"Unchecked{token_class.__name__}", (token_class,), {"check_blacklist": _skip})


def _skip(self):
    pass


def read(raw: str, token_class=RefreshToken):
    try:
        return _unchecked(token_class)(raw)
    except TokenError as error:
        raise Refused(INVALID) from error


def rotate(raw: str, token_class=RefreshToken):
    """The token that replaces `raw`, which is blacklisted. Refused when `raw` is no good:
    ROTATED if it was rotated within the grace (another tab won the race; nothing changes),
    REUSED if longer ago (every session of the account ends), INACTIVE for an inactive account.
    """
    token = read(raw, token_class)
    with transaction.atomic():
        row = (
            OutstandingToken.objects.select_for_update()
            .filter(jti=token[api_settings.JTI_CLAIM])
            .first()
        )
        if row is None:  # issued before the blacklist was installed, or flushed
            raise Refused(INVALID)
        blacklisted = BlacklistedToken.objects.filter(token=row).first()
        if blacklisted is None:
            user = row.user
            if user is None or not api_settings.USER_AUTHENTICATION_RULE(user):
                raise Refused(INACTIVE)
            BlacklistedToken.objects.create(token=row)
            # As SimpleJWT rotates: the same claims, under a new id and lifetime.
            token.set_jti()
            token.set_exp()
            token.set_iat()
            token.outstand()
            return token
        if _is_revoked(row.jti):
            raise Refused(INVALID)
        grace = timedelta(seconds=settings.TOKEN_REUSE_GRACE_SECONDS)
        if timezone.now() - blacklisted.blacklisted_at < grace:
            raise Refused(ROTATED)
        if row.user_id is not None:
            revoke_all(row.user_id)
    raise Refused(REUSED)


def sign_out(raw: str | None, token_class=RefreshToken) -> None:
    """Blacklists `raw` if it's a token still in use. Silent either way."""
    if not raw:
        return
    try:
        token = read(raw, token_class)
    except Refused:
        return
    with transaction.atomic():
        row = (
            OutstandingToken.objects.select_for_update()
            .filter(jti=token[api_settings.JTI_CLAIM])
            .first()
        )
        if row is not None and not BlacklistedToken.objects.filter(token=row).exists():
            BlacklistedToken.objects.create(token=row)
            _mark_revoked([row.jti])


def revoke_all(user_id) -> None:
    """Ends every session of an account: its unexpired refresh tokens are blacklisted. Access
    tokens already issued live out their lifetime."""
    rows = list(
        OutstandingToken.objects.filter(
            user_id=user_id, expires_at__gt=timezone.now(), blacklistedtoken__isnull=True
        )
    )
    BlacklistedToken.objects.bulk_create(
        [BlacklistedToken(token=row) for row in rows], ignore_conflicts=True
    )
    _mark_revoked([row.jti for row in rows])


def revoke_on_password_change(sender, instance, raw=False, update_fields=None, **kwargs):
    """pre_save on the user model (foundation.security's ready()): a new password hash, from
    any path (admin, changepassword, set_unusable_password, a reset page), ends every session
    once the save commits."""
    if raw or instance._state.adding or instance.pk is None:
        return
    if update_fields is not None and "password" not in update_fields:
        return
    stored = sender._default_manager.filter(pk=instance.pk).values_list("password", flat=True)
    if stored.first() not in (None, instance.password):
        user_id = instance.pk
        transaction.on_commit(lambda: revoke_all(user_id))


def flush_expired() -> None:
    """Deletes outstanding tokens that have expired, and their blacklist rows with them."""
    from django.core.management import call_command

    call_command("flushexpiredtokens")


def _revoked_key(jti: str) -> str:
    return f"foundation.security.revoked:{jti}"


def _mark_revoked(jtis: list[str]) -> None:
    if jtis:
        lifetime = int(api_settings.REFRESH_TOKEN_LIFETIME.total_seconds()) + 60
        cache.set_many({_revoked_key(jti): 1 for jti in jtis}, lifetime)


def _is_revoked(jti: str) -> bool:
    return bool(cache.get(_revoked_key(jti)))
