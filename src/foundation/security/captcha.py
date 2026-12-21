"""ALTCHA proof-of-work captcha on the sign-in routes (login, register, the admin's login).

The SPA's widget fetches a challenge from ChallengeView (settings.CAPTCHA_CHALLENGE_URL),
solves it in the browser and sends the payload as `altcha` with the form. `verify` checks it:
the HMAC signature, expiry, single use (django-altcha keeps used challenges in the default
cache, which lives in Postgres) and that at least CAPTCHA_MIN_SECONDS passed since the
challenge was issued. The issue time sits in the challenge's salt, which the hash and signature
cover, so a bot can't backdate it: every attempt costs a fresh challenge and a few seconds,
however fast it can solve one.
"""

import base64
import datetime
import json
import time
from urllib.parse import parse_qs

import altcha
from django import forms
from django.apps import apps
from django.conf import settings
from django.contrib.admin.forms import AdminAuthenticationForm
from django.forms import ValidationError as DjangoValidationError
from django.http import JsonResponse
from django_altcha import AltchaField, AltchaWidget, get_hmac_key
from rest_framework.exceptions import ValidationError
from rest_framework.permissions import AllowAny
from rest_framework.views import APIView

from .body import fields
from .throttling import CaptchaThrottle, with_defaults

ISSUED_PARAM = "issued"
TOO_FAST = "That was too quick. Wait a moment and try again."
# The admin widget's customfetch, defined by static/foundation_security/captcha_wait.js.
WAIT_FETCH = "foundationCaptchaFetch"


def new_challenge() -> altcha.Challenge:
    now = datetime.datetime.now(datetime.UTC)
    return altcha.create_challenge(
        altcha.ChallengeOptions(
            hmac_key=get_hmac_key(),
            max_number=settings.CAPTCHA_MAX_NUMBER,
            expires=now + datetime.timedelta(milliseconds=settings.ALTCHA_CHALLENGE_EXPIRE),
            params={ISSUED_PARAM: str(int(now.timestamp() * 1000))},
        )
    )


class ChallengeView(APIView):
    """GET settings.CAPTCHA_CHALLENGE_URL: a fresh challenge. Public, and tied to no user."""

    authentication_classes = []
    permission_classes = [AllowAny]
    throttle_classes = with_defaults(CaptchaThrottle)

    def get(self, request):
        response = JsonResponse(new_challenge().__dict__)
        # Each one is single-use, so no cache may hand the same challenge out twice.
        response["Cache-Control"] = "no-store"
        return response


def issued_at(payload: str) -> float | None:
    """When the payload's challenge was issued, in epoch seconds, or None if it doesn't say."""
    try:
        salt = json.loads(base64.b64decode(payload))["salt"]
        return int(parse_qs(salt.split("?", 1)[1])[ISSUED_PARAM][0]) / 1000
    except ValueError, KeyError, IndexError, TypeError:
        return None


def check(payload: str | None) -> None:
    """Raises Django's ValidationError unless `payload` solves an unused challenge of ours that
    was issued at least CAPTCHA_MIN_SECONDS ago."""
    if not settings.ALTCHA_VERIFICATION_ENABLED:
        return
    if not payload:
        raise DjangoValidationError("Complete the captcha first.", code="required")
    # Verifies the signature and marks the challenge used, so a too-quick payload is spent too.
    AltchaField().clean(payload)
    issued = issued_at(payload)
    if issued is None:
        # Signed by us but without an issue time: not one of our challenges.
        raise DjangoValidationError("Invalid CAPTCHA token.", code="invalid")
    if time.time() - issued < settings.CAPTCHA_MIN_SECONDS:
        raise DjangoValidationError(TOO_FAST, code="too_fast")


def verify(request) -> None:
    """DRF flavour of `check`: errors come back as 400 {"altcha": ["…"]}, and a body that isn't
    an object as 400 {"detail": "…"}, captcha on or off."""
    payload = fields(request).get("altcha")
    try:
        check(payload)
    except DjangoValidationError as e:
        raise ValidationError({"altcha": e.messages}) from e


def widget_wait_ms() -> int:
    """How long the admin widget holds a challenge after it arrives, before it solves it and
    says Verified: CAPTCHA_MIN_SECONDS and half a second, for server clocks that differ."""
    return int(settings.CAPTCHA_MIN_SECONDS * 1000) + 500


class AdminAltchaWidget(AltchaWidget):
    """django-altcha's widget, fetching through captcha_wait.js so it waits out the minimum."""

    template_name = "foundation_security/altcha_widget.html"

    def get_context(self, name, value, attrs):
        context = super().get_context(name, value, attrs)
        context["wait_ms"] = widget_wait_ms()
        return context


class AdminLoginForm(AdminAuthenticationForm):
    """The Django admin's login, with the same captcha. django-altcha renders its own widget."""

    altcha = forms.CharField(required=False)
    # Only checked for people with 2FA (foundation.mfa); others leave it empty.
    code = forms.CharField(
        required=False,
        label="Authentication code",
        help_text="From your authenticator app, or a recovery code. Empty if you don't use 2FA.",
        widget=forms.TextInput(attrs={"autocomplete": "one-time-code", "inputmode": "numeric"}),
    )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if not apps.is_installed("foundation.mfa"):
            del self.fields["code"]
        # Not the widget's own `delay`: altcha v2 waits that out before fetching the challenge,
        # while the minimum counts from its issue. captcha_wait.js waits after the fetch.
        # Built here, not on the class, so it follows the settings in force.
        options = AltchaField(
            challengeurl=settings.CAPTCHA_CHALLENGE_URL,
            customfetch=WAIT_FETCH,
            hidefooter=True,
            auto="onload",
        ).widget.options
        self.fields["altcha"].widget = AdminAltchaWidget(options=options)

    def clean(self):
        # Before the password check, so wrong guesses spend captchas too.
        try:
            check(self.data.get("altcha"))
        except DjangoValidationError as e:
            raise forms.ValidationError(e.messages, code=e.code) from e
        cleaned = super().clean()
        # After the password, so the code is only asked of someone who knew it.
        if apps.is_installed("foundation.mfa"):
            from foundation.mfa import services

            if services.is_enabled(self.user_cache):
                try:
                    services.check_code(self.user_cache, cleaned.get("code", ""))
                except services.Refused as e:
                    raise forms.ValidationError(e.message, code=e.code) from e
        return cleaned
