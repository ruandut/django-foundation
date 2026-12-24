"""Views for the sign-in routes: the captcha plus the strict per-IP "auth" limit on signing in,
and refreshing and signing out with the refresh token's cookie."""

from django.apps import apps
from django.utils.module_loading import import_string
from rest_framework import exceptions
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework_simplejwt.exceptions import InvalidToken, TokenError
from rest_framework_simplejwt.settings import api_settings
from rest_framework_simplejwt.views import TokenObtainPairView, TokenViewBase

from . import captcha, services, tokens
from .throttling import AuthThrottle, RefreshThrottle, with_defaults


class CaptchaProtected:
    """For a DRF view whose POST signs someone in, or is otherwise worth guessing at: limits it
    per IP and needs a solved captcha (`altcha` in the body). The captcha is checked after
    authentication, permissions and throttles, and before the view's own work, so every guess
    spends a challenge."""

    throttle_classes = with_defaults(AuthThrottle)

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        if request.method == "POST":
            captcha.verify(request)


class LoginView(CaptchaProtected, TokenObtainPairView):
    """SimpleJWT's token endpoint behind the captcha. Subclass it to set serializer_class.
    Answers {"access"} and sets the refresh token's cookie (foundation.security.tokens).

    With foundation.mfa installed, someone with a second factor gets no tokens here: they get
    {"mfa_required": true, "mfa_token", "methods"} and finish at foundation.mfa's login/."""

    def post(self, request, *args, **kwargs):
        serializer = self.get_serializer(data=request.data)
        try:
            serializer.is_valid(raise_exception=True)
        except TokenError as e:
            raise InvalidToken(e.args[0]) from e
        if apps.is_installed("foundation.mfa"):
            from foundation.mfa import services as mfa

            if mfa.is_enabled(serializer.user):
                # The serializer made tokens already; they are dropped, never sent.
                return Response(mfa.second_step(serializer.user))
        return tokens.respond(serializer.validated_data, serializer.validated_data["refresh"])


class CookieView:
    """Public routes that read the refresh token's cookie, so another site's page must not be
    able to call them: they need the CSRF header and a trusted Origin. A stale bearer token is
    ignored, so it can't stop anyone refreshing or signing out."""

    authentication_classes = ()
    permission_classes = (AllowAny,)
    # Not AuthThrottle: page loads and tabs refreshing mustn't use up sign-in attempts.
    throttle_classes = with_defaults(RefreshThrottle)

    def initial(self, request, *args, **kwargs):
        super().initial(request, *args, **kwargs)
        tokens.check_csrf(request)


class RefreshView(CookieView, TokenViewBase):
    """POST: the refresh token from its cookie, never the body, for {"access"} and a new
    cookie. 401 otherwise, with "code" "token_rotated" (another tab just refreshed: retry once,
    the cookie is new) or "token_reused" (every session of the account has ended)."""

    def get_serializer_class(self):
        return import_string(api_settings.TOKEN_REFRESH_SERIALIZER)

    def post(self, request, *args, **kwargs):
        raw = tokens.from_cookie(request)
        if raw is None:
            return refused(services.INVALID, services.MESSAGES[services.INVALID])
        serializer = self.get_serializer(data={"refresh": raw})
        try:
            serializer.is_valid(raise_exception=True)
        except TokenError:
            return refused(services.INVALID, services.MESSAGES[services.INVALID])
        except exceptions.AuthenticationFailed as error:
            code = error.get_codes()
            return refused(code if isinstance(code, str) else services.INVALID, error.detail)
        return tokens.respond(serializer.validated_data, serializer.validated_data["refresh"])


def refused(code: str, detail) -> Response:
    response = Response({"detail": str(detail), "code": code}, status=401)
    # After a race the browser already holds the winner's new cookie: leave it.
    return response if code == services.ROTATED else tokens.clear(response)


class LogoutView(CookieView, APIView):
    """POST: ends the session in the cookie, if any, and clears it. Always 204."""

    def post(self, request, *args, **kwargs):
        services.sign_out(tokens.from_cookie(request))
        return tokens.clear(Response(status=204))
