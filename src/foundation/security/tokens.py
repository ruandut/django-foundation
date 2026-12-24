"""Handing out tokens: the access token in the answer, the refresh token in an HttpOnly cookie
(settings.REFRESH_COOKIE) that only the refresh and sign-out routes read, and the checks that
keep other sites from using that cookie."""

from urllib.parse import urlsplit

from django.conf import settings
from django.utils.http import is_same_domain
from rest_framework import exceptions
from rest_framework.response import Response
from rest_framework_simplejwt.serializers import TokenRefreshSerializer
from rest_framework_simplejwt.settings import api_settings

from . import services


class Refused(exceptions.AuthenticationFailed):
    """A refresh token that's no good, with services.Refused's code (token_rotated, ...)."""


class RefreshSerializer(TokenRefreshSerializer):
    """SimpleJWT's refresh, with the token locked while it's rotated and reuse handled
    (services.rotate). Set as SIMPLE_JWT["TOKEN_REFRESH_SERIALIZER"] by tokens()."""

    def validate(self, attrs):
        try:
            refresh = services.rotate(attrs["refresh"], self.token_class)
        except services.Refused as error:
            raise Refused(error.message, error.code) from error
        return {"access": str(refresh.access_token), "refresh": str(refresh)}


def respond(response_data: dict, refresh, status: int = 200) -> Response:
    """The answer for anything that hands out tokens: `response_data` without its "refresh",
    which goes in the cookie instead."""
    body = {key: value for key, value in response_data.items() if key != "refresh"}
    response = Response(body, status=status)
    config = settings.REFRESH_COOKIE
    response.set_cookie(
        config["name"],
        str(refresh),
        max_age=int(api_settings.REFRESH_TOKEN_LIFETIME.total_seconds()),
        path=config["path"],
        secure=config["secure"],
        httponly=True,
        samesite=config["samesite"],
    )
    return response


def clear(response: Response) -> Response:
    config = settings.REFRESH_COOKIE
    response.delete_cookie(config["name"], path=config["path"], samesite=config["samesite"])
    return response


def from_cookie(request) -> str | None:
    return request.COOKIES.get(settings.REFRESH_COOKIE["name"]) or None


def check_csrf(request) -> None:
    """403 unless the request carries settings.TOKEN_CSRF_HEADER and, if it says where it comes
    from, comes from this site or one of CSRF_TRUSTED_ORIGINS."""
    if not request.headers.get(settings.TOKEN_CSRF_HEADER):
        raise exceptions.PermissionDenied(f"Send the {settings.TOKEN_CSRF_HEADER} header.")
    origin = request.headers.get("Origin")
    if origin is not None and not _trusted(request, origin):
        raise exceptions.PermissionDenied("Origin not allowed.")


def _trusted(request, origin: str) -> bool:
    if origin == f"{request.scheme}://{request.get_host()}":
        return True
    trusted = getattr(settings, "CSRF_TRUSTED_ORIGINS", [])
    if origin in trusted:
        return True
    parsed = urlsplit(origin)
    for allowed in trusted:
        # As Django's CSRF check: https://*.example.com allows its subdomains.
        pattern = urlsplit(allowed)
        if "*" in pattern.netloc and pattern.scheme == parsed.scheme:
            if is_same_domain(parsed.netloc, pattern.netloc.lstrip("*")):
                return True
    return False
