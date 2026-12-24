"""Revocable sign-in tokens (spec 0018): the blacklist, the refresh token in an HttpOnly cookie,
reuse, sign-out and password changes.

Each "device" is its own APIClient, which keeps the cookies its answers set, as a browser does.
Rotation's grace is passed by backdating the blacklist's rows, not by waiting. Only the captcha
is off, except where sign-in's protection is the point: tests/test_security.py covers it.
"""

import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import pytest
from django.apps import apps
from django.contrib.auth import get_user_model
from django.core import checks
from django.db import connection
from django.db.models import F
from django.test import override_settings
from django.utils import timezone
from rest_framework.test import APIClient
from rest_framework.throttling import SimpleRateThrottle
from rest_framework_simplejwt.token_blacklist.models import BlacklistedToken, OutstandingToken
from rest_framework_simplejwt.tokens import RefreshToken

from foundation import settings as foundation
from tests.conftest import TEST_PASSWORD, make_user
from tests.test_jobs import hatchet  # noqa: F401 (a fixture)
from tests.test_mfa import code, set_up_app

LOGIN = "/api/auth/token/"
REFRESH = "/api/auth/token/refresh/"
LOGOUT = "/api/auth/token/logout/"
SECOND_STEP = "/api/auth/mfa/login/"
COOKIE = "refresh_token"
CSRF = {"HTTP_X_REQUESTED_WITH": "fetch"}


@pytest.fixture(autouse=True)
def _setup(settings, monkeypatch):
    settings.ALTCHA_VERIFICATION_ENABLED = False
    _rate(monkeypatch, auth="1000/min", anon="1000/min")


def _rate(monkeypatch, **overrides):
    # DRF copies the rates onto the class at import, so settings overrides don't reach them.
    monkeypatch.setattr(
        SimpleRateThrottle, "THROTTLE_RATES", {**SimpleRateThrottle.THROTTLE_RATES, **overrides}
    )


@pytest.fixture
def me(db):
    return make_user("me@example.com")


def sign_in(username="me", client=None):
    device = client or APIClient()
    res = device.post(LOGIN, {"username": username, "password": TEST_PASSWORD}, format="json")
    assert res.status_code == 200, res.content
    return device


def cookie(device) -> str:
    return device.cookies[COOKIE].value


def holding(token: str) -> APIClient:
    """Another device with a copy of `token` in its cookie."""
    device = APIClient()
    device.cookies[COOKIE] = token
    return device


def refresh(device, **headers):
    return device.post(REFRESH, **{**CSRF, **headers})


def sign_out(device, **headers):
    return device.post(LOGOUT, **{**CSRF, **headers})


def past_the_grace():
    BlacklistedToken.objects.update(blacklisted_at=F("blacklisted_at") - timedelta(minutes=1))


def works_on_the_api(access: str) -> bool:
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {access}")
    return client.get("/api/units/").status_code == 200


def assert_cleared(res):
    assert res.cookies[COOKIE].value == ""
    assert res.cookies[COOKIE]["max-age"] == 0


# --- issuing ----------------------------------------------------------------------------------


def test_at_0018_01_signing_in_sets_the_refresh_cookie_not_a_refresh_token(me):
    res = APIClient().post(LOGIN, {"username": "me", "password": TEST_PASSWORD}, format="json")
    assert res.status_code == 200
    assert set(res.json()) == {"access"}
    assert works_on_the_api(res.json()["access"])
    sent = res.cookies[COOKIE]
    assert sent["httponly"] is True
    assert sent["samesite"] == "Strict"
    assert sent["path"] == "/api/auth/token/"
    assert sent["max-age"] == 14 * 24 * 60 * 60
    assert sent["secure"] is True
    assert OutstandingToken.objects.filter(user=me).count() == 1


def test_at_0018_02_the_second_step_of_2fa_sets_the_cookie_too(me):
    mine = APIClient()
    mine.force_authenticate(me)
    secret, _ = set_up_app(mine)
    token = APIClient().post(LOGIN, {"username": "me", "password": TEST_PASSWORD}).json()
    assert "refresh" not in token and COOKIE not in mine.cookies

    device = APIClient()
    res = device.post(SECOND_STEP, {"mfa_token": token["mfa_token"], "code": code(secret, 1)})
    assert res.status_code == 200
    assert set(res.json()) == {"access"}
    assert res.cookies[COOKIE]["httponly"] is True
    assert refresh(device).status_code == 200


# --- refreshing -------------------------------------------------------------------------------


def test_at_0018_03_refreshing_reads_the_cookie_and_rotates_it(me):
    device = sign_in()
    old = cookie(device)
    res = refresh(device)
    assert res.status_code == 200
    assert set(res.json()) == {"access"}
    assert works_on_the_api(res.json()["access"])
    assert cookie(device) != old
    assert res.cookies[COOKIE]["httponly"] is True

    past_the_grace()
    assert refresh(holding(old)).status_code == 401


def test_at_0018_04_a_refresh_token_in_the_body_is_ignored(me):
    token = cookie(sign_in())
    res = APIClient().post(REFRESH, {"refresh": token}, format="json", **CSRF)
    assert res.status_code == 401
    # Nor does the body win over a cookie.
    device = holding("not-a-token")
    assert device.post(REFRESH, {"refresh": token}, format="json", **CSRF).status_code == 401


def test_at_0018_05_a_reused_refresh_token_signs_the_account_out_everywhere(me):
    laptop, phone = sign_in(), sign_in()
    stolen = cookie(laptop)
    assert refresh(laptop).status_code == 200
    laptops, phones = cookie(laptop), cookie(phone)
    past_the_grace()

    res = refresh(holding(stolen))
    assert res.status_code == 401
    assert res.json()["code"] == "token_reused"
    assert_cleared(res)
    assert refresh(laptop).status_code == 401
    assert refresh(phone).status_code == 401
    # The devices sending their revoked tokens again doesn't end a new sign-in.
    fresh = sign_in()
    past_the_grace()
    assert refresh(holding(laptops)).status_code == 401
    assert refresh(holding(phones)).status_code == 401
    assert refresh(fresh).status_code == 200


@pytest.mark.django_db(transaction=True)
def test_at_0018_06_two_tabs_refreshing_at_once_dont_sign_me_out(settings):
    make_user("me@example.com")
    token = cookie(sign_in())
    together = threading.Barrier(2)

    def tab(_):
        try:
            connection.ensure_connection()
            together.wait(timeout=10)
            return refresh(holding(token))
        finally:
            connection.close()

    with ThreadPoolExecutor(2) as pool:
        answers = sorted(pool.map(tab, range(2)), key=lambda res: res.status_code)
    won, lost = answers
    assert won.status_code == 200
    assert lost.status_code == 401
    assert lost.json()["code"] == "token_rotated"
    # The losing tab mustn't clear the cookie the winning tab just set.
    assert COOKIE not in lost.cookies

    retry = holding(won.cookies[COOKIE].value)
    assert refresh(retry).status_code == 200
    assert refresh(retry).status_code == 200


# --- signing out ------------------------------------------------------------------------------


def test_at_0018_07_signing_out_ends_that_session_only(me):
    laptop, phone = sign_in(), sign_in()
    copy = cookie(laptop)
    res = sign_out(laptop)
    assert res.status_code == 204
    assert_cleared(res)
    assert refresh(laptop).status_code == 401
    assert refresh(holding(copy)).status_code == 401
    # Even long after, the copy is only refused: it doesn't count as reuse.
    past_the_grace()
    assert refresh(holding(copy)).json()["code"] == "token_not_valid"
    assert refresh(phone).status_code == 200


@pytest.mark.parametrize("which", ["none", "garbled", "blacklisted", "someone else's access"])
def test_at_0018_08_signing_out_always_answers_the_same(me, which):
    device = sign_in()
    if which == "none":
        device = APIClient()
    elif which == "garbled":
        device = holding("not-a-token")
    elif which == "blacklisted":
        assert sign_out(holding(cookie(device))).status_code == 204
    else:
        device = holding(str(RefreshToken.for_user(me).access_token))
    res = sign_out(device)
    assert res.status_code == 204
    assert_cleared(res)


# --- the account changing ---------------------------------------------------------------------


def _set_password(user, admin_client):
    user.set_password("a-new-one")
    user.save()
    return "a-new-one"


def _admin_sets_password(user, admin_client):
    res = admin_client.post(
        f"/admin/auth/user/{user.pk}/password/",
        {"password1": "A-new-one-9f3k", "password2": "A-new-one-9f3k", "usable_password": "true"},
    )
    assert res.status_code == 302, res.content
    return "A-new-one-9f3k"


def _unusable(user, admin_client):
    user.set_unusable_password()
    user.save()


@pytest.mark.parametrize("change", [_set_password, _admin_sets_password, _unusable])
def test_at_0018_09_changing_my_password_signs_out_every_session(
    me, admin_client, django_capture_on_commit_callbacks, change
):
    laptop, phone = sign_in(), sign_in()
    with django_capture_on_commit_callbacks(execute=True):
        password = change(get_user_model().objects.get(pk=me.pk), admin_client)
    assert refresh(holding(cookie(laptop))).status_code == 401
    assert refresh(phone).status_code == 401
    if password is None:
        return
    # Signing in again works, and an old device sending its revoked cookie later doesn't count
    # as reuse, which would end the new session.
    fresh = APIClient()
    res = fresh.post(LOGIN, {"username": "me", "password": password}, format="json")
    assert res.status_code == 200
    past_the_grace()
    assert refresh(laptop).status_code == 401
    assert refresh(fresh).status_code == 200


def test_at_0018_10_saving_my_account_without_a_new_password_keeps_my_sessions(
    me, admin_client, django_capture_on_commit_callbacks
):
    device = sign_in()
    with django_capture_on_commit_callbacks(execute=True):
        res = admin_client.post(
            f"/admin/auth/user/{me.pk}/change/",
            {
                "username": "me",
                "first_name": "Renamed",
                "email": "new@example.com",
                "is_active": "on",
                "date_joined_0": "2026-01-01",
                "date_joined_1": "00:00:00",
            },
        )
        assert res.status_code == 302, res.content
        me.refresh_from_db()
        assert me.first_name == "Renamed"
        me.save(update_fields=["last_login"])
    assert refresh(device).status_code == 200


def test_at_0018_11_an_inactive_account_cant_refresh(me):
    device = sign_in()
    me.is_active = False
    me.save()
    res = refresh(device)
    assert res.status_code == 401
    assert res.json()["code"] == "no_active_account"


# --- other sites ------------------------------------------------------------------------------


@pytest.mark.parametrize("call", [refresh, sign_out])
@pytest.mark.parametrize(
    "headers",
    [
        {"HTTP_ORIGIN": "https://evil.example.net"},
        {"HTTP_ORIGIN": "null"},
        {"HTTP_X_REQUESTED_WITH": ""},
    ],
)
def test_at_0018_12_another_site_cant_use_the_cookie(me, call, headers):
    device = sign_in()
    token = cookie(device)
    res = call(device, **headers)
    assert res.status_code == 403
    assert COOKIE not in res.cookies
    assert not BlacklistedToken.objects.exists()
    assert cookie(device) == token
    assert refresh(device).status_code == 200


def test_at_0018_13_a_trusted_origin_is_accepted(me, settings):
    settings.CSRF_TRUSTED_ORIGINS = ["https://app.example.com", "https://*.example.org"]
    device = sign_in()
    assert refresh(device, HTTP_ORIGIN="https://app.example.com").status_code == 200
    assert refresh(device, HTTP_ORIGIN="https://preview.example.org").status_code == 200
    assert refresh(device, HTTP_ORIGIN="http://testserver").status_code == 200  # its own
    assert refresh(device, HTTP_ORIGIN="http://app.example.com").status_code == 403


class _Env:
    def __init__(self, **values):
        self.values = values

    def bool(self, name, default=False):
        value = self.values.get(name)
        return default if value is None else value == "true"


def test_at_0018_14_the_cookie_is_secure_exactly_when_https_is_on(me, settings):
    def secure(**kwargs):
        return foundation.tokens(_Env(**kwargs.pop("env", {})), **kwargs)["REFRESH_COOKIE"][
            "secure"
        ]

    assert secure() is True
    assert secure(env={"HTTPS": "true"}, debug=True) is True
    assert secure(debug=True) is False
    assert secure(env={"HTTPS": "false"}) is False

    settings.REFRESH_COOKIE = {**settings.REFRESH_COOKIE, "secure": False}
    device = APIClient()
    res = device.post(LOGIN, {"username": "me", "password": TEST_PASSWORD}, format="json")
    assert res.cookies[COOKIE]["secure"] == ""
    assert "Secure" not in res.cookies[COOKIE].output()


# --- cleanup ----------------------------------------------------------------------------------


# The task closes the database connection around its work, as a worker must.
@pytest.mark.django_db(transaction=True)
def test_at_0018_15_expired_tokens_are_flushed_daily(hatchet):  # noqa: F811
    from foundation.jobs.registry import discover_tasks
    from foundation.security.tasks import FlushInput, flush_expired_tokens

    assert flush_expired_tokens in discover_tasks()
    assert flush_expired_tokens._config.on_crons == ["17 3 * * *"]

    me = make_user("me@example.com")
    current = sign_in()
    expired = RefreshToken.for_user(me)
    gone = RefreshToken.for_user(me)
    BlacklistedToken.objects.create(token=OutstandingToken.objects.get(jti=gone["jti"]))
    past = timezone.now() - timedelta(seconds=1)
    OutstandingToken.objects.filter(jti__in=[expired["jti"], gone["jti"]]).update(expires_at=past)

    flush_expired_tokens.mock_run(FlushInput())

    assert not OutstandingToken.objects.filter(jti__in=[expired["jti"], gone["jti"]]).exists()
    assert not BlacklistedToken.objects.exists()
    assert refresh(current).status_code == 200


# --- wiring -----------------------------------------------------------------------------------


def _ids(**overrides):
    with override_settings(**overrides):
        return {message.id for message in checks.run_checks()}


def test_at_0018_16_a_project_wired_in_wrong_hears_about_it(settings, monkeypatch):
    ours = {"foundation.E009", "foundation.E010", "foundation.W011", "foundation.E012"}
    assert not ours & _ids()

    jwt = settings.SIMPLE_JWT
    assert "foundation.E010" in _ids(SIMPLE_JWT={**jwt, "BLACKLIST_AFTER_ROTATION": False})
    assert "foundation.E010" in _ids(SIMPLE_JWT={**jwt, "ROTATE_REFRESH_TOKENS": False})
    simplejwts = "rest_framework_simplejwt.serializers.TokenRefreshSerializer"
    assert "foundation.W011" in _ids(SIMPLE_JWT={**jwt, "TOKEN_REFRESH_SERIALIZER": simplejwts})

    del settings.REFRESH_COOKIE
    assert "foundation.E012" in _ids()

    installed = apps.is_installed
    monkeypatch.setattr(
        apps,
        "is_installed",
        lambda name: name != "rest_framework_simplejwt.token_blacklist" and installed(name),
    )
    assert "foundation.E009" in _ids()


def test_at_0018_17_sign_in_is_still_protected_as_before(me, settings, monkeypatch):
    settings.ALTCHA_VERIFICATION_ENABLED = True
    res = APIClient().post(LOGIN, {"username": "me", "password": TEST_PASSWORD}, format="json")
    assert res.status_code == 400
    assert COOKIE not in res.cookies

    settings.ALTCHA_VERIFICATION_ENABLED = False
    # The captcha's refusal above counted too.
    _rate(monkeypatch, auth="3/min")
    answers = [
        APIClient().post(LOGIN, {"username": "me", "password": TEST_PASSWORD}, format="json")
        for _ in range(3)
    ]
    assert [res.status_code for res in answers] == [200, 200, 429]
    assert COOKIE not in answers[-1].cookies
    assert not OutstandingToken.objects.filter(user=me).count() > 2


# --- limits -----------------------------------------------------------------------------------


def test_refreshing_has_its_own_limit_and_leaves_sign_in_attempts_alone(me, monkeypatch):
    _rate(monkeypatch, auth="2/min", refresh="4/min")
    device = sign_in()  # 1 of 2 sign-in attempts
    # Many page loads and tabs from the same address...
    assert [refresh(device).status_code for _ in range(4)] == [200] * 4
    assert sign_out(device).status_code == 429  # shares refresh's limit, from the same IP
    # ...use none of the sign-in attempts.
    assert sign_in().cookies[COOKIE].value
    res = APIClient().post(LOGIN, {"username": "me", "password": TEST_PASSWORD}, format="json")
    assert res.status_code == 429


def test_a_missing_rate_for_the_packages_limits_is_reported(settings):
    assert "foundation.E013" not in _ids()
    framework = settings.REST_FRAMEWORK
    rates = {k: v for k, v in framework["DEFAULT_THROTTLE_RATES"].items() if k != "refresh"}
    rest = {**framework, "DEFAULT_THROTTLE_RATES": rates}
    assert "foundation.E013" in _ids(REST_FRAMEWORK=rest)
