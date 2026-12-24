"""foundation.security: the captcha on sign-in routes, the rate limits and the security headers.

Challenges come from the real endpoint and are solved here as the browser's widget would, so the
HMAC key, salt and replay store are exercised end to end; only the clock is moved forward.
"""

import base64
import json
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import altcha
import pytest
from django.contrib.auth import get_user_model
from django.contrib.staticfiles import finders
from django.core import checks
from django.core.cache import cache, caches
from django.db import connection
from django.test import override_settings
from rest_framework.test import APIClient
from rest_framework.throttling import SimpleRateThrottle

from foundation import settings as foundation
from foundation.security import captcha
from foundation.security.apps import check_middleware

LOGIN = "/api/auth/token/"
CHALLENGE = "/api/auth/captcha/"


@pytest.fixture(autouse=True)
def _captcha_on(settings):
    settings.ALTCHA_VERIFICATION_ENABLED = True
    # Small challenges keep the suite fast; production difficulty is a setting.
    settings.CAPTCHA_MAX_NUMBER = 1000


@pytest.fixture
def later(monkeypatch):
    """Moves the captcha's clock past the minimum solve time."""
    real = time.time
    monkeypatch.setattr(captcha.time, "time", lambda: real() + captcha.settings.CAPTCHA_MIN_SECONDS)


def solve(client=None, *, salt=None) -> str:
    data = (client or APIClient()).get(CHALLENGE).json()
    if salt is not None:
        data["salt"] = salt
    solution = altcha.solve_challenge(
        data["challenge"], data["salt"], data["algorithm"], data["max_number"]
    )
    return base64.b64encode(
        json.dumps(
            {
                "algorithm": data["algorithm"],
                "challenge": data["challenge"],
                "number": solution.number if solution else 0,
                "salt": data["salt"],
                "signature": data["signature"],
            }
        ).encode()
    ).decode()


def login(payload=None, password="pw", client=None):
    body = {"username": "tester", "password": password}
    if payload is not None:
        body["altcha"] = payload
    return (client or APIClient()).post(LOGIN, body, format="json")


# --- challenge -----------------------------------------------------------------------------


def test_challenge_is_public_uncached_and_carries_its_issue_time(db):
    res = APIClient().get(CHALLENGE)
    assert res.status_code == 200
    data = res.json()
    assert {"algorithm", "challenge", "salt", "signature", "max_number"} <= data.keys()
    assert res["Cache-Control"] == "no-store"
    assert abs(captcha.issued_at(solve()) - time.time()) < 5


def test_challenge_ignores_a_stale_token(db):
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION="Bearer not-a-jwt")
    assert client.get(CHALLENGE).status_code == 200


def test_challenge_only_answers_get(db):
    assert APIClient().post(CHALLENGE).status_code == 405


# --- login ---------------------------------------------------------------------------------


def test_login_with_a_solved_captcha(user, later):
    res = login(solve())
    assert res.status_code == 200, res.json()
    assert set(res.json()) == {"access"}
    assert res.cookies["refresh_token"].value


def test_login_needs_the_captcha(user, later):
    res = login()
    assert res.status_code == 400
    assert res.json() == {"altcha": ["Complete the captcha first."]}


def test_captcha_is_checked_before_the_password(user, later):
    # A wrong password with no captcha says nothing about the password.
    assert login(password="wrong").json() == {"altcha": ["Complete the captcha first."]}
    assert login(solve(), password="wrong").status_code == 401


def test_a_solved_captcha_works_once(user, later):
    payload = solve()
    assert login(payload, password="wrong").status_code == 401
    res = login(payload)
    assert res.status_code == 400
    assert res.json() == {"altcha": ["Challenge has already been used."]}


def test_solving_faster_than_the_minimum_is_rejected(user):
    payload = solve()
    res = login(payload)
    assert res.status_code == 400
    assert res.json() == {"altcha": [captcha.TOO_FAST]}
    # And that payload is spent, so waiting doesn't revive it.
    real = time.time
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(captcha.time, "time", lambda: real() + 60)
        assert login(payload).json() == {"altcha": ["Challenge has already been used."]}


def test_the_issue_time_cannot_be_backdated(user, later):
    data = APIClient().get(CHALLENGE).json()
    backdated = data["salt"].replace("issued=", "issued=1")
    res = login(solve(salt=backdated))
    assert res.status_code == 400
    assert res.json() == {"altcha": ["Invalid CAPTCHA token."]}


def test_a_challenge_signed_with_another_key_is_rejected(user, later, settings):
    settings.ALTCHA_HMAC_KEY = "someone-elses-key"
    payload = solve()
    settings.ALTCHA_HMAC_KEY = "the-real-key"
    assert login(payload).json() == {"altcha": ["Invalid CAPTCHA token."]}


def test_a_challenge_without_an_issue_time_is_rejected(user, later):
    # Validly signed by django-altcha's own helper, but not issued by our endpoint.
    from django_altcha import get_altcha_challenge

    c = get_altcha_challenge(max_number=1000)
    n = altcha.solve_challenge(c).number
    payload = altcha.Payload(c.algorithm, c.challenge, n, c.salt, c.signature).to_base64()
    assert login(payload).json() == {"altcha": ["Invalid CAPTCHA token."]}


@pytest.mark.parametrize("junk", ["", "bm90LWpzb24=", "!!!", "eyJ9"])
def test_junk_payloads_are_rejected(user, later, junk):
    assert login(junk).status_code == 400


@pytest.mark.parametrize("captcha_on", [True, False])
@pytest.mark.parametrize("body", [[], ["altcha"], "altcha", 1, None])
def test_a_body_that_isnt_an_object_is_rejected(user, settings, captcha_on, body):
    settings.ALTCHA_VERIFICATION_ENABLED = captcha_on
    res = APIClient().post(LOGIN, json.dumps(body), content_type="application/json")
    assert res.status_code == 400


def test_captcha_enabled_false_skips_it(user, settings):
    settings.ALTCHA_VERIFICATION_ENABLED = False
    assert login().status_code == 200


# --- admin login ---------------------------------------------------------------------------


@pytest.fixture
def staff(db):
    return get_user_model().objects.create_superuser("boss", password="pw")


def test_admin_login_page_shows_the_widget(db, client):
    html = client.get("/admin/login/").content.decode()
    assert "<altcha-widget" in html
    assert 'challengeurl="/api/auth/captcha/"' in html
    assert "/static/altcha/altcha.min.js" in html


def test_admin_login_needs_the_captcha(staff, client, later):
    res = client.post("/admin/login/", {"username": "boss", "password": "pw"})
    assert res.status_code == 200
    assert "Complete the captcha first." in res.content.decode()
    assert "_auth_user_id" not in client.session

    res = client.post("/admin/login/", {"username": "boss", "password": "pw", "altcha": solve()})
    assert res.status_code == 302
    assert client.session["_auth_user_id"] == str(staff.pk)


def test_the_admin_widget_waits_after_fetching_not_before(db, client):
    # altcha v2's own `delay` runs before the challenge is fetched, so it can't cover a minimum
    # counted from the challenge's issue. The widget fetches through captcha_wait.js instead,
    # which is loaded as a plain script ahead of the widget's module.
    html = client.get("/admin/login/").content.decode()
    assert f'customfetch="{captcha.WAIT_FETCH}"' in html
    assert "delay=" not in html
    tag = r'<script src="[^"]+/captcha_wait\.js" data-wait-ms="(\d+)"></script>'
    script = re.search(tag, html)
    assert script and html.index(script.group(0)) < html.index("<altcha-widget")
    assert int(script.group(1)) == captcha.widget_wait_ms()
    js = Path(finders.find("foundation_security/captcha_wait.js")).read_text()
    assert f"window.{captcha.WAIT_FETCH} = " in js


def test_admin_login_accepts_a_click_on_verified_and_refuses_one_sooner(staff, monkeypatch):
    """Regression: the widget said Verified a solve's time (2-3 s) after fetching its challenge,
    and the server refused anything under 3 s from the challenge's issue. Now it holds the challenge
    for wait_ms after it arrives, which is after its issue, so its earliest Verified is at
    issue + wait_ms. A click then gets in; one at a solve's speed is still refused."""
    from django.test import Client

    html = Client().get("/admin/login/").content.decode()
    wait = int(re.search(r'data-wait-ms="(\d+)"', html).group(1)) / 1000
    assert wait >= captcha.settings.CAPTCHA_MIN_SECONDS

    def post_at(seconds_after_issue: float):
        payload = solve()
        issued = captcha.issued_at(payload)
        monkeypatch.setattr(captcha.time, "time", lambda: issued + seconds_after_issue)
        client = Client()
        body = {"username": "boss", "password": "pw", "altcha": payload}
        return client, client.post("/admin/login/", body)

    # At bot speed, or when the old widget said Verified: refused.
    for sooner in (0.2, 2.0, captcha.settings.CAPTCHA_MIN_SECONDS - 0.01):
        client, res = post_at(sooner)
        assert res.status_code == 200
        assert captcha.TOO_FAST in res.content.decode()
        assert "_auth_user_id" not in client.session

    # The moment the widget says Verified: in.
    client, res = post_at(wait)
    assert res.status_code == 302
    assert client.session["_auth_user_id"] == str(staff.pk)


# --- rate limits ---------------------------------------------------------------------------


def test_the_cache_is_shared_through_postgres(db):
    # Rate limits and used challenges must hold across gunicorn workers.
    assert type(caches["default"]).__name__ == "DatabaseCache"
    cache.set("probe", 1)
    assert cache.get("probe") == 1


def test_login_is_limited_per_ip(user, settings, monkeypatch):
    settings.ALTCHA_VERIFICATION_ENABLED = False
    _rate(monkeypatch, auth="3/min")
    codes = [login(password="wrong").status_code for _ in range(4)]
    assert codes == [401, 401, 401, 429]
    # The limit is per IP: a new client from the same address is still blocked...
    assert login().status_code == 429
    # ...and X-Forwarded-For isn't trusted unless NUM_PROXIES says so.
    spoofed = APIClient(HTTP_X_FORWARDED_FOR="203.0.113.9")
    assert login(client=spoofed).status_code == 429


@pytest.mark.django_db(transaction=True)
def test_requests_sent_together_are_all_counted(monkeypatch):
    _rate(monkeypatch, captcha="3/min")
    together = threading.Barrier(12)

    def ask(_):
        try:
            connection.ensure_connection()
            together.wait(timeout=10)
            return APIClient().get(CHALLENGE).status_code
        finally:
            connection.close()

    with ThreadPoolExecutor(12) as pool:
        codes = sorted(pool.map(ask, range(12)))
    assert codes == [200] * 3 + [429] * 9


def test_signed_in_requests_are_limited_per_account(api, monkeypatch):
    _rate(monkeypatch, user="2/min")
    assert [api.get("/api/units/").status_code for _ in range(3)] == [200, 200, 429]


def test_anonymous_requests_are_limited_per_ip(db, monkeypatch):
    _rate(monkeypatch, anon="2/min")
    # Public routes only: DRF checks permissions first, so a protected one 401s before this.
    csrf = {"HTTP_X_REQUESTED_WITH": "fetch"}
    codes = [APIClient().post("/api/auth/token/refresh/", **csrf).status_code for _ in range(3)]
    assert codes == [401, 401, 429]
    # The healthcheck is never limited, or Docker would restart a healthy app.
    assert all(APIClient().get("/api/health/").status_code == 200 for _ in range(5))


def _rate(monkeypatch, **overrides):
    # DRF copies the rates onto the class at import, so settings overrides don't reach them.
    monkeypatch.setattr(
        SimpleRateThrottle, "THROTTLE_RATES", {**SimpleRateThrottle.THROTTLE_RATES, **overrides}
    )


# --- security headers ----------------------------------------------------------------------


def _assert_hardened(res):
    csp = res["Content-Security-Policy"]
    assert "script-src 'self'" in csp
    assert "object-src 'none'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "worker-src 'self' blob:" in csp
    assert res["X-Frame-Options"] == "DENY"
    assert res["X-Content-Type-Options"] == "nosniff"
    assert res["Referrer-Policy"] == "same-origin"
    assert res["Cross-Origin-Opener-Policy"] == "same-origin"
    assert "camera=()" in res["Permissions-Policy"]


def test_api_responses_carry_the_security_headers(db, client):
    _assert_hardened(client.get("/api/health/"))


def test_security_keys_and_passkeys_are_allowed_on_the_sites_own_pages(db, client):
    # =() would make the browser refuse navigator.credentials.get(), and with it signing in
    # with a security key or passkey (foundation.mfa).
    policy = [p.strip() for p in client.get("/admin/login/")["Permissions-Policy"].split(",")]
    assert "publickey-credentials-get=(self)" in policy
    assert "publickey-credentials-create=(self)" in policy
    assert "publickey-credentials-get=()" not in policy


def test_the_admin_carries_the_security_headers(db, client):
    _assert_hardened(client.get("/admin/login/"))


# --- 0017: secure by default ----------------------------------------------------------------


def _apply(settings, values):
    for name, value in values.items():
        setattr(settings, name, value)


def _ids(**overrides):
    with override_settings(**overrides):
        return {message.id for message in checks.run_checks()}


def test_at_0017_01_deployed_every_header_and_secure_cookies_are_on(db, client, settings):
    _apply(settings, foundation.security(_Env(ALTCHA_HMAC_KEY="k"), debug=False))
    res = client.get("/admin/login/", secure=True)
    _assert_hardened(res)
    assert res["Strict-Transport-Security"] == "max-age=31536000; includeSubDomains"
    assert res.cookies["csrftoken"]["secure"]


def test_at_0017_02_in_debug_cookies_work_over_http_but_the_headers_stay(db, client, settings):
    _apply(settings, foundation.security(_Env(ALTCHA_HMAC_KEY="k"), debug=True))
    res = client.get("/admin/login/")
    _assert_hardened(res)
    assert "Strict-Transport-Security" not in res
    assert not res.cookies["csrftoken"]["secure"]
    # Not even over https: a dev server mustn't pin the browser to https.
    assert "Strict-Transport-Security" not in client.get("/api/health/", secure=True)


def test_at_0017_03_https_overrides_debug_either_way():
    off = foundation.security(_Env(ALTCHA_HMAC_KEY="k", HTTPS="false"), debug=False)
    assert not off["SESSION_COOKIE_SECURE"] and not off["CSRF_COOKIE_SECURE"]
    assert off["SECURE_HSTS_SECONDS"] == 0
    on = foundation.security(_Env(ALTCHA_HMAC_KEY="k", HTTPS="true"), debug=True)
    assert on["SESSION_COOKIE_SECURE"] and on["CSRF_COOKIE_SECURE"]
    assert on["SECURE_HSTS_SECONDS"] == 60 * 60 * 24 * 365
    # Left out, debug is off: secure.
    assert foundation.security(_Env(ALTCHA_HMAC_KEY="k"))["SESSION_COOKIE_SECURE"]


def test_at_0017_04_hsts_covers_subdomains_but_isnt_preloaded():
    values = foundation.security(_Env(ALTCHA_HMAC_KEY="k"))
    assert values["SECURE_HSTS_INCLUDE_SUBDOMAINS"] is True
    assert "SECURE_HSTS_PRELOAD" not in values


def test_at_0017_05_the_proxy_header_is_trusted_only_behind_a_proxy():
    direct = foundation.security(_Env(ALTCHA_HMAC_KEY="k"))
    assert "SECURE_PROXY_SSL_HEADER" not in direct
    proxied = foundation.security(_Env(ALTCHA_HMAC_KEY="k", NUM_PROXIES="1"))
    assert proxied["SECURE_PROXY_SSL_HEADER"] == ("HTTP_X_FORWARDED_PROTO", "https")
    # Not in debug, where nothing claims https.
    debug = foundation.security(_Env(ALTCHA_HMAC_KEY="k", NUM_PROXIES="1"), debug=True)
    assert "SECURE_PROXY_SSL_HEADER" not in debug


def test_at_0017_06_x_frame_options_comes_with_security_middleware(db, client, settings):
    clickjacking = "django.middleware.clickjacking.XFrameOptionsMiddleware"
    assert clickjacking in foundation.SECURITY_MIDDLEWARE
    assert settings.MIDDLEWARE.count(clickjacking) == 1  # the test project doesn't list it
    assert client.get("/api/health/")["X-Frame-Options"] == "DENY"


def test_at_0017_07_a_missing_security_middleware_is_reported(settings):
    assert "foundation.E005" not in _ids()
    without = [m for m in settings.MIDDLEWARE if m not in foundation.SECURITY_MIDDLEWARE]
    with override_settings(MIDDLEWARE=without):
        [error] = check_middleware(None)
    assert error.id == "foundation.E005" and error.level == checks.ERROR
    assert all(name in error.msg for name in foundation.SECURITY_MIDDLEWARE)
    assert "foundation.E005" in _ids(MIDDLEWARE=settings.MIDDLEWARE[1:])  # no SecurityMiddleware


def test_at_0017_08_leaving_out_securitys_settings_is_reported(settings):
    assert "foundation.E004" not in _ids()
    del settings.CAPTCHA_MIN_SECONDS
    assert "foundation.E004" in _ids()


def test_at_0017_09_security_middleware_below_whitenoise_is_reported(settings):
    whitenoise = "whitenoise.middleware.WhiteNoiseMiddleware"
    above = [settings.MIDDLEWARE[0], whitenoise, *settings.MIDDLEWARE[1:]]
    assert "foundation.W006" in _ids(MIDDLEWARE=above)
    below = [settings.MIDDLEWARE[0], *foundation.SECURITY_MIDDLEWARE, whitenoise]
    assert "foundation.W006" not in _ids(MIDDLEWARE=below)


def test_at_0017_10_an_https_site_with_no_trusted_proxy_header_is_reported():
    https = {"DEBUG": False, "SECURE_HSTS_SECONDS": 31536000}
    assert "foundation.W007" in _ids(**https, SECURE_PROXY_SSL_HEADER=None)
    trusted = ("HTTP_X_FORWARDED_PROTO", "https")
    assert "foundation.W007" not in _ids(**https, SECURE_PROXY_SSL_HEADER=trusted)
    assert "foundation.W007" not in _ids(DEBUG=True, SECURE_HSTS_SECONDS=31536000)
    assert "foundation.W007" not in _ids(DEBUG=False, SECURE_HSTS_SECONDS=0)


def test_at_0017_11_debug_with_https_only_cookies_is_reported():
    # security() left without debug=DEBUG in a project whose DEBUG is on.
    forgot = foundation.security(_Env(ALTCHA_HMAC_KEY="k"))
    assert "foundation.W008" in _ids(DEBUG=True, **forgot)
    passed = foundation.security(_Env(ALTCHA_HMAC_KEY="k"), debug=True)
    assert "foundation.W008" not in _ids(DEBUG=True, **passed)
    assert "foundation.W008" not in _ids(DEBUG=False, **forgot)


# --- views and settings helpers ------------------------------------------------------------


def test_the_admin_widget_follows_the_settings(db, client, settings):
    settings.CAPTCHA_CHALLENGE_URL = "/elsewhere/captcha/"
    settings.CAPTCHA_MIN_SECONDS = 5
    html = client.get("/admin/login/").content.decode()
    assert 'challengeurl="/elsewhere/captcha/"' in html
    assert 'data-wait-ms="5500"' in html


def test_captcha_protected_views_only_check_posts(user, later):
    # GET on the token view is refused for its method, not for a missing captcha.
    assert APIClient().get(LOGIN).status_code == 405


class _Env:
    """environ.Env stand-in with fixed values."""

    def __init__(self, **values):
        self.values = values

    def __call__(self, name, default=None):
        return self.values.get(name, default)

    def bool(self, name, default=False):
        value = self.values.get(name)
        return default if value is None else value in ("true", "1", True)

    def int(self, name, default=0):
        return int(self.values.get(name, default))


def test_the_captcha_key_comes_from_the_environment_or_the_secret_key():
    assert foundation.security(_Env(ALTCHA_HMAC_KEY="k"))["ALTCHA_HMAC_KEY"] == "k"
    derived = foundation.security(_Env(), secret_key="s")["ALTCHA_HMAC_KEY"]
    assert len(derived) == 64 and derived != "s"
    # Without either it fails rather than run with a guessable key.
    from django.core.exceptions import ImproperlyConfigured

    with pytest.raises(ImproperlyConfigured):
        foundation.security(_Env())


def test_the_csp_can_be_extended():
    csp = foundation.security(
        _Env(ALTCHA_HMAC_KEY="k"), csp={"img-src": ["https://tiles.example.com", "data:"]}
    )["SECURE_CSP"]
    assert csp["img-src"].count("data:") == 1
    assert "https://tiles.example.com" in csp["img-src"]


def test_the_browsable_api_is_only_on_in_debug():
    assert "DEFAULT_RENDERER_CLASSES" not in foundation.rest_framework(_Env(), debug=True)
    off = foundation.rest_framework(_Env(), debug=False)
    assert off["DEFAULT_RENDERER_CLASSES"] == ["rest_framework.renderers.JSONRenderer"]
    rates = foundation.rest_framework(_Env(), rates={"password": "10/min"})
    assert rates["DEFAULT_THROTTLE_RATES"]["password"] == "10/min"


def test_task_discovery_only_looks_in_the_chosen_apps(settings):
    from foundation.jobs.registry import discover_tasks

    settings.HATCHET_TASK_APPS = ("nothing.",)
    assert discover_tasks() == []
