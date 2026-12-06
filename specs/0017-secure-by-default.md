# 0017 — Secure by default: every security header on unless in debug

- **Status:** Done
- **Depends on:** foundation.security (its settings and middleware)
- **Django apps:** `foundation.security`
- **Touches:** security / settings

## Why
A project wired in with `foundation.security` should get the strictest settings without having
to remember anything, and loosen them only where it must: on a developer's machine, where the
site runs over plain http. Until now secure cookies and HSTS waited for `HTTPS=true`, so a
deploy that forgot it ran with cookies that could leak over http. And every header depended on
middleware the project had to list by hand, with nothing saying when one was missing.

## Scope
- In: secure cookies and HSTS (with `includeSubDomains`) on whenever debug is off; `HTTPS`
  overriding that either way; X-Frame-Options coming from `SECURITY_MIDDLEWARE`; system checks
  for missing settings and middleware, misordered middleware and an https site whose proxy
  isn't trusted.
- Out: redirecting http to https in Django (the proxy's job: healthchecks and internal calls use
  plain http); HSTS preloading (a commitment for the whole domain, the project's to make).

## Design notes
- `foundation.settings.security(env, *, debug=False, ...)`. `HTTPS` defaults to `not debug`;
  set it to override. With it on: `SESSION_COOKIE_SECURE`, `CSRF_COOKIE_SECURE`,
  `SECURE_HSTS_SECONDS` (a year) and `SECURE_HSTS_INCLUDE_SUBDOMAINS`. With it off they are
  set off explicitly. `debug` defaults to `False` so a project that leaves it out is secure.
- The other headers (CSP, Permissions-Policy, X-Frame-Options, X-Content-Type-Options,
  Referrer-Policy, Cross-Origin-Opener-Policy) don't depend on debug: they are on in dev too, so
  a policy violation shows up before production.
- `SECURITY_MIDDLEWARE` gains Django's `XFrameOptionsMiddleware`. A project that also lists it
  gets the header once (the middleware leaves a header already set alone).
- System checks in `foundation.security`:
  - `foundation.E004`: `security()`'s settings are missing.
  - `foundation.E005`: `SecurityMiddleware` or an entry of `SECURITY_MIDDLEWARE` isn't in
    `MIDDLEWARE`.
  - `foundation.W006`: an entry of `SECURITY_MIDDLEWARE` is below WhiteNoise, so the files it
    serves miss the headers.
  - `foundation.W007`: debug is off and HTTPS is on, but `X-Forwarded-Proto` isn't trusted
    (`NUM_PROXIES` is 0). Behind a proxy that ends TLS, Django then never sees an https request
    and sends no HSTS. A project serving TLS itself silences it.
  - `foundation.W008`: debug is on but cookies are https-only: `debug=DEBUG` probably wasn't
    passed.
- Breaking for projects that ran with debug off and `HTTPS` unset: they get secure cookies and
  HSTS. One served over plain http in production sets `HTTPS=false`. A minor version.

## Scenarios

### AT-0017-01 — Deployed, every header and secure cookies are on without asking
- Given a project with debug off and no `HTTPS` set
- When a browser fetches a page over https
- Then it gets HSTS for a year with includeSubDomains, the CSP, Permissions-Policy,
  X-Frame-Options, nosniff, Referrer-Policy and Cross-Origin-Opener-Policy
- And the CSRF cookie is https-only

### AT-0017-02 — In debug, cookies work over http and there is no HSTS, but the headers stay
- Given a project in debug with no `HTTPS` set
- When a browser fetches a page
- Then the cookies aren't https-only and there is no HSTS
- And the CSP and the other headers are still sent

### AT-0017-03 — HTTPS overrides debug either way
- Given `HTTPS=false` with debug off, cookies aren't https-only and there is no HSTS
- Given `HTTPS=true` in debug, cookies are https-only and HSTS is on

### AT-0017-04 — HSTS covers subdomains but isn't preloaded
- Given HTTPS on
- Then HSTS includes subdomains and the settings don't ask for preloading

### AT-0017-05 — The proxy's word on https is trusted only behind a proxy
- Given HTTPS on and no proxies, X-Forwarded-Proto is ignored
- Given one proxy, it is trusted

### AT-0017-06 — X-Frame-Options comes with SECURITY_MIDDLEWARE
- Given a project that lists `SecurityMiddleware` and `SECURITY_MIDDLEWARE`, and not Django's
  clickjacking middleware
- Then pages still carry `X-Frame-Options: DENY`

### AT-0017-07 — A missing security middleware is reported at startup
- Given `MIDDLEWARE` without `SECURITY_MIDDLEWARE` or without `SecurityMiddleware`
- When Django runs its checks
- Then an error names each missing one

### AT-0017-08 — Leaving out security()'s settings is reported at startup
- Given `foundation.security` installed and `security()`'s settings not applied
- Then an error says to add them

### AT-0017-09 — Security middleware below WhiteNoise is reported
- Given `SECURITY_MIDDLEWARE` listed after WhiteNoise
- Then a warning says to move it above

### AT-0017-10 — An https site with no trusted proxy header is reported
- Given debug off, HTTPS on and no trusted X-Forwarded-Proto
- Then a warning says HSTS won't be sent behind a proxy
- And there's no warning once the proxy is trusted, or in debug

### AT-0017-11 — Debug with https-only cookies is reported
- Given a project in debug that didn't pass `debug=DEBUG`, so its cookies are https-only
- Then a warning says to pass it
- And there's no warning once it's passed, or with debug off

## Implementation notes
- `src/foundation/settings.py`: `security()` takes `debug`; `HTTPS` defaults to `not debug` and
  sets the cookie and HSTS settings both ways. `SECURITY_MIDDLEWARE` gains
  `XFrameOptionsMiddleware`.
- `src/foundation/security/apps.py`: registers the checks E004, E005, W006 and W007, and W008
  (AT-0017-11, added after 0.4.0 shipped, in 0.4.1).
- Tests: `tests/test_security.py` (`test_at_0017_*`). The test project now passes
  `debug=DEBUG` and no longer lists `XFrameOptionsMiddleware` itself.
- Not tested: a real proxy or a real browser enforcing HSTS; the tests read the headers Django
  sends.
