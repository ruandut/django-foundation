// The admin login's captcha widget fetches its challenge through this (its `customfetch`).
//
// django-altcha bundles altcha v2, whose `delay` runs before the challenge is fetched. The
// server counts CAPTCHA_MIN_SECONDS from when it issued the challenge, so that delay bought
// nothing: the widget said Verified about a solve's time after the fetch, and a quick click
// on Log in was refused as too quick. This holds each challenge back for data-wait-ms after
// it arrives, which is after the server issued it, so the widget can't say Verified sooner
// than the server will take its payload. It covers refetches after expiry too.
//
// Loaded as a plain (not module) script before the widget, so document.currentScript is set
// and the function exists by the time the widget starts.
(() => {
  const wait = Number(document.currentScript.dataset.waitMs) || 0;
  window.foundationCaptchaFetch = async (url, init) => {
    const response = await fetch(url, init);
    await new Promise((resolve) => setTimeout(resolve, wait));
    return response;
  };
})();
