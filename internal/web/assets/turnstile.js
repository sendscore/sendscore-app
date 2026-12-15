// Cloudflare Turnstile on the sign-in form. The layout loads this file only
// on a page that carries the widget's [data-turnstile] box, which is there
// only when TURNSTILE_SITE_KEY is set. Cloudflare's script loads the first
// time someone focuses or presses inside the form, so nobody who never
// touches the form fetches it. The widget is "interaction-only": most people
// never see it. It puts its token in a hidden cf-turnstile-response field in
// the box, which the form sends. A form sent before the token arrives waits
// for it, then goes again through requestSubmit. When the widget can't run
// (blocked, or no answer within 15 seconds) the form goes without a token and
// the server says what to do; a challenge waiting for a click waits as long
// as it takes.
(function () {
  var turnstileApi = null;
  function loadTurnstile() {
    if (turnstileApi) return turnstileApi;
    turnstileApi = new Promise(function (resolve, reject) {
      if (window.turnstile) { resolve(window.turnstile); return; }
      var s = document.createElement("script");
      s.src = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";
      s.async = true;
      s.onload = function () { if (window.turnstile) resolve(window.turnstile); else reject(new Error("turnstile missing")); };
      s.onerror = function () { turnstileApi = null; reject(new Error("turnstile failed to load")); };
      document.head.appendChild(s);
    });
    return turnstileApi;
  }
  document.querySelectorAll("[data-turnstile]").forEach(function (box) {
    var form = box.closest("form");
    if (!form) return;
    var started = false, token = "", failed = false, interactive = false, queued = false, timer = 0;
    function send() {
      if (!queued) return;
      queued = false;
      clearTimeout(timer);
      if (form.requestSubmit) form.requestSubmit(); else form.submit();
    }
    function fail() { failed = true; send(); }
    function start() {
      if (started) return;
      started = true;
      loadTurnstile().then(function (ts) {
        ts.render(box, {
          sitekey: box.getAttribute("data-turnstile"),
          action: box.getAttribute("data-turnstile-action"),
          appearance: "interaction-only",
          size: "flexible",
          theme: document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light",
          callback: function (t) { token = t; failed = false; interactive = false; send(); },
          // A token lasts five minutes; Turnstile fetches the next one itself.
          "expired-callback": function () { token = ""; },
          "error-callback": fail,
          "before-interactive-callback": function () { interactive = true; clearTimeout(timer); },
          "after-interactive-callback": function () { interactive = false; }
        });
      }, fail);
    }
    form.addEventListener("focusin", start);
    form.addEventListener("pointerdown", start);
    form.addEventListener("submit", function (e) {
      if (token || failed) return;
      e.preventDefault();
      queued = true;
      start();
      clearTimeout(timer);
      if (!interactive) timer = setTimeout(fail, 15000);
    });
  });
})();
