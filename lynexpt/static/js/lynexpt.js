/* LynexPT UI helpers. Loaded on every page from /static (same origin). */
(function () {
  "use strict";

  /**
   * Turn an API error response into a readable, plain-text message.
   * FastAPI returns either {"detail": "text"} or, for validation errors,
   * {"detail": [{"loc": [...], "msg": "..."}]}. The result must only ever be
   * assigned to textContent: API output can echo user input.
   */
  function apiErrorText(xhr, fallback) {
    try {
      var body = JSON.parse(xhr.responseText);
      if (typeof body.detail === "string") return body.detail;
      if (Array.isArray(body.detail)) {
        return body.detail
          .map(function (d) {
            var msg = String(d && d.msg ? d.msg : d);
            return msg.replace(/^Value error, /, "");
          })
          .join("; ");
      }
    } catch (e) {
      /* not JSON */
    }
    return fallback + " (HTTP " + xhr.status + ")";
  }

  window.LynexPT = { apiErrorText: apiErrorText };
})();
