// The join page (/join): hands the invite in the link's fragment to the
// Weft app, as weft://enroll?..., and shows it for `weft enroll`. The
// fragment never reaches the server; it's dropped from the address bar
// (and so the history) once read.
(function () {
  "use strict";
  var query = location.hash.slice(1);
  var fields = new URLSearchParams(query);
  var server = fields.get("server");
  var origin = null;
  try {
    origin = new URL(server).origin;
  } catch (e) {}
  // only invites to this server: a link here mustn't lead elsewhere
  if (!server || origin !== location.origin || !fields.get("ca") || !fields.get("code")) {
    document.getElementById("invite-box").hidden = true;
    document.getElementById("bad").hidden = false;
    return;
  }
  var invite = "weft://enroll?" + query;
  history.replaceState(null, "", location.pathname);
  document.getElementById("server").textContent = server;
  document.getElementById("open").href = invite;
  document.getElementById("invite").value = invite;
  // phones only: a desktop browser would only say it has no app for it
  if (/Android/i.test(navigator.userAgent)) {
    location.href = invite;
  }
})();
