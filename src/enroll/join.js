// The join page (/join): hands the invite in the link's fragment to the
// Weft app, as weft://enroll?..., and shows it for `weft enroll`. The
// fragment never reaches the server; it's dropped from the address bar
// (and so the history) once read.
(function () {
  "use strict";
  var fields = new URLSearchParams(location.hash.slice(1));
  // each field once: another reader could take another one
  function field(name) {
    var values = fields.getAll(name);
    return values.length === 1 ? values[0] : null;
  }
  var server = field("server");
  var ca = field("ca");
  var code = field("code");
  var origin = null;
  try {
    origin = new URL(server).origin;
  } catch (e) {}
  // only invites to this server: a link here mustn't lead elsewhere
  if (!server || origin !== location.origin || !ca || !code) {
    document.getElementById("invite-box").hidden = true;
    document.getElementById("bad").hidden = false;
    return;
  }
  // from what was checked, not the link's own text: the app may read that
  // differently
  var invite =
    "weft://enroll?server=" +
    encodeURIComponent(server) +
    "&ca=" +
    encodeURIComponent(ca) +
    "&code=" +
    encodeURIComponent(code);
  if (field("machine") === "1") {
    invite += "&machine=1";
  }
  history.replaceState(null, "", location.pathname);
  document.getElementById("server").textContent = server;
  document.getElementById("open").href = invite;
  document.getElementById("invite").value = invite;
  // phones only: a desktop browser would only say it has no app for it
  if (/Android/i.test(navigator.userAgent)) {
    location.href = invite;
  }
})();
