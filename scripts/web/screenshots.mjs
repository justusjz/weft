#!/usr/bin/env node
// Screenshots of the enrollment server's web interface, for checking it by
// eye: signs in with a link from `weft-server login`, and goes through
// pages with headless Chromium (DevTools protocol; Node 22+ for its
// WebSocket). Fails on console errors, e.g. from the Content-Security-
// Policy.
//
//   node scripts/web/screenshots.mjs <origin> <link> <out dir> [steps...]
//
// Steps: setup (fills the setup form, submits), invite (creates an
// invite), machine (creates a machine's invite), rules (gives the first
// machine a firewall rule), gateway (adds a route through the first machine),
// segment (adds a segment, and puts the first device into it),
// groups (edits the first editable device's groups), hostnames
// (gives the first device without further names some), names-on (turns
// names on, if they're off), passkeys
// (adds a passkey with a virtual authenticator, signs out, and signs in
// with it: the server's URL must be https or http://localhost), or any
// page's path (devices, names, audit, status, sign-in); each writes
// <out dir>/<step>.png.
import { spawn } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const [origin, link, out, ...steps] = process.argv.slice(2);
const port = 9333;
const profile = mkdtempSync(join(tmpdir(), "weft-chromium-"));
const chromium = spawn(
  "chromium",
  [
    "--headless=new",
    `--remote-debugging-port=${port}`,
    `--user-data-dir=${profile}`,
    "--window-size=1200,800",
    "about:blank",
  ],
  { stdio: "ignore" },
);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

let target;
for (let i = 0; i < 50 && !target; i++) {
  await sleep(200);
  try {
    const list = await (await fetch(`http://127.0.0.1:${port}/json`)).json();
    target = list.find((t) => t.type === "page");
  } catch {}
}
const ws = new WebSocket(target.webSocketDebuggerUrl);
await new Promise((r) => ws.addEventListener("open", r));
let id = 0;
const pending = new Map();
const errors = [];
ws.addEventListener("message", (event) => {
  const message = JSON.parse(event.data);
  if (message.id && pending.has(message.id)) {
    pending.get(message.id)(message);
    pending.delete(message.id);
  } else if (message.method === "Runtime.consoleAPICalled" && message.params.type === "error") {
    errors.push(message.params.args.map((a) => a.value ?? a.description).join(" "));
  } else if (
    message.method === "Log.entryAdded" &&
    message.params.entry.level === "error" &&
    // signed out: the app asks for the session, and learns it has none
    !message.params.entry.text.includes("status of 401")
  ) {
    errors.push(message.params.entry.text);
  }
});
const send = (method, params = {}) =>
  new Promise((resolve, reject) => {
    const n = ++id;
    pending.set(n, (m) => (m.error ? reject(new Error(m.error.message)) : resolve(m.result)));
    ws.send(JSON.stringify({ id: n, method, params }));
  });
const evaluate = async (expression) =>
  (await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true }))
    .result.value;
const goto = async (url) => {
  await send("Page.navigate", { url });
  await sleep(1500);
};
const shot = async (name) => {
  const { data } = await send("Page.captureScreenshot", { format: "png" });
  writeFileSync(join(out, `${name}.png`), Buffer.from(data, "base64"));
};
// set an input's value the way Solid sees it
const fill = (selector, value) =>
  evaluate(`(() => {
    const input = document.querySelector(${JSON.stringify(selector)});
    input.value = ${JSON.stringify(value)};
    input.dispatchEvent(new Event("input", { bubbles: true }));
  })()`);

await send("Page.enable");
await send("Runtime.enable");
await send("Log.enable");
await goto(link.startsWith("/") ? origin + link : link);
await evaluate(`document.querySelector("#sign-in").click()`);
await sleep(1500);
for (const step of steps) {
  if (step === "setup") {
    await shot("setup");
    await fill('input[placeholder^="e.g. Example"]', "Example network");
    await evaluate(`document.querySelector("form button.primary").click()`);
    await sleep(1500);
    await shot("after-setup");
  } else if (step === "invite") {
    await goto(`${origin}/admin/invite`);
    await shot("invite-form");
    await fill('input[placeholder^="e.g. alice"]', "alice-laptop");
    await fill('input[placeholder^="e.g. staff"]', "staff, admins");
    await evaluate(`document.querySelector("form button.primary").click()`);
    await sleep(1000);
    await shot("invite");
    console.log(await evaluate(`document.querySelector("textarea")?.value ?? ""`));
  } else if (step === "machine") {
    await goto(`${origin}/admin/invite`);
    await fill('input[placeholder^="e.g. alice"]', "backup");
    await evaluate(`document.querySelector("#machine").click()`);
    await sleep(300);
    await shot("machine-form");
    await evaluate(`document.querySelector("form button.primary").click()`);
    await sleep(1000);
    await shot("machine");
    console.log(await evaluate(`document.querySelector("textarea")?.value ?? ""`));
  } else if (step === "rules") {
    const button = (text) =>
      evaluate(`[...document.querySelectorAll("button")].find((b) => b.textContent.trim() === "${text}").click()`);
    await goto(`${origin}/admin/`);
    await button("Firewall");
    await sleep(500);
    await button("Add a rule");
    await sleep(300);
    await fill(".rule input.ports", "22");
    await fill(".rule input.who", "admins");
    await shot("rules-edit");
    await button("Save");
    await sleep(1000);
    await shot("rules");
    if (!(await evaluate(`document.body.innerText.includes("gets its new rules")`))) {
      errors.push("no new rule: " + (await evaluate("document.body.innerText")));
    }
  } else if (step === "gateway") {
    await goto(`${origin}/admin/routes`);
    await fill('input[placeholder^="e.g. 192"]', "192.168.77.0/24");
    await evaluate(`(() => {
      const select = document.querySelector("#through");
      select.selectedIndex = 1;
      select.dispatchEvent(new Event("change", { bubbles: true }));
    })()`);
    await shot("gateway-form");
    await evaluate(`document.querySelector("form button.primary").click()`);
    await sleep(1000);
    await shot("gateway");
    if (!(await evaluate(`document.querySelector("table").innerText.includes("192.168.77.0/24")`))) {
      errors.push("no new route: " + (await evaluate("document.body.innerText")));
    }
  } else if (step === "segment") {
    const button = (text) =>
      evaluate(`[...document.querySelectorAll("button")].find((b) => b.textContent.trim() === "${text}").click()`);
    await goto(`${origin}/admin/segments`);
    await button("LocalSend");
    await fill("#segment-name", "friends");
    await shot("segment-form");
    await button("Add");
    await sleep(1000);
    await goto(`${origin}/admin/`);
    await evaluate(`document.querySelector(".segments button").click()`);
    await sleep(300);
    await evaluate(`document.querySelector("form.segments-edit input").click()`);
    await shot("segment-device-edit");
    await evaluate(`document.querySelector("form.segments-edit button.primary").click()`);
    await sleep(1000);
    await shot("segment-device");
    if (!(await evaluate(`document.querySelector(".segments").innerText.includes("friends")`))) {
      errors.push("not in the segment: " + (await evaluate("document.body.innerText")));
    }
    await goto(`${origin}/admin/segments`);
    await shot("segment");
  } else if (step === "groups") {
    await goto(`${origin}/admin/`);
    await evaluate(`[...document.querySelectorAll("button")].find((b) => b.textContent === "Edit").click()`);
    await sleep(300);
    await fill("form.inline-edit input", "staff, servers");
    await shot("groups-edit");
    await evaluate(`document.querySelector("form.inline-edit button.primary").click()`);
    await sleep(1000);
    await shot("groups");
  } else if (step === "names-on") {
    await goto(`${origin}/admin/names`);
    await evaluate(`document.querySelector("form button.primary").click()`);
    await sleep(1000);
    await shot("names-on");
    if (!(await evaluate(`document.body.innerText.includes("Turn off")`))) {
      errors.push("names aren't on: " + (await evaluate("document.body.innerText")));
    }
  } else if (step === "hostnames") {
    await goto(`${origin}/admin/`);
    await shot("devices");
    await evaluate(
      `[...document.querySelectorAll("button")].find((b) => b.textContent === "Add a name").click()`,
    );
    await sleep(300);
    await fill("form.names-edit input", "Files, web");
    await shot("hostnames-edit");
    await evaluate(`document.querySelector("form.names-edit button.primary").click()`);
    await sleep(1000);
    await shot("hostnames");
    const named = await evaluate(`document.querySelector(".hostnames").parentElement.parentElement.parentElement.innerText.includes("files.")`);
    if (!named) errors.push("no new hostname: " + (await evaluate("document.body.innerText")));
  } else if (step === "passkeys") {
    await send("WebAuthn.enable", { enableUI: false });
    await send("WebAuthn.addVirtualAuthenticator", {
      options: {
        protocol: "ctap2",
        transport: "internal",
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
        automaticPresenceSimulation: true,
      },
    });
    await goto(`${origin}/admin/passkeys`);
    await fill('input[placeholder^="e.g. YubiKey"]', "test key");
    await evaluate(`document.querySelector("form button.primary").click()`);
    await sleep(1500);
    await shot("passkeys");
    const added = await evaluate(`document.body.innerText.includes("test key")`);
    if (!added) errors.push("the passkey wasn't added: " + (await evaluate("document.body.innerText")));
    await evaluate(`[...document.querySelectorAll("button")].find((b) => b.textContent === "Sign out").click()`);
    await sleep(1000);
    await evaluate(`[...document.querySelectorAll("button")].find((b) => b.textContent.includes("passkey")).click()`);
    await sleep(1500);
    await shot("passkey-signed-in");
    const signedIn = await evaluate(`!!document.querySelector("header")`);
    if (!signedIn) errors.push("not signed in with the passkey: " + (await evaluate("document.body.innerText")));
  } else {
    await goto(`${origin}/admin/${step === "devices" ? "" : step}`);
    await shot(step);
  }
}
ws.close();
chromium.kill();
if (errors.length) {
  console.error("console errors:\n" + errors.join("\n"));
  process.exit(1);
}
