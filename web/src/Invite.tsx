import { Show, createResource, createSignal } from "solid-js";
import { get, post } from "./api";
import { isHostname } from "./hostnames";
import Qr, { joinLink } from "./Qr";
import { onLink } from "./router";

const VALIDITY = [
  { label: "1 hour", seconds: 3600 },
  { label: "1 day", seconds: 86400 },
  { label: "7 days", seconds: 7 * 86400 },
  { label: "30 days", seconds: 30 * 86400 },
];

const list = (text: string) =>
  text
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s !== "");

// An invite with a new enrollment code: for one device, which gets the
// name and groups given here.
export default function Invite() {
  // the zone of the names in DNS, if there are any
  const [names] = createResource(() =>
    get<{ zone: string | null }>("names").catch(() => ({ zone: null })),
  );
  const [name, setName] = createSignal("");
  const [groups, setGroups] = createSignal("");
  const [addresses, setAddresses] = createSignal("");
  const [machine, setMachine] = createSignal(false);
  const [validFor, setValidFor] = createSignal(7 * 86400);
  const [invite, setInvite] = createSignal("");
  const [error, setError] = createSignal("");
  const [busy, setBusy] = createSignal(false);
  const [copied, setCopied] = createSignal(false);

  const submit = async (event: SubmitEvent) => {
    event.preventDefault();
    setError("");
    setBusy(true);
    try {
      const answer = await post<{ invite: string }>("codes", {
        name: name(),
        groups: list(groups()),
        addresses: list(addresses()),
        valid_for: validFor(),
        machine: machine(),
      });
      setInvite(answer.invite);
      setCopied(false);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const copy = async () => {
    await navigator.clipboard.writeText(invite());
    setCopied(true);
  };

  const again = () => {
    setInvite("");
    setName("");
    setGroups("");
    setAddresses("");
    setMachine(false);
  };

  return (
    <div class="narrow-content">
      <h1>Invite a device</h1>
      <p class="muted">
        An invite with a code is for one device. With{" "}
        <a href="/admin/sign-in" onClick={onLink("/sign-in")}>
          signing in
        </a>{" "}
        set up, users can enroll their devices themselves, with one invite for everyone.
      </p>
      <Show
        when={invite()}
        fallback={
          <form class="stack" onSubmit={submit}>
            <label>
              <span>Device name</span>
              <input
                required
                maxLength={64}
                placeholder="e.g. alice-laptop"
                value={name()}
                onInput={(e) => setName(e.currentTarget.value)}
              />
              <Show when={names()?.zone}>
                {(zone) => (
                  <Show
                    when={name() === "" || isHostname(name())}
                    fallback={
                      <small class="error">
                        Only letters, digits and hyphens (not at the start or end): it's the
                        device's name in DNS, too.
                      </small>
                    }
                  >
                    <small>
                      Its name in DNS:{" "}
                      <span class="mono">
                        {name().toLowerCase() || "alice-laptop"}.{zone()}
                      </span>
                    </small>
                  </Show>
                )}
              </Show>
            </label>
            <fieldset>
              <legend>What is it?</legend>
              <label class="choice">
                <input
                  type="radio"
                  name="kind"
                  checked={!machine()}
                  onChange={() => setMachine(false)}
                />
                <span>
                  <strong>A device</strong>
                  <br />
                  <small>Its owner decides what others can reach on it.</small>
                </span>
              </label>
              <label class="choice">
                <input
                  type="radio"
                  name="kind"
                  id="machine"
                  checked={machine()}
                  onChange={() => setMachine(true)}
                />
                <span>
                  <strong>A machine, managed here</strong>
                  <br />
                  <small>
                    A server, a gateway, a kiosk: you set its firewall rules and the networks it
                    serves in this web interface. Whoever enrolls it has to agree to that, and it
                    only changes by enrolling again.
                  </small>
                </span>
              </label>
            </fieldset>
            <label>
              <span>Groups</span>
              <input
                placeholder="e.g. staff, servers"
                value={groups()}
                onInput={(e) => setGroups(e.currentTarget.value)}
              />
              <small>Comma-separated; for firewall rules. Optional.</small>
            </label>
            <label>
              <span>Valid for</span>
              <select
                value={validFor()}
                onChange={(e) => setValidFor(Number(e.currentTarget.value))}
              >
                {VALIDITY.map((v) => (
                  <option value={v.seconds}>{v.label}</option>
                ))}
              </select>
              <small>The code works once, until then.</small>
            </label>
            <details>
              <summary>Fixed addresses</summary>
              <label>
                <input
                  class="mono"
                  placeholder="e.g. fd12:3456:789a::10/64, 10.42.0.10/24"
                  value={addresses()}
                  onInput={(e) => setAddresses(e.currentTarget.value)}
                />
                <small>
                  Comma-separated, with prefix lengths. Without them, the server allocates
                  addresses.
                </small>
              </label>
            </details>
            <Show when={error()}>
              <p class="error">{error()}</p>
            </Show>
            <div>
              <button class="primary" type="submit" disabled={busy()}>
                {busy() ? "Creating…" : "Create invite"}
              </button>
            </div>
          </form>
        }
      >
        <p>
          The invite for <strong>{name()}</strong>. Send it to the device's owner over a
          channel you trust: whoever has it can enroll a device in the network.
        </p>
        <Show when={machine()}>
          <p class="notice">
            It's for a machine: enrolling asks for the agreement that this server manages its
            firewall and routes. It allows nothing yet: set its rules under Devices once it's
            enrolled.
          </p>
        </Show>
        <Show when={joinLink(invite())}>
          {(link) => (
            <div class="qr-box">
              <Qr text={link()} label={`QR code of the invite for ${name()}`} />
              <small>Scan it with the phone's camera: it opens the invite in the Weft app.</small>
            </div>
          )}
        </Show>
        <textarea class="mono invite" readOnly rows={4} value={invite()} />
        <div class="row">
          <button class="primary" onClick={copy}>
            {copied() ? "Copied" : "Copy"}
          </button>
          <button onClick={again}>Invite another device</button>
        </div>
        <h2>Enrolling</h2>
        <p>
          On Android: scan the QR code, or paste the invite in the app, or open it as a link. On
          Linux, macOS, Windows or FreeBSD: <code>weft enroll</code>, which asks for the invite.
        </p>
        <Show when={machine()}>
          <p>
            In a script: <code>weft enroll --machine --yes</code>, with the invite on standard
            input.
          </p>
        </Show>
      </Show>
    </div>
  );
}
