import { Show, createEffect, createResource, createSignal } from "solid-js";
import { get, post } from "./api";
import Qr, { joinLink } from "./Qr";

interface Oidc {
  issuer: string;
  client_id: string;
  allowed_domains: string[];
  allowed_groups: string[];
  groups: string[];
  groups_claim: string;
  check_interval: string;
}

interface SignInSettings {
  oidc: Oidc | null;
  redirect_uri: string;
  invite: string | null;
  state: { state: "off" | "checking" | "ready" | "failed"; error: string | null } | null;
}

const list = (text: string) =>
  text
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s !== "");

// Signing users in at an OpenID Connect provider: then one invite, without
// a code, is for everyone the provider lets in, and their devices get the
// provider's groups.
export default function SignInPage() {
  const [data, { refetch }] = createResource(() => get<SignInSettings>("sign-in"));
  const [issuer, setIssuer] = createSignal("");
  const [clientId, setClientId] = createSignal("");
  const [secret, setSecret] = createSignal("");
  const [domains, setDomains] = createSignal("");
  const [allowedGroups, setAllowedGroups] = createSignal("");
  const [groups, setGroups] = createSignal("");
  const [claim, setClaim] = createSignal("");
  const [interval, setInterval_] = createSignal("");
  const [error, setError] = createSignal("");
  const [busy, setBusy] = createSignal(false);
  const [copied, setCopied] = createSignal(false);

  // the form starts with what's stored
  createEffect(() => {
    const o = data()?.oidc;
    setIssuer(o?.issuer ?? "");
    setClientId(o?.client_id ?? "");
    setSecret("");
    setDomains(o?.allowed_domains.join(", ") ?? "");
    setAllowedGroups(o?.allowed_groups.join(", ") ?? "");
    setGroups(o?.groups.join(", ") ?? "");
    setClaim(o?.groups_claim ?? "groups");
    setInterval_(o?.check_interval ?? "1h");
  });

  // the provider is asked in the background: look again shortly
  createEffect(() => {
    if (data()?.state?.state === "checking") setTimeout(() => refetch(), 2000);
  });

  const save = async (event: SubmitEvent) => {
    event.preventDefault();
    if (list(domains()).length === 0 && list(allowedGroups()).length === 0) {
      const sure = confirm(
        "Without allowed domains or groups, anyone the provider signs in can enroll devices. " +
          "Save anyway?",
      );
      if (!sure) return;
    }
    setError("");
    setBusy(true);
    try {
      await post("sign-in", {
        issuer: issuer(),
        client_id: clientId(),
        client_secret: secret(),
        allowed_domains: list(domains()),
        allowed_groups: list(allowedGroups()),
        groups: list(groups()),
        groups_claim: claim(),
        check_interval: interval(),
      });
      refetch();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const turnOff = async () => {
    const sure = confirm(
      "Turn signing in off? The invite for everyone stops working, and users' devices can't " +
        "sign in again when the server asks them to. Devices enrolled already keep working " +
        "until then.",
    );
    if (!sure) return;
    setError("");
    try {
      await post("sign-in", { off: true });
      refetch();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  const copy = async (text: string) => {
    await navigator.clipboard.writeText(text);
    setCopied(true);
  };

  return (
    <div class="narrow-content">
      <h1>Signing in</h1>
      <p>
        With an OpenID Connect provider (e.g. Keycloak, Authentik, Google, Microsoft Entra), users
        enroll their devices by signing in there: one invite, without a code, is for everyone the
        provider lets in, and their devices get the groups the provider gives them. The server
        checks each user with the provider regularly, and a user it refuses has to sign in again.
      </p>
      <Show when={data.error}>
        <p class="error">{String(data.error)}</p>
      </Show>
      <Show when={data()} fallback={<p>Loading…</p>}>
        {(d) => (
          <>
            <Show when={d().state}>
              {(s) => (
                <p classList={{ notice: true, error: s().state === "failed" }}>
                  {s().state === "off" && "Signing in is off: devices enroll with codes only."}
                  {s().state === "checking" && "Asking the provider…"}
                  {s().state === "ready" && "Signing in works: the provider is ready."}
                  {s().state === "failed" &&
                    `The server can't use the provider: ${s().error}. It tries again every minute.`}
                </p>
              )}
            </Show>
            <Show when={d().invite}>
              {(invite) => (
                <>
                  <h2>The invite for everyone</h2>
                  <p>
                    Anyone the provider lets in can enroll devices with it, so it can be shared
                    widely, e.g. on an intranet page.
                  </p>
                  <Show when={joinLink(invite())}>
                    {(link) => (
                      <div class="qr-box">
                        <Qr text={link()} label="QR code of the invite for everyone" />
                        <small>Scan it with the phone's camera: it opens the Weft app.</small>
                      </div>
                    )}
                  </Show>
                  <textarea class="mono invite" readOnly rows={3} value={invite()} />
                  <button onClick={() => copy(invite())}>{copied() ? "Copied" : "Copy"}</button>
                </>
              )}
            </Show>
            <h2>Provider</h2>
            <p>
              Register the server at the provider as a confidential client (with a secret), with
              this redirect URI:
            </p>
            <p>
              <code>{d().redirect_uri}</code>
            </p>
            <form class="stack" onSubmit={save}>
              <label>
                <span>Issuer URL</span>
                <input
                  required
                  class="mono"
                  placeholder="e.g. https://auth.example.com/realms/staff"
                  value={issuer()}
                  onInput={(e) => setIssuer(e.currentTarget.value)}
                />
                <small>
                  Its discovery document is at <code>&lt;issuer&gt;/.well-known/openid-configuration</code>.
                </small>
              </label>
              <label>
                <span>Client ID</span>
                <input
                  required
                  value={clientId()}
                  onInput={(e) => setClientId(e.currentTarget.value)}
                />
              </label>
              <label>
                <span>Client secret</span>
                <input
                  type="password"
                  autocomplete="off"
                  required={!d().oidc}
                  placeholder={d().oidc ? "unchanged" : ""}
                  value={secret()}
                  onInput={(e) => setSecret(e.currentTarget.value)}
                />
                <small>Stored encrypted; never shown again.</small>
              </label>
              <label>
                <span>Allowed email domains</span>
                <input
                  placeholder="e.g. example.com"
                  value={domains()}
                  onInput={(e) => setDomains(e.currentTarget.value)}
                />
                <small>Comma-separated: users with a verified address there may enroll.</small>
              </label>
              <label>
                <span>Allowed groups</span>
                <input
                  placeholder="e.g. staff"
                  value={allowedGroups()}
                  onInput={(e) => setAllowedGroups(e.currentTarget.value)}
                />
                <small>
                  Comma-separated: members of one of them may enroll (with domains too: both
                  must fit). Leave both empty only if the provider admits only your users.
                </small>
              </label>
              <label>
                <span>Groups in certificates</span>
                <input
                  placeholder="e.g. staff, admins"
                  value={groups()}
                  onInput={(e) => setGroups(e.currentTarget.value)}
                />
                <small>
                  Comma-separated: the provider's groups that go into devices' certificates, for
                  firewall rules. Others are left out.
                </small>
              </label>
              <details>
                <summary>More</summary>
                <div class="stack">
                  <label>
                    <span>Groups claim</span>
                    <input value={claim()} onInput={(e) => setClaim(e.currentTarget.value)} />
                    <small>The userinfo claim with the user's groups.</small>
                  </label>
                  <label>
                    <span>Check interval</span>
                    <input
                      value={interval()}
                      onInput={(e) => setInterval_(e.currentTarget.value)}
                    />
                    <small>How often each user is checked with the provider, e.g. 1h or 30m.</small>
                  </label>
                </div>
              </details>
              <Show when={error()}>
                <p class="error">{error()}</p>
              </Show>
              <div class="row">
                <button class="primary" type="submit" disabled={busy()}>
                  {busy() ? "Saving…" : "Save"}
                </button>
                <Show when={d().oidc}>
                  <button type="button" class="danger" onClick={turnOff}>
                    Turn signing in off
                  </button>
                </Show>
              </div>
            </form>
          </>
        )}
      </Show>
    </div>
  );
}
