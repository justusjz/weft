import { For, Show, createResource, createSignal } from "solid-js";
import { get, post } from "./api";
import { dateTime } from "./time";
import { register, supported } from "./webauthn";

interface Passkey {
  id: string;
  name: string;
  label: string;
  created: number;
  used: number | null;
  mine: boolean;
}

interface Passkeys {
  passkeys: Passkey[];
  available: boolean;
}

// The admins' passkeys: add one for yourself, and sign in with it next
// time instead of a link; remove anyone's (a lost key, say).
export default function PasskeysPage() {
  const [data, { refetch }] = createResource(() => get<Passkeys>("passkeys"));
  const [label, setLabel] = createSignal("");
  const [error, setError] = createSignal("");
  const [busy, setBusy] = createSignal(false);

  const add = async (event: SubmitEvent) => {
    event.preventDefault();
    setError("");
    setBusy(true);
    try {
      await register(label());
      setLabel("");
      refetch();
    } catch (e) {
      // the browser's own errors (e.g. cancelled) are DOMExceptions
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const remove = async (passkey: Passkey) => {
    const whose = passkey.mine ? "your" : `${passkey.name}'s`;
    if (!confirm(`Remove ${whose} passkey "${passkey.label}"? It can't sign in anymore.`)) return;
    setError("");
    try {
      await post("passkeys/remove", { id: passkey.id });
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
    refetch();
  };

  return (
    <div class="narrow-content">
      <h1>Passkeys</h1>
      <p>
        With a passkey (a security key, or the phone's or computer's screen lock), you sign in to
        this page without a link from the server. Links keep working, e.g. after losing a key.
      </p>
      <Show when={data.error}>
        <p class="error">{String(data.error)}</p>
      </Show>
      <Show when={data()} fallback={<p>Loading…</p>}>
        {(d) => (
          <>
            <Show when={d().passkeys.length > 0} fallback={<p class="muted">No passkeys yet.</p>}>
              <table>
                <thead>
                  <tr>
                    <th>Passkey</th>
                    <th>Whose</th>
                    <th>Last used</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  <For each={d().passkeys}>
                    {(p) => (
                      <tr>
                        <td>
                          <div class="strong">{p.label}</div>
                          <small>added {dateTime(p.created)}</small>
                        </td>
                        <td>{p.mine ? "yours" : p.name}</td>
                        <td>{p.used ? dateTime(p.used) : <span class="muted">never</span>}</td>
                        <td class="actions">
                          <button class="danger small" onClick={() => remove(p)}>
                            Remove
                          </button>
                        </td>
                      </tr>
                    )}
                  </For>
                </tbody>
              </table>
            </Show>
            <h2>Add a passkey</h2>
            <Show
              when={d().available && supported()}
              fallback={
                <p class="muted">
                  {d().available
                    ? "This browser can't use passkeys."
                    : "Passkeys need the server's URL with a domain name (not an IP address), over HTTPS."}
                </p>
              }
            >
              <form class="stack" onSubmit={add}>
                <label>
                  <span>Name</span>
                  <input
                    required
                    maxLength={64}
                    placeholder="e.g. YubiKey, or laptop"
                    value={label()}
                    onInput={(e) => setLabel(e.currentTarget.value)}
                  />
                  <small>To tell your passkeys apart.</small>
                </label>
                <div>
                  <button class="primary" type="submit" disabled={busy()}>
                    {busy() ? "Waiting for the passkey…" : "Add a passkey"}
                  </button>
                </div>
              </form>
            </Show>
            <Show when={error()}>
              <p class="error">{error()}</p>
            </Show>
          </>
        )}
      </Show>
    </div>
  );
}
