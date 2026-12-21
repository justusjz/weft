import { For, Show, createResource, createSignal } from "solid-js";
import { get, post } from "./api";

interface Suggestion {
  networks: string[];
  // set when the server's options give it: then it isn't asked for
  url: string | null;
}

// Setting the network up: its CA (made on the server, whose key never
// leaves it), the server's URL as devices reach it, and the networks
// devices get their addresses from.
export default function Setup(props: { done: () => void }) {
  const [suggestion] = createResource(() => get<Suggestion>("setup"));
  const [name, setName] = createSignal("");
  const [url, setUrl] = createSignal(location.origin);
  const [skipped, setSkipped] = createSignal<Record<number, boolean>>({});
  const [edited, setEdited] = createSignal<Record<number, string>>({});
  const [error, setError] = createSignal("");
  const [busy, setBusy] = createSignal(false);

  const networks = () =>
    (suggestion()?.networks ?? [])
      .map((n, i) => (skipped()[i] ? null : (edited()[i] ?? n)))
      .filter((n): n is string => n !== null);

  const submit = async (event: SubmitEvent) => {
    event.preventDefault();
    setError("");
    setBusy(true);
    try {
      const fixed = suggestion()?.url;
      await post("setup", { name: name(), url: fixed ?? url(), networks: networks() });
      props.done();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <main class="narrow">
      <h1>Set up your network</h1>
      <p class="muted">
        The server makes the network's certificate authority (CA) now. Its key stays on the
        server, encrypted in its database.
      </p>
      <form class="stack" onSubmit={submit}>
        <label>
          <span>Network name</span>
          <input
            required
            maxLength={64}
            placeholder="e.g. Example Inc."
            value={name()}
            onInput={(e) => setName(e.currentTarget.value)}
          />
          <small>The CA's name, which devices show.</small>
        </label>
        <Show
          when={!suggestion()?.url}
          fallback={
            <p class="muted">
              Devices reach this server at <span class="mono">{suggestion()!.url}</span>{" "}
              (WEFT_SERVER_URL).
            </p>
          }
        >
          <label>
            <span>Server URL</span>
            <input required value={url()} onInput={(e) => setUrl(e.currentTarget.value)} />
            <small>
              Where devices reach this server, exactly as in invites. WEFT_SERVER_URL sets it
              instead.
            </small>
          </label>
        </Show>
        <fieldset>
          <legend>Address ranges</legend>
          <small>Each device gets one address in each of them.</small>
          <Show when={suggestion()} fallback={<p>Loading…</p>}>
            <For each={suggestion()!.networks}>
              {(network, i) => (
                <div class="row">
                  <input
                    type="checkbox"
                    checked={!skipped()[i()]}
                    disabled={i() === 0}
                    onChange={(e) =>
                      setSkipped({ ...skipped(), [i()]: !e.currentTarget.checked })
                    }
                  />
                  <input
                    class="mono"
                    value={edited()[i()] ?? network}
                    disabled={skipped()[i()]}
                    onInput={(e) => setEdited({ ...edited(), [i()]: e.currentTarget.value })}
                  />
                </div>
              )}
            </For>
          </Show>
          <small>
            Random private ranges, so that they're unlikely to clash with other networks. They
            can't be changed later.
          </small>
        </fieldset>
        <Show when={error()}>
          <p class="error">{error()}</p>
        </Show>
        <div>
          <button class="primary" type="submit" disabled={busy() || !suggestion()}>
            {busy() ? "Setting up…" : "Set up"}
          </button>
        </div>
      </form>
    </main>
  );
}
