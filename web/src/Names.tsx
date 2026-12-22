import { Match, Show, Switch, createResource, createSignal } from "solid-js";
import { get, post } from "./api";
import { onLink } from "./router";

// The devices' names in DNS: the zone they're in, or none. The names
// themselves are on the devices' page.
export default function NamesPage() {
  const [data, { refetch }] = createResource(() => get<{ zone: string | null }>("names"));
  // whether the server runs a lighthouse, which answers for the names
  const [status] = createResource(() =>
    get<{ lighthouse: unknown | null }>("status").catch(() => null),
  );
  // the text of the field, once edited
  const [text, setText] = createSignal<string | null>(null);
  const [error, setError] = createSignal("");
  const [notice, setNotice] = createSignal("");
  const [busy, setBusy] = createSignal(false);
  const zone = () => text() ?? data()?.zone ?? "internal";

  const save = async (zone: string | null, done: string) => {
    setError("");
    setNotice("");
    setBusy(true);
    try {
      await post("names", { zone });
      setText(null);
      await refetch();
      setNotice(done);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };
  const submit = (event: SubmitEvent) => {
    event.preventDefault();
    save(zone(), "Saved. Devices get the zone when they next ask the server, and use it once their users accept it.");
  };
  const turnOff = () => {
    const sure = confirm("Turn names off? Devices then only reach each other by address.");
    if (sure) save(null, "Names are off. Devices stop using them when they next ask the server.");
  };

  return (
    <div class="narrow-content">
      <h1>Names</h1>
      <p>
        Devices can reach each other by name instead of by address. A device's name comes from the
        name it was invited with, and it can have more, e.g. for a service:{" "}
        <a href="/admin/" onClick={onLink("/")}>
          Devices
        </a>{" "}
        shows and changes them. The server's lighthouse answers for the devices connected to it.
      </p>
      <p class="muted">
        So far only the Android and iOS apps look names up, once their users accept the zone. They can
        reach any device by its name.
      </p>
      <Show when={status() && status()!.lighthouse === null}>
        <p class="notice error">
          This server runs no lighthouse of its own (<code>--lighthouse</code>): nothing answers
          for the names.
        </p>
      </Show>
      <Show when={data.error}>
        <p class="error">{String(data.error)}</p>
      </Show>
      <Show when={notice()}>
        <p class="notice">{notice()}</p>
      </Show>
      <Switch>
        <Match when={data.error}>{null}</Match>
        <Match when={!data.latest}>
          <p>Loading…</p>
        </Match>
        <Match when={data.latest}>
          {(d) => (
            <form class="stack" onSubmit={submit}>
              <Show when={d().zone === null}>
                <p class="strong">Names are off.</p>
              </Show>
              <label>
                <span>Zone</span>
                <input
                  required
                  class="mono"
                  value={zone()}
                  onInput={(e) => setText(e.currentTarget.value)}
                />
                <small>
                  What the names end in: the device laptop is{" "}
                  <span class="mono">laptop.{zone() || "…"}</span>. The default,{" "}
                  <code>internal</code>, is reserved for private networks. Avoid{" "}
                  <code>local</code>, which phones look up in their local network instead.
                </small>
              </label>
              <Show when={error()}>
                <p class="error">{error()}</p>
              </Show>
              <div class="row">
                <button
                  class="primary"
                  type="submit"
                  disabled={busy() || (d().zone !== null && zone() === d().zone)}
                >
                  {d().zone === null ? "Turn on" : "Save"}
                </button>
                <Show when={d().zone !== null}>
                  <button type="button" class="danger" disabled={busy()} onClick={turnOff}>
                    Turn off
                  </button>
                </Show>
              </div>
            </form>
          )}
        </Match>
      </Switch>
      <p class="muted">
        With several servers, the others take changes when they start again.
      </p>
    </div>
  );
}
