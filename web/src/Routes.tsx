import { For, Show, createResource, createSignal } from "solid-js";
import { get, post } from "./api";

interface Route {
  prefix: string;
  groups: string[];
  default: boolean;
  public: boolean;
}

const list = (text: string) =>
  text
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s !== "");

// Networks behind the server's own lighthouse, e.g. the home network: the
// lighthouse is their gateway, through a proxy of its own, and devices
// whose groups allow a route get it in their bundles (and use it once
// their users accept it).
export default function RoutesPage() {
  const [data, { refetch }] = createResource(() => get<{ routes: Route[] }>("routes"));
  // whether the server runs a lighthouse, without which nothing is served
  const [status] = createResource(() =>
    get<{ lighthouse: unknown | null }>("status").catch(() => null),
  );
  const [prefix, setPrefix] = createSignal("");
  const [groups, setGroups] = createSignal("");
  const [error, setError] = createSignal("");
  const [busy, setBusy] = createSignal(false);

  const save = async (routes: { prefix: string; groups: string[] }[]) => {
    setError("");
    setBusy(true);
    try {
      await post("routes", { routes });
      refetch();
      return true;
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      return false;
    } finally {
      setBusy(false);
    }
  };
  const current = () => (data()?.routes ?? []).map((r) => ({ prefix: r.prefix, groups: r.groups }));

  const add = async (event: SubmitEvent) => {
    event.preventDefault();
    if (await save([...current(), { prefix: prefix(), groups: list(groups()) }])) {
      setPrefix("");
      setGroups("");
    }
  };
  const remove = async (route: Route) => {
    const sure = confirm(
      `Remove the route to ${route.prefix}? Devices stop using it with their next bundle.`,
    );
    if (sure) await save(current().filter((r) => r.prefix !== route.prefix));
  };

  return (
    <div class="narrow-content">
      <h1>Routes</h1>
      <p>
        Networks the server's machine reaches, e.g. the home network behind it, for the devices:
        the server's lighthouse is their gateway. It connects to them itself, through a proxy of
        its own, so the machine needs no IP forwarding, and they see the machine's address.
        Devices get the routes their groups allow with their next bundle (at once with{" "}
        <code>weft refresh</code>, or "Check for updates" in the app), and use one once its
        user accepted it (on desktop with <code>weft accept</code>).
      </p>
      <Show when={status() && status()!.lighthouse === null}>
        <p class="notice error">
          This server runs no lighthouse of its own (<code>--lighthouse</code>): devices get no
          routes.
        </p>
      </Show>
      <Show when={data.error}>
        <p class="error">{String(data.error)}</p>
      </Show>
      <Show when={data()} fallback={<p>Loading…</p>}>
        {(d) => (
          <Show
            when={d().routes.length > 0}
            fallback={<p class="muted">No routes: devices only reach each other.</p>}
          >
            <table>
              <thead>
                <tr>
                  <th>Network</th>
                  <th>For</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                <For each={d().routes}>
                  {(route) => (
                    <tr>
                      <td>
                        <div class="mono">{route.prefix}</div>
                        <Show when={route.default}>
                          <small>
                            A default route: all of a device's traffic. Desktop devices don't
                            take it yet.
                          </small>
                        </Show>
                        <Show when={!route.default && route.public}>
                          <small>Public addresses: devices point that out.</small>
                        </Show>
                      </td>
                      <td>
                        <For each={route.groups} fallback={<span class="muted">every device</span>}>
                          {(g) => <span class="tag">{g}</span>}
                        </For>
                      </td>
                      <td class="actions">
                        <button class="danger" disabled={busy()} onClick={() => remove(route)}>
                          Remove
                        </button>
                      </td>
                    </tr>
                  )}
                </For>
              </tbody>
            </table>
          </Show>
        )}
      </Show>
      <h2>Add a route</h2>
      <form class="stack" onSubmit={add}>
        <label>
          <span>Network</span>
          <input
            required
            class="mono"
            placeholder="e.g. 192.168.1.0/24"
            value={prefix()}
            onInput={(e) => setPrefix(e.currentTarget.value)}
          />
          <small>
            An IPv4 or IPv6 network the server reaches. Not one within the network's own
            addresses. Where routes overlap, the most specific one decides who gets in.
          </small>
        </label>
        <label>
          <span>Groups</span>
          <input
            placeholder="e.g. family (empty: every device)"
            value={groups()}
            onInput={(e) => setGroups(e.currentTarget.value)}
          />
          <small>Comma-separated: only devices in one of them get the route.</small>
        </label>
        <Show when={error()}>
          <p class="error">{error()}</p>
        </Show>
        <div class="row">
          <button class="primary" type="submit" disabled={busy()}>
            {busy() ? "Saving…" : "Add"}
          </button>
        </div>
      </form>
      <p class="muted">
        Outside Docker, pings need the server's group in <code>net.ipv4.ping_group_range</code>{" "}
        (see "Routes" in the server's documentation). With several servers, the others take
        changes when they start again.
      </p>
    </div>
  );
}
