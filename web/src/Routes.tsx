import { For, Index, Show, createResource, createSignal } from "solid-js";
import { get, post } from "./api";

interface Route {
  prefix: string;
  groups: string[];
  // the machines that serve it, the preferred ones first; none: the
  // server's lighthouse
  gateways: string[];
  default: boolean;
  public: boolean;
}

// a route, as the API takes it
type Setting = Pick<Route, "prefix" | "groups" | "gateways">;

interface Machine {
  id: string;
  name: string;
  platform: string;
  machine: boolean;
  removed: boolean;
}

const list = (text: string) =>
  text
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s !== "");

// Networks behind the server's own lighthouse or a machine, e.g. the home
// network: that's their gateway, through a proxy of its own, and devices
// whose groups allow a route get it in their bundles (and use it once
// their users accept it).
export default function RoutesPage() {
  const [data, { refetch }] = createResource(() => get<{ routes: Route[] }>("routes"));
  // whether the server runs a lighthouse, without which nothing is served
  const [status] = createResource(() =>
    get<{ lighthouse: unknown | null }>("status").catch(() => null),
  );
  // the machines, which can be gateways as well
  const [devices] = createResource(() =>
    get<{ devices: Machine[] }>("devices").catch(() => ({ devices: [] })),
  );
  const gateways = () =>
    (devices()?.devices ?? [])
      .filter((d) => d.machine && !d.removed && d.platform === "linux")
      .sort((a, b) => a.name.localeCompare(b.name));
  const gateway = (id: string) => devices()?.devices.find((d) => d.id === id);
  const removed = (id: string) => gateway(id)?.removed ?? true;
  // the new route's gateways; none: the server's lighthouse
  const [through, setThrough] = createSignal<string[]>([]);
  // choose the one at `i`: another one no longer chosen as well, and with
  // none, those after it move up
  const choose = (i: number, id: string) => {
    if (i === 0 && id === "") return setThrough([]);
    const others = through().map((t, j) => (j === i ? id : t === id ? "" : t));
    if (i === others.length) others.push(id);
    setThrough(others.filter((t) => t !== ""));
  };
  // the fields for further ones: one more than there are, as long as there
  // are machines left (a route has at most 8)
  const backups = () => {
    const chosen = through();
    if (chosen.length === 0) return [];
    const more = chosen.length < Math.min(gateways().length, 8);
    return more ? [...chosen.slice(1), ""] : chosen.slice(1);
  };
  const [prefix, setPrefix] = createSignal("");
  const [groups, setGroups] = createSignal("");
  const [error, setError] = createSignal("");
  const [busy, setBusy] = createSignal(false);

  const save = async (routes: Setting[]) => {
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
  const setting = (r: Route): Setting => ({
    prefix: r.prefix,
    groups: r.groups,
    gateways: r.gateways,
  });
  const routes = () => data()?.routes ?? [];

  const add = async (event: SubmitEvent) => {
    event.preventDefault();
    const route = { prefix: prefix(), groups: list(groups()), gateways: through() };
    if (await save([...routes().map(setting), route])) {
      setPrefix("");
      setGroups("");
    }
  };
  const remove = async (route: Route) => {
    const sure = confirm(
      `Remove the route to ${route.prefix}? Devices stop using it with their next bundle.`,
    );
    if (sure) await save(routes().filter((r) => r !== route).map(setting));
  };

  return (
    <div class="narrow-content">
      <h1>Routes</h1>
      <p>
        Networks behind this server or a machine, e.g. a home network, for the devices: the
        server's lighthouse or the machine is their gateway. It connects to them itself, through
        a proxy of its own, so it needs no IP forwarding, and they see its address.
        Devices get the routes their groups allow with their next bundle (at once with{" "}
        <code>weft refresh</code>, or "Check for updates" in the app), and use one once its
        user accepted it (on desktop with <code>weft accept</code>); machines use them right away.
      </p>
      <Show when={status() && status()!.lighthouse === null}>
        <p class="notice error">
          This server runs no lighthouse of its own (<code>--lighthouse</code>): devices only get
          routes through machines.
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
                  <th>Through</th>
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
                            A default route: all of a device's traffic. Devices point that out;
                            FreeBSD doesn't take it yet.
                          </small>
                        </Show>
                        <Show when={!route.default && route.public}>
                          <small>Public addresses: devices point that out.</small>
                        </Show>
                      </td>
                      <td>
                        <For
                          each={route.gateways}
                          fallback={<span class="muted">the server's lighthouse</span>}
                        >
                          {(id, i) => (
                            <div>
                              <Show when={i() > 0}>
                                <span class="muted">or else </span>
                              </Show>
                              {gateway(id)?.name ?? <span class="mono">{id}</span>}
                              <Show when={devices() && removed(id)}>
                                <small class="error"> (removed)</small>
                              </Show>
                            </div>
                          )}
                        </For>
                        <Show
                          when={devices() && route.gateways.length > 0 && route.gateways.every(removed)}
                        >
                          <small class="error">Nobody gets this route.</small>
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
            An IPv4 or IPv6 network the gateway reaches. Not one within the network's own
            addresses. Where routes overlap, the most specific one decides who gets in.
          </small>
        </label>
        <label>
          <span>Through</span>
          <select
            id="through"
            value={through()[0] ?? ""}
            onChange={(e) => choose(0, e.currentTarget.value)}
          >
            <option value="">the server's lighthouse</option>
            <For each={gateways()}>{(d) => <option value={d.id}>{d.name}</option>}</For>
          </select>
          <small>
            Who is connected to that network: this server, or one of the machines on Linux.
          </small>
        </label>
        <Index each={backups()}>
          {(id, i) => (
            <label>
              <span>Or else through</span>
              <select value={id()} onChange={(e) => choose(i + 1, e.currentTarget.value)}>
                <option value="">nobody</option>
                <For each={gateways().filter((d) => d.id === id() || !through().includes(d.id))}>
                  {(d) => (
                    <option value={d.id} selected={d.id === id()}>
                      {d.name}
                    </option>
                  )}
                </For>
              </select>
              <Show when={i === 0}>
                <small>
                  Devices use it while the one before doesn't respond. Connections through a
                  gateway break when that changes.
                </small>
              </Show>
            </label>
          )}
        </Index>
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
        Outside Docker, pings need the gateway's group in <code>net.ipv4.ping_group_range</code>{" "}
        (see "Routes" in the server's documentation). With several servers, the others take
        changes when they start again.
      </p>
    </div>
  );
}
