import { For, Show, createResource, onCleanup } from "solid-js";
import { get } from "./api";
import { onLink } from "./router";
import { dateTime, relative } from "./time";

interface SeenNode {
  address: string;
  name: string | null;
  addresses: string[];
  relays: string[];
}

interface Lighthouse {
  name: string;
  address: string;
  endpoint: string;
  listen: string;
  relay: boolean;
  certificate_expires: number;
  running: boolean;
  since: number | null;
  stops: number;
  last_stop: string | null;
  restart_at: number | null;
  checked: { at: number; uptime: number; tunnels: number; nodes: SeenNode[] } | null;
  log: string[];
}

interface Status {
  version: string;
  now: number;
  started: number;
  url: string;
  oidc: string | null;
  lighthouse: Lighthouse | null;
}

// Running, but hasn't answered yet: starting (or failing right away, as
// a crash loop does).
const starting = (l: Lighthouse) => l.running && l.checked === null;
// Worth a warning: stopped, or starting again after it stopped.
const troubled = (l: Lighthouse) => !l.running || (starting(l) && l.stops > 0);

// The server and its own lighthouse: whether it runs, why it stopped,
// where it sees the devices, and its last log lines.
export default function StatusPage() {
  const [data, { refetch }] = createResource(() => get<Status>("status"));
  // the lighthouse's state changes on its own: refreshed while shown
  const timer = setInterval(() => refetch(), 15000);
  onCleanup(() => clearInterval(timer));
  return (
    <>
      <div class="title">
        <h1>Status</h1>
        <button onClick={refetch}>Refresh</button>
      </div>
      <Show when={data.error}>
        <p class="error">{String(data.error)}</p>
      </Show>
      <Show when={data()} fallback={<p>Loading…</p>}>
        {(s) => (
          <>
            <h2>Server</h2>
            <table class="facts">
              <tbody>
                <tr>
                  <th>Version</th>
                  <td>{s().version}</td>
                </tr>
                <tr>
                  <th>Running since</th>
                  <td>
                    {dateTime(s().started)} ({relative(s().started, s().now)})
                  </td>
                </tr>
                <tr>
                  <th>URL</th>
                  <td class="mono">{s().url}</td>
                </tr>
                <tr>
                  <th>Sign-in</th>
                  <td>{s().oidc ? <span class="mono">{s().oidc}</span> : "not set up"}</td>
                </tr>
              </tbody>
            </table>
            <h2>Lighthouse</h2>
            <Show
              when={s().lighthouse}
              fallback={
                <p class="muted">
                  This server runs no lighthouse of its own (<code>--lighthouse</code>).
                </p>
              }
            >
              {(l) => <LighthouseStatus l={l()} now={s().now} />}
            </Show>
          </>
        )}
      </Show>
    </>
  );
}

function LighthouseStatus(props: { l: Lighthouse; now: number }) {
  const l = () => props.l;
  return (
    <>
      <Show when={troubled(l())}>
        <p class="notice error">
          {l().running
            ? `The lighthouse is starting again, after it stopped (${l().last_stop}).`
            : `The lighthouse isn't running${l().last_stop ? `: ${l().last_stop}` : ""}.`}
          {!l().running && l().restart_at
            ? ` It starts again ${relative(l().restart_at!, props.now)}.`
            : ""}{" "}
          Its log below says why.
        </p>
      </Show>
      <table class="facts">
        <tbody>
          <tr>
            <th>State</th>
            <td>
              {starting(l()) ? "starting" : l().running ? "running" : "stopped"}
              {l().since ? ` since ${dateTime(l().since!)}` : ""}
              <Show when={l().stops > 0}>
                {" "}
                <span class="muted">
                  (stopped {l().stops} {l().stops === 1 ? "time" : "times"} since the server
                  started{l().last_stop ? `, last: ${l().last_stop}` : ""})
                </span>
              </Show>
            </td>
          </tr>
          <tr>
            <th>Overlay address</th>
            <td class="mono">{l().address}</td>
          </tr>
          <tr>
            <th>Devices reach it at</th>
            <td class="mono">{l().endpoint}</td>
          </tr>
          <tr>
            <th>Listens on</th>
            <td class="mono">{l().listen}</td>
          </tr>
          <tr>
            <th>Relay</th>
            <td>{l().relay ? "yes" : "no"}</td>
          </tr>
          <tr>
            <th>Certificate</th>
            <td>expires {relative(l().certificate_expires, props.now)} (renewed by the server)</td>
          </tr>
          <Show when={l().checked}>
            {(c) => (
              <tr>
                <th>Tunnels</th>
                <td>{c().tunnels}</td>
              </tr>
            )}
          </Show>
        </tbody>
      </table>
      <Show when={l().checked}>
        {(c) => (
          <>
            <h3>Devices it knows</h3>
            <p class="muted">
              Where the lighthouse sees each device's packets come from (its NAT's address, if
              any), and where it tells others to reach it.
            </p>
            <Show when={c().nodes.length > 0} fallback={<p>None yet.</p>}>
              <table>
                <thead>
                  <tr>
                    <th>Device</th>
                    <th>Overlay address</th>
                    <th>Reachable at</th>
                  </tr>
                </thead>
                <tbody>
                  <For each={c().nodes}>
                    {(node) => (
                      <tr>
                        <td>{node.name ?? <span class="muted">unknown</span>}</td>
                        <td class="mono">{node.address}</td>
                        <td class="mono">
                          <For each={node.addresses}>{(a) => <div>{a}</div>}</For>
                          <For each={node.relays}>{(r) => <div>relay {r}</div>}</For>
                        </td>
                      </tr>
                    )}
                  </For>
                </tbody>
              </table>
            </Show>
          </>
        )}
      </Show>
      <h3>Log</h3>
      <Show when={l().log.length > 0} fallback={<p class="muted">Nothing logged yet.</p>}>
        <pre class="log">{l().log.join("\n")}</pre>
      </Show>
    </>
  );
}

// On every other page: a warning while the lighthouse doesn't run, which
// devices need to find each other.
export function LighthouseWarning() {
  const [data, { refetch }] = createResource(() => get<Status>("status"));
  const timer = setInterval(() => refetch(), 60000);
  onCleanup(() => clearInterval(timer));
  const down = () => {
    const l = data.latest?.lighthouse;
    return l && troubled(l) ? l : null;
  };
  return (
    <Show when={down()}>
      {(l) => (
        <p class="notice error">
          The server's lighthouse {l().running ? "keeps stopping" : "isn't running"}
          {l().last_stop ? ` (${l().last_stop})` : ""}: devices can't find each other through
          it. <a href="/admin/status" onClick={onLink("/status")}>Status</a> shows its log.
        </p>
      )}
    </Show>
  );
}
