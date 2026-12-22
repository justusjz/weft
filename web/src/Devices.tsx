import { For, Show, createResource, createSignal } from "solid-js";
import { get, post } from "./api";
import Firewall, { type Rule } from "./Firewall";
import { isHostname } from "./hostnames";
import { onLink } from "./router";
import type { SegmentList } from "./Segments";
import { dateTime, relative } from "./time";

interface Device {
  id: string;
  name: string;
  platform: string;
  user: string | null;
  addresses: string[];
  groups: string[];
  // in DNS, without the zone: its own name's first
  hostnames: string[];
  segments: string[];
  not_after: number;
  renewed_at: number | null;
  removed: boolean;
  managed: boolean;
  // this server manages its firewall
  machine: boolean;
  rules: Rule[];
  // a machine has everything configured here
  up_to_date: boolean;
}

interface Devices {
  devices: Device[];
  now: number;
  // of the names in DNS; null: there are none
  zone: string | null;
}

type What = "groups" | "names" | "segments";
// segments a certificate lists at most
const MAX_SEGMENTS = 4;

const list = (text: string) =>
  text
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s !== "");

export default function DevicesPage() {
  const [data, { refetch }] = createResource(() => get<Devices>("devices"));
  const [defined] = createResource(() => get<SegmentList>("segments"));
  const [showRemoved, setShowRemoved] = createSignal(false);
  const [error, setError] = createSignal("");
  const [notice, setNotice] = createSignal("");
  // the device something of which is being edited, and the text, or the
  // segments chosen
  const [editing, setEditing] = createSignal<{ id: string; what: What } | null>(null);
  const [text, setText] = createSignal("");
  const [chosen, setChosen] = createSignal<string[]>([]);
  // the machine whose firewall rules are shown
  const [firewall, setFirewall] = createSignal("");

  const shown = () =>
    (data()?.devices ?? [])
      .filter((d) => showRemoved() || !d.removed)
      .sort((a, b) => Number(b.managed) - Number(a.managed) || a.name.localeCompare(b.name));

  const remove = async (device: Device) => {
    const sure = confirm(
      `Remove ${device.name}? Its keys go on every other device's blocklist, and it stops ` +
        "at its next poll. It can only come back by enrolling again.",
    );
    if (!sure) return;
    setError("");
    try {
      await post("devices/remove", { id: device.id });
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
    refetch();
  };

  const edit = (device: Device, what: What) => {
    setEditing({ id: device.id, what });
    setText((what === "groups" ? device.groups : further(device)).join(", "));
    setChosen(device.segments);
    setError("");
  };
  const isEditing = (device: Device, what: What) =>
    editing()?.id === device.id && editing()?.what === what;

  const save = async (path: string, body: unknown, done: string) => {
    setError("");
    try {
      await post(path, body);
      setEditing(null);
      setNotice(done);
      refetch();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };

  const saveGroups = (device: Device) =>
    save(
      "devices/groups",
      { id: device.id, groups: list(text()) },
      `${device.name} gets its new groups when it next asks the server, within the poll ` +
        "interval (an hour by default). Its current certificate, with the old groups, is " +
        "blocked one poll interval from now.",
    );

  const saveNames = (device: Device) => {
    const hostnames = list(text()).map((n) => n.toLowerCase());
    const lost = further(device).some((n) => !hostnames.includes(n));
    save(
      "devices/hostnames",
      { id: device.id, hostnames },
      `${device.name} gets its new names when it next asks the server, within the poll ` +
        "interval (an hour by default)." +
        (lost
          ? " Its current certificate, with the old names, is blocked one poll interval from now."
          : ""),
    );
  };

  const saveSegments = (device: Device) => {
    const lost = device.segments.some((s) => !chosen().includes(s));
    save(
      "devices/segments",
      { id: device.id, segments: chosen() },
      `${device.name} gets its new segments when it next asks the server, within the poll ` +
        "interval (an hour by default)." +
        (device.machine ? "" : " Its user has to accept what they carry.") +
        (lost
          ? " Its current certificate, with the old ones, is blocked one poll interval from now."
          : ""),
    );
  };
  const choose = (name: string, on: boolean) =>
    setChosen(on ? [...chosen(), name] : chosen().filter((s) => s !== name));

  const own = (device: Device) => device.name.toLowerCase();
  // the names an admin gave it, besides its own
  const further = (device: Device) => device.hostnames.filter((n) => n !== own(device));
  // why its own name isn't in DNS, if so
  const unnamed = (device: Device) => {
    if (device.removed || device.hostnames.length > 0) return "";
    return isHostname(device.name)
      ? "No name in DNS: another device has the same."
      : "No name in DNS: only letters, digits and hyphens work there.";
  };

  // groups come from the identity provider for users' devices
  const editable = (device: Device) => !device.removed && !device.managed && !device.user;

  return (
    <>
      <div class="title">
        <h1>Devices</h1>
        <a class="button primary" href="/admin/invite" onClick={onLink("/invite")}>
          Invite a device
        </a>
      </div>
      <Show when={error()}>
        <p class="error">{error()}</p>
      </Show>
      <Show when={notice()}>
        <p class="notice">{notice()}</p>
      </Show>
      <Show when={data.error}>
        <p class="error">{String(data.error)}</p>
      </Show>
      <Show when={data()} fallback={<p>Loading…</p>}>
        <Show
          when={shown().length > 0}
          fallback={
            <p class="muted">
              No devices yet. <a href="/admin/invite" onClick={onLink("/invite")}>Invite one</a>.
            </p>
          }
        >
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Addresses</th>
                <th>Groups{(defined()?.segments.length ?? 0) > 0 ? ", segments" : ""}</th>
                <th>Certificate</th>
                <th />
              </tr>
            </thead>
            <tbody>
              <For each={shown()}>
                {(device) => (
                  <>
                  <tr classList={{ removed: device.removed }}>
                    <td>
                      <div class="strong">{device.name}</div>
                      <small>
                        {device.managed ? "the server's lighthouse" : device.platform}
                        {device.user ? ` · ${device.user}` : ""}
                      </small>
                      <Show when={device.machine}>
                        <div>
                          <span class="tag" title="This server manages its firewall, routes and DNS zones">
                            machine
                          </span>
                          <Show when={!device.removed && !device.up_to_date}>
                            <small>changes not confirmed yet</small>
                          </Show>
                        </div>
                      </Show>
                      <Show when={data()!.zone !== null && !device.removed}>
                        <Show
                          when={isEditing(device, "names")}
                          fallback={
                            <div class="hostnames">
                              <For each={device.hostnames}>
                                {(name) => (
                                  <div class="mono">
                                    {name}
                                    <span class="muted">.{data()!.zone}</span>
                                  </div>
                                )}
                              </For>
                              <Show when={unnamed(device)}>
                                <small>{unnamed(device)} </small>
                              </Show>
                              <Show when={!device.managed}>
                                <button class="link small" onClick={() => edit(device, "names")}>
                                  {device.hostnames.length === 0
                                    ? "Give it one"
                                    : further(device).length === 0
                                      ? "Add a name"
                                      : "Edit names"}
                                </button>
                              </Show>
                            </div>
                          }
                        >
                          <form
                            class="names-edit"
                            onSubmit={(e) => {
                              e.preventDefault();
                              saveNames(device);
                            }}
                          >
                            <input
                              value={text()}
                              placeholder="e.g. files, photos"
                              aria-label="Names in DNS"
                              onInput={(e) => setText(e.currentTarget.value)}
                              ref={(el) => setTimeout(() => el.focus())}
                            />
                            <small>
                              Comma-separated, without <span class="mono">.{data()!.zone}</span>
                              {device.hostnames.includes(own(device))
                                ? `; besides ${own(device)}, which it keeps`
                                : ""}
                              . Several devices can share one, e.g. for a service on all of them.
                            </small>
                            <div class="row">
                              <button class="primary" type="submit">
                                Save
                              </button>
                              <button type="button" onClick={() => setEditing(null)}>
                                Cancel
                              </button>
                            </div>
                          </form>
                        </Show>
                      </Show>
                    </td>
                    <td class="mono">
                      <For each={device.addresses}>{(a) => <div>{a}</div>}</For>
                    </td>
                    <td>
                      <Show
                        when={isEditing(device, "groups")}
                        fallback={
                          <>
                            <For
                              each={device.groups}
                              fallback={<span class="muted">none</span>}
                            >
                              {(g) => <span class="tag">{g}</span>}
                            </For>
                            <Show when={editable(device)}>
                              <button class="link small" onClick={() => edit(device, "groups")}>
                                Edit
                              </button>
                            </Show>
                          </>
                        }
                      >
                        <form
                          class="inline-edit"
                          onSubmit={(e) => {
                            e.preventDefault();
                            saveGroups(device);
                          }}
                        >
                          <input
                            value={text()}
                            placeholder="comma-separated"
                            onInput={(e) => setText(e.currentTarget.value)}
                            ref={(el) => setTimeout(() => el.focus())}
                          />
                          <button class="primary" type="submit">
                            Save
                          </button>
                          <button type="button" onClick={() => setEditing(null)}>
                            Cancel
                          </button>
                        </form>
                      </Show>
                      <Show
                        when={
                          !device.managed &&
                          !device.removed &&
                          (defined()?.segments.length ?? 0) > 0
                        }
                      >
                        <Show
                          when={isEditing(device, "segments")}
                          fallback={
                            <div class="segments">
                              <small>Segments: </small>
                              <For
                                each={device.segments}
                                fallback={<span class="muted">none</span>}
                              >
                                {(s) => <span class="tag">{s}</span>}
                              </For>
                              <button
                                class="link small"
                                aria-label={`Edit ${device.name}'s segments`}
                                onClick={() => edit(device, "segments")}
                              >
                                Edit
                              </button>
                            </div>
                          }
                        >
                          <form
                            class="segments-edit"
                            onSubmit={(e) => {
                              e.preventDefault();
                              saveSegments(device);
                            }}
                          >
                            <For each={defined()!.segments}>
                              {(s) => (
                                <label class="inline">
                                  <input
                                    type="checkbox"
                                    checked={chosen().includes(s.name)}
                                    disabled={
                                      !chosen().includes(s.name) &&
                                      chosen().length >= MAX_SEGMENTS
                                    }
                                    onChange={(e) => choose(s.name, e.currentTarget.checked)}
                                  />
                                  {s.name}
                                </label>
                              )}
                            </For>
                            <small>At most {MAX_SEGMENTS}.</small>
                            <div class="row">
                              <button class="primary" type="submit">
                                Save
                              </button>
                              <button type="button" onClick={() => setEditing(null)}>
                                Cancel
                              </button>
                            </div>
                          </form>
                        </Show>
                      </Show>
                    </td>
                    <td>
                      <Show when={!device.removed} fallback={<span class="muted">removed</span>}>
                        <span title={dateTime(device.not_after)}>
                          {device.not_after > data()!.now ? "expires " : "expired "}
                          {relative(device.not_after, data()!.now)}
                        </span>
                      </Show>
                    </td>
                    <td class="actions">
                      <Show when={device.machine && !device.removed}>
                        <button
                          aria-expanded={firewall() === device.id}
                          onClick={() => setFirewall(firewall() === device.id ? "" : device.id)}
                        >
                          Firewall
                        </button>{" "}
                      </Show>
                      <Show when={!device.removed && !device.managed}>
                        <button class="danger" onClick={() => remove(device)}>
                          Remove
                        </button>
                      </Show>
                    </td>
                  </tr>
                  <Show when={firewall() === device.id}>
                    <tr>
                      <td colSpan={5}>
                        <Firewall
                          machine={device}
                          onSaved={() => {
                            setNotice(
                              `${device.name} gets its new rules when it next asks the server ` +
                                "(every minute by default).",
                            );
                            refetch();
                          }}
                          onClose={() => setFirewall("")}
                        />
                      </td>
                    </tr>
                  </Show>
                  </>
                )}
              </For>
            </tbody>
          </table>
        </Show>
        <label class="inline">
          <input
            type="checkbox"
            checked={showRemoved()}
            onChange={(e) => setShowRemoved(e.currentTarget.checked)}
          />
          Show removed devices
        </label>
      </Show>
    </>
  );
}
