import { For, Show, createResource, createSignal } from "solid-js";
import { get, post } from "./api";
import { onLink } from "./router";
import { dateTime, relative } from "./time";

interface Device {
  id: string;
  name: string;
  platform: string;
  user: string | null;
  addresses: string[];
  groups: string[];
  not_after: number;
  renewed_at: number | null;
  removed: boolean;
  managed: boolean;
}

interface Devices {
  devices: Device[];
  now: number;
}

export default function DevicesPage() {
  const [data, { refetch }] = createResource(() => get<Devices>("devices"));
  const [showRemoved, setShowRemoved] = createSignal(false);
  const [error, setError] = createSignal("");
  const [notice, setNotice] = createSignal("");
  // the device whose groups are being edited, and the text
  const [editing, setEditing] = createSignal<string | null>(null);
  const [groupsText, setGroupsText] = createSignal("");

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

  const edit = (device: Device) => {
    setEditing(device.id);
    setGroupsText(device.groups.join(", "));
    setError("");
  };

  const saveGroups = async (device: Device) => {
    setError("");
    const groups = groupsText()
      .split(",")
      .map((g) => g.trim())
      .filter((g) => g !== "");
    try {
      await post("devices/groups", { id: device.id, groups });
      setEditing(null);
      setNotice(
        `${device.name} gets its new groups when it next asks the server, within the poll ` +
          "interval (an hour by default). Its current certificate, with the old groups, is " +
          "blocked one poll interval from now.",
      );
      refetch();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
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
                <th>Groups</th>
                <th>Certificate</th>
                <th />
              </tr>
            </thead>
            <tbody>
              <For each={shown()}>
                {(device) => (
                  <tr classList={{ removed: device.removed }}>
                    <td>
                      <div class="strong">{device.name}</div>
                      <small>
                        {device.managed ? "the server's lighthouse" : device.platform}
                        {device.user ? ` · ${device.user}` : ""}
                      </small>
                    </td>
                    <td class="mono">
                      <For each={device.addresses}>{(a) => <div>{a}</div>}</For>
                    </td>
                    <td>
                      <Show
                        when={editing() === device.id}
                        fallback={
                          <>
                            <For
                              each={device.groups}
                              fallback={<span class="muted">none</span>}
                            >
                              {(g) => <span class="tag">{g}</span>}
                            </For>
                            <Show when={editable(device)}>
                              <button class="link small" onClick={() => edit(device)}>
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
                            value={groupsText()}
                            placeholder="comma-separated"
                            onInput={(e) => setGroupsText(e.currentTarget.value)}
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
                      <Show when={!device.removed && !device.managed}>
                        <button class="danger" onClick={() => remove(device)}>
                          Remove
                        </button>
                      </Show>
                    </td>
                  </tr>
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
