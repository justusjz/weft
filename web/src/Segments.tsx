import { For, Show, createResource, createSignal } from "solid-js";
import { get, post } from "./api";
import { onLink } from "./router";

export interface Segment {
  name: string;
  // multicast and broadcast destinations, e.g. 224.0.0.167:53317
  forward: string[];
}

export interface SegmentList {
  segments: Segment[];
  // lighthouses list no more devices per segment
  max_nodes: number;
}

interface Member {
  id: string;
  name: string;
  segments: string[];
  removed: boolean;
}

// what applications use, to fill the form with
const KNOWN = [
  { application: "LocalSend", name: "localsend", forward: "224.0.0.167:53317" },
  { application: "mDNS", name: "mdns", forward: "224.0.0.251:5353, [ff02::fb]:5353" },
  { application: "SSDP (UPnP)", name: "ssdp", forward: "239.255.255.250:1900" },
];

const list = (text: string) =>
  text
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s !== "");

// Broadcast domains among some of the devices: what each one carries. Who
// is in them is set per device, on the Devices page.
export default function SegmentsPage() {
  const [data, { refetch }] = createResource(() => get<SegmentList>("segments"));
  const [devices] = createResource(() => get<{ devices: Member[] }>("devices"));
  const members = (name: string) =>
    (devices()?.devices ?? [])
      .filter((d) => !d.removed && d.segments.includes(name))
      .sort((a, b) => a.name.localeCompare(b.name));
  // the segment being edited; "": a new one
  const [editing, setEditing] = createSignal("");
  const [name, setName] = createSignal("");
  const [forward, setForward] = createSignal("");
  const [error, setError] = createSignal("");
  const [busy, setBusy] = createSignal(false);

  const save = async (segments: Segment[]) => {
    setError("");
    setBusy(true);
    try {
      await post("segments", { segments });
      refetch();
      return true;
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      return false;
    } finally {
      setBusy(false);
    }
  };
  const segments = () => data()?.segments ?? [];
  const reset = () => {
    setEditing("");
    setName("");
    setForward("");
    setError("");
  };
  const edit = (segment: Segment) => {
    setEditing(segment.name);
    setName(segment.name);
    setForward(segment.forward.join(", "));
    setError("");
  };
  const submit = async (event: SubmitEvent) => {
    event.preventDefault();
    const segment = { name: name().trim(), forward: list(forward()) };
    const saved = editing()
      ? await save(segments().map((s) => (s.name === editing() ? segment : s)))
      : await save([...segments(), segment]);
    if (saved) reset();
  };
  const remove = async (segment: Segment) => {
    if (!confirm(`Remove the segment ${segment.name}?`)) return;
    if ((await save(segments().filter((s) => s !== segment))) && editing() === segment.name) {
      reset();
    }
  };

  return (
    <div class="narrow-content">
      <h1>Segments</h1>
      <p>
        The network has no multicast or broadcast of its own. A segment carries it between some
        of the devices, for applications that find each other that way, e.g. LocalSend. Put
        devices into segments on the{" "}
        <a href="/admin/" onClick={onLink("/")}>
          Devices
        </a>{" "}
        page.
      </p>
      <p>
        A device takes part in what a segment carries once its user accepted it (on desktop with{" "}
        <code>weft accept</code>); machines do right away. That also lets it through the device's
        firewall, but nothing else: LocalSend's transfers also need TCP 53317 allowed, for machines
        with a rule on the Devices page.
      </p>
      <Show when={data.error}>
        <p class="error">{String(data.error)}</p>
      </Show>
      <Show when={data()} fallback={<p>Loading…</p>}>
        {(d) => (
          <Show when={d().segments.length > 0} fallback={<p class="muted">No segments.</p>}>
            <table>
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Carries UDP to</th>
                  <th>Devices</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                <For each={d().segments}>
                  {(segment) => (
                    <tr>
                      <td class="strong">{segment.name}</td>
                      <td class="mono">
                        <For each={segment.forward} fallback={<span class="muted">nothing</span>}>
                          {(f) => <div>{f}</div>}
                        </For>
                      </td>
                      <td>
                        <Show when={devices()}>
                          <For
                            each={members(segment.name)}
                            fallback={<span class="muted">none</span>}
                          >
                            {(m) => <div>{m.name}</div>}
                          </For>
                          <Show when={members(segment.name).length > d().max_nodes}>
                            <small class="error">
                              More than {d().max_nodes}: only that many can take part at a time,
                              those with the newest certificates.
                            </small>
                          </Show>
                        </Show>
                      </td>
                      <td class="actions">
                        <button disabled={busy()} onClick={() => edit(segment)}>
                          Edit
                        </button>{" "}
                        <button
                          class="danger"
                          disabled={busy() || !devices() || members(segment.name).length > 0}
                          title={
                            members(segment.name).length > 0 ? "Take its devices out first" : ""
                          }
                          onClick={() => remove(segment)}
                        >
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
      <h2>{editing() ? `Edit ${editing()}` : "Add a segment"}</h2>
      <form class="stack" onSubmit={submit}>
        <label>
          <span>Name</span>
          <input
            required
            id="segment-name"
            placeholder="e.g. friends"
            maxLength={64}
            disabled={editing() !== ""}
            value={name()}
            onInput={(e) => setName(e.currentTarget.value)}
          />
          <small>
            {editing()
              ? "It's in the devices' certificates, and can't be changed."
              : "Letters, digits, hyphens, dots and spaces."}
          </small>
        </label>
        <label>
          <span>Carries UDP to</span>
          <input
            required
            id="segment-forward"
            class="mono"
            placeholder="e.g. 224.0.0.167:53317"
            value={forward()}
            onInput={(e) => setForward(e.currentTarget.value)}
          />
          <small>
            Comma-separated, at most 16: multicast addresses, 255.255.255.255 or the broadcast
            address of one of the network's IPv4 networks, each with a port or for any port.
            Users have to accept new ones.
          </small>
        </label>
        <Show when={!editing()}>
          <p class="muted">
            Fill in for{" "}
            <For each={KNOWN}>
              {(known, i) => (
                <>
                  {i() > 0 ? ", " : ""}
                  <button
                    type="button"
                    class="link"
                    onClick={() => {
                      if (!name()) setName(known.name);
                      setForward(known.forward);
                    }}
                  >
                    {known.application}
                  </button>
                </>
              )}
            </For>
          </p>
        </Show>
        <Show when={error()}>
          <p class="error">{error()}</p>
        </Show>
        <div class="row">
          <button class="primary" type="submit" disabled={busy()}>
            {busy() ? "Saving…" : editing() ? "Save" : "Add"}
          </button>
          <Show when={editing()}>
            <button type="button" onClick={reset}>
              Cancel
            </button>
          </Show>
        </div>
      </form>
      <p class="muted">
        Devices get changes with their next bundle (at once with <code>weft refresh</code>, or
        "Check for updates" in the app). With several servers, the others take changes when they
        start again.
      </p>
    </div>
  );
}
