import { For, Index, Show, createResource, createSignal } from "solid-js";
import { get, post } from "./api";
import { onLink } from "./router";

// a machine's firewall rule, as the API has it
export interface Rule {
  proto: string;
  ports: string | null;
  groups: string[];
  cidrs: string[];
}

interface Machine {
  id: string;
  name: string;
  rules: Rule[];
  up_to_date: boolean;
}

type From = "all" | "groups" | "cidrs";

// a rule while it's edited
interface Draft {
  proto: string;
  ports: string;
  from: From;
  who: string;
}

const PROTOCOLS = [
  { value: "tcp", label: "TCP" },
  { value: "udp", label: "UDP" },
  { value: "icmp", label: "ICMP (pings)" },
  { value: "any", label: "Everything" },
];

const list = (text: string) =>
  text
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s !== "");

const hasPorts = (proto: string) => proto === "tcp" || proto === "udp";

const draft = (rule: Rule): Draft => ({
  proto: rule.proto,
  ports: rule.ports ?? "",
  from: rule.groups.length > 0 ? "groups" : rule.cidrs.length > 0 ? "cidrs" : "all",
  who: (rule.groups.length > 0 ? rule.groups : rule.cidrs).join(", "),
});

const finished = (d: Draft): Rule => ({
  proto: d.proto,
  ports: hasPorts(d.proto) && d.ports.trim() !== "" ? d.ports.trim() : null,
  groups: d.from === "groups" ? list(d.who) : [],
  cidrs: d.from === "cidrs" ? list(d.who) : [],
});

// The firewall rules this server gives a machine. `onSaved`: they changed.
export default function Firewall(props: {
  machine: Machine;
  onSaved: () => void;
  onClose: () => void;
}) {
  const [drafts, setDrafts] = createSignal<Draft[]>(props.machine.rules.map(draft));
  const [changed, setChanged] = createSignal(false);
  const [error, setError] = createSignal("");
  const [busy, setBusy] = createSignal(false);
  const [routes] = createResource(() =>
    get<{ routes: { prefix: string; groups: string[]; gateways: string[] }[] }>("routes"),
  );
  const served = () => (routes()?.routes ?? []).filter((r) => r.gateways.includes(props.machine.id));

  const change = (at: number, part: Partial<Draft>) => {
    setDrafts(drafts().map((d, i) => (i === at ? { ...d, ...part } : d)));
    setChanged(true);
  };
  const add = () => {
    setDrafts([...drafts(), { proto: "tcp", ports: "", from: "groups", who: "" }]);
    setChanged(true);
  };
  const remove = (at: number) => {
    setDrafts(drafts().filter((_, i) => i !== at));
    setChanged(true);
  };

  const save = async (event: SubmitEvent) => {
    event.preventDefault();
    // an empty list would mean everyone, which nobody expects here
    const empty = drafts().findIndex((d) => d.from !== "all" && list(d.who).length === 0);
    if (empty >= 0) {
      setError(`Rule ${empty + 1}: say from whom, or choose "every device".`);
      return;
    }
    setError("");
    setBusy(true);
    try {
      await post("devices/rules", { id: props.machine.id, rules: drafts().map(finished) });
      setChanged(false);
      props.onSaved();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <form class="firewall" onSubmit={save}>
      <div class="strong">What other devices may send to {props.machine.name}</div>
      <Show
        when={drafts().length > 0}
        fallback={<p class="muted">No rules from this server.</p>}
      >
        <Index each={drafts()}>
          {(d, at) => (
            <div class="rule">
              <select
                aria-label="Protocol"
                value={d().proto}
                onChange={(e) => change(at, { proto: e.currentTarget.value })}
              >
                <For each={PROTOCOLS}>{(p) => <option value={p.value}>{p.label}</option>}</For>
              </select>
              <input
                class="ports mono"
                aria-label="Ports"
                disabled={!hasPorts(d().proto)}
                placeholder={hasPorts(d().proto) ? "all ports" : ""}
                title="A port, or a range like 8000-8100"
                value={hasPorts(d().proto) ? d().ports : ""}
                onInput={(e) => change(at, { ports: e.currentTarget.value })}
              />
              <span>from</span>
              <select
                aria-label="From"
                value={d().from}
                onChange={(e) =>
                  change(at, { from: e.currentTarget.value as From, who: "" })
                }
              >
                <option value="groups">groups</option>
                <option value="cidrs">addresses</option>
                <option value="all">every device</option>
              </select>
              <Show when={d().from !== "all"} fallback={<span class="who" />}>
                <input
                  class="who"
                  aria-label="From whom"
                  placeholder={d().from === "groups" ? "e.g. admins" : "e.g. fd12::7, 10.42.0.7"}
                  value={d().who}
                  onInput={(e) => change(at, { who: e.currentTarget.value })}
                />
              </Show>
              <button type="button" class="danger" onClick={() => remove(at)}>
                Remove
              </button>
            </div>
          )}
        </Index>
      </Show>
      <Show when={served().length > 0}>
        <small>
          It also serves{" "}
          <For each={served()}>
            {(r, i) => (
              <>
                {i() > 0 ? ", " : ""}
                <span class="mono">{r.prefix}</span> (
                {r.groups.length > 0 ? r.groups.join(", ") : "every device"})
              </>
            )}
          </For>
          : see{" "}
          <a href="/admin/routes" onClick={onLink("/routes")}>
            Routes
          </a>
          .
        </small>
      </Show>
      <small>
        Everything else is denied, except answers to what the machine itself sends. Its own
        configuration can have more rules (and lets every device ping it, unless it says
        otherwise): this server doesn't see those.
      </small>
      <Show when={error()}>
        <p class="error">{error()}</p>
      </Show>
      <div class="row">
        <button type="button" onClick={add}>
          Add a rule
        </button>
        <button class="primary" type="submit" disabled={busy() || !changed()}>
          {busy() ? "Saving…" : "Save"}
        </button>
        <button type="button" onClick={() => props.onClose()}>
          {changed() ? "Cancel" : "Close"}
        </button>
      </div>
    </form>
  );
}
