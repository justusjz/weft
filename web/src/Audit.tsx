import { For, Show, createResource } from "solid-js";
import { get } from "./api";
import { dateTime } from "./time";

interface Audit {
  entries: { at: number; text: string }[];
}

// What happened in the network: enrollments, sign-ins, removals, the
// setup. Newest first.
export default function AuditPage() {
  const [data, { refetch }] = createResource(() => get<Audit>("audit"));
  return (
    <>
      <div class="title">
        <h1>Audit log</h1>
        <button onClick={refetch}>Refresh</button>
      </div>
      <Show when={data.error}>
        <p class="error">{String(data.error)}</p>
      </Show>
      <Show when={data()} fallback={<p>Loading…</p>}>
        <table class="audit">
          <tbody>
            <For each={data()!.entries}>
              {(entry) => (
                <tr>
                  <td class="when">{dateTime(entry.at)}</td>
                  <td>{entry.text}</td>
                </tr>
              )}
            </For>
          </tbody>
        </table>
      </Show>
    </>
  );
}
