import { Show, createSignal } from "solid-js";
import { post } from "./api";

// The page a sign-in link opens: its token is in the fragment (which no
// server or proxy sees), sent to the server with the button, which link
// previews don't press.
const token = location.pathname.endsWith("/login") ? location.hash.slice(1) : "";
if (token) {
  history.replaceState(null, "", location.pathname);
}

export default function Login(props: { done: () => void }) {
  const [error, setError] = createSignal("");
  const [busy, setBusy] = createSignal(false);
  const signIn = async () => {
    setError("");
    setBusy(true);
    try {
      await post("login", { token });
      props.done();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <main class="narrow">
      <h1>Sign in</h1>
      <Show
        when={token}
        fallback={
          <p>
            This link is incomplete. Run <code>weft server login --name &lt;your name&gt;</code>{" "}
            on the server for a new one.
          </p>
        }
      >
        <p>
          <button id="sign-in" class="primary" onClick={signIn} disabled={busy()}>
            Sign in
          </button>
        </p>
        <Show when={error()}>
          <p class="error">{error()}</p>
        </Show>
      </Show>
    </main>
  );
}
