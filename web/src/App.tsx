import { Match, Switch, createResource } from "solid-js";
import { ApiError, Session, get, post, setCsrf } from "./api";
import Setup from "./Setup";

async function loadSession(): Promise<Session | null> {
  try {
    const session = await get<Session>("session");
    setCsrf(session.csrf);
    return session;
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) {
      return null;
    }
    throw e;
  }
}

function SignedOut() {
  return (
    <main class="narrow">
      <h1>Not signed in</h1>
      <p>
        To sign in, run <code>weft server login --name &lt;your name&gt;</code> on the server,
        and open the link it prints.
      </p>
    </main>
  );
}

export default function App() {
  const [session, { refetch }] = createResource(loadSession);
  const signOut = async () => {
    await post("logout");
    refetch();
  };
  return (
    <Switch>
      <Match when={session.error}>
        <main class="narrow">
          <h1>Error</h1>
          <p>{String(session.error)}</p>
        </main>
      </Match>
      <Match when={session.loading}>
        <main class="narrow">
          <p>Loading…</p>
        </main>
      </Match>
      <Match when={session() === null}>
        <SignedOut />
      </Match>
      <Match when={session()?.configured === false}>
        <Setup done={refetch} />
      </Match>
      <Match when={session()}>
        {(s) => (
          <>
            <header>
              <span class="brand">Weft</span>
              <span class="who">{s().name}</span>
              <button class="link" onClick={signOut}>
                Sign out
              </button>
            </header>
            <main>
              <p>Signed in as {s().name}.</p>
            </main>
          </>
        )}
      </Match>
    </Switch>
  );
}
