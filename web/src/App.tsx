import { Match, Show, Switch, createResource } from "solid-js";
import Audit from "./Audit";
import Devices from "./Devices";
import Invite from "./Invite";
import Login from "./Login";
import { navigate, onLink, path } from "./router";
import { ApiError, Session, get, post, setCsrf } from "./api";
import Setup from "./Setup";
import SignIn from "./SignIn";
import Status, { LighthouseWarning } from "./Status";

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
        To sign in, run <code>weft-server login --name &lt;your name&gt;</code> on the server,
        and open the link it prints. In Docker:{" "}
        <code>docker compose exec weft /weft-server login --name &lt;your name&gt;</code>
      </p>
    </main>
  );
}

export default function App() {
  // not on the sign-in page, which makes the session first
  const [session, { refetch }] = createResource(() => path() !== "/login", loadSession);
  const signOut = async () => {
    await post("logout");
    refetch();
  };
  const signedIn = () => navigate("/");
  return (
    <Switch>
      <Match when={path() === "/login"}>
        <Login done={signedIn} />
      </Match>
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
              <nav>
                <a
                  href="/admin/"
                  classList={{ active: path() === "/" }}
                  onClick={onLink("/")}
                >
                  Devices
                </a>
                <a
                  href="/admin/invite"
                  classList={{ active: path() === "/invite" }}
                  onClick={onLink("/invite")}
                >
                  Invite
                </a>
                <a
                  href="/admin/sign-in"
                  classList={{ active: path() === "/sign-in" }}
                  onClick={onLink("/sign-in")}
                >
                  Signing in
                </a>
                <a
                  href="/admin/audit"
                  classList={{ active: path() === "/audit" }}
                  onClick={onLink("/audit")}
                >
                  Audit log
                </a>
                <a
                  href="/admin/status"
                  classList={{ active: path() === "/status" }}
                  onClick={onLink("/status")}
                >
                  Status
                </a>
              </nav>
              <span class="who">{s().name}</span>
              <button class="link" onClick={signOut}>
                Sign out
              </button>
            </header>
            <main>
              <Show when={path() !== "/status"}>
                <LighthouseWarning />
              </Show>
              <Switch fallback={<p>Not found.</p>}>
                <Match when={path() === "/"}>
                  <Devices />
                </Match>
                <Match when={path() === "/invite"}>
                  <Invite />
                </Match>
                <Match when={path() === "/audit"}>
                  <Audit />
                </Match>
                <Match when={path() === "/sign-in"}>
                  <SignIn />
                </Match>
                <Match when={path() === "/status"}>
                  <Status />
                </Match>
              </Switch>
            </main>
          </>
        )}
      </Match>
    </Switch>
  );
}
