// The app's own navigation below /admin/: the path in a signal, kept in
// the browser's history (the server answers every such path with the
// app).
import { createSignal } from "solid-js";

const BASE = "/admin";

function current(): string {
  const path = location.pathname.startsWith(BASE) ? location.pathname.slice(BASE.length) : "/";
  return path === "" ? "/" : path;
}

const [path, setPath] = createSignal(current());
window.addEventListener("popstate", () => setPath(current()));

export { path };

export function navigate(to: string) {
  if (to !== path()) {
    history.pushState(null, "", BASE + to);
    setPath(to);
  }
}

// A link within the app.
export function onLink(to: string) {
  return (event: MouseEvent) => {
    if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey) {
      return;
    }
    event.preventDefault();
    navigate(to);
  };
}
