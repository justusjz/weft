import { defineConfig } from "vite";
import solid from "vite-plugin-solid";

// The web interface, served by `weft-server run` from its binary under
// /admin/ (see src/enroll/web.rs). No inline scripts or styles from the
// build, for the server's Content-Security-Policy (script-src 'self').
export default defineConfig({
  base: "/admin/",
  plugins: [solid()],
  build: {
    assetsDir: "assets",
    modulePreload: { polyfill: false },
    sourcemap: false,
    cssCodeSplit: false,
    assetsInlineLimit: 0,
    emptyOutDir: true,
  },
});
