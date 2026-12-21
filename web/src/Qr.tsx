import { encode } from "uqr";

// A QR code as an SVG: one path for the dark modules, with the quiet zone
// (4 modules) around it that scanners need.
export default function Qr(props: { text: string; label: string }) {
  const code = () => encode(props.text, { ecc: "M", border: 4 });
  const path = () => {
    const parts: string[] = [];
    code().data.forEach((row, y) =>
      row.forEach((dark, x) => {
        if (dark) parts.push(`M${x} ${y}h1v1h-1z`);
      }),
    );
    return parts.join("");
  };
  return (
    <svg
      class="qr"
      role="img"
      aria-label={props.label}
      viewBox={`0 0 ${code().size} ${code().size}`}
      shape-rendering="crispEdges"
    >
      <rect width="100%" height="100%" fill="#fff" />
      <path d={path()} fill="#000" />
    </svg>
  );
}

// The invite as a link to the server's join page, which hands it to the
// app: phone cameras open https links, not weft:// ones. The invite's
// fields go after `#`, so the code reaches no server's log, and the CA
// fingerprint comes from the link, not from the page.
export function joinLink(invite: string): string | null {
  const query = invite.startsWith("weft://enroll?") ? invite.slice("weft://enroll?".length) : null;
  const server = query && new URLSearchParams(query).get("server");
  return server ? `${server.replace(/\/+$/, "")}/join#${query}` : null;
}
