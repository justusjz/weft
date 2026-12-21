# Planned Breaking Changes

Changes that would break existing setups wait for a breaking release, and are collected here until
then. Between breaking releases, fixes stay compatible: a setup that works keeps working, and where
a stricter rule would refuse it, Weft warns instead (or, where only a malicious server is the
problem, doesn't). Wire-visible defaults only change in a breaking release too, after versions
that support the new value have been out long enough for a rolling upgrade (see "Algorithms" in
[the wire format](wire-format.md)).

An entry leaves this list when a release makes the change; the release notes say so.

## Stricter Checks

- **Exposed key files stop the start.** Today Weft warns when a key or PSK file (or a
  configuration file holding one inline) can be read or written by others, or belongs to another
  user. It would refuse to start instead, as SSH does with private keys.
- **A replaceable local API socket stops the start.** Today Weft warns when a directory above
  `local_api`'s socket isn't root's or can be written by others (and isn't sticky like `/tmp`).
  Someone who can replace that directory can take the commands meant for the node, such as
  `weft reload`, which run as root. Weft would refuse to start instead. The socket's own directory
  is already checked strictly.
- **Enrollment bundles carry only `wss://` URLs.** A device takes the WebSocket URLs of its
  network's hosts from the enrollment server. With a `ws://` URL, a compromised server can make
  every device send a plain HTTP request (the WebSocket upgrade, a GET) to any host and path the
  device can reach, such as web interfaces on its local network. The answer never reaches the
  server, but the request is made. With `wss://`, a request only goes out once the host has shown a
  valid TLS certificate for its name. Devices would treat a bundle with a `ws://` URL as
  malformed, and the reference server would refuse to start with one. `ws://` in a node's own
  configuration stays allowed.

## Enrollment Server

- **The enrollment server is a binary and an image of its own (already on `main`).** `weft
  server ...` becomes `weft-server ...` (`weft-server run`, `login`, `code`, ...), with the same
  options and environment variables. The `weft` binary and image no longer contain it (nor its
  web interface and SQLite); the server's image is `ghcr.io/justusjz/weft-server` (Linux, x86-64
  and arm64), with `/weft-server` as its entry point and `run` as its command, and the same state
  directory, `/var/lib/weft-server`. A compose file changes `image:` to the new image and
  `command:` to `["run"]` (see [the compose file](compose/compose.yaml)); devices see no change.
- **The reference server keeps its state in a database (already on `main`).** `weft-server run`
  no longer reads `server.toml` or the state files (`server.state`, `users.state`, `audit.log`):
  the network's settings, the CA and its key (encrypted with `--secret-file`), the devices, users
  and the audit log live in SQLite, and what's about one server is a command-line option (see
  [enrollment-server.md](enrollment-server.md)). Upgrading takes one `weft-server import --config
  server.toml --secret-file <file>`, which also takes the old state files from the configuration's
  `state` directory, and the old configuration's local keys as options. Devices see no change.

## Defaults

- **Handshake version 2 with the XOR key schedule becomes the default (planned for 0.4.0, not
  0.3.0).** Version 2 of the handshake is in the works: both sides sign the messages themselves
  instead of a hash of them, and the keys come from HMACs over the messages, so the handshake
  relies on no property of a hash function (today, both signatures rest on the collision
  resistance of the suite's hash). It only accepts suites 6 to 9 (suites 2 to 5 with the XOR key
  schedule, see "Key Schedule" in [the wire format](wire-format.md)). Once versions that support
  it have been out long enough for a rolling upgrade, a breaking release makes version 2 with
  suite 7 (`mlkem1024-p384-v2`) the default. Until then, the default stays suite 3 with
  version 1, so that the default changes once rather than twice (first to suite 7, then to
  version 2). A later breaking release removes version 1 and suites 1 to 5.
