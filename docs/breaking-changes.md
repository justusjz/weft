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
- **Enrolled networks are private (planned for 0.4.0).** `weft enroll --allow-public-networks`
  goes away: a certificate's networks are the overlay's own subnets, and a network that numbers
  them from public addresses can use unique local IPv6 and private IPv4 like everyone else.
  Devices would refuse certificates with public networks, and the reference server would refuse
  to set a network up with them. Routes a network gives its devices (planned) may still be
  public, with a notice to the user.

## Enrollment Server

- **`--url` (`WEFT_SERVER_URL`) becomes required (planned for 0.4.0).** Today the URL a network
  was set up with is in the database, and `--url` takes its place where given. Then the URL would
  only come from the option: the setup never asks for it, and the database stops keeping it, so
  that changing it is a matter of the server's options.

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

## Files

- **Networks' configurations only in `/var/lib/weft/<name>`.** Today `weft run --network home`
  (and `weft@home`) also finds a configuration made by hand in `/etc/weft/home/config.toml`, as
  before networks had directories of their own. That lookup would go: a network's configuration
  is in its directory, next to its enrollment, and only there (`--config` still runs any file).
  Configurations in `/etc/weft` would need moving first (see "Networks" in
  [configuration.md](configuration.md)), and the packages would stop making `/etc/weft`.
