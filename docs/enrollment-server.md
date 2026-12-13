# The Reference Enrollment Server

`weft server` is a small server for the [enrollment protocol](enrollment.md): it holds the
network's online CA, enrolls devices with enrollment codes, renews their certificates, and sends
them the network's configuration (see "Enrollment" in [configuration.md](configuration.md) for
the device's side). It's meant for small networks, and as a reference for other servers: anyone
can implement the protocol in their own server instead.

It keeps its state in one file and runs as one process: one thread owns all state, and a thread
per connection hands it the requests.

## Setting Up

The server's CA signs the devices' certificates and bundles, so it's an online CA: keep it on a
machine of its own. Devices trust it like any CA; nodes configured by hand (e.g. lighthouses) can
have certificates from it or from another CA (`extra_cas`, so that devices trust that one too).

```
# the CA (asks for a passphrase to encrypt its key; put it into a file for passphrase_file)
weft ca --name "example online CA" --out ca
# a lighthouse configured by hand, with a certificate from the same CA
weft keygen --out lighthouse
weft sign --ca-key ca.key --public-key lighthouse.pub --name lighthouse --addresses fd00::1/64 --groups infra --valid-for 365d
```

`/etc/weft/server.toml`:

```toml
url = "https://weft.example.com"
listen = "[::]:443"
tls_certificate = "/etc/weft/tls/fullchain.pem"
tls_key = "/etc/weft/tls/privkey.pem"
ca = "/etc/weft/ca.crt"
ca_key = "/etc/weft/ca.key"
passphrase_file = "/etc/weft/ca.passphrase"
state = "/var/lib/weft-server"
networks = ["fd00::/64"]
lighthouses = ["fd00::1"]

[hosts]
"fd00::1" = ["lighthouse.example.com:4242"]
```

```
weft server run --config /etc/weft/server.toml
```

| Key | Default | Meaning |
|-----|---------|---------|
| `url` | (required) | The server's URL, exactly as in invites: `https://`, or `http://` only to a loopback address (for tests). Devices accept no other origin from it |
| `listen` | (required) | TCP address and port to listen on |
| `tls_certificate`, `tls_key` | none | The TLS certificate chain and key (PEM), e.g. from Let's Encrypt; TLS 1.3 only. Without them, plain HTTP: only behind a reverse proxy that does TLS |
| `forwarded` | `false` | Take the client's address from `X-Forwarded-For` (only behind a reverse proxy that sets it): for the audit log |
| `ca`, `ca_key` | (required) | The CA's certificate and key, from `weft ca` |
| `passphrase_file` | none | A file with the CA key's passphrase (first line), for an encrypted key |
| `extra_cas` | none | Further CAs devices trust, e.g. the one of nodes configured by hand |
| `state` | (required) | The directory for the server's state (`server.state`) and audit log (`audit.log`) |
| `admin` | `"/run/weft/server.sock"`, on macOS `"/var/run/weft/server.sock"`, on Windows `'\\.\pipe\weft-server'` | The admin socket (named pipe), for `weft server code`, `devices` and `remove` |
| `networks` | (required) | Prefixes to allocate addresses from: each device gets one address in each, e.g. `["fd00::/64", "10.42.0.0/24"]` |
| `reserved` | none | Addresses or prefixes never allocated, e.g. those of nodes configured by hand (the addresses of `lighthouses`, `relays` and `[hosts]` are skipped anyway) |
| `certificate_lifetime` | `"30d"` | How long devices' certificates are valid; they're renewed at about half of it |
| `bundle_lifetime` | `"3d"` | How long a bundle is valid; the server re-signs bundles about daily |
| `poll_interval` | `"1h"` | How often devices ask for a new bundle (at least a minute) |
| `lighthouses`, `relays` | none | The network's lighthouses and relays, for the devices' configuration |
| `[hosts]` | none | Underlay addresses of the lighthouses and relays, as in a node's `[hosts]` |
| `[[blocked]]` | none | Blocked certificates and keys, as in a node's `[[blocked]]`; the keys of removed devices are added by the server |

Durations are numbers with `s`, `m`, `h` or `d`, e.g. `90d` or `1h30m`. The configuration is read at startup;
changes need a restart. Devices get changes with their next bundle.

## Enrolling Devices

```
weft server code --config /etc/weft/server.toml --name phone --groups staff
```

prints an invite with a new enrollment code, valid for 7 days (`--valid-for`), for one device.
`--addresses` gives the device fixed addresses instead of allocated ones. The user runs `weft
enroll` with it.

Signing in with an identity provider (OIDC) isn't there yet: an invite without a code shows a
page that says so.

```
weft server devices --config /etc/weft/server.toml
weft server remove --config /etc/weft/server.toml phone
```

list the devices, and remove one, by name or ID. A removed device learns that at its next poll,
deletes its keys and stops; its keys go on every other device's blocklist with their next bundle.

The admin commands talk to the running server through the admin socket (`--admin` gives it
directly, `--config` reads it from the configuration). Only root can use it.

## State and Audit Log

The server writes `server.state` after every change (atomically: a new file renamed over the old
one), and appends what happened to `audit.log`: enrollments, sign-ins, removals, and conflicts. Back
up the state directory with the CA key; without it, devices can't renew, and have to enroll
again.

A renewal sends a new key; if two different new keys come for the same old one, someone else has
the device's key: the server blocks all of the device's certificates (see "Conflicts" in
[enrollment.md](enrollment.md)).
