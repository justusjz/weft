# The Reference Enrollment Server

`weft server` is a small server for the [enrollment protocol](enrollment.md): it holds the
network's online CA, enrolls devices with enrollment codes, renews their certificates, and sends
them the network's configuration (see "Enrollment" in [configuration.md](configuration.md) for
the device's side). It's meant for small networks, and as a reference for other servers: anyone
can implement the protocol in their own server instead.

It keeps its state in one file and runs as one process: one thread owns all state, and a thread
per connection hands it the requests.

## Setting Up

The server's CA signs the devices' certificates and bundles, so it's an online CA. The simplest
setup runs the network's lighthouse with the server (`[lighthouse]`, see "The Server's Own
Lighthouse"): one machine, one configuration.

```
# the CA (asks for a passphrase to encrypt its key; put it into a file for passphrase_file)
weft ca --name "example online CA" --out ca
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

[lighthouse]
endpoint = "weft.example.com:4242"
```

Lighthouses and relays can also be configured by hand, on machines of their own, with
certificates from the same CA or from another one (`extra_cas`, so that devices trust that one
too):

```
weft keygen --out lighthouse
weft sign --ca-key ca.key --public-key lighthouse.pub --name lighthouse --addresses fd00::1/64 --groups infra --valid-for 365d
```

```toml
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
| `state` | (required) | The directory for the server's database (`server.db`, SQLite) and its lighthouse's files. Unix: created with mode 0700 (an existing one is used as it is, with a warning if others may read it). Windows: it gets access rights for SYSTEM and Administrators only, and the server refuses to start if it or a file in it belongs to anyone else |
| `admin` | `"/run/weft/server.sock"`, on macOS `"/var/run/weft/server.sock"`, on Windows `'\\.\pipe\weft-server'` | The admin socket (named pipe), for `weft server code`, `invite`, `devices` and `remove` |
| `networks` | (required) | Prefixes to allocate addresses from: each device gets one address in each, e.g. `["fd00::/64", "10.42.0.0/24"]`. A removed device's addresses are allocated again once its last certificate expired. A user may have at most 16 devices (removed ones don't count), so that no user can take all addresses. Devices only accept private ones (unique local IPv6, private or shared IPv4) unless their users allow others, and never accept a change later (see "Networks" in [enrollment.md](enrollment.md)) |
| `reserved` | none | Addresses or prefixes never allocated, e.g. those of nodes configured by hand (the addresses of `lighthouses`, `relays` and `[hosts]` are skipped anyway) |
| `certificate_lifetime` | `"30d"` | How long devices' certificates are valid; they're renewed at about half of it |
| `bundle_lifetime` | `"3d"` | How long a bundle is valid; the server re-signs bundles about daily |
| `poll_interval` | `"1h"` | How often devices ask for a new bundle (at least a minute) |
| `lighthouses`, `relays` | none | The network's lighthouses and relays, for the devices' configuration |
| `[hosts]` | none | Underlay addresses of the lighthouses and relays, as in a node's `[hosts]` |
| `[[blocked]]` | none | Blocked certificates and keys, as in a node's `[[blocked]]`; the keys of removed devices are added by the server |
| `[[dns.forward]]` | none | Split DNS for the devices: zones with servers of their own, as in a node's `[[dns.forward]]` (`zones`, `servers`, `fallback`), with its limits; Android devices turn their resolver on for them (see "Split DNS" in [enrollment.md](enrollment.md)) |
| `[oidc]` | none | Signing in with an identity provider, see below |
| `[lighthouse]` | none | The server's own lighthouse, see below |

Durations are numbers with `s`, `m`, `h` or `d`, e.g. `90d` or `1h30m`. The configuration is read at startup;
changes need a restart. Devices get changes with their next bundle.

## Enrolling Devices

```
weft server code --config /etc/weft/server.toml --name phone --groups staff
```

prints an invite with a new enrollment code, valid for 7 days (`--valid-for`), for one device.
`--addresses` gives the device fixed addresses instead of allocated ones. The user runs `weft
enroll` with it.

With `[oidc]` (see below), users can sign in instead:

```
weft server invite --config /etc/weft/server.toml
```

prints the invite without a code, the same for everyone. `weft enroll` with it shows a link; the
user signs in with the identity provider in a browser, and gets a code on the server's page to type
into `weft enroll`. The page names the device, its platform and address, and the time: so that
nobody signs in for someone else's device. The device belongs to the user (in `weft server
devices` and the audit log), and gets the user's groups from the provider (only those in
`groups`).

```
weft server devices --config /etc/weft/server.toml
weft server remove --config /etc/weft/server.toml phone
```

list the devices, and remove one, by name or ID. A removed device learns that at its next poll,
deletes its keys and stops; its keys go on every other device's blocklist with their next bundle.

The admin commands talk to the running server through the admin socket (`--admin` gives it
directly, `--config` reads it from the configuration). Only root can use it.

## Signing In With OIDC

```toml
[oidc]
issuer = "https://accounts.example.com"
client_id = "weft"
client_secret_file = "/etc/weft/oidc.secret"
allowed_groups = ["staff", "admins"]
groups = ["staff", "admins"]
```

Register the server with the provider as a confidential client (the secret sent with HTTP Basic,
`client_secret_basic`), with the redirect URI `<url>/oidc/callback`, e.g.
`https://enroll.example.com/oidc/callback`. The server uses the authorization code flow with
PKCE, and takes the user from the userinfo endpoint, with the access token from the token
endpoint: it needs no ID token. It reads the provider's discovery document
(`<issuer>/.well-known/openid-configuration`) at startup, and doesn't start without it. It talks to
the provider with TLS 1.3 only, trusting the system's roots.

| Key | Default | Meaning |
|-----|---------|---------|
| `issuer` | (required) | The provider's issuer URL, exactly as in its discovery document. Users are known by the provider's subject (`sub`), which is only unique per issuer: the database remembers the first issuer, and the server doesn't start with another one |
| `client_id` | (required) | The server's client ID at the provider |
| `client_secret_file` | (required) | A file with the client secret (first line) |
| `scopes` | `["openid", "email", "profile", "offline_access"]` | The scopes asked for; `offline_access` gives the refresh token for the checks below |
| `groups_claim` | `"groups"` | The userinfo claim with the user's groups |
| `allowed_groups` | none | Who may sign in: members of one of these groups (anyone, if none) |
| `allowed_domains` | none | Who may sign in: users with a verified email address in one of these domains (anyone, if none) |
| `groups` | none | The provider's groups that go into certificates, for firewall rules (none, if none) |
| `check_interval` | `"1h"` | How often each user with a device is checked with the provider (at least a minute) |

Every `check_interval`, the server refreshes each user's token with the provider and reads
userinfo again: new groups go into the next certificates. If the provider refuses the refresh, or
the user no longer passes `allowed_groups` and `allowed_domains`, the user's devices have to sign
in again (`weft reauth` on the device), each one for itself: until then, they get no new
certificates and bundles, and drop out when their certificate expires. If the provider can't be reached, nothing changes. A
provider that gives no refresh token can't be checked: then its users stay in until removed.

Some providers, e.g. Microsoft Entra, put groups only into the ID token, not into userinfo: with
them, `allowed_groups` and `groups` find no groups.

Devices enrolled with a code have no user: they aren't checked, and can't sign in again.

## The Server's Own Lighthouse

With `[lighthouse]`, the server runs the network's lighthouse itself: as a child process, `weft
run` with a configuration the server writes (`lighthouse.toml` in the state directory, with its
key in `lighthouse.key`; changes to them are overwritten). The lighthouse is a device of the
server's, called `lighthouse`, with the first free address in each of the `networks` (usually
the first one, e.g. `fd00::1`) and no groups. Devices get it in their bundles as a lighthouse
(and as a relay, with `relay = true`), at its `endpoint`. With several replicas of the server,
each one runs a lighthouse of its own (each one a device, told apart by the replica's ID in
`replica` in its state directory), and devices get every one of them.

The server issues the lighthouse's certificates itself, without the protocol: halfway through
each certificate's lifetime (`certificate_lifetime`), it makes a new key, and the lighthouse
reloads; so it does when the blocklist changes (e.g. a device was removed). The server refuses
the protocol's requests with the lighthouse's keys. If the lighthouse stops, the server starts
it again, after a second at first, then waiting up to a minute. When the server stops (SIGINT or
SIGTERM), it stops the lighthouse first. `weft server remove` can't remove the lighthouse:
without `[lighthouse]` in the configuration, the next start removes it, like any device.

```toml
[lighthouse]
listen = "[::]:4242"
endpoint = "weft.example.com:4242"
relay = false
```

| Key | Default | Meaning |
|-----|---------|---------|
| `listen` | `"[::]:4242"` | UDP address and port to listen on |
| `endpoint` | (required) | Where devices reach it, as in a node's `[hosts]`: a host name or IP address with the port, e.g. `"weft.example.com:4242"`. With several replicas, each one's own |
| `relay` | `false` | Also relay for the devices: every device gets it as a relay |
| `lock_memory` | `true` | As a node's `lock_memory` (see [configuration.md](configuration.md)) |
| `local_api` | `"/run/weft/server-lighthouse.sock"`, on macOS `"/var/run/weft/server-lighthouse.sock"`, on Windows `'\\.\pipe\weft-server-lighthouse'` | The lighthouse's local API, e.g. for `weft status hostmap --local-api ...`; the server reloads it through it |

The lighthouse's log goes to the server's standard error. It's an ordinary node, with the sandbox (see `sandbox` in
[configuration.md](configuration.md)), so it needs what any node needs, e.g. in a
container `NET_ADMIN`, `IPC_LOCK` and `/dev/net/tun`, and its UDP port published.

The CA key and the lighthouse share a machine then, and the lighthouse takes UDP packets from
anyone. That's acceptable: the CA key stays in the server's process, which already takes HTTPS
requests from anyone; the lighthouse's node, which parses the packets, runs in its own sandboxed
process and only ever has the lighthouse's own key. A lighthouse on a machine of its own still
keeps the CA key away from UDP altogether; configure it by hand then (see "Setting Up").

## State and Audit Log

The server keeps everything in a database, `server.db` (SQLite) in the state directory: devices,
enrollment codes and enrollments in progress, users signed in with OIDC (with their refresh
tokens) and sign-ins in progress, and the audit log of what happened (enrollments,
sign-ins, removals, conflicts), which `weft server audit` shows. Every request is one transaction,
written to disk before the answer goes out. Back up the database with the CA key (SQLite's `.backup`
or `VACUUM INTO` copies it while the server runs); without it, devices can't renew, and have to
enroll again.

Several servers on the same database (replicas, on one machine for now) work as one: whatever one
of them answered, every other one knows. A sign-in can start at one and end at another, and each
user's check with the provider is claimed by one of them, so that a provider that rotates refresh
tokens never sees one used twice.

A renewal sends a new key; if two different new keys come for the same old one, someone else has
the device's key: the server blocks all of the device's certificates (see "Conflicts" in
[enrollment.md](enrollment.md)).
