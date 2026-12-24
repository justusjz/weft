# The Reference Enrollment Server

`weft-server` is a small server for the [enrollment protocol](enrollment.md): it holds the
network's online CA, enrolls devices with enrollment codes, renews their certificates, and sends
them the network's configuration (see "Enrollment" in [configuration.md](configuration.md) for
the device's side). It's meant for small networks, and as a reference for other servers: anyone
can implement the protocol in their own server instead.

It's a binary of its own, apart from `weft`, so that devices don't carry the server, its web
interface and its database. Releases publish it only as an image, for Linux on x86-64 and arm64:
`ghcr.io/justusjz/weft-server` (`/weft-server` in it; see the
[quick start](quick-start.md)). To build it yourself, with Node.js 20.19 or later and npm for the
web interface (see "Building" in the [README](../README.md)):

```
cargo build --release --features server --bin weft-server
```

It keeps everything in a database (SQLite), the network's settings and its CA key too, so that
any number of servers (replicas) can share it, behind one load balancer: every request is one
transaction, and whatever one replica answered, every other one knows. Each replica is configured
only with what's about itself: command-line options (or environment variables).

## Setting Up

The server's CA signs the devices' certificates and bundles, so it's an online CA. Its key is in
the database, encrypted, as are the OIDC client secret and the users' refresh tokens: each one
with ChaCha20-Poly1305 under a random data key, bound to what it is (and whose). The data key is
in the database too, encrypted under a key derived with Argon2id (256 MiB, so about a second at
each start) from a secret that each replica reads from a file (`--secret-file`, e.g. a container
secret). A database without the secret, e.g. a backup, doesn't give them away; with
SQLite, the database and the secret are usually on the same machine, though, where they protect
each other little.

The simplest way is the [quick start](quick-start.md): a compose file with the server and Caddy.
Without containers: start the server with an empty database, and set the network up in its web
interface (see "The Web Interface"):

```
# the secret for the database (any text; its first line counts)
head -c 32 /dev/urandom | base64 > /etc/weft/server.secret
weft-server run --secret-file /etc/weft/server.secret --listen '[::]:443' \
  --tls-certificate /etc/weft/tls/fullchain.pem --tls-key /etc/weft/tls/privkey.pem \
  --lighthouse --lighthouse-endpoint weft.example.com:4242
# on the same machine: a link to the web interface
weft-server login --name alice
```

Until the network is set up, the server answers only its web interface, where the first page
asks for the network's name (the CA's), the server's URL (as devices reach it) and the address
ranges (random private ones suggested: a unique local IPv6 /64 and an IPv4 /24 in 10.0.0.0/8).
The server makes the CA then (`mldsa65-p384`, as `weft ca` by default), and starts serving the
network; other replicas waiting on the same database follow within seconds. The other settings
get their defaults.

Alternatively, the settings come from a configuration file, which `weft-server import` takes into
a new database once (its keys are below), e.g. to keep a CA made with `weft ca`, or for settings
the web interface doesn't have yet (lighthouses and relays of your own, `[hosts]`, `extra_cas`,
`[oidc]`, `[[dns.forward]]`):

```
# the CA (asks for a passphrase to encrypt its key; put it into a file for passphrase_file)
weft ca --name "example online CA" --out ca
# the secret for the database (any text; its first line counts)
head -c 32 /dev/urandom | base64 > /etc/weft/server.secret
weft-server import --config server.toml --secret-file /etc/weft/server.secret
weft-server run --secret-file /etc/weft/server.secret --listen '[::]:443' \
  --tls-certificate /etc/weft/tls/fullchain.pem --tls-key /etc/weft/tls/privkey.pem \
  --lighthouse --lighthouse-endpoint weft.example.com:4242
```

`server.toml`:

```toml
url = "https://weft.example.com"
ca = "ca.crt"
ca_key = "ca.key"
passphrase_file = "ca.passphrase"
networks = ["fd00::/64"]
```

Afterwards, the files aren't needed anymore (keep the CA and its key somewhere safe). The
simplest setup runs the network's lighthouse with the server (`--lighthouse`, see "The Server's
Own Lighthouse"). Lighthouses and relays can also be configured by hand, on machines of their own,
with certificates from the same CA or from another one (`extra_cas`, so that devices trust that one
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

### Options of `weft-server run`

Each option can also be an environment variable, e.g. `WEFT_SERVER_SECRET_FILE` for
`--secret-file` (for switches, `true` or `false`).

| Option | Default | Meaning |
|--------|---------|---------|
| `--state` | `/var/lib/weft-server`, on Windows `C:\ProgramData\weft-server` | This replica's own directory: the database (unless `--database`), its lighthouse's files and its ID (`replica`). Unix: created with mode 0700 (an existing one is used as it is, with a warning if others may read it). Windows: it gets access rights for SYSTEM and Administrators only, and the server refuses to start if it or a file in it belongs to anyone else |
| `--database` | `server.db` in `--state` | The database (SQLite). Replicas share it |
| `--secret-file` | (required) | A file with the secret that encrypts the CA key and the other secrets in the database (its first line); the same for every replica |
| `--listen` | `[::]:8080` | TCP address and port for HTTP(S). It takes 256 connections at once, 32 of one address (an IPv6 /64 counts as one) and 96 of an IPv6 /48; a request has 5 seconds for its head and 20 for all of it, and when all connections are taken, the oldest one without a head makes way for a new one |
| `--tls-certificate`, `--tls-key` | none | The TLS certificate chain and key (PEM), e.g. from Let's Encrypt; TLS 1.3 only. Without them, plain HTTP: only behind a reverse proxy that does TLS |
| `--forwarded` | off | Take the client's address from `X-Forwarded-For` (only behind a reverse proxy that sets it): for the audit log and the per-address limits (an IPv6 /64 counts as one address; at most 32 requests of one at a time, and 96 of an IPv6 /48, then 429). Then `--listen` must be reachable only by the proxy (e.g. `127.0.0.1:8080` with the proxy on the same machine, or a port that isn't published, as in the compose file): anyone who reaches it directly can claim any address. |
| `--admin` | `/run/weft/server.sock`, on macOS `/var/run/weft/server.sock`, on Windows `\\.\pipe\weft-server` | The admin socket (named pipe), for `weft-server code`, `invite`, `devices`, `remove`, `login`, `logout` and `audit` (which take `--admin` too) |
| `--url` | none | The server's URL, as devices and browsers reach it (e.g. `https://weft.example.com`): in invites and sign-in links. The setup in the web interface doesn't ask for it then, and it takes the place of the URL a network was set up with (devices enrolled before keep using the old one, so it must keep working for them). Without it, the setup asks |
| `--lighthouse` and `--lighthouse-...` | off | This replica's own lighthouse, see below |

### Importing a Configuration

`weft-server import --config <file>` (with `--secret-file`, and `--state` or `--database` as for
`run`) takes a configuration file into a new database: it refuses one that has a configuration
already. The settings are read at a replica's start; changes need a restart (devices get them
with their next bundle). Keys of the file that are options of `weft-server run` now (`listen`,
`tls_certificate`, `tls_key`, `forwarded`, `admin`, `[lighthouse]`) aren't imported: `import`
prints them as options. With the key `state` (a server of v0.2.x), `import` also takes that
directory's state files into the database: its devices, enrollment codes, users and audit log
(`server.state`, `users.state`, `audit.log`; afterwards, nothing reads them). A v0.2.x server
upgrades so, with no change on the devices.

| Key | Default | Meaning |
|-----|---------|---------|
| `url` | (required) | The server's URL, exactly as in invites: `https://`, or `http://` only to a loopback address (for tests). Devices accept no other origin from it |
| `ca`, `ca_key` | (required) | The CA's certificate and key, from `weft ca` |
| `passphrase_file` | none | A file with the CA key's passphrase (first line), for an encrypted key; otherwise `import` asks for it |
| `extra_cas` | none | Further CAs devices trust, e.g. the one of nodes configured by hand |
| `networks` | (required) | Prefixes to allocate addresses from: each device gets one address in each, e.g. `["fd00::/64", "10.42.0.0/24"]`. A removed device's addresses are allocated again once its last certificate expired. A user may have at most 16 devices (removed ones don't count), so that no user can take all addresses. Devices only accept private ones (unique local IPv6, private or shared IPv4) unless their users allow others, and never accept a change later (see "Networks" in [enrollment.md](enrollment.md)) |
| `reserved` | none | Addresses or prefixes never allocated, e.g. those of nodes configured by hand (the addresses of `lighthouses`, `relays` and `[hosts]` are skipped anyway) |
| `certificate_lifetime` | `"30d"` | How long devices' certificates are valid; they're renewed at about half of it |
| `bundle_lifetime` | `"3d"` | How long a bundle is valid; the server re-signs bundles about daily |
| `poll_interval` | `"1h"` | How often devices ask for a new bundle (at least a minute) |
| `machine_poll_interval` | `"1m"` | The same for machines: how soon changes to their firewall rules and routes arrive (at least a minute, which costs each machine about 15 MB of traffic per day) |
| `lighthouses`, `relays` | none | The network's lighthouses and relays besides the replicas' own, for the devices' configuration |
| `[hosts]` | none | Underlay addresses of the lighthouses and relays, as in a node's `[hosts]` |
| `[[blocked]]` | none | Blocked certificates and keys, as in a node's `[[blocked]]`; the keys of removed devices are added by the server |
| `[[routes]]` | none | Networks behind the server's own lighthouse or a machine, for the devices: `prefix` (e.g. `"192.168.100.0/24"`), `groups` (the groups whose devices get it; none: every device) and `gateway` (the machine's device ID, or a list of up to 8, the preferred ones first; none: the lighthouse), at most 32, see "Routes" below |
| `[[segments]]` | none | Segments devices can be put into: `name` and `forward`, the multicast and broadcast destinations it carries, as in a node's `[segments.<name>]`; at most 16 per segment, see "Segments" below |
| `[[dns.forward]]` | none | Split DNS for the devices: zones with servers of their own, as in a node's `[[dns.forward]]` (`zones`, `servers`, `fallback`), with its limits; devices turn their resolver on for those their users accept (see "Split DNS" in [enrollment.md](enrollment.md)) |
| `zone` in `[dns]` | `"internal"` | The DNS zone of the devices' names, see "Names" below; `""` turns names off |
| `[oidc]` | none | Signing in with an identity provider, see below |

Durations are numbers with `s`, `m`, `h` or `d`, e.g. `90d` or `1h30m`.

## Enrolling Devices

```
weft-server code --name phone --groups staff
```

prints an invite with a new enrollment code, valid for 7 days (`--valid-for`, up to 30 days), for one device.
`--addresses` gives the device fixed addresses instead of allocated ones. The user runs `weft
enroll` with it.

With `[oidc]` (see below), users can sign in instead:

```
weft-server invite
```

prints the invite without a code, the same for everyone. `weft enroll` with it shows a link; the
user signs in with the identity provider in a browser, and gets a code on the server's page to type
into `weft enroll`. The page names the device's platform (if it's one Weft runs on: the device
says so itself) and address, and the time: so that
nobody signs in for someone else's device. The audit log records each sign-in with the user's ID
at the provider (`sub`) next to what the user is called, which can be the user's own choice there
(the email address if the provider says it's verified, else the name). The device belongs to the
user (in `weft-server devices` and the audit log), and gets the user's groups from the provider (only those in
`groups`). The server names it `<user>-<platform>-<n>`, e.g. `alice-android-2` for
`alice@example.com` (the first `n` from 1 that no device has; `alice-device-2` if the platform
isn't one Weft runs on): the name the device asks for is
left out, since it would end up in the certificate. Devices enrolled with a code get the code's
name.

```
weft-server devices
weft-server remove phone
```

list the devices, and remove one, by name or ID. A removed device learns that at its next poll,
deletes its keys and stops; its keys go on every other device's blocklist with their next bundle.

`weft-server login --name <you>` prints a link to the web interface, and `weft-server logout`
ends its sessions (see "The Web Interface").

The admin commands talk to the running server through the admin socket (`--admin` or
`WEFT_SERVER_ADMIN`, as for `weft-server run`). Only root can use it. `weft-server audit` prints
the last entries of the audit log (`--last`, default 100).

## Machines

Servers, gateways and other devices that belong to nobody can be enrolled as **machines**: this
server then manages their inbound firewall rules, the networks they serve and their routes.
Users' devices keep deciding all that for themselves.

```
weft-server code --name nas --groups servers --machine
```

or "A machine, managed here" when inviting a device in the web interface makes an invite for one.
`weft enroll` says what it means and asks; without a terminal, it takes both `--yes` and
`--machine`. The Android and iOS apps ask too. It can't be changed later: to turn a device into a
machine, or a machine into an ordinary device, remove it and enroll it again.

- **Firewall rules:** the web interface's Devices page edits a machine's rules: a protocol, ports,
  and who may connect (everyone in the network, groups, or addresses), at most 96. They are
  added to the `[[inbound]]` rules in the machine's own configuration, which this server doesn't
  see and can't take back. The audit log records each change.
- **Networks behind it:** the Routes page can send a network through a machine instead of the
  server's lighthouse (see "Routes").
- **Routes** its groups allow, a machine uses without anyone accepting them there, except those
  that would cut it off from this server or the lighthouses. That is only checked where these are
  given as IP addresses: if they have names, don't give machines a route that covers them.
- **DNS zones** (see "Names" and `[[dns.forward]]`), a machine uses without anyone accepting them
  there, too.

Changes arrive within a minute (`machine_poll_interval`), or at once with `weft refresh` on the
machine. The Devices page shows "changes not confirmed yet" until the machine has asked again with
its newest configuration, so up to one interval after it took effect.

Whoever controls this server can open any port on every machine and reach the networks they are
connected to. See "Machines" in [enrollment.md](enrollment.md) for the details.

## The Web Interface

The server has a web interface at `<url>/admin/`: it sets the network up, and then shows its
devices (removes them, and changes the groups of those enrolled with codes), makes invites with
enrollment codes (valid for up to 30 days, as with `weft-server code`), edits the firewall rules
of machines (see "Machines"), the routes (see "Routes"), the segments and who is in them (see
"Segments") and the devices' names (see "Names"), and shows the audit log and the server's status (see "The Server's Own Lighthouse").
An invite comes with a QR code of a link to the server's join page (`<url>/join#...`, see
"Invites" in [enrollment.md](enrollment.md)), which opens the invite in the Android app. A device with new groups renews at its next poll, for a certificate with them, and its old key is
blocked a poll interval after the change (see "Changing Groups" in [enrollment.md](enrollment.md));
the groups of users' devices come from the identity provider. It's a small app (in `web/`, built into the binary), which talks to the server's
JSON API under `/admin/api/`. Signing in takes a link from the server's own machine:

```
weft-server login --name alice
```

prints `https://weft.example.com/admin/login#...`, valid once, for 15 minutes (before the network
is set up and without `--url`, the server doesn't know its URL yet: then only the path, to open at
the server's address). Until the network is set up, the server also logs such a link at every
start (for the name `setup`), so that its log is all it takes. The secret part is
after `#`, which browsers don't send, so it shows up in no proxy's log; the app sends it to the
server (`/admin/api/login`) when the button is pressed, so a chat app's link preview doesn't use
it up. The name is for
the audit log, which records each link, sign-in and sign-out. With the quick start's compose
file, `docker compose exec weft /weft-server login --name alice`.

A sign-in starts a session: a cookie (`HttpOnly`, `SameSite=Strict`, and with an `https` URL
`Secure`, named `__Host-weft-admin`; before the server has a URL, with TLS or `--forwarded`),
which ends after 2 hours
unused, or 12 hours at most, or when signing out. `weft-server logout --name alice` ends alice's
sessions, wherever she's signed in, and the links for her that nobody used yet; `--all` everyone's
(passkeys stay: remove those on the "Passkeys" page). The database only keeps SHA-256 hashes of the
links' and sessions' secrets, so a copy of it signs no one in. Requests that change something
carry a token of their session (`X-CSRF-Token`), and the server refuses a POST that doesn't come
from its own origin (the `Origin` header has to match `url`, or before the setup, the `Host` the
request went to).

Once signed in, an admin can add passkeys (the "Passkeys" page: a security key, or a phone's or
computer's screen lock), and sign in with one of them later, without a link ("Sign in with a
passkey" on the signed-out page). Passkeys need the server's URL with a domain name (browsers
refuse IP addresses), over HTTPS (or `http://localhost`): its host is the relying party.
Signing in asks for user verification (a PIN or biometrics), and doesn't ask who: the browser
gets every admin's credential IDs, and the passkey chosen says who it is. Every admin sees and
can remove every passkey (a lost key, say), which also ends the other sessions of whose it was
(not the one that removes it); links keep working, so losing all passkeys locks no
one out. The database keeps the passkeys' public keys, and each ceremony's state between its two
requests, for 5 minutes (so any replica can take the second one): at most 64 at a time for
adding passkeys, and for signing in, which anyone can start, 8 of one address (an IPv6 /64 counts
as one) and 256 in all, the oldest one making way for a new one. The
audit log records added and removed passkeys and each sign-in with one.

## Signing In With OIDC

The web interface's "Signing in" page sets it up: the provider's issuer, the client ID and secret,
and who may sign in. It shows the redirect URI to register at the provider, whether the server
can use the provider, and the invite for everyone (without a code, with a QR code), which
`weft-server invite` prints too. The page can change the settings and turn signing in off again;
changes apply right away, and the audit log records them. A configuration to import takes the
same settings as `[oidc]`:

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
(`<issuer>/.well-known/openid-configuration`) at startup, or when the settings change; while it
can't, it logs why (the "Signing in" page shows it too), runs without signing in, and tries again
every minute. It talks to
the provider with TLS 1.3 only, trusting the system's roots.

| Key | Default | Meaning |
|-----|---------|---------|
| `issuer` | (required) | The provider's issuer URL, exactly as in its discovery document. Users are known by the provider's subject (`sub`), which is only unique per issuer: the database remembers the issuer, and the server doesn't start with another one. The web interface changes it only while no user's device is enrolled |
| `client_id` | (required) | The server's client ID at the provider |
| `client_secret_file` | (required) | A file with the client secret (first line); `import` puts the secret into the database, encrypted. In the web interface, enter it again when changing the issuer |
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

With `--lighthouse`, the server runs the network's lighthouse itself: as a child process,
`weft-server lighthouse`, the same node as `weft run`, with a configuration the server writes (`lighthouse.toml` in the state directory, with its
key in `lighthouse.key`; changes to them are overwritten). The lighthouse is a device of the
server's, called `lighthouse`, with the first free address in each of the `networks` (usually
the first one, e.g. `fd00::1`) and no groups. Devices get it in their bundles as a lighthouse
(and as a relay, with `--lighthouse-relay`), at its endpoint (`--lighthouse-endpoint`). With several replicas of the server,
each one runs a lighthouse of its own (each one a device, told apart by the replica's ID in
`replica` in its state directory), and devices get every one of them.

The server issues the lighthouse's certificates itself, without the protocol: halfway through
each certificate's lifetime (`certificate_lifetime`), it makes a new key, and the lighthouse
reloads; so it does when the blocklist changes (e.g. a device was removed). The server refuses
the protocol's requests with the lighthouse's keys. If the lighthouse stops, the server starts
it again, after a second at first, then waiting up to a minute. When the server stops (SIGINT or
SIGTERM), it stops the lighthouse first. The lighthouse's log goes to the server's standard
error, and the web interface's Status page shows its last 200 lines, whether it runs (and why it
stopped last), and what it says through its local API every 15 seconds: its tunnels, and the
devices that report to it with the addresses it sees them at (behind a NAT, the NAT's; if all of
them are the same private address, something in front of the server, such as Docker's proxy,
hides theirs). Every page warns while the lighthouse doesn't run. `weft-server remove` can't remove the lighthouse:
a start without `--lighthouse` removes it, like any device.

```
weft-server run --secret-file /etc/weft/server.secret --lighthouse --lighthouse-endpoint weft.example.com:4242
```

| Option | Default | Meaning |
|--------|---------|---------|
| `--lighthouse` | off | Run the lighthouse |
| `--lighthouse-endpoint` | (required with `--lighthouse`) | Where devices reach it, as in a node's `[hosts]`: a host name or IP address with the port, e.g. `weft.example.com:4242`. With several replicas, each one's own: devices need every lighthouse's address, not the one of a load balancer |
| `--lighthouse-listen` | `[::]:4242` | UDP address and port to listen on |
| `--lighthouse-relay` | off | Also relay for the devices: every device gets it as a relay |
| `--lighthouse-lock-memory` | `true` | As a node's `lock_memory` (see [configuration.md](configuration.md)) |
| `--lighthouse-local-api` | `/run/weft/server-lighthouse.sock`, on macOS `/var/run/weft/server-lighthouse.sock`, on Windows `\\.\pipe\weft-server-lighthouse` | The lighthouse's local API, e.g. for `weft status hostmap --local-api ...`; the server reloads it through it |

As the other options, they can be environment variables too (`WEFT_SERVER_LIGHTHOUSE`,
`WEFT_SERVER_LIGHTHOUSE_ENDPOINT`, ...).

The lighthouse's log goes to the server's standard error. It's an ordinary node, with the sandbox (see `sandbox` in
[configuration.md](configuration.md)), so it needs what any node needs, e.g. in a
container `NET_ADMIN`, `IPC_LOCK` and `/dev/net/tun`, and its UDP port published.

The CA key and the lighthouse share a machine then, and the lighthouse takes UDP packets from
anyone. That's acceptable: the CA key stays in the server's process, which already takes HTTPS
requests from anyone; the lighthouse's node, which parses the packets, runs in its own sandboxed
process and only ever has the lighthouse's own key. A lighthouse on a machine of its own still
keeps the CA key away from UDP altogether; configure it by hand then (see "Setting Up").

## Routes

The server can make its own lighthouse a gateway: to networks the server's machine reaches, e.g.
the home network behind it. Each `[[routes]]` entry of the configuration is one:

```toml
[[routes]]
prefix = "192.168.100.0/24"

[[routes]]
prefix = "10.77.0.0/16"
groups = ["staff"]          # only devices of users in "staff" get this one
```

A route can also go through a machine (see "Machines") instead of the lighthouse: "Through" on
the web interface's Routes page, or `gateway` with the machine's device ID. The machine gets the
firewall rules for it by itself, reaches the network through its own gateway proxy, and must run
Linux. What follows about the lighthouse's proxy and firewall goes for it too.

With several machines, e.g. `gateway = ["<ID>", "<ID>"]`, or "Or else through" on the Routes page,
the devices use the first one, and the others only while it doesn't respond (see "Several
Gateways" in [configuration.md](configuration.md)). Each machine gets the firewall rules. Devices
with an older version of Weft always use the first one.

Devices get the routes their groups allow in their bundles, through the lighthouse's overlay
address. With several replicas, that's all of their lighthouses, one taking over for the other in
the same way: each replica's machine has to reach the networks, then. A device other than a machine only uses a route
once its user accepted it: `weft enroll` asks, `weft accept` and `weft reject` decide later (see "Routes" in
[enrollment.md](enrollment.md)). A route may not lie within the network's own addresses, but may cover them (devices still
reach those directly). A default
route (`0.0.0.0/0`, `::/0`) and public prefixes are allowed; devices point them out when asking.

The lighthouse doesn't forward packets through the kernel: it runs with `gateway_proxy` (see
"Gateway Proxy" in [configuration.md](configuration.md)), which ends the devices' TCP
connections, UDP flows and pings itself and opens its own sockets to the destinations. So the
machine needs no IP forwarding and no NAT, the destinations see the server's address, and
nothing else of the overlay reaches them. Pings need the server's group in
`net.ipv4.ping_group_range`, which Docker allows in its containers; elsewhere, e.g.
`sysctl net.ipv4.ping_group_range="0 2147483647"`. Without it, the lighthouse logs once and
doesn't answer them. The lighthouse's firewall lets each route's groups in to it, and only to it.
Where routes overlap, the most specific one decides, as in a routing table: with `0.0.0.0/0` for
"staff" and `192.168.1.0/24` for "admins", staff devices don't reach `192.168.1.0/24`. The proxy
never connects to the machine itself (its loopback addresses and its own, so not to the server
behind Caddy either), to cloud metadata services (link-local addresses, and a few others), nor to the overlay's
(which a default route covers): those stay out of reach. Routes need Linux.

The web interface's Routes page edits them (the audit log records each change): the server
takes them at once, devices get them with their next bundle (at their next poll, or at once with
`weft refresh` or the app's "Check for updates"), and the lighthouse reloads
(restarts, for its first route or after its last one, to turn its proxy on or off). Other
replicas take them when they start again. `[[routes]]` of an imported configuration are only the
first ones.

## Segments

Segments carry multicast and broadcast between some of the devices, e.g. for LocalSend (see
"Segments" in [configuration.md](configuration.md)). The network's segments each have a name and
the UDP destinations they carry:

```toml
[[segments]]
name = "friends"
forward = ["224.0.0.167:53317"]     # LocalSend
```

`[[segments]]` of an imported configuration are only the first ones: the web interface's Segments
page edits them, and its Devices page puts devices into them one by one, each into at most 4; that has nothing to do with
their groups. Lighthouses list at most 32 devices per segment, those with the newest
certificates if more are online. The device is asked to renew at its next poll, for a certificate
with its segments, and gets their destinations with it. Taken out of one, its old key is blocked
a poll interval later, as for groups. A segment can only be removed once no device is in it. A
device's user has to accept what its segments carry before it takes part, machines do at once
(see "Segments" in [enrollment.md](enrollment.md)).

What a device takes part in passes its firewall, from the segment's members only. Nothing else does:
LocalSend also needs TCP 53317 allowed inbound on each device, for the transfers, on machines with a
rule (see "Machines").

## Names

Devices can reach each other by name: with `--lighthouse`, the device `laptop` is
`laptop.internal`. This is on by default, also for networks from before it existed. The web
interface's Names page sets another zone, or turns names off (`zone` in `[dns]` of an imported
configuration is the first one).

The names are in the certificates (`hostnames`, see "Names for Nodes" in
[configuration.md](configuration.md)), and the server's own lighthouses answer for the devices
connected to them. Bundles send the zone's queries to these lighthouses, as with
`[[dns.forward]]`. If no lighthouse knows a name (e.g. its device is off), the query goes to the
device's usual resolvers. As with routes, a device only uses the zone once its user accepted it:
the apps ask when joining, and when a network they already joined gets a zone. On computers, `weft enroll` asks. A zone the configuration's own
`[[dns.forward]]` already has stays as it's configured there, and without a lighthouse of the
server's, bundles have no zone.

A device's hostname is its name in lowercase. With a zone, `weft-server code` and the web
interface therefore only take names that are hostnames (letters, digits and hyphens, at most 63)
and that no other device has. Devices from before the zone keep their names, and are asked to
renew at their next poll, for a certificate with the hostname. Those whose name isn't a hostname
(`Alice's phone`), or that share it with another device, get none until they're given one (see
below).

The web interface's Devices page shows each device's hostnames, and gives it further ones, e.g.
`files` for the service that runs there; at most 8 with its own. Several devices can share one of
these: the lighthouse answers with the addresses of those that are connected. None can be another
device's own name. A device gets a new name when it next asks the server, with a new certificate;
if it lost one, its old key is blocked a poll interval later, as for groups.

The lighthouses of several replicas share the hostname `lighthouse`.

## State and Audit Log

The server keeps everything in a database, `server.db` (SQLite) in the state directory unless
`--database` says otherwise: the network's settings, the CA's certificate and its key (encrypted,
see "Setting Up"), devices, enrollment codes (their hashes: a copy of the database enrolls
nothing) and enrollments in progress, users signed in with OIDC (with their refresh
tokens, encrypted) and sign-ins in progress, and the audit log of what happened (enrollments,
sign-ins, removals, conflicts), which `weft-server audit` shows. Every request is one transaction,
written to disk before the answer goes out. Back up the database, and the secret file
separately (SQLite's `.backup` or `VACUUM INTO` copies the database while the server runs);
without them, devices can't renew, and have to enroll again.

Several servers on the same database (replicas, on one machine for now) work as one: whatever one
of them answered, every other one knows. A sign-in can start at one and end at another, and each
user's check with the provider is claimed by one of them, so that a provider that rotates refresh
tokens never sees one used twice.

A renewal sends a new key; if two different new keys come for the same old one, someone else has
the device's key: the server blocks all of the device's certificates (see "Conflicts" in
[enrollment.md](enrollment.md)).
