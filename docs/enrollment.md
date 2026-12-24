# Weft Enrollment Protocol

This document specifies an optional protocol through which devices join a Weft network, renew
their certificates, and receive the network's configuration from a server. Weft doesn't need it:
certificates, keys, CAs and the rest of the configuration can come from any tooling that writes
files and calls `weft reload` (see [configuration.md](configuration.md)). The protocol exists for
devices where that doesn't work, like phones, and for networks that want users to sign in instead
of handing out keys.

Every Weft client implements the client side: the `weft` command on all platforms, and the
Android app. Anyone can implement the server side; Weft includes a small reference server (see
[enrollment-server.md](enrollment-server.md)).

Encodings, signature algorithms and certificates are those of [wire-format.md](wire-format.md).

## Overview

- **Device:** a Weft node. It generates its own key, which never leaves it, and is identified
  by it: every request is signed with the key of the device's current certificate.
- **Server:** holds the network's online CA, which signs certificates and bundles. There's no
  separate server key: a server that signed something with a key of its own would have that key
  stored next to the CA's, so it would protect nothing more.
- **Identity provider:** optional. Servers sign users in however they like (OIDC, SAML,
  passwords, approval by an admin); the protocol doesn't see it, and the device never talks to
  the identity provider.

A device enrolls once, with an enrollment code or by signing in. From then on, it fetches its
configuration regularly, and renews its certificate with a new key at about half its lifetime.
The server can ask the user to sign in again, and can remove the device.

What the device receives is a **bundle**: the network's part of its configuration, signed by
the CA. It contains the device's certificate, the CAs, the blocklist, the lighthouses, the
relays and the underlay addresses of hosts, and it can offer routes and split DNS. Everything
else (firewall rules, settings like `listen` or `tun_name`) stays in the device's local
configuration. In particular, routes decide which peer is trusted as a gateway for which networks
(certificates don't say anything about that), so the device's user decides on them; and firewall
rules protect the device. Neither is up to the server, except on a **machine**: a device that
belongs to nobody and was enrolled to be managed by the server (see Machines).

## Trust

- **Before enrollment,** the device knows only what the invite says: the server's URL, and
  usually the fingerprint of the CA. With the fingerprint, it checks that the bundle it receives
  is signed by that CA. Without it, it trusts whatever CA the server presents over TLS.
- **After enrollment,** the device keeps the CAs of its bundle. Every later bundle must be signed
  by one of them, name this device and this server, and have a higher serial number than the
  current one. So TLS only transports bundles: someone who can intercept TLS can't change which
  CAs, peers or blocklist entries the device trusts, can't replay an older bundle (e.g. one
  without a blocklist entry, or with an older certificate), and can't give the device another
  device's bundle.
- **Withholding updates** is the one thing an interceptor can still do: it can answer every
  request with "unchanged". Bundles expire after a few days, and the server issues a new one
  well before (with a higher serial number, even if nothing changed), so a device whose bundle
  expired knows that it hasn't been reaching the real server for days, and says so. It keeps
  using the expired bundle: losing the server must not break the network.
- **Signing in** relies on TLS and the identity provider. Someone who breaks it gets at most a
  certificate as that user, for a device of their own; every enrollment raises alerts (see
  Alerts). Signing in again later is tied to the device's key, so stolen sign-in credentials
  can't take over an existing device.
- **The server is a trust anchor.** Its CA signs certificates and bundles, and a bundle decides
  which CAs a device trusts. Whoever takes over the server controls the network until the CA is
  rotated and the server rebuilt; protect it accordingly. On users' devices, it still can't open
  ports or change routes. On machines, it can do both, at any time (see Machines): whoever takes
  over the server, or its CA key, reaches every service on them and the networks behind them.

Pre-shared keys (see wire-format.md) are never part of a bundle. Over TLS, a PSK would be only
as secret as TLS's key exchange, which is exactly the kind of algorithm a PSK is a hedge
against. Networks with a PSK distribute it separately.

## Invites

An invite is a URL, shown as a link or a QR code:

```
weft://enroll?server=https%3A%2F%2Fweft.example.com&ca=sha256:4f0c…e1&code=…
```

| Parameter | Meaning |
|-----------|---------|
| `server`  | Required: the server's URL, percent-encoded. It must be `https`; clients may accept `http` for loopback addresses, for testing. It may contain a path; requests go below it (see Transport) |
| `ca`      | Recommended: `sha256:` and the CA's fingerprint (64 hexadecimal digits, as `weft print` shows it), see Algorithms in wire-format.md |
| `code`    | Optional: a one-time enrollment code, made by an admin or by tooling, which the server already tied to a name, groups and possibly addresses. Without it, the user signs in |
| `machine` | Optional, only `1`: the device enrolls as a machine, which the server manages (see Machines). Only with a `code` |

Clients ignore parameters they don't know. They always ask the user before they enroll, showing
the server's host name: an invite decides which network the device joins.

Phone cameras open `https` links, not `weft://` ones, so a QR code holds a link to a page of the
server instead, with the same parameters after `#` (which browsers don't send to the server):

```
https://weft.example.com/join#server=https%3A%2F%2Fweft.example.com&ca=sha256:4f0c…e1&code=…
```

The page (the reference server's `/join`) hands them to the app as `weft://enroll?…`, in the
browser. Clients accept such a link as an invite too: any `https` (or `http`) URL whose path ends
in `/join`, with the parameters after `#`. Only the parameters count, not where the link points:
the CA's fingerprint comes from the link, never from the page.

## Transport

Every request is an HTTPS `POST` of a CBOR message (`Content-Type: application/cbor`) to the
server's URL (without a trailing slash) with `/v1/` and the request's name appended, e.g.
`https://weft.example.com/v1/enroll` (or `https://example.com/weft/v1/enroll` for the server
`https://example.com/weft`). The server answers with status 200 and a CBOR message for every
answer of the protocol, including errors; any other status, or a body that isn't a valid answer,
is a transport error, which the client retries later (see Timing).

Messages use CBOR's deterministic encoding, with text keys (see Encoding in wire-format.md).
Maps that are signed (the request and the bundle) ignore fields they don't know, so later
versions can add optional ones; the envelopes around them don't. Answers ignore fields they
don't know. Clients accept answers of up to 1 MiB, servers requests of up to 64 KiB.

Clients use TLS 1.3, offer the hybrid post-quantum key exchange X25519MLKEM768, and check the
server's certificate against the system's root certificates.

## Requests

```
SignedRequest {
    request: bstr,              // CBOR-encoded Request
    signatures: [bstr],         // see below
}
Request {
    version: 1,
    type: text,                 // "enroll", "collect", "config", "renew" or "reauth"
    server: text,               // the server's URL, exactly as in the invite
    time: uint,                 // Unix seconds
    nonce: bstr(16),            // random
    key: { algorithm: uint, key: bstr },   // the device's public key
    ? challenge: bstr,          // the latest from the server's answers (see Conflicts)
    ...                         // the type's fields, below
}
```

`signatures` holds the signature of `key` over `request`, with the context
`"weft enrollment v1 request"` (as described in Algorithms in wire-format.md). A Renew has a
second signature, of `new_key`, over the same bytes. The context keeps these signatures from
being valid as anything else signed with the device's key, which also signs handshakes; `server`
keeps a request from being valid at another server.

The server checks, before anything else:

1. that the message is well-formed, `version` is 1, and `server` is its own URL;
2. that `time` is within 5 minutes of its own clock (otherwise error `time`, which tells the
   device the server's time);
3. that it hasn't seen `nonce` from this key in the last 10 minutes (otherwise error
   `replayed`); it remembers nonces for 10 minutes. It may limit how many it remembers per key,
   and answer `busy` to a key beyond the limit, but never limit them for all keys together:
   anyone can start an enrollment with a fresh key, and could then keep every device from
   reaching the server (the reference server keeps at most 64 per key, and none for keys it
   doesn't know);
4. the signatures.

A retry is a new request, with a new time and nonce. `challenge` is the one from the latest answer
the device got, if any; only conflicts need it (see Conflicts), so the server doesn't check it
otherwise, and devices that don't send it still work.

| Type | Fields | Signed by | Answers |
|------|--------|-----------|---------|
| `enroll` | `name: text`, `platform: text`, `? code: text`, `? machine: true` | the new key | `ok`, `pending` |
| `collect` | `enrollment: bstr`, `? code: text` | the key that started the enrollment | `ok`, `pending` |
| `config` | `serial: uint` | the current key | `ok`, `unchanged` |
| `renew` | `new_key: { algorithm: uint, key: bstr }` | the current key and the new one | `ok` |
| `reauth` | (none) | the current key | `pending` |

Any request can also be answered with `reauth`, `removed` or `error`, as far as it makes sense
for it (see Answers).

- **`name`** is how the device would like to be called, e.g. the host name; the server decides
  the name in the certificate. **`platform`** is one of `linux`, `macos`, `windows`, `freebsd`,
  `android` and `ios`, or another lowercase word; servers use it only for display, and only
  if they know the word: it's shown to users and admins as something the server says, and anyone
  can send anything (the reference server makes `other` of everything else).
- **`code` in Enroll** is the invite's enrollment code; **`code` in Collect** is the hand-back
  code the user typed in (see Signing In).
- **`machine`** says that whoever enrolls the device agreed to it being a machine (see Machines).

## Answers

```
Answer {
    version: 1,
    status: text,               // see below
    ? challenge: bstr,          // for the device's next request (see Conflicts)
    ...                         // the status's fields
}
```

| Status | Fields | Meaning |
|--------|--------|---------|
| `ok` | `bundle: bstr` | A new bundle (a SignedBundle, see Bundles) |
| `unchanged` | (none) | Config only: the device's bundle is the newest |
| `pending` | `enrollment: bstr`, `? url: text` | The user has to sign in at `url`, then the device sends Collect for `enrollment` with the code. Without `url`: the enrollment waits for approval (see Approval); the device sends Collect without a code later |
| `reauth` | `url: text` | The user has to sign in again (see Signing In Again). The device sends Reauth when the user wants to, and keeps working until then |
| `removed` | `bundle: bstr` | The device is no longer part of the network: a bundle with `removed` set |
| `error` | `error: text`, `? message: text`, `? time: uint`, `? retry_after: uint` | See below |

`enrollment` is an opaque ID of at most 32 bytes. A `url` must have the same scheme, host and
port as the server's URL, otherwise the client treats the answer as malformed: an interceptor
must not be able to send the user to a page of its choosing.

The client only acts on `removed` if the bundle is valid (see Bundles); otherwise it treats the
answer as malformed. An interceptor can't remove a device; all it can do is keep the device from
reaching the server.

Errors:

| `error` | Meaning | The client |
|---------|---------|------------|
| `malformed` | The request was malformed | gives up (a bug) |
| `time` | `time` was off by more than 5 minutes; `time` holds the server's clock | reports the difference, retries later |
| `replayed` | The nonce was seen before | retries with a new one |
| `unknown` | The key isn't a current key of any device, and was never one | Enroll: gives up; else: treats the device as removed by the server, but keeps its configuration until the user removes it, since this answer isn't signed |
| `code` | The enrollment code is unknown, used or expired; or the hand-back code is wrong (then `message` says how many tries are left) | asks the user |
| `expired` | The enrollment expired, or was cancelled after too many wrong codes | starts over, if the user wants to |
| `denied` | The user isn't allowed to enroll (e.g. not in an allowed group) | shows `message` |
| `busy` | Too many requests | retries after `retry_after` seconds |
| `challenge` | The request needs a fresh `challenge` (see Conflicts) | retries once, with the answer's |
| `internal` | Something went wrong on the server | retries later |

`message` is text for the user, in the server's language. Unknown errors are treated like
`internal`.

## Bundles

```
SignedBundle {
    bundle: bstr,               // CBOR-encoded Bundle
    signature: bstr,            // the CA's signature, context "weft enrollment v1 bundle"
}
Bundle {
    version: 1,
    server: text,               // the server's URL, exactly as in the invite
    device: bstr,               // the device's ID, at most 32 bytes
    serial: uint,               // increases with every bundle for this device
    issuer: bstr(32),           // fingerprint of the CA that signed it
    issued_at: uint,            // Unix seconds
    expires: uint,              // Unix seconds
    ? removed: true,            // the device is no longer part of the network
    certificate: bstr,          // the device's certificate; absent if removed
    cas: [CA],                  // at least one; absent if removed
    ? blocked: [Blocked],
    ? lighthouses: [bstr(16)],  // overlay addresses
    ? relays: [bstr(16)],       // overlay addresses
    ? hosts: [Host],
    ? dns: DNS,                 // split DNS; absent if removed
    ? routes: [Route],          // networks behind gateways; absent if removed
    ? segments: [Segment],      // the device's broadcast domains; absent if removed
    ? machine: Machine,         // only for machines; absent if removed
    renew_after: uint,          // Unix seconds; absent if removed
    poll_interval: uint,        // seconds; absent if removed
    ? notices: [Notice],
}
CA {
    algorithm: uint,
    key: bstr,
    ? name: text,
    ? not_after: uint,          // Unix seconds
}
Blocked {
    ? certificate: bstr(32),    // a certificate's ID
    ? key: bstr(32),            // a key's fingerprint
    ? not_after: uint,          // only informational, as in the configuration
}
Host {
    address: bstr(16),          // an overlay address
    endpoints: [text],          // "192.0.2.1:4242", "[2001:db8::1]:4242", "weft.example.org:4242"
    ? websocket: text,          // "wss://weft.example.org/weft", for lighthouses and relays
}
DNS {
    forward: [Forward],
}
Route {
    prefix: bstr(17),           // the network: an address (IPv4 as IPv4-mapped) and its
                                // prefix length (+96 for IPv4), no host bits set
    via: bstr(16),              // the gateway's overlay address
    ? backups: [bstr(16)],      // gateways to use while that one doesn't respond, in this
                                // order; absent if there are none
}
Segment {
    name: text,                 // one the certificate lists
    ? forward: [Forwarded],     // what it carries
}
Forwarded {                     // UDP to
    address: bstr(16),          // a multicast or broadcast address (IPv4 as IPv4-mapped)
    ? port: uint,               // absent: any port
}
Machine {
    ? inbound: [Rule],          // firewall rules
}
Rule {
    proto: text,                // "any", "icmp", "tcp" or "udp"
    ? ports: [uint, uint],      // first and last, for tcp and udp; absent: all
    ? groups: [text],           // peers in one of these groups, or
    ? cidrs: [bstr(17)],        // with an address in one of these networks; neither: all peers
    ? local_cidrs: [bstr(17)],  // networks behind the device it serves with this rule;
                                // absent: the rule is for the device's own addresses
}
Forward {
    zones: [text],              // at least one
    servers: [bstr(16)],        // at least one, port 53
    ? fallback: bool,           // default true
}
Notice {
    id: uint,                   // increases with every notice for this device
    time: uint,                 // Unix seconds
    text: text,
}
```

These are the same things as in the configuration, with the same meaning and limits: the CAs as
in CA files, blocklist entries with exactly one of `certificate` and `key`, addresses encoded as
everywhere on the wire (IPv4 as IPv4-mapped), and `endpoints` like the values in `[hosts]`,
except WebSocket URLs, which go into `websocket` (nodes up to 0.2.0 reject URLs in `endpoints`, and
ignore `websocket`). A
bundle may contain at most 16 CAs, 8 lighthouses, 8 relays, 64 hosts with at most 8 endpoints
each, 65,536 blocklist entries and 16 notices; anything else is malformed. `dns.forward` is the
configuration's `[[dns.forward]]`, in its form and with its limits: at most 16 forwards, 64 zones
in all and 4 servers each; zones lowercase, without a trailing dot, internationalized ones as
A-labels, none twice; no server twice in a forward, and none at the resolver's addresses. A
`dns` that breaks any of this makes the bundle malformed. Nodes up to 0.2.4 ignore `dns`. At
most 32 `routes`, each a network (no host bits set), with at most 8 gateways, none twice; nodes
up to 0.3.x ignore them, and those that don't know `backups` only use `via` (see
Routes). At most 4 `segments` with 16 destinations each, no name and no destination of a segment
twice; names have 1 to 64 bytes: letters, digits, `-`, `_`, `.` and spaces, no `-` at the start and
no space at either end; IPv6 destinations are multicast addresses, and ports aren't 0. Nodes up to 0.3.x
ignore them (see Segments). At most 128 `inbound` rules, with at most 32 `groups` or `cidrs` and 4096 `local_cidrs`
each; a rule the device doesn't understand doesn't make the bundle malformed (see Machines).

A device accepts a bundle only if:

1. it is well-formed, and `version` is 1;
2. `issuer` is one of the device's current CAs, and the signature verifies with its key (at
   enrollment, see Enrollment for which CAs those are);
3. `server` is the server the device enrolled with, and `device` is the ID of its first bundle
   (at enrollment, any ID);
4. `serial` is higher than the current bundle's (at enrollment, any);
5. unless `removed`: `certificate` is signed by one of the bundle's own CAs, isn't blocked by
   the bundle's blocklist, and certifies the key the device expects: its current key, or during
   a renewal, the new one. Its expiry doesn't matter here: a device waiting for its user to sign
   in again still gets bundles (with new blocklist entries, say) while its certificate runs
   out;
6. unless `removed`: the certificate's networks (see Networks) are private at enrollment, unless
   the user allowed others, and afterwards the same as the current certificate's.

The device stores the bundle exactly as it received it, so it can check the signature again
whenever it loads it.

Expiry doesn't make a bundle invalid: a device keeps using a bundle that expired, and reports
that it did (see Trust). The server issues a new bundle when anything in it changes, and in any
case before half the time to `expires` has passed; a lifetime of three days is recommended.
Bundle expiry is independent of the certificate's: the certificate is renewed through Renew, at
`renew_after`.

`removed` means the server removed the device (or its user). The device stops its node, deletes
its key, keeps the bundle to show why, and stops polling.

### Split DNS

A bundle's `dns.forward` adds zones to the device's own `[[dns.forward]]` (see "Split DNS" in
[configuration.md](configuration.md)), and turns Weft's resolver on for them. What it uses is the device's
own decision, as with routes: it asks its user first, and uses only the zones the user accepted.
Its own zones win over the bundle's, and whatever the user decides, it leaves out an entry whose
server is one of its own addresses or is in the overlay without an address of its family, what goes beyond the limits together with its own zones, and all of them if an
overlay network or route covers the resolver's addresses. These aren't reasons to refuse the
bundle, which would hold back the rest, renewals included. A renewed bundle's zones replace
the old ones in the running resolver; when that, or a decision, turns
the resolver on or off, the app sets the VPN up anew (on computers, nothing restarts). A device in
several networks can use the zones of only one of them for now (see "DNS Resolver" there).

The reference server uses this for the devices' own names, too: it adds its network's zone
(`internal`), with its lighthouses as the servers (see "Names" in
[enrollment-server.md](enrollment-server.md)).

Asking matters because a zone can be any name. Whoever can sign bundles (the server, or anyone
with its CA key) could otherwise send the queries for `example.com` as well as `internal` to a
server of their choice, without the user ever noticing. The decisions work as for routes (see
below), with the same commands and dialogs:

- `weft accept internal` and `weft reject internal` decide, by the zone's name: the decision stays
  when its servers change. Each zone needs its own, also one below a zone that's accepted
  already, whose queries go to other servers from then on. If a segment has the same name,
  `weft accept friends` is refused, and `weft accept friends.` (with a dot) is the zone.
- Zones with names that may exist on the Internet are flagged, and only accepted by name, not by
  `--yes` or a `weft accept` without names. The others are those that mean nothing there: below
  `internal`, `intranet`, `private`, `corp`, `home`, `lan`, `local`, `test` or `home.arpa`, and
  the reverse zones of private addresses. A company's `corp.example.com` is flagged, too: only
  the user can tell that it's the company's.
- Devices that took their zones before Weft asked (0.3 and earlier) have them wait for a decision
  after the update: until then, those names are looked up as without Weft.
- Where Weft can't set up the system's DNS (see "On Computers" there), `weft status` lists the zones as left out, and
  `weft enroll` doesn't ask about them.

### Routes

A bundle's `routes` are networks that don't run Weft, behind gateways in the overlay, as a
node's `[[routes]]` (see "External Routes" in [configuration.md](configuration.md)): the
reference server hands out the networks its own lighthouse serves, to the devices whose groups
they're for, through that lighthouse, or those a machine serves, through the machine; with
several, the others are the `backups`. As with the
certificate's networks, what a device routes is its own decision: it asks its user first, and
uses only the routes the user accepted. Machines take them without asking (see Machines).

- `weft enroll` lists the routes of the first bundle and asks whether to use them, flagging
  public addresses (traffic to them would no longer go to the Internet) and default routes.
  `--yes` accepts only the private ones: public ones wait for `weft accept`.
- Routes that come later wait: the node logs once that the network offers routes it doesn't use
  yet, and `weft status` lists them, each as used, rejected, not decided on yet, or left out
  (with the reason).
- `weft accept [PREFIX...]` and `weft reject [PREFIX...]` decide (all undecided routes without a
  prefix; `weft accept` takes public ones only when named), through the node's local API: the decisions go into `accepted.toml` in the
  enrollment's state directory, by prefix (a decision stays when the gateways change), and the
  node reloads.
- A node's own `[[routes]]` win over a bundle's route to the same network. Default routes
  (`0.0.0.0/0`, `::/0`) are left out where the system can't have them: on FreeBSD so far, and on
  Linux with strict reverse path filtering (see "Full Tunnel" in
  [configuration.md](configuration.md)).
- `weft refresh` (or "Check for updates" in the apps) gets a route the admin just added
  without waiting for the next poll.
- The apps ask about the routes when joining a network, mark a profile with routes not
  decided on, and decide in their "Routes, names and segments" dialog (in the profile's menu), which
  connects again to use the new decisions (the routes are the VPN's). New routes in a later
  bundle come with a notification. The decisions stay with the profile, encrypted like it.

### Segments

Segments are broadcast domains (see "Segments" in [configuration.md](configuration.md)): the
device's certificate lists those it's in, and the bundle's `segments` say which multicast and
broadcast destinations each one carries, as a node's `[segments.<name>]`. The server puts
devices into segments one by one; they have nothing to do with groups. When it does, it asks the
device to renew (`renew_after`), and sends a segment only once the certificate lists it. When it
takes a device out of one, it also blocks the device's current key after a poll interval, as when
it loses a group.

What a device takes part in is its own decision, as with routes. It asks its user first, for each
destination of each segment: the same destination in another segment has other members. Until it's
accepted, the device neither sends to it nor takes it from the others. Machines take them without
asking, except those rejected on them.

- `weft enroll` lists what the first bundle's segments carry and asks once for all of it;
  `--yes` accepts it.
- What comes later waits, and is logged once. `weft status` lists it with its state.
- `weft accept` and `weft reject` decide, beside routes: `weft accept friends` on all a segment
  carries at the moment, `weft accept friends=224.0.0.167:53317` on one destination, and without
  arguments on everything undecided. The decisions go into `accepted.toml` too.
- A segment in the node's own configuration (`[segments.<name>]`) stays as it is there: the
  bundle's destinations for it are left out. So are destinations a segment can't carry, i.e.
  neither multicast nor a broadcast address of the device's networks.

What a device takes part in also passes its firewall, without an `[[inbound]]` rule: exactly the
accepted destinations (on every port, if one names none), and only from the segment's members.
Everything else an application needs still takes a rule, e.g. TCP 53317 for LocalSend: its
transfers, and the other devices' answers to its announcements. In the apps, "Firewall" in the
profile's menu adds simple rules (a protocol, a port or a range, from everyone or some groups).

### Machines

A machine is a device that belongs to nobody and is managed remotely, e.g. a server or a gateway.
On a machine, the enrollment server also decides on inbound firewall rules, the networks the
device serves to others, and its routes. It can be any device, on any platform.

**Becoming one** takes both sides, and only happens at enrollment:

- The admin makes an enrollment code for a machine; the invite has `machine=1`. Devices of users
  can't be machines, so there is no such invite without a code.
- The client says clearly what that means, and enrolls only if whoever is enrolling the device
  agrees; it then sends `machine: true` in Enroll. (`weft enroll` asks, and needs `--machine`
  besides `--yes`; the apps ask in a dialog.) A client that doesn't know machines ignores the
  parameter and sends no `machine`.
- The server answers `denied` if the code is for a machine and the request doesn't say so, or the
  other way around, without using the code up.
- The device stores its consent itself (`machine = true` in `accepted.toml`, or in the app's
  encrypted state). A device without it ignores a bundle's `machine`, with a warning, whatever the
  server says: a server can't turn a user's device into a machine later. To change it in either
  direction, the device is enrolled again.

**Firewall rules:** the `inbound` rules of the bundle's `machine` are added to the device's own
`[[inbound]]` (see "Firewall" in [configuration.md](configuration.md)). Rules only ever allow, so
the server can open more, but can't close what the device's own configuration opens. There are no
outbound rules. A rule with anything the device doesn't understand (a field, a protocol, an empty
list) is left out with a warning, since an unknown field may restrict it: a rule is never read as
allowing more than it says. `weft print` shows the rules.

**Networks it serves:** a rule with `local_cidrs` makes the machine a gateway to networks behind
it; other devices get a route through it. On Linux, machines reach these networks through Weft's
gateway proxy unless their configuration says otherwise (`gateway_proxy`), so nothing needs to be
set up on them.

**Routes:** a machine uses the bundle's routes without asking, public ones too, except for:

- those rejected on it (`weft reject`);
- those that contain the enrollment server's address or an endpoint of a lighthouse or relay, as
  far as the bundle gives them as IP addresses: the machine would cut itself off, and could no
  longer be told otherwise. `weft accept` uses such a route anyway. Names aren't looked up, so with
  a server given by name, the admin has to take care of this. On Android and iOS, Weft's own
  traffic never goes into the tunnel, so nothing is left out;
- default routes: whoever reaches the machine from the Internet would lose it, since its answers
  would go into the tunnel. `weft accept` uses one anyway.

Such a route yields to the machine's own networks: if the machine is in `192.168.1.0/24` itself,
it keeps reaching it directly. On Linux and Windows, the route has a high metric for that; macOS
and FreeBSD have only one route per network, so there the existing one stays, but if Weft's route
is taken away later, the system's may go with it until the interface is set up again.

**DNS zones:** a machine also uses the bundle's zones without asking, those with public names too,
except for those rejected on it (see "Split DNS" above).

**Timing:** a machine polls more often than other devices (every minute with the reference
server), so changes arrive soon; `weft refresh` on the machine gets them at once. Polling costs
about 10 KB per request, most of it for the TLS handshake and post-quantum signatures: about
15 MB per day at one a minute. The device signs every request and the server checks it; the
server signs only when there is a new bundle. Raise the interval for machines on metered
connections.

### Notices

Notices are messages for the user, e.g. "New device *Pixel 9* joined your account". A device
shows each notice once, i.e. those with an `id` higher than any it has shown. A bundle carries
the newest notices; the server drops older ones.

### Networks

A certificate's networks are the networks of its addresses (each address with the host bits of
its prefix cleared), e.g. `fd00::/64` for `fd00::5/64`. The device routes them into the tunnel,
like any node. Routes are the device's own decision, though, not the server's (see Overview):
otherwise a server whose CA key was stolen could, with a certificate for `0.0.0.0/1` and
`128.0.0.0/1`, take all of the device's IPv4 traffic. So the device accepts:

- **at enrollment,** only private networks: within `fc00::/7` (unique local IPv6), `10.0.0.0/8`,
  `172.16.0.0/12`, `192.168.0.0/16` (RFC 1918) or `100.64.0.0/10` (shared, RFC 6598). The user
  can allow others (`weft enroll --allow-public-networks`) for a network that really uses public
  addresses. `weft enroll` shows the networks it got;
- **afterwards,** exactly the networks of the current certificate (as a set: the addresses in
  them may change, and their order). The server never changes them. If it has to, the device
  refuses the bundle (and the certificate runs out); the user removes the enrollment and enrolls
  again, which shows the new networks.

This keeps a server that turns malicious after enrollment from routing anything new into the
tunnel. A network that is malicious from the start can still claim a private network the device
also uses locally, e.g. its LAN's.

## Enrollment

1. The device generates a key pair, with the default signature algorithm unless configured
   otherwise.
2. It sends Enroll, signed with the new key.
3. **With an enrollment code,** the server checks the code (known, unused, not expired) and
   answers `ok` with the first bundle, or `pending` without a URL if the network requires
   approval. The code is used up either way.
4. **Without a code,** the server answers `pending`, with an enrollment ID and a URL that
   contains no secret. The user signs in (see Signing In); then the device sends Collect with the
   ID and the hand-back code, signed with the same key, and the server answers `ok` with the
   first bundle.
5. The device accepts the first bundle if it is valid (see Bundles), with these CAs:
   - With `ca` in the invite: the CA with that fingerprint; the bundle must contain it.
   - Without: the bundle's own CAs.

   The device stores the key, the bundle and the server's URL, and starts its node.

A pending enrollment expires after 30 minutes (error `expired` after that). Anyone can start
one, so a server limits how many it keeps: the reference server keeps 64 per client (an IPv4
address, or an IPv6 /64) and answers `busy` beyond, and 4096 in all. When those are reached, a new
one takes the place of one nobody signed in for yet, the oldest of whoever has the most (per IPv4
address or IPv6 /48): a few clients that fill the table lose their own enrollments, and don't
keep others from enrolling. From enough addresses, someone still can.

The key that started an enrollment is the only one that can complete it: a hand-back code is
worthless without it.

### Signing In

1. The device opens `url` in the system browser, or shows it, for a browser on this device or
   another one (`weft enroll` and `weft reauth` show it; the apps do both).
2. The server signs the user in, however it likes.
3. The server shows a **hand-back code**: 6 letters from `ACDEFHJKLMNPQRTUVWXY` (20 letters,
   without ones that are easy to confuse), valid for 10 minutes, only for this enrollment.
4. The user types the code into the device. Clients accept codes in upper or lower case, ignore
   spaces and dashes, and only take a code while the user has an enrollment in progress on that
   device.
5. After 5 wrong codes, the server cancels the enrollment.

The page that shows the code must say what it is for: "Only enter this code if you just started
setting up Weft yourself, on *name*", with the platform, and when and from which IP address (and
roughly where) the enrollment started.

**Why the user types the code.** The server could instead redirect the browser back to the
device (to `weft://` on Android and iOS, to a port on `127.0.0.1` on desktops), but then any program on
the device could start an enrollment of its own, with a key of its own, open the URL, and
receive the code. A user who is still signed in at the identity provider might not see anything
at all, and the program would get a certificate as that user. Typing the code means the user
decides, and types it into the program they started.

**Why the code goes from the browser to the device.** In the device code flow (RFC 8628), the
device shows a code that the user types into a web page. An attacker can start an enrollment and
send a victim "enter ABCDEF at weft.example.com/device": one message that needs no answer. With a
hand-back code, the victim would have to read the code back to the attacker, against the page's
explicit warning.

**Why the server hosts the page.** The protocol then doesn't depend on how users sign in; tokens
from the identity provider stay on the server; the identity provider needs only one redirect
address, the server's; and devices need no code for any identity provider.

### Approval

A server may require new devices to be approved, by an admin or by another of the user's
devices. Then it answers Enroll (with a code) or Collect (after signing in) with `pending`
without a URL, and the device sends Collect without a code every minute, until the answer is
`ok` or an error. How approval works is up to the server.

## Config Updates

Every `poll_interval` seconds, the device sends Config with its bundle's serial. The server
answers `unchanged`, or `ok` with a newer bundle, which the device checks (see Bundles), stores,
and applies like a reload: tunnels to peers that are no longer trusted are closed (see Lifecycle
in wire-format.md).

## Renewal

1. At `renew_after` (plus up to 10% of half the certificate's lifetime, at random, so that a
   network's devices don't all renew at once; plus up to 10% of `poll_interval` instead, if
   `renew_after` had passed already when the bundle came, or isn't after the bundle's `issued_at`:
   the device's clock may be behind the server's), the device generates a new key pair
   and **stores it** (next to the current
   key, which it keeps), then sends Renew with the new public key, signed with both keys.
   `renew_after` is by the server's clock: a device that knows how far its own is from it (a
   `time` error said so) renews by the server's, and one that just started asks for its
   configuration first, to find out. Until its renewal is answered, a device asks for nothing else (see
   below), so one that starts hours early, by a clock that's ahead, gets no new configuration
   in that time.
2. The server checks that the device isn't removed, that `key` is its current key, that it's
   time (`renew_after` of the current certificate, less the 5 minutes of clock difference
   allowed; otherwise the answer is `busy`, with `retry_after` until then), and, for devices
   whose user signed in, that the identity provider still accepts the user (see Users). If it
   doesn't, the answer is `reauth`.
3. The server issues a certificate for the new key (same name and addresses; groups may change,
   e.g. following the identity provider), and answers `ok` with a bundle that contains it. From
   now on, the new key is the device's current key.
4. The device checks the bundle, stores it, deletes the old key, and reloads its node. Tunnels
   are rekeyed with the new key right away.

If the answer gets lost, the device sends Renew again, with the same new key: the server answers
with a bundle that contains the same certificate (or a newer bundle that does). A device must not
send a Renew with another new key before it has the answer to the first one: since it stored the
new key before sending, it can always retry with the same one, even after a restart.

Until it has a bundle with the new key's certificate, the device **sends that Renew again
instead of any other request**, whatever answer it got in between, also when it was told to sign
in again: it sends Renew where it would otherwise poll with Config, and before it starts a
Reauth (which it sends only if the Renew was answered with `reauth`, i.e. the server didn't
renew). Only the bundle proves whether the server renewed: the other answers aren't signed, so
an interceptor can replace the `ok` with a `reauth` or an error after the server renewed. A
request signed with the old key alone would then be a conflict (see Conflicts) and remove the
device; the Renew again is the retry the server expects, and gets the bundle.

Renewing only from `renew_after` on keeps the keys a device had few: when a device is removed,
each of its keys whose certificate hasn't expired goes on everyone's blocklist, and a device
renewing in a loop (then removing itself, by using an old key) would otherwise grow every
bundle beyond what devices accept. The server keeps a device's 4 newest keys; older ones'
certificates have mostly long expired. Where one hasn't (after renewals the server asked for,
see "Changing Groups"), that key goes on the blocklist when the server drops it.

### Changing Groups

A device's groups are in its certificate. When they change (the administrator edits them, or the
identity provider reports others), the server asks the device to renew right away: the device's
next bundle has `renew_after` set to the time it's issued, and the server accepts a Renew before
the current certificate's `renew_after`. The new certificate has the new groups. The device's key
from before the change goes on everyone else's blocklist one `poll_interval` after the change
(not in the device's own bundle), whether the device renewed by then or not: its certificate
still has the old groups. So do the device's earlier keys whose certificates haven't expired: a
certificate is renewed halfway through its lifetime, so the one before it is still valid, and has
the old groups too. A device that couldn't renew by then can't reach its peers until it
does. Such keys stay on the blocklist until their certificates expire.

The same goes for a device's hostnames, except that the old key is only blocked if the device
lost one: a certificate that merely lacks a new name does no harm.

Renewal doesn't depend on the certificate: a device whose certificate expired (e.g. a phone that
was off for weeks) renews like any other, as long as the identity provider still accepts its user.
The certificate's expiry only limits how long peers accept a certificate whose device stopped
renewing.

### Why the key changes

Tunnels use ephemeral key exchanges, so the device's key only signs: a stolen key decrypts
nothing. But the key also renews the certificate. If it stayed the same, a copy of it could renew
forever, alongside the real device, and nobody would notice. With a new key at every renewal,
each key renews only once: if the real device and someone else both continue, whoever comes
second uses a key that was already replaced, and the server notices (see Conflicts). Old copies
of a key are worthless after the next renewal. This protects against a key copied once, not
against an attacker who keeps control of the device and takes every new key too.

### Conflicts

The server keeps the fingerprints of every key a device ever had. Any request signed with a key
that was replaced is a **conflict**, except a retry of the Renew that replaced it: a Renew with
the same new key, which only the device that made that key can sign. On a conflict, the server removes the device: its certificates
go on the blocklist, its user and the admin are alerted (a notice on the user's other devices,
and the audit log, with the key and the address the request came from: "An old key of *laptop*
was used: a restored backup, or a stolen key"), and every request from it is answered `removed`.

Only a fresh request counts as a conflict: one whose `challenge` the server issued at most 5
minutes ago, and after the device's last renewal (it puts a new one into every answer: its time and a MAC over it, with a key of its
own, so it keeps no state). Without one, the server answers `challenge` and removes nothing; a
device that really has the old key retries with the challenge, and is removed. `time` can't prove
freshness here: the device learns the server's time from `time` errors, which aren't
authenticated, so someone who intercepted its TLS once could have it sign a request dated weeks
ahead, keep it, and replay it after the next renewal to remove the device. With challenges, such a
copy is worthless after 5 minutes, and a request held back during a renewal is worthless once the
renewal is through. Devices that don't send challenges can't be removed for a
conflict anymore: their old keys are just refused.

A device restored from a backup is such a conflict, and has to enroll again. Clients keep their
key out of backups where they can (the Android app turns backups off, the iOS app's key stays on its device); the documentation tells
users of the `weft` command to leave its state directory out of backups, or to expect to enroll
again after restoring one.

## Users

Devices enrolled by signing in belong to a user. For them, the server checks at every Renew (and
may check at every Config) whether the identity provider still accepts the user, e.g. for OIDC:
userinfo with the stored access token, after refreshing it if needed. If it doesn't, the server
answers `reauth`. How long that takes is up to the identity provider: how long its tokens last,
and whether it issues refresh tokens.

Devices enrolled with an enrollment code have no user; the server decides how long they may
renew.

## Signing In Again

1. Renew or Config is answered with `reauth`.
2. The device keeps working with its current certificate, and tells the user: a notification in
   the apps, the log elsewhere.
3. When the user wants to, the device sends Reauth; the answer is `pending`, and the user signs
   in as at enrollment (see Signing In). Collect is signed with the device's current key, and
   the answer is a bundle. Nothing new is enrolled, and the key stays the same.
4. If nobody signs in, the device can't renew, and its certificate eventually expires: it says it
   was signed out.

`reauth` isn't signed, so an interceptor can make one up. A device that got one doesn't renew
before the server's answers say otherwise: a bundle, or `unchanged` to a Config.

Signing in again is tied to the device's key: only the device itself can do it. The server
should check that the same user signed in as before.

It is also per device. Once the user has to sign in again, every device of theirs has to,
including those that didn't ask meanwhile, and only each device's own Reauth lets it back in.
The user signing in for anything else (enrolling another device, or a link someone sent them)
doesn't: otherwise a stolen device would be back as soon as its owner signed in anywhere.

## Alerts

Enrolling a device is rare, so every enrollment is worth an alert. Stolen sign-in credentials can
only be used to enroll a new device, so this is where they show.

- **The user's other devices** get a notice in their next bundles ("New device *Pixel 9* joined
  your account"). Bundles are signed, so an interceptor can't fake or remove the notice.
- **Email**, if the server is set up for it, to the address the identity provider gives for the
  user, if the identity provider says it's verified. That's the only channel for a user's first
  device.
- **The admin** sees every enrollment in an audit log, with the enrollment code or sign-in it
  used.

## Removal and CA Rotation

- **Removing a device** (or a user's devices): the server stops renewing, puts the device's
  certificates (or keys) on the blocklist of every other device's next bundle, and answers the
  device's own next request with `removed`. Other devices drop it within their poll interval.
- **Rotating the CA:** bundles list both CAs for a while, then the server renews every
  certificate under the new one, as the devices renew, and signs bundles with it. Once every
  device has a bundle from the new CA, bundles drop the old one.

## Timing

| Value | Recommended |
|-------|-------------|
| `poll_interval` | 1 hour, 1 minute for machines; clients treat values below 60 seconds as 60 |
| Bundle lifetime (`expires` − `issued_at`) | 3 days |
| `renew_after` | half the certificate's lifetime; the time the bundle is issued, when the groups changed |
| Pending enrollment | 30 minutes |
| Hand-back code | 10 minutes, 5 tries |

Clients add up to 10% random delay to every poll and renewal, so that devices that started
together don't stay in step. After a transport error or an error answer, they retry after 1
minute, doubling up to the poll interval (but at most 1 hour), with the same random delay.
After starting, the first poll comes within a minute. A user can make a device poll at once
(`weft refresh`, "Check for updates" in the apps), at most once a minute and not while
it backs off after errors: the request is the same as a scheduled one.
