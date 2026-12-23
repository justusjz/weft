# Weft

<p class="lead">Weft is an overlay network with a post-quantum handshake. It connects machines
wherever they are (in different clouds and data centres, behind NATs, on a laptop on someone
else's Wi-Fi) into one private network, where every packet between two nodes is encrypted and
authenticated end to end.</p>

<div class="note" markdown="1">

**Weft is young.** It's before 1.0, and it hasn't had an independent security review yet. It's
robust in most areas already, though: the handshake is proven secure in a symbolic
[Tamarin model](https://github.com/justusjz/weft/blob/main/verification/weft.spthy) (secrecy of
the keys, agreement between both sides, no downgrades), the code that handles what peers send is
fuzzed, it has been through several security reviews of our own, and it runs in production in a
few places. The protocol is [documented in full](wire-format.md), so you can judge for yourself
whether it fits what you need.

</div>

## Getting Started

The easiest way to a network is Weft's enrollment server, in Docker: it holds the network's CA,
runs its lighthouse, and has a web interface where you invite devices. Each device enrolls with
an invite and renews its certificate by itself. On a machine with a domain name:

```
curl -O https://weft.nefario.dev/compose/compose.yaml
sed -i 's/weft.example.com/weft.your-domain.org/' compose.yaml
(umask 077; head -c 32 /dev/urandom | base64 > server.secret)
docker compose up -d
docker compose logs weft     # a link to the web interface, to set the network up
```

The [quick start](quick-start.md) has the details, and how devices join.

## How It Works

Every node has a certificate: it names the node's addresses in the overlay and the groups it
belongs to, and is signed by the network's certificate authority (or, in small networks without
a CA, trusted by its ID, as with WireGuard keys). Two nodes that want to talk run a handshake,
check each other's certificates, and set up an encrypted tunnel, directly between them.

To find each other, nodes ask *lighthouses*, nodes at known addresses that keep track of where
everyone else is. Nodes behind NATs punch holes to reach each other directly; where that fails
(symmetric NATs, strict firewalls), traffic goes through a *relay*, and back to a direct path as
soon as there is one. On top, each node runs a stateful firewall whose rules name certificate
groups ("admins may reach port 22"), not IP addresses.

If you know [Nebula](https://github.com/slackhq/nebula), this is its model.

## Why Weft

- **Post-quantum, now.** The handshake combines ML-KEM-1024 with P-384 for key exchange, and
  ML-DSA-65 with P-384 for signatures. Traffic recorded today stays confidential once quantum
  computers can break elliptic curves ("harvest now, decrypt later"), and authentication holds
  up then, too. Both halves are hybrid: an attacker has to break both algorithms.
- **Conservative options.** Networks that don't want to rely on structured lattices, on lattices
  at all, or on 256-bit curves can choose larger or more conservative algorithms: ML-KEM-1024,
  eFrodoKEM, HQC, Streamlined NTRU Prime, SLH-DSA and P-384 (see
  [Algorithms](wire-format.md#algorithms)). An optional pre-shared key for the whole network
  hedges against broken public-key cryptography altogether.
- **Fast.** The data plane is multithreaded, and spreads even a single TCP connection across
  cores, with GSO/GRO on both sides: about 20 Gbit/s for one connection between two nodes on the
  same machine. Your network will be the limit before Weft is, in most cases.
- **Defence in depth.** The running node is a separate process with hardly any capabilities, in
  a sandbox (Landlock and seccomp on Linux) where it can't open files or start programs. Its memory
  is locked, so keys don't end up in swap, and kept out of core dumps. The CA key is encrypted
  with a passphrase. Certificates can be blocked even while a CA still vouches for them.
- **Simple to run.** A single static binary and one TOML file per node. Configuration, firewall
  rules, certificates and CAs reload without a restart, closing tunnels to peers that aren't
  trusted anymore. There's also a Docker image built from scratch.
- **Open.** Apache-2.0, with the [protocol specified](wire-format.md) down to the byte, so you
  can check what it does, and build on it.

## Use Cases

- **A mesh between servers** across clouds, regions and data centres, where services talk over
  the overlay and the firewall decides by group which may reach which.
- **Site to site:** a node on a LAN serves it to the rest of the network
  ([external routes](configuration.md#external-routes)), so that offices, labs or a home
  network are reachable without a VPN concentrator.
- **Servers and gateways managed from one place:** enrolled as machines, their firewall rules and
  routes come from the enrollment server's web interface
  ([machines](enrollment-server.md#machines)); people's own devices keep deciding for themselves.
- **Remote access** for admins and staff to servers and internal networks, through NATs on both
  sides, including from Android phones.
- **A small personal VPN** without a CA: laptop, phone and home server, each trusting the others
  by ID (see [Without a CA](configuration.md#without-a-ca)).
- **Data that has to stay confidential for a long time**, where a key exchange that a future
  quantum computer can break isn't acceptable today.
- **The basis for a product.** Weft is a data plane and a protocol, not a service: a company can
  build provisioning, enrollment, a management UI or a managed offering on top of it, and keep
  its own control over all of it. See below.

## What It Can Replace

**Nebula.** Weft covers what Nebula is used for: a CA, certificates with groups, lighthouses,
hole punching, relays and a group-based firewall. It adds a post-quantum handshake in a release
today (Nebula has one on its main branch, but not yet in a release, as of December 2026), the
conservative algorithm choices, the sandbox, and a data plane that spreads single connections
across cores. In exchange, Nebula has years of production use at large scale behind it,
runs on more platforms (including iOS and FreeBSD), and has a commercial managed version. Weft
doesn't speak Nebula's protocol, and Nebula certificates don't work with it.

**WireGuard**, where you'd otherwise script a mesh of WireGuard peers. Weft can work like
WireGuard (keys trusted by ID, fixed endpoints, no CA), and adds what WireGuard leaves out on
purpose: finding peers, NAT traversal, relays, a firewall by identity, and certificates for
networks too large to list every peer on every node. WireGuard, on the other hand, is in the Linux
kernel and on every platform, its protocol has been formally analysed, it's a fraction of Weft's
size, and it's far more mature. Its key exchange isn't post-quantum, though a pre-shared key can
add that (for example with Rosenpass).

## What It Isn't

Weft isn't a managed service like Tailscale, ZeroTier or NetBird, and doesn't try to be one.
There's no login with your identity provider, no admin console, no DNS names for peers, no
automatic key distribution and no iOS app. You run the CA, sign the certificates, and get
configuration files to your nodes yourself, with whatever tooling you already use (or a product
built on Weft does it for you). If you want a network that people join by signing in, those
services do that well, and Weft won't replace them.

What Weft offers instead is a small set of parts that you control fully: no coordination server
that has to stay up, no third party that sees your network's membership, and a documented
protocol. That makes it a good fit for specific setups, like the ones above, and a
foundation for more: enrollment, issuing certificates, signed configuration and management are
things to build on top, and Weft's
[configuration](configuration.md) and local API (for reloading) are the interface to do it.

## Comparison

A rough overview, as of December 2026. The details change over time, so check the projects
themselves before deciding.

| | Weft | Nebula | WireGuard | Tailscale and similar |
|---|---|---|---|---|
| Trust | CA with groups, or keys by ID | CA with groups | Keys by ID | Coordination server, SSO |
| Post-quantum handshake | Yes: hybrid key exchange and signatures | Not released yet (hybrid key exchange and signatures on the main branch) | No; a PSK (e.g. from Rosenpass) can add post-quantum confidentiality | Tailscale: hybrid key exchange (ML-KEM-768, since 1.106); authentication still classical |
| Finding peers, NAT traversal | Lighthouses, hole punching, relays | Lighthouses, hole punching, relays | None | Coordination server, relays |
| Firewall | Stateful, by group or prefix | Stateful, by group or prefix | None (use the host's) | Central ACLs |
| DNS for peers | No | Lighthouses (basic) | No | Yes |
| Runs on | Linux; Windows, macOS and FreeBSD (experimental); Android | Linux, macOS, Windows, FreeBSD, iOS, Android | Everywhere, in the kernel on Linux | Everywhere |
| Self-hosted | Fully | Fully | Fully | Partly (e.g. with Headscale) |
| Maturity | Young: Tamarin model, fuzzing, own reviews; no independent review yet | Mature, in large deployments | Very mature, formally analysed | Mature |

## Documentation

- [Quick start](quick-start.md): a network with the enrollment server, in Docker.
- [Enrollment server](enrollment-server.md): its options, the web interface, OIDC, and running
  more than one replica.
- The [README](https://github.com/justusjz/weft#readme): downloading or building Weft, and
  setting a network up by hand, without the enrollment server: create a CA, generate keys, sign
  certificates and run nodes.
- [Configuration](configuration.md): every setting, the firewall, lighthouses, relays,
  external routes, reloading and logs.
- [Wire Format and Protocol](wire-format.md): the handshake, the algorithms, data packets,
  relays and path MTU discovery, and the reasoning behind them.
- [Security policy](SECURITY.md): how to report a
  vulnerability.
- [Planned breaking changes](breaking-changes.md): what the next breaking release will change,
  so that you can prepare.
