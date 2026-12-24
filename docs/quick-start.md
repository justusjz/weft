# Quick Start

This sets up a network with Weft's enrollment server, in Docker: the server holds the network's
CA, signs the devices' certificates, and runs the network's lighthouse (and relay). You set the
network up and invite devices in its web interface; each device enrolls with an invite, and
keeps its certificate up to date by itself. Caddy, in front of the server, gets a TLS
certificate from Let's Encrypt.

You need:

- A Linux machine with a public IP address, Docker and Docker Compose, e.g. a small VPS.
- A domain name for it (an `A` and/or `AAAA` record), e.g. `weft.example.com`.
- These ports open in its firewall: TCP 80 and 443 (the web interface and the enrollment
  protocol; 80 for Let's Encrypt and redirects), UDP 443 (HTTP/3) and UDP 4242 (the lighthouse).

## The Server

In a new directory, get the compose file, and put your domain in it (three times: Caddy's, the
server's URL, and where devices reach the lighthouse):

```
mkdir weft && cd weft
curl -O https://weft.nefario.dev/compose/compose.yaml
sed -i 's/weft.example.com/weft.your-domain.org/' compose.yaml
```

Make the secret that encrypts the CA key in the database, and start:

```
(umask 077; head -c 32 /dev/urandom | base64 > server.secret)
docker compose up -d
```

Keep `server.secret` with the backups, but apart from the database: without it, the database
is of no use (see "State and Audit Log" in [enrollment-server.md](enrollment-server.md)).

[compose.yaml](compose/compose.yaml) runs two containers: `weft` (the enrollment server with the
lighthouse, with no capabilities but `NET_ADMIN` and `IPC_LOCK` for the lighthouse's TUN device and
its locked memory, and `DAC_READ_SEARCH` to read `server.secret` whoever made it; its state in the
volume `weft-state`) and `caddy` (its certificates in `caddy-data`). The server's
options are environment variables in the file; [enrollment-server.md](enrollment-server.md) has
all of them.

### IPv6

The compose file gives its network IPv6 (`enable_ipv6`), which needs Docker 27 or later. Without
it, Docker hands the lighthouse packets that come over IPv6 through a proxy process, and the
lighthouse sees the proxy's address instead of the device's: devices then can't connect to each
other directly, only through the relay. `weft status` on a device shows what the lighthouse sees
(`seen as`): its public address, not one of Docker's (`172.x.x.x`).

### Into an Existing Compose File

With other services in a compose file of your own, copy the `weft` service, the secret
`server.secret` and the volume `weft-state` over, all of it: the lighthouse doesn't start
without `cap_add` (`NET_ADMIN`, `IPC_LOCK`) and `devices` (`/dev/net/tun`), and its port
(`4242/udp`) must be published. Then:

- An existing reverse proxy takes Caddy's place: it forwards HTTPS for your domain to
  `weft:8080`, and sets `X-Forwarded-For` (`WEFT_SERVER_FORWARDED`). Don't publish port 8080.
- The network that carries the lighthouse's UDP port needs IPv6 (see above). If the container is
  in more than one network, that's the one Docker routes it through by default: with Docker 28
  or later, give it the highest `gw_priority`, e.g.

  ```yaml
  services:
    weft:
      networks:
        weft:
          gw_priority: 1
        proxy: {}
  networks:
    weft:
      enable_ipv6: true
    proxy:            # e.g. your reverse proxy's network
      external: true
  ```

## Setting the Network Up

Until the network is set up, the server logs a one-time link to its web interface:

```
docker compose logs weft
```

Open the link (`https://weft.your-domain.org/admin/login#...`) within 15 minutes, and press
"Sign in". If it ran out, make another one, with your name for the audit log:

```
docker compose exec weft /weft-server login --name alice
```

The first page asks for:

- the network's name, which becomes the name of its CA;
- the network's address ranges: random private ones are suggested (an IPv6 /64 and an IPv4 /24),
  which usually don't collide with anything else; keep them unless you have a reason not to.

The server makes the CA then, and starts the lighthouse.

## Adding Devices

In the web interface, "Invite" makes an invite for one device: its name, its groups (for firewall
rules, e.g. `admins`), and how long the invite is valid. Give the invite to whoever sets the device
up; it's valid once.

On a Linux, macOS, Windows or FreeBSD device, install Weft (see the
[releases](https://github.com/justusjz/weft/releases)), and enroll, as root:

```
weft enroll
```

It asks for the invite, shows the server and the CA, makes the device's key, and gets its
certificate. Then it asks for a name for the network on this device (`home`, say), and writes
its configuration, `/var/lib/weft/home/config.toml`. Have a look: that's where firewall rules go,
what other devices may reach on this one, by their groups (pings are allowed by default), e.g.
SSH from admins:

```toml
[[inbound]]
proto = "tcp"
port = 22
groups = ["admins"]
```

Then start it, with systemd: `systemctl enable --now weft@home` (elsewhere `weft run --network
home`; see [configuration.md](configuration.md) for the settings, the firewall rules in
particular).

On Android, scan the invite's QR code with the camera (it opens the server's join page, which opens
the app), or paste the invite in the app.

The device asks the server for news about once an hour, renews its certificate on its own, and
finds the other devices through the lighthouse. The web interface lists the devices, removes them
(they stop at their next poll, and every other device blocks them), changes their groups, and
shows the audit log.

## Updating

```
docker compose pull && docker compose up -d
```

The compose file names a minor version (`ghcr.io/justusjz/weft-server:0.3`): it gets its fixes, not the
next breaking release. For that, read the release notes first, then change the tag.
