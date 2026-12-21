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

In a new directory, get the compose file, and put your domain in it (twice: Caddy's, and where
devices reach the lighthouse):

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
lighthouse, `NET_ADMIN` and `IPC_LOCK` for the lighthouse's TUN device and its locked memory, its
state in the volume `weft-state`) and `caddy` (its certificates in `caddy-data`). The server's
options are environment variables in the file; [enrollment-server.md](enrollment-server.md) has
all of them.

## Setting the Network Up

Sign in to the web interface with a one-time link, made on the server's machine:

```
docker compose exec weft /weft-server login --name alice
```

It prints a path, `/admin/login#...` (before the setup, the server doesn't know its domain yet):
open it at your domain, `https://weft.your-domain.org/admin/login#...`, within 15 minutes, and
press "Sign in". The name is for the audit log.

The first page asks for:

- the network's name, which becomes the name of its CA;
- the server's URL, as devices reach it (your domain, already filled in);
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
certificate. Then a configuration, e.g. `/etc/weft/home/config.toml`:

```toml
listen = "[::]:4242"
enrollment = "/var/lib/weft"

# what other devices may reach on this one, by their groups; here pings from anyone
[[inbound]]
proto = "icmp"
```

and run it, e.g. with systemd: `systemctl enable --now weft@home` (see
[configuration.md](configuration.md) for the settings, the firewall rules in particular). On
Android, the app takes the invite as a link or pasted in.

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
