# The Desktop App

`weft-desktop` is a window and an icon in the panel for the networks of a computer with Linux, macOS,
Windows or FreeBSD: join a network with an invite, connect and disconnect it, see its devices, and
decide which of its routes, names and segments to use and what gets through the firewall. It does the
same as the Android app, except that several networks can be connected at the same time.

![The window: the networks on the left, one of them with its offers, addresses and devices on the right](assets/desktop.png)

The app has no rights of its own. It asks a small service, `weft service run`, which runs as root (on
Windows as SYSTEM) and decides what the user may do.

The networks are the ones of the command line: `weft enroll` and the app see each other's, in
`/var/lib/weft` (Windows: `C:\ProgramData\weft`) and `/etc/weft`.

## Installing It

**Linux:** the package `weft-vpn-desktop` (.deb or .rpm), beside `weft-vpn`. From the source, on any
distribution with systemd:

```sh
cargo build --release
cargo build --release --manifest-path desktop/Cargo.toml
sudo desktop/linux/install.sh
```

The window opens with X11 and Wayland and needs OpenGL. The icon in the panel is a StatusNotifierItem:
KDE, Xfce, Cinnamon and others show it, GNOME with the extension "AppIndicator and KStatusNotifierItem
Support" (Ubuntu has it already). Without one, there are still the window and the notifications. The
icon starts with the session, from `/etc/xdg/autostart/dev.nefario.weft.tray.desktop`; turn it off in
the desktop's settings, or for one user with a file of that name in `~/.config/autostart` that contains
`Hidden=true`.

**macOS:** `desktop/macos/package.sh` builds an installer, which puts the app into `/Applications` and
`weft` into `/Library/Application Support/Weft`, and starts the service. **Windows:** `desktop/windows/install.ps1` puts `weft.exe` and `weft-desktop.exe`
from its own directory into `C:\Program Files\Weft` and installs the service. Neither is signed. The
service must be in a place only administrators can write to, and refuses to be installed elsewhere.

**FreeBSD:** build it as on Linux (without `install.sh`), and run `weft service run` as root.

Links with invites (`weft://…`) open the app on Linux and Windows. On macOS, paste the invite.
If the window is open already, the link goes to it, over a socket (Windows: a named pipe) that only
the same user can open; a join that was waiting for a sign-in there is cancelled for the new one.

## Who May Do What

| | Use | Manage | Administer |
|---|---|---|---|
| | see the networks and their devices, connect and disconnect, sign in again, read the log | join and leave, rename, routes, names and segments, firewall rules | import a configuration |
| root, programs run as administrator | yes | yes | yes |
| users allowed with `weft service allow` | yes | yes | Linux: with an administrator's password |
| who is logged in at the computer | yes | Linux: with an administrator's password | Linux: with an administrator's password |
| everyone else (e.g. over SSH) | Linux: with an administrator's password | Linux: with an administrator's password | Linux: with an administrator's password |

So whoever sits at the computer can turn a network on and off, as with Wi-Fi, but which networks there
are, and what they may do, is an administrator's decision. For a computer that only you use:

```sh
sudo weft service allow          # you: whoever ran sudo
sudo weft service allow alice    # or someone else
sudo weft service users          # who may
sudo weft service deny alice
```

Such a user can join a network whose routes take over the computer's traffic, or open its ports: only
allow those you'd trust with that. They still can't read a network's key, or import a configuration
(which can name any file on the computer).

On Linux, polkit decides about everyone else, with the actions `dev.nefario.weft.use`,
`dev.nefario.weft.manage` and `dev.nefario.weft.administer`; an administrator's password counts for a
few minutes, except for importing. Rules in `/etc/polkit-1/rules.d` change that, e.g. to let the group `vpn` manage networks:

```js
polkit.addRule(function(action, subject) {
  if (action.id == "dev.nefario.weft.manage" && subject.isInGroup("vpn")) return polkit.Result.YES;
});
```

On macOS and Windows, "Unlock" in the app asks for an administrator once, and allows the user from then
on (`weft service allow`). On FreeBSD, and on Linux without polkit, only root and allowed users may use
the app.

## What the Service Does

With systemd, a connected network is the unit `weft@<name>`, as on the command line: connecting enables
and starts it, so it's connected again when the computer starts, before anyone logs in; disconnecting
stops and disables it. The networks don't depend on the service, and stay connected while it restarts or
after the app is removed.

Elsewhere, connected networks are processes of the service's, started again five seconds after they
fail, and when the service starts.

It listens on `/run/weft-service/service.sock` (macOS and FreeBSD: `/var/run/…`), or the named pipe
`\\.\pipe\weft-service`, where every user of the computer can connect; who they are comes from the
operating system. Requests and answers are lines of JSON (see `src/service/api.rs`). It keeps its own
settings (the allowed users, names of networks) in `/var/lib/weft/*.json`.

## Trying It

`weft-desktop --demo` shows the app with a few networks that only exist in it. The tests in
`desktop/src/app_tests.rs` use the same, and draw screenshots with `WEFT_SCREENSHOTS=<directory>`.
`scripts/e2e/service.sh` and `scripts/e2e/service_system.py` test the service with real networks.
