# Weft for iOS

A VPN app that runs a Weft node on an iPhone or iPad, with what the Android
app has: importing profiles, joining a network with an invite, renewing and
signing in again, deciding on a network's routes and DNS zones, its notices, and split
DNS. Needs iOS 17 or newer.

**Nobody has run it on a device yet**, and it isn't published: Apple only
lets organizations publish VPN apps, and only paid developer accounts sign
packet tunnels. What has been checked, and what hasn't, is under "Tests".

- `App/`: the app (SwiftUI).
- `Tunnel/`: the packet tunnel extension, a process of its own, which runs
  the node. The system starts it, also without the app.
- `Shared/`: what both use: Weft's functions for Swift, the profiles, the
  enrollment's events.
- `native/`: the bridge, a Rust library with a C interface
  (`native/include/weft.h`) on top of the `weft` crate.
- `project.yml`, `Config.xcconfig`: the Xcode project, and who publishes it.

## How it works

**Packets** go through `NEPacketTunnelFlow`, the only supported way: the
extension copies them between it and one end of a socket pair, whose other
end is the node's TUN device. iOS ends an extension that takes more than
about 50 MiB, so the node's buffers are smaller there (`SMALL` in
`src/node/instance.rs`).

**DNS**: with `[dns] resolver` (on by itself if an enrolled profile's network has
zones), the names in
the zones of `[[dns.forward]]`, the profile's or the network's, go to Weft's
resolver, and only those: the system asks the network's DNS servers for all
other names, as without a VPN, also with a default route through Weft. What
a zone's servers don't know, Weft asks the system, bound to the network's
interface. See "DNS Resolver" in docs/configuration.md.

**Profiles** are files in the app group's directory, encrypted with a key in
the keychain that never leaves the device. After the device starts, they
can't be read until it's unlocked once.

**Enrollment**: whichever process runs an enrolled profile's enrollment
thread claims the profile first, and only the last one to do so can change
its state. That's the extension while it runs, else the app, for signing in
again and "Check for updates". While the VPN is off, nothing renews the
certificate; connecting with an expired one waits up to 45 seconds for a new
one. iOS itself checks the enrollment server's TLS certificate.

**Connect On Demand** takes the place of Android's always-on VPN: iOS
connects by itself, and again after an interruption. "Disconnect" in the app
turns it off; in the Settings app, it has to be turned off there. If it's on
for a profile that can't connect (e.g. a removed device), iOS keeps trying.

A bug in Weft (a panic) ends the process it happens in. Weft writes why to a
file first, which the app shows. The log is in the system's (subsystem
`dev.nefario.weft`, in Console on a Mac).

## Building

On a Mac with Xcode 16 or newer, [XcodeGen](https://github.com/yonaskolb/XcodeGen)
and Rust:

```
rustup target add aarch64-apple-ios aarch64-apple-ios-sim   # Intel: x86_64-apple-ios
cd ios
xcodegen
open Weft.xcodeproj
```

Xcode builds the Rust library itself (`native/build.sh`). In the Simulator,
the app runs, but can't connect: there are no packet tunnels there.

## Publishing

1. An organization's membership in the Apple Developer Program: the App
   Review Guidelines (5.4) only allow VPN apps from organizations.
2. Choose a bundle ID, and put it and the team into `Local.xcconfig` (see
   `Config.xcconfig`).
3. In the developer account, register the app's bundle ID, the same with
   `.tunnel` for the extension, and the app group (`group.` and the app's
   bundle ID); both bundle IDs get the capabilities App Groups and Network
   Extensions (packet tunnel). With automatic signing, Xcode does this.
4. Try it on devices, first of all what's listed below.
5. Raise `CURRENT_PROJECT_VERSION` in `project.yml` for every upload; the
   version is Weft's.
6. Decide on export compliance: Weft encrypts with its own protocol, made of
   standard algorithms. This is a legal question for the publisher, so the
   app says nothing about it (`ITSAppUsesNonExemptEncryption`), and App Store
   Connect asks at each upload.
7. The App Store wants a privacy policy. The app collects nothing and
   contacts nobody but the network's nodes and its enrollment server
   (`App/PrivacyInfo.xcprivacy` says so).

## Tests

- `native/test.sh` (Linux): the bridge, with two nodes and with a real
  enrollment server.
- `typecheck/rust.sh` (Linux): compiles the Rust code for iOS, without
  Apple's SDK, linking, or the C code in it.
- `typecheck/swift.sh` (Linux): compiles the app and the extension against
  stubs of Apple's frameworks, written from their documentation, and runs
  the extension with real nodes and a real enrollment server: connecting,
  packets, connecting again, stopping, renewing an expired certificate.
- `cargo test` in `native/` (Mac): the bridge on Apple's kernel.
- `test.sh` (Mac): builds the app for devices, runs the tests in the
  Simulator, and sees that the app starts there.

CI runs them all for changes that affect the app (`.github/workflows/ios.yml`).

To try on a device, as nothing above covers it:

- **DNS fallback**: whether a question bound to the network's interface
  (`Tunnel/SystemResolver.swift`) really stays out of the tunnel's DNS
  settings, rather than coming back to Weft in a loop; also on cellular, and
  with encrypted DNS.
- That names in the zones reach Weft's resolver, and others don't.
- The extension's memory under load (Xcode's memory gauge): below 50 MiB.
- Networks with only IPv6 (NAT64), which App Review tests with: peers and
  servers given as IPv4 addresses aren't translated by Weft, and probably
  can't be reached there; host names may work.
- Changing between Wi-Fi and cellular, and waking up after a longer sleep.
- Connect On Demand, also right after the device starts.
- The profiles' key in the keychain, shared through the app group.
- Joining and signing in in Safari, and `weft://` links.
- The battery: a profile with lighthouses reports every `report_interval`
  seconds (10 by default).
