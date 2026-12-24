# Weft for Android

A VPN app that runs a Weft node on the phone: import a profile (a Weft
configuration with its certificate, key and CA inline), connect, and the VPN
keeps running in the background, also as Android's always-on VPN. Needs
Android 10 or newer.

- `app/`: the app (Kotlin, Compose). The VPN service runs in a process of its
  own, and excludes the app itself from the VPN, so Weft's own packets go
  over the underlying network.
- `native/`: the JNI bridge, a Rust library on top of the `weft` crate.

A bug in Weft (a panic) ends the process it happens in, the app's or the
VPN service's, at once. Before that, Weft writes why to a file in the app's
private storage, and the app shows it, at its next start or, for the VPN
service, right away, for the user to copy into a bug report; the same goes
to logcat (tag `weft`).

## Profiles

A profile is an ordinary Weft configuration, with `certificate`, `key`, `ca`
(and `psk`, if any) inline, and whatever `[hosts]`, `lighthouses` and rules
the phone needs. The app stores it encrypted with a key in the Android
Keystore. The TUN device gets the certificate's addresses, and routes to
their networks and to the configured `routes`.

With `lighthouses`, the phone reports to them every `report_interval`
seconds (10 by default), which keeps it reachable for other nodes while it's
awake, at the cost of waking the radio that often. A phone that only connects
out can set `report_interval = 0`: it still finds its peers through the
lighthouses, but sends nothing while idle. Android suspends the phone in deep
sleep either way; connections from the phone work again right after it wakes,
on whatever network it's on then.

A profile is listed by its name: an enrolled one's is the network's (its
CA's name, as the server's setup gave it), an imported one's the
certificate's. "Rename" in its menu (⋮) changes it, only on the phone.
Choosing another profile while connected switches to it. The Quick Settings
tile connects to the chosen profile and disconnects; a long press on it
opens the app, to choose another.

Host names in `[hosts]` are resolved with the DNS servers of the network the
phone is on, unless the profile sets `dns_servers`.

With `[dns] resolver = true`, Weft is the phone's DNS resolver while connected
(see "DNS Resolver" in docs/configuration.md): apps going through the VPN ask
Weft, which asks the resolvers of the network the phone is on.

## Joining a network

With an enrollment server (see docs/enrollment-server.md), "Join a network"
takes an invite (`weft://enroll?...` or a join link, `https://.../join#...`,
pasted, or opened as a link; a QR code of an invite opens the server's join
page, which opens the app). The app
shows the server and the CA's fingerprint for the user to confirm, then
enrolls with the invite's code (the device's name comes from the server: the
invite's, or one it makes for a user who signs in), or has the user sign in in a browser (on
the phone or elsewhere) and type in the code the page shows. Any app can
claim `weft://` links: send invites with codes only to the person they're
for.

An enrolled profile starts without firewall rules (everything outbound, inbound
only replies and pings); "Firewall" in a profile's menu adds and removes inbound ones, e.g. TCP
53317 to receive files with LocalSend (`src/node/inbound.rs`). If it joined as a machine, which the
app asks about if the invite is for one, the server adds inbound rules, and
its routes, DNS zones and segments are used without asking (see "Machines" in docs/enrollment.md).
Its certificate, CAs, lighthouses and relays come from the server. The app keeps the enrollment's state encrypted like profiles, and
the VPN service owns its enrollment thread: while connected, it polls the
server, renews the certificate (with a new key) and reloads; the server's
notices come as notifications and are listed under "Details". A profile
whose certificate expired while the VPN was off waits for a new one when
connecting. When the server wants the user to sign in again, a
notification says so; "Sign in again" under "Details" does it, connected or
not. A device the server removed stops, and can't connect anymore.

"Block connections without VPN" in Android's VPN settings blocks everything
that doesn't go through the VPN: with a profile that only routes some
networks, the phone has no other internet access. Use it only with a full
tunnel (routes for `0.0.0.0/0` and `::/0` through a gateway).

With a full tunnel, turn it on (with "Always-on VPN") if nothing may go past
the network: the app connects again by itself, with a new VPN, when the
network changes what the VPN needs (addresses or routes from the server, a
route or zone accepted or rejected, a firewall rule, another profile), and
when Weft ends by a fault, the VPN is off. Between the old VPN and the new
one, and after such an end, Android sends everything through the underlying
network, unless that setting blocks it.

## Building

Needs the Android SDK (with the NDK), a JDK 17 and Rust with the targets
`aarch64-linux-android` and `x86_64-linux-android`:

    ./gradlew assembleDebug      # app/build/outputs/apk/debug/app-debug.apk
    ./gradlew assembleRelease    # app/build/outputs/apk/release/app-release-unsigned.apk

Gradle checks every plugin and library it downloads against the SHA-256 in
`gradle/verification-metadata.xml` (Gradle's dependency verification), also
in the release job, which holds the signing keys. After changing a version,
add the new ones, from an empty Gradle home so
that nothing a warm cache skips is missed, and review the diff:

    GRADLE_USER_HOME=$(mktemp -d) ./gradlew --write-verification-metadata sha256 \
        assembleRelease assembleDebug

Local release builds are always unsigned: signed releases are only built in
CI (below). For a device, use the debug build, or sign a local release build
with a key of your own (`apksigner sign --ks ...`).

Updates must be signed with the same key as the installed app.

Releases on GitHub carry a release APK built and signed by
`.github/workflows/release.yml`, with hybrid keys: Android 17 and newer check
an RSA-4096 and an ML-DSA-87 signature (APK Signature Scheme v3.2), older
versions an RSA-4096 signature of the original key, from which the two
hybrid keys are rotated. Gradle can't sign that way, so the workflow builds
the APK unsigned and signs it with `apksigner` (build tools 37.0.0 or newer).

The keys are made once, by hand (keytool from JDK 24 or newer, for ML-DSA),
into one PKCS12 keystore with the aliases the workflow expects:

    for alias in weft weft-classical; do
        keytool -genkeypair -keystore release.p12 -storetype PKCS12 \
            -alias $alias -keyalg RSA -keysize 4096 -validity 10000 \
            -dname "CN=Weft $alias"
    done
    keytool -genkeypair -keystore release.p12 -storetype PKCS12 \
        -alias weft-pqc -keyalg ML-DSA-87 -validity 10000 -dname "CN=Weft weft-pqc"

Then the rotations from the original key to the two hybrid keys, which are
public and go into the repository:

    ks="--ks release.p12 --ks-key-alias"
    apksigner rotate --out signing/lineage-classical \
        --old-signer $ks weft --new-signer $ks weft-classical
    apksigner rotate --out signing/lineage-pqc \
        --old-signer $ks weft --new-signer $ks weft-pqc

`apksigner` signs only with keys in these lineages, so a release with any
other keystore fails. The keystore goes into the secrets of the repository's
`release` environment (give it a deployment rule that only allows `v*`
tags):

    WEFT_SIGNING_KEYSTORE        base64 -w0 release.p12
    WEFT_SIGNING_STOREPASSWORD   the keystore's password

A release fails without them. Keep an offline backup of the keystore: apps
can only be updated with these keys.

On Android 17 and newer, a phone that has installed a hybrid-signed release
only takes updates signed with both hybrid keys: the lineages grant the
original key no rollback. Older versions only know the original RSA key, so
there an update needs (and a forgery would only need) that key.

Before publishing a release, set `versionName` in `app/build.gradle.kts` to
the tag's version (`1.2.3` for `v1.2.3`) and increase `versionCode`; the
release workflow fails otherwise.

`native/jvm-test/run.sh` tests the bridge on a host JVM.
