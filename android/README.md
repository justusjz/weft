# Weft for Android

A VPN app that runs a Weft node on the phone: import a profile (a Weft
configuration with its certificate, key and CA inline), connect, and the VPN
keeps running in the background, also as Android's always-on VPN. Needs
Android 10 or newer.

- `app/`: the app (Kotlin, Compose). The VPN service runs in a process of its
  own, and excludes the app itself from the VPN, so Weft's own packets go
  over the underlying network.
- `native/`: the JNI bridge, a Rust library on top of the `weft` crate.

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

Host names in `[hosts]` are resolved with the DNS servers of the network the
phone is on, unless the profile sets `dns_servers`.

"Block connections without VPN" in Android's VPN settings blocks everything
that doesn't go through the VPN: with a profile that only routes some
networks, the phone has no other internet access. Use it only with a full
tunnel (routes for `0.0.0.0/0` and `::/0` through a gateway).

## Building

Needs the Android SDK (with the NDK), a JDK 17 and Rust with the targets
`aarch64-linux-android` and `x86_64-linux-android`:

    ./gradlew assembleDebug      # app/build/outputs/apk/debug/app-debug.apk
    ./gradlew assembleRelease    # app/build/outputs/apk/release/app-release.apk

Release builds are signed with a key given as Gradle properties (e.g. in
`~/.gradle/gradle.properties`) or environment variables, and unsigned
without one:

    weft.signing.storeFile       WEFT_SIGNING_STOREFILE
    weft.signing.storePassword   WEFT_SIGNING_STOREPASSWORD
    weft.signing.keyAlias        WEFT_SIGNING_KEYALIAS
    weft.signing.keyPassword     WEFT_SIGNING_KEYPASSWORD

Updates must be signed with the same key as the installed app.

Releases on GitHub carry a release APK signed with the project's key, built
by `.github/workflows/release.yml`. The key is a PKCS12 keystore in the
secrets of the repository's `release` environment (give it a deployment
rule that only allows `v*` tags):

    WEFT_SIGNING_KEYSTORE        base64 -w0 release.p12
    WEFT_SIGNING_STOREPASSWORD
    WEFT_SIGNING_KEYALIAS
    WEFT_SIGNING_KEYPASSWORD

A release fails without them. Keep a backup of the keystore: without it,
installed apps can't be updated.

Before tagging a release, set `versionName` in `app/build.gradle.kts` to
the tag's version (`1.2.3` for `v1.2.3`) and increase `versionCode`; the
release workflow fails otherwise.

`native/jvm-test/run.sh` tests the bridge on a host JVM.
