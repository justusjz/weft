// swift-tools-version: 6.0
// The app and its extension on Linux, with stubs for Apple's frameworks:
// see swift.sh, which puts everything where this expects it. The app itself
// is built from ../project.yml.
import PackageDescription

let frameworks = [
    "SwiftUI", "NetworkExtension", "Network", "CryptoKit", "UserNotifications", "os", "Security", "dnssd",
]
let all = frameworks.map { Target.Dependency(stringLiteral: $0) } + ["WeftNative"]
let linked: [LinkerSetting] = [.unsafeFlags(["-L."]), .linkedLibrary("weft_ios")]

let package = Package(
    name: "Weft",
    targets: frameworks.map { .target(name: $0) } + [
        .systemLibrary(name: "WeftNative"),
        .executableTarget(name: "Weft", dependencies: all, linkerSettings: linked),
        .target(name: "WeftTunnel", dependencies: all),
        .testTarget(name: "WeftTests", dependencies: all, resources: [.copy("Fixtures")], linkerSettings: linked),
        .testTarget(name: "TunnelTests", dependencies: all + ["WeftTunnel"], linkerSettings: linked),
    ],
    swiftLanguageModes: [.v5]
)
