import Foundation
import Network

/// The network's DNS servers.
enum SystemDNS {
    /// As `Weft.start` takes them; never Weft's own (`except`).
    static func servers(except resolvers: Set<String>) -> [String] {
        var text = [CChar](repeating: 0, count: 1024)
        guard weft_system_dns(&text, text.count) > 0 else { return [] }
        return String(cString: text).split(separator: "\n").map(String.init)
            .filter { !resolvers.contains($0) }
    }
}

/// Tells the node when the network under it changes: another one (Wi-Fi,
/// cellular), or others of its gateways or DNS servers. Runs on `queue`.
final class NetworkWatcher {
    /// What the node was last told of.
    private struct Seen: Equatable {
        let interface: String
        let index: Int
        let gateways: [NWEndpoint]
        let ipv4: Bool
        let ipv6: Bool
        let dns: [String]
    }

    private let handle: Int64
    private let resolvers: Set<String>
    private let queue: DispatchQueue
    private let monitor = NWPathMonitor()
    private var seen: Seen?
    /// Counts the news: only the last one is looked at.
    private var news = 0

    /// `resolver`: learns the interface our packets leave through, too.
    init(handle: Int64, resolvers: Set<String>, resolver: SystemResolver?, queue: DispatchQueue) {
        self.handle = handle
        self.resolvers = resolvers
        self.queue = queue
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            // right away
            resolver?.use(interface: UInt32(NetworkWatcher.physical(path)?.index ?? 0))
            // a second after the last news: networks come and go in steps
            self.news += 1
            let news = self.news
            self.queue.asyncAfter(deadline: .now() + 1) { [weak self] in
                if let self, self.news == news { self.check(path) }
            }
        }
        monitor.start(queue: queue)
    }

    /// The first interface that isn't a tunnel: the system's best.
    private static func physical(_ path: NWPath) -> NWInterface? {
        path.availableInterfaces.first { [.wifi, .cellular, .wiredEthernet].contains($0.type) }
    }

    private func check(_ path: NWPath) {
        // without a network, there's nothing to tell yet
        guard let interface = NetworkWatcher.physical(path) else { return }
        let now = Seen(
            interface: interface.name, index: interface.index, gateways: path.gateways,
            ipv4: path.supportsIPv4, ipv6: path.supportsIPv6, dns: SystemDNS.servers(except: resolvers))
        let before = seen
        seen = now
        // the first is the one the node started on
        if let before, before != now {
            Log.info("the network changed: \(before.interface) -> \(now.interface)")
            tell()
        }
    }

    func tell() {
        Weft.networkChanged(handle, dnsServers: SystemDNS.servers(except: resolvers))
    }

    func stop() {
        monitor.cancel()
        news += 1
    }
}
