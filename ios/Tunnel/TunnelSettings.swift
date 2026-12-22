import Foundation
import NetworkExtension

/// The tunnel's settings, from what Weft says it needs.
enum TunnelSettings {
    static func make(_ interface: Interface) -> NEPacketTunnelNetworkSettings {
        // there's no one server; the system only shows this
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        settings.mtu = NSNumber(value: interface.mtu)
        // the resolver's addresses are outside the overlay
        let routes = interface.routes.compactMap(Prefix.init)
            + interface.dns.compactMap { Prefix($0 + ($0.contains(":") ? "/128" : "/32")) }
        let addresses = interface.addresses.compactMap(Prefix.init)

        // a family without an address of ours stays with the network
        let v4 = addresses.filter { !$0.isIPv6 }
        if !v4.isEmpty {
            let ipv4 = NEIPv4Settings(addresses: v4.map(\.address), subnetMasks: v4.map(\.subnetMask))
            ipv4.includedRoutes = routes.filter { !$0.isIPv6 }.map {
                $0.length == 0
                    ? NEIPv4Route.default()
                    : NEIPv4Route(destinationAddress: $0.address, subnetMask: $0.subnetMask)
            }
            settings.ipv4Settings = ipv4
        }
        let v6 = addresses.filter(\.isIPv6)
        if !v6.isEmpty {
            // iOS ignores addresses with longer prefixes than /120
            // (WireGuard's app does the same)
            let ipv6 = NEIPv6Settings(
                addresses: v6.map(\.address),
                networkPrefixLengths: v6.map { NSNumber(value: min($0.length, 120)) })
            ipv6.includedRoutes = routes.filter(\.isIPv6).map {
                $0.length == 0
                    ? NEIPv6Route.default()
                    : NEIPv6Route(destinationAddress: $0.address, networkPrefixLength: NSNumber(value: $0.length))
            }
            settings.ipv6Settings = ipv6
        }

        // only the zones' names go to Weft's resolver; all others stay with
        // the network's DNS servers, and never get here
        if !interface.dns.isEmpty && !interface.zones.isEmpty {
            let dns = NEDNSSettings(servers: interface.dns)
            dns.matchDomains = interface.zones
            // not search domains: "host" doesn't become "host.zone"
            dns.matchDomainsNoSearch = true
            settings.dnsSettings = dns
        }
        return settings
    }
}

/// An IP prefix: "fd00::2/64".
struct Prefix: Equatable {
    let address: String
    let length: Int

    init?(_ text: String) {
        let parts = text.split(separator: "/")
        guard parts.count == 2, let length = Int(parts[1]) else { return nil }
        address = String(parts[0])
        self.length = length
        guard (0...(address.contains(":") ? 128 : 32)).contains(length) else { return nil }
    }

    var isIPv6: Bool { address.contains(":") }

    /// An IPv4 prefix's length as a mask: "255.255.255.0".
    var subnetMask: String {
        let mask = length == 0 ? 0 : UInt32.max << UInt32(32 - length)
        return [24, 16, 8, 0].map { String((mask >> UInt32($0)) & 0xff) }.joined(separator: ".")
    }
}
