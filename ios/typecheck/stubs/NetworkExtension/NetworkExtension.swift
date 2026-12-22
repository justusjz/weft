import Foundation

// Settings keep what they're given, and the provider and its flow do what
// the tests tell them (`Fake...`).

public enum NEVPNStatus: Int, Sendable { case invalid, disconnected, connecting, connected, reasserting, disconnecting }
public enum NEProviderStopReason: Int, Sendable { case none, userInitiated }

extension Notification.Name {
    public static let NEVPNStatusDidChange = Notification.Name("NEVPNStatusDidChange")
}

public class NETunnelNetworkSettings: NSObject {
    public let tunnelRemoteAddress: String
    public var dnsSettings: NEDNSSettings?
    public init(tunnelRemoteAddress address: String) { tunnelRemoteAddress = address }
}
public class NEPacketTunnelNetworkSettings: NETunnelNetworkSettings, @unchecked Sendable {
    public var ipv4Settings: NEIPv4Settings?
    public var ipv6Settings: NEIPv6Settings?
    public var mtu: NSNumber?
}
public class NEDNSSettings {
    public let servers: [String]
    public var matchDomains: [String]?
    public var matchDomainsNoSearch = false
    public init(servers: [String]) { self.servers = servers }
}
public class NEIPv4Route {
    public let destinationAddress: String, destinationSubnetMask: String
    public init(destinationAddress address: String, subnetMask: String) {
        destinationAddress = address
        destinationSubnetMask = subnetMask
    }
    public class func `default`() -> NEIPv4Route { NEIPv4Route(destinationAddress: "0.0.0.0", subnetMask: "0.0.0.0") }
}
public class NEIPv4Settings {
    public let addresses: [String], subnetMasks: [String]
    public var includedRoutes: [NEIPv4Route]?
    public init(addresses: [String], subnetMasks: [String]) {
        self.addresses = addresses
        self.subnetMasks = subnetMasks
    }
}
public class NEIPv6Route {
    public let destinationAddress: String, destinationNetworkPrefixLength: NSNumber
    public init(destinationAddress address: String, networkPrefixLength: NSNumber) {
        destinationAddress = address
        destinationNetworkPrefixLength = networkPrefixLength
    }
    public class func `default`() -> NEIPv6Route { NEIPv6Route(destinationAddress: "::", networkPrefixLength: 0) }
}
public class NEIPv6Settings {
    public let addresses: [String], networkPrefixLengths: [NSNumber]
    public var includedRoutes: [NEIPv6Route]?
    public init(addresses: [String], networkPrefixLengths: [NSNumber]) {
        self.addresses = addresses
        self.networkPrefixLengths = networkPrefixLengths
    }
}

public class NEPacketTunnelFlow: @unchecked Sendable {
    private let lock = NSLock()
    private var reader: (@Sendable ([Data], [NSNumber]) -> Void)?
    private var waiting: [Data] = []
    /// What the provider wrote.
    public var fakeWritten: (([Data], [NSNumber]) -> Void)?

    public func readPackets(completionHandler: @escaping @Sendable ([Data], [NSNumber]) -> Void) {
        lock.lock()
        precondition(reader == nil, "two reads at once")
        reader = completionHandler
        lock.unlock()
        deliver()
    }
    @discardableResult
    public func writePackets(_ packets: [Data], withProtocols protocols: [NSNumber]) -> Bool {
        fakeWritten?(packets, protocols)
        return true
    }
    /// A packet from the system.
    public func fakeSend(_ packet: Data) {
        lock.withLock { waiting.append(packet) }
        deliver()
    }
    private func deliver() {
        lock.lock()
        guard let reader, !waiting.isEmpty else { return lock.unlock() }
        let packets = waiting
        waiting = []
        self.reader = nil
        lock.unlock()
        reader(packets, packets.map { _ in 0 })
    }
}

open class NEPacketTunnelProvider: NSObject, @unchecked Sendable {
    public let packetFlow = NEPacketTunnelFlow()
    public var reasserting = false
    public var fakeSettings: [NEPacketTunnelNetworkSettings] = []
    public var fakeCancelled: ((Error?) -> Void)?
    /// How long the system takes to apply settings.
    public var fakeDelay = 0.01

    public override init() {}
    open func startTunnel(options: [String: NSObject]?, completionHandler: @escaping @Sendable (Error?) -> Void) {}
    open func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping @Sendable () -> Void) {}
    open func handleAppMessage(_ messageData: Data, completionHandler: (@Sendable (Data?) -> Void)?) {}
    open func wake() {}
    public func setTunnelNetworkSettings(
        _ settings: NEPacketTunnelNetworkSettings?, completionHandler: (@Sendable (Error?) -> Void)? = nil
    ) {
        if let settings { fakeSettings.append(settings) }
        DispatchQueue.global().asyncAfter(deadline: .now() + fakeDelay) { completionHandler?(nil) }
    }
    public func cancelTunnelWithError(_ error: Error?) { fakeCancelled?(error) }
}

public class NEVPNConnection: NSObject {
    public var status: NEVPNStatus { .invalid }
    public func startVPNTunnel() throws {}
    public func stopVPNTunnel() {}
}
public class NETunnelProviderSession: NEVPNConnection {
    public func sendProviderMessage(_ messageData: Data, responseHandler: ((Data?) -> Void)? = nil) throws {}
}
public class NEVPNProtocol: NSObject { public var serverAddress: String? }
public class NETunnelProviderProtocol: NEVPNProtocol { public var providerBundleIdentifier: String? }
public class NEOnDemandRule: NSObject {}
public class NEOnDemandRuleConnect: NEOnDemandRule {}
public class NEVPNManager: NSObject, @unchecked Sendable {
    public var protocolConfiguration: NEVPNProtocol?
    public var localizedDescription: String?
    public var isEnabled = false, isOnDemandEnabled = false
    public var onDemandRules: [NEOnDemandRule]?
    public let connection = NEVPNConnection()
    public func saveToPreferences() async throws {}
    public func loadFromPreferences() async throws {}
}
public class NETunnelProviderManager: NEVPNManager, @unchecked Sendable {
    public class func loadAllFromPreferences() async throws -> [NETunnelProviderManager] { [] }
}
