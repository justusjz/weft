import Foundation

public enum NWEndpoint: Hashable, Sendable { case opaque(String) }

public struct NWInterface: Hashable, Sendable {
    public enum InterfaceType: Hashable, Sendable { case other, wifi, cellular, wiredEthernet, loopback }
    public let type: InterfaceType
    public let name: String
    public let index: Int
}

public struct NWPath: Equatable, Sendable {
    public let availableInterfaces: [NWInterface]
    public let gateways: [NWEndpoint]
    public let supportsIPv4: Bool
    public let supportsIPv6: Bool
}

/// Always on the same Wi-Fi.
public final class NWPathMonitor: @unchecked Sendable {
    public var pathUpdateHandler: (@Sendable (NWPath) -> Void)?
    public init() {}
    public func start(queue: DispatchQueue) {
        let wifi = NWInterface(type: .wifi, name: "en0", index: 1)
        let path = NWPath(availableInterfaces: [wifi], gateways: [], supportsIPv4: true, supportsIPv6: true)
        queue.async { self.pathUpdateHandler?(path) }
    }
    public func cancel() { pathUpdateHandler = nil }
}
