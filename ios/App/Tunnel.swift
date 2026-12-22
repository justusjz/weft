import Foundation
import NetworkExtension

/// The app's side of the packet tunnel: its one configuration in the
/// system's VPN settings, which runs whatever profile is selected.
@MainActor
final class Tunnel {
    private var manager: NETunnelProviderManager?

    var status: NEVPNStatus { manager?.connection.status ?? .invalid }

    var onDemand: Bool { manager?.isOnDemandEnabled ?? false }

    /// Finds the configuration, if there is one yet.
    func load() async throws {
        manager = try await NETunnelProviderManager.loadAllFromPreferences().first
    }

    /// Connects; the first time, the system asks the user to allow it.
    func start() async throws {
        try await save(onDemand: onDemand)
        try manager?.connection.startVPNTunnel()
    }

    /// Disconnects; the system would connect again on demand, so not that
    /// anymore either.
    func stop() async throws {
        if onDemand { try await save(onDemand: false) }
        manager?.connection.stopVPNTunnel()
    }

    /// Whether the system connects by itself, on any network.
    func setOnDemand(_ enabled: Bool) async throws {
        try await save(onDemand: enabled)
    }

    private func save(onDemand: Bool) async throws {
        let manager = self.manager ?? NETunnelProviderManager()
        let configuration = NETunnelProviderProtocol()
        configuration.providerBundleIdentifier = (Bundle.main.bundleIdentifier ?? "") + ".tunnel"
        // required; there's no one server
        configuration.serverAddress = "Weft"
        manager.protocolConfiguration = configuration
        manager.localizedDescription = "Weft"
        manager.isEnabled = true
        manager.onDemandRules = [NEOnDemandRuleConnect()]
        manager.isOnDemandEnabled = onDemand
        try await manager.saveToPreferences()
        // a configuration just saved can't start before it's loaded again
        try await manager.loadFromPreferences()
        self.manager = manager
    }

    /// Asks the running extension.
    func ask(_ request: Request) async throws -> Answer {
        guard let session = manager?.connection as? NETunnelProviderSession else {
            throw Weft.Failure(message: "The VPN isn't connected.")
        }
        let message = try JSONEncoder().encode(request)
        let data: Data? = try await withCheckedThrowingContinuation { continuation in
            do {
                try session.sendProviderMessage(message) { continuation.resume(returning: $0) }
            } catch {
                continuation.resume(throwing: error)
            }
        }
        guard let data else { throw Weft.Failure(message: "The VPN didn't answer.") }
        let answer = try JSONDecoder().decode(Answer.self, from: data)
        if let error = answer.error { throw Weft.Failure(message: error) }
        return answer
    }
}
