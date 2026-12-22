import CryptoKit
import NetworkExtension
import XCTest

@testable import WeftTunnel

/// The packet tunnel extension as the system runs it, on stubs of the
/// system's side, but with real nodes and (with WEFT_TEST_INVITE, see
/// swift.sh) a real enrollment server.
final class TunnelTests: XCTestCase {
    private var profiles: Profiles!
    private var directory: URL!
    private let port1 = Int.random(in: 20000..<30000)
    private let port2 = Int.random(in: 30000..<40000)

    override func setUpWithError() throws {
        directory = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        setenv("WEFT_TEST_GROUP", directory.path(), 1)
        profiles = try Profiles()
    }

    override func tearDownWithError() throws {
        try FileManager.default.removeItem(at: directory)
    }

    private func fixture(_ name: String, port: Int, peer: Int = 0) throws -> String {
        let fixtures = URL(filePath: try XCTUnwrap(ProcessInfo.processInfo.environment["WEFT_TEST_FIXTURES"]))
        return try String(contentsOf: fixtures.appending(path: "\(name).toml"), encoding: .utf8)
            .replacingOccurrences(of: "PORT", with: String(port))
            .replacingOccurrences(of: "PEER", with: String(peer))
    }

    /// Why it didn't start.
    private func start(_ provider: PacketTunnelProvider, timeout: Double = 10) -> Error? {
        let started = expectation(description: "started")
        nonisolated(unsafe) var result: Error?
        provider.startTunnel(options: nil) { error in
            result = error
            started.fulfill()
        }
        wait(for: [started], timeout: timeout)
        return result
    }

    private func stop(_ provider: PacketTunnelProvider) {
        let stopped = expectation(description: "stopped")
        provider.stopTunnel(with: .userInitiated) { stopped.fulfill() }
        // less than the 5 s after which it gives up waiting
        wait(for: [stopped], timeout: 4)
    }

    private func ask(_ provider: PacketTunnelProvider, _ request: Request) throws -> Answer {
        let answered = expectation(description: "answered")
        nonisolated(unsafe) var answer: Data?
        provider.handleAppMessage(try JSONEncoder().encode(request)) { data in
            answer = data
            answered.fulfill()
        }
        wait(for: [answered], timeout: 20)
        return try JSONDecoder().decode(Answer.self, from: XCTUnwrap(answer))
    }

    private func until(_ what: String, timeout: Double = 10, _ condition: () -> Bool) {
        let deadline = Date.now + timeout
        while !condition() {
            if Date.now > deadline { return XCTFail("not in time: \(what)") }
            Thread.sleep(forTimeInterval: 0.02)
        }
    }

    /// Whether packets get from the tunnel to node1.
    private func passes(_ provider: PacketTunnelProvider, _ node1: Packets, _ text: String) {
        nonisolated(unsafe) var found = false
        let lock = NSLock()
        Thread {
            var buffer = [UInt8](repeating: 0, count: 65535)
            while let packets = node1.receive(&buffer, most: 64) {
                if packets.contains(where: { $0.suffix(text.utf8.count) == Data(text.utf8) }) {
                    return lock.withLock { found = true }
                }
            }
        }.start()
        until("packets") {
            provider.packetFlow.fakeSend(udpPacket(from: [10, 42, 0, 2], to: [10, 42, 0, 1], payload: text))
            Thread.sleep(forTimeInterval: 0.2)
            return lock.withLock { found }
        }
    }

    func testNoProfile() {
        let error = start(PacketTunnelProvider())
        XCTAssertEqual(error?.localizedDescription, Texts.noProfile)
        XCTAssertEqual(Report.read().failure, Texts.noProfile)
    }

    func testRunsReconnectsAndStops() throws {
        let one = try Weft.start(profile: fixture("node1", port: port1), state: nil, routes: nil, dnsServers: [])
        let node1 = try XCTUnwrap(Packets(one))
        let profile = try profiles.add(fixture("node2", port: port2, peer: port1))
        let provider = PacketTunnelProvider()
        XCTAssertNil(start(provider))
        XCTAssertEqual(Report.read(), Report(profile: profile.id))
        XCTAssertEqual(provider.fakeSettings.count, 1)
        XCTAssertEqual(provider.fakeSettings[0].ipv4Settings?.addresses, ["10.42.0.2"])
        passes(provider, node1, "first")

        // twice at once: one new node after the other has ended
        XCTAssertNil(try ask(provider, .reconnect).error)
        XCTAssertNil(try ask(provider, .reconnect).error)
        until("reconnected") { provider.fakeSettings.count >= 2 && !provider.reasserting }
        passes(provider, node1, "second")
        provider.wake()

        // another profile's enrollment isn't here
        XCTAssertEqual(try ask(provider, .refresh(profile: "other")).error, Texts.busy)
        XCTAssertNil(try ask(provider, .dnsStatus(profile: profile.id)).dns)

        stop(provider)
        // again in the same process
        XCTAssertNil(start(provider))
        passes(provider, node1, "third")
        stop(provider)
        Weft.stop(one)
        XCTAssertNil(Weft.wait(one))
    }

    func testStopsWhileStarting() throws {
        try profiles.add(fixture("node2", port: port2, peer: port1))
        let provider = PacketTunnelProvider()
        provider.fakeDelay = 1
        let started = expectation(description: "the start fails")
        provider.startTunnel(options: nil) { error in
            XCTAssertNotNil(error)
            started.fulfill()
        }
        Thread.sleep(forTimeInterval: 0.2)
        stop(provider)
        wait(for: [started], timeout: 1)
    }

    /// It can't listen on an address the device doesn't have, and says so.
    func testNodeDoesNotStart() throws {
        let profile = try fixture("node2", port: port1, peer: port1)
        try profiles.add(profile.replacingOccurrences(of: "listen = \"[::1]", with: "listen = \"192.0.2.1"))
        let provider = PacketTunnelProvider()
        nonisolated(unsafe) var cancelled = false
        provider.fakeCancelled = { _ in cancelled = true }
        let error = start(provider)
        until("told") { error != nil || cancelled }
        XCTAssertNotNil(Report.read().failure)
    }

    /// Joins with a certificate for 20 seconds, connects, asks for updates;
    /// then, with one that expired meanwhile, waits for a new one.
    func testEnrolled() throws {
        guard let invite = ProcessInfo.processInfo.environment["WEFT_TEST_INVITE"] else {
            throw XCTSkip("needs a server (swift.sh)")
        }
        let state = try XCTUnwrap(Weft.enroll(invite: invite, name: "phone", machine: false).state)
        let profile = try profiles.addEnrolled(state: state, machine: false)
        XCTAssertEqual(profile.name, "test CA")
        let provider = PacketTunnelProvider()
        XCTAssertNil(start(provider))
        XCTAssertNotNil(try ask(provider, .refresh(profile: profile.id)).refreshed)
        // (no resolver on Linux)
        XCTAssertNil(try ask(provider, .dnsStatus(profile: profile.id)).error)
        stop(provider)

        let before = try Weft.summary(state: XCTUnwrap(profiles.state(profile.id)))
        let wait = Double(before.notAfter) - Date.now.timeIntervalSince1970 + 2
        XCTAssertLessThan(wait, 30)
        Thread.sleep(forTimeInterval: max(wait, 0))
        XCTAssertFalse(try Weft.summary(state: XCTUnwrap(profiles.state(profile.id))).valid)
        XCTAssertNil(start(provider, timeout: 50))
        XCTAssertTrue(try Weft.summary(state: XCTUnwrap(profiles.state(profile.id))).valid)
        XCTAssertFalse(Report.read().waiting)
        stop(provider)
    }
}
