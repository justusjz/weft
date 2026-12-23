import CryptoKit
import NetworkExtension
import XCTest

/// What the app and its extension share, with the real Weft library: in the
/// Simulator, and on Linux (typecheck/swift.sh).
final class WeftTests: XCTestCase {
    private var directory: URL!

    override class func setUp() {
        // the log with the tests' output
        Weft.start(crashFile: nil) { level, text in
            fputs("weft \(level): \(String(cString: text))\n", stderr)
        }
    }

    override func setUpWithError() throws {
        directory = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try FileManager.default.removeItem(at: directory)
    }

    /// A node's configuration, listening on `port`; `peer`: the other's.
    static func fixture(_ name: String, port: Int, peer: Int = 0) throws -> String {
        #if SWIFT_PACKAGE
        let bundle = Bundle.module
        #else
        let bundle = Bundle(for: WeftTests.self)
        #endif
        let url = try XCTUnwrap(bundle.url(forResource: name, withExtension: "toml", subdirectory: "Fixtures"))
        return try String(contentsOf: url, encoding: .utf8)
            .replacingOccurrences(of: "PORT", with: String(port))
            .replacingOccurrences(of: "PEER", with: String(peer))
    }

    func testPrefixes() {
        XCTAssertEqual(Prefix("10.1.2.3/24")?.subnetMask, "255.255.255.0")
        XCTAssertEqual(Prefix("10.1.2.3/19")?.subnetMask, "255.255.224.0")
        XCTAssertEqual(Prefix("0.0.0.0/0")?.subnetMask, "0.0.0.0")
        XCTAssertEqual(Prefix("10.1.2.3/32")?.subnetMask, "255.255.255.255")
        XCTAssertEqual(Prefix("fd00::1/64")?.length, 64)
        XCTAssertEqual(Prefix("fd00::1/64")?.isIPv6, true)
        for wrong in ["10.0.0.1", "10.0.0.1/33", "fd00::/129", "10.0.0.1/-1", "10.0.0.1/x", ""] {
            XCTAssertNil(Prefix(wrong), wrong)
        }
    }

    private func interface(
        addresses: [String], routes: [String] = [], dns: [String] = [], zones: [String] = []
    ) -> Interface {
        Interface(name: "node", addresses: addresses, routes: routes, mtu: 1280, dns: dns, zones: zones)
    }

    func testTunnelSettings() throws {
        let settings = TunnelSettings.make(interface(
            addresses: ["fd00::2/128", "10.0.0.2/24"], routes: ["fd00::/64", "10.0.0.0/24", "0.0.0.0/0", "::/0"],
            dns: ["fd53::53", "192.0.0.8"], zones: ["corp.example", "10.in-addr.arpa"]))
        XCTAssertEqual(settings.mtu, 1280)
        let ipv4 = try XCTUnwrap(settings.ipv4Settings)
        XCTAssertEqual(ipv4.addresses, ["10.0.0.2"])
        XCTAssertEqual(ipv4.subnetMasks, ["255.255.255.0"])
        // with the resolver's address
        XCTAssertEqual(ipv4.includedRoutes?.map(\.destinationAddress), ["10.0.0.0", "0.0.0.0", "192.0.0.8"])
        let ipv6 = try XCTUnwrap(settings.ipv6Settings)
        XCTAssertEqual(ipv6.addresses, ["fd00::2"])
        XCTAssertEqual(ipv6.networkPrefixLengths, [120])
        XCTAssertEqual(ipv6.includedRoutes?.map(\.destinationAddress), ["fd00::", "::", "fd53::53"])
        XCTAssertEqual(ipv6.includedRoutes?.map(\.destinationNetworkPrefixLength), [64, 0, 128])
        // only the zones: an empty string would be every name
        XCTAssertEqual(settings.dnsSettings?.servers, ["fd53::53", "192.0.0.8"])
        XCTAssertEqual(settings.dnsSettings?.matchDomains, ["corp.example", "10.in-addr.arpa"])
        XCTAssertEqual(settings.dnsSettings?.matchDomainsNoSearch, true)
    }

    func testNoZonesNoDNS() {
        let settings = TunnelSettings.make(interface(addresses: ["fd00::2/64"], dns: ["fd53::53"]))
        XCTAssertNil(settings.dnsSettings)
        XCTAssertNil(settings.ipv4Settings)
    }

    func testNewZonesKeepTheTunnel() {
        let before = interface(addresses: ["fd00::2/64"], dns: ["fd53::53"], zones: ["a"])
        XCTAssertTrue(interface(addresses: ["fd00::2/64"], dns: ["fd53::53"], zones: ["b"]).sameTunnel(as: before))
        XCTAssertFalse(interface(addresses: ["fd00::3/64"], dns: ["fd53::53"], zones: ["a"]).sameTunnel(as: before))
    }

    func testProfiles() throws {
        let key = SymmetricKey(size: .bits256)
        let profiles = try Profiles(directory: directory, key: key)
        XCTAssertEqual(profiles.list(), [])
        XCTAssertNil(profiles.selected())
        XCTAssertThrowsError(try profiles.add("nonsense"))
        XCTAssertEqual(profiles.list(), [])

        let text = try Self.fixture("node1", port: 4242)
        let one = try profiles.add(text)
        let two = try profiles.add(Self.fixture("node2", port: 4243, peer: 4242))
        XCTAssertEqual(profiles.list(), [one, two])
        XCTAssertEqual([one.name, two.name], ["node1", "node2"])
        XCTAssertFalse(one.enrolled)
        XCTAssertEqual(try profiles.read(one.id), text)
        XCTAssertNil(try profiles.state(one.id))
        XCTAssertEqual(profiles.offers(one.id), [])
        XCTAssertEqual(try profiles.inspect(two.id).addresses.last, "10.42.0.2/24")

        // the first is selected, until the user chooses
        XCTAssertEqual(profiles.selected(), one.id)
        profiles.select(two.id)
        XCTAssertEqual(profiles.selected(), two.id)
        try profiles.rename(one.id, to: "Zuhause")
        XCTAssertEqual(profiles.list().map(\.name), ["node2", "Zuhause"])

        // nothing of the keys in the files' names, and nothing without the key
        let files = directory.appending(path: "profiles")
        let sealed = try Data(contentsOf: files.appending(path: "\(one.id).bin"))
        #if !os(Linux) // (there, CryptoKit is a stub)
        XCTAssertNil(sealed.range(of: Data("certificate".utf8)))
        #endif
        XCTAssertThrowsError(try Profiles(directory: directory, key: SymmetricKey(size: .bits256)).read(one.id))
        // one profile's file doesn't pass for another's
        try sealed.write(to: files.appending(path: "\(two.id).bin"))
        XCTAssertThrowsError(try profiles.read(two.id))

        profiles.delete(two.id)
        XCTAssertNil(profiles.selected())
        XCTAssertEqual(profiles.list().map(\.id), [one.id])
        profiles.delete(one.id)
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: files.path()), ["selected"])
    }

    func testOnlyTheLastOwnerWritesTheState() throws {
        let profiles = try Profiles(directory: directory, key: SymmetricKey(size: .bits256))
        let id = try profiles.add(Self.fixture("node1", port: 4242)).id
        let first = try profiles.claim(id)
        try profiles.writeState(id, "1", owner: first)
        let second = try profiles.claim(id)
        XCTAssertThrowsError(try profiles.writeState(id, "2", owner: first))
        XCTAssertEqual(try profiles.state(id), "1")
        try profiles.writeState(id, "3", owner: second)
        XCTAssertEqual(try profiles.state(id), "3")
        profiles.delete(id)
        XCTAssertThrowsError(try profiles.writeState(id, "4", owner: second))
        XCTAssertNil(try profiles.state(id))
    }

    func testNotices() throws {
        let profiles = try Profiles(directory: directory, key: SymmetricKey(size: .bits256))
        let id = try profiles.add(Self.fixture("node1", port: 4242)).id
        for n in 1...40 {
            XCTAssertTrue(profiles.addNotice(id, Notice(id: Int64(n), time: 1_700_000_000, text: "Notice \(n)")))
        }
        XCTAssertFalse(profiles.addNotice(id, Notice(id: 40, time: 0, text: "again")))
        XCTAssertEqual(profiles.notices(id).count, 32)
        XCTAssertEqual(profiles.notices(id).first?.text, "Notice 40")
    }

    func testErrors() {
        XCTAssertThrowsError(try Weft.readInvite("weft://nothing"))
        XCTAssertThrowsError(try Weft.summary(state: "{}"))
        XCTAssertThrowsError(try Weft.collect(999, code: nil))
        XCTAssertThrowsError(try Weft.start(profile: "", state: nil, routes: nil, dnsServers: []))
        XCTAssertNil(Weft.event(999))
        XCTAssertNil(Packets(999))
    }

    func testDefaultProfileAndDecisions() throws {
        XCTAssertTrue(try Weft.defaultProfile().contains("enrollment = \"state\""))
        let accepted = try Weft.decide(nil, names: ["192.168.1.0/24", "fd01::/64", "internal"], accept: true)
        let both = try Weft.decide(accepted, names: ["internal"], accept: false)
        XCTAssertNotEqual(accepted, both)
        XCTAssertThrowsError(try Weft.decide("nonsense", names: ["fd01::/64"], accept: true))
    }

    func testInboundRules() throws {
        let empty = try Weft.defaultProfile()
        XCTAssertEqual(try Weft.inboundRules(profile: empty), [])
        let one = try Weft.addInboundRule(profile: empty, proto: "tcp", port: "53317", groups: nil)
        let two = try Weft.addInboundRule(profile: one, proto: "any", port: nil, groups: "friends, family")
        XCTAssertEqual(try Weft.inboundRules(profile: two), [
            InboundRule(proto: "tcp", port: "53317", groups: nil, cidrs: nil, localCidrs: nil),
            InboundRule(proto: "any", port: nil, groups: ["friends", "family"], cidrs: nil, localCidrs: nil),
        ])
        XCTAssertEqual(try Weft.removeInboundRule(profile: two, index: 1), one)
        XCTAssertThrowsError(try Weft.removeInboundRule(profile: empty, index: 0))
        XCTAssertThrowsError(try Weft.addInboundRule(profile: empty, proto: "tcp", port: "80", groups: ""))
    }

    /// The app and its extension talk to each other in JSON.
    func testMessages() throws {
        let request = try JSONEncoder().encode(Request.reauthCode(profile: "id", code: "ABC"))
        guard case .reauthCode("id", "ABC") = try JSONDecoder().decode(Request.self, from: request) else {
            return XCTFail("\(String(decoding: request, as: UTF8.self))")
        }
        let status = #"{"zones":[{"zones":["a"],"servers":[{"address":"10.0.0.1:53","overlay":true}],"fallback":true}],"counters":{"queries":3}}"#
        let dns = try JSONDecoder().decode(DNSStatus.self, from: Data(status.utf8))
        let answer = try JSONEncoder().encode(Answer(refreshed: .tooSoon, dns: dns))
        let decoded = try JSONDecoder().decode(Answer.self, from: answer)
        XCTAssertEqual(decoded.dns, dns)
        XCTAssertEqual(decoded.refreshed, .tooSoon)
    }

    /// Two nodes on loopback: a packet through both, and their ends.
    func testTwoNodes() throws {
        let (port1, port2) = (Int.random(in: 20000..<30000), Int.random(in: 30000..<40000))
        let one = try Weft.start(
            profile: Self.fixture("node1", port: port1), state: nil, routes: nil, dnsServers: ["192.0.2.53"])
        let two = try Weft.start(
            profile: Self.fixture("node2", port: port2, peer: port1), state: nil, routes: nil, dnsServers: [])
        let to = try XCTUnwrap(Packets(one)), from = try XCTUnwrap(Packets(two))
        let packet = udpPacket(from: [10, 42, 0, 2], to: [10, 42, 0, 1], payload: "through Weft")
        let received = expectation(description: "the packet arrives")
        let ended = expectation(description: "the packets end with the node")
        Thread {
            var buffer = [UInt8](repeating: 0, count: 65535)
            while let packets = to.receive(&buffer, most: 64) {
                if packets.contains(where: { $0.suffix(12) == Data("through Weft".utf8) }) { received.fulfill() }
            }
            ended.fulfill()
        }.start()
        from.send(packet)
        wait(for: [received], timeout: 20)
        Weft.networkChanged(one, dnsServers: ["192.0.2.53", "fe80::1%1"])
        XCTAssertNil(Weft.dnsStatus(one))
        for handle in [two, one] {
            Weft.stop(handle)
            XCTAssertNil(Weft.wait(handle))
        }
        wait(for: [ended], timeout: 10)
        XCTAssertNil(Packets(one))
    }
}

/// An IPv4 UDP packet, without a UDP checksum.
func udpPacket(from: [UInt8], to: [UInt8], payload: String) -> Data {
    let length = UInt8(28 + payload.utf8.count)
    var header: [UInt8] = [0x45, 0, 0, length, 0, 0, 0, 0, 64, 17, 0, 0] + from + to
    var sum = stride(from: 0, to: 20, by: 2).reduce(UInt32(0)) { $0 + UInt32(header[$1]) << 8 + UInt32(header[$1 + 1]) }
    sum = ~((sum >> 16) + (sum & 0xffff))
    header[10] = UInt8(sum >> 8 & 0xff)
    header[11] = UInt8(sum & 0xff)
    return Data(header + [0x13, 0x88, 0x17, 0x70, 0, length - 20, 0, 0]) + Data(payload.utf8)
}
