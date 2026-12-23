import Foundation
import WeftNative

/// Weft itself, in libweft_ios.a (ios/native): Swift for the functions of
/// weft.h, which says what they do. Nothing here depends on iOS, so that it
/// can also be built, and tried, on Linux (ios/typecheck).
enum Weft {
    /// Why a function failed, as Weft says it.
    struct Failure: LocalizedError, Equatable {
        let message: String
        var errorDescription: String? { message }
    }

    private struct Answer<T: Decodable>: Decodable {
        let ok: T?
        let error: String?
    }

    /// Takes a function's answer, and frees it.
    private static func optional<T: Decodable>(_ answer: UnsafeMutablePointer<CChar>) throws -> T? {
        defer { weft_string_free(answer) }
        let data = Data(bytes: answer, count: strlen(answer))
        let decoded = try JSONDecoder().decode(Answer<T>.self, from: data)
        if let error = decoded.error { throw Failure(message: error) }
        return decoded.ok
    }

    private static func result<T: Decodable>(_ answer: UnsafeMutablePointer<CChar>) throws -> T {
        guard let value: T = try optional(answer) else {
            throw Failure(message: "no answer")
        }
        return value
    }

    /// Once, when the process starts: where it writes why Weft ended it (a
    /// bug: a panic), and where its log goes.
    static func start(crashFile: String?, log: @escaping @convention(c) (CInt, UnsafePointer<CChar>) -> Void) {
        weft_init(crashFile, log)
    }

    /// Checks a profile (a Weft configuration with its keys inline, or an
    /// enrolled one with its `state` and the decisions on its `routes`),
    /// and says what its tunnel needs.
    static func inspect(profile: String, state: String?, routes: String?) throws -> Interface {
        try result(weft_inspect(profile, state, routes))
    }

    // MARK: Nodes

    /// Runs a node; the tunnel's settings must be in place already.
    /// `dnsServers`: the network's, for host names in the profile.
    static func start(profile: String, state: String?, routes: String?, dnsServers: [String]) throws -> Int64 {
        try result(weft_start(profile, state, routes, dnsServers.joined(separator: "\n")))
    }

    static func networkChanged(_ handle: Int64, dnsServers: [String]) {
        weft_network_changed(handle, dnsServers.joined(separator: "\n"))
    }

    static func stop(_ handle: Int64) {
        weft_stop(handle)
    }

    /// Blocks until the node has stopped: nil after `stop`, else why.
    static func wait(_ handle: Int64) -> String? {
        do {
            return try optional(weft_wait(handle))
        } catch {
            return error.localizedDescription
        }
    }

    // MARK: DNS

    /// Blocks until there is a query for the network's own DNS servers; nil
    /// once the node has stopped.
    static func dnsQuery(_ handle: Int64) -> DNSQuery? {
        try? optional(weft_dns_next(handle))
    }

    /// The answer to a query: nil if there was none.
    static func dnsAnswer(_ handle: Int64, id: UInt64, answer: DNSAnswer?) {
        guard let answer, let json = try? JSONEncoder().encode(answer.records) else {
            weft_dns_answer(handle, id, -1, nil)
            return
        }
        weft_dns_answer(handle, id, CInt(answer.rcode), String(decoding: json, as: UTF8.self))
    }

    /// Blocks for a moment; nil without a resolver.
    static func dnsStatus(_ handle: Int64) -> DNSStatus? {
        try? optional(weft_dns_status(handle))
    }

    // MARK: Enrollment

    static func readInvite(_ invite: String) throws -> InviteInfo {
        try result(weft_read_invite(invite))
    }

    /// Starts enrolling this device. `machine`: the user agreed that the
    /// server manages it, which an invite for a machine needs. Blocks.
    static func enroll(invite: String, name: String, machine: Bool) throws -> Progress {
        try result(weft_enroll(invite, name, machine))
    }

    /// What a profile enrolled as a machine starts with as its decisions:
    /// only with these does it take the server's firewall rules, and its
    /// routes without asking.
    static func machineDecisions() throws -> String {
        try result(weft_machine_decisions())
    }

    /// Goes on with the sign-in page's code, or without one: approved
    /// meanwhile? Blocks.
    static func collect(_ handle: Int64, code: String?) throws -> Progress {
        try result(weft_collect(handle, code))
    }

    static func cancel(_ handle: Int64) {
        weft_cancel(handle)
    }

    static func summary(state: String) throws -> Summary {
        try result(weft_summary(state))
    }

    static func defaultProfile() throws -> String {
        try result(weft_default_profile())
    }

    static func offers(profile: String, state: String, routes: String?) throws -> [Offer] {
        let offers: Offers = try result(weft_offers(profile, state, routes))
        return offers.all
    }

    /// The decisions `routes` with `names` (routes' prefixes and zones, see
    /// `Offer.name`) accepted, or rejected.
    static func decide(_ routes: String?, names: [String], accept: Bool) throws -> String {
        try result(weft_decide(routes, names.joined(separator: "\n"), accept))
    }

    /// A profile's own inbound firewall rules.
    static func inboundRules(profile: String) throws -> [InboundRule] {
        try result(weft_inbound_rules(profile))
    }

    /// The profile with another inbound rule: `proto` is tcp, udp, icmp or
    /// any; no `port` ("53317" or "8000-8999"): every port; `groups`
    /// separated by commas, nil: everyone.
    static func addInboundRule(profile: String, proto: String, port: String?, groups: String?) throws -> String {
        try result(weft_add_inbound_rule(profile, proto, port, groups))
    }

    /// The profile without the rule at `index` in `inboundRules`.
    static func removeInboundRule(profile: String, index: Int) throws -> String {
        try result(weft_remove_inbound_rule(profile, index))
    }

    /// Runs an enrolled profile's enrollment thread while its tunnel is
    /// down.
    static func startEnrollment(profile: String, state: String) throws -> Int64 {
        try result(weft_start_enrollment(profile, state))
    }

    static func stopEnrollment(_ handle: Int64) {
        weft_stop_enrollment(handle)
    }

    /// The enrollment thread's next event; blocks. nil once it has ended.
    static func event(_ handle: Int64) -> Event? {
        try? optional(weft_event(handle))
    }

    /// The last event's state is stored, or not, because of `error`.
    static func stored(_ handle: Int64, error: String?) {
        weft_stored(handle, error)
    }

    /// Starts signing in again: where. Blocks.
    static func reauth(_ handle: Int64) throws -> String {
        try result(weft_reauth(handle))
    }

    /// Finishes signing in again; blocks.
    static func reauthCode(_ handle: Int64, code: String) throws -> CodeResult {
        try result(weft_reauth_code(handle, code))
    }

    /// Asks the server for a new configuration now; blocks.
    static func refresh(_ handle: Int64) throws -> Refreshed {
        try result(weft_refresh(handle))
    }
}

/// The node's end of the tunnel: its packets, both ways. Safe to use from
/// any thread; see `Weft.wait` for when it ends.
final class Packets: @unchecked Sendable {
    private let packets: OpaquePointer

    /// nil if the node isn't running (anymore).
    init?(_ handle: Int64) {
        guard let packets = weft_packets_open(handle) else { return nil }
        self.packets = packets
    }

    deinit {
        weft_packets_free(packets)
    }

    /// The system's packet, to the node (dropped if it can't keep up).
    func send(_ packet: Data) {
        packet.withUnsafeBytes { bytes in
            guard let start = bytes.bindMemory(to: UInt8.self).baseAddress else { return }
            _ = weft_packets_send(packets, start, bytes.count)
        }
    }

    /// The node's next packets for the system: waits for one, then takes
    /// what else is there, up to `most`; nil once the node has ended.
    /// `buffer`: room for one packet, kept between calls.
    func receive(_ buffer: inout [UInt8], most: Int) -> [Data]? {
        var received: [Data] = []
        while received.count < most {
            let n = buffer.withUnsafeMutableBufferPointer { bytes in
                weft_packets_receive(packets, bytes.baseAddress!, bytes.count, received.isEmpty)
            }
            if n < 0 && received.isEmpty { return nil }
            if n <= 0 { break }
            received.append(Data(buffer[..<n]))
        }
        return received
    }
}

/// What a profile's tunnel needs; prefixes as "fd00::2/64".
struct Interface: Decodable, Equatable {
    let name: String
    let addresses: [String]
    let routes: [String]
    let mtu: Int
    /// With `[dns] resolver`: the addresses of Weft's resolver.
    let dns: [String]
    /// The zones it answers for: names in them go to it, all others to the
    /// network's own DNS servers.
    var zones: [String]

    /// Whether a running node can stay for `other`: it takes new zones
    /// while it runs, anything else needs a new one.
    func sameTunnel(as other: Interface) -> Bool {
        var mine = self
        mine.zones = other.zones
        return mine == other
    }
}

/// A query for the network's own DNS servers.
struct DNSQuery: Decodable {
    let id: UInt64
    /// Escaped, with a dot at the end, as `DNSServiceQueryRecord` takes it.
    let name: String
    let type: UInt16
    let `class`: UInt16
}

struct DNSRecord: Encodable, Equatable {
    let name: String
    let type: UInt16
    let `class`: UInt16
    let ttl: UInt32
    let data: [UInt8]
}

struct DNSAnswer {
    /// 0: no error, 3: no such name.
    let rcode: Int
    let records: [DNSRecord]
}

/// Weft's DNS resolver: its zones, the bundle's zones left out, and its
/// counters (`weft status dns`).
struct DNSStatus: Codable, Equatable {
    struct Zone: Codable, Equatable {
        let zones: [String]
        let servers: [Server]
        let fallback: Bool
    }

    struct Server: Codable, Equatable {
        let address: String
        /// Asked through Weft.
        let overlay: Bool
    }

    let zones: [Zone]
    let counters: [String: Int64]
}

/// An invite: the server, the CA's fingerprint, whether it has an
/// enrollment code, and whether it's for a machine, whose firewall the
/// server manages.
struct InviteInfo: Decodable, Equatable {
    let server: String
    let ca: String?
    let code: Bool
    let machine: Bool
}

/// How an enrollment goes on: done with `state`; or, kept as `handle`, the
/// user signs in at `url` and enters the code, or (neither) waits for
/// approval; or it failed with `error`, and `again` another code may be
/// tried.
struct Progress: Decodable {
    let handle: Int64?
    let url: String?
    let state: String?
    let error: String?
    let again: Bool?
}

/// An enrolled profile's state, for the user.
struct Summary: Decodable {
    let server: String
    /// The network's name (its CA's); empty if it has none.
    let network: String
    /// The device's name, in its certificate.
    let name: String
    let addresses: [String]
    let groups: [String]
    /// Unix seconds.
    let notAfter: UInt64
    let valid: Bool
    let removed: Bool
    /// A machine: the server manages its firewall, routes and DNS zones.
    let machine: Bool
}

/// What an enrolled profile's network offers: a route to `name`, a prefix,
/// through the node at `via`; or, with `zone`, DNS servers of its own,
/// `via`, for the names in the zone `name`; or, with `segment`, what that
/// segment carries: multicast or broadcast to `via`, between the segment's
/// devices (`name` is then "segment=destination").
struct Offer: Equatable, Identifiable {
    enum State: String, Decodable {
        case accepted, rejected
        /// Not used until the user decides.
        case undecided
        /// Not used, for `reason`.
        case leftOut = "left_out"
    }

    let name: String
    let zone: Bool
    let via: String
    let state: State
    /// It takes the place of something on the Internet: public addresses
    /// or names.
    let `public`: Bool
    let reason: String?
    var segment: String?

    var id: String { name }
    /// A default route: all of the device's traffic.
    var isDefault: Bool { name.hasSuffix("/0") }
}

/// What `weft_offers` gives.
private struct Offers: Decodable {
    struct Route: Decodable {
        let prefix, via: String
        let state: Offer.State
        let `public`: Bool
        let reason: String?
    }

    struct Zone: Decodable {
        let zone: String
        let servers: [String]
        let state: Offer.State
        let `public`: Bool
        let reason: String?
    }

    struct Carried: Decodable {
        let segment, destination: String
        let state: Offer.State
        let reason: String?
    }

    let routes: [Route]
    let zones: [Zone]
    let segments: [Carried]

    var all: [Offer] {
        routes.map {
            Offer(name: $0.prefix, zone: false, via: $0.via, state: $0.state, public: $0.public, reason: $0.reason)
        } + zones.map {
            Offer(
                name: $0.zone, zone: true, via: $0.servers.joined(separator: ", "), state: $0.state,
                public: $0.public, reason: $0.reason)
        } + segments.map {
            Offer(
                name: "\($0.segment)=\($0.destination)", zone: false, via: $0.destination, state: $0.state,
                public: false, reason: $0.reason, segment: $0.segment)
        }
    }
}

/// An inbound firewall rule of a profile: `proto` to `port` (nil: every
/// one) from the `groups` or addresses in `cidrs` (both nil: from everyone),
/// to this device, or the networks `localCidrs` behind it.
struct InboundRule: Decodable, Equatable {
    let proto: String
    let port: String?
    let groups, cidrs, localCidrs: [String]?

    enum CodingKeys: String, CodingKey {
        case proto, port, groups, cidrs
        case localCidrs = "local_cidrs"
    }
}

/// What an enrollment thread tells the app.
struct Event: Decodable {
    enum Kind: String, Decodable {
        /// Store `state`, then call `Weft.stored`.
        case store
        /// A notice for the user: `text`, with `id` and `time`.
        case notice
        /// The user has to sign in again.
        case reauth
    }

    let kind: Kind
    let state: String?
    let text: String?
    let id: Int64?
    let time: Int64?
}

/// What became of a code: nothing, if it worked.
struct CodeResult: Codable {
    let error: String?
    /// Whether another code may be tried.
    let again: Bool?
}

/// What asking for a new configuration came to.
enum Refreshed: String, Codable {
    case updated, unchanged
    case tooSoon = "too_soon"
}
