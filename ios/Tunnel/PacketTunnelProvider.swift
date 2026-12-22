import Foundation
import NetworkExtension

/// The packet tunnel: runs a Weft node on the tunnel the system gives us, in
/// a process of its own, for the selected profile. The app, the Settings app
/// and Connect On Demand start it.
///
/// While it runs, it owns the profile's enrollment thread (see `EventLoop`):
/// the running node's, or, before that, one alone, to wait for a new
/// certificate. Whatever comes next only starts once everything before it
/// has ended.
///
/// Everything here runs on `queue`, except the packets.
final class PacketTunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {
    private struct Running {
        let handle: Int64
        let profile: Profile
        /// What the tunnel's settings and the node are made for.
        var interface: Interface
        /// Until when the certificate is valid; 0 if not enrolled.
        var notAfter: UInt64
        /// The routes its network offers that the user hasn't decided on:
        /// told once about new ones.
        var undecided: Set<String>
        let watcher: NetworkWatcher
    }

    /// The enrollment thread alone, for a certificate to connect with.
    private struct Waiting {
        let handle: Int64
        /// It got one.
        var valid = false
        /// Why it ended without.
        var failure: String?
    }

    private let queue = DispatchQueue(label: "weft")
    private let pump = PacketPump()
    private var running: Running?
    private var waiting: Waiting?

    /// Nodes and event loops that haven't ended yet, and settings the system
    /// is still applying.
    private var ending = 0

    /// What to do once everything has ended (connect again).
    private var next: (() -> Void)?

    /// The system waits for these: the start, and the stop.
    private var starting: ((Error?) -> Void)?
    private var stopping: (() -> Void)?

    /// Told to stop: nothing starts anymore.
    private var stopRequested = false

    /// How long a start waits for a new certificate.
    private static let certificateWait = DispatchTimeInterval.seconds(45)

    override init() {
        Crash.register(tunnel: true)
        super.init()
    }

    // MARK: The system's side

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        queue.async {
            self.stopRequested = false
            self.starting = completionHandler
            // an earlier stop may have been too slow to wait for
            self.next = { self.connect() }
            self.goOn()
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        queue.async {
            Log.info("stopping (reason \(reason.rawValue))")
            self.next = nil
            self.stopRequested = true
            self.stopping = completionHandler
            self.stopAll()
            self.goOn()
            // the node tells its peers first; don't let the system wait for
            // long, whatever happens
            self.queue.asyncAfter(deadline: .now() + 5) {
                if self.stopRequested { self.stopped() }
            }
        }
    }

    override func wake() {
        // the addresses may be stale, and so may the NAT's mappings
        queue.async { self.running?.watcher.tell() }
    }

    // MARK: Connecting

    /// Connects with the selected profile; nothing else runs.
    private func connect() {
        Report(profile: nil).write()
        do {
            let profiles = try Profiles()
            guard let id = profiles.selected(), let profile = profiles.profile(id) else {
                throw Weft.Failure(message: Texts.noProfile)
            }
            Report(profile: id).write()
            if let state = try profiles.state(id) {
                let summary = try Weft.summary(state: state)
                if summary.removed { throw Weft.Failure(message: Texts.removed) }
                if !summary.valid {
                    try waitForCertificate(profiles, profile, state)
                    return
                }
            }
            try setUp(profiles, profile)
        } catch {
            fail(error.localizedDescription)
        }
    }

    /// The tunnel's settings, then the node on it: the resolver needs the
    /// tunnel's addresses.
    private func setUp(_ profiles: Profiles, _ profile: Profile) throws {
        let interface = try profiles.inspect(profile.id)
        // without a node, nobody takes the system's packets meanwhile
        ending += 1
        setTunnelNetworkSettings(TunnelSettings.make(interface)) { error in
            self.queue.async {
                self.ending -= 1
                // stopped, or told to start anew, meanwhile
                if self.stopRequested || self.next != nil {
                    self.goOn()
                    return
                }
                do {
                    if let error { throw error }
                    try self.run(profiles, profile, interface)
                } catch {
                    self.fail(error.localizedDescription)
                }
            }
        }
    }

    private func run(_ profiles: Profiles, _ profile: Profile, _ interface: Interface) throws {
        let id = profile.id
        let state = try profiles.state(id)
        // from here on, no other enrollment thread changes the state
        let owner = try state.map { _ in try profiles.claim(id) }
        let notAfter = try state.map { try Weft.summary(state: $0).notAfter } ?? 0
        let resolvers = Set(interface.dns)
        let handle = try Weft.start(
            profile: profiles.read(id), state: state, routes: profiles.routes(id),
            dnsServers: SystemDNS.servers(except: resolvers))
        ending += 1
        let resolver = interface.dns.isEmpty ? nil : SystemResolver(handle: handle)
        let watcher = NetworkWatcher(handle: handle, resolvers: resolvers, resolver: resolver, queue: queue)
        running = Running(
            handle: handle, profile: profile, interface: interface,
            notAfter: notAfter, undecided: profiles.undecidedRoutes(id),
            watcher: watcher)
        if let owner {
            ending += 1
            EventLoop.run(
                handle, profiles: profiles, profile: profile, owner: owner, queue: queue,
                callbacks: .init(
                    state: { self.newState(profiles, handle, $0) },
                    end: { self.ended() }))
        }
        if let packets = Packets(handle) {
            pump.start(packets, packetFlow)
        }
        resolver?.run()
        let waiter = Thread {
            let reason = Weft.wait(handle)
            self.queue.async { self.nodeEnded(handle, reason) }
        }
        waiter.name = "weft-wait"
        waiter.start()
        Log.info("connected with \(profile.name)")
        reasserting = false
        starting?(nil)
        starting = nil
    }

    /// Runs the enrollment thread alone, for a profile whose certificate
    /// expired: it renews it if the server lets it. Not for long: the user
    /// may have to sign in again, which only works in the app.
    private func waitForCertificate(_ profiles: Profiles, _ profile: Profile, _ state: String) throws {
        let owner = try profiles.claim(profile.id)
        let handle = try Weft.startEnrollment(profile: profiles.read(profile.id), state: state)
        waiting = Waiting(handle: handle)
        ending += 1
        Report(profile: profile.id, waiting: true).write()
        let finish = { (change: (inout Waiting) -> Void) in
            guard self.waiting?.handle == handle else { return }
            change(&self.waiting!)
            Weft.stopEnrollment(handle)
        }
        EventLoop.run(
            handle, profiles: profiles, profile: profile, owner: owner, queue: queue,
            callbacks: .init(
                state: { state in
                    guard let summary = try? Weft.summary(state: state) else { return }
                    if summary.removed {
                        finish { $0.failure = Texts.removed }
                    } else if summary.valid {
                        finish { $0.valid = true }
                    }
                },
                reauth: { finish { $0.failure = Texts.reauth } },
                end: {
                    let ended = self.waiting
                    self.waiting = nil
                    if !self.stopRequested && self.next == nil {
                        if ended?.valid == true {
                            self.next = { self.connect() }
                        } else {
                            self.next = { self.fail(ended?.failure ?? Texts.expired) }
                        }
                    }
                    self.ended()
                }))
        queue.asyncAfter(deadline: .now() + PacketTunnelProvider.certificateWait) {
            finish { if !$0.valid { $0.failure = $0.failure ?? Texts.expired } }
        }
    }

    /// Starts anew, with the profile as it is now; the system shows that
    /// it's connecting again.
    private func reconnect() {
        if stopRequested { return }
        // (the first start hasn't ended otherwise)
        if starting == nil { reasserting = true }
        next = { self.connect() }
        stopAll()
        goOn()
    }

    // MARK: Ending

    private func stopAll() {
        if let running { Weft.stop(running.handle) }
        if let waiting { Weft.stopEnrollment(waiting.handle) }
    }

    /// The node has stopped, by `stopAll` if `reason` is nil.
    private func nodeEnded(_ handle: Int64, _ reason: String?) {
        if let running, running.handle == handle {
            running.watcher.stop()
            self.running = nil
            if !stopRequested && next == nil {
                // by itself: an error, or the server removed the device
                let state = try? Profiles().state(running.profile.id)
                let removed = state.flatMap { try? Weft.summary(state: $0) }?.removed ?? false
                next = { self.fail(removed ? Texts.removed : reason ?? "Weft stopped.") }
            }
        }
        ended()
    }

    /// A node or event loop has ended.
    private func ended() {
        ending -= 1
        goOn()
    }

    /// Once everything has ended: what's next, or tell the system.
    private func goOn() {
        guard ending == 0 else { return }
        if stopRequested {
            stopped()
        } else if let next {
            self.next = nil
            next()
        }
    }

    private func stopped() {
        starting?(Weft.Failure(message: "stopped"))
        starting = nil
        stopping?()
        stopping = nil
    }

    /// Nothing runs: the tunnel ends, and the app shows why.
    private func fail(_ message: String) {
        Log.error("can't connect: \(message)")
        var report = Report.read()
        report.waiting = false
        report.failure = message
        report.write()
        let error = NSError(
            domain: "dev.nefario.weft", code: 1, userInfo: [NSLocalizedDescriptionKey: message])
        if let starting {
            self.starting = nil
            starting(error)
        } else {
            cancelTunnelWithError(error)
        }
    }

    // MARK: Enrollment

    /// A new state from the running node's enrollment thread. The node took
    /// it already, if it could: also new zones, which the system has to
    /// learn too.
    private func newState(_ profiles: Profiles, _ handle: Int64, _ state: String) {
        guard var current = running, current.handle == handle,
              let summary = try? Weft.summary(state: state) else { return }
        // the node stops by itself
        if summary.removed { return }
        let id = current.profile.id
        if summary.notAfter != current.notAfter {
            // a new certificate: signed in again, if that was needed
            current.notAfter = summary.notAfter
            profiles.setReauth(id, false)
            Notifications.signedIn()
        }
        let undecided = profiles.undecidedRoutes(id)
        if !undecided.isSubset(of: current.undecided) {
            Notifications.routes(current.profile.name)
        }
        current.undecided = undecided
        let interface = try? profiles.inspect(id)
        if let interface, interface.sameTunnel(as: current.interface), interface != current.interface {
            Log.info("new DNS zones: \(interface.zones.joined(separator: ", "))")
            current.interface = interface
            setTunnelNetworkSettings(TunnelSettings.make(interface)) { error in
                if let error { Log.error("can't set the new DNS zones: \(error.localizedDescription)") }
            }
        }
        running = current
        if let interface, interface != current.interface {
            Log.info("the new configuration needs another tunnel: connecting again")
            reconnect()
        }
    }

    // MARK: The app's side

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        let answer = { (answer: Answer) -> Void in
            completionHandler?(try? JSONEncoder().encode(answer))
        }
        guard let request = try? JSONDecoder().decode(Request.self, from: messageData) else {
            answer(Answer(error: "unknown request"))
            return
        }
        queue.async {
            switch request {
            case .reconnect:
                self.reconnect()
                answer(Answer())
            case .reauth(let profile):
                self.ask(profile, answer) { Answer(url: try Weft.reauth($0)) }
            case .reauthCode(let profile, let code):
                self.ask(profile, answer) { handle in
                    let result = try Weft.reauthCode(handle, code: code)
                    if result.error == nil {
                        try Profiles().setReauth(profile, false)
                        Notifications.signedIn()
                    }
                    return Answer(code: result)
                }
            case .refresh(let profile):
                self.ask(profile, answer) { Answer(refreshed: try Weft.refresh($0)) }
            case .dnsStatus(let profile):
                self.ask(profile, answer) { Answer(dns: Weft.dnsStatus($0)) }
            }
        }
    }

    /// Runs `call` with the node of `profile`, on a thread of its own: it
    /// blocks (network).
    private func ask(_ profile: String, _ answer: @escaping (Answer) -> Void, _ call: @escaping (Int64) throws -> Answer) {
        guard let running, running.profile.id == profile else {
            answer(Answer(error: Texts.busy))
            return
        }
        let thread = Thread {
            do {
                answer(try call(running.handle))
            } catch {
                answer(Answer(error: error.localizedDescription))
            }
        }
        thread.name = "weft-ask"
        thread.start()
    }
}
