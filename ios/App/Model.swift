import Foundation
import NetworkExtension
import Observation

/// Runs `call`, which blocks (network, or the node), off the main thread and
/// Swift's own few.
func blocking<T>(_ call: @escaping () throws -> T) async throws -> T {
    try await withCheckedThrowingContinuation { continuation in
        DispatchQueue.global(qos: .userInitiated).async {
            continuation.resume(with: Result { try call() })
        }
    }
}

/// An invite to join a network with, from a link; empty: the user types it.
struct Invite: Identifiable {
    let id = UUID()
    var text = ""
}

/// What's open over the list of profiles.
enum Sheet: Identifiable {
    case join(Invite)
    case details(Profile)
    case offers(Profile)
    case firewall(Profile)
    case signIn(Profile)

    var id: String {
        switch self {
        case .join(let invite): "join \(invite.id)"
        case .details(let profile): "details \(profile.id)"
        case .offers(let profile): "offers \(profile.id)"
        case .firewall(let profile): "firewall \(profile.id)"
        case .signIn(let profile): "sign in \(profile.id)"
        }
    }
}

/// The app's state, and what the user does with it.
@MainActor
@Observable
final class Model {
    private(set) var profiles: Profiles?
    private(set) var list: [Profile] = []
    private(set) var selected: String?
    /// The profiles whose user has to sign in again.
    private(set) var reauthNeeded: Set<String> = []
    /// Those whose networks offer something to decide on.
    private(set) var offersToReview: Set<String> = []
    private(set) var status: NEVPNStatus = .invalid
    private(set) var onDemand = false
    private(set) var report = Report()
    /// Why Weft ended the app or the extension, not yet seen.
    private(set) var crashes: [Crash] = []
    /// Counted up when a profile's files may have changed (notices, signing
    /// in, decisions): views that read them look again.
    private(set) var changes = 0

    /// Something to tell the user, e.g. why an import failed.
    var message: String?
    var sheet: Sheet?

    @ObservationIgnored private let tunnel = Tunnel()
    @ObservationIgnored private var alone: Alone?
    /// When the user last had each profile ask its server.
    @ObservationIgnored private var refreshedAt: [String: ContinuousClock.Instant] = [:]

    init() {
        do {
            profiles = try Profiles()
        } catch {
            message = error.localizedDescription
        }
        reload()
        let center = NotificationCenter.default
        for name in [Notification.Name.NEVPNStatusDidChange, Changes.changed] {
            // (never removed: the model lives as long as the app)
            _ = center.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated { self?.reload() }
            }
        }
        Task { [weak self] in
            try? await self?.tunnel.load()
            self?.reload()
        }
    }

    /// Reads everything anew.
    func reload() {
        // the device may have been locked since it started
        if profiles == nil { profiles = try? Profiles() }
        list = profiles?.list() ?? []
        selected = profiles?.selected()
        let enrolled = list.filter(\.enrolled).map(\.id)
        reauthNeeded = Set(enrolled.filter { profiles?.reauth($0) ?? false })
        offersToReview = Set(enrolled.filter { !(profiles?.undecided($0).isEmpty ?? true) })
        status = tunnel.status
        onDemand = tunnel.onDemand
        report = Report.read()
        crashes = Crash.read()
        changes += 1
    }

    var active: Bool {
        switch status {
        case .connecting, .connected, .reasserting, .disconnecting: true
        default: false
        }
    }

    /// Whether the tunnel runs, or starts, with this profile.
    func runs(_ profile: Profile) -> Bool {
        active && report.profile == profile.id
    }

    private func name(_ id: String?) -> String {
        list.first { $0.id == id }?.name ?? ""
    }

    var statusText: String {
        switch status {
        case .connecting, .reasserting:
            report.waiting
                ? "Waiting for a new certificate for \(name(report.profile))…"
                : "Connecting to \(name(report.profile ?? selected))…"
        case .connected: "Connected: \(name(report.profile))"
        case .disconnecting: "Disconnecting…"
        default: report.failure.map { "Disconnected: \($0)" } ?? "Not connected"
        }
    }

    // MARK: The tunnel

    private func trying(_ what: () async throws -> Void) async {
        do {
            try await what()
        } catch {
            message = error.localizedDescription
        }
        reload()
    }

    func connect() async {
        Notifications.allow()
        await trying {
            await stopAlone()
            try await tunnel.start()
        }
    }

    func disconnect() async {
        await trying { try await tunnel.stop() }
    }

    func setOnDemand(_ enabled: Bool) async {
        await trying {
            await stopAlone()
            try await tunnel.setOnDemand(enabled)
        }
    }

    /// Chooses a profile; while connected, switches to it, like Wi-Fi.
    func select(_ profile: Profile) async {
        let switching = active && report.profile != profile.id
        profiles?.select(profile.id)
        reload()
        if switching { await reconnect() }
    }

    /// The running tunnel starts anew with the selected profile as it is
    /// now.
    func reconnect() async {
        await trying { _ = try await tunnel.ask(.reconnect) }
    }

    // MARK: Profiles

    func add(_ file: URL) {
        do {
            guard let profiles else { return }
            // a file from outside the app
            let scoped = file.startAccessingSecurityScopedResource()
            defer { if scoped { file.stopAccessingSecurityScopedResource() } }
            try profiles.add(String(contentsOf: file, encoding: .utf8))
        } catch {
            message = "This profile can't be used: \(error.localizedDescription)"
        }
        reload()
    }

    func rename(_ profile: Profile, to name: String) {
        do {
            try profiles?.rename(profile.id, to: name)
        } catch {
            message = error.localizedDescription
        }
        reload()
    }

    /// Deletes a profile: the tunnel stops first if it runs with it.
    func delete(_ profile: Profile) async {
        await trying {
            if runs(profile) { try await tunnel.stop() }
            if alone?.profile == profile.id { await stopAlone() }
            profiles?.delete(profile.id)
            // nothing left to connect to
            if profiles?.selected() == nil && tunnel.onDemand { try await tunnel.setOnDemand(false) }
        }
    }

    func seen(_ crash: Crash) {
        crash.seen()
        reload()
    }

    // MARK: Enrollment

    private func stopAlone() async {
        guard let alone else { return }
        self.alone = nil
        await alone.stop()
    }

    /// Asks the profile's enrollment thread: the extension's if the tunnel
    /// runs with the profile, else one here (kept until `stopAlone`).
    private func ask(_ profile: Profile, _ request: Request, here: @escaping (Int64) throws -> Answer) async throws -> Answer {
        if active {
            guard runs(profile) else { throw Weft.Failure(message: Texts.busy) }
            return try await tunnel.ask(request)
        }
        if alone?.profile != profile.id {
            await stopAlone()
            guard let profiles else { throw Weft.Failure(message: Texts.noProfile) }
            alone = try Alone(profiles, profile)
        }
        guard let handle = alone?.handle else { throw Weft.Failure(message: Texts.busy) }
        return try await blocking { try here(handle) }
    }

    /// Starts signing in again: where.
    func reauth(_ profile: Profile) async throws -> URL {
        let answer = try await ask(profile, .reauth(profile: profile.id)) { Answer(url: try Weft.reauth($0)) }
        guard let url = answer.url.flatMap(URL.init(string:)) else {
            throw Weft.Failure(message: "The server gave no address to sign in at.")
        }
        return url
    }

    /// Finishes it with the page's code.
    func reauthCode(_ profile: Profile, _ code: String) async throws -> CodeResult {
        // through whoever started it: otherwise, that's gone
        if !active && alone?.profile != profile.id {
            return CodeResult(error: "Signing in was interrupted: start again.", again: false)
        }
        let answer = try await ask(profile, .reauthCode(profile: profile.id, code: code)) {
            Answer(code: try Weft.reauthCode($0, code: code))
        }
        let result = answer.code ?? CodeResult(error: nil, again: nil)
        if result.error == nil {
            profiles?.setReauth(profile.id, false)
            Notifications.signedIn()
        }
        reload()
        return result
    }

    /// The user is done signing in, or gave up.
    func reauthEnded() async {
        await stopAlone()
        reload()
    }

    /// Asks the profile's server for a new configuration, at most once a
    /// minute.
    func refresh(_ profile: Profile) async {
        let now = ContinuousClock.now
        let tooSoon = "Checked less than a minute ago. Try again in a moment."
        if let last = refreshedAt[profile.id], now - last < .seconds(60) {
            message = tooSoon
            return
        }
        refreshedAt[profile.id] = now
        do {
            let answer = try await ask(profile, .refresh(profile: profile.id)) {
                Answer(refreshed: try Weft.refresh($0))
            }
            switch answer.refreshed {
            case .updated: message = "Got a new configuration from \(profile.name)."
            case .tooSoon: message = tooSoon
            default: message = "Nothing new from \(profile.name)."
            }
        } catch {
            message = "Can't check \(profile.name) for updates: \(error.localizedDescription)"
        }
        await stopAlone()
        reload()
    }

    /// The resolver's status, while the tunnel runs with the profile.
    func dnsStatus(_ profile: Profile) async -> DNSStatus? {
        guard status == .connected, runs(profile) else { return nil }
        return try? await tunnel.ask(.dnsStatus(profile: profile.id)).dns
    }
}
