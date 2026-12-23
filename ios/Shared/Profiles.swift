import CryptoKit
import Foundation
import Security

/// A stored profile: its files' name, its name (the network's for an
/// enrolled one, else the certificate's, until the user renames it), and
/// whether it's enrolled.
struct Profile: Identifiable, Equatable, Hashable {
    let id: String
    let name: String
    let enrolled: Bool
}

/// A notice from an enrollment server. `time`: Unix seconds.
struct Notice: Codable, Identifiable, Equatable {
    let id: Int64
    let time: Int64
    let text: String
}

/// Profiles, in the directory the app and its extension share, encrypted
/// (AES-GCM) with a key in the device's keychain, which no backup and no
/// other device gets. Both processes use them, so everything is read from
/// the files every time.
///
/// An enrolled profile has the local part of its configuration (`id.bin`)
/// and the enrollment's state (`id.state`, holding the key), which only the
/// owner of its enrollment thread changes (see `claim`). Its notices,
/// whether the user has to sign in again, and the user's decisions on its
/// network's routes are kept beside them.
///
/// The files, and the key, can be read once the device was unlocked after
/// it started: before that, the extension can't connect on demand.
final class Profiles: @unchecked Sendable {
    private let directory: URL
    private let key: SymmetricKey

    private static let mostNotices = 32
    private static let suffixes = ["bin", "state", "name", "reauth", "notices", "routes", "owner"]

    /// For tests: any directory and key.
    init(directory: URL, key: SymmetricKey) throws {
        self.directory = directory.appending(path: "profiles")
        self.key = key
        try FileManager.default.createDirectory(at: self.directory, withIntermediateDirectories: true)
        // useless without the key, which backups don't have
        var url = self.directory
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? url.setResourceValues(values)
    }

    convenience init() throws {
        try self.init(directory: Group.directory(), key: ProfileKey.get())
    }

    // MARK: Files

    private func file(_ id: String, _ suffix: String) -> URL {
        directory.appending(path: "\(id).\(suffix)")
    }

    private func exists(_ id: String, _ suffix: String) -> Bool {
        FileManager.default.fileExists(atPath: file(id, suffix).path(percentEncoded: false))
    }

    /// Replaces the file atomically.
    private func write(_ id: String, _ suffix: String, _ data: Data) throws {
        try data.write(
            to: file(id, suffix), options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }

    private func seal(_ id: String, _ suffix: String, _ text: String) throws {
        // bound to its name: files can't be swapped for one another
        let sealed = try AES.GCM.seal(Data(text.utf8), using: key, authenticating: Data("\(id).\(suffix)".utf8))
        guard let combined = sealed.combined else { throw Weft.Failure(message: "can't encrypt") }
        try write(id, suffix, combined)
    }

    private func open(_ id: String, _ suffix: String) throws -> String {
        let box = try AES.GCM.SealedBox(combined: Data(contentsOf: file(id, suffix)))
        let plain = try AES.GCM.open(box, using: key, authenticating: Data("\(id).\(suffix)".utf8))
        return String(decoding: plain, as: UTF8.self)
    }

    // MARK: Profiles

    func list() -> [Profile] {
        let files = (try? FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)) ?? []
        return files.filter { $0.pathExtension == "name" }
            .compactMap { file in
                guard let name = try? String(contentsOf: file, encoding: .utf8) else { return nil }
                let id = file.deletingPathExtension().lastPathComponent
                return Profile(id: id, name: name, enrolled: exists(id, "state"))
            }
            .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    func profile(_ id: String) -> Profile? {
        list().first { $0.id == id }
    }

    /// Checks the profile, and stores it.
    @discardableResult
    func add(_ text: String) throws -> Profile {
        let name = try Weft.inspect(profile: text, state: nil, routes: nil).name
        return try store(name: name, profile: text, state: nil, routes: nil)
    }

    /// Stores a new enrollment's profile: named after the network.
    /// `machine`: the user enrolled it as one.
    func addEnrolled(state: String, machine: Bool) throws -> Profile {
        let profile = try Weft.defaultProfile()
        let network = try Weft.summary(state: state).network
        let name = network.isEmpty
            ? try Weft.inspect(profile: profile, state: state, routes: nil).name
            : network
        let routes = machine ? try Weft.machineDecisions() : nil
        return try store(name: name, profile: profile, state: state, routes: routes)
    }

    private func store(name: String, profile: String, state: String?, routes: String?) throws -> Profile {
        let id = UUID().uuidString
        do {
            try seal(id, "bin", profile)
            if let routes { try seal(id, "routes", routes) }
            if let state { try seal(id, "state", state) }
            // last: this one lists it
            try write(id, "name", Data(name.utf8))
        } catch {
            delete(id)
            throw error
        }
        if selected() == nil { select(id) }
        return Profile(id: id, name: name, enrolled: state != nil)
    }

    /// Gives the profile another name, only here (the server never sees it).
    func rename(_ id: String, to name: String) throws {
        try write(id, "name", Data(name.utf8))
    }

    func delete(_ id: String) {
        for suffix in Profiles.suffixes {
            try? FileManager.default.removeItem(at: file(id, suffix))
        }
    }

    /// The profile to connect to: the last one chosen (also on demand).
    func selected() -> String? {
        guard let id = try? String(contentsOf: directory.appending(path: "selected"), encoding: .utf8),
              exists(id, "bin") else { return nil }
        return id
    }

    func select(_ id: String) {
        do {
            try Data(id.utf8).write(
                to: directory.appending(path: "selected"),
                options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        } catch {
            Log.error("can't select a profile: \(error.localizedDescription)")
        }
    }

    func read(_ id: String) throws -> String {
        try open(id, "bin")
    }

    /// An enrolled profile's state; nil if it isn't enrolled.
    func state(_ id: String) throws -> String? {
        exists(id, "state") ? try open(id, "state") : nil
    }

    // MARK: Enrollment

    /// Whoever starts an enrollment thread for the profile owns its state
    /// from then on: a thread that was started earlier, in the other
    /// process, can't change it anymore (it would renew too, and one of the
    /// two keys would be lost). Gives what `writeState` takes.
    func claim(_ id: String) throws -> String {
        let owner = UUID().uuidString
        try write(id, "owner", Data(owner.utf8))
        return owner
    }

    /// Replaces the state, unless somebody else claimed it, or the profile
    /// is gone.
    func writeState(_ id: String, _ state: String, owner: String) throws {
        guard (try? String(contentsOf: file(id, "owner"), encoding: .utf8)) == owner else {
            throw Weft.Failure(message: "another enrollment thread has taken over")
        }
        try seal(id, "state", state)
        Changes.post()
    }

    /// The user's decisions on what the network offers; nil before the first.
    func routes(_ id: String) throws -> String? {
        exists(id, "routes") ? try open(id, "routes") : nil
    }

    /// The routes, DNS zones and segments an enrolled profile's network offers,
    /// and what became of them; empty for one that isn't enrolled, or can't be
    /// read.
    func offers(_ id: String) -> [Offer] {
        do {
            guard let state = try state(id) else { return [] }
            return try Weft.offers(profile: read(id), state: state, routes: routes(id))
        } catch {
            Log.error("can't read what a profile's network offers: \(error.localizedDescription)")
            return []
        }
    }

    func undecided(_ id: String) -> Set<String> {
        Set(offers(id).filter { $0.state == .undecided }.map(\.name))
    }

    /// Accepts (or rejects) `names` (see `Offer.name`) from now on.
    func decide(_ id: String, _ names: [String], accept: Bool) throws {
        try seal(id, "routes", Weft.decide(routes(id), names: names, accept: accept))
    }

    /// The profile's own inbound firewall rules.
    func rules(_ id: String) throws -> [InboundRule] {
        try Weft.inboundRules(profile: read(id))
    }

    /// Adds an inbound rule (see `Weft.addInboundRule`).
    func addRule(_ id: String, proto: String, port: String?, groups: String?) throws {
        try seal(id, "bin", Weft.addInboundRule(profile: read(id), proto: proto, port: port, groups: groups))
    }

    /// Removes the rule at `index` in `rules`.
    func removeRule(_ id: String, at index: Int) throws {
        try seal(id, "bin", Weft.removeInboundRule(profile: read(id), index: index))
    }

    /// What the profile's tunnel needs, as it is now.
    func inspect(_ id: String) throws -> Interface {
        try Weft.inspect(profile: read(id), state: state(id), routes: routes(id))
    }

    /// Whether the enrollment server wants the user to sign in again.
    func reauth(_ id: String) -> Bool {
        exists(id, "reauth")
    }

    func setReauth(_ id: String, _ needed: Bool) {
        if needed {
            try? write(id, "reauth", Data())
        } else {
            try? FileManager.default.removeItem(at: file(id, "reauth"))
        }
        Changes.post()
    }

    /// The notices, newest first.
    func notices(_ id: String) -> [Notice] {
        guard let text = try? open(id, "notices") else { return [] }
        return (try? JSONDecoder().decode([Notice].self, from: Data(text.utf8))) ?? []
    }

    /// Keeps a notice (the newest ones); false if it was known already.
    func addNotice(_ id: String, _ notice: Notice) -> Bool {
        let known = notices(id)
        if known.contains(where: { $0.id == notice.id }) { return false }
        do {
            let json = try JSONEncoder().encode(Array(([notice] + known).prefix(Profiles.mostNotices)))
            try seal(id, "notices", String(decoding: json, as: UTF8.self))
        } catch {
            Log.error("can't keep a notice: \(error.localizedDescription)")
        }
        Changes.post()
        return true
    }
}

/// The profiles' key, in the keychain: only on this device, and only after
/// it was unlocked once.
enum ProfileKey {
    private static var query: [CFString: Any] {
        var query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: "dev.nefario.weft",
            kSecAttrAccount: "profiles",
            kSecUseDataProtectionKeychain: true,
        ]
        #if !targetEnvironment(simulator)
        // an app group is a keychain access group too: the extension's
        query[kSecAttrAccessGroup] = Group.name
        #endif
        return query
    }

    /// The key, made at the first use.
    static func get() throws -> SymmetricKey {
        if let key = try load() { return key }
        let key = SymmetricKey(size: .bits256)
        var item = query
        item[kSecAttrAccessible] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        item[kSecValueData] = key.withUnsafeBytes { Data($0) }
        let status = SecItemAdd(item as CFDictionary, nil)
        // the other process was first
        if status == errSecDuplicateItem, let key = try load() { return key }
        guard status == errSecSuccess else { throw failure(status) }
        return key
    }

    private static func load() throws -> SymmetricKey? {
        var item = query
        item[kSecReturnData] = true
        var found: CFTypeRef?
        let status = SecItemCopyMatching(item as CFDictionary, &found)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = found as? Data, data.count == 32 else { throw failure(status) }
        return SymmetricKey(data: data)
    }

    private static func failure(_ status: OSStatus) -> Weft.Failure {
        if status == errSecInteractionNotAllowed {
            return Weft.Failure(message: "Unlock the device once first: the profiles are encrypted until then.")
        }
        let text = SecCopyErrorMessageString(status, nil) as String? ?? "error \(status)"
        return Weft.Failure(message: "The profiles' key isn't in the keychain: \(text)")
    }
}
