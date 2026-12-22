import Foundation

/// What the app and its packet tunnel extension share: a directory (their
/// app group's), and a signal that something in it changed.
enum Group {
    /// The app group, from Info.plist (project.yml sets it for both). Also
    /// the group the profiles' key is in, in the keychain.
    static let name = Bundle.main.object(forInfoDictionaryKey: "WeftAppGroup") as? String ?? ""

    static func directory() throws -> URL {
        if let url = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: name) {
            return url
        }
        #if targetEnvironment(simulator)
        // unsigned builds have no app group; there's no extension either
        return URL.applicationSupportDirectory
        #else
        throw Weft.Failure(message: "The app group \(name) is missing: is the app signed with it?")
        #endif
    }
}

/// Tells the other process that something changed (a Darwin notification:
/// without content, and only while the other runs).
enum Changes {
    private static let name = "dev.nefario.weft.changed" as CFString

    static func post() {
        CFNotificationCenterPostNotification(
            CFNotificationCenterGetDarwinNotifyCenter(), CFNotificationName(name), nil, nil, true)
    }

    /// Posted in this process, on the main queue, after `observe`.
    static let changed = Notification.Name("WeftChanged")

    static func observe() {
        CFNotificationCenterAddObserver(
            CFNotificationCenterGetDarwinNotifyCenter(), nil,
            { _, _, _, _, _ in
                DispatchQueue.main.async { NotificationCenter.default.post(name: Changes.changed, object: nil) }
            },
            name, nil, .deliverImmediately)
    }
}

/// What the extension says about itself, beyond the VPN's status: kept in a
/// file, for the app.
struct Report: Codable, Equatable {
    /// The profile it runs with, or ran.
    var profile: String?
    /// Waiting for a new certificate, to connect then.
    var waiting = false
    /// Why it ended, if not because it was told to.
    var failure: String?

    private static func file() throws -> URL {
        try Group.directory().appending(path: "report.json")
    }

    static func read() -> Report {
        guard let data = try? Data(contentsOf: file()) else { return Report() }
        return (try? JSONDecoder().decode(Report.self, from: data)) ?? Report()
    }

    func write() {
        do {
            try JSONEncoder().encode(self).write(to: Report.file(), options: .atomic)
        } catch {
            Log.error("can't write the report: \(error.localizedDescription)")
        }
        Changes.post()
    }
}

/// Why Weft ended the app or the extension: a bug in it (a panic) ends the
/// whole process at once. It writes the reason to the process's file first;
/// the app shows it, and deletes it once the user has seen it.
struct Crash: Identifiable {
    let file: URL
    /// The extension's, rather than the app's.
    let tunnel: Bool
    let text: String

    var id: URL { file }

    private static func file(tunnel: Bool) throws -> URL {
        let directory = try Group.directory().appending(path: "crashes")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        return directory.appending(path: tunnel ? "tunnel.txt" : "app.txt")
    }

    /// Starts Weft in this process: once, before anything else.
    static func register(tunnel: Bool) {
        Weft.start(crashFile: try? file(tunnel: tunnel).path(percentEncoded: false)) { level, text in
            Log.weft(level: level, text: text)
        }
    }

    /// Those the user hasn't seen.
    static func read() -> [Crash] {
        [false, true].compactMap { tunnel in
            guard let file = try? file(tunnel: tunnel),
                  let text = try? String(contentsOf: file, encoding: .utf8) else { return nil }
            return Crash(file: file, tunnel: tunnel, text: text)
        }
    }

    func seen() {
        try? FileManager.default.removeItem(at: file)
    }
}
