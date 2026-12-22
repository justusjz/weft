import Foundation

/// Takes an enrollment thread's events (see `Weft.event`), on a thread of its
/// own, until the enrollment thread ends: stores each new state, keeps
/// notices and shows them, and tells the user to sign in again. In the
/// extension while the tunnel is up (or waits for a certificate), else in
/// the app. The callbacks run on `queue`.
final class EventLoop {
    struct Callbacks {
        /// A new state, stored.
        var state: (String) -> Void = { _ in }
        /// The user has to sign in again.
        var reauth: () -> Void = {}
        var end: () -> Void
    }

    /// `owner`: from `Profiles.claim`.
    static func run(
        _ handle: Int64, profiles: Profiles, profile: Profile, owner: String, queue: DispatchQueue,
        callbacks: Callbacks
    ) {
        let thread = Thread {
            while let event = autoreleasepool(invoking: { Weft.event(handle) }) {
                autoreleasepool {
                    take(event, handle, profiles, profile, owner, queue, callbacks)
                }
            }
            queue.async { callbacks.end() }
        }
        thread.name = "weft-events"
        thread.start()
    }

    private static func take(
        _ event: Event, _ handle: Int64, _ profiles: Profiles, _ profile: Profile, _ owner: String,
        _ queue: DispatchQueue, _ callbacks: Callbacks
    ) {
        switch event.kind {
        case .store:
            let state = event.state ?? ""
            do {
                try profiles.writeState(profile.id, state, owner: owner)
            } catch {
                Log.error("can't store the enrollment's state: \(error.localizedDescription)")
                Weft.stored(handle, error: error.localizedDescription)
                return
            }
            Weft.stored(handle, error: nil)
            queue.async { callbacks.state(state) }
        case .notice:
            let notice = Notice(id: event.id ?? 0, time: event.time ?? 0, text: event.text ?? "")
            if profiles.addNotice(profile.id, notice) {
                Notifications.notice(profile.name, notice)
            }
        case .reauth:
            profiles.setReauth(profile.id, true)
            Notifications.reauth(profile.name)
            queue.async { callbacks.reauth() }
        }
    }
}
