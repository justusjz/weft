import Foundation

/// An enrolled profile's enrollment thread, in the app while the tunnel is
/// down: to sign in again, or to ask for a new configuration.
@MainActor
final class Alone {
    let profile: String
    let handle: Int64
    private var ended = false
    private var waiting: [CheckedContinuation<Void, Never>] = []

    init(_ profiles: Profiles, _ profile: Profile) throws {
        guard let state = try profiles.state(profile.id) else {
            throw Weft.Failure(message: Texts.notEnrolled)
        }
        let owner = try profiles.claim(profile.id)
        self.profile = profile.id
        handle = try Weft.startEnrollment(profile: profiles.read(profile.id), state: state)
        EventLoop.run(
            handle, profiles: profiles, profile: profile, owner: owner, queue: .main,
            callbacks: .init(end: {
                MainActor.assumeIsolated {
                    self.ended = true
                    self.waiting.forEach { $0.resume() }
                    self.waiting = []
                }
            }))
    }

    /// Stops it, and waits for that: it finishes its request first.
    func stop() async {
        Weft.stopEnrollment(handle)
        if ended { return }
        await withCheckedContinuation { waiting.append($0) }
    }
}
