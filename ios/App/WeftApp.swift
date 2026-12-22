import SwiftUI

@main
struct WeftApp: App {
    @State private var model: Model

    init() {
        Crash.register(tunnel: false)
        Changes.observe()
        _model = State(initialValue: Model())
    }

    var body: some Scene {
        WindowGroup {
            MainView()
                .environment(model)
                // weft://enroll?... (project.yml registers the scheme)
                .onOpenURL { model.sheet = .join(Invite(text: $0.absoluteString)) }
        }
    }
}
