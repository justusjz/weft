import SwiftUI

/// Joining a network with an invite.
@MainActor
@Observable
final class Join {
    enum Step {
        /// Typing or pasting the invite.
        case invite
        /// The user confirms the server and CA.
        case confirm(InviteInfo)
        /// Asking the server.
        case busy
        /// Signing in at `url`, then entering the code.
        case signIn(handle: Int64, url: String)
        case waiting(handle: Int64)
        /// Joined: `profile` is stored; traffic to `networks` goes through
        /// Weft. `offers`: the network's, to decide on now.
        case done(Profile, networks: [String], offers: [Offer])
    }

    private(set) var step = Step.invite
    private(set) var error: String?
    var invite: String
    var code = ""

    /// The enrollment Weft keeps, to cancel when the user gives up.
    private var pending: Int64?
    /// The user agreed to a machine's invite.
    private var machine = false
    private var closed = false
    private let model: Model

    init(invite: String, model: Model) {
        self.invite = invite
        self.model = model
        if !invite.isEmpty { read() }
    }

    func read() {
        invite = invite.trimmingCharacters(in: .whitespacesAndNewlines)
        do {
            step = .confirm(try Weft.readInvite(invite))
            error = nil
        } catch {
            self.error = "This isn't a valid invite: \(error.localizedDescription)"
        }
    }

    /// `machine`: as the user confirmed.
    func enroll(machine: Bool) async {
        self.machine = machine
        let invite = invite
        // the server names the device (the invite's name, or one of its
        // own): this is only what the protocol asks for
        let device = UIDevice.current.model
        await ask { try Weft.enroll(invite: invite, name: device, machine: machine) }
    }

    func submitCode(_ handle: Int64) async {
        let typed = code
        code = ""
        await ask { try Weft.collect(handle, code: typed) }
    }

    /// Approved meanwhile?
    func poll(_ handle: Int64) async {
        await ask { try Weft.collect(handle, code: nil) }
    }

    /// The user gave up, or is done.
    func close() {
        closed = true
        if let pending { Weft.cancel(pending) }
        pending = nil
    }

    private func ask(_ call: @escaping () throws -> Progress) async {
        let previous = step
        step = .busy
        error = nil
        do {
            went(try await blocking(call), previous)
        } catch {
            pending = nil
            self.error = "Joining failed: \(error.localizedDescription)"
            step = .invite
        }
    }

    /// What the server said: done, sign in, wait, or an error.
    private func went(_ progress: Progress, _ previous: Step) {
        if closed {
            if let handle = progress.handle { Weft.cancel(handle) }
            return
        }
        pending = progress.handle
        if let state = progress.state {
            pending = nil
            do {
                guard let profiles = model.profiles else { throw Weft.Failure(message: "The profiles can't be read.") }
                let profile = try profiles.addEnrolled(state: state, machine: machine)
                // what the network's certificate makes this device route:
                // the user sees it before connecting
                let networks = (try? profiles.inspect(profile.id).routes) ?? []
                let offers = profiles.offers(profile.id).filter { $0.state == .undecided }
                step = .done(profile, networks: networks, offers: offers)
                model.reload()
            } catch {
                self.error = "Joining failed: \(error.localizedDescription)"
                step = .invite
            }
        } else if let error = progress.error {
            self.error = error
            let again = progress.again ?? false
            if !again { pending = nil }
            step = again ? previous : .invite
        } else if let handle = progress.handle {
            step = progress.url.map { .signIn(handle: handle, url: $0) } ?? .waiting(handle: handle)
        } else {
            error = "Joining failed: no answer"
            step = .invite
        }
    }
}

struct JoinView: View {
    @Environment(Model.self) private var model
    let invite: String
    @State private var join: Join?

    var body: some View {
        NavigationStack {
            if let join { JoinSteps(join: join) }
        }
        .interactiveDismissDisabled()
        .onAppear { if join == nil { join = Join(invite: invite, model: model) } }
        .onDisappear { join?.close() }
    }
}

private struct JoinSteps: View {
    @Environment(Model.self) private var model
    @Environment(\.dismiss) private var dismiss
    @Bindable var join: Join

    var body: some View {
        Form {
            switch join.step {
            case .invite:
                TextField("Invite (weft://enroll?… or a join link)", text: $join.invite)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .onSubmit { join.read() }
            case .confirm(let info):
                if info.machine {
                    Section {
                        Text("""
                            This invite is for a machine that is managed remotely. Whoever controls the server \
                            can then open any of this device's ports to the network's other devices, send \
                            its traffic through the network, and answer its DNS lookups of any name, at any time \
                            and without asking. Don't agree for a personal device. To change it later, delete \
                            the profile and join again.
                            """)
                            .foregroundStyle(.red)
                    }
                }
                Section {
                    LabeledContent("Server", value: info.server)
                    LabeledContent("CA", value: info.ca ?? "not given in the invite (trusted as the server says)")
                } footer: {
                    Text("""
                        Only join networks you were invited to by someone you trust, with an invite you got \
                        from them directly.
                        """)
                }
            case .busy:
                Busy()
            case .signIn(_, let url):
                SignInFields(url: url, code: $join.code)
            case .waiting(let handle):
                Text("Waiting for approval… (checked every minute)")
                    .task {
                        do { try await Task.sleep(for: .seconds(60)) } catch { return }
                        // not this view's task: it ends with the step
                        Task { await join.poll(handle) }
                    }
            case .done(_, let networks, let offers):
                Section {
                    Text(networks.isEmpty ? "none" : networks.joined(separator: "\n"))
                        .monospaced()
                        .textSelection(.enabled)
                } header: {
                    Text("When connected, traffic to these networks goes through Weft:")
                } footer: {
                    Text("If that isn't what you expected, delete the profile before connecting.")
                }
                if !offers.isEmpty {
                    Section("The network also offers these routes and names. Use them?") {
                        ForEach(offers) { OfferText(offer: $0) }
                    }
                }
            }
            if let error = join.error { Text(error).foregroundStyle(.red) }
        }
        .navigationTitle(title)
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) { cancel }
            ToolbarItem(placement: .confirmationAction) { confirm }
        }
    }

    private var title: String {
        switch join.step {
        case .confirm(let info): info.machine ? "Let this server manage the firewall?" : "Join this network?"
        case .done: "Joined"
        default: "Join a network"
        }
    }

    @ViewBuilder private var cancel: some View {
        switch join.step {
        case .done(_, _, let offers):
            // undecided: the list asks again
            if !offers.isEmpty { Button("Not now") { dismiss() } }
        default: Button("Cancel") { dismiss() }
        }
    }

    @ViewBuilder private var confirm: some View {
        switch join.step {
        case .invite: Button("Continue") { join.read() }.disabled(join.invite.isEmpty)
        case .confirm(let info):
            Button(info.machine ? "Join as a machine" : "Join") {
                Task { await join.enroll(machine: info.machine) }
            }
        case .signIn(let handle, _):
            Button("Continue") { Task { await join.submitCode(handle) } }.disabled(join.code.isEmpty)
        case .done(let profile, _, let offers):
            if offers.isEmpty {
                Button("Close") { dismiss() }
            } else {
                Button("Use") {
                    do {
                        try model.profiles?.decide(profile.id, offers.map(\.name), accept: true)
                    } catch {
                        model.message = error.localizedDescription
                    }
                    model.reload()
                    dismiss()
                }
            }
        case .busy, .waiting: EmptyView()
        }
    }
}

struct Busy: View {
    var body: some View {
        HStack(spacing: 12) {
            ProgressView()
            Text("Asking the server…")
        }
    }
}

/// Signing in at `url`, and the field for the code the page shows.
struct SignInFields: View {
    @Environment(\.openURL) private var openURL
    let url: String
    @Binding var code: String

    var body: some View {
        Section {
            Text(url).font(.footnote).textSelection(.enabled)
            Button("Open the sign-in page") {
                // the server says where: only to a browser
                if let url = URL(string: url), ["https", "http"].contains(url.scheme?.lowercased()) { openURL(url) }
            }
            Button("Copy the link") { UIPasteboard.general.string = url }
        } footer: {
            Text("Sign in in a browser, on this device or any other. Then enter the code the page shows here.")
        }
        TextField("Code", text: $code)
            .textInputAutocapitalization(.characters)
            .autocorrectionDisabled()
            .monospaced()
    }
}
