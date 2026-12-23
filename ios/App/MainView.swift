import NetworkExtension
import SwiftUI

/// The profiles, and the switch to connect.
struct MainView: View {
    @Environment(Model.self) private var model
    @State private var importing = false
    @State private var renaming: Profile?
    @State private var newName = ""
    @State private var deleting: Profile?

    var body: some View {
        @Bindable var model = model
        NavigationStack {
            List {
                Section { connection }
                Section("Profiles") {
                    if model.list.isEmpty {
                        Text("""
                            No profiles yet. Join a network with an invite, or import a Weft configuration \
                            with its certificate, key and CA inline.
                            """)
                            .foregroundStyle(.secondary)
                    }
                    ForEach(model.list) { row($0) }
                }
                Section {
                    Button("Join a network") {
                        Notifications.allow()
                        model.sheet = .join(Invite())
                    }
                    Button("Import profile") { importing = true }
                }
            }
            .navigationTitle("Weft")
        }
        .sheet(item: $model.sheet) { sheet in
            switch sheet {
            case .join(let invite): JoinView(invite: invite.text)
            case .details(let profile): DetailsView(profile: profile)
            case .offers(let profile): OffersView(profile: profile)
            case .firewall(let profile): FirewallView(profile: profile)
            case .signIn(let profile): SignInView(profile: profile)
            }
        }
        // any file: configurations have no type of their own
        .fileImporter(isPresented: $importing, allowedContentTypes: [.item]) { result in
            switch result {
            case .success(let file): model.add(file)
            case .failure(let error): model.message = error.localizedDescription
            }
        }
        .modifier(RenameAlert(profile: $renaming, name: $newName))
        .modifier(DeleteAlert(profile: $deleting))
        .modifier(MessageAlert())
        .modifier(CrashAlert())
    }

    @ViewBuilder private var connection: some View {
        Text(model.statusText).font(.headline)
        if model.active {
            Button("Disconnect") { Task { await model.disconnect() } }
                .disabled(model.status == .disconnecting)
        } else {
            Button("Connect") { Task { await model.connect() } }
                .disabled(model.selected == nil)
        }
        Toggle(isOn: Binding(
            get: { model.onDemand },
            set: { enabled in Task { await model.setOnDemand(enabled) } }
        )) {
            Text("Connect On Demand")
            Text("iOS connects by itself, and again after every interruption. Disconnect turns this off.")
        }
        .disabled(model.selected == nil && !model.onDemand)
    }

    private func row(_ profile: Profile) -> some View {
        HStack {
            Button {
                Task { await model.select(profile) }
            } label: {
                HStack {
                    Image(systemName: profile.id == model.selected ? "checkmark.circle.fill" : "circle")
                        .foregroundStyle(.tint)
                    VStack(alignment: .leading) {
                        Text(profile.name).foregroundStyle(Color.primary)
                        if model.reauthNeeded.contains(profile.id) {
                            Text("Sign in again to stay in the network").font(.footnote).foregroundStyle(.red)
                        }
                    }
                    Spacer()
                }
                .contentShape(Rectangle())
            }
            .accessibilityAddTraits(profile.id == model.selected ? .isSelected : [])
            if model.offersToReview.contains(profile.id) {
                Button("New offers") { model.sheet = .offers(profile) }.font(.footnote)
            }
            menu(profile)
        }
        // each button for itself, not all of them for the whole row
        .buttonStyle(.borderless)
    }

    private func menu(_ profile: Profile) -> some View {
        Menu {
            if profile.enrolled {
                Button("Details") { model.sheet = .details(profile) }
                Button("Routes, names and segments") { model.sheet = .offers(profile) }
                Button("Check for updates") { Task { await model.refresh(profile) } }
            }
            Button("Firewall") { model.sheet = .firewall(profile) }
            Button("Rename") {
                newName = profile.name
                renaming = profile
            }
            Button("Delete", role: .destructive) { deleting = profile }
        } label: {
            Label("Actions for \(profile.name)", systemImage: "ellipsis.circle").labelStyle(.iconOnly)
        }
    }
}

extension Binding {
    /// Whether there is a value; setting it to false takes the value away.
    func exists<T>() -> Binding<Bool> where Value == T? {
        Binding<Bool>(get: { wrappedValue != nil }, set: { if !$0 { wrappedValue = nil } })
    }
}

private struct RenameAlert: ViewModifier {
    @Environment(Model.self) private var model
    @Binding var profile: Profile?
    @Binding var name: String

    func body(content: Content) -> some View {
        content.alert("Rename the network", isPresented: $profile.exists(), presenting: profile) { profile in
            TextField("Name", text: $name)
            Button("Rename") {
                let name = name.trimmingCharacters(in: .whitespacesAndNewlines)
                if !name.isEmpty { model.rename(profile, to: name) }
            }
            Button("Cancel", role: .cancel) {}
        } message: { _ in
            Text("Only on this device.")
        }
    }
}

private struct DeleteAlert: ViewModifier {
    @Environment(Model.self) private var model
    @Binding var profile: Profile?

    func body(content: Content) -> some View {
        content.alert("Delete \(profile?.name ?? "")?", isPresented: $profile.exists(), presenting: profile) { profile in
            Button("Delete", role: .destructive) { Task { await model.delete(profile) } }
            Button("Cancel", role: .cancel) {}
        } message: { _ in
            Text("Its key is deleted with it.")
        }
    }
}

/// `model.message`; a sheet shows it itself, since only the topmost view can.
struct MessageAlert: ViewModifier {
    @Environment(Model.self) private var model
    /// Whether this is on a sheet.
    var sheet = false

    func body(content: Content) -> some View {
        let shown = Binding(
            get: { model.message != nil && (model.sheet != nil) == sheet },
            set: { if !$0 { model.message = nil } })
        content.alert("Weft", isPresented: shown) {
            Button("OK") {}
        } message: {
            Text(model.message ?? "")
        }
    }
}

private struct CrashAlert: ViewModifier {
    @Environment(Model.self) private var model

    func body(content: Content) -> some View {
        let shown = Binding(get: { !model.crashes.isEmpty && model.sheet == nil }, set: { _ in })
        content.alert("Weft crashed", isPresented: shown, presenting: model.crashes.first) { crash in
            Button("Copy") {
                UIPasteboard.general.string = crash.text
                model.seen(crash)
            }
            Button("OK") { model.seen(crash) }
        } message: { crash in
            Text("""
                A bug in Weft ended the \(crash.tunnel ? "VPN" : "app"). Please report it at \
                github.com/justusjz/weft/issues, with this message (it may contain addresses or names from \
                your network):

                \(crash.text)
                """)
        }
    }
}
