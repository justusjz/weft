import SwiftUI

/// What the network offers: a route, a DNS zone or a segment's multicast, and
/// what's special about it.
struct OfferText: View {
    let offer: Offer

    var body: some View {
        VStack(alignment: .leading) {
            Text(offer.segment == nil ? offer.name : offer.via).monospaced()
            Text(explanation)
                .font(.footnote).foregroundStyle(.secondary)
            if offer.isDefault {
                warning("""
                    A default route: all of this device's traffic goes through the network, instead of the \
                    Internet.
                    """)
            } else if offer.public {
                warning(
                    offer.zone
                        ? "Public names: this network says where they lead, instead of the Internet."
                        : "Public addresses: traffic to them goes through the network, instead of the Internet.")
            }
        }
    }

    private var explanation: String {
        if let segment = offer.segment {
            return """
                multicast in the segment \(segment): apps here and on its other devices can find each other. \
                Also lets it through the firewall, from those devices.
                """
        }
        return offer.zone ? "names ending in this, looked up at \(offer.via)" : "through \(offer.via)"
    }

    private func warning(_ text: String) -> some View {
        Text(text).font(.footnote).foregroundStyle(.red)
    }
}

/// The routes, DNS zones and segments an enrolled profile's network offers,
/// to accept or reject each. A tunnel that runs with the profile connects again for
/// new decisions: the routes and the resolver are the tunnel's.
struct OffersView: View {
    @Environment(Model.self) private var model
    @Environment(\.dismiss) private var dismiss
    let profile: Profile
    @State private var offers: [Offer] = []
    @State private var changed = false
    @State private var error: String?

    private var undecided: [String] {
        offers.filter { $0.state == .undecided }.map(\.name)
    }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    if offers.isEmpty { Text("This network offers no routes, names or segments.") }
                    ForEach(offers) { row($0) }
                    if undecided.count > 1 {
                        Button("Use all new") { decide(undecided, true) }
                    }
                } header: {
                    Text("""
                        Networks to reach through Weft, e.g. a home network, and names the network has DNS \
                        servers of its own for, e.g. of its devices; and segments, in which apps like LocalSend \
                        find each other. Weft only uses those you accept.
                        """)
                        .textCase(nil)
                } footer: {
                    if changed && model.runs(profile) { Text("Weft connects again to use your choices.") }
                }
                Button("Check for updates") { Task { await model.refresh(profile) } }
                if let error { Text(error).foregroundStyle(.red) }
            }
            .navigationTitle("Routes, names and segments")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) { Button("Close") { dismiss() } }
            }
        }
        .modifier(MessageAlert(sheet: true))
        // read again when the files changed (e.g. a new configuration)
        .task(id: model.changes) { load() }
        .onDisappear {
            if changed && model.runs(profile) { Task { await model.reconnect() } }
        }
    }

    private func load() {
        offers = model.profiles?.offers(profile.id) ?? []
    }

    private func decide(_ names: [String], _ accept: Bool) {
        do {
            try model.profiles?.decide(profile.id, names, accept: accept)
            changed = true
            error = nil
        } catch {
            self.error = error.localizedDescription
        }
        // and with it, this
        model.reload()
    }

    private func row(_ offer: Offer) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            OfferText(offer: offer)
            Text(state(offer)).font(.subheadline.bold())
            if offer.state != .leftOut {
                HStack {
                    if offer.state != .accepted { Button("Use") { decide([offer.name], true) } }
                    if offer.state != .rejected { Button("Don't use") { decide([offer.name], false) } }
                }
                .buttonStyle(.bordered)
            }
        }
    }

    private func state(_ offer: Offer) -> String {
        switch offer.state {
        case .accepted: "Used"
        case .rejected: "Not used"
        case .undecided: "Not used until you accept it"
        case .leftOut: "Left out: \(offer.reason ?? "")"
        }
    }
}

/// A profile's own inbound firewall rules: to add simple ones, and remove
/// any. A tunnel that runs with the profile connects again for changes.
struct FirewallView: View {
    @Environment(Model.self) private var model
    @Environment(\.dismiss) private var dismiss
    let profile: Profile
    @State private var rules: [InboundRule] = []
    @State private var machine = false
    @State private var changed = false
    @State private var error: String?
    @State private var proto = "tcp"
    @State private var port = ""
    @State private var everyone = true
    @State private var groups = ""

    private var ports: Bool { proto == "tcp" || proto == "udp" }

    /// Every port only if the user chose any protocol.
    private var complete: Bool {
        !(ports && port.isEmpty) && (everyone || !groups.isEmpty)
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    if rules.isEmpty { Text("No rules of your own.") }
                    ForEach(Array(rules.enumerated()), id: \.offset) { index, rule in row(index, rule) }
                } header: {
                    Text("""
                        What other devices in the network may reach on this one. Answers to what this device \
                        started always get through. To receive files with LocalSend, allow TCP 53317.
                        """)
                        .textCase(nil)
                } footer: {
                    if machine { Text("The enrollment server's rules for this device apply too.") }
                }
                Section {
                    Picker("Protocol", selection: $proto) {
                        ForEach(["tcp", "udp", "icmp", "any"], id: \.self) { Text(name($0)) }
                    }
                    if ports { TextField("Port, or range (8000-8999)", text: $port) }
                    Toggle("Everyone in the network", isOn: $everyone)
                    if !everyone { TextField("Groups, separated by commas", text: $groups) }
                    Button("Add") { add() }.disabled(!complete)
                    if let error { Text(error).foregroundStyle(.red) }
                } header: {
                    Text("New rule")
                } footer: {
                    if changed && model.runs(profile) { Text("Weft connects again to use the new rules.") }
                }
            }
            .navigationTitle("Firewall")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) { Button("Close") { dismiss() } }
            }
        }
        .task {
            let state = try? model.profiles?.state(profile.id)
            machine = state.flatMap { try? Weft.summary(state: $0) }?.machine ?? false
            do { try load() } catch { self.error = error.localizedDescription }
        }
        .onDisappear {
            if changed && model.runs(profile) { Task { await model.reconnect() } }
        }
    }

    private func load() throws {
        rules = try model.profiles?.rules(profile.id) ?? []
    }

    private func add() {
        change {
            try $0.addRule(profile.id, proto: proto, port: ports ? port : nil, groups: everyone ? nil : groups)
            port = ""
            groups = ""
        }
    }

    private func change(_ edit: (Profiles) throws -> Void) {
        guard let profiles = model.profiles else { return }
        do {
            try edit(profiles)
            changed = true
            error = nil
            try load()
        } catch {
            self.error = error.localizedDescription
        }
    }

    private func row(_ index: Int, _ rule: InboundRule) -> some View {
        HStack {
            VStack(alignment: .leading) {
                Text([name(rule.proto), rule.port].compactMap { $0 }.joined(separator: " ")).monospaced()
                Text(who(rule)).font(.footnote).foregroundStyle(.secondary)
            }
            Spacer()
            Button("Remove") { change { try $0.removeRule(profile.id, at: index) } }.buttonStyle(.bordered)
        }
    }

    private func name(_ proto: String) -> String {
        proto == "any" ? "Any" : proto.uppercased()
    }

    private func who(_ rule: InboundRule) -> String {
        let from = (rule.groups ?? rule.cidrs)?.joined(separator: ", ") ?? "everyone in the network"
        return "from \(from)" + (rule.localCidrs.map { ", to \($0.joined(separator: ", "))" } ?? "")
    }
}

/// An enrolled profile: its certificate, the resolver, and the network's
/// notices.
struct DetailsView: View {
    @Environment(Model.self) private var model
    @Environment(\.dismiss) private var dismiss
    let profile: Profile
    @State private var summary: Summary?
    @State private var networks: [String]?
    @State private var notices: [Notice] = []
    @State private var dns: DNSStatus?

    var body: some View {
        NavigationStack {
            List {
                if let summary { certificate(summary) }
                if let dns { DNSDetails(dns: dns) }
                Section("Notices") {
                    if notices.isEmpty { Text("No notices.") }
                    ForEach(notices) { notice in
                        VStack(alignment: .leading) {
                            Text(time(notice.time)).font(.footnote).foregroundStyle(.secondary)
                            Text(notice.text).textSelection(.enabled)
                        }
                    }
                }
            }
            .navigationTitle(profile.name)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) { Button("Close") { dismiss() } }
            }
        }
        .task(id: model.changes) {
            let state = try? model.profiles?.state(profile.id)
            summary = state.flatMap { try? Weft.summary(state: $0) }
            networks = try? model.profiles?.inspect(profile.id).routes
            notices = model.profiles?.notices(profile.id) ?? []
            dns = await model.dnsStatus(profile)
        }
    }

    @ViewBuilder private func certificate(_ summary: Summary) -> some View {
        Section {
            LabeledContent("Enrollment server", value: summary.server)
            if summary.removed {
                Text("Removed from the network by its enrollment server.").foregroundStyle(.red)
            } else {
                if summary.machine { Text("A machine: the server manages its firewall, routes and DNS zones.") }
                LabeledContent("Addresses", value: list(summary.addresses))
                LabeledContent("Groups", value: list(summary.groups))
                if let networks { LabeledContent("Networks through Weft", value: list(networks)) }
                if summary.valid {
                    LabeledContent("Certificate expires", value: time(Int64(clamping: summary.notAfter)))
                } else {
                    Text("The certificate has expired.").foregroundStyle(.red)
                }
                if model.reauthNeeded.contains(profile.id) {
                    Text("Sign in again to stay in the network").foregroundStyle(.red)
                }
                Button("Sign in again") { model.sheet = .signIn(profile) }
            }
        }
    }

    private func list(_ items: [String]) -> String {
        items.isEmpty ? "none" : items.joined(separator: ", ")
    }

    private func time(_ unix: Int64) -> String {
        Date(timeIntervalSince1970: TimeInterval(unix)).formatted(date: .abbreviated, time: .shortened)
    }
}

/// The running resolver's zones, and how its queries went.
private struct DNSDetails: View {
    let dns: DNSStatus

    var body: some View {
        Section("DNS") {
            if dns.zones.isEmpty { Text("Every name goes to the network's DNS servers.") }
            ForEach(Array(dns.zones.enumerated()), id: \.offset) { Text(text($0.element)) }
            if n("queries") > 0 {
                Text("""
                    \(n("queries")) queries: \(n("zone_answers")) answered by these servers, \
                    \(n("upstream_answers")) by the network's (\(n("fallbacks")) after these servers), \
                    \(n("servfail")) failed.
                    """)
                    .font(.footnote)
            }
        }
    }

    private func n(_ counter: String) -> Int64 { dns.counters[counter] ?? 0 }

    private func text(_ zone: DNSStatus.Zone) -> String {
        let servers = zone.servers.map { $0.overlay ? "\($0.address) (through Weft)" : $0.address }
        return "\(zone.zones.joined(separator: ", ")): \(servers.joined(separator: ", "))"
            + (zone.fallback ? "" : ", nowhere else")
    }
}

/// Signing in again to an enrolled profile.
struct SignInView: View {
    @Environment(Model.self) private var model
    @Environment(\.dismiss) private var dismiss
    let profile: Profile
    @State private var url: String?
    @State private var code = ""
    @State private var error: String?
    @State private var busy = true

    var body: some View {
        NavigationStack {
            Form {
                if let url { SignInFields(url: url, code: $code) }
                if busy { Busy() }
                if let error { Text(error).foregroundStyle(.red) }
            }
            .navigationTitle("Sign in to \(profile.name)")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    if url != nil {
                        Button("Continue") { Task { await submit() } }.disabled(code.isEmpty || busy)
                    }
                }
            }
        }
        .interactiveDismissDisabled()
        .task {
            do {
                url = try await model.reauth(profile).absoluteString
            } catch {
                self.error = error.localizedDescription
            }
            busy = false
        }
        .onDisappear { Task { await model.reauthEnded() } }
    }

    private func submit() async {
        let typed = code
        code = ""
        busy = true
        error = nil
        defer { busy = false }
        do {
            let result = try await model.reauthCode(profile, typed)
            if let failure = result.error {
                error = failure
                if result.again != true { url = nil }
            } else {
                dismiss()
                model.message = "Signed in again."
            }
        } catch {
            self.error = error.localizedDescription
            url = nil
        }
    }
}
