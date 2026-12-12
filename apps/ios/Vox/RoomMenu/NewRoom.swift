// New room (S20; ADR-057 IO-21, H-31; ADR-014 M-21): the room's name as every member sees it, a
// passphrase or none, and the anchors the person gives, none required (IO-4). With no anchor it is
// said what that costs, never refused (ADR-012). The words are the Mac's `RoomForm` and
// `RoomAnchorSearch` (`Commands.swift`, `Network.swift`), without the nearby search (IO-14).

import SwiftUI

struct NewRoom: View {
    @ObservedObject var phone: Phone
    /// The room created: its id, to open it.
    let created: (String) -> Void
    @State private var name = ""
    @State private var passphrase = ""
    /// The anchors the person kept, in the order kept.
    @State private var kept: [RoomAnchorEndpoint] = []
    @State private var preview: RoomLinkPreview?
    @State private var previewProblem: String?
    @State private var creating = false
    /// The node's refusal, in its sentence; the sheet keeps what was typed.
    @State private var refusal: String?
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: Space.s16) {
                    TextField("Its name, as every member sees it", text: $name)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .voxField()
                        .accessibilityLabel("Room name")
                        .accessibilityIdentifier("new-room-name")
                    VStack(alignment: .leading, spacing: Space.s8) {
                        // The one-time-code type keeps iOS's "Use Strong Password?" away (H-6).
                        SecureField("Passphrase", text: $passphrase)
                            .textContentType(.oneTimeCode)
                            .voxField()
                            .accessibilityLabel("Passphrase for the new room")
                            .accessibilityIdentifier("new-room-passphrase")
                        Text("A passphrase for the room: send it another way than its link.")
                            .secondaryText()
                        if passphrase.isEmpty {
                            // Allowed, and said (ADR-005 J-2 as amended).
                            Text("No passphrase: anyone with the link can join.")
                                .accessibilityIdentifier("new-room-no-passphrase")
                        }
                    }
                    VStack(alignment: .leading, spacing: Space.s8) {
                        Text("Anchors (optional)").eyebrow().secondaryText()
                        Text("Directly reachable peers need no anchor. Give the fingerprints and "
                            + "addresses of the anchors you want this room to use.")
                            .secondaryText()
                        AnchorField(phone: phone) { keep($0) }
                        ForEach(kept, id: \.fingerprint) { anchor in
                            VStack(alignment: .leading, spacing: Space.s4) {
                                Text(anchor.fingerprint).font(Theme.mono)
                                Text(anchor.addresses.joined(separator: ", ")).font(Theme.mono)
                                Button("Remove") { kept.removeAll { $0.fingerprint == anchor.fingerprint } }
                                    .buttonStyle(VoxButtonStyle())
                                    .accessibilityIdentifier("new-room-anchor-remove-\(anchor.fingerprint)")
                            }
                            .padding(Space.s8)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .cardOutline()
                        }
                        linkPreview
                        if kept.isEmpty {
                            Text("With no anchor, a member reaches this room only when it can reach "
                                + "this phone directly, which a phone on a cellular network rarely allows.")
                                .secondaryText()
                                .accessibilityIdentifier("new-room-no-anchor")
                        }
                    }
                    if creating {
                        HStack(spacing: Space.s8) {
                            ProgressView()
                            Text("Creating the room…")
                        }
                        .accessibilityElement(children: .combine)
                        .accessibilityIdentifier("new-room-creating")
                    }
                    if let refusal {
                        StateMark(kind: .danger, words: refusal)
                            .accessibilityIdentifier("new-room-refusal")
                    }
                }
                .padding(Space.s20)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .panelSurface()
            .navigationTitle("New room")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                        .accessibilityIdentifier("new-room-cancel")
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Create") { create() }
                        .disabled(creating || name.trimmingCharacters(in: .whitespaces).isEmpty)
                        .accessibilityIdentifier("new-room-create")
                }
            }
            .disabled(creating)
        }
        .presentationDetents([.large])
        .interactiveDismissDisabled(creating)
        // The node stopped or opened again (a lock): nothing typed is kept, and a create begun
        // under the stopped node says nothing here (IO-13).
        .onChange(of: phone.generation) {
            (name, passphrase, kept, refusal, creating) = ("", "", [], nil, false)
        }
        // What the link will carry, read again each time the kept anchors change or the node
        // opens again.
        .task(id: [String(phone.generation)] + kept.map { $0.fingerprint + "@" + $0.addresses.joined(separator: ",") }) {
            preview = nil
            previewProblem = nil
            do {
                preview = try await phone.acting.previewRoomLink(anchors: kept)
            } catch {
                previewProblem = sentence(error)
            }
        }
    }

    /// What the room's link is to carry, as the Mac's preview says it.
    @ViewBuilder private var linkPreview: some View {
        Group {
            if let preview {
                Text(RoomMenuWords.linkAnchors(preview.anchors))
                if preview.omitted > 0 {
                    Text("\(preview.omitted) selected room anchors cannot fit in this link; they remain in the room's configuration.")
                }
            } else if let previewProblem {
                Text("Link preview unavailable: " + previewProblem)
            } else {
                Text("Checking what this link will carry…")
            }
        }
        .secondaryText()
        .accessibilityIdentifier("new-room-link-preview")
    }

    /// Keep `endpoint`, its addresses added to those already kept for the same anchor.
    private func keep(_ endpoint: RoomAnchorEndpoint) {
        let previous = kept.first { $0.fingerprint == endpoint.fingerprint }
        let merged = RoomAnchorEndpoint(fingerprint: endpoint.fingerprint,
            addresses: Array(Set((previous?.addresses ?? []) + endpoint.addresses)).sorted())
        kept.removeAll { $0.fingerprint == endpoint.fingerprint }
        kept.append(merged)
    }

    private func create() {
        let typed = name.trimmingCharacters(in: .whitespaces)
        guard !creating, !typed.isEmpty else { return }
        creating = true
        refusal = nil
        let secret = passphrase
        let generation = phone.generation
        Task {
            do {
                let room = try await phone.create(typed, passphrase: secret, anchors: kept)
                guard phone.generation == generation else { return }
                passphrase = ""
                created(room)
            } catch {
                guard phone.generation == generation else { return }
                refusal = sentence(error)
            }
            creating = false
        }
    }
}
