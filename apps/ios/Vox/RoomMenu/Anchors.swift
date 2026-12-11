// Room Anchors (S31; ADR-032 AN-5, AN-8 as amended; ADR-057 IO-14, IO-21): the room's own anchors
// as this node holds them, each with Remove from Room, and the anchor field to add one: typed,
// pasted or scanned, never searched for. Any member may look; the node refuses a change by anyone
// but the room's creator or an admin, in its own words. The words are the Mac's
// `RoomAnchorEditor` (`Network.swift`, shared as `RoomMenuWords`).

import SwiftUI

struct Anchors: View {
    @ObservedObject var phone: Phone
    let room: String
    @State private var anchors: [RoomAnchorEndpoint] = []
    /// The configuration was read at least once.
    @State private var known = false
    @State private var stale = false
    @State private var working = false
    @State private var problem: String?
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: Space.s16) {
                    Text(RoomMenuWords.anchorsLead).secondaryText()
                        .fixedSize(horizontal: false, vertical: true)
                    if known && anchors.isEmpty && !stale {
                        Text(RoomMenuWords.noAnchors).secondaryText()
                            .accessibilityIdentifier("anchors-none")
                    }
                    ForEach(anchors, id: \.fingerprint) { anchor in
                        VStack(alignment: .leading, spacing: Space.s4) {
                            Text(anchor.fingerprint).font(Theme.mono).textSelection(.enabled)
                            Text(anchor.addresses.joined(separator: ", ")).font(Theme.mono)
                            Text(stale ? RoomMenuWords.anchorsStale : RoomMenuWords.fromRoom).secondaryText()
                            Button("Remove from Room") {
                                change { try await $0.removeRoomAnchor(room: room, fingerprint: anchor.fingerprint) }
                            }
                            .buttonStyle(VoxButtonStyle())
                            .disabled(working)
                            .accessibilityIdentifier("anchors-remove-\(anchor.fingerprint)")
                        }
                        .accessibilityElement(children: .contain)
                        .accessibilityIdentifier("anchors-row-\(anchor.fingerprint)")
                    }
                    AnchorField(phone: phone) { endpoint in
                        // Each address of the kept anchor, pinned to its fingerprint, as the Mac
                        // keeps one for a room.
                        change { node in
                            for address in endpoint.addresses {
                                try await node.addRoomAnchorPinned(room: room,
                                                                   spec: endpoint.fingerprint + "@" + address)
                            }
                        }
                    }
                    .disabled(working)
                    if working {
                        HStack(spacing: Space.s8) {
                            ProgressView()
                            Text("Checking with Vox…")
                        }
                        .accessibilityElement(children: .combine)
                    }
                    if let problem {
                        StateMark(kind: .danger, words: problem).accessibilityIdentifier("anchors-problem")
                    }
                }
                .padding(Space.s20)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .panelSurface()
            .navigationTitle("Room Anchors")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }.accessibilityIdentifier("anchors-done")
                }
            }
        }
        .interactiveDismissDisabled(working)
        .task { await read() }
    }

    /// Read the room's anchors as this node holds them; a failed read keeps the last known.
    private func read() async {
        do {
            anchors = try await phone.acting.roomAnchorConfiguration(room: room).anchors
            known = true
            stale = false
        } catch {
            stale = known
            problem = sentence(error)
        }
    }

    /// Ask the node for one change, then read the room's anchors again.
    private func change(_ act: @escaping (VoxNode) async throws -> Void) {
        guard !working else { return }
        working = true
        problem = nil
        Task {
            do {
                try await act(phone.acting)
                RoomLinks.shared.changed(room)
                await read()
            } catch {
                problem = sentence(error)
            }
            working = false
        }
    }
}
