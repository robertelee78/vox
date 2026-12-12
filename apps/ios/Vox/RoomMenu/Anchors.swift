// Room Anchors (S31; ADR-032 AN-5, AN-8 as amended; ADR-057 IO-14, IO-21): the room's own anchors
// as this node holds them, each with Remove from Room, and the anchor field to add one: typed,
// pasted or scanned, never searched for. Each anchor says this node's reach of it, as the Mac says
// the machine's (a phone is one machine with one node). Any member may look; the node refuses a
// change by anyone but the room's creator or an admin, in its own words. The words are the Mac's
// `RoomAnchorEditor` (`Network.swift`, shared as `RoomMenuWords`).

import SwiftUI

struct Anchors: View {
    @ObservedObject var phone: Phone
    let room: String
    @State private var anchors: [RoomAnchorEndpoint] = []
    /// The configuration was read at least once.
    @State private var known = false
    @State private var stale = false
    /// This node's reach words for each anchor it observed, by fingerprint.
    @State private var reach: [String: String] = [:]
    /// The reach observation could not be read now: `reach` is the last known.
    @State private var reachStale = false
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
                            Text(RoomMenuWords.identityReach(reach[anchor.fingerprint],
                                                             available: !stale && !reachStale))
                                .secondaryText()
                                .accessibilityIdentifier("anchors-reach-\(anchor.fingerprint)")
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
        // Read under the node as it is open now, and again when it opens again; a change begun
        // under the stopped node says nothing here.
        .task(id: phone.generation) {
            (anchors, known, stale, reach, problem, working) = ([], false, false, [:], nil, false)
            await read()
        }
    }

    /// Read the room's anchors as this node holds them, and its reach of each; a failed read keeps
    /// the last known, said as such.
    private func read() async {
        let generation = phone.generation
        do {
            let read = try await phone.acting.roomAnchorConfiguration(room: room).anchors
            guard phone.generation == generation else { return }
            (anchors, known, stale) = (read, true, false)
        } catch {
            guard phone.generation == generation else { return }
            stale = known
            problem = sentence(error)
        }
        do {
            let observed = try phone.acting.anchorReach()
            reach = Dictionary(observed.map { ($0.fingerprint, $0.reachText) }) { first, _ in first }
            reachStale = false
        } catch {
            reachStale = true
        }
    }

    /// Ask the node for one change, then read the room's anchors again.
    private func change(_ act: @escaping (VoxNode) async throws -> Void) {
        guard !working else { return }
        working = true
        problem = nil
        let generation = phone.generation
        Task {
            do {
                try await act(phone.acting)
                guard phone.generation == generation else { return }
                await read()
            } catch {
                guard phone.generation == generation else { return }
                problem = sentence(error)
            }
            working = false
        }
    }
}
