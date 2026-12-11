// Room details (S8; ADR-028 R-5, R-7, W-5; K-3, L-4): the room's retention, its members by the
// person's alias with their trust both ways and their role (creator, admin), and its link with its
// QR code, Copy and Share…. Opened from the room's title and the Room menu.

import SwiftUI

struct RoomDetails: View {
    @ObservedObject var phone: Phone
    let id: String
    @State private var retention: UInt64?
    /// The roster as last observed, and whose room consent for this node is observed.
    @State private var members: [Member] = []
    @State private var inbound: Set<String> = []
    @State private var creator: String?
    @State private var admins: Set<String> = []
    @State private var failure: String?

    private var name: String {
        let room = phone.rooms.first { $0.id == id }
        return room.map { $0.name.isEmpty ? String(id.prefix(12)) : $0.name } ?? String(id.prefix(12))
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Space.s16) {
                if let retention {
                    Text("Retention · \(Retention.words(retention))")
                        .accessibilityIdentifier("details-retention")
                }
                Text("Members").eyebrow().secondaryText()
                ForEach(members, id: \.fingerprint) { member in
                    VStack(alignment: .leading, spacing: Space.s4) {
                        if member.fingerprint == phone.fingerprint {
                            Text(phone.memberName(member.fingerprint, names: [:])).fontWeight(.bold)
                        } else {
                            // By the person's alias, with its trust both ways in glyph and words
                            // (K-3, L-4), as the Mac's inspector shows a member.
                            TrustMark(name: Phone.shown(member),
                                      trust: Trust.of(inKeyring: !member.name.isEmpty,
                                                      trustsYou: inbound.contains(member.fingerprint)))
                        }
                        if let role = role(member.fingerprint) { Text(role).secondaryText() }
                        if let waits = member.keyWaits { Text(waits).secondaryText() }
                        Text(member.fingerprint).font(Theme.mono).secondaryText().textSelection(.enabled)
                    }
                    .accessibilityElement(children: .combine)
                    .accessibilityIdentifier("details-member-\(member.fingerprint)")
                }
                if let failure {
                    StateMark(kind: .danger, words: failure).accessibilityIdentifier("details-failure")
                }
                // The general sentence on how messages reach this phone (H-9, "How messages reach
                // this phone") goes here, under the members.
                RoomLinkCard(phone: phone, room: id)
            }
            .padding(Space.s16)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .contentSurface()
        .navigationTitle(name)
        .navigationBarTitleDisplayMode(.inline)
        .task(id: "\(id)/\(phone.generation)") { await read() }
        .refreshable { await read() }
    }

    private func role(_ member: String) -> String? {
        if member == creator { return "creator" }
        return admins.contains(member) ? "admin" : nil
    }

    private func read() async {
        failure = nil
        let generation = phone.generation
        do {
            let node = try phone.acting
            let kept = try await node.retentionSecs(room: id)
            let observed = try await node.roomMemberObservation(room: id)
            var after: String?
            var revision: UInt64?
            var found: Set<String> = []
            var first: String?
            repeat {
                let page = try await node.adminsPage(room: id, after: after, revision: revision)
                first = page.creator
                found.formUnion(page.members)
                (after, revision) = (page.next, page.revision)
            } while after != nil
            // A read the node stopping or opening again overtook shows nothing.
            guard phone.generation == generation else { return }
            (retention, members, inbound) = (kept, observed.members, Set(observed.inbound))
            (creator, admins) = (first, found)
            if !observed.failure.isEmpty { failure = asSentence(observed.failure) }
        } catch {
            guard phone.generation == generation else { return }
            failure = sentence(error)
        }
    }
}
