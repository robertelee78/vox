// Room details (S8; ADR-028 R-5, R-7, W-5; K-3, L-4): the room's retention, its members by the
// person's alias with their trust both ways and their role (creator, admin), and its link with its
// QR code, Copy and Share…, and how messages reach this phone (H-9's sentence). A member opens its
// node card. Opened from the room's title and the Room menu.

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
    /// The member whose node card is open.
    @State private var card: Card?
    @State private var showingSync = false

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
                Button("Sync details") { showingSync = true }
                    .buttonStyle(VoxButtonStyle())
                    .accessibilityIdentifier("details-sync")
                Text("Members").eyebrow().secondaryText()
                ForEach(members, id: \.fingerprint) { member in
                    if member.fingerprint == phone.fingerprint {
                        row(member)
                    } else {
                        // A member opens its node card: Trust…, Compare…, Remove… (S8).
                        Button { card = Card(member: member) } label: { row(member) }
                            .buttonStyle(.plain)
                            .accessibilityIdentifier("details-member-\(member.fingerprint)")
                    }
                }
                if let failure {
                    StateMark(kind: .danger, words: failure).accessibilityIdentifier("details-failure")
                }
                DeliverySentence()
                RoomLinkCard(phone: phone, room: id)
            }
            .padding(Space.s16)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .contentSurface()
        .navigationTitle(name)
        .navigationBarTitleDisplayMode(.inline)
        .task(id: "\(id)/\(phone.generation)") {
            // Nothing read under the stopped node is kept.
            (retention, members, inbound, creator, admins, card) = (nil, [], [], nil, [], nil)
            await read()
        }
        // A member trusted or removed from the keyring on its card: the card has the rows read
        // again before it says so, or says they could not be.
        .sheet(item: $card) { card in
            let member = card.member
            MemberCard(phone: phone, room: id, member: member,
                       trust: Trust.of(inKeyring: !member.name.isEmpty,
                                       trustsYou: inbound.contains(member.fingerprint)),
                       changed: { await changed() })
        }
        .sheet(isPresented: $showingSync) {
            RoomSyncDetails(phone: phone, room: id, members: members)
                .id(phone.generation)
        }
        .refreshable { await read() }
    }

    /// A member's row: by the person's alias with its trust both ways in glyph and words (K-3,
    /// L-4), as the Mac's inspector shows one; this node by its name.
    private func row(_ member: Member) -> some View {
        VStack(alignment: .leading, spacing: Space.s4) {
            if member.fingerprint == phone.fingerprint {
                Text(phone.memberName(member.fingerprint, names: [:])).fontWeight(.bold)
            } else {
                TrustMark(name: Phone.shown(member),
                          trust: Trust.of(inKeyring: !member.name.isEmpty,
                                          trustsYou: inbound.contains(member.fingerprint)))
            }
            if let role = role(member.fingerprint) { Text(role).secondaryText() }
            if let waits = member.keyWaits { Text(waits).secondaryText() }
            Text(member.fingerprint).font(Theme.mono).secondaryText().textSelection(.enabled)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
    }

    private func role(_ member: String) -> String? {
        if member == creator { return "creator" }
        return admins.contains(member) ? "admin" : nil
    }

    /// After a keyring change saved on a member's card: the room read again. Nil once its rows
    /// show what the node holds now; else why not, and no member's trust is shown as current.
    private func changed() async -> String? {
        let generation = phone.generation
        guard let failed = await read() else { return nil }
        // A read the node stopping or opening again overtook clears nothing: the rows are read
        // again under the node now open.
        if phone.generation == generation { (members, inbound) = ([], []) }
        return failed
    }

    /// Read the room: nil once what is shown is what the node holds now (a membership the node
    /// says is its last observed view shown with its words); else why not.
    @discardableResult private func read() async -> String? {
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
            guard phone.generation == generation else {
                return "Your node stopped or opened again before the room was read."
            }
            (retention, members, inbound) = (kept, observed.members, Set(observed.inbound))
            (creator, admins) = (first, found)
            if !observed.failure.isEmpty { failure = asSentence(observed.failure) }
            return nil
        } catch {
            guard phone.generation == generation else {
                return "Your node stopped or opened again before the room was read."
            }
            failure = sentence(error)
            return failure
        }
    }
}

/// The member a node card is open for.
private struct Card: Identifiable {
    let member: Member
    var id: String { member.fingerprint }
}
