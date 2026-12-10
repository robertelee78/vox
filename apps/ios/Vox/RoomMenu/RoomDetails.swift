// Room details (S8; ADR-028 R-5, R-7, W-5): the room's retention, its members with their role
// (creator, admin), and its link with its QR code, Copy and Share…. Opened from the room's title
// and the Room menu.

import SwiftUI

struct RoomDetails: View {
    @ObservedObject var phone: Phone
    let id: String
    @State private var retention: UInt64?
    @State private var members: [String] = []
    @State private var names: [String: String] = [:]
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
                ForEach(members, id: \.self) { member in
                    VStack(alignment: .leading, spacing: Space.s4) {
                        Text(phone.memberName(member, names: names)).fontWeight(.bold)
                        if let role = role(member) { Text(role).secondaryText() }
                        Text(member).font(Theme.mono).secondaryText().textSelection(.enabled)
                    }
                    .accessibilityElement(children: .combine)
                    .accessibilityIdentifier("details-member-\(member)")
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
        .task(id: id) { await read() }
        .refreshable { await read() }
    }

    private func role(_ member: String) -> String? {
        if member == creator { return "creator" }
        return admins.contains(member) ? "admin" : nil
    }

    private func read() async {
        failure = nil
        names = await phone.authorNames(id)
        do {
            let node = try phone.acting
            retention = try await node.retentionSecs(room: id)
            members = try await phone.members(id)
            var after: String?
            var revision: UInt64?
            var found: Set<String> = []
            repeat {
                let page = try await node.adminsPage(room: id, after: after, revision: revision)
                creator = page.creator
                found.formUnion(page.members)
                (after, revision) = (page.next, page.revision)
            } while after != nil
            admins = found
        } catch {
            failure = sentence(error)
        }
    }
}
