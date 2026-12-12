// Admins (S24; ADR-014 M-21): the room's admins, its creator first, a page at a time; Make a
// Member Admin, confirmed with what an admin can do (E-5); Remove Admin. Only the room's creator
// may change them: the node refuses anyone else in its own words. The words are the Mac's
// `AdminsSheet` (`Commands.swift`, shared as `RoomMenuWords`).

import SwiftUI

struct Admins: View {
    @ObservedObject var phone: Phone
    let room: String
    @State private var page: RoomAdmins?
    @State private var members: [String] = []
    @State private var names: [String: String] = [:]
    @State private var asking: String?
    @State private var working = false
    @State private var said: (words: String, refused: Bool)?
    @Environment(\.dismiss) private var dismiss

    private func name(_ fingerprint: String) -> String {
        phone.memberName(fingerprint, names: names)
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: Space.s16) {
                    Text(RoomMenuWords.adminsLead).secondaryText()
                    if let page {
                        Text("\(name(page.creator)) · creator").fontWeight(.bold)
                            .accessibilityIdentifier("admins-creator")
                        ForEach(page.members, id: \.self) { member in
                            VStack(alignment: .leading, spacing: Space.s4) {
                                Text("\(name(member)) · admin")
                                    .accessibilityIdentifier("admins-admin-\(member)")
                                Button("Remove Admin") { change(member, admin: false) }
                                    .buttonStyle(VoxButtonStyle())
                                    .disabled(working)
                                    .accessibilityIdentifier("admins-remove-\(member)")
                            }
                        }
                        if page.next != nil {
                            Button("Next Admins") { Task { if let why = await read(after: page) { said = (why, true) } } }
                                .buttonStyle(VoxButtonStyle())
                        }
                        Button("First Page") { Task { if let why = await read(after: nil) { said = (why, true) } } }
                            .buttonStyle(VoxButtonStyle())
                        Menu("Make a Member Admin") {
                            ForEach(members.filter { $0 != page.creator && !page.members.contains($0) },
                                    id: \.self) { member in
                                Button(name(member)) { asking = member }
                                    .accessibilityIdentifier("admins-make-\(member)")
                            }
                        }
                        .disabled(working)
                        .accessibilityIdentifier("admins-make")
                    } else {
                        HStack(spacing: Space.s8) {
                            ProgressView()
                            Text("Reading admins…")
                        }
                        .accessibilityElement(children: .combine)
                    }
                    if let said {
                        StateMark(kind: said.refused ? .danger : .plain, words: said.words)
                            .accessibilityIdentifier("admins-said")
                    }
                    Button("Reload Admins") { Task { if let why = await read(after: nil) { said = (why, true) } } }
                        .buttonStyle(VoxButtonStyle())
                }
                .padding(Space.s20)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .panelSurface()
            .navigationTitle("Admins")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }.accessibilityIdentifier("admins-done")
                }
            }
            .confirmationDialog(asking.map { RoomMenuWords.makeAdmin(name($0)) } ?? "",
                                isPresented: Binding(get: { asking != nil }, set: { if !$0 { asking = nil } }),
                                titleVisibility: .visible) {
                Button("Make Admin") {
                    if let member = asking { change(member, admin: true) }
                    asking = nil
                }
                Button("Cancel", role: .cancel) { asking = nil }
            }
        }
        .interactiveDismissDisabled(working)
        // Read under the node as it is open now, and again when it opens again; what was shown
        // under the stopped node is not kept, and a change begun under it says nothing here.
        .task(id: phone.generation) {
            (page, members, names, said, asking, working) = (nil, [], [:], nil, nil, false)
            names = await phone.memberNames(room)
            members = (try? await phone.members(room)) ?? []
            if let why = await read(after: nil) { said = (why, true) }
        }
    }

    /// Show the first page, or the one after `after`: nil once shown, else why not, in the
    /// node's words.
    private func read(after: RoomAdmins?) async -> String? {
        let generation = phone.generation
        do {
            let read = try await phone.acting.adminsPage(room: room, after: after?.next,
                                                         revision: after?.revision)
            guard phone.generation == generation else { return nil }
            page = read
            return nil
        } catch {
            return sentence(error)
        }
    }

    /// Make `member` an admin, or take it back; said done only once the list is read again and
    /// shown, so what it says and the list agree. A read that fails says so instead.
    private func change(_ member: String, admin: Bool) {
        working = true
        said = nil
        let generation = phone.generation
        Task {
            do {
                try await phone.acting.setAdmin(room: room, member: member, admin: admin)
                guard phone.generation == generation else { return }
                let failed = await read(after: nil)
                guard phone.generation == generation else { return }
                said = failed.map { ($0, true) } ?? (RoomMenuWords.admin(admin), false)
            } catch {
                guard phone.generation == generation else { return }
                said = (sentence(error), true)
            }
            working = false
        }
    }
}
