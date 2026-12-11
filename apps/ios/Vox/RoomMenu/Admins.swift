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
                            Button("Next Admins") { Task { await read(after: page) } }
                                .buttonStyle(VoxButtonStyle())
                        }
                        Button("First Page") { Task { await read(after: nil) } }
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
                    Button("Reload Admins") { Task { await read(after: nil) } }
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
        .task {
            names = await phone.memberNames(room)
            members = (try? await phone.members(room)) ?? []
            await read(after: nil)
        }
    }

    /// The first page, or the one after `after`.
    private func read(after: RoomAdmins?) async {
        do {
            page = try await phone.acting.adminsPage(room: room, after: after?.next,
                                                     revision: after?.revision)
        } catch {
            said = (sentence(error), true)
        }
    }

    private func change(_ member: String, admin: Bool) {
        working = true
        said = nil
        Task {
            do {
                try await phone.acting.setAdmin(room: room, member: member, admin: admin)
                // Said once the list it changed is read again, so what it says and the list agree.
                await read(after: nil)
                said = (RoomMenuWords.admin(admin), false)
            } catch {
                said = (sentence(error), true)
            }
            working = false
        }
    }
}
