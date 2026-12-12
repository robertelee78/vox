// Remove or Readmit Member (S30; ADR-007 G-28–G-32; ADR-028 K-26): remove an exact member from this
// room only, or, for the creator, readmit an exact removed fingerprint; each confirmed with what it
// does and does not do. The node refuses whoever may not, in its own words. The words are the
// Mac's `RoomMembershipSheet` (`Commands.swift`, shared as `RoomMenuWords`).

import SwiftUI

struct Membership: View {
    @ObservedObject var phone: Phone
    let room: String
    let name: String
    /// A member chosen elsewhere (Room details' Remove…): the sheet opens at its confirmation.
    var removing: String?
    @State private var members: [String] = []
    @State private var names: [String: String] = [:]
    @State private var member = ""
    @State private var readmit = false
    @State private var confirming = false
    @State private var working = false
    @State private var result: String?
    @State private var failure: String?
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: Space.s16) {
                    Text("Room: \(name)").fontWeight(.semibold)
                    Text(RoomMenuWords.membershipEffect).fixedSize(horizontal: false, vertical: true)
                    if !confirming {
                        Text(RoomMenuWords.membershipSelect)
                        ForEach(members.filter { $0 != phone.fingerprint }, id: \.self) { row in
                            VStack(alignment: .leading, spacing: Space.s4) {
                                Text(phone.memberName(row, names: names)).fontWeight(.semibold)
                                Text(row).font(Theme.mono).textSelection(.enabled)
                                Button("Remove…") {
                                    member = row
                                    readmit = false
                                    confirming = true
                                    result = nil
                                }
                                .buttonStyle(VoxButtonStyle())
                                .accessibilityIdentifier("membership-remove-\(row)")
                            }
                        }
                        if let failure { StateMark(kind: .danger, words: failure).accessibilityIdentifier("membership-failure") }
                        Text(RoomMenuWords.readmitLead).fixedSize(horizontal: false, vertical: true)
                        TextField("Full fingerprint", text: $member)
                            .font(Theme.mono)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .voxField()
                            .accessibilityIdentifier("membership-readmit-fingerprint")
                        // Scan (S28, H-33) goes here: it puts a scanned fingerprint in `member`.
                        Button("Review Readmission") {
                            member = member.trimmingCharacters(in: .whitespacesAndNewlines)
                            readmit = true
                            confirming = true
                            result = nil
                        }
                        .buttonStyle(VoxButtonStyle())
                        .disabled(member.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                        .accessibilityIdentifier("membership-review-readmission")
                    } else {
                        Text(RoomMenuWords.membershipConfirm(readmit: readmit, room: name))
                            .fontWeight(.semibold)
                        if let named = names[member] { Text(named).fontWeight(.semibold) }
                        Text(member).font(Theme.mono).textSelection(.enabled)
                        Text(RoomMenuWords.membershipWho(readmit: readmit))
                            .fixedSize(horizontal: false, vertical: true)
                        Button(readmit ? "Readmit" : "Remove", role: readmit ? nil : .destructive) { submit() }
                            .buttonStyle(VoxButtonStyle())
                            .disabled(working)
                            .accessibilityIdentifier("membership-confirm")
                        Button("Back") { confirming = false }
                            .buttonStyle(VoxButtonStyle())
                            .disabled(working)
                    }
                    if let result {
                        Text(result).textSelection(.enabled)
                            .accessibilityIdentifier("membership-result")
                    }
                }
                .padding(Space.s20)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .panelSurface()
            .navigationTitle("Room membership")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                        .disabled(working)
                        .accessibilityIdentifier("membership-done")
                }
            }
        }
        .interactiveDismissDisabled(working)
        // Read under the node as it is open now, and again when it opens again; nothing chosen or
        // typed under the stopped node is kept, and an action begun under it says nothing here.
        .task(id: phone.generation) {
            (members, names, result, failure, confirming, working) = ([], [:], nil, nil, false, false)
            member = ""
            names = await phone.memberNames(room)
            do { members = try await phone.members(room) } catch { failure = sentence(error) }
            if let removing, members.contains(removing) {
                (member, readmit, confirming) = (removing, false, true)
            }
        }
    }

    /// Remove or readmit; said done only once the roster is read again and shown, so what it
    /// says and the list agree. A read that fails says so instead.
    private func submit() {
        guard !working else { return }
        let target = member, restoring = readmit
        let generation = phone.generation
        working = true
        Task {
            do {
                let node = try phone.acting
                if restoring {
                    try await node.readmitRoomMember(room: room, member: target)
                } else {
                    try await node.removeRoomMember(room: room, member: target)
                }
                guard phone.generation == generation else { return }
                do {
                    let read = try await phone.members(room)
                    guard phone.generation == generation else { return }
                    members = read
                    confirming = false
                    result = RoomMenuWords.membershipApplied(readmit: restoring, member: target, room: name, id: room)
                } catch {
                    guard phone.generation == generation else { return }
                    confirming = false
                    failure = sentence(error)
                }
            } catch {
                guard phone.generation == generation else { return }
                result = RoomMenuWords.membershipFailed(readmit: restoring, member: target, room: name,
                                                        id: room, why: sentence(error))
            }
            working = false
        }
    }
}
