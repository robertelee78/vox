// Leave, and End for Everyone (S25; ADR-014 M-21; ADR-033 LY-9): each says what it does before it
// is done (E-5). Leaving is an ordinary leave (ADR-023 RL-8.1, RL-8.1a): gone from this phone at
// once, the other members told as they are reached. End for Everyone first checks whether this node
// is the room's creator or an admin and, when it is not, says so and is not offered. The words are
// the Mac's `LeaveSheet` and `EndRoomSheet` (`Commands.swift`, shared as `RoomMenuWords`).

import SwiftUI

struct Leave: View {
    @ObservedObject var phone: Phone
    let room: String
    /// The room's name, said in the confirmation.
    let name: String
    /// The room is left and the person has read so: back to Rooms.
    let done: () -> Void
    var body: some View {
        Departure(phone: phone, room: room, name: name, ending: false, done: done)
    }
}

struct End: View {
    @ObservedObject var phone: Phone
    let room: String
    /// The room's name, said in the confirmation.
    let name: String
    /// The room is ended and the person has read so: back to Rooms.
    let done: () -> Void
    var body: some View {
        Departure(phone: phone, room: room, name: name, ending: true, done: done)
    }
}

private struct Departure: View {
    @ObservedObject var phone: Phone
    let room: String
    let name: String
    let ending: Bool
    let done: () -> Void
    /// End for Everyone only: whether this node may, `nil` while it is checked.
    @State private var mayEnd: Bool?
    @State private var reason: String?
    @State private var working = false
    @State private var failed: String?
    @State private var gone = false
    /// What this phone offers in the room and goes with it, in the Mac's words (S25); nil when
    /// it offers nothing.
    @State private var offered: String?
    /// The offers could not be read: that, in the node's words.
    @State private var offeredUnread: String?
    /// What goes with the room has been said (or that it could not be read): until then the
    /// confirmation is not offered.
    @State private var disclosed = false
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: Space.s16) {
                    Text(ending ? RoomMenuWords.endTitle : RoomMenuWords.leaveTitle).title()
                    // The confirmation names the room it acts on.
                    Text("Room: \(name)").fontWeight(.semibold)
                        .accessibilityIdentifier("departure-room")
                    Text(ending ? RoomMenuWords.endEffect : RoomMenuWords.leaveEffect)
                        .fixedSize(horizontal: false, vertical: true)
                    if let offered {
                        Text(offered).accessibilityIdentifier("departure-offered")
                    } else if let offeredUnread {
                        StateMark(kind: .attention, words: offeredUnread)
                            .accessibilityIdentifier("departure-offered")
                    } else if !disclosed {
                        Text("Checking what this phone offers here…")
                            .accessibilityIdentifier("departure-offered-checking")
                    }
                    if ending && !gone {
                        if mayEnd == nil {
                            Text(RoomMenuWords.endChecking).accessibilityIdentifier("end-reason")
                        } else if let reason {
                            StateMark(kind: .attention, words: reason)
                                .accessibilityIdentifier("end-reason")
                        }
                    }
                    if gone {
                        StateMark(kind: .plain, words: ending ? RoomMenuWords.ended : RoomMenuWords.left)
                            .accessibilityIdentifier("departure-done")
                        Button("Done") { done() }
                            .buttonStyle(.voxPrimary)
                            .accessibilityIdentifier("departure-close")
                    } else {
                        Button(ending ? "End for Everyone" : "Leave", role: .destructive) { go() }
                            .buttonStyle(VoxButtonStyle())
                            .disabled(working || !disclosed || (ending && mayEnd != true))
                            .accessibilityIdentifier(ending ? "end-confirm" : "leave-confirm")
                        if working { ProgressView() }
                    }
                    if let failed {
                        StateMark(kind: .danger, words: failed).accessibilityIdentifier("departure-failed")
                    }
                }
                .padding(Space.s20)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .panelSurface()
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                if !gone {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Cancel") { dismiss() }.accessibilityIdentifier("departure-cancel")
                    }
                }
            }
        }
        .interactiveDismissDisabled(working || gone)
        // Read under the node as it is open now, and again when it opens again; a leave or end
        // begun under the stopped node says nothing here.
        .task(id: phone.generation) {
            guard !gone else { return }
            (mayEnd, reason, offered, offeredUnread, failed, working) = (nil, nil, nil, nil, nil, false)
            disclosed = false
            let generation = phone.generation
            do {
                // The file shares this phone offers here (it offers no other service, IO-20).
                let shares = try await phone.acting.shares(room: room)
                guard phone.generation == generation else { return }
                offered = RoomMenuWords.offered(shares.map(\.tag))
            } catch {
                guard phone.generation == generation else { return }
                offeredUnread = "Could not read what this phone offers here, which would go with "
                    + "it: " + sentence(error)
            }
            disclosed = true
            guard ending else { return }
            do {
                let may = try await phone.isAdmin(room)
                guard phone.generation == generation else { return }
                reason = may ? nil : RoomMenuWords.endRefused
                mayEnd = may
            } catch {
                guard phone.generation == generation else { return }
                reason = "Cannot check who may end this room. " + sentence(error)
                mayEnd = false
            }
        }
    }

    /// Leave, or end: the sheet stays with the reason when it was not done.
    private func go() {
        working = true
        failed = nil
        let generation = phone.generation
        Task {
            do {
                try await phone.leave(room, ending: ending)
                guard phone.generation == generation else { return }
                gone = true
            } catch {
                guard phone.generation == generation else { return }
                failed = sentence(error)
            }
            working = false
        }
    }
}
