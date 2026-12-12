// Rooms (S4), the stack's root: the rooms the phone's node holds, as one chat list, the newest
// activity first, the You button, and + with New Room… and Join Room…. While the node opens after
// an unlock the subtitle says so (S3). A room opens at General (IO-25 ruling 2).

import SwiftUI

struct Rooms: View {
    @ObservedObject var phone: Phone
    @Binding var path: [Screen]
    /// Join a room (S5), open over the list.
    @State private var joining = false
    /// Why a Mark as Read was refused, in the node's words.
    @State private var refusal: String?
    /// New room (S20), open over the list.
    @State private var creating = false

    /// Newest activity first; a room with nothing read yet after those that have.
    private var ordered: [Room] {
        phone.rooms.sorted {
            (phone.latest[$0.id]?.createdMillis ?? 0) > (phone.latest[$1.id]?.createdMillis ?? 0)
        }
    }

    var body: some View {
        Group {
            if phone.rooms.isEmpty {
                VStack(alignment: .leading, spacing: Space.s8) {
                    if phone.phase == .open {
                        Text("You are in no room yet.").title()
                            .accessibilityIdentifier("rooms-empty")
                        Text("Make a room and share its link, or join one with the link and "
                            + "passphrase someone sent you.")
                            .secondaryText()
                        // Stacked: side by side, the two buttons break at the accessibility sizes.
                        VStack(alignment: .leading, spacing: Space.s8) {
                            Button("New Room…") { creating = true }
                                .buttonStyle(VoxButtonStyle())
                                .accessibilityIdentifier("rooms-empty-new")
                            Button("Join Room…") { joining = true }
                                .buttonStyle(.voxPrimary)
                                .accessibilityIdentifier("rooms-empty-join")
                        }
                    }
                    Spacer()
                }
                .padding(Space.s20)
                .frame(maxWidth: .infinity, alignment: .leading)
            } else {
                List(ordered, id: \.id) { room in
                    Button { path.append(.room(room.id)) } label: {
                        RoomRow(room: room, latest: phone.latest[room.id],
                                offers: phone.offers.filter { $0.rooms.contains { $0.id == room.id } },
                                asks: phone.asks[room.id] ?? [],
                                me: phone.fingerprint, unread: phone.unread[room.id],
                                sessions: phone.waiting[room.id])
                    }
                    .buttonStyle(.plain)
                    .accessibilityIdentifier("room-\(room.id)")
                    .listRowBackground(VoxTokens.Colors.bgBase)
                    // S4's swipe or long press (ADR-028 R-8a): Mark as Read acknowledges what the
                    // room received; asks and Session requests still wait, offers stay offered.
                    // Copy Room Link (S21's) is the Room menu's, H-31.
                    .swipeActions { markAsRead(room.id) }
                    .contextMenu { markAsRead(room.id) }
                }
                .safeAreaInset(edge: .top) {
                    if let refusal {
                        StateMark(kind: .danger, words: refusal).padding(.horizontal, Space.s16)
                            .accessibilityIdentifier("rooms-refusal")
                    }
                }
                .listStyle(.plain)
                .scrollContentBackground(.hidden)
            }
        }
        .contentSurface()
        .navigationTitle("Rooms")
        .navigationSubtitle(phone.phase == .opening ? "Opening your node…" : "")
        .toolbar {
            ToolbarItem(placement: .topBarLeading) {
                Button { path.append(.you) } label: {
                    Image(systemName: "person.crop.circle")
                }
                .accessibilityLabel("You: \(phone.name ?? "")")
                .accessibilityIdentifier("you-button")
            }
            ToolbarItem(placement: .topBarTrailing) {
                // The Mac's Room menu's first two items (R5).
                Menu {
                    Button("New Room…") { creating = true }
                        .accessibilityIdentifier("rooms-new")
                    Button("Join Room…") { joining = true }
                        .accessibilityIdentifier("rooms-join")
                } label: {
                    Image(systemName: "plus")
                }
                .accessibilityLabel("New Room or Join Room")
                .accessibilityIdentifier("rooms-add")
                .disabled(phone.phase != .open)
            }
        }
        .sheet(isPresented: $joining) {
            Join(phone: phone) { room in
                joining = false
                path.append(.room(room))
            }
        }
        .sheet(isPresented: $creating) {
            NewRoom(phone: phone) { room in
                creating = false
                createdRooms.insert(room)
                path.append(.room(room))
            }
        }
        .refreshable { phone.refresh() }
    }

    private func markAsRead(_ room: String) -> some View {
        Button("Mark as Read") {
            Task {
                do {
                    refusal = nil
                    try await phone.markRoomRead(room)
                } catch {
                    refusal = sentence(error)
                }
            }
        }
        .accessibilityIdentifier("room-mark-read-\(room)")
    }
}
