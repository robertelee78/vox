// The one navigation stack's screens (ADR-057 IO-25 ruling 1): Rooms is the root; every other
// screen is pushed as a `Screen`. A story adds its screen here: one case, and the one line that
// makes its view, nothing else.

import SwiftUI

/// A screen pushed on the stack.
enum Screen: Hashable {
    /// You (S10).
    case you
    /// My Computers (S13).
    case computers
    /// A room, at General (S6): its id.
    case room(String)
    /// A thread of a room (S6's thread screen): the room's id and its starting message's; with
    /// `answering`, the id of the ask in it being answered (S7, H-8). Identifiers only: the path is
    /// kept across a lock (IO-13).
    case thread(room: String, root: String, answering: String = "")
    /// A room's details (S8, H-31): its id.
    case roomDetails(String)
    /// A Session of a room (S18): the room's id, the Session's node's fingerprint and its id.
    case session(room: String, node: String, id: String)

    /// The view for this screen.
    @MainActor @ViewBuilder
    func view(phone: Phone, path: Binding<[Screen]>) -> some View {
        switch self {
        case .you: You(phone: phone)
        case .computers: Computers(phone: phone)
        case let .room(id): RoomScreen(phone: phone, id: id, path: path)
        case let .thread(room, root, answering):
            ThreadScreen(phone: phone, room: room, root: root, answering: answering)
        case let .roomDetails(id): RoomDetails(phone: phone, id: id)
        case let .session(room, node, id): SessionScreen(phone: phone, room: room, node: node, id: id, path: path).id(self)
        }
    }
}
