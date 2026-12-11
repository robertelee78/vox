// The one navigation stack's screens (ADR-057 IO-25 ruling 1): Rooms is the root; every other
// screen is pushed as a `Screen`. A story adds its screen here: one case, and the one line that
// makes its view, nothing else.

import SwiftUI

/// A screen pushed on the stack.
enum Screen: Hashable {
    /// You (S10).
    case you
    /// A room, at General (S6): its id.
    case room(String)
    /// A thread of a room (S6's thread screen): the room's id and its starting message's.
    case thread(room: String, root: String)
    /// A room's details (S8, H-31): its id.
    case roomDetails(String)

    /// The view for this screen.
    @MainActor @ViewBuilder
    func view(phone: Phone, path: Binding<[Screen]>) -> some View {
        switch self {
        case .you: You(phone: phone)
        case let .room(id): RoomScreen(phone: phone, id: id, path: path)
        case let .thread(room, root): ThreadScreen(phone: phone, room: room, root: root)
        case let .roomDetails(id): RoomDetails(phone: phone, id: id)
        }
    }
}
