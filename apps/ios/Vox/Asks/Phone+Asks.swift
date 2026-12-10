// What answering asks asks of the phone's one node (ADR-057 H-8, IO-1): the asks in a room that
// wait on the person, for its row in Rooms (ADR-028 W-2), and the person's answer, a typed
// `answer` posted in reply to the ask, in its thread (H-1, ADR-020 4.8). The node stays `Phone`'s.

import Foundation

extension Phone {
    /// Read again which asks in `room` wait on the person: those addressed to this node it has not
    /// answered (`VoxNode.asksForYou`). Assigned only when changed.
    func readAsks(_ room: String) async {
        guard let waiting = try? await node?.asksForYou(room: room),
              waiting != asks[room, default: []] else { return }
        asks[room] = waiting
    }

    /// Answer the ask `ask` (its id) in `room` with `text`: an `answer` in reply to it, which the
    /// node gives the ask's thread and tags (TH-5).
    func answer(_ text: String, to ask: String, in room: String) async throws {
        guard let node else { throw VoxError.Failed(reason: "your node is not open") }
        try await node.postMessage(room: room, kind: .answer, text: text, re: ask)
        heard(room)
    }
}
