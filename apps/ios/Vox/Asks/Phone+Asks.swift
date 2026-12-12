// What answering asks asks of the phone's one node (ADR-057 H-8, IO-1): the asks in a room that
// wait on the person, for its row in Rooms (ADR-028 W-2), and the person's answer, a typed
// `answer` posted in reply to the ask, in its thread (H-1, ADR-020 4.8). The node stays `Phone`'s.

import Foundation

extension Phone {
    /// Read again which asks in `room` wait on the person: those addressed to this node it has not
    /// answered (`VoxNode.asksForYou`). Reads overlap (each arrival starts one); the one started
    /// last decides, so a read begun before an answer never puts back the ask it answered.
    func readAsks(_ room: String) async {
        asksStarted[room, default: 0] += 1
        let started = asksStarted[room, default: 0]
        // A read that comes back after a stop is dropped: the stop cleared the asks (IO-13).
        let generation = self.generation
        guard let waiting = try? await node?.asksForYou(room: room),
              generation == self.generation,
              started > asksDecided[room, default: 0] else { return }
        asksDecided[room] = started
        if waiting != asks[room, default: []] { asks[room] = waiting }
    }

    /// Answer the ask `ask` (its id) in `room` with `text`: an `answer` in reply to it, which the
    /// node gives the ask's thread and tags (TH-5): that answer, as the node holds it, when it can
    /// be read back. Once it returns, the room's asks are read again after the answer, so its row
    /// no longer counts that ask.
    func answer(_ text: String, to ask: String, in room: String) async throws -> RoomMessage? {
        guard let node else { throw VoxError.Failed(reason: "your node is not open") }
        try await node.postMessage(room: room, kind: .answer, text: text, re: ask, to: [], urgent: false)
        let posted = try? await node.yourAnswer(room: room, ask: ask)
        await readAsks(room)
        heard(room)
        return posted ?? nil
    }
}

/// Per room, how many reads of its asks were started, and which of them last decided its asks.
@MainActor private var asksStarted: [String: Int] = [:]
@MainActor private var asksDecided: [String: Int] = [:]
