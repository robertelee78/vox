// What the Room menu's screens ask of the phone's one node (ADR-057 IO-21, H-31; H-30's embedded
// operations): each action is the node's own request, answered or refused in its words, as the
// daemon answers the Mac's. The node stays `Phone`'s: these only ask it.

import Foundation

extension Phone {
    /// The open node the Room menu acts as.
    var acting: VoxNode {
        get throws {
            guard let node else { throw VoxError.Failed(reason: "your node is not open") }
            return node
        }
    }

    /// Create a room named `name` with `passphrase` (empty for none) and the anchors the person
    /// kept (none is a whole choice, IO-4): its id.
    func create(_ name: String, passphrase: String, anchors: [RoomAnchorEndpoint]) async throws -> String {
        let node = try acting
        let handle = try Passphrase(bytes: Data(passphrase.utf8))
        defer { handle.wipe() }
        let room = try await node.createRoomWithAnchors(name: name, passphrase: handle, anchors: anchors)
        refresh()
        return room
    }

    /// Whether this node is `room`'s creator or one of its admins, read from its admin pages: who
    /// may end it, and whose Session-step choice is the room's rule.
    func isAdmin(_ room: String) async throws -> Bool {
        let node = try acting
        var after: String?
        var revision: UInt64?
        repeat {
            let page = try await node.adminsPage(room: room, after: after, revision: revision)
            if page.creator == fingerprint || page.members.contains(fingerprint) { return true }
            (after, revision) = (page.next, page.revision)
        } while after != nil
        return false
    }

    /// The room's members, as the node's roster has them now.
    func members(_ room: String) async throws -> [String] {
        try await acting.roomPauseCapture(room: room).members()
    }

    /// A member as the Room menu names them: this node, else the name its messages in `room`
    /// carry, else its fingerprint.
    func memberName(_ fingerprint: String, names: [String: String]) -> String {
        if fingerprint == self.fingerprint { return "\(name ?? "this node") (you)" }
        return names[fingerprint] ?? fingerprint
    }

    /// The names the room's newest messages give their authors.
    func authorNames(_ room: String) async -> [String: String] {
        guard let page = try? await node?.readRoom(room: room, before: nil) else { return [:] }
        var names: [String: String] = [:]
        for message in page.messages where !message.authorName.isEmpty {
            names[message.author] = message.authorName
        }
        return names
    }

    /// Leave `room`, as an ordinary leave does (ADR-023 RL-8.1), or end it for everyone.
    func leave(_ room: String, ending: Bool) async throws {
        let node = try acting
        if ending { try await node.end(room: room) } else { try await node.leave(room: room) }
        refresh()
    }
}
