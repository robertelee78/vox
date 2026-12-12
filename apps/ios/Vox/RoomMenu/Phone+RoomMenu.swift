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
        try await roster(room).map(\.fingerprint)
    }

    /// Remove `fingerprint` from the keyring (a member's node card, as the Mac's `NodeCard`): it
    /// reads nothing this node writes from now on; its room membership is left alone. A keyring
    /// change, as `trust`: with `passphrase` nil it is made only within the keyring window, else
    /// it throws `VoxError.PassphraseNeeded` (ADR-028 K-11 – K-13).
    func untrust(_ fingerprint: String, passphrase: String?) async throws {
        let node = try acting
        let handle = try passphrase.map { try Passphrase(bytes: Data($0.utf8)) }
        defer { handle?.wipe() }
        try await node.untrust(fingerprint: fingerprint, passphrase: handle)
        refresh()
        // Its messages are no longer shown under the alias: each room on the screen reads them
        // again.
        for room in rooms { arrivals[room.id, default: 0] += 1 }
    }

    /// A member as the Room menu names them: this node, else by `names` (`memberNames`), else its
    /// fingerprint.
    func memberName(_ fingerprint: String, names: [String: String]) -> String {
        if fingerprint == self.fingerprint { return "\(name ?? "this node") (you)" }
        return names[fingerprint] ?? fingerprint
    }

    /// Each member of `room` as the Mac's inspector names it (ADR-028 K-3): the person's alias for
    /// it; else the name it presents, with its fingerprint's start; else that start alone. Empty
    /// when the roster cannot be read: every member is then named by its whole fingerprint.
    func memberNames(_ room: String) async -> [String: String] {
        guard let members = try? await roster(room) else { return [:] }
        return Dictionary(members.map { ($0.fingerprint, Self.shown($0)) }) { first, _ in first }
    }

    /// `member`'s name as the inspector shows it.
    static func shown(_ member: Member) -> String {
        let start = String(member.fingerprint.prefix(12))
        if !member.name.isEmpty { return member.name }
        return member.presentedName.isEmpty ? start : "\(member.presentedName) · \(start)"
    }

    /// Mark everything received in `room` read (the Room menu's Mark Room as Read; ADR-028 R-8a),
    /// and read its unread state again: what it came to, in the Mac's words.
    func markRoomReadSaying(_ room: String) async throws -> String {
        let node = try acting
        let count = try await node.markRoomRead(room: room, node: fingerprint)
        unread[room] = try await node.unreadSummary(room: room)
        return RoomMenuWords.markedRead(count)
    }

    /// Leave `room`, as an ordinary leave does (ADR-023 RL-8.1), or end it for everyone.
    func leave(_ room: String, ending: Bool) async throws {
        let node = try acting
        if ending { try await node.end(room: room) } else { try await node.leave(room: room) }
        refresh()
    }
}
