// What the room screens ask of the phone's one node (ADR-057 H-7, IO-18): join a room from its link
// and a separately typed passphrase, read and post, hear arrivals while the app is open, and trust
// a member (ADR-028 K-11 – K-16). The node stays `Phone`'s: these only ask it.

import Foundation

extension Phone {
    /// Keep the room list, the offers and the rooms' previews current while `node` is open
    /// (called once each time the node opens; its listener, `Heard` in `Phone.swift`, tells of
    /// arrivals through `heard(_:)`).
    func hear(_ node: VoxNode) {
        for room in rooms where room.open { preview(room.id) }
        Task { [weak self] in
            // The node's view changes (a room done preparing, an offer, a room's name) with no
            // callback to hear: the listener tells of arrivals and notices only. So while this
            // node is open its view is read again every two seconds, as the node's own
            // subscription rereads its arrivals.
            while let phone = self, phone.node === node {
                phone.refresh()
                await phone.readWaiting()
                try? await Task.sleep(for: .seconds(2))
            }
        }
    }

    /// The node told of an arrival in `room`.
    func heard(_ room: String) {
        arrivals[room, default: 0] += 1
        preview(room)
    }

    /// Read `room`'s newest page again for its row's preview, one read at a time a room.
    func preview(_ room: String) {
        guard !previewing.contains(room) else {
            previewAgain.insert(room)
            return
        }
        previewing.insert(room)
        Task {
            repeat {
                previewAgain.remove(room)
                // The newest message and the unread state, read together: a row that shows a
                // message shows the unread state read after it.
                let page = try? await node?.readRoom(room: room, before: nil)
                let state = try? await node?.unreadSummary(room: room)
                if let newest = page?.messages.last(where: \.isConversation) { latest[room] = newest }
                if let state { unread[room] = state }
                await readAsks(room)
            } while previewAgain.contains(room)
            previewing.remove(room)
        }
    }

    /// The node, open; else why it cannot be asked.
    var open: VoxNode {
        get throws {
            guard let node else { throw VoxError.Failed(reason: "your node is not open") }
            return node
        }
    }

    /// Join the room `link` names with `passphrase` (empty for none), typed apart from the link
    /// (IO-13, IO-18): its id.
    func join(link: String, passphrase: String) async throws -> String {
        let node = try open
        let handle = try Passphrase(bytes: Data(passphrase.utf8))
        defer { handle.wipe() }
        let room = try await node.joinRoom(link: link.trimmingCharacters(in: .whitespacesAndNewlines),
                                           passphrase: handle)
        refresh()
        return room
    }

    /// One page of `room`, newest when `before` is nil.
    func read(_ room: String, before: String?) async throws -> RoomPage {
        try await open.readRoom(room: room, before: before)
    }

    /// Post `text` to `room` as this node: in reply to the message `re` (in its thread, by the
    /// one set of reply rules, ADR-057 H-1) when it is not empty; to the members `addressed`
    /// (whole fingerprints; none addresses the room), urgent when `urgent` (ADR-028 K-4).
    func post(_ text: String, to room: String, re: String = "", addressed: [String] = [],
              urgent: Bool = false) async throws {
        try await open.postMessage(room: room, kind: .say, text: text, re: re, to: addressed,
                                   urgent: urgent)
        heard(room)
    }

    /// The messages `ids` of `room` were seen (`ReadRule`, apps/shared): marked read (ADR-028 RR-1),
    /// then the room's unread state is read again for its row.
    func markRead(_ room: String, _ ids: [String]) async throws {
        try await open.markRead(room: room, ids: ids)
        unread[room] = try await open.unreadSummary(room: room)
    }

    /// The words under this node's own displayed messages `rows` of `room` (R-6): who read each,
    /// else where it is, by id, read exactly for those messages in the saved `instance` they were
    /// read from (at most 128 a read).
    func footers(_ room: String, instance: Data, of rows: [RoomMessage]) async throws -> [String: MessageFooter] {
        let node = try open
        let mine = rows.filter { $0.author == fingerprint && !$0.owed }.map(\.id)
        var out: [String: MessageFooter] = [:]
        var start = 0
        while start < mine.count {
            let ids = Array(mine[start..<min(start + 128, mine.count)])
            for row in try await node.messageFooters(room: room, instance: instance, ids: ids).rows
            where row.present {
                out[row.id] = row
            }
            start += 128
        }
        return out
    }

    /// Mark everything received in `room` read (S4's Mark as Read; ADR-028 R-8a): asks and
    /// Session requests still wait, and trust offers stay offered. Its unread state is read again.
    func markRoomRead(_ room: String) async throws {
        _ = try await open.markRoomRead(room: room, node: fingerprint)
        unread[room] = try await open.unreadSummary(room: room)
    }

    /// One bounded window of the thread starting at `root` in `room` (its first replies when
    /// neither cursor is given).
    /// A continuation (`before`, `after`) gives `instance`, the saved room its cursor came from:
    /// a room replaced since is refused, as the daemon client refuses it.
    func thread(_ room: String, root: String, before: String? = nil,
                after: String? = nil, instance: Data? = nil) async throws -> ThreadWindow {
        try await open.threadPage(room: room, root: root, instance: instance, before: before, after: after)
    }

    /// The thread's starting message, by its id alone; nil when it is not held or readable.
    func threadRoot(_ room: String, root: String) async throws -> RoomMessage? {
        try await open.threadRoot(room: room, root: root)
    }

    /// The members of `room`, with this node's names for them: whom the composer can address.
    func roster(_ room: String) async throws -> [Member] {
        try await open.roster(room: room)
    }

    /// Trust `fingerprint` as `alias`, read only (IO-25 ruling 4). A keyring change: with
    /// `passphrase` nil it is made only within the keyring window, else it throws
    /// `VoxError.PassphraseNeeded` and the person types it (ADR-028 K-11 – K-13).
    func trust(_ fingerprint: String, as alias: String, passphrase: String?) async throws {
        let node = try open
        let handle = try passphrase.map { try Passphrase(bytes: Data($0.utf8)) }
        defer { handle?.wipe() }
        try await node.trust(fingerprint: fingerprint, name: alias, passphrase: handle)
        refresh()
        // Its messages are now shown under the alias: each room on the screen reads them again.
        for room in rooms { arrivals[room.id, default: 0] += 1 }
    }

    /// Dismiss `fingerprint`'s offer, on this node alone (K-18).
    func dismiss(_ fingerprint: String) async throws {
        try await open.dismissOffer(fingerprint: fingerprint)
        refresh()
    }
}

/// The rooms whose preview is being read, and those to read again once it is.
@MainActor private var previewing: Set<String> = []
@MainActor private var previewAgain: Set<String> = []
