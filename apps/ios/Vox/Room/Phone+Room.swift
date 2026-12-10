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

    private var open: VoxNode {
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

    /// Who has read this node's own recent messages in `room`, and where those nobody read are
    /// (R-6), by id: the words under them.
    func receipts(_ room: String) async throws -> (readBy: [String: [String]], whereabouts: [String: String]) {
        let node = try open
        let read = try await node.readBy(room: room)
        let where_ = try await node.whereabouts(room: room)
        return (Dictionary(read.map { ($0.id, $0.names) }, uniquingKeysWith: { a, _ in a }),
                Dictionary(where_.map { ($0.id, $0.words) }, uniquingKeysWith: { a, _ in a }))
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
