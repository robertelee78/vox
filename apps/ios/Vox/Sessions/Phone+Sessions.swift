// What the Session screens ask of the phone's one node (ADR-057 H-19, IO-19): which Sessions of a
// room this phone may drive and which wait on the person, a Session's transcript a page at a time,
// and the five controls: approve or reject, answer, type a prompt, interrupt. The node answers each
// as the daemon answers the Mac (H-17, H-18); the node stays `Phone`'s: these only ask it.

import Foundation

extension Phone {
    private var sessionsNode: VoxNode {
        get throws {
            guard let node else { throw VoxError.Failed(reason: "your node is not open") }
            return node
        }
    }

    /// Read again what waits on the person in each open room's Sessions, for its row (CL-2). A
    /// room whose count the node refuses keeps no count: never a made-up zero.
    func readWaiting() async {
        guard let node else { return }
        let generation = self.generation
        for room in rooms where room.open {
            let count = try? await node.sessionsWaiting(room: room.id)
            guard generation == self.generation else { return }
            if waiting[room.id] != count { waiting[room.id] = count }
        }
    }

    /// One page of the open Sessions of `room` this phone may drive, each with what waits on the
    /// person (`pending`); the first page when `after` is nil.
    func openSessions(_ room: String, after: String?) async throws -> FfiSessionsPage {
        try await sessionsNode.sessionsOpenPage(room: room, after: after)
    }

    /// One page of the Sessions of `room`, open and ended: where the ended ones are found.
    func everySession(_ room: String, after: String?) async throws -> FfiSessionsPage {
        try await sessionsNode.sessionsPage(room: room, after: after)
    }

    /// The Session `id` of the node `node` in `room` as the node lists it, open ones first; nil
    /// when the room lists none such this phone may see.
    func session(_ room: String, node: String, id: String) async throws -> FfiSession? {
        let same = { (s: FfiSession) in s.nodeFingerprint == node && s.sessionId == id }
        var after: String?
        repeat {
            let page = try await openSessions(room, after: after)
            if let found = page.sessions.first(where: same) { return found }
            after = page.next
        } while after != nil
        repeat {
            let page = try await everySession(room, after: after)
            if let found = page.sessions.first(where: same) { return found }
            after = page.next
        } while after != nil
        return nil
    }

    /// The newest page of the Session `s` of `room`, or the page before `before`.
    func sessionPage(_ room: String, _ s: FfiSession, before: String? = nil) async throws -> FfiSessionRead {
        let node = try sessionsNode
        guard let before else {
            return try await node.sessionRead(room: room, node: s.nodeFingerprint, sessionId: s.sessionId)
        }
        return try await node.sessionReadOlder(room: room, node: s.nodeFingerprint, sessionId: s.sessionId,
                                               before: before)
    }

    /// A distinct, explicit recovery or acknowledgement using the displayed room gap selector.
    func sessionGapAction(_ room: String, instance: Data, selector: String,
                          acknowledge: Bool) async throws -> FfiHistoryDemandStatus {
        let node = try sessionsNode
        if acknowledge {
            return try await node.acknowledgeSessionGap(room: room, instance: instance,
                                                        selector: selector)
        }
        return try await node.recoverSessionGap(room: room, instance: instance, selector: selector)
    }

    /// The request `reference` of the Session `s` of `room`, with what became of it, read by its
    /// reference from the node's request index: no transcript is walked to find it.
    func sessionRequest(_ room: String, _ s: FfiSession, reference: String) async throws -> FfiSessionRead {
        try await sessionsNode.sessionRequestsPage(room: room, node: s.nodeFingerprint, sessionId: s.sessionId,
                                                   reference: reference, before: nil)
    }

    /// Drive the Session `s` of `room` with `action`, and say what came of it (DR-6): what the
    /// session's node answered, or why no answer is known.
    func drive(_ room: String, _ s: FfiSession, _ action: NodeDriveAction) async -> DriveResult {
        do {
            let answer = try await sessionsNode.drive(room: room, node: s.nodeFingerprint,
                                                      sessionId: s.sessionId, action: action)
            return DriveResult.of(answer, to: s.label)
        } catch {
            return DriveResult.of(error)
        }
    }

    /// How a tab, a title and a prompt name the Session `s` (the Mac's `sessionTabLabel`, but for
    /// an unnamed Session's short id): the person's name for its node, and its own name too when
    /// `named` (its node has several).
    func sessionName(_ s: FfiSession, named: Bool) -> String {
        let alias = !s.nodeAlias.isEmpty ? s.nodeAlias
            : s.nodeFingerprint == fingerprint ? (name ?? "you") : String(s.nodeFingerprint.prefix(12))
        guard named else { return alias }
        // Without a name, its id's first eight characters, as the CLI and the TUI label it;
        // `sessionId` stays what selects it.
        let own = s.name.flatMap { $0.isEmpty ? nil : $0 } ?? s.shortId
        return "\(alias) · \(own)"
    }
}
