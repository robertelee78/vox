// What counts as read (ADR-028 RR-1, R-6): a message is read once a person has seen it on the
// screen. Shared by the Mac app and the iPhone app (apps/shared), so both mark read alike.

import CoreGraphics

enum ReadRule {
    /// The rows a person sees: those at least half inside the visible part of the timeline.
    static func seen(_ frames: [String: CGRect], in bounds: CGRect) -> Set<String> {
        Set(frames.compactMap { id, frame in
            let shown = frame.intersection(bounds)
            return !shown.isNull && shown.height * 2 >= frame.height ? id : nil
        })
    }

    /// Whether a message seen is marked read: not this node's own, nor one still owed.
    static func marks(_ message: RoomMessage, me: String) -> Bool {
        message.author != me && !message.owed
    }
}
