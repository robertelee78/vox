// A room's messages, their times and the keyring's offers as every Vox app says them: shared by
// the Mac app and the iPhone app (apps/shared, compiled into both), so the phone presents what the
// Mac presents (ADR-028 E-1, E-2; ADR-057 H-7).

import Foundation

extension RoomMessage {
    /// Who wrote it, as its row names them: you, the alias, or the fingerprint's first 12
    /// characters.
    func writer(me: String) -> String {
        if author == me { return "you" }
        return authorName.isEmpty ? String(author.prefix(12)) : authorName
    }

    /// What it says: its text; a share, its file or folder and its note; one still owed, that.
    var shownBody: String {
        if owed { return "not received yet" }
        guard let file else { return text }
        let what = "\(file.folder ? "folder" : "file") \(file.name)"
        return file.note.isEmpty ? what : "\(what): \(file.note)"
    }

    /// Conversation can be previewed and drawn in General. Reserved Session announcements
    /// and node plumbing remain available to their own readers, never matched by body text.
    var isConversation: Bool {
        !["hello", "bye", "session", "session-end", "ping", "pong"].contains(kind)
    }

    /// The room's row's preview of it: "who: first line", or "new message" when this node cannot
    /// read it yet.
    func preview(me: String) -> String {
        let said = owed ? "" : shownBody.split(whereSeparator: \.isNewline).first.map(String.init) ?? ""
        return said.isEmpty ? "new message" : "\(writer(me: me)): \(said)"
    }

    /// Its row as one sentence for VoiceOver: who, to whom, how, what, and what became of it
    /// (M-25: "ann, to you, urgent, at …: …").
    func spoken(me: String, pulledBy: [String] = [], readBy: [String] = [],
                whereabouts: String? = nil) -> String {
        var parts = [writer(me: me)]
        if to.contains(me) { parts.append("to you") }
        if urgent { parts.append("urgent") }
        if late { parts.append("arrived late") }
        parts.append("at \(TimelineTime.full(createdMillis))")
        var said = parts.joined(separator: ", ") + ": "
        if let file {
            said += "\(file.folder ? "folder" : "file") \(file.name)"
            if !file.note.isEmpty { said += ", \(file.note)" }
        } else {
            said += owed ? "not received yet" : text
        }
        if let card, !card.title.isEmpty { said += ", link: \(card.title)" }
        if !tags.isEmpty { said += ", tagged \(tags.joined(separator: ", "))" }
        if !pulledBy.isEmpty { said += ", pulled by \(pulledBy.joined(separator: ", "))" }
        if !readBy.isEmpty {
            said += ", read by \(readBy.joined(separator: ", "))"
        } else if let whereabouts, author == me {
            said += ", \(whereabouts)"
        }
        return said
    }
}

extension OfferInfo {
    /// Its fingerprint grouped, cut to the first nine characters, as the sidebar names it.
    var short: String {
        String(fingerprintCard(fingerprint: fingerprint).grouped.prefix(9))
    }

    /// Why it is offered, in a word: it trusts this node, or it joined.
    var whyWords: String { why.contains(.trustsYou) ? "trusts you" : "joined" }

    /// What a room's row says while it waits: "k2m9 q7rt… trusts you — trust?".
    var waiting: String { "\(short)… \(whyWords) — trust?" }
}

/// When a room's newest message came, as its row says it, as a chat list does: the time today,
/// "Yesterday", the weekday within the week, else the date.
enum RoomTime {
    static func words(_ millis: UInt64, now: Date = Date()) -> String {
        let when = TimelineTime.date(millis)
        let calendar = Calendar.current
        if calendar.isDate(when, inSameDayAs: now) { return TimelineTime.short(millis) }
        if let yesterday = calendar.date(byAdding: .day, value: -1, to: now),
           calendar.isDate(when, inSameDayAs: yesterday) { return "Yesterday" }
        if let week = calendar.date(byAdding: .day, value: -6, to: calendar.startOfDay(for: now)),
           when >= week { return when.formatted(.dateTime.weekday(.wide)) }
        return when.formatted(date: .numeric, time: .omitted)
    }
}

/// When a message or a line happened, as the timeline says it. Every time is kept in milliseconds
/// and rounded only here, for display.
enum TimelineTime {
    static func date(_ millis: UInt64) -> Date {
        Date(timeIntervalSince1970: TimeInterval(millis) / 1_000)
    }

    /// The time of day, local, in the person's own form: "9:41 AM", or "09:41".
    static func short(_ millis: UInt64) -> String {
        date(millis).formatted(.dateTime.hour().minute())
    }

    /// The whole date and time, for the tooltip and VoiceOver: "Sunday, October 4, 2026 at
    /// 9:41:07 AM".
    static func full(_ millis: UInt64) -> String {
        date(millis).formatted(date: .complete, time: .standard)
    }

    /// Whether `millis` is a time to place a day by: a line kept at the end (`.max`) or without a
    /// time (0) has none.
    static func placed(_ millis: UInt64) -> Bool { millis != 0 && millis != .max }

    /// The local day `millis` falls on, as a key: "2026-10-04".
    static func day(_ millis: UInt64) -> String {
        let c = Calendar.current.dateComponents([.year, .month, .day], from: date(millis))
        return String(format: "%04d-%02d-%02d", c.year ?? 0, c.month ?? 0, c.day ?? 0)
    }

    /// The day as a divider says it: "Today", "Yesterday", "Sunday, October 4", and the year when
    /// it is not this one.
    static func dayWords(_ millis: UInt64, now: Date = Date()) -> String {
        let when = date(millis)
        let calendar = Calendar.current
        if calendar.isDate(when, inSameDayAs: now) { return "Today" }
        if let yesterday = calendar.date(byAdding: .day, value: -1, to: now),
           calendar.isDate(when, inSameDayAs: yesterday) {
            return "Yesterday"
        }
        if calendar.component(.year, from: when) == calendar.component(.year, from: now) {
            return when.formatted(.dateTime.weekday(.wide).month(.wide).day())
        }
        return when.formatted(.dateTime.weekday(.wide).month(.wide).day().year())
    }
}

extension ThreadSummary {
    /// Under a thread's starting message (ADR-033 TH-2): "3 replies · ann, bea · 14:20", its
    /// repliers by the person's names for them, "…" when more were not read.
    var words: String {
        let names = authors.map { $0.name.isEmpty ? String($0.fingerprint.prefix(12)) : $0.name }
        let who = names.joined(separator: ", ") + (nextAuthor == nil ? "" : ", …")
        return "\(replyCount) \(replyCount == 1 ? "reply" : "replies") · \(who) · "
            + TimelineTime.short(lastReplyMillis)
    }

    /// The replies to `root` among `held`, a contiguous run of a room's rows from `root` on: every
    /// reply follows its root, so a room held from a root to its newest row holds its replies.
    /// Repliers in the order they first replied; this node as "you".
    static func of(_ root: RoomMessage, in held: [RoomMessage], me: String) -> ThreadSummary {
        let replies = held.filter { $0.thread == root.id && !$0.owed }
        var authors: [ThreadAuthor] = []
        for reply in replies where !authors.contains(where: { $0.fingerprint == reply.author }) {
            authors.append(ThreadAuthor(fingerprint: reply.author, name: reply.writer(me: me)))
        }
        return ThreadSummary(root: root.id, replyCount: UInt64(replies.count),
                             lastReplyMillis: replies.map(\.createdMillis).max() ?? 0,
                             authors: authors, nextAuthor: nil)
    }
}

/// A room's row marks in a room list (ADR-033 MK-1; the Mac's sidebar row): `@` for an unread
/// message addressed to this node, `@!` when one is urgent or a Session waits on it; the badge
/// counts what is unread, else what waits.
enum RoomMarks {
    static func mark(addressed: Int, urgent: Int, waiting: Int) -> String? {
        if waiting > 0 || (addressed > 0 && urgent > 0) { return "@!" }
        return addressed > 0 ? "@" : nil
    }

    static func badge(unread: Int, waiting: Int) -> Int { unread > 0 ? unread : waiting }
}
