// The room's timeline as drawn (ADR-029 CL-2): for General, its messages and, among them in the room's order,
// what was done to the room (its retention set, its name changed, ADR-028 R-1, R-7); for All,
// those and each Session's opening and end; for one Session, its opening and end and, to a member
// with drive, its entries. A Session's activity is never the room's (SC-4). Under a title that
// says what is shown and the room's retention, in the TUI's words.

import SwiftUI

/// One line of the timeline: a message, a line about the room or a Session among the messages, or
/// a Session's entry, by time.
struct TimelineItem: Identifiable {
    let id: String
    let millis: UInt64
    let message: RoomMessage?
    let notice: String?
    let entry: FfiSessionEntry?
    /// A command the notice gives the person to run, shown with Copy (#666); nil for most.
    var command: String? = nil
    /// The notice stands for the Session's older entries (ADR-034 FR-4): scrolling up to it, or
    /// its button, loads the page before those shown.
    var loadsOlder: Bool = false

    static func message(_ m: RoomMessage) -> TimelineItem {
        TimelineItem(id: m.id, millis: m.createdMillis, message: m, notice: nil, entry: nil)
    }

    static func notice(_ id: String, _ text: String, at millis: UInt64,
                       command: String? = nil) -> TimelineItem {
        TimelineItem(id: id, millis: millis, message: nil, notice: text, entry: nil, command: command)
    }

    static func entry(_ e: FfiSessionEntry) -> TimelineItem {
        TimelineItem(id: "entry-\(e.id)", millis: e.atMs, message: nil, notice: nil, entry: e)
    }

    /// "<label> opened" and, once it ended, "<label> ended".
    static func openedAndEnded(_ s: FfiSession) -> [TimelineItem] {
        var lines = [notice("opened-\(s.nodeFingerprint)-\(s.sessionId)", "\(s.label) opened",
                            at: s.openedAtMs)]
        if let ended = s.endedAtMs {
            lines.append(notice("ended-\(s.nodeFingerprint)-\(s.sessionId)", "\(s.label) ended",
                                at: ended))
        }
        return lines
    }
}

extension NodeModel {
    /// The timeline's title (CL-2): what is shown, and for the room's own lines (General, All) its
    /// retention (ADR-028 R-7).
    var timelineTitle: String {
        switch showing {
        case .general: return "Timeline · ⏱ \(retention)"
        case .session:
            guard let s = shownSession else { return "Timeline — a Session this room no longer lists" }
            let kept = stepRetention.map { " · steps kept \(Retention.words($0.effectiveSeconds))" } ?? ""
            return "Timeline — \(s.label)\(s.open ? " · open" : " · ended")\(kept)"
        case .tag(_, let label): return "Timeline — tagged \(label) · ⏱ \(retention)"
        }
    }

    /// The room's messages and what was done to it, in the room's order: each notice right after
    /// the message the node says it follows (the tie-break for the same millisecond); one that
    /// follows a message not shown here, by time.
    var roomItems: [TimelineItem] {
        let shown = Set(messages.map(\.id))
        let item = { (n: RoomNoticeRow) in
            TimelineItem.notice("notice-\(n.id)", self.noticeWords(n), at: n.createdMillis)
        }
        let placed = notices.filter { $0.after.isEmpty || shown.contains($0.after) }
        var items = placed.filter { $0.after.isEmpty }.map(item)
        for m in messages {
            if m.thread.isEmpty && Preview.shows(m) { items.append(.message(m)) }
            items += placed.filter { $0.after == m.id }.map(item)
        }
        for n in notices where !n.after.isEmpty && !shown.contains(n.after) {
            items.insert(item(n), at: items.firstIndex { $0.millis > n.createdMillis } ?? items.count)
        }
        // Who joined while the room was on screen, and which of the keyring's nodes trust it (K-7).
        for j in joins where !j.said.isEmpty {
            let line = TimelineItem.notice("join-\(j.fingerprint)", j.said, at: j.at)
            items.insert(line, at: items.firstIndex { $0.millis > j.at } ?? items.count)
        }
        return withEarlierRoomEntries(items)
    }

    private func withEarlierRoomEntries(_ items: [TimelineItem]) -> [TimelineItem] {
        guard let room = roomOnScreen else { return items }
        var out = items
        if roomOlder > 0 {
            var earlier = TimelineItem.notice("older-room-\(room)", "Earlier messages", at: 0)
            earlier.loadsOlder = true
            out = [earlier] + out
        }
        // A page read while the room's governance fold was behind what the node has received
        // is provisional (ADR-037 R3): said at the top, never shown as final.
        if roomProvisional {
            let note = TimelineItem.notice(
                "provisional-room-\(room)",
                "This room is still folding its control entries; what is shown is provisional",
                at: 0)
            out = [note] + out
        }
        return out
    }

    /// What the timeline draws.
    var timelineItems: [TimelineItem] {
        switch showing {
        case .general:
            return roomItems
        case .tag:
            // The server selected the exact raw tag before applying its page budget.
            return withEarlierRoomEntries(messages.map(TimelineItem.message))
        case .session:
            guard let s = shownSession else { return [] }
            var lines = TimelineItem.openedAndEnded(s)
            if s.canDrive {
                if sessionLoading && sessionEntries.isEmpty {
                    lines.append(.notice("loading-\(s.sessionId)", "Loading…", at: .max))
                }
                lines += sessionEntries.map(TimelineItem.entry)
                lines.sort { $0.millis < $1.millis }
                // What is older than the pages held, under "opened" and above the entries
                // (ADR-034 FR-4): the newest page is shown, an older one loads on scroll.
                if sessionOlder > 0 && !sessionReloadNeeded {
                    var older = TimelineItem.notice(
                        "older-\(s.sessionId)",
                        "Earlier entries",
                        at: 0)
                    older.loadsOlder = true
                    let under = lines.first?.id.hasPrefix("opened-") == true ? 1 : 0
                    lines.insert(older, at: under)
                }
                if let request = selectedEarlierRequest {
                    lines.insert(contentsOf: [
                        .notice("selected-earlier-\(s.sessionId)", "Selected request from earlier in this Session", at: 0),
                        .entry(request),
                        .notice("latest-\(s.sessionId)", "Latest entries", at: 0)
                    ], at: 0)
                }
                if let note = sessionNote {
                    lines.append(.notice("note-\(s.sessionId)", note, at: .max))
                }
                lines.append(.notice("coverage-\(s.sessionId)", sessionGapStatus.coverageNote, at: .max))
            } else {
                // The way in, for the person (#666): the app never grants drive (#614), so the
                // command for the node's own Mac, run as that node, with Copy.
                let local = nodes.first { $0.fingerprint == s.nodeFingerprint }?.name
                lines.append(.notice("no-drive-\(s.sessionId)",
                                     "Only members \(s.nodeAlias) trusts with drive see inside this Session. "
                                         + (local != nil
                                            ? "To see inside, run this in a terminal on this Mac:"
                                            : "To see inside, run this in a terminal on the Mac that "
                                                + "node runs on:"),
                                     at: .max,
                                     // Quoted as the CLI quotes what it prints (v0.4.3).
                                     // The full owner fingerprint resolves only its attached
                                     // identity on that Mac; a local alias is not needed here.
                                     command: shellCommand(words: ["vox", "trust", "drive", me,
                                         "--node", "fp:" + s.nodeFingerprint])))
                lines.append(.notice("coverage-\(s.sessionId)", sessionGapStatus.coverageNote, at: .max))
            }
            return lines
        }
    }

    /// The messages selected in the timeline as ⌘C copies them (v0.4.1): one line each, oldest
    /// first, "<author>, <time>: <text>".
    var copiedLines: String {
        timelineItems.compactMap(\.message)
            .filter { selectedMessages.contains($0.id) }
            .map { "\(Self.author($0, me: me)), \(Self.copiedTime($0.createdMillis)): \(Self.body($0))" }
            .joined(separator: "\n")
    }

    /// Who wrote it, as its row names them: you, the alias, or the fingerprint's first 12
    /// characters.
    static func author(_ m: RoomMessage, me: String) -> String {
        if m.author == me { return "you" }
        return m.authorName.isEmpty ? String(m.author.prefix(12)) : m.authorName
    }

    /// What it says: its text; a share, its file or folder and its note; one still owed, that.
    static func body(_ m: RoomMessage) -> String {
        if m.owed { return "not received yet" }
        guard let file = m.file else { return m.text }
        let what = "\(file.folder ? "folder" : "file") \(file.name)"
        return file.note.isEmpty ? what : "\(what): \(file.note)"
    }

    /// When it was written, in this Mac's time zone, to the minute: 2026-10-08 19:42.
    static func copiedTime(_ millis: UInt64) -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = .current
        f.dateFormat = "yyyy-MM-dd HH:mm"
        return f.string(from: Date(timeIntervalSince1970: Double(millis) / 1000))
    }

    /// What a reply quotes (ADR-028 R-9), as the TUI quotes it: "<who>: <its first line>", cut at
    /// 80 characters, or nil while this room does not hold that message. Nil for a message that
    /// replies to nothing.
    func quote(of m: RoomMessage) -> (id: String, words: String?)? {
        let re = m.re.trimmingCharacters(in: .whitespaces).lowercased()
        guard !re.isEmpty else { return nil }
        guard let held = byID[re] ?? threadMessage(re), !held.owed else { return (re, nil) }
        let said = held.file.map { $0.note.isEmpty ? $0.name : $0.note } ?? held.text
        let first = said.split(separator: "\n", omittingEmptySubsequences: false).first.map(String.init) ?? ""
        let more = first.count > 80 || said.contains("\n") ? "…" : ""
        let who = held.author == me ? "you"
            : held.authorName.isEmpty ? String(held.author.prefix(12)) : held.authorName
        return (re, "\(who): \(first.prefix(80))\(more)")
    }

    /// The newest line of what is shown, to follow: the last one with a time of its own (a
    /// Session's closing note, kept at the end, is not one).
    var followItem: String? {
        timelineItems.last { $0.millis != .max }?.id
    }

    /// A Session shown whose lines this member may read and has not read yet.
    var showsSessionToRead: Bool {
        guard let s = shownSession else { return false }
        return s.canDrive && (sessionLoading || (sessionEntries.isEmpty && sessionNote == nil))
    }

    /// What following watches: the newest line and how many there are.
    var followSignature: String {
        "\(followItem ?? "")#\(timelineItems.count)"
    }

    /// The shown Session's request still waiting for an answer, if one is: the line to go to.
    var waitingEntry: String? {
        guard case .session = showing else { return nil }
        return sessionEntries.last { $0.request != nil && $0.request?.state == nil }
            .map { "entry-\($0.id)" }
    }

    /// "<who> <what>", who named as the TUI names them: you, the alias, or the fingerprint's first
    /// 26 characters marked "(not in keyring)".
    func noticeWords(_ n: RoomNoticeRow) -> String {
        let who = n.author == me ? "you"
            : n.authorName.isEmpty ? "\(n.author.prefix(26)) (not in keyring)" : n.authorName
        return "\(who) \(n.what)"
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

    /// The items a day divider goes above, each with its day's key: the first item, and each one
    /// whose local day is not the day of the item above it that has a time.
    static func dividers(_ items: [TimelineItem]) -> [String: String] {
        var above: String?
        var out: [String: String] = [:]
        for item in items where placed(item.millis) {
            let day = day(item.millis)
            if day != above { out[item.id] = day }
            above = day
        }
        return out
    }
}

extension FfiSessionGapStatus {
    /// A room-level donor interval, not a completeness verdict about this selected Session.
    var coverageNote: String {
        switch self {
        case .unknownCoverage:
            return "Room Session coverage is unknown. Local older pages do not establish that earlier activity was received."
        case let .followingFromBoundary(_, _, after):
            return "Room Sessions are following from donor boundary \(after); earlier coverage is unknown."
        case let .recoverable(selector):
            return "Room Session activity may be missing. Recover the saved room gap (\(selector))."
        case let .recovering(selector):
            return "Room Session recovery progress is saved, not necessarily running. Resume or retry (\(selector)); activity may still be missing."
        case let .examinedAtCurrentAuthority(_, _, through):
            return "The saved room Session interval through donor boundary \(through) was examined under its current donor and Drive grant. This does not establish historical or expired coverage."
        case let .blocked(selector, reason):
            return "Room Session gap recovery is blocked: \(reason). Explicit retry is available (\(selector))."
        case let .unavailable(selector, reason):
            return "An earlier room Session scope is unavailable: \(reason). Acknowledge (\(selector)) to retain its audit, not recover activity."
        }
    }
}
