import Foundation

// A Session's bounded activity window (ADR-034 FR-4). Older activity is loaded only on
// request. Live refresh preserves a pinned older window; End reloads the newest page.

/// The entries of the Session on screen loaded so far, and where the older ones begin.
struct SessionPages: Equatable {
    /// The entries loaded, oldest first, each once.
    private(set) var entries: [FfiSessionEntry] = []
    private(set) var instance: Data?
    /// How many entries the Session has before the first one loaded.
    private(set) var older: UInt64 = 0
    /// Where the older entries end, for `sessionReadOlder`; nil when there are none.
    private(set) var before: String?
    /// A held original entry remains a private recovery boundary after local pages run out.
    var recoveryBefore: String? { older == 0 ? entries.first?.id : nil }
    /// Room-level uncertainty is independent of the number of locally older entries.
    private(set) var gapRevision: UInt64 = 0
    private(set) var gapStatus: FfiSessionGapStatus = .unknownCoverage

    /// At most 128 protocol-admitted activity entries, independently of stored history.
    /// This row budget is not a measured process-memory or whole-app byte bound.
    private static let windowEntries = 128
    /// UTF-8 payload retained across older pages, including Details and question/file fields.
    /// A single protocol-bounded entry is always kept, so a large activity remains readable.
    /// Swift/SwiftUI allocation overhead and physical footprint are measured separately.
    private static let windowTextBytes = 8 * 1024 * 1024
    private(set) var hasNewer = false

    /// Following replaces the window with the authoritative newest page. While the reader
    /// is on older activity, refresh only held rows; new output must not move that window.
    /// The FFI selects at most 128 logical origins under its byte budget before rendering,
    /// retaining one complete oversized activity. Keep its older count and cursor intact:
    /// trimming rendered lines here could skip origins that join or render no line.
    mutating func newest(_ page: FfiSessionRead, following: Bool) {
        if following && instance != page.instance { gapRevision = 0; instance = page.instance }
        takeCoverage(page)
        if following {
            instance = page.instance
            entries = page.entries
            older = page.older
            before = page.before
            hasNewer = false
        } else {
            // Exact revalidation is authoritative for the held window. The newest page
            // only tells the reader that later activity is available; it cannot restore
            // expired rows or overwrite a newer exact lookup of a request's resolution.
            hasNewer = hasNewer || (!page.entries.isEmpty && page.entries.last?.id != entries.last?.id)
        }
    }

    /// The page before the first entry loaded, read as the person scrolled up to it: put before
    /// what is loaded. Taken only for the cursor it was asked with: a newest page read meanwhile
    /// may have moved it. Whether it was taken.
    @discardableResult
    mutating func older(_ page: FfiSessionRead, asked cursor: String) -> Bool {
        guard (before ?? recoveryBefore) == cursor, instance == page.instance else { return false }
        takeCoverage(page)
        let have = Set(entries.map(\.id))
        let joined = page.entries.filter { !have.contains($0.id) } + entries
        entries = joined
        boundOlderWindow()
        older = page.older
        before = page.before
        return true
    }

    /// Missing rows are removed only after an exact successful read for this room instance.
    /// Exact lookup's older/before are not pagination metadata; preserve the page cursor.
    @discardableResult
    mutating func revalidate(_ page: FfiSessionRead) -> Bool {
        guard instance == page.instance else { return false }
        takeCoverage(page)
        let current = Dictionary(page.entries.map { ($0.id, $0) },
                                 uniquingKeysWith: { _, latest in latest })
        entries = entries.compactMap { current[$0.id] }
        boundOlderWindow()
        return true
    }

    /// An older loaded request can be answered after the newest page no longer includes it.
    /// Refresh only the requests already held; this never pulls in surrounding transcript.
    mutating func refreshRequests(_ current: [FfiSessionEntry]) {
        let byID = Dictionary(current.map { ($0.id, $0) }, uniquingKeysWith: { _, latest in latest })
        entries = entries.map { byID[$0.id] ?? $0 }
        boundOlderWindow()
    }

    /// Drop only the newest edge of a pinned window. Its authoritative older count and
    /// cursor still describe its unchanged first entry; evicted activity stays on disk.
    private mutating func boundOlderWindow() {
        var bytes = 0
        var kept = 0
        for entry in entries {
            let cost = Self.textBytes(entry)
            if kept > 0 && (kept >= Self.windowEntries || cost > Self.windowTextBytes - bytes) { break }
            bytes += cost
            kept += 1
            if bytes >= Self.windowTextBytes { break }
        }
        if kept < entries.count {
            entries = Array(entries.prefix(kept))
            hasNewer = true
        }
    }

    private static func textBytes(_ entry: FfiSessionEntry) -> Int {
        var size = entry.id.utf8.count + entry.line.utf8.count + entry.details.utf8.count
        if let drive = entry.drive {
            size += drive.operation.utf8.count + drive.by.utf8.count
        }
        if let presentation = entry.presentation {
            size += presentation.heading.utf8.count + presentation.status.utf8.count + presentation.body.utf8.count
            if let job = presentation.job { size += job.id.utf8.count + job.kind.utf8.count }
        }
        if let media = entry.media {
            size += media.entry.utf8.count + media.mime.utf8.count
        }
        if let file = entry.file {
            size += file.name.utf8.count + file.sha256.utf8.count + file.entry.utf8.count
            size += file.pulledPath?.utf8.count ?? 0
        }
        if let request = entry.request {
            size += request.reference.utf8.count + (request.state?.utf8.count ?? 0)
            for question in request.questions {
                size += question.text.utf8.count
                for option in question.options { size += option.utf8.count }
            }
        }
        return size
    }

    private mutating func takeCoverage(_ page: FfiSessionRead) {
        guard instance == nil || instance == page.instance else { return }
        if instance == nil { instance = page.instance }
        if page.gapRevision == 0, case .unknownCoverage = page.gapStatus {
            gapRevision = 0
            gapStatus = .unknownCoverage
            return
        }
        if page.gapRevision >= gapRevision {
            gapRevision = page.gapRevision
            gapStatus = page.gapStatus
        }
    }

    /// Nothing loaded: another Session, or none, on screen.
    mutating func clear() {
        self = SessionPages()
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
            return "Older Session history not fully recovered: \(reason). Recover eligible per-author history under current Drive permission (\(selector)); complete older coverage remains unknown. Separate acknowledgement ends only this recovery obligation and retains its audit; it does not recover records or settle receipts or keys."
        }
    }

    var recoveryActionTitle: String? {
        switch self {
        case .recoverable: return "Recover room Session gap"
        case .recovering: return "Resume saved room Session recovery"
        case .blocked: return "Retry room Session recovery"
        case .unavailable: return "Recover eligible older Session history"
        default: return nil
        }
    }

    /// Each control supplies only its displayed saved selector; acknowledgement is never inferred.
    func actionSelector(acknowledge: Bool) -> String? {
        switch self {
        case let .recoverable(selector), let .recovering(selector), let .blocked(selector, _):
            return acknowledge ? nil : selector
        case let .unavailable(selector, _):
            return selector
        default: return nil
        }
    }
}
