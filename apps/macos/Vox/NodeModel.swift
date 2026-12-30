// The node the app acts as, once attached: its rooms grouped by what they need from the person
// (ADR-028 W-2), the room on screen, its members and their trust (L-4), and the status bar's facts
// (W-1).

import AppKit
import Foundation
import SQLite3
import os
import ServiceManagement

/// What the read path does, at debug level (`log stream --level debug --predicate
/// 'subsystem == "us.vox.app"'`): ids and counts only, never message text.
let readLog = Logger(subsystem: "us.vox.app", category: "read")

extension NodeSummary {
    /// Only an explicit detached answer supplies "unavailable"; absent facts stay unknown.
    var availabilityWords: String {
        if let status { return status }
        switch state {
        case "detached": return "unavailable"
        case "attaching": return "attaching"
        case "detaching": return "detaching"
        default: return "state unknown"
        }
    }
}

/// A room's composer as it was left: its text, To:, Urgent and the reply being written (D12).
struct RoomDraft {
    var text = ""
    var textRevision = UUID()
    var to: Set<String> = []
    var urgent = false
    var urgencyRevision = UUID()
    var reply: RoomMessage?
}

@MainActor
final class NodeModel: ObservableObject {
    /// What the window shows in its middle.
    enum Selection: Hashable {
        case room(String)
        case keyring
        case decisions
        case services
        /// A trust offer waiting, by the offered node's fingerprint (ADR-028 K-15).
        case offer(String)
    }

    /// A room as the sidebar shows it.
    struct Room: Identifiable, Equatable {
        let id: String
        let name: String
        let open: Bool
        let preparing: Bool
        /// The daemon's reason an automatic reopen failed, if any.
        var openFailure: String? = nil
        /// While preparing, what the room waits for, in the daemon's words; empty when it has not said.
        var preparingFor: String = ""
        /// Unread messages addressed to this node; of them, urgent.
        var addressed = 0
        var urgent = 0
        /// Other unread messages: new to the room, and coordination traffic.
        var new = 0
        var coordination = 0
        var unreadScanLimited = false
        /// Nil until the node's room status has been observed.
        var olderMessagesNotLoaded: Bool? = nil
        /// Approvals and questions waiting on this node in Sessions it may drive here (ADR-029
        /// CL-2).
        var waiting = 0
        /// The waiting count is catching up: what the node's view held so far (ADR-056 D-4).
        var waitingCatchingUp = false
        /// Trust offers waiting on this node from members of this room (K-15): shown in the room,
        /// and they need the person.
        var offered = 0
        /// What its first offer's row preview says: "xrsja33… joined — trust?".
        var offerSaid = ""
        /// Its newest message, for the row's time and preview (the decider, v0.4.3).
        var last: Preview?

        /// What it needs from the person, by the rule the TUI groups by (W-2): a Session waiting
        /// on this node needs it too (CL-2), and a trust offer from one of its members (K-15).
        var need: RoomGroup {
            waiting > 0 || offered > 0 ? .needsYou
                : roomGroup(toYou: UInt32(addressed), new: UInt32(new), coordination: UInt32(coordination))
        }

        /// The room's unread in words, as its row says it.
        var words: String {
            if preparing { return "preparing history" }
            var parts: [String] = []
            if addressed > 0 { parts.append("\(addressed) to you") }
            if waiting > 0 || waitingCatchingUp {
                parts.append(waitingCatchingUp ? "waiting \(waiting), catching up" : "waiting \(waiting)")
            }
            if urgent > 0 { parts.append("\(urgent) urgent") }
            if new > 0 { parts.append("\(new) new") }
            if coordination > 0 { parts.append("\(coordination) coordination") }
            if olderMessagesNotLoaded == true { parts.append("Older messages not loaded") }
            if open && olderMessagesNotLoaded == nil { parts.append("History availability unknown") }
            return parts.isEmpty ? "nothing unread" : parts.joined(separator: ", ")
        }
    }

    /// A room's newest message as its sidebar row says it: when, and "who: text" (or "new
    /// message" when this node cannot read it yet).
    struct Preview: Equatable {
        let id: String
        let millis: UInt64
        let words: String

        @MainActor init(_ m: RoomMessage, me: String) {
            id = m.id
            millis = m.createdMillis
            words = m.preview(me: me)
        }
    }

    /// A member that joined the room on screen while it was on screen (K-7).
    struct JoinLine: Equatable {
        let fingerprint: String
        let at: UInt64
        var said: String
    }

    /// A member of the room on screen.
    struct MemberRow: Identifiable, Equatable {
        let id: String
        let name: String
        let trust: Trust
        /// Whether this node's keyring entry for it grants drive as well as read (K-14).
        let drive: Bool
        /// Whether it trusts this node: it has granted this node consent (ADR-007 G-9), whether
        /// or not this node trusts it back.
        var trustsYou = false
        /// Why this node's key for it here waits, if it does (ADR-030 D-5, W-4).
        var keyWaits: String?
        var softwareRelease: String?
        var softwareHistoryProtocol: UInt64?
        var softwareClaimRules: String?
        var softwareObservationSupported = false
        var softwareWarning: String?
    }

    let node: String
    let me: String
    private let client: VoxClient

    @Published private(set) var rooms: [Room] = []
    @Published var selection: Selection? {
        didSet {
            roomReadGeneration = UUID()
            invalidateRoomAnchorState(preservingSnapshot: oldValue == selection)
            invalidateMemberRoles()
            individualTrustFacts = [:]
            individualTrustReads = [:]
            rejectedRoomMark = nil
            clearThreadState()
        }
    }
    private var roomReadGeneration = UUID() {
        didSet {
            if rosterOwner != nil { invalidateRosterObservation() }
            invalidateHistoryObservation()
            cancelSidebarSelection()
            invalidateSessionPause()
            invalidateSessionAttention()
            invalidateMemberPlatforms()
        }
    }
    private var roomViewGeneration = UUID() { didSet { cancelSidebarSelection() } }
    /// UI intent only: changing this inside List's binding must not publish model state.
    private struct SidebarSelection {
        var destination: Selection?
        let token: UUID
        let actor: String
        let observation: UUID
        let read: UUID
        let view: UUID
        let currentOwner: @MainActor () -> Bool
    }
    private var pendingSidebarSelection: SidebarSelection?
    private var sidebarSelectionTask: Task<Void, Never>?
    private var rejectedRoomMark: String?
    private var roomMessageRevision = UUID()
    var roomMembersPending: Bool { !rosterKnown && memberObservationError == nil }
    /// The first message that was unread when the room came on screen, and how many were: where
    /// the timeline draws its unread line. It stays while the room is on screen; what arrives
    /// meanwhile is read as it is shown.
    @Published private(set) var unreadFrom: String?
    @Published private(set) var unreadCount = 0
    @Published private(set) var messages: [RoomMessage] = [] {
        didSet {
            roomMessageRevision = UUID()
            byID = Dictionary(messages.map { ($0.id, $0) }) { $1 }
            if let root = openThread, let visible = byID[root] { threadRootMessage = visible }

            retireFileFactsOutsideWindows()
            scheduleThreadRefresh()
        }
    }
    /// Thread data is an authoritative retained/readable snapshot, separate from General pages.
    @Published private(set) var threadSummaries: [String: ThreadSummary] = [:]
    @Published private(set) var threadSummaryErrors: [String: String] = [:]
    @Published private(set) var openThread: String?
    @Published private(set) var threadRootMessage: RoomMessage? {
        didSet { retireFileFactsOutsideWindows() }
    }
    @Published private(set) var threadReplies: [RoomMessage] = [] {
        didSet { retireFileFactsOutsideWindows() }
    }
    @Published private(set) var threadLoading = false
    @Published private(set) var threadHasMore = false
    @Published private(set) var threadHasEarlier = false
    private var threadInstance: Data?
    private var threadBefore: String?
    private var threadAfter: String?
    @Published private(set) var threadError: String?
    private var threadGeneration = UUID()
    private var threadRefreshID = UUID()
    private var threadSummaryVersions: [String: UUID] = [:]
    private var threadAuthorRequests: [String: UUID] = [:]
    private var threadPageDirty = false
    private var threadRefreshDirty = false
    private var threadDisplayRevision: String?
    /// Outstanding first-author-window reads, including every root owed a newer display revision.
    /// A replan consumes one root, never the rest of a captured page's obligations.
    private var threadForcedSummaries: Set<String> = []
    /// Priority only, bounded by the retained root window; this is not read eligibility.
    private var threadVisibleRoots: Set<String> = []
    @Published private(set) var threadAuthorsPaged: Set<String> = []
    private var threadRefreshTask: Task<Void, Never>?
    private var threadPageTask: Task<Void, Never>?

    @Published private(set) var roomHistoryStatus: FfiHistoryDemandStatus?
    @Published private(set) var roomHistoryError: String?
    @Published private(set) var roomHistorySending = false
    private var roomHistoryPoll: Task<Void, Never>?
    private var roomHistoryRequest = UUID()
    private var roomHistoryBefore: String?
    var roomHistoryBusy: Bool {
        roomHistorySending || ["preparing", "pending"].contains(roomHistoryStatus?.phase ?? "")
    }
    var roomHistoryCanResume: Bool {
        roomHistoryStatus?.request != nil
            && ["more", "paused", "unavailable"].contains(roomHistoryStatus?.phase ?? "")
    }
    var roomHistoryCanCancel: Bool {
        roomHistoryStatus?.request != nil
            && !["complete", "cancelled", "cached", "idle"].contains(roomHistoryStatus?.phase ?? "")
    }

    @Published private(set) var roomOlder: UInt64 = 0
    /// The room's governance fold was behind what the node has received when the shown page was
    /// read (ADR-037 R3): the page is provisional, and the timeline says so.
    @Published private(set) var roomProvisional = false
    private var roomBefore: String?
    private var roomInstance: Data? {
        didSet {
            if oldValue != roomInstance {
                if let owner = rosterOwner, owner.instance != roomInstance {
                    invalidateRosterObservation()
                }
                invalidateMemberRoles()
                roomHistoryPoll?.cancel()
                roomHistoryPoll = nil
                roomHistoryRequest = UUID()
                roomHistoryStatus = nil
                roomHistoryError = nil
                roomHistorySending = false
                roomHistoryBefore = nil
            }
        }
    }
    @Published private var roomHasNewer = false
    @Published private(set) var roomReloadNeeded = false
    /// Why the room on screen is not open yet, in the node's words, while its first open is
    /// retried: a room created or joined a moment ago answers "room governance is refreshing"
    /// for the next second or two, and a first open that lands in that window must not leave
    /// the room on "members loading" until it is selected again.
    @Published private(set) var roomOpenRetry: String?
    private var roomOpenRetryTask: Task<Void, Never>?
    private var roomOpenRetryDelay: Double = 1
    /// The selected room's page and inspector have been published together since it was
    /// selected or its observation restarted. Until then a watcher page re-runs the whole open.
    private var roomOpened = false
    private var roomShowsInFlight = 0
    private static let roomWindowLimit = 128
    /// An older window's last selection (room, view and saved room), in order, and which of it
    /// came back unanswered: those are asked for again in their place (`readNewOnScreen`).
    private var roomWindowSelection: (window: String, ids: [String], unanswered: Set<String>) = ("", [], [])
    @Published private var roomReadingOlder = false
    private var roomOlderRead = UUID()

    /// The room on screen's messages by id, for what is in view.
    private(set) var byID: [String: RoomMessage] = [:]
    /// The platform each member's node says it runs on, from its latest `hello` that says so in
    /// the room on screen (ADR-020 §4.9b), by fingerprint: its claim, never checked.
    @Published private(set) var platforms: [String: NodePlatform] = [:]
    @Published private(set) var platformsPending = false
    @Published private(set) var platformsError: String?
    private var platformSources: [String: String] = [:]
    private var platformContext: MemberPlatformContext?
    private var platformRead = UUID()
    private var platformRequest: MemberPlatformRead?
    private var platformTask: Task<Void, Never>?

    private func invalidateMemberPlatforms() {
        platformRead = UUID()
        platformRequest?.cancel()
        platformTask?.cancel()
        platformRequest = nil
        platformTask = nil
        platformContext = nil
        platforms = [:]
        platformSources = [:]
        platformsPending = false
        platformsError = nil
    }

    /// One bounded local metadata page per existing refresh turn, separately owned so a slow
    /// daemon cannot suspend the message watcher. No transcript page or new timer is involved.
    private func scheduleMemberPlatformRead(_ room: String) {
        guard platformTask == nil, roomOnScreen == room, ended == nil else { return }
        let token = UUID(), generation = roomReadGeneration, epoch = nodeObservationEpoch
        let targets = Set(members.map(\.id)), actor = me, reader = client
        let context = platformContext, request = MemberPlatformRead()
        platformRead = token
        platformRequest = request
        platformsPending = context == nil || context?.before != nil
        platformTask = Task { [weak self] in
            defer {
                if let self, self.platformRead == token {
                    self.platformTask = nil
                    self.platformRequest = nil
                }
            }
            do {
                let page = try await reader.memberPlatforms(room: room, actor: actor,
                    context: context, read: request)
                guard !Task.isCancelled, let self, self.platformRead == token,
                      self.me == actor, self.roomReadGeneration == generation,
                      self.nodeObservationEpoch == epoch, self.roomOnScreen == room,
                      self.ended == nil, targets == Set(self.members.map(\.id)) else { return }
                var claims = self.platforms, sources = self.platformSources
                if page.context.revision != self.platformContext?.revision
                    || page.context.instance != self.platformContext?.instance {
                    claims = [:]
                    sources = [:]
                }
                // The first valid claim in a reverse canonical scan is the newest. A later
                // page must never replace it with an older HELLO for the same member.
                for row in page.rows where targets.contains(row.member) && claims[row.member] == nil {
                    claims[row.member] = row.platform
                    sources[row.member] = row.source
                }
                if claims != self.platforms { self.platforms = claims }
                self.platformSources = sources
                var next = page.context
                if targets.isSubset(of: Set(claims.keys)) { next.before = nil }
                self.platformContext = next
                self.platformsPending = next.before != nil
                self.platformsError = nil
            } catch {
                guard !Task.isCancelled, let self, self.platformRead == token,
                      self.me == actor, self.roomReadGeneration == generation,
                      self.nodeObservationEpoch == epoch, self.roomOnScreen == room,
                      self.ended == nil else { return }
                // Failed authority/expiry/readiness is unknown, never a stale current claim.
                self.platforms = [:]
                self.platformSources = [:]
                self.platformContext = nil
                self.platformsPending = false
                self.platformsError = "Platform information unavailable: " + sentence(error)
            }
        }
    }
    /// Who has read each of this node's own messages in the room on screen, by message id (R-6).
    @Published private(set) var readBy: [String: [String]] = [:]
    @Published private(set) var messageFooters: [String: MessageFooter] = [:]
    @Published private(set) var messageFooterErrors: [String: String] = [:]
    @Published private(set) var messageFootersLoading = false
    private struct FooterCursor: Equatable {
        var read: String?
        var pulled: UInt64?
    }
    private var footerCursors: [String: FooterCursor] = [:]
    private var footerRead = UUID()

    /// Where each of this node's own messages is, while no member is known to have read it
    /// (ADR-028 R-6, D9): "only on this machine", "on N of M members' nodes".
    @Published private(set) var whereabouts: [String: String] = [:]
    /// Who joined the room on screen while it was on screen, and when (ADR-028 K-7, D10): said
    /// in its timeline with which of the keyring's nodes trust the newcomer, said again as that
    /// grows.
    @Published private(set) var joins: [JoinLine] = []
    /// Who has pulled each of this node's own shares in the room on screen, verified, by the
    /// share's message id (ADR-028 F-6, #498).
    @Published private(set) var pulledBy: [String: [String]] = [:]
    /// The room on screen's retention, as a person reads it (ADR-028 R-7).
    @Published private(set) var retention = ""
    /// The room on screen's retention in seconds, 0 for forever; `nil` until read. What the
    /// Retention sheet opens at (D14).
    @Published private(set) var retentionSecs: UInt64?
    @Published private(set) var stepRetention: FfiStepRetention?
    @Published private(set) var stepRetentionAdmin = false
    @Published private(set) var stepRetentionLoading = false
    @Published private(set) var stepRetentionError: String?
    private var stepRetentionRead = UUID()
    /// What the room on screen's timeline shows (ADR-029 CL-2): General each time a room opens.
    @Published var showing: Showing = .general {
        didSet {
            guard showing != oldValue else { return }
            invalidateSessionPause()
            invalidateSessionAttention()
            roomViewGeneration = UUID()
            messages = []
            roomBefore = nil
            roomOlder = 0
            roomProvisional = false
            roomHasNewer = false
            roomReloadNeeded = false
            roomReadingOlder = false
            roomOlderRead = UUID()
            messageFooters = [:]
            messageFooterErrors = [:]
            footerCursors = [:]
            footerRead = UUID()
            messageFootersLoading = false
            if showing != .general { closeThread() }
            // Another Session's entries are never drawn, nor acted on, under this one's header
            // while it loads (D3): cleared, and said to be loading.
            sessionPages.clear()
            sessionWindowRevision = UUID()
            timelineFollowingNewest = true
            selectedEarlierRequest = nil
            sessionNote = nil
            sessionReloadNeeded = false
            sessionLoading = showingSession
            // What was selected was in the other view's rows: Focus Timeline and ↑/↓ start
            // afresh in this one (P14), as on opening another room.
            selectedMessage = nil
            selectedMessages = []
            // A request chosen in another view is not in this one's rows: kept, the timeline
            // would centre it, not follow its newest line. openRequest chooses it after this.
            selectedRequest = nil
            selectionAnchor = nil
            selectedSessionMetadata = nil
            selectedSessionMetadataKnown = false
            Task {
                await readSelectedSessionMetadata()
                await readSession()
                if !showingSession { await readNewOnScreen() }
            }
        }
    }
    /// The Session on screen is being read: its timeline says "Loading…" (D3).
    @Published private(set) var sessionLoading = false

    /// What is typed, kept per destination while the app runs, in memory only: nothing goes on
    /// disk or the wire (D12). A room's draft, To:, Urgent and reply, by room id.
    var roomDrafts: [String: RoomDraft] = [:]
    /// A Session's draft, by its destination (`room/node/session`).
    var sessionDrafts: [String: String] = [:]

    /// A notification may locate a reference; only a displayed occurrence may be decided.
    struct SelectedRequest: Equatable {
        let reference: String
        let occurrence: String?
    }
    /// The exact request selected in the Session on screen (P1, FP-8).
    @Published var selectedRequest: SelectedRequest?
    /// The requests waiting on this node already known, by `room/node/session/reference`: one
    /// that is new notifies, once per Session (P1). Taken in silence the first time, so opening
    /// Vox notifies nothing.
    private var waitingLedger: PendingNotificationLedger?
    private var waitingScanRunning = false
    private var waitingScanDirty = false
    /// The room on screen's Sessions, open and ended (ADR-029 CL-2).
    @Published private(set) var sessions: [FfiSession] = []
    @Published private(set) var sessionsOpenNext: String?
    @Published private(set) var sessionsHistoryNext: String?
    @Published private(set) var sessionsMetadataLoading = false
    @Published private var sessionsOpenAfter: String?
    var sessionsOpenPaged: Bool { sessionsOpenAfter != nil }
    @Published private var sessionsHistoryAfter: String?
    var sessionsHistoryPaged: Bool { sessionsHistoryAfter != nil }
    private var sessionsMetadataRead = UUID()
    @Published private(set) var selectedSessionMetadata: FfiSession?
    @Published private(set) var selectedSessionMetadataKnown = false
    /// Only the selected Session's current owner is observed; no historical/per-peer cache.
    @Published private(set) var sessionPause: RoomPauseState?
    @Published private(set) var sessionPauseError: String?
    private var sessionPauseTask: Task<Void, Never>?
    private var sessionPauseRequest: SessionPauseRead?
    private var sessionPauseRead = UUID()
    private struct SessionPauseContext: Equatable {
        let room: String
        let owner: String
        let session: String
        let epoch: UUID
        let generation: UUID
    }
    private var sessionPauseContext: SessionPauseContext? {
        guard ended == nil, daemonReachable, let room = roomOnScreen,
              let session = shownSession, session.canDrive else { return nil }
        // Live pause authority is read by the FFI independently of transcript availability.
        return .init(room: room, owner: session.nodeFingerprint, session: session.sessionId,
                     epoch: nodeObservationEpoch, generation: roomReadGeneration)
    }
    private var observedSessionPause: SessionPauseContext?
    var sessionPauseIsCurrent: Bool {
        sessionPauseContext != nil && sessionPauseContext == observedSessionPause
    }

    private func invalidateSessionPause() {
        sessionPauseRequest?.cancel()
        sessionPauseRequest = nil
        sessionPauseTask?.cancel()
        sessionPauseTask = nil
        sessionPauseRead = UUID()
        observedSessionPause = nil
        sessionPause = nil
        sessionPauseError = nil
    }

    /// Reuse existing room/Session refresh triggers. A remote wait never suspends watchReads
    /// or the listener; one owned task is cancelled on selection, revocation or reconnect.
    private func scheduleSessionPauseRead() {
        guard let context = sessionPauseContext else { invalidateSessionPause(); return }
        if observedSessionPause != context { invalidateSessionPause() }
        guard sessionPauseTask == nil else { return }
        observedSessionPause = context
        let token = UUID(), client = client, actor = me
        sessionPauseRead = token
        let request = SessionPauseRead()
        sessionPauseRequest = request
        sessionPauseTask = Task { [weak self] in
            guard !Task.isCancelled else { request.cancel(); return }
            let result: Result<RoomPauseState, Error>
            do {
                result = .success(try await client.sessionPauseStatus(room: context.room,
                    actor: actor, node: context.owner, sessionId: context.session, read: request))
            } catch { result = .failure(error) }
            guard !Task.isCancelled, let self, self.sessionPauseRead == token,
                  self.sessionPauseContext == context else { return }
            self.sessionPauseTask = nil
            self.sessionPauseRequest = nil
            switch result {
            case let .success(state):
                self.sessionPause = state
                self.sessionPauseError = nil
            case let .failure(error):
                self.sessionPause = nil
                self.sessionPauseError = sentence(error)
            }
        }
    }

    /// One private page for the selected Session; no General roster/count or per-session cache.
    @Published private(set) var sessionAttention: SessionAttentionPage?
    @Published private(set) var sessionAttentionError: String?
    @Published private(set) var sessionAttentionLoading = false
    @Published private(set) var sessionAttentionPaged = false
    private var sessionAttentionTask: Task<Void, Never>?
    private var sessionAttentionRequest: SessionPauseRead?
    private var sessionAttentionRead = UUID()
    private var sessionAttentionAfter: SessionAttentionCursor?
    private struct SessionAttentionContext: Equatable {
        let selected: SessionPauseContext
        let opening: String
        let instance: Data
    }
    private var sessionAttentionContext: SessionAttentionContext? {
        guard let selected = sessionPauseContext, let session = shownSession,
              !session.opening.isEmpty, let instance = sessionPages.instance else { return nil }
        return .init(selected: selected, opening: session.opening, instance: instance)
    }
    private var observedSessionAttention: SessionAttentionContext?
    var sessionAttentionIsCurrent: Bool {
        sessionAttentionContext != nil && sessionAttentionContext == observedSessionAttention
    }

    private func invalidateSessionAttention() {
        sessionAttentionRequest?.cancel()
        sessionAttentionRequest = nil
        sessionAttentionTask?.cancel()
        sessionAttentionTask = nil
        sessionAttentionRead = UUID()
        observedSessionAttention = nil
        sessionAttention = nil
        sessionAttentionError = nil
        sessionAttentionLoading = false
        sessionAttentionAfter = nil
        sessionAttentionPaged = false
    }

    /// The same bounded refresh events as pause status, on its own cancellable connection.
    /// A stale continuation is visible and requires Refresh; it never silently starts over.
    private func scheduleSessionAttentionRead() {
        guard let context = sessionAttentionContext else { invalidateSessionAttention(); return }
        if observedSessionAttention != context { invalidateSessionAttention() }
        guard sessionAttentionTask == nil else { return }
        observedSessionAttention = context
        let token = UUID(), client = client, actor = me, after = sessionAttentionAfter
        let selected = context.selected
        sessionAttentionRead = token
        sessionAttentionLoading = true
        let request = SessionPauseRead()
        sessionAttentionRequest = request
        sessionAttentionTask = Task { [weak self] in
            guard !Task.isCancelled else { request.cancel(); return }
            let result: Result<SessionAttentionPage, Error>
            do {
                result = .success(try await client.sessionAttentionPage(room: selected.room,
                    actor: actor, node: selected.owner, sessionId: selected.session,
                    opening: context.opening, instance: context.instance, after: after, read: request))
            } catch { result = .failure(error) }
            guard !Task.isCancelled, let self, self.sessionAttentionRead == token,
                  self.sessionAttentionContext == context else { return }
            self.sessionAttentionTask = nil
            self.sessionAttentionRequest = nil
            self.sessionAttentionLoading = false
            switch result {
            case let .success(page):
                guard page.instance == context.instance, page.opening == context.opening else {
                    self.sessionAttention = nil
                    self.sessionAttentionError = "The selected Session changed. Refresh attention."
                    return
                }
                self.sessionAttention = page
                self.sessionAttentionError = nil
            case let .failure(error):
                self.sessionAttention = nil
                self.sessionAttentionError = sentence(error)
            }
        }
    }

    func refreshSessionAttention() {
        invalidateSessionAttention()
        scheduleSessionAttentionRead()
    }

    func nextSessionAttention() {
        guard sessionAttentionIsCurrent, !sessionAttentionLoading,
              let next = sessionAttention?.next else { return }
        sessionAttentionAfter = next
        sessionAttentionPaged = true
        sessionAttention = nil
        sessionAttentionError = nil
        scheduleSessionAttentionRead()
    }

    /// The Session on screen's entries, oldest first, to a member with drive (SC-1): its newest
    /// page, and the older pages the person scrolled up to (ADR-034 FR-4); never its whole
    /// history.
    /// Scroll position, independent of whether the app's window is foreground.
    @Published var timelineFollowingNewest = true
    private var sessionWindowRevision = UUID()
    var hasNewerTimeline: Bool { showingSession ? sessionPages.hasNewer : roomHasNewer }
    @Published private var sessionPages = SessionPages()
    var sessionEntries: [FfiSessionEntry] { sessionPages.entries }
    @Published private var sessionMediaRevision = UUID()
    @Published private(set) var sessionMediaChecking = false
    private var sessionMediaCheck = UUID()
    private var sessionMediaRead = UUID()
    /// Images belong to the selected room view, its authority and the saved room instance.
    var sessionMediaScope: String {
        "\(me)/\(roomOnScreen ?? "")/\(roomReadGeneration)/\(nodeObservationEpoch)/\(roomViewGeneration)/\(shownSession?.nodeFingerprint ?? "")/\(shownSession?.sessionId ?? "")/\(shownSession?.opening ?? "")/\(shownSession?.canDrive == true)/\(shownSession?.open == true)/\(sessionMediaRevision)/\(sessionPages.instance?.base64EncodedString() ?? "")"
    }

    func sessionMedia(room: String, session: FfiSession, entry: String) async throws -> Data {
        let scope = sessionMediaScope
        guard roomOnScreen == room, let shown = shownSession, shown.canDrive, shown.open,
              shown.nodeFingerprint == session.nodeFingerprint, shown.sessionId == session.sessionId,
              shown.opening == session.opening, let instance = sessionPages.instance,
              sessionEntries.contains(where: { $0.id == entry && $0.media?.available == true }) else {
            throw VoxError.Failed(reason: "The Session image is no longer available.")
        }
        let bytes = try await client.sessionMedia(room: room, node: session.nodeFingerprint,
            sessionId: session.sessionId, opening: session.opening, entry: entry, instance: instance)
        guard sessionMediaScope == scope, roomOnScreen == room, shownSession?.canDrive == true,
              shownSession?.opening == session.opening,
              sessionEntries.contains(where: { $0.id == entry && $0.media?.available == true }),
              !Task.isCancelled else {
            throw VoxError.Failed(reason: "The Session or image changed while loading.")
        }
        return bytes
    }
    /// A notification may point to a request before the newest page. It is shown separately,
    /// without reading every transcript entry between it and the newest page.
    @Published private(set) var selectedEarlierRequest: FfiSessionEntry?
    var sessionOlder: UInt64 { sessionPages.older }
    private var sessionBefore: String? { sessionPages.before }
    /// An older page is being read: one at a time.
    @Published private var sessionReadingOlder = false
    var readingOlderTimeline: Bool { showingSession ? sessionReadingOlder : roomReadingOlder }
    /// What the node says of the Session on screen besides its entries: "opening not received yet".
    @Published private(set) var sessionNote: String?
    var sessionGapStatus: FfiSessionGapStatus { sessionPages.gapStatus }
    var sessionGapRevision: UInt64 { sessionPages.gapRevision }
    @Published private(set) var sessionGapWorking = false
    @Published private(set) var sessionHistoryWorking = false
    /// Serialize control requests, not their subsequent status observation.
    @Published private(set) var sessionHistoryControlSending = false
    private var sessionHistoryObservation = UUID()
    @Published private var sessionHistoryResult: (binding: String, status: FfiHistoryDemandStatus)?

    private var sessionHistoryBinding: String? {
        guard let room = roomOnScreen, let s = shownSession,
              let instance = sessionPages.instance else { return nil }
        return "\(me)/\(room)/\(roomReadGeneration)/\(nodeObservationEpoch)/\(s.nodeFingerprint)/\(s.sessionId)/\(s.opening)/\(instance.base64EncodedString())"
    }

    var sessionHistoryStatus: FfiHistoryDemandStatus? {
        guard sessionHistoryResult?.binding == sessionHistoryBinding else { return nil }
        return sessionHistoryResult?.status
    }

    var sessionHistoryRecoveryAvailable: Bool {
        shownSession?.canDrive == true && shownSession?.nodeFingerprint != me
            && !sessionReloadNeeded && sessionPages.instance != nil && sessionPages.recoveryBefore != nil
    }

    /// The author is the conservative donor. No read, render or scroll starts this operation.
    func requestOlderSessionHistory(action: String = "private-recover") async {
        guard !sessionHistoryControlSending, action == "cancel" || !sessionHistoryWorking,
              !sessionGapWorking, !sessionReloadNeeded,
              let room = roomOnScreen, let s = shownSession, s.canDrive,
              let instance = sessionPages.instance, let binding = sessionHistoryBinding else { return }
        guard action != "private-recover" || s.nodeFingerprint != me else { return }
        let before = sessionEntries.first?.id
        let request = action == "private-recover" ? nil : sessionHistoryStatus?.request
        guard action == "private-recover" ? before != nil : request != nil else { return }
        let actor = me
        let attempt = begin(action)
        // A cancel takes over observation immediately; the old poll cannot publish over its result.
        let observation = UUID()
        sessionHistoryObservation = observation
        sessionHistoryWorking = true
        sessionHistoryControlSending = true
        timelineFollowingNewest = false
        func current() -> Bool {
            sessionHistoryObservation == observation && sessionHistoryBinding == binding
                && shownSession?.canDrive == true && ended == nil && !Task.isCancelled
        }
        defer {
            if sessionHistoryObservation == observation {
                sessionHistoryControlSending = false
                sessionHistoryWorking = false
            }
            end(attempt)
        }
        do {
            var status = try await client.roomHistoryDemand(room: room, node: actor,
                instance: instance, action: action,
                before: action == "private-recover" ? before : nil,
                peer: action == "private-recover" ? s.nodeFingerprint : nil,
                author: action == "private-recover" ? s.nodeFingerprint : nil, request: request)
            guard current() else { return }
            sessionHistoryControlSending = false
            if action != "cancel", let request, status.request != request {
                throw VoxError.Failed(reason: "The history request changed. Check the saved request before resuming.")
            }
            var savedRequest = status.request
            sessionHistoryResult = (binding, status)
            guard status.phase != "busy" else { return }
            while ["preparing", "pending"].contains(status.phase) {
                try await Task.sleep(nanoseconds: 1_000_000_000)
                guard current() else { return }
                status = try await client.roomHistoryDemand(room: room, node: actor,
                    instance: instance, action: "status", before: nil, peer: nil, author: nil,
                    request: nil)
                guard current() else { return }
                if let savedRequest, status.request != savedRequest {
                    throw VoxError.Failed(reason: "The history request changed. Check the saved request before resuming.")
                }
                savedRequest = status.request
                sessionHistoryResult = (binding, status)
            }
            guard action != "cancel", let before, current(),
                  sessionEntries.first?.id == before else { return }
            let page = try await client.sessionReadOlder(room: room, node: s.nodeFingerprint,
                sessionId: s.sessionId, before: before)
            guard current(), sessionPages.older(page, asked: before) else { return }
            sessionWindowRevision = UUID()
            await readSession()
        } catch {
            guard current() else { return }
            report(error, operation: action)
        }
    }

    var sessionGapActionTitle: String? {
        guard shownSession != nil, sessionPages.instance != nil else { return nil }
        return sessionGapStatus.recoveryActionTitle
    }

    var sessionGapAcknowledgementAvailable: Bool {
        shownSession != nil && sessionPages.instance != nil
            && sessionGapStatus.actionSelector(acknowledge: true) != nil
    }

    /// Acknowledgement is a separate explicit choice, never inferred from unresolved coverage.
    func actOnSessionGap(acknowledge: Bool) async {
        guard !sessionGapWorking, !sessionHistoryWorking,
              let room = roomOnScreen, let session = shownSession,
              let instance = sessionPages.instance,
              let selector = sessionGapStatus.actionSelector(acknowledge: acknowledge) else { return }
        let actor = me, epoch = nodeObservationEpoch, generation = roomReadGeneration
        let operation = acknowledge ? "acknowledge-session-gap" : "recover-session-gap"
        let attempt = begin(operation)
        sessionGapWorking = true
        defer { sessionGapWorking = false; end(attempt) }
        do {
            let status: FfiHistoryDemandStatus
            if acknowledge {
                status = try await client.acknowledgeSessionGap(room: room, node: actor,
                    instance: instance, selector: selector)
            } else {
                status = try await client.recoverSessionGap(room: room, node: actor,
                    instance: instance, selector: selector)
            }
            guard me == actor, epoch == nodeObservationEpoch, generation == roomReadGeneration,
                  roomOnScreen == room, shownSession?.sessionId == session.sessionId,
                  shownSession?.nodeFingerprint == session.nodeFingerprint else { return }
            report(operation: operation, done: asSentence(status.detail))
            await readSession()
        } catch {
            guard me == actor, epoch == nodeObservationEpoch, generation == roomReadGeneration,
                  roomOnScreen == room else { return }
            report(error, operation: operation)
            await readSession()
        }
    }
    @Published private(set) var sessionReloadNeeded = false
    /// What was done to the room on screen (its retention set, its name changed), oldest first.
    @Published private(set) var notices: [RoomNoticeRow] = []
    @Published private(set) var noticesBefore: NoticeCursor?
    @Published private(set) var governancePageError: String?
    private var noticesCursor: NoticeCursor?
    private var noticesRevision: UInt64?
    private var governanceRead = UUID()
    /// Where this node's verified copy of each share it pulled in the room on screen is, by the
    /// share's message id (ADR-028 F-3, F-4): what its card opens with Quick Look.
    @Published private(set) var pulled: [String: String] = [:]
    /// Where each pull of the room on screen's file offers stands that is not done, by the
    /// share's message id (F-3, D5): being pulled, waiting for its sharer, or failed.
    @Published private(set) var pulling: [String: PullState] = [:]
    /// A file handed to Vox from elsewhere (the Finder Services item, M-24), waiting for the room
    /// on screen to take it: its To: and note are asked there.
    @Published var incoming: URL?
    // ---- what the menus, keys and palette ask for (M-19–M-21) ---------------------------------

    /// The sheet a menu, key or palette action opened.
    @Published private(set) var roomAnchorAuthority: RoomAnchorAuthority?
    @Published private(set) var roomAnchorEntries: [RoomAnchorEndpoint] = []
    private var roomAnchorSnapshotRoom: String?
    private var roomAnchorSnapshotNode: String?
    private var roomAnchorSnapshotEpoch: UUID?
    private var roomAnchorSnapshotGeneration: UUID?
    var roomAnchorSnapshotKnown: Bool {
        roomAnchorSnapshotRoom == roomOnScreen && roomAnchorSnapshotRoom != nil
            && roomAnchorSnapshotNode == me
    }
    var roomAnchorSnapshotCurrent: Bool {
        roomAnchorSnapshotKnown && daemonReachable && ended == nil && roomAnchorError == nil
            && roomAnchorSnapshotEpoch == nodeObservationEpoch
            && roomAnchorSnapshotGeneration == roomReadGeneration
    }
    @Published private(set) var roomAnchorReach: [String: String] = [:]
    @Published private(set) var roomAnchorReachError: String?
    @Published private(set) var roomAnchorError: String?
    @Published private(set) var roomAnchorLoading = false
    @Published private(set) var roomAnchorChanging = false
    private var roomAnchorRead = UUID()
    private var roomAnchorAction = UUID()
    private var roomAnchorAuthorityEpoch: UUID?
    private var roomAnchorAuthorityGeneration: UUID?
    var canManageRoomAnchors: Bool {
        guard let room = roomOnScreen, ended == nil, daemonReachable,
              let authority = roomAnchorAuthority else { return false }
        return authority.room == room && authority.node == me && authority.canManage
            && roomAnchorAuthorityEpoch == nodeObservationEpoch
            && roomAnchorAuthorityGeneration == roomReadGeneration
    }

    /// A pause sheet owns one room/attachment/observation selection. A reconnect only invalidates
    /// the action; it never replays Pause or Resume into a replacement room.
    var roomPauseContext: String {
        "\(me)/\(roomOnScreen ?? "")/\(nodeObservationEpoch)/\(roomReadGeneration)/\(sheetInstance)/\(sheet?.rawValue ?? "")/\(ended ?? "")/\(daemonReachable)"
    }

    func changeRoomMembership(room: String, member: String, readmit: Bool, context: String) async throws {
        guard roomPauseContext == context, roomOnScreen == room, sheet == .membership,
              ended == nil, daemonReachable, !Task.isCancelled else {
            throw VoxError.Failed(reason: "The room or acting node changed before the action.")
        }
        if readmit {
            try await client.readmitRoomMember(room: room, member: member, actor: me)
        } else {
            try await client.removeRoomMember(room: room, member: member, actor: me)
        }
    }

    func roomPauseName(_ fingerprint: String) -> String {
        if fingerprint == me { return "\(node) (you)" }
        return members.first { $0.id == fingerprint }?.name ?? fingerprint
    }

    func captureRoomPause(context: String) async throws -> RoomPauseSelection {
        guard context == roomPauseContext, let room = roomOnScreen, ended == nil,
              daemonReachable, sheet == .pause || sheet == .resume else { throw CancellationError() }
        let capture = try await client.roomPauseCapture(room: room, node: me)
        guard context == roomPauseContext, !Task.isCancelled else { throw CancellationError() }
        return capture
    }

    func readRoomPause(_ capture: RoomPauseSelection, member: String, context: String) async throws -> RoomPauseState {
        guard context == roomPauseContext, !Task.isCancelled else { throw CancellationError() }
        let state = try await client.roomPauseStatus(capture: capture, member: member)
        guard context == roomPauseContext, !Task.isCancelled else { throw CancellationError() }
        return state
    }

    func changeRoomPause(_ capture: RoomPauseSelection, member: String, paused: Bool,
                         next: RoomPauseContinuation?, context: String) async throws -> RoomPausePage {
        guard context == roomPauseContext, !Task.isCancelled else { throw CancellationError() }
        let page = try await client.roomPauseChange(capture: capture, member: member, paused: paused, next: next)
        guard context == roomPauseContext, !Task.isCancelled else { throw CancellationError() }
        if shownSession?.nodeFingerprint == member {
            invalidateSessionPause()
            invalidateSessionAttention()
            scheduleSessionPauseRead()
            scheduleSessionAttentionRead()
        }
        return page
    }

    /// An inspector action selects an exact identity, never a displayed alias.
    var roomMemberToRemove: String?
    private var sheetInstance = UUID()
    @Published var sheet: NodeSheet? {
        didSet { if oldValue != sheet { sheetInstance = UUID() } }
    }
    /// Whether the room's inspector shows (View > Hide Inspector, ⌥⌘I), kept across launches.
    @Published var inspectorShown = Columns.inspectorShown {
        didSet { UserDefaults.standard.set(inspectorShown, forKey: Columns.inspectorShownKey) }
    }
    /// Asks the room on screen to choose a file to attach (⌘O); each ask counts one up.
    @Published var attachAsked = 0
    /// ⌘O while a Session is shown, to a member with drive: a file sent to that Session (D2).
    @Published var sessionAttachAsked = 0
    /// Asks the room on screen to send its draft urgent (⌘↩).
    @Published var urgentAsked = 0
    /// The row the timeline keyboard is on; a request is armed only from this exact row.
    @Published var selectedMessage: String? {
        didSet { syncSelectedRequest() }
    }
    /// Every message selected in the timeline, for ⌘C (v0.4.1): the one above, and those ⌘-click,
    /// ⇧-click, ⇧↑/⇧↓ or a drag across rows added.
    @Published var selectedMessages: Set<String> = [] {
        didSet { syncSelectedRequest() }
    }
    /// Where a ⇧-click or ⇧↑/⇧↓ range starts.
    var selectionAnchor: String?
    @Published var replyTo: RoomMessage?
    /// A message a quote was clicked to reach (ADR-028 R-9): the room's timeline scrolls to it and
    /// selects it, then sets this back to nil.
    @Published var jumpTo: String?
    /// The service card selected above the timeline, whose command ⌘⇧C copies.
    @Published var selectedService: SharedService?
    /// What the last operation came to (P6): done, refused, or not known whether it was done,
    /// with the operation that made it. A sheet shows only its own; a new operation clears it.
    @Published private(set) var outcome: Outcome?
    @Published private var outcomes: [String: Outcome] = [:]
    /// The operation under way, which an outcome is filed under.
    @Published private(set) var activeOperations: [UUID: String] = [:]
    @Published private(set) var keyringWorking: String?

    func progress(of operation: String) -> String? {
        activeOperations.values.contains(operation) ? Self.progressWords(operation) : nil
    }

    var progressWords: String? {
        let words = Set(activeOperations.values).sorted().map(Self.progressWords)
        return words.isEmpty ? keyringWorking : words.joined(separator: " ")
    }

    private static func progressWords(_ operation: String) -> String {
        let words = ["bind-room": "Binding the room…", "decline-room": "Declining the room…",
                     "dismiss-offer": "Dismissing the offer…", "lan-helper": "Updating the LAN helper…",
                     "family-lan": "Updating the family LAN…",
                     "create-room": "Creating the room…", "join-room": "Joining the room…",
                     "copy-link": "Reading the room link…", "leave": "Leaving the room…",
                     "mark-room-read": "Marking received room messages as read…",
                     "retention": "Setting retention…", "step-retention": "Setting Session step retention…",
                     "rename": "Renaming the room…",
                     "admins": "Updating room admins…", "copy": "Copying…",
                     "share": "Sharing the service…", "stop-share": "Stopping the share…",
                     "attach": "Attaching…", "post": "Sending the message…",
                     "approve-request": "Approving the request…", "reject-request": "Rejecting the request…"]
        return words[operation] ?? "Working…"
    }
    /// What the last operation did, said where the person is (E-5): `outcome`, when done.
    var did: String? { outcome.flatMap { $0.kind == .done ? $0.words : nil } }

    /// The services members share in the room on screen, as cards above its timeline.
    @Published private(set) var roomServices: [SharedService] = []
    /// What this node offers in the room on screen (`vox service list`'s tags), said by the
    /// Leave and End sheets as what goes with the room (E-5).
    @Published private(set) var roomOffered: [String] = []
    @Published private(set) var roomServicesNext: ServiceCursor?
    private var roomServicesCursor: ServiceCursor?
    private var roomServicesRevision: UInt64?
    /// What the last keyring change did, or why it failed, in the daemon's words (E-5, M-7).
    @Published private(set) var keyringDid: String?
    @Published private(set) var keyringFailed: String?
    /// The keyring change waiting for the identity passphrase (the keyring window has closed,
    /// ADR-026 N-2), bound to what it changes (D1): made only with it, cleared by Cancel and by
    /// any keyring change that succeeds, and replaced only when the person says so.
    @Published private(set) var keyringPending: KeyringPending?
    /// A second gated change while one waits: asked about first, never put in silently (D1).
    @Published private(set) var keyringReplacing: KeyringPending?

    /// Follows who has read what while a room is on screen.
    private var watching: Task<Void, Never>?
    /// Follows the node's facts (keyring, nodes, peers) while the model lives.
    private var following: Task<Void, Never>?
    @Published private(set) var members: [MemberRow] = [] {
        didSet {
            if Set(oldValue.map(\.id)) != Set(members.map(\.id)) {
                invalidateMemberRoles()
                invalidateMemberPlatforms()
            }
        }
    }
    /// A failed roster or consent projection leaves the last useful rows visible but stale.
    @Published private var rosterObservationError: String?
    @Published private(set) var keyringObservationError: String?
    @Published private var memberTrustRefreshPending = false
    var memberObservationError: String? {
        rosterObservationError ?? keyringObservationError
            ?? (memberTrustRefreshPending ? "Node trust changed; displayed room members are being refreshed." : nil)
    }
    private struct RosterOwner: Equatable {
        let room: String
        let instance: Data
        let generation: UUID
        let epoch: UUID
    }
    private var rosterOwner: RosterOwner?
    private var rosterRevision = UUID()
    private var rosterKnown = false
    #if VOX_PROOF_STUB_SERVICES && VOX_PROOF_MUTANT_FAILED_FIRST
    private var proofFailedFirstSeed = false
    #endif

    private func invalidateRosterObservation(clearError: Bool = false) {
        rosterOwner = nil
        rosterKnown = false
        rosterRevision = UUID()
        #if VOX_PROOF_STUB_SERVICES && VOX_PROOF_MUTANT_FAILED_FIRST
        proofFailedFirstSeed = false
        #endif
        if clearError {
            memberTrustRefreshPending = false
            rosterObservationError = nil
        } else if !members.isEmpty && rosterObservationError == nil {
            rosterObservationError = "Room membership observation unavailable; displayed information may be stale."
        }
        joinCaptionRead = UUID()
        joins = []
    }

    private func commitRoster(_ observation: (rows: [MemberRow], trustsMe: Set<String>, presented: [String: String], instance: Data, failure: String),
                              owner: RosterOwner, revision: UUID, allowRecovery: Bool = false, watcher: Bool = false) -> Bool {
        guard !Task.isCancelled, selection == .room(owner.room),
              roomReadGeneration == owner.generation, nodeObservationEpoch == owner.epoch,
              rosterRevision == revision, ended == nil || allowRecovery && observationNeedsRestart,
              roomInstance == nil || roomInstance == owner.instance else { return false }
        if !observation.failure.isEmpty {
            if rosterOwner != owner {
                rosterKnown = false
                joins = []
                joinCaptionRead = UUID()
                members = observation.rows
                trustsMe = observation.trustsMe
                for (fingerprint, name) in observation.presented { rememberPresentation(fingerprint, name) }
            }
            rosterOwner = owner
            rosterRevision = UUID()
            let retained = "Room membership projection is retained and may be stale: " + observation.failure
            if rosterObservationError != retained { rosterObservationError = retained }
            clearPrivateJoinCaptions()
            return true
        }
        if rosterOwner != owner {
            rosterKnown = false
            joins = []
            joinCaptionRead = UUID()
        }
        #if VOX_PROOF_STUB_SERVICES && VOX_PROOF_MUTANT_FAILED_FIRST
        if proofFailedFirstSeed { rosterKnown = true; proofFailedFirstSeed = false }
        #endif
        let before = Set(members.map(\.id))
        let current = Set(observation.rows.map(\.id))
        #if VOX_PROOF_STUB_SERVICES && VOX_PROOF_MUTANT_EMPTY
        let shouldDiff = rosterKnown && !before.isEmpty
        #elseif VOX_PROOF_STUB_SERVICES && VOX_PROOF_MUTANT_GHOST
        let shouldDiff = rosterKnown || watcher
        #else
        let shouldDiff = rosterKnown
        #endif
        if shouldDiff {
            joins.removeAll { !current.contains($0.fingerprint) }
            let at = UInt64(Date().timeIntervalSince1970 * 1000)
            for member in observation.rows where !before.contains(member.id)
                && !joins.contains(where: { $0.fingerprint == member.id }) {
                joins.append(JoinLine(fingerprint: member.id, at: at, said: ""))
            }
        }
        rosterOwner = owner
        rosterKnown = true
        rosterRevision = UUID()
        if observation.rows != members { members = observation.rows }
        if observation.trustsMe != trustsMe { trustsMe = observation.trustsMe }
        if rosterObservationError != nil { rosterObservationError = nil }
        if memberTrustRefreshPending { memberTrustRefreshPending = false }
        for (fingerprint, name) in observation.presented { rememberPresentation(fingerprint, name) }
        scheduleMemberPlatformRead(owner.room)
        return true
    }

    private func rosterFailure(_ error: Error, room: String, generation: UUID, epoch: UUID, revision: UUID) {
        guard !Task.isCancelled, selection == .room(room), roomReadGeneration == generation,
              nodeObservationEpoch == epoch, rosterRevision == revision else { return }
        #if VOX_PROOF_STUB_SERVICES && VOX_PROOF_MUTANT_FAILED_FIRST
        if !rosterKnown { proofFailedFirstSeed = true }
        #endif
        rosterObservationError = "Room membership and consent refresh incomplete; displayed information may be stale: " + sentence(error)
    }
    enum MemberRole: String {
        case creator = "Creator", admin = "Admin", member = "Member"
    }
    /// Only the displayed roster, including this node. Missing is unknown, never non-admin.
    @Published private(set) var memberRoles: [String: MemberRole] = [:]
    @Published private(set) var memberRolesError: String?
    @Published private(set) var memberRolesLoading = false
    private var memberRolesRead = UUID()
    @Published private(set) var memberWork: MemberWorkPage?
    @Published private(set) var memberWorkError: String?
    @Published private(set) var memberWorkLoading = false
    private var memberWorkRead = UUID()
    /// Computer pairing is account-wide, not evidence about any room member's management.
    enum ComputerPairingAttention: Equatable {
        case approveHere
        case approveThere
    }
    @Published private(set) var computerPairingAttention: ComputerPairingAttention?
    /// Nodes bound to computers with verified receipts for the current policy frontier.
    @Published private(set) var computerApplicationConfirmed: Set<String> = []
    private var computerPairingRead = UUID()
    private var computerPairingTask: Task<Void, Never>?

    /// Read-only snapshots stay with their explicit computer; no address-to-host inference.
    static func computerNodeStatusWords(_ observation: ComputerNodeStatus) -> String {
        switch observation.result {
        case let .observed(state, generation):
            let lifecycle: String
            switch state {
            case .detached: lifecycle = "not attached"
            case .attaching: lifecycle = "attaching"
            case .attached: lifecycle = "attached"
            case .detaching: lifecycle = "detaching"
            }
            return "Computer reachable; node \(lifecycle). Observed generation \(generation), not a Ready or unlocked assertion."
        case .unknownAtThisComputer:
            return "Computer reachable; this node was unknown at this computer at observation."
        case .unconfirmed:
            return "Node status unconfirmed. The computer may be unavailable, no longer paired, unsupported, or unable to verify its inventory."
        }
    }
    @Published private(set) var trusted: [TrustedNode] = []
    /// Trust offers waiting on this node: newcomers, and nodes that trust it (ADR-028 K-15, K-17).
    @Published private(set) var offers: [OfferInfo] = []
    /// Canonical repositories waiting for an answer (ADR-031 RM-1, RM-5).
    @Published private(set) var roomAsks: [RoomAskInfo] = []
    /// The one repository being answered. Other repositories wait for this dialog to finish.
    @Published private(set) var roomAskDialog: RoomAskInfo?
    /// What the last answer to an ask did, or why it was not done: for the ask's view.
    @Published private(set) var roomAskSaid: RoomAnswerInfo?
    /// Keep the ask visible while its explicit decision and result are being reviewed.
    var roomDecisionOpen = false
    /// The directories already notified, so each ask notifies once (M-23).
    private var roomAsksNotified: Set<String> = []
    /// The trusted nodes that trust this node back, as the rooms shared with them record it (L-4).
    @Published private(set) var trustsBack: Set<String> = []
    @Published private(set) var trustsBackError: String?
    private var trustsBackRead = UUID()
    /// The members of the room on screen whose trust in this node has reached it, in the keyring
    /// or not (ADR-028 R-5, D4).
    @Published private(set) var trustsMe: Set<String> = []
    /// The node whose card is open (D4): from a member row, a message's author or a decision row.
    struct IndividualTrustFact: Equatable {
        var allowed: Bool?
        var reason: String
    }
    @Published private(set) var individualTrustFacts: [String: IndividualTrustFact] = [:]
    private var individualTrustReads: [String: UUID] = [:]

    func canManageIndividualTrust(_ fingerprint: String) -> Bool {
        individualTrustFacts[fingerprint]?.allowed == true
    }

    func individualTrustReason(_ fingerprint: String) -> String {
        individualTrustFacts[fingerprint]?.reason ?? "Checking whether individual trust can be changed…"
    }

    func memberOffer(_ fingerprint: String, in room: String) -> OfferInfo? {
        offers.first { $0.fingerprint == fingerprint && $0.rooms.contains { $0.id == room } }
    }

    /// Selected-node authority, never inferred from a name, address or cached body.
    func refreshIndividualTrustEligibility(_ fingerprint: String, invalidate: Bool = false) async {
        let request = UUID(), generation = roomReadGeneration, epoch = nodeObservationEpoch
        let room = roomOnScreen
        individualTrustReads[fingerprint] = request
        // Entry checks retire stale authority; background refresh keeps a current form stable.
        if invalidate {
            individualTrustFacts[fingerprint] = IndividualTrustFact(allowed: nil, reason: "Checking whether individual trust can be changed…")
        }
        do {
            let fact = try await client.individualTrustEligibility(fingerprint: fingerprint)
            guard individualTrustReads[fingerprint] == request, generation == roomReadGeneration,
                  epoch == nodeObservationEpoch, roomOnScreen == room, ended == nil, !Task.isCancelled else { return }
            individualTrustFacts[fingerprint] = IndividualTrustFact(allowed: fact.canManageIndividualTrust, reason: fact.reason)
        } catch {
            guard individualTrustReads[fingerprint] == request, generation == roomReadGeneration,
                  epoch == nodeObservationEpoch, roomOnScreen == room, ended == nil, !Task.isCancelled else { return }
            individualTrustFacts[fingerprint] = IndividualTrustFact(allowed: nil, reason: sentence(error))
        }
    }

    private func checkIndividualTrust(_ fingerprint: String, operation: String) async -> Bool {
        let generation = roomReadGeneration, epoch = nodeObservationEpoch, request = UUID()
        individualTrustReads[fingerprint] = request
        individualTrustFacts[fingerprint] = IndividualTrustFact(allowed: nil, reason: "Checking whether individual trust can be changed…")
        do {
            let fact = try await client.individualTrustEligibility(fingerprint: fingerprint)
            guard generation == roomReadGeneration, epoch == nodeObservationEpoch, ended == nil, !Task.isCancelled else { return false }
            // The background refresh may read the same node meanwhile: only the newest read
            // publishes, but this answer is as current and decides the person's own action.
            if individualTrustReads[fingerprint] == request {
                individualTrustFacts[fingerprint] = IndividualTrustFact(allowed: fact.canManageIndividualTrust, reason: fact.reason)
            }
            guard fact.canManageIndividualTrust else {
                let refused = Outcome(operation: operation, kind: .refused, words: fact.reason)
                outcomes[operation] = refused
                outcome = refused
                return false
            }
            return true
        } catch {
            guard generation == roomReadGeneration, epoch == nodeObservationEpoch, ended == nil, !Task.isCancelled else { return false }
            if individualTrustReads[fingerprint] == request {
                individualTrustFacts[fingerprint] = IndividualTrustFact(allowed: nil, reason: sentence(error))
            }
            report(error, operation: operation)
            return false
        }
    }

    private var individualTrustIntent = UUID()
    @Published var card: NodeCardFor? { didSet { individualTrustIntent = UUID() } }
    /// The keyring row selected, by fingerprint: what Keyring > Compare, Rename and Remove act on.
    @Published var keyringSelected: String?
    /// What a Keyring menu action asks the keyring view to open; each ask counts one up.
    @Published var keyringAsk: KeyringAsk?
    @Published private(set) var nodes: [NodeSummary] = []
    @Published private(set) var peers = 0
    /// Last-known states are never presented as current while the daemon cannot be reached.
    @Published private(set) var daemonReachable = true
    private var nodeObservationEpoch = UUID() {
        didSet {
            if rosterOwner != nil { invalidateRosterObservation() }
            trustsBackRead = UUID()
            trustsBackError = "Room consent observation unavailable; displayed information may be stale."
            keyringObservationError = "Node trust observation unavailable; displayed information may be stale."
            invalidateHistoryObservation()
            cancelSidebarSelection()
            computerPairingRead = UUID()
            computerPairingTask?.cancel()
            computerPairingTask = nil
            computerPairingAttention = nil
            computerApplicationConfirmed = []
            invalidateSessionPause()
            invalidateSessionAttention()
            invalidateMemberPlatforms()
        }
    }
    var observationToken: UUID { nodeObservationEpoch }
    func acceptsObservation(_ token: UUID, actor: String) -> Bool {
        token == nodeObservationEpoch && actor == me
            && (ended == nil || observationNeedsRestart) && !Task.isCancelled
    }
    fileprivate func acceptsArrivalInstance(_ instance: Data, room: String) -> Bool {
        roomOnScreen != room || roomInstance == nil || roomInstance == instance
    }
    @Published private(set) var machineStateKnown = false
    @Published private(set) var daemonFailure: String?
    /// Elapsed communication time is an observation, never a node-state deadline.
    @Published private(set) var controlReadStarted: ContinuousClock.Instant?
    private var controlReads: [UUID: ContinuousClock.Instant] = [:]

    private func finishControlRead(_ request: UUID) {
        controlReads.removeValue(forKey: request)
        controlReadStarted = controlReads.values.min()
    }
    var peerWords: String { daemonReachable ? (peers == 1 ? "1 peer" : "\(peers) peers") : "peers unknown" }
    struct HealthNotice: Decodable, Identifiable, Equatable {
        let key: String
        let message: String
        var id: String { key }
    }
    private struct HealthReport: Decodable {
        let unhealthy: [HealthNotice]
        let recovered: [HealthNotice]?
        let log_path: String?
        let version_warnings: [VersionWarning]?
    }
    struct VersionWarning: Decodable, Identifiable, Equatable {
        let peer: String
        let message: String
        var id: String { peer }
    }
    @Published private(set) var health: [HealthNotice] = []
    @Published private(set) var recovered: [HealthNotice] = []
    @Published private(set) var logPath: String?
    @Published private(set) var versionWarnings: [VersionWarning] = []
    /// Dismiss only the current problem keys, for this launch. A new or recurring key resurfaces.
    @Published private(set) var healthDismissed: Set<String>?
    var problemWords: String { health.count == 1 ? "1 problem" : "\(health.count) problems" }
    func dismissHealth() { healthDismissed = Set(health.lazy.map(\.key)) }
    func showHealth() { healthDismissed = nil }

    func roomHealth(_ room: String) -> String? {
        guard daemonReachable else { return nil }
        let messages = health.filter { $0.key == "room-store:\(room)" || $0.key == "room-not-receiving:\(room)" || $0.key.hasPrefix("sync-failing:\(room):") }
            .map(\.message)
        return messages.isEmpty ? nil : messages.joined(separator: " ")
    }

    private func readHealth() async {
        do {
            let json = try await client.status()
            let report = try JSONDecoder().decode(HealthReport.self, from: Data(json.utf8))
            if report.unhealthy != health { health = report.unhealthy }
            if report.recovered ?? [] != recovered { recovered = report.recovered ?? [] }
            if report.log_path != logPath { logPath = report.log_path }
            if report.version_warnings ?? [] != versionWarnings { versionWarnings = report.version_warnings ?? [] }
            if let dismissed = healthDismissed {
                let keys = Set(report.unhealthy.lazy.map(\.key))
                let kept = keys.isSubset(of: dismissed) ? keys : nil
                if kept != dismissed { healthDismissed = kept }
            }
        } catch {
            reportBackground(error)
        }
    }

    /// The keyring window, as the TUI's status bar says it (K-9).
    @Published private(set) var keyring = ""
    /// Whether the LAN helper is approved, so the family LAN may be offered (ADR-014 M-12).
    @Published private(set) var lanHelperReady = false
    /// The rooms whose family LAN this app runs; each one's latest line, and why one failed.
    @Published private(set) var lanOn: Set<String> = []
    @Published private(set) var lanSaid: [String: String] = [:]
    @Published private(set) var lanFailed: [String: String] = [:]
    /// The room whose family LAN was turned on while the LAN helper waits for the person's
    /// approval: its sheet is up, and the LAN goes on once the helper is allowed.
    @Published private(set) var lanAsking: String?

    /// The family LAN's root helper: the bundle's launchd daemon (ADR-014 M-10).
    private var lanHelper: any BackgroundItem { Daemon.lanHelper }

    /// The LAN helper's status, asked off the main thread. Asking is a call to launchd's smd that
    /// waits about 20 ms; made every few seconds on the main thread, it held up the answer to
    /// macOS's "may this notification show as a banner while Vox is in front?", macOS filed the
    /// notification in Notification Center first, and no banner showed (#450 walkthrough).
    private nonisolated static func lanHelperStatus() async -> SMAppService.Status {
        await Task.detached { Daemon.lanHelper.status }.value
    }
    /// Why the last operation was not done, or may not have been, in the daemon's words (M-7):
    /// `outcome`, when not done.
    var said: String? { outcome.flatMap { $0.kind == .done ? nil : $0.words } }
    /// A room link to fill the Join sheet with, taken by the sheet when it opens.
    @Published var joinLink: String?

    /// Open the Join sheet with `link` filled in (a vox:// link the system opened the app with).
    func offerJoin(_ link: String) {
        joinLink = link
        sheet = .joinRoom
    }

    /// The node ended: detached, or the daemon stopped.
    @Published private(set) var ended: String? {
        didSet {
            if ended != nil {
                invalidateHistoryObservation()
                cancelSidebarSelection()
                clearThreadState()
                invalidateSessionPause()
                invalidateSessionAttention()
            }
        }
    }

    /// Whether macOS lets Vox notify; nil until it says.
    @Published private(set) var notifying: Bool?
    /// Whether this model posts notifications at all.
    private let notifies: Bool
    /// Local notifications for messages in rooms the person is not looking at (M-23).
    private let notifier = Notifier.shared

    /// `notify`: whether this model posts notifications; the app's does, and the screenshot
    /// renderer's (apps/macos/Screenshots, never shipped) does not, so it asks nobody anything.
    init(client: VoxClient, node: String, me: String, notify: Bool = true) {
        self.client = client
        self.node = node
        self.me = me
        notifies = notify
        guard notify else { return }
        notifier.open = { [weak self] room in Task { await self?.show(.room(room)) } }
        notifier.openRequest = { [weak self] room, node, session, reference in
            Task { await self?.openRequest(room: room, node: node, session: session, reference: reference) }
        }
        notifier.allowed = { [weak self] granted in self?.notifying = granted }
        notifier.ask()
    }

    deinit {
        sidebarSelectionTask?.cancel()
        computerPairingTask?.cancel()
        sessionPauseRequest?.cancel()
        sessionPauseTask?.cancel()
        sessionAttentionRequest?.cancel()
        sessionAttentionTask?.cancel()
        platformRequest?.cancel()
        platformTask?.cancel()
    }

    /// The rooms in `need`, urgent first, then by name.
    /// The rooms as the sidebar lists them (the decider, v0.4.3, "more like" a chat list): the
    /// most recent activity first, a room with none by name.
    var orderedRooms: [Room] {
        rooms.sorted {
            let (a, b) = ($0.last?.millis ?? 0, $1.last?.millis ?? 0)
            if a != b { return a > b }
            return $0.name.localizedStandardCompare($1.name) == .orderedAscending
        }
    }

    /// Previews a live arrival set, counted per room: a preview read that began before one landed
    /// must not replace it with an older message.
    private var previewArrivals: [String: Int] = [:]

    /// Find the latest preview through bounded indexed pages. Coordination-only pages
    /// are skipped without collecting the intervening history in the window process.
    /// A newest message older than the preview held replaces it only when no message landed
    /// while this read was under way: the held one has then left the room (a removal took it
    /// away, ADR-053 MP-11, or it expired), and with none left the row previews nothing.
    private func readLast(_ room: String) async {
        let epoch = nodeObservationEpoch
        let arrivals = previewArrivals[room, default: 0]
        do {
            var page = try await client.roomRead(room: room)
            let instance = page.instance
            while true {
                guard epoch == nodeObservationEpoch, !Task.isCancelled,
                      rooms.contains(where: { $0.id == room }) else { return }
                guard page.instance == instance else {
                    throw VoxError.Failed(reason: "The saved room changed while reading its preview.")
                }
                let current = previewArrivals[room, default: 0] == arrivals
                if let shown = page.messages.last(where: \.isConversation) {
                    guard let i = rooms.firstIndex(where: { $0.id == room }),
                          current || shown.createdMillis >= rooms[i].last?.millis ?? 0 else { return }
                    let preview = Preview(shown, me: me)
                    if rooms[i].last != preview { rooms[i].last = preview }
                    return
                }
                guard let before = page.before else {
                    if current, let i = rooms.firstIndex(where: { $0.id == room }),
                       rooms[i].last != nil {
                        rooms[i].last = nil
                    }
                    return
                }
                let older = try await client.roomReadOlder(room: room, before: before)
                guard older.before != before else {
                    throw VoxError.Failed(reason: "The room preview page did not advance.")
                }
                page = older
            }
        } catch {
            guard epoch == nodeObservationEpoch, !Task.isCancelled else { return }
            reportBackground(error)
        }
    }

    func group(_ need: RoomGroup) -> [Room] {
        rooms.filter { $0.need == need }.sorted {
            if $0.urgent != $1.urgent { return $0.urgent > $1.urgent }
            return $0.name.localizedStandardCompare($1.name) == .orderedAscending
        }
    }

    /// Load everything and follow the node's events.
    func start() async {
        await refresh()
        await seedUnread()
        do {
            try await client.subscribe(listener: Listener(model: self))
            readLog.debug("follow: subscribed to the node's events")
        } catch {
            readLog.debug("follow: subscribing failed: \(sentence(error), privacy: .public)")
            reportBackground(error)
        }
        follow()
    }

    /// Read the node's facts again every few seconds, each published only when it changed: the
    /// keyring and its window, the nodes on this Mac, the peers, and what waits on this node in
    /// each room's Sessions. A change made elsewhere (the CLI, another client) shows without a
    /// notice.
    private func follow() {
        following?.cancel()
        following = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 3_000_000_000)
                guard let self else { return }
                if self.rooms.contains(where: { $0.preparing || $0.openFailure != nil }) {
                    _ = await self.refresh()
                } else {
                    await self.readFacts()
                }
                // Held again from this loop only, never from the observer's callback: holding
                // the node again stops that observer. A try succeeds only once the node's
                // observation is wholly restored; three that do not, and it is said on screen and
                // left to Try Again (#1761).
                if self.holdAgainWanted, self.holdAgainTries < Self.holdAgainLimit,
                   let held = await AppModel.shared.holdAgain(self), !held {
                    self.holdAgainTries += 1
                    if self.holdAgainTries >= Self.holdAgainLimit { self.holdAgainSpent = true }
                }
                guard self.daemonReachable else { continue }
                await self.readWaiting()
                if self.showingSession {
                    await self.readSelectedSessionMetadata()
                    await self.readSession()
                }
                else { await self.readNewOnScreen() }
            }
        }
    }

    /// The room on screen read again from its newest message, and anything the node's events did
    /// not bring added as if it had: a missed or dead event stream hides a message for one turn of
    /// this loop at most (the walkthrough's WHERE-15, posted while every peer was offline, never
    /// came as an event to the reopened app).
    /// Retained UTF-8/binary payload, separately from SwiftUI/allocator footprint.
    /// One legal oversized message remains readable instead of truncating its body.
    private var selectedRoomView: RoomView {
        switch showing {
        case .general, .session: return .general
        case .tag(let key, _): return .tag(key: key)
        }
    }

    private static let roomWindowBytes = 8 * 1024 * 1024

    private static func roomPayloadBytes(_ row: RoomMessage) -> Int {
        var size = 512 + row.id.utf8.count + row.author.utf8.count + row.authorName.utf8.count
            + row.kind.utf8.count + row.text.utf8.count + row.re.utf8.count + row.thread.utf8.count + row.work.utf8.count
        for value in row.to + row.tags { size += value.utf8.count }
        for tag in row.tagSelectors { size += tag.key.utf8.count + tag.label.utf8.count }
        if let file = row.file {
            size += file.name.utf8.count + file.sha256.utf8.count + file.note.utf8.count
            for value in file.to { size += value.utf8.count }
        }
        if let image = row.image { size += image.thumb.count + image.blurhash.utf8.count }
        if let card = row.card {
            size += card.url.utf8.count + card.title.utf8.count + card.description.utf8.count
                + (card.image?.count ?? 0)
        }
        if let platform = row.platform {
            size += platform.os.utf8.count + platform.osVersion.utf8.count + platform.arch.utf8.count
        }
        return size
    }

    private static func boundedRoomRows(_ rows: [RoomMessage], newest: Bool) -> [RoomMessage] {
        let ordered = newest ? Array(rows.reversed()) : rows
        var kept: [RoomMessage] = []
        var bytes = 0
        for row in ordered {
            let cost = roomPayloadBytes(row)
            if !kept.isEmpty && (kept.count >= roomWindowLimit || cost > roomWindowBytes - bytes) { break }
            kept.append(row)
            bytes += cost
            if bytes >= roomWindowBytes { break }
        }
        return newest ? Array(kept.reversed()) : kept
    }

    /// A current room page can lose its authority while retention or projection work crosses the
    /// read. These refusals keep the visible snapshot and retry; lifecycle and access refusals do
    /// not become transient merely because they are also `Failed`.
    private static func transientRoomReadRefusal(_ reason: String) -> Bool {
        // The node prefixes its own refusals with "node: " (`Error::Profile`); a history page
        // says "room governance is refreshing" without the "try again" tail that the governance
        // pages add. Both are the same refreshing window after a governance row, and both pass.
        let reason = reason.hasPrefix("node: ") ? String(reason.dropFirst("node: ".count)) : reason
        switch reason {
        case "The room changed while reading. Refresh and try again.",
             "the room changed while reading; refresh and retry",
             "the room is preparing selected history; retry",
             "room governance is refreshing",
             "room governance is refreshing; try again when it is ready",
             "the room is removing expired saved history; retry",
             "the room is refreshing saved history; retry":
            return true
        default:
            return false
        }
    }

    private func retainedRoomEntries(room: String, view: RoomView? = nil, instance: Data, ids: [String],
                                     current: () -> Bool) async throws -> [RoomMessage] {
        guard current(), !Task.isCancelled else { throw CancellationError() }
        do {
            let page: FfiRoomRead
            if let view {
                page = try await client.roomViewReadRetaining(room: room, view: view, node: me,
                    instance: instance, loaded: ids)
            } else {
                // Independently held thread replies use exact generic ids, not General's domain.
                page = try await client.roomReadRetaining(room: room, node: me, instance: instance, loaded: ids)
            }
            guard current(), !Task.isCancelled else { throw CancellationError() }
            guard page.instance == instance else {
                throw VoxError.Failed(reason: "The saved room changed while refreshing its messages.")
            }
            return page.messages
        } catch {
            guard current(), !Task.isCancelled else { throw CancellationError() }
            guard ids.count > 1, case let VoxError.Failed(reason) = error,
                  reason == "The held room selection exceeds one window's byte budget. Refresh fewer messages." else {
                throw error
            }
            let middle = ids.count / 2
            let left = try await retainedRoomEntries(room: room, view: view, instance: instance,
                ids: Array(ids[..<middle]), current: current)
            let right = try await retainedRoomEntries(room: room, view: view, instance: instance,
                ids: Array(ids[middle...]), current: current)
            return left + right
        }
    }

    private func readNewOnScreen() async {
        guard case let .room(id) = selection, ended == nil, !showingSession, !roomReloadNeeded,
              let room = rooms.first(where: { $0.id == id }),
              !room.preparing, room.openFailure == nil else { return }
        // A room whose first open was refused transiently has no roster, services or notices
        // yet: a page alone would publish a half-empty room. Run the whole open again instead,
        // unless one is already running. Any other unopened room takes the ordinary page path,
        // whose terminal refusals retire the page as before.
        if !roomOpened, roomOpenRetry != nil {
            if roomShowsInFlight == 0 { await show(.room(id)) }
            return
        }
        let generation = roomReadGeneration, epoch = nodeObservationEpoch
        let view = selectedRoomView, displayed = showing, viewGeneration = roomViewGeneration
        let revision = roomMessageRevision, follows = timelineFollowingNewest
        let loaded = messages.map(\.id), instance = roomInstance
        func current() -> Bool {
            selection == .room(id) && roomViewGeneration == viewGeneration && showing == displayed && ended == nil && generation == roomReadGeneration
                && epoch == nodeObservationEpoch && revision == roomMessageRevision
                && follows == timelineFollowingNewest && !Task.isCancelled
        }
        // The older window's selection is what it asked for, not only what came back: a row left
        // out while it is not shown (a placeholder whose decision is open) is asked for again, in
        // its place, and returns to the window once it is shown, also when nothing of the window
        // is shown meanwhile. An older window is open while the newest is not followed and it
        // shows rows or asked for some.
        let window = instance.map { "\(id)|\(viewGeneration)|\($0.base64EncodedString())" }
        let previous = window != nil && roomWindowSelection.window == window
            ? roomWindowSelection : (window: window ?? "", ids: [], unanswered: Set<String>())
        do {
            if !follows, let instance, let window, !(loaded.isEmpty && previous.ids.isEmpty) {
                let held = Set(loaded)
                var before: [String: [String]] = [:], waiting: [String] = []
                for prior in previous.ids {
                    if held.contains(prior) {
                        before[prior] = waiting
                        waiting = []
                    } else if previous.unanswered.contains(prior) {
                        waiting.append(prior)
                    }
                }
                let asked = Array((loaded.flatMap { (before[$0] ?? []) + [$0] } + waiting)
                    .prefix(Self.roomWindowLimit))
                let rows = try await retainedRoomEntries(room: id, view: view, instance: instance,
                    ids: asked, current: current)
                guard current() else { return }
                let returned = Set(rows.map(\.id))
                roomWindowSelection = (window, asked, Set(asked.filter { !returned.contains($0) }))
                let bounded = Self.boundedRoomRows(rows, newest: false)
                if bounded.count < rows.count { roomHasNewer = true }
                messages = bounded
                // Exact selection's zero metadata is not a new history cursor/count.
            } else {
                roomWindowSelection = ("", [], [])
                // A refresh can publish the first page while show is still reading the roster.
                // Capture its unread boundary before drawing any of those messages marks them read.
                var openingUnread: RoomUnread?
                if instance == nil {
                    openingUnread = try await readUnreadSummary(id)
                    guard current() else { return }
                }
                let page = try await client.roomViewRead(room: id, view: view)
                guard current() else { return }
                publishRoomPage(page, unread: openingUnread)
                rejectedRoomMark = nil
                watchReads(id)
            }
        } catch is CancellationError {
            return
        } catch {
            guard current() else { return }
            // A room mutation can invalidate the fresh page between its two authority fences.
            // Reload that same room's authoritative newest page and roster while leaving the
            // displayed snapshot in place. Transport and other read failures keep the explicit
            // recovery path below.
            if follows, case let VoxError.Failed(reason) = error,
               Self.transientRoomReadRefusal(reason) {
                if reason.hasSuffix("the room is preparing selected history; retry") {
                    let refreshed = await refresh(restartObservation: false)
                    guard refreshed, current() else { return }
                    if rooms.first(where: { $0.id == id })?.preparing != true {
                        await show(.room(id))
                    }
                    return
                }
                await show(.room(id))
                return
            }
            retireRefusedRoomRead(error)
            reportBackground(error)
        }
    }

    private func retireRefusedRoomRead(_ error: Error) {
        guard case VoxError.Failed = error else { return }
        messages = []
        roomOlder = 0
        roomBefore = nil
        roomReloadNeeded = true
    }

    private func invalidateHistoryObservation() {
        let uncertain = roomHistoryStatus != nil || roomHistorySending
        roomHistoryPoll?.cancel()
        roomHistoryPoll = nil
        roomHistoryRequest = UUID()
        roomHistorySending = false
        roomHistoryStatus = nil
        if uncertain { roomHistoryError = "History status changed. Check the saved request before resuming." }
    }

    /// This button is the peer-history demand boundary. Scrolling and watchers remain cache-only.
    func requestOlderHistory() async {
        guard !roomHistoryBusy else { return }
        if roomOlder > 0 { await readOlderTimeline(); return }
        guard let before = messages.first?.id else {
            await requestRoomHistory("newest")
            return
        }
        roomHistoryBefore = before
        await requestRoomHistory("older", before: before)
    }

    func requestNewestHistory() async {
        roomHistoryBefore = nil
        await requestRoomHistory("newest")
    }

    func resumeRoomHistory() async {
        guard let request = roomHistoryStatus?.request else { return }
        await requestRoomHistory("resume", request: request)
    }

    func cancelRoomHistory() async {
        guard let request = roomHistoryStatus?.request else { return }
        await requestRoomHistory("cancel", request: request)
    }

    func checkRoomHistory() async { await requestRoomHistory("status") }

    private func requestRoomHistory(_ action: String, before: String? = nil, request: Data? = nil) async {
        guard let room = roomOnScreen, let instance = roomInstance, !showingSession,
              ended == nil, !roomHistorySending else { return }
        roomHistoryPoll?.cancel()
        let token = UUID(), epoch = nodeObservationEpoch, generation = roomReadGeneration
        roomHistoryRequest = token
        roomHistorySending = true
        roomHistoryError = nil
        func current() -> Bool {
            roomHistoryRequest == token && roomOnScreen == room && roomInstance == instance
                && nodeObservationEpoch == epoch && roomReadGeneration == generation && ended == nil
        }
        defer { if roomHistoryRequest == token { roomHistorySending = false } }
        do {
            let state = try await client.roomHistoryDemand(room: room, node: me, instance: instance,
                action: action, before: before, peer: nil, author: nil, request: request)
            guard current(), !Task.isCancelled else { return }
            roomHistoryStatus = state
            if ["preparing", "pending"].contains(state.phase) {
                roomHistoryPoll = Task { [weak self] in
                    guard let self else { return }
                    while !Task.isCancelled {
                        do { try await Task.sleep(nanoseconds: 1_000_000_000) }
                        catch { return }
                        guard self.roomHistoryRequest == token, self.roomOnScreen == room,
                              self.roomInstance == instance, self.nodeObservationEpoch == epoch,
                              self.roomReadGeneration == generation, self.ended == nil else { return }
                        do {
                            // Status only: a poll cannot resume or request another quantum.
                            let fresh = try await self.client.roomHistoryDemand(room: room, node: self.me,
                                instance: instance, action: "status", before: nil, peer: nil, author: nil, request: nil)
                            guard self.roomHistoryRequest == token, !Task.isCancelled,
                                  self.roomOnScreen == room, self.roomInstance == instance,
                                  self.nodeObservationEpoch == epoch, self.roomReadGeneration == generation,
                                  self.ended == nil else { return }
                            self.roomHistoryStatus = fresh
                            if !["preparing", "pending"].contains(fresh.phase) {
                                await self.refreshRequestedHistory(room: room, instance: instance, token: token)
                                return
                            }
                        } catch {
                            guard self.roomHistoryRequest == token, !Task.isCancelled,
                                  self.roomOnScreen == room, self.roomInstance == instance,
                                  self.nodeObservationEpoch == epoch, self.roomReadGeneration == generation,
                                  self.ended == nil else { return }
                            self.roomHistoryError = String(describing: error)
                            return
                        }
                    }
                }
            } else {
                await refreshRequestedHistory(room: room, instance: instance, token: token)
            }
        } catch {
            guard current(), !Task.isCancelled else { return }
            // This failure never retires the cached room window.
            roomHistoryError = String(describing: error)
        }
    }

    private func refreshRequestedHistory(room: String, instance: Data, token: UUID) async {
        guard roomOnScreen == room, roomInstance == instance, roomHistoryRequest == token else { return }
        let view = selectedRoomView, viewGeneration = roomViewGeneration
        let epoch = nodeObservationEpoch, revision = roomMessageRevision
        do {
            let page: FfiRoomRead
            if let before = roomHistoryBefore {
                page = try await client.roomViewReadOlder(room: room, view: view, instance: instance, before: before)
            } else {
                page = try await client.roomViewRead(room: room, view: view)
            }
            guard roomOnScreen == room, roomInstance == instance, page.instance == instance,
                  roomHistoryRequest == token, roomViewGeneration == viewGeneration,
                  nodeObservationEpoch == epoch, roomMessageRevision == revision, !Task.isCancelled else { return }
            if roomHistoryBefore != nil {
                timelineFollowingNewest = false
                let held = Set(messages.map(\.id))
                let joined = page.messages.filter { !held.contains($0.id) } + messages
                let bounded = Self.boundedRoomRows(joined, newest: false)
                if bounded.count < joined.count { roomHasNewer = true }
                messages = bounded
            } else {
                // A newest request does not discard a held older window while it was pending.
                if timelineFollowingNewest { messages = Self.boundedRoomRows(page.messages, newest: true) }
                else { roomHasNewer = true }
            }
            roomOlder = page.older
            roomProvisional = page.provisional
            roomBefore = page.before
        } catch {
            guard roomHistoryRequest == token, !Task.isCancelled else { return }
            roomHistoryError = String(describing: error)
        }
    }

    /// The timeline's previous page is fetched only at the person's scroll position or request.
    func readOlderTimeline() async {
        if showingSession {
            await readOlderSession()
            return
        }
        guard let room = roomOnScreen, let before = roomBefore, !roomReadingOlder, ended == nil else { return }
        guard let instance = roomInstance else { return }
        let view = selectedRoomView, displayed = showing, viewGeneration = roomViewGeneration
        let generation = roomReadGeneration, epoch = nodeObservationEpoch
        timelineFollowingNewest = false
        let revision = roomMessageRevision, request = UUID()
        roomOlderRead = request
        roomReadingOlder = true
        func current() -> Bool {
            roomViewGeneration == viewGeneration && showing == displayed && generation == roomReadGeneration && epoch == nodeObservationEpoch
                && revision == roomMessageRevision && roomOlderRead == request
                && roomOnScreen == room && roomBefore == before
                && !timelineFollowingNewest && ended == nil
        }
        defer { if roomOlderRead == request { roomReadingOlder = false } }
        do {
            let page = try await client.roomViewReadOlder(room: room, view: view, instance: instance, before: before)
            guard current() else { return }
            let held = Set(messages.map(\.id))
            guard roomInstance == page.instance else {
                throw VoxError.Failed(reason: "The saved room changed while loading older messages.")
            }
            let joined = page.messages.filter { !held.contains($0.id) } + messages
            let bounded = Self.boundedRoomRows(joined, newest: false)
            if bounded.count < joined.count { roomHasNewer = true }
            messages = bounded
            roomOlder = page.older
            roomProvisional = page.provisional
            roomBefore = page.before
        } catch {
            guard current() else { return }
            retireRefusedRoomRead(error)
            reportBackground(error)
        }
    }

    /// The keyring, the nodes on this Mac, the peers and the keyring window, assigned only when
    /// they changed; and who trusts back, while the keyring is on screen.
    var nodeStatus: String? {
        guard daemonReachable, machineStateKnown else { return nil }
        return nodes.first(where: { $0.name == node })?.status
    }

    var nodeAvailabilityWords: String {
        guard daemonReachable, machineStateKnown else { return "state unknown" }
        return nodes.first(where: { $0.name == node })?.availabilityWords ?? "state unknown"
    }

    func refreshMachineState() async { await readFacts() }

    /// Try Again in the node-stopped notice: read again, then hold the node again, once, when the
    /// daemon lists it as this window's identity, attached and Ready (#1761).
    func tryAgain() async {
        holdAgainSpent = false
        await readFacts()
        if holdAgainWanted, let held = await AppModel.shared.holdAgain(self), !held,
           holdAgainTries >= Self.holdAgainLimit {
            holdAgainSpent = true
        }
    }

    /// Holding the node again failed: said in the node-stopped notice (ADR-034 WT-3).
    func holdAgainFailed(_ said: String) { ended = said }

    /// Held again, but not wholly restored: said in the node-stopped notice, unless a read has
    /// already said why.
    func holdAgainIncomplete() {
        if ended == nil { ended = "Vox held node \(node) again, but could not read its rooms again yet." }
    }

    /// The node's observation was last wholly restored: no recovery is owed.
    var observationRestored: Bool { !observationNeedsRestart }

    private var observationNeedsRestart = false
    /// The daemon lists this window's node attached and Ready as the same identity, yet this
    /// client's hold on it failed: the daemon was restarted under the window (#1761).
    private(set) var holdAgainWanted = false
    /// The follow loop's tries to hold it again since its observation was last wholly restored.
    private var holdAgainTries = 0
    private static let holdAgainLimit = 3
    /// The follow loop has spent its tries and holds the node again no more: said on screen,
    /// with Try Again.
    @Published private(set) var holdAgainSpent = false
    /// Rooms whose Sessions the node said changed and that are still to be read again, and the
    /// one pass that reads them (#1763): the observer is never held up by a busy Session, so a
    /// message the node delivers meanwhile reaches its room's row at once.
    private var sessionsDirty: Set<String> = []
    private var sessionsPass: Task<Void, Never>?

    /// Account-wide pairing readback must not hold up room history or event consumption.
    /// Its own daemon connection is single-flight; an obsolete observation cannot publish.
    private func scheduleComputerStatusRead() {
        guard computerPairingTask == nil else { return }
        let request = UUID(), epoch = nodeObservationEpoch, reader = client
        computerPairingRead = request
        computerPairingTask = Task { [weak self] in
            let computer = try? await reader.computerStatus()
            guard let self, self.computerPairingRead == request else { return }
            self.computerPairingTask = nil
            guard epoch == self.nodeObservationEpoch, !Task.isCancelled else { return }
            var attention: ComputerPairingAttention?
            if let computer, let pairing = computer.pairing,
               Double(pairing.expiresMs) > Date().timeIntervalSince1970 * 1_000 {
                if computer.state == "needs-approval", !pairing.approvedHere {
                    attention = .approveHere
                } else if computer.state == "waiting", pairing.approvedHere, !pairing.approvedThere {
                    attention = .approveThere
                }
            }
            if attention != self.computerPairingAttention { self.computerPairingAttention = attention }
            let confirmedComputers = Set((computer?.applications ?? []).filter(\.confirmed).map { $0.computer.fingerprint })
            let confirmedNodes = Set((computer?.nodes ?? []).filter {
                confirmedComputers.contains($0.computer)
            }.map(\.fingerprint))
            if confirmedNodes != self.computerApplicationConfirmed { self.computerApplicationConfirmed = confirmedNodes }
        }
    }

    private func readFacts(restartObservation: Bool = true) async {
        let epoch = nodeObservationEpoch
        let request = UUID()
        controlReads[request] = .now
        controlReadStarted = controlReads.values.min()
        defer { finishControlRead(request) }
        // Reachability first: failed reads must not leave stale node/peer states visible.
        do {
            let fresh = try await client.nodes()
            guard epoch == nodeObservationEpoch, !Task.isCancelled else { return }
            let recovering = !daemonReachable || observationNeedsRestart
            machineStateKnown = true
            daemonFailure = nil
            if fresh != nodes { nodes = fresh }
            let listedNode = fresh.first(where: { $0.name == node })
            if listedNode?.status == "Locked" || listedNode?.state != "attached" {
                finishControlRead(request)
                nodeObservationEpoch = UUID()
                invalidateRoomAnchorState(preservingSnapshot: true)
                invalidateMemberRoles()
                daemonReachable = true
                observationNeedsRestart = true
                if listedNode?.status == "Locked" || listedNode?.state == "detached" {
                    ended = listedNode?.status == "Locked"
                        ? "Node \(node) is Locked." : "Node \(node) is unavailable."
                    releaseHistoryViews()
                    peers = 0
                } else {
                    // Transitions and absent listings do not establish detach. Protected
                    // Session views still need fresh authority; ordinary history stays visible.
                    let snapshot = showingSession ? [] : messages
                    releaseHistoryViews()
                    messages = snapshot
                    switch listedNode?.state {
                    case "attaching": ended = "Node \(node) is attaching."
                    case "detaching": ended = "Node \(node) is detaching."
                    default:
                        ended = "Node \(node) state is unknown. Checking again."
                        machineStateKnown = false
                    }
                }
                return
            }
            // The daemon answered: from here a failure is the held node's own connection or
            // observer, never the daemon's reachability (#1760, ADR-034 WT-4). The machine rows
            // keep the fresh list; the node's notice says what failed, with Try Again.
            func heldNodeFailed(_ error: Error) {
                daemonReachable = true
                daemonFailure = nil
                individualTrustFacts = [:]
                individualTrustReads = [:]
                observationNeedsRestart = true
                ended = sentence(error)
                holdAgainWanted = listedNode?.status == "Ready" && listedNode?.fingerprint == me
                if holdAgainWanted, holdAgainTries >= Self.holdAgainLimit { holdAgainSpent = true }
                nodeObservationEpoch = UUID()
                threadDisplayRevision = nil
                invalidateRoomAnchorState(preservingSnapshot: true)
                invalidateMemberRoles()
                reportBackground(error)
            }
            let view: NodeView
            do {
                view = try await client.view()
            } catch {
                guard epoch == nodeObservationEpoch, !Task.isCancelled else { return }
                heldNodeFailed(error)
                return
            }
            guard epoch == nodeObservationEpoch, !Task.isCancelled else { return }
            finishControlRead(request)
            daemonReachable = true
            // Both public daemon and held-node reads succeeded for this observation epoch.
            // Retire only a typed background connection fault, even when another poll never
            // changed daemonReachable. Foreground and unrelated read failures remain visible.
            if outcome?.operation == "", outcome?.backgroundConnectivity == true { outcome = nil }
            if Int(view.peers) != peers { peers = Int(view.peers) }
            if view.keyring != keyring { keyring = view.keyring }
            if fresh.first(where: { $0.name == node })?.state == "attached", !recovering {
                ended = nil
            }
            if !recovering {
                holdAgainWanted = false
                holdAgainTries = 0
                holdAgainSpent = false
            }
            if recovering && restartObservation {
                // A live connection does not establish that the selected room's snapshot
                // or its watcher survived the interruption. Preserve its visible content
                // until an authoritative page and roster replace it together.
                if case .room = selection {
                    threadDisplayRevision = nil
                    roomReadGeneration = UUID()
                    invalidateMemberRoles()
                    watching?.cancel()
                    stepRetentionRead = UUID()
                    stepRetentionLoading = false
                }

                do {
                    try await client.subscribe(listener: Listener(model: self))
                } catch {
                    guard epoch == nodeObservationEpoch, !Task.isCancelled else { return }
                    heldNodeFailed(error)
                    return
                }
                guard epoch == nodeObservationEpoch, !Task.isCancelled else { return }
                let refreshed = await refresh(restartObservation: false)
                guard epoch == nodeObservationEpoch, !Task.isCancelled else { return }
                // Reachability and installed observation do not establish a published inventory.
                // Keep recovery owned by the follow loop until the authoritative refresh lands.
                guard refreshed else { observationNeedsRestart = true; return }
                if case let .room(id) = selection {
                    guard await show(.room(id), whileRecovering: true) else {
                        observationNeedsRestart = true
                        return
                    }
                } else {
                    ended = nil
                }
                observationNeedsRestart = false
                holdAgainWanted = false
                holdAgainTries = 0
                holdAgainSpent = false
                await reconcileUnread()
                guard epoch == nodeObservationEpoch, !Task.isCancelled else { return }
            }
        } catch {
            guard epoch == nodeObservationEpoch, !Task.isCancelled else { return }
            daemonReachable = false
            individualTrustFacts = [:]
            observationNeedsRestart = true
            individualTrustReads = [:]
            machineStateKnown = false
            ended = "The daemon did not answer. Checking its state."
            nodeObservationEpoch = UUID()
            threadDisplayRevision = nil
            invalidateRoomAnchorState(preservingSnapshot: true)
            invalidateMemberRoles()
            daemonFailure = sentence(error)
            reportBackground(error)
            return
        }
        do {
            let currentTrust = try await client.trustList()
            guard epoch == nodeObservationEpoch, !Task.isCancelled else { return }
            if currentTrust != trusted {
                trusted = currentTrust
                if rosterKnown {
                    memberTrustRefreshPending = true
                }
            }
            keyringObservationError = nil
        } catch {
            guard epoch == nodeObservationEpoch, !Task.isCancelled else { return }
            keyringObservationError = "Node trust refresh unavailable; displayed information may be stale: " + sentence(error)
        }
        let currentOffers = try? await client.pendingOffers()
        guard epoch == nodeObservationEpoch, !Task.isCancelled else { return }
        if let currentOffers, currentOffers != offers { offers = currentOffers }
        scheduleComputerStatusRead()
        let eligibilityTargets = Set(members.map(\.id) + offers.map(\.fingerprint) + (card.map { [$0.fingerprint] } ?? []))
        for fingerprint in eligibilityTargets {
            await refreshIndividualTrustEligibility(fingerprint)
            guard epoch == nodeObservationEpoch, !Task.isCancelled else { return }
        }
        await readRoomAsks()
        guard epoch == nodeObservationEpoch, !Task.isCancelled else { return }
        // Each room counts the offers from its members (K-15), shown in it.
        for i in rooms.indices {
            let here = offers.filter { $0.rooms.contains { $0.id == rooms[i].id } }
            if rooms[i].offered != here.count { rooms[i].offered = here.count }
            let said = here.first?.waiting ?? ""
            if rooms[i].offerSaid != said { rooms[i].offerSaid = said }
        }
        await readHealth()
        await recheckLanHelper()
        if selection == .keyring {
            await refreshTrustsBack()
        }
    }

    /// Refresh the aggregate without turning a failed or retained room projection into no consent.
    private func refreshTrustsBack() async {
        let token = UUID(), epoch = nodeObservationEpoch
        let targets = rooms.filter(\.open).map(\.id)
        trustsBackRead = token
        do {
            var back: Set<String> = []
            for room in targets {
                let observation = try await client.roomMemberObservation(room: room)
                if !observation.failure.isEmpty {
                    throw VoxError.Failed(reason: "The room projection is retained: " + observation.failure)
                }
                back.formUnion(observation.inbound)
            }
            guard !Task.isCancelled, trustsBackRead == token, nodeObservationEpoch == epoch,
                  rooms.filter(\.open).map(\.id) == targets else { return }
            trustsBack = back
            trustsBackError = nil
        } catch {
            guard !Task.isCancelled, trustsBackRead == token, nodeObservationEpoch == epoch,
                  rooms.filter(\.open).map(\.id) == targets else { return }
            trustsBackError = "Room consent observation unavailable; displayed information may be stale: " + sentence(error)
        }
    }

    #if VOX_PROOF_STUB_SERVICES
    /// Coordinate real roster reads with the isolated native journey, never replace their data.
    private func proofRosterGate(_ phase: String) async {
        guard let path = ProcessInfo.processInfo.environment["VOX_PROOF_ROSTER_GATE"], !path.isEmpty else { return }
        let root = URL(fileURLWithPath: path)
        let hold = root.appendingPathComponent("hold-" + phase).path
        guard FileManager.default.fileExists(atPath: hold) else { return }
        FileManager.default.createFile(atPath: root.appendingPathComponent("held-" + phase).path, contents: Data())
        // Deliberately let a held real result reach its ownership fence even if its task was
        // cancelled. This is proof scheduling only; no observation is manufactured.
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .utility).async {
                let deadline = Date().addingTimeInterval(120)
                while Date() < deadline && FileManager.default.fileExists(atPath: hold) {
                    Thread.sleep(forTimeInterval: 0.1)
                }
                FileManager.default.createFile(atPath: root.appendingPathComponent("released-" + phase).path, contents: Data())
                continuation.resume()
            }
        }
    }

    private func proofRosterPublished(_ phase: String) {
        guard let path = ProcessInfo.processInfo.environment["VOX_PROOF_ROSTER_GATE"], !path.isEmpty else { return }
        let marker = URL(fileURLWithPath: path).appendingPathComponent("published-" + phase).path
        FileManager.default.createFile(atPath: marker, contents: Data())
    }
    #endif

    /// Rooms whose unread was counted from what the node recorded as read.
    private var seeded: Set<String> = []

    /// Only scalar facts are retained; unread bodies remain in the node's store.
    func seedUnread() async {
        for room in rooms where room.open && !seeded.contains(room.id) {
            do { _ = try await readUnreadSummary(room.id) }
            catch is CancellationError {}
            catch { reportBackground(error) }
        }
    }

    private func reconcileUnread() async {
        for room in rooms where room.open {
            do { _ = try await readUnreadSummary(room.id) }
            catch is CancellationError {}
            catch { reportBackground(error) }
        }
    }

    @discardableResult
    private func readUnreadSummary(_ room: String) async throws -> RoomUnread {
        let epoch = nodeObservationEpoch
        let facts = try await client.unreadSummary(room: room)
        guard epoch == nodeObservationEpoch, !Task.isCancelled,
              let i = rooms.firstIndex(where: { $0.id == room && $0.open }) else {
            throw CancellationError()
        }
        rooms[i].addressed = Int(clamping: facts.addressed)
        rooms[i].urgent = Int(clamping: facts.urgent)
        rooms[i].new = Int(clamping: facts.new)
        rooms[i].coordination = Int(clamping: facts.coordination)
        rooms[i].unreadScanLimited = facts.scanLimited
        seeded.insert(room)
        return facts
    }

    /// Coalesce live events to one reader, rather than a body cache or a task per message.
    /// The FIFO contains only identities of currently open rooms, never message IDs.
    private var unreadDirty: [String] = []
    private var unreadRefreshing: Task<Void, Never>?

    private func scheduleUnread(_ room: String) {
        guard rooms.contains(where: { $0.id == room && $0.open }) else { return }
        if !unreadDirty.contains(room) { unreadDirty.append(room) }
        guard unreadRefreshing == nil else { return }
        let epoch = nodeObservationEpoch
        unreadRefreshing = Task { [weak self] in
            guard let self else { return }
            defer { self.unreadRefreshing = nil }
            while epoch == self.nodeObservationEpoch, !Task.isCancelled,
                  let id = self.unreadDirty.first {
                self.unreadDirty.removeFirst()
                do { _ = try await self.readUnreadSummary(id) }
                catch {
                    if epoch == self.nodeObservationEpoch && !Task.isCancelled {
                        self.reportBackground(error)
                    }
                }
            }
            if epoch != self.nodeObservationEpoch { self.unreadDirty.removeAll() }
        }
    }

    private func count(_ message: RoomMessage, in room: String) {
        guard message.author != me else { return }
        scheduleUnread(room)
    }

    private var roomGapObservation = UUID()

    /// Read the explicit gap state without holding up the room list or foreground startup.
    private func refreshRoomGaps() async {
        let token = UUID(), epoch = nodeObservationEpoch
        roomGapObservation = token
        do {
            let json = try await client.status()
            guard let data = json.data(using: .utf8),
                  let report = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let rows = report["rooms"] as? [[String: Any]] else { return }
            guard roomGapObservation == token, nodeObservationEpoch == epoch, !Task.isCancelled else { return }
            let gaps = Dictionary(rows.compactMap { row -> (String, Bool)? in
                guard let id = row["id"] as? String,
                      let gap = row["older_messages_not_loaded"] as? Bool else { return nil }
                return (id, gap)
            }, uniquingKeysWith: { _, latest in latest })
            for index in rooms.indices where rooms[index].open {
                rooms[index].olderMessagesNotLoaded = gaps[rooms[index].id]
            }
        } catch {
            // Retain the last observation; a status failure does not discard cached rows.
        }
    }

    /// The rooms, the keyring, the nodes on this Mac and the peers, read again.
    @discardableResult
    func refresh(restartObservation: Bool = true) async -> Bool {
        let epoch = nodeObservationEpoch
        do {
            let fresh = try await client.rooms()
            guard epoch == nodeObservationEpoch, !Task.isCancelled else { return false }
            let openedOnScreen = fresh.first { r in
                selection == .room(r.id) && r.open && rooms.contains {
                    $0.id == r.id && ($0.preparing || $0.openFailure != nil)
                }
            }?.id
            let now = fresh.map { r in
                var room = Room(id: r.id, name: name(of: r), open: r.open, preparing: r.preparing)
                room.openFailure = r.open ? nil : r.openFailure
                room.preparingFor = r.waiting
                if let held = rooms.first(where: { $0.id == r.id }) {
                    room.addressed = held.addressed
                    room.urgent = held.urgent
                    room.new = held.new
                    room.coordination = held.coordination
                    room.unreadScanLimited = held.unreadScanLimited
                    room.olderMessagesNotLoaded = held.olderMessagesNotLoaded
                    room.waiting = held.waiting
                    room.offered = held.offered
                    room.offerSaid = held.offerSaid
                    room.last = held.last
                }
                return room
            }
            if now != rooms { rooms = now }
            Task { await refreshRoomGaps() }
            for room in now where room.open {
                await readLast(room.id)
                guard epoch == nodeObservationEpoch, !Task.isCancelled else { return false }
            }
            await readWaiting()
            guard epoch == nodeObservationEpoch, !Task.isCancelled else { return false }
            await readFacts(restartObservation: restartObservation)
            guard epoch == nodeObservationEpoch, !Task.isCancelled else { return false }
            await refreshTrustsBack()
            guard epoch == nodeObservationEpoch, !Task.isCancelled else { return false }
            if let id = openedOnScreen, selection == .room(id) { await show(.room(id)) }
            return true
        } catch {
            guard epoch == nodeObservationEpoch, !Task.isCancelled else { return false }
            reportBackground(error)
            return false
        }
    }

    private func acceptsSidebarSelection(_ pending: SidebarSelection) -> Bool {
        pending.actor == me && pending.observation == nodeObservationEpoch
            && pending.read == roomReadGeneration && pending.view == roomViewGeneration
            && ended == nil && pending.currentOwner()
    }

    /// Keep List's binding from bouncing back while its latest choice waits for publication.
    var sidebarSelection: Selection? {
        if let pending = pendingSidebarSelection, acceptsSidebarSelection(pending) {
            return pending.destination
        }
        return selection
    }

    func selectFromSidebar(_ destination: Selection?, currentOwner: @escaping @MainActor () -> Bool) {
        guard currentOwner(), ended == nil, destination != selection else {
            cancelSidebarSelection()
            return
        }
        if let pending = pendingSidebarSelection, acceptsSidebarSelection(pending) {
            // One deferred commit, even when List changes its choice repeatedly in this update.
            pendingSidebarSelection?.destination = destination
            return
        }
        cancelSidebarSelection()
        let token = UUID()
        pendingSidebarSelection = SidebarSelection(destination: destination, token: token, actor: me,
            observation: nodeObservationEpoch, read: roomReadGeneration, view: roomViewGeneration,
            currentOwner: currentOwner)
        sidebarSelectionTask = Task { @MainActor [weak self] in
            guard let self, let pending = self.pendingSidebarSelection, pending.token == token else { return }
            let current = self.acceptsSidebarSelection(pending)
            self.pendingSidebarSelection = nil
            self.sidebarSelectionTask = nil
            guard !Task.isCancelled, current else { return }
            // show selects and clears synchronously before its first read; keep all its fences.
            await self.show(pending.destination)
        }
    }

    func cancelSidebarSelection() {
        pendingSidebarSelection = nil
        sidebarSelectionTask?.cancel()
        sidebarSelectionTask = nil
    }

    /// Put `selection` on screen at once: a room switched to shows nothing of the last one while
    /// its own is read (show reads it).
    func select(_ selection: Selection?) {
        // An external choice supersedes queued UI intent even when it selects the current row.
        cancelSidebarSelection()
        guard selection != self.selection else { return }
        invalidateRosterObservation(clearError: true)
        clearRoomOpenRetry()
        trustsMe.removeAll()
        // Preserve the room's reply draft when leaving it (D12).
        if case let .room(left) = self.selection {
            roomDrafts[left, default: RoomDraft()].reply = replyTo
        }
        self.selection = selection
        // A request chosen in another room is not in this one (P1): openRequest chooses it after.
        selectedRequest = nil
        // An offer's view says what its own Trust did, never an earlier keyring change.
        if case .offer = selection {
            keyringDid = nil
            keyringFailed = nil
        }
        guard case .room = selection else {
            releaseHistoryViews()
            return
        }
        messages = []
        roomReadingOlder = false
        roomOlder = 0
        roomBefore = nil
        roomInstance = nil
        roomHasNewer = false
        roomReloadNeeded = false
        roomOpened = false
        unreadFrom = nil
        unreadCount = 0
        messageFooters = [:]
        messageFooterErrors = [:]
        footerCursors = [:]
        footerRead = UUID()
        messageFootersLoading = false
        readBy = [:]
        whereabouts = [:]
        joins = []
        pulledBy = [:]
        pulled = [:]
        pulling = [:]
        retention = ""
        retentionSecs = nil
        stepRetention = nil
        stepRetentionAdmin = false
        stepRetentionLoading = false
        stepRetentionError = nil
        stepRetentionRead = UUID()
        notices = []
        noticesBefore = nil
        noticesCursor = nil
        noticesRevision = nil
        roomServicesNext = nil
        roomServicesCursor = nil
        roomServicesRevision = nil
        governancePageError = nil
        governanceRead = UUID()
        sessions = []
        sessionsOpenAfter = nil
        sessionsHistoryAfter = nil
        sessionsOpenNext = nil
        sessionsHistoryNext = nil
        sessionsMetadataRead = UUID()
        sessionsMetadataLoading = false
        sessionPages.clear()
        selectedEarlierRequest = nil
        sessionNote = nil
        members = []
        roomServices = []
        roomOffered = []
        selectedMessage = nil
        selectedMessages = []
        selectionAnchor = nil
        selectedService = nil
        // Every room opens at General (ADR-033 LY-4); its reply draft is retained.
        if case let .room(opened) = selection {
            showing = .general
            replyTo = roomDrafts[opened]?.reply
        } else {
            showing = .general
            replyTo = nil
        }
    }

    /// Show `selection`. A room shown is not read by being chosen: each message is read as it is
    /// drawn in view with the window in front ([`drawn`], ADR-028 R-6).
    func show(_ selection: Selection?) async {
        _ = await show(selection, whileRecovering: false)
    }

    private func publishRoomPage(_ page: FfiRoomRead, unread: RoomUnread?) {
        roomInstance = page.instance
        roomHasNewer = false
        roomOlder = page.older
        roomProvisional = page.provisional
        roomBefore = page.before
        if let unread {
            unreadFrom = unread.first
            unreadCount = Int(clamping: unread.addressed + unread.new + unread.coordination)
        }
        let bounded = Self.boundedRoomRows(page.messages, newest: true)
        roomOlder += UInt64(page.messages.count - bounded.count)
        if roomOlder > 0 { roomBefore = bounded.first?.id }
        messages = bounded
    }

    /// Reload the selected room while a stopped observer is reconnecting. Its old ordinary
    /// timeline stays visible, but `ended` keeps every action unavailable until the new page and
    /// roster have both arrived and are published together.
    @discardableResult
    private func show(_ selection: Selection?, whileRecovering: Bool) async -> Bool {
        select(selection)
        if case .decisions = selection {
            decisionEvents = await decisions()
        }
        guard case let .room(id) = selection,
              ended == nil || whileRecovering && observationNeedsRestart else { return false }
        guard rooms.first(where: { $0.id == id })?.openFailure == nil else {
            // A terminal refusal is an authoritative room state, not a failed node recovery.
            if whileRecovering { ended = nil }
            return true
        }
        guard rooms.first(where: { $0.id == id })?.preparing != true else {
            // Preparing has no authoritative page or roster yet. Keep reconnect's unavailable
            // state and its action boundary until this room can publish both.
            return !whileRecovering
        }
        let view = selectedRoomView, viewGeneration = roomViewGeneration
        let generation = roomReadGeneration
        let epoch = nodeObservationEpoch
        let startingInstance = roomInstance
        var rosterReadRevision = rosterRevision
        let messageRevision = roomMessageRevision
        roomShowsInFlight += 1
        defer { roomShowsInFlight -= 1 }
        do {
            // Each read lands only if the room is still the one on screen: a quick switch must not
            // draw one room's messages under another.
            // What was unread as the room came on screen, before showing it marks it read: the
            // timeline's unread line goes above the first of it (ADR-028 R-8).
            let unread = try await readUnreadSummary(id)
            let page = try await client.roomViewRead(room: id, view: view)
            // The page remains usable even if its roster projection is retained or unavailable.
            guard viewGeneration == roomViewGeneration, generation == roomReadGeneration,
                  epoch == nodeObservationEpoch, (roomInstance == startingInstance || roomInstance == page.instance),
                  self.selection == .room(id),
                  ended == nil || whileRecovering && observationNeedsRestart else { return false }
            if let instance = roomInstance, instance != page.instance {
                roomInstance = nil
            }
            rosterReadRevision = rosterRevision
            var rows: (rows: [MemberRow], trustsMe: Set<String>, presented: [String: String], instance: Data, failure: String)?
            do {
                #if VOX_PROOF_STUB_SERVICES
                await proofRosterGate("before-initial")
                #endif
                let observed = try await memberRows(id)
                #if VOX_PROOF_STUB_SERVICES
                await proofRosterGate("initial")
                #endif
                if observed.instance == page.instance {
                    rows = observed
                } else {
                    // Reconcile: show the page with the roster marked unavailable rather than
                    // leaving the room empty; the next read observes the replacement instance.
                    rosterFailure(VoxError.Failed(reason: "The saved room changed while reading its members."),
                                  room: id, generation: generation, epoch: epoch, revision: rosterReadRevision)
                    rows = nil
                }
            } catch {
                rosterFailure(error, room: id, generation: generation, epoch: epoch, revision: rosterReadRevision)
                rows = nil
            }
            // A retained or unavailable roster keeps the readable page and its other room data;
            // it only withholds the roster commit and recovery completion.
            let staleRoster = rows == nil || rows?.failure.isEmpty == false
            guard !Task.isCancelled, viewGeneration == roomViewGeneration, generation == roomReadGeneration,
                  epoch == nodeObservationEpoch, self.selection == .room(id),
                  ended == nil || whileRecovering && observationNeedsRestart else { return false }
            guard messageRevision == roomMessageRevision else { return false }
            let owner = RosterOwner(room: id, instance: page.instance, generation: generation, epoch: epoch)
            if rosterRevision != rosterReadRevision {
                // A newer watcher publication already owns the inspector. Never roll it back.
                guard rosterOwner == owner else { return false }
            } else if let rows {
                guard commitRoster(rows, owner: owner, revision: rosterReadRevision,
                                   allowRecovery: whileRecovering) else { return false }
            }
            // Publish readable history and its roster outcome before unrelated metadata.
            // The existing watcher owns services, retention, notices and Session pages.
            publishRoomPage(page, unread: unread)
            roomOpened = true
            clearRoomOpenRetry()
            // Members, reciprocal consent and presentation were committed together above.
            // Only this joint room-page/roster publication retires reconnect's unavailable state;
            // the visible stale page is not recovery completion.
            if whileRecovering {
                guard !staleRoster, rosterKnown, rosterOwner == owner, rosterObservationError == nil else { return false }
                ended = nil
            }
            #if VOX_PROOF_STUB_SERVICES
            if !staleRoster { proofRosterPublished("initial") }
            #endif
            watchReads(id)
            await loadStepRetention()
            guard !Task.isCancelled, generation == roomReadGeneration,
                  self.selection == .room(id), ended == nil else { return false }
            await loadRoomAnchorState()
            guard viewGeneration == roomViewGeneration, generation == roomReadGeneration,
                  self.selection == .room(id), ended == nil else { return false }
            // A Session restored as this room's last view is read once the room lists it (D12).
            if showingSession {
                if whileRecovering { await readSelectedSessionMetadata() }
                if showingSession { await readSession() }
            }
            return true
        } catch {
            guard viewGeneration == roomViewGeneration, generation == roomReadGeneration,
                  epoch == nodeObservationEpoch, self.selection == .room(id),
                  ended == nil || whileRecovering && observationNeedsRestart else { return false }
            // A room created or joined a moment ago refuses its first reads while its governance
            // is refreshing (the node's maintenance turn folds the new rows within seconds). Only
            // that kind of refusal is retried: the room stays selected and is opened again, soon
            // and then less often, and its header says why meanwhile. Nothing of the half-read
            // room is published. Every other failure is terminal here, as before: said in the
            // status bar, and the room is not opened again on its own.
            if !roomOpened, case let VoxError.Failed(reason) = error,
               Self.transientRoomReadRefusal(reason) {
                scheduleRoomOpenRetry(id, reason: sentence(error))
            } else {
                clearRoomOpenRetry()
                reportBackground(error)
            }
            return false
        }
    }

    /// Open `room` again after a failed open, 1 s after the first failure and then twice as
    /// long each time, at most 8 s apart, while it stays selected and unopened. A stopped
    /// observation keeps its own recovery (the follow loop re-runs the open as `whileRecovering`);
    /// the reason stays visible for it.
    private func scheduleRoomOpenRetry(_ room: String, reason: String) {
        roomOpenRetry = reason
        let delay = roomOpenRetryDelay
        roomOpenRetryDelay = min(roomOpenRetryDelay * 2, 8)
        roomOpenRetryTask?.cancel()
        roomOpenRetryTask = Task { [weak self] in
            do { try await Task.sleep(for: .seconds(delay)) } catch { return }
            guard let self, !Task.isCancelled, self.selection == .room(room),
                  !self.roomOpened, self.roomOpenRetry != nil else { return }
            guard self.ended == nil, self.roomShowsInFlight == 0 else {
                // Recovery or an open already under way re-runs the open itself; look again after.
                self.scheduleRoomOpenRetry(room, reason: reason)
                return
            }
            await self.show(.room(room))
        }
    }

    /// Forget a pending retry. The sleeping Task is not cancelled: a retry that succeeded is
    /// the Task running this very open, and cancelling it would drop the rest of the open at
    /// its next cancellation check. A Task still sleeping leaves at its `roomOpened` guard.
    private func clearRoomOpenRetry() {
        roomOpenRetryTask = nil
        roomOpenRetryDelay = 1
        if roomOpenRetry != nil { roomOpenRetry = nil }
    }

    // ---- the keyring (M-16) ----------------------------------------------------------------

    /// Where `fingerprint` stands with this node, each direction, as far as this node knows: its
    /// keyring, and the consent grants of the room on screen and of every trusted node (D4).
    func trust(of fingerprint: String) -> Trust {
        Trust.of(inKeyring: trusted.contains { $0.fingerprint == fingerprint },
                 trustsYou: trustsMe.contains(fingerprint) || trustsBack.contains(fingerprint))
    }


    /// The rooms this node holds that `fingerprint` is a member of, by name (G2).
    func sharedRooms(with fingerprint: String) async -> [String] {
        var names: [String] = []
        for room in rooms {
            if let roster = try? await client.roster(room: room.id),
               roster.contains(where: { $0.fingerprint == fingerprint }) {
                names.append(room.name)
            }
        }
        return names
    }

    /// Open `fingerprint`'s card (D4), named `name` as the room names it.
    func openTrustCard(_ fingerprint: String, name: String) async {
        let intent = UUID()
        individualTrustIntent = intent
        guard await checkIndividualTrust(fingerprint, operation: "trust"),
              individualTrustIntent == intent, !Task.isCancelled else { return }
        keyringDid = nil
        keyringFailed = nil
        card = NodeCardFor(fingerprint: fingerprint, name: name, act: .trust)
    }

    func prepareCardTrust(_ fingerprint: String) async -> Bool {
        let intent = individualTrustIntent
        guard card?.fingerprint == fingerprint,
              await checkIndividualTrust(fingerprint, operation: "trust"),
              individualTrustIntent == intent, card?.fingerprint == fingerprint,
              !Task.isCancelled else { return false }
        return true
    }

    func openCard(_ fingerprint: String, name: String, act: NodeCardFor.Act? = nil) {
        if act == .trust {
            Task { await openTrustCard(fingerprint, name: name) }
            return
        }
        keyringDid = nil
        keyringFailed = nil
        card = NodeCardFor(fingerprint: fingerprint, name: name, act: act)
    }

    /// Trust `fingerprint` as `alias`, granting read, and drive as well when `drive` (K-14,
    /// K-16). Whether it was done.
    /// Self-names are ephemeral metadata, never keyring or grants.
    @Published var presentedNames: [String: String] = [:]

    private func rememberPresentation(_ fingerprint: String, _ name: String) {
        if presentedNames[fingerprint] == nil, presentedNames.count >= 4096, let oldest = presentedNames.keys.sorted().first { presentedNames.removeValue(forKey: oldest) }
        presentedNames[fingerprint] = name
    }

    func presentedDisplayName(_ fingerprint: String, _ name: String) -> String {
        let otherNames = presentedNames.filter { $0.key != fingerprint }.map { $0.value }
            + trusted.filter { $0.fingerprint != fingerprint }.map { $0.name }
            + offers.filter { $0.fingerprint != fingerprint }.map { $0.presentedName }
        return clashingAlias(others: otherNames, alias: name) == nil ? name : name + "#" + fingerprint.prefix(6)
    }

    func identityInput(_ text: String) -> CopiedIdentity? {
        try? parseCopiedIdentity(text: text)
    }

    func presentedName(_ fingerprint: String) async -> String? {
        guard let identity = identityInput(fingerprint) else { return nil }
        if let name = try? await client.presentedName(fingerprint: identity.fingerprint) {
            rememberPresentation(identity.fingerprint, name)
            return name
        }
        return nil
    }

    func suggestedName(_ identity: String) async -> String? {
        guard let parsed = identityInput(identity) else { return nil }
        if let name = parsed.name { return name }
        return await presentedName(parsed.fingerprint)
    }

    func trust(_ fingerprint: String, as alias: String, drive: Bool) async -> Bool {
        guard let parsed = identityInput(fingerprint) else { return false }
        let fp = parsed.fingerprint
        guard await checkIndividualTrust(fp, operation: "trust") else { return false }
        return await keyringChange(fingerprint: fp, alias: alias,
                                   words: "trust \(alias), \(Capability.words(drive))",
                                   action: "Trust") { [client] pass in
            try await client.trustAdd(fingerprint: fp, name: alias, drive: drive,
                                      identityPassphrase: pass)
            return "Trusting \(fp.prefix(12)) as \(alias), \(Capability.words(drive))."
        }
    }

    /// Give `node` drive as well as read, or (`drive` false) read only (K-14).
    func setCapability(_ node: TrustedNode, drive: Bool) async -> Bool {
        await keyringChange(fingerprint: node.fingerprint, alias: node.name,
                            words: "give \(node.name) \(Capability.words(drive))",
                            action: drive ? "Give Drive" : "Read Only") { [client] pass in
            try await client.setCapability(fingerprint: node.fingerprint, drive: drive,
                                           identityPassphrase: pass)
            return "\(node.name) now has \(Capability.words(drive))."
        }
    }

    /// Show `fingerprint` as `alias` from now on.
    func rename(_ fingerprint: String, to alias: String) async -> Bool {
        let was = trusted.first { $0.fingerprint == fingerprint }?.name ?? String(fingerprint.prefix(12))
        return await keyringChange(fingerprint: fingerprint, alias: alias,
                                   words: "rename \(was) to \(alias)", action: "Rename") { [client] pass in
            try await client.trustRename(fingerprint: fingerprint, name: alias,
                                         identityPassphrase: pass)
            return "\(fingerprint.prefix(12)) is now \(alias)."
        }
    }

    /// Remove `node` from the keyring.
    /// Whether it was done; when not, why is `keyringFailed`, or the passphrase is asked for.
    @discardableResult
    func untrust(_ node: TrustedNode) async -> Bool {
        await keyringChange(fingerprint: node.fingerprint, alias: node.name,
                            words: "remove \(node.name) from your keyring", action: "Remove") { [client] pass in
            try await client.trustRemove(fingerprint: node.fingerprint, identityPassphrase: pass)
            return "Removed \(node.name) from your keyring. Your sender key is rotated, and everyone you "
                + "still trust is re-keyed."
        }
    }

    /// The change `pending` names, made with the passphrase typed for it; its bytes are wiped at
    /// once. Nothing is made unless `pending` is still the change waiting (D1): a prompt drawn for
    /// one change never makes another.
    func retryKeyring(_ pending: KeyringPending, with secret: Secret) async {
        let empty = secret.isEmpty
        defer { secret.wipe() }
        guard keyringPending?.id == pending.id, keyringWorking == nil else { return }
        keyringWorking = "Updating your keyring…"
        defer { keyringWorking = nil }
        do {
            let passphrase = try secret.passphrase()
            defer { passphrase.wipe() }
            keyringDid = try await pending.run(passphrase)
            keyringFailed = nil
            if keyringPending?.id == pending.id { keyringPending = nil }
            await refresh()
        } catch {
            // Left empty for an identity that has a passphrase: one line saying it is needed,
            // not the daemon's refusal of an empty one.
            keyringFailed = empty
                ? "This node's identity has a passphrase: type it to \(pending.words)."
                : sentence(error)
        }
    }

    /// Cancel the change waiting for the passphrase: it is not made (D1).
    func cancelKeyring() {
        keyringPending = nil
        keyringReplacing = nil
        // Its failure goes with it (P6): a cancelled change leaves no sentence behind.
        keyringFailed = nil
    }

    /// The person's answer to "Replace the waiting change?" (D1).
    func replaceKeyring(_ yes: Bool) {
        if yes, let next = keyringReplacing { keyringPending = next }
        keyringReplacing = nil
    }

    // ---- a repo with no room (ADR-029 RB-5 to RB-7) -------------------------------------------

    /// The asks, read again: a new one notifies once, never with more than which harness and
    /// which directory.
    func readRoomAsks() async {
        guard let asks = try? await client.roomAsks() else { return }
        if asks != roomAsks { roomAsks = asks }
        let dirs = Set(asks.map(\.dir))
        if notifies {
            for ask in asks where !roomAsksNotified.contains(ask.dir) {
                notifier.postRoomAsk(dir: ask.dir, sentence: ask.sentence)
            }
            for gone in roomAsksNotified.subtracting(dirs) { notifier.withdrawRoomAsk(dir: gone) }
        }
        roomAsksNotified = dirs
        if let current = roomAskDialog {
            if let fresh = asks.first(where: { $0.dir == current.dir }) {
                roomAskDialog = fresh
            } else if !activeOperations.values.contains("bind-room")
                        && !activeOperations.values.contains("decline-room")
                        && !roomDecisionOpen {
                finishRoomAsk()
            }
        }
        if sheet == nil, card == nil, lanAsking == nil, let ask = asks.first {
            roomAskDialog = ask
            roomAskSaid = nil
            clearOutcome(of: "bind-room")
            clearOutcome(of: "decline-room")
            sheet = .repoRoom
        }
    }
    func inspectRoomDecision(_ dir: String) async throws -> RoomDecisionInfo {
        try await client.roomDecision(dir: dir)
    }

    func inspectExplicitRoomDecision(_ dir: String) async throws -> RoomDecisionInfo {
        try await client.roomDecisionExplicit(dir: dir)
    }

    func cancelRoomDecision(_ decision: RoomDecisionInfo) async {
        try? await client.cancelRoomDecision(token: decision.token)
    }

    func reportRoomDecision(_ answer: RoomAnswerInfo) {
        report(operation: "bind-room", done: answer.said.joined(separator: "\n"))
    }

    private func reportRoomDecisionFailure(_ answer: RoomAnswerInfo) {
        let words = answer.said.joined(separator: "\n")
        if words.contains("durability could not be confirmed") {
            report(VoxError.Unknown(reason: words), operation: "bind-room")
        }
    }

    func replaceRoomDecision(_ decision: RoomDecisionInfo, room: String?, link: String,
                             secret: Secret) async throws -> RoomAnswerInfo {
        let attempt = begin("decline-room")
        defer { end(attempt) }
        var address = link
        if let room { address = try await client.link(room: room).url }
        let passphrase = try secret.passphrase()
        defer { passphrase.wipe() }
        let answer = try await client.replaceRoom(token: decision.token, link: address,
                                                  passphrase: passphrase, node: node)
        if answer.done { reportRoomDecision(answer) }
        else { reportRoomDecisionFailure(answer) }
        return answer
    }


    /// Creation uses the app's selected (person's) node. The room secret is reused only for the
    /// verified bind; no identity passphrase or keyring change is involved (RM-2, KP-1).
    func createRepoRoom(_ dir: String, name: String,
                        passphrase secret: Secret) async -> (room: String?, bound: Bool) {
        let operation = "bind-room"
        let attempt = begin(operation)
        defer { end(attempt) }
        roomAskSaid = nil
        var created: String?
        do {
            let passphrase = try secret.passphrase()
            defer { passphrase.wipe() }
            let room = try await client.createRoom(name: name, passphrase: passphrase)
            created = room
            let link = try await client.link(room: room).url
            roomAskSaid = try await client.bindRoom(dir: dir, link: link, passphrase: passphrase)
            await refresh()
            await readRoomAsks()
            await show(.room(room))
            return (room, roomAskSaid?.done == true)
        } catch {
            secret.wipe()
            report(error, operation: operation)
            await refresh()
            return (created, false)
        }
    }

    /// Bind `dir` to the room this node holds by `room`'s id, or to the room `link` names (one of
    /// them is given), joined with the passphrase the person typed (RB-6): what `vox room join
    /// <link> --node <node> --bind <dir>` does. Whether it was done.
    func bindRoom(_ dir: String, room: String?, link: String?, passphrase secret: Secret,
                  decision: RoomDecisionInfo? = nil) async -> Bool {
        let operation = "bind-room"
        let attempt = begin(operation)
        defer { end(attempt) }
        roomAskSaid = nil
        do {
            var address = link?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            if let room { address = try await client.link(room: room).url }
            let passphrase = try secret.passphrase()
            defer { passphrase.wipe() }
            let answer: RoomAnswerInfo
            if let decision {
                answer = try await client.bindRoomDecision(dir: dir, token: decision.token,
                                                           link: address, passphrase: passphrase)
            } else {
                answer = try await client.bindRoom(dir: dir, link: address, passphrase: passphrase)
            }
            roomAskSaid = answer
            if !answer.done { reportRoomDecisionFailure(answer) }
            await readRoomAsks()
            return answer.done
        } catch {
            secret.wipe()
            report(error, operation: operation)
            return false
        }
    }

    /// Join the room the room map binds `dir` to already, for every node of a session there that is
    /// not in it, with the map's own link and passphrase (RB-5a): nothing is typed. Whether it was
    /// done.
    func joinBoundRoom(_ dir: String) async -> Bool {
        let operation = "bind-room"
        let attempt = begin(operation)
        defer { end(attempt) }
        roomAskSaid = nil
        do {
            let none = try Secret(Data()).passphrase()
            defer { none.wipe() }
            let answer = try await client.bindRoom(dir: dir, link: "", passphrase: none)
            roomAskSaid = answer
            await readRoomAsks()
            return answer.done
        } catch {
            report(error, operation: operation)
            return false
        }
    }

    /// The answered repository leaves the dialog. The usual status bar keeps its result.
    func finishRoomAsk() {
        if let answer = roomAskSaid, answer.done {
            report(operation: "bind-room", done: answer.said.joined(separator: "\n"))
        }
        roomAskDialog = nil
        roomAskSaid = nil
        if sheet == .repoRoom { sheet = nil }
    }

    func clearRoomAskFailure() {
        roomAskSaid = nil
        clearOutcome(of: "bind-room")
        clearOutcome(of: "decline-room")
    }

    /// Say no for `dir` (RB-7): it stays tied to no room, and nothing started there is asked again.
    func declineRoom(_ dir: String) async -> Bool {
        let operation = "decline-room"
        let attempt = begin(operation)
        defer { end(attempt) }
        roomAskSaid = nil
        do {
            roomAskSaid = try await client.declineRoom(dir: dir)
            await readRoomAsks()
            return roomAskSaid?.done == true
        } catch {
            report(error, operation: operation)
            return false
        }
    }

    // ---- trust offers (ADR-028 K-15 to K-18) ------------------------------------------------

    /// Accept `offer`: trust it under `alias`, read or read + drive (K-16), behind the passphrase
    /// gate; the offer then leaves needs you. Whether it was done.
    func accept(_ offer: OfferInfo, as alias: String, drive: Bool) async -> Bool {
        let generation = roomReadGeneration, epoch = nodeObservationEpoch
        guard await trust(offer.fingerprint, as: alias, drive: drive) else { return false }
        let waiting = try? await client.pendingOffers()
        guard generation == roomReadGeneration, epoch == nodeObservationEpoch, ended == nil, !Task.isCancelled else { return false }
        if let waiting { offers = waiting }
        return true
    }

    /// Dismiss `offer`: here only, and silently (K-18); the node stays not in keyring, and trust
    /// stays reachable from the member pane.
    func dismiss(_ offer: OfferInfo) async {
        let operation = "dismiss-offer"
        guard await checkIndividualTrust(offer.fingerprint, operation: operation) else { return }
        let generation = roomReadGeneration, epoch = nodeObservationEpoch
        let attempt = begin(operation)
        defer { end(attempt) }
        do {
            try await client.dismissOffer(fingerprint: offer.fingerprint)
            let waiting = try? await client.pendingOffers()
            guard generation == roomReadGeneration, epoch == nodeObservationEpoch, ended == nil, !Task.isCancelled else { return }
            if let waiting { offers = waiting }
            if selection == .offer(offer.fingerprint) { selection = nil }
        } catch {
            guard generation == roomReadGeneration, epoch == nodeObservationEpoch, ended == nil, !Task.isCancelled else { return }
            report(error, operation: operation)
        }
    }

    /// Make a keyring change, asking for the passphrase when the node says the keyring window has
    /// closed (ADR-026 N-2, a typed refusal), and say what it did. The change waiting is named
    /// (D1): what, on whom, and the action that makes it.
    private func keyringChange(fingerprint: String, alias: String, words: String, action: String,
                               _ change: @escaping (Passphrase?) async throws -> String) async -> Bool {
        guard keyringWorking == nil else { return false }
        keyringWorking = "Updating your keyring…"
        defer { keyringWorking = nil }
        keyringDid = nil
        keyringFailed = nil
        do {
            keyringDid = try await change(nil)
            // Any change that succeeds clears the one waiting: it was made in another way, or
            // the person has moved on (D1).
            keyringPending = nil
            keyringReplacing = nil
            await refresh()
            return true
        } catch VoxError.PassphraseNeeded {
            let next = KeyringPending(fingerprint: fingerprint, alias: alias, words: words,
                                      action: action, run: change)
            if let waiting = keyringPending, waiting.words != next.words {
                keyringReplacing = next
            } else {
                keyringPending = next
            }
            return false
        } catch {
            keyringFailed = sentence(error)
            return false
        }
    }

    /// Register the LAN helper; macOS asks the person to approve it in System Settings, which
    /// the app opens and never clicks through (M-10, M-33).
    ///
    /// **Any earlier registration goes first.** macOS keeps the helper's background item by bundle
    /// identifier and label, so every copy of Vox.app shares it: a copy that registers finds the
    /// item another copy left and inherits its launch constraint, and launchd refuses this copy's
    /// helper as a code-signing violation, approved or not (#439, on the v0.4.0 release). Unless
    /// the helper is already enabled, it is unregistered before it is registered, so the item is
    /// made for this copy.
    func allowLanHelper() async {
        let operation = "lan-helper"
        let attempt = begin(operation)
        defer { end(attempt) }
        do {
            let status = await Self.lanHelperStatus()
            if status != .enabled && status != .notRegistered { try await lanHelper.unregister() }
            if status != .enabled { try lanHelper.register() }
        } catch {
            report(error, operation: operation)
            return
        }
        let status = await Self.lanHelperStatus()
        if status == .requiresApproval {
            Daemon.openLoginItems()
        }
        lanHelperReady = status == .enabled
        report(operation: operation, done: lanHelperReady ? "The LAN helper is ready."
               : "The LAN helper is waiting for your approval in System Settings.")
    }

    /// The family LAN turned on for `room`: at once when the LAN helper is allowed, else the helper
    /// is asked for (its sheet says where to allow it) and the LAN goes on once it is
    /// ([`recheckLanHelper`]). The helper is asked for only here, never before (ADR-014 M-12).
    func turnLanOn(_ room: String) async {
        if await Self.lanHelperStatus() == .enabled {
            lanHelperReady = true
            await setLan(room, on: true)
            return
        }
        lanAsking = room
        await allowLanHelper()
        await recheckLanHelper()
    }

    /// Whether the LAN helper is allowed now, as on every refresh and whenever Vox comes back to the
    /// front (the person returning from System Settings); allowed while a room's LAN waits for it,
    /// that room's sheet closes and its LAN goes on.
    func recheckLanHelper() async {
        let ready = await Self.lanHelperStatus() == .enabled
        if ready != lanHelperReady { lanHelperReady = ready }
        if ready, let room = lanAsking {
            lanAsking = nil
            await setLan(room, on: true)
        }
    }

    /// The helper's sheet closed without it: the LAN stays off.
    func cancelLanAsk() {
        lanAsking = nil
    }

    /// Remove the LAN helper: launchd stops it and it is no longer registered, so nothing of Vox
    /// runs as root. The family LAN is offered again only after the next approval (M-12).
    func removeLanHelper() async {
        let operation = "lan-helper"
        let attempt = begin(operation)
        defer { end(attempt) }
        do {
            try await lanHelper.unregister()
            report(operation: operation, done: "Removed the LAN helper.")
        } catch {
            report(error, operation: operation)
        }
        lanHelperReady = await Self.lanHelperStatus() == .enabled
    }

    /// Bring this Mac onto `room`'s family LAN, or take it down; a failure is the daemon's
    /// sentence, shown where it was asked (M-7).
    func setLan(_ room: String, on: Bool) async {
        let operation = "family-lan", attempt = begin("family-lan")
        defer { end(attempt) }
        lanFailed[room] = nil
        do {
            if on {
                let said = try await client.lanUp(room: room, allow: [], helperSocket: "")
                lanSaid[room] = said
                lanOn.insert(room)
                report(operation: operation, done: said)
            } else {
                try await client.lanDown(room: room)
                lanOn.remove(room)
                lanSaid[room] = nil
                report(operation: operation, done: "Turned off the family LAN for \(roomName(room)).")
            }
        } catch {
            lanFailed[room] = sentence(error)
            report(error, operation: operation)
        }
    }

    /// The room at sidebar position `n` (1-based): needs you, then active, then quiet (⌘1–⌘9).
    func showRoom(at n: Int) async {
        let ordered = orderedRooms
        guard n >= 1 && n <= ordered.count else { return }
        await show(.room(ordered[n - 1].id))
    }

    /// **Pull a file offer now** (F-3, D5): the card's Download, as `vox room get` does. The node
    /// checks its SHA-256 before it keeps it, so the card shows a copy only once it is verified.
    /// How it goes is in `pulling`; where it landed, in `pulled`.
    func download(_ message: RoomMessage) async {
        guard let room = roomOnScreen, let file = message.file,
              displayedFileIDs.contains(message.id), ended == nil else { return }
        let generation = roomReadGeneration, epoch = nodeObservationEpoch
        func current() -> Bool {
            roomOnScreen == room && roomReadGeneration == generation
                && nodeObservationEpoch == epoch && ended == nil
                && displayedFileIDs.contains(message.id) && !Task.isCancelled
        }
        pulling[message.id] = .pulling(bytes: 0, of: file.size)
        do {
            let path = try await client.get(room: room, entry: message.id)
            guard current() else { return }
            pulled[message.id] = path
            pulling[message.id] = nil
        } catch {
            guard current() else { return }
            pulling[message.id] = .failed(why: sentence(error))
        }
    }

    /// Open the keyring's add form with `fingerprint` in it: the card's Trust… for a sharer not in
    /// the keyring (D5). Trusting it is still the person's own step.
    func askTrust(_ fingerprint: String) {
        select(.keyring)
        Task {
            await show(.keyring)
            keyringAsk = KeyringAsk(kind: .add, fingerprint: fingerprint)
        }
    }

    /// How this node names `fingerprint`: its alias, "you", or the fingerprint cut short.
    func nodeName(_ fingerprint: String) -> String {
        let node = fingerprint.split(separator: "/").first.map(String.init) ?? fingerprint
        if node == me { return "you" }
        if let alias = trusted.first(where: { $0.fingerprint == node })?.name, !alias.isEmpty {
            return alias
        }
        if let alias = members.first(where: { $0.id == node })?.name, !alias.isEmpty {
            return alias
        }
        return String(node.prefix(12))
    }

    /// Open the keyring view and ask it for `kind`: the add form, or the selected row's compare,
    /// rename or remove (M-21).
    func askKeyring(_ kind: KeyringAsk.Kind) {
        let row = kind == .add ? nil : keyringSelected
        guard kind == .add || row != nil else { return }
        select(.keyring)
        Task {
            await show(.keyring)
            keyringAsk = KeyringAsk(kind: kind, fingerprint: row)
        }
    }

    /// The room on screen's id, if a room is on screen.
    var roomOnScreen: String? {
        if case let .room(id) = selection { return id }
        return nil
    }

    /// A sheet's search results belong to this exact actor, room generation and sheet.
    var anchorChoiceContext: String {
        me + "/" + nodeObservationEpoch.uuidString + "/" + roomReadGeneration.uuidString
            + "/" + (sheet?.rawValue ?? "closed") + "/" + sheetInstance.uuidString
    }

    func previewRoomAnchorChoices(_ anchors: [RoomAnchorEndpoint], context: String) async throws -> RoomLinkPreview {
        guard context == anchorChoiceContext, ended == nil, sheet == .newRoom else { throw CancellationError() }
        let preview = try await client.previewRoomLink(anchors: anchors, node: me)
        guard !Task.isCancelled, context == anchorChoiceContext, ended == nil,
              preview.node == me else { throw CancellationError() }
        return preview
    }

    func searchRoomAnchorChoices(context: String) async throws -> [RoomAnchorEndpoint] {
        guard context == anchorChoiceContext, ended == nil,
              sheet == .newRoom || sheet == .roomAnchors else { throw CancellationError() }
        let found = try await client.searchAnchors()
        guard !Task.isCancelled, context == anchorChoiceContext, ended == nil else { throw CancellationError() }
        return found
    }

    func resolveRoomAnchorChoices(_ input: String, context: String) async throws -> [RoomAnchorEndpoint] {
        guard context == anchorChoiceContext, ended == nil,
              sheet == .newRoom || sheet == .roomAnchors else { throw CancellationError() }
        let found = try await client.resolveAnchorEndpoints(input: input)
        guard !Task.isCancelled, context == anchorChoiceContext, ended == nil else { throw CancellationError() }
        return found
    }

    /// Create from a snapshot of explicitly kept, already numeric endpoints. Search and DNS
    /// never hold this mutation, and closing/changing the sheet retires its UI publication.
    func createRoom(_ name: String, passphrase secret: Secret, anchors: [RoomAnchorEndpoint],
                    context: String, currentOwner: @MainActor () -> Bool) async -> Bool {
        let operation = "create-room", attempt = begin("create-room")
        defer { end(attempt) }
        guard currentOwner(), context == anchorChoiceContext, sheet == .newRoom, ended == nil else { secret.wipe(); return false }
        let editor = sheetInstance, origin = selection
        // The mutation opens a room, so its ChannelOpened event may restart observation and
        // retire the old read epoch. That does not retire the person's creation intent.
        // Keep the exact sheet and navigation fences until creation succeeds; reads use their
        // own fresh epochs after the successful sheet is dismissed.
        func currentEditor(_ expected: Selection?) -> Bool {
            currentOwner() && !Task.isCancelled && sheet == .newRoom && sheetInstance == editor && selection == expected
        }
        do {
            let passphrase = try secret.passphrase()
            defer { passphrase.wipe() }
            let room = try await client.createRoomWithAnchors(name: name, passphrase: passphrase,
                                                             anchors: anchors, node: me)
            guard currentEditor(origin) else { return false }
            report(operation: operation, done: "Created the room.")
            // Publish the successful navigation and dismiss its modal editor before yielding to
            // observation recovery. Native room commands (including Command-L) must be available
            // as soon as creation succeeds; a full sidebar/page refresh may take much longer.
            // Keep the room inventory coherent with that navigation at the same boundary: room
            // commands may run while the authoritative refresh is still reading the sidebar.
            let destination = Selection.room(room)
            if !rooms.contains(where: { $0.id == room }) {
                rooms.append(Room(id: room, name: name, open: true, preparing: false))
            }
            select(destination)
            sheet = nil
            await refresh()
            // Creation is already complete. A later choice may supersede its background reads;
            // never navigate back over it when those reads return.
            guard currentOwner(), !Task.isCancelled, selection == destination else { return true }
            await show(destination)
            return true
        } catch {
            guard currentEditor(origin) else { return false }
            report(error, operation: operation)
            return false
        }
    }

    /// Create a room named `name` under `passphrase`, and show it.
    func createRoom(_ name: String, passphrase secret: Secret) async -> Bool {
        let operation = "create-room"
        let attempt = begin(operation)
        defer { end(attempt) }
        return await withPassphrase(secret, operation: operation) { [client] p in try await client.createRoom(name: name, passphrase: p) }
    }

    /// Join a room by its link and passphrase, and show it. It keeps the name its members gave it.
    func joinRoom(_ link: String, passphrase secret: Secret) async -> Bool {
        let operation = "join-room"
        let attempt = begin(operation)
        defer { end(attempt) }
        return await withPassphrase(secret, operation: operation) { [client] p in
            try await client.joinRoom(link: link, passphrase: p)
        }
    }

    private func withPassphrase(_ secret: Secret, operation: String,
                                _ act: (Passphrase) async throws -> String) async -> Bool {
        do {
            let passphrase = try secret.passphrase()
            defer { passphrase.wipe() }
            let room = try await act(passphrase)
            report(operation: operation, done: operation == "create-room" ? "Created the room." : "Joined the room.")
            await refresh()
            await show(.room(room))
            return true
        } catch {
            report(error, operation: operation)
            return false
        }
    }

    /// Copy the requested room's link; menus pass the clicked row, commands use the selected room.
    func copyRoomLink(room requested: String? = nil) async {
        let operation = "copy-link"
        let attempt = begin(operation)
        defer { end(attempt) }
        guard let id = requested ?? roomOnScreen, rooms.contains(where: { $0.id == id }) else { return }
        let epoch = nodeObservationEpoch, actor = me
        do {
            let link = try await client.link(room: id)
            guard !Task.isCancelled, nodeObservationEpoch == epoch, me == actor,
                  rooms.contains(where: { $0.id == id }) else { return }
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(link.url, forType: .string)
            report(operation: operation, done: link.note.isEmpty ? RoomMenuWords.linkCopied : "\(RoomMenuWords.linkCopied) \(link.note)")
        } catch {
            guard nodeObservationEpoch == epoch, me == actor else { return }
            report(error, operation: operation)
        }
    }

    /// Deliberately mark the clicked room's captured received history, not only loaded rows.
    func markRoomRead(_ room: String) async {
        let actor = me, epoch = nodeObservationEpoch
        let operation = "mark-room-read"
        guard progress(of: operation) == nil,
              rooms.contains(where: { $0.id == room }), ended == nil else { return }
        let attempt = begin(operation)
        defer { end(attempt) }
        do {
            let count = try await client.markRoomRead(room: room, node: actor)
            guard !Task.isCancelled, me == actor, nodeObservationEpoch == epoch,
                  rooms.contains(where: { $0.id == room }) else { return }
            scheduleUnread(room)
            report(operation: operation, done: RoomMenuWords.markedRead(count))
            await refresh()
        } catch {
            guard me == actor, nodeObservationEpoch == epoch else { return }
            report(error, operation: operation)
        }
    }

    /// Leave the room on screen, or end it for everyone: nil once done, else why not (D19), for
    /// the sheet that asked to say where it was asked.
    func leaveRoom(endingIt: Bool) async -> String? {
        let operation = "leave"
        let attempt = begin(operation)
        defer { end(attempt) }
        guard let id = roomOnScreen else { return "No room is on screen to leave." }
        do {
            if endingIt { try await client.end(room: id) } else { try await client.leave(room: id) }
            report(operation: operation, done: endingIt ? RoomMenuWords.ended : RoomMenuWords.left)
            selection = nil
            await refresh()
            return nil
        } catch {
            report(error, operation: operation)
            return sentence(error)
        }
    }

    /// Set the room on screen's retention: no passphrase (ADR-028 K-11).
    func setRetention(_ seconds: UInt64) async -> Bool {
        let operation = "retention"
        let attempt = begin(operation)
        defer { end(attempt) }
        guard let id = roomOnScreen else { return false }
        do {
            try await client.setRetention(room: id, ttlSecs: seconds)
            report(operation: operation, done: Retention.set(seconds))
            return true
        } catch {
            report(error, operation: operation)
            return false
        }
    }

    private func invalidateRoomAnchorState(preservingSnapshot: Bool = false) {
        roomAnchorRead = UUID()
        roomAnchorAction = UUID()
        roomAnchorAuthority = nil
        roomAnchorAuthorityEpoch = nil
        roomAnchorAuthorityGeneration = nil
        // Retire every authority/action even when a same-identity read-only snapshot remains.
        if preservingSnapshot && roomAnchorSnapshotKnown {
            roomAnchorSnapshotEpoch = nil
            roomAnchorSnapshotGeneration = nil
            roomAnchorError = "Room configuration unavailable; showing last known configuration."
            roomAnchorReachError = "Identity reach unavailable; showing last known observation."
        } else {
            roomAnchorEntries = []
            roomAnchorReach = [:]
            roomAnchorReachError = nil
            roomAnchorError = nil
            roomAnchorSnapshotRoom = nil
            roomAnchorSnapshotNode = nil
            roomAnchorSnapshotEpoch = nil
            roomAnchorSnapshotGeneration = nil
        }
        roomAnchorLoading = false
        roomAnchorChanging = false
        if sheet == .roomAnchors { sheet = nil }
    }

    func loadRoomAnchorState() async {
        guard let room = roomOnScreen, ended == nil else { return }
        let generation = roomReadGeneration, epoch = nodeObservationEpoch, request = UUID()
        roomAnchorRead = request
        roomAnchorLoading = true
        defer { if roomAnchorRead == request { roomAnchorLoading = false } }
        @MainActor func current() -> Bool {
            !Task.isCancelled && roomAnchorRead == request && roomReadGeneration == generation
                && nodeObservationEpoch == epoch && roomOnScreen == room && ended == nil
        }
        do {
            let authority = try await client.roomAnchorAuthority(room: room)
            guard current() else { return }
            guard authority.room == room, authority.node == me else {
                throw VoxError.Failed(reason: "The room-anchor authority belongs to another room or node.")
            }
            roomAnchorAuthority = authority
            roomAnchorAuthorityEpoch = epoch
            roomAnchorAuthorityGeneration = generation
            let configuration = try await client.roomAnchorConfiguration(room: room)
            guard current() else { return }
            guard configuration.room == room, configuration.node == me else {
                throw VoxError.Failed(reason: "The anchor configuration belongs to another room or node.")
            }
            roomAnchorEntries = configuration.anchors
            roomAnchorSnapshotRoom = room
            roomAnchorSnapshotNode = me
            roomAnchorSnapshotEpoch = epoch
            roomAnchorSnapshotGeneration = generation
            roomAnchorError = nil
            // Reach is an identity-level observation across machine sources, not proof that
            // every address in this room's signed configuration is reachable.
            do {
                let inventory = try await client.anchors()
                guard current() else { return }
                roomAnchorReach = Dictionary(uniqueKeysWithValues: inventory.map { ($0.fingerprint, $0.reachText) })
                roomAnchorReachError = nil
            } catch {
                guard current() else { return }
                roomAnchorReachError = sentence(error)
            }
        } catch {
            guard current() else { return }
            roomAnchorAuthority = nil
            roomAnchorError = sentence(error)
        }
    }

    func openRoomAnchors() async {
        let room = roomOnScreen, generation = roomReadGeneration, epoch = nodeObservationEpoch
        roomAnchorAuthority = nil
        await loadRoomAnchorState()
        guard !Task.isCancelled, roomOnScreen == room, roomReadGeneration == generation,
              nodeObservationEpoch == epoch, ended == nil else { return }
        // Every member may inspect the configuration; only current admins may change it.
        sheet = .roomAnchors
    }

    /// Apply an explicitly kept pin or removal; only the held actor signs this room's change.
    @discardableResult
    func changeRoomAnchor(input: String? = nil, removing: String? = nil) async -> Bool {
        guard let room = roomOnScreen, ended == nil, !roomAnchorChanging, sheet == .roomAnchors,
              (input != nil) != (removing != nil) else { return false }
        let generation = roomReadGeneration, epoch = nodeObservationEpoch, request = UUID()
        let editor = sheetInstance
        roomAnchorAction = request
        roomAnchorChanging = true
        roomAnchorAuthority = nil
        roomAnchorError = nil
        defer { if roomAnchorAction == request { roomAnchorChanging = false } }
        @MainActor func current() -> Bool {
            !Task.isCancelled && sheet == .roomAnchors && sheetInstance == editor
                && roomAnchorAction == request && roomReadGeneration == generation
                && nodeObservationEpoch == epoch && roomOnScreen == room && ended == nil
        }
        do {
            let authority = try await client.roomAnchorAuthority(room: room)
            guard current() else { return false }
            guard authority.room == room, authority.node == me, authority.canManage else {
                throw VoxError.Failed(reason: "Only the room's creator or an admin can change its anchors.")
            }
            roomAnchorAuthority = authority
            roomAnchorAuthorityEpoch = epoch
            roomAnchorAuthorityGeneration = generation
            if let input {
                try await client.addRoomAnchorPinned(room: room, spec: input)
            } else if let removing {
                try await client.removeRoomAnchor(room: room, fingerprint: removing)
            }
            guard current() else { return false }
            await loadRoomAnchorState()
            guard current() else { return false }
            return true
        } catch {
            guard current() else { return false }
            roomAnchorAuthority = nil
            roomAnchorError = sentence(error)
            return false
        }
    }

    /// Separate room step policy and this node's effective limit, read together with who may
    /// change the room rule. Failures stay in the Retention sheet with a retry.
    func loadStepRetention() async {
        guard let id = roomOnScreen, !stepRetentionLoading else { return }
        let generation = roomReadGeneration
        let token = UUID()
        stepRetentionRead = token
        stepRetentionLoading = true
        defer { if stepRetentionRead == token { stepRetentionLoading = false } }
        do {
            let identity = me
            let (value, admins) = try await AppRequest.run("Reading Session step retention") { [client] in
                let value = try await client.stepRetention(room: id)
                let admin = try await client.isAdmin(room: id, member: identity)
                return (value, admin)
            }
            guard !Task.isCancelled, roomReadGeneration == generation, ended == nil,
                  roomOnScreen == id, stepRetentionRead == token else { return }
            stepRetention = value
            stepRetentionAdmin = admins
            stepRetentionError = nil
        } catch {
            guard !Task.isCancelled, roomReadGeneration == generation, ended == nil,
                  roomOnScreen == id, stepRetentionRead == token else { return }
            stepRetentionError = sentence(error)
        }
    }

    func setStepRetention(_ seconds: UInt64) async -> Bool {
        guard let id = roomOnScreen else { return false }
        let operation = "step-retention"
        let attempt = begin(operation)
        defer { end(attempt) }
        do {
            try await AppRequest.run("Setting Session step retention") { [client] in
                try await client.setStepRetention(room: id, seconds: seconds)
            }
            guard roomOnScreen == id else { return true }
            // A read started before the setter must not overwrite the new rule.
            stepRetentionRead = UUID()
            stepRetentionLoading = false
            await loadStepRetention()
            report(operation: operation, done: Retention.stepSet(seconds, admin: stepRetentionAdmin))
            return true
        } catch {
            report(error, operation: operation)
            return false
        }
    }

    /// Rename the room on screen: its one name, as every member sees it (ADR-028 R-1). Only its
    /// creator or an admin may; the node's refusal is said as it comes. No passphrase (K-11).
    func renameRoom(to name: String) async -> Bool {
        let operation = "rename"
        let attempt = begin(operation)
        defer { end(attempt) }
        guard let id = roomOnScreen else { return false }
        do {
            let entry = try await client.renameRoom(room: id, name: name)
            report(
                operation: operation,
                done: RoomMenuWords.renamed(name, entry: entry))
            await refresh()
            return true
        } catch {
            report(error, operation: operation)
            return false
        }
    }

    /// The decision record as last read, newest first (M-18).
    @Published var decisionEvents: [DecisionEvent] = []

    /// This node's decision record, newest first (M-18).
    func decisions() async -> [DecisionEvent] {
        do {
            return try await client.decisions()
        } catch {
            reportBackground(error)
            return []
        }
    }

    /// Bind an ending permission read to the same room and acting node throughout.
    func canEndRoom(_ room: String) async throws -> Bool {
        let epoch = nodeObservationEpoch, actor = me, generation = roomReadGeneration, editor = sheetInstance
        guard roomOnScreen == room, sheet == .end, ended == nil else {
            throw VoxError.Failed(reason: "The room to end is no longer selected.")
        }
        let admin = try await client.isAdmin(room: room, member: actor)
        guard !Task.isCancelled, nodeObservationEpoch == epoch, me == actor,
              roomReadGeneration == generation, roomOnScreen == room, sheet == .end, sheetInstance == editor, ended == nil else {
            throw VoxError.Failed(reason: "The room or acting node changed while checking who may end it.")
        }
        return admin
    }

    /// A late ending reply must never clear a newer room or close a replacement sheet.
    func endRoomFromSheet(_ room: String) async -> String? {
        let epoch = nodeObservationEpoch, actor = me, generation = roomReadGeneration, editor = sheetInstance
        let operation = "end-room", attempt = begin("end-room")
        defer { end(attempt) }
        func current() -> Bool {
            !Task.isCancelled && nodeObservationEpoch == epoch && me == actor
                && roomReadGeneration == generation && roomOnScreen == room
                && sheet == .end && sheetInstance == editor && ended == nil
        }
        guard current() else { return nil }
        do {
            guard try await canEndRoom(room) else {
                return RoomMenuWords.endRefused
            }
            guard current() else { return nil }
            try await client.end(room: room)
            guard current() else { return nil }
            report(operation: operation, done: RoomMenuWords.ended)
            sheet = nil
            select(nil)
            await refresh()
            return nil
        } catch {
            guard current() else { return nil }
            report(error, operation: operation)
            return sentence(error)
        }
    }

    /// One active admin page, with its creator separately identified.
    func adminsPage(after: String? = nil, revision: UInt64? = nil) async -> RoomAdmins? {
        guard let id = roomOnScreen else { return nil }
        do { return try await client.adminsPage(room: id, after: after, revision: revision) }
        catch { report(error, operation: "admins"); return nil }
    }

    /// Make a member an admin of the room on screen, or take it back.
    func setAdmin(_ member: String, _ admin: Bool) async {
        let operation = "admins"
        let attempt = begin(operation)
        defer { end(attempt) }
        guard let id = roomOnScreen else { return }
        do {
            try await client.setAdmin(room: id, member: member, admin: admin)
            report(operation: operation, done: RoomMenuWords.admin(admin))
        } catch {
            report(error, operation: operation)
        }
    }

    /// Copy the selected service's address (⌘⇧C): its canonical form, which works pasted on any
    /// member's machine (ADR-028 S-1, S-3), said by its readable one.
    func copyServiceCommand() {
        let operation = "copy"
        let attempt = begin(operation)
        defer { end(attempt) }
        guard let service = selectedService else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(service.canonical, forType: .string)
        report(operation: operation, done: "Copied the address of \(service.address).")
    }

    /// Copy a service's whole address: its canonical form, which works pasted on any member's
    /// machine (S-1, S-3), said by its readable one (G3).
    func copyAddress(of service: SharedService) {
        let operation = "copy"
        let attempt = begin(operation)
        defer { end(attempt) }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(service.canonical, forType: .string)
        report(operation: operation, done: "Copied the address of \(service.address).")
    }

    /// Copy a service's command, as given: with the canonical address (S-3).
    func copyCommand(_ command: String) {
        let operation = "copy"
        let attempt = begin(operation)
        defer { end(attempt) }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(command, forType: .string)
        report(operation: operation, done: "Copied: \(command)")
    }

    /// A room's services, as the daemon lists them.
    func services(of room: String, after: ServiceCursor? = nil, revision: UInt64? = nil) async throws -> RoomServices {
        try await client.servicesPage(room: room, after: after, revision: revision)
    }

    /// Replace selected governance pages. A stale cursor keeps the last good view visible.
    func readGovernancePages(first: Bool = false, nextServices: Bool = false, olderNotices: Bool = false) async {
        guard let room = roomOnScreen else { return }
        let generation = roomReadGeneration
        let token = UUID()
        governanceRead = token
        let serviceCursor = first ? nil : (nextServices ? roomServicesNext : roomServicesCursor)
        let noticeCursor = first ? nil : (olderNotices ? noticesBefore : noticesCursor)
        do {
            let services = try await client.servicesPage(room: room, after: serviceCursor,
                revision: serviceCursor == nil ? nil : roomServicesRevision)
            let done = try await client.noticesPage(room: room, before: noticeCursor,
                revision: noticeCursor == nil ? nil : noticesRevision)
            guard governanceRead == token, roomReadGeneration == generation, roomOnScreen == room, !Task.isCancelled else { return }
            roomServices = services.shared
            roomOffered = services.offered.map(\.tag)
            roomServicesCursor = serviceCursor
            roomServicesNext = services.next
            roomServicesRevision = services.revision
            notices = done.rows
            noticesCursor = noticeCursor
            noticesBefore = done.before
            noticesRevision = done.revision
            governancePageError = nil
        } catch {
            guard governanceRead == token, roomReadGeneration == generation, roomOnScreen == room else { return }
            governancePageError = sentence(error)
        }
    }

    /// A room's members.
    func rosterOf(_ room: String) async throws -> [Member] {
        try await client.roster(room: room)
    }

    /// The keyring as the node gives it now. While it applies a new computer trust revision the
    /// node says so instead of giving a list, and that refusal is what the caller shows.
    func currentKeyring() async throws -> [TrustedNode] {
        try await client.trustList()
    }

    /// What listens on this Mac, as one-step sharing lists it (S-4).
    func listeningHere() async throws -> ListeningServices {
        try await client.listening()
    }

    /// What sharing the service on `port` would do, said before it is shared (S-4).
    func previewShare(port: UInt16, udp: Bool) async throws -> ServicePreview {
        try await client.servicePreview(port: port, udp: udp)
    }

    /// Share `local` in `room` as `tag`; nil when shared, else the daemon's sentence.
    func shareService(room: String, tag: String, local: String) async -> String? {
        let operation = "share"
        let attempt = begin(operation)
        defer { end(attempt) }
        do {
            try await client.serviceAdd(room: room, tag: tag, local: local)
            report(operation: operation, done: "Shared \(tag) (\(local)).")
            return nil
        } catch {
            report(error, operation: operation)
            return sentence(error)
        }
    }

    /// Stop sharing `tag` in `room`.
    func stopService(room: String, tag: String) async {
        let operation = "stop-share"
        let attempt = begin(operation)
        defer { end(attempt) }
        do {
            try await client.serviceRemove(room: room, tag: tag)
            report(operation: operation, done: "Stopped sharing \(tag).")
        } catch {
            report(error, operation: operation)
        }
    }

    /// Share the file or folder at `url` in the room on screen, addressed to `to` (members'
    /// fingerprints; none: the room) with `note`, in one message (ADR-028 F-1). Whether it was.
    func attach(_ url: URL, to: [String], note: String, urgent: Bool = false) async -> Bool {
        let operation = "attach"
        let attempt = begin(operation)
        defer { end(attempt) }
        guard case let .room(id) = selection else { return false }
        do {
            _ = try await client.share(room: id, path: url.path, to: to, note: note, re: "",
                                       urgent: urgent, count: 0, forSecs: 0)
            report(operation: operation, done: "Shared \(url.lastPathComponent).")
            return true
        } catch {
            report(error, operation: operation)
            return false
        }
    }

    /// Notify a returned composer when an older view's send completes, without publishing
    /// every keystroke through the whole node model. A later draft or urgency edit stays.
    func clearSentDraft(in room: String, text: UUID, urgency: UUID) {
        let clearText = roomDrafts[room]?.textRevision == text
        let clearUrgency = roomDrafts[room]?.urgencyRevision == urgency
        guard clearText || clearUrgency else { return }
        objectWillChange.send()
        if clearText { roomDrafts[room]?.text = "" }
        if clearUrgency { roomDrafts[room]?.urgent = false }
    }

    /// The composer captures the same actor/attachment/room lifetime it is showing. A queued
    /// button task must not reinterpret its draft after selection, reconnect, or room replacement.
    var roomPostContext: String {
        "\(me)/\(roomOnScreen ?? "")/\(nodeObservationEpoch)/\(roomReadGeneration)/\(roomInstance?.base64EncodedString() ?? "")"
    }

    /// Post `text` to the captured room; whether the node took it.
    @discardableResult
    func post(_ text: String, in room: String, context: String,
              to: [String] = [], urgent: Bool = false, re: String = "") async -> Bool {
        let operation = "post"
        let attempt = begin(operation)
        defer { end(attempt) }
        guard roomOnScreen == room, let instance = roomInstance, roomPostContext == context, !showingSession,
              ended == nil, daemonReachable, !Task.isCancelled else {
            report(VoxError.Failed(reason: "The room or node changed before sending. Your draft is kept."), operation: operation)
            return false
        }
        do {
            try await client.postAt(room: room, node: me, instance: instance,
                                    text: text, to: to, re: re, urgent: urgent)
            report(operation: operation, done: "Sent the message.")
            return true
        } catch {
            report(error, operation: operation)
            return false
        }
    }

    // ---- what an operation came to (P6) ------------------------------------------------------

    /// Start an operation: what the last one came to is cleared, so a result is never left over
    /// from another (P6).
    private func begin(_ operation: String) -> UUID {
        let id = UUID()
        activeOperations[id] = operation
        outcomes[operation] = nil
        outcome = nil
        return id
    }

    private func end(_ id: UUID) { activeOperations[id] = nil }

    /// Why `operation` was not done, or may not have been: what its own sheet shows, and nothing
    /// another operation left (P6).
    func failure(of operation: String) -> Outcome? {
        outcomes[operation].flatMap { $0.kind != .done ? $0 : nil }
    }

    /// Take the outcome down: the status bar's dismiss, and a sheet that opens afresh.
    func clearOutcome(of operation: String? = nil) {
        if let operation { outcomes[operation] = nil } else { outcomes = [:] }
        if operation == nil || outcome?.operation == operation { outcome = nil }
    }

    /// The operation under way was done.
    private func report(operation: String, done words: String) {
        let result = Outcome(operation: operation, kind: .done, words: words)
        outcomes[operation] = result
        outcome = result
    }

    /// The operation under way was refused, or whether it was done is not known: the daemon's
    /// sentence, never a type's name (M-7).
    private func report(_ error: Error, operation: String) {
        let result = Outcome(operation: operation, kind: Outcome.kind(of: error), words: sentence(error))
        outcomes[operation] = result
        outcome = result
    }

    /// Something the app does on its own failed (a refresh, a read): said in the status bar, but
    /// never over what a person's own operation came to.
    private func reportBackground(_ error: Error) {
        guard outcome == nil || outcome?.operation == "" else { return }
        let connectivity: Bool
        switch error {
        case VoxError.Unreachable(_), VoxError.ReadInterrupted(_): connectivity = true
        default: connectivity = false
        }
        outcome = Outcome(operation: "", kind: Outcome.kind(of: error), words: sentence(error),
                          backgroundConnectivity: connectivity)
    }

    // ---- what the node says -------------------------------------------------------------------

    /// The messages drawn on screen are read (R-6): the node is told, as the TUI tells it what it
    /// draws, once each, in batches. This node's own, and those not received yet, are not.
    func drawn(_ message: RoomMessage, in room: String) {
        if readMarkEpoch != nodeObservationEpoch {
            // Let a prior actor's in-flight request settle before admitting another batch.
            guard flushing == nil else { return }
            marked.removeAll()
            markedOrder.removeAll()
            unmarked.removeAll()
            readRoomOrder.removeAll()
            pendingReadIDs.removeAll()
            readMarkEpoch = nodeObservationEpoch
        }
        guard case .room(room) = selection, byID[message.id] != nil,
              ReadRule.marks(message, me: me), let instance = roomInstance else { return }
        let context = ReadContext(room: room, actor: me, instance: instance)
        let mark = ReadMark(context: context, id: message.id)
        guard !marked.contains(mark), !pendingReadIDs.contains(mark) else { return }
        // Backpressure leaves the row unread. A later visible-row pass retries it;
        // no unread badge is decremented and no successful mark is claimed here.
        guard pendingReadIDs.count < Self.pendingReadLimit else { return }
        pendingReadIDs.insert(mark)
        if unmarked[context] == nil { readRoomOrder.append(context) }
        unmarked[context, default: []].append(mark)
        guard flushing == nil else { return }
        let epoch = nodeObservationEpoch
        flushing = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 300_000_000)
            guard let self else { return }
            defer {
                self.flushing = nil
                if epoch != self.nodeObservationEpoch {
                    self.unmarked.removeAll()
                    self.readRoomOrder.removeAll()
                    self.pendingReadIDs.removeAll()
                }
            }
            // One worker, including its awaited acknowledgement. IDs in flight retain
            // their slots in the shared 1024 budget, so a slow daemon cannot grow a backlog.
            while epoch == self.nodeObservationEpoch, !Task.isCancelled,
                  !self.readRoomOrder.isEmpty {
                let context = self.readRoomOrder.removeFirst()
                guard let pending = self.unmarked.removeValue(forKey: context) else { continue }
                let ids = Array(pending.prefix(Self.roomWindowLimit))
                if pending.count > ids.count {
                    self.unmarked[context] = Array(pending.dropFirst(ids.count))
                    self.readRoomOrder.append(context)
                }
                var acknowledged = false
                do {
                    try await self.client.markReadAt(room: context.room, node: context.actor,
                        instance: context.instance, ids: ids.map(\.id))
                    guard epoch == self.nodeObservationEpoch, !Task.isCancelled else { return }
                    for id in ids {
                        if self.marked.insert(id).inserted { self.markedOrder.append(id) }
                    }
                    while self.markedOrder.count > Self.recentReadLimit {
                        self.marked.remove(self.markedOrder.removeFirst())
                    }
                    acknowledged = true
                    self.scheduleUnread(context.room)
                    readLog.debug("marked read: \(ids.count) in \(context.room, privacy: .public)")
                } catch {
                    if epoch == self.nodeObservationEpoch && !Task.isCancelled {
                        self.reportBackground(error)
                    }
                }
                self.pendingReadIDs.subtract(ids)
                if acknowledged { self.readMarkRevision = UUID() }
            }
        }
    }

    /// Recent successful deduplication only. Evicted IDs may be marked again idempotently;
    /// durable read state belongs to the node, not this bounded client cache.
    @Published private(set) var readMarkRevision = UUID()
    private static let recentReadLimit = 1024
    private static let pendingReadLimit = 1024
    private var readMarkEpoch = UUID()
    private struct ReadContext: Hashable {
        let room: String
        let actor: String
        let instance: Data
    }
    private struct ReadMark: Hashable {
        let context: ReadContext
        let id: String
    }
    private var marked: Set<ReadMark> = []
    private var markedOrder: [ReadMark] = []
    private var pendingReadIDs: Set<ReadMark> = []
    private var unmarked: [ReadContext: [ReadMark]] = [:]
    private var readRoomOrder: [ReadContext] = []
    private var flushing: Task<Void, Never>?

    private func invalidateMemberRoles() {
        memberWorkRead = UUID()
        memberWork = nil
        memberWorkError = nil
        memberWorkLoading = false
        memberRolesRead = UUID()
        memberRoles = [:]
        memberRolesError = nil
        memberRolesLoading = false
    }

    /// The inspector owns this read separately from message loading and its watcher. One admin
    /// page identifies the creator and common cases; exact lookups cover only displayed members,
    /// never a collection of historical governance. A final revision check rejects mixed roles.
    func loadMemberRoles(_ room: String) async {
        guard roomOnScreen == room, let instance = roomInstance, ended == nil else { return }
        let request = UUID(), generation = roomReadGeneration, epoch = nodeObservationEpoch
        let targets = Set(members.map(\.id)).union([me])
        memberRolesRead = request
        memberRolesLoading = true
        defer { if memberRolesRead == request { memberRolesLoading = false } }
        func current() -> Bool {
            !Task.isCancelled && memberRolesRead == request && roomReadGeneration == generation
                && nodeObservationEpoch == epoch && roomOnScreen == room && roomInstance == instance
                && ended == nil && targets == Set(members.map(\.id)).union([me])
        }
        do {
            let first = try await client.adminsPage(room: room, after: nil, revision: nil)
            guard current() else { return }
            let admins = Set(first.members)
            var roles: [String: MemberRole] = [:]
            for fingerprint in targets.sorted() {
                if fingerprint == first.creator {
                    roles[fingerprint] = .creator
                } else if admins.contains(fingerprint) {
                    roles[fingerprint] = .admin
                } else if first.next == nil {
                    roles[fingerprint] = .member
                } else {
                    let admin = try await client.isAdmin(room: room, member: fingerprint)
                    guard current() else { return }
                    roles[fingerprint] = admin ? .admin : .member
                }
            }
            // Exact queries carry no revision themselves. Revalidate the same governance
            // revision before publishing their combined answer, including a creator change.
            let last = try await client.adminsPage(room: room, after: nil, revision: first.revision)
            guard current() else { return }
            guard last.revision == first.revision, last.creator == first.creator else {
                throw VoxError.Failed(reason: "Room roles changed while reading; trying again.")
            }
            memberRoles = roles
            memberRolesError = nil
        } catch {
            guard current() else { return }
            memberRoles = [:]
            memberRolesError = "Room roles unavailable: " + sentence(error)
        }
    }

    /// The panel keeps one daemon-folded page. Reopening, a changed room revision or a
    /// claim deadline recomputes it; navigation never accumulates previous board pages.
    func loadMemberWork(_ room: String, next: Bool = false, force: Bool = false) async {
        guard roomOnScreen == room, let instance = roomInstance, ended == nil,
              !memberWorkLoading else { return }
        let request = UUID(), generation = roomReadGeneration, epoch = nodeObservationEpoch
        memberWorkRead = request
        memberWorkLoading = true
        defer { if memberWorkRead == request { memberWorkLoading = false } }
        func current() -> Bool {
            !Task.isCancelled && memberWorkRead == request && roomReadGeneration == generation
                && nodeObservationEpoch == epoch && roomOnScreen == room && roomInstance == instance && ended == nil
        }
        do {
            if !force && !next, let page = memberWork, memberWorkError == nil {
                let revision = try await client.roomDisplayRevision(room: room)
                guard current() else { return }
                if revision == page.revision && Date().timeIntervalSince1970 * 1000 < Double(page.refreshAt) { return }
            }
            let after = next ? memberWork?.next : nil
            if next && after == nil { return }
            let page = try await client.memberWorkPage(room: room, after: after)
            guard current(), page.node == me, page.instance == instance else { return }
            memberWork = page
            memberWorkError = nil
        } catch {
            guard current() else { return }
            // Last known rows remain visibly stale until an authoritative replacement succeeds.
            memberWorkError = "Room work unavailable; displayed work may be stale: " + sentence(error)
        }
    }

    /// The members of `room` other than this node, with the trust each has here.
    private func memberRows(_ room: String) async throws -> (rows: [MemberRow], trustsMe: Set<String>, presented: [String: String], instance: Data, failure: String) {
        let observation = try await client.roomMemberObservation(room: room)
        let roster = observation.members
        let keyring = Dictionary(trusted.map { ($0.fingerprint, $0.drive) }) { $1 }
        let back = Set(observation.inbound)
        // Their trust in this node, whether or not this node trusts them (D4): both directions.
        let displayNames = roster.map { m in (m.fingerprint, m.name.isEmpty ? m.presentedName : m.name) }
        let rows = roster.filter { $0.fingerprint != me }.map { m in
            let trust = Trust.of(inKeyring: keyring[m.fingerprint] != nil,
                                 trustsYou: back.contains(m.fingerprint))
            let rawName = m.name.isEmpty ? m.presentedName : m.name
            let clash = clashingAlias(others: displayNames.filter { $0.0 != m.fingerprint }.map { $0.1 }, alias: rawName) != nil
            let shown = rawName.isEmpty ? String(m.fingerprint.prefix(12)) : rawName + (clash ? "#" + m.fingerprint.prefix(6) : "")
            return MemberRow(id: m.fingerprint,
                             name: m.name.isEmpty && !m.presentedName.isEmpty ? "\(shown) · \(m.fingerprint.prefix(12))" : shown,
                             trust: trust, drive: keyring[m.fingerprint] ?? false,
                             trustsYou: back.contains(m.fingerprint),
                             keyWaits: m.keyWaits,
                             softwareRelease: m.softwareRelease,
                             softwareHistoryProtocol: m.softwareHistoryProtocol,
                             softwareClaimRules: m.softwareClaimRules,
                             softwareObservationSupported: m.softwareObservationSupported,
                             softwareWarning: m.softwareWarning)
        }
        return (rows, back, Dictionary(uniqueKeysWithValues: roster.filter { !$0.presentedName.isEmpty }
            .map { ($0.fingerprint, $0.presentedName) }), observation.instance, observation.failure)
    }

    /// General and the independent thread window are the only consumers of these file maps.
    /// Session files carry their verified local path in their bounded activity entries.
    private var displayedFileIDs: Set<String> {
        Set((messages + threadReplies + [threadRootMessage].compactMap { $0 })
            .filter { $0.file != nil }.map(\.id))
    }

    private var displayedFooterIDs: Set<String> {
        Set((messages + threadReplies + [threadRootMessage].compactMap { $0 })
            .filter { $0.author == me && !$0.owed }.map(\.id))
    }

    private func retireFileFactsOutsideWindows() {
        let held = displayedFileIDs
        pulled = pulled.filter { held.contains($0.key) }
        pulling = pulling.filter { held.contains($0.key) }
        let own = displayedFooterIDs
        messageFooters = messageFooters.filter { own.contains($0.key) }
        messageFooterErrors = messageFooterErrors.filter { own.contains($0.key) }
        footerCursors = footerCursors.filter { own.contains($0.key) }
        readBy = readBy.filter { own.contains($0.key) }
        whereabouts = whereabouts.filter { own.contains($0.key) }
        pulledBy = pulledBy.filter { own.contains($0.key) }
    }

    func hasRecipientNavigation(_ id: String) -> Bool {
        messageFooters[id]?.readAfter != nil || messageFooters[id]?.pulledAfter != nil
            || footerIsPaged(id) || messageFooterErrors[id] != nil
    }

    func footerIsPaged(_ id: String) -> Bool {
        footerCursors[id]?.read != nil || footerCursors[id]?.pulled != nil
    }

    func moreMessageReaders(_ id: String) async {
        guard !messageFootersLoading, displayedFooterIDs.contains(id),
              let next = messageFooters[id]?.readAfter, let room = roomOnScreen else { return }
        footerCursors[id, default: FooterCursor()].read = next
        await refreshMessageFooters(room)
    }

    func moreMessageDownloads(_ id: String) async {
        guard !messageFootersLoading, displayedFooterIDs.contains(id),
              let next = messageFooters[id]?.pulledAfter, let room = roomOnScreen else { return }
        footerCursors[id, default: FooterCursor()].pulled = next
        await refreshMessageFooters(room)
    }

    func firstMessageRecipients(_ id: String) async {
        guard !messageFootersLoading, displayedFooterIDs.contains(id), let room = roomOnScreen else { return }
        footerCursors[id] = nil
        await refreshMessageFooters(room)
    }

    private func firstFooterRows(_ room: String, instance: Data, ids: [String],
                                 current: () -> Bool) async throws -> [MessageFooter] {
        guard !ids.isEmpty else { return [] }
        do {
            let result = try await client.messageFooters(room: room, node: me,
                instance: instance, entries: ids)
            guard current() else { throw CancellationError() }
            guard result.instance == instance, result.rows.count == ids.count,
                  Set(result.rows.map(\.id)) == Set(ids) else {
                throw VoxError.Failed(reason: "The message footer selection did not match its saved room or messages.")
            }
            return result.rows
        } catch {
            guard current() else { throw CancellationError() }
            guard ids.count > 1, case let VoxError.Failed(reason) = error,
                  reason == "Message footer names exceed 128 KiB. Select fewer messages." else { throw error }
            let middle = ids.count / 2
            let left = try await firstFooterRows(room, instance: instance,
                ids: Array(ids[..<middle]), current: current)
            let right = try await firstFooterRows(room, instance: instance,
                ids: Array(ids[middle...]), current: current)
            return left + right
        }
    }

    /// Keep one recipient page per held own message. Exact old-message projections and
    /// pagination live in the daemon; no room-wide snapshot or recipient union is retained.
    func refreshMessageFooters(_ room: String) async {
        guard roomOnScreen == room, ended == nil, !messageFootersLoading,
              let instance = roomInstance ?? threadInstance else { return }
        let ids = displayedFooterIDs, cursors = footerCursors
        let epoch = nodeObservationEpoch, generation = roomReadGeneration, request = UUID()
        footerRead = request
        messageFootersLoading = true
        func current() -> Bool {
            !Task.isCancelled && epoch == nodeObservationEpoch && generation == roomReadGeneration
                && roomOnScreen == room && ended == nil && footerRead == request
                && ids == displayedFooterIDs && cursors == footerCursors
                && (roomInstance ?? threadInstance) == instance
        }
        defer { if footerRead == request { messageFootersLoading = false } }
        do {
            var rows: [MessageFooter] = []
            let first = ids.filter { !footerIsPaged($0) }.sorted()
            for offset in stride(from: 0, to: first.count, by: 128) {
                guard current() else { return }
                rows += try await firstFooterRows(room, instance: instance,
                    ids: Array(first[offset..<min(offset + 128, first.count)]), current: current)
            }
            for id in ids.filter({ footerIsPaged($0) }).sorted() {
                guard current() else { return }
                let cursor = cursors[id] ?? FooterCursor()
                let result = try await client.messageFooterPage(room: room, node: me,
                    instance: instance, entry: id, readAfter: cursor.read, pulledAfter: cursor.pulled)
                guard current() else { return }
                guard result.instance == instance, result.rows.count == 1, result.rows.first?.id == id else {
                    throw VoxError.Failed(reason: "The recipient page did not match its saved room or message.")
                }
                rows += result.rows
            }
            guard current() else { return }
            let visible = rows.filter(\.present)
            messageFooters = Dictionary(uniqueKeysWithValues: visible.map { ($0.id, $0) })
            readBy = Dictionary(uniqueKeysWithValues: visible.map { ($0.id, $0.readBy) })
            whereabouts = Dictionary(uniqueKeysWithValues: visible.map { ($0.id, $0.whereabouts) })
            pulledBy = Dictionary(uniqueKeysWithValues: visible.map { ($0.id, $0.pulledBy) })
            messageFooterErrors = [:]
            let present = Set(visible.map(\.id))
            footerCursors = footerCursors.filter { present.contains($0.key) }
        } catch {
            guard current() else { return }
            messageFooters = [:]; readBy = [:]; whereabouts = [:]; pulledBy = [:]
            messageFooterErrors = Dictionary(uniqueKeysWithValues: ids.map { ($0, sentence(error)) })
            reportBackground(error)
        }
    }

    private func displayedFileFacts(_ room: String, ids: Set<String>) async throws
        -> (copies: [PulledFile], states: [OfferPull]) {
        let ordered = ids.sorted()
        var copies: [PulledFile] = []
        var states: [OfferPull] = []
        for offset in stride(from: 0, to: ordered.count, by: 64) {
            try Task.checkCancellation()
            let batch = Array(ordered[offset..<min(offset + 64, ordered.count)])
            copies += try await client.pulledFor(room: room, entries: batch)
            states += try await client.pullStatesFor(room: room, entries: batch)
        }
        return (copies, states)
    }

    /// The room on screen, read again every few seconds while it is there, each part published
    /// only when it changed: who has read this node's messages (read records arrive with the
    /// room's syncs and draw nothing of their own), the pulled copies, the services
    /// shared, and the members with their trust (one who joins while the room is on screen).
    private struct WatchScope: Equatable {
        let room: String
        let generation: UUID
        let epoch: UUID
    }
    private var watchScope: WatchScope?

    private func watchReads(_ room: String) {
        let scope = WatchScope(room: room, generation: roomReadGeneration, epoch: nodeObservationEpoch)
        if watchScope == scope, watching?.isCancelled == false { return }
        watchScope = scope

        watching?.cancel()
        let generation = roomReadGeneration
        watching = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 2_000_000_000)
                guard !Task.isCancelled, let self, self.roomReadGeneration == generation, self.nodeObservationEpoch == scope.epoch,
                      self.selection == .room(room), self.ended == nil else { return }
                self.scheduleMemberPlatformRead(room)
                await self.refreshMessageFooters(room)
                let fileIDs = self.displayedFileIDs
                let fileFacts = try? await self.displayedFileFacts(room, ids: fileIDs)
                let rosterReadRevision = self.rosterRevision
                var publishedOwner: RosterOwner?
                do {
                    #if VOX_PROOF_STUB_SERVICES
                    await self.proofRosterGate("before-watch")
                    #endif
                    let rows = try await self.memberRows(room)
                    #if VOX_PROOF_STUB_SERVICES
                    await self.proofRosterGate("watch")
                    #endif
                    let owner = RosterOwner(room: room, instance: rows.instance, generation: generation, epoch: scope.epoch)
                    if self.commitRoster(rows, owner: owner, revision: rosterReadRevision, watcher: true) {
                        if rows.failure.isEmpty { publishedOwner = owner }
                    } else {
                        #if VOX_PROOF_STUB_SERVICES
                        self.proofRosterPublished("rejected-watch")
                        #endif
                    }
                } catch {
                    self.rosterFailure(error, room: room, generation: generation, epoch: scope.epoch,
                                       revision: rosterReadRevision)
                }
                let kept = try? await self.client.retention(room: room)
                let keptSecs = try? await self.client.retentionSecs(room: room)
                await self.readGovernancePages()
                guard !Task.isCancelled, self.roomReadGeneration == generation, self.nodeObservationEpoch == scope.epoch,
                      self.selection == .room(room), self.ended == nil else { return }
                if let kept, kept != self.retention { self.retention = kept }
                if let keptSecs, keptSecs != self.retentionSecs { self.retentionSecs = keptSecs }
                await self.loadStepRetention()
                guard !Task.isCancelled, self.roomReadGeneration == generation, self.nodeObservationEpoch == scope.epoch,
                      self.selection == .room(room), self.ended == nil else { return }
                await self.loadRoomAnchorState()
                guard !Task.isCancelled, self.roomReadGeneration == generation, self.nodeObservationEpoch == scope.epoch,
                      self.selection == .room(room), self.ended == nil else { return }
                await self.refreshSessionMetadata()
                guard !Task.isCancelled, self.roomReadGeneration == generation, self.nodeObservationEpoch == scope.epoch,
                      self.selection == .room(room), self.ended == nil else { return }
                // A failed exact lookup keeps the selected descriptor unavailable even if
                // the bounded tab pages recover. Retry only that missing metadata here;
                // transcript reload remains the person's explicit action.
                if self.showingSession && self.shownSession == nil {
                    await self.readSelectedSessionMetadata()
                    guard !Task.isCancelled, self.roomReadGeneration == generation, self.nodeObservationEpoch == scope.epoch,
                          self.selection == .room(room), self.ended == nil else { return }
                }
                self.scheduleSessionPauseRead()
                self.scheduleSessionAttentionRead()
                let visibleFiles = self.displayedFileIDs
                if visibleFiles == fileIDs, let copies = fileFacts?.copies {
                    let now = Dictionary(copies.filter { visibleFiles.contains($0.entry) }
                        .map { ($0.entry, $0.path) }) { $1 }
                    if now != self.pulled { self.pulled = now }
                }
                if visibleFiles == fileIDs, let states = fileFacts?.states {
                    let now = Dictionary(states.filter { visibleFiles.contains($0.entry) }
                        .map { ($0.entry, $0.state) }) { $1 }
                    if now != self.pulling { self.pulling = now }
                }
                self.scheduleThreadRefresh()
                await self.refreshJoinCaptions(room)
                #if VOX_PROOF_STUB_SERVICES
                if !Task.isCancelled, let publishedOwner, self.rosterOwner == publishedOwner,
                   self.roomReadGeneration == generation, self.nodeObservationEpoch == scope.epoch,
                   self.selection == .room(room), self.ended == nil {
                    self.proofRosterPublished("watch")
                }
                #endif
            }
        }
    }

    private var joinCaptionRead = UUID()

    /// Re-derive the existing membership line. A refused or interrupted private read must
    /// remove its old directory, rather than leaving a once-authorized caption on screen.
    private func refreshJoinCaptions(_ room: String) async {
        let token = UUID(), generation = roomReadGeneration, epoch = nodeObservationEpoch
        let owner = rosterOwner
        joinCaptionRead = token
        for fingerprint in joins.map(\.fingerprint) {
            let said = try? await client.joinSaid(room: room, member: fingerprint)
            #if VOX_PROOF_STUB_SERVICES
            await proofRosterGate("caption")
            #endif
            guard !Task.isCancelled, token == joinCaptionRead, generation == roomReadGeneration,
                  epoch == nodeObservationEpoch, rosterOwner == owner, roomOnScreen == room, ended == nil else {
                #if VOX_PROOF_STUB_SERVICES
                proofRosterPublished("rejected-caption")
                #endif
                return
            }
            guard let i = joins.firstIndex(where: { $0.fingerprint == fingerprint }) else { continue }
            let current = "Observed in this room: " + (said ?? "\(nodeName(fingerprint)) joined.")
            if joins[i].said != current { joins[i].said = current }
        }
    }

    private func clearPrivateJoinCaptions() {
        joinCaptionRead = UUID()
        for i in joins.indices { joins[i].said = "Observed in this room: \(nodeName(joins[i].fingerprint)) joined." }
    }

    fileprivate func arrived(_ message: RoomMessage, in room: String, instance: Data,
                             epoch: UUID, actor: String) async -> Bool {
        guard acceptsObservation(epoch, actor: actor),
              acceptsArrivalInstance(instance, room: room) else { return false }
        if !rooms.contains(where: { $0.id == room }) { await refresh() }
        // Refresh can suspend while selection, observation or the saved-room instance
        // changes. Revalidate immediately before the first preview/body/notification write.
        guard acceptsObservation(epoch, actor: actor),
              acceptsArrivalInstance(instance, room: room),
              rooms.contains(where: { $0.id == room }) else { return false }
        // Looked at: the room's own timeline (General or All) on screen in a window in front of
        // the person, following its newest message, so this one is drawn in view as it lands. A
        // room chosen but with a Session shown, scrolled up, or behind another window is not.
        let focused = lookingAt == room
        // A message the person is not looking at is notified: never this node's own, nor
        // coordination traffic, nor one whose body has not arrived.
        if notifies && !focused && message.author != me && message.level != .coordination
            && !message.owed {
            let name = rooms.first { $0.id == room }?.name ?? String(room.prefix(12))
            notifier.post(message, room: room, roomName: name, me: me)
        }
        // The room's row previews it.
        if message.isConversation {
            previewArrivals[room, default: 0] += 1
            if let i = rooms.firstIndex(where: { $0.id == room }),
               message.createdMillis >= rooms[i].last?.millis ?? 0 {
                let preview = Preview(message, me: me)
                if rooms[i].last != preview { rooms[i].last = preview }
            }
        }
        if case .room(room) = selection, !roomReloadNeeded, !showingSession {
            // Ask for the captured view's bounded page instead of appending a generic event
            // that may be a thread reply or a message belonging to another raw tag.
            if !timelineFollowingNewest {
                switch showing {
                case .general:
                    if message.thread.isEmpty { roomHasNewer = true }
                case .tag(let key, _):
                    if message.tagSelectors.contains(where: { $0.key == key }) { roomHasNewer = true }
                case .session: break
                }
            }
            await readNewOnScreen()
            guard acceptsObservation(epoch, actor: actor), acceptsArrivalInstance(instance, room: room),
                  rooms.contains(where: { $0.id == room }) else { return false }
            scheduleThreadRefresh()
        }
        // Unread until drawn in view (this node's own never are), the room on screen too.
        guard message.author != me else { return true }
        count(message, in: room)
        return true
    }

    /// The room whose own timeline is in view and following its newest message, in a window in
    /// front of the person, as RoomView last said; nil otherwise. A message arriving there is
    /// seen as it lands, so it is not notified.
    var lookingAt: String?

    /// The node said something other than a new message: the room list and each open room's
    /// preview are read again, and so is each open room's unread, which a removal can lower with
    /// no message arriving (ADR-053 MP-11: the node says `Synced` with nothing applied).
    fileprivate func noticed(_ text: String) async {
        await refresh()
        await reconcileUnread()
    }

    fileprivate enum ObservationStop {
        case ended
        case detached
        case roomChanged
    }

    fileprivate func stopped(_ reason: ObservationStop) async {
        observationNeedsRestart = true
        waitingLedger = nil
        nodeObservationEpoch = UUID()
        roomReadGeneration = UUID()
        invalidateRoomAnchorState(preservingSnapshot: true)
        rejectedRoomMark = nil
        // A transport end invalidates the authority of the selected room, but not the bounded
        // ordinary-room snapshot the person was already reading. Session bodies require current
        // drive authorization, so they are withheld until reconnect checks that exact Session.
        // The room's actions remain unavailable until its page and inspector replace the snapshot
        // together. A confirmed detach/lock releases the rest after the node state is known.
        if case .room = selection {
            let snapshot = showingSession ? [] : messages
            releaseHistoryViews()
            messages = snapshot
        }
        // Observer termination describes communication, not the daemon's node verdict.
        switch reason {
        case .ended:
            ended = "Node observation ended. Checking its state."
            daemonReachable = false
            daemonFailure = ended
        case .roomChanged:
            ended = "The saved room changed. Refreshing its history and observation."
        case .detached:
            // This case comes only from the daemon's typed NodeDetached frame.
            ended = "Node \(node) is unavailable."
            daemonReachable = true
            daemonFailure = nil
            releaseHistoryViews()
            peers = 0
        }
        machineStateKnown = false
        // Resubscribing aborts the old Rust observer, which is awaiting this callback.
        // Read readiness here; the existing follow loop (or an independent user action)
        // performs the pending restart and authoritative refresh outside that callback.
        await readFacts(restartObservation: false)
    }

    /// Recoverable history is reloaded from the node after leaving a view or losing its
    /// owner. Drafts are user working state and are preserved independently of these caches.
    private func releaseHistoryViews() {
        invalidateSessionPause()
        invalidateSessionAttention()
        invalidateMemberPlatforms()
        joinCaptionRead = UUID()
        joins = []
        invalidateMemberRoles()
        clearThreadState()
        messages = []
        roomOlder = 0
        roomBefore = nil
        roomInstance = nil
        roomHasNewer = false
        roomReloadNeeded = false
        roomOpened = false
        unreadFrom = nil
        unreadCount = 0
        sessionPages.clear()
        sessionWindowRevision = UUID()
        selectedEarlierRequest = nil
        selectedSessionMetadata = nil
        selectedSessionMetadataKnown = false
        sessionNote = nil
        sessionReloadNeeded = false
        sessionLoading = false
        messageFooters = [:]
        messageFooterErrors = [:]
        footerCursors = [:]
        footerRead = UUID()
        messageFootersLoading = false
        readBy = [:]
        whereabouts = [:]
        pulledBy = [:]
        pulled = [:]
    }

    /// Resume the same window after its owner has unlocked the node. Credentials and
    /// the unlock mutation belong to AppModel; this only restores observation. `restartFollow`:
    /// the follow loop is started again; never from a path that runs inside that loop, whose
    /// own task the restart would cancel (#1761).
    func resumeAfterUnlock(restartFollow: Bool = true,
                           currentOwner: @MainActor () -> Bool) async throws -> Bool {
        let epoch = nodeObservationEpoch
        guard currentOwner(), nodeObservationEpoch == epoch, !Task.isCancelled else { return false }
        let fresh = try await client.nodes()
        guard currentOwner(), nodeObservationEpoch == epoch, !Task.isCancelled else { return false }
        guard fresh.first(where: { $0.name == node })?.status == "Ready" else { return false }
        let view = try await client.view()
        guard currentOwner(), nodeObservationEpoch == epoch, !Task.isCancelled else { return false }
        try await client.subscribe(listener: Listener(model: self))
        guard currentOwner(), nodeObservationEpoch == epoch, !Task.isCancelled else { return false }
        nodes = fresh
        machineStateKnown = true
        daemonReachable = true
        daemonFailure = nil
        peers = Int(view.peers)
        keyring = view.keyring
        ended = nil
        // These install owned tasks synchronously; no old request can start them after
        // ownership has changed at an awaited boundary.
        if case let .room(room) = selection {
            roomReadGeneration = UUID()
            watching?.cancel()
            stepRetentionRead = UUID()
            stepRetentionLoading = false
            watchReads(room)
        }
        if restartFollow { follow() }
        return true
    }

    private func name(of room: RoomSummary) -> String {
        room.name.isEmpty ? String(room.id.prefix(12)) : room.name
    }
}

/// Each delivery is consumed on the main actor before FFI advances its durable arrival
/// cursor. The Rust observer releases its client lock across these awaited calls.
@MainActor
private final class Listener: ClientListener {
    private weak var model: NodeModel?
    private let epoch: UUID
    private let actor: String

    init(model: NodeModel) {
        self.model = model
        epoch = model.observationToken
        actor = model.me
    }

    private func current() -> NodeModel? {
        guard let model, model.acceptsObservation(epoch, actor: actor) else { return nil }
        return model
    }

    func onMessage(room: String, instance: Data, message: RoomMessage) async -> Bool {
        guard let model = current() else { return false }
        guard model.acceptsArrivalInstance(instance, room: room) else {
            await model.stopped(.roomChanged)
            return false
        }
        readLog.debug("follow: event message \(message.id, privacy: .public) in \(room, privacy: .public)")
        let consumed = await model.arrived(message, in: room, instance: instance,
                                           epoch: epoch, actor: actor)
        return consumed && current() != nil
    }

    func onNotice(text: String) async -> Bool {
        guard let model = current() else { return false }
        await model.noticed(text)
        return current() != nil
    }

    func onEnded(text: String) async {
        guard let model = current() else { return }
        await model.stopped(.ended)
    }

    func onDetached() async {
        guard let model = current() else { return }
        await model.stopped(.detached)
    }

    func onSessions(room: String) async -> Bool {
        guard let model = current() else { return false }
        model.sessionsSignalled(in: room)
        return current() != nil
    }
}

// A room's Sessions (ADR-029): read when one is shown, and again when the node says it changed.
extension NodeModel {
    /// One open page and one history page are retained, never the complete descriptor log. A
    /// page continuing after a Session that has left the listing (its node lost Drive, for the
    /// open tabs, or left the room) is refused as changed however often it is asked: the listing
    /// then starts over from its first pages, through the same fences, and replaces these rows.
    func refreshSessionMetadata() async {
        guard let room = roomOnScreen else { return }
        let epoch = nodeObservationEpoch, generation = roomReadGeneration, token = UUID()
        let liveAfter = sessionsOpenAfter, historyAfter = sessionsHistoryAfter
        sessionsMetadataRead = token
        sessionsMetadataLoading = true
        defer { if sessionsMetadataRead == token { sessionsMetadataLoading = false } }
        do {
            let live = try await client.sessionsOpenPage(room: room, after: liveAfter)
            let history = try await client.sessionsPage(room: room, after: historyAfter)
            guard token == sessionsMetadataRead, epoch == nodeObservationEpoch,
                  generation == roomReadGeneration, roomOnScreen == room else { return }
            sessions = live.sessions + history.sessions.filter { !$0.open }
            sessionsOpenNext = live.next
            sessionsHistoryNext = history.next
        } catch {
            guard token == sessionsMetadataRead, epoch == nodeObservationEpoch,
                  generation == roomReadGeneration, roomOnScreen == room else { return }
            if liveAfter != nil || historyAfter != nil, case let VoxError.Failed(reason) = error,
               reason == "the room's Sessions changed; refresh the listing" {
                sessionsOpenAfter = nil
                sessionsHistoryAfter = nil
                await refreshSessionMetadata()
                return
            }
            invalidateSessionPause()
            invalidateSessionAttention()
            reportBackground(error)
        }
    }

    func nextOpenSessions() async {
        guard !sessionsMetadataLoading, let next = sessionsOpenNext else { return }
        sessionsOpenAfter = next
        await refreshSessionMetadata()
    }

    func firstOpenSessions() async {
        guard !sessionsMetadataLoading else { return }
        sessionsOpenAfter = nil
        await refreshSessionMetadata()
    }

    func nextSessionHistory() async {
        guard !sessionsMetadataLoading, let next = sessionsHistoryNext else { return }
        sessionsHistoryAfter = next
        await refreshSessionMetadata()
    }

    func firstSessionHistory() async {
        guard !sessionsMetadataLoading else { return }
        sessionsHistoryAfter = nil
        await refreshSessionMetadata()
    }

    /// Exact selected metadata stays independent of the bounded tab/history pages.
    func readSelectedSessionMetadata() async {
        guard let room = roomOnScreen, case let .session(node, id) = showing else {
            selectedSessionMetadata = nil
            selectedSessionMetadataKnown = false
            return
        }
        let epoch = nodeObservationEpoch, generation = roomReadGeneration
        func current() -> Bool {
            roomOnScreen == room && showing == .session(node: node, id: id)
                && epoch == nodeObservationEpoch && generation == roomReadGeneration
        }
        do {
            let found = try await client.session(room: room, node: node, sessionId: id)
            guard current() else { return }
            selectedSessionMetadata = found
            selectedSessionMetadataKnown = true
            // Only this successful exact lookup can revoke the selected tab. Its absence
            // from a bounded open/history page is not evidence that access disappeared.
            if found == nil || found?.canDrive == false { showing = .general }
            scheduleSessionPauseRead()
            scheduleSessionAttentionRead()
        } catch {
            guard current() else { return }
            selectedSessionMetadata = nil
            selectedSessionMetadataKnown = true
            discardSessionWindow(after: error)
        }
    }

    /// A failed protected read cannot authorize old bodies. Losing a loaded window also
    /// invalidates its paging, independently of which read reported the refusal.
    private func discardSessionWindow(after error: Error, requiresReload: Bool = false) {
        invalidateSessionPause()
        invalidateSessionAttention()
        sessionReloadNeeded = sessionReloadNeeded || requiresReload || sessionPages.instance != nil
        sessionPages.clear()
        sessionWindowRevision = UUID()
        selectedEarlierRequest = nil
        sessionNote = sentence(error)
        sessionLoading = false
        reportBackground(error)
    }

    /// Capacity refusal alone permits splitting an exact selection. Every other error
    /// propagates; the caller publishes only after all batches have succeeded.
    private func retainedSessionEntries(room: String, session: FfiSession, instance: Data,
                                        gapRevision: UInt64, ids: [String], current: () -> Bool) async throws -> [FfiSessionEntry] {
        guard current(), !Task.isCancelled else { throw CancellationError() }
        do {
            let page = try await client.sessionEntries(room: room, node: session.nodeFingerprint,
                sessionId: session.sessionId, instance: instance, ids: ids)
            guard current(), !Task.isCancelled else { throw CancellationError() }
            guard page.instance == instance, page.gapRevision == gapRevision else {
                throw VoxError.Failed(reason: "The saved room changed while refreshing held Session activity.")
            }
            return page.entries
        } catch {
            guard current(), !Task.isCancelled else { throw CancellationError() }
            guard ids.count > 1, case let VoxError.Failed(reason) = error,
                  reason == "stream refused: held Session selection exceeds one page byte budget; refresh fewer IDs" else {
                throw error
            }
            let middle = ids.count / 2
            let left = try await retainedSessionEntries(room: room, session: session, instance: instance,
                gapRevision: gapRevision, ids: Array(ids[..<middle]), current: current)
            let right = try await retainedSessionEntries(room: room, session: session, instance: instance,
                gapRevision: gapRevision, ids: Array(ids[middle...]), current: current)
            return left + right
        }
    }

    /// The Session on screen's entries, to a member with drive; nothing to one without (SC-3).
    func readSession(reloadNewest: Bool = false) async {
        // Surviving rows still need exact authorization/expiry checks while reload is
        // offered. That refresh must not acknowledge reload or replace the held window.
        guard !reloadNewest || timelineFollowingNewest else { return }
        if showingSession && selectedSessionMetadataKnown && selectedSessionMetadata == nil { return }
        guard let room = roomOnScreen, let s = shownSession else {
            sessionPages.clear()
            selectedEarlierRequest = nil
            if sessionNote != nil { sessionNote = nil }
            sessionLoading = false
            return
        }
        let revision = sessionWindowRevision
        let following = timelineFollowingNewest
        let follows = following && (!sessionReloadNeeded || reloadNewest)
        let epoch = nodeObservationEpoch, generation = roomReadGeneration
        let heldIDs = sessionEntries.map(\.id)
        let heldInstance = sessionPages.instance
        func current() -> Bool {
            roomOnScreen == room && shownSession?.nodeFingerprint == s.nodeFingerprint
                && shownSession?.sessionId == s.sessionId && shownSession?.canDrive == s.canDrive
                && revision == sessionWindowRevision && following == timelineFollowingNewest
                && epoch == nodeObservationEpoch && generation == roomReadGeneration
        }
        do {
            let read = try await client.sessionRead(room: room, node: s.nodeFingerprint,
                                                    sessionId: s.sessionId)
            guard current() else { return }
            var retained: FfiSessionRead?
            if !follows, !heldIDs.isEmpty, let heldInstance {
                guard heldInstance == read.instance else {
                    throw VoxError.Failed(reason: "The saved room changed while its Session window was open.")
                }
                let entries = try await retainedSessionEntries(room: room, session: s,
                    instance: heldInstance, gapRevision: read.gapRevision, ids: heldIDs, current: current)
                retained = FfiSessionRead(instance: heldInstance, entries: entries,
                    note: nil, gapRevision: read.gapRevision, gapStatus: read.gapStatus, older: 0, before: nil,
                    catchingUp: read.catchingUp)
            }
            guard current() else { return }
            var pages = sessionPages
            var heldActivityMissing = false
            if let retained, !pages.revalidate(retained) {
                throw VoxError.Failed(reason: "The saved room changed while refreshing held Session activity.")
            }
            if let retained {
                let available = Set(retained.entries.map(\.id))
                heldActivityMissing = heldIDs.contains { !available.contains($0) }
            }
            pages.newest(read, following: follows)
            if pages != sessionPages {
                sessionPages = pages
                sessionWindowRevision = UUID()
            }
            sessionMediaRead = UUID()
            if heldActivityMissing {
                // The exact read authorized only the survivors. Its result cannot repair
                // the old paging cursor or silently move a pinned reader to newest.
                sessionReloadNeeded = true
                selectedEarlierRequest = nil
                sessionNote = "Some held activity is no longer available. Reload newest activity."
            } else {
                if reloadNewest { sessionReloadNeeded = false }
                // What is indexed so far is shown, and said to be so (ADR-056 D-4).
                let note = read.catchingUp
                    ? [read.note, "This Session's activity is catching up; it shows what is indexed so far."]
                        .compactMap { $0 }.joined(separator: " ")
                    : read.note
                if note != sessionNote { sessionNote = note }
            }
            sessionLoading = false
            scheduleSessionPauseRead()
            scheduleSessionAttentionRead()
            if !sessionReloadNeeded, let now = shownSession {
                await refreshSessionRequests(room: room, session: now)
            }
        } catch {
            guard current() else { return }
            // A page torn by the Session's own activity moving says nothing of access: while the
            // newest page is followed, the window stays, says it may be behind, and the next tick
            // reads it again; the next page read replaces the note (#1763). Any other failure
            // still takes the window down.
            if follows, case VoxError.ActivityChanged = error {
                sessionNote = "The newest activity is still being read: it kept changing while it was read, so what is shown may be behind."
                return
            }
            discardSessionWindow(after: error, requiresReload: reloadNewest)
        }
    }

    /// End on an older Session window reloads the actual newest page from disk.
    func readNewestTimeline() async {
        guard let room = roomOnScreen else { return }
        let destination = showing, epoch = nodeObservationEpoch
        roomOlderRead = UUID()
        roomReadingOlder = false
        timelineFollowingNewest = true
        if showingSession {
            sessionWindowRevision = UUID()
            await readSelectedSessionMetadata()
            guard roomOnScreen == room, showing == destination, epoch == nodeObservationEpoch else { return }
            // Keep the recovery action until this newly authorized read succeeds. A
            // projection still refreshing, or another refusal, must leave it actionable.
            await readSession(reloadNewest: true)
        } else {
            roomReloadNeeded = false
            await readNewOnScreen()
        }
    }

    /// The page of the Session on screen's entries before those held (ADR-034 FR-4): read when
    /// the person scrolls up to the top, or asks, and put before them. One page at a time.
    func readOlderSession() async {
        guard !sessionReloadNeeded, let room = roomOnScreen, let s = shownSession, s.canDrive,
              let before = sessionBefore, !sessionReadingOlder else { return }
        timelineFollowingNewest = false
        let revision = sessionWindowRevision
        let epoch = nodeObservationEpoch, generation = roomReadGeneration
        sessionReadingOlder = true
        defer { sessionReadingOlder = false }
        do {
            let read = try await client.sessionReadOlder(room: room, node: s.nodeFingerprint,
                                                         sessionId: s.sessionId, before: before)
            guard roomOnScreen == room, let now = shownSession, now.nodeFingerprint == s.nodeFingerprint,
                  now.sessionId == s.sessionId, now.canDrive, sessionBefore == before,
                  revision == sessionWindowRevision else { return }
            guard sessionPages.instance == read.instance else {
                throw VoxError.Failed(reason: "The saved room changed while loading older Session activity.")
            }
            guard sessionPages.older(read, asked: before) else { return }
            sessionWindowRevision = UUID()
            await refreshSessionRequests(room: room, session: now)
        } catch {
            guard revision == sessionWindowRevision, epoch == nodeObservationEpoch,
                  generation == roomReadGeneration, roomOnScreen == room,
                  shownSession?.nodeFingerprint == s.nodeFingerprint,
                  shownSession?.sessionId == s.sessionId else { return }
            discardSessionWindow(after: error, requiresReload: true)
        }
    }

    /// Current state for the loaded requests and any request selected from a notification.
    /// The daemon uses its request index; no transcript history is walked to find them.
    private func refreshSessionRequests(room: String, session s: FfiSession) async {
        let selected = selectedRequest
        let revision = sessionWindowRevision
        let epoch = nodeObservationEpoch, generation = roomReadGeneration
        let instance = sessionPages.instance
        func currentContext() -> Bool {
            roomOnScreen == room && shownSession?.nodeFingerprint == s.nodeFingerprint
                && shownSession?.sessionId == s.sessionId && shownSession?.canDrive == true
                && selectedRequest == selected && revision == sessionWindowRevision
                && epoch == nodeObservationEpoch && generation == roomReadGeneration
        }
        var references = Set(sessionEntries.compactMap { $0.request?.reference })
        if let selected { references.insert(selected.reference) }
        guard !references.isEmpty else {
            selectedEarlierRequest = nil
            return
        }
        do {
            // One indexed newest page per already-held/explicitly-selected reference.
            // Keep one current request row per reference, never its resolution transcript.
            var current: [FfiSessionEntry] = []
            for reference in references.sorted() {
                let page = try await client.sessionRequestsPage(room: room, node: s.nodeFingerprint,
                    sessionId: s.sessionId, reference: reference, before: nil)
                guard currentContext() else { return }
                if let instance, page.instance != instance {
                    throw VoxError.Failed(reason: "The saved room changed while refreshing its requests.")
                }
                if let row = page.entries.last(where: { $0.request?.reference == reference }) {
                    current.append(row)
                }
            }
            guard currentContext() else { return }
            var pages = sessionPages
            pages.refreshRequests(current)
            if pages != sessionPages {
                sessionPages = pages
                sessionWindowRevision = UUID()
            }
            selectedEarlierRequest = current.first { entry in
                entry.request?.reference == selected?.reference
                    && (selected?.occurrence == nil || entry.request?.occurrence == selected?.occurrence)
                    && !sessionEntries.contains(where: { $0.id == entry.id })
            }
        } catch {
            guard currentContext() else { return }
            selectedEarlierRequest = nil
            reportBackground(error)
        }
    }

    /// Each open room's approvals and questions waiting on this node (CL-2), as the TUI counts
    /// them: what its Sessions say waits on this node.
    func readWaiting() async {
        let epoch = nodeObservationEpoch
        for room in rooms where room.open {
            do {
                let count = try await client.sessionsWaiting(room: room.id)
                guard epoch == nodeObservationEpoch, !Task.isCancelled else { return }
                guard let n = Int(exactly: count.waiting) else {
                    throw VoxError.Failed(reason: "The node's waiting count cannot be displayed accurately.")
                }
                if let i = rooms.firstIndex(where: { $0.id == room.id && $0.open }) {
                    if rooms[i].waiting != n { rooms[i].waiting = n }
                    if rooms[i].waitingCatchingUp != count.catchingUp {
                        rooms[i].waitingCatchingUp = count.catchingUp
                    }
                }
            } catch {
                guard epoch == nodeObservationEpoch, !Task.isCancelled else { return }
                reportBackground(error)
            }
        }
        guard epoch == nodeObservationEpoch, !Task.isCancelled else { return }
        await noteWaiting()
    }

    /// Current pending targets come from the node's index; ended Session history and
    /// resolution transcripts are never collected to discover them.
    private func waiting(in room: String, visit: ((node: String, session: String, reference: String, label: String)) throws -> Void) async throws {
        let epoch = nodeObservationEpoch
        var after: String?
        repeat {
                let page = try await client.sessionsPendingPage(room: room, after: after)
                guard epoch == nodeObservationEpoch, !Task.isCancelled else { throw CancellationError() }
                for target in page.targets {
                    guard let session = try await client.session(room: room, node: target.node,
                        sessionId: target.sessionId), session.open, session.canDrive else { continue }
                    let head = try await client.sessionRead(room: room, node: target.node,
                        sessionId: target.sessionId)
                    let held = try await client.sessionEntries(room: room, node: target.node,
                        sessionId: target.sessionId, instance: head.instance, ids: [target.entry])
                    guard epoch == nodeObservationEpoch, !Task.isCancelled else { throw CancellationError() }
                    if let request = held.entries.first(where: { $0.id == target.entry })?.request,
                       request.state == nil {
                        try visit((target.node, target.sessionId, request.reference, session.label))
                    }
                }
                if let next = page.next, next == after {
                    throw VoxError.Failed(reason: "The pending request page did not advance.")
                }
                after = page.next
        } while after != nil
    }

    /// A request that is new since the last look notifies, once per Session, replacing that
    /// Session's earlier one; a Session no longer waiting has its notification withdrawn (P1).
    /// Never the request's text (R-10).
    private func noteWaiting() async {
        guard !waitingScanRunning else { waitingScanDirty = true; return }
        waitingScanRunning = true
        defer { waitingScanRunning = false }
        repeat {
            waitingScanDirty = false
            let epoch = nodeObservationEpoch
            do {
                if waitingLedger == nil { waitingLedger = try PendingNotificationLedger() }
                guard let ledger = waitingLedger else { return }
                try ledger.begin()
                do {
                    for room in rooms where room.open {
                        try await waiting(in: room.id) { w in
                            try ledger.observe(room: room.id, node: w.node, session: w.session,
                                               reference: w.reference, label: w.label)
                        }
                        guard epoch == nodeObservationEpoch, !Task.isCancelled else {
                            throw CancellationError()
                        }
                    }
                    try ledger.finish()
                } catch {
                    ledger.abort()
                    throw error
                }
                // Both walks are streaming database cursors, after a complete committed scan.
                try ledger.notifications { room, node, session, reference, label in
                    let name = rooms.first { $0.id == room }?.name ?? "a room"
                    notifier.postWaiting(room: room, roomName: name, node: node,
                                         session: session, reference: reference, label: label)
                }
                try ledger.withdrawals { notifier.withdrawWaiting(sessionKey: $0) }
            } catch {
                guard epoch == nodeObservationEpoch, !Task.isCancelled else { return }
                reportBackground(error)
                return
            }
        } while waitingScanDirty && !Task.isCancelled
    }

    /// Navigate to a notification's reference without arming a decision. A reused reference
    /// may locate a newer row; the person must select that displayed row before a shortcut.
    func openRequest(room: String, node: String, session: String, reference: String) async {
        await show(.room(room))
        showing = .session(node: node, id: session)
        selectedMessage = nil
        selectedMessages = []
        selectedRequest = SelectedRequest(reference: reference, occurrence: nil)
        if let s = shownSession, s.canDrive { await refreshSessionRequests(room: room, session: s) }
    }

    /// Row movement and range/toggle changes must agree before a shortcut is armed.
    private func syncSelectedRequest() {
        selectedRequest = highlightedSessionEntry?.request.map {
            SelectedRequest(reference: $0.reference, occurrence: $0.occurrence)
        }
    }

    /// Resolve the sole highlighted row without rebuilding or sorting the timeline for menu state.
    private var highlightedSessionEntry: FfiSessionEntry? {
        guard showingSession, let row = selectedMessage, selectedMessages.count == 1,
              selectedMessages.contains(row), row.hasPrefix("entry-") else { return nil }
        let id = row.dropFirst("entry-".count)
        if let entry = sessionEntries.first(where: { $0.id == id }) { return entry }
        return selectedEarlierRequest.flatMap { $0.id == id ? $0 : nil }
    }

    /// The approval selected in the Session on screen, open and this node's to answer: what
    /// ⌥⌘Y and ⌥⌘N act on (P1). Questions are answered by their options, not these keys.
    var selectedApproval: (session: FfiSession, room: String, reference: String, occurrence: String)? {
        guard let selected = selectedRequest, let occurrence = selected.occurrence,
              let row = selectedMessage, selectedMessages.count == 1, selectedMessages.contains(row),
              let entry = highlightedSessionEntry,
              let r = entry.request,
              r.reference == selected.reference, r.occurrence == occurrence,
              let s = shownSession, s.canDrive, s.open, let room = roomOnScreen,
              r.state == nil, !r.isQuestion else { return nil }
        return (s, room, r.reference, occurrence)
    }

    /// Approve (⌥⌘Y) or Reject (⌥⌘N) the selected approval, and say what came of it (P1).
    func answerSelected(approve: Bool) async {
        guard let a = selectedApproval else { return }
        let action: DriveAction = approve ? .approve(reference: a.reference, occurrence: a.occurrence)
            : .reject(reference: a.reference, occurrence: a.occurrence, why: nil)
        // What came of it is this operation's outcome (P6): done, refused, or not known.
        let operation = approve ? "approve-request" : "reject-request"
        let attempt = begin(operation)
        defer { end(attempt) }
        switch await driveResult(a.session, in: a.room, action) {
        case let .taken(words): report(operation: operation, done: asSentence(words))
        case let .refused(words): report(VoxError.Failed(reason: asSentence(words)), operation: operation)
        case let .unknown(words): report(VoxError.Unknown(reason: asSentence(words)), operation: operation)
        case let .queued(words, _), let .unconfirmed(words, _):
            report(VoxError.Unknown(reason: asSentence(words)), operation: operation)
        }
        await readSession()
    }

    /// The node said `room`'s Sessions changed: read again by one pass at a time, once more after
    /// it for a room signalled meanwhile, however often the node says so (#1763).
    fileprivate func sessionsSignalled(in room: String) {
        sessionsDirty.insert(room)
        guard sessionsPass == nil else { return }
        sessionsPass = Task { [weak self] in
            while let model = self, let next = model.sessionsDirty.first {
                model.sessionsDirty.remove(next)
                await model.sessionsChanged(in: next)
            }
            self?.sessionsPass = nil
        }
    }

    /// A Session in `room` opened, ended or was renamed, or what waits on this node changed.
    fileprivate func sessionsChanged(in room: String) async {
        // The same signal covers ordinary activity and authority changes. Hide media while
        // revalidating, but retain it across an ordinary update; failed revalidation discards it.
        let check = UUID(), view = roomViewGeneration
        var validated = false
        if roomOnScreen == room {
            sessionMediaCheck = check
            sessionMediaChecking = true
            invalidateSessionPause()
            invalidateSessionAttention()
            clearPrivateJoinCaptions()
        }
        defer {
            if sessionMediaCheck == check {
                if !validated && roomViewGeneration == view { sessionMediaRevision = UUID() }
                sessionMediaChecking = false
            }
        }
        let epoch = nodeObservationEpoch
        let count = try? await client.sessionsWaiting(room: room)
        guard epoch == nodeObservationEpoch, !Task.isCancelled, ended == nil else { return }
        if let count, let n = Int(exactly: count.waiting), let i = rooms.firstIndex(where: { $0.id == room }) {
            rooms[i].waiting = n
            rooms[i].waitingCatchingUp = count.catchingUp
        }
        await noteWaiting()
        guard epoch == nodeObservationEpoch, !Task.isCancelled, roomOnScreen == room else { return }
        await refreshSessionMetadata()
        guard epoch == nodeObservationEpoch, !Task.isCancelled, roomOnScreen == room else { return }
        await refreshJoinCaptions(room)
        guard epoch == nodeObservationEpoch, !Task.isCancelled, roomOnScreen == room else { return }
        await readSelectedSessionMetadata()
        guard epoch == nodeObservationEpoch, !Task.isCancelled, roomOnScreen == room else { return }
        let before = sessionMediaRead
        await readSession()
        validated = roomOnScreen == room && roomViewGeneration == view && selectedSessionMetadataKnown
            && shownSession?.canDrive == true && shownSession?.open == true
            && sessionPages.instance != nil && sessionMediaRead != before
    }

    /// Drive a Session (ADR-029 DR-1), for the Session view's controls (SessionDrive.swift).
    func drive(room: String, node: String, session: String, action: DriveAction) async throws -> DriveAnswer {
        try await client.drive(room: room, node: node, session: session, action: action)
    }
}

// The menu bar extra's facts (M-22, A-3), here for the client they are read with.
extension NodeModel {
    /// The services shared to this node, its own shares and its live tunnels, across its rooms.
    func menuBarFacts() async -> MenuBarFacts {
        var facts = MenuBarFacts()
        for room in rooms where room.open {
            if let listed = try? await client.servicesPage(room: room.id, after: nil, revision: nil) {
                facts.services += listed.shared.filter { $0.by != "you" }
                    .map { .init(address: $0.address, canonical: $0.canonical, by: $0.by) }
                if listed.next != nil { facts.moreServiceRooms.append(.init(room: room.id, name: room.name)) }
            }
            if let mine = try? await client.shares(room: room.id) {
                facts.shares += mine.map {
                    .init(room: room.id, roomName: room.name, name: $0.name, tag: $0.tag)
                }
            }
        }
        if let report = try? await client.status(),
           let json = try? JSONSerialization.jsonObject(with: Data(report.utf8)) as? [String: Any],
           let tunnels = json["tunnels"] as? [[String: Any]] {
            let names = Dictionary(trusted.map { ($0.fingerprint, $0.name) }) { a, _ in a }
            facts.tunnels = tunnels.compactMap { t in
                guard let id = t["id"] as? Int, let peer = t["peer"] as? String,
                      let service = t["service"] as? String else { return nil }
                return .init(id: id, peer: names[peer] ?? String(peer.prefix(12)), service: service,
                             outbound: (t["direction"] as? String) == "out")
            }
        }
        return facts
    }

    /// Stop one of this node's shares.
    func stopShare(_ share: MenuBarFacts.Share) async {
        let operation = "stop-share"
        let attempt = begin(operation)
        defer { end(attempt) }
        do {
            _ = try await client.shareStop(room: share.room, selector: share.tag)
            report(operation: operation, done: "Stopped sharing \(share.name).")
        } catch {
            report(error, operation: operation)
        }
    }
}

/// What one operation came to (P6), kept apart: done, refused, or not known whether it was done
/// (the daemon stopped answering after it was asked).
struct Outcome: Equatable {
    enum Kind: Equatable { case done, refused, unknown }
    /// The operation that made it: a sheet shows only its own.
    let operation: String
    let kind: Kind
    /// What to say: what it did, or the daemon's sentence for why not.
    let words: String
    var backgroundConnectivity = false

    static func kind(of error: Error) -> Kind {
        if case VoxError.Unknown(_) = error { return .unknown }
        if case VoxError.ReadInterrupted(_) = error { return .unknown }
        return .refused
    }
}


// ADR-033 TH-2: independent, bounded thread reads never replace General or its read cursor.
extension NodeModel {
    private func clearThreadState() {
        threadGeneration = UUID()
        threadRefreshTask?.cancel()
        threadRefreshTask = nil
        threadRefreshID = UUID()
        threadRefreshDirty = false
        threadDisplayRevision = nil
        threadForcedSummaries = []
        threadVisibleRoots = []
        threadAuthorsPaged = []
        threadSummaryVersions = [:]
        threadAuthorRequests = [:]
        threadPageDirty = false
        threadInstance = nil
        threadBefore = nil
        threadAfter = nil
        threadHasEarlier = false
        threadPageTask?.cancel()
        threadSummaries = [:]
        threadSummaryErrors = [:]
        openThread = nil
        threadRootMessage = nil
        threadReplies = []
        threadLoading = false
        threadHasMore = false
        threadError = nil
    }

    private func threadReadIsCurrent(room: String, generation: UUID, epoch: UUID, request: UUID) -> Bool {
        roomReadGeneration == generation && nodeObservationEpoch == epoch
            && roomOnScreen == room && ended == nil && threadRefreshID == request
    }

    /// The current bounded General window plus the one independently retained open thread.
    private func retainedThreadRoots() -> [String] {
        var roots = messages.filter { $0.thread.isEmpty && !$0.owed }.map(\.id)
        if let root = openThread, threadRootMessage != nil, !roots.contains(root) { roots.append(root) }
        return roots
    }

    /// Reuse the timeline's measured viewport without publishing during SwiftUI's layout pass.
    /// A running task sees the new priority after its current await; no second read is started.
    func threadRootsVisible(in room: String, ids: Set<String>) {
        guard roomOnScreen == room, ended == nil else { return }
        let visible = ids.intersection(Set(retainedThreadRoots()))
        guard visible != threadVisibleRoots else { return }
        threadVisibleRoots = visible
        if threadRefreshTask == nil && visible.contains(where: {
            threadForcedSummaries.contains($0) || (threadSummaries[$0] == nil && threadSummaryErrors[$0] == nil)
        }) { scheduleThreadRefresh() }
    }

    private func retainThreadSummaries(in known: Set<String>) {
        // Avoid publishing identical dictionaries each time a summary completes.
        if threadSummaries.keys.contains(where: { !known.contains($0) }) {
            threadSummaries = threadSummaries.filter { known.contains($0.key) }
        }
        if threadSummaryErrors.keys.contains(where: { !known.contains($0) }) {
            threadSummaryErrors = threadSummaryErrors.filter { known.contains($0.key) }
        }
        threadSummaryVersions = threadSummaryVersions.filter { known.contains($0.key) }
        threadAuthorRequests = threadAuthorRequests.filter { known.contains($0.key) }
        threadForcedSummaries.formIntersection(known)
        threadVisibleRoots.formIntersection(known)
        if threadAuthorsPaged.contains(where: { !known.contains($0) }) {
            threadAuthorsPaged.formIntersection(known)
        }
    }

    private func scheduleThreadRefresh() {
        guard let room = roomOnScreen, ended == nil else { return }
        threadRefreshDirty = true
        guard threadRefreshTask == nil else { return }
        let generation = roomReadGeneration
        let epoch = nodeObservationEpoch
        let refreshID = UUID()
        threadRefreshID = refreshID
        threadRefreshTask = Task { [weak self] in
            guard let self else { return }
            defer {
                if self.threadRefreshID == refreshID {
                    self.threadRefreshTask = nil
                    if self.threadRefreshDirty { self.scheduleThreadRefresh() }
                }
            }
            @MainActor func current() -> Bool {
                !Task.isCancelled && self.threadReadIsCurrent(room: room, generation: generation,
                    epoch: epoch, request: refreshID)
            }
            while current() {
                if self.threadRefreshDirty {
                    self.threadRefreshDirty = false
                    let revision: String
                    do {
                        revision = try await self.client.roomDisplayRevision(room: room)
                        guard current() else { return }
                    } catch {
                        guard current() else { return }
                        // A refused revision is not permission to retain formerly readable bodies.
                        self.threadDisplayRevision = nil
                        self.threadSummaries = [:]
                        self.threadAuthorsPaged = []
                        self.threadSummaryVersions = [:]
                        self.threadAuthorRequests = [:]
                        self.retireThreadSelection()
                        self.threadRootMessage = nil
                        self.threadReplies = []
                        self.threadHasMore = false
                        self.threadGeneration = UUID()
                        self.threadPageTask?.cancel()
                        self.threadPageDirty = false
                        self.threadLoading = false
                        self.threadError = sentence(error)
                        let known = Set(self.retainedThreadRoots())
                        self.retainThreadSummaries(in: known)
                        for root in known { self.threadSummaryErrors[root] = sentence(error) }
                        return
                    }
                    let changed = self.threadDisplayRevision != revision
                    self.threadDisplayRevision = revision
                    // Recording the global revision does not finish any individual root. Keep
                    // every unfinished obligation across viewport/page replans, including roots
                    // with an old cached summary. A retry inserted during an await also survives.
                    if changed {
                        let known = Set(self.retainedThreadRoots())
                        self.threadForcedSummaries.formUnion(known)
                        // An older author-page request cannot publish across this revision.
                        self.threadAuthorRequests = [:]
                        self.refreshOpenThread()
                    }
                }
                // Recompute after every await: at most the single in-flight old root finishes.
                // No captured old-page queue continues ahead of a newly visible root.
                let roots = self.retainedThreadRoots()
                let known = Set(roots)
                self.retainThreadSummaries(in: known)
                let pending = roots.filter {
                    self.threadForcedSummaries.contains($0)
                        || (self.threadSummaries[$0] == nil && self.threadSummaryErrors[$0] == nil)
                }
                let root = pending.first(where: {
                    self.threadVisibleRoots.contains($0) && self.threadSummaries[$0] == nil
                }) ?? pending.first(where: { self.threadVisibleRoots.contains($0) })
                    ?? pending.first(where: { self.threadSummaries[$0] == nil }) ?? pending.first
                guard let root else {
                    if self.threadRefreshDirty { continue }
                    return
                }
                self.threadForcedSummaries.remove(root)
                // Invalidate author-page work for the snapshot this first page replaces.
                self.threadSummaryVersions[root] = UUID()
                self.threadAuthorRequests[root] = nil
                do {
                    let summary = try await self.client.threadSummary(room: room, root: root, afterAuthor: nil)
                    guard current() else { return }
                    guard self.retainedThreadRoots().contains(root) else { continue }
                    guard summary.root == root else {
                        throw VoxError.Failed(reason: "The reply summary belongs to another message.")
                    }
                    self.threadSummaries[root] = summary
                    self.threadAuthorsPaged.remove(root)
                    self.threadSummaryVersions[root] = UUID()
                    self.threadSummaryErrors[root] = nil
                } catch {
                    guard current() else { return }
                    guard self.retainedThreadRoots().contains(root) else { continue }
                    self.threadSummaries[root] = nil
                    self.threadSummaryVersions[root] = UUID()
                    self.threadSummaryErrors[root] = sentence(error)
                }
            }
        }
    }

    /// Only retained/readable messages of the currently displayed room can be acted on.
    var selectedChatMessage: RoomMessage? {
        guard roomOnScreen != nil, ended == nil, let id = selectedMessage else { return nil }
        // The center's currently displayed roots/tag rows remain actionable. Hidden General
        // reply bodies in the room cache are not an authority after a panel read refusal.
        if let current = timelineItems.compactMap(\.message).first(where: { $0.id == id && !$0.owed }) { return current }
        guard showing == .general, let root = openThread else { return nil }
        return threadReplies.first { $0.id == id && $0.thread == root && !$0.owed }
    }

    private func retireThreadSelection() {
        guard openThread != nil, let id = selectedMessage,
              threadReplies.contains(where: { $0.id == id })
                || messages.contains(where: { $0.id == id && !$0.thread.isEmpty }) else { return }
        selectedMessage = nil
        selectedMessages = []
        selectionAnchor = nil
    }

    struct ThreadSelectionScope: Equatable {
        let room: UUID
        let thread: UUID
        let node: UUID
    }
    var threadSelectionGeneration: ThreadSelectionScope {
        ThreadSelectionScope(room: roomReadGeneration, thread: threadGeneration, node: nodeObservationEpoch)
    }
    func threadSelectionIsCurrent(room: String, root: String, generation: ThreadSelectionScope) -> Bool {
        roomOnScreen == room && openThread == root && threadSelectionGeneration == generation && ended == nil
    }

    func showThread(_ message: RoomMessage) {
        guard roomOnScreen != nil, ended == nil, !message.owed, message.thread.isEmpty,
              messages.contains(where: { $0.id == message.id && !$0.owed }) else { return }
        selectedMessage = message.id
        selectedMessages = [message.id]
        selectionAnchor = message.id
        threadGeneration = UUID()
        threadPageTask?.cancel()
        threadLoading = false
        threadInstance = nil
        threadBefore = nil
        threadAfter = nil
        threadHasEarlier = false
        threadPageDirty = false
        openThread = message.id
        threadRootMessage = message
        threadReplies = []
        threadHasMore = false
        threadError = nil
        inspectorShown = true
        showing = .general
        refreshOpenThread()
    }

    func closeThread() {
        let root = openThread.flatMap { id in messages.first { $0.id == id && !$0.owed } }
        selectedMessage = root?.id
        selectedMessages = Set(root.map { [$0.id] } ?? [])
        selectionAnchor = root?.id
        threadGeneration = UUID()
        threadPageTask?.cancel()
        threadInstance = nil
        threadBefore = nil
        threadAfter = nil
        threadHasEarlier = false
        threadPageDirty = false
        openThread = nil
        threadRootMessage = nil
        threadReplies = []
        threadLoading = false
        threadHasMore = false
        threadError = nil
    }

    private func refreshOpenThread() {
        guard openThread != nil, threadError == nil else { return }
        if threadLoading {
            threadPageDirty = true
            return
        }
        threadPageDirty = false
        loadThreadPage(replacing: true)
    }

    func moreThreadReplies() { loadThreadPage(replacing: false) }
    func earlierThreadReplies() { loadThreadPage(replacing: false, earlier: true) }
    func retryThread() {
        threadInstance = nil
        threadBefore = nil
        threadAfter = nil
        loadThreadPage(replacing: true)
    }

    private func loadThreadPage(replacing: Bool, earlier: Bool = false) {
        guard let room = roomOnScreen, let root = openThread, ended == nil, !threadLoading else { return }
        let generation = threadGeneration
        let roomGeneration = roomReadGeneration
        let epoch = nodeObservationEpoch
        let instance = threadInstance
        let before = earlier ? threadBefore : nil
        let after = !replacing && !earlier ? threadAfter : nil
        let heldIDs = threadReplies.map(\.id)
        if !replacing && (earlier ? before == nil : after == nil) { return }
        threadLoading = true
        threadError = nil
        threadPageTask = Task { [weak self] in
            guard let self else { return }
            defer {
                if self.threadGeneration == generation, self.openThread == root {
                    self.threadLoading = false
                    if self.threadPageDirty {
                        self.threadPageDirty = false
                        self.refreshOpenThread()
                    }
                }
            }
            @MainActor func current() -> Bool {
                !Task.isCancelled && self.roomOnScreen == room && self.openThread == root
                    && self.threadGeneration == generation && self.roomReadGeneration == roomGeneration
                    && self.nodeObservationEpoch == epoch && self.ended == nil
            }
            do {
                let readable = try await self.client.threadRoot(room: room, root: root)
                guard current() else { return }
                guard let readable, readable.id == root, !readable.owed, readable.thread.isEmpty else {
                    throw VoxError.Failed(reason: "The thread's starting message is no longer readable or retained.")
                }
                if replacing, let instance, !heldIDs.isEmpty {
                    let rows = try await self.retainedRoomEntries(room: room, instance: instance,
                        ids: heldIDs, current: current)
                    guard current() else { return }
                    guard rows.allSatisfy({ !$0.owed && $0.thread == root }) else {
                        throw VoxError.Failed(reason: "A held reply is no longer readable in this thread.")
                    }
                    let bounded = Self.boundedRoomRows(rows, newest: false)
                    guard let first = bounded.first, let last = bounded.last else {
                        throw VoxError.Failed(reason: "The held reply window is no longer retained. Reload the first replies.")
                    }
                    // Probe adjacent indexed pages without accumulating or displaying them.
                    // New replies become reachable while the reader's held window stays pinned.
                    let prior = try await self.client.threadPage(room: room, root: root,
                        instance: instance, before: first.id, after: nil)
                    guard current() else { return }
                    let later = try await self.client.threadPage(room: room, root: root,
                        instance: instance, before: nil, after: last.id)
                    guard current() else { return }
                    guard prior.instance == instance, later.instance == instance else {
                        throw VoxError.Failed(reason: "The saved room changed while probing thread navigation.")
                    }
                    self.threadReplies = bounded
                    self.threadBefore = prior.messages.isEmpty ? nil : first.id
                    self.threadAfter = later.messages.isEmpty ? nil : last.id
                    self.threadHasEarlier = self.threadBefore != nil
                    self.threadHasMore = self.threadAfter != nil
                } else {
                    let page = try await self.client.threadPage(room: room, root: root,
                        instance: instance, before: before, after: after)
                    guard current() else { return }
                    guard page.messages.allSatisfy({ $0.owed || $0.thread == root }),
                          instance == nil || page.instance == instance else {
                        throw VoxError.Failed(reason: "The thread page did not match its saved room or root.")
                    }
                    self.threadReplies = Self.boundedRoomRows(page.messages, newest: false)
                    self.threadInstance = page.instance
                    self.threadBefore = page.before
                    self.threadAfter = page.after
                    self.threadHasEarlier = page.before != nil
                    self.threadHasMore = page.after != nil
                }
                self.threadRootMessage = readable
                self.threadLoading = false
            } catch {
                guard current() else { return }
                // A read refusal is not an empty thread; old bodies are not retained under a
                // potentially changed read permission. The room/root identity stays for Retry.
                self.threadRootMessage = nil
                self.retireThreadSelection()
                self.threadReplies = []
                self.threadHasMore = false
                self.threadError = sentence(error)
                self.threadLoading = false
            }
        }
    }

    func threadMessage(_ id: String) -> RoomMessage? {
        threadRootMessage?.id == id ? threadRootMessage : threadReplies.first { $0.id == id }
    }

    func retryThreadSummary(_ root: String) {
        if threadSummaries[root]?.nextAuthor != nil {
            Task { await moreThreadAuthors(root) }
        } else {
            threadForcedSummaries.insert(root)
            scheduleThreadRefresh()
        }
    }

    func firstThreadAuthors(_ root: String) {
        threadForcedSummaries.insert(root)
        scheduleThreadRefresh()
    }

    func moreThreadAuthors(_ root: String) async {
        guard let room = roomOnScreen, let held = threadSummaries[root],
              let after = held.nextAuthor, ended == nil else { return }
        let generation = roomReadGeneration
        let epoch = nodeObservationEpoch
        let snapshot = threadSummaryVersions[root]
        let request = UUID()
        threadAuthorRequests[root] = request
        threadSummaryErrors[root] = nil
        @MainActor func current() -> Bool {
            roomOnScreen == room && roomReadGeneration == generation
                && nodeObservationEpoch == epoch && ended == nil && !Task.isCancelled
                && threadSummaryVersions[root] == snapshot && threadAuthorRequests[root] == request
        }
        do {
            let page = try await client.threadSummary(room: room, root: root, afterAuthor: after)
            guard current(), let latest = threadSummaries[root],
                  latest.root == held.root, latest.replyCount == held.replyCount,
                  latest.lastReplyMillis == held.lastReplyMillis,
                  latest.nextAuthor == held.nextAuthor,
                  latest.authors.map({ $0.fingerprint + "\u{0}" + $0.name })
                    == held.authors.map({ $0.fingerprint + "\u{0}" + $0.name }) else { return }
            guard page.root == root, page.nextAuthor != after else {
                throw VoxError.Failed(reason: "The thread's author page did not advance.")
            }
            // Replace the author window only within the same authoritative count/time snapshot.
            guard page.replyCount == held.replyCount, page.lastReplyMillis == held.lastReplyMillis else {
                threadForcedSummaries.insert(root)
                scheduleThreadRefresh()
                return
            }
            threadSummaries[root] = ThreadSummary(root: root, replyCount: held.replyCount,
                lastReplyMillis: held.lastReplyMillis,
                authors: page.authors,
                nextAuthor: page.nextAuthor)
            threadAuthorsPaged.insert(root)
            threadSummaryVersions[root] = UUID()
        } catch {
            guard current() else { return }
            threadSummaryErrors[root] = sentence(error)
        }
    }
}


/// Ephemeral comparison state for complete pending-request scans. It is never a profile or
/// authority: the daemon supplies every target again, and an aborted scan keeps its predecessor.
/// SQLite's page cache is bounded; result rows are stepped individually, never collected.
@MainActor
private final class PendingNotificationLedger {
    private var database: OpaquePointer?
    private let directory: URL
    private var hasSnapshot = false

    init() throws {
        directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("vox-pending-" + UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false,
            attributes: [.posixPermissions: 0o700])
        guard sqlite3_open(directory.appendingPathComponent("pending.sqlite").path, &database) == SQLITE_OK else {
            if let database { sqlite3_close(database) }
            database = nil
            try? FileManager.default.removeItem(at: directory)
            throw VoxError.Failed(reason: "The temporary pending-notification ledger could not open.")
        }
        do {
            try run("PRAGMA cache_size=-256")
            try run("PRAGMA temp_store=FILE")
            try run("PRAGMA mmap_size=0")
            for table in ["known_refs", "known_sessions", "scan_refs", "scan_sessions", "gone"] {
                try run("CREATE TABLE " + table + " (key TEXT PRIMARY KEY) WITHOUT ROWID")
            }
            try run("CREATE TABLE notifications (key TEXT PRIMARY KEY, room TEXT, node TEXT, session TEXT, reference TEXT, label TEXT) WITHOUT ROWID")
        } catch {
            sqlite3_close(database)
            database = nil
            try? FileManager.default.removeItem(at: directory)
            throw error
        }
    }

    deinit {
        sqlite3_close(database)
        try? FileManager.default.removeItem(at: directory)
    }

    private func failure() -> VoxError {
        VoxError.Failed(reason: "The temporary pending-notification ledger failed: "
            + String(cString: sqlite3_errmsg(database)))
    }

    private func statement(_ sql: String, _ values: [String] = []) throws -> OpaquePointer {
        var result: OpaquePointer?
        guard sqlite3_prepare_v2(database, sql, -1, &result, nil) == SQLITE_OK,
              let result else { throw failure() }
        for (index, value) in values.enumerated() {
            let code = value.withCString {
                sqlite3_bind_text(result, Int32(index + 1), $0, -1,
                    unsafeBitCast(-1, to: sqlite3_destructor_type.self))
            }
            guard code == SQLITE_OK else { sqlite3_finalize(result); throw failure() }
        }
        return result
    }

    private func run(_ sql: String, _ values: [String] = []) throws {
        let query = try statement(sql, values)
        defer { sqlite3_finalize(query) }
        var code = sqlite3_step(query)
        while code == SQLITE_ROW { code = sqlite3_step(query) }
        guard code == SQLITE_DONE else { throw failure() }
    }

    private func exists(_ key: String) throws -> Bool {
        let query = try statement("SELECT 1 FROM known_refs WHERE key=?", [key])
        defer { sqlite3_finalize(query) }
        let code = sqlite3_step(query)
        guard code == SQLITE_ROW || code == SQLITE_DONE else { throw failure() }
        return code == SQLITE_ROW
    }

    func begin() throws {
        try run("BEGIN")
        do {
            for table in ["scan_refs", "scan_sessions", "notifications", "gone"] {
                try run("DELETE FROM " + table)
            }
        } catch { abort(); throw error }
    }

    func observe(room: String, node: String, session: String, reference: String, label: String) throws {
        let sessionKey = room + "/" + node + "/" + session
        let key = sessionKey + "/" + reference
        try run("INSERT OR IGNORE INTO scan_refs VALUES (?)", [key])
        try run("INSERT OR IGNORE INTO scan_sessions VALUES (?)", [sessionKey])
        let previouslyKnown = try exists(key)
        if hasSnapshot && !previouslyKnown {
            try run("INSERT OR REPLACE INTO notifications VALUES (?,?,?,?,?,?)",
                    [sessionKey, room, node, session, reference, label])
        }
    }

    func finish() throws {
        try run("INSERT INTO gone SELECT key FROM known_sessions EXCEPT SELECT key FROM scan_sessions")
        try run("DELETE FROM known_refs")
        try run("INSERT INTO known_refs SELECT key FROM scan_refs")
        try run("DELETE FROM known_sessions")
        try run("INSERT INTO known_sessions SELECT key FROM scan_sessions")
        try run("COMMIT")
        hasSnapshot = true
    }

    func abort() { try? run("ROLLBACK") }

    private func walk(_ sql: String, visit: (OpaquePointer) -> Void) throws {
        let query = try statement(sql)
        defer { sqlite3_finalize(query) }
        while true {
            let code = sqlite3_step(query)
            if code == SQLITE_DONE { return }
            guard code == SQLITE_ROW else { throw failure() }
            visit(query)
        }
    }

    func notifications(_ visit: (String, String, String, String, String) -> Void) throws {
        try walk("SELECT room,node,session,reference,label FROM notifications") { query in
            func text(_ column: Int32) -> String { String(cString: sqlite3_column_text(query, column)) }
            visit(text(0), text(1), text(2), text(3), text(4))
        }
    }

    func withdrawals(_ visit: (String) -> Void) throws {
        try walk("SELECT key FROM gone") { visit(String(cString: sqlite3_column_text($0, 0))) }
    }
}
