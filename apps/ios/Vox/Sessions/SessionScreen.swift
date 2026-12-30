// A Session (S18; ADR-057 H-19, IO-1, IO-19): its transcript, and the five controls of IO-19 and
// no others: read the transcript, approve or reject, answer, type a prompt, interrupt. Stop, the
// paperclip and receiving files stay on the desktop: not shown, not greyed.
//
// - The transcript is the newest page, read again while the screen is shown (every two seconds:
//   a Session's steps arrive with no callback to hear), with Earlier entries reading the page
//   before, bounded and lazy (`SessionPages`, the Mac's). A tool step folds to one line with
//   Details; replies, questions and approvals are whole.
// - What the node says of the transcript is said as it says it: a Session catching up shows what
//   is indexed so far and says so, never that it is whole; where the node holds no older entry the
//   Session's opening is shown only when nothing is catching up or noted; the room's Session
//   coverage, as the Mac says it.
// - A prompt is typed into the session as its operator, exactly as typed: one that begins with "/"
//   is sent as it is and the harness may run it as a command; there is no slash-command menu
//   (ADR-029 DR-1 as IO-19 amends it). What the session's node said of each drive is said under it,
//   a refusal in its words (DR-6), and a prompt not taken stays in the field.
// - An ended Session is read only. The screen learns that a Session ended when the room lists it
//   so as the screen opens, or when a drive is refused: then it reads the room's list again.
//
// When the node stops, everything shown is cleared, not only covered, and a read begun before is
// not shown after (IO-13); the route keeps only the ids, and the screen reads again on unlock.

import SwiftUI

struct SessionScreen: View {
    @ObservedObject var phone: Phone
    let room: String
    /// The Session's node's fingerprint and the Session's id.
    let node: String
    let id: String
    @Binding var path: [Screen]
    /// The Session as the room lists it; nil until found.
    @State private var session: FfiSession?
    /// The room was read and lists no such Session this phone may see.
    @State private var missing = false
    @State private var pages = SessionPages()
    /// The older pages the person asked for: while any is held the newest page is not followed.
    @State private var back = 0
    @State private var note: String?
    @State private var catchingUp = false
    @State private var read = false
    @State private var readingEarlier = false
    @State private var gapWorking = false
    @State private var gapOutcome: String?
    @State private var historyWorking = false
    /// A pending status poll does not hold the control request slot.
    @State private var historyControlSending = false
    @State private var historyObservation = UUID()
    @State private var historyStatus: FfiHistoryDemandStatus?
    @State private var historyFailure: String?
    @State private var failure: String?
    @State private var draft = ""
    @State private var sending = false
    @State private var sent: DriveResult?
    @State private var interrupting = false
    @State private var interrupted: DriveResult?

    private var name: String {
        session.map { phone.sessionName($0, named: false) } ?? String(node.prefix(12))
    }

    private var subtitle: String {
        guard let s = session else { return "" }
        let own = s.name.flatMap { $0.isEmpty ? nil : $0 }
        return ([own, s.shortId, s.open ? "open" : "ended"].compactMap { $0 }).joined(separator: " · ")
    }

    private var drives: Bool {
        // A missing current proof is not a withdrawal. Keep the Session
        // visible and retry its read, but do not offer answers while it waits.
        session?.open == true && session?.canDrive == true
            && failure?.contains("Session access is waiting for verified permission history") != true
    }

    var body: some View {
        VStack(spacing: 0) {
            SessionTabs(phone: phone, room: room, current: (node, id), path: $path)
            ScrollView {
                VStack(alignment: .leading, spacing: Space.s12) {
                    transcriptHead
                    ForEach(pages.entries, id: \.id) { entry in
                        if let s = session {
                            EntryRow(phone: phone, room: room, session: s, entry: entry,
                                     answerable: drives)
                        }
                    }
                    if pages.hasNewer {
                        Button("Latest entries") {
                            back = 0
                            Task { await readNewest() }
                        }
                        .accessibilityIdentifier("session-latest")
                    }
                }
                .padding(Space.s16)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .defaultScrollAnchor(.bottom)
            outcomes
            if drives, let s = session { composer(s) }
        }
        .contentSurface()
        .navigationTitle(name)
        .navigationSubtitle(subtitle)
        .navigationBarTitleDisplayMode(.inline)
        .task(id: phone.generation) {
            while !Task.isCancelled {
                // Found again after a read of the room's list failed.
                if session == nil && !missing { await find() }
                await readNewest()
                try? await Task.sleep(for: .seconds(2))
            }
        }
        .onChange(of: phone.generation) { clear() }
    }

    /// Above the entries: Earlier entries, or the Session's opening, and what the node says of
    /// the transcript and of the room's Session coverage.
    @ViewBuilder private var transcriptHead: some View {
        if missing {
            Text("This room no longer lists this Session for this phone.").secondaryText()
                .accessibilityIdentifier("session-missing")
        } else if let s = session, !s.canDrive {
            Text("Only members \(name) trusts with drive see inside this Session.").secondaryText()
                .accessibilityIdentifier("session-no-drive")
        } else if let s = session {
            if readingEarlier {
                ProgressView().accessibilityIdentifier("session-earlier-reading")
            } else if pages.older > 0 {
                Button("Earlier entries") {
                    readingEarlier = true
                    Task { await readEarlier() }
                }
                .accessibilityIdentifier("session-earlier")
            } else if read && !catchingUp && note == nil {
                // Nothing older is held and nothing is said to be missing: the Session's opening.
                Text("\(phone.sessionName(s, named: true)) opened · \(RoomTime.words(s.openedAtMs))")
                    .secondaryText()
                    .accessibilityIdentifier("session-beginning")
            }
            if read, s.nodeFingerprint != phone.fingerprint,
               pages.recoveryBefore != nil, pages.instance != nil {
                Button("Recover older Session history from author") {
                    Task { await requestOlderHistory() }
                }
                .disabled(historyWorking || gapWorking)
                .accessibilityIdentifier("session-history-recover")
            }
            if let status = historyStatus {
                Text("\(status.phase): \(status.detail)").font(Theme.small).secondaryText()
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("session-history-outcome")
                if status.request != nil,
                   ["more", "paused", "unavailable"].contains(status.phase) {
                    Button("Resume saved activity recovery") {
                        Task { await requestOlderHistory(action: "resume") }
                    }
                    .disabled(historyWorking || gapWorking)
                    .accessibilityIdentifier("session-history-resume")
                }
                if status.request != nil,
                   ["preparing", "pending", "more", "paused", "unavailable"].contains(status.phase) {
                    Button("Cancel saved activity recovery") {
                        Task { await requestOlderHistory(action: "cancel") }
                    }
                    .disabled(historyControlSending || gapWorking)
                    .accessibilityIdentifier("session-history-cancel")
                }
            }
            if let historyFailure {
                Text(historyFailure).font(Theme.small).secondaryText()
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("session-history-failure")
            }
            if !read && failure == nil {
                Text("Loading…").secondaryText().accessibilityIdentifier("session-loading")
            }
            if let failure {
                StateMark(kind: .danger, words: failure).accessibilityIdentifier("session-failure")
            }
            if let note {
                Text(note).secondaryText().fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("session-note")
            }
            if catchingUp {
                Text("This Session's activity is catching up; it shows what is indexed so far.")
                    .secondaryText().fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("session-catching-up")
            }
            if read {
                Text(pages.gapStatus.coverageNote).font(Theme.small).secondaryText()
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityIdentifier("session-coverage")
                if pages.instance != nil, let title = pages.gapStatus.recoveryActionTitle {
                    Button(title) { Task { await actOnSessionGap(acknowledge: false) } }
                        .disabled(gapWorking || historyWorking)
                        .accessibilityIdentifier("session-gap-recover")
                }
                if pages.instance != nil,
                   pages.gapStatus.actionSelector(acknowledge: true) != nil {
                    Button("Acknowledge unresolved older Session history") {
                        Task { await actOnSessionGap(acknowledge: true) }
                    }
                    .disabled(gapWorking || historyWorking)
                    .accessibilityHint("Ends only the recovery obligation, not records, receipts, key settlement or complete older coverage.")
                    .accessibilityIdentifier("session-gap-acknowledge")
                }
                if let gapOutcome {
                    Text(gapOutcome).font(Theme.small).secondaryText()
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("session-gap-outcome")
                }
            }
        } else if let failure {
            StateMark(kind: .danger, words: failure).accessibilityIdentifier("session-failure")
        } else {
            Text("Loading…").secondaryText().accessibilityIdentifier("session-loading")
        }
    }

    /// What came of the last prompt and the last interrupt; kept when the composer goes, so a
    /// refusal that says the Session ended stays said.
    @ViewBuilder private var outcomes: some View {
        if sent != nil || interrupted != nil {
            VStack(alignment: .leading, spacing: Space.s4) {
                if let sent { DriveSaid(result: sent, id: "session-said") }
                if let interrupted { DriveSaid(result: interrupted, id: "session-interrupt-said") }
            }
            .padding(.horizontal, Space.s16)
            .padding(.vertical, Space.s8)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func composer(_ s: FfiSession) -> some View {
        VStack(alignment: .leading, spacing: Space.s8) {
            HStack(spacing: Space.s8) {
                Button("Interrupt") { interrupt(s) }
                    .buttonStyle(VoxButtonStyle())
                    .disabled(interrupting)
                    .accessibilityLabel("Interrupt the turn \(name) is running")
                    .accessibilityIdentifier("session-interrupt")
                if interrupting {
                    ProgressView()
                    Text("Interrupting \(name)…").font(Theme.small).secondaryText()
                }
            }
            .accessibilityElement(children: .contain)
            HStack(alignment: .bottom, spacing: Space.s8) {
                // Sent exactly as typed: nothing is capitalized or corrected on the way.
                TextField("Prompt to \(name)", text: $draft, axis: .vertical)
                    .lineLimit(1...6)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .voxField()
                    .disabled(sending)
                    .accessibilityLabel("Prompt to \(name), as \(phone.name ?? "")")
                    .accessibilityIdentifier("session-prompt")
                if sending {
                    ProgressView().accessibilityLabel("Sending to \(name)…")
                        .accessibilityIdentifier("session-sending")
                } else {
                    Button("Send") { send(s) }
                        .buttonStyle(.voxPrimary)
                        .disabled(draft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                        .accessibilityIdentifier("session-send")
                }
            }
            Text("A prompt starting with / is sent as typed.").font(Theme.small).secondaryText()
        }
        .padding(Space.s8)
        .raisedSurface()
    }

    /// Find the Session as the room lists it: its words, whether it is open, whether this phone
    /// may see inside it.
    private func find() async {
        let generation = phone.generation
        guard phone.phase == .open else { return }
        do {
            let found = try await phone.session(room, node: node, id: id)
            guard generation == phone.generation else { return }
            session = found
            missing = found == nil
            failure = nil
        } catch {
            guard generation == phone.generation else { return }
            failure = sentence(error)
        }
    }

    /// Read the newest page: followed while no older page is held; else only said to be there,
    /// and each request held outside it that waits is read again by its own reference from the
    /// node's request index, so one answered or expired meanwhile shows what became of it and one
    /// still waiting keeps its controls; the window stays.
    private func readNewest() async {
        let generation = phone.generation
        guard phone.phase == .open, let s = session, s.canDrive else { return }
        do {
            let page = try await phone.sessionPage(room, s)
            guard generation == phone.generation, session?.opening == s.opening else { return }
            var next = pages
            next.newest(page, following: back == 0)
            if back > 0 { next.refreshRequests(page.entries) }
            if next != pages { pages = next }
            // What the node says of the Session holds wherever the reader is in it.
            note = page.note
            catchingUp = page.catchingUp
            failure = nil
            read = true
            guard back > 0 else { return }
            let newest = Set(page.entries.map(\.id))
            let held = pages.entries.compactMap { entry in
                entry.request.flatMap { $0.state == nil && !newest.contains(entry.id) ? $0.reference : nil }
            }
            var current: [FfiSessionEntry] = []
            for reference in held {
                let found = try await phone.sessionRequest(room, s, reference: reference)
                guard generation == phone.generation, session?.opening == s.opening else { return }
                if found.instance == pages.instance,
                   let row = found.entries.last(where: { $0.request?.reference == reference }) {
                    current.append(row)
                }
            }
            var again = pages
            again.refreshRequests(current)
            if again != pages { pages = again }
        } catch {
            guard generation == phone.generation else { return }
            failure = sentence(error)
        }
    }

    /// Recovery leaves the old coverage notice unresolved; only the separate button acknowledges it.
    private func actOnSessionGap(acknowledge: Bool) async {
        guard !gapWorking, !historyWorking, phone.phase == .open, let s = session, s.canDrive,
              let instance = pages.instance,
              let selector = pages.gapStatus.actionSelector(acknowledge: acknowledge) else { return }
        let generation = phone.generation
        gapWorking = true
        gapOutcome = nil
        defer {
            if generation == phone.generation { gapWorking = false }
        }
        do {
            let status = try await phone.sessionGapAction(room, instance: instance,
                                                          selector: selector,
                                                          acknowledge: acknowledge)
            guard generation == phone.generation, session?.opening == s.opening,
                  pages.instance == instance else { return }
            gapOutcome = status.detail
        } catch {
            guard generation == phone.generation, session?.opening == s.opening,
                  pages.instance == instance else { return }
            gapOutcome = sentence(error)
        }
        await readNewest()
    }

    /// One user-initiated author interval; status polling never requests another quantum.
    private func requestOlderHistory(action: String = "private-recover") async {
        guard !historyControlSending, action == "cancel" || !historyWorking,
              !gapWorking, phone.phase == .open,
              let s = session, s.canDrive, let instance = pages.instance else { return }
        guard action != "private-recover" || s.nodeFingerprint != phone.fingerprint else { return }
        let before = pages.entries.first?.id
        let request = action == "private-recover" ? nil : historyStatus?.request
        guard action == "private-recover" ? before != nil : request != nil else { return }
        let generation = phone.generation
        // Cancel owns the next result, even if the previous status read is still in flight.
        let observation = UUID()
        historyObservation = observation
        func current() -> Bool {
            historyObservation == observation && generation == phone.generation
                && session?.opening == s.opening && pages.instance == instance && !Task.isCancelled
        }
        historyWorking = true
        historyControlSending = true
        historyFailure = nil
        back = max(1, back)
        defer {
            if historyObservation == observation {
                historyControlSending = false
                historyWorking = false
            }
        }
        do {
            let node = try phone.open
            var status = try await node.roomHistoryDemand(room: room, instance: instance,
                action: action, before: action == "private-recover" ? before : nil,
                peer: action == "private-recover" ? s.nodeFingerprint : nil,
                author: action == "private-recover" ? s.nodeFingerprint : nil, request: request)
            guard current() else { return }
            historyControlSending = false
            if action != "cancel", let request, status.request != request {
                throw VoxError.Failed(reason: "The history request changed. Check the saved request before resuming.")
            }
            var savedRequest = status.request
            historyStatus = status
            guard status.phase != "busy" else { return }
            while ["preparing", "pending"].contains(status.phase) {
                try await Task.sleep(for: .seconds(1))
                guard current() else { return }
                status = try await node.roomHistoryDemand(room: room, instance: instance,
                    action: "status", before: nil, peer: nil, author: nil, request: nil)
                guard current() else { return }
                if let savedRequest, status.request != savedRequest {
                    throw VoxError.Failed(reason: "The history request changed. Check the saved request before resuming.")
                }
                savedRequest = status.request
                historyStatus = status
            }
            guard action != "cancel", let before, current(),
                  pages.entries.first?.id == before else { return }
            let page = try await phone.sessionPage(room, s, before: before)
            guard current() else { return }
            _ = pages.older(page, asked: before)
        } catch {
            guard current() else { return }
            historyFailure = sentence(error)
        }
    }

    /// Read the page before the first entry held (Earlier entries).
    private func readEarlier() async {
        defer { readingEarlier = false }
        let generation = phone.generation
        guard let s = session, let cursor = pages.before else { return }
        do {
            let page = try await phone.sessionPage(room, s, before: cursor)
            guard generation == phone.generation, session?.opening == s.opening else { return }
            if pages.older(page, asked: cursor) {
                back += 1
            }
        } catch {
            guard generation == phone.generation else { return }
            failure = sentence(error)
        }
    }

    /// Type the prompt into the session, exactly as typed. Taken, it leaves the field (unless the
    /// person changed it meanwhile); refused or not known, it stays, and is never sent again by
    /// itself (D13).
    private func send(_ s: FfiSession) {
        let text = draft
        guard !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty, !sending else { return }
        sending = true
        sent = nil
        let generation = phone.generation
        Task {
            let result = await phone.drive(room, s, .text(text: text))
            sending = false
            guard generation == phone.generation else { return }
            sent = result
            if result.taken, draft == text { draft = "" }
            if case .refused = result { await find() }
        }
    }

    /// Interrupt the turn it is running (Esc), live while a prompt waits (D13).
    private func interrupt(_ s: FfiSession) {
        guard !interrupting else { return }
        interrupting = true
        interrupted = nil
        let generation = phone.generation
        Task {
            let result = await phone.drive(room, s, .interrupt)
            interrupting = false
            guard generation == phone.generation else { return }
            interrupted = result
            if case .refused = result { await find() }
        }
    }

    /// Forget everything shown: the node stopped or opened anew (IO-13).
    private func clear() {
        session = nil
        missing = false
        pages.clear()
        back = 0
        note = nil
        catchingUp = false
        read = false
        readingEarlier = false
        gapWorking = false
        gapOutcome = nil
        historyWorking = false
        historyControlSending = false
        historyObservation = UUID()
        historyStatus = nil
        historyFailure = nil
        failure = nil
        draft = ""
        sending = false
        sent = nil
        interrupting = false
        interrupted = nil
    }
}

/// One entry of a Session (the Mac's `SessionEntryRow`, LY-5): a tool step folds to one line with
/// Details; replies, questions and approvals are whole, a request with its card.
private struct EntryRow: View {
    @ObservedObject var phone: Phone
    let room: String
    let session: FfiSession
    let entry: FfiSessionEntry
    let answerable: Bool
    @State private var details = false

    private var whole: Bool { ["reply", "question", "approval"].contains(entry.kind) }

    var body: some View {
        VStack(alignment: .leading, spacing: Space.s4) {
            if let request = entry.request {
                RequestCard(phone: phone, room: room, session: session, request: request,
                            about: entry.line, answerable: answerable)
                if !entry.details.isEmpty {
                    Text(entry.details).font(request.isQuestion ? Theme.text : Theme.mono)
                        .fixedSize(horizontal: false, vertical: true)
                }
            } else if let presentation = entry.presentation {
                HStack(alignment: .firstTextBaseline, spacing: Space.s8) {
                    Text(presentation.heading).fontWeight(.semibold)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    Text(presentation.status).secondaryText()
                    if !whole && !entry.details.isEmpty { detailsButton }
                }
                if !presentation.body.isEmpty {
                    PagedSemanticText(text: presentation.body, markdown: entry.kind != "tool")
                }
            } else {
                HStack(alignment: .firstTextBaseline, spacing: Space.s8) {
                    Text(entry.line).font(whole ? Theme.text : Theme.mono)
                        .fixedSize(horizontal: false, vertical: true)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .accessibilityIdentifier("entry-line-\(entry.id)")
                    if !whole && !entry.details.isEmpty { detailsButton }
                }
                if whole && !entry.details.isEmpty {
                    Text(entry.details).font(Theme.text).fixedSize(horizontal: false, vertical: true)
                }
            }
            if details && !whole {
                PagedSemanticText(text: entry.details, markdown: false)
                    .font(Theme.mono).secondaryText()
                    .accessibilityIdentifier("entry-details-text-\(entry.id)")
            }
        }
    }

    private var detailsButton: some View {
        Button(details ? "Hide details" : "Details") { details.toggle() }
            .font(Theme.small)
            .accessibilityIdentifier("entry-details-\(entry.id)")
    }
}
