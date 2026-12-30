// A thread (S6's thread screen; ADR-033 TH-2): a General message and the replies in its thread,
// pushed from the summary under it (the phone has no right panel). A reply typed here is posted in
// the thread, by the one set of reply rules (ADR-057 H-1).

import SwiftUI

/// Under a General message that starts a thread, the Mac's summary ("3 replies · ann, bea ·
/// 14:20"); tapping it opens the thread. Nothing when it has no replies.
struct ThreadSummaryLine: View {
    let summary: ThreadSummary
    let open: () -> Void

    var body: some View {
        if summary.replyCount > 0 {
            Button(action: open) {
                Text(summary.words).font(Theme.small).foregroundStyle(VoxTokens.Colors.accent)
            }
            .buttonStyle(.plain)
            .accessibilityHint("Opens the thread")
            .accessibilityIdentifier("thread-summary-\(summary.root)")
        }
    }
}

/// A thread: its start and its replies, read a bounded window at a time from the thread itself
/// (`Phone.thread`), never the room's history around it. `root` is the thread's start, its
/// canonical id: a reply opens its thread's start (`message.thread`), never itself. Replies seen
/// are marked read, and under this node's own the words say who read them, as in General.
struct ThreadScreen: View {
    @ObservedObject var phone: Phone
    let room: String
    /// The thread's start, in General.
    let root: String
    /// The id of the ask being answered here (S7, H-8), from its card's Answer in General: the
    /// answer composer, not the reply composer.
    var answering = ""
    /// The ask in this thread the person chose to answer here, in place (H-8).
    @State private var picked: String?
    /// The answers sent from here, as the node holds them, in the order sent: each shown after the
    /// replies read until a window read holds it (H-8), no reading on through the thread to find it.
    @State private var sent: [RoomMessage] = []
    @Environment(\.dismiss) private var dismiss
    @State private var start: RoomMessage?
    /// The windows read, oldest first.
    @State private var replies: [RoomMessage] = []
    /// Where later replies continue, when there are more than the windows read.
    @State private var later: String?
    @State private var instance = Data()
    @State private var footers: [String: MessageFooter] = [:]
    /// The file offers' verified copies here and the pulls not done, as the node last said (S26).
    @State private var pulled: [String: String] = [:]
    @State private var pulling: [String: PullState] = [:]
    @State private var failure: String?
    @State private var historyStatus: FfiHistoryDemandStatus?
    @State private var requestingHistory = false
    @State private var historyTask: Task<Void, Never>?
    /// A Later replies read is under way: another waits for it.
    @State private var loadingLater = false

    private var rows: [RoomMessage] { (start.map { [$0] } ?? []) + shownReplies }
    /// The replies read, and the answers sent from here that no window read holds yet (H-8).
    private var shownReplies: [RoomMessage] {
        let read = Set(replies.map(\.id))
        return replies + sent.filter { !read.contains($0.id) }
    }
    /// The ask being answered on this screen, if any (H-8).
    private var asking: String? { picked ?? (answering.isEmpty ? nil : answering) }

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: Space.s16) {
                    if let start {
                        row(start)
                        Hairline()
                    } else if phone.rooms.first(where: { $0.id == room })?.olderMessagesNotLoaded == true {
                        Text("Older messages not loaded").secondaryText()
                        Button("Load older history") { historyTask = Task { await requestOlderHistory() } }
                            .disabled(requestingHistory || instance.isEmpty)
                        if let historyStatus {
                            Text(historyStatus.detail).secondaryText()
                            if historyStatus.request != nil && ["more", "paused", "unavailable"].contains(historyStatus.phase) {
                                Button("Resume") { historyTask = Task { await requestOlderHistory(resume: true) } }
                                    .disabled(requestingHistory)
                            }
                        }
                    }
                    ForEach(shownReplies, id: \.id) { row($0) }
                    if later != nil {
                        Button("Later replies") { Task { await readLater() } }
                            .disabled(loadingLater)
                            .accessibilityIdentifier("thread-later")
                    }
                    if let failure {
                        StateMark(kind: .danger, words: failure).accessibilityIdentifier("thread-failure")
                    }
                }
                .environment(\.heldRoom, HeldRoom(id: room, messages: rows, answering: asking ?? "",
                                                  answer: { picked = $0 }))
                .padding(Space.s16)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .defaultScrollAnchor(.bottom)
            .marksSeen(phone: phone, room: room, rows: rows)
            if let asking {
                AnswerComposer(phone: phone, room: room, ask: asking,
                               asker: rows.first { $0.id == asking }?.writer(me: phone.fingerprint),
                               sent: { posted in
                                   if let posted, !sent.contains(where: { $0.id == posted.id }) {
                                       sent.append(posted)
                                   }
                               },
                               // In place, cancelling gives the thread its reply composer back; the
                               // thread opened from General to answer is left.
                               cancel: { if picked != nil { picked = nil } else { dismiss() } })
            } else {
                Composer(phone: phone, room: room, name: "thread",
                         re: start == nil ? (shownReplies.last?.id ?? root) : root)
            }
        }
        .contentSurface()
        .navigationTitle("Thread")
        .navigationBarTitleDisplayMode(.inline)
        .task(id: [phone.arrivals[room, default: 0], phone.generation]) { await read() }
        .task(id: phone.generation) {
            // Read records arrive with no callback: the words are read again every two seconds,
            // only while the thread is on the screen and the node is open.
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(2))
                guard !Task.isCancelled, phone.phase == .open else { continue }
                await readFooters()
                guard !Task.isCancelled, phone.phase == .open else { continue }
                await readPulls()
            }
        }
        .onDisappear { historyTask?.cancel() }
        // Stopped: what the thread showed is cleared, the route kept (IO-13, IO-25 ruling 7).
        .onChange(of: phone.generation) {
            start = nil
            replies = []
            later = nil
            instance = Data()
            footers = [:]
            pulled = [:]
            pulling = [:]
            failure = nil
            historyTask?.cancel()
            historyTask = nil
            historyStatus = nil
            requestingHistory = false
            sent = []
        }
    }

    private func row(_ message: RoomMessage) -> some View {
        MessageRow(phone: phone, room: room, message: message,
                   readBy: footers[message.id]?.readBy ?? [], whereabouts: footers[message.id]?.whereabouts,
                   pulledBy: footers[message.id]?.pulledBy ?? [],
                   pulled: pulled[message.id], pulling: pulling[message.id])
            .timelineRow(message.id)
    }

    /// Read the thread's start and its first window, then as many later windows as were read
    /// before, so an arrival keeps what the person paged to.
    private func read() async {
        let generation = phone.generation
        guard phone.phase == .open else { return }
        do {
            var rootFailure: String?
            let first: RoomMessage?
            do {
                first = try await phone.threadRoot(room, root: root)
            } catch {
                first = nil
                rootFailure = sentence(error)
            }
            var window = try await phone.thread(room, root: root)
            var read = window.messages
            while let next = window.after, read.count < max(replies.count, 1) {
                // Continued only in the saved room the first window came from.
                window = try await phone.thread(room, root: root, after: next, instance: window.instance)
                read += window.messages
            }
            // Where its files stand, read before the rows are shown: a card is drawn with them.
            let offers = ((first.map { [$0] } ?? []) + read).filter { $0.file != nil }.map(\.id)
            let files = offers.isEmpty ? nil : try? await phone.pulls(room, of: offers)
            guard generation == phone.generation else { return }
            if let files {
                pulled = files.pulled
                pulling = files.pulling
            }
            start = first
            replies = read.filter(\.isConversation)
            later = window.after
            instance = window.instance
            failure = rootFailure
            await readFooters()
        } catch {
            guard generation == phone.generation else { return }
            failure = sentence(error)
        }
    }

    private func requestOlderHistory(resume: Bool = false) async {
        guard !requestingHistory, !instance.isEmpty else { return }
        let generation = phone.generation, savedInstance = instance
        let before = shownReplies.first?.id
        let request = resume ? historyStatus?.request : nil
        guard !resume || request != nil else { return }
        requestingHistory = true
        defer { requestingHistory = false }
        do {
            let node = try phone.open
            var status = try await node.roomHistoryDemand(room: room, instance: savedInstance,
                action: resume ? "resume" : (before == nil ? "newest" : "older"),
                before: resume ? nil : before, peer: nil, author: nil, request: request)
            while ["preparing", "pending"].contains(status.phase) {
                guard generation == phone.generation, instance == savedInstance, !Task.isCancelled else { return }
                historyStatus = status
                try await Task.sleep(for: .seconds(1))
                status = try await node.roomHistoryDemand(room: room, instance: savedInstance,
                    action: "status", before: nil, peer: nil, author: nil, request: nil)
            }
            guard generation == phone.generation, instance == savedInstance, !Task.isCancelled else { return }
            historyStatus = status
            phone.refresh()
            await read()
        } catch {
            guard generation == phone.generation, instance == savedInstance, !Task.isCancelled else { return }
            failure = sentence(error)
        }
    }

    /// The window after the replies held.
    private func readLater() async {
        let generation = phone.generation
        guard !loadingLater, let after = later else { return }
        loadingLater = true
        defer { loadingLater = false }
        do {
            let window = try await phone.thread(room, root: root, after: after, instance: instance)
            // Shown only while the replies held still continue at that cursor.
            guard generation == phone.generation, later == after else { return }
            replies += window.messages.filter(\.isConversation)
            later = window.after
            await readFooters()
        } catch {
            guard generation == phone.generation else { return }
            failure = sentence(error)
        }
    }

    /// Where the file offers shown here stand on this node (S26), read for those alone.
    private func readPulls() async {
        let generation = phone.generation
        let offers = rows.filter { $0.file != nil }.map(\.id)
        guard !offers.isEmpty, let read = try? await phone.pulls(room, of: offers),
              generation == phone.generation else { return }
        if read.pulled != pulled { pulled = read.pulled }
        if read.pulling != pulling { pulling = read.pulling }
    }

    /// The words under this node's own messages here, read exactly for them (R-6).
    private func readFooters() async {
        let generation = phone.generation
        guard !instance.isEmpty,
              let read = try? await phone.footers(room, instance: instance, of: rows),
              generation == phone.generation else { return }
        if read != footers { footers = read }
    }
}
