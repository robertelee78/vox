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

struct ThreadScreen: View {
    @ObservedObject var phone: Phone
    let room: String
    /// The thread's starting message, in General.
    let root: String
    /// The ask being answered here (S7, H-8), from its card's Answer: the answer composer, not the
    /// reply composer.
    var answering: RoomMessage? = nil
    /// The room's rows read from the newest back to the thread's start, oldest first.
    @State private var held: [RoomMessage] = []
    @State private var failure: String?

    private var start: RoomMessage? { held.first { $0.id == root } }
    private var replies: [RoomMessage] { held.filter { $0.thread == root && $0.isConversation } }

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: Space.s16) {
                    if let start {
                        MessageRow(message: start, me: phone.fingerprint)
                        Hairline()
                    }
                    ForEach(replies, id: \.id) { MessageRow(message: $0, me: phone.fingerprint) }
                    if let failure {
                        StateMark(kind: .danger, words: failure).accessibilityIdentifier("thread-failure")
                    }
                }
                .environment(\.heldRoom, HeldRoom(id: room, messages: held, answering: answering?.id ?? ""))
                .padding(Space.s16)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .defaultScrollAnchor(.bottom)
            if let answering {
                AnswerComposer(phone: phone, room: room, ask: answering)
            } else {
                Composer(phone: phone, room: room, name: "thread", re: root)
            }
        }
        .contentSurface()
        .navigationTitle("Thread")
        .navigationBarTitleDisplayMode(.inline)
        .task(id: phone.arrivals[room, default: 0]) { await read() }
    }

    /// Read the room from its newest page back until the thread's start is held: every reply
    /// follows it, so the rows from it to the newest hold them all.
    private func read() async {
        var rows: [RoomMessage] = []
        var before: String?
        do {
            while !Task.isCancelled {
                let page = try await phone.read(room, before: before)
                if page.refreshing {
                    try? await Task.sleep(for: .seconds(1))
                    continue
                }
                rows = page.messages + rows
                if rows.contains(where: { $0.id == root }) || page.older == 0 { break }
                guard let first = page.messages.first?.id else { break }
                before = first
            }
            held = rows
            failure = nil
        } catch {
            failure = sentence(error)
        }
    }
}
