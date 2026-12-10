// An ask and its answer (S7; ADR-057 H-8, IO-1): the ask's thread as a pushed screen, the ask's
// card at the top without its Answer button, the thread's replies oldest first, and the answer
// composer: a quote bar "Answering studio" with ✕ to cancel, the field "Your answer", and Send,
// which posts a typed `answer` in reply to the ask (H-1). A refusal is vox-core's sentence under
// it, and the text stays in the field (E-7).

import SwiftUI

struct AskScreen: View {
    @ObservedObject var phone: Phone
    let room: String
    /// The ask's id.
    let ask: String
    @Binding var path: [Screen]
    /// The room's messages from the ask to the newest, as last read.
    @State private var held: [RoomMessage] = []
    @State private var failure: String?
    @State private var text = ""
    @State private var sending = false
    @State private var refusal: String?

    private var asked: RoomMessage? { held.first { $0.id == ask } }
    private var replies: [RoomMessage] {
        held.filter { $0.id != ask && ($0.thread == ask || $0.re == ask) && $0.isConversation }
    }
    private var name: String {
        guard let room = phone.rooms.first(where: { $0.id == room }), !room.name.isEmpty else {
            return String(room.prefix(12))
        }
        return room.name
    }
    private var empty: Bool { text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: Space.s16) {
                    if let asked {
                        AskCard(message: asked, me: phone.fingerprint, answering: true)
                    } else if let failure {
                        StateMark(kind: .danger, words: failure).accessibilityIdentifier("ask-failure")
                    } else {
                        ProgressView()
                    }
                    ForEach(replies, id: \.id) { MessageRow(message: $0, me: phone.fingerprint) }
                }
                .environment(\.heldRoom, HeldRoom(id: room, messages: held))
                .padding(Space.s16)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .defaultScrollAnchor(.bottom)
            if let asked { composer(asked) }
        }
        .contentSurface()
        .navigationTitle("Thread")
        .navigationSubtitle(name)
        .navigationBarTitleDisplayMode(.inline)
        .task(id: phone.arrivals[room, default: 0]) { await readThread() }
    }

    private func composer(_ asked: RoomMessage) -> some View {
        VStack(alignment: .leading, spacing: Space.s4) {
            HStack(alignment: .firstTextBaseline, spacing: Space.s8) {
                Text("Answering \(asked.writer(me: phone.fingerprint))")
                    .font(Theme.small).secondaryText()
                Spacer(minLength: Space.s4)
                Button { path.removeLast() } label: { Image(systemName: "xmark") }
                    .accessibilityLabel("Cancel answering")
                    .accessibilityIdentifier("answer-cancel")
            }
            if let refusal {
                StateMark(kind: .danger, words: refusal).accessibilityIdentifier("answer-refusal")
            }
            HStack(alignment: .bottom, spacing: Space.s8) {
                TextField("Your answer", text: $text, axis: .vertical)
                    .lineLimit(1...6)
                    .voxField()
                    .accessibilityIdentifier("answer-field")
                if sending {
                    ProgressView().accessibilityLabel("sending…")
                        .accessibilityIdentifier("answer-sending")
                } else {
                    Button("Send") { send(asked) }
                        .buttonStyle(.voxPrimary)
                        .disabled(empty)
                        .accessibilityIdentifier("answer-send")
                }
            }
        }
        .padding(Space.s8)
        .raisedSurface()
    }

    private func send(_ asked: RoomMessage) {
        guard !sending, !empty else { return }
        sending = true
        refusal = nil
        let said = text
        Task {
            do {
                try await phone.answer(said, to: asked.id, in: room)
                if text == said { text = "" }
            } catch {
                refusal = sentence(error)
            }
            sending = false
        }
    }

    /// Read the room from its newest page back to the ask, waiting out a refresh of saved history.
    private func readThread() async {
        var messages: [RoomMessage] = []
        var before: String?
        while !Task.isCancelled {
            do {
                let page = try await phone.read(room, before: before)
                if page.refreshing {
                    try? await Task.sleep(for: .seconds(1))
                    continue
                }
                messages = page.messages + messages
                guard let first = page.messages.first, page.older > 0,
                      !messages.contains(where: { $0.id == ask }) else { break }
                before = first.id
            } catch {
                failure = sentence(error)
                return
            }
        }
        guard !Task.isCancelled else { return }
        held = messages
        failure = messages.contains { $0.id == ask } ? nil : "This room no longer holds the ask."
    }
}
