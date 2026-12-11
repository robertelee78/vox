// The answer composer (S7; ADR-057 H-8, IO-1), in an ask's thread in place of the reply composer: a
// quote bar "Answering studio" with ✕ to cancel, the field "Your answer", and Send, which posts a
// typed `answer` in reply to the ask (H-1). A refusal is vox-core's sentence under it, and the text
// stays in the field (E-7).

import SwiftUI

struct AnswerComposer: View {
    @ObservedObject var phone: Phone
    let room: String
    /// The ask's id: all the composer needs to answer it, before the ask itself is read.
    let ask: String
    /// Who asked it, once the ask is read.
    let asker: String?
    /// The answer was sent: as the node holds it, when it could be read back.
    let sent: (RoomMessage?) -> Void
    /// ✕: answering is given up.
    let cancel: () -> Void
    @State private var text = ""
    @State private var sending = false
    @State private var refusal: String?

    private var empty: Bool { text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }

    var body: some View {
        VStack(alignment: .leading, spacing: Space.s4) {
            HStack(alignment: .firstTextBaseline, spacing: Space.s8) {
                Text(asker.map { "Answering \($0)" } ?? "Answering")
                    .font(Theme.small).secondaryText()
                Spacer(minLength: Space.s4)
                Button { cancel() } label: { Image(systemName: "xmark") }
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
                    Button("Send") { send() }
                        .buttonStyle(.voxPrimary)
                        .disabled(empty)
                        .accessibilityIdentifier("answer-send")
                }
            }
        }
        .padding(Space.s8)
        .raisedSurface()
    }

    private func send() {
        guard !sending, !empty else { return }
        sending = true
        refusal = nil
        let said = text
        // A stop while sending clears what the screen showed: what comes back after it is dropped
        // (IO-13).
        let generation = phone.generation
        Task {
            do {
                let posted = try await phone.answer(said, to: ask, in: room)
                guard generation == phone.generation else {
                    sending = false
                    return
                }
                if text == said { text = "" }
                sent(posted)
            } catch {
                guard generation == phone.generation else {
                    sending = false
                    return
                }
                refusal = sentence(error)
            }
            sending = false
        }
    }
}
