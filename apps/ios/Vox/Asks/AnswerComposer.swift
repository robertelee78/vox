// The answer composer (S7; ADR-057 H-8, IO-1), in an ask's thread in place of the reply composer: a
// quote bar "Answering studio" with ✕ to cancel, the field "Your answer", and Send, which posts a
// typed `answer` in reply to the ask (H-1). A refusal is vox-core's sentence under it, and the text
// stays in the field (E-7).

import SwiftUI

struct AnswerComposer: View {
    @ObservedObject var phone: Phone
    let room: String
    let ask: RoomMessage
    @Environment(\.dismiss) private var dismiss
    @State private var text = ""
    @State private var sending = false
    @State private var refusal: String?

    private var empty: Bool { text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }

    var body: some View {
        VStack(alignment: .leading, spacing: Space.s4) {
            HStack(alignment: .firstTextBaseline, spacing: Space.s8) {
                Text("Answering \(ask.writer(me: phone.fingerprint))")
                    .font(Theme.small).secondaryText()
                Spacer(minLength: Space.s4)
                Button { dismiss() } label: { Image(systemName: "xmark") }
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
        Task {
            do {
                try await phone.answer(said, to: ask.id, in: room)
                if text == said { text = "" }
            } catch {
                refusal = sentence(error)
            }
            sending = false
        }
    }
}
