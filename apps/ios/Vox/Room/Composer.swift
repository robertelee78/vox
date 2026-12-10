// The composer (S6; ADR-033 CO-1): one slim line on bg.raised, the field on bg.overlay with a
// line.hair edge, and Send, which posts as this node. A refusal is vox-core's sentence under it,
// and the text stays in the field (E-7).

import SwiftUI

struct Composer: View {
    @ObservedObject var phone: Phone
    let room: String
    /// The room's name, as the field's placeholder says it.
    let name: String
    /// The message it replies to, in its thread; empty in General.
    var re = ""
    @State private var text = ""
    @State private var sending = false
    @State private var refusal: String?

    private var empty: Bool { text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }

    var body: some View {
        VStack(alignment: .leading, spacing: Space.s4) {
            if let refusal {
                StateMark(kind: .danger, words: refusal).accessibilityIdentifier("composer-refusal")
            }
            HStack(alignment: .bottom, spacing: Space.s8) {
                // The paperclip (Photos…, Files…: S26, H-29) goes here, before the field.
                TextField("Message \(name)", text: $text, axis: .vertical)
                    .lineLimit(1...6)
                    .voxField()
                    .accessibilityLabel("Message \(name), as \(phone.name ?? "")")
                    .accessibilityIdentifier("composer-field")
                if sending {
                    ProgressView().accessibilityLabel("sending…")
                        .accessibilityIdentifier("composer-sending")
                } else {
                    Button("Send") { send() }
                        .buttonStyle(.voxPrimary)
                        .disabled(empty)
                        .accessibilityIdentifier("composer-send")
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
                try await phone.post(said, to: room, re: re)
                if text == said { text = "" }
            } catch {
                refusal = sentence(error)
            }
            sending = false
        }
    }
}
