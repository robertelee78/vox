// An ask in a room (S6, S7; ADR-057 H-8, ADR-020 4.11): its own card, not a plain message. Eyebrow
// ASK, "to you" when it is addressed to this node, who asked, the question, and Answer, which opens
// the ask's thread with the answer composer (S7). Once answered, "answered by you at 14:05" and the
// answer quoted.

import SwiftUI

/// The room a message row is drawn in and the messages held with it: what an ask's card reads its
/// answers from, and the room its Answer opens in. `thread` is the thread on the screen, if any.
struct HeldRoom {
    var id = ""
    var messages: [RoomMessage] = []
    var thread = ""
}

extension EnvironmentValues {
    @Entry var heldRoom = HeldRoom()
}

extension RoomMessage {
    /// Whether it is addressed to the node `me`: to its fingerprint, or to one of its Sessions.
    func addresses(_ me: String) -> Bool {
        to.contains { $0 == me || $0.hasPrefix(me + "/") }
    }
}

struct AskCard: View {
    let message: RoomMessage
    /// This node's fingerprint.
    let me: String
    @Environment(\.heldRoom) private var room

    /// The answers held in reply to it, oldest first.
    private var answers: [RoomMessage] {
        room.messages.filter { $0.kind == "answer" && $0.re == message.id }
    }

    private var forMe: Bool { message.addresses(me) }

    private func answered(_ answer: RoomMessage) -> String {
        "answered by \(answer.writer(me: me)) at \(TimelineTime.short(answer.createdMillis))"
    }

    /// The card as one sentence for VoiceOver: "Ask from studio, to you, at …: the question".
    private var spoken: String {
        var parts = ["Ask from \(message.writer(me: me))"]
        if forMe { parts.append("to you") }
        if message.urgent { parts.append("urgent") }
        parts.append("at \(TimelineTime.full(message.createdMillis))")
        var said = parts.joined(separator: ", ") + ": " + message.shownBody
        for answer in answers { said += "; \(answered(answer)): \(answer.shownBody)" }
        return said
    }

    @ViewBuilder private var marks: some View {
        Text("Ask").eyebrow().secondaryText()
        if forMe { Text("to you").eyebrow() }
        if message.urgent { StateMark(kind: .attention, words: "urgent") }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Space.s8) {
            // Side by side, or one above the other where they do not fit (Dynamic Type, IO-25).
            ViewThatFits(in: .horizontal) {
                HStack(spacing: Space.s8) { marks }
                VStack(alignment: .leading, spacing: Space.s4) { marks }
            }
            Text("from \(message.writer(me: me))")
                .font(Theme.small).secondaryText()
            Text(message.shownBody)
                .font(Theme.text)
                .textSelection(.enabled)
            ForEach(answers, id: \.id) { answer in
                VStack(alignment: .leading, spacing: Space.s4) {
                    Text(answered(answer)).font(Theme.small).secondaryText()
                    Text(answer.shownBody).font(Theme.text).italic()
                }
                .accessibilityElement(children: .combine)
                .accessibilityIdentifier("ask-answered-\(answer.id)")
            }
            // In its own thread (S7) the answer composer is under it: no Answer.
            if room.thread != message.id && !answers.contains(where: { $0.author == me }) {
                NavigationLink(value: Screen.thread(room: room.id, root: message.id)) {
                    Text("Answer")
                }
                .buttonStyle(.voxPrimary)
                .accessibilityIdentifier("ask-answer-\(message.id)")
            }
        }
        .padding(Space.s12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .cardOutline()
        .accessibilityElement(children: .contain)
        .accessibilityLabel(spoken)
        .accessibilityIdentifier("ask-\(message.id)")
    }
}
