// One message in a room's General (S6), drawn by its kind. A new kind of message (an ask, H-8; a
// file's card, H-29) adds its case here and its view in its own file; every other message is a
// `SayRow`.

import SwiftUI

struct MessageRow: View {
    let message: RoomMessage
    /// This node's fingerprint.
    let me: String

    var body: some View {
        switch message.kind {
        case "ask": AskCard(message: message, me: me)
        default: SayRow(message: message, me: me)
        }
    }
}

/// A message as the Mac's `MessageRow` draws one: its author by the person's alias (bold; `you`
/// for this node), its time, `▲ urgent`, `to you`, `arrived late`, then its text; an accent bar at
/// its leading edge when it is addressed to this node (ADR-033 LY-10). VoiceOver reads it as one
/// sentence, the Mac's.
struct SayRow: View {
    let message: RoomMessage
    let me: String

    private var addressedToMe: Bool { message.to.contains(me) || message.level == .toYou }

    var body: some View {
        VStack(alignment: .leading, spacing: Space.s4) {
            HStack(spacing: Space.s8) {
                Text(message.writer(me: me)).fontWeight(.bold)
                    .accessibilityIdentifier("author-\(message.id)")
                Text(TimelineTime.short(message.createdMillis))
                    .font(Theme.small).monospacedDigit().secondaryText()
                if message.urgent { StateMark(kind: .attention, words: "urgent") }
                if message.to.contains(me) { Text("to you").eyebrow() }
                if message.late { Text("arrived late").eyebrow().secondaryText() }
            }
            Text(message.shownBody)
                .font(Theme.text)
                .textSelection(.enabled)
        }
        .padding(.leading, addressedToMe ? Space.s8 : 0)
        .overlay(alignment: .leading) {
            if addressedToMe {
                Rectangle().fill(VoxTokens.Colors.accent)
                    .frame(width: 3)
                    .accessibilityHidden(true)
            }
        }
        .accessibilityElement(children: .contain)
        .accessibilityLabel(message.spoken(me: me))
        .accessibilityIdentifier("message-\(message.id)")
    }
}
