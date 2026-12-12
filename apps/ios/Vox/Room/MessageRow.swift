// One message in a room's General (S6), drawn by its kind. A new kind of message (an ask, H-8; a
// file's card, H-29) adds its case here and its view in its own file; every other message is a
// `SayRow`.

import SwiftUI

struct MessageRow: View {
    @ObservedObject var phone: Phone
    /// The room it is in.
    let room: String
    let message: RoomMessage
    /// Under this node's own message: who read it, by the person's names for them (R-6).
    var readBy: [String] = []
    /// Under this node's own message nobody has read: where it is (R-6, D9).
    var whereabouts: String? = nil
    /// Under this node's own share: who pulled it (F-7; H-29).
    var pulledBy: [String] = []
    /// A file offer's verified copy on this node, as the node last said (H-29).
    var pulled: String? = nil
    /// A file offer's pull not done, as the node last said (H-29).
    var pulling: PullState? = nil

    var body: some View {
        switch message.kind {
        case "ask": AskCard(message: message, me: phone.fingerprint)
        // A share's announcement: its card (S26).
        case _ where message.file != nil && !message.owed:
            FileCard(phone: phone, room: room, message: message, file: message.file!, pulled: pulled,
                     pulling: pulling, pulledBy: pulledBy, readBy: readBy, whereabouts: whereabouts)
        default:
            SayRow(message: message, me: phone.fingerprint, readBy: readBy, whereabouts: whereabouts)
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
    var readBy: [String] = []
    var whereabouts: String? = nil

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
            // Under this node's own message, the Mac's words: who read it, else where it is.
            if message.author == me {
                if !readBy.isEmpty {
                    Text("read by \(readBy.joined(separator: ", "))").font(Theme.small).secondaryText()
                        .accessibilityIdentifier("read-by-\(message.id)")
                } else if let whereabouts {
                    Text(whereabouts).font(Theme.small).secondaryText()
                        .accessibilityIdentifier("whereabouts-\(message.id)")
                }
            }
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
        .accessibilityLabel(message.spoken(me: me, readBy: readBy, whereabouts: whereabouts))
        .accessibilityIdentifier("message-\(message.id)")
    }
}
