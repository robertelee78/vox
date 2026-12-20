// A room in Rooms (S4), as the Mac's sidebar row draws one (`MainWindow.swift` `RoomRow`): its
// name and the time of its newest message, then that message ("who: text"); while something waits
// on the person, what waits instead, with a count in the accent (ADR-028 W-2).

import SwiftUI

struct RoomRow: View {
    let room: Room
    /// Its newest message the phone has read, if any.
    let latest: RoomMessage?
    /// The trust offers it holds (K-15).
    let offers: [OfferInfo]
    /// The asks in it addressed to the person and not answered (H-8).
    let asks: [RoomMessage]
    let me: String
    /// Its unread state, as the node says it, once read.
    var unread: RoomUnread? = nil
    /// The approvals and questions its Sessions hold for the person, as the node counts them.
    var sessions: FfiSessionsWaiting? = nil

    private var unreadCount: Int { Int((unread?.addressed ?? 0) + (unread?.new ?? 0)) }
    /// The badge's number: what is unread, else what waits (the Mac's rule, `RoomMarks`).
    private var count: Int { RoomMarks.badge(unread: unreadCount, waiting: waits.count) }
    private var mark: String? {
        RoomMarks.mark(addressed: Int(unread?.addressed ?? 0), urgent: Int(unread?.urgent ?? 0),
                       waiting: Int(sessions?.waiting ?? 0))
    }
    /// Something waits on the person: the badge in `accent`, else `accent.deep` (W-2).
    private var needsYou: Bool { !waits.isEmpty || (unread?.addressed ?? 0) > 0 }

    /// What waits on the person here, each in the words its row says it in, the first shown.
    /// An ask waits as its row would preview it: "studio: the question". Each Session request is
    /// one wait; they are said together, in the Mac's words (CL-2).
    private var waits: [String] {
        var words = offers.map(\.waiting) + asks.map { $0.preview(me: me) }
        let requests = Int(sessions?.waiting ?? 0)
        if requests > 0 {
            let said = requests == 1 ? "a Session needs you" : "\(requests) Session requests need you"
            words += Array(repeating: said, count: requests)
        }
        return words
    }

    private var name: String { room.name.isEmpty ? String(room.id.prefix(12)) : room.name }

    private var preview: String {
        if room.preparing {
            return room.waiting.isEmpty ? "Preparing room history" : "Preparing: waiting for \(room.waiting)"
        }
        // A count still catching up is said to be so, a zero too, whichever wait the line leads
        // with: it is what the node holds so far, not the room's (ADR-056 D-4).
        if sessions?.catchingUp == true {
            let suffix = room.olderMessagesNotLoaded ? " · Older messages not loaded" : ""
            guard let first = waits.first else { return "Session requests: catching up" + suffix }
            let sessionLeads = offers.isEmpty && asks.isEmpty
            return first + (sessionLeads ? ", catching up" : " · Session requests catching up") + suffix
        }
        let first = waits.first ?? latest?.preview(me: me) ?? ""
        if room.olderMessagesNotLoaded {
            return first.isEmpty ? "Older messages not loaded" : first + " · Older messages not loaded"
        }
        return first
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Space.s4) {
            HStack(alignment: .firstTextBaseline, spacing: Space.s8) {
                Text(name).fontWeight(.semibold).lineLimit(1).truncationMode(.tail)
                if let mark {
                    Text(mark).font(Theme.small).fontWeight(.semibold)
                        .accessibilityIdentifier("room-mark-\(room.id)")
                }
                Spacer(minLength: Space.s4)
                if let latest {
                    Text(RoomTime.words(latest.createdMillis))
                        .font(Theme.small)
                        .foregroundStyle(count == 0 ? VoxTokens.Colors.textSecondary : VoxTokens.Colors.accent)
                }
            }
            HStack(alignment: .center, spacing: Space.s8) {
                Text(preview.isEmpty ? " " : preview)
                    .font(Theme.small).secondaryText()
                    .lineLimit(1).truncationMode(.tail)
                    .accessibilityIdentifier("room-preview-\(room.id)")
                Spacer(minLength: Space.s4)
                if count > 0 {
                    Text("\(count)")
                        .font(Theme.small).fontWeight(.semibold).monospacedDigit()
                        .foregroundStyle(VoxTokens.Colors.bgBase)
                        .padding(.horizontal, 6).frame(minWidth: 18, minHeight: 18)
                        .background(Capsule().fill(needsYou ? VoxTokens.Colors.accent : VoxTokens.Colors.accentDeep))
                        .accessibilityLabel(unreadCount > 0 ? "\(count) unread" : "\(count) waiting on you")
                        .accessibilityIdentifier("room-badge-\(room.id)")
                }
            }
        }
        .padding(.vertical, Space.s4)
        // The whole row is the room's: a tap between its words opens it too (a plain button takes
        // only what it draws, so a short preview left most of the row dead).
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(name)\(preview.isEmpty ? "" : ", \(preview)")"
            + (waits.isEmpty ? "" : ", \(waits.count) waiting on you"))
    }
}
