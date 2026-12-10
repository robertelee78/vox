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

    /// What waits on the person here, each in the words its row says it in, the first shown.
    /// An ask waits as its row would preview it: "studio: the question".
    private var waits: [String] { offers.map(\.waiting) + asks.map { $0.preview(me: me) } }

    private var name: String { room.name.isEmpty ? String(room.id.prefix(12)) : room.name }

    private var preview: String {
        if room.preparing {
            return room.waiting.isEmpty ? "Preparing room history" : "Preparing: waiting for \(room.waiting)"
        }
        return waits.first ?? latest?.preview(me: me) ?? ""
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Space.s4) {
            HStack(alignment: .firstTextBaseline, spacing: Space.s8) {
                Text(name).fontWeight(.semibold).lineLimit(1).truncationMode(.tail)
                Spacer(minLength: Space.s4)
                if let latest {
                    Text(RoomTime.words(latest.createdMillis))
                        .font(Theme.small)
                        .foregroundStyle(waits.isEmpty ? VoxTokens.Colors.textSecondary : VoxTokens.Colors.accent)
                }
            }
            HStack(alignment: .center, spacing: Space.s8) {
                Text(preview.isEmpty ? " " : preview)
                    .font(Theme.small).secondaryText()
                    .lineLimit(1).truncationMode(.tail)
                    .accessibilityIdentifier("room-preview-\(room.id)")
                Spacer(minLength: Space.s4)
                if !waits.isEmpty {
                    Text("\(waits.count)")
                        .font(Theme.small).fontWeight(.semibold).monospacedDigit()
                        .foregroundStyle(VoxTokens.Colors.bgBase)
                        .padding(.horizontal, 6).frame(minWidth: 18, minHeight: 18)
                        .background(Capsule().fill(VoxTokens.Colors.accent))
                        .accessibilityLabel("\(waits.count) waiting on you")
                }
            }
        }
        .padding(.vertical, Space.s4)
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(name)\(preview.isEmpty ? "" : ", \(preview)")"
            + (waits.isEmpty ? "" : ", \(waits.count) waiting on you"))
    }
}
