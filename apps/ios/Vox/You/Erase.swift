// Erase This Phone's Node (S27; ADR-057 IO-24, ADR-028 K-8): the confirmation in You, then the
// rooms told one by one that this phone is leaving, then the node, its keyring and every room in
// it deleted from this iPhone, whether or not every room could be told.

import SwiftUI

/// You's last row: Erase This Phone's Node…, with its confirmation (S10, S27).
struct EraseButton: View {
    @ObservedObject var phone: Phone
    @State private var asking = false

    var body: some View {
        let name = phone.name ?? ""
        Button("Erase This Phone's Node…", role: .destructive) { asking = true }
            .buttonStyle(VoxButtonStyle())
            .accessibilityIdentifier("erase-open")
            .confirmationDialog("Erase node \(name) from this iPhone?", isPresented: $asking,
                                titleVisibility: .visible) {
                Button("Erase This Phone's Node", role: .destructive) { phone.erase() }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text(Self.effect)
            }
    }

    /// What erasing does, said before it is done (S27; ADR-028 E-5).
    static let effect = "Vox first tells every room it can reach that this phone is leaving, then "
        + "deletes the node's identity, its keyring, its rooms and every message and file in them "
        + "from this iPhone, whether or not every room could be told. There is no backup, and once "
        + "it starts it cannot be stopped or undone. Members keep what you posted. Your computers "
        + "keep listing this phone in My Computers, its reachability unknown, and keep its access "
        + "until you remove it there with Remove Computer. People who trust this node should "
        + "remove it from their keyrings."
}

/// Erasing (S27): each room, told or still being told, then the erase itself.
struct Erasing: View {
    @ObservedObject var phone: Phone

    var body: some View {
        // Scrolls: at the largest text sizes, or with many rooms, the rows outgrow the screen.
        ScrollView {
            content
                .padding(Space.s20)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .contentSurface()
    }

    private var content: some View {
        VStack(alignment: .leading, spacing: Space.s16) {
            Text("Erasing node \(phone.name ?? "")").title()
            if phone.erasingNow {
                HStack(spacing: Space.s8) {
                    ProgressView()
                    Text("Erasing node \(phone.name ?? "")…")
                }
                .accessibilityElement(children: .combine)
            } else {
                Text("Telling your rooms this phone is leaving…").secondaryText()
            }
            ForEach(phone.departures, id: \.room) { room in
                let name = room.name.isEmpty ? String(room.room.prefix(8)) : room.name
                Group {
                    if let refused = room.refused {
                        StateMark(kind: .danger, words: "\(name): could not be told; \(refused)")
                    } else if !room.waiting {
                        HStack(spacing: Space.s8) {
                            Text("✓").font(Theme.mono)
                            Text("\(name): told")
                        }
                        .accessibilityElement(children: .ignore)
                        .accessibilityLabel("\(name): told")
                    } else if phone.erasingNow {
                        StateMark(kind: .danger,
                                  words: "\(name): could not be told; no member was reached")
                    } else {
                        StateMark(kind: .live, words: "\(name): telling…")
                    }
                }
                .accessibilityIdentifier("erase-room-\(room.room)")
            }
        }
    }
}
