// Remove Computer (S13; ADR-057 IO-17, ADR-035 CT-16–CT-18, ADR-043 CJ-10, CJ-12): the removal
// reviewed before it is confirmed, as `vox computer remove` reviews it: the computer, its nodes,
// and each room its removal acts on, with the choice to evict its nodes from those rooms or keep
// them. The removal is confirmed with exactly the rooms and frontier shown; if either changed
// meanwhile, the node refuses it and it is reviewed again.

import SwiftUI

struct RemoveComputer: View {
    @ObservedObject var phone: Phone
    @ObservedObject var model: ComputersModel
    let computer: ComputerIdentity
    let review: ComputerStatus
    /// Keep the computer's nodes in the rooms (`--keep-rooms`) rather than evict them.
    @State private var keep = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Space.s16) {
                Text("Remove Computer?").title()
                Text("Remove \(computer.name) (\(computer.fingerprint)) and all trust in its nodes, including individual grants made before pairing?")
                    .accessibilityIdentifier("computer-removal-message")
                let nodes = review.nodes.filter { $0.computer == computer.fingerprint }
                if nodes.isEmpty {
                    Text("No authenticated nodes are currently listed.").secondaryText()
                }
                ForEach(nodes, id: \.fingerprint) { node in
                    Text("\(node.name) · \(node.fingerprint)").font(Theme.mono).textSelection(.enabled)
                }
                if !review.removalRooms.isEmpty {
                    Text("Rooms").eyebrow().secondaryText()
                    choice("Evict from these rooms", keeps: false, id: "computer-removal-evict")
                    choice("Keep their memberships", keeps: true, id: "computer-removal-keep")
                    ForEach(review.removalRooms, id: \.self) { row in
                        Text(words(row))
                            .accessibilityIdentifier("computer-removal-room")
                    }
                    if !keep {
                        Text(ComputerWords.removalReadmitWarning).secondaryText()
                    }
                }
                Text("Offline computers remain pending until they apply this removal. Data already received is not erased.")
                    .secondaryText()
                Text(ComputerWords.removalRejoinWarning)
                    .secondaryText()
                Button("Remove Computer", role: .destructive) { remove() }
                    .buttonStyle(VoxButtonStyle())
                    .accessibilityIdentifier("computer-removal-confirm")
                Button("Cancel", role: .cancel) { model.removal = nil }
                    .buttonStyle(VoxButtonStyle())
                    .accessibilityIdentifier("computer-removal-cancel")
            }
            .padding(Space.s20)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .contentSurface()
    }

    /// One of the two room choices, marked when chosen.
    private func choice(_ title: String, keeps: Bool, id: String) -> some View {
        Button { keep = keeps } label: {
            HStack(alignment: .firstTextBaseline, spacing: Space.s8) {
                Text(keep == keeps ? "●" : "○").font(Theme.mono)
                Text(title)
            }
        }
        .buttonStyle(.plain)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(title)
        .accessibilityAddTraits(keep == keeps ? [.isButton, .isSelected] : .isButton)
        .accessibilityIdentifier(id)
    }

    /// What the removal does in `row`'s room, as `vox computer remove` reviews it.
    private func words(_ row: ComputerRemovalRoom) -> String {
        let node = review.nodes.first { $0.fingerprint == row.member }?.name ?? row.member
        let does = ComputerWords.removalConsequence(row, keepRooms: keep)
        return "\(node) in room \(phone.roomName(row.room)): \(does)."
    }

    private func remove() {
        let (fingerprint, frontier, rooms, keep) = (computer.fingerprint, review.frontier,
                                                    review.removalRooms, keep)
        model.removal = nil
        model.act(phone) {
            try await $0.removeComputer(computer: fingerprint, frontier: frontier, keepRooms: keep,
                                        rooms: rooms)
        }
    }
}
