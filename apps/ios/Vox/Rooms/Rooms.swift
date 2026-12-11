// Rooms (S4), the stack's root: the rooms the phone's node holds, and the You button. While the
// node opens after an unlock the subtitle says so (S3).

import SwiftUI

struct Rooms: View {
    @ObservedObject var phone: Phone
    @Binding var path: [Screen]

    var body: some View {
        Group {
            if phone.rooms.isEmpty {
                VStack(alignment: .leading, spacing: Space.s8) {
                    if phone.phase == .open {
                        Text("You are in no room yet.").title()
                            .accessibilityIdentifier("rooms-empty")
                        Text("Make a room and share its link, or join one with the link and "
                            + "passphrase someone sent you.")
                            .secondaryText()
                    }
                    Spacer()
                }
                .padding(Space.s20)
                .frame(maxWidth: .infinity, alignment: .leading)
            } else {
                List(phone.rooms, id: \.id) { room in
                    Text(room.name.isEmpty ? room.id : room.name)
                        .accessibilityIdentifier("room-\(room.id)")
                        .listRowBackground(VoxTokens.Colors.bgBase)
                }
                .listStyle(.plain)
                .scrollContentBackground(.hidden)
            }
        }
        .contentSurface()
        .navigationTitle("Rooms")
        .navigationSubtitle(phone.phase == .opening ? "Opening your node…" : "")
        .toolbar {
            ToolbarItem(placement: .topBarLeading) {
                Button { path.append(.you) } label: {
                    Image(systemName: "person.crop.circle")
                }
                .accessibilityLabel("You: \(phone.name ?? "")")
                .accessibilityIdentifier("you-button")
            }
        }
        .refreshable { phone.refresh() }
    }
}
