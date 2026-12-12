// The node could not be opened after an unlock (S3, profile unreadable).

import SwiftUI

/// The node could not be opened: the core's sentence, to copy, and Try Again (S3).
struct Unopenable: View {
    @ObservedObject var phone: Phone
    let said: String

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Space.s16) {
                Text("Node \(phone.name ?? "") could not be opened").title()
                StateMark(kind: .danger, words: said)
                    .textSelection(.enabled)
                    .accessibilityIdentifier("unopenable-said")
                SideBySide {
                    Button("Copy") { UIPasteboard.general.string = said }
                    Button("Try Again") { phone.foreground() }.buttonStyle(.voxPrimary)
                }
                .buttonStyle(VoxButtonStyle())
            }
            .padding(Space.s20)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .contentSurface()
    }
}
