// Your node is ready (S2): the new node's fingerprint, shown once after Make Node (ADR-057 H-6;
// ADR-028 K-1).

import SwiftUI

/// Your node is ready (S2): its fingerprint, to give to the people and computers that will trust
/// it.
struct NodeReady: View {
    @ObservedObject var phone: Phone

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Space.s16) {
                Text("Your node is ready").title()
                Text("\(phone.name ?? "") · Ready").accessibilityIdentifier("node-ready-name")
                FingerprintView(fingerprint: phone.fingerprint)
                Text("People add this fingerprint to their keyring to read what you write. To steer "
                    + "a computer's agents from this phone, approve this phone on that computer "
                    + "with this fingerprint.")
                    .secondaryText()
                Button("Continue") { phone.shown() }
                    .buttonStyle(.voxPrimary)
                    .accessibilityIdentifier("node-ready-continue")
            }
            .padding(Space.s20)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .contentSurface()
    }
}
