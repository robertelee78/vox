// Your node is ready (S2): the new node's fingerprint, as text and as a QR code, shown once after
// Make Node (ADR-057 H-6, IO-23; ADR-028 K-1).

import SwiftUI

/// Your node is ready (S2): its fingerprint, to give to the people that will trust it.
struct NodeReady: View {
    @ObservedObject var phone: Phone

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Space.s16) {
                Text("Your node is ready").title()
                Text("\(phone.name ?? "") · Ready").accessibilityIdentifier("node-ready-name")
                FingerprintView(fingerprint: phone.fingerprint)
                QRCode(text: phone.fingerprint, label: "QR code of this node's fingerprint")
                    .accessibilityIdentifier("node-ready-qr")
                Text("People who add this fingerprint to their keyring let you read what they write.")
                    .secondaryText()
                Text("To steer your computers' agents from this phone, pair it with a computer in "
                    + "You › My Computers.")
                    .secondaryText()
                    .accessibilityIdentifier("node-ready-computers")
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
