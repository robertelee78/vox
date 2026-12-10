// A node's fingerprint card, shared by S2 and You (S10).

import SwiftUI

/// A node's fingerprint as a person reads it (ADR-028 K-1, L-9): its art beside the whole
/// fingerprint in groups, as `vox status` and the Mac draw them, with Copy Fingerprint (the bare
/// fingerprint, as `vox id` prints it) and Share….
struct FingerprintView: View {
    let fingerprint: String

    var body: some View {
        let card = fingerprintCard(fingerprint: fingerprint)
        VStack(alignment: .leading, spacing: Space.s12) {
            Text("Fingerprint").eyebrow().secondaryText()
            HStack(alignment: .top, spacing: Space.s12) {
                VStack(spacing: 0) {
                    ForEach(Array(card.art.enumerated()), id: \.offset) { Text($0.element) }
                }
                .font(Theme.mono)
                .accessibilityHidden(true)
                Text(card.grouped)
                    .font(Theme.mono)
                    .textSelection(.enabled)
                    .accessibilityIdentifier("fingerprint")
            }
            .padding(Space.s12)
            .cardOutline()
            HStack(spacing: Space.s12) {
                Button("Copy Fingerprint") { UIPasteboard.general.string = fingerprint }
                    .accessibilityIdentifier("fingerprint-copy")
                ShareLink("Share…", item: fingerprint)
                    .accessibilityIdentifier("fingerprint-share")
            }
            .buttonStyle(VoxButtonStyle())
        }
    }
}
