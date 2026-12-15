// A trust offer at the top of General (S6; ADR-028 K-7, K-15 – K-18): a member of this room not in
// the keyring that joined after this node or trusts it. What is said of it is vox-core's sentence
// (`said`, word for word as the TUI and the Mac say it, CL-1). Trust… opens the Trust sheet (S9);
// Dismiss is this node's alone, and silent.

import SwiftUI

struct TrustOfferCard: View {
    @ObservedObject var phone: Phone
    let offer: OfferInfo
    let trust: () -> Void
    @State private var refusal: String?

    private var id: String { String(offer.fingerprint.prefix(12)) }

    var body: some View {
        let card = fingerprintCard(fingerprint: offer.fingerprint)
        VStack(alignment: .leading, spacing: Space.s8) {
            Text("Trust offer").eyebrow().secondaryText()
            HStack(alignment: .top, spacing: Space.s12) {
                VStack(spacing: 0) {
                    ForEach(Array(card.art.enumerated()), id: \.offset) { Text($0.element) }
                }
                .font(Theme.mono)
                .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: Space.s4) {
                    Text("\(offer.presentedName.isEmpty ? offer.short + "…" : offer.presentedName) · not in keyring")
                        .fontWeight(.semibold)
                    Text(card.grouped).font(Theme.mono).secondaryText().lineLimit(2)
                }
            }
            Text(offer.said).accessibilityIdentifier("offer-said-\(id)")
            if let refusal { StateMark(kind: .danger, words: refusal) }
            HStack(spacing: Space.s12) {
                Button("Trust…", action: trust)
                    .buttonStyle(.voxPrimary)
                    .accessibilityIdentifier("offer-trust-\(id)")
                Button("Dismiss") {
                    Task {
                        do { try await phone.dismiss(offer.fingerprint) } catch { refusal = sentence(error) }
                    }
                }
                .buttonStyle(VoxButtonStyle())
                .accessibilityIdentifier("offer-dismiss-\(id)")
            }
        }
        .padding(Space.s12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .cardOutline()
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("offer-\(id)")
    }
}
