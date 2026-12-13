// You (S10): the one node this app acts as (ADR-028 E-4), its fingerprint to give, as text and as
// a QR code (IO-23), My Computers (S13), how messages reach this phone (H-9), the version, and
// Erase This Phone's Node (S27). There is no Sign Out: the phone holds one node.

import SwiftUI

struct You: View {
    @ObservedObject var phone: Phone

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Space.s20) {
                Text("\(phone.name ?? "") · \(phone.phase == .open ? "Ready" : "Opening…")")
                    .font(Theme.title)
                    .accessibilityIdentifier("you-node")
                FingerprintView(fingerprint: phone.fingerprint)
                QRCode(text: phone.fingerprint, label: "QR code of this node's fingerprint")
                    .accessibilityIdentifier("you-qr")
                NavigationLink(value: Screen.computers) {
                    Text("My Computers")
                }
                .buttonStyle(VoxButtonStyle())
                .accessibilityIdentifier("computers-open")
                DeliverySentence()
                Text(Self.version).secondaryText().accessibilityIdentifier("you-version")
                EraseButton(phone: phone)
            }
            .padding(Space.s20)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .contentSurface()
        .navigationTitle("You")
    }

    /// "Vox 0.5.0 (build 17)": the app's version and build, as the bundle carries them (IO-8).
    static var version: String {
        let info = Bundle.main.infoDictionary ?? [:]
        let version = info["CFBundleShortVersionString"] as? String ?? ""
        let build = info["CFBundleVersion"] as? String ?? ""
        return "Vox \(version) (build \(build))"
    }
}
