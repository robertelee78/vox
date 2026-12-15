// Unlock node … (S3): the remembered credential is missing, so the passphrase is typed once.

import SwiftUI

/// Nothing is remembered to open the node with (the Keychain item is gone): the person types the
/// identity passphrase once, and it is remembered again (S3, ADR-028 K-10).
struct Unlock: View {
    @ObservedObject var phone: Phone
    @State private var passphrase = ""

    var body: some View {
        let name = phone.name ?? ""
        ScrollView {
            VStack(alignment: .leading, spacing: Space.s12) {
                Text("Unlock node \(name)").title()
                Text("Type node \(name)'s identity passphrase, or leave it empty for a node made with none.")
                    .secondaryText()
                SecureField("Identity passphrase", text: $passphrase)
                    .textContentType(.oneTimeCode)
                    .voxField()
                    .accessibilityIdentifier("unlock-passphrase")
                if let refusal = phone.refusal {
                    StateMark(kind: .danger, words: refusal).accessibilityIdentifier("unlock-refusal")
                }
                Button("Unlock") {
                    let typed = passphrase
                    passphrase = ""
                    phone.unlock(passphrase: typed)
                }
                .buttonStyle(.voxPrimary)
                .accessibilityIdentifier("unlock")
            }
            .padding(Space.s20)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .panelSurface()
    }
}
