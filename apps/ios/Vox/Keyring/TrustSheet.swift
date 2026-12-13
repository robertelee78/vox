// Trust a node (S9; ADR-028 K-16): an alias, pre-filled with the name its node presents, and what
// trusting does, said before it is done (E-5); Compare… checks the fingerprint group by group
// (K-5). The phone grants read only (IO-25 ruling 4).
//
// A keyring change keeps its own authorization (ADR-028 K-11 – K-13), as the Mac app's does
// (`NodeModel.keyringChange`): the change is asked first with no passphrase, and made at once
// while the keyring window is open; when the node says the passphrase is needed, "keyring: locked"
// and the identity passphrase field are shown, and the same change is made again with what is
// typed, which crosses to the node as a `Passphrase` handle and is not kept. Device unlock does
// not open the keyring window.

import SwiftUI

struct TrustSheet: View {
    @ObservedObject var phone: Phone
    let offer: OfferInfo
    /// What shows the node trusted, done before the sheet says so (a member's node card reads the
    /// member again): nil once it shows it, else what the sheet says instead of done.
    let trusted: @MainActor () async -> String?
    @State private var alias: String
    /// The node said the identity passphrase is needed for this change.
    @State private var needed = false
    @State private var passphrase = ""
    @State private var comparing = false
    @State private var trusting = false
    @State private var done: String?
    @State private var refusal: String?
    @Environment(\.dismiss) private var dismiss

    init(phone: Phone, offer: OfferInfo, trusted: @escaping @MainActor () async -> String? = { nil }) {
        self.phone = phone
        self.offer = offer
        self.trusted = trusted
        _alias = State(initialValue: offer.presentedName)
    }

    private var named: String {
        let typed = alias.trimmingCharacters(in: .whitespaces)
        return typed.isEmpty ? offer.short + "…" : typed
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: Space.s16) {
                    FingerprintView(fingerprint: offer.fingerprint)
                    if !offer.presentedName.isEmpty {
                        Text("Name it presents: \(offer.presentedName)")
                            .accessibilityIdentifier("trust-presented")
                    }
                    VStack(alignment: .leading, spacing: Space.s8) {
                        Text("Alias").eyebrow().secondaryText()
                        TextField("Alias", text: $alias)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .voxField()
                            .accessibilityLabel("Alias")
                            .accessibilityIdentifier("trust-alias")
                    }
                    // The Mac's sentence (`Effects.trusting`) without its services clause: the
                    // phone binds no service.
                    Text("Trusting \(named): it may read what you write in every room you share, "
                        + "now and later; you read what it writes once it trusts you too. Removing "
                        + "it undoes this.")
                        .secondaryText()
                    Text("Grant: read").accessibilityIdentifier("trust-grant")
                    Button(comparing ? "Hide Compare" : "Compare…") { comparing.toggle() }
                        .buttonStyle(VoxButtonStyle())
                        .accessibilityIdentifier("trust-compare")
                    if comparing {
                        CompareField(fingerprint: offer.fingerprint, name: named, id: "trust",
                                     phone: phone)
                    }
                    if needed && done == nil {
                        VStack(alignment: .leading, spacing: Space.s8) {
                            Text("keyring: locked").font(Theme.mono)
                            Text("Type your identity passphrase to trust \(named).").secondaryText()
                                .accessibilityIdentifier("keyring-passphrase-why")
                            SecureField("Identity passphrase", text: $passphrase)
                                .textContentType(.oneTimeCode)
                                .voxField()
                                .accessibilityLabel("Identity passphrase, to trust \(named)")
                                .accessibilityIdentifier("keyring-passphrase")
                        }
                    }
                    if trusting {
                        HStack(spacing: Space.s8) {
                            ProgressView()
                            Text("Trusting \(named)…")
                        }
                        .accessibilityElement(children: .combine)
                    }
                    if let done {
                        Text(done).accessibilityIdentifier("trust-done")
                    }
                    if let refusal {
                        StateMark(kind: .danger, words: refusal).accessibilityIdentifier("trust-refusal")
                    }
                }
                .padding(Space.s20)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .panelSurface()
            .navigationTitle("Trust \(named)")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(done == nil ? "Cancel" : "Done") { dismiss() }
                        .accessibilityIdentifier("trust-close")
                }
                if done == nil {
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Trust") { trust() }
                            .disabled(trusting || alias.trimmingCharacters(in: .whitespaces).isEmpty)
                            .accessibilityIdentifier("trust-submit")
                    }
                }
            }
        }
        .interactiveDismissDisabled(trusting)
    }

    private func trust() {
        guard !trusting else { return }
        trusting = true
        refusal = nil
        let name = alias.trimmingCharacters(in: .whitespaces)
        // The field as typed, empty included: an identity may have no passphrase (V030-36).
        let typed: String? = needed ? passphrase : nil
        passphrase = ""
        Task {
            do {
                try await phone.trust(offer.fingerprint, as: name, passphrase: typed)
                // Done once what shows the node trusted shows it; else that it could not. A read
                // the node stopping or opening again overtook says nothing here.
                let generation = phone.generation
                let unrefreshed = await trusted()
                if unrefreshed == nil || phone.generation == generation {
                    done = unrefreshed ?? "You now trust \(name)."
                }
            } catch VoxError.PassphraseNeeded {
                needed = true
            } catch {
                refusal = sentence(error)
            }
            trusting = false
        }
    }
}
