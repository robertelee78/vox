// Welcome (S1): the person names the phone's node, chooses an identity passphrase or none,
// learns there is no backup and makes the node (ADR-057 IO-13, H-6;
// ADR-028 K-1, K-8, K-11). The words are the Mac's (`RootView.swift`) where it says the same thing.

import SwiftUI

struct Welcome: View {
    @ObservedObject var phone: Phone
    /// Pre-filled and editable (IO-25 ruling 8).
    @State private var name = "iphone"
    @State private var passphrase = ""
    @State private var again = ""

    private var making: Bool { phone.phase == .making }
    private var trimmed: String { name.trimmingCharacters(in: .whitespaces) }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Space.s16) {
                if let erased = phone.erased {
                    Text(Self.erased(erased.name, untold: erased.untold))
                        .accessibilityIdentifier("erased-note")
                }
                Text("Welcome to Vox").heading()
                    .accessibilityIdentifier("welcome-heading")
                Text("To start, make your node: who you are in every room. Everything you post, "
                    + "trust and share is your node's.")
                    .secondaryText()
                VStack(alignment: .leading, spacing: Space.s8) {
                    Text("Node name").eyebrow().secondaryText()
                    TextField("Name", text: $name)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .voxField()
                        .accessibilityLabel("Node name")
                        .accessibilityIdentifier("new-node-name")
                    Text("Lowercase letters, digits, dots, dashes and underscores.").secondaryText()
                }
                VStack(alignment: .leading, spacing: Space.s8) {
                    Text("Identity passphrase (optional)").eyebrow().secondaryText()
                    // Not a password to save in Passwords: iOS offered "Use Strong Password?" over
                    // the keyboard for these two fields, which would fill in a passphrase the person
                    // never saw and keep it in Passwords. The one-time-code type keeps that offer away.
                    SecureField("Identity passphrase", text: $passphrase)
                        .textContentType(.oneTimeCode)
                        .voxField()
                        .accessibilityIdentifier("new-node-passphrase")
                    SecureField("Identity passphrase again", text: $again)
                        .textContentType(.oneTimeCode)
                        .voxField()
                        .accessibilityIdentifier("new-node-passphrase-again")
                }
                Text(passphrase.isEmpty ? Self.withNone : Self.withOne)
                    .accessibilityIdentifier("new-node-passphrase-said")
                Text(Self.noBackup)
                    .secondaryText()
                    .accessibilityIdentifier("new-node-no-backup")
                if let refusal = phone.refusal {
                    StateMark(kind: .danger, words: refusal)
                        .accessibilityIdentifier("new-node-refusal")
                }
                if making {
                    HStack(spacing: Space.s8) {
                        ProgressView()
                        Text("Making node \(trimmed)…")
                    }
                    .accessibilityElement(children: .combine)
                    .accessibilityIdentifier("new-node-making")
                } else {
                    Button("Make Node") {
                        let typed = passphrase
                        passphrase = ""
                        again = ""
                        phone.make(name: trimmed, passphrase: typed)
                    }
                    .buttonStyle(.voxPrimary)
                    .disabled(trimmed.isEmpty || passphrase != again)
                    .accessibilityIdentifier("new-node-make")
                }
            }
            .padding(Space.s20)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .contentSurface()
        .disabled(making)
    }

    /// Said once above the heading after Erase This Phone's Node (S27), naming the rooms that could
    /// not be told.
    static func erased(_ name: String, untold: [String]) -> String {
        untold.isEmpty ? "Node \(name) was erased."
            : "Node \(name) was erased. These rooms could not be told it was leaving: "
                + untold.joined(separator: ", ") + ". Their members see it stop answering."
    }

    /// The empty passphrase, explained where it is given (S1; ADR-028 K-11, ADR-057 IO-13).
    static let withNone = "With no passphrase, your node's identity key is kept on this iPhone "
        + "unencrypted, so anyone who can read this iPhone's Vox data can act as your node. iPhone "
        + "data protection still keeps it closed while the phone is locked."
    /// A passphrase given: what it opens and when it is asked (S1; ADR-028 K-10–K-13).
    static let withOne = "The identity passphrase opens your node on this iPhone. Vox remembers it "
        + "in this iPhone's Keychain, usable only while the phone is unlocked, so unlocking the "
        + "phone opens Vox. It is asked again only when you change your keyring. Nobody can "
        + "recover it for you: keep it somewhere safe."
    /// No identity backup (ADR-028 K-8), in the phone's terms (S1).
    static let noBackup = "There is no backup. A lost or replaced iPhone means a new node: the "
        + "people who trust this one remove it from their keyrings, and your computers remove "
        + "this phone."
}
