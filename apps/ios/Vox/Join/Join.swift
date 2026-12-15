// Join a room (S5): its link and its passphrase, two entries typed apart; the passphrase is never
// read from a link or a QR code (ADR-057 IO-13, IO-18; ADR-028 R-4). The link is typed, pasted or
// scanned (S28, IO-23): a scan only fills the link field, and joining is still the person's Join.
// The words are the Mac's `RoomForm` (`Commands.swift`).

import SwiftUI

struct Join: View {
    @ObservedObject var phone: Phone
    /// The room joined: its id, to open it.
    let joined: (String) -> Void
    @State private var link = ""
    @State private var passphrase = ""
    @State private var joining = false
    /// The node's refusal, in its sentence; the sheet stays open with what was typed.
    @State private var refusal: String?
    @State private var scanning = false
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: Space.s16) {
                    VStack(alignment: .leading, spacing: Space.s8) {
                        Text("Room link").eyebrow().secondaryText()
                        TextField("vox://…", text: $link)
                            .font(Theme.mono)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                            .keyboardType(.URL)
                            .voxField()
                            .accessibilityLabel("Room link")
                            .accessibilityIdentifier("join-link")
                        HStack(spacing: Space.s8) {
                            PasteButton(payloadType: String.self) { pasted in
                                if let first = pasted.first { link = first }
                            }
                            .accessibilityIdentifier("join-paste")
                            Button("Scan") { scanning = true }
                                .buttonStyle(VoxButtonStyle())
                                .accessibilityIdentifier("join-scan")
                        }
                    }
                    VStack(alignment: .leading, spacing: Space.s8) {
                        Text("Passphrase").eyebrow().secondaryText()
                        // The one-time-code type keeps iOS's "Use Strong Password?" away (H-6).
                        SecureField("Passphrase", text: $passphrase)
                            .textContentType(.oneTimeCode)
                            .voxField()
                            .accessibilityLabel("Room passphrase")
                            .accessibilityIdentifier("join-passphrase")
                        Text("The room's passphrase, sent to you another way than its link.")
                            .secondaryText()
                        if passphrase.isEmpty {
                            // Allowed, and said (ADR-005 J-2 as amended).
                            Text("No passphrase: anyone with the link can join.")
                                .accessibilityIdentifier("join-no-passphrase")
                        }
                    }
                    if joining {
                        HStack(spacing: Space.s8) {
                            ProgressView()
                            Text("Joining the room…")
                        }
                        .accessibilityElement(children: .combine)
                        .accessibilityIdentifier("join-joining")
                    }
                    if let refusal {
                        StateMark(kind: .danger, words: refusal)
                            .accessibilityIdentifier("join-refusal")
                    }
                }
                .padding(Space.s20)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .panelSurface()
            .navigationTitle("Join a room")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                        .accessibilityIdentifier("join-cancel")
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Join") { join() }
                        .disabled(joining || link.trimmingCharacters(in: .whitespaces).isEmpty)
                        .accessibilityIdentifier("join-submit")
                }
            }
            .disabled(joining)
            .sheet(isPresented: $scanning) {
                Scanner(phone: phone, kind: .roomLink) { link = $0 }
            }
        }
        .presentationDetents([.medium, .large])
        .interactiveDismissDisabled(joining)
    }

    private func join() {
        guard !joining else { return }
        joining = true
        refusal = nil
        let typed = passphrase
        Task {
            do {
                let room = try await phone.join(link: link, passphrase: typed)
                passphrase = ""
                joined(room)
            } catch {
                refusal = sentence(error)
            }
            joining = false
        }
    }
}
