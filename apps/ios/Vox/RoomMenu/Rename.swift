// Rename (S22; ADR-028 R-1; ADR-014 M-21): the room's one name, as every member sees it, said
// before it is set (E-5). No passphrase is asked (ADR-028 K-11), as the Mac asks none. Only the
// room's creator or an admin may rename it; the node's refusal is said as it comes. The words are
// the Mac's `RenameSheet` (`Commands.swift`).

import SwiftUI

struct Rename: View {
    @ObservedObject var phone: Phone
    let room: String
    let current: String
    /// Say what renaming came to, over the room.
    let said: (String) -> Void
    @State private var name = ""
    @State private var renaming = false
    @State private var refusal: String?
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: Space.s16) {
                    TextField("Its new name", text: $name)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .voxField()
                        .onSubmit { submit() }
                        .accessibilityLabel("New room name")
                        .accessibilityIdentifier("rename-name")
                    Text(RoomMenuWords.renameEffect)
                        .secondaryText()
                        .accessibilityIdentifier("rename-effect")
                    if renaming { ProgressView() }
                    if let refusal {
                        StateMark(kind: .danger, words: refusal)
                            .accessibilityIdentifier("rename-refusal")
                    }
                }
                .padding(Space.s20)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .panelSurface()
            .navigationTitle("Rename the room")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }.accessibilityIdentifier("rename-cancel")
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Rename") { submit() }
                        .disabled(renaming || name.trimmingCharacters(in: .whitespaces).isEmpty)
                        .accessibilityIdentifier("rename-submit")
                }
            }
        }
        .interactiveDismissDisabled(renaming)
        .onAppear { name = current }
        // The node stopped or opened again: a rename begun under it says nothing here.
        .onChange(of: phone.generation) { (name, refusal, renaming) = (current, nil, false) }
    }

    private func submit() {
        let typed = name.trimmingCharacters(in: .whitespaces)
        guard !renaming, !typed.isEmpty else { return }
        renaming = true
        refusal = nil
        let generation = phone.generation
        Task {
            do {
                let entry = try await phone.acting.renameRoom(room: room, name: typed)
                guard phone.generation == generation else { return }
                phone.refresh()
                said(RoomMenuWords.renamed(typed, entry: entry))
                dismiss()
            } catch {
                guard phone.generation == generation else { return }
                refusal = sentence(error)
            }
            renaming = false
        }
    }
}
