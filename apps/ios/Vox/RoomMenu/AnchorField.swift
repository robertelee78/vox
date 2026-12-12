// The anchor field of New Room (S20) and Room Anchors (S31): an anchor the person types, pastes or
// scans, as `fingerprint@address` or a host and port, resolved by the node as the daemon resolves
// its own field. There is no search for one on the phone (ADR-057 IO-14, IO-21; ADR-032 AN-6, AN-8
// as amended). The words are the Mac's `RoomAnchorSearch` (`Network.swift`) without Search Nearby
// Now.

import SwiftUI

struct AnchorField: View {
    @ObservedObject var phone: Phone
    /// Keep an anchor the field resolved for this room.
    let keep: (RoomAnchorEndpoint) -> Void
    @State private var input = ""
    @State private var found: [RoomAnchorEndpoint] = []
    @State private var resolving = false
    @State private var problem: String?

    var body: some View {
        content
            // The node stopped or opened again: what was typed and found is not kept.
            .onChange(of: phone.generation) { (input, found, problem, resolving) = ("", [], nil, false) }
    }

    private var content: some View {
        VStack(alignment: .leading, spacing: Space.s8) {
            TextField("fingerprint@address or host:port", text: $input)
                .font(Theme.mono)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .keyboardType(.URL)
                .voxField()
                .accessibilityLabel("Anchor")
                .accessibilityIdentifier("anchor-input")
            PasteButton(payloadType: String.self) { pasted in
                if let first = pasted.first { input = first }
            }
            .accessibilityIdentifier("anchor-paste")
            // Scan (S28, H-33) goes here: it puts a scanned anchor in `input`.
            Button("Resolve") { resolve() }
                .buttonStyle(VoxButtonStyle())
                .disabled(resolving || input.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                .accessibilityIdentifier("anchor-resolve")
            if resolving {
                HStack(spacing: Space.s8) {
                    ProgressView()
                    Text("Looking for anchors…")
                }
                .accessibilityElement(children: .combine)
            }
            ForEach(found, id: \.fingerprint) { endpoint in
                VStack(alignment: .leading, spacing: Space.s4) {
                    Text(endpoint.fingerprint).font(Theme.mono).textSelection(.enabled)
                    Text(endpoint.addresses.joined(separator: ", ")).font(Theme.mono)
                        .textSelection(.enabled)
                    Button("Keep for This Room") {
                        keep(endpoint)
                        found.removeAll { $0.fingerprint == endpoint.fingerprint }
                    }
                    .buttonStyle(VoxButtonStyle())
                    .accessibilityIdentifier("anchor-keep-\(endpoint.fingerprint)")
                }
            }
            if let problem {
                StateMark(kind: .danger, words: problem).accessibilityIdentifier("anchor-problem")
            }
        }
    }

    private func resolve() {
        let value = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !value.isEmpty, !resolving else { return }
        resolving = true
        problem = nil
        let generation = phone.generation
        Task {
            do {
                let resolved = try await phone.acting.resolveAnchorEndpoints(input: value)
                guard phone.generation == generation else { return }
                found = resolved
            } catch {
                guard phone.generation == generation else { return }
                problem = sentence(error)
            }
            resolving = false
        }
    }
}
