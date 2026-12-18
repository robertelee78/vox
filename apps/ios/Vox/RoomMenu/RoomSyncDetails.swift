// On-demand local observations only. A copied report identifies peers by number, not by name.
import SwiftUI
import UIKit

struct RoomSyncDetails: View {
    @ObservedObject var phone: Phone
    let room: String
    let members: [Member]
    @Environment(\.dismiss) private var dismiss
    @State private var report: RoomSyncReport?
    @State private var problem: String?
    @State private var loading = false
    @State private var copied = false

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: Space.s16) {
                    if let report {
                        Text(report.summary).accessibilityIdentifier("sync-summary")
                        Button(copied ? "Report copied" : "Copy report without names") {
                            let rows = report.members.map { "\($0.label) · \($0.detail)" }
                            let text = ([report.summary] + rows).joined(separator: "\n\n")
                            UIPasteboard.general.setItems([["public.utf8-plain-text": text]], options: [
                                .localOnly: true, .expirationDate: Date().addingTimeInterval(600)
                            ])
                            copied = true
                        }
                        .buttonStyle(VoxButtonStyle())
                        .accessibilityIdentifier("sync-copy")
                        Text("The copy omits names, fingerprints, addresses and message text. It expires from this phone’s clipboard in 10 minutes.")
                            .secondaryText()
                        ForEach(report.members, id: \.fingerprint) { peer in
                            Divider()
                            VStack(alignment: .leading, spacing: Space.s4) {
                                let member = members.first { $0.fingerprint == peer.fingerprint }
                                Text(member.map { "\(peer.label) · \(Phone.shown($0))" } ?? peer.label)
                                    .fontWeight(.semibold)
                                Text(peer.detail).monospacedDigit()
                            }
                            .accessibilityElement(children: .combine)
                            .accessibilityIdentifier("sync-peer-\(peer.fingerprint)")
                        }
                        Text("Feed positions include more than messages. An advertised position isn’t a receipt. A dash means no position is recorded. A gap can stop the verified prefix even when later posts are visible. Dials cover all rooms; exchange counts are for this room since the node started.")
                            .secondaryText()
                        Text("Only one wait of each kind is shown. A newly opened room can still be missing history before a wait is recorded.")
                            .secondaryText()
                    } else if let problem {
                        StateMark(kind: .danger, words: problem)
                    } else {
                        ProgressView("Reading sync details…")
                    }
                }
                .padding(Space.s20)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .panelSurface()
            .navigationTitle("Sync details")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Refresh") { Task { await read() } }
                        .disabled(loading)
                        .accessibilityIdentifier("sync-refresh")
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }.accessibilityIdentifier("sync-done")
                }
            }
        }
        .task { await read() }
    }

    private func read() async {
        guard !loading else { return }
        let generation = phone.generation
        loading = true
        defer { loading = false }
        (report, problem, copied) = (nil, nil, false)
        do {
            let snapshot = try await phone.acting.roomSyncReport(room: room)
            guard phone.generation == generation, !Task.isCancelled else { return }
            report = snapshot
        } catch {
            guard phone.generation == generation, !Task.isCancelled else { return }
            problem = sentence(error)
        }
    }
}
