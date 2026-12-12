// Retention (S23; ADR-028 R-7, F-5; ADR-031 SA-9; ADR-014 M-21): how long the room keeps its
// messages, and its Session steps, each said before it is set (E-5). It opens at what the room
// keeps, read from the node (D14), and a choice that keeps less deletes files and previews too,
// which it says. No passphrase is asked (ADR-010 AR-28 as amended). The creator or an admin sets
// the room's rules; the node refuses anyone else in its own words. The words and order are the
// Mac's `RetentionSheet` (`Commands.swift`, shared as `Retention`).

import SwiftUI

struct RetentionSheet: View {
    @ObservedObject var phone: Phone
    let room: String
    /// What the room keeps now, `nil` until it is read.
    @State private var current: UInt64?
    @State private var seconds: UInt64 = 0
    @State private var steps: FfiStepRetention?
    @State private var admin = false
    @State private var stepSeconds: UInt64 = 0
    @State private var reading = true
    @State private var readFailure: String?
    @State private var setting = false
    /// What the last set came to, and whether it was refused.
    @State private var said: (words: String, refused: Bool)?
    @State private var stepSaid: (words: String, refused: Bool)?
    @Environment(\.dismiss) private var dismiss

    /// The choices, with the room's own value among them when it is none of the usual ones.
    private var choices: [(String, UInt64)] {
        guard let current, !Retention.choices.contains(where: { $0.1 == current }) else {
            return Retention.choices
        }
        return Retention.choices + [(Retention.words(current), current)]
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: Space.s16) {
                    Picker("Keep messages", selection: $seconds) {
                        ForEach(choices, id: \.1) { Text($0.0).tag($0.1) }
                    }
                    .pickerStyle(.menu)
                    .disabled(current == nil || setting)
                    .accessibilityIdentifier("retention-choice")
                    Text(Retention.effect(seconds, current: current))
                        .secondaryText()
                        .accessibilityIdentifier("retention-effect")
                    // Retention can delete text: it is set only by its own button.
                    Button("Set message retention", role: seconds == 0 ? nil : .destructive) { set() }
                        .buttonStyle(VoxButtonStyle())
                        .disabled(current == nil || seconds == current || setting)
                        .accessibilityIdentifier("retention-submit")
                    if let said {
                        StateMark(kind: said.refused ? .danger : .plain, words: said.words)
                            .accessibilityIdentifier("retention-said")
                    }
                    Hairline()
                    Text("Session steps").eyebrow().secondaryText()
                    Text(Retention.stepMeaning).secondaryText()
                    Text(Retention.stepDefault).secondaryText()
                    if let steps {
                        Picker(Retention.stepPicker(admin: admin), selection: $stepSeconds) {
                            ForEach(Retention.stepChoices(steps, admin: admin), id: \.1) {
                                Text($0.0).tag($0.1)
                            }
                        }
                        .pickerStyle(.menu)
                        .disabled(setting)
                        .accessibilityIdentifier("step-retention-choice")
                        Text(Retention.stepStatus(steps))
                            .secondaryText()
                            .accessibilityIdentifier("step-retention-current")
                        Text(Retention.stepEffect(admin: admin)).secondaryText()
                        Button("Set Session step retention", role: stepSeconds == 0 ? nil : .destructive) {
                            setSteps()
                        }
                        .buttonStyle(VoxButtonStyle())
                        .disabled(stepSeconds == Retention.stepCurrent(steps, admin: admin) || setting)
                        .accessibilityIdentifier("step-retention-submit")
                    } else if reading {
                        HStack(spacing: Space.s8) {
                            ProgressView()
                            Text("Reading Session step retention…")
                        }
                        .accessibilityElement(children: .combine)
                    }
                    if let readFailure {
                        StateMark(kind: .danger, words: readFailure)
                        Button("Retry") { Task { await read() } }
                            .buttonStyle(VoxButtonStyle())
                            .disabled(reading)
                    }
                    if let stepSaid {
                        StateMark(kind: stepSaid.refused ? .danger : .plain, words: stepSaid.words)
                            .accessibilityIdentifier("step-retention-said")
                    }
                }
                .padding(Space.s20)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .panelSurface()
            .navigationTitle("Retention")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }.accessibilityIdentifier("retention-done")
                }
            }
        }
        .interactiveDismissDisabled(setting)
        .task { await read() }
    }

    /// Read what the room keeps, and whether this node sets the room's step rule.
    private func read() async {
        reading = true
        readFailure = nil
        defer { reading = false }
        do {
            let node = try phone.acting
            let kept = try await node.retentionSecs(room: room)
            let value = try await node.stepRetention(room: room)
            let isAdmin = try await phone.isAdmin(room)
            current = kept
            seconds = kept
            (steps, admin) = (value, isAdmin)
            stepSeconds = Retention.stepCurrent(value, admin: isAdmin)
        } catch {
            readFailure = sentence(error)
        }
    }

    private func set() {
        let chosen = seconds
        setting = true
        said = nil
        Task {
            do {
                try await phone.acting.setRetention(room: room, ttlSecs: chosen)
                said = (Retention.set(chosen), false)
                await read()
            } catch {
                said = (sentence(error), true)
            }
            setting = false
        }
    }

    private func setSteps() {
        let chosen = stepSeconds, scope = admin
        setting = true
        stepSaid = nil
        Task {
            do {
                try await phone.acting.setStepRetention(room: room, seconds: chosen)
                stepSaid = (Retention.stepSet(chosen, admin: scope), false)
                await read()
            } catch {
                stepSaid = (sentence(error), true)
            }
            setting = false
        }
    }
}
