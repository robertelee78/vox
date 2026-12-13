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
        // Read under the node as it is open now, and again when it opens again; what was shown
        // under the stopped node is not kept, and a set begun under it says nothing here.
        .task(id: phone.generation) {
            (current, steps, said, stepSaid, setting) = (nil, nil, nil, nil, false)
            await read()
        }
    }

    /// Read what the room keeps, and whether this node sets the room's step rule: nil once read,
    /// else why not, in the node's words (also shown under the sheet).
    @discardableResult
    private func read() async -> String? {
        reading = true
        readFailure = nil
        defer { reading = false }
        let generation = phone.generation
        do {
            let node = try phone.acting
            let kept = try await node.retentionSecs(room: room)
            let value = try await node.stepRetention(room: room)
            let isAdmin = try await phone.isAdmin(room)
            guard phone.generation == generation else { return nil }
            current = kept
            seconds = kept
            (steps, admin) = (value, isAdmin)
            stepSeconds = Retention.stepCurrent(value, admin: isAdmin)
            return nil
        } catch {
            guard phone.generation == generation else { return nil }
            readFailure = sentence(error)
            return readFailure
        }
    }

    /// Set what the room keeps; said done only once the room's values are read again, so the
    /// sheet shows what it says, in the words of what the node did: the room's rule, or only this
    /// node's own when the person is not the room's creator or an admin (whatever the sheet
    /// read when it opened). A read that fails says so instead; a node stopped or opened again
    /// before the read back ends says nothing here.
    private func set() {
        let chosen = seconds
        setting = true
        said = nil
        let generation = phone.generation
        Task {
            do {
                let own = try await phone.acting.setRetention(room: room, ttlSecs: chosen)
                guard phone.generation == generation else { return }
                let failed = await read()
                guard phone.generation == generation else { return }
                said = failed.map { ($0, true) }
                    ?? (own.map { Retention.ownSet("messages", own: $0.own, room: $0.room) }
                        ?? Retention.set(chosen), false)
            } catch {
                guard phone.generation == generation else { return }
                said = (sentence(error), true)
            }
            setting = false
        }
    }

    private func setSteps() {
        let chosen = stepSeconds
        setting = true
        stepSaid = nil
        let generation = phone.generation
        Task {
            do {
                let own = try await phone.acting.setStepRetention(room: room, seconds: chosen)
                guard phone.generation == generation else { return }
                let failed = await read()
                guard phone.generation == generation else { return }
                stepSaid = failed.map { ($0, true) }
                    ?? (own.map { Retention.ownSet("Session steps", own: $0.own, room: $0.room) }
                        ?? Retention.stepSet(chosen, admin: true), false)
            } catch {
                guard phone.generation == generation else { return }
                stepSaid = (sentence(error), true)
            }
            setting = false
        }
    }
}
