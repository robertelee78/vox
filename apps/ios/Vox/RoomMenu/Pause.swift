// Pause and Resume (S29; ADR-033 PA-1–PA-6; ADR-057 IO-21): the room's members, captured once,
// each with its saved pause state; the person selects nodes and pauses or resumes them, and each
// says what it came to. Pausing is driving (PA-3): a node that does not trust this one with drive
// refuses, and the refusal is said as the node gave it. The words and order are the Mac's
// `RoomPauseSheet` (`RoomPause.swift`, shared as `RoomMenuWords` and `RoomPauseOutcome`).

import SwiftUI

struct Pause: View {
    @ObservedObject var phone: Phone
    let room: String
    let pausing: Bool
    @State private var capture: RoomPauseSelection?
    @State private var members: [String] = []
    @State private var names: [String: String] = [:]
    @State private var selected: Set<String> = []
    @State private var states: [String: RoomPauseState] = [:]
    @State private var stateErrors: [String: String] = [:]
    @State private var outcomes: [String: RoomPauseOutcome] = [:]
    @State private var failure: String?
    @State private var loading = false
    @State private var working = false
    /// The node generation the capture was taken under (`Phone.generation`).
    @State private var capturedAt: Int?
    /// The change under way; a change or read begun under an older one shows nothing.
    @State private var action = UUID()
    @State private var statusEpoch = UUID()
    @Environment(\.dismiss) private var dismiss

    private func name(_ fingerprint: String) -> String { phone.memberName(fingerprint, names: names) }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: Space.s16) {
                    Text(pausing ? RoomMenuWords.pauseEffect : RoomMenuWords.resumeEffect)
                        .fixedSize(horizontal: false, vertical: true)
                    if loading {
                        HStack(spacing: Space.s8) {
                            ProgressView()
                            Text("Reading the room’s current members…")
                        }
                        .accessibilityElement(children: .combine)
                    }
                    if !members.isEmpty {
                        Button("All \(members.count) captured nodes") { selected = Set(members) }
                            .buttonStyle(VoxButtonStyle())
                            .disabled(working || !current)
                        Button("None") { selected = [] }
                            .buttonStyle(VoxButtonStyle())
                            .disabled(working || !current)
                        Text("\(selected.count) selected").secondaryText()
                        ForEach(members, id: \.self) { member in
                            VStack(alignment: .leading, spacing: Space.s4) {
                                Toggle(name(member), isOn: Binding(
                                    get: { selected.contains(member) },
                                    set: { if $0 { selected.insert(member) } else { selected.remove(member) } }))
                                    .tint(VoxTokens.Colors.textPrimary)
                                    .disabled(working || !current)
                                    .accessibilityIdentifier("pause-target-\(member)")
                                Text(stateText(member)).secondaryText()
                                    .accessibilityIdentifier("pause-state-\(member)")
                                if let outcome = outcomes[member] {
                                    Text(outcome.words).textSelection(.enabled)
                                        .accessibilityIdentifier("pause-outcome-\(member)")
                                }
                            }
                        }
                    }
                    if let failure {
                        StateMark(kind: .danger, words: failure).accessibilityIdentifier("pause-failed")
                    }
                    Button(pausing ? "Pause selected" : "Resume selected") { begin() }
                        .buttonStyle(.voxPrimary)
                        .disabled(working || loading || !current || selected.isEmpty)
                        .accessibilityIdentifier("pause-confirm")
                    if working {
                        HStack(spacing: Space.s8) {
                            ProgressView()
                            Text(pausing ? "Pausing selected nodes…" : "Resuming selected nodes…")
                        }
                        .accessibilityElement(children: .combine)
                    }
                    Button("Reload targets") { Task { await load() } }
                        .buttonStyle(VoxButtonStyle())
                        .disabled(working || loading)
                    Button("Refresh state") { Task { await readStates() } }
                        .buttonStyle(VoxButtonStyle())
                        .disabled(working || !current)
                }
                .padding(Space.s20)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .panelSurface()
            .navigationTitle(pausing ? RoomMenuWords.pauseTitle : RoomMenuWords.resumeTitle)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { dismiss() }
                        .disabled(working)
                        .accessibilityIdentifier("pause-done")
                }
            }
        }
        .interactiveDismissDisabled(working)
        // The node stopped or opened again: its capture, and every read or change begun under it,
        // are over, and nothing read under it is kept (IO-13); the person reloads targets before
        // another action, as S29 and the Mac say.
        .onChange(of: phone.generation) {
            invalidate()
            (members, names, selected, states, stateErrors, outcomes) = ([], [:], [], [:], [:], [:])
            failure = RoomMenuWords.pauseChanged
        }
        .task { await load() }
    }

    /// Capture the room's members now, all selected, under the node as it is open now.
    private func load() async {
        guard !working else { return }
        invalidate()
        loading = true
        failure = nil
        defer { loading = false }
        let generation = phone.generation
        names = await phone.memberNames(room)
        do {
            let value = try await phone.acting.roomPauseCapture(room: room)
            guard phone.generation == generation, !Task.isCancelled else { return }
            (capture, capturedAt) = (value, generation)
            members = value.members()
            selected = Set(members)
            (states, stateErrors, outcomes) = ([:], [:], [:])
            await readStates()
        } catch {
            guard phone.generation == generation else { return }
            failure = sentence(error)
        }
    }

    /// The node stopped or opened again: its capture and every read or change begun under it are
    /// over (the Mac's changed-connection state). An outcome still going on says what became of
    /// it; the person reloads targets before another action.
    private func invalidate() {
        if working {
            for (member, outcome) in outcomes where !outcome.finished {
                var said = outcome
                if outcome.phase == "Waiting" {
                    said.phase = "Not sent: the room or node selection changed"
                } else if outcome.phase == "Pausing" || outcome.phase == "Resuming" {
                    said.phase = "Outcome unknown: the room or node selection changed during the request"
                } else if let state = outcome.state {
                    said.incomplete = true
                    said.phase = "\(state.paused ? "Pause" : "Resume") was saved; the room or node selection changed before completion was confirmed"
                }
                outcomes[member] = said
            }
        }
        action = UUID()
        statusEpoch = UUID()
        working = false
        capture = nil
        capturedAt = nil
    }

    /// Whether `capture` is still the one taken under the open node.
    private var current: Bool { capture != nil && capturedAt == phone.generation }

    /// Read each captured member's saved pause state; a failure keeps what was last read. A read
    /// a later change or capture overtook shows nothing.
    private func readStates() async {
        guard let capture, current, !working else { return }
        let epoch = UUID()
        statusEpoch = epoch
        for member in members {
            do {
                let state = try await phone.acting.roomPauseStatus(capture: capture, member: member)
                guard statusEpoch == epoch, current, !working else { return }
                states[member] = state
                stateErrors.removeValue(forKey: member)
            } catch {
                guard statusEpoch == epoch, current, !working else { return }
                // Failure never means Resume.
                stateErrors[member] = sentence(error)
            }
        }
    }

    private func stateText(_ member: String) -> String {
        let stale = stateErrors[member] != nil || !current
        var words = states[member].map { $0.words(by: name($0.by), stale: stale) }
            ?? "Current pause state not yet read"
        if let error = stateErrors[member] { words += ". State unavailable: \(error)" }
        return words
    }

    /// Pause or resume each selected member in turn, each page by page until it is done.
    private func begin() {
        guard let capture, current, !working, !selected.isEmpty else { return }
        let targets = members.filter { selected.contains($0) }
        let token = UUID()
        action = token
        statusEpoch = UUID() // Retire any status read begun before this change.
        outcomes = Dictionary(uniqueKeysWithValues: targets.map { ($0, RoomPauseOutcome()) })
        working = true
        failure = nil
        Task {
            for member in targets {
                var outcome = RoomPauseOutcome()
                outcome.phase = pausing ? "Pausing" : "Resuming"
                var next: RoomPauseContinuation?
                while true {
                    guard action == token, current else { return }
                    outcomes[member] = outcome
                    do {
                        let page = try await phone.acting.roomPauseChange(
                            capture: capture, member: member, paused: pausing, next: next)
                        guard action == token, current else { return }
                        let done = outcome.take(page, pausing: pausing)
                        if page.delivery == .confirmed, let state = page.state {
                            states[member] = state
                            stateErrors.removeValue(forKey: member)
                        }
                        next = page.next
                        if done { break }
                    } catch {
                        guard action == token, current else { return }
                        outcome.failed(error)
                        break
                    }
                }
                outcomes[member] = outcome
            }
            working = false
            // Read current state; never apply an uncertain action again.
            await readStates()
        }
    }
}
