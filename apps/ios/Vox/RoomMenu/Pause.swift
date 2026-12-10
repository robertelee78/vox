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
                            .disabled(working || capture == nil)
                        Button("None") { selected = [] }
                            .buttonStyle(VoxButtonStyle())
                            .disabled(working || capture == nil)
                        Text("\(selected.count) selected").secondaryText()
                        ForEach(members, id: \.self) { member in
                            VStack(alignment: .leading, spacing: Space.s4) {
                                Toggle(name(member), isOn: Binding(
                                    get: { selected.contains(member) },
                                    set: { if $0 { selected.insert(member) } else { selected.remove(member) } }))
                                    .tint(VoxTokens.Colors.textPrimary)
                                    .disabled(working || capture == nil)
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
                        .disabled(working || loading || capture == nil || selected.isEmpty)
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
                        .disabled(working || capture == nil)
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
        .task {
            names = await phone.authorNames(room)
            await load()
        }
    }

    /// Capture the room's members now, all selected.
    private func load() async {
        guard !working else { return }
        loading = true
        failure = nil
        defer { loading = false }
        do {
            let value = try await phone.acting.roomPauseCapture(room: room)
            capture = value
            members = value.members()
            selected = Set(members)
            (states, stateErrors, outcomes) = ([:], [:], [:])
            await readStates()
        } catch {
            capture = nil
            failure = sentence(error)
        }
    }

    /// Read each captured member's saved pause state; a failure keeps what was last read.
    private func readStates() async {
        guard let capture else { return }
        for member in members {
            do {
                states[member] = try await phone.acting.roomPauseStatus(capture: capture, member: member)
                stateErrors.removeValue(forKey: member)
            } catch {
                // Failure never means Resume.
                stateErrors[member] = sentence(error)
            }
        }
    }

    private func stateText(_ member: String) -> String {
        let stale = stateErrors[member] != nil || capture == nil
        var words = states[member].map { $0.words(by: name($0.by), stale: stale) }
            ?? "Current pause state not yet read"
        if let error = stateErrors[member] { words += ". State unavailable: \(error)" }
        return words
    }

    /// Pause or resume each selected member in turn, each page by page until it is done.
    private func begin() {
        guard let capture, !working, !selected.isEmpty else { return }
        let targets = members.filter { selected.contains($0) }
        outcomes = Dictionary(uniqueKeysWithValues: targets.map { ($0, RoomPauseOutcome()) })
        working = true
        failure = nil
        Task {
            for member in targets {
                var outcome = RoomPauseOutcome()
                outcome.phase = pausing ? "Pausing" : "Resuming"
                var next: RoomPauseContinuation?
                while true {
                    outcomes[member] = outcome
                    do {
                        let page = try await phone.acting.roomPauseChange(
                            capture: capture, member: member, paused: pausing, next: next)
                        let done = outcome.take(page, pausing: pausing)
                        if page.delivery == .confirmed, let state = page.state {
                            states[member] = state
                            stateErrors.removeValue(forKey: member)
                        }
                        next = page.next
                        if done { break }
                    } catch {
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
