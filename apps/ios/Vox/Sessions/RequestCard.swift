// An approval or a question a Session asks (S18; ADR-029 DR-1.4, DR-1.5, DR-4), as the Mac's
// `RequestView` draws it: eyebrow APPROVAL with what it asks, Approve and Reject and the reason
// told to the model; or eyebrow QUESTION with each part's text and its options as buttons. A part
// may be answered in the person's own words too, which the harness takes as Claude Code takes an
// answer typed under its options. Once settled, what became of it replaces the buttons: "approved
// here", "answered in the terminal: approved", "expired: …", the line's words. What the session's
// node said of an answer is said under it, a refusal in its words (DR-6).

import SwiftUI

struct RequestCard: View {
    @ObservedObject var phone: Phone
    let room: String
    let session: FfiSession
    let request: FfiRequest
    /// What it asks, as its entry's line says it.
    let about: String
    /// Whether the phone may answer it here: an open Session it drives.
    let answerable: Bool
    @State private var why = ""
    /// Each part's chosen option, by its index.
    @State private var chosen: [Int: String] = [:]
    /// Each part's answer in the person's own words, by its index.
    @State private var typed: [Int: String] = [:]
    @State private var result: DriveResult?
    @State private var busy = false

    private var reference: String { request.reference }

    var body: some View {
        VStack(alignment: .leading, spacing: Space.s8) {
            Text(request.isQuestion ? "Question" : "Approval").eyebrow().secondaryText()
                .accessibilityIdentifier("request-\(reference)")
            Text(about).font(Theme.mono).fixedSize(horizontal: false, vertical: true)
            if let state = request.state {
                Text(state).secondaryText()
                    .accessibilityIdentifier("request-state-\(reference)")
            } else if answerable {
                if request.isQuestion { question } else { approval }
                if busy {
                    HStack(spacing: Space.s8) {
                        ProgressView()
                        Text("Sending your answer…").secondaryText()
                    }
                    .accessibilityElement(children: .combine)
                    .accessibilityIdentifier("request-busy-\(reference)")
                }
                if let result { DriveSaid(result: result, id: "request-said-\(reference)") }
            }
        }
        .padding(Space.s12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: Radius.control).fill(VoxTokens.Colors.bgPanel))
        .cardOutline()
        .disabled(busy)
        .onChange(of: phone.generation) {
            why = ""
            chosen = [:]
            typed = [:]
            result = nil
        }
    }

    private var approval: some View {
        VStack(alignment: .leading, spacing: Space.s8) {
            HStack(spacing: Space.s8) {
                Button("Approve") { act(.approve(reference: reference, occurrence: request.occurrence)) }
                    .buttonStyle(.voxPrimary)
                    .accessibilityLabel("Approve: \(about)")
                    .accessibilityIdentifier("request-approve-\(reference)")
                Button("Reject") {
                    let reason = why.trimmingCharacters(in: .whitespacesAndNewlines)
                    act(.reject(reference: reference, occurrence: request.occurrence, why: reason.isEmpty ? nil : reason))
                }
                .buttonStyle(VoxButtonStyle())
                .accessibilityLabel("Reject: \(about)")
                .accessibilityIdentifier("request-reject-\(reference)")
            }
            TextField("Why (optional, told to the model)", text: $why, axis: .vertical)
                .voxField()
                .accessibilityLabel("Why you reject it (optional, told to the model)")
                .accessibilityIdentifier("request-why-\(reference)")
        }
    }

    /// Each part with its options; a question of one part is answered by its option alone, or by
    /// the words typed under it, and one of several once every part has an answer.
    private var question: some View {
        let parts = request.questions
        // Numbered across the parts, so each option's id is one of a kind in the request.
        let offsets = parts.indices.map { i in parts[..<i].reduce(0) { $0 + $1.options.count } }
        return VStack(alignment: .leading, spacing: Space.s12) {
            ForEach(parts.indices, id: \.self) { i in
                VStack(alignment: .leading, spacing: Space.s8) {
                    Text(parts[i].shownText).fixedSize(horizontal: false, vertical: true)
                    ForEach(parts[i].options.indices, id: \.self) { n in
                        let option = parts[i].options[n]
                        let shown = parts[i].shownOptions[n]
                        Button(shown) { pick(part: i, option) }
                            .buttonStyle(VoxButtonStyle())
                            .selectionMark(chosen[i] == option && (typed[i] ?? "").isEmpty)
                            .accessibilityLabel("\(shown), answer to \(parts[i].shownText)")
                            .accessibilityIdentifier("request-option-\(reference)-\(offsets[i] + n + 1)")
                    }
                    TextField("Or answer in your own words", text: Binding(
                        get: { typed[i] ?? "" }, set: { typed[i] = $0 }
                    ), axis: .vertical)
                    .voxField()
                    .accessibilityLabel("Your own answer to \(parts[i].shownText)")
                    .accessibilityIdentifier("request-answer-\(reference)-\(i + 1)")
                }
            }
            if parts.count > 1 || typed.values.contains(where: { !own($0).isEmpty }) {
                Button(parts.count > 1 ? "Send answers" : "Send answer") { answer() }
                    .buttonStyle(.voxPrimary)
                    .disabled(answers == nil)
                    .accessibilityIdentifier("request-send-\(reference)")
            }
        }
    }

    private func own(_ words: String) -> String {
        words.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// Each part's answer under its text, as the node takes it: the words typed, else the option
    /// chosen; nil while a part has neither.
    private var answers: [String: String]? {
        var out: [String: String] = [:]
        for (i, q) in request.questions.enumerated() {
            let words = own(typed[i] ?? "")
            guard let a = words.isEmpty ? chosen[i] : words else { return nil }
            out[q.text] = a
        }
        return out
    }

    private func pick(part: Int, _ option: String) {
        chosen[part] = option
        typed[part] = nil
        if request.questions.count == 1 { answer() }
    }

    private func answer() {
        guard let answers else { return }
        act(.answer(reference: reference, occurrence: request.occurrence, answers: answers))
    }

    private func act(_ action: NodeDriveAction) {
        guard !busy else { return }
        busy = true
        result = nil
        let generation = phone.generation
        Task {
            let said = await phone.drive(room, session, action)
            busy = false
            guard generation == phone.generation else { return }
            result = said
        }
    }
}

/// What came of a drive, under the control that sent it: taken plainly, a refusal with ✕ in
/// `danger`, an outcome not known with ▲ (DR-6, D13).
struct DriveSaid: View {
    let result: DriveResult
    let id: String

    /// Which of the three it is, for VoiceOver beside the words.
    private var kind: String {
        switch result {
        case .taken: return "taken"
        case .refused: return "refused"
        case .unknown, .queued, .unconfirmed: return "not known"
        }
    }

    var body: some View {
        Group {
            switch result {
            case .taken: Text(result.said).secondaryText()
            case .refused: StateMark(kind: .danger, words: result.said)
            case .unknown, .queued, .unconfirmed: StateMark(kind: .attention, words: result.said)
            }
        }
        .fixedSize(horizontal: false, vertical: true)
        .accessibilityLabel(result.said)
        .accessibilityValue(kind)
        .accessibilityIdentifier(id)
    }
}
