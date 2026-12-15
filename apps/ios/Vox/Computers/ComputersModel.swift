// My Computers' state (S13; ADR-057 IO-17, H-15): this phone's computer as its node's management
// role reports it, read through the phone's one node owner. The node authenticates the peer, owns
// the one-time code and approves exactly the operation shown; this model holds no authority of its
// own, and nothing of it outlives the node's generation (IO-13): a lock clears it.

import SwiftUI

extension Phone {
    /// One My Computers call on the open node, with its status after it; nil while the node is
    /// not open.
    func computer(_ call: (VoxNode) async throws -> ComputerStatus) async throws -> ComputerStatus? {
        guard let node else { return nil }
        return try await call(node)
    }
}

@MainActor
final class ComputersModel: ObservableObject {
    /// This computer, its group and what is under way, as last read under the current generation.
    @Published private(set) var status: ComputerStatus?
    /// A person's action is running: its controls wait, and the screen says so.
    @Published private(set) var busy = false
    /// Why the last action was refused, in the core's sentence.
    @Published private(set) var problem: String?
    /// The status could not be read, in the core's sentence.
    @Published private(set) var unread: String?
    /// The removal the person is reviewing: the computer, and the review's rooms and frontier,
    /// given back as they were shown when the removal is confirmed.
    @Published var removal: (computer: ComputerIdentity, review: ComputerStatus)?

    private var queue: Task<Void, Never>?
    private var actions = 0
    private var generation = -1

    /// Forget everything read under another generation of the node (IO-13).
    func follow(_ generation: Int) {
        guard generation != self.generation else { return }
        self.generation = generation
        status = nil
        problem = nil
        unread = nil
        removal = nil
    }

    /// Read the status again, unless an action is running or waiting: its answer is the status.
    func refresh(_ phone: Phone) async {
        guard actions == 0 else { return }
        await run(phone, action: false) { try await $0.computerStatus() }
    }

    /// The person's action `call`; the screen shows it running at once.
    func act(_ phone: Phone, then: ((ComputerStatus) -> Void)? = nil,
             _ call: @escaping (VoxNode) async throws -> ComputerStatus) {
        actions += 1
        busy = true
        problem = nil
        Task {
            await run(phone, action: true, then: then, call)
            actions -= 1
            busy = actions > 0
        }
    }

    /// Review removing `computer`: the rooms its removal acts on, shown before it is confirmed.
    func reviewRemoval(of computer: ComputerIdentity, _ phone: Phone) {
        act(phone, then: { [weak self] in self?.removal = (computer, $0) }) {
            try await $0.reviewComputerRemoval(computer: computer.fingerprint)
        }
    }

    /// Review the computer whose pairing code `code` is, pasted (Add Computer) or handed over by a
    /// scanner (H-37): the one path a code takes into this phone.
    func review(code: String, _ phone: Phone) {
        let code = code.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !code.isEmpty else { return }
        act(phone) { try await $0.previewComputerPairing(link: code) }
    }

    /// One call at a time, in the order asked; an answer is shown only under the generation it
    /// was asked in.
    private func run(_ phone: Phone, action: Bool, then: ((ComputerStatus) -> Void)? = nil,
                     _ call: @escaping (VoxNode) async throws -> ComputerStatus) async {
        let before = queue
        let asked = generation
        let mine = Task { @MainActor in
            await before?.value
            guard asked == generation else { return }
            do {
                let read = try await phone.computer(call)
                guard asked == generation, let read else { return }
                status = read
                then?(read)
                unread = nil
            } catch {
                guard asked == generation else { return }
                if action { problem = sentence(error) } else { unread = sentence(error) }
            }
        }
        queue = mine
        await mine.value
    }
}
