// My Computers (S13; ADR-057 IO-17, H-15): this phone is a computer, as the person's Macs and
// servers are (ADR-035), and this is the Mac app's My Computers sheet (`ComputerTrust.swift`) on
// the phone: this computer and its name, the group's computers with their application and what is
// known of reaching them, this phone's pairing code, Add Computer from another computer's code,
// pasted or scanned (H-37), the review and Trust This Computer (S12), cancelling a pending
// pairing, Remove Computer with the removal's room choices, and, once another computer removed
// this phone, Retire (S19).
//
// The words for states are the product's (`vox computer status`); the policy is the core's; the
// application and connectivity words are the Mac's (`apps/shared/ComputerWords.swift`). The core's
// lines naming a terminal command for this phone's own node ("run vox node unlock …") are not
// shown: the phone's one node is unlocked whenever this screen is.

import SwiftUI

struct Computers: View {
    @ObservedObject var phone: Phone
    @StateObject private var model = ComputersModel()
    /// The pairing code being pasted (Add Computer).
    @State private var code = ""
    @State private var copied: String?
    @State private var retiring = false
    /// The scanner is open for a pairing code (H-37).
    @State private var scanning = false
    @FocusState private var pasting: Bool

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Space.s16) {
                if model.busy {
                    ProgressView("Working…").accessibilityIdentifier("computer-busy")
                }
                if let problem = model.problem {
                    StateMark(kind: .danger, words: problem)
                        .accessibilityIdentifier("computer-action-problem")
                }
                // A failed read is said even with the last status still shown, as the Mac does.
                if let unread = model.unread {
                    StateMark(kind: .danger, words: unread)
                        .accessibilityIdentifier("computer-connection-problem")
                }
                if let status = model.status {
                    if model.unread != nil {
                        Text("Last known state. Checking with Vox…").secondaryText()
                    }
                    content(status)
                } else if model.unread == nil {
                    ProgressView("Reading computer trust…")
                }
            }
            .padding(Space.s20)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .contentSurface()
        .navigationTitle("My Computers")
        // Read while on the screen, as the Mac's sheet is; a new generation of the node (a lock,
        // an unlock) clears what was shown and typed first (IO-13).
        .task(id: phone.generation) {
            model.follow(phone.generation)
            code = ""
            copied = nil
            retiring = false
            await model.refresh(phone)
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(2))
                guard !Task.isCancelled else { break }
                await model.refresh(phone)
            }
        }
        .sheet(isPresented: Binding(get: { model.removal != nil },
                                    set: { if !$0 { model.removal = nil } })) {
            if let removal = model.removal {
                RemoveComputer(phone: phone, model: model, computer: removal.computer,
                               review: removal.review)
            }
        }
    }

    @ViewBuilder private func content(_ status: ComputerStatus) -> some View {
        Text(Self.headline(status))
            .font(.headline)
            .accessibilityIdentifier("computer-state")
        identity(status.thisComputer, title: "This computer", id: "computer-this")
        Text("Computer trust covers this Vox installation and its nodes.").secondaryText()
        Text(status.policy).accessibilityIdentifier("computer-trust-policy")
        if let problem = status.problem {
            StateMark(kind: .danger, words: problem)
                .accessibilityIdentifier("computer-pairing-problem")
        }
        pairing(status)
        members(status)
        removed(status)
    }

    /// What this computer is doing about pairing and removal: the Mac's `pairing(_:)`.
    @ViewBuilder private func pairing(_ status: ComputerStatus) -> some View {
        if let review = status.retirement {
            Hairline()
            Text("This computer was removed from its previous group. Review the remaining local retirement before starting a fresh pairing.")
                .secondaryText()
            ForEach(review.affected, id: \.self) { Text($0).textSelection(.enabled) }
            Button("Review Local Retirement…") { retiring = true }
                .buttonStyle(VoxButtonStyle())
                .disabled(model.busy)
                .accessibilityIdentifier("computer-retirement-review")
                .confirmationDialog("Finish Local Group Retirement?", isPresented: $retiring,
                                    titleVisibility: .visible) {
                    Button("Retire Group Locally", role: .destructive) {
                        model.act(phone) {
                            try await $0.changeComputerBinding(action: "recover-group", node: review.reviewId,
                                                               destination: "", frontier: review.frontier)
                        }
                    }
                    Button("Cancel", role: .cancel) {}
                } message: {
                    Text("Retire the old group and its covered local grants? Identities, data and signed history remain. Unreachable computers may retain access and data.")
                }
        } else if let conflict = status.conflict, status.state != "quarantined" {
            Hairline()
            identity(conflict.peer, title: "Authenticated computer in a different group",
                     id: "computer-conflict")
            Text("Current group: \(conflict.currentGroup)\nProposed group: \(conflict.proposedGroup)")
                .font(Theme.mono).textSelection(.enabled)
            Button("Keep Current Group and Close This Review") {
                let operation = conflict.operationId
                model.act(phone) { try await $0.cancelComputerPairing(operationId: operation) }
            }
            .buttonStyle(VoxButtonStyle())
            .disabled(model.busy)
            .accessibilityIdentifier("computer-conflict-close")
            Text("This closes the review only on this computer. It cannot withdraw a pairing code or signature recorded on \(conflict.peer.name).")
                .secondaryText()
        } else if let preview = status.pairing, status.state != "quarantined" {
            Hairline()
            review(preview, policy: status.policy)
        } else if let invitation = status.inviteLink, status.state != "quarantined" {
            Hairline()
            // The code and its copy actions are shown only until it expires by this phone's clock,
            // redrawn at that moment whether or not a refresh has arrived since: the last status
            // is kept while a refresh fails.
            let expiry = status.inviteExpiresMs.map(Self.date)
            TimelineView(.explicit(expiry.map { [$0] } ?? [])) { _ in
                VStack(alignment: .leading, spacing: Space.s16) {
                    if let expiry, expiry.timeIntervalSinceNow <= 0 {
                        Text("This pairing code has expired.").secondaryText()
                    } else {
                        Text("On your other computer, open My Computers and paste this pairing code.")
                        Text(invitation)
                            .font(Theme.mono)
                            .textSelection(.enabled)
                            .privacySensitive()
                            .accessibilityIdentifier("computer-pairing-code")
                        Button("Copy Pairing Code") { copy(invitation, said: "Pairing code copied.") }
                            .buttonStyle(VoxButtonStyle())
                            .accessibilityIdentifier("computer-copy-code")
                        Button("Copy Terminal Command") {
                            copy("vox computer pair \(invitation)", said: "Terminal command copied.")
                        }
                        .buttonStyle(VoxButtonStyle())
                        .accessibilityIdentifier("computer-copy-command")
                        Text("For a computer without the app, paste the terminal command into its own terminal.")
                            .secondaryText()
                        if let expiry {
                            Text("Expires at \(expiry.formatted(date: .omitted, time: .shortened)).")
                                .secondaryText()
                        }
                    }
                }
            }
            if let copied { Text(copied).secondaryText() }
        } else if status.state != "quarantined", status.state != "removed" {
            Hairline()
            Text(status.computers.isEmpty
                 ? "Individual node trust is active until you approve computer trust."
                 : "Add another computer to My Computers. Existing members will learn about it when they reconnect.")
                .secondaryText()
            Button("Create Pairing Code") {
                model.act(phone) { try await $0.beginComputerPairing() }
            }
            .buttonStyle(.voxPrimary)
            .disabled(model.busy)
            .accessibilityIdentifier("computer-pairing-begin")
            Text("Add Computer").eyebrow().secondaryText()
            Text("Or use a code from your other computer").secondaryText()
            HStack(spacing: Space.s8) {
                TextField("Pairing code", text: $code)
                    .voxField()
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .keyboardType(.URL)
                    .privacySensitive()
                    .focused($pasting)
                    .accessibilityIdentifier("computer-pairing-input")
                // The one scanner (S28, H-33): a pairing code it reads goes where a paste goes,
                // and the review follows as for a pasted code (H-37).
                Button("Scan") { scanning = true }
                    .buttonStyle(VoxButtonStyle())
                    .disabled(model.busy)
                    .accessibilityIdentifier("computer-pairing-scan")
                    .sheet(isPresented: $scanning) {
                        Scanner(phone: phone, kind: .pairingCode) {
                            code = $0
                            pasting = false
                            model.review(code: $0, phone)
                        }
                    }
            }
            Button("Review Computer") {
                let pasted = code
                code = ""
                pasting = false
                model.review(code: pasted, phone)
            }
            .buttonStyle(VoxButtonStyle())
            .disabled(model.busy || code.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            .accessibilityIdentifier("computer-pairing-preview")
        }
        let approvedHere = status.pairing?.approvedHere == true
        let closeExpired = approvedHere && status.pairing?.approvedThere != true
            && status.pairing.map { Self.expired($0.expiresMs) } == true
        if status.state != "quarantined", !approvedHere || closeExpired,
           let operation = status.pairing?.operationId ?? status.inviteId {
            Button(closeExpired ? "Close Expired Attempt" : "Cancel Pairing") {
                model.act(phone) { try await $0.cancelComputerPairing(operationId: operation) }
            }
            .buttonStyle(VoxButtonStyle())
            .disabled(model.busy)
            .accessibilityIdentifier("computer-pairing-cancel")
            Text(closeExpired
                 ? "Closing this attempt lets you start a new pairing here. It cannot withdraw the approval already sent to the other computer."
                 : "Leaving this screen leaves the pairing pending. Cancel Pairing cancels this unused code.")
                .secondaryText()
        } else if approvedHere, status.state != "quarantined" {
            Text("Your approval has been sent and cannot be withdrawn here. You can leave this screen while pairing finishes.")
                .secondaryText()
        }
    }

    /// The review of another computer's code (S12): the authenticated peer, the group it makes or
    /// joins, the fixed policy, and Trust This Computer for exactly this operation.
    @ViewBuilder private func review(_ preview: PairingPreview, policy: String) -> some View {
        identity(preview.peer, title: "Computer to add", id: "computer-review")
        Text("Operation: \(preview.operationId)")
            .font(Theme.mono).textSelection(.enabled)
            .accessibilityIdentifier("computer-pairing-operation")
        Text(preview.proposedGroup.map { "Joins existing computer group: \($0)" }
             ?? "Creates a new computer group.")
            .textSelection(.enabled)
            .accessibilityIdentifier("computer-pairing-proposed-group")
        Text(policy).accessibilityIdentifier("computer-review-policy")
        if Self.expired(preview.expiresMs), !preview.approvedHere || !preview.approvedThere {
            Text(preview.approvedHere
                 ? "The approval window has ended. You can close this attempt here. The other computer may have recorded approval; closing here does not remove its trust."
                 : "This pairing code expired before both computers approved. Cancel it and create a new one.")
                .secondaryText()
                .accessibilityIdentifier("computer-pairing-expired")
        } else if preview.approvedHere {
            Text(preview.approvedThere
                 ? "Both computers approved. Waiting for applied confirmation."
                 : "Approved here. Confirm on \(preview.peer.name) (\(preview.peer.fingerprint)) to continue.")
                .accessibilityIdentifier("computer-pairing-waiting")
        } else {
            Text("Confirm this computer and the permissions above.")
            Button("Trust This Computer") {
                // The operation the person saw, even if a refresh arrives before the call: the
                // node refuses an expired or replaced one.
                let operation = preview.operationId
                model.act(phone) { try await $0.approveComputerPairing(operationId: operation) }
            }
            .buttonStyle(.voxPrimary)
            .disabled(model.busy || Self.expired(preview.expiresMs))
            .accessibilityIdentifier("computer-pairing-approve")
        }
    }

    /// The group's computers, this one among them: each one's application of the current policy
    /// and what is known of reaching it, and Remove.
    @ViewBuilder private func members(_ status: ComputerStatus) -> some View {
        if !status.computers.isEmpty {
            Hairline()
            Text("Enrolled computers").eyebrow().secondaryText()
            ForEach(status.applications, id: \.computer.fingerprint) { application in
                let computer = application.computer
                let this = computer.fingerprint == status.thisComputer.fingerprint
                VStack(alignment: .leading, spacing: Space.s4) {
                    Text(computer.name).font(.headline)
                        .accessibilityIdentifier("computer-name-" + computer.fingerprint)
                    Text(computer.fingerprint).font(Theme.mono).textSelection(.enabled)
                    Text(ComputerWords.application(application, state: status.state,
                                                   reachable: model.unread == nil))
                        .secondaryText()
                        .accessibilityIdentifier("computer-application-" + computer.fingerprint)
                    Text(ComputerWords.connectivity(application,
                                                    thisComputer: status.thisComputer.fingerprint))
                        .secondaryText()
                        .accessibilityIdentifier("computer-connectivity-" + computer.fingerprint)
                    Button(this ? "Remove This Computer" : "Remove Computer", role: .destructive) {
                        model.reviewRemoval(of: computer, phone)
                    }
                    .buttonStyle(VoxButtonStyle())
                    .disabled(model.busy || status.state == "removed" || status.state == "quarantined")
                    .accessibilityIdentifier("computer-remove-" + computer.fingerprint)
                }
                .padding(Space.s12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .cardOutline()
            }
        }
    }

    /// Computers removed from the group, and what their removal still waits on, in the core's
    /// words without the terminal's commands.
    @ViewBuilder private func removed(_ status: ComputerStatus) -> some View {
        if !status.removed.isEmpty {
            Hairline()
            Text("Removed computers").eyebrow().secondaryText()
            ForEach(status.removed, id: \.fingerprint) { computer in
                identity(computer, title: nil, id: "computer-removed-" + computer.fingerprint)
            }
            ForEach(status.removals, id: \.event) { removal in
                if removal.keepRooms {
                    Text("Computer \(name(of: removal.computer, in: status)) removed; room memberships kept.")
                        .accessibilityIdentifier("computer-removal-kept-" + removal.computer)
                }
                ForEach(removal.pending, id: \.self) { row in
                    Text(pending(row, in: status)).secondaryText()
                }
            }
            Text("Removal stops new read and drive access when each remaining computer applies it. Unreachable computers remain pending; already received data is not erased. Rejoining requires a new approval. You can deliberately trust an individual node afterward.")
                .secondaryText()
        }
    }

    /// A room membership a removal still waits on, as `vox computer status` says it.
    private func pending(_ row: ComputerRemovalRoom, in status: ComputerStatus) -> String {
        let room = "Room \(phone.roomName(row.room)), node \(nodeName(row.member, in: status))"
        guard let command = row.commandNode else {
            return "\(room): membership removal waits until this room opens."
        }
        if row.member == command { return "\(room): no local node may evict the room creator." }
        return row.localNode == command
            ? "\(room): removal pending; it resumes when this room can proceed."
            : "\(room): no local node may evict; ask the creator or an admin."
    }

    private func name(of computer: String, in status: ComputerStatus) -> String {
        (status.removed + status.computers).first { $0.fingerprint == computer }?.name ?? computer
    }

    private func nodeName(_ node: String, in status: ComputerStatus) -> String {
        status.nodes.first { $0.fingerprint == node }?.name ?? node
    }

    private func identity(_ computer: ComputerIdentity, title: String?, id: String) -> some View {
        VStack(alignment: .leading, spacing: Space.s4) {
            if let title { Text(title).eyebrow().secondaryText() }
            Text(computer.name).font(.headline).accessibilityIdentifier(id + "-name")
            Text(computer.fingerprint).font(Theme.mono).textSelection(.enabled)
                .accessibilityIdentifier(id + "-fingerprint")
            Text("Installation \(computer.installation)").font(Theme.mono)
                .secondaryText().textSelection(.enabled)
        }
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier(id)
    }

    private func copy(_ text: String, said: String) {
        UIPasteboard.general.string = text
        copied = said
    }

    /// This computer's state, in `vox computer status`'s words.
    static func headline(_ status: ComputerStatus) -> String {
        switch status.state {
        case "individual": return "This computer is not in a group."
        case "needs-approval": return "This computer needs your pairing approval."
        case "waiting":
            return status.pairing?.approvedHere == true
                ? "This computer approved pairing; the other approval has not arrived."
                : "This computer is waiting for pairing."
        case "confirmed":
            let peers = status.computers.filter { $0.fingerprint != status.thisComputer.fingerprint }
            return "This computer is in a group with \(peers.map(\.name).joined(separator: ", "))."
        case "removed": return "This computer was removed from its group."
        case "group-conflict": return "This computer has a pairing proposal from another group."
        case "expired":
            return "This computer's group change did not finish; the last convergence deadline was missed."
        case "applying": return "This computer is in a group; application is still pending."
        default: return "This computer's trust cannot be applied safely."
        }
    }

    static func expired(_ millis: UInt64) -> Bool {
        Double(millis) / 1_000 <= Date().timeIntervalSince1970
    }

    private static func date(_ millis: UInt64) -> Date {
        Date(timeIntervalSince1970: Double(millis) / 1_000)
    }
}

extension Phone {
    /// A room as My Computers names it: its name, else the start of its id.
    func roomName(_ id: String) -> String {
        guard let room = rooms.first(where: { $0.id == id }) else { return String(id.prefix(8)) }
        return room.name.isEmpty ? String(id.prefix(8)) : room.name
    }
}
