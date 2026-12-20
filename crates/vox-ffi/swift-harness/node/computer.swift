// My Computers of the embedded node (ADR-057 IO-17, H-36), driven a call at a time once the
// node runs: `crates/vox-tui/tests/ffi_swift_proof.rs` sends one command per line, and this
// program makes the VoxNode call it names and answers in one line, as `rooms.swift` does:
//   OK <verb> <json>       the call answered: the computer's status, as below, or its value
//   NO <verb> <json>       the call threw: the node's words, as a string
//
//   status                 computerStatus
//   begin                  beginComputerPairing: a code for another computer to paste
//   preview <code>         previewComputerPairing: the other computer's code, pasted
//   approve <operation>    approveComputerPairing
//   cancel <operation>     cancelComputerPairing
//   review <computer>      reviewComputerRemoval
//   remove <computer> <frontier> keep|evict
//                          removeComputer, with the rooms the last review gave
//   retire                 changeComputerBinding("recover-group") with the status's review
//   create <name>          createRoom, with the room passphrase "room passphrase": its id
//   link <room>            the room's link
//   roster <room>          the room's members, as its Pause menu captures them
//   sessions <room>        every page of sessionsOpenPage: each row's node, id, open, can_drive
//                          and pending
//   approve-step <room> <node> <session> <ref>
//                          drive(approve: ref) of that node's Session: what the drive answered
//   read-session <room> <node> <session>
//                          sessionRead: each entry's line and kind, and the page's note
//   stop                   stop the node, and end

import Foundation

/// What a person is shown of the phone's computer, as JSON.
private func shown(_ s: ComputerStatus) -> [String: Any] {
    [
        "this": ["name": s.thisComputer.name, "fingerprint": s.thisComputer.fingerprint],
        "state": s.state,
        "policy": s.policy,
        "invite_link": s.inviteLink ?? NSNull(),
        "invite_id": s.inviteId ?? NSNull(),
        "pairing": s.pairing.map {
            [
                "operation_id": $0.operationId, "peer": $0.peer.name,
                "approved_here": $0.approvedHere, "approved_there": $0.approvedThere,
            ] as [String: Any]
        } ?? NSNull(),
        "computers": s.computers.map { ["name": $0.name, "fingerprint": $0.fingerprint] },
        "applications": s.applications.map {
            [
                "name": $0.computer.name, "confirmed": $0.confirmed,
                "exchange_in_flight": $0.exchangeInFlight, "exchange_failures": $0.exchangeFailures,
                "exchanged": $0.lastExchangeMs != nil,
            ] as [String: Any]
        },
        "topology": s.topology,
        "removed": s.removed.map { $0.name },
        "removal_rooms": s.removalRooms.count,
        "removals": s.removals.map {
            ["computer": $0.computer, "keep_rooms": $0.keepRooms, "pending": $0.pending.count] as [String: Any]
        },
        "retirement": s.retirement.map { ["review_id": $0.reviewId, "frontier": $0.frontier] } ?? NSNull(),
        "frontier": s.frontier,
        "selected_node": s.selectedNode ?? NSNull(),
        "selected_name": s.selectedName ?? NSNull(),
        "pending_nodes": s.pendingNodes,
        "problem": s.problem ?? NSNull(),
    ]
}

private struct NoRetirement: Error {}

func computerCalls(_ node: VoxNode) async {
    var reviewed: [ComputerRemovalRoom] = []
    while let line = readLine() {
        let w = line.split(separator: " ", omittingEmptySubsequences: true).map(String.init)
        guard let verb = w.first else { continue }
        if verb == "stop" {
            await node.stop()
            answer(true, verb, true)
            return
        }
        do {
            let value: Any
            switch verb {
            case "status":
                value = shown(try await node.computerStatus())
            case "begin":
                value = shown(try await node.beginComputerPairing())
            case "preview":
                value = shown(try await node.previewComputerPairing(link: w[1]))
            case "approve":
                value = shown(try await node.approveComputerPairing(operationId: w[1]))
            case "cancel":
                value = shown(try await node.cancelComputerPairing(operationId: w[1]))
            case "review":
                let review = try await node.reviewComputerRemoval(computer: w[1])
                reviewed = review.removalRooms
                value = shown(review)
            case "remove":
                value = shown(try await node.removeComputer(
                    computer: w[1], frontier: w[2], keepRooms: w[3] == "keep", rooms: reviewed))
            case "retire":
                guard let review = try await node.computerStatus().retirement else { throw NoRetirement() }
                value = shown(try await node.changeComputerBinding(
                    action: "recover-group", node: review.reviewId, destination: "",
                    frontier: review.frontier))
            case "create":
                value = try await node.createRoom(
                    name: w[1], passphrase: try Passphrase(bytes: Data("room passphrase".utf8)))
            case "link":
                value = try await node.link(room: w[1]).url
            case "roster":
                value = try await node.roomPauseCapture(room: w[1]).members()
            case "sessions":
                var page = try await node.sessionsOpenPage(room: w[1], after: nil)
                var rows = page.sessions
                while let next = page.next {
                    page = try await node.sessionsOpenPage(room: w[1], after: next)
                    rows += page.sessions
                }
                value = rows.map {
                    [
                        "node": $0.nodeFingerprint, "id": $0.sessionId, "open": $0.open,
                        "can_drive": $0.canDrive, "pending": $0.pending,
                    ] as [String: Any]
                }
            case "approve-step":
                let a = try await node.drive(
                    room: w[1], node: w[2], sessionId: w[3], action: .approve(reference: w[4], occurrence: w[5]))
                value = ["ok": a.ok, "said": a.said]
            case "read-session":
                let page = try await node.sessionRead(room: w[1], node: w[2], sessionId: w[3])
                value = [
                    "entries": page.entries.map { ["line": $0.line, "kind": $0.kind] },
                    "note": page.note ?? NSNull(),
                ] as [String: Any]
            default:
                value = "unknown command"
            }
            answer(true, verb, value)
        } catch {
            answer(false, verb, words(error))
        }
    }
}
