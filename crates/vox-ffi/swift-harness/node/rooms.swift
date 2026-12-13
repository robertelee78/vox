// The Room menu of the embedded node (ADR-057 IO-21, H-30), driven a call at a time:
//
//   harness rooms <data-dir> <room-passphrase>
//
// `crates/vox-tui/tests/ffi_swift_proof.rs` sends one command per line, and this program makes
// the VoxNode call it names and answers in one line, its result as JSON:
//   OK <verb> <json>       the call answered
//   NO <verb> <json>       the call threw: the node's words, as a string
// Nodes are named by the proof (`start <name>` runs one on <data-dir>/<name>); every other command
// names the node that acts first. Anchors given to `create` and `preview` are the ones the last
// `resolve` gave.

import Foundation

func answer(_ ok: Bool, _ verb: String, _ value: Any) {
    let data = try! JSONSerialization.data(withJSONObject: value, options: [.fragmentsAllowed, .sortedKeys])
    print("\(ok ? "OK" : "NO") \(verb) \(String(data: data, encoding: .utf8)!)")
    fflush(stdout)
}

private func endpoints(_ anchors: [RoomAnchorEndpoint]) -> [[String: Any]] {
    anchors.map { ["fingerprint": $0.fingerprint, "addresses": $0.addresses] }
}

private func departures(_ rooms: [RoomDeparture]) -> [[String: Any]] {
    rooms.map {
        ["room": $0.room, "name": $0.name, "refused": $0.refused ?? NSNull(), "waiting": $0.waiting]
    }
}

private struct UnknownNode: Error {}

/// What a refusal says: a VoxError carries the node's sentence as its one value.
func words(_ error: Error) -> String {
    if let value = Mirror(reflecting: error).children.first?.value {
        if let reason = value as? String { return reason }
        if let reason = Mirror(reflecting: value).children.first?.value as? String { return reason }
    }
    return "\(error)"
}

func roomsJourney(dataDir: String, roomPassphrase: String) async {
    var nodes: [String: VoxNode] = [:]
    var resolved: [RoomAnchorEndpoint] = []
    while let line = readLine() {
        let w = line.split(separator: " ", omittingEmptySubsequences: true).map(String.init)
        guard let verb = w.first else { continue }
        if verb == "stop" {
            for node in nodes.values { await node.stop() }
            answer(true, verb, true)
            return
        }
        do {
            if verb == "start" {
                let node = try await VoxNode.start(
                    dataDir: dataDir + "/" + w[1], computerName: w[1], passphrase: try Passphrase(bytes: Data("harness identity".utf8)),
                    listen: "127.0.0.1:0")
                nodes[w[1]] = node
                answer(true, verb, node.fingerprint())
                continue
            }
            guard let node = nodes[w[1]] else { throw UnknownNode() }
            let value: Any
            switch verb {
            case "resolve":
                resolved = try await node.resolveAnchorEndpoints(input: w[2])
                value = endpoints(resolved)
            case "preview":
                let preview = try await node.previewRoomLink(anchors: resolved)
                value = ["anchors": endpoints(preview.anchors), "direct": preview.direct.map { endpoints([$0]) } ?? NSNull()]
            case "create":
                value = try await node.createRoomWithAnchors(
                    name: w[2], passphrase: try Passphrase(bytes: Data(roomPassphrase.utf8)), anchors: resolved)
            case "link":
                let link = try await node.link(room: w[2])
                value = ["url": link.url, "note": link.note]
            case "join":
                value = try await node.joinRoom(link: w[2], passphrase: try Passphrase(bytes: Data(roomPassphrase.utf8)))
            case "trust":
                try await node.trust(
                    fingerprint: w[2], name: w[3], passphrase: try Passphrase(bytes: Data("harness identity".utf8)))
                value = true
            case "post":
                // A room just joined takes a post once it has synced with a member (V210-164):
                // RoomNotSynced asks to be tried again, so an app tries again, for up to a minute.
                var tries = 0
                while true {
                    do {
                        try await node.post(room: w[2], text: w[3...].joined(separator: " "))
                        break
                    } catch {
                        tries += 1
                        guard "\(error)".contains("RoomNotSynced"), tries < 240 else { throw error }
                        try await Task.sleep(nanoseconds: 250_000_000)
                    }
                }
                value = true
            case "rename":
                value = try await node.renameRoom(room: w[2], name: w[3])
            case "retention":
                _ = try await node.setRetention(room: w[2], ttlSecs: UInt64(w[3])!)
                value = true
            case "steps":
                _ = try await node.setStepRetention(room: w[2], seconds: UInt64(w[3])!)
                value = true
            case "admin":
                try await node.setAdmin(room: w[2], member: w[3], admin: w[4] == "true")
                value = true
            case "admins":
                let page = try await node.adminsPage(room: w[2], after: nil, revision: nil)
                value = ["creator": page.creator, "members": page.members]
            case "anchors":
                value = endpoints(try await node.roomAnchorConfiguration(room: w[2]).anchors)
            case "anchor-add":
                try await node.addRoomAnchorPinned(room: w[2], spec: w[3])
                value = true
            case "anchor-remove":
                try await node.removeRoomAnchor(room: w[2], fingerprint: w[3])
                value = true
            case "remove":
                try await node.removeRoomMember(room: w[2], member: w[3])
                value = true
            case "readmit":
                try await node.readmitRoomMember(room: w[2], member: w[3])
                value = true
            case "pause":
                // One person's Pause… or Resume… of one member: the roster captured, the change
                // made, and every interruption page drained in the same action.
                let paused = w[4] == "true"
                let capture = try await node.roomPauseCapture(room: w[2])
                let first = try await node.roomPauseChange(capture: capture, member: w[3], paused: paused, next: nil)
                var page = first
                while let next = page.next {
                    page = try await node.roomPauseChange(capture: capture, member: w[3], paused: paused, next: next)
                }
                let status = try await node.roomPauseStatus(capture: capture, member: w[3])
                value = [
                    "members": capture.members(), "delivery": "\(first.delivery)", "said": first.said,
                    "paused": first.state.map { $0.paused as Any } ?? NSNull(),
                    "status": ["paused": status.paused, "by": status.by],
                ]
            case "leave":
                try await node.leave(room: w[2])
                value = true
            case "leave-all":
                value = departures(try await node.leaveEveryRoom())
            case "leaving":
                value = departures(node.leavingRooms())
            case "end":
                try await node.end(room: w[2])
                value = true
            case "rooms":
                value = node.rooms().map { ["id": $0.id, "name": $0.name] }
            default:
                value = "unknown command"
            }
            answer(true, verb, value)
        } catch {
            answer(false, verb, words(error))
        }
    }
}
