// A Swift program that embeds the Vox node the way an app does (PRD-001 R30/R31):
// linked against the macOS slice of VoxFFI.xcframework, calling only the generated
// bindings. `crates/vox-tui/tests/ffi_swift_proof.rs` builds and drives it.
//
//   harness <data-dir> <vox://link> <room-passphrase> <daemon-fingerprint> [sessions]
//
// With `sessions` it waits after FP for a line on stdin (the daemon's person has decided how far
// to trust it) before it joins, says TRUSTED after POSTED, then takes the Session steps of
// `sessions` below.
//
// It prints one line per step, which the proof reads:
//   FP <fingerprint>        its identity, for the daemon to trust
//   JOINED <room>           joined the daemon's room
//   POSTED                  posted "hello from swift"
//   (waits for a line on stdin: the daemon now trusts it)
//   GOT <text>              a message arrived through the event stream
//   STREAM <n> <sha256>     the 1 MiB app-stream round trip came back
//   DGRAMS <n>              datagrams echoed back of 100 sent
//   DONE

import CryptoKit
import Foundation

let args = CommandLine.arguments
guard args.count == 5 || (args.count == 6 && args[5] == "sessions") else {
    FileHandle.standardError.write("usage: harness <dir> <link> <room-passphrase> <daemon-fp> [sessions]\n".data(using: .utf8)!)
    exit(2)
}
let (dataDir, link, roomPassphrase, daemon) = (args[1], args[2], args[3], args[4])

/// The harness's own failures, apart from the node's.
enum HarnessError: Error {
    /// The room never synced with a member within the minute the post was retried.
    case notSynced
}

func say(_ line: String) {
    print(line)
    fflush(stdout)
}

/// The app's side of the event stream: every message is announced as it arrives.
final class Listener: EventListener, @unchecked Sendable {
    func onMessage(room: String, message: Message) {
        say("GOT \(message.text)")
    }

    func onNotice(text: String) {}
}

/// The distinct datagrams that came back, counted across tasks.
final class Seen: @unchecked Sendable {
    private let lock = NSLock()
    private var set = Set<Data>()
    func add(_ d: Data) { lock.lock(); set.insert(d); lock.unlock() }
    var count: Int { lock.lock(); defer { lock.unlock() }; return set.count }
}

func hex(_ digest: SHA256.Digest) -> String {
    digest.map { String(format: "%02x", $0) }.joined()
}

func json(_ object: [String: Any]) -> String {
    let data = try! JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
    return String(data: data, encoding: .utf8)!
}

/// With `sessions` (ADR-057 H-17), after TRUSTED the harness waits for one line on stdin:
/// `<listed> <entries> <session-id> <marker>`, the number of Sessions this node should list, the
/// number of entries the daemon reads in that Session, its id, and a message the daemon posted
/// once the Session was staged. Once the marker has arrived (this node has synced past the
/// staging), it pages the Session's transcript, newest page first, until it holds `entries`
/// entries and none of its pages is catching up (within 75 s; once when the number is 0), then
/// lists the room's open Sessions it may drive until it lists `listed` of them with one waiting
/// on a person (within 25 s more; once when the number is 0). What it has is printed either way:
///   PAGE <json>             one per transcript page, newest first
///   ENTRY <json>            that page's entries, oldest first
///   READ <n> | READ ERROR <error>
///   SESSION <json>          one per listed Session
///   LISTED <n>
func sessions(_ node: VoxNode, _ room: String, _ daemon: String) async throws {
    let parts = (readLine() ?? "").split(separator: " ", maxSplits: 3).map(String.init)
    guard parts.count == 4, let listed = Int(parts[0]), let wanted = Int(parts[1]) else {
        throw HarnessError.notSynced
    }
    let (session, marker) = (parts[2], parts[3])
    let deadline = Date().addingTimeInterval(75)
    var synced = false
    while !synced && Date() < deadline {
        synced = try await node.readPage(room: room, before: nil).messages.contains(where: { $0.text.contains(marker) })
        if !synced { try await Task.sleep(nanoseconds: 250_000_000) }
    }
    guard synced else { throw HarnessError.notSynced }

    var pages: [FfiSessionRead] = []
    var failed: Error? = nil
    while true {
        pages = []
        failed = nil
        do {
            var page = try await node.sessionRead(room: room, node: daemon, sessionId: session)
            pages.append(page)
            while let before = page.before {
                page = try await node.sessionReadOlder(room: room, node: daemon, sessionId: session, before: before)
                pages.append(page)
            }
        } catch {
            failed = error
        }
        let held = pages.reduce(0) { $0 + $1.entries.count }
        if wanted == 0 || (failed == nil && held >= wanted && !pages.contains(where: { $0.catchingUp })) || Date() >= deadline {
            break
        }
        try await Task.sleep(nanoseconds: 250_000_000)
    }
    if let failed = failed {
        say("READ ERROR \(failed)")
    } else {
        for page in pages {
            say("PAGE " + json([
                "entries": page.entries.count, "older": page.older, "catching_up": page.catchingUp,
                "note": page.note ?? NSNull(),
            ]))
            for entry in page.entries {
                say("ENTRY " + json([
                    "kind": entry.kind, "line": entry.line, "details": entry.details,
                    "waiting": entry.request.map { $0.state == nil } ?? false,
                ]))
            }
        }
        say("READ \(pages.reduce(0) { $0 + $1.entries.count })")
    }

    let listing = Date().addingTimeInterval(25)
    var rows: [FfiSession] = []
    while true {
        var page = try await node.sessionsOpenPage(room: room, after: nil)
        rows = page.sessions
        while let next = page.next {
            page = try await node.sessionsOpenPage(room: room, after: next)
            rows += page.sessions
        }
        if listed == 0 || (rows.count >= listed && rows.contains(where: { $0.pending > 0 })) || Date() >= listing {
            break
        }
        try await Task.sleep(nanoseconds: 250_000_000)
    }
    for row in rows {
        say("SESSION " + json([
            "node": row.nodeFingerprint, "id": row.sessionId, "name": row.name ?? NSNull(),
            "open": row.open, "opened_millis": row.openedAtMs, "can_drive": row.canDrive,
            "pending": row.pending,
        ]))
    }
    say("LISTED \(rows.count)")
}

do {
    let node = try await VoxNode.start(dataDir: dataDir, passphrase: "harness identity", listen: "127.0.0.1:0")
    say("FP \(node.fingerprint())")
    if args.count == 6 {
        _ = readLine()
    }
    node.subscribe(listener: Listener())

    let room = try await node.joinRoom(link: link, passphrase: roomPassphrase)
    say("JOINED \(room)")
    try await node.trust(fingerprint: daemon, name: "daemon", passphrase: "harness identity")
    // A room just joined is written to only once it has synced with a member (V210-164): the
    // node says RoomNotSynced until then, and asks to be tried again. So the app tries again,
    // for up to a minute, as an app would.
    var posted = false
    for _ in 0..<240 {
        do {
            try await node.post(room: room, text: "hello from swift")
            posted = true
            break
        } catch {
            guard "\(error)".contains("RoomNotSynced") else { throw error }
            try await Task.sleep(nanoseconds: 250_000_000)
        }
    }
    guard posted else { throw HarnessError.notSynced }
    say("POSTED")
    if args.count == 6 {
        say("TRUSTED")
        try await sessions(node, room, daemon)
        say("DONE")
        await node.stop()
        exit(0)
    }

    // The proof trusts this identity on the daemon, and starts its listeners, then says go.
    _ = readLine()

    // A mebibyte to the daemon's `vox app listen`, which echoes it back.
    var payload = Data(count: 1 << 20)
    for i in 0..<payload.count {
        payload[i] = UInt8(truncatingIfNeeded: (i &* 2_654_435_761) >> 13)
    }
    let stream = try await node.appOpen(room: room, peer: daemon, labels: ["echo/v1"], datagrams: false)
    let writer = Task {
        var at = 0
        while at < payload.count {
            let end = min(at + 64 * 1024, payload.count)
            try await stream.write(data: payload.subdata(in: at..<end))
            at = end
        }
        await stream.finish()
    }
    var back = Data()
    while let chunk = try await stream.read(max: 64 * 1024) {
        back.append(chunk)
    }
    try await writer.value
    say("STREAM \(back.count) \(hex(SHA256.hash(data: back))) sent \(hex(SHA256.hash(data: payload)))")

    // A hundred datagrams to a second listener, which echoes each one back.
    let flow = try await node.appOpen(room: room, peer: daemon, labels: ["dgram/v1"], datagrams: true)
    let seen = Seen()
    Task {
        while let d = await flow.recvDatagram() {
            seen.add(d)
        }
    }
    for i in 0..<100 {
        try flow.sendDatagram(data: "datagram \(i)".data(using: .utf8)!)
        try await Task.sleep(nanoseconds: 5_000_000)
    }
    // Datagrams are not confirmed: count what came back within a generous window.
    for _ in 0..<200 where seen.count < 100 {
        try await Task.sleep(nanoseconds: 100_000_000)
    }
    let echoed = seen.count
    say("DGRAMS \(echoed)")

    // Hold on until the proof has its answer about the event stream.
    _ = readLine()
    say("DONE")
    await node.stop()
} catch {
    say("ERROR \(error)")
    exit(1)
}
