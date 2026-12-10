// A Swift program that embeds the Vox node the way an app does (PRD-001 R30/R31):
// linked against the macOS slice of VoxFFI.xcframework, calling only the generated
// bindings. `crates/vox-tui/tests/ffi_swift_proof.rs` builds and drives it.
//
//   harness <data-dir> <vox://link> <room-passphrase> <daemon-fingerprint> [sessions]
//
// With `sessions` it says TRUSTED after POSTED, then takes the Session steps of `sessions` below.
//
// It prints one line per step, which the proof reads:
//   FP <fingerprint>        its identity, for the daemon to trust
//   JOINED <room>           joined the daemon's room
//   POSTED                  posted "hello from swift"
//   (waits for a line on stdin: the daemon now trusts it)
//   GOT <text>              a message arrived through the event stream
//   STREAM <n> <sha256>     the 1 MiB app-stream round trip came back
//   DGRAMS <n>              datagrams echoed back of 100 sent
//   (waits for a line on stdin: the id of an ask the daemon posted)
//   ANSWER posted           posted an `answer` replying to that ask, once its page showed it
//   ANSWER unmeasured: ...  the ask had not arrived when it stopped waiting; what it last read
//   ASKED                   posted an `ask` of its own
//   (waits for a line on stdin: its answer's id, as the daemon read it)
//   REPLIED                 posted a `say` replying to its answer
//   (waits for a line on stdin: the id of a message this node cannot read)
//   REFUSED <error>         the reply to it, refused (or REFUSED none, posted)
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

/// With `sessions` (ADR-057 H-17), after TRUSTED the harness may first be told `HOLD <session-id>`:
/// it reads that Session until it holds one of its entries (75 s), and says `HELD <n>` with the
/// number it holds (0 when it never did): this node holds the Session's key. Then it waits for one
/// line on stdin:
/// `<listed> <entries> <session-id> <marker>`, the number of Sessions this node should list, the
/// number of entries the daemon reads in that Session, its id, and a message the daemon posted
/// once the Session was staged. Once the marker has arrived (this node has synced past the
/// staging), it pages the Session's transcript, newest page first, until it holds `entries`
/// entries and none of its pages is catching up (75 s for the marker; then as long as each
/// minute adds entries, saying `PROGRESS <n>` when it does; once when the number is 0), then
/// lists the room's open Sessions it may drive until it lists `listed` of them with one waiting
/// on a person (within 25 s more; once when the number is 0). What it has is printed either way:
///   PROGRESS <n>            the transcript now holds n entries
///   PAGE <json>             one per transcript page, newest first
///   ENTRY <json>            that page's entries, oldest first
///   READ <n> | READ ERROR <error>
///   SESSION <json>          one per listed Session
///   LISTED <n>
/// Then it drives Sessions (ADR-057 H-18), one line on stdin each, until `quit`:
///   DRIVE <json>            {"session", "act": text|interrupt|approve|reject|answer, "text",
///                           "ref", "why", "answers": {question: answer}, "after": a message the
///                           daemon posted, read before it drives (75 s)}
///   DROVE <json>            what the drive answered: ok, said, delivery
///   DROVE ERROR <error>     the call failed
///   DROVE UNSYNCED <after>  the message never came
func sessions(_ node: VoxNode, _ room: String, _ daemon: String) async throws {
    var line = readLine() ?? ""
    if line.hasPrefix("HOLD ") {
        let session = String(line.dropFirst(5))
        let until = Date().addingTimeInterval(75)
        var held = 0
        while held == 0 && Date() < until {
            held = (try? await node.sessionRead(room: room, node: daemon, sessionId: session))?.entries.count ?? 0
            if held == 0 { try await Task.sleep(nanoseconds: 250_000_000) }
        }
        say("HELD \(held)")
        line = readLine() ?? ""
    }
    let parts = line.split(separator: " ", maxSplits: 3).map(String.init)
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
    var best = 0
    var progressed = Date()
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
        if held > best {
            best = held
            progressed = Date()
            say("PROGRESS \(held)")
        }
        if wanted == 0 || (failed == nil && held >= wanted && !pages.contains(where: { $0.catchingUp }))
            || Date().timeIntervalSince(progressed) > 60 {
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

func drives(_ node: VoxNode, _ room: String, _ daemon: String) async throws {
    while let line = readLine(), line != "quit" {
        guard line.hasPrefix("DRIVE "),
              let o = try? JSONSerialization.jsonObject(with: Data(line.dropFirst(6).utf8)) as? [String: Any],
              let session = o["session"] as? String, let act = o["act"] as? String else {
            say("DROVE ERROR unreadable: \(line)")
            continue
        }
        if let after = o["after"] as? String {
            let until = Date().addingTimeInterval(75)
            var synced = false
            while !synced && Date() < until {
                synced = try await node.readPage(room: room, before: nil).messages.contains(where: { $0.text.contains(after) })
                if !synced { try await Task.sleep(nanoseconds: 250_000_000) }
            }
            if !synced {
                say("DROVE UNSYNCED \(after)")
                continue
            }
        }
        let reference = o["ref"] as? String ?? ""
        let action: NodeDriveAction
        switch act {
        case "text": action = .text(text: o["text"] as? String ?? "")
        case "interrupt": action = .interrupt
        case "approve": action = .approve(reference: reference)
        case "reject": action = .reject(reference: reference, why: o["why"] as? String)
        case "answer": action = .answer(reference: reference, answers: o["answers"] as? [String: String] ?? [:])
        default:
            say("DROVE ERROR unknown act \(act)")
            continue
        }
        do {
            let a = try await node.drive(room: room, node: daemon, sessionId: session, action: action)
            say("DROVE " + json(["ok": a.ok, "said": a.said, "delivery": "\(a.delivery)"]))
        } catch {
            say("DROVE ERROR \(error)")
        }
    }
}

do {
    let identity = try Passphrase(bytes: Data("harness identity".utf8))
    let node = try await VoxNode.start(dataDir: dataDir, passphrase: identity, listen: "127.0.0.1:0")
    say("FP \(node.fingerprint())")
    node.subscribe(listener: Listener())

    let room = try await node.joinRoom(link: link, passphrase: try Passphrase(bytes: Data(roomPassphrase.utf8)))
    say("JOINED \(room)")
    try await node.trust(fingerprint: daemon, name: "daemon", passphrase: identity)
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
        try await drives(node, room, daemon)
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

    // The proof names an ask the daemon posted. The node answers it once its own page shows
    // the ask, as a person answers only what the app shows. Not shown when it stops waiting is
    // not measured: it says so with what it last read, and ends.
    let ask = readLine() ?? ""
    var last: [String] = []
    for _ in 0..<240 {
        last = try await node.readPage(room: room, before: nil).messages.map { $0.id }
        if last.contains(ask) { break }
        try await Task.sleep(nanoseconds: 250_000_000)
    }
    guard last.contains(ask) else {
        say("ANSWER unmeasured: the ask \(ask) was not on the node's newest page; it last read \(last)")
        await node.stop()
        exit(3)
    }
    try await node.postMessage(room: room, kind: .answer, text: "answer from swift", re: ask)
    say("ANSWER posted")
    try await node.postMessage(room: room, kind: .ask, text: "ask from swift", re: "")
    say("ASKED")
    // A reply to its own answer, named by the id the daemon read it under.
    let answer = readLine() ?? ""
    try await node.postMessage(room: room, kind: .say, text: "reply from swift", re: answer)
    say("REPLIED")
    // A reply to a message this node cannot read is refused, and nothing is posted.
    let unreadable = readLine() ?? ""
    do {
        try await node.postMessage(room: room, kind: .say, text: "never posted", re: unreadable)
        say("REFUSED none")
    } catch {
        say("REFUSED \(error)")
    }
    say("DONE")
    await node.stop()
} catch {
    say("ERROR \(error)")
    exit(1)
}
