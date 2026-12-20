// A Swift program that embeds the Vox node the way an app does (PRD-001 R30/R31):
// linked against the macOS slice of VoxFFI.xcframework, calling only the generated
// bindings. `crates/vox-tui/tests/ffi_swift_proof.rs` builds and drives it.
//
//   harness <data-dir> <vox://link> <room-passphrase> <daemon-fingerprint> [sessions | sessions-and-cursor | <room>]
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
//   (waits for a line on stdin: the path of a file to share to the daemon)
//   SHARED_FILE <name> <sha256> <entry>
//                           `share` addressed to the daemon, with a note, once it is served
//   LISTED_FILES <n> <names> `shares`: this node's shares in the room
//   (waits for a line on stdin: the id of a file the daemon shared, addressed to itself)
//   OFFER shown             the node's newest page shows it (OFFER unmeasured: … when it did
//                           not within a minute, with what the page last held; then it ends)
//   PROGRESS <reads> <pulling> <bytes> <of>
//                           `pullStates` read again and again while `get` pulled it: how many
//                           reads were made and answered while it was pulling, how many of them
//                           said it was being pulled, and the most bytes and the size they said
//   FETCHED <path>          `get`: where the verified copy landed
//   STATES <n>              pull states left for it once it landed
//   PULLED_LISTED <bool>    whether `pulled` lists it
//   (waits for a line on stdin: the id of a file the daemon shared and then changed one byte of)
//   CHANGED shown           the node's newest page shows it (or CHANGED unmeasured: …, as above)
//   CORRUPT_REFUSED <error> `get` refused it (or CORRUPT_TAKEN <path>, kept)
//   CORRUPT_KEPT <bool>     whether `pulled` lists it
//   (waits for a line on stdin: the path of a file to share to the room)
//   SHARED_LATER <name> <sha256>
//   (waits for a line on stdin: the daemon read it; the app closes)
//   DONE
//
// Given <room>, it is the same app opened again on the same data directory: once the node has
// opened the room again by itself, it posts "back from swift" once the room has synced.
//   REOPENED                (REOPENED unmeasured: … when the room was not open, or not synced,
//                           within a minute, with what the node last said; then it ends)
//   (waits for a line on stdin: it stops trusting the daemon)
//   UNTRUSTED
//   then My Computers, a call a line, until `stop` (computer.swift)
//
// Its computer (ADR-057 IO-17) is named "Swift Phone" when the first start makes it.

import CryptoKit
import Foundation

// `harness rooms <data-dir> <room-passphrase>` takes the Room menu's calls instead, a line at a
// time (rooms.swift, ADR-057 H-30).
if CommandLine.arguments.count == 4 && CommandLine.arguments[1] == "rooms" {
    await roomsJourney(dataDir: CommandLine.arguments[2], roomPassphrase: CommandLine.arguments[3])
    exit(0)
}

let args = CommandLine.arguments
guard args.count == 5 || args.count == 6 else {
    FileHandle.standardError.write("usage: harness <dir> <link> <room-passphrase> <daemon-fp> [sessions | sessions-and-cursor | <room>]\n".data(using: .utf8)!)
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

/// Whether a task has finished, read from another.
final class Flag: @unchecked Sendable {
    private let lock = NSLock()
    private var value = false
    func set() { lock.lock(); value = true; lock.unlock() }
    var isSet: Bool { lock.lock(); defer { lock.unlock() }; return value }
}

/// Post `text` once the room has synced with a member. A room just opened is written to only
/// then (V210-164): the node says RoomNotSynced until then, and asks to be tried again. So the
/// app tries again, for up to a minute, as an app would. Nil once posted; otherwise what the node
/// last said when the harness stopped trying, which measures nothing.
func unposted(_ node: VoxNode, _ room: String, _ text: String) async throws -> String? {
    var last = ""
    for _ in 0..<240 {
        do {
            try await node.post(room: room, text: text)
            return nil
        } catch {
            guard "\(error)".contains("RoomNotSynced") else { throw error }
            last = "\(error)"
            try await Task.sleep(nanoseconds: 250_000_000)
        }
    }
    return last
}

/// Wait until the node's newest page shows the message `id`, as a person acts only on what the
/// app shows; for up to a minute. Nil once shown; otherwise the ids the page last held when the
/// harness stopped waiting, which measures nothing.
func unshown(_ node: VoxNode, _ room: String, _ id: String) async throws -> [String]? {
    var last: [String] = []
    for _ in 0..<240 {
        last = try await node.readPage(room: room, before: nil).messages.map { $0.id }
        if last.contains(id) { return nil }
        try await Task.sleep(nanoseconds: 250_000_000)
    }
    return last
}

/// Say that a wait ran out with the node alive, and end: nothing was measured.
func unmeasured(_ node: VoxNode, _ line: String) async -> Never {
    say(line)
    await node.stop()
    exit(3)
}

// #1666: stop while get is receiving, then restart in this same Swift consumer.
if args.count == 6 && args[5] == "--interrupted-pull" {
    do {
        func next() async -> String {
            await Task.detached { readLine() ?? "" }.value
        }
        let identity = try Passphrase(bytes: Data("harness identity".utf8))
        var node = try await VoxNode.start(dataDir: dataDir, computerName: "Swift Phone", passphrase: identity, listen: "127.0.0.1:0")
        say("FP \(node.fingerprint())")
        let room = try await node.joinRoom(link: link, passphrase: try Passphrase(bytes: Data(roomPassphrase.utf8)))
        try await node.trust(fingerprint: daemon, name: "daemon", passphrase: identity)
        if let last = try await unposted(node, room, "ready for interrupted pull") {
            await unmeasured(node, "RESTART unmeasured: \(last)")
        }
        say("RESTART_READY \(room)")
        for _ in 0..<2 {
            let offered = await next()
            if let last = try await unshown(node, room, offered) {
                await unmeasured(node, "PULL_START \(offered) unmeasured: offer not shown: \(last)")
            }
            let receiver = node
            let pulling = Task.detached {
                do {
                    return try await receiver.get(room: room, entry: offered)
                } catch {
                    FileHandle.standardError.write(Data("initial get ended: \(error)\n".utf8))
                    throw error
                }
            }
            say("PULL_START \(offered) ready")
            _ = await next() // the proof has observed the incomplete file
            await node.stop()
            _ = await pulling.result
            say("PULL_STOPPED \(offered)")
            _ = await next() // the server now permits a complete transfer
            node = try await VoxNode.start(dataDir: dataDir, computerName: "Swift Phone", passphrase: identity, listen: "127.0.0.1:0")
            for _ in 0..<240 where !node.rooms().contains(where: { $0.id == room && $0.open && !$0.preparing }) {
                try await Task.sleep(nanoseconds: 250_000_000)
            }
            if !node.rooms().contains(where: { $0.id == room && $0.open && !$0.preparing }) {
                await unmeasured(node, "FIRST_REPULL \(offered) unmeasured: room did not reopen")
            }
            // Exactly one call; AlreadyExists must be a product red.
            let path = try await node.get(room: room, entry: offered)
            say("FIRST_REPULL \(offered) \(path)")
            for _ in 0..<2 {
                let corrupt = await next()
                if let last = try await unshown(node, room, corrupt) {
                    await unmeasured(node, "VERIFICATION \(corrupt) unmeasured: corrupt offer not shown: \(last)")
                }
                do {
                    let taken = try await node.get(room: room, entry: corrupt)
                    say("VERIFICATION \(corrupt) kept \(taken)")
                } catch {
                    say("VERIFICATION \(corrupt) refused \(error)")
                }
            }
        }
        await node.stop()
        say("DONE")
        exit(0)
    } catch {
        say("ERROR FIRST_REPULL \(error)")
        exit(1)
    }
}

// The same app, opened again on the same data directory.
if args.count == 6 && !["sessions", "sessions-and-cursor"].contains(args[5]) {
    do {
        let identity = try Passphrase(bytes: Data("harness identity".utf8))
        let node = try await VoxNode.start(dataDir: dataDir, computerName: "Swift Phone", passphrase: identity, listen: "127.0.0.1:0")
        let room = args[5]
        // The node opens its saved rooms by itself, no passphrase asked; for up to a minute.
        for _ in 0..<240 where !node.rooms().contains(where: { $0.id == room && $0.open && !$0.preparing }) {
            try await Task.sleep(nanoseconds: 250_000_000)
        }
        if !node.rooms().contains(where: { $0.id == room && $0.open && !$0.preparing }) {
            await unmeasured(node, "REOPENED unmeasured: the node had not opened the room by itself; it lists \(node.rooms())")
        }
        if let last = try await unposted(node, room, "back from swift") {
            await unmeasured(node, "REOPENED unmeasured: the room had not synced; the node last said \(last)")
        }
        say("REOPENED")
        _ = readLine()
        try await node.untrust(fingerprint: daemon, passphrase: identity)
        say("UNTRUSTED")
        // My Computers, a call a line (computer.swift), until `stop`.
        await computerCalls(node)
        exit(0)
    } catch {
        say("ERROR \(error)")
        exit(1)
    }
}

func hex(_ digest: SHA256.Digest) -> String {
    digest.map { String(format: "%02x", $0) }.joined()
}

func json(_ object: [String: Any]) -> String {
    let data = try! JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
    return String(data: data, encoding: .utf8)!
}

func printSessionPages(_ pages: [FfiSessionRead]) {
    for page in pages {
        say("PAGE " + json([
            "entries": page.entries.count, "older": page.older, "catching_up": page.catchingUp,
            "note": page.note ?? NSNull(), "before": page.before ?? NSNull(),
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

/// Whether the newest page of `room` shows a message holding `marker` within 75 s.
func reads(_ node: VoxNode, _ room: String, _ marker: String) async throws -> Bool {
    let until = Date().addingTimeInterval(75)
    while Date() < until {
        if try await node.readPage(room: room, before: nil).messages.contains(where: { $0.text.contains(marker) }) {
            return true
        }
        try await Task.sleep(nanoseconds: 250_000_000)
    }
    return false
}

/// Whether any page of the Session's transcript holds an entry whose line holds `marker`, or
/// what reading it said. Every page: after a late key, a newer step can sit on an older page.
func shows(_ node: VoxNode, _ room: String, _ daemon: String, _ session: String, _ marker: String) async -> (Bool, String) {
    do {
        var page = try await node.sessionRead(room: room, node: daemon, sessionId: session)
        var held = page.entries.count
        while !page.entries.contains(where: { $0.line.contains(marker) }) {
            guard let before = page.before else { return (false, "\(held) entries") }
            page = try await node.sessionReadOlder(room: room, node: daemon, sessionId: session, before: before)
            held += page.entries.count
        }
        return (true, "")
    } catch {
        return (false, "\(error)")
    }
}

/// The app has not yet been shown what it is waiting for: it says `want` and takes one line,
/// `ROUND <marker>`: the daemon's node appended a step holding `marker` to the Session, and the
/// app looks again only once its own transcript shows that step (a private step pulled, opened
/// and indexed by its node, never a span of time), counting it in `wanted`; or `FINAL`, after
/// which what it holds is printed as it is. Whether to look again. A step it never shows within
/// 75 s ends it, measuring nothing, with what its last read said.
func round(_ node: VoxNode, _ room: String, _ daemon: String, _ session: String, _ want: String, _ wanted: inout Int) async throws -> Bool {
    say(want)
    let line = readLine() ?? "FINAL"
    guard line.hasPrefix("ROUND ") else { return false }
    let marker = String(line.dropFirst(6))
    let until = Date().addingTimeInterval(75)
    var last = ""
    while Date() < until {
        let (shown, said) = await shows(node, room, daemon, session, marker)
        if shown {
            wanted += 1
            return true
        }
        last = said
        try await Task.sleep(nanoseconds: 250_000_000)
    }
    await unmeasured(node, "UNSYNCED \(marker) (its last read: \(last))")
}

/// Pages `session`'s transcript, newest page first, taking a `SHORT` round (`round`) until it
/// holds `wanted` entries with none of its pages catching up, or the oldest page says older
/// entries remain that no page leads to. Returns the pages, or the error a read gave.
func transcript(_ node: VoxNode, _ room: String, _ daemon: String, _ session: String, _ wanted: inout Int) async throws -> ([FfiSessionRead], Error?) {
    var pages: [FfiSessionRead] = []
    var failed: Error? = nil
    repeat {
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
        let noWayOn = (pages.last?.older ?? 0) > 0
        if wanted == 0 || noWayOn || (failed == nil && held >= wanted && !pages.contains(where: { $0.catchingUp })) {
            break
        }
    } while try await round(node, room, daemon, session, "SHORT \(pages.reduce(0) { $0 + $1.entries.count })", &wanted)
    return (pages, failed)
}

/// Keep a public entry-hash cursor while newer Session steps reach this running node.
/// The proof sends session|cursor|newest-text|room-marker after LISTED.
func sessionCursor(_ node: VoxNode, _ room: String, _ daemon: String) async throws {
    let fields = (readLine() ?? "").split(separator: "|", omittingEmptySubsequences: false).map(String.init)
    guard fields.count == 4 else { throw HarnessError.notSynced }
    let (session, cursor, newest, marker) = (fields[0], fields[1], fields[2], fields[3])
    if try await !reads(node, room, marker) {
        await unmeasured(node, "UNSYNCED \(marker)")
    }
    let until = Date().addingTimeInterval(75)
    var sawNewer = false
    repeat {
        let page = try await node.sessionRead(room: room, node: daemon, sessionId: session)
        sawNewer = page.entries.contains { $0.line.contains(newest) }
        if sawNewer { break }
        try await Task.sleep(nanoseconds: 250_000_000)
    } while Date() < until
    if !sawNewer {
        await unmeasured(node, "UNSYNCED newer Session step \(newest)")
    }
    say("NEWER \(newest)")
    var pages: [FfiSessionRead] = []
    var page = try await node.sessionReadOlder(room: room, node: daemon, sessionId: session, before: cursor)
    pages.append(page)
    while let before = page.before {
        page = try await node.sessionReadOlder(room: room, node: daemon, sessionId: session, before: before)
        pages.append(page)
    }
    printSessionPages(pages)
}

/// With `sessions` (ADR-057 H-17), after TRUSTED the harness may first be told `HOLD <session-id>`:
/// it reads that Session until it holds one of its entries (75 s), and says `HELD <n>` with the
/// number it holds (0 when it never did): this node holds the Session's key. Then it waits for one
/// line on stdin:
/// `<listed> <entries> <session-id> <marker>`, the number of Sessions this node should list, the
/// number of entries the daemon reads in that Session, its id, and a message the daemon posted
/// once the Session was staged. Once the marker has arrived (this node has synced past the
/// staging; `UNSYNCED <marker>` and the end when it never does), it pages the Session's
/// transcript, newest page first. It holds the transcript once it holds `entries` entries and
/// none of its pages is catching up, or once the oldest page says older entries remain that no
/// page leads to; until then it says `SHORT <n>` and takes a round (`round`), whose step it then
/// also holds. Then it lists the room's open Sessions it may drive: until it lists `listed` of
/// them with one waiting on a person, it says `SHORT-LIST <n>` and takes a round, whose step it
/// then also holds; after any such round it pages the transcript again the same way, so what it
/// prints holds every step its rounds added. A `FINAL` round prints what it has:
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
///   DROVE ERROR <kind> <error>  the call failed: `failed` (the node refused it), `unknown` (its
///                           answer was not read), `unreachable`, or `other`
///   DROVE UNSYNCED <after>  the message never came
func sessions(_ node: VoxNode, _ room: String, _ daemon: String) async throws {
    var line = readLine() ?? ""
    if line.hasPrefix("ROOM ") {
        let marker = String(line.dropFirst(5))
        if try await !reads(node, room, marker) {
            await unmeasured(node, "UNSYNCED \(marker)")
        }
        say("ROOM-READY")
        line = readLine() ?? ""
    }
    if line.hasPrefix("EMPTY ") {
        let session = String(line.dropFirst(6))
        let held = (try? await node.sessionRead(room: room, node: daemon, sessionId: session))?.entries.count ?? 0
        say("EMPTY \(held)")
        line = readLine() ?? ""
    }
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
    guard parts.count == 4, let listed = Int(parts[0]), var wanted = Int(parts[1]) else {
        throw HarnessError.notSynced
    }
    let (session, marker) = (parts[2], parts[3])
    if try await !reads(node, room, marker) {
        await unmeasured(node, "UNSYNCED \(marker)")
    }

    var (pages, failed) = try await transcript(node, room, daemon, session, &wanted)
    let before = wanted
    var rows: [FfiSession] = []
    repeat {
        var page = try await node.sessionsOpenPage(room: room, after: nil)
        rows = page.sessions
        while let next = page.next {
            page = try await node.sessionsOpenPage(room: room, after: next)
            rows += page.sessions
        }
        if listed == 0 || (rows.count >= listed && rows.contains(where: { $0.pending > 0 })) {
            break
        }
    } while try await round(node, room, daemon, session, "SHORT-LIST \(rows.count)", &wanted)
    if wanted > before {
        (pages, failed) = try await transcript(node, room, daemon, session, &wanted)
    }
    if let failed = failed {
        say("READ ERROR \(failed)")
    } else {
        printSessionPages(pages)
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
        let occurrence = o["occurrence"] as? String ?? ""
        let action: NodeDriveAction
        switch act {
        case "text": action = .text(text: o["text"] as? String ?? "")
        case "interrupt": action = .interrupt
        case "approve": action = .approve(reference: reference, occurrence: occurrence)
        case "reject": action = .reject(reference: reference, occurrence: occurrence, why: o["why"] as? String)
        case "answer": action = .answer(reference: reference, occurrence: occurrence, answers: o["answers"] as? [String: String] ?? [:])
        default:
            say("DROVE ERROR unknown act \(act)")
            continue
        }
        do {
            let a = try await node.drive(room: room, node: daemon, sessionId: session, action: action)
            say("DROVE " + json(["ok": a.ok, "said": a.said, "delivery": "\(a.delivery)"]))
        } catch let error as VoxError {
            // What kind of outcome: the node answered with a refusal, its answer was not read,
            // it could not be reached, or anything else.
            let kind: String
            switch error {
            case .Failed: kind = "failed"
            case .Unknown, .ReadInterrupted: kind = "unknown"
            case .Unreachable: kind = "unreachable"
            default: kind = "other"
            }
            say("DROVE ERROR \(kind) \(error)")
        } catch {
            say("DROVE ERROR other \(error)")
        }
    }
}

do {
    let identity = try Passphrase(bytes: Data("harness identity".utf8))
    let node = try await VoxNode.start(dataDir: dataDir, computerName: "Swift Phone", passphrase: identity, listen: "127.0.0.1:0")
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
    if args.count == 6 && ["sessions", "sessions-and-cursor"].contains(args[5]) {
        say("TRUSTED")
        try await sessions(node, room, daemon)
        if args[5] == "sessions-and-cursor" {
            try await sessionCursor(node, room, daemon)
            say("CURSOR-DONE")
        }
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
    try await node.postMessage(room: room, kind: .answer, text: "answer from swift", re: ask, to: [], urgent: false)
    say("ANSWER posted")
    try await node.postMessage(room: room, kind: .ask, text: "ask from swift", re: "", to: [], urgent: false)
    say("ASKED")
    // A reply to its own answer, named by the id the daemon read it under.
    let answer = readLine() ?? ""
    try await node.postMessage(room: room, kind: .say, text: "reply from swift", re: answer, to: [], urgent: false)
    say("REPLIED")
    // A reply to a message this node cannot read is refused, and nothing is posted.
    let unreadable = readLine() ?? ""
    do {
        try await node.postMessage(room: room, kind: .say, text: "never posted", re: unreadable, to: [], urgent: false)
        say("REFUSED none")
    } catch {
        say("REFUSED \(error)")
    }

    // What the person has read (ADR-057 IO-25(3); ADR-028 R-6, R-8). The proof names a message
    // the daemon posted; once the node counts it unread, the node marks what is unread read.
    // Not counted within a minute is not measured: said, and the program ends (exit 3).
    let toRead = readLine() ?? ""
    var unread: [String] = []
    for _ in 0..<240 {
        unread = try await node.unread(room: room).map { $0.id }
        if unread.contains(toRead) { break }
        try await Task.sleep(nanoseconds: 250_000_000)
    }
    guard unread.contains(toRead) else {
        say("UNREAD unmeasured: \(toRead) was not among the node's unread; it last had \(unread)")
        await node.stop()
        exit(3)
    }
    let before = try await node.unreadSummary(room: room)
    say("UNREAD \(before.new + before.addressed + before.coordination) HAS true")
    try await node.markRead(room: room, ids: unread)
    let after = try await node.unreadSummary(room: room)
    let left = try await node.unread(room: room).count
    say("MARKED LEFT \(after.new + after.addressed + after.coordination) ROWS \(left)")

    // Its own message, which the daemon then reads; once the daemon has read it, who
    // read it and where it is, as the node says them.
    try await node.postMessage(room: room, kind: .say, text: "for the daemon to read", re: "", to: [], urgent: false)
    var own = ""
    for _ in 0..<240 where own.isEmpty {
        own = try await node.readPage(room: room, before: nil).messages
            .last(where: { $0.text.contains("for the daemon to read") })?.id ?? ""
        if own.isEmpty { try await Task.sleep(nanoseconds: 250_000_000) }
    }
    guard !own.isEmpty else {
        say("OWN unmeasured: its post was not on its newest page within a minute")
        await node.stop()
        exit(3)
    }
    say("OWN \(own)")
    let readIt = readLine() ?? ""
    var readBy: [String] = []
    for _ in 0..<240 {
        readBy = try await node.readBy(room: room).first(where: { $0.id == own })?.names ?? []
        if !readBy.isEmpty { break }
        try await Task.sleep(nanoseconds: 250_000_000)
    }
    guard !readBy.isEmpty else {
        say("READ_BY unmeasured: no reader of \(own) within a minute after \(readIt) was posted; it last said \(try await node.readBy(room: room))")
        await node.stop()
        exit(3)
    }
    say("READ_BY \(readBy.joined(separator: ","))")
    say("WHEREABOUTS \(try await node.whereabouts(room: room).first(where: { $0.id == own })?.words ?? "")")

    // A message addressed to the daemon alone, urgent.
    try await node.postMessage(room: room, kind: .say, text: "for you, urgent", re: "", to: [daemon], urgent: true)
    say("ADDRESSED")
    // Running until the daemon has it: the proof says when.
    // Files (ADR-057 H-28): a file to the daemon, addressed like a message.
    let toShare = readLine() ?? ""
    let mine = try await node.share(
        room: room, path: toShare, to: [daemon], note: "from the phone", re: "", urgent: false,
        count: 0, forSecs: 0)
    say("SHARED_FILE \(mine.name) \(mine.sha256) \(mine.entry)")
    let listed = try await node.shares(room: room)
    say("LISTED_FILES \(listed.count) \(listed.map { $0.name }.joined(separator: ","))")

    // The daemon's file, pulled when asked, with how it goes read while it comes.
    let offered = readLine() ?? ""
    if let last = try await unshown(node, room, offered) {
        await unmeasured(node, "OFFER unmeasured: \(offered) was not on the node's newest page; it last held \(last)")
    }
    say("OFFER shown")
    let landed = Flag()
    let pulling = Task { () throws -> String in
        defer { landed.set() }
        return try await node.get(room: room, entry: offered)
    }
    var (reads, saidPulling, most, of): (Int, Int, UInt64, UInt64) = (0, 0, 0, 0)
    while !landed.isSet {
        let states = try await node.pullStates(room: room)
        // Counted only when the pull was still under way once the read was answered.
        guard !landed.isSet else { break }
        reads += 1
        for s in states where s.entry == offered {
            if case let .pulling(bytes, total) = s.state {
                saidPulling += 1
                most = max(most, bytes)
                of = total
            }
        }
    }
    let fetched = try await pulling.value
    say("PROGRESS \(reads) \(saidPulling) \(most) \(of)")
    say("FETCHED \(fetched)")
    say("STATES \(try await node.pullStates(room: room).filter { $0.entry == offered }.count)")
    say("PULLED_LISTED \(try await node.pulled(room: room).contains { $0.entry == offered })")

    // A file whose bytes are not what was announced.
    let corrupt = readLine() ?? ""
    if let last = try await unshown(node, room, corrupt) {
        await unmeasured(node, "CHANGED unmeasured: \(corrupt) was not on the node's newest page; it last held \(last)")
    }
    say("CHANGED shown")
    do {
        let taken = try await node.get(room: room, entry: corrupt)
        say("CORRUPT_TAKEN \(taken)")
    } catch {
        say("CORRUPT_REFUSED \(error)")
    }
    say("CORRUPT_KEPT \(try await node.pulled(room: room).contains { $0.entry == corrupt })")

    // A file to the room, served while the app is open; then the app closes.
    let later = readLine() ?? ""
    let laterShare = try await node.share(
        room: room, path: later, to: [], note: "while the app is open", re: "", urgent: false,
        count: 0, forSecs: 0)
    say("SHARED_LATER \(laterShare.name) \(laterShare.sha256)")
    _ = readLine()
    say("DONE")
    await node.stop()
} catch {
    say("ERROR \(error)")
    exit(1)
}
