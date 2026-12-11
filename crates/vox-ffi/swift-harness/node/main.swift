// A Swift program that embeds the Vox node the way an app does (PRD-001 R30/R31):
// linked against the macOS slice of VoxFFI.xcframework, calling only the generated
// bindings. `crates/vox-tui/tests/ffi_swift_proof.rs` builds and drives it.
//
//   harness <data-dir> <vox://link> <room-passphrase> <daemon-fingerprint> [<room>]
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
//   (waits for a line on stdin)
//   DONE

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
    FileHandle.standardError.write("usage: harness <dir> <link> <room-passphrase> <daemon-fp> [<room>]\n".data(using: .utf8)!)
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
        var node = try await VoxNode.start(dataDir: dataDir, passphrase: identity, listen: "127.0.0.1:0")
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
            node = try await VoxNode.start(dataDir: dataDir, passphrase: identity, listen: "127.0.0.1:0")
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
if args.count == 6 {
    do {
        let identity = try Passphrase(bytes: Data("harness identity".utf8))
        let node = try await VoxNode.start(dataDir: dataDir, passphrase: identity, listen: "127.0.0.1:0")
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
        _ = readLine()
        say("DONE")
        await node.stop()
        exit(0)
    } catch {
        say("ERROR \(error)")
        exit(1)
    }
}

func hex(_ digest: SHA256.Digest) -> String {
    digest.map { String(format: "%02x", $0) }.joined()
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
