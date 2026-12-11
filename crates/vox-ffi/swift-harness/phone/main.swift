// A Swift program that runs the embedded node the way the iOS app is to across a lock (ADR-057
// IO-13, H-4): built for the iOS simulator against VoxFFI.xcframework's simulator slice and the
// shipped `VoxNodeProfile.swift`, with the Keychain entitlements an app has, and run inside a
// simulator by `crates/vox-tui/tests/ffi_swift_proof.rs`.
//
//   phone <data-dir> <vox://link> <room-passphrase> <daemon-fingerprint>   the journey
//   phone <data-dir> relaunch <room>               a launch after the last was killed
//
// It prints one line per step, which the proof reads. No step gives up after a time: a step that
// waits on the node waits for it to progress, and the proof says NO RESULT of silence.
//   PID <pid>               its process, for the proof to kill
//   FP <fingerprint>        its identity, for the daemon to trust
//   ATTRS <path> excluded=<bool> protection=<class>   the profile directory, then each file in it
//   KEYCHAIN accessible=<value>                       the remembered identity passphrase's item
//   JOINED <room>           joined the daemon's room
//   UNENTERED <outcome>     trust with no passphrase entered: `refused <error>` or `accepted`
//   (waits for a line on stdin: the identity passphrase, as the person types it)
//   ENTERED <outcome>       trust with that passphrase: `accepted` or `refused <error>`
//   CLOSED <room>           made a second room and closed it on purpose
//   GOT <text>              a message arrived through the first node's event stream
//   (waits for a line on stdin) LOCKING, then LOCKED once `stop` returned
//   (waits for a line on stdin) UNLOCKING, said before the node starts again, then
//   ROOMS <room> open=<bool> <closed room> open=<bool>   once the joined room is no longer preparing
//   READ <text>|<text>...   the joined room's newest page, once it holds "posted while locked"
//   OPENED <room>           the room closed on purpose, opened with its passphrase
//   (waits for a line on stdin) STOPPING, then STOPPED once `stop` returned
// Relaunched: PID, FP, ROOMS <room> open=<bool>, READ (at once, from the store), DONE.

import Foundation
import Security

let args = CommandLine.arguments
guard args.count == 5 || (args.count == 4 && args[2] == "relaunch") else {
    FileHandle.standardError.write("usage: phone <dir> <link> <room-passphrase> <daemon-fp> | phone <dir> relaunch <room>\n".data(using: .utf8)!)
    exit(2)
}
let dataDir = URL(fileURLWithPath: args[1])
let listen = "127.0.0.1:0"

func say(_ line: String) {
    print(line)
    fflush(stdout)
}

final class Listener: EventListener, @unchecked Sendable {
    func onMessage(room: String, message: Message) {
        say("GOT \(message.text)")
    }

    func onNotice(text: String) {}
}

/// The protection class and backup exclusion of `url`, as the platform reports them.
func attrs(_ url: URL) throws -> String {
    let values = try url.resourceValues(forKeys: [.isExcludedFromBackupKey, .fileProtectionKey])
    let path = url.resolvingSymlinksInPath().path.dropFirst(dataDir.resolvingSymlinksInPath().path.count)
    return "ATTRS \(path.isEmpty ? "/" : String(path)) excluded=\(values.isExcludedFromBackup ?? false) protection=\(values.fileProtection?.rawValue ?? "none")"
}

/// Once `room` is no longer being reopened (the node lists it preparing until its reopen ends),
/// whether it is open.
func settled(_ node: VoxNode, _ room: String) async throws -> String {
    while node.rooms().first(where: { $0.id == room })?.preparing == true {
        try await Task.sleep(nanoseconds: 250_000_000)
    }
    return "open=\(node.rooms().first(where: { $0.id == room })?.open ?? false)"
}

func page(_ node: VoxNode, _ room: String) async throws -> [String] {
    try await node.readPage(room: room, before: nil).messages.map(\.text)
}

do {
    say("PID \(getpid())")
    if args[2] == "relaunch" {
        let room = args[3]
        let node = try await VoxNodeProfile.start(dataDir: dataDir, computerName: "phone", listen: listen)
        say("FP \(node.fingerprint())")
        say("ROOMS \(room) \(try await settled(node, room))")
        say("READ " + (try await page(node, room)).joined(separator: "|"))
        await node.stop()
        say("DONE")
        exit(0)
    }
    let (link, roomPassphrase, daemon) = (args[2], args[3], args[4])

    // Setup: the person's identity passphrase is remembered, and the node made from it.
    try VoxNodeProfile.remember(identityPassphrase: Data("phone identity".utf8))
    let node = try await VoxNodeProfile.start(dataDir: dataDir, computerName: "phone", listen: listen)
    say("FP \(node.fingerprint())")
    say(try attrs(dataDir))
    let files = FileManager.default.enumerator(at: dataDir, includingPropertiesForKeys: nil)!
    for case let file as URL in files {
        say(try attrs(file))
    }
    var query = VoxNodeProfile.item
    query[kSecReturnAttributes as String] = true
    var found: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &found)
    let accessible = (found as? [String: Any])?[kSecAttrAccessible as String] ?? "status \(status)"
    say("KEYCHAIN accessible=\(accessible)")

    node.subscribe(listener: Listener())
    let room = try await node.joinRoom(link: link, passphrase: try Passphrase(bytes: Data(roomPassphrase.utf8)))
    say("JOINED \(room)")
    // Device unlock opened the identity; a keyring change still needs the passphrase entered.
    do {
        try await node.trust(fingerprint: daemon, name: "daemon", passphrase: nil)
        say("UNENTERED accepted")
    } catch {
        say("UNENTERED refused \(error)")
    }
    let typed = try Passphrase(bytes: Data((readLine() ?? "").utf8))
    do {
        try await node.trust(fingerprint: daemon, name: "daemon", passphrase: typed)
        say("ENTERED accepted")
    } catch {
        say("ENTERED refused \(error)")
    }
    typed.wipe()
    let closedPassphrase = try Passphrase(bytes: Data("closed room passphrase".utf8))
    let closed = try await node.createRoom(name: "closed", passphrase: closedPassphrase)
    try await node.closeRoom(room: closed)
    say("CLOSED \(closed)")

    // The phone locks.
    _ = readLine()
    say("LOCKING")
    await node.stop()
    say("LOCKED")

    // The phone is unlocked: the node starts again from the Keychain, and no room passphrase
    // is given. Said first, so that whatever the node does from here is after the unlock.
    _ = readLine()
    say("UNLOCKING")
    let again = try await VoxNodeProfile.start(dataDir: dataDir, computerName: "phone", listen: listen)
    say("ROOMS \(room) \(try await settled(again, room)) \(closed) \(try await settled(again, closed))")
    var texts = try await page(again, room)
    while !texts.contains("posted while locked") {
        try await Task.sleep(nanoseconds: 250_000_000)
        texts = try await page(again, room)
    }
    say("READ " + texts.joined(separator: "|"))
    try await again.openRoom(room: closed, passphrase: closedPassphrase)
    say("OPENED \(closed)")

    // The phone locks again, and the process is killed while the node stops.
    _ = readLine()
    say("STOPPING")
    await again.stop()
    say("STOPPED")
    _ = readLine()
} catch {
    say("ERROR \(error)")
    exit(1)
}
