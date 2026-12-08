// A Swift program that runs the embedded node the way the iOS app is to across a lock (ADR-057
// IO-13, H-4): built for the iOS simulator against VoxFFI.xcframework's simulator slice and the
// shipped `VoxNodeProfile.swift`, with the Keychain entitlements an app has, and run inside a
// simulator by `crates/vox-tui/tests/ffi_swift_proof.rs`.
//
//   phone <data-dir> <vox://link> <room-passphrase> <daemon-fingerprint>   the journey
//   phone <data-dir> relaunch <room>               a launch after the last was killed
//
// It prints one line per step, which the proof reads:
//   PID <pid>               its process, for the proof to kill
//   FP <fingerprint>        its identity, for the daemon to trust
//   ATTRS <path> excluded=<bool> protection=<class>   the profile directory, then each file in it
//   KEYCHAIN accessible=<value>                       the remembered identity passphrase's item
//   JOINED <room>           joined the daemon's room
//   CLOSED <room>           made a second room and closed it on purpose
//   GOT <text>              a message arrived through the event stream
//   (waits for a line on stdin) LOCKING, then LOCKED once `stop` returned
//   (waits for a line on stdin) UNLOCKED once started again with no room passphrase
//   ROOMS <room> open=<bool> <closed room> open=<bool>   once the joined room is open again
//   READ <text>|<text>...   the joined room's newest page, once it holds the proof's text
//   OPENED <room>           the room closed on purpose, opened with its passphrase
//   (waits for a line on stdin) STOPPING, then STOPPED once `stop` returned
// Relaunched: PID, FP, ROOMS <room> open=<bool>, READ ..., DONE.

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

/// Wait up to a minute for `room` to be listed open, as an app waits on its room list.
func reopened(_ node: VoxNode, _ room: String) async throws -> Bool {
    for _ in 0..<240 {
        if node.rooms().contains(where: { $0.id == room && $0.open }) { return true }
        try await Task.sleep(nanoseconds: 250_000_000)
    }
    return false
}

/// The room's newest page, once it holds `text` or after a minute.
func newestPage(_ node: VoxNode, _ room: String, until text: String) async throws -> String {
    var texts: [String] = []
    for _ in 0..<240 {
        texts = try await node.readPage(room: room, before: nil).messages.map(\.text)
        if texts.contains(text) { break }
        try await Task.sleep(nanoseconds: 250_000_000)
    }
    return "READ " + texts.joined(separator: "|")
}

func openness(_ node: VoxNode, _ room: String) -> String {
    "open=\(node.rooms().first(where: { $0.id == room })?.open ?? false)"
}

do {
    say("PID \(getpid())")
    if args[2] == "relaunch" {
        let room = args[3]
        let node = try await VoxNodeProfile.start(dataDir: dataDir, listen: listen)
        say("FP \(node.fingerprint())")
        _ = try await reopened(node, room)
        say("ROOMS \(room) \(openness(node, room))")
        say(try await newestPage(node, room, until: "posted while locked"))
        await node.stop()
        say("DONE")
        exit(0)
    }
    let (link, roomPassphrase, daemon) = (args[2], args[3], args[4])

    // Setup: the person's identity passphrase is remembered, and the node made from it.
    try VoxNodeProfile.remember(identityPassphrase: Data("phone identity".utf8))
    let node = try await VoxNodeProfile.start(dataDir: dataDir, listen: listen)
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
    // The phone trusts the daemon, a keyring change made with the remembered identity passphrase.
    try await node.trust(fingerprint: daemon, name: "daemon", passphrase: try VoxNodeProfile.rememberedIdentityPassphrase())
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
    // is given.
    _ = readLine()
    let again = try await VoxNodeProfile.start(dataDir: dataDir, listen: listen)
    again.subscribe(listener: Listener())
    say("UNLOCKED")
    _ = try await reopened(again, room)
    say("ROOMS \(room) \(openness(again, room)) \(closed) \(openness(again, closed))")
    say(try await newestPage(again, room, until: "posted while locked"))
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
