// The iOS app's embedded node when its network moves (ADR-057 IO-4, H-2): linked against the
// ios-arm64-simulator slice of VoxFFI.xcframework, the generated bindings and the shipped
// `VoxNetworkObserver.swift`, and run in an iOS simulator with `xcrun simctl spawn`.
// `crates/vox-tui/tests/ffi_swift_proof.rs` builds and drives it. It never calls
// `networkChanged()` itself: every report reaches the node through the shipped observer.
//
//   ios-node <data-dir> <listen> <vox://link> <room-passphrase> <daemon-fingerprint>
//
// It prints one line per step, which the proof reads:
//   PID <pid>               this process, which the proof suspends and resumes
//   FP <fingerprint>        its identity, for the daemon to trust
//   JOINED <room>           joined the daemon's room
//   OBSERVING               `VoxNetworkObserver.start(node:)` called, as an app does once its
//                           node is up; `NWPathMonitor`'s first update reaches the node
//   GOT <text>              a message arrived through the event listener
//   NOTICE <text>           anything else the node said to the app
// then answers one line on stdin at a time:
//   post <text>   ->  POSTED <text>
//   moved         ->  MOVED       the simulator shares the Mac's network, whose path the proof
//                                 may not change; so a new observer is started, and its
//                                 `NWPathMonitor`'s first update is the one a real change sends
//                                 through the same handler
//   foreground    ->  FOREGROUND  `UIApplication.willEnterForegroundNotification` posted, as
//                                 UIKit posts it when the app returns to the foreground
//   quit          ->  DONE

import Foundation
import UIKit

let args = CommandLine.arguments
guard args.count == 6 else {
    FileHandle.standardError.write("usage: ios-node <dir> <listen> <link> <room-passphrase> <daemon-fp>\n".data(using: .utf8)!)
    exit(2)
}
let (dataDir, listen, link, roomPassphrase, daemon) = (args[1], args[2], args[3], args[4], args[5])

func say(_ line: String) {
    print(line)
    fflush(stdout)
}

final class Listener: EventListener, @unchecked Sendable {
    func onMessage(room: String, message: Message) {
        say("GOT \(message.text)")
    }

    func onNotice(text: String) {
        say("NOTICE \(text)")
    }
}

/// The room never synced with a member within the minute the post was retried.
struct NotSynced: Error {}

do {
    say("PID \(getpid())")
    let identity = try Passphrase(bytes: Data("harness identity".utf8))
    let node = try await VoxNode.start(dataDir: dataDir, computerName: "ios node", passphrase: identity, listen: listen)
    say("FP \(node.fingerprint())")
    node.subscribe(listener: Listener())
    let room = try await node.joinRoom(link: link, passphrase: try Passphrase(bytes: Data(roomPassphrase.utf8)))
    say("JOINED \(room)")
    try await node.trust(fingerprint: daemon, name: "daemon", passphrase: identity)
    var observer = VoxNetworkObserver.start(node: node)
    say("OBSERVING")
    while let line = readLine() {
        if line.hasPrefix("post ") {
            let text = String(line.dropFirst(5))
            // A room just joined is written to only once it has synced with a member (V210-164),
            // so the first post is tried again for up to a minute, as an app would.
            var posted = false
            for _ in 0..<240 {
                do {
                    try await node.post(room: room, text: text)
                    posted = true
                    break
                } catch {
                    guard "\(error)".contains("RoomNotSynced") else { throw error }
                    try await Task.sleep(nanoseconds: 250_000_000)
                }
            }
            guard posted else { throw NotSynced() }
            say("POSTED \(text)")
        } else if line == "moved" {
            observer.cancel()
            observer = VoxNetworkObserver.start(node: node)
            say("MOVED")
        } else if line == "foreground" {
            NotificationCenter.default.post(name: UIApplication.willEnterForegroundNotification, object: nil)
            say("FOREGROUND")
        } else if line == "quit" {
            observer.cancel()
            break
        }
    }
    await node.stop()
    say("DONE")
} catch {
    say("ERROR \(error)")
    exit(1)
}
