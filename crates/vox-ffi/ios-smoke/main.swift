// The iOS-simulator check for VoxFFI.xcframework (PRD-001 R31): linked against the
// ios-arm64-simulator slice and run inside a simulator with `xcrun simctl spawn`
// (`scripts/ios-sim-smoke.sh`). It joins a scratch daemon's room by link and checks
// the running node's sockets before stopping.

import Darwin
import Foundation

guard CommandLine.arguments.count == 3 else {
    print("APPARATUS: supply a scratch daemon's room link and fingerprint")
    exit(1)
}

func nearbySocketOpen() -> Bool {
    for fd in 0..<getdtablesize() {
        var address = sockaddr_storage()
        var length = socklen_t(MemoryLayout<sockaddr_storage>.size)
        let result = withUnsafeMutablePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(fd, $0, &length)
            }
        }
        if result == 0 && address.ss_family == sa_family_t(AF_INET) {
            let port = withUnsafePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_port }
            }
            if UInt16(bigEndian: port) == 7392 { return true }
        }
    }
    return false
}

let dir = NSTemporaryDirectory() + "vox-ios-smoke-\(getpid())"
print("IOS pid: \(getpid())")
fflush(stdout)
do {
    let node = try await VoxNode.start(dataDir: dir, passphrase: "ios smoke", listen: "0.0.0.0:0")
    print("IOS fingerprint: \(node.fingerprint())")
    fflush(stdout)
    guard readLine() == "trust" else {
        print("APPARATUS: scratch daemon trust was not staged")
        await node.stop()
        try? FileManager.default.removeItem(atPath: dir)
        exit(1)
    }
    try await node.trust(fingerprint: CommandLine.arguments[2], name: "scratch daemon", passphrase: "ios smoke")
    let room = try await node.joinRoom(link: CommandLine.arguments[1], passphrase: "room passphrase")
    let nearby = nearbySocketOpen()
    print("IOS nearby socket port 7392: \(nearby ? "open" : "not open")")
    guard !nearby else {
        print("PRODUCT: iOS node opened the nearby socket")
        await node.stop()
        try? FileManager.default.removeItem(atPath: dir)
        exit(1)
    }
    try await node.post(room: room, text: "hello from iOS")
    let read = try await node.readPage(room: room, before: nil).messages
    guard read.contains(where: { $0.text == "hello from iOS" }) else {
        print("PRODUCT: joined room did not show the iOS post")
        await node.stop()
        try? FileManager.default.removeItem(atPath: dir)
        exit(1)
    }
    print("IOS posted: hello from iOS")
    fflush(stdout)
    guard readLine() == "peer posted" else {
        print("APPARATUS: scratch daemon post was not staged")
        await node.stop()
        try? FileManager.default.removeItem(atPath: dir)
        exit(1)
    }
    var sawPeer = false
    for _ in 0..<120 {
        let messages = try await node.readPage(room: room, before: nil).messages
        if messages.contains(where: { $0.text == "hello from daemon" }) {
            sawPeer = true
            break
        }
        try await Task.sleep(nanoseconds: 500_000_000)
    }
    guard sawPeer else {
        print("PRODUCT: iOS node did not read the daemon post")
        await node.stop()
        try? FileManager.default.removeItem(atPath: dir)
        exit(1)
    }
    print("IOS peer read: hello from daemon")
    print("IOS OK fp=\(node.fingerprint()) room=\(room) joined and posted")
    await node.stop()
    try FileManager.default.removeItem(atPath: dir)
} catch {
    try? FileManager.default.removeItem(atPath: dir)
    print("PRODUCT: IOS ERROR \(error)")
    exit(1)
}
