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
// Redirect test-knobs gateway discovery to a scratch loopback receiver. The smoke
// script verifies that its library has the proof-only feature before running.
let gateway = socket(AF_INET, SOCK_DGRAM, 0)
var gatewayAddress = sockaddr_in()
gatewayAddress.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
gatewayAddress.sin_family = sa_family_t(AF_INET)
gatewayAddress.sin_addr.s_addr = inet_addr("127.0.0.1")
let boundGateway = withUnsafePointer(to: &gatewayAddress) {
    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        bind(gateway, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
    }
}
var gatewayLength = socklen_t(MemoryLayout<sockaddr_in>.size)
let namedGateway = withUnsafeMutablePointer(to: &gatewayAddress) {
    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        getsockname(gateway, $0, &gatewayLength)
    }
}
guard gateway >= 0, boundGateway == 0, namedGateway == 0,
      fcntl(gateway, F_SETFL, O_NONBLOCK) == 0 else {
    print("APPARATUS: cannot open the scratch gateway receiver")
    exit(1)
}
let gatewayTarget = "127.0.0.1:\(UInt16(bigEndian: gatewayAddress.sin_port))"
setenv("VOX_TEST_GATEWAY", gatewayTarget, 1)
setenv("VOX_TEST_UPNP", gatewayTarget, 1)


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
        print("CANNOT MEASURE: iOS node did not read the daemon post before the watchdog")
        await node.stop()
        try? FileManager.default.removeItem(atPath: dir)
        exit(1)
    }
    print("IOS peer read: hello from daemon")
    // The observation ends only after both members have received the other's post.
    var packet = [UInt8](repeating: 0, count: 2048)
    let mappingBytes = packet.withUnsafeMutableBytes { recv(gateway, $0.baseAddress, $0.count, 0) }
    if mappingBytes >= 0 {
        print("PRODUCT: iOS node sent a gateway mapping datagram (\(mappingBytes) bytes)")
        await node.stop()
        close(gateway)
        try? FileManager.default.removeItem(atPath: dir)
        exit(1)
    }
    guard errno == EAGAIN || errno == EWOULDBLOCK else {
        print("APPARATUS: cannot read the scratch gateway receiver")
        await node.stop()
        close(gateway)
        try? FileManager.default.removeItem(atPath: dir)
        exit(1)
    }
    print("IOS gateway mapping datagrams through message exchange: 0")
    close(gateway)
    print("IOS OK fp=\(node.fingerprint()) room=\(room) joined and posted")
    await node.stop()
    try FileManager.default.removeItem(atPath: dir)
} catch {
    try? FileManager.default.removeItem(atPath: dir)
    print("PRODUCT: IOS ERROR \(error)")
    exit(1)
}
