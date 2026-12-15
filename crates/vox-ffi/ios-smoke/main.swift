// The iOS-simulator check for VoxFFI.xcframework (PRD-001 R31): linked against the
// ios-arm64-simulator slice and run inside a simulator with `xcrun simctl spawn`
// (`scripts/ios-sim-smoke.sh`). It joins a scratch daemon's room by link and checks
// the running node's sockets before stopping.

import Darwin
import Foundation

guard CommandLine.arguments.count == 4,
      CommandLine.arguments[1].hasPrefix("vox://"),
      CommandLine.arguments[2].count == 52,
      CommandLine.arguments[2].allSatisfy({ "abcdefghijklmnopqrstuvwxyz234567".contains($0) }),
      let nearbyPort = UInt16(CommandLine.arguments[3]), nearbyPort != 0 else {
    print("APPARATUS: supply a scratch room link, daemon fingerprint and nearby port")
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
            if UInt16(bigEndian: port) == nearbyPort { return true }
        }
    }
    return false
}

// Connecting this UDP socket to a documentation address selects a route without sending.
let probe = socket(AF_INET, SOCK_DGRAM, 0)
var route = sockaddr_in()
route.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
route.sin_family = sa_family_t(AF_INET)
route.sin_port = UInt16(9).bigEndian
route.sin_addr.s_addr = inet_addr("192.0.2.1")
let routeConnected = withUnsafePointer(to: &route) {
    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        connect(probe, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
    }
}
var source = sockaddr_in()
var sourceLength = socklen_t(MemoryLayout<sockaddr_in>.size)
let routeNamed = withUnsafeMutablePointer(to: &source) {
    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        getsockname(probe, $0, &sourceLength)
    }
}
close(probe)
let sourceIP = UInt32(bigEndian: source.sin_addr.s_addr)
guard probe >= 0, routeConnected == 0, routeNamed == 0,
      sourceIP != 0, sourceIP >> 24 != 127 else {
    print("APPARATUS: no routable IPv4 address for the mapping proof")
    exit(1)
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
let gateway6 = socket(AF_INET6, SOCK_DGRAM, 0)
var gateway6Address = sockaddr_in6()
gateway6Address.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
gateway6Address.sin6_family = sa_family_t(AF_INET6)
gateway6Address.sin6_addr = in6addr_loopback
let boundGateway6 = withUnsafePointer(to: &gateway6Address) {
    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        bind(gateway6, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
    }
}
var gateway6Length = socklen_t(MemoryLayout<sockaddr_in6>.size)
let namedGateway6 = withUnsafeMutablePointer(to: &gateway6Address) {
    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        getsockname(gateway6, $0, &gateway6Length)
    }
}
guard gateway6 >= 0, boundGateway6 == 0, namedGateway6 == 0,
      fcntl(gateway6, F_SETFL, O_NONBLOCK) == 0 else {
    print("APPARATUS: cannot open the scratch IPv6 gateway receiver")
    exit(1)
}
let gatewayTarget = "127.0.0.1:\(UInt16(bigEndian: gatewayAddress.sin_port))"
let gateway6Target = "[::1]:\(UInt16(bigEndian: gateway6Address.sin6_port))"
guard setenv("VOX_TEST_GATEWAY", "\(gatewayTarget),\(gateway6Target)", 1) == 0,
      setenv("VOX_TEST_UPNP", gatewayTarget, 1) == 0 else {
    print("APPARATUS: cannot configure the scratch gateway receivers")
    exit(1)
}


let dir = NSTemporaryDirectory() + "vox-ios-smoke-\(getpid())"
func removeScratch() -> Bool {
    guard FileManager.default.fileExists(atPath: dir) else { return true }
    do {
        try FileManager.default.removeItem(atPath: dir)
        return true
    } catch {
        print("APPARATUS: cannot remove scratch node data: \(error)")
        return false
    }
}
print("IOS pid: \(getpid())")
fflush(stdout)
do {
    let identity = try Passphrase(bytes: Data("ios smoke".utf8))
    let node = try await VoxNode.start(dataDir: dir, computerName: "ios smoke", passphrase: identity, listen: "0.0.0.0:0")
    print("IOS fingerprint: \(node.fingerprint())")
    fflush(stdout)
    guard readLine() == "trust" else {
        print("APPARATUS: scratch daemon trust was not staged")
        await node.stop()
        _ = removeScratch()
        exit(1)
    }
    try await node.trust(fingerprint: CommandLine.arguments[2], name: "scratch daemon", passphrase: identity)
    let room = try await node.joinRoom(link: CommandLine.arguments[1], passphrase: try Passphrase(bytes: Data("room passphrase".utf8)))
    let nearby = nearbySocketOpen()
    print("IOS nearby socket port \(nearbyPort): \(nearby ? "open" : "not open")")
    guard !nearby else {
        print("PRODUCT: iOS node opened the nearby socket")
        await node.stop()
        _ = removeScratch()
        exit(1)
    }
    try await node.post(room: room, text: "hello from iOS")
    let read = try await node.readPage(room: room, before: nil).messages
    guard read.contains(where: { $0.text == "hello from iOS" }) else {
        print("PRODUCT: joined room did not show the iOS post")
        await node.stop()
        _ = removeScratch()
        exit(1)
    }
    print("IOS posted: hello from iOS")
    fflush(stdout)
    guard readLine() == "peer posted" else {
        print("APPARATUS: scratch daemon post was not staged")
        await node.stop()
        _ = removeScratch()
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
        _ = removeScratch()
        exit(1)
    }
    print("IOS peer read: hello from daemon")
    // The observation ends only after both members have received the other's post.
    var packet = [UInt8](repeating: 0, count: 2048)
    for receiver in [gateway, gateway6] {
        let mappingBytes = packet.withUnsafeMutableBytes { recv(receiver, $0.baseAddress, $0.count, 0) }
        if mappingBytes >= 0 {
            print("PRODUCT: iOS node sent a gateway mapping datagram (\(mappingBytes) bytes)")
            await node.stop()
            close(gateway)
            close(gateway6)
            _ = removeScratch()
            exit(1)
        }
        guard errno == EAGAIN || errno == EWOULDBLOCK else {
            print("APPARATUS: cannot read the scratch gateway receiver")
            await node.stop()
            close(gateway)
            close(gateway6)
            _ = removeScratch()
            exit(1)
        }
    }
    print("IOS gateway mapping datagrams through message exchange: 0")
    close(gateway)
    close(gateway6)
    print("IOS OK fp=\(node.fingerprint()) room=\(room) joined and posted")
    await node.stop()
    if !removeScratch() { exit(1) }
} catch {
    _ = removeScratch()
    print("PRODUCT: IOS ERROR \(error)")
    exit(1)
}
