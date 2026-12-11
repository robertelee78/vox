// The iOS app's half of ADR-057 IO-4: telling the embedded node when its network may have moved,
// which iOS says only to the app. `scripts/build-xcframework.sh` ships it beside the generated
// bindings (`swift/`), so an app that compiles the bindings compiles this too, and starts it once
// its node has started:
//
//     let observer = VoxNetworkObserver.start(node: node)
//     ...
//     observer.cancel()   // before `node.stop()`
//
// It calls `VoxNode.networkChanged()` on each change of path `NWPathMonitor` reports, and on each
// return to the foreground (`UIApplication.willEnterForegroundNotification`, posted for UIKit and
// SwiftUI apps alike), whose sockets may not have survived the suspension. The node then lets go
// of the old path, publishes its current addresses and dials its peers again (ADR-012 N-51).
//
// What it costs: a path update equal to the last one is not reported (`NWPathMonitor` repeats
// itself); the first is, so the node starts from what iOS says now. Every return to the
// foreground is reported, since only a probe can tell whether the connections survived. The
// node takes reports within half a second of each other as one, and each costs one probe per
// connection (kept when answered), one publish round per open room and one gateway look: no
// retry loop, however often the app comes back.

#if os(iOS)
import Foundation
import Network
import UIKit

public final class VoxNetworkObserver: @unchecked Sendable {
    private let node: VoxNode
    private let monitor = NWPathMonitor()
    private let queue = DispatchQueue(label: "vox.network-observer")
    /// The last path reported, read and written on `queue` only.
    private var last: NWPath?
    private var foreground: NSObjectProtocol?

    private init(node: VoxNode) {
        self.node = node
    }

    /// Observe the device's path and the app's returns to the foreground for `node`, from now
    /// until `cancel()`.
    public static func start(node: VoxNode) -> VoxNetworkObserver {
        let observer = VoxNetworkObserver(node: node)
        observer.monitor.pathUpdateHandler = { [weak observer] path in
            observer?.pathUpdated(path)
        }
        observer.monitor.start(queue: observer.queue)
        observer.foreground = NotificationCenter.default.addObserver(
            forName: UIApplication.willEnterForegroundNotification, object: nil, queue: nil
        ) { [weak observer] _ in
            observer?.node.networkChanged()
        }
        return observer
    }

    /// Stop observing.
    public func cancel() {
        monitor.cancel()
        if let foreground {
            NotificationCenter.default.removeObserver(foreground)
            self.foreground = nil
        }
    }

    deinit {
        cancel()
    }

    private func pathUpdated(_ path: NWPath) {
        guard path != last else { return }
        last = path
        node.networkChanged()
    }
}
#endif
