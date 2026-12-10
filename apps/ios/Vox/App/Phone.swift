// The phone's node, and the one owner of it in the app (ADR-057 IO-2, IO-13; H-6). Every screen
// acts as this one node (ADR-028 E-4) through this object; nothing else starts, stops or holds a
// `VoxNode`.
//
// - Launch: the node the profile directory holds (`nodeOnDisk`) decides between Welcome (none) and
//   opening it. The node is opened only while the app is on the screen.
// - On screen (`foreground`): `VoxNodeProfile.start` opens it with the identity passphrase
//   remembered in the Keychain, readable only while the phone is unlocked, so device unlock alone
//   opens Vox; no Face ID is asked (IO-13). With nothing remembered, the person types it once.
// - Off screen or locked (`background`): `VoxNode.stop` stops secret-using work, wipes every key
//   and tears the network down; nothing syncs while locked, and nothing runs in the background
//   (IO-10).
// - The remembered credential only opens the node: `VoxNodeProfile` never hands it out, so a
//   keyring change asks for the passphrase as ADR-028 K-11–K-13 say.
//
// Every transition runs one at a time, in the order asked (`serially`): a lock that arrives while
// the node is still opening stops it once it has opened.

import Foundation
import SwiftUI

@MainActor
final class Phone: ObservableObject {
    enum Phase: Equatable {
        /// No node on this phone: Welcome (S1).
        case welcome
        /// Making the node (S1's wait).
        case making
        /// The node is made; its fingerprint is shown once (S2).
        case made
        /// Off the screen or locked: the node is stopped, the privacy cover is up (S3).
        case stopped
        /// Opening the node after an unlock (S3's "Opening your node…").
        case opening
        /// Nothing remembered to open the node with: the person types the passphrase (S3).
        case unlockNeeded
        /// The node is open: Rooms and You.
        case open
        /// The node could not be opened, in the core's sentence (S3's profile unreadable).
        case unopenable(String)
    }

    /// What the app holds and where it is (S1–S3, S10, S27).
    @Published private(set) var phase: Phase
    /// The node's name, as made at first run; nil while the phone has none.
    @Published private(set) var name: String?
    /// The node's fingerprint, base32; empty until it has opened once since launch.
    @Published private(set) var fingerprint = ""
    /// The rooms the node holds, while it is open.
    @Published private(set) var rooms: [Room] = []
    /// The members offered to the keyring, while it is open (H-7).
    @Published private(set) var offers: [OfferInfo] = []
    /// Each room's newest message, for its row's preview (kept by `Room/Phone+Room.swift`, H-7).
    @Published var latest: [String: RoomMessage] = [:]
    /// How many arrivals the node has told of in each room since it opened: a room on the screen
    /// reads its newest page again when its count moves (`Room/Phone+Room.swift`, H-7).
    @Published var arrivals: [String: Int] = [:]
    /// A refusal to show where it was asked for (Make Node, Unlock), in the core's sentence.
    @Published var refusal: String?

    /// The profile directory: in the app's own container, kept out of backups and readable only
    /// while the phone is unlocked (`VoxNodeProfile.prepare`).
    let dataDir: URL
    /// Asked by the screens' extensions (`Room/Phone+Room.swift`); started, held and stopped only
    /// here.
    private(set) var node: VoxNode?
    private var queue: Task<Void, Never>?
    private var wasShowingMade = false

    /// Where the node listens: every IPv4 interface, on a port the system picks, as `vox daemon`
    /// does by default (`DEFAULT_LISTEN`).
    static let listen = "0.0.0.0:0"

    init() {
        dataDir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("vox", isDirectory: true)
        let held = nodeOnDisk(dataDir: dataDir.path)
        name = held
        phase = held == nil ? .welcome : .stopped
    }

    /// Run `step` after every step asked before it.
    private func serially(_ step: @escaping @MainActor () async -> Void) {
        let before = queue
        queue = Task {
            await before?.value
            await step()
        }
    }

    /// Vox is on the screen and the phone unlocked: open the node.
    func foreground() {
        serially { await self.open() }
    }

    /// Vox left the screen, or the phone locked: stop the node.
    func background() {
        serially { await self.stop() }
    }

    private func open() async {
        switch phase {
        case .stopped, .opening, .unlockNeeded, .unopenable: break
        default: return
        }
        guard name != nil, node == nil else { return }
        phase = .opening
        do {
            adopt(try await VoxNodeProfile.start(dataDir: dataDir, listen: Self.listen))
            if wasShowingMade { phase = .made }
        } catch VoxNodeProfileError.notRemembered {
            phase = .unlockNeeded
        } catch {
            phase = .unopenable(sentence(error))
        }
    }

    private func stop() async {
        rooms = []
        offers = []
        latest = [:]
        guard let node else { return }
        self.node = nil
        // The fingerprint shown once after making the node is shown again after the unlock: the
        // person returns to the screen they were on (ADR-057 IO-25 ruling 7).
        wasShowingMade = phase == .made
        phase = .stopped
        await node.stop()
    }

    private func adopt(_ node: VoxNode) {
        self.node = node
        fingerprint = node.fingerprint()
        refresh()
        hear(node)
        phase = .open
    }

    /// Read the node's rooms and offers again.
    func refresh() {
        // Assigned only when changed: the room screens read it again every two seconds.
        let rooms = node?.rooms() ?? []
        if rooms != self.rooms { self.rooms = rooms }
        let offers = node?.offers() ?? []
        if offers != self.offers { self.offers = offers }
    }

    /// Make the phone's node `name` with `passphrase` (empty for none), and remember the
    /// passphrase in the Keychain so that unlocking the phone opens it (S1).
    func make(name: String, passphrase: String) {
        serially {
            guard self.phase == .welcome else { return }
            self.refusal = nil
            self.phase = .making
            let bytes = Data(passphrase.utf8)
            do {
                try VoxNodeProfile.prepare(self.dataDir)
                let handle = try Passphrase(bytes: bytes)
                defer { handle.wipe() }
                let node = try await VoxNode.make(dataDir: self.dataDir.path, name: name,
                                                  passphrase: handle, listen: Self.listen)
                try VoxNodeProfile.remember(identityPassphrase: bytes)
                self.name = nodeOnDisk(dataDir: self.dataDir.path)
                self.adopt(node)
                self.phase = .made
            } catch {
                self.refusal = sentence(error)
                self.name = nodeOnDisk(dataDir: self.dataDir.path)
                self.phase = self.name == nil ? .welcome : .stopped
                if self.name != nil { await self.open() }
            }
        }
    }

    /// The node's fingerprint was shown: go on to Rooms (S2's Continue).
    func shown() {
        wasShowingMade = false
        if phase == .made { phase = .open }
    }

    /// Open the node with the identity passphrase typed (S3, nothing remembered), and remember it.
    func unlock(passphrase: String) {
        serially {
            guard self.phase == .unlockNeeded else { return }
            self.refusal = nil
            let bytes = Data(passphrase.utf8)
            do {
                try VoxNodeProfile.prepare(self.dataDir)
                let handle = try Passphrase(bytes: bytes)
                defer { handle.wipe() }
                let node = try await VoxNode.start(dataDir: self.dataDir.path, passphrase: handle,
                                                   listen: Self.listen)
                try VoxNodeProfile.remember(identityPassphrase: bytes)
                self.adopt(node)
            } catch {
                self.refusal = sentence(error)
            }
        }
    }
}
