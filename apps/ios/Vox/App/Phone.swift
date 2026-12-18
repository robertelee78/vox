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
// - Erase (IO-24, S27): leave every room as an ordinary leave does, say which rooms were told,
//   then stop the node and delete its profile and the remembered credential.
//
// Every transition runs one at a time, in the order asked (`serially`): a lock that arrives while
// the node is still opening stops it once it has opened.

import Foundation
import SwiftUI
import UIKit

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
        /// Erasing the node (S27).
        case erasing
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
    /// Each room's asks waiting on the person, for its row's mark (kept by `Asks/Phone+Asks.swift`,
    /// H-8).
    @Published var asks: [String: [RoomMessage]] = [:]
    /// How many arrivals the node has told of in each room since it opened: a room on the screen
    /// reads its newest page again when its count moves (`Room/Phone+Room.swift`, H-7).
    @Published var arrivals: [String: Int] = [:]
    /// Each room's unread state, as the node says it (ADR-028 R-8): its row's mark and count (H-7).
    @Published var unread: [String: RoomUnread] = [:]
    /// What waits on the person in each room's open Sessions, as the node counts it (ADR-029 CL-2):
    /// its row's mark, count and words (`Sessions/Phone+Sessions.swift`, H-19).
    @Published var waiting: [String: FfiSessionsWaiting] = [:]
    /// Moves each time the node opens or stops: a screen's read begun under one generation is
    /// not shown under another, and a screen clears what it shows when it moves (IO-13; H-7).
    @Published private(set) var generation = 0
    /// A refusal to show where it was asked for (Make Node, Unlock), in the core's sentence.
    @Published var refusal: String?
    /// While erasing, each room and whether a member has taken its departure (S27).
    @Published private(set) var departures: [RoomDeparture] = []
    /// While erasing, telling is over and the node is being deleted (S27's "Erasing node …").
    @Published private(set) var erasingNow = false
    /// After an erase: the node's name and the rooms that could not be told, said once at Welcome
    /// and kept in memory only (S27).
    @Published private(set) var erased: (name: String, untold: [String])?

    /// The profile directory: in the app's own container, kept out of backups and readable only
    /// while the phone is unlocked (`VoxNodeProfile.prepare`).
    let dataDir: URL
    /// The node, while it is open. Read by extensions of this owner only; set only here.
    private(set) var node: VoxNode? {
        didSet {
            networkObserver?.cancel()
            networkObserver = node.map { VoxNetworkObserver.start(node: $0) }
        }
    }
    private var networkObserver: VoxNetworkObserver?
    private var queue: Task<Void, Never>?
    private var wasShowingMade = false

    /// Where the node listens: every interface of both families, on a port the system picks. One
    /// socket for IPv4 and IPv6 is what an iPhone on an IPv6-only (NAT64) network needs to reach
    /// anyone, and on IPv4-only Wi-Fi it sends IPv4 as ever (ADR-057 IO-4, H-2's `VoxNode.start`).
    static let listen = "[::]:0"

    /// The name this phone's computer presents to the person's other computers, given once, when
    /// the node's first start makes the computer: the device's name as iOS gives it to the app
    /// (ADR-057 IO-17). There is no rename.
    private var computerName: String { UIDevice.current.name }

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
        // Copies shared from this phone whose shares ended since are deleted before the node
        // serves again (`Room/Phone+Files.swift`).
        await Self.reclaim(dataDir)
        do {
            adopt(try await VoxNodeProfile.start(dataDir: dataDir, computerName: computerName,
                                                 listen: Self.listen))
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
        asks = [:]
        unread = [:]
        waiting = [:]
        generation += 1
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
        generation += 1
        fingerprint = node.fingerprint()
        node.subscribe(listener: Heard(phone: self))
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
            self.erased = nil
            self.phase = .making
            let bytes = Data(passphrase.utf8)
            do {
                try VoxNodeProfile.prepare(self.dataDir)
                let handle = try Passphrase(bytes: bytes)
                defer { handle.wipe() }
                let node = try await VoxNode.make(dataDir: self.dataDir.path, name: name,
                                                  computerName: self.computerName,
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
                await Self.reclaim(self.dataDir)
                let handle = try Passphrase(bytes: bytes)
                defer { handle.wipe() }
                let node = try await VoxNode.start(dataDir: self.dataDir.path,
                                                   computerName: self.computerName,
                                                   passphrase: handle,
                                                   listen: Self.listen)
                try VoxNodeProfile.remember(identityPassphrase: bytes)
                self.adopt(node)
            } catch {
                self.refusal = sentence(error)
            }
        }
    }

    /// Erase This Phone's Node (IO-24, S27): leave every room as an ordinary leave does (ADR-023
    /// RL-8.1, ADR-052 RG-14), wait while a room's departure still waits for a member to take it,
    /// at most `telling`, then stop the node and delete its profile, every room in it, told or
    /// not, and the remembered passphrase. The rooms not told are said at Welcome.
    func erase() {
        serially {
            guard self.phase == .open, let node = self.node, let name = self.name else { return }
            self.phase = .erasing
            self.erasingNow = false
            var untold: [String]
            do {
                self.departures = try await node.leaveEveryRoom()
                let until = Date().addingTimeInterval(Self.telling)
                while self.departures.contains(where: { $0.waiting }), Date() < until {
                    try? await Task.sleep(for: .milliseconds(250))
                    let leaving = Set(node.leavingRooms().map(\.room))
                    self.departures = self.departures.map {
                        var room = $0
                        room.waiting = room.waiting && leaving.contains(room.room)
                        return room
                    }
                }
                untold = self.departures.filter { $0.waiting || $0.refused != nil }.map(Self.named)
            } catch {
                // The node could not be asked to leave: no room was told; it is erased all the same.
                untold = self.rooms.map { $0.name.isEmpty ? String($0.id.prefix(8)) : $0.name }
            }
            self.erasingNow = true
            self.node = nil
            self.rooms = []
            await node.stop()
            do {
                try VoxNodeProfile.erase(dataDir: self.dataDir)
            } catch {
                self.refusal = "\(sentence(error)) Node \(name) may be partly erased: erase it again."
            }
            self.name = nodeOnDisk(dataDir: self.dataDir.path)
            self.fingerprint = ""
            self.departures = []
            self.erasingNow = false
            self.erased = (name, untold)
            self.phase = self.name == nil ? .welcome : .stopped
            if self.name != nil { await self.open() }
        }
    }

    /// A room as S27 names it: its name, else the start of its id.
    private static func named(_ room: RoomDeparture) -> String {
        room.name.isEmpty ? String(room.room.prefix(8)) : room.name
    }

    /// How long Erase waits for the rooms to take the phone's departure before it erases anyway:
    /// the bound a node keeps passing an ended room's end on for before it deletes the room
    /// (vox-core's `WIND_DOWN`, 60 s, the decider's, 2026-10-03). Every room told ends it sooner.
    static let telling: TimeInterval = 60
}

/// What the node tells the app. Each notice (a room opened, a member joined) or message reads the
/// rooms again, so a room that finishes opening after an unlock shows its name.
private final class Heard: EventListener, @unchecked Sendable {
    private weak var phone: Phone?

    init(phone: Phone) {
        self.phone = phone
    }

    /// An arrival also reads its room again, on the screen and in its row (`Room/Phone+Room.swift`).
    func onMessage(room: String, message: Message) {
        changed()
        Task { @MainActor [weak phone] in phone?.heard(room) }
    }

    func onNotice(text: String) { changed() }

    private func changed() {
        Task { @MainActor [weak phone] in phone?.refresh() }
    }
}
