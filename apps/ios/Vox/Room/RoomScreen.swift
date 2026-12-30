// A room, at General (S6; ADR-057 H-7, IO-25 ruling 2): the trust offers of its members, its
// messages with their authors by the person's names for them, older pages on demand, and the
// composer. New messages appear while it is open, as the node tells of them; those a person sees
// are marked read (`Reading.swift`), and under this node's own the words say who read them.
//
// After a join the room may be preparing its history, and a read may be answered "the room is
// refreshing saved history; retry": both are waited on and said as "Preparing room history",
// never shown as a failure (S5).
//
// When the node stops (the phone locks, or Vox leaves the screen) everything the room showed is
// cleared, not only covered, and a read begun before is not shown after (IO-13); the route is
// kept, and the room is read again when the node opens (IO-25 ruling 7).

import SwiftUI

struct RoomScreen: View {
    @ObservedObject var phone: Phone
    let id: String
    @Binding var path: [Screen]
    /// The newest page, as last read.
    @State private var newest: [RoomMessage] = []
    /// The pages before it the person asked for, oldest first; always meeting `newest`.
    @State private var earlier: [RoomMessage] = []
    /// How many rows lie before the first one held.
    @State private var earlierLeft: UInt64 = 0
    /// A read was answered "refreshing saved history": it is read again in a moment.
    @State private var refreshing = false
    @State private var provisional = false
    @State private var read = false
    @State private var readingEarlier = false
    @State private var historyStatus: FfiHistoryDemandStatus?
    @State private var requestingHistory = false
    @State private var historyTask: Task<Void, Never>?
    @State private var failure: String?
    /// The offer the Trust sheet (S9) is open for.
    @State private var trusting: Trusting?
    /// The words under this node's own messages shown (R-6), by id, read exactly for them.
    @State private var footers: [String: MessageFooter] = [:]
    /// The file offers' verified copies on this node, by message id, and the pulls not done, as
    /// the node last said (S26, H-29).
    @State private var pulled: [String: String] = [:]
    @State private var pulling: [String: PullState] = [:]
    /// The saved room instance the rows shown were read from.
    @State private var instance = Data()
    /// Moves each time the held window is begun again: an Earlier read begun on another window is
    /// not shown on this one.
    @State private var window = 0

    private var room: Room? { phone.rooms.first { $0.id == id } }
    private var name: String {
        guard let room, !room.name.isEmpty else { return String(id.prefix(12)) }
        return room.name
    }
    private var preparing: Bool { refreshing || room?.preparing == true }

    /// Every row held, in the room's order.
    private var held: [RoomMessage] {
        let newer = Set(newest.map(\.id))
        return earlier.filter { !newer.contains($0.id) } + newest
    }

    /// What General shows (ADR-033 TH-2): every conversational message held that is not a reply
    /// in a thread, in the room's order; replies are under their thread's summary.
    private var shown: [RoomMessage] {
        held.filter { $0.thread.isEmpty && $0.isConversation }
    }

    private var offers: [OfferInfo] {
        phone.offers.filter { $0.rooms.contains { $0.id == id } }
    }

    /// What reading the newest page again waits on: an arrival, the room ready, the node opened.
    private struct Reload: Equatable {
        let arrivals: Int
        let preparing: Bool
        let open: Bool
        let generation: Int
    }

    var body: some View {
        VStack(spacing: 0) {
            // The tab row: General and the Sessions this phone may drive (S17, H-19).
            SessionTabs(phone: phone, room: id, current: nil, path: $path)
            ScrollView {
                // Not lazy: every message held is on the screen's page, as the Mac's timeline
                // keeps it, and bounded by the pages the person asked for.
                VStack(alignment: .leading, spacing: Space.s16) {
                    // A room this phone has just created opens with its link (S20, H-31).
                    if createdRooms.contains(id) { RoomLinkCard(phone: phone, room: id) }
                    ForEach(offers, id: \.fingerprint) { offer in
                        TrustOfferCard(phone: phone, offer: offer) { trusting = Trusting(offer: offer) }
                    }
                    if readingEarlier {
                        ProgressView().accessibilityIdentifier("room-earlier-reading")
                    } else if earlierLeft > 0 {
                        Button("Earlier messages") {
                            readingEarlier = true
                            Task { await readEarlier() }
                        }
                        .accessibilityIdentifier("room-earlier")
                    } else if room?.olderMessagesNotLoaded == true {
                        Text("Older messages not loaded").secondaryText()
                        Button("Load older history") { historyTask = Task { await requestOlderHistory() } }
                            .disabled(requestingHistory || instance.isEmpty)
                            .accessibilityIdentifier("room-history-older")
                        if let historyStatus {
                            Text(historyStatus.detail).secondaryText()
                            if historyStatus.request != nil && ["more", "paused", "unavailable"].contains(historyStatus.phase) {
                                Button("Resume") { historyTask = Task { await requestOlderHistory(resume: true) } }
                                    .disabled(requestingHistory)
                            }
                        }
                    } else if read && !preparing && !shown.isEmpty {
                        Text("Earliest messages on this phone.").secondaryText()
                            .accessibilityIdentifier("room-beginning")
                    }
                    if preparing {
                        VStack(alignment: .leading, spacing: Space.s4) {
                            HStack(spacing: Space.s8) {
                                ProgressView()
                                Text("Preparing room history")
                            }
                            if let waiting = room?.waiting, !waiting.isEmpty {
                                Text("Waiting for \(waiting).").secondaryText()
                            }
                        }
                        .accessibilityElement(children: .combine)
                        .accessibilityIdentifier("room-preparing")
                    } else if let failure {
                        StateMark(kind: .danger, words: failure).accessibilityIdentifier("room-failure")
                    }
                    if provisional {
                        Text("Still folding the room's control entries; the messages shown are provisional.")
                            .secondaryText()
                    }
                    if read && shown.isEmpty && !preparing && failure == nil {
                        Text("No messages on this phone yet. Tap the room title for Sync details.").secondaryText()
                            .accessibilityIdentifier("room-empty")
                    }
                    ForEach(shown, id: \.id) { message in
                        MessageRow(phone: phone, room: id, message: message,
                                   readBy: footers[message.id]?.readBy ?? [],
                                   whereabouts: footers[message.id]?.whereabouts,
                                   pulledBy: footers[message.id]?.pulledBy ?? [],
                                   pulled: pulled[message.id], pulling: pulling[message.id])
                            .timelineRow(message.id)
                            .contextMenu {
                                // S6's long press (ADR-033 TH-3): a reply goes in the thread the
                                // message is in, through that thread's start.
                                Button("Reply in Thread") {
                                    path.append(.thread(room: id, root: message.thread.isEmpty
                                                            ? message.id : message.thread))
                                }
                                .accessibilityIdentifier("reply-in-thread")
                                Button("Copy") { UIPasteboard.general.string = message.shownBody }
                            }
                        ThreadSummaryLine(summary: .of(message, in: held, me: phone.fingerprint)) {
                            path.append(.thread(room: id, root: message.id))
                        }
                    }
                    .environment(\.heldRoom, HeldRoom(id: id, messages: held))
                }
                .padding(Space.s16)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .defaultScrollAnchor(.bottom)
            .marksSeen(phone: phone, room: id, rows: shown)
            Composer(phone: phone, room: id, name: name)
        }
        .contentSurface()
        .navigationTitle(name)
        .navigationBarTitleDisplayMode(.inline)
        // The title opening Room details (S8) and the trailing ⋯ Room menu (S21) (H-31).
        .roomMenu(phone: phone, room: id, name: name, path: $path)
        .task(id: Reload(arrivals: phone.arrivals[id, default: 0], preparing: room?.preparing == true,
                         open: room?.open == true, generation: phone.generation)) {
            await readNewest()
        }
        .task(id: phone.generation) {
            // A read record arrives with no callback to hear (the listener tells of messages): the
            // words under this node's own messages are read again every two seconds while open,
            // and so is where its file offers' pulls stand, which nothing tells of either.
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(2))
                // Not after the room left the screen, nor while the node is not open.
                guard !Task.isCancelled, phone.phase == .open else { continue }
                await readFooters()
                guard !Task.isCancelled, phone.phase == .open else { continue }
                await readPulls()
            }
        }
        .onChange(of: phone.generation) { clear() }
        .onDisappear { historyTask?.cancel() }
        .sheet(item: $trusting) { TrustSheet(phone: phone, offer: $0.offer) }
    }

    /// Read the newest page, waiting out a refresh of saved history.
    private func readNewest() async {
        let generation = phone.generation
        guard phone.phase == .open else { return }
        while !Task.isCancelled {
            do {
                let page = try await phone.read(id, before: nil)
                guard generation == phone.generation else { return }
                if page.refreshing {
                    refreshing = true
                    try? await Task.sleep(for: .seconds(1))
                    continue
                }
                refreshing = false
                failure = nil
                provisional = page.provisional
                let ids = Set(page.messages.map(\.id))
                if !earlier.isEmpty, !held.contains(where: { ids.contains($0.id) }) {
                    // The new page does not meet what is held: the window is read again from it,
                    // so nothing between the two is left out.
                    earlier = []
                    window += 1
                }
                if earlier.isEmpty {
                    // Rows that fell out of the newest page are before it: Earlier messages
                    // reads them again.
                    earlierLeft = page.older
                } else {
                    earlier += newest.filter { !ids.contains($0.id) }
                }
                newest = page.messages
                instance = page.instance
                read = true
                if let last = page.messages.last(where: \.isConversation) { phone.latest[id] = last }
                await readFooters()
                await readPulls()
                return
            } catch {
                guard generation == phone.generation else { return }
                // A room still preparing answers nothing yet: said as preparing, read again when
                // it is ready.
                failure = room?.preparing == true ? nil : sentence(error)
                return
            }
        }
    }

    /// Ask for one bounded peer-history quantum only on the person's request.
    private func requestOlderHistory(resume: Bool = false) async {
        guard !requestingHistory, !instance.isEmpty else { return }
        let generation = phone.generation
        let savedInstance = instance
        let before = (earlier.first ?? newest.first)?.id
        let request = resume ? historyStatus?.request : nil
        guard !resume || request != nil else { return }
        requestingHistory = true
        defer { requestingHistory = false }
        do {
            let node = try phone.open
            var status = try await node.roomHistoryDemand(
                room: id, instance: savedInstance,
                action: resume ? "resume" : (before == nil ? "newest" : "older"),
                before: resume ? nil : before, peer: nil, author: nil, request: request)
            while ["preparing", "pending"].contains(status.phase) {
                guard generation == phone.generation, instance == savedInstance, !Task.isCancelled else { return }
                historyStatus = status
                try await Task.sleep(for: .seconds(1))
                status = try await node.roomHistoryDemand(room: id, instance: savedInstance,
                    action: "status", before: nil, peer: nil, author: nil, request: nil)
            }
            guard generation == phone.generation, instance == savedInstance, !Task.isCancelled else { return }
            historyStatus = status
            phone.refresh()
            if before != nil { await readEarlier() } else { await readNewest() }
        } catch {
            guard generation == phone.generation, instance == savedInstance, !Task.isCancelled else { return }
            failure = sentence(error)
        }
    }

    /// Read the page before the first message held (the Mac's Earlier messages).
    private func readEarlier() async {
        defer { readingEarlier = false }
        guard let first = earlier.first ?? newest.first else { return }
        let generation = phone.generation
        let began = window
        while !Task.isCancelled {
            do {
                let page = try await phone.read(id, before: first.id)
                // Shown only on the window it was read for, still beginning where it did.
                guard generation == phone.generation, began == window,
                      (earlier.first ?? newest.first)?.id == first.id else { return }
                if page.refreshing {
                    refreshing = true
                    try? await Task.sleep(for: .seconds(1))
                    continue
                }
                refreshing = false
                earlier = page.messages + earlier
                earlierLeft = page.older
                await readFooters()
                return
            } catch {
                guard generation == phone.generation else { return }
                failure = sentence(error)
                return
            }
        }
    }

    /// The words under this node's own messages shown, read exactly for them (R-6).
    private func readFooters() async {
        let generation = phone.generation
        guard !instance.isEmpty,
              let read = try? await phone.footers(id, instance: instance, of: shown),
              generation == phone.generation else { return }
        if read != footers { footers = read }
    }

    /// Where the room's file offers shown stand on this node (S26), read for those alone.
    private func readPulls() async {
        let generation = phone.generation
        let offers = held.filter { $0.file != nil }.map(\.id)
        guard !offers.isEmpty,
              let read = try? await phone.pulls(id, of: offers), generation == phone.generation else { return }
        if read.pulled != pulled { pulled = read.pulled }
        if read.pulling != pulling { pulling = read.pulling }
    }

    /// Forget everything the room showed: the node stopped or opened anew (IO-13).
    private func clear() {
        newest = []
        earlier = []
        earlierLeft = 0
        refreshing = false
        provisional = false
        read = false
        readingEarlier = false
        historyTask?.cancel()
        historyTask = nil
        historyStatus = nil
        requestingHistory = false
        failure = nil
        trusting = nil
        footers = [:]
        pulled = [:]
        pulling = [:]
        instance = Data()
        window += 1
    }
}

/// The offer a Trust sheet is open for.
private struct Trusting: Identifiable {
    let offer: OfferInfo
    var id: String { offer.fingerprint }
}
