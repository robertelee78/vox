// A room, at General (S6; ADR-057 H-7, IO-25 ruling 2): the trust offers of its members, its
// messages with their authors by the person's names for them, older pages on demand, and the
// composer. New messages appear while it is open, as the node tells of them.
//
// After a join the room may be preparing its history, and a read may be answered "the room is
// refreshing saved history; retry": both are waited on and said as "Preparing room history",
// never shown as a failure (S5).

import SwiftUI

struct RoomScreen: View {
    @ObservedObject var phone: Phone
    let id: String
    @Binding var path: [Screen]
    /// The newest page, as last read.
    @State private var newest: [RoomMessage] = []
    /// The pages before it the person asked for, oldest first.
    @State private var earlier: [RoomMessage] = []
    /// How many rows lie before the first one held.
    @State private var earlierLeft: UInt64 = 0
    /// A read was answered "refreshing saved history": it is read again in a moment.
    @State private var refreshing = false
    @State private var provisional = false
    @State private var read = false
    @State private var readingEarlier = false
    @State private var failure: String?
    /// The offer the Trust sheet (S9) is open for.
    @State private var trusting: Trusting?
    /// Who read this node's own messages, and where the unread ones are, by id (R-6).
    @State private var readBy: [String: [String]] = [:]
    @State private var whereabouts: [String: String] = [:]
    /// Each row's frame in the visible timeline, and the timeline's size: what is seen.
    @State private var frames: [String: CGRect] = [:]
    @State private var viewport: CGSize = .zero
    /// The messages already told to the node as read on this screen.
    @State private var marked: Set<String> = []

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

    /// What reading the newest page again waits on: an arrival, or the room ready.
    private struct Reload: Equatable {
        let arrivals: Int
        let preparing: Bool
        let open: Bool
    }

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                // Not lazy: every message held is on the screen's page, as the Mac's timeline
                // keeps it, and bounded by the pages the person asked for.
                VStack(alignment: .leading, spacing: Space.s16) {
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
                    } else if read && !preparing && !shown.isEmpty {
                        // Nothing earlier to read: every row this node holds of the room is shown.
                        Text("This is the beginning of the room.").secondaryText()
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
                        Text("Nothing has been said here yet.").secondaryText()
                            .accessibilityIdentifier("room-empty")
                    }
                    ForEach(shown, id: \.id) { message in
                        MessageRow(message: message, me: phone.fingerprint,
                                   readBy: readBy[message.id] ?? [], whereabouts: whereabouts[message.id])
                            .onGeometryChange(for: CGRect.self) { $0.frame(in: .named("timeline")) } action: {
                                frames[message.id] = $0
                            }
                        ThreadSummaryLine(summary: .of(message, in: held, me: phone.fingerprint)) {
                            path.append(.thread(room: id, root: message.id))
                        }
                    }
                    .environment(\.heldRoom, HeldRoom(id: id, messages: held))
                    // The general sentence on how messages reach this phone (H-9) goes here, under
                    // the newest message.
                }
                .padding(Space.s16)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .defaultScrollAnchor(.bottom)
            .coordinateSpace(.named("timeline"))
            .onGeometryChange(for: CGSize.self) { $0.size } action: { viewport = $0 }
            .onChange(of: frames) { markSeen() }
            .onChange(of: viewport) { markSeen() }
            .onChange(of: phone.phase) { markSeen() }
            Composer(phone: phone, room: id, name: name)
        }
        .contentSurface()
        .navigationTitle(name)
        .navigationBarTitleDisplayMode(.inline)
        // The title opening Room details (S8) and the trailing ⋯ Room menu (S21) are to be added
        // here as toolbar items (H-31).
        .task(id: Reload(arrivals: phone.arrivals[id, default: 0], preparing: room?.preparing == true,
                         open: room?.open == true)) {
            await readNewest()
        }
        .task {
            // A read record arrives with no callback to hear (the listener tells of messages): what
            // is said under this node's own messages is read again every two seconds while open.
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(2))
                if let said = try? await phone.receipts(id) {
                    if said.readBy != readBy { readBy = said.readBy }
                    if said.whereabouts != whereabouts { whereabouts = said.whereabouts }
                }
            }
        }
        .sheet(item: $trusting) { TrustSheet(phone: phone, offer: $0.offer) }
    }

    /// Read the newest page, waiting out a refresh of saved history.
    private func readNewest() async {
        while !Task.isCancelled {
            do {
                let page = try await phone.read(id, before: nil)
                if page.refreshing {
                    refreshing = true
                    try? await Task.sleep(for: .seconds(1))
                    continue
                }
                refreshing = false
                failure = nil
                provisional = page.provisional
                let ids = Set(page.messages.map(\.id))
                if earlier.isEmpty {
                    // Rows that fell out of the newest page are before it: Earlier messages
                    // reads them again.
                    earlierLeft = page.older
                } else {
                    earlier += newest.filter { !ids.contains($0.id) }
                }
                // What is said under this node's own messages is read with the page, and shown
                // with it.
                if let said = try? await phone.receipts(id) {
                    readBy = said.readBy
                    whereabouts = said.whereabouts
                }
                newest = page.messages
                read = true
                if let last = page.messages.last(where: \.isConversation) { phone.latest[id] = last }
                return
            } catch {
                // A room still preparing answers nothing yet: said as preparing, read again when
                // it is ready.
                failure = room?.preparing == true ? nil : sentence(error)
                return
            }
        }
    }

    /// Read the page before the first message held (the Mac's Earlier messages).
    private func readEarlier() async {
        defer { readingEarlier = false }
        guard let first = earlier.first ?? newest.first else { return }
        while !Task.isCancelled {
            do {
                let page = try await phone.read(id, before: first.id)
                if page.refreshing {
                    refreshing = true
                    try? await Task.sleep(for: .seconds(1))
                    continue
                }
                refreshing = false
                earlier = page.messages + earlier
                earlierLeft = page.older
                return
            } catch {
                failure = sentence(error)
                return
            }
        }
    }
}

/// The offer a Trust sheet is open for.
private struct Trusting: Identifiable {
    let offer: OfferInfo
    var id: String { offer.fingerprint }
}

extension RoomScreen {
    /// The messages a person sees on the screen (`ReadRule`, the Mac's rule) are marked read, once
    /// each, while the node is open on the screen (ADR-028 RR-1; ADR-057 IO-25 ruling 3).
    fileprivate func markSeen() {
        guard phone.phase == .open, viewport != .zero else { return }
        let seen = ReadRule.seen(frames, in: CGRect(origin: .zero, size: viewport))
        let ids = held.filter {
            seen.contains($0.id) && ReadRule.marks($0, me: phone.fingerprint) && !marked.contains($0.id)
        }.map(\.id)
        guard !ids.isEmpty else { return }
        marked.formUnion(ids)
        Task {
            do {
                try await phone.markRead(id, ids)
            } catch {
                // Not marked: seen again, they are told again.
                marked.subtract(ids)
            }
        }
    }
}
