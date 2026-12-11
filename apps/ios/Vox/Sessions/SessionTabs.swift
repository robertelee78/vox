// A room's tab row under its title (S17; ADR-033 LY-1, LY-3, LY-4; ADR-029 CL-2, CL-3): General,
// then one tab per open Session this phone may drive, labelled by the person's name for its node
// (and the Session's own name when that node has several), a waiting one marked "! … · waiting on
// you"; then Ended ▾, the ended Sessions it may read. Open Sessions page in with More open
// Sessions, ended ones with Next history page, bounded and lazy (IO-19). A room with no Session
// to drive has no tab row at all, and a Session this phone may not drive no tab (CL-3).
//
// The row is the Mac's `RoomTabs` words and order in a horizontal `ScrollView`. It is read again
// as the room hears an arrival, as the node opens, and every two seconds while it is shown, as the
// node's open Sessions change with no callback to hear; it is cleared when the node stops (IO-13).

import SwiftUI

struct SessionTabs: View {
    @ObservedObject var phone: Phone
    let room: String
    /// The Session shown under the row, by node and id; nil on General.
    let current: (node: String, id: String)?
    @Binding var path: [Screen]
    /// The page of open Sessions shown, and where the next begins.
    @State private var open: [FfiSession] = []
    @State private var openNext: String?
    /// Whether the page shown is past the first.
    @State private var openPaged = false
    @State private var openAfter: String?
    /// The ended Sessions on the history page shown, and where the next begins.
    @State private var ended: [FfiSession] = []
    @State private var historyNext: String?
    @State private var historyAfter: String?

    private var shown: Bool {
        !open.isEmpty || !ended.isEmpty || openPaged || openNext != nil || historyAfter != nil
            || historyNext != nil || current != nil
    }

    var body: some View {
        // A stack, not a Group: its reads run while it shows nothing, before any Session is known.
        VStack(spacing: 0) {
            if shown {
                ScrollView(.horizontal) {
                    HStack(spacing: Space.s12) {
                        tab("General", selected: current == nil, id: "session-general") {
                            if current != nil, case .session? = path.last { path.removeLast() }
                        }
                        ForEach(open, id: \.opening) { s in
                            let words = label(s)
                            tab(s.pending > 0 ? "! \(words) · waiting on you" : words,
                                selected: isCurrent(s), waiting: s.pending > 0,
                                id: "session-tab-\(s.shortId)") { show(s) }
                        }
                        if openNext != nil || openPaged {
                            Menu("Open Sessions") {
                                if openPaged {
                                    Button("First open Sessions") { openAfter = nil }
                                }
                                if let openNext {
                                    Button("More open Sessions") { openAfter = openNext }
                                        .accessibilityIdentifier("sessions-more-open")
                                }
                            }
                            .accessibilityIdentifier("sessions-open-pages")
                        }
                        if !ended.isEmpty || historyNext != nil || historyAfter != nil {
                            Menu("Ended ▾") {
                                Text("Ended (\(ended.count) on this page)")
                                if historyAfter != nil {
                                    Button("First history page") { historyAfter = nil }
                                }
                                if let historyNext {
                                    Button("Next history page") { historyAfter = historyNext }
                                }
                                ForEach(ended, id: \.opening) { s in
                                    Button(phone.sessionName(s, named: true)) { show(s) }
                                        .accessibilityIdentifier("session-ended-\(s.shortId)")
                                }
                            }
                            .accessibilityIdentifier("sessions-ended")
                        }
                    }
                    .padding(.horizontal, Space.s16)
                    .padding(.vertical, Space.s8)
                }
                .scrollIndicators(.hidden)
                .accessibilityIdentifier("session-tabs")
                Hairline()
            }
        }
        .task(id: "\(phone.generation) \(phone.arrivals[room, default: 0]) \(openAfter ?? "") \(historyAfter ?? "")") {
            await read()
        }
        .task(id: phone.generation) {
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(2))
                await read()
            }
        }
        .onChange(of: phone.generation) {
            open = []
            openNext = nil
            openPaged = false
            openAfter = nil
            ended = []
            historyNext = nil
            historyAfter = nil
        }
    }

    private func isCurrent(_ s: FfiSession) -> Bool {
        current?.node == s.nodeFingerprint && current?.id == s.sessionId
    }

    /// The tab's words: its node's name, and its own name when its node has several open, or the
    /// page cannot say it has not.
    private func label(_ s: FfiSession) -> String {
        let several = openPaged || openNext != nil
            || open.filter { $0.nodeFingerprint == s.nodeFingerprint }.count > 1
        return phone.sessionName(s, named: several)
    }

    /// Show the Session `s` under this row: pushed from General, in place of another Session.
    private func show(_ s: FfiSession) {
        guard !isCurrent(s) else { return }
        let screen = Screen.session(room: room, node: s.nodeFingerprint, id: s.sessionId)
        if current != nil, case .session? = path.last {
            path[path.count - 1] = screen
        } else {
            path.append(screen)
        }
    }

    /// Read the pages shown again. A page the node refuses keeps what was shown.
    private func read() async {
        let generation = phone.generation
        guard phone.phase == .open,
              let page = try? await phone.openSessions(room, after: openAfter),
              let history = try? await phone.everySession(room, after: historyAfter),
              generation == phone.generation else { return }
        // Newest opening first, as the Mac orders them (CL-2).
        let opened = page.sessions.sorted { $0.openedAtMs > $1.openedAtMs }
        if opened != open { open = opened }
        openNext = page.next
        openPaged = openAfter != nil
        let over = history.sessions.filter { !$0.open && $0.canDrive }
            .sorted { ($0.endedAtMs ?? 0) > ($1.endedAtMs ?? 0) }
        if over != ended { ended = over }
        historyNext = history.next
    }

    private func tab(_ words: String, selected: Bool, waiting: Bool = false, id: String,
                     action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(words)
                .fontWeight(selected || waiting ? .semibold : .regular)
                .foregroundStyle(waiting && !selected ? VoxTokens.Colors.attention : VoxTokens.Colors.textPrimary)
                .selectionMark(selected)
        }
        .buttonStyle(.plain)
        .accessibilityLabel(words)
        .accessibilityIdentifier(id)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }
}
