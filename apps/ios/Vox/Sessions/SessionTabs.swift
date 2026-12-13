// A room's tab row under its title (S17; ADR-033 LY-1, LY-3, LY-4; ADR-029 CL-2, CL-3): General,
// then one tab per open Session this phone may drive, labelled by the person's name for its node
// (and the Session's own name when that node has several), a waiting one marked "! … · waiting on
// you"; then Ended ▾, the ended Sessions it may read. Open Sessions page in with More open
// Sessions, ended ones with Next history page, bounded and lazy (IO-19). A room with no Session
// to drive has no tab row at all, and a Session this phone may not drive no tab (CL-3).
//
// The row is the Mac's `RoomTabs` words and order: the tabs in a horizontal `ScrollView`, the
// Open Sessions and Ended menus pinned beside it, so neither is behind the tabs; a page asked for
// shows from its first tab. It is read again as the room hears an arrival, as the node opens, and
// every two seconds while it is shown, as the node's open Sessions change with no callback to
// hear; it is cleared when the node stops (IO-13).
//
// What the node answers is said: a page it refuses keeps what was shown, with its refusal in its
// words under the row, a row with no tab too; a page from a Session fold still catching up, or
// with members' Sessions still refreshing, says so. The open page and the history page are read
// and shown apart: one refused leaves the other shown.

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
    /// The cursor of the open page shown ("" for the first): a new one scrolls the row to its start.
    @State private var openShownAfter = ""
    /// What the node said of each page: its refusal, in its words; whether it is catching up.
    @State private var openRefused: String?
    @State private var historyRefused: String?
    @State private var openCatching: [String]?
    @State private var historyCatching: [String]?

    /// The id the row scrolls back to.
    private static let start = "session-tabs-start"

    private var shown: Bool {
        !open.isEmpty || !ended.isEmpty || openPaged || openNext != nil || historyAfter != nil
            || historyNext != nil || current != nil
    }

    var body: some View {
        // A stack, not a Group: its reads run while it shows nothing, before any Session is known.
        VStack(spacing: 0) {
            if shown {
                HStack(spacing: 0) {
                    ScrollViewReader { scroller in
                        ScrollView(.horizontal) {
                            HStack(spacing: Space.s12) {
                                tab("General", selected: current == nil, id: "session-general") {
                                    if current != nil, case .session? = path.last { path.removeLast() }
                                }
                                .id(Self.start)
                                ForEach(open, id: \.opening) { s in
                                    let words = label(s)
                                    tab(s.pending > 0 ? "! \(words) · waiting on you" : words,
                                        selected: isCurrent(s), waiting: s.pending > 0,
                                        id: "session-tab-\(s.shortId)") { show(s) }
                                }
                            }
                            .padding(.horizontal, Space.s16)
                            .padding(.vertical, Space.s8)
                        }
                        .scrollIndicators(.hidden)
                        .onChange(of: openShownAfter) {
                            scroller.scrollTo(Self.start, anchor: .leading)
                        }
                    }
                    .accessibilityIdentifier("session-tabs")
                    menus
                }
                Hairline()
            }
            if let said {
                Text(said).font(Theme.small).secondaryText()
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, Space.s16)
                    .padding(.vertical, Space.s4)
                    .accessibilityIdentifier("session-tabs-said")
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
            openShownAfter = ""
            openRefused = nil
            historyRefused = nil
            openCatching = nil
            historyCatching = nil
        }
    }

    /// Open Sessions and Ended, beside the tabs, not among them.
    @ViewBuilder private var menus: some View {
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
            .padding(.trailing, Space.s12)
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
            .padding(.trailing, Space.s16)
            .accessibilityIdentifier("sessions-ended")
        }
    }

    /// What the node said of the pages, each sentence once: a refusal in its words, and a page
    /// still catching up.
    private var said: String? {
        var lines: [String] = []
        for refused in [openRefused, historyRefused].compactMap({ $0 }) where !lines.contains(refused) {
            lines.append(refused)
        }
        let catching = [openCatching, historyCatching].compactMap { $0 }
        if !catching.isEmpty {
            var words = "This room's Sessions are catching up: shown is what this phone holds so far."
            let members = Set(catching.joined()).count
            if members > 0 {
                words += " Fetching the Sessions of \(members == 1 ? "one member" : "\(members) members") now."
            }
            lines.append(words)
        }
        return lines.isEmpty ? nil : lines.joined(separator: "\n")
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

    /// Read the pages shown again, each published apart: a page the node refuses keeps what was
    /// shown and says the refusal; a page shown says nothing was refused.
    private func read() async {
        let generation = phone.generation
        guard phone.phase == .open else { return }
        let after = openAfter
        do {
            let page = try await phone.openSessions(room, after: after)
            guard generation == phone.generation, after == openAfter else { return }
            // Newest opening first, as the Mac orders them (CL-2).
            let opened = page.sessions.sorted { $0.openedAtMs > $1.openedAtMs }
            if opened != open { open = opened }
            openNext = page.next
            openPaged = after != nil
            openRefused = nil
            openCatching = catching(page)
            if openShownAfter != after ?? "" { openShownAfter = after ?? "" }
        } catch {
            guard generation == phone.generation, after == openAfter else { return }
            openRefused = sentence(error)
        }
        let historyFrom = historyAfter
        do {
            let history = try await phone.everySession(room, after: historyFrom)
            guard generation == phone.generation, historyFrom == historyAfter else { return }
            let over = history.sessions.filter { !$0.open && $0.canDrive }
                .sorted { ($0.endedAtMs ?? 0) > ($1.endedAtMs ?? 0) }
            if over != ended { ended = over }
            historyNext = history.next
            historyRefused = nil
            historyCatching = catching(history)
        } catch {
            guard generation == phone.generation, historyFrom == historyAfter else { return }
            historyRefused = sentence(error)
        }
    }

    /// The members still refreshing on a page the node says is not whole yet; nil for a whole page.
    private func catching(_ page: FfiSessionsPage) -> [String]? {
        page.provisional || !page.refreshing.isEmpty ? page.refreshing : nil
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
