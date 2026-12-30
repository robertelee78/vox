// The main window (ADR-028 W-1, W-2; ADR-014 M-13): a sidebar with the node, its rooms grouped by
// what they need from the person and the nodes on this Mac; the room's timeline; an inspector with
// its members and their trust; and a status bar with the node, its peers and the keyring window.
// The keyring is a view of this window, not a window of its own.

import AppKit
import Quartz
import SwiftUI

struct MainWindow: View {
    @ObservedObject var model: NodeModel
    @ObservedObject private var app = AppModel.shared
    /// The sidebar's width at launch, the one last kept, read once for this window.
    @State private var sidebarIdeal = Columns.width(.sidebar)
    /// Expanded problem details never take more than a quarter of the window.
    @State private var windowHeight: CGFloat = 600

    var body: some View {
        VStack(spacing: 0) {
            if let started = model.controlReadStarted {
                PendingDaemonAnswer(started: started)
            }
            if model.ended != nil || !model.daemonReachable {
                NodeStopped(model: model)
                Divider()
            }
            if let said = app.keepNodeSaid, said.node == model.node, app.attachNodeAsk == nil {
                HStack(alignment: .top, spacing: Space.s12) {
                    Text(said.message).foregroundStyle(.red)
                        .textSelection(.enabled)
                        .accessibilityIdentifier("node-stopped-unlock-error")
                    Spacer()
                    if model.nodeStatus != "Locked" {
                        Button("Retry Unlock…") { app.attachNodeAsk = model.node }
                            .accessibilityIdentifier("node-unlock-retry")
                    }
                    Button("Dismiss") { app.dismissKeepNodeError(model.node) }
                        .accessibilityIdentifier("node-unlock-error-dismiss")
                }
                .padding(Space.s12)
                Divider()
            }
            if model.daemonReachable && (!model.health.isEmpty || !model.recovered.isEmpty)
                && model.healthDismissed == nil {
                HealthBlock(model: model, maxListHeight: windowHeight / 4)
                Divider()
            }
            NavigationSplitView {
                // Dragged wider or narrower, and remembered (Columns).
                Sidebar(model: model)
                    .onAppear { Columns.keepSidebarWidth() }
                    .navigationSplitViewColumnWidth(min: Columns.Side.sidebar.min,
                                                    ideal: sidebarIdeal,
                                                    max: Columns.Side.sidebar.max)
            } detail: {
                // Every word shown here can be selected and copied (the decider, v0.4.1): set
                // once for the whole detail, so a view added later is selectable too.
                Group {
                switch model.selection {
                case let .room(id):
                    // One view per room: its draft, To:, urgent and attachment do not carry over.
                    if let failure = model.rooms.first(where: { $0.id == id })?.openFailure {
                        VStack(spacing: Space.s12) {
                            Text(model.roomName(id)).title()
                            StateMark(kind: .danger, words: failure)
                                .accessibilityIdentifier("room-open-failure")
                        }
                        .padding(Space.s12)
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                    } else if model.rooms.first(where: { $0.id == id })?.preparing == true {
                        VStack(spacing: Space.s12) {
                            ProgressView()
                            Text("Preparing room history").title()
                            if let waiting = model.rooms.first(where: { $0.id == id })?.preparingFor, !waiting.isEmpty {
                                Text("Waiting for \(waiting).").secondaryText().multilineTextAlignment(.center)
                                    .accessibilityIdentifier("room-history-preparing-for")
                            }
                            Text("Your node is Ready. This room will appear when its saved history is ready; no passphrase is needed.")
                                .secondaryText().multilineTextAlignment(.center)
                        }
                        .padding(Space.s12)
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                        .accessibilityIdentifier("room-history-preparing")
                    } else {
                        RoomTimelineView(model: model, room: id).id(id)
                    }
                case .keyring:
                    KeyringView(model: model)
                case .decisions:
                    DecisionsView(model: model)
                case .services:
                    ServicesView(model: model)
                case let .offer(fingerprint):
                    OfferView(model: model, fingerprint: fingerprint).id(fingerprint)
                case nil where model.rooms.isEmpty:
                    // A node in no room yet (its first run, most often): the two ways in, here,
                    // not only in the File menu.
                    VStack(spacing: Space.s12) {
                        Text("You are in no room yet.").title()
                        Text("Make a room and share its link, or join one with the link and "
                            + "passphrase someone sent you.")
                            .secondaryText()
                            .multilineTextAlignment(.center)
                        HStack {
                            Button("New Room…") { model.sheet = .newRoom }
                                .keyboardShortcut(.defaultAction)
                                .buttonStyle(.voxPrimary)
                                .accessibilityIdentifier("empty-new-room")
                            Button("Join Room…") { model.sheet = .joinRoom }
                                .accessibilityIdentifier("empty-join-room")
                        }
                    }
                    .accessibilityElement(children: .contain)
                    .accessibilityIdentifier("no-room-yet")
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                case nil:
                    Text("Pick a room.")
                        .secondaryText()
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                }
                }
                .textSelection(.enabled)
                .contentSurface()
            }
            // The sidebar is a rounded pane inside the split view. Its narrow outer gutter shows
            // the split view's canvas, so that canvas is panel too; the detail above owns bg.base.
            .background(PanelFill())
            Hairline()
            StatusBar(model: model)
                .raisedSurface()
                .textSelection(.enabled)
        }
        .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { windowHeight = $0 }
        // Detail owns bg.base above; leave the root transparent so WindowBackground supplies
        // bg.panel in the narrow gutter outside the sidebar's rounded split-view pane.
        .foregroundStyle(VoxTokens.Colors.textPrimary)
        // The window's own background, which shows around the floating sidebar's rounded pane,
        // from the tokens too (L-6: never the system background).
        .background(WindowBackground())
        // The Dock says how many things need the person, the same count as the sidebar's NEEDS
        // YOU: rooms (a message to them, or a Session waiting on them) and trust offers. Gone
        // while nothing does, and when the window is.
        .onAppear { DockBadge.show(model.needsYouCount) }
        .onChange(of: model.needsYouCount) { DockBadge.show($0) }
        .onDisappear { DockBadge.show(0) }
        .sheet(item: $model.sheet) { NodeSheets(model: model, sheet: $0).textSelection(.enabled) }
        .sheet(isPresented: Binding(get: { model.lanAsking != nil },
                                    set: { if !$0 { model.cancelLanAsk() } })) {
            if let room = model.lanAsking {
                LanHelperSheet(model: model, room: room).panelSurface()
            }
        }
        .sheet(item: $model.card) { node in
            NodeCard(model: model, node: node) { model.card = nil }.textSelection(.enabled)
                .panelSurface()
        }
        .toolbar {
            // The inspector, shown or hidden, as the sidebar's own button does for the sidebar.
            Button { model.inspectorShown.toggle() } label: {
                Label(model.inspectorShown ? "Hide Inspector" : "Show Inspector",
                      systemImage: "sidebar.right")
            }
            .help(model.inspectorShown ? "Hide Inspector (⌥⌘I)" : "Show Inspector (⌥⌘I)")
            .accessibilityIdentifier("toggle-inspector")
        }
    }
}

/// Keep health details available without letting them displace room navigation (#1432).
private struct HealthBlock: View {
    @ObservedObject var model: NodeModel
    let maxListHeight: CGFloat
    @State private var expanded = false
    @State private var listHeight: CGFloat = 0

    var body: some View {
        VStack(alignment: .leading, spacing: Space.s8) {
            if let first = model.health.first?.message {
                let firstLine = first.prefix { $0 != "\n" }
                let summary = StateMark(kind: .danger,
                                        words: expanded ? model.problemWords : "\(model.problemWords): \(firstLine)")
                    .lineLimit(1)
                    .accessibilityIdentifier("health-summary")
                ViewThatFits(in: .horizontal) {
                    line(summary.fixedSize(), showAll: expanded || model.health.count > 1
                                                       || !model.recovered.isEmpty || firstLine != first)
                    line(summary, showAll: true)
                }
                if expanded {
                    ScrollView {
                        VStack(alignment: .leading, spacing: Space.s4) {
                            ForEach(model.health) { issue in
                                StateMark(kind: .danger, words: issue.message)
                                    .accessibilityIdentifier("health-\(issue.key)")
                            }
                            ForEach(model.recovered) { notice in
                                StateMark(kind: .plain, words: notice.message)
                                    .accessibilityIdentifier("recovered-\(notice.key)")
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .onGeometryChange(for: CGFloat.self) { $0.size.height } action: { listHeight = $0 }
                    }
                    .frame(height: min(listHeight, maxListHeight))
                }
            } else {
                let words = model.recovered.lazy.map(\.message).joined(separator: " · ")
                line(StateMark(kind: .plain, words: words).lineLimit(1).help(words)
                        .accessibilityIdentifier("health-summary"),
                     showAll: false)
            }
        }
        .textSelection(.enabled)
        .padding(Space.s12)
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func line(_ words: some View, showAll: Bool) -> some View {
        HStack(spacing: Space.s12) {
            words
            Spacer(minLength: 0)
            if showAll {
                Button(expanded ? "Show Less" : "Show All") { expanded.toggle() }
                    .fixedSize()
                    .accessibilityIdentifier("health-show-all")
            }
            Button("Dismiss") {
                expanded = false
                model.dismissHealth()
            }
            .fixedSize()
            .accessibilityIdentifier("health-dismiss")
        }
    }
}

/// The node, its rooms by need with counts, the keyring, and the nodes on this Mac.
private struct Sidebar: View {
    @ObservedObject var model: NodeModel

    var body: some View {
        // The list sees its pending choice at once. Model publication waits until this
        // SwiftUI update has finished, then the existing selection/read boundary runs.
        GeometryReader { available in
        VStack(spacing: 0) {
        List(selection: Binding(get: { model.sidebarSelection },
                                set: { s in
                                    model.selectFromSidebar(s) { [weak model = model] in
                                        guard let model else { return false }
                                        return AppModel.shared.node === model
                                    }
                                })) {
            // Who you are, first (G5): the node's mark, its name, and that it is attached; and a
            // + that makes a room or joins one, as Room > New Room… and Join Room… do.
            Section {
                HStack {
                    NodeIdentity(name: model.node, status: model.nodeAvailabilityWords)
                        .copyMenu([("Copy Name", model.node)])
                        .accessibilityIdentifier(model.ended == nil ? "attached" : "detached")
                    Spacer()
                    RoomsAdd(model: model)
                }
                .background(SidebarHighlightOff())
            }
            // The rooms, one list, the most recent first, as a chat list is (the decider, v0.4.3:
            // the three headings made it "really hard to know where to click"). A trust offer is
            // in the room it came from; one from no room listed here is a row of its own.
            Section {
                ForEach(model.offers.filter { o in
                    !model.rooms.contains { r in o.rooms.contains { $0.id == r.id } }
                }, id: \.fingerprint) { offer in
                    OfferRow(model: model, offer: offer).tag(NodeModel.Selection.offer(offer.fingerprint))
                        .sidebarRow(model.sidebarSelection == .offer(offer.fingerprint))
                        .copyMenu([("Copy Fingerprint", offer.fingerprint)])
                }
                ForEach(model.orderedRooms) { room in
                    RoomRow(room: room, selected: model.sidebarSelection == .room(room.id), health: model.roomHealth(room.id))
                        .tag(NodeModel.Selection.room(room.id))
                        .sidebarRow(model.sidebarSelection == .room(room.id))
                        .modifier(RoomContextMenu(model: model, room: room))
                }
            }
        }
        .listStyle(.sidebar)
        .accessibilityIdentifier("sidebar-rooms")
        .onDisappear { model.cancelSidebarSelection() }
        // On bg.panel, not the system's sidebar material (L-6), drawn where the sidebar's
        // vibrancy cannot tint it (PanelFill).
        .scrollContentBackground(.hidden)
        .background(PanelFill())
        .foregroundStyle(VoxTokens.Colors.textPrimary)
        // The sidebar's rows keep macOS's sidebar size (System Settings, Appearance, Sidebar icon
        // size), never the conversation's text size (the decider, v0.4.1).
        .font(nil)
        .environment(\.defaultMinListRowHeight, Theme.scaled(24))
        // Keep rooms usable at every window size; only the node rows scroll within this foot.
        OnThisMachine(nodes: model.nodes, known: model.daemonReachable && model.machineStateKnown)
            .frame(maxHeight: available.size.height * 0.4)
        }
        }
        .background(PanelFill().ignoresSafeArea())
    }
}

/// The generated SwiftUI context item was observed with an empty native key equivalent even
/// with .keyboardShortcut attached. Own this row's native menu so Cmd-C belongs to that menu,
/// not every row or the window's ordinary Copy command. AppKit still tracks and dispatches it.
private struct RoomContextMenu: ViewModifier {
    @ObservedObject var model: NodeModel
    let room: NodeModel.Room
    @State private var anchor = RoomMenuAnchor.Reference()

    func body(content: Content) -> some View {
        content
            .overlay { RoomMenuAnchor(model: model, room: room, reference: anchor).accessibilityHidden(true) }
            // Keep the standard Show Menu action on the existing accessible room row. Keyboard
            // and accessibility invocation use the same menu without inventing a mouse event.
            .accessibilityAction(.showMenu) { anchor.view?.showMenu() }
    }
}

private struct RoomMenuAnchor: NSViewRepresentable {
    let model: NodeModel
    let room: NodeModel.Room
    let reference: Reference

    final class Reference {
        weak var view: MenuView?
    }

    func makeCoordinator() -> Reference { reference }
    func makeNSView(context: Context) -> MenuView {
        let view = MenuView()
        reference.view = view
        return view
    }
    func updateNSView(_ view: MenuView, context: Context) {
        view.model = model
        view.room = room
    }
    static func dismantleNSView(_ view: MenuView, coordinator: Reference) {
        if coordinator.view === view { coordinator.view = nil }
        view.model = nil
        view.room = nil
    }

    final class MenuView: NSView {
        weak var model: NodeModel?
        var room: NodeModel.Room?

        override func hitTest(_ point: NSPoint) -> NSView? {
            guard let event = NSApp.currentEvent,
                  event.type == .rightMouseDown
                    || (event.type == .leftMouseDown && event.modifierFlags.contains(.control)) else { return nil }
            return super.hitTest(point)
        }
        override func menu(for event: NSEvent) -> NSMenu? { roomMenu() }
        override func rightMouseDown(with event: NSEvent) {
            guard let menu = roomMenu() else { return }
            NSMenu.popUpContextMenu(menu, with: event, for: self)
        }
        override func mouseDown(with event: NSEvent) {
            if event.modifierFlags.contains(.control) { rightMouseDown(with: event) }
            else { super.mouseDown(with: event) }
        }
        func showMenu() {
            guard window != nil, let menu = roomMenu() else { return }
            menu.popUp(positioning: nil, at: NSPoint(x: bounds.midX, y: bounds.midY), in: self)
        }
        private func roomMenu() -> NSMenu? {
            guard let model, let room, model.rooms.contains(where: { $0.id == room.id }) else { return nil }
            return RoomRowMenu(model: model, room: room)
        }
    }
}

@MainActor
private final class RoomRowMenu: NSMenu, NSMenuItemValidation {
    private let model: NodeModel
    private let room: NodeModel.Room
    private let actor: String
    private let epoch: UUID

    init(model: NodeModel, room: NodeModel.Room) {
        self.model = model
        self.room = room
        actor = model.me
        epoch = model.observationToken
        super.init(title: "")
        for (title, action, key) in [
            ("Copy Room Link", #selector(copyLink), "c"),
            ("Mark as Read", #selector(markRead), ""),
            ("Copy Name", #selector(copyName), "")
        ] {
            let item = NSMenuItem(title: title, action: action, keyEquivalent: key)
            item.keyEquivalentModifierMask = key.isEmpty ? [] : .command
            item.target = self
            addItem(item)
        }
    }
    required init(coder: NSCoder) { fatalError("Room menus are built for a current row") }

    private var current: Bool {
        model.acceptsObservation(epoch, actor: actor) && model.rooms.contains { $0.id == room.id }
    }
    func validateMenuItem(_ item: NSMenuItem) -> Bool {
        current && (item.action != #selector(markRead) || model.progress(of: "mark-room-read") == nil)
    }
    @objc private func copyLink() {
        Task {
            guard current else { return }
            await model.copyRoomLink(room: room.id)
        }
    }
    @objc private func markRead() {
        Task {
            guard current else { return }
            await model.markRoomRead(room.id)
        }
    }
    @objc private func copyName() {
        guard current else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(room.name, forType: .string)
    }
}

extension View {
    /// A sidebar row's fill while it is the one selected: the selection token, on which
    /// text.primary is 7.86:1 (WCAG 2.1 1.4.3, #450). The system's own highlight, which ignores
    /// `.tint` and drew text.primary at 3.1:1, is off (`SidebarHighlightOff`); the row is still the
    /// list's selection, so arrow keys move it and VoiceOver says it is selected.
    fileprivate func sidebarRow(_ selected: Bool) -> some View {
        listRowBackground(SelectionFill(selected: selected).padding(.horizontal, Space.s8))
    }
}

/// The selected row's fill, drawn by an AppKit view that takes no vibrancy: a SwiftUI shape there
/// was blended with the sidebar's material, and #1767b5 read #3e7bbd (text.primary about 4.0:1).
/// Its colour is the token's, resolved for the view's appearance, so Increase Contrast gives
/// `hex_hc`.
/// The sidebar's surface, bg.panel exactly as the token file has it (L-6). Drawn by SwiftUI, a
/// colour in the sidebar is blended by its material: the look case read #16171a as #1d1e21. An
/// AppKit view that refuses vibrancy draws the token itself, as SelectionFill does.
private struct PanelFill: NSViewRepresentable {
    func makeNSView(context: Context) -> Fill { Fill() }
    func updateNSView(_ view: Fill, context: Context) { view.needsDisplay = true }

    final class Fill: NSView {
        override var allowsVibrancy: Bool { false }
        override func draw(_ dirty: NSRect) {
            NSColor(named: "BgPanel")?.setFill()
            bounds.fill()
        }
    }
}

/// Paints the window's background bg.panel (L-6). macOS draws the sidebar as a pane floating in
/// the window, with rounded corners and a margin, and what shows there is the window's own
/// background, not any view of ours (the look case read #1d1e21 there, against bg.panel #16171a).
private struct WindowBackground: NSViewRepresentable {
    func makeNSView(context: Context) -> Watcher { Watcher() }
    func updateNSView(_ view: Watcher, context: Context) { view.paint() }

    final class Watcher: NSView {
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            paint()
        }

        func paint() {
            guard let window, let panel = NSColor(named: "BgPanel") else { return }
            if window.backgroundColor != panel { window.backgroundColor = panel }
        }
    }
}

private struct SelectionFill: NSViewRepresentable {
    let selected: Bool

    func makeNSView(context: Context) -> Fill { Fill() }
    func updateNSView(_ view: Fill, context: Context) {
        view.selected = selected
        view.needsDisplay = true
    }

    final class Fill: NSView {
        var selected = false
        override var allowsVibrancy: Bool { false }
        override func draw(_ dirty: NSRect) {
            guard selected, let color = NSColor(named: "Selection") else { return }
            color.setFill()
            NSBezierPath(roundedRect: bounds, xRadius: 5, yRadius: 5).fill()
            // The accent bar at the leading edge: the selection's mark, 9.54:1 against the panel
            // (the fill alone is 1.94:1), so the selection never rests on its fill (the decider,
            // v0.4.1: grey, with ice for focus and live state).
            if let accent = NSColor(named: "Accent") {
                accent.setFill()
                NSBezierPath(roundedRect: NSRect(x: bounds.minX + 2, y: bounds.minY + 5, width: 3,
                                                 height: Swift.max(bounds.height - 10, 0)),
                             xRadius: 1.5, yRadius: 1.5).fill()
            }
        }
    }
}

/// Turns off the sidebar table's own selection highlight, from inside one of its rows: the
/// selected row is drawn by `sidebarRow` instead. Selection, keyboard and accessibility are the
/// table's as before; only the drawing of the highlight changes.
/// The acting node at the top of the sidebar (G5): its mark, its name, and an ice dot with "node
/// attached", the dot in the accent because attached is live (L-3).
private struct NodeIdentity: View {
    let name: String
    /// Unknown communication is not a detached node.
    var status: String? = nil
    private var state: String { status ?? "state unknown" }

    var body: some View {
        HStack(alignment: .center, spacing: Space.s8) {
            Text("◈").font(Theme.title).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: Space.s4) {
                Text(name).fontWeight(.semibold)
                HStack(spacing: Space.s4) {
                    Circle().fill(status == "Ready" ? VoxTokens.Colors.accent : VoxTokens.Colors.danger)
                        .frame(width: 6, height: 6)
                    Text("node \(state)").secondaryText()
                }
            }
        }
        .padding(.vertical, Space.s4)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("node \(name), \(state)")
    }
}

/// The nodes on this Mac and their state, at the foot of the sidebar (G5): one daemon holds them,
/// each a separate identity.
private struct OnThisMachine: View {
    let nodes: [NodeSummary]
    var known = true

    static func copy(_ words: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(words, forType: .string)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Space.s4) {
            Hairline()
            Text("ON THIS MACHINE").eyebrow().secondaryText()
                .accessibilityAddTraits(.isHeader)
                .accessibilityIdentifier("on-this-machine")
                .padding(.top, Space.s8)
            ScrollView {
            VStack(alignment: .leading, spacing: Space.s8) {
            ForEach(nodes, id: \.name) { node in
                HStack {
                    HStack {
                        Text(node.name)
                        Spacer()
                        Text(known ? node.availabilityWords : "state unknown").secondaryText()
                    }
                    .accessibilityElement(children: .ignore)
                    .accessibilityLabel("\(node.name) \(known ? node.availabilityWords : "state unknown")")
                    .contextMenu {
                        Button("Copy Name") { Self.copy(node.name) }
                        if !node.fingerprint.isEmpty {
                            Button("Copy Fingerprint") { Self.copy(node.fingerprint) }
                            Button("Copy Name and Fingerprint") { Self.copy("\(node.name) <\(node.fingerprint)>") }
                        }
                        // #666: in place of printing `vox node forget-passphrase`.
                        if known {
                            Button("Forget") {
                                Task { await AppModel.shared.forgetPassphrase(node.name) }
                            }
                            .accessibilityIdentifier("machine-forget-\(node.name)")
                            .disabled(node.status != "Ready")
                        }
                    }
                    .accessibilityIdentifier("machine-\(node.name)")
                    // A node that waits for its passphrase is attached from here, and remembered
                    // (#666): it then attaches by itself after every restart.
                    if known && node.status == "Locked" {
                        Button("Unlock…") { AppModel.shared.attachNodeAsk = node.name }
                            .buttonStyle(.link)
                            .accessibilityLabel("Unlock node \(node.name)")
                            .accessibilityIdentifier("machine-attach-\(node.name)")
                    }
                }
            }
            }
            }
            .accessibilityIdentifier("machine-nodes-scroll")
            Text("Separate identities. One daemon.").secondaryText()
                .accessibilityIdentifier("machine-footer")
                .padding(.top, Space.s4)
        }
        .padding(.horizontal, Space.s16)
        .padding(.bottom, Space.s12)
        .background(PanelFill())
        .foregroundStyle(VoxTokens.Colors.textPrimary)
    }
}

/// A + offering New Room… and Join Room…, the same sheets as the Room menu's.
private struct RoomsAdd: View {
    @ObservedObject var model: NodeModel

    var body: some View {
        Menu {
            Button("New Room…") { model.sheet = .newRoom }
                .accessibilityIdentifier("sidebar-new-room")
            Button("Join Room…") { model.sheet = .joinRoom }
                .accessibilityIdentifier("sidebar-join-room")
        } label: {
            Image(systemName: "plus")
        }
        .menuStyle(.borderlessButton)
        .menuIndicator(.hidden)
        .fixedSize()
        .help("New Room or Join Room")
        .accessibilityLabel("Add a room: New Room or Join Room")
        .accessibilityIdentifier("sidebar-add")
    }
}

private struct SidebarHighlightOff: NSViewRepresentable {
    func makeNSView(context: Context) -> NSView { Finder() }
    func updateNSView(_ view: NSView, context: Context) { (view as? Finder)?.apply() }

    final class Finder: NSView {
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            apply()
        }

        func apply() {
            var up = superview
            while let v = up, !(v is NSTableView) { up = v.superview }
            (up as? NSTableView)?.selectionHighlightStyle = .none
        }
    }
}

/// A room in the sidebar, as a chat list draws one (the decider, v0.4.3): its name and the time
/// of its newest message, then that message ("who: text") and how many are unread, a badge in
/// the accent; brighter when something waits on the person (a message to them, a Session
/// needing them, a trust offer), and its preview then says what waits.
private struct RoomRow: View {
    let room: NodeModel.Room
    /// Whether it is the row selected: its second line then takes selection.secondary, which
    /// reads on the selection's fill (text.secondary would not: 3.66:1).
    var selected = false
    var health: String?

    private var unread: Int { room.addressed + room.new }
    private var waits: Bool { room.need == .needsYou }
    /// The badge's number: what is unread, else what waits.
    private var count: Int { RoomMarks.badge(unread: unread, waiting: room.waiting + room.offered) }

    /// MK-1: the mark supplements the count. A trust offer alone is not an addressed message.
    private var attention: String? {
        RoomMarks.mark(addressed: room.addressed, urgent: room.urgent, waiting: room.waiting)
    }

    private var preview: String {
        if room.preparing {
            return room.preparingFor.isEmpty ? "Preparing room history" : "Preparing: waiting for \(room.preparingFor)"
        }
        if room.offered > 0 { return room.offerSaid }
        if room.waiting > 0 { return room.waiting == 1 ? "a Session needs you" : "\(room.waiting) Session requests need you" }
        let first = room.last?.words ?? ""
        if room.olderMessagesNotLoaded == true {
            return first.isEmpty ? "Older messages not loaded" : first + " · Older messages not loaded"
        }
        return first
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Space.s4) {
            if let health {
                Text(health).font(Theme.small).foregroundStyle(VoxTokens.Colors.danger)
                    .accessibilityIdentifier("room-health-\(room.id)")
            }
            HStack(alignment: .firstTextBaseline, spacing: Space.s8) {
                Text(room.name).fontWeight(.semibold).lineLimit(1).truncationMode(.tail)
                if let attention {
                    Text(attention)
                        .font(Theme.small).fontWeight(.semibold)
                        .foregroundStyle(VoxTokens.Colors.textPrimary)
                        .fixedSize()
                        .help(room.words)
                        .accessibilityHint(room.words)
                        .accessibilityIdentifier("room-attention-\(room.name)")
                }
                Spacer(minLength: Space.s4)
                if let last = room.last {
                    Text(RoomTime.words(last.millis))
                        .font(Theme.small)
                        .foregroundStyle(count > 0 ? VoxTokens.Colors.accent : secondary)
                        .accessibilityIdentifier("room-time-\(room.name)")
                }
            }
            HStack(alignment: .center, spacing: Space.s8) {
                Text(preview.isEmpty ? " " : preview)
                    .font(Theme.small).foregroundStyle(secondary)
                    .lineLimit(1).truncationMode(.tail)
                    .accessibilityIdentifier("room-preview-\(room.name)")
                Spacer(minLength: Space.s4)
                if count > 0 {
                    Text("\(count)")
                        .font(Theme.small).fontWeight(.semibold).monospacedDigit()
                        .foregroundStyle(VoxTokens.Colors.bgBase)
                        .padding(.horizontal, 6).frame(minWidth: 18, minHeight: 18)
                        .background(Capsule().fill(waits ? VoxTokens.Colors.accent : VoxTokens.Colors.accentDeep))
                        .help(room.unreadScanLimited
                              ? "Unread messages in the newest 1,000 rows; older activity has not been counted."
                              : "Unread messages and waiting requests.")
                        .accessibilityIdentifier("room-badge-\(room.name)")
                }
            }
        }
        .padding(.vertical, Space.s4)
        .overlay(alignment: .bottom) { Hairline().offset(y: Space.s4 + 1) }
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("room-\(room.name)")
        .accessibilityLabel("\(room.name), \(room.olderMessagesNotLoaded == false ? room.need.words : "history incomplete"), \(room.words)\(preview.isEmpty ? "" : ", \(preview)")")
    }

    private var secondary: Color {
        selected ? VoxTokens.Colors.selectionSecondary : VoxTokens.Colors.textSecondary
    }
}

/// **The timeline's keyboard** (WCAG 2.1.1, 2.4.7): an AppKit view behind the timeline that
/// takes first responder and its keys. SwiftUI's own focus would not do: a `.focusable()` scroll
/// view on macOS 13 and 14 did not take focus set from a menu while the sidebar's list held it,
/// so the keys went to the sidebar. This view takes it from Tab (with keyboard navigation on),
/// from View > Focus Timeline, and from a click on a row; it says when it has it, so the row the
/// keyboard is on is outlined, and draws no ring of its own.
///
/// It takes the keyboard only when asked (Tab, Focus Timeline, a row clicked), never on its own:
/// a view that took first responder whenever AppKit or SwiftUI offered it held it while a sheet
/// or popover was being presented, and the sheet or popover never showed (#450).
private struct TimelineKeys: NSViewRepresentable {
    /// Whether the keyboard is on the timeline, as this view says.
    @Binding var focused: Bool
    var focusNotification: Notification.Name = .voxFocusTimeline
    /// A key, answered with whether it did anything (a key that does nothing goes on up).
    let key: (TimelineKey) -> Bool
    /// What ⌘C and Edit › Copy copy while the keyboard is on the timeline: the selected
    /// messages, or nil when none is.
    let copied: () -> String?

    func makeNSView(context: Context) -> KeyView {
        let view = KeyView()
        view.focusNotification = focusNotification
        view.onFocus = report
        view.onKey = key
        view.onCopy = copied
        return view
    }

    func updateNSView(_ view: KeyView, context: Context) {
        view.onKey = key
        view.onFocus = report
        view.onCopy = copied
    }

    /// Whether the view has the keyboard, written only when it changes, so a render does not
    /// follow every responder call.
    private func report(_ has: Bool) {
        DispatchQueue.main.async { if focused != has { focused = has } }
    }

    final class KeyView: NSView, NSMenuItemValidation {
        var focusNotification: Notification.Name = .voxFocusTimeline
        var onFocus: ((Bool) -> Void)?
        var onKey: ((TimelineKey) -> Bool)?
        var onCopy: (() -> String?)?

        /// ⌘C and Edit › Copy: the selected messages, one line each (v0.4.1).
        @objc func copy(_ sender: Any?) {
            guard let lines = onCopy?(), !lines.isEmpty else { return NSSound.beep() }
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(lines, forType: .string)
        }

        func validateMenuItem(_ item: NSMenuItem) -> Bool {
            item.action == #selector(copy(_:)) ? !(onCopy?() ?? "").isEmpty : true
        }
        private var asked: NSObjectProtocol?
        /// Set while Focus Timeline or a row's click hands it the keyboard.
        private var taking = false
        /// Whether it has the keyboard, as last said.
        private var has = false

        /// Asked for, or Tab (or ⇧Tab) reaching it: never offered by AppKit or SwiftUI on their
        /// own, as when a sheet or popover is presented or closes.
        override var acceptsFirstResponder: Bool {
            if taking { return true }
            guard let event = NSApp.currentEvent else { return false }
            return event.type == .keyDown && event.keyCode == 48
        }
        override var canBecomeKeyView: Bool { acceptsFirstResponder }
        override var focusRingType: NSFocusRingType {
            get { .none }
            set {}
        }

        /// Clicks go to the rows in front of it, never to it.
        override func hitTest(_ point: NSPoint) -> NSView? { nil }

        private func say(_ now: Bool) {
            guard now != has else { return }
            has = now
            onFocus?(now)
        }

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            if let asked { NotificationCenter.default.removeObserver(asked) }
            asked = nil
            guard window != nil else { return }
            // View > Focus Timeline, or a click on a row: the keyboard comes here.
            asked = NotificationCenter.default.addObserver(
                forName: focusNotification, object: nil, queue: .main
            ) { [weak self] _ in
                guard let self, let window = self.window else { return }
                // Not while a sheet or popover is up: it has the keyboard, and keeps it.
                guard window.attachedSheet == nil,
                      !(window.childWindows ?? []).contains(where: \.isVisible) else { return }
                if window.firstResponder !== self {
                    self.taking = true
                    window.makeFirstResponder(self)
                    self.taking = false
                }
                // Back from a Quick Look the keyboard opened, which had taken the keys.
                if !window.isKeyWindow { window.makeKey() }
            }
            setAccessibilityElement(false)
        }

        override func becomeFirstResponder() -> Bool {
            guard acceptsFirstResponder else { return false }
            say(true)
            return true
        }

        override func resignFirstResponder() -> Bool {
            say(false)
            return true
        }

        override func keyDown(with event: NSEvent) {
            // Tab and ⇧Tab move on, as from any control (with keyboard navigation on).
            if event.keyCode == 48 {
                if event.modifierFlags.contains(.shift) {
                    window?.selectPreviousKeyView(self)
                } else {
                    window?.selectNextKeyView(self)
                }
                return
            }
            let shift = event.modifierFlags.contains(.shift)
            let key: TimelineKey?
            switch event.keyCode {
            case 126: key = shift ? .extendUp : .up
            case 125: key = shift ? .extendDown : .down
            case 36, 76: key = .open // Return, Enter
            case 49: key = .look // Space
            case 53: key = .close // Escape
            case 116: key = .pageUp
            case 121: key = .pageDown
            case 115: key = .home
            case 119: key = .end
            default: key = nil
            }
            // Only the bare key (⇧ only with ↑/↓): ⌘↑ and the like are the menus' and the system's;
            // but ⌘↑ on a reply goes to the message it quotes (ADR-028 R-9).
            let held = event.modifierFlags.intersection([.command, .option, .control, .shift])
            if event.keyCode == 126, held == .command, onKey?(.quoted) == true { return }
            let bare = event.modifierFlags.intersection([.command, .option, .control]).isEmpty
            if let key, bare, onKey?(key) == true { return }
            super.keyDown(with: event)
        }
    }
}

/// A key the timeline acts on.
private enum TimelineKey {
    /// ⇧↑ and ⇧↓ add the message above or below to the selection (v0.4.1); `quoted`: ⌘↑ on a
    /// reply, to the message it quotes (ADR-028 R-9).
    case up, down, extendUp, extendDown, open, look, close, quoted
    /// Page Up, Page Down, Home and End: the timeline scrolled by a page, or to its start or end.
    case pageUp, pageDown, home, end
}

/// Says when the person scrolls the timeline by hand, from their own input, never from a scroll
/// the app asks for: a wheel or trackpad step over it, up or down, and a live
/// scroll of its scroll view (the scroller dragged, a trackpad's gesture) starting and ending.
/// A classic mouse wheel's steps post no live scroll, so the wheel is read from its events.
private struct LiveScroll: NSViewRepresentable {
    let began: () -> Void
    let ended: (Bool) -> Void

    func makeNSView(context: Context) -> Probe {
        let probe = Probe()
        updateNSView(probe, context: context)
        return probe
    }

    func updateNSView(_ probe: Probe, context: Context) {
        probe.began = began
        probe.ended = ended
    }

    final class Probe: NSView {
        var began: (() -> Void)?
        var ended: ((Bool) -> Void)?
        private var watched: [NSObjectProtocol] = []
        private var wheel: Any?

        deinit {
            if let wheel { NSEvent.removeMonitor(wheel) }
        }

        override func hitTest(_ point: NSPoint) -> NSView? { nil }

        // AppKit can finish a gesture before SwiftUI publishes the scrolled rows. Decide
        // from the native viewport now, not the previous set of visible message IDs.
        private func finishScroll() {
            guard let scroll = enclosingScrollView, let document = scroll.documentView else { return }
            let visible = scroll.documentVisibleRect
            let atBottom = document.isFlipped
                ? visible.maxY >= document.bounds.maxY - 1
                : visible.minY <= document.bounds.minY + 1
            ended?(atBottom)
        }

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            watched.forEach(NotificationCenter.default.removeObserver)
            watched = []
            if let wheel { NSEvent.removeMonitor(wheel) }
            wheel = nil
            guard window != nil, let scroll = enclosingScrollView else { return }
            // A wheel or trackpad step over the timeline: up (content moving down, a positive
            // scrolling delta) takes it away from the newest line; down may bring it back.
            wheel = NSEvent.addLocalMonitorForEvents(matching: .scrollWheel) { [weak self, weak scroll] event in
                guard let self, let scroll, event.window === self.window,
                      scroll.bounds.contains(scroll.convert(event.locationInWindow, from: nil)) else {
                    return event
                }
                if event.scrollingDeltaY > 0 {
                    self.began?()
                } else if event.scrollingDeltaY < 0 {
                    // A classic wheel may not send a live-scroll end. Let AppKit apply the step.
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) { [weak self] in
                        self?.finishScroll()
                    }
                }
                return event
            }
            let center = NotificationCenter.default
            watched.append(center.addObserver(forName: NSScrollView.willStartLiveScrollNotification,
                                              object: scroll, queue: .main) { [weak self] _ in
                self?.began?()
            })
            watched.append(center.addObserver(forName: NSScrollView.didEndLiveScrollNotification,
                                              object: scroll, queue: .main) { [weak self] _ in
                self?.finishScroll()
            })
            setAccessibilityElement(false)
        }
    }
}

/// Native selectable text can consume a drag before SwiftUI's ancestor gesture sees it.
/// Observe that same input without intercepting text selection; a completed cross-row drag
/// selects the message range after AppKit finishes delivering its mouse-up event.
private struct CrossRowDrag: NSViewRepresentable {
    let completed: (CGPoint, CGPoint) -> Void

    func makeNSView(context: Context) -> Probe {
        let probe = Probe()
        probe.completed = completed
        return probe
    }

    func updateNSView(_ probe: Probe, context: Context) { probe.completed = completed }

    static func dismantleNSView(_ probe: Probe, coordinator: ()) { probe.retire() }

    final class Probe: NSView {
        var completed: ((CGPoint, CGPoint) -> Void)?
        private var monitor: Any?
        private var start: CGPoint?
        private var moved = false
        private var generation = UUID()
        override var isFlipped: Bool { true }
        override func hitTest(_ point: NSPoint) -> NSView? { nil }

        deinit { if let monitor { NSEvent.removeMonitor(monitor) } }

        func retire() {
            if let monitor { NSEvent.removeMonitor(monitor) }
            monitor = nil
            start = nil
            moved = false
            generation = UUID()
        }

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            retire()
            guard window != nil else { return }
            setAccessibilityElement(false)
            monitor = NSEvent.addLocalMonitorForEvents(matching: [.leftMouseDown, .leftMouseDragged, .leftMouseUp]) { [weak self] event in
                guard let self, event.window === self.window else { return event }
                guard let window = self.window, window.attachedSheet == nil,
                      !(window.childWindows ?? []).contains(where: \.isVisible) else {
                    self.start = nil
                    self.moved = false
                    return event
                }
                // This flipped probe fills the viewport, the same origin and downward y axis
                // as the named timeline coordinate space used by RowFrames.
                let point = self.convert(event.locationInWindow, from: nil)
                switch event.type {
                case .leftMouseDown:
                    self.start = self.bounds.contains(point) ? point : nil
                    self.moved = false
                case .leftMouseDragged:
                    if let start = self.start,
                       hypot(point.x - start.x, point.y - start.y) >= 6 { self.moved = true }
                case .leftMouseUp:
                    let start = self.start
                    let moved = self.moved
                    let generation = self.generation
                    self.start = nil
                    self.moved = false
                    if let start, moved, self.bounds.contains(point) {
                        DispatchQueue.main.async { [weak self] in
                            guard let self, self.window != nil, self.generation == generation else { return }
                            self.completed?(start, point)
                        }
                    }
                default: break
                }
                return event
            }
        }
    }
}

/// A trust offer in its room's General (v0.4.3): one line, "<fingerprint>… joined — trust?",
/// and its card, Trust or Dismiss, opened from it.
private struct OfferBanner: View {
    @ObservedObject var model: NodeModel
    let offer: OfferInfo
    @State private var open = false

    var body: some View {
        VStack(alignment: .leading, spacing: Space.s12) {
            Button { open.toggle() } label: {
                HStack(spacing: Space.s8) {
                    Circle().fill(VoxTokens.Colors.accent).frame(width: 6, height: 6)
                        .accessibilityHidden(true)
                    Text(offer.waiting)
                    Spacer()
                    Text(open ? "Hide" : "Review…").foregroundStyle(VoxTokens.Colors.accent)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityIdentifier("offer-\(offer.fingerprint.prefix(12))")
            .accessibilityLabel("trust offer: \(offer.short)… \(offer.whyWords)")
            if open {
                VStack(alignment: .leading, spacing: Space.s12) {
                    OfferCard(model: model, offer: offer)
                }
            }
        }
        .padding(.horizontal, Space.s12).padding(.vertical, Space.s8)
        .background(VoxTokens.Colors.bgRaised)
    }
}

/// The bottom of the timeline, below its last line: what "the newest line" is scrolled to.
private enum TimelineEnd {
    static let id = "timeline-end"
}

private struct RoomUnreadBar: View {
    @ObservedObject var model: NodeModel
    let room: NodeModel.Room
    @State private var helpShown = false

    var body: some View {
        VStack(alignment: .leading, spacing: Space.s4) {
            HStack(alignment: .firstTextBaseline, spacing: Space.s8) {
                Text("\(room.olderMessagesNotLoaded == false ? "Room-wide" : "Loaded messages"): \(room.addressed) addressed · \(room.new) new · \(room.coordination) coordination")
                    .secondaryText()
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .layoutPriority(-1)
                    .help("\(room.olderMessagesNotLoaded == false ? "Room-wide" : "Loaded messages"): \(room.addressed) addressed · \(room.new) new · \(room.coordination) coordination")
                    .accessibilityLabel("\(room.olderMessagesNotLoaded == false ? "Room-wide" : "Loaded messages"): \(room.addressed) addressed, \(room.new) new, \(room.coordination) coordination")
                    .accessibilityIdentifier("room-unread-summary")
                Button("Mark as Read") {
                    let target = room.id, actor = model.me, epoch = model.observationToken
                    Task {
                        guard model.acceptsObservation(epoch, actor: actor) else { return }
                        await model.markRoomRead(target)
                    }
                }
                .fixedSize()
                .disabled(model.progress(of: "mark-room-read") != nil || model.ended != nil)
                .help("Mark all received messages from other members in \(room.name) as read, including other tags, thread replies and history outside this page. Does not answer Session requests or accept trust offers. ⇧⌘U")
                .accessibilityLabel("Mark all received messages in \(room.name) as read")
                .accessibilityIdentifier("room-mark-read")
                Button { helpShown = true } label: { Image(systemName: "info.circle") }
                    .buttonStyle(.borderless)
                    .help("About unread and history")
                    .accessibilityLabel("About unread and history")
                    .accessibilityIdentifier("room-unread-help")
                    .popover(isPresented: $helpShown) {
                        ScrollView {
                            VStack(alignment: .leading, spacing: Space.s4) {
                                Text("@ means unread messages addressed to you. @! means urgent addressed messages or a waiting Session request. The sidebar counts addressed and new messages; when there are none, it counts waiting requests and trust offers. Coordination is counted separately.")
                                Text("Mark as Read covers this whole room, including other tags, thread replies and received history outside this page. It does not answer requests or accept trust offers; that attention can remain.")
                                Text("To read instead, scroll up or use History → Load older history. It reads cached older messages first, then explicitly requests peer history when needed. End returns to the newest cached messages; Load newest history requests peer history. Use Tags → All messages and open thread replies to reach filtered content.")
                                if room.unreadScanLimited {
                                    Text("Unread counts cover the newest 1,000 rows only. Older activity has not been counted.")
                                }
                            }
                            .secondaryText()
                            .fixedSize(horizontal: false, vertical: true)
                            .textSelection(.enabled)
                            .padding(Space.s12)
                        }
                        .frame(width: 360, height: 240)
                        .panelSurface()
                    }
            }
            if room.waiting > 0 || room.offered > 0 {
                Text("Separate attention: \(room.waiting) waiting Session requests · \(room.offered) trust offers")
                    .secondaryText()
            }
        }
        .voxFont(VoxTokens.Fonts.appSmall)
        .voxPadding(.horizontal, Space.s12)
        .voxPadding(.vertical, Space.s8)
    }
}

/// Coalesces layout measurements without publishing state during SwiftUI's layout pass.
private final class TimelineMeasurements: ObservableObject {
    private(set) var pendingFrames: [String: CGRect]?
    private var pending: (() -> Void)?
    private var scheduled = false
    private var resized = false
    var followedRows = false

    func enqueue(frames: [String: CGRect], resized: Bool = false,
                 apply: @escaping ([String: CGRect], Bool) -> Void) {
        pendingFrames = frames
        self.resized = self.resized || resized
        pending = { [weak self] in
            guard let self else { return }
            let resized = self.resized
            self.resized = false
            apply(frames, resized)
        }
        guard !scheduled else { return }
        scheduled = true
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            let apply = self.pending
            self.pending = nil
            self.pendingFrames = nil
            self.scheduled = false
            apply?()
        }
    }

    func cancel() {
        pending = nil
        pendingFrames = nil
        resized = false
        followedRows = false
    }
}

/// The room on screen: its timeline and a field to post, with its members beside it.
private struct RoomTimelineView: View {
    /// The conversation's text size, for its spacing (L-1a): this view sets it on the timeline and
    /// the composer, so it reads it from Theme rather than from its own environment.
    private var scale: Double { Theme.scale }
    @ObservedObject var model: NodeModel
    let room: String
    @State private var draft = ""
    @State private var draftRevision = UUID()
    @State private var urgencyRevision = UUID()
    /// Whether the composer has the keyboard: ⇧↩ adds a line only then (P19).
    @FocusState private var composing: Bool
    @StateObject private var window = WindowSeen()
    /// A file dropped, pasted or chosen, waiting for its To: and note.
    @State private var attaching: Attaching?
    /// The pulled copy Quick Look shows.
    @State private var looking: URL?
    /// Whether the keyboard opened it, so the keyboard goes back to the timeline when it closes.
    @State private var lookFromKeys = false
    /// Escape and Space while Quick Look shows, wherever the keys go: the preview's own window
    /// takes them, and would keep them (WCAG 2.1.2).
    @State private var previewKeys: Any?

    /// What the composer posts is addressed to, and whether it is urgent (M-15).
    @State private var to: Set<String> = []
    @State private var urgent = false
    /// A send under way: Return again does nothing until it is answered (D11).
    @State private var sending = false
    /// The rows inside the visible part of the timeline, as last measured.
    @State private var inView: Set<String> = []
    @State private var olderVisible = false
    /// The newest message when the messages last changed: if it was in view, the timeline follows
    /// the next one; scrolled up to read, it stays (as the TUI does, V210-82).
    @State private var newest: String?
    /// What is shown just changed, and has not been scrolled to its newest line yet.
    @State private var opened = false
    /// Whether the timeline keeps its newest line in view: from when it opens until the person
    /// scrolls away by hand, or moves the selection off the newest line with ↑/↓ or a quote; again
    /// once they are back at it. A state, not judged from the last measure: the newest line also
    /// leaves the view when nobody scrolled, as the room's lines land in steps after it appears
    /// (⌘J), rows above it grow, or the composer grows and the timeline shrinks (To:, a draft).
    @State private var following = true
    /// A scroll back to the newest line asked for and not yet made.
    @State private var keeping = false
    /// Whether the keyboard is on the timeline (WCAG 2.1.1): ↑/↓ move the selection, Return
    /// opens the selected message's first action, Space Quick Looks its pulled file.
    @State private var timelineFocused = false
    /// Each drawn row's frame in the timeline, for a drag across rows.
    @State private var rowFrames: [String: CGRect] = [:]
    @StateObject private var measurements = TimelineMeasurements()
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    /// The inspector's width: the one last dragged to, kept across launches (Columns).
    @State private var inspectorWidth = Columns.width(.inspector)
    @State private var roomActivityShown = false

    @ViewBuilder private func timelineRows() -> some View {
        let items = model.timelineItems
        let days = TimelineTime.dividers(items)
        if model.showingSession && model.sessionReloadNeeded {
            Button("Reload newest activity") {
                Task { await model.readNewestTimeline() }
            }
            .accessibilityIdentifier("session-reload-newest")
        }
        if model.showingSession && model.sessionHistoryRecoveryAvailable {
            Button("Recover older Session history from author") {
                Task { await model.requestOlderSessionHistory() }
            }
            .disabled(model.sessionHistoryWorking || model.sessionGapWorking)
            .accessibilityIdentifier("session-history-recover")
        }
        if model.showingSession, let status = model.sessionHistoryStatus {
            Text("\(status.phase): \(status.detail)")
                .font(.caption).foregroundStyle(.secondary)
                .accessibilityIdentifier("session-history-outcome")
            if status.request != nil, ["more", "paused", "unavailable"].contains(status.phase) {
                Button("Resume saved activity recovery") {
                    Task { await model.requestOlderSessionHistory(action: "resume") }
                }
                .disabled(model.sessionHistoryWorking || model.sessionGapWorking)
                .accessibilityIdentifier("session-history-resume")
            }
            if status.request != nil,
               ["preparing", "pending", "more", "paused", "unavailable"].contains(status.phase) {
                Button("Cancel saved activity recovery") {
                    Task { await model.requestOlderSessionHistory(action: "cancel") }
                }
                .disabled(model.sessionHistoryControlSending || model.sessionGapWorking)
                .accessibilityIdentifier("session-history-cancel")
            }
        }
        if model.showingSession, let action = model.sessionGapActionTitle {
            Button(action) { Task { await model.actOnSessionGap(acknowledge: false) } }
                .disabled(model.sessionGapWorking || model.sessionHistoryWorking)
                .accessibilityIdentifier("session-gap-recover")
        }
        if model.showingSession && model.sessionGapAcknowledgementAvailable {
            Button("Acknowledge unresolved older Session history") {
                Task { await model.actOnSessionGap(acknowledge: true) }
            }
            .help("Ends only the recovery obligation; does not recover records, settle receipts or keys, or establish complete older coverage.")
            .disabled(model.sessionGapWorking || model.sessionHistoryWorking)
            .accessibilityIdentifier("session-gap-acknowledge")
        }
        if !model.showingSession && model.roomReloadNeeded {
            Button("Reload newest messages") {
                Task { await model.readNewestTimeline() }
            }
            .accessibilityIdentifier("room-reload-newest")
        }
        ForEach(items) { item in
            // A new day starts above the first line that falls on it.
            if let day = days[item.id] {
                DayDivider(key: day, words: TimelineTime.dayWords(item.millis))
            }
            // What was unread as the room came on screen starts here.
            if let id = item.message?.id, id == model.unreadFrom {
                UnreadDivider(count: model.unreadCount)
            }
            if let message = item.message {
                MessageRow(model: model, message: message, me: model.me,
                           quote: model.quote(of: message),
                           jump: { model.jumpTo = $0 },
                           readBy: model.readBy[message.id] ?? [],
                           whereabouts: model.whereabouts[message.id],
                           pulledBy: model.pulledBy[message.id] ?? [],
                           pulled: model.pulled[message.id]) { looking = $0 }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .voxPadding(Space.s4)
                    .selectable(model.selectedMessages.contains(message.id),
                                focused: timelineFocused
                                    && model.selectedMessage == message.id) {
                        clicked(message.id)
                    }
                    .reportsFrame(of: message.id)
                    .id(message.id)
            } else if let notice = item.notice {
                // What was done to the room: a line among the
                // messages, not one of them (ADR-028 R-1, R-7).
                VStack(alignment: .leading, spacing: Space.s4) {
                    Text(notice).secondaryText().italic()
                        .accessibilityIdentifier(item.id)
                    if let command = item.command {
                        HStack(spacing: Space.s8) {
                            Text(command).font(.system(.body, design: .monospaced))
                                .textSelection(.enabled)
                                .accessibilityIdentifier("\(item.id)-command")
                            Button("Copy") {
                                NSPasteboard.general.clearContents()
                                NSPasteboard.general.setString(command, forType: .string)
                            }
                            .accessibilityLabel("Copy the command")
                            .accessibilityIdentifier("\(item.id)-copy")
                        }
                    }
                    if item.loadsOlder {
                        if model.readingOlderTimeline {
                            ProgressView("Loading earlier entries…").controlSize(.small)
                        }
                        Button("Show older entries") {
                            Task { await model.readOlderTimeline() }
                        }
                        .disabled(model.readingOlderTimeline)
                        .accessibilityIdentifier("\(item.id)-load")
                    }
                }
                .voxPadding(.horizontal, Space.s4)
                .reportsFrame(of: item.id)
                .id(item.id)
            } else if let entry = item.entry, let session = model.shownSession,
                      let room = model.roomOnScreen {
                SessionEntryRow(model: model, room: room, session: session,
                                entry: entry) { looking = $0 }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    // Selected like a message: ↑/↓ reach it (P14).
                    .selectable(model.selectedMessages.contains(item.id),
                                focused: timelineFocused
                                    && model.selectedMessage == item.id) {
                        clicked(item.id)
                    }
                    .accessibilityIdentifier(entry.request == nil
                        ? "entry-row-\(entry.id)" : "request-row-\(entry.id)")
                    .reportsFrame(of: item.id)
                    .id(item.id)
            }
        }
    }

    var body: some View {
        // The timeline and the inspector, with a divider the person drags; the inspector's width is
        // remembered (Columns), and it can be hidden (View > Hide Inspector). Its width is the one
        // dragged to, not HSplitView's: that gave the inspector its maximum and ignored the width
        // kept from last time.
        HStack(spacing: 0) {
            VStack(spacing: 0) {
                // The interactive tab row belongs to the content, outside title-bar dragging.
                RoomTabs(model: model, room: room)
                    // Keep the OS window/Window menu named; interactive tabs stay in content.
                    .navigationTitle(model.roomName(room))
                    .navigationSubtitle("")
                Divider()
                if !model.showingSession, let summary = model.rooms.first(where: { $0.id == room }) {
                    RoomUnreadBar(model: model, room: summary)
                    Hairline()
                }
                if !model.roomServices.isEmpty || model.roomServicesNext != nil {
                    ScrollView(.horizontal, showsIndicators: false) {
                        HStack(spacing: Space.s8) {
                            ForEach(model.roomServices, id: \.address) { service in
                                let selected = model.selectedService?.address == service.address
                                // A button, so a click anywhere on the card selects it, as AppKit
                                // takes clicks, and VoiceOver can press it; a tap gesture on it
                                // (with or without a shape) let clicks through unanswered.
                                Button { model.selectedService = service } label: {
                                    ServiceCard(service: service)
                                        .selectionMark(selected)
                                        .contentShape(Rectangle())
                                }
                                .buttonStyle(.plain)
                                .accessibilityIdentifier("service-\(service.address)")
                                .accessibilityLabel("service \(service.address), shared by \(service.by), \(service.kind)")
                                .accessibilityAddTraits(selected ? .isSelected : [])
                            }
                        }
                        .voxPadding(Space.s8)
                    }
                    Hairline()
                }
                if !model.roomServices.isEmpty || model.roomServicesNext != nil {
                    HStack {
                        Button("First Services") { Task { await model.readGovernancePages(first: true) } }
                        if model.roomServicesNext != nil {
                            Button("Next Services") { Task { await model.readGovernancePages(nextServices: true) } }
                        }
                    }.voxPadding(.horizontal, Space.s12)
                }
                HStack(spacing: Space.s8) {
                    Text(model.timelineTitle)
                        .secondaryText()
                        .lineLimit(1).truncationMode(.middle)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .layoutPriority(-1)
                        .help(model.timelineTitle)
                        .accessibilityLabel(model.timelineTitle)
                        .accessibilityIdentifier("timeline-title")
                    Button("Room Activity") { roomActivityShown = true }
                        .fixedSize()
                        .accessibilityIdentifier("room-activity-open")
                        .popover(isPresented: $roomActivityShown) {
                            VStack(alignment: .leading, spacing: Space.s8) {
                                ScrollView {
                                    VStack(alignment: .leading, spacing: Space.s4) {
                                        ForEach(model.notices, id: \.id) { notice in
                                            Text("\(notice.authorName.isEmpty ? String(notice.author.prefix(12)) : notice.authorName) \(notice.what)")
                                                .textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading)
                                        }
                                    }
                                }.frame(maxHeight: 180)
                                HStack {
                                    Button("Latest Activity") { Task { await model.readGovernancePages(first: true) } }
                                    if model.noticesBefore != nil {
                                        Button("Older Activity") { Task { await model.readGovernancePages(olderNotices: true) } }
                                    }
                                }
                            }
                            .padding(Space.s12).frame(width: 360)
                            .panelSurface()
                        }
                    if !model.showingSession {
                        Menu("History") {
                            Button("Load older history") { Task { await model.requestOlderHistory() } }
                                .disabled(model.roomHistoryBusy || model.roomHistoryCanResume)
                                .accessibilityIdentifier("room-history-older")
                                .help("Read cached older messages first; request older peer history when needed. Only messages actually shown in the foreground are automatically acknowledged.")
                            Button("Load newest history") { Task { await model.requestNewestHistory() } }
                                .disabled(model.roomHistoryBusy || model.roomHistoryCanResume)
                                .accessibilityIdentifier("room-history-newest")
                                .help("Request the newest history from peers. Press End in the timeline to return to its newest cached messages.")
                            if model.roomHistoryCanResume {
                                Button("Resume") { Task { await model.resumeRoomHistory() } }
                                    .disabled(model.roomHistorySending)
                                    .accessibilityIdentifier("room-history-resume")
                            }
                            if model.roomHistoryCanCancel {
                                Button("Cancel") { Task { await model.cancelRoomHistory() } }
                                    .disabled(model.roomHistorySending)
                                    .accessibilityIdentifier("room-history-cancel")
                            }
                        }
                        .fixedSize()
                        .accessibilityIdentifier("room-history-menu")
                    }
                }
                .voxPadding(.horizontal, Space.s12).voxPadding(.vertical, Space.s4)
                if let failure = model.governancePageError {
                    StateMark(kind: .danger, words: failure)
                    Button("Reload Services and Activity") { Task { await model.readGovernancePages(first: true) } }
                }
                if !model.showingSession {
                    VStack(alignment: .leading, spacing: Space.s4) {
                        if let room = model.rooms.first(where: { $0.id == model.roomOnScreen }),
                           room.olderMessagesNotLoaded == true {
                            HStack {
                                Text("Older messages not loaded").secondaryText()
                                Button("Load older history") { Task { await model.requestOlderHistory() } }
                                    .disabled(model.roomHistoryBusy || model.roomHistoryCanResume)
                            }
                        }
                        if model.roomHistoryBusy { ProgressView("Loading requested history…").controlSize(.small) }
                        if let state = model.roomHistoryStatus {
                            Text(state.detail).secondaryText()
                                .accessibilityIdentifier("room-history-status")
                        }
                        if let error = model.roomHistoryError {
                            Text(error).secondaryText()
                            Button("Check history request") { Task { await model.checkRoomHistory() } }
                                .disabled(model.roomHistorySending)
                        }
                    }.voxPadding(.horizontal, Space.s12)
                }
                if let header = model.sessionHeader {
                    Text(header)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .voxPadding(.horizontal, Space.s12).voxPadding(.top, Space.s4)
                        .accessibilityIdentifier("session-header")
                }
                if let pause = model.sessionPauseWords {
                    Text(pause).secondaryText()
                        .fixedSize(horizontal: false, vertical: true)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .voxPadding(.horizontal, Space.s12).voxPadding(.top, Space.s4)
                        .accessibilityIdentifier("session-pause-status")
                }
                if model.showsSessionAttention {
                    SessionAttentionView(model: model)
                        .voxPadding(.horizontal, Space.s12).voxPadding(.top, Space.s4)
                }
                Group {
                    GeometryReader { viewport in
                        ScrollViewReader { scroller in
                            // A scroll view of its own, not a List: a List's rows are cells whose frames
                            // do not measure in this coordinate space, so what is in view could not be
                            // told.
                            ScrollView {
                                // Session windows are bounded. Lay them out eagerly so selectable
                                // text does not participate in lazy prefetch.
                                Group {
                                    if model.showingSession {
                                        VStack(alignment: .leading, spacing: Space.s12 * scale) { timelineRows() }
                                    } else {
                                        LazyVStack(alignment: .leading, spacing: Space.s12 * scale) { timelineRows() }
                                    }
                                }
                                .voxPadding(Space.s12)
                                // A drag from one message to another selects them and those
                                // between (v0.4.1); a drag inside one message selects its words.
                                .simultaneousGesture(
                                    DragGesture(minimumDistance: 6, coordinateSpace: .named("timeline"))
                                        .onChanged { drag in dragged(from: drag.startLocation, to: drag.location) }
                                        .onEnded { drag in
                                            if dragged(from: drag.startLocation, to: drag.location) {
                                                // The keyboard takes it, so ⌘C copies the rows.
                                                NotificationCenter.default.post(name: .voxFocusTimeline,
                                                                                object: nil)
                                            }
                                        })
                                // The end of the timeline, after the lazy rows: always laid out,
                                // so a scroll to it reaches the bottom however the rows above were
                                // estimated (a scroll to the newest lazy row could stop short of
                                // it, the newest line never in view, never read).
                                Color.clear.frame(height: 1).id(TimelineEnd.id)
                                    // The person scrolling by hand: the timeline follows again
                                    // only if they end at its newest line.
                                    .background(LiveScroll(began: {
                                        following = false
                                        readLog.debug("follow in \(room, privacy: .public): following false, why: scrolled by hand")
                                    }, ended: { atBottom in
                                        following = atBottom && !model.hasNewerTimeline
                                        readLog.debug("follow in \(room, privacy: .public): following \(following), why: scroll by hand ended")
                                    }))
                            }
                            .coordinateSpace(name: "timeline")
                            .background(CrossRowDrag(completed: { start, end in
                                if dragged(from: start, to: end) {
                                    NotificationCenter.default.post(name: .voxFocusTimeline, object: nil)
                                }
                            }))
                            // A scroll view of its own for each destination (General, All, each
                            // Session): one kept across a switch kept its offset, and from far
                            // down a long Session, General's few rows lay above it and none was
                            // drawn, so nothing could be seen or read until the person scrolled
                            // (the final RC's walkthrough, on a display shorter than before).
                            .id(model.showing)
                            // **Operable from the keyboard** (WCAG 2.1.1, 2.4.7): see
                            // `TimelineKeys`. The focused row is outlined by `selectable`.
                            .background(TimelineKeys(focused: $timelineFocused, key: { key in
                                switch key {
                                case .up: return move(.up, scroller)
                                case .down: return move(.down, scroller)
                                case .extendUp: return move(.up, scroller, extending: true)
                                case .extendDown: return move(.down, scroller, extending: true)
                                case .open: return openSelected()
                                case .look: return toggleLook()
                                case .close: return closeLook()
                                case .pageUp, .pageDown, .home, .end:
                                    return page(key, scroller)
                                case .quoted:
                                    guard let quoted = selected.flatMap({ model.quote(of: $0) }) else {
                                        return false
                                    }
                                    model.jumpTo = quoted.id
                                    return true
                                }
                            }, copied: {
                                model.selectedMessages.isEmpty ? nil : model.copiedLines
                            }))
                            // A quote clicked, or ⌘↑ on a reply: the message it quotes, scrolled to
                            // and selected (ADR-028 R-9). One this room does not hold stays where
                            // it is.
                            .onChange(of: model.jumpTo) { id in
                                guard let id else { return }
                                model.jumpTo = nil
                                guard model.byID[id] != nil else { return }
                                select(id)
                                following = id == model.followItem
                                withAnimation(Theme.motion(reduced: reduceMotion)) {
                                    scroller.scrollTo(id, anchor: .center)
                                }
                                NotificationCenter.default.post(name: .voxFocusTimeline, object: nil)
                            }
                            .onReceive(NotificationCenter.default.publisher(for: .voxFocusTimeline)) { _ in
                                // Taken: the newest row, when none was selected: a message, or in a
                                // Session its newest entry (P14).
                                if model.selectedMessage == nil,
                                   let last = model.timelineItems.last(where: { $0.message != nil || $0.entry != nil }) {
                                    select(last.id)
                                    scroller.scrollTo(last.id)
                                }
                            }
                            .onPreferenceChange(RowFrames.self) { frames in
                                guard frames != rowFrames || measurements.pendingFrames != nil else { return }
                                let size = viewport.size
                                let showing = model.showing
                                measurements.enqueue(frames: frames) { frames, resized in
                                    guard model.showing == showing else { return }
                                    if resized { measurements.followedRows = false }
                                    applyMeasurements(frames, size, scroller, resized ? "viewport" : "rows")
                                }
                            }
                            // Size changes also affect visibility even when row frames do not change.
                            .onChange(of: viewport.size) { size in
                                let frames = measurements.pendingFrames ?? rowFrames
                                let showing = model.showing
                                measurements.enqueue(frames: frames, resized: true) { frames, resized in
                                    guard model.showing == showing else { return }
                                    if resized { measurements.followedRows = false }
                                    applyMeasurements(frames, size, scroller, "viewport")
                                }
                            }
                            // A room opens at its newest message: loaded before the view
                            // appeared, its count never changed and it stayed at the top, so the
                            // newest rows were never in view, and never read.
                            .onAppear {
                                if model.followItem != nil {
                                    scroller.scrollTo(TimelineEnd.id, anchor: .bottom)
                                }
                                newest = model.followItem
                                opened = model.showsSessionToRead
                                following = true
                                // Again once the rows are laid out: a scroll asked for in the
                                // same pass as the rows it scrolls to can do nothing.
                                DispatchQueue.main.async { openAtNewest(scroller) }
                            }
                            // A request ⌘J or a notification landed on, centred once its
                            // Session's entries are drawn (P1).
                            .onChange(of: model.selectedRequest) { ref in centre(ref, scroller) }
                            .onChange(of: model.sessionEntries.count) { _ in
                                centre(model.selectedRequest, scroller)
                            }
                            .onChange(of: model.selectedEarlierRequest) { _ in
                                centre(model.selectedRequest, scroller)
                            }
                            // What is shown changed (General, All, a Session): it opens at its
                            // newest line, or, a Session with a request waiting, at that request,
                            // centred, so going to an approval shows it (P7).
                            .onChange(of: model.showing) { _ in
                                measurements.cancel()
                                model.threadRootsVisible(in: room, ids: [])
                                olderVisible = false
                                // The rows of what is now shown are laid out after this change,
                                // so the scroll waits for the next turn of the main loop: asked
                                // for at once, it could land before them and do nothing, leaving
                                // the view short of the newest line, which was then neither read
                                // nor followed (the merged build's walkthrough, D18-UNSEEN).
                                // A Session's lines are read after it is chosen: it is opened
                                // again at its newest once they land.
                                opened = model.showsSessionToRead
                                newest = model.followItem
                                following = true
                                DispatchQueue.main.async {
                                    openAtNewest(scroller)
                                    newest = model.followItem
                                }
                            }
                            // Each new line followed while the newest was in view: by the last
                            // real line's identity and the count (a Session's note, kept at the
                            // end, is not a line to follow), so a Session follows its output
                            // as General follows its messages.
                            .onChange(of: model.followSignature) { _ in
                                measurements.followedRows = false
                                keepNewest(scroller, viewport.size.height, "lines")
                                // A request gone to (⌘J, a notification) stays where it was
                                // centred: new output does not scroll it away (P1, P7).
                                if model.selectedRequest != nil, !opened {
                                    newest = model.followItem
                                    return
                                }
                                if opened, !model.showsSessionToRead {
                                    opened = false
                                    openAtNewest(scroller)
                                } else {
                                    let follows = following || newest == nil
                                    readLog.debug("follow in \(room, privacy: .public) on lines: following \(follows), newest \(newest ?? "none", privacy: .public) in view? \(inView.contains(newest ?? "")), rows \(inView.count)")
                                    if follows, let last = model.followItem {
                                        scroller.scrollTo(TimelineEnd.id, anchor: .bottom)
                                        // Again once the new rows are laid out: a room opened
                                        // with ⌘J gets its messages after it appears, and a
                                        // scroll asked for in the pass that brings them can
                                        // do nothing (as on a change of what is shown).
                                        DispatchQueue.main.async {
                                            if model.followItem == last {
                                                scroller.scrollTo(TimelineEnd.id, anchor: .bottom)
                                            }
                                        }
                                    }
                                }
                                newest = model.followItem
                            }
                        }
                    }
                    .frame(minHeight: 120)
                    .background(WindowReader(seen: window))
                    .onChange(of: following) { value in model.timelineFollowingNewest = value }
                    .onChange(of: model.timelineFollowingNewest) { value in following = value }
                    .onChange(of: window.seen) { _ in markSeen() }
                    .onChange(of: model.readMarkRevision) { _ in markSeen() }
                    .onChange(of: model.showing) { _ in updateLooking() }
                    .onDisappear {
                        measurements.cancel()
                        model.threadRootsVisible(in: room, ids: [])
                        if model.lookingAt == room { model.lookingAt = nil }
                    }
                    // A row whose body has just arrived is read now, even if its frame is
                    // unchanged (no new measure to trigger it).
                    .onChange(of: model.messages) { _ in markSeen() }
                    // A file dropped on the timeline, or pasted into it, is attached (M-24, F-1).
                    .onDrop(of: [.fileURL], isTargeted: nil) { providers in
                        let context = model.roomPostContext
                        return firstFile(in: providers) {
                            guard model.roomPostContext == context else { return }
                            tokenizeDraft(finish: true)
                            attaching = Attaching(url: $0)
                        }
                    }
                    .onPasteCommand(of: [.fileURL]) { providers in
                        let context = model.roomPostContext
                        _ = firstFile(in: providers) {
                            guard model.roomPostContext == context else { return }
                            tokenizeDraft(finish: true)
                            attaching = Attaching(url: $0)
                        }
                    }
                    .accessibilityIdentifier("timeline")
                    .accessibilityLabel("Timeline")
                    .quickLookPreview($looking)
                    .onChange(of: looking) { url in
                        if let previewKeys { NSEvent.removeMonitor(previewKeys) }
                        previewKeys = nil
                        if url != nil {
                            let shown = $looking
                            previewKeys = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { event in
                                let bare = event.modifierFlags
                                    .intersection([.command, .option, .control, .shift]).isEmpty
                                guard bare, event.keyCode == 53 || event.keyCode == 49 else { return event }
                                // Space is a space wherever text is being typed.
                                if event.keyCode == 49,
                                   (event.window?.firstResponder as? NSTextView)?.isEditable == true {
                                    return event
                                }
                                shown.wrappedValue = nil
                                return nil
                            }
                        } else {
                            // Closed for certain: a preview closed while it is still opening (Escape
                            // a moment after Return or Space) can stay on screen with nothing left
                            // to close it, and the keys trapped behind it; so again once its
                            // opening is over.
                            closePreviewPanel()
                            DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) {
                                if looking == nil { closePreviewPanel() }
                            }
                        }
                        if url == nil, lookFromKeys {
                            lookFromKeys = false
                            DispatchQueue.main.async {
                                NotificationCenter.default.post(name: .voxFocusTimeline, object: nil)
                            }
                        }
                    }
                    .onDisappear {
                        if let previewKeys { NSEvent.removeMonitor(previewKeys) }
                        previewKeys = nil
                    }
                }
                .conversationScale(Theme.scale)
                // A Session has no room composer (CL-1): the room's composer never speaks into
                // a Session. An open one's own composer is for a member with drive only (CL-3).
                if !model.showingSession {
                    // Who here cannot read this node, or be read by it, and why: reading needs
                    // trust both ways (ADR-028 R-5), which a newcomer is not told anywhere else.
                    TrustBanner(model: model)
                    composer
                        .conversationScale(Theme.scale)
                } else if let s = model.shownSession, s.canDrive, s.open, let room = model.roomOnScreen {
                    Hairline()
                    // One composer per Session: a draft for one never shows in another (D12).
                    SessionComposer(model: model, room: room, session: s)
                        .id("\(room)/\(s.nodeFingerprint)/\(s.sessionId)")
                        .conversationScale(Theme.scale)
                }
            }
            // At least wide enough for the slim composer and its visible Send action.
            .frame(minWidth: Theme.scaled(400), maxWidth: .infinity)
            if model.inspectorShown {
                ColumnDivider(width: $inspectorWidth, side: .inspector)
                VStack(spacing: 0) {
                    HStack {
                        Text("Inspector").eyebrow().secondaryText()
                        Spacer()
                        Button {
                            inspectorWidth = max(Columns.Side.inspector.min, inspectorWidth - Space.s4)
                            Columns.remember(.inspector, inspectorWidth)
                        } label: { Image(systemName: "arrow.right.to.line") }
                        .disabled(inspectorWidth <= Columns.Side.inspector.min)
                        .help("Narrow Inspector")
                        .accessibilityLabel("Narrow Inspector")
                        .accessibilityIdentifier("inspector-narrow")
                        Button {
                            inspectorWidth = min(Columns.Side.inspector.max, inspectorWidth + Space.s4)
                            Columns.remember(.inspector, inspectorWidth)
                        } label: { Image(systemName: "arrow.left.to.line") }
                        .disabled(inspectorWidth >= Columns.Side.inspector.max)
                        .help("Widen Inspector")
                        .accessibilityLabel("Widen Inspector")
                        .accessibilityIdentifier("inspector-widen")
                    }
                    .buttonStyle(.borderless)
                    .padding(.horizontal, Space.s12).padding(.vertical, Space.s4)
                    if model.openThread != nil {
                        ThreadPanel(model: model, room: room, look: { looking = $0 })
                    } else {
                        Inspector(model: model, room: room)
                    }
                }
                    .raisedSurface()
                    .frame(width: inspectorWidth)
            }
        }
        // On the room, not its timeline: ⌘O, ⌘↩ and a file from the Finder Services item work
        // wherever the room's focus is.
        .sheet(item: $attaching) { file in
            // The composer's To: and Urgent go with the file (F-1, D11).
            AttachSheet(model: model, file: file, to: to, urgent: urgent) { attaching = nil }
                .textSelection(.enabled)
                .panelSurface()
        }
        .onChange(of: model.attachAsked) { _ in
            // After the update, not inside it: a modal panel run from within a view update did
            // not open (⌘O, seen in the QE pass). The room's sheet only while the room is shown.
            guard !model.showingSession else { return }
            let context = model.roomPostContext
            DispatchQueue.main.async {
                guard model.roomPostContext == context else { return }
                tokenizeDraft(finish: true)
                if let url = chooseFile() { attaching = Attaching(url: url) }
            }
        }
        // Only while the room's own composer is on screen: never a General draft sent while a
        // Session is shown (D2).
        .onChange(of: model.urgentAsked) { _ in if !model.showingSession { send(urgent: true) } }
        // The room's draft, To: and Urgent are kept while the app runs, as the room was left
        // (D12); in memory only.
        .onAppear {
            let kept = model.roomDrafts[room] ?? RoomDraft()
            draft = kept.text
            draftRevision = kept.textRevision
            to = kept.to
            urgent = kept.urgent
            urgencyRevision = kept.urgencyRevision
            model.roomDrafts[room] = kept
        }
        .onChange(of: to) { model.roomDrafts[room, default: RoomDraft()].to = $0 }
        // A previous view may have sent this draft before leaving and returning. Reflect its
        // accepted clear only while this view still holds that revision, never a later edit.
        .onChange(of: model.roomDrafts[room]?.text) { value in
            if model.roomDrafts[room]?.textRevision == draftRevision { draft = value ?? "" }
        }
        .onChange(of: model.roomDrafts[room]?.urgent) { value in
            if model.roomDrafts[room]?.urgencyRevision == urgencyRevision { urgent = value ?? false }
        }
        .onChange(of: model.incoming) { url in
            if let url {
                tokenizeDraft(finish: true)
                attaching = Attaching(url: url)
                model.incoming = nil
            }
        }
        .onAppear {
            if let url = model.incoming {
                tokenizeDraft(finish: true)
                attaching = Attaching(url: url)
                model.incoming = nil
            }
        }
    }

    /// The room's composer, To: and urgent, under its own conversation and All.
    @ViewBuilder private var composer: some View {
        Hairline()
        if let reply = model.replyTo {
            HStack {
                // The message replied to, as a link to it (ADR-028 R-9).
                Button { model.jumpTo = reply.id } label: {
                    Text("Replying to \(reply.authorName.isEmpty ? String(reply.author.prefix(12)) : reply.authorName): \(reply.text.prefix(60))")
                        .lineLimit(1).secondaryText()
                }
                .buttonStyle(.plain)
                .help("Go to the message you are replying to")
                .accessibilityIdentifier("replying-to-quote")
                Spacer()
                Button("Cancel") { model.replyTo = nil }.buttonStyle(.borderless)
            }
            .voxPadding(.horizontal, Space.s12).voxPadding(.top, Space.s8)
            .accessibilityIdentifier("replying-to")
        }
        if !mentions.isEmpty {
            // Typing @ offers the keyring's members of this room by name (ADR-028 K-4).
            HStack(spacing: Space.s8 * scale) {
                ForEach(mentions) { member in
                    Button("@\(member.name)") { mention(member) }
                        .buttonStyle(.borderless)
                        .accessibilityIdentifier("mention-\(member.name)")
                }
                Spacer()
            }
            .voxPadding(.horizontal, Space.s12).voxPadding(.top, Space.s8)
        }
        ViewThatFits(in: .horizontal) {
            HStack(spacing: Space.s8 * scale) {
                composeAttachment
                HStack(spacing: Space.s8 * scale) {
                    composeIdentity
                    ComposerTokens(model: model, to: $to, urgent: urgency)
                    composeInput
                    ComposerAddress(model: model, to: $to, urgent: urgency)
                }
                .voxPadding(Space.s8)
                .background(RoundedRectangle(cornerRadius: Radius.control * scale).fill(VoxTokens.Colors.bgOverlay))
                .cardOutline()
                .accessibilityElement(children: .contain)
                .accessibilityIdentifier("compose-field")
                composeSend
            }
            VStack(spacing: Space.s4 * scale) {
                HStack(spacing: Space.s4 * scale) {
                    composeIdentity
                    ComposerTokens(model: model, to: $to, urgent: urgency)
                    Spacer(minLength: 0)
                    ComposerAddress(model: model, to: $to, urgent: urgency)
                }
                HStack(spacing: Space.s4 * scale) {
                    composeAttachment
                    composeInput
                    composeSend
                }
            }
            .voxPadding(Space.s8)
            .background(RoundedRectangle(cornerRadius: Radius.control * scale).fill(VoxTokens.Colors.bgOverlay))
            .cardOutline()
            .accessibilityElement(children: .contain)
            .accessibilityIdentifier("compose-field")
        }
        .voxPadding(Space.s12)
    }

    private var composeIdentity: some View {
        Text("\(model.node) ▸").font(Theme.text).secondaryText()
            .lineLimit(1).truncationMode(.middle)
            .frame(minWidth: 48 * scale, idealWidth: 80 * scale, maxWidth: 80 * scale, alignment: .leading)
            .help("Posting as \(model.node)")
            .accessibilityIdentifier("compose-as")
    }

    private var composeInput: some View {
        // Measure one-to-four nonselectable lines, not the editable cell's full intrinsic height.
        // The zero-width suffix keeps a trailing empty line measurable.
        Text("\(Text(verbatim: draft))\(Text(verbatim: "\u{200B}"))")
            .lineLimit(1...4)
            .textSelection(.disabled)
            .fixedSize(horizontal: false, vertical: true)
            .hidden()
            .accessibilityHidden(true)
            .frame(minWidth: 80 * scale, idealWidth: 80 * scale,
                   maxWidth: .infinity, minHeight: Space.s24 * scale)
            .overlay {
                GeometryReader { field in
                    TextField("Message \(model.roomName(room))…", text: input, axis: .vertical)
                        .lineLimit(1...4)
                        .focused($composing)
                        .shiftReturnAddsLine(composing)
                        .help("Return sends; ⇧Return starts a new line; @name addresses; ! marks urgent")
                        .accessibilityLabel("Message \(model.roomName(room)), as \(model.node)")
                        .textFieldStyle(.plain)
                        .frame(width: field.size.width, height: field.size.height)
                        .onSubmit { send(urgent: urgent) }
                        .accessibilityIdentifier("compose")
                }
            }
    }

    private var composeAttachment: some View {
        Button {
            tokenizeDraft(finish: true)
            if let url = chooseFile() { attaching = Attaching(url: url) }
        } label: {
            Image(systemName: "paperclip")
        }
        .buttonStyle(.borderless)
        .help("Attach a file or folder")
        .accessibilityLabel("Attach a file or folder")
        .accessibilityIdentifier("attach")
    }

    private var composeSend: some View {
        Button("Send") { send(urgent: urgent) }
            .buttonStyle(.voxPrimary)
            .disabled(sending || model.ended != nil || draft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            .accessibilityIdentifier("compose-send")
    }

    /// Post the draft, To: and replying as set; urgent when asked (⌘↩ or the switch).
    ///
    /// **What was typed stays until the node has it** (D11): the draft, Urgent and the reply were
    /// cleared before the post, so one the node refused lost its text. They are cleared once the
    /// post is answered, and only the draft that was sent: anything typed meanwhile stays.
    private func send(urgent now: Bool) {
        guard !sending else { return }
        tokenizeDraft(finish: true)
        let (text, recipients, re) = (draft, Array(to), model.replyTo?.id ?? "")
        guard !sending, !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return }
        // A detached node posts nothing: the draft stays until it is attached again.
        guard model.ended == nil else { return }
        let context = model.roomPostContext
        let sentDraft = draftRevision, sentUrgency = urgencyRevision, urgentPost = now || urgent
        sending = true
        Task {
            if await model.post(text, in: room, context: context, to: recipients, urgent: urgentPost, re: re) {
                if draftRevision == sentDraft { draft = "" }
                if urgencyRevision == sentUrgency { urgent = false }
                // The view may have left while the daemon answered. Clear only the saved
                // draft revision sent, never a later edit made on returning to this room.
                model.clearSentDraft(in: room, text: sentDraft, urgency: sentUrgency)
                if model.roomOnScreen == room, model.roomPostContext == context, model.replyTo?.id == re {
                    model.replyTo = nil
                }
            }
            sending = false
        }
    }

    /// The members an @alias can name (ADR-028 K-4): those in the keyring, by the names the node
    /// gives them (an alias the same as another but for case carries its fingerprint's start).
    private var mentionable: [NodeModel.MemberRow] { model.members.filter { $0.trust.inKeyring } }

    private var input: Binding<String> {
        Binding(get: { draft }, set: { value in
            editDraft(value)
            tokenizeDraft(finish: false)
        })
    }

    private func editDraft(_ value: String) {
        draftRevision = UUID()
        draft = value
        model.roomDrafts[room, default: RoomDraft()].text = value
        model.roomDrafts[room, default: RoomDraft()].textRevision = draftRevision
    }

    private var urgency: Binding<Bool> {
        Binding(get: { urgent }, set: { value in
            urgencyRevision = UUID()
            urgent = value
            model.roomDrafts[room, default: RoomDraft()].urgent = value
            model.roomDrafts[room, default: RoomDraft()].urgencyRevision = urgencyRevision
        })
    }

    private func tokenizeDraft(finish: Bool) {
        let parsed = ComposerInput.tokens(draft, members: mentionable, finish: finish)
        if parsed.text != draft { editDraft(parsed.text) }
        to.formUnion(parsed.to)
        if parsed.urgent { urgency.wrappedValue = true }
    }

    /// The @word being typed at the end of the draft: what follows "@", or nil.
    private var mentioning: String? {
        guard let at = draft.lastIndex(of: "@"),
              at == draft.startIndex || draft[draft.index(before: at)].isWhitespace else { return nil }
        let word = draft[draft.index(after: at)...]
        return word.contains(where: \.isWhitespace) ? nil : String(word)
    }

    /// The members the @word being typed could name, by the start of their names.
    private var mentions: [NodeModel.MemberRow] {
        guard let typed = mentioning?.lowercased() else { return [] }
        return mentionable.filter { $0.name.lowercased().hasPrefix(typed) }
    }

    /// Replace the typed alias with its removable token, storing the full fingerprint (K-4).
    private func mention(_ member: NodeModel.MemberRow) {
        guard let at = draft.lastIndex(of: "@") else { return }
        editDraft(String(draft[..<at]))
        to.insert(member.id)
        composing = true
    }

    /// ↑/↓ moves the highlighted timeline row and its exact request selection together,
    /// scrolled into view; with none selected, ↑ takes the newest and ↓ the oldest.
    private func move(_ direction: MoveCommandDirection, _ scroller: ScrollViewProxy,
                      extending: Bool = false) -> Bool {
        // Every drawn row with an identity: a message, or a Session's entry or request (P14).
        let ids = model.timelineItems.filter { $0.message != nil || $0.entry != nil }.map(\.id)
        guard !ids.isEmpty else { return false }
        let at = model.selectedMessage.flatMap { ids.firstIndex(of: $0) }
        let next: Int
        switch direction {
        case .up: next = at.map { max($0 - 1, 0) } ?? ids.count - 1
        case .down: next = at.map { min($0 + 1, ids.count - 1) } ?? 0
        default: return false
        }
        if extending { extend(to: ids[next]) } else { select(ids[next]) }
        following = ids[next] == model.followItem
        withAnimation(Theme.motion(reduced: reduceMotion)) {
            scroller.scrollTo(ids[next])
        }
        return true
    }

    /// Page Up and Home take the timeline away from its newest line, so it stops following; End,
    /// and Page Down onto the newest line, follow it again.
    private func page(_ key: TimelineKey, _ scroller: ScrollViewProxy) -> Bool {
        let shown = rowFrames.filter { inView.contains($0.key) }
        switch key {
        case .home:
            guard let first = model.timelineItems.first?.id else { return false }
            following = false
            scroller.scrollTo(first, anchor: .top)
        case .end:
            following = true
            Task {
                await model.readNewestTimeline()
                DispatchQueue.main.async { scroller.scrollTo(TimelineEnd.id, anchor: .bottom) }
            }
        case .pageUp:
            guard let top = shown.min(by: { $0.value.minY < $1.value.minY })?.key else { return false }
            following = false
            scroller.scrollTo(top, anchor: .bottom)
        case .pageDown:
            guard let bottom = shown.max(by: { $0.value.maxY < $1.value.maxY })?.key else { return false }
            if bottom == model.followItem && !model.hasNewerTimeline {
                following = true
                scroller.scrollTo(TimelineEnd.id, anchor: .bottom)
            } else {
                scroller.scrollTo(bottom, anchor: .top)
            }
        default:
            return false
        }
        readLog.debug("follow in \(room, privacy: .public): following \(following), why: \(String(describing: key), privacy: .public) key")
        return true
    }

    /// Selectable timeline rows, including Session requests, oldest first.
    private var messageIDs: [String] {
        model.timelineItems.filter { $0.message != nil || $0.entry != nil }.map(\.id)
    }

    /// One message selected, alone: where a range starts.
    private func select(_ id: String) {
        model.selectedMessage = id
        model.selectedMessages = [id]
        model.selectionAnchor = id
    }

    /// The messages from the range's start to `id`, selected; the keyboard on `id`.
    private func extend(to id: String) {
        let ids = messageIDs
        guard let from = ids.firstIndex(of: model.selectionAnchor ?? id),
              let to = ids.firstIndex(of: id) else { return select(id) }
        model.selectedMessages = Set(ids[min(from, to)...max(from, to)])
        model.selectedMessage = id
    }

    /// A row clicked: alone; with ⌘, added or taken out; with ⇧, the range to it. The keyboard
    /// follows, as in a list.
    private func clicked(_ id: String) {
        let flags = NSEvent.modifierFlags
        if flags.contains(.command) {
            if model.selectedMessages.contains(id) {
                model.selectedMessages.remove(id)
            } else {
                model.selectedMessages.insert(id)
            }
            model.selectedMessage = id
            model.selectionAnchor = id
        } else if flags.contains(.shift), model.selectionAnchor != nil {
            extend(to: id)
        } else {
            select(id)
        }
        NotificationCenter.default.post(name: .voxFocusTimeline, object: nil)
    }

    /// A drag in the timeline from `start` to `now`: when it reaches from one message to another,
    /// those two and every message between are selected. Whether it did.
    @discardableResult
    private func dragged(from start: CGPoint, to now: CGPoint) -> Bool {
        let rows = rowFrames.filter { model.byID[$0.key] != nil }
        // The row under `y`, else the nearest (the gaps between rows, or past the last).
        func row(at y: CGFloat) -> String? {
            func away(_ f: CGRect) -> CGFloat { y < f.minY ? f.minY - y : y > f.maxY ? y - f.maxY : 0 }
            return rows.min { away($0.value) < away($1.value) }?.key
        }
        guard let first = row(at: start.y), let last = row(at: now.y), first != last else { return false }
        model.selectionAnchor = first
        extend(to: last)
        return true
    }

    /// Centre the selected occurrence, or a notification's navigation-only reference.
    private func centre(_ selected: NodeModel.SelectedRequest?, _ scroller: ScrollViewProxy) {
        guard let selected,
              let entry = (model.sessionEntries + [model.selectedEarlierRequest].compactMap { $0 })
                .first(where: {
                    $0.request?.reference == selected.reference
                        && (selected.occurrence == nil || $0.request?.occurrence == selected.occurrence)
                }) else { return }
        withAnimation(Theme.motion(reduced: reduceMotion)) {
            scroller.scrollTo("entry-\(entry.id)", anchor: .center)
        }
    }

    /// The selected message, as the timeline shows it.
    private var selected: RoomMessage? {
        model.selectedChatMessage
    }

    /// Return: the selected message's first action — its pulled file in Quick Look, else its link
    /// card's link (http and https only, as the card itself opens). Whether there was one.
    private func openSelected() -> Bool {
        guard let message = selected else { return false }
        if lookSelected() { return true }
        if let card = message.card, let url = URL(string: card.url),
           ["http", "https"].contains(url.scheme?.lowercased() ?? "") {
            NSWorkspace.shared.open(url)
            return true
        }
        return false
    }

    /// Space: the selected message's pulled file in Quick Look. Whether there was one.
    private func lookSelected() -> Bool {
        guard let id = model.selectedMessage, let path = model.pulled[id] else { return false }
        looking = URL(fileURLWithPath: path)
        lookFromKeys = true
        return true
    }

    /// Space: Quick Look on the selected row's pulled file, or, while it shows, off again (as in
    /// the Finder). Whether it did either.
    private func toggleLook() -> Bool {
        closeLook() || lookSelected()
    }

    /// The Quick Look panel off the screen, if it shows.
    private func closePreviewPanel() {
        guard QLPreviewPanel.sharedPreviewPanelExists(), let panel = QLPreviewPanel.shared(),
              panel.isVisible else { return }
        panel.close()
    }

    /// Escape: Quick Look closed, if it shows, while the keys are still the timeline's (the preview
    /// taking them is `previewKeys`'s). Whether it showed.
    private func closeLook() -> Bool {
        guard looking != nil else { return false }
        looking = nil
        return true
    }

    /// Apply the latest measurements after layout, retaining the half-row read boundary.
    private func applyMeasurements(_ frames: [String: CGRect], _ size: CGSize,
                                   _ scroller: ScrollViewProxy, _ why: String) {
        if rowFrames != frames { rowFrames = frames }
        let bounds = CGRect(origin: .zero, size: size)
        let visible = ReadRule.seen(frames, in: bounds)
        if inView != visible { inView = visible }
        model.threadRootsVisible(in: room, ids: visible)
        let tail = model.timelineItems.suffix(3).map { item in
            frames[item.id].map { "\(item.id.prefix(10)) \(Int($0.minY))..\(Int($0.maxY))" }
                ?? "\(item.id.prefix(10)) unmeasured"
        }
        readLog.debug("frames in \(room, privacy: .public): viewport \(Int(size.width))x\(Int(size.height)), \(frames.count) measured, last: \(tail.joined(separator: "; "), privacy: .public)")
        let olderShown = !following && model.timelineItems
            .first(where: \.loadsOlder).map { visible.contains($0.id) } == true
        if olderShown && !olderVisible {
            Task { await model.readOlderTimeline() }
        }
        if olderVisible != olderShown { olderVisible = olderShown }
        markSeen()
        if let last = model.followItem, let frame = frames[last],
           frame.maxY <= size.height + 1 && (frame.minY >= -1 || frame.height > size.height) {
            measurements.followedRows = false
        } else if !measurements.followedRows {
            measurements.followedRows = keepNewest(scroller, size.height, why)
        }
    }

    /// While following, the newest line kept in view: on any change of the lines, the rows' frames
    /// or the timeline's size that leaves it out of view or undrawn, a scroll to the timeline's
    /// end on the next turn of the main loop. A request centred (P1, P7) is left where it is.
    @discardableResult
    private func keepNewest(_ scroller: ScrollViewProxy, _ height: CGFloat, _ why: String) -> Bool {
        guard following, model.selectedRequest == nil, model.waitingEntry == nil,
              let last = model.followItem else { return false }
        let shown = rowFrames[last].map {
            $0.maxY <= height + 1 && ($0.minY >= -1 || $0.height > height)
        } ?? false
        readLog.debug("follow in \(room, privacy: .public) on \(why, privacy: .public): following \(following), newest \(last, privacy: .public) fully in view? \(shown), rows \(inView.count)")
        guard !shown, !keeping else { return false }
        keeping = true
        DispatchQueue.main.async {
            keeping = false
            guard following, model.selectedRequest == nil, model.waitingEntry == nil,
                  model.followItem == last else { return }
            let shown = rowFrames[last].map {
                $0.maxY <= height + 1 && ($0.minY >= -1 || $0.height > height)
            } ?? false
            if !shown { scroller.scrollTo(TimelineEnd.id, anchor: .bottom) }
        }
        return true
    }

    /// What is shown, at its newest line; or a Session's request waiting for an answer, centred.
    private func openAtNewest(_ scroller: ScrollViewProxy) {
        if model.selectedRequest != nil {
            centre(model.selectedRequest, scroller)
        } else if let waiting = model.waitingEntry {
            scroller.scrollTo(waiting, anchor: .center)
        } else if model.followItem != nil {
            scroller.scrollTo(TimelineEnd.id, anchor: .bottom)
        }
    }

    /// Tell the model whether this room's own timeline is being looked at as it grows: in a window
    /// in front of the person, General or All shown (not a Session), and its newest message in
    /// view, so the next one is drawn in view as it lands (D18).
    private func updateLooking() {
        var ownTimeline = true
        if case .session = model.showing { ownTimeline = false }
        let following = newest == nil || inView.contains(newest ?? "")
        let now = window.seen && ownTimeline && following ? room : nil
        if model.lookingAt != now { model.lookingAt = now }
    }

    /// The rows in view are read, only while the window is in front of the person (R-6).
    private func markSeen() {
        readLog.debug("seen check in \(room, privacy: .public): window seen \(window.seen), \(inView.count) rows in view")
        updateLooking()
        guard window.seen else { return }
        for id in inView {
            if let message = model.byID[id] { model.drawn(message, in: room) }
        }
    }
}

/// One message in the timeline.
private struct MessageRow: View {
    @Environment(\.voxTextScale) private var scale
    /// What opens its author's card (D4); not observed, so a row redraws only with its own data.
    let model: NodeModel
    let message: RoomMessage
    let me: String
    /// What it replies to, quoted (ADR-028 R-9): the message's id, and "<who>: <first line>", or
    /// nil words while this room does not hold it.
    let quote: (id: String, words: String?)?
    /// Go to a quoted message.
    let jump: (String) -> Void
    /// Who has read it, when it is this node's own (R-6).
    let readBy: [String]
    /// Where it is while nobody has read it, when it is this node's own (R-6, D9).
    let whereabouts: String?
    /// Who has pulled it, verified, when it is this node's own share (#498).
    let pulledBy: [String]
    /// Where this node's verified copy of the file it shares is, once pulled.
    let pulled: String?
    /// Open a pulled copy with Quick Look.
    let look: (URL) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: Space.s4 * scale) {
            HStack(spacing: Space.s8 * scale) {
                if message.author == me {
                    Text(author).fontWeight(.bold)
                } else {
                    // Its card: who it is, who trusts whom, and Trust…, Compare…, Remove… (K-5).
                    Text(author).fontWeight(.bold)
                        .nodeCard(model, message.author, name: author)
                        .accessibilityIdentifier("author-\(message.id)")
                }
                // Its time of day; the whole date and time on hover, and in the row's spoken label.
                // No label of its own: a selectable Text with one sends SwiftUI's accessibility into
                // endless recursion (the detail pane is selectable).
                Text(TimelineTime.short(message.createdMillis))
                    .voxFont(VoxTokens.Fonts.appSmall).monospacedDigit().secondaryText()
                    .help(TimelineTime.full(message.createdMillis))
                    .accessibilityIdentifier("time-\(message.id)")
                if message.urgent { StateMark(kind: .attention, words: "urgent") }
                if message.to.contains(me) { Text("to you").eyebrow() }
                if message.late {
                    // ADR-023: it took its place above messages already shown.
                    Text("arrived late").eyebrow().secondaryText()
                        .accessibilityIdentifier("late-\(message.id)")
                }
            }
            if message.thread.isEmpty {
                ThreadSummaryLine(model: model, message: message)
            }
            if let quote {
                // The message it replies to, one level, as a link to it (ADR-028 R-9).
                Button { jump(quote.id) } label: {
                    Text("re \(quote.words ?? "a message this room does not hold yet")")
                        .italic().secondaryText().lineLimit(1).truncationMode(.tail)
                }
                .buttonStyle(.plain)
                .disabled(quote.words == nil)
                .help(quote.words == nil ? "This room does not hold it yet" : "Go to the message it replies to (⌘↑)")
                .accessibilityIdentifier("quote-\(message.id)")
            }
            if let file = message.file {
                FileCard(model: model, message: message, file: file, image: message.image,
                         pulled: pulled, look: look)
            }
            if message.file == nil || !(message.file?.note.isEmpty ?? true) {
                Text(message.owed ? "not received yet" : shownText)
                    .voxFont(VoxTokens.Fonts.appText)
                    .textSelection(.enabled)
            }
            if let card = message.card {
                LinkCardView(message: message.id, card: card)
            }
            if !message.work.isEmpty {
                Text(message.work).caption().secondaryText().textSelection(.enabled)
                    .accessibilityIdentifier("message-work-" + message.id)
            }
            if !message.tags.isEmpty {
                // What it relates to, as its sender tagged it (#636): quiet, under it; each opens
                // the room's thread of that tag.
                HStack(spacing: Space.s8 * scale) {
                    ForEach(message.tagSelectors, id: \.key) { tag in
                        Button { model.showing = .tag(key: tag.key, label: tag.label) } label: {
                            Text(tag.label).caption().secondaryText()
                        }
                        .buttonStyle(.plain)
                        .help("Show the room's messages tagged \(tag.label)")
                        .accessibilityIdentifier("tag-\(message.id)-\(tag.label)")
                    }
                }
            }
            if !pulledBy.isEmpty {
                // No label of its own: a selectable Text with one sends SwiftUI's accessibility
                // into endless recursion. Its words are what it says.
                Text("pulled by \(pulledBy.joined(separator: ", "))")
                    .caption().secondaryText()
                    .accessibilityIdentifier("pulled-by-\(message.id)")
            }
            if !readBy.isEmpty {
                Text("read by \(readBy.joined(separator: ", "))")
                    .caption().secondaryText()
                    .accessibilityIdentifier("read-by-\(message.id)")
            } else if let whereabouts, message.author == me {
                // No label of its own, as above: its words are what it says.
                Text(whereabouts)
                    .caption().secondaryText()
                    .accessibilityIdentifier("whereabouts-\(message.id)")
            }
            if model.hasRecipientNavigation(message.id) {
                MessageRecipientNavigation(model: model, id: message.id)
            }
        }
        .padding(.leading, addressedToMe ? Space.s8 * scale : 0)
        .overlay(alignment: .leading) {
            if addressedToMe {
                Rectangle().fill(VoxTokens.Colors.accent)
                    .frame(width: 3 * scale)
                    .allowsHitTesting(false).accessibilityHidden(true)
            }
        }
        // VoiceOver reads the row first as one sentence, in the order it is drawn; its parts
        // (the file's buttons, the link) stay reachable inside it (WCAG 1.3.1, 4.1.2).
        .accessibilityElement(children: .contain)
        .accessibilityLabel(spoken)
    }

    private var addressedToMe: Bool { message.to.contains(me) || message.level == .toYou }

    /// The row as one sentence: who, to whom, how, what, and what became of it.
    private var spoken: String {
        message.spoken(me: me, pulledBy: pulledBy, readBy: readBy, whereabouts: whereabouts)
    }

    /// A share's text is its note.
    private var shownText: String { message.file?.note ?? message.text }

    private var author: String { message.writer(me: me) }
}

/// The clock observes an in-flight read; it never changes node state or retires content.
private struct PendingDaemonAnswer: View {
    let started: ContinuousClock.Instant

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { _ in
            let seconds = max(0, started.duration(to: .now).components.seconds)
            if seconds > 0 {
                StateMark(kind: .attention,
                          words: "Daemon slow to answer, \(seconds) s. Waiting for its answer.")
                    .textSelection(.enabled)
                    .accessibilityIdentifier("node-control-pending")
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(Space.s12)
                Divider()
            }
        }
    }
}

/// The node stopped under the window (detached elsewhere, or the daemon stopped): said at the top,
/// with the way back. The window and everything typed in it stay; attaching the same node again
/// picks up where it was. Start Over goes back to reaching the daemon, as at launch.
private struct NodeStopped: View {
    @ObservedObject var model: NodeModel
    @State private var field = SecureFieldHolder()

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            StateMark(kind: .danger, words: model.daemonReachable
                      ? (model.ended ?? "Node \(model.node) state is unknown. Checking again.")
                      : (model.daemonFailure ?? "The daemon cannot be reached. Node states and peers are unknown; Vox is reconnecting."))
                .textSelection(.enabled)
                .accessibilityIdentifier("node-stopped")
            if Daemon.versionMismatch(model.daemonFailure ?? "") {
                Button("Restart Daemon") { Task { await AppModel.shared.restartDaemon() } }
                    .accessibilityIdentifier("node-stopped-restart-daemon")
            }
            if model.nodeStatus == "Locked" {
                Text("Nothing you typed is lost. Unlock node \(model.node) with its identity passphrase.")
                    .secondaryText()
                HStack {
                    SecureInput(holder: field) { again() }
                        .frame(width: Theme.scaled(260))
                        .accessibilityIdentifier("node-stopped-passphrase")
                        .accessibilityLabel("Identity passphrase for node \(model.node)")
                    Button("Unlock…") { again() }
                        .accessibilityIdentifier("node-stopped-attach")
                }
            } else {
                if model.holdAgainSpent {
                    Text("Vox tried three times to hold node \(model.node) again and has stopped. Try Again tries once more.")
                        .secondaryText()
                        .accessibilityIdentifier("node-hold-again-spent")
                }
                Button("Try Again") { Task { await model.tryAgain() } }
                    .accessibilityIdentifier("node-stopped-start-over")
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
    }

    private func again() {
        guard let secret = field.take() else { return }
        Task { await AppModel.shared.keepNode(model.node, passphrase: secret) }
    }
}

/// A line above the composer while any member and this node cannot read each other, saying which
/// way trust is missing and what to do. Members are named as the room names them: this node's
/// alias, else the start of the fingerprint.
private struct TrustBanner: View {
    @ObservedObject var model: NodeModel
    @State private var showingComputers = false

    var body: some View {
        let cut = model.members.filter { $0.trust != .mutual || $0.keyWaits != nil }
        if !cut.isEmpty || model.memberObservationError != nil {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    StateMark(kind: .attention, words: model.memberObservationError ?? words(cut))
                        .accessibilityIdentifier("trust-banner")
                    Spacer()
                    if cut.count == 1, let member = cut.first, !member.trust.inKeyring,
                       model.offers.contains(where: { $0.fingerprint == member.id }) {
                        Button("Trust \(member.name)…") { Task { await model.show(.offer(member.id)) } }
                            .accessibilityIdentifier("trust-banner-offer")
                    } else if cut.contains(where: { !$0.trust.inKeyring }) {
                        Button("Show Keyring") { Task { await model.show(.keyring) } }
                            .accessibilityIdentifier("trust-banner-keyring")
                    }
                }
                // A retained roster still names what it last showed, marked as such, as the member
                // rows do: a refreshing governance never hides a member's missing consent.
                let stale = model.memberObservationError == nil ? "" : " Last observed; may be stale."
                ForEach(cut) { member in
                    if cut.count > 1 || !stale.isEmpty {
                        Text(words([member]) + stale).secondaryText()
                            .accessibilityIdentifier("trust-banner-member-" + member.id)
                    }
                    if model.daemonReachable, model.ended == nil,
                       model.computerApplicationConfirmed.contains(member.id) {
                        Text("Computer policy application is confirmed for \(member.name) (\(member.id)); room access is separate.")
                            .secondaryText()
                            .accessibilityIdentifier("trust-banner-application-" + member.id)
                    }
                    if let wait = member.keyWaits {
                        Text("\(member.name) \(wait)" + stale).secondaryText()
                            .accessibilityIdentifier("trust-banner-key-wait-" + member.id)
                    }
                }
                if model.daemonReachable, model.ended == nil, let attention = model.computerPairingAttention {
                    HStack(spacing: 8) {
                        Text(attention == .approveHere
                             ? "A computer pairing needs your review on this computer. Computer approval is separate from individual node trust."
                             : "This computer approved a pairing. Review and approve it on the other computer to continue. Individual node trust is separate.")
                            .secondaryText()
                            .accessibilityIdentifier("trust-banner-computer-status")
                        Spacer()
                        Button("Review Computer Trust…") { showingComputers = true }
                            .accessibilityIdentifier("trust-banner-computer-review")
                    }
                }
            }
            .padding(.horizontal, 12).padding(.vertical, 6)
            .sheet(isPresented: $showingComputers) { ComputerTrustView() }
        }
    }

    private func words(_ cut: [NodeModel.MemberRow]) -> String {
        guard cut.count == 1, let m = cut.first else {
            // Every one named (D4), as the room names them: the alias, else the fingerprint's start.
            let names = cut.map(\.name)
            let listed = names.dropLast().joined(separator: ", ") + " and " + (names.last ?? "")
            return "Room access needs review for \(listed): room consent, key status and node trust are separate."
        }
        switch (m.trust, m.trustsYou) {
        case (.oneWay, _):
            #if VOX_PROOF_STUB_SERVICES && VOX_PROOF_MUTANT_REFUSAL
            return "You trust \(m.name). Reciprocal room consent from \(m.name) has not been observed; \(m.name) declined to trust you."
            #else
            return "You trust \(m.name). Reciprocal room consent from \(m.name) has not been observed; room access is unresolved."
            #endif
        // Not in the keyring and trusting this node: D4's theyOnly, or none with its trust seen.
        case (.theyOnly, _), (.none, true):
            return "Room consent from \(m.name) has been observed. Trust \(m.name) too to grant local node trust."
        case (.mutual, _):
            return "Local node trust and reciprocal room consent are observed for \(m.name); its room key status needs attention."
        default:
            return "You and \(m.name) can't read each other yet: local node trust and reciprocal room consent have not both been observed."
        }
    }
}

/// The Dock icon's badge.
enum DockBadge {
    static func show(_ count: Int) {
        NSApp.dockTile.badgeLabel = count > 0 ? "\(count)" : nil
    }
}

/// Where a new day starts in the timeline: its words between two hairlines.
private struct DayDivider: View {
    /// The day, "2026-10-04", as the divider's identifier says it.
    let key: String
    let words: String

    var body: some View {
        HStack(spacing: 8) {
            VStack { Divider() }
            Text(words).caption().secondaryText()
            VStack { Divider() }
        }
        .padding(.vertical, 4)
        .accessibilityElement(children: .ignore)
        .accessibilityAddTraits(.isHeader)
        .accessibilityLabel(words)
        .accessibilityIdentifier("day-\(key)")
    }
}

/// Where what was unread when the room came on screen starts.
private struct UnreadDivider: View {
    let count: Int

    var body: some View {
        let words = count == 1 ? "1 unread" : "\(count) unread"
        HStack(spacing: 8) {
            VStack { Divider() }
            Text(words).caption()
            VStack { Divider() }
        }
        .padding(.vertical, 4)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(words)
        .accessibilityIdentifier("unread-divider")
    }
}

/// A shared file's card (ADR-028 F-1, F-3; D5): what it is, whom it is for, and one line on where
/// this node's copy stands, with at most one way on. Nothing unverified is ever opened: a copy is
/// shown only once the node has checked it against the announced SHA-256 (F-11).
private struct FileCard: View {
    @ObservedObject var model: NodeModel
    let message: RoomMessage
    @Environment(\.voxTextScale) private var scale
    let file: FileOffer
    /// The image's preview its share announced (ADR-028 F-9): shown while the sharer is offline.
    let image: ImagePreview?
    /// This node's verified copy, once pulled (F-3, F-4).
    let pulled: String?
    let look: (URL) -> Void
    @State private var details = false
    /// Why a copy was not saved, said on the card.
    @State private var saveFailed: String?
    /// The announced thumbnail, decoded once, off the main thread, within bounds (`BoundedImage`);
    /// nil while decoding and when it is none or too large, when the card's glyph is drawn.
    @State private var thumb: CGImage?

    private var sharer: String {
        message.authorName.isEmpty ? String(message.author.prefix(12)) : message.authorName
    }

    /// "Addressed to Ann": whom it is for, when not the whole room. Never "only" (F-1: the room
    /// sees it too).
    private var addressed: String? {
        guard !file.to.isEmpty else { return nil }
        var names: [String] = []
        for t in file.to {
            let n = model.nodeName(t)
            if !names.contains(n) { names.append(n) }
        }
        return "Addressed to " + names.joined(separator: ", ")
    }

    var body: some View {
        HStack(alignment: .top, spacing: Space.s12 * scale) {
            if let image, let thumb {
                Image(nsImage: NSImage(cgImage: thumb, size: .zero))
                    .resizable()
                    .aspectRatio(CGFloat(image.width) / CGFloat(max(image.height, 1)), contentMode: .fit)
                    .frame(maxWidth: 160, maxHeight: 120)
                    .clipShape(RoundedRectangle(cornerRadius: Radius.control * scale))
                    .accessibilityLabel("image \(image.width) by \(image.height)")
                    .accessibilityIdentifier("thumb-\(file.name)")
            } else {
                Image(systemName: file.folder ? "folder" : "doc")
                    .voxFont(VoxTokens.Fonts.appGlyph)
                    .accessibilityHidden(true)
            }
            VStack(alignment: .leading, spacing: Space.s4 * scale) {
                Text(file.name).fontWeight(.bold)
                Text(ByteCountFormatter.string(fromByteCount: Int64(file.size), countStyle: .file))
                    .secondaryText()
                if let addressed {
                    Text(addressed).secondaryText()
                        .accessibilityIdentifier("file-addressed-\(file.name)")
                }
                state
                DisclosureGroup("Details", isExpanded: $details) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("SHA-256 \(file.sha256)").font(Theme.mono).textSelection(.enabled)
                        Text("Shared by \(sharer) (\(Text(message.author).font(Theme.font(VoxTokens.Fonts.appMono, scale: scale))))")
                            .voxFont(VoxTokens.Fonts.appText)
                            .textSelection(.enabled)
                    }
                    .secondaryText()
                }
                .accessibilityIdentifier("file-details-\(file.name)")
            }
        }
        .voxPadding(Space.s8)
        .cardOutline()
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("file-\(file.name)")
        .accessibilityLabel("\(file.folder ? "folder" : "file") \(file.name), \(file.size) bytes")
        .task(id: message.id) {
            guard let data = image?.thumb else { return }
            thumb = await Task.detached { BoundedImage.decode(data: data) }.value
        }
    }

    /// Where this node's copy stands, in one line, with at most one way on.
    @ViewBuilder private var state: some View {
        if let pulled {
            // Opened only once verified: a copy is linked into place only after its size and
            // SHA-256 matched the signed announcement (F-11).
            HStack {
                Button("Quick Look") { look(URL(fileURLWithPath: pulled)) }
                    .accessibilityIdentifier("quick-look-\(file.name)")
                Button("Show in Finder") {
                    NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: pulled)])
                }
                Button("Save a Copy…") { saveCopy(of: pulled) }
                    .accessibilityIdentifier("file-save-\(file.name)")
            }
            if let saveFailed {
                StateMark(kind: .danger, words: saveFailed).textSelection(.enabled)
            }
        } else if message.author == model.me {
            EmptyView()
        } else {
            switch model.pulling[message.id] {
            case let .pulling(bytes, of):
                HStack {
                    ProgressView(value: Double(bytes), total: Double(max(of, 1)))
                        .frame(maxWidth: 160)
                    Text("\(ByteCountFormatter.string(fromByteCount: Int64(bytes), countStyle: .file)) of "
                        + ByteCountFormatter.string(fromByteCount: Int64(of), countStyle: .file))
                        .secondaryText()
                }
                .accessibilityIdentifier("file-state-\(file.name)")
                .accessibilityLabel("Pulling \(file.name): \(bytes) of \(of) bytes")
            case .waiting:
                Text("Waiting for \(sharer) to come online.").secondaryText()
                    .accessibilityIdentifier("file-state-\(file.name)")
            case let .failed(why):
                HStack {
                    StateMark(kind: .danger, words: "Not pulled: \(why)").textSelection(.enabled)
                    Button("Try Again") { Task { await model.download(message) } }
                        .accessibilityIdentifier("file-retry-\(file.name)")
                }
                .accessibilityIdentifier("file-state-\(file.name)")
            case nil:
                if !file.sharerTrusted {
                    HStack {
                        Text("From a node not in your keyring").secondaryText()
                            .accessibilityIdentifier("file-state-\(file.name)")
                        Button("Trust…") { model.askTrust(message.author) }
                            .accessibilityIdentifier("file-trust-\(file.name)")
                        Button("Download Anyway") { Task { await model.download(message) } }
                            .accessibilityIdentifier("file-download-\(file.name)")
                    }
                } else {
                    Button("Download") { Task { await model.download(message) } }
                        .accessibilityIdentifier("file-download-\(file.name)")
                }
            }
        }
    }

    /// Save a copy of the verified file where the person chooses: copied, never moved, so the
    /// node's own copy stays where it ages with the room (F-5).
    private func saveCopy(of path: String) {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = URL(fileURLWithPath: path).lastPathComponent
        guard panel.runModal() == .OK, let to = panel.url else { return }
        do {
            if FileManager.default.fileExists(atPath: to.path) {
                try FileManager.default.removeItem(at: to)
            }
            try FileManager.default.copyItem(at: URL(fileURLWithPath: path), to: to)
        } catch {
            saveFailed = "The copy was not saved: \(error.localizedDescription)"
        }
    }
}

/// A link's card (ADR-028 F-10): what the sender's node found at the message's first link, carried
/// in the message, so drawing it fetches nothing. Opening the link is the person's own choice.
private struct LinkCardView: View {
    @Environment(\.voxTextScale) private var scale
    /// The message that carries it: its image is decoded once per message.
    let message: String
    let card: LinkCard
    /// The card's image, decoded once, off the main thread, within bounds (`BoundedImage`): the
    /// peer chose its bytes, and a small file can declare a huge image. Nil draws no image.
    @State private var picture: CGImage?

    var body: some View {
        HStack(alignment: .top, spacing: Space.s12 * scale) {
            if let picture {
                Image(nsImage: NSImage(cgImage: picture, size: .zero))
                    .resizable().aspectRatio(contentMode: .fit)
                    .frame(maxWidth: 72, maxHeight: 72)
                    .clipShape(RoundedRectangle(cornerRadius: Radius.control * scale))
                    .accessibilityHidden(true)
            }
            VStack(alignment: .leading, spacing: Space.s4 * scale) {
                if !card.title.isEmpty { Text(card.title).fontWeight(.bold) }
                if !card.description.isEmpty { Text(card.description).secondaryText().lineLimit(3) }
                // Clickable only for http and https (a whitelist): the link is the peer's, and any
                // other scheme (file:, an app's own) is drawn as text, never opened.
                if let url = URL(string: card.url),
                   ["http", "https"].contains(url.scheme?.lowercased() ?? "") {
                    // A link, drawn as one: not in the app's button style.
                    Link(card.url, destination: url).caption().lineLimit(1)
                        .truncationMode(.middle)
                        .buttonStyle(.plain)
                        .foregroundStyle(VoxTokens.Colors.accent)
                } else {
                    Text(card.url).caption().lineLimit(1).truncationMode(.middle)
                        .textSelection(.enabled)
                }
            }
        }
        .voxPadding(Space.s8)
        .cardOutline()
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("card-\(card.url)")
        .task(id: message) {
            guard let data = card.image else { return }
            picture = await Task.detached { BoundedImage.decode(data: data) }.value
        }
    }
}

/// A service a member shares in the room: its address, who shares it, and what it is (ADR-028 S-2).
private struct ServiceCard: View {
    @Environment(\.voxTextScale) private var scale
    let service: SharedService

    var body: some View {
        HStack(spacing: Space.s8 * scale) {
            Image(systemName: "point.3.connected.trianglepath.dotted").accessibilityHidden(true)
            VStack(alignment: .leading, spacing: Space.s4 * scale) {
                Text(service.address).voxFont(VoxTokens.Fonts.appMono).textSelection(.enabled)
                Text("by \(service.by)  ·  \(service.kind)\(service.udp && service.kind != "udp" ? "/udp" : "")")
                    .caption().secondaryText()
            }
        }
        .voxPadding(Space.s8)
        .cardOutline()
    }
}

/// The right panel shows the room's members; an open thread replaces it (ADR-033 LY-6).
private struct Inspector: View {
    @ObservedObject var model: NodeModel
    let room: String

    var body: some View {
        // The roster scrolls under its pinned heading, including in a short window (P13).
        ScrollView {
            LazyVStack(alignment: .leading, spacing: Space.s8, pinnedViews: [.sectionHeaders]) {
                Section {
                    VStack(alignment: .leading, spacing: Space.s4) {
                        Text("\(model.node) (you)").fontWeight(.bold)
                            .accessibilityIdentifier("member-self")
                        role(model.me)
                        work(model.me)
                    }
                    Button("Remove or Readmit Member…") { model.sheet = .membership }
                        .disabled(model.ended != nil)
                        .accessibilityIdentifier("member-manage-membership")
                    if let problem = model.memberWorkError {
                        Text(problem).secondaryText().fixedSize(horizontal: false, vertical: true)
                            .accessibilityIdentifier("member-work-unavailable")
                    }
                    if let page = model.memberWork {
                        if page.coordinationRefused { Text("Work coordination refused: participating Vox versions differ.").secondaryText() }
                        Text("Showing one page of room work. Refresh returns to the first page.").caption().secondaryText()
                        HStack {
                            Button("Refresh work") { Task { await model.loadMemberWork(room, force: true) } }
                                .accessibilityIdentifier("member-work-refresh")
                            if page.next != nil {
                                Button("Next work page") { Task { await model.loadMemberWork(room, next: true) } }
                                    .accessibilityIdentifier("member-work-next")
                            }
                        }.disabled(model.memberWorkLoading)
                        if page.next != nil { Text("More room work is on the next page.").caption().secondaryText() }
                        if page.rows.isEmpty { Text("No current claims or unanswered addressed work.").caption().secondaryText() }
                        let listed = Set(model.members.map(\.id)).union([model.me])
                        ForEach(Array(page.rows.enumerated()).filter { !listed.contains($0.element.member) }, id: \.offset) { _, row in
                            VStack(alignment: .leading) {
                                Text("Member " + row.member).caption().textSelection(.enabled)
                                workRow(row)
                            }
                        }
                    } else {
                        Text(model.memberWorkLoading ? "Reading room work…"
                             : model.roomOpenRetry == nil ? "Room work unavailable" : "Room work not read yet; the room is being opened again")
                            .caption().secondaryText()
                    }
                    if let problem = model.memberRolesError {
                        Text(problem).secondaryText().fixedSize(horizontal: false, vertical: true)
                            .accessibilityIdentifier("member-roles-unavailable")
                    }
                    if let problem = model.platformsError {
                        Text(problem).secondaryText().fixedSize(horizontal: false, vertical: true)
                            .accessibilityIdentifier("member-platform-unavailable")
                    } else if model.platformsPending {
                        Text("Platform information is still being read.").caption().secondaryText()
                            .accessibilityIdentifier("member-platform-pending")
                    }
                    if let problem = model.memberObservationError {
                        Text(problem).secondaryText().fixedSize(horizontal: false, vertical: true)
                            .accessibilityIdentifier("member-observation-unavailable")
                    }
                    ForEach(model.members) { member in
                        TrustMark(name: member.name, trust: member.trust)
                            .nodeCard(model, member.id, name: member.name)
                            .accessibilityIdentifier("member-\(member.name)")
                        role(member.id)
                        work(member.id)
                        Text(memberTrustWords(member)).caption().secondaryText()
                            .fixedSize(horizontal: false, vertical: true)
                            .accessibilityIdentifier("member-trust-directions-" + member.id)
                        MemberTrustActions(model: model, fingerprint: member.id, name: member.name, room: room)
                        Button("Remove from Room…", role: .destructive) {
                            model.roomMemberToRemove = member.id
                            model.sheet = .membership
                        }
                        .disabled(model.ended != nil)
                        .accessibilityIdentifier("member-remove-" + member.id)
                        // What this node's keyring grants it (K-14), once it is in the keyring.
                        if member.trust.inKeyring {
                            Text(Capability.words(member.drive)).eyebrow().secondaryText()
                                .padding(.leading, Space.s20)
                                .accessibilityIdentifier("member-capability-\(member.name)")
                        }
                        // What is said of it about this node's key (ADR-030 D-5, W-4): that the key
                        // waits, and why, or that it runs an older Vox and reads without
                        // post-compromise protection until it updates.
                        if let said = member.keyWaits {
                            Text("\(member.name) \(said)").secondaryText()
                                .fixedSize(horizontal: false, vertical: true)
                                .padding(.leading, Space.s20)
                                .accessibilityIdentifier("member-key-waits-\(member.name)")
                        }
                        Text("Vox \(member.softwareRelease ?? "unknown")"
                             + (member.softwareObservationSupported ? "" : " (metadata unavailable)"))
                            .secondaryText()
                            .padding(.leading, Space.s20)
                            .accessibilityIdentifier("member-software-" + member.id)
                        if let warning = member.softwareWarning {
                            Text(warning).secondaryText()
                                .fixedSize(horizontal: false, vertical: true)
                                .padding(.leading, Space.s20)
                                .accessibilityIdentifier("member-software-warning-" + member.id)
                        }
                        // The platform its node says it runs on (ADR-020 §4.9b): its claim, said
                        // as one.
                        if let platform = model.platforms[member.id] {
                            // Selectable, so its label is on a container that hides the Text: a
                            // selectable Text with its own label sent SwiftUI's accessibility into
                            // endless recursion, and the app crashed when read.
                            HStack {
                                Text("says it runs on \(Platform.words(platform))")
                                    .font(Theme.text).secondaryText()
                            }
                            .padding(.leading, Space.s20)
                            .accessibilityElement(children: .ignore)
                            .accessibilityLabel("\(member.name) says it runs on \(Platform.words(platform))")
                            .accessibilityIdentifier("member-platform-\(member.name)")
                        }
                    }
                } header: {
                    heading("MEMBERS")
                }
            }
            .padding(Space.s12)
        }
        .frame(maxHeight: .infinity, alignment: .topLeading)
        // A container, so each row keeps its own identifier (member-<name>) under this one.
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("inspector")
        .task(id: model.me + "/" + room + "/" + (model.ended ?? "")) {
            var first = true
            while !Task.isCancelled, model.roomOnScreen == room, model.ended == nil {
                await model.loadMemberWork(room, force: first)
                first = false
                await model.loadMemberRoles(room)
                do { try await Task.sleep(for: .seconds(2)) }
                catch { return }
            }
        }
    }

    private func memberTrustWords(_ member: NodeModel.MemberRow) -> String {
        let local = member.trust.inKeyring ? "Local node trust is granted." : "This node has not granted local node trust."
        let consent = member.trustsYou ? "Reciprocal room consent is observed." : "Reciprocal room consent has not been observed."
        let freshness = model.memberObservationError == nil ? "" : " Last observed; may be stale."
        return "\(local) \(consent)\(freshness)"
    }

    @ViewBuilder private func work(_ fingerprint: String) -> some View {
        if let page = model.memberWork {
            ForEach(Array(page.rows.enumerated()).filter { $0.element.member == fingerprint }, id: \.offset) { _, row in
                workRow(row)
            }
        }
    }

    private func workRow(_ row: MemberWork) -> some View {
        VStack(alignment: .leading, spacing: Space.s4) {
            Text("\(row.kind.capitalized)\(row.session.isEmpty ? "" : " · " + row.session)").fontWeight(.semibold)
            if ["ask", "assign", "handoff"].contains(row.kind) {
                Text("From \(model.nodeName(row.author))\(row.from.isEmpty ? "" : " · " + row.from)")
                    .textSelection(.enabled)
            }
            if !row.resource.isEmpty { Text(row.resource).textSelection(.enabled) }
            if !row.text.isEmpty { Text(row.text).fixedSize(horizontal: false, vertical: true) }
            if !row.work.isEmpty { Text(row.work).textSelection(.enabled) }
            ForEach(row.tags, id: \.self) { Text($0).textSelection(.enabled) }
        }
        .caption().padding(.leading, Space.s12)
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("member-work-" + row.entry + "-" + row.member)
    }

    @ViewBuilder private func role(_ fingerprint: String) -> some View {
        if let role = model.memberRoles[fingerprint] {
            if role != .member {
                Text(role.rawValue).eyebrow().secondaryText()
                    .accessibilityIdentifier("member-role-" + fingerprint)
            }
        } else {
            Text(model.memberRolesLoading ? "Checking room role…"
                 : model.roomOpenRetry == nil ? "Room role unavailable" : "Room role not read yet; the room is being opened again")
                .caption().secondaryText()
                .accessibilityIdentifier("member-role-" + fingerprint)
        }
    }

    /// A section's heading, pinned while its rows scroll under it: drawn on the inspector's own
    /// surface, so the rows do not show through.
    private func heading(_ words: String) -> some View {
        Text(words).eyebrow().secondaryText()
            .accessibilityAddTraits(.isHeader)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.vertical, Space.s4)
            .background(VoxTokens.Colors.bgRaised)
    }
}

/// A node's claimed platform in words, as the CLI and the TUI say it: "macOS 26.2 (aarch64)",
/// leaving out what it did not say.
enum Platform {
    static func words(_ p: NodePlatform) -> String {
        let os = [p.os, p.osVersion].filter { !$0.isEmpty }.joined(separator: " ")
        return p.arch.isEmpty ? os : "\(os) (\(p.arch))"
    }
}

/// Asking for the LAN helper, once someone turns a family LAN on: what it is, the exact place to
/// allow it, and a wait that ends by itself when macOS says it is allowed, noticed on every
/// refresh and as soon as Vox is back in front.
private struct LanHelperSheet: View {
    @ObservedObject var model: NodeModel
    let room: String

    var body: some View {
        VStack(alignment: .leading, spacing: Space.s12) {
            // A room's name is its content: never uppercased.
            Text("Family LAN for \u{201C}\(name)\u{201D}").caption().secondaryText()
            Text("Allow Vox's LAN helper").title()
                .accessibilityAddTraits(.isHeader)
            Text("The family LAN needs one helper that runs as root and creates network interfaces "
                + "for Vox, and nothing else.")
                .fixedSize(horizontal: false, vertical: true)
            VStack(alignment: .leading, spacing: Space.s8) {
                Text("1. Open System Settings › General › Login Items & Extensions.")
                Text("2. Under \u{201C}Allow in the Background\u{201D}, turn on Vox.")
                Text("3. Come back here; Vox notices and turns the LAN on.")
            }
            .fixedSize(horizontal: false, vertical: true)
            .accessibilityElement(children: .combine)
            .accessibilityIdentifier("lan-helper-steps")
            HStack(spacing: Space.s8) {
                Image(systemName: "person.crop.circle.badge.exclamationmark")
                Text("Waiting for you to allow it…").secondaryText()
            }
            .accessibilityElement(children: .combine)
            .accessibilityIdentifier("lan-helper-waiting")
            HStack {
                Spacer()
                Button("Cancel") { model.cancelLanAsk() }
                    .keyboardShortcut(.cancelAction)
                    .accessibilityIdentifier("lan-helper-cancel")
                Button("Open Login Items") { Daemon.openLoginItems() }
                    .accessibilityIdentifier("lan-helper-open")
            }
        }
        .padding(Space.s20)
        .frame(width: 460)
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            Task { await model.recheckLanHelper() }
        }
        // A container, so its steps and its wait keep their own identifiers: given to the whole
        // sheet without it, the identifier replaced every one of theirs.
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("lan-helper-sheet")
    }

    private var name: String { model.rooms.first { $0.id == room }?.name ?? String(room.prefix(12)) }
}

/// The node, its peers and the keyring window (W-1, K-9); and the last thing that failed, in the
/// daemon's words (M-7).
private struct StatusBar: View {
    @ObservedObject var model: NodeModel

    var body: some View {
        HStack(spacing: Space.s16) {
            Text("node \(model.node)")
            Text(model.peerWords)
            Text(model.keyring)
            if model.daemonReachable && !model.versionWarnings.isEmpty {
                Menu("\(model.versionWarnings.count) release differences") {
                    ForEach(model.versionWarnings) { warning in
                        Text("\(warning.peer.prefix(12)): \(warning.message)")
                    }
                }
                .secondaryText()
                .help("Informational only; matching Vox releases are recommended.")
                .accessibilityIdentifier("status-release-differences")
            }
            if hiddenProblems {
                Button(model.problemWords) { model.showHealth() }
                    .buttonStyle(.plain)
                    .foregroundStyle(VoxTokens.Colors.danger)
                    .help("Show the problems")
                    .accessibilityIdentifier("health-hidden-count")
            }
            if model.notifying == false {
                // M-23: said where the person works, so a missing notification is explained.
                Text("notifications off (System Settings, Notifications, Vox)")
                    .accessibilityIdentifier("notifications-off")
            }
            Spacer()
            if let progress = model.progressWords {
                ProgressView(progress).controlSize(.small)
                    .accessibilityIdentifier("action-progress")
            }
            if let ended = model.ended {
                StateMark(kind: .danger, words: ended)
            } else if let outcome = model.outcome {
                // What the last operation came to, kept until the next starts or it is dismissed
                // (P6): done, refused and not known each said as itself.
                OutcomeMark(outcome: outcome, id: "status-outcome-\(outcome.kindName)")
                Button {
                    model.clearOutcome()
                } label: {
                    Image(systemName: "xmark")
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Dismiss")
                .accessibilityIdentifier("status-dismiss")
            }
        }
        .font(Theme.text)
        .padding(.horizontal, Space.s12)
        .padding(.vertical, Space.s8)
        // A container, so "notifications-off" keeps its identifier; its label says the whole bar.
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("status")
        .accessibilityLabel(words)
    }

    private var hiddenProblems: Bool {
        model.daemonReachable && model.healthDismissed != nil && !model.health.isEmpty
    }

    /// The bar, in words.
    private var words: String {
        var parts = ["node \(model.node)", model.peerWords,
                     model.keyring]
        if hiddenProblems {
            parts.append(model.problemWords)
        }
        if model.daemonReachable {
            parts.append(contentsOf: model.versionWarnings.map { "\($0.peer.prefix(12)): \($0.message)" })
        }
        if model.notifying == false {
            parts.append("notifications off (System Settings, Notifications, Vox)")
        }
        if let ended = model.ended {
            parts.append(ended)
        } else if let outcome = model.outcome {
            parts.append(outcome.said)
        }
        return parts.filter { !$0.isEmpty }.joined(separator: ", ")
    }
}

extension RoomGroup {
    /// The group, as the sidebar heads it (the TUI's words).
    var words: String { roomGroupWords(group: self) }
}

/// What one operation came to, as a person reads it (P6): done plainly, refused as a danger, and
/// not known whether it was done as an attention, each with its own words; nothing when there is
/// none.
struct OutcomeMark: View {
    let outcome: Outcome?
    /// Where it is shown, as its identifier says it; else its kind (`outcome-refused`).
    var id: String? = nil

    var body: some View {
        if let outcome {
            StateMark(kind: outcome.kind == .done ? .plain
                          : outcome.kind == .refused ? .danger : .attention,
                      words: outcome.said)
                .textSelection(.enabled)
                .accessibilityIdentifier(id ?? "outcome-\(outcome.kindName)")
        }
    }
}

extension Outcome {
    /// Its words, with what it was where that is not plain from them.
    var said: String {
        switch kind {
        case .done, .refused: return words
        case .unknown: return "Not known whether it was done. \(words)"
        }
    }

    /// Its kind, as an identifier says it.
    var kindName: String {
        switch kind {
        case .done: return "done"
        case .refused: return "refused"
        case .unknown: return "unknown"
        }
    }
}


/// General keeps its root message; the daemon supplies the complete retained/readable summary.
private struct ThreadSummaryLine: View {
    @ObservedObject var model: NodeModel
    let message: RoomMessage

    var body: some View {
        VStack(alignment: .leading, spacing: Space.s4) {
            if let summary = model.threadSummaries[message.id], summary.replyCount > 0 {
                Button { model.showThread(message) } label: {
                    Text(summary.words)
                        .caption().fixedSize(horizontal: false, vertical: true)
                }
                .buttonStyle(.plain)
                .help("Last reply: " + TimelineTime.full(summary.lastReplyMillis))
                .accessibilityIdentifier("thread-summary-" + message.id)
                if model.threadAuthorsPaged.contains(message.id) {
                    Button("First repliers") { model.firstThreadAuthors(message.id) }
                        .buttonStyle(.plain)
                        .accessibilityIdentifier("thread-authors-first-" + message.id)
                }
                if summary.nextAuthor != nil {
                    Button("More repliers") { Task { await model.moreThreadAuthors(message.id) } }
                        .buttonStyle(.plain)
                        .accessibilityIdentifier("thread-authors-more-" + message.id)
                }
            } else if model.threadSummaries[message.id] == nil,
                      model.threadSummaryErrors[message.id] == nil && !message.owed {
                Text("Replies loading…").secondaryText()
                    .accessibilityIdentifier("thread-summary-loading-" + message.id)
            }
            if let error = model.threadSummaryErrors[message.id] {
                Text("Replies unavailable: " + error).secondaryText()
                    .accessibilityIdentifier("thread-summary-error-" + message.id)
                Button("Retry reply summary") { model.retryThreadSummary(message.id) }
                    .buttonStyle(.plain)
                    .accessibilityIdentifier("thread-summary-retry-" + message.id)
                if model.threadSummaries[message.id] == nil {
                    Button("Open thread") { model.showThread(message) }.buttonStyle(.plain)
                }
            }
        }
    }
}

/// The existing inspector slot shows one thread beside General, never another room's transcript.
private struct ThreadPanel: View {
    @ObservedObject var model: NodeModel
    let room: String
    let look: (URL) -> Void
    @State private var focused = false

    private var focusNotification: Notification.Name {
        Notification.Name("voxFocusThread-" + model.me + "-" + room + "-" + (model.openThread ?? ""))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Space.s8) {
            HStack {
                Text("THREAD").eyebrow()
                Spacer()
                Button("Close") { model.closeThread() }
                    .accessibilityIdentifier("thread-close")
            }
            if let root = model.threadRootMessage {
                Text(root.text).lineLimit(3).textSelection(.enabled)
                    .accessibilityIdentifier("thread-root-" + root.id)
                Button("Reply in Thread") { model.replyTo = root }
                    .accessibilityIdentifier("thread-reply-root")
            } else {
                Text(model.rooms.first(where: { $0.id == room })?.olderMessagesNotLoaded == true
                     ? "Older messages not loaded"
                     : "The starting message is not on this room's retained page.").secondaryText()
                if model.rooms.first(where: { $0.id == room })?.olderMessagesNotLoaded == true {
                    Button("Load older history") { Task { await model.requestOlderHistory() } }
                        .disabled(model.roomHistoryBusy || model.roomHistoryCanResume)
                }
            }
            ScrollViewReader { reader in
                let root = model.openThread ?? ""
                let generation = model.threadSelectionGeneration
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: Space.s8) {
                        ForEach(model.threadReplies, id: \.id) { message in
                            MessageRow(model: model, message: message, me: model.me,
                                quote: model.quote(of: message),
                                jump: { id in jump(id, reader, root: root, generation: generation) }, readBy: model.readBy[message.id] ?? [],
                                whereabouts: model.whereabouts[message.id],
                                pulledBy: model.pulledBy[message.id] ?? [],
                                pulled: model.pulled[message.id], look: look)
                                .selectable(model.selectedMessages.contains(message.id),
                                            focused: focused && model.selectedMessage == message.id) {
                                    choose(message.id, root: root, generation: generation)
                                }
                                .id(message.id)
                                .accessibilityIdentifier("thread-message-" + message.id)
                            Button("Reply in Thread") { model.replyTo = message }
                                .accessibilityIdentifier("thread-reply-" + message.id)
                        }
                        if model.threadLoading {
                            Text("Loading replies…").secondaryText()
                        } else if let error = model.threadError {
                            Text("Replies unavailable: " + error).secondaryText()
                                .accessibilityIdentifier("thread-error")
                            Button("Reload first replies") { model.retryThread() }
                        } else if model.threadReplies.isEmpty {
                            Text(model.rooms.first(where: { $0.id == room })?.olderMessagesNotLoaded == true
                                 ? "Older messages not loaded" : "No retained replies you can read.").secondaryText()
                                .accessibilityIdentifier("thread-empty")
                        }
                        if model.threadHasEarlier && !model.threadLoading {
                            Button("Earlier replies") { model.earlierThreadReplies() }
                                .accessibilityIdentifier("thread-earlier")
                        }
                        if model.threadHasMore && !model.threadLoading {
                            Button("More replies") { model.moreThreadReplies() }
                                .accessibilityIdentifier("thread-more")
                        }
                    }
                }
                .accessibilityIdentifier("thread-replies")
                .background(TimelineKeys(focused: $focused, focusNotification: focusNotification,
                    key: { key in handle(key, reader, root: root, generation: generation) },
                    copied: {
                        guard model.threadSelectionIsCurrent(room: room, root: root, generation: generation) else { return nil }
                        return model.threadReplies.filter { model.selectedMessages.contains($0.id) }
                            .map { "\($0.writer(me: model.me)), \(NodeModel.copiedTime($0.createdMillis)): \($0.shownBody)" }
                            .joined(separator: "\n")
                    }))
                .id(focusNotification)
            }
        }
        .padding(Space.s12)
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("thread-panel")
    }

    private func select(_ id: String, root: String, generation: NodeModel.ThreadSelectionScope, extending: Bool = false) {
        guard model.threadSelectionIsCurrent(room: room, root: root, generation: generation) else { return }
        let ids = model.threadReplies.filter { !$0.owed && $0.thread == root }.map(\.id)
        guard ids.contains(id) else { return }
        if extending, let anchor = model.selectionAnchor, let a = ids.firstIndex(of: anchor),
           let b = ids.firstIndex(of: id) {
            model.selectedMessages = Set(ids[min(a, b)...max(a, b)])
        } else {
            model.selectedMessages = [id]
            model.selectionAnchor = id
        }
        model.selectedMessage = id
    }

    private func choose(_ id: String, root: String, generation: NodeModel.ThreadSelectionScope) {
        guard model.threadSelectionIsCurrent(room: room, root: root, generation: generation) else { return }
        if NSEvent.modifierFlags.contains(.command) {
            if model.selectedMessages.contains(id) { model.selectedMessages.remove(id) }
            else { model.selectedMessages.insert(id) }
            model.selectedMessage = id
            model.selectionAnchor = id
        } else { select(id, root: root, generation: generation, extending: NSEvent.modifierFlags.contains(.shift)) }
        NotificationCenter.default.post(name: focusNotification, object: nil)
    }

    private func jump(_ id: String, _ reader: ScrollViewProxy, root: String, generation: NodeModel.ThreadSelectionScope) {
        guard model.threadSelectionIsCurrent(room: room, root: root, generation: generation) else { return }
        if model.threadReplies.contains(where: { $0.id == id && !$0.owed }) {
            select(id, root: root, generation: generation)
            reader.scrollTo(id, anchor: .center)
            NotificationCenter.default.post(name: focusNotification, object: nil)
        } else if model.messages.contains(where: { $0.id == id && !$0.owed && $0.thread.isEmpty }) {
            // The existing General observer alone owns its scroll and keyboard focus.
            model.jumpTo = id
        }
    }

    private func handle(_ key: TimelineKey, _ reader: ScrollViewProxy, root: String, generation: NodeModel.ThreadSelectionScope) -> Bool {
        guard model.threadSelectionIsCurrent(room: room, root: root, generation: generation) else { return false }
        let ids = model.threadReplies.filter { !$0.owed && $0.thread == root }.map(\.id)
        switch key {
        case .quoted:
            guard let selected = model.selectedChatMessage, let quoted = model.quote(of: selected) else { return false }
            jump(quoted.id, reader, root: root, generation: generation)
            return true
        case .up, .down, .extendUp, .extendDown, .home, .end, .pageUp, .pageDown:
            guard !ids.isEmpty else { return false }
            let at = model.selectedMessage.flatMap { ids.firstIndex(of: $0) }
            let upward = key == .up || key == .extendUp || key == .pageUp
            let next = key == .home ? 0 : key == .end ? ids.count - 1
                : upward ? at.map { max(0, $0 - 1) } ?? ids.count - 1
                : at.map { min(ids.count - 1, $0 + 1) } ?? 0
            select(ids[next], root: root, generation: generation,
                   extending: key == .extendUp || key == .extendDown)
            reader.scrollTo(ids[next], anchor: .center)
            return true
        case .close: model.closeThread(); return true
        default: return false
        }
    }

}


private struct MessageRecipientNavigation: View {
    @ObservedObject var model: NodeModel
    let id: String

    var body: some View {
        VStack(alignment: .leading, spacing: Space.s4) {
            if let footer = model.messageFooters[id] {
                HStack {
                    if footer.readAfter != nil {
                        Button("More readers") { Task { await model.moreMessageReaders(id) } }
                            .accessibilityIdentifier("message-readers-more-" + id)
                    }
                    if footer.pulledAfter != nil {
                        Button("More downloads") { Task { await model.moreMessageDownloads(id) } }
                            .accessibilityIdentifier("message-downloads-more-" + id)
                    }
                    if model.footerIsPaged(id) {
                        Button("First recipients") { Task { await model.firstMessageRecipients(id) } }
                            .accessibilityIdentifier("message-recipients-first-" + id)
                    }
                }
                .buttonStyle(.plain)
                .disabled(model.messageFootersLoading)
            }
            if let error = model.messageFooterErrors[id] {
                Text("Recipients unavailable: " + error).secondaryText()
                    .accessibilityIdentifier("message-recipients-error-" + id)
                Button("Reload recipients") { Task { await model.firstMessageRecipients(id) } }
                    .buttonStyle(.plain)
            }
        }
    }
}
