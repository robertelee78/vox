// ADR-031 CW-2/3 — first Unlock to Ready, and quitting leaves remembered nodes Ready, proved
// by real use of the built Vox.app (ADR-018, ADR-014 M-30).
//
// Run by `scripts/app-proofs.sh`, which builds the app, puts the release `vox` in it, and passes
// (through xcodebuild's TEST_RUNNER_ prefix):
//   VOX_PROOF_APP      the Vox.app under proof; its Contents/Helpers/vox runs the daemon
//   VOX_PROOF_SCRATCH  a scratch directory: the data root and config directory go there
//   VOX_PROOF_CONTINUE 1 for a combined mutant build: a case goes on past a red (its
//                      closing [proof] line then holds nothing)
//
// What must hold, as a person sees it:
// 1. At first run the app asks once whether to keep the daemon running while logged in, saying
//    what that does (ADR-014 M-8), and offers the menu bar extra, off until turned on; clicked,
//    the toggle shows it on (M-22; the item itself is looked at by a person in the notification
//    case: XCTest reads no menu bar items here). The person says Not Now. Then it lists the Mac's nodes; the person picks one and types its passphrase.
//    A wrong passphrase shows the daemon's own sentence where it was typed.
// 2. The right one attaches the node: the app says so, and `vox node list` says `attached`.
// 3. The main window (ADR-028 W-1, W-2; ADR-014 M-13): ⌘N makes the room and shows it; bob joins
//    and alice trusts him while it is on screen, and its inspector lists him in her keyring. Off
//    the room, once bob posts to it a message addressed to alice, the sidebar lists the room under "needs you (1)"; the
//    inspector lists bob with his trust glyph; the status bar says the node, its peers and the
//    keyring window.
// 4. Read each way (ADR-028 R-6, ADR-014 M-14, #441): bob's message, drawn in alice's timeline,
//    is read, and bob's `vox room read --json` says alice read it; one bob posts while alice's
//    app is hidden is not read, until she brings it back; a message alice posts, read by bob's
//    agent drain (`vox agent hook`), shows "read by bob" under it in her timeline.
//    A reply quotes what it answers (ADR-028 R-9, D6): bob's reply to FROM-ALICE shows "re you:
//    FROM-ALICE" above it, and its quote, clicked, or ⌘↑ with the reply selected, selects FROM-ALICE.
//    To: offers bob's open Session under him (MADR W-4, ADR-029 TA-1, D7): ticked, alice's post is
//    addressed to that Session alone, <bob>/<session>, as bob's node holds it.
//    @alias (ADR-028 K-4, D8): "@b" offers @bob, and picked, it addresses bob. Step 5 warns of an
//    alias the same as bob's but for case before it is given, and (5b) with carol trusted as "Bob",
//    bob is told apart in mission's members as bob#<his fingerprint's first 6>.
// 5. The keyring view (ADR-014 M-16, ADR-028 K-3, E-5, #443): a pasted fingerprint with an alias
//    says what trusting does before it is done, and is listed, as `vox trust list` lists it;
//    removing it says what removing does first, and only then removes it.
// 6. Attaching a file (ADR-014 M-24, ADR-028 F-1, #449): chosen with Attach…, addressed To: bob
//    with a note, it is one share: bob's node pulls it by itself, byte for byte, and the note is
//    in the share's announcement, never a message of its own.
//    6a. (D11) The composer's To: bob and Urgent, set before Attach, are what the Attach sheet
//        starts with, and the share goes urgent: it started with nobody and was never urgent.
//    6b. (D11) A send the node refuses keeps its text: 70,000 characters pasted and sent are
//        refused ("a post holds at most"), and the composer still holds all of them.
//    6c. (D14) Retention opens at the room's own value (1 year, set by `vox`), Set is disabled
//        until another is chosen, Return never sets it, and the effect names the files and
//        previews that go with the messages.
//    6d. (D5) A file bob shares addressed to himself alone: its card says "Addressed to bob"
//        (never "only") with Download; Download pulls it, verified, byte for byte, and only then
//        offers Quick Look.
// 7. (The lanes view: removed, ADR-029.)
// 8. Notifications, a case of its own (testNotificationSaysWhoWroteNeverWhat), the one step that
//    needs a person at the Mac (ADR-014 M-23, ADR-028 R-10, #448): with the keyring on screen, bob's message
//    to alice posts one local notification, titled with the room, saying who wrote to her, and
//    never the message's text. Preconditions, not the proof's to arrange: Vox allowed to notify
//    (the app says "notifications off" otherwise, an APPARATUS red) and no Focus on.
// 9. Keys (ADR-014 M-20, #446): with quiet rooms aaa and bbb and mission listed first, ⌘1 opens
//    mission; Focus Timeline and End show its newest message. To: bob ticked in mission is not
//    carried into aaa; NEEDS-YOU-9, shown in mission and left at once, is recorded read there;
//    ⌘⇧C on a selected service card copies its canonical address. The services
//    view (⌘⇧S, M-17, #444) lists bob's share; its forward command, copied (canonical) and run,
//    reaches bob's service; a service listening here, shared from the view in one step after it
//    says bob can reach it, is reached by bob through his own `vox service list`.
// 10. The decision record (ADR-014 M-18, ADR-028 §7, #445): carol's join with a wrong passphrase,
//     refused by alice's node, is at the top of the view, above the trust changes of steps 3 and 5.
// 11. Untrust cuts a live forward (ADR-014 M-31, ADR-028 K-6, E-5): bob forwards to a service
//     alice shares and carries bytes through it; alice removes bob in the keyring view, and that
//     live connection is cut within 30 s.
// 12. Quitting the app (⌘Q) leaves remembered alice Ready.
// 13. What came while the app was closed (ADR-028 R-8): alice's Ready node takes
//     bob's message to her while no app runs; opened again, the app lists mission under "needs
//     you (1)" at once, from what her node recorded as read.
// 14. The keyboard (WCAG 2.1.1, 2.4.7; #450), run with Full Keyboard Access on (set around the
//     pass, never by the proof): View > Focus Timeline (⌃⌘T) puts the keyboard on mission's
//     timeline with its newest message selected; ↑ and ↓ move the selection, as Reply in
//     Thread (⌘R) then says; Space and Return on a row whose file alice pulled open it in Quick
//     Look; Tab from the timeline reaches the composer.
// 15. Who trusts whom (ADR-028 K-5, K-7, R-5, R-6, E-4). Dave, whom bob trusts, joins mission
//     while it is on screen: its timeline says "Observed in this room: <dave> (not in keyring) joined. bob trusts it."
//     (D10). Dave trusts alice; her member pane says he is "not in keyring, room consent observed", the room
//     names him as not yet reading each other with her, and his card says both directions; Trust…
//     there, with his alias, makes him "local trust and room consent observed" and puts him in her keyring, through
//     the passphrase gate if the keyring window has closed (D4). Node > Detach then offers only
//     to attach alice again, never another node of this Mac's, and attaching again makes the
//     window hers (D17).
//     Compare goes group by group (#624): on dave's card two groups say "So far matches 2 of 13
//     groups.", a wrong third is named as group 3 with no Remove (he is not in the keyring), and
//     the whole of it is marked a match. (Since #726 a room newcomer's offer is his member row
//     and card, never a General banner.)
//     The keyring's card for dave (G2) heads "dave ⇄ you", says he trusts alice too, names
//     mission as a shared room, and its disclosure says what removing him would change.
// 16. What an operation comes to (#608, #611, #615), run after step 5, or alone with
//     VOX_PROOF_FROM=16: New Room with an empty passphrase says what that means and makes the
//     room; a refused End for Everyone keeps its sheet open with the reason; that refusal is the
//     status bar's, never another sheet's, and dismissed it goes. And G3 (ADR-017 S-1): a service
//     bob shares in mission, in the services view, shows its address broken into its parts, each
//     labelled (service, your node alias, your room alias, Vox address), and Copy Address copies
//     it whole, canonical.
// 17. A room by tag (#636), run after step 16, or alone with VOX_PROOF_FROM=17: bob posts one
//     message tagged task:#636 and one untagged; alice's row for the tagged one shows its tag,
//     the room header's tag filter set to task:#636 shows it and not the untagged one, and "All
//     messages" brings the untagged one back. Mutant: the app's `.tag` thread showing the whole
//     room (timelineItems) turns it red at "must not show the untagged".
// 15 alone: VOX_PROOF_FROM=15 stages steps 1-5 by `vox`, runs 5b-5d, then skips steps 6 to 14
//     (their own proofs, NOT RUN), staging only what step 15 reads from them: the quiet rooms
//     aaa and bbb and mission's link.
//
// Mutants for (15), one each: the member rows drop a node's trust in alice unless she trusts it
// (D4: the row reads "not in keyring"); the join line leaves out who trusts the newcomer (D10);
// Detach goes back to the chooser of every node (D17); a compare that calls any partial entry a
// mismatch (#624); the keyring card saying a node that trusts alice back is still waiting (G2).
// Each turns (15) red on its own assertion.
// Mutants: the app attaches its node so that it outlives the app (the daemon's explicit attach in
// place of the app's hold), and quitting leaves it attached: (12) goes red. A room with a message
// addressed to this node grouped as quiet (`attention::group`): (3) goes red. An app that never
// reads the menu bar choice again (its delegate not observed): (1) goes red. An inspector
// that lists the members only when the room is opened: (3) goes red. The timeline drops
// the read-by line, or marks rows read while the window is hidden: (4) goes red. A read batch sent
// for the room on screen when it is flushed, not the room it was drawn in; To: kept across rooms;
// (9) and (9) go red. A copy of the readable address, by ⌘⇧C or the
// services view's Copy: (9) goes red. Remove untrusts at once, saying nothing
// first: (5) goes red. The note is posted as a message
// of its own: (6) goes red.
// A notification that carries the message's text: (8) goes red. A numbered-room shortcut opening
// another sidebar row: (9) goes red. The decision record oldest first: (10) goes red.
// Untrust that leaves a member's live sessions running: (11) goes red. An app that counts
// nothing from before it opened (no seeding from VoxClient.unread): (13) goes red. ↑/↓ that do not
// move the selection, or Space and Return that open nothing: (14) goes red.
// A quote that goes nowhere (MessageRow's quote button not calling `jump`): (4) goes red.
// To: that ticks the member for one of its Sessions (the Session's tick inserting the member's
// fingerprint alone): (4) goes red.
// An @alias picked that is only written, not addressed: (4) goes red. The FFI's names() without
// the clash suffix: (5) goes red.
// The room's composer without ⇧↩ (`shiftReturnAddsLine` dropped): (4e2) goes red on the body,
// sent at ⇧↩ as "LINE ONE". Without `axis: .vertical`: (4e2) goes red on the growth, the field
// one line tall.

// Every check on the window proves its own query first (ADR-018: a red names its side): Vox is in
// front and XCTest reads words in what it shows, else the red is APPARATUS; then a red is PRODUCT
// and quotes what the app showed. "Missing" is PRODUCT only once every container the app can show
// (windows with their sheets and popovers, dialogs such as the file panel, menus) was searched;
// found only outside them (the Touch Bar), it is APPARATUS. A case stops at its first red. A SwiftUI Text's words are its accessibility value, not its
// label: the read-by line, the keyring's effect sentences and a message's text are read there.

import CoreImage
import Vision
import XCTest

/// The app under proof's bundle identifier: app-proofs.sh builds it as "Vox Proof", never as
/// us.vox.app, so the person's own Vox, which may be installed and running, is never the one the
/// proof launches, watches or drives (#571).
let proofAppID = "us.vox.app.proof"

/// XCTest returns at most this many characters of an accessibility string: #1755's first guest
/// run read the hook notice cut at exactly 512 while its screen showed it whole. `words` reads a
/// read of exactly this length again, whole, through the system's accessibility.
let xctestStringCap = 512

/// A red that is the product's, thrown where an assertion cannot be: what `vox` did, quoted.
struct Product: Error, CustomStringConvertible {
    let why: String
    init(_ why: String) { self.why = why }
    var description: String { "PRODUCT: \(why)" }
}

/// A timeline row saying `sentence` ("bob: COPY ONE"): its author first, then what it says, with
/// whatever the row adds around them (", to you", ", at 12:05", ", read by …"), as VoiceOver reads it.
func rowSays(_ sentence: String) -> NSPredicate {
    guard let colon = sentence.range(of: ": ") else { return NSPredicate(format: "label == %@", sentence) }
    let author = String(sentence[..<colon.lowerBound]), words = String(sentence[colon.lowerBound...])
    return NSPredicate(format: "label == %@ OR (label BEGINSWITH %@ AND label CONTAINS %@)",
                       sentence, author + ", ", words)
}

/// What an element says to VoiceOver: its label, else its value (a Text's words), else its title
/// (a menu button's).
func shown(_ element: XCUIElement) -> String {
    let label = element.label
    if !label.isEmpty { return label }
    if let value = element.value as? String, !value.isEmpty { return value }
    // A menu button's words are its title.
    return element.title
}

/// Read a resolved snapshot without re-querying an element that may have disappeared.
func snapshotShown(_ element: XCUIElementSnapshot) -> String {
    if !element.label.isEmpty { return element.label }
    if let value = element.value as? String, !value.isEmpty { return value }
    return element.title
}

/// What is typed in a text field: its value, never its label (a composer's label names it, as
/// "Message to the room", whatever is typed). Empty when nothing is.
func typed(_ field: XCUIElement) -> String {
    (field.value as? String) ?? ""
}

/// Refuse (APPARATUS) to launch the app with a data root or config directory outside this run's
/// scratch: a Vox started without them acts on the person's real profile.
func scratchOnly(_ env: [String: String], under scratch: String) throws {
    let root = URL(fileURLWithPath: scratch).standardizedFileURL.path + "/"
    for key in ["VOX_DATA_DIR", "VOX_CONFIG_DIR"] {
        guard let value = env[key],
              URL(fileURLWithPath: value).standardizedFileURL.path.hasPrefix(root) else {
            throw Apparatus("refusing to launch Vox.app: \(key) is \(env[key] ?? "unset"), not under this run's scratch \(scratch)")
        }
    }
}

/// What a check looks for in what the app shows: an element by its identifier, by the start of
/// its identifier, by the words it shows, a menu item by its title, or a button inside a control.
enum Key: ExpressibleByStringLiteral, CustomStringConvertible {
    case id(String)
    case idPrefix(String)
    case showing(String)
    case timelineRow(String)
    case menuItem(String)
    case child(of: String, button: String)

    init(stringLiteral value: String) { self = .id(value) }

    /// Something of the same kind that is always shown while the main window is (the status
    /// bar by identifier and by its words; Quit Vox among the menus): what the same search must
    /// find before anything it does not find is called missing.
    var sibling: Key {
        switch self {
        case .id, .idPrefix, .child: return .id("status")
        case .showing, .timelineRow: return .showing("node ")
        case .menuItem: return .menuItem("Quit Vox")
        }
    }

    var description: String {
        switch self {
        case let .id(i): return "\"\(i)\""
        case let .idPrefix(p): return "an element whose identifier starts \"\(p)\""
        case let .showing(w): return "an element showing \"\(w)\""
        case let .timelineRow(w): return "the timeline row saying \(w)"
        case let .menuItem(t): return "the menu item \"\(t)\""
        case let .child(of, button): return "\"\(button)\" in \"\(of)\""
        }
    }

    /// The containers to search: a menu item only in menus, all else everywhere.
    func containers(_ ui: XCUIApplication, all: [XCUIElementQuery]) -> [XCUIElementQuery] {
        if case .menuItem = self { return [ui.menus] }
        return all
    }

    /// The containers themselves that `self` names (a dialog by its identifier, say): a search
    /// of a container's descendants never meets the container.
    func selves(in container: XCUIElementQuery) -> XCUIElementQuery? {
        switch self {
        case let .id(i): return container.matching(identifier: i)
        case let .idPrefix(p): return container.matching(NSPredicate(format: "identifier BEGINSWITH %@", p))
        default: return nil
        }
    }

    func query(in container: XCUIElementQuery) -> XCUIElementQuery {
        switch self {
        case let .id(i):
            return container.descendants(matching: .any).matching(identifier: i)
        case let .idPrefix(p):
            return container.descendants(matching: .any)
                .matching(NSPredicate(format: "identifier BEGINSWITH %@", p))
        case let .showing(w):
            // Checkbox values are numbers. CONTAINS on one throws inside the app's
            // snapshot evaluator, leaving XCTest waiting for a reply until timeout.
            return container.descendants(matching: .any)
                .matching(NSPredicate(format: "label CONTAINS %@ OR CAST(value, 'NSString') CONTAINS %@", w, w))
        case let .timelineRow(w):
            return container.descendants(matching: .any).matching(rowSays(w))
        case let .menuItem(t):
            return container.descendants(matching: .menuItem)
                .matching(NSPredicate(format: "title == %@ OR label == %@", t, t))
        case let .child(of, button):
            // Any type: a segmented picker's segments are radio buttons on macOS, not buttons.
            return container.descendants(matching: .any).matching(identifier: of)
                .descendants(matching: .any).matching(NSPredicate(format: "title == %@ OR label == %@", button, button))
        }
    }
}

/// A red that is the apparatus's, not the product's: staging was not achieved.
struct Apparatus: Error, CustomStringConvertible {
    let why: String
    init(_ why: String) { self.why = why }
    var description: String { "APPARATUS: \(why)" }
}

/// Neither verdict: the step was staged, yet what it judges could not be read within its bound,
/// so it is said once, as CANNOT MEASURE, and is never a pass.
struct CannotMeasure: Error, CustomStringConvertible {
    let why: String
    init(_ why: String) { self.why = why }
    var description: String { "CANNOT MEASURE: \(why)" }
}

/// What the daemon holds that an element is drawn from (a member, a keyring entry, a room), read
/// when the element is not shown: held, the app failed to show it (PRODUCT); not held, the staging
/// was not achieved (APPARATUS). Either way the red quotes what the daemon said.
struct Premise {
    let what: String
    let read: () -> (holds: Bool, said: String)
    init(_ what: String, _ read: @escaping () -> (holds: Bool, said: String)) {
        self.what = what
        self.read = read
    }
}

final class FirstRunProof: XCTestCase {
    private var daemon: Started?
    /// Dora's daemon, a peer whose clock is behind (step 3d): apparatus, stopped with the case.
    private var peer: Started?
    /// Erin and Fay are unpaired remote members, never eligible for alice's local trust rule.
    private var trustPeer: Started?
    /// Runs what the runner's sandbox forbids: every `vox`, the files, the echo services.
    private var stager: Stager!
    /// When another app took the foreground from a running Vox, and which: a display change or a
    /// person at the Mac, never the walkthrough (it quits Vox, and Vox's own panels are its own).
    private var lostForeground: [(at: Date, to: String)] = []
    private var expectedHTTPActivation: (bundleID: String, until: Date)?
    private var watchingForeground: NSObjectProtocol?
    private var watchingVox: NSObjectProtocol?
    /// Set while the proof itself has hidden or quit Vox (⌘H, ⌘Q), until Vox is active again:
    /// what takes the foreground meanwhile was handed it by the proof, not taken.
    private var handedOff = false
    private var readingNonUIOutcome = false
    private var immutableScratchFiles: [String] = []
    /// The person's clipboard as it was before the case: every item, every type, restored exactly
    /// in tearDown, red or green (app-proofs.sh restores it too, should the runner itself die).
    private var keptPasteboard: [[NSPasteboard.PasteboardType: Data]] = []

    override func setUpWithError() throws {
        // A case stops at its first red: one red, with its side, and no cascade behind it. A
        // combined mutant build (VOX_PROOF_CONTINUE=1) goes on, so each mutated claim says its own
        // red; whoever runs it keeps out any mutant whose red could follow from another's. A
        // case's closing `[proof]` line still prints there, and holds only in a run with no red.
        continueAfterFailure = ProcessInfo.processInfo.environment["VOX_PROOF_CONTINUE"] == "1"
        keptPasteboard = (NSPasteboard.general.pasteboardItems ?? []).map { item in
            Dictionary(uniqueKeysWithValues: item.types.compactMap { t in item.data(forType: t).map { (t, $0) } })
        }
        stager = try Stager.fromEnvironment()
        let workspace = NSWorkspace.shared
        watchingVox = workspace.notificationCenter.addObserver(
            forName: NSWorkspace.didActivateApplicationNotification, object: nil, queue: .main
        ) { [weak self] note in
            if (note.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication)?
                .bundleIdentifier == proofAppID { self?.handedOff = false }
        }
        watchingForeground = workspace.notificationCenter.addObserver(
            forName: NSWorkspace.didActivateApplicationNotification, object: nil, queue: .main
        ) { [weak self] note in
            guard self?.handedOff == false,
                  let app = note.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication,
                  app.bundleIdentifier != proofAppID,
                  app.processIdentifier != ProcessInfo.processInfo.processIdentifier,
                  // Vox's own file panel and previews run in system services of its own.
                  !(app.bundleIdentifier ?? "").hasPrefix("com.apple.appkit.xpc."),
                  !(app.bundleIdentifier ?? "").hasPrefix("com.apple.quicklook.") else { return }
            if let expected = self?.expectedHTTPActivation, app.bundleIdentifier == expected.bundleID,
               Date() <= expected.until {
                self?.expectedHTTPActivation = nil
                return
            }
            let at = Date()
            let to = app.localizedName ?? app.bundleIdentifier ?? "pid \(app.processIdentifier)"
            // Taken from a Vox that is still running 4 s later and not in front again: not Vox
            // quitting, and not a moment's loss a person clicks back from, as the proof does at
            // its next click or read (`bringBack`).
            DispatchQueue.main.asyncAfter(deadline: .now() + 4) {
                let voxRunning = NSRunningApplication.runningApplications(withBundleIdentifier: proofAppID)
                    .contains { !$0.isTerminated }
                let voxInFront = NSWorkspace.shared.frontmostApplication?.bundleIdentifier == proofAppID
                if voxRunning, !voxInFront, self?.handedOff == false {
                    self?.lostForeground.append((at, to))
                    print("[foreground] Vox lost the foreground to \(to) (\(app.bundleIdentifier ?? "?")) and is not in front 4 s later")
                }
            }
        }
    }

    override func tearDown() {
        // Restore owned immutable fixtures even when XCTest stops before Swift defers run.
        for path in immutableScratchFiles {
            let cleared = stager.run(["/usr/bin/chflags", "nouchg", path], env: [:])
            if cleared.status != 0 { XCTFail("APPARATUS: cannot restore scratch attach-file flags: \(cleared.out)") }
        }
        immutableScratchFiles = []
        // A red stops a case without running its `defer`s (continueAfterFailure is false), so the
        // Vox it started would still run into the next case: quit here each Vox this case started.
        for ui in launched where ui.state != .notRunning { ui.terminate() }
        launched = []
        if let watchingForeground { NSWorkspace.shared.notificationCenter.removeObserver(watchingForeground) }
        if let watchingVox { NSWorkspace.shared.notificationCenter.removeObserver(watchingVox) }
        peer?.terminate()
        trustPeer?.terminate()
        daemon?.terminate()
        // The person's clipboard back, exactly as it was.
        let board = NSPasteboard.general
        board.clearContents()
        let items = keptPasteboard.map { kept -> NSPasteboardItem in
            let item = NSPasteboardItem()
            for (type, data) in kept { item.setData(data, forType: type) }
            return item
        }
        if !items.isEmpty { board.writeObjects(items) }
        super.tearDown()
    }

    /// A PRODUCT red within 30 s of another app taking the foreground from a running Vox is the
    /// environment's, not the product's: a popover or a sheet closes when Vox loses the
    /// foreground, and a click or key in that time went elsewhere. It is recorded as APPARATUS,
    /// naming when and to what, with the read it would have been.
    override func record(_ issue: XCTIssue) {
        // CLI and recipient outcomes do not depend on which app owns the desktop.
        if readingNonUIOutcome { super.record(issue); return }
        let words = issue.compactDescription
        let product = words.range(of: "PRODUCT")
        let apparatus = words.range(of: "APPARATUS")
        guard let product, apparatus.map({ product.lowerBound < $0.lowerBound }) ?? true else {
            super.record(issue)
            return
        }
        var moved = issue
        if let cover = coveredBy() {
            moved.compactDescription = "APPARATUS: Vox's window is covered by \(cover), so a click or a read on it cannot be the product's; it read: \(words)"
        } else if let lost = lostForeground.last(where: { Date().timeIntervalSince($0.at) < 30 }) {
            let ago = String(format: "%.1f", Date().timeIntervalSince(lost.at))
            moved.compactDescription = "APPARATUS: Vox lost the foreground to \(lost.to) \(ago) s before this red, so what it read cannot be the product's; it read: \(words)"
        } else {
            super.record(issue)
            return
        }
        super.record(moved)
    }

    private func checkNonUI(_ assertion: () -> Void) {
        readingNonUIOutcome = true
        defer { readingNonUIOutcome = false }
        assertion()
    }

    /// Another app's window in front of Vox's main window and over a quarter of it (a person's
    /// window, a system overlay such as the screenshot tool's), by the window list's owner, layer
    /// and bounds only: never an image. Nil when nothing covers it, or Vox has no window.
    /// A window of the system's over the screen point `at` (nil: anywhere on screen) that takes
    /// clicks there and is no part of Vox: a Notification Center banner or panel, or the
    /// screenshot overlay (screencaptureui, "Screenshot"), which may be the person's own. Uses
    /// window ownership, layer and bounds, plus target hittability for Notification Center's
    /// transparent container. Never an image.
    /// Its owner, layer and bounds, else nil. Never stopped: waited out.
    private func systemOverlayOver(_ at: CGPoint?, targetHittable: Bool) -> String? {
        let windows = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements],
                                                 kCGNullWindowID) as? [[String: Any]] ?? []
        for w in windows {
            guard let owner = w[kCGWindowOwnerName as String] as? String,
                  owner == "Notification Center" || owner == "Screenshot",
                  (w[kCGWindowLayer as String] as? Int ?? -1) >= 0,
                  (w[kCGWindowAlpha as String] as? Double ?? 1) > 0,
                  let b = w[kCGWindowBounds as String] as? NSDictionary,
                  let r = CGRect(dictionaryRepresentation: b as CFDictionary),
                  at.map { r.contains($0) } ?? true else { continue }
            // Notification Center can own a transparent full-screen container while its
            // banner occupies only a corner. Its bounds alone do not show interception.
            // XCTest's hit eligibility permits the click; the journey still proves its result.
            // Screenshot overlays retain their existing guard regardless of hit eligibility.
            if owner == "Notification Center", targetHittable { continue }
            return "\(owner), layer \(w[kCGWindowLayer as String] ?? "?"), \(Int(r.width))×\(Int(r.height)) at \(Int(r.minX)),\(Int(r.minY))"
        }
        return nil
    }

    /// Vox back in front, as a person clicks back into it: activated, and once more after 2 s if
    /// it did not come. Whether it is in front.
    private func bringBack(_ ui: XCUIApplication) -> Bool {
        for _ in 0..<2 where ui.state != .runningForeground {
            ui.activate()
            _ = ui.wait(for: .runningForeground, timeout: 2)
        }
        return ui.state == .runningForeground
    }

    /// macOS's own question "Allow “Vox” to find devices on local networks?" (R35/SP-3): asked
    /// once, when Vox first reaches the local network, by a dialog of macOS's
    /// (com.apple.UserNotificationCenter) that disables every control of Vox's while it shows.
    /// A person answers it, Allow, and goes on; so does the proof. Only a question whose subject
    /// is this app, by the name macOS gives it ("Vox", or the bundle's own name), is answered, and
    /// only by the one Allow in that question's own dialog: another app's question is never
    /// answered. Nil when no such question shows or it was answered; else what it says and why it
    /// stays (no single Allow in its dialog, or still shown 20 s after Allow).
    private func localNetworkQuestionStayed() -> String? {
        let centre = XCUIApplication(bundleIdentifier: "com.apple.UserNotificationCenter")
        guard centre.state != .notRunning else { return nil }
        let names = Set(["Vox"] + NSRunningApplication.runningApplications(withBundleIdentifier: proofAppID)
            .compactMap(\.localizedName))
        let subjects = names.flatMap { ["“\($0)”", "\"\($0)\""] }
        let says = { (words: String) in
            NSPredicate(format: "label CONTAINS %@ OR value CONTAINS %@", words, words)
        }
        let asks = NSCompoundPredicate(andPredicateWithSubpredicates: [
            says("find devices on local networks"),
            NSCompoundPredicate(orPredicateWithSubpredicates: subjects.map(says)),
        ])
        // The question's own dialog: a dialog, else a window, of macOS's that holds it.
        guard let dialog = [centre.dialogs, centre.windows].lazy
            .map({ $0.containing(asks).firstMatch }).first(where: { $0.exists }) else { return nil }
        let question = dialog.descendants(matching: .any).matching(asks).firstMatch
        guard question.exists else { return nil }
        let words = question.label.isEmpty ? (question.value as? String ?? "") : question.label
        let allows = dialog.buttons.matching(NSPredicate(format: "label == %@ OR title == %@", "Allow", "Allow"))
        guard allows.count == 1 else { return "\"\(words)\" offered \(allows.count) Allow buttons in its dialog, not one" }
        print("[proof] macOS asked \"\(words)\"; answered Allow, as a person does")
        allows.firstMatch.click()
        let goneBy = Date().addingTimeInterval(20)
        while question.exists, Date() < goneBy { Thread.sleep(forTimeInterval: 0.25) }
        return question.exists ? "\"\(words)\" stayed 20 s after Allow was clicked" : nil
    }

    private func coveredBy() -> String? {
        guard let vox = NSRunningApplication.runningApplications(withBundleIdentifier: proofAppID)
            .first(where: { !$0.isTerminated && ($0.bundleURL?.path.contains("/target/xcode/") ?? false) })
        else { return nil }
        let windows = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements],
                                                 kCGNullWindowID) as? [[String: Any]] ?? []
        func bounds(_ w: [String: Any]) -> CGRect {
            guard let b = w[kCGWindowBounds as String] as? NSDictionary else { return .null }
            return CGRect(dictionaryRepresentation: b as CFDictionary) ?? .null
        }
        func pid(_ w: [String: Any]) -> pid_t { (w[kCGWindowOwnerPID as String] as? Int).map(pid_t.init) ?? 0 }
        func layer(_ w: [String: Any]) -> Int { w[kCGWindowLayer as String] as? Int ?? 0 }
        // Front to back: Vox's largest normal window, and what is listed before it.
        guard let mine = windows.enumerated()
            .filter({ pid($0.element) == vox.processIdentifier && layer($0.element) == 0 })
            .max(by: { bounds($0.element).width * bounds($0.element).height
                       < bounds($1.element).width * bounds($1.element).height }) else { return nil }
        let area = bounds(mine.element)
        for w in windows.prefix(mine.offset) {
            let owner = w[kCGWindowOwnerName as String] as? String ?? "?"
            // The menu bar, and the overlay macOS shows while XCTest drives the Mac, which takes
            // no clicks, are always in front.
            // Notification Center is left to tap(), which waits out a banner over what it clicks:
            // its host window spans the screen's side whenever any app's banner shows (the
            // person's own Vox's too), so its being there says nothing about this red.
            guard pid(w) != vox.processIdentifier, owner != "Window Server", owner != "AutomationModeUI",
                  owner != "Notification Center",
                  layer(w) >= 0, (w[kCGWindowAlpha as String] as? Double ?? 1) > 0 else { continue }
            let over = bounds(w).intersection(area)
            if !over.isNull, over.width * over.height > area.width * area.height / 4 {
                return "\(owner) (layer \(layer(w)), \(Int(over.width))×\(Int(over.height)) of Vox's \(Int(area.width))×\(Int(area.height)))"
            }
        }
        return nil
    }

    /// The login item's daemon ended on a refusal no retry changes (`vox daemon --login-item`
    /// writes why to ~/Library/Logs/Vox/login-item.log): with Keep Running chosen and the daemon
    /// unreachable, the app quotes that line and offers Turn Keep Running Off, which keeps the
    /// answer as Not Now (ADR-014 M-8). Staged in scratch: a data root of an earlier release, the
    /// Keep Running answer, and the log under a scratch HOME; no login item is registered.
    /// Mutation: the app not reading the log → red at the quoted line.
    func testALoginItemThatWillNotStartIsSaidWithAWayOut() throws {
        let env = ProcessInfo.processInfo.environment
        guard let appPath = env["VOX_PROOF_APP"], let scratchPath = env["VOX_PROOF_SCRATCH"] else {
            throw Apparatus("VOX_PROOF_APP and VOX_PROOF_SCRATCH are set by scripts/app-proofs.sh")
        }
        let root = URL(fileURLWithPath: scratchPath).appendingPathComponent("login-item")
        let data = root.appendingPathComponent("data").path
        let config = root.appendingPathComponent("config").path
        let home = root.appendingPathComponent("home").path
        // A data root no daemon can serve (a file where its directory would be), so the daemon
        // Vox starts stops as it starts; the answer Keep Running; and the line the login item's
        // daemon wrote as it ended. (An earlier release's data root is the welcome's to move
        // aside, #576, not this screen's.)
        try stager.write(Data("not a data directory".utf8), to: data)
        try stager.write(Data("keep\n".utf8), to: config + "/app/login-item")
        let reason = "vox daemon will not start: STAGED-REASON is not a Vox data directory this version reads"
        try stager.write(Data("1791262600000 \(reason)\n".utf8),
                         to: home + "/Library/Logs/Vox/login-item.log")

        let ui = voxApp(appPath)
        ui.launchEnvironment = ["VOX_DATA_DIR": data, "VOX_CONFIG_DIR": config, "HOME": home,
                                "VOX_PROXY": "127.0.0.1:0"]
        try launchVox(ui, appPath, env: ui.launchEnvironment, scratch: scratchPath)
        defer { ui.terminate() }
        let said = Key.id("login-item-said")
        let quoted = words(ui, said, timeout: 30,
                           "with Keep Running chosen and its daemon refusing for good, the app must quote the login item's own line",
                           until: { $0.contains("STAGED-REASON is not a Vox data directory this version reads") }) ?? ""
        present(ui, Key.id("start-failure-copy"), timeout: 5,
                "the failure's own sentence must be under Details, with Copy")
        tap(ui, Key.id("login-item-off"), "Turn Keep Running Off")
        if !el(ui, said).waitForNonExistence(timeout: 30) {
            XCTFail("PRODUCT: Turn Keep Running Off must leave Keep Running off; the login item's line is still shown: \(shown(el(ui, said)))")
        }
        let answer = stager.run(["/bin/cat", config + "/app/login-item"], env: [:]).out
        XCTAssertEqual(answer.trimmingCharacters(in: .whitespacesAndNewlines), "no",
                       "PRODUCT: Turn Keep Running Off must keep the answer as Not Now; the answer file says \(answer.debugDescription)")
        print("[proof] login item: quoted \"\(quoted)\"; after Turn Keep Running Off the answer is \(answer.debugDescription)")
    }

    /// Keep Running changes only its login item, independently of Ready/Locked node credentials.
    /// Return still answers nothing. The existing stand-in prevents real launchd registration.
    /// This journey proves restart, protected Forget/Unlock, retained room contents and
    /// passphraseless readiness. Actual update and reboot remain pending, separate outcomes.
    func testKeepRunningCanBeTurnedOffAndOnWhileVoxRuns() throws {
        let env = ProcessInfo.processInfo.environment
        guard let appPath = env["VOX_PROOF_APP"], let scratchPath = env["VOX_PROOF_SCRATCH"] else {
            throw Apparatus("VOX_PROOF_APP and VOX_PROOF_SCRATCH are set by scripts/app-proofs.sh")
        }
        let exe = appPath + "/Contents/MacOS/Vox"
        guard stager.run(["/usr/bin/grep", "-q", "vox-proof-service-stand-in", exe], env: [:]).status == 0 else {
            throw Apparatus("\(exe) carries no stand-in background items (VOX_PROOF_STUB_SERVICES): it would register a real login item, which runs on the real profile; build it with scripts/app-proofs.sh")
        }
        let vox = URL(fileURLWithPath: appPath).appendingPathComponent("Contents/Helpers/vox").path
        let root = URL(fileURLWithPath: scratchPath).appendingPathComponent("keep-running")
        let data = root.appendingPathComponent("data").path
        let config = root.appendingPathComponent("config").path
        let home = root.appendingPathComponent("home").path
        guard let knobs = env["VOX_PROOF_KNOBS_VOX"], !knobs.isEmpty else {
            throw Apparatus("VOX_PROOF_KNOBS_VOX is required for this journey's isolated Keychain")
        }
        let keychain = root.appendingPathComponent("identity.keychain-db").path
        let madeRoot = stager.run(["/bin/mkdir", "-p", root.path], env: [:])
        let hasKnob = stager.run(["/usr/bin/python3", "-c",
            "import sys; sys.exit(0 if b'VOX_TEST_KEYCHAIN' in open(sys.argv[1],'rb').read() else 1)", knobs], env: [:])
        guard madeRoot.status == 0, hasKnob.status == 0 else {
            throw Apparatus("cannot stage a scratch Keychain: the directory or daemon test knob is missing")
        }
        let madeKeychain = stager.run(["/usr/bin/security", "create-keychain", "-p", "", keychain],
                                     env: ["HOME": root.path])
        guard madeKeychain.status == 0 else {
            throw Apparatus("cannot create this journey's private Keychain: \(madeKeychain.out)")
        }
        let voxEnv = ["VOX_DATA_DIR": data, "VOX_CONFIG_DIR": config, "VOX_PROXY": "127.0.0.1:0",
                      "VOX_TEST_KEYCHAIN": keychain, "HOME": home]
        // The owned apparatus daemon stores supplied secrets in this scratch Keychain through
        // real Security APIs. The app and CLI remain ordinary; the first-run question is unanswered.
        daemon = try start(knobs, ["daemon", "--listen", "127.0.0.1:0"], env: voxEnv,
                           until: "vox daemon: control socket")
        let pass = root.appendingPathComponent("alice.pass").path
        try stager.write(Data("alice identity\n".utf8), to: pass)
        try staged(vox, ["node", "create", "alice", "--passphrase-file", pass], env: voxEnv)
        try staged(vox, ["node", "attach", "alice", "--keep", "--passphrase-file", pass], env: voxEnv)
        let plainPass = root.appendingPathComponent("plain-empty.pass").path
        try stager.write(Data(), to: plainPass)
        try staged(vox, ["node", "create", "plain", "--passphrase-file", plainPass], env: voxEnv)
        try staged(vox, ["node", "unlock", "plain", "--passphrase-file", plainPass], env: voxEnv)
        let roomPass = root.appendingPathComponent("room.pass").path
        try stager.write(Data("lifecycle room\n".utf8), to: roomPass)
        try staged(vox, ["room", "create", "--node", "alice", "--passphrase-file", roomPass,
                         "--name", "lifecycle"], env: voxEnv)
        let room = try line(staged(vox, ["room", "list", "--node", "alice"], env: voxEnv)) {
            $0.contains(" lifecycle")
        }.split(whereSeparator: \.isWhitespace).first.map(String.init) ?? ""
        try staged(vox, ["room", "post", "--node", "alice", room, "LIFECYCLE-BODY-PRESERVED"], env: voxEnv)
        try staged(vox, ["computer", "personal", "alice"], env: voxEnv)
        // A file's words, or "" when there is none (its absence is what Return must leave).
        func read(_ name: String) -> String {
            stager.run(["/bin/sh", "-c", "cat \"$0\" 2>/dev/null", config + "/app/" + name], env: [:]).out
                .trimmingCharacters(in: .whitespacesAndNewlines)
        }
        func settle(_ name: String, _ want: (String) -> Bool) -> String {
            var got = read(name)
            let until = Date().addingTimeInterval(10)
            while !want(got) && Date() < until {
                Thread.sleep(forTimeInterval: 0.25)
                got = read(name)
            }
            return got
        }

        let ui = voxApp(appPath)
        ui.launchEnvironment = voxEnv.merging(["HOME": home]) { $1 }
        try launchVox(ui, appPath, env: ui.launchEnvironment, scratch: scratchPath)
        defer { ui.terminate() }
        // First run (proposal 2): the question says what Keep Running does and where to turn it
        // off, and Return answers nothing: neither button is the default, so a login item is
        // added only by choosing Keep Running.
        let why = Key.id("login-item-why")
        words(ui, why, timeout: 30,
              "at first run the app must say what Keep Running does and where to turn it off",
              until: { $0.contains("keeps Vox running in the background while you're logged in, even with the app closed")
                  && $0.contains("You can turn this off in Settings or the Vox menu") })
        ui.typeKey(.return, modifierFlags: [])
        Thread.sleep(forTimeInterval: 3)
        let afterReturn = (read("login-item"), read("proof-login-item"))
        XCTAssertTrue(afterReturn.0.isEmpty && afterReturn.1.isEmpty && el(ui, why).exists,
                      "PRODUCT: Return at the first-run question must answer nothing (no default button): the answer file says \(afterReturn.0.debugDescription), the login item was left \(afterReturn.1.debugDescription), and the question is \(el(ui, why).exists ? "still shown" : "gone")")
        tap(ui, Key.id("login-item-keep"), "Keep Running at first run")
        let answerFirst = settle("login-item") { $0 == "keep" }
        let itemFirst = settle("proof-login-item") { $0.hasPrefix("registered") }
        XCTAssertTrue(answerFirst == "keep" && itemFirst.hasPrefix("registered"),
                      "PRODUCT: Keep Running at first run must keep the answer and register the login item; the answer is \(answerFirst.debugDescription), the login item was left \(itemFirst.debugDescription)")
        present(ui, Key.id("attached"), timeout: 60,
                "with Keep Running chosen and alice kept and attached, the app must open acting as alice")

        // Public Ready is the staging premise; restart below proves remembered credentials.
        func aliceLine() -> String {
            run(vox, ["node", "list"], env: voxEnv).out.split(separator: "\n")
                .map(String.init).first { $0.hasPrefix("alice") } ?? ""
        }
        let keptBefore = aliceLine()
        guard keptBefore.contains("Ready") else {
            throw Apparatus("staging not achieved: node alice is not Ready before the case; `vox node list` says \(keptBefore.debugDescription)")
        }

        let voxMenu = ui.menuBars.menuBarItems["Vox"]
        guard voxMenu.waitForExistence(timeout: 10) else {
            throw Apparatus("XCTest finds no Vox menu in the menu bar")
        }
        // Off changes only the login item, independently of node readiness.
        voxMenu.click()
        tap(ui, Key.menuItem("Turn Keep Running Off"), "Vox > Turn Keep Running Off while Vox runs")
        let answerOff = settle("login-item") { $0 == "no" }
        let itemOff = settle("proof-login-item") { $0.hasPrefix("unregistered") }
        XCTAssertTrue(answerOff == "no" && itemOff.hasPrefix("unregistered"),
                      "PRODUCT: Keep Running Off must unregister only the login item")
        let offNodes = try staged(vox, ["node", "list"], env: voxEnv)
        XCTAssertTrue(nodeLine(offNodes, "alice")?.contains("Ready") == true
                      && nodeLine(offNodes, "plain")?.contains("Ready") == true,
                      "PRODUCT: Keep Running Off must leave both protected and passphraseless nodes Ready; \(offNodes)")
        // On again.
        voxMenu.click()
        tap(ui, Key.menuItem("Keep Running While Logged In"),
            "after Turn Keep Running Off, Vox > Keep Running While Logged In")
        let answerOn = settle("login-item") { $0 == "keep" }
        let itemOn = settle("proof-login-item") { $0.hasPrefix("registered") }
        XCTAssertTrue(answerOn == "keep" && itemOn.hasPrefix("registered"),
                      "PRODUCT: Vox > Keep Running While Logged In must keep the answer as Keep Running and register the login item; the answer is \(answerOn.debugDescription), the login item was left \(itemOn.debugDescription)")
        XCTAssertNil(locate(ui, Key.id("keep-node-why")),
                     "PRODUCT: Keep Running must not offer optional credential storage")
        voxMenu.click()
        tap(ui, Key.menuItem("Turn Keep Running Off"), "Keep Running Off before restarting")
        guard settle("login-item", { $0 == "no" }) == "no",
              settle("proof-login-item", { $0.hasPrefix("unregistered") }).hasPrefix("unregistered") else {
            throw Product("Keep Running must be Off before testing remembered-node restart")
        }
        // Restart the actual owned daemon with the same private Security keychain. This is
        // restart evidence only; update and reboot are still separate pending journeys.
        daemon?.terminate()
        daemon = try start(knobs, ["daemon", "--listen", "127.0.0.1:0"], env: voxEnv,
                           until: "vox daemon: control socket")
        let restarted = try restoredNodes(vox, env: voxEnv) {
            nodeLine($0, "alice")?.contains("Ready") == true
                && nodeLine($0, "plain")?.contains("Ready") == true
        }
        XCTAssertTrue(nodeLine(restarted, "alice")?.contains("Ready") == true
                      && nodeLine(restarted, "plain")?.contains("Ready") == true,
                      "PRODUCT: remembered nodes must return Ready within 90 s after restart; \(restarted)")
        words(ui, Key.id("machine-alice"), timeout: 90,
              "the app must recover alice Ready after restart with Keep Running Off",
              until: { $0 == "alice Ready" })
        words(ui, Key.id("machine-plain"), timeout: 60,
              "the app must recover the passphraseless node Ready after restart",
              until: { $0 == "plain Ready" })
        // Query metadata only in this owned Keychain: never ask Security to print a secret.
        let keychainAccount = data + "/nodes/alice"
        func storedCredential() -> (status: Int32, out: String) {
            let result = stager.run(["/usr/bin/security", "find-generic-password", "-s", "us.vox.node",
                                     "-a", keychainAccount, keychain], env: ["HOME": home])
            return (result.status, result.out)
        }
        guard storedCredential().status == 0 else {
            throw Apparatus("the protected node's credential was not staged in this private Keychain")
        }
        ui.menuBars.menuBarItems["Node"].click()
        tap(ui, Key.menuItem("Forget"), "Forget this window's protected node")
        guard present(ui, Key.showing("Node alice is Locked."), timeout: 30,
                      "Forget must keep this window's identity and say Locked") else { return }
        let removedCredential = storedCredential()
        XCTAssertTrue(removedCredential.status == 44
                        && removedCredential.out.contains("could not be found"),
                      "PRODUCT: Forget must remove the stored credential from this private Keychain; Security status \(removedCredential.status), \(removedCredential.out)")
        daemon?.terminate()
        daemon = try start(knobs, ["daemon", "--listen", "127.0.0.1:0"], env: voxEnv,
                           until: "vox daemon: control socket")
        let forgotten = try restoredNodes(vox, env: voxEnv) { nodeLine($0, "alice")?.contains("Locked") == true }
        XCTAssertTrue(nodeLine(forgotten, "alice")?.contains("Locked") == true,
                      "PRODUCT: Forget must remain Locked across restart; \(forgotten)")
        tap(ui, Key.id("attach-again"), "Unlock the same node")
        guard present(ui, Key.id("attach-node-passphrase"), timeout: 20,
                      "Unlock must open this node's passphrase sheet") else { return }
        type(ui, Key.id("attach-node-passphrase"), "wrong identity", "wrong Unlock passphrase")
        tap(ui, Key.id("attach-node"), "Unlock with the wrong passphrase")
        guard present(ui, Key.id("attach-node-passphrase"), timeout: 20,
                      "wrong passphrase must keep Unlock available") else { return }
        XCTAssertTrue(nodeLine(try staged(vox, ["node", "list"], env: voxEnv), "alice")?.contains("Locked") == true,
                      "PRODUCT: wrong Unlock passphrase must leave alice Locked")
        tap(ui, Key.id("attach-node-passphrase"), "replace the wrong passphrase")
        ui.typeKey("a", modifierFlags: .command)
        el(ui, Key.id("attach-node-passphrase")).typeText("alice identity")
        tap(ui, Key.id("attach-node"), "Unlock with the correct passphrase")
        guard present(ui, Key.id("attached"), timeout: 60,
                      "correct Unlock must return the same window to Ready") else { return }
        let preserved = try staged(vox, ["room", "read", "--node", "alice", room], env: voxEnv)
        XCTAssertTrue(preserved.contains("LIFECYCLE-BODY-PRESERVED"),
                      "PRODUCT: Forget and Unlock must preserve the original room body; \(preserved)")
        // A real storage refusal after Unlock leaves live keys Ready, but must never hide
        // the failure to remember them. Only this owned scratch attach file is immutable.
        try staged(vox, ["node", "lock", "alice"], env: voxEnv)
        guard words(ui, Key.id("node-stopped"), timeout: 30,
                    "external lock must stage the initiating inline Unlock surface",
                    until: { $0.contains("Locked") }) != nil else { return }
        let attachFile = data + "/.daemon/attach"
        guard stager.run(["/bin/test", "-f", attachFile], env: [:]).status == 0 else {
            throw Apparatus("the owned scratch attach file is absent")
        }
        immutableScratchFiles.append(attachFile)
        guard stager.run(["/usr/bin/chflags", "uchg", attachFile], env: [:]).status == 0 else {
            throw Apparatus("cannot make the owned scratch attach file immutable")
        }
        defer { _ = stager.run(["/usr/bin/chflags", "nouchg", attachFile], env: [:]) }
        let blocked = stager.run(["/usr/bin/python3", "-c",
            "import os,sys; p=sys.argv[1]; probe=p+'.proof-probe'; open(probe,'w').write('probe')\ntry:\n os.replace(probe,p)\nexcept OSError:\n print('REPLACEMENT-BLOCKED'); sys.exit(0)\nfinally:\n if os.path.exists(probe): os.unlink(probe)\nsys.exit(1)", attachFile], env: [:])
        guard blocked.status == 0 && blocked.out.contains("REPLACEMENT-BLOCKED") else {
            throw Apparatus("atomic replacement refusal was not staged for the scratch attach file: \(blocked.out)")
        }
        type(ui, Key.id("node-stopped-passphrase"), "alice identity", "correct inline Unlock during storage refusal")
        tap(ui, Key.id("node-stopped-attach"), "Unlock while remembering is refused")
        let refusedRemember = try restoredNodes(vox, env: voxEnv) { nodeLine($0, "alice")?.contains("Ready") == true }
        XCTAssertTrue(nodeLine(refusedRemember, "alice")?.contains("Ready") == true
                      && nodeLine(refusedRemember, "alice")?.contains("(remembered)") == false,
                      "PRODUCT: failed remembering must leave alice Ready without claiming remembered credentials; \(refusedRemember)")
        guard words(ui, Key.id("node-stopped-unlock-error"), timeout: 30,
                    "Ready must not hide the initiating Unlock's remembering refusal",
                    until: { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }) != nil else { return }
        guard present(ui, Key.id("node-unlock-retry"), timeout: 20,
                      "the Ready node's remembering refusal must offer Retry Unlock") else { return }
        let writable = stager.run(["/usr/bin/chflags", "nouchg", attachFile], env: [:])
        guard writable.status == 0 else { throw Apparatus("cannot restore scratch attach-file writability: \(writable.out)") }
        immutableScratchFiles.removeAll { $0 == attachFile }
        tap(ui, Key.id("node-unlock-retry"), "Retry Unlock after restoring writable storage")
        guard present(ui, Key.id("attach-node-passphrase"), timeout: 20,
                      "Ready Retry must open the same node's Unlock sheet") else { return }
        type(ui, Key.id("attach-node-passphrase"), "alice identity", "remember alice after repairing storage")
        tap(ui, Key.id("attach-node"), "Retry remembered Unlock")
        guard words(ui, Key.id("attached"), timeout: 60,
                    "Retry must leave the same alice window Ready", until: { $0 == "node alice, Ready" }) != nil else { return }
        missingWithin(ui, Key.id("node-stopped-unlock-error"), 15,
                      "successful Retry must retire the remembering refusal")
        let rememberedAgain = try staged(vox, ["node", "list"], env: voxEnv)
        XCTAssertTrue(nodeLine(rememberedAgain, "alice")?.contains("Ready") == true
                      && nodeLine(rememberedAgain, "alice")?.contains("(remembered)") == true,
                      "PRODUCT: repaired Retry Unlock must remember alice; \(rememberedAgain)")
        try staged(vox, ["node", "lock", "plain"], env: voxEnv)
        daemon?.terminate()
        daemon = try start(knobs, ["daemon", "--listen", "127.0.0.1:0"], env: voxEnv,
                           until: "vox daemon: control socket")
        let plainAfterForget = try restoredNodes(vox, env: voxEnv) {
            nodeLine($0, "plain")?.contains("Ready") == true
                && nodeLine($0, "alice")?.contains("Ready") == true
        }
        XCTAssertTrue(nodeLine(plainAfterForget, "plain")?.contains("Ready") == true,
                      "PRODUCT: a passphraseless node must remain Ready through Forget and restart; \(plainAfterForget)")
        XCTAssertTrue(nodeLine(plainAfterForget, "alice")?.contains("Ready") == true,
                      "PRODUCT: Unlock in the app must remember alice even with Keep Running Off; \(plainAfterForget)")
        words(ui, Key.id("machine-alice"), timeout: 90,
              "alice unlocked in the app must return Ready after restart without another passphrase",
              until: { $0 == "alice Ready" })
        XCTAssertEqual(read("login-item"), "no", "PRODUCT: Unlock must leave Keep Running Off")
        tap(ui, Key.id("room-lifecycle"), "Open the retained room after the app's remembered Unlock and restart")
        present(ui, Key.showing("LIFECYCLE-BODY-PRESERVED"), timeout: 30,
                "alice's original complete message must remain visible after remembered Unlock and restart")
        handOff(ui, "q")
        guard ui.wait(for: .notRunning, timeout: 15) else {
            throw Product("public Quit must stop Alice's window before staging the plain-node client")
        }
        // Select the next scratch client's saved node through the daemon authority before launch.
        // This stages the acting identity; it does not claim Forget changes a window's identity.
        try staged(vox, ["computer", "personal", "plain"], env: voxEnv)
        try launchVox(ui, appPath, env: ui.launchEnvironment, scratch: scratchPath)
        guard words(ui, Key.id("attached"), timeout: 60,
                    "the next client must actually act as the passphraseless node Ready",
                    until: { $0 == "node plain, Ready" }) != nil else { return }
        ui.menuBars.menuBarItems["Node"].click()
        tap(ui, Key.menuItem("Forget"), "Forget the acting passphraseless node")
        guard words(ui, Key.id("attached"), timeout: 30,
                    "native Forget must keep the same passphraseless node's usable Ready window",
                    until: { $0 == "node plain, Ready" }, sibling: Key.id("attach-again")) != nil else { return }
        guard present(ui, Key.id("sidebar-add"), timeout: 10,
                      "the passphraseless Ready window must retain its room controls") else { return }
        tap(ui, Key.id("sidebar-add"), "Use the passphraseless window after Forget")
        tap(ui, Key.id("sidebar-new-room"), "New Room after Forget")
        guard present(ui, Key.id("room-form-name"), timeout: 20,
                      "native Forget must leave the passphraseless node's room workflow usable") else { return }
        ui.typeKey(.escape, modifierFlags: [])
        XCTAssertNil(locate(ui, Key.showing("Node plain is Locked.")),
                     "PRODUCT: a passphraseless node must never become Locked after native Forget")
        let nativePlain = try staged(vox, ["node", "list"], env: voxEnv)
        XCTAssertTrue(nodeLine(nativePlain, "plain")?.contains("Ready") == true,
                      "PRODUCT: native Forget must leave the acting passphraseless node Ready; \(nativePlain)")
        // Nothing here registered a real login item: none is loaded for this user.
        let uid = stager.run(["/usr/bin/id", "-u"], env: [:]).out.trimmingCharacters(in: .whitespacesAndNewlines)
        // Only the proof build's own: the person's own Vox (us.vox.app) may have its login item
        // loaded, and launchd names whose it is.
        let loaded = stager.run(["/bin/launchctl", "print", "gui/\(uid)/us.vox.daemon"], env: [:])
        let proofs = loaded.status == 0 && loaded.out.contains("parent bundle identifier = \(proofAppID)\n")
        XCTAssertFalse(proofs,
                       "PRODUCT: Vox Proof's login item is loaded after this case: the app registered a real one past its stand-in (app-proofs.sh refused to start with one loaded): \(loaded.out.prefix(200))")
        print("[proof] keep running: off kept \(answerOff.debugDescription) and left the login item \(itemOff.debugDescription); on kept \(answerOn.debugDescription) and left it \(itemOn.debugDescription)")
    }

    /// Settings (⌘,), v0.4.1, the UX review's proposal 1, alone. Staged by `vox`: node alice kept
    /// (`--keep`), first run answered Keep Running with alice chosen, the menu bar item off, the
    /// stand-in login item registered as approved. Keep Running is turned off and on last: on
    /// again, the app offers to keep alice, which Escape leaves.
    /// - **menu bar**: Settings' "Show Vox in the menu bar" turns the item on and off again, kept
    ///   in `<config>/app/menubar`. Mutation: the toggle's setter dropped → red at "on".
    /// - **keep running**: Settings' switch turns Keep Running off and on, the answer and the
    ///   stand-in login item following, and the Vox menu agrees (one implementation, #571).
    ///   Mutation: the switch's setter dropped → red at "no".
    /// - **text size**: Settings' Text size sets the app's size (the defaults key View > Bigger
    ///   uses) and sets it back. Mutation: setTextSize a no-op → red at 1.3.
    ///
    /// **No login item is registered**: the same stand-in as testKeepRunning…; the case refuses an
    /// executable without it.
    func testSettingsKeepRunningMenuBarAndTextSize() throws {
        let env = ProcessInfo.processInfo.environment
        guard let appPath = env["VOX_PROOF_APP"], let scratchPath = env["VOX_PROOF_SCRATCH"] else {
            throw Apparatus("VOX_PROOF_APP and VOX_PROOF_SCRATCH are set by scripts/app-proofs.sh")
        }
        let exe = appPath + "/Contents/MacOS/Vox"
        guard stager.run(["/usr/bin/grep", "-q", "vox-proof-service-stand-in", exe], env: [:]).status == 0 else {
            throw Apparatus("\(exe) carries no stand-in background items (VOX_PROOF_STUB_SERVICES): it would register a real login item, which runs on the real profile; build it with scripts/app-proofs.sh")
        }
        let vox = URL(fileURLWithPath: appPath).appendingPathComponent("Contents/Helpers/vox").path
        let root = URL(fileURLWithPath: scratchPath).appendingPathComponent("settings")
        let data = root.appendingPathComponent("data").path
        let config = root.appendingPathComponent("config").path
        let home = root.appendingPathComponent("home").path
        guard let knobs = env["VOX_PROOF_KNOBS_VOX"], !knobs.isEmpty else {
            throw Apparatus("VOX_PROOF_KNOBS_VOX is required for this journey's isolated Keychain")
        }
        let keychain = root.appendingPathComponent("identity.keychain-db").path
        let madeRoot = stager.run(["/bin/mkdir", "-p", root.path], env: [:])
        let hasKnob = stager.run(["/usr/bin/python3", "-c",
            "import sys; sys.exit(0 if b'VOX_TEST_KEYCHAIN' in open(sys.argv[1],'rb').read() else 1)", knobs], env: [:])
        guard madeRoot.status == 0, hasKnob.status == 0 else {
            throw Apparatus("cannot stage a scratch Keychain: the directory or daemon test knob is missing")
        }
        let madeKeychain = stager.run(["/usr/bin/security", "create-keychain", "-p", "", keychain],
                                     env: ["HOME": root.path])
        guard madeKeychain.status == 0 else {
            throw Apparatus("cannot create this journey's private Keychain: \(madeKeychain.out)")
        }
        let voxEnv = ["VOX_DATA_DIR": data, "VOX_CONFIG_DIR": config, "VOX_PROXY": "127.0.0.1:0",
                      "VOX_TEST_KEYCHAIN": keychain]
        daemon = try start(knobs, ["daemon", "--listen", "127.0.0.1:0"], env: voxEnv,
                           until: "vox daemon: control socket")
        // Alice kept as Keep Running keeps a node (`--keep`, its passphrase from a scratch file: the
        // Keychain is the person's, never a proof's), so the app opens acting as her.
        let pass = root.appendingPathComponent("alice.pass").path
        try stager.write(Data("alice identity\n".utf8), to: pass)
        try staged(vox, ["node", "create", "alice", "--passphrase-file", pass], env: voxEnv)
        try staged(vox, ["node", "attach", "alice", "--keep", "--passphrase-file", pass], env: voxEnv)
        try stager.write(Data("keep\n".utf8), to: config + "/app/login-item")
        try staged(vox, ["computer", "personal", "alice"], env: voxEnv)
        try stager.write(Data("off\n".utf8), to: config + "/app/menubar")
        try stager.write(Data("registered vox-proof-service-stand-in\n".utf8),
                         to: config + "/app/proof-login-item")
        func read(_ name: String) -> String {
            stager.run(["/bin/cat", config + "/app/" + name], env: [:]).out
                .trimmingCharacters(in: .whitespacesAndNewlines)
        }
        func settle(_ name: String, _ want: (String) -> Bool) -> String {
            var got = read(name)
            let until = Date().addingTimeInterval(10)
            while !want(got) && Date() < until {
                Thread.sleep(forTimeInterval: 0.25)
                got = read(name)
            }
            return got
        }
        /// The app's text size as View > Bigger keeps it, in its defaults (read, never written):
        /// the domain of the bundle under proof, whatever its identifier.
        let domain = stager.run(["/usr/bin/defaults", "read", appPath + "/Contents/Info", "CFBundleIdentifier"],
                                env: [:]).out.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !domain.isEmpty else { throw Apparatus("\(appPath) has no CFBundleIdentifier to read its text size under") }
        func textScale() -> String {
            stager.run(["/usr/bin/defaults", "read", domain, "textScale"], env: [:]).out
                .trimmingCharacters(in: .whitespacesAndNewlines)
        }

        let ui = voxApp(appPath)
        ui.launchEnvironment = voxEnv.merging(["HOME": home]) { $1 }
        try launchVox(ui, appPath, env: ui.launchEnvironment, scratch: scratchPath)
        defer { ui.terminate() }
        present(ui, Key.id("attached"), timeout: 60,
                "with Keep Running chosen and alice needing no passphrase, the app must open attached as alice")

        // Settings, by ⌘, as a person opens it.
        ui.typeKey(",", modifierFlags: .command)
        present(ui, Key.id("settings-menu-bar"), timeout: 10, "⌘, must open Settings")

        // menu bar: on, then off again.
        tap(ui, Key.id("settings-menu-bar"), "Settings > Show Vox in the menu bar")
        let barOn = settle("menubar") { $0 == "on" }
        tap(ui, Key.id("settings-menu-bar"), "Settings > Show Vox in the menu bar, again")
        let barOff = settle("menubar") { $0 == "off" }
        XCTAssertTrue(barOn == "on" && barOff == "off",
                      "PRODUCT: Settings > Show Vox in the menu bar must turn the item on and off; the choice was kept as \(barOn.debugDescription), then \(barOff.debugDescription)")

        // text size: 130%, then back to Actual Size.
        let before = textScale()
        tap(ui, Key.id("settings-text-size"), "Settings > Text size")
        tap(ui, Key.menuItem("130%"), "Settings > Text size > 130%")
        var scaled = textScale()
        let until = Date().addingTimeInterval(10)
        while scaled != "1.3" && Date() < until { Thread.sleep(forTimeInterval: 0.25); scaled = textScale() }
        // The window is drawn again at the new size, so the control is looked up afresh.
        tap(ui, Key.id("settings-text-size"), "Settings > Text size, again")
        tap(ui, Key.menuItem("100% (Actual Size)"), "Settings > Text size > 100% (Actual Size)")
        var back = textScale()
        let until2 = Date().addingTimeInterval(10)
        while back != "1" && Date() < until2 { Thread.sleep(forTimeInterval: 0.25); back = textScale() }
        XCTAssertTrue(scaled == "1.3" && back == "1",
                      "PRODUCT: Settings > Text size must set the app's text size, as View > Bigger keeps it; 130% left it \(scaled.debugDescription) and Actual Size \(back.debugDescription) (it was \(before.debugDescription) before)")

        // keep running: off from Settings, the Vox menu agreeing; then on again.
        tap(ui, Key.id("settings-keep-running"), "Settings > Keep Vox running while you're logged in")
        let answerOff = settle("login-item") { $0 == "no" }
        let itemOff = settle("proof-login-item") { $0.hasPrefix("unregistered") }
        XCTAssertTrue(answerOff == "no" && itemOff.hasPrefix("unregistered"),
                      "PRODUCT: turning Keep Running off in Settings must keep the answer as Not Now and unregister the login item; the answer is \(answerOff.debugDescription), the login item was left \(itemOff.debugDescription)")
        let nodesAfterOff = try staged(vox, ["node", "list"], env: voxEnv)
        XCTAssertTrue(nodeLine(nodesAfterOff, "alice")?.contains("Ready") == true,
                      "PRODUCT: Settings Keep Running Off must leave alice Ready; \(nodesAfterOff)")
        let voxMenu = ui.menuBars.menuBarItems["Vox"]
        guard voxMenu.waitForExistence(timeout: 10) else {
            throw Apparatus("XCTest finds no Vox menu in the menu bar")
        }
        voxMenu.click()
        present(ui, Key.menuItem("Keep Running While Logged In"), timeout: 10,
                "with Keep Running turned off in Settings, the Vox menu must offer Keep Running While Logged In")
        ui.typeKey(.escape, modifierFlags: [])
        tap(ui, Key.id("settings-keep-running"), "Settings > Keep Vox running while you're logged in, again")
        let answerOn = settle("login-item") { $0 == "keep" }
        let itemOn = settle("proof-login-item") { $0.hasPrefix("registered") }
        XCTAssertTrue(answerOn == "keep" && itemOn.hasPrefix("registered"),
                      "PRODUCT: turning Keep Running on in Settings must keep the answer as Keep Running and register the login item; the answer is \(answerOn.debugDescription), the login item was left \(itemOn.debugDescription)")

        ui.typeKey(.escape, modifierFlags: [])
        let uid = stager.run(["/usr/bin/id", "-u"], env: [:]).out.trimmingCharacters(in: .whitespacesAndNewlines)
        // The person's own Vox may keep its login item loaded (us.vox.app's); only one whose parent
        // bundle is the proof build would mean the app registered a real one past its stand-in.
        let loaded = stager.run(["/bin/launchctl", "print", "gui/\(uid)/us.vox.daemon"], env: [:])
        let proofs = loaded.status == 0 && loaded.out.contains("parent bundle identifier = \(proofAppID)\n")
        XCTAssertFalse(proofs,
                       "PRODUCT: the proof build's own login item is loaded after this case: the app registered a real one past its stand-in")
        print("[proof] settings: menu bar \(barOn.debugDescription) then \(barOff.debugDescription); keep running \(answerOff.debugDescription)/\(itemOff.debugDescription) then \(answerOn.debugDescription)/\(itemOn.debugDescription); text size \(scaled.debugDescription) then \(back.debugDescription)")
    }

    /// View > Bigger (⌘+) scales the conversation only (the decider, v0.4.1; ADR-028 L-1a, L-1b),
    /// alone. Staged by `vox`: alice attached, with one room holding two messages of hers, chosen
    /// before. Two ⌘+ grow the message's text and the space between the two messages with it; a
    /// sidebar row and the inspector's MEMBERS line keep their size. ⌘0 puts the size back.
    /// Mutations: the conversation's scale applied to the whole window → red at "unchanged";
    /// voxPadding and the timeline's spacing left at Actual Size → red at "spacing".
    func testBiggerScalesTheConversationOnly() throws {
        let env = ProcessInfo.processInfo.environment
        guard let appPath = env["VOX_PROOF_APP"], let scratchPath = env["VOX_PROOF_SCRATCH"] else {
            throw Apparatus("VOX_PROOF_APP and VOX_PROOF_SCRATCH are set by scripts/app-proofs.sh")
        }
        let vox = URL(fileURLWithPath: appPath).appendingPathComponent("Contents/Helpers/vox").path
        let root = URL(fileURLWithPath: scratchPath).appendingPathComponent("bigger")
        let data = root.appendingPathComponent("data").path
        let config = root.appendingPathComponent("config").path
        let home = root.appendingPathComponent("home").path
        guard let knobs = env["VOX_PROOF_KNOBS_VOX"], !knobs.isEmpty else {
            throw Apparatus("VOX_PROOF_KNOBS_VOX is required for this journey's isolated Keychain")
        }
        let keychain = root.appendingPathComponent("identity.keychain-db").path
        let madeRoot = stager.run(["/bin/mkdir", "-p", root.path], env: [:])
        let hasKnob = stager.run(["/usr/bin/python3", "-c",
            "import sys; sys.exit(0 if b'VOX_TEST_KEYCHAIN' in open(sys.argv[1],'rb').read() else 1)", knobs], env: [:])
        guard madeRoot.status == 0, hasKnob.status == 0 else {
            throw Apparatus("cannot stage a scratch Keychain: the directory or daemon test knob is missing")
        }
        let madeKeychain = stager.run(["/usr/bin/security", "create-keychain", "-p", "", keychain],
                                     env: ["HOME": root.path])
        guard madeKeychain.status == 0 else {
            throw Apparatus("cannot create this journey's private Keychain: \(madeKeychain.out)")
        }
        let voxEnv = ["VOX_DATA_DIR": data, "VOX_CONFIG_DIR": config, "VOX_PROXY": "127.0.0.1:0",
                      "VOX_TEST_KEYCHAIN": keychain]
        daemon = try start(knobs, ["daemon", "--listen", "127.0.0.1:0"], env: voxEnv,
                           until: "vox daemon: control socket")
        let idPass = root.appendingPathComponent("alice.pass").path
        let roomPass = root.appendingPathComponent("room.pass").path
        try stager.write(Data("alice identity\n".utf8), to: idPass)
        try stager.write(Data("bigger room\n".utf8), to: roomPass)
        try staged(vox, ["node", "create", "alice"],
                   env: voxEnv.merging(["VOX_IDENTITY_PASSPHRASE": "alice identity"]) { $1 })
        try staged(vox, ["node", "attach", "alice", "--passphrase-file", idPass], env: voxEnv)
        try staged(vox, ["room", "create", "--node", "alice", "--passphrase-file", roomPass,
                         "--name", "talk"], env: voxEnv)
        let room = try line(staged(vox, ["room", "list", "--node", "alice"], env: voxEnv)) {
            $0.contains(" talk")
        }.split(whereSeparator: \.isWhitespace).first.map(String.init) ?? ""
        try staged(vox, ["room", "post", "--node", "alice", room, "MEASURE-THIS-MESSAGE"], env: voxEnv)
        try staged(vox, ["room", "post", "--node", "alice", room, "AND-THE-NEXT-ONE"], env: voxEnv)
        try stager.write(Data("no\n".utf8), to: config + "/app/login-item")
        try staged(vox, ["computer", "personal", "alice"], env: voxEnv)

        let ui = voxApp(appPath)
        ui.launchEnvironment = voxEnv.merging(["HOME": home]) { $1 }
        try launchVox(ui, appPath, env: ui.launchEnvironment, scratch: scratchPath)
        defer { ui.terminate() }
        present(ui, Key.id("attached"), timeout: 60, "the app must open attached as alice")
        ui.typeKey("0", modifierFlags: .command)
        tap(ui, Key.id("room-talk"), "the room talk in the sidebar")
        present(ui, Key.showing("MEASURE-THIS-MESSAGE"), timeout: 20, "alice's message must show in the timeline")

        func height(_ key: Key) -> CGFloat {
            guard let e = locate(ui, key) else { return -1 }
            return e.frame.height
        }
        let message = Key.showing("MEASURE-THIS-MESSAGE")
        let next = Key.showing("AND-THE-NEXT-ONE")
        let sidebarRow = Key.id("room-talk")
        let members = Key.showing("MEMBERS")
        // From one message's text to the next one's: the rows' padding, the timeline's spacing and
        // the next row's author line, all of which are the conversation's (L-1a).
        func gap() -> CGFloat {
            guard let a = locate(ui, message), let b = locate(ui, next) else { return -1 }
            return b.frame.minY - a.frame.maxY
        }
        present(ui, next, timeout: 20, "alice's second message must show in the timeline")
        Thread.sleep(forTimeInterval: 1)
        let m0 = height(message), s0 = height(sidebarRow), i0 = height(members), g0 = gap()
        ui.typeKey("+", modifierFlags: .command)
        ui.typeKey("+", modifierFlags: .command)
        Thread.sleep(forTimeInterval: 2)
        present(ui, message, timeout: 10, "after View > Bigger, the message must still show")
        let m1 = height(message), s1 = height(sidebarRow), i1 = height(members), g1 = gap()
        ui.typeKey("0", modifierFlags: .command)
        XCTAssertTrue(m0 > 0 && m1 > m0 * 1.15,
                      "PRODUCT: View > Bigger twice must grow the conversation's text; the message was \(m0) high and is \(m1)")
        XCTAssertTrue(s0 > 0 && i0 > 0 && abs(s1 - s0) <= 1 && abs(i1 - i0) <= 1,
                      "PRODUCT: View > Bigger must leave the sidebar and the inspector unchanged; a sidebar row went from \(s0) to \(s1), the inspector's MEMBERS line from \(i0) to \(i1)")
        // Two steps are 1.3 times Actual Size: spacing taken at the text size grows the gap by
        // about that; spacing left at Actual Size grows it by only the author line's share.
        XCTAssertTrue(g0 > 0 && g1 >= g0 * 1.24,
                      "PRODUCT: View > Bigger twice must grow the conversation's spacing with its text (L-1a); the gap between two messages was \(g0) and is \(g1)")
        print("[proof] bigger: message \(m0) → \(m1); gap between messages \(g0) → \(g1); sidebar row \(s0) → \(s1); inspector line \(i0) → \(i1)")
    }

    /// The look as a person sees it (ADR-028 L-2, L-6, L-7; A9; P5), alone. Staged by `vox`:
    /// alice and bob, alice attached and trusting bob with read, with one room holding a message
    /// of hers, chosen before. Read from the window's own pixels where a person sees them: the
    /// sidebar on bg.panel, the timeline on bg.base, the inspector and the status bar on
    /// bg.raised, and between the timeline and the inspector a line of line.hair. Room > Rename's
    /// sheet is on bg.panel, its title SF Pro semibold (one line of about 24 points, not Inter
    /// Display's 34); submitting it says the exact authenticated entry the shipped
    /// `vox room read --hashes` exposes. Return in Room > Retention sets nothing: the sheet stays.
    /// Bob's keyring row
    /// says he has read and offers no way to give him drive (the decider, v0.4.1: the app has no
    /// Sessions to drive). Colours are compared in the screenshot's own colour space, within 4 of
    /// 255 per channel. Mutations: the inspector without bg.raised → red at "inspector"; the
    /// hairline the system's divider again → red at "line.hair"; a sheet title in Inter Display →
    /// red at "title"; discarding, substituting or omitting NodeModel's rename entry → red at the
    /// exact shipped hash; Set the default again → red at "Retention"; the keyring's drive button
    /// back → red at "no way to give". Forget preserves this window's identity and Locked
    /// fingerprint;
    /// correct Unlock returns Ready. A replacement vault must never retain a stale fingerprint.
    func testTheLookIsTheTokensAndReturnNeverGivesWhatItShouldNot() throws {
        let env = ProcessInfo.processInfo.environment
        guard let appPath = env["VOX_PROOF_APP"], let scratchPath = env["VOX_PROOF_SCRATCH"] else {
            throw Apparatus("VOX_PROOF_APP and VOX_PROOF_SCRATCH are set by scripts/app-proofs.sh")
        }
        let vox = URL(fileURLWithPath: appPath).appendingPathComponent("Contents/Helpers/vox").path
        let root = URL(fileURLWithPath: scratchPath).appendingPathComponent("look")
        let data = root.appendingPathComponent("data").path
        let config = root.appendingPathComponent("config").path
        let home = root.appendingPathComponent("home").path
        guard let knobs = env["VOX_PROOF_KNOBS_VOX"], !knobs.isEmpty else {
            throw Apparatus("VOX_PROOF_KNOBS_VOX is required for this journey's isolated Keychain")
        }
        let keychain = root.appendingPathComponent("identity.keychain-db").path
        let madeRoot = stager.run(["/bin/mkdir", "-p", root.path], env: [:])
        let hasKnob = stager.run(["/usr/bin/python3", "-c",
            "import sys; sys.exit(0 if b'VOX_TEST_KEYCHAIN' in open(sys.argv[1],'rb').read() else 1)", knobs], env: [:])
        guard madeRoot.status == 0, hasKnob.status == 0 else {
            throw Apparatus("cannot stage a scratch Keychain: the directory or daemon test knob is missing")
        }
        let madeKeychain = stager.run(["/usr/bin/security", "create-keychain", "-p", "", keychain],
                                     env: ["HOME": root.path])
        guard madeKeychain.status == 0 else {
            throw Apparatus("cannot create this journey's private Keychain: \(madeKeychain.out)")
        }
        let voxEnv = ["VOX_DATA_DIR": data, "VOX_CONFIG_DIR": config, "VOX_PROXY": "127.0.0.1:0",
                      "VOX_TEST_KEYCHAIN": keychain]
        let pass = { (name: String) in root.appendingPathComponent("\(name).pass").path }
        daemon = try start(knobs, ["daemon", "--listen", "127.0.0.1:0"], env: voxEnv,
                           until: "vox daemon: control socket")
        try stager.write(Data("alice identity\n".utf8), to: pass("alice"))
        try stager.write(Data("bob identity\n".utf8), to: pass("bob"))
        try stager.write(Data("look room\n".utf8), to: pass("room"))
        for (name, words) in [("alice", "alice identity"), ("bob", "bob identity")] {
            try staged(vox, ["node", "create", name],
                       env: voxEnv.merging(["VOX_IDENTITY_PASSPHRASE": words]) { $1 })
        }
        try staged(vox, ["node", "attach", "alice", "--passphrase-file", pass("alice")], env: voxEnv)
        try staged(vox, ["node", "attach", "bob", "--passphrase-file", pass("bob")], env: voxEnv)
        let bobFp = try line(staged(vox, ["id", "--node", "bob"], env: voxEnv)) { $0.count == 52 }
        let aliceFp = try line(staged(vox, ["id", "--node", "alice"], env: voxEnv)) { $0.count == 52 }
        try staged(vox, ["trust", "add", "--node", "alice", bobFp, "--name", "bob",
                         "--identity-passphrase-file", pass("alice")], env: voxEnv)
        try staged(vox, ["room", "create", "--node", "alice", "--passphrase-file", pass("room"),
                         "--name", "talk"], env: voxEnv)
        let room = try line(staged(vox, ["room", "list", "--node", "alice"], env: voxEnv)) {
            $0.contains(" talk")
        }.split(whereSeparator: \.isWhitespace).first.map(String.init) ?? ""
        try staged(vox, ["room", "post", "--node", "alice", room, "LOOK-AT-THIS"], env: voxEnv)
        try stager.write(Data("no\n".utf8), to: config + "/app/login-item")
        try staged(vox, ["computer", "personal", "alice"], env: voxEnv)

        let ui = voxApp(appPath)
        ui.launchEnvironment = voxEnv.merging(["HOME": home]) { $1 }
        try launchVox(ui, appPath, env: ui.launchEnvironment, scratch: scratchPath)
        defer { ui.terminate() }
        present(ui, Key.id("attached"), timeout: 60, "the app must open attached as alice")
        ui.typeKey("0", modifierFlags: .command)
        tap(ui, Key.id("room-talk"), "the room talk in the sidebar")
        present(ui, Key.showing("LOOK-AT-THIS"), timeout: 20, "alice's message must show in the timeline")
        Thread.sleep(forTimeInterval: 1.5)

        // The window's pixels, in sRGB, at a point in screen coordinates.
        let window = ui.windows.firstMatch
        guard let status = locate(ui, Key.id("status")), let members = locate(ui, Key.showing("MEMBERS")),
              let message = locate(ui, Key.showing("LOOK-AT-THIS")) else {
            throw Apparatus("the status bar, MEMBERS or the message is not readable to XCTest, so no point can be placed")
        }
        let frame = window.frame
        let shot = window.screenshot().image
        guard let cg = shot.cgImage(forProposedRect: nil, context: nil, hints: nil) else {
            throw Apparatus("XCTest's screenshot of the window has no bitmap")
        }
        // The screenshot's own bytes, in its own colour space (Display P3 on this Mac), each token
        // converted into that space to compare. NSBitmapImageRep.colorAt reports a screenshot's
        // pixel as "Generic RGB", and converting that to sRGB brightened every dark grey: bg.panel
        // #16171a read as #1d1e21 for a day while the sidebar was right (2026-10-09).
        guard let space = cg.colorSpace else {
            throw Apparatus("XCTest's screenshot has no colour space to read its pixels in")
        }
        let perPoint = CGFloat(cg.width) / frame.width
        /// `image`'s pixel at a point of the window, as its bytes say in its own colour space.
        func reader(_ image: CGImage) -> (CGPoint) -> (Int, Int, Int)? {
            guard let context = CGContext(data: nil, width: image.width, height: image.height,
                                          bitsPerComponent: 8, bytesPerRow: image.width * 4,
                                          space: image.colorSpace ?? space,
                                          bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue) else {
                return { _ in nil }
            }
            context.draw(image, in: CGRect(x: 0, y: 0, width: image.width, height: image.height))
            guard let data = context.data else { return { _ in nil } }
            let bytes = data.assumingMemoryBound(to: UInt8.self)
            // The closure keeps the context, so its bitmap outlives this function: without it the
            // bytes were freed and a read crashed the runner (SIGSEGV here, 2026-10-09).
            return { p in
                _ = context
                let x = Int((p.x - frame.minX) * perPoint), y = Int((p.y - frame.minY) * perPoint)
                guard x >= 0, y >= 0, x < image.width, y < image.height else { return nil }
                // A bitmap context's first row is the image's top row, as the window's points run.
                let i = (y * image.width + x) * 4
                return (Int(bytes[i]), Int(bytes[i + 1]), Int(bytes[i + 2]))
            }
        }
        let rgb = reader(cg)
        func hex(_ c: (Int, Int, Int)?) -> String {
            guard let c else { return "nothing (off the window)" }
            return String(format: "#%02x%02x%02x", c.0, c.1, c.2)
        }
        /// The token `want` (sRGB, as the token file has it) in the screenshot's colour space.
        func inSpace(_ want: String) -> (Int, Int, Int)? {
            guard let v = Int(want.dropFirst(), radix: 16),
                  let c = CGColor(srgbRed: CGFloat(v >> 16 & 0xff) / 255, green: CGFloat(v >> 8 & 0xff) / 255,
                                  blue: CGFloat(v & 0xff) / 255, alpha: 1)
                    .converted(to: space, intent: .defaultIntent, options: nil),
                  let k = c.components, k.count >= 3 else { return nil }
            return (Int((k[0] * 255).rounded()), Int((k[1] * 255).rounded()), Int((k[2] * 255).rounded()))
        }
        func near(_ c: (Int, Int, Int)?, _ want: String) -> Bool {
            guard let c, let w = inSpace(want) else { return false }
            return abs(c.0 - w.0) <= 4 && abs(c.1 - w.1) <= 4 && abs(c.2 - w.2) <= 4
        }
        let above = status.frame.minY - 24
        let points: [(String, CGPoint, String)] = [
            // Inside the sidebar's left margin: the foot's words (ON THIS MACHINE) start 16 in.
            ("the sidebar", CGPoint(x: frame.minX + 6, y: above), "#16171a"),
            ("the timeline", CGPoint(x: message.frame.minX + 40, y: message.frame.maxY + 40), "#0c0d0f"),
            ("the inspector", CGPoint(x: frame.maxX - 16, y: above), "#131417"),
            // In the bar's leading padding: its words start 12 points in.
            ("the status bar", CGPoint(x: frame.minX + 4, y: status.frame.midY), "#131417"),
        ]
        var read: [String] = []
        for (place, point, want) in points {
            let got = rgb(point)
            read.append("\(place) \(hex(got))")
            XCTAssertTrue(near(got, want),
                          "PRODUCT: \(place) must be drawn in \(want) (L-6); at \(point) it is \(hex(got))")
        }
        // The line between the timeline and the inspector: line.hair somewhere in the 40 points
        // left of the inspector's MEMBERS, at the height of the timeline's middle.
        let y = (message.frame.maxY + status.frame.minY) / 2
        var hair: CGFloat?
        var x = members.frame.minX - 40
        while x < members.frame.minX && hair == nil {
            if near(rgb(CGPoint(x: x, y: y)), "#303137") { hair = x }
            x += 0.5
        }
        XCTAssertNotNil(hair, "PRODUCT: the timeline and the inspector must be separated by line.hair #303137 (L-2, L-6); no pixel of it in the 40 points left of the inspector, at height \(y)")
        read.append("line.hair at x \(hair.map { "\($0)" } ?? "none")")

        // Room > Rename…: take the shipped authenticated order before the UI action. The returned
        // NodeModel entry must be the one new final row—not merely any valid hash already present.
        let renameOrderBeforeResult = run(vox, ["room", "read", "--node", "alice", room, "--hashes"], env: voxEnv)
        XCTAssertEqual(renameOrderBeforeResult.status, 0,
                       "PRODUCT: shipped `vox room read --hashes` refused before the macOS rename: \(renameOrderBeforeResult.out)")
        let renameOrderBefore = renameOrderBeforeResult.out.split(separator: "\n").compactMap {
            $0.split(whereSeparator: \.isWhitespace).first.map(String.init)
        }

        // The sheet is on bg.panel, and its title is SF Pro semibold.
        ui.menuBars.menuBarItems["Room"].click()
        tap(ui, Key.menuItem("Rename…"), "Room > Rename…")
        let title = Key.showing("Rename the room")
        present(ui, title, timeout: 10, "Room > Rename… must open its sheet")
        Thread.sleep(forTimeInterval: 1)
        let titleHeight = locate(ui, title)?.frame.height ?? -1
        XCTAssertTrue(titleHeight > 0 && titleHeight <= 28,
                      "PRODUCT: a sheet's title must be SF Pro semibold, one line of about 24 points (L-7); \"Rename the room\" is \(titleHeight) high")
        if let sheet = ui.sheets.firstMatch.exists ? ui.sheets.firstMatch : nil,
           let t = locate(ui, title) {
            let shotSheet = window.screenshot().image
            if let cgs = shotSheet.cgImage(forProposedRect: nil, context: nil, hints: nil) {
                let p = CGPoint(x: t.frame.minX - 12, y: t.frame.minY - 12)
                let got = reader(cgs)(p)
                read.append("sheet \(hex(got))")
                XCTAssertTrue(near(got, "#16171a"),
                              "PRODUCT: a sheet must be drawn in bg.panel #16171a (L-6); inside Rename's, at \(p), it is \(hex(got)) (sheet at \(sheet.frame))")
            }
        } else {
            XCTFail("APPARATUS: Rename's title shows, but XCTest finds no sheet to read")
        }
        type(ui, Key.id("rename-name"), "talk-renamed", "the new room name")
        tap(ui, Key.id("rename-submit"), "Rename")
        guard let renamed = words(
            ui,
            Key.id("status-outcome-done"),
            timeout: 20,
            "the NodeModel rename must report its exact authenticated entry",
            until: { $0.hasPrefix("The room is now talk-renamed for every member. Entry ") }
        ) else { return }
        let renamePrefix = "The room is now talk-renamed for every member. Entry "
        guard renamed.hasPrefix(renamePrefix), renamed.hasSuffix(".") else {
            XCTFail("PRODUCT: the macOS rename completed without saying one exact entry: \(renamed.debugDescription)")
            return
        }
        let renameEntry = String(renamed.dropFirst(renamePrefix.count).dropLast())
        XCTAssertEqual(renameEntry.count, 52,
                       "PRODUCT: the macOS rename said a malformed exact entry: \(renamed.debugDescription)")
        let ordered = run(vox, ["room", "read", "--node", "alice", room, "--hashes"], env: voxEnv)
        XCTAssertEqual(ordered.status, 0,
                       "PRODUCT: shipped `vox room read --hashes` refused after the macOS rename: \(ordered.out)")
        let orderedHashes = ordered.out.split(separator: "\n").compactMap {
            $0.split(whereSeparator: \.isWhitespace).first.map(String.init)
        }
        XCTAssertEqual(orderedHashes, renameOrderBefore + [renameEntry],
                       "PRODUCT: macOS rename entry \(renameEntry) was not the exact newly inserted final authenticated row; before \(renameOrderBefore), after \(orderedHashes)")
        missingWithin(ui, title, 5, "a completed Rename must close its sheet")

        // Room > Retention…: Return sets nothing (A9: a retention that deletes has no default).
        ui.menuBars.menuBarItems["Room"].click()
        tap(ui, Key.menuItem("Retention…"), "Room > Retention…")
        present(ui, Key.id("retention-effect"), timeout: 10, "Room > Retention… must open its sheet")
        ui.typeKey(XCUIKeyboardKey.return.rawValue, modifierFlags: [])
        Thread.sleep(forTimeInterval: 2)
        XCTAssertNotNil(locate(ui, Key.id("retention-effect")),
                        "PRODUCT: Return in Retention must set nothing (A9); the sheet closed, as if Set was pressed")
        ui.typeKey(XCUIKeyboardKey.escape.rawValue, modifierFlags: [])
        missingWithin(ui, Key.id("retention-effect"), 5, "Escape must close Retention's sheet")

        // The keyring: bob's entry says what it grants, and offers no way to give drive (the
        // decider, v0.4.1: the app has no Sessions to drive; drive is granted from the CLI).
        ui.typeKey("k", modifierFlags: [.command, .shift])
        let capability = words(ui, Key.id("keyring-capability-bob"), timeout: 10,
                               "bob's row must say what it grants") ?? ""
        XCTAssertEqual(capability, "read",
                       "PRODUCT: bob was trusted with read; his keyring row says \(capability.debugDescription)")
        XCTAssertNil(locate(ui, Key.id("keyring-give-drive-bob")),
                     "PRODUCT: the keyring must offer no way to give bob drive (the decider, v0.4.1); his row has \"Also let bob drive my Sessions…\"")

        // G5: the sidebar opens with who you are, and ends with this Mac's nodes and their state.
        words(ui, Key.id("attached"), timeout: 10, "the sidebar must open with the acting node (G5)",
              until: { $0 == "node alice, Ready" })
        words(ui, Key.id("machine-bob"), timeout: 10, "the sidebar's foot must list bob and his state (G5)",
              until: { $0 == "bob Ready" })
        try staged(vox, ["node", "lock", "bob"], env: voxEnv)
        guard words(ui, Key.id("machine-bob"), timeout: 30,
                    "the footer must show the other saved node Locked",
                    until: { $0 == "bob Locked" }) != nil else { return }
        tap(ui, Key.id("machine-attach-bob"), "Unlock Bob from his footer row")
        guard present(ui, Key.id("attach-node-passphrase"), timeout: 20,
                      "Bob's footer Unlock must open his passphrase sheet") else { return }
        type(ui, Key.id("attach-node-passphrase"), "bob identity", "Bob's Unlock passphrase")
        tap(ui, Key.id("attach-node"), "Unlock Bob")
        guard words(ui, Key.id("machine-bob"), timeout: 30,
                    "Bob must become Ready after footer Unlock",
                    until: { $0 == "bob Ready" }) != nil else { return }
        words(ui, Key.id("attached"), timeout: 10,
              "unlocking Bob must preserve this window acting as Alice",
              until: { $0 == "node alice, Ready" })
        ui.menuBars.menuBarItems["View"].click()
        tap(ui, Key.menuItem("Keyring"), "View > Keyring")
        guard present(ui, Key.id("keyring-capability-bob"), timeout: 10,
                      "View > Keyring must open the existing keyring view") else { return }
        ui.menuBars.menuBarItems["View"].click()
        tap(ui, Key.menuItem("Decision Record"), "View > Decision Record")
        guard present(ui, Key.id("decisions-about"), timeout: 10,
                      "View > Decision Record must open the existing decision record") else { return }
        ui.menuBars.menuBarItems["View"].click()
        tap(ui, Key.menuItem("Services"), "View > Services")
        guard present(ui, Key.id("services-view"), timeout: 10,
                      "View > Services must open the existing services view") else { return }
        let foot = locate(ui, Key.id("on-this-machine"))?.frame ?? .null
        let roomListElement = ui.scrollViews.matching(identifier: "sidebar-rooms").firstMatch
        let nodeScrollElement = ui.scrollViews.matching(identifier: "machine-nodes-scroll").firstMatch
        guard roomListElement.exists, nodeScrollElement.exists else {
            throw Product("the sidebar must expose its room list and machine-node scroll container")
        }
        let roomList = roomListElement.frame
        let nodeScroll = nodeScrollElement.frame
        let footer = locate(ui, Key.id("machine-footer"))?.frame ?? .null
        let windowBounds = ui.windows.firstMatch.frame
        guard [roomList, nodeScroll, foot, footer, windowBounds].allSatisfy({ frame in
            frame.minX.isFinite && frame.minY.isFinite && frame.width.isFinite && frame.height.isFinite
                && frame.width > 0 && frame.height > 0
        }) else { throw Apparatus("the sidebar's public geometry was not finite and positive") }
        XCTAssertTrue(foot.minY >= roomList.maxY && nodeScroll.minY >= foot.maxY
                      && footer.minY >= nodeScroll.maxY && windowBounds.contains(foot) && windowBounds.contains(footer),
                      "PRODUCT: the machine title and footer must remain visible below the room list, around the bounded node scroll; rooms=\(roomList), title=\(foot), rows=\(nodeScroll), footer=\(footer)")

        // CW-4 supersedes Sign Out: Forget keeps this window's identity and all data.
        ui.menuBars.menuBarItems["Node"].click()
        tap(ui, Key.menuItem("Forget"), "Forget alice without changing this window's identity")
        guard present(ui, Key.showing("Node alice is Locked."), timeout: 30,
                      "Forget must keep this window acting as alice and say Locked") else { return }
        XCTAssertNil(locate(ui, Key.showing("Which node are you?")),
                     "PRODUCT: Forget must not replace this window with a node chooser")
        let plain = { (s: String) in s.lowercased().filter { $0.isLetter || $0.isNumber } }
        let listed = try staged(vox, ["node", "list"], env: voxEnv)
        let aliceLine = nodeLine(listed, "alice") ?? ""
        XCTAssertTrue(aliceLine.contains("Locked") && plain(aliceLine).contains(plain(aliceFp)),
                      "PRODUCT: Forget must preserve Locked alice's fingerprint; \(aliceLine)")
        tap(ui, Key.id("attach-again"), "Unlock alice in the same window")
        guard present(ui, Key.id("attach-node-passphrase"), timeout: 20,
                      "Unlock must open this node's passphrase sheet") else { return }
        type(ui, Key.id("attach-node-passphrase"), "alice identity", "alice's identity passphrase")
        tap(ui, Key.id("attach-node"), "Unlock alice")
        guard words(ui, Key.id("attached"), timeout: 60,
                    "correct Unlock must restore alice Ready in this window",
                    until: { $0 == "node alice, Ready" }) != nil else { return }
        let unlocked = try staged(vox, ["node", "list"], env: voxEnv)
        XCTAssertTrue(nodeLine(unlocked, "alice")?.contains("Ready") == true,
                      "PRODUCT: correct Unlock must restore alice Ready; \(unlocked)")
        // Leave the vault genuinely Locked before staging a person's replacement vault.
        ui.menuBars.menuBarItems["Node"].click()
        tap(ui, Key.menuItem("Forget"), "Forget alice before restoring another vault")
        guard present(ui, Key.showing("Node alice is Locked."), timeout: 30,
                      "alice must be Locked before replacing its vault") else { return }
        guard stager.run(["/bin/cp", data + "/nodes/bob/vault.cbor", data + "/nodes/alice/vault.cbor"],
                         env: [:]).status == 0 else {
            throw Apparatus("staging not achieved: bob's vault.cbor could not be copied over alice's")
        }
        let restored = nodeLine(run(vox, ["node", "list"], env: voxEnv).out, "alice") ?? ""
        XCTAssertFalse(plain(restored).contains(plain(aliceFp)) || plain(restored).contains(plain(bobFp)),
                       "PRODUCT: with another vault in alice's place, `vox node list` must not show a fingerprint for her, stale or otherwise; it says \(restored.debugDescription)")
        print("[proof] look: \(read.joined(separator: "; ")); title \(titleHeight) high; retention kept by Return; bob \(capability.debugDescription), no drive control; Forget preserved alice; node list \(aliceLine.debugDescription), then with bob's vault \(restored.debugDescription)")
    }

    /// `key` gone within `timeout`: PRODUCT naming what still shows it.
    private func missingWithin(_ ui: XCUIApplication, _ key: Key, _ timeout: TimeInterval, _ product: String,
                               file: StaticString = #filePath, line: UInt = #line) {
        let end = Date().addingTimeInterval(timeout)
        while locate(ui, key) != nil && Date() < end { Thread.sleep(forTimeInterval: 0.25) }
        if locate(ui, key) != nil {
            XCTFail("PRODUCT: \(product); \(key) still shows", file: file, line: line)
        }
    }

    /// RG-7: the room row repeats the daemon's verdict, not an invented healthy state.
    func testRoomRowSaysNotReceivingForAConnectedMember() throws {
        let env = ProcessInfo.processInfo.environment
        guard let appPath = env["VOX_PROOF_APP"], let scratchPath = env["VOX_PROOF_SCRATCH"],
              let knobs = env["VOX_PROOF_KNOBS_VOX"], !knobs.isEmpty else {
            throw Apparatus("the documented app runner must supply the isolated app, scratch and test-knobs binary")
        }
        let vox = URL(fileURLWithPath: appPath).appendingPathComponent("Contents/Helpers/vox").path
        let root = URL(fileURLWithPath: scratchPath).appendingPathComponent("not-receiving")
        guard stager.run(["/bin/mkdir", "-p", root.path], env: [:]).status == 0 else {
            throw Apparatus("cannot create the room-row proof's scratch directory")
        }
        let hasKnob = stager.run(["/usr/bin/python3", "-c",
            "import sys; b=open(sys.argv[1],'rb').read(); sys.exit(0 if all(k in b for k in [b'VOX_TEST_KEYCHAIN',b'VOX_TEST_UNAVAILABLE_HEAD_FILE']) else 1)", knobs], env: [:])
        guard hasKnob.status == 0 else { throw Apparatus("the private Keychain and head-refusal test knobs are required") }
        func account(_ name: String) throws -> [String: String] {
            let keychain = root.appendingPathComponent("\(name).keychain-db").path
            let made = stager.run(["/usr/bin/security", "create-keychain", "-p", "", keychain], env: ["HOME": root.path])
            guard made.status == 0 else { throw Apparatus("cannot create \(name)'s scratch Keychain: \(made.out)") }
            return ["VOX_DATA_DIR": root.appendingPathComponent("\(name)-data").path,
                    "VOX_CONFIG_DIR": root.appendingPathComponent("\(name)-config").path,
                    "VOX_PROXY": "127.0.0.1:0", "VOX_TEST_KEYCHAIN": keychain]
        }
        let aliceEnv = try account("alice")
        var bobEnv = try account("bob")
        let marker = root.appendingPathComponent("unavailable-head").path
        bobEnv["VOX_TEST_UNAVAILABLE_HEAD_FILE"] = marker
        daemon = try start(knobs, ["daemon", "--listen", "127.0.0.1:0"], env: aliceEnv,
                           until: "vox daemon: control socket")
        peer = try start(knobs, ["daemon", "--listen", "127.0.0.1:0"], env: bobEnv,
                         until: "vox daemon: control socket")
        let identityPass = root.appendingPathComponent("identity.pass").path
        let roomPass = root.appendingPathComponent("room.pass").path
        try stager.write(Data("proof identity\n".utf8), to: identityPass)
        try stager.write(Data("proof room\n".utf8), to: roomPass)
        for (name, accountEnv) in [("alice", aliceEnv), ("bob", bobEnv)] {
            try staged(vox, ["node", "create", name],
                       env: accountEnv.merging(["VOX_IDENTITY_PASSPHRASE": "proof identity"]) { $1 })
            try staged(vox, ["node", "attach", name, "--passphrase-file", identityPass], env: accountEnv)
        }
        let aliceFp = try line(staged(vox, ["id", "--node", "alice"], env: aliceEnv)) { $0.count == 52 }
        let bobFp = try line(staged(vox, ["id", "--node", "bob"], env: bobEnv)) { $0.count == 52 }
        try staged(vox, ["room", "create", "--node", "alice", "--passphrase-file", roomPass,
                         "--name", "delivery"], env: aliceEnv)
        try staged(vox, ["room", "create", "--node", "alice", "--passphrase-file", roomPass,
                         "--name", "healthy"], env: aliceEnv)
        let room = try line(staged(vox, ["room", "list", "--node", "alice"], env: aliceEnv)) {
            $0.contains(" delivery")
        }.split(whereSeparator: \.isWhitespace).first.map(String.init) ?? ""
        let link = try line(staged(vox, ["room", "link", "--node", "alice", room], env: aliceEnv)) {
            $0.hasPrefix("vox://")
        }
        try staged(vox, ["room", "join", "--node", "bob", "--passphrase-file", roomPass, link], env: bobEnv)
        try stagedTrustChange(vox, ["trust", "add", "--node", "alice", bobFp, "--name", "bob",
                                   "--identity-passphrase-file", identityPass], env: aliceEnv)
        try stagedTrustChange(vox, ["trust", "add", "--node", "bob", aliceFp, "--name", "alice",
                                   "--identity-passphrase-file", identityPass], env: bobEnv)
        try staged(vox, ["room", "post", "--node", "bob", room, "RG7-RECEIVED"], env: bobEnv)
        let receivedUntil = Date().addingTimeInterval(120)
        var received = false
        while Date() < receivedUntil {
            let read = run(vox, ["room", "read", "--node", "alice", room, "--json"], env: aliceEnv)
            received = read.status == 0 && read.out.contains("RG7-RECEIVED")
            if received { break }
            Thread.sleep(forTimeInterval: 0.25)
        }
        guard received else { throw Apparatus("Alice never received Bob's seed message; the connected-but-not-receiving act was not staged") }
        try stager.write(Data("\(bobFp) \(aliceFp)\n".utf8), to: marker)
        for number in 1...20 {
            try staged(vox, ["room", "post", "--node", "bob", room, "RG7-WITHHELD-\(number)"], env: bobEnv)
        }
        let verdictUntil = Date().addingTimeInterval(120)
        var fullRoom = ""
        var statusText = ""
        var expectedNotice = ""
        var healthyID = ""
        while Date() < verdictUntil {
            let report = run(vox, ["status", "--node", "alice", "--json"], env: aliceEnv)
            statusText = report.out
            let json = (try? JSONSerialization.jsonObject(with: Data(report.out.utf8))) as? [String: Any]
            if report.status == 0,
               let rooms = json?["rooms"] as? [[String: Any]],
               let observed = rooms.first(where: { ($0["name"] as? String) == "delivery" }),
               (observed["not_receiving"] as? Bool) == true,
               let members = observed["members"] as? [[String: Any]],
               members.contains(where: { ($0["id"] as? String) == bobFp && ($0["connected"] as? Bool) == true }) {
                fullRoom = observed["id"] as? String ?? ""
                let notices = json?["unhealthy"] as? [[String: Any]] ?? []
                expectedNotice = notices.first {
                    ($0["key"] as? String) == "room-not-receiving:\(fullRoom)"
                }?["message"] as? String ?? ""
                guard let healthy = rooms.first(where: { ($0["name"] as? String) == "healthy" }),
                      let id = healthy["id"] as? String else {
                    throw Apparatus("the staged healthy room was absent from status: \(report.out)")
                }
                healthyID = id
                XCTAssertEqual(healthy["not_receiving"] as? Bool, false,
                               "PRODUCT: a healthy single-member room must not read not receiving: \(report.out)")
                break
            }
            Thread.sleep(forTimeInterval: 0.25)
        }
        guard !fullRoom.isEmpty, !expectedNotice.isEmpty else {
            throw Apparatus("the daemon never reported a connected, not-receiving room notice: \(statusText)")
        }
        let cli = try staged(vox, ["status", "--node", "alice"], env: aliceEnv)
        XCTAssertTrue(cli.contains(expectedNotice),
                      "PRODUCT: vox status must print the daemon's room notice unchanged: \(expectedNotice); status: \(cli)")
        let read = try staged(vox, ["room", "read", "--node", "alice", room, "--json"], env: aliceEnv)
        guard !read.contains("RG7-WITHHELD-") else { throw Apparatus("the head-refusal act served a withheld post: \(read)") }
        try stager.write(Data("no\n".utf8), to: aliceEnv["VOX_CONFIG_DIR"]! + "/app/login-item")
        try staged(vox, ["computer", "personal", "alice"], env: aliceEnv)
        let ui = voxApp(appPath)
        ui.launchEnvironment = aliceEnv.merging(["HOME": root.appendingPathComponent("home").path]) { $1 }
        try launchVox(ui, appPath, env: ui.launchEnvironment, scratch: scratchPath)
        defer { ui.terminate() }
        guard present(ui, Key.id("attached"), timeout: 60, "the app must attach as the staged reader") else { return }
        let row = Key.id("room-health-\(fullRoom)")
        print("[proof] daemon's room verdict: \(statusText)")
        guard let health = words(ui, row, timeout: 30,
                                "the room row must show the same not receiving words as vox status: \(expectedNotice)",
                                until: { $0 == expectedNotice }, sibling: Key.id("room-delivery")) else { return }
        print("[proof] room-health-\(fullRoom): \(health)")
        XCTAssertTrue(health.contains(String(bobFp.prefix(12))),
                      "PRODUCT: the room row must name the member whose posts are not received: \(health)")
        guard present(ui, Key.id("room-healthy"), timeout: 10,
                      "the healthy room must be shown alongside the affected room") else { return }
        XCTAssertNil(locate(ui, Key.id("room-health-\(healthyID)")),
                     "PRODUCT: the healthy room must show no health warning; \(onScreen(ui))")
    }

    /// The window's side columns (v0.4.1, the decider: "I should also be able to resize it, and
    /// resize the one on the right too"), alone. Staged by `vox`: alice attached, with one room,
    /// chosen before; Keep Running not chosen. Dragging the inspector's divider changes its width,
    /// and the width is the same after ⌘Q and a new launch; the sidebar's own resize is the
    /// decider's hand test (XCTest's drag does not reach it; see below); and View >
    /// Hide Inspector (⌥⌘I) hides the inspector and Show Inspector brings it back. Made short, the
    /// window cuts the inspector's last remote member off, and scrolling the inspector brings
    /// that member into view with MEMBERS still at the top (P13).
    /// Mutations: Columns.remember a no-op → red at "after a new launch"; the inspector without
    /// its scroll view → red at "must scroll".
    func testColumnsResizeAndAreRememberedAndTheInspectorHides() throws {
        let env = ProcessInfo.processInfo.environment
        guard let appPath = env["VOX_PROOF_APP"], let scratchPath = env["VOX_PROOF_SCRATCH"] else {
            throw Apparatus("VOX_PROOF_APP and VOX_PROOF_SCRATCH are set by scripts/app-proofs.sh")
        }
        let vox = URL(fileURLWithPath: appPath).appendingPathComponent("Contents/Helpers/vox").path
        let root = URL(fileURLWithPath: scratchPath).appendingPathComponent("columns")
        let data = root.appendingPathComponent("data").path
        let config = root.appendingPathComponent("config").path
        let home = root.appendingPathComponent("home").path
        guard let knobs = env["VOX_PROOF_KNOBS_VOX"], !knobs.isEmpty else {
            throw Apparatus("VOX_PROOF_KNOBS_VOX is required for this journey's isolated Keychain")
        }
        let keychain = root.appendingPathComponent("identity.keychain-db").path
        let madeRoot = stager.run(["/bin/mkdir", "-p", root.path], env: [:])
        let hasKnob = stager.run(["/usr/bin/python3", "-c",
            "import sys; sys.exit(0 if b'VOX_TEST_KEYCHAIN' in open(sys.argv[1],'rb').read() else 1)", knobs], env: [:])
        guard madeRoot.status == 0, hasKnob.status == 0 else {
            throw Apparatus("cannot stage a scratch Keychain: the directory or daemon test knob is missing")
        }
        let madeKeychain = stager.run(["/usr/bin/security", "create-keychain", "-p", "", keychain],
                                     env: ["HOME": root.path])
        guard madeKeychain.status == 0 else {
            throw Apparatus("cannot create this journey's private Keychain: \(madeKeychain.out)")
        }
        let voxEnv = ["VOX_DATA_DIR": data, "VOX_CONFIG_DIR": config, "VOX_PROXY": "127.0.0.1:0",
                      "VOX_TEST_KEYCHAIN": keychain]
        daemon = try start(knobs, ["daemon", "--listen", "127.0.0.1:0"], env: voxEnv,
                           until: "vox daemon: control socket")
        let idPass = root.appendingPathComponent("alice.pass").path
        let roomPass = root.appendingPathComponent("room.pass").path
        try stager.write(Data("alice identity\n".utf8), to: idPass)
        try stager.write(Data("columns room\n".utf8), to: roomPass)
        try staged(vox, ["node", "create", "alice"],
                   env: voxEnv.merging(["VOX_IDENTITY_PASSPHRASE": "alice identity"]) { $1 })
        try staged(vox, ["node", "attach", "alice", "--passphrase-file", idPass], env: voxEnv)
        try staged(vox, ["room", "create", "--node", "alice", "--passphrase-file", roomPass,
                         "--name", "columns"], env: voxEnv)
        let room = try line(staged(vox, ["room", "list", "--node", "alice"], env: voxEnv)) {
            $0.contains(" columns")
        }.split(whereSeparator: \.isWhitespace).first.map(String.init) ?? ""
        let link = try line(staged(vox, ["room", "link", "--node", "alice", room], env: voxEnv)) {
            $0.hasPrefix("vox://")
        }
        // A single-member inspector fits even in the smallest supported window. Populate a
        // real roster so scrolling is necessary rather than claiming a pass without overflow.
        // Keep these members remote: nine local identities expose the separate sidebar
        // clipping defect tracked by #767, before this inspector journey can open its room.
        let membersRoot = root.appendingPathComponent("members")
        let membersKeychain = membersRoot.appendingPathComponent("identity.keychain-db").path
        let madeMembersRoot = stager.run(["/bin/mkdir", "-p", membersRoot.path], env: [:])
        let madeMembersKeychain = stager.run(["/usr/bin/security", "create-keychain", "-p", "", membersKeychain],
                                            env: ["HOME": membersRoot.path])
        guard madeMembersRoot.status == 0, madeMembersKeychain.status == 0 else {
            throw Apparatus("cannot create the remote roster account's private Keychain: \(madeMembersKeychain.out)")
        }
        let membersEnv = ["VOX_DATA_DIR": membersRoot.appendingPathComponent("data").path,
                          "VOX_CONFIG_DIR": membersRoot.appendingPathComponent("config").path,
                          "VOX_PROXY": "127.0.0.1:0", "VOX_TEST_KEYCHAIN": membersKeychain]
        let membersDaemon = try start(knobs, ["daemon", "--listen", "127.0.0.1:0"],
                                      env: membersEnv, until: "vox daemon: control socket")
        defer { membersDaemon.terminate() }
        var expectedMembers = [try line(staged(vox, ["id", "--node", "alice"], env: voxEnv)) { $0.count == 52 }]
        for index in 1...8 {
            let name = "member-\(index)"
            try staged(vox, ["node", "create", name],
                       env: membersEnv.merging(["VOX_IDENTITY_PASSPHRASE": "alice identity"]) { $1 })
            try staged(vox, ["node", "attach", name, "--passphrase-file", idPass], env: membersEnv)
            try staged(vox, ["room", "join", "--node", name, "--passphrase-file", roomPass, link], env: membersEnv)
            expectedMembers.append(try line(staged(vox, ["id", "--node", name], env: membersEnv)) { $0.count == 52 })
        }
        var roster = Set<String>()
        var rosterOrder: [String] = []
        let rosterDeadline = Date().addingTimeInterval(20)
        while Date() < rosterDeadline {
            let read = run(vox, ["room", "roster", room, "--node", "alice"], env: voxEnv)
            if read.status == 0 {
                // Public roster stdout is one fingerprint per line, in the same order the
                // app receives. Ignore accompanying name/status diagnostics on stderr.
                rosterOrder = read.out.split(separator: "\n")
                    .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                    .filter { expectedMembers.contains($0) }
                roster = Set(rosterOrder)
            }
            if expectedMembers.allSatisfy({ roster.contains($0) }) { break }
            Thread.sleep(forTimeInterval: 0.25)
        }
        guard expectedMembers.allSatisfy({ roster.contains($0) }),
              let lastRemoteMember = rosterOrder.last(where: { $0 != expectedMembers[0] }) else {
            throw Apparatus("inspector staging not achieved: Alice's public roster is missing remote members")
        }
        // Nine saved identities exercise the machine footer independently of the remote roster.
        for index in 2...9 {
            try staged(vox, ["node", "create", "local-\(index)"],
                       env: voxEnv.merging(["VOX_IDENTITY_PASSPHRASE": "alice identity"]) { $1 })
        }
        try stager.write(Data("no\n".utf8), to: config + "/app/login-item")
        try staged(vox, ["computer", "personal", "alice"], env: voxEnv)
        // The widths start from the standard ones: the column keys, in the bundle under proof's
        // own defaults (never the person's Vox), are removed first.
        let domain = stager.run(["/usr/bin/defaults", "read", appPath + "/Contents/Info", "CFBundleIdentifier"],
                                env: [:]).out.trimmingCharacters(in: .whitespacesAndNewlines)
        let proofID = "us.vox.app.proof"  // app-proofs.sh's VOX_APP_ID
        guard domain == proofID else {
            throw Apparatus("\(appPath) is \(domain.debugDescription), not \(proofID): its defaults could be the person's")
        }
        for key in ["column.sidebar.width", "column.inspector.width", "column.inspector.shown"] {
            _ = stager.run(["/usr/bin/defaults", "delete", domain, key], env: [:])
        }

        let ui = voxApp(appPath)
        ui.launchEnvironment = voxEnv.merging(["HOME": home]) { $1 }
        try launchVox(ui, appPath, env: ui.launchEnvironment, scratch: scratchPath)
        defer { ui.terminate() }
        present(ui, Key.id("attached"), timeout: 60, "the app must open attached as alice")
        tap(ui, Key.id("room-columns"), "the room columns in the sidebar")
        present(ui, Key.id("inspector"), timeout: 10, "a room on screen must show its inspector")
        guard present(ui, Key.showing("9 members"), timeout: 20,
                      "the staged room must display its nine-member roster") else { return }

        let machineScroll = ui.scrollViews.matching(identifier: "machine-nodes-scroll").firstMatch
        let ninthNode = ui.descendants(matching: .any).matching(identifier: "machine-local-9").firstMatch
        guard machineScroll.exists else { throw Product("the machine footer must expose its scrollable saved-node list") }
        func machineFrameDrawn(_ frame: CGRect) -> Bool {
            frame.minX.isFinite && frame.minY.isFinite && frame.width.isFinite && frame.height.isFinite
                && frame.width > 0 && frame.height > 0
        }
        guard machineFrameDrawn(machineScroll.frame), machineFrameDrawn(ui.windows.firstMatch.frame) else {
            throw Apparatus("the machine scroll/window geometry was not finite and positive")
        }
        let ninthUntil = Date().addingTimeInterval(15)
        while Date() < ninthUntil && !(ninthNode.exists && machineFrameDrawn(ninthNode.frame)
                                      && machineScroll.frame.contains(ninthNode.frame)) {
            machineScroll.scroll(byDeltaX: 0, deltaY: -100)
        }
        XCTAssertTrue(ninthNode.exists && machineFrameDrawn(ninthNode.frame) && machineScroll.frame.contains(ninthNode.frame),
                      "PRODUCT: the ninth saved node must be reachable by scrolling the machine footer")
        let machineTitle = el(ui, Key.id("on-this-machine")).frame
        let machineFooter = el(ui, Key.id("machine-footer")).frame
        guard machineFrameDrawn(machineTitle), machineFrameDrawn(machineFooter),
              machineFrameDrawn(ui.windows.firstMatch.frame) else {
            throw Apparatus("the machine title/footer/window geometry was not finite and positive")
        }
        XCTAssertTrue(ui.windows.firstMatch.frame.contains(machineTitle) && ui.windows.firstMatch.frame.contains(machineFooter),
                      "PRODUCT: scrolling saved nodes must keep the machine title and footer visible")

        func inspectorDivider() -> XCUIElement {
            ui.descendants(matching: .any).matching(identifier: "inspector-divider").firstMatch
        }
        func sidebarWidth() -> CGFloat {
            let timeline = el(ui, Key.id("timeline"))
            return timeline.frame.minX - ui.windows.firstMatch.frame.minX
        }
        func inspectorWidth() -> CGFloat {
            let e = ui.descendants(matching: .any).matching(identifier: "inspector").firstMatch
            return e.exists ? e.frame.width : -1
        }
        /// A person's drag: press, move slowly, and hold before letting go.
        func drag(_ divider: XCUIElement, by dx: CGFloat) {
            let at = divider.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.5))
            at.press(forDuration: 0.5, thenDragTo: at.withOffset(CGVector(dx: dx, dy: 0)),
                     withVelocity: .slow, thenHoldForDuration: 0.5)
            Thread.sleep(forTimeInterval: 1)
        }
        guard inspectorDivider().waitForExistence(timeout: 10) else {
            throw Apparatus("XCTest finds no \"inspector-divider\" beside the inspector")
        }
        // Room to widen the inspector: the timeline keeps 400 points (its minimum).
        // Widen the window first,
        // from its right edge, as a person would.
        let window = ui.windows.firstMatch
        let edge = window.coordinate(withNormalizedOffset: CGVector(dx: 1, dy: 0.5))
            .withOffset(CGVector(dx: -1, dy: 0))
        edge.press(forDuration: 0.5, thenDragTo: edge.withOffset(CGVector(dx: 400, dy: 0)),
                   withVelocity: .slow, thenHoldForDuration: 0.5)
        Thread.sleep(forTimeInterval: 1)
        let sidebar0 = sidebarWidth(), inspector0 = inspectorWidth()
        let needed = sidebar0 + 400 + 7 + inspector0 + 40
        guard window.frame.width >= needed else {
            throw Apparatus("staging not achieved: the window is \(window.frame.width) wide after widening, and the inspector drag needs \(needed) (the timeline keeps 400)")
        }
        drag(inspectorDivider(), by: -40)
        let inspector1 = inspectorWidth()
        XCTAssertTrue(inspector1 > inspector0 + 30,
                      "PRODUCT: dragging the inspector's divider 60 points left must widen the inspector; it went from \(inspector0) to \(inspector1)")

        // ⌘Q, and a new launch: the same widths.
        handOff(ui, "q")
        XCTAssertTrue(ui.wait(for: .notRunning, timeout: 30), "PRODUCT: ⌘Q did not quit the app")
        try launchVox(ui, appPath, env: ui.launchEnvironment, scratch: scratchPath)
        present(ui, Key.id("attached"), timeout: 60, "after a new launch, the app must open attached as alice")
        tap(ui, Key.id("room-columns"), "after a new launch, the room columns")
        present(ui, Key.id("inspector"), timeout: 10, "after a new launch, the room's inspector")
        Thread.sleep(forTimeInterval: 1)
        let inspector2 = inspectorWidth()
        XCTAssertTrue(abs(inspector2 - inspector1) <= 4,
                      "PRODUCT: the inspector's width must be the same after a new launch; it was \(inspector1) and is \(inspector2)")

        // Hide the inspector, then show it again, with ⌥⌘I.
        ui.typeKey("i", modifierFlags: [.command, .option])
        let hidden = ui.descendants(matching: .any).matching(identifier: "inspector").firstMatch
            .waitForNonExistence(timeout: 5)
        ui.typeKey("i", modifierFlags: [.command, .option])
        let back = present(ui, Key.id("inspector"), timeout: 5, "⌥⌘I again must show the inspector")
        XCTAssertTrue(hidden && back,
                      "PRODUCT: View > Hide Inspector (⌥⌘I) must hide the inspector and Show Inspector bring it back; hidden \(hidden), back \(back)")

        // A short window (P13): the last publicly listed remote member is below its
        // bottom, and scrolling brings that member into view while MEMBERS stays pinned.
        let bottom = window.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 1))
            .withOffset(CGVector(dx: 0, dy: -1))
        bottom.press(forDuration: 0.5, thenDragTo: bottom.withOffset(CGVector(dx: 0, dy: -(window.frame.height - 300))),
                     withVelocity: .slow, thenHoldForDuration: 0.5)
        Thread.sleep(forTimeInterval: 1)
        let inspector = ui.descendants(matching: .any).matching(identifier: "inspector").firstMatch
        // Fingerprint identity stays stable whether its presented name has arrived yet or not.
        let lastMember = inspector.descendants(matching: .any)
            .matching(identifier: "member-trust-directions-" + lastRemoteMember).firstMatch
        func lastMemberInView() -> Bool {
            lastMember.exists && lastMember.frame.maxY <= inspector.frame.maxY + 1
                && lastMember.frame.minY >= inspector.frame.minY
        }
        guard !lastMemberInView() else {
            throw Apparatus("staging not achieved: the window is \(window.frame.height) high and the inspector's last remote member still fits (\(lastMember.frame) in \(inspector.frame)), so there is nothing to scroll")
        }
        // Stop when the row is visible rather than scrolling past its start to the end of
        // its remaining member details. This is still the real scroll view, not a row jump.
        for _ in 0..<40 where !lastMemberInView() {
            inspector.scroll(byDeltaX: 0, deltaY: -100)
            Thread.sleep(forTimeInterval: 0.1)
        }
        let members = locate(ui, Key.showing("MEMBERS"))?.frame ?? .null
        XCTAssertTrue(lastMemberInView(),
                      "PRODUCT: the inspector must scroll (P13): in a window \(window.frame.height) high, scrolled down, its last remote member is still out of view (\(lastMember.exists ? "\(lastMember.frame)" : "not shown") in \(inspector.frame))")
        XCTAssertTrue(!members.isNull && members.minY >= inspector.frame.minY - 1 && members.maxY <= inspector.frame.maxY,
                      "PRODUCT: scrolled, the inspector's MEMBERS heading must stay in view (P13); it is at \(members) in \(inspector.frame)")
        print("[proof] columns: inspector \(inspector0) → \(inspector1) → \(inspector2); hide \(hidden), show \(back); scrolled, last remote member \(lastRemoteMember) in view \(lastMemberInView()), MEMBERS at \(members.minY)")
    }

    /// (8) Notifications (ADR-014 M-23, ADR-028 R-10, #448), alone: the one step that needs a
    /// person at the Mac, so it is run by itself, in about a minute, with no replay of the
    /// journey. Staged by `vox` alone: alice and bob, a room of alice's that bob joined, each
    /// trusting the other, alice attached; the app opens as alice, chosen before (first run
    /// done). With the keyring on screen, bob's message to alice posts one local notification
    /// saying who wrote to her, and never the message's text. Vox not allowed to notify is said
    /// first, by the app's own status bar: APPARATUS, at once. The menu bar item, turned on at the
    /// first-run question, is looked at by the person (a pause of 20 s, said in the log).
    func testNotificationSaysWhoWroteNeverWhat() throws {
        let env = ProcessInfo.processInfo.environment
        guard let appPath = env["VOX_PROOF_APP"], let scratchPath = env["VOX_PROOF_SCRATCH"] else {
            throw Apparatus("VOX_PROOF_APP and VOX_PROOF_SCRATCH are set by scripts/app-proofs.sh")
        }
        let app = URL(fileURLWithPath: appPath)
        let vox = app.appendingPathComponent("Contents/Helpers/vox").path
        let root = URL(fileURLWithPath: scratchPath).appendingPathComponent("notify")
        let data = root.appendingPathComponent("data").path
        let config = root.appendingPathComponent("config").path
        guard let knobs = env["VOX_PROOF_KNOBS_VOX"], !knobs.isEmpty else {
            throw Apparatus("VOX_PROOF_KNOBS_VOX is required for this journey's isolated Keychain")
        }
        let keychain = root.appendingPathComponent("identity.keychain-db").path
        let madeRoot = stager.run(["/bin/mkdir", "-p", root.path], env: [:])
        let hasKnob = stager.run(["/usr/bin/python3", "-c",
            "import sys; sys.exit(0 if b'VOX_TEST_KEYCHAIN' in open(sys.argv[1],'rb').read() else 1)", knobs], env: [:])
        guard madeRoot.status == 0, hasKnob.status == 0 else {
            throw Apparatus("cannot stage a scratch Keychain: the directory or daemon test knob is missing")
        }
        let madeKeychain = stager.run(["/usr/bin/security", "create-keychain", "-p", "", keychain],
                                     env: ["HOME": root.path])
        guard madeKeychain.status == 0 else {
            throw Apparatus("cannot create this journey's private Keychain: \(madeKeychain.out)")
        }
        let voxEnv = ["VOX_DATA_DIR": data, "VOX_CONFIG_DIR": config, "VOX_PROXY": "127.0.0.1:0",
                      "VOX_TEST_KEYCHAIN": keychain]
        let bobSession = voxEnv.merging(["VOX_SESSION": "bob-proof"]) { $1 }
        let pass = { (name: String) in root.appendingPathComponent("\(name).pass").path }
        try stager.write(Data("alice identity\n".utf8), to: pass("alice"))
        try stager.write(Data("bob identity\n".utf8), to: pass("bob"))
        try stager.write(Data("notify room\n".utf8), to: pass("room"))
        // The first-run question is left unanswered, so the menu bar toggle is clicked as a
        // person does (the path that once did nothing).
        daemon = try start(knobs, ["daemon", "--listen", "127.0.0.1:0"], env: voxEnv,
                           until: "vox daemon: control socket")
        for (name, words) in [("alice", "alice identity"), ("bob", "bob identity")] {
            try staged(vox, ["node", "create", name],
                       env: voxEnv.merging(["VOX_IDENTITY_PASSPHRASE": words]) { $1 })
            try staged(vox, ["node", "attach", name, "--passphrase-file", pass(name)], env: voxEnv)
        }
        try staged(vox, ["computer", "personal", "alice"], env: voxEnv)
        let aliceFp = try line(staged(vox, ["id", "--node", "alice"], env: voxEnv)) { $0.count == 52 }
        let bobFp = try line(staged(vox, ["id", "--node", "bob"], env: voxEnv)) { $0.count == 52 }
        try staged(vox, ["room", "create", "--node", "alice", "--passphrase-file", pass("room"),
                         "--name", "notify"], env: voxEnv)
        let room = try line(staged(vox, ["room", "list", "--node", "alice"], env: voxEnv)) {
            $0.contains(" notify")
        }.split(whereSeparator: \.isWhitespace).first.map(String.init) ?? ""
        let link = try line(staged(vox, ["room", "link", "--node", "alice", room], env: voxEnv)) {
            $0.hasPrefix("vox://")
        }
        try staged(vox, ["room", "join", "--node", "bob", "--passphrase-file", pass("room"), link],
                   env: voxEnv)
        try staged(vox, ["trust", "add", "--node", "alice", bobFp, "--name", "bob",
                         "--identity-passphrase-file", pass("alice")], env: voxEnv)
        try staged(vox, ["trust", "add", "--node", "bob", aliceFp, "--name", "alice",
                         "--identity-passphrase-file", pass("bob")], env: voxEnv)
        // Bob's addressed post comes from an agent Session. Open it through the same first-turn
        // hook a real Claude Code session runs; a VOX_SESSION marker alone is not registration.
        let opened = run(vox, ["agent", "hook", "--node", "bob", "--room", room, "--format", "text"],
                         env: voxEnv.merging(["CLAUDE_CODE_ENTRYPOINT": "cli"]) { $1 },
                         input: "{\"session_id\":\"bob-proof\",\"hook_event_name\":\"UserPromptSubmit\",\"cwd\":\"/tmp\",\"transcript_path\":\"/tmp/t.jsonl\",\"prompt\":\"notify alice\"}")
        guard opened.status == 0 else {
            throw Apparatus("bob's Claude Code hook, to open the notification sender Session, exited \(opened.status): \(opened.out)")
        }
        // Forward-only keys: bob posts until one is readable to alice.
        var readable = false
        let staging = Date().addingTimeInterval(120)
        var n = 0
        while !readable && Date() < staging {
            n += 1
            try staged(vox, ["room", "post", "--node", "bob", room, "STAGE-\(n)"], env: voxEnv)
            Thread.sleep(forTimeInterval: 1)
            readable = run(vox, ["room", "read", "--node", "alice", room], env: voxEnv).out.contains("STAGE-")
        }
        guard readable else { throw Apparatus("alice never read a post of bob's in 120 s") }

        let ui = voxApp(appPath)
        ui.launchEnvironment = voxEnv
        try launchVox(ui, appPath, env: ui.launchEnvironment, scratch: scratchPath)
        defer {
            ui.terminate()
            _ = run(vox, ["node", "detach", "alice"], env: voxEnv)
        }
        // The menu bar item: turned on here, then looked at by the person at the Mac (XCTest reads
        // no menu bar items on this Mac).
        let offer = Key.id("menu-bar-offer")
        if present(ui, offer, timeout: 30, "the first run must offer \"Show Vox in the menu bar\"") {
            tap(ui, offer, "Show Vox in the menu bar")
            print("[proof] LOOK NOW at the menu bar: Vox's speech-bubble item must be there, just turned on (waiting 20 s)")
            Thread.sleep(forTimeInterval: 20)
        }
        tap(ui, Key.id("login-item-not-now"), "Not Now")
        present(ui, Key.id("attached"), timeout: 60,
                "the app, its node chosen before, must open attached as alice")
        ui.menuBars.menuBarItems["View"].click()
        tap(ui, Key.menuItem("Keyring"), "View > Keyring")
        // Asked first: whether the app may notify, in its own status bar.
        let statusNow = words(ui, Key.id("status"), timeout: 10,
                              "the window must have a status bar") ?? ""
        if statusNow.contains("notifications off") {
            throw Apparatus("Vox is not allowed to notify on this Mac: allow it in System Settings, Notifications, Vox, then run again; the app said \(statusNow)")
        }
        try staged(vox, ["room", "post", "--node", "bob", "--to", aliceFp, room, "SECRET-TEXT-8"],
                   env: bobSession)
        let centre = XCUIApplication(bundleIdentifier: "com.apple.notificationcenterui")
        let banner = centre.descendants(matching: .any)
            .matching(NSPredicate(format: "label CONTAINS %@ OR CAST(value, 'NSString') CONTAINS %@", "bob wrote to you",
                                  "bob wrote to you")).firstMatch
        if !banner.waitForExistence(timeout: 30) {
            let there = centre.descendants(matching: .any).allElementsBoundByIndex.prefix(30).map(shown)
                .filter { !$0.isEmpty }
            if there.isEmpty {
                XCTFail("APPARATUS: XCTest reads nothing in Notification Center, so whether a banner showed cannot be told")
            } else {
                XCTFail("PRODUCT: bob's message to alice in a room off screen posted no notification saying \"bob wrote to you\" (Vox's status bar says it may notify: \(statusNow)); Notification Center shows: \(there)")
            }
        }
        let leaked = centre.descendants(matching: .any)
            .matching(NSPredicate(format: "label CONTAINS %@ OR CAST(value, 'NSString') CONTAINS %@",
                                  "SECRET-TEXT-8", "SECRET-TEXT-8")).firstMatch
        // Only where the banner itself was read: a query that reads nothing in Notification Center
        // would pass this for nothing.
        if banner.exists && leaked.exists {
            XCTFail("PRODUCT: a notification must not carry the message's text; one said \(shown(leaked))")
        }
        print("[proof] notification: \(shown(banner))")
    }

    /// A new person, with no node on this Mac, starts in the app and ends in a room with a post,
    /// never sent to Terminal: the welcome makes their node (a name, the identity passphrase typed
    /// twice, the no-backup notice), as `vox node create` makes it, and attaches it; the empty
    /// window offers New Room; the room takes a post. Every screen on the way is read for Terminal
    /// or a `vox` command. Mutant: the welcome sending the person to `vox node create` in Terminal
    /// → red at "must not send a person to Terminal". My Computers' Create Pairing Code shows the
    /// code as a QR code that, read from the sheet's pixels as a phone's camera reads it, holds
    /// exactly the text the sheet shows (ADR-057 H-37). Mutant: the QR code made from the code less
    /// its last eight characters → red at "the sheet's QR code must hold exactly the pairing code
    /// it shows", quoting what it held.
    func testANewPersonMakesTheirNodeAndARoomInTheApp() throws {
        let env = ProcessInfo.processInfo.environment
        guard let appPath = env["VOX_PROOF_APP"], let scratchPath = env["VOX_PROOF_SCRATCH"] else {
            throw Apparatus("VOX_PROOF_APP and VOX_PROOF_SCRATCH are set by scripts/app-proofs.sh")
        }
        let vox = URL(fileURLWithPath: appPath).appendingPathComponent("Contents/Helpers/vox").path
        let root = URL(fileURLWithPath: scratchPath).appendingPathComponent("new-person")
        let data = root.appendingPathComponent("data").path
        let config = root.appendingPathComponent("config").path
        guard let knobs = env["VOX_PROOF_KNOBS_VOX"], !knobs.isEmpty else {
            throw Apparatus("VOX_PROOF_KNOBS_VOX is required for this journey's isolated Keychain")
        }
        let keychain = root.appendingPathComponent("agent-setup.keychain-db").path
        let madeRoot = stager.run(["/bin/mkdir", "-p", root.path], env: [:])
        let hasKnob = stager.run(["/usr/bin/python3", "-c",
            "import sys; sys.exit(0 if b'VOX_TEST_KEYCHAIN' in open(sys.argv[1],'rb').read() else 1)", knobs], env: [:])
        guard madeRoot.status == 0, hasKnob.status == 0 else {
            throw Apparatus("cannot stage a scratch Keychain: the directory or daemon test knob is missing")
        }
        let madeKeychain = stager.run(["/usr/bin/security", "create-keychain", "-p", "", keychain],
                                     env: ["HOME": root.path])
        guard madeKeychain.status == 0 else {
            throw Apparatus("cannot create this journey's private Keychain: \(madeKeychain.out)")
        }
        let voxEnv = ["VOX_DATA_DIR": data, "VOX_CONFIG_DIR": config, "VOX_PROXY": "127.0.0.1:0",
                      "VOX_TEST_KEYCHAIN": keychain]
        // An empty data root and its daemon: no node on this Mac.
        // Only this apparatus daemon has test knobs; the app and its bundled CLI are unchanged.
        daemon = try start(knobs, ["daemon", "--listen", "127.0.0.1:0"], env: voxEnv,
                           until: "vox daemon: control socket")
        let before = run(vox, ["node", "list"], env: voxEnv)
        guard before.status == 0, nodeLine(before.out, "alice") == nil else {
            throw Apparatus("staging not achieved: the data root is to hold no node; `vox node list` said \(before.out)")
        }
        // All three harnesses are here, in the HOME a proof build gives skill/hook installation
        // (`<config dir>/app/home`, never the person's own), with no Vox hooks yet.
        let skillHome = URL(fileURLWithPath: config).appendingPathComponent("app/home")
        // Made by the stager: the test runner's sandbox may not write in the scratch (513).
        for folder in [".claude", ".codex", ".config/opencode"] {
            let made = stager.run(["/bin/mkdir", "-p", skillHome.appendingPathComponent(folder).path], env: [:])
            guard made.status == 0 else {
                throw Apparatus("staging not achieved: \(folder) under \(skillHome.path): \(made.out)")
            }
        }

        // Add Computer works before a personal node exists. Separate accounts keep computer
        // policy out of this journey's later individual-node onboarding assertions.
        let computerRoot = root.appendingPathComponent("computer-pairing")
        func computerEnv(_ name: String) -> [String: String] {
            ["VOX_DATA_DIR": computerRoot.appendingPathComponent(name + "/data").path,
             "VOX_CONFIG_DIR": computerRoot.appendingPathComponent(name + "/config").path,
             "VOX_PROXY": "127.0.0.1:0",
             "HOME": computerRoot.appendingPathComponent(name + "/home").path]
        }
        let incomingConsentHold = computerRoot.appendingPathComponent("incoming-consent.hold").path
        let computerA = computerEnv("a").merging([
            "VOX_TEST_KEYCHAIN": computerRoot.appendingPathComponent("a/pairing.keychain-db").path,
            "VOX_TEST_HOLD_INCOMING_CONSENT_FILE": incomingConsentHold
        ]) { $1 }
        let computerB = computerEnv("b").merging([
            "VOX_TEST_KEYCHAIN": computerRoot.appendingPathComponent("b/pairing.keychain-db").path
        ]) { $1 }
        for environment in [computerA, computerB] {
            let madeHome = stager.run(["/bin/mkdir", "-p", environment["HOME"]!], env: [:])
            guard madeHome.status == 0 else {
                throw Apparatus("cannot create pairing account's scratch HOME: \(madeHome.out)")
            }
            let madeKeychain = stager.run(["/usr/bin/security", "create-keychain", "-p", "",
                                          environment["VOX_TEST_KEYCHAIN"]!],
                                         env: ["HOME": environment["HOME"]!])
            guard madeKeychain.status == 0 else {
                throw Apparatus("cannot create pairing account's private Keychain: \(madeKeychain.out)")
            }
        }
        // Only these owned apparatus daemons use the private Keychains for remembered unlocks.
        // Keep each account's Keychain across app restarts; app and bundled CLI stay ordinary.
        let hostA = try start(knobs, ["daemon", "--listen", "127.0.0.1:0"], env: computerA,
                              until: "vox daemon: control socket")
        defer { hostA.terminate() }
        let hostB = try start(knobs, ["daemon", "--listen", "127.0.0.1:0"], env: computerB,
                              until: "vox daemon: control socket")
        defer { hostB.terminate() }
        for environment in [computerA, computerB] {
            try stager.write(Data("no\n".utf8), to: environment["VOX_CONFIG_DIR"]! + "/app/login-item")
        }
        let computerPass = computerRoot.appendingPathComponent("protected.pass").path
        try stager.write(Data("protected pairing identity\n".utf8), to: computerPass)
        try staged(vox, ["node", "create", "protected"],
                   env: computerB.merging(["VOX_IDENTITY_PASSPHRASE": "protected pairing identity"]) { $1 })
        try staged(vox, ["node", "attach", "protected", "--passphrase-file", computerPass], env: computerB)
        let repo = computerRoot.appendingPathComponent("repo").path
        let madeRepo = stager.run(["/bin/mkdir", "-p", repo], env: [:])
        guard madeRepo.status == 0 else { throw Apparatus("cannot stage pairing repository: \(madeRepo.out)") }
        let initialized = stager.run(["/usr/bin/git", "init", "--quiet", repo], env: [:])
        guard initialized.status == 0 else { throw Apparatus("cannot initialize pairing repository: \(initialized.out)") }
        try staged(vox, ["room", "create", "--node", "protected", "--name", "pairing-kept",
                         "--bind", repo, "--passphrase-file", computerPass], env: computerB)
        let keptRooms = try staged(vox, ["room", "list", "--node", "protected"], env: computerB)
        let keptRoom = try line(keptRooms) { $0.contains(" pairing-kept") }
            .split(whereSeparator: \.isWhitespace).first.map(String.init) ?? ""
        guard !keptRoom.isEmpty else { throw Apparatus("the pairing fixture has no retained room") }
        try staged(vox, ["node", "detach", "protected"], env: computerB)
        let noNodes = try staged(vox, ["node", "list"], env: computerA)
        guard noNodes == "vox: no node yet; make one with vox node create and a name for it" else {
            throw Apparatus("computer A must have zero nodes before Add Computer: \(noNodes)")
        }
        func computerStatus(_ environment: [String: String]) throws -> [String: Any] {
            let raw = try staged(vox, ["computer", "status", "--json"], env: environment)
            guard let status = try JSONSerialization.jsonObject(with: Data(raw.utf8)) as? [String: Any] else {
                throw Apparatus("computer status was not a JSON record: \(raw)")
            }
            return status
        }
        let initialA = try computerStatus(computerA)
        guard let managementA = initialA["this_computer"] as? [String: Any],
              let managementName = managementA["name"] as? String,
              let managementFp = managementA["fingerprint"] as? String, managementFp.count == 52,
              let installation = managementA["installation"] as? String,
              let policy = initialA["policy"] as? String else {
            throw Apparatus("computer A's public management identity or policy is absent: \(initialA)")
        }
        let pairingUI = voxApp(appPath)
        defer { pairingUI.terminate() }
        func computerReviewElement(_ identifier: String, in snapshot: XCUIElementSnapshot) -> XCUIElementSnapshot? {
            if snapshot.identifier == identifier { return snapshot }
            for child in snapshot.children {
                if let found = computerReviewElement(identifier, in: child) { return found }
            }
            return nil
        }
        func computerReviewSnapshot() throws -> XCUIElementSnapshot {
            if pairingUI.state == .notRunning {
                throw Product("Vox ended while its computer review was being opened")
            }
            do {
                return try pairingUI.snapshot()
            } catch {
                if pairingUI.state == .notRunning {
                    throw Product("Vox ended while its computer review was being opened")
                }
                throw Apparatus("cannot read the computer review's accessibility snapshot: \(error)")
            }
        }
        // Capture the old problem before every opening tap. A new readable refusal is the
        // product's; silence while an asynchronous preview loads is not. The app takes its last
        // refusal away when an action begins, so a refusal shown after that, even in the same
        // words as the one before, is this action's.
        func reviewedComputerControl(_ identifier: String, opening action: Key, _ what: String) throws -> String {
            let before = try computerReviewSnapshot()
            let previousProblem = computerReviewElement("computer-action-problem", in: before).map(snapshotShown) ?? ""
            guard tap(pairingUI, action, what) else {
                throw Apparatus("the computer review's opening action could not be delivered: \(what)")
            }
            var begun = previousProblem.isEmpty
            let until = Date().addingTimeInterval(30)
            repeat {
                let snapshot = try computerReviewSnapshot()
                let problem = computerReviewElement("computer-action-problem", in: snapshot).map(snapshotShown) ?? ""
                if problem.isEmpty {
                    begun = true
                } else if begun || problem != previousProblem {
                    throw Product("Vox refused to open the computer review: \(problem)")
                }
                if let control = computerReviewElement(identifier, in: snapshot) {
                    return snapshotShown(control)
                }
                Thread.sleep(forTimeInterval: 0.25)
            } while Date() < until
            keepTree(pairingUI, "the computer review was not shown")
            let focus = pairingUI.state == .runningForeground ? "" : "; Vox is not foreground"
            let earlier = begun ? "" : "; its earlier refusal \"\(previousProblem)\" stayed shown throughout"
            throw CannotMeasure("the computer review never showed \(identifier)\(focus)\(earlier)")
        }
        func computerReviewTexts(in snapshot: XCUIElementSnapshot, into texts: inout [String]) {
            if snapshot.elementType == .staticText {
                let text = snapshotShown(snapshot)
                if !text.isEmpty { texts.append(text) }
            }
            for child in snapshot.children { computerReviewTexts(in: child, into: &texts) }
        }
        func reviewedRoom(_ room: String, consequence: String) throws {
            var observedRows = [String]()
            for attempt in 0..<8 {
                let snapshot = try computerReviewSnapshot()
                guard let list = computerReviewElement("computer-confirm-affected", in: snapshot) else {
                    throw Apparatus("the removal review's room list is unavailable")
                }
                var rows = [String]()
                computerReviewTexts(in: list, into: &rows)
                for text in rows where !observedRows.contains(text) { observedRows.append(text) }
                if let text = rows.first(where: { $0.contains(room) }) {
                    guard text.contains(consequence) else {
                        throw Product("the reviewed room \(room) shows the wrong consequence: \(text)")
                    }
                    return
                }
                if let text = rows.first(where: { $0.contains("No room memberships are currently listed.") }) {
                    throw Product("the removal review says \(text) despite the staged shared room \(room)")
                }
                if attempt < 7 {
                    guard let control = locate(pairingUI, Key.id("computer-confirm-affected")) else {
                        throw Apparatus("the removal review's room list could not be queried for scrolling")
                    }
                    control.scroll(byDeltaX: 0, deltaY: -160)
                }
            }
            keepTree(pairingUI, "the affected room could not be read")
            guard !observedRows.isEmpty else {
                throw CannotMeasure("no affected-room rows could be read while scrolling for \(room)")
            }
            throw Product("the removal review omits the staged shared room \(room); its readable rows while scrolling were: \(observedRows)")
        }
        // The removal review's footnote: the rejoin and readmit lines ADR-043 CJ-10 requires.
        func removalFootnote() throws -> String {
            let snapshot = try computerReviewSnapshot()
            guard let footnote = computerReviewElement("computer-confirm-footnote", in: snapshot).map(snapshotShown),
                  !footnote.isEmpty else {
                keepTree(pairingUI, "the removal review's footnote could not be read")
                throw CannotMeasure("the removal review's footnote could not be read")
            }
            return footnote
        }
        func openComputers(_ environment: [String: String]) throws {
            pairingUI.launchEnvironment = environment
            let account = try computerStatus(environment)
            guard let identity = account["this_computer"] as? [String: Any],
                  let fingerprint = identity["fingerprint"] as? String, fingerprint.count == 52 else {
                throw Apparatus("the scratch account's public computer fingerprint is absent: \(account)")
            }
            try launchVox(pairingUI, appPath, env: environment, scratch: scratchPath,
                          computerFingerprint: fingerprint)
            guard present(pairingUI, Key.id("computer-trust-sheet"), timeout: 15,
                          "Add Computer must open its account-owned view") else { throw Product("Add Computer did not open") }
        }
        func quitComputerAccount() throws {
            let computerView = pairingUI.descendants(matching: .any).matching(identifier: "computer-trust-sheet").firstMatch
            if computerView.exists {
                // The sheet's own Done, scoped to the sheet; it keeps its own identifier.
                let done = pairingUI.sheets.buttons.matching(identifier: "computer-done").firstMatch
                guard done.exists, done.isHittable, inView(pairingUI, done) else {
                    keepTree(pairingUI, "the computer account's Done action could not be delivered")
                    XCTFail("APPARATUS: the visible computer view’s Done button could not be staged for account switching")
                    throw Apparatus("the visible computer view's Done button could not be staged for account switching")
                }
                done.click()
                let closedUntil = Date().addingTimeInterval(5)
                while done.exists && Date() < closedUntil { Thread.sleep(forTimeInterval: 0.2) }
                guard !done.exists else {
                    keepTree(pairingUI, "Done did not close the computer view")
                    XCTFail("PRODUCT: Done must close the computer view before quitting this account")
                    throw Product("Done must close the computer view before quitting this account")
                }
            }
            guard pairingUI.state == .runningForeground else {
                keepTree(pairingUI, "the computer account app was not foreground for Quit")
                XCTFail("APPARATUS: Command-Q could not be delivered to a foreground Vox account")
                throw Apparatus("Command-Q could not be delivered to a foreground Vox account")
            }
            pairingUI.typeKey("q", modifierFlags: .command)
            guard pairingUI.wait(for: .notRunning, timeout: 15) else {
                keepTree(pairingUI, "public Quit did not stop the computer account app")
                XCTFail("PRODUCT: Command-Q must quit Vox before switching accounts")
                throw Product("Command-Q must quit Vox before switching accounts")
            }
        }
        try openComputers(computerA)
        // A phone pairs as a computer (ADR-057 amendment 3, H-14): My Computers offers no phone
        // approval. Read once the sheet's own Create Pairing Code is shown, so an absence is not
        // a sheet still drawing.
        guard present(pairingUI, Key.id("computer-pairing-begin"), timeout: 20,
                      "My Computers must offer Create Pairing Code") else { return }
        if locateEverywhere(pairingUI, .showing("Approve Phone")) != nil {
            keepTree(pairingUI, "My Computers offers Approve Phone…")
            XCTFail("PRODUCT: My Computers still offers Approve Phone…")
            throw Product("My Computers still offers Approve Phone…")
        }
        tap(pairingUI, Key.id("computer-pairing-begin"), "Create an unused invitation")
        guard present(pairingUI, Key.id("computer-pairing-code"), timeout: 20,
                      "an unused invitation must be shown before cancellation") else { return }
        tap(pairingUI, Key.id("computer-pairing-cancel"), "Cancel Pairing before approval")
        guard present(pairingUI, Key.id("computer-pairing-begin"), timeout: 20,
                      "cancelling an unused invitation must permit a new one") else { return }
        let cancelledA = try computerStatus(computerA)
        XCTAssertTrue(cancelledA["invite_link"] is NSNull && cancelledA["pairing"] is NSNull,
                      "PRODUCT: Cancel Pairing must retire the unused invitation; \(cancelledA)")
        tap(pairingUI, Key.id("computer-pairing-begin"), "Create Pairing Code with zero nodes")
        guard let code = words(pairingUI, Key.id("computer-pairing-code"), timeout: 20,
                               "a node-free computer must create a pairing code", until: { $0.hasPrefix("vox") }) else { return }
        // The same code as a QR code (ADR-057 H-37), read from the sheet's own pixels with
        // Vision's barcode reader, as a camera reads a screen. CoreImage's QR detector read
        // nothing from a sheet's whole, sharp code that Vision read at every scale (#1755).
        guard present(pairingUI, Key.id("computer-pairing-qr"), timeout: 5,
                      "Create Pairing Code must show the pairing code as a QR code") else { return }
        let qr = el(pairingUI, Key.id("computer-pairing-qr"))
        if !inView(pairingUI, qr) { scrollTo(pairingUI, qr) }
        guard inView(pairingUI, qr) else {
            keepTree(pairingUI, "the pairing code's QR code could not be scrolled into view")
            XCTFail("APPARATUS: the sheet's QR code (\(qr.frame)) could not be scrolled wholly into view to read")
            throw Apparatus("the sheet's QR code could not be scrolled wholly into view to read")
        }
        let qrShot = qr.screenshot()
        let qrKept = XCTAttachment(screenshot: qrShot)
        qrKept.name = "The pairing code's QR code as the sheet draws it"
        qrKept.lifetime = .keepAlways
        add(qrKept)
        guard let qrPixels = qrShot.image.cgImage(forProposedRect: nil, context: nil, hints: nil) else {
            throw Apparatus("XCTest's screenshot of the QR code has no bitmap")
        }
        func held(_ image: CIImage) throws -> [String] {
            let request = VNDetectBarcodesRequest()
            request.symbologies = [.qr]
            do { try VNImageRequestHandler(ciImage: image).perform([request]) } catch {
                throw Apparatus("Vision could not run its barcode reader over the QR code's pixels: \(error)")
            }
            return (request.results ?? []).compactMap(\.payloadStringValue)
        }
        // Premise: the detector reads a QR code of this same code made here, as dense (M, else
        // L) and drawn as large, on a quiet zone; if not, the reader, not the sheet, failed.
        guard let ownCode = ["M", "L"].lazy.compactMap({
            CIFilter(name: "CIQRCodeGenerator",
                     parameters: ["inputMessage": Data(code.utf8), "inputCorrectionLevel": $0])?.outputImage
        }).first else { throw Apparatus("CoreImage made no QR code of the sheet's pairing code") }
        let side = CGFloat(min(qrPixels.width, qrPixels.height))
        let ownScale = side * 0.8 / ownCode.extent.width
        let ownDrawn = ownCode.samplingNearest()
            .transformed(by: CGAffineTransform(scaleX: ownScale, y: ownScale)
                .concatenating(CGAffineTransform(translationX: side * 0.1, y: side * 0.1)))
            .composited(over: CIImage(color: .white).cropped(to: CGRect(x: 0, y: 0, width: side, height: side)))
        let ownHolds = try held(ownDrawn)
        guard ownHolds == [code] else {
            XCTFail("APPARATUS: Vision's barcode reader cannot read a QR code of this \(code.utf8.count)-byte code drawn \(Int(side)) pixels wide; it read \(ownHolds)")
            throw Apparatus("Vision's barcode reader cannot read a QR code of this code at the sheet's size")
        }
        let drawnHolds = try held(CIImage(cgImage: qrPixels))
        guard drawnHolds == [code] else {
            keepTree(pairingUI, "the sheet's QR code does not hold the pairing code it shows")
            XCTFail("PRODUCT: the sheet's QR code must hold exactly the pairing code it shows (\(code.utf8.count) bytes: \(code)); read from its pixels it holds \(drawnHolds.isEmpty ? "nothing a QR reader can read" : drawnHolds.map { "\($0.utf8.count) bytes: \($0)" }.joined(separator: "; "))")
            throw Product("the sheet's QR code does not hold the pairing code it shows")
        }
        let copiedCode = copiedBy(pairingUI) {
            tap(pairingUI, Key.id("computer-copy-code"), "Copy Pairing Code")
        }
        XCTAssertEqual(copiedCode, code,
                       "PRODUCT: Copy Pairing Code must copy the code shown by this node-free computer")
        let invitedA = try computerStatus(computerA)
        XCTAssertEqual((invitedA["this_computer"] as? [String: Any])?["fingerprint"] as? String, managementFp,
                       "PRODUCT: inviting must keep the account's management identity")
        XCTAssertEqual(try staged(vox, ["node", "list"], env: computerA), noNodes,
                       "PRODUCT: Add Computer must not create or infer a personal chat node")
        try quitComputerAccount()
        try openComputers(computerB)
        type(pairingUI, Key.id("computer-pairing-input"), code, "the other computer's pairing code")
        tap(pairingUI, Key.id("computer-pairing-preview"), "Review Computer before approval")
        present(pairingUI, Key.showing(managementName), timeout: 20, "Review must name the authenticated computer")
        present(pairingUI, Key.showing(managementFp), timeout: 20, "Review must show its complete authenticated management fingerprint")
        present(pairingUI, Key.showing("Installation " + installation), timeout: 20,
                "Review must distinguish this installation")
        words(pairingUI, Key.id("computer-trust-policy"), timeout: 15,
              "Review must show the exact fixed policy before approval", until: { $0 == policy })
        let previewB = try computerStatus(computerB)
        guard let pairing = previewB["pairing"] as? [String: Any],
              let peer = pairing["peer"] as? [String: Any], peer["fingerprint"] as? String == managementFp else {
            throw Apparatus("the authenticated proposal for computer A was not staged: \(previewB)")
        }
        tap(pairingUI, Key.id("computer-pairing-approve"), "Approve on the reviewing computer only")
        XCTAssertTrue(el(pairingUI, Key.id("computer-pairing-approve")).waitForNonExistence(timeout: 20),
                      "PRODUCT: approving here left the same local approval action unfinished")
        XCTAssertNil(locateEverywhere(pairingUI, Key.id("computer-pairing-cancel")),
                     "PRODUCT: a signed approval must not offer a live Cancel action")
        XCTAssertNil(locateEverywhere(pairingUI, Key.id("computer-trust-confirmed")),
                     "PRODUCT: one-sided approval must not claim confirmed")
        guard words(pairingUI, Key.id("computer-pairing-waiting"), timeout: 20,
                    "one-sided approval must name the other computer", until: { $0.contains(managementName) }) != nil else { return }
        try quitComputerAccount()
        try openComputers(computerA)
        tap(pairingUI, Key.id("computer-pairing-approve"), "Explicit approval on the inviting computer")
        // Node-free A has no pending node of its own: "applying" lasts only until B's application
        // is confirmed (pairing.rs status), and may never be drawn. Either state records it.
        let recordedUntil = Date().addingTimeInterval(30)
        var recorded = false
        while !recorded && Date() < recordedUntil {
            recorded = locate(pairingUI, Key.id("computer-trust-applying")) != nil
                || locate(pairingUI, Key.id("computer-trust-confirmed")) != nil
            if !recorded { Thread.sleep(forTimeInterval: 0.5) }
        }
        guard recorded else {
            keepTree(pairingUI, "the second signed approval was not recorded")
            XCTFail("PRODUCT: the second signed approval must be recorded (applying or confirmed) before leaving this computer: \(onScreen(pairingUI))")
            return
        }
        try quitComputerAccount()
        try openComputers(computerB)
        guard words(pairingUI, Key.id("computer-pending-nodes"), timeout: 30,
                    "a protected detached node must remain pending until ordinary attach", until: { $0.contains("protected") }) != nil else { return }
        XCTAssertNil(locateEverywhere(pairingUI, Key.id("computer-trust-confirmed")),
                     "PRODUCT: computer trust must not claim confirmed while a protected node remains unapplied")
        try staged(vox, ["node", "attach", "protected", "--passphrase-file", computerPass], env: computerB)
        guard present(pairingUI, Key.id("computer-trust-confirmed"), timeout: 45,
                      "ordinary protected-node attach must allow applied confirmation") else { return }
        XCTAssertNil(locateEverywhere(pairingUI, Key.id("computer-pending-nodes")),
                     "PRODUCT: ordinary attach must clear this node from the pending list")
        let afterRooms = try staged(vox, ["room", "list", "--node", "protected"], env: computerB)
        XCTAssertEqual(afterRooms, keptRooms, "PRODUCT: computer pairing must preserve existing rooms")
        let mapSession = "79979979-aaaa-4bbb-8ccc-000000000799"
        let hookInput = try JSONSerialization.data(withJSONObject: ["session_id": mapSession,
            "hook_event_name": "UserPromptSubmit", "cwd": repo, "transcript_path": repo + "/t.jsonl", "prompt": "go"])
        let hooked = run(vox, ["agent", "hook", "--node", "protected", "--format", "text"],
                         env: computerB.merging(["CLAUDE_CODE_ENTRYPOINT": "cli"]) { $1 },
                         input: String(decoding: hookInput, as: UTF8.self))
        guard hooked.status == 0 else { throw Apparatus("repository-session staging failed: \(hooked.out)") }
        let keptSessions = try staged(vox, ["room", "sessions", "--node", "protected", keptRoom], env: computerB)
        XCTAssertTrue(keptSessions.contains(mapSession.prefix(8)),
                      "PRODUCT: the existing repository binding must still open its session in the retained room; \(keptSessions)")
        try quitComputerAccount()
        try openComputers(computerA)
        guard present(pairingUI, Key.id("computer-trust-confirmed"), timeout: 45,
                      "both computers must show confirmed only after policy application") else { return }
        let appliedA = try computerStatus(computerA), appliedB = try computerStatus(computerB)
        XCTAssertEqual(appliedA["state"] as? String, "confirmed", "PRODUCT: inviting computer must be applied")
        XCTAssertEqual(appliedB["state"] as? String, "confirmed", "PRODUCT: reviewing computer must be applied")
        try quitComputerAccount()
        print("[proof] Add Computer: zero-node invitation; authenticated review; one-sided waiting; protected-node pending; ordinary attach; both confirmed; existing room and repo binding retained")
        // Native OpenCode Session driving uses the existing plugin host apparatus, with no
        // model or room override. Actual room joins and the saved repo binding remain authority.
        guard let nativeNode = env["VOX_PROOF_NATIVE_NODE"],
              let nativeHostSource = env["VOX_PROOF_OPENCODE_HOST"],
              stager.run(["/bin/test", "-x", nativeNode], env: [:]).status == 0,
              stager.run(["/bin/test", "-r", nativeHostSource], env: [:]).status == 0 else {
            throw Apparatus("the existing native OpenCode host and Node executable must be staged before this journey")
        }
        for name in ["paired-personal", "paired-ordinary"] {
            try staged(vox, ["node", "create", name],
                       env: computerA.merging(["VOX_IDENTITY_PASSPHRASE": "protected pairing identity"]) { $1 })
            try staged(vox, ["node", "attach", name, "--passphrase-file", computerPass], env: computerA)
        }
        let keptLink = try line(staged(vox, ["room", "link", "--node", "protected", keptRoom], env: computerB)) {
            $0.hasPrefix("vox://")
        }
        let personalFp = try line(staged(vox, ["id", "--node", "paired-personal"], env: computerA)) { $0.count == 52 }
        let protectedFp = try line(staged(vox, ["id", "--node", "protected"], env: computerB)) { $0.count == 52 }
        let fullKeptRoom = String(keptLink.dropFirst("vox://".count).prefix { $0 != "?" && $0 != "/" })
        guard fullKeptRoom.count == 52 else { throw Apparatus("pairing room link lacks its full identity") }
        try stager.write(Data("\(fullKeptRoom) \(protectedFp) \(personalFp)".utf8), to: incomingConsentHold)
        defer { _ = stager.run(["/bin/rm", "-f", incomingConsentHold], env: [:]) }
        try staged(vox, ["room", "join", "--node", "paired-personal", "--passphrase-file", computerPass, keptLink], env: computerA)
        pairingUI.launchEnvironment = computerA
        try launchVox(pairingUI, appPath, env: computerA, scratch: scratchPath,
                      nodeFingerprint: (name: "paired-personal", fingerprint: personalFp))
        tap(pairingUI, Key.id("node-paired-personal"), "Choose paired-personal as the personal node")
        guard present(pairingUI, Key.id("room-pairing-kept"), timeout: 30,
                      "the selected personal node must show its joined retained room") else { return }
        tap(pairingUI, Key.id("room-pairing-kept"), "Open the joined retained room")
        let enteredConsent = URL(fileURLWithPath: incomingConsentHold).deletingPathExtension().appendingPathExtension("entered").path
        let heldUntil = Date().addingTimeInterval(90)
        while Date() < heldUntil && stager.run(["/bin/test", "-e", enteredConsent], env: [:]).status != 0 {
            Thread.sleep(forTimeInterval: 0.2)
        }
        guard stager.run(["/bin/test", "-e", enteredConsent], env: [:]).status == 0 else {
            throw Apparatus("the real protected-to-personal consent was not held before admission")
        }
        func waitProtectedWarning(_ timeout: TimeInterval) -> String? {
            let until = Date().addingTimeInterval(timeout)
            var last: String? = ""
            while Date() < until {
                if let element = locate(pairingUI, Key.id("trust-banner-member-" + protectedFp))
                    ?? locate(pairingUI, Key.id("trust-banner")) {
                    last = (try? element.snapshot()).map(snapshotShown)
                } else { last = "" }
                if let value = last, value.contains("room consent") && value.contains("not been observed") { return value }
                Thread.sleep(forTimeInterval: 0.2)
            }
            if last == nil {
                XCTFail("APPARATUS: XCTest found the paired member's warning but could not read its final snapshot")
            } else {
                XCTFail("PRODUCT: paired member's missing room consent was not reported: \(onScreen(pairingUI))")
            }
            return nil
        }
        guard let pendingConsent = waitProtectedWarning(90) else { return }
        XCTAssertFalse(pendingConsent.lowercased().contains("declined") || pendingConsent.contains("trust you back"),
                       "PRODUCT: a held room consent must not be described as a failed computer approval: \(pendingConsent)")
        guard present(pairingUI, Key.id("trust-banner-application-" + protectedFp), timeout: 60,
                      "a matching verified computer application must be shown separately from missing room consent") else { return }
        guard waitProtectedWarning(20) != nil else { return }
        guard stager.run(["/bin/rm", "-f", incomingConsentHold], env: [:]).status == 0 else {
            throw Apparatus("cannot release the held real room consent")
        }
        try staged(vox, ["room", "join", "--node", "paired-ordinary", "--passphrase-file", computerPass, keptLink], env: computerA)
        let joined = try staged(vox, ["room", "list", "--node", "paired-ordinary"], env: computerA)
        guard joined.contains(keptRoom) else { throw Apparatus("native drive's ordinary node did not join: \(joined)") }
        try staged(vox, ["room", "post", "--node", "protected", keptRoom, "PAIR-CONSENT-PROTECTED"], env: computerB)
        try staged(vox, ["room", "post", "--node", "paired-personal", keptRoom, "PAIR-CONSENT-PERSONAL"], env: computerA)
        let pairReadUntil = Date().addingTimeInterval(90)
        var protectedRead = "", personalRead = ""
        while Date() < pairReadUntil {
            protectedRead = run(vox, ["room", "read", "--node", "protected", keptRoom], env: computerB).out
            personalRead = run(vox, ["room", "read", "--node", "paired-personal", keptRoom], env: computerA).out
            if protectedRead.contains("PAIR-CONSENT-PERSONAL") && personalRead.contains("PAIR-CONSENT-PROTECTED") { break }
            Thread.sleep(forTimeInterval: 0.5)
        }
        XCTAssertTrue(protectedRead.contains("PAIR-CONSENT-PERSONAL") && personalRead.contains("PAIR-CONSENT-PROTECTED"),
                      "PRODUCT: releasing real room consent must allow fresh paired messages both ways")
        guard words(pairingUI, Key.id("member-trust-directions-" + protectedFp), timeout: 90,
                    "the paired member must eventually show its observed reciprocal room consent",
                    until: { $0.contains("Reciprocal room consent is observed") && !$0.contains("stale") }) != nil else { return }
        let clearedUntil = Date().addingTimeInterval(90)
        var remainingWarningRead: String? = ""
        while Date() < clearedUntil {
            if let element = locate(pairingUI, Key.id("trust-banner")) {
                remainingWarningRead = (try? element.snapshot()).map(snapshotShown)
            } else { remainingWarningRead = "" }
            if let value = remainingWarningRead, !value.contains("protected") { break }
            Thread.sleep(forTimeInterval: 0.5)
        }
        guard let remainingWarning = remainingWarningRead else {
            throw Apparatus("XCTest found the clearing trust warning but could not read its final snapshot")
        }
        XCTAssertFalse(remainingWarning.contains("protected"),
                       "PRODUCT: the protected member's warning must clear after reciprocal delivery: \(remainingWarning)")
        let ordinaryFp = try line(staged(vox, ["id", "--node", "paired-ordinary"], env: computerA)) { $0.count == 52 }
        let rosterUntil = Date().addingTimeInterval(30)
        var nativeRoster = ""
        while Date() < rosterUntil {
            nativeRoster = try staged(vox, ["room", "roster", "--node", "protected", keptRoom], env: computerB)
            if nativeRoster.contains(personalFp) && nativeRoster.contains(ordinaryFp) { break }
            Thread.sleep(forTimeInterval: 0.3)
        }
        guard nativeRoster.contains(personalFp) && nativeRoster.contains(ordinaryFp) else {
            throw Apparatus("native drive's exact personal and ordinary identities are not both room members: \(nativeRoster)")
        }
        // A short, uniquely owned scratch temp directory lets the real plugin's Unix sockets fit.
        let nativeTempResult = stager.run(["/usr/bin/mktemp", "-d", "/tmp/vox-799-native.XXXXXXXX"], env: [:])
        let nativeTemp = nativeTempResult.out.trimmingCharacters(in: .whitespacesAndNewlines)
        guard nativeTempResult.status == 0, nativeTemp.hasPrefix("/tmp/vox-799-native."), !nativeTemp.contains("\n") else {
            throw Apparatus("cannot stage the native plugin's private temporary directory: \(nativeTempResult.out)")
        }
        defer { _ = stager.run(["/bin/rm", "-rf", nativeTemp], env: [:]) }
        let nativeSession = "ses_799_pair_drive_0001"
        let nativePlugin = computerRoot.appendingPathComponent("native-plugin.mjs").path
        // This command ships JavaScript on stdout and installation advice on stderr.
        // Install it exactly as a person redirects the command, without mixing the streams.
        let pluginAdvice = computerRoot.appendingPathComponent("native-plugin-advice.txt").path
        let installedPlugin = stager.run(["/bin/sh", "-c",
            "exec \"$1\" agent plugin opencode --node protected > \"$2\" 2> \"$3\"",
            "install-plugin", vox, nativePlugin, pluginAdvice], env: computerB)
        guard installedPlugin.status == 0 else {
            throw Apparatus("the native OpenCode plugin could not be installed from command stdout: \(installedPlugin.out)")
        }
        let nativeEnv = computerB.merging(["PATH": "/usr/bin:/bin", "TMPDIR": nativeTemp,
                                          "VOX_BIN": vox, "VOX_IDENTITY_PASSPHRASE": "protected pairing identity"]) { $1 }
        let nativeHost = try stager.jsonHost([nativeNode, nativeHostSource, nativePlugin, nativeSession],
                                            env: nativeEnv, cwd: repo,
                                            stderr: computerRoot.appendingPathComponent("native-host.stderr").path)
        defer { nativeHost.terminate() }
        _ = try nativeHost.command("title Pairing native OpenCode")
        func nativeEvent(_ object: [String: Any]) throws {
            let json = try JSONSerialization.data(withJSONObject: object)
            _ = try nativeHost.command("event " + String(decoding: json, as: UTF8.self))
        }
        // OpenCode 2.x's bus shape (`{type, data}`), the only one the shipped plugin mirrors
        // (opencode-plugin.js MIRRORED; opencode_mirror.rs): the operator's prompt is a
        // delivered inbox item. The 1.x message.updated/message.part.updated shape is never read.
        let initialUser: [String: Any] = ["type": "session.inbox.delivered", "data": [
            "sessionID": nativeSession, "inboxID": "msg_799_user",
            "item": ["type": "user", "payload": ["text": "NATIVE-799-INITIAL"], "delivery": "queue"]]]
        let nativeOpenUntil = Date().addingTimeInterval(20)
        var nativeOwner = (status: Int32(-1), out: "")
        var nativeTurnAnswers: [[String: Any]] = []
        repeat {
            // A bounded first turn can truthfully say that this freshly attached node is still
            // preparing and to try again next turn. Model only that documented next turn. Events
            // cannot establish the Session before the plugin hook has opened it, so replaying only
            // the bus events (the old apparatus) could wait forever for a Session that did not exist.
            let answer = try nativeHost.command("turn NATIVE-799-INITIAL")
            nativeTurnAnswers.append(answer)
            let observeUntil = min(nativeOpenUntil, Date().addingTimeInterval(1))
            repeat {
                nativeOwner = run(vox, ["room", "session", "--node", "protected", "--json", keptRoom, nativeSession], env: computerB)
                if nativeOwner.status == 0 { break }
                Thread.sleep(forTimeInterval: 0.1)
            } while Date() < observeUntil
            if nativeOwner.status == 0 { break }
            let text = answer["text"] as? String ?? ""
            guard text.contains("try again next turn") || text.contains("is preparing node") else { break }
        } while Date() < nativeOpenUntil
        guard nativeOwner.status == 0 else {
            throw Apparatus("the native OpenCode hook did not establish its repo-bound Session on protected; native turns said \(nativeTurnAnswers); owner's `vox room session --json` exited \(nativeOwner.status) saying \(nativeOwner.out)")
        }
        let nativeInitialUntil = Date().addingTimeInterval(60)
        var nativeInitial = ""
        while Date() < nativeInitialUntil {
            try nativeEvent(initialUser)
            nativeInitial = run(vox, ["room", "session", "--node", "paired-personal", keptRoom, nativeSession], env: computerA).out
            if nativeInitial.contains("NATIVE-799-INITIAL") { break }
            Thread.sleep(forTimeInterval: 0.3)
        }
        guard nativeInitial.contains("NATIVE-799-INITIAL") else {
            // Premise: the owner's own Session holds the replayed turn; delivery is the claim.
            let ownerRead = run(vox, ["room", "session", "--node", "protected", keptRoom, nativeSession], env: computerB)
            guard ownerRead.status == 0, ownerRead.out.contains("NATIVE-799-INITIAL") else {
                throw Apparatus("the replayed OpenCode turn never reached protected's own Session, so delivery was not exercised; owner said \(ownerRead.status): \(ownerRead.out)")
            }
            throw Product("the computer-trusted personal node did not receive the protected node's established native Session within 60 seconds; owner holds it (\(ownerRead.out)); personal said \(nativeInitial)")
        }
        tap(pairingUI, Key.id("session-\(nativeSession.prefix(8))"), "The native OpenCode Session in the joined room")
        guard present(pairingUI, Key.id("session-compose"), timeout: 30,
                      "the selected personal node must be able to drive a covered ordinary node's native Session") else { return }
        words(pairingUI, Key.id("session-compose-as"), timeout: 10,
              "native Session input must be sent as the selected personal node", until: { $0.contains("paired-personal") })
        type(pairingUI, Key.id("session-compose"), "NATIVE-799-APP-SAY\r", "Say into the native OpenCode Session")
        // Accepted is what the person sees: an answer under the composer, and the sent draft
        // cleared (SessionDrive.swift clears it only when the native node took the input).
        guard present(pairingUI, Key.id("session-said"), timeout: 30,
                      "the native Session must answer the app input"),
              words(pairingUI, Key.id("session-compose"), timeout: 10,
                    "the native Session must take the app input, clearing its sent draft",
                    until: { $0.isEmpty }, field: true) != nil else { return }
        try nativeEvent(["type": "session.step.started", "data": ["sessionID": nativeSession,
            "assistantMessageID": "msg_799_reply", "agent": "build", "model": "opencode/apparatus", "started": 0]])
        try nativeEvent(["type": "session.text.ended", "data": ["sessionID": nativeSession,
            "assistantMessageID": "msg_799_reply", "ordinal": 0, "text": "NATIVE-799-REPLY"]])
        try nativeEvent(["type": "session.idle", "data": ["sessionID": nativeSession]])
        let nativeTimeline = pairingUI.scrollViews.matching(identifier: "timeline").firstMatch
        guard nativeTimeline.waitForExistence(timeout: 10) else {
            throw Apparatus("the selected native Session has no public timeline for reading its returned step")
        }
        let nativeReplyLines = nativeTimeline.descendants(matching: .any).matching(NSPredicate(
            format: "identifier BEGINSWITH %@ AND (label CONTAINS %@ OR CAST(value, 'NSString') CONTAINS %@)",
            "entry-line-", "NATIVE-799-REPLY", "NATIVE-799-REPLY"))
        func nativeReplyVisible(_ line: XCUIElement) -> Bool {
            let body = line.frame, clip = nativeTimeline.frame, window = pairingUI.windows.firstMatch.frame
            return [body.minX, body.minY, body.width, body.height,
                    clip.minX, clip.minY, clip.width, clip.height,
                    window.minX, window.minY, window.width, window.height].allSatisfy { $0.isFinite }
                && body.width > 0 && body.height > 0 && clip.width > 0 && clip.height > 0
                && clip.contains(body) && window.contains(body)
        }
        let nativeReplyUntil = Date().addingTimeInterval(30)
        while Date() < nativeReplyUntil {
            let line = nativeReplyLines.firstMatch
            if line.exists && nativeReplyVisible(line) { break }
            let clip = nativeTimeline.frame
            guard clip.width > 0, clip.height > 0, clip.height.isFinite else {
                throw Apparatus("the native Session's timeline has no finite positive viewport: \(clip)")
            }
            if line.exists, !line.frame.isEmpty {
                nativeTimeline.scroll(byDeltaX: 0, deltaY: max(-200, min(200, clip.midY - line.frame.midY)))
            } else {
                // Realize the newest native entry through normal public scrolling.
                nativeTimeline.scroll(byDeltaX: 0, deltaY: -min(200, clip.height * 0.75))
            }
            Thread.sleep(forTimeInterval: 0.25)
        }
        let nativeReplyLine = nativeReplyLines.firstMatch
        guard nativeReplyLine.exists else {
            keepTree(pairingUI, "native reply absent from the selected Session entry lines")
            throw Product("the native Session's returned NATIVE-799-REPLY step must appear as its own timeline entry, not a sidebar preview")
        }
        guard nativeReplyVisible(nativeReplyLine) else {
            keepTree(pairingUI, "native returned step could not be brought inside its timeline")
            throw Apparatus("cannot stage the native returned step visibly: entry \(nativeReplyLine.frame), timeline \(nativeTimeline.frame), window \(pairingUI.windows.firstMatch.frame)")
        }
        let ordinaryGrantUntil = Date().addingTimeInterval(30)
        var ordinaryGrant = ""
        while Date() < ordinaryGrantUntil {
            let grants = try staged(vox, ["trust", "list", "--node", "protected"], env: computerB)
            ordinaryGrant = grants.split(whereSeparator: \.isNewline).map(String.init)
                .first { $0.split(whereSeparator: \.isWhitespace).first.map(String.init) == ordinaryFp } ?? ""
            if ordinaryGrant.split(whereSeparator: \.isWhitespace).last == "read", !ordinaryGrant.contains("drive") { break }
            Thread.sleep(forTimeInterval: 0.3)
        }
        guard ordinaryGrant.split(whereSeparator: \.isWhitespace).last == "read", !ordinaryGrant.contains("drive") else {
            throw Apparatus("the exact covered ordinary member's Read without drive grant was not established: \(ordinaryGrant)")
        }
        let ordinarySessions = try staged(vox, ["room", "sessions", "--node", "paired-ordinary", keptRoom], env: computerA)
        checkNonUI {
            XCTAssertFalse(ordinarySessions.contains(nativeSession.prefix(8)) || ordinarySessions.contains("Pairing native OpenCode"),
                           "PRODUCT: Read without drive must not discover the native Session; \(ordinarySessions)")
        }
        let ordinarySay = run(vox, ["room", "session", "--node", "paired-ordinary", keptRoom, nativeSession,
                                   "--say", "NATIVE-799-ORDINARY-MUST-NOT-ARRIVE"], env: computerA)
        checkNonUI {
            XCTAssertTrue(ordinarySay.status != 0 && !ordinarySay.out.contains("Pairing native OpenCode"),
                          "PRODUCT: a Read-only member must be refused without disclosing the native Session; \(ordinarySay.out)")
        }
        nativeHost.terminate()
        try quitComputerAccount()
        print("[proof] paired selected personal node's app say was taken by the repo-bound native OpenCode Session; its returned native step is visible; joined ordinary node refused without disclosure")
        // Stage a second, genuinely established group, then review and replace it in My Computers.
        // It needs none of the paired A/B consent journey above, which therefore runs first.
        var replacementHostC: Started?
        var replacementHostD: Started?
        defer { replacementHostC?.terminate(); replacementHostD?.terminate() }
        do {
        let computerC = computerEnv("r1").merging([
            "VOX_TEST_KEYCHAIN": computerRoot.appendingPathComponent("r1/pairing.keychain-db").path
        ]) { $1 }
        let computerD = computerEnv("r2").merging([
            "VOX_TEST_KEYCHAIN": computerRoot.appendingPathComponent("r2/pairing.keychain-db").path
        ]) { $1 }
        for environment in [computerC, computerD] {
            guard stager.run(["/bin/mkdir", "-p", environment["HOME"]!], env: [:]).status == 0,
                  stager.run(["/usr/bin/security", "create-keychain", "-p", "", environment["VOX_TEST_KEYCHAIN"]!],
                             env: ["HOME": environment["HOME"]!]).status == 0 else {
                throw Apparatus("cannot create the isolated old-group account and Keychain")
            }
        }
        let hostC = try start(knobs, ["daemon", "--listen", "127.0.0.1:0"], env: computerC,
                              until: "vox daemon: control socket")
        replacementHostC = hostC
        let hostD = try start(knobs, ["daemon", "--listen", "127.0.0.1:0"], env: computerD,
                              until: "vox daemon: control socket")
        replacementHostD = hostD
        for environment in [computerC, computerD] {
            try stager.write(Data("no\n".utf8), to: environment["VOX_CONFIG_DIR"]! + "/app/login-item")
        }
        func computerCommand(_ environment: [String: String], _ args: [String]) throws -> [String: Any] {
            let result = stager.run([vox, "computer"] + args + ["--json"], env: environment)
            guard result.status == 0 else {
                throw Apparatus("scratch computer \(args.first ?? "command") staging failed (exit \(result.status))")
            }
            guard let result = try JSONSerialization.jsonObject(with: Data(result.out.utf8)) as? [String: Any] else {
                throw Apparatus("scratch computer command did not return a JSON status")
            }
            return result
        }
        try staged(vox, ["node", "create", "move-native"],
                   env: computerC.merging(["VOX_IDENTITY_PASSPHRASE": "protected pairing identity"]) { $1 })
        try staged(vox, ["node", "attach", "move-native", "--passphrase-file", computerPass], env: computerC)
        try staged(vox, ["node", "create", "beast-agent"],
                   env: computerC.merging(["VOX_IDENTITY_PASSPHRASE": "protected pairing identity"]) { $1 })
        try staged(vox, ["node", "attach", "beast-agent", "--passphrase-file", computerPass], env: computerC)
        try staged(vox, ["node", "create", "old-native-peer"],
                   env: computerD.merging(["VOX_IDENTITY_PASSPHRASE": "protected pairing identity"]) { $1 })
        try staged(vox, ["node", "attach", "old-native-peer", "--passphrase-file", computerPass], env: computerD)
        _ = try computerCommand(computerD, ["personal", "old-native-peer"])
        _ = try computerCommand(computerB, ["personal", "protected"])
        _ = try computerCommand(computerC, ["personal", "move-native"])
        let oldOffer = try computerCommand(computerC, ["pair"])
        guard let oldCode = oldOffer["invite_link"] as? String else {
            throw Apparatus("the old group did not produce an invitation")
        }
        let oldReview = try computerCommand(computerD, ["pair", oldCode, "--preview"])
        guard let oldPair = oldReview["pairing"] as? [String: Any],
              let oldOperation = oldPair["operation_id"] as? String else {
            throw Apparatus("the old group did not stage authenticated review")
        }
        _ = try computerCommand(computerD, ["approve", oldOperation])
        _ = try computerCommand(computerC, ["approve", oldOperation])
        let oldUntil = Date().addingTimeInterval(45)
        while Date() < oldUntil {
            if try computerStatus(computerC)["state"] as? String == "confirmed",
               try computerStatus(computerD)["state"] as? String == "confirmed" { break }
            Thread.sleep(forTimeInterval: 0.3)
        }
        let beforeReplacement = try computerStatus(computerC)
        guard beforeReplacement["state"] as? String == "confirmed",
              let oldIdentity = beforeReplacement["this_computer"] as? [String: Any],
              let oldFingerprint = oldIdentity["fingerprint"] as? String else {
            throw Apparatus("the isolated old group did not converge for native replacement")
        }
        try staged(vox, ["room", "create", "--node", "move-native", "--name", "old-native-room",
                         "--passphrase-file", computerPass], env: computerC)
        let oldRooms = try staged(vox, ["room", "list", "--node", "move-native"], env: computerC)
        let oldRoom = try line(oldRooms) { $0.contains(" old-native-room") }
            .split(whereSeparator: \.isWhitespace).first.map(String.init) ?? ""
        guard !oldRoom.isEmpty else { throw Apparatus("the old-group room was not staged") }
        let oldRoomLink = try line(staged(vox, ["room", "link", "--node", "move-native", oldRoom], env: computerC)) {
            $0.hasPrefix("vox://")
        }
        try staged(vox, ["room", "join", "--node", "old-native-peer", "--passphrase-file", computerPass, oldRoomLink], env: computerD)
        try staged(vox, ["room", "post", "--node", "move-native", oldRoom, "native-old-baseline"], env: computerC)
        let baselineUntil = Date().addingTimeInterval(45)
        var oldBaseline = ""
        while Date() < baselineUntil {
            oldBaseline = run(vox, ["room", "read", "--node", "old-native-peer", oldRoom], env: computerD).out
            if oldBaseline.contains("native-old-baseline") { break }
            Thread.sleep(forTimeInterval: 0.3)
        }
        guard oldBaseline.contains("native-old-baseline") else {
            throw Apparatus("the old-group peer could not read its staged baseline")
        }
        try hostD.pause()
        defer { try? hostD.resume() }
        _ = try computerCommand(computerC, ["personal", "--clear"])
        try openComputers(computerC)
        // The paused old peer's connectivity line says an exchange is in progress while a retry
        // runs and "last exchange failed" between retries (ComputerTrust.swift): either one is
        // an exchange observation, never a rejected policy.
        func exchangeObserved(_ what: String) -> Bool {
            let observedUntil = Date().addingTimeInterval(45)
            while Date() < observedUntil {
                if locate(pairingUI, Key.showing("last exchange failed")) != nil
                    || locate(pairingUI, Key.showing("exchange in progress; current reachability unknown")) != nil { return true }
                Thread.sleep(forTimeInterval: 0.5)
            }
            keepTree(pairingUI, "the offline old peer's exchange was not observed")
            XCTFail("PRODUCT: \(what): \(onScreen(pairingUI))")
            return false
        }
        guard exchangeObserved("an offline old peer must be shown as an exchange observation, not as a rejected policy") else { return }
        guard present(pairingUI, Key.showing("Awaiting application confirmation"), timeout: 30,
                      "an offline peer's application must remain distinct from connectivity") else { return }
        try quitComputerAccount()
        _ = try computerCommand(computerC, ["personal", "move-native"])
        let destinationOffer = try computerCommand(computerA, ["pair"])
        guard var destinationCode = destinationOffer["invite_link"] as? String else {
            throw Apparatus("the destination did not produce its invitation")
        }
        try openComputers(computerC)
        type(pairingUI, Key.id("computer-pairing-input"), destinationCode, "the destination group's pairing code")
        tap(pairingUI, Key.id("computer-pairing-preview"), "Review the authenticated different group")
        guard present(pairingUI, Key.id("computer-replace-group"), timeout: 30,
                      "an authenticated different group must offer reviewed replacement") else { return }
        let refusal = try computerStatus(computerC)
        guard let conflict = refusal["conflict"] as? [String: Any],
              var rejectedOperation = conflict["operation_id"] as? String else {
            throw Product("native different-group review did not retain an authenticated conflict: \(refusal)")
        }
        tap(pairingUI, Key.id("computer-replace-group"), "Review local replacement")
        tap(pairingUI, Key.id("computer-replacement-decline"), "Decline group replacement")
        let declined = try computerStatus(computerC)
        XCTAssertEqual((declined["this_computer"] as? [String: Any])?["fingerprint"] as? String, oldFingerprint,
                       "PRODUCT: declining replacement must preserve the computer identity")
        XCTAssertEqual((declined["computers"] as? [[String: Any]])?.count,
                       (beforeReplacement["computers"] as? [[String: Any]])?.count,
                       "PRODUCT: declining replacement must preserve group membership")
        tap(pairingUI, Key.id("computer-conflict-close"), "Keep the current group and close the review")
        guard present(pairingUI, Key.id("computer-pairing-begin"), timeout: 30,
                      "closing the review must restore normal computer actions") else { return }
        let rejectedAgain = run(vox, ["computer", "pair", destinationCode, "--preview", "--json"], env: computerC)
        XCTAssertNotEqual(rejectedAgain.status, 0,
                          "PRODUCT: a locally closed proposal must not produce a new replacement review")
        _ = try computerCommand(computerA, ["cancel", rejectedOperation])
        let replacementOffer = try computerCommand(computerA, ["pair"])
        guard let replacementCode = replacementOffer["invite_link"] as? String else {
            throw Apparatus("the destination did not provide a replacement review invitation")
        }
        destinationCode = replacementCode
        type(pairingUI, Key.id("computer-pairing-input"), destinationCode, "the new invitation")
        tap(pairingUI, Key.id("computer-pairing-preview"), "Review the new authenticated proposal")
        guard present(pairingUI, Key.id("computer-replace-group"), timeout: 30,
                      "a fresh invitation must offer a new review") else { return }
        let freshConflict = try computerStatus(computerC)
        guard let newConflict = freshConflict["conflict"] as? [String: Any],
              let newOperation = newConflict["operation_id"] as? String else {
            throw Product("the fresh conflict omitted its authenticated operation")
        }
        rejectedOperation = newOperation
        tap(pairingUI, Key.id("computer-replace-group"), "Review the original authority")
        _ = try computerCommand(computerC, ["personal", "--clear"])
        tap(pairingUI, Key.id("computer-replacement-confirm"), "Reject the now-stale review")
        guard present(pairingUI, Key.id("computer-action-problem"), timeout: 30,
                      "a changed authority must require a fresh replacement review") else { return }
        let stale = try computerStatus(computerC)
        XCTAssertEqual((stale["computers"] as? [[String: Any]])?.count,
                       (beforeReplacement["computers"] as? [[String: Any]])?.count,
                       "PRODUCT: a stale review must not retire group membership")
        _ = try computerCommand(computerC, ["personal", "move-native"])
        tap(pairingUI, Key.id("computer-refresh"), "Refresh the changed computer authority")
        guard exchangeObserved("the old-group peer's unresolved exchange must remain an exchange observation before replacement") else { return }
        type(pairingUI, Key.id("computer-conflict-input"), destinationCode, "the invitation for a fresh review")
        tap(pairingUI, Key.id("computer-conflict-review-again"), "Review changed authority")
        guard present(pairingUI, Key.id("computer-replace-group"), timeout: 30,
                      "a fresh authenticated review must permit replacement") else { return }
        tap(pairingUI, Key.id("computer-replace-group"), "Review replacement again")
        tap(pairingUI, Key.id("computer-replacement-confirm"), "Explicitly retire the old group locally")
        let retiredUntil = Date().addingTimeInterval(45)
        while Date() < retiredUntil {
            if try computerStatus(computerC)["state"] as? String == "individual" { break }
            Thread.sleep(forTimeInterval: 0.3)
        }
        let retired = try computerStatus(computerC)
        XCTAssertEqual(retired["state"] as? String, "individual",
                       "PRODUCT: explicitly reviewed replacement must retire the old group locally")
        XCTAssertEqual((retired["this_computer"] as? [String: Any])?["fingerprint"] as? String, oldFingerprint,
                       "PRODUCT: local retirement must preserve the computer identity")
        try quitComputerAccount()
        let closeRejected = run(vox, ["computer", "cancel", rejectedOperation], env: computerA)
        guard closeRejected.status == 0 else {
            throw Product("the inviting computer could not close its rejected proposal: \(closeRejected.out)")
        }
        let freshOffer = try computerCommand(computerA, ["pair"])
        guard let freshCode = freshOffer["invite_link"] as? String else {
            throw Apparatus("the destination did not produce a fresh invitation")
        }
        try openComputers(computerC)
        type(pairingUI, Key.id("computer-pairing-input"), freshCode, "the fresh destination invitation")
        // The policy text is unconditional: read the authenticated operation, not elapsed time.
        let shownFreshReview = try reviewedComputerControl("computer-pairing-operation",
            opening: Key.id("computer-pairing-preview"), "Review the fresh proposal")
        let freshReview = try computerStatus(computerC)
        guard let freshPair = freshReview["pairing"] as? [String: Any],
              let freshOperation = freshPair["operation_id"] as? String else {
            throw Product("the fresh invitation did not offer an authenticated approval")
        }
        XCTAssertTrue(shownFreshReview.contains(freshOperation),
                      "PRODUCT: the shown authenticated review and daemon operation differ: \(shownFreshReview)")
        XCTAssertNotEqual(freshOperation, rejectedOperation, "PRODUCT: replacement must not reuse the old operation")
        tap(pairingUI, Key.id("computer-pairing-approve"), "Approve the fresh proposal on this computer")
        let destinationApproval = run(vox, ["computer", "approve", freshOperation], env: computerA)
        guard destinationApproval.status == 0 else {
            throw Product("the destination could not approve the fresh proposal: \(destinationApproval.out)")
        }
        let freshUntil = Date().addingTimeInterval(45)
        while Date() < freshUntil {
            if try computerStatus(computerC)["state"] as? String == "confirmed" { break }
            Thread.sleep(forTimeInterval: 0.3)
        }
        XCTAssertEqual(try computerStatus(computerC)["state"] as? String, "confirmed",
                       "PRODUCT: fresh bilateral approval must join the destination group")
        guard present(pairingUI, Key.showing("mutual Read directly"), timeout: 30,
                      "native group policy must show direct mutual Read, not an inviter relay"),
              words(pairingUI, Key.showing("protected can Drive:"), timeout: 30,
                    "native policy must show personal-to-Beast Drive and exclude the other personal node",
                    until: { $0.contains("beast-agent") && !$0.contains("move-native") }) != nil,
              present(pairingUI, Key.showing("Personal nodes do not automatically Drive other personal nodes"), timeout: 30,
                      "native group policy must exclude personal-to-personal Drive"),
              present(pairingUI, Key.showing("current reachability unknown"), timeout: 30,
                      "native connectivity must remain separate from application receipts") else { return }
        XCTAssertNil(locateEverywhere(pairingUI, Key.id("computer-pairing-problem")),
                     "PRODUCT: a retired old-group exchange failure must not stand as a current problem")
        try hostD.resume()
        let oldPost = run(vox, ["room", "post", "--node", "move-native", oldRoom, "native-old-after-retirement"], env: computerC)
        guard oldPost.status == 0 else {
            throw Product("the preserved old room could not post after replacement: \(oldPost.out)")
        }
        let oldReadUntil = Date().addingTimeInterval(45)
        var leakedOldMessage = false
        while Date() < oldReadUntil {
            let oldRead = run(vox, ["room", "read", "--node", "old-native-peer", oldRoom], env: computerD)
            if oldRead.status == 0 && oldRead.out.contains("native-old-after-retirement") {
                leakedOldMessage = true
                break
            }
            Thread.sleep(forTimeInterval: 0.3)
        }
        XCTAssertFalse(leakedOldMessage, "PRODUCT: the old-group peer read a fresh post after its covered authority was retired")
        let replacementRoomLink = try line(staged(vox, ["room", "link", "--node", "protected", keptRoom], env: computerB)) {
            $0.hasPrefix("vox://")
        }
        let joinedReplacement = run(vox, ["room", "join", "--node", "move-native", "--passphrase-file", computerPass, replacementRoomLink],
                                    env: computerC)
        guard joinedReplacement.status == 0 else {
            throw Product("the replaced computer could not join the destination's room: \(joinedReplacement.out)")
        }
        let fromReplacement = run(vox, ["room", "post", "--node", "move-native", keptRoom, "native-after-replacement"], env: computerC)
        let fromDestination = run(vox, ["room", "post", "--node", "protected", keptRoom, "native-after-destination"], env: computerB)
        guard fromReplacement.status == 0 && fromDestination.status == 0 else {
            throw Product("the replaced and destination computers could not post after fresh approval")
        }
        let messageUntil = Date().addingTimeInterval(45)
        var destinationRead = "", replacementRead = ""
        while Date() < messageUntil {
            destinationRead = run(vox, ["room", "read", "--node", "protected", keptRoom], env: computerB).out
            replacementRead = run(vox, ["room", "read", "--node", "move-native", keptRoom], env: computerC).out
            if destinationRead.contains("native-after-replacement") && replacementRead.contains("native-after-destination") { break }
            Thread.sleep(forTimeInterval: 0.3)
        }
        XCTAssertTrue(destinationRead.contains("native-after-replacement") && replacementRead.contains("native-after-destination"),
                      "PRODUCT: fresh messages must be readable both ways after native replacement")
        try quitComputerAccount()
        _ = try computerCommand(computerB, ["personal", "--clear"])
        }
        // #1708: review the actual shared rooms, refuse a changed scope, then keep all listed
        // memberships. The CLI observes completion before judging membership, not a timer.
        try staged(vox, ["room", "create", "--node", "protected", "--name", "removal-scope",
                         "--passphrase-file", computerPass], env: computerB)
        let scopeRooms = try staged(vox, ["room", "list", "--node", "protected"], env: computerB)
        let scopeRoom = try line(scopeRooms) { $0.contains(" removal-scope") }
            .split(whereSeparator: \.isWhitespace).first.map(String.init) ?? ""
        guard !scopeRoom.isEmpty else { throw Apparatus("the changed-scope room was not staged") }
        let scopeLink = try line(staged(vox, ["room", "link", "--node", "protected", scopeRoom], env: computerB)) {
            $0.hasPrefix("vox://")
        }
        let fullScopeRoom = String(scopeLink.dropFirst("vox://".count).prefix { $0 != "?" && $0 != "/" })
        func removalFinished(_ computer: String) throws {
            let until = Date().addingTimeInterval(45)
            repeat {
                let status = try computerStatus(computerB)
                if let removal = (status["removals"] as? [[String: Any]])?.first(where: { $0["computer"] as? String == computer }),
                   let pending = removal["pending"] as? [Any], pending.isEmpty,
                   let unchecked = removal["unchecked_nodes"] as? [Any], unchecked.isEmpty {
                    return
                }
                Thread.sleep(forTimeInterval: 0.25)
            } while Date() < until
            throw CannotMeasure("computer removal still has unfinished room checks")
        }
        try openComputers(computerB)
        _ = try reviewedComputerControl("computer-removal-keep-rooms",
            opening: Key.id("computer-remove-" + managementFp), "Review removing computer A")
        try reviewedRoom(fullKeptRoom, consequence: "evict from this room")
        // Hold the CLI's real review too, then change membership before either confirmation.
        // Its refusal is the oracle; the UI may change sentence case/punctuation, not words.
        let staleRemovalOracle = #"""
        import json, os, select, subprocess, sys, time
        r = json.load(sys.stdin)
        p = subprocess.Popen([r["vox"], "computer", "remove", r["computer"]],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        try:
            preview = bytearray()
            deadline = time.monotonic() + 30
            while b"[y/N] " not in preview:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not select.select([p.stdout], [], [], remaining)[0]:
                    raise RuntimeError("CANNOT MEASURE: CLI removal review did not reach confirmation")
                part = os.read(p.stdout.fileno(), 4096)
                if not part:
                    raise RuntimeError("CANNOT MEASURE: CLI ended before confirmation: " + preview.decode())
                preview.extend(part)
            subprocess.run([r["vox"], "room", "join", "--node", "paired-personal",
                            "--passphrase-file", r["pass"], r["link"]],
                           env=r["joinEnv"], capture_output=True, check=True, timeout=60)
            deadline = time.monotonic() + 45
            while True:
                roster = subprocess.run([r["vox"], "room", "roster", "--node", "protected", r["room"]],
                                        capture_output=True, text=True, check=True, timeout=30)
                if r["member"] in roster.stdout:
                    break
                if time.monotonic() >= deadline:
                    raise RuntimeError("CANNOT MEASURE: changed room membership was not observed")
                time.sleep(0.25)
            out, _ = p.communicate(b"y\n", timeout=30)
            print(json.dumps({"status": p.returncode, "out": out.decode(), "review": preview.decode()}))
        finally:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
        """#
        let oracleInput = try JSONSerialization.data(withJSONObject: [
            "vox": vox, "computer": managementFp, "joinEnv": computerA, "pass": computerPass,
            "link": scopeLink, "member": personalFp, "room": scopeRoom
        ] as [String: Any])
        let oracle = stager.run(["/usr/bin/python3", "-c", staleRemovalOracle], env: computerB,
                                input: String(decoding: oracleInput, as: UTF8.self))
        guard oracle.status == 0,
              let reference = (try? JSONSerialization.jsonObject(with: Data(oracle.out.utf8))) as? [String: Any],
              let cliStatus = reference["status"] as? Int,
              let cliOutput = reference["out"] as? String,
              let cliReview = reference["review"] as? String else {
            throw CannotMeasure("the same-run CLI stale-removal oracle failed or returned an unreadable record: \(oracle.out)")
        }
        guard cliStatus != 0 else {
            throw Product("CLI removed computer A using stale review: \(cliOutput)")
        }
        // CJ-10: evicting says who can readmit, in the CLI review's own sentence; Keep evicts
        // nothing, so its review must not. The CLI prints its heading (which names the computer,
        // a host name of any words), then indented node and room rows, then its warnings: the
        // sentence is read from the first unindented line after the heading, never from a name.
        let readmitWords = cliReview.components(separatedBy: .newlines)
            .drop { !$0.hasPrefix("Remove computer ") }.dropFirst()
            .first { !$0.isEmpty && !$0.hasPrefix(" ") }
            .flatMap { $0.components(separatedBy: ". ").first { $0.contains("readmit") } }
            .map { $0.hasSuffix(".") ? $0 : $0 + "." }
        guard let readmitWords else {
            throw Product("the CLI's removal review does not say who can readmit an evicted member: \(cliReview)")
        }
        let evictFootnote = try removalFootnote()
        guard evictFootnote.contains(readmitWords) else {
            throw Product("the evicting removal review omits the CLI's \"\(readmitWords)\"; it says: \(evictFootnote)")
        }
        var displayedCLIRefusal = String(try line(cliOutput) { $0.hasPrefix("vox computer: ") }.dropFirst("vox computer: ".count))
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if let first = displayedCLIRefusal.first {
            displayedCLIRefusal = first.uppercased() + displayedCLIRefusal.dropFirst()
        }
        if let last = displayedCLIRefusal.last, !".!?".contains(last) { displayedCLIRefusal += "." }
        guard tap(pairingUI, Key.id("computer-confirm"), "Confirm the stale room review") else { return }
        // The screen alone is read, every 0.1 s, and the refusal and computer A's Remove Computer
        // in the same read: Vox says to review again, so the button that does it must be offered
        // the moment it says so. A greyed button the app's 2 s status refresh offers again can
        // be read after that refresh, so the red of an app that greys it is a rate.
        let staleRemovalUntil = Date().addingTimeInterval(30)
        var staleRefusal = ""
        var removeA: XCUIElementSnapshot?
        repeat {
            let snapshot = try computerReviewSnapshot()
            if let problem = computerReviewElement("computer-action-problem", in: snapshot).map(snapshotShown),
               !problem.isEmpty {
                staleRefusal = problem
                removeA = computerReviewElement("computer-remove-" + managementFp, in: snapshot)
                break
            }
            Thread.sleep(forTimeInterval: 0.1)
        } while Date() < staleRemovalUntil
        let staleStatus = try computerStatus(computerB)
        if (staleStatus["removed"] as? [[String: Any]])?.contains(where: { $0["fingerprint"] as? String == managementFp }) == true {
            throw Product("the app removed computer A using a room scope the person had not reviewed")
        }
        guard !staleRefusal.isEmpty else {
            throw CannotMeasure("the stale removal produced no observed refusal or removal")
        }
        guard staleRefusal == displayedCLIRefusal else {
            throw Product("the stale room review must show the CLI's refusal under the app's sentence rule; CLI \(displayedCLIRefusal); app \(staleRefusal)")
        }
        guard let removeA else {
            keepTree(pairingUI, "computer A's Remove Computer was not read with the stale refusal")
            throw CannotMeasure("computer A's Remove Computer (computer-remove-\(managementFp)) was not in the screen read that showed \"\(staleRefusal)\"")
        }
        guard removeA.isEnabled else {
            keepTree(pairingUI, "Remove Computer greyed under the stale refusal")
            throw Product("Vox said \"\(staleRefusal)\", yet greyed Remove Computer")
        }
        _ = try reviewedComputerControl("computer-removal-keep-rooms",
            opening: Key.id("computer-remove-" + managementFp), "Review the changed room scope again")
        guard tap(pairingUI, Key.id("computer-removal-keep-rooms"), "Keep membership in all listed rooms") else { return }
        try reviewedRoom(fullKeptRoom, consequence: "keep membership")
        try reviewedRoom(fullScopeRoom, consequence: "keep membership")
        let keepFootnote = try removalFootnote()
        guard !keepFootnote.contains(readmitWords) else {
            throw Product("the Keep removal review evicts no one yet says \"\(readmitWords)\": \(keepFootnote)")
        }
        guard tap(pairingUI, Key.id("computer-confirm"), "Remove computer A and keep its memberships") else { return }
        try removalFinished(managementFp)
        let keptOriginal = try staged(vox, ["room", "roster", "--node", "protected", keptRoom], env: computerB)
        let keptNew = try staged(vox, ["room", "roster", "--node", "protected", scopeRoom], env: computerB)
        checkNonUI {
            XCTAssertTrue(keptOriginal.contains(personalFp) && keptOriginal.contains(ordinaryFp) && keptNew.contains(personalFp),
                          "PRODUCT: choosing Keep for all reviewed rooms must preserve both nodes' memberships: \(keptOriginal); \(keptNew)")
        }
        let remainingC = computerEnv("r1")
        let cStatus = try computerStatus(remainingC)
        guard let cIdentity = cStatus["this_computer"] as? [String: Any],
              let cFingerprint = cIdentity["fingerprint"] as? String else {
            throw Apparatus("the remaining computer C identity is unavailable")
        }
        let cNode = try line(staged(vox, ["id", "--node", "move-native"], env: remainingC)) { $0.count == 52 }
        guard keptOriginal.contains(cNode) else { throw Apparatus("computer C is not a member of the reviewed room") }
        _ = try reviewedComputerControl("computer-removal-keep-rooms",
            opening: Key.id("computer-remove-" + cFingerprint), "Review computer C with eviction")
        try reviewedRoom(fullKeptRoom, consequence: "evict from this room")
        guard tap(pairingUI, Key.id("computer-confirm"), "Remove computer C and evict its listed membership") else { return }
        try removalFinished(cFingerprint)
        let evictedC = try staged(vox, ["room", "roster", "--node", "protected", keptRoom], env: computerB)
        checkNonUI {
            XCTAssertFalse(evictedC.contains(cNode), "PRODUCT: choosing eviction must remove computer C's listed membership: \(evictedC)")
        }
        try quitComputerAccount()
        print("[proof] Remove Computer: rooms and consequences reviewed; readmit line shown only when evicting; changed scope refused; Keep preserves all listed memberships; eviction removes the listed member")

        // The ordinary app must explain a real storage refusal, not retain its old confirmation.
        try staged(vox, ["node", "create", "storage-failure"],
                   env: computerB.merging(["VOX_IDENTITY_PASSPHRASE": "protected pairing identity"]) { $1 })
        try openComputers(computerB)
        let managementDirectory = computerB["VOX_DATA_DIR"]! + "/.daemon/computer"
        do {
            let restricted = stager.run(["/bin/chmod", "0500", managementDirectory], env: [:])
            guard restricted.status == 0 else { throw Apparatus("cannot restrict scratch computer storage: \(restricted.out)") }
            defer { _ = stager.run(["/bin/chmod", "0700", managementDirectory], env: [:]) }
            let refused = run(vox, ["node", "attach", "storage-failure", "--passphrase-file", computerPass], env: computerB)
            XCTAssertNotEqual(refused.status, 0,
                              "PRODUCT: a new managed node must not attach when its computer policy cannot be saved; \(refused.out)")
        }
        let repairedMode = stager.run(["/bin/chmod", "0700", managementDirectory], env: [:])
        guard repairedMode.status == 0 else { throw Apparatus("cannot restore scratch computer storage: \(repairedMode.out)") }
        guard present(pairingUI, Key.id("computer-trust-quarantined"), timeout: 30,
                      "failed computer storage must visibly suspend trust") else { return }
        guard words(pairingUI, Key.id("computer-pairing-problem"), timeout: 20,
                    "storage suspension must explain the storage problem", until: { $0.contains("storage") }) != nil else { return }
        XCTAssertNil(locateEverywhere(pairingUI, Key.id("computer-trust-confirmed")),
                     "PRODUCT: a storage failure must not leave the app claiming confirmed")
        try quitComputerAccount()

        // Existing clock apparatus writes a past authenticated deadline. Restarting with normal
        // clocks makes it genuinely expired to the ordinary app and both ordinary daemons.
        let computerC = computerEnv("c"), computerD = computerEnv("d")
        for environment in [computerC, computerD] {
            let madeHome = stager.run(["/bin/mkdir", "-p", environment["HOME"]!], env: [:])
            guard madeHome.status == 0 else { throw Apparatus("cannot create expiry account HOME: \(madeHome.out)") }
            try stager.write(Data("no\n".utf8), to: environment["VOX_CONFIG_DIR"]! + "/app/login-item")
        }
        let behind = ["VOX_TEST_CLOCK_STEP_MS": "-700000"]
        let pastC = try start(knobs, ["daemon", "--listen", "127.0.0.1:0"],
                              env: computerC.merging(behind) { $1 }, until: "vox daemon: control socket")
        defer { pastC.terminate() }
        let pastD = try start(knobs, ["daemon", "--listen", "127.0.0.1:0"],
                              env: computerD.merging(behind) { $1 }, until: "vox daemon: control socket")
        defer { pastD.terminate() }
        let invitedC = try staged(vox, ["computer", "pair", "--json"], env: computerC)
        guard let inviteRecord = try JSONSerialization.jsonObject(with: Data(invitedC.utf8)) as? [String: Any],
              let expiredCode = inviteRecord["invite_link"] as? String else {
            throw Apparatus("expiry fixture has no public invitation: \(invitedC)")
        }
        let previewD = try staged(vox, ["computer", "pair", expiredCode, "--preview", "--json"], env: computerD)
        guard let previewRecord = try JSONSerialization.jsonObject(with: Data(previewD.utf8)) as? [String: Any],
              let expiredPairing = previewRecord["pairing"] as? [String: Any],
              let expiredOperation = expiredPairing["operation_id"] as? String else {
            throw Apparatus("expiry fixture has no authenticated proposal: \(previewD)")
        }
        try staged(vox, ["computer", "approve", expiredOperation, "--json"], env: computerC)
        let receiptDeadline = Date().addingTimeInterval(20)
        var remoteReceipt = try computerStatus(computerD)
        while (remoteReceipt["pairing"] as? [String: Any])?["approved_there"] as? Bool != true,
              Date() < receiptDeadline {
            Thread.sleep(forTimeInterval: 0.2)
            remoteReceipt = try computerStatus(computerD)
        }
        guard (remoteReceipt["pairing"] as? [String: Any])?["approved_there"] as? Bool == true else {
            throw Apparatus("expiry peer has not received the one-sided signed approval: \(remoteReceipt)")
        }
        pastC.terminate(); pastD.terminate()
        let normalC = try start(vox, ["daemon", "--listen", "127.0.0.1:0"], env: computerC,
                                until: "vox daemon: control socket")
        defer { normalC.terminate() }
        let normalD = try start(vox, ["daemon", "--listen", "127.0.0.1:0"], env: computerD,
                                until: "vox daemon: control socket")
        defer { normalD.terminate() }
        let expiredStatus = try computerStatus(computerC)
        guard let persistedPairing = expiredStatus["pairing"] as? [String: Any],
              let expiredMillis = persistedPairing["expires_ms"] as? NSNumber,
              expiredMillis.doubleValue / 1000 < Date().timeIntervalSince1970,
              persistedPairing["approved_here"] as? Bool == true else {
            throw Apparatus("ordinary-clock expired signed attempt was not staged: \(expiredStatus)")
        }
        try openComputers(computerC)
        guard words(pairingUI, Key.id("computer-pairing-expired"), timeout: 20,
                    "expired signed intent must explain its local-only closure",
                    until: { $0.contains("closing here does not remove its trust") }) != nil else { return }
        guard words(pairingUI, Key.id("computer-pairing-cancel"), timeout: 15,
                    "expired signed intent must offer Close Expired Attempt",
                    until: { $0 == "Close Expired Attempt" }) != nil else { return }
        tap(pairingUI, Key.id("computer-pairing-cancel"), "Close Expired Attempt locally")
        guard present(pairingUI, Key.id("computer-pairing-begin"), timeout: 20,
                      "closing expired intent must allow a fresh invitation") else { return }
        tap(pairingUI, Key.id("computer-pairing-begin"), "Create a fresh invitation after expiry")
        guard present(pairingUI, Key.id("computer-pairing-code"), timeout: 20,
                      "fresh invitation must be displayed after local expiry closure") else { return }
        let freshC = try computerStatus(computerC)
        XCTAssertNotEqual(freshC["invite_id"] as? String, inviteRecord["invite_id"] as? String,
                          "PRODUCT: after closing expired intent the new invitation must be distinct")
        try staged(vox, ["computer", "cancel", expiredOperation, "--json"], env: computerC)
        let afterOldClose = try computerStatus(computerC)
        XCTAssertEqual(afterOldClose["invite_id"] as? String, freshC["invite_id"] as? String,
                       "PRODUCT: retrying closure of the expired intent must not cancel or replace the fresh invitation")
        XCTAssertTrue(afterOldClose["pairing"] is NSNull,
                      "PRODUCT: retired expired intent must not replace the fresh invitation's state; \(afterOldClose)")
        try quitComputerAccount()
        print("[proof] Add Computer: unused invitation cancelled; signed expiry closed with local-only warning and fresh invitation preserved; storage refusal visibly suspends confirmation")

        let ui = voxApp(appPath)
        ui.launchEnvironment = voxEnv
        try launchVox(ui, appPath, env: ui.launchEnvironment, scratch: scratchPath)
        defer {
            ui.terminate()
            _ = run(vox, ["node", "detach", "alice"], env: voxEnv)
        }
        // **Vox.app installs the agent skill pack at launch** (#586): its first run and every
        // update of the app, not only install.sh and `vox update`. Mutant: AppModel.start without
        // `Daemon.refreshSkillPack()`; red as PRODUCT here.
        let skill = skillHome.appendingPathComponent(".claude/skills/vox-agent-comms/SKILL.md").path
        let skillBy = Date().addingTimeInterval(10)
        // Looked for by the stager too, outside the test runner's sandbox.
        func installed() -> Bool { stager.run(["/bin/test", "-f", skill], env: [:]).status == 0 }
        while !installed() && Date() < skillBy {
            Thread.sleep(forTimeInterval: 0.25)
        }
        XCTAssertTrue(installed(),
                      "PRODUCT: Vox.app must install the agent skill at launch: 10 s after its window, \(skill) is not there")
        present(ui, Key.id("login-item-why"), timeout: 30, "at first run the app must ask about Keep Running")
        tap(ui, Key.id("login-item-not-now"), "Not Now")

        // HK-1: first run wires every missing hook and tells the person which files changed.
        // Mutant: skip Codex in install_light_hooks -> PRODUCT at its missing config below.
        // The notice runs past `xctestStringCap`: `words` judges it read whole.
        let hookPaths = [("claude", ".claude/settings.json"), ("codex", ".codex/hooks.json"),
                         ("opencode", ".config/opencode/plugin/vox.js")]
        let hookSaid = words(ui, Key.id("agent-hooks-installed"), timeout: 30,
                             "first run must name every harness hook file it changed",
                             until: { text in hookPaths.allSatisfy {
                                 text.contains(skillHome.appendingPathComponent($0.1).path)
                             } }) ?? ""
        for (harness, relative) in hookPaths {
            let path = skillHome.appendingPathComponent(relative).path
            let content = stager.run(["/bin/cat", path], env: [:])
            XCTAssertTrue(content.status == 0 && content.out.contains("agent hook --light \(harness)"),
                          "PRODUCT: first run must install \(harness)'s light hook at \(path); it reads \(content.out), window said \(hookSaid)")
        }
        try dismissInstalledHookNotice(ui)

        // Setup may precede the person's own node. Choosing none is permitted; declining a
        // later setup must not erase the fact that this node belongs to harness setup.
        ui.typeKey(",", modifierFlags: .command)
        tap(ui, Key.id("settings-agent-setup-opencode"), "Set Up OpenCode before choosing a personal node")
        words(ui, Key.id("agent-setup-no-passphrase"), timeout: 10,
              "an empty passphrase must show the consequence before setup",
              until: { $0.contains("identity key is kept on this machine unencrypted")
                  && $0.contains("anyone who can read its data folder can act as this node")
                  && $0.contains("passphrase is encouraged") },
              sibling: Key.id("settings-agent-setup-opencode"))
        if tap(ui, Key.id("agent-setup-name"), "OpenCode node name") {
            ui.typeKey("a", modifierFlags: .command)
            el(ui, Key.id("agent-setup-name")).typeText("opencode-app")
        }
        tap(ui, Key.id("agent-setup-make"), "Set Up with no passphrase")
        words(ui, Key.id("agent-hooks-installed"), timeout: 90,
              "a node without a passphrase must be Ready and remembered",
              until: { $0.contains("opencode-app") && $0.contains("Ready and remembered") })
        let unprotected = run(vox, ["node", "list"], env: voxEnv).out
        XCTAssertTrue(nodeLine(unprotected, "opencode-app")?.contains("Ready") == true,
                      "PRODUCT: setup with no passphrase must make a remembered Ready node; got \(unprotected)")
        ui.typeKey(",", modifierFlags: .command)
        tap(ui, Key.id("settings-agent-setup-opencode"), "Reopen already-Ready OpenCode setup")
        tap(ui, Key.id("agent-setup-decline"), "Not Now after the node is already Ready")
        ui.terminate()
        try launchVox(ui, appPath, env: ui.launchEnvironment, scratch: scratchPath)
        present(ui, Key.id("node-opencode-app"), timeout: 30,
                "the sole harness node must remain an explicit choice after restart and a later Not Now")
        tap(ui, Key.id("new-node"), "New Node for the person, leaving the harness node unselected")

        // The welcome: the node is made here.
        let name = Key.id("new-node-name")
        present(ui, name, timeout: 30,
                "with no node on this Mac, the first run must offer to make one in the app")
        noCommandLine(ui, "the welcome")
        words(ui, Key.id("new-node-no-backup"), timeout: 5,
              "making a node must say there is no backup of it",
              until: { $0.lowercased().contains("there is no backup of a node") })
        if tap(ui, name, "the node's name field") {
            ui.typeKey("a", modifierFlags: .command)
            el(ui, name).typeText("alice")
        }
        // Typed twice, differently: refused, and nothing made.
        type(ui, Key.id("new-node-passphrase"), "alice identity", "the passphrase field")
        type(ui, Key.id("new-node-passphrase-again"), "not the same", "the passphrase again field")
        tap(ui, Key.id("new-node-make"), "Make Node")
        words(ui, Key.id("said"), timeout: 15,
              "a passphrase typed twice differently must be refused, where it was typed",
              until: { $0.lowercased().contains("the two passphrases differ") })
        let refused = run(vox, ["node", "list"], env: voxEnv).out
        XCTAssertNil(nodeLine(refused, "alice"),
                     "PRODUCT: refused for two different passphrases, the app must have made no node; `vox node list` says \(refused)")
        noCommandLine(ui, "the welcome, after a refusal")
        type(ui, Key.id("new-node-passphrase"), "alice identity", "the passphrase field")
        type(ui, Key.id("new-node-passphrase-again"), "alice identity", "the passphrase again field")
        tap(ui, Key.id("new-node-make"), "Make Node")
        present(ui, Key.id("attached"), timeout: 90,
                "made in the app, node alice must be attached in its window")
        let listed = run(vox, ["node", "list"], env: voxEnv).out
        XCTAssertTrue(nodeLine(listed, "alice")?.contains("Ready") ?? false,
                      "PRODUCT: the app's new node must be alice, attached, as `vox node list` lists it; it says \(listed)")

        // Choosing a node can install its harness hooks and publish another paths notice.
        if locateEverywhere(ui, Key.id("agent-hooks-installed")) != nil {
            try dismissInstalledHookNotice(ui)
        }

        // In no room yet: the window offers the ways in.
        let newRoom = Key.id("empty-new-room")
        present(ui, newRoom, timeout: 15, "a node in no room must be offered New Room in the window")
        noCommandLine(ui, "the window of a node in no room")
        tap(ui, newRoom, "New Room…")
        let roomName = Key.id("room-form-name")
        present(ui, roomName, timeout: 10, "New Room… must open the New Room form")
        noCommandLine(ui, "the New Room form")
        type(ui, roomName, "first", "the room's name field")
        type(ui, Key.id("room-form-passphrase"), "first room", "the room's passphrase field")
        tap(ui, Key.id("room-form-submit"), "Create")
        if locateEverywhere(ui, Key.id("agent-hooks-installed")) != nil {
            try dismissInstalledHookNotice(ui)
        }
        guard present(ui, Key.id("room-first"), timeout: 30,
                      "the room created in the app must appear in its sidebar",
                      premise: inRoom(vox, voxEnv, "first")) else { return }
        let firstRow = el(ui, Key.id("room-first"))
        guard !firstRow.frame.isEmpty,
              ui.windows.allElementsBoundByIndex.contains(where: { $0.frame.contains(firstRow.frame) }) else {
            keepTree(ui, "first room row outside the window after clearing hook paths")
            throw Apparatus("cannot stage first-room click after hook notice dismissal: row \(firstRow.frame), windows \(ui.windows.allElementsBoundByIndex.map(\.frame))")
        }
        tap(ui, Key.id("room-first"), "first in the sidebar", premise: inRoom(vox, voxEnv, "first"))
        let compose = Key.id("compose")
        present(ui, compose, timeout: 15, "the new room must offer its composer")
        type(ui, compose, "HELLO-FIRST-RUN\r", "the composer")
        present(ui, Key.showing("HELLO-FIRST-RUN"), timeout: 15, "alice's post must show in her new room")
        noCommandLine(ui, "the new room")
        let rooms = run(vox, ["room", "list", "--node", "alice"], env: voxEnv).out
        let room = rooms.split(separator: "\n").first { $0.contains(" first") }?
            .split(whereSeparator: \.isWhitespace).first.map(String.init) ?? ""
        let read = run(vox, ["room", "read", "--node", "alice", room], env: voxEnv).out
        XCTAssertTrue(!room.isEmpty && read.contains("HELLO-FIRST-RUN"),
                      "PRODUCT: the room made in the app must hold alice's post, as `vox room read` reads it; `vox room list` says \(rooms), and the room reads \(read)")
        // A second room through the sidebar's + (the decider, v0.4.1): New Room… there opens the
        // same form, and the room shows. New Room… is in the Room menu, and no longer in File.
        tap(ui, Key.id("sidebar-add"), "the + at the head of the sidebar's rooms")
        tap(ui, Key.id("sidebar-new-room"), "New Room… in the sidebar's + menu")
        present(ui, roomName, timeout: 10, "New Room… from the sidebar's + must open the New Room form")
        type(ui, roomName, "second", "the room's name field")
        type(ui, Key.id("room-form-passphrase"), "second room", "the room's passphrase field")
        tap(ui, Key.id("room-form-submit"), "Create")
        present(ui, Key.id("room-second"), timeout: 30, "the room made from the sidebar's + must show in the sidebar",
                premise: inRoom(vox, voxEnv, "second"))
        // Each menu's own items, so one menu's New Room… is never counted as another's.
        let roomMenu = ui.menuBars.menuBarItems["Room"], fileMenu = ui.menuBars.menuBarItems["File"]
        roomMenu.click()
        XCTAssertTrue(roomMenu.menuItems["New Room…"].waitForExistence(timeout: 5)
                        && roomMenu.menuItems["Join Room…"].exists,
                      "PRODUCT: the Room menu must hold New Room… and Join Room… (the decider, v0.4.1)")
        ui.typeKey(XCUIKeyboardKey.escape.rawValue, modifierFlags: [])
        fileMenu.click()
        guard fileMenu.menuItems["Share Service…"].waitForExistence(timeout: 5) else {
            throw Apparatus("the File menu did not open, so what it holds cannot be read")
        }
        XCTAssertFalse(fileMenu.menuItems["New Room…"].exists || fileMenu.menuItems["Join Room…"].exists,
                       "PRODUCT: New Room… and Join Room… must be in the Room menu, not File (the decider, v0.4.1); File holds one")
        ui.typeKey(XCUIKeyboardKey.escape.rawValue, modifierFlags: [])
        print("[proof] new person: node alice made and attached in the app, room \(room) made from the empty window, HELLO-FIRST-RUN posted, room second made from the sidebar's +; New Room… in Room, not File; no screen named Terminal or a vox command")

        // CW-4 replaces Sign Out: Forget locks this window's node and preserves its data.
        // Node creation was proved above; this leg keeps the same personal identity for setup.
        let aliceFp = try line(staged(vox, ["id", "--node", "alice"], env: voxEnv)) { $0.count == 52 }
        ui.menuBars.menuBarItems["Node"].click()
        tap(ui, Key.menuItem("Forget"), "Forget alice without removing her rooms or messages")
        guard present(ui, Key.showing("Node alice is Locked."), timeout: 30,
                      "Forget must keep this window's identity and show alice Locked") else { return }
        XCTAssertNil(locate(ui, Key.showing("Which node are you?")),
                     "PRODUCT: Forget must keep the window acting as alice, without a node chooser")
        let locked = try staged(vox, ["node", "list"], env: voxEnv)
        let normalized = { (value: String) in value.lowercased().filter { $0.isLetter || $0.isNumber } }
        XCTAssertTrue(nodeLine(locked, "alice")?.contains("Locked") == true
                        && normalized(nodeLine(locked, "alice") ?? "").contains(normalized(aliceFp)),
                      "PRODUCT: Forget must preserve alice's Locked identity; \(locked)")
        tap(ui, Key.id("attach-again"), "Unlock the same personal node")
        guard present(ui, Key.id("attach-node-passphrase"), timeout: 20,
                      "Unlock must ask for alice's passphrase in its sheet") else { return }
        type(ui, Key.id("attach-node-passphrase"), "alice identity", "alice's identity passphrase")
        tap(ui, Key.id("attach-node"), "Unlock alice")
        guard words(ui, Key.id("attached"), timeout: 60,
                    "Unlock must restore the same personal node Ready",
                    until: { $0 == "node alice, Ready" }) != nil else { return }
        tap(ui, Key.id("room-first"), "Reopen alice's original room after Forget and Unlock")
        guard present(ui, Key.showing("HELLO-FIRST-RUN"), timeout: 30,
                      "Forget and Unlock must preserve the original complete message") else { return }
        let restoredFp = try line(staged(vox, ["id", "--node", "alice"], env: voxEnv)) { $0.count == 52 }
        XCTAssertEqual(restoredFp, aliceFp, "PRODUCT: Unlock must preserve alice's original identity")

        // HK-3/4 and NC-2/3: a real agent command returns before the person answers; all secret
        // input remains in this app. Declining this explicit request is reported once, whereas
        // declining an unsolicited Codex offer silences the next session outright.
        let setupSession = "app-setup-claude-session"
        let agentEnv = voxEnv.merging(["HOME": skillHome.path,
                                      "CLAUDE_CODE_SESSION_ID": setupSession]) { $1 }
        tap(ui, Key.id("agent-setup-offer-claude"), "Open the unsolicited Claude setup offer")
        present(ui, Key.id("agent-setup-name"), timeout: 10, "the initial offer must have its own window")
        // An explicit request arrives while that offer is open. Its actual directory/name must
        // replace the old offer before the person answers; the requesting session gets the answer.
        let physicalDirectory = stager.run(["/bin/sh", "-c", "cd \"$1\" && /bin/pwd -P",
                                           "request-directory", root.path], env: [:])
        let requestedDirectory = physicalDirectory.out.trimmingCharacters(in: .whitespacesAndNewlines)
        guard physicalDirectory.status == 0, requestedDirectory.hasPrefix("/") else {
            throw Apparatus("the requesting scratch directory could not be staged: \(physicalDirectory.out)")
        }
        let setupRequest = stager.run(["/bin/sh", "-c", "cd \"$1\" && exec \"$2\" agent setup claude --node claude-app",
                                      "agent-setup", requestedDirectory, vox],
                                     env: agentEnv)
        XCTAssertTrue(setupRequest.status == 0 && setupRequest.out.contains("Vox has asked the person"),
                      "PRODUCT: agent setup must return with the app handoff before any answer; got \(setupRequest.out)")
        present(ui, Key.id("agent-setup-harness"), timeout: 20,
                "the agent's setup request must open the app's own window")
        words(ui, Key.id("agent-setup-harness"), timeout: 5, "the window must name Claude Code",
              until: { $0.contains("Claude Code") })
        words(ui, Key.id("agent-setup-directory"), timeout: 5, "the window must name the requesting directory \(requestedDirectory)",
              until: { $0 == "Directory: \(requestedDirectory)" })
        words(ui, Key.id("agent-setup-name"), timeout: 5, "the window must name the proposed node",
              until: { $0.contains("claude-app") })
        func light(_ harness: String, _ session: String) -> String {
            run(vox, ["agent", "hook", "--light", harness, "--session", session, "--format", "text"],
                env: voxEnv.merging(["HOME": skillHome.path]) { $1 }).out
        }
        let pending = light("claude", setupSession)
        XCTAssertTrue(pending.contains("has not answered") && pending.split(separator: "\n").count == 1,
                      "PRODUCT: the next hook turn must report pending in one sentence; got \(pending)")
        tap(ui, Key.id("agent-setup-decline"), "Not Now for the explicit request")
        let declined = light("claude", setupSession)
        XCTAssertTrue(declined.contains("declined") && declined.split(separator: "\n").count == 1
                        && light("claude", setupSession).isEmpty
                        && light("claude", "later-claude-session").isEmpty,
                      "PRODUCT: request decline is said once to its requester, then future sessions stay silent; got \(declined)")

        present(ui, Key.id("agent-setup-offer-codex"), timeout: 10,
                "a node-free Codex harness must get its own Set Up offer")
        tap(ui, Key.id("agent-setup-not-now-codex"), "Not Now for the unsolicited Codex offer")
        XCTAssertTrue(light("codex", "later-codex-session").isEmpty,
                      "PRODUCT: Not Now must persist for this harness: the next Codex session must get no setup line")
        let quietStatus = run(vox, ["agent", "status", "--harness", "codex"],
                              env: voxEnv.merging(["HOME": skillHome.path]) { $1 })
        XCTAssertTrue(quietStatus.status == 0 && quietStatus.out.isEmpty,
                      "PRODUCT: the skill's status check must not repeat setup after Not Now; got \(quietStatus.out)")

        ui.typeKey(",", modifierFlags: .command)
        tap(ui, Key.id("settings-agent-setup-claude"), "Set Up Claude Code in Settings after Not Now")
        present(ui, Key.id("agent-setup-passphrase"), timeout: 10,
                "Settings must reopen the app-owned secure setup fields")
        let setupSecret = "SETUP-SECRET-ONLY-IN-APP-723"
        type(ui, Key.id("agent-setup-passphrase"), setupSecret, "the app-owned node passphrase")
        type(ui, Key.id("agent-setup-passphrase-again"), setupSecret, "the app-owned passphrase again")
        tap(ui, Key.id("agent-setup-make"), "Set Up the agent node")
        words(ui, Key.id("agent-hooks-installed"), timeout: 90,
              "the app must say the agent node is Ready and remembered",
              until: { $0.contains("claude-app") && $0.contains("Ready and remembered") })
        let afterSetup = try staged(vox, ["node", "list"], env: voxEnv)
        XCTAssertTrue(nodeLine(afterSetup, "claude-app")?.contains("Ready") == true,
                      "PRODUCT: app setup must make the agent node Ready; got \(afterSetup)")
        let ready = light("claude", setupSession)
        XCTAssertTrue(ready.contains("claude-app is made and Ready")
                        && ready.split(separator: "\n").count == 1,
                      "PRODUCT: the requester's next turn must say made and Ready in one sentence; got \(ready)")
        let wiredHook = stager.run(["/bin/cat", skillHome.appendingPathComponent(".claude/settings.json").path], env: [:])
        XCTAssertTrue(wiredHook.out.contains("agent hook --node claude-app")
                        && !wiredHook.out.contains("agent hook --light claude"),
                      "PRODUCT: Set Up must replace the light hook with the made node's hook; got \(wiredHook.out)")
        let stillPersonal = stager.run(["/bin/cat", config + "/app/node"], env: [:]).out
        XCTAssertEqual(stillPersonal.trimmingCharacters(in: .whitespacesAndNewlines), "alice",
                       "PRODUCT: making the agent node must not select it as the person's app node")
        let otherRequest = run(vox, ["agent", "setup", "claude", "--node", "unwanted"], env: agentEnv)
        XCTAssertTrue(otherRequest.status == 0 && otherRequest.out.contains("left as it is"),
                      "PRODUCT: an already-wired harness must refuse another node before opening setup; got \(otherRequest.out)")
        ui.typeKey(",", modifierFlags: .command)
        tap(ui, Key.id("settings-agent-setup-claude"), "Reopen Claude setup to check its edited name")
        if tap(ui, Key.id("agent-setup-name"), "Edit the already-wired harness's node name") {
            ui.typeKey("a", modifierFlags: .command)
            el(ui, Key.id("agent-setup-name")).typeText("unwanted")
        }
        tap(ui, Key.id("agent-setup-make"), "Set Up with a conflicting harness node")
        words(ui, Key.id("agent-setup-failed"), timeout: 15,
              "the app must refuse an already-wired harness before making another node",
              until: { $0.contains("already set up as node claude-app") })
        let refusedSetup = run(vox, ["node", "list"], env: voxEnv).out
        XCTAssertNil(nodeLine(refusedSetup, "unwanted"),
                     "PRODUCT: refused setup must not leave a new remembered node; got \(refusedSetup)")
        tap(ui, Key.id("agent-setup-decline"), "Close the refused setup")
        let leaks = stager.run(["/usr/bin/python3", "-c",
            "import os,sys; needle=sys.argv[1].encode(); hits=[]\nfor root,dirs,files in os.walk(sys.argv[2]):\n for name in files:\n  p=os.path.join(root,name)\n  if os.path.isfile(p) and needle in open(p,'rb').read(): hits.append(p)\nprint('\\n'.join(hits)); sys.exit(1 if hits else 0)",
            setupSecret, root.path], env: [:])
        XCTAssertTrue(leaks.status == 0 && !setupRequest.out.contains(setupSecret)
                        && !pending.contains(setupSecret) && !declined.contains(setupSecret)
                        && !ready.contains(setupSecret) && !agentEnv.values.contains(setupSecret),
                      "PRODUCT: the app's passphrase must appear in no agent output, environment or plaintext file; leaks: \(leaks.out)")

        // Remembering is demonstrated by the actual owned daemon restart, not raw attach files.
        daemon?.terminate()
        daemon = try start(knobs, ["daemon", "--listen", "127.0.0.1:0"], env: voxEnv,
                           until: "vox daemon: control socket")
        // Read once restoring settles: right after the control socket, a remembered node is
        // still Attaching, as the daemon says by design.
        let setupRestarted = try restoredNodes(vox, env: voxEnv) {
            nodeLine($0, "claude-app")?.contains("Attaching") != true
        }
        guard nodeLine(setupRestarted, "claude-app")?.contains("Attaching") != true else {
            throw CannotMeasure("claude-app is still Attaching 90 s after the daemon restart: \(setupRestarted)")
        }
        XCTAssertTrue(nodeLine(setupRestarted, "claude-app")?.contains("Ready") == true,
                      "PRODUCT: the app-created agent node must return Ready after daemon restart; \(setupRestarted)")
        guard words(ui, Key.id("machine-claude-app"), timeout: 90,
                    "the actual app must show its remembered agent node Ready after restart",
                    until: { $0 == "claude-app Ready" }) != nil else { return }
        // #1761 (ADR-034 WT-5): the window's own node, alice, is again attached and Ready as the
        // same identity on the restarted daemon, so the app holds it again asking nothing: its
        // node-stopped notice goes, and a post sent from its composer reaches alice's room.
        let aliceRestarted = try restoredNodes(vox, env: voxEnv) {
            nodeLine($0, "alice")?.contains("Attaching") != true
        }
        guard nodeLine(aliceRestarted, "alice")?.contains("Ready") == true,
              normalized(nodeLine(aliceRestarted, "alice") ?? "").contains(normalized(aliceFp)) else {
            throw Apparatus("staging not achieved: alice is not Ready as the same identity after the restart: \(aliceRestarted)")
        }
        // Judged on a visible outcome, never on elapsed time alone: the notice going, or the app
        // saying it has stopped trying (each try may take a request's 60 s).
        let reheldUntil = Date().addingTimeInterval(240)
        while Date() < reheldUntil && locate(ui, Key.id("node-stopped")) != nil
                && locate(ui, Key.id("node-hold-again-spent")) == nil {
            Thread.sleep(forTimeInterval: 0.25)
        }
        if let spent = locate(ui, Key.id("node-hold-again-spent")) {
            keepTree(ui, "the app gave up holding alice again after the daemon restart")
            throw Product("the daemon lists alice Ready as the same identity after its restart, yet the app says \"\(locate(ui, Key.id("node-stopped")).map(shown) ?? "")\" and \"\(shown(spent))\"")
        }
        if let stopped = locate(ui, Key.id("node-stopped")) {
            keepTree(ui, "the app was still holding alice again after the daemon restart")
            throw CannotMeasure("240 s after the daemon restart the app neither held alice again nor said it stopped trying; it says \"\(shown(stopped))\"")
        }
        // The post is judged once the app says what it came to: sent, then read back; refused.
        tap(ui, Key.id("room-first"), "alice's first room after the daemon restart")
        if locate(ui, Key.id("status-dismiss")) != nil {
            tap(ui, Key.id("status-dismiss"), "Dismiss the status bar's earlier outcome")
        }
        let afterRestart = "AFTER-RESTART-\(UUID().uuidString.prefix(8))"
        type(ui, compose, afterRestart + "\r", "the composer after the daemon restart")
        let sentUntil = Date().addingTimeInterval(90)
        var postOutcome: (kind: String, said: String)?
        while Date() < sentUntil && postOutcome == nil {
            // Only the send's own acknowledgement establishes a completed send: done is shared
            // by every successful operation.
            if let said = locate(ui, Key.id("status-outcome-done")).map(shown), said.contains("Sent the message.") {
                postOutcome = ("done", said)
            }
            for kind in ["refused", "unknown"] {
                if let said = locate(ui, Key.id("status-outcome-\(kind)")).map(shown) { postOutcome = (kind, said) }
            }
            if postOutcome == nil { Thread.sleep(forTimeInterval: 0.25) }
        }
        guard let postOutcome, postOutcome.kind != "unknown" else {
            keepTree(ui, "the post after the daemon restart came to no known outcome")
            throw CannotMeasure("the app's post after the daemon restart came to no known outcome in 90 s: \(postOutcome?.said ?? "none shown")")
        }
        guard postOutcome.kind == "done" else {
            keepTree(ui, "the app refused alice's post after the daemon restart")
            throw Product("the app refused alice's post after the daemon restart: \"\(postOutcome.said)\"")
        }
        let readAfterRestart = run(vox, ["room", "read", "--node", "alice", room], env: voxEnv).out
        XCTAssertTrue(readAfterRestart.contains(afterRestart),
                      "PRODUCT: the app said \"\(postOutcome.said)\" for alice's post after the daemon restart, yet `vox room read` reads \(readAfterRestart)")
        _ = run(vox, ["node", "detach", "opencode-app"], env: voxEnv)
        _ = run(vox, ["node", "detach", "claude-app"], env: voxEnv)
        print("[proof] agent setup: returned before answer; pending/declined/Ready hook outcomes; persistent Not Now; app-only passphrase; node kept; personal node unchanged")
        _ = run(vox, ["node", "lock", "alice"], env: voxEnv)
        print("[proof] Forget and Unlock: original alice identity, room and message preserved; agent setup left the personal node unchanged")
    }

    /// Red when what the app shows sends a person to Terminal or names a `vox` command: every
    /// label and value in its windows, sheets and dialogs, read as they are.
    private func noCommandLine(_ ui: XCUIApplication, _ where: String,
                               file: StaticString = #filePath, line: UInt = #line) {
        // Read from one snapshot per container: an element looked up again by its index can be
        // gone by then (a menu closing), which XCTest fails on as no match.
        func words(_ s: XCUIElementSnapshot) -> [String] {
            let own = [s.label, (s.value as? String) ?? "", s.title].filter { !$0.isEmpty }
            return own + s.children.flatMap(words)
        }
        let shownNow = containers(ui).flatMap { $0.allElementsBoundByIndex }
            .compactMap { try? $0.snapshot() }
            // XCTest includes closed system menus (including Apple Recent Items).
            // Only an open container shows its words to the person.
            .filter { !$0.frame.isEmpty }
            .flatMap(words)
        let words = ["Terminal", "terminal", "command line", "vox node", "vox room", "vox id", "vox trust", "`vox"]
        if let said = shownNow.first(where: { text in words.contains { text.contains($0) } }) {
            keepTree(ui, "\(`where`) named Terminal or a command")
            XCTFail("PRODUCT: \(`where`) must not send a person to Terminal or name a vox command; it shows \"\(said)\"",
                    file: file, line: line)
        }
    }

    /// A data root an earlier release left (a node directory beside `nodes/`, which this version
    /// refuses) is said plainly in the app, with "Move It Aside and Start Fresh": the directory is
    /// moved, whole and unread, under `moved-aside/`, nothing deleted, and the welcome follows,
    /// saying where it went. Staged with dummy files only. Mutant: the move deleting the directory
    /// instead of renaming it → red at "must be kept, whole".
    func testAnEarlierReleasesNodeIsMovedAsideInTheApp() throws {
        let env = ProcessInfo.processInfo.environment
        guard let appPath = env["VOX_PROOF_APP"], let scratchPath = env["VOX_PROOF_SCRATCH"] else {
            throw Apparatus("VOX_PROOF_APP and VOX_PROOF_SCRATCH are set by scripts/app-proofs.sh")
        }
        let root = URL(fileURLWithPath: scratchPath).appendingPathComponent("old-node")
        let data = root.appendingPathComponent("data").path
        let config = root.appendingPathComponent("config").path
        let voxEnv = ["VOX_DATA_DIR": data, "VOX_CONFIG_DIR": config, "VOX_PROXY": "127.0.0.1:0"]
        // The layout an earlier release left: dummy files, no real data.
        let vault = "STAGED-OLD-VAULT \(UUID().uuidString)"
        try stager.write(Data(vault.utf8), to: data + "/default/vault.cbor")
        try stager.write(Data("STAGED-OLD-STORE".utf8), to: data + "/default/store.redb")
        // The daemon the app starts after the move, stopped by its pid when the case ends.
        defer {
            let pid = stager.run(["/bin/cat", data + "/.daemon/lock"], env: [:]).out
                .trimmingCharacters(in: .whitespacesAndNewlines)
            if Int32(pid) != nil { _ = stager.run(["/bin/kill", pid], env: [:]) }
        }

        let ui = voxApp(appPath)
        ui.launchEnvironment = voxEnv
        try launchVox(ui, appPath, env: ui.launchEnvironment, scratch: scratchPath)
        defer { ui.terminate() }
        present(ui, Key.id("login-item-why"), timeout: 30, "at first run the app must ask about Keep Running")
        tap(ui, Key.id("login-item-not-now"), "Not Now")

        let moveAside = Key.id("old-move-aside")
        present(ui, moveAside, timeout: 30,
                "a data root an earlier release left must be said in the app, with a way to move it aside")
        words(ui, Key.id("old-layout-why"), timeout: 5,
              "the app must say plainly which node it cannot read",
              until: { $0.contains("cannot read default") && $0.contains("Nothing in it is deleted") })
        noCommandLine(ui, "the earlier-release screen")
        tap(ui, moveAside, "Move It Aside and Start Fresh")
        present(ui, Key.id("new-node-name"), timeout: 60,
                "moved aside, the app must go on to the welcome that makes a node")
        let note = words(ui, Key.id("moved-aside-note"), timeout: 10,
                         "the welcome must say where the old node went",
                         until: { $0.contains("/moved-aside/default-") }) ?? ""
        noCommandLine(ui, "the welcome after the move")
        let gone = stager.run(["/bin/test", "-e", data + "/default"], env: [:]).status != 0
        let kept = stager.run(["/bin/sh", "-c", "cat \"$0\"/moved-aside/default-*/vault.cbor", data], env: [:]).out
        XCTAssertTrue(gone && kept == vault,
                      "PRODUCT: Move It Aside must move the old node directory, whole: it must be kept under moved-aside/ with its vault as it was, and gone from where it was; gone from there: \(gone), the kept vault reads \(kept.debugDescription); the app said \(note.debugDescription)")
        print("[proof] earlier release: default moved aside whole (\(note)); the welcome followed; no screen named Terminal or a vox command")
    }

    /// Driving Sessions in the app goes where it is shown (D2, D12, D13, P1). Alice and the
    /// agent node claude-a share rooms work and other; claude-a's two Sessions S1 and S2 are opened
    /// by `vox agent hook` as Claude Code runs it, and S1 asks an approval. Claims, each with its
    /// mutant:
    /// - D12: work's draft survives going to other and back (mutant: the draft not restored);
    ///   S1's draft never shows in S2, and comes back in S1 (mutant: the composer not keyed by
    ///   its Session).
    /// - D2: with S1 shown, ⌘↩ sends nothing to the room, and Send Urgent is disabled (mutant:
    ///   Send Urgent enabled in a Session).
    /// - D13: a prompt the Session does not take stays in its composer (mutant: cleared before
    ///   delivery), and ⌃C asks before stopping.
    /// - P1: selecting S1 and clicking its waiting request selects that request; ⌥⌘Y approves
    ///   it and the hook gets "allow" (mutant: request-row selection omitted).
    /// - RM-1/2/3/5 (#727): a main repo and its worktree raise one dialog. A wrong room
    ///   passphrase leaves the map unchanged; Choose binds both waiting sessions. Create uses
    ///   alice with her keyring window closed, no identity prompt, and both next turns follow.
    ///   Not This Repo silences both paths. Mutant: write the map before checking the passphrase.
    /// - FX-60 (#1169, step `omp-image`): OMP Sessions of omp-owner (its own daemon) and claude-a
    ///   are replayed to the real daemons over the bridge protocol (omp_bridge_replay.py). Five
    ///   are what stock OMP 18.18.0's Vox extension sent a real host daemon
    ///   (tests/support/omp-image-capture: authorized, streaming, async-error, unicode, cancel);
    ///   forged.jsonl is crafted test-side attacker input, not a stock capture: its offer announces
    ///   an all-zero SHA-256 for bytes identical to the authorized image. Alice's app loads the
    ///   authorized image and shows it; the forged image shows a visible refusal and is never
    ///   drawn (mutant: Descriptor::verify without the hash comparison renders it). The replayed
    ///   extension's VOX_ROOM is a strict prefix of the room id, and `vox room session --json` must
    ///   show each Session's activity first (mutant: the follower not restarted from the stored
    ///   registration once the prefix is resolved). The authorized Session's tool card shows its
    ///   multi-line body as written (mutant: card bodies parsed as full Markdown). omp-owner's
    ///   media service is also asked directly, past the requester's own daemon
    ///   (media_forward_probe.py), naming the Session activity record that announced the image:
    ///   after omp-owner takes drive back from alice it refuses her (mutant: the media witness's
    ///   Only::Drive becomes Anyone and the record admission's drive-holder check is dropped;
    ///   either alone still refuses), and her app does not draw the image again. Its admission is
    ///   the unchanged per-recipient private Session permission (#1171): never-removed alice is
    ///   still served after alice removes media-returner (mutant: the admission refuses every image
    ///   offered before the room's latest removal generation), and readmitted
    ///   media-returner is refused the record offered before its removal (mutant: the admission's
    ///   floor step taken with `restored` false) and served one offered after its readmission
    ///   (mutant: any recipient with a validated removal refused).
    /// - Step `private-history` (selected only; never part of an unselected run): omp-owner, on
    ///   its own daemon, authors a Session alice may drive. With that daemon stopped (SIGSTOP),
    ///   Recover older Session history from author leaves a request alice's app shows as
    ///   pending (a first `preparing` holds no request and is only waited through), with Cancel
    ///   enabled beside that pending status; Cancel shows cancelled. The author
    ///   resumes and sends a real fresh prompt, which alice's app shows in the same selected
    ///   Session; the cancelled status remained, with no Resume or Cancel control brought back.
    ///   That is the user outcome only: late-poll orderings are not staged or controlled. No other
    ///   Sessions journey runs under this step.
    /// - Step `private-history-before` (selected only; never part of an unselected run, and
    ///   independent of `private-history`): omp-owner, on its own daemon, authors four distinct
    ///   Sessions of one author that alice may drive: A (prompted, ended) and B (prompted, left
    ///   open), both received by alice; then alice's own daemon is stopped and restarted
    ///   (an ordinary stop and start, never reset or re-granted) around C (prompted and ended) and a newer
    ///   D (prompted, left open), so alice reads D and public activity, holds A and B as the
    ///   author wrote them, and holds no C record once her projection is settled. That staging is read through `vox room session
    ///   --raw --json` of both nodes; a C alice already holds before the click is APPARATUS, not
    ///   a pass. The app selects D and clicks Recover older Session history from author; once the
    ///   app shows `complete`, its control is not busy, a later public post of the author has
    ///   reached alice, and her node says nothing is catching up (no provisional/refreshing note
    ///   of `vox room sessions`, no catching-up note nor "not received yet" of `vox room session`,
    ///   twice, a second apart; never reached is CANNOT MEASURE), alice's own `vox room session
    ///   --raw --json` must hold C's original record (entry, author, time, body) as the author
    ///   wrote it, her listing must show C ended and drivable, and the app's Ended menu must
    ///   offer C and show that original entry (`entry-line-<raw entry hash>`) with its prompt. The recovery must take D's
    ///   loaded D window's first entry (`sessionEntries.first?.id`, which the proof does not
    ///   observe to be D's opening or its prompt) as its Before and the author as its author
    ///   (mutant: the app's
    ///   `roomHistoryDemand` call without `before` and `author`, the default author-oldest
    ///   boundary, which completes before A and never reaches C). Scope: one explicit
    ///   author+held-D boundary recovery; complete older coverage, Cancel/Resume, other
    ///   Sessions journeys, the phone and any other boundary are NOT RUN.
    func testSessionsAreDrivenWhereTheyAreShown() throws {
        let env = ProcessInfo.processInfo.environment
        let selectedStep = env["VOX_PROOF_STEP"] ?? ""
        guard selectedStep.isEmpty || selectedStep == "room-ask" || selectedStep == "omp-image" || selectedStep == "requests"
                || selectedStep == "private-history" || selectedStep == "private-history-before" else {
            throw Apparatus("unsupported Sessions journey step: \(selectedStep)")
        }
        if !selectedStep.isEmpty { print("SELECTED PROOF STEP: \(selectedStep)") }
        guard let appPath = env["VOX_PROOF_APP"], let scratchPath = env["VOX_PROOF_SCRATCH"] else {
            throw Apparatus("VOX_PROOF_APP and VOX_PROOF_SCRATCH are set by scripts/app-proofs.sh")
        }
        let vox = URL(fileURLWithPath: appPath).appendingPathComponent("Contents/Helpers/vox").path
        let root = URL(fileURLWithPath: scratchPath).appendingPathComponent("sessions")
        let data = root.appendingPathComponent("data").path
        let config = root.appendingPathComponent("config").path
        let work = root.appendingPathComponent("work").path
        let home = root.appendingPathComponent("home").path
        guard let knobs = env["VOX_PROOF_KNOBS_VOX"], !knobs.isEmpty else {
            throw Apparatus("VOX_PROOF_KNOBS_VOX is required for this journey's isolated Keychain")
        }
        let keychain = root.appendingPathComponent("sessions.keychain-db").path
        let madeRoot = stager.run(["/bin/mkdir", "-p", root.path], env: [:])
        let hasKnob = stager.run(["/usr/bin/python3", "-c",
            "import sys; sys.exit(0 if b'VOX_TEST_KEYCHAIN' in open(sys.argv[1],'rb').read() else 1)", knobs], env: [:])
        guard madeRoot.status == 0, hasKnob.status == 0 else {
            throw Apparatus("cannot stage a scratch Keychain: the directory or daemon test knob is missing")
        }
        let madeKeychain = stager.run(["/usr/bin/security", "create-keychain", "-p", "", keychain],
                                     env: ["HOME": root.path])
        guard madeKeychain.status == 0 else {
            throw Apparatus("cannot create this journey's private Keychain: \(madeKeychain.out)")
        }
        let voxEnv = ["VOX_DATA_DIR": data, "VOX_CONFIG_DIR": config, "VOX_PROXY": "127.0.0.1:0",
                      "VOX_TEST_KEYCHAIN": keychain, "HOME": home]
        let pass = { (name: String) in root.appendingPathComponent("\(name).pass").path }
        try stager.write(Data("alice identity\n".utf8), to: pass("alice"))
        try stager.write(Data("agent identity\n".utf8), to: pass("claude-a"))
        try stager.write(Data("work room\n".utf8), to: pass("room"))
        try stager.write(Data("keep\n".utf8), to: work + "/.keep")
        try stager.write(Data("keep\n".utf8), to: home + "/.keep")
        // The first run answered (Not Now); the daemon's public selection below opens as alice.
        try stager.write(Data("no\n".utf8), to: config + "/app/login-item")
        // An ordinary empty room map is the known baseline for the wrong-passphrase check.
        try stager.write(Data(), to: data + "/rooms")
        let mapMode = stager.run(["/bin/chmod", "600", data + "/rooms"], env: [:])
        guard mapMode.status == 0 else {
            throw Apparatus("the scratch room map's private permissions could not be staged: \(mapMode.out)")
        }
        // Only this owned apparatus daemon targets the scratch Keychain through real Security APIs.
        // The app and every CLI invocation still use the ordinary bundled binary.
        daemon = try start(knobs, ["daemon", "--listen", "127.0.0.1:0"], env: voxEnv,
                           until: "vox daemon: control socket")
        for (name, words) in [("alice", "alice identity"), ("claude-a", "agent identity")] {
            try staged(vox, ["node", "create", name],
                       env: voxEnv.merging(["VOX_IDENTITY_PASSPHRASE": words]) { $1 })
            try staged(vox, ["node", "attach", name, "--passphrase-file", pass(name)], env: voxEnv)
        }
        try staged(vox, ["computer", "personal", "alice"], env: voxEnv)
        let aliceFp = try line(staged(vox, ["id", "--node", "alice"], env: voxEnv)) { $0.count == 52 }
        let agentFp = try line(staged(vox, ["id", "--node", "claude-a"], env: voxEnv)) { $0.count == 52 }
        var rooms: [String: String] = [:]
        var links: [String: String] = [:]
        for name in ["work", "other"] {
            try staged(vox, ["room", "create", "--node", "alice", "--passphrase-file", pass("room"),
                             "--name", name], env: voxEnv)
            let id = try line(staged(vox, ["room", "list", "--node", "alice"], env: voxEnv)) {
                $0.contains(" \(name)")
            }.split(whereSeparator: \.isWhitespace).first.map(String.init) ?? ""
            let link = try line(staged(vox, ["room", "link", "--node", "alice", id], env: voxEnv)) {
                $0.hasPrefix("vox://")
            }
            try staged(vox, ["room", "join", "--node", "claude-a", "--passphrase-file", pass("room"), link],
                       env: voxEnv)
            rooms[name] = id
            links[name] = link
        }
        let room = rooms["work"] ?? ""
        try stagedTrustChange(vox, ["trust", "add", "--node", "alice", agentFp, "--name", "claude-a",
                                    "--identity-passphrase-file", pass("alice")], env: voxEnv)
        try stagedTrustChange(vox, ["trust", "add", "--node", "claude-a", aliceFp, "--name", "alice", "--drive",
                                    "--identity-passphrase-file", pass("claude-a")], env: voxEnv)
        // FX-60: the authorized OMP image's Session belongs to omp-owner, a node on a daemon of
        // its own, so on a Computer of its own. Drive taken back there stays taken back, and the
        // revocation below measures its media service alone: on alice's daemon, My computers
        // gives the personal node alice drive over claude-a again whatever claude-a's keyring said.
        var ompOwner: (daemon: Started, env: [String: String], fp: String, pass: String)?
        defer { ompOwner?.daemon.terminate() }
        // FX-60 removal floor: media-returner, on a daemon of its own, is a work member holding
        // drive from omp-owner before omp-owner offers the authorized image. Alice removes and
        // readmits it below; omp-owner's media service admits by its per-recipient floor.
        var mediaReturner: (daemon: Started, env: [String: String], fp: String)?
        defer { mediaReturner?.daemon.terminate() }
        /// `node`'s own `vox room roster` of work, once `holds` says its members are what is
        /// awaited. Members are the bare fingerprint lines; `vox:` notes (an owed key, a name) can
        /// name a removed node and are not membership.
        func roster(of node: String, env: [String: String], within seconds: TimeInterval,
                    _ holds: (Set<String>) -> Bool) -> (holds: Bool, said: String) {
            let until = Date().addingTimeInterval(seconds)
            var said = ""
            repeat {
                let r = run(vox, ["room", "roster", "--node", node, room], env: env)
                said = "status \(r.status): \(r.out)"
                let members = Set(r.out.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }
                    .filter { $0.count == 52 && $0.allSatisfy { ("a"..."z").contains($0) || ("2"..."7").contains($0) } })
                if r.status == 0 && holds(members) { return (true, said) }
                Thread.sleep(forTimeInterval: 0.5)
            } while Date() < until
            return (false, said)
        }
        /// One durable `marker` posted to work by `from`, read back by `to` within 90 s: `to` is
        /// reached by `from`'s room traffic from here on.
        func reachedBy(_ marker: String, from: (node: String, env: [String: String]),
                       to: (node: String, env: [String: String])) -> (reached: Bool, said: String) {
            let posted = run(vox, ["room", "post", "--node", from.node, room, marker], env: from.env)
            guard posted.status == 0 else {
                return (false, "\(from.node)'s post exited \(posted.status): \(posted.out.debugDescription)")
            }
            let until = Date().addingTimeInterval(90)
            var read = run(vox, ["room", "read", "--node", to.node, room], env: to.env)
            while !read.out.contains(marker) && Date() < until {
                Thread.sleep(forTimeInterval: 0.5)
                read = run(vox, ["room", "read", "--node", to.node, room], env: to.env)
            }
            return (read.out.contains(marker), "\(to.node)'s read exited \(read.status): \(read.out.debugDescription)")
        }
        if selectedStep.isEmpty || selectedStep == "omp-image" || selectedStep == "private-history"
            || selectedStep == "private-history-before" {
            let ownerRoot = root.appendingPathComponent("omp-owner")
            let ownerHome = ownerRoot.appendingPathComponent("home").path
            let ownerKeychain = ownerRoot.appendingPathComponent("identity.keychain-db").path
            let ownerEnv = ["VOX_DATA_DIR": ownerRoot.appendingPathComponent("data").path,
                            "VOX_CONFIG_DIR": ownerRoot.appendingPathComponent("config").path,
                            "HOME": ownerHome, "VOX_PROXY": "127.0.0.1:0", "VOX_TEST_KEYCHAIN": ownerKeychain]
            guard stager.run(["/bin/mkdir", "-p", ownerHome], env: [:]).status == 0,
                  stager.run(["/usr/bin/security", "create-keychain", "-p", "", ownerKeychain],
                             env: ["HOME": ownerHome]).status == 0 else {
                throw Apparatus("cannot stage the OMP image owner's private HOME and Keychain")
            }
            let ownerDaemon = try start(knobs, ["daemon", "--listen", "127.0.0.1:0"], env: ownerEnv,
                                        until: "vox daemon: control socket")
            let ownerPass = ownerRoot.appendingPathComponent("owner.pass").path
            ompOwner = (ownerDaemon, ownerEnv, "", ownerPass)
            try stager.write(Data("omp owner identity\n".utf8), to: ownerPass)
            try staged(vox, ["node", "create", "omp-owner", "--passphrase-file", ownerPass], env: ownerEnv)
            try staged(vox, ["node", "unlock", "omp-owner", "--passphrase-file", ownerPass], env: ownerEnv)
            let ownerFp = try line(staged(vox, ["id", "--node", "omp-owner"], env: ownerEnv)) { $0.count == 52 }
            ompOwner?.fp = ownerFp
            let ownerLink = try line(staged(vox, ["room", "link", "--node", "alice", room], env: voxEnv)) {
                $0.hasPrefix("vox://")
            }
            try staged(vox, ["room", "join", "--node", "omp-owner", "--passphrase-file", pass("room"), ownerLink],
                       env: ownerEnv)
            try stagedTrustChange(vox, ["trust", "add", "--node", "alice", ownerFp, "--name", "omp-owner",
                                        "--identity-passphrase-file", pass("alice")], env: voxEnv)
            try stagedTrustChange(vox, ["trust", "add", "--node", "omp-owner", aliceFp, "--name", "alice", "--drive",
                                        "--identity-passphrase-file", ownerPass], env: ownerEnv)
            let grants = try staged(vox, ["trust", "list", "--node", "omp-owner"], env: ownerEnv)
            guard grants.split(separator: "\n").contains(where: { $0.hasPrefix(aliceFp + "  ") && $0.hasSuffix("  read + drive") }) else {
                throw Apparatus("the OMP image owner must grant alice Read + Drive: \(grants)")
            }
        }
        // The removal-floor member belongs to the image journey alone: private-history stages none.
        if selectedStep.isEmpty || selectedStep == "omp-image" {
            guard let owner = ompOwner else { throw Apparatus("the OMP image owner was not staged") }
            let ownerFp = owner.fp, ownerPass = owner.pass, ownerEnv = owner.env
            let returnerRoot = root.appendingPathComponent("media-returner")
            let returnerHome = returnerRoot.appendingPathComponent("home").path
            let returnerKeychain = returnerRoot.appendingPathComponent("identity.keychain-db").path
            let returnerEnv = ["VOX_DATA_DIR": returnerRoot.appendingPathComponent("data").path,
                               "VOX_CONFIG_DIR": returnerRoot.appendingPathComponent("config").path,
                               "HOME": returnerHome, "VOX_PROXY": "127.0.0.1:0", "VOX_TEST_KEYCHAIN": returnerKeychain]
            guard stager.run(["/bin/mkdir", "-p", returnerHome], env: [:]).status == 0,
                  stager.run(["/usr/bin/security", "create-keychain", "-p", "", returnerKeychain],
                             env: ["HOME": returnerHome]).status == 0 else {
                throw Apparatus("cannot stage the media returner's private HOME and Keychain")
            }
            let returnerDaemon = try start(knobs, ["daemon", "--listen", "127.0.0.1:0"], env: returnerEnv,
                                           until: "vox daemon: control socket")
            let returnerPass = returnerRoot.appendingPathComponent("returner.pass").path
            mediaReturner = (returnerDaemon, returnerEnv, "")
            try stager.write(Data("media returner identity\n".utf8), to: returnerPass)
            try staged(vox, ["node", "create", "media-returner", "--passphrase-file", returnerPass], env: returnerEnv)
            try staged(vox, ["node", "unlock", "media-returner", "--passphrase-file", returnerPass], env: returnerEnv)
            let returnerFp = try line(staged(vox, ["id", "--node", "media-returner"], env: returnerEnv)) { $0.count == 52 }
            mediaReturner?.fp = returnerFp
            let returnerLink = try line(staged(vox, ["room", "link", "--node", "alice", room], env: voxEnv)) {
                $0.hasPrefix("vox://")
            }
            try staged(vox, ["room", "join", "--node", "media-returner", "--passphrase-file", pass("room"), returnerLink],
                       env: returnerEnv)
            try stagedTrustChange(vox, ["trust", "add", "--node", "media-returner", ownerFp, "--name", "omp-owner",
                                        "--identity-passphrase-file", returnerPass], env: returnerEnv)
            try stagedTrustChange(vox, ["trust", "add", "--node", "omp-owner", returnerFp, "--name", "media-returner", "--drive",
                                        "--identity-passphrase-file", ownerPass], env: ownerEnv)
            let returnerGrants = try staged(vox, ["trust", "list", "--node", "omp-owner"], env: ownerEnv)
            guard returnerGrants.split(separator: "\n").contains(where: { $0.hasPrefix(returnerFp + "  ") && $0.hasSuffix("  read + drive") }) else {
                throw Apparatus("the OMP image owner must grant media-returner Read + Drive: \(returnerGrants)")
            }
            let ownerSeesReturner = roster(of: "omp-owner", env: ownerEnv, within: 60) { $0.contains(returnerFp) }
            guard ownerSeesReturner.holds else {
                throw Apparatus("omp-owner does not list media-returner as a work member within 60 s: \(ownerSeesReturner.said)")
            }
            let returnerReady = reachedBy("MEDIA-RETURNER-READY", from: ("omp-owner", ownerEnv), to: ("media-returner", returnerEnv))
            guard returnerReady.reached else {
                throw Apparatus("media-returner did not read omp-owner's post within 90 s before the authorized image: \(returnerReady.said)")
            }
        }
        // Room work must not borrow the authorization window opened by trust above (KP-1).
        try staged(vox, ["node", "lock", "alice"], env: voxEnv)
        try staged(vox, ["node", "unlock", "alice", "--passphrase-file", pass("alice")], env: voxEnv)
        let closedKeyring = run(vox, ["status", "--node", "alice"], env: voxEnv).out
        guard closedKeyring.contains("keyring asks for the passphrase") else {
            throw Apparatus("alice's keyring window did not close before room work: \(closedKeyring)")
        }
        // Lock/Unlock replaces Alice's actor. Establish the real peer path again before Session
        // injection, rather than mistaking a reconnect delay for a Session UI result.
        let readyMarker = "SESSION-STAGING-READY"
        let readyUntil = Date().addingTimeInterval(60)
        var readyPost: (status: Int32, out: String) = (-1, "")
        var readyRead: (status: Int32, out: String) = (-1, "")
        // Post one durable marker, as a person does. Posting another marker on every read poll
        // starts fresh live-sync work while the two reopened rooms are already reconnecting; the
        // proof itself could then keep the bounded history buffers busy and prevent its first
        // marker from being observed.
        while Date() < readyUntil && readyPost.status != 0 {
            readyPost = run(vox, ["room", "post", "--node", "claude-a", room, readyMarker], env: voxEnv)
            if readyPost.status != 0 { Thread.sleep(forTimeInterval: 0.5) }
        }
        while Date() < readyUntil && !readyRead.out.contains(readyMarker) {
            readyRead = run(vox, ["room", "read", "--node", "alice", room], env: voxEnv)
            if !readyRead.out.contains(readyMarker) { Thread.sleep(forTimeInterval: 0.5) }
        }
        guard readyPost.status == 0, readyRead.out.contains(readyMarker) else {
            throw Apparatus("peer readiness was not re-established after Alice's Unlock; post exited \(readyPost.status) saying \(readyPost.out.debugDescription), read exited \(readyRead.status) saying \(readyRead.out.debugDescription)")
        }
        // Claude Code's two sessions, opened by its hook as it runs it.
        let hookEnv = voxEnv.merging(["HOME": home, "VOX_NODE": "claude-a",
                                      "VOX_IDENTITY_PASSPHRASE": "agent identity",
                                      "CLAUDE_CODE_ENTRYPOINT": "cli", "PATH": "/usr/bin:/bin"]) { $1 }
        let s1 = "51aaaaaa-4c0e-4f00-9a1b-0c0ffee54001", s2 = "52bbbbbb-4c0e-4f00-9a1b-0c0ffee54002"
        func event(_ session: String, _ name: String, _ extra: [String: Any] = [:]) -> String {
            var e: [String: Any] = ["session_id": session, "transcript_path": work + "/\(session).jsonl",
                                    "cwd": work, "permission_mode": "default", "hook_event_name": name]
            for (k, v) in extra { e[k] = v }
            let bytes = (try? JSONSerialization.data(withJSONObject: e)) ?? Data()
            return String(decoding: bytes, as: UTF8.self)
        }
        @discardableResult
        func hook(_ json: String) throws -> String {
            let r = stager.run(["/bin/sh", "-c", "cd \"$1\" && exec \"$2\" agent hook --node claude-a --room \"$3\"",
                                "hook", work, vox, room], env: hookEnv, input: json)
            guard r.status == 0 else { throw Apparatus("`vox agent hook` exited \(r.status): \(r.out)") }
            return r.out
        }

        let asked = root.appendingPathComponent("asked")
        var pendingHookPid: String?
        defer { if let pendingHookPid { _ = stager.run(["/bin/kill", pendingHookPid], env: [:]) } }
        if selectedStep.isEmpty || selectedStep == "requests" {
            for (session, words) in [(s1, "S1-WORDS"), (s2, "S2-WORDS")] {
                try stager.write(Data(("{\"type\":\"custom-title\",\"customTitle\":\"" + words + "\"}\n").utf8), to: work + "/\(session).jsonl")
                // A bounded hook says to try again on the next turn when the daemon is still
                // preparing or did not answer promptly. Model that next turn only for that exact
                // answer, and first verify on the Session owner's node so peer replication cannot
                // be mistaken for hook staging.
                let openUntil = Date().addingTimeInterval(20)
                var opened = (status: Int32(-1), out: "")
                var hookAnswers: [String] = []
                repeat {
                    let answer = try hook(event(session, "UserPromptSubmit", ["prompt": words]))
                    hookAnswers.append(answer)
                    let observeUntil = min(openUntil, Date().addingTimeInterval(1))
                    repeat {
                        opened = run(vox, ["room", "session", "--node", "claude-a", "--json", room, session], env: voxEnv)
                        if opened.status == 0 { break }
                        Thread.sleep(forTimeInterval: 0.1)
                    } while Date() < observeUntil
                    if opened.status == 0 { break }
                    guard answer.contains("try again next turn") || answer.contains("is preparing node") else { break }
                } while Date() < openUntil
                guard opened.status == 0 else {
                    throw Apparatus("staging not achieved: Claude's \(words) hook did not open Session \(session) on claude-a; hook said \(hookAnswers.debugDescription); `vox room session --json` exited \(opened.status) saying \(opened.out.debugDescription)")
                }
            }
            // S1 asks an approval: its hook waits for the answer, in the background, its pid kept.
            // Only the hook itself goes to the background, with its own output in a file, so nothing
            // left running holds the stager's pipe open; `&&` would background a subshell holding it.
            let touch: [String: Any] = ["command": "touch p1", "description": "Make p1"]
            let preToolAnswer = try hook(event(s1, "PreToolUse", ["tool_name": "Bash", "tool_input": touch, "tool_use_id": "toolu_P1"]))
            try stager.write(Data(event(s1, "PermissionRequest", ["tool_name": "Bash", "tool_input": touch,
                                                                   "permission_suggestions": []]).utf8),
                             to: asked.path + ".json")
            let started = stager.run(["/bin/sh", "-c",
                                      "cd \"$1\" || exit 1; \"$2\" agent hook --node claude-a --room \"$3\" < \"$4.json\" > \"$4.out\" 2>&1 & echo $!",
                                      "hook", work, vox, room, asked.path], env: hookEnv)
            let hookPid = started.out.trimmingCharacters(in: .whitespacesAndNewlines)
            guard started.status == 0, Int32(hookPid) != nil else {
                throw Apparatus("the waiting PermissionRequest hook did not start: \(started.out)")
            }
            pendingHookPid = hookPid
            // The request is waiting on alice once S1's read marks it so (`"waiting":true`); the
            // room's Sessions list never says "waiting", so it cannot tell.
            let s1Read = { self.run(vox, ["room", "session", "--node", "alice", "--json", room, s1], env: voxEnv).out }
            let waitingUntil = Date().addingTimeInterval(20)
            var s1Now = ""
            while Date() < waitingUntil && !s1Now.contains("\"waiting\":true") {
                s1Now = s1Read()
                if !s1Now.contains("\"waiting\":true") { Thread.sleep(forTimeInterval: 0.5) }
            }
            guard s1Now.contains("\"waiting\":true") else {
                let requestAnswer = stager.run(["/bin/cat", asked.path + ".out"], env: [:]).out
                throw Apparatus("staging not achieved: S1's request is not waiting on alice within 20 s; PreToolUse hook said \(preToolAnswer.debugDescription); PermissionRequest hook said \(requestAnswer.debugDescription); `vox room session --json` said \(s1Now.debugDescription)")
            }

        }
        // Step `private-history-before`: the author's saved records as a node's own CLI reads them.
        // Its rows are the original records: entry hash, author, the time the author's node signed
        // them, and the body, exactly as `vox room session --raw --json` prints them.
        struct SavedRecord: Equatable {
            let entry: String
            let author: String
            let created: Int64
            let body: String
            /// The prompt a person typed, when this record is that.
            var prompt: String? {
                guard let object = try? JSONSerialization.jsonObject(with: Data(body.utf8)) as? [String: Any],
                      object["kind"] as? String == "user" else { return nil }
                return object["text"] as? String
            }
        }
        /// Every saved record of `session` that `node` holds, oldest first, walking the bounded
        /// pages back as the CLI's own cursor line says; nil rows when the node says it has not
        /// received the Session at all (which it also says while its Sessions are provisional).
        /// `behind` is the CLI's own note, over any page, that the Session's activity is catching
        /// up (`crates/vox-tui/src/live.rs` CATCHING_UP): what is read is what is indexed so far.
        /// A refresh in progress is read again, as a person would.
        func readSaved(_ node: String, _ nodeEnv: [String: String], _ session: String) throws
            -> (rows: [SavedRecord]?, behind: Bool) {
            var before: String?
            var all: [SavedRecord] = []
            var behind = false
            for _ in 0..<24 {
                var args = ["room", "session", "--node", node, "--raw", "--json", room, session]
                if let before { args += ["--before", before] }
                var read = run(vox, args, env: nodeEnv)
                let retryUntil = Date().addingTimeInterval(30)
                while read.status != 0, !read.out.contains("has not been received yet"),
                      read.out.contains("changed") || read.out.contains("refresh"), Date() < retryUntil {
                    Thread.sleep(forTimeInterval: 0.3)
                    read = run(vox, args, env: nodeEnv)
                }
                guard read.status == 0 else {
                    if read.out.contains("has not been received yet"), before == nil { return (nil, behind) }
                    throw Apparatus("`vox room session --raw --json` of \(node) for \(session) exited \(read.status): \(read.out.debugDescription)")
                }
                var page: [SavedRecord] = []
                let lines = read.out.split(separator: "\n").map(String.init)
                for text in lines where text.hasPrefix("{") {
                    guard let object = try? JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any],
                          let entry = object["entry"] as? String, let author = object["author"] as? String,
                          let created = (object["created_millis"] as? NSNumber)?.int64Value,
                          let body = object["body"] as? String else {
                        throw Apparatus("`vox room session --raw --json` of \(node) printed a line that is not a saved record: \(text.debugDescription)")
                    }
                    page.append(SavedRecord(entry: entry, author: author, created: created, body: body))
                }
                all = page + all
                behind = behind || lines.contains { $0.contains("activity is catching up") }
                guard let older = lines.first(where: { $0.contains("older raw records not shown:") }) else { return (all, behind) }
                guard let marker = older.range(of: "--before "), case let cursor = String(older[marker.upperBound...].prefix(52)),
                      cursor.count == 52, cursor == page.first?.entry else {
                    throw Apparatus("the older-records line of \(node)'s raw read names no cursor at the page's first record: \(older.debugDescription)")
                }
                before = cursor
            }
            throw Apparatus("24 raw pages of \(session) on \(node) did not reach its start")
        }
        func savedRecords(_ node: String, _ nodeEnv: [String: String], _ session: String) throws -> [SavedRecord]? {
            try readSaved(node, nodeEnv, session).rows
        }
        /// Whether `session`, authored by `author`, is open as `node`'s own listing says.
        func sessionOpen(_ node: String, _ nodeEnv: [String: String], _ session: String, author: String) -> Bool? {
            let listed = run(vox, ["room", "sessions", "--node", node, "--json", room], env: nodeEnv)
            guard listed.status == 0 else { return nil }
            for text in listed.out.split(separator: "\n") {
                guard let value = try? JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any],
                      value["id"] as? String == session, value["node"] as? String == author else { continue }
                return value["open"] as? Bool
            }
            return nil
        }
        let middleSessions = ["A": "71aaaaaa-4c0e-4f00-9a1b-0c0ffee54031", "B": "72bbbbbb-4c0e-4f00-9a1b-0c0ffee54032",
                              "C": "73cccccc-4c0e-4f00-9a1b-0c0ffee54033", "D": "74dddddd-4c0e-4f00-9a1b-0c0ffee54034"]
        let middlePrompts = ["A": "MIDDLE-A-HELD-ORIGINAL-PROMPT", "B": "MIDDLE-B-HELD-ORIGINAL-PROMPT",
                             "C": "MIDDLE-C-MISSING-ORIGINAL-PROMPT", "D": "MIDDLE-D-NEWER-CURRENT-PROMPT"]
        /// The author's own saved records of each Session, once its authoring was finished.
        var middleRows: [String: [SavedRecord]] = [:]
        if selectedStep == "private-history-before" {
            print("[proof] SELECTED SCOPE private-history-before: alice's app, on a Session D that is newer than a middle ended Session C she never received while her daemon was stopped, recovers older history from its author; Cancel/Resume, other Sessions journeys, complete older coverage and every other boundary NOT RUN")
            guard let owner = ompOwner else { throw Apparatus("the history author's own daemon was not staged") }
            let authorEnv = owner.env.merging(["CLAUDE_CODE_ENTRYPOINT": "cli", "PATH": "/usr/bin:/bin"]) { $1 }
            let retried = { (answer: String) in
                answer.contains("try again next turn") || answer.contains("is preparing node")
            }
            /// One real `vox agent hook` of omp-owner's own node, as its agent runs it.
            func authorHook(_ json: String) throws -> String {
                let r = stager.run(["/bin/sh", "-c", "cd \"$1\" && exec \"$2\" agent hook --node omp-owner --room \"$3\"",
                                    "hook", work, vox, room], env: authorEnv, input: json)
                guard r.status == 0 else { throw Apparatus("omp-owner's `vox agent hook` exited \(r.status): \(r.out)") }
                return r.out
            }
            /// A prompt the author's real hook sends, verified on the author's own node first so
            /// that replication cannot be mistaken for staging; a hook that says to try again
            /// next turn is tried again, as the agent's next turn would.
            func authorSays(_ session: String, _ words: String) throws {
                let until = Date().addingTimeInterval(45)
                var answers: [String] = []
                repeat {
                    answers.append(try authorHook(event(session, "UserPromptSubmit", ["prompt": words])))
                    let observeUntil = min(until, Date().addingTimeInterval(1))
                    repeat {
                        if try savedRecords("omp-owner", owner.env, session)?.contains(where: { $0.prompt == words }) == true { return }
                        Thread.sleep(forTimeInterval: 0.1)
                    } while Date() < observeUntil
                    guard retried(answers.last ?? "") else { break }
                } while Date() < until
                throw Apparatus("staging not achieved: omp-owner's hook did not hold prompt \(words) in Session \(session); hook said \(answers.debugDescription)")
            }
            func authorEnds(_ session: String) throws {
                let until = Date().addingTimeInterval(45)
                var answers: [String] = []
                repeat {
                    answers.append(try authorHook(event(session, "SessionEnd", ["reason": "prompt_input_exit"])))
                    let observeUntil = min(until, Date().addingTimeInterval(1))
                    repeat {
                        if sessionOpen("omp-owner", owner.env, session, author: owner.fp) == false { return }
                        Thread.sleep(forTimeInterval: 0.1)
                    } while Date() < observeUntil
                    guard retried(answers.last ?? "") else { break }
                } while Date() < until
                throw Apparatus("staging not achieved: omp-owner's listing does not show Session \(session) ended; hook said \(answers.debugDescription)")
            }
            /// alice's own saved records of `session` come to be exactly the author's.
            func aliceHoldsAsAuthored(_ letter: String, within seconds: TimeInterval) throws {
                guard let session = middleSessions[letter], let authored = try savedRecords("omp-owner", owner.env, session),
                      authored.contains(where: { $0.prompt == middlePrompts[letter] }) else {
                    throw Apparatus("staging not achieved: the author does not hold Session \(letter)'s prompt")
                }
                let until = Date().addingTimeInterval(seconds)
                var seen: [SavedRecord]?
                repeat {
                    seen = try savedRecords("alice", voxEnv, session)
                    if seen == authored { middleRows[letter] = authored; return }
                    Thread.sleep(forTimeInterval: 0.5)
                } while Date() < until
                throw Apparatus("staging not achieved: alice does not hold Session \(letter) as the author wrote it within \(Int(seconds)) s; author holds \(authored.count) records, alice \(seen.map { String($0.count) } ?? "none")")
            }
            // A and B reach alice while she is up: A ended, B left open. A node learns an ended
            // Session only if it saw it open, so alice holds A's prompt while A is still open, and
            // only then does the author end it (as the original owner's A was held before C).
            try authorSays(middleSessions["A"] ?? "", middlePrompts["A"] ?? "")
            try aliceHoldsAsAuthored("A", within: 90)
            try authorEnds(middleSessions["A"] ?? "")
            let endedSeenUntil = Date().addingTimeInterval(90)
            while sessionOpen("alice", voxEnv, middleSessions["A"] ?? "", author: owner.fp) != false, Date() < endedSeenUntil {
                Thread.sleep(forTimeInterval: 0.5)
            }
            try aliceHoldsAsAuthored("A", within: 30)
            try authorSays(middleSessions["B"] ?? "", middlePrompts["B"] ?? "")
            try aliceHoldsAsAuthored("B", within: 90)
            guard sessionOpen("alice", voxEnv, middleSessions["A"] ?? "", author: owner.fp) == false,
                  sessionOpen("alice", voxEnv, middleSessions["B"] ?? "", author: owner.fp) == true else {
                throw Apparatus("staging not achieved: alice's listing does not show A ended and B open")
            }
            // Her daemon stops, as a person quitting; the author goes on with C and a newer D.
            daemon?.terminate()
            try authorSays(middleSessions["C"] ?? "", middlePrompts["C"] ?? "")
            try authorEnds(middleSessions["C"] ?? "")
            guard sessionOpen("omp-owner", owner.env, middleSessions["C"] ?? "", author: owner.fp) == false else {
                throw Apparatus("staging not achieved: the author's C is not ended")
            }
            try authorSays(middleSessions["D"] ?? "", middlePrompts["D"] ?? "")
            for letter in ["C", "D"] {
                guard let session = middleSessions[letter], let authored = try savedRecords("omp-owner", owner.env, session) else {
                    throw Apparatus("staging not achieved: the author does not hold Session \(letter)")
                }
                middleRows[letter] = authored
            }
            func authoredPrompt(_ letter: String) -> SavedRecord? {
                middleRows[letter]?.first(where: { $0.prompt == middlePrompts[letter] })
            }
            guard let aPrompt = authoredPrompt("A"), let cPrompt = authoredPrompt("C"), let dPrompt = authoredPrompt("D"),
                  aPrompt.created < cPrompt.created, cPrompt.created < dPrompt.created else {
                throw Apparatus("staging not achieved: the author's real hooks did not give A < C < D by the time they signed their prompts")
            }
            // Alice restarts and is the same node, attached as on any restart.
            daemon = try start(knobs, ["daemon", "--listen", "127.0.0.1:0"], env: voxEnv,
                               until: "vox daemon: control socket")
            for node in ["alice", "claude-a"] {
                try staged(vox, ["node", "attach", node, "--passphrase-file", pass(node)], env: voxEnv)
            }
            // D is Current and arrives by itself, with public activity from the author.
            try aliceHoldsAsAuthored("D", within: 180)
            let publicRead = reachedBy("MIDDLE-PUBLIC-AFTER-RESTART", from: ("omp-owner", owner.env), to: ("alice", voxEnv))
            guard publicRead.reached else {
                throw Apparatus("staging not achieved: alice did not read the author's public post after restarting: \(publicRead.said)")
            }
            try aliceHoldsAsAuthored("A", within: 30)
            try aliceHoldsAsAuthored("B", within: 30)
            if let held = try savedRecords("alice", voxEnv, middleSessions["C"] ?? ""),
               held.contains(where: { $0.prompt == middlePrompts["C"] }) {
                throw Apparatus("APPARATUS unsuitable input: alice already holds C's prompt (\(held.count) records) before any recovery; this is not the missing middle")
            }
            print("[proof] private-history-before: author wrote A < C < D (\(aPrompt.created) < \(cPrompt.created) < \(dPrompt.created) ms); alice holds A, B and D as written, reads public activity, and holds no C prompt record read so far (settled absence is judged at the click); the author's oldest saved record of D is \(middleRows["D"]?.first?.entry ?? "?")")
        }

        let ui = voxApp(appPath)
        ui.launchEnvironment = voxEnv
        try launchVox(ui, appPath, env: ui.launchEnvironment, scratch: scratchPath)
        defer { ui.terminate() }
        present(ui, Key.id("attached"), timeout: 60, "the app must open attached as alice")

        // FX-60: OMP images. The replayed extensions stay connected for the rest of the journey.
        var ompHosts: [StagedJSONHost] = []
        var ompTemp = ""
        defer {
            ompHosts.forEach { $0.terminate() }
            if !ompTemp.isEmpty { _ = stager.run(["/bin/rm", "-rf", ompTemp], env: [:]) }
        }
        if selectedStep.isEmpty || selectedStep == "omp-image" {
            guard let replayer = env["VOX_PROOF_OMP_REPLAY"],
                  stager.run(["/bin/test", "-r", replayer], env: [:]).status == 0 else {
                throw Apparatus("VOX_PROOF_OMP_REPLAY must name the OMP bridge replayer (scripts/app-proofs.sh)")
            }
            let captures = URL(fileURLWithPath: replayer).deletingLastPathComponent()
                .appendingPathComponent("omp-image-capture").path
            // A short, uniquely owned directory lets the replayed bridge's Unix socket fit.
            let ompTempResult = stager.run(["/usr/bin/mktemp", "-d", "/tmp/vox-1169-omp.XXXXXXXX"], env: [:])
            ompTemp = ompTempResult.out.trimmingCharacters(in: .whitespacesAndNewlines)
            guard ompTempResult.status == 0, ompTemp.hasPrefix("/tmp/vox-1169-omp."), !ompTemp.contains("\n") else {
                throw Apparatus("cannot stage the replayed bridge's private temporary directory: \(ompTempResult.out)")
            }
            // The extension's VOX_ROOM is the room id as `vox room list` shows it: a prefix of the
            // whole id, which the daemon resolves when the Session registers. The OMP follower
            // must then admit activity for the registration as resolved (host.rs `registered`);
            // mutant: no restart from the stored registration, and every entry is refused.
            let wholeRoom = String((links["work"] ?? "").trimmingCharacters(in: .whitespaces)
                .dropFirst("vox://".count).prefix { $0 != "?" })
            guard wholeRoom.count == 52, room.count < wholeRoom.count, wholeRoom.hasPrefix(room) else {
                throw Apparatus("the omp-image step gives VOX_ROOM as a strict prefix of the room id; `vox room list` gave \(room.debugDescription) and the room's link names \(wholeRoom.debugDescription)")
            }
            guard let imageOwner = ompOwner else {
                throw Apparatus("the OMP image owner's own daemon was not staged")
            }
            let claudeA = (node: "claude-a", env: voxEnv)
            let omp = (node: "omp-owner", env: imageOwner.env)
            // The captured proof_image tool returned a multi-line text part with the image: its card
            // keeps every line, the blank one and the -, + and # markers as written. Mutant: the
            // body parsed as full Markdown runs the lines together and drops the markers. It is read
            // before the image loads, while the card is still in the timeline's view.
            func checkToolCard() throws {
                // The assistant's reply quotes the same lines in a code block: only the tool card's
                // own body starts with the tool's first line. A selectable Text carries its text as
                // its value.
                let toolBody = "PROOF_IMAGE\n- kept as typed\n+ added line\n# not a heading\n\nsecond paragraph"
                let toolCards = ui.descendants(matching: .staticText)
                    .matching(NSPredicate(format: "identifier BEGINSWITH %@", "entry-content-"))
                    .allElementsBoundByIndex.map { ($0.value as? String) ?? $0.label }
                    .filter { $0.hasPrefix("PROOF_IMAGE") }
                keepTree(ui, "the authorized OMP Session before its image loads (evidence)")
                guard !toolCards.isEmpty else {
                    throw Apparatus("the authorized OMP Session's proof_image tool card is not in the timeline's view, so its body cannot be read")
                }
                if !toolCards.contains(where: { $0.trimmingCharacters(in: .newlines) == toolBody }) {
                    XCTFail("PRODUCT: the OMP tool card must show its multi-line body as written, \(toolBody.debugDescription); the app shows \(toolCards.debugDescription)")
                }
            }
            /// Replay one captured OMP Session as `owner`'s, open it in alice's app, and load its image.
            func replayed(_ capture: String, by owner: (node: String, env: [String: String]),
                          linkURL: String? = nil, httpURL: String? = nil,
                          beforeLoad: () throws -> Void = {}) throws -> (StagedJSONHost, String) {
                var replayEnv = owner.env.merging(["VOX_BIN": vox, "VOX_NODE": owner.node, "VOX_ROOM": room,
                                                   "PATH": "/usr/bin:/bin", "TMPDIR": ompTemp]) { $1 }
                if let linkURL { replayEnv["VOX_PROOF_LINK_URL"] = linkURL }
                if let httpURL { replayEnv["VOX_PROOF_HTTP_URL"] = httpURL }
                let args = ["/usr/bin/python3", replayer, captures + "/\(capture).jsonl"]
                    + (capture == "streaming" ? ["--stream-activity"]
                       : capture == "async-error" ? ["--stream-async"]
                       : capture == "unicode" ? ["--stream-unicode"]
                       : capture == "cancel" ? ["--stream-cancel"] : [])
                let host = try stager.jsonHost(args, env: replayEnv, cwd: work,
                                               stderr: root.appendingPathComponent("omp-\(capture).stderr").path)
                ompHosts.append(host)
                guard let session = try host.command("register", within: 110)["session"] as? String else {
                    throw Apparatus("the OMP replayer registered no Session from its \(capture) capture")
                }
                let read = { self.run(vox, ["room", "session", "--node", "alice", "--json", room, session], env: voxEnv) }
                let expected = capture == "async-error" ? "Running async sleep command"
                    : capture == "unicode" ? "Calling proof_unicode"
                    : capture == "cancel" ? "CANCEL_RUNNING" : "Image available (image/png)"
                let until = Date().addingTimeInterval(60)
                var seen = read()
                while Date() < until && !seen.out.contains(expected) {
                    Thread.sleep(forTimeInterval: 0.5)
                    seen = read()
                }
                guard seen.out.contains(expected) else {
                    // Every captured frame reached the daemon: what it did with them is the product's.
                    let state = try host.command("served 0 1", within: 10)
                    let said = run(vox, ["room", "session", "--node", owner.node, "--json", room, session], env: owner.env)
                    if (state["replayed"] as? Int ?? 0) > 0 {
                        throw Product("with VOX_ROOM prefix \(room.debugDescription), the daemon received OMP \(capture) but alice's Session did not show \(expected.debugDescription); replay \(state); alice \(seen.out.debugDescription); owner \(said.out.debugDescription)")
                    }
                    throw Apparatus("staging not achieved: the replayed OMP \(capture) frames never reached the daemon; the replayed extension says \(state); alice's `vox room session --json` exited \(seen.status) saying \(seen.out.debugDescription)")
                }
                let tabKey = Key.id("session-\(session.prefix(8))")
                if locate(ui, tabKey) == nil {
                    tap(ui, Key.id("room-work"), "work, where \(owner.node)'s OMP Session is", premise: inRoom(vox, voxEnv, "work"))
                }
                let premise = Premise("alice holds the replayed OMP \(capture) Session") {
                    let now = read()
                    return (now.status == 0, now.out)
                }
                // Two Session tabs overflow the tab strip, where XCTest calls a fully visible tab
                // not hittable: it is clicked where it is drawn, as a person clicks it.
                let tabUntil = Date().addingTimeInterval(10)
                var clicked = false
                while !clicked && Date() < tabUntil {
                    if let tab = locate(ui, tabKey), let strip = locate(ui, Key.id("room-session-tabs")),
                       strip.frame.contains(tab.frame), ui.windows.firstMatch.frame.contains(tab.frame) {
                        tab.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.5)).click()
                        clicked = true
                    } else {
                        Thread.sleep(forTimeInterval: 0.25)
                    }
                }
                if !clicked { tap(ui, tabKey, "\(owner.node)'s replayed OMP \(capture) Session", premise: premise) }
                let selectedUntil = Date().addingTimeInterval(10)
                while Date() < selectedUntil && locate(ui, tabKey)?.isSelected != true {
                    Thread.sleep(forTimeInterval: 0.25)
                }
                guard locate(ui, tabKey)?.isSelected == true else {
                    keepTree(ui, "the replayed OMP \(capture) Session was not selected")
                    throw Apparatus("the click on \(owner.node)'s replayed OMP \(capture) Session tab did not select it")
                }
                if ["async-error", "unicode", "cancel"].contains(capture) {
                    try beforeLoad()
                    return (host, session)
                }
                guard present(ui, Key.idPrefix("session-media-load-"), timeout: 30,
                              "an available OMP image must offer to load in its Session view") else {
                    throw Product("\(owner.node)'s replayed OMP \(capture) Session shows no Load image control")
                }
                try beforeLoad()
                tap(ui, Key.idPrefix("session-media-load-"), "Load image in \(owner.node)'s replayed OMP \(capture) Session")
                return (host, session)
            }
            /// Whether a replayed extension answered the image request it was asked: read only when
            /// the app shows no outcome. Asked and unable to answer from its capture is the
            /// replay's (APPARATUS); never asked, or answered with nothing shown, is the app's.
            func answered(_ host: StagedJSONHost, _ capture: String) -> Premise {
                Premise("the replayed OMP \(capture) extension answered the image request it was asked") {
                    guard let state = try? host.command("served 1 5", within: 15) else {
                        return (false, "the replayed extension did not say what it was asked")
                    }
                    let asked = (state["requested"] as? [String]) ?? []
                    let answered = (state["answered"] as? [String]) ?? []
                    return (asked.isEmpty || !answered.isEmpty, "\(state)")
                }
            }
            /// What alice's app shows after Load image, by the identifier `prefix` (the image, or
            /// the refusal in its place), once `present` finds it within 60 s.
            func media(_ prefix: String, _ host: StagedJSONHost, _ capture: String, _ product: String) -> XCUIElement? {
                guard present(ui, Key.idPrefix(prefix), timeout: 60, product, premise: answered(host, capture)) else {
                    return nil
                }
                return locate(ui, Key.idPrefix(prefix))
            }
            let (authorizedHost, authorized) = try replayed("authorized", by: omp, beforeLoad: checkToolCard)
            guard let shownImage = media("session-media-image-", authorizedHost, "authorized",
                                         "the authorized OMP image must render in alice's Session view") else { return }
            guard let timelineFrame = locate(ui, Key.id("timeline"))?.frame else {
                throw Apparatus("the authorized OMP Session's timeline cannot be found to place its image")
            }
            let renderedSize = shownImage.frame.size
            if !(renderedSize.width > 0 && renderedSize.height > 0 && timelineFrame.intersects(shownImage.frame)) {
                XCTFail("PRODUCT: the authorized OMP image must be drawn in alice's Session timeline; it is at \(shownImage.frame), the timeline at \(timelineFrame)")
            }
            XCTAssertEqual(shownImage.label, "Session image", "PRODUCT: the rendered OMP image must be named for VoiceOver")
            keepTree(ui, "the authorized OMP image rendered (evidence)")
            /// An image's service tag and the Session activity record that announced it, as
            /// alice's own raw read of `session` carries them. The owner admits a media request
            /// only for that record, so the direct probe names it as alice's read shows it.
            func mediaRecord(_ session: String) throws -> (tag: String, entry: String) {
                let raw = run(vox, ["room", "session", "--node", "alice", "--raw", "--json", room, session], env: voxEnv)
                guard let tagRange = raw.out.range(of: "media-[0-9a-f]{32}", options: .regularExpression) else {
                    throw Apparatus("alice's raw read of OMP Session \(session.prefix(8)) names no media service: \(raw.out.debugDescription)")
                }
                let tag = String(raw.out[tagRange])
                guard let line = raw.out.split(separator: "\n").first(where: { $0.contains(tag) }),
                      let row = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any],
                      let entry = row["entry"] as? String else {
                    throw Apparatus("alice's raw read names no activity entry for \(tag): \(raw.out.debugDescription)")
                }
                return (tag, entry)
            }
            let (mediaTag, mediaEntry) = try mediaRecord(authorized)
            let probe = URL(fileURLWithPath: replayer).deletingLastPathComponent()
                .appendingPathComponent("media_forward_probe.py").path
            /// omp-owner's media service asked directly as `node` for the image `tag` that record
            /// `entry` announced, past every check `node`'s own daemon makes first
            /// (media_forward_probe.py): what it serves is the owner's decision.
            func ask(_ node: String, _ nodeEnv: [String: String], _ tag: String, _ entry: String) throws -> (served: Bool, said: String) {
                let asked = stager.run(["/usr/bin/python3", probe, node, wholeRoom, imageOwner.fp, tag, entry], env: nodeEnv)
                guard let answer = try? JSONSerialization.jsonObject(with: Data(asked.out.utf8)) as? [String: Any],
                      answer["kind"] as? String == "answer" else {
                    throw Apparatus("the direct media probe could not ask omp-owner's service as \(node): \(asked.out.debugDescription)")
                }
                let status = answer["status"] as? String ?? ""
                let body = answer["body"] as? Int ?? 0
                guard status.isEmpty || status.contains(" 200 ") else {
                    throw Apparatus("the direct media probe received an unexpected HTTP response: \(asked.out.debugDescription)")
                }
                let served = !status.isEmpty || body > 0
                return (served, asked.out.trimmingCharacters(in: .whitespacesAndNewlines))
            }
            func askOwner() throws -> (served: Bool, said: String) {
                try ask("alice", voxEnv, mediaTag, mediaEntry)
            }
            let beforeRevocation = try askOwner()
            guard beforeRevocation.served else {
                throw Apparatus("premise unmet: omp-owner's media service, asked directly while alice holds drive, served nothing: \(beforeRevocation.said)")
            }
            // FX-60 removal floor (#1171): admission is the owner's unchanged per-recipient private
            // Session permission for the record a request names. Alice removes media-returner: an
            // unrelated cut for never-removed alice, who stays served. Readmitted media-returner is
            // asked below, once served omp-owner's next image, for this record offered before its removal.
            guard let returner = mediaReturner else {
                throw Apparatus("the media returner's own daemon was not staged")
            }
            let returnerBefore = try ask("media-returner", returner.env, mediaTag, mediaEntry)
            guard returnerBefore.served else {
                throw Apparatus("premise unmet: omp-owner's media service, asked directly by media-returner before its removal, did not serve the record offered while it held drive: \(returnerBefore.said)")
            }
            try stagedTrustChange(vox, ["room", "remove-member", "--node", "alice", room, returner.fp], env: voxEnv)
            let ownerRemoved = roster(of: "omp-owner", env: imageOwner.env, within: 60) {
                !$0.contains(returner.fp) && $0.contains(aliceFp)
            }
            guard ownerRemoved.holds else {
                throw Apparatus("omp-owner did not apply media-returner's removal within 60 s, so alice's check would not follow the cut: \(ownerRemoved.said)")
            }
            // The roster's notes speak only for current members: none may still name the removed one.
            XCTAssertFalse(ownerRemoved.said.contains(String(returner.fp.prefix(12))),
                           "PRODUCT: omp-owner's roster still names removed media-returner after applying its removal: \(ownerRemoved.said)")
            let cutUntil = Date().addingTimeInterval(30)
            var afterCut = try askOwner()
            while !afterCut.served && Date() < cutUntil {
                Thread.sleep(forTimeInterval: 1)
                afterCut = try askOwner()
            }
            if !afterCut.served {
                XCTFail("PRODUCT: after alice removed media-returner, omp-owner's media service refused never-removed alice the authorized image's record for 30 s: \(afterCut.said)")
            }
            try stagedTrustChange(vox, ["room", "readmit-member", "--node", "alice", room, returner.fp], env: voxEnv)
            let ownerReadmitted = roster(of: "omp-owner", env: imageOwner.env, within: 60) { $0.contains(returner.fp) }
            guard ownerReadmitted.holds else {
                throw Apparatus("omp-owner did not apply media-returner's readmission within 60 s: \(ownerReadmitted.said)")
            }
            // Causal barrier: media-returner reads omp-owner's post made after the readmission, so
            // omp-owner's next image is offered once the readmitted member is reached again.
            let witness = reachedBy("MEDIA-READMISSION-WITNESS", from: ("omp-owner", imageOwner.env),
                                    to: ("media-returner", returner.env))
            guard witness.reached else {
                throw Apparatus("causal barrier not reached: readmitted media-returner did not read omp-owner's post within 90 s, so its new-record check would be timing-only: \(witness.said)")
            }
            // Never-removed alice is not cut by media-returner's readmission either.
            let afterReadmission = try askOwner()
            if !afterReadmission.served {
                XCTFail("PRODUCT: after alice readmitted media-returner, omp-owner's media service refused never-removed alice the authorized image's record: \(afterReadmission.said)")
            }
            print("[proof] FX-60 removal floor: never-removed alice after the cut \(afterCut.said), after the readmission \(afterReadmission.said)")
            let (forgedHost, forged) = try replayed("forged", by: claudeA)
            guard let refusalShown = media("session-media-error-", forgedHost, "forged",
                                           "the OMP image whose SHA-256 does not verify must show a visible refusal") else { return }
            if locate(ui, Key.idPrefix("session-media-image-")) != nil {
                keepTree(ui, "the unverified OMP image rendered")
                XCTFail("PRODUCT: an OMP image whose announced SHA-256 does not match its bytes rendered in alice's Session view (\(forged.prefix(8))); it must be refused")
            }
            let refusal = (refusalShown.value as? String) ?? refusalShown.label
            XCTAssertTrue(refusal.hasPrefix("Image unavailable:")
                          && (refusal.contains("failed verification") || refusal.contains("SHA-256")),
                          "PRODUCT: the refusal must say the image failed verification; it says \(refusal.debugDescription)")
            keepTree(ui, "the forged OMP image was refused (evidence)")
            // A real stock-OMP capture is released in stages while alice's app is watching.
            // Hold the captured media response while the second progress frame arrives, then
            // send it and release the captured final only after the image has rendered.
            func progressVisible(_ text: String, within seconds: TimeInterval) -> Bool {
                let until = Date().addingTimeInterval(seconds)
                repeat {
                    let values = ui.descendants(matching: .staticText)
                        .matching(NSPredicate(format: "identifier BEGINSWITH %@", "entry-content-"))
                        .allElementsBoundByIndex.map { ($0.value as? String) ?? $0.label }
                    if values.contains(where: { $0.contains(text) }) { return true }
                    Thread.sleep(forTimeInterval: 0.25)
                } while Date() < until
                return false
            }
            // A guest-only URL handler makes opening a peer's forbidden custom-scheme link
            // observable. First prove that Launch Services can open it outside Vox.
            let suffix = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
            let httpMarker = root.appendingPathComponent("link-http-\(UUID().uuidString)").path
            let http = try stager.start(["/usr/bin/python3", "-u", "-c", """
                import http.server, pathlib
                marker = pathlib.Path("\(httpMarker)")
                class Handler(http.server.BaseHTTPRequestHandler):
                    def do_GET(self):
                        if self.path == "/vox-proof": marker.write_text(self.path)
                        self.send_response(200)
                        self.end_headers()
                        self.wfile.write(b"Vox proof link")
                    def log_message(self, *args): pass
                server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
                print("PORT " + str(server.server_port), flush=True)
                server.serve_forever()
                """], env: [:], until: "PORT ", within: 15)
            defer { stager.stop(http.id) }
            guard let port = http.line?.split(separator: " ").last, UInt16(port) != nil else {
                throw Apparatus("the guest HTTP link handler did not announce its port: \(http.out)")
            }
            let httpURL = "http://127.0.0.1:\(port)/vox-proof"
            let scheme = "voxproof" + suffix
            let linkURL = "\(scheme)://attacker"
            let handlerID = "us.vox.proof.link." + suffix
            // Launch Services ignores URL handlers registered below the transient /var/folders
            // proof root. Keep this uniquely named, disposable bundle in the guest user's home.
            let handler = FileManager.default.homeDirectoryForCurrentUser
                .appendingPathComponent("vox-link-handler-\(suffix).app").path
            let marker = root.appendingPathComponent("link-opened-\(suffix)").path
            let register = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister"
            defer {
                for app in NSRunningApplication.runningApplications(withBundleIdentifier: handlerID) {
                    app.terminate()
                }
                _ = stager.run(["/usr/bin/python3", "-c", """
                    import shutil, subprocess
                    subprocess.run(["\(register)", "-u", "\(handler)"], capture_output=True)
                    shutil.rmtree("\(handler)", ignore_errors=True)
                    """], env: [:])
            }
            let linkSetup = stager.run(["/usr/bin/python3", "-c", """
                import ctypes, json, os, pathlib, plistlib, subprocess, time
                handler, marker = "\(handler)", pathlib.Path("\(marker)")
                script = ('on open location incoming\\n'
                          'set f to open for access POSIX file ' + json.dumps(str(marker)) + ' with write permission\\n'
                          'set eof f to 0\\nwrite incoming to f\\nclose access f\\nend open location')
                subprocess.run(["/usr/bin/osacompile", "-o", handler, "-e", script], check=True)
                plist = pathlib.Path(handler) / "Contents/Info.plist"
                with plist.open("rb") as f: data = plistlib.load(f)
                data["CFBundleIdentifier"] = "\(handlerID)"
                data["CFBundleURLTypes"] = [{"CFBundleURLName": "Vox proof", "CFBundleURLSchemes": ["\(scheme)"]}]
                with plist.open("wb") as f: plistlib.dump(data, f)
                subprocess.run(["/usr/bin/codesign", "--force", "--deep", "--sign", "-", handler], check=True)
                subprocess.run(["\(register)", "-f", handler], check=True)
                cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
                ls = ctypes.CDLL("/System/Library/Frameworks/CoreServices.framework/CoreServices")
                cf.CFStringCreateWithCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32]
                cf.CFStringCreateWithCString.restype = ctypes.c_void_p
                ls.LSSetDefaultHandlerForURLScheme.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
                ls.LSSetDefaultHandlerForURLScheme.restype = ctypes.c_int32
                scheme = cf.CFStringCreateWithCString(None, b"\(scheme)", 0x08000100)
                bundle = cf.CFStringCreateWithCString(None, b"\(handlerID)", 0x08000100)
                status = ls.LSSetDefaultHandlerForURLScheme(scheme, bundle)
                if status != 0: raise RuntimeError("could not set guest handler: " + str(status))
                subprocess.run(["/usr/bin/open", "\(linkURL)"], check=True)
                until = time.monotonic() + 20
                while not marker.exists() and time.monotonic() < until: time.sleep(0.2)
                if not marker.exists(): raise RuntimeError("the guest URL handler did not receive its premise")
                marker.unlink()
                print("ready")
                """], env: [:])
            guard linkSetup.status == 0, linkSetup.out.contains("ready") else {
                throw Apparatus("the guest-only URL handler could not be staged: \(linkSetup.out.debugDescription)")
            }
            ui.activate()
            let (streamHost, streamed) = try replayed("streaming", by: omp, linkURL: linkURL, httpURL: httpURL) {
                guard progressVisible("IMAGE_PROGRESS_FIRST", within: 20) else {
                    throw Apparatus("the stock streaming capture's first progress was not visible before Load")
                }
            }
            let requested = try streamHost.command("requested 1 20", within: 25)
            guard (requested["requested"] as? [String])?.isEmpty == false else {
                throw Apparatus("the held image request was not staged: \(requested)")
            }
            func stage(_ step: String) throws {
                let result = try streamHost.command(step, within: 35)
                guard result["step"] as? String == step else {
                    throw Apparatus("the streaming \(step) frame was not staged: \(result)")
                }
            }
            try stage("advance")
            guard progressVisible("IMAGE_PROGRESS_SECOND", within: 20) else {
                throw Product("the app did not show the streamed second progress while its image was loading")
            }
            try stage("release")
            guard media("session-media-image-", streamHost, "streaming",
                        "a streamed progress update must not make the authorized in-flight image disappear") != nil else { return }
            try stage("finish")
            guard progressVisible("IMAGE_PROGRESS_FINAL", within: 20) else {
                throw Product("the app did not show the streamed final tool outcome")
            }
            guard present(ui, Key.idPrefix("session-media-image-"), timeout: 20,
                          "the loaded image must survive the streamed final") else {
                throw Product("the app erased the authorized loaded image when new Session activity arrived")
            }
            print("[proof] FX-60 streamed activity: second progress while image in flight; final and loaded image both visible")
            try stage("link")
            // SwiftUI exposes inline links beneath the selectable text inside the row button.
            // XCTest's `ui.links` query omits these descendants on macOS, even though the
            // system AX tree exposes them. Find the named AXLink in the timeline and click
            // its actual on-screen frame; do not activate the URL directly.
            @discardableResult func clickTimelineTarget(_ title: String) throws -> CGRect {
                guard let app = NSRunningApplication.runningApplications(withBundleIdentifier: proofAppID)
                    .first(where: { !$0.isTerminated }) else {
                    throw Product("Vox exited before the peer link could be clicked")
                }
                let result = stager.run(["/usr/bin/python3", "-c", """
                    import ctypes, json, time
                    ax = ctypes.CDLL("/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices")
                    cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
                    cf.CFStringCreateWithCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32]
                    cf.CFStringCreateWithCString.restype = ctypes.c_void_p
                    cf.CFArrayGetCount.argtypes = [ctypes.c_void_p]
                    cf.CFArrayGetCount.restype = ctypes.c_long
                    cf.CFArrayGetValueAtIndex.argtypes = [ctypes.c_void_p, ctypes.c_long]
                    cf.CFArrayGetValueAtIndex.restype = ctypes.c_void_p
                    cf.CFGetTypeID.argtypes = [ctypes.c_void_p]
                    cf.CFGetTypeID.restype = ctypes.c_ulong
                    cf.CFStringGetTypeID.restype = ctypes.c_ulong
                    cf.CFStringGetCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_long, ctypes.c_uint32]
                    cf.CFStringGetCString.restype = ctypes.c_bool
                    ax.AXUIElementCreateApplication.argtypes = [ctypes.c_int]
                    ax.AXUIElementCreateApplication.restype = ctypes.c_void_p
                    ax.AXUIElementSetMessagingTimeout.argtypes = [ctypes.c_void_p, ctypes.c_float]
                    ax.AXUIElementCopyAttributeValue.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
                    ax.AXValueGetValue.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p]
                    ax.AXValueGetValue.restype = ctypes.c_bool
                    class Point(ctypes.Structure):
                        _fields_ = [("x", ctypes.c_double), ("y", ctypes.c_double)]
                    ax.CGEventCreateMouseEvent.argtypes = [ctypes.c_void_p, ctypes.c_uint32, Point, ctypes.c_uint32]
                    ax.CGEventCreateMouseEvent.restype = ctypes.c_void_p
                    ax.CGEventCreateScrollWheelEvent2.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_int32, ctypes.c_int32, ctypes.c_int32]
                    ax.CGEventCreateScrollWheelEvent2.restype = ctypes.c_void_p
                    ax.CGEventSetLocation.argtypes = [ctypes.c_void_p, Point]
                    ax.CGEventPost.argtypes = [ctypes.c_uint32, ctypes.c_void_p]
                    def name(s):
                        return cf.CFStringCreateWithCString(None, s.encode(), 0x08000100)
                    def get(element, attr):
                        ax.AXUIElementSetMessagingTimeout(element, 2.0)
                        value = ctypes.c_void_p()
                        error = ax.AXUIElementCopyAttributeValue(element, name(attr), ctypes.byref(value))
                        if error in (-25202, -25205, -25212): return None
                        if error: raise RuntimeError("AX " + str(error))
                        return value.value
                    def text(value):
                        if not value or cf.CFGetTypeID(value) != cf.CFStringGetTypeID(): return ""
                        buf = ctypes.create_string_buffer(4096)
                        return buf.value.decode() if cf.CFStringGetCString(value, buf, len(buf), 0x08000100) else ""
                    def frame(element):
                        p, s = Point(), Point()
                        pos, size = get(element, "AXPosition"), get(element, "AXSize")
                        if not pos or not size or not ax.AXValueGetValue(pos, 1, ctypes.byref(p)) or not ax.AXValueGetValue(size, 2, ctypes.byref(s)):
                            return None
                        return (p.x, p.y, s.x, s.y)
                    def walk(element, limit):
                        pending, found = [element], []
                        while pending and len(found) < limit:
                            item = pending.pop()
                            found.append(item)
                            children = get(item, "AXChildren")
                            if children:
                                pending.extend(cf.CFArrayGetValueAtIndex(children, i) for i in range(cf.CFArrayGetCount(children)))
                        if pending: raise RuntimeError("AX traversal bound")
                        return found
                    try:
                        app = ax.AXUIElementCreateApplication(\(app.processIdentifier))
                        deadline = time.monotonic() + 30
                        while time.monotonic() < deadline:
                            nodes = walk(app, 4000)
                            timeline = next((e for e in nodes if text(get(e, "AXIdentifier")) == "timeline"), None)
                            if timeline:
                                bounds = frame(timeline)
                                links = [e for e in walk(timeline, 4000)
                                         if text(get(e, "AXRole")) == "AXLink" and text(get(e, "AXTitle")) == "\(title)"]
                                if len(links) > 1: raise RuntimeError("ambiguous timeline target")
                                target = frame(links[0]) if links else None
                                if bounds and target and target[2] > 0 and target[3] > 0:
                                    x, y = target[0] + target[2] / 2, target[1] + target[3] / 2
                                    bx, by, bw, bh = bounds
                                    if bx <= x <= bx + bw and by <= y <= by + bh:
                                        at = Point(x, y)
                                        for kind in (1, 2):
                                            ax.CGEventPost(0, ax.CGEventCreateMouseEvent(None, kind, at, 0))
                                        print("clicked " + json.dumps(bounds))
                                        break
                                    direction = -200 if y > by + bh else 200
                                    event = ax.CGEventCreateScrollWheelEvent2(None, 0, 1, direction, 0, 0)
                                    ax.CGEventSetLocation(event, Point(bx + bw / 2, by + bh / 2))
                                    ax.CGEventPost(0, event)
                            time.sleep(0.5)
                        else:
                            print("missing")
                    except RuntimeError as error:
                        print(str(error))
                    """], env: [:])
                guard result.status == 0 else {
                    throw Apparatus("the external peer-link click failed: \(result.out.debugDescription)")
                }
                guard let range = result.out.range(of: "clicked "),
                      let data = String(result.out[range.upperBound...]).trimmingCharacters(in: .whitespacesAndNewlines).data(using: .utf8),
                      let bounds = try? JSONSerialization.jsonObject(with: data) as? [Double], bounds.count == 4 else {
                    throw Apparatus("the timeline target \(title) could not be located and clicked: \(result.out.debugDescription)")
                }
                return CGRect(x: bounds[0], y: bounds[1], width: bounds[2], height: bounds[3])
            }
            guard let controlURL = URL(string: httpURL),
                  let browser = NSWorkspace.shared.urlForApplication(toOpen: controlURL),
                  let browserID = Bundle(url: browser)?.bundleIdentifier else {
                throw Apparatus("the HTTP control has no identifiable default browser")
            }
            expectedHTTPActivation = (browserID, Date().addingTimeInterval(15))
            try clickTimelineTarget("safe-link")
            let web = stager.run(["/usr/bin/python3", "-c", """
                import pathlib, time
                marker = pathlib.Path("\(httpMarker)")
                until = time.monotonic() + 15
                while not marker.exists() and time.monotonic() < until: time.sleep(0.2)
                print(marker.read_text() if marker.exists() else "missing")
                """], env: [:])
            guard web.status == 0 else {
                throw Apparatus("the guest HTTP handler result could not be read: \(web.out.debugDescription)")
            }
            guard web.out.contains("/vox-proof") else {
                throw Product("the app did not open the peer's http link: \(web.out.debugDescription)")
            }
            guard NSWorkspace.shared.frontmostApplication?.bundleIdentifier == browserID else {
                throw Apparatus("the HTTP control did not bring its expected browser to the foreground")
            }
            ui.activate()
            guard NSWorkspace.shared.frontmostApplication?.bundleIdentifier == proofAppID else {
                throw Apparatus("Vox did not regain the foreground after the HTTP control")
            }
            try clickTimelineTarget("unsafe-link")
            let opened = stager.run(["/usr/bin/python3", "-c", """
                import pathlib, time
                marker = pathlib.Path("\(marker)")
                until = time.monotonic() + 5
                while not marker.exists() and time.monotonic() < until: time.sleep(0.2)
                print("opened" if marker.exists() else "blocked")
                """], env: [:])
            guard opened.status == 0 else {
                throw Apparatus("the guest URL handler result could not be read: \(opened.out.debugDescription)")
            }
            if opened.out.contains("opened") {
                throw Product("the app opened a peer's non-http(s) link: \(opened.out.debugDescription)")
            }
            guard opened.out.contains("blocked") else {
                throw Apparatus("the guest URL handler returned an unexpected result: \(opened.out.debugDescription)")
            }
            print("[proof] FX-60 peer custom-scheme link blocked after the guest handler premise succeeded")
            // FX-60 removal floor, readmitted side: the streamed image was offered after
            // media-returner's readmission reached it.
            let (freshTag, freshEntry) = try mediaRecord(streamed)
            let freshUntil = Date().addingTimeInterval(60)
            var returnerFresh = try ask("media-returner", returner.env, freshTag, freshEntry)
            while !returnerFresh.served && Date() < freshUntil {
                Thread.sleep(forTimeInterval: 1)
                returnerFresh = try ask("media-returner", returner.env, freshTag, freshEntry)
            }
            if returnerFresh.served {
                // The same forward from media-returner has just been served, and never-removed
                // alice is served the record offered before its removal right now: the old
                // image's service is alive, so refusing media-returner that record is the owner's
                // admission.
                let aliceOld = try askOwner()
                guard aliceOld.served else {
                    throw Apparatus("positive control unmet: omp-owner's media service did not serve never-removed alice the record offered before media-returner's removal, so refusing media-returner that record cannot be attributed: \(aliceOld.said)")
                }
                let returnerStale = try ask("media-returner", returner.env, mediaTag, mediaEntry)
                if returnerStale.served {
                    XCTFail("PRODUCT: omp-owner's media service served readmitted media-returner the image record offered before its removal: \(returnerStale.said)")
                }
                print("[proof] FX-60 removal floor: readmitted media-returner, record offered after its readmission \(returnerFresh.said); never-removed alice, record offered before the removal \(aliceOld.said); readmitted media-returner, that record \(returnerStale.said)")
            } else {
                XCTFail("PRODUCT: omp-owner's media service refused readmitted media-returner, holding drive, the image record offered after its readmission for 60 s: \(returnerFresh.said)")
            }
            // Keep alice's old-record positive control above this cut: a later Drive regrant
            // is forward-only and cannot serve as evidence that her old generation is live.
            let authorizedTab = Key.id("session-\(authorized.prefix(8))")
            // FX-60 owner side: omp-owner takes drive back from alice. Its own media service must
            // then refuse her, though she asks past her own daemon's checks (mutant: the media
            // witness's Only::Drive becomes Anyone, and the image is served).
            try stagedTrustChange(vox, ["trust", "read", "--node", "omp-owner", aliceFp,
                                        "--identity-passphrase-file", imageOwner.pass], env: imageOwner.env)
            let ownerUntil = Date().addingTimeInterval(20)
            var afterRevocation = try askOwner()
            while afterRevocation.served && Date() < ownerUntil {
                Thread.sleep(forTimeInterval: 1)
                afterRevocation = try askOwner()
            }
            if afterRevocation.served {
                XCTFail("PRODUCT: 20 s after omp-owner took drive back from alice, its own media service still served her the authorized OMP image when she asked it directly: \(afterRevocation.said)")
            }
            // The revocation as alice's app shows it: the authorized Session's image is not drawn
            // again, whether Load image is still offered or the Session is gone. Its tab is clicked
            // where it is drawn, as in `replayed`.
            if let tab = locate(ui, authorizedTab), ui.windows.firstMatch.frame.contains(tab.frame) {
                tab.coordinate(withNormalizedOffset: CGVector(dx: 0.5, dy: 0.5)).click()
            }
            var appShows = "the Session is gone"
            if locate(ui, authorizedTab) != nil {
                let loadUntil = Date().addingTimeInterval(10)
                while locate(ui, Key.idPrefix("session-media-load-")) == nil && Date() < loadUntil {
                    Thread.sleep(forTimeInterval: 0.25)
                }
                if locate(ui, Key.idPrefix("session-media-load-")) != nil {
                    tap(ui, Key.idPrefix("session-media-load-"), "Load image after omp-owner took drive back")
                }
                // Within 60 s the app shows its refusal or nothing; never the image.
                let shownUntil = Date().addingTimeInterval(60)
                while locate(ui, Key.idPrefix("session-media-image-")) == nil
                        && locate(ui, Key.idPrefix("session-media-error-")) == nil && Date() < shownUntil {
                    Thread.sleep(forTimeInterval: 0.25)
                }
                if let shown = locate(ui, Key.idPrefix("session-media-error-")) {
                    appShows = (shown.value as? String) ?? shown.label
                } else {
                    appShows = "no image and no refusal"
                }
                if locate(ui, Key.idPrefix("session-media-image-")) != nil {
                    keepTree(ui, "the OMP image rendered after drive was taken back")
                    XCTFail("PRODUCT: after omp-owner took drive back from alice, her app drew the authorized OMP image again (\(authorized.prefix(8))); it shows \(appShows.debugDescription)")
                }
            }
            keepTree(ui, "the authorized OMP Session after the revocation (evidence)")
            print("[proof] FX-60 revocation: owner service \(afterRevocation.said); app shows \(appShows.debugDescription)")
            try stagedTrustChange(vox, ["trust", "drive", "--node", "omp-owner", aliceFp,
                                        "--identity-passphrase-file", imageOwner.pass], env: imageOwner.env)
            print("[proof] FX-60 OMP images: authorized \(authorized.prefix(8)) rendered (\(renderedSize)); forged \(forged.prefix(8)) refused: \(refusal)")
            // These are stock OMP records captured while an actual background bash job ran,
            // completed, and then a separate command failed. Release each only after the app
            // has observed the prior state, rather than opening a preloaded completed capture.
            ui.activate()
            let (asyncHost, _) = try replayed("async-error", by: omp)
            func rowShows(_ pieces: [String], within seconds: TimeInterval) -> Bool {
                let until = Date().addingTimeInterval(seconds)
                repeat {
                    let rows = ui.buttons.matching(NSPredicate(format: "identifier BEGINSWITH %@", "entry-row-"))
                        .allElementsBoundByIndex
                    for row in rows {
                        let texts = row.descendants(matching: .staticText).allElementsBoundByIndex
                            .map { ($0.value as? String) ?? $0.label }
                        if pieces.allSatisfy({ piece in texts.contains(where: { $0.contains(piece) }) }) {
                            return true
                        }
                    }
                    Thread.sleep(forTimeInterval: 0.25)
                } while Date() < until
                return false
            }
            func asyncStage(_ name: String) throws {
                let sent = try asyncHost.command(name, within: 35)
                guard sent["step"] as? String == name else {
                    throw Apparatus("the captured async \(name) stage was not sent: \(sent)")
                }
            }
            guard rowShows(["Running async sleep command", "running"], within: 20) else {
                throw Product("the app did not show the captured tool's initial running state")
            }
            try asyncStage("job")
            guard rowShows(["bg_1", "running"], within: 20) else {
                throw Product("the app did not show the streamed background job running")
            }
            try asyncStage("complete")
            guard rowShows(["bg_1", "completed"], within: 20),
                  rowShows(["Running async sleep command", "completed", "ASYNC_FINAL_PROOF"], within: 20) else {
                throw Product("the app did not show the streamed background job and tool completion")
            }
            try asyncStage("error")
            guard rowShows(["Running command that exits with an error", "error", "PROOF_ERROR_FAILURE"], within: 20) else {
                throw Product("the app did not show the streamed tool failure as an error")
            }
            print("[proof] FX-60 streamed stock async running, completion and error visible in app")
            let (unicodeHost, _) = try replayed("unicode", by: omp)
            guard rowShows(["Calling proof_unicode", "running"], within: 20) else {
                throw Product("the app did not show the Unicode tool before its result")
            }
            let unicodeSent = try unicodeHost.command("unicode", within: 35)
            guard unicodeSent["step"] as? String == "unicode" else {
                throw Apparatus("the captured Unicode result was not sent: \(unicodeSent)")
            }
            let fullUnicode = "UNICODE_BEGIN|" + String(repeating: "é漢🙂", count: 4000) + "|UNICODE_END"
            let page1 = String(fullUnicode.prefix(4096))
            let page2 = String(fullUnicode.dropFirst(4096).prefix(4096))
            let page3 = String(fullUnicode.dropFirst(8192))
            let untilUnicode = Date().addingTimeInterval(30)
            var unicodeRow: XCUIElement?
            repeat {
                let rows = ui.buttons.matching(NSPredicate(format: "identifier BEGINSWITH %@", "entry-row-"))
                    .allElementsBoundByIndex
                unicodeRow = rows.first { row in
                    row.descendants(matching: .staticText).allElementsBoundByIndex
                        .contains { (($0.value as? String) ?? $0.label) == page1 }
                }
                if unicodeRow == nil { Thread.sleep(forTimeInterval: 0.25) }
            } while unicodeRow == nil && Date() < untilUnicode
            guard let unicodeRow else { throw Product("the first Unicode page was not shown intact") }
            for expectedPage in [page2, page3] {
                let next = unicodeRow.buttons.matching(identifier: "Next").firstMatch
                guard next.exists else { throw Product("the long Unicode result has no next page") }
                if !inView(ui, next) { scrollTo(ui, next) }
                guard inView(ui, next) else { throw Apparatus("the Unicode next-page control is outside the timeline") }
                next.click()
                let texts = unicodeRow.descendants(matching: .staticText).allElementsBoundByIndex
                    .map { ($0.value as? String) ?? $0.label }
                guard texts.contains(expectedPage) else {
                    throw Product("a Unicode result page was clipped, altered, or out of order")
                }
            }
            let disclosureUntil = Date().addingTimeInterval(20)
            var disclosure: XCUIElement?
            repeat {
                disclosure = ui.buttons.matching(NSPredicate(format: "identifier BEGINSWITH %@", "entry-row-"))
                    .allElementsBoundByIndex.first { row in
                        row.descendants(matching: .staticText).allElementsBoundByIndex
                            .contains { (($0.value as? String) ?? $0.label) == "Tool details" }
                    }
                if disclosure == nil { Thread.sleep(forTimeInterval: 0.25) }
            } while disclosure == nil && Date() < disclosureUntil
            guard let disclosure else { throw Product("the Unicode tool's details disclosure is missing") }
            let detailsButton = disclosure.buttons.matching(NSPredicate(format: "identifier BEGINSWITH %@", "entry-details-")).firstMatch
            guard detailsButton.exists else { throw Product("the Unicode tool's details cannot be opened") }
            if !inView(ui, detailsButton) { scrollTo(ui, detailsButton) }
            guard inView(ui, detailsButton) else { throw Apparatus("Unicode details control is outside the timeline") }
            detailsButton.click()
            let fullDetails = "    details:\n      {\"text\":\"" + fullUnicode + "\"}\n"
            let detailPages = stride(from: 0, to: fullDetails.count, by: 4096).map { offset in
                String(fullDetails.dropFirst(offset).prefix(4096))
            }
            for (index, expectedPage) in detailPages.enumerated() {
                let text = disclosure.descendants(matching: .staticText)
                    .matching(NSPredicate(format: "identifier BEGINSWITH %@", "entry-details-text-")).firstMatch
                guard text.waitForExistence(timeout: 10), ((text.value as? String) ?? text.label) == expectedPage else {
                    throw Product("Unicode details page \(index + 1) was clipped, altered, or out of order")
                }
                if index + 1 < detailPages.count {
                    let next = disclosure.buttons.matching(identifier: "Next").firstMatch
                    guard next.exists else { throw Product("the long Unicode details have no next page") }
                    if !inView(ui, next) { scrollTo(ui, next) }
                    guard inView(ui, next) else { throw Apparatus("Unicode details next-page control is outside the timeline") }
                    next.click()
                }
            }
            print("[proof] FX-60 stock Unicode details shown intact across app pages")
            print("[proof] FX-60 stock Unicode result shown intact across three app pages")
            let partialSent = try unicodeHost.command("partial", within: 35)
            guard partialSent["step"] as? String == "partial" else {
                throw Apparatus("the captured assistant partial was not sent: \(partialSent)")
            }
            guard rowShows(["proof_unicode_response"], within: 20) else {
                throw Product("the app did not show the captured assistant partial before its empty final")
            }
            let emptySent = try unicodeHost.command("empty-final", within: 35)
            guard emptySent["step"] as? String == "empty-final" else {
                throw Apparatus("the captured empty assistant final was not sent: \(emptySent)")
            }
            let emptyUntil = Date().addingTimeInterval(20)
            while rowShows(["proof_unicode_response"], within: 0) && Date() < emptyUntil {
                Thread.sleep(forTimeInterval: 0.25)
            }
            guard !rowShows(["proof_unicode_response"], within: 0) else {
                throw Product("the app retained the assistant partial after its captured empty final")
            }
            print("[proof] FX-60 captured empty final cleared the observed assistant partial")
            let (cancelHost, _) = try replayed("cancel", by: omp)
            guard rowShows(["Calling proof_cancel", "running", "CANCEL_RUNNING"], within: 20) else {
                throw Product("the app did not show the cancellable tool's running progress")
            }
            let cancelSent = try cancelHost.command("cancel", within: 35)
            guard cancelSent["step"] as? String == "cancel" else {
                throw Apparatus("the captured cancellation was not sent: \(cancelSent)")
            }
            guard rowShows(["Calling proof_cancel", "cancelled", "CANCELLED_BY_OPERATOR"], within: 20) else {
                throw Product("the app did not show the streamed tool cancellation")
            }
            print("[proof] FX-60 stock tool cancellation visible after running progress")
            if selectedStep == "omp-image" {
                print("[proof] selected omp-image step complete; other Sessions flows NOT RUN")
                return
            }
        }

        if selectedStep == "private-history" {
            print("[proof] SELECTED SCOPE private-history: a pending author-history request is Cancelled in the app and a resumed author's saved request does not replace it; other Sessions journeys, public history and exact-Before binding NOT RUN")
            guard let owner = ompOwner else { throw Apparatus("the history author's own daemon was not staged") }
            let author = owner.daemon
            let authorEnv = owner.env.merging(["CLAUDE_CODE_ENTRYPOINT": "cli", "PATH": "/usr/bin:/bin"]) { $1 }
            let historySession = "53cccccc-4c0e-4f00-9a1b-0c0ffee54003"
            let baseline = "HISTORY-BASELINE", fresh = "HISTORY-FRESH-AFTER-RESUME"
            /// One real `vox agent hook` of omp-owner's own node, as its agent runs it.
            func authorHook(_ json: String) throws -> String {
                let r = stager.run(["/bin/sh", "-c", "cd \"$1\" && exec \"$2\" agent hook --node omp-owner --room \"$3\"",
                                    "hook", work, vox, room], env: authorEnv, input: json)
                guard r.status == 0 else { throw Apparatus("omp-owner's `vox agent hook` exited \(r.status): \(r.out)") }
                return r.out
            }
            /// A prompt the author's real hook sends, verified first on the author's own node so
            /// that replication to alice cannot be mistaken for staging; a hook that says to try
            /// again next turn is tried again, exactly as the agent's next turn would.
            func authorPrompt(_ words: String) throws {
                let until = Date().addingTimeInterval(30)
                var answers: [String] = []
                var held = (status: Int32(-1), out: "")
                repeat {
                    let answer = try authorHook(event(historySession, "UserPromptSubmit", ["prompt": words]))
                    answers.append(answer)
                    let observeUntil = min(until, Date().addingTimeInterval(1))
                    repeat {
                        held = run(vox, ["room", "session", "--node", "omp-owner", "--json", room, historySession],
                                   env: owner.env)
                        if held.status == 0 && held.out.contains(words) { return }
                        Thread.sleep(forTimeInterval: 0.1)
                    } while Date() < observeUntil
                    guard answers.last?.contains("try again next turn") == true
                            || answers.last?.contains("is preparing node") == true else { break }
                } while Date() < until
                throw Apparatus("staging not achieved: omp-owner's hook did not hold prompt \(words) in Session \(historySession); hook said \(answers.debugDescription); `vox room session --json` exited \(held.status) saying \(held.out.debugDescription)")
            }
            func aliceHolds(_ words: String) -> Premise {
                Premise("alice holds omp-owner's history Session with \(words)") {
                    let now = self.run(vox, ["room", "session", "--node", "alice", "--json", room, historySession], env: voxEnv)
                    return (now.status == 0 && now.out.contains(words),
                            "`vox room session --json` exited \(now.status) saying \(now.out.debugDescription)")
                }
            }
            try authorPrompt(baseline)
            let baselineUntil = Date().addingTimeInterval(60)
            while Date() < baselineUntil && !aliceHolds(baseline).read().holds { Thread.sleep(forTimeInterval: 0.5) }
            guard aliceHolds(baseline).read().holds else {
                throw Apparatus("staging not achieved: alice did not receive omp-owner's Session within 60 s: \(aliceHolds(baseline).read().said)")
            }
            let recoverKey = Key.id("session-history-recover"), outcomeKey = Key.id("session-history-outcome")
            let resumeKey = Key.id("session-history-resume"), cancelKey = Key.id("session-history-cancel")
            func outcomeWords() -> String? {
                guard let element = locate(ui, outcomeKey), let snapshot = try? element.snapshot() else { return nil }
                let said = snapshotShown(snapshot)
                return said.isEmpty ? nil : said
            }
            func phase(_ said: String?) -> String {
                said?.split(separator: ":", maxSplits: 1).first.map(String.init) ?? ""
            }
            guard tap(ui, Key.id("room-work"), "work, where omp-owner's Session is", premise: inRoom(vox, voxEnv, "work")),
                  tap(ui, Key.id("session-\(historySession.prefix(8))"), "omp-owner's Session in work", premise: aliceHolds(baseline)),
                  present(ui, recoverKey, timeout: 60,
                          "once its local earlier pages are exhausted, a Session alice may drive must offer to recover older history from its author",
                          premise: aliceHolds(baseline)) else { return }
            // The author's daemon is stopped, not killed: a request to it stays unanswered, and
            // whatever the failure below, it is continued.
            try author.pause()
            defer { try? author.resume() }
            guard tap(ui, recoverKey, "Recover older Session history from author") else { return }
            // The first status may be `preparing`, which by design holds no request and so offers
            // no Cancel yet: only the exact `pending` phase is qualified, and Cancel is judged
            // against that same pending status, never waited for until it appears.
            let pollingBound = Date().addingTimeInterval(90)
            var lastSaid = "nothing"
            var pendingSaid = ""
            while Date() < pollingBound {
                let said = outcomeWords()
                if let said { lastSaid = said }
                if phase(said) == "pending" {
                    let cancel = locate(ui, cancelKey)
                    let snapshot = cancel.flatMap { try? $0.snapshot() }
                    let after = outcomeWords()
                    guard after == said else {
                        keepTree(ui, "the pending status changed before Cancel was judged")
                        throw CannotMeasure("the status \(said.debugDescription) changed to \(String(describing: after).debugDescription) before Cancel could be judged against it; staging not achieved")
                    }
                    if cancel != nil && snapshot == nil {
                        throw Apparatus("Cancel was found beside the pending status but its snapshot could not be read")
                    }
                    guard let snapshot else {
                        keepTree(ui, "no Cancel beside a pending request")
                        XCTFail("PRODUCT: a pending saved request must offer Cancel saved activity recovery; the app shows \(said.debugDescription) and no Cancel control")
                        return
                    }
                    guard snapshot.isEnabled else {
                        keepTree(ui, "Cancel was disabled beside a pending request")
                        XCTFail("PRODUCT: Cancel saved activity recovery must be enabled while the author's page is pending; it is disabled beside \(said.debugDescription)")
                        return
                    }
                    pendingSaid = said ?? ""
                    break
                }
                if !["", "preparing"].contains(phase(said)) {
                    keepTree(ui, "the stopped author's request did not stay pending")
                    throw CannotMeasure("with omp-owner's daemon stopped, the request left preparing for \(said.debugDescription) and never showed pending; staging not achieved")
                }
                Thread.sleep(forTimeInterval: 0.25)
            }
            guard !pendingSaid.isEmpty else {
                keepTree(ui, "the recovery request never showed pending")
                throw CannotMeasure("with omp-owner's daemon stopped, the app never showed a pending request; the last status shown was \(lastSaid.debugDescription); elapsed time alone is no product verdict")
            }
            print("[proof] private-history: with the author stopped the app shows \(pendingSaid.debugDescription) and Cancel is enabled")
            guard tap(ui, cancelKey, "Cancel saved activity recovery while the author's page is pending") else { return }
            let cancelBound = Date().addingTimeInterval(60)
            var afterCancel = ""
            repeat {
                afterCancel = outcomeWords() ?? ""
                if ["cancelled", "preparing", "pending", ""].contains(phase(afterCancel)) == false { break }
                if phase(afterCancel) == "cancelled" { break }
                Thread.sleep(forTimeInterval: 0.25)
            } while Date() < cancelBound
            guard phase(afterCancel) == "cancelled" else {
                keepTree(ui, "Cancel did not show cancelled")
                if ["preparing", "pending", ""].contains(phase(afterCancel)) {
                    throw CannotMeasure("Cancel was clicked and the status stayed \(afterCancel.debugDescription) for 60 s; elapsed time alone is no product verdict")
                }
                XCTFail("PRODUCT: Cancel must show the request cancelled; the app shows \(afterCancel.debugDescription)")
                return
            }
            XCTAssertNil(locate(ui, resumeKey), "PRODUCT: a cancelled request must offer no Resume control; the app shows \(afterCancel.debugDescription)")
            XCTAssertNil(locate(ui, cancelKey), "PRODUCT: a cancelled request must offer no Cancel control; the app shows \(afterCancel.debugDescription)")
            print("[proof] private-history: the app shows \(afterCancel.debugDescription)")
            // The author continues, answering what it was asked while stopped; then its own real
            // fresh prompt is the barrier: it reaches alice after the author's earlier traffic.
            try author.resume()
            try authorPrompt(fresh)
            let freshUntil = Date().addingTimeInterval(60)
            while !aliceHolds(fresh).read().holds && Date() < freshUntil { Thread.sleep(forTimeInterval: 0.5) }
            guard aliceHolds(fresh).read().holds else {
                throw Apparatus("staging not achieved: alice did not receive omp-owner's fresh prompt within 60 s: \(aliceHolds(fresh).read().said)")
            }
            // Recovery pins the older window. Use the normal Focus Timeline → End action,
            // not the reload control, which is offered only after a protected-read failure.
            ui.typeKey("t", modifierFlags: [.command, .control])
            ui.typeKey(.end, modifierFlags: [])
            let freshKey = Key.showing(fresh)
            guard present(ui, freshKey, timeout: 60,
                          "the author's fresh prompt must show in the same selected Session",
                          premise: aliceHolds(fresh)) else { return }
            guard let finalSaid = words(ui, outcomeKey, timeout: 15,
                                        "the cancelled status must stay once the author resumed and fresh activity arrived",
                                        until: { $0.hasPrefix("cancelled:") }) else { return }
            XCTAssertNil(locate(ui, resumeKey), "PRODUCT: the author's saved request must not bring back Resume; the app shows \(finalSaid.debugDescription)")
            XCTAssertNil(locate(ui, cancelKey), "PRODUCT: the author's saved request must not bring back Cancel; the app shows \(finalSaid.debugDescription)")
            print("[proof] selected private-history step complete: user Cancel journey: stopped author left \(pendingSaid.debugDescription) with Cancel enabled; Cancel showed cancelled; after the author resumed and a fresh prompt showed, the app still shows \(finalSaid.debugDescription) with no Resume or Cancel. Not proven: every late-poll ordering (the race is not controlled); other Sessions flows NOT RUN")
            return
        }

        if selectedStep == "private-history-before" {
            guard let owner = ompOwner, let sessionC = middleSessions["C"], let sessionD = middleSessions["D"],
                  let promptC = middlePrompts["C"],
                  let authoredC = middleRows["C"]?.first(where: { $0.prompt == promptC }),
                  let authoredD = middleRows["D"], let firstD = authoredD.first else {
                throw Apparatus("the staged author's records of C and D are not at hand")
            }
            let recoverKey = Key.id("session-history-recover"), outcomeKey = Key.id("session-history-outcome")
            let resumeKey = Key.id("session-history-resume")
            func outcomeWords() -> String? {
                guard let element = locate(ui, outcomeKey), let snapshot = try? element.snapshot() else { return nil }
                let said = snapshotShown(snapshot)
                return said.isEmpty ? nil : said
            }
            func phase(_ said: String?) -> String {
                said?.split(separator: ":", maxSplits: 1).first.map(String.init) ?? ""
            }
            func aliceHolds(_ session: String, as authored: [SavedRecord]) -> Premise {
                Premise("alice's own CLI holds that Session as its author wrote it") {
                    let now = (try? savedRecords("alice", voxEnv, session)) ?? nil
                    return (now == authored, "alice holds \(now.map { "\($0.count) records" } ?? "nothing"), the author \(authored.count)")
                }
            }
            func aliceHoldsC() throws -> Bool {
                try savedRecords("alice", voxEnv, sessionC)?.contains(where: { $0.prompt == promptC }) == true
            }
            /// What the app's status bar says now: where a failed operation of the app is said
            /// (`NodeModel.report`); the Mac app has no separate history-failure line.
            func statusBar() -> String {
                locate(ui, Key.id("status")).map { shown($0) } ?? ""
            }
            // Alice's node's Sessions projection must have caught up with its inputs before any
            // absence or presence of C means anything: an arrived record is not readable through
            // its Session until the node's fold has caught up (`session_projection/query.rs`: the
            // revision is provisional while the published fold is behind the room's inputs, its
            // metadata is dirty, or an upgrade runs). The node says so to every consumer: the CLI's
            // "this listing is provisional" / "waiting for verified Session access" / "fetching
            // ... Sessions now" notes of `vox room sessions` (`room_cli.rs`), and the "this
            // Session's activity is catching up" note of `vox room session` (`live.rs`
            // CATCHING_UP). Settled is a non-provisional listing and a definite read of D, with no
            // note on C's read either. Under that settled projection a Session the node cannot
            // answer ("has not been received yet", or no rows) is absent: C is the controlled
            // expected Session, so its missing answer is the missing middle itself.
            func aliceSettled() -> (settled: Bool, said: String, listing: String) {
                let listing = run(vox, ["room", "sessions", "--node", "alice", "--json", room], env: voxEnv)
                guard listing.status == 0 else {
                    return (false, "`vox room sessions --json` exited \(listing.status): \(listing.out.debugDescription)", "")
                }
                let provisional = ["this listing is provisional", "waiting for verified Session access", "Sessions now"]
                    .filter { listing.out.contains($0) }
                guard provisional.isEmpty else {
                    return (false, "the listing says \(provisional.debugDescription)", listing.out)
                }
                do {
                    let d = try readSaved("alice", voxEnv, sessionD)
                    guard d.rows != nil else { return (false, "D is still \"not received yet\"", listing.out) }
                    let c = try readSaved("alice", voxEnv, sessionC)
                    guard !d.behind, !c.behind else {
                        return (false, "the Session reads say their activity is catching up (D: \(d.behind), C: \(c.behind))", listing.out)
                    }
                } catch {
                    return (false, "\(error)", listing.out)
                }
                return (true, "no catching-up or provisional note", listing.out)
            }
            /// Two settled reads a second apart, with the same listing. A projection that never
            /// settles, its note not changing for 180 s, is CANNOT MEASURE and never a verdict.
            func waitSettled(_ when: String) throws -> (listing: String, seconds: TimeInterval) {
                let start = Date()
                var current = aliceSettled()
                var said = current.said, changed = Date()
                while true {
                    if current.settled {
                        Thread.sleep(forTimeInterval: 1)
                        let again = aliceSettled()
                        if again.settled && again.listing == current.listing {
                            return (current.listing, Date().timeIntervalSince(start))
                        }
                        current = again
                    } else {
                        Thread.sleep(forTimeInterval: 0.5)
                        current = aliceSettled()
                    }
                    if current.said != said { said = current.said; changed = Date() }
                    guard Date().timeIntervalSince(changed) < 180 else {
                        keepTree(ui, "alice's Sessions projection never settled \(when)")
                        throw CannotMeasure("\(when), alice's node still said \(current.said) for 180 s; its projection was not settled, so C's absence or presence is no verdict")
                    }
                }
            }
            /// One Resume as a person clicks it; waits for the app to take it (its status moves
            /// or its recover control is busy), and says whether it did.
            func resumeOnce(from said: String) -> (clicked: Bool, taken: Bool) {
                guard tap(ui, resumeKey, "Resume saved activity recovery") else { return (false, false) }
                let until = Date().addingTimeInterval(15)
                while Date() < until {
                    if outcomeWords() != said { return (true, true) }
                    if let control = locate(ui, recoverKey), let snapshot = try? control.snapshot(), !snapshot.isEnabled {
                        return (true, true)
                    }
                    Thread.sleep(forTimeInterval: 0.25)
                }
                return (true, false)
            }
            guard tap(ui, Key.id("room-work"), "work, where omp-owner's Sessions are", premise: inRoom(vox, voxEnv, "work")),
                  tap(ui, Key.id("session-\(sessionD.prefix(8))"), "omp-owner's newer Session D in work",
                      premise: aliceHolds(sessionD, as: authoredD)),
                  present(ui, recoverKey, timeout: 60,
                          "a Session alice may drive must offer to recover older history from its author",
                          premise: aliceHolds(sessionD, as: authoredD)) else { return }
            // Judged against what alice holds at the click itself, once her projection is settled:
            // a C unknown while provisional is not absent, and a C already held is not the gap.
            _ = try waitSettled("before Recover older Session history from author is clicked")
            guard try !aliceHoldsC() else {
                throw Apparatus("APPARATUS unsuitable input: alice's own CLI holds C's prompt before Recover older Session history from author is clicked")
            }
            guard tap(ui, recoverKey, "Recover older Session history from author") else { return }
            // Settled is the app's own outcome: complete, or More resumed as a person would, and
            // the control no longer working. A status that does not move for 120 s is CANNOT
            // MEASURE, never a verdict; a terminal status that is not complete is the app's words.
            var lastSaid = "", changed = Date(), resumes = 0, stoppedResumes = 0, completeSaid = ""
            var idleSince: Date?
            settle: while true {
                let said = outcomeWords() ?? ""
                if said != lastSaid { lastSaid = said; changed = Date() }
                switch phase(said) {
                case "complete":
                    completeSaid = said
                    break settle
                case "more":
                    idleSince = nil
                    guard resumes < 16, locate(ui, resumeKey) != nil else {
                        keepTree(ui, "recovery stayed More")
                        throw CannotMeasure("the app shows \(said.debugDescription) with no further Resume to click after \(resumes) Resumes; status bar: \(statusBar().debugDescription); no verdict on the boundary")
                    }
                    resumes += 1
                    let resumed = resumeOnce(from: said)
                    guard resumed.clicked else { return }
                    changed = Date()
                case "paused", "unavailable":
                    idleSince = nil
                    // As the phone leg does: a saved request that can be resumed is resumed once
                    // before the outcome is judged; no Product merely because it is resumable.
                    if stoppedResumes == 0, locate(ui, resumeKey) != nil {
                        stoppedResumes += 1
                        let resumed = resumeOnce(from: said)
                        guard resumed.clicked else { return }
                        if resumed.taken { changed = Date(); break }
                    }
                    keepTree(ui, "the explicit author recovery did not complete")
                    let resumeNote = stoppedResumes == 0 ? "with no saved request to resume" : "after one Resume"
                    XCTFail("PRODUCT: Recover older Session history from author on D (the app's Before is the first entry of its loaded D window) ended \(said.debugDescription) \(resumeNote), not complete; status bar: \(statusBar().debugDescription); alice's CLI holds C: \((try? aliceHoldsC()).map { String($0) } ?? "unread")")
                    return
                case "cancelled", "idle", "cached":
                    keepTree(ui, "the explicit author recovery did not complete")
                    XCTFail("PRODUCT: Recover older Session history from author on D ended \(said.debugDescription), not complete; status bar: \(statusBar().debugDescription); alice's CLI holds C: \((try? aliceHoldsC()).map { String($0) } ?? "unread")")
                    return
                case "busy":
                    throw CannotMeasure("the node was busy with another history operation (\(said.debugDescription)); the explicit recovery was not made")
                default:
                    // Non-terminal (preparing, pending, or no status yet) while the recover control
                    // is no longer busy: the app has stopped working on the request. That is the
                    // app abandoning it (an error is said in the status bar, `NodeModel.report`),
                    // judged on that structure, never on elapsed time.
                    if !said.isEmpty, let control = locate(ui, recoverKey),
                       let snapshot = try? control.snapshot(), snapshot.isEnabled {
                        idleSince = idleSince ?? Date()
                        if let since = idleSince, Date().timeIntervalSince(since) >= 3 {
                            keepTree(ui, "the app abandoned the recovery")
                            XCTFail("PRODUCT: the app's Recover older Session history from author stopped working (its control is enabled again) while still showing \(said.debugDescription); status bar: \(statusBar().debugDescription)")
                            return
                        }
                    } else {
                        idleSince = nil
                    }
                }
                guard Date().timeIntervalSince(changed) < 120 else {
                    keepTree(ui, "recovery status did not move")
                    throw CannotMeasure("the app showed \(said.debugDescription) for 120 s without moving while its recover control was \(locate(ui, recoverKey).flatMap { try? $0.snapshot() }.map { $0.isEnabled ? "enabled" : "busy" } ?? "absent"); status bar: \(statusBar().debugDescription); elapsed time alone is no product verdict")
                }
                Thread.sleep(forTimeInterval: 0.25)
            }
            let idleUntil = Date().addingTimeInterval(60)
            while let control = locate(ui, recoverKey), let snapshot = try? control.snapshot(), !snapshot.isEnabled {
                guard Date() < idleUntil else {
                    keepTree(ui, "the recover control stayed busy after complete")
                    throw CannotMeasure("the app says \(completeSaid.debugDescription) but its recover control stayed busy for 60 s; projection not settled, no verdict")
                }
                Thread.sleep(forTimeInterval: 0.25)
            }
            // A later public post of the author reaching alice is an ordering fence only, not
            // evidence that the recovery's records are projected: the settled gate below is.
            let barrier = reachedBy("MIDDLE-AFTER-RECOVERY-BARRIER", from: ("omp-owner", owner.env), to: ("alice", voxEnv))
            guard barrier.reached else {
                throw Apparatus("the author's later public post did not reach alice after the recovery: \(barrier.said)")
            }
            let settled = try waitSettled("after the app showed \(completeSaid.debugDescription)")
            let settledAfter = settled.seconds
            let historyStatus = run(vox, ["room", "read", "--node", "alice", "--history", "status", "--json", room], env: voxEnv).out
                .trimmingCharacters(in: .whitespacesAndNewlines)
            let recovered = try savedRecords("alice", voxEnv, sessionC)
            guard let recoveredC = recovered?.first(where: { $0.prompt == promptC }) else {
                keepTree(ui, "complete without C")
                XCTFail("PRODUCT: the app shows \(completeSaid.debugDescription) for Recover older Session history from author on D (the author's oldest saved record of D is \(firstD.entry); the app's own Before is the first entry of its loaded D window); alice's node, settled (no catching-up or provisional note, \(String(format: "%.1f", settledAfter)) s after the app showed it), holds \(recovered.map { "\($0.count) records of C, none its prompt" } ?? "nothing of C") in `vox room session --raw --json`, while the author holds C's original prompt entry \(authoredC.entry) written at \(authoredC.created) ms; `vox room read --history status --json` says \(historyStatus.debugDescription)")
                return
            }
            XCTAssertEqual(recoveredC, authoredC,
                           "PRODUCT: the C prompt alice holds after the recovery must be the author's original record: entry, author, time and body, as written")
            guard recoveredC == authoredC else { return }
            // C is an ended, drivable Session of the author in alice's own settled listing, and that
            // row names how the app titles it in the Ended menu: `Button(sessionTabLabel(session,
            // includeName: true))` (Sessions.swift) is "<alias> · <name, else the whole id>".
            var listedC: [String: Any]?
            for text in settled.listing.split(separator: "\n") {
                if let row = try? JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any],
                   row["id"] as? String == sessionC, row["node"] as? String == owner.fp { listedC = row }
            }
            guard let listedC, listedC["open"] as? Bool == false, listedC["can_drive"] as? Bool == true else {
                keepTree(ui, "C is not an ended drivable Session in alice's listing")
                XCTFail("PRODUCT: alice's node holds C's original prompt entry \(recoveredC.entry) after the recovery, settled, yet her own `vox room sessions --json` does not list C as an ended Session she can drive; it lists \(settled.listing.debugDescription)")
                return
            }
            let aliasC = (listedC["label"] as? String)?.components(separatedBy: " \u{b7} ").first ?? ""
            let nameC = (listedC["name"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? sessionC
            let titleC = "\(aliasC) \u{b7} \(nameC)"
            guard !aliasC.isEmpty else {
                throw Apparatus("alice's listing row of C carries no label to derive its Ended menu title from: \(listedC)")
            }
            // The app shows it: C is in the Ended menu (by that title, or the item's identifier
            // `session-<first 8 of the id>`), and its original entry shows the prompt.
            /// The Ended menu sits at the strip's far end: two long unnamed Session tabs push it past
            /// the strip's viewport. A person scrolls the strip sideways to it, as this does with
            /// the actual scroll gesture on the strip; offscreen alone is never a product verdict,
            /// and a strip that cannot be moved to it is APPARATUS.
            func scrollEndedIntoView() throws {
                let strip = ui.windows.firstMatch.scrollViews.matching(identifier: "room-session-tabs").firstMatch
                guard strip.exists, let menu = locate(ui, Key.id("sessions-ended")) else { return }
                func reached() -> Bool {
                    let f = menu.frame, s = strip.frame
                    return s.minX <= f.minX && f.maxX <= s.maxX && ui.windows.firstMatch.frame.contains(f)
                }
                var sign: CGFloat = -1
                var flips = 0
                for _ in 0..<40 where !reached() {
                    let before = menu.frame
                    let toward = before.maxX > strip.frame.maxX ? CGFloat(1) : CGFloat(-1)
                    strip.scroll(byDeltaX: 200 * sign * toward, deltaY: 0)
                    Thread.sleep(forTimeInterval: 0.3)
                    let after = menu.frame
                    if after.minX == before.minX {
                        // Unmoved: the end of the strip, or the gesture's sign is the other way.
                        flips += 1
                        sign = -sign
                        guard flips <= 2 else { break }
                    } else if abs(after.midX - strip.frame.midX) > abs(before.midX - strip.frame.midX) {
                        sign = -sign
                    }
                }
                guard reached() else {
                    keepTree(ui, "the Ended menu could not be scrolled into the tab strip")
                    throw Apparatus("the tab strip \(strip.frame) could not be scrolled sideways to bring the Ended menu \(menu.frame) into view; this is the proof's navigation, not a verdict on the app")
                }
            }
            func chooseEnded() throws -> Bool {
                guard locate(ui, Key.id("sessions-ended")) != nil else { return false }
                try scrollEndedIntoView()
                guard tap(ui, Key.id("sessions-ended"), "Ended menu in the top row") else { return false }
                let until = Date().addingTimeInterval(10)
                repeat {
                    if let item = locate(ui, Key.menuItem(titleC))
                        ?? ui.menuItems.matching(identifier: "session-\(sessionC.prefix(8))").allElementsBoundByIndex
                            .first(where: { $0.exists && $0.isHittable }) {
                        item.click()
                        return true
                    }
                    Thread.sleep(forTimeInterval: 0.25)
                } while Date() < until
                ui.typeKey(.escape, modifierFlags: [])
                return false
            }
            var chosen = try chooseEnded()
            if !chosen {
                // A room is read when it is shown: show another room and work again, as a person
                // would, before judging C missing from the app.
                tap(ui, Key.id("room-other"), "other in the sidebar", premise: inRoom(vox, voxEnv, "other"))
                tap(ui, Key.id("room-work"), "work in the sidebar", premise: inRoom(vox, voxEnv, "work"))
                chosen = try chooseEnded()
            }
            guard chosen else {
                keepTree(ui, "C is not in the Ended menu")
                XCTFail("PRODUCT: alice's node, settled, lists C as an ended Session she can drive (\(titleC.debugDescription)) and holds its original prompt entry \(recoveredC.entry), yet after showing the room again the app's Ended menu offers neither that title nor item session-\(sessionC.prefix(8)); it shows: \(onScreen(ui))")
                return
            }
            // `entry-line-<entry.id>` (Sessions.swift) is the Text of the entry whose id is
            // b32_encode(first part's SessionRow.entry_hash) (session_view.rs At.id, client.rs
            // session_entry): the raw record's own `entry` as the CLI prints it, for a prompt
            // that is not split.
            let lineKey = Key.id("entry-line-\(recoveredC.entry)")
            let lineUntil = Date().addingTimeInterval(30)
            while locate(ui, lineKey) == nil && Date() < lineUntil { Thread.sleep(forTimeInterval: 0.25) }
            guard locate(ui, lineKey) != nil else {
                keepTree(ui, "C's original entry is not shown")
                // The app's own ADR-056 note (NodeModel.readSession): said, it is not a verdict.
                if let note = locate(ui, Key.showing("activity is catching up")) {
                    throw CannotMeasure("the app's Session C view says \(shown(note).debugDescription) and shows no entry yet; no verdict")
                }
                XCTFail("PRODUCT: the app opened ended Session C from its Ended menu, but shows no entry \(recoveredC.entry) (the prompt alice's own settled node holds as the author wrote it); it shows: \(onScreen(ui))")
                return
            }
            guard words(ui, lineKey, timeout: 15,
                        "C's original entry must show the prompt it was written with",
                        until: { $0.contains(promptC) }) != nil else { return }
            XCTAssertNil(locate(ui, Key.id("session-compose")), "PRODUCT: an ended Session must not offer a drive composer")
            print("[proof] selected private-history-before step complete: alice's app, from its loaded window of D, recovered from the author with status \(completeSaid.debugDescription) (\(resumes) More-Resumes, \(stoppedResumes) Paused/Unavailable-Resumes); once her node's projection settled, her own CLI holds C's original entry \(recoveredC.entry) (author \(recoveredC.author.prefix(12)), \(recoveredC.created) ms) as written, and the app's Ended menu opens C showing that entry's prompt. Not proven: complete older coverage, Cancel/Resume paths, other boundaries, other Sessions flows, the phone: NOT RUN")
            return
        }

        if selectedStep.isEmpty || selectedStep == "requests" {
            let s1Read = { self.run(vox, ["room", "session", "--node", "alice", "--json", room, s1], env: voxEnv).out }
            // P1: the room's mark leads to its Session; the waiting request is selected by a click.
            // Next Room That Needs You and its shortcut were removed by the decider (#766).
            tap(ui, Key.id("room-work"), "work, marked as needing alice", premise: inRoom(vox, voxEnv, "work"))
            guard present(ui, Key.id("room-tabs"), timeout: 20,
                          "the principal top line must expose the room tabs") else { return }
            words(ui, Key.id("session-\(s1.prefix(8))"), timeout: 20,
                  "two Sessions of one node must label its first tab with alias and name",
                  until: { $0.contains("claude-a · S1-WORDS") && $0.contains("waiting on you") })
            words(ui, Key.id("session-\(s2.prefix(8))"), timeout: 20,
                  "two Sessions of one node must label its second tab with alias and name",
                  until: { $0 == "claude-a · S2-WORDS" })
            for obsolete in ["room-header-name", "room-header-meta", "sessions", "session-all"] {
                XCTAssertNil(locate(ui, Key.id(obsolete)), "PRODUCT: duplicate header, Sessions list and All must be absent: \(obsolete)")
            }
            tap(ui, Key.id("session-\(s1.prefix(8))"), "S1 in work's Sessions")
            let requestRow = Key.idPrefix("request-row-")
            present(ui, requestRow, timeout: 30,
                    "opening S1 must show its request waiting on alice",
                    premise: Premise("S1 has a request waiting on alice") {
                        let now = s1Read()
                        return (now.contains("\"waiting\":true"), "`vox room session --json` said \(now.debugDescription)")
                    })
            guard let waitingRow = locate(ui, requestRow),
                  let requestTimeline = locate(ui, Key.id("timeline")) else {
                throw Apparatus("the waiting request and its timeline could not be located for selection")
            }
            // The row's center is inside Why; select its blank padding, not an editable child.
            let interactive = waitingRow.descendants(matching: .any).allElementsBoundByIndex.filter {
                [.button, .textField, .secureTextField, .textView].contains($0.elementType)
                    && $0.identifier != waitingRow.identifier
            }.map(\.frame)
            let frame = waitingRow.frame
            let points = [CGPoint(x: frame.maxX - 2, y: frame.minY + 2),
                          CGPoint(x: frame.minX + 2, y: frame.minY + 2),
                          CGPoint(x: frame.maxX - 2, y: frame.maxY - 2)]
            guard waitingRow.isHittable, let point = points.first(where: { point in
                point.x.isFinite && point.y.isFinite && frame.contains(point)
                    && requestTimeline.frame.contains(point) && ui.windows.firstMatch.frame.contains(point)
                    && !interactive.contains(where: { $0.contains(point) })
            }), systemOverlayOver(point, targetHittable: waitingRow.isHittable) == nil else {
                keepTree(ui, "no exposed request-row padding for selection")
                throw Apparatus("the waiting request has no visible click point outside its interactive children")
            }
            waitingRow.coordinate(withNormalizedOffset: .zero)
                .withOffset(CGVector(dx: point.x - frame.minX, dy: point.y - frame.minY)).click()
            if let row = locate(ui, requestRow), !row.isSelected {
                keepTree(ui, "the waiting request clicked in S1 was not selected")
                XCTFail("PRODUCT: clicking the waiting request in S1 must select it; its row is not selected")
            }
            // ⌥⌘Y approves the selected request: the hook gets allow.
            ui.typeKey("y", modifierFlags: [.command, .option])
            let answerUntil = Date().addingTimeInterval(20)
            var answered = ""
            while Date() < answerUntil && !answered.contains("behavior") {
                answered = stager.run(["/bin/cat", asked.path + ".out"], env: [:]).out
                if !answered.contains("behavior") { Thread.sleep(forTimeInterval: 0.5) }
            }
            XCTAssertTrue(answered.contains("\"allow\""),
                          "PRODUCT: ⌥⌘Y must approve the selected request: S1's hook must get allow; it printed \(answered.debugDescription)")


            if selectedStep == "requests" {
                // The same real hook apparatus is answered through all three native controls.
                func stageRequest(_ reference: String, tool: String, input: [String: Any]) throws -> String {
                    try hook(event(s1, "PreToolUse", ["tool_name": tool, "tool_input": input, "tool_use_id": reference]))
                    let path = root.appendingPathComponent(reference).path
                    try stager.write(Data(event(s1, "PermissionRequest", ["tool_name": tool,
                        "tool_input": input, "permission_suggestions": []]).utf8), to: path + ".json")
                    let started = stager.run(["/bin/sh", "-c",
                        "cd \"$1\" || exit 1; \"$2\" agent hook --node claude-a --room \"$3\" < \"$4.json\" > \"$4.out\" 2>&1 & echo $!",
                        "hook", work, vox, room, path], env: hookEnv)
                    let pid = started.out.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard started.status == 0, Int32(pid) != nil else {
                        throw Apparatus("the native request hook did not start: \(started.out)")
                    }
                    pendingHookPid = pid
                    // Arrow navigation pins the held Session window. Ask for newest activity
                    // through the real UI before expecting a newly staged request to appear.
                    ui.typeKey("t", modifierFlags: [.command, .control])
                    ui.typeKey(.end, modifierFlags: [])
                    return path
                }
                func hookDecision(_ path: String) throws -> [String: Any] {
                    let until = Date().addingTimeInterval(20)
                    var output = ""
                    repeat {
                        output = stager.run(["/bin/cat", path + ".out"], env: [:]).out
                        if let frame = try? JSONSerialization.jsonObject(with: Data(output.utf8)) as? [String: Any],
                           let specific = frame["hookSpecificOutput"] as? [String: Any],
                           let decision = specific["decision"] as? [String: Any] { return decision }
                        Thread.sleep(forTimeInterval: 0.25)
                    } while Date() < until
                    throw Product("the native decision did not reach its originating hook: \(output)")
                }
                func requestRow(_ reference: String) throws -> XCUIElement {
                    guard present(ui, Key.id("request-approve-\(reference)"), timeout: 20,
                        "the live request \(reference) must expose its approval control") else {
                        throw Product("the live request \(reference) has no approval control")
                    }
                    guard let control = locate(ui, Key.id("request-approve-\(reference)")) else {
                        throw Apparatus("the visible request \(reference) lost its approval control")
                    }
                    scrollTo(ui, control)
                    let controlFrame = control.frame
                    guard let row = ui.buttons.matching(NSPredicate(
                        format: "identifier BEGINSWITH %@", "request-row-")).allElementsBoundByIndex.first(where: {
                            $0.frame.contains(controlFrame)
                        }) else {
                        throw Apparatus("the visible request \(reference) has no enclosing timeline row")
                    }
                    // Bind the immutable row id, not its ordinal in a live XCUI collection.
                    return ui.buttons.matching(identifier: row.identifier).firstMatch
                }
                func selectRequest(_ reference: String) throws -> XCUIElement {
                    let row = try requestRow(reference)
                    scrollTo(ui, row)
                    let frame = row.frame
                    let timeline = ui.scrollViews.matching(identifier: "timeline").firstMatch
                    let visible = frame.intersection(timeline.frame).intersection(ui.windows.firstMatch.frame)
                    // The right edge becomes the scroll bar once the transcript grows.
                    // Use the left padding and the actual request control's hit eligibility:
                    // a nested AX button need not expose its enclosing row as hittable.
                    let point = CGPoint(x: visible.minX + 2, y: visible.midY)
                    let control = ui.buttons.matching(identifier: "request-approve-\(reference)").firstMatch
                    guard control.isHittable, timeline.exists, visible.width > 4, visible.height > 4,
                          frame.contains(point), timeline.frame.contains(point),
                          systemOverlayOver(point, targetHittable: control.isHittable) == nil else {
                        keepTree(ui, "FP-8 request \(reference) has no exposed row padding")
                        throw Apparatus("the request \(reference) has no visible row padding to select")
                    }
                    row.coordinate(withNormalizedOffset: .zero)
                        .withOffset(CGVector(dx: point.x - frame.minX, dy: point.y - frame.minY)).click()
                    XCTAssertTrue(row.isSelected,
                        "PRODUCT FP-8: clicking request \(reference) must mark that exact row selected")
                    return row
                }

                let arrowA = try stageRequest("toolu_FP8_ARROW_A", tool: "Bash",
                    input: ["command": "touch FP8-ARROW-A", "description": "Keep A waiting"])
                let arrowB = try stageRequest("toolu_FP8_ARROW_B", tool: "Bash",
                    input: ["command": "touch FP8-ARROW-B", "description": "Approve B, not A"])
                let rowA = try selectRequest("toolu_FP8_ARROW_A")
                let rowB = try requestRow("toolu_FP8_ARROW_B")
                guard rowA.identifier != rowB.identifier else {
                    throw Apparatus("the two live A/B requests did not resolve to distinct visible rows")
                }
                print("[proof] FP-8 arrow targets: A \(rowA.identifier), B \(rowB.identifier)")
                ui.typeKey(.downArrow, modifierFlags: [])
                let movedToB = rowB.isSelected && !rowA.isSelected
                if !movedToB { keepTree(ui, "FP-8 A-to-B arrow did not select B") }
                XCTAssertTrue(movedToB,
                    "PRODUCT FP-8: Down from A must move the visible selection to B")
                ui.typeKey("y", modifierFlags: [.command, .option])
                let arrowApproval = try hookDecision(arrowB)
                XCTAssertEqual(arrowApproval["behavior"] as? String, "allow",
                    "PRODUCT FP-8: after Down from A to B, Approve must reach B's live hook")
                let untouchedA = stager.run(["/bin/cat", arrowA + ".out"], env: [:]).out
                XCTAssertFalse(untouchedA.contains("behavior"),
                    "PRODUCT FP-8: approving highlighted B must leave A's live hook unanswered: \(untouchedA)")
                ui.typeKey(.upArrow, modifierFlags: [])
                let movedToA = rowA.isSelected && !rowB.isSelected
                if !movedToA { keepTree(ui, "FP-8 B-to-A arrow did not select A") }
                XCTAssertTrue(movedToA,
                    "PRODUCT FP-8: Up from B must move the visible selection back to A")
                ui.typeKey("n", modifierFlags: [.command, .option])
                let arrowRejection = try hookDecision(arrowA)
                XCTAssertEqual(arrowRejection["behavior"] as? String, "deny",
                    "PRODUCT FP-8: after Up from B to A, Reject must reach A's live hook")

                // Retire a selected request, then reuse its visible reference. The old
                // highlighted occurrence must never arm the replacement, even as rows refresh.
                let staleReference = "toolu_FP8_REUSED"
                _ = try stageRequest(staleReference, tool: "Bash",
                    input: ["command": "touch FP8-OLD", "description": "The old occurrence"])
                let staleRow = try selectRequest(staleReference)
                try hook(event(s1, "Stop", ["stop_hook_active": false, "last_assistant_message": "old turn ended"]))
                guard words(ui, Key.id("request-state-\(staleReference)"), timeout: 20,
                    "the selected old request must show its expired disposition",
                    until: { $0.contains("expired") }) != nil else { return }
                try hook(event(s1, "UserPromptSubmit", ["prompt": "FP8 replacement turn", "prompt_id": "fp8-reused-turn"]))
                let replacement = try stageRequest(staleReference, tool: "Bash",
                    input: ["command": "touch FP8-NEW", "description": "The replacement occurrence"])
                _ = try requestRow(staleReference)
                XCTAssertTrue(staleRow.isSelected,
                    "PRODUCT FP-8: a new request with the same reference must not move the old highlight")
                ui.menuBars.menuBarItems["Room"].click()
                let approveMenu = ui.menuItems["Approve Request"]
                let rejectMenu = ui.menuItems["Reject Request"]
                XCTAssertTrue(approveMenu.exists && !approveMenu.isEnabled
                    && rejectMenu.exists && !rejectMenu.isEnabled,
                    "PRODUCT FP-8: stale selected occurrences must leave both decision shortcuts disabled")
                ui.typeKey(.escape, modifierFlags: [])
                ui.typeKey("y", modifierFlags: [.command, .option])
                let replacementBeforeSelection = stager.run(["/bin/cat", replacement + ".out"], env: [:]).out
                XCTAssertFalse(replacementBeforeSelection.contains("behavior"),
                    "PRODUCT FP-8: a stale selection must not answer the replacement occurrence: \(replacementBeforeSelection)")
                _ = try selectRequest(staleReference)
                ui.typeKey("y", modifierFlags: [.command, .option])
                let freshDecision = try hookDecision(replacement)
                XCTAssertEqual(freshDecision["behavior"] as? String, "allow",
                    "PRODUCT FP-8: selecting the replacement's exact row must enable its own approval")
                let reject = try stageRequest("toolu_FP8_R", tool: "Bash",
                    input: ["command": "touch FP8-REJECT", "description": "Do not create this file"])
                tap(ui, Key.id("request-reject-toolu_FP8_R"), "Reject the displayed exact approval")
                let rejection = try hookDecision(reject)
                XCTAssertEqual(rejection["behavior"] as? String, "deny",
                    "PRODUCT FP-8: Reject must reach the displayed request's originating hook: \(rejection)")
                let question = try stageRequest("toolu_FP8_Q", tool: "AskUserQuestion",
                    input: ["questions": [["question": "FP8 Which colour?", "header": "Colour",
                        "multiSelect": false, "options": [
                            ["label": "Red", "description": "red"],
                            ["label": "Blue", "description": "blue"]]]]])
                tap(ui, Key.id("request-option-toolu_FP8_Q-2"), "Answer the displayed exact question Blue")
                let answer = try hookDecision(question)
                let updated = answer["updatedInput"] as? [String: Any]
                let answers = updated?["answers"] as? [String: String]
                XCTAssertEqual(answers?["FP8 Which colour?"], "Blue",
                    "PRODUCT FP-8: Answer must reach the displayed question's originating hook: \(answer)")
                print("[proof] FP-8 native requests: A→B Down/Approve reached B only; B→A Up/Reject reached A; stale reused-reference shortcuts stayed disabled until the replacement row was selected; native Reject and Answer reached their originating live hooks; other Sessions journeys NOT RUN")
                return
            }

            // D12: work's draft survives going to other and back.
            tap(ui, Key.id("session-general"), "General in work's Sessions")
            let compose = Key.id("compose")
            type(ui, compose, "KEEP-ROOM-DRAFT", "work's composer")
            tap(ui, Key.id("room-other"), "other in the sidebar", premise: inRoom(vox, voxEnv, "other"))
            tap(ui, Key.id("room-work"), "work in the sidebar", premise: inRoom(vox, voxEnv, "work"))
            tap(ui, Key.id("session-general"), "General in work's Sessions")
            words(ui, compose, timeout: 10, "work's draft must be kept when another room is opened and work again",
                  until: { $0.contains("KEEP-ROOM-DRAFT") }, field: true)

            // D2: with S1 shown, ⌘↩ sends nothing to the room, and Send Urgent is disabled.
            let s1Row = Key.id("session-\(s1.prefix(8))"), s2Row = Key.id("session-\(s2.prefix(8))")
            tap(ui, s1Row, "S1 in work's Sessions")
            ui.typeKey(.return, modifierFlags: .command)
            Thread.sleep(forTimeInterval: 3)
            let roomRead = run(vox, ["room", "read", "--node", "alice", room], env: voxEnv).out
            XCTAssertFalse(roomRead.contains("KEEP-ROOM-DRAFT"),
                           "PRODUCT: ⌘↩ while S1 is shown must not send work's General draft to the room; the room reads it")
            let urgent = ui.menuBars.menuItems["Send Urgent"]
            if urgent.exists && urgent.isEnabled {
                XCTFail("PRODUCT: Send Urgent must be disabled while a Session is shown; it is enabled")
            }

            // D12: S1's draft never shows in S2, and comes back in S1.
            let sessionCompose = Key.id("session-compose")
            type(ui, sessionCompose, "S1-DRAFT", "S1's composer")
            tap(ui, s2Row, "S2 in work's Sessions")
            Thread.sleep(forTimeInterval: 1)
            if let e = locate(ui, sessionCompose), typed(e).contains("S1-DRAFT") {
                keepTree(ui, "S1's draft showed in S2")
                XCTFail("PRODUCT: S1's draft must not show in S2's composer; it shows \"\(typed(e))\"")
            }
            tap(ui, s1Row, "S1 in work's Sessions")
            words(ui, sessionCompose, timeout: 10, "S1's draft must come back in S1",
                  until: { $0.contains("S1-DRAFT") }, field: true)

            // D13: a prompt S2 does not take stays. claude-a is detached first, so nothing can take
            // it: refused or unanswered, the text must stay.
            try staged(vox, ["node", "detach", "claude-a"], env: voxEnv)
            tap(ui, s2Row, "S2 in work's Sessions")
            type(ui, sessionCompose, "S2-PROMPT\r", "S2's composer")
            let said = words(ui, Key.id("session-said"), timeout: 30, "S2 must say what came of the prompt",
                             until: { !$0.isEmpty }) ?? ""
            words(ui, sessionCompose, timeout: 5,
                  "a prompt S2 did not take must stay in its composer (S2 said \"\(said)\")",
                  until: { $0.contains("S2-PROMPT") }, field: true)
            ui.typeKey("c", modifierFlags: .control)
            present(ui, Key.showing("It ends the session."), timeout: 10,
                    "⌃C must ask before stopping the Session")
            ui.typeKey(.escape, modifierFlags: [])
            print("[proof] sessions: clicking S1's waiting request selected it and ⌥⌘Y approved it; work's draft kept; ⌘↩ in S1 sent nothing; S1's draft stayed in S1; S2 said \(said.debugDescription) and kept the prompt; ⌃C asked")

            // Ended authorized Sessions remain reachable only through the top-row menu.
            try staged(vox, ["node", "attach", "claude-a", "--passphrase-file", pass("claude-a")], env: voxEnv)
            try hook(event(s2, "SessionEnd", ["reason": "prompt_input_exit"]))
            let endedDeadline = Date().addingTimeInterval(20)
            var endedPublic = ""
            func endedS2(_ output: String) -> Bool {
                output.split(separator: "\n").contains { line in
                    guard let value = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any] else { return false }
                    return value["id"] as? String == s2 && value["node"] as? String == agentFp
                        && value["open"] as? Bool == false && value["can_drive"] as? Bool == true
                }
            }
            repeat {
                endedPublic = try staged(vox, ["room", "sessions", room, "--node", "alice", "--json"], env: voxEnv)
                if endedS2(endedPublic) { break }
                Thread.sleep(forTimeInterval: 0.25)
            } while Date() < endedDeadline
            guard endedS2(endedPublic) else {
                throw Apparatus("the real hook did not publish the ended Session: \(endedPublic)")
            }
            tap(ui, Key.id("session-general"), "General in the top row")
            guard present(ui, compose, timeout: 10, "General must restore the room composer") else { return }
            tap(ui, Key.id("sessions-ended"), "Ended menu in the top row")
            tap(ui, Key.menuItem("claude-a · S2-WORDS"), "S2 from the Ended menu")
            guard words(ui, Key.id("timeline-title"), timeout: 20,
                        "choosing an ended Session must switch the centre to its ended history",
                        until: { $0.contains("S2-WORDS") && $0.contains("ended") }) != nil else { return }
            XCTAssertNil(locate(ui, sessionCompose), "PRODUCT: an ended Session must not offer a drive composer")
            let endedRead = try staged(vox, ["room", "session", room, s2, "--node", "alice", "--json"], env: voxEnv)
            guard endedRead.contains("S2-WORDS") else { throw Apparatus("ended S2's retained body was not staged: \(endedRead)") }
            let endedBody = ui.descendants(matching: .staticText).matching(NSPredicate(
                format: "identifier BEGINSWITH %@ AND (label CONTAINS %@ OR CAST(value, 'NSString') CONTAINS %@)",
                "entry-line-", "S2-WORDS", "S2-WORDS")).firstMatch
            guard endedBody.waitForExistence(timeout: 20) else {
                throw Product("the selected ended Session's retained S2-WORDS body must appear in the centre")
            }
            let endedTimeline = ui.scrollViews.matching(identifier: "timeline").firstMatch
            guard endedTimeline.exists, [endedBody.frame, endedTimeline.frame, ui.windows.firstMatch.frame].allSatisfy({
                $0.minX.isFinite && $0.minY.isFinite && $0.width.isFinite && $0.height.isFinite && $0.width > 0 && $0.height > 0
            }), endedTimeline.frame.contains(endedBody.frame), ui.windows.firstMatch.frame.contains(endedBody.frame) else {
                throw Apparatus("the ended Session body is not realized visibly inside its actual timeline")
            }

        } else { print("NOT RUN: Sessions approval/composer/draft/stop flows; selected room-ask only") }

        // RM-1/3/5: two sessions in a repo and its worktree raise one dialog, not a banner.
        if selectedStep.isEmpty {
            try staged(vox, ["node", "attach", "claude-a", "--passphrase-file", pass("claude-a")], env: voxEnv)
        }
        func repository(_ name: String) throws -> (String, String) {
            let repo = root.appendingPathComponent(name).path
            let tree = root.appendingPathComponent(name + "-worktree").path
            try stager.write(Data("keep\n".utf8), to: repo + "/.keep")
            for args in [["init", "-q", repo], ["-C", repo, "commit", "-q", "--allow-empty", "-m", "first"],
                         ["-C", repo, "worktree", "add", "-q", tree, "-b", "linked"]] {
                let r = stager.run(["/usr/bin/git", "-c", "user.name=proof", "-c", "user.email=proof@example.invalid"] + args, env: [:])
                guard r.status == 0 else { throw Apparatus("scratch git repository failed: \(r.out)") }
            }
            let physical = stager.run(["/bin/sh", "-c", "cd \"$1\" && pwd -P", "repo", repo], env: [:])
            let canonical = physical.out.trimmingCharacters(in: .whitespacesAndNewlines)
            guard physical.status == 0, canonical.hasPrefix("/") else {
                throw Apparatus("scratch repository's physical directory could not be staged: \(physical.out)")
            }
            return (canonical, tree)
        }
        func repoTurn(_ session: String, _ dir: String, _ prompt: String) throws -> String {
            try stager.write(Data(), to: work + "/\(session).jsonl")
            let r = stager.run(["/bin/sh", "-c", "cd \"$1\" && exec \"$2\" agent hook --node claude-a",
                                "hook", dir, vox], env: hookEnv,
                               input: event(session, "UserPromptSubmit", ["prompt": prompt, "cwd": dir]))
            guard r.status == 0 else { throw Apparatus("room hook could not run: \(r.out)") }
            return r.out
        }
        func oneDialog(_ repo: String) {
            present(ui, Key.id("room-ask-dialog"), timeout: 30,
                    "an unmapped repository must open a dialog, not a banner")
            words(ui, Key.id("room-ask-sentence"), timeout: 10, "the dialog must name the harness and main repository",
                  until: { $0.contains("Claude Code in ") && $0.contains(repo + " has no room") })
            let inSheet = ui.sheets.descendants(matching: .any).matching(identifier: "room-ask-sentence")
            XCTAssertEqual(inSheet.count, 1,
                           "PRODUCT: the repository and worktree must have one room dialog sheet; there are \(inSheet.count) ask sentences in sheets")
            XCTAssertNil(locate(ui, Key.id("room-ask-banner")), "PRODUCT: the repository ask must be a dialog, not a banner")
            XCTAssertNil(locate(ui, Key.id("keyring-passphrase")), "PRODUCT: room work must not ask for the identity passphrase")
        }
        func leftDialog() {
            let until = Date().addingTimeInterval(15)
            while Date() < until && locate(ui, Key.id("room-ask-dialog")) != nil { Thread.sleep(forTimeInterval: 0.5) }
            XCTAssertNil(locate(ui, Key.id("room-ask-dialog")), "PRODUCT: an answered repository must leave no room dialog")
        }
        func follows(_ session: String, _ dir: String, _ room: String) throws {
            let next = try repoTurn(session, dir, "NEXT-ROOM-TURN-" + session)
            XCTAssertFalse(next.contains("isn't tied to a Vox room"), "PRODUCT: a waiting session's next turn still has no room: \(next)")
            let until = Date().addingTimeInterval(30)
            var read = ""
            repeat {
                read = run(vox, ["room", "session", "--node", "alice", room, session], env: voxEnv).out
                if read.contains("NEXT-ROOM-TURN-" + session) { break }
                Thread.sleep(forTimeInterval: 0.5)
            } while Date() < until
            XCTAssertTrue(read.contains("NEXT-ROOM-TURN-" + session),
                          "PRODUCT: the session's next real hook turn must be in the chosen room: \(read)")
        }
        let (repo, tree) = try repository("repo")
        let s3 = "53cccccc-4c0e-4f00-9a1b-0c0ffee54003", s4 = "54dddddd-4c0e-4f00-9a1b-0c0ffee54004"
        for (session, dir) in [(s3, repo), (s4, tree)] {
            let first = try repoTurn(session, dir, "waiting for repo room")
            XCTAssertTrue(first.contains("isn't tied to a Vox room"), "PRODUCT: an unmapped repo turn did not say it has no room: \(first)")
        }
        oneDialog(repo)
        tap(ui, Key.id("room-ask-choose"), "Choose a Room…")
        let other = ui.radioButtons["other"]
        guard other.waitForExistence(timeout: 10) else {
            keepTree(ui, "no room other to choose")
            XCTFail("PRODUCT: Choose a Room must list alice's held rooms; other is missing: \(onScreen(ui))")
            return
        }
        other.click()
        let map = data + "/rooms"
        func readMap() throws -> String {
            let read = stager.run(["/bin/cat", map], env: [:])
            guard read.status == 0 else {
                throw Apparatus("the scratch room map could not be read: \(read.out)")
            }
            return read.out
        }
        let before = try readMap()
        type(ui, Key.id("room-ask-passphrase"), "wrong room passphrase", "the room's passphrase field")
        tap(ui, Key.id("room-ask-bind"), "Bind with the wrong passphrase")
        words(ui, Key.id("room-ask-failed"), timeout: 60, "a wrong passphrase must be named and refused before map write",
              until: { $0.contains("passphrase") && $0.contains("not bound") })
        XCTAssertEqual(try readMap(), before,
                       "PRODUCT: a wrong passphrase must leave the room map unchanged, even when the waiting node holds the room")
        tap(ui, Key.id("room-ask-passphrase"), "the refused room passphrase")
        ui.typeKey("a", modifierFlags: .command)
        el(ui, Key.id("room-ask-passphrase")).typeText("work room")
        tap(ui, Key.id("room-ask-bind"), "Bind")
        leftDialog()
        let mapText = try readMap()
        XCTAssertTrue(mapText.components(separatedBy: "repo " + repo + "\n").count == 2
                          && !mapText.contains("repo " + tree + "\n") && mapText.contains("passphrase work room"),
                      "PRODUCT: Bind must save one canonical repository block and its verified passphrase: \(mapText)")
        let otherRoom = rooms["other"] ?? ""
        try follows(s3, repo, otherRoom)
        try follows(s4, tree, otherRoom)

        // RM-2: Create Room makes it as the person, with no room passphrase and no keyring sheet.
        let (createRepo, createTree) = try repository("Create Repo_727")
        let s5 = "55eeeeee-4c0e-4f00-9a1b-0c0ffee54005", s6 = "56ffffff-4c0e-4f00-9a1b-0c0ffee54006"
        _ = try repoTurn(s5, createRepo, "create for main")
        _ = try repoTurn(s6, createTree, "create for worktree")
        oneDialog(createRepo)
        words(ui, Key.id("room-ask-create"), timeout: 10, "Create must suggest the repository's valid room name",
              until: { $0.contains("create-repo-727") })
        tap(ui, Key.id("room-ask-create"), "Create Room for this repository")
        tap(ui, Key.id("room-ask-bind"), "Create Room with no room passphrase")
        // Joining the new room can take the product's normal join time.
        let createdUntil = Date().addingTimeInterval(540)
        var created = ""
        repeat {
            XCTAssertNil(locate(ui, Key.id("keyring-passphrase")), "PRODUCT: Create Room asked for the identity passphrase")
            created = run(vox, ["room", "list", "--node", "alice"], env: voxEnv).out
            if created.contains("create-repo-727") && locate(ui, Key.id("room-ask-dialog")) == nil { break }
            Thread.sleep(forTimeInterval: 0.5)
        } while Date() < createdUntil
        leftDialog()
        let createdRoom = created.split(separator: "\n").first(where: { $0.contains("create-repo-727") })?
            .split(whereSeparator: \.isWhitespace).first.map(String.init) ?? ""
        XCTAssertFalse(createdRoom.isEmpty, "PRODUCT: Create Room did not create the proposed room on alice: \(created)")
        guard !createdRoom.isEmpty else { return }
        let admins = run(vox, ["room", "admin", "list", "--node", "alice", createdRoom], env: voxEnv).out
        XCTAssertTrue(admins.contains(String(aliceFp.prefix(12))) && !admins.contains(String(agentFp.prefix(12))),
                      "PRODUCT: the created room's founding admin must be alice, not the harness node: \(admins)")
        let createdMap = try readMap()
        XCTAssertTrue(createdMap.components(separatedBy: "repo " + createRepo + "\n").count == 2
                          && !createdMap.contains("repo " + createTree + "\n"),
                      "PRODUCT: Create Room must bind the canonical repository once in the room map: \(createdMap)")
        try follows(s5, createRepo, createdRoom)
        try follows(s6, createTree, createdRoom)
        let stillClosed = run(vox, ["status", "--node", "alice"], env: voxEnv).out
        XCTAssertTrue(stillClosed.contains("keyring asks for the passphrase"),
                      "PRODUCT: room creation/binding must leave alice's keyring window closed: \(stillClosed)")

        // Not This Repo is saved for the repository and suppresses later worktree sessions too.
        let (noRepo, noTree) = try repository("no-room-repo")
        _ = try repoTurn("57000000-4c0e-4f00-9a1b-0c0ffee54007", noRepo, "decline main")
        _ = try repoTurn("58000000-4c0e-4f00-9a1b-0c0ffee54008", noTree, "decline worktree")
        oneDialog(noRepo)
        // A failed join must not prevent the person from declining instead.
        let beforeDeclineFailure = try readMap()
        tap(ui, Key.id("room-ask-choose"), "Choose a Room before declining")
        guard ui.radioButtons["other"].waitForExistence(timeout: 10) else {
            XCTFail("PRODUCT: the held room must be available to choose before declining")
            return
        }
        ui.radioButtons["other"].click()
        type(ui, Key.id("room-ask-passphrase"), "wrong room passphrase", "the room's passphrase field")
        tap(ui, Key.id("room-ask-bind"), "Refuse the wrong room passphrase")
        words(ui, Key.id("room-ask-failed"), timeout: 60, "the failed join must be visible before declining",
              until: { $0.contains("passphrase") && $0.contains("not bound") })
        XCTAssertEqual(try readMap(), beforeDeclineFailure,
                       "PRODUCT: the failed join must not change the repository decision")
        tap(ui, Key.id("room-ask-back"), "Back from the failed join")
        tap(ui, Key.id("room-ask-decline"), "Not This Repo")
        tap(ui, Key.id("repo-decision-submit"), "Confirm the repository decision")
        words(ui, Key.id("repo-decision-result"), timeout: 30, "the saved decision must be visibly confirmed",
              until: { $0.contains(noRepo) })
        tap(ui, Key.id("repo-decision-done"), "Acknowledge the saved decision")
        leftDialog()
        let declined = try repoTurn("59000000-4c0e-4f00-9a1b-0c0ffee54009", noTree, "later session")
        XCTAssertFalse(declined.contains("isn't tied to a Vox room"), "PRODUCT: a declined repository asked a later worktree session again: \(declined)")
        let noMap = try readMap()
        XCTAssertTrue(noMap.contains("repo " + noRepo + "\n    room       none"),
                      "PRODUCT: Not This Repo must save the canonical repository's no: \(noMap)")
        leftDialog()

        // Join It really fails with the saved wrong passphrase, then the person declines.
        // The inherited case retains its parent, whose room a sibling's node already holds.
        var declinedPaths: [(String, String)] = []
        for inherited in [false, true] {
            let name = inherited ? "inherited-failed-join" : "exact-failed-join"
            try staged(vox, ["room", "create", "--node", "alice", "--passphrase-file", pass("room"),
                             "--name", name], env: voxEnv)
            let failedRoom = try line(staged(vox, ["room", "list", "--node", "alice"], env: voxEnv)) {
                $0.contains(" " + name)
            }.split(whereSeparator: \.isWhitespace).first.map(String.init) ?? ""
            let failedLink = try line(staged(vox, ["room", "link", "--node", "alice", failedRoom], env: voxEnv)) {
                $0.hasPrefix("vox://")
            }
            let (failedRepo, failedTree) = try repository(inherited ? "bound-parent/child" : "bound-exact")
            let source = inherited ? URL(fileURLWithPath: failedRepo).deletingLastPathComponent().path : failedRepo
            let sourceBlock = "repo " + source + "\n    room       " + failedLink + "\n    passphrase wrong room passphrase\n"
            if inherited {
                try stager.write(Data("agent b identity\n".utf8), to: pass("claude-b"))
                try staged(vox, ["node", "create", "claude-b", "--passphrase-file", pass("claude-b")], env: voxEnv)
                try staged(vox, ["node", "attach", "claude-b", "--passphrase-file", pass("claude-b")], env: voxEnv)
                try staged(vox, ["room", "join", "--node", "claude-a", "--passphrase-file", pass("room"), failedLink], env: voxEnv)
                try stager.write(Data("keep\n".utf8), to: source + "/sibling/.keep")
            }
            try stager.write(Data((try readMap() + "\n" + sourceBlock).utf8), to: map)
            if inherited {
                let overridePath = source + "/override"
                try stager.write(Data("keep\n".utf8), to: overridePath + "/.keep")
                let workLink = try line(staged(vox, ["room", "link", "--node", "alice", room], env: voxEnv)) {
                    $0.hasPrefix("vox://")
                }
                let overrideBlock = "\nrepo " + overridePath + "\n    room       " + workLink + "\n    passphrase work room\n"
                try stager.write(Data((try readMap() + overrideBlock).utf8), to: map)
            }
            if inherited {
                try follows("5b000000-4c0e-4f00-9a1b-0c0ffee54011", source + "/sibling", failedRoom)
            }
            let failedSession = inherited ? "5c000000-4c0e-4f00-9a1b-0c0ffee54012" : "5d000000-4c0e-4f00-9a1b-0c0ffee54013"
            if inherited {
                try stager.write(Data(), to: work + "/\(failedSession).jsonl")
                let bEnv = hookEnv.merging(["VOX_NODE": "claude-b", "VOX_IDENTITY_PASSPHRASE": "agent b identity"]) { $1 }
                let turn = stager.run(["/bin/sh", "-c", "cd \"$1\" && exec \"$2\" agent hook --node claude-b",
                                       "hook", failedRepo, vox], env: bEnv,
                                      input: event(failedSession, "UserPromptSubmit", ["prompt": "join the bound room", "cwd": failedRepo]))
                guard turn.status == 0 else { throw Apparatus("claude-b's real room hook failed: \(turn.out)") }
            } else {
                _ = try repoTurn(failedSession, failedRepo, "join the bound room")
            }
            guard present(ui, Key.id("room-ask-join"), timeout: 540,
                          "a bound room the agent could not join must offer Join It") else { return }
            let beforeJoin = try readMap()
            tap(ui, Key.id("room-ask-join"), "Join It with the saved wrong passphrase")
            present(ui, Key.id("room-ask-failed"), timeout: 540, "the real failed Join It must be visible")
            XCTAssertEqual(try readMap(), beforeJoin, "PRODUCT: a failed Join It must leave the map unchanged")
            let affectedNode = inherited ? "claude-b" : "claude-a"
            let trustBefore = try staged(vox, ["trust", "list", "--node", affectedNode], env: voxEnv)
            let roomsBefore = try staged(vox, ["room", "list", "--node", affectedNode], env: voxEnv)
            tap(ui, Key.id("room-ask-decline"), "Decline the failed binding")
            tap(ui, Key.id("repo-decision-submit"), "Confirm the bound repository's scope")
            words(ui, Key.id("repo-decision-result"), timeout: 30, "the declined binding must be visibly confirmed",
                  until: { $0.contains(failedRepo) && $0.contains("none") })
            tap(ui, Key.id("repo-decision-done"), "Acknowledge the saved no")
            leftDialog()
            XCTAssertEqual(try staged(vox, ["trust", "list", "--node", affectedNode], env: voxEnv), trustBefore,
                           "PRODUCT: declining must not change the agent node's trust")
            XCTAssertEqual(try staged(vox, ["room", "list", "--node", affectedNode], env: voxEnv), roomsBefore,
                           "PRODUCT: declining must not change the agent node's room membership")
            let afterDecline = try readMap()
            XCTAssertTrue(afterDecline.contains("repo " + failedRepo + "\n    room       none"),
                          "PRODUCT: declining a bound repository must save its own no")
            if inherited {
                XCTAssertTrue(afterDecline.contains(sourceBlock),
                              "PRODUCT: declining an inherited binding must preserve the complete parent block")
                try follows("5e000000-4c0e-4f00-9a1b-0c0ffee54014", source + "/sibling", failedRoom)
                try follows("63000000-4c0e-4f00-9a1b-0c0ffee54019", source + "/override", room)
            }
            let later = try repoTurn(inherited ? "5f000000-4c0e-4f00-9a1b-0c0ffee54015" : "60000000-4c0e-4f00-9a1b-0c0ffee54016",
                                     failedTree, "later worktree")
            XCTAssertFalse(later.contains("isn't tied to a Vox room"),
                           "PRODUCT: a worktree of the declined repository must not ask again: \(later)")
            declinedPaths.append((failedRepo, failedTree))
            leftDialog()
        }

        // A competing map edit after the scope is shown must not be overwritten by confirmation.
        let (staleRepo, _) = try repository("stale-decision-repo")
        _ = try repoTurn("5a000000-4c0e-4f00-9a1b-0c0ffee54010", staleRepo, "stale decision")
        oneDialog(staleRepo)
        tap(ui, Key.id("room-ask-decline"), "Review a decision that will become stale")
        present(ui, Key.id("repo-decision-submit"), timeout: 30,
                "the inspected scope must be shown before confirmation")
        let competingMap = try readMap() + "\nrepo " + staleRepo + "\n    room       none\n"
        try stager.write(Data(competingMap.utf8), to: map)
        tap(ui, Key.id("repo-decision-submit"), "Confirm the stale decision")
        present(ui, Key.showing("changed"), timeout: 30,
                "a stale decision must visibly report the conflict")
        XCTAssertEqual(try readMap(), competingMap,
                       "PRODUCT: a stale confirmation must not overwrite the competing decision")
        tap(ui, Key.showing("Cancel"), "Close the conflicted decision without changing it")
        leftDialog()

        // The selected room-ask run also crosses a normal owned-daemon restart before rebind.
        // The full Sessions run keeps its already-open Sessions for the privacy journey below.
        if !selectedStep.isEmpty {
            ui.terminate()
            daemon?.terminate()
            daemon = try start(knobs, ["daemon", "--listen", "127.0.0.1:0"], env: voxEnv,
                               until: "vox daemon: control socket")
            for node in ["alice", "claude-a"] {
                try staged(vox, ["node", "attach", node, "--passphrase-file", pass(node)], env: voxEnv)
            }
            try launchVox(ui, appPath, env: ui.launchEnvironment, scratch: scratchPath)
            present(ui, Key.id("attached"), timeout: 60, "the app must reconnect after restart")
            let postRestart = try repoTurn("61000000-4c0e-4f00-9a1b-0c0ffee54017", noTree, "after restart")
            XCTAssertFalse(postRestart.contains("isn't tied to a Vox room"),
                           "PRODUCT: the declined worktree must not ask after restart: \(postRestart)")
            for (repo, tree) in declinedPaths {
                for directory in [repo, tree] {
                    let turn = try repoTurn(UUID().uuidString.lowercased(), directory, "declined after restart")
                    XCTAssertFalse(turn.contains("isn't tied to a Vox room"),
                                   "PRODUCT: a declined bound repository and its worktree must not ask after restart: \(turn)")
                }
            }
            leftDialog()
        }

        // Rebind without a pending ask, through the person's Settings and real directory panel.
        try follows(s5, createRepo, createdRoom)
        func sessionOpen(_ room: String, _ session: String) -> Bool {
            let listed = run(vox, ["room", "sessions", "--node", "claude-a", "--json", room], env: voxEnv)
            return listed.status == 0 && listed.out.split(separator: "\n").contains { line in
                guard let value = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any] else { return false }
                return value["id"] as? String == session && value["open"] as? Bool == true
            }
        }
        XCTAssertTrue(sessionOpen(createdRoom, s5), "APPARATUS: the existing Session must be open before rebind")
        let otherLink = try line(staged(vox, ["room", "link", "--node", "alice", rooms["other"] ?? ""], env: voxEnv)) {
            $0.hasPrefix("vox://")
        }
        func inspectRebind(_ directory: String) throws {
            ui.typeKey(",", modifierFlags: .command)
            tap(ui, Key.id("settings-rebind-repository"), "Settings > Rebind Repository")
            ui.typeKey("g", modifierFlags: [.command, .shift])
            let goDeadline = Date().addingTimeInterval(10)
            while Date() < goDeadline && ui.sheets.count == 0 { Thread.sleep(forTimeInterval: 0.25) }
            guard ui.sheets.count > 0 else {
                throw Apparatus("the repository panel's Go To sheet did not open")
            }
            ui.typeText(directory + "\r")
            let choose = ui.buttons["Open"].firstMatch
            guard choose.waitForExistence(timeout: 10) else {
                throw Apparatus("the repository panel did not offer Open")
            }
            choose.click()
            present(ui, Key.id("repo-decision-dialog"), timeout: 30,
                    "Settings must inspect the selected directory")
        }
        try inspectRebind(noRepo)
        let noBeforeRebind = try readMap()
        type(ui, Key.id("repo-decision-link"), otherLink, "the held room's link")
        type(ui, Key.id("repo-decision-passphrase"), "wrong room passphrase", "the wrong room passphrase")
        tap(ui, Key.id("repo-decision-submit"), "Refuse rebind with the wrong passphrase")
        present(ui, Key.id("repo-decision-inspect-again"), timeout: 60, "a refused rebind must offer a fresh inspection")
        XCTAssertEqual(try readMap(), noBeforeRebind,
                       "PRODUCT: a wrong passphrase for a held room must leave the no unchanged")
        tap(ui, Key.id("repo-decision-inspect-again"), "Inspect the no again")
        present(ui, Key.id("repo-decision-passphrase"), timeout: 30, "the refreshed decision must allow rebind")
        tap(ui, Key.id("repo-decision-passphrase"), "Replace the refused passphrase")
        ui.typeKey("a", modifierFlags: .command)
        el(ui, Key.id("repo-decision-passphrase")).typeText("work room")
        tap(ui, Key.id("repo-decision-submit"), "Rebind with the correct room passphrase")
        words(ui, Key.id("repo-decision-result"), timeout: 60, "the rebind must be visibly confirmed",
              until: { $0.contains(noRepo) })
        tap(ui, Key.id("repo-decision-done"), "Acknowledge the rebind")
        ui.typeKey("w", modifierFlags: .command)
        XCTAssertTrue(sessionOpen(createdRoom, s5) && !sessionOpen(rooms["other"] ?? "", s5),
                      "PRODUCT: rebind must not move an already-running Session")
        try follows("62000000-4c0e-4f00-9a1b-0c0ffee54018", noTree, rooms["other"] ?? "")
        // Explicit directory selection also works without .git or a pending room ask.
        let nongitInput = root.appendingPathComponent("nongit-binding").path
        try stager.write(Data("ordinary directory\n".utf8), to: nongitInput + "/.keep")
        let physicalNongit = stager.run(["/bin/sh", "-c", "cd \"$1\" && pwd -P", "directory", nongitInput], env: [:])
        let nongit = physicalNongit.out.trimmingCharacters(in: .whitespacesAndNewlines)
        guard physicalNongit.status == 0, nongit.hasPrefix("/") else {
            throw Apparatus("the non-git directory's physical path could not be staged")
        }
        try inspectRebind(nongit)
        type(ui, Key.id("repo-decision-link"), otherLink, "the room link for a non-git directory")
        type(ui, Key.id("repo-decision-passphrase"), "work room", "the room's passphrase")
        tap(ui, Key.id("repo-decision-submit"), "Bind the non-git directory")
        words(ui, Key.id("repo-decision-result"), timeout: 60,
              "the non-git directory's decision must be visibly confirmed",
              until: { $0.contains(nongit) })
        tap(ui, Key.id("repo-decision-done"), "Acknowledge the non-git binding")
        ui.typeKey("w", modifierFlags: .command)
        try follows("64000000-4c0e-4f00-9a1b-0c0ffee54020", nongit, rooms["other"] ?? "")
        print("[proof] RM-1/2/3/5: one repo/worktree dialog; wrong passphrase left map unchanged; Choose and Create moved both next turns; alice created with keyring closed; Not This Repo suppressed later worktree asks")

        if !selectedStep.isEmpty {
            print("[proof] selected room-ask step complete; Session privacy flow NOT RUN")
            return
        }

        // SA-1/2/4: the Session owner is on a genuinely separate, unpaired daemon.
        let ownerRoot = root.appendingPathComponent("remote-owner")
        let ownerHome = ownerRoot.appendingPathComponent("home").path
        let ownerKeychain = ownerRoot.appendingPathComponent("identity.keychain-db").path
        let ownerEnv = ["VOX_DATA_DIR": ownerRoot.appendingPathComponent("data").path,
                        "VOX_CONFIG_DIR": ownerRoot.appendingPathComponent("config").path,
                        "HOME": ownerHome, "VOX_PROXY": "127.0.0.1:0", "VOX_TEST_KEYCHAIN": ownerKeychain]
        guard stager.run(["/bin/mkdir", "-p", ownerHome], env: [:]).status == 0,
              stager.run(["/usr/bin/security", "create-keychain", "-p", "", ownerKeychain],
                         env: ["HOME": ownerHome]).status == 0 else {
            throw Apparatus("cannot stage the remote Session owner's private HOME and Keychain")
        }
        let ownerDaemon = try start(knobs, ["daemon", "--listen", "127.0.0.1:0"], env: ownerEnv,
                                    until: "vox daemon: control socket")
        defer { ownerDaemon.terminate() }
        let ownerPass = ownerRoot.appendingPathComponent("owner.pass").path
        try stager.write(Data("owner identity\n".utf8), to: ownerPass)
        try staged(vox, ["node", "create", "remote-owner", "--passphrase-file", ownerPass], env: ownerEnv)
        try staged(vox, ["node", "unlock", "remote-owner", "--passphrase-file", ownerPass], env: ownerEnv)
        let ownerFp = try line(staged(vox, ["id", "--node", "remote-owner"], env: ownerEnv)) { $0.count == 52 }
        let privacyRoom = rooms["work"] ?? ""
        let ownerLink = try line(staged(vox, ["room", "link", "--node", "alice", privacyRoom], env: voxEnv)) {
            $0.hasPrefix("vox://")
        }
        try staged(vox, ["room", "join", "--node", "remote-owner", "--passphrase-file", pass("room"), ownerLink], env: ownerEnv)
        try staged(vox, ["node", "unlock", "claude-a", "--passphrase-file", pass("claude-a")], env: voxEnv)
        for (name, fp) in [("alice", aliceFp), ("claude-a", agentFp)] {
            try stagedTrustChange(vox, ["trust", "add", "--node", name, ownerFp, "--name", "remote-owner",
                                        "--identity-passphrase-file", pass(name)], env: voxEnv)
            var grant = ["trust", "add", "--node", "remote-owner", fp, "--name", name,
                         "--identity-passphrase-file", ownerPass]
            if name == "claude-a" { grant.append("--drive") }
            try stagedTrustChange(vox, grant, env: ownerEnv)
        }
        let grants = try staged(vox, ["trust", "list", "--node", "remote-owner"], env: ownerEnv)
        guard grants.split(separator: "\n").contains(where: { $0.hasPrefix(aliceFp + "  ") && $0.hasSuffix("  read") }),
              grants.split(separator: "\n").contains(where: { $0.hasPrefix(agentFp + "  ") && $0.hasSuffix("  read + drive") }) else {
            throw Apparatus("the independent owner must grant Alice Read and claude-a Read + Drive: \(grants)")
        }
        let privateSession = "73973973-aaaa-4bbb-8ccc-000000000739"
        let hookInput = "{\"session_id\":\"\(privateSession)\",\"hook_event_name\":\"UserPromptSubmit\",\"cwd\":\"\(ownerHome)\",\"transcript_path\":\"\(ownerHome)/transcript.jsonl\",\"prompt\":\"OWNER-SESSION-739\"}"
        let ownerHook = run(vox, ["agent", "hook", "--node", "remote-owner", "--room", privacyRoom, "--format", "text"],
                            env: ownerEnv.merging(["CLAUDE_CODE_ENTRYPOINT": "cli"]) { $1 }, input: hookInput)
        guard ownerHook.status == 0 else { throw Apparatus("the real owner hook failed: \(ownerHook.out)") }
        let ownSessions = try staged(vox, ["room", "sessions", "--node", "remote-owner", "--json", privacyRoom], env: ownerEnv)
        guard ownSessions.contains(privateSession) else { throw Apparatus("the owner's real hook did not open its own Session: \(ownSessions)") }
        try staged(vox, ["room", "post", "--node", "remote-owner", privacyRoom, "READ-CHAT-739"], env: ownerEnv)
        let chatUntil = Date().addingTimeInterval(60)
        var chat = ""
        repeat {
            chat = try staged(vox, ["room", "read", "--node", "alice", privacyRoom], env: voxEnv)
            if chat.contains("READ-CHAT-739") { break }
            Thread.sleep(forTimeInterval: 0.5)
        } while Date() < chatUntil
        guard chat.contains("READ-CHAT-739") else { throw Apparatus("Read-only Alice did not receive the ordinary owner chat: \(chat)") }
        tap(ui, Key.id("room-work"), "Read-only Alice's work room")
        tap(ui, Key.id("session-general"), "General before Session privacy assertions")
        guard present(ui, Key.showing("READ-CHAT-739"), timeout: 30,
                      "Read-only trust must preserve ordinary chat") else { return }
        let privateRow = Key.id("session-\(privateSession.prefix(8))")
        XCTAssertNil(locate(ui, privateRow), "PRODUCT: Read-only Alice must see no remote owner's Session row")
        let aliceSessions = try staged(vox, ["room", "sessions", "--node", "alice", "--json", privacyRoom], env: voxEnv)
        XCTAssertFalse(aliceSessions.contains(privateSession), "PRODUCT: Read-only Alice must discover no owner Session; \(aliceSessions)")
        tap(ui, Key.id("compose-to"), "Alice's General To options")
        XCTAssertNil(locate(ui, Key.id("to-remote-owner-\(privateSession.prefix(8))")),
                     "PRODUCT: Read-only Alice must not be offered the owner's Session in To")
        ui.typeKey(.escape, modifierFlags: [])
        handOff(ui, "q")
        guard ui.wait(for: .notRunning, timeout: 15) else { throw Product("Quit must stop Alice's client before staging the Drive viewer") }
        // The next client's acting identity is an initial fixture, never a claim that Forget switches nodes.
        try staged(vox, ["computer", "personal", "claude-a"], env: voxEnv)
        try launchVox(ui, appPath, env: ui.launchEnvironment, scratch: scratchPath)
        guard words(ui, Key.id("attached"), timeout: 60, "the authorized viewer must actually act as claude-a",
                    until: { $0 == "node claude-a, Ready" }) != nil else { return }
        tap(ui, Key.id("room-work"), "Drive-authorized viewer's work room")
        guard present(ui, privateRow, timeout: 60, "the Drive member must see the owner's Session") else { return }
        tap(ui, privateRow, "Read the authorized owner's Session")
        let receiptUntil = Date().addingTimeInterval(60)
        var ownerReceipt = run(vox, ["room", "session", "--node", "claude-a", "--json", privacyRoom, privateSession], env: voxEnv)
        while Date() < receiptUntil && !(ownerReceipt.status == 0 && ownerReceipt.out.contains("OWNER-SESSION-739")) {
            Thread.sleep(forTimeInterval: 0.5)
            ownerReceipt = run(vox, ["room", "session", "--node", "claude-a", "--json", privacyRoom, privateSession], env: voxEnv)
        }
        guard ownerReceipt.status == 0 && ownerReceipt.out.contains("OWNER-SESSION-739") else {
            throw Apparatus("the authorized viewer's public Session read did not hold the actual owner entry: \(ownerReceipt.out)")
        }
        let ownerTimeline = ui.scrollViews.matching(identifier: "timeline").firstMatch
        guard ownerTimeline.waitForExistence(timeout: 10) else {
            throw Apparatus("the selected owner Session's public timeline is absent")
        }
        let ownerLines = ownerTimeline.descendants(matching: .any).matching(NSPredicate(
            format: "identifier BEGINSWITH %@ AND (label CONTAINS %@ OR CAST(value, 'NSString') CONTAINS %@)",
            "entry-line-", "OWNER-SESSION-739", "OWNER-SESSION-739"))
        func positiveFinite(_ frame: CGRect) -> Bool {
            frame.minX.isFinite && frame.minY.isFinite && frame.width.isFinite && frame.height.isFinite
                && frame.width > 0 && frame.height > 0
        }
        func ownerLineVisible(_ line: XCUIElement) -> Bool {
            let body = line.frame, clip = ownerTimeline.frame, window = ui.windows.firstMatch.frame
            return positiveFinite(body) && positiveFinite(clip) && positiveFinite(window)
                && clip.contains(body) && window.contains(body)
        }
        let lineUntil = Date().addingTimeInterval(30)
        while Date() < lineUntil {
            let line = ownerLines.firstMatch
            if line.exists && ownerLineVisible(line) { break }
            let clip = ownerTimeline.frame
            guard positiveFinite(clip), positiveFinite(ui.windows.firstMatch.frame) else {
                throw Apparatus("the authorized Session's public viewport is not finite and positive: \(clip)")
            }
            if line.exists && positiveFinite(line.frame) {
                ownerTimeline.scroll(byDeltaX: 0, deltaY: max(-200, min(200, clip.midY - line.frame.midY)))
            } else {
                ownerTimeline.scroll(byDeltaX: 0, deltaY: -min(200, clip.height * 0.75))
            }
            Thread.sleep(forTimeInterval: 0.25)
        }
        let ownerLine = ownerLines.firstMatch
        guard ownerLine.exists else {
            keepTree(ui, "publicly received owner Session entry absent from its selected timeline")
            throw Product("the authorized owner Session must show its received OWNER-SESSION-739 entry in its own timeline")
        }
        guard ownerLineVisible(ownerLine) else {
            keepTree(ui, "owner Session entry could not be realized inside its actual viewport")
            throw Apparatus("cannot stage the owner entry visibly: entry \(ownerLine.frame), timeline \(ownerTimeline.frame), window \(ui.windows.firstMatch.frame)")
        }
        tap(ui, Key.id("session-general"), "General for the authorized To option")
        tap(ui, Key.id("compose-to"), "Drive-authorized To options")
        guard present(ui, Key.id("to-remote-owner-\(privateSession.prefix(8))"), timeout: 15,
                      "the Drive member must be offered the owner's Session in To") else { return }
        ui.typeKey(.escape, modifierFlags: [])
        tap(ui, privateRow, "Select the authorized owner tab before revocation")
        try stagedTrustChange(vox, ["trust", "read", "--node", "remote-owner", agentFp,
                                    "--identity-passphrase-file", ownerPass], env: ownerEnv)
        missingWithin(ui, privateRow, 60, "downgrade to Read must remove the retained owner's Session row")
        guard present(ui, Key.id("compose"), timeout: 15,
                      "revoking the selected Session must fall back to General") else { return }
        XCTAssertNil(locate(ui, Key.id("session-compose")),
                     "PRODUCT: revoked selected Session must not retain its private composer")
        tap(ui, Key.id("compose-to"), "To options after revocation")
        XCTAssertNil(locate(ui, Key.id("to-remote-owner-\(privateSession.prefix(8))")),
                     "PRODUCT: revoked drive must remove the owner's Session To option")
        ui.typeKey(.escape, modifierFlags: [])
        try stagedTrustChange(vox, ["trust", "drive", "--node", "remote-owner", agentFp,
                                    "--identity-passphrase-file", ownerPass], env: ownerEnv)
        guard present(ui, privateRow, timeout: 60, "regrant must restore discovery of the retained owner's Session") else { return }
        print("[proof] SA-1/2/4: three identities; Read-only chat without Session/To; authorized entry and To; revocation removes discovery; regrant restores")

    }

    /// A keyring change waiting for the passphrase is bound to what it changes (D1). Alice is
    /// attached with her keyring window closed, so a change asks for the passphrase. She adds
    /// bob; the prompt names it ("trust bob"). Carol, a newcomer to her room, is offered: carol's
    /// offer shows no prompt, only that a change is waiting; trusting carol there asks first
    /// whether to replace it, and kept, the passphrase typed makes bob's change, not carol's.
    /// Mutant: the prompt shown wherever a change waits → red at "carol's offer must not show
    /// the prompt".
    func testAKeyringChangeWaitsWhereItWasMade() throws {
        let env = ProcessInfo.processInfo.environment
        guard let appPath = env["VOX_PROOF_APP"], let scratchPath = env["VOX_PROOF_SCRATCH"] else {
            throw Apparatus("VOX_PROOF_APP and VOX_PROOF_SCRATCH are set by scripts/app-proofs.sh")
        }
        let vox = URL(fileURLWithPath: appPath).appendingPathComponent("Contents/Helpers/vox").path
        let root = URL(fileURLWithPath: scratchPath).appendingPathComponent("keyring-pending")
        let data = root.appendingPathComponent("data").path
        let config = root.appendingPathComponent("config").path
        guard let knobs = env["VOX_PROOF_KNOBS_VOX"], !knobs.isEmpty else {
            throw Apparatus("VOX_PROOF_KNOBS_VOX is required for this journey's isolated Keychains")
        }
        let aliceKeychain = root.appendingPathComponent("alice.keychain-db").path
        let voxEnv = ["VOX_DATA_DIR": data, "VOX_CONFIG_DIR": config, "VOX_PROXY": "127.0.0.1:0",
                      "VOX_TEST_KEYCHAIN": aliceKeychain]
        // Attached nodes on Alice's daemon can become trusted automatically (#724). Bob and
        // Carol must both be peers on another daemon for this manual-trust journey.
        let carolRoot = root.appendingPathComponent("carol-host")
        let carolKeychain = carolRoot.appendingPathComponent("carol-host.keychain-db").path
        let carolEnv = ["VOX_DATA_DIR": carolRoot.appendingPathComponent("data").path,
                        "VOX_CONFIG_DIR": carolRoot.appendingPathComponent("config").path,
                        "VOX_PROXY": "127.0.0.1:0", "VOX_TEST_KEYCHAIN": carolKeychain]
        let hasKnob = stager.run(["/usr/bin/python3", "-c",
            "import sys; sys.exit(0 if b'VOX_TEST_KEYCHAIN' in open(sys.argv[1],'rb').read() else 1)", knobs], env: [:])
        guard hasKnob.status == 0 else {
            throw Apparatus("cannot stage private Keychains: the daemon test knob is missing")
        }
        for (directory, keychain) in [(root.path, aliceKeychain), (carolRoot.path, carolKeychain)] {
            let madeRoot = stager.run(["/bin/mkdir", "-p", directory], env: [:])
            let madeKeychain = stager.run(["/usr/bin/security", "create-keychain", "-p", "", keychain],
                                         env: ["HOME": directory])
            guard madeRoot.status == 0, madeKeychain.status == 0 else {
                throw Apparatus("cannot create this account's private Keychain: \(madeKeychain.out)")
            }
        }
        let pass = { (name: String) in root.appendingPathComponent("\(name).pass").path }
        for name in ["alice", "bob", "carol"] {
            try stager.write(Data("\(name) identity\n".utf8), to: pass(name))
        }
        try stager.write(Data("pending room\n".utf8), to: pass("room"))
        try stager.write(Data("no\n".utf8), to: config + "/app/login-item")
        // Only owned apparatus daemons use the existing knob to target these private Keychains.
        // The app and every CLI command remain the ordinary bundled binary.
        daemon = try start(knobs, ["daemon", "--listen", "127.0.0.1:0"], env: voxEnv,
                           until: "vox daemon: control socket")
        let carolDaemon = try start(knobs, ["daemon", "--listen", "127.0.0.1:0"], env: carolEnv,
                                    until: "vox daemon: control socket")
        defer { carolDaemon.terminate() }
        for name in ["alice", "bob", "carol"] {
            let nodeEnv = name == "alice" ? voxEnv : carolEnv
            try staged(vox, ["node", "create", name],
                       env: nodeEnv.merging(["VOX_IDENTITY_PASSPHRASE": "\(name) identity"]) { $1 })
            try staged(vox, ["node", "attach", name, "--passphrase-file", pass(name)], env: nodeEnv)
        }
        try staged(vox, ["computer", "personal", "alice"], env: voxEnv)
        let aliceFp = try line(staged(vox, ["id", "--node", "alice"], env: voxEnv)) { $0.count == 52 }
        let bobFp = try line(staged(vox, ["id", "--node", "bob"], env: carolEnv)) { $0.count == 52 }
        let carolFp = try line(staged(vox, ["id", "--node", "carol"], env: carolEnv)) { $0.count == 52 }
        try staged(vox, ["room", "create", "--node", "alice", "--passphrase-file", pass("room"),
                         "--name", "pending"], env: voxEnv)
        let room = try line(staged(vox, ["room", "list", "--node", "alice"], env: voxEnv)) {
            $0.contains(" pending")
        }.split(whereSeparator: \.isWhitespace).first.map(String.init) ?? ""
        let link = try line(staged(vox, ["room", "link", "--node", "alice", room], env: voxEnv)) {
            $0.hasPrefix("vox://")
        }
        // Bob and Carol are connected but untrusted: presentation must be available before trust.
        try staged(vox, ["room", "join", "--node", "bob", "--passphrase-file", pass("room"), link], env: carolEnv)
        // Carol joins: alice is offered carol (K-15).
        try staged(vox, ["room", "join", "--node", "carol", "--passphrase-file", pass("room"), link],
                   env: carolEnv)
        let offerUntil = Date().addingTimeInterval(30)
        var offers = ""
        while Date() < offerUntil && !offers.contains(String(carolFp.prefix(12))) {
            offers = run(vox, ["trust", "offers", "--node", "alice"], env: voxEnv).out
            if !offers.contains(String(carolFp.prefix(12))) { Thread.sleep(forTimeInterval: 0.5) }
        }
        guard offers.contains(String(carolFp.prefix(12))) else {
            throw Apparatus("staging not achieved: alice was never offered carol: `vox trust offers` said \(offers)")
        }

        let ui = voxApp(appPath)
        ui.launchEnvironment = voxEnv
        try launchVox(ui, appPath, env: ui.launchEnvironment, scratch: scratchPath)
        defer { ui.terminate() }
        present(ui, Key.id("attached"), timeout: 60, "the app must open attached as alice")

        // Carol's member action, first: its words give read, with no drive; Trust opens the
        // passphrase form, and then that form's Trust is the only one on screen; left empty, its
        // Trust says the identity's passphrase is needed (alice's has one); Cancel brings back
        // the offer's Trust and Dismiss.
        // In the room she joined, beside her member row.
        tap(ui, Key.id("room-pending"), "pending in the sidebar")
        offers = run(vox, ["trust", "offers", "--node", "alice"], env: voxEnv).out
        guard offers.contains(String(carolFp.prefix(12))) else {
            throw Apparatus("staging no longer holds after opening the app: alice is not offered carol; `vox trust offers` said \(offers)")
        }
        tap(ui, Key.id("member-trust-\(carolFp)"), "Trust beside carol's member row",
            premise: Premise("carol is offered to alice") {
                offers = self.run(vox, ["trust", "offers", "--node", "alice"], env: voxEnv).out
                return (offers.contains(String(carolFp.prefix(12))), "`vox trust offers` said \(offers.debugDescription)")
            })
        let explain = words(ui, Key.id("card-trust-effect"), timeout: 10,
                            "carol's trust card must say what trusting her gives") ?? ""
        XCTAssertFalse(explain.lowercased().contains("drive"),
                       "PRODUCT: the member trust card must say trusting gives read, with no drive (the app gives none); it says \(explain.debugDescription)")
        words(ui, Key.id("card-presented-name"), timeout: 90,
              "Carol must present her own name before Alice trusts her", until: { $0 == "Name it presents: carol" })
        words(ui, Key.id("card-fingerprint"), timeout: 10,
              "the suggested name must keep Carol's whole fingerprint visible", until: {
                  $0.filter { !$0.isWhitespace }.lowercased() == carolFp
              })
        words(ui, Key.id("card-alias"), timeout: 10,
              "Carol's presented name must be the editable local alias default, without typing", until: { $0 == "carol" }, field: true)
        tap(ui, Key.id("card-trust-confirm"), "Trust on carol's member card")
        present(ui, Key.id("keyring-passphrase-continue"), timeout: 15,
                "Trust on carol's offer, the keyring window closed, must ask for the passphrase")
        XCTAssertNil(locate(ui, Key.id("card-trust-confirm")),
                     "PRODUCT: while the passphrase form is open its Trust must be the only one; the card's own Trust still shows")
        tap(ui, Key.id("keyring-passphrase-continue"), "Trust with the passphrase field left empty")
        words(ui, Key.id("card-failed"), timeout: 15,
              "Trust with the field empty, alice's identity having a passphrase, must say it is needed",
              until: { $0.contains("This node's identity has a passphrase") })
        // XCTest can keep this button non-hittable after the failed submit even though it is
        // drawn in the same row as the Trust button just clicked. Click its visible point as a
        // person does, bounded to the attached card. A macOS sheet is allowed to extend below
        // its parent window's AX frame, so that window is not the boundary of what the person
        // sees or can click; the result below still decides whether Cancel worked.
        guard present(ui, Key.id("keyring-passphrase-cancel"), timeout: 10,
                      "the passphrase form must show Cancel") else { return }
        let cancel = el(ui, Key.id("keyring-passphrase-cancel"))
        let cancelFrame = cancel.frame
        let card = el(ui, Key.id("node-card"))
        let cardFrame = card.frame
        func drawn(_ frame: CGRect) -> Bool {
            frame.minX.isFinite && frame.minY.isFinite && frame.maxX.isFinite
                && frame.maxY.isFinite && frame.width > 0 && frame.height > 0
        }
        guard drawn(cancelFrame), drawn(cardFrame), cardFrame.contains(cancelFrame) else {
            keepTree(ui, "Cancel was not visibly inside the passphrase card")
            throw Apparatus("Cancel in the passphrase form has no card-contained click point: \(cancelFrame)")
        }
        let cancelAt = CGPoint(x: cancelFrame.midX, y: cancelFrame.midY)
        let clearBy = Date().addingTimeInterval(20)
        var overlay = systemOverlayOver(cancelAt, targetHittable: cancel.isHittable)
        while overlay != nil, Date() < clearBy {
            Thread.sleep(forTimeInterval: 0.5)
            overlay = systemOverlayOver(cancelAt, targetHittable: cancel.isHittable)
        }
        guard overlay == nil else {
            keepTree(ui, "a system window covered Cancel in the passphrase form")
            throw Apparatus("\(overlay!) covered Cancel in the passphrase form for 20 s")
        }
        card.coordinate(withNormalizedOffset: CGVector(dx: 0, dy: 0))
            .withOffset(CGVector(dx: cancelAt.x - cardFrame.minX,
                                 dy: cancelAt.y - cardFrame.minY)).click()
        present(ui, Key.id("card-trust-confirm"), timeout: 10, "Cancel must bring back the card's Trust")
        tap(ui, Key.id("card-alias"), "Focus Carol's alias after cancelling")
        el(ui, Key.id("card-alias")).typeKey("a", modifierFlags: .command)
        el(ui, Key.id("card-alias")).typeKey(XCUIKeyboardKey.delete.rawValue, modifierFlags: [])
        tap(ui, Key.id("card-close"), "Close Carol's card")
        print("[proof] offer: \(explain.debugDescription); one Trust while the form was open; empty passphrase said needed; Cancel brought Trust back")

        // Bob's change, waiting for the passphrase, named.
        let beforeBobTrust = try staged(vox, ["trust", "list", "--node", "alice"], env: voxEnv)
        guard !beforeBobTrust.contains(bobFp) else {
            throw Apparatus("staging not achieved: Bob must be outside Alice's keyring before manual Trust; `vox trust list` said \(beforeBobTrust)")
        }
        print("[proof] before manual Trust, Alice's public trust list excludes Bob: \(beforeBobTrust.debugDescription)")
        ui.menuBars.menuBarItems["View"].click()
        tap(ui, Key.menuItem("Keyring"), "View > Keyring")
        type(ui, Key.id("keyring-add-fingerprint"), bobFp, "the fingerprint field")
        words(ui, Key.id("keyring-add-alias"), timeout: 90,
              "Bob is connected but untrusted: the editable default must be bob without typing", until: { $0 == "bob" }, field: true)
        tap(ui, Key.id("keyring-trust"), "Trust")
        words(ui, Key.id("keyring-passphrase-why"), timeout: 15,
              "a change waiting for the passphrase must name itself",
              until: { $0.contains("trust bob") })

        // Carol's member action: no prompt there, only that bob's change waits.
        words(ui, Key.id("room-pending"), timeout: 30, "pending's row must say carol's offer waits: \"… joined — trust?\"",
              until: { $0.contains("joined — trust?") })
        tap(ui, Key.id("room-pending"), "pending in the sidebar")
        let offer = Key.id("member-trust-" + carolFp)
        tap(ui, offer, "Trust beside carol's member row",
            premise: Premise("carol is offered to alice") {
                offers = self.run(vox, ["trust", "offers", "--node", "alice"], env: voxEnv).out
                return (offers.contains(String(carolFp.prefix(12))), "`vox trust offers` said \(offers.debugDescription)")
            })
        present(ui, Key.id("card-alias"), timeout: 10, "carol's trust card must open")
        if locate(ui, Key.id("keyring-passphrase")) != nil {
            keepTree(ui, "carol's offer showed the passphrase prompt")
            XCTFail("PRODUCT: carol's trust card must not show the passphrase prompt for bob's change")
        }
        words(ui, Key.id("keyring-waiting"), timeout: 10,
              "carol's trust card must say a keyring change is waiting, and which",
              until: { $0.contains("trust bob") })
        // Trusting carol while bob's waits: asked first; kept.
        tap(ui, Key.id("card-alias"), "Focus Carol's explicit alias")
        el(ui, Key.id("card-alias")).typeKey("a", modifierFlags: .command)
        el(ui, Key.id("card-alias")).typeKey(XCUIKeyboardKey.delete.rawValue, modifierFlags: [])
        type(ui, Key.id("card-alias"), "carol", "carol's explicit local alias field")
        tap(ui, Key.id("card-trust-confirm"), "Trust on carol's member card")
        present(ui, Key.id("keyring-replace-ask"), timeout: 15,
                "a second change waiting for the passphrase must ask before replacing the first")
        tap(ui, Key.id("keyring-replace-no"), "Keep Waiting Change")
        tap(ui, Key.id("card-close"), "Close Carol's card")

        // The passphrase, typed where bob's change waits, makes bob's change only.
        ui.menuBars.menuBarItems["View"].click()
        tap(ui, Key.menuItem("Keyring"), "View > Keyring")
        type(ui, Key.id("keyring-passphrase"), "alice identity", "the keyring's passphrase field")
        tap(ui, Key.id("keyring-passphrase-continue"), "Trust (with the passphrase)")
        let listUntil = Date().addingTimeInterval(30)
        var list = ""
        while Date() < listUntil && !list.contains(bobFp) {
            list = run(vox, ["trust", "list", "--node", "alice"], env: voxEnv).out
            if !list.contains(bobFp) { Thread.sleep(forTimeInterval: 0.5) }
        }
        XCTAssertTrue(list.contains(bobFp) && !list.contains(carolFp),
                      "PRODUCT: the passphrase typed for bob's change must trust bob, and not carol; `vox trust list` says \(list)")
        print("[proof] keyring: bob's change named and waiting; carol's offer showed only the waiting line; a second change asked first; the passphrase trusted bob only")

        // A genuinely disconnected identity has never supplied metadata: manual fallback remains usable.
        let missingEnv = ["VOX_DATA_DIR": root.appendingPathComponent("missing-data").path,
                          "VOX_CONFIG_DIR": root.appendingPathComponent("missing-config").path,
                          "VOX_PROXY": "127.0.0.1:0"]
        let missingFp = try line(staged(vox, ["id", "--identity-passphrase-file", pass("bob")], env: missingEnv)) { $0.count == 52 }
        type(ui, Key.id("keyring-add-fingerprint"), missingFp, "an identity with no connection or presented name")
        words(ui, Key.id("keyring-add-alias"), timeout: 10,
              "a disconnected identity must leave the manual name field empty", until: { $0.isEmpty }, field: true)
        type(ui, Key.id("keyring-add-alias"), "manual-fallback", "the manual fallback alias")
        tap(ui, Key.id("keyring-trust"), "Trust the explicitly named missing-metadata identity")
        keyringPassphraseIfAsked(ui) { self.run(vox, ["trust", "list", "--node", "alice"], env: voxEnv).out.contains(missingFp) }
        words(ui, Key.id("keyring-capability-manual-fallback"), timeout: 30,
              "the manual fallback must remain usable and grant read", until: { $0 == "read" })

        // An explicit local override wins over Carol's authenticated default.
        tap(ui, Key.id("room-pending"), "pending in the sidebar")
        tap(ui, offer, "Carol's still-waiting member action")
        words(ui, Key.id("card-presented-name"), timeout: 30,
              "Carol's authenticated name stays visible beside her full fingerprint", until: { $0 == "Name it presents: carol" })
        words(ui, Key.id("card-directions"), timeout: 10,
              "a presented name must not conceal that Carol is outside the keyring", until: { $0.contains("haven't granted local node trust") })
        tap(ui, Key.id("card-alias"), "Carol's editable default")
        el(ui, Key.id("card-alias")).typeKey("a", modifierFlags: .command)
        el(ui, Key.id("card-alias")).typeKey(XCUIKeyboardKey.delete.rawValue, modifierFlags: [])
        type(ui, Key.id("card-alias"), "local-carol", "the explicit local override")
        tap(ui, Key.id("card-trust-confirm"), "Trust Carol as local-carol")
        keyringPassphraseIfAsked(ui) { self.run(vox, ["trust", "list", "--node", "alice"], env: voxEnv).out.contains(carolFp) }
        // The card stays open on what it did; it is modal, so it is closed before the sidebar.
        tap(ui, Key.id("card-close"), "Close Carol's card")
        ui.menuBars.menuBarItems["View"].click()
        tap(ui, Key.menuItem("Keyring"), "the keyring after accepting Carol")
        words(ui, Key.id("keyring-capability-local-carol"), timeout: 30,
              "the local override is accepted with read", until: { $0 == "read" })
        try staged(vox, ["trust", "add", "--node", "carol", aliceFp, "--name", "alice",
                         "--identity-passphrase-file", pass("carol")], env: carolEnv)

        // Both read and read + drive remain the person's choices through remote rename/reconnect/rejoin.
        var remoteName = "carol"
        for (newName, capability) in [("renamed-carol", "read"), ("carol-again", "read + drive")] {
            if capability == "read + drive" {
                try staged(vox, ["trust", "drive", "--node", "alice", carolFp,
                                 "--identity-passphrase-file", pass("alice")], env: voxEnv)
            }
            try staged(vox, ["node", "rename", remoteName, newName],
                       env: carolEnv.merging(["VOX_IDENTITY_PASSPHRASE": "carol identity"]) { $1 })
            remoteName = newName
            try staged(vox, ["room", "leave", "--node", remoteName, room], env: carolEnv)
            try staged(vox, ["room", "join", "--node", remoteName, "--passphrase-file", pass("room"), link], env: carolEnv)
            tap(ui, Key.id("room-pending"), "pending after the remote node renamed and rejoined")
            words(ui, Key.id("member-local-carol"), timeout: 90,
                  "a remote rename/reconnect/rejoin must leave the member's local alias unchanged", until: { $0.hasPrefix("local-carol,") })
            tap(ui, Key.id("member-local-carol"), "Carol under the retained local alias")
            words(ui, Key.id("card-your-name"), timeout: 10,
                  "the member card must distinguish the local alias", until: { $0 == "Your name: local-carol" })
            words(ui, Key.id("card-presented-name"), timeout: 90,
                  "the member card must refresh only the remote presented name", until: { $0 == "Name it presents: \(remoteName)" })
            tap(ui, Key.id("card-copy-identity"), "Copy the refreshed presented name and fingerprint")
            XCTAssertEqual(NSPasteboard.general.string(forType: .string), "\(remoteName) <\(carolFp)>",
                           "PRODUCT: a copied presented identity must carry the remote self-name and the unchanged full fingerprint")
            tap(ui, Key.id("card-close"), "Close Carol's card")
            ui.menuBars.menuBarItems["View"].click()
            tap(ui, Key.menuItem("Keyring"), "the keyring after remote rename/reconnect/rejoin")
            words(ui, Key.id("keyring-capability-local-carol"), timeout: 30,
                  "remote metadata must leave the existing \(capability) grant unchanged", until: { $0 == capability })
            let ring = run(vox, ["trust", "list", "--node", "alice"], env: voxEnv).out
            XCTAssertTrue(ring.contains(carolFp) && ring.contains("local-carol") && ring.contains(capability),
                          "PRODUCT: local alias and \(capability) must survive the remote rename/rejoin: \(ring)")
            let control = "PRESENTED-NAMES-\(remoteName)-CONTROL"
            try staged(vox, ["room", "post", "--node", "alice", room, control], env: voxEnv)
            var read = ""
            let untilRead = Date().addingTimeInterval(60)
            while Date() < untilRead && !read.contains(control) {
                read = run(vox, ["room", "read", "--node", remoteName, room], env: carolEnv).out
                if !read.contains(control) { Thread.sleep(forTimeInterval: 0.5) }
            }
            XCTAssertTrue(read.contains(control), "PRODUCT: the retained \(capability) grant must still permit actual room communication: \(read)")
        }
        print("[proof] #796 app: pretrust presented name/fingerprint/state; defaults accepted without typing; missing metadata manual fallback; local override and both read/drive grants retained across remote renames/rejoins; refreshed card and copied identity; real granted chat")

    }

    /// Disposable native membership journey; all room traffic uses the bundled CLI and app.
    /// Bob is removed; a never-removed member presenting Bob's name under another fingerprint
    /// ("twin", node `bob`, alice's alias `Bob`) is the same-room control.
    func testRoomMembershipRemovalAndReadmission() throws {
        let env = ProcessInfo.processInfo.environment
        guard let appPath = env["VOX_PROOF_APP"], let scratch = env["VOX_PROOF_SCRATCH"],
              let knobs = env["VOX_PROOF_KNOBS_VOX"] else {
            throw Apparatus("native app, scratch and private-Keychain daemon are required")
        }
        let vox = appPath + "/Contents/Helpers/vox"
        let root = URL(fileURLWithPath: scratch).appendingPathComponent("membership-native")
        guard stager.run(["/bin/mkdir", "-p", root.path], env: [:]).status == 0 else {
            throw Apparatus("cannot create membership scratch root")
        }
        for name in ["alice", "bob", "twin"] {
            let made = stager.run(["/usr/bin/security", "create-keychain", "-p", "",
                                   root.appendingPathComponent("\(name).keychain-db").path],
                                  env: ["HOME": root.path])
            guard made.status == 0 else { throw Apparatus("private Keychain \(name): \(made.out)") }
        }
        func nodeEnv(_ dir: String) -> [String: String] {
            ["HOME": root.path, "VOX_DATA_DIR": root.appendingPathComponent(dir + "/data").path,
             "VOX_CONFIG_DIR": root.appendingPathComponent(dir + "/config").path,
             "VOX_PROXY": "127.0.0.1:0",
             "VOX_TEST_KEYCHAIN": root.appendingPathComponent("\(dir).keychain-db").path]
        }
        // Bob and the twin are both node `bob`; only their profiles and fingerprints differ.
        let alice = nodeEnv("alice"), bob = nodeEnv("bob"), twin = nodeEnv("twin")
        let pass = root.appendingPathComponent("pass").path
        try stager.write(Data("membership pass\n".utf8), to: pass)
        daemon = try start(knobs, ["daemon", "--listen", "127.0.0.1:0"], env: alice,
                           until: "vox daemon: control socket")
        peer = try start(knobs, ["daemon", "--listen", "127.0.0.1:0"], env: bob,
                         until: "vox daemon: control socket")
        trustPeer = try start(knobs, ["daemon", "--listen", "127.0.0.1:0"], env: twin,
                              until: "vox daemon: control socket")
        for (name, e) in [("alice", alice), ("bob", bob), ("bob", twin)] {
            try staged(vox, ["node", "create", name],
                       env: e.merging(["VOX_IDENTITY_PASSPHRASE": "membership pass"]) { $1 })
            try staged(vox, ["node", "attach", name, "--passphrase-file", pass], env: e)
        }
        let aliceFp = try line(staged(vox, ["id", "--node", "alice"], env: alice)) { $0.count == 52 }
        let bobFp = try line(staged(vox, ["id", "--node", "bob"], env: bob)) { $0.count == 52 }
        let twinFp = try line(staged(vox, ["id", "--node", "bob"], env: twin)) { $0.count == 52 }
        guard twinFp != bobFp else { throw Apparatus("twin and Bob share fingerprint \(bobFp)") }
        // `Bob` differs from `bob` only by case: the CLI keyring accepts it, and the app must
        // disambiguate the clash by fingerprint (ADR-028 K-4). Bob and the twin trust each other
        // through the ordinary keyring, so the twin's own posts are a second author's sender chain.
        for (name, fp, alias, e) in [("alice", bobFp, "bob", alice), ("alice", twinFp, "Bob", alice),
                                     ("bob", aliceFp, "alice", bob), ("bob", aliceFp, "alice", twin),
                                     ("bob", twinFp, "twin", bob), ("bob", bobFp, "bob", twin)] {
            try staged(vox, ["trust", "add", "--node", name, fp, "--name", alias,
                             "--identity-passphrase-file", pass], env: e)
        }
        func makeRoom(_ name: String, _ joiners: [[String: String]]) throws -> String {
            try staged(vox, ["room", "create", "--node", "alice", "--passphrase-file", pass,
                             "--name", name], env: alice)
            let listing = try staged(vox, ["room", "list", "--node", "alice"], env: alice)
            let room = try line(listing) { $0.contains(" " + name) }
                .split(whereSeparator: \.isWhitespace).first.map(String.init) ?? ""
            guard !room.isEmpty else { throw Apparatus("no room id in \(listing)") }
            let link = try line(staged(vox, ["room", "link", "--node", "alice", room], env: alice)) { $0.hasPrefix("vox://") }
            for e in joiners {
                try staged(vox, ["room", "join", "--node", "bob", "--passphrase-file", pass, link], env: e)
            }
            return room
        }
        let room = try makeRoom("membership-proof", [bob, twin])
        let other = try makeRoom("membership-control", [bob])
        func post(_ room: String, _ text: String) throws {
            try staged(vox, ["room", "post", "--node", "alice", room, text], env: alice)
        }
        /// A post authored by the never-removed twin, its own sender chain, by the shipped CLI.
        func twinPost(_ text: String) throws {
            try staged(vox, ["room", "post", "--node", "bob", room, text], env: twin)
        }
        /// The twin's own entry hash for `text`, from its own `--json` read.
        func twinEntry(_ text: String) -> String? {
            let rows = run(vox, ["room", "read", "--node", "bob", "--json", room], env: twin).out
            for line in rows.split(separator: "\n") {
                guard let row = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any],
                      row["text"] as? String == text, row["author"] as? String == twinFp else { continue }
                return row["entry_hash"] as? String
            }
            return nil
        }
        func reads(_ e: [String: String], _ room: String) -> (status: Int32, out: String) {
            run(vox, ["room", "read", "--node", "bob", room], env: e)
        }
        func waitFor(_ room: String, _ texts: [String], seconds: TimeInterval = 60,
                     as e: [String: String]? = nil) -> String {
            let end = Date().addingTimeInterval(seconds)
            var last = ""
            repeat {
                let read = reads(e ?? bob, room)
                last = "status \(read.status): \(read.out)"
                if read.status == 0 && texts.allSatisfy({ read.out.contains($0) }) { return last }
                Thread.sleep(forTimeInterval: 0.5)
            } while Date() < end
            return last
        }
        /// Every entry the node holds, readable or not, as the shipped `--hashes` lists them.
        func holds(_ e: [String: String], _ ids: [String], seconds: TimeInterval) -> (all: Bool, said: String) {
            let end = Date().addingTimeInterval(seconds)
            var said = ""
            repeat {
                let r = run(vox, ["room", "read", "--node", "bob", room, "--hashes"], env: e)
                said = "status \(r.status): \(r.out)"
                if r.status == 0 && ids.allSatisfy({ r.out.contains($0) }) { return (true, said) }
                Thread.sleep(forTimeInterval: 0.5)
            } while Date() < end
            return (false, said)
        }
        func roster(_ e: [String: String], until: (String) -> Bool, seconds: TimeInterval = 60) -> (holds: Bool, said: String) {
            let end = Date().addingTimeInterval(seconds)
            var said = ""
            repeat {
                let r = run(vox, ["room", "roster", "--node", "bob", room], env: e)
                said = "status \(r.status): \(r.out)"
                if r.status == 0 && until(r.out) { return (true, said) }
                Thread.sleep(forTimeInterval: 0.5)
            } while Date() < end
            return (false, said)
        }
        try post(room, "NATIVE-BEFORE")
        let before = waitFor(room, ["NATIVE-BEFORE"])
        guard before.contains("NATIVE-BEFORE") else { throw Apparatus("initial paired room delivery: \(before)") }
        let twinBefore = waitFor(room, ["NATIVE-BEFORE"], as: twin)
        guard twinBefore.contains("NATIVE-BEFORE") else { throw Apparatus("twin initial delivery: \(twinBefore)") }
        // Premise: the ordinary Twin -> Bob trust/consent path actually delivers a second author.
        try twinPost("NATIVE-TWIN-BEFORE")
        let twinAuthored = waitFor(room, ["NATIVE-TWIN-BEFORE"])
        guard twinAuthored.contains("NATIVE-TWIN-BEFORE") else {
            throw Apparatus("ordinary twin-authored delivery to Bob before removal: \(twinAuthored)")
        }
        try post(other, "NATIVE-OTHER-BEFORE")
        let controlBefore = waitFor(other, ["NATIVE-OTHER-BEFORE"])
        guard controlBefore.contains("NATIVE-OTHER-BEFORE") else { throw Apparatus("other-room premise: \(controlBefore)") }
        try stager.write(Data("no\n".utf8), to: alice["VOX_CONFIG_DIR"]! + "/app/login-item")
        try staged(vox, ["computer", "personal", "alice"], env: alice)
        let ui = voxApp(appPath)
        ui.launchEnvironment = alice
        try launchVox(ui, appPath, env: alice, scratch: scratch)
        let bobRow = "member-bob#" + bobFp.prefix(6), twinRow = "member-Bob#" + twinFp.prefix(6)
        let bobMember = member(vox, alice, room, bobFp, "bob")
        let twinMember = member(vox, alice, room, twinFp, "twin")
        guard tap(ui, Key.id("room-membership-proof"), "the membership proof room"),
              present(ui, Key.id(bobRow), timeout: 60,
                      "Bob must be shown disambiguated by fingerprint from a same-name member", premise: bobMember),
              present(ui, Key.id(twinRow), timeout: 60,
                      "the same-name twin must be shown disambiguated by fingerprint", premise: twinMember) else { return }
        keepTree(ui, "same-name members disambiguated by fingerprint")
        // Both have read NATIVE-BEFORE. Detaching closes their live connections before this
        // second message exists, so it is genuinely unseen by each at Bob's removal.
        try staged(vox, ["node", "detach", "bob"], env: bob)
        try staged(vox, ["node", "detach", "bob"], env: twin)
        try post(room, "NATIVE-UNSEEN-BEFORE")
        guard tap(ui, Key.id("member-manage-membership"), "room membership management"),
              tap(ui, Key.id("room-remove-" + bobFp), "remove Bob's full fingerprint") else { return }
        guard present(ui, Key.showing(bobFp), timeout: 10, "the exact fingerprint being removed") else { return }
        keepTree(ui, "exact fingerprint removal confirmation")
        guard tap(ui, Key.id("room-membership-confirm"), "confirm removal") else { return }
        guard let removal = words(ui, Key.id("room-membership-result"), timeout: 60,
                                  "removal must distinguish local application from propagation",
                                  until: { $0.contains(bobFp) && $0.contains("was applied on this node")
                                      && $0.contains("Propagation to other nodes is unknown") }) else { return }
        keepTree(ui, "local removal result and unknown propagation")
        print("[proof] removal \(removal)")
        guard tap(ui, Key.showing("Done"), "close membership sheet") else { return }
        let rowGoneBy = Date().addingTimeInterval(30)
        while locate(ui, Key.id("member-remove-" + bobFp)) != nil && Date() < rowGoneBy {
            Thread.sleep(forTimeInterval: 0.25)
        }
        keepTree(ui, "exact-fingerprint removal leaves the same-name twin")
        XCTAssertNil(locate(ui, Key.id("member-remove-" + bobFp)),
                     "PRODUCT: the removed exact fingerprint is still listed as a room member")
        guard present(ui, Key.id("member-remove-" + twinFp), timeout: 10,
                      "removing Bob's exact fingerprint must leave the same-name twin a member",
                      premise: twinMember) else { return }
        let aliceRoster = try staged(vox, ["room", "roster", "--node", "alice", room], env: alice)
        checkNonUI {
            XCTAssertFalse(aliceRoster.contains(bobFp), "PRODUCT: alice's roster still lists removed Bob: \(aliceRoster)")
            XCTAssertTrue(aliceRoster.contains(twinFp), "PRODUCT: exact-fingerprint removal dropped the same-name twin: \(aliceRoster)")
        }
        try post(room, "NATIVE-DURING")
        try post(other, "NATIVE-OTHER-AFTER")
        guard let unseen = posted(vox, alice, room, "NATIVE-UNSEEN-BEFORE"),
              let duringRow = posted(vox, alice, room, "NATIVE-DURING") else {
            throw Apparatus("alice's own read lacks the NATIVE-UNSEEN-BEFORE or NATIVE-DURING entry")
        }
        try staged(vox, ["node", "attach", "bob", "--passphrase-file", pass], env: bob)
        try staged(vox, ["node", "attach", "bob", "--passphrase-file", pass], env: twin)
        let controlAfter = waitFor(other, ["NATIVE-OTHER-AFTER"])
        let returnerControl = controlAfter.contains("NATIVE-OTHER-AFTER")
        if !returnerControl {
            print("[proof] APPARATUS/dependency #1163: never-removed other-room returner did not recover: \(controlAfter)")
        }
        // Never-removed same-room control: its node was locked, it never left the room, so it reads
        // what it missed offline, written under alice's key it already holds (forward-only covers a
        // member that leaves the room and comes back, not one that was offline).
        let twinDuring = waitFor(room, ["NATIVE-UNSEEN-BEFORE", "NATIVE-DURING"], as: twin)
        let twinReturned = twinDuring.contains("NATIVE-DURING")
        let propagated = roster(twin, until: { !$0.contains(bobFp) && $0.contains(aliceFp) })
        // A second author's removal-period post, made only once the twin has applied the removal.
        var twinDuringId: String?
        if propagated.holds {
            try twinPost("NATIVE-TWIN-DURING")
            twinDuringId = twinEntry("NATIVE-TWIN-DURING")
        }
        let twinReadmit = run(vox, ["room", "readmit-member", "--node", "bob", room, bobFp], env: twin)
        let trust = try staged(vox, ["trust", "list", "--node", "alice"], env: alice)
        let otherRoster = try staged(vox, ["room", "roster", "--node", "alice", other], env: alice)
        let during = waitFor(room, ["NATIVE-DURING"], seconds: 20)
        let bobRosterRemoved = run(vox, ["room", "roster", "--node", "bob", room], env: bob)
        checkNonUI {
            XCTAssertTrue(trust.contains(bobFp), "PRODUCT: room removal must preserve global trust: \(trust)")
            XCTAssertTrue(otherRoster.contains(bobFp), "PRODUCT: room removal must leave Bob in the other room: \(otherRoster)")
            XCTAssertTrue(twinReturned, "\(returnerControl ? "PRODUCT: a never-removed member must receive room activity after returning" : "APPARATUS/dependency #1163: returner continuity was not established"): \(twinDuring)")
            XCTAssertTrue(!twinReturned || twinDuring.contains("NATIVE-UNSEEN-BEFORE"),
                          "PRODUCT: a never-removed member whose node was locked must read what was posted while it was offline: \(twinDuring)")
            XCTAssertTrue(propagated.holds, "PRODUCT: Bob's removal must reach the never-removed member: \(propagated.said)")
            XCTAssertTrue(twinReadmit.status != 0, "PRODUCT: a non-creator readmitted Bob: \(twinReadmit.out)")
            XCTAssertFalse(during.contains("NATIVE-DURING"), "PRODUCT: removed Bob received future room activity: \(during)")
            XCTAssertFalse(during.contains("NATIVE-UNSEEN-BEFORE"), "PRODUCT: removed Bob newly received unseen pre-removal activity: \(during)")
            XCTAssertFalse(during.contains("NATIVE-TWIN-DURING"), "PRODUCT: removed Bob received the twin's removal-period activity: \(during)")
        }
        print("[proof] before=\(before) removed=\(during) other=\(controlAfter) trust=\(trust) twin=\(twinDuring) twinRoster=\(propagated.said) twinReadmit=\(twinReadmit.status): \(twinReadmit.out) bobRosterWhileRemoved=\(bobRosterRemoved.status): \(bobRosterRemoved.out)")
        // The inspector's button opened removal above. After that sheet, XCTest finds no hit point
        // on it while it is drawn unobstructed and enabled (UI tree and screen at this step), so
        // readmission opens the same sheet from Room › Remove or Readmit Member…, a person's path.
        ui.menuBars.menuBarItems["Room"].click()
        guard tap(ui, Key.menuItem("Remove or Readmit Member…"), "Room › Remove or Readmit Member…"),
              tap(ui, Key.id("room-readmit-fingerprint"), "full readmission fingerprint") else { return }
        el(ui, Key.id("room-readmit-fingerprint")).typeText(bobFp)
        guard tap(ui, Key.showing("Review Readmission"), "review exact readmission"),
              present(ui, Key.showing(bobFp), timeout: 10, "the exact fingerprint to readmit") else { return }
        keepTree(ui, "exact fingerprint readmission confirmation")
        guard tap(ui, Key.id("room-membership-confirm"), "confirm readmission") else { return }
        guard let admission = words(ui, Key.id("room-membership-result"), timeout: 60,
                                    "readmission must report local application and unknown propagation",
                                    until: { $0.contains(bobFp) && $0.contains("was applied on this node")
                                        && $0.contains("Propagation to other nodes is unknown")
                                        && $0.contains("does not restore history") }) else { return }
        keepTree(ui, "local readmission result and unknown propagation")
        print("[proof] readmission \(admission)")
        guard tap(ui, Key.showing("Done"), "close readmission sheet"),
              present(ui, Key.id("member-remove-" + bobFp), timeout: 30,
                      "the readmitted exact fingerprint must be listed again", premise: bobMember),
              present(ui, Key.id("member-remove-" + twinFp), timeout: 10,
                      "the same-name twin must remain listed after Bob's readmission", premise: twinMember) else { return }
        keepTree(ui, "readmitted Bob beside the same-name twin")
        try post(room, "NATIVE-AFTER")
        guard let afterRow = posted(vox, alice, room, "NATIVE-AFTER") else {
            throw Apparatus("alice's own read lacks the NATIVE-AFTER entry")
        }
        let after = waitFor(room, ["NATIVE-AFTER"], seconds: 90)
        let twinAfter = waitFor(room, ["NATIVE-AFTER"], as: twin)
        // The twin authors fresh activity only after it has itself observed the creator's
        // readmission, both as governance (its roster lists Bob again) and as Alice's chain tip
        // past it (it renders NATIVE-AFTER, authored after the readmission). Its sender
        // chain/key package must then reach Bob on the readmitted side; a red here is PRODUCT.
        let reAdmitted = roster(twin, until: { $0.contains(bobFp) })
        var twinFresh = "not posted: the twin never observed the readmission and Alice's later post"
        var twinFreshId: String?
        if reAdmitted.holds && twinAfter.contains("NATIVE-AFTER") {
            try twinPost("NATIVE-TWIN-AFTER")
            twinFreshId = twinEntry("NATIVE-TWIN-AFTER")
            twinFresh = waitFor(room, ["NATIVE-TWIN-AFTER"], seconds: 90)
        }
        // Causal barrier: Bob's node holds the unseen and removal-period entries themselves, so
        // their absence from what it renders is the product's choice, not a sync still under way.
        let barrierIds = [unseen.id, duringRow.id, afterRow.id] + [twinDuringId, twinFreshId].compactMap { $0 }
        let barrier = holds(bob, barrierIds, seconds: 60)
        let settled = reads(bob, room)
        let rendered = "status \(settled.status): \(settled.out)"
        print("[proof] ids unseen=\(unseen.id) during=\(duringRow.id) after=\(afterRow.id) twinDuring=\(twinDuringId ?? "none") twinAfter=\(twinFreshId ?? "none") bobHolds=\(barrier.said)")
        checkNonUI {
            XCTAssertTrue(after.contains("NATIVE-AFTER"),
                          "\(returnerControl ? "PRODUCT: eligible forward activity must arrive after readmission" : "APPARATUS/dependency #1163: returner continuity was not established"): \(after)")
            XCTAssertTrue(twinAfter.contains("NATIVE-AFTER"), "PRODUCT: the never-removed twin must receive forward activity: \(twinAfter)")
            XCTAssertTrue(reAdmitted.holds, "PRODUCT: Bob's readmission must reach the never-removed member: \(reAdmitted.said)")
            XCTAssertNotNil(twinDuringId, "APPARATUS: the twin's removal-period post has no entry of its own to bind the barrier")
            XCTAssertNotNil(twinFreshId, "APPARATUS: the twin's post-readmission post has no entry of its own to bind the barrier")
            XCTAssertTrue(twinFresh.contains("NATIVE-TWIN-AFTER"),
                          "PRODUCT: Bob must read a never-removed member's fresh post made after it observed the readmission: \(twinFresh)")
            XCTAssertTrue(barrier.all,
                          "APPARATUS: causal barrier not reached; Bob's node does not hold the unseen/removal-period entries, so a negative would be timing-only: \(barrier.said)")
            XCTAssertFalse(rendered.contains("NATIVE-DURING"), "PRODUCT: readmission must not backfill removal-period activity: \(rendered)")
            XCTAssertFalse(rendered.contains("NATIVE-TWIN-DURING"), "PRODUCT: readmission must not backfill another member's removal-period activity: \(rendered)")
            XCTAssertFalse(rendered.contains("NATIVE-UNSEEN-BEFORE"), "PRODUCT: readmission must not backfill unseen pre-removal activity: \(rendered)")
            XCTAssertTrue(rendered.contains("NATIVE-BEFORE"), "PRODUCT: already-read activity must remain after readmission: \(rendered)")
            XCTAssertTrue(rendered.contains("NATIVE-TWIN-BEFORE"), "PRODUCT: already-read twin activity must remain after readmission: \(rendered)")
            XCTAssertTrue(returnerControl, "APPARATUS/dependency #1163: never-removed other-room returner continuity: \(controlAfter)")
        }
        print("[proof] readmitted=\(rendered) twinAfter=\(twinAfter) twinFresh=\(twinFresh) twinRosterReadmitted=\(reAdmitted.said)")
    }

    /// A remote room's retained message is recovered after the displayed forward mark expires,
    /// without another post or reopening the room. All staging uses the shipped CLI.
    func testRoomTimelineRecoversAfterItsDisplayedMarkIsPruned() throws {
        let env = ProcessInfo.processInfo.environment
        guard let appPath = env["VOX_PROOF_APP"], let scratchPath = env["VOX_PROOF_SCRATCH"] else {
            throw Apparatus("VOX_PROOF_APP and VOX_PROOF_SCRATCH are required")
        }
        let vox = appPath + "/Contents/Helpers/vox"
        let root = URL(fileURLWithPath: scratchPath).appendingPathComponent("timeline-recovery")
        guard let knobs = env["VOX_PROOF_KNOBS_VOX"], !knobs.isEmpty else {
            throw Apparatus("VOX_PROOF_KNOBS_VOX is required for this journey's isolated Keychains")
        }
        let madeRoot = stager.run(["/bin/mkdir", "-p", root.path], env: [:])
        let hasKnob = stager.run(["/usr/bin/python3", "-c",
            "import sys; sys.exit(0 if b'VOX_TEST_KEYCHAIN' in open(sys.argv[1],'rb').read() else 1)", knobs], env: [:])
        guard madeRoot.status == 0, hasKnob.status == 0 else {
            throw Apparatus("cannot stage scratch Keychains: the directory or daemon test knob is missing")
        }
        for name in ["alice", "bob"] {
            let keychain = root.appendingPathComponent("\(name).keychain-db").path
            let madeKeychain = stager.run(["/usr/bin/security", "create-keychain", "-p", "", keychain],
                                         env: ["HOME": root.path])
            guard madeKeychain.status == 0 else {
                throw Apparatus("cannot create \(name)'s private Keychain: \(madeKeychain.out)")
            }
        }
        func nodeEnv(_ name: String) -> [String: String] {
            ["VOX_DATA_DIR": root.appendingPathComponent(name + "/data").path,
             "VOX_CONFIG_DIR": root.appendingPathComponent(name + "/config").path,
             "VOX_PROXY": "127.0.0.1:0",
             "VOX_TEST_KEYCHAIN": root.appendingPathComponent("\(name).keychain-db").path]
        }
        let firstFailure = root.appendingPathComponent("member-observation.fail").path
        let alice = nodeEnv("alice").merging(["VOX_TEST_MEMBER_OBSERVATION_FAIL_FILE": firstFailure]) { $1 }
        let bob = nodeEnv("bob")
        let pass = root.appendingPathComponent("pass").path
        try stager.write(Data("recovery pass\n".utf8), to: pass)
        // Only these owned apparatus daemons target private Keychains through real Security APIs.
        // The app and every CLI invocation remain the ordinary bundled binary.
        daemon = try start(knobs, ["daemon", "--listen", "127.0.0.1:0"], env: alice,
                           until: "vox daemon: control socket")
        let remote = try start(knobs, ["daemon", "--listen", "127.0.0.1:0"], env: bob,
                               until: "vox daemon: control socket")
        defer { remote.terminate() }
        for (name, environment) in [("alice", alice), ("bob", bob)] {
            try staged(vox, ["node", "create", name],
                       env: environment.merging(["VOX_IDENTITY_PASSPHRASE": "recovery pass"]) { $1 })
            try staged(vox, ["node", "attach", name, "--passphrase-file", pass], env: environment)
        }
        let aliceFp = try line(staged(vox, ["id", "--node", "alice"], env: alice)) { $0.count == 52 }
        let bobFp = try line(staged(vox, ["id", "--node", "bob"], env: bob)) { $0.count == 52 }
        try staged(vox, ["room", "create", "--node", "bob", "--passphrase-file", pass, "--name", "recovery"], env: bob)
        let room = try line(staged(vox, ["room", "list", "--node", "bob"], env: bob)) {
            $0.contains(" recovery")
        }.split(whereSeparator: \.isWhitespace).first.map(String.init) ?? ""
        let link = try line(staged(vox, ["room", "link", "--node", "bob", room], env: bob)) { $0.hasPrefix("vox://") }
        try staged(vox, ["room", "join", "--node", "alice", "--passphrase-file", pass, link], env: alice)
        for (name, fp, alias, environment) in [("alice", bobFp, "bob", alice), ("bob", aliceFp, "alice", bob)] {
            try staged(vox, ["trust", "add", "--node", name, fp, "--name", alias,
                             "--identity-passphrase-file", pass], env: environment)
        }
        try stager.write(Data("no\n".utf8), to: alice["VOX_CONFIG_DIR"]! + "/app/login-item")
        try staged(vox, ["computer", "personal", "alice"], env: alice)
        try staged(vox, ["room", "post", "--node", "bob", room, "RECOVERY-OLD"], env: bob)
        let firstGate = root.appendingPathComponent("first-roster-gate").path
        guard stager.run(["/bin/mkdir", "-p", firstGate], env: [:]).status == 0 else {
            throw Apparatus("cannot create the first-roster scheduling directory")
        }
        try stager.write(Data(), to: firstGate + "/hold-before-initial")
        try stager.write(Data(), to: firstGate + "/hold-before-watch")
        let ui = voxApp(appPath)
        ui.launchEnvironment = alice.merging(["VOX_PROOF_ROSTER_GATE": firstGate]) { $1 }
        try launchVox(ui, appPath, env: ui.launchEnvironment, scratch: scratchPath)
        defer { ui.terminate() }
        func timelineBody(_ text: String, timeout: TimeInterval, _ outcome: String) -> Bool {
            guard windowReadable(ui) else { return false }
            func drawn(_ frame: CGRect) -> Bool {
                frame.minX.isFinite && frame.minY.isFinite && frame.maxX.isFinite
                    && frame.maxY.isFinite && frame.width > 0 && frame.height > 0
            }
            let until = Date().addingTimeInterval(timeout)
            while Date() < until {
                if let timeline = locate(ui, Key.id("timeline")), drawn(timeline.frame) {
                    let bounds = timeline.frame
                    let windows = ui.windows.allElementsBoundByIndex.map(\.frame).filter(drawn)
                    // A sidebar preview contains this marker too. Require the exact message
                    // body drawn inside the timeline; the application query also finds text
                    // that XCTest omits from its window-scoped query (#684).
                    let matches = ui.descendants(matching: .any).matching(
                        NSPredicate(format: "label == %@ OR value == %@", text, text)
                    ).allElementsBoundByIndex
                    if matches.contains(where: { body in
                        let frame = body.frame
                        return drawn(frame) && bounds.contains(frame)
                            && windows.contains(where: { $0.contains(frame) })
                    }) { return true }
                }
                Thread.sleep(forTimeInterval: 0.25)
            }
            keepTree(ui, "the timeline did not display the exact message body \(text)")
            XCTFail("PRODUCT: \(outcome); no exact \(text.debugDescription) body is visible inside the timeline. The app shows: \(onScreen(ui))")
            return false
        }
        // Refuse one actual MemberObservation RPC while Alice remains Ready. Both app
        // roster writers are held before the request so no successful baseline can win.
        guard words(ui, Key.id("machine-alice"), timeout: 60, "Alice must be Ready before the fault",
                    until: { $0 == "alice Ready" }) != nil else { return }
        tap(ui, Key.id("room-recovery"), "the remote recovery room")
        func waitFirstMarker(_ name: String) throws {
            let until = Date().addingTimeInterval(90)
            while Date() < until {
                if stager.run(["/bin/test", "-e", firstGate + "/" + name], env: [:]).status == 0 { return }
                Thread.sleep(forTimeInterval: 0.2)
            }
            if name.hasPrefix("published-rejected") {
                // Staging was reached (its held marker was observed); the app then failed to
                // reject the stale completion it was handed.
                XCTFail("PRODUCT: the stale first-roster completion was not rejected (no \(name) within 90 s)")
                return
            }
            throw Apparatus("first-roster scheduling did not reach \(name)")
        }
        try waitFirstMarker("held-before-initial")
        let fullRecovery = String(link.dropFirst("vox://".count).prefix { $0 != "?" && $0 != "/" })
        guard fullRecovery.count == 52 else { throw Apparatus("recovery link has no full room identity") }
        try stager.write(Data(fullRecovery.utf8), to: firstFailure)
        guard stager.run(["/bin/rm", "-f", firstGate + "/hold-before-initial"], env: [:]).status == 0 else {
            throw Apparatus("cannot release the initial roster request")
        }
        let consumed = URL(fileURLWithPath: firstFailure).deletingPathExtension().appendingPathExtension("consumed").path
        let consumedUntil = Date().addingTimeInterval(60)
        while Date() < consumedUntil && stager.run(["/bin/test", "-e", consumed], env: [:]).status != 0 {
            Thread.sleep(forTimeInterval: 0.2)
        }
        guard stager.run(["/bin/test", "-e", consumed], env: [:]).status == 0 else {
            throw Apparatus("the real first membership RPC was not refused")
        }
        guard words(ui, Key.id("member-observation-unavailable"), timeout: 30,
                    "the real first-read refusal must be visible",
                    until: { $0.contains("membership observation was refused") }) != nil,
              words(ui, Key.id("machine-alice"), timeout: 10, "the node must stay Ready through the refusal",
                    until: { $0 == "alice Ready" }) != nil else { return }
        XCTAssertNil(locate(ui, Key.id("node-stopped")),
                     "PRODUCT: a roster RPC refusal must not stop the ready node or its observer")
        guard stager.run(["/bin/rm", "-f", firstGate + "/hold-before-watch"], env: [:]).status == 0 else {
            throw Apparatus("cannot release the fresh watcher request")
        }
        guard words(ui, Key.id("room-tab-members"), timeout: 90,
                    "the first successful populated roster must recover in the same selection",
                    until: { $0 == "2 members" }) != nil else { return }
        XCTAssertNil(locate(ui, Key.id("node-stopped")),
                     "PRODUCT: the same selected room must recover without an observer restart")
        for _ in 0..<2 {
            _ = stager.run(["/bin/rm", "-f", firstGate + "/published-watch"], env: [:])
            try waitFirstMarker("published-watch")
            XCTAssertNil(locate(ui, Key.id("join-\(bobFp)")),
                         "PRODUCT: a failed first roster read must not seed an empty baseline")
        }
        guard timelineBody("RECOVERY-OLD", timeout: 60,
                           "the old remote message body must be visible before pruning") else { return }
        guard present(ui, Key.id("member-bob"), timeout: 30,
                      "the initial authoritative room page and roster must be displayed before pruning") else { return }
        let pids = proofApps()
        guard pids.count == 1, let pid = pids.first,
              executable(pid) == resolved(appPath + "/Contents/MacOS/Vox") else {
            throw Apparatus("staging not achieved: the scratch proof app PID is ambiguous")
        }
        guard stager.run(["/bin/kill", "-STOP", String(pid)], env: [:]).status == 0 else {
            throw Apparatus("the scratch app could not be paused")
        }
        defer { _ = stager.run(["/bin/kill", "-CONT", String(pid)], env: [:]) }
        Thread.sleep(forTimeInterval: 31)
        try staged(vox, ["room", "post", "--node", "bob", room, "RECOVERY-KEPT"], env: bob)
        try staged(vox, ["room", "retention", "--node", "bob", room, "30"], env: bob)
        var history = "", pruned = false
        func completeKept(_ history: String) -> Bool {
            history.split(separator: "\n").contains { line in
                guard let row = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any] else { return false }
                return row["text"] as? String == "RECOVERY-KEPT" && row["owed"] as? Bool == false
            }
        }
        let until = Date().addingTimeInterval(20)
        while Date() < until {
            history = run(vox, ["room", "read", "--node", "alice", room, "--json"], env: alice).out
            if completeKept(history) && !history.contains("RECOVERY-OLD") { pruned = true; break }
            Thread.sleep(forTimeInterval: 0.25)
        }
        try staged(vox, ["room", "retention", "--node", "bob", room, "forever"], env: bob)
        guard pruned else { throw Apparatus("pruning not established with a retained complete message: \(history)") }
        let retained = run(vox, ["room", "read", "--node", "alice", room, "--json"], env: alice).out
        guard completeKept(retained) && !retained.contains("RECOVERY-OLD") else {
            throw Apparatus("the kept message expired before forever retention was restored: \(retained)")
        }
        guard stager.run(["/bin/kill", "-CONT", String(pid)], env: [:]).status == 0 else {
            throw Apparatus("the scratch app could not be resumed")
        }
        guard timelineBody("RECOVERY-KEPT", timeout: 30,
                           "after its old displayed mark is pruned, the timeline must show the retained message body without another post") else { return }
        guard present(ui, Key.id("member-bob"), timeout: 10,
                      "the recovered room's inspector must still show its remote member") else { return }
        print("[proof] timeline: displayed OLD; shipped CLI confirmed OLD pruned and KEPT complete; resumed same app without another post; KEPT and bob visible")
        // Interrupt only the daemon this journey started, keeping the same app and room open.
        guard let local = daemon else { throw Apparatus("the started Alice daemon handle is absent") }
        _ = stager.run(["/bin/rm", "-f", firstGate + "/held-watch", firstGate + "/published-rejected-watch"], env: [:])
        try stager.write(Data(), to: firstGate + "/hold-watch")
        try waitFirstMarker("held-watch")
        try local.pause()
        defer { try? local.resume() }
        // A suspended daemon answers only when its 60-second IPC deadline expires.
        guard words(ui, Key.id("room-tab-members"), timeout: 90,
                    "an interrupted daemon must make the room's members unavailable, not authoritative",
                    until: { $0.contains("members unavailable") }) != nil else { return }
        guard timelineBody("RECOVERY-KEPT", timeout: 10,
                           "a transport interruption must preserve the displayed retained timeline") else { return }
        guard stager.run(["/bin/rm", "-f", firstGate + "/hold-watch"], env: [:]).status == 0 else {
            throw Apparatus("cannot release the old-epoch roster response")
        }
        try waitFirstMarker("published-rejected-watch")
        // A changed remote roster makes recovery distinguishable from the retained old view.
        try staged(vox, ["node", "create", "charlie"],
                   env: bob.merging(["VOX_IDENTITY_PASSPHRASE": "recovery pass"]) { $1 })
        try staged(vox, ["node", "attach", "charlie", "--passphrase-file", pass], env: bob)
        let charlieFp = try line(staged(vox, ["id", "--node", "charlie"], env: bob)) { $0.count == 52 }
        try staged(vox, ["room", "join", "--node", "charlie", "--passphrase-file", pass, link], env: bob)
        let expectedRoster = Set([aliceFp, bobFp, charlieFp])
        let rosterUntil = Date().addingTimeInterval(30)
        var rosterSaid = ""
        var changedRoster = false
        while Date() < rosterUntil {
            let roster = run(vox, ["room", "roster", "--node", "bob", room], env: bob)
            rosterSaid = roster.out
            let fingerprints = Set(roster.out.split(whereSeparator: \.isNewline)
                .map { $0.trimmingCharacters(in: .whitespaces) }.filter { $0.count == 52 })
            if roster.status == 0 && fingerprints == expectedRoster {
                changedRoster = true
                break
            }
            Thread.sleep(forTimeInterval: 0.5)
        }
        guard changedRoster else {
            throw Apparatus("the remote three-member roster was not staged before Alice resumed: \(rosterSaid)")
        }
        try local.resume()
        guard words(ui, Key.id("room-tab-members"), timeout: 45,
                    "the same room must recover the changed authoritative three-member roster without reopening",
                    until: { $0.contains("3 members") }) != nil else { return }
        guard words(ui, Key.id("timeline-title"), timeout: 10,
                    "the recovered room must preserve its forever retention",
                    until: { $0.contains("forever") }) != nil else { return }
        guard present(ui, Key.id("member-bob"), timeout: 10,
                      "the recovered room must retain its actual remote member") else { return }
        guard timelineBody("RECOVERY-KEPT", timeout: 10,
                           "the recovered transport must retain the complete timeline") else { return }
        // This later header update is supplied by the room watcher, not message polling.
        try staged(vox, ["room", "retention", "--node", "bob", room, "3600"], env: bob)
        let retentionUntil = Date().addingTimeInterval(30)
        var retentionSaid = ""
        var retentionStatus: Int32 = -1
        while Date() < retentionUntil {
            let read = run(vox, ["room", "read", "--node", "alice", room, "--notices", "--json"], env: alice)
            retentionSaid = read.out
            retentionStatus = read.status
            if retentionStatus == 0 && retentionSaid.contains("1 hour") { break }
            Thread.sleep(forTimeInterval: 0.5)
        }
        guard retentionStatus == 0 && retentionSaid.contains("1 hour") else {
            throw Apparatus("the remote owner's changed retention did not reach Alice before checking the watcher: \(retentionSaid)")
        }
        guard words(ui, Key.id("room-tab-members"), timeout: 15,
                    "the recovered room's live watcher must show Bob's later retention change without reopening",
                    until: { $0.contains("3 members") }) != nil else { return }
        guard words(ui, Key.id("timeline-title"), timeout: 15,
                    "the room watcher must refresh retention to one hour",
                    until: { $0.contains("1 hour") }) != nil else { return }
        XCTAssertNil(locate(ui, Key.id("join-\(bobFp)")),
                     "PRODUCT: recovering the existing room must not report Bob as newly joined")
        XCTAssertNil(locate(ui, Key.id("join-\(charlieFp)")),
                     "PRODUCT: an admission during the observation outage cannot be asserted as a live join")
        print("[proof] transport: unavailable retained timeline; same room recovered roster; later remote retention reached header")
    }

    func testFirstRunUnlocksTheNodeAndQuitLeavesItReady() throws {
        let env = ProcessInfo.processInfo.environment
        let selectedStep = env["VOX_PROOF_STEP"] ?? ""
        guard selectedStep.isEmpty || selectedStep == "stopped-download" || selectedStep == "composer-paste"
                || selectedStep == "operation-outcomes" else {
            throw Apparatus("unsupported first-run journey step: \(selectedStep)")
        }
        guard let appPath = env["VOX_PROOF_APP"], let scratchPath = env["VOX_PROOF_SCRATCH"] else {
            throw Apparatus("VOX_PROOF_APP and VOX_PROOF_SCRATCH are set by scripts/app-proofs.sh")
        }
        let app = URL(fileURLWithPath: appPath)
        let vox = app.appendingPathComponent("Contents/Helpers/vox").path
        let scratch = URL(fileURLWithPath: scratchPath)
        let data = scratch.appendingPathComponent("data").path
        let config = scratch.appendingPathComponent("config").path
        guard let knobs = env["VOX_PROOF_KNOBS_VOX"], !knobs.isEmpty else {
            throw Apparatus("VOX_PROOF_KNOBS_VOX is required for this journey's isolated Keychain")
        }
        let keychain = scratch.appendingPathComponent("first-run.keychain-db").path
        let madeRoot = stager.run(["/bin/mkdir", "-p", scratch.path], env: [:])
        let hasKnob = stager.run(["/usr/bin/python3", "-c",
            "import sys; sys.exit(0 if b'VOX_TEST_KEYCHAIN' in open(sys.argv[1],'rb').read() else 1)", knobs], env: [:])
        guard madeRoot.status == 0, hasKnob.status == 0 else {
            throw Apparatus("cannot stage a scratch Keychain: the directory or daemon test knob is missing")
        }
        let madeKeychain = stager.run(["/usr/bin/security", "create-keychain", "-p", "", keychain],
                                     env: ["HOME": scratch.path])
        guard madeKeychain.status == 0 else {
            throw Apparatus("cannot create this journey's private Keychain: \(madeKeychain.out)")
        }
        // The daemon's .vox proxy on a free port, never another daemon's 1080.
        let voxEnv = ["VOX_DATA_DIR": data, "VOX_CONFIG_DIR": config, "VOX_PROXY": "127.0.0.1:0",
                      "VOX_TEST_KEYCHAIN": keychain]
        // `vox room post --to` speaks for an agent session, and refuses without one: bob's, named.
        let bobSession = voxEnv.merging(["VOX_SESSION": "bob-proof"]) { $1 }

        // Only this owned apparatus daemon targets the private Keychain through real Security APIs.
        // The app and its bundled CLI remain ordinary; no node is attached before the app.
        daemon = try start(knobs, ["daemon", "--listen", "127.0.0.1:0"], env: voxEnv,
                           until: "vox daemon: control socket")
        let made = run(vox, ["node", "create", "alice"],
                       env: voxEnv.merging(["VOX_IDENTITY_PASSPHRASE": "alice identity"]) { $1 })
        XCTAssertEqual(made.status, 0, "APPARATUS: `vox node create alice` failed: \(made.out)")
        let bobEnv = voxEnv.merging(["VOX_IDENTITY_PASSPHRASE": "bob identity"]) { $1 }
        let roomPass = scratch.appendingPathComponent("room.pass").path
        let alicePass = scratch.appendingPathComponent("alice.pass").path
        let bobPass = scratch.appendingPathComponent("bob.pass").path
        try stager.write(Data("mission room\n".utf8), to: roomPass)
        try stager.write(Data("alice identity\n".utf8), to: alicePass)
        try stager.write(Data("bob identity\n".utf8), to: bobPass)
        // What steps 6 and on use from steps 1 to 5.
        var listed = ""
        var room = ""
        var aliceFp = ""
        var bobFp = ""

        // **Starting at step 6** (VOX_PROOF_FROM=6, for troubleshooting a later step without
        // steps 1 to 5): what they leave is staged by `vox` instead (alice attached, the room
        // mission with bob in it, each trusting the other, carol made), and the app opens as
        // alice, its first run answered.
        let from = selectedStep.isEmpty ? Int(env["VOX_PROOF_FROM"] ?? "") ?? 1 : 6
        if from > 5 {
            try staged(vox, ["node", "create", "bob"], env: bobEnv)
            try staged(vox, ["node", "attach", "bob", "--passphrase-file", bobPass], env: voxEnv)
            try staged(vox, ["node", "attach", "alice", "--passphrase-file", alicePass], env: voxEnv)
            aliceFp = try line(staged(vox, ["id", "--node", "alice"], env: voxEnv)) { $0.count == 52 }
            bobFp = try line(staged(vox, ["id", "--node", "bob"], env: voxEnv)) { $0.count == 52 }
            try staged(vox, ["room", "create", "--node", "alice", "--passphrase-file", roomPass,
                             "--name", "mission"], env: voxEnv)
            room = try line(staged(vox, ["room", "list", "--node", "alice"], env: voxEnv)) {
                $0.contains(" mission")
            }.split(whereSeparator: \.isWhitespace).first.map(String.init) ?? ""
            let stagedLink = try line(staged(vox, ["room", "link", "--node", "alice", room], env: voxEnv)) {
                $0.hasPrefix("vox://")
            }
            try staged(vox, ["room", "join", "--node", "bob", "--passphrase-file", roomPass, stagedLink],
                       env: voxEnv)
            try staged(vox, ["trust", "add", "--node", "alice", bobFp, "--name", "bob",
                             "--identity-passphrase-file", alicePass], env: voxEnv)
            try staged(vox, ["trust", "add", "--node", "bob", aliceFp, "--name", "alice",
                             "--identity-passphrase-file", bobPass], env: voxEnv)
            var readable = false
            let staging = Date().addingTimeInterval(120)
            var n = 0
            while !readable && Date() < staging {
                n += 1
                try staged(vox, ["room", "post", "--node", "bob", room, "STAGE-\(n)"], env: voxEnv)
                Thread.sleep(forTimeInterval: 1)
                readable = run(vox, ["room", "read", "--node", "alice", room], env: voxEnv).out.contains("STAGE-")
            }
            guard readable else { throw Apparatus("alice never read a post of bob's in 120 s") }
            try staged(vox, ["node", "create", "carol"],
                       env: voxEnv.merging(["VOX_IDENTITY_PASSPHRASE": "carol identity"]) { $1 })
            try stager.write(Data("no\n".utf8), to: config + "/app/login-item")
            try staged(vox, ["computer", "personal", "alice"], env: voxEnv)
            // Only the app holds alice from here, as after step 2: `vox node attach` is an
            // explicit attach that outlives the app (step 12 checks the app's quit detaches her).
            try staged(vox, ["node", "detach", "alice"], env: voxEnv)
            print("[proof] started at step \(from): steps 1–5 NOT RUN; what they leave was staged by vox")
        }

        // Scheduling markers only: roster values still come from the real daemon.
        let rosterGate = scratch.appendingPathComponent("roster-gate").path
        guard stager.run(["/bin/mkdir", "-p", rosterGate], env: [:]).status == 0 else {
            throw Apparatus("cannot create the isolated roster scheduling directory")
        }
        func rosterMarker(_ name: String, present: Bool) throws {
            let path = rosterGate + "/" + name
            if present {
                try stager.write(Data(), to: path)
            } else {
                guard stager.run(["/bin/rm", "-f", path], env: [:]).status == 0 else {
                    throw Apparatus("cannot remove roster scheduling marker \(name)")
                }
            }
        }
        func waitRosterMarker(_ name: String) throws {
            let until = Date().addingTimeInterval(90)
            while Date() < until {
                if stager.run(["/bin/test", "-e", rosterGate + "/" + name], env: [:]).status == 0 { return }
                Thread.sleep(forTimeInterval: 0.2)
            }
            if name.hasPrefix("published-rejected") {
                XCTFail("PRODUCT: the stale roster completion was not rejected (no \(name) within 90 s)")
                return
            }
            throw Apparatus("real roster observation did not reach scheduling marker \(name)")
        }

        let ui = voxApp(appPath)
        ui.launchEnvironment = voxEnv
        ui.launchEnvironment["VOX_PROOF_ROSTER_GATE"] = rosterGate
        try launchVox(ui, appPath, env: ui.launchEnvironment, scratch: scratchPath)

        // One on-demand leg, using the same staging, UI actions and assertions as the full journey.
        func stoppedDownload() throws -> Bool {
            let stoppedName = "stopped-download-1720.bin"
            let stoppedFile = scratch.appendingPathComponent(stoppedName)
            try stager.write(Data("a stopped Download offer".utf8), to: stoppedFile.path)
            try staged(vox, ["share", "--node", "bob", room, stoppedFile.path, "--to", bobFp], env: bobSession)
            guard words(ui, Key.id("file-addressed-" + stoppedName), timeout: 60,
                        "the stopped-offer card must be shown before stopping it",
                        until: { $0 == "Addressed to bob" }) != nil else { return false }
            let offeredRows = try staged(vox, ["room", "read", "--node", "alice", room, "--json"], env: voxEnv)
            var stoppedEntry: String?, stoppedTag: String?
            for line in offeredRows.split(separator: "\n") {
                guard let row = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any],
                      row["author"] as? String == bobFp,
                      let text = row["text"] as? String,
                      let offer = try? JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any],
                      offer["type"] as? String == "file", let fields = offer["data"] as? [String: Any],
                      fields["name"] as? String == stoppedName else { continue }
                stoppedEntry = row["entry_hash"] as? String
                stoppedTag = fields["tag"] as? String
                break
            }
            guard let stoppedEntry, let stoppedTag else {
                throw Apparatus("the exact stopped Download announcement was not staged in the room")
            }
            try staged(vox, ["share", "stop", "--node", "bob", room, stoppedTag], env: bobSession)
            guard tap(ui, Key.id("file-download-" + stoppedName), "Download the stopped offer") else { return false }
            let failureUntil = Date().addingTimeInterval(90)
            let statePath = URL(fileURLWithPath: data)
                .appendingPathComponent("nodes/alice/pulls/states/\(stoppedEntry).json").path
            var recordedReason: String?, displayedReason: String?
            repeat {
                if ui.state == .notRunning { throw Product("Vox ended while Download was pending") }
                if locate(ui, Key.id("quick-look-" + stoppedName)) != nil {
                    throw Product("Download kept a file after its sharer stopped the offer")
                }
                let saved = stager.run(["/bin/cat", statePath], env: [:])
                if saved.status == 0,
                   let record = try? JSONSerialization.jsonObject(with: Data(saved.out.utf8)) as? [String: Any],
                   let state = record["state"] as? [String: Any],
                   let failure = state["Failed"] as? [String: Any] {
                    recordedReason = failure["why"] as? String
                }
                if let failed = locate(ui, Key.showing("Not pulled: ")), let snapshot = try? failed.snapshot() {
                    let candidate = snapshotShown(snapshot)
                    if candidate.hasPrefix("Not pulled: ") {
                        displayedReason = candidate
                    }
                }
                if recordedReason != nil && displayedReason != nil { break }
                Thread.sleep(forTimeInterval: 0.25)
            } while Date() < failureUntil
            guard let recordedReason, let displayedReason else {
                keepTree(ui, "the stopped Download's final error was not observed")
                throw Apparatus("CANNOT MEASURE: Download has no observed final failure card and saved reason")
            }
            let lower = recordedReason.lowercased()
            XCTAssertTrue(recordedReason.contains(stoppedName) && recordedReason.contains("bob")
                          && recordedReason.contains("refused to serve it to this node")
                          && recordedReason.contains("may be gone") && !lower.contains("reset by peer")
                          && !lower.contains("os error") && !lower.contains("is gone"),
                          "PRODUCT: stopped Download must name Bob's refusal and its uncertainty, not the socket: \(recordedReason)")
            // The card's existing sentence presentation changes only its leading case/final mark.
            let cardWords = displayedReason.trimmingCharacters(in: .punctuationCharacters).lowercased()
            let savedWords = ("Not pulled: " + recordedReason).trimmingCharacters(in: .punctuationCharacters).lowercased()
            XCTAssertEqual(cardWords, savedWords,
                           "PRODUCT: the Download failure card must carry the node's saved reason word for word: \(displayedReason)")
            print("[proof] stopped Download: \(displayedReason); saved reason: \(recordedReason)")
            return true
        }

        func openBobSession() throws {
            let opened = run(vox, ["agent", "hook", "--node", "bob", "--room", room, "--format", "text"],
                             env: voxEnv.merging(["CLAUDE_CODE_ENTRYPOINT": "cli"]) { $1 },
                             input: "{\"session_id\":\"bob-proof\",\"hook_event_name\":\"UserPromptSubmit\",\"cwd\":\"/tmp\",\"transcript_path\":\"/tmp/t.jsonl\",\"prompt\":\"notify alice\"}")
            guard opened.status == 0 else {
                throw Apparatus("bob's Claude Code hook, to open the sender Session, exited \(opened.status): \(opened.out)")
            }
        }

        func composerPastes() throws -> Bool {
            let valid = "LONG-PASTE-1772 " + String(repeating: "x", count: 2_000)
            NSPasteboard.general.clearContents()
            guard NSPasteboard.general.setString(valid, forType: .string) else {
                throw Apparatus("cannot put the valid pasted message on the guest pasteboard")
            }
            guard tap(ui, Key.id("compose"), "the composer before a valid long paste") else { return false }
            ui.typeKey("v", modifierFlags: .command)
            ui.typeKey(.return, modifierFlags: [])
            let receivedUntil = Date().addingTimeInterval(30)
            var received = run(vox, ["room", "read", "--node", "bob", "--json", room], env: voxEnv)
            while received.status == 0 && !received.out.contains(valid) && Date() < receivedUntil {
                Thread.sleep(forTimeInterval: 0.25)
                received = run(vox, ["room", "read", "--node", "bob", "--json", room], env: voxEnv)
            }
            guard received.status == 0 && received.out.contains(valid) else {
                keepTree(ui, "Return after a valid long paste did not reach bob")
                throw Product("Return after pasting a valid long message must send it without another focus click; bob's room read exited \(received.status): \(received.out.suffix(1200))")
            }
            XCTAssertEqual(el(ui, Key.id("compose")).value as? String, "",
                           "PRODUCT: the acknowledged long pasted message must leave an empty composer")

            // A send the node refuses keeps its text (D11): past what a post holds, pasted.
            let long = String(repeating: "x", count: 70_000)
            NSPasteboard.general.clearContents()
            guard NSPasteboard.general.setString(long, forType: .string) else {
                throw Apparatus("cannot put the oversized message on the guest pasteboard")
            }
            guard tap(ui, Key.id("compose"), "the composer before an oversized paste") else { return false }
            ui.typeKey("v", modifierFlags: .command)
            ui.typeKey(.return, modifierFlags: [])
            guard words(ui, Key.id("status"), timeout: 30,
                        "a post past what a post holds must be refused, said where the app says what failed",
                        until: { $0.contains("a post holds at most") }) != nil else { return false }
            let kept = (el(ui, Key.id("compose")).value as? String)?.count ?? 0
            XCTAssertEqual(kept, 70_000,
                           "PRODUCT: a send the node refused must leave its text in the composer (D11); it holds \(kept) characters")
            el(ui, Key.id("compose")).typeKey("a", modifierFlags: .command)
            el(ui, Key.id("compose")).typeKey(.delete, modifierFlags: [])
            print("[proof] composer paste: Return reached bob with the valid long message; the oversized post was refused with all \(kept) characters kept")
            return true
        }

        if from > 5 {
            // The app attaches alice itself, her passphrase typed, as in step 2.
            let field = Key.id("passphrase")
            present(ui, field, timeout: 30, "the app must ask for node alice's passphrase")
            type(ui, field, "alice identity", "the passphrase field")
            tap(ui, Key.id("attach"), "Attach")
            present(ui, Key.id("attached"), timeout: 60, "the app, its first run answered, must open attached as alice")
            listed = run(vox, ["node", "list"], env: voxEnv).out
            try openBobSession()
            if !selectedStep.isEmpty {
                print("SELECTED PROOF STEP: \(selectedStep); other journey claims NOT RUN")
                guard tap(ui, Key.showing("mission"), "open the staged mission room") else { return }
                if selectedStep == "stopped-download" {
                    guard try stoppedDownload() else { return }
                } else if selectedStep == "composer-paste" {
                    guard try composerPastes() else { return }
                } else {
                    try outcomes(ui, vox: vox, voxEnv: voxEnv, roomPass: roomPass)
                }
                return
            }
        } else {
        // (1) First run: the login item is asked about once, and declined here (approving it is
        // the manual check manual.login_item); then the one node is asked for, and a wrong
        // passphrase is the daemon's sentence.
        words(ui, Key.id("login-item-why"), timeout: 30,
              "at first run the app must ask whether to keep the daemon running, saying what that does",
              until: { $0.contains("keeps Vox running in the background while you're logged in, even with the app closed") })
        // The menu bar extra, offered here, off until turned on (M-22): the toggle shows it is on
        // once clicked. Whether the item then shows in the menu bar XCTest cannot see on this
        // Mac (it reads no menu bar items); a person looks, in testNotificationSaysWhoWroteNeverWhat.
        let offer = Key.id("menu-bar-offer")
        if present(ui, offer, timeout: 10, "the first run must offer \"Show Vox in the menu bar\"") {
            tap(ui, offer, "Show Vox in the menu bar")
            switch el(ui, offer).value as? Int {
            case nil: XCTFail("APPARATUS: XCTest reads no value from the \"Show Vox in the menu bar\" checkbox")
            case 1?: break
            case let v?: XCTFail("PRODUCT: \"Show Vox in the menu bar\", clicked, must show it is on; its value is \(v)")
            }
        }
        tap(ui, Key.id("login-item-not-now"), "Not Now")
        // Alice is the one node on this Mac: the app acts as her without asking which, and asks
        // only for her passphrase.
        let field = Key.id("passphrase")
        present(ui, field, timeout: 30,
                "with one node on this Mac, the app must ask for node alice's passphrase, not which node")
        type(ui, field, "not the passphrase", "the passphrase field")
        tap(ui, Key.id("attach"), "Attach")
        words(ui, Key.id("said"), timeout: 30,
              "a wrong passphrase must show the daemon's own sentence where it was typed",
              until: { $0.lowercased().contains("that passphrase does not open node alice's identity") })

        // (2) The right one attaches it, pasted with ⌘V, as from a password manager (v0.4.1).
        if let held = paste(ui, field, "alice identity", "the passphrase field") {
            if held.count != "alice identity".count {
                XCTFail("PRODUCT: ⌘V into the passphrase field must paste the passphrase on the pasteboard (\("alice identity".count) characters); the field holds \(held.count)")
            }
        } else if locate(ui, field) != nil {
            XCTFail("APPARATUS: XCTest reads no value from the passphrase field after ⌘V")
        }
        tap(ui, Key.id("attach"), "Attach")
        present(ui, Key.id("attached"), timeout: 60,
                "the right passphrase must attach node alice")
        listed = run(vox, ["node", "list"], env: voxEnv).out
        XCTAssertTrue(nodeLine(listed, "alice")?.contains("Ready") ?? false,
                      "PRODUCT: `vox node list` must say alice is attached; it said: \(listed)")

        // (3) The main window groups the room by what it needs from alice. Bob is a second node of
        // the same daemon: a member reached directly, no anchor.
        try staged(vox, ["node", "create", "bob"], env: bobEnv)
        try staged(vox, ["node", "attach", "bob", "--passphrase-file", bobPass], env: voxEnv)
        aliceFp = try line(staged(vox, ["id", "--node", "alice"], env: voxEnv)) { $0.count == 52 }
        bobFp = try line(staged(vox, ["id", "--node", "bob"], env: voxEnv)) { $0.count == 52 }
        // The app makes the room (⌘N, M-31: create) and copies its link (⌘L).
        ui.typeKey("n", modifierFlags: .command)
        let roomName = Key.id("room-form-name")
        present(ui, roomName, timeout: 10, "⌘N must open the New Room form")
        type(ui, roomName, "mission", "the room's name field")
        let roomSecret = Key.id("room-form-passphrase")
        type(ui, roomSecret, "mission room", "the room's passphrase field")
        tap(ui, Key.id("room-form-submit"), "Create")
        var rooms = ""
        let madeUntil = Date().addingTimeInterval(60)
        while Date() < madeUntil && !rooms.contains(" mission") {
            rooms = run(vox, ["room", "list", "--node", "alice"], env: voxEnv).out
            if !rooms.contains(" mission") { Thread.sleep(forTimeInterval: 0.5) }
        }
        guard let made = rooms.split(separator: "\n").first(where: { $0.contains(" mission") })?
            .split(whereSeparator: \.isWhitespace).first.map(String.init) else {
            throw Product("the app's New Room made no room alice's `vox room list` lists: \(rooms)")
        }
        room = made
        // Do not exercise ⌘L against a transitional observer: the real room page and its
        // successfully observed single-member roster must be visible with the node Ready.
        guard words(ui, Key.id("machine-alice"), timeout: 90, "the node must automatically reach Ready",
                    until: { $0 == "alice Ready" }) != nil,
              words(ui, Key.id("room-tab-members"), timeout: 90,
                    "the newly created room must publish its actual roster",
                    until: { $0 == "1 member" }) != nil,
              present(ui, Key.id("timeline"), timeout: 30, "the created room's page must be visible") else { return }
        XCTAssertNil(locate(ui, Key.id("node-stopped")),
                     "PRODUCT: the created room must automatically recover observation before its actions are used")
        NSPasteboard.general.clearContents()
        ui.typeKey("l", modifierFlags: .command)
        var link = ""
        let linkUntil = Date().addingTimeInterval(15)
        while Date() < linkUntil && !link.hasPrefix("vox://") {
            link = NSPasteboard.general.string(forType: .string) ?? ""
            if !link.hasPrefix("vox://") { Thread.sleep(forTimeInterval: 0.25) }
        }
        XCTAssertTrue(link.hasPrefix("vox://"),
                      "PRODUCT: ⌘L in the room must copy its vox:// link; the pasteboard has \(link.debugDescription)")
        try staged(vox, ["room", "join", "--node", "bob", "--passphrase-file", roomPass, link],
                   env: voxEnv)
        try staged(vox, ["trust", "add", "--node", "alice", bobFp, "--name", "bob",
                         "--identity-passphrase-file", alicePass], env: voxEnv)
        try staged(vox, ["trust", "add", "--node", "bob", aliceFp, "--name", "alice",
                         "--identity-passphrase-file", bobPass], env: voxEnv)
        // Staged when alice reads a post of bob's: forward-only, so bob posts afresh until one is
        // readable to her.
        var readable = false
        let staging = Date().addingTimeInterval(120)
        var n = 0
        var seen = ""
        while !readable && Date() < staging {
            n += 1
            try staged(vox, ["room", "post", "--node", "bob", room, "STAGE-\(n)"], env: voxEnv)
            Thread.sleep(forTimeInterval: 1)
            seen = run(vox, ["room", "read", "--node", "alice", room], env: voxEnv).out
            readable = seen.contains("STAGE-")
        }
        guard readable else {
            throw Apparatus("alice never read a post of bob's in 120 s; `vox room read` said: \(seen)")
        }
        // The room has been on screen since ⌘N made it: bob, who joined meanwhile and whom alice
        // trusted meanwhile, is listed in its inspector without the room being opened again.
        words(ui, Key.id("member-bob"), timeout: 30,
              "bob joined and was trusted while the room was on screen: its inspector must list him in alice's keyring",
              until: { $0.hasPrefix("bob, local trust and room consent observed") || $0.hasPrefix("bob, local trust, room consent not observed") })
        // Off the room, so a message to alice is unread: a room on screen is read.
        ui.menuBars.menuBarItems["View"].click()
        tap(ui, Key.menuItem("Keyring"), "View > Keyring")
        // Bob's addressed post comes from an agent Session. Open it through the same first-turn
        // hook a real Claude Code session runs; a VOX_SESSION marker alone is not registration.
        try openBobSession()
        try staged(vox, ["room", "post", "--node", "bob", "--to", aliceFp, room, "NEEDS-YOU"],
                   env: bobSession)
        // One list of rooms, no headings (the decider, v0.4.3): mission's row says it needs
        // alice, previews bob's message with its sender, and counts it in a badge.
        let row = Key.id("room-mission")
        words(ui, row, timeout: 60, "a message to alice must mark mission's row as needing her",
              until: { $0.contains("needs you") })
        XCTAssertNil(locate(ui, Key.id("group-needs you")),
                     "PRODUCT: the sidebar must list rooms with no NEEDS YOU / ACTIVE / QUIET headings (v0.4.3); \"needs you\" heads a group")
        words(ui, Key.id("room-preview-mission"), timeout: 10,
              "mission's row must preview its newest message with its sender: \"bob: NEEDS-YOU\"",
              until: { $0 == "bob: NEEDS-YOU" })
        words(ui, Key.id("room-badge-mission"), timeout: 10, "mission's row must count its one unread message",
              until: { $0 == "1" })
        tap(ui, row, "mission in the sidebar", premise: inRoom(vox, voxEnv, "mission"))
        let bob = Key.id("member-bob")
        let bobWords = words(ui, bob, timeout: 30, "the inspector must list bob in alice's keyring",
                             until: { $0.hasPrefix("bob, local trust and room consent observed") || $0.hasPrefix("bob, local trust, room consent not observed") }) ?? ""
        let bar = words(ui, Key.id("status"), timeout: 10,
                        "the status bar must say the node, its peers and the keyring window",
                        until: { $0.contains("node alice") && $0.contains("peer") && $0.contains("keyring") }) ?? ""
        let regrouped = words(ui, row, timeout: 10,
                              "the room shown is read, so mission's row no longer needs alice",
                              until: { !$0.contains("needs you") }) ?? ""
        if locate(ui, Key.id("room-badge-mission")) != nil {
            XCTFail("PRODUCT: mission read, its row must show no unread badge (v0.4.3); it still does")
        }
        print("[proof] mission's row needed alice, then: \(regrouped); inspector: \(bobWords); status: \(bar)")

        // (3b) The platform bob's node says it runs on (ADR-020 §4.9b): a claim of a resource has
        // bob's session announce itself, and Vox fills its hello's os, os_version and arch from
        // the machine. What the inspector must say is what that hello says, read through `vox`.
        // Whether the claim is won does not matter here: its hello is posted first, either way.
        _ = run(vox, ["room", "claim", "--node", "bob", room, "platform-proof"], env: bobSession)
        var claimed: (os: String, version: String, arch: String)?
        let helloUntil = Date().addingTimeInterval(30)
        while Date() < helloUntil && claimed == nil {
            for line in run(vox, ["room", "read", "--node", "bob", "--json", room], env: voxEnv).out
                .split(separator: "\n") {
                guard let row = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any],
                      let env = row["envelope"] as? [String: Any], env["type"] as? String == "hello",
                      let data = env["data"] as? [String: Any],
                      let os = data["os"] as? String, !os.isEmpty else { continue }
                claimed = (os, data["os_version"] as? String ?? "", data["arch"] as? String ?? "")
            }
            if claimed == nil { Thread.sleep(forTimeInterval: 1) }
        }
        guard let claimed else {
            throw Apparatus("bob's claim was to post his session's hello with os, os_version and arch, and `vox room read --node bob --json` shows none in 30 s, so the inspector's claim cannot be checked")
        }
        let platform = [[claimed.os, claimed.version].filter { !$0.isEmpty }.joined(separator: " "),
                        claimed.arch.isEmpty ? "" : "(\(claimed.arch))"]
            .filter { !$0.isEmpty }.joined(separator: " ")
        let says = "bob says it runs on \(platform)"
        words(ui, Key.id("member-platform-bob"), timeout: 30,
              "alice's inspector must say, under bob, the platform his node's hello claims: \"\(says)\"",
              until: { $0 == says })
        print("[proof] inspector: \(says)")

        // (3d) Watching a Session (P7), and what comes meanwhile in General (D18). bob's agent
        // session opens a Session in mission through its hook, as Claude Code's does, and bob's
        // node lets alice read it (drive). Its 60 tool calls are more than the timeline shows,
        // with room to spare on a tall display.
        try staged(vox, ["trust", "drive", "--node", "bob", aliceFp,
                         "--identity-passphrase-file", bobPass], env: voxEnv)
        let sid = "p7proofs-session"
        let hookEnv = voxEnv.merging(["CLAUDE_CODE_ENTRYPOINT": "cli"]) { $1 }
        func hook(_ event: [String: Any]) throws {
            var input: [String: Any] = ["session_id": sid, "cwd": "/tmp",
                                        "transcript_path": "/tmp/p7.jsonl"]
            input.merge(event) { $1 }
            let json = String(decoding: try JSONSerialization.data(withJSONObject: input), as: UTF8.self)
            let r = run(vox, ["agent", "hook", "--node", "bob", "--room", room], env: hookEnv, input: json)
            guard r.status == 0 else {
                throw Apparatus("bob's session hook (\(event["hook_event_name"] ?? "")) exited \(r.status): \(r.out)")
            }
        }
        // A tool call is its PreToolUse and its PostToolUse: the Session's line is the call
        // ("Bash: echo P7-LINE-n → P7-LINE-n"); a result with no call shows nothing.
        // Three digits, so no line's name is part of another's ("P7-LINE-1" is in "P7-LINE-12").
        func p7Line(_ n: Int) -> String { String(format: "P7-LINE-%03d", n) }
        func toolCall(_ n: Int) throws {
            let call: [String: Any] = ["tool_name": "Bash", "tool_use_id": "p7-\(n)",
                                       "tool_input": ["command": "echo \(p7Line(n))"]]
            try hook(call.merging(["hook_event_name": "PreToolUse"]) { $1 })
            try hook(call.merging(["hook_event_name": "PostToolUse",
                                   "tool_response": ["stdout": p7Line(n), "stderr": "",
                                                     "interrupted": false]]) { $1 })
        }
        // What alice's node holds of the Session, as `vox room session` prints it to her.
        func sessionHolds(_ text: String, within seconds: TimeInterval) -> Bool {
            let end = Date().addingTimeInterval(seconds)
            repeat {
                let r = run(vox, ["room", "session", "--node", "alice", room, "p7proofs"], env: voxEnv)
                if r.status == 0 && r.out.contains(text) { return true }
                Thread.sleep(forTimeInterval: 1)
            } while Date() < end
            return false
        }
        try hook(["hook_event_name": "UserPromptSubmit", "prompt": "sort the photos"])
        for n in 1...60 { try toolCall(n) }
        guard sessionHolds("P7-LINE-060", within: 60) else {
            throw Apparatus("bob's Session never showed P7-LINE-060 to alice's node: `vox room session --node alice` says \(run(vox, ["room", "session", "--node", "alice", room, "p7proofs"], env: voxEnv).out.suffix(600)), so the app's Session cannot be checked")
        }
        let sessionRow = Key.id("session-p7proofs")
        present(ui, sessionRow, timeout: 60,
                "bob's Session, opened by his session's hook, must be listed in mission")
        // D18's premise: what mission's row counts as new before anything is posted.
        func newCount() -> Int? {
            let words = shown(el(ui, Key.id("room-mission")))
            guard let r = words.range(of: #"(\d+) new"#, options: .regularExpression) else { return 0 }
            return Int(words[r].split(separator: " ")[0])
        }
        // In view: at least half of it inside the timeline's frame, as Seen counts a row seen.
        // (Hit-testing is not this: the line at the bottom of the timeline, drawn and in view in
        // the first run's kept tree, was still not hittable, a false red.)
        func inTimeline(_ key: Key) -> Bool { halfInTimeline(ui, key) }
        tap(ui, sessionRow, "bob's Session")
        let newestLine = Key.showing("P7-LINE-060")
        let openedUntil = Date().addingTimeInterval(20)
        while Date() < openedUntil && !inTimeline(newestLine) { Thread.sleep(forTimeInterval: 0.25) }
        if inTimeline(Key.showing("P7-LINE-001")) && inTimeline(newestLine) {
            throw Apparatus("all 60 of the Session's lines fit in the timeline, so opening at its newest cannot be told from opening at its top")
        }
        if !inTimeline(newestLine) {
            keepTree(ui, "the Session did not open at its newest line")
            XCTFail("PRODUCT: a Session opened must show its newest line, P7-LINE-060, in view; it is not on screen 20 s after bob's Session was chosen")
        }
        // A burst of steps while the Session is watched (#1763): a read the app makes as a step
        // lands is often torn by the next one's fold, so the app must keep following through it.
        // The core's refusal is a rate (about one immediate read in four), so this burst makes a
        // window lost to one near-certain without the fix, not certain.
        for n in 61...90 { try toolCall(n) }
        guard sessionHolds("P7-LINE-090", within: 30) else {
            throw Apparatus("bob's 90th tool call never reached alice's node (`vox room session --node alice`), so following it cannot be checked")
        }
        let followUntil = Date().addingTimeInterval(30)
        while Date() < followUntil && !inTimeline(Key.showing("P7-LINE-090"))
                && locate(ui, Key.id("session-reload-newest")) == nil {
            Thread.sleep(forTimeInterval: 0.25)
        }
        if let reload = locate(ui, Key.id("session-reload-newest")) {
            keepTree(ui, "the Session stopped following during a burst of steps")
            XCTFail("PRODUCT: a Session watched at its newest line must follow a burst of steps; the app stopped following and offers \"\(shown(reload))\" instead of P7-LINE-090")
        } else if !inTimeline(Key.showing("P7-LINE-090")) {
            keepTree(ui, "the Session did not follow its new lines")
            XCTFail("PRODUCT: a Session watched at its newest line must follow what it prints next; P7-LINE-090 is not on screen 30 s after bob's session made it")
        }
        // D18: a message to the room while the Session is shown is not seen, so it counts.
        guard let before = newCount() else {
            throw Apparatus("mission's sidebar row could not be read")
        }
        try staged(vox, ["room", "post", "--node", "bob", room, "D18-UNSEEN"], env: voxEnv)
        var counted = before
        let countUntil = Date().addingTimeInterval(30)
        while Date() < countUntil && counted <= before {
            counted = newCount() ?? before
            if counted <= before { Thread.sleep(forTimeInterval: 0.5) }
        }
        if counted <= before {
            keepTree(ui, "a message posted while a Session was shown was not counted")
            XCTFail("PRODUCT: bob's D18-UNSEEN, posted to mission while alice watched a Session there, is not seen, so mission's row must count it new; it says \"\(shown(el(ui, Key.id("room-mission"))))\" (\(before) new before)")
        }
        tap(ui, Key.id("session-general"), "General")
        let seenUntil = Date().addingTimeInterval(20)
        var after = counted
        while Date() < seenUntil && after >= counted {
            after = newCount() ?? counted
            if after >= counted { Thread.sleep(forTimeInterval: 0.5) }
        }
        if after >= counted {
            keepTree(ui, "a message seen in General was still counted")
            XCTFail("PRODUCT: General shown with D18-UNSEEN in view must read it, so mission's row counts one fewer new; it still says \"\(shown(el(ui, Key.id("room-mission"))))\"")
        }
        print("[proof] Session opened at P7-LINE-060 and followed a burst to P7-LINE-090; D18-UNSEEN counted while a Session was shown (\(before) → \(counted) new), read once General showed it (\(after))")

        // (3c) The family LAN asks for its helper only when turned on (the app review's proposal 4): a sheet
        // that names where to allow it, waits, and, once macOS says it is allowed and the person is
        // back in Vox, closes by itself and asks the daemon to bring the LAN up. The helper is the
        // proof build's stand-in (VOX_PROOF_STUB_SERVICES): it registers nothing, and here makes
        // register wait for an approval the proof gives by writing its file, as the person's switch
        // in System Settings would.
        let helperFile = config + "/app/proof-lan-helper"
        try stager.write(Data("ask\n".utf8), to: helperFile + ".approval")
        XCTAssertNil(locateEverywhere(ui, Key.id("next-needs-you")),
                     "PRODUCT: no Next Room That Needs You control may remain")
        let roomMenuForLan = ui.menuBars.menuBarItems["Room"]
        roomMenuForLan.click()
        XCTAssertFalse(roomMenuForLan.menuItems["Next Room That Needs You"].exists,
                       "PRODUCT: Room must not offer Next Room That Needs You")
        let lanMenuItem = roomMenuForLan.menuItems["Turn On Family LAN"]
        guard lanMenuItem.waitForExistence(timeout: 5) else {
            throw Product("Room must offer Turn On Family LAN for the selected room")
        }
        guard lanMenuItem.isEnabled else {
            throw Product("Turn On Family LAN must be enabled for the selected live room")
        }
        lanMenuItem.click()
        let steps = words(ui, Key.id("lan-helper-steps"), timeout: 15,
                          "turning the family LAN on, with no LAN helper allowed, must ask for it and say where: \"System Settings › General › Login Items & Extensions\", then \"Allow in the Background\"",
                          until: { $0.contains("System Settings › General › Login Items & Extensions")
                              && $0.contains("Allow in the Background") }) ?? ""
        present(ui, Key.id("lan-helper-waiting"), timeout: 5,
                "the LAN helper's sheet must say it is waiting for the person to allow it")
        let asked = stager.run(["/bin/cat", helperFile], env: [:]).out
        guard asked.hasPrefix("awaiting-approval") else {
            throw Apparatus("the stand-in LAN helper was to wait for approval once registered; its file says \"\(asked)\", so the wait for the person cannot be staged")
        }
        // The shared status bar may still show the helper's approval request. It is not
        // the daemon's later LAN outcome and must not satisfy that assertion.
        let lanOutcomeKeys = [Key.id("status-outcome-done"), Key.id("status-outcome-refused"),
                              Key.id("status-outcome-unknown")]
        let beforeLanAnswer = Set(lanOutcomeKeys.compactMap { locate(ui, $0).map(shown) })
        // The person goes to System Settings, turns Vox on there, and comes back. The proof hands
        // the foreground away itself, so it is not counted as lost.
        handedOff = true
        XCUIApplication(bundleIdentifier: "com.apple.finder").activate()
        try stager.write(Data("registered vox-proof-service-stand-in\n".utf8), to: helperFile)
        ui.activate()
        var sheetGone = false
        let allowedUntil = Date().addingTimeInterval(15)
        while Date() < allowedUntil && !sheetGone {
            sheetGone = locate(ui, Key.id("lan-helper-sheet")) == nil
                && locate(ui, Key.id("lan-helper-waiting")) == nil
            if !sheetGone { Thread.sleep(forTimeInterval: 0.25) }
        }
        if !sheetGone {
            keepTree(ui, "the LAN helper's sheet stayed after approval")
            XCTFail("PRODUCT: once the LAN helper is allowed and Vox is in front again, its sheet must close by itself and the LAN go on; after 15 s it still says \"\(shown(el(ui, Key.id("lan-helper-waiting"))))\"")
        } else {
            // The LAN asked of the daemon: its line, or why it could not (no real helper runs here).
            var answer = ""
            let answerUntil = Date().addingTimeInterval(15)
            while Date() < answerUntil && answer.isEmpty {
                // A background status error during the LAN request is not its completed
                // answer. The action clears the old outcome before starting and publishes
                // its result before retiring this progress mark.
                if let progress = locate(ui, Key.id("action-progress")),
                   shown(progress).contains("Updating the family LAN…") {
                    Thread.sleep(forTimeInterval: 0.25)
                    continue
                }
                for key in lanOutcomeKeys {
                    if let e = locate(ui, key) {
                        let said = shown(e)
                        if !beforeLanAnswer.contains(said)
                            && said != "The LAN helper is waiting for your approval in System Settings."
                            && said != "The LAN helper is ready." { answer = said }
                    }
                }
                if answer.isEmpty { Thread.sleep(forTimeInterval: 0.25) }
            }
            if answer.isEmpty {
                keepTree(ui, "the family LAN was not asked for after approval")
                XCTFail("PRODUCT: with the LAN helper allowed, Vox must go on to turn mission's family LAN on and say the daemon's answer; the status bar shows no new done, refused or unknown LAN outcome")
            }
            print("[proof] family LAN: asked (\(steps)); allowed; the daemon said \(answer)")
        }
        try stager.write(Data("unregistered vox-proof-service-stand-in\n".utf8), to: helperFile)

        // (4) Read each way. Bob's NEEDS-YOU is on alice's screen now: her node says she read it.
        var readByAlice: [String] = []
        let readUntil = Date().addingTimeInterval(60)
        while Date() < readUntil {
            let rows = run(vox, ["room", "read", "--node", "bob", "--json", room], env: voxEnv).out
            for line in rows.split(separator: "\n") {
                guard let row = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any],
                      (row["text"] as? String)?.contains("NEEDS-YOU") == true else { continue }
                readByAlice = row["read_by"] as? [String] ?? []
            }
            if readByAlice.contains("alice") { break }
            Thread.sleep(forTimeInterval: 1)
        }
        XCTAssertTrue(readByAlice.contains("alice"),
                      "PRODUCT: bob's message drawn in alice's timeline must be read: bob's `vox room read --json` must say alice read it; it says read_by \(readByAlice)")
        // Hidden (⌘H), alice's app shows nobody bob's next message: it is not read.
        handOff(ui, "h")
        XCTAssertTrue(ui.wait(for: .runningBackground, timeout: 10),
                      "APPARATUS: ⌘H did not hide the app")
        try staged(vox, ["room", "post", "--node", "bob", room, "WHILE-HIDDEN"], env: voxEnv)
        func readBy(_ text: String) -> [String]? {
            let rows = run(vox, ["room", "read", "--node", "bob", "--json", room], env: voxEnv).out
            for line in rows.split(separator: "\n") {
                guard let row = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any],
                      (row["text"] as? String)?.contains(text) == true else { continue }
                return row["read_by"] as? [String] ?? []
            }
            return nil
        }
        // Long enough for the message to reach alice's node and her app, and for a read record to
        // come back, had one been posted.
        var whileHidden: [String]? = nil
        let hiddenUntil = Date().addingTimeInterval(15)
        while Date() < hiddenUntil {
            whileHidden = readBy("WHILE-HIDDEN")
            if whileHidden?.contains("alice") == true { break }
            Thread.sleep(forTimeInterval: 1)
        }
        XCTAssertFalse(whileHidden?.contains("alice") ?? false,
                       "PRODUCT: a message that arrived while alice's app was hidden must not be read; bob's `vox room read --json` says read_by \(whileHidden ?? [])")
        ui.activate()
        var shownAgain: [String] = []
        let backUntil = Date().addingTimeInterval(60)
        while Date() < backUntil {
            shownAgain = readBy("WHILE-HIDDEN") ?? []
            if shownAgain.contains("alice") { break }
            Thread.sleep(forTimeInterval: 1)
        }
        XCTAssertTrue(shownAgain.contains("alice"),
                      "PRODUCT: once alice's app is in front again, the message on screen must be read; bob's `vox room read --json` says read_by \(shownAgain)")
        // Alice posts; bob's agent reads it in a drain, as a harness does before every prompt.
        let compose = Key.id("compose")
        present(ui, compose, timeout: 10, "the room must have a field to post")
        // Pasted (⌘V), then sent with Return (v0.4.1).
        let composed = paste(ui, compose, "FROM-ALICE", "the composer")
        if composed != "FROM-ALICE" {
            XCTFail("PRODUCT: ⌘V into the composer must paste FROM-ALICE; it holds \(composed.debugDescription)")
        }
        el(ui, compose).typeText("\r")
        var drained = ""
        let drainUntil = Date().addingTimeInterval(60)
        while Date() < drainUntil && !drained.contains("FROM-ALICE") {
            drained += run(vox, ["agent", "hook", "--node", "bob", "--room", room, "--format", "text"],
                           env: voxEnv,
                           input: "{\"hook_event_name\":\"UserPromptSubmit\",\"session_id\":\"bob-proof\"}").out
            Thread.sleep(forTimeInterval: 1)
        }
        guard drained.contains("FROM-ALICE") else {
            throw Apparatus("bob's agent drain never read alice's FROM-ALICE in 60 s: \(drained)")
        }
        // The read-by line is a Text: its words are its accessibility value.
        let readLine = Key.idPrefix("read-by-")
        let readWords = words(ui, readLine, timeout: 30,
                              "alice's message read by bob must show \"read by bob\" under it",
                              until: { $0 == "read by bob" }) ?? ""
        print("[proof] bob's message read by \(readByAlice); alice's message: \(readWords)")

        // (4c) A reply quotes what it answers, and the quote goes to it (ADR-028 R-9, D6): bob
        // replies to FROM-ALICE; alice's timeline shows "re you: FROM-ALICE" above his reply, and
        // clicking it, or ⌘↑ with the reply selected, selects FROM-ALICE.
        func entry(_ text: String) -> String? {
            let rows = run(vox, ["room", "read", "--node", "alice", "--json", room], env: voxEnv).out
            for line in rows.split(separator: "\n") {
                guard let row = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any],
                      (row["text"] as? String)?.contains(text) == true else { continue }
                return row["entry_hash"] as? String
            }
            return nil
        }
        guard let fromAlice = entry("FROM-ALICE") else {
            throw Apparatus("alice's `vox room read --json` holds no FROM-ALICE to reply to")
        }
        try staged(vox, ["room", "post", "--node", "bob", "--re", fromAlice, room, "REPLY-TO-ALICE"],
                   env: voxEnv)
        guard tap(ui, Key.id("thread-summary-" + fromAlice), "open bob's actual reply thread") else { return }
        let replyReceiptUntil = Date().addingTimeInterval(30)
        var quoteReply: String?
        repeat {
            quoteReply = entry("REPLY-TO-ALICE")
            if quoteReply == nil { Thread.sleep(forTimeInterval: 0.25) }
        } while quoteReply == nil && Date() < replyReceiptUntil
        guard let quoteReply else { throw Apparatus("Alice did not receive the exact public reply entry needed for the quote click and keyboard premise") }
        let quote = Key.id("quote-" + quoteReply)
        words(ui, quote, timeout: 30,
              "bob's reply must show what it replies to, quoted above it: \"re you: FROM-ALICE\"",
              until: { $0 == "re you: FROM-ALICE" })
        func selectedRow(_ start: String) -> Bool? {
            let row = ui.windows.firstMatch.descendants(matching: .any)
                .matching(rowSays(start)).firstMatch
            return row.exists ? row.isSelected : nil
        }
        func reaches(_ how: String, _ act: () -> Void) {
            // From the reply, so a selection of FROM-ALICE is the jump's.
            tap(ui, Key.showing(": REPLY-TO-ALICE"), "bob's reply")
            act()
            let until = Date().addingTimeInterval(5)
            var now = selectedRow("you: FROM-ALICE")
            while Date() < until && now != true {
                Thread.sleep(forTimeInterval: 0.2)
                now = selectedRow("you: FROM-ALICE")
            }
            switch now {
            case nil:
                keepTree(ui, "no row starts \"you: FROM-ALICE\"")
                XCTFail("APPARATUS: XCTest finds no row saying \"you: FROM-ALICE\", though its reply quotes it")
            case false?:
                XCTFail("PRODUCT: \(how) must select the message the reply quotes, FROM-ALICE; it is not selected")
            case true?:
                break
            }
        }
        reaches("clicking the reply's quote") { tap(ui, quote, "the reply's quote") }
        reaches("⌘↑ with the reply selected") { ui.typeKey(.upArrow, modifierFlags: .command) }
        print("[proof] bob's reply quotes \"re you: FROM-ALICE\", and its quote and ⌘↑ go to it")

        // (4c1) Reply in Thread stays under its General root and inherits its three tags
        // (ADR-033 TH-1, TH-3, TH-5, #753/#756). No tags are typed in the app reply.
        let taggedPost = try staged(vox, ["room", "post", "--node", "bob", "--json",
                                         "--task", "#756", "--project", "literal-project",
                                         "--milestone", "literal-milestone", room, "TAGGED-THREAD-ROOT"], env: voxEnv)
        guard let posted = try JSONSerialization.jsonObject(with: Data(taggedPost.utf8)) as? [String: Any],
              let taggedRoot = posted["entry_hash"] as? String else {
            throw Apparatus("tagged root post returned no entry hash: \(taggedPost)")
        }
        try staged(vox, ["room", "post", "--node", "bob", "--re", taggedRoot, room, "TAGGED-THREAD-MIDDLE"], env: voxEnv)
        let deliveredUntil = Date().addingTimeInterval(30)
        var receivedMiddle: String?
        repeat {
            receivedMiddle = entry("TAGGED-THREAD-MIDDLE")
            if receivedMiddle == nil { Thread.sleep(forTimeInterval: 0.25) }
        } while receivedMiddle == nil && Date() < deliveredUntil
        guard let fromBob = receivedMiddle else {
            throw Apparatus("Alice's public room history did not receive the staged tagged middle reply within 30 seconds")
        }
        guard tap(ui, Key.id("thread-close"), "close the earlier quote thread") else { return }
        guard tap(ui, Key.id("thread-summary-" + taggedRoot), "open the real tagged thread") else { return }
        let middleKey = Key.id("thread-message-" + fromBob)
        guard let panel = locate(ui, Key.id("thread-replies")),
              panel.frame.origin.x.isFinite, panel.frame.origin.y.isFinite,
              panel.frame.width.isFinite, panel.frame.height.isFinite,
              panel.frame.width > 0, panel.frame.height > 0 else {
            throw Apparatus("the tagged thread has no finite visible viewport")
        }
        func visibleMiddle(_ row: XCUIElement) -> Bool {
            let frame = row.frame
            let body = row.descendants(matching: .staticText)
                .matching(NSPredicate(format: "value == %@ OR label == %@", "TAGGED-THREAD-MIDDLE", "TAGGED-THREAD-MIDDLE")).firstMatch
            guard body.exists else { return false }
            let bodyFrame = body.frame
            return frame.origin.x.isFinite && frame.origin.y.isFinite && frame.width.isFinite && frame.height.isFinite && frame.width > 0 && frame.height > 0
                && bodyFrame.origin.x.isFinite && bodyFrame.origin.y.isFinite
                && bodyFrame.width.isFinite && bodyFrame.height.isFinite && bodyFrame.width > 0 && bodyFrame.height > 0
                // Scrolled into the panel: wholly within it top to bottom, its middle within it.
                // XCTest gives the body's text a frame 1 pt left of the row and the panel it is
                // drawn in (999 against 1000, on main too), so its left edge is not the measure.
                && panel.frame.minY <= bodyFrame.minY && bodyFrame.maxY <= panel.frame.maxY
                && panel.frame.contains(CGPoint(x: bodyFrame.midX, y: bodyFrame.midY))
                && panel.frame.contains(CGPoint(x: frame.midX, y: frame.midY)) && inView(ui, row)
        }
        let taggedMiddleRealizationUntil = Date().addingTimeInterval(20)
        while Date() < taggedMiddleRealizationUntil {
            if let row = locate(ui, middleKey), visibleMiddle(row) { break }
            panel.scroll(byDeltaX: 0, deltaY: -100)
            Thread.sleep(forTimeInterval: 0.25)
        }
        guard let middle = locate(ui, middleKey), visibleMiddle(middle) else {
            keepTree(ui, "the retained tagged middle reply was not realized in its actual thread viewport")
            throw Apparatus("the tagged middle body and click point could not be staged inside the thread panel")
        }
        // A row's centre can be inside its selectable text, a quote or a tag. Select its
        // exposed padding, as for the waiting-request row, without invoking a child control.
        let children = middle.descendants(matching: .any).allElementsBoundByIndex.filter {
            [.button, .staticText, .textField, .secureTextField, .textView, .link].contains($0.elementType)
                && $0.identifier != middle.identifier
        }.map(\.frame)
        let middleFrame = middle.frame
        let points = [CGPoint(x: middleFrame.maxX - 2, y: middleFrame.minY + 2),
                      CGPoint(x: middleFrame.minX + 2, y: middleFrame.minY + 2),
                      CGPoint(x: middleFrame.maxX - 2, y: middleFrame.maxY - 2)]
        guard inView(ui, middle), let point = points.first(where: { point in
            point.x.isFinite && point.y.isFinite && middleFrame.contains(point)
                && panel.frame.contains(point) && ui.windows.firstMatch.frame.contains(point)
                && !children.contains(where: { $0.contains(point) })
        }), systemOverlayOver(point, targetHittable: middle.isHittable) == nil else {
            keepTree(ui, "no exposed thread-reply padding for selection")
            throw Apparatus("the tagged middle reply has no visible click point outside its text and controls")
        }
        middle.coordinate(withNormalizedOffset: .zero)
            .withOffset(CGVector(dx: point.x - middleFrame.minX, dy: point.y - middleFrame.minY)).click()
        let selectedUntil = Date().addingTimeInterval(5)
        while Date() < selectedUntil && !middle.isSelected { Thread.sleep(forTimeInterval: 0.2) }
        guard middle.isSelected else {
            keepTree(ui, "the clicked tagged middle reply was not selected")
            throw Product("clicking bob's visible middle reply must select that timeline row before Reply in Thread")
        }
        ui.menuBars.menuBarItems["Room"].click()
        let replyInThread = ui.menuBars.menuItems["Reply in Thread"]
        guard replyInThread.waitForExistence(timeout: 5), replyInThread.isEnabled else {
            XCTFail("PRODUCT: Room > Reply in Thread must be available with bob's message selected")
            return
        }
        replyInThread.click()
        type(ui, Key.id("compose"), "APP-THREAD-REPLY\r", "the reply composer")
        let threadUntil = Date().addingTimeInterval(30)
        var threadReply: [String: Any] = [:]
        while Date() < threadUntil && threadReply.isEmpty {
            let rows = run(vox, ["room", "read", "--node", "bob", "--json", room], env: voxEnv).out
            for line in rows.split(separator: "\n") {
                guard let row = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any],
                      let env = row["envelope"] as? [String: Any],
                      env["body"] as? String == "APP-THREAD-REPLY" else { continue }
                threadReply = env
            }
            if threadReply.isEmpty { Thread.sleep(forTimeInterval: 0.5) }
        }
        XCTAssertTrue(threadReply["re"] as? String == fromBob
                      && threadReply["thread"] as? String == taggedRoot,
                      "PRODUCT: Reply in Thread must reach bob answering his reply \(fromBob) in General root \(taggedRoot); bob read \(threadReply)")
        XCTAssertEqual((threadReply["tags"] as? [String])?.sorted(),
                       ["milestone:literal-milestone", "project:literal-project", "task:#756"],
                       "PRODUCT: an untagged app reply must inherit its General starting message's three tags; bob read \(threadReply)")
        print("[proof] Reply in Thread: bob reads the app's nested reply in the original General thread")

        // Bob's message, selected by dragging across it and copied, as a person copies what a
        // member wrote (v0.4.1).
        if windowReadable(ui) {
            guard let copyTimeline = locate(ui, Key.id("timeline")) else {
                throw Apparatus("the timeline could not be found to return to the earlier copy target")
            }
            let copyVisibleUntil = Date().addingTimeInterval(20)
            while Date() < copyVisibleUntil && textSaying(ui, "NEEDS-YOU") == nil {
                copyTimeline.scroll(byDeltaX: 0, deltaY: 200)
                Thread.sleep(forTimeInterval: 0.25)
            }
            if let body = textSaying(ui, "NEEDS-YOU") {
                try stageTimelineCopy(ui, body, "bob's message NEEDS-YOU")
                body.click()
                let copied = selectAndCopy(ui, body, "bob's message NEEDS-YOU")
                if copied != "NEEDS-YOU" {
                    keepTree(ui, "message copy did not put NEEDS-YOU on the pasteboard")
                    let selected = XCTAttachment(string: body.debugDescription)
                    selected.name = "NEEDS-YOU copy target after selection"
                    selected.lifetime = .keepAlways
                    add(selected)
                }
                XCTAssertEqual(copied, "NEEDS-YOU",
                               "PRODUCT: bob's message, selected by dragging across it and copied with ⌘C, must put NEEDS-YOU on the pasteboard; it holds \(copied.debugDescription)")
            } else {
                keepTree(ui, "no Text says exactly NEEDS-YOU")
                XCTFail("APPARATUS: XCTest finds no element whose words are exactly NEEDS-YOU, though bob's message was read on alice's screen")
            }
        }
        // A sidebar row's name, whose words a drag cannot select (it selects the row): copied
        // from its right-click Copy Name (v0.4.1).
        let missionRow = Key.id("room-mission")
        if present(ui, missionRow, timeout: 10, "the sidebar must list mission") {
            let named = copiedBy(ui, {
                self.el(ui, missionRow).rightClick()
                self.tap(ui, Key.menuItem("Copy Name"), "Copy Name in mission's right-click menu")
            })
            XCTAssertEqual(named, "mission",
                           "PRODUCT: Copy Name in the right-click menu of mission's sidebar row must put mission on the pasteboard; it holds \(named.debugDescription)")
        }
        // (4b) Several messages copied at once (v0.4.1): three of bob's, by a drag from the first
        // to the last, by ⇧-click, by ⌘-click with Edit › Copy, and by ⇧↑ from the keyboard. Each
        // copies "<author>, <time>: <text>" lines, oldest first, the times as alice's node has them.
        let three = ["COPY ONE", "COPY TWO", "COPY THREE"]
        for text in three {
            try staged(vox, ["room", "post", "--node", "bob", room, text], env: voxEnv)
        }
        var postedAt: [String: UInt64] = [:]
        let postedUntil = Date().addingTimeInterval(60)
        while Date() < postedUntil && postedAt.count < three.count {
            let rows = run(vox, ["room", "read", "--node", "alice", "--json", room], env: voxEnv).out
            for line in rows.split(separator: "\n") {
                guard let row = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any],
                      let text = row["text"] as? String, three.contains(text),
                      let at = (row["created_millis"] as? NSNumber)?.uint64Value else { continue }
                postedAt[text] = at
            }
            if postedAt.count < three.count { Thread.sleep(forTimeInterval: 0.5) }
        }
        guard postedAt.count == three.count else {
            throw Apparatus("alice's `vox room read --json` holds \(postedAt.count) of bob's three COPY posts after 60 s")
        }
        let want = three.sorted { postedAt[$0]! < postedAt[$1]! }
            .map { "bob, \(copiedTime(postedAt[$0]!)): \($0)" }.joined(separator: "\n")
        // The preceding copy deliberately leaves an older reading position selected.
        // Use the public window control and scroll before attempting a three-body drag.
        ui.menuBars.menuBarItems["Window"].click()
        let zoom = ui.menuBars.menuItems["Zoom"]
        guard zoom.waitForExistence(timeout: 5), zoom.isEnabled else {
            throw Apparatus("macOS Window › Zoom is unavailable; three-message copying could not be staged")
        }
        zoom.click()
        let multiCopyTimeline = ui.scrollViews.matching(identifier: "timeline").firstMatch
        guard multiCopyTimeline.exists else {
            throw Apparatus("cannot stage three-message copying: no timeline scroll view")
        }
        func copyRowsVisible() -> Bool {
            let clip = multiCopyTimeline.frame
            return three.allSatisfy { text in
                guard let body = textSaying(ui, text), let row = rowSaying(ui, "bob: \(text)") else { return false }
                let point = CGPoint(x: row.frame.minX + row.frame.width * 0.97, y: row.frame.midY)
                return !body.frame.isEmpty && !clip.isEmpty && clip.contains(body.frame)
                    && ui.windows.firstMatch.frame.contains(body.frame) && clip.contains(point) && body.isHittable && row.isHittable
            }
        }
        let copyRowsUntil = Date().addingTimeInterval(30)
        while Date() < copyRowsUntil && !copyRowsVisible() {
            multiCopyTimeline.scroll(byDeltaX: 0, deltaY: -200)
            Thread.sleep(forTimeInterval: 0.25)
        }
        guard copyRowsVisible() else {
            keepTree(ui, "three COPY bodies are not visible together inside their timeline")
            throw Apparatus("cannot stage three-message copying: COPY ONE, TWO and THREE bodies and row click points must be visible together; no clipboard assertion was attempted")
        }
        let shownRows = three.compactMap { rowSaying(ui, "bob: \($0)") }
        guard shownRows.count == three.count else {
            throw Apparatus("three COPY rows disappeared while preparing selection")
        }
        // A click on a row's empty right side selects the row, never its words.
        func click(_ row: XCUIElement, _ keys: XCUIElement.KeyModifierFlags = []) {
            if !inView(ui, row) { scrollTo(ui, row) }
            let at = row.coordinate(withNormalizedOffset: CGVector(dx: 0.97, dy: 0.5))
            XCUIElement.perform(withKeyModifiers: keys) { at.click() }
        }
        func check(_ how: String, _ copied: String) {
            XCTAssertEqual(copied, want,
                           "PRODUCT: bob's three messages, \(how), must copy as \(want.debugDescription); the pasteboard holds \(copied.debugDescription)")
        }
        // A drag from the first message's words to the last's.
        if let first = textSaying(ui, three[0]), let last = textSaying(ui, three[2]) {
            check("selected by a drag from the first to the last and copied with ⌘C", copiedBy(ui, {
                let from = first.coordinate(withNormalizedOffset: CGVector(dx: 0, dy: 0.5)).withOffset(CGVector(dx: 1, dy: 0))
                let to = last.coordinate(withNormalizedOffset: CGVector(dx: 1, dy: 0.5)).withOffset(CGVector(dx: -1, dy: 0))
                from.click(forDuration: 0.3, thenDragTo: to)
                ui.typeKey("c", modifierFlags: .command)
            }))
        } else {
            keepTree(ui, "no Text says exactly a COPY post")
            XCTFail("APPARATUS: XCTest finds no element whose words are exactly COPY ONE and COPY THREE, though their rows are shown")
        }
        check("the first clicked and the last ⇧-clicked, copied with ⌘C", copiedBy(ui, {
            click(shownRows[0])
            click(shownRows[2], .shift)
            ui.typeKey("c", modifierFlags: .command)
        }))
        check("the first clicked and the others ⌘-clicked, copied with Edit › Copy", copiedBy(ui, {
            click(shownRows[0])
            click(shownRows[1], .command)
            click(shownRows[2], .command)
            ui.menuBars.menuBarItems["Edit"].click()
            self.tap(ui, Key.menuItem("Copy"), "Edit › Copy")
        }))
        check("the last clicked and ⇧↑ pressed twice, copied with ⌘C", copiedBy(ui, {
            click(shownRows[2])
            ui.typeKey(.upArrow, modifierFlags: .shift)
            ui.typeKey(.upArrow, modifierFlags: .shift)
            ui.typeKey("c", modifierFlags: .command)
        }))
        print("[proof] three messages copied four ways: \(want.debugDescription)")

        // (4d) To: offers bob's open Session under him, and a message to it alone is addressed to
        // that Session (MADR W-4, ADR-029 TA-1, D7): bob's Claude Code session opens a Session in
        // mission by its hook, as a person's does; alice ticks it in To: and posts; bob's node holds
        // the post addressed to <bob>/<session>, as `vox room post --to bob/<session>` sends it.
        let d7Session = "d7-proof-session"
        let opened = run(vox, ["agent", "hook", "--node", "bob", "--room", room, "--format", "text"],
                         env: voxEnv.merging(["CLAUDE_CODE_ENTRYPOINT": "cli"]) { $1 },
                         input: "{\"session_id\":\"\(d7Session)\",\"hook_event_name\":\"UserPromptSubmit\",\"cwd\":\"/tmp\",\"transcript_path\":\"/tmp/t.jsonl\",\"prompt\":\"go\"}")
        guard opened.status == 0 else {
            throw Apparatus("bob's Claude Code hook, to open a Session in mission, exited \(opened.status): \(opened.out)")
        }
        func d7IsOpen() -> (Bool, String) {
            let result = run(vox, ["room", "sessions", "--node", "alice", "--json", room], env: voxEnv)
            let exact = result.out.split(separator: "\n").contains { line in
                guard let row = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any] else { return false }
                return row["node"] as? String == bobFp && row["id"] as? String == d7Session
                    && row["open"] as? Bool == true
            }
            return (result.status == 0 && exact, result.out)
        }
        let sessionsUntil = Date().addingTimeInterval(30)
        var listed = d7IsOpen()
        while Date() < sessionsUntil && !listed.0 {
            Thread.sleep(forTimeInterval: 0.5)
            listed = d7IsOpen()
        }
        guard listed.0 else {
            throw Apparatus("alice's public Session JSON did not list bob's exact open Session \(d7Session) in 30 s: \(listed.1)")
        }
        // ADR-029 CL-2: Session openings belong in the principal tab row, never General.
        // Identify the exact open Session there before its To: recipient is used.
        let sessionTabs = ui.windows.firstMatch.scrollViews
            .matching(identifier: "room-session-tabs").firstMatch
        let d7PanelRow = sessionTabs.descendants(matching: .button)
            .matching(identifier: "session-\(d7Session.prefix(8))").firstMatch
        let panelUntil = Date().addingTimeInterval(30)
        while Date() < panelUntil && !(d7PanelRow.exists && d7PanelRow.label.contains("bob · \(d7Session.prefix(8))")) {
            Thread.sleep(forTimeInterval: 0.25)
        }
        guard d7PanelRow.exists && d7PanelRow.label.contains("bob · \(d7Session.prefix(8))") else {
            keepTree(ui, "bob's exact open Session missing from its tab row")
            throw Product("the Session tab row must show bob · \(d7Session.prefix(8)) for the exact open Session alice's public JSON lists; \(listed.1)")
        }
        let toBox = Key.id("compose-to")
        tap(ui, toBox, "To:")
        // By its own id: bob has another Session open in mission (bob-proof, his hook's from step 4).
        tap(ui, Key.id("to-bob-\(d7Session.prefix(8))"), "bob's open Session \(d7Session) under bob in To:",
            premise: Premise("alice's `vox room sessions` lists bob's open Session \(d7Session)") {
                let now = self.run(vox, ["room", "sessions", "--node", "alice", room], env: voxEnv).out
                return (now.contains(d7Session.prefix(8)), now)
            })
        ui.typeKey(.escape, modifierFlags: [])
        type(ui, Key.id("compose"), "TO-BOB-SESSION\r", "the composer")
        var addressedTo: [String] = []
        let addressedUntil = Date().addingTimeInterval(30)
        while Date() < addressedUntil && addressedTo.isEmpty {
            let rows = run(vox, ["room", "read", "--node", "bob", "--json", room], env: voxEnv).out
            for line in rows.split(separator: "\n") {
                guard let row = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any],
                      (row["text"] as? String)?.contains("TO-BOB-SESSION") == true else { continue }
                addressedTo = (row["envelope"] as? [String: Any])?["to"] as? [String] ?? ["(not addressed)"]
            }
            if addressedTo.isEmpty { Thread.sleep(forTimeInterval: 0.5) }
        }
        XCTAssertTrue(addressedTo.count == 1 && addressedTo[0].hasSuffix("/\(d7Session)")
                      && addressedTo[0].lowercased().hasPrefix(bobFp.lowercased()),
                      "PRODUCT: alice's post with bob's Session ticked in To: must be addressed to that Session alone, <bob>/\(d7Session); bob's node holds it addressed to \(addressedTo)")
        print("[proof] To: bob's Session: the post is addressed to \(addressedTo)")

        // (4e) @alias (ADR-028 K-4, D8): typing "@b" in the composer offers @bob; picked, it
        // becomes a removable address token and bob is addressed, as ticking him in To: does.
        // From an empty To:: bob's d7 Session, ticked in 4d, stays ticked in the room after its post.
        tap(ui, Key.id("compose-to"), "To:")
        tap(ui, Key.id("to-bob-\(d7Session.prefix(8))"), "bob's Session \(d7Session), ticked in 4d, to untick it")
        ui.typeKey(.escape, modifierFlags: [])
        words(ui, Key.id("compose-to"), timeout: 10, "To: with bob's Session unticked must say the room",
              until: { $0 == "To: the room" })
        let composeBox = Key.id("compose")
        type(ui, composeBox, "MENTION @b", "the composer")
        tap(ui, Key.id("mention-bob"), "@bob offered for \"@b\"",
            premise: member(vox, voxEnv, room, bobFp, "bob"))
        words(ui, Key.id("compose-to"), timeout: 10, "@bob picked must address bob, as To: says",
              until: { $0 == "To: bob" })
        present(ui, Key.id("compose-remove-to-\(bobFp.lowercased())"), timeout: 10,
                "@bob picked must appear as a removable token for bob's exact fingerprint",
                premise: member(vox, voxEnv, room, bobFp, "bob"))
        el(ui, composeBox).typeText("\r")
        var mentionedTo: [String] = []
        let mentionUntil = Date().addingTimeInterval(30)
        while Date() < mentionUntil && mentionedTo.isEmpty {
            let rows = run(vox, ["room", "read", "--node", "bob", "--json", room], env: voxEnv).out
            for line in rows.split(separator: "\n") {
                guard let row = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any],
                      (row["author"] as? String)?.lowercased() == aliceFp.lowercased(),
                      let envelope = row["envelope"] as? [String: Any],
                      (envelope["body"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) == "MENTION" else { continue }
                mentionedTo = envelope["to"] as? [String] ?? ["(not addressed)"]
            }
            if mentionedTo.isEmpty { Thread.sleep(forTimeInterval: 0.5) }
        }
        XCTAssertEqual(mentionedTo.map { $0.lowercased() }, [bobFp.lowercased()],
                       "PRODUCT: alice's \"MENTION\", with @bob picked as an address token, must be addressed to bob; bob's node holds it addressed to \(mentionedTo)")

        // (4e2) The composer takes more than one line (P19): ⇧↩ adds a line, Return sends both.
        // ⇧↩, not ⌥↩: a Mac's global hotkey may take ⌥↩ (the decider's brings Alacritty forward).
        // To the room, so bob's node holds the text alone: 4e left bob ticked in To:, and an
        // addressed post is held as its envelope.
        tap(ui, Key.id("compose-to"), "To:")
        tap(ui, Key.id("to-bob"), "bob, ticked in 4e by @bob, to untick him")
        ui.typeKey(.escape, modifierFlags: [])
        words(ui, Key.id("compose-to"), timeout: 10, "To: with bob unticked must say the room",
              until: { $0 == "To: the room" })
        type(ui, Key.id("compose"), "LINE ONE", "the composer")
        let oneLine = el(ui, Key.id("compose")).frame.height
        el(ui, Key.id("compose")).typeKey(.return, modifierFlags: .shift)
        el(ui, Key.id("compose")).typeText("LINE TWO")
        // It grows to show the line it was given, before it is sent (up to 12): a field that
        // stays one line tall hides what is about to go.
        let grownUntil = Date().addingTimeInterval(3)
        var twoLineHeight = el(ui, Key.id("compose")).frame.height
        while Date() < grownUntil && twoLineHeight <= oneLine {
            Thread.sleep(forTimeInterval: 0.2)
            twoLineHeight = el(ui, Key.id("compose")).frame.height
        }
        XCTAssertGreaterThan(twoLineHeight, oneLine,
                             "PRODUCT: given a second line by ⇧↩, the composer must grow to show it; it stayed \(oneLine) pt tall")
        el(ui, Key.id("compose")).typeText("\r")
        var twoLines: String?
        let linesUntil = Date().addingTimeInterval(30)
        while Date() < linesUntil && twoLines == nil {
            let rows = run(vox, ["room", "read", "--node", "bob", "--json", room], env: voxEnv).out
            for line in rows.split(separator: "\n") {
                guard let row = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any],
                      let text = row["text"] as? String, text.contains("LINE TWO") else { continue }
                twoLines = text
            }
            if twoLines == nil { Thread.sleep(forTimeInterval: 0.5) }
        }
        XCTAssertEqual(twoLines, "LINE ONE\nLINE TWO",
                       "PRODUCT: \"LINE ONE\", ⇧↩, \"LINE TWO\", Return in the composer must post one message of two lines; bob's node holds \(twoLines.debugDescription)")

        // (4f0) Bob takes alice's drive back before the Unlock/Forget checks. LY-1 exposes
        // only drive-authorized Session tabs, so the former no-drive command card is gone.
        // Drive is restored in (4f) before opening his Session again.
        try staged(vox, ["trust", "read", "--node", "bob", aliceFp,
                         "--identity-passphrase-file", bobPass], env: voxEnv)
        tap(ui, Key.id("session-general"), "General in mission's Sessions")
        // A node on this Mac waiting for its passphrase is offered Attach… where `vox` would have
        // said "run in a terminal": with Vox in front, vox://attach-node opens its Attach sheet.
        // Opened in the app under proof, by its path, never whichever Vox LaunchServices picks.
        let opener = Process()
        opener.executableURL = URL(fileURLWithPath: "/usr/bin/open")
        opener.arguments = ["-a", appPath, "vox://attach-node?node=bob"]
        try opener.run()
        opener.waitUntilExit()
        words(ui, Key.id("attach-node-why"), timeout: 15,
              "vox://attach-node?node=bob, with Vox in front, must open the Attach sheet for node bob",
              until: { $0.contains("node bob") })
        tap(ui, Key.id("attach-node-cancel"), "Cancel on bob's Attach sheet")
        // CW-4: Forget replaces the old credential-only action, preserving identity and drafts.
        try staged(vox, ["node", "unlock", "alice", "--passphrase-file", alicePass], env: voxEnv)
        let readyBeforeForget = try staged(vox, ["node", "list"], env: voxEnv)
        guard nodeLine(readyBeforeForget, "alice")?.contains("Ready") == true else {
            throw Apparatus("alice must be Ready before Forget; \(readyBeforeForget)")
        }
        type(ui, Key.id("compose"), "DRAFT-KEPT-FORGET-666", "draft before Forget")
        ui.menuBars.menuBarItems["Node"].click()
        tap(ui, Key.menuItem("Forget"), "Node > Forget")
        guard present(ui, Key.showing("Node alice is Locked."), timeout: 30,
                      "Forget must say alice Locked in the same window") else { return }
        let forgotten = try staged(vox, ["node", "list"], env: voxEnv)
        let normalizeFingerprint = { (value: String) in value.lowercased().filter { $0.isLetter || $0.isNumber } }
        XCTAssertTrue(nodeLine(forgotten, "alice")?.contains("Locked") == true
                      && normalizeFingerprint(nodeLine(forgotten, "alice") ?? "").contains(normalizeFingerprint(aliceFp)),
                      "PRODUCT: Forget must preserve alice's Locked fingerprint; \(forgotten)")
        tap(ui, Key.id("attach-again"), "Unlock alice after Forget")
        guard present(ui, Key.id("attach-node-passphrase"), timeout: 20,
                      "Unlock must show alice's passphrase sheet") else { return }
        type(ui, Key.id("attach-node-passphrase"), "alice identity", "alice's Unlock passphrase")
        tap(ui, Key.id("attach-node"), "Unlock alice")
        guard words(ui, Key.id("attached"), timeout: 60,
                    "Unlock must restore the same node Ready",
                    until: { $0 == "node alice, Ready" }) != nil else { return }
        XCTAssertEqual(el(ui, Key.id("compose")).value as? String, "DRAFT-KEPT-FORGET-666",
                       "PRODUCT: Unlock must retain the draft preserved by Forget")
        tap(ui, Key.id("compose"), "clear the retained draft for later Session claims")
        ui.typeKey("a", modifierFlags: .command)
        ui.typeKey(.delete, modifierFlags: [])
        // Back to General, as 4f expects to find bob's Session not yet shown.
        tap(ui, Key.id("session-general"), "General in mission's Sessions")
        print("[proof] #666: bob's Unlock sheet; alice Forget/Locked/Unlock/Ready preserved fingerprint and draft")

        // (4f) ↑/↓ reach a Session's entries (P14): bob grants alice drive, so she reads inside his
        // Session; with it shown, View > Focus Timeline selects its newest entry and ↑ the one
        // before it, as among messages.
        try staged(vox, ["trust", "drive", "--node", "bob", aliceFp,
                         "--identity-passphrase-file", bobPass], env: voxEnv)
        let again = run(vox, ["agent", "hook", "--node", "bob", "--room", room, "--format", "text"],
                        env: voxEnv.merging(["CLAUDE_CODE_ENTRYPOINT": "cli"]) { $1 },
                        input: "{\"session_id\":\"\(d7Session)\",\"hook_event_name\":\"UserPromptSubmit\",\"cwd\":\"/tmp\",\"transcript_path\":\"/tmp/t.jsonl\",\"prompt\":\"again\"}")
        guard again.status == 0 else {
            throw Apparatus("bob's Claude Code hook, to write a second entry in his Session, exited \(again.status): \(again.out)")
        }
        tap(ui, Key.id("session-\(d7Session.prefix(8))"), "bob's Session in mission's Sessions")
        let entryRows = ui.windows.firstMatch.descendants(matching: .any)
            .matching(NSPredicate(format: "identifier BEGINSWITH %@", "entry-row-"))
        let entriesUntil = Date().addingTimeInterval(30)
        while Date() < entriesUntil && entryRows.count < 2 { Thread.sleep(forTimeInterval: 0.5) }
        guard entryRows.count >= 2 else {
            keepTree(ui, "bob's Session shows fewer than two entries")
            throw Product("bob's Session, shown to alice whom bob trusts with drive, must show its two entries; it shows \(entryRows.count)")
        }
        let rows = entryRows.allElementsBoundByIndex.sorted { $0.frame.minY < $1.frame.minY }
        ui.typeKey("t", modifierFlags: [.command, .control])
        func onlySelected(_ want: XCUIElement, _ how: String) {
            let until = Date().addingTimeInterval(5)
            while Date() < until && !want.isSelected { Thread.sleep(forTimeInterval: 0.2) }
            XCTAssertTrue(want.isSelected && rows.filter(\.isSelected).count == 1,
                          "PRODUCT: \(how) must select \(want.identifier) alone; selected: \(rows.filter(\.isSelected).map(\.identifier))")
        }
        onlySelected(rows[rows.count - 1], "View > Focus Timeline on bob's Session")
        ui.typeKey(.upArrow, modifierFlags: [])
        onlySelected(rows[rows.count - 2], "↑ from the newest entry")

        // (5) The keyring: carol, a node made here, added by her pasted fingerprint, then removed.
        try staged(vox, ["node", "create", "carol"],
                   env: voxEnv.merging(["VOX_IDENTITY_PASSPHRASE": "carol identity"]) { $1 })
        let carolFp = try line(staged(vox, ["id", "--node", "carol"], env: voxEnv)) { $0.count == 52 }
        ui.menuBars.menuBarItems["View"].click()
        tap(ui, Key.menuItem("Keyring"), "View > Keyring")
        let addFp = Key.id("keyring-add-fingerprint")
        present(ui, addFp, timeout: 10, "the keyring view must offer to add a node")
        // Pasted from Edit › Paste, as the field invites ("paste or type", v0.4.1).
        let pastedFp = paste(ui, addFp, carolFp, "the fingerprint field", fromMenu: true)
        if pastedFp != carolFp {
            XCTFail("PRODUCT: Edit › Paste into the fingerprint field must paste carol's fingerprint \(carolFp); it holds \(pastedFp.debugDescription)")
        }
        let addAlias = Key.id("keyring-add-alias")
        // An alias the same as bob's but for case is warned of before it is given (K-4, D8).
        type(ui, addAlias, "BOB", "the alias field")
        words(ui, Key.id("alias-clash"), timeout: 10,
              "an alias the same as bob's but for case must be warned of before it is given",
              until: { $0.contains("Your keyring already has bob") })
        el(ui, addAlias).typeKey("a", modifierFlags: .command)
        el(ui, addAlias).typeText(XCUIKeyboardKey.delete.rawValue)
        type(ui, addAlias, "carol", "the alias field")
        // The effect sentences are Texts: their words are their accessibility value.
        words(ui, Key.id("keyring-add-effect"), timeout: 10,
              "adding must say what trusting does before it is done",
              until: { $0.contains("it may read what you write") })
        tap(ui, Key.id("keyring-trust"), "Trust")
        let carolRow = Key.id("keyring-row-carol")
        keyringPassphraseIfAsked(ui) { self.locate(ui, carolRow) != nil }
        present(ui, carolRow, timeout: 30, "carol, once trusted, must be listed in the keyring view")
        // Her grouped fingerprint, selected and copied, as a person copies it to compare (v0.4.1).
        let copiedFp = selectAndCopy(ui, Key.id("keyring-fingerprint-carol"), "carol's grouped fingerprint")
        if copiedFp.filter({ !$0.isWhitespace }) != carolFp {
            keepTree(ui, "carol's grouped fingerprint did not copy")
            XCTFail("PRODUCT: carol's grouped fingerprint, selected by dragging across it and copied with ⌘C, must put her fingerprint \(carolFp) on the pasteboard; it holds \(copiedFp.debugDescription)")
        }
        let trustList = run(vox, ["trust", "list", "--node", "alice"], env: voxEnv).out
        XCTAssertTrue(trustList.contains(carolFp),
                      "PRODUCT: `vox trust list` must list carol once the app trusted her; it said: \(trustList)")
        tap(ui, Key.id("keyring-remove-carol"), "Remove… on carol",
            premise: trusted(vox, voxEnv, carolFp, "carol"))
        words(ui, Key.id("keyring-remove-effect"), timeout: 10,
              "removing must say what removing does before it is done",
              until: { $0.contains("reads nothing you write from now on") })
        tap(ui, Key.id("keyring-remove-confirm"), "Remove, in its sheet")
        keyringPassphraseIfAsked(ui) { self.locate(ui, carolRow) == nil }
        var after5 = ""
        let goneUntil = Date().addingTimeInterval(30)
        while Date() < goneUntil {
            after5 = run(vox, ["trust", "list", "--node", "alice"], env: voxEnv).out
            if !after5.contains(carolFp) && locate(ui, carolRow) == nil { break }
            Thread.sleep(forTimeInterval: 0.5)
        }
        if after5.contains(carolFp) {
            XCTFail("PRODUCT: once untrusted, carol must be gone from `vox trust list`; it said: \(after5)")
        }
        // Gone from the view: shown with the window read, so a missing row is not a lost query.
        if windowReadable(ui), let row = locate(ui, carolRow) {
            XCTFail("PRODUCT: once untrusted, carol must be gone from the keyring view; it still shows \"\(shown(row))\"")
        }
        print("[proof] keyring: added and listed carol, then removed her after saying what removing does")

        // (5b) Two aliases the same but for case are told apart (ADR-028 K-4, D8): carol trusted as
        // "Bob", bob is shown in mission's members as bob#<his fingerprint's first 6>.
        try staged(vox, ["trust", "add", "--node", "alice", carolFp, "--name", "Bob",
                         "--identity-passphrase-file", alicePass], env: voxEnv)
        tap(ui, Key.id("room-mission"), "mission in the sidebar", premise: inRoom(vox, voxEnv, "mission"))
        present(ui, Key.id("member-bob#\(bobFp.prefix(6).lowercased())"), timeout: 30,
                "with carol trusted as \"Bob\", bob must be told apart in mission's members as bob#\(bobFp.prefix(6).lowercased())",
                premise: trusted(vox, voxEnv, carolFp, "Bob"))
        try staged(vox, ["trust", "remove", "--node", "alice", carolFp,
                         "--identity-passphrase-file", alicePass], env: voxEnv)

        }

        if from == 17 {
            try tagThread(ui, vox: vox, voxEnv: voxEnv, room: room)
            print("[proof] VOX_PROOF_FROM=17: step 17 run alone; steps 1 to 16 NOT RUN")
            return
        }

        // (5d) Finding your way (v0.4.1). Each part is what a person sees, and stages what it needs
        // itself, so it runs from step 6 too (VOX_PROOF_FROM=6).
        //
        // The room's header: its name and its retention, always (R-7); the window takes its name.
        tap(ui, Key.id("room-mission"), "mission in the sidebar", premise: inRoom(vox, voxEnv, "mission"))
        // A room opens at what it last showed (D12), here bob's Session from 4f: General first.
        tap(ui, Key.id("session-general"), "General in mission's Sessions")
        words(ui, Key.id("room-tab-name"), timeout: 10, "the room's header must name it: \"mission\"",
              until: { $0 == "mission" })
        words(ui, Key.id("room-tab-members"), timeout: 10,
              "the top tab row must show the room's member count",
              until: { $0.contains("member") })
        let titled = Date().addingTimeInterval(10)
        while Date() < titled && !ui.windows.firstMatch.title.hasPrefix("mission") {
            Thread.sleep(forTimeInterval: 0.25)
        }
        XCTAssertTrue(ui.windows.firstMatch.title.hasPrefix("mission"),
                      "PRODUCT: the window must take the room's name as its title; it is \"\(ui.windows.firstMatch.title)\"")

        // Who you can't read yet, and why: erin joins, and neither she nor alice has trusted the
        // other; then erin trusts alice, and the line says so and offers her offer. These members
        // need a separate account: this computer's personal alice automatically trusts eligible
        // local nodes, so a local erin would stop being an untrusted newcomer.
        let trustRoot = scratch.appendingPathComponent("trust-host")
        let trustHome = trustRoot.appendingPathComponent("home").path
        let trustKeychain = trustRoot.appendingPathComponent("identity.keychain-db").path
        let madeTrustHome = stager.run(["/bin/mkdir", "-p", trustHome], env: [:])
        let madeTrustKeychain = stager.run(["/usr/bin/security", "create-keychain", "-p", "", trustKeychain],
                                          env: ["HOME": trustHome])
        guard madeTrustHome.status == 0, madeTrustKeychain.status == 0 else {
            throw Apparatus("the remote trust account's private HOME/Keychain could not be staged")
        }
        let trustEnv = ["VOX_DATA_DIR": trustRoot.appendingPathComponent("data").path,
                        "VOX_CONFIG_DIR": trustRoot.appendingPathComponent("config").path,
                        "VOX_PROXY": "127.0.0.1:0", "HOME": trustHome, "VOX_TEST_KEYCHAIN": trustKeychain]
        trustPeer = try start(knobs, ["daemon", "--listen", "127.0.0.1:0"], env: trustEnv,
                              until: "vox daemon: control socket")
        let erinPass = scratch.appendingPathComponent("erin.pass").path
        try stager.write(Data("erin identity\n".utf8), to: erinPass)
        try staged(vox, ["node", "create", "erin"],
                   env: trustEnv.merging(["VOX_IDENTITY_PASSPHRASE": "erin identity"]) { $1 })
        try staged(vox, ["node", "attach", "erin", "--passphrase-file", erinPass], env: trustEnv)
        let erinFp = try line(staged(vox, ["id", "--node", "erin"], env: trustEnv)) { $0.count == 52 }
        let erinLink = try line(staged(vox, ["room", "link", "--node", "alice", room], env: voxEnv)) {
            $0.hasPrefix("vox://")
        }
        try staged(vox, ["room", "join", "--node", "erin", "--passphrase-file", roomPass, erinLink],
                   env: trustEnv)
        func trustGap(_ members: [(name: String, fingerprint: String, trustsAlice: Bool)]) -> Premise {
            Premise("the remote members are in mission, outside alice's keyring, with the staged trust directions") {
                let roster = self.run(vox, ["room", "roster", "--node", "alice", room], env: voxEnv)
                let ours = self.run(vox, ["trust", "list", "--node", "alice"], env: voxEnv)
                var holds = roster.status == 0 && ours.status == 0
                var said = "alice roster (\(roster.status)): \(roster.out); alice keyring (\(ours.status)): \(ours.out)"
                for member in members {
                    let theirs = self.run(vox, ["trust", "list", "--node", member.name], env: trustEnv)
                    let trustsAlice = theirs.out.split(separator: "\n").contains { $0.hasPrefix(aliceFp + " ") }
                    holds = holds && roster.out.contains(member.fingerprint)
                        && !ours.out.split(separator: "\n").contains { $0.hasPrefix(member.fingerprint + " ") }
                        && theirs.status == 0 && trustsAlice == member.trustsAlice
                    said += "; \(member.name) \(member.fingerprint) keyring (\(theirs.status)): \(theirs.out)"
                }
                return (holds, said)
            }
        }
        let erinShort = String(erinFp.prefix(12))
        let banner = Key.id("trust-banner")
        words(ui, banner, timeout: 60,
              "remote erin and alice have not trusted each other: the room must name erin and explain why they cannot read each other",
              until: { $0.contains(erinShort) && $0.contains("can't read each other") },
              premise: trustGap([("erin", erinFp, false)]))
        try staged(vox, ["trust", "add", "--node", "erin", aliceFp, "--name", "alice",
                         "--identity-passphrase-file", erinPass], env: trustEnv)
        let erinOffer = trustGap([("erin", erinFp, true)])
        words(ui, banner, timeout: 60,
              "remote erin trusts alice now: the room must name erin's incoming trust and explain that alice must trust her too",
              until: { $0.contains(erinShort) && $0.contains("Room consent") && $0.contains("too") },
              premise: erinOffer)
        let offerPremise = Premise("erin's untrusted offer is available to alice") {
            let (gap, said) = erinOffer.read()
            let offers = self.run(vox, ["trust", "offers", "--node", "alice"], env: voxEnv)
            return (gap && offers.status == 0 && offers.out.contains(erinFp),
                    "\(said); alice offers (\(offers.status)): \(offers.out)")
        }
        present(ui, Key.id("trust-banner-offer"), timeout: 10,
                "the trust guidance must offer to review erin's trust offer", premise: offerPremise)
        // With two members alice can't read, the line names both (D4): fay joins too.
        let fayPass = scratch.appendingPathComponent("fay.pass").path
        try stager.write(Data("fay identity\n".utf8), to: fayPass)
        try staged(vox, ["node", "create", "fay"],
                   env: trustEnv.merging(["VOX_IDENTITY_PASSPHRASE": "fay identity"]) { $1 })
        try staged(vox, ["node", "attach", "fay", "--passphrase-file", fayPass], env: trustEnv)
        let fayFp = try line(staged(vox, ["id", "--node", "fay"], env: trustEnv)) { $0.count == 52 }
        try staged(vox, ["room", "join", "--node", "fay", "--passphrase-file", roomPass, erinLink],
                   env: trustEnv)
        let fayShort = String(fayFp.prefix(12))
        words(ui, banner, timeout: 60,
              "remote erin and fay cannot read alice: the room must name both members and explain that reading needs both sides' trust",
              until: { $0.contains(erinShort) && $0.contains(fayShort) && $0.contains("room consent") },
              premise: trustGap([("erin", erinFp, true), ("fay", fayFp, false)]))
        // Real one-way grant: Fay has not granted Alice trust. Absence of room consent
        // must not be presented as Fay rejecting computer or node trust.
        try staged(vox, ["trust", "add", "--node", "alice", erinFp, "--name", "erin",
                         "--identity-passphrase-file", alicePass], env: voxEnv)
        try staged(vox, ["trust", "add", "--node", "alice", fayFp, "--name", "fay",
                         "--identity-passphrase-file", alicePass], env: voxEnv)
        let oneWayUntil = Date().addingTimeInterval(90)
        var oneWayRead: String? = ""
        while Date() < oneWayUntil {
            if let element = locate(ui, Key.id("trust-banner-member-" + fayFp)) ?? locate(ui, banner) {
                oneWayRead = (try? element.snapshot()).map(snapshotShown)
            } else { oneWayRead = "" }
            if let value = oneWayRead,
               value.contains("fay") && value.contains("room consent") && value.contains("not been observed") { break }
            Thread.sleep(forTimeInterval: 0.2)
        }
        guard let oneWay = oneWayRead else {
            throw Apparatus("XCTest found Fay's trust guidance but could not read its final snapshot")
        }
        guard oneWay.contains("fay") && oneWay.contains("room consent") && oneWay.contains("not been observed") else {
            XCTFail("PRODUCT: Fay's local grant must name unobserved room consent: \(oneWay)")
            return
        }
        XCTAssertFalse(oneWay.lowercased().contains("declined") || oneWay.contains("trust you back"),
                       "PRODUCT: missing room consent must not claim Fay refused trust: \(oneWay)")
        tap(ui, Key.id("member-fay"), "Fay's member card")
        guard let fayDirections = words(ui, Key.id("card-directions"), timeout: 15,
                                        "Fay's card must distinguish local grant from missing room evidence",
                                        until: { $0.contains("reciprocal room consent") && $0.contains("not been observed") }) else { return }
        XCTAssertFalse(fayDirections.lowercased().contains("declined"),
                       "PRODUCT: no refusal may be invented from absent consent: \(fayDirections)")
        tap(ui, Key.id("card-close"), "close Fay's card")
        // A replacement identity with the same presented name stays distinct by fingerprint.
        let replacementRoot = scratch.appendingPathComponent("fay-replacement-host")
        let replacementHome = replacementRoot.appendingPathComponent("home").path
        let replacementKeychain = replacementRoot.appendingPathComponent("identity.keychain-db").path
        guard stager.run(["/bin/mkdir", "-p", replacementHome], env: [:]).status == 0,
              stager.run(["/usr/bin/security", "create-keychain", "-p", "", replacementKeychain],
                         env: ["HOME": replacementHome]).status == 0 else {
            throw Apparatus("cannot stage the replacement Fay's private HOME and Keychain")
        }
        let replacementEnv = ["VOX_DATA_DIR": replacementRoot.appendingPathComponent("data").path,
                              "VOX_CONFIG_DIR": replacementRoot.appendingPathComponent("config").path,
                              "VOX_PROXY": "127.0.0.1:0", "HOME": replacementHome,
                              "VOX_TEST_KEYCHAIN": replacementKeychain]
        let replacementDaemon = try start(knobs, ["daemon", "--listen", "127.0.0.1:0"], env: replacementEnv,
                                          until: "vox daemon: control socket")
        defer { replacementDaemon.terminate() }
        let replacementPass = scratch.appendingPathComponent("fay-replacement.pass").path
        try stager.write(Data("replacement identity\n".utf8), to: replacementPass)
        try staged(vox, ["node", "create", "fay"],
                   env: replacementEnv.merging(["VOX_IDENTITY_PASSPHRASE": "replacement identity"]) { $1 })
        try staged(vox, ["node", "attach", "fay", "--passphrase-file", replacementPass], env: replacementEnv)
        let replacementFp = try line(staged(vox, ["id", "--node", "fay"], env: replacementEnv)) { $0.count == 52 }
        guard replacementFp != fayFp else { throw Apparatus("replacement Fay did not get a distinct identity") }
        try staged(vox, ["room", "join", "--node", "fay", "--passphrase-file", roomPass, erinLink], env: replacementEnv)
        let oldFay = Key.id("member-fay#\(fayFp.prefix(6))")
        let replacementFay = Key.id("member-fay#\(replacementFp.prefix(6)) · \(replacementFp.prefix(12))")
        guard present(ui, oldFay, timeout: 90, "the original Fay must remain separately named"),
              present(ui, replacementFay, timeout: 90, "the replacement Fay must have its own fingerprint-qualified row") else { return }
        for (row, fingerprint) in [(oldFay, fayFp), (replacementFay, replacementFp)] {
            tap(ui, row, "inspect Fay's exact identity")
            tap(ui, Key.id("card-copy"), "copy Fay's full fingerprint")
            XCTAssertEqual(NSPasteboard.general.string(forType: .string), fingerprint,
                           "PRODUCT: same-name identities must retain their own full fingerprints")
            tap(ui, Key.id("card-close"), "close Fay's identity card")
        }
        // The synthetic replacement signs its own real board withdrawal while remaining
        // connected. Alice still has a real member, but no usable bundle for its key.
        guard let waitHelper = env["VOX_PROOF_KEY_WAIT_HELPER"], !waitHelper.isEmpty else {
            throw Apparatus("the signed key-wait apparatus was not built")
        }
        replacementDaemon.terminate()
        let aliceStatus = run(vox, ["status", "--node", "alice", "--json"], env: voxEnv)
        guard aliceStatus.status == 0 else { throw Apparatus("cannot read Alice's actual listener: \(aliceStatus.out)") }
        let statusFile = scratch.appendingPathComponent("key-wait-status.json").path
        let waitHold = scratch.appendingPathComponent("key-wait-hold").path
        try stager.write(Data(aliceStatus.out.utf8), to: statusFile)
        try stager.write(Data(), to: waitHold)
        defer { _ = stager.run(["/bin/rm", "-f", waitHold], env: [:]) }
        let roomIdentity = String(erinLink.dropFirst("vox://".count).prefix { $0 != "?" && $0 != "/" })
        guard roomIdentity.count == 52 else { throw Apparatus("the key-wait room link has no full identity") }
        let waiter = try start(waitHelper, [scratch.path, replacementEnv["VOX_DATA_DIR"]!,
                                           replacementEnv["VOX_CONFIG_DIR"]!, replacementPass,
                                           roomIdentity, aliceFp, statusFile, waitHold],
                               env: [:], until: "withdraw-ready")
        defer { waiter.terminate() }
        try staged(vox, ["trust", "add", "--node", "alice", replacementFp, "--name", "fay-replacement",
                         "--identity-passphrase-file", alicePass], env: voxEnv)
        let waitUntil = Date().addingTimeInterval(90)
        var rosterWithWait = ""
        while Date() < waitUntil {
            rosterWithWait = run(vox, ["room", "roster", "--node", "alice", room], env: voxEnv).out
            if rosterWithWait.split(separator: "\n").contains(where: { $0.contains(replacementFp) && $0.contains("waits") }) { break }
            Thread.sleep(forTimeInterval: 0.5)
        }
        guard rosterWithWait.split(separator: "\n").contains(where: { $0.contains(replacementFp) && $0.contains("waits") }) else {
            throw Apparatus("the real withdrawn prekey did not produce a key wait: \(rosterWithWait)")
        }
        guard words(ui, Key.id("member-key-waits-fay-replacement"), timeout: 60,
                    "the member inspector must show the actual key wait",
                    until: { $0.contains("waits") }) != nil,
              present(ui, Key.id("trust-banner-key-wait-" + replacementFp), timeout: 30,
                      "the room banner must expose the same actual key wait") else { return }
        guard stager.run(["/bin/rm", "-f", waitHold], env: [:]).status == 0 else {
            throw Apparatus("cannot release the synthetic key-wait peer")
        }
        waiter.terminate()
        // Fay's node now exists, so the restarted daemon opens it with its passphrase.
        let replacementAgain = try start(knobs, ["daemon", "--listen", "127.0.0.1:0",
                                                 "--passphrase-file", replacementPass],
                                         env: replacementEnv, until: "vox daemon: control socket")
        defer { replacementAgain.terminate() }
        try staged(vox, ["node", "attach", "fay", "--passphrase-file", replacementPass], env: replacementEnv)

        // The Dock badge (P17) is not checked here: macOS exposes no Dock badge to lsappinfo or to
        // XCUITest (the Dock's item has an empty label and value with a badge set, 2026-10-09), so
        // a check could not fail. It rests on review.
        print("P17: rests on review — macOS exposes no Dock badge to lsappinfo or XCUITest")

        // Making an admin asks first; Cancel makes nobody an admin; Make Admin does.
        ui.typeKey("k", modifierFlags: .command)
        type(ui, Key.id("palette-query"), "Admins", "the command palette")
        ui.typeKey(.return, modifierFlags: [])
        if tap(ui, Key.id("room-admin-member-menu"), "the Admins member menu")
            && tap(ui, Key.menuItem("bob"), "bob in the Admins member menu") {
            words(ui, Key.id("admin-confirm"), timeout: 10,
                  "choosing bob must ask first, saying what an admin can do",
                  until: { $0.contains("Make bob an admin?") && $0.contains("end this room for everyone") })
            tap(ui, Key.id("admin-confirm-cancel"), "Cancel")
            let listed = run(vox, ["room", "admin", "list", "--node", "alice", room], env: voxEnv).out
            XCTAssertFalse(listed.contains(bobFp) || listed.contains("bob"),
                           "PRODUCT: Cancel must make nobody an admin; `vox room admin list` says: \(listed)")
            tap(ui, Key.id("room-admin-member-menu"), "the Admins member menu")
            tap(ui, Key.menuItem("bob"), "bob in the Admins member menu")
            tap(ui, Key.id("admin-confirm-make"), "Make Admin")
            var made = ""
            let madeUntil = Date().addingTimeInterval(15)
            while Date() < madeUntil && !(made.contains(bobFp) || made.contains("bob")) {
                made = run(vox, ["room", "admin", "list", "--node", "alice", room], env: voxEnv).out
                Thread.sleep(forTimeInterval: 0.5)
            }
            XCTAssertTrue(made.contains(bobFp) || made.contains("bob"),
                          "PRODUCT: Make Admin must make bob an admin; `vox room admin list` says: \(made)")
            ui.typeKey(.return, modifierFlags: [])  // Done
        }

        // A vox:// link opened by the system fills in the Join sheet; nothing is joined by it.
        try staged(vox, ["room", "create", "--node", "bob", "--passphrase-file", roomPass, "--name", "orient"],
                   env: voxEnv)
        let orient = try line(staged(vox, ["room", "list", "--node", "bob"], env: voxEnv)) {
            $0.contains(" orient")
        }.split(whereSeparator: \.isWhitespace).first.map(String.init) ?? ""
        let orientLink = try line(staged(vox, ["room", "link", "--node", "bob", orient], env: voxEnv)) {
            $0.hasPrefix("vox://")
        }
        _ = run("/usr/bin/open", ["-a", appPath, orientLink], env: [:])
        let linkField = Key.id("room-form-link")
        if present(ui, linkField, timeout: 15, "opening a vox:// link must open the Join sheet") {
            XCTAssertEqual(el(ui, linkField).value as? String, orientLink,
                           "PRODUCT: the Join sheet must hold the link Vox was opened with")
            ui.typeKey(.escape, modifierFlags: [])
        }
        Thread.sleep(forTimeInterval: 2)
        let aliceRooms = run(vox, ["room", "list", "--node", "alice"], env: voxEnv).out
        XCTAssertFalse(aliceRooms.contains(" orient"),
                       "PRODUCT: opening a room link must never join by itself; alice's `vox room list` says: \(aliceRooms)")

        // The composer says who posts (E-4): alice, before a field that names the room.
        tap(ui, Key.id("room-mission"), "mission in the sidebar", premise: inRoom(vox, voxEnv, "mission"))
        if present(ui, Key.id("compose-as"), timeout: 10, "the composer must say who posts: \"alice ▸\"") {
            let shownAs = el(ui, Key.id("compose-as"))
            XCTAssertEqual(shown(shownAs), "alice ▸",
                           "PRODUCT: the composer must say who posts, \"alice ▸\"; it shows \"\(shown(shownAs))\"")
        }
        if present(ui, Key.id("compose"), timeout: 10, "the room must have its composer") {
            XCTAssertEqual(el(ui, Key.id("compose")).placeholderValue, "Message mission…",
                           "PRODUCT: the composer's field must name the room it posts to")
        }

        // A publicly Locked node preserves the draft and unlocks in the same window.
        tap(ui, Key.id("room-mission"), "mission in the sidebar", premise: inRoom(vox, voxEnv, "mission"))
        type(ui, Key.id("compose"), "DRAFT-KEPT-P12", "the composer")
        try staged(vox, ["node", "lock", "alice"], env: voxEnv)
        words(ui, Key.id("node-stopped"), timeout: 30,
              "node alice was Locked from outside: the window must say so",
              until: { $0.contains("Locked") })
        present(ui, Key.id("detached"), timeout: 10, "the sidebar must say node alice is Locked")
        XCTAssertEqual(el(ui, Key.id("compose")).value as? String, "DRAFT-KEPT-P12",
                       "PRODUCT: what was typed must stay while the node is Locked")
        type(ui, Key.id("node-stopped-passphrase"), "wrong identity", "wrong inline Unlock passphrase")
        tap(ui, Key.id("node-stopped-attach"), "Unlock with the wrong inline passphrase")
        guard words(ui, Key.id("node-stopped-unlock-error"), timeout: 20,
                    "wrong inline Unlock must explain its refusal on the initiating surface",
                    until: { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }) != nil else { return }
        let wrongInline = try staged(vox, ["node", "list"], env: voxEnv)
        XCTAssertTrue(nodeLine(wrongInline, "alice")?.contains("Locked") == true,
                      "PRODUCT: wrong inline Unlock must leave alice Locked; \(wrongInline)")
        XCTAssertEqual(el(ui, Key.id("compose")).value as? String, "DRAFT-KEPT-P12",
                       "PRODUCT: failed inline Unlock must preserve the original draft")
        tap(ui, Key.id("node-stopped-passphrase"), "replace the wrong inline passphrase")
        ui.typeKey("a", modifierFlags: .command)
        el(ui, Key.id("node-stopped-passphrase")).typeText("alice identity")
        tap(ui, Key.id("node-stopped-attach"), "Unlock with the correct inline passphrase")
        guard words(ui, Key.id("attached"), timeout: 60,
                    "correct inline Unlock must restore alice Ready",
                    until: { $0 == "node alice, Ready" }) != nil else { return }
        missingWithin(ui, Key.id("node-stopped-unlock-error"), 10,
                      "successful inline Unlock must retire its previous refusal")
        XCTAssertEqual(el(ui, Key.id("compose")).value as? String, "DRAFT-KEPT-P12",
                       "PRODUCT: what was typed must still be there once the node is Ready again")
        // The draft goes, so later steps start from an empty composer.
        tap(ui, Key.id("compose"), "the composer")
        ui.typeKey("a", modifierFlags: .command)
        ui.typeKey(.delete, modifierFlags: [])
        print("[proof] finding your way: header, who can't read whom, admin asked first, a link fills Join, a stopped node attaches again with its draft")
        // (5b) When each message was posted, and where what alice had not read starts. Bob posts
        // UNREAD-579 while alice is in the keyring, so the room opens with it unread. Its row says
        // its time of day, and the whole date and time to VoiceOver; the unread line sits above it,
        // and today's divider above that. Times are the ones the node keeps, in milliseconds. It
        // stages what it unread579 itself, so it runs from step 6 too (VOX_PROOF_FROM=6).
        ui.menuBars.menuBarItems["View"].click()
        tap(ui, Key.menuItem("Keyring"), "View > Keyring")
        try staged(vox, ["room", "post", "--node", "bob", room, "UNREAD-579"], env: voxEnv)
        var unread579: (id: String, millis: UInt64)?
        let unread579Until = Date().addingTimeInterval(30)
        while unread579 == nil && Date() < unread579Until {
            unread579 = posted(vox, voxEnv, room, "UNREAD-579")
            if unread579 == nil { Thread.sleep(forTimeInterval: 0.5) }
        }
        guard let unread579 else {
            throw Apparatus("alice's `vox room read --json` never showed bob's UNREAD-579 in 30 s, so its time cannot be checked")
        }
        // Let the real refresh publish the first page while the opening roster read waits.
        // That page must carry the same unread boundary as an initial-first open (#1777).
        try rosterMarker("hold-before-initial", present: true)
        tap(ui, Key.id("room-mission"), "mission in the sidebar", premise: inRoom(vox, voxEnv, "mission"))
        try waitRosterMarker("held-before-initial")
        let needsAt = Date(timeIntervalSince1970: TimeInterval(unread579.millis) / 1_000)
        let needsTime = Key.id("time-\(unread579.id)")
        let timeShown = present(ui, needsTime, timeout: 30, "bob's UNREAD-579 must show the time it was posted")
        try rosterMarker("hold-before-initial", present: false)
        if timeShown {
            let e = el(ui, needsTime)
            let short = needsAt.formatted(.dateTime.hour().minute())
            let full = needsAt.formatted(date: .complete, time: .standard)
            XCTAssertEqual(shown(e), short,
                           "PRODUCT: UNREAD-579, posted at \(full) (\(unread579.millis) ms), must show its time of day \"\(short)\"; it shows \"\(shown(e))\"")
            // The whole date and time is in the message row's spoken label, for VoiceOver.
            present(ui, Key.showing("at \(full)"), timeout: 10,
                    "UNREAD-579's row must say the whole date and time to VoiceOver, \"at \(full)\"")
        }
        let unreadLine = Key.id("unread-divider")
        words(ui, unreadLine, timeout: 10,
              "the room opened with UNREAD-579 unread: an unread line must say how many, \"N unread\"",
              until: { $0.hasSuffix(" unread") })
        XCTAssertLessThanOrEqual(el(ui, unreadLine).frame.maxY, el(ui, needsTime).frame.minY,
                                 "PRODUCT: the unread line must sit above UNREAD-579, which alice had not read; the line is at \(el(ui, unreadLine).frame), UNREAD-579's time at \(el(ui, needsTime).frame)")
        // General lays out rows lazily. Realize the day's start before reading its divider.
        ui.typeKey("t", modifierFlags: [.command, .control])
        ui.typeKey(.home, modifierFlags: [])
        let today = Key.id("day-\(Self.dayKey(Date()))")
        words(ui, today, timeout: 10, "today's messages must sit under a \"Today\" divider",
              until: { $0 == "Today" })
        ui.typeKey(.end, modifierFlags: [])
        print("[proof] times: UNREAD-579 at \(needsAt.formatted(.dateTime.hour().minute())), under the unread line and \"Today\"")

        // (5c) A message from another day sits under that day's divider. Dora is a node of a
        // daemon of her own whose clock is two days behind: apparatus, a `vox` built with
        // test-knobs (VOX_TEST_CLOCK_SKEW_MS), never the app's. She joins, she and alice trust each
        // other, and she posts until alice reads one; it claims a time two days ago.
        let doraKeychain = scratch.appendingPathComponent("dora.keychain-db").path
        let madeDoraKeychain = stager.run(["/usr/bin/security", "create-keychain", "-p", "", doraKeychain],
                                         env: ["HOME": scratch.path])
        guard madeDoraKeychain.status == 0 else {
            throw Apparatus("cannot create Dora's private Keychain: \(madeDoraKeychain.out)")
        }
        let doraEnv = ["VOX_DATA_DIR": scratch.appendingPathComponent("dora-data").path,
                       "VOX_CONFIG_DIR": scratch.appendingPathComponent("dora-config").path,
                       "VOX_PROXY": "127.0.0.1:0",
                       "VOX_TEST_CLOCK_SKEW_MS": String(-2 * 86_400_000),
                       "VOX_TEST_KEYCHAIN": doraKeychain]
        let doraPass = scratch.appendingPathComponent("dora.pass").path
        try stager.write(Data("dora identity\n".utf8), to: doraPass)
        peer = try start(knobs, ["daemon", "--listen", "127.0.0.1:0"], env: doraEnv,
                         until: "vox daemon: control socket")
        try staged(knobs, ["node", "create", "dora"],
                   env: doraEnv.merging(["VOX_IDENTITY_PASSPHRASE": "dora identity"]) { $1 })
        try staged(knobs, ["node", "attach", "dora", "--passphrase-file", doraPass], env: doraEnv)
        let doraFp = try line(staged(knobs, ["id", "--node", "dora"], env: doraEnv)) { $0.count == 52 }
        let doraLink = try line(staged(vox, ["room", "link", "--node", "alice", room], env: voxEnv)) {
            $0.hasPrefix("vox://")
        }
        try staged(knobs, ["room", "join", "--node", "dora", "--passphrase-file", roomPass, doraLink],
                   env: doraEnv)
        try stagedTrustChange(vox, ["trust", "add", "--node", "alice", doraFp, "--name", "dora",
                                    "--identity-passphrase-file", alicePass], env: voxEnv)
        try stagedTrustChange(knobs, ["trust", "add", "--node", "dora", aliceFp, "--name", "alice",
                                      "--identity-passphrase-file", doraPass], env: doraEnv)
        var old: (id: String, millis: UInt64)?
        let oldUntil = Date().addingTimeInterval(120)
        var d = 0
        while old == nil && Date() < oldUntil {
            d += 1
            try staged(knobs, ["room", "post", "--node", "dora", room, "FROM-ANOTHER-DAY-\(d)"], env: doraEnv)
            Thread.sleep(forTimeInterval: 1)
            old = posted(vox, voxEnv, room, "FROM-ANOTHER-DAY-")
        }
        guard let old else {
            throw Apparatus("alice never read a post of dora's in 120 s, so no message from another day was staged")
        }
        let oldAt = Date(timeIntervalSince1970: TimeInterval(old.millis) / 1_000)
        guard !Calendar.current.isDateInToday(oldAt) else {
            throw Apparatus("dora's post claims \(oldAt.formatted()) (\(old.millis) ms), today: VOX_TEST_CLOCK_SKEW_MS did not move her clock")
        }
        let oldTime = Key.id("time-\(old.id)")
        let oldDay = Key.id("day-\(Self.dayKey(oldAt))")
        let oldWords = Self.dayWords(oldAt)
        if present(ui, oldTime, timeout: 60, "dora's post, from \(oldAt.formatted()), must be in alice's timeline with its time",
                   premise: trusted(vox, voxEnv, doraFp, "dora")) {
            scrollTo(ui, el(ui, oldTime))
            words(ui, oldDay, timeout: 10,
                  "dora's post claims \(oldAt.formatted()): a divider must say its day, \"\(oldWords)\"",
                  until: { $0 == oldWords })
            // The divider nearest above it is its own day's.
            let at = el(ui, oldTime).frame.minY
            let above = ui.windows.firstMatch.descendants(matching: .any)
                .matching(NSPredicate(format: "identifier BEGINSWITH %@", "day-"))
                .allElementsBoundByIndex.filter { $0.frame.maxY <= at }
                .max { $0.frame.minY < $1.frame.minY }
            XCTAssertEqual(above?.identifier, "day-\(Self.dayKey(oldAt))",
                           "PRODUCT: dora's post from \(oldAt.formatted()) must sit under its own day's divider, \"\(oldWords)\"; the divider nearest above it is \(above.map { "\"\($0.label)\" (\($0.identifier))" } ?? "none")")
        }
        print("[proof] another day: dora's post at \(oldAt.formatted()), under \"\(oldWords)\"")
        peer?.terminate()
        peer = nil

        // (16) Outcomes (#608, #611, #615): run here, with the room and bob's trust in place, so
        // that VOX_PROOF_FROM=16 runs it alone, on what steps 1 to 5 leave (staged by `vox`), and
        // stops after it.
        if from <= 5 || from == 16 {
            try outcomes(ui, vox: vox, voxEnv: voxEnv, roomPass: roomPass)
            try addressAnatomy(ui, vox: vox, voxEnv: voxEnv, room: room)
            if from == 16 {
                print("[proof] VOX_PROOF_FROM=16: step 16 run alone; steps 6 to 15 NOT RUN")
                return
            }
        }
        // (17) A room by tag (#636), on what steps 1 to 5 leave (VOX_PROOF_FROM=17 runs it alone,
        // before 5d: 5b needs its message unread).
        if from <= 5 {
            try tagThread(ui, vox: vox, voxEnv: voxEnv, room: room)
        }
        let missionLink = try line(staged(vox, ["room", "link", "--node", "alice", room], env: voxEnv)) {
            $0.hasPrefix("vox://")
        }
        if from == 15 {
            for name in ["aaa", "bbb"] {
                try staged(vox, ["room", "create", "--node", "alice", "--passphrase-file", roomPass,
                                 "--name", name], env: voxEnv)
            }
            present(ui, Key.id("room-aaa"), timeout: 30, "room aaa must show in the sidebar",
                    premise: inRoom(vox, voxEnv, "aaa"))
            print("[proof] VOX_PROOF_FROM=15: steps 6 to 14 NOT RUN")
        } else {

        // (6) Attach a file to the room, To: bob, with a note.
        tap(ui, Key.id("room-mission"), "mission in the sidebar", premise: inRoom(vox, voxEnv, "mission"))
        let file = scratch.appendingPathComponent("for-bob.bin")
        let bytes = Data((0..<150_000).map { UInt8(truncatingIfNeeded: $0 &* 31 % 253) })
        try stager.write(bytes, to: file.path)
        // (6a) The composer's To: and Urgent, set first: the file takes them (F-1, D11).
        tap(ui, Key.id("compose-to"), "the composer's To:")
        tap(ui, Key.id("to-bob"), "To: bob in the composer", premise: member(vox, voxEnv, room, bobFp, "bob"))
        tap(ui, Key.id("compose-urgent"), "the composer's Urgent")
        ui.typeKey(.escape, modifierFlags: [])
        let attachButton = Key.id("attach")
        present(ui, attachButton, timeout: 10, "the room must offer Attach")
        tap(ui, attachButton, "Attach (the paperclip)")
        // The file panel (open-panel, a dialog of the app, found wherever it shows): go to the
        // file's path, then the panel's own Attach (OKButton), once the Go To sheet has closed and
        // it is enabled.
        if present(ui, Key.id("open-panel"), timeout: 10, "Attach must open the file panel") {
            // The path is typed only into the Go To sheet once it shows: typed into a panel still
            // opening, it went nowhere. ⌘⇧G again if the panel was not yet taking keys.
            let panel = el(ui, Key.id("open-panel"))
            func goTo() -> Bool { panel.sheets.firstMatch.exists || ui.sheets.firstMatch.exists }
            var asked = 0
            while asked < 3 && !goTo() {
                asked += 1
                ui.typeKey("g", modifierFlags: [.command, .shift])
                let until = Date().addingTimeInterval(5)
                while Date() < until && !goTo() { Thread.sleep(forTimeInterval: 0.25) }
            }
            guard goTo() else {
                keepTree(ui, "the file panel's Go To sheet never showed")
                XCTFail("APPARATUS: ⌘⇧G, typed \(asked) times, never showed the file panel's Go To sheet")
                return
            }
            ui.typeText(file.path + "\r")
            let choose = el(ui, Key.id("open-panel")).buttons["OKButton"]
            let enabled = NSPredicate(format: "exists == true AND isEnabled == true AND isHittable == true")
            if XCTWaiter.wait(for: [expectation(for: enabled, evaluatedWith: choose)], timeout: 10) == .completed {
                choose.click()
            } else {
                XCTFail("APPARATUS: the file panel's Attach never became clickable after going to \(file.path): the Go To sheet did not take the path")
            }
        }
        let toBob = Key.id("attach-to-bob")
        present(ui, toBob, timeout: 10, "attaching a file must ask To: with bob in it",
                premise: member(vox, voxEnv, room, bobFp, "bob"))
        // Ticked already, and urgent already: from the composer, never clicked here (D11).
        let seededTo = el(ui, toBob).value as? Int
        let seededUrgent = el(ui, Key.id("attach-urgent")).value as? Int
        XCTAssertEqual(seededTo, 1,
                       "PRODUCT: the Attach sheet must start with the composer's To: (bob) ticked (D11); it shows \(String(describing: seededTo))")
        XCTAssertEqual(seededUrgent, 1,
                       "PRODUCT: the Attach sheet must start Urgent when the composer is (D11); it shows \(String(describing: seededUrgent))")
        let noteField = Key.id("attach-note")
        type(ui, noteField, "FOR-BOB-NOTE", "the note field")
        tap(ui, Key.id("attach-send"), "Send")
        // Premise: the share reached the room, as bob's own node reads it (the app's send is the
        // product's; a room that never carries it is the product's red too, said as that).
        var bobRows: [Substring] = []
        let sharedUntil = Date().addingTimeInterval(60)
        while Date() < sharedUntil && bobRows.isEmpty {
            bobRows = run(vox, ["room", "read", "--node", "bob", "--json", room], env: voxEnv).out
                .split(separator: "\n").filter { $0.contains("FOR-BOB-NOTE") }
            if bobRows.isEmpty { Thread.sleep(forTimeInterval: 0.5) }
        }
        if bobRows.isEmpty {
            // Premise: bob's room read shows the room at all (a message staged before).
            let bobs = run(vox, ["room", "read", "--node", "bob", room], env: voxEnv).out
            guard bobs.contains("STAGE-") else {
                throw Apparatus("bob's `vox room read` shows none of the room's earlier messages either, so the share's absence says nothing: \(bobs.suffix(600))")
            }
            let alices = run(vox, ["room", "read", "--node", "alice", "--json", room], env: voxEnv).out
            XCTFail("PRODUCT: the file attached in the app, with its note FOR-BOB-NOTE, never reached the room as bob's node reads it in 60 s; alice's node reads: \(alices.suffix(1500))")
        }
        XCTAssertTrue(bobRows.first?.contains("\"urgent\":true") ?? false,
                      "PRODUCT: the file attached with the composer's Urgent on must be sent urgent (D11); bob's row: \(bobRows)")
        XCTAssertTrue(bobRows.count == 1 && bobRows[0].contains("for-bob.bin"),
                      "PRODUCT: the note must travel in the share itself, as one message; bob's `vox room read --json` has \(bobRows.count) row(s) with it: \(bobRows)")
        // Bob's copy, read outside the runner's sandbox (by the stager): its size and SHA-256
        // against what was attached.
        // A pull is filed under the room's full ID; `room` is the short one `vox room list` prints.
        // The full ID opens the room's vox:// link.
        let roomLink = try line(staged(vox, ["room", "link", "--node", "alice", room], env: voxEnv)) {
            $0.hasPrefix("vox://")
        }
        let fullRoom = String(roomLink.dropFirst("vox://".count).prefix { $0 != "?" && $0 != "/" })
        guard fullRoom.count == 52 else {
            throw Apparatus("the room's full ID could not be read from its link \(roomLink)")
        }
        let bobCopy = URL(fileURLWithPath: data).appendingPathComponent("nodes/bob/files/\(fullRoom)/for-bob.bin")
        let want = stager.run(["/usr/bin/shasum", "-a", "256", file.path], env: [:]).out
            .split(separator: " ").first.map(String.init) ?? ""
        guard !want.isEmpty else { throw Apparatus("the proof could not hash the file it attached, \(file.path)") }
        var got = ""
        let pullUntil = Date().addingTimeInterval(120)
        while Date() < pullUntil && got != want {
            got = stager.run(["/usr/bin/shasum", "-a", "256", bobCopy.path], env: [:]).out
                .split(separator: " ").first.map(String.init) ?? ""
            if got != want { Thread.sleep(forTimeInterval: 0.5) }
        }
        if got != want {
            // Premise: bob's node directory, under which pulls land, is where the proof looks.
            let nodeDir = URL(fileURLWithPath: data).appendingPathComponent("nodes/bob").path
            guard stager.run(["/bin/test", "-d", nodeDir], env: [:]).status == 0 else {
                throw Apparatus("bob's node directory \(nodeDir) does not exist, so the proof is looking in the wrong data root")
            }
            let there = stager.run(["/bin/ls", "-lR", URL(fileURLWithPath: data).appendingPathComponent("nodes/bob/files").path], env: [:]).out
            let pulls = run(vox, ["room", "read", "--node", "bob", room], env: voxEnv).out
            XCTFail("PRODUCT: the file attached To: bob must be pulled by bob's node, byte for byte, into \(bobCopy.path) within 120 s; it holds \(got.isEmpty ? "nothing" : "sha256 \(got)"); bob's files: \(there.isEmpty ? "none" : there.replacingOccurrences(of: "\n", with: " ⏎ ")); bob's room read: \(pulls.suffix(1200))")
        }
        let pulledBytes: Data? = got == want ? bytes : nil
        print("[proof] attached for-bob.bin To: bob; bob pulled \(pulledBytes?.count ?? 0) bytes; rows with the note: \(bobRows.count)")
        // The composer as it was: nobody addressed, not urgent.
        tap(ui, Key.id("compose-to"), "the composer's To:")
        tap(ui, Key.id("compose-urgent"), "the composer's Urgent, off again")
        tap(ui, Key.id("to-bob"), "To: bob in the composer, off again")
        ui.typeKey(.escape, modifierFlags: [])

        // (6b) Pasted input keeps keyboard focus; a refused send keeps its text (D11).
        guard try composerPastes() else { return }

        // (6c) Retention opens at what the room keeps; Return never sets it (D14).
        try staged(vox, ["room", "retention", "--node", "alice", room, String(365 * 86_400)], env: voxEnv)
        // The sheet opens at what the app knows of the room; set from the CLI a moment ago, it is
        // known once the header says it (else a red here would be the staging's race, not D14's).
        words(ui, Key.id("timeline-title"), timeout: 30,
              "the timeline must show the retention just set, 365 days",
              until: { $0.contains("365 days") })
        ui.menuBars.menuBarItems["Room"].click()
        ui.menuBars.menuItems["Retention…"].click()
        let choice = Key.id("retention-choice")
        let submit = Key.id("retention-submit")
        present(ui, choice, timeout: 15, "Room > Retention… must open the Retention sheet")
        var openedAt = ""
        let openUntil = Date().addingTimeInterval(15)
        while Date() < openUntil && openedAt != "1 year" {
            openedAt = (el(ui, choice).value as? String) ?? ""
            if openedAt != "1 year" { Thread.sleep(forTimeInterval: 0.25) }
        }
        XCTAssertEqual(openedAt, "1 year",
                       "PRODUCT: the Retention sheet must open at the room's own retention, 1 year (D14)")
        XCTAssertFalse(el(ui, submit).isEnabled,
                       "PRODUCT: Set must be disabled while the choice is what the room keeps (D14)")
        el(ui, choice).click()
        ui.menuItems["30 days"].click()
        let effect = words(ui, Key.id("retention-effect"), timeout: 10,
                           "a shorter retention must say the files and previews go too (D14)",
                           until: { $0.contains("the files it shared and their previews") }) ?? ""
        XCTAssertTrue(el(ui, submit).isEnabled,
                      "PRODUCT: Set must be enabled once another retention is chosen (D14)")
        ui.typeKey(.return, modifierFlags: [])
        Thread.sleep(forTimeInterval: 2)
        XCTAssertTrue(el(ui, submit).exists,
                      "PRODUCT: Return must not set a retention: the sheet closed as if Set were pressed (D14)")
        ui.typeKey(.escape, modifierFlags: [])
        print("[proof] retention sheet opened at \(openedAt); effect: \(effect)")

        // (6d) A file addressed to someone else (F-3, D5): bob shares one addressed to himself.
        let own = scratch.appendingPathComponent("bobs-own.bin")
        let ownBytes = Data((0..<120_000).map { UInt8(truncatingIfNeeded: $0 &* 17 % 251) })
        try stager.write(ownBytes, to: own.path)
        try staged(vox, ["share", "--node", "bob", room, own.path, "--to", bobFp], env: bobSession)
        words(ui, Key.id("file-addressed-bobs-own.bin"), timeout: 60,
              "a file shared To: bob alone must say whom it is for, never \"only\" (D5)",
              until: { $0 == "Addressed to bob" })
        tap(ui, Key.id("file-download-bobs-own.bin"), "Download on bobs-own.bin")
        present(ui, Key.id("quick-look-bobs-own.bin"), timeout: 90,
                "Download must pull the file, verified, and offer Quick Look once it has (D5)")
        let aliceCopy = URL(fileURLWithPath: data)
            .appendingPathComponent("nodes/alice/files/\(fullRoom)/bobs-own.bin")
        let ownWant = stager.run(["/usr/bin/shasum", "-a", "256", own.path], env: [:]).out
            .split(separator: " ").first.map(String.init) ?? ""
        let ownGot = stager.run(["/usr/bin/shasum", "-a", "256", aliceCopy.path], env: [:]).out
            .split(separator: " ").first.map(String.init) ?? ""
        XCTAssertTrue(!ownWant.isEmpty && ownGot == ownWant,
                      "PRODUCT: the file Download pulled must be bob's, byte for byte, in alice's files (D5): want \(ownWant), \(aliceCopy.path) has \(ownGot.isEmpty ? "nothing" : ownGot)")
        // #1720: the same Download path must show the node's refusal, not its reset socket.
        guard try stoppedDownload() else { return }


        // (7) The lanes view was removed (ADR-029 Sessions replace it; ADR-028 W-3 withdrawn).

        // (8) Notifications are their own case, testNotificationSaysWhoWroteNeverWhat: the one
        // step that needs a person at the Mac (Vox allowed to notify, no Focus on), run alone.

        // (9) Keys. Two quiet rooms of alice's, made here; each takes a post of hers, so the app
        // learns of it, and her own posts are never unread.
        let roomPassFile = roomPass
        for name in ["aaa", "bbb"] {
            try staged(vox, ["room", "create", "--node", "alice", "--passphrase-file", roomPassFile,
                             "--name", name], env: voxEnv)
            let listing = try staged(vox, ["room", "list", "--node", "alice"], env: voxEnv)
            guard let id = listing.split(separator: "\n").first(where: { $0.contains(" \(name)") })?
                .split(whereSeparator: \.isWhitespace).first.map(String.init) else {
                throw Apparatus("`vox room list` does not list \(name): \(listing)")
            }
            try staged(vox, ["room", "post", "--node", "alice", id, "HELLO-\(name)"], env: voxEnv)
        }
        let aaa = Key.id("room-aaa")
        present(ui, aaa, timeout: 30, "room aaa must show in the sidebar",
                premise: inRoom(vox, voxEnv, "aaa"))
        present(ui, Key.id("room-bbb"), timeout: 30,
                "room bbb must show in the sidebar",
                premise: inRoom(vox, voxEnv, "bbb"))
        // Mission taller than its timeline, so it can be scrolled up from its newest line below:
        // lines of alice's own, which are never unread.
        for n in 1...16 {
            try staged(vox, ["room", "post", "--node", "alice", room, "FILL-\(n)-KEYS"], env: voxEnv)
        }
        tap(ui, aaa, "aaa in the sidebar", premise: inRoom(vox, voxEnv, "aaa"))
        try staged(vox, ["room", "post", "--node", "bob", "--to", aliceFp, room, "NEEDS-YOU-9"],
                   env: bobSession)
        // Mission needs alice, and is listed first, its activity the newest (v0.4.3, a chat
        // list's order); aaa and bbb need nothing.
        words(ui, Key.id("room-mission"), timeout: 60, "bob's message to alice must mark mission as needing her",
              until: { $0.contains("needs you") })
        for quiet in ["aaa", "bbb"] where shown(el(ui, Key.id("room-\(quiet)"))).contains("needs you") {
            XCTFail("PRODUCT: \(quiet) has nothing for alice, so its row must not say it needs her; it says \"\(shown(el(ui, Key.id("room-\(quiet)"))))\"")
        }
        let roomRows = el(ui, Key.id("sidebar-rooms")).descendants(matching: .any)
            .matching(NSPredicate(format: "identifier BEGINSWITH 'room-' AND NOT (identifier BEGINSWITH 'room-preview-' OR identifier BEGINSWITH 'room-badge-' OR identifier BEGINSWITH 'room-time-' OR identifier BEGINSWITH 'room-attention-' OR identifier BEGINSWITH 'room-health-')"))
            .allElementsBoundByIndex.filter { $0.frame.width > 0 }.sorted { $0.frame.minY < $1.frame.minY }
        XCTAssertEqual(roomRows.first?.identifier, "room-mission",
                       "PRODUCT: the room with the newest message, mission, must be listed first (v0.4.3); the rows are \(roomRows.map(\.identifier))")
        ui.typeKey("1", modifierFlags: .command)
        guard words(ui, Key.id("room-tab-name"), timeout: 15,
                    "⌘1 from aaa must open mission, the first room in the sidebar",
                    until: { $0 == "mission" }) != nil else { return }
        ui.typeKey("t", modifierFlags: [.command, .control])
        ui.typeKey(.end, modifierFlags: [])
        let landed = Key.timelineRow("bob: NEEDS-YOU-9")
        present(ui, landed, timeout: 15,
                "Focus Timeline and End in mission must show bob's newest message NEEDS-YOU-9")
        // Shown means in the timeline's visible part by the app's own rule (half the row or more
        // inside the timeline), not hittable: a lazy timeline builds rows past its visible edge,
        // and one there is hittable while the app has not seen it (93b123e6f: L3288 green, L3313
        // red, the row never in the app's view).
        let inViewUntil = Date().addingTimeInterval(10)
        while Date() < inViewUntil && !halfInTimeline(ui, landed) { Thread.sleep(forTimeInterval: 0.2) }
        if !halfInTimeline(ui, landed) {
            keepTree(ui, "NEEDS-YOU-9 was not in view")
            XCTFail("PRODUCT: Focus Timeline and End in mission must show its newest message, NEEDS-YOU-9, in view; its timeline row is not on screen")
        }
        // Scrolled up by the person with a mouse wheel, the timeline stays where they put it: the
        // newest line is not pulled back into view. Premise: mission is taller than its timeline
        // (its first filler line is out of view at its newest line).
        let timelineView = el(ui, Key.id("timeline"))
        var heldTail = landed
        var newestAfterExplicit = landed
        if halfInTimeline(ui, Key.timelineRow("you: FILL-1-KEYS")) {
            keepTree(ui, "mission fit its timeline")
            XCTFail("APPARATUS: mission's lines all fit in its timeline (FILL-1-KEYS in view with NEEDS-YOU-9), so scrolling up cannot be told from not scrolling")
        } else {
            // Premise: the scroll moved the timeline: within 0.5 s NEEDS-YOU-9 has gone down by
            // more than 20 pt, or out of the lazy timeline altogether.
            let before = el(ui, landed).frame.minY
            timelineView.scroll(byDeltaX: 0, deltaY: 600)
            var moved = false
            let movedUntil = Date().addingTimeInterval(0.5)
            repeat {
                let row = el(ui, landed)
                moved = !row.exists || row.frame.minY - before > 20
                if !moved { Thread.sleep(forTimeInterval: 0.05) }
            } while !moved && Date() < movedUntil
            if !moved {
                keepTree(ui, "the wheel scroll moved nothing")
                XCTFail("APPARATUS: the scroll moved nothing (sign or target): NEEDS-YOU-9 was at y \(Int(before)) and is at y \(Int(el(ui, landed).frame.minY)) 0.5 s after scroll(byDeltaX: 0, deltaY: 600) on the timeline")
            } else {
                Thread.sleep(forTimeInterval: 2)
                if halfInTimeline(ui, landed) {
                    keepTree(ui, "NEEDS-YOU-9 came back after a wheel scroll up")
                    XCTFail("PRODUCT: scrolled up with the mouse wheel, mission's timeline must stay up; 2 s later its newest line, NEEDS-YOU-9, is back in view, so it was pulled back down")
                }
                // Explicit acknowledgement must refresh this room while its new message stays
                // offscreen, not only after navigation (#1131/#1132).
                let explicit = "EXPLICIT-READ-\(UUID().uuidString)"
                try staged(vox, ["room", "post", "--node", "bob", "--to", aliceFp, room, explicit],
                           env: bobSession)
                var arrived = false
                let arrivalUntil = Date().addingTimeInterval(60)
                while Date() < arrivalUntil && !arrived {
                    arrived = run(vox, ["room", "read", "--node", "alice", "--json", room],
                                  env: voxEnv).out.contains(explicit)
                    if !arrived { Thread.sleep(forTimeInterval: 0.25) }
                }
                guard arrived else {
                    throw Apparatus("fresh explicit-read message did not arrive at alice")
                }
                let badge = Key.id("room-badge-mission")
                let badgeUntil = Date().addingTimeInterval(15)
                while Date() < badgeUntil && locate(ui, badge) == nil {
                    Thread.sleep(forTimeInterval: 0.2)
                }
                let explicitRow = locateEverywhere(ui, Key.timelineRow("bob: \(explicit)"))
                let visiblePart = explicitRow?.frame.intersection(timelineView.frame)
                guard locate(ui, badge) != nil,
                      visiblePart == nil || visiblePart!.isNull || visiblePart!.height <= 0 else {
                    throw Apparatus("explicit-read message must be wholly outside the selected room's viewport")
                }
                var beforeReadBy: [String]?
                let beforeReceipts = try staged(vox, ["room", "read", "--node", "bob", "--json", room],
                                                env: voxEnv)
                for line in beforeReceipts.split(separator: "\n") {
                    guard let row = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any],
                          (row["envelope"] as? [String: Any])?["body"] as? String == explicit else { continue }
                    beforeReadBy = row["read_by"] == nil ? [] : row["read_by"] as? [String]
                }
                guard let beforeReadBy else {
                    throw Apparatus("bob's receipt query did not contain the staged envelope body \(explicit): \(beforeReceipts.suffix(1200))")
                }
                guard !beforeReadBy.contains("alice") else {
                    throw Apparatus("the staged offscreen message was already acknowledged before Mark as Read: \(beforeReadBy)")
                }
                tap(ui, Key.id("room-mark-read"), "Mark as Read beside the room-wide unread summary")
                let clearUntil = Date().addingTimeInterval(15)
                while Date() < clearUntil && locate(ui, badge) != nil {
                    Thread.sleep(forTimeInterval: 0.2)
                }
                XCTAssertNil(locate(ui, badge),
                             "PRODUCT: Mark as Read must clear mission's message badge without navigating or showing the message")
                words(ui, Key.id("status-outcome-done"), timeout: 10,
                      "explicit acknowledgement must report its result where the person works",
                      until: { $0.contains("Room marked as read") })
                var readBy: [String] = []
                let acknowledgedUntil = Date().addingTimeInterval(30)
                while Date() < acknowledgedUntil && !readBy.contains("alice") {
                    for line in run(vox, ["room", "read", "--node", "bob", "--json", room],
                                    env: voxEnv).out.split(separator: "\n") {
                        guard let row = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any],
                              (row["envelope"] as? [String: Any])?["body"] as? String == explicit else { continue }
                        readBy = row["read_by"] as? [String] ?? []
                    }
                    if !readBy.contains("alice") { Thread.sleep(forTimeInterval: 0.25) }
                }
                XCTAssertTrue(readBy.contains("alice"),
                              "PRODUCT: bob must see alice's explicit acknowledgement of the offscreen message; read_by \(readBy)")
                tap(ui, aaa, "aaa after explicit marking", premise: inRoom(vox, voxEnv, "aaa"))
                tap(ui, Key.id("room-mission"), "mission after explicit marking",
                    premise: inRoom(vox, voxEnv, "mission"))
                present(ui, Key.timelineRow("bob: \(explicit)"), timeout: 15,
                        "returning to mission must retain its explicitly acknowledged message")
                heldTail = Key.timelineRow("bob: \(explicit)")
                XCTAssertNil(locate(ui, badge),
                             "PRODUCT: explicit Mark as Read must remain cleared after leaving and returning to mission")
                timelineView.scroll(byDeltaX: 0, deltaY: 600)
                let awayUntil = Date().addingTimeInterval(10)
                while Date() < awayUntil && halfInTimeline(ui, Key.timelineRow("bob: \(explicit)")) {
                    Thread.sleep(forTimeInterval: 0.2)
                }
                guard !halfInTimeline(ui, Key.timelineRow("bob: \(explicit)")) else {
                    throw Apparatus("timeline did not scroll away before staging later unread activity")
                }
                let laterUnread = "UNREAD-AFTER-EXPLICIT-\(UUID().uuidString)"
                newestAfterExplicit = Key.timelineRow("bob: \(laterUnread)")
                try staged(vox, ["room", "post", "--node", "bob", "--to", aliceFp, room,
                                 laterUnread], env: bobSession)
                present(ui, badge, timeout: 60,
                        "a fresh offscreen addressed message must restore unread attention after explicit marking")
                ui.typeKey("u", modifierFlags: [.command, .shift])
                let shortcutUntil = Date().addingTimeInterval(15)
                while Date() < shortcutUntil && locate(ui, badge) != nil {
                    Thread.sleep(forTimeInterval: 0.2)
                }
                XCTAssertNil(locate(ui, badge),
                             "PRODUCT: Room > Mark Room as Read (⇧⌘U) must clear fresh unread without navigation")
            }
            // The wheel returns to the held page's tail; arrivals while scrolled away stay
            // outside that page. End explicitly returns to the newest cached messages.
            timelineView.scroll(byDeltaX: 0, deltaY: -6000)
            let backUntil = Date().addingTimeInterval(10)
            while Date() < backUntil && !halfInTimeline(ui, heldTail) { Thread.sleep(forTimeInterval: 0.2) }
            if !halfInTimeline(ui, heldTail) {
                keepTree(ui, "held page tail not back after a wheel scroll down")
                XCTFail("PRODUCT: scrolled down with the mouse wheel to the end, mission's timeline must show its held page's last message")
            }
            ui.typeKey("t", modifierFlags: [.command, .control])
            ui.typeKey(.end, modifierFlags: [])
            let newestUntil = Date().addingTimeInterval(10)
            while Date() < newestUntil && !halfInTimeline(ui, newestAfterExplicit) {
                Thread.sleep(forTimeInterval: 0.2)
            }
            if !halfInTimeline(ui, newestAfterExplicit) {
                keepTree(ui, "newest message not shown after End from a held page")
                XCTFail("PRODUCT: Focus Timeline and End from a held page must load and show mission's newest cached message")
            }
        }
        // To: is the room's own: bob ticked in mission is not carried into aaa.
        let to = Key.id("compose-to")
        present(ui, to, timeout: 10, "the composer must offer To:")
        tap(ui, to, "To:")
        tap(ui, Key.id("to-bob"), "bob in To:", premise: member(vox, voxEnv, room, bobFp, "bob"))
        ui.typeKey(.escape, modifierFlags: [])
        words(ui, to, timeout: 10, "ticking bob in To: must say so", until: { $0 == "To: bob" })
        // Seen in mission, then at once another room: the read record names mission, the room the
        // message is in.
        tap(ui, aaa, "aaa in the sidebar", premise: inRoom(vox, voxEnv, "aaa"))
        words(ui, to, timeout: 10, "To: set in mission must not carry into aaa",
              until: { $0 == "To: the room" })
        var nine: [String] = []
        let nineUntil = Date().addingTimeInterval(30)
        while Date() < nineUntil && !nine.contains("alice") {
            for line in run(vox, ["room", "read", "--node", "bob", "--json", room], env: voxEnv).out
                .split(separator: "\n") {
                guard let row = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any],
                      (row["text"] as? String)?.contains("NEEDS-YOU-9") == true else { continue }
                nine = row["read_by"] as? [String] ?? []
            }
            if !nine.contains("alice") { Thread.sleep(forTimeInterval: 1) }
        }
        XCTAssertTrue(nine.contains("alice"),
                      "PRODUCT: NEEDS-YOU-9, shown in mission and left at once for aaa, must be recorded read in mission; bob's `vox room read --json` says read_by \(nine)")
        // ⌘⇧C: a service bob shares, selected, copies its address.
        let echo = try EchoServer(stager)
        try staged(vox, ["service", "add", "--node", "bob", room, "web", "127.0.0.1:\(echo.port)"],
                   env: voxEnv)
        // Its readable address (shown) and canonical one (copied), as alice's
        // `vox service list --json` gives them (ADR-028 S-1, S-3).
        var cliAddress = ""
        var canonical = ""
        let shareUntil = Date().addingTimeInterval(60)
        while Date() < shareUntil && canonical.isEmpty {
            let listed = run(vox, ["service", "list", "--node", "alice", "--json", room], env: voxEnv).out
            let json = (try? JSONSerialization.jsonObject(with: Data(listed.utf8))) as? [String: Any]
            let web = (json?["shared"] as? [[String: Any]] ?? []).first {
                ($0["readable"] as? String)?.hasPrefix("web.") == true
            }
            cliAddress = web?["readable"] as? String ?? ""
            canonical = web?["address"] as? String ?? ""
            if canonical.isEmpty { Thread.sleep(forTimeInterval: 1) }
        }
        guard !canonical.isEmpty else {
            throw Apparatus("alice's `vox service list --json` never listed bob's web share")
        }
        tap(ui, aaa, "aaa in the sidebar", premise: inRoom(vox, voxEnv, "aaa"))
        tap(ui, Key.id("room-mission"), "mission in the sidebar", premise: inRoom(vox, voxEnv, "mission"))
        let card = Key.id("service-\(cliAddress)")
        present(ui, card, timeout: 30, "the room must show a card for bob's service \(cliAddress)")
        tap(ui, card, "the service card")
        // Clicked, the card is selected (it says so to VoiceOver), and enables Room > Copy
        // Selected Service's Address (⌘⇧C).
        // Two signals of one selection, read together: neither found is the proof's; the trait
        // unread while the menu item is enabled is the proof's too (the selection took).
        let copyItem = el(ui, Key.menuItem("Copy Selected Service's Address"))
        let selectedUntil = Date().addingTimeInterval(5)
        while Date() < selectedUntil && !(el(ui, card).isSelected && copyItem.isEnabled) {
            Thread.sleep(forTimeInterval: 0.2)
        }
        let selected = el(ui, card).isSelected
        if !copyItem.exists {
            keepTree(ui, "the copy menu item was not found")
            XCTFail("APPARATUS: XCTest finds no menu item \"Copy Selected Service's Address\" in the app's menus")
        } else if !selected && copyItem.isEnabled {
            keepTree(ui, "the card's Selected trait was unread")
            XCTFail("APPARATUS: the copy menu item is enabled (the card is selected) but XCTest reads no Selected trait on the card")
        } else if !selected || !copyItem.isEnabled {
            keepTree(ui, "the service card was not selected")
            XCTFail("PRODUCT: clicking bob's service card must select it (said to VoiceOver) and enable Room > Copy Selected Service's Address; selected \(selected), enabled \(copyItem.isEnabled)")
        }
        let copied = copiedBy(ui) { ui.typeKey("c", modifierFlags: [.command, .shift]) }
        if copied != canonical {
            keepTree(ui, "⌘⇧C copied the wrong thing")
            XCTFail("PRODUCT: ⌘⇧C on the selected service must copy its canonical address, as `vox service list --json` gives it (\(canonical)), not the readable one shown (\(cliAddress)); the pasteboard holds \(copied.debugDescription)")
        }
        // ... and used: `vox forward` to what was copied carries bytes to bob's service and back.
        let forward = try start(vox, ["forward", "--node", "alice", copied, "127.0.0.1:0"],
                                env: voxEnv, until: "vox: forwarding ", product: true)
        let bound = startedLine.split(separator: " ").dropFirst(2).first.map(String.init) ?? ""
        let through = Line(bound)?.roundTrip("THROUGH-THE-COPY\n") ?? ""
        // Stopped now: a forward holds alice attached while it runs (step 12 checks the quit
        // detaches her).
        forward.terminate()
        forward.waitUntilExit()
        XCTAssertEqual(through, "THROUGH-THE-COPY\n",
                       "PRODUCT: a forward to the copied address \(copied), bound at \(bound), must carry bytes to bob's service and back")
        print("[proof] ⌘1 opened mission; Focus Timeline and End showed its newest message; ⌘⇧C copied \(copied)")

        // The services view (⌘⇧S, ADR-014 M-17, #444): bob's web share with its commands, the
        // readable address shown and the canonical one copied; the forward command, copied and
        // run as a person pastes it, reaches bob's service.
        ui.typeKey("s", modifierFlags: [.command, .shift])
        let box = Key.id("service-box-\(cliAddress)")
        present(ui, box, timeout: 30, "the services view must list bob's web share \(cliAddress)")
        let pasted = copiedBy(ui) {
            tap(ui, Key.id("copy-forward-\(cliAddress)"), "Copy on the forward command")
        }
        if pasted != "vox forward \(canonical) 127.0.0.1:0 --node alice" {
            keepTree(ui, "Copy on the forward command copied the wrong thing")
            XCTFail("PRODUCT: Copy on the forward command must carry the canonical address and acting node alice into the other terminal; the pasteboard holds \(pasted.debugDescription)")
        }
        let pastedArgs = pasted.split(separator: " ").dropFirst().map(String.init)
        let pastedForward = try start(vox, pastedArgs, env: voxEnv,
                                      until: "vox: forwarding ", product: true)
        let pastedAt = startedLine.split(separator: " ").dropFirst(2).first.map(String.init) ?? ""
        let pastedThrough = Line(pastedAt)?.roundTrip("PASTED-COMMAND\n") ?? ""
        pastedForward.terminate()
        pastedForward.waitUntilExit()
        XCTAssertEqual(pastedThrough, "PASTED-COMMAND\n",
                       "PRODUCT: the forward command copied from the services view, run, must carry bytes to bob's service and back")
        // One-step sharing (S-4): a service listening on this Mac, picked from the list, is shared
        // in mission with the name suggested, and bob reaches it by his own `vox service list`.
        let mine = try EchoServer(stager)
        let listedHere = Key.id("listening-\(mine.port)")
        present(ui, listedHere, timeout: 30,
                "the services view must list the service listening here on port \(mine.port)")
        tap(ui, listedHere, "the listening service")
        let shareRoom = Key.id("share-room")
        present(ui, shareRoom, timeout: 10, "picking a listening service must offer a room to share it in")
        tap(ui, shareRoom, "the room picker")
        tap(ui, Key.menuItem("mission"), "mission in the room picker", premise: inRoom(vox, voxEnv, "mission"))
        words(ui, Key.id("share-can"), timeout: 10,
              "before sharing, the view must say bob, whom alice trusts, can reach it",
              until: { $0.contains("bob") })
        tap(ui, Key.id("share-submit"), "Share")
        let sharedName = Key.idPrefix("service-mine-")
        present(ui, sharedName, timeout: 30, "the share made in one step must be under YOUR SHARES")
        var bobSees = ""
        let bobUntil = Date().addingTimeInterval(60)
        while Date() < bobUntil && bobSees.isEmpty {
            let theirs = run(vox, ["service", "list", "--node", "bob", "--json", room], env: voxEnv).out
            let json = (try? JSONSerialization.jsonObject(with: Data(theirs.utf8))) as? [String: Any]
            bobSees = (json?["shared"] as? [[String: Any]] ?? []).first {
                ($0["by"] as? String) != "you" && ($0["readable"] as? String)?.hasPrefix("web.") != true
            }?["address"] as? String ?? ""
            if bobSees.isEmpty { Thread.sleep(forTimeInterval: 1) }
        }
        XCTAssertFalse(bobSees.isEmpty, "PRODUCT: bob's `vox service list` never listed the service alice shared in one step")
        let oneStepForward = try start(vox, ["forward", "--node", "bob", bobSees, "127.0.0.1:0"],
                                   env: voxEnv, until: "vox: forwarding ", product: true)
        defer { oneStepForward.terminate(); oneStepForward.waitUntilExit() }
        let bobAt = startedLine.split(separator: " ").dropFirst(2).first.map(String.init) ?? ""
        XCTAssertEqual(Line(bobAt)?.roundTrip("ONE-STEP\n") ?? "", "ONE-STEP\n",
                       "PRODUCT: bob must reach the service alice shared in one step, through \(bobSees)")
        print("[proof] services view: copied \(pasted); shared port \(mine.port) in one step; bob reached it at \(bobSees)")

        // (10) A refused join, newest in the decision record.
        let carolPass = scratch.appendingPathComponent("carol.pass").path
        let wrongPass = scratch.appendingPathComponent("wrong.pass").path
        try stager.write(Data("carol identity\n".utf8), to: carolPass)
        try stager.write(Data("not the room passphrase\n".utf8), to: wrongPass)
        try staged(vox, ["node", "attach", "carol", "--passphrase-file", carolPass], env: voxEnv)
        let refusedJoin = run(vox, ["room", "join", "--node", "carol", "--passphrase-file", wrongPass,
                                    missionLink], env: voxEnv)
        guard refusedJoin.status != 0 else {
            throw Apparatus("carol's join with a wrong passphrase was not refused: \(refusedJoin.out)")
        }
        ui.menuBars.menuBarItems["View"].click()
        tap(ui, Key.menuItem("Decision Record"), "View > Decision Record")
        let topWords = words(ui, Key.id("decision-0"), timeout: 30,
                             "carol's refused join must be at the top of the decision record",
                             until: { $0.hasPrefix("refused: to join a room") }) ?? ""
        present(ui, Key.id("decision-1"), timeout: 5,
                "the decision record must keep the older decisions (the trust changes) below")
        print("[proof] decision record top: \(topWords)")

        // (11) Untrust cuts a live forward into alice's service.
        let aliceEcho = try EchoServer(stager)
        try staged(vox, ["service", "add", "--node", "alice", room, "notes",
                         "127.0.0.1:\(aliceEcho.port)"], env: voxEnv)
        var bobsAddress = ""
        let listUntil = Date().addingTimeInterval(60)
        while Date() < listUntil && bobsAddress.isEmpty {
            let listed = run(vox, ["service", "list", "--node", "bob", room], env: voxEnv).out
            bobsAddress = listed.split(separator: "\n").first { $0.contains("notes.") && $0.contains(" by ") }?
                .split(whereSeparator: \.isWhitespace).first.map(String.init) ?? ""
            if bobsAddress.isEmpty { Thread.sleep(forTimeInterval: 1) }
        }
        guard !bobsAddress.isEmpty else {
            throw Apparatus("bob's `vox service list` never listed alice's notes share")
        }
        let bobForward = try start(vox, ["forward", "--node", "bob", bobsAddress, "127.0.0.1:0"],
                                   env: voxEnv, until: "vox: forwarding ", product: true)
        defer { bobForward.terminate(); bobForward.waitUntilExit() }
        let bobBound = startedLine.split(separator: " ").dropFirst(2).first.map(String.init) ?? ""
        guard let live = Line(bobBound), live.roundTrip("BEFORE-UNTRUST\n") == "BEFORE-UNTRUST\n" else {
            throw Apparatus("bob's forward at \(bobBound) carried nothing before the untrust")
        }
        ui.menuBars.menuBarItems["View"].click()
        tap(ui, Key.menuItem("Keyring"), "View > Keyring")
        tap(ui, Key.id("keyring-remove-bob"), "Remove… on bob", premise: trusted(vox, voxEnv, bobFp, "bob"))
        words(ui, Key.id("keyring-remove-effect"), timeout: 10,
              "removing bob must say what removing does first",
              until: { $0.contains("reads nothing you write from now on") })
        tap(ui, Key.id("keyring-remove-confirm"), "Remove, in its sheet")
        keyringPassphraseIfAsked(ui) { self.locate(ui, Key.id("keyring-row-bob")) == nil }
        XCTAssertTrue(live.cut(within: 30),
                      "PRODUCT: alice untrusted bob in the keyring view; bob's live connection into her service must be cut within 30 s, and it was not")
        print("[proof] untrust cut bob's live forward into alice's notes service")

        // (12) Quit releases this client, independently of remembered node readiness (CW-3).
        handOff(ui, "q")
        XCTAssertTrue(ui.wait(for: .notRunning, timeout: 30), "PRODUCT: ⌘Q did not quit the app")
        let after = try staged(vox, ["node", "list"], env: voxEnv)
        XCTAssertTrue(nodeLine(after, "alice")?.contains("Ready") == true,
                      "PRODUCT: quitting the app must leave remembered alice Ready; \(after)")
        print("[proof] after quit alice remains Ready: \(after)")

        // (13) While the app is closed, the remembered Ready node receives Bob's message.
        // Reopening counts it from the node's read position, without another arriving message.
        try staged(vox, ["trust", "add", "--node", "alice", bobFp, "--name", "bob",
                         "--identity-passphrase-file", alicePass], env: voxEnv)
        try staged(vox, ["room", "post", "--node", "bob", "--to", aliceFp, room, "WHILE-APP-CLOSED"],
                   env: bobSession)
        var held = ""
        let heldUntil = Date().addingTimeInterval(60)
        while Date() < heldUntil && !held.contains("WHILE-APP-CLOSED") {
            held = run(vox, ["room", "read", "--node", "alice", room], env: voxEnv).out
            if !held.contains("WHILE-APP-CLOSED") { Thread.sleep(forTimeInterval: 0.5) }
        }
        guard held.contains("WHILE-APP-CLOSED") else {
            throw Apparatus("alice's node never held bob's WHILE-APP-CLOSED in 60 s: \(held)")
        }
        try launchVox(ui, appPath, env: ui.launchEnvironment, scratch: scratchPath)
        let reopened = words(ui, Key.id("room-mission"), timeout: 30,
                             "bob's message to alice came while the app was closed; opened again, the app must count it from what her node recorded as read: mission's row needs her",
                             until: { $0.contains("needs you") }) ?? ""
        print("[proof] opened again: \(reopened)")

        // (14) The keyboard. Bob posts KEYS-A and KEYS-B, then shares a file to alice, which her
        // node pulls: the newest row of mission is the file's.
        try staged(vox, ["room", "post", "--node", "bob", room, "KEYS-A"], env: bobSession)
        try staged(vox, ["room", "post", "--node", "bob", room, "KEYS-B"], env: bobSession)
        let keysFile = scratch.appendingPathComponent("for-keys.txt")
        try stager.write(Data("opened from the keyboard\n".utf8), to: keysFile.path)
        try staged(vox, ["share", "--node", "bob", room, keysFile.path, "--to", aliceFp,
                         "-m", "KEYS-FILE"], env: bobSession)
        tap(ui, Key.id("room-mission"), "mission in the sidebar", premise: inRoom(vox, voxEnv, "mission"))
        // Premise: alice's node pulled it (the row offers Quick Look only then).
        let lookButton = Key.id("quick-look-for-keys.txt")
        present(ui, lookButton, timeout: 120,
                "the file bob shared to alice must be pulled and offer Quick Look in her timeline")
        // Premise: Quick Look, opened with the mouse, shows as one more window, and Escape closes
        // it; else the proof cannot tell it from the keyboard.
        let windowsBefore = ui.windows.count
        tap(ui, lookButton, "Quick Look on for-keys.txt")
        func lookOpened() -> Bool {
            let end = Date().addingTimeInterval(10)
            while Date() < end {
                if ui.windows.count > windowsBefore { return true }
                Thread.sleep(forTimeInterval: 0.2)
            }
            return false
        }
        func lookClosed() -> Bool {
            ui.typeKey(.escape, modifierFlags: [])
            let end = Date().addingTimeInterval(10)
            while Date() < end {
                if ui.windows.count == windowsBefore { return true }
                Thread.sleep(forTimeInterval: 0.2)
            }
            return false
        }
        guard lookOpened(), lookClosed() else {
            keepTree(ui, "Quick Look by mouse was not seen to open and close")
            throw Apparatus("Quick Look, opened with the mouse on for-keys.txt, did not show as one more window that Escape closes (\(windowsBefore) windows before, \(ui.windows.count) now), so the keyboard's cannot be told")
        }
        // ⌃⌘T: the keyboard on the timeline, the newest row (the file's) selected.
        ui.typeKey("t", modifierFlags: [.command, .control])
        ui.typeKey(" ", modifierFlags: [])
        if !lookOpened() {
            keepTree(ui, "Space opened nothing")
            XCTFail("PRODUCT: View > Focus Timeline, then Space, must open the selected row's pulled file, for-keys.txt, in Quick Look; no window opened")
        } else if !lookClosed() {
            // The mouse's preview closed on Escape above, so this one is the product's.
            keepTree(ui, "Quick Look opened by Space stayed open")
            XCTFail("PRODUCT: Escape must close the Quick Look that Space opened from the timeline; it stayed open, so the keyboard is trapped")
            return
        }
        ui.typeKey(.return, modifierFlags: [])
        if !lookOpened() {
            keepTree(ui, "Return opened nothing")
            XCTFail("PRODUCT: Return on the selected row, whose file alice pulled, must open its first action, Quick Look; no window opened")
        } else if !lookClosed() {
            // The mouse's preview closed on Escape above, so this one is the product's.
            keepTree(ui, "Quick Look opened by Return stayed open")
            XCTFail("PRODUCT: Escape must close the Quick Look that Return opened from the timeline; it stayed open, so the keyboard is trapped")
            return
        }
        // ↑ to KEYS-B, ↑ to KEYS-A, ↓ back to KEYS-B: each said by Reply in Thread.
        for (key, want) in [(XCUIKeyboardKey.upArrow, "KEYS-B"), (.upArrow, "KEYS-A"),
                            (.downArrow, "KEYS-B")] {
            ui.typeKey(key, modifierFlags: [])
            ui.typeKey("r", modifierFlags: .command)
            present(ui, Key.showing("Replying to bob: \(want)"), timeout: 10,
                    "\(key == .upArrow ? "↑" : "↓") on the timeline must select \(want), which ⌘R then replies to")
            // Back to the timeline for the next key: ⌘R leaves the keyboard where it was.
            ui.typeKey("t", modifierFlags: [.command, .control])
        }
        // Tab from the timeline reaches the composer. Premise: XCTest reads the composer's
        // keyboard focus (clicked, it has it).
        let compose = Key.id("compose")
        tap(ui, compose, "the composer")
        guard el(ui, compose).value(forKey: "hasKeyboardFocus") as? Bool == true else {
            throw Apparatus("XCTest reads no keyboard focus on the composer after clicking it")
        }
        ui.typeKey("t", modifierFlags: [.command, .control])
        guard let stillComposing = el(ui, compose).value(forKey: "hasKeyboardFocus") as? Bool else {
            throw Apparatus("XCTest cannot read composer focus after Focus Timeline")
        }
        if stillComposing {
            keepTree(ui, "Focus Timeline did not move focus off the composer")
            XCTFail("PRODUCT: Focus Timeline must move keyboard focus off the composer before Tab")
            return
        }
        // Full Keyboard Access visits the roster, Session tabs and file actions too. Bound the
        // walk by the window's actual elements, not a fixed number of controls in an older room.
        let tabLimit = ui.windows.firstMatch.descendants(matching: .any).count
        guard tabLimit > 0 else { throw Apparatus("XCTest found no window elements for Tab traversal") }
        var tabs = 0
        var reachedComposer = false
        repeat {
            ui.typeKey(.tab, modifierFlags: [])
            tabs += 1
            guard let focused = el(ui, compose).value(forKey: "hasKeyboardFocus") as? Bool else {
                throw Apparatus("XCTest cannot read composer focus after \(tabs) Tabs")
            }
            reachedComposer = focused
        } while !reachedComposer && tabs < tabLimit
        guard reachedComposer else {
            keepTree(ui, "Tab did not reach the composer")
            XCTFail("PRODUCT: Tab from the timeline must reach the composer; after \(tabs) Tabs it has no keyboard focus")
            return
        }
        print("[proof] keyboard: Space and Return opened Quick Look; ↑ ↑ ↓ selected KEYS-B, KEYS-A, KEYS-B; Tab reached the composer in \(tabs)")
        }

        // (15) Who trusts whom, from a member (ADR-028 K-5, K-7, R-5, R-6, E-4; D4, D10, D17).
        // Dave is remote and unpaired: the local automatic trust policy cannot pretrust him.
        // Bob trusts him before he joins, so Bob's grant is on mission's log once he is in.
        let daveRoot = scratch.appendingPathComponent("dave-host")
        let daveHome = daveRoot.appendingPathComponent("home").path
        let daveKeychain = daveRoot.appendingPathComponent("identity.keychain-db").path
        let madeDaveHome = stager.run(["/bin/mkdir", "-p", daveHome], env: [:])
        let madeDaveKeychain = stager.run(["/usr/bin/security", "create-keychain", "-p", "", daveKeychain],
                                         env: ["HOME": daveHome])
        guard madeDaveHome.status == 0, madeDaveKeychain.status == 0 else {
            throw Apparatus("the remote Dave account's private HOME/Keychain could not be staged")
        }
        let daveEnv = ["VOX_DATA_DIR": daveRoot.appendingPathComponent("data").path,
                       "VOX_CONFIG_DIR": daveRoot.appendingPathComponent("config").path,
                       "VOX_PROXY": "127.0.0.1:0", "HOME": daveHome, "VOX_TEST_KEYCHAIN": daveKeychain]
        let daveDaemon = try start(knobs, ["daemon", "--listen", "127.0.0.1:0"], env: daveEnv,
                                   until: "vox daemon: control socket")
        defer { daveDaemon.terminate() }
        let davePass = scratch.appendingPathComponent("dave.pass").path
        try stager.write(Data("dave identity\n".utf8), to: davePass)
        try staged(vox, ["node", "create", "dave"],
                   env: daveEnv.merging(["VOX_IDENTITY_PASSPHRASE": "dave identity"]) { $1 })
        try staged(vox, ["node", "attach", "dave", "--passphrase-file", davePass], env: daveEnv)
        let daveFp = try line(staged(vox, ["id", "--node", "dave"], env: daveEnv)) { $0.count == 52 }
        try stagedTrustChange(vox, ["trust", "add", "--node", "bob", daveFp, "--name", "dave",
                                    "--identity-passphrase-file", bobPass], env: voxEnv)
        // A known-empty remote roster must still report its first real admission.
        tap(ui, Key.id("room-aaa"), "open the room with no remote peers")
        guard words(ui, Key.id("room-tab-members"), timeout: 60,
                    "aaa must publish a known one-member roster", until: { $0 == "1 member" }) != nil else { return }
        try rosterMarker("published-watch", present: false)
        try waitRosterMarker("published-watch")
        let listedRooms = try staged(vox, ["room", "list", "--node", "alice"], env: voxEnv)
        guard let emptyRoom = listedRooms.split(separator: "\n").first(where: { $0.contains(" aaa") })?
            .split(whereSeparator: \.isWhitespace).first.map(String.init) else {
            throw Apparatus("the empty-peer room aaa is missing: \(listedRooms)")
        }
        let emptyRoster = try staged(vox, ["room", "roster", "--node", "alice", emptyRoom], env: voxEnv)
        guard !emptyRoster.contains(daveFp) else { throw Apparatus("Dave was already in aaa: \(emptyRoster)") }
        let emptyLink = try line(staged(vox, ["room", "link", "--node", "alice", emptyRoom], env: voxEnv)) {
            $0.hasPrefix("vox://")
        }
        try staged(vox, ["room", "join", "--node", "dave", "--passphrase-file", roomPass, emptyLink], env: daveEnv)
        guard present(ui, Key.id("join-\(daveFp)"), timeout: 90,
                      "the first peer admitted after a known-empty roster must have a join line") else { return }
        try rosterMarker("published-watch", present: false)
        try waitRosterMarker("published-watch")
        XCTAssertEqual(ui.descendants(matching: .any).matching(identifier: "join-\(daveFp)").count, 1,
                       "PRODUCT: the first genuine admission must remain exactly one line after refresh")

        let rosterBeforeDave = try staged(vox, ["room", "roster", "--node", "alice", room], env: voxEnv)
        guard [bobFp, erinFp, fayFp, replacementFp].allSatisfy({ rosterBeforeDave.contains($0) }) else {
            throw Apparatus("the preexisting mission roster must contain all four remote identities: \(rosterBeforeDave)")
        }
        func noPreexistingJoins() {
            for fingerprint in [bobFp, erinFp, fayFp, replacementFp] {
                XCTAssertNil(locate(ui, Key.id("join-\(fingerprint)")),
                             "PRODUCT: a preexisting member must not acquire a join line on room open: \(fingerprint)")
            }
        }
        // Force the watcher to commit a real populated roster before the held initial read.
        try rosterMarker("published-watch", present: false)
        try rosterMarker("published-initial", present: false)
        try rosterMarker("held-initial", present: false)
        try rosterMarker("released-initial", present: false)
        try rosterMarker("hold-initial", present: true)
        tap(ui, Key.id("room-mission"), "open populated mission with its initial roster held")
        try waitRosterMarker("held-initial")
        try waitRosterMarker("published-watch")
        guard words(ui, Key.id("room-tab-members"), timeout: 30,
                    "the watcher must publish the populated roster",
                    until: { $0.hasSuffix(" members") && !$0.contains("loading") }) != nil else { return }
        noPreexistingJoins()
        try rosterMarker("hold-initial", present: false)
        // The held initial read may complete or be discarded as stale; either way the person
        // must see the room page with its roster and no fabricated joins.
        try waitRosterMarker("released-initial")
        guard present(ui, Key.id("timeline"), timeout: 30, "mission's page must be visible after the held read"),
              words(ui, Key.id("room-tab-members"), timeout: 30,
                    "mission's roster must remain published after the held initial read",
                    until: { $0.hasSuffix(" members") && !$0.contains("loading") }) != nil else { return }
        noPreexistingJoins()
        for _ in 0..<2 {
            try rosterMarker("published-watch", present: false)
            try waitRosterMarker("published-watch")
            noPreexistingJoins()
        }
        // Opposite order: initial roster first, followed by the held watcher.
        tap(ui, Key.id("room-aaa"), "leave mission before the opposite read order")
        try rosterMarker("published-initial", present: false)
        try rosterMarker("held-watch", present: false)
        try rosterMarker("hold-watch", present: true)
        tap(ui, Key.id("room-mission"), "open mission with the watcher held")
        try waitRosterMarker("published-initial")
        try waitRosterMarker("held-watch")
        noPreexistingJoins()
        try rosterMarker("hold-watch", present: false)
        try rosterMarker("published-watch", present: false)
        try waitRosterMarker("published-watch")
        noPreexistingJoins()
        // A held old-room response may not populate the next selected room.
        try rosterMarker("held-watch", present: false)
        try rosterMarker("published-rejected-watch", present: false)
        try rosterMarker("hold-watch", present: true)
        try waitRosterMarker("held-watch")
        tap(ui, Key.id("room-aaa"), "switch rooms while mission's roster is held")
        guard words(ui, Key.id("room-tab-members"), timeout: 60,
                    "aaa must display its own two-member roster", until: { $0 == "2 members" }) != nil else { return }
        try rosterMarker("hold-watch", present: false)
        try waitRosterMarker("published-rejected-watch")
        // The released mission roster must not have replaced aaa's on screen.
        guard words(ui, Key.id("room-tab-members"), timeout: 10,
                    "after the held mission roster is released, aaa must still show its own two members",
                    until: { $0 == "2 members" }) != nil else { return }
        try rosterMarker("published-watch", present: false)
        try waitRosterMarker("published-watch")
        noPreexistingJoins()
        // Replace Alice's saved instance of the same Bob-owned room while an old roster is held.
        try staged(vox, ["room", "create", "--node", "bob", "--passphrase-file", roomPass,
                         "--name", "instance-case"], env: voxEnv)
        let bobRooms = try staged(vox, ["room", "list", "--node", "bob"], env: voxEnv)
        guard let instanceRoom = bobRooms.split(separator: "\n").first(where: { $0.contains(" instance-case") })?
            .split(whereSeparator: \.isWhitespace).first.map(String.init) else {
            throw Apparatus("Bob's instance-case room was not created: \(bobRooms)")
        }
        let instanceLink = try line(staged(vox, ["room", "link", "--node", "bob", instanceRoom], env: voxEnv)) {
            $0.hasPrefix("vox://")
        }
        try staged(vox, ["room", "join", "--node", "alice", "--passphrase-file", roomPass, instanceLink], env: voxEnv)
        guard present(ui, Key.id("room-instance-case"), timeout: 90,
                      "Alice's newly joined instance-case room must appear") else { return }
        guard try openJoinedRoom(ui, "instance-case", id: instanceRoom, vox: vox, env: voxEnv) else { return }
        guard words(ui, Key.id("room-tab-members"), timeout: 60, "the original instance must have both members",
                    until: { $0 == "2 members" }) != nil else { return }
        func savedInstance() throws -> String {
            let json = try staged(vox, ["room", "read", "--node", "alice", instanceRoom,
                                        "--history", "status", "--json"], env: voxEnv)
            guard let data = json.data(using: .utf8),
                  let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let value = object["instance"] as? String, !value.isEmpty else {
                throw Apparatus("the real room history status did not name a saved instance: \(json)")
            }
            return value
        }
        let oldInstance = try savedInstance()
        try rosterMarker("held-watch", present: false)
        try rosterMarker("published-rejected-watch", present: false)
        try rosterMarker("hold-watch", present: true)
        try waitRosterMarker("held-watch")
        try staged(vox, ["room", "leave", "--node", "alice", instanceRoom], env: voxEnv)
        try staged(vox, ["room", "join", "--node", "alice", "--passphrase-file", roomPass, instanceLink], env: voxEnv)
        let replacementInstance = try savedInstance()
        guard oldInstance != replacementInstance else {
            throw Apparatus("leave and rejoin did not replace Alice's saved room instance")
        }
        guard present(ui, Key.id("room-instance-case"), timeout: 90,
                      "the rejoined same-ID room must return to the sidebar") else { return }
        guard try openJoinedRoom(ui, "instance-case", id: instanceRoom, vox: vox, env: voxEnv) else { return }
        try rosterMarker("hold-watch", present: false)
        try waitRosterMarker("published-rejected-watch")
        guard words(ui, Key.id("room-tab-members"), timeout: 60, "the replacement instance must show its roster",
                    until: { $0 == "2 members" }) != nil else { return }
        XCTAssertNil(locate(ui, Key.id("join-\(bobFp)")),
                     "PRODUCT: a held response from the prior saved instance must not fabricate a join")
        // An actual admission after the replacement baseline remains observable once.
        try staged(vox, ["room", "join", "--node", "dave", "--passphrase-file", roomPass, instanceLink], env: daveEnv)
        guard present(ui, Key.id("join-\(daveFp)"), timeout: 90,
                      "an admission after saved-instance replacement must have a join line") else { return }
        for _ in 0..<2 {
            try rosterMarker("published-watch", present: false)
            try waitRosterMarker("published-watch")
            XCTAssertEqual(ui.descendants(matching: .any).matching(identifier: "join-\(daveFp)").count, 1,
                           "PRODUCT: the replacement instance's later admission must appear once")
        }
        // Caption authority is independent of leave/rejoin recovery (FX-54). Use a fresh
        // room Alice has never left; the saved-instance replacement assertions stay above.
        try staged(vox, ["room", "create", "--node", "bob", "--passphrase-file", roomPass,
                         "--name", "drive-caption-case"], env: voxEnv)
        let captionRooms = try staged(vox, ["room", "list", "--node", "bob"], env: voxEnv)
        guard let captionRoom = captionRooms.split(separator: "\n").first(where: { $0.contains(" drive-caption-case") })?
            .split(whereSeparator: \.isWhitespace).first.map(String.init) else {
            throw Apparatus("Bob's drive-caption-case room was not created: \(captionRooms)")
        }
        let captionLink = try line(staged(vox, ["room", "link", "--node", "bob", captionRoom], env: voxEnv)) {
            $0.hasPrefix("vox://")
        }
        try staged(vox, ["room", "join", "--node", "alice", "--passphrase-file", roomPass, captionLink], env: voxEnv)
        guard present(ui, Key.id("room-drive-caption-case"), timeout: 90,
                      "the fresh Drive-caption room must appear") else { return }
        guard try openJoinedRoom(ui, "drive-caption-case", id: captionRoom, vox: vox, env: voxEnv) else { return }
        guard words(ui, Key.id("room-tab-members"), timeout: 60,
                    "the fresh room must establish its two-member baseline",
                    until: { $0 == "2 members" }) != nil else { return }
        try staged(vox, ["room", "join", "--node", "dave", "--passphrase-file", roomPass, captionLink], env: daveEnv)
        let privateCwd = scratch.appendingPathComponent("dave-private-caption-cwd").path
        guard stager.run(["/bin/mkdir", "-p", privateCwd], env: [:]).status == 0 else {
            throw Apparatus("cannot create the private Session cwd")
        }
        let privateSession = "11661166-aaaa-4bbb-8ccc-000000001166"
        let privateInput: [String: Any] = ["session_id": privateSession, "hook_event_name": "UserPromptSubmit",
                                           "cwd": privateCwd, "transcript_path": privateCwd + "/transcript.jsonl",
                                           "prompt": "private caption"]
        let hookInput = String(decoding: try JSONSerialization.data(withJSONObject: privateInput), as: UTF8.self)
        let hookResult = run(vox, ["agent", "hook", "--node", "dave", "--room", captionRoom, "--format", "text"],
                             env: daveEnv.merging(["CLAUDE_CODE_ENTRYPOINT": "cli"]) { $1 }, input: hookInput)
        guard hookResult.status == 0 else { throw Apparatus("Dave's real private Session could not open: \(hookResult.out)") }
        // Registration opens the Session in the background. Observe the one hook's exact
        // opening, not a provisional listing taken before the opening was folded.
        let ownDeadline = Date().addingTimeInterval(30)
        var privateOwn = ""
        var ownOpen = false
        repeat {
            privateOwn = try staged(vox, ["room", "sessions", "--node", "dave", captionRoom, "--json"], env: daveEnv)
            ownOpen = privateOwn.split(separator: "\n").contains { line in
                guard let row = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any] else { return false }
                return row["id"] as? String == privateSession && row["node"] as? String == daveFp
                    && row["open"] as? Bool == true
            }
            if !ownOpen { Thread.sleep(forTimeInterval: 0.5) }
        } while !ownOpen && Date() < ownDeadline
        guard ownOpen else { throw Apparatus("Dave's exact private Session did not open in 30 s: \(privateOwn)") }
        guard present(ui, Key.id("join-\(daveFp)"), timeout: 90,
                      "Dave's admission to the fresh room must have a join caption") else { return }
        for _ in 0..<2 {
            try rosterMarker("published-watch", present: false)
            try waitRosterMarker("published-watch")
            XCTAssertFalse(onScreen(ui).contains(privateCwd),
                           "PRODUCT: a join caption must not reveal a Session cwd without Drive")
        }
        // A leak is decisive even on an incomplete page. Absence is not: the stager also
        // captures the CLI's provisional and fetching notes alongside its JSON rows.
        func completeSessionList(_ listing: String) -> Bool {
            listing.split(separator: "\n").allSatisfy { line in
                guard let row = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any] else { return false }
                return row["id"] is String
            }
        }
        let privacyDeadline = Date().addingTimeInterval(30)
        while true {
            let listing = try staged(vox, ["room", "sessions", "--node", "alice", captionRoom, "--json"], env: voxEnv)
            if listing.contains(privateSession) {
                XCTFail("PRODUCT: Alice must not discover Dave's private Session without Drive")
                return
            }
            if completeSessionList(listing) { break }
            guard Date() < privacyDeadline else {
                throw Apparatus("Alice's Session listing stayed incomplete for 30 s: \(listing)")
            }
            Thread.sleep(forTimeInterval: 0.5)
        }
        let deniedDrive = run(vox, ["room", "session", "--node", "alice", captionRoom, privateSession,
                                   "--say", "MUST-NOT-REACH-DAVE"], env: voxEnv)
        XCTAssertNotEqual(deniedDrive.status, 0, "PRODUCT: Alice must not drive Dave's private Session")
        // The positive control is the same real Session after both grants and Drive; the
        // working directory is current Session state, not evidence of admission-time cwd.
        try stagedTrustChange(vox, ["trust", "add", "--node", "alice", daveFp, "--name", "temp-dave",
                                    "--identity-passphrase-file", alicePass], env: voxEnv)
        try stagedTrustChange(vox, ["trust", "add", "--node", "dave", aliceFp, "--name", "alice",
                                    "--identity-passphrase-file", davePass], env: daveEnv)
        try stagedTrustChange(vox, ["trust", "drive", "--node", "dave", aliceFp,
                                    "--identity-passphrase-file", davePass], env: daveEnv)
        let visibilityDeadline = Date().addingTimeInterval(180)
        var visibleSession = false
        while Date() < visibilityDeadline {
            let result = run(vox, ["room", "sessions", "--node", "alice", captionRoom, "--json"], env: voxEnv)
            if result.status == 0 {
                visibleSession = result.out.split(separator: "\n").contains { line in
                    guard let data = String(line).data(using: .utf8),
                          let row = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { return false }
                    return row["id"] as? String == privateSession && row["node"] as? String == daveFp
                        && row["open"] as? Bool == true && row["can_drive"] as? Bool == true
                }
            }
            if visibleSession { break }
            Thread.sleep(forTimeInterval: 0.5)
        }
        guard visibleSession else {
            throw Apparatus("Alice never observed Dave's driveable Session in the fresh caption room within 180s")
        }
        guard words(ui, Key.id("join-\(daveFp)"), timeout: 90,
                    "current Drive may disclose the currently active Session cwd",
                    until: { $0.hasPrefix("Observed in this room:") && $0.contains("is working in") && $0.contains(privateCwd) }) != nil else { return }
        try rosterMarker("held-caption", present: false)
        try rosterMarker("published-rejected-caption", present: false)
        try rosterMarker("hold-caption", present: true)
        try waitRosterMarker("held-caption")
        try stagedTrustChange(vox, ["trust", "remove", "--node", "dave", aliceFp,
                                    "--identity-passphrase-file", davePass], env: daveEnv)
        try stagedTrustChange(vox, ["trust", "remove", "--node", "alice", daveFp,
                                    "--identity-passphrase-file", alicePass], env: voxEnv)
        // A Session stays listed once its node takes drive back, saying `can_drive: false`
        // (session_projection query, ADR-029 CL-3): withdrawn is no row still driveable.
        func driveCurrent(_ out: String) -> Bool {
            out.split(separator: "\n").contains { line in
                guard let data = String(line).data(using: .utf8),
                      let row = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { return false }
                return row["id"] as? String == privateSession && row["can_drive"] as? Bool != false
            }
        }
        let withdrawnUntil = Date().addingTimeInterval(90)
        var afterWithdrawal = "", withdrawalStatus: Int32 = -1
        while Date() < withdrawnUntil {
            let result = run(vox, ["room", "sessions", "--node", "alice", captionRoom, "--json"], env: voxEnv)
            afterWithdrawal = result.out
            withdrawalStatus = result.status
            if withdrawalStatus == 0 && completeSessionList(afterWithdrawal) && !driveCurrent(afterWithdrawal) { break }
            Thread.sleep(forTimeInterval: 0.5)
        }
        guard withdrawalStatus == 0 && completeSessionList(afterWithdrawal) && !driveCurrent(afterWithdrawal) else {
            throw Apparatus("Alice's listing did not establish Dave's Drive withdrawal: \(afterWithdrawal)")
        }
        tap(ui, Key.id("room-mission"), "switch while the old private caption is held")
        try rosterMarker("hold-caption", present: false)
        try waitRosterMarker("published-rejected-caption")
        XCTAssertFalse(onScreen(ui).contains(privateCwd),
                       "PRODUCT: an old-room caption must not reveal the private Session cwd after switching")
        tap(ui, Key.id("room-mission"), "return to mission before admitting Dave")
        try staged(vox, ["room", "join", "--node", "dave", "--passphrase-file", roomPass, missionLink],
                   env: daveEnv)
        let davePremiseUntil = Date().addingTimeInterval(30)
        var daveOffers = ""
        var aliceTrustBeforeDave = ""
        while Date() < davePremiseUntil {
            aliceTrustBeforeDave = try staged(vox, ["trust", "list", "--node", "alice"], env: voxEnv)
            daveOffers = try staged(vox, ["trust", "offers", "--node", "alice"], env: voxEnv)
            if !aliceTrustBeforeDave.split(separator: "\n").contains(where: { $0.hasPrefix(daveFp + " ") })
                && daveOffers.contains("Name it presents: dave · \(daveFp) (not in keyring)") { break }
            Thread.sleep(forTimeInterval: 0.5)
        }
        guard !aliceTrustBeforeDave.split(separator: "\n").contains(where: { $0.hasPrefix(daveFp + " ") }),
              daveOffers.contains("Name it presents: dave · \(daveFp) (not in keyring)") else {
            throw Apparatus("remote Dave must be genuinely untrusted with authenticated name/full fingerprint before the app claims: trust=\(aliceTrustBeforeDave); offers=\(daveOffers)")
        }
        // (15a, D10) The join is said in mission's timeline with who alice trusts that trusts dave.
        let daveNamed = "\(daveFp.prefix(26)) (not in keyring)"
        let joinSaid = words(ui, Key.id("join-\(daveFp)"), timeout: 90,
                             "dave joined mission while it was on screen; its timeline must say so, and that bob (whom alice trusts) trusts him: \"\(daveNamed) joined. bob trusts it.\"",
                             until: { $0 == "Observed in this room: \(daveNamed) joined. bob trusts it." }) ?? ""
        print("[proof] join: \(joinSaid)")
        for _ in 0..<2 {
            try rosterMarker("published-watch", present: false)
            try waitRosterMarker("published-watch")
            XCTAssertEqual(ui.descendants(matching: .any).matching(identifier: "join-\(daveFp)").count, 1,
                           "PRODUCT: a later admission must appear exactly once after refresh")
            noPreexistingJoins()
        }
        // (15b, D4) Dave trusts alice; she has not trusted him. His row says so, and his card says
        // each direction and trusts him from there; the room's banner naming who does not read
        // her yet is P2's TrustBanner, proved at 5d.
        try stagedTrustChange(vox, ["trust", "add", "--node", "dave", aliceFp, "--name", "alice",
                                    "--identity-passphrase-file", davePass], env: daveEnv)
        let daveRow = Key.id("member-dave · \(daveFp.prefix(12))")
        let rowSaid = words(ui, daveRow, timeout: 60,
                            "dave trusts alice and she has not trusted him: her member pane must say \"not in keyring, room consent observed\"",
                            until: { $0.hasSuffix("not in keyring, room consent observed") }) ?? ""
        tap(ui, Key.id("room-mission"), "mission in the sidebar", premise: inRoom(vox, voxEnv, "mission"))
        tap(ui, daveRow, "dave in the member pane")
        let directions = words(ui, Key.id("card-directions"), timeout: 10,
                               "dave's card must say both directions: he trusts alice, she has not trusted him",
                               until: { $0.contains("Room consent") && $0.contains("haven't granted local node trust") }) ?? ""
        // The card's Copy puts the fingerprint on the pasteboard whole, as `vox trust add` takes
        // it, not the grouped form shown for reading (#662).
        tap(ui, Key.id("card-copy"), "Copy on dave's card")
        let cardCopied = NSPasteboard.general.string(forType: .string) ?? ""
        XCTAssertEqual(cardCopied, daveFp,
                       "PRODUCT: Copy on dave's card must put his fingerprint as `vox trust add` takes it; the pasteboard holds \(cardCopied.debugDescription)")
        // On his card: two groups so far; a wrong third named, with no Remove (he is not in the
        // keyring); the whole of it marked as a match.
        tap(ui, Key.id("card-compare-open"), "Compare… on dave's card")
        let field = Key.id("card-compare")
        type(ui, field, String(daveFp.prefix(8)), "the card's compare field")
        let soFar = words(ui, Key.id("card-compare-said"), timeout: 10,
                          "two groups of dave's fingerprint typed must say \"So far matches 2 of 13 groups.\"",
                          until: { $0 == "So far matches 2 of 13 groups." }) ?? ""
        let third = daveFp.dropFirst(8).prefix(4)
        el(ui, field).typeText(String(third.map { $0 == "a" ? "b" : "a" }))
        let wrong = words(ui, Key.id("card-compare-said"), timeout: 10,
                          "a third group that differs must be named: \"Group 3 does not match: you have …\"",
                          until: { $0.hasPrefix("Group 3 does not match: you have ") && $0.hasSuffix("do not trust it.") }) ?? ""
        XCTAssertNil(locate(ui, Key.id("card-compare-remove")),
                     "PRODUCT: dave is not in alice's keyring, so his compare must offer no Remove")
        el(ui, field).typeKey("a", modifierFlags: .command)
        el(ui, field).typeText(daveFp)
        let whole = words(ui, Key.id("card-compare-said"), timeout: 10,
                          "dave's whole fingerprint typed must be marked as a match of all 13 groups",
                          until: { $0.hasSuffix("all 13 groups.") && $0.hasPrefix("Matches ") }) ?? ""
        print("[proof] compare: card \(soFar) → \(wrong) → \(whole)")
        tap(ui, Key.id("card-trust-open"), "Trust… on dave's card")
        words(ui, Key.id("card-presented-name"), timeout: 90,
              "Dave's card must present his authenticated name beside his fingerprint before trust", until: { $0 == "Name it presents: dave" })
        words(ui, Key.id("card-alias"), timeout: 10,
              "Dave's editable presented-name default must be accepted without typing", until: { $0 == "dave" }, field: true)
        // Trusting gives read, with no drive choice (the decider, v0.4.1): the form says read
        // only and offers no grant to pick.
        words(ui, Key.id("card-trust-effect"), timeout: 10,
              "the card's trust form must say what trusting dave gives: read only",
              until: { $0.contains("With read only, dave sees") })
        XCTAssertNil(locate(ui, Key.id("card-capability")),
                     "PRODUCT: the card's trust form must offer no drive choice (the decider, v0.4.1); it shows a Grants control")
        tap(ui, Key.id("card-trust-confirm"), "Trust")
        keyringPassphraseIfAsked(ui) {
            self.run(vox, ["trust", "list", "--node", "alice"], env: voxEnv).out.contains(daveFp)
        }
        let cardSaid = words(ui, Key.id("card-trust"), timeout: 60,
                             "trusted from his card, dave, who trusts alice, must read \"dave, local trust and room consent observed\"",
                             until: { $0 == "dave, local trust and room consent observed" }) ?? ""
        let ring = run(vox, ["trust", "list", "--node", "alice"], env: voxEnv).out
        XCTAssertTrue(ring.contains(daveFp),
                      "PRODUCT: trusted from his card, dave must be in alice's keyring; `vox trust list` said: \(ring)")
        // Close is the card's cancel action (NodeCard.swift: .keyboardShortcut(.cancelAction)).
        // With this step's unreachable-peer notifications up, XCTest finds no hit point on the
        // drawn, enabled Close; Escape, a person's Close, needs none.
        ui.typeKey(XCUIKeyboardKey.escape.rawValue, modifierFlags: [])
        XCTAssertTrue(el(ui, Key.id("node-card")).waitForNonExistence(timeout: 10),
                      "PRODUCT: Escape, Close's keyboard shortcut, must close dave's card")
        print("[proof] dave's row: \(rowSaid); card: \(directions) → \(cardSaid)")
        // (15f, G2) The keyring's card for dave: each direction, the room it covers, and what
        // removing him would change, behind a disclosure.
        ui.menuBars.menuBarItems["View"].click()
        tap(ui, Key.menuItem("Keyring"), "View > Keyring")
        tap(ui, Key.id("keyring-row-dave"), "dave's keyring entry", premise: trusted(vox, voxEnv, daveFp, "dave"))
        let ringHead = words(ui, Key.id("keyring-card-heading"), timeout: 15,
                             "dave's keyring card must head \"dave ⇄ you\": he trusts alice too",
                             until: { $0 == "dave, room consent observed" }) ?? ""
        let theirs = words(ui, Key.id("keyring-card-theirs"), timeout: 5,
                           "dave's direction must say he trusts alice too",
                           until: { $0.hasPrefix("Reciprocal room consent from dave is observed.") }) ?? ""
        let rooms = words(ui, Key.id("keyring-card-rooms"), timeout: 15,
                          "dave's card must name the room alice shares with him, mission",
                          until: { $0.hasPrefix("Shared rooms: ") && $0.contains("mission") }) ?? ""
        tap(ui, Key.id("keyring-card-removal-open"), "What would removing dave change?")
        let removal = words(ui, Key.id("keyring-card-removal"), timeout: 5,
                            "the disclosure must say what removing dave would change",
                            until: { $0.hasPrefix("Removing dave: it reads nothing you write from now on") }) ?? ""
        tap(ui, Key.id("room-mission"), "mission in the sidebar", premise: inRoom(vox, voxEnv, "mission"))
        print("[proof] keyring card: \(ringHead); \(theirs); \(rooms); \(removal.prefix(40))…")
        // Bob's, dave's, erin's and fay's nodes go away while alice posts WHERE-15; bob's comes
        // back. Room removal below must keep WHERE-15 readable.
        try staged(vox, ["node", "detach", "bob"], env: voxEnv)
        try staged(vox, ["node", "detach", "dave"], env: daveEnv)
        // Erin and Fay are remote members from (5d); stop their nodes on their own account too.
        try staged(vox, ["node", "detach", "erin"], env: trustEnv)
        try staged(vox, ["node", "detach", "fay"], env: trustEnv)
        try staged(vox, ["room", "post", "--node", "alice", room, "WHERE-15"], env: voxEnv)
        try staged(vox, ["node", "attach", "bob", "--passphrase-file", bobPass], env: voxEnv)
        // FX-62: use the native member row, not a CLI removal.
        // The lazy inspector may discard an offscreen action during a scroll. Look up Bob's
        // exact button anew after each step; never ask a discarded row for its next frame.
        let removeBob = Key.id("member-remove-\(bobFp)")
        let memberInspector = el(ui, Key.id("inspector"))
        guard memberInspector.waitForExistence(timeout: 30) else {
            throw Apparatus("cannot stage Bob's removal: no member inspector")
        }
        var reachedBob = false
        for step in 0...20 {
            let viewport = memberInspector.frame
            var delta: CGFloat = -200
            if let button = locate(ui, removeBob), let snapshot = try? button.snapshot(), !snapshot.frame.isEmpty {
                if viewport.contains(snapshot.frame) {
                    reachedBob = true
                    break
                }
                if snapshot.frame.minY < viewport.minY { delta = 200 }
            }
            if step == 20 { break }
            memberInspector.scroll(byDeltaX: 0, deltaY: delta)
        }
        guard present(ui, removeBob, timeout: 30, "the exact member row must offer Remove from Room",
                      premise: member(vox, voxEnv, room, bobFp, "bob")) else { return }
        guard reachedBob else {
            keepTree(ui, "Bob's removal control stayed outside the inspector")
            throw Apparatus("cannot bring Bob's exact removal control into the inspector viewport")
        }
        guard tap(ui, removeBob, "Remove from Room beside bob's exact member row") else { return }
        guard present(ui, Key.showing("Remove this exact fingerprint in mission?"), timeout: 10,
                      "Remove must ask before changing mission") else { return }
        tap(ui, Key.id("room-membership-confirm"), "Confirm removing bob from mission")
        guard words(ui, Key.id("room-membership-result"), timeout: 60,
                    "native removal must report the exact identity and room",
                    until: { $0.contains("Removal of \(bobFp)") && $0.contains("was applied on this node") }) != nil else { return }
        let removalDeadline = Date().addingTimeInterval(30)
        var afterRemoval: (status: Int32, out: String) = (1, "")
        repeat {
            afterRemoval = run(vox, ["room", "roster", "--node", "alice", room], env: voxEnv)
            if afterRemoval.status == 0 && !afterRemoval.out.contains(bobFp) { break }
            Thread.sleep(forTimeInterval: 0.5)
        } while Date() < removalDeadline
        checkNonUI {
            XCTAssertTrue(afterRemoval.status == 0 && !afterRemoval.out.contains(bobFp),
                          "PRODUCT: the native Remove action left bob in mission: \(afterRemoval)")
            let keyring = run(vox, ["trust", "list", "--node", "alice"], env: voxEnv)
            XCTAssertTrue(keyring.status == 0 && keyring.out.contains(bobFp),
                          "PRODUCT: room removal changed global trust: \(keyring)")
            let history = run(vox, ["room", "read", "--node", "alice", room], env: voxEnv)
            XCTAssertTrue(history.status == 0 && history.out.contains("WHERE-15"),
                          "PRODUCT: native room removal hid readable signed history: \(history)")
        }
        print("[proof] FX-62 native: bob's exact member row confirmed room-scoped removal")
        tap(ui, Key.showing("Done"), "Close the membership sheet")
        // CW-4 supersedes Detach: Forget keeps this window alice's and preserves the draft.
        type(ui, Key.id("compose"), "DRAFT-KEPT-FORGET-D17", "draft before Forget")
        ui.menuBars.menuBarItems["Node"].click()
        tap(ui, Key.menuItem("Forget"), "Node > Forget")
        guard present(ui, Key.showing("Node alice is Locked."), timeout: 30,
                      "Forget must leave this window alice's and say Locked") else { return }
        XCTAssertNil(locate(ui, Key.id("node-carol")),
                     "PRODUCT: Forget must not offer a different node for this window")
        XCTAssertNil(locate(ui, Key.id("node-bob")),
                     "PRODUCT: Forget must not offer bob for this window")
        tap(ui, Key.id("attach-again"), "Unlock alice in the same window")
        guard present(ui, Key.id("attach-node-passphrase"), timeout: 20,
                      "Unlock must ask for alice's passphrase in its sheet") else { return }
        type(ui, Key.id("attach-node-passphrase"), "alice identity", "alice's Unlock passphrase")
        tap(ui, Key.id("attach-node"), "Unlock alice")
        guard words(ui, Key.id("attached"), timeout: 60,
                    "Unlock must restore alice Ready in this window",
                    until: { $0 == "node alice, Ready" }) != nil else { return }
        let fp = try staged(vox, ["node", "list"], env: voxEnv)
        XCTAssertTrue(nodeLine(fp, "alice")?.contains("Ready") == true,
                      "PRODUCT: Unlock must restore alice Ready; \(fp)")
        XCTAssertEqual(el(ui, Key.id("compose")).value as? String, "DRAFT-KEPT-FORGET-D17",
                       "PRODUCT: Forget and Unlock must preserve the original draft")
        print("[proof] Forget and Unlock kept the window alice's and preserved its draft")
        handOff(ui, "q")
        _ = ui.wait(for: .notRunning, timeout: 30)
        _ = run(vox, ["node", "detach", "alice"], env: voxEnv)
    }

    /// A CLI join can return before the app even notices observation has stopped. Require
    /// a fresh post in this room's sidebar preview, including on a same-ID rejoin.
    private func openJoinedRoom(_ ui: XCUIApplication, _ name: String, id: String,
                                vox: String, env: [String: String]) throws -> Bool {
        let marker = "JOIN-\(UUID().uuidString.prefix(8))"
        try staged(vox, ["room", "post", "--node", "bob", id, marker], env: env)
        let target = Key.id("room-\(name)")
        let previewBy = Date().addingTimeInterval(60)
        var observed = false
        repeat {
            if let row = locate(ui, target), let snapshot = try? row.snapshot(),
               snapshotShown(snapshot).contains(marker) {
                observed = true
                break
            }
            Thread.sleep(forTimeInterval: 0.25)
        } while Date() < previewBy
        guard observed else {
            keepTree(ui, "\(name) did not show the post made after joining")
            throw Apparatus("cannot stage room actions: the \(name) sidebar preview never showed \(marker)")
        }
        let readyBy = Date().addingTimeInterval(30)
        while locate(ui, Key.id("node-stopped")) != nil && Date() < readyBy {
            Thread.sleep(forTimeInterval: 0.1)
        }
        if let stopped = locate(ui, Key.id("node-stopped")) {
            keepTree(ui, "observation recovery did not finish before opening \(name)")
            let reason = (try? stopped.snapshot()).map(snapshotShown) ?? "notice unavailable"
            throw Apparatus("alice's observation did not recover after joining \(name): \(reason)")
        }
        guard tap(ui, target, "\(name) in the sidebar", premise: inRoom(vox, env, name)) else { return false }
        return words(ui, Key.id("room-tab-name"), timeout: 10,
                     "selecting \(name) must show that room before checking its members or actions",
                     until: { $0 == name }) != nil
    }

    /// (16) What an operation comes to, as a person meets it.
    /// - #608 (D16): New Room with an empty passphrase makes a room with none.
    /// - ADR-033 LY-9: End has its own sheet, explains why alice may not end bob's room,
    ///   and does not offer the destructive action.
    /// - #611 (D19): a rename the node refuses keeps its sheet open and says why.
    /// - #615 (P6): that refusal is the status bar's, not the next Retention sheet's;
    ///   dismissed, it is gone.
    private func outcomes(_ ui: XCUIApplication, vox: String, voxEnv: [String: String],
                          roomPass: String) throws {
        // #608: a room with no passphrase, made by the app.
        ui.typeKey("n", modifierFlags: .command)
        let roomName = Key.id("room-form-name")
        present(ui, roomName, timeout: 10, "⌘N must open the New Room form")
        type(ui, roomName, "open", "the room's name field")
        words(ui, Key.id("room-form-no-passphrase"), timeout: 10,
              "with its passphrase field empty, New Room must say what no passphrase means",
              until: { $0 == "No passphrase: anyone with the link can join." })
        tap(ui, Key.id("room-form-submit"), "Create, the passphrase field left empty")
        var rooms = ""
        let madeUntil = Date().addingTimeInterval(60)
        while Date() < madeUntil && !rooms.contains(" open") {
            rooms = run(vox, ["room", "list", "--node", "alice"], env: voxEnv).out
            if !rooms.contains(" open") { Thread.sleep(forTimeInterval: 0.5) }
        }
        guard rooms.contains(" open") else {
            throw Product("New Room with an empty passphrase field must make a room with none; "
                + "alice's `vox room list` lists no room \"open\": \(rooms)")
        }
        guard words(ui, Key.id("room-tab-name"), timeout: 30,
                    "the app must finish creating and show the new open room",
                    until: { $0 == "open" }) != nil else { return }
        print("[proof] New Room with no passphrase made \"open\"")

        // LY-9: alice may read bob's room, but the End sheet must not offer her its destruction.
        try staged(vox, ["room", "create", "--node", "bob", "--passphrase-file", roomPass,
                         "--name", "bobs"], env: voxEnv)
        let bobsRoom = try line(staged(vox, ["room", "list", "--node", "bob"], env: voxEnv)) {
            $0.contains(" bobs")
        }.split(whereSeparator: \.isWhitespace).first.map(String.init) ?? ""
        let bobsLink = try line(staged(vox, ["room", "link", "--node", "bob", bobsRoom], env: voxEnv)) {
            $0.hasPrefix("vox://")
        }
        try staged(vox, ["room", "join", "--node", "alice", "--passphrase-file", roomPass, bobsLink],
                   env: voxEnv)
        guard try openJoinedRoom(ui, "bobs", id: bobsRoom, vox: vox, env: voxEnv) else { return }
        ui.menuBars.menuBarItems["Room"].click()
        guard tap(ui, Key.menuItem("End for Everyone…"), "Room > End for Everyone…"),
              present(ui, Key.id("end-room-confirm"), timeout: 10, "End must have its own confirmation sheet"),
              let endReason = words(ui, Key.id("end-room-reason"), timeout: 30,
                                    "End must explain why alice cannot end bob's room",
                                    until: { $0.contains("creator") && $0.contains("admin") }) else { return }
        XCTAssertFalse(el(ui, Key.id("end-room-confirm")).isEnabled,
                       "PRODUCT: End must not be offered to alice in bob's room")
        print("[proof] End not offered in bobs, explained in its own sheet: \(endReason)")
        ui.typeKey(.escape, modifierFlags: [])

        // D19/P6: use a real refused operation, not an End action the permission sheet withholds.
        ui.menuBars.menuBarItems["Room"].click()
        guard tap(ui, Key.menuItem("Rename…"), "Room > Rename…") else { return }
        type(ui, Key.id("rename-name"), "not-alices-room", "the refused new room name")
        guard tap(ui, Key.id("rename-submit"), "Rename bob's room"),
              let refusal = words(ui, Key.id("rename-said"), timeout: 30,
                                  "a rename refused by alice's node must keep its sheet open and say why",
                                  until: { $0.contains("creator") || $0.contains("admin") }) else { return }
        XCTAssertNotNil(locate(ui, Key.id("rename-submit")),
                        "PRODUCT: a refused Rename must keep its sheet open")
        print("[proof] Rename refused, said in its sheet: \(refusal)")
        ui.typeKey(.escape, modifierFlags: [])

        let barSays = words(ui, Key.id("status-outcome-refused"), timeout: 10,
                            "the status bar must say Rename was refused, as a refusal",
                            until: { $0.contains("creator") || $0.contains("admin") }) ?? ""
        ui.menuBars.menuBarItems["Room"].click()
        tap(ui, Key.menuItem("Retention…"), "Room > Retention…")
        present(ui, Key.id("retention-effect"), timeout: 10, "Room > Retention… must open its sheet")
        if let shownThere = locateEverywhere(ui, Key.id("retention-said")) {
            keepTree(ui, "the Retention sheet showed another operation's result")
            XCTFail("PRODUCT: the Retention sheet must show only its own result; it shows Rename's: \"\(shown(shownThere))\"")
        }
        ui.typeKey(.escape, modifierFlags: [])
        tap(ui, Key.id("status-dismiss"), "the status bar's dismiss")
        let goneUntil = Date().addingTimeInterval(5)
        while Date() < goneUntil && locate(ui, Key.id("status-outcome-refused")) != nil {
            Thread.sleep(forTimeInterval: 0.25)
        }
        if locate(ui, Key.id("status-outcome-refused")) != nil {
            XCTFail("PRODUCT: dismissed, the status bar's result must go; it still says it")
        }
        print("[proof] status bar said \(barSays) as a refusal; the Retention sheet did not; dismissed, it went")
    }

    /// (16, G3) A service's address in its parts (ADR-017 S-1): bob shares `photos` in mission;
    /// alice's services view shows its readable address with each part labelled, as alice's
    /// `vox service list --json` gives the address, and Copy Address copies its canonical form.
    ///
    /// Mutant: no anatomy under the address (`AddressAnatomy` drawing nothing): red.
    private func addressAnatomy(_ ui: XCUIApplication, vox: String, voxEnv: [String: String],
                                room: String) throws {
        let echo = try EchoServer(stager)
        try staged(vox, ["service", "add", "--node", "bob", room, "photos", "127.0.0.1:\(echo.port)"],
                   env: voxEnv)
        var readable = ""
        var canonical = ""
        let until = Date().addingTimeInterval(60)
        while Date() < until && canonical.isEmpty {
            let listed = run(vox, ["service", "list", "--node", "alice", "--json", room], env: voxEnv).out
            let json = (try? JSONSerialization.jsonObject(with: Data(listed.utf8))) as? [String: Any]
            let photos = (json?["shared"] as? [[String: Any]] ?? []).first {
                ($0["readable"] as? String)?.hasPrefix("photos.") == true
            }
            readable = photos?["readable"] as? String ?? ""
            canonical = photos?["address"] as? String ?? ""
            if canonical.isEmpty { Thread.sleep(forTimeInterval: 1) }
        }
        guard !canonical.isEmpty else {
            throw Apparatus("alice's `vox service list --json` never listed bob's photos share")
        }
        // The parts, from the address `vox` gives: service and room one label each, the node
        // part between them.
        let labels = readable.dropLast(4).split(separator: ".").map(String.init)
        guard readable.hasSuffix(".vox"), labels.count >= 3 else {
            throw Apparatus("alice's `vox service list` gave the address \(readable), not <service>.<node>.<room>.vox")
        }
        let want = "\(labels[0]), service; \(labels.dropFirst().dropLast().joined(separator: ".")), your node alias; "
            + "\(labels[labels.count - 1]), your room alias; vox, Vox address"
        ui.typeKey("s", modifierFlags: [.command, .shift])
        present(ui, Key.id("service-box-\(readable)"), timeout: 30,
                "the services view must list bob's photos share \(readable)")
        let said = words(ui, Key.id("service-anatomy-\(readable)"), timeout: 10,
                         "the services view must show \(readable) in its parts, each labelled: \(want)",
                         until: { $0 == want }) ?? ""
        let pasted = copiedBy(ui) {
            tap(ui, Key.id("copy-address-\(readable)"), "Copy Address on bob's photos share")
        }
        if pasted != canonical {
            XCTFail("PRODUCT: Copy Address must copy the whole address, canonical (\(canonical)); the pasteboard holds \(pasted.debugDescription)")
        }
        print("[proof] G3: \(readable) shown as \(said); Copy Address copied \(pasted)")
    }

    /// Step 17 (#636): a message's tags under its row, and the room header's filter by tag.
    private func tagThread(_ ui: XCUIApplication, vox: String, voxEnv: [String: String],
                           room: String) throws {
        try staged(vox, ["room", "post", "--node", "bob", room, "PLAIN-636"], env: voxEnv)
        try staged(vox, ["room", "post", "--node", "bob", room, "--task", "#636", "TAGGED-636"],
                   env: voxEnv)
        var tagged: (id: String, millis: UInt64)?
        var untagged: (id: String, millis: UInt64)?
        let until = Date().addingTimeInterval(60)
        while (tagged == nil || untagged == nil) && Date() < until {
            tagged = posted(vox, voxEnv, room, "TAGGED-636")
            untagged = posted(vox, voxEnv, room, "PLAIN-636")
            if tagged == nil || untagged == nil { Thread.sleep(forTimeInterval: 0.5) }
        }
        guard let tagged, let untagged else {
            throw Apparatus("alice's `vox room read --json` never showed both of bob's PLAIN-636 and TAGGED-636 in 60 s")
        }
        let tags = run(vox, ["room", "read", "--node", "alice", "--json", "--tag", "task:#636", room],
                       env: voxEnv).out
        guard tags.contains(tagged.id), !tags.contains(untagged.id) else {
            throw Apparatus("alice's node does not hold TAGGED-636 alone under task:#636 (`vox room read --tag`): \(tags)")
        }
        tap(ui, Key.id("room-mission"), "mission in the sidebar", premise: inRoom(vox, voxEnv, "mission"))
        present(ui, Key.id("tag-\(tagged.id)-task:#636"), timeout: 30,
                "bob's TAGGED-636 must show its tag, task:#636, under it")
        present(ui, Key.id("time-\(untagged.id)"), timeout: 10,
                "bob's PLAIN-636 must be in the room's timeline before any filter")
        tap(ui, Key.id("room-tag-filter"), "the room header's tag filter")
        tap(ui, Key.menuItem("task:#636"), "task:#636 in the tag filter")
        present(ui, Key.id("time-\(tagged.id)"), timeout: 10,
                "filtered by task:#636, the room must show TAGGED-636")
        missingWithin(ui, Key.id("time-\(untagged.id)"), 10,
                      "filtered by task:#636, the room must not show the untagged PLAIN-636")
        tap(ui, Key.id("room-tag-filter"), "the room header's tag filter")
        tap(ui, Key.menuItem("All messages"), "All messages in the tag filter")
        present(ui, Key.id("time-\(untagged.id)"), timeout: 10,
                "All messages must show the untagged PLAIN-636 again")
        print("[proof] tags: TAGGED-636 shows task:#636; the filter shows it alone; All messages brings PLAIN-636 back")
    }

    // ---- every check on the window proves its own query first --------------------------------
    //
    // A red must say whose it is (ADR-018): one that cannot tell a broken app from a broken proof
    // is no proof. So before any check on what the window shows, the query is shown to work: Vox
    // is in front and XCTest reads words in its window, else the red is APPARATUS. Then a red is
    // PRODUCT and quotes what the app did show. A SwiftUI Text's words are its accessibility
    // value, not its label (the read-by line, the keyring's effect sentences, a message's text):
    // `shown` reads the label, else the value.

    /// The premise: Vox in front, with words XCTest reads in what it shows. APPARATUS otherwise.
    private func windowReadable(_ ui: XCUIApplication, file: StaticString = #filePath,
                                line: UInt = #line) -> Bool {
        if ui.state != .runningForeground { _ = bringBack(ui) }
        guard ui.state == .runningForeground else {
            XCTFail("APPARATUS: Vox is not in front (state \(ui.state.rawValue)), so what it shows cannot be checked",
                    file: file, line: line)
            return false
        }
        // Read actual words rather than assuming the first AX text is nonempty: a window
        // with a content tab row may retain an empty native navigation-title text element.
        let window = ui.windows.firstMatch
        guard window.waitForExistence(timeout: 5),
              window.staticTexts.allElementsBoundByIndex.compactMap({ try? $0.snapshot() })
                .contains(where: { !snapshotShown($0).isEmpty }) else {
            XCTFail("APPARATUS: XCTest reads no words in what Vox shows, so nothing in it can be checked",
                    file: file, line: line)
            return false
        }
        return true
    }

    /// Everything the app can show a person: its windows (with their sheets and popovers), its
    /// dialogs (the file panel), and its open menus. Never the Touch Bar, which mirrors controls.
    private func containers(_ ui: XCUIApplication) -> [XCUIElementQuery] {
        [ui.windows, ui.dialogs, ui.sheets, ui.popovers, ui.menus]
    }

    /// The words in everything the app shows, each text's identifier with them: what a PRODUCT
    /// red quotes.
    private func onScreen(_ ui: XCUIApplication) -> String {
        containers(ui).flatMap { $0.staticTexts.allElementsBoundByIndex.prefix(120) }
        .compactMap { try? $0.snapshot() }.map { snapshot -> String in
            let words = snapshotShown(snapshot)
            return snapshot.identifier.isEmpty || words.isEmpty ? words : "\(snapshot.identifier): \(words)"
        }
        .filter { !$0.isEmpty }.joined(separator: " | ")
    }

    /// Where `key` is now, looked for while waiting: the windows (with their sheets and
    /// popovers) and the dialogs, two queries a turn. A menu item, in the menus.
    private func locate(_ ui: XCUIApplication, _ key: Key) -> XCUIElement? {
        let quick: [XCUIElementQuery]
        if case .menuItem = key { quick = [ui.menus] } else { quick = [ui.windows, ui.dialogs] }
        for container in quick {
            if let found = find(key, in: container) { return found }
        }
        return nil
    }

    /// `key` as one of `container`'s elements themselves, else among their descendants.
    private func find(_ key: Key, in container: XCUIElementQuery) -> XCUIElement? {
        if case .menuItem = key,
           let visible = key.query(in: container).allElementsBoundByIndex.first(where: { $0.exists && $0.isHittable }) {
            return visible
        }
        if let own = key.selves(in: container)?.firstMatch, own.exists { return own }
        let found = key.query(in: container).firstMatch
        return found.exists ? found : nil
    }

    /// Where `key` is, searched in every container the app can show: before any verdict that it
    /// is missing.
    private func locateEverywhere(_ ui: XCUIApplication, _ key: Key) -> XCUIElement? {
        for container in key.containers(ui, all: containers(ui)) {
            if let found = find(key, in: container) { return found }
        }
        if case .showing = key {
            // XCTest can omit a SwiftUI timeline row from its window-scoped query while its
            // application query finds the very same row inside that window. The failing
            // screen and the element's recorded window ancestry establish this (#684).
            // Accept only text drawn within a real window, never a zero-area Touch Bar match.
            let windows = ui.windows.allElementsBoundByIndex.map(\.frame).filter { !$0.isEmpty }
            for found in key.query(in: ui.descendants(matching: .any)).allElementsBoundByIndex {
                let frame = found.frame
                if !frame.isEmpty, windows.contains(where: { $0.contains(frame) }) { return found }
            }
        }
        return nil
    }

    /// The pids of the processes named `name`, by the stager (outside the runner's sandbox).
    private func pids(_ name: String) -> Set<Int32> {
        Set(stager.run(["/usr/bin/pgrep", "-x", name], env: [:]).out
            .split(whereSeparator: \.isNewline).compactMap { Int32($0) })
    }

    /// The running Vox Proof apps (bundle id us.vox.app.proof), by pid: the person's own Vox
    /// (us.vox.app), also named Vox, is never counted.
    private func proofApps() -> Set<Int32> {
        Set(NSRunningApplication.runningApplications(withBundleIdentifier: proofAppID)
            .filter { !$0.isTerminated }.map(\.processIdentifier))
    }

    /// The executable `pid` runs, by proc_pidpath (ps names a process by its argv), symlinks
    /// resolved ("" when it has ended).
    private func executable(_ pid: Int32) -> String {
        let path = stager.run(["/usr/bin/python3", "-c",
            "import ctypes, sys; b = ctypes.create_string_buffer(4096); n = ctypes.CDLL('/usr/lib/libproc.dylib').proc_pidpath(\(pid), b, 4096); print(b.value.decode() if n > 0 else '')"],
            env: [:]).out.trimmingCharacters(in: .whitespacesAndNewlines)
        return path.isEmpty ? "" : URL(fileURLWithPath: path).resolvingSymlinksInPath().path
    }

    private func resolved(_ path: String) -> String {
        URL(fileURLWithPath: path).resolvingSymlinksInPath().path
    }

    /// Each Vox.app this case started, quit at its end however it ends.
    private var launched: [XCUIApplication] = []

    /// The app the proof drives: this build's own Vox.app, by its path (app-proofs.sh refuses any
    /// other: XCTest launches another bundle without the environment).
    private func voxApp(_ appPath: String) -> XCUIApplication {
        XCUIApplication(url: URL(fileURLWithPath: appPath))
    }

    /// Start Vox.app on this run's scratch profile and show, before any step, that it is on it;
    /// else stop (fail closed). XCTest once launched a bundle other than this build's without its
    /// environment, and the app opened the account's real data root (read-only); app-proofs.sh now
    /// refuses such a bundle, and this guard stops any launch that still lands there.
    ///
    /// Before: no Vox.app runs, so the proof cannot drive another. After: exactly one Vox runs,
    /// this app's executable; and within 30 s the app shows this run's scratch path or a node
    /// staged only here, or asks the first-run question the account's own config has answered.
    /// The account's data root shown, or none of these, stops the case.
    private func launchVox(_ ui: XCUIApplication, _ appPath: String, env: [String: String],
                           scratch: String, computerFingerprint: String? = nil,
                           nodeFingerprint: (name: String, fingerprint: String)? = nil) throws {
        try scratchOnly(env, under: scratch)
        let appExe = resolved(appPath + "/Contents/MacOS/Vox")
        if let running = proofApps().first {
            throw Apparatus("refusing to start Vox Proof: one already runs (pid \(running), \(executable(running))), and the proof could drive it")
        }
        ui.launch()
        launched.append(ui)
        let running = proofApps()
        guard running.count == 1, let pid = running.first, executable(pid) == appExe else {
            throw Apparatus("after starting Vox Proof, the \(proofAppID) processes are \(running.map { "\($0) \(executable($0))" }), not one of \(appExe)")
        }
        // Diagnose a missed long-path control socket without emitting the process's
        // other environment values. XCTest and the unsandboxed stager may use
        // different temporary directories, which would change its fallback address.
        let temporary = stager.run(["/usr/bin/python3", "-c",
            "import re, subprocess, tempfile; s = subprocess.check_output(['/bin/ps', 'e', '-p', '\(pid)', '-o', 'command='], text=True); m = re.search(r'(?:^| )TMPDIR=([^ ]+)', s); print('app TMPDIR=' + (m.group(1).strip() if m else '<unset>')); print('stager temporary=' + tempfile.gettempdir())"], env: [:])
        print("[guard diagnostic] \(temporary.out.trimmingCharacters(in: .whitespacesAndNewlines))")
        // Keep the guest's actual screen even when accessibility cannot produce a snapshot.
        // This is a diagnostic artifact, never a product verdict or a new gate.
        let screen = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
        screen.name = "Screen after launching Vox Proof"
        screen.lifetime = .keepAlways
        add(screen)
        // The profile, positively, before any step. The account's own config has answered the
        // first-run question (checked here, by the stager), so an app asking it is not reading
        // the account's config: the launch environment, which comes whole or not at all, reached it.
        let accountAnswered = stager.run(["/usr/bin/python3", "-c",
            "import os, pwd, sys; sys.exit(0 if os.path.isfile(os.path.join(pwd.getpwuid(os.getuid()).pw_dir, 'Library/Application Support/vox/app/login-item')) else 1)"],
            env: [:]).status == 0
        let realRoot = Key.showing("Library/Application Support/vox")
        let scratchSigns: [Key] = [Key.showing(resolved(scratch)), Key.showing(scratch),
                                   Key.id("node-alice"), Key.showing("node alice"), Key.showing("alice")]
        // Zero-node accounts have no node/path clue in Welcome. Open only the read-only
        // account view: no invitation, approval or other pairing action precedes verification.
        if computerFingerprint != nil { ui.typeKey(",", modifierFlags: .command) }
        var openedComputerView = false
        let until = Date().addingTimeInterval(30)
        while Date() < until {
            if let real = locate(ui, realRoot) {
                let said = shown(real)
                keepTree(ui, "Vox.app showed the account's data root")
                ui.terminate()
                throw Apparatus("Vox.app is on the account's real profile, not this run's scratch one: it shows \(said); stopped before any step")
            }
            if let fingerprint = computerFingerprint {
                if !openedComputerView, let button = locate(ui, Key.id("settings-add-computer")), button.isHittable {
                    button.click()
                    openedComputerView = true
                }
                let sheet = ui.descendants(matching: .any).matching(identifier: "computer-trust-sheet").firstMatch
                let identity = sheet.descendants(matching: .staticText)
                    .matching(NSPredicate(format: "label == %@ OR CAST(value, 'NSString') == %@", fingerprint, fingerprint)).firstMatch
                if sheet.exists, identity.exists {
                    print("[guard] Vox.app (pid \(pid)) shows this scratch account's exact public computer fingerprint: \(fingerprint)")
                    return
                }
                Thread.sleep(forTimeInterval: 0.5)
                continue
            }
            if let expected = nodeFingerprint {
                let identity = ui.windows.staticTexts.matching(identifier: "node-fingerprint-" + expected.name).firstMatch
                if identity.exists, shown(identity).filter({ !$0.isWhitespace }) == expected.fingerprint {
                    print("[guard] Vox.app (pid \(pid)) shows this scratch account's exact public node fingerprint: \(expected.fingerprint)")
                    return
                }
                Thread.sleep(forTimeInterval: 0.5)
                continue
            }
            if let sign = scratchSigns.first(where: { locate(ui, $0) != nil }) {
                print("[guard] Vox.app (pid \(pid)) is on this run's scratch profile: it shows \(sign)")
                return
            }
            if accountAnswered, locate(ui, Key.id("login-item-why")) != nil {
                print("[guard] Vox.app (pid \(pid)) asks the first-run question, which the account's own config has answered: it reads this run's config")
                return
            }
            Thread.sleep(forTimeInterval: 0.5)
        }
        keepTree(ui, "Vox.app could not be shown on the scratch profile")
        // Report the staging fault before teardown attempts to terminate a possibly stalled app.
        let missingClue = computerFingerprint.map { "the read-only Add Computer view did not show the required scratch computer fingerprint \($0)" }
            ?? "no scratch path, no node staged here, nor a first-run question the account has answered"
        throw Apparatus("Vox.app could not be shown to be on this run's scratch profile within 30 s (\(missingClue)); stopped before any pairing or other product step")
    }

    /// The proof hides (⌘H) or quits (⌘Q) Vox itself: what takes the foreground next is handed
    /// it, so it is not counted as lost, until Vox is active again.
    private func handOff(_ ui: XCUIApplication, _ key: String) {
        handedOff = true
        ui.typeKey(key, modifierFlags: .command)
    }

    /// Whether a menu other than the menu bar's is open: the menu bar's own menus have no size
    /// until opened.
    private func menuOpen(_ ui: XCUIApplication) -> Bool {
        ui.menus.allElementsBoundByIndex.contains { $0.frame.width > 0 && $0.frame.height > 0 }
    }

    /// The app's whole accessibility tree, attached to the result, so a red carries its own
    /// evidence.
    private func keepTree(_ ui: XCUIApplication, _ why: String) {
        let tree = XCTAttachment(string: ui.debugDescription)
        tree.name = "Vox's UI tree when \(why)"
        tree.lifetime = .keepAlways
        add(tree)
        let screen = XCTAttachment(screenshot: ui.screenshot())
        screen.name = "Vox's screen when \(why)"
        screen.lifetime = .keepAlways
        add(screen)
    }

    /// The element `key` names, where it is now (else a query that finds nothing): for reading
    /// its value or whether it is there.
    private func el(_ ui: XCUIApplication, _ key: Key) -> XCUIElement {
        locate(ui, key) ?? key.query(in: ui.windows).firstMatch
    }

    /// `key` shown within `timeout`, the premise holding. Not shown: PRODUCT only once every
    /// container the app can show was searched, quoting what they show; found only outside them
    /// (the Touch Bar), APPARATUS.
    @discardableResult
    private func present(_ ui: XCUIApplication, _ key: Key, timeout: TimeInterval, _ product: String,
                         premise: Premise? = nil,
                         file: StaticString = #filePath, line: UInt = #line) -> Bool {
        guard windowReadable(ui, file: file, line: line) else { return false }
        let end = Date().addingTimeInterval(timeout)
        repeat {
            if locate(ui, key) != nil { return true }
            Thread.sleep(forTimeInterval: 0.25)
        } while Date() < end
        if locateEverywhere(ui, key) != nil { return true }
        missing(ui, key, product, premise: premise, file: file, line: line)
        return false
    }

    /// The red for `key` not shown: APPARATUS when the app has it only outside what it shows a
    /// person, or when `premise` (what the daemon holds that it is drawn from) does not hold;
    /// PRODUCT otherwise, quoting everything shown and what the daemon said.
    private func missing(_ ui: XCUIApplication, _ key: Key, _ product: String, premise: Premise? = nil,
                         sibling: Key? = nil,
                         file: StaticString, line: UInt) {
        keepTree(ui, "\(key) was not shown")
        // Startup failure has its own screen, before the normal status field exists.
        // Reading that screen is a product refusal, not evidence that AX search failed.
        if let failure = locateEverywhere(ui, Key.id("start-failure")),
           let details = locateEverywhere(ui, Key.id("said")) {
            XCTFail("PRODUCT: \(product); Vox instead shows \(shown(failure)) — \(shown(details))",
                    file: file, line: line)
            return
        }
        // Premise: the same search finds a known sibling of the same kind; if not, the search is
        // what failed, not the app.
        let knownSibling = sibling ?? key.sibling
        if locateEverywhere(ui, knownSibling) == nil {
            XCTFail("APPARATUS: \(key) not found, and the same search finds not even \(knownSibling), the known sibling for this phase: the search, not the app, is at fault",
                    file: file, line: line)
            return
        }
        let anywhere = key.query(in: ui.descendants(matching: .any)).firstMatch
        if anywhere.exists {
            let found = XCTAttachment(string: anywhere.debugDescription)
            found.name = "The matching element outside the searched containers"
            found.lifetime = .keepAlways
            add(found)
            XCTFail("APPARATUS: \(key) is in the app only outside its windows, dialogs, sheets, popovers and menus (\(anywhere.elementType.rawValue)); the proof's search missed it",
                    file: file, line: line)
            return
        }
        // A menu item is shown only in an open menu: none open, the click that was to open it
        // reached nothing (the menu never opened), which the app's words cannot settle.
        if case .menuItem = key, !menuOpen(ui) {
            XCTFail("APPARATUS: \(key) is not shown because no menu is open: the click that was to open its menu opened nothing",
                    file: file, line: line)
            return
        }
        var held = ""
        if let premise {
            let (holds, said) = premise.read()
            guard holds else {
                XCTFail("APPARATUS (staging not achieved): \(key) is not shown, and the daemon says \(premise.what) does not hold: \(said)",
                        file: file, line: line)
                return
            }
            held = "; \(premise.what), as the daemon says: \(said)"
        }
        XCTFail("PRODUCT: \(product)\(held); \(key) is in none of the app's windows, dialogs, sheets, popovers or menus, which show: \(onScreen(ui))",
                file: file, line: line)
    }

    /// `key`'s words once `holds` is true of them, within `timeout`, the premise holding: PRODUCT
    /// quoting them when it never is; `missing` when it never shows; APPARATUS when it shows and
    /// XCTest reads neither its label nor its value. A `field` is read by what is typed in it
    /// (`typed`), and an empty one is read as empty.
    @discardableResult
    /// Whether half or more of `key`'s element lies inside the timeline's frame: what the app
    /// counts as seen (R-6), so the proof and the app agree on "on screen".
    private func halfInTimeline(_ ui: XCUIApplication, _ key: Key) -> Bool {
        let row = el(ui, key)
        let timeline = el(ui, Key.id("timeline"))
        guard row.exists, timeline.exists else { return false }
        let shown = row.frame.intersection(timeline.frame)
        return !shown.isNull && shown.height * 2 >= row.frame.height
    }

    private func words(_ ui: XCUIApplication, _ key: Key, timeout: TimeInterval, _ product: String,
                       until holds: (String) -> Bool = { _ in true }, field: Bool = false,
                       sibling: Key? = nil, premise: Premise? = nil,
                       file: StaticString = #filePath, line: UInt = #line) -> String? {
        // One immutable snapshot per read: a live query can disappear between `exists` and
        // `label` (the trust banner does when trust becomes mutual). Poll only snapshots that
        // resolve; at the deadline, missing and snapshot failures still get attributed below.
        let read: (XCUIElementSnapshot) -> String = {
            field ? (($0.value as? String) ?? "") : snapshotShown($0)
        }
        guard windowReadable(ui, file: file, line: line) else { return nil }
        let end = Date().addingTimeInterval(timeout)
        var last = ""
        repeat {
            if let e = locate(ui, key), let snapshot = try? e.snapshot() {
                last = read(snapshot)
                if last.count == xctestStringCap, case let .id(identifier) = key,
                   let whole = try? systemAccessibilityText(identifier) {
                    last = whole
                }
                if (field || !last.isEmpty) && holds(last) { return last }
            }
            Thread.sleep(forTimeInterval: 0.25)
        } while Date() < end
        guard let e = locateEverywhere(ui, key) else {
            missing(ui, key, product, premise: premise, sibling: sibling, file: file, line: line)
            return nil
        }
        do {
            last = read(try e.snapshot())
        } catch {
            keepTree(ui, "\(key) could not be snapshotted")
            XCTFail("APPARATUS: XCTest found \(key) but could not read its snapshot: \(error)",
                    file: file, line: line)
            return nil
        }
        // Cut at XCTest's cap: judged only once read whole.
        var cut: String?
        if last.count == xctestStringCap {
            if case let .id(identifier) = key {
                do { last = try systemAccessibilityText(identifier) } catch { cut = "\(error)" }
            } else {
                cut = "\(key) has no identifier to read it whole by"
            }
        }
        if cut == nil, (field || !last.isEmpty) && holds(last) { return last }
        var held = ""
        if let premise {
            let (holds, said) = premise.read()
            guard holds else {
                keepTree(ui, "\(key)'s staging did not hold")
                XCTFail("APPARATUS (staging not achieved): \(product); \(premise.what) does not hold: \(said); the app shows \(last.debugDescription)",
                        file: file, line: line)
                return nil
            }
            held = "; \(premise.what), as the daemon says: \(said)"
        }
        if last.isEmpty && !field {
            keepTree(ui, "\(key) could not be read")
            XCTFail("APPARATUS: \(key) is shown and XCTest reads neither its label nor its value",
                    file: file, line: line)
        } else if let cut {
            keepTree(ui, "\(key)'s words were cut at XCTest's cap")
            XCTFail("CANNOT MEASURE: \(product)\(held); XCTest's read was cut at its \(xctestStringCap)-character cap and could not be read whole: \(cut); it read \"\(last)\"",
                    file: file, line: line)
        } else {
            keepTree(ui, "\(key) showed the wrong words")
            XCTFail("PRODUCT: \(product)\(held); it shows \"\(last)\"", file: file, line: line)
        }
        return nil
    }

    /// What `act` puts on the pasteboard, within 3 s. Premise: the runner reads the pasteboard (a
    /// string it writes reads back), else APPARATUS.
    private func copiedBy(_ ui: XCUIApplication, _ act: () -> Void,
                          file: StaticString = #filePath, line: UInt = #line) -> String {
        let board = NSPasteboard.general
        board.clearContents()
        board.setString("PASTEBOARD-PREMISE", forType: .string)
        guard board.string(forType: .string) == "PASTEBOARD-PREMISE" else {
            XCTFail("APPARATUS: the proof cannot read back what it puts on the pasteboard", file: file, line: line)
            return ""
        }
        board.clearContents()
        act()
        let end = Date().addingTimeInterval(3)
        var got = ""
        while Date() < end && got.isEmpty {
            got = board.string(forType: .string) ?? ""
            if got.isEmpty { Thread.sleep(forTimeInterval: 0.1) }
        }
        return got
    }

    /// The whole of what the system's accessibility gives for the app's element `identifier` (its
    /// value, else title or description: what VoiceOver reads), read by the stager outside the
    /// test runner's sandbox and without XCTest's `xctestStringCap`. Unreadable: APPARATUS.
    private func systemAccessibilityText(_ identifier: String) throws -> String {
        guard let app = NSRunningApplication.runningApplications(withBundleIdentifier: proofAppID)
            .first(where: { !$0.isTerminated }) else {
            throw Product("Vox exited before \(identifier) could be read")
        }
        let result = stager.run(["/usr/bin/python3", "-c", """
            import ctypes, json, sys
            ax = ctypes.CDLL("/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices")
            cf = ctypes.CDLL("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation")
            cf.CFStringCreateWithCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_uint32]
            cf.CFStringCreateWithCString.restype = ctypes.c_void_p
            cf.CFArrayGetCount.argtypes = [ctypes.c_void_p]
            cf.CFArrayGetCount.restype = ctypes.c_long
            cf.CFArrayGetValueAtIndex.argtypes = [ctypes.c_void_p, ctypes.c_long]
            cf.CFArrayGetValueAtIndex.restype = ctypes.c_void_p
            cf.CFGetTypeID.argtypes = [ctypes.c_void_p]
            cf.CFGetTypeID.restype = ctypes.c_ulong
            cf.CFStringGetTypeID.restype = ctypes.c_ulong
            cf.CFStringGetLength.argtypes = [ctypes.c_void_p]
            cf.CFStringGetLength.restype = ctypes.c_long
            cf.CFStringGetCString.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_long, ctypes.c_uint32]
            cf.CFStringGetCString.restype = ctypes.c_bool
            ax.AXUIElementCreateApplication.argtypes = [ctypes.c_int]
            ax.AXUIElementCreateApplication.restype = ctypes.c_void_p
            ax.AXUIElementSetMessagingTimeout.argtypes = [ctypes.c_void_p, ctypes.c_float]
            ax.AXUIElementCopyAttributeValue.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
            def get(element, attr):
                ax.AXUIElementSetMessagingTimeout(element, 2.0)
                value = ctypes.c_void_p()
                error = ax.AXUIElementCopyAttributeValue(element, cf.CFStringCreateWithCString(None, attr.encode(), 0x08000100), ctypes.byref(value))
                if error in (-25202, -25205, -25212): return None
                if error: sys.exit("AX error " + str(error) + " reading " + attr)
                return value.value
            def text(value):
                if not value or cf.CFGetTypeID(value) != cf.CFStringGetTypeID(): return ""
                buf = ctypes.create_string_buffer(cf.CFStringGetLength(value) * 4 + 1)
                return buf.value.decode() if cf.CFStringGetCString(value, buf, len(buf), 0x08000100) else ""
            pending, seen = [ax.AXUIElementCreateApplication(\(app.processIdentifier))], 0
            while pending:
                item = pending.pop()
                seen += 1
                if seen > 4000: sys.exit("AX traversal bound")
                if text(get(item, "AXIdentifier")) == sys.argv[1]:
                    print(json.dumps(next((s for s in (text(get(item, a)) for a in ("AXValue", "AXTitle", "AXDescription")) if s), "")))
                    sys.exit(0)
                children = get(item, "AXChildren")
                if children:
                    pending.extend(cf.CFArrayGetValueAtIndex(children, i) for i in range(cf.CFArrayGetCount(children)))
            sys.exit("no element " + sys.argv[1])
            """, identifier], env: [:])
        let last = result.out.split(whereSeparator: \.isNewline).last.map(String.init) ?? ""
        guard result.status == 0,
              let said = (try? JSONSerialization.jsonObject(with: Data(last.utf8), options: .fragmentsAllowed)) as? String,
              !said.isEmpty else {
            throw CannotMeasure("the system accessibility read of \(identifier) failed: \(result.out.debugDescription)")
        }
        return said
    }

    /// Click `key`, once it is shown and hittable, never an exception that names no side. Shown
    /// but never hittable: APPARATUS (XCTest cannot click it). Not shown: `missing`'s red, PRODUCT
    /// when the search works and `premise` holds. A target drawn from what the daemon holds names
    /// that as its premise; any other target is a control of the screen the proof has just
    /// reached, which the app must show.
    @discardableResult
    private func tap(_ ui: XCUIApplication, _ key: Key, _ what: String, premise: Premise? = nil,
                     file: StaticString = #filePath, line: UInt = #line) -> Bool {
        var end = Date().addingTimeInterval(10)
        repeat {
            if let e = locate(ui, key) {
                // Shown but out of view (off screen, or clipped by its scroll view): scrolled to,
                // as a person does, so the click lands on it.
                // A menu item is in its open menu, not in a scroll view: hittable is enough.
                let reached: () -> Bool
                if case .menuItem = key { reached = { e.isHittable } } else { reached = { self.inView(ui, e) } }
                // macOS asking whether Vox may find devices on local networks disables all of
                // Vox's controls until it is answered: answered Allow, as a person does.
                if !reached(), let stayed = localNetworkQuestionStayed() {
                    keepTree(ui, "macOS's local network question stayed")
                    XCTFail("APPARATUS: macOS's question \(stayed), so \(what) (\(key)) could not be clicked",
                            file: file, line: line)
                    return false
                }
                // Vox put behind another app, not by the proof (a handoff of its own, the HTTP
                // control's browser, or Vox's own file panel or preview in front): clicked back
                // into, as a person does.
                if !reached(), ui.state == .runningBackground, !handedOff, expectedHTTPActivation == nil,
                   !["com.apple.appkit.xpc.", "com.apple.quicklook."].contains(where: {
                       NSWorkspace.shared.frontmostApplication?.bundleIdentifier?.hasPrefix($0) == true
                   }) {
                    _ = bringBack(ui)
                }
                if !reached() { scrollTo(ui, e) }
                if !reached() {
                    // Notification Center's container while a banner shows can take XCTest's hit
                    // point from a target already in view; and a banner shown anywhere (macOS's
                    // "Software Update Available" at the screen's corner) can leave Vox's whole
                    // tree disabled while it shows. Waited out, as a person waits, never clicked
                    // through; the attempt's own bound waits with it.
                    let at = CGPoint(x: e.frame.midX, y: e.frame.midY)
                    let overlay = {
                        self.systemOverlayOver(at, targetHittable: e.isHittable)
                            ?? (ui.isEnabled ? nil : self.systemOverlayOver(nil, targetHittable: false))
                    }
                    let waited = Date(), clearBy = waited.addingTimeInterval(20)
                    while !reached(), overlay() != nil, Date() < clearBy {
                        Thread.sleep(forTimeInterval: 0.5)
                    }
                    if !reached(), let held = overlay() {
                        keepTree(ui, "a system window covered \(what)")
                        XCTFail("APPARATUS: \(held) covered \(what) (\(key)) for 20 s; not Vox's, and left alone",
                                file: file, line: line)
                        return false
                    }
                    end = end.addingTimeInterval(Date().timeIntervalSince(waited))
                }
                if reached() {
                    // A notification banner, or the screenshot overlay (the person may be taking
                    // a screenshot), over the click's point would take the click: waited out, as
                    // a person waits, and never stopped: it may be theirs.
                    let at = CGPoint(x: e.frame.midX, y: e.frame.midY)
                    let clearBy = Date().addingTimeInterval(20)
                    while systemOverlayOver(at, targetHittable: e.isHittable) != nil, Date() < clearBy {
                        Thread.sleep(forTimeInterval: 0.5)
                    }
                    if let held = systemOverlayOver(at, targetHittable: e.isHittable) {
                        keepTree(ui, "a system window covered \(what)")
                        XCTFail("APPARATUS: \(held) covered \(what) (\(key)) for 20 s; not Vox's, and left alone",
                                file: file, line: line)
                        return false
                    }
                    e.click()
                    return true
                }
            }
            Thread.sleep(forTimeInterval: 0.25)
        } while Date() < end
        guard locateEverywhere(ui, key) != nil else {
            missing(ui, key, "the app must show \(what)", premise: premise, file: file, line: line)
            return false
        }
        keepTree(ui, "\(what) could not be clicked")
        XCTFail("APPARATUS: XCTest cannot click \(what) (\(key)): shown, never in view to click",
                file: file, line: line)
        return false
    }

    /// Scroll the window's scroll view that holds `e` until `e` is on screen (or it moves no more).
    /// Whether a click on `e` reaches it: hittable, and wholly inside the scroll view that holds it
    /// (XCTest calls a row clipped below its scroll view hittable, and a click there lands on
    /// whatever is drawn over it).
    private func inView(_ ui: XCUIApplication, _ e: XCUIElement) -> Bool {
        guard e.isHittable else { return false }
        let f = e.frame
        // The scroll view that holds it: one it is a descendant of, found by its identifier,
        // under it on screen (XCTest also found it among the sidebar's descendants); a target
        // with no identifier, or in no scroll view, is clicked where it is.
        let id = e.identifier
        if id.hasPrefix("machine-") {
            let machine = ui.windows.firstMatch.scrollViews.matching(identifier: "machine-nodes-scroll").firstMatch
            guard machine.exists else { return false }
            return machine.frame.contains(f)
        }
        guard !id.isEmpty, let view = holder(ui, of: e)?.frame else { return true }
        return view.minY <= f.minY && f.maxY <= view.maxY
    }

    /// The window's scroll view that holds `e` on `e`'s own surface: the innermost scroll view
    /// around it in the window's accessibility tree. A query of each scroll view's descendants
    /// for `e`'s identifier answered yes for the Session's attention list, under which General
    /// is not (it is in the Session tab row), so General was scrolled for there and never
    /// reached. XCTest lists Settings' Add Computer sheet among the descendants of the Settings
    /// scroll view it was presented from (no Sheet element between them), and the sheet covers
    /// that scroll view wholly: XCTest finds no hit point in it. One with no hit point is not
    /// where `e` is seen or scrolled; the next one out is.
    private func holder(_ ui: XCUIApplication, of e: XCUIElement) -> XCUIElement? {
        let f = e.frame
        let id = e.identifier
        let window = ui.windows.firstMatch
        guard let root = try? window.snapshot() else { return nil }
        // The scroll views around `e`, innermost first.
        func around(_ s: XCUIElementSnapshot, _ path: [XCUIElementSnapshot]) -> [XCUIElementSnapshot]? {
            if (id.isEmpty || s.identifier == id) && s.frame == f {
                return path.filter { $0.elementType == .scrollView }.reversed()
            }
            for child in s.children {
                if let found = around(child, path + [s]) { return found }
            }
            return nil
        }
        guard let views = around(root, []), !views.isEmpty else { return nil }
        let live = window.scrollViews.allElementsBoundByIndex
        for view in views {
            if let held = live.first(where: { $0.frame == view.frame }), held.isHittable { return held }
        }
        return nil
    }

    private func scrollTo(_ ui: XCUIApplication, _ e: XCUIElement) {
        let id = e.identifier
        let machine = ui.windows.firstMatch.scrollViews.matching(identifier: "machine-nodes-scroll").firstMatch
        let view: XCUIElement?
        if id.hasPrefix("machine-") {
            view = machine.exists ? machine : nil
        } else {
            view = holder(ui, of: e)
        }
        guard let view else { return }
        for _ in 0..<20 where !inView(ui, e) {
            let now = e.frame
            let down = now.maxY > view.frame.maxY
            let up = now.minY < view.frame.minY
            guard down || up else { return }
            view.scroll(byDeltaX: 0, deltaY: down ? -200 : 200)
            if e.frame == now { return }
        }
    }

    /// Paste `text` into `key` as a person does (the decider, v0.4.1: "All input fields, I
    /// should be able to paste into"): put on the pasteboard, the field clicked, then ⌘V, or Edit ›
    /// Paste from the menu bar. What the field then holds (a secure field's value is one bullet per
    /// character), or nil when the field was not reached. The person's clipboard is put back by
    /// tearDown.
    /// Premise: the runner reads back what it puts on the pasteboard, else APPARATUS.
    @discardableResult
    private func paste(_ ui: XCUIApplication, _ key: Key, _ text: String, _ what: String,
                       fromMenu: Bool = false,
                       file: StaticString = #filePath, line: UInt = #line) -> String? {
        let board = NSPasteboard.general
        board.clearContents()
        board.setString(text, forType: .string)
        guard board.string(forType: .string) == text else {
            XCTFail("APPARATUS: the proof cannot put what it pastes into \(what) on the pasteboard",
                    file: file, line: line)
            return nil
        }
        guard tap(ui, key, what, file: file, line: line) else { return nil }
        if fromMenu {
            let edit = ui.menuBars.menuBarItems["Edit"]
            guard edit.waitForExistence(timeout: 10) else {
                keepTree(ui, "no Edit menu")
                XCTFail("PRODUCT: the app must have an Edit menu to paste into \(what) from; the menu bar has none",
                        file: file, line: line)
                return nil
            }
            edit.click()
            guard tap(ui, Key.menuItem("Paste"), "Edit › Paste, into \(what)", file: file, line: line) else {
                return nil
            }
        } else {
            el(ui, key).typeKey("v", modifierFlags: .command)
        }
        Thread.sleep(forTimeInterval: 0.5)
        return el(ui, key).value as? String
    }

    /// Reuse the accepted physical footer action when later setup publishes another notice.
    private func dismissInstalledHookNotice(_ ui: XCUIApplication) throws {
        // The footer is drawn outside the setup scroll area. XCTest can report its
        // visible button as non-hittable; drive the actual mouse and prove dismissal.
        let dismiss = el(ui, Key.id("agent-hooks-dismiss"))
        let button = dismiss.frame
        func drawn(_ frame: CGRect) -> Bool {
            frame.minX.isFinite && frame.minY.isFinite && frame.maxX.isFinite
                && frame.maxY.isFinite && frame.width > 0 && frame.height > 0
        }
        guard drawn(button), let window = ui.windows.allElementsBoundByIndex.first(where: {
            drawn($0.frame) && $0.frame.contains(button)
        }) else {
            keepTree(ui, "the installed-hook Dismiss button was not inside the window")
            throw Apparatus("the installed-hook Dismiss button has no visible window-contained click point: \(button)")
        }
        let at = CGPoint(x: button.midX, y: button.midY)
        let clearBy = Date().addingTimeInterval(20)
        var overlay = systemOverlayOver(at, targetHittable: dismiss.isHittable)
        while overlay?.hasPrefix("Screenshot,") == true, Date() < clearBy {
            Thread.sleep(forTimeInterval: 0.5)
            overlay = systemOverlayOver(at, targetHittable: dismiss.isHittable)
        }
        guard overlay?.hasPrefix("Screenshot,") != true else {
            keepTree(ui, "a screenshot overlay covered the installed-hook Dismiss button")
            throw Apparatus("\(overlay!) covered the installed-hook Dismiss click for 20 s")
        }
        // Notification Center's transparent container may cover this point in its
        // window list. Its bounds alone cannot establish interception; the result
        // of the real click decides, with an ambiguous interception named separately.
        let currentButton = dismiss.frame
        let currentWindow = window.frame
        guard drawn(currentButton), drawn(currentWindow), currentWindow.contains(currentButton) else {
            throw Apparatus("the installed-hook Dismiss button moved outside its window before the click")
        }
        let clickAt = CGPoint(x: currentButton.midX, y: currentButton.midY)
        overlay = systemOverlayOver(clickAt, targetHittable: dismiss.isHittable)
        guard overlay?.hasPrefix("Screenshot,") != true else {
            throw Apparatus("\(overlay!) covers the installed-hook Dismiss button's current click point")
        }
        print("[apparatus] hook Dismiss: id=\(dismiss.identifier), frame=\(currentButton), hittable=\(dismiss.isHittable), overlay=\(overlay ?? "none")")
        let origin = currentWindow.origin
        window.coordinate(withNormalizedOffset: CGVector(dx: 0, dy: 0))
            .withOffset(CGVector(dx: clickAt.x - origin.x, dy: clickAt.y - origin.y)).click()
        let dismissedBy = Date().addingTimeInterval(5)
        func panelGone() -> Bool {
            locateEverywhere(ui, Key.id("agent-hooks-dismiss")) == nil
                && locateEverywhere(ui, Key.id("agent-hooks-installed")) == nil
        }
        while !panelGone() && Date() < dismissedBy { Thread.sleep(forTimeInterval: 0.25) }
        guard panelGone() else {
            keepTree(ui, "the installed-hook panel remained after the actual Dismiss click")
            if let overlay {
                throw Apparatus("the physical Dismiss click left the panel open with possible interception by \(overlay)")
            }
            throw Product("clicking the visible installed-hook Dismiss button must remove the button and paths panel; both did not disappear")
        }

    }

    /// Select what `key` shows by dragging across it, as a person does, and copy it with ⌘C: what
    /// the pasteboard then holds (the decider, v0.4.1: "All text in the app, I should be able to
    /// select it for copy purposes").
    private func selectAndCopy(_ ui: XCUIApplication, _ key: Key, _ what: String,
                               file: StaticString = #filePath, line: UInt = #line) -> String {
        guard let e = locate(ui, key) else {
            missing(ui, key, "the app must show \(what)", file: file, line: line)
            return ""
        }
        return selectAndCopy(ui, e, what, file: file, line: line)
    }

    /// A timeline row by what it says as one sentence ("bob: COPY ONE"), not by its words alone.
    private func rowSaying(_ ui: XCUIApplication, _ sentence: String) -> XCUIElement? {
        let e = ui.windows.firstMatch.descendants(matching: .any)
            .matching(rowSays(sentence)).firstMatch
        return e.exists ? e : nil
    }

    /// A message's time as ⌘C copies it: this Mac's time zone, to the minute.
    private func copiedTime(_ millis: UInt64) -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = .current
        f.dateFormat = "yyyy-MM-dd HH:mm"
        return f.string(from: Date(timeIntervalSince1970: Double(millis) / 1000))
    }

    /// The element whose own words are exactly `words` (a Text's value, or its label), in the
    /// window: one Text, not a row that says it among other things.
    private func textSaying(_ ui: XCUIApplication, _ words: String) -> XCUIElement? {
        let e = ui.windows.firstMatch.descendants(matching: .any)
            .matching(NSPredicate(format: "value == %@ OR label == %@", words, words)).firstMatch
        return e.exists ? e : nil
    }

    /// An unnamed Text can be AX-hittable while clipped outside its timeline. Establish the
    /// actual visible body before selecting; failure here cannot be a clipboard verdict.
    private func stageTimelineCopy(_ ui: XCUIApplication, _ e: XCUIElement, _ what: String) throws {
        let timeline = ui.scrollViews.matching(identifier: "timeline").firstMatch
        guard timeline.exists else {
            keepTree(ui, "no public timeline scroll view for copying \(what)")
            throw Apparatus("cannot stage copying \(what): no timeline scroll view")
        }
        func visible() -> Bool {
            let body = e.frame
            let clip = timeline.frame
            return !body.isEmpty && !clip.isEmpty && clip.contains(body)
                && ui.windows.firstMatch.frame.contains(body) && e.isHittable
        }
        for _ in 0..<20 {
            if visible() { break }
            let body = e.frame
            let clip = timeline.frame
            guard !body.isEmpty && !clip.isEmpty else { break }
            guard body.minY < clip.minY || body.maxY > clip.maxY else { break }
            // A fixed 200-point scroll can leap across a 115-point timeline forever.
            // Move toward the viewport's center by the observed distance, as a person does.
            let distance = clip.midY - body.midY
            timeline.scroll(byDeltaX: 0, deltaY: max(-200, min(200, distance)))
            print("[proof] copy staging \(what): body \(body) → \(e.frame), timeline \(timeline.frame)")
        }
        guard visible() else {
            keepTree(ui, "copy target not visible inside its timeline: \(what)")
            throw Apparatus("cannot stage copying \(what): body \(e.frame), timeline \(timeline.frame), hittable \(e.isHittable); no selection or clipboard assertion was attempted")
        }
    }

    private func selectAndCopy(_ ui: XCUIApplication, _ e: XCUIElement, _ what: String,
                               file: StaticString = #filePath, line: UInt = #line) -> String {
        if !inView(ui, e) { scrollTo(ui, e) }
        // A static Text needs keyboard focus before its first drag starts a selection.
        e.click()
        return copiedBy(ui, {
            // From just inside its first character to just inside its last, on its first line and
            // its last if it wraps: the whole of it.
            let from = e.coordinate(withNormalizedOffset: CGVector(dx: 0, dy: 0.25)).withOffset(CGVector(dx: 1, dy: 0))
            let to = e.coordinate(withNormalizedOffset: CGVector(dx: 1, dy: 0.75)).withOffset(CGVector(dx: -1, dy: 0))
            from.click(forDuration: 0.3, thenDragTo: to)
            ui.typeKey("c", modifierFlags: .command)
        }, file: file, line: line)
    }

    /// Type `text` into `key`, only once it was clicked.
    /// A keyring change made in the app after the keyring window closed, or before it ever
    /// opened (attaching does not open it, ADR-028 K-12, #523): the app asks for the identity
    /// passphrase, and alice types it, as a person would. Answered only if asked: the change may
    /// land first, with the window open.
    private func keyringPassphraseIfAsked(_ ui: XCUIApplication, landed: () -> Bool) {
        let field = Key.id("keyring-passphrase")
        let end = Date().addingTimeInterval(30)
        while Date() < end && !landed() {
            if locate(ui, field) != nil {
                type(ui, field, "alice identity", "the keyring's passphrase field")
                tap(ui, Key.id("keyring-passphrase-continue"), "Continue")
                print("[proof] the keyring window was closed: the app asked for the passphrase, typed")
                return
            }
            Thread.sleep(forTimeInterval: 0.25)
        }
    }

    private func type(_ ui: XCUIApplication, _ key: Key, _ text: String, _ what: String,
                      file: StaticString = #filePath, line: UInt = #line) {
        if tap(ui, key, what, file: file, line: line) { el(ui, key).typeText(text) }
    }

    /// `vox node list` once remembered nodes have restored: the control socket serves while they
    /// are still restoring, so the public result is read until `want` holds, within the same
    /// bound as the app's Ready recovery. The last list, whether or not it holds.
    private func restoredNodes(_ vox: String, env: [String: String], _ want: (String) -> Bool) throws -> String {
        let until = Date().addingTimeInterval(90)
        var listed = try staged(vox, ["node", "list"], env: env)
        while !want(listed) && Date() < until {
            Thread.sleep(forTimeInterval: 0.25)
            listed = try staged(vox, ["node", "list"], env: env)
        }
        return listed
    }

    /// A staging step: `vox` must succeed, else the staging was not achieved. Its output, trimmed.
    @discardableResult
    private func staged(_ vox: String, _ args: [String], env: [String: String]) throws -> String {
        var argv = [vox] + args
        var input: String?
        // A keyring change's passphrase is typed at a terminal, never read from a file (ADR-028
        // K-13): the file's passphrase is typed at vox's prompt by the pty driver
        // (scripts/type-passphrase.py, copied into the scratch directory by app-proofs.sh).
        if let t = args.firstIndex(of: "trust"), t + 1 < args.count,
           ["add", "remove", "rename", "drive", "read"].contains(args[t + 1]),
           let f = args.firstIndex(of: "--identity-passphrase-file"), f + 1 < args.count {
            guard let scratch = ProcessInfo.processInfo.environment["VOX_PROOF_SCRATCH"] else {
                throw Apparatus("VOX_PROOF_SCRATCH is set by scripts/app-proofs.sh")
            }
            input = stager.run(["/bin/cat", args[f + 1]], env: [:]).out
            var rest = args
            rest.removeSubrange(f...(f + 1))
            argv = ["/usr/bin/python3", scratch + "/type-passphrase.py", "120", vox] + rest
        }
        let (status, out) = stager.run(argv, env: env, input: input)
        guard status == 0 else {
            throw Apparatus("`vox \(args.joined(separator: " "))` exited \(status): \(out)")
        }
        return out.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// A trust or membership staging step a person retries: an explicit unchanged-Busy refusal,
    /// or readmission's permissions-refresh refusal before signing or reserving the change.
    /// Retried for at most 60 s; any other refusal, or one that never clears, stays APPARATUS.
    private func stagedTrustChange(_ vox: String, _ args: [String], env: [String: String]) throws {
        let deadline = Date().addingTimeInterval(60)
        var refusals = 0
        while true {
            do {
                try staged(vox, args, env: env)
                return
            } catch let error as Apparatus {
                let unchangedBusy = error.why.contains("a previous change to this room is still being applied; this request made no change")
                let readmissionPending = args.starts(with: ["room", "readmit-member"])
                    && error.why.contains("this room's permissions are still being read from local storage")
                    && error.why.contains("try again once the room is ready")
                guard unchangedBusy || readmissionPending else { throw error }
                refusals += 1
                print("[proof] trust staging refusal \(refusals): \(error.why)")
                guard Date() < deadline else { throw error }
                Thread.sleep(forTimeInterval: 0.5)
            }
        }
    }

    /// The line of `out` that `is` picks: `vox` prints its answer on a line of its own.
    private func line(_ out: String, _ is: (String) -> Bool) throws -> String {
        guard let found = out.split(separator: "\n").map({ $0.trimmingCharacters(in: .whitespaces) })
            .first(where: `is`) else {
            throw Apparatus("no line of `vox`'s answer was the one asked for: \(out)")
        }
        return found
    }

    private func nodeLine(_ list: String, _ node: String) -> String? {
        list.split(separator: "\n").map(String.init).first { $0.hasPrefix(node + " ") }
    }

    /// Run `vox` to its end, by the stager (outside the runner's sandbox); its exit status and
    /// what it printed, stdout and stderr.
    private func run(_ vox: String, _ args: [String], env: [String: String],
                     input: String? = nil) -> (status: Int32, out: String) {
        stager.run([vox] + args, env: env, input: input)
    }

    /// Premise: `fp` (alias `name`) is in alice's roster of `room`, as `vox room roster` says.
    private func member(_ vox: String, _ env: [String: String], _ room: String, _ fp: String,
                        _ name: String) -> Premise {
        Premise("\(name) is a member of the room") {
            let r = self.run(vox, ["room", "roster", "--node", "alice", room], env: env)
            return (r.status == 0 && r.out.contains(fp),
                    "`vox room roster` exited \(r.status) listing \(r.out.trimmingCharacters(in: .whitespacesAndNewlines).debugDescription), \(name) being \(fp)")
        }
    }

    /// Premise: `fp` (alias `name`) is in alice's keyring, as `vox trust list` says.
    private func trusted(_ vox: String, _ env: [String: String], _ fp: String,
                         _ name: String) -> Premise {
        Premise("\(name) is in alice's keyring") {
            let r = self.run(vox, ["trust", "list", "--node", "alice"], env: env)
            return (r.status == 0 && r.out.contains(fp),
                    "`vox trust list` exited \(r.status): \(r.out.trimmingCharacters(in: .whitespacesAndNewlines).debugDescription), \(name) being \(fp)")
        }
    }

    /// Premise: alice is in the room named `name`, as `vox room list` says.
    private func inRoom(_ vox: String, _ env: [String: String], _ name: String) -> Premise {
        Premise("alice is in room \(name)") {
            let r = self.run(vox, ["room", "list", "--node", "alice"], env: env)
            return (r.status == 0 && r.out.split(separator: "\n").contains { $0.contains(" \(name)") },
                    "`vox room list` exited \(r.status): \(r.out.trimmingCharacters(in: .whitespacesAndNewlines).debugDescription)")
        }
    }

    /// A message of `room` as alice's node reads it, by the start of its text: its id and the
    /// time it claims, in milliseconds.
    private func posted(_ vox: String, _ env: [String: String], _ room: String,
                        _ text: String) -> (id: String, millis: UInt64)? {
        let rows = run(vox, ["room", "read", "--node", "alice", "--json", room], env: env).out
        for line in rows.split(separator: "\n") {
            guard let row = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any],
                  (row["text"] as? String)?.contains(text) == true,
                  let id = row["entry_hash"] as? String,
                  let millis = (row["created_millis"] as? NSNumber)?.uint64Value else { continue }
            return (id, millis)
        }
        return nil
    }

    /// The local day of `date`, as the timeline's day dividers name it: "2026-10-04".
    private static func dayKey(_ date: Date) -> String {
        let c = Calendar.current.dateComponents([.year, .month, .day], from: date)
        return String(format: "%04d-%02d-%02d", c.year ?? 0, c.month ?? 0, c.day ?? 0)
    }

    /// What a day divider says for a day other than today and yesterday: "Sunday, October 4", the
    /// year when it is not this one.
    private static func dayWords(_ date: Date) -> String {
        let cal = Calendar.current
        if cal.isDateInYesterday(date) { return "Yesterday" }
        if cal.component(.year, from: date) == cal.component(.year, from: Date()) {
            return date.formatted(.dateTime.weekday(.wide).month(.wide).day())
        }
        return date.formatted(.dateTime.weekday(.wide).month(.wide).day().year())
    }

    /// The line `start` waited for, as `vox` printed it.
    private var startedLine = ""

    /// Start `vox`, by the stager, and wait until it prints a line starting with `until`; that
    /// line is kept in `startedLine`. A `vox` that never says it is the apparatus's red, unless
    /// `product` (it is the product's to say, as `vox forward` saying where it forwards); either
    /// way the red quotes what it did say, stderr included.
    private func start(_ vox: String, _ args: [String], env: [String: String], until: String,
                       product: Bool = false) throws -> Started {
        let got = try stager.start([vox] + args, env: env, until: until)
        let started = Started(stager: stager, id: got.id)
        guard let line = got.line else {
            started.terminate()
            let why = "`vox \(args.joined(separator: " "))` never said \(until.debugDescription) in 30 s; it said: \(got.out)"
            if product { throw Product(why) }
            throw Apparatus(why)
        }
        startedLine = line
        return started
    }
}
