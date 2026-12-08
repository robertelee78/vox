# The iPhone app's screens

Authority: [ADR-057](../adr/ADR-057-the-ios-app.md) IO-1–IO-19 and H-5, designed from
[ADR-028](../adr/ADR-028-one-experience-keyring-rooms-services-files.md) (one experience), with
[ADR-014](../adr/ADR-014-macos-client.md) M-19–M-25 and M-34,
[ADR-029](../adr/ADR-029-sessions-and-the-repo-room.md) DR-1 and CL-1–CL-3,
[ADR-033](../adr/ADR-033-the-repo-room-is-where-agents-work-together.md) TH, MK, CO and LY, and
[the decider's interview answers](../ux/v040-ux-interview-decisions.md).
Work item: [#1622](https://github.com/robertelee78/vox/issues/1622), key
`robertelee78/vox:ADR-057:S2:H-5`.
Status: proposed for the decider's review. Not approved; nothing here is built. The questions in
[Questions for the decider](#questions-for-the-decider) are open, and each screen below is drawn
with the recommended default.

The mockups are static SVG drawings, 390 × 844 points (a 6.1-inch iPhone's viewport), made from this
document's words and the token file's colours, in
[`ios-app-screens/`](ios-app-screens/). They show the look and the words; they are not renders of
an app and not product proof. No iPhone app exists yet, so ADR-014 M-34's offscreen renders from
demo data are to be made once the app target exists (H-6), from a scratch data root, and are to
replace these drawings for the release notes.

## What the app is, in one paragraph

The phone is its own node (IO-2, IO-16): one node, named at first run, that every screen acts as
(ADR-028 E-4). It joins rooms one at a time from a link and a separately typed passphrase (IO-18),
reads and posts in them like a chat app, answers asks, and, once a computer has delegated to it
(IO-17), steers that computer's agents' Sessions with five controls (IO-19). A closed phone runs
nothing (IO-10): an always-on member holds its messages (IO-5) and may send a generic "New
activity" alert (IO-11). Secrets are open only while the phone is unlocked (IO-13).

What the app does not have in v0.5.0, and so does not show at all (absent, never greyed): calls
and search (IO-9), nearby search (IO-14), services and forwarding, sending files, a Session's
Stop, slash commands and file exchange (IO-19), the decision record, and creating a room
(question Q16).

## Rules every screen follows

- **One experience (ADR-028 E-1, E-2).** The same words as the Mac app and the TUI: node,
  fingerprint, keyring, alias, room, room link, passphrase, Session, trust, remove. Never
  "contact", "channel", "invite", "verified", "block" or "untrust". Where the Mac already says a
  thing, the phone says it in the same words; the Mac source each sentence comes from is named.
- **Glyph and word (E-6, L-4).** Every state is a glyph and a word, never colour alone: `⇄` each
  trusts the other, `→` this node trusts it, `·` not in keyring, `▲` attention, `✕` danger.
- **One sentence from vox-core (E-7).** A refusal or failure is vox-core's sentence, shown as
  given; the app may capitalise it and end it with a full stop. The examples below are sentences
  vox-core says today (for instance "the passphrase is wrong — check it and type it again").
  Where vox-core has no sentence yet for a new refusal (computer delegation, alerts), the story
  that builds the refusal writes it in vox-core, and this design gives the words it is to say.
- **Tokens (L-1, M-25).** Every colour, face, spacing and motion value comes from
  `assets/theme/vox-tokens.json` through the generated `VoxTokens`, as on the Mac. Dark only
  (L-2). No view names a colour of its own.
- **iPhone, iOS 27, system components first.** `NavigationStack`, `List`, sheets with detents,
  `Menu`, `TextField`, `SecureField`, `confirmationDialog`, `.swipeActions`, `.contextMenu`, the
  system share and paste controls, and the system's Settings link. iPhone only, portrait and
  landscape, no iPad layout (IO-7). The Mac's keyboard map and ⌘K palette (M-19, M-20) have no
  phone equivalent; every action is a visible control instead (question Q20 covers text size).
- **Accessibility (M-25).** Every control has a label that says its state in words; VoiceOver reads
  a message row as the Mac's `MessageRow.spoken` does ("ann, to you, urgent, at 14:02: …").
  Reduce Motion, Reduce Transparency and Increase Contrast are honoured as `Theme.swift` does.
- **Truth about reach (ADR-012, IO-4, IO-5).** Nothing waits on, fails on, or blames an anchor
  that was not needed. Nothing presents delivery as instant or guaranteed.

### Surfaces and tokens

| Surface | Token | Where it comes from |
|---|---|---|
| Room list, room timeline, Session transcript | `bg.base` | L-6: the timeline and content panes |
| Sheets (Join, Trust, passphrase), grouped list cells | `bg.panel` | L-6: the sidebar and sheets |
| Navigation bar, tab row, composer bar | `bg.raised` under the system glass material | L-6: the toolbar may use the system material |
| Composer field | `bg.overlay` with a `line.hair` edge | ADR-033 CO-1 |
| Hairlines between rows and surfaces | `line.hair` | L-6 |
| Text | `text.primary`, `text.secondary`, `text.muted` | L-2 |
| Focus, "live" (connecting, syncing, a key arriving), unread badges, the addressed-to-you bar | `accent`, `accent.deep` | L-3, ADR-033 LY-10, Mac `RoomRow` |
| Something waits on the person | `attention` with `▲` | L-2 |
| Refused, removed, failed | `danger` with `✕` | L-2 |
| Running text | SF Pro (`app.text`); a row's time and preview `app.small` | L-7 |
| Fingerprints, links, commands | SF Mono (`app.mono`), and only those (ADR-033 LY-10) | L-7 |
| Eyebrow labels (`MEMBERS`, `ASK`) | `app.eyebrow` | L-7 |
| Sheet and screen titles | `app.title` | L-7 |
| The first-run heading only | Inter Display 800 (`app.heading`) | L-7 |
| Spacing | 4, 8, 12, 16, 20, 24, 32 | L-1a |
| Vox's own cards (ask, trust offer, request, fingerprint) | radius 5 with a `text.muted` outline, as the Mac's `CardOutline`; grouped sections and sheets radius 10 | L-1a; question Q19 |
| Buttons | the Mac's `VoxButtonStyle`, radius 5: a screen's main action filled `text.primary` with its label in `bg.base`; others `bg.overlay` with a `text.muted` edge; destructive labels `danger`. Navigation-bar buttons and the app's tint are `text.primary`, never the accent | L-3, Mac `Theme.swift`; question Q19 |
| Switches | the system switch, tinted `text.primary` | L-3 |

## Navigation

The app is one navigation stack whose root is **Rooms** (question Q1). Everything else is pushed
from it or shown as a sheet over it.

```mermaid
flowchart TD
    Launch(["Launch"]) --> HasNode{"Phone has a node?"}
    HasNode -->|no| S1["S1 Welcome: make your node"]
    S1 --> S2["S2 Your node is made"]
    S2 --> S4
    HasNode -->|yes| S3["S3 Opening after unlock"]
    S3 --> S4["S4 Rooms"]
    Lock(["Phone locks or Vox leaves the screen"]) --> Cover["Privacy cover, node stopped"]
    Cover -->|"device unlock and return"| S3
    Alert(["S16 New activity on the Lock Screen"]) -->|"tap, device unlock"| S3

    S4 -->|"Join Room…"| S5["S5 Join a room (sheet)"]
    S5 -->|joined| S6
    S4 -->|"a room"| S6["S6 Room: General"]
    S4 -->|"a room whose only wait is a Session"| S18
    S4 -->|"You button"| S10["S10 You"]

    S6 -->|"Answer on an ask"| S7["S7 Ask thread and answer"]
    S6 -->|"trust offer: Trust…"| S9["S9 Trust a node (sheet)"]
    S6 -->|"room title"| S8["S8 Room details"]
    S6 -->|"tab row: a Session"| S18["S18 A Session"]
    S17["S17 Sessions waiting: marks in Rooms, the room's tab row"] --- S6
    S17 --- S4
    S8 -->|"a member: Trust…"| S9
    S8 -->|"Alerts while closed"| S14

    S10 --> S11["S11 Keyring"]
    S10 --> S13["S13 Computers"]
    S10 --> S14["S14 Alerts while closed"]
    S13 -->|"Review"| S12["S12 Review a computer's nodes"]
    S14 -->|"permission denied"| S15["S15 Alerts are off"]
    S15 -->|"Open Settings"| IOS(["iOS Settings › Vox › Notifications"])

    Removed(["A computer runs Remove Phone"]) --> S19["S19 Removed: what the phone shows"]
    S19 --- S13
    S19 --- S18
    S19 --- S14
```

## Screens

Each screen gives its purpose, its mockup, the words the person sees (labels, empty states, waits
and refusals), what each control does, the ADR line that governs it, and what is reused from
`apps/macos/Vox` or new. "Reused" means the SwiftUI view or its words carry over with platform
changes only; "adapted" means the same content laid out for a phone; "new" means the Mac has none.

---

### S1. Welcome: make your node

**Purpose.** On first launch the phone has no node. The person names it, chooses an identity
passphrase or none, and learns that the phone has no backup (IO-13, ADR-028 K-8, K-11).

![S1 Welcome](ios-app-screens/01-welcome.svg)

| Element | Words | Does | Governs |
|---|---|---|---|
| Heading (Inter Display 800) | Welcome to Vox | | L-7 |
| Why | To start, make your node: who you are in every room. Everything you post, trust and share is your node's. | | E-4 |
| Eyebrow, field | NODE NAME · field pre-filled `iphone`, editable | The name members see by default | K-3; question Q18 |
| Field hint | Lowercase letters, digits, dots, dashes and underscores. | Refuses other characters as the Mac does | Mac `RootView` |
| Eyebrow, secure field | IDENTITY PASSPHRASE (OPTIONAL) | | IO-13, K-11 |
| Second secure field | Identity passphrase again | Must match before Make Node is enabled | Mac `RootView` |
| Under the fields, when empty | With no passphrase, your node's identity key is kept on this iPhone unencrypted, so anyone who can read this iPhone's Vox data can act as your node. iPhone data protection still keeps it closed while the phone is locked. | Said once, where it is given | K-11, IO-13 |
| Under the fields, when filled | The identity passphrase opens your node on this iPhone. Vox remembers it in this iPhone's Keychain, usable only while the phone is unlocked, so unlocking the phone opens Vox. It is asked again only when you change your keyring. Nobody can recover it for you: keep it somewhere safe. | | IO-13, K-10, K-11–K-13 |
| No backup | There is no backup. A lost or replaced iPhone means a new node: the people who trust this one remove it from their keyrings, and your computers remove this phone. | | K-8, IO-13 |
| Primary button | Make Node | Makes the identity, opens it, stores the remembered credential in Keychain `WhenUnlockedThisDeviceOnly` | IO-13, H-6 |
| Wait | Making node iphone… (system spinner; about a second, Argon2id per ADR-010 AR-10) | | Mac `RootView` |
| Refusal | vox-core's sentence, shown under the button in `danger` with `✕` | | E-7 |

**Reused from the Mac.** `RootView.swift`'s welcome and new-node words and the passphrase-twice
pattern (adapted to one scrolling form). **New.** The iPhone-specific empty-passphrase and
Keychain sentences, and the no-backup line in the phone's terms. There is no "choose a node on
this machine" step: the phone holds exactly one node (E-4).

### S2. Your node is made

**Purpose.** Show the new node's fingerprint, so the person can give it to the people and
computers that will trust it (H-6 acceptance: "shows the phone's fingerprint").

![S2 Your node is made](ios-app-screens/02-node-made.svg)

| Element | Words | Does | Governs |
|---|---|---|---|
| Title | Your node is ready | | |
| Node | iphone | | |
| Eyebrow | FINGERPRINT | | K-1 |
| Fingerprint card | fingerprint art (5×5) beside the grouped 52 characters, four to a group, five groups to a line, SF Mono | Selectable | K-1, L-9 |
| QR | the fingerprint as a QR code | For a computer or a person to scan | K-1 as amended by ADR-057; question Q17 |
| Buttons | Copy Fingerprint · Share… | Copy puts the bare fingerprint on the pasteboard, as `vox id` prints it; Share opens the system share sheet with the same text | K-1 |
| Hint | People add this fingerprint to their keyring to read what you write. To steer a computer's agents from this phone, approve this phone on that computer with this fingerprint. | | IO-17, H-14 |
| Primary button | Continue | To S4 | |

**Reused.** The fingerprint card (`NodeCard.swift`/`KeyringCard.swift` layout and
`vox_text::fingerprint` through FFI `grouped`). **New.** The QR code and the share sheet.

### S3. Opening after unlock, and the privacy cover

**Purpose.** After the phone was locked or Vox left the screen, device unlock alone reopens the
remembered identity (IO-13, H-6), with no second Face ID prompt.

![S3 Opening after unlock](ios-app-screens/03-opening.svg)

| State | What the person sees | Governs |
|---|---|---|
| Vox leaves the screen or the phone locks | The node stops, keys are zeroized, and every screen is replaced by the **privacy cover**: the Vox mark (L-10) on `bg.base`, nothing else, so the app switcher shows no room, name or text | IO-13 |
| Returning after device unlock | The cover, then the screen the person was on, its content read again (question Q12). While the node opens, the navigation bar's subtitle reads **Opening your node…** with a system spinner | IO-13 |
| Syncing | Subtitle **Syncing…** in `accent` (live, L-3) while the node reconnects; it clears when every reachable member has answered | IO-4, IO-10 |
| No member reachable for a room | That room's row reads **No member online yet; new messages arrive when one is** (never "anchor unreachable") | ADR-012, IO-10 |
| Remembered credential missing (for example after the Keychain item was removed) | Sheet **Unlock node iphone**: Type node iphone's identity passphrase, or leave it empty for a node made with none. · secure field · **Unlock** · refusal: vox-core's sentence | K-10, Mac `RootView` |
| Profile unreadable | vox-core's sentence, with **Show Details** and **Copy** | E-7 |

**Reused.** The unlock sheet's words (`RootView.swift`, "Unlock node …"). **New.** The privacy
cover, the opening and syncing subtitles, and the no-member-online row line.

### S4. Rooms

**Purpose.** The rooms this phone has joined, as one chat list, the newest activity first, with
what waits on the person marked (ADR-028 W-2, ADR-033 MK-1, IO-19, H-7, H-8, H-19).

![S4 Rooms](ios-app-screens/04-rooms.svg)

| Element | Words | Does | Governs |
|---|---|---|---|
| Large title | Rooms | | |
| Leading button | the node's fingerprint art, labelled "You: iphone" | Opens S10 | E-4 |
| Trailing button | `+` labelled "Join Room…" | Opens S5 | IO-18 |
| Subtitle while opening or syncing | Opening your node… · Syncing… | | S3 |
| Row, line 1 | the room's shared name (semibold), its mark (`@` or `@!`), and the time of its newest message: the time today, "Yesterday", the weekday within the week, else the date | | W-2, MK-1, Mac `RoomRow`, `RoomTime` |
| Row, line 2 | a one-line preview "sender: text" ("new message" when this node cannot read it); when something waits, what waits instead (below) | | W-2 |
| Badge | the count of unread messages, else of what waits; `accent` when something waits on the person, `accent.deep` otherwise | | W-2 |
| Preview when an ask waits | ask from codex@studio: Tag v0.5.0-beta.1 now? | | H-8; question Q3 |
| Preview when a Session waits | a Session needs you · or, for several, 2 Session requests need you | | CL-2, Mac `RoomRow` |
| Preview when a trust offer waits | k2m9… joined · ann trusts it — trust? | | K-15, Mac `NodeModel.offerSaid` |
| Preview while preparing | Preparing room history · Preparing: waiting for relay | | Mac `RoomRow` |
| Swipe or long press | Mark as Read · Copy Room Link | Mark as Read acknowledges received messages through the captured arrival boundary; it does not answer asks or Session requests, or accept trust offers | R-8a, LY-9 |
| Tap a row | Opens S6 at General; a row whose only wait is a Session opens S18 on that Session | | LY-4; question Q2 |

**Empty state.** Title **You are in no room yet.** and **Join one with the link and passphrase
someone sent you.** with the button **Join Room…** (Mac `MainWindow` empty state, without New
Room; question Q16).

**Marks.** `@` an unread message addressed to this node, or an unanswered ask addressed to it;
`@!` that message or ask is urgent, or a Session waits on this node (MK-1; question Q3).

**Reused.** `RoomRow`, `RoomTime` and the preview rules (`MainWindow.swift`, `NodeModel.Room`),
laid out as an iOS `List` row. **New.** The ask preview and the unanswered-ask mark (H-8), the
swipe actions in place of the Mac's context menu, and the You button.

### S5. Join a room

**Purpose.** Join one room from its link and a separately typed passphrase (IO-18, H-7). The
passphrase is never read from a link or a QR code (IO-13).

![S5 Join a room](ios-app-screens/05-join.svg)

| Element | Words | Does | Governs |
|---|---|---|---|
| Sheet title | Join a room | | Mac `RoomForm` |
| Eyebrow, field | ROOM LINK · placeholder `vox://…` (SF Mono) | | R-4 |
| Field buttons | Paste · Scan | Paste uses the system paste control (no pasteboard prompt); Scan reads a room link's QR code into the field (question Q17) | R-4 |
| Eyebrow, secure field | PASSPHRASE | | R-4 |
| Hint | The room's passphrase, sent to you another way than its link. | | R-4, Mac `RoomForm` |
| When the passphrase is empty | No passphrase: anyone with the link can join. | | Mac `RoomForm`, ADR-005 J-2 |
| Buttons | Cancel · Join | Join is enabled once a link is given | |
| Wait | Joining the room… | | Mac `RoomForm` |
| Wait after joining | the room opens at once with **Preparing room history** and, if said, **Waiting for relay.**; "the room is refreshing saved history; retry" is waited on, never shown as a failure | | H-7 |
| Refusals | vox-core's sentence, for example "the passphrase is wrong — check it and type it again"; "that room has ended — a member or its board said so — so it takes nobody in"; the name clash of R-3 naming the room that holds the name | The sheet stays open with what was typed | E-7, R-3 |
| A `vox://` link tapped in another app | Opens this sheet with the link filled and the passphrase empty | | question Q17 |

**Reused.** `Commands.swift`'s `RoomForm` words for joining, adapted to a sheet with a medium
detent. **New.** Paste and Scan, and the link hand-off from other apps.

### S6. A room: General

**Purpose.** Read and post in a room like a chat app (IO-1, H-7): messages with their authors
under their names, older pages on demand, the trust offers of members, asks, and the composer.

![S6 Room](ios-app-screens/06-room.svg)

| Element | Words | Does | Governs |
|---|---|---|---|
| Title | the room's shared name; under it "5 members · ⏱ 7 days" | Tapping the title opens S8 | R-1, R-7, LY-1 |
| Tab row (only when the room has a Session this node may drive) | General, then one tab per open Session (see S17) | | LY-1, LY-3 |
| Trust offer card, top of General | eyebrow TRUST OFFER; the node's fingerprint art and grouped fingerprint, its name and "· not in keyring"; "ann trusts this phone's node." or, for a newcomer, "k2m9 q7rt joined. ann trusts it."; buttons **Trust…** and **Dismiss** | Trust… opens S9; Dismiss is local and silent | K-7, K-15–K-18, W-2 |
| Message row | author (bold; `you` for this node), time, `▲ urgent`, `to you`, `arrived late`; the text; under this node's own messages `read by ann, bea`, else `only on this machine` or `on 2 of 4 members' nodes` | Long press: **Reply in Thread**, **Copy**, the author's card (Trust…, Compare…) | R-6, R-9, TH-3, K-5, Mac `MessageRow`; question Q15 |
| Addressed to this node | an `accent` bar at the row's leading edge | | LY-10 |
| A thread's starting message | "3 replies · ann, bea · 14:20" | Opens the thread as a pushed screen (the phone has no right panel) | TH-2 |
| Reply quote | "re ann: see you at 7" in italics | Jumps to the quoted message; "re a message this room does not hold yet" when it is not held | R-9 |
| An ask | its own card: eyebrow **ASK**, "from codex@studio · release-notes · 3f0c25bf", the question, and **Answer**; once answered "answered by you at 14:05", the answer quoted | Answer opens S7 | H-8, ADR-020 4.11 |
| A file or a service share | its card, shown read-only: name, size, note and thumbnail (F-9) and "Open it on a computer" | No pull or forward on the phone | question Q11 |
| Older messages | **Earlier messages** at the top | Reads the page before, bounded and lazy | H-7, Mac `Timeline` |
| Retention line | "ann set retention to 7 days; older messages were removed" | | R-7 |
| Composer | one slim line: the field, placeholder "Message family", on `bg.overlay`; the To and Urgent menu on the field; **Send** | `@name` addresses a member, a leading `!` marks it urgent, each shown as a removable token; Send posts as this node | W-4, CO-1, CO-2, K-4 |
| To and Urgent menu | To: the room · To: ann · Urgent | | Mac `ComposerAddress` |
| Posting | the message appears at once with "sending…", then `only on this machine` until a member has it | | R-6 |
| Refusal on posting | vox-core's sentence under the composer in `danger` with `✕`; the text stays in the field | | E-7, D13 |
| Empty General | **Nothing has been said here yet.** | | |
| Room ended | **This room has ended.** and vox-core's sentence; the composer is gone | | E-7 |

**Reused.** `MessageRow`, `ThreadSummaryLine`, the reply quote, `read by` and whereabouts words
(`MainWindow.swift`, `NodeModel.swift`), `TimelineItem` and `TimelineTime` (`Timeline.swift`),
and `ComposerInput.tokens` and `ComposerAddress` (`Composer.swift`) with its popover turned into a
`Menu`. **Adapted.** The thread opens as a pushed screen instead of the right panel (LY-6), and
the member pane moves to S8. **New.** The ask card (the Mac shows an ask as an ordinary message,
with its kind only in the inspector's work rows), and the read-only file and service cards.

### S7. An ask and its answer

**Purpose.** Answer an agent's ask away from the desk (IO-1, H-8). The answer is a typed
`answer` posted in reply to the ask, in the ask's thread (H-1, ADR-020 4.8).

![S7 Answer an ask](ios-app-screens/07-answer.svg)

| Element | Words | Does | Governs |
|---|---|---|---|
| Title | Thread; under it "release · 3 members"; back button "release" | | TH-2 |
| The ask, at the top | the ask card from S6, without its Answer button | | H-8 |
| Replies | the thread's replies, oldest first | | TH-1 |
| Composer | a quote bar "Answering codex@studio" with ✕ to cancel; the field "Your answer"; **Send** | Posts a typed answer to the ask, `re` and `thread` set, tags carried (TH-5) | H-1, H-8 |
| Plain reply | long press a reply: **Reply in Thread** | Posts an ordinary reply in the same thread | TH-3 |
| After sending | the ask card reads "answered by you at 14:05" and the answer appears in the thread with `only on this machine` until a member has it | | R-6 |
| Refusal | vox-core's sentence, for example for a parent this node cannot read (H-1's refusal) | | E-7 |

**Reused.** The thread and reply rules of the daemon client through H-1. **New.** The answer
composer's quote bar.

### S8. Room details

**Purpose.** Who is in the room and how each trusts this node; how this room's messages reach a
closed phone; whether it can alert (IO-5, IO-11, H-9, H-13, R-5); the room link.

![S8 Room details](ios-app-screens/08-room-details.svg)

| Element | Words | Does | Governs |
|---|---|---|---|
| Title | the room's shared name | | |
| Facts | Retention · 7 days | | R-7 |
| Eyebrow | MEMBERS | | LY-6 |
| Member row | alias in `text.primary` bold with `⇄` (each trusts the other) or `→` (this node trusts it; "cannot tell yet" while unknown), or in `text.secondary` with `·` and "not in keyring"; role `creator` or `admin`; "says it runs on macOS 27.1 (aarch64)" | Tap: the node's card with fingerprint, **Trust…** (S9), **Compare…**, **Remove…** | L-4, K-5, K-16, ADR-020 4.9b, Mac inspector |
| What each still has to do | for example "relay: waiting for relay to trust you" | | R-5, K-21 |
| Eyebrow | WHILE THIS PHONE IS CLOSED | | |
| Delivery, with an always-on member | Vox keeps no messages on a server. relay is an always-on member of this room: while this phone is closed, new messages wait with relay and reach this phone when you open Vox. | | IO-5, H-9; questions Q9, Q10 |
| Delivery, without one | Vox keeps no messages on a server, and Vox knows of no always-on member in this room: a new message reaches this phone only while this phone and a member that has it are open at the same time. | | IO-5, H-9, RL-4.9 |
| Alerts, with an always-on member | Alerts while closed: on · relay sends "New activity" | Opens S14 | IO-11, H-13 |
| Alerts, without one | ▲ no alerts while closed · Only an always-on member node run by the Vox publisher can alert this phone, and none is in this room. Joining on this phone never adds one; its operator admits it like any member. | Opens S14 | IO-11, H-13; question Q9 |
| Eyebrow | ROOM LINK | | W-5 |
| Link | the room link (SF Mono) with **Copy** and "Send the passphrase another way." | | W-5, R-4 |
| Destructive | **Leave Room…** with a confirmation that says what leaving does | | E-5; question Q16 |

**Reused.** The inspector's member rows, trust glyphs and "says it runs on" words
(`MainWindow.swift`), and the node card (`KeyringCard.swift`, `NodeCard.swift`). **New.** The
delivery and alerts section.

### S9. Trust a node

**Purpose.** Accept a trust offer, or trust a member from its card: K-16's second entry point,
with the keyring passphrase gate (K-11–K-13, IO-13).

![S9 Trust a node](ios-app-screens/09-trust.svg)

| Element | Words | Does | Governs |
|---|---|---|---|
| Sheet title | Trust ann | | K-16 |
| Fingerprint card | art and grouped fingerprint, **Copy** | | K-1 |
| Name it presents | Name it presents: ann | | K-3 |
| Eyebrow, field | ALIAS · pre-filled with the presented name, editable | | K-3, K-16 |
| What trusting does | Trusting ann: it may read what you write in every room you share, now and later; you read what it writes once it trusts you too. Removing it undoes this. (The Mac's sentence without its services clause, since the phone binds no service.) | | E-5, Mac `Keyring.swift` `trusting(_:)` |
| Grant | Grant: read (no read + drive choice: this phone has no Sessions to drive) | | K-14, K-16; question Q5 |
| Compare | **Compare…** opens the field "Their fingerprint, pasted or typed", or **Scan**; as it is typed: "So far matches 4 of 13 groups."; a match: "✓ Matches ann's fingerprint, all 13 groups."; a mismatch: "✕ Group 5 does not match: you have q7rt, ann's is 2ail. This is not the node you were given: do not trust it." | | K-5, Mac `CompareField`; question Q17 |
| Keyring window | when closed: "keyring: locked" and "Type your identity passphrase to trust ann." with a secure field; when open: "keyring: open, 23m left" and no field | Asks only for a keyring change; device unlock does not open it | K-9 (ADR-042 TR-9 words), K-11–K-13, IO-13 |
| Buttons | Cancel · Trust | | |
| Wait, result | Trusting ann… then "You now trust ann." | | E-5 |
| Refusal | "the identity passphrase does not match; …" (vox-core's sentence) | | E-7 |

For a node made with no passphrase, no passphrase is asked (K-11).

**Reused.** `Keyring.swift`'s trust words and gate, `Offers.swift`'s offer words.
**New.** Scan in Compare.

### S10. You

**Purpose.** The one node this app acts as, and the places that change what it shares: keyring,
computers, alerts (E-4, K-9).

![S10 You](ios-app-screens/10-you.svg)

| Element | Words | Does | Governs |
|---|---|---|---|
| Title | You | | |
| Node | iphone, "Ready", with the fingerprint card, the QR code, **Copy Fingerprint**, **Share…** | | K-1, E-4 |
| Keyring window | keyring: locked; a trust change will ask for your passphrase · or · keyring: open, 23m left | | K-9 (ADR-042 TR-9 words) |
| Rows | **Keyring** "4 nodes" · **Computers** "studio: kept current" · **Alerts while closed** "On" or "Off" | Push S11, S13, S14 | |
| Eyebrow, text | HOW MESSAGES REACH THIS PHONE · Vox keeps no messages on a server. While this phone is closed, a message waits with an always-on member of the room, if it has one, and reaches this phone when you open Vox; otherwise it waits until this phone and a member that has it are open at the same time. | | IO-5, H-9 |
| Version | Vox 0.5.0 (build 17) | | IO-8 |

There is no Sign Out on the phone in v0.5.0: the phone holds one node and deleting the app deletes
it (question Q24).

**Reused.** The fingerprint card and the keyring window words. **New.** The screen.

### S11. Keyring

**Purpose.** The nodes this node trusts, with Remove (K-6, M-16).

![S11 Keyring](ios-app-screens/11-keyring.svg)

| Element | Words | Does | Governs |
|---|---|---|---|
| Title | Keyring | | |
| Row | alias, fingerprint art, short fingerprint, grant `read`, and, for a computer's node, "kept current by studio" | Tap: the node's card | K-14, M-16, IO-17 |
| Empty | This node trusts no one yet: nobody can read what you write until you trust them. | | Mac `Keyring.swift` |
| Swipe | **Rename…** · **Remove…** | Rename asks for the new alias; Remove confirms with "Removing ann: it reads nothing you write from now on, and you read nothing it writes. What it already read stays read. Your sender key is rotated, and everyone you still trust is re-keyed." Both pass the passphrase gate | K-6, E-5, K-11 |
| Add | none on the phone: trust is reached from an offer or a member (K-5) | | K-20; question Q5 |

**Reused.** `Keyring.swift` words and gate. **Adapted.** A list with swipe actions.

### S12. Review a computer's nodes

**Purpose.** Once a computer has approved this phone (H-14), the phone reviews that computer's
authenticated node names and fingerprints once, and trusts them to read (IO-17, H-15).

![S12 Review a computer's nodes](ios-app-screens/12-computer-review.svg)

| Element | Words | Does | Governs |
|---|---|---|---|
| Title | studio's nodes | | |
| Lead | studio approved this phone. Its agent nodes now let this phone read and drive their Sessions. Review the nodes studio lists, then trust them to read what you write. | | IO-17 |
| Computer | studio, its fingerprint card | | IO-17 |
| Eyebrow | NODES STUDIO LISTS | | |
| Node row | the name its owner gave it, fingerprint art and grouped fingerprint | | IO-17, H-15 |
| What trusting does | Trusting these nodes lets each read what you write in every room you share with it, now and later. They get read only: this phone has no Sessions, so there is nothing on it to drive. studio keeps this list current: a node it adds is trusted, a node it removes is removed, and a replaced fingerprint is a new node. Your aliases are kept. | | IO-17, E-5 |
| Keyring gate | as S9 | | K-11–K-13; question Q6 |
| Buttons | Not Now · Trust These Nodes | | |
| Result | You now trust studio's 3 nodes. Pending: claude@studio is not Ready on studio yet. | | IO-17 "report incomplete application truthfully" |

**Reused.** The fingerprint card. The Mac's `ComputerTrust.swift` is daemon-to-daemon pairing
(ADR-035); none of its views fit the phone, and its words are not reused here. **New.** The
screen.

### S13. Computers

**Purpose.** The computers that have delegated to this phone, the state of each list, and what is
pending (IO-6, IO-17, H-15, H-16).

![S13 Computers](ios-app-screens/13-computers.svg)

| Element | Words | Does | Governs |
|---|---|---|---|
| Title | Computers | | |
| Lead | A computer you approve this phone on lets this phone read and drive its agents' Sessions. Its own app's node is never included. | | IO-17 |
| Row, approved and reviewed | studio · "3 nodes · kept current" | Push the node list (S12 layout, without the review buttons) | IO-17 |
| Under it, the list's changes | STUDIO'S LIST, KEPT CURRENT · "added omp@studio · 2 Dec" · "renamed codex-old to codex@studio · 1 Dec" · "claude@studio replaced: shown as a new node · 30 Nov" · "removed …" | | IO-17 |
| Row, waiting for review | ▲ mini approved this phone · Review its nodes before they can read what you write · **Review** | Push S12 | IO-17; question Q7 |
| Row, pending | laptop · "1 change pending: laptop is off; it applies when laptop is back" | | IO-17 |
| Row, removed | ✕ studio removed this phone (see S19) | | IO-17 |
| Empty | No computer has approved this phone. To steer a computer's agents from here, approve this phone on that computer with this phone's fingerprint (You). | | H-14 |

**New.** The screen.

### S14. Alerts while closed

**Purpose.** Turn alerts on knowing what that reveals, see which rooms cannot alert, and see the
senders' state (IO-10, IO-11, H-13).

![S14 Alerts](ios-app-screens/14-alerts.svg)

| Element | Words | Does | Governs |
|---|---|---|---|
| Title | Alerts while closed | | |
| What it is | When Vox is closed, iOS stops it and nothing syncs. An always-on member node can then send this phone a generic alert, "New activity", when a room it is in gets a post. The alert never says which room, who, or what. Opening Vox syncs, and a room may still wait for a member. | | IO-10, IO-5 |
| What it reveals | The always-on member that sends alerts learns this phone's alert registration and when each alert is sent. Apple learns when an alert is sent to this phone. Neither learns a room's name, a sender or a message. | Said before the switch is turned on | IO-11, H-13 |
| Switch | Alerts while closed | Off → on asks iOS's permission once (system dialog), then registers with each sender | IO-10, IO-11 |
| Eyebrow | SENDERS | | |
| Sender row | relay · fingerprint art · "registered" · or "not registered: <vox-core sentence>" · or "registration pending: relay is not reachable yet" | | IO-11 "observed sender failures described truthfully" |
| Eyebrow | ROOMS | | |
| Room row | family · "alerts while closed" · or · ▲ release · "no alerts while closed" | Tap: S8 | IO-11, H-13 |
| Footer | A room without an always-on member of the publisher's says "no alerts while closed" until its operator admits one. Joining on this phone never adds one. | | IO-11 |

There is no per-room switch (question Q23).

**New.** The screen. The Mac's `Notify.swift` posts local notifications and has no equivalent.

### S15. Alerts are off

**Purpose.** With iOS notification permission denied, say so once and offer Settings, without
asking again and again (IO-10, H-13).

![S15 Alerts are off](ios-app-screens/15-alerts-off.svg)

| Element | Words | Does | Governs |
|---|---|---|---|
| Banner on S14 and a line on S10 | ▲ alerts off; open Vox to sync | | IO-10 exact words |
| Explanation | iOS has notifications for Vox turned off, so this phone gets no "New activity" alert while Vox is closed. Your rooms are not affected: open Vox to sync. | | IO-10 |
| Button | Open Settings | Opens iOS Settings at Vox's notification settings; Vox asks nothing again | IO-10 |
| Switch | Alerts while closed, off; turning it on while permission is denied shows this screen instead of a prompt | | IO-10 |

Nothing in a room says the room is broken because alerts are off (IO-10).

**New.** The screen.

### S16. "New activity" on the Lock Screen

**Purpose.** What a closed phone shows when an always-on member sends an alert (IO-10, H-12,
H-13).

![S16 New activity](ios-app-screens/16-new-activity.svg)

| Element | Words | Governs |
|---|---|---|
| Notification | Vox · New activity | IO-10 |
| Actions | none: no reply, no approve, no preview, on a locked phone or an unlocked one | IO-10 |
| Tap | iOS asks for device unlock; Vox opens at S4 with "Syncing…" (question Q12) | IO-10 |
| Grouping | iOS groups them under Vox; Vox sets no thread or room (the push carries none) | IO-10, R-10 |

**New.**

### S17. Sessions waiting

**Purpose.** See which Sessions wait on the person without opening each room (H-19), and pick a
Session inside a room (LY-1, LY-3, CL-2).

![S17 Sessions waiting](ios-app-screens/17-sessions-waiting.svg)

| Where | Words | Does | Governs |
|---|---|---|---|
| Rooms (S4) | the room's mark `@!`, the badge in `accent`, the preview "a Session needs you" or "2 Session requests need you" | Tap opens the waiting Session (question Q2) | CL-2, MK-1 |
| Room's tab row, under the title | **General**, then one tab per open Session this node may drive, labelled by the node's alias (and the Session's name when the node has several): "! codex@studio · waiting on you", "claude@studio"; then **Ended ▾** | A tab shows that Session (S18); General shows the room | LY-1, LY-3, Mac `RoomTabs` |
| Ended menu | Ended (2 on this page) · Next history page · each ended Session's label | Shows an ended Session's transcript, read only | SE-5, LY-3 |
| More open Sessions | Open Sessions › More open Sessions | Pages the list, bounded and lazy | IO-19 |
| A Session this node cannot drive | no tab (CL-3); in General its opening is not drawn (LY-4) | | CL-3 |
| No Session to drive | no tab row at all | | LY-1 |

**Reused.** `RoomTabs` (`Sessions.swift`) words and order; its horizontal `ScrollView`
without AppKit scroller arithmetic. **New.** Tapping a room row that waits only on a Session goes
straight to it.

### S18. A Session

**Purpose.** Read the transcript, and approve or reject, answer, type a prompt, or interrupt: the
five controls of IO-19 (read the transcript is the fifth), and no others (H-19).

![S18 A Session](ios-app-screens/18-session.svg)

| Element | Words | Does | Governs |
|---|---|---|---|
| Title | codex@studio; under it "release-notes · 3f0c25bf · open" | | SE-3 |
| Transcript | the current turn's prompt, labelled "robert-mac · prompt" by who typed it; each tool step folded to one line (SF Mono) with **Details**; replies, questions and approvals in full | Details shows the full input and output, paged at Unicode boundaries | SC-1, LY-5, DR-1.1 |
| Older entries | **Earlier entries** at the top | Loads the page before; the current turn is always whole, from its prompt to its end | DR-1.1, IO-19 |
| History limits | "Earlier steps were removed after 2 days, this room's Session-step retention." · "Earlier activity is not available to this phone: drive was given on 2 Dec." · "Loading…" | | IO-19, SC-2a, SE-5 |
| Approval card | eyebrow **APPROVAL**, what it asks ("Run: git push origin release/v0.5.0-beta.1"), **Approve** · **Reject**, field "Why (optional, told to the model)" | Approve or reject; the outcome replaces the buttons: "approved here", "rejected here", "answered in the terminal: approved", "answered in Vox by robert-mac: approved", "expired: the session moved on before an answer" | DR-1.4, DR-4, Mac `RequestView` |
| Question card | eyebrow **QUESTION**, each part's text and its options as buttons; **Send answers** for several parts | Answers | DR-1.5, Mac `RequestView` |
| Wait | Sending your answer… | | Mac `RequestView` |
| Composer | the field "Prompt to codex@studio", **Send**; above it, **Interrupt** | Send types the text into the session as its operator; Interrupt interrupts the turn it is running | DR-1.2, DR-1.3 (Esc only) |
| A prompt beginning with "/" | refused before sending: "Slash commands are sent from a computer." | | IO-19; question Q13 |
| Waits | Sending to codex@studio… · Interrupting codex@studio… | | Mac `SessionComposer` |
| Outcomes | "codex@studio · release-notes · 3f0c25bf: …" (vox-core's words), "not delivered to …: …", "not sent to …: …", "no answer from …: it may or may not have been delivered" with the text kept in the field | Never resent by itself | DR-6, D13, Mac `driveResult` |
| No drive | "Only members codex@studio trusts with drive see inside this Session." | | CL-3, Mac `Timeline` |
| Absent | Stop, the paperclip, slash commands, receiving files | not shown, not greyed | IO-19 |

**Reused.** `SessionEntryRow` and `PagedSemanticText` (`Sessions.swift`), `RequestView`
(`SessionDrive.swift`) as is, `SessionPages.swift` as is (Foundation only), and
`SessionComposer` without the paperclip, Stop and slash commands, its `.onExitCommand` replaced by
the Interrupt button. **New.** The slash refusal.

### S19. Removed: what the phone shows after Remove Phone

**Purpose.** When any paired computer runs Remove Phone (H-16), the phone learns it the next time
it reaches one of them, and says what changed (IO-17, H-16). If the phone was lost, nobody may
see this; it is drawn for the case where the person removed a phone they still hold.

![S19 Removed](ios-app-screens/19-removed.svg)

| Where | Words | Governs |
|---|---|---|
| Computers (S13), the removed computer's row | ✕ studio removed this phone on 7 Dec at 14:02. | IO-17 |
| Under it | Its nodes and every computer studio is paired with no longer let this phone read or drive. Live drive stopped, and Session keys were changed. Alerts from its always-on members stopped. Approving this phone again needs a fresh approval on a computer. What this phone already read stays here. | IO-17, SC-2b, E-5 |
| Applied versus pending | Applied on: studio, laptop. Pending: mini is off; it applies when mini is back. (from what the phone observes; "Not known yet" when it has not heard) | IO-17, K-21 |
| This phone's own keyring | Your keyring still trusts studio's 3 nodes, so they can still read what you post in rooms you share. **Remove studio's Nodes from Your Keyring…** (passphrase gate) | K-6, K-11; question Q21 |
| A Session that was open | its tab disappears from the tab row (CL-3); if open on screen, "You no longer have drive for this Session: studio removed this phone." and the composer and cards are gone | SC-2b, CL-3 |
| Alerts (S14) | sender row "registration removed by the sender"; the switch stays on only for senders that still hold a registration | IO-17 |
| Rooms | unchanged: room membership is separate; nothing is evicted | IO-17 |

**New.** The screen state.

## What is reused from `apps/macos/Vox`, adapted, or new

| Mac source | On the phone |
|---|---|
| `Theme.swift`, generated `VoxTokens` from `assets/theme/vox-tokens.json` | Reused: the same generator and token names; the AppKit pieces (`NSFont`, accessibility display options) become their UIKit equivalents |
| `Timeline.swift` (`TimelineItem`, `TimelineTime`, `FfiSessionGapStatus` words) | Reused; its `NodeModel` extension is the phone's own model over `VoxNode` |
| `MainWindow.swift` `RoomRow`, `RoomTime`, `MessageRow`, `ThreadSummaryLine`, empty room state, inspector member rows | Adapted to iOS `List` rows and pushed screens |
| `Composer.swift` `ComposerInput.tokens`, `ComposerAddress` | Reused; the popover becomes a `Menu`; `ShiftReturnAddsLine` (AppKit) is not used |
| `Sessions.swift` `RoomTabs`, `SessionEntryRow`, `PagedSemanticText` | Reused with AppKit removed |
| `SessionDrive.swift` `RequestView`, `SessionComposer`, `driveResult` words | `RequestView` reused as is; `SessionComposer` adapted to the IO-19 subset |
| `SessionPages.swift` | Reused as is |
| `Keyring.swift`, `KeyringCard.swift`, `NodeCard.swift`, `Offers.swift`, `CompareField.swift` | Words, comparison and passphrase gate reused; views adapted to sheets and swipe actions |
| `Commands.swift` `RoomForm` (join) | Adapted to a sheet |
| `RootView.swift` (welcome, new node, unlock) | Words adapted to a phone's single node |
| `ComputerTrust.swift` | Not reused: it is daemon-to-daemon computer pairing (ADR-035), which the phone does not do |
| `RoomAsk.swift` | Not reused: it is the "which room is this repo in?" dialog (ADR-031 RM), which a phone never meets. The ask of H-8 is an agent-comms `ask` message, new on the phone |
| `Notify.swift` | Not reused: local notifications; the phone shows only the remote "New activity" |
| New on the phone | privacy cover; QR show and scan; the ask card and answer composer; delivery and alerts section; Computers and computer review; Alerts and Alerts are off; the Lock Screen alert; the Removed state; the slash refusal |

## Questions for the decider

Each needs his choice; every screen above is drawn with the recommended default.

1. **Q1. The app's top level.** (a) One stack: Rooms is the root, You is a button on it
   (recommended: it mirrors the Mac's one window, W-1, and a chat app's list). (b) A tab bar:
   Rooms, Sessions, You. (c) A tab bar: Rooms, Keyring, You.
2. **Q2. Where a waiting Session takes the person.** (a) Tapping a room whose only wait is a
   Session opens that Session; otherwise the room opens at General (recommended: fewest taps
   for IO-1's first purpose; it makes a phone exception to ADR-033 LY-4, "A room MUST open at
   General"). (b) Always open at General (LY-4), the waiting tab marked. (c) A separate
   "Waiting" list across rooms (against LY-3's "no list of Sessions").
3. **Q3. Which asks mark a room.** (a) An `ask` addressed to this node keeps its room marked `@`
   (`@!` when urgent), in the stronger accent with the ask as its preview, until it is answered,
   read or not; a room-wide ask is shown as an ask card but marks nothing (recommended: H-8 says
   "unanswered", and a room-wide ask is not the person's alone; it extends ADR-033 MK-1, which
   marks only unread). (b) Every unanswered ask, addressed or not. (c) As the Mac does today:
   only while unread.
4. **Q4. The Mac and the TUI for Q3.** (a) The same rule on the Mac and in the TUI, in a
   separate story (recommended: ADR-028 E-1). (b) Phone only.
5. **Q5. The grant the phone gives.** (a) Read only, with no "read + drive" choice and no Add on
   the keyring, because the phone has no Sessions (recommended). (b) The full K-16 choice, read or
   read + drive, as on the Mac.
6. **Q6. The passphrase for a computer's later list changes.** (a) Asked once, at S12's review;
   later additions and removals by that computer apply without asking (recommended: IO-17's
   "without another per-node review", like My Computers between daemons). (b) Each later change
   waits under the computer's row until the person types the passphrase (K-11 strictly).
7. **Q7. Where a computer's approval first shows.** (a) A badge on the You button and a row
   under Computers with Review (recommended: the room list rule of W-2 stays as it is). (b) A row
   at the top of Rooms. (c) In the room it arrived through, like a trust offer (K-15).
8. **Q8. How the phone knows which nodes may send alerts.** (a) The fingerprints of the
   publisher's always-on member nodes are part of the signed app build, shown under Senders
   (recommended: IO-11 names exactly those nodes, and it adds no announcement to the protocol).
   (b) A member node says in the room that it sends alerts, and the person confirms it once at
   S14. (c) The person pastes a sender's fingerprint.
9. **Q9. What the app calls that node.** (a) "always-on member" (recommended: ADR-057's and
   RL-4.9's term). (b) "alert sender". (c) Its alias only.
10. **Q10. When a room "has an always-on member" for H-9's delivery sentence.** (a) Only when
    one of Q8's senders is a member: the app says "Vox knows of no always-on member" otherwise,
    which stays true (recommended). (b) A member's own claim in its `hello`. (c) No per-room
    sentence; one general sentence on You.
11. **Q11. Files, services and link cards on the phone.** (a) Shown read-only: a file's card with
    its note and the thumbnail carried in the message, a service's name and sharer, a link card
    as received; "Open it on a computer"; the phone pulls, forwards and fetches nothing, and its
    own posts carry no link card (recommended: none is in IO-19's chat list). (b) Pull and Quick
    Look images and files addressed to the phone. (c) Hide them.
12. **Q12. What returning shows.** (a) After device unlock or a tapped alert, the screen the
    person was on, read again; a tapped alert opens Rooms (the push names no room) (recommended).
    (b) Always Rooms.
13. **Q13. A Session prompt that begins with "/".** (a) Refused before sending: "Slash commands
    are sent from a computer." (recommended: IO-19 keeps them on the desktop). (b) Sent as typed
    text, which the harness may run as a command.
14. **Q14. The room's tab row on the phone.** (a) LY-1 as on the Mac: General, a tab per
    drivable open Session, Ended (recommended). (b) General and one Sessions list (ADR-029 CL-2's
    old shape, removed by LY-3).
15. **Q15. The words under a post nobody has read.** (a) R-6's words, "only on this machine" and
    "on N of M members' nodes" (recommended: E-1). (b) "only on this phone".
16. **Q16. Room actions on the phone.** (a) Join and Leave only; no New Room, Rename, Retention,
    Admins or End (recommended: IO-18 and IO-19's chat list; Leave because a joined room must be
    leavable, for instance after an R-3 clash). (b) Join only. (c) The Mac's whole Room menu
    (M-21).
17. **Q17. QR codes.** ADR-057's amendment table moves ADR-028 K-1 and K-5's QR display and
    scanning to v0.5.0 with the iOS app, but no H story builds them. (a) Show this node's
    fingerprint as QR (S2, S10), scan a fingerprint in Compare (S9) and a room link in Join (S5),
    under a new story; the camera permission is asked on first Scan (recommended). (b) Show only;
    no camera. (c) Neither; amend the table to a later release.
18. **Q18. The node name at first run.** (a) Pre-filled "iphone", editable (recommended). (b)
    Empty, to be typed. (c) The device's model name.
19. **Q19. Shapes.** (a) Vox's buttons and cards use the Mac's `VoxButtonStyle` and card
    outline (radius 5), and the system's chrome (navigation bar, sheets, switches, grouped lists)
    keeps iOS 27's shapes; the token file gives every colour, face and spacing (recommended: the
    Mac's style reused, L-1a). (b) Everything in iOS 27's own shapes, capsule buttons included.
    (c) Everything restyled to radius 5 and 10, the grouped lists and sheets included.
20. **Q20. Text size.** ADR-028 L-1b scales the conversation only, by ⌘+ and ⌘−. (a) On the phone,
    Dynamic Type scales every screen as iOS does (recommended: accessibility, and the phone has
    no ⌘). (b) Dynamic Type scales the conversation only.
21. **Q21. The phone's own keyring after Remove Phone.** (a) Unchanged, with "Remove studio's
    Nodes from Your Keyring…" offered (recommended: a keyring change is the person's, K-6, K-11).
    (b) Removed automatically when the phone learns of the removal.
22. **Q22. Light mode.** (a) Dark always, whatever the system appearance (recommended: L-2). (b)
    Follow the system with a light theme, which needs light values in the token file.
23. **Q23. A per-room alerts switch.** (a) None in v0.5.0: every room a sender holds alerts
    (recommended: KISS, and IO-11 names none). (b) A switch in S8 that removes the room from the
    registration.
24. **Q24. Sign Out on the phone.** (a) None: the phone holds one node, and deleting the app
    deletes it (recommended). (b) ADR-028 E-4's Sign Out, which on a phone would leave a node on
    the phone that nothing can choose again.

## The amendment ADR-057 is to receive

Once the decider approves this design, ADR-057's "What is deliberately not designed here" is to
read:

> The screens are designed in
> [docs/design/ios-app-screens.md](../design/ios-app-screens.md), approved by the decider on
> <date> on #1622, with his answers to its questions Q1–Q24. They follow ADR-028.

and every answer that differs from a recommended default is to be applied to the screen it names
before the stories that build that screen start. This document does not amend ADR-057 itself.
