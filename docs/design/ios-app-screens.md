# The iPhone app's screens

Authority: [ADR-057](../adr/ADR-057-the-ios-app.md) IO-1–IO-19 and H-5, with the decider's rulings
for ADR-057 Amendment 1 (question forms, 2026-12-08 and 2026-12-09, R1–R16 below), designed from
[ADR-028](../adr/ADR-028-one-experience-keyring-rooms-services-files.md) (one experience), with
[ADR-014](../adr/ADR-014-macos-client.md) M-19–M-25 and M-34,
[ADR-029](../adr/ADR-029-sessions-and-the-repo-room.md) DR-1 and CL-1–CL-3,
[ADR-033](../adr/ADR-033-the-repo-room-is-where-agents-work-together.md) TH, MK, CO and LY, and
[the decider's interview answers](../ux/v040-ux-interview-decisions.md).
Work item: [#1622](https://github.com/robertelee78/vox/issues/1622), key
`robertelee78/vox:ADR-057:S2:H-5`.
Status: **approved** by the decider on 2026-12-09, by question form (R16): he chose "Approve it,
with the proposed light colours; adjust details as screens get built". The proposed light values
below are accepted; details may be adjusted as the screens are built. Nothing here is built. No
question for the decider remains open.

The mockups are static SVG drawings, 390 × 844 points (a 6.1-inch iPhone's viewport), made from
this document's words and the token file's colours, in [`ios-app-screens/`](ios-app-screens/).
Every screen is drawn dark; the room list, a room and a Session are drawn light as well, with the
accepted light values (see [Light appearance](#light-appearance)). They show the look and the
words; they are not renders of an app and not product proof. No iPhone app exists yet, so
ADR-014 M-34's offscreen renders from demo data are to be made once the app target exists (H-6),
from a scratch data root, and are to replace these drawings for the release notes.

## The rulings this design applies

The decider's answers, by question form; where he typed words they are quoted, otherwise "the
option he chose" is described.

- **R1. No Apple push.** "the entire intent of this tooling is to make it so that there's not a
  centralized server that's eavesdropping on anything that you're doing". No server, no device
  token, no registration, no sender. (His first choice of a background wake with a local alert is
  replaced by R14.)
- **R2. No typed "always-on member".** "there is no typed entity of \"always on member\" -- but
  yes, you only see messages from your join forward". The app names nodes by the person's alias
  and gives one general sentence about delivery. (S8, S10)
- **R3. Screens.** The options he chose: one navigation stack with Rooms as the root and a You
  button, no tab bar; a room always opens at General, a waiting Session's tab marked; marks clear
  on read, as every client does today (ADR-033 MK-1 unchanged); the phone grants read only; the
  passphrase is typed once when reviewing a computer's node list, and that computer's later
  additions and removals apply without asking; a computer's approval first shows as a badge on
  You and a row under Computers with Review; after device unlock the person returns to the screen
  they were on; the room's tab row is the Mac's; the words under an unread post are the Mac's; the
  node name is pre-filled "iphone"; Vox's buttons and cards keep the Mac's style while system
  chrome keeps iOS 27's shapes; Dynamic Type scales every screen; after Remove Phone the phone's
  keyring is left as it is, with an offer to remove that computer's nodes. (His choices about
  alerts are moot under R14.) *(The computer node-list review, its badge and Remove Phone are
  withdrawn by ADR-057 amendment 3: the phone is a computer, with My Computers as the Mac has
  it; S12, S13 and S19 are its screens.)*
- **R4. Files and text.** "the phone should be able to interact over vox, and share files/text
  but no other services sharing or network sharing." (S6, S26)
- **R5. Room actions.** He chose "Everything the Mac's Room menu has". Creating a room uses
  anchors the person gives; no nearby search (IO-14). (S20–S25)
- **R6. Appearance.** Follow the system, light and dark. (Light appearance)
- **R7. QR.** Show this node's fingerprint as a QR code, scan a fingerprint when comparing, scan a
  room link when joining; the camera permission is asked on first scan. (S2, S5, S9, S10, S28)
- **R8. Erase.** An "Erase This Phone's Node" action in You, after a confirmation, deletes the node
  and its rooms from the phone. (S27)
- **R9. Slash.** A Session prompt that begins with "/" is sent as typed; the harness may run it as
  a command. The phone has no slash-command menu. (S18)
- **R12. The first TestFlight build.** He chose "Chat, asks/answers and local alerts only. Files,
  Room menu, light/dark and QR follow before final v0.5.0"; with R14 the first build has no
  alerts. It carries S1–S11 without files, the Room menu, light appearance or QR; computers and
  Sessions (S12, S13, S17–S19) come with final v0.5.0 (IO-19).
- **R13. Erase tells the rooms first.** He chose: tell the rooms it can reach that this phone is
  leaving, then erase, and erase anyway if some are unreachable. Computer access is withdrawn
  separately, by Remove Computer on another computer of the group (ADR-057 amendment 3). (S27)
- **R14. No alerts in v0.5.0.** He chose "Drop background alerts from v0.5.0 now; catch up on open
  only". No push, no background refresh, no local alert, no notification permission request. The
  node never runs in the background (IO-13 unloosened); the app catches up when opened and says
  so. (S8, S10)
- **R15. The rest of the Mac's Room menu.** He chose to add the four actions the built Mac app has
  beyond ADR-014 M-21: Pause, Resume, Remove or Readmit Member, and Anchors, "with the Mac's
  words". (S29–S31)
- **R16. This design** is approved, with the proposed light colours; details may be adjusted as
  screens are built.

## What the app is, in one paragraph

The phone is its own node (IO-2, IO-16): one node, named at first run, that every screen acts as
(ADR-028 E-4). It joins or creates rooms one at a time (IO-18, R5), reads, posts and shares files
in them like a chat app (R4), answers asks, and, once it is paired with the person's computers
(IO-17), steers their agents' Sessions with five controls (IO-19). A closed phone runs nothing:
Vox catches up when it is opened, and shows no alert of any kind (R14). Secrets are open only
while the phone is unlocked (IO-13).

What the app does not have in v0.5.0, and so does not show at all (absent, never greyed): calls
and search (IO-9), alerts and notifications of any kind (R1, R14), nearby search (IO-14), sharing
services, forwarding, tunnels and the family LAN (R4), a Session's Stop and file exchange with a
Session (IO-19), and the decision record.

## Rules every screen follows

- **One experience (ADR-028 E-1, E-2).** The same words as the Mac app and the TUI: node,
  fingerprint, keyring, alias, room, room link, passphrase, Session, file, trust, remove. Never
  "contact", "channel", "invite", "verified", "block" or "untrust". Where the Mac already says a
  thing, the phone says it in the same words; the Mac source each sentence comes from is named.
- **Nodes by alias (K-3, R2).** A keyring node is named by the person's alias for it; a node not
  in the keyring by its presented name with its fingerprint and "not in keyring".
- **Glyph and word (E-6, L-4).** Every state is a glyph and a word, never colour alone: `⇄` each
  trusts the other, `→` this node trusts it, `·` not in keyring, `▲` attention, `✕` danger.
- **One sentence from vox-core (E-7).** A refusal or failure is vox-core's sentence, shown as
  given; the app may capitalise it and end it with a full stop. The examples below are sentences
  vox-core says today (for instance "the passphrase is wrong — check it and type it again").
  Where vox-core has no sentence yet for a new refusal (Erase), the story
  that builds it writes it in vox-core, and this design gives the words it is to say.
- **Tokens (L-1, M-25).** Every colour, face, spacing and motion value comes from
  `assets/theme/vox-tokens.json` through the generated `VoxTokens`, as on the Mac. The app follows
  the system's appearance, light or dark (R6); the light values are below.
- **iPhone, iOS 27, system components first.** `NavigationStack`, `List`, sheets with detents,
  `Menu`, `TextField`, `SecureField`, `confirmationDialog`, `.swipeActions`, `.contextMenu`,
  `PhotosPicker`, `fileImporter`, `QuickLookPreview`, `DataScannerViewController`, the system
  share and paste controls, and the system's Settings link. iPhone only, portrait and landscape,
  no iPad layout (IO-7). The Mac's keyboard map and ⌘K palette (M-19, M-20) have no phone
  equivalent; every action is a visible control instead.
- **Text size (R3).** Dynamic Type scales every screen, as iOS does; ADR-028 L-1b's
  conversation-only scaling is the Mac's.
- **Accessibility (M-25).** Every control has a label that says its state in words; VoiceOver reads
  a message row as the Mac's `MessageRow.spoken` does ("ann, to you, urgent, at 14:02: …").
  Reduce Motion, Reduce Transparency and Increase Contrast are honoured as `Theme.swift` does.
- **Truth about reach (ADR-012, IO-4, IO-5, R2, R14).** Nothing waits on, fails on, or blames an
  anchor that was not needed. Nothing presents delivery as instant or guaranteed, and nothing
  suggests Vox does anything while it is closed.

### Surfaces and tokens

| Surface | Token | Where it comes from |
|---|---|---|
| Room list, room timeline, Session transcript | `bg.base` | L-6: the timeline and content panes |
| Sheets (Join, New room, Trust, passphrase), grouped list cells | `bg.panel` | L-6: the sidebar and sheets |
| Navigation bar, tab row, composer bar | `bg.raised` under the system glass material | L-6: the toolbar may use the system material |
| Composer field | `bg.overlay` with a `line.hair` edge | ADR-033 CO-1 |
| Hairlines between rows and surfaces | `line.hair` | L-6 |
| Text | `text.primary`, `text.secondary`, `text.muted` | L-2 |
| Focus, "live" (connecting, syncing, a key arriving, a file verifying), unread badges, the addressed-to-you bar | `accent`, `accent.deep` | L-3, ADR-033 LY-10, Mac `RoomRow` |
| Something waits on the person | `attention` with `▲` | L-2 |
| Refused, removed, failed | `danger` with `✕` | L-2 |
| Running text | SF Pro (`app.text`); a row's time and preview `app.small` | L-7 |
| Fingerprints, links, addresses, commands | SF Mono (`app.mono`), and only those (ADR-033 LY-10) | L-7 |
| Eyebrow labels (`MEMBERS`, `ASK`) | `app.eyebrow` | L-7 |
| Sheet and screen titles | `app.title` | L-7 |
| The first-run heading only | Inter Display 800 (`app.heading`) | L-7 |
| Spacing | 4, 8, 12, 16, 20, 24, 32 | L-1a |
| Vox's own cards (ask, trust offer, request, file, fingerprint) | radius 5 with a `text.muted` outline, as the Mac's `CardOutline`; grouped sections and sheets radius 10 | L-1a, R3 |
| Buttons | the Mac's `VoxButtonStyle`, radius 5: a screen's main action filled `text.primary` with its label in `bg.base`; others `bg.overlay` with a `text.muted` edge; destructive labels `danger`. Navigation-bar buttons and the app's tint are `text.primary`, never the accent | L-3, Mac `Theme.swift`, R3 |
| Switches | the system switch, tinted `text.primary` | L-3 |

## Navigation

The app is one navigation stack whose root is **Rooms** (R3). Everything else is pushed from it
or shown as a sheet over it.

```mermaid
flowchart TD
    Launch(["Launch"]) --> HasNode{"Phone has a node?"}
    HasNode -->|no| S1["S1 Welcome: make your node"]
    S1 --> S2["S2 Your node is ready (fingerprint QR)"]
    S2 --> S4
    HasNode -->|yes| S3["S3 Opening after unlock"]
    S3 -->|"the screen the person was on, catching up"| S4["S4 Rooms"]
    Lock(["Phone locks or Vox leaves the screen"]) --> Cover["Privacy cover, node stopped"]
    Cover -->|"device unlock and return"| S3

    S4 -->|"+ › New Room…"| S20["S20 New room (sheet)"]
    S4 -->|"+ › Join Room…"| S5["S5 Join a room (sheet)"]
    S5 -->|Scan| S28["S28 Scan a QR code"]
    S20 -->|created| S6
    S5 -->|joined| S6
    S4 -->|"a room, always at General"| S6["S6 Room: General"]
    S4 -->|"You button"| S10["S10 You"]

    S6 -->|"Answer on an ask"| S7["S7 Ask thread and answer"]
    S6 -->|"trust offer: Trust…"| S9["S9 Trust a node (sheet)"]
    S9 -->|"Compare › Scan"| S28
    S6 -->|"room title"| S8["S8 Room details"]
    S6 -->|"⋯ Room menu"| S21["S21 Room menu"]
    S21 --> S22["S22 Rename"]
    S21 --> S23["S23 Retention"]
    S21 --> S24["S24 Admins"]
    S21 --> S25["S25 Leave, End for Everyone"]
    S21 --> S29["S29 Pause, Resume"]
    S21 --> S30["S30 Remove or Readmit Member"]
    S21 --> S31["S31 Room Anchors"]
    S31 -->|Scan| S28
    S6 -->|"paperclip, a file card"| S26["S26 Files"]
    S6 -->|"tab row: a Session"| S18["S18 A Session"]
    S17["S17 Sessions waiting: marks in Rooms, the marked tab"] --- S6
    S8 -->|"a member: Trust…"| S9

    S10 --> S11["S11 Keyring"]
    S10 --> S13["S13 My Computers"]
    S10 -->|"Erase This Phone's Node…"| S27["S27 Erase: tell the rooms, then erase"]
    S27 -->|"erased; rooms not told are named"| S1
    S13 -->|"Add Computer: a pasted code"| S12["S12 Review and Trust This Computer"]
    S12 --> S13

    Removed(["Another computer of the group removes this phone"]) --> S19["S19 Removed, then Retire"]
    S19 --- S13
    S19 --- S18
```

## Screens

Each screen gives its purpose, its mockup, the words the person sees (labels, empty states, waits
and refusals), what each control does, the ADR line or ruling that governs it, and what is reused
from `apps/macos/Vox` or new. "Reused" means the SwiftUI view or its words carry over with platform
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
| Eyebrow, field | NODE NAME · field pre-filled `iphone`, editable | The name members see by default | K-3, R3 |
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

### S2. Your node is ready

**Purpose.** Show the new node's fingerprint, as text and as a QR code, so the person can give it
to the people and computers that will trust it (H-6, R7, K-1).

![S2 Your node is ready](ios-app-screens/02-node-made.svg)

| Element | Words | Does | Governs |
|---|---|---|---|
| Title | Your node is ready | | |
| Node | iphone · Ready | | |
| Eyebrow | FINGERPRINT | | K-1 |
| Fingerprint card | fingerprint art (5×5) beside the grouped 52 characters, four to a group, five groups to a line, SF Mono | Selectable | K-1, L-9 |
| QR code | the bare fingerprint as a QR code, dark modules on `text.primary` in dark and on `bg.overlay` in light | For a computer or a person to scan | K-1, R7 |
| Buttons | Copy Fingerprint · Share… | Copy puts the bare fingerprint on the pasteboard, as `vox id` prints it; Share opens the system share sheet with the same text | K-1 |
| Hint | People who add this fingerprint to their keyring let you read what they write. To steer your computers' agents from this phone, pair it with a computer in You › My Computers. | | K-1, IO-17 |
| Primary button | Continue | To S4 | |

**Reused.** The fingerprint card (`NodeCard.swift`/`KeyringCard.swift` layout and
`vox_text::fingerprint` through FFI `grouped`). **New.** The QR code and the share sheet.

### S3. Opening after unlock, and the privacy cover

**Purpose.** After the phone was locked or Vox left the screen, device unlock alone reopens the
remembered identity (IO-13, H-6), with no second Face ID prompt, at the screen the person was on
(R3).

![S3 Opening after unlock](ios-app-screens/03-opening.svg)

| State | What the person sees | Governs |
|---|---|---|
| Vox leaves the screen or the phone locks | The node stops, keys are zeroized, and every screen is replaced by the **privacy cover**: the Vox mark (L-10) on `bg.base`, nothing else, so the app switcher shows no room, name or text. The cover rises as soon as Vox is not the active app (the app switcher, before the node stops), in a window above the app's, so it also covers any sheet, menu or confirmation dialog that is open | IO-13 |
| Returning after device unlock | The cover, then the screen the person was on, its content read again. While the node opens, the navigation bar's subtitle reads **Opening your node…** with a system spinner | IO-13, R3 |
| Catching up | Subtitle **Syncing…** in `accent` (live, L-3) while the node reconnects and fetches what arrived while Vox was closed; it clears when every reachable member has answered | IO-4, R14 |
| No member reachable for a room | That room's row reads **No member online yet; new messages arrive when one is** (never "anchor unreachable") | ADR-012 |
| Remembered credential missing (for example after the Keychain item was removed) | Sheet **Unlock node iphone**: Type node iphone's identity passphrase, or leave it empty for a node made with none. · secure field · **Unlock** · refusal: vox-core's sentence | K-10, Mac `RootView` |
| Profile unreadable | vox-core's sentence, with **Show Details** and **Copy** | E-7 |

**Reused.** The unlock sheet's words (`RootView.swift`, "Unlock node …"). **New.** The privacy
cover, the opening and syncing subtitles, and the no-member-online row line.

Raising the cover also ends editing, so the keyboard and its candidate bar go away; no field takes
focus back by itself when it comes down. The simulator journey cannot show the app switcher's
snapshot, so the physical-iPhone spike (SP-3, H-22) is to check: with a sheet open and the
predictive keyboard up, open the app switcher: the app's card shows the cover, no keyboard.

### S4. Rooms

**Purpose.** The rooms this phone holds, as one chat list, the newest activity first, with what
waits on the person marked (ADR-028 W-2, ADR-033 MK-1, IO-19, H-7, H-8, H-19).

![S4 Rooms](ios-app-screens/04-rooms.svg) ![S4 Rooms, light](ios-app-screens/04-rooms-light.svg)

| Element | Words | Does | Governs |
|---|---|---|---|
| Large title | Rooms | | |
| Leading button | the node's fingerprint art, labelled "You: iphone" | Opens S10 | E-4, R3 |
| Trailing button | `+`, a menu: **New Room…** · **Join Room…** | Opens S20 or S5 | R5, IO-18, Mac Room menu |
| Subtitle while opening or syncing | Opening your node… · Syncing… | | S3 |
| Row, line 1 | the room's shared name (semibold), its mark (`@` or `@!`), and the time of its newest message: the time today, "Yesterday", the weekday within the week, else the date | | W-2, MK-1, Mac `RoomRow`, `RoomTime` |
| Row, line 2 | a one-line preview "sender: text" ("new message" when this node cannot read it; a file previews by its note or name, "ann: menu.pdf"); when something waits, what waits instead (below) | | W-2 |
| Badge | the count of unread messages, else of what waits; `accent` when something waits on the person, `accent.deep` otherwise | | W-2 |
| Preview when a Session waits | a Session needs you · or, for several, 2 Session requests need you | | CL-2, Mac `RoomRow` |
| Preview when a trust offer waits | k2m9… joined · ann trusts it — trust? | | K-15, Mac `NodeModel.offerSaid` |
| Preview while preparing | Preparing room history · Preparing: waiting for relay | | Mac `RoomRow` |
| Swipe or long press | Mark as Read · Copy Room Link | Mark as Read acknowledges received messages through the captured arrival boundary; it does not answer asks or Session requests, or accept trust offers | R-8a, LY-9 |
| Tap a row | Opens S6 at General, a waiting Session's tab marked | | LY-4, R3 |

**Empty state.** Title **You are in no room yet.** and **Make a room and share its link, or join
one with the link and passphrase someone sent you.** with **New Room…** and **Join Room…** (the
Mac's `MainWindow` empty state, R5).

**Marks.** As on every client today (R3, MK-1): `@` an unread message addressed to this node; `@!`
that message is urgent, or a Session waits on this node. A mark clears when the message is read;
an ask is marked as any message is.

**Reused.** `RoomRow`, `RoomTime` and the preview rules (`MainWindow.swift`, `NodeModel.Room`),
laid out as an iOS `List` row; the Mac's empty state. **New.** The swipe actions in place of the
Mac's context menu, and the You button.

### S5. Join a room

**Purpose.** Join one room from its link and a separately typed passphrase (IO-18, H-7). The
passphrase is never read from a link or a QR code (IO-13).

![S5 Join a room](ios-app-screens/05-join.svg)

| Element | Words | Does | Governs |
|---|---|---|---|
| Sheet title | Join a room | | Mac `RoomForm` |
| Eyebrow, field | ROOM LINK · placeholder `vox://…` (SF Mono) | | R-4 |
| Field buttons | Paste · Scan | Paste uses the system paste control (no pasteboard prompt); Scan opens S28 and puts a scanned room link in the field | R-4, R7 |
| Eyebrow, secure field | PASSPHRASE | | R-4 |
| Hint | The room's passphrase, sent to you another way than its link. | | R-4, Mac `RoomForm` |
| When the passphrase is empty | No passphrase: anyone with the link can join. | | Mac `RoomForm`, ADR-005 J-2 |
| Buttons | Cancel · Join | Join is enabled once a link is given | |
| Wait | Joining the room… | | Mac `RoomForm` |
| Wait after joining | the room opens at once with **Preparing room history** and, if said, **Waiting for relay.**; "the room is refreshing saved history; retry" is waited on, never shown as a failure | | H-7 |
| Refusals | vox-core's sentence, for example "the passphrase is wrong — check it and type it again"; "that room has ended — a member or its board said so — so it takes nobody in"; the name clash of R-3 naming the room that holds the name | The sheet stays open with what was typed | E-7, R-3 |
| A `vox://` link tapped in another app | Opens this sheet with the link filled and the passphrase empty | | Mac `RoomForm` (`joinLink`) |

**Reused.** `Commands.swift`'s `RoomForm` words for joining, adapted to a sheet with a medium
detent. **New.** Paste and Scan.

### S6. A room: General

**Purpose.** Read, post and share files in a room like a chat app (IO-1, H-7, R4): messages with
their authors, older pages on demand, the trust offers of members, asks, file cards, and the
composer.

![S6 Room](ios-app-screens/06-room.svg) ![S6 Room, light](ios-app-screens/06-room-light.svg)

| Element | Words | Does | Governs |
|---|---|---|---|
| Title | the room's shared name; under it "5 members · ⏱ 7 days" | Tapping the title opens S8 | R-1, R-7, LY-1 |
| Trailing button | `⋯`, the Room menu | Opens S21 | R5 |
| Tab row (only when the room has a Session this node may drive) | General, then one tab per open Session; a waiting one reads "! codex@studio · waiting on you" | The room opens at General with that tab marked (S17) | LY-1, LY-3, LY-4, R3 |
| Trust offer card, top of General | eyebrow TRUST OFFER; the node's fingerprint art and grouped fingerprint, its name and "· not in keyring"; "ann trusts this phone's node." or, for a newcomer, "k2m9 q7rt joined. ann trusts it."; buttons **Trust…** and **Dismiss** | Trust… opens S9; Dismiss is local and silent | K-7, K-15–K-18, W-2 |
| Message row | author by alias (bold; `you` for this node), time, `▲ urgent`, `to you`, `arrived late`; the text; under this node's own messages `read by ann, bea`, else `only on this machine` or `on 2 of 4 members' nodes` | Long press: **Reply in Thread**, **Copy**, the author's card (Trust…, Compare…) | R-6, R-9, TH-3, K-5, Mac `MessageRow`, R3 |
| Addressed to this node | an `accent` bar at the row's leading edge | | LY-10 |
| A thread's starting message | "3 replies · ann, bea · 14:20" | Opens the thread as a pushed screen (the phone has no right panel) | TH-2 |
| Reply quote | "re ann: see you at 7" in italics | Jumps to the quoted message; "re a message this room does not hold yet" when it is not held | R-9 |
| An ask | its own card: eyebrow **ASK**, "to you" when addressed, "from codex@studio · release-notes · 3f0c25bf", the question, and **Answer**; once answered "answered by you at 14:05", the answer quoted | Answer opens S7 | H-8, ADR-020 4.11 |
| A file | its card (S26) | Pulled, opened with Quick Look, saved | F-1–F-11, R4 |
| A service share | a read-only card: eyebrow SERVICE, the service's readable address (SF Mono), "by nas · ssh", and "Reach it from a computer: Vox on iPhone runs no forwards." No copy commands, no readiness ticks | none | S-1a, R4 (see "Services" below) |
| Older messages | **Earlier messages** at the top | Reads the page before, bounded and lazy | H-7, Mac `Timeline` |
| Retention line | "ann set retention to 7 days; older messages were removed" | | R-7 |
| Composer | one slim line: the paperclip on the left, the field, placeholder "Message family", on `bg.overlay`; the To and Urgent menu on the field; **Send** | The paperclip opens **Photos…** and **Files…** (S26); `@name` addresses a member, a leading `!` marks it urgent, each shown as a removable token; Send posts as this node | W-4, CO-1, CO-2, K-4, F-1 |
| To and Urgent menu | To: the room · To: ann · Urgent | | Mac `ComposerAddress` |
| Posting | the message appears at once with "sending…", then `only on this machine` until a member has it | | R-6 |
| Refusal on posting | vox-core's sentence under the composer in `danger` with `✕`; the text stays in the field | | E-7, D13 |
| Empty General | **Nothing has been said here yet.** | | |
| Room ended | **This room has ended.** and vox-core's sentence; the composer is gone | | E-7 |

**Services.** R4 gives the phone no services, forwards or tunnels. A service shared in the room is
still a statement on the room's log that every member's timeline shows (ADR-014 M-14), so the
phone shows it, read-only, by its readable address (S-1a), and offers nothing to copy or run:
ADR-028 S-3's commands and readiness ticks would describe a proxy and a forward the phone does not
have. This is chosen over hiding it so that the phone shows the room as every member sees it; it
needs S-3 amended for the phone (see the amendments below).

**Reused.** `MessageRow`, `ThreadSummaryLine`, the reply quote, `read by` and whereabouts words
(`MainWindow.swift`, `NodeModel.swift`), `TimelineItem` and `TimelineTime` (`Timeline.swift`),
and `ComposerInput.tokens` and `ComposerAddress` (`Composer.swift`) with its popover turned into a
`Menu`. **Adapted.** The thread opens as a pushed screen instead of the right panel (LY-6), and
the member pane moves to S8. **New.** The ask card (the Mac shows an ask as an ordinary message,
with its kind only in the inspector's work rows), the read-only service card, and the Room menu
button.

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

**Purpose.** Who is in the room and how each trusts this node; how messages reach this phone; the
room link (R-5, H-9, R2).

![S8 Room details](ios-app-screens/08-room-details.svg)

| Element | Words | Does | Governs |
|---|---|---|---|
| Title | the room's shared name | | |
| Facts | Retention · 7 days | | R-7 |
| Eyebrow | MEMBERS | | LY-6 |
| Member row | alias in `text.primary` bold with `⇄` (each trusts the other) or `→` (this node trusts it; "cannot tell yet" while unknown), or presented name in `text.secondary` with `·` and "not in keyring"; role `creator` or `admin`; "says it runs on macOS 27.1 (aarch64)" | Tap: the node's card with fingerprint, **Trust…** (S9), **Compare…**, **Remove…** | L-4, K-3, K-5, K-16, ADR-020 4.9b, Mac inspector |
| What each still has to do | for example "waiting for claude@studio to trust you" | | R-5, K-21 |
| Eyebrow, text | HOW MESSAGES REACH THIS PHONE · Vox keeps no messages on a server and does nothing while it is closed: when you open it, it catches up from the members' nodes that have new messages and are online, and you read messages posted from when you joined onward. | | H-9, R2, R14 |
| Eyebrow | ROOM LINK | | W-5 |
| Link | the room link (SF Mono), its QR code, **Copy** and **Share…**, and "Send the passphrase another way." | The QR code is for another phone to scan (S28); it never holds the passphrase | W-5, R-4, R7 |

There is no per-room delivery claim and no alert (R2, R14).

**Reused.** The inspector's member rows, trust glyphs and "says it runs on" words
(`MainWindow.swift`), and the node card (`KeyringCard.swift`, `NodeCard.swift`). **New.** The
delivery sentence and the room link's QR.

### S9. Trust a node

**Purpose.** Accept a trust offer, or trust a member from its card: K-16's second entry point,
with the keyring passphrase gate (K-11–K-13, IO-13). The phone grants read only (R3).

![S9 Trust a node](ios-app-screens/09-trust.svg)

| Element | Words | Does | Governs |
|---|---|---|---|
| Sheet title | Trust ann | | K-16 |
| Fingerprint card | art and grouped fingerprint, **Copy** | | K-1 |
| Name it presents | Name it presents: ann | | K-3 |
| Eyebrow, field | ALIAS · pre-filled with the presented name, editable | | K-3, K-16 |
| What trusting does | Trusting ann: it may read what you write in every room you share, now and later; you read what it writes once it trusts you too. Removing it undoes this. (The Mac's sentence without its services clause, since the phone binds no service.) | | E-5, Mac `Keyring.swift` `trusting(_:)` |
| Grant | Grant: read | No read + drive choice: this phone has no Sessions to drive | K-14, K-16, R3 |
| Compare | **Compare…** opens the field "Their fingerprint, pasted or typed" with **Scan** (S28); as it is typed: "So far matches 4 of 13 groups."; a match: "✓ Matches ann's fingerprint, all 13 groups."; a mismatch: "✕ Group 5 does not match: you have q7rt, ann's is 2ail. This is not the node you were given: do not trust it." | | K-5, R7, Mac `CompareField` |
| Keyring window | when closed: "keyring: locked" and "Type your identity passphrase to trust ann." with a secure field; when open: "keyring: open, 23m left" and no field | Asks only for a keyring change; device unlock does not open it | K-9 (ADR-042 TR-9 words), K-11–K-13, IO-13 |
| Buttons | Cancel · Trust | | |
| Wait, result | Trusting ann… then "You now trust ann." | | E-5 |
| Refusal | "the identity passphrase does not match; …" (vox-core's sentence) | | E-7 |

For a node made with no passphrase, no passphrase is asked (K-11).

**Reused.** `Keyring.swift`'s trust words and gate, `Offers.swift`'s offer words,
`CompareField.swift`'s comparison words. **New.** Scan in Compare.

### S10. You

**Purpose.** The one node this app acts as, and the places that change what it shares: keyring,
computers, and erasing it (E-4, K-9, R3, R8).

![S10 You](ios-app-screens/10-you.svg)

| Element | Words | Does | Governs |
|---|---|---|---|
| Title | You | | |
| Node | iphone, "Ready", with the fingerprint card, the QR code, **Copy Fingerprint**, **Share…** | | K-1, E-4, R7 |
| Keyring window | keyring: locked; a trust change will ask for your passphrase · or · keyring: open, 23m left | | K-9 (ADR-042 TR-9 words) |
| Rows | **Keyring** "4 nodes" · **My Computers** | Push S11, S13 | R3, IO-17 |
| Eyebrow, text | HOW MESSAGES REACH THIS PHONE · the sentence of S8: Vox catches up when it is opened | | H-9, R2, R14 |
| Version | Vox 0.5.0 (build 17) | | IO-8 |
| Destructive button, last | **Erase This Phone's Node…** | Opens S27 | R8 |

There is no Sign Out: the phone holds one node, and Erase is how it is given up (R8).

**Reused.** The fingerprint card and the keyring window words. **New.** The screen.

### S11. Keyring

**Purpose.** The nodes this node trusts, with Rename and Remove (K-6, M-16).

![S11 Keyring](ios-app-screens/11-keyring.svg)

| Element | Words | Does | Governs |
|---|---|---|---|
| Title | Keyring | | |
| Row | alias, fingerprint art, short fingerprint, grant `read`, and, for a computer's node, "kept current by studio" | Tap: the node's card | K-14, M-16, IO-17 |
| Empty | This node trusts no one yet: nobody can read what you write until you trust them. | | Mac `Keyring.swift` |
| Swipe | **Rename…** · **Remove…** | Rename asks for the new alias; Remove confirms with "Removing ann: it reads nothing you write from now on, and you read nothing it writes. What it already read stays read. Your sender key is rotated, and everyone you still trust is re-keyed." Both pass the passphrase gate | K-6, E-5, K-11 |
| Add | none on the phone: trust is reached from an offer or a member (K-5) | | K-20, R3 |

**Reused.** `Keyring.swift` words and gate. **Adapted.** A list with swipe actions.

### S12. Add Computer: review and Trust This Computer

**Purpose.** The person pastes or scans another computer's pairing code (made by its My
Computers' Create Pairing Code or by `vox computer pair`); the phone authenticates that computer
and shows it, the group the pairing makes or joins, and the fixed policy; Trust This Computer
approves exactly that operation, and the other computer approves it too (IO-17; ADR-035
CT-6–CT-11; ADR-038 FX-2; H-15, H-37).

![S12 Add Computer](ios-app-screens/12-add-computer.svg)

| Element | Words | Does | Governs |
|---|---|---|---|
| Eyebrow, field | ADD COMPUTER · "Or use a code from your other computer" · field "Pairing code" · **Scan** | Takes a pasted code; Scan opens the scanner (S28) | IO-17, IO-23 |
| Button | Review Computer | Reads the code and authenticates the computer behind it | CT-6, CT-7 |
| State | This computer is waiting for pairing. | | CT-9 |
| Eyebrow, identity | COMPUTER TO ADD · its name (studio), its fingerprint, "Installation …" | | CT-7 |
| Operation | Operation: the exact operation approved | | CT-7 |
| Group | Creates a new computer group. · or · Joins existing computer group: the group | | CT-11 |
| Policy | the core's sentence: "Every managed node can read every other managed node. Each computer's selected personal node can drive the non-personal nodes. Earlier individual grants are replaced by this policy; there are no per-node exceptions. Pairing does not join rooms or change repository bindings." | | CT-3, FX-3 |
| Lead, primary button | Confirm this computer and the permissions above. · **Trust This Computer** | Approves this operation | CT-8 |
| After approving | Approved here. Confirm on studio (fingerprint) to continue. · Both computers approved. Waiting for applied confirmation. · Your approval has been sent and cannot be withdrawn here. You can leave this screen while pairing finishes. | | CT-8, CT-9 |
| Expired | This pairing code expired before both computers approved. Cancel it and create a new one. | | CT-6 |
| Cancel | **Cancel Pairing** · "Leaving this screen leaves the pairing pending. Cancel Pairing cancels this unused code." | Cancels the pairing here | CT-6 |
| A code from another group | Authenticated computer in a different group, its identity, "Current group: … Proposed group: …", **Keep Current Group and Close This Review** | Closes the review here | CT-11 |
| Refusal | the core's sentence, `✕` in `danger` | | E-7 |
| Scan | the scanner (S28) asking for a pairing code: one it reads, checked by the parser a pasted code is reviewed with, fills the field and is reviewed as a pasted code is (`ComputersModel.review(code:)`); anything else is "This QR code is not a pairing code." and the scanner stays open | Reviews the scanned code | H-37 |

**Reused.** `ComputerTrust.swift`'s pairing words. **Adapted.** The Mac's copy-command buttons for
the other computer's approval are not on the phone.

### S13. My Computers

**Purpose.** This phone is a computer (IO-17): My Computers shows it by its name, its group's
computers with each one's application of the policy and what is known of reaching it, this
phone's pairing code, and Remove Computer, as the Mac's My Computers sheet does (H-15).

![S13 My Computers](ios-app-screens/13-my-computers.svg)

| Element | Words | Does | Governs |
|---|---|---|---|
| Title | My Computers | | |
| State | `vox computer status`'s sentence: "This computer is not in a group." · "This computer is in a group with studio, laptop." · "This computer is waiting for pairing." · "This computer approved pairing; the other approval has not arrived." · "This computer needs your pairing approval." · "This computer is in a group; application is still pending." · "This computer was removed from its group." | | CT-9 |
| This computer | THIS COMPUTER · the device's name as iOS gives it to the app (given once, when the phone's computer is made; there is no rename), its fingerprint and installation | | IO-17 |
| Lead, policy | Computer trust covers this Vox installation and its nodes. · the core's policy sentence (S12) | | CT-3 |
| Create Pairing Code | "Individual node trust is active until you approve computer trust." (in no group) or "Add another computer to My Computers. Existing members will learn about it when they reconnect." · **Create Pairing Code** | Makes one expiring code | CT-6 |
| The code | "On your other computer, open My Computers and paste this pairing code." · the code in SF Mono, selectable · **Copy Pairing Code** · **Copy Terminal Command** · "For a computer without the app, paste the terminal command into its own terminal." · "Expires at 14:32." · **Cancel Pairing** | Copy puts the code, or `vox computer pair <code>`, on the pasteboard; Cancel cancels the unused code, which the other computer is then refused: "computer pairing code expired, cancelled, or unknown; no new trust was established" | CT-6 |
| Add Computer | S12 | | |
| Eyebrow, cards | ENROLLED COMPUTERS · one card per computer, this one included: its name and fingerprint; "Application confirmed" or "Awaiting application confirmation"; "Connectivity: this computer", "Connectivity: current reachability unknown", "Connectivity: exchange in progress; current reachability unknown" or "Connectivity: last exchange failed; current reachability unknown"; **Remove Computer** (**Remove This Computer** on this phone's own card) | Remove opens the removal review | CT-9, CT-15, CT-16 |
| Removal review (sheet) | Remove Computer? · "Remove studio (fingerprint) and all trust in its nodes, including individual grants made before pairing?" · its nodes · ROOMS: ● Evict from these rooms ○ Keep their memberships · a row per room: "codex@studio in room vox-dev: evict from this room." (or "ask the creator or an admin to remove this member", "check membership and authority when this room opens", "keep membership") · "Only the room creator can readmit an evicted member." · "Offline computers remain pending until they apply this removal. Data already received is not erased." · "This computer cannot be added back to this group. To put it in a group with any remaining computer again, both must leave and retire this group, then pair into a new group; computers that stay here will no longer share computer trust with them." · **Remove Computer** · **Cancel** | Removes with exactly the rooms and frontier shown; if they changed, the removal is refused and reviewed again. The choice is one for every room the review lists, as `vox computer remove --keep-rooms` takes it | CT-16–CT-18, CJ-10, CJ-12 |
| Removed computers | REMOVED COMPUTERS · each one · "Computer studio removed; room memberships kept." · a room still waiting, in `vox computer status`'s words without its command: "Room vox-dev, node codex@studio: removal pending; it resumes when this room can proceed." · "Removal stops new read and drive access when each remaining computer applies it. Unreachable computers remain pending; already received data is not erased. Rejoining requires a new approval. You can deliberately trust an individual node afterward." | | CT-18 |
| Not shown | the core's lines that tell a terminal to unlock this phone's own node ("run vox node unlock …"): its one node is open whenever this screen is | | IO-13 |
| Waits | Reading computer trust… · Working… while an action runs | | |
| Refusal | the core's sentence, `✕` in `danger` | | E-7 |

A lock clears what My Computers shows and the code being pasted; nothing of it is kept in the
navigation path (IO-13).

**Reused.** `ComputerTrust.swift`'s words for pairing, removal and retirement; its application and
connectivity words are shared with it (`apps/shared/ComputerWords.swift`). **Not on the phone.**
The Mac's node diagnostics, binding transfers and group replacement. **New.** The state sentence,
in `vox computer status`'s words.

### S17. Sessions waiting

**Purpose.** See which Sessions wait on the person without opening each room (H-19), and pick a
Session inside a room (LY-1, LY-3, CL-2).

![S17 Sessions waiting](ios-app-screens/17-sessions-waiting.svg)

| Where | Words | Does | Governs |
|---|---|---|---|
| Rooms (S4) | the room's mark `@!`, the badge in `accent`, the preview "a Session needs you" or "2 Session requests need you" | Tap opens the room at General, the waiting tab marked | CL-2, MK-1, LY-4, R3 |
| Room's tab row, under the title | **General**, then one tab per open Session this node may drive, labelled by the node's alias (and the Session's name when the node has several): "! codex@studio · waiting on you", "claude@studio"; then **Ended ▾** | A tab shows that Session (S18); General shows the room | LY-1, LY-3, R3, Mac `RoomTabs` |
| Ended menu | Ended (2 on this page) · Next history page · each ended Session's label | Shows an ended Session's transcript, read only | SE-5, LY-3 |
| More open Sessions | Open Sessions › More open Sessions | Pages the list, bounded and lazy | IO-19 |
| A Session this node cannot drive | no tab (CL-3); in General its opening is not drawn (LY-4) | | CL-3 |
| No Session to drive | no tab row at all | | LY-1 |

**Reused.** `RoomTabs` (`Sessions.swift`) words and order; its horizontal `ScrollView` without
AppKit scroller arithmetic.

### S18. A Session

**Purpose.** Read the transcript, and approve or reject, answer, type a prompt, or interrupt: the
five controls of IO-19 (read the transcript is the fifth), and no others (H-19).

![S18 A Session](ios-app-screens/18-session.svg) ![S18 A Session, light](ios-app-screens/18-session-light.svg)

| Element | Words | Does | Governs |
|---|---|---|---|
| Title | codex@studio; under it "release-notes · 3f0c25bf · open" | | SE-3 |
| Transcript | the current turn's prompt, labelled "robert-mac · prompt" by who typed it; each tool step folded to one line (SF Mono) with **Details**; replies, questions and approvals in full | Details shows the full input and output, paged at Unicode boundaries | SC-1, LY-5, DR-1.1 |
| Older entries | **Earlier entries** at the top | Loads the page before; the current turn is always whole, from its prompt to its end | DR-1.1, IO-19 |
| History limits | "Earlier steps were removed after 2 days, this room's Session-step retention." · "Earlier activity is not available to this phone: drive was given on 2 Dec." · "Loading…" | | IO-19, SC-2a, SE-5 |
| Approval card | eyebrow **APPROVAL**, what it asks ("Run: git push origin release/v0.5.0-beta.1"), **Approve** · **Reject**, field "Why (optional, told to the model)" | Approve or reject; the outcome replaces the buttons: "approved here", "rejected here", "answered in the terminal: approved", "answered in Vox by robert-mac: approved", "expired: the session moved on before an answer" | DR-1.4, DR-4, Mac `RequestView` |
| Question card | eyebrow **QUESTION**, each part's text and its options as buttons, and under them the field "Or answer in your own words"; **Send answer** once words are typed, **Send answers** for several parts | An option answers a one-part question at once; typed words answer it as Claude Code takes an answer typed under its options | DR-1.5, Mac `RequestView`; free-text answer added while building H-19 |
| Wait | Sending your answer… | | Mac `RequestView` |
| Composer | the field "Prompt to codex@studio", **Send**; above it, **Interrupt** | Send types the text into the session as its operator, exactly as typed: a prompt that begins with "/" is sent as typed and the harness may run it as a command; there is no slash-command menu. Interrupt interrupts the turn it is running | DR-1.2, DR-1.3 (Esc only), R9 |
| Waits | Sending to codex@studio… · Interrupting codex@studio… | | Mac `SessionComposer` |
| Outcomes | "codex@studio · release-notes · 3f0c25bf: …" (vox-core's words), "not delivered to …: …", "not sent to …: …", "no answer from …: it may or may not have been delivered" with the text kept in the field | Never resent by itself | DR-6, D13, Mac `driveResult` |
| No drive | "Only members codex@studio trusts with drive see inside this Session." | | CL-3, Mac `Timeline` |
| Absent | Stop, the paperclip, receiving files | not shown, not greyed | IO-19 |

**Reused.** `SessionEntryRow` and `PagedSemanticText` (`Sessions.swift`), `RequestView`
(`SessionDrive.swift`) as is, `SessionPages.swift` as is (Foundation only), and
`SessionComposer` without the paperclip and Stop, its `.onExitCommand` replaced by the Interrupt
button. Its `/`-prefix routing to a slash command is not used: the phone sends every prompt as
text (R9).

### S19. Removed, then Retire

**Purpose.** When another computer of the group removes this phone (CT-16), My Computers says so
once the phone hears it, which is while the app is open (IO-10). The phone cannot join that group
again (CT-17); retiring the old group here keeps its computer and node identities, local data and
signed history and removes the grants that group covered, after which it may pair into a new
group (IO-17, amendment 3 (c) 4).

![S19 Removed](ios-app-screens/19-removed.svg)

| Where | Words | Governs |
|---|---|---|
| My Computers' state | This computer was removed from its group. | CT-16 |
| Under it | This computer was removed from its previous group. Review the remaining local retirement before starting a fresh pairing. · the grants it covers, one per line, in the core's words · **Review Local Retirement…** | CT-17 |
| Confirmation | Finish Local Group Retirement? · "Retire the old group and its covered local grants? Identities, data and signed history remain. Unreachable computers may retain access and data." · **Retire Group Locally** · Cancel | CT-17 |
| After | This computer is not in a group. · "Individual node trust is active until you approve computer trust." · **Create Pairing Code** | CT-6 |
| A Session that was open | its tab disappears from the tab row once the agent's computer applied the removal (CL-3) | SC-2b, CL-3 |
| Rooms | membership is separate: the computer that removed the phone chose to evict its node from the rooms the removal reviewed, or keep it there | CJ-10 |

**Reused.** `ComputerTrust.swift`'s retirement words; the state sentence is `vox computer status`'s.

### S20. New room

**Purpose.** Create a room on the phone, with its shared name, a passphrase or none, and the
anchors the person gives (R5, IO-14: no nearby search).

![S20 New room](ios-app-screens/20-new-room.svg)

| Element | Words | Does | Governs |
|---|---|---|---|
| Sheet title | New room | | Mac `RoomForm` |
| Field | placeholder "Its name, as every member sees it" | One DNS label, case-folded; vox-core refuses others | R-1, R-2 |
| Secure field and hint | A passphrase for the room: send it another way than its link. | | R-4, Mac `RoomForm` |
| When empty | No passphrase: anyone with the link can join. | | Mac `RoomForm` |
| Eyebrow | ANCHORS (OPTIONAL) | | Mac `RoomAnchorSearch` |
| Explanation | Directly reachable peers need no anchor. Give the fingerprints and addresses of the anchors you want this room to use. | | ADR-012, IO-14 (the Mac's sentence without its nearby search) |
| Field and buttons | placeholder "fingerprint@address or host:port" (SF Mono), with **Paste** and **Scan** (S28) · **Resolve**, then **Keep for This Room** | Adds the anchor to the room's list; each kept anchor has **Remove** | Mac `RoomAnchorSearch`, R15 |
| Preview | Room anchors in this link: relay (k7d2…@vox.example.net:7443) · or · The room link will carry no room anchors. | | Mac `RoomAnchorSearch` |
| With no anchor | With no anchor, a member reaches this room only when it can reach this phone directly, which a phone on a cellular network rarely allows. | Said, never refused | ADR-012 ("say truthfully what that costs") |
| Buttons | Cancel · Create | | Mac `RoomForm` |
| Wait | Creating the room… | | Mac `RoomForm` |
| Refusal | vox-core's sentence, for example R-3's name clash | The sheet keeps what was typed | E-7, R-3 |
| After creating | the room opens (S6) with a card at the top of General: the room link, its QR code, **Copy** and **Share…**, and "Send the passphrase another way." | | W-5, R-4 |

**Reused.** `RoomForm` words for creating, and `RoomAnchorSearch`'s choice, kept list and preview
words (`Network.swift`) without **Search Nearby Now**. **New.** The cellular sentence.

### S21. The Room menu

**Purpose.** The Mac's Room menu, on the phone (R5, R15): every room action of ADR-014 M-21 and
the four more the built Mac app has, with the Mac's titles and words (`Commands.swift`).

![S21 Room menu](ios-app-screens/21-room-menu.svg)

| Item | Does | Governs |
|---|---|---|
| Room Details | S8 | |
| Copy Room Link | Copies the link; says "Room link copied. Send the passphrase another way." | M-21, W-5 |
| Mark Room as Read | As S4's swipe | R-8a |
| Rename… | S22 | M-21, R-1 |
| Retention… | S23 | M-21, R-7 |
| Admins… | S24 | M-21 |
| Pause… | S29 | ADR-033 PA-1–PA-6, R15 |
| Resume… | S29 | ADR-033 PA-1, PA-4, R15 |
| Remove or Readmit Member… | S30 | ADR-007 G-28–G-32, ADR-028 K-26, R15 |
| Anchors… | S31 | ADR-032 AN-5, AN-8, AN-11, R15 |
| Leave… | S25 | M-21 |
| End for Everyone… | S25; shown to everyone, and says why when this node may not end the room | M-21, LY-9 |

New Room… and Join Room… are on Rooms' `+` (S4). The Mac's family LAN items are absent (R4).
The Mac's other Room menu items act on what is on screen and are controls in place on the phone:
Reply in Thread (long press), Send Urgent (the composer's menu), Approve and Reject Request (the
request card), Copy Selected Service's Address (none: R4).

**Reused.** `Commands.swift`'s Room menu items and order. **Adapted.** A system `Menu` on the
room's `⋯` button.

### S22. Rename

![S22 Rename](ios-app-screens/22-rename.svg)

| Element | Words | Governs |
|---|---|---|
| Sheet title | Rename the room | Mac `RenameSheet` |
| Field | placeholder "Its new name", filled with the current name | R-2 |
| Effect | Every member sees the new name, in their sidebar and in every address of the room's services. Only the room's creator or an admin may rename it. | E-5, Mac `RenameSheet` |
| Buttons | Cancel · Rename | |
| Refusal | vox-core's sentence (not the creator or an admin; a name clash, R-3) | E-7 |

No passphrase is asked (ADR-028 K-11; the Mac asks none). **Reused.** `RenameSheet`'s words.

### S23. Retention

![S23 Retention](ios-app-screens/23-retention.svg)

| Element | Words | Governs |
|---|---|---|
| Sheet title | Retention | Mac `RetentionSheet` |
| Picker | Keep messages: 1 day · 7 days · 30 days · 1 year · forever | R-7 |
| Effect, unchanged | This room keeps messages for 7 days. Choose another to change it. | E-5 |
| Effect, shorter | Every member deletes each message, with the files it shared and their previews, 1 day after it was sent, and older ones at once. What is deleted cannot be read or opened again. | E-5 |
| Effect, forever | Every member keeps every message, the files it shared and their previews, for good. | E-5 |
| Button | Set message retention | |
| Eyebrow, text | SESSION STEPS · A step is one thing an agent did in its Session: a message, a command it ran, or a file it edited. By default, steps last for two days or the message lifetime, whichever is shorter. | ADR-031 SA-9 |
| Picker and status | Room keeps steps · This node keeps steps · "Room step rule: 2 days. This node keeps steps for 2 days; message retention may shorten this." | |
| Button | Set Session step retention | |
| Wait, refusal | Reading Session step retention… · vox-core's sentence with **Retry** | E-7 |

No passphrase is asked (ADR-010 AR-28 as amended). **Reused.** `RetentionSheet`'s words and
order, in a grouped form.

### S24. Admins

![S24 Admins](ios-app-screens/24-admins.svg)

| Element | Words | Governs |
|---|---|---|
| Sheet title | Admins | Mac `AdminsSheet` |
| Lead | An admin may end the room and set its retention. | |
| Rows | robert-mac · creator · codex@studio · admin with **Remove Admin** | |
| Add | **Make a Member Admin** (a menu of members) | |
| Confirmation | Make ann an admin? An admin can end this room for everyone and change its retention. · Cancel · Make Admin | E-5 |
| Pages, waits | First Page · Next Admins · Reading admins… · Reload Admins | |

**Reused.** `AdminsSheet`'s words.

### S25. Leave, and End for Everyone

![S25 Leave and End](ios-app-screens/25-leave-end.svg)

| Element | Words | Governs |
|---|---|---|
| Leave, title | Leave this room? | Mac `LeaveSheet` |
| Leave, effect | You leave at once: this node stops reading and posting here, and the room is gone from this list. The other members are told as they are reached, and go on without you; to come back you need its link and passphrase again. | E-5 |
| Leave, what goes with it | Your services offered here go with it: 2 shared files. | E-5, Mac `LeaveSheet` |
| Leave, buttons | Cancel · Leave (destructive); for the creator or an admin also End for Everyone | |
| End, title | End this room for everyone? | Mac `EndRoomSheet` |
| End, effect | Every member's copy of the room is deleted, and no one can post in it again. | E-5 |
| End, buttons | Cancel · End for Everyone (destructive) | |
| End, wait | Checking whether you are this room's creator or an admin… | |
| End, refusal | Only this room's creator or an admin can end it for everyone. | LY-9 |

**Reused.** `LeaveSheet` and `EndRoomSheet` words.

### S26. Files

**Purpose.** Send and receive files in a room (R4, ADR-028 §5): attach with a note and To:,
progress, verification, Quick Look and saving a copy.

![S26 Files](ios-app-screens/26-files.svg) ![S26 Share a file](ios-app-screens/26-share.svg)

| Element | Words | Does | Governs |
|---|---|---|---|
| Paperclip menu | Photos… · Files… | The system photo picker or file importer (files and folders) | F-1 |
| Share sheet, title | Share menu.pdf | | Mac `Attach.swift` |
| Fields | Note (optional) · To: "For the whole room." or "For the members ticked; the room sees it too." · Urgent | The note, addressees and urgent flag travel in the share itself | F-1, W-4 |
| Buttons | Cancel · Share | Posts the announcement; the phone hashes and serves the file | F-1, F-2 |
| This node's own share | the card, then "Served from this phone while Vox is open: members pull it then." and `pulled by ann · read by ann, bea` | | F-2 (phone), F-7 |
| Pulling | a progress bar and "1.2 MB of 2.4 MB" | Pulled automatically when addressed to this node or to no one and the sharer is in the keyring | F-3 |
| Waiting | Waiting for ann to come online. | | F-3 |
| Failed | ✕ Not pulled: <vox-core's sentence> · **Try Again** | | E-7 |
| Not in keyring | From a node not in your keyring · **Trust…** · **Download Anyway** | | K-5, F-3 |
| Addressed to others | Addressed to bea · **Download** | | F-3 |
| Pulled, its size and SHA-256 matched | the thumbnail (F-9) or file glyph, name, size and note; **Quick Look** · **Save a Copy…** (no state words: E-2 keeps "verified" out of what a client says) | Quick Look opens only a copy whose size and SHA-256 matched the announcement; Save a Copy… opens the system share sheet and file exporter, which ask where | F-4, F-11, ADR-020 11.4 |
| Details | SHA-256 … · Shared by ann (fingerprint) | | Mac `FileCard` |
| Expiry | the card's copy, thumbnail and preview are deleted with the message | | F-5 |

**Reused.** `FileCard`'s states and words (`MainWindow.swift`) and `Attach.swift`'s words, with
"Show in Finder" dropped. **New.** The paperclip menu, and the phone's serving sentence: a phone
runs no daemon, so it serves its share only while Vox is open (see the amendments below).

### S27. Erase This Phone's Node

**Purpose.** Give the phone's node up (R8): first tell the rooms it can reach that this phone is
leaving, then delete the node and its rooms from the phone, erasing anyway when some rooms could
not be told, and say which (R13).

![S27 Erase](ios-app-screens/27-erase.svg)

| Element | Words | Governs |
|---|---|---|
| Confirmation title | Erase node iphone from this iPhone? | R8 |
| Effect | Vox first tells every room it can reach that this phone is leaving, then deletes the node's identity, its keyring, its rooms and every message and file in them from this iPhone, whether or not every room could be told. There is no backup, and once it starts it cannot be stopped or undone. Members keep what you posted. Your computers keep listing this phone in My Computers, its reachability unknown, and keep its access until you remove it there with Remove Computer. People who trust this node should remove it from their keyrings. | E-5, K-8, R13, IO-24 |
| Buttons | Cancel · Erase This Phone's Node (destructive) | |
| Telling the rooms | title **Erasing node iphone**; "Telling your rooms this phone is leaving…"; one row per room: "✓ family: told" when a member received the leave, "vox-dev: telling…", "✕ garden: could not be told; no member was reached" once the leave's bound has passed | R13, ADR-049 LE-1–LE-4 |
| Erasing | Erasing node iphone… | |
| After | Vox starts again at Welcome (S1), which says once, above its heading: "Node iphone was erased. These rooms could not be told it was leaving: garden, book-club. Their members see it stop answering." (held in memory only, gone when Vox closes) | R13 |
| Refusal | vox-core's sentence, with what was and was not deleted | E-7 |

Leaving each room is the ordinary leave of ADR-049: it succeeds at once on this phone, and its
departure is delivered to any member that can be reached before the bound. No passphrase is asked:
it is neither attaching nor a keyring change (K-11). **New.**

### S28. Scan a QR code

**Purpose.** Read a room link (S5), a fingerprint (S9, S30) or an anchor (S20, S31) from a QR code
(R7, R15).

![S28 Scan](ios-app-screens/28-scan.svg)

| Element | Words | Governs |
|---|---|---|
| First scan | iOS's camera permission dialog, with Vox's purpose string: "Vox uses the camera only to read a QR code: a room link, a fingerprint or an anchor. Nothing is recorded or sent." | R7 |
| Scanner | the camera, a frame, the title "Scan a room link", "Scan a fingerprint" or "Scan an anchor", "Hold the QR code inside the frame.", **Cancel** | R7 |
| Read | the field fills and the scanner closes | |
| Not what was asked | This QR code is not a room link. · This QR code is not a fingerprint. · This QR code is not an anchor. | E-7 |
| Camera denied | The camera is off for Vox. Paste or type instead, or turn the camera on in Settings. · **Open Settings** | R7 |

A QR code never fills the passphrase field (IO-13). **New.**

### S29. Pause and Resume

**Purpose.** Pause the room's agents, or resume them, from the phone (R15, ADR-033 PA-1–PA-6).
Pausing is driving: it applies only to nodes that trust this node with drive (PA-3).

![S29 Pause](ios-app-screens/29-pause.svg)

| Element | Words | Governs |
|---|---|---|
| Sheet title | Pause room agents · Resume room agents | Mac `RoomPauseSheet` |
| Effect, pause | Pause holds this room’s news and wakes, and interrupts the selected nodes’ sessions. Your own input still reaches them. | E-5, PA-2, PA-6 |
| Effect, resume | Resume releases held news at each session’s next turn. It does not start an ordinary turn; an urgent addressed message may wake it. | E-5, PA-4 |
| Selection | All 3 captured nodes · None · "2 selected"; one switch per node, by alias | PA-1 |
| Each node's state | Paused by robert-mac at 14:02 · Resumed by … · No pause recorded · Current pause state not yet read · Last known: … | PA-5 |
| Each node's outcome | Paused · Resumed · Pause saved · Refused · Not sent · Outcome unknown, with ". 2 session interruptions confirmed" and "; 1 not confirmed" | PA-3, DR-6 |
| Nodes it cannot pause | named, with why and which node can pause it, as vox-core says (PA-3) | PA-3 |
| Buttons | Reload targets · Refresh state · Done · **Pause selected** or **Resume selected** | |
| Waits | Reading the room’s current members… · Pausing selected nodes… · Resuming selected nodes… | |
| Changed underneath | The room or node connection changed. Showing last known state; reload targets before another action. | |

**Reused.** `RoomPause.swift`'s words and order, in a sheet with a large detent.

### S30. Remove or Readmit Member

**Purpose.** Remove a member from this room only, or, for the creator, readmit an exact removed
fingerprint (R15, ADR-007 G-28–G-32, ADR-028 K-26).

![S30 Remove or Readmit Member](ios-app-screens/30-membership.svg)

| Element | Words | Governs |
|---|---|---|
| Sheet title | Room membership; under it "Room: family" | Mac `RoomMembershipSheet` |
| Effect | Removal affects this room only, not global trust or other rooms. Already readable history remains; information and keys already disclosed cannot be recalled. Readmission does not restore history. A different fingerprint is a different node, even if its name is the same. | E-5, K-26 |
| Removal | "Select the exact member to remove:"; each member by alias with its full fingerprint (SF Mono) and **Remove…** | K-26 |
| Readmission (creator only) | "Creator only: readmit an exact removed fingerprint. Readmission does not restore history or automatically grant access; ordinary authorization and trust checks still apply." · field "Full fingerprint" (with **Scan**, S28) · **Review Readmission** | G-30, R7 |
| Confirmation | Remove this exact fingerprint in family? (or Readmit …), the full fingerprint, "Other rooms and global trust are unchanged; prior disclosures cannot be recalled." · **Back** · **Remove** (destructive) or **Readmit** | E-5, K-26 |
| Refusals | Only the creator or an authorized admin can remove a non-creator. Prior disclosures cannot be recalled; other rooms and global trust are unchanged. · Only the creator can readmit. Readmission does not restore history; access still requires independent authorization and trust checks. | K-26 |
| Result | applied versus pending propagation, as vox-core reports it; **Done** | K-26, K-21 |
| Changed underneath | The room or acting node changed. Close this sheet and select the room again. | |

**Reused.** `Commands.swift`'s `RoomMembershipSheet` words.

### S31. Room Anchors

**Purpose.** See and change the room's anchors (R15, ADR-032 AN-5, AN-8). On the phone an anchor
is typed, pasted or scanned; there is no nearby search (IO-14).

![S31 Room Anchors](ios-app-screens/31-anchors.svg)

| Element | Words | Governs |
|---|---|---|
| Sheet title | Room Anchors | Mac `RoomAnchorEditor` |
| Lead | Anchors bridge peers that cannot connect directly. Changes apply to this room's members only; direct connections do not need one. | ADR-012, AN-5 |
| Empty | This room has no anchors. | |
| Each anchor | its fingerprint and addresses (SF Mono); "From this room's configuration."; "Identity reach across this machine's sources: …" (or "No current observation."); **Remove from Room** | AN-5, AN-12 |
| Add | field "fingerprint@address or host:port" with **Paste** and **Scan** (S28) · **Resolve** · **Keep for This Room** | AN-8, R15 |
| Waits, stale | Checking with Vox… · Room configuration unavailable; showing last known configuration. | K-21 |
| Refusal | vox-core's sentence when this node is not the creator or an admin (AN-8) | E-7 |
| Button | Done | |

**Reused.** `Network.swift`'s `RoomAnchorEditor` and `RoomAnchorSearch` words, without **Search
Nearby Now**.

## What is reused from `apps/macos/Vox`, adapted, or new

| Mac source | On the phone |
|---|---|
| `Theme.swift`, generated `VoxTokens` from `assets/theme/vox-tokens.json` | Reused: the same generator and token names, with the light values below; the AppKit pieces (`NSFont`, accessibility display options) become their UIKit equivalents |
| `Timeline.swift` (`TimelineItem`, `TimelineTime`, `FfiSessionGapStatus` words) | Reused; its `NodeModel` extension is the phone's own model over `VoxNode` |
| `MainWindow.swift` `RoomRow`, `RoomTime`, `MessageRow`, `ThreadSummaryLine`, `FileCard`, empty room state, inspector member rows | Adapted to iOS `List` rows, cards and pushed screens |
| `Composer.swift` `ComposerInput.tokens`, `ComposerAddress` | Reused; the popover becomes a `Menu`; `ShiftReturnAddsLine` (AppKit) is not used |
| `Attach.swift` | Words reused in the phone's share sheet |
| `Sessions.swift` `RoomTabs`, `SessionEntryRow`, `PagedSemanticText` | Reused with AppKit removed |
| `SessionDrive.swift` `RequestView`, `SessionComposer`, `driveResult` words | `RequestView` reused as is; `SessionComposer` adapted to the IO-19 subset, every prompt sent as text (R9) |
| `SessionPages.swift` | Reused as is |
| `Keyring.swift`, `KeyringCard.swift`, `NodeCard.swift`, `Offers.swift`, `CompareField.swift` | Words, comparison and passphrase gate reused; views adapted to sheets and swipe actions |
| `Commands.swift` Room menu, `RoomForm`, `RenameSheet`, `RetentionSheet`, `AdminsSheet`, `LeaveSheet`, `EndRoomSheet` | Items and words reused; sheets adapted to iOS sheets and confirmation dialogs |
| `Network.swift` `RoomAnchorSearch` | Given anchors and preview reused; nearby search dropped (IO-14) |
| `RootView.swift` (welcome, new node, unlock) | Words adapted to a phone's single node |
| `ComputerTrust.swift` | Adapted: My Computers (S12, S13, S19) shows the same records with its words for pairing, removal and retirement; its application and connectivity words are one copy in `apps/shared/ComputerWords.swift`, used by both apps |
| `RoomAsk.swift` | Not reused: it is the "which room is this repo in?" dialog (ADR-031 RM), which a phone never meets. The ask of H-8 is an agent-comms `ask` message, new on the phone |
| `RoomPause.swift`, `Commands.swift` `RoomMembershipSheet`, `Network.swift` `RoomAnchorEditor` | Words and order reused in sheets (S29–S31), without nearby search |
| `Notify.swift` | Not reused: the phone shows no alert of any kind (R14) |
| New on the phone | privacy cover; QR show and scan; the ask card and answer composer; the read-only service card; the catch-up sentence; My Computers' state sentence; the phone's serving sentence; Erase, with its room-by-room leave |

## Light appearance

The app follows the system's appearance (R6). ADR-028 L-2 makes dark "the default and only
theme"; for the phone it is to be amended to dark and light, following the system. The token file
holds dark values only. These light values were proposed with this design and accepted by the
decider with it (R16): the
same warm greys and ice accent as the dark palette, inverted, with the accent and the warning
colours darkened until they read on light surfaces. Contrast ratios are WCAG 2 ratios against
`bg.base` / `bg.panel`.

| Token | Dark (today) | Light | Ratio | Light, Increase Contrast | Ratio |
|---|---|---|---|---|---|
| bg.base | `#0c0d0f` | `#f7f5f1` | | `#f7f5f1` | |
| bg.raised | `#131417` | `#efece6` | | `#efece6` | |
| bg.panel | `#16171a` | `#eae6df` | | `#eae6df` | |
| bg.overlay | `#1c1d21` | `#ffffff` | | `#ffffff` | |
| selection | `#45474f` | `#d6d2ca` (text.primary on it 11.89) | | `#c8c3ba` | |
| selection.secondary | `#dcd7cf` | `#3b3833` (on selection 7.74) | | `#26231f` (8.92) | |
| line.hair | `#303137` | `#d4cfc6` | 1.42 / 1.25 | `#6f6a63` | 4.92 / 4.31 |
| text.primary | `#f0ece4` | `#16171a` | 16.46 / 14.41 | `#000000` | 19.29 / 16.88 |
| text.secondary | `#a8a299` | `#57524b` | 7.11 / 6.22 | `#3d3934` | 10.52 / 9.21 |
| text.muted | `#8a857f` | `#6c675f` | 5.15 / 4.51 | `#4f4a44` | 8.05 / 7.05 |
| accent (ice) | `#5ec8ff` | `#0a5f90` (bg.base on it 6.32) | 6.32 / 5.53 | `#084c75` | 8.38 / 7.34 |
| accent.hover | `#8fdbff` | `#08507a` | 7.91 / 6.92 | `#063d5c` | 10.54 / 9.23 |
| accent.deep | `#2fa8f0` | `#1270aa` (bg.base on it 4.92) | 4.92 / 4.30 | `#0a5f90` | 6.32 / 5.53 |
| attention | `#f2b33d` | `#8f5a00` | 5.31 / 4.65 | `#704600` | 7.52 / 6.58 |
| danger | `#ff5f3a` | `#b0301a` | 5.87 / 5.14 | `#8f2410` | 7.94 / 6.95 |

In light, as in dark, `accent` is the stronger badge (something waits) and `accent.deep` the
quieter one. The shape of the token file's light entries (for example `light` and `light_hc`
beside `hex` and `hex_hc`) is for the story that adds them; the Mac stays dark until ADR-028 L-2
is amended for it too.

## ADR lines this design needs amended

These follow from the rulings and are listed for ADR-057 Amendment 1 (H-26); this document amends
none of them.

| Line | Is | Is to become |
|---|---|---|
| ADR-057 "What is deliberately not designed here" | The screens are not designed | Points at this document (below) |
| ADR-057 IO-10, IO-11, H-11–H-13, H-23, SP-5 | Apple push from an always-on member | removed: no alerts of any kind in v0.5.0; the app catches up when opened (R1, R14) |
| ADR-057 IO-19 | slash commands stay on desktop; no file exchange named for rooms | a prompt beginning with "/" is sent as typed (R9); rooms send and receive files (R4) |
| ADR-028 L-2 | dark is the only theme | on the phone, light and dark following the system, with light values in the token file (R6) |
| ADR-028 L-1b | ⌘+ and ⌘− scale the conversation only | on the phone, Dynamic Type scales every screen (R3) |
| ADR-028 S-3 | both clients offer copy commands for every service | the phone shows a service read-only, with no commands (R4) |
| ADR-028 F-2 | the daemon serves a share until it expires | the phone, which runs no daemon, serves its share while Vox is open (R4) |
| ADR-028 E-4 | Sign Out | on the phone, Erase This Phone's Node instead (R8) |

## Questions for the decider

None remain. The first draft's 24 questions were answered by R1–R9, and the second draft's QA
and QB by R15 (all four menu items) and R16 (light values accepted); each answer is recorded on the
screen it governs.

## The amendment ADR-057 is to receive

ADR-057's "What is deliberately not designed here" is to read:

> The screens are designed in
> [docs/design/ios-app-screens.md](../design/ios-app-screens.md), approved by the decider on
> 2026-12-09 by question form, with the proposed light values; details may be adjusted as screens
> are built. They follow ADR-028 and the rulings R1–R16 of Amendment 1.

This document does not amend ADR-057 itself.
