# ADR-057: The iOS App

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC 2119] [RFC 8174] when, and only when, they appear in all capitals, as shown here.

*The phone is its own node. It steers the person's agents, chats with people and shares files and
text in a room. There is no push and no server: a closed phone learns of activity only when iOS
lets the app refresh in the background while the phone is unlocked. Each computer can delegate
agent drive to the phone; the phone joins rooms one at a time and has the Mac's Room menu.*
*(Amended, amendment 1.)*

- **Status**: Accepted (2026-12-07) for v0.5.0 by the decider, who chose "Accept ADR-057 as
  revised; merge it; create the Project, the 6 epics and 26 stories in v0.5.0, Ready" in a question
  form. His product answers were chosen by question form the same day. An independent design
  review (gpt-6.1-sol, 2026-12-07, accept after fixes, 22 findings) prompted a revision; a second
  pass by the same reviewer (accept after fixes, 19 text corrections, most of them removing
  obligations nobody selected) was applied. The final text had no third pass. Nothing here is
  built: implementation, acceptance and delivery are recorded on the source-bound issues,
  separately from this decision status.
  *(Amended 2026-12-09, amendment 1: the decider's rulings of 2026-12-08 and 2026-12-09, by
  question form. No Apple push at all: iOS background refresh and a local alert replace the
  always-on member's push (IO-10, IO-11); there is no typed always-on member (IO-5, IO-12); the
  phone also shares files and text, has the Mac's Room menu, follows the system's light or dark
  appearance, shows and scans QR codes and can erase its own node (IO-20 to IO-24); the screen
  rulings (IO-25); a Session-steps fault in vox-core, found while proving H-17, is to be fixed in
  v0.5.0 (IO-26); SP-4 ran. All in the section "Amendment 1"; each amended place is marked. The
  amended text is to be reviewed by an independent model before it is put to the decider.
  Nothing is built.)*
- **Release**: v0.5.0. "one of the biggest wants that I have for v0.5.0 is iOS app" (the decider,
  2026-12-07).
- **Tags**: ios, app, embedded-node, sessions, drive, anchors, local alerts, files

## Context

ADR-014 §7 leaves the iOS app out of the macOS client's scope, and ADR-026 S-4 makes it the one
client that hosts its own node, "because iOS runs no background daemon". PRD-001 R30 says "Mobile
apps embed the node as a library"; R31 names macOS, Linux and iOS as the first platforms.
`docs/ux/v040-ux-interview-decisions.md` says "the iOS app is not designed yet". This ADR is to
become that design.

The decider, 2026-12-07: "I think we still need to do a ton of research on how to do the ios app
correctly". The Research section summarizes retained source research; that research ran nothing. The performed
SP-1 and SP-2 results are recorded separately below.

## What exists (main at `d4b38fdd0`, v0.4.43)

- `crates/vox-ffi` builds one XCFramework with two UniFFI objects (ADR-014 M-4). `VoxNode`, the
  in-process node (`src/lib.rs`, 868 lines), exposes: start and stop, fingerprint, rooms, create,
  open, join, invite, text-only post, paged read, an event subscription, trust and untrust, and
  app streams and datagrams. `VoxClient`, the daemon client the Mac app uses (`src/client.rs`,
  8,883 lines), exposes everything else.
- `scripts/build-xcframework.sh` builds the device and simulator slices with an iOS 15.0 floor.
  `scripts/ios-sim-smoke.sh` runs `crates/vox-ffi/ios-smoke/main.swift` in a simulator: it starts
  a node, creates a room, posts and reads its own post. It reaches no other node.
- No iOS app target exists. `apps/` holds only `macos`.
- The embedded node cannot today do what the app is for: it has no typed ask or answer post, no
  Session listing, no drive or approval, no keyring listing, no computer trust, and it creates a
  room with an empty anchor set.

## Selected product outcomes and derived requirements

The product outcomes below were selected by the decider in question forms on 2026-12-07. Existing
ADR obligations and necessary platform consequences are stated with them; implementation examples
are not additional rulings of his.

- **IO-1. What the phone is for.** The app's first purpose is to "check on and steer my agents away
  from my desk: read rooms, answer asks, approve Session prompts" (the option he chose). Its
  second is ordinary chat with people: "if I'm in a room just with other humans it's more like a
  standard chat app like signal or telegram".
- **IO-2. The phone hosts its own node.** Chat with people MUST work when none of the person's
  computers is running, so the app MUST NOT be only a remote control for a computer's daemon. It
  embeds `VoxNode` (PRD-001 R30, ADR-026 S-4).
- **IO-3. Two members, no linked devices.** The person's phone and the person's Mac are two
  members of a room (the option he chose: "Two members, as designed"). PRD-001's "There are no
  linked devices, no identity-versus-device key layer" stands.
- **IO-4. Reach.** The phone MUST reach rooms through the person's public anchor when needed;
  direct reach MUST NOT wait on or fail for an absent anchor (ADR-012). On iOS path changes and
  foreground return, supported path observation MUST trigger the existing core recovery path:
  invalidate old paths, republish and reconnect, then resume messages without restart, rejoin or
  new trust. Public-anchor and room-link dialing MUST work on DNS64/NAT64 and without port mapping,
  using existing direct, punch and relay paths. Unavailable or denied discovery or mapping is
  nonfatal; reach still depends on a usable path or known helper (ADR-012 N-51).
- **IO-5. Delivery while a phone is closed.** *(Amended, amendment 1.)* PRD-001 R11 and ADR-023
  RL-4.9 stand: a message is held for the phone by a member node that stays on (IO-12) and syncs
  when the phone's node runs (opened, or in a background refresh, IO-10), or waits until members
  overlap. "#1 is probably right". A member reads forward from its trust: nothing an author posted
  before trusting it is delivered to it (ADR-055). The app MUST say this truthfully in one general
  sentence about delivery, MUST NOT claim per room that a room has a member that stays on, and
  MUST NOT present itself as a message storage service. See "The relay question".
- **IO-6. Several computers.** The phone pairs with more than one of the person's computers
  ("#1 is how tern works"), by the delegation in IO-17.
- **IO-7. Distribution.** v0.5.0 is to reach testers through a public TestFlight link, subject to
  Apple's beta review. The decider has an Apple Developer account. The app is iPhone only, with no
  iPad layout; public-link eligibility excludes devices below iOS 27.
  The submission owner MUST provide the review access and accurate privacy, support and product
  information Apple requires for the submitted build, explaining Vox's private-room trust and
  removal model without changing it. The owner
  MUST classify the bundled non-Apple cryptography, supply required export documents and territories,
  and report review and compliance outcomes in the delivery evidence. Approval is not assumed. If review demands a change to
  privacy or trust, the team MUST return to the decider for a distribution decision; no fallback
  is chosen without him (his form choice).
  *(Amended, amendment 1:)* the privacy information MUST state that the app uses no remote push
  and sends no device token or alert setting to anyone; its alerts are local (IO-10, IO-11).
- **IO-8. Proof and release.** This is a scoped amendment to ADR-018 §9.1: the real iOS simulator
  app, including its embedded node, is a product participant. The final-v0.5.0 blocking on-demand release journey MUST drive its actual UI/accessibility against a real scratch daemon from the same
  commit, not an FFI harness. It MUST show joining and reading a room, posting and answering an ask,
  denied-notification guidance, and Session approval at a real peer. Each claim MUST have a mutant that turns it red on that claim's own user-outcome assertion, as
  ADR-018 requires. Mutants MUST NOT add test knobs to the distributed app.
  Reds retain ADR-018's PRODUCT, PRODUCT (staging), CANNOT MEASURE and APPARATUS attribution. An
  apparatus failure or unmet measurement precondition is not a product-red mutant; a failed
  product step MUST NOT be relabelled apparatus. The simulator does not
  establish device signing, lock, cellular or background refresh *(amended, amendment 1: was "push
  delivery")*. One physical iPhone run is a reported
  spike, not another gate.
  The on-demand release gate is to run the simulator proof; `release.yml` MUST run no proof, as
  ADR-018 requires.
  Protected signing and provisioning, App Store Connect archive upload and processing, beta review
  and export compliance MUST precede distribution. The proof, the one reported device spike, and delivery evidence MUST identify the source and app
  build they concern. TestFlight delivery is recorded with its build number and outcome; this adds
  no separate receipt system or per-build physical-device gate.
  The early chat beta is distinct from final v0.5.0, which includes Sessions. The earlier chat beta
  does not wait for Session features or a Session-approval proof; its evidence covers the features
  it offers. ADR-052 RG-15
  supersedes ADR-045's fleet, not the other way around.
- **IO-9. Not in v0.5.0.** Calls ("0.5.0 won't have voice calls .. maybe in v0.5.1 or later") and
  search ("push to v0.5.1"). Android is not a v0.5.0 platform (PRD-001 R31).
- **IO-10. Told of new activity while closed.** *(Replaced, amendment 1.)* iOS suspends the app;
  it cannot keep a node and socket running, and Vox uses no remote push of any kind (IO-11). When
  the system allows background refresh, iOS may wake the app in the background when it chooses:
  no schedule is promised, and never after the person force-quits the app. A granted wake syncs
  the rooms and, with notification permission, shows a local alert that says only "New activity",
  never room, author or text. A wake that arrives while the phone is locked cannot open the store
  (IO-13), so it syncs nothing and shows nothing; a background sync happens only when iOS grants
  time while the phone is unlocked. The app MUST say so where alerts are turned on. No alert
  carries a secret preview or an inline reply or approval, and there is no per-room alert switch
  (IO-25). Tapping an alert opens the app, which syncs and may still wait for a member. With
  permission denied, the app MUST say "alerts off; open Vox to sync" and offer Settings, not
  repeatedly prompt or diagnose a broken room.
- **IO-11. No push and no server.** *(Replaced, amendment 1.)* The app uses no Apple push: no
  APNs, no device token, no registration exchange, no sender, no push key and no push gateway. No
  node or server learns whether the phone has alerts on. It is the same for every person, the
  decider included. *Why:* a push server is "telemetry that nobody wants to share with me" (the
  decider; Amendment 1 (a)).
- **IO-12. A member that stays on.** *(Amended, amendment 1.)* "there is no typed entity of
  "always on member" -- but yes, you only see messages from your join forward" (the decider). A
  person who wants messages held for a closed phone runs an ordinary member node on a machine that
  stays on, for example beside the anchor ("The relay question"), and admits it to the rooms to be
  held. It can read those rooms. Vox marks no node as always on: the app names nodes by the
  person's alias for them (ADR-028 K-3) and makes no per-room claim about one. A member that was
  away (admitted and trusted, its node stopped) when a message was posted reads it on its return
  from a member that stayed on; a member that joins later reads nothing from before the author
  trusted it (ADR-055 FO-5, FO-6; SP-4). The non-member anchor keeps rendezvous records and
  in-flight datagrams, not room logs or keys (ADR-023 RL-6.1).
- **IO-13. Secrets on a locked phone.** The identity vault and room stores live in a file-protected
  profile; the remembered identity unlock credential is in Keychain `WhenUnlockedThisDeviceOnly`,
  with matching unlocked-only file protection. The node MUST stop secret-using work on lock, and
  on leaving the foreground except while iOS grants background time with the phone unlocked
  (IO-10); it MUST zeroize keys and derived material, and clear sensitive UI and caches; it
  restarts after unlock and foreground return. Suspension or termination during stopping MUST NOT
  leave secret work running or plaintext exposed on the next launch. Keychain accessibility alone
  does not lock a running node. Nothing syncs while locked: a background wake on a locked phone
  finds the store closed, syncs nothing and shows nothing *(amended, amendment 1)*.
  Initial setup offers the optional identity passphrase and explains an empty one. Device unlock
  alone opens the remembered identity, without another Face ID prompt (form choice); keyring
  changes retain ADR-028 K-11–K-13's separate authorization and window. The native app asks for a
  room passphrase separately from its link on first join and reopening a deliberately closed room,
  never in a Session or silently in a link or QR. Remembered-open rooms retain their sealed factors
  under ADR-010 AR-25/AR-26. The embedded FFI's Swift `String` passphrases are a gap: secret
  handling MUST use zeroizing Rust FFI treatment.
  ADR-028 K-8 forbids identity backup: identity-bearing profile files MUST be excluded from backup.
  A restored install is a new node, requiring a new delegation and room admission; remove the old
  phone's read and drive grants (IO-17) *(amended, amendment 1: push grants removed)*. Previously
  unreleased private Session history is not
  promised to the new node (ADR-029 SC-2a).
- **IO-14. No nearby search.** The iOS configuration MUST disable custom nearby multicast, not
  merely hide its UI. The phone uses links and anchors; v0.5.0 does not request the multicast
  entitlement. Mapping discovery is separately nonfatal under IO-4.
- **IO-15. The lowest iOS version is 27** ("I run 27+"). The app, any extension, Rust build and
  provisioning floors MUST match; older devices are intentionally excluded. Required SDK,
  simulator and physical-device availability MUST be identified before implementation is ready.
  The selected journey and device spike MUST run on 27 or later; SP-1 ran on 26.5.
- **IO-16. The phone is its own node, not a remote** (ruled after SP-1 and SP-2, below). The
  remote over an app stream is not built.
- **IO-17. Computer-to-phone delegation.** One command or Mac button approves this named,
  persistent delegation on a computer. It is a third policy relationship beside individual
  per-node trust and mutual daemon trust: the computer maintains current and future grants to
  one independent phone without enrolling an iOS daemon. It is not a batch of one-time grants.
  Its agent nodes grant the phone read and drive. This delegation grants no access from the
  Mac-app-bound node. Eligibility
  follows app binding or explicit operator selection, never an inferred human/agent identity;
  agent nodes never automatically drive agent nodes (ADR-038 FX-3). Before approval, show that
  drive exposes private Session activity and permits prompts, interrupts and approvals in joined
  rooms. Delegation does not join rooms, copy passphrases or bypass Session bindings.
  The phone reviews the authenticated computer's node names and fingerprints once and grants
  those nodes read, not drive over the phone. The computer keeps the authenticated node list current without another per-node review, reusing
  its existing roster where possible. Preserve local aliases and treat a replacement fingerprint
  as a new node. Restart or stale information MUST NOT restore withdrawn access. Report incomplete
  application truthfully, including offline computers.
  Existing My computers policy remains in force between its enrolled daemons; this separate delegation applies only to the explicitly approved phone and changes no unrelated
  grants.
  This amends ADR-035 CT-2–CT-5, CT-12 and CT-14–CT-18, and ADR-038 FX-1–FX-4 for this phone
  relationship only; it does not add daemon trust to the embedded node.
  **Remove Phone** on any paired computer MUST withdraw this phone's delegation and its read and
  drive grants across all paired computers, stop live drive and rotate affected Session keys
  (ADR-029 SC-2b) *(amended, amendment 1: it no longer names push registrations, of which there
  are none)*. On the phone, the person's own keyring is left as it is, with an offer to remove
  that computer's nodes (IO-25). Removal MUST survive restart and stale
  rosters, prevent automatic regrant, propagate when offline computers return, and show applied
  versus pending computers. Regrant requires fresh deliberate approval. Room eviction remains
  separately authorized; content already disclosed cannot be recalled.
- **IO-18.** *(Amended, amendment 1.)* The phone joins rooms one at a time, from a link, pasted
  or scanned (IO-23), and a separately entered passphrase, as any member does. It also creates
  rooms (IO-21).
- **IO-19. Chat first.** *(Amended, amendment 1.)* The first TestFlight build is to have rooms,
  reading, posting, asks and answers, and the local alerts of IO-10 (push removed). Final v0.5.0
  MUST also provide only these phone Session controls: approve or reject, answer, type a prompt,
  interrupt, and read the transcript (form choice). A prompt that begins with "/" is sent as
  typed, and the harness may run it as a command (the option he chose); the phone has no
  slash-command menu and never refuses typed text for starting with "/". Stop and a Session's
  file and image exchange (ADR-029 DR-1.7, DR-1.8) stay on desktop; a room's files are IO-20's.
  This is a scoped iOS amendment to ADR-029 DR-1, not its full control set. Session lists and
  selected transcripts MUST be bounded and lazy, show pending or expired history, and retain
  Details and the whole current turn across pages without silent truncation (IO-26). Existing
  forward-only drive access and the two-day default Session-step retention stand; the room's
  configured retention is honored.
- **IO-20. Files and text.** *(Added, amendment 1.)* "the phone should be able to interact over
  vox, and share files/text but no other services sharing or network sharing." (the decider). The
  phone sends and opens files and images in a room as any member does (ADR-028 §5, F-1–F-11): a
  share is a message addressed like one, every pull is verified before it is shown or saved, and
  nothing is saved outside the node's files directory without asking. The embedded node serves a
  share only while it runs, so a member can pull a phone's share only then. The phone offers no
  services, forwards or tunnels (ADR-028 §4).
- **IO-21. The Room menu.** *(Added, amendment 1.)* "Everything the Mac's Room menu has" (the
  option he chose): ADR-014 M-21's Room menu, exactly Copy Room Link, Rename…, Retention…,
  Admins…, Leave and End for Everyone…. The phone also creates a room (M-21's New Room) with the
  anchors the person gives, none required (IO-4; no nearby search, IO-14), and joins one (IO-18).
  Each action keeps the authority and confirmation it has on the Mac.
- **IO-22. Appearance follows the system.** *(Added, amendment 1.)* On the phone the app follows
  the system's light or dark appearance (the option he chose). Dark keeps ADR-028 L-2's values;
  light values for each L-2 token are to be added to the token file `assets/theme/vox-tokens.json`,
  from which the app takes every value (ADR-028 L-1). Increase Contrast and Reduce Motion are
  respected in both (L-5). The Mac app and the TUI are unchanged.
- **IO-23. QR codes.** *(Added, amendment 1.)* The phone shows its node's fingerprint as a QR code
  (ADR-028 K-1), scans a fingerprint when comparing (K-5; a mismatch stays its own action), and
  scans a room link when joining; the room passphrase is still entered separately, never in a QR
  (IO-13). The camera permission is asked on the first scan; paste and typing remain (K-5).
- **IO-24. Erase This Phone's Node.** *(Added, amendment 1.)* You holds an Erase This Phone's Node
  action (the option he chose). After a confirmation it deletes the phone's node and its rooms
  from the phone. With no identity backup (ADR-028 K-8), a node made afterwards is a new node.
  Erasing changes nothing held elsewhere: other members' keyrings and a computer's delegation are
  withdrawn as before (ADR-028 K-6; Remove Phone, IO-17).
- **IO-25. The screens** (story H-5; the options he chose). *(Added, amendment 1.)*
  1. One navigation stack with Rooms as its root and a You button; no tab bar.
  2. A room opens at General, with a waiting Session's tab marked; its tab row is the Mac's:
     General, a tab per open Session the person can drive, and Ended (ADR-033 LY-1, LY-3, LY-4).
  3. Marks clear on read as on every client today (ADR-033 MK-1 unchanged); the words under an
     unread post are the Mac's.
  4. The phone grants a computer's nodes read only; it offers no read-and-drive choice (IO-17).
  5. The passphrase that authorizes keyring changes (ADR-028 K-11–K-13) is typed once when
     reviewing a computer's node list; that computer's later additions and removals apply
     without asking again.
  6. A computer's approval first shows as a badge on You and a row under Computers with Review.
  7. After device unlock the person returns to the screen they were on.
  8. The node name is pre-filled "iphone" and editable.
  9. Vox's buttons and cards keep the Mac's style; system chrome keeps iOS 27's shapes.
  10. Dynamic Type scales every screen.
  11. After Remove Phone the phone's own keyring is left as it is, with an offer to remove that
      computer's nodes.
  12. There is no per-room alert switch.
- **IO-26. A member receives every Session step it is owed.** *(Added, amendment 1.)* A member
  that falls more than a page (32 steps) behind, or first reaches a Session after more than a
  page of steps, MUST still receive every step it is owed, the Session's opening included (ADR-029
  SC-2a as amended by ADR-031 SA-8: from the later of its join and its gaining drive; IO-19:
  "without silent truncation"). Found while proving H-17: a member's first private pull after
  more than 32 steps keeps only the newest 32 and discards the older positions without recording
  them, so the member never sees the Session ("Room Sessions are following from donor boundary N;
  earlier coverage is unknown."). Reproduced with two daemon-hosted members: of steps written
  while the key was on its way, 30 were all read, and 34 or more gave no Session at all. Cause, at
  main `77c18c7fa`: `let gap = self.gap && restored;` in
  `crates/vox-core/src/node/channel/private_session/pending_upgrade/page.rs:556`, the gating added
  with #1188, so `pending_upgrade.rs:2007` never records the skipped interval as range demand. It
  affects the shipped macOS and Linux builds. The fix is to be in vox-core, the smallest change
  that removes this cause (ADR-052 RG-0), proved by real use of the shipped `vox` binary with a mutant
  (ADR-018). The separate late-key wait of issue #1589 did not reproduce beyond a few seconds and
  is not changed.

## Open

The selected product questions are answered. No additional access grant or product policy is
  approved by the implementation detail in this ADR.

## The relay question

The decider asked whether a relay of his could hold messages for a closed phone. ADR-046's recorded answer to Q5, row 40, concerns key-package bodies: members only, with no
store-and-forward role for a non-member anchor. ADR-023 RL-6.1–RL-6.4 separately excludes room
logs and says a node that is both anchor and member holds the room because it is a member. That
is a design rule, not proof that today's headless anchor identity can join rooms.

Whether one daemon can run the anchor and a member node was open in the first draft; it is
resolved from source: one daemon can host separate headless anchor and ordinary member
identities. `crates/vox-tui/src/cli.rs` defines a headless node with no rooms;
`crates/vox-tui/src/host.rs` selects its anchor role separately from ordinary node unlock;
`crates/vox-tui/src/daemon.rs` gives attached nodes one presence and router. The roles are also
described in `docs/manual/services.md` and `docs/manual/reference.md`. The ordinary member still
needs its own room admission, passphrase and restart setup. SP-4 ran on 2026-12-08 (Spikes)
*(amended, amendment 1: it was "the unrun delivery spike")*.
No new room store for a headless anchor is proposed.

## Spikes (not committed to a gate)

- **SP-1. Performed feasibility spike: the phone as its own node.** The simulator Swift program joined
  a scratch daemon's room, read an ask, posted text and a manually encoded answer. It did not
  demonstrate computer pairing, Session listing or approval.
- **SP-2. Performed feasibility spike: remote over an app stream.** The open reached a trusted
  peer but found no listener. No bridge or remote room or Session listing was demonstrated.
- **SP-3. Planned: physical iPhone, once.** On iOS 27 or later, observe cellular through the public
  anchor, lock/unlock and foreground return. After Wi-Fi to cellular and back, observe a new
  message both ways after each move, with unchanged identity, trust and room. Exercise DNS64/NAT64
  anchor and room-link dialing on IPv6-only Wi-Fi with cellular off, and unavailable port mapping
  with successful fallback. With representative rooms and concurrent agents, measure installed
  processed app size, peak and steady RSS, unlock and catch-up responsiveness, battery and thermal
  observations, and a large Session turn. Record results, not an invented threshold.
- **SP-4. Performed: a member that was away reads on its return** *(amended, amendment 1)*. Run
  2026-12-08 with this staging: a member admitted and trusted had its daemon stopped when a
  message was posted; it read the message on its return from a member that stayed on. It passed.
  The holder was cold-restarted between the post and the return; the anchor identity held only
  `node-identity.key`. A member that joined later did not read the earlier post.
- **SP-5. Removed by amendment 1:** there is no Apple push to observe (IO-10, IO-11).

### What SP-1 and SP-2 found (run 2026-12-07 at `d4b38fdd0`; throwaway apparatus, not a proof)

**SP-1, the phone as its own node.** In an iPhone 17 simulator (iOS 26.5) an embedded `VoxNode`
joined a room held by a real scratch daemon from its link, read an ask the daemon posted, posted
text, and posted an answer the daemon read. The answer had to be encoded by hand. A first start,
which creates the identity, took about 1.0 s. Simulator process peak RSS was about 308 MB at
startup and 328 MB for the whole journey, not device or installed-app measurements. ADR-010
AR-10 requires at least 256 MiB and three Argon2id passes; do not lower that floor to address
memory cost, and avoid unnecessary parallel expensive unlocks. The node printed "network changes
are not detected on ios".

What the embedded node lacks for IO-1, by size:

| Missing | Size | Why |
|---|---|---|
| Asks, answers and replies | medium | `VoxNode.post` sends text only; the reply rules (parent, thread, tags) live in `VoxClient`, which reads them over the daemon socket |
| Listing Sessions, driving and approving | large | the selection is private to `vox-core` and drive is sent through the daemon's node socket (`drive_input`) |
| Daemon trust (ADR-035, ADR-038) | large | the computer identity, its vault, the pairing ceremony and the policy are owned by the daemon process (`crates/vox-tui/src/daemon.rs`); `crates/vox-ffi/src/computer.rs` holds records only |
| Noticing a change of network | not sized | iOS path observation and core recovery are required by IO-4; SP-3 is to exercise them |

Per-node trust (`trust`, `untrust`) already works in the embedded node.

**SP-2, the phone as a remote.** The phone's `appOpen` reached the daemon's node and was refused:
"no-listener". Reading the source: an app stream needs both nodes to trust each other and to be
members of one room (`crates/vox-core/src/node/app.rs`), so the remote does not avoid room
admission, which was its one advantage. The daemon client is bound to a local socket and to checks
of the local user (`crates/vox-core/src/node/daemonipc.rs`); carrying it over a stream is a large
change with a new question of what a remote peer is authorized to do. The remote also does
nothing while that computer is off, which IO-2 already rules out for chat.

SP-2 gave no reason to build the remote. The decider ruled IO-16 to IO-19 on these results.

## How this ships

The work is cut by what a person can use at the end of each part. The order below is the build
order (IO-19): parts 1 to 3 make the chat beta, parts 4 and 5 complete v0.5.0, and part 6 runs
beside them. H-28 to H-33, added by amendment 1, are not in the first build the decider ruled
(IO-19) and complete v0.5.0 with parts 4 and 5; H-11, H-12 and H-23 are removed and keep their
numbers *(amended, amendment 1)*. Each line is one piece of work; its requirement is the IO it
names.

### 1. The embedded node is ready for a phone

- **H-1.** The embedded node posts asks, answers and replies with the same reply rules the daemon client applies (IO-19).
- **H-2.** The embedded node notices a change of network on iOS and recovers through the existing recovery path, and reaches an anchor and a room link on NAT64 and without port mapping (IO-4).
- **H-3.** The iOS build of the node runs no nearby multicast and has an iOS 27 floor (IO-14, IO-15).
- **H-4.** The embedded node stops secret-using work when the phone locks or the app leaves the foreground, except while iOS grants background time with the phone unlocked, restarts after unlock, takes passphrases through zeroizing memory, and keeps its identity out of backups (IO-13).
- **H-28.** The embedded node shares and pulls files in a room as the daemon does, serving a share while it runs (IO-20).
- **H-30.** The embedded node creates a room with the anchors given, copies its link, renames it, sets its retention and admins, leaves it and ends it for everyone (IO-21).

### 2. The iPhone app, for chat

- **H-5.** The app's screens are designed from ADR-028 and the screen rulings before the stories that build them start (IO-25).
- **H-6.** A person installs the app, makes the phone's node, opens it again after a lock by unlocking the phone, and can erase the phone's node from You after a confirmation (IO-13, IO-15, IO-24).
- **H-7.** A person joins a room from a link and a separately entered passphrase, reads it and posts to it (IO-18).
- **H-8.** A person reads an ask and answers it from the phone (IO-1, IO-19).
- **H-9.** The app says in one general sentence how a room's messages reach a closed phone, names nodes by the person's alias for them, and claims no member that stays on (IO-5, IO-12).
- **H-29.** A person sends a file or image to a room from the phone and opens one a member shared (IO-20).
- **H-31.** A person creates a room with anchors they give and uses the Room menu from the phone: Copy Room Link, Rename, Retention, Admins, Leave, End for Everyone (IO-21).
- **H-32.** The app follows the system's light or dark appearance, with light values in the token file (IO-22).
- **H-33.** A person shows the phone's fingerprint as a QR code, scans a fingerprint to compare it and scans a room link to join, with the camera permission asked on the first scan (IO-23).

### 3. Alerts while the phone is closed

- **H-10.** A member that was away when a message was posted reads it on its return from a member that stayed on, which may run in the anchor's daemon, and a member that joins later reads nothing from before its trust (IO-12, SP-4).
- **H-11.** Removed by amendment 1: no Apple push (IO-10).
- **H-12.** Removed by amendment 1: no Apple push (IO-10).
- **H-13.** On the phone a person turns alerts on and is told that iOS refreshes Vox only when it chooses, never after a force-quit and never while the phone is locked; a granted refresh syncs and shows a local "New activity" alert, a denied permission is guided to Settings, and tapping an alert opens the synced app (IO-10, IO-11).

### 4. A computer delegates to the phone

- **H-14.** One command, and one button in the Mac app, approves the phone on a computer: its agent nodes, current and future, grant the phone read and drive (IO-17).
- **H-15.** The phone reviews that computer's node list once and trusts those nodes to read; the computer keeps the list current (IO-17).
- **H-16.** Remove Phone on any paired computer withdraws the phone's access on all of them, and the phone keeps its own keyring and offers to remove that computer's nodes (IO-17, IO-25).

### 5. Sessions on the phone

- **H-27.** A member that falls more than a page of Session steps behind, or first reaches a Session after more than a page, receives every step it is owed, the opening included: the fault is fixed in vox-core and proved by real use of the shipped `vox` binary with a mutant (IO-26).
- **H-17.** The embedded node lists Sessions and pages a Session's transcript, bounded and lazy (IO-19).
- **H-18.** The embedded node drives a Session: approve or reject, answer, type a prompt, interrupt (IO-19).
- **H-19.** In the app a person sees the Sessions waiting on them, reads a transcript, and approves, rejects, answers, prompts (a prompt beginning with "/" sent as typed) and interrupts (IO-1, IO-19).

### 6. Proof and delivery

- **H-20.** A simulator journey drives the chat beta's app against a real scratch daemon, with a mutant for each claim (IO-8).
- **H-21.** The chat beta reaches testers through a public TestFlight link, after signing, upload, the export-compliance answer and Apple's beta review (IO-7).
- **H-22.** A physical iPhone run is reported once: cellular through the public anchor, network moves, lock and unlock, NAT64, and the app's size, memory and battery cost (SP-3).
- **H-23.** Removed by amendment 1: no Apple push (IO-10).
- **H-24.** The simulator journey is extended to Sessions and blocks final v0.5.0 (IO-8).
- **H-25.** Final v0.5.0, with Sessions, reaches testers through TestFlight (IO-7, IO-19).
- **H-26.** The ADRs this one amends are amended (the table below).

## What is deliberately not designed here

The screens beyond IO-25's rulings *(amended, amendment 1)*. They follow ADR-028 (one
experience) and are to be designed before the stories that build them start.

## What this ADR is to amend when accepted

| Line | Is | Is to become |
|---|---|---|
| ADR-014 Context | iOS v0.4.1 | v0.5.0, this ADR |
| ADR-026 S-4 | iOS v0.4.0 | v0.5.0, this ADR |
| ADR-028 K-1, K-5 | QR display and scanning in v0.4.1 | v0.5.0 with the iOS app: show the fingerprint as a QR code, scan to compare, scan a room link (IO-23) |
| ADR-028 L-2 | dark is the default and only theme | on the iPhone, the system's light or dark appearance, with light values in the token file (IO-22); the Mac app and the TUI unchanged |
| ADR-028 L-1b | text size scales the conversation only | on the iPhone, Dynamic Type scales every screen (IO-25) |
| ADR-028 F-2 | the daemon serves a share until it ends; no foreground process is needed | on the iPhone, the embedded node serves a share only while it runs (IO-20) |
| ADR-018 §9.1 | every participant is shipped `vox` | real iOS simulator app exception in IO-8, with product-red mutants |
| ADR-035 CT-2–CT-5, CT-12, CT-14–CT-18; ADR-038 FX-1–FX-4 | individual node or mutual daemon policy | separate computer-to-phone delegation and removal in IO-17; FX-3's agent prohibition stands |
| ADR-029 DR-1 | all listed controls in the app | iOS subset in IO-19, with current-turn and Details reading retained; for DR-1.6, no slash-command menu, and a prompt beginning with "/" is sent as typed; DR-1.3's stop and DR-1.7–DR-1.8 stay on desktop |
| Issue #78 (PRD-001 R30) | Android risk; GitHub release delivery | Android is not a first platform; amend iOS acceptance and delivery to IO-7/IO-8's TestFlight delivery boundary when accepted |

## Research

Recorded 2026-12-07 from Apple's documentation and the sources of comparable products; no code
was run. The findings this draft uses:

- A suspended app runs no code and cannot keep a socket served; background refresh is opportunistic
  and unscheduled (Apple, "Choosing Background Strategies for Your App").
- PushKit VoIP pushes must report a call. Local Push Connectivity works only on configured
  private networks and needs a restricted entitlement. A packet-tunnel extension is for a VPN.
- Silent pushes are throttled and not guaranteed; a notification service extension runs only for
  a visible push.
- Custom multicast needs `com.apple.developer.networking.multicast` (Apple TN3179).
- The App Store requires apps to work on IPv6-only networks with NAT64.
- TestFlight asks for an encryption export-compliance answer.
- Briar ships no iOS app, citing these limits. SimpleX, Matrix and Signal each run push
  infrastructure. Möbius Sync (Syncthing on iOS) syncs only when the system lets it.

## Amendment 1 (2026-12-09): no push, and what the phone also does

*(Added 2026-12-09, amendment 1, from the decider's rulings of 2026-12-08 and 2026-12-09 by
question form. Where he typed words they are quoted; otherwise the option he chose is described.
The amended text is to be reviewed by an independent model before it is put to him. Nothing is
built.)* Each amended place is marked where it stands.

### (a) What was found

1. **No sender can know when to alert another person.** Asked how alerts work, the decider
   observed: "haha -- I think we'll never have notifications then in reality -- because I'll
   never know when to send one -- the design prevents me from knowing that for other users".
   Offered a push gateway that members' nodes would call, he refused it: "No I think you
   misunderstood my concern the entire intent of this tooling is to make it so that there's not a
   centralized server that's eavesdropping on anything that you're doing it would not make sense
   at all for our use case for people to have this sort of push server phone home thing that's
   telemetry that nobody wants to share with me". He then chose the option of no push at all: iOS
   wakes the app in the background when it chooses, with no schedule promised and never after a
   force-quit; the app syncs and shows a local alert; there is no server and no Apple push key,
   and it is the same for everyone. The always-on member's push design is removed.
2. **There is no typed always-on member.** "there is no typed entity of "always on member" --
   but yes, you only see messages from your join forward". The accepted text spoke of an
   always-on member as if it were a kind of node, and its H-10 and SP-4 had a later joiner read
   from it, which ADR-055 rules out: a newcomer reads nothing from before an author's trust of it
   (FO-5, FO-6). SP-4 was corrected to a member that was away and ran on 2026-12-08 (Spikes).
3. **A member that first pulls more than 32 Session steps never sees the Session.** Found while
   proving H-17; IO-26 holds the reproduction, the cause and the governing lines. Offered a 0.4.x
   patch, the decider chose the option of fixing it inside v0.5.0.
4. **What else the phone does.** Files and text, in his words in IO-20; and, as options he chose,
   the Mac's Room menu, the system's light or dark appearance, QR codes, Erase This Phone's Node,
   the screens of story H-5, and a Session prompt that begins with "/".

### (b) The rules

IO-10 and IO-11 are replaced; IO-5, IO-7, IO-8, IO-12, IO-13, IO-17, IO-18 and IO-19 are amended;
IO-20 to IO-26 are added. In "How this ships", H-11, H-12 and H-23 are removed; H-4, H-5, H-6,
H-9, H-10, H-13, H-16 and H-19 are rewritten; H-27 to H-33 are added. SP-4 is recorded as run and
SP-5 is removed. The table of amendments to other records gains ADR-028 L-2, L-1b and F-2 and
widens its K-1, K-5 and ADR-029 DR-1 rows.

### (c) What a person sees

- Where alerts are turned on, the phone says that iOS decides when Vox may refresh, never after a
  force-quit and never while the phone is locked. A refresh that finds activity shows "New
  activity" and nothing else.
- No room claims a member that stays on; the app says once how messages reach a closed phone and
  names nodes by the person's alias for them.
- In a room, files and images are sent and opened; the Room menu is the Mac's; a new room uses
  the anchors the person gives.
- The app is light or dark as the phone is, and Dynamic Type scales every screen.
- You shows the phone's fingerprint as a QR code and holds Erase This Phone's Node; comparing a
  fingerprint and joining a room can scan.
- A Session prompt that begins with "/" reaches the harness as typed.
- A member given drive sees every Session step it is owed, however many were written before its
  first pull.

### (d) What is deliberately not built

- No Apple push, push gateway, device token, registration exchange or push key, anywhere.
- No per-room mute or alert switch.
- No change to how asks are marked or marks clear (ADR-033 MK-1).
- No services, forwards or tunnels on the phone (IO-20).
- No slash-command menu on the phone.
- No read-and-drive choice on the phone.

### (e) What it costs

1. **Alerts are opportunistic.** iOS may wake the app late, rarely or never, and never after a
   force-quit; a wake on a locked phone syncs nothing and shows nothing. A person learns of
   activity for certain only by opening Vox.
2. **More work in v0.5.0:** files (H-28, H-29), the Room menu (H-30, H-31), the light appearance
   with new token values (H-32), QR (H-33), Erase This Phone's Node (H-6), and the Session-steps
   fix in vox-core (H-27), which changes the shipped macOS and Linux builds.
3. **A phone's share can be pulled only while the phone's node runs** (IO-20).
