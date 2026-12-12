# ADR-057: The iOS App

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC 2119] [RFC 8174] when, and only when, they appear in all capitals, as shown here.

*The phone is its own node. It steers the person's agents, chats with people and shares files and
text in a room. There is no push, no server and, in v0.5.0, no background work: the app catches up
when it is opened. The phone is a computer and pairs with the person's computers as any computer
does; the phone joins rooms one at a time and has the Mac's Room menu.* *(Amended, amendment 1.)*
*(Amended, amendment 3: was "Each computer can delegate agent drive to the phone".)*

- **Status**: Accepted (2026-12-07) for v0.5.0 by the decider, who chose "Accept ADR-057 as
  revised; merge it; create the Project, the 6 epics and 26 stories in v0.5.0, Ready" in a question
  form. His product answers were chosen by question form the same day. An independent design
  review (gpt-6.1-sol, 2026-12-07, accept after fixes, 22 findings) prompted a revision; a second
  pass by the same reviewer (accept after fixes, 19 text corrections, most of them removing
  obligations nobody selected) was applied. The final text had no third pass. Nothing here is
  built: implementation, acceptance and delivery are recorded on the source-bound issues,
  separately from this decision status.
  *(Amended 2026-12-09, amendment 1, accepted by the decider the same day by question form (the
  option he chose: "Accept"), after one independent review (gpt-6.1-sol, accept after fixes)
  whose 17 text corrections are applied. No Apple push, and in v0.5.0 no background refresh and
  no local alert: the app catches up when opened (IO-10, IO-11); there is no typed always-on
  member (IO-5, IO-12); the phone also shares files and text, has the Mac's Room menu, follows
  the system's light or dark appearance, shows and scans QR codes and can erase its own node
  (IO-20 to IO-24); the screens, whose design he approved (IO-25, H-5); a Session-steps fault in
  vox-core (IO-26) and a link-local dial fault (IO-27), each to be fixed in v0.5.0; SP-4 ran.
  The text as amended for his further answers (the release cut, erasing, dropping background
  alerts, the Room menu's further actions, the screens' approval, the link-local fault and the
  local-network prompt) has not itself been reviewed again. All in the section "Amendment 1";
  each amended place is marked. Nothing is built.)*
  *(Amended 2026-12-10, amendment 2, accepted by the decider the same day by question form (the
  option he chose: "Accept it; merge it to main"), after an independent review (gpt-6.1-sol) whose
  six corrections are applied and which then accepted it: the delivery words he chose
  (IO-5, IO-10, IO-12, H-9); approving a phone is one computer-level trust relationship protected
  by the login account (IO-17, H-14, H-16); what story H-7 holds; Erase's wait is bounded (IO-24,
  H-6); how H-18 is proved. All in the section "Amendment 2"; each amended place is marked.
  Nothing is built.)*
  *(Amended 2026-12-11, amendment 3, accepted by the decider the same day by question form (the
  option he chose: "Accept. This is what I meant."), with an independent review (gpt-6.1-sol) on
  its pull request:
  the phone is a computer in ADR-035's sense, hosted by the app, paired as any two computers pair,
  under the existing computer policy and removal; the computer-to-phone delegation and its
  phone-only approval, review and removal are withdrawn (IO-6, IO-13, IO-17, IO-24, IO-25, H-6,
  H-14, H-15, H-16, H-24); the computer layer is to be hosted from vox-core (H-35) and run by the
  embedded node (H-36); the Mac also shows its pairing code as a QR code for the phone to scan,
  the option he chose on the same form (H-37); a spike with the shipped `vox` confirmed the
  policy. All in the section "Amendment 3"; each amended place is marked. Nothing is built.)*
  *(Corrected 2026-12-11, not a ruling and no decision changed: two statements of amendment 3 are
  made true to the code, IO-13's order of the computer vault and the node's unlock, and the
  removal's one evict-or-keep choice for all the rooms it lists; each place is marked.)*
  *(Amended 2026-12-12, amendment 4, recording the decider's answers of that day on a question
  form and in his typed words, and one review finding: one TestFlight upload, so no separate chat
  beta build (IO-8, IO-19, H-21, H-25); the app's identifier `us.vox.app` and its icon, the
  approved Vox mark he chose (IO-7); export compliance changes nothing in Vox's cryptography (IO-7); the local-network
  usage description and what H-22 is to record (IO-14, SP-3, H-22). The text was not put to him.
  All in the section "Amendment 4"; each amended place is marked. Nothing is built.)*
- **Release**: v0.5.0. "one of the biggest wants that I have for v0.5.0 is iOS app" (the decider,
  2026-12-07).
- **Tags**: ios, app, embedded-node, sessions, drive, anchors, files *(Amended, amendment 1.)*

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
  RL-4.9's delivery consequence stand; RL-4.9's per-room CLI status is not an iPhone coverage
  claim. A message is held for the phone by a member node that stays on (IO-12) and syncs when the
  app is opened (IO-10), or waits until members overlap. "#1 is probably right". A member reads
  forward from its trust: nothing an author posted before trusting it is delivered to it
  (ADR-055). The app MUST say this truthfully in one short general statement about delivery
  *(amended, amendment 2: was "one general sentence"; the words are in Amendment 2 (a) item 1)*, MUST NOT
  claim per room that a room has a member that stays on, and MUST NOT present itself as a
  message storage service. See "The relay question".
- **IO-6. Several computers.** The phone pairs with more than one of the person's computers
  ("#1 is how tern works"), as any computer does: pairing with one computer of a group adds the
  phone to the group (ADR-035 CT-8) *(amended, amendment 3: was "by the delegation in IO-17")*.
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
  and no background refresh and sends no device token to anyone (IO-10, IO-11).
  *(Amended, amendment 4:)* there is one TestFlight upload for v0.5.0 (IO-19). The app's
  identifier is `us.vox.app`, the same as the Mac app's (the option he chose). Its icon is to be
  the approved Vox mark (`assets/brand/vox-mark.svg`, ADR-028 L-10) on `#0c0d0f`, full-bleed, 15%
  larger than the Mac icon's proportions (the option he chose); the icon is committed on pull
  request #1736, not yet merged. Nothing in Vox's
  cryptography changes for App Store paperwork, and the export-compliance answer in App Store
  Connect remains his to give (Amendment 4 (a) item 4).
- **IO-8. Proof and release.** This is a scoped amendment to ADR-018 §9.1: the real iOS simulator
  app, including its embedded node, is a product participant. The final-v0.5.0 blocking on-demand release journey MUST drive its actual UI/accessibility against a real scratch daemon from the same
  commit, not an FFI harness. It MUST show joining and reading a room, posting and answering an ask,
  and Session approval at a real peer *(amended, amendment 1: denied-notification guidance
  removed, IO-10)*. Each claim MUST have a mutant that turns it red on that claim's own user-outcome assertion, as
  ADR-018 requires. Mutants MUST NOT add test knobs to the distributed app.
  Reds retain ADR-018's PRODUCT, PRODUCT (staging), CANNOT MEASURE and APPARATUS attribution. An
  apparatus failure or unmet measurement precondition is not a product-red mutant; a failed
  product step MUST NOT be relabelled apparatus. The simulator does not
  establish device signing, lock or cellular *(amended, amendment 1: push delivery removed)*. One
  physical iPhone run is a reported
  spike, not another gate.
  The on-demand release gate is to run the simulator proof; `release.yml` MUST run no proof, as
  ADR-018 requires.
  Protected signing and provisioning, App Store Connect archive upload and processing, beta review
  and export compliance MUST precede distribution. The proof, the one reported device spike, and delivery evidence MUST identify the source and app
  build they concern. TestFlight delivery is recorded with its build number and outcome; this adds
  no separate receipt system or per-build physical-device gate.
  The early chat beta is distinct from final v0.5.0, which includes Sessions. The earlier chat beta
  does not wait for Session features or a Session-approval proof; its evidence covers the features
  it offers. *(Amended, amendment 4: these two sentences are withdrawn. No separate early chat-beta
  build is to be made; the one TestFlight upload is the v0.5.0 build, from the commit the extended
  journey (H-24) proves.)* ADR-052 RG-15
  supersedes ADR-045's fleet, not the other way around.
- **IO-9. Not in v0.5.0.** Calls ("0.5.0 won't have voice calls .. maybe in v0.5.1 or later") and
  search ("push to v0.5.1"). Android is not a v0.5.0 platform (PRD-001 R31).
- **IO-10. Nothing arrives while the app is closed in v0.5.0.** *(Replaced, amendment 1.)* iOS
  suspends the app; it cannot keep a node and socket running. In v0.5.0 the app has no push
  (IO-11), no background refresh and no local alert, and asks for no notification permission
  (the option he chose: "Drop background alerts from v0.5.0 now; catch up on open only"). The app
  MUST say plainly that it catches up when it is opened and tells of nothing while closed, in IO-5's
  statement *(amended, amendment 2)*.
  Opening Vox starts a sync; receiving still needs a reachable member that holds what the phone
  is owed (IO-5).
- **IO-11. No push and no server.** *(Replaced, amendment 1.)* The app uses no Apple push: no
  APNs, no device token, no registration exchange, no sender, no push key and no push gateway. It
  is the same for every person, the decider included. *Why:* a push server is "telemetry that
  nobody wants to share with me" (the decider; Amendment 1 (a)).
- **IO-12. A member that stays on.** *(Amended, amendment 1.)* "there is no typed entity of
  "always on member" -- but yes, you only see messages from your join forward" (the decider). A
  person who wants messages held for a closed phone runs an ordinary member node on a machine that
  stays on, for example beside the anchor ("The relay question"), and admits it to the rooms to be
  held. It can read those rooms. Vox marks no node as always on: the app names nodes by the
  person's alias for them (ADR-028 K-3) and makes no per-room claim about one; it uses IO-5's
  general delivery statement *(amended, amendment 2)*. A member that was
  away (admitted and trusted, its node stopped) when a message was posted reads it on its return
  from a member that stayed on; a member that joins later reads nothing from before the author
  trusted it (ADR-055 FO-5, FO-6; SP-4). The non-member anchor keeps rendezvous records and
  in-flight datagrams, not room logs or keys (ADR-023 RL-6.1).
- **IO-13. Secrets on a locked phone.** The identity vault and room stores live in a file-protected
  profile; the remembered identity unlock credential is in Keychain `WhenUnlockedThisDeviceOnly`,
  with NSFileProtectionComplete for the profile's files *(amended, amendment 1: names the
  protection)*. The node MUST stop secret-using work on lock or
  background, zeroize keys and derived material, and clear sensitive UI and caches; it restarts
  after unlock and foreground return. It never runs in the background (IO-10). Suspension or
  termination during stopping MUST NOT leave
  secret work running or plaintext exposed on the next launch. Keychain accessibility alone does
  not lock a running node. Nothing syncs while locked.
  Initial setup offers the optional identity passphrase and explains an empty one. Device unlock
  alone opens the remembered identity, without another Face ID prompt (form choice); keyring
  changes retain ADR-028 K-11–K-13's separate authorization and window. The native app asks for a
  room passphrase separately from its link on first join and reopening a deliberately closed room,
  never in a Session or silently in a link or QR. Remembered-open rooms retain their sealed factors
  under ADR-010 AR-25/AR-26. The embedded FFI's Swift `String` passphrases are a gap: secret
  handling MUST use zeroizing Rust FFI treatment.
  The phone's computer vault (IO-17) is opened before the node's own unlock, because the node takes
  its computer when it starts, and is never unlocked alongside it; the computer's management role
  starts only after the node has unlocked as the computer's personal node. If the node's unlock
  fails, the management role never starts. It is dropped with the node on stop or lock, its
  signing key wiped *(amended, amendment 3; corrected 2026-12-11, not a ruling: it said "unlocked
  after the node's own unlock, not beside it", which cannot be built, because the node takes its
  computer when it starts)*.
  ADR-028 K-8 forbids identity backup: identity-bearing profile files MUST be excluded from backup.
  A restored install is a new node and a new computer, requiring a new pairing and room admission;
  remove the old phone from My Computers (IO-17) *(amended, amendment 1: push grants removed;
  amended, amendment 3: was "a new delegation" and "remove the old phone's read and drive
  grants")*. Previously unreleased private Session history is not promised to the new node
  (ADR-029 SC-2a).
- **IO-14. No nearby search.** The iOS configuration MUST disable custom nearby multicast, not
  merely hide its UI. The phone uses links and anchors; v0.5.0 does not request the multicast
  entitlement. Mapping discovery is separately nonfatal under IO-4. The app is to carry
  `NSLocalNetworkUsageDescription` ("Vox connects directly to your other computers and to room
  members on this network."), because the node dials peers' LAN addresses over UDP, which iOS
  gates behind the local-network permission (Apple TN3179) *(amended, amendment 4: a recorded
  review finding, not a ruling of the decider's)*.
- **IO-15. The lowest iOS version is 27** ("I run 27+"). The app, any extension, Rust build and
  provisioning floors MUST match; older devices are intentionally excluded. Required SDK,
  simulator and physical-device availability MUST be identified before implementation is ready.
  The selected journey and device spike MUST run on 27 or later; SP-1 ran on 26.5.
- **IO-16. The phone is its own node, not a remote** (ruled after SP-1 and SP-2, below). The
  remote over an app stream is not built.
- **IO-17. The phone is a computer.** *(Replaced, amendment 3: the computer-to-phone delegation,
  its review of a computer's node list and Remove Phone, which this rule held as amended by
  amendments 1 and 2, are withdrawn; Amendment 3 (a) says why.)* "the trust relationship is at the
  computer level the phone is treated as a computer" (the decider). The phone is a computer in
  ADR-035's sense: one Vox data root with its own management identity, hosted by the app that
  embeds the node instead of by a daemon. Its one node is that computer's selected personal node
  (this amendment's reading of his words "the node on that phone representing the individual"):
  the app MUST select it, as Vox.app saves its choice (ADR-035 CT-13), since computer policy would
  otherwise treat it as an agent node that a personal node may drive (ADR-038 FX-3). Every
  computer presents itself by a name (today a daemon's host name), so the app gives the phone's
  computer its name once, when it creates the computer state, from the device's name as iOS gives
  it to the app (the name `Computer::open` records at creation); there is no rename. The phone
  pairs with another of the person's computers exactly as two computers pair (ADR-035 CT-6–CT-11;
  ADR-038 FX-2): a one-time pairing code is scanned or pasted from one to the other, each side
  shows the authenticated peer and the policy, and each side approves. Existing computer policy
  then applies unchanged (ADR-035 CT-3; ADR-038 FX-3): the phone's node, a personal node, reads
  every node of the group and drives its agent nodes, current and future, on every computer of
  the group; every node of the group reads it; computer policy grants no node drive over it.
  Pairing joins no rooms and copies no passphrase (CT-10). The phone is removed as any computer
  is (CT-16–CT-18), from My Computers on any computer of the group. Its management role runs only
  while the app is open (IO-10), so pairing exchanges and policy updates reach the phone only
  then, as they reach any
  computer only while it runs. Pairing is protected as computer trust is: by the login account on
  a computer (ADR-035, "Its protection is the OS-account boundary") and, in this ADR's wording, by
  the app's protected data on the phone (IO-13). Any program running under that login can pair a
  computer as the person can, an accepted threat model (Amendment 2 (a) item 2). v0.5.0 adds no
  new authentication. The client keeps refusing a caller marked as an agent's session (ADR-031
  LT-8).
  The iPhone app introduces no new entity type, record kind, wire message or trust rule: "I'm not
  trying to invent any new entity types just because we're making an ios app" (the decider).
- **IO-18.** *(Amended, amendment 1.)* The phone joins rooms one at a time, from a link, pasted
  or scanned (IO-23), and a separately entered passphrase, as any member does. It also creates
  rooms (IO-21).
- **IO-19. Chat first.** *(Amended, amendment 1.)* The first TestFlight build is to have rooms,
  reading, posting, and asks and answers (push removed; no alerts, IO-10). Files, the Room menu,
  light and dark, and QR follow before final v0.5.0 (the option he chose). *(Amended, amendment
  4: the sentence "The first TestFlight build is to have rooms, reading, posting, and asks and
  answers" is withdrawn and replaced by: no separate early build is to be made; the one TestFlight
  upload is the v0.5.0 build, from the commit the extended journey (H-24) proves, once the Room
  menu and Sessions are in. That files, the Room menu, light and dark, and QR follow is build
  order, not an upload.)* Final v0.5.0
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
  share only while the app is open, so a member can pull a phone's share only then. The phone
  offers no services, forwards or tunnels (ADR-028 §4).
- **IO-21. The Room menu.** *(Added, amendment 1.)* The phone has every action in the Mac's Room
  menu ("Everything the Mac's Room menu has", the option he chose): ADR-014 M-21's Room menu, Copy
  Room Link, Rename…, Retention…, Admins…, Leave and End for Everyone…; and, with the Mac's words,
  the four actions the built Mac app has beyond M-21 (the option he chose;
  `apps/macos/Vox/Commands.swift`): Pause… and Resume… (ADR-033 PA-1–PA-5; pausing is driving,
  PA-3), Remove or Readmit Member… (ADR-007 G-28–G-31) and Anchors… (ADR-032 AN-5, AN-8). The
  phone also creates a room (M-21's New Room) with the anchors the person gives, none required
  (IO-4), and joins one (IO-18). Setting a room's anchors on the phone offers the field, not the
  search for an anchor (IO-14). Each action keeps the authority and confirmation it has on the
  Mac.
- **IO-22. Appearance follows the system.** *(Added, amendment 1.)* On the phone the app follows
  the system's light or dark appearance (the option he chose). Dark keeps ADR-028 L-2's values;
  the light values proposed in the H-5 design and approved with it (IO-25) are to be added for
  each L-2 token to the token file `assets/theme/vox-tokens.json`, from which Vox-drawn UI takes
  its values (ADR-028 L-1); system-provided chrome keeps iOS 27's shapes and materials (IO-25).
  Increase Contrast and Reduce Motion are respected in both (L-5). The Mac app and the TUI are
  unchanged.
- **IO-23. QR codes.** *(Added, amendment 1.)* The phone shows its node's fingerprint as a QR code
  (ADR-028 K-1), scans a fingerprint when comparing (K-5; a mismatch stays its own action), and
  scans a room link when joining; the room passphrase is still entered separately, never in a QR
  (IO-13). The camera permission is asked on the first scan; paste and typing remain (K-5).
- **IO-24. Erase This Phone's Node.** *(Added, amendment 1.)* You holds an Erase This Phone's Node
  action (the option he chose). After a confirmation it first leaves each room as an ordinary
  leave does (ADR-023 RL-8.1, RL-8.1a; ADR-052 RG-14), so the rooms it can reach are told this
  phone is leaving; it waits for those departures to be taken no longer than the app's 60-second
  departure-delivery wait *(amended, amendment 2)*; then it deletes the phone's node and its rooms from the
  phone, including rooms no member could be reached for, without keeping RL-8.1a's hidden copy
  (the option he chose).
  With no identity backup (ADR-028 K-8), a node made afterwards is a new node. Erasing edits no
  other member's keyring; other members remove the old node from theirs (K-8). Erasing deletes the
  phone's computer state with its node, so a phone paired afterwards is a new computer. On the
  person's other computers the erased phone stays in My Computers, as any computer whose data root
  is gone does: its connectivity is shown as unknown (the Mac app says "current reachability
  unknown") and its grants stay until the person removes it there as any computer (IO-17). Erase's
  confirmation says so; erasing adds no step on the other computers *(amended, amendment 3: was "A
  computer's delegation is withdrawn separately, with Remove Phone (IO-17)")*.
- **IO-25. The screens** (story H-5; the options he chose). *(Added, amendment 1.)* The screens
  are designed in `docs/design/ios-app-screens.md` (story H-5), which the decider approved by
  question form (the option he chose: "Approve it, with the proposed light colours; adjust details
  as screens get built"). Its rulings:
  1. One navigation stack with Rooms as its root and a You button; no tab bar.
  2. A room opens at General, with a waiting Session's tab marked; its tab row is the Mac's:
     General, a tab per open Session the person can drive, and Ended (ADR-033 LY-1, LY-3, LY-4).
  3. Marks clear on read as on every client today (ADR-033 MK-1 unchanged); the words under an
     unread post are the Mac's.
  4. Withdrawn by amendment 3: the phone's grants follow computer policy (IO-17).
  5. Withdrawn by amendment 3: pairing needs no identity passphrase and reviews no node list
     (IO-17).
  6. Withdrawn by amendment 3: the phone has My Computers, as the Mac does (IO-17, H-15).
  7. After device unlock the person returns to the screen they were on.
  8. The node name is pre-filled "iphone" and editable.
  9. Vox's buttons and cards keep the Mac's style; system-provided chrome keeps iOS 27's shapes
     and materials.
  10. Dynamic Type scales every screen.
  11. Withdrawn by amendment 3: the phone is removed as any computer is (IO-17).
  12. There are no alerts in v0.5.0 (IO-10), so there is no per-room alert switch.
- **IO-26. A member receives every Session step it is owed.** *(Added, amendment 1.)* A private
  pull that skips earlier positions MUST retain recovery demand for the skipped interval through
  the existing range-demand path, without extending the member's access. A member MUST receive
  every still-retained Session step it is owed from the later of its join and its gaining drive;
  this includes the opening only if the opening lies within that entitlement and is still
  retained (ADR-029 SC-2a as amended by ADR-031 SA-8; IO-19: "without silent truncation"). Found
  while proving H-17: in the reproduced first pull, the bounded live-tail response omitted earlier
  positions, including the Session's opening, and the receiver advanced its cursor without
  recording recovery demand for that skipped interval, so the member did not see the Session
  ("Room Sessions are following from donor boundary N; earlier coverage is unknown."). Reproduced
  with two daemon-hosted members: of steps written while the key was on its way, 30 were all
  read, and 34 or more gave no Session at all. Cause, at
  main `77c18c7fa`: `let gap = self.gap && restored;` in
  `crates/vox-core/src/node/channel/private_session/pending_upgrade/page.rs:556`, the gating added
  with #1188, so `pending_upgrade.rs:2007` never records the skipped interval as range demand. It
  affects the shipped macOS and Linux builds. The fix is to be in vox-core, the smallest change
  that removes this cause (ADR-052 RG-0), proved by real use of the shipped `vox` binary with a mutant
  (ADR-018). The separate late-key wait of issue #1589 did not reproduce beyond a few seconds and
  is not changed.
- **IO-27. A node on a link-local address reaches a link-local peer.** *(Added, amendment 1.)* A
  node bound to a link-local address MUST complete a dial to a link-local peer on its link,
  directly and without an anchor (ADR-012 N-1, N-2: "the same LAN"). Found on the way to v0.5.0
  and given its own story by house rule: reproduced on macOS with two scratch daemons listening on
  `[fe80::1%1]:0`, a join failed with `join did not get in — board (unreached) 30.51s … no answer
  from the room's host … at /ip6/fe80::1/udp/PORT`. A reading of the cause, not yet traced: the
  node's addresses carry no scope, the answer comes back with the socket's scope, and QUIC drops it
  as from another address (`crates/vox-core/src/nat/reachability.rs`, `dialable_candidates`). The
  cause is to be traced before anything is changed, then removed with the smallest change (ADR-052
  RG-0) and proved by real use of the shipped `vox` binary with a mutant (ADR-018).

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
  observations, and a large Session turn. Also observe that no local-network permission prompt
  appears on first launch, join and use, including when a peer's LAN address is dialled; the
  simulator cannot show whether iOS would ask (Apple TN3179) *(amended, amendment 1)*. *(Amended,
  amendment 4, a recorded review finding, not a ruling of the decider's: the sentence "Also observe
  that no local-network permission prompt appears on first launch, join and use, including when a
  peer's LAN address is dialled" is replaced by: record whether iOS asks for local-network
  permission and with what words, and what the app says for a LAN peer when the person refuses and
  when the person allows; a raw socket error shown when the person refuses is a defect to be filed;
  IO-14.)* Record
  results, not an invented threshold.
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
| Daemon trust (ADR-035, ADR-038) | large | the computer identity, its vault, the pairing ceremony and the policy are owned by the daemon process (`crates/vox-tui/src/daemon.rs`); `crates/vox-ffi/src/computer.rs` holds records only *(amended, amendment 3: source review found them in vox-core; only their startup and follower are in vox-tui, Amendment 3 (a))* |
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

*(Amended, amendment 1: H-4, H-5, H-6, H-9, H-10, H-16, H-19, H-22 and H-26 are
rewritten; H-11, H-12, H-13 and H-23 are removed and keep their numbers; H-27 to H-34 are added.)*
*(Amended, amendment 2: H-6, H-7, H-9, H-14, H-16 and H-18 are rewritten.)*
*(Amended, amendment 3: part 4 is renamed from "A computer delegates to the phone"; H-6, H-14, H-15,
H-22 and H-24 are rewritten; H-16 is withdrawn and keeps its number; H-35 to H-37 are added.)*
*(Amended, amendment 4: H-21, H-22 and H-25 are rewritten; the chat beta of parts 1 to 3 is a
stage of the build, not an upload.)*

The work is cut by what a person can use at the end of each part. The order below is the build
order (IO-19): parts 1 to 3 make the chat beta, parts 4 and 5 complete v0.5.0, and part 6 runs
beside them. H-28 to H-33 follow the first build and complete v0.5.0 with parts 4 and 5 (the
option he chose, IO-19). Each line is one piece of work; its requirement is the IO it names.
*(Amended, amendment 4: "the chat beta" and "the first build" here name a stage of the build; no
separate chat-beta build is uploaded.)*

### 1. The embedded node is ready for a phone

- **H-1.** The embedded node posts asks, answers and replies with the same reply rules the daemon client applies (IO-19).
- **H-2.** The embedded node notices a change of network on iOS and recovers through the existing recovery path, and reaches an anchor and a room link on NAT64 and without port mapping (IO-4).
- **H-3.** The iOS build of the node runs no nearby multicast and has an iOS 27 floor (IO-14, IO-15).
- **H-34.** A node bound to a link-local address completes a dial to a link-local peer: the cause is to be traced, then fixed in vox-core with the smallest change and proved by real use of the shipped `vox` binary with a mutant (IO-27).
- **H-4.** The embedded node stops secret-using work when the phone locks or the app leaves the foreground, restarts after unlock, takes passphrases through zeroizing memory, and keeps its identity out of backups (IO-13).
- **H-28.** The embedded node shares and pulls files in a room as the daemon does, serving a share while the app is open (IO-20).
- **H-30.** The embedded node creates a room with the anchors given and copies its link, pauses and resumes it, renames it, sets its retention, admins and anchors, removes or readmits a member, leaves it and ends it for everyone (IO-21).

### 2. The iPhone app, for chat

- **H-5.** The app's screens are designed in `docs/design/ios-app-screens.md`, approved by the decider, before the stories that build them start (IO-25).
- **H-6.** A person installs the app, makes the phone's node, opens it again after a lock by unlocking the phone, and can erase the phone's node from You after a confirmation, telling the rooms it can reach that it is leaving and waiting for that no longer than the app's 60-second departure-delivery wait; the confirmation says that the person's computers keep listing the phone until it is removed there (IO-13, IO-15, IO-24).
- **H-7.** A person joins a room from a link and a separately entered passphrase, reads it and posts to it, with General's reading state (a message shown is marked read; unread marks and counts; read-by words), thread summaries and navigation, with replies kept out of General, the composer's To and Urgent and its @name and ! tokens, and the embedded node's read-state and addressing calls these need (IO-18, IO-25).
- **H-8.** A person reads an ask and answers it from the phone (IO-1, IO-19).
- **H-9.** The app says in one short general statement how a room's messages reach a closed phone and that it catches up when opened, names nodes by the person's alias for them, and makes no per-room claim that a member stays on (IO-5, IO-10, IO-12).
- **H-29.** A person sends a file or image to a room from the phone and opens one a member shared (IO-20).
- **H-31.** A person creates a room with anchors they give and uses the Room menu from the phone: Copy Room Link, Pause, Resume, Rename, Retention, Admins, Remove or Readmit Member, Anchors, Leave, End for Everyone (IO-21).
- **H-32.** The app follows the system's light or dark appearance, with the approved light values in the token file (IO-22).
- **H-33.** A person shows the phone's fingerprint as a QR code, scans a fingerprint to compare it and scans a room link to join, with the camera permission asked on the first scan (IO-23).

### 3. Delivery while the phone is closed

- **H-10.** A member that was away when a message was posted reads it on its return from a member that stayed on, which may run in the anchor's daemon, and a member that joins later reads nothing from before its trust (IO-12, SP-4).
- **H-11.** Removed by amendment 1: no Apple push (IO-10).
- **H-12.** Removed by amendment 1: no Apple push (IO-10).
- **H-13.** Removed by amendment 1: no background alerts in v0.5.0 (IO-10).

### 4. The phone is a computer

- **H-35.** The computer layer is hosted from vox-core: the code that starts a computer's management role and the follower that keeps its trust current move from vox-tui into vox-core, so the daemon and the embedded node share one copy; nothing changes for a person on macOS or Linux, and the daemon's existing pairing and removal journeys are its proof (IO-17).
- **H-36.** The embedded node is a computer: `VoxNode` opens the computer state inside the phone's data directory, starts and stops its management role with the node, selects its node as personal, gives its computer its name once at creation, and offers over UniFFI the status, a pairing code, pairing from a code, review, approve, cancel, remove with the removal's room review and its one evict-or-keep choice *(corrected 2026-12-11)*, and retire; removing a member from a room is already the embedded node's (H-30); the real embedded Swift program is to pair with a scratch daemon and then drive an agent Session (IO-13, IO-17).
- **H-15.** My Computers on the phone: status, this computer's name, this phone's pairing code to copy, scanning or pasting a computer's code, review, Trust This Computer, cancelling a pending pairing, Remove with the rooms it would act on and one evict-or-keep choice for them *(corrected 2026-12-11)*, and Retire after this phone is removed, modelled on the Mac app's My Computers sheet; screens S12, S13 and S19 of `docs/design/ios-app-screens.md` are to be replaced accordingly, and the onboarding text is to say to pair this phone with a computer (IO-17).
- **H-37.** The Mac app's Create Pairing Code sheet is also to show the code as a QR code, and the phone's scanner (the one H-33 builds for room links) is to read it in Add Computer; paste still works (IO-17, IO-23).
- **H-14.** The phone-only approval is to be removed: `vox computer phone`, the Mac app's Approve Phone… and Phones list, the computer state's phone approvals (field 37), the keyring's phone origin (its fifth element) and `Untrust { person: false }`, their control request, FFI records, proofs and manual text are to be deleted, and the plain grouped guard in `begin_owned_local_trust` is to be restored (IO-17).
- **H-16.** Withdrawn by amendment 3: the phone is removed as any computer is (ADR-035 CT-16–CT-18), which exists; its branch is not merged (IO-17).

### 5. Sessions on the phone

- **H-27.** A member receives every still-retained Session step it is owed across private-pull pages, including the opening only when it lies within its entitlement and is still retained; the skipped-interval fault is to be fixed in vox-core and proved by real use of the shipped `vox` binary with a mutant (IO-26).
- **H-17.** The embedded node lists Sessions and pages a Session's transcript, bounded and lazy (IO-19).
- **H-18.** The embedded node drives a Session: approve or reject, answer, type a prompt, interrupt; approve, reject and answer are to be proved through the real `vox agent hook`, a typed prompt and interrupt are to be proved through the desktop proofs' stand-in harness, and a live Claude Code or OMP run is an optional proof (IO-8, IO-19).
- **H-19.** In the app a person sees the Sessions waiting on them, reads a transcript, and approves, rejects, answers, prompts (a prompt beginning with "/" sent as typed) and interrupts (IO-1, IO-19).

### 6. Proof and delivery

- **H-20.** A simulator journey drives the chat beta's app against a real scratch daemon, with a mutant for each claim (IO-8).
- **H-21.** The submission path for the one TestFlight upload: signing, upload from the commit the extended journey (H-24) proves, the export-compliance answer and Apple's beta review; it is the same upload as H-25's (IO-7) *(amended, amendment 4: it said "The chat beta reaches testers through a public TestFlight link, after signing, upload, the export-compliance answer and Apple's beta review")*.
- **H-22.** One physical iPhone spike, SP-3, is to report cellular through the public anchor, network moves, lock and unlock, NAT64, whether iOS asks for local-network permission and with what words, and what the app says for a LAN peer when the person refuses and when the person allows *(amended, amendment 4, a recorded review finding: it said "that no local-network prompt appears")*, scanning a Mac's pairing code (H-37) *(amended, amendment 3)*, and the app's size, memory and battery cost (IO-8).
- **H-23.** Removed by amendment 1: no Apple push (IO-10).
- **H-24.** The simulator journey is extended to Sessions and computers: through the app's UI it pairs with a scratch daemon's computer, shows the group in My Computers, approves an agent Session's step, cancels a pending pairing, removes a second computer choosing evict *(corrected 2026-12-11)*, and retires after being removed; it blocks final v0.5.0 (IO-8, IO-17).
- **H-25.** Final v0.5.0, with Sessions, reaches testers through TestFlight, by H-21's upload (IO-7, IO-19) *(amended, amendment 4)*.
- **H-26.** The scoped changes to the existing ADRs are to be applied as listed in the amendment table, without widening the selected phone policies (IO-2, IO-7, IO-8, IO-17, IO-19, IO-20, IO-21, IO-22, IO-23, IO-24, IO-25).

## What is deliberately not designed here

The screens are designed in `docs/design/ios-app-screens.md` (story H-5), from ADR-028 (one
experience) and IO-25, not in this ADR *(amended, amendment 1)*.

## What this ADR is to amend when accepted

*(Amended, amendment 1: the K-1/K-5, F-2 and DR-1 rows are widened; the L-2, L-1b, L-6, ADR-032
AN-6/AN-8 and ADR-023 RL-8.1a rows are added.)*
*(Amended, amendment 2: the ADR-035 phone-approval row is added.)*
*(Amended, amendment 3: the ADR-035/ADR-038 delegation row and the ADR-035 phone-approval row are
withdrawn; the ADR-035 Terms row is added.)*

| Line | Is | Is to become |
|---|---|---|
| ADR-014 Context | iOS v0.4.1 | v0.5.0, this ADR |
| ADR-026 S-4 | iOS v0.4.0 | v0.5.0, this ADR |
| ADR-028 K-1, K-5 | QR display and scanning in v0.4.1 | v0.5.0 with the iOS app: show the fingerprint as a QR code, scan to compare, scan a room link (IO-23) |
| ADR-028 L-2 | dark is the default and only theme | on the iPhone, the system's light or dark appearance, with light values in the token file (IO-22); the Mac app and the TUI unchanged |
| ADR-028 L-1b | text size scales the conversation only | on the iPhone, Dynamic Type scales every screen (IO-25) |
| ADR-028 L-6 | all app surfaces use tokens; system glass only on toolbar and menu bar extra | on the iPhone, Vox-drawn content uses the tokens; system-provided chrome keeps iOS 27's shapes and materials (IO-25); the Mac app is unchanged |
| ADR-028 F-2 | the daemon serves a share until it ends; no foreground process is needed | on the iPhone, the embedded node serves a share only while the app is open (IO-20) |
| ADR-032 AN-6, AN-8 | New Room and the room's menu offer the anchor field and a search for an anchor | on the iPhone, the field only; no search (IO-14, IO-21) |
| ADR-023 RL-8.1a | a left room is held hidden until a member echoes the departure | Erase This Phone's Node leaves each room, then deletes every room at once, reached or not (IO-24) |
| ADR-018 §9.1 | every participant is shipped `vox` | real iOS simulator app exception in IO-8, with product-red mutants |
| ADR-035 CT-2–CT-5, CT-12, CT-14–CT-18; ADR-038 FX-1–FX-4 | individual node or mutual daemon policy | separate computer-to-phone delegation and removal in IO-17; FX-3's agent prohibition stands *(withdrawn by amendment 3: the notes applied before ADR-035 CT-1 and ADR-038 FX-1 on `integrate/v0.5.0`, and their CT and FX markers, are to be removed; the phone pairs under those ADRs unchanged)* |
| ADR-035 Requirements, the ADR-057 IO-17 note before CT-1 (on `integrate/v0.5.0`) | names no protection for approving a phone | approving a phone is computer trust, protected by the login account; no new authentication (IO-17, amendment 2) *(withdrawn by amendment 3: the note is to be removed; ADR-035's own "Its protection is the OS-account boundary" covers pairing any computer, the phone included)* |
| ADR-035 Terms, "computer" | one Vox installation's daemon and data root | a computer is one Vox installation's data root and its management identity, hosted by the daemon or by an app that embeds the node (IO-17, amendment 3) |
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
question form, and accepted by him on 2026-12-09 by question form (the option he chose: "Accept").
Where he typed words they are quoted; otherwise the option he chose is described. One
independent review (gpt-6.1-sol, accept after fixes) preceded acceptance; its 17 text corrections
are applied, as changed by his answers on the acceptance form and after it. The text as amended
for those answers has not itself been reviewed again. Nothing is built.)* Each amended place is
marked where it stands.

### (a) What was found

1. **No sender can know when to alert another person, and he wants no push server.** Asked how
   alerts work, the decider observed: "haha -- I think we'll never have notifications then in
   reality -- because I'll never know when to send one -- the design prevents me from knowing
   that for other users". Offered a push gateway that members' nodes would call, he refused it:
   "No I think you misunderstood my concern the entire intent of this tooling is to make it so
   that there's not a centralized server that's eavesdropping on anything that you're doing it
   would not make sense at all for our use case for people to have this sort of push server
   phone home thing that's telemetry that nobody wants to share with me". The always-on member's
   push design was removed.
2. **Background refresh was chosen, then dropped.** He first chose the option of no push at all:
   iOS wakes the app in the background when it chooses, the app syncs and shows a local alert,
   with no server and no Apple push key. Then he was told what that costs: each background wake
   must unlock the node, with its 256 MiB key-stretching step (ADR-010 AR-10); iOS may kill a
   background task that uses that much memory and grants at most about 30 seconds; and nothing
   fires while the phone is locked (IO-13). He chose the option "Drop background alerts from
   v0.5.0 now; catch up on open only". So in v0.5.0 the phone does nothing in the background
   (IO-10).
3. **There is no typed always-on member.** "there is no typed entity of "always on member" --
   but yes, you only see messages from your join forward". The accepted text spoke of an
   always-on member as if it were a kind of node, and its H-10 and SP-4 had a later joiner read
   from it, which ADR-055 rules out: a newcomer reads nothing from before an author's trust of it
   (FO-5, FO-6). SP-4 was corrected to a member that was away and ran on 2026-12-08 (Spikes).
4. **A member can miss a Session when its first private pull skips the opening.** Found while
   proving H-17; IO-26 holds the reproduction, the cause and the governing lines. Offered a 0.4.x
   patch, the decider chose the option of fixing it inside v0.5.0.
5. **A node on a link-local address cannot reach a link-local peer.** A desktop fault found on the
   way; the acceptance form said it gets its own story in v0.5.0 by house rule (IO-27, H-34). Its
   cause is a reading, to be traced before anything is changed.
6. **What else the phone does.** Files and text, in his words in IO-20; and, as options he chose:
   the Mac's Room menu with the four actions the built Mac app adds; the system's light or dark
   appearance; QR codes; Erase This Phone's Node, which first tells the rooms it can reach; the
   screens of story H-5, whose design he approved; a Session prompt that begins with "/"; and the
   release cut, in which files, the Room menu, light and dark, and QR follow the first build
   *(amended, amendment 4: the first build is a stage of the build, not an upload; IO-19)*.
   Story H-3's review added that only a physical iPhone can show whether iOS asks for
   local-network permission (SP-3).

### (b) The rules

IO-10 and IO-11 are replaced; IO-5, IO-7, IO-8, IO-12, IO-13, IO-17, IO-18 and IO-19 are amended;
IO-20 to IO-27 are added. In "How this ships", H-11, H-12, H-13 and H-23 are removed; H-4, H-5,
H-6, H-9, H-10, H-16, H-19, H-22 and H-26 are rewritten; H-27 to H-34 are added. SP-3 gains the
local-network observation, SP-4 is recorded as run and SP-5 is removed. The table of amendments
to other records gains ADR-028 L-2, L-1b and L-6, ADR-032 AN-6/AN-8 and ADR-023 RL-8.1a, and
widens its K-1/K-5, F-2 and ADR-029 DR-1 rows.

### (c) What a person sees

- The phone tells of nothing while Vox is closed. It says that it catches up when opened; opening
  it starts a sync, which still needs a reachable member that holds what the phone is owed. It
  asks for no notification permission.
- No room claims a member that stays on; the app says once how messages reach a closed phone and
  names nodes by the person's alias for them.
- In a room, files and images are sent and opened, and the Room menu is the Mac's, Pause, Resume,
  Remove or Readmit Member and Anchors included; a new room uses the anchors the person gives.
- The app is light or dark as the phone is, and Dynamic Type scales every screen.
- You shows the phone's fingerprint as a QR code and holds Erase This Phone's Node; comparing a
  fingerprint and joining a room can scan.
- A Session prompt that begins with "/" reaches the harness as typed.
- A member given drive sees every still-retained Session step it is owed, however many were
  written before its first pull; the opening only when it lies within what it is owed.
- Two nodes on one link reach each other on link-local addresses.

### (d) What is deliberately not built

- No Apple push, push gateway, device token, registration exchange or push key, anywhere.
- No background refresh, no local alert and no notification permission request in v0.5.0, and so
  no per-room alert switch.
- No change to how asks are marked or marks clear (ADR-033 MK-1).
- No services, forwards or tunnels on the phone (IO-20).
- No slash-command menu on the phone.
- No read-and-drive choice on the phone.

### (e) What it costs

1. **A person learns of activity only by opening Vox.** Opening starts a foreground sync;
   receiving still requires a reachable member holding the messages and keys the phone is owed.
2. **More work in v0.5.0:** files (H-28, H-29), the Room menu (H-30, H-31), the light appearance
   with new token values (H-32), QR (H-33), Erase This Phone's Node (H-6), the Session-steps fix
   in vox-core (H-27) and the link-local dial fix (H-34), both of which change the shipped macOS
   and Linux builds.
3. **A phone's share can be pulled only while the app is open** (IO-20).

## Amendment 2 (2026-12-10): the delivery words, the phone approval's protection, and three clarifications

*(Added 2026-12-10, amendment 2, from the decider's answers of 2026-12-10 and the reviews of
stories H-6, H-7 and H-18, and accepted by him on 2026-12-10 by question form (the option he chose:
"Accept it; merge it to main"). Where he typed words they are quoted; otherwise the option he chose
is described. Nothing is built.)* Each amended place is marked where it stands.

### (a) What was found

1. **The delivery words.** Asked which words the phone shows under the newest message in every
   room and in You, he chose the option of three short sentences: "Vox keeps no messages on a
   server. When you open Vox, it catches up from any member's node that stayed on; if none did, a
   message waits until a node that has it and this phone are open at the same time. While Vox is
   closed, nothing arrives and nothing alerts you." Three sentences are not "one general
   sentence", so IO-5 and H-9 now say "one short general statement".
2. **Approving a phone is computer trust.** Asked how approving a phone on a computer should be
   protected, he typed: "even though there's only a single node on the phone representing a
   human, My expectation is that we would have Damon or computer level trust, As opposed to only
   trying to enable trust for the new node for every single node that I already have in flight".
   This supersedes the per-node passphrase proof the integration owner, not the decider, had
   chosen for H-14. Told that the lock is then his login on that computer, that anything running
   under his login could approve a phone or link a computer, that v0.5.0 adds no new lock and that
   the manual says so plainly, he typed: "right -- if you're running arbitrary commands in the
   security context of my account -- you already won", and "this is an accept threat model that I
   expect users to fix with containment if they need".
   *(Amended, amendment 3: approving a phone is now pairing a computer, approved on both sides
   (IO-17); the login account as the boundary, and the accepted threat model, stand for all
   computer trust.)*
3. **Reading and composing in General had no story.** The review of H-7's candidate found that
   a shown message was not marked read, that unread marks, counts and read-by words were absent
   (ADR-028 RR-1, R-6, RR-3; IO-25 ruling 3), that General showed thread replies and had no thread
   summaries or navigation (ADR-033 TH-2), and that the composer had no To and Urgent and no
   `@name` and leading `!` tokens (ADR-028 K-4; ADR-033 CO-2), none of which another story owned.
   They belong to H-7, with the embedded node's read-state and addressing calls they need.
4. **Erase's wait.** Erasing waits for the departures of IO-24 no longer than the app's 60-second
   departure-delivery wait, then erases, reached or not (H-6's candidate).
5. **How H-18 is proved.** H-18's candidate reports that approve, reject and answer reached the
   real `vox agent hook`, and that a typed prompt and interrupt reached the desktop proofs'
   stand-in harness. A live Claude Code or OMP run needs a signed-in model, so it is an optional
   proof (ADR-018 §10 item 2), not one that blocks.

### (b) The rules

IO-5, IO-10, IO-12, IO-17 and IO-24 are amended; H-6, H-7, H-9, H-14, H-16 and H-18 are rewritten.
The table of amendments to other records gains the ADR-035 phone-approval row, to be applied
through H-26. No requirement is added or removed.

### (c) What a person sees

- Under the newest message in every room and in You, the three sentences of (a) item 1.
- Approving a phone on a computer is one approval of computer trust, not one per node; it is
  refused from an agent's session, and the manual says that any program running under the
  person's login can approve a phone as they can. *(Amended, amendment 3: a phone pairs as a
  computer, approved on both sides (IO-17); the refusal and the manual's boundary stand.)*
- In General, a shown message is marked read; unread marks, counts and read-by words show; threads
  show as summaries with navigation, and their replies stay out of General; the composer has To,
  Urgent, and `@name` and `!` tokens.
- Erase This Phone's Node erases once the rooms it can reach have taken its departure, or once
  the app's 60-second departure-delivery wait has passed.

### (d) What is deliberately not built

- No new authentication for approving a phone or for computer trust in v0.5.0, and no per-node
  passphrase proof. *(Amended, amendment 3: for pairing any computer, the phone included.)*
- No blocking proof with a live Claude Code or OMP harness.

### (e) What it costs

1. **Anything running under the person's login can approve a phone**, and so give it drive over
   the agent nodes' private Session activity; a person who needs more contains such programs.
   *(Amended, amendment 3: a phone's pairing is also approved on the phone (IO-17); anything
   running under the login can still approve a pairing on that computer.)*
2. **A room not reached within the app's 60-second departure-delivery wait is not told** that the
   phone left.
3. **H-7 is larger** than its first breakdown.
4. **A live harness is proved only on request**, as an optional proof.

## Amendment 3 (2026-12-10): the phone is a computer

*(Added 2026-12-10, amendment 3, from the decider's answers of 2026-12-10, and accepted by him on
2026-12-11 by question form (the option he chose: "Accept. This is what I meant."). Where he typed
words they are quoted; otherwise the option he chose is described. Nothing is built.)* Each
amended place is marked where it stands.

### (a) What was found

1. **The phone is a computer.** Asked three questions about a private computer-to-phone message
   that would carry a computer's node list and its removal notice to the phone, he typed, to the
   first: "I think your prior question misunderstood my intent I don't need the phone to see the
   list of nodes of the computer the trust relationship is at the computer level the phone is
   treated as a computer and then the remote computer that we're pairing with just like any other
   computer to computer pairing. And this question doesn't make any sense at all to me like why
   are we treating the phone differently than any other node on any other computer whether it's a
   phone or a computer a node is a node a room is a room we're not inventing anything new for
   this." To the second: "Again see my prior answer -- The phone has both the phone as the
   computer as well as the node on that phone representing the individual who's going to be
   typing in the chat session. Computer based trust is at the computer level not at the node
   level." For the third, on scope, the option he chose: "Keep it all in v0.5.0". The same day he
   added: "Yeah and just to be clear I'm not trying to invent any new entity types just because
   we're making an ios app".
   So the phone is a computer in ADR-035's sense: one Vox data root with its own management
   identity, hosted by the app that embeds the node instead of by a daemon. Its one node is that
   computer's selected personal node, which is this amendment's reading of his words "the node on
   that phone representing the individual". It pairs with another computer exactly as two computers
   pair (ADR-035 CT-6–CT-11), existing computer policy applies unchanged (ADR-038 FX-3: a
   personal node drives the agent nodes and reads the rest; the policy grants no node drive over
   it), and it is removed as any computer is (CT-16–CT-18). The iPhone app introduces no new
   entity type, record kind, wire message or trust rule (IO-17).
2. **Why this ADR had gone the other way.** SP-1's table sized daemon trust as large because "the
   computer identity, its vault, the pairing ceremony and the policy are owned by the daemon
   process". That was an estimate of size, and reading the source on 2026-12-10 found it mostly
   wrong. The computer's state, vault, signed history and policy, the pairing ceremony, removal
   and the policy's application to each node are in vox-core (`crates/vox-core/src/node/computer.rs`
   and `computer/`, `crates/vox-core/src/node/actor/computer.rs`). Only the code that starts the
   management role and the follower that keeps trust current are in the daemon
   (`crates/vox-tui/src/daemon.rs`, `crates/vox-tui/src/host/computer.rs`), about 400 lines. The
   design and its reviews also read "iOS runs no background daemon" (ADR-026 S-4) as "the phone
   has no computer identity"; IO-17 said "without enrolling an iOS daemon". The facts were only
   that iOS runs no background process and that the daemon started the computer layer; neither
   rules out a computer hosted by the app. The options put to him on 2026-12-07 were framed by
   that estimate and that reading, and the delegation of IO-17 followed from them.
3. **What pairing gives the phone.** Computer policy, read in source (`derive_plan` and `POLICY`
   in `crates/vox-core/src/node/computer.rs`): "Every managed node can read every other managed
   node. Each computer's selected personal node can drive the non-personal nodes." With the
   phone's one node selected as personal, the phone drives what IO-17's delegation gave it: the
   agent nodes, current and future, never the Mac app's node, and computer policy grants no node
   drive over the phone. If the app did not select it, the phone's node would count as an agent
   node and a personal node could drive it, so the app MUST select it (IO-17).
4. **A spike with the shipped `vox` confirmed it** (run 2026-12-10 from `integrate/v0.5.0` at
   `9763158fa`; a second scratch account stood in for the phone, with one node selected as
   personal; reported, not committed). Observed: pairing and its policy ("Policy: phone can Drive:
   agent (mac)." and "Policy: Personal nodes do not automatically Drive other personal nodes."); the
   phone approving a step of an agent's Session; a Session opened on the phone invisible to the
   other nodes, and driving it refused; a node made on the Mac while the phone was stopped, found
   granting the phone read and drive after the phone started, with nothing run on it; a pairing
   interrupted by a restart resuming; a fourth computer, paired only with the Mac, granting the
   phone drive; and removal (item 4 of (c)). Not observed: delivery of a typed prompt, which was
   refused because no tmux harness was running ("this Claude Code session is not running in
   tmux"); the spike had no stand-in for typing. Typed input from the embedded node is to be
   proved by H-18's journey through the desktop proofs' stand-in harness (Amendment 2 (a) item 5).
   Each computer presented itself by the host name, so the phone's computer needs its own name
   (IO-17). The daemon steps the embedded node lacks beyond starting the layer and its follower
   are the removal's room review, cancelling a pending pairing and retiring a removed computer
   (H-36).
5. **The pairing code crosses by QR as well.** On the same form, for "How does the pairing code
   get from one device to the other?", the option he chose: "The Mac also shows its code as a QR,
   and the phone scans it". The phone's scanner is the one planned for room links (H-33), and
   pasting still works (H-37).

### (b) The rules

IO-17 is replaced; IO-6, IO-13 and IO-24 are amended; IO-25 rulings 4, 5, 6 and 11 are
withdrawn. Where Amendment 2 describes approving a phone, it is marked; its login account as the
boundary stands for all computer trust. In "How this ships", part 4 is renamed, H-6, H-14, H-15,
H-22 and H-24 are rewritten, H-16 is withdrawn and keeps its number, and H-35 to H-37 are added.
SP-1's table is marked. The table of amendments to other records withdraws the ADR-035/ADR-038
delegation row and
the ADR-035 phone-approval row, and gains an ADR-035 Terms row: "a computer is one Vox
installation's data root and its management identity, hosted by the daemon or by an app that
embeds the node".

### (c) What a person sees

Each consequence below follows from existing rules, not from anything made for the phone; the
spike's words are quoted where it observed them.

1. **The phone drives the agent nodes of every computer in its group, current and future, and
   computer policy grants no node drive over the phone** (ADR-035 CT-3, CT-8, CT-12; ADR-038
   FX-3). Pairing with one computer of a group is enough: a fourth computer paired only with the
   Mac listed "phone read + drive" on its agent node.
2. **The Mac app's node and the phone read each other, and every node of the group reads the
   phone; neither drives the other** (CT-3, FX-3): "Policy: Personal nodes do not automatically
   Drive other personal nodes."
3. **Pairing is approved on both sides, with no node list to review, no identity passphrase and
   no phone-only approval badge** (CT-6, CT-7; ADR-038 FX-2). It joins no rooms (CT-10) and is
   refused from an agent's session (ADR-031 LT-8). The phone has My Computers, as the Mac does
   (H-15).
4. **Removing the phone is removing a computer**, from My Computers on any computer of the group
   (CT-16–CT-18). On each computer that has applied the removal, its agent nodes drop the phone,
   which loses drive of their Sessions ("can_drive":false; "this node cannot read that Session")
   and reads nothing posted afterwards; a computer that has not yet received the removal applies
   it when it does (CT-18). Removal lists each room it would act on and takes one choice, evict or
   keep, for all of them (`vox computer remove`, with or without `--keep-rooms`; the Mac app today
   evicts and offers no choice) *(corrected 2026-12-11, not a ruling: it said "room by room"; the
   product takes one choice for every room a removal lists)*; accepted evictions run and resume by
   themselves where this computer's node may evict, and the
   rest are named for the room's creator or an admin (ADR-043 CJ-10, CJ-12). In the spike's run
   an accepted eviction was still in progress right after the removal: "removal pending; it
   resumes when this room can proceed". The phone says "This computer was removed from its
   group." It cannot be paired into that group again (CT-17). It can retire the old group on the
   phone, which keeps its computer and node identities, local data and signed history and removes
   the grants that group covered; it may then pair into a new group. Pairing again with a computer
   of the old group needs that computer to leave and retire the old group too, which makes a new
   group, not the old one restored (`docs/manual/keyring.md`, "My computers").
5. **While the app is closed, the phone's computers keep working and do not claim to reach it**
   (CT-9, CT-15, CT-18): while a change waits for the phone, "application pending; exchange in
   progress", and otherwise the connectivity the Mac app shows for any computer that is off,
   "current reachability unknown". Changes reach the phone when it opens, with nothing to do
   there (CT-12, CT-14): a node made on the Mac while the phone was stopped granted the phone read
   and drive once it started, and a pairing interrupted by a restart resumed: "This computer
   approved pairing; the other approval has not arrived."

### (d) What is deliberately not built

- No computer-to-phone delegation, phone approval, phone record kind or phone-only notice or
  list, and no review of a computer's node list on the phone.
- No second copy of the computer layer: the daemon and the embedded node run one (H-35).
- No same-computer node trust (ADR-031) on the phone: its one node has no local peer.
- No new authentication for pairing.

### (e) What it costs

1. **More work in v0.5.0:** H-35, H-36 and H-37, and the rewritten H-14, H-15 and H-24. H-14's
   merged phone approval is to be deleted and H-16's branch is not to be merged.
2. **Each start of the app unlocks a second vault**, the computer's, before the node's and never
   alongside it *(corrected 2026-12-11: it said "after the node's"; IO-13)*: more memory and time
   at start (IO-13).
3. **A removed phone comes back only by retiring the old group or as a new computer**: it cannot
   rejoin the group it was removed from (item 4 of (c)); an erased phone is a new node and a new
   computer (IO-24).
4. **A phone whose node is erased stays in the person's computers' My Computers**, its
   connectivity unknown and its grants kept, until the person removes it there (IO-24).

### (f) The new and rewritten stories

- **H-35. The computer layer is hosted from vox-core** (IO-17).
  - A person can check: on macOS and Linux, pairing two computers, a new or removed node
    following on its own, and removing a computer work exactly as before.
  - Proof: the daemon's existing pairing and removal journeys in
    `crates/vox-tui/tests/nodes_of_one_daemon_proof.rs`, unchanged; a mutant that does not start
    the moved follower turns its paired-nodes journey red.
  - Depends on: nothing.
- **H-36. The embedded node is a computer** (IO-13, IO-17).
  - A person can check, through the embedded Swift program against a scratch daemon: the phone's
    computer pairs with the daemon's once both approve, and the daemon's agent node then trusts the
    phone's node with read and drive; the phone approves a step of that agent's Session; a pairing
    code the phone cancelled is refused when the daemon tries it; removing the daemon's computer
    with "evict" chosen *(corrected 2026-12-11)* takes the daemon's node out of a room the phone
    created; and
    after the daemon removes the phone, the phone's status says it was removed, and after retire
    it says it is in no group. Removing a room member is already the embedded node's (H-30).
  - Proof: extends the embedded-node Swift proof (`crates/vox-tui/tests/ffi_swift_proof.rs`), each
    step asserting what the program or the daemon shows, with a PRODUCT-red mutant per claim:
    clearing the personal selection turns the drive step red; a cancel that does nothing lets the
    cancelled code pair; ignoring the evict choice keeps the daemon's node in the room; a retire
    that does nothing leaves the status saying removed. That stopping the node ends the management
    role has no clock-free observable: it rests on review and a reported spike (ADR-018).
  - Depends on: H-35, H-4, H-18.
- **H-15. My Computers on the phone** (IO-17).
  - A person can check: in You, My Computers shows the group, each computer's state and this
    computer's name; Create Pairing Code shows this phone's code to copy; Add Computer takes a
    computer's code by scan (H-37) or paste, shows the authenticated peer and the policy, and Trust
    This Computer
    approves; Remove removes a computer; a pending pairing can be cancelled, Remove lists the rooms
    it would act on and takes one evict-or-keep choice for them *(corrected 2026-12-11)*, and a
    removed phone offers Retire. Screens S12, S13 and S19 are to be
    replaced to match, and the onboarding text is to say to pair this phone with a computer, not
    to approve it by fingerprint.
  - Proof: every screen named here, except the scan (H-37), is proved in H-24's journey, with a
    mutant per claim; the onboarding words are checked in the simulator journey's first run (H-20),
    where restoring the old words turns that check red. The operations under them are also proved
    in H-36.
  - Depends on: H-36.
- **H-14. The phone-only approval is to be removed** (IO-17).
  - A person can check: `vox computer phone` is no longer a command; the Mac app's My Computers has
    no Approve Phone… and no Phones list; pairing and removal work as before.
  - Proof: the daemon's existing pairing and removal journeys stay green, and one of them is to
    check that the shipped `vox` refuses `vox computer phone` as an unknown command, in its own
    words; a mutant that keeps the command turns that check red. The existing Mac-app journey
    (`apps/macos/VoxAppProofs/FirstRunProof.swift`), which opens My Computers, is to check that the
    sheet offers no Approve Phone…; a mutant that keeps the button turns that check red. There is
    no source-text gate. The phone-approval proofs are to be deleted with the code.
    Neither `cffe1e448` nor `e23ab2bba` fixes a fault that exists without phone approvals (the
    spike's source reading), so both are to go: the plain `if grouped { Done }` guard in
    `begin_owned_local_trust` is to be restored, and the keyring's fifth element (`phone_origins`)
    and `Policy::Untrust { person: false }` are to be removed.
  - Depends on: nothing.
- **H-24. The simulator journey pairs, drives and removes** (IO-8, IO-17).
  - A person can check, through the app's UI, in the final v0.5.0 journey: the phone pairs with
    scratch daemon A's computer by pasting A's code, and My Computers shows A as applied and this
    phone's computer under its name; it approves a step of A's
    agent Session; it makes a pairing code and cancels it, after which daemon B's `vox computer
    pair` with that code is refused; it pairs with B through a fresh code, then removes B choosing
    "evict" *(corrected 2026-12-11)*, after which B's node is no longer a member of a room the
    phone created
    and B's status says it was removed; and once A removes the phone, the phone shows that it
    was removed and, after Retire, that it is in no group.
  - Proof: the simulator journey, with a PRODUCT-red mutant per claim (IO-8): clearing the phone's
    personal selection turns the drive step red; a cancel that does nothing lets B pair with the
    cancelled code; ignoring the evict choice keeps B's node in the room; a Remove that does nothing
    leaves B's status in the group; a Retire that does nothing leaves the phone saying removed.
  - Depends on: H-15, H-19, H-20.
- **H-37. The Mac shows its pairing code as a QR code, and the phone scans it** (IO-17, IO-23;
  Amendment 3 (a) item 5).
  - First, to establish: the size and error-correction level at which a real pairing code, shown on
    a Mac's screen, scans with the phone. The sheet is to show every code as a QR code; only a code
    too long for any QR code (more than 2,953 bytes, version 40 at error correction L) is shown as
    text alone, for paste. A code that fits but does not scan is a defect to fix, not a reason to
    omit the QR code. Note, from the code's format (`Link::url` in
    `crates/vox-core/src/node/computer/pairing.rs`): 133 bytes, plus up to eight addresses
    (`MAX_ENDPOINTS`) and the computer's anchors, in base64url after `vox-computer://`. That is
    about 460 characters for two IPv4 and two IPv6 addresses and no anchor, and at most about 875
    with eight addresses and no anchor, within a byte-mode QR code at error correction M (version
    25 holds 997 bytes); each anchor adds its fingerprint and addresses, up to 64 anchors
    (`MAX_BOOTSTRAP_NODES`). No real code has been measured.
  - A person can check: the Mac app's Create Pairing Code sheet shows the code as a QR code beside
    its text; scanning it in the phone's Add Computer fills in the same code, and the review follows
    as for a pasted code; pasting still works.
  - Proof: the existing Mac-app journey (`apps/macos/VoxAppProofs/FirstRunProof.swift`), which
    creates a pairing code, is to read the sheet's QR code from the screen and find the same code
    as the sheet's text; a mutant that encodes anything else turns that check red. The iOS
    simulator offers the app no camera, and no QR code can be put before one without a test knob,
    so the phone's scan rests on review plus the physical iPhone spike (H-22, SP-3), which is run
    and reported; that spike is not a gate. Pairing by paste is proved in H-24.
  - Depends on: H-15, H-33.

## Amendment 4 (2026-12-12): one TestFlight upload, and four recorded decisions

*(Added 2026-12-12, amendment 4, from the decider's answers of 2026-12-12 on a question form and
in his typed words, and from one review finding. Where he typed words they are quoted; otherwise
the option he chose is described. The text was not put to him. Nothing is built.)* Each amended
place is marked where it stands.

### (a) What was decided

1. **One TestFlight upload.** Asked which build goes to TestFlight first, the option he chose:
   "One upload: skip the separate chat beta; upload once the Room menu and Sessions are in and the
   final journey is green". So IO-19's separate early chat-beta build is not made. H-21 (the
   submission path: signing, upload, the export-compliance answer, Apple's beta review) and H-25
   (final v0.5.0 on TestFlight) are met by the same upload, made from the commit the extended
   journey (H-24) proves. H-20, the chat beta's simulator journey, is unchanged and remains the
   proof that the installed app is the app under proof. H-21 is to wait for H-24 and H-31, as
   H-25 does.
2. **The app's identifier.** The option he chose: "Keep us.vox.app, the same as the Mac app". The
   iPhone app's identifier is `us.vox.app`.
3. **The icon.** He typed: "/opt/voxlucis.us has images -- Ithink we can turn one into the app
   icon?". The only image there is `public/favicon.svg`, which turned out to be an older V, not the
   approved Vox mark (ADR-028 L-10), so the artwork shown to him was made from the approved mark.
   Shown four candidates (the approved mark on dark; the same 15% larger; the approved mark on
   light; the website's older V), the option he chose: "2: the same, 15% larger". The iPhone icon
   is to be the approved Vox mark (`assets/brand/vox-mark.svg`) on `#0c0d0f`, full-bleed, 15%
   larger than the Mac icon's proportions; this choice approves that artwork. It is committed on
   pull request #1736, not yet merged.
4. **Export compliance.** He typed: "I have no idea what this is talking about but we want to use
   the strong post quantum encryption where it is appropriate I don't want to weaken my standards
   for any bullshit reasons". Nothing in Vox's cryptography changes for App Store paperwork. The
   answer in App Store Connect remains his to give, and it is to be explained to him plainly.
5. **A review finding, not yet landed, and not a ruling of the decider's.** An independent review
   of the TestFlight preparation found that the node dials LAN addresses over UDP (room-link
   endpoints keep them; `ConnectionManager::connect_to`), which Apple TN3179 places under
   local-network privacy, so a prompt is to be expected and App Review requires the usage string.
   The app is to carry `NSLocalNetworkUsageDescription`, worded on pull request #1736 "Vox connects
   directly to your other computers and to room members on this network." (IO-14). SP-3's sentence
   "Also observe that no local-network permission prompt appears on first launch, join and use,
   including when a peer's LAN address is dialled" is replaced: the physical iPhone run (H-22,
   SP-3) is to record whether iOS asks and with what words, and what the app says for a LAN peer
   when the person refuses and when the person allows. A raw socket error shown when the person
   refuses is a defect to be filed.

### (b) The rules

IO-7, IO-8, IO-14, IO-19 and SP-3 are amended; H-21, H-22 and H-25 are rewritten; the build-order
paragraph of "How this ships" and Amendment 1 (a) item 6 are marked. Nothing else changes.

### (c) H-21's and H-25's text, for the tracker

Each superseded sentence of H-21's story, with its replacement:

- Why: "IO-7, IO-19: public TestFlight, subject to Apple's beta review; the first build is the chat
  beta." becomes "IO-7, IO-19 as amended by amendment 4: one public TestFlight upload, subject to
  Apple's beta review; it is the same upload as H-25's."
- What: "A person with an iPhone on iOS 27 installs the Vox chat beta from a public TestFlight
  link: rooms, reading, posting, and asks and answers." becomes "A person with an iPhone on iOS 27
  installs Vox v0.5.0 from a public TestFlight link."
- Acceptance: "The app is signed and provisioned with the decider's Apple Developer account and
  uploaded to App Store Connect from the commit H-20 proved." becomes "The app is signed and
  provisioned with the decider's Apple Developer account and uploaded to App Store Connect once,
  from the commit the extended journey (H-24) proved; this is H-25's upload."
- Acceptance: "The build carries what IO-19 names for the first build: rooms, reading, posting,
  and asks and answers, with no alerts; files, the Room menu, light and dark, and QR follow before
  final v0.5.0." becomes "The build is the final v0.5.0 build that H-25 describes; no earlier
  chat-beta build is uploaded."
- Acceptance, added: "The export-compliance answer is the decider's to give; nothing in Vox's
  cryptography changes for it."
- Depends on: H-20 becomes H-20, H-24 and H-31.

Each superseded sentence of H-25's story, with its replacement (its acceptance, validation and
dependencies stand):

- Why: "IO-7, IO-19: the early chat beta is distinct from final v0.5.0, which includes Sessions;
  files, the Room menu, light and dark, and QR follow the first build." becomes "IO-7, IO-19 as
  amended by amendment 4: the one TestFlight upload is the v0.5.0 build, which includes Sessions;
  there is no earlier chat-beta build."
- What: "Testers on the public TestFlight link receive the v0.5.0 build, which adds to the chat
  beta files, the Room menu, light and dark, QR, Sessions, and the phone as a computer: My
  Computers, with pairing by QR code or paste." becomes "Testers on the public TestFlight link
  receive the v0.5.0 build: rooms, reading, posting, and asks and answers, with files, the Room
  menu, light and dark, QR, Sessions, and the phone as a computer: My Computers, with pairing by
  QR code or paste."

### (d) What it costs

1. **Testers get nothing before final v0.5.0**: the one TestFlight build waits for the Room menu,
   Sessions and the extended journey.
2. **Apple's beta review is met once, late**: anything it asks for is found with the final build.
