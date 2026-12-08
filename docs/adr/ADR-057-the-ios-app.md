# ADR-057: The iOS App

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC 2119] [RFC 8174] when, and only when, they appear in all capitals, as shown here.

*The phone is its own node. It steers the person's agents and chats with people. A closed phone
can be told of activity by a push from an eligible always-on member. Each computer can delegate
agent drive to the phone; the phone joins rooms one at a time.*

- **Status**: Accepted (2026-12-07) for v0.5.0 by the decider, who chose "Accept ADR-057 as
  revised; merge it; create the Project, the 6 epics and 26 stories in v0.5.0, Ready" in a question
  form. His product answers were chosen by question form the same day. An independent design
  review (gpt-6.1-sol, 2026-12-07, accept after fixes, 22 findings) prompted a revision; a second
  pass by the same reviewer (accept after fixes, 19 text corrections, most of them removing
  obligations nobody selected) was applied. The final text had no third pass. Nothing here is
  built: implementation, acceptance and delivery are recorded on the source-bound issues,
  separately from this decision status.
- **Release**: v0.5.0. "one of the biggest wants that I have for v0.5.0 is iOS app" (the decider,
  2026-12-07).
- **Tags**: ios, app, embedded-node, sessions, drive, anchors, notifications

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
- **IO-5. Delivery while a phone is closed.** PRD-001 R11 and ADR-023 RL-4.9 stand: a message is
  held for the phone by an always-on member and syncs when opened, or waits until members overlap.
  "#1 is probably right". The app MUST say this truthfully and MUST NOT present itself as a
  message storage service. See "The relay question".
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
- **IO-8. Proof and release.** This is a scoped amendment to ADR-018 §9.1: the real iOS simulator
  app, including its embedded node, is a product participant. The final-v0.5.0 blocking on-demand release journey MUST drive its actual UI/accessibility against a real scratch daemon from the same
  commit, not an FFI harness. It MUST show joining and reading a room, posting and answering an ask,
  denied-notification guidance, and Session approval at a real peer. Each claim MUST have a mutant that turns it red on that claim's own user-outcome assertion, as
  ADR-018 requires. Mutants MUST NOT add test knobs to the distributed app.
  Reds retain ADR-018's PRODUCT, PRODUCT (staging), CANNOT MEASURE and APPARATUS attribution. An
  apparatus failure or unmet measurement precondition is not a product-red mutant; a failed
  product step MUST NOT be relabelled apparatus. The simulator does not
  establish device signing, lock, cellular or push delivery. One physical iPhone run is a reported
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
- **IO-10. Told of new activity while closed.** iOS suspends the app; it cannot keep a node and
  socket running. With permission and system settings permitting, a generic visible Apple push
  says only "New activity", never room, author or text. A locked phone shows no secret preview or
  inline reply/approval; tapping requests device unlock, then the app syncs and may still wait for
  a member. With permission denied, the app MUST say "alerts off; open Vox to sync" and offer
  Settings, not repeatedly prompt or diagnose a broken room. Push carries no message (IO-5).
- **IO-11. Who sends the push.** Only always-on member nodes operated by the decider send pushes,
  including for public-beta testers. A tester gets alerts only for rooms such a node has joined;
  other rooms catch up on opening. For a room without one of his always-on member nodes, the phone MUST say "no alerts while closed"
  until he adds that node himself. Notification permission and observed sender failures MUST be
  described truthfully. Joining on the phone MUST NOT add an
  always-on node or copy its room passphrase; the person admits it normally.
   Each new member post is eligible. Provider work MUST stay bounded and handle APNs failures without
  limiting posting or history; use the smallest available coalescing mechanism where needed. Catch-up replay and registration/control records MUST NOT trigger
  alerts. The sender attempts an alert; Apple may delay or suppress it. Posting and history are
  never limited by this alert bound.
  A minimal authenticated register/update/remove exchange is necessary to deliver tokens and room
  subscriptions: reuse an existing member channel, with no new transport. Registration MUST be authorized for the authenticated phone and its eligible shared rooms, protect
  token confidentiality, acknowledge changes and survive restart, reusing existing trust and room
  authorization. On launch the app reads
  the current APNs token and updates selected senders; a 410 Unregistered retires the rejected
  token. Registration includes topic and environment, not room-chat records.
  The signed beta uses the publisher's APNs credential, provisioned only on machines the decider
  operates, never in the app, room log or public repository. Use the narrowest available topic
  and environment scope. Rotate or revoke a compromised key; shared-key senders lose push until
  reprovisioned. A stolen key and known tokens can forge generic pushes, not decrypt rooms or
  grant drive; a compromised member host separately exposes rooms it reads. The sender sees the
  registered phone and timing, and Apple sees timing; the app MUST say so at notification setup.
  *Why (ADR-052 RG-0):* an always-on provider and this small exchange and retained registration
  state are necessary for IO-10; their representation is to be chosen during implementation.
- **IO-12. The always-on member.** The person runs an ordinary member node beside the anchor and
  admits it to rooms to be held. It can read those rooms. The non-member anchor keeps rendezvous
  records and in-flight datagrams, not room logs or keys (ADR-023 RL-6.1).
- **IO-13. Secrets on a locked phone.** The identity vault and room stores live in a file-protected
  profile; the remembered identity unlock credential is in Keychain `WhenUnlockedThisDeviceOnly`,
  with matching unlocked-only file protection. The node MUST stop secret-using work on lock or
  background, zeroize keys and derived material, and clear sensitive UI and caches; it restarts
  after unlock and foreground return. Suspension or termination during stopping MUST NOT leave
  secret work running or plaintext exposed on the next launch. Keychain accessibility alone does
  not lock a running node. Nothing syncs while locked.
  Initial setup offers the optional identity passphrase and explains an empty one. Device unlock
  alone opens the remembered identity, without another Face ID prompt (form choice); keyring
  changes retain ADR-028 K-11–K-13's separate authorization and window. The native app asks for a
  room passphrase separately from its link on first join and reopening a deliberately closed room,
  never in a Session or silently in a link or QR. Remembered-open rooms retain their sealed factors
  under ADR-010 AR-25/AR-26. The embedded FFI's Swift `String` passphrases are a gap: secret
  handling MUST use zeroizing Rust FFI treatment.
  ADR-028 K-8 forbids identity backup: identity-bearing profile files MUST be excluded from backup.
  A restored install is a new node, requiring new registration and room admission; remove the old
  phone's read, drive and push grants (IO-17). Previously unreleased private Session history is not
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
  drive grants across all paired computers, stop live drive, rotate affected Session keys
  (ADR-029 SC-2b), and delete its push registrations, including at registered senders that are not paired steering
  computers. Removal MUST survive restart and stale
  rosters, prevent automatic regrant, propagate when offline computers return, and show applied
  versus pending computers. Regrant requires fresh deliberate approval. Room eviction remains
  separately authorized; content already disclosed cannot be recalled.
- **IO-18.** The phone joins rooms one at a time, from a link and separately entered passphrase,
  as any member does.
- **IO-19. Chat first.** The first TestFlight build is to have rooms, reading, posting, asks and
  answers, and push. Final v0.5.0 MUST also provide only these phone Session controls: approve or
  reject, answer, type a prompt, interrupt, and read the transcript (form choice). Stop, slash
  commands and file/image exchange stay on desktop. This is a scoped iOS amendment to ADR-029
  DR-1, not its full control set. Session lists and selected transcripts MUST be bounded and lazy,
  show pending or expired history, and retain Details and the whole current turn across pages
  without silent truncation. Existing forward-only drive access and the two-day default Session-step retention stand; the
  room's configured retention is honored.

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
needs its own room admission, passphrase and restart setup. SP-4 is the unrun delivery spike.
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
- **SP-4. Planned: anchor and member on one machine.** A scratch daemon runs both identities;
  another scratch node posts and stops; a third joins later and reads from the always-on member.
- **SP-5. Planned: push end to end, once.** Use the actual TestFlight-installed app on the SP-3
  phone, a newly registered token and permission, and the production APNs provider environment.
  Observe the generic notification and tap-to-sync; report sender state and what the phone showed.
  A sandbox experiment alone does not establish this distribution path.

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
beside them. Each line is one piece of work; its requirement is the IO it names.

### 1. The embedded node is ready for a phone

- **H-1.** The embedded node posts asks, answers and replies with the same reply rules the daemon client applies (IO-19).
- **H-2.** The embedded node notices a change of network on iOS and recovers through the existing recovery path, and reaches an anchor and a room link on NAT64 and without port mapping (IO-4).
- **H-3.** The iOS build of the node runs no nearby multicast and has an iOS 27 floor (IO-14, IO-15).
- **H-4.** The embedded node stops secret-using work when the phone locks or the app leaves the foreground, restarts after unlock, takes passphrases through zeroizing memory, and keeps its identity out of backups (IO-13).

### 2. The iPhone app, for chat

- **H-5.** The app's screens are designed from ADR-028 before the stories that build them start.
- **H-6.** A person installs the app, makes the phone's node, and opens it again after a lock by unlocking the phone (IO-13, IO-15).
- **H-7.** A person joins a room from a link and a separately entered passphrase, reads it and posts to it (IO-18).
- **H-8.** A person reads an ask and answers it from the phone (IO-1, IO-19).
- **H-9.** The app says truthfully how a room's messages reach a closed phone, and when a room has no always-on member (IO-5).

### 3. Alerts while the phone is closed

- **H-10.** One daemon runs the anchor and an ordinary member node, and a member that joins later reads from that always-on member (IO-12, SP-4).
- **H-11.** The phone registers, updates and removes its Apple push token and rooms with an always-on member node the decider operates (IO-11).
- **H-12.** That node sends a generic "New activity" push when a room it is in gets a post, with the Apple push key held only on machines the decider operates (IO-10, IO-11).
- **H-13.** On the phone a person turns alerts on, is told what the sender and Apple learn, sees "no alerts while closed" for a room without such a node, and is guided when permission is denied; tapping an alert leads through unlock to a synced room (IO-10, IO-11).

### 4. A computer delegates to the phone

- **H-14.** One command, and one button in the Mac app, approves the phone on a computer: its agent nodes, current and future, grant the phone read and drive (IO-17).
- **H-15.** The phone reviews that computer's node list once and trusts those nodes to read; the computer keeps the list current (IO-17).
- **H-16.** Remove Phone on any paired computer withdraws the phone's access on all of them, and its push registrations (IO-17).

### 5. Sessions on the phone

- **H-17.** The embedded node lists Sessions and pages a Session's transcript, bounded and lazy (IO-19).
- **H-18.** The embedded node drives a Session: approve or reject, answer, type a prompt, interrupt (IO-19).
- **H-19.** In the app a person sees the Sessions waiting on them, reads a transcript, and approves, rejects, answers, prompts and interrupts (IO-1, IO-19).

### 6. Proof and delivery

- **H-20.** A simulator journey drives the chat beta's app against a real scratch daemon, with a mutant for each claim (IO-8).
- **H-21.** The chat beta reaches testers through a public TestFlight link, after signing, upload, the export-compliance answer and Apple's beta review (IO-7).
- **H-22.** A physical iPhone run is reported once: cellular through the public anchor, network moves, lock and unlock, NAT64, and the app's size, memory and battery cost (SP-3).
- **H-23.** A push is observed end to end once, on the TestFlight build through Apple's production push service (SP-5).
- **H-24.** The simulator journey is extended to Sessions and blocks final v0.5.0 (IO-8).
- **H-25.** Final v0.5.0, with Sessions, reaches testers through TestFlight (IO-7, IO-19).
- **H-26.** The ADRs this one amends are amended (the table below).

## What is deliberately not designed here

The screens. They follow ADR-028 (one experience) and are to be designed before the stories that
build them start.

## What this ADR is to amend when accepted

| Line | Is | Is to become |
|---|---|---|
| ADR-014 Context | iOS v0.4.1 | v0.5.0, this ADR |
| ADR-026 S-4 | iOS v0.4.0 | v0.5.0, this ADR |
| ADR-028 K-1, K-5 | QR display and scanning in v0.4.1 | v0.5.0 with the iOS app |
| ADR-018 §9.1 | every participant is shipped `vox` | real iOS simulator app exception in IO-8, with product-red mutants |
| ADR-035 CT-2–CT-5, CT-12, CT-14–CT-18; ADR-038 FX-1–FX-4 | individual node or mutual daemon policy | separate computer-to-phone delegation and removal in IO-17; FX-3's agent prohibition stands |
| ADR-029 DR-1 | all listed controls in the app | iOS subset in IO-19, with current-turn and Details reading retained |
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
