# ADR-057: The iOS App

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC 2119] [RFC 8174] when, and only when, they appear in all capitals, as shown here.

*The phone is its own node. It steers the person's agents and chats with people. While closed it
is told of new activity by a push from the person's own always-on node. How it meets the person's
computers is open until two spikes are run.*

- **Status**: Proposed (2026-12-07). Drafted from the decider's answers to three question forms on
  2026-12-07. Nothing here is built. The requirements under "Decided" carry the decider's own
  answers; "Open" is undecided and MUST NOT be built until he rules on it. This text has not
  itself been put to the decider.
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
correctly". The research this draft rests on is recorded under "Research"; it read sources and
Apple's documentation and ran nothing.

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

## Decided (the decider, 2026-12-07)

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
- **IO-4. Reach.** The phone MUST reach the person's rooms from anywhere through an anchor of his
  own on a public address (ADR-012). ADR-012's rule stands on the phone too: when a peer is
  directly reachable nothing waits on, fails on or blames an anchor.
- **IO-5. Delivery while a phone is closed.** PRD-001 R11 and ADR-023 RL-4.9 stand: a message
  reaches a closed phone when both ends are open together, or sooner through an always-on member
  of the room. "#1 is probably right". The app MUST say this truthfully for a room with no
  always-on member, and MUST NOT present itself as delivering like a service that stores
  messages. See "The relay question".
- **IO-6. Several computers.** The phone pairs with more than one of the person's computers
  ("#1 is how tern works").
- **IO-7. Distribution.** v0.5.0 is delivered to testers through a public TestFlight link, which
  passes Apple's beta review. The decider has an Apple Developer account. iPhone only; no iPad
  layout.
- **IO-8. Proof.** A simulator journey that drives the app as a person would, against a real
  scratch daemon built from the same commit, is the proof that blocks (ADR-018). One run on a
  physical iPhone is a spike that is run and reported.
- **IO-9. Not in v0.5.0.** Calls ("0.5.0 won't have voice calls .. maybe in v0.5.1 or later") and
  search ("push to v0.5.1"). Android is not a v0.5.0 platform (PRD-001 R31).
- **IO-10. Told of new activity while closed.** iOS suspends the app, and a suspended app runs no
  node and holds no socket; the research found no way Apple permits to keep a chat node running.
  So in v0.5.0 a closed phone MUST be told by a visible Apple push that says only that there is
  new activity, never the room, the author or the text. Tapping it opens the app, which syncs.
  No push carries a message: history still comes from a member (IO-5).
- **IO-11. Who sends the push.** The sender is the person's own always-on member node (IO-12),
  which sees a room's new entries because it is a member. A post by any member of the room
  wakes the phones registered for that room. The sender holds the Apple push key and each
  registered phone's device token; it learns which phone is woken and when, and Apple learns the
  timing. The app MUST say this where the person turns notifications on. A room with no such
  node gets no push, and the app MUST say so.
  *Why a new component (ADR-052 RG-0):* IO-10 cannot be met without something always on that
  holds an Apple push key; nothing in Vox does today. It is to be the smallest thing that does:
  a function of an ordinary member node, with no new store format and no request protocol
  between members.
- **IO-12. The always-on member.** The person runs one ordinary node beside his anchor, on the
  machine that is already always on, and admits it to the rooms he wants held. It serves a
  returning phone under PRD-001 R11 and it can read those rooms, because it is a member. The
  anchor itself keeps storing nothing (ADR-023 decision 6).
- **IO-13. Secrets on a locked phone.** The node's secrets are kept readable only while the phone
  is unlocked (Keychain `WhenUnlockedThisDeviceOnly`). Nothing syncs while the phone is locked.
  ADR-010's rule for the room factor stands.
- **IO-14. No nearby search.** The phone uses the links and anchors it is given. Vox's nearby
  search is custom multicast and broadcast, which on iOS needs an entitlement Apple grants on
  request; v0.5.0 does not ask for it.
- **IO-15. The lowest iOS version is 27** ("I run 27+"). The build floor of 15.0 in
  `scripts/build-xcframework.sh` is to be raised with the app.

## Open (undecided; each needs the decider's ruling)

### O-1. How the phone meets the person's computers

The decider is "torn between one and three -- 3 is how Tern works, and it's pretty slick": the
phone as its own node, or the phone as an extension of a computer. IO-2 settles that it has its own
node. What is open is how it gets the "pair once" experience.

ADR-035 and ADR-038 may already hold the answer, and the first spike is to find out. Under ADR-038
FX-1 to FX-4 two of a person's computers meet by one mutual daemon-trust ceremony, "nothing per
node afterwards"; the app-bound node of one drives the other's nodes that are not app-bound (FX-3);
and the other's nodes appear under the names their owner gave them (FX-4). If the phone is a
computer in that sense, whose one node is its app-bound node, then one pairing with each computer
gives the phone drive over that computer's agent nodes, with no new trust concept. `crates/vox-ffi`
already carries `src/computer.rs`. What is not known:

- whether the computer identity and pairing of ADR-035 can run inside an embedded node, with no
  daemon;
- whether the ceremony can be done from a phone (ADR-028 K-1 and K-5 name QR codes for
  fingerprints);
- how the phone gets into the rooms its agents are in. Daemon trust is trust, not membership:
  each room still has to admit the phone's node.

The alternative, to be spiked beside it: the phone's node opens an app stream (ADR-022) to a
paired computer and speaks the daemon client protocol over it, so the phone sees that computer's
rooms and Sessions as that computer's own node does. It needs no room to admit the phone, and it
reuses `VoxClient` whole. It works only while that computer runs, and it makes the phone act as
another node, which IO-3 does not obviously permit.

### O-2. Whether one daemon can run the anchor and a member node together

IO-12 assumes the anchor machine can also run an ordinary member node. That has not been checked;
SP-4 is to check it in a scratch setup.

## The relay question

The decider asked whether one of his relays could hold messages for a closed phone, and whether
anchors could be made relay nodes too. Anchors already relay traffic (ADR-012). They hold no
messages: he ruled on 2026-11-13 (ADR-046, the recorded answer to Q5, row 40) "members only, no
store-and-forward role for a non-member anchor", and ADR-023 RL-6.4 gives the way that is already
built: "A node that is both an anchor and a member holds the room because it is a member". IO-12
takes that way. A relay that holds messages it cannot read would be a new design and needs a new
ruling; this ADR does not propose one.

## Spikes (run and reported; nothing is committed to a gate)

- **SP-1. The phone as a computer.** In an iPhone simulator, an app with an embedded node joins a
  room held by a real scratch daemon from an invite link, reads, posts, and answers an ask. Then:
  can it complete ADR-035 pairing with that daemon, and after it does the daemon's agent node
  show a Session the phone can approve? Report each step as worked, or name the operation
  `VoxNode` lacks.
- **SP-2. The phone as a remote over an app stream.** The same app opens an app stream to the
  scratch daemon's computer and lists that daemon's rooms and Sessions through `VoxClient`'s
  protocol. Report what had to be added and what the phone could and could not do with that
  computer stopped.
- **SP-3. A physical iPhone, once.** The SP-1 app on a real phone: cellular through the public
  anchor, a switch between Wi-Fi and cellular, lock and unlock, and an IPv6-only network (Apple
  requires apps to work on one).
- **SP-4. Anchor and member on one machine.** One scratch daemon runs the anchor and a member
  node; a second scratch node posts to a room and stops; a third joins later and reads the post
  from the always-on member.
- **SP-5. The push, end to end, once.** A member node sends a visible push through Apple's
  sandbox to the SP-3 phone when a room it is in gets an entry. Report what the sender had to
  store and what the phone showed.

The decider chooses O-1 after SP-1 and SP-2 are reported.

### What SP-1 and SP-2 found (run 2026-12-07 at `d4b38fdd0`; throwaway apparatus, not a proof)

**SP-1, the phone as its own node.** In an iPhone 17 simulator (iOS 26.5) an embedded `VoxNode`
joined a room held by a real scratch daemon from its link, read an ask the daemon posted, posted
text, and posted an answer the daemon read. The answer had to be encoded by hand. A first start,
which creates the identity, took about 1.0 s; the process peaked at about 308 MB. The node
printed "network changes are not detected on ios".

What the embedded node lacks for IO-1, by size:

| Missing | Size | Why |
|---|---|---|
| Asks, answers and replies | medium | `VoxNode.post` sends text only; the reply rules (parent, thread, tags) live in `VoxClient`, which reads them over the daemon socket |
| Listing Sessions, driving and approving | large | the selection is private to `vox-core` and drive is sent through the daemon's node socket (`drive_input`) |
| Daemon trust (ADR-035, ADR-038) | large | the computer identity, its vault, the pairing ceremony and the policy are owned by the daemon process (`crates/vox-tui/src/daemon.rs`); `crates/vox-ffi/src/computer.rs` holds records only |
| Noticing a change of network | not sized | Wi-Fi to cellular; SP-3 is to observe it |

Per-node trust (`trust`, `untrust`) already works in the embedded node.

**SP-2, the phone as a remote.** The phone's `appOpen` reached the daemon's node and was refused:
"no-listener". Reading the source: an app stream needs both nodes to trust each other and to be
members of one room (`crates/vox-core/src/node/app.rs`), so the remote does not avoid room
admission, which was its one advantage. The daemon client is bound to a local socket and to checks
of the local user (`crates/vox-core/src/node/daemonipc.rs`); carrying it over a stream is a large
change with a new question of what a remote peer is authorized to do. The remote also does
nothing while that computer is off, which IO-2 already rules out for chat.

SP-2 gives no reason to build the remote. What is left of O-1 is whether v0.5.0 needs daemon trust
in the embedded node (pair once), or ships with the per-node trust it already has.

## What is deliberately not designed here

The screens. They follow ADR-028 (one experience) once O-1 is ruled, because O-1 decides whether
the phone shows its own rooms, a computer's rooms, or both.

## What this ADR is to amend when accepted

| Line | Is | Is to become |
|---|---|---|
| ADR-014 Context | "The iOS app (v0.4.1) hosts its own node" | v0.5.0, this ADR |
| ADR-026 S-4 | "the iOS app (v0.4.0)" | v0.5.0, this ADR |
| Issue #78 (PRD-001 R30) | "At risk: Android is missing" | Android is not a first platform (R31); the iOS half is this ADR's |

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
