# ADR-038: Daemons Trust Daemons, and Sessions Are Presence

- **Status**: Accepted for FX-38–FX-51 in v0.4.15. The decider's product rulings of 2026-10-19
  (one question at a time, quoted below) remain accepted; other undecided presentation details
  remain proposed. The 2026-11-01 correction workflow and release were selected by the decider;
  Opus technical approval and implementation, acceptance and delivery are recorded on the
  source-bound issues, separately from decision status. Each product requirement MUST land
  with its proof (ADR-018) in a release that meets FX-19. *(Amended 2026-11-13 by ADR-045.)*
  FX-52's 2026-11-02 pairing design is approved; implementation and acceptance are separate.
  For v0.4.20, independent Opus reviews approved FX-55–FX-57, FX-59–FX-60 and FX-63 at
  `37b0ffbf4`, FX-53–FX-54 at `e8ad3b894`, and FX-58/FX-62 at `0f5988648`.
  These nine corrective designs are accepted, not implemented or release-approved.
  FX-61a's constructor design is approved. FX-61b's ordinary governance defect is proven at
  the consumer boundary and corrected here; independent acceptance remains separate.
  The operator selected minimal non-secret leave continuity retention and automatic empty
  initialization when prior history cannot be derived; known signed history/conflicts remain
  protected. Technical approval, actual acceptance and publication are separate.
- **Date**: 2026-10-19; amended 2026-10-20 (FX-22–FX-27, the daemon's CPU); amended
  2026-10-20 (FX-28–FX-34: the idle daemon's disk and CPU, measured on v0.4.9, the own-feed
  recovery ruling of 2026-10-19, a retention change that poisoned a room, and a node on Linux
  that could not be unlocked); amended 2026-10-21 (FX-35: a daemon whose parked flows held
  the flow-state pool synced nothing); amended 2026-10-21 (FX-37: room creation overflowed a
  normal Tokio worker stack while reconstructing an ML-DSA root key for one signature); amended
  2026-10-21 (FX-28: observable needless work, not a machine-dependent CPU cutoff, is the verdict);
  amended 2026-10-23 (FX-28: atomic node application, durable room-admission rollback, fresh
  pairing requests, observation deadlines that do not discard valid work, and the rendezvous
  registration handoff); amended 2026-10-23 (FX-35: the decider approved exact running capacity
  per active-or-retiring hosted identity, with no fixed floor); amended 2026-10-24 (FX-35:
  resource ownership, fair admission selection, Busy attempt credit, legal proof staging and
  exact accepted Resume capacity ownership); amended 2026-11-01 (FX-38–FX-43: QE correction
  workflow, live computer-policy application, native re-selection, approval handoffs and
  terminal input/output contracts for v0.4.15); amended 2026-11-02 (FX-44–FX-48: private
  Session receiver admission, exact parked prerequisites, recipient-key ownership, durable
  activity ingress continuation and recipient-key recovery publication readiness); amended
  2026-11-02 (FX-49–FX-50: managed removal's read-only governance prerequisite and private
  page recovery across a temporarily unprojected Session opening); amended 2026-11-02
  (FX-44, FX-48, FX-50: shared consumer-sensitive inverse, separate from internal-path evidence);
  amended 2026-11-02 (FX-51: post-issued-consent rekey selection through governance readiness);
  amended 2026-11-02 (FX-48: precommit provider-cursor preparation and reservation readiness);
  amended 2026-11-02 (FX-47: local Session projection demand independent of peer-support waits);
  amended 2026-11-02 (FX-52: direction-independent authenticated computer enrollment);
  amended 2026-11-07 (FX-61a: retain unadmitted construction across policy supersession;
  FX-61b: observed ordinary-governance loss and retained-policy handoff); amended 2026-11-07
  (FX-64: a direct member route is not an anchor, and join publication targets it);
  amended 2026-11-07 (FX-66: explicit individual-mode Drive withdrawal survives local reconciliation);
  amended 2026-11-13 (FX-16, FX-29, FX-33, FX-34, FX-35 and the superseded-lines row: ADR-041,
  ADR-042 and ADR-047 for v0.4.31)
- **Deciders**: Robert E. Lee
- **Tags**: trust, daemon identity, sessions, presence, agent comms, sync, health, releases
- **Related**: ADR-012, ADR-018, ADR-020, ADR-026, ADR-029, ADR-031, ADR-033, ADR-034, ADR-035, ADR-036,
  ADR-037

## Context

Vox's agent comms exist so the decider can drive his dark factory from a room: he asks, every
relevant Session answers, work is claimed and handed off in the room, and progress and proof land
on GitHub through awa (ADR-020, ADR-021, ADR-033). Every requirement here is judged by whether it
removes friction from that, with awa as the scoreboard; what does not is polish and ranks below.

v0.4.6 shipped on 2026-10-19 and was used the same day on the decider's two Macs, five nodes in
two rooms. His verdict: "at some level we might be up and working again but we have so much
polish that we need to apply", "everything feels like a brittle mess right now especially the
trust relationships between computers". What the daemon and the keyrings showed:

- Every keyring on the work Mac was filled by hand, and they disagree: one agent node does not
  trust the other Mac's personal node at all; one keyring names that personal node after an
  agent; only one agent node trusts the other Mac's OpenCode node; `vox computer status` says
  "individual". The pair-once path of ADR-035 exists (`Add Computer…`, `vox computer invite`,
  `vox computer pair`) and was never put in front of him: `vox room join` ends by telling the
  person to run `vox trust add` per node and to ask the other computer's operator to accept a
  fingerprint; the app raises trust offers one node at a time; `Add Computer…` sits under
  Settings and nothing else names it. "It was filled in by hand because nothing made it
  obvious how to not do it by hand."
- An agent node sat in a room with nothing behind it: "opencode-work is supposedly in the room
  but it can't see/do anything". The daemon listed four open Sessions in that room; the app's
  member panel showed none.
- The app showed "no completed sync in 10 minutes" on both rooms while every room synced about
  once a second per peer, and the daemon idled at 50–67% CPU. Reproduced from scratch with the
  signed binaries (four nodes, one room, one post each, 60 idle seconds): v0.4.6 ran 204–219
  rounds per peer at 40% CPU with "last sync never"; v0.4.5 ran 2–3 rounds per peer at 3% with
  "last sync 21 s ago". The sync lane records none of its completed rounds as a sync; a hint
  that arrives for a head the node already holds starts a round that makes no progress, waits on
  nothing, and is retried at once. Under that load the daemon did not answer a harness hook
  promptly, in two sessions' hooks.
- Replying to an ask with the entry prefix `vox room read` prints was refused ("this node cannot
  read that message"); the full entry hash worked.
- Rooms from before the v0.4.5 format showed "Legacy history required; Resume or Cancel". He
  deleted them and started fresh.

The decider then answered twelve questions, one at a time. His answers are the decision.

The non-normative [peer implementation comparison](../design/vox-peer-implementation-review.md)
records pinned Syncthing/Iroh observations, their limits, and the existing tasks carrying the
lessons. It changes neither this record's decision status nor any requirement or approval.

## Terms

- **Daemon identity**: the persistent identity of one computer's `vox daemon` (ADR-035 CT-1).
- **Daemon trust**: mutual trust between two daemon identities, one ceremony each way; it covers
  every node either daemon manages, now and later (ADR-035 CT-3).
- **App-bound node**: on a Mac, the node Vox.app is bound to (ADR-035 CT-13's selected personal
  node); on a headless computer there is none.
- **Session**: one harness session's record in a room (ADR-029).
- **Presence**: whether a node in a room is backed by live Sessions, and which.
- **Phantom**: a member that reads as active while no Session backs it.

## Requirements

### 1. Daemons trust daemons

> "I would love it if Computers had identity and that I can set up a trust relationship between
> two computers so I don't have to fuck around at the individual node level -- Sorry I said
> computer but really we're talking about daemon level identity/trust."
*(Amended 2026-12-07 by ADR-057 IO-17: FX-1–FX-4 are scoped for the phone relationship only.)*
Beside per-node and mutual daemon trust, a separate computer-to-phone delegation maintains grants
to an independent phone without enrolling an iOS daemon. A computer's eligible current and future
agent nodes grant the approved phone read and drive; it grants nothing from the Mac-app-bound node.
Eligibility follows app binding or explicit operator selection, never an inferred human/agent
identity. Agent nodes never automatically drive agent nodes: FX-3's prohibition stands. The phone
reviews the authenticated computer's node names and fingerprints once and grants those nodes read,
not drive over the phone; the computer keeps the list current, preserving local aliases and treating
a replacement fingerprint as a new node. **Remove Phone** on any paired computer withdraws the
phone's delegation and read and drive grants across all paired computers, stops live drive, rotates
affected Session keys and deletes its push registrations, including at registered senders that are
not paired steering computers. Removal survives restart and stale rosters, prevents automatic
regrant, propagates when offline computers return, and shows applied versus pending computers.
Regrant requires fresh deliberate approval. ADR-057 IO-17 gives the complete scoped requirements;
existing My computers policy and unrelated grants remain in force.


- **FX-1.** *(Amended 2026-12-07 by ADR-057 IO-17; see above.)* Daemon trust is the intended way two of the person's computers meet. ADR-035 CT-1
  through CT-22 and its accepted technical contract stand; this ADR requires that path to be the
  obvious one and the per-node path to be the exception reserved for other people's nodes
  (CT-2).
- **FX-2.** *(Amended 2026-12-07 by ADR-057 IO-17; see above.)* Daemon trust MUST be mutual: "You trust daemon A with daemon B once <-- yes and B
  must trust A once too -- kind of like we were doing at the node level, but at the daemon
  level." One ceremony in each direction; nothing per node afterwards.
- **FX-3.** *(Amended 2026-12-07 by ADR-057 IO-17; see above.)* Drive follows the app binding, never a name: "special treatment of the node bound to
  the app (for macos) to ensure that node-1 (bound to app) from daemon-A gets drive access for
  the nodes of daemon-B that are not bound to the app from that other computer -- and vice
  versa"; "it's based on node bound to app -- not name". Agent nodes MUST NOT drive agent nodes
  through daemon trust. A headless computer has no app-bound node (ADR-035 CT-13, `vox computer
  personal --clear`): nothing on it drives the paired computer's nodes, and the paired Mac's
  app-bound node drives the headless computer's nodes.
- **FX-4.** *(Amended 2026-12-07 by ADR-057 IO-17; see above.)* Nodes of a trusted daemon MUST appear under the names their owner gave them, with
  no typing ("yes, should show names owner gave them"); a local rename stays available and is
  the exception (ADR-035 CT-5).
- **FX-5.** A computer without the app MUST join daemon trust by one command in its own
  terminal ("acceptable for me to ssh to the linux machine and run a command to have it trust
  another daemon"); the app MUST NOT be required for it (ADR-035 CT-6).
- **FX-6.** The product MUST lead to daemon trust wherever two of the person's computers first
  meet, and MUST NOT steer to per-node trust there: when a node of this daemon shares a room
  with a node of a daemon this one does not trust, `vox room join`'s output, the app's trust
  offers, `vox trust offers`, `vox setup` and `vox agent status` MUST name daemon pairing first,
  with the exact app step or command, and MUST say that it replaces the per-node grants for
  every node of both computers (CT-4). Per-node `trust add` MUST still be offered for a node
  whose daemon is not the person's.
- **FX-7.** When daemon trust is established between computers that already hold hand-made
  per-node grants, the daemon policy MUST replace those grants (CT-4, CT-16), and the app and
  `vox trust list` MUST show the resulting trust for every node of both computers, named by
  source ("from computer trust", "individual").

### 2. Presence is Sessions

> "trust is at the daemon or node levels .. that makes sense to me -- being able to join a room
> is with the room url and passphrase --- but being in the room, especially for a node doing
> agent work, is really at a session level .. otherwise we have nodes in rooms with no sessions
> backing them .. so they're like phantoms"

- **FX-8.** The model is: trust belongs to daemons and nodes; joining a room is the room's link
  and passphrase; an agent node's presence in a room is its live Sessions. A node with no
  Session in a room is a member and MUST NOT read as active there.
- **FX-9.** A node MUST NOT leave a room because it has no Session: "it's not that a node needs
  to leave a room when there's no session .. but we need to be able to disambiguate node backed
  by session or not." Every surface that lists a room's members (the app's member panel and
  roster, `vox room roster`, `vox room sessions`, the harness hook's room news, `vox room
  ping`) MUST show, per node, whether live Sessions back it and which.
- **FX-10.** One node with several Sessions in one room is the ordinary case ("the same node
  might have n-count sessions"; "codex-beast might have 2+ sessions in the same room"). Each
  Session MUST be shown, addressed and answered as itself.
- **FX-11.** The app MUST show a room's Sessions where it shows the room's members. How the
  member panel and roster present nodes, Sessions and drive is design work the decider called
  for ("this really needs some deep thinking behind it"): a design story under this ADR MUST
  produce that presentation and amend FX-9–FX-11 with it before the stories that build it start.

### 3. The room reaches an idle harness window

- **FX-12.** New room messages MUST appear in an idle harness window as they arrive ("new
  messages should appear in an idle harness window as they arrive"), not only at the top of the
  next turn. Where a harness has a native path, Vox MUST use it (OpenCode: the installed TUI
  plugin). For windows the person opened by hand in Claude Code and Codex, Vox MAY deliver
  through tmux ("I can drive all harnesses via tmux if needed"); `vox setup` and `vox agent
  status` MUST say which path each harness uses, and the hook's per-turn drain remains the
  record of what the model read. This widens ADR-020's announce-only wake from urgent messages
  to every new message.
- **FX-13.** An ask addressed to no one MUST be answered by every Session in the room that
  finds it relevant to its own work, at that Session's next turn; those answers MUST NOT
  provoke answers to one another; an ask that names a Session or node MUST be answered by the
  addressee only. "As a human user in the room I want to be able to ask … and get a status
  update from everyone in the room -- That doesn't mean that everyone should then start cross
  chat pollination with everyone else's status." The agent skill pack MUST say this.
- **FX-14.** `vox room post --re` MUST accept any entry prefix that `vox room read` prints and
  that names one entry, exactly as `--before` does.

### 4. An idle Vox costs nothing and tells the truth

> "I mean sure -- but I'm wary of foot guns -- so maybe if you find something in violation flag
> it to me then."

- **FX-15.** A quiet room MUST run no sync round without a need the status can name; the
  periodic request (ADR-025 D7) remains the only cadence. The proof drives the shipped binary and
  asserts rounds per peer, idle CPU and what `vox status` names, never an internal state. This
  is measured, not gated: no threshold is added to the product; a violation is reported to the
  decider with its measurement (ADR-037 R13). Measured cause on 2026-10-19: the settlement tick
  offered the node's own head to every connected peer every second, and the lane never recorded
  a peer's acknowledgement, so the hinted round that fetched nothing ran again each tick.
  Cross-story evidence on 2026-10-21 is diagnostic, not acceptance: the #986 shipped-binary
  journey at exact candidate `2db45720f9af55adfca230e01b1208289a6b33d0` (based on
  `b6e7b0d93`, without #996) restarted Alice, accepted Bob's post `after alice's daemon
  restarted`, and then never showed that post to Alice while Alice reported Bob's lane at 608
  completed rounds, zero failed or partial rounds, no running round, and eight board records
  received. Fresh commands still answered and completed rounds kept increasing, so this was
  structural non-delivery rather than a stopped process. That candidate still let
  `offer_inventory` credit a peer's scalar echo of the sender's accepted own head even though
  the echo proved neither the owed body nor its semantic effect; that reachable path could then
  suppress the sender's own-head offer while empty rounds continued to complete. #996 removes
  that inventory credit and accepts only an authenticated, role-complete receipt. The source
  comparison therefore makes the #986 restart journey depend on #996 and names a concrete cause
  consistent with the observation; it does not prove that #996 fixes that exact journey. The
  #986 journey MUST run on the composed #996 candidate before either story cites this wedge as
  fixed.
  Decision (the decider, 2026-10-21): `held_through` is the last authenticated feed position the
  peer has completely satisfied for that peer's role. An authenticated header whose private
  payload and effect are addressed only to another member counts as satisfied without the other
  member's payload; it MUST NOT cause a permanent receipt probe, partial round or repeated offer.
- **FX-16.** `vox status --json` MUST report each completed round as `last_round_ms` (activity, not
  shown in text). What `vox status` and the app say about a room is ADR-042's verdict (TR-2, TR-4,
  TR-24, TR-25), measured by entries delivered, heads verified and inventories received, never by
  rounds; there is no "no completed sync" condition. *(Amended 2026-11-13 by ADR-042.)*
- **FX-17.** The daemon MUST answer its control socket within a harness hook's wait while it
  syncs and while its agents post and step (ADR-044 RD-1); a hook that reports "the vox daemon
  here did not answer promptly" on an idle machine, or under that load, is a product defect.
  *(Amended 2026-11-13 by ADR-044.)*

### 5. No legacy

- **FX-18.** Rooms with signed genesis format 1 or 2 are unsupported; rooms with signed genesis
  format 3 use authenticated history. The v0.4.4 and v0.4.5 genesis formats are indistinguishable:
  both create format 2 rooms, so a format 2 room cannot be identified as pre-v0.4.5 from its
  genesis. The decider waived prior-release compatibility and authorized recreating nodes and
  rooms when needed; this boundary therefore includes format 2 rooms created by v0.4.5.
  The legacy history recovery flow (ADR-036's "Legacy history required", resume and cancel)
  MUST be deleted, with its prompts, states and proofs. A supported format 3 room whose requested
  history is unavailable keeps ADR-036's live and requested-history journeys (H-1–H-8) unchanged.
  An unsupported room MUST be refused with one sentence naming what to do (leave it and create a
  new one). Vox MUST NOT delete or reset stored data, and current-format data integrity, restart,
  trust and access rules remain in force.
  *(Amended 2026-11-27 by #1417 (merged, main `18822e02a`; `release/owed/OwedFix2.md` item 5), outside
  ADR-055: the parenthesis "(leave it and create a new one)" no longer applies. Leaving a room not
  open on this node stays refused, by the decider's decision of 2026-11-21 (`exec/deviations.md`
  row 6: "keep it as it is, nothing new is built"), since a leave is a signed entry in a room this
  version cannot read. The sentence now says that this version cannot open the room, that its saved
  data is kept untouched, and to make a new room: "This room was saved in a format from an older Vox
  that this version cannot open; its saved data is kept untouched. To go on talking, make a new room
  and send its link to the members." (`UNSUPPORTED_ROOM_FORMAT`, `crates/vox-core/src/node/channel.rs`).
  Every command on such a room, leaving included, answers with it. Nothing is converted, deleted or
  reset; rooms made before v0.4.10 have been refused since v0.4.10 (`release/legacy-room/report.md`).)*
  The decider's v0.4.10 baseline decision also permits recreating existing format 3 rooms:
  sparse roots with 20, 21, 22 or 23 fields are unsupported and MUST be refused before mutation,
  with the same recreation guidance. Their stored files remain intact. New 25-field roots MUST
  retain current-format data integrity, restart, trust and access rules.

### 6. How this ships

- **FX-19.** From v0.4.31 a release MUST NOT be minimal or partial ("minimal continues the shit
  cascade", the decider, recorded 2026-11-12): it ships every item of its fix list, proven by the
  fleet gate (ADR-045 FG-1), or it does not ship. It is published and closed with its release
  milestone. *(Amended 2026-11-13 by ADR-045.)*
- **FX-20.** Two tracks MUST run in parallel: a scripted walkthrough of two computers that the
  decider drives (fresh install, daemon trust both ways, a repo room, Claude Code, Codex and
  OpenCode, one task end to end), with every surprise recorded as a defect under this ADR; and
  the known defects above turned into stories and fixed now. The walkthrough and all staging
  MUST run on the VM setup (the macOS guests of the v0.4.4 app-proof work), not on his working
  Macs ("use the VM stuffs so I'm not losing ability to use my macs").
- **FX-21.** Every product requirement above (FX-1–FX-10, FX-12–FX-18, FX-22–FX-24, FX-26,
  FX-27, FX-28–FX-35, FX-37, FX-39–FX-43) lands with a proof that drives the shipped `vox` binary as a person
  would, with a mutant that turns it red on its own assertion (ADR-018). The two-computer requirements
  (FX-2–FX-7) are proved by two daemons in two data roots on one machine. FX-11's design, FX-19,
  FX-20 and FX-25 are process rulings: FX-19's record is each closed release milestone, FX-20's
  is the walkthrough's defect record, FX-11's is the amendment it produces, FX-25's is each
  release's asset list, and FX-38's is the source-bound corrective work and published release.
- **FX-22.** A governance question about a room (who may read whom, who has consented, what a
  member offers) MUST answer entirely from the room's in-memory semantic projection, without
  opening the store or decrypting even the governance index header, while that semantic meaning
  is unchanged. Decision: the room keeps its folded consent facts in memory (per author, the
  readers it consented to and its reset sequence), never a store snapshot, page or row vector, so
  the index's bounded-turn rule stands. Acceptance of a fact whose canonical authorized meaning
  changes the projection, and expiry of authority at its exact recorded deadline, causally
  invalidate and rebuild that projection; sequence-only, unauthorized, superseded and same-value
  facts do not. The internal durable revision tracks canonical work, while the published display
  revision moves only when a completed fold changes what a person sees. The sealed index remains
  the only durable representation, and a restart rebuilds in bounded turns from the index and the
  entries it names, never by replaying the log. Measured
  cause, 2026-10-20 (the decider's daemon, vox 0.4.7; `ps` 155–170% of a core; two 10 s `sample`
  runs, 13,558 busy samples each, about 1.36 cores): 72% of all busy CPU was the status
  publication and 44% of all busy CPU was `trusted_by`, which opened a fresh view (a store
  snapshot and a decrypt of the index header) and asked `can_read` for every ordered pair of
  members; each answer walked the sealed index (a decrypt per page), decrypted the log entry it
  named, walked the index again for that entry's binding, and looked up the consent reset the
  same way. 48% of all busy CPU was decrypting store segments to re-read facts the daemon had
  already folded; nothing was cached ("no snapshot, row vector, or page survives a caller's
  bounded turn"). A publication that reuses an unchanged room's detail (#990) still opens the
  store for each room's revision check and re-pays the whole walk on any governance change.
- **FX-23.** Every AES-GCM operation in the shipped daemon MUST use the processor's AES and
  carry-less multiplication when the processor has them, with the software implementation in
  the same binary as the fallback otherwise. Decision: aes-gcm 0.11 (aes 0.9, polyval 0.7),
  which selects the backend at run time. Measured cause, the same samples: the `aes` 0.8.4 and
  `polyval` 0.6.2 crates under aes-gcm 0.10.3 compile their ARMv8 backends only under
  `--cfg aes_armv8` and `--cfg polyval_armv8`, which no build set, so every decrypt on Apple
  silicon ran the bitsliced software AES and the software POLYVAL (`aes::soft::fixslice`,
  `polyval::backend::soft` were the hottest leaves); Keccak autodetects and was not affected.
- **FX-24.** A preparation turn in which the step did no work MUST end as a wait, never as
  progress, on the thing the step waits for, in the words `vox room list` and the app show.
  Measured cause,
  2026-10-20: the decider's room ended every preparation turn on "refreshing its Session
  records", reported as progress, because the refresh stopped at its first gate; the room was
  re-queued after the 50 ms fast retry, about five turns a second as measured, and each turn
  ended in a publication that paid FX-22 through FX-23; `ps` showed 174% of a core on the first
  #991 build, and the app had said "Preparing room history" for twenty hours.
- **FX-25.** Every release MUST publish the unstripped daemon binary beside the stripped one it
  ships, so a profile of the shipped daemon symbolizes without a matching local build. Cause:
  the 2026-10-20 samples of the v0.4.7 helper had to be named by matching its machine code
  against a local build of the same version.
- **FX-26.** A room's private Sessions (restore, controls import, legacy steps, pending
  activity) MUST be advanced during the room's preparation, one bounded step per turn, so a
  restored room's Session-record refresh can finish before the room is published. Cause: these
  advanced only for a published room, and the refresh waited on them, so a room restored with
  such state never opened (the decider's room, 2026-10-20).
- **FX-27.** The daemon MUST NOT delay, skip or space any turn, publication or sync round by a
  rule that counts turns or measures CPU time. FX-15's retry of a repeated wait is not such a
  rule and stands unchanged. Ruling: "caps on cpu seem like … footguns", "we need to understand
  what is driving the cpu inefficiency rather than capping the cpu" (the decider, 2026-10-20,
  rejecting a ten-fast-turns-then-one-a-second cap proposed for FX-24's cause).
- **FX-28.** A change to the person's computer trust (ADR-035: a policy revision, a node
  attaching or detaching, a computer joining or leaving the roster) made on either of two paired
  daemons MUST show on every attached node of both: `vox computer status` asked of each such
  node names the new policy (the computer added or removed, the drive granted or revoked, the
  node attached or detached in the bound roster) within 5 s of the change on the daemon where
  it was made, whatever the other daemon does; on the other daemon within 5 s of the exchange
  the changing daemon starts for it (#989) completing, and, when that exchange does not
  complete (the peer unreachable, the stream cut), within 60 s, the fallback exchange's
  period, after the peer becomes reachable again. Two daemons on which nothing changed MUST
  start no pairing exchange except FX-15's named fallback and MUST derive no node binding again.
  A node actor which has not applied the revision at the local observation boundary remains
  attached but non-authoritative: status names it pending and its prior projection fails every
  current-policy fence. The accepted application retains ownership and continues when its queue,
  room lock or storage can progress. *Amended 2026-11-13 by ADR-048:* A node has applied the
  revision once its keyring batch is durable and every open room's trust debt is installed from
  it (ADR-048 TC-4). A room whose withdrawal is not yet paid holds that room's trust debt: it
  encrypts nothing under its sender or drive chain and releases no key of them until the debt is
  paid (ADR-048 TC-3); the debt neither keeps the node non-authoritative nor reserves, marks or
  closes any other room (TC-5). A room this identity has left holds no debt (TC-2; ADR-049).
  Crossing the observation boundary records lateness; it is
  not an authorization lease and MUST NOT discard still-current work or its unlocked credential.
  Only an actual policy/expiry change, detach, lock or shutdown supersedes that work. Completion
  clears the exact owned pending result while preserving the historical miss. A later unrelated
  policy action, restart or manual retry MUST NOT be required to recover. Startup follows the
  same distinction: it derives and applies the actual current binding before Ready, repeating
  only for actual policy supersession within the same accepted startup operation. The shipped
  journey holds an accepted actor past its observation boundary, observes the miss and fail-closed
  state, then releases that event and requires usable current authority without another policy
  action. A late completion never rewrites the original miss as on-time.
  These are the shipped, user-visible work records; a machine-dependent CPU threshold is not a
  verdict. "We need the detection of change logic to be sound. Easy for local daemon to notice,
  but daemon to daemon update needs to be solid" (the decider, 2026-10-20). Decision: a node's binding is derived
  once per revision of the computer policy and on no timer; a change made on the other daemon
  arrives in the pairing exchange that daemon starts, and a merged exchange that moves this
  daemon's revision is a change here, so detection on either side is the exchange itself.
  Measured cause, 2026-10-20 (the decider's daemon, vox 0.4.9, four nodes Ready in eleven
  rooms, no room gaining an entry; `ps` 0.63 of a core at steady state; two 10 s `sample` runs
  symbolized from the release symbols, FX-25): 21–24% of the busy CPU was
  `prepare_computer_binding` → `Computer::bind_node` (`State::derive` and `Binding::verify`: an
  ML-DSA verification of every management event, `CompositePublicKey::from_bytes` expanding the
  key for each), reached from a 1 s `tokio::time::interval` in the host's `follow_computer_trust`
  that calls `reconcile_computer()` for every attached node every second and then
  `record_application()`, which derives again; a further 6–8% was the app's polling re-deriving
  the same state per control answer (`individual_trust_eligibility` → `Computer::capability` →
  `Binding::verify`). Four nodes, nothing changed.
  Deadline contract and RCA, 2026-10-21: an early FX-28 repair converted its local monotonic
  deadline to Unix milliseconds and the answering daemon subtracted its own Unix clock. Those
  clocks need not agree: a receiver ahead could expire valid work immediately, while one behind
  could extend it. A causal deadline is therefore never transported as an absolute time. The
  initiating daemon owns and enforces its original monotonic `Instant` through dial, exchange and
  local reconciliation. Its hello carries only the duration budget remaining when the hello is
  sent. Immediately when the complete authenticated hello is received—before echoing it or reading
  its payload—the answerer caps that duration to the operation's public contract and applies it to
  its own monotonic clock. The complete length-prefixed frame (length and body together) uses that
  one absolute end; neither half renews the remainder. A state transaction checks it before
  executing, then stages and flushes its replacement file, checks again at the atomic rename
  boundary, and publishes the in-memory state only after that commit. There is no second outer timeout: it would truncate the ten-minute
  pairing contract or mint a fresh ordinary-exchange clock. This bounds remote transaction and
  reconciliation work without claiming to reconstruct the initiator's instant. Network transit
  continues to consume the initiator's original deadline. If repair begins only after that
  retained deadline, the initiator durably records the miss before attempting repair. That record
  is historical truth about the original cause, not authority over the receiving daemon: the
  complete authenticated exchange being merged is itself the repair and the receiver applies its
  signed policy under the causal boundary of that exchange. On return the initiator records
  `repaired-late`; restart and a same-state failed preview preserve both the miss and repair. No
  second exchange is required merely to tell the receiver that the first restored exchange was
  successful. A later operator policy change replaces the old cause in current convergence status,
  but neither it nor a repair rewrites the original miss as on-time. Decision, 2026-10-23 (the
  decider): a new explicit pairing request owns its admission boundary; it MUST NOT inherit an
  older background exchange's elapsed deadline. The old cause keeps its miss and unfinished
  obligations while the new request checks the code under the existing verification and approval
  rules. A preview does not acknowledge background delivery. Reserving the peer for that request
  does not suppress observation of an older background miss or manufacture another sync attempt.
  Rendezvous RCA, 2026-10-23: the invitation was saved and returned before its background
  `ComputerRegister` reached the anchor. Redeeming that otherwise-valid code could therefore
  report a store-policy refusal before any code verification. Missing publication is an
  availability handoff: the one authenticated redemption waits for that exact owner/registration
  to appear, with its event registered before the absence check. Registry transitions and their
  notifications share one serialized order. Actual owner, token, expiry and serving-policy
  refusals remain terminal; a direct connection independently races this path. The waiting
  service task retains no history-flow charge or management permit needed by registration, and
  cancellation of the caller's stream retires its scoped waiter. Known revocation of an existing
  registration is retained through that registration's recorded expiry; no expiry is invented
  for an unknown record or after an anchor restart. Active and unexpired revoked records share
  the anchor's existing global, owner and source retention budgets, so recent withdrawals can
  produce an ordinary capacity refusal without evicting live evidence. Transport connection,
  registration, redemption and response reading spend the caller's one original boundary;
  private 15 s and 30 s wrappers cannot truncate a valid pairing wait. The shipped anchor journey
  holds the exact inviter registration, observes the redeem request reach that missing record,
  releases publication and requires the same command to authenticate the code. Reintroducing
  the former immediate policy rejection makes that user command fail on its own assertion.
  Local application ownership is separate from the transport exchange's bounded attempt. The
  daemon-to-node event names the exact policy revision and expiry plus its attachment/pass owner.
  Its retained observation deadline classifies on-time versus late; true supersession cancels
  obsolete work. Every durable actor stage and the final writer fence validate that exact current
  policy. The owner keeps awaiting the same accepted event after reporting lateness, with no fresh
  clock, timer-driven reconciliation or retry-count cap. The shipped journey causally holds one
  actor, proves its healthy sibling applies while the held actor stays Ready without claiming
  the new grant, and then releases that exact message. Its automatic completion clears pending
  while the latest local miss per node remains durably visible across restart. The shipped journey
  also restarts one daemon with its Unix clock one hour ahead and then proves changes in both
  directions from a causal observation on the proof process's monotonic clock, never by comparing
  either daemon's Unix timestamp. After those clock-independence and quiet-boundary claims, its
  first fresh-room join also proves the skewed publisher stops at the board's named `Clock`
  refusal rather than proceeding without a pre-join record and blaming authentication. The daemon
  is then restarted without the test-only clock step before the independent stale-rekey claim;
  rendezvous's five-minute future-date security bound is deliberately not a Computer deadline.
  A recovery proof evaluates no PRODUCT
  timing verdict until it has causal apparatus evidence of reachability (the restored anchor's
  latest event-driven view names both exact management fingerprints, or a round trip has completed
  through the exact userspace forward); failure to establish or retain that precondition is
  APPARATUS/NO RESULT, never a PRODUCT retry verdict. The retained local deadline still measures
  the real restoration event. Absence of idle derivation is compared across the next dated,
  completed fallback exchange named by the same shipped status snapshot as the binding evidence,
  not an arbitrary quiet window: the unchanged revision is a structural cause boundary and every
  binding's durable derivation record must remain identical across it. A complete ordinary
  exchange is bidirectional: the starter sends its snapshot and the answer returns the peer's
  snapshot, so that one completion paces both daemons' fallback clocks. The quiet proof therefore
  requires one such pair exchange, not one independently originated exchange per daemon. It admits
  a second attempt only when both named fallback instants were already overlapping. Every recorded
  completion must advance the opposite daemon's `last_answered_exchange`; an overlapped attempt
  without its own completion is covered only when that same daemon answered the successful peer
  round and retained no failure. CLI JSON, `vox computer status --details`, the app FFI and the
  native Computer Trust screen expose the exact missed revision, whether it repaired late, and
  whether it is expired, replaced, pending or converged, alongside policy revision, per-peer
  exchange records/counters and per-node binding revision/derivation moment; the plain CLI prints
  ADR-043 CJ-1's two lines and peer rows instead. *(Amended 2026-11-13 by ADR-043.)* Neither
  client has to infer currentness from elapsed time or free-text failure wording.
  Each per-peer application also names `exchange_in_flight`, true for the whole reservation from
  selection through completion. Attempts say that work started and exchanges that it completed;
  this bit closes the otherwise invisible interval between them, so a person can distinguish a
  tail still applying receipts from an idle daemon or a wedged attempt. The quiet-boundary proof
  takes this bit, both counters and binding/currentness from one shipped-status snapshot per
  daemon. It begins the unchanged-state claim only at `false`; failure to become false while the
  same policy remains current and confirmed is PRODUCT (either another pre-fallback attempt or one
  attempt exceeding its existing return contract), not an apparatus sleep and not a renewed
  timeout.
  Crash and late-marker amendment, 2026-10-21: the transaction which commits an effective
  operator-policy change also durably records every exact peer and that policy revision as
  unresolved; this ordering leaves no crash window between publishing the cause and owning its
  consequence. A later exchange may carry transport/journal records too, but it retains that
  operator-policy cause rather than replacing it with the later journal number. Only the
  complete exchange returning within its boundary durably clears that obligation; a crash after
  merge but before that acknowledgement therefore fails closed rather than inventing success.
  Deadline expiry promotes it to missed before any late repair proceeds; after a process crash, an
  unresolved obligation is likewise recovered as missed, because restart has no evidence that
  it completed within the lost monotonic interval and MUST NOT create a replacement clock. A
  newer operator revision owns its own already-created causal deadline; an older unresolved or
  missed revision is historical `replaced` evidence and cannot shorten that new clock.

  Revision numbers remain local and are never translated by ordinal position. The durable state
  separately names the journal revision of its last effective operator-policy change: endpoint
  and reachability records may advance the journal but cannot replace an operator-policy cause. A wire miss marker
  therefore carries a digest of the exact canonical policy frontier (genesis, pending enrollment
  and signed policy history; not reachability records, receipts, convergence observations or local revision numbers). The
  receiver correlates it with that frontier only after merge. A marker for an older frontier cannot
  affect unrelated newer local policy, and a matching marker cannot revoke the policy carried by
  the authenticated exchange that delivered it. The earlier design did exactly that: the receiver
  merged the policy, classified it expired from the sender's pre-repair marker, and removed every
  managed grant; the sender marked the exchange repaired only after sending and then correctly
  suppressed unchanged work, so the receiver could never learn the bit that would unexpire it.
  Missed and repaired-late remain durable, user-visible convergence evidence on the initiating
  daemon. A successful repair clears current consecutive failures and their backoff, and resumes
  the ordinary named fallback; historical lateness must not disable future liveness work. The
  authenticated traffic of that same repair can also finish its retained reachability waiter while
  the exchange is in flight. Success consumes that queued wake only when the sent snapshot covers
  both its journal and operator-policy revisions. This prevents the repair from scheduling a
  redundant full exchange while preserving a policy or journal cause committed during the flight;
  wall-clock quietness is neither the state machine nor the evidence of coverage. Every retained
  failure deadline names the operator-policy revision which owns it. A reachability mark from an
  older policy is a barrier until the already-queued newer `ComputerChange` installs that newer
  policy's original deadline; it can neither expire the new policy nor be discarded in favor of a
  fresh clock. Reachability snapshots and inserts its mark while holding the policy state, so an
  old mark cannot be inserted after the newer event has already been consumed; without that one
  boundary the old barrier could suppress every later fallback. A complete inbound ordinary exchange is bidirectional repair: its reply carries this
  daemon's current snapshot, so it clears operational failure and paces the fallback. Outcome
  recording serializes that reply with an overlapping outbound flight; when the reply covers both
  of a causal retry flight's revisions, that flight is superseded and cannot recreate a durable
  miss after the reply cleared the same obligation. An ordinary quiet fallback has no such
  obligation: simultaneous fallbacks may both finish once, rather than one canceling the other and
  manufacturing a second local attempt. The inbound success covers the exact noncausal flight:
  its later success may still be counted, but its later error cannot overwrite that success. Only
  a causal flight's expired deadline can create a durable policy miss; a quiet fallback's transport
  bound is operational, never authority over the current policy. Receiver
  authorization instead fails closed while its durable node application is behind
  the merged policy revision, and becomes current only after that exact projection is saved and
  receipted. An older policy revision's reconciliation result cannot detach or displace that
  recovery.

  The answerer's hello echo and every response frame share the same local absolute deadline as
  its read and transaction, including both the frame length and body; a peer which stops reading
  cannot retain one of the bounded answer slots past that deadline. Actor publication checks the
  same deadline and cancellation after the durable application receipt and after every live
  publication stage; a late boundary empties registered reacher gates. Startup reconciliation
  uses one causal Unlock boundary and continues on actual revision movement, with no eight-pass
  verdict and no per-pass renewed deadline. The optional shipped-binary journey parks an answer
  after its merge, proves the answerer's effective keyring contains the newly applied grant,
  observes the initiator's structural missed-revision state, then restores the exact authenticated
  path and proves the carried policy is applied to every receiving node while the initiator still
  names the original miss as repaired late. Its mutant suppresses the repair application, so the
  effective-keyring assertion—not elapsed sampling—turns PRODUCT red.

  Application handoff, 2026-10-23: preparing an application MUST durably retain the exact
  rollback obligation before changing the node store. The keyring, pending removal locks,
  pending consent keys and consent ordering MUST commit together in one node-store batch.
  The Computer writer fence validates the same policy revision and expiry state before that
  batch; policy changes cannot interleave with its commit. The short state lock MUST NOT span
  node-store I/O. Live trust marks likewise install only after their durable batch commits.
  Once an application receipt is current, the actor MUST publish its committed revision and
  trust view before an elapsed-time verdict can return; recording a missed boundary cannot
  strand a completed application behind an older live projection.
  Every reconciliation pass owns a distinct identity even at the same policy revision; a
  superseded pass cannot clear or overwrite its successor's pending result. Endpoint observations
  update reachability without renewing an application deadline. Node attachment uses the
  policy cause's retained deadline; a later effective policy change owns its own new cause.
  Clients show current application confirmation, historical lateness and current reachability
  separately: neither late repair nor an unreachable peer erases a confirmed application.

  A refused or interrupted room join MUST retain cleanup before publishing any prejoin, member
  or bundle record remotely. Before the responder admits a member, it proposes the exact
  admission fields under a signature domain distinct from the final join witness. The initiator
  verifies that proposal and durably covers its epoch and timestamp in its withdrawal journal
  before acknowledging its hash. Only then may the responder admit and return the final witness;
  the initiator verifies its signature and equality with the prepared fields. A proposal alone
  grants no admission authority, and validation-only exchanges admit nobody. Final admission
  rechecks the exact room instance, attachment, epoch and responder's current membership under
  the room lock. The author and its admission notice MUST commit in one store batch before
  success; neither live projection advances if persistence fails. Member withdrawals
  can authenticate against the exact held prejoin root key, remove covered prejoins as well as
  member/bundle records, and prevent replay without blocking a genuinely later prejoin. The
  board rejects future-dated withdrawals before storing either pending or applied state. A
  current-policy fence closes the successful join's cleanup obligation; failure or restart keeps
  it until withdrawal is complete. Sender-key authority proofs stage the exact protected entry
  at the recipient before releasing a held key batch: lack of ciphertext or receiver-side policy
  revocation cannot substitute for proving the sender's final admission fence.
  A sealed Create held before publication admission whose Computer policy is superseded MUST
  retain its original construction and complete under the accepted current policy, with the
  original room ID and reply, rather than fail solely because the policy moved. Stale authority
  MUST NOT commit the room. The FX-28 shipped journey stages this exact boundary and checks the
  resumed create and room list; FX-61a defines its ownership and lifecycle.
  *(Amended 2026-11-27 by ADR-055 FO-10 and (f): the arm of `nodes_of_one_daemon_proof`'s
  `two_paired_computers_that_are_idle_exchange_nothing` that staged an older-Vox peer taking its key
  in the pair's long-lived session is deleted with that session, and with it the rekey-writer and
  stale-authority phases staged through it (`stale_rekey_is_not_delivered`) and the test switches
  only they used; its prejoin-clock refusal and restart assertions are kept in
  `skewed_prejoin_is_refused`. The new act `a_computer_on_an_older_vox_exchanges_nothing_until_it_updates`
  stages computers speaking the older history preamble: what was owed stays owed and arrives after
  the update, and a computer whose trust was withdrawn while it was on the older version reads
  nothing. The journey's stale-post stage asserted a refusal the product no longer makes (a post
  racing a trust revision is kept since `465f2345e`); it is restaged: while the moved policy is held
  the post is neither published nor refused, and once the policy applies it is published under it
  and read once. Its claim, nothing published under stale authority, is kept; the journey is green
  and the stage's arm `VOX_MUTANT_FX28=stale-post-authority` red (ADR-055 (f)).)*
  *(Amended 2026-11-28 by ADR-055 amendment 2 (f): "a computer whose trust was withdrawn while it
  was on the older version reads nothing" is narrowed to nothing written after the withdrawal; a
  post sealed under the generation it was handed while trusted may be shown to it once it updates
  (ADR-055 FO-5; `exec/found-reds.md` entry 158). The act no longer asserts the wider claim, a
  removal the owner accepted on 2026-11-28 (`proof_changes_2 = accept`), with that consequence
  (`withdrawn_reads_earlier = accept`); merged in pull request #1424, merge commit `516c08746`.)*
- **FX-29.** A sync round that brings this node nothing (no entry, header, proof or key it did
  not already hold) MUST write nothing: over a quiet minute a member's store MUST gain no
  commit at all from its rounds. Decision: a hint this node holds (its committed head, its
  control readiness and its live window all at the hint) is not pulled again each period; a
  hint whose missing pages a peer said it does not hold MUST NOT be pulled again from that peer
  while the same connection, authority incarnation and serving-progress evidence stand, including
  a directly selected own-recovery verification. A peer's newly applied signed entry advances its
  serving-progress announcement so a sibling can retry retained unavailable evidence, even when
  the author's head does not change. Completion of a control prefix or contiguous role cut also
  advances that announcement after its saved state installs; an earlier entry-application edge
  cannot stand in for evidence that was not yet serveable. A trust grant's selected key-package
  turn MUST retain its original room, lifetime and reply while a history publication owns that
  room; temporary publication ownership is not a failed trust operation. A refusal superseded by
  already accepted serving progress retains its exact selected query and hint owner as runnable,
  not as a peer failure or parked refusal. Local refusal-bookkeeping capacity keeps that same
  owner at the existing Busy cadence. A different advertised head alone, including in a role hint,
  is not new evidence for the old head; a head or header already held is not saved again; and a
  verifier persists no progress: a proof is verified in memory and dropped, and what is still wanted
  is derived again after a crash (ADR-046 SY-14, SY-18; ADR-047 SO-3). *(Amended 2026-11-13 by
  ADR-047.)* Measured cause, the same daemon: 1,367 durable store commits per second across the four
  node stores (redb transaction ids read 30 s apart: robert-work 524/s, opencode-work 495/s,
  codex-work 197/s, claude-work 151/s; robert-work's store at transaction 20.4 million) with no room
  gaining an entry. By site, ≈64% of commit wall time was `history_stream::admission::advance`
  committing the context and the cursor after every `Progress` step of `ControlRangeVerifier`
  and `InclusionVerifier` (a `WorkBudget` of 4 signatures or 32 descriptors; the step's own CPU
  was 65 of 4,152 samples, the rest the flush), ≈16% `admission::stage` saving every hinted
  author's head and headers whether or not held, ≈8% the private Session pull that runs with
  each sync. `offer_inventory` re-offers every hint that is not `held`, and a held one again when
  `missing_page` finds a position within the last page, so an author whose missing bodies no
  peer holds any more (his rooms are sparse: 200, 188 and 76 of one room's entries on three
  nodes) is pulled again from every peer every period: 3.67 syncs per second over 39 peer-room
  pairs, a median 11 s between two syncs of one pair, about 370 commits per sync.
  Merge RCA (2026-10-22): role-complete receipts required moving sparse effect completion after
  semantic projection. The old operation had also made the sparse entry discoverable, so moving
  it exposed two circular dependencies: Presence demanded its own exact published position before
  it could publish that position, while Content retention/render tried to look the entry up only
  through the still-unsettled public index. Both parents worked only because they completed every
  effect early. The composed rule is exact: non-Content may stage its completed marker before its
  semantic handler only in the same atomic Batch, so a handler failure rolls the marker back;
  Content remains incomplete until the selected body is semantically admitted, and its retention
  and expiry decisions consume the transaction's already-authenticated exact entry rather than
  pretending it was settled. They preserve the source publication's sealed earliest first-seen
  fact across every deferred retry and restart. A deferred or unavailable Content body therefore
  commits neither a false receipt nor a public effect marker, and cannot extend its retention
  lifetime by retrying. The shipped proof binds its Content verdict to one exact accepted entry
  hash observed at Bob's effect outcome and then performs one `vox room read`; a polling read may
  not relabel a later unrelated refusal as this defect.

  Head or dependency `EvidenceUnavailable` and `BodyNotHeld` MUST park the exact selected hint,
  not persist an absence verdict. `Busy` retains its existing retry semantics. A bounded,
  charged connection-scoped refusal MUST suppress only the same peer, author and head until the
  connection, authorization generation, peer or author inventory incarnation changes, or
  authenticated role or held-through progress rearms it. Another advertised head alone MUST NOT
  rearm the refused head. Connection closure MUST retire its refusals and fence late workers;
  older untyped durable declines MUST NOT suppress hints. A finishing flow MUST release only its
  own selected hint incarnation, never a successor or a retried owner.

  **Causal handoffs and access.** A response already consumed from a peer MUST retain its exact
  local continuation until its result is committed or the request is invalidated; local
  publication being busy MUST NOT require fetching that same response again. Work that is only
  waiting MUST release its physical worker and no-longer-needed buffers and reservations;
  retained bytes remain charged, and a worker still running retains its resources until it exits.
  Resumption MUST recheck current room and authority, and
  peer work MUST also recheck the connection. An actual change MUST retain the wake needed to make
  progress; unchanged information MUST NOT recreate a completed need or spin empty rounds.
  A signed Head or inventory hint is not a receipt: only authenticated, role-complete evidence
  for the matching chain may advance `held_through` (FX-15), and status MUST name actual round
  needs rather than credit uncommitted work as transferred history.

  ADR-036 H-2 and H-6 distinguish the public authenticated position of an addressed key package
  from its recipient's private key application. Public authenticated position and control-source
  metadata progress MUST NOT depend on obtaining that private body. For the signed recipient,
  H-6's body-before-effect requirement applies to the recipient's key effect, control-effect
  readiness and role-complete receipt: none completes without the exact authorized body and
  its effect. A nonrecipient MUST NOT obtain the body or
  gain private access from the public header. This clarifies the scope of H-6's reference to
  publishing the semantic effect or advancing the live window; it does not waive recipient
  checks or authorize missing evidence.

  An explicit requested-history Resume MUST recheck current authority without widening the
  saved request's node, room, audience, interval or content, and MUST preserve its progress. A
  renewed activation MUST
  fence older workers so they cannot publish through it. A reachable authorized source MUST be
  able to serve the same request without being starved by an obsolete unavailable source; its
  retained authenticated current-format history MUST support the required proofs or bounded
  reconstruction from already held metadata, without fetching unrequested unrelated public or
  private bodies. Source unavailability, invalid or contradictory evidence, storage failure and
  authorization failure MUST remain distinct and MUST NOT be misreported as one another. These
  are user and security outcomes under ADR-036 H-2, H-4 and H-8, not a prescribed queue, donor
  algorithm or on-disk index. Active private-transfer fairness remains separate work under #1047.
- **FX-30.** What a person would lose MUST survive a crash of the daemon, of the machine, or a
  power loss: a node's own entries, consent, trust, keys, Session records and the format marker
  are on disk before the command that wrote them returns (ruled 2026-10-20: "only what a person
  would lose (own entries, consent, trust, keys, Sessions, the format marker) gets the full
  flush to disk", "correct"). Derived sync state (held heads, cursors, verifier contexts, live
  windows) MAY be lost in such a crash, and after one the daemon MUST rebuild what it lost from
  the proofs it holds and from the peers it can reach, so the room syncs on. A sync round that persists only derived state MUST make no full flush:
  `vox status --json` names the daemon's count of full flushes, and over a quiet minute it MUST
  NOT move. Decision: derived state commits at redb `Durability::None` (redb 4.3.0 has no
  `Eventual`; a later durable commit carries it) and the ruled set stays `Immediate` however it
  arrived: a received consent, trust change, key package or Session record is flushed like the
  node's own. *Amended 2026-11-13 by ADR-044:* Every ruled commit runs on the store's blocking
  path, never on the actor's turn, and its reply is produced only from that commit's own result
  (ADR-044 RD-5, RD-7).
  Any other received entry commits with the derived state that admitted it and reaches disk
  with the next durable commit, before this node acknowledges holding it to its sender (ADR-028
  R-6), so a crash in between loses only what the sender has not yet seen acknowledged and
  offers again. Measured cause, the same daemon: every `Batch::commit` is redb `Durability::Immediate` →
  `sync_data` → `fcntl(F_FULLFSYNC)` (vox-core never calls `set_durability`); the process spent
  0.65 thread-seconds per wall second inside `F_FULLFSYNC` (about 0.5 ms per call back to back;
  an isolated 8 KiB probe cost 7.6 ms), and that flush was most of the 1,367 commits' cost.
- **FX-31.** A flush to disk of one commit MUST NOT delay work that does not depend on that
  flush. While a save is stalled, status publication and `vox status` queries, reads of
  already-saved messages, attention selection and other unrelated non-disk work MUST remain
  responsive; `vox status` MUST NOT say "room publication is busy" for a room whose only activity
  is a flush. No commit's flush runs while the room's lock is held, and no commit runs on a thread
  of the daemon's async runtime (ADR-044 RD-5–RD-7). Answering a peer's history query reads a
  lease of the committed snapshot: it writes nothing, waits for no save, holds neither the room's
  lock nor its publication through the read, and stands however many posts were published
  meanwhile (ADR-044 RD-8); it is admitted and released without the actor (ADR-044 RD-16). A
  node's own post waits only for the owners of its own room that were ready before it, and every
  owner is served in the order it became ready (ADR-044 RD-10). *(Amended 2026-11-13 by
  ADR-044.)* A new post stays pending while
  its own save can still complete and reports success only after that save is durable, as FX-30
  requires. If its save definitively fails, the post reports failure and MUST NOT be reported as
  saved. Any surface that reports save or recovery state MUST report it truthfully. The
  2026-10-27 decider ruling supersedes the earlier promise that every post completes while an
  earlier flush is held; no fixed elapsed cutoff or new capacity limit determines this behavior.
  The existing real-binary journey may
  hold a flush using the `test-knobs` build to show that unrelated work progresses, then release
  it and verify that the post completes durably. Measured cause, the same daemon: every commit
  ran inside `history_write` with the room mutex held (the `read_charged` closure owns the
  `lock_owned()` guard), so the daemon
  log said `room publication is busy; retry this operation` 424 times and `attention selection
  remains pending`, and the app's member list flickered (#983).
- **FX-32.** A node that finds a member holding more of its own feed than it does (a restored
  older profile, ADR-037 R5) MUST recover its own entries from that member, each verified under
  its own key and chain, and MUST keep reading meanwhile, the history it holds and the posts
  that arrive: "yes can supplement if signed/done correctly" (the decider, 2026-10-19). Its
  writes MUST stay refused until its own feed is current again and MUST resume then. Measured
  before this: a restored node refused its writes correctly and never read the member's next
  post (the restarts proof, step 5, 2026-10-19).
  *(Amended 2026-11-27 by ADR-055 FO-3, FO-7 and (c): it recovers its entries only; no key is asked
  of a member, and it opens its own recovered posts with the keys it still holds. A restored node
  that never left keeps reading meanwhile, as written. A node that left and came back reads nothing
  written before its return, also while its recovery is pending, since every member holds it
  departed until its return Presence, which is signed when recovery completes.)*
- **FX-33.** A change to a room's retention MUST NOT stop the room: after the admin shortens
  it, every member MUST still read and post there, the rows the member holds that are older
  than the new lifetime MUST expire on it, and no daemon MUST say it cannot save because of the
  sweep that change started. A room's recovery after a failed save MUST NOT impair the node's
  other rooms: while one room recovers, and when its recovery fails, every other room of the
  node MUST still read and post, and `vox status` MUST still answer. Decision: the recovery re-saves
  the room's sealed state in an ordinary write transaction on the store as it is open; only when
  redb has latched an OS write failure does the daemon reopen the same store file, after every
  holder of the database has dropped it (its `Arc` count is 1), with any holder that outlives 5 s
  named in status and every room readable while it waits; a refused reopen is named with its error
  and retried every 5 s; the re-save follows the reopen (ADR-047 SO-12). The outcome 'other rooms
  remain writable' is replaced by 'every room of the node stays readable while the store drains, and
  other nodes' stores are untouched': no design keeps a latched store writable for any room. The
  outage of 2026-10-21 was a refused reopen with no retry and no readable state; both now exist.
  *(Amended 2026-11-13 by ADR-047, the decider's Q4.)* the sweep prunes what the node holds; a
  signed-format entry is never a legacy Session; an entry whose body never arrived, or that sits
  past its author's verified head, is skipped that sweep and is not evidence of a malformed store; a
  row the sweep cannot classify (a Session step or a message) expires under the message lifetime,
  the longer of the two, once it is older than that, so nothing is kept forever for want of a
  classification. Measured cause, 2026-10-20 (the
  decider's node, vox 0.4.9, its daemon log `.daemon/log` at 2026-10-21T00:00:11Z): he set his
  repo room's retention from forever to one week in the app; the next sweep's legacy Session
  classification (`legacy_kind_in`) refused a format-2 entry as "Session classification source
  unverified", the room was poisoned, and the app said "vox cannot save: store save room:
  malformed at-rest artifact … It recovers by itself when writes succeed again", which it
  cannot while every tick's sweep hits the same entry; the same log shows two earlier sweeps
  that day (19:32:57Z and 23:21:31Z) poisoning rooms with "retention entry missing" (a body
  never received has no first-seen fact), cleared when the room was reopened (23:21:35Z). At
  00:15:30Z the poisoned room's recovery closed robert-work's whole store to reopen it
  writable; redb refused the reopen while another handle in the daemon was alive, the fallback
  left the store read-only or closed, and from then on every room of the node answered "the
  store is read-only until the identity is unlocked" or "the store is being reopened" on each
  one-second retry, for hours, until a restart: the app, `vox status` and the hooks got no
  answer from the daemon.
- **FX-34.** Unlocking a node is not remembering it. `vox node unlock` with a passphrase typed
  at the terminal, read from stdin or taken from `VOX_IDENTITY_PASSPHRASE` MUST make the node
  Ready for this daemon's life on every system, and the Locked status line MUST name a command
  that works. Where the system has a credential store Vox uses, the Keychain on macOS
  (ADR-028 K-10), `vox node unlock` MAY also remember the node there and MUST say so, and `vox
  node lock` MUST forget it. On Linux, `vox node unlock` MUST store the passphrase in the kernel's
  per-user persistent keyring, never on disk, so a restart, an update or a crash needs nothing typed
  while the key is kept (ADR-041 RS-1); after the computer restarts the node returns as ADR-041 RS-3
  says. Where the kernel refuses the keyring, `vox node unlock` MUST say the node is not remembered,
  name the refused call and the kernel's answer, and say that a restart asks again unless the person
  names a passphrase file. *(Amended 2026-11-13 by ADR-041.)* Vox MUST remember a plaintext
  passphrase file only by the path the person named with
  `--passphrase-file` (it copies nothing), and MUST never write one on its own. "I'm not saying passphrases should be stored,
  but there has to be a way to unlock a node"; "at least put the files in a correct place" (the
  decider, 2026-10-21). Measured cause, 2026-10-21 (the decider's Linux host, Ubuntu 26.04, vox
  0.4.9): after `vox update` restarted the daemon, the three nodes attached from typed
  passphrases on 10-19 came back Locked, and every unlock without a persistent file (typed,
  stdin, the environment variable) was refused with "node … cannot be remembered from a typed
  passphrase, an environment variable or stdin on this system; save its passphrase in a private
  persistent file", while the status line said "Unlock with vox node unlock …": the product's
  advice looped into its refusal. Introduced by 6d9f286fa (2026-10-13), shipped in v0.4.5
  through v0.4.9; the Keychain path hid it on macOS.
- **FX-35.** A full daemon-wide flow-state pool MUST NOT keep an eligible port from starting a
  bounded-sync round while any charge of that pool is held by a flow that is not running a
  round. Terms: a port is eligible when it has a need (ADR-037 R7: a raised request or a head
  newer than it served), a connection to its peer and no bounded-sync round running for that
  port; a flow is parked while it sits in `ready`, `deferred`, `retiring` or `cleanup` and no
  task runs it. The flow-state pool is shared by every hosted node, each charge is 128 KiB, and
  its limit MUST be exactly `2 × active-or-retiring hosted node identities`, with no fixed or
  minimum floor. Current and retiring generations of the same identity count once. Across those
  generations each identity MUST run at most two bounded-sync rounds at once, so the pool exactly
  covers the maximum legal running work. Each running bounded-sync round MUST hold exactly one
  flow-state charge, and
  each held flow-state charge MUST be held by exactly one running bounded-sync round.
  Acquisition of the charge and the round's transition to running MUST be one atomic state
  transition for accounting and status; every transition out of running, by completion, failure
  or cancellation, MUST release the charge. A flow in `ready`, `deferred`, `retiring` or
  `cleanup`, a flow shelved without starting a round, and an exact continuation retained while
  waiting for a charge MUST hold no worker, byte charge, outbound slot or flow-state charge. So
  the pool bounds rounds running at once, never flows at rest. Each node's bounded controller
  MUST retain at most twelve flows in all across `ready`, `running`, `deferred`, `retiring` and
  `cleanup`.

  The node actor retains parked `Flow` work; the daemon-wide pool retains only its admission-order
  metadata. Exhausting one identity's two running positions is the legitimate
  `flow_state_node_busy` refusal. A global `flow_state_pool_full` refusal is an impossible invariant
  violation under the legal running-work limit above, and MUST NOT replace node-busy. If it
  nevertheless occurs, the daemon MUST retain that exact `Flow` as an event-owned continuation,
  release every worker,
  byte, room, lane-job, live-flow, outbound-slot and flow-state reservation the failed attempt
  acquired, and record its eligibility in monotonically increasing order. The exact transition
  of a running round out of `running` that releases a charge MUST select and wake the earliest
  retained eligible continuation before a new contender can reserve that charge; a continuation
  that has ceased to be eligible MUST be removed immediately. Vox MUST NOT discard or
  reconstruct the work, create a need from a hint the node already holds, or depend on a tick,
  retry, timer or polling pass to wake it. No count or threshold of periods, turns, elapsed time,
  retries, retained continuations, CPU use or machine load MAY dispose, expire, refuse, retire,
  defer, delay, skip, space or reorder that work. A timeout or connection failure MAY end a
  running round; only its transition out of running releases the charge and causes the next
  eligible continuation to run. Registering or unregistering a hosted identity MAY resize the
  accounting limit but MUST NOT grant or wake a continuation. If a charge release races the
  refusing Flow's enrollment, an unforgeable release-edge identity MAY carry that exact causal
  edge across enrollment; a resize, tick or unrelated actor event cannot create such an edge.

  A start attempt is one scheduler invocation for an eligible port, including its flow-state
  reservation; it ends `started` only when it launches the bounded-sync round, otherwise
  `not_started`. `vox status --json` MUST report, for every port under
  `lanes.ports[]`: `start_outcome`, equal to `never_attempted` until the first start attempt in
  the current daemon process ends and thereafter equal to `started` or `not_started` for the
  most recently ended attempt (an in-progress attempt does not replace that value, and a daemon
  restart resets it to `never_attempted`); `start_reason`, present if and only if
  `start_outcome` is `not_started`, where the gates MUST be tested in the following order and
  `start_reason` MUST equal the first gate that fails: `room_busy` (the room's state could not
  be taken without waiting), `archive_budget_busy` (an archive port only: the archive-lane job
  could not be reserved), `control_budget_busy` (the control-lane job could not be reserved),
  `live_lane_busy` (the node's live flow slot holds another flow), `no_outbound_slot` (the
  outbound slot could not be taken), `flow_state_node_busy` (the fingerprint's two source-owned
  running slots are held across its current and retiring actor generations) and
  `flow_state_pool_full` (every daemon-pool position is occupied by a running charge or by an
  earlier release-edge grant), `flow_state_pool_overcommitted` (`occupied > limit`, never
  misreported as exact fullness), `flow_state_owner_missing` (the admitted worker no longer belongs
  to a pool actor generation), and `flow_state_order_exhausted` (the process-lifetime monotonic
  continuation identity space is exhausted); and the
  boolean `round_running`, true while a bounded-sync round of that port runs. A node-busy
  refusal MUST NOT be reported as pool-full: `flow_state_node_busy` is possible while
  `in_use < limit`, whereas `flow_state_pool_full` requires `occupied == limit`. It MUST report
  the pool under `lanes.budget.flow_state` as the integers `in_use` (running charges), `promised`
  (release-edge grants not yet consumed by their actors), `occupied` (`in_use + promised`), and
  `limit` and, under `by_node` and `occupied_by_node`, objects with exactly one member per hosted node, keyed by
  that node's node ID, whose value is that node's integer in-use count; the member values MUST
  sum to `in_use` and `occupied` respectively; a node's `round_running` values and its own `by_node` member MUST be taken
  from one snapshot, and that member MUST equal the number of that node's ports whose
  `round_running` is true. *(Deleted 2026-11-13 by ADR-042: there is no flow-state pool and no
  retained continuation under the replacement (ADR-046 SY-19); a `NOT RECEIVING` or `NOT ASKING`
  line names its cause in its own clauses (ADR-042 TR-4, TR-25). The `room-flow-state-pool:<room>`
  condition is deleted with it.)* Measured cause,
  2026-10-21 (UTC, as every date in this record): on the decider's daemon (four hosted nodes,
  three rooms, restarted 02:32Z) every port of every node had started no round, `queued` froze,
  every room said "no completed sync in 10 minutes", and posts moved neither between the two
  Macs nor between two nodes of one daemon while the daemons were connected; in the #986 staging
  on main bb4062651, instrumented, every port was eligible, popped and re-queued each pass with
  `start_bounded_outbound` returning false at `reserve_flow_state` 370,156 times in one run, the
  pool full (16 of 16) by the first fifth of the run with 1,951 flows started before and none
  after, the outbound slots 0 of 16 in use and the archive lane empty throughout. The product
  said only the symptom. "please make vox work"; "be methodical" (the decider, 2026-10-21).

  > **Decision amendment (the decider, 2026-10-23).** The pool limit is exactly
  > `2 × active-or-retiring hosted node identities`, with no fixed or minimum floor; generations
  > of one identity share its two running positions. Parked work retains its exact actor-owned
  > `Flow` but no worker, byte charge, outbound slot or flow-state charge. This replaces the
  > earlier `max(16, 2 × hosted identities)` formula; the causal release and retention requirements
  > above remain. Historical 16-of-16 measurements describe the defect, not the capacity policy.


  Implementation RCA, 2026-10-24. Running capacity is not the only resource dependency. A
  Control history request could retain a foreground worker through an `Incoming` or `Held`
  buffer, then ask its original Control-job alias for another foreground worker. Inventory,
  metadata verification, header reconstruction, Entry, Proof and Chunk-authority paths shared
  this pattern.
  Thirty-two Entry requests could retain two 128-KiB metadata workers each, occupying all 64
  foreground positions with only 8 MiB of metadata, then all wait for a third worker. This is
  a source-reachable cycle, not the cause established by the sampled 16-node journey. The
  operation is to carry its actual admitted worker through overlapping reads and account their
  full simultaneous byte peak; dropping a job variable does not release a worker still owned
  by a charged buffer. Increasing a cap or waiting longer does not repair this dependency.

  Local capacity, peer Busy and transport failure have different owners. For an owned outgoing
  Flow, local capacity is to retain the exact operation behind the real local release; `SessionBusy` or `NotYetMember`
  from a peer is to retain the exact wire continuation under the existing Busy policy, with
  no invented cross-host release event. A fresh wire attempt does not discard verified partial
  reception. Required capacity refusal before I/O is to reach the first reset owner as typed
  capacity and use `SessionBusy`, not misreport a transport failure. Protocol, storage, epoch
  and authority failures retain their own fences and outcomes; this is not a retry-everything
  rule. These changes do not alter the approved two-position capacity or receipt semantics.

  An accepted explicit Resume that lacks local preparation buffer capacity MUST retain its
  exact request, room, instance and fenced dependency generation behind a typed byte-release
  dependency, rather than end as evidence-unavailable. A bounded inspection MAY classify the
  saved request only to select its actual preparation peak; that scalar grants no authority,
  and all inspection resources MUST be dropped before atomically admitting the complete peak.
  A byte waiter MUST retain no worker, Context, secret lease, room lock or byte allocation.
  The real byte release permits fresh fair worker admission and fresh checks of the exact saved
  request, bounds and authority; Status and unrelated scheduling MUST NOT bypass that dependency.
  A replacement of this retained Resume owner MUST retire it only after acceptance, while
  Cancel and queued wakeups MUST match the exact owner and fenced generation. A successful activation commit MUST
  NOT be rewritten as failure by a later clock or cancellation observation; current authority
  and lifecycle still fence dispatch, and genuine storage or authority failures retain their own
  outcomes.

  The same composed journey first exposed a late completion reservation that poisoned an
  ordinary room read, an announcement that needed a new retained position while all existing
  positions were occupied, and private requesters that could consume capacity needed by their
  responders. The candidate is
  to prepay record/completion and ACK resources before semantic mutation, keep announcement
  priority separate from the original Flow's ownership, and reserve the full private Page/apply
  peak with its derived serving dependency inside the existing total. An identical validated
  checkpoint has no new fact to seal or commit. Retirement is to distinguish actual progress,
  byte/publication dependencies and failed storage, join real workers, and erase the exact old
  secret-bearing capabilities; a timer or unrelated node's recovery cannot manufacture cleanup.

  A successful stable room-authorization snapshot also retires obsolete parked history
  capabilities before peer connectivity is considered. A returned physical worker rechecks
  that authorization before its Flow can be parked again; a failed metadata read does not
  establish supersession. The existing exact-owner retirement settles received debt and
  physically reclaims stale foreground staging before releasing its body slot. Explicit
  archive Pause/Resume ownership and transactional borrowed-staging identity checks remain
  unchanged. This is local capability retirement, not a new request, retry timer, provider
  route, membership grant or deletion of already admitted history.

  Evidence remains separate from these source corrections. The `3c15d2174` journey accepted all
  32 initial posts and completed all 480 cross-member read observations, then ended APPARATUS
  during archive setup: its fixture derived roughly 16 MiB of room text from the generic log
  payload bound, while Content text is limited to 64 KiB and the IPC frame to 256 KiB. Real job
  barriers, not body size, establish that proof's flow-state pressure; legal short posts are to
  replace both oversized fixtures without changing its release/read assertions. This is not a
  completed journey or a byte-pressure mutant result. Independent peer-source comparison and
  the detailed ownership/runtime RCA are recorded on [#1028](https://github.com/robertelee78/vox/issues/1028#issuecomment-6377582483).


  A subsequent `8c9832ab3` run accepted the same 32 posts but did not complete delivery before
  the lead stopped it on diagnosed product smoke. Two public observations showed no change in
  completed rounds, body/history work or either room's readable rows while 819 additional
  SessionBusy failures accumulated. Workers were briefly active between observations; the
  samples do not establish a permanently empty worker pool. The admission number in status is
  a wake token, not the fair ticket's sequence, and is not evidence of ticket grants or FIFO
  head progress.

  The retained Control admission could name a different port than the locally selected ready
  Flow. A candidate could queue or consume a worker before discovering its local live lane was
  occupied. Selection is to make that exact retained owner runnable first, preserving the whole
  displaced Flow, or withdraw only its own unusable resource ticket while retaining its logical
  request/hint. Read-only readiness observation is to preserve the documented first-gate reason;
  only real admission grants capacity. A diagnostic root label can change from inventory to hint
  while waiting and MUST NOT replace the actual ticket identity of room, peer and lane.

  Independently, Busy bypass used semantic completion to detect a fresh published generation.
  A refused attempt correctly completes nothing, so an unchanged unfinished generation could
  bypass the existing Busy policy repeatedly. Actual foreground attempts are to consume separate
  scheduler-only generation credit at launch. A newer generation arriving during the attempt
  retains fresh credit; no request, peer receipt or semantic completion is manufactured. An
  archive-only Page, private pull or incoming attempt does not spend live foreground credit;
  a normal legacy full-sync attempt does, regardless of its resource lane. This changes no
  retry duration or running-capacity policy. The [follow-up RCA](https://github.com/robertelee78/vox/issues/1028#issuecomment-6378076112)
  distinguishes measured observations, source causes and the still-required working journey.
- **FX-37.** A software root signer MUST retain the ML-DSA signing key constructed from its
  seed and MUST reuse that key's cached public and expanded signing material. Asking the signer
  for its public key or a signature MUST NOT reconstruct the signing key from its seed. The
  retained library `SigningKey` MUST keep its existing zeroize-on-drop behavior; Vox MUST NOT
  make the containing secret clonable; encrypted backup MUST copy the same seed directly from
  that key into zeroizing memory; the fingerprint, public-key bytes, deterministic signature
  behavior and restored identity MUST remain seed-identical. The one expansion already performed
  during signer construction remains; FX-37 removes per-operation reconstruction and does not
  claim that construction performs no work on a Tokio worker.

  Measured cause, 2026-10-21: the shipped-binary room journey failed twice on exact FX-14
  candidate `48e8daccd2c80010fcc21dc274003c03cb5e4331` and once on untouched `origin/main`
  `7fb5a8068a3aeb36589fac73155e415bde3d5f2a`. In every run `vox room create` lost a Ready
  daemon to `tokio-rt-worker has overflowed its stack`; each run used fresh explicit scratch
  data and config roots and began below machine load 6. LLDB stopped at the guard page with the
  exact product path `finish_create_channel_unboxed` → `Node::publish_channel_locally` →
  `NodeNet::own_records` → `RendezvousRecord::build` → `CompositeSecret::sign` →
  `CompositeSecret::ml_dsa_key` → `ml_dsa::SigningKey::from_seed` → ML-DSA expanded-key
  verification-matrix cloning. The signer kept only its 32-byte ML-DSA seed and repeated that
  expansion for every signature. On unchanged main, giving the process a 16 MiB worker stack
  made the same journey pass; that isolates finite stack exhaustion but is diagnostic evidence,
  not a fix. A larger worker stack, quota, pacing delay or timeout MUST NOT substitute for
  removing the repeated expansion. The shipped debug daemon on its normal runtime MUST create a
  room, post, read the post and remain running. An isolated mutant that restores per-sign key
  reconstruction MUST turn that room-create claim PRODUCT red with the reproduced worker-stack
  overflow.

- **FX-38.** QE MUST carry each discovered product defect through full causal diagnosis,
  the necessary ADR amendment, source-bound corrective tasks, independent Opus task/design
  review, implementation, real-binary acceptance and publication. A red report is evidence,
  not completion. Source causes, observed runtime results, apparatus faults and unresolved
  causal details MUST remain distinct; a masked error MUST be diagnosed rather than assigned
  a plausible cause. The decider selected v0.4.15 for FX-39–FX-43 on 2026-11-01. The separately
  scheduled anchor-resolution status correction remains in v0.5.0. Independent work SHOULD
  execute in parallel; one owner MUST integrate coupled policy-state changes.

- **FX-39.** Completing explicit approval on both computers MUST apply authenticated bindings
  and the fixed trust policy to nodes that were already Ready before pairing, as well as
  nodes made Ready afterward. Every computer-policy application path — startup, live
  reconciliation and explicit selection — MUST establish or revalidate the authenticated
  local binding before any binding-dependent plan or operation. An already-current binding
  MUST be reused; startup's existing binding-before-plan ordering MUST remain intact. Signing
  and persistence MUST remain off the actor, with the original accepted owner, secret lease,
  publication/send drain and exact policy-target fences retained. If binding preparation
  genuinely advances the policy target, the newer target MUST take ownership without renewing
  the old causal deadline or reporting the superseded application as successful. Missing
  ownership MUST NOT produce an empty permissive plan, fabricated binding or per-node exception.

  The v0.4.14 live path derived the binding-dependent plan first and returned on the missing
  binding before reaching binding preparation; startup used binding-before-plan ordering.
  Repeating Unlock on an already-Ready node returned without that work. Restart therefore
  repaired the observed failure but MUST NOT be required to complete ordinary pairing.
  Acceptance MUST create/join a room and read fresh posts in both directions after both
  approvals, without restart, detach, repeated unlock or individual cross-computer grants.

- **FX-40.** Authenticated re-selection of the same node at the exact already-current
  computer-policy target MUST preserve its current authority; it MUST NOT replay managed-room
  application merely because the app reopened. This shortcut MUST NOT apply when the
  authenticated identity, lifecycle, policy target or actual application is no longer current.
  Required authoritative application MUST settle its durable binding and keyring, install every
  open room's trust debt from that keyring and release its exclusive publication transition,
  before publishing the exact current actor authority; it MUST be non-authoritative from before
  the keyring batch commits until then. Its revocation, key-package and consent work is settled
  room by room afterwards: a room whose share is not yet settled holds a trust debt and encrypts
  nothing and releases no key of its chains until it is paid (ADR-048 TC-3, TC-4); it does not
  hold back the authority publication. *(Amended 2026-11-13 by ADR-048.)* It MUST
  release the exclusive policy publication transition before network-dependent private/session
  delivery can require publication readers. The original room obligations MUST transfer to
  ordinary room-drive ownership extended to retain their exact causal continuation; they
  MUST NOT retain the policy writer while waiting for discovery. A parked obligation MUST
  retain its stage/prerequisite, original optional reply, weak room-instance identity,
  attachment generation and settled policy target, but no store, signer, secret lease,
  publication lease, room lock or worker. The narrow FX-61a exception permits an unpublished,
  unadmitted constructor to retain only its own in-memory sealed room key and passphrase as part
  of the original work; it holds no secret lease and drops that work synchronously on lock.
  Re-entry MUST reacquire the necessary native lease
  and publication reader and revalidate those exact fences. Real bounded-head/support,
  connection, board/governance and publication progress wake the corresponding obligation;
  Tick and Status MUST NOT retry unchanged parked work. Lock/shutdown, room removal or
  replacement and policy supersession MUST retire the exact parked owner. Neither policy
  completion nor application receipts claim remote message delivery. Pending work MUST NOT
  become terminal failure, fabricated delivery or timer-driven retry. *Amended 2026-11-13 by
  ADR-040:* These rules govern every not-yet refusal in the daemon, not only room and
  private-drive obligations, through one per-node registry keyed by room and kind and parked on
  a prerequisite whose generation is checked at the park (ADR-040 NW-1–NW-4).

  The v0.4.14 re-selection path could invalidate the actor's already-current projection,
  replay room tails and return before restoring authority. Its private-room aggregator
  replaced distinct non-Done results with one continuation-failed error, hiding the actual
  room and outcome. The exact inner non-Done result, room identity and pending producer in the
  observed reopen failure MUST be identified through diagnostic instrumentation before the
  permanent correction is accepted; a plausible source-reachable cause is not runtime evidence.
  Required failures MUST preserve the actual Outcome and room/stage; returned policy or room
  refusals MUST NOT be presented as inability to contact the daemon.
  Diagnostic replay identified `sessions-support-recipients-not-ready` for the retained room at
  policy revision 15: it emitted `Failed(RoomChangePending)`, which the managed-private
  aggregator made terminal and masked. The retained policy writer prevented discovery's
  publication reader, and the invalid actor revision could not certify discovery completion;
  parking the same physical owner would therefore retain a source-proven dependency cycle.
  The ordinary private-drive path also discarded pending continuations and relied on periodic
  re-entry, so merely scheduling that unchanged path after releasing the writer is insufficient.
  Missing eligible reach or incomplete checked support discovery are ordinary pending
  prerequisites; the capture does not distinguish those upstream conditions, and neither
  authorizes failure of unchanged authenticated node selection. The defect is the lost
  continuation, overextended policy ownership and invalidated projection, not a demonstrated
  damaged key or service-transport failure.
  Acceptance MUST close/reopen the native app after successful pairing and actual room
  delivery, then read fresh reciprocal posts without re-pairing or restarting another node.
  An ordinary pending dependency MUST resume its original operation when that dependency
  progresses; a stale target MUST remain unable to publish.

- **FX-41.** Every pairing and computer surface MUST begin with the state line and next line of
  ADR-043 CJ-1, naming the computer on which the next action belongs. *(Amended 2026-11-13 by
  ADR-043.)* Before local approval, the person MUST see the peer and fixed policy
  and have the exact local approval action. After local approval, waiting text MUST name the
  other computer rather than invite repeated local approval. Repeated approval MUST remain
  idempotent. A computer holding an incomplete attempt, approved or not, MUST be able to close it
  at once (ADR-043 CJ-6, Q1). Closing MUST mark the attempt so it can never complete on this
  computer, MUST state whether the other computer can still complete it with what it holds, and
  MUST NOT claim withdrawal of signed authority recorded elsewhere. *(Amended 2026-11-13 by
  ADR-043.)*

  Pairing handoffs MUST provide complete safely quoted actions for the named acting computer,
  without including invitation secrets in diagnostic output. Configured computer policy MUST
  identify all group members and the direct mutual Read and personal-to-non-personal Drive
  relationships; it MUST NOT imply that a member relays through the inviter. Applied receipts,
  current connectivity, room membership and consent, and Session access are separate facts.
  A prior successful exchange does not establish present reachability. Full identities and
  diagnostic evidence remain available in details and JSON.

  A different established group MUST be distinguished from an authentication failure only
  after the invitation's proof and complete signed group history establish the inviter's
  current positive membership. A replacement MUST be explicitly reviewed against all affected
  local authority, including retained bindings and individual choices, and the exact reviewed
  state MUST be rechecked before self-removal. Local retirement is a second durable operation
  bound to the first operation's returned frontier; an intervening change requires new review.
  Neither local retirement nor closure claims remote erasure or withdrawal of a retained
  signature. A new group requires a fresh invitation and independent approval on both computers.

  A room with a local authenticated computer approval pending MUST offer the existing computer
  review, not only a keyring edit or an unqualified instruction to wait for the other node.
  The notice MUST keep room membership, reciprocal room consent and computer approval
  distinct; names, absent consent and room membership MUST NOT establish management identity
  or attribute a member's missing trust to an unrelated pairing. Legitimate independent-node
  trust MUST continue working during incomplete computer pairing. Successful room admission
  MUST NOT advise accepting an individual grant already effective under the current policy.
  Native and CLI acceptance MUST follow the one-sided and repeated-same-side paths through
  the correct other-side action and actual reciprocal room reading.

  The v0.4.14 CLI printed approval booleans without the missing computer's action, while its
  repeated local approval correctly added no second signature. The room banner derived its
  advice only from room trust/consent and had no route to an authenticated local computer
  approval. These are handoff defects, not permission to merge the two authority models.

- **FX-42.** A successful `vox computer pair --json` MUST emit exactly one JSON status
  document on stdout. Required human identity/policy review and explicit confirmation MUST
  remain visible on stderr. JSON selection MUST NOT silently approve; No and EOF MUST add no
  approval. Preview, already-approved and canceled-operation paths MUST preserve their
  existing authorization semantics. Acceptance MUST parse the real successful stdout and
  verify that only the local approval was added until the other computer approves.
  The v0.4.14 interactive path unconditionally printed its human preview to stdout before
  emitting the selected JSON status; a successful command therefore was not one JSON document.

- **FX-43.** Hidden terminal passphrase prompts MUST preserve ordinary key and paste events
  in input order without echoing the secret. Bracketed paste MUST retain Unicode, whitespace
  and embedded control/newline text as payload; only an explicit submission key submits.
  Existing typed editing and cancellation MUST retain their behavior. The v0.4.14 prompt
  ignored paste events, so correct supplied text could authenticate as an incomplete secret.
  Acceptance MUST join a real room with mixed typed/pasted input and verify the admitted
  identity in the host's roster without secret echo. Restoring paste-event loss MUST turn the
  real admission assertion red; no passphrase or proof bypass is permitted.

- **FX-44.** Installing an authorized private Session receiver MUST create a retained demand
  to read the corresponding author's private stream. Scheduling a pull before an asynchronous
  key installation completes MUST NOT consume that demand. Its actual changed-drive receipt
  MUST own the causal handoff, including when subsequent replay or acknowledgement is pending.
  A busy room MUST retain weak exact-instance, attachment, policy/authority and attempt identity
  and wait for that room's actual release; it MUST NOT discard the work and rely on Tick.
  Selection MUST fairly obtain the room's current intent off actor, release its room guard,
  and revalidate identity, revision, membership, support and authority at native admission.
  A wake that merely races another `try_lock` and loses repeatedly is not fair admission.
  Existing private-pull ownership, native admission and cancellation mechanisms MUST be reused;
  a second runner or generic retry scheduler MUST NOT be introduced. Slot, job and byte
  contention MUST preserve exact logical work across their actual availability edges without
  retaining a slot, job, secret lease or publication reader while parked for another resource.
  Lock/shutdown, room removal/replacement and authority supersession MUST retire exact demands.
  Neither an installed key nor a locally marked package claims that the recipient read content.

  Acceptance exposed a separate receiver defect after the ordinary pairing and General-chat
  journeys passed. `SyncDone` started key installation asynchronously and immediately attempted
  a private pull, which could observe no receiver. The later changed-drive installation reset
  pull state but did not schedule its read. Its fallback Tick started drive maintenance before
  attempting private reads; a busy `try_lock` discarded selection without a room-release owner.
  The matched v0.4.15 candidate trace installed and acknowledged the drive receiver, then
  observed room-busy scheduling and no private-page attempt through the read deadline. Other
  traces reached a later unchanged page; those do not establish a ratchet, permission or page
  decoding defect. The sender's original prompt survived, and a scratch restart recovered a
  read; neither observation excuses the missing normal handoff.

  Acceptance MUST reopen a synchronized room on a protected non-personal node while its paired
  personal reader is offline, submit one original Session prompt and verify local commitment.
  After the real reader returns, a fresh public-room round trip MUST establish connectivity and
  that same original private prompt MUST become readable without repeating its producer,
  restarting the writer, re-pairing or individual grants. Public projection readiness and actual
  reader entitlement are apparatus preconditions, not substitutes for the private-read verdict.
  A reader-return private-ingestion omission inverse MUST make that consumer assertion fail
  after valid author-local and public-connectivity controls. Revoking drive while work waits
  MUST prevent private disclosure while independent public read remains usable.

  The same original-private-body journey MAY supply one shared consumer-sensitive inverse
  across FX-44–FX-50. It MUST cut the reader's private-ingestion/recovery feature only on that
  reader's return, leaving the original producer and public connectivity controls intact.
  Individual prerequisite, wake, cursor, resource and authority invariants MUST still receive
  independent source review and bounded correlated diagnostics. An independent legitimate
  recovery path delivering the body is correct behavior; omission of one internal wake alone
  MUST NOT be required to defeat every other recovery path or become a mechanism CI gate.
  Separate multi-head/restart consumer claims still require their own actual staged evidence.

- **FX-45.** A parked private-drive obligation MUST retain its actual missing prerequisite,
  not only its stage. Publication-busy work MUST name the exact room/native owner whose
  completion can admit it. Support, governance, head, bytes, projection and recipient-input
  waits MUST resume only on their corresponding authenticated progress or eligibility change.
  An aggregated notification, a no-op maintenance completion or an unrelated operation MUST
  NOT turn unchanged parked work into a retry. Native work that genuinely changes the needed
  input MUST hand off its exact room progress after releasing physical ownership.
  The existing weak parked owner and its lifecycle/authority fences MUST be extended rather
  than duplicated; that extension is ADR-040 NW-3's per-node registry, into which the
  key-package, rekey, own-key, governance, metadata-publication and construction waits are
  folded. The private-drive waits and the other preserved owners of ADR-040 NW-1 keep their
  owner. *(Amended 2026-11-13 by ADR-040.)* It MUST
  retain no store, signer, secret, publication lease, room lock or
  native worker while parked. The narrow FX-61a exception permits an unpublished, unadmitted
  constructor to retain its own in-memory sealed room key and passphrase, without a secret lease,
  until synchronous drop on lock. Source review and a diagnostic spike MUST distinguish actual
  dependency progress from indirect Tick-driven churn; no mechanism counter is a release gate.

  The first correction retained a drive stage but not the failed prerequisite. Its aggregated
  post-completion handler resumed every parked room whose pending-post entry disappeared,
  regardless of why that room had parked or which native owner completed. Runtime diagnostics
  observed repeated admission/upgrade re-entry; source establishes the unrelated-wake path.
  This is not proof that a particular worker held the receiver's room mutex or that churn alone
  caused the private-read timeout. Acceptance retains FX-40/FX-44's actual private-read and
  stale-authority outcomes; it MUST NOT replace them with a scheduler or timing counter.

  A later correlated diagnostic observed the author's opening and body appends coalescing
  into an existing background Upgrade, followed by wake returns on a retained busy-owner marker.
  Coalescing remains valid only because the resumed background pass reads current Session
  state. Source exposes a separate missing edge: both the post-save notification and the
  existing ticker complete native posts, but only the notification caller transfers or clears
  the private busy-owner marker. If the other caller completes first, a later notification
  sees a different owner or none and cannot release that old wait. The diagnostic did not name
  the completing caller, so this source-demonstrated race is not unique runtime attribution.
  Every per-room native completion MUST perform the same exact captured-owner handoff for
  ingress and private work after all completed physical guards have dropped. An unchanged owner
  MUST remain busy; a successor MUST inherit the wait before any fresh private admission.
  The callback-only snapshot and any periodic rescue MUST NOT substitute for that central edge.

- **FX-46.** A Session drive release that lacks an eligible recipient prekey MUST preserve its
  unresolved logical obligation instead of retiring its live chain and depending on periodic
  re-entry. It MUST reuse the same per-room weak parked ownership and retain only the original
  stage/ensure, exact missed recipients, instance/attachment, authority, guard and optional reply.
  It MUST NOT retain a `DriveChain`, SKDM, signer, store, reservation, secret/publication lease or
  native worker. Fresh native admission MUST rederive still-owed releases from durable state
  under current authority, retaining successful delivery marks without replaying their writes.
  Matching valid bundle/board progress, connection eligibility changes and final release of an
  unused OTP reservation MUST wake the affected obligation. Named, uncertain or spent OTPs
  MUST NOT be treated as available. The existing signed-prekey fallback boundary MAY supply one
  exact owner/member deadline wake when eligibility actually changes; it MUST NOT be replaced
  by a new interval, renewed deadline or Tick/Status retry of unchanged input.
  Existing authorization floors, membership and revocation semantics remain in force.

  The diagnostic trace reached `session-release-retry-owed-no-reply`: selection missed,
  durable marks remained, and the live chain was dropped. Another selection later appended
  and locally marked a package; this demonstrates recovery in that run, not retained ownership
  or remote receipt. This source/runtime gap is distinct from FX-44's receiver admission
  failure, and MUST NOT be claimed as that failure's sole cause. Acceptance MUST observe the
  original private Session after actual prerequisite progress and refuse a superseded reader;
  local package marks, scheduling and unchanged General messages are not delivery proofs.

- **FX-47.** A durably accepted original Session activity MUST reach its native Session
  projection after transient room work completes, without another hook event or input replay.
  The existing ingress owner MUST retain only bounded logical scan and exact pending-room
  prerequisites. A busy-room wait MUST name the weak room instance, attachment and exact native
  owner; a completion or same-count owner replacement MUST NOT be inferred from aggregate map
  shrinkage. Matching native release, room installation, projection/governance/publication
  readiness or authority/lifecycle progress MUST resume the affected head under fresh admission.
  A failed save MUST distinguish its actual transient prerequisite from permanent refusal;
  unchanged errors MUST NOT self-notify, spin, poll Tick/Status or acquire a renewed deadline.
  No room lock, store, signer, secret/publication lease, native worker, decrypted body or
  ingress completion capability may remain held while this scheduling demand is parked.

  Admission into the durable inbox is not a published Session row. At commit `56395628f`, only
  successful `AcceptSessionBatch` wakes the inbox turn. Its fixed sixteen selection attempts
  consume that wake even when every head is blocked by room work. An immediate self-notification
  after admission can likewise be consumed while the same native owner still holds the head.
  No actual room/native completion or restored-room installation wakes that inbox owner.
  Source review establishes the lost-edge defect; the corrected-control local prompt was not
  observed, but neither its provisional listing nor its hook's refreshing room-drain message
  identifies activity admission or proves this was that execution's cause. Runtime attribution
  MUST report the actual admission and first failed continuation boundary, not assume data loss.

  A normal `dfee9d730` matrix run exposed a second opening boundary: one valid default hook
  left saved activity waiting, while the durable registration's opening worker terminally
  reported `stream refused: the room changed while reading; refresh and retry`. Its original
  local body remained unobserved for sixty seconds. The rendered directory's revision can
  invalidate a read snapshot without room replacement or permission loss. The opening worker's
  existing readiness classification omitted that case. The retained diagnostic does not
  distinguish its exact read-only lookup phase from subsequent attention resolution.
  Those read-only opening phases MUST translate this exact snapshot-change refusal into a
  scoped opening retry reason and obtain fresh state under the existing registration,
  membership and lifecycle checks. They MUST NOT broaden the raw error into a generic retry
  of `post` or any ambiguous mutation. Existing attempt bounds and opening-owner cadence remain;
  original activity is not replayed, and actual lock, binding, permission and storage refusals
  retain their meaning.

  A successful local Session append and an actual room-open publication MUST each retain
  bounded local Session-projection demand independently of an automatic drive waiting for
  peer support. The existence of that older drive MUST NOT consume a newer private-index
  generation's projection obligation. Reuse and rearm its automatic slot, or one queued
  automatic obligation, through the existing native Sessions projection; preserve guarded
  owners, replies, release cursors, weak room instance, attachment and current authority.
  Repeated appends MUST NOT accumulate automatic obligations. Resume only after conflicting
  native ownership releases, with fresh admission and authorization. Do not replay the
  committed append, bypass provisional-lookup guards, require an online peer for the author's
  local body, or add Tick/Status polling, a timer, runner or renewed deadline. Reopening an
  already-stranded current-version profile MUST recover its original content without replay.

  A finite scan MUST cover the existing bounded inbox directory, including more than sixteen
  active Sessions, without spinning over an unchanged blocked set. A successful atomic
  append/inbox-head completion MUST advance its next head; unlock/restart MUST seed a scan only
  after the actual identity/room lifecycle permits selection. Lock, removal and room replacement
  MUST retire stale weak scheduling waits without deleting durable accepted activity.
  Acceptance MUST use the default wired harness flow: one original prompt after offline room
  restoration, actual author-local body, actual reader return with fresh public connectivity,
  then that same original private body on its entitled reader. No synthetic earlier SessionStart,
  repeated prompt, sender-local mark or internal counter substitutes for that consumer result.
  A discriminating inverse MUST fail its user-visible body assertion after valid staging.
  Source review and a bounded spike cover exact-owner wake matching, parked-resource release,
  restart recovery and finite multi-head scanning; they MUST NOT create a mechanism CI gate.

  The original local admission retains its exact physical receipt independently of the
  requesting connection. A slow actor is not an unknown commit: only an uncertain transaction
  or loss of the enqueued receipt makes acceptance unknown, and that batch must not be replayed.
  The bounded volatile tail protects and charges the submitted prefix while its original bodies
  belong to the actor; a definite noncommit returns them to the same tail. Other Sessions and
  node shutdown must not wait behind its receipt under daemon-wide posting serialization.
  Room retirement blocks new old-room work and settles enqueued old owners before
  completing the durable retirement.

- **FX-48.** Recipient-key recovery MUST retain already-available work when a publication
  snapshot or precommit provider-cursor reservation is temporarily busy. The existing
  publication wake MUST be subscribed before the recovery worker reads its history instance
  or authorization generation and remain enabled through cursor preparation and reservation.
  At those read-only and precommit boundaries, the exact typed publication-busy refusal MUST
  select the existing bounded logical publication wait instead of marking the port initialized
  with a permanent failure. The same room, peer, owner, dirty token, connection, attachment and
  current trust MUST be revalidated before resumption. The worker MUST release its room guard,
  job, bytes and secret-work ownership before waiting; no fresh catalog, prompt, regrant,
  restart or Tick/Status polling may be required to rescue that existing obligation.
  A precommit-busy result MUST be distinct from a completed or superseded cursor CAS and from
  any error after the cursor commit has begun. No committed or uncertain provider-cursor write
  may be replayed or rewound. All other refusals retain their meaning. The continuation MUST
  reuse the already-enabled wake, without a second subscription or allocation.
  This correction MUST NOT create a generic error retry, another runner, timer or CI gate.

  The normal `04fae5739` matrix exposed all three original producer bodies locally but not the
  first entitled remote consumer within sixty seconds. Its receiving daemon twice reported
  `recipient key recovery could not inspect saved work: node: room publication is busy; retry
  this operation`. Source sends that read error through `ScanResult::Failed`, marks the port
  initialized and retains no wake. Only a later genuinely changed catalog replaces the dirty
  token and makes it selectable again. This is a source-confirmed lost-readiness defect,
  distinct from FX-44's post-install receiver handoff. The original log lacks room, peer and
  read-stage correlation; it MUST NOT be claimed as the unique cause of that failed journey
  or the separate outsider-private baseline failure without the missing runtime evidence.

  A later normal `f7fab7c5875c` removal journey passed its public/private baselines and local
  retirement settlement, but the independently entitled observer did not show the author's
  fresh post-removal public message. Its daemon had reported the same publication-busy
  refusal before removal; that log does not establish the failed cursor stage or the cause
  of the later consumer failure. Source review separately identifies preparation, instance
  capture and publication reservation inside `commit_provider_cursor`, before its cursor CAS,
  as additional busy boundaries that still reach `ScanResult::Failed` and discard the wake.
  The correction is to distinguish those precommit waits inside that helper, while leaving
  every postcommit error outside the wait result. The inspection closure already owns an
  enabled publication wake. That existing wake, not a new runner or subscription, is to carry
  the retained logical obligation after the blocking worker releases its physical owners.

  Acceptance MUST observe the actual original private body at an entitled reader after the
  relevant publication progress, with author-local content and fresh public connectivity as
  controls. No replacement prompt, regrant or restart may substitute for the continuation.
  The shared reader-return consumer inverse in FX-44 MUST fail the body assertion, not staging.
  Source review and a bounded correlated diagnostic support readiness attribution; internal
  stage/token observations alone are not feature verdicts. Existing floors, membership, refusal
  and revocation semantics remain unchanged.

- **FX-49.** A still-current managed computer-policy application MUST retain its exact turn,
  reconciliation stage, cursor, target and reply across a read-only consent-page governance
  prerequisite. It MUST preserve the already-committed prefix, satisfy the bounded owned
  governance prerequisite and resume that read under fresh exact-policy validation. Temporary
  governance refreshing at that read MUST NOT poison the room, terminalize the application or
  require another user operation, regrant or daemon restart. No committed withdrawal, keyring
  change, deletion or receipt may be repeated as a retry of the whole reconciliation.
  The existing managed owner MUST retain responsibility for its admitted work. Prerequisite
  work MUST either use that owner's compatible physical boundary or explicitly release,
  reacquire and revalidate conflicting resources; it MUST NOT wait on background work blocked
  by its own exclusive Computer transition or room reservation. Parked external waits MUST
  retain no physical publication/secret lease, store, signer, room lock or native worker.
  Actual supersession and permanent storage or mutation failures MUST retain their refusal
  and retirement semantics for the room in which they occur; supersession re-issues the work
  under the new policy at its stage, never from the start (ADR-040 NW-3, NW-12). They MUST NOT
  mark, reserve or terminalize any other room; a parked trust debt is rebased, never replayed,
  when the keyring changes (ADR-048 TC-5, TC-6). *(Amended 2026-11-13 by ADR-040 and ADR-048.)*
  No generic error retry, second runner, polling or renewed deadline is permitted.

  A correlated nonshipping `d06090651` run, based on product `67eb2367f`, established public,
  paired private and independent manual-Drive baselines before removal. Revision 14 committed
  its native keyring and receipt, completed two withdrawals and deletion cleanup, then its
  next `Reconcile::action` consent-page read returned governance refreshing. The exact policy
  guard was current and not superseded. `fail_managed_turn` treated this read prerequisite as
  terminal and poisoned the room. The final state remained applying with a pending-node
  governance error despite a confirmed local receipt and revision-14 binding. The diagnostic
  identifies the read and terminalization, not which of its display/semantic readiness checks
  produced the same refusal. Acceptance MUST distinguish this product failure from the
  apparatus's subsequent inability to stage settled removal.

  Acceptance MUST perform removal after actual fresh public/private baselines, observe its
  still-current local application settle without restart or repeated removal, verify that the
  removed computer cannot read or drive new private content while an independent entitled
  observer remains usable, and complete a fresh explicit re-pair with the removed computer.
  A correctly staged omission inverse MUST fail the settled-application or consumer assertion,
  not a missing baseline. Source review and a bounded diagnostic MUST cover committed-prefix
  preservation, resource ownership, exact target supersession and permanent failures.

- **FX-50.** A received live private page blocked by a temporarily unprojected Session opening
  MUST retain its exact logical receiver obligation instead of reporting an ordinary unchanged
  page and discarding the pull owner. Core-only typed lookup MUST distinguish the existing
  projection-refresh/snapshot-change prerequisites from proven stable absence, permission
  refusal and permanent failure. The cursor MUST NOT advance past unapplied activity.
  Existing per-room/per-peer receiver ownership, authority, revision, attachment and weak room
  fences MUST be reused; this obligation MUST NOT occupy or replace a sender-drive obligation.
  Page bytes, buffer/slot/job charges, store, signer and secret/publication guards MUST be
  released before a projection wait. Re-fetching from the unchanged authenticated cursor MUST
  preserve cached-record and ratchet semantics, without replaying a producer or committed write.
  Actual Session-projection publication progress MUST reselect the affected receiver, including
  progress completed internally rather than by a subsequent network sync. Registration and
  readiness revalidation MUST prevent a completion-before-wait handoff from losing that edge.
  The discovery pull's existing one-second pacing MUST NOT consume a matching causal wake.
  No new queue, runner, periodic timer, generic error retry or Tick/Status rescue is permitted.
  Lock/shutdown, room replacement/removal and current-authority supersession MUST retire the
  exact stale receiver wait without clearing a newer owner's work.

  Implementation detail (#1171): a stable absent-opening obligation records the author's
  opening-set fingerprint before Lookup, not the room's display revision. The existing bounded
  fold sums SHA-256 opening hashes in four wrapping u64 lanes in the unused Counts key
  namespace; replacing an opening subtracts its old hash. A marker in the published work roots
  permits one bounded derived-cache rebuild for an older unmarked projection without changing
  its header format or unsupported-format refusal. A read takes five fixed tree lookups; no
  Session identity, wire field, descriptor walk or additional content retention is introduced.
  Overflow uses one separate per-donor projection interval and a fingerprint over the bounded
  author roster, never a widening of the main floor/evidence range. The aggregate is captured
  lazily on the first actual absent-opening overflow, not on ordinary live pages. Each interval
  retains finite progress and coalesces successor evidence. Extending a completed main range
  with a new unscanned tail uses the actual donor demand's evidence composition, including
  rediscovery, and starts above its saved completed frontier; older unresolved obligations remain
  dormant under the same evidence and become eligible again on their actual evidence change.

  Source at `67eb2367f` makes `PageFlow::Apply` return `Done(false)` for every lookup result
  other than a present opening, including typed provisional-projection refusal. No cursor is
  committed, but `PrivateSessionDone` drops that pull owner and only an advanced page continues
  immediately. Session projection completion currently wakes ingress, not this missing receiver
  obligation; the ordinary sweep can be skipped while a store save is pending. A `9fa8be911`
  diagnostic saw a successful page, a provisional absent lookup and unchanged completion,
  followed by the exact opening becoming present. Its lookup lacked page/session correlation,
  so it does not prove this source gap uniquely caused that run. The later `d06090651` run was
  refused before receiving a page and MUST NOT be attributed to this Apply-stage defect.

  Acceptance MUST read the same original offline-created private activity after the opening's
  real projection progress, with local original content and fresh public round trips as
  controls, without a new prompt, restart, regrant or individual trust workaround. The shared
  reader-return consumer inverse in FX-44 MUST fail the body assertion after valid staging.
  Source review and a bounded correlated diagnostic MUST establish this page boundary's typed
  stop, unchanged cursor, exact completion wake, resource release and stale-authority refusal.

- **FX-51.** After a consent has been successfully issued and its outbound job enqueued,
  its still-current consent continuation MUST survive a governance-refreshing refusal from
  the following read-only rekey selection. The already-issued consent MUST NOT be replayed,
  its outbound job MUST NOT be enqueued twice, and a pending derived read MUST NOT turn the
  managed computer-policy application into a terminal failure.

  This applies to every post-issue `RekeyAfter::Consent` path, including ordinary owed-consent
  delivery, not a particular computer, room or input. `Automatic`, `Settlement` and `Packages`
  rekey outcomes retain their existing semantics; this is not a generic error-retry policy.
  The original consent owner MUST retain its room instance, attachment, target, decision,
  asked state, lifetime, replies and unadvanced selection cursors. It MUST reuse the existing
  consent/native-maintenance continuation for bounded governance projection work, without
  another runner, timer, total-step cap or renewed deadline. Each completion MUST be matched
  to that exact owned prerequisite. Pending bounded projection work continues under the same
  owner; readiness permits a fresh selection, not reuse of stale selected recipients.
  A result with neither readiness nor remaining work MUST report its actual failure rather
  than spin or claim completion.

  Selection and each resumed step MUST revalidate the room instance, attachment, current
  computer authority, original managed guard where present and actual recipient trust.
  Independent room owners can run between native completions: actor turn order alone is
  not a publication fence. Active bounded projection work uses the existing native admission
  and physical maintenance lifetime; this does not claim that lifetime is lease-free.
  The fix MUST NOT introduce an external dependency park holding a room lock, store/secret
  lease, publication reader, worker slot, budget charge or decrypted content. A conflicting
  local native owner MUST be able to complete and release admission independently; no
  circular wait on the retained managed transition or continuation is permitted. Lock/shutdown,
  room replacement/removal, target distrust and authority supersession MUST retire the
  exact old owner and resolve its replies without clearing or resuming a newer owner.
  Selection cursors MUST advance only after both selection reads succeed; the existing
  successful-read ordering is preserved, not repaired as an invented cursor defect.

  The `116d48515` diagnostic, behaviorally based on normal candidate `1e5b9fb1d`, traced
  successful managed removal and withdrawal projection, followed by successful consent issue
  and `queue.send(job)`, then `begin_owned_rekeys_for` returning the governance-refreshing
  error through `owed_rekeys` and `consented_member_page`. The issue installation retires
  semantic governance readiness; sealed disk authority at issue admission does not establish
  that the subsequent semantic read is ready. This is later than FX-49's pre-issue
  consent-page read. Both selection reads already precede cursor updates. Missing frontier
  parents are not evidence of a permanently blocked local projection: the existing walk
  advances past them and a later parent can separately requeue their children.

  Acceptance MUST complete real computer removal through settled local policy application
  and the independent entitled observer's effective Drive, with original private content
  and fresh public traffic as staging controls. Fresh private content and file transfer
  MUST remain unavailable to the removed computer, and a later explicit re-pair MUST
  restore fresh permitted use. No restart, repeated removal, replayed prompt or individual
  trust workaround may substitute for finishing the original application. A correctly staged
  omission inverse MUST fail the user-visible settled-application assertion after successful
  issue, not fail earlier setup. Independent Opus source review and bounded correlated
  diagnostics MUST verify exact stage/receipt ownership, unchanged failed-read cursors,
  fresh authorization, resource release and single publication; these are not mechanism gates.

- **FX-52.** Computer enrollment MUST preserve an established group regardless of which of
  its member or the individual installation issues the invitation. Two individuals create a
  new genesis. For an ADD, the authenticated active existing-group sponsor and its exact grant
  occupy slot 0 and the joining installation and its fresh grant occupy slot 1, independent of
  transport roles. Two active members of the same group synchronize instead of creating an ADD;
  different established groups require the existing explicit local replacement review and a
  fresh pairing, never automatic merging. Removed, suspended, retired or faulted participation
  MUST NOT be treated as a fresh individual.

  Pairing operation 5 *(amended 2026-11-13 by ADR-043, formerly 3)* MUST first authenticate the
  invitation and peer using a separate
  `vox/computer-auth/v1` CPace/PoP challenge bound to operation, persisted protocol, suite,
  invitation, identities and transport, before disclosing any group history or publishing an
  enrollment preview. Authenticated group offers MUST validate signed authority together with
  locally known same-incarnation removal and fork evidence. Valid negative evidence MUST be
  applied and reported as the actual authority refusal, not masked as a bad signature; unrelated
  group authority MUST NOT be adopted. The final enrollment MUST separately complete the
  existing group-bound CPace/PoPs over the exact canonical operation and sponsor authority.
  Authentication is not approval: each operator MUST explicitly approve that exact operation,
  and the joining group authority MUST NOT activate before both approvals and a valid ADD.
  CLI and app review MUST identify the authenticated peer, fixed permissions, exact operation,
  and whether it creates a group or joins the exact identified existing group. Raw sponsor
  grants need not be exposed.

  Invitation claim and final recording MUST recheck expiry, cancellation, authority and the
  singular pending operation at their transaction boundaries. A claimed invitation survives
  restart for the same authenticated redeemer; a recorded operation survives with the same
  grants, staged evidence and approvals. *Amended 2026-11-13 by ADR-043:* The claim and the
  recorded operation are one fact (ADR-043 CJ-8); the inviter records whether the redeemer
  confirmed saving the operation (CJ-5). Cancellation cannot resurrect a late result or
  withdraw a signature already held elsewhere. A changed group, sponsor, grant or operation
  requires fresh review and approval, not rebasing a signature. Obsolete pairing operations 1
  and 3 receive a truthful software-update refusal without secret or group disclosure *(amended
  2026-11-13 by ADR-043)*; an unexplained connection close MUST NOT be called a version
  mismatch. Ordinary exchange operation 2 remains unchanged.

  Acceptance MUST extend the three-computer journey with the fresh computer issuing the
  invitation and a grouped member redeeming while the other member is offline. It MUST show
  no group-derived permission before approval, no enrollment after one approval, recovery of
  the exact recorded operation after restart, both approvals joining the original group, the
  effective Read/Drive policy and later catch-up without another pairing. Room admission
  remains separate. An inviter-only selection inverse and an authorization inverse MUST fail
  their product assertions; a client without successful invitation PoP MUST receive no group
  history. Failure to stage that client is an apparatus failure, not a confidentiality proof.

### v0.4.20 incident corrections — scoped designs and implementation record

- **FX-53. Failed join recovery.** A failed join or policy-rejected reopen MUST NOT install a
  terminal whole-room board withdrawal. Corrected retry on the same daemon MUST exchange
  distinct fresh posts both ways while preserving the original room, real member-departure
  evidence and genuine signed room ends. Implement ADR-023 RL-8.6–RL-8.8, including authenticated
  name preflight/reservation and truthful post-admission outcomes. In source and the isolated
  reproduction, local rollback calls the terminal room-withdraw operation. The matching Vince
  incident attribution remains inference, not inspection of his current board/profile.
- **FX-54. Returning author continuity.** Normal leave/rejoin MUST NOT sign a replacement
  author prefix. Implement ADR-023 RL-8.4–RL-8.5 and the returning-author exception in ADR-037 R5:
  retain only the operator-approved non-secret continuity marker, fence every implicit and
  explicit append before recovery, keep permitted reading live, and resume distinct post/read
  only after verified history and sender-generation recovery. Preserve genuine fork/backup
  refusal and signed peer history. The diagnostic run committed different Presence and
  PrivateSupport hashes at reused sequence 1 and 2 before learning the peer's retained head.
  For previously erased history with no marker, apply RL-8.5/RL-8.7's authenticated
  recovery attempt and operator-selected automatic empty fallback when no prior authored
  history can be derived. Never discard a known signed head, marker or conflict; explain
  the residual erased/withheld-history risk, without a confirmation prompt or blanket
  read-only treatment of upgraded identities in newly joined rooms.
  The operator's 2026-11-07 clarification permits the sealed public genesis alongside the
  checkpoint and keeping it until End can be verified. Apply ADR-023 RL-8.2's creator
  endorsement and bounded RAM-only tombstone path; creator-offline/left or forgotten-board
  evidence retains the checkpoint, never an unsigned reset. This changes former-member
  cleanup only, not admin End permission. Unverified board withdrawals do not veto a join
  through a verified live genesis, and forged evidence does not hide a valid withdrawal.
- **FX-55. Repository decision escape.** A bound-repository Join It ask MUST support persistent
  explicit operator opt-out and deliberate native rebind under ADR-029 P420-RB-1–P420-RB-5.
  Canonical `room none`, stale-safe atomic scope replacement, inherited-scope isolation and the
  existing agent prohibition on replacing an operator's binding are required. Declining leaves
  rooms, trust and running sessions unchanged; a failed join alone never edits the map.
- **FX-56. Truthful room access warning.** Apply ADR-028 K-21–K-22: absent reciprocal room
  consent MUST NOT be described as the other computer refusing to trust. Distinguish observed
  computer-policy application, effective node trust, membership, consent, key delivery,
  connectivity and stale/unavailable evidence without weakening authorization.
- **FX-57. Actual room-join observation.** Apply ADR-028 K-23–K-25: initial roster loading is
  an unknown baseline, not an empty room. One room-generation-owned publication path MUST
  establish that baseline without announcing existing members as new joins, preserve genuine
  additions after a known empty roster, and reject stale initial/watch completions.
- **FX-58. Native OMP registration recovery.** Apply ADR-029 P420-OR-1–P420-OR-5. The same actual
  native session MUST recover after startup registration fails, after node/daemon readiness
  returns and after an unambiguously pre-envelope prepare failure, without restarting OMP,
  borrowing identity or silently replaying a failed post. A fresh daemon-timeout case and a
  resumed absent-node-to-Ready case are separate acceptance rows. Exact receipts and stale
  generation/rollback inverses remain required; ordinary OMP must stay usable during failure.
  Recovery must also restore authorized urgent attention to that same idle Session without
  another operator prompt. Current-generation ownership must fence daemon/deferred and
  cold-start registration mutation, not merely ignore an old child's completion.
- **FX-59. Native OMP private Drive.** Apply ADR-029 P420-OD-1–P420-OD-4. Explicit authenticated
  private Drive under the existing node Drive capability is operator input, unlike ordinary
  room attention. Preserve provenance and consumption-time authority, correlate eventual native
  receipts to the original action, distinguish queued/accepted/linked response step, and show only controls
  the actual native client supports. No new human/agent identity classification is introduced.
- **FX-60. Semantic OMP Session presentation.** Apply ADR-029 P420-OP-1–P420-OP-4. Preserve
  intent, typed tool presentation, live progress, async outcomes, long details and authorized
  rich content through the full native producer-to-Vox view, rather than presenting protocol
  envelopes as normal UI. Use existing supported OMP lifecycle, branch and async-snapshot APIs;
  no upstream export prerequisite, private renderer import, new runtime or arbitrary custom
  renderer visual-parity claim is needed for this meaningful presentation.
- **FX-61a. Policy-interrupted constructor.** A Create or Serve rejected with
  `ComputerPolicySuperseded` before publication admission MUST retain the exact original sealed
  work and reply in one structural unadmitted slot outside `pending_policy`, releasing obsolete
  authority and lifetime. On accepted policy completion, managed and headless paths MUST re-admit
  that same work under current authority, without another command or restart. Re-admission MUST
  check the reply is still open, attachment epoch, newer supersession and ADR-028 R-3. A new
  Create or Serve while this slot is occupied MUST receive `RoomChangePending`; lock MUST retire
  it with `Locked`, and shutdown with `ShuttingDown`. Blocked authority, storage failure, or a
  failed or unsettled application without supersession MUST fail instead of parking. The slot MAY
  retain only the original in-memory sealed room key and passphrase, no secret lease, and MUST drop
  them synchronously on lock. Join retains its abort
  path but MUST report `ComputerPolicy`, not `Internal`. Started or ambiguous construction MUST
  NOT be replayed; the unadmitted distinction MUST be enforced by type.

  A disposable real-binary diagnostic held a constructor before admission, moved policy 13→15
  with `vox computer personal gamma`, and observed create fail with an internal error and no room
  listed. This establishes constructor ownership loss, not a key-package failure or the cause of
  the historical delivery screenshot. Independent Opus approved this slice's design; implementation,
  consumer acceptance and delivery remain separate. Acceptance MUST observe the original room ID
  successfully created after the policy applies, and independently prove stale authority cannot
  commit. A terminal-refusal inverse MUST fail the consumer assertion, not merely a queue check.

- **FX-61b. Policy-interrupted delivery.** A currently owned ordinary governance or key-package
  selection interrupted by ComputerPolicySuperseded MUST retain its room-instance/work-kind
  obligation and resume on the current accepted policy, without an unrelated command or restart.
  Release stale authority/resources, coalesce requeue, preserve original replies and progress,
  revalidate current attachment/trust and retire replaced/removed rooms. Keep permanent and
  malformed refusals terminal; no timer-driven generic retry or spin. A key-package attempt held
  in memory is not a malformed artifact: any not-yet abandons it and the selection runs again
  from the durable cursor (ADR-040 NW-11). *(Amended 2026-11-13 by ADR-040.)* Observe consumer
  post/read,
  service/activity and key delivery, not queue counts. The controlled diagnostic exercised both
  rejection paths but fresh posts still crossed both ways: this source hole is not established
  as the sole cause of the historical screenshot. “Only on this machine” means no acknowledged
  peer holding is known; it is not proof no bytes ever arrived. Health must identify actionable
  room recovery/integrity failure rather than falsely claiming nothing needs attention.
  A consumer-sensitive diagnostic established the governance defect: after a real expiring admin
  grant's ordinary governance turn was selected and superseded by a Computer policy, `vox room
  admin list` repeatedly said governance was refreshing even after policy acceptance. It answered
  only after an incidental one-second settlement tick woke governance; the recovery depended on
  unrelated pending work, not the policy owner. The correction retains the exact room instance and
  ordinary-work obligation without stale authority, coalesces it, and wakes its governance owner
  when the replacement policy completes. A late stale-worker rejection also wakes it if that policy
  has already completed; detached or replaced instances are retired. The saved key-package path
  already resumed its retained catalog on managed policy completion, independently of this fix.
  The real-binary journey isolates this owner handoff with a test-only hold of periodic
  settlement for the selected room; the timer and other rooms continue, so the incidental tick
  cannot repair the dropped-work mutant during the consumer verdict.
  The historical screenshot is not attributed to this defect. Other FX-61b claims, including
  permanent and malformed refusals, still require their own evidence.
- **FX-62. Remove a room member.** Deliver ADR-007 G-28–G-32, ADR-012 N-27a–N-27c and ADR-028
  K-26: creator/admin removal targets one exact room-member identity, preserves signed history,
  unrelated rooms and global trust, and excludes future access under current room authority.
  A retained passphrase cannot undo removal. Explicit creator readmission, concurrency,
  stale-egress, non-admin, offline catch-up and replacement-identity inverses require actual
  product proof; no retroactive secrecy or instantaneous partition-wide enforcement is claimed.
  Public exchange must remain room-scoped across a preserved second-room connection and
  cached board records. A locally removed node must reopen and receive creator readmission
  from a current noncreator peer, then exchange fresh content while the creator is offline.
  Restored members must republish an absent own bundle through the existing guarded renewal
  and connected-member push, not wait for an address change, an anchor or the next TTL renewal.
  A partially saved membership decision must retain its pending generation bump across a real
  authority expiry; completed decisions must not rotate again on unrelated governance.
  *(Amended 2026-11-27 by ADR-055 (f): the readmission act's never-removed full-history arm is
  deleted, its claim withdrawn by the decider's ruling of that day, and the queued-debt act stages
  its debt as catch-up. Their shared mutant arm is `VOX_MUTANT_FX62=readmission-backfill`, which
  undoes the boundary at the rotation's entitlement and at the readmission body cut; the former
  `old-entitlement` arm no longer turned either act red.)*
- **FX-64. Direct publication target.** Every link route the link marks as a member that a joiner
  dials while finding a board (all routes raced by `reach_a_board`, whether selected or not, and
  `another_board_with_the_room`) is reported as a board dial and inserted into the global anchor
  classification, which is never pruned and which network policy admits as anchors for the
  daemon's lifetime. Metadata publication then skips that peer unless it is a configured or room
  anchor of that room. While that peer is not a current member of any held room — during the join
  before admission, and after the joiner leaves the only shared room — the anchor class lets it
  open sync and circuit streams, introduce any origin into coord and circuit sessions, have its
  circuit tags trusted, and be relayed to any peer. It also counts as a known anchor, which can
  suppress a later join's immediate no-route failure. This contradicts ADR-012 N-18, N-19 and N-34
  and AGENTS.md's anchor rules. A member route MUST NOT enter the anchor classification or
  network-policy anchors. Non-member link routes keep their current board and anchor treatment.
  Join publication MUST deduplicate the responder against the peers the room's anchor loop already
  offered for admission, not against the anchor classification, so that a directly reached member
  receives its member, bundle and address records even when it is independently classified as an
  anchor. Real anchors MUST continue to serve their configured room scopes unchanged, per ADR-012.
  Proof (ADR-018 §9, §10.10, §12.2) through shipped binaries:
  (a) In `nodes_of_one_daemon_proof`'s `two_paired_computers_that_are_idle_exchange_nothing`,
  the direct-link staging's red when the responder's real board never serves the joiner's member and
  bundle records MUST be labelled `PRODUCT (staging):`, not `APPARATUS:`. A direct-link journey,
  that proof's or an extended one, MUST assert as `PRODUCT:` that the responder's real board serves
  those records, and that assertion MUST be red under a mutant restoring both the member-route
  classification and the old selector.
  (b) `nodes_of_one_daemon_proof`'s `a_former_direct_responder_cannot_introduce_a_stranger`
  MUST refuse a stranger introduction after the former host's only shared room is left, and MUST
  be red under a classification-only mutant. (c) Its
  `a_direct_responder_that_is_another_rooms_anchor_receives_publication` MUST show publication
  to a direct member also scoped as an anchor of another held room, and MUST be red under an
  old-selector-only mutant.
  (d) `a_rooms_own_anchor_is_redialled_proof` covers real-anchor room scopes and MUST stay green.
- **FX-65. Forward after connect.** A forward that starts a node after `connect` can resolve
  before a remembered room reopens; sparse local settlement can also be mistaken for a remote
  sharer's first sync. Under ADR-017 §12.11–12.12, a forward MUST wait for the relevant held
  room and a not-yet-known share as needed, announce each bounded wait, serve an authorized share,
  and refuse a known absent share at once. A canonical room ID not held by the profile MUST be refused
  without waiting for unrelated rooms. A readable room name that cannot yet be matched MAY wait
  for preparing rooms, but MUST say why; on expiry it MUST refuse with the preparation reason.
  The shipped-binary `a_rooms_own_anchor_is_redialled_proof` MUST exercise `connect` followed
  by `forward` to a readable service name at a canonical node and room ID, and a forward to a room
  held preparing that is refused with its reason within the deadline. Restoring immediate resolution,
  treating local settlement as share readiness, and removing the preparation deadline MUST each turn
  its own consumer assertion red. The refusal of a canonical room ID the profile does not hold, and
  the readable-room-name wait, rest on review; the journey does not stage them.
- **FX-66. Local Drive withdrawal.** In individual mode, a successful `vox trust read` MUST
  retain read trust while preventing automatic local trust from restoring Drive to that pair,
  including after restart, until the person explicitly grants Drive again. This applies the
  explicit-choice persistence rule of ADR-031 LT-6 to capability withdrawal. Enrolled computer
  mode MUST retain ADR-035 CT-3–CT-4: contradictory per-node changes are refused, not exceptions
  to computer policy. The existing local-trust shipped-binary journey MUST show the pair remains
  read-only beyond 15 seconds, actual Drive is refused, and the choice survives restart.
  A mutant restoring the automatic Drive grant MUST turn that same visible read-only assertion red.
- **FX-67. Retained Session opening.** A durable Session registration whose idempotent
  opening receives the exact `RoomChangePending` refusal before admission MUST retain its
  opening owner and resume without another hook, prompt or daemon restart. The daemon owner
  MUST recheck the exact registration, room, attachment and native lifecycle on each attempt,
  using its existing bounded readiness cadence. Permanent and ambiguous refusals MUST still
  reach the caller; this does not authorize replay of an uncertain write. The pending-room
  refusal MUST remain separate from shared view-refresh classification, whose callers can
  yield without sleeping. A shipped-binary consumer MUST hold an unrelated pending room post
  off the actor, observe the exact no-change refusal, release that post, and then see both the
  Session and its already-saved fresh activity without a second hook. Restoring the old
  terminal classification MUST turn that same Session-registration assertion PRODUCT red.
- **FX-63. Review and release boundary.** Record each FX-53–FX-67 outcome individually in
  v0.4.20, including Designing/Blocked records while decisions or prerequisites remain open.
  Proposed source is not design approval or execution readiness. Before permanent implementation,
  obtain independent Opus review of the complete RCA/ADR/task design and resolve every finding;
  after execution obtain independent Opus review of exact candidate and real-product acceptance.
  One integration owner handles coupled board/history/policy and OMP contracts; independent
  outcomes execute in parallel. Each claim needs a valid consumer proof or reported disposable
  spike per ADR-018, never an internal-value gate. Publish only the accepted integrated result,
  update release/docs and reconcile every affected issue/Project with verified evidence.


## Unchanged rulings

The decider confirmed these on 2026-10-19 ("that still sounds right to me"): no human/agent
typing, only nodes; trust per direction; no rate limits; retention is look and feel, not
security; Vox never spawns harness instances; GitHub through awa is the scoreboard and the room
is coordination only.

## Superseded and amended lines

Narrow successor amendments. Requirements not named here remain in force.

| Existing rule | Amendment |
|---|---|
| ADR-038 FX-1–FX-4: individual node or mutual daemon policy | Separate computer-to-phone delegation and Remove Phone; FX-3's agent prohibition stands (ADR-057 IO-17; amended 2026-12-07) |
| ADR-031 LT-7: nothing automatic for nodes on other machines; `vox room join` tells the person to `trust add` each member | For two computers of the person, daemon trust is the path the product offers first (FX-1, FX-6); per-node trust is the exception for other people's nodes |
| ADR-035 CT-6: the primary flow begins with Add Computer in Vox.app | Preserved; FX-6 adds that every surface where two of the person's daemons first meet names it, and FX-5 that the headless command is a first-class path |
| ADR-029 SE-1–SE-5, ADR-031 HK-1–HK-6, NC-1–NC-6 and RM-1–RM-6, ADR-033: an agent node joins the repo room by itself and is a member | Preserved; membership is not presence (FX-8–FX-10); every listing shows Sessions per node (FX-9) |
| ADR-020 6.8 (V030-15): a wake is an announce-only notice of urgent messages and replies; 6.15: ordinary conversation arrives through the per-turn drain | An idle harness window shows every new message as it arrives (FX-12); the drain stays the record of what the model read |
| ADR-020 4.11 (the ask and answer vocabulary) | An undirected ask is answered per Session that finds it relevant, without cross-replies; an addressed ask by its addressee (FX-13) |
| ADR-036 legacy history recovery (Legacy history required, resume, cancel, cached-only reads) | Deleted (FX-18) |
| ADR-037 R7, R11: event-driven gates; a turn may run several chunks, never a cycle | FX-15 adds: no round without a nameable need; a no-progress, no-wait round retires; a hint for a held head finishes on arrival |
| ADR-037 R5: a member's higher own head marks the room "own history behind"; every write refuses until resolved | FX-32 says what resolves it: the node recovers its own entries from that member (verified under its own key), keeps reading, and writes again once current |
| ADR-035 CT-9, CT-14: computer-trust changes are reconciled, idempotently and recoverably | Preserved; FX-28 adds the bound: a change made on either daemon shows on every attached node of both within 5 s, or within 60 s after the peer is reachable again when its exchange was lost; an unchanged pair starts no exchange except the named fallback and derives no binding again |
| ADR-037 R7, R11: a port runs a round only on a need; a turn may run several chunks, never a cycle | Preserved; FX-29 adds what a round that brings nothing may write: nothing |
| No predecessor: no ADR names a durability class for the store or a flush under a room's lock | FX-30 and FX-31 are new rules |
| PRD-001 R7, R8; ADR-023 M23.1: the admin sets the room's retention; it applies to what is stored at the next sweep | Preserved; FX-33 adds that the sweep never stops the room |
| ADR-028 K-10, ADR-031 CW-2, CW-7: a node unlocked at a terminal is remembered in the Keychain so the daemon makes it Ready at each start | Preserved where a credential store exists (the Keychain); FX-34 adds that unlocking never depends on remembering, that Linux remembers nothing for now, and that Vox never writes a passphrase file on its own |
| ADR-037 R7, R11; ADR-026: a bounded flow keeps its state between turns, within a daemon-wide pool | FX-35 adds that a flow-state pool charge is held only while a round runs, so the pool never accounts for flows at rest (nothing is disposed by time), and that the latest start attempt's outcome is reported for every port |
| No predecessor: signer construction reconstructed the expanded ML-DSA key to derive its cached public key, and every signature reconstructed it again | FX-37 retains the zeroizing library signing key built from the seed and reuses its cached public and expanded signing material; a larger worker stack or an elapsed-work workaround is not the fix |
| ADR-035 CT-9, CT-14; FX-28: ordered, recoverable policy application with unchanged causal bounds | Preserved; FX-39 requires authenticated binding before every binding-dependent operation and no restart prerequisite for already-Ready nodes |
| No predecessor: re-selection could invalidate a settled actor and terminally collapse ordinary room progress | FX-40 preserves current authority on authenticated unchanged re-selection, retains required continuations across causal pending dependencies and preserves the actual failed Outcome |
| FX-5, FX-6: headless pairing is first-class and daemon trust is the offered path | FX-41 names the next action and authenticated computer, with a room-to-local-review handoff that preserves distinct room and computer authority |
| No predecessor: interactive JSON pairing mixed review text and the final status on stdout | FX-42 keeps stdout as one JSON document and human review/confirmation on stderr |
| No predecessor: hidden terminal prompts ignored paste events | FX-43 preserves pasted payload and input order; the existing accepted #1105 admission proof and mutant evidence supply this boundary, not a duplicate implementation task |
| FX-40: private work must resume on actual dependency progress | FX-44 closes the asynchronous drive-key-install/private-reader handoff and fair room-release admission gap without changing permission or ratchet rules |
| FX-40: a parked obligation retains its stage/prerequisite | FX-45 requires the actual prerequisite and matching native owner, not re-entry on any aggregated post completion |
| FX-40: room obligations retain causal ownership without physical leases | FX-46 carries that same ownership through unavailable recipient prekeys while preserving existing OTP and signed-fallback eligibility |
| FX-40: required continuations survive ordinary room progress | FX-47 retains the durable activity ingress scheduling demand through its exact room prerequisite and restored lifecycle, without confusing accepted inbox data with projected Session content |
| FX-44: an installed authorized receiver retains its actual read demand | FX-48 preserves the earlier recipient-key recovery obligation through exact read-only publication readiness, before a receiver can be installed |
| FX-28, FX-40: still-current managed application retains its original continuation | FX-49 preserves the committed prefix through the exact read-only governance prerequisite without poisoning or terminalizing the application |
| FX-44: an installed authorized receiver retains its actual read demand | FX-50 retains the receiver's page obligation through a temporarily unprojected opening, without changing floors or replacing a sender-drive obligation |
| FX-28, FX-49: managed application preserves its committed prefix across derived reads | FX-51 retains the original post-issued-consent continuation through rekey-selection governance readiness without repeating issue or outbound enqueue |
| ADR-035 computer enrollment and FX-2: exact two-sided approval and group-bound enrollment | Preserved; FX-52 makes group selection independent of invitation direction without weakening authentication-before-history |
| ADR-034 §5 "Health is true" (HL-1, HL-2), PRD-001 R35 | Health is measured by what was delivered and what members have signed and said (ADR-042 TR-1–TR-6, TR-24, TR-25); the control socket answers under sync load (FX-17) *(Amended 2026-11-13 by ADR-042.)* |

## Implementation order and related work

1. FX-15, FX-16, FX-17: the daemon's idle cost and truthful status; first cut (v0.4.7).
2. FX-18: delete legacy recovery; same cut or the next.
3. FX-6, FX-7, FX-4, FX-5, FX-2, FX-3: daemon trust as the obvious path, verified on two daemons
   in two data roots, then on the VM pair.
4. FX-11's design story, then FX-8–FX-10 in the app, the CLI, the hook and the skill pack.
5. FX-12, FX-13, FX-14: the idle window, asks per Session, `--re` prefixes.
6. FX-20's walkthrough runs from the first cut on; its defects join the queue as found.
7. FX-24, FX-26, FX-27, FX-23, FX-22, FX-25: the daemon's CPU under real rooms, measured on
   the decider's daemon on 2026-10-20, in that order (the trigger, the cipher, the design, the
   symbols); one cut (v0.4.8).
8. FX-28, FX-29, FX-30, FX-31: the idle daemon's disk and CPU, measured on the decider's
   daemon (v0.4.9) on 2026-10-20, in that order (the tick, the re-pull, the flush, the lock);
   FX-32 under #934; FX-33 and FX-34 with them; FX-35 first among them, since until it lands
   the reproduced four-node daemon syncs nothing; one cut (v0.4.10).
9. FX-37 is an immediate cross-cutting v0.4.10 blocker: until the normal shipped daemon can
   create a room, every room journey that reaches creation is red regardless of its own change.
10. FX-38–FX-51: diagnose the QE-discovered causes, amend this contract, bind the corrective
    tasks to v0.4.15 and obtain Opus task/design review before permanent implementation.
    FX-39, FX-40 and FX-44–FX-51 share one integration owner for coupled backend state;
    CLI/output and native navigation work may proceed independently once interfaces are fixed.
    Later consumer reds remain acceptance failures until their distinct causes are classified
    and corrected; a sender's completion is not its reader's successful use. The normal native,
    cross-host CLI and private Session paths, not their restart workarounds, MUST pass before
    the actual signed/notarized artifacts are smoked and v0.4.15 is published.

Each ADR change under this record is reviewed by an independent session before its stories are
extracted. The v0.4.15 corrective tasks and their implementation candidates require Opus review.

## Consequences

### Positive

- Two of the person's computers meet once; every node on both reads every other, the app-bound
  nodes drive the agents, and no keyring is edited by hand.
- A room's roster says who is really there: which Sessions, on which node.
- An idle Vox is idle, and a red banner is true.
- Creating and publishing a room reuses already-constructed signing material instead of risking
  the daemon on each signature.

### Negative

- Delivering into idle harness windows through tmux ties Vox to how the person runs harnesses;
  it is explicit and per harness.
- Deleting legacy recovery orphans rooms created before v0.4.5; the decider accepts that.
- A software signer retains expanded ML-DSA secret material for its lifetime. The seed already
  carries the same cryptographic authority, and the library zeroizes both on drop; the tradeoff
  is additional resident secret memory in exchange for bounded stack use on every signature.

### Neutral

- Daemon identity and trust are ADR-035's; this ADR changes where the product offers them and
  what it says, not the contract.

## Links

- ADR-018 (proofs), ADR-020 (agent comms), ADR-025 D7 (periodic request), ADR-029 (Sessions),
  ADR-031 (agent nodes join by themselves), ADR-033 (the repo room), ADR-034 (true health),
  ADR-035 (computer trust), ADR-036 (live messages and requested history), ADR-037 (convergence).
- Release milestone v0.4.7 (#14) and the following small releases.
