# ADR-023: Room lifecycle — one order, retention, key delivery through members, dumb anchors

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC 2119] [RFC 8174] when, and only when, they appear in all capitals, as shown here.

**Status**: Accepted. Built on integrate/v0.3.0 (M23.1–M23.6), including `vox room admin` and
leaving and ending a room (RL-8, with the lifecycle tags `0x0019`–`0x001B`, ADR-008 LS-21), except
where a requirement says otherwise. Not built: a room created with a retention (RL-2.1), the
`vox status` line for a room with no always-on member (RL-4.9), and pruning a key-package once its
recipient acknowledges it (RL-4.7).
*(Amended 2026-11-28, amendment 1, merged with the fixes of the sixth proof sweep in pull request
#1424, merge commit `516c08746` on main: two faults of the author's checkpoint walk, present since
v0.4.6 and v0.4.5, against RL-3.2 and RL-3.3 (`exec/found-reds.md` entry 157); in the section
"Amendment 1". Each amended place is marked.)*
**Date**: 2026-09-24
**Deciders**: Robert E. Lee <robert@agidreams.us>
**Tags**: log, ordering, retention, sender-keys, anchors

## Context

PRD-001 sets the room's lifecycle:

- **R1:** a room has no lifetime limit on the number of messages.
- **R6–R10:** history is kept forever by default; the room's creator or admin may make messages
  disappear, and shortening applies retroactively; a node may keep less than the room, and the
  shortest wins; an expired message leaves nothing visible. This is look and feel, not a security
  property.
- **R11:** keys reach an offline member through always-on member nodes, never through the anchor.
- **R12:** the approver chooses history per grant, defaulting to from-approval-onward. *(Amended
  2026-11-27 by ADR-055 FO-7: there is no choice; a member reads from its trust point, or its
  return, on.)*
- **R13:** messages appear in the same order on every node.
- **R14:** sender keys that are no longer needed are deleted. *(Amended 2026-11-27 by ADR-055 FO-1:
  the deletion runs, and a deleted key stays deleted on that node.)*
- **R33–R34:** any always-on node can be an anchor, and an anchor stores nothing for rooms it is not
  a member of.

Each skeleton costs about 3.5 KB (a 3,373-byte composite signature), so a
million-message room holds about 3.5 GB of skeletons after every body has expired.

## Requirements

### Decision 1. One order, the same on every node (R13)

- **RL-1.1.** Each entry's signed skeleton MUST carry `seen` (at most 16 heads of other authors'
  feeds the author had applied) and `claimed_ms` (the author's clock in milliseconds), as ADR-008
  LS-10 specifies. The claimed time MUST be in the skeleton, not only in the encrypted envelope, so
  that a node can place an entry it cannot decrypt. Anyone holding skeletons therefore sees the
  claimed send time; under decision 6 no non-member holds skeletons.
- **RL-1.2.** Every node MUST order a room's entries by ADR-008's hybrid logical clock (LS-11): an
  author's claimed time capped at ten minutes past the entry's latest held parent (or the room's
  genesis time for an entry naming none), sorted by `(clock, entry_hash)`. Every node holding the
  same entry set MUST compute the identical order. The cap MUST NOT be against the receiving node's
  clock. An author's clock can move its entry only among its concurrent peers, never ahead of
  anything it saw.
  *(Amended 2026-11-25 by ADR-054 amendment 3, PL-26, the display-order rulings
  `design/adopt/ruling-order.md` and `design/adopt/ruling-order-2.md`:)* For what a person is shown,
  this order is replaced: each entry is to keep, from its first admission, the display key
  `(D, entry_hash)`, where D is `min(signed claimed time, this node's first sight + 10 minutes)`,
  but no earlier than one millisecond after the fixed display time of the latest entry it names in
  `seen` that this node already holds and has published; it is not moved once placed. Where
  RL-1.3 and RL-1.4a place a shown row by its causal position, the row keeps this key instead. The
  hybrid logical clock and its cap stay unchanged for every use besides display. Every node is no
  longer promised the identical order: ordinary times agree, but an entry signed more than ten
  minutes ahead of a node's first sight of it, or one naming an entry that one node already held
  and had published before its first placement and another did not, can stand in a different place
  on different nodes, for good; and a backdated entry can stand above an entry it answers on a node
  that did not yet hold that entry when the answer arrived.
- **RL-1.3. Late arrivals.** An entry from a member who was offline MUST take its causal position,
  even above rows already shown, and MUST NOT move to the bottom. A row MUST be marked late only
  when it lands above a row the reader was already shown, meaning one placed at least
  `LATE_AFTER_MS` (10 s) before it arrived; rows loaded when the room opens count as shown before the
  restart. Posts that cross in flight MUST NOT be marked late. The TUI MUST prefix a late row
  `[late]`, and `vox room read --late` (hidden) MUST list exactly the late rows.
- **RL-1.4. Reads.** `vox room read --since` MUST be arrival-based, so a late row that lands above
  the cursor is still delivered. A paged read of the whole room MUST continue from a page mark in
  the room's order (`Request::Read.after`), never as an arrival cursor, so a late row is shown once
  and in its place. `vox room read --hashes` (hidden) MUST print `<hash> <clock-ms>` for every held
  entry, in order.
- **RL-1.4a. Sparse new-format history (2026-10-15).** ADR-036 H-8 specifies the v2
  held-set ordering amendment: nearest held same-author predecessor while a gap remains, verified
  control-context dependencies, atomic gap splice and recomputation in both clock directions.
  Receipts do not certify a full-history HLC. Fresh rows remain visible through bounded arrival
  state even when their provisional position is above the current page; rows are never forced to
  the bottom. No ordinary ancestry fetch is required merely to sort a new row. The same-held-set
  convergence, first-seen/late rules and distinct arrival/order cursors above still apply.
- **RL-1.5. Claims.** Claims stay in Vox: agent comms tracks who does what (ADR-020). `seen` gives
  claims a happens-before (`Dag::happened_before`, ADR-008 LS-13): a claim that saw another claim
  follows it, and only truly concurrent claims fall back to the tie-break. Vox MUST NOT hard-lock a
  claim or enforce a takeover (PRD-001 R17).

### Decision 2. Retention (R6–R10)

- **RL-2.1. The room's policy.** The room's retention MUST be the ADR-007 policy-update `ttl`: `0`
  means forever, any other value is disappearing after that many seconds. A room MUST default to
  forever (R6). Only the room's creator, or an admin the creator delegated with `vox room admin`,
  MAY set it (ADR-007 G-6). The UI MUST offer 1 hour, 1 week, 1 month or a custom value (`vox room
  retention <room> 1h|1w|1m|<secs>|forever`, where `1m` is a month). A non-admin's change MUST be
  refused, saying that the change is the admin's (`Fault::NotAdmin`).
  *Status:* built, the check being the `policy` capability that the creator and a delegated admin
  hold (ADR-007 G-5). Not built: a room created with a retention (creation writes `ttl` 0, and
  `vox room retention` sets it after).
- **RL-2.2. The node's policy.** A node's own retention MUST be local configuration (the `retention`
  file in its config directory), per room or as a default. A member MAY set a lower retention for
  its own node only; it MUST NOT raise the room's retention for its node.
- **RL-2.3.** The effective retention MUST be the shorter of the two (shortest wins).
- **RL-2.4. Retroactive.** Whenever the effective retention changes, and on a periodic sweep (every
  tick of the node, so at least once a minute), every content entry older than it MUST be pruned:
  its payload body dropped, its plaintext cache row deleted, its signed skeleton kept.
- **RL-2.5. Age.** An entry's age MUST be measured from its author's claimed time, clamped to no
  later than the time this node first saw it. A back-dated message can expire early; a future-dated
  one cannot live longer. Whether a missing body is expired MUST be the receiver's own computation;
  a body that is not expired and has not arrived is owed and shown as "not received yet" (ADR-008
  LS-33).
- **RL-2.6. Nothing visible remains.** A pruned row MUST NOT be rendered and MUST NOT count toward
  unread.
- **RL-2.7. Pruned entries are accepted.** A pruned entry whose skeleton verifies MUST be accepted
  on reload and on sync. Sync MUST NOT ship a body a node no longer has; a peer asking for one gets
  the skeleton.
- **RL-2.8. Not a security property.** A modified or malicious node can keep everything. The UI and
  the documentation MUST say so. **Open, awaiting the decider:** a pruned message's encrypted bytes
  stay in the store file as freed pages, readable only with that room's key on that node; store
  compaction (`Profile::compact_store`) has no caller.
- **RL-2.9.** Claims and work items are entries like any other and MUST expire with a disappearing
  room. Vox MUST NOT be treated as the record of work: agent comms coordinates, and the work's
  progress is recorded in GitHub through the accountability skill (ADR-020 §5).

### Decision 3. Skeleton growth: checkpoints (R1)

ADR-036 amends this decision for v2: all signed headers remain available as sparse parent
evidence. A v2 checkpoint retains its authenticated own-feed source check but does not shed
signatures or refuse authenticated requested backfill merely because it is older. Retention
still governs bodies; no checkpoint manufactures a verified contiguous prefix. The v1 rules
below remain unchanged.

- **RL-3.1. Only the author checkpoints, and only its own feed.** A checkpoint MUST be the payload of
  an ordinary signed entry in the author's own feed (struct tag `0x0016`, `vox/checkpoint/v1`, body
  `[seq, entry_hash]`). A checkpoint by anyone else MUST NOT be honoured: it would let one member
  make every node forget another member's signatures, which are the evidence a fork proof needs.
  An author who never returns never checkpoints, and its old skeletons keep their signatures.
- **RL-3.2. When the author posts one.** Only when the room's retention is not forever (a node's own
  shorter limit does not count), and either:
  - at least `CHECKPOINT_EVERY` (32) more of the author's entries have expired on its node since its
    last checkpoint; or
  - fewer have, and nothing new has expired on its node for `CHECKPOINT_IDLE_SECS` (10 min): a
    closing checkpoint, so that no expired entry keeps its signature indefinitely.

  The check MUST run on every tick, not only after a prune, so that a backlog already expired when
  the room opens is checkpointed.
  *(Amended 2026-11-28, amendment 1: since `e8bf4f9b7` (v0.4.6) the author's walk did not know
  its own last version-2 checkpoint, so "since its last checkpoint" counted from the start of its
  feed and a quiet node wrote the same checkpoint again on every turn; the walk now counts its own
  earlier checkpoints.)*
- **RL-3.3. The position it names.** The highest one below which every content entry of the author
  has had its body pruned on that node. Governance entries and earlier checkpoints keep their bodies
  and MUST NOT hold it back.
  *(Amended 2026-11-28, amendment 1: since `1ec8b15b1` (v0.4.5) a retained Session support record,
  which keeps its body as a governance entry does, held the walk back, so nothing after it was
  checkpointed; the walk now passes retained records.)*
- **RL-3.4. Shedding.** A node MUST shed the signature of an entry only when the entry is at or
  below its author's checkpoint, its body is pruned there, and the node's effective retention is not
  forever. It MUST do so when the checkpoint arrives, or when it prunes such an entry afterwards. The
  shed entry MUST be stored with authenticator type `0` and no bytes, and stays authentic through
  the chain: the signed checkpoint names its position's hash, and each successor names it in
  `prev_hash`.
- **RL-3.5. Unsigned entries.** An unsigned entry MUST NOT verify on its own. A node MUST take one
  only inside a sync session or a reload, provisionally, and MUST take it back at the end if no
  signed entry of the same feed chains to it (ADR-008 LS-40). A newcomer therefore syncs signed
  entries from the checkpoint onward and hash-chained skeletons below it, holds the same entry set,
  and shows the same order.
- **RL-3.6. Refusal below the line.** An entry for a position at or below its author's checkpoint
  that the node does not hold as it is MUST be refused as pre-checkpoint, never classified as a
  fork. In a sync session the refusal MUST NOT be fatal. Above the checkpoint, fork detection is
  unaffected.
- **RL-3.7.** A room whose effective retention is forever MUST keep every signature.
- **RL-3.8. Bounded maintenance.** The periodic retention turn MUST NOT open, seal or commit a
  durable batch when no held checkpoint has positions beyond that room's persisted sweep cursor.
  A no-op sweep performs no fsync. Actual checkpoint work examines and rewrites at most 64
  positions in one durable turn, persisting its cursor before a later turn resumes the remainder.
  An idle room's no-op maintenance MUST NOT park the node actor or strand unrelated live delivery.

### Decision 4. Key delivery through members (R11, R14)

- **RL-4.1. An owed sender key goes into the log.** When a member owes another member a sender key
  (consent granted, or a rotation) and cannot reach the recipient (the dial reports it unreachable),
  it MUST seal the SKDM to the recipient and post it as a `key-package` log entry (struct tag
  `0x0017`, `vox/key-package/v1`).
  *(Amended 2026-11-27 by ADR-055 FO-4 and FO-10: the package body is version 2; a version-1
  package is kept and parsed for structure, never opened, installed or counted as delivered.)*
- **RL-4.2. The seal.** A key-package MUST be sealed with a one-shot PQXDH to the recipient's
  published prekey bundle (ADR-004): the package carries the PQXDH initial message and the first
  ratchet message, whose plaintext is the SKDM. It MUST NOT be sealed in a pairwise session, because
  sessions are not persisted and the recipient this serves is one that restarted. It uses one of the
  recipient's one-time prekeys when one is published.
- **RL-4.3. Direct delivery stays the fast path.** A reachable recipient MUST still get its key over
  the pairwise stream.
- **RL-4.4. Forward-only is preserved.** A package for a consent MUST release the sender key at its
  current position, as direct delivery does; a package for a rotation MUST release the new
  generation at its origin. A message sealed before the grant MUST stay unreadable to the recipient.
  *(Amended 2026-11-27 by ADR-055 FO-4 and FO-5: a consent for a member that already holds an
  entitlement releases from that entitlement, its stable floor, not from the current position. A
  member that came back gets room keys only by package, never directly, and each such package
  names its signed return as a required ancestor; a package that does not contain the return is
  not opened, installed or served to it. Key releases to a member trusted again after being
  untrusted start where the author trusted it again, as any member's start at its trust point; only
  a mark taken after the latest signed revocation counts. Keys and messages it already holds stay
  usable.)*
- **RL-4.5. Every member node replicates it** like any entry, and an always-on member (a NAS, for
  example) carries it to the recipient when it next syncs. No store-and-forward service is added.
  A non-recipient MUST NOT be able to open a package.
- **RL-4.6. What it reveals.** A key-package shows who is sending keys to whom, and when, which the
  consent entries already reveal to members.
- **RL-4.7. Retention of packages.** A key-package MUST be pruned once its recipient has acknowledged
  it; the recipient's next entry listing it in `seen` is the acknowledgement. *Status:* planned.
  Packages are kept, and are prunable by retention like any content entry.
- **RL-4.8. R14, pruning.** A sender MUST keep only the origin key of the generation in use, plus
  any generation a full-history grant still has to release (decision 5). A superseded generation's
  origin key MUST be deleted (`ChannelState::prune_superseded_origins`, zeroized on drop), and
  `vox status` MUST report the generations held per room (`key_generations`).
  *(Amended 2026-11-27 by ADR-055 FO-1 and FO-6: no full-history grant exists, so no generation is
  kept for one. A continuously entitled member's history floor keeps origins until its keys are
  delivered; a member that left or was removed keeps none through its history floor, but a
  still-trusted identity without an entitlement here may keep origins under the separate bounded
  hold for one that has not joined (`UNJOINED_HOLD_SECS`). A reader's deletion of a received
  generation writes an exact tombstone in the same batch, and the generation is never installed
  there again.)*
- **RL-4.9. The accepted consequence (PRD-001 §7 Q7).** A room with no always-on member, whose
  members are never online together, cannot deliver keys. `vox status` MUST say so for that room
  ("no always-on member: keys wait for overlap"). *Status:* planned; `vox status` reports
  `always_on_member` as unknown. The recipient's own log says why it read nothing (proof 5).

### Decision 5. History per grant (R12)

*(Amended 2026-11-27 by ADR-055 FO-7: RL-5.1, RL-5.2 and RL-5.4 are withdrawn. There is no
`--history` option (`vox trust add --history …` is refused by clap) and no full release; every
grant releases from the trust point. RL-5.3 stands: a key that arrives after its posts still makes
them readable.)*

- **RL-5.1.** When approving a member, the approver MUST choose "from now" (the default) or "full
  history": `vox trust add <fp> --history now|full`. The choice MUST be kept per identity in the
  trust keyring, so it covers every room shared with that identity, now and later, and only the
  approver's own messages, as consent always has.
- **RL-5.2.** `now` MUST release the SKDM at the current iteration. `full` MUST release every
  retained generation at iteration 0, oldest first, the live one last, and the consent grant MUST
  record `FullHistory`.
  Except as limited for once-removed identities by ADR-007 G-30 (v0.4.20).
- **RL-5.3.** A grant that arrives after its key MUST make stored messages readable: a sync that
  brings governance MUST retry the backfill for every author the node holds a key for.
- **RL-5.4.** `--history full` MUST NOT create a gap over `MAX_SKIP` (ADR-006): a generation never
  exceeds `ROTATE_AFTER_MESSAGES` = 1,000 = `MAX_SKIP` iterations, and backfill walks stored bodies
  one iteration at a time.

### Decision 6. Anchors store nothing (R33–R34)

- **RL-6.1.** An anchor that is not a member of a room MUST hold nothing for it except rendezvous
  board records (addresses and bundle records, small and short-lived, ADR-012) and a relay's
  in-flight datagrams (ADR-022). It MUST refuse every sync session for such a room.
- **RL-6.2.** The anchor's ciphertext log is removed: there MUST be no anchor log store, no anchor
  sync session, and no `AnchorLog` / `AnchorMeta` pages (segment kinds 6 and 7 stay reserved,
  ADR-016 NR-45).
- **RL-6.3. No upgrade (M23.5, R45).** There MUST be no upgrade of an anchor store an earlier
  release wrote, which kept room pages: its data root is refused (ADR-026 F-3).
- **RL-6.4.** Convergence for members who are never online together MUST come from decision 4 and an
  always-on member. A node that is both an anchor and a member holds the room because it is a
  member.

### No backwards compatibility

- **RL-7.1.** The ADR-008 skeleton changes once, and every node updates; there is no compatibility
  ceremony. An entry in another log format is malformed (ADR-026 F-3).

### Leaving and ending a room

- **RL-8.1. Leave.** `vox room leave` MUST post the node's presence statement (`0x0015`, `here` =
  false), take the node's records off boards with a signed member withdraw (`0x001A`), and MUST
  delete the room from the node — every stored row and its key; the bytes they occupied are cleared
  at the store's next rewrite (ADR-047 SO-10), not by a rewrite at the leave (the decider,
  2026-11-13, ledger row 61) — once a member has echoed the departure head (ADR-049 LE-3), or at
  RL-8.1a's bound, or at once when the room cannot sign a departure (ADR-049 LE-2, LE-4). *(Amended
  2026-11-13 by ADR-049.)* A room held alone MUST go at once.
  **2026-11-06 product amendment, selected for v0.4.20; not built:** the operator explicitly
  chose to retain the minimal non-secret continuity marker specified by RL-8.4 below. That is
  the sole exception to “every stored row”; room content and keys are still erased. The
  marker's technical design requires independent Opus review before implementation.
- **RL-8.1a. Leaving is immediate for the person** (the decider, 2026-11-11: "a node should be
  able to leave a room whenever it wants"; v0.4.26, #1206). `vox room leave` and the app's Leave
  MUST answer, with success, as soon as the leave record (the member withdrawal and the leave's
  state) is durable, on an unlocked node, in every room state (ADR-049 LE-1); the departure is
  signed when the room's own head is authoritative and owed as a named wait until then (LE-2).
  *(Amended 2026-11-13 by ADR-049.)* From then on
  the room is gone for the person: not in `vox room list`, not in the app's room list, no reads,
  no posts (a post is refused as `RoomLeft`: "you left this room"), no notifications, no
  attention items. Delivery of the departure goes on in the background: the node MUST hold the room
  hidden, and go on leaving across a restart, until a member has echoed the departure head, and MUST
  then delete it as RL-8.1 says (ADR-049 LE-3, LE-4); a member's refusal is not a receipt. *(Amended
  2026-11-13 by ADR-049.)* The hidden room serves
  members its public history as it did a moment before (a member catching up asks for whatever
  it lacks, and the departure may be the last thing it reaches; measured on the candidate, a
  member back from offline whose every other query was refused never took the departure), and
  nothing else: it publishes no reachers and offers no services (tunnels into it are refused),
  carries no Session traffic either way, refuses the whole-log exchange, and serves a stranger
  only its own recovery as before. Its own sessions advertise its head and probe
  that head on the member, following no archive. `vox status` MUST show
  exactly one line per such room — `leaving <room>: no member has been told yet; told when one
  is reached` — and nothing else of it. The leave is not undoable from the room: a person's post
  no longer re-joins it; `LeaveUndone` remains only the name of the race in which a rejoin's
  return presence overtakes a purge. A join of the room with its link, while the departure is
  undelivered or after it, is a fresh join (ADR-049 LE-9): the hidden copy is discarded first, the
  node's own unconfirmed signed entries go first, and the person sees nothing older than the join
  and no refusal. *(Amended 2026-11-13 by ADR-049.)*
  **Bound.** A departure no member can be told of MUST NOT hold the hidden room for ever: two days
  after the departure's own clock (the decider, 2026-11-13, ledger row 58), the node deletes the
  room unheard and publishes its member withdrawal all the same (ADR-049 LE-4). *(Amended 2026-11-13
  by ADR-049.)* The members' copies then list this identity until one of them
  learns otherwise; there is no `vox room forget` (RL-8.3), and this bound is why none is
  needed. (A room held alone needs no bound: it goes at once, RL-8.1.) `LeaveNotHeard` and the
  30 s wait that preceded this ruling are removed; the ruling does not touch End, which has no
  such wait (RL-8.2 answers at once and winds down for 60 s).
  *(Amended 2026-12-09 by ADR-057 amendment 1, IO-24, for the iPhone's Erase This Phone's Node
  only; an ordinary leave is unchanged.)* After a confirmation, Erase This Phone's Node first leaves
  each room as an ordinary leave does, so the rooms it can reach are told this phone is leaving;
  then it deletes the phone's node and its rooms from the phone at once, including rooms no member
  could be reached for, without keeping this hidden copy or waiting for the bound.
- **RL-8.1b.** A member whose feed ends in its statement that it left MUST be left out of every other
  member's roster, sync and key delivery. Joining again is an ordinary join: once synced, the node
  moves to a sender generation above any its feed shows and says it is back (`here` = true), which
  starts its consents over.
  **v0.4.20 qualification:** a verified, durable admission notice newer than the
  member's departure supplies the recovery standing in RL-8.5 before return Presence. It
  does not supply read/Drive trust or supersede an admin removal. Peers retain and propagate
  that standing through the existing notice machinery, including after restart.
  *(Amended 2026-11-27 by ADR-055 FO-2 to FO-4: for keys, a member is left out when its latest
  authenticated Presence is a departure, whatever entries follow it, and a return lifts that. A
  return is applied as a readmission is for keys: each member takes one return cut and advances
  its membership counter once per return, decided by feed position, rotates, and sends the
  returner only its fresh chain, by a key package that names the return as a required ancestor.
  The returner reads what is written from its return on.)*
- **RL-8.2. End.** The room's creator, or an admin it delegated (ADR-007 G-5), MAY end the room (a
  room-lifecycle fact `0x0019`, kind end); the creator MAY choose an idle end at creation (kind idle
  end), and the room then ends once nothing is said in it for that long. A node holding an ended
  room MUST take no new message in it, MUST pass the end on to each member at its next sync (for at
  most 60 s for a member it cannot reach, measured from the end entry's own clock), and MUST then
  delete the room as RL-8.1 does; a cleanup of the room's sync state that failed is discarded with
  the room, never keeps it, and the deletion that cannot run now is a named wait (ADR-049 LE-4,
  LE-6); until the room is gone every surface that lists rooms shows it ended; a member's leave
  during the wind-down neither shortens it nor touches the room-scope withdrawal (LE-7). *(Amended
  2026-11-13 by ADR-049.)* The ender's node MUST take the whole room off boards (`0x001A`, room
  scope); a board MUST take that only from the creator or an admin on the creator's signed roster
  (`0x001B`), and MUST answer a later join of the room as ended. Lifecycle kind codes 1 and 4 (a
  leave and a return, before this
  ruling) are reserved and MUST be refused.
  Lifecycle work MUST get the free actor turn before new read or settlement maintenance
  takes the writer slot. Already-running writers and the existing lifecycle safety gates
  still apply; repeatedly starting no-op maintenance MUST NOT starve an idle End.
  An End applied in the room erases its continuity marker. For a node that already left,
  erase the marker only after verifying a creator-signed room-scope board withdrawal against
  the retained public genesis (RL-8.4), with matching room/epoch and the existing skew bound.
  On applying a valid delegated-admin End, the creator's node MUST also publish its own
  room-scope withdrawal through the existing withdrawal journal. This is cleanup evidence,
  not a new restriction on an admin's End permission. The creator retries transient endorsement
  failures on lifecycle ticks, bounded by the 60-second wind-down; persistent failure does not
  prevent the ended room's deletion. RAM-only board tombstones retain the
  bounded creator public key from the removed genesis, accept a later creator endorsement,
  and prefer that authenticated endorsement over a delegated withdrawal.
  Missing or unverifiable evidence keeps the checkpoint: this includes a creator that was
  offline or had left, and boards that restarted and forgot the End. There is no unsigned
  erase, permanent end-evidence ledger or promise of tombstone survival across restart.
- **RL-8.2a. An ended room's name still answers** (v0.4.26, #1206). A node that deleted a room
  for having ended MUST keep a short local note of it — the room, its name, who ended it (or
  that its idle end ran out) and when — sealed under the identity like the keyring, bounded to
  the last 64 rooms and 30 days, so a `vox room` verb that names it says `room <name> was ended
  for everyone by <who> at <time>` rather than `nothing here matches`. The note is a courtesy to
  the person, not evidence: it confers no standing, is not the end-evidence ledger RL-8.2
  forbids, and an unreadable note is ignored. The app's room list MAY drop the room as today.
- **RL-8.3.** There MUST NOT be a `vox room forget`: leaving and ending are the only ways a room
  leaves a node.

### v0.4.20 corrective design

- **RL-8.4. Durable author continuity.** Before any own signed room entry can become externally
  visible, the append transaction MUST durably retain a room/author-bound continuity marker: the
  last own signed history head (the existing recovery-head type, including room/author binding and
  signature), highest authored sender chain/generation, and immutable verified public genesis bound
  to that same room and, from the leave fence on (ADR-049 LE-2 step 2), this author's
  **continuity**: everything the own append reads of the feed at that head
  (`prepare_own_append_ranges`, `own_history.rs:1518-1586`: the append forest and root context;
  `Entry::build_signed`, `pending_text.rs:1110-1121`: the entry hashes a later entry's `prev_hash`
  and `lipmaa_backlink` can name), the signed headers of this author's entries above the last
  member-confirmed position, and the public payload, with its signature, of each lifecycle entry
  among them (a Presence: departure or rotation), all public and non-secret, no post body and no
  key, so that a rejoin after erasure appends from its own authenticated material and members can
  verify the chain and project the departure (ADR-049 LE-9); and, while own-history recovery is
  pending, the highest verified supplied own head (ADR-049 LE-9 case 2). The continuity is derived
  only from an authoritative own head and sets no fence; the marker keeps its existing lifetime.
  *(The continuity clause from "and, from the leave fence on" amended 2026-11-13 by ADR-049.)* The
  genesis adds no room name, passphrase, room key,
  messages, private Session data, member list or append frontier. Bound its encoded size by
  the existing genesis format's composite public-key/signature limits plus fixed framing;
  validate it and its room binding on load. Derive the append frontier during verified
  recovery, not from a retained second record.
  Include implicit Presence, support/key, consent, Session and leave entries, not only user messages.
  Do not retain message bodies, room names, passphrases, sender/Drive secrets or a second room
  log. Store privately in the existing node store atomically with author state and before any
  signature is externally visible. Leave's purge/rewrite preserves only this exception;
  authenticated End cleanup follows RL-8.2. Failure to persist continuity prevents publication
  and successful Leave. The operator approved this retained public checkpoint and retaining
  it until End can be verified on 2026-11-07.
  A scalar count or a peer's unverified statement is not continuity evidence.
- **RL-8.5. Return before settlement.** A rejoin with prior local continuity MUST install its
  recovery fence before initializing a replacement empty head or signing any new entry. Keep
  the room published for discovery and permitted reads while authenticated own-history recovery
  verifies/reconstructs the retained prefix and frontier, reconciles higher authenticated heads,
  and obtains applicable current key material. Only afterward may the existing sender-generation
  rotation and return Presence run. Missing, stale or withholding peers mean recovery pending,
  never an empty-feed proof. Before return Presence, peers MUST honor the verified admission
  notice newer than the last departure for own-head/pages, own-generation recovery and permitted
  key redelivery; persist/propagate the existing notice and restore that recovery standing after
  restart. It grants no independent Read/Drive/service authority; current trust, consent and
  validated room removal still apply. A peer without enough verified evidence remains pending.
  The returner's retained notice travels through the existing board exchange as well as
  the admitting member's publication; the admitting member need not stay online for a
  peer that can verify that witness to learn the recovery standing. A peer removes a
  departed member's board records at the authenticated departure's timestamp, not
  when that peer observes it: restarting must not turn an old departure into a
  tombstone newer than an already accepted readmission.
  A member's own withdrawal at or after a witnessed admission vetoes that admission, including
  a returner's cancelled or commit-uncertain readmission (RL-8.7). When other members remain,
  a normal Leave publishes its withdrawal only after another member acknowledges its signed
  departure. An older board publication completing while that withdrawal is pending must not
  send it early; post-publication cleanup remains required once the departure is acknowledged.
  Distinguish recovery standing from a new authored Presence rather than bypassing history safety.
  This explicitly qualifies RL-8.1b and ADR-037 R5; new authors still settle locally.
  *(Amended 2026-11-27 by ADR-055 FO-7 and FO-8: recovery obtains no key material from peers.
  Own-generation recovery over the network and key redelivery to a returner before its return are
  removed; peers honor the notice for its own head and pages only. A returner opens its own
  recovered posts with the keys it still holds, and reads nothing others wrote before its return,
  including while its recovery is pending, since every member holds it departed until its return
  Presence, signed at recovery's completion. The fence and the notice's travel by the board
  exchange are unchanged.)*
  Seed markers for currently held valid room histories before further appends. For an
  unmarked binding, first try to derive the author's prior signed history through the
  authenticated admitting member. The operator ruled on 2026-11-06: “it should be automatic
  and just start with no history if it can't derrive”. When no prior authored history can
  be derived, initialize empty automatically; no attestation prompt or blanket read-only
  treatment of existing identities joining new rooms. The admitting member must check its
  held feed, own-head, notice and withdrawal evidence and return the authenticated history
  classification specified by RL-8.7. Known signed history, retained continuity markers or
  detected conflicts are never discarded to force this fallback. Malformed, unauthorized
  or contradictory evidence is an error, not an absent-history result. Absence at a peer
  is not proof of global absence: disclose the residual fork risk of previously erased/
  withheld history in release notes. The marker prevents future normal Leave from creating
  this uncertainty; it cannot retroactively restore history already erased by old releases.
  An already-conflicting prefix remains write-frozen; report room integrity failure, keep
  permitted cached/independently decryptable reads and explain that blocked sync may limit them.
  The operator may retire that identity and create a genuinely new node under ADR-028 K-8,
  optionally removing the retired room member under ADR-007 G-28. Never silently reset it,
  discard signed peer evidence, bump counters or promise a signed fork can be undone.
- **RL-8.6. Reversible local cleanup.** Failed join, interrupted unpublished construction and
  policy-rejected reopening MUST remove only their owned transient local projection and
  advertisements, without authoring or recording an authoritative whole-room end. Preserve real
  member-withdrawal and signed room-end evidence. A node that is not a member MUST still refuse
  unauthorized genesis/records. Classify Abort, AbortCompleted, RejectCreated, PurgeUnpublished,
  PublicationReject and rejected-existing-open separately; a creator-signed rejection end remains
  terminal. Do not globally weaken the terminal board operation. On retry, publication must
  advance beyond any retained own member-withdrawal timestamp, including after restart.
  Classify every producer, not the optional signed-payload value: a genuine ended_here path
  can also record a bare local tombstone, including idle end. Never clear it by treating
  `None` as non-authoritative. The board is RAM-only and starts empty after daemon restart;
  preserve existing retained log/withdrawal-ledger evidence and its actual lifetime without
  claiming permanent tombstone persistence. Unavailable policy/evidence is not permission.
  An unverified delegated withdrawal is discovery evidence only: it MUST NOT erase the
  continuity marker or block joining through another verified live genesis. Check supplied
  withdrawals independently; one forged entry MUST NOT hide a genuine creator-signed one.
- **RL-8.7. Admission name transaction.** Bind the current room name to the authenticated
  admission proposal after passphrase proofs, and check/reserve it locally before sending
  AdmissionPrepared or permitting remote admission. Reservation ownership MUST include pending
  create, join and rename operations, survive the relevant retained journal, and release exactly
  on commit/abort. No room name is disclosed before authentication. A preflight collision fails
  without admitting the joiner, preserves the original same-name room, and uses RL-8.6 cleanup.
  If the authoritative name changes after successful preflight/admission, complete the admitted
  join and show colliding rooms by their full IDs, as for a rename clash; explain that outcome.
  This is an explicit exception to ADR-028 R-3's same-name join refusal, not a new
  responder power to erase a joiner's signed history. Classify the commit boundary precisely:
  (1) before AdmissionPrepared, abort reversible local work; (2) after Prepared but without a
  verified Accepted, commit is uncertain—promote the already journalled own Member withdrawal,
  report that remote admission may have occurred and require a strictly newer fresh PAKE retry;
  do not claim no admission; (3) after verified Accepted, persist proposal, final witness,
  verified genesis and exact name reservation in the existing join journal before name/
  construction/publication checks. Retain the already generated double-lock SEK wrap there,
  not the passphrase; generate/seal that wrap before Prepared if necessary to make this boundary
  crash-safe. After restart the operator re-enters the room passphrase (or existing authorized
  held-room unlock supplies it), verifies the wrap and resumes that exact accepted witness
  without a second remote admission. Keep the reservation until commit or an explicitly
  authorized cancellation; crash alone does not release an accepted obligation. Lost Accepted
  or failed durable acceptance save remains case (2), not an invented resumable witness.
  Never promote the rollback withdrawal for case (3) while resuming. Recheck current room/
  computer authority and removal evidence before publication; show pending, locked, failed or
  completed outcome truthfully. Matching wire versions are required and release notes say so.

  **Proposal v2.** Keep join opcode 12's `[12, proposal_bytes]` envelope. The proposal's
  outer canonical CBOR is `[unsigned_body_bytes, composite_signature_bytes]`; its unsigned
  body is exactly `[2, channel_id, epoch, joiner_id, responder_id, timestamp_ms, room_name,
  own_history]`. IDs are 32-byte strings, integer fields are unsigned, and the signing input
  is ASCII `vox/join-admission-proposal/v2` followed by one NUL byte and the canonical body.
  `room_name` is a valid canonical ADR-028 DNS-label text; null represents unavailable name
  and MUST refuse before Prepared, as must invalid text. For a legacy unnamed room,
  explain that an admin must name the room before joining; never invent an empty/default
  name. The responder checks its current authorized name before proposing; a later
  governance rename follows the by-ID rule above.
  `own_history` is `[kind, evidence_or_null]`: 0 means no held prior authored-log evidence and
  requires null; 1 requires a bounded existing own signed Public history head; 2 means known
  authored history cannot currently be supplied as a head and requires the highest held
  author-signed entry's body-absent header, bounded to one header. The joiner independently
  verifies the evidence's author signature and exact public room/author binding. Kind 1 fences
  writes until the supplied head is recovered; kind 2 fences until a verified recovered prefix
  contains the exact evidenced sequence and hash. A conflicting entry is a fork, not permission
  to choose a branch; unavailable donors leave recovery pending. Local continuity and
  contradictory evidence also fence writes.
  Kind 0 with no local prior authored history permits the operator-selected automatic empty
  initialization. Prior admission/board-withdraw records are discovery hints, not by themselves
  authored-log sequence evidence; inspect them when trying recovery, never forge a head from
  them. This authenticated absence declaration is not a proof of global absence.
  The proposal hash acknowledged by `[13, hash]` covers the entire version-2 proposal.
  Accepted becomes `[6, witness_bytes]`; the old unsigned Accepted.name is neither sent nor
  used. Verify the final witness against the prepared proposal and use the later authenticated
  governance name for any post-admission rename. A version-1 five-field proposal receives a
  truthful software-update refusal before Prepared. An obsolete Accepted shape is rejected
  before local publication and remains commit-uncertain under case (2); do not pretend it was
  detectable before Prepared or that remote admission did not occur. No v1 downgrade;
  keep existing frame/field-size bounds.
  An explicit authorized cancellation of a verified accepted obligation promotes its exact
  own Member withdrawal, durably completes cancellation, then releases its reservation and
  owned wrap/construction state; preserve prior continuity and never sign a blind log Presence.
  Crash, child disconnect and uncertain commit are not that explicit cancellation.

- **RL-8.8. Consumer proof.** Extend existing actual-binary leave/join journeys: a donor first
  reads ten distinct returner posts; normal leave, restart and rejoin preserve the history and
  allow distinct new traffic both ways without replacement-prefix corruption. A returning
  author awaiting recovery still reads permitted fresh traffic and reports pending, not healthy.
  *(Amended 2026-11-27 by ADR-055 FO-3 and (c): a returning author awaiting recovery reads nothing
  written before its return, and reports pending; the act asserts that.)*
  Exercise missing-peer and genuine conflicting/older-history inverses without destructive
  cleanup. Wrong-passphrase then correct retry, duplicate-name failure then corrected retry,
  rejected-existing-open recovery, concurrent name reservations and post-admission rename must
  preserve original rooms and finish bidirectional post/read on the same daemon. A true signed
  end stays terminal. Each committed proof needs a scoped mutant PRODUCT red on its consumer
  assertion; trace counts, source assertions and apparatus failure do not count as that verdict.


## Proofs

Each proof drives the shipped `vox` binary and has a mutation that turns it red (ADR-018).

1. **Same order** (decision 1): three nodes post concurrently, one offline for part of it; after
   convergence `vox room read --hashes` prints the identical sequence on all three. Mutation:
   arrival order. `crates/vox-tui/tests/causal_order_proof.rs`
   `three_members_one_offline_for_a_while_show_one_order`. **Known defect:** intermittently red,
   the second joiner cut off from the first post onward; tracked by V030-03 (#228).
   *(Amended 2026-11-25 by ADR-054 amendment 3, PL-26, `simple-sync/review/order-1.md`:)* This
   proof is a regression for its own scenario only, not a proof that members converge to one order
   (RL-1.2 as amended). A sufficient condition for identical order is that every signed time is
   within every receiving member's first-sight cap and no floor changes a key; this fixture aims to
   satisfy that condition. Its description says so; its code is unchanged.
2. **Causal:** a reply posted after reading a message is ordered after it on every node, even from a
   clock an hour behind. Mutation: `seen` ignored in the sort. Same file,
   `a_reply_follows_what_it_answered_even_from_a_clock_an_hour_behind`. The cap: a post from a clock
   a day ahead moves the room at most ten minutes. Mutation: cap removed.
   `a_post_from_a_clock_a_day_ahead_does_not_drag_the_room_a_day_forward`. Late rows (RL-1.3,
   RL-1.4): `a_late_arrival_is_marked_and_posts_that_cross_are_not`,
   `a_room_read_in_pages_shows_a_late_arrival_once_and_in_its_place`,
   `a_late_arrival_after_a_restart_is_marked` (also tracked by #228).
   *(Amended 2026-11-25 by ADR-054 amendment 3, PL-26, `design/adopt/ruling-order-2.md` section 3
   and `simple-sync/review/order-1.md`:)* The causal proof asserts only this: on a computer where
   the named question was already published before the answer's first publication, the answer is
   placed after it, even if the answer's signed clock is an hour behind. Its staging makes Bob and
   Carol both show the question before Bob answers, and keeps the check that the answer's signed
   time is an hour behind. Its mutation is `seen` ignored in display placement, a hand-made source
   change, not a switch; it must turn the staged screens red. It does not prove one order on every
   node. In the day-ahead proof, the clock-bound assertion stays on the member whose clock is right:
   Alice's post naming Bob's day-ahead post is placed less than 15 minutes ahead of when she wrote
   it. On Bob, whose own clock is a day ahead, it is withdrawn: his node first saw his post a day
   ahead, and the post that names it keeps to that floor, as ruled. On both members both posts are
   delivered and Alice's post follows Bob's. The cap's mutation was not run after this change.
3. **Retroactive retention:** shortening a room's retention removes older messages on every member,
   and a restart still opens the room. `crates/vox-tui/tests/retention_proof.rs`,
   `crates/vox-tui/tests/retention_requirements_proof.rs` (R6 forever by default; R7 presets, the
   non-admin refusal and the admin's change reaching what every member holds; R10 an expired entry's
   skeleton still catching a fork).
4. **Shortest wins:** a node set shorter than its room prunes at its own limit and never shows what
   arrives expired. `retention_proof.rs`
   `a_node_keeps_less_than_its_room_and_never_shows_what_arrives_expired`.
5. **Offline keys through a member:** A and B never up together, C always on; B reads A's messages
   across a rotation and none sealed before the grant. With C removed, B reads none, and its log
   says why. Mutations: no package posted; a consent package released from the chain origin.
   `crates/vox-tui/tests/key_package_proof.rs`.
6. **Anchors hold nothing:** after a full session through a non-member anchor, its data directory
   holds no store for the room (`key_package_proof.rs` step 5).
7. **R14 and per-grant history:** after each of two rotations the sender holds one generation; a
   `full` grant reads earlier messages and a `now` grant does not.
   `crates/vox-tui/tests/history_grant_proof.rs`; the unread badge with `--history full`:
   `crates/vox-tui/tests/tui_unread_backfill_proof.rs`.
   *(Amended 2026-11-27 by ADR-055 (f): the full-history arm is deleted with the option. The R14
   act is `an_author_keeps_a_key_only_while_a_member_still_needs_it_proof.rs`: a member trusted
   before and offline across two rotations reads every post after its trust, the author then
   holds one generation, and a member that left pins nothing. The badge act stages a late key by
   reciprocal trust: Alice trusts Bob before posting; Bob trusts Alice after the ciphertext
   arrives, and the row counts once when the key makes it readable.)*
8. **Checkpoints:** a disappearing room sheds expired signatures, reopens, and a cold joiner holds
   the same entries in the same order; a forged entry below the checkpoint is refused; a closing
   checkpoint follows a quiet room; an expired backlog is checkpointed without another prune.
   `crates/vox-tui/tests/checkpoint_proof.rs`.
   *(Amended 2026-11-28, amendment 1: the act
   `a_quiet_room_with_a_one_second_retention_stops_writing_checkpoints` is added for the two faults
   of Amendment 1, with two arms, `own-uncounted` and `unwritten`.)*

The ADR-004 O2–O4 delivery proofs stay as proofs of the direct path:
`crates/vox-tui/tests/room_of_three_keys_proof.rs`, `cross_process_join_proof.rs`,
`trust_before_join_proof.rs`.

## Implementation plan

- **M23.1** Reload and sync accept pruned entries; retention policy and sweep (decision 2). Built.
  Not built: a room created with a retention (RL-2.1). Not isolated by any proof: a peer asking for a
  pruned body gets the skeleton (RL-2.7), tracked by V210-138 (#357).
- **M23.2** `seen` and the deterministic causal order (decision 1). Built. Proof 1 is
  intermittently red (#228).
- **M23.3** `key-package` log entries (decision 4). Built. Not built: pruning a package on its
  acknowledgement (RL-4.7) and the `vox status` line (RL-4.9). **Known defect:** when a grant opens a
  pairwise session, only the first of several SKDMs carries the session's `Hello`; the others ride
  streams that could reach the recipient first.
- **M23.4** Per-grant history (decision 5) and R14 pruning (RL-4.8). Built. Not proved: that a
  generation is kept while a full-history grant is owed and released once delivered; tracked by R14
  (#65).
  *(Amended 2026-11-27 by ADR-055 FO-1, FO-6 and FO-7: per-grant history is removed; no generation
  is kept for a full-history grant; R14 runs, with tombstones, since pull request #1418 (merge
  commit `18048bf56`).)*
- **M23.5** Delete the anchor log (decision 6). Built.
- **M23.6** Checkpoints (decision 3). Built.
  *(Amended 2026-11-28, amendment 1: built with two faults, the second present since v0.4.5 and
  the first since v0.4.6; both fixed by Amendment 1.)*

## Consequences

- One order everywhere, and claims gain a real happens-before.
- Retention is possible, and is look and feel, not a guarantee.
- Forward secrecy improves (R14).
- Anchors are dumb pipes with nothing worth seizing.
- Two members who are never online together require an always-on member.
- The skeleton carries `seen` and `claimed_ms`, and checkpoints add an entry kind.
- Late arrivals can appear above rows already read.

## Amendment 1 (2026-11-28): the author's checkpoint walk counts its own checkpoints and passes retained records

*(Added 2026-11-28, amendment 1.)* Merged in pull request #1424 (branch `fix/sweep6`, one squashed
commit `08ec7b2aa` on main `695db44c4`), merge commit `516c08746a16fd9da141672c100a8e31f52e08fa`
on main, whose tree is that of `scratch/sweep6-land` at `8761dd46f`. This section was checked
for fidelity against the code and the records (`design/forward-only/adr-sweep6-check-1.md`) and
is filed as its own documentation pull request. Sources, in `/opt/vox-evidence/v0431/`:
`exec/found-reds.md` entry 157; `release/regress6/IdleCheckpoint.md` (with "Act repair" and "Act
repair 2"), its review `IdleCheckpoint-review-1.md` (all three rounds) and the pull-request text
`pr-body.md`; `release/owed/Trace145d.md` (round 3, where the fault was first seen);
`simple-sync/review/STATE.md` (passes 7 and 7c). Code is cited by file and function at main
`516c08746`, under `crates/vox-core/src/` unless another root is given. Run labels are
directories under `simple-sync/pull/runs/`. Nothing was built or run for this record.

**What RL-3.2 and RL-3.3 require.** The author posts a checkpoint once 32 more of its entries
have expired on its node since its last checkpoint, or, with fewer, once nothing new has expired
for 10 minutes (a closing checkpoint); it names the highest position below which every content
entry of the author has had its body pruned, and "Governance entries and earlier checkpoints keep
their bodies and MUST NOT hold it back". ADR-036's amendment of decision 3 (at its head) leaves a
version-2 checkpoint no authority to shed or refuse.

**What the code did.**

1. **Since v0.4.6, a quiet node rewrote its checkpoint for ever** (found-reds 157;
   `IdleCheckpoint.md`, "Fault 1"). Since `e8bf4f9b7` (2026-10-15, first released in v0.4.6) a
   version-2 checkpoint is recorded as authority nowhere: `Dag::accept` (`log/dag.rs`) records a
   checkpoint only for version-1 entries, and so does the sealed restart state, as ADR-036
   requires. But the author's walk (`PendingCheckpoint::save`, `node/channel/pending_retention.rs`)
   started after the checkpoint its DAG holds for itself, which for version 2 is always none, so
   every turn found the same expired positions and, once idle or once 32 had expired, wrote the
   same checkpoint again. A restart reset only the idle clock. Seen first in run klo/i1
   (`Trace145d.md`, round 3): ten minutes after its last post, a node with a 1 s retention
   appended one entry a second to its own feed for the 37 minutes to the run's end (size 9 to
   2239), and each other member committed every one (2237 lines in alice's log). Each copy is a
   signed entry that never expires (a 39-byte body plus its header) and that every other member
   fetches, verifies and keeps. Reproduced in ic3 (the same checkpoint written once a second).
2. **Since v0.4.5, a Session support record held the walk back** (`IdleCheckpoint.md`, "Fault
   2"). Since `1ec8b15b1` (2026-10-12, first released in v0.4.5) authors' feeds carry Session
   support records. `classify_payload` calls such a record content, and the walk ended at the first
   content entry that still had its body; a retained record never expires (`retained_control`,
   `node/channel.rs`). So nothing after it was ever checkpointed: for a room's creator always (its
   record is at position 3, ic1 and ic2), and for a joiner whenever its record landed before its
   posts (ic4, ic7). This broke RL-3.3, a retained record keeping its body for the same reason as a
   governance entry. It cost no storage and nothing for a late joiner, since a version-2
   checkpoint sheds no signature and refuses nothing; and, by the builder's reading, it hid fault
   1 for members whose walk stopped at their own support record first.

**What it does now** (`PendingCheckpoint::save`). The walk keeps the expired positions it meets;
an earlier checkpoint of this author that it meets drops those at or below the position it names;
the count and the named position come from what is left. The walk stops at a content entry with a
body unless it is a retained record (a Session support, floor or step-policy record). No timer and
no authority is added; the durable and in-memory DAG are unchanged. Only positions an earlier
checkpoint of the same author already names are dropped, and any position expired above it is
counted and named by the same 32-entry and idle rule (`IdleCheckpoint.md`, "Fix"). The reviewer:
"Earlier own checkpoints remove only covered positions; newly expired positions above their named
boundary remain eligible under the existing batch/idle rule"; "Skipping retained controls preserves
the stop at ordinary content still held. Retained bodies stay retained; v2 signatures and
checkpoint authority remain unchanged" (`IdleCheckpoint-review-1.md`).

**What a person meets.** Checkpoint preparation runs only in a room whose message retention or
Session-step retention is finite (`prepare_pending_checkpoint`, `node/channel/pending_retention.rs`);
a node's own shorter retention does not enable it. The default two-day Session-step retention
(`governance/step_policy.rs`) enables it unless both of the room's lifetimes are set to forever.
Before the fix, in such a room, a node whose walk was not held back wrote a checkpoint on every
retention turn once some of its own entries had expired and nothing new had expired for 10
minutes, or on every turn once 32 had expired: seen at one a second, and at one per idle interval
when the room reopened after each write (ic5, ic6, ic8, with the test knob's 3 s; the cause of the
reopening was not traced). Every member kept each copy. After it, a node writes one checkpoint
per batch of 32 expired entries or per quiet period after new expiries, then stops (ic11, ic12:
the feed grew by one or two, then stayed still). The builder expects many members to write
version-2 checkpoints for the first time once they run this release, because their retained
Session support record stopped the walk before ("In practice fault 2 hid it for most members",
`IdleCheckpoint.md`, "Fault 1"; `pr-body.md`: "most members write these entries for the first
time"): new signed entries in their own feeds, which every member fetches and keeps. How many
members that is was not measured; the runs show particular orders of a creator's and a joiner's
entries, not how common they are. The pull-request text calls fault 1 present "in every release
since v0.4.6; about once a second in the worst case; every member kept each copy".

**Proof.** The act `a_quiet_room_with_a_one_second_retention_stops_writing_checkpoints`
(`crates/vox-tui/tests/checkpoint_proof.rs`, two daemons, about a minute; it needs `--features
test-knobs` for `VOX_TEST_CHECKPOINT_IDLE_SECS` and for the daemon line below), in its final form
(`IdleCheckpoint.md`, "Act repair 2"): alice sets the room's retention to 1 s; bob posts once and
waits until his read no longer shows it; then 20 reads a second apart, each taking his
`own_feed_through` from `vox status --json` and counting his daemon's own line for this room,
`test-knobs: checkpoint written in room <room id>: it closes this node's own feed through position
<seq>`, said in `PendingCheckpoint::save` only after the checkpoint's append succeeded. It is red,
PRODUCT, when no such line comes ("no closing checkpoint was written"); when the lines are not
exactly one, or the feed changed within the last 12 reads ("kept growing"); or when the final feed
is not above the feed at the last read before the line ("the checkpoint is not in his feed").
Counting from the line, a Session support record or a key re-send landing at any point cannot
pass for the checkpoint. Its arms, chosen by the run setting `VOX_MUTANT_CHECKPOINT`, which the act
passes to its daemons as `VOX_TEST_CHECKPOINT_MUTANT` (test-knobs reads in
`node/channel/pending_retention.rs`, false without the feature): `own-uncounted`
(`own_checkpoint_uncounted`: the walk does not count its own earlier checkpoint, fault 1 put back)
and `unwritten` (`checkpoint_unwritten`: a checkpoint the walk owes is not written).

Runs: before the fix, red (ic3, on the first form of the act: "bob's own feed grew by 18 over 20
reads a second apart"). The final act: green ck4 ("bob's daemon said its checkpoint by read 4
(feed before: 5)", still to the end); `own-uncounted` red ck5 on its own assertion, "kept growing:
bob's daemon said 16 checkpoint(s) written …", with its engaged line "test-knobs:
own-checkpoint-uncounted mutant engaged: this node's own checkpoint naming 4 closes nothing";
`unwritten` red ck6 on its own assertion, "no closing checkpoint was written: bob's daemon never
said it wrote one …", with its engaged line "test-knobs: checkpoint-unwritten mutant engaged: the
checkpoint owed at 4 is not written" (`runs/ck{4,5,6}/q.log`). On the integrated tree the
checkpoint file was green in pass 7 (on `e396fd1ee`, which carries the final act) and 2 of 2 in pass
7c (`43a3ab3cc`) (`simple-sync/review/STATE.md`). That fault 2's fix is needed is shown only in
part: without it, a support record before bob's post meant no checkpoint at all (ic4, ic7); with
it the closing checkpoint came although bob's post was not the first entry after his join (ic8,
ic12), and the entry kinds were not printed in ic12 (`IdleCheckpoint.md`, "Fault 2"); no arm
removes that fix alone. No CI workflow or script names `checkpoint_proof` (`IdleCheckpoint.md`,
"Proof stage"). The act reads a test-knobs line of the daemon, the kind of proof the owner on
2026-11-28 asked to be looked at again as the first work after the release (`proof_purge =
after_release`, `exec/deviations.md`).

**Reviews** (`IdleCheckpoint-review-1.md`, source review only). At `aea4c4c14`: **REJECT**, one
P2 in the act, "no product defect found in the two checkpoint-walk hunks", quoted above, and of
the act: "If checkpoint emission regresses to emitting nothing, that support record alone makes
`grown != 0` … the act passes without any closing checkpoint." Fix-only round 1, at `8b2470b44`
(the act's first repair, a staged baseline counted by feed size, with the two arms): **REJECT**,
"The stated gap permits a **false pass with broken checkpoint emission**": two join entries and a
key re-send could meet the baseline while the support record was still pending. Fix-only round 2,
at `883d1e5a6` (the daemon's line): **ACCEPT**, "P2 closed. Late support or key re-sends cannot
substitute for the required checkpoint line; `unwritten` cannot produce it."

**Built**, in pull request #1424 (merge commit `516c08746`, tree of `8761dd46f`): the walk as
`aea4c4c14`, the act as `8b2470b44` and `883d1e5a6` (`scratch/ledger-145`), merged into the
integration branch at `eb9654c6d`, `12c7da06a` and `e396fd1ee`. The builder reports both
workspace checks clean and `rustfmt --check` clean (`IdleCheckpoint.md`, "Act repair 2"); lint is
clean on `8761dd46f`, as the pull-request text reports.

**Landed**: merge commit `516c08746` of #1424 on main.

## Related ADRs

ADR-004 (PQXDH), ADR-006 (sender keys), ADR-007 (governance, retention policy), ADR-008 (the
skeleton, the order, checkpoints on the wire), ADR-010 (at-rest pruning), ADR-012 (boards), ADR-016
(node runtime, anchors), ADR-018 (proofs), ADR-020 (agent comms and claims), ADR-022 (datagram
relay). PRD-001 R1, R6–R14, R17, R33–R34, R45.
