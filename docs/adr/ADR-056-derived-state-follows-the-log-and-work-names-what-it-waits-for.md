# ADR-056: Derived State Follows the Log, and Work Names What It Waits For

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in all capitals.

*A view is brought up to date by the change that touched it, never by being written again from
the start; no write waits for a view; and work that is waiting says for what, and is resumed by
that.*

- **Status**: Accepted (2026-12-05) for v0.4.43 by the decider: "I think we take the new design,
  update ADRs, create tasks, assign tasks to new milestone, execute, publish, and test". The
  independent design review (four rounds) and the separate security review (four rounds), both
  by another model family and both required by the decider before any code (rulings below),
  each ended APPROVED on the text before ruling 6. Both read the source and ran nothing.
  **Built for v0.4.43:**
  - D-1: the Session activity index keeps a count beside each child link and removes every
    kind of record exactly, in place; Session rows, recipient floors, the governance fold and
    the Session refresh walk are changed by the change, and a change no longer restarts a
    running fold.
  - D-2: a whole pass is a migration built beside the published index and switched in one
    transaction, never restarted; a room's stored-rank index is read as it was kept and
    migrated in the background; the whole-room Session pass remains for migration and repair.
  - D-3: upkeep takes one bounded step between a room's writes (D-3.1 as amended below); the
    activity index and the waiting count left the Session update's chain (D-3.2). The
    node-wide save gate of D-3.3 was measured with D-1 and D-3.1 in place and stays: no
    command for one room was seen to wait on another room's saves (D-3.3, resolution).
  - D-4: the Session page, the Session listing, the waiting count and the pending list answer
    while catching up and carry the mark; the CLI, the terminal interface and the macOS app
    show it on the page, the listing and the count.
  - D-5: every write of a retained body to a client or a peer is checked against its deadline
    and its retention basis, also when a write held by flow control resumes and when an
    answer was assembled across a retention change; expired private Session items leave the
    store in batches, one transaction each.
  - D-6: admin removal is parked by room and resumed by its room's save end, fold publication
    or policy, checking authority again; the tick's general retry and the every-second
    settlement of every room are removed; a turn goes only to a room that is due one.
  - D-7: a Computer group's history is decoded and folded once per change.

  The code then had three rounds of code review and five security rounds by another model
  family; the rounds were held and their findings fixed. What the build found is recorded
  under "What the build found".
- **Deciders**: the decider (product); the reviews named above (technical).
- **Supersedes in part**: ADR-037 R4 correction (#1203), ADR-047 C-77 and SO-6(b), ADR-044 C-17
  and C-18, ADR-052 RG-13 and Amendment 7 decided 1 and 2, where they keep a view by rebuilding
  it or retry work by a general wake. Each place is named under "What this replaces".

## Why

On 2026-12-05 Vox on the decider's Mac refused every agent conversation for most of a day.
v0.4.42 removed four causes around the failure (ADR-052 Amendment 7) and did not end it. On
v0.4.42 the daemon's log says, 32 times in five minutes: "a registration was told to ask again:
its Session's last update was still being saved after 8s".

The decider, 2026-12-05: "there has to be something fundamentally incorrect in our design";
"we can't do a bandaid fix"; "I need a real solution not a work around".

### What was measured

- **On the Mac (v0.4.42, read without change).** Two samples of the daemon, frames named from
  the release's symbol file. About a quarter of on-CPU samples are in
  `session_projection::activity_fold::advance_owned` under `PendingProjection::run`, writing
  index pages; `cleanup_activity`, the step that discards a partly built index, appears inside an
  8 s sample. The node's store is 577 MB.
- **On scratch (v0.4.42, one room, Session-step retention 120 s, a Claude-hook Session).** With
  small tool outputs, expiry is folded out of the index in place and nothing degrades. With one
  large tool output a turn (stored in several parts), from the moment the first one expires:

  | per 29 s | before | after |
  |---|---|---|
  | Session hooks completed | 243 | 77 to 94 |
  | median hook time | 0.12 s | 0.29 to 0.41 s |
  | daemon CPU | 54% | 88 to 97% |
  | samples in `advance_owned` | 0 to 1 | 153 to 196 |
  | samples in `cleanup_activity` | 0 | 7 to 13 |
  | samples in `publish_activity` | 0 | 0 |

  The index was not published again in the two minutes watched. The 8 s stall itself was not
  reproduced: at a few thousand records a pass is short.

### What the source does

1. **The Session activity index stores each record's rank as a number written when the record
   is added** (`activity_fold.rs` `visible`, `rank_plus`). Removing any record but the lowest in
   its group would change the stored rank of every later one, so `removed` gives up and the whole
   index is rebuilt. Expiry of plain records was made exact by #1203; "requests, drives, OMP
   resets and replacements and multipart bodies … still rebuild" (ADR-037 R4 correction).
2. **A rebuild restarts when a record behind its cursor is removed** (`removed`, the not-ready
   branch), and a removal also sends the later phases back (`activity_fold.rs:350`). Retention
   removes the oldest record first, which the rebuild passes first. It finishes only if a whole
   pass is shorter than the gap between removals.
3. **Upkeep holds the room's one write turn.** After a Session update is saved and answered
   (`session_save.rs:1276`, "The append decision is now complete"), a follow-up chain starts
   (`private_save/continuation.rs` `finish_private_drive`). Its `Sessions` stage runs the Session
   view, the activity index and the waiting count as one step (`session_projection/pending.rs`
   `ProjectionWork::Sessions`), and starts itself again for as long as any of the three
   advanced. Every step reserves the room's pending write (`pending_text.rs`
   `reserve_pending_write`), so the next Session update waits behind a chain that does not end
   while the index is rebuilding.

   **INFERENCE:** that this is what made the Mac's registrations wait 8 s. The log line and the
   samples agree with it, and it was not reproduced. A registration waits for the durable
   receipt of its Session's ingress (`actor.rs:9062`), and three other waits lie on that path:
   the node-wide rule that commands wait while any room saves (`actor.rs:8455`), OMP admission
   (`host.rs:6493`) and the lifecycle lock (`host.rs:467`). By ruling 6 no history of the Mac's
   size is staged to tell them apart: D-3 is built on this inference, and whether it ends the
   refusals is found on the decider's Mac after the release.
4. **Each change is dear.** One index write rewrites and seals a page of up to 4,013 bytes at
   every level of its tree, and a plain record takes about six. These commits are not flushed
   (`store.rs:2937`); the cost is the sealing and the page writes. A step commits once for each
   of the three folds that had work.
5. **Work is retried by a general wake.** A queued `vox room admin remove` advances only when
   the governance sweep runs, and says of a busy room "The regular tick retries a busy room"
   (`governance.rs`). The retry was the every-second settlement wake of every busy room
   (`recovery_save.rs` `begin_recovery_chain`), which marks the room as having news, and news for
   one room gives every free room a turn of about ten saves. A candidate of v0.4.42 that
   narrowed that wake left the removal waiting 30 minutes
   (`an_end_by_an_admin_revoked_meanwhile_does_not_stand_proof`). v0.4.42 retries it from the
   tick, once a second, by the same sweep.

### This is not the first time

The same shape is on record six times. Each was answered by making one trigger exact.

| Record | What it said |
|---|---|
| ADR-037 R4 (#1203) | the activity index "rebuilt continuously (1.5–2.5 cores for 30–40 s, every 2–10 minutes)" |
| ADR-044 C-17 | "the projection rebuild takes it 80–102 times a second, each a flushed commit"; a post waits 3.5–5.4 s |
| ADR-044 C-18 | "265–267 turns of 32 rows"; 2 to 13 minutes after a restart on beast |
| ADR-047 C-77 | "The room changes every 2–4 seconds, so the fold never stops"; 8,806–14,772 page writes for one post |
| ADR-052 RG-13 | "Every Session change rebuilds every Session's rows" |
| ADR-053 §2, §3 | "Work restarts whenever a head moves"; 1.2 positions a second against a feed growing 1.9 |

### What others do

| Problem | Established answer | Source |
|---|---|---|
| A rank under deletion | keep a count beside each subtree link; a rank is summed on the way down; insert and delete stay logarithmic | S. Tatham, *Counted B-Trees*; Redis sorted sets (`ZRANK`) |
| A deletion in a derived view | a deletion is a change with weight −1, applied like any other; cost follows the change | Budiu et al., *DBSP*, VLDB 2023 |
| Building an index while its data changes | never restart: maintain while building, then one more pass for what was missed | PostgreSQL `CREATE INDEX CONCURRENTLY`; gh-ost |
| A write and its read models | the append does not wait; a read model follows from a saved position and can be rebuilt beside the live one | event-sourcing practice (for example Marten's rebuild) |
| Expiry | drop whole time partitions | Prometheus TSDB blocks; Cassandra TWCS |

Vox already has the pattern in one place: the room render index keeps a count, an earliest and
a newest beside each child (`entry_store.rs` `Page::Ranked`, `render_facts::Summary`). It keeps
no byte weight, so it is a pattern to reuse and not a finished part.

## The decider's rulings (2026-12-05, by the question form)

1. While a view is catching up, a person is shown **what is indexed so far, marked as catching
   up**.
2. **One release** carries the whole change.
3. Session-step expiry is exact **within a minute**.
4. **Every view that rewrites itself** is redesigned in this work.
5. The design is reviewed by another model family, and the write-path change has **a separate
   security review**, before any code.
6. No staged copy of the Mac's failure first: "I don't have time for you to do a fake
   recreation". D-3 is built with the rest; the Mac after the release is its test. This is the
   decider's exception to ADR-052 RG-0 for D-3.

## What is decided

### D-1. A view is changed by the change

Every stored view derived from the log (the inventory below) MUST be brought up to date by
applying each addition and each removal as a change whose cost is bounded by the size of that
change and the depth of the view's trees. No addition or removal MAY require a view to be
written again from its start.

- **D-1.1 Ranks are summed, not stored.** A view that answers "how many before this" or "the
  Nth" MUST keep a count beside each child link of its tree and sum on the way down. Per-member
  stored ranks and prefix counts (`RawRank`, `AllRank`, `FileRank`, `RequestRank`, `Visible`,
  `RawPendingPrefix`) are to be replaced. Byte prefixes (`OutcomeBytes`, `PartBytes`) need a
  byte weight beside each child and a prefix query bounded to one group and one arrival
  boundary (`activity_query.rs` `byte_prefix`).
- **D-1.2 A removal leaves the fold of what survives.** After a removal a view MUST equal the
  view built from the surviving records. Today that cannot be computed from the view: a
  latest-only addition deletes the earlier outcome's memberships; `Driven`, `OpenParts`,
  `WaitingOpen` and `PendingLast` keep one flag or one current locator; a resolution clears
  `PendingRefs`, changes `PendingCount` and retires locators, keeping only a boolean. The view
  is to keep what a removal needs, per dependency scope. A scope is everything one record's
  presence can change:

  | Scope | Kept | A removal does |
  |---|---|---|
  | a latest-only key | its members in order | removing the latest shows its predecessor; removing another changes no row |
  | a request | its request, resolutions and drives in order | recomputes pending and resolved from the earliest survivor |
  | a drive reference, across authors | its drives and results in arrival order | reconsiders the results whose set of preceding drives changed; a failed result is shown on its own when no surviving drive precedes it |
  | a multipart scope: every origin that competes for the same parts, in arrival order for what is shown and in created order for the pending join | origins and parts in both orders | gives the removed origin's parts to the origin that now precedes them; another body does change, and it is in the same scope |
  | an OMP reset span | the resets in order | rejoins the span to the one before |

  The work of a removal is bounded by the rows whose content changes, times the depth of the
  trees. That is D-1's bound: a removal that changes many rows is a large change. Where those
  rows are more than one step may write, the repair of that scope is carried over bounded
  steps under D-3.1, its position saved, the scope shown as catching up meanwhile. Decisions
  MUST stay exact through D-4: reject catching-up selections or check current authoritative
  state; a pending-list row alone never authorizes an approval.
- **D-1.3 Out-of-order arrival is an insertion.** A record that arrives with a position before
  the view's newest MUST be inserted at its place, not answered by a rebuild.

**v0.5.0 amendment (#1670, 2026-12-10): the author's recorded display order.** The
[decider's ruling](https://github.com/robertelee78/vox/issues/1670#issuecomment-7604322588)
amends D-1.1's arrival boundary and the arrival-order dependency scopes above. Session page
selectors, visible multipart joins, drive/result predecessors, latest-only outcomes and OMP
resets MUST use recorded creation time, body sequence and an immutable authenticated-entry
tie-breaker. Pending multipart joins use that same order. Late key delivery and IO-26 recovery
are insertions at that position, not appends to the displayed transcript. Counts and byte
weights remain counted-tree prefix sums; physical arrivals remain body and retention
locators. Public entry-hash cursors resolve through the retained immutable fact.

The derived form MUST identify its ordering truthfully. Its transition uses D-2's existing
bounded source-arrival walk and atomic root publication; each copied fact is inserted at its
recorded display position, including the related dependency selectors. The published old
form remains readable as that form, marked catching up, until the switch. Canonical records,
retention, read entitlement, public cursors and producer clock policy are unchanged. No new
wire format or second transcript engine is authorized.

The existing unused raw `ActivityCreated` tree is reused as the bounded recorded-order
suffix-to-physical-arrival locator: counted leaves must retain their byte weights, and
dependency joins retain their origin locators. Its fixed-size keys use creation time,
sequence and 128 authenticated hash bits; admission checks the full canonical hash and
refuses a distinct fact with the same suffix, never falling back to local arrival. Each
bounded copied fact replaces its old raw-created locator in the same transaction; published
old selectors do not consult that tree. Each retention removal deletes both locator forms
with the fact. The existing root switch publishes only the completed new selectors, and
their stored form identifies the ordering; no navigation registry or new tree is introduced.

### D-2. A rebuild is a migration, and it converges

A whole pass over a view's source remains only for a change of stored format and for repair
after damage. Such a pass:

- MUST build beside the published view and publish by one switch of roots, as now. The old
  stored-rank view stays readable, kept as it is kept today, until that switch; it is not
  required to meet D-1.
- MUST name, for each of its phases, the order it walks and what "covered" means in that order.
  The activity index has three: visibility walks arrival order; the pending join walks
  created-time and sequence; the waiting count walks Session groups by hash. A change during
  the pass is applied to the new copy in each phase that has covered the change's group (D-1.2)
  in that phase's order, and left to the pass otherwise. A change to a covered group brings
  that whole group into the new copy, so a resolution never arrives without its request.
- MUST commit in one Store transaction: the source change, the canonical private indexes
  (arrival, hash, age, candidates), the affected roots of the live view and of the new copy,
  the allocator and the pass's position. The switch MUST publish, in one transaction, the new
  roots, the frontier they are complete to, readiness, and who owns the retired roots.
- MUST check again, before it commits copied rows, that each source it copied is still there.
- MUST NOT restart because the source changed.
- MUST resume after a restart of the daemon from its saved position. A saved position belongs
  to one incarnation of its room and is never authority: a leave, an end or a replacement of
  the room discards it, and nothing is published or re-authored from it afterwards.
- MUST give up the room's write turn between steps (D-3).

### D-3. No write waits for a view

- **D-3.1** Upkeep of a view MUST NOT keep a room's pending write across steps. One bounded
  step reserves it, as now, so that what the reservation protects stays protected: no
  unfinished publication alongside, the pinned snapshot for readers
  (`history/read_resource.rs`), the retention fences, and the check that the installer is the
  owner (`session_projection/pending.rs:74`). Then it releases, lets any write waiting for
  that room go first, reserves again and reads the room's state afresh. No new lock, lane or
  scheduler is added. Amended (2026-12-05, v0.4.43): this is fairness, not priority. A waiting write
  goes before the next step, and upkeep a room owes gets one bounded step between its writes:
  when a write for the room ends, one step of the Session view, the activity index (a pass,
  its repairs or a retired tree) and the waiting count runs before the next write is admitted.
  Steady writes alone had kept every step from its turn.
- **D-3.2** The follow-up chain of a Session update keeps what protects keys, in the order it
  has today: governance readiness, key upgrade and expiry, the Session view's openings, the
  support announcement, recipient selection and rotation. Rotation stays before dispatch
  (`pending_session.rs:721`) and floors before encryption (`pending_session.rs:1147`). The
  activity index and the waiting count leave the chain and are kept by D-3.1.
- **D-3.3** The node-wide rule that every command waits while any room saves (ADR-044 C-17,
  `store_save_pending`) is to be measured again once D-1 and D-3.1 hold. Whether it stays is
  decided on that measurement, in this record, before the build ends.

  *Resolution (2026-12-06): the gate stays; nothing is narrowed.* The decider's ruling of that
  day: "Narrow it in this release if the measurement shows a real wait and the worker shows it
  is safe". The measurement shows no real wait.

  *How it was measured.* A spike, run and reported, not committed (ADR-018): the release build
  of the v0.4.43 head (`dc924d17d`, with `test-knobs`, none set), one daemon with the nodes
  `person` and `claude-a` on scratch data and configuration directories. `claude-a` is in room
  A with `person` and alone in room B. In A a Claude Code Session runs through
  `vox agent hook --node claude-a --room A` (`CLAUDE_CODE_ENTRYPOINT=cli`), one Bash call
  after another, each `PreToolUse` then `PostToolUse` with about 200 KB of output (3,300
  lines): 11 to 21 calls in each busy sample of 2.7 to 3.9 s. For B, `claude-a` runs
  `vox room post`, `vox room read` and `vox room sessions`, 50 of each, one after another,
  first with A idle and then with A busy. A real wait is one a person would notice: at least
  100 ms added to B's median, or 250 ms to its worst, by A's saves.

  | Run (load average) | B command | A idle: median / worst | A busy: median / worst |
  |---|---|---|---|
  | 1 (44.6, then 33.8) | `room post` | 17 / 21 ms | 20 / 57 ms |
  | | `room read` | 14 / 21 ms | 25 / 33 ms |
  | | `room sessions` | 6 / 7 ms | 9 / 21 ms |
  | 4 (28.3, then 23.9) | `room post` | 28 / 98 ms | 26 / 69 ms |
  | | `room read` | 19 / 74 ms | 23 / 40 ms |
  | | `room sessions` | 9 / 38 ms | 7 / 28 ms |

  Runs 2 to 4 had a throwaway line in the daemon at each deferral and each resumption, naming
  the command, its room and why it was held (its own room's save, another room's save, a
  node-wide save). In runs 3 and 4 a B command held only because A was saving waited at most
  44 ms: 11 and 8 of the 50 posts' preparations (at most 25 and 26 ms), 6 and 5 of their
  writes (at most 23 and 40 ms), and 21 and 21 of the daemon's own attention upkeep for B (at
  most 43 and 44 ms). `vox room read` and `vox room sessions` never reach the gate: they are
  answered from the published view (`saved_history_query`), not from the actor's command
  queue. In run 2, at load 77, B's attention upkeep was once held 1.9 s; the deferral lines
  read then say a node-wide save was pending and no room's save was, which a per-room gate
  would hold the same. That run's B commands answered within 103 ms.

  *What the gate protects today.* Several rooms' saves already run at once: `pending_posts` is
  kept by room, a post to B starts its own save while A's is pending whenever no command is
  held (`post_save.rs`, `begin_pending_append`), and `begin_pending_maintenance` refuses only
  a second save of the same room. The gate protects three other things:
  - The actor. Commands answered inside the actor (`handle`; `add_service`, a room's command,
    is one) and the tick's Store-dependent part write the Store on the actor's thread, and the
    Store's one writer is a blocking lock (`Store::begin_write`). Started while another room's
    save holds that lock, such a write stops the whole actor, every room's commands with it,
    until that commit ends. A per-room gate would first have to sort every command into one
    that starts its own room's save off the actor and one that writes inline; nothing records
    that today.
  - The order of held commands. They are one queue (`command_behind_deferred`,
    `runnable_deferred_command`): only explicit room-local work may pass a parked leave, and
    node-wide work (trust, capability, the computer's journal) is never reordered.
  - The node-wide saves (`node_save_pending`: policy, metadata, startup, this node's own key
    leave and end, publication authority, Session bookkeeping), which any narrowed gate would
    keep.

  Narrowing would mean that sorting and a per-room queue for a wait not seen. If a command in
  one room is seen waiting on another room's saves, the decider's Mac after the release
  included, the gate is measured again in the same way.

### D-4. A view that is behind says so and shows what it has

- A read of a view that is catching up MUST answer with what is indexed and MUST mark the
  answer as catching up. The mark is carried on the wire for every such read, including the
  waiting count and the pending list, which carry none today.
- A read MUST NOT conclude that something is absent from a view that is behind.
- A view's row whose source record is gone MUST read as not there. It MUST NOT be an error that
  marks the room unusable.
- **Showing is not deciding.** A catching-up answer MUST NOT authorize anything. These read a
  view today and MUST keep an exact answer, or check the current source records instead:

  | Decision | Reads | Rule kept |
  |---|---|---|
  | image admission | an activity selection | refuses a provisional one (`ipc_omp_media.rs:89`) |
  | drive admission, native delivery | the Session view | requires a non-provisional one (`session_save.rs:79`, `actor.rs:21917`) |
  | append admission | `Query::Lookup` (`pending_session.rs:293`) | exact |
  | whether to start a key chain | `HasOpen` (`continuation.rs:2014`), which may answer provisionally for this node's own Sessions | unknown is never taken as "none open" |
  | approving a request | the pending list | the live request takes one answer (`session_sink.rs:1397`) |
  | the waiting count | — | advisory only |

  The Session view's openings, lifecycle and floors therefore stay exact in the chain; only
  its display rows may lag.

### D-5. Expiry is prompt for readers and batched for the disk

- At a record's deadline no new body bytes or continuation of it MAY be emitted, to a reader
  or to a peer. Bytes already sent cannot be recalled. Two paths do not hold this today and are
  to be corrected: history synchronization to a peer reads a payload's presence and not its
  deadline (`room_snapshot.rs:674`, `history_stream/server.rs:1705`); a private page prepared
  before the deadline is written after it (`sessionstream.rs:413`).
- The removal of expired Session steps from the live store and its canonical indexes,
  including the openers held with the record, MAY be done in batches and MUST be complete
  within one minute of the deadline. Removal from display views follows in D-3.1 turns.
  Overwriting the old sealed pages on disk is not promised here; the store does not do it
  today (`store.rs:2892`).
- A historical key whose retirement waits on an expired payload (`pending_retention.rs:795`)
  is retired up to that minute later. Rotation on a revocation is not batched: it stays before
  the next egress.
- A batch is one change to each view it touches, not one per record.

### D-6. Work names what it waits for

Work that cannot go on MUST be parked under the thing it waits for and resumed by that thing's
end. A general wake MUST NOT be the retry of any work.

- **D-6.1 The waits.**

  | Work | Waits for | Resumed by |
  |---|---|---|
  | admin removal | its room's save; its room's fold applying the revocation | that save's end; that fold's publication |
  | governance work left when a sweep ended (`again`, `due`) | nothing | marks its room due at once; a room found due at start is seeded then |
  | settlement of a sparse room | the fetch its own attempt starts | an attempt when the room is joined and after each sync event, and a tick retry for a room that still has settlement to do, and only for that room |
  | key pruning | its room's save | that save's end, before private drive work, as now (`actor.rs:8883`) |
  | parked private drive | control entries, local preparation, support discovery, Computer publication | each of those, as now (`continuation.rs:793`) |
  | any of these | a lock a reader holds briefly | the tick, for that work alone |

- **D-6.2 No completion is missed.** Work MUST register under what it waits for before it
  checks whether that is still in progress, or do both under the room's lock, as private
  serving does (`private_serve.rs:399`). If it has already ended, the work runs at once. An
  event from another owner or an earlier generation resumes nothing.
- **D-6.3 A resume renews nothing.** Resumed work MUST check again, before anything it cannot
  take back: the exact instance and attachment, the unlocked Computer's authority, that the
  room is live, the membership and Drive rights it needs, and the authority of its own
  operation. A key release works out entitlement and floors again. A leave keeps its own rules.
  No prepared recipient list, signed payload or permission is carried across a wait.
- **D-6.4 Admin removal** is parked by room and is no longer one slot for the node.
- **D-6.5 A turn is given to the room that is due one.** News for one room MUST NOT give other
  rooms a turn. This holds only once every producer in D-6.1 marks its own room due, and is to
  land after them. The sweep of every room remains for news that is for every room (the node's
  trust, its computer's policy).
- **D-6.6** The tick's retry of retained governance work (ADR-052 Amendment 7 decided 1) and
  the every-second settlement attempt for every room end when D-6.1 is in place.

This uses the park-and-resume that keys and private drives already have. It adds no scheduler.

### D-7. Read once, not on every call

`Computer::derive` already keeps the authority it worked out (`computer.rs:1328`); `heads` and
the enrollment helpers still decode the group's records on every call. They are to read that
kept state. (The Mac's group state is 7.8 MB; `vox computer status --details` takes 1.18 s
there.) This is not part of the outage; it ships with it by ruling 2.

## Inventory: what D-1 to D-4 apply to

From a read of the source on 2026-12-05. "Restarts" means a running pass starts again when its
source changes.

| View | Kept by today | Restarts | Under this record |
|---|---|---|---|
| Session activity index, 31 trees | change when exact, else rebuild 32 a turn | yes | D-1, D-2, D-3 |
| Waiting count per author | change, plus a rescan when groups or the index's revision change | yes | D-1, D-3; the rescan ends |
| Session view (rows, openings, lifecycle) | targeted per changed Session when its marker exists, else whole room; one build of about six turns per change | yes | D-1; the whole-room path is a D-2 migration only |
| Session refresh walk (re-authors this node's records) | cursor walk, from zero on any revision change | yes | D-2 rules for its restart; it writes, so the security review covers it |
| Recipient floors: authorization, selection and continuity caches | 64 a turn; reset on an author's revision, an authority generation or a membership change (`floor_index.rs:526,780,1000`) | yes | D-1: a change to one author or one member recomputes that one |
| Private candidate index | per save or removal; each bumps a generation that restarts the Session view build | via the build | D-1 |
| Room render index and views | bounded catch-up from saved roots; already counted | no | conforms; the open-time epoch bump is to be checked |
| Entry DAG promotion | 64 a step from a cursor | no | conforms |
| Governance fold | bounded turns; a new input discards unpublished work (`canonical.rs:239`) | yes | D-2: a new input is applied to the work in hand; it is not discarded (ADR-053 §3 measured it starving) |
| Semantic facts in memory | per input; a stale build is discarded | yes | as the governance fold |
| Computer group state | decoded on every call | — | D-7 |

## Security

Two source-only reviews by another model family (2026-12-05), one of the write path and one of
this record, found:

- Recipients are current members that the keyring trusts with Drive; rotation precedes
  dispatch; floors precede encryption; private serving checks membership and iteration itself
  (`pending_upgrade.rs:1361`). None of that reads the activity index or the waiting count.
- Some decisions do read a view. They are listed in D-4 with the rule each keeps.
- A published row that points at a removed record reads as damaged storage and marks the room
  unusable (`activity_index.rs:465`). D-4 ends that for display rows. A record without its
  canonical age or arrival locator could escape expiry (INFERENCE); D-2 keeps record and
  canonical indexes in one transaction.
- Two serve paths do not check the deadline (D-5).

The invariants this record adopts:

1. A removed member or a revoked Drive holder cannot read newly sealed activity, or have a new
   harness action taken, while any view is behind.
2. A key release keeps its membership and iteration floors; a newly granted reader is given no
   earlier activity.
3. An answered approval is never answered twice; an OMP operation is never delivered twice
   across a restart.
4. A list or a count from a view that is behind says so; a missing row never proves absence;
   a catching-up answer authorizes nothing.
5. From its deadline no new bytes of a record are emitted to a reader or a peer; it is out of
   the live store within the minute.
6. A removal during a migration pass, with a crash and a restart, neither brings removed
   activity back, nor loses activity that was kept, nor makes its room unusable.
7. Resumed work acts only on the authority it has when it resumes.
8. Parked work completes with no other traffic on the node.

Not established: physical erasure of old sealed pages, and the first claim of a native harness.
Neither is changed by this record.

## What this replaces

- ADR-037 R4 correction: "Requests, drives, OMP resets and replacements and multipart bodies …
  still rebuild" → D-1.2. "rebuild it from phase 1, 32 facts a turn" → D-2.
- ADR-047 SO-6(b) "in 32-row turns", C-77 → D-1, D-2.
- ADR-044 C-17, C-18 → D-3; the save gate by D-3.3.
- ADR-052 RG-13 stands and is widened by D-1 to every view. Amendment 7 decided 1 and 2 (the
  tick's retry, the kept settlement wake) → D-6.
- `activity_query.rs` refusing visible reads while the index is not ready, against ADR-037 R4
  "`activity.ready` refusals MUST NOT gate a read" → D-4.

## Layout of the counted trees

The activity index keeps its canonical rows as they are (facts by arrival, created order,
per-group counts and representatives, in the room's canonical roots). Its derived trees change
form. A **counted tree** is the sealed Session-index page with one more page kind: beside each
child link a branch row holds how many members are under that child and the sum of their byte
weights. A member is a leaf keyed by its scope (32 bytes) and arrival (8 bytes); its value is
its byte weight, zero where no byte prefix is asked. "How many before" and "how many bytes up
to" are summed down one root-to-leaf path; a count or a byte total within one scope and one
arrival boundary is the difference of two such sums. The other derived trees keep today's
page kinds.

| Today (stored-rank form) | Becomes | Beside each child |
|---|---|---|
| `RawRank`, `RawCount` | counted `Raw` (Session group, arrival) | count |
| `AllRank`, `AllCount` | counted `All` (author, arrival) | count |
| `FileRank`, `FileCount` | counted `Files` (author, arrival) | count |
| `RequestRank`, `RequestCount` | counted `RequestRefs` (authored reference, arrival) | count |
| `Visible`, `VisibleCount` | counted `Visible` (visible group, arrival) | count |
| `Parts`, `PartCount`, `PartBytes` | counted `Parts` (origin's arrival, arrival) | count, bytes |
| `Outcomes`, `OutcomeCount`, `OutcomeBytes` | counted `Outcomes` (authored reference, arrival); every outcome is kept | count, bytes |
| `RawPending`, `RawPendingPrefix` | counted `RawPending` (Session group, arrival) | count |
| `RoomPending`, `PendingCount` | the same, exact | — |
| `Resolved`, `RawResolved` (flags) | `Resolutions`: per authored reference, how many resolutions survive | — |
| `Driven` (a flag per reference; the current OMP reset) | `Drives` (reference, arrival); `OmpResets` (Session group, arrival) | — |
| `OpenParts` (one locator) | `Multipart` (multipart scope, arrival) → its origin, or 0 when shown on its own | — |
| `WaitingOpen`, `WaitingParts`, `PendingLast` | `PendingJoin` (part group, created, sequence, arrival) → its origin, or 0 | — |
| — | `OutcomeResets` (authored reference, arrival): the latest-only outcomes that replace those before | — |
| — | `FailedResults` (reference, arrival): failed drive results, reconsidered when a drive comes or goes | — |
| `Pending`, `PendingRefs`, `RawRetire` | removed: a resolution's scope is repaired as below | — |
| — | `Repairs` (scope, position, kind): the repair of a scope carried over steps | — |

What each dependency scope keeps (D-1.2), and what an addition or a removal walks:

| Scope | Kept | Walk |
|---|---|---|
| a latest-only key | `Outcomes` keeps every member, `OutcomeResets` the replacing ones | none: a read starts at the newest surviving reset at or before its boundary |
| a request | `Requests`, `Resolutions` | when the count of resolutions goes between 0 and 1, the scope's requests enter or leave `RawPending` and `RoomPending` |
| a drive reference | `Drives`, `FailedResults` | the failed results between the changed drive and the next surviving drive |
| a multipart scope | `Multipart` in arrival order, `PendingJoin` in created order | from the changed member forward, until a member's origin is unchanged |
| an OMP reset span | `OmpResets` | none: the current reset is the last member |

A change does its own rows in its transaction and queues the walk of its scope in `Repairs`
at its position. Each upkeep step (D-3.1) takes up to 64 rows of queued walks and saves where
it stopped; until `Repairs` is empty the index is read as catching up (D-4). Each walk sets a
row to what the facts now say, so walks that overlap or come late are still exact; a part is
keyed by its origin's arrival, so a walk can move it after the origin is gone. Every other
member is a scope of its own. An addition before the newest arrival is the same
insertion (D-1.3); it moves the index's revision, so a page continuing an older plan is told to
refresh, and nothing is rebuilt.

**The pass** (D-2) builds the counted form in a copy beside the published index, at most 32
facts a step, one step a turn (D-3.1). Its phases:

1. Arrival order over the canonical facts. Every kind is an insertion, so one walk builds every
   derived tree, the created-order join included. "Covered" is an arrival at or before the
   pass's position. A change to a covered fact is applied to the copy in the transaction that
   makes it, so the copy is always the index of the surviving facts up to its position. A
   change beyond the position is left to the pass.
2. Session groups by hash, for the waiting count, as now: begun by the switch, with its own
   position, a covered group taking each change.

The position is committed with each step and with each change applied to the copy. The switch
publishes in one transaction the copy's roots, the frontier they are complete to (the position),
readiness, and the previous roots as retired; the next step frees the retired pages.

**Migration from the stored-rank form.** On its first open by this release a room's stored-rank
roots become its published roots and are read as they are kept today: not changed, not required
to meet D-1, answered marked catching up, a row whose fact is gone left out (D-4). An unpublished
rebuild of the old form is retired, and the pass begins at the first arrival. A daemon restart
resumes from the committed position. A leave, an end or a replacement of the room deletes its
index, position included. At the switch the stored-rank roots are retired and the waiting count
is counted again.

## What is not decided here

- Whether expiry is also grouped on disk by time, so that a batch drops whole pages. D-5 allows
  it and does not require it.

## Proof

Each is a journey through the shipped binary (ADR-018), with a mutant that turns it red on its
own claim.

A red names PRODUCT, quoting what `vox` said or did, or APPARATUS (staging not reached, the
generator died, a watchdog).

1. **An agent keeps working, and is seen working, while its room's history expires.** The
   scratch journey above, committed: a room with a short Session-step lifetime, a Session
   producing large outputs past that lifetime. Every Session hook completes; a step posted
   after expiry has begun is shown on the Session's page while the Session is still running;
   after it stops, `vox room sessions` and the page are complete and unmarked. Mutants, each
   red on "the step was never shown while the Session ran": a multipart removal that rebuilds;
   a migration pass that restarts on a removal.
2. **A second conversation opens while the first room is catching up.** By ruling 6 this is
   not staged. It is found on the decider's Mac after the release, and reported.
3. **Expired steps are not served.** After the deadline a read refuses, a peer that syncs the
   room is not sent the payload, a private page that was waiting is not written, and the step
   is absent from `vox room sessions` and the page, also after a restart. Mutants: the sync
   path without its deadline check; the private page without its.

   That the records, their canonical index rows and their openers leave the live store within
   the minute cannot be seen through a command, since the deadline hides them first. It rests
   on review and on a spike, run and reported: a scratch store read after the minute, with the
   batch disabled as the control. It says nothing of erasure of old pages.
4. **A removal during a migration, with a kill, loses nothing and breaks nothing** (invariant
   6): the kill is staged at the pass's position and at the switch. Mutant: the new copy does
   not take removals; red on the removed step being shown.
5. **Parked work completes on a node with no other traffic** (invariant 8), each case extending
   the journey that already covers its command, each with the mutant that removes its one
   resume, each red on what the person does not get:
   - an admin removal whose room is saving (resume at the save's end): the removed admin is
     still listed;
   - an admin removal waiting for the fold (resume at its publication): the same;
   - governance work left when a sweep ended (`again`, `due`): a member's removal or an
     expired room's end is not applied;
   - a parked private drive, for each of its four waits: the trusted reader is never given the
     Session.

   Key pruning keeping its place before private drive work has no outcome a person sees: it
   deletes superseded receiving keys and no revocation depends on it. It rests on review and
   a spike, run and reported: a scratch store in which the superseded key is gone while drive
   work competes, with the resume removed as the control.

   A further journey revokes the admin while its removal is parked; the removal does not stand
   (invariant 7). Mutant: resume without the authority check.
   `an_end_by_an_admin_revoked_meanwhile_does_not_stand_proof` is extended, not copied.
6. **A room joined with part of its history finishes settling with no other traffic.** Mutant:
   the targeted settlement retry removed; red on the room's history still incomplete.
7. **Views lag and the rules hold.** The existing journeys for invariants 1 to 3 (a removed
   member, a revoked Drive holder, a newly trusted reader, an approval answered once, an OMP
   operation across a restart) are extended to run while the room's views are staged behind.
   Each keeps its own mutant.
8. **Each other rewritten view** (Session rows, recipient floors, the governance fold) has its
   change shown by the journey that already covers it, run with the change it used to rebuild
   on: a second Session changing, a member added, a new governance input mid-fold.
9. **A quiet node is quiet.** A node with no news, no settlement and nothing due starts no
   governance turn. This is a count, which ADR-018 does not let a proof gate on: a spike, run
   and reported, with the daemon's CPU. Erasure of bytes on disk is likewise not a proof here.


## What the build found

- **D-3.1 amended to fairness.** Upkeep that only yielded to waiting writes starved under
  steady writes; one bounded step now runs between a room's writes (D-3.1 as amended).
- **Hidden dependents of the removed general wakes.** Four kinds of work had been moved only by
  the wakes D-6 removed, and each was given its own trigger: admin removal (its room's save
  end, fold publication, policy), recovery of a node's own history (its room's next turn), the
  fold of queued content (marked due by the save or admission that queued it) and retention
  checkpoints (they mark their room's fold as owed).
- **Proof 2** (a second conversation while the first room catches up) is not staged, by ruling
  6; it is to be found on the decider's Mac after the release.
- **Proof 6** (a partly joined room finishes settling with no other traffic) could not be made
  red by its mutant. Its claim rests on review.
- **Proof 9** (a quiet node is quiet), a spike run and reported: retention and checkpoint saves
  were measured at zero on an idle node, but the node still makes saves from loops this record
  does not cover (consent, key pruning, private Session, projection, Session), about 17 a second
  for three rooms.
- **Defects of earlier releases fixed alongside:**
  - leaving a room that had already ended says so again (`59fdfdee9`);
  - a room closed and reopened in the TUI on a running daemon is heard by the peer refused
    meanwhile, with no restart (`d5b49b2a1`);
  - `vox node rename` is carried out by a running daemon, which keeps the node from being
    attached until it ends, never replaces what stands at the new name, and no longer has a
    renamed node's folder recreated or the node made Ready again (`8951befae`, `87e28a796`,
    `a3a87265c`, `37e633146`); the exclusion while a rename runs and the message when the
    daemon stops during one rest on review;
  - a registered agent Session keeps working on a full disk, its held activity reported with
    the disk's own error, and a split entry whose first part was lost drops only its own later
    parts (`1601d37f8`, `7d01d85c5`); this rests on review;
  - a record held back for its key is not reported as an unavailable Session scope
    (`c1b7640a6`);
  - a Session is prepared without waiting for a body its author expired (`a97727e0c`);
  - history a newcomer is catching up on is flushed in groups (`986f14062`, ADR-054 Amendment
    5);
  - two optional proofs were corrected to what the product has done since v0.4.42
    (`150d435c8`).

## Consequences

- One release changes the stored form of the Session views. Rooms are migrated by a D-2 pass.
  v0.4.5's rule holds: no compatibility with an older release's wire is owed; data on disk is
  not deleted or reset.
- The work is large. It is ordered so that each part can be shown alone: D-3.1 and D-4 first
  (agents work again, views may lag), then D-1 for the activity index, then the other views,
  then D-6 and D-7. They ship together (ruling 2).
- Until it ships, a node with a long Session history and steady agent activity keeps refusing
  registrations.

## Links

- ADR-018, ADR-037 (R1, R4), ADR-038 (FX-22, FX-26, FX-47), ADR-044 (C-17, C-18), ADR-047
  (C-77, SO-6), ADR-052 (RG-0, RG-13, Amendment 7), ADR-053 (§2, §3).
- S. Tatham, *Counted B-Trees*, https://www.chiark.greenend.org.uk/~sgtatham/algorithms/cbtree.html
- M. Budiu et al., *DBSP: Automatic Incremental View Maintenance for Rich Query Languages*,
  PVLDB 16(7), 2023, https://vldb.org/pvldb/vol16/p1601-budiu.pdf
- PostgreSQL, `CREATE INDEX CONCURRENTLY`, https://www.postgresql.org/docs/current/sql-createindex.html
- gh-ost, triggerless design, https://github.com/github/gh-ost/blob/master/doc/triggerless-design.md
- Prometheus, storage, https://prometheus.io/docs/prometheus/latest/storage/
