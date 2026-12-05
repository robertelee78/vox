# ADR-052: v0.4.31 Fixes Reproduced Causes, One per Task

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC 2119] [RFC 8174] when, and only when, they appear in all capitals, as shown here.

- **Status**: Accepted (2026-11-20) for v0.4.31 by the decider (ruling 8), after an independent
  review by GLM-5.3 whose one P1 and seven P2 findings are answered in this text. It records
  his rulings of 2026-11-20, listed below, and replaces ADR-040 to ADR-050 and
  `docs/release/v0.4.31.md` as what v0.4.31 builds. Its tasks are tracked in their own GitHub
  Project, in milestone v0.4.31. Nothing in it is built: each requirement is to land with its
  proof, and implementation, acceptance and delivery are recorded on the source-bound issues,
  separately from decision status.
- **Date**: 2026-11-20
- **Deciders**: Robert E. Lee
- **Tags**: stabilization, root cause, KISS, join, trust, sync, agents, status, restart, install,
  store, release
- **Supersedes**: for v0.4.31, ADR-040, ADR-041, ADR-042, ADR-044, ADR-045, ADR-046, ADR-047,
  ADR-048, ADR-049, ADR-050, and ADR-043 except CJ-11, CJ-12 and CJ-17
- **Related**: ADR-007, ADR-012, ADR-018, ADR-023, ADR-029, ADR-035, ADR-043, ADR-051
- **Source**: the evaluation of the 85 tasks of `docs/release/v0.4.31.md`, one verdict per task
  (`regroup/report.md`, `regroup/ledger.md` and `regroup/components/` in the release's evidence
  archive, `/opt/vox-evidence/v0431/`); the reports and receipts named with each cause, in the
  same archive; code read at tag v0.4.30 (commit `8d71ab337`). Nothing was run for this ADR.
  Line citations are the evaluation's; those for C-1 to C-9 were read again while writing it.

## What this ADR sets out to do, and the rulings it carries

**The goal.** People and agents in a room read each other, while agents post all day, a member
is slow, someone joins late, a computer is added, and the daemon is restarted or updated. Each
requirement below removes one cause that was reproduced, with the smallest change that removes
it, and is accepted on a proof that was red before the change.

**The decider's rulings this ADR carries** (2026-11-20; quoted words are his):

1. The 85-task plan is not built. "85 open tasks seems .. like we're throwing darts at the wall
   -- none of that convinces me we know the true root cause ... none of that convinces me we
   know what to fix or how". "I need a real RCA and plan".
2. **KISS.** "The current mess we are in is because we have a tendency to over engineer things
   and turn Problems into worse problems with rube goldberg foot guns -- KISS is the law now".
   (RG-0)
3. One cause per task. He asked for a plan of "more like 5-10 tasks" and, shown that two of
   nine each held three unrelated causes, chose one cause per task, with one more task for
   computers: fourteen. The measurement of ruling 4 then made the sync task two, RG-5 to
   measure and RG-6 to build. (RG-1 to RG-15)
4. Sync is chosen by measurement. He chose: fix what blocks both methods first (the join veto,
   the trust change, key delivery), then measure both and choose; nothing is built on sync
   until one passes. This replaces the choice of the replacement recorded in ADR-045 R-15.
   (RG-5, RG-6)
5. The release bar. He chose: the busy-room journey, the restart and update journey, and the
   install journey, on the shipped assets, in VMs; no soak. This replaces ADR-045 R-9, R-12 and
   R-13. (RG-15)
6. Three of his answers of 2026-11-13 are changed: a Linux node gets no TPM-sealed credential
   (RG-11); there is no `vox factory-reset` in this release (RG-10); the 13-journey fleet and
   the designs listed under "Not built" are not built. One is confirmed: removing a computer
   evicts its nodes from rooms (RG-8).
7. "we use ADRs for the documentation": this ADR, not a release plan, is the planning source of
   the v0.4.31 tasks.
8. Acceptance. Shown the draft with its fifteen requirements, without a `vox node compact`
   command or a `vox status --sync` flag, and with the smaller change built if both sync
   methods pass: "yes, get the adr updates landed on main, do the work needed to get
   https://github.com/robertelee78/vox/milestone/35 ready for exexcution with the new tasks,
   then get https://github.com/robertelee78/vox/milestone/35 landed (the new work)".

**Earlier rulings that stand**, because they say what a person gets: no fix without a
reproduced cause, and a reproduction that also appears without its trigger is not evidence
(ADR-045 R-5, R-6); a join is admitted by one member (ledger row 37); a trust change that
cannot finish in one room blocks posting only in that room, and "nothing is sent that the
removed member should not read" (row 35); "people should be able to leave a room that has
already been ended" (2026-11-12); a rejoin is a fresh join (row 34); "one save, one trip" (row
74); every post within 5 seconds, with the 99-of-100 time recorded and no target until it is
measured (rows 80, 81); Session steps are kept two days (row 49); a member that cannot be
connected to reads `offline, last seen <dur> ago` (row 27); no room-repair command (row 22);
claims made on v0.4.30 are kept across the update (row 44); a root with no service manager gets
its daemon back at the next client and says `unsupervised` (rows 46, 47); Vox never writes a
passphrase file on its own (ADR-038 FX-34); a private Session record carries one signature, the
author's (ADR-047 Q2); a store reported corrupt is left untouched (ADR-047 Q5); existing stores
are never reset (ADR-047 Q6); an agent turn that ended with no decision after news was shown
stays uncertain, says so in one sentence, and is never shown again (rows 36, 79); a key
package's sealed body is kept by members only, and an anchor that is not a member stores and
forwards nothing (row 40); all machines move to v0.4.31 together (row 18); an incident with no
reproduced cause ships named as open, and nothing is captured on the decider's Mac (ADR-045
R-11); a verifier runs the release journeys itself (row 52); nothing runs on his machines, and
VMs on this Mac use at most 20 vCPU and 48 GB and stop within 30 s (R-3, R-10, R-11).

## Context: what was reproduced

Status words: **KNOWN** = reproduced on a release binary, or read at the tag, with where;
**INFERRED** = fits the evidence, not reproduced; **UNKNOWN** = not explained. Every recorded
run below had free disk except C-12's.

| # | What the person sees | The rule in the code at v0.4.30 | Recorded |
|---|---|---|---|
| C-1 | Members are connected and nothing arrives | A fetch needs four round trips before its first message. It is discarded one second after it was built if its author has posted again (`actor/bounded_sync.rs:18`, `:4108-4121`) | KNOWN. v0.4.30 asset, relay at 75 ms a hop, author at 2 posts a second: the reader holds 3 of 677 posts; direct on loopback, 542 of 542. v0.4.29 fails alike (`rca-RcaWedge`) |
| C-2 | `cannot join: remote admission may have occurred, but its acceptance could not be verified and saved` | Every connected member must answer the join's seat question within 5 s (`seatstream.rs:48`, `:219-221`) | KNOWN. v0.4.30 asset: a join through a fast member fails in 6.4 s while another member's process is paused 1.5 s in every 3 s; 10 of 12 earlier joiners fail (`arm-repair`) |
| C-3 | Every post on the node is refused `computer trust changed while this command was being applied`; rooms read `trust withdrawal is incomplete` or `authored save worker stopped` | A trust change reserves every open room and walks them in turn. One room's error marks every reserved room failed (`actor/policy_save.rs:172-182`, `:1384-1389`; `channel/pending_text.rs:748-761`); the node is never recorded current; nothing runs the pass again until the next policy event. The pass also needs every room to have no write in flight (`actor/trust_save.rs:628-701`) | KNOWN. v0.4.30 binary, a left room that still holds a removed computer's node: the node stays `applying`, every post is refused, 49 `attention waits for current computer trust` lines (`plan-D`, rig26). The decider's IO machine logged the same pair of messages |
| C-4 | After a daemon restart an agent conversation never gets room news again: `delivery in this conversation is uncertain; start a new native OMP conversation` | After it reads the turn's decision, the hook reads live daemon state again before it finishes (`agent_hook.rs:3596-3601`); a stopping daemon makes it exit 1, and the extension refuses the conversation from then on (`omp-extension.ts:259-265`, `:516-520`) | KNOWN. Published v0.4.30 Mac asset: `vox daemon --restart` during a held turn; hook exit 1, then 78; a later post reaches the node and is never shown (`adr050/f/timeline.log`) |
| C-5 | Status says healthy while a room receives nothing | A round that brought nothing counts as a completed sync (`actor/bounded_sync.rs:4050-4063`); health is computed from rounds and connections | KNOWN. Every surface was green for three hours while a node was cut off (`rca-systemic`) |
| C-6 | A restart causes two outages; sessions print `node … is unavailable` | The restart stops the old daemon, waits, then starts the new one (`update/restart.rs:516-527`); a hook that finds no daemon in that gap starts its own (`daemon_client.rs:123-136`) | KNOWN. A hook started a daemon 0.4 s into the gap and the real replacement restarted it again; five daemon generations in 23 s (`rca-RcaSessions`) |
| C-7 | A prompt typed during an update gets no room news | A client refuses a daemon of another package version though the protocol number matched (`daemonipc.rs:2271-2282`) | KNOWN. 0.4.29 to 0.4.30: `Vox's daemon is 0.4.29 and this vox is 0.4.30` (`rca-RcaSessions`, run b2) |
| C-8 | After a profile was started over, the node's store belongs to the old identity | A store rewrite renames over the path string it was opened with (`store.rs:792-794`, `:876`), so a daemon still running on the old profile writes into the new one; a store is compared with its vault only at unlock | KNOWN on the v0.4.26 binary, and on the decider's Mac (a 2.1 GB store in a new node); not run again on v0.4.30 (`rca-RcaStore`) |
| C-9 | Linux install prints `the installed binary did not run`, and the previous binary is gone | ADR-051's causes: no libc floor in the build; the installer replaces before it runs the candidate (`install.sh:367-381`) | KNOWN (ADR-051) |
| C-10 | A Linux node needs its passphrase after every daemon restart | A typed unlock keeps the secret nowhere a new daemon can read it (`client.rs:866-873`, `keychain.rs:155-182`) | KNOWN (`rca-RcaSessions`, run c1) |
| C-11 | A computer reachable only through an anchor never learns a new node of its group | Computer management keeps only the anchors of the process that started the daemon; an anchor added later reaches the nodes only (`computer/pairing.rs:413`; `host.rs:1064-1073`) | KNOWN. v0.4.30 asset: red; red with `vox anchor add`; green in 3.0 s with the one change of starting the daemon with `--anchor` (`rca-relay-only`) |
| C-12 | After a full disk is freed a node receives nothing, and leaving a room fails | A sync cleanup that failed to save is kept for good and counts against a node-wide limit of 12; at 11 no round starts (`actor/bounded_sync.rs:580`, `:1789-1810`, `:1854-1860`). Leaving a room with such a cleanup fails (`actor/leave_save.rs:1467-1488`) | KNOWN on a 64 MiB image on macOS and on Linux (`rca-RcaSchedStall`; `fleet-exp/receipts/E9a-attempt6-MEASURED`) |
| C-13 | Stores grow to gigabytes | Every Session change rebuilds every Session's rows; a step stores its body twice and two signatures; a small row beside a large value takes a whole page; each abandoned fetch writes proof rows that are never removed | KNOWN, measured (`rca-StoreSize`, `rca-RcaChurn`) |
| C-14 | Status and posts lag while agents step | Session steps and attention commit on the actor and the daemon's two runtime threads; attention reads take the store's writer; every view update walks up to 1,000 unread rows that nothing reads (ADR-044's Context) | KNOWN on an instrumented build. On the v0.4.30 asset with ten sessions: 3 and 2 posts over 5 s of about 5,350; status at most 1.3 s (`perf-baseline`) |

**The busy-room case has never passed on any build.** A busy room, one slow member, a late
joiner: v0.4.30 fails the join (C-2). The repair of today's sync and the replacement prototype
both got past the join and both failed: the newcomer held the slow member's posts within 8 s and
could not read them, because the slow member never applied the newcomer's grant and never sent
its key (`arm-repair`, `arm-replace`). The replacement cut a quiet room's catch-up from 50 s to
about 2.5 s; it does not reach that failure. So the join, the trust change and key delivery come
first, and the sync method is chosen after they are fixed (ruling 4).

**Not explained (UNKNOWN), and not fixed by guess:** whether C-1 is what stopped the decider's
rooms (it needs about 250 ms an answer; that was never measured on his machines); why a key is
still not sent after the grant is applied (fix-list item 100; the 30 s fallback exists at
`actor.rs:16196-16255`); a node's actor blocked 136 to 214 s at the own-history fence (item 89);
the Mac's outage of 2026-11-12 (item 60; clearing backoff on a new connection is already done at
`actor.rs:16881-16912`); the relay wait of 60 s before it fails (item 95); the app's refused
pairing code (item 35); who stopped the Mac's daemon, and why its login item was not running
(item 47); why beast took minutes to reopen its rooms; what made an update report `did not
quit within 30 seconds` (item 46; RG-9 stops judging the quit by a cached flag, which is wrong
whatever the trigger was).

## Terms

- **The busy-room journey**: RG-1's proof.
- **Slow member**: a member made slow outside the product: its serving process paused 1.5 s in
  every 3 s, or its path delayed so that each answer takes 300 ms or more.
- **Red, green, mutant**: as ADR-018. A proof is red on v0.4.30, green on the candidate, and
  red again on its own assertion when the named change is undone.

## Requirements

Each requirement gives the rule, why, the change, and its proof. "Carries" names the tasks of
`docs/release/v0.4.31.md` whose failures it answers; `regroup/ledger.md` has the verdict on each.

- **RG-0. KISS is the law.** A change MUST remove a reproduced cause, and MUST be the smallest
  change that removes it. A registry, protocol, store format, ledger, journal, scheduler or
  framework MUST NOT be added unless a requirement here cannot be met without it, and the task
  that adds it says why. Where a cause is UNKNOWN, the task traces it and changes nothing until
  it is known. One requirement carries one reproduced cause; smaller faults found in the same
  code ride with it. *(Amended 2026-11-23 by ADR-053: for sync and storage, one design fix replaces one cause per task; KISS stands.)*
  - *Why*: ruling 2. The 85 tasks came from 300, from eleven ADRs of 1,400 to 4,000 lines each;
    17 prescribed a fix the evidence does not support, and 8 were diagnostic only, 4 of them
    with no known cause.

- **RG-1. One busy-room journey, with a timeline, decides the room requirements.** One proof
  MUST stage: a room of at least 300 entries, three authors each posting once a second with
  agent Sessions stepping, six earlier late joiners, one slow member, and a newcomer that joins
  through a fast member. It runs on the shipped binary with free disk. For each member it MUST
  record, from what the product itself reports, when the newcomer holds that member's post,
  when the member has applied the newcomer's grant, when the member's key is delivered, and
  when the newcomer shows the post; and the same toward the newcomer. Its verdict is counted in
  posts, never in seconds: red when a member has made 100 posts since the join and the newcomer
  shows none of them, naming the first step of that member's timeline that did not happen;
  green when every member's posts are shown both ways and, after the authors stop, every
  acknowledged post is shown on every member.
  - *Why*: the case has never passed, and three earlier rigs gave wrong answers: a reader that
    never paged (`arm-repair`), a slow member made by a knob build and not the shipped binary
    (fix-list item 83), and a quiet loopback room.
  - *Change*: none in the product. The reader MUST page until it finds the row or reaches the
    room's start; the journey MUST show its slow member was slow; a staging it did not reach is
    APPARATUS.
  - *Proof*: extends `a_newcomer_reads_the_whole_history_proof.rs`. Red on v0.4.30: the join
    fails (C-2). Its own check: a row planted first in a 5,000-row room is found.
  - *Carries*: B03, B77 (the unsent key is traced on this timeline before anything is
    changed).

- **RG-2. A join is admitted by the member it goes through.** A connected member that does not
  answer the seat question MUST NOT fail a join; it learns of the newcomer as an offline member
  does. The room's member cap (ADR-007 G-22) MUST still hold.
  - *Why*: C-2; ledger row 37.
  - *Change*: `seatstream::Asked::Unanswered` no longer fails the join (`seatstream.rs:219-221`;
    `actor.rs:3470-3555`).
  - *Proof*: the busy-room journey reaches its newcomer's join and passes it. A room one below
    its cap, two newcomers joining at once through two members: one is admitted. Mutant: an
    unanswered member fails the join again.
  - *Carries*: B42.

- **RG-3. A trust change applies room by room, and a room that cannot finish blocks only
  itself.** A trust change MUST NOT reserve, wait for or mark any room but the one it is
  working in. The node is current once its keyring is saved. A room whose withdrawal is not
  finished MUST refuse its own posts, saying why, and MUST release no key, until it is finished;
  no other room is refused. A room this node has left owes nothing. An unfinished room MUST be
  finished when it can proceed, with no restart and no new policy event.
  - *Why*: C-3; ledger row 35. The fence is not optional: today the whole node is refused so
    that a removed member reads nothing new; the per-room refusal keeps that for the one room
    that still owes it.
  - *Change*: `release_rooms(.., poison = true)` over every reserved room goes
    (`actor/policy_save.rs:172-182`, `:1384-1389`); the all-room reservation and its
    no-write-in-flight condition go (`actor/trust_save.rs:628-701`); the applied revision is
    stored after the keyring save.
  - *Proof*: extends the trust journey of `nodes_of_one_daemon_proof.rs`. Red on v0.4.30: rig26
    (C-3). Green: with a left room holding a removed computer's node, a new node is created on
    another computer of the group; the node becomes current and another room posts. A room held
    unfinished (a `test-knobs` build): the withdrawn node shows nothing posted there after the
    withdrawal, the poster is told why, and a member that asks that room for a key gets none
    until the withdrawal is finished, then gets it. Mutants: mark every reserved room again;
    let the unfinished room post; let the unfinished room release a key.
  - *Carries*: B19, B20, B21, B22, B24, B80, B81.

- **RG-4. A "not yet" is retried by whoever was told it, and no refusal ends a conversation.**
  At these four places, each KNOWN:
  1. *The agent turn.* Once the turn's decision is read, the hook MUST save it and finish from
     what it already read. A refusal or a stopped daemon after that MUST NOT make the
     conversation uncertain: the next hook finishes it (`agent_hook.rs:3596-3601`;
     `omp-extension.ts:259-265`). A turn with no decision is unchanged (rows 36, 79); amendment
     4 replaces that for v0.4.40: its room news is shown again.
  2. *Session registration.* A write that finds the registration lock held MUST wait for it; a
     rename or a room move is acknowledged only once saved (`wake.rs:769-815`, `:930-955`).
  3. *A sibling node starting.* The daemon-wide gate MUST be held only while policy is
     installed, not through the reopening of rooms, and a Session opening refused by it MUST be
     tried again when it frees (`actor/startup_save.rs:420-459`, `:601-630`; `host.rs:2176-2212`).
  4. *The key request.* The refusal `room governance is refreshing` MUST be one typed refusal
     that the retry recognises, and an abandoned attempt MUST be cleared
     (`channel/history/read_resource.rs:91-102`; `channel/key_package_queue.rs:644-646`).
  Two faults in the same hook code ride with this task: a session in a linked worktree MUST be
  offered its repository's room (`room_map.rs:309-339`), and the `vox agent room --none` refusal
  MUST say who may change the room map (`agent_room.rs:127-138`).
  - *Why*: C-4; fix-list items 28, 29, 30, 31, 65, 97, 99.
  - *Proof*: the journey that drives the real OMP extension. Red on v0.4.30: run f (C-4).
    Green: a daemon restart during a held turn, then a post: it is shown, once. Nine sessions
    restarted together print no `session registration is busy`. Mutants: one per place.
  - *Carries*: B08, B09, B10, B23, B37, B67, B68, B76, B85.
  *(Amended 2026-11-28, amendment 1, merged in pull request #1424 (merge commit `516c08746`): the
  plain `vox room read` already waited through saved-history refreshing; `--hashes`, reply
  resolution by hash prefix (`--re`) and operation-context lookups in `vox room tail --json` now
  wait the same way, and `vox up` and `vox lan up` use the existing preparation wait. See
  "Amendment 1 (2026-11-28)".)*

- **RG-5. The sync method is chosen by measurement.** After RG-2, RG-3 and RG-4 land, the
  busy-room journey MUST be run on two builds: today's method with two rules changed (a fetch
  in flight is never discarded because its author posted again; each peer has its own turn),
  and the replacement prototype (branch `proto/range-sync`). No sync change lands in the
  product before that. If one passes, it is built. If both pass, the smaller change is built
  (RG-0). If neither passes, nothing is built on sync: the first step the timeline shows
  missing is the next cause, and the decider is told. *(Superseded 2026-11-23 by ADR-053: neither passed; the sync is built by ADR-053's Order.)*
  - *Why*: ruling 4. Both methods failed for causes outside sync.
  - *Proof*: the two verdict lines of RG-1's journey, with each build's commit.
  - *Carries*: B38.

- **RG-6. Sync makes progress.** With the method RG-5 chose: a message a member holds is shown;
  a missing body is asked for until it arrives; a slow peer delays only itself; a newcomer
  reads the room's recent messages at once and older ones when a person pages back, and is
  never made to read from message one (the decider, 2026-11-13, ledger row 63). Whichever
  method is built, a key package's sealed body is kept and served by members only (row 40).
  - *Why*: C-1; fix-list items 1, 2, 4, 7, 10, 12.
  - *Proof*: the busy-room journey green on the candidate. The relay act of
    `key_package_proof.rs` at 75 ms a hop: red on v0.4.30 (3 of 677), green when both sides
    show every post. A reader 8,000 entries behind catches up. A node that left and rejoined
    posts at once. Mutant: discard a fetch when its author posts again.
  - *Carries*: B39, B40, B41, B43, B45.

- **RG-7. Status, words and the log say what happened.**
  1. A round that brought nothing MUST NOT count as a sync, and a message counts as held only
     when it can be shown (`actor/bounded_sync.rs:4050-4063`).
  2. Each room's line in `vox status` MUST say what it rests on: through which message it has
     received each member. A room where a connected member has posted 20 messages this node
     does not hold reads `not receiving`. The app's room row shows the same verdict.
  3. No message blames trust, the passphrase or a worker for a sync or disk cause: `authored
     save worker stopped`, `a join did not complete` for a settlement, `has not trusted you`
     before trust has arrived, and `usually the room passphrase is wrong` for a member's disk
     are replaced (fix-list items 24, 50, 52). A member whose daemon answers and whose node is
     not attached reads `not attached`, not unreachable (item 56).
  4. The daemon log MUST keep 24 MiB (row 25), MUST NOT be cut at open
     (`daemon_log.rs:44-47`), and a repeated line records when it last happened.
  5. A desktop notification that blocks MUST NOT hold up the next notice; a machine with no
     notification service logs that once (`notify.rs:134-159`).
  - *Why*: C-5; without it the next failure is again found by reading code.
  - *Proof*: extends `vox_status_shows_the_node_proof.rs`: a member that advertises posts and
    serves none. Red on v0.4.30: `last sync 0s ago`. Mutant: count an empty round.
  - *Carries*: B25, B26, B27, B28, B47, B48, B49, B50, B51.

- **RG-8. Computers.**
  1. Computer management MUST use the machine's current anchors, as its nodes do, without a
     restart (ADR-043 CJ-17, built as written).
  2. Pairing with no address to reach MUST say so at once, and whoever holds a half-made
     pairing can close it at once (fix-list items 33, 75).
  3. `vox computer status` MUST open with where this computer stands and what to run next
     (item 34).
  4. `vox computer remove` MUST ask once, MUST never offer the removed computer's nodes for
     trust again, and MUST evict them from the rooms this computer administers through the
     existing `vox room remove-member` (ADR-007 G-28), unless `--keep-rooms`. The choice is
     saved with the removal before any eviction; evictions resume after a restart; a member
     already gone is done; an eviction a room cannot take yet is tried again when the room
     next opens; where no local node may evict, status names the room, the node and the
     command. ADR-043 CJ-11 and CJ-12 hold the cases; where they wait on ADR-040's registry,
     this text binds (the decider, 2026-11-13 and 2026-11-20).
  5. A refused `vox room pause` MUST name the node that can pause and the command (item 37).
  6. The app's refused pairing code (item 35) and the invite that does not answer at once
     (B61) are UNKNOWN: each is traced before any change.
  - *Why*: C-11; ruling 3.
  - *Proof*: extends the pairing journey of `nodes_of_one_daemon_proof.rs`. Red on v0.4.30: the
    relay-only run with `vox anchor add` (C-11). Mutant: drop the delivery of anchors to
    computer management. Removal: after `vox computer remove` and a daemon restart, the
    computer's nodes are in no room this computer administers and are not offered.
  - *Carries*: B61, B62, B63, B64, B65, B66, B84.

- **RG-9. A restart is finished by something that outlives its caller.** The replacement daemon
  MUST be started before the old one is stopped, and a client that finds no daemon while a
  restart is in progress MUST wait for it, not start one. A daemon stopped by a signal it did
  not ask for is brought back by the login item or user unit where one is enrolled, and by the
  next client where none is (rows 46, 47). A daemon stop logs who asked, the trace item 47
  lacked. `vox update` on a Mac keeps the old daemon serving until the bundle is swapped, and
  judges the app quit by its process, not by a cached flag.
  - *Why*: C-6; fix-list items 41, 46, 47, 81.
  - *Change*: `update/restart.rs:516-527`; `daemon_client.rs:123-136`;
    `update/bundle.rs:1129-1181`, `:3925-4008`.
  - *Proof*: extends `the_daemon_and_its_nodes_proof.rs`. Red on v0.4.30: a prompt typed during
    a restart starts a second daemon. Green: one daemon generation, the prompt's turn gets its
    news, and a restart whose caller is killed still leaves a daemon serving. Mutant: stop,
    then start.
  - *Carries*: B05, B06, B12, B17, B78.

- **RG-10. A version change or a rebuilt profile never crosses identities or drops claims.**
  1. A client MUST work with a daemon of another package version when their protocol numbers
     match (`daemonipc.rs:2277-2282`; `omp_watch.rs:92-116`); `vox update` still checks the
     version it installed.
  2. Claims MUST be compared by a claim-rules number that changes only when the claim rules
     do, not by the package version string, and claims made on v0.4.30 are kept
     (`coord.rs:878-881`; `vox-agentcomms/src/version.rs:123-130`). The control-protocol number
     is the client's contract with its daemon, not the room's, so it does not serve.
  3. A daemon MUST write only into the profile directory it opened, never to whatever a path
     string names after that directory was replaced: the store rewrite, pause locks,
     decisions, files and pulls alike (`store.rs:792-794`, `:876`; `rca-RcaStore`). A store
     MUST be compared with its vault before any write (`profile.rs:269-318`).
  4. A conversation registered as one identity MUST NOT act as another: after its node is
     rebuilt under the same name it is refused in plain words (`omp_fence.rs:218-281`).
  5. A daemon restart prints one `reconnecting` line in a conversation, not `node … is
     unavailable … vox node create` (`omp_watch.rs:273-274`).
  6. A conversation whose OMP process has exited is ended once and removed (fix-list item 42).
     How Vox knows the process exited is traced first: a stopped watcher is not proof.
  - *Why*: C-7, C-8; fix-list items 40, 42, 43, 44, 45, 48.
  - *Proof*: extends `update_proof.rs` and `the_daemon_and_its_nodes_proof.rs`. Red on v0.4.30:
    run b2 (C-7); a profile directory replaced under a running daemon whose leave then
    completes (C-8). Mutant: one per rule.
  - *Not built*: `vox factory-reset` and `vox agent session rebind`.
  - *Carries*: B07, B13, B14, B15, B16, B79.

- **RG-11. Linux installs, and stays unlocked across a daemon restart.** ADR-051 is built as
  accepted, its proofs running as RG-15's install journey. A Linux node unlocked by a typed
  passphrase MUST come back Ready after a daemon restart, update or crash with nothing typed,
  its secret held in the kernel keyring. After a reboot it comes back from a passphrase file
  the person chose, or says `Locked` with the command to unlock. The installer writes
  `/etc/sysctl.d/90-vox.conf` when run as root and otherwise prints the commands (ADR-044 Q3).
  - *Why*: C-9, C-10; fix-list items 19, 39, 91.
  - *Proof*: `install_sh_proof.rs` and `update_proof.rs` as ADR-051 LB-6; a Linux node, a
    daemon restart, `vox status` reads Ready. Mutant: do not store the secret.
  - *Carries*: B02, B54, B69, B70, B71.

- **RG-12. No store commit runs on the actor.** Session steps and attention commit off the
  actor and off the daemon's two runtime threads; attention reads take no writer; the view no
  longer walks unread rows nothing reads; a restarted room's refresh walks only its own Session
  records and schedules its next batch itself. With ten agent sessions stepping, `vox status`
  answers within 1 s and every post returns within 5 s.
  - *Why*: C-14; fix-list items 15, 16, 18, 68; rows 74, 80, 81.
  - *Change*: `actor.rs:8740-8788`, `:23306-23351`; `channel/attention.rs:173-175`, `:206-208`,
    `:382-393`, `:597-600`; `channel.rs:8833-8861`; `channel/pending_session.rs:1402-1494`.
  - *Proof*: extends `a_post_answers_promptly_while_a_peer_posts_proof.rs` and
    `a_daemon_reopens_its_rooms_proof.rs`. Red on v0.4.30 (`test-knobs`): status does not answer
    within 1 s while a flush is held with a step in flight. Mutant: commit the step on the
    actor.
  - *Carries*: B11, B18, B52, B53.

- **RG-13. A store grows with what it holds.** A change to one Session MUST rewrite only that
  Session; a Session step stores its body once and one signature; a small row MUST NOT take a
  whole page; fetching writes no proof rows (an in-memory cache of at most 8 MiB, ADR-044 Q2);
  Session steps are kept two days by default, not seven, and an admin's own setting holds (row
  49); a store with more than twice the space it uses is compacted at daemon start; `vox
  status` shows each store's size and the free disk. Existing stores keep working and are
  converted in place only where one of these changes needs it. *(Amended 2026-11-23 by ADR-053: "fetching writes no proof rows" is narrowed by MP-7; compaction at daemon start is replaced by MP-15; per-message residue by MP-14 and MP-16.)*
  - *Why*: C-13; fix-list items 20, 22, 25, 76 to 80.
  - *Proof*: extends `retention_proof.rs`. Red on v0.4.30: the pages written for one step grow
    with the number of other Sessions in the room (100 against 1,500), and a new room keeps
    steps seven days. Green: with a `test-knobs` clock step, a step older than two days is
    gone and an admin's own setting holds. Mutant: rebuild every Session.
  - *Carries*: B44, B55, B56, B57, B58, B60, B82.

- **RG-14. A full disk recovers, and leaving always works.** A sync cleanup that failed to save
  MUST NOT count against any other room, is tried again when its room can save, and is dropped
  when its room is gone. A store recovers in place when writes succeed again, leaves no
  `.failed` copy, and says the disk is full. `vox room leave` MUST succeed at once in every
  state, an ended room included; an ended room is deleted. A left room's hidden copy is kept
  two days, not seven (row 58). A store that cannot be read is left exactly as it is.
  - *Why*: C-12; fix-list items 21, 23, 27, 64, 85, 86, 94.
  - *Change*: `actor/bounded_sync.rs:1789-1810`, `:1854-1860`; `store.rs:658-711`, `:767-914`;
    `actor/leave_save.rs:1338-1354`, `:1467-1488`, `:1555-1577`.
  - *Proof*: extends `a_sync_failure_names_its_reason_proof.rs` and
    `a_room_can_be_left_and_ended_proof.rs`. Red on v0.4.30: two fill-and-free cycles on a
    64 MiB image, then nothing is received and a leave fails (C-12). Mutant: count failed
    cleanups again.
  - *Carries*: B29, B30, B31, B33, B34, B35, B36, B46, B83.

- **RG-15. The release bar.** v0.4.31 is released only when three journeys are green once, on
  the assets that ship, in VMs on this Mac: the busy-room journey (RG-1); the restart and
  update journey (RG-9, RG-10, with RG-4's agent turn); the install journey (RG-11). A
  verifier that wrote none of the changes runs them itself; the author's receipts are not its
  evidence (row 52). There is no soak and no fleet. CI stays compile-only. The release notes
  name every UNKNOWN above as open.
  - *Why*: ruling 5; ADR-018.
  - *Carries*: B01, B04, B32, B73, B74, B75.

## Order

RG-1 first. RG-2, RG-3 and RG-4 are accepted on it and do not wait for each other. RG-5 needs
all three; RG-6 needs RG-5. RG-8 needs RG-3. RG-7 and RG-9 to RG-14 wait for nothing. RG-15 is
last.

## What this ADR supersedes and amends

- **ADR-040, 041, 042, 044, 045, 046, 047, 048, 049 and 050** are superseded for v0.4.31. They
  stand as the record of the failures found and the designs considered. A requirement of theirs
  binds only where this ADR names it; a task MAY take a design from them where RG-0 allows.
- **ADR-043** is superseded for v0.4.31 except CJ-11, CJ-12 and CJ-17, which RG-8 builds; where
  CJ-12 waits on ADR-040's registry, RG-8's text binds.
- **ADR-051** stays accepted. Its proofs run as RG-15's install journey, not as ADR-045's J7
  and J11.
- **`docs/release/v0.4.31.md`** is superseded as the build plan. Its tasks B58, B59, B72 and
  every task's prescribed fix are not built as written; `regroup/ledger.md` says where each
  failure went.
- **ADR-045 R-9, R-12, R-13 and R-15** are replaced by rulings 4 and 5. ADR-045's amendments of
  ADR-018 §10.2 and §10.9 fall with it, except that a verifier runs RG-15's journeys itself.
- **AGENTS.md**, "Releases": the KISS rule is added, in the decider's words.

## Not built

Each was a design of ADR-040 to ADR-050. None is built unless a requirement here turns out not
to be meetable without it (RG-0):

- the per-node registry of waiting work, the two-lane scheduler, and the status `waiting` block;
- the reserve that refuses saves before the disk is full;
- the departure carry records and withdrawal journals for leaving a room;
- the full agent-turn journal;
- the 13-journey fleet, its build stages and the soak;
- the replacement sync and its creator summary, unless RG-5 chooses it;
- the TPM-sealed Linux credential, `vox factory-reset`, and `vox agent session rebind`;
- a `vox node compact` command, and moving the sync counters to `vox status --sync`;
- a first-start conversion of every store.

## Consequences

- Fifteen requirements replace 85 tasks. Each names its cause, its smallest change and its red.
- The busy-room journey is the one place the room requirements are judged, so a fix that moves
  the failure one step along is seen as that.
- The sync decision waits for RG-2 to RG-4 and one measurement. If today's method passes, the
  replacement is never built.
- The release is judged on three journeys. What the fleet and the soak would have caught under
  faults nobody staged is not caught; the UNKNOWN list says what is open.
- Removal with eviction (RG-8) is the one new behaviour in a stabilization release.

## Amendment 1 (2026-11-28): the commands that failed at once on a preparing or refreshing room wait as the plain read does

*(Added 2026-11-28, amendment 1.)* Merged in pull request #1424 (branch `fix/sweep6`, one squashed
commit `08ec7b2aa` on main `695db44c4`), merge commit `516c08746a16fd9da141672c100a8e31f52e08fa`
on main, whose tree is that of `scratch/sweep6-land` at `8761dd46f`. Sources, in
`/opt/vox-evidence/v0431/`: `exec/found-reds.md` entry 163 (both rows), ledger 43 and its closure
note; `release/regress6/Transients.md` and its review `Transients-review-1.md` (round 1; rounds 2
and 3 concern the terminal app, ADR-028); `pr-body.md`; `simple-sync/review/STATE.md` (pass 7b).
Code at main `516c08746`, under `crates/vox-tui/src/`. Nothing was built or run for this record.

- **What was found** (sweep pass 6; `Transients.md`). (1) Right after a join, `vox room read
  <room> --hashes` failed at once with "the room is refreshing saved history; retry", while the
  plain read waits for that same answer: PRODUCT, older than this week. The red log does not tell
  whether the room was finishing the retention work its join left pending or a change of its
  classification revision. Ledger 43 recorded the same refusal on a created room, before its
  closure on 2026-11-22 (`exec/found-reds.md`, closure note). (2) `vox up <room>` gave up at once
  on a room still preparing ("that room is preparing its saved history"), as the node reattached
  after `vox forward` exited, where `room_of`, the room verbs' resolver, waits: PRODUCT, old. (3)
  `vox service add` refused "a previous change to this room is still being applied": the refusal
  ruled to stay in v0.4.31 (ledgers 17 and 25), met more often now: APPARATUS. In tsr3 the first
  request was refused about 30 ms after it was asked, and the next, after a 500 ms sleep,
  succeeded; how long the refusal lasts was not measured.
- **What is built.** RG-4's rule, that a "not yet" is retried by whoever was told it, applied to
  the command line: the plain read's wait (`room_page_waiting`) becomes `history_waiting`
  (`room_cli.rs`; the same poll, the same 15 s bound `START_WITHIN`, the same message) and is used
  by the plain read, `--hashes` (`order`), `--re` by printed hash prefix and the `vox room tail
  --json` operation-context lookup. In `tunnel_cli.rs` `open_named_room`, a preparing room is
  handed to the existing waiting resolver, `room_cli::room_of`, so `vox up <room>` and `vox lan up`
  wait for it; state-only commands (`room_of_now`) keep their non-waiting behaviour. The manual
  changes with it (`docs/manual/rooms.md`, `docs/manual/services.md`).
- **Named, not fixed**: "The terminal app, the Mac app, the agent hook's count, and `vox room
  read --since`/`--tag` still answer at once while a room is refreshing" (`pr-body.md`).
- **Proofs changed** (`pr-body.md`): `a_room_bound_service_carries_real_bytes_through_the_real_binaries`
  (`service_rehearsal_proof.rs`) asks `vox service add` again every 500 ms while it answers "a
  previous change to this room is still being applied", at most 90 s, its assertion and message
  unchanged; and the hash-reading helper in `a_newcomer_reads_the_whole_history_proof.rs`
  recognises the refusal as the command's last line, because the new wait adds a line before it
  (the review's P2: otherwise "a refresh lasting beyond 15 seconds now fails that proof
  immediately despite its remaining 120-second retry budget").
- **Proof.** After the change, alone: the service act green (tsr3, as above), the relayed-UDP act
  green (tud3) and the Swift-app act green (tsw3); in neither
  of the last two did the window occur, so neither new wait was met in a run. On the integrated
  tree, pass 7b (`149a3bd0e`): green `a_cli_failure_tells_the_truth_proof` 5 of 5, `ffi_swift`,
  `udp_tunnel` 8 of 8, `service_rehearsal` and `room_verbs` (`simple-sync/review/STATE.md`).
  Rests on review: the two new waits, "the busy moment did not recur in the green runs"
  (`pr-body.md`).
- **Review** (`Transients-review-1.md`, RevCli, source review only). At `bc21a0761`: one P2 in the
  newcomer file's helper, quoted above; "Otherwise, source review found the shared
  polling/bound, timeout refusal, cancellation, daemon-stop handling, JSON shape and manual
  descriptions consistent." Round 2: "Earlier CLI-wait P2: **closed by `dcc2b58cd`**".
- **Built**, in pull request #1424 (merge commit `516c08746`): `bc21a0761` (`scratch/transients`),
  merged into the integration branch at `dfa2516f9`, and `dcc2b58cd`. The builder reports both
  workspace checks with 0 warnings (`Transients.md`).
- **Landed**: merge commit `516c08746` of #1424 on main.

## Amendment 2 (2026-12-04): an OMP conversation posts without a manual bind, and OMP's own side requests do not make its context uncertain

*(Added 2026-12-04, amendment 2, for v0.4.38.)* The decider, 2026-12-04, on v0.4.37: "my nodes
can't post in their rooms". Asked how to fix it, he chose to pin automatically on first sight
("#1 sounds right"). This amends RG-10 item 4 and replaces the operator answer
`legacy_binding=explicit_unknown` recorded on #1443.

- **What was found.** Reproduced with real OMP 19.4.3, driven in a terminal on a scratch profile
  with the shipped v0.4.37 extension and binary, and read from both of the operator's daemon
  logs (this Mac and beast). Each finding below is a PRODUCT defect.
  1. v0.4.37 registered no OMP conversation that lacked a native `vox-identity` pin, and that
     includes every new conversation and every conversation from before v0.4.37. The extension
     put up a bootstrap, asked the person to run `vox agent session bind <session>
     --fingerprint <fp>` in another terminal, and registered nothing in the meantime. Every
     `vox room post` from such a conversation failed with "sending session … is not registered
     on this node; nothing was posted" (`omp-extension.ts` `prepareIdentity` at v0.4.37).
  2. Before each model request the extension asks the watcher to verify the pin. The watcher
     took the mutation lock without waiting, so a hook that had just published its context
     envelope and still held the lock made verification fail as `busy`. The extension then
     aborted the turn and marked the conversation "delivery uncertain" (`Owner::verify`).
  3. OMP 19.4.3 sends its session-title request, a side-channel model request, through
     `before_provider_request` while the first step is still running. That request does not
     carry Vox's context marker. The extension counted it as a second delivery of the context,
     found the step ambiguous, and marked the conversation "delivery uncertain" on its first
     turn.
  4. A native tool's command, such as `vox room post`, also took the mutation lock without
     waiting. A post made right after the first step met the prepare hook committing that
     step's context decision and failed with "Vox OMP mutation is busy" (exit 75).
- **Decided.**
  1. A conversation with no pin and no fork ancestry is pinned to the node that serves it when
     the extension first sees it (`provenance: first-seen`), and it then registers and posts.
     RG-10 item 4 holds unchanged: an existing pin is never replaced, a conversation pinned to
     one identity and resumed under a rebuilt node of the same name is refused, and a fork
     inherits its parent's verified pin or is refused. Pins written by v0.4.37
     (`explicit-unknown`) stay valid.
  2. `vox agent session bind`, the extension's bind bootstrap and the watcher's `bootstrap` and
     `retire-bootstrap` operations are removed: nothing needs them any more. An instance
     directory from v0.4.37 may still hold a `bootstrap` file, and cleanup removes it.
  3. Pin verification before a model request, and a native tool's command, wait for the
     mutation lock to be released instead of failing as busy.
  4. A model request that does not carry this step's context marker cannot deliver that
     context, so it is not counted toward the step's delivery. Two requests that carry the
     marker still make the delivery ambiguous, as before.
- **Proof.** This is a spike, run and reported, not committed (ADR-018). It uses real OMP 19.4.3
  in a terminal and a scratch profile with one room. The red: with v0.4.37 the post is refused.
  The green on the fixed build, in each of two conversations (a fresh one, and one created
  before the fix and then resumed): a `first-seen` pin is written, the step's context is
  accepted, and `vox room post` lands in the room, read back with `vox room read`.

## Amendment 3 (2026-12-04): a context decision is saved by waiting for the lock, and an uncertain delivery never stops a conversation's own posts

*(Added 2026-12-04, amendment 3, for v0.4.39.)* The decider, on v0.4.38: "Room posting still
fails on Vox 0.4.38 with the retired identity error, though reads work"; "do the RCA -- no more
guessing"; "I only care about getting vox working again". Amendment 2 was released on a spike
that did not meet the conditions of real use. This amendment records the cause as measured.

- **How it was measured.** Real OMP 19.4.3 in a terminal, on a scratch profile with one room.
  The shipped v0.4.38 extension was run with added trace lines only: each helper's exit code and
  standard error (which the extension discards), each watcher command and its answer. The
  v0.4.38 source was built with added trace lines only, in `omp_fence.rs` `lock`, on the
  guard's drop and on the watcher's answer, so that every taker of a conversation's mutation
  lock named itself with a time. Read without change from the decider's Mac: the two failed
  conversations' native files and their records under `cursors/omp-uncertain`.
- **What was found.** Each finding is a PRODUCT defect.
  1. When a step that carried room context ends, the extension tells the waiting prepare
     helper `commit`. The helper then takes the conversation's mutation lock five times in a
     row, about 50 ms in all, each time without waiting, and exits 75 ("Vox OMP mutation is
     busy") the first time the lock is held (`agent_hook.rs` `native_hook_guard`,
     `omp_save_decision`, `omp_finish_decision`).
  2. Three other takers want the same lock in the same 50 ms, each because of the tool call
     that ended the step: the watcher, granting and then retiring the tool's permit; the
     daemon, admitting the tool's mirrored activity (held 5 to 12 ms each time); and the
     agent's own `vox` command. The watcher and the daemon wait for the lock, so they take it
     in the gap between two of the helper's holds, and the helper's next try fails.
  3. Measured on v0.4.38: with a tool that ends at once (`echo`), 4 of 4 conversations lost
     the helper (the watcher's retire was the holder in two, the daemon in two); with
     `vox room post` as the tool, 3 of 3 (the post was the holder in the two that were
     traced to the end); with a tool that runs for a second, 0 of 10. In both real failures
     the step's tools ended within 50 ms of the commit: one ran `awk`, the other ran `read`
     and `vox agent status` together.
  4. When the helper is lost before it saves the decision, the record under
     `cursors/omp-uncertain` is left with no decision. The next
     `vox agent hook --omp-check-uncertainty` exits 78, and the extension marks the
     conversation "delivery … uncertain" for good (5 of the 7 lost helpers; the other two
     had saved it and recovered). Both real records have no decision.
  5. A conversation so marked is no longer `confirmed`, and the extension grants a tool
     permit only to a confirmed conversation (`semanticBoundary`). Every later
     `vox room post` is refused: "the exact native OMP identity, Session or tool permit is
     unavailable or retired". Reads need no permit.
  6. v0.4.37 holds the same helper, watcher and daemon code: `agent_hook.rs` and `host.rs`
     do not differ between the two tags. v0.4.38 added one more taker that waits, the agent's
     own command (amendment 2, decided 3), which is why a `vox` command as the tool now loses
     the helper where before the command itself was refused as busy.
- **Decided.**
  1. Outside the daemon, every taker of the mutation lock waits for it: the helpers, the
     agent's own commands and the watcher. Each hold measured was under 35 ms. A holder MUST
     NOT wait, while it holds the lock, on anything that needs the same lock. A daemon
     handler still answers busy and never waits, so that a runtime worker is never blocked
     on a lock whose holder awaits the daemon.
  2. An uncertain context delivery stops context delivery only. A conversation whose identity
     and registration stand is granted its tool permits, and its own posts go through,
     whether or not its context delivery is confirmed. A conversation v0.4.38 marked
     uncertain posts again once resumed under this release; its room news does not resume,
     and a new conversation gets news as before. The notice says so.
- **Proof.** A spike, run and reported, not committed (ADR-018); no harness drives real OMP.
  The reds are the measurements above. The greens, on the fixed build, same steps, same
  profile: the tool that ends at once, 4 of 4 helpers exit 0 and the context is accepted;
  `vox room post` as the tool, 3 of 3, each post read back with `vox room read`; two tools in
  one step (`echo` and `vox agent status`) and a post in the next turn, 2 of 2; two
  conversations v0.4.38 had marked uncertain, resumed, each posted twice, and no permit was
  left behind. On the final build with the shipped extension: a fresh conversation, a tool
  that ends at once and then a post in the next turn; a fresh conversation with the post as
  its tool; a conversation v0.4.38 had marked uncertain, a post and then a background job
  that posted after its tool call had returned. Every post read back, and no permit was left.
- **Review.** Independent, of another model family (GPT-6.1-Sol; source and the traces): the
  cause is supported at each step; no cycle on the lock, and no daemon runtime thread waits
  on it; one finding, that a background job's permit must outlive its tool call in a
  conversation mirroring does not track, which is built and in the proof above.

## Amendment 4 (2026-12-04): room news from a turn that did not finish is shown again, and a member is reported unreachable only after a minute

*(Added 2026-12-04, amendment 4, for v0.4.40.)* The decider, with v0.4.39 posting again: "go
much much deeper". This amendment records what was found by reading every stopped conversation
and both daemons' logs, his ruling on it, and what v0.4.40 builds.

- **How it was measured.** Read without change, from the decider's Mac and from beast: every
  record under `cursors/omp-uncertain` (36 with no decision, the oldest of 2026-11-11), each
  matched to the step of its native conversation file that carried the room news; and both
  daemons' logs for 2026-12-04. On the published v0.4.39, real OMP 19.4.3 in a terminal on a
  scratch profile with one room, the shipped extension with added trace lines only.
- **What was found.**
  1. Thirty-six conversations get no room news, for good (24 on the Mac, 12 on beast). By what
     the native file shows at the step that carried the news: 15 ended normally and the
     extension did not accept the delivery (v0.4.38 removed OMP's own title request as one
     cause; which cause each had is not established); 8 ended in a provider error (a 429,
     flagged content, a Codex error); 7 were accepted and the helper was then lost (amendment
     3's cause was measured for the two of 2026-12-04; the five older ones were not
     measured); 6 were stopped by the person with Esc, or by OMP closing.
  2. Reproduced on v0.4.39: Esc during a step that carried room news. The step ends
     `aborted`, the extension gives the helper no decision, the record keeps none, the next
     `vox agent hook --omp-check-uncertainty` exits 78, and the conversation gets no room news
     again. A provider error takes the same path. This is rows 36 and 79 working as decided on
     2026-11-13, not a defect in the code: an ordinary Esc or one 429 costs a conversation its
     room news for the rest of its life.
  3. A PRODUCT defect in what a person is told. `status.rs:547-570` reports a trusted member
     "unreachable; last seen 0s ago" the moment it is not connected, and the daemon samples
     that every 5 s (`notify.rs`), so a connection that is replaced raises an alert and, 5 s
     later, "recovered". The daemon log keeps one line per repeated message with a count; the
     lines last written on 2026-12-04 total 124 occurrences on the Mac and 472 on beast (the
     totals of those lines, not one day's events). Each is handed to the desktop notifier,
     and beast's dropped some ("4 … still waiting"). The same instant makes the node count as
     needing a bridge, which would explain an anchor reported "unreachable for 825s" and
     "recovered" 5 s later (`status.rs:574-600`); that is an inference: the log shows the
     line raised and cleared, not which condition changed.
  4. The extension discards each helper's exit code and standard error. Every cause in
     amendments 2, 3 and 4 was found only by adding trace lines.
  5. A PRODUCT defect, found while running this amendment's spike and reproduced on the
     published v0.4.39 (the shipped extension with added trace lines only). When a step that
     carried room news is accepted and its tool ends at once, the turn's next model request
     starts before the helper that saves the decision has closed (81 ms after the step's end;
     the helper closed at 89 ms). The extension still holds that delivery as its open
     operation, finds it already decided, takes that for a changed identity and stops the
     turn: the person sees "Interrupted by user" and the agent stops after its first tool
     (`omp-extension.ts`, `before_provider_request`). In the scratch setup, OMP with no other
     extension and one tool, 18 of that day's 33 accepted steps whose tool ended within
     150 ms were stopped this way, among them the runs of amendment 3's proof, which checked
     the post and the helper and not that the turn went on. In the Mac's real conversations
     it has not happened: of 235 such steps, none was followed by a stop within a second
     (the four stops that followed came 4 to 97 s later).
- **The decider's ruling (2026-12-04).** Asked: "After an interrupted or failed turn, what
  should happen to that turn's room news?" Chosen: **"Show it again next turn, with a line
  saying 'your last turn was interrupted; some of this may be a repeat'. The conversation
  keeps getting news. All 36 stuck conversations would recover after the update. A private
  Drive request is still never replayed."** Not chosen: "Keep today's rule: never show it
  again; that conversation gets no more room news." For room news this replaces his answers
  Q3 (row 36) and Q8 (row 79) of 2026-11-13 (ADR-050), RG-4 item 1's last sentence, and the
  words "never cleared or replayed" of ADR-029 P420-OR-4 and P420-OR-6. His concern then, an
  instruction acted on twice, is met by the line the agent reads first. ADR-029 P420-OD-2
  stands: a Drive request is not replayed.
- **Decided.**
  1. *A delivery with no saved decision is settled as not confirmed.* When a helper finds a
     record with no decision, and no other helper holds that conversation's preparation lock,
     it MUST cancel the record's reservations as a `cancel` does, remove the record and go
     on. It MUST NOT refuse, and no code exits 78. What the hook had already written before it
     stopped stays written; only what was not yet marked read is shown again. The helper that
     waits for a decision holds that lock until it exits, so a record is never settled under
     it; the risk taken is a repeat, never news marked read that was not shown.
  2. *The next news says it may repeat.* When the settled record's envelope carried room
     news, the conversation's next delivery that carries room news MUST begin with one line of
     Vox's own words: the previous turn was interrupted before Vox could confirm the news was
     read, some of what follows may repeat it, and nothing already handled is to be done
     twice. The line is dropped once a delivery is committed.
  3. *No conversation is stopped.* The extension's "uncertain" state is removed: it marks no
     conversation, and its report of an unconfirmed delivery says why (the turn was stopped,
     the model request failed, more than one model request ran, the conversation changed) and
     that the news is shown again. A record left by an earlier release is settled the same
     way at the conversation's next registration, so each of the 36 gets room news again once
     resumed under this release.
  4. *Drive.* A Drive request whose step did not finish is not sent again. The hook's record
     is removed without the line. The extension keeps its own record of the request as
     unknown, the driver is given no acceptance, as today, and the person at the terminal is
     told once that it could not be confirmed and is not sent again.
  5. *Unreachable means a minute.* A trusted member is reported unreachable only once it has
     been out of contact for 60 s, the time an anchor is already given, and a member out of
     contact for less than that does not make the node count as needing a bridge.
  6. *A failed helper says its exit code.* Each of the extension's reports of a helper that
     did not finish carries the helper's exit code. Its standard error stays undisplayed: it
     may hold private data.
  7. *A decided delivery does not stop the turn's next request.* A model request that starts
     while an already decided delivery's helper is still closing MUST pass unchanged. A
     request is stopped only for a delivery that is still open.
- **Not in this amendment** (the decider, 2026-12-04, chose the three items above for
  v0.4.40). Rollback: ADR-014 M-29d, in v0.4.41. A proof in the repository that drives real
  OMP: it needs a sandbox for OMP's credentials and his ruling that OMP with a paid model
  joins the live-model list (`docs/release/optional-proofs.md`); until then the spike below
  is run before each release that touches the extension or the hook. Traced, cause not
  established, nothing changed (RG-0): registrations of conversations whose OMP has exited
  are retried at each daemon start (RG-10 item 6 has no safe signal that OMP is gone: the
  instance's lock is held by the watcher, not by OMP); a node that the boards record as
  having left a room it still holds; a key that waits on a used one-time prekey.
- **Proof.** A spike, run and reported, not committed (ADR-018). The reds are the
  measurements above. The greens are to be obtained on the fixed build with real OMP on the
  scratch profile: Esc during a step that carried a room message, then a next turn that shows
  the message again under the line, then a turn with no line; a conversation v0.4.39 had
  stopped, resumed, gets the room's news; a tool that ends at once and a post in the next
  turn (amendment 3's case) still pass, and the turn after the tool goes on to its answer
  with no stop (found 5); and, for decided 5, two daemons, one stopped: no alert before
  60 s, one after, and `notify_proof.rs` run once.
- **Review.** Independent, of another model family (GPT-6.1-Sol; this text and the source):
  approved with required changes, each made. The lock that serializes preparation is held by
  the waiting helper through its decision, so settling cannot run under it, and what the
  design risks is a repeat, not lost news. A cancelled reservation is held by the daemon and
  delivered at the next turn; it is not woken again by itself, so there is no wake loop. No
  gate removed with the "uncertain" state was the one enforcing identity, session or fence.
  Required: the report of a helper that ends after its envelope must carry the exit code,
  which decided 6 covers; the counts, the seven accepted records, the anchor explanation and
  the Drive wording above were stated more strongly than the evidence and are corrected here.
  Second round, on found 5 and decided 7: approved, nothing required. A request that starts
  after its delivery was decided carries history, not a new delivery; once the helper has
  closed the same request already passes unguarded, so the guard added no boundary in the
  closing interval, and a request that starts while a delivery is open keeps its checks.

## Amendment 5 (2026-12-05): a proof in the repository drives real OMP

*(Added 2026-12-05, amendment 5. It changes no shipped code and needs no release.)* Amendment 4
left this open: "A proof in the repository that drives real OMP: it needs a sandbox for OMP's
credentials and his ruling that OMP with a paid model joins the live-model list". Asked, the
decider answered on 2026-12-04: **"yes, real omp proof"**.

- **Why.** No proof in the repository drives real OMP. v0.4.38 was released on a hand-run
  spike whose tool ran for a second, and lost the helper 4 of 4 times with a tool that ends at
  once (amendment 3). v0.4.39's spike checked the post and not that the turn went on, and
  missed a turn stopped after such a tool (amendment 4, found 5). Each was found by the
  decider or by a later hand-run spike, not by a proof a person can run again.
- **How it was measured.** Real OMP 19.4.4 on the published v0.4.40 binary, on a scratch
  profile, started as the live-model proofs start their harnesses: under `sandbox-exec` with
  `oc_sandbox::sandbox_profile`, a cleared environment, a throwaway `HOME`, and
  `PI_CODING_AGENT_DIR` naming a new, empty agent directory.
  1. With nothing else, OMP showed its six-step setup screen and took the prompt as a search
     in it. With a `config.yml` in that directory holding `startup.setupWizard: false`, it
     started at its prompt.
  2. With the access token of the operator's OMP Anthropic sign-in alone, in
     `ANTHROPIC_OAUTH_TOKEN`, OMP showed no sign-in screen and ran its turns. OMP keeps its
     sign-ins in `agent.db` in its agent directory, one row per account, here unencrypted; a
     row holds an access token, a refresh token and the access token's expiry. The login
     keychain's `Claude Code-credentials` item, which `claude_live_proof` reads, holds no
     token on this Mac.
  3. In that confinement OMP loaded the extension `vox agent plugin omp` prints, ran a tool
     that ended at once, went on to its answer, and posted in the next turn; the post was read
     back. Its shell, asked to, could neither read `~/.omp/agent/config.yml` nor list the real
     `HOME` ("Operation not permitted").
  4. Found while building the proof, each as the product is meant to behave. A person's post
     wakes an idle OMP conversation into a turn of its own, which carries the post; so the
     step Esc stops in the journey is that turn's. A Session is listed only to a member its
     node trusts with drive, so the proof reads the agent's own node to know the extension
     registered. OMP runs `sleep 30` in the background and returns at once, so a tool does
     not hold a turn busy.
- **Decided.**
  1. *One optional proof*, `omp_live_proof.rs`, behind `live-model-sandbox`: without that
     feature it prints `OPTIONAL PROOF NOT RUN`. ADR-018 §10.3 stands: it runs only at the
     decider's request, never in CI or a release gate, and it blocks nothing. His yes is the
     request for the runs that accept it (below). A file of its own, because each harness's
     live proof is one (`claude_live_proof`, `codex_live_proof`,
     `opencode_live_session_proof`) and `agent_hook_proof`, the nearest journey, is a blocking
     proof whose row says it never starts a model.
  2. *The model* is `anthropic/claude-haiku-4-5`, the model every spike of amendments 3 and 4
     ran; `VOX_PROOF_OMP_MODEL` names another Anthropic model. OMP with that model joins the
     list in `docs/release/optional-proofs.md`. Never a free model.
  3. *Confinement* is the live-model sandbox unchanged: `sandbox-exec`, a cleared
     environment, a throwaway `HOME`, a canary in the real `HOME` probed before any turn and
     looked for in everything the session showed. OMP gets a new agent directory holding only
     the setup-screen setting. *The sign-in*: the proof itself, outside the sandbox, reads the
     operator's OMP `agent.db` and hands OMP the access token alone, of the enabled Anthropic
     account whose token lasts longest; the refresh token and every other provider's sign-in
     never enter. It stops as CANNOT MEASURE when there is no such row, when the row is not
     readable as OMP writes it, or when the token has under 15 minutes left. The sandbox is
     shown unable to read that store before any turn. The token is not secret from the
     model's shell, which can read its own environment, as with `claude_live_proof`'s, and
     that shell can write wherever the sandbox lets it. So nothing the session produced is
     quoted in a red without the token taken out, and each file kept for a person to read
     (the terminal, the conversation file, the daemon's log) is read once after its writer has
     stopped and kept only if the token is not in it, on a failure too; the run ends APPARATUS
     if it reached the terminal, the conversation file or the room. Nothing is ever typed into
     a sign-in, setup or trust screen: the proof checks that OMP is at its prompt, not on its
     setup screen, before it types, else APPARATUS.
  4. *The journey* is the one whose handoffs failed in v0.4.37 to v0.4.39. One daemon, two
     nodes: a person's, whose room it is, and the agent's, which joins it; each trusts the
     other; the agent's project directory is bound to the room. OMP runs in a terminal in
     that directory with the printed extension. Five claims. A verdict comes from what the
     person or the agent sees: how OMP recorded a step ending, what a command printed, what
     the terminal showed, what the person read, and what the agent answers. What Vox's own
     extension wrote in the conversation file (`vox-context-staged`, `vox-context-accepted`)
     is never a verdict: it is used to stage a step and to say whose a wrong answer is. Each
     PRODUCT red is asserted only after its staging is established:
     - *The turn goes on after a tool that ends at once.* Established first: the one command
       the turn ran is the `echo` asked for, and it printed; no key was sent to the terminal;
       the provider refused no step; and Vox's is the only extension OMP loaded. Red: a step
       of that turn ended stopped. A turn that ended any other way than with the model's
       answer is CANNOT MEASURE.
     - *Room news reaches the model.* Established first: the person's post is in the agent
       node's copy of the room; its codeword is in no prompt and the turn's one command did
       not print it. Green: the agent answers with the codeword. Red: it does not, and the
       extension recorded staging no context holding the message. Not answered although the
       extension recorded staging it: CANNOT MEASURE.
     - *The conversation's post lands.* Established first: the turn is recorded in the
       conversation the run began, and the one command it ran is exactly the `vox room post`
       asked for. Red: its `EXIT=` line is not `EXIT=0`; or it is, and a minute later the
       person's `vox room read` does not show the post.
     - *An interrupted turn's news is shown again, and the conversation is not stopped.*
       Established first: the person's second post has woken a turn; the extension recorded
       that turn's step as carrying it; Esc is sent and OMP records that step, the turn's
       only one, as stopped. Red: in what the terminal drew since then, it does not say the
       news could not be confirmed and is shown again next turn. Then the agent is asked
       whether its context holds Vox's notice of an interrupted turn, and for the newest
       codeword. Green: it says yes and gives the second codeword, and the extension's
       record holds the message under the line. Red: it gives no second codeword and the
       record holds no such message; or it says no, and the record holds the message without
       the line. Where the answer and the record disagree: CANNOT MEASURE.
     - *The resumed conversation posts.* OMP is closed and started again on the same
       conversation. Red: as for the post above. That the turn is recorded in that
       conversation is established first, from OMP's own file; a failed registration is not
       staging, it is the red.
     A model that does not run the command it was asked to, a provider that refuses, a turn
     that ends before Esc reaches it, and a conversation OMP did not resume are CANNOT
     MEASURE, never a product red. A wait names its bound and what it waited for.
  5. *What a green shows*: that journey, once, on one OMP version, which the proof prints.
     It does not show that every interleaving of the helper, the watcher and the daemon is
     safe.
- **Proof.** The proof run once green on the candidate, and one mutant per claim, each run
  once, counted only if it is red on that claim's own PRODUCT assertion with every earlier
  claim green (ADR-018 §10.10); a mutant that ends green or CANNOT MEASURE is reported as not
  shown. Run 2026-12-05 on main at `0fe22c862` (v0.4.40's code), OMP 19.4.4, on the proof as
  it stands after the code review below:
  - the proof: green, 50 s, six model turns;
  - *the turn goes on*: the extension made to stop the request after an accepted tool step:
    red, "nobody stopped the first turn … steps ending [toolUse, aborted]". The line of
    amendment 4 decided 7 removed: green twice, once with OMP's title request on. The race
    of amendment 4 found 5 was not reached in this setup, why was not measured, so **this
    proof does not show that race absent**; it shows a stopped turn is seen;
  - *room news reaches the model*: the room part left out of the delivered context: red, the
    agent answered "none";
  - *the post lands*: no tool permit granted: red, "the exact native OMP identity, Session or
    tool permit is unavailable or retired", the words of v0.4.37 to v0.4.39;
  - *an interrupted turn's news is shown again*: the repeat marker never written: red, the
    agent answered "NOTICE-NO" and the second codeword;
  - *the resumed conversation posts*: the identity of a conversation that already has one
    refused: red at the resumed post, "sending session … is not registered on this node".
- **Review.** Independent, of another model family (GPT-6.1-Sol; this text, the three live
  proofs and the sandbox): approved with required changes, each made above. Handing the
  access token in the environment matches `claude_live_proof` and is no weaker than the three
  live proofs' confinement. Required: the token checked before anything is printed or kept;
  the extension's own entries not used as a verdict; each PRODUCT red made conditional on its
  staging; the mutants scoped and the race said to be one; the setup screen rejected before
  typing. The proof as built, two rounds: eight required changes, each made (every kept file
  read once after its writer stops and kept only without the token; a staged but unaccepted
  delivery not taken for "nothing given"; the exact commands required; an output-limit ending
  not called a stop; the terminal's notice looked for only since the interruption; the
  resumed conversation established before its post is judged), then approved with nothing
  left blocking.

## Amendment 6 (2026-12-05): a conversation is shown the room's newest news, and a wake that delivered nothing holds back nothing newer

*(Added 2026-12-05, amendment 6, for v0.4.41.)* The decider, on v0.4.39: "I have to tell my
nodes to check the room, they don't automatically see the updates until I tell them to, which
is not great", then "I need you to fully root cause why", and, with the cause reported,
"Please understand all the potential ways that we can improve this".

- **How it was measured.** Read without change, on the decider's Mac and on beast: the native
  conversation files of the m37-lab room's conversations (each Vox delivery, and whether it
  came at a prompt, at a step of a busy turn or by an idle wake), their saved read positions,
  and the Mac daemon's log. On the published v0.4.39 and v0.4.40, real OMP 19.4.4 in a
  terminal on a scratch profile with two nodes and one room, the shipped extension unchanged.
- **What was found.**
  1. *A conversation reads the room from its first message, oldest first, one bounded page a
     turn* (ADR-020 6.6; `agent_hook.rs` `read_room`). In the m37-lab room a turn holds about
     13 messages, the room gains about 790 a day, and a new conversation started 139 behind on
     2026-12-02 05:05Z, 513 behind at 16:33Z and about 2,285 behind on 2026-12-04, on both
     machines. The decider's main conversation went from 2,288 unread to 2,174 over eleven
     deliveries. What an agent was shown by itself was traffic of 2026-12-01 and 12-02; only
     `vox room read` showed the present.
  2. *A wake to a conversation that is behind shows none of what it announced, and no wake
     follows.* Reproduced on both published versions: a conversation level with the room is
     woken about a second after a post and shown it; one 200 behind is woken once, shown
     backlog messages 49 to 98, and two further posts wake nothing. On the Mac, deliveries
     with no prompt numbered 81 on 2026-12-02, each while 11 or fewer were unread, and none on
     12-03, 12-04 or 12-05; beast shows the same.
  3. *A wake whose turn delivers nothing is followed by no wake.* Reproduced on the
     published v0.4.40, two ways, each on a conversation level with the room.
     (a) The helper that prepares the turn's news fails before it prints anything (staged:
     it exits 1). The woken turn runs with no room news, and a second post 30 s later wakes
     nothing in 60 s. On the Mac, a wake at 2026-12-02 09:06:02Z ran such a turn, and the
     conversation was not woken again before its next prompt at 15:18Z, by when 86 were
     unread; which fault left that turn without news is not established.
     (b) Esc ends the woken turn, and a second post wakes nothing in 45 s; the next prompt
     shows both posts under amendment 4's line. Two things hold it. OMP itself starts no
     turn for a wake after a turn the person stopped, until the person types: its documented
     rule ("user-interrupt auto-resume suppression"), which Vox does not override. And the
     stopped turn's helper, given no decision, leaves its reservation in the node until the
     conversation's next helper settles it (amendment 4, decided 1), which is the next
     prompt: the attention report reads "hook context publication receipt is unconfirmed",
     and a failed model request leaves the same.
  4. *One rule is under 2 and 3.* The node keeps a queue, per conversation, of the messages
     that deserve its attention (a person's post, an `ask` or `assign` addressed to it, an
     urgent addressed message, an answer to its own post), and announces them with a notice.
     A notice is cleared only when the conversation's hook reports each announced message
     as shown; until then, and while any helper's reservation stands, no other notice is
     sent, with no limit of time (`attention/ledger.rs` `begin`, `reconcile_attempt`). The
     hook chooses what to show from its read position, not from what was announced, and
     reads past its page only for urgent messages and replies (`wake.rs` `wakes`).
  5. *Every state in which a conversation is sent no automatic news*, from the code, with
     what was seen of each:

     | State | How it arises | Seen | In v0.4.41 |
     |---|---|---|---|
     | The conversation is behind | found 1 | measured, both machines | decided 1 to 3 |
     | A notice's messages were not shown | found 2 | reproduced, two versions | decided 1, 2, 4 |
     | A notice's turn delivered nothing | found 3 (a): a helper that failed | reproduced (staged) | decided 6 |
     | A turn ended with no decision | found 3 (b): the turn was stopped, or its model request failed; the reservation waits for the next helper | reproduced (Esc) | decided 7 |
     | The person stopped the turn | OMP starts no turn for a wake until the person types | reproduced (Esc) | OMP's rule; unchanged |
     | More was announced than one turn holds | the rest stay announced until the next turn | not seen | decided 2, 6 |
     | A queued message the hook counts rather than shows | the node and the hook disagree on one row | not seen | decided 4 |
     | A helper reserved messages and was killed | killed between its reservation and its receipt | not seen; amendment 4 settles it at the next helper | unchanged |
     | The client refused a notice, or was not reached | held until the client's route changes | not seen | unchanged |
     | The client cannot take a notice now | it holds one already, or is not registered; clears by itself | not seen to last | unchanged |
     | A notice whose acceptance is unknown | every Claude Code notice until its hook runs; a lost acknowledgment | not measured | unchanged |
     | The saved-history read is refused ("refreshing saved history; retry") | the scan stops while it holds | five and six times in the log, not lasting | unchanged |
     | The room is paused, or the message is older than its resume | decided (ADR-020 RA-9, ADR-033 PA-4) | | unchanged |
     | Codex | decided: its next ordinary turn | | unchanged |

  6. *Not causes.* The log lines "activity admission is incomplete", "this batch was refused"
     and "observation stopped" belong to the Session activity mirror, which the attention path
     does not read. v0.4.39's two defects on the main conversation (a turn stopped after a
     fast tool at 2026-12-05 00:35:37Z, and no news after an interrupted step at 01:02:14Z)
     are amendment 4's, fixed in v0.4.40.
- **The decider's ruling (2026-12-05).** Asked: "Where should a conversation that is far
  behind start reading?" Chosen: **"From now. Show the newest page and one line saying 'N
  earlier messages not shown; `vox room read` has them'. Agents see current traffic on their
  first turn, but older messages are no longer fed automatically."** Not chosen: "Keep
  oldest-first, with bigger pages" and "Leave the paging alone and fix only the wake
  blocking". This replaces ADR-020 6.6's "what does not fit is counted in a closing line and
  delivered on a later turn" and "a cursor the node no longer holds restarts from the room's
  first message", and the read past the page of ADR-020 6.8 (V030-15 with V210-120).
- **Decided.** The bounds of a turn stay as they are: 50 messages, 16 KiB in all, 2 KiB of
  any one message.
  1. *The newest that fit.* A turn reads the page after the conversation's position. When
     more than a page waits, it MUST read instead the last page of rows the room holds after
     that position. Arrival numbers have gaps, so that page is found by rows: a search over
     the arrival range with reads of at most one page each, never the backlog and never a
     subtraction of arrivals. Of what it read the turn MUST show the newest that fit. What
     is unread and not chosen is passed over: it is not shown on a later turn, and the
     position moves past it. After a delivery that showed everything it chose, the
     conversation's position is the room's newest message. When a turn takes the last page,
     the saved list of messages shown ahead of the position keeps only those still in that
     page, both for what the turn may show first and for what it saves.
  2. *What is for this conversation goes first.* Within the page read, a message the node
     holds queued for this conversation, an urgent message addressed to its node and a reply
     to its own post are shown before the rest, and the rest give way to them. When these
     alone exceed the turn, as many as fit are shown, nothing is passed over that turn, and
     what was not shown is read again by the next turn from the unmoved position. If more
     than a page has arrived by then, that turn takes the last page like any other, and
     what it passes over is passed over: the newest page wins over an older message, queued
     or not. The hook learns what is queued from the node, for the rows of its page, in one
     request; when the node cannot say, the turn shows no room news and its position does
     not move, rather than take a queued message for an ordinary one.
  3. *One line says what was passed over.* Before the room's messages, in Vox's own words:
     how many unread messages are not shown, and the exact `vox room read` command that
     reads them from the position the conversation had. The count is of every message
     after that position that the turn passes over, wherever it sits among those shown. It
     includes the conversation's own posts among them, and leaves out what an earlier turn
     had already shown ahead of the position and the room still holds. When the node cannot
     give the count, the turn shows no room news and its position does not move. When
     nothing in the page read is news to the conversation, the line is said by itself.
  4. *A passed-over message is closed, not announced.* A queued message whose arrival in
     the saved room is at or before the conversation's saved position, and which no helper
     holds reserved, will not be shown by a later turn. The node MUST close it as not shown
     ("the conversation moved on to newer room messages") and MUST NOT send a notice for
     it. The position counts only when it names the same saved room; a position an earlier
     build saved as a message is first read as the position it stands for. The node reads
     the message's arrival again before closing it: one that was removed and came back
     after the position stays queued, at its new arrival. One request closes at most a
     page: the rows it asks about and the conversation's oldest queued rows. The hook asks
     at each turn, with the position it had saved; the daemon asks, with the saved
     position, about the rows it is about to announce.
  5. *A lost position starts from the newest.* When the node no longer holds a
     conversation's position, the turn follows decided 1 from the room's first message, and
     its line says the position was not found.
  6. *A newer message still wakes.* For a client that says, when asked, that it can take a
     notice now (OMP), a notice it accepted whose messages are still unshown holds back only
     what was queued when that notice was made. A message queued after it starts a new
     notice, which announces it and the earlier ones together and names the senders of all
     of them. With no newer message nothing is sent, so a turn that keeps failing is not
     started again by itself. A notice records the newest message queued when it was made,
     whether or not it announced it. A notice made by an earlier release recorded only the
     last message it announced: a conversation it holds is woken once after the update if
     another message is queued past that mark, and otherwise by the next one. A notice
     whose acceptance is unknown holds everything back, as today, and so does every notice
     to a client that does not say (OpenCode, Claude Code).
  7. *A turn that ends with no decision is settled at once.* The helper that waited for the
     turn's decision and is given none (the turn was stopped, its model request failed)
     MUST settle the delivery itself, as amendment 4's decided 1 has the next helper do: it
     holds the preparation lock that helper would take, so it cancels the reservations,
     removes the record and leaves the line for the next news. A helper that cannot settle
     leaves the record for the next one, as before. After a turn the person stopped, OMP
     still starts no turn until the person types.
  8. *Removed.* The read past the page for urgent messages and replies, the reading on
     through pages of the conversation's own posts, and the line "Urgent delivery is waiting
     for the ordinary backlog": decided 1 leaves nothing unread past the page.
  9. *Conversations stopped today.* No record is rewritten. An OMP conversation held by an
     accepted notice is woken as decided 6 says; any conversation reads at its next prompt.
     Either turn shows the newest (decided 1), and what it passed over is closed (decided
     4).
- **Not in this amendment.** The rollback of ADR-014 M-29d: the decider, 2026-12-05, "let's
  move all the rollback to not do". Waking a conversation after the person stopped its turn:
  OMP's rule, and the person's Esc. Claude Code and OpenCode under decided 6: a Claude Code
  notice has no acceptance receipt, and OpenCode's client does not say whether it can take
  a notice now, so a second notice could meet the first in the client; what a failed turn
  leaves in either was not measured, and both stay as they are. A notice that is over once
  any of its messages is shown: not needed for what was reproduced. A limit of time on a
  notice: elapsed time is not a verdict (ADR-018). Starting a
  turn again after it was stopped or failed, with no new message: it would repeat a failing
  turn without end. Saying how many of the passed-over messages were addressed to the
  conversation: the line names the command that reads them. The unchanged states of found 5
  that were not seen (a helper killed with a reservation, a refused or unreached client, a
  refused history read): traced, nothing changed (RG-0).
- **Proof.** A spike, run and reported, not committed (ADR-018): real OMP 19.4.4 on the
  scratch profile, the shipped extension (unchanged by this amendment), the candidate `vox`
  0.4.41. The reds are found 2 and 3 on the published v0.4.40. The greens, each run once on
  the candidate:
  1. A new conversation in a room of 345 messages: its first turn shows the newest 50 under
     "295 older unread message(s) in this room are not shown and will not be shown later",
     with the `vox room read` command.
  2. A post then wakes it in under a second and is shown alone; a second post the same.
  3. A conversation the published v0.4.40 left held (woken once, shown backlog, a second
     post unannounced), its daemon then replaced by the candidate while OMP stays open, no
     prompt and no post: woken by itself 7 s after the new daemon starts, shown the two held
     posts first and then the newest, under "199 older unread". A conversation that was
     closed and resumed instead is a new Session, as before: it reads at its next prompt.
  4. A woken turn whose helper fails (found 3 (a)): no turn starts by itself in the next
     30 s; a second post wakes the conversation in under a second and that turn shows both.
  5. Esc during a woken turn (found 3 (b)): the attention report then reads plain "Queued",
     no longer "receipt is unconfirmed"; a second post is announced and OMP starts no turn
     for it; the next prompt shows both posts under amendment 4's line.
  6. Sixty posts during one 40 s tool: at the step's end the turn shows the newest 50 and
     "10 older unread"; afterwards the report holds no queued message and no turn starts by
     itself in 25 s. A closed message is removed from the report by the ledger's ordinary
     cleanup, so its reason was not read there.
  In the repository, `agent_hook_proof.rs`, `remote_interrupt_proof.rs` and
  `a_room_can_be_left_and_ended_proof.rs` assert the new line and the new order where they
  read the old, each run once and green. Mutants, each red on its own claim: the turn reads
  the page after its position instead of the room's last (`agent_hook_proof` (2): 1 older
  said, not 70); the newest give way instead of the oldest (`agent_hook_proof` (3):
  OVERSIZE-00 to 05 shown, not 04 to 09); nothing goes first (`remote_interrupt_proof` (8)
  and (5): the urgent message is not the first row).
- **Review.** Independent, of another model family (GPT-6.1-Sol; this text and the source;
  it ran nothing). The design, four rounds, twelve required changes, each made, then
  approved: a notice records the newest record of its time and not its own last; the last
  page is found by rows with bounded reads; the newest page wins over an older queued
  message; a message's arrival is read again before it is closed; shown-ahead entries
  behind a new position are dropped and only the retained ones leave the count; a merged
  notice names all its senders; the renewed notice is for OMP only. The code, three rounds,
  six required changes, each made, then approved: a turn that passes messages over with
  nothing in its page being news says the line by itself, on a turn a notice started too;
  a failure to learn what is queued, or to count, stops the turn's news with its position
  unmoved; saved shown-ahead entries are handled in bounded batches; the oversized claim
  tells the newest from the oldest.

## Amendment 7 (2026-12-05): a node at rest stops working its rooms, a registration is always answered, and an ended room and a dead conversation are let go

*(Added 2026-12-05, amendment 7, for v0.4.42.)* The decider, with Vox on his Mac refusing
every agent conversation ("registration temporarily unavailable … (helper exit 75)", over and
over): "we need this RCA'd and plan to fix", and, on a computer of his group that is reachable
only over a VPN: "we need to not peg cpu if it's not there". Before that day's failure he had
ruled on two of the three traces of 2026-12-04 (#1587, #1588): "1 and 2 let's fix".

- **How it was measured.** On the decider's Mac and on beast, read without change: the daemon
  logs, `ps`, `lsof`, `sample` of the running daemon with its addresses named from the
  release's published symbol file, `vox status`, `vox computer status --details`, and four
  test posts as `omp-work`. On scratch profiles with the published v0.4.41 and with builds of
  the same source carrying temporary counters: one daemon of three nodes holding 8 to 12
  rooms each, a second and a third daemon, real OMP 19.4.4 with the shipped extension.
- **What happened on the Mac (UTC, 2026-12-05).** 13:50 the update to v0.4.41 restarted the
  daemon. 15:26 `vox room leave` of the `agent-memory` room on `omp-work`. 15:34 `vox daemon
  --restart`. From then until 16:15 `omp-work` answered every read and no write: a plain
  `vox room post` printed nothing for minutes, and each OMP conversation's registration
  helper waited its 10 s, exited 75 and was run again by the extension. Both nodes logged
  "computer policy changed while its prior application was pending" 72 to 109 times a room
  and "attention waits for current computer trust" 18,990 times. The daemon ran at about
  135% CPU. Each unanswered registration left its connection open in the daemon: 157 by
  16:10. At 16:07 the daemon reached its limit of 256 open files ("Too many open files"),
  then said "computer trust is suspended until storage is repaired and the daemon
  restarted" and refused connections. A restart at 16:15 brought registrations and posts
  back; the daemon stayed above 100% CPU and unanswered registrations began to gather again.
- **What was found.**
  1. *A node works every room without end, with nothing to do* (reproduced; the code is
     unchanged since v0.4.37). The actor's governance sweep visits every room when one room
     has news, and starts a turn for each room that is free; a turn is a chain of saves. A
     room it finds busy with a save is owed a turn, taken when that save ends
     (`governance.rs` `advance_governance_turn`; `post_save.rs`
     `continue_deferred_governance`). The save a room is busy with is most often the turn
     the last sweep gave it, so the turn owed wakes a sweep that finds the rooms busy with
     their turns and owes them again. On the scratch daemon at rest, with the published
     binary: 26 to 80% CPU with bursts over 400%, and 0.8 durable commits a second on a
     node; with the counters built in: 3,663 such wakes a second.
  2. *The settlement every room is offered each second wakes the same sweep when the room
     is busy, whether or not anything is left to settle* (reproduced;
     `recovery_save.rs` `begin_recovery_chain`). With found 1 removed this alone kept
     about four wakes a second going, each a turn for every room. These wakes and the
     endless turns of found 1 are also the only thing that retries work with no wake of
     its own: a queued admin removal says in its source "the regular tick retries a busy
     room".
  3. *While any room of a node has a save pending, that node's joins, Session activity and
     queued posts wait* (`post_save.rs` `runnable_deferred_command`,
     `maintenance_save.rs` `store_save_pending`). With found 1 running, a save is nearly
     always pending. On scratch, straight after a daemon start, with the published binary:
     `vox room create` took 11 and 25 s and `vox room join` 43 and 36 s and failed, in two
     runs of three; in the third they took 6 and 2 s. A fresh daemon with one room idles at
     1 to 2% CPU.
  4. *Each save also holds the computer's publication lock as a reader, and a computer
     change waits for all readers as a writer; while it waits no new reader is let in*
     (`computer/publication_gate.rs`). The computers of a group exchange about once a
     minute with each other (`COMPUTER_QUIET_EXCHANGE_AFTER`), each exchange a change that
     waits up to 15 s. The Mac's samples of 15:49 and 16:57 hold both sides: saves in
     flight, and `pairing::merge` / `Computer::change_until` waiting in
     `Gate::blocking_write_until`. This is what the log's "computer policy changed while its
     prior application was pending" was: publications refused while a writer waited.
  5. *The decider's group cannot finish a change made on 2026-12-04 17:25Z.* `vox computer
     status` on the Mac and on beast: "This computer's group change did not finish; the last
     convergence deadline was missed", "computer trust: expired"; the computer `slab-ai1` is
     unreachable (42 and 92 attempts failed in a row). It is reachable only over a VPN.
     Staged on scratch: three daemons paired as one group, one of them stopped, a change
     made; the same two lines appeared within 90 s. In that state the published binary's
     daemon of three nodes ran at 535% CPU 16 minutes after its start, a `vox room post`
     gave no answer in 60 s and `vox room create` took 32 s. An earlier measurement in the
     same state, straight after a start: 62% CPU and a post answered at once.
  6. *A registration waits without bound for the conversation's Session activity in flight*
     (`host.rs` `registered` → `settle_session_head`), and that activity waits for the
     node (found 3). The helper gives up at 10 s; the daemon goes on waiting and keeps the
     connection. Nothing says why: the extension shows only the helper's exit status, by
     its rule of not showing a helper's own words.
  7. *The daemon runs with the 256 open files a macOS login item is given.*
  8. *A member that is away while its room's creator ends the room keeps the room for good*
     (#1588; reproduced). The creator deletes the room 60 s after the end, heard or not
     (`WIND_DOWN`), and a member that still holds the room has no later way to learn the
     end: the creator's signed room withdrawal on the boards is read only by a joiner. The
     member's own board takes that withdrawal and refuses the other holders' records with
     "withdrawn, its author left the room", words that are wrong for an ended room. On
     scratch the member held the room 18 minutes later, `vox status` said "healthy", and a
     post into it returned 0. On the Mac and beast the rooms `agent-memory` and the old
     `vox` were held this way from 2026-11-30, when the decider ended them. Why members
     that were online then missed the end is not established: with every member online the
     end arrives in about a second (nine scratch runs).
  9. *A registration of an OMP conversation outlives the conversation* (#1587; reproduced)
     when OMP is killed, when OMP exits while the daemon is not running, and for the
     conversation left by `/new`. The daemon follows every saved registration at each
     start. A registration names a socket the OMP process itself listens on, and the
     instance whose lifetime lock a watcher process of that OMP holds until OMP's end of
     its pipe closes; an OMP that exits in order has the extension remove that instance,
     which it may only do once it has taken that lock. With OMP alive a connect succeeded,
     also while OMP was suspended. On the Mac 37 of 40 registrations and on beast 41 of 47
     named a socket that was gone, and the rest matched the OMPs running.
  10. *A node at rest still starts about fourteen saves a room a second* (measured with
      found 1 and 2 removed; the callers read from a `sample` of the daemon). Every second
      the retention sweep starts its whole chain of steps for every room
      (`governance_save.rs` `sweep_retention`): about nine saves that find nothing due,
      each publishing the room's read view twice, and a checkpoint step that derives the
      node's signing keys before it looks for anything to checkpoint. Other every-second
      work starts about five more. The comment where the sweep is called says a pass that
      prunes nothing "costs one comparison per open room". A build that started nothing
      else at rest measured 15 to 22% CPU for the scratch daemon of three nodes, a daemon
      of three rooms 3 to 5%, and a fresh daemon of one room 1 to 2%. The cost does not
      grow with a room's size: with 2,500 posts added to one of its three rooms that
      daemon measured 3%.
  11. *Not established.* Why the start of 15:34 held writes for its whole 41 minutes and the
      start of 16:15 did not, from the same saved state. Whether the leave of 15:26 had a
      part: no leave stalled a scratch node.
  12. *Parsing a public key expands its ML-DSA half every time, and two callers parse
      keys without end* (the Mac's daemon sampled twice on 2026-12-05, at 111% CPU and
      again 90 s after a restart at 251%; not reproduced at that size). In the first
      sample about 85% of the daemon's on-CPU samples are that expansion (`keccak`,
      `ml_dsa::sampling::rej_ntt_poly`) under `CompositePublicKey::from_bytes`: about 65%
      of them from the computer group's `Control::event`, which every scan of the group's
      history calls for every record (`pairing::enrolled`, `State::heads`,
      `State::fold_history`, `pairing::merge`, `pairing::exchange`,
      `Management::status_snapshot`), and about 25% from `ReceiverChain::from_state`,
      which the private Session upkeep of each room runs every second. Neither checks a
      signature with the key on that path. The Mac's group state is 7.8 MB at policy
      revision 925, three computers exchange with it about once a minute each, one is
      retried, and `vox computer status --details` takes 1.18 s there. After the restart
      23% more went to checking the saved registrations of found 9. The room saves of
      found 1 were mostly waiting on the computer's policy lock in these samples.
- **What is decided.**
  1. A turn the sweep could not give a busy room is taken at that save's end only when the
     room is due one: it has news (`wake_room`, an authority deadline, a governance change
     the save itself made, a change of the node's trust or of its computer's policy, which
     is news for every room), its last turn left work, or it holds a trust retry. The node
     keeps the rooms that are due in memory, and a turn that starts for a room takes it
     out. A turn owed to a room that is not due one is not dropped: such turns are let go
     together at the next one-second tick, where each started the next round at once. A
     room that is due can still start a sweep at once. The same tick runs the sweep again
     while a removal of an admin is queued, a sweep was asked for after the last one
     ended, or a room is due a turn: nothing else is certain to. (found 1)
  2. The every-second settlement wake is not changed (found 2). A first candidate dropped
     the turns owed to rooms that were not due and woke the sweep at the tick only for a
     room with settlement left; it measured 22% CPU in the table of decided 7, and on it
     `vox room admin remove` waited without end
     (`an_end_by_an_admin_revoked_meanwhile_does_not_stand_proof`, stopped after 30
     minutes): nothing else retried the queued removal. With the wake kept, the owed
     turns let go at the tick and the retained work retried by it, that proof is green.
  3. A registration a client waits on takes the conversation's lifecycle lock and waits for
     its Session update in flight within one bound, the 8 s the daemon already keeps for a
     node that is still detaching. After it the daemon answers that registration is
     temporarily unavailable because the Session update is still being saved, and says so
     in its log. Only the wait is given up: nothing has been changed by then, and the
     update in flight is untouched. The helper's exit status stays 75. A registration the
     daemon applies once its node has attached has no client waiting and waits as before.
     (found 6)
  4. The daemon raises its own open-file limit once at start, before it opens anything, to
     the hard limit or 10,240, whichever is less. The hard limit is kept, and a refusal is
     said. (found 7)
  5. A member that holds a room takes the room's end from its creator's signed room
     withdrawal on its own board: the room is over for it, it takes no new message, and it
     deletes its copy at once, with no wait to hand on an End entry it does not hold. Only
     the creator's signature counts, as for a former member's rejoin. The fact is not
     saved: a daemon that stops between taking the end and deleting the room takes it from
     its board again at its next start. A board's refusal for a withdrawn room or author
     reads "withdrawn: its author left the room, or the room was ended". (found 8)
  6. The daemon ends a registration as it does at OMP's own `session-end` when both of
     these hold: nothing listens on the registration's socket (the file is gone, or a
     connect is refused), and the lifetime lock of the registration's OMP instance is
     free or the instance has been removed. Neither alone is OMP's exit: a live OMP can
     refuse a connect, and one watcher serves every conversation of its OMP. It looks
     when it starts to follow a registration and when a followed conversation's
     connection closes, and looks at the lock again for a second, since the watcher exits
     a moment after the socket closes. A registration that names no instance, a held
     lock, an instance that cannot be read, a timeout or any other failure keeps it.
     For a conversation left by `/new` or by a switch, the extension holds that
     conversation's followers at OMP's before-switch event and tells them `session-end`
     once OMP has switched to a different conversation; a switch that is cancelled, or
     that lands on the same conversation, tells them `transition` as before. A fork keeps
     its parent's registration. (found 9)
  7. A group with one computer unreachable was staged and measured, as found 5 describes,
     with the published binary and with a candidate build of decided 1 to 6 on the same
     saved state (found 4, 5; the decider's requirement):

     | one computer stopped, trust expired | published v0.4.41 | candidate |
     |---|---|---|
     | CPU, the daemon of three nodes | 535% | 31 to 34% |
     | CPU, the second daemon | 27% | 6% |
     | `vox room post` | no answer in 60 s | at once |
     | `vox room create` | 32 s | 0.4 s |
     | `vox room join` | 2.7 s | 1.9 s |

     The unreachable computer costs the candidate nothing that was measured beyond what a
     node costs at rest (found 10, and one round of turns a second) on this scratch group,
     whose history is short. It does not show what found 12 costs.
  8. A public key's ML-DSA half is expanded when a signature is first checked with it, not
     when the key is parsed (`identity/composite.rs`). The same bytes are accepted and
     written: decoding that half cannot fail and re-encodes to its input, as
     `fingerprint_of` already relies on. On a scratch group grown to 7.7 MB with one
     computer stopped, a `vox computer status --details` cost the daemon 103 ms of CPU
     on the published v0.4.41 and 41 ms on the candidate, and the expansion is gone from
     its sample outside `verify`. What this does for the Mac is to be read from a sample
     of its daemon once it runs v0.4.42. (found 12)
- **What is not changed.** The order in which a node's saves and waiting writes run
  (found 3): with decided 1 the writes of decided 7 answered at once, and no case that
  still starves a write has been reproduced. The writer's precedence on the
  computer's publication lock (found 4). What a group does about a computer that cannot
  be reached, and the once-a-minute exchange. The extension's rule of not showing a
  helper's words. The every-second retention sweep (found 10): it costs a node CPU in
  proportion to its rooms and holds nothing back; for an idle room to start no save, each
  of the sweep's steps must say when it is next due, and a step that says so wrongly
  keeps content past its retention. That is its own requirement, for the decider to
  place. That every scan of a computer group's history decodes the whole history again
  (found 12): decided 8 makes each record cheaper, and keeping what was decoded is its
  own requirement. Why online members missed an end on 2026-11-30, and found 11, stay
  traces.
- **Proof.** Decided 5 is a journey a person makes: `end_while_away` in
  `a_room_can_be_left_and_ended_proof.rs` is to gain a member who holds the room, is away
  through its end and comes back, and whose `vox room list` is to stop listing the room;
  the mutant `member-ignores-board-end` is to turn that red on "still lists". Decided 3
  and 6 are journeys too, and are to be run as spikes and reported here, not committed:
  the one proof that drives a real OMP is handed the operator's sign-in and runs on the
  decider's request only (amendment 5), and a Session update can be held unsaved only by
  a `test-knobs` switch. Decided 1, 2, 4, 7 and 8 are a daemon's CPU, its limit and the
  time of a command, which are not verdicts a proof may gate on (ADR-018): spikes,
  reported here.
- **Spikes run on 2026-12-05**, each once, on scratch profiles, with candidate builds of
  this amendment beside v0.4.41.
  - *Decided 1, 2, 7:* the table of decided 7.
  - *Decided 3:* a conversation's Session update held unsaved (a `test-knobs` build, the
    switch `VOX_TEST_OMP_RECEIPT_HOLD_FILE`), real OMP closed and started again on that
    conversation. Both builds show OMP "registration temporarily unavailable; retrying
    when the node is ready (helper exit 75)". The v0.4.41 source: the helper says "Vox
    daemon registration timed out" six times in two minutes, the daemon's open sockets
    grow from 12 to 21, and for 63 s after the update is let go no registration is
    answered. The candidate: the helper says "Vox registration temporarily unavailable:
    SessionSaving", the daemon's log says "a registration was told to ask again: its
    Session's last update was still being saved after 8s", the open sockets stay at 12 to
    13, and the next registration after the update is let go exits 0.
  - *Decided 4:* a daemon started under a soft limit of 256, then 320 control connections
    held open. Published v0.4.41: `vox status` and `vox room post` are refused ("the node
    closed the connection before greeting") and the log says "Too many open files". The
    candidate: both exit 0 with 351 files open and no such line.
  - *Decided 5:* a member's daemon stopped, the room ended by its creator, the creator's
    copy deleted 64 s later, the member's daemon started: the room was off its `vox room
    list` at the first look, 7 s after the start, and a post into it was refused with
    "was ended for everyone by person". The extended proof
    (`creator_end_wound_down_while_away_clears_the_verified_checkpoint`, with the fourth
    member): green; with the mutant `member-ignores-board-end`: red on "his `vox room
    list` still lists it".
  - *Decided 6:* real OMP 19.4.4 with the candidate's extension. Registration gone 0.5 s
    after SIGKILL of OMP; 0.5 s after `/new`, with the new conversation's present; at the
    daemon's start for an OMP that exited while the daemon was down. An OMP suspended
    across a daemon restart kept its registration. The first build ended only a
    registration whose instance still existed, and so kept the one of an OMP that had
    exited in order: that is where "or the instance has been removed" comes from.
  - *Decided 8:* the measurement in decided 8. On that grown state with one computer
    stopped the published v0.4.41 measured 490% CPU for the daemon of three nodes, 22%
    for the second daemon, and 18.7 s for a `vox room post`; the candidate 39%, 6%, and a
    post at once.
- **Existing proofs run on the final source**, each once, in release with `test-knobs`
  (the three marked optional with `optional-proofs` too), all green: in
  `a_room_can_be_left_and_ended_proof` the seven tests
  `creator_end_wound_down_while_away_clears_the_verified_checkpoint`,
  `creator_end_while_away_clears_the_verified_checkpoint`,
  `delegated_end_while_away_gets_creator_endorsement`,
  `creator_withdrawals_for_another_room_or_future_do_not_erase`,
  `an_admin_the_creator_named_ends_a_room_and_then_it_takes_no_new_message`,
  `an_admin_removes_one_member_and_the_creator_readmits_it_forward_only` and
  `a_chosen_idle_end_ends_a_quiet_room_and_only_that_room`; in `agent_hook_proof`
  `a_session_opens_with_its_hook_and_ends_only_on_a_real_end`,
  `a_session_works_in_the_room_its_start_directory_is_mapped_to` and (optional)
  `nine_restarted_sessions_wait_for_registration`;
  `an_end_by_an_admin_revoked_meanwhile_does_not_stand_proof` (2);
  `a_member_trusted_while_unreachable_proof`; `a_member_that_restarts_finds_its_room_proof`
  (2); in `nodes_of_one_daemon_proof` (optional)
  `computer_removal_keeps_rooms_without_offering_removed_nodes` and
  `two_paired_computers_that_are_idle_exchange_nothing`. A first run of
  `a_session_opens_with_its_hook_and_ends_only_on_a_real_end` on the first candidate was
  red ("bob still lists the Session as \"\""); its cause was not established, and it was
  green on each of the three later runs.

## Links

- ADR-007 (G-22, G-28), ADR-018, ADR-029 (P420-OR-3, P420-OR-4), ADR-043 (CJ-11, CJ-12, CJ-17), ADR-051.
- `docs/release/v0.4.31.md` (the 85 tasks; its Coverage A maps fix-list items 1 to 100 to
  them).
- In the release's evidence archive, outside this repository: `regroup/report.md`,
  `regroup/ledger.md`, `regroup/components/`, `regroup/rulings-2026-11-20.md`;
  `v0431-fix-list.md` (items 1 to 94); `rca-systemic.md`, `rca-RcaWedge.md`,
  `rca-RcaSessions.md`, `rca-RcaStore.md`, `rca-RcaSchedStall.md`,
  `rca-StoreSize.md`, `rca-RcaChurn.md`, `rca-relay-only.md`, `plan-D.md`, `arm-repair.md`,
  `arm-replace.md`; `adr050/f/`; `perf-baseline/REPORT.md`;
  `fleet-exp/receipts/E9a-attempt6-MEASURED/`.
