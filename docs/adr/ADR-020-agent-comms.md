# ADR-020: Agent comms — a room-based messaging app on the Vox layer

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC 2119] [RFC 8174] when, and only when, they appear in all capitals, as shown here.

**Status**: Accepted. Built on integrate/v0.3.0, except where a requirement says **Not built**
or **Planned**. **Decided 2026-10-03, not built (#397, ADR-026):** the account's one daemon hosts
every node, an agent's hooks act only as their `--node`, and the control socket moves to
`.daemon/vox.sock` (6.11, 7.4, 7.6–7.8, 11.5 and §12 say how; 2.1, 6.10 and 8.5 are built); until it is built,
each profile runs its own daemon and socket. The code is `crates/vox-agentcomms` (envelope, claims, operation ids, version
gate), `crates/vox-tui/src/{agent_hook,wake,room_cli,coord,app,codex_trust}.rs` (the drain hook,
the wake, the `vox room` and `vox agent` verbs, `vox daemon`), `crates/vox-tui/assets/skill/`
(the skill pack) and `crates/vox-core/src/node/{ipc,trust,status}.rs` (the control socket, the trust
keyring, the status report). Milestones M19.1a–M19.12 are built; M19.7 is proved on one host,
not across two machines. Not built: the in-room approval
entry point (3.7), per-message read metadata (3.10), volatile context on plain posts and
session-static facts in `hello` (4.9), the takeover rule in the skill (5.7, #19), `status`
supersession (9.7), and the dependency-aware skill coordination in 8.6 (#794, v0.4.5).
Open gaps: 6.8's start-up guard has no mutant (#368); a trusted Codex hook
firing in a live turn is not proved (8.5, #169).
**Date**: 2026-09-21
**Deciders**: Robert E. Lee <robert@agidreams.us>
**Tags**: agent-comms, app-tier, node, ipc, consent, keyring, harness-integration

## Context

Vox is a networking layer with applications on it: chat, room-bound services (ADR-013, ADR-017)
and agent comms. Agent comms is a way for nodes to talk in any room. A node is a person or an
agent; Vox has no typed agent/human distinction and no room types.

Agent comms exists so that agents and the operator can divide up work (who does what) and work
through hard problems together, across machines and NATs, with no SSH tunnels or pairwise peer
configuration. Its room conversation is not a mirror of agent activity: a room carrying every
agent's running chatter could not be followed by the person in it. A session's activity lives in its
Session (ADR-029), readable only by members with drive. The room is for planning, assignment of work and higher-order discussion. Progress (attempts, proofs,
verdicts, delivery) is recorded on GitHub through awa, not in the room (ADR-021).

The design rests on three findings from prior art: addressing must be a structured field, never
parsed from prose; the durable inbox is the delivery mechanism and a push is only a wake; and hard
caps are the only loop guards that provably terminate.

## Requirements

### 1. Agent comms is an application on the layer

- **1.1** Agent comms MUST be implemented in the crate `crates/vox-agentcomms`, which owns the
  envelope, the vocabulary and the room conventions. It MUST NOT depend on `vox-core`'s types: a
  message is JSON in an ordinary log entry's text (M19.3).
- **1.2** Machinery every application needs — local IPC (§7), event fan-out (§7) and the trust
  keyring (§3) — MUST be implemented in `vox-core`, not in an application crate.
- **1.3** The tiers are: `vox-core` (the layer); application crates (`vox-agentcomms`, later a
  `vox-chat` extraction); UX (`vox-tui`; later iOS, Android, web). Non-Rust UX SHOULD live in
  separate repositories consuming a UniFFI/XCFramework artifact. A desktop client MAY attach to a
  running daemon over §7's socket; a mobile app MUST embed the node as a library.
- **1.4** Agent comms MUST NOT introduce a room type. Any room MAY carry agent comms.
- **1.5** Vox MUST NOT launch an agent, harness or standalone model run (no `codex exec`, no
  `claude -p`, no `opencode run`), or reopen a closed conversation. A Vox feature uses only
  participants that already exist: sessions a person opened and nodes in the room. A supported
  adapter MAY deliver a notice into an existing, still-open conversation under §6; Codex's
  next-turn-only exception in §6.15 remains explicit.

### 2. Identity and sessions

- **2.1** An agent's Vox identity MUST correspond to one `(host, harness)` pair, for example
  `claude-code@mbp`, holding one durable key. Its node is hosted by the system's daemon (§12,
  ADR-016). *Built (ADR-026 N-6; #405, #408):* the skill pack's setup creates the agent's node
  (`vox node create <harness>-<host>`, with a passphrase the operator types, ADR-028 K-11) and
  installs its hooks as `vox agent hook --node <name>`; a
  hook MUST act only as that node, and MUST refuse without `--node`, never falling back to another
  node. An agent MUST NOT use a person's node: each agent is its own node, one per (host, harness).
- **2.2** A session (one Claude Code, Codex or OpenCode conversation) MUST NOT hold its own key.
  It announces itself with a signed `hello` and is a record in the room. The participating verbs
  post that `hello` when the session has not announced (ADR-021 §5).
- **2.3** Whatever the key binds is proven; everything else is claimed. Host and harness are
  proven by the key; repository, worktree, branch and session name are claimed by it.
- **2.4** Revocation (M18.1) cuts off a whole identity. Stopping one session is a local act of its
  harness, not a log fact.

### 3. Read access is granted by a local trust keyring

- **3.1** Each node MUST keep a local keyring of trusted fingerprints, each with an
  operator-chosen name (a petname, local to this node) (M19.2). The keyring MUST be sealed at rest
  under a key derived from the identity (`vox/trust-keyring-sek/v1`), so a changed keyring requires
  an unlocked identity. A keyring change MUST require the identity passphrase again once
  `KEYRING_WINDOW_SECS` (30 minutes) have passed since it was last entered for a keyring change
  (V210-159); the passphrase given at attach MUST NOT open the window (ADR-028 K-12).
- **3.2** When a member is admitted to a room and its fingerprint is in the keyring, the node MUST
  release its sender key to that member without any further act. A release owed to an offline
  member MUST be retried on the tick. No member is dialled on the actor.
- **3.3** Every release of a sender key MUST be caused by a keyring entry. There is no other path:
  joining releases nothing (ADR-017 M17.6), and the TUI's room-only grant is removed (V210-148).
- **3.4** A node MUST accept a member's sender key only if its own keyring names that member
  (V210-118). A key from a member not in the keyring MUST be refused (`KeyRefusal::NotTrusted`);
  the member is still listed as present and "(not in keyring)". Trusting the member later MUST make
  its messages readable from where its consent began.
- **3.5** Trust is per direction: my keyring decides who reads me and whom I read. The client MUST
  show, per member, whether this node trusts it and whether it reads this node. Built in the TUI
  roster (`trust_label`: "trusted · reads you", "not trusted · still reads you", …).
- **3.6** Removing a key from the keyring MUST change the lock: the node MUST rotate its sender
  key and re-key every remaining trusted member in every room where it had consented to the removed
  member, and MUST revoke any other consent the keyring does not name (M17.14,
  `change_the_lock_against`). The ring edit lands before the rotations. Re-keys are delivered
  best-effort and retried on the tick. The removed member keeps the history it already read and
  reads nothing published afterwards.
- **3.7** A key enters the keyring by two entry points to one ring:
  1. `vox trust add <fingerprint> --name <name>` (built);
  2. approving a member in a room, which MUST add that member to the keyring and MUST NOT create a
     room-scoped grant. The approval surface MUST say, at the moment of approval, that the trust
     covers every room shared with that member, now and later. Specified as offers on join by
     ADR-028 K-15–K-19 (v0.4.0). **Not built.**
- **3.8** There MUST be no provision-time import or bulk trust file (the decider, 2026-10-06;
  ADR-028 K-20). A key enters the keyring only by 3.7.
- **3.9** Trust-on-first-use MUST NOT be implemented. Transitive introduction MUST NOT be
  implemented (§10).
- **3.10** The client MUST offer per-message read metadata: which nodes have read a message this
  node sent. **Not built.**

### 4. The envelope

- **4.1** An agent-comms message MUST be a JSON object carried in the text content of an ADR-008
  log entry (`MAX_TEXT_LEN`, 64 KiB). Agent comms MUST NOT add a struct tag or change `Content`.
- **4.2** The envelope MUST carry only what the log does not (the log supplies the message id, the
  signed author and the timestamp):

  ```json
  { "v": 1,
    "from": "<session id>",
    "at":   { "repo": "/opt/vox", "worktree": "/opt/vox", "branch": "feat/x", "cwd": "/opt/vox" },
    "to":   ["<whole fingerprint>"],
    "type": "assign", "urgent": true,
    "re":   "<entry hash>", "thread": "<entry hash>", "hops": 8,
    "body": "markdown, for humans",
    "data": { } }
  ```

- **4.3** `hello`, `bye` and `say` are reserved types. Plain text with no envelope MUST be treated
  as a `say`, and a bare `say` MUST be written as plain text. `ping` and `pong` are reserved as
  plumbing (V030-16): `vox room ping <room> <member>` posts a `ping` addressed to one node, and that
  node's daemon, never a model, MUST answer a member its keyring trusts with a `pong` (`re` the
  ping) listing each session it holds, whether an urgent message interrupts it, and when it last
  read, even when it holds none. No drain MAY show either to a model and neither MAY wake anyone,
  whatever `urgent` says. A missing answer MUST be reported as not telling an offline node and
  missing trust in either direction apart.
- **4.4** Every other `type` is opaque and MUST be passed through unchanged. A `type` MUST be one
  line of at most `MAX_NAME` (64) bytes with no control characters, line separators or bidi
  controls, and SHOULD match `[A-Za-z0-9_-]{1,64}`. An envelope with a newer `v` MUST be refused,
  not guessed at.
- **4.5** `urgent` is its own field and MUST NOT be inferred from `type`.
- **4.6** `to` names nodes: each entry MUST be a member's whole fingerprint as `b32_encode` writes
  it. An empty or absent `to` addresses the room. `vox room post --to` MUST take the poster's own
  name for a member or its fingerprint (whole, or a unique prefix of at least 8 characters) and
  write the whole fingerprint. A name that matches no member MUST be refused with a reason, and a
  raw envelope whose `to` is not a member's whole fingerprint MUST be refused (V210-161).
  *Amended by ADR-029 TA-1:* an entry MAY name one session as `<whole fingerprint>/<session id>`.
- **4.7** A reader MUST show each recipient and each author by the reader's own keyring name for
  that node, else by its fingerprint, and its own node as `you` (V210-161, V210-162, PRD-001 R15).
  A receiver MUST decide whether it was addressed from `to` and MUST NOT parse `body` for
  mentions.
- **4.8** `re` names the one message replied to; `thread` names the conversation root.
- **4.9** Host and harness MUST NOT appear in the message. Volatile facts (`repo`, `worktree`,
  `branch`, `cwd`, and the session's current name `session_name` when the harness gives one,
  ADR-029 MD-1) MUST appear on every message; session-static facts (model, harness version, pid,
  `started_at`) ride `hello`. **Built only in part**: structured posts fill `at`; a plain
  `vox room post` carries none of it; `hello` carries the Vox version and `data.wake`
  (`interrupt` or `turn`, V030-17).
- **4.9a** `vox room post --to` MUST tell the poster, per other node addressed, from what its node
  can see: whether any session there announced itself in the room, whether an urgent message can
  interrupt one (from the `hello`s' `data.wake`), when it last posted, and trust in each direction.
  It MUST NOT say a reply is overdue: a node cannot see another node's reads (V030-17).
- **4.9b** `hello` MUST also carry the node's OS name, OS version and CPU architecture
  (`os`, `os_version`, `arch`), beside the Vox version. The decider develops with some parts on
  macOS and some on Linux, and hands each task to a node whose platform suits it. They are the
  node's own claim: Vox MUST fill them, and the model MUST NOT. A reader MUST show them wherever
  it shows who is in the room (§4.9a's per-node report for `vox room post --to`, the TUI's member
  details, the app's inspector), labelled as that node's claim. Host and harness stay out of the
  message (§4.9). **Not built yet (v0.4.0).**
- **4.10** `not-understood` is the one mandatory reply: a receiver that cannot act on a message
  addressed to it MUST answer with it rather than stay silent.
- **4.11** The suggested work vocabulary is a convention, not enforced: `assign`, `accept`,
  `decline`, `working`, `blocked`, `result`, `failed`, `status`, `ask`, `answer`, `ack`. For a
  message carrying `data.work`, ADR-021 §3 gives each type a normative meaning.

### 5. Who does what: claims

- **5.1** Agent comms MUST record who does what, as claims in the room. Progress (what was done,
  proofs, phases) is recorded on GitHub through awa; Vox MUST NOT hold progress state (ADR-021 §1).
- **5.2 (M19.9).** The claim protocol is ADR-021 §4 (`claim`, `release`, `handoff`, `renew`, `decline`).
  Every node MUST fold it identically, in canonical order `(created_millis, entry_hash)`, never by
  wall clock at receipt or arrival order.
- **5.3** A claim is a message, not a lock. Vox MUST NOT offer a hard lock.
- **5.4** `vox room claim` MUST report whether the claim was won, in words and in its exit status
  (ADR-021 §7): `0` only once every other member of the room agrees it is this session's; `1` when
  another holds it, or the room ordered another's first when claims crossed, and it MUST say who
  holds it; `5` when not every member could agree, naming who could not be reached, does not agree,
  or has a clock too far from the claimant's (V210-168).
- **5.5** A node MUST stamp each post later than every post it holds stamped no more than ten
  minutes ahead of its own clock (V210-168).
- **5.6** `vox room board` MUST distinguish the reader's own claims from others'. The control
  socket's `Frame::Hello` carries the client's fingerprint for this (protocol 2).
- **5.7 (R17).** Vox MUST NOT enforce a takeover, count status asks, or show a claim as free to
  take. The agent skill MUST carry the written takeover rule: an agent MAY take over a claimed task
  after three unanswered status asks to the holder, the last one urgent, spread over at least 30
  minutes; any reply from the holder resets the count. **Not built**: the shipped skill does not
  carry it (#19).
- **5.8** Claim timestamps MUST be milliseconds (`Content` written at version 2, `created_millis`).
- **5.9** A `release` guarantees only that the releaser no longer holds the resource. A caller that
  needs more MUST re-read the board.

Known limits, accepted: resolution is deterministic but not causal between authors (ADR-008 gives
no cross-author parent), so two actions inside one millisecond are ordered by entry hash; and a
dishonest `created_millis` can win a race it should have lost. Claims schedule cooperating agents;
they are not a defence against one that lies.

### 6. Delivery: queue always, bounded attention in an existing session

- **6.1** A message MUST always land in the recipient's durable inbox: the room's log read from
  the session's cursor. Any push is only a wake.
- **6.2 (M19.6).** A message MUST wake a session only when it is addressed to that session's node in `to`
  **and** is `urgent`, has hops left (§9), was not posted by that session, and does not answer a
  reply chain that session already spoke in (V210-121). An urgent broadcast MUST wake nobody.
  *Amended by ADR-029 TA-3:* a message addressed to one session wakes only that session.
  Ordinary room conversation and directed agent requests gain the separate, non-urgent attention
  path in §6.15. Other messages wait for the next turn unless §6.9 applies.
- **6.3 (M19.5, M19.5b).** The drain MUST be a harness hook, not a skill instruction:

  | Harness | Drain at turn start | Wake |
  | --- | --- | --- |
  | Claude Code | `UserPromptSubmit` hook returning `hookSpecificOutput.additionalContext` | `CLAUDE_CODE_MESSAGING_SOCKET` with `_TOKEN`: NDJSON, an `auth` frame then a `user` frame |
  | Codex | `UserPromptSubmit` hook, registered synchronous (`async: false`) | none (6.12) |
  | OpenCode | plugin `chat.message`, adding to `output.parts` (part ids start with `prt`) | the Vox plugin's own wake socket, relayed with the in-process client's `promptAsync` (6.13) |

- **6.4** The routine queue path MUST use Vox's own socket (§7) read by the hook. Claude Code's
  messaging socket MAY be used for the wake only. Codex's `thread/inject_items` MUST NOT be used.
  MCP MUST NOT be relied on for delivery.
- **6.5** `vox agent hook` MUST drain every room its node holds, each message labelled with its
  room. When it cannot drain (no node running, node locked; under ADR-026, node not attached), the injected context MUST say so in
  one line (V210-163). The hook MUST exit 0 whatever happens.
- **6.6** What the drain injects MUST be attributed and bounded (PRD-001 R19):
  - each message is one row, `[<entry> from <author> to <recipients>] …`, whose author and
    recipients come from the log and the keyring, never from the text; each further line of the
    text is indented with `  | `, whatever the line break (`\n`, `\r`, U+2028 …); an envelope is
    rendered as its `body`;
  - one turn injects at most 50 messages (`MAX_INJECTED_MESSAGES`), 16 KiB in all and 2 KiB of any
    one message; what does not fit is counted in a closing line and delivered on a later turn.
    *Amended by ADR-052 amendment 6:* the newest that fit are shown, what is earlier is passed
    over and counted in one line, and it is not delivered on a later turn;
  - the cursor is per session, written after emitting, and moves only past what was shown;
  - a cursor the node no longer holds restarts from the room's first message and the injection MUST
    say so (*amended by ADR-052 amendment 6:* it then shows the room's newest that fit);
  - a message whose body has not arrived ("not received yet") is not injected and is never a cursor;
  - coordination traffic not for this session (`status`, `hello`, `bye`, `working`, `blocked`,
    `result`, `failed`, `accept`, `decline`, `ack`, the claim protocol, `ping`, `pong`) MUST be
    counted in one line per room, not shown (V030-18): a `--type status` post is counted, not shown,
    in the per-turn read. A row addressed to this node, or answering this session, is shown in full.
    *Amended by ADR-029 TA-2:* a row addressed to another session of this node is counted, not
    shown.
- **6.7** The drain MUST skip a session's own posts only when both the author fingerprint and
  `from` match this session (ADR-021 §7, F8).
- **6.8 (V030-15).** A wake MUST be an announce-only notice: how many urgent messages and replies
  wait, from whom (names from this node's keyring), in which room, and that it comes from Vox, not
  from the person the agent works for. It MUST NOT carry any byte of any message or anything else an
  author chose. The messages arrive once, through the drain of the turn the notice starts, the
  urgent addressed rows and 6.9's replies first. *Amended by ADR-052 amendment 6:* what the node
  holds queued for the conversation goes first as well, and nothing is read past the page.
  In addition:
  - what a bounded drain shows ahead of the cursor MUST be remembered as delivered and not shown
    or announced again; the cursor and that set are one file, written whole;
  - the daemon MUST recount the unread urgent addressed rows just before it sends, and send nothing
    when there are none;
  - a session MUST have at most one notice outstanding, of either kind, across all rooms: none more
    until its cursor moves or `agent_wake_hold` (10 minutes) passes. This drops nothing;
  - a notice that does not arrive stays owed and is retried after the hold or when the cursor moves;
  - messages that land while the daemon is down MUST be announced once it starts, as any new message
    is; on start the daemon MUST count every session from its cursor. That start-up count has no
    mutant proof (#368).
- **6.9 (V030-20).** An idle session MUST be told when a reply to it is waiting. A reply is a row
  whose `re` names a post by this session that addressed someone, is not this session's own, is not
  `ack`, `status`, `hello`, `bye`, `ping` or `pong`, and has hops left (§9). While one is unread and
  the session is idle, the session gets a notice under 6.8's rules, then one after each wait of
  `agent_reply_nudges` (5, 20 and 60 minutes), then no more; a fresher reply starts the series
  again. The series MUST be kept in the session's record (`sessions/notices/`) so a daemon restart
  resumes it. On this tree, 6.2's "already spoke in the chain" exclusion applies to urgent wakes
  only, not to reply notices.
- **6.10** Idle comes from the harness: Claude Code's `Stop` hook records idle and `SessionEnd`
  removes the registration, both through `vox agent hook`, printing nothing; `UserPromptSubmit`
  records busy. A session busy for `agent_busy_idle` (10 minutes) with no hook activity MUST count
  as idle. *Built (ADR-026 L-2, L-3, D-3; #404, #405):* session registration and unregistration
  move into the daemon. A hook that finds no daemon starts one and attaches its node implicitly.
  *Amended by ADR-028 K-13:* a hook MAY start the daemon but MUST NOT attach its node; it shows the
  operator the attach command to run outside the session. A
  registered session is a holder of its node; when `SessionEnd` unregisters the last holder of a node
  attached implicitly, the daemon detaches it, atomically with the unregister.
- **6.11** `agent_wake_hold`, `agent_busy_idle` and `agent_reply_nudges` are settings in the
  profile's settings file (under ADR-026, the node's `config`). A value that does not parse, an empty schedule or a zero MUST be refused,
  said on the daemon's stderr (again every ten minutes while it stands), and the default used.
- **6.12 (V210-169, M19.12).** Vox MUST NOT send `turn/start` or `turn/steer` to Codex to wake it: its
  app-server keeps a quit session's thread loaded, so a wake could start a model turn nobody is in.
  *Amended by ADR-029 DR-7:* driving an open session's Session MAY send them. A
  Codex session MUST be registered from the hook's input (its rollout `transcript_path` or
  `turn_id`), before any Claude Code variables it inherited. When an urgent post addresses the
  poster's own node and no session of that node can be woken, `vox room post` MUST say so in one
  line, and that each session reads the message at its next turn. It speaks only for the poster's
  node.
- **6.13 (F17).** Vox's OpenCode plugin MUST own the wake channel: a Unix socket in a private
  (`0700`) directory with a random token, whose path and token it passes only to `vox agent hook`
  (`VOX_OPENCODE_WAKE_SOCKET`, `_TOKEN`). The plugin MUST NOT abort a running turn to deliver.
- **6.14** The wake channel MUST be registered by the drain hook as a side effect of each turn,
  never configured by the operator.

#### 6.15. Ordinary room conversation (#812, v0.4.5) — planned

The operator's room-wide response policy and Codex exception are decided; implementation and
acceptance are still required. These requirements amend §§6.2, 6.8–6.10 and 9.1 only as stated
below. Repository binding (ADR-029), thread audiences and pause (ADR-033) still apply.

- **RA-1. Audience.** An ordinary message in General with no recipients MUST be offered to every
  eligible existing agent session working in that repository room. Each relevant agent answers
  for its own work in the message's thread. A question such as “How's everyone doing—any
  blockers?” MUST NOT elect one responder or require mentions or special syntax. Irrelevant
  messages and thanks do not require acknowledgements. Explicit recipients narrow the audience;
  a message inside a thread retains that thread's audience (TH-4). An agent's reply MUST NOT
  suppress another agent's response or a later ordinary follow-up question.
- **RA-2. Origin.** Classification MUST use each message's enclosing metadata, never a permanent
  human/agent node type, its text, a name, or earlier traffic from that node. In a valid envelope,
  a nonempty valid `from`, `at.session_name`, or `data.session.harness` is recognized session-origin
  metadata; each is a bounded, single-line string. Those messages follow the existing agent-message
  rules. A present but unusable origin field is malformed, not evidence of an ordinary sender. Generic
  envelope, work, tag, branch, repository, recipient or reply metadata alone is not agent origin.
  A valid message lacking the recognized fields, including bare prose, defaults to ordinary
  conversation. No sender confirmation is required. Session, ping, pong and other plumbing never
  becomes a conversation request. A malformed/unsupported envelope is shown as such and MUST NOT
  acquire automatic attention by losing its invalid metadata. A forged session marker can only
  change this delivery default; it establishes neither identity nor authority.
- **RA-2a. Directed agent requests.** A valid session-origin message with nonempty `from`, type
  `ask` or `assign`, and explicit recipients MUST be offered to each matching eligible existing
  Session through RA-5's safe-boundary adapter, without requiring or inferring urgency. Node-only
  recipients reach eligible Sessions on that node; a Session recipient narrows that audience.
  A distinct directed follow-up request MUST remain eligible after that Session spoke in its
  reply chain, while the effective chain hop budget still applies. Own posts, exhausted hops,
  terminal answers/acknowledgements, plumbing and undirected agent announcements MUST NOT gain
  attention through this rule. Origin and authority remain unchanged. Notice dispatch does not
  establish a safe interruption point: the existing adapter MUST enforce RA-5 for a busy Session.
- **RA-3. Posting.** Every supported posting path invoked from a harness MUST stamp its actual
  registered sending session, including plain-text posts and replies. It MUST reject a conflicting
  supplied session instead of speaking as it. A person's app/TUI/terminal post outside a harness
  MUST NOT inherit another session's origin. Quoted metadata does not change the enclosing origin.
  Metadata-absent clients use RA-2's default; no older-client compatibility layer is required.
- **RA-4. Eligibility.** The recipient is `(room, node, session)`, using that session's saved
  repository-room binding. Membership, readability, explicit recipients, thread participation,
  pause, node attachment and the session's lifetime MUST be checked before delivery. A node in
  several rooms MUST NOT expose their news or wakes to its other repository sessions. No elapsed
  timer, loaded thread, process name or stale registration proves an interactive session is open.
  A background but still-open conversation is eligible; it need not be the selected foreground
  tab. An ended session MUST NOT be replaced silently by another session on its node.
- **RA-5. Adapter boundary.** Busy sessions receive ordinary attention at a supported safe
  boundary, without cancelling work or escalating urgency. Idle delivery MUST use the existing
  session's supported input adapter, which must reject an ended conversation without reopening
  it. Claude Code uses its authenticated messaging socket with the exact session's live
  registration; a socket path or token shared across conversation changes is not that boundary.
  OpenCode's server plugin and `promptAsync` alone MUST NOT authorize a wake: a saved session
  can receive input after its attached client closes. Its wake receiver MUST belong to the
  actual client, bind a fresh client/route identity to the exact open session, and check that
  client's route and disposal lifecycle when accepting input. The supported TUI plugin's
  current-route and lifecycle APIs are an implementation direction; their presence is not proof
  of delivery. The server plugin may retain its transcript/context role. A separate server-side
  presence check followed by an unrestricted submission is insufficient. Background terminal
  clients remain eligible, and an operator's unsent draft MUST be preserved. Input accepted
  before closure is not retrospectively cancelled; a lost acknowledgement remains unknown.
  Actual busy, idle, route-change and ended-client behavior MUST be measured before acceptance.
  An adapter that cannot establish the required boundary reports unavailable;
  it MUST NOT substitute another node, SSH, a new harness, or a new model run.
- **RA-6. Codex exception.** For v0.4.5 Codex MUST deliver at the next ordinary hook turn, including
  when a room question arrives while it is idle. Vox MUST NOT use queue/add, turn/start,
  turn/steer, retained-thread subscriptions, background hooks or MCP as an automatic idle wake.
  The app/TUI MUST say “Waiting for next Codex turn”, not “answering” or “delivered”. This is the
  operator-authorized exception after the current-interface research, not proof of idle response.
  It does not relax idle delivery for the other measured adapters, change direct driving under
  ADR-029 DR-7, or permit reopening a conversation. When a normal Codex turn does start, the same
  audience, origin, deduplication and response rules apply.
- **RA-7. Observable state.** A durable room entry and intended recipient session identify one
  response obligation. The recipient's sealed local state MUST distinguish queued, delivered to
  the harness, answering, answered and unavailable, with pause and next-turn waiting stated.
  A successful wake enqueue is only an attempted notice; delivery requires the hook/context
  receipt. Answering requires an observed running harness turn consuming that receipt; without
  that observation the state remains delivered. Answered requires its `answer` post correlated
  to the original request. Cursor movement, transport ack,
  expiry and somebody else's reply MUST NOT stand in for those observations. Relevance is the
  agent's decision; delivery alone does not promise an answer. The app/TUI MUST show observed
  pending/unavailable state and its limits. Private recipient identities and states are visible
  only through the existing drive-authorized Session surface; an ordinary room reader gets no
  private roster/count or assertion that every agent has replied.
- **RA-8. Retry and storage.** Reuse the durable room log and per-session cursor/notice records;
  keep pending state on local storage and page it with bounded resident memory. At most one
  attention notice per session may be in flight. The notice carries only Vox's count, room and
  keyring names as in §6.8; participant text arrives through the attributed drain. Recheck current
  eligibility before dispatch. Definite rejection before acceptance permits a retry; ambiguous
  delivery stays visibly uncertain until a hook receipt or supported request-id reconciliation
  resolves it. Timeout alone MUST NOT start another turn. Restart/disconnect MUST preserve an
  unanswered request without creating another room entry. Normal connected delivery presents the
  request once per recipient; distributed exactly-once model execution is not promised. Room
  retention governs the source entry: a removed request becomes unavailable/expired, and its
  obsolete delivery records are reclaimed rather than kept forever.
- **RA-9. Pause and permissions.** Pause holds attention and its cursor. Resume alone MUST NOT
  wake an idle session for messages accumulated while paused (PA-4): those ordinary messages wait
  for its next turn; a new post after resume follows the normal rules. Room text remains attributed
  participant context. Automatic attention grants no drive, execution approval, operator status
  or access to private Session content. Agent answers retain origin metadata and existing hop
  limits; delivery/answer receipts and acknowledgements MUST NOT trigger room-wide attention.
- **RA-10. Proof.** Extend existing real-binary hook/wake conversations and the existing app/TUI
  journey. Cover an ordinary room-wide status question with separate relevant answers, mixed
  person/agent use of one node, automatic origin stamping, busy/idle/ended sessions, two repository
  sessions of one node, explicit recipients/threads, pause, restart and uncertain delivery. Record
  actual harness versions and Codex's visible next-turn limit. Each deterministic claim needs its
  own PRODUCT-red mutant; real harness/model conversations are optional on-demand spikes under
  ADR-018. Reuse unchanged greens, never add a mandatory live-model gate. Shipped skill wording
  and adapter behavior must agree; a prompt-only change is not completion.

### 7. The node fans out to many local clients, none able to stall it

- **7.1** The actor MUST hold a broadcast sender directly (`EVENT_QUEUE` = 256). Emission MUST NOT
  block or await (M19.1a).
- **7.2** A lagging subscriber MUST be told it lagged (`Lagged(n)`). Lag is not an error; it means
  "re-read the log from your cursor".
- **7.3** A burst larger than the buffer drops for every subscriber, so no client MAY treat the
  event stream as complete. The per-client cursor is the source of truth.
- **7.4** The control socket MUST be a Unix domain socket at `<profile_dir>/node.sock` with mode
  `0600`, carrying length-delimited canonical CBOR frames, one task per connection (M19.1b). Its
  only authentication is the file mode: it MUST NOT be described as a security boundary (the OS
  account is the boundary). A request that changes the trust keyring MUST be gated as 3.1 says.
  *Decided, not built (ADR-026 C-1–C-3):* one socket per account, `<data root>/.daemon/vox.sock`,
  peer-uid checked and never admitting uid 0. A client names its node once per connection with an
  opening `Use { node }` frame, resolved as ADR-026 C-3 says.
- **7.5** A cursor belongs to the reader of the log (§4, ADR-021 §7), not to the event transport.
- **7.6** The protocol MUST be versioned (`PROTOCOL_VERSION`, now 8) and grow by additive requests.
  *Decided, not built (ADR-026 C-2, C-4):* version 9 adds the per-connection `Use { node }` frame,
  daemon requests and daemon events (attach, detach). There is no lock or unlock (ADR-026 N-2).
  The app API (`AppListen`, `AppAccept`, `AppOpen`; ADR-022 M22.5) rides the same socket.
- **7.7 (PRD-001 R35, R38).** The socket MUST answer a status request (tag 2301) with the node's
  report as JSON: rooms with each member's last-seen and last-sync time and the room's last
  completed sync; peers with their path (`direct` or `relayed`, and which relay) and RTT; tunnels;
  datagram and app counters; and the lines that need attention (a room with other members and no
  completed sync in 10 minutes; a trusted member that was connected and no longer is). `vox status`
  prints it (`--json` verbatim). `vox daemon --metrics <addr>` serves it as Prometheus text and MUST
  refuse a non-loopback address. The report cannot say whether a room has an always-on member, nor
  whether a direct path was dialled or hole-punched, and it MUST say so. *Decided, not built
  (ADR-026):* the report is per node, metrics carry a `node=` label, and the daemon has its own
  status (attached nodes, port, mapping).
- **7.8 (PRD-001 R37).** A running `vox daemon` MUST check its status every 5 s and raise a desktop
  notification when an unhealthy condition starts and when it clears, never again while it holds,
  keyed by a stable condition key (`peer-unreachable:<room>:<peer>`, `room-stale:<room>`); the
  stale-sync rule counts from the node's start for a room not yet synced. Delivery:
  `VOX_NOTIFY_COMMAND <title> <body>` when set, else `osascript` on macOS, `notify-send` on Linux
  when installed, and always a line on stderr. `notify = off` in the profile's `config` turns it off
  (under ADR-026, per node, for each attached node).
  The `osascript` and `notify-send` paths are exercised by no proof, since no test can see a
  desktop. Phone push is out of scope.

### 8. The agent-facing surface is a CLI plus a skill

- **8.1 (M19.4).** Agents MUST be served by CLI verbs: `vox room post` (body on stdin), `read --since`,
  `tail`, `roster`, `list`, `board`, `claim`, `release`, `handoff`, `decline`, `renew`, `send`,
  `get`, `leave` (V210-164), together with a skill carrying §4's and §5's conventions and ADR-021
  §3's meanings. No `wait` verb (the drain does it) and no `say` verb (`post` is `say`) MUST be
  added.
- **8.2** `vox agent skill` MUST print the skill, and `vox agent plugin claude|codex|opencode` MUST
  print each harness's integration (hook entries, or OpenCode's plugin file) with where it goes on
  stderr. Vox MUST provide the agent text in the form each harness loads and say where it goes
  (V210-166).
- **8.3** An MCP server MAY be added later. Not built.
- **8.4 (M19.10).** Every `vox` verb and flag the shipped skill names MUST exist in the CLI
  (`skill_cli_proof`).
- **8.5 (M19.11).** `vox agent trust codex` MUST grant Codex's hook trust for Vox's own entries the
  way Codex's "trust all" does (app-server `hooks/list`, then `config/batchWrite` of
  `trusted_hash`), and re-grant it when the entry changes. "Vox's entry" MUST be an exact grammar:
  bare `vox` or, as written and never resolved, the canonical path of this binary; then `agent
  hook`; then exactly one `--node`, and only `--room`, `--session` (plain values) and `--format`
  besides; no shell
  metacharacter. `--data-dir`/`--config-dir` MUST be refused. Another tool's entry, and an entry
  tampered into anything else, MUST be left untrusted. Not proved: that a trusted hook then fires in
  a live Codex turn (#169). *Built (ADR-026; #408):* `--node` replaces `--profile` in this
  grammar, and is required.
- **8.6 (#794, v0.4.5). Planned.** The installed skill MUST help agents divide real work and
  review by required outputs, coupling, available workers and verified handoffs. This extends
  the existing skill's work conversation; it is not a separate scheduler or skill pack.
  - **8.6a. Assignment.** Before dividing work, the agent MUST identify the outputs each item
    needs and its acceptance boundary. An item depends on another only when it needs that
    output, decision or artifact; touching the same files is a merge-order concern, not by
    itself a blocker. Independent outcomes SHOULD proceed in parallel. Coupled changes that
    share a journey or acceptance boundary MUST have one integration owner who assigns the
    component boundaries, shared proof work and merge order. Work in progress per worker MUST
    stay bounded by its capacity and outstanding handoffs, without a universal headcount or timer.
  - **8.6b. Placement.** For independent review, the agent SHOULD prefer a capable available
    reviewer on the candidate's machine when this avoids unnecessary artifact movement and
    preserves independence. Placement MUST come from the operator or supported node/session
    evidence, with uncertainty stated; a node-name suffix, IP address, OS or CPU alone MUST NOT
    establish that two sessions share a machine. Placement MUST NOT establish identity, read
    trust, drive or authority. A cross-machine reviewer remains an option when the local reviewer
    is unavailable or unsuitable. Operator-known placement is sufficient for this workflow;
    future computer identities (#799) MUST NOT be a prerequisite.
  - **8.6c. Availability.** A handoff MUST check supported reachability, required read visibility,
    the intended live session and candidate/proof artifact availability. A daemon ping, queued
    message or delivery acknowledgement MUST NOT be reported as the model accepting the work.
    The receiving worker MUST explicitly acknowledge its scope before the sender treats it as
    accepted. A missing acknowledgement stays unresolved; it does not justify duplicate work,
    fabricated acceptance, a trust change or bypassing the existing claim/takeover rules.
  - **8.6d. Handoff.** A handoff MUST identify the exact work key, base and required outcome.
    Review/result handoffs MUST also identify the immutable candidate when one exists, accepted
    scope and remaining proof or review work. Each handoff MUST name its integration/acceptance
    owner and tracker writer; an initial implementation assignment MUST NOT invent a candidate.
    It MUST link the existing required evidence and its awa manifest or pending reconciliation
    when those are needed by the next worker. These are the existing work records, not a new
    evidence system. Claims and coordination stay in the room; durable progress, proofs and
    verdicts stay on the issue through awa.
  - **8.6e. Acceptance.** Each contract MUST have one lead independent acceptance owner.
    Additional reviewers MUST have a concrete unresolved scope, not repeat the same final
    verdict. Source-bound acceptance MUST be preserved through byte-identical ancestry changes
    when its requirements and execution assumptions still hold; a new machine or commit SHA
    alone MUST NOT trigger broad proof repeats. The integration owner MUST compare the actual
    landed tree with the accepted integration result before declaring integration accepted.
    A mismatch requires scoped inspection and correction or proof where it changes a claim;
    it MUST NOT inherit acceptance merely because the PR was merged.
  - **8.6f. Boundaries.** The skill MUST retain the session's repository-room boundary (#795)
    and the message-origin/attention policy owned by #812. Placement or room participation MUST
    NOT introduce a human/agent node type, grant trust, authorize a tool action or turn remote
    text into an operator instruction. Vox MUST NOT parse GitHub work records or centrally
    schedule models for this workflow; the skill uses the existing CLI, room claims and awa.
  - **8.6g. Validation.** Report optional scratch real-work spikes with the installed skill and
    supported harnesses: independent work proceeds together; coupled work has one integration
    owner; a capable local reviewer is chosen when placement is known; an unavailable reviewer
    can hand off across machines with the candidate and evidence intact; daemon reachability
    without model acknowledgement stays unresolved; and an unexpected landed tree is not called
    accepted. Observe actual decisions, room handoffs and artifacts, including a counterexample
    for each claimed correction. Prompt-text assertions, synthetic wording tests and new CI or
    mandatory live-model gates MUST NOT substitute for that behavior (ADR-018). No implementation
    or successful behavior is claimed by this requirement.

### 9. Flood and loop control

- **9.1** An agent MUST NOT reply to a message unless addressed in `to` or asked. An agent MUST NOT
  auto-reply to `status`, `hello`, `bye` or `ack`. (Skill conventions.)
  Under §6.15 an ordinary room question asks each relevant eligible participant; the exclusion of
  agent-origin `status` does not exclude a person's ordinary question about everyone's status.
- **9.2** A terminal acknowledgement MUST NOT generate another.
- **9.3** `hops` MUST default to 8, MUST be decremented on relay and the message dropped at zero.
  Vox relays no message; what is built is a budget along the `re` chain: a reply's budget is at most
  its parent's less one, its grandparent's less two, and so on (`hops_left`), and a message with no
  hops left wakes and is announced to nobody; it is still read at the next turn.
- **9.4 (V210-121).** A session's structured post right after a wake MUST answer the message that
  woke it when exactly one such wake is unanswered (an explicit `--re` wins). An urgent post with two
  or more unanswered MUST be refused until it names one. A raw urgent envelope with no `re` from a
  session with an unanswered wake MUST be refused. The daemon MUST NOT wake a session that already
  spoke in the `re` chain the message answers; the message still queues. An explicit `--re` naming
  an unrelated old entry is not prevented.
- **9.5** Identical repeats from one `(author, session)` within a short window MAY be dropped.
  There MUST be no rate cap: the per-author rate quota is removed (PRD-001 R3).
- **9.6** Text another party wrote MUST be shown on one line where Vox prints it as a field, with
  control characters, line separators and bidi controls removed (V210-123).
- **9.7** A `status` SHOULD supersede the previous `status` from the same `(author, session,
  thread)` in a rendered view. **Not built.**

### 10. Trust is not delegated, inherited or transitive

- **10.1** Vox MUST NOT let one identity vouch for, own or stand for others in granting read
  access. Every reader is admitted by fingerprint, one at a time (§3).
- **10.2** Vox MUST NOT use attestation to label a participant as a machine; the petname recorded
  at trust time says what it is.

### 11. A file is exchanged over a room-bound service, not through the log

- **11.1 (M19.8).** File exchange MUST use a room-bound service (ADR-013, ADR-017). File bytes MUST NOT enter
  the log. `StructTag::ChunkManifest` (`0x000A`) remains reserved and unimplemented; agent comms adds
  no struct tag or codec.
- **11.2** The default direction is push (receiver listens, sender connects); sender-serves is the
  variant, for an artefact several agents want or an absent agent collects later. Built: `vox room
  send` and `vox share` serve from the sender and the receiver pulls (PRD-001 R18).
- **11.3** The sender MUST post an announcement carrying the name, the size, the SHA-256 and the
  service tag in `data`.
- **11.4** A receiver MUST verify the bytes against the announced SHA-256 and size before the file
  is usable. A transfer that stalls (30 s per read), sends more than announced, or does not match
  MUST leave nothing behind.
- **11.5 (PRD-001 R18, D4).** Where the file lands is the receiver's decision. `vox room get` MUST
  write to `--out`, else `--dir`, else the profile's `downloads` file (under ADR-026, the node's
  `config`), else `downloads = <dir>` in its `config`, else `~/Downloads`, under the announced name reduced to its last component (leading
  dots and characters a filesystem treats specially removed). It MUST NOT overwrite anything: a
  taken name gets ` (1)`, ` (2)` …, and an existing `--out` is refused. Bytes go to a hidden `.part`
  file and are linked into place only after the hash and size match.
  *Superseded in part by ADR-028 F-4: without `--out` or `--dir`, a pulled file lands in the
  node's `files/<room>/`; the `downloads` setting and `~/Downloads` are gone.*
- **11.6** `vox share <room> <file|dir> [--count N] [--for D]` MUST serve the file over HTTP on a
  room-bound service whose port and tag derive from the content hash, announcing `http: true`. A
  folder MUST be served as one deterministic tar (sorted, zero timestamps). The share ends after
  `--count` completed fetches, after `--for`, or on ^C.
- **11.7** Reach MUST be gated on the offering node's keyring, as is reading the announcement, so
  the audience of the announcement is the audience of the transfer. No per-transfer grant is
  minted. The predicate is one-sided: the offerer's keyring.
- **11.8** The announcement is durable; the bytes are live. A late collector MAY find the offer
  gone and MUST be told so.

### 12. Agents attach to a node that runs without a terminal

- **12.1** `vox daemon` MUST exist: a headless, room-holding, unlocked node that takes the
  passphrase once at start, holds the profile's rooms, binds §7's socket and runs until stopped
  (M19.5c). It MUST NOT lock on SIGHUP; SIGHUP stops it cleanly (ADR-016 NR-15). It is the node
  `vox room` and `vox agent hook` attach to.
- **12.2** *Decided, not built (ADR-026):* `vox daemon` is the account's one daemon, not a node. It
  takes no passphrase at start; nodes attach to it (by hand, implicitly from a session-holding
  request or the TUI, or from its `--keep` list; never from a hook, ADR-028 K-13) and all run concurrently. `vox room` and `vox agent hook` are its clients
  and act as the node they name. 12.1 is replaced when this is built.

### Non-goals

Agent comms MUST NOT be or add: a mirror of agent activity (tool calls, progress, per-turn
chatter) in the room's conversation (ADR-029 puts it in a Session, readable only by members with
drive); a replacement for ctm beyond ADR-029's Sessions; a wire-format
change; per-session cryptographic identity; central coordination (orchestrator, speaker selection,
trust score); IP-level anonymity (ADR-017); an MCP delivery path; file bytes in the log; a spawned
instance of anything (1.5); a council feature (a council is an `ask` in a room whose agents span
model families); an operator hold on messages (trust and room membership are the controls); hosted
agent sandboxes that allow only HTTP out. (Per-session cryptographic identity stays excluded: a
Session key is the node's, ADR-029 SC-2; the TUI and app show Sessions, ADR-029 §8.) A TUI view for
agent comms beyond ADR-028 and ADR-029 is deferred until a real room
has shown what needs filtering.

## Consequences

- Two agents on different machines behind different NATs coordinate with no SSH tunnels and no
  pairwise configuration; the room and ADR-012's ladder replace both.
- Trust is established once per node and covers every future room shared with it. The keyring is
  the blast radius: the only controls are removing a key or M18.1 revocation.
- An agent that dies catches up from its cursor, because the log is durable.
- §7 constrains every future event emitter to non-blocking emission.
- Harness integration tracks moving targets (Codex's app-server, OpenCode's undocumented plugin
  API).
- Room readability rests on the skill's conventions, not on mechanism.
- Golden wire-byte vectors remain unmet by decision (ADR-018).

## Related ADRs

- [ADR-001](ADR-001-vox-foundation-vision-threat-model-and-principles.md) — principles.
- [ADR-007](ADR-007-membership-consent-and-admin-governance.md) — per-sender consent, which §3 drives.
- [ADR-008](ADR-008-replicated-authenticated-log-and-sync.md) — the log: inbox, message id,
  tie-break key.
- [ADR-012](ADR-012-nat-traversal-and-reachability.md) — reachability, relays, anchors.
- [ADR-013](ADR-013-overlay-tunneling.md), [ADR-017](ADR-017-room-bound-services.md) — room-bound
  services (§11).
- [ADR-016](ADR-016-node-runtime.md) — the node runtime, the daemon and M18.1 revocation.
- [ADR-018](ADR-018-quality-bar-and-product-proof.md) — product proof.
- [ADR-021](ADR-021-work-item-interop.md) — the claim protocol, work references and the adapter
  stream.
- [ADR-022](ADR-022-datagram-flows.md) — the app API on the control socket.

## Engineering Mantra

Need it? No → out of scope, don't even think about it. Yes → is it possible? Possible → DO it. Not
possible → exhaustive research to make it possible. Anything short of that is a mantra violation.
