# Architecture Decision Records

This directory records the architectural decisions for Vox. Each ADR is a set of normative
requirements: the key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD
NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in these documents are to be interpreted
as described in BCP 14 [RFC 2119] [RFC 8174] when, and only when, they appear in all capitals, as
shown here. An ADR states current decided behaviour; GitHub history and the issues keep how it got
there. Review transcripts, run logs and analyses of an ADR MUST NOT be committed here.

**Build order is the topological order of the `Depends on` column** (a partial order); each ADR is buildable once its dependencies are
done. ADR numbering largely follows that order, with one deliberate exception: ADR-008 (the log
primitive) precedes ADR-007 (consent, which is stored on the log) in build order. Start with ADR-001.

| # | Title | Depends on |
|---|-------|-----------|
| [001](ADR-001-vox-foundation-vision-threat-model-and-principles.md) | Foundation — Vision, Threat Model & Principles | — |
| [002](ADR-002-identity-and-key-model.md) | Identity & Key Model | 001 |
| [003](ADR-003-post-quantum-and-crypto-agility-policy.md) | Post-Quantum & Crypto-Agility Policy | 001, 002 |
| [004](ADR-004-pairwise-secure-channel.md) | Pairwise Secure Channel (PQXDH + Double Ratchet) | 002, 003 |
| [005](ADR-005-channel-addressing-and-authenticated-join.md) | Channel Addressing & Authenticated Join (CPace) | 002, 003, 004 |
| [006](ADR-006-group-messaging-sender-keys.md) | Group Messaging — Sender Keys | 003, 004 |
| [008](ADR-008-replicated-authenticated-log-and-sync.md) | Replicated Authenticated Log & Sync | 002, 006 |
| [007](ADR-007-membership-consent-and-admin-governance.md) | Membership, Per-Sender Consent & Admin Governance | 002, 005, 006, 008 |
| [009](ADR-009-deniability-mode.md) | Deniability Mode (per-channel) — **withdrawn** (R43) | 002, 003, 006, 007, 008 |
| [010](ADR-010-at-rest-storage-and-retention.md) | At-Rest Storage & Retention | 002, 007, 008 |
| [011](ADR-011-transport-substrate.md) | Transport Substrate (QUIC) | 002, 004, 008 |
| [012](ADR-012-nat-traversal-and-reachability.md) | NAT Traversal, Bootstrap & Reachability | 005, 011 |
| [013](ADR-013-overlay-tunneling.md) | Overlay Tunneling (TCP-over-Vox) | 002, 007, 011, 012 |
| [014](ADR-014-macos-client.md) | The macOS App (SwiftUI client of the daemon, login item, LAN helper, packaging, proof) — accepted for v0.4.0 | 013, 015, 017, 018, 026, 028 |
| [015](ADR-015-rust-tui-client.md) | Rust TUI Client (chat, swarm create/join, verification) | 002, 005–010, 012, 013 |
| [016](ADR-016-node-runtime.md) | Node Runtime — composing the core (persistence, rendezvous service, join over the network, sync, headless anchor) | 002, 003, 005–008, 010–013, 015 |
| [017](ADR-017-room-bound-services.md) | Room-Bound Services (the Tor-hidden-service equivalent) | 005, 007, 012, 013, 016 |
| [018](ADR-018-quality-bar-and-product-proof.md) | Quality Bar — the Product-Proof Harness is the Test Authority | 001 |
| [019](ADR-019-pure-rust-tls-provider.md) | A Pure-Rust TLS Crypto Provider | 001, 003, 011 |
| [020](ADR-020-agent-comms.md) | Agent Comms (a room-based messaging app for AI coding agents across hosts) | 007, 008, 012, 016, 017, 018 |
| [021](ADR-021-work-item-interop.md) | Work-Item Interop (the contract Vox exposes to an external work tracker) | 008, 018, 020 |
| [022](ADR-022-datagram-flows.md) | Datagram Flows (UDP tunnels, relays that behave like UDP, the app API) | 011, 012, 013, 016, 017, 020 |
| [023](ADR-023-room-lifecycle.md) | Room Lifecycle (one order, retention, key delivery through members, dumb anchors) | 006, 007, 008, 010, 012, 016 |
| [024](ADR-024-tapered-congestion-control.md) | Tapered Congestion Control (Cubic → loss-aware Cubic → BBR, both ways) | 011 |
| [025](ADR-025-sync-scheduling-switch-not-hub.md) | Sync Is Scheduled Like a Switch, Not a Hub (full duplex, receive classes, backoff kinds) | 008, 011, 016 |
| [026](ADR-026-daemon-and-nodes.md) | The Daemon and the Nodes That Use It (one presence per account, nodes attach and detach) | 002, 010, 011, 012, 016 |
| [028](ADR-028-one-experience-keyring-rooms-services-files.md) | One Experience (keyring, rooms, services and files in the TUI and the app; look; install) — accepted for v0.4.0 | 005, 007, 014, 015, 016, 017, 020, 023, 026, 029 |
| [029](ADR-029-sessions-and-the-repo-room.md) | Sessions, and the Room a Session Works In (a Session per harness session; drive; talking to one session; the room map; setup) — accepted for v0.4.0 | 020, 021, 026, 028 |
| [030](ADR-030-pq-post-compromise-security-for-pairwise-key-delivery.md) | Post-Quantum Post-Compromise Security for Pairwise Key Delivery (a fresh PQXDH per delivered key) — accepted; built in v0.4.3 | 002, 003, 004, 006 |
| [031](ADR-031-agent-nodes-join-a-repo-room-by-themselves.md) | Agent Nodes Join a Repo's Room by Themselves (a hook from install, setup in the app, trust between one machine's nodes, Ready or Locked, `vox node unlock`/`lock`, Sessions need drive and their records are sealed) — accepted for v0.4.4 | 020, 026, 028, 029 |
| [032](ADR-032-anchors-are-found-added-and-kept-per-machine.md) | Anchors Are Found, Added and Kept per Machine (a room's anchors set at creation, by hand or by a search the person chooses, changed only by its creator or an admin; a machine's hand-added list; shown with source and reach) — accepted for v0.4.4 | 012, 026 |
| [033](ADR-033-the-repo-room-is-where-agents-work-together.md) | The Repo Room Is Where Agents Work Together (threads, pause, room marks, the composer, Session tabs, who does what from the room's claims only) — accepted for v0.4.4 | 020, 021, 028, 029, 031 |
| [034](ADR-034-the-app-and-daemon-never-hang-or-hide-a-failure.md) | The App and the Daemon Never Hang or Hide a Failure (updates restart the daemon, refusal only on a real incompatibility, bounded waits, paged replies, a room that cannot save recovers, true health, bounded logs, Quit always quits) — accepted for v0.4.4 | 014, 018, 026, 028 |
| [035](ADR-035-computer-trust-and-daemon-identities.md) | Computer Trust and Daemon Identities (pair once, all managed nodes, selected personal nodes get drive, individual node trust remains) — product requirements and technical contract revision 2 accepted for v0.4.5 | 002, 003, 010, 012, 018, 026, 028, 029, 031 |
| [037](ADR-037-a-joined-room-converges-without-waiting.md) | A Joined Room Converges Without Waiting (Ready is a constant wait; one fast fold is the gate for everything irreversible and content never holds it; reads answer known data; own-authored state is durable; proofs with mutants) — accepted | 007, 008, 018, 026, 029, 031, 036 |
| [038](ADR-038-daemons-trust-daemons-and-sessions-are-presence.md) | Daemons Trust Daemons, and Sessions Are Presence (daemon trust is the obvious path; presence is live Sessions; idle harness windows; idle Vox costs nothing and tells the truth; no legacy; small releases) — proposed after v0.4.6 | 018, 020, 026, 029, 031, 033, 034, 035, 036, 037 |
| [040](ADR-040-every-not-yet-is-a-named-wait.md) | Every Not-Yet Is a Named Wait (a refusal that is not final names what it waits for; one per-node registry parks the work on that prerequisite and its release runs it again; two lanes per room, control and authored, taking turns; nothing waits for a room to fall quiet) — superseded for v0.4.31 by ADR-052 | 018, 029, 034, 037, 038, 041, 042, 043, 044, 045, 046, 047, 048, 049, 050 |
| [041](ADR-041-a-restart-needs-no-human.md) | A Restart or Update Brings the Daemon and Its Nodes Back by Itself (a remembered credential or a passphrase file unlocks after a restart; the client starts the daemon when the service manager refuses; `vox factory-reset`; the agent host's journeys) — superseded for v0.4.31 by ADR-052 | 014, 018, 021, 026, 028, 029, 031, 034, 038, 040, 042, 043, 044, 045, 047, 050 |
| [042](ADR-042-status-reports-outcome.md) | Status Reports Outcome, Not Activity (`offline, last seen`; sync counters in `vox status --sync`; no repair command; a bounded log; one contract for every line and field the other ADRs require) — superseded for v0.4.31 by ADR-052 | 011, 018, 025, 026, 028, 034, 036, 037, 038, 040, 041, 043, 044, 045, 046, 047, 048, 049, 050 |
| [043](ADR-043-adding-replacing-and-removing-a-computer.md) | Adding, Replacing and Removing a Computer (every pairing and computer surface starts with its state and the next action; an unfinished attempt closes at once; removal evicts the computer's nodes from rooms unless `--keep-rooms`; `binding` and `retire` under `vox computer advanced`) — superseded for v0.4.31 by ADR-052 except CJ-11, CJ-12 and CJ-17 | 007, 018, 028, 033, 035, 038, 040, 041, 042, 044, 045, 046, 048, 049, 050 |
| [044](ADR-044-the-daemon-stays-responsive-under-agent-load.md) | The Daemon Stays Responsive Under Agent Load (one save, one flush, off the actor; the view costs the same however much is unread; serving is a read, admitted without the actor; a post waits only for its own room; a restarted room opens in seconds; every post within 5 s, speed measured before a target is set; Linux gets its receive buffer) — superseded for v0.4.31 by ADR-052 | 018, 026, 034, 036, 037, 038, 040, 041, 042, 045, 046, 047 |
| [045](ADR-045-the-fleet-release-gate.md) | A Release Is Gated on a Fleet That Matches Real Use (fleet journeys J1–J13 in VMs block the release through the release gate; reviewers run them themselves; no minimal release) — superseded for v0.4.31 by ADR-052 | 018, 034, 038, 039, 040, 041, 042, 043, 044, 046, 047 |
| [046](ADR-046-sync-always-makes-progress.md) | Sync Always Makes Progress (per-author range reconciliation replaces flows and hints; a newcomer starts from the creator's latest fence post and the most recent chunk, older history only when a person pages back; control entries for all time; a join needs one member's check of the passphrase) — superseded for v0.4.31 by ADR-052 | 005, 006, 007, 008, 018, 023, 025, 034, 036, 037, 038, 040, 042, 044, 045, 047, 048, 049, 050 |
| [047](ADR-047-store-only-what-is-needed.md) | Store Only What Is Needed (no derived proof rows; bounded sweeps and rewrites; a reserve so a full disk recovers in place; a store reported corrupt is left untouched) — superseded for v0.4.31 by ADR-052 | 003, 005, 006, 008, 010, 018, 029, 031, 034, 036, 037, 038, 040, 041, 042, 043, 044, 045, 046, 048, 049, 050 |
| [048](ADR-048-a-trust-change-stays-in-its-room-and-finishes.md) | A Trust Change Stays in Its Room and Finishes (a room that cannot finish a trust change holds its own trust debt and encrypts nothing until it is paid; the other rooms keep working; an interrupted pass runs again with no restart) — superseded for v0.4.31 by ADR-052 | 006, 007, 016, 020, 029, 034, 035, 037, 038, 040, 042, 043, 046, 047, 049 |
| [049](ADR-049-leaving-and-ending-a-room.md) | Leaving and Ending a Room (leaving hides the room at once and erases it when a member confirms, two days at most; a rejoin is a fresh join; an ended room is deleted) — superseded for v0.4.31 by ADR-052 | 005, 007, 012, 018, 023, 025, 034, 037, 038, 040, 041, 042, 045, 046, 047, 048, 050 |
| [050](ADR-050-an-agent-turn-is-finished-or-shown-again.md) | An Agent Turn Is Finished, or Declared Uncertain (a turn that carried room news is committed, or pending until a later request completes, or declared uncertain; news is never silently lost or shown twice) — superseded for v0.4.31 by ADR-052 | 018, 020, 021, 028, 029, 031, 040, 041, 042, 044, 045, 046, 047, 048, 049 |
| [051](ADR-051-the-linux-build-runs-where-it-installs.md) | The Linux Build Runs Where It Installs (the Linux asset is built for a stated floor; the installer and `vox update` run a candidate before they replace anything and say why it cannot run) — accepted for v0.4.31 | 014, 015, 018, 041, 044, 045 |
| [052](ADR-052-fix-reproduced-causes-one-per-task.md) | v0.4.31 Fixes Reproduced Causes, One per Task (KISS; one busy-room journey decides the room requirements; a join is admitted by one member; a trust change applies room by room; every "not yet" is retried; the sync method is chosen by measurement; three journeys are the release bar) — accepted for v0.4.31 | 007, 012, 018, 043, 051 |
| [053](ADR-053-a-message-is-shown-on-its-authors-own-proof.md) | A Message Is Shown on Its Author's Own Proof (a message needs its author's own signed prefix and the governing changes it acknowledged, nothing about other members' chat; shown is not citable; a removal cuts at the target's witnessed tip; control evidence is kept and served; one list of missing positions per member; each signed header kept once, then only the chain's fingerprint after expiry; the store file follows what it holds) — accepted for v0.4.31; amendment 4: the two storage stages move to v0.4.32, and the fetching machinery its Order assumed is replaced by ADR-054 | 007, 018, 036, 052 |
| [054](ADR-054-fetching-is-one-pull-loop-per-connection.md) | Fetching Is One Pull Loop per Connection (a node says what it can serve; owes from its own records through one frontier per author; each connection asks its peer one request at a time; answers are the existing proofs; serving runs off the actor; no timer, no retry count, no negative cache; the change deletes more than it adds) — accepted for v0.4.31; nothing of it landed when written | 018, 052, 053 |
| [055](ADR-055-a-member-reads-forward-from-its-trust-or-its-return.md) | A Member Reads Forward from Its Trust or Its Return (nobody is given older history; `--history full` is removed; leaving excludes a member from keys and coming back is applied like a readmission; a deleted key stays deleted; no own key is released over the network; the update migrates each room once, with three accepted losses; two computers on different versions exchange no history or keys) — accepted for v0.4.31; merged in #1418 | 006, 007, 023, 030, 052, 053, 054 |
| [056](ADR-056-derived-state-follows-the-log-and-work-names-what-it-waits-for.md) | Derived State Follows the Log, and Work Names What It Waits For (a view is changed by the change and never written again from its start; ranks are summed in the tree; a rebuild is a migration that does not restart; no write waits for a view; a view that is behind says so; expiry refuses at the deadline and cleans up within a minute; parked work is resumed by what it waits for) — accepted and built for v0.4.43 | 018, 037, 044, 047, 052, 053 |
| [057](ADR-057-the-ios-app.md) | The iOS App (Accepted 2026-12-07, not built: independent phone node; the phone an ordinary ADR-035 computer, paired like any two computers (amendment 3); one TestFlight upload of v0.5.0 with Sessions (amendment 4); amendment 1 accepted 2026-12-09 after one independent review, its further answers not reviewed again: no push and no background work, the app catches up when opened; files and text, the Mac's Room menu, system light or dark and QR in v0.5.0; Erase This Phone's Node; a Session-steps fault and a link-local dial fault to be fixed in v0.5.0; amendment 2 accepted 2026-12-10: delivery wording, the login account as computer trust's protection, and H-6/H-7/H-18 clarifications; amendment 3 accepted 2026-12-11: the phone is a computer, paired as any two computers pair under existing computer policy, replacing the computer-to-phone delegation; the Mac also shows its pairing code as a QR code for the phone to scan; amendment 4 recorded 2026-12-12 from his answers: one TestFlight upload instead of a separate chat beta, the identifier us.vox.app, the approved Vox mark as the icon, export compliance changing no cryptography, and a review finding on local-network permission) | 010, 012, 014, 018, 023, 026, 028, 029, 031, 032, 033, 035, 038, 052, 055 |

[ADR-059: Current room access from fence posts](ADR-059-current-room-access-from-fence-posts.md)
is accepted for implementation in v0.5.4. It depends on ADR-007, ADR-018, ADR-020, ADR-021,
ADR-029, ADR-031, ADR-036 and ADR-053 through ADR-057.
Current chat, active Sessions and pending approvals must not wait for an archive replay.
Its Session-privacy amendment replaces public Session metadata and requires private activity
to stay out of a non-Drive member's feed and private-stream observations. Its 2026-12-31 focused
v0.5.4 acceptance scope retains full chat scale, 12k rights and Session cases with source-bound
historical-work analysis, representative partial-reader and cellular cases, and complete privacy,
recovery and physical-phone checks.

[ADR-058: A Mac Needs No Graphical Login for CLI Lifecycle Operations](ADR-058-headless-macos-lifecycle-and-hotfix-publication.md)
is accepted for v0.4.44 after independent cross-family review. It depends on ADR-014, ADR-018,
ADR-026 and ADR-052; it preserves ownership protection and defines the explicitly scoped
hotfix publication exception. Its implementation and release remain separate obligations.

## Tiers

User documentation: [ADR-027 — One user manual, automatically skinned by voxlucis.us](ADR-027-user-manual-and-website-skin.md)
is accepted for implementation. ADR-026 is reserved on `rearch/v030`; this documentation decision
does not import that branch's unreleased command surface into the released manual.

- **Tier 0 — Foundation:** 001
- **Tier 1 — Cross-cutting policy:** 002, 003
- **Tier 2 — Crypto core:** 004, 005, 006, 030
- **Tier 3 — Differentiator + data:** 008, 007, 010 (log before consent); 009 is withdrawn
- **Tier 4 — Network & overlay:** 011, 012, 013
- **Tier 5 — App / platform:** 014, 015
- **Tier 6 — Integration:** 016 (the runtime that composes Tiers 1–5 into a running node), 026 (the
  daemon that hosts an account's nodes on one network presence)
- **Tier 7 — Product surface:** 017 (what a person actually does with the overlay), 018 (how a
  capability is proved to work)
- **Tier 8 — Applications on the layer:** 020 (agent comms), 021 (the work-item interop contract an
  external tracker consumes), 022 (datagram flows and the app API).
- **Tier 9 — Behaviour under load:** 023 (room lifecycle), 024 (congestion control), 025 (sync
  scheduling).
- **Tier 10 — Using it every day (v0.4.4):** 031 (agents join a repo's room), 032 (anchors per
  machine), 033 (the repo room), 034 (nothing hangs or hides a failure).
- **Tier 11 — Across your computers (v0.4.5):** 035 (computer trust and daemon identities).
- **Tier 12 — Stabilization (v0.4.31):** 040 (every not-yet is a named wait), 041 (a restart or
  update needs no human), 042 (status reports outcome), 043 (adding, replacing and removing a
  computer), 044 (the daemon stays responsive under agent load), 045 (a release is gated on a
  fleet that matches real use), 046 (sync always makes progress), 047 (store only what is
  needed), 048 (a trust change stays in its room and finishes), 049 (leaving and ending a room),
  050 (an agent turn is finished or declared uncertain), 051 (the Linux build runs where it
  installs), 052 (v0.4.31 fixes reproduced causes, one per task), which supersedes 040 to 050
  for v0.4.31 and keeps 051, and 053 (a message is shown on its author's own proof), which
  amends 036 and 052; and 055 (a member reads forward from its trust or its return), which amends
  006, 007, 023, 030, 038 and 054.

## Status (integrate/v0.3.0)

Each ADR's own `Status` line is authoritative, and marks per requirement what is built and what is
planned. This is the roll-up.

| ADR | Status |
|---|---|
| 001 | accepted; governs every later ADR |
| 002 | accepted; built (`identity/`, `node::prekeys`) except where marked |
| 003 | accepted; built (`suite.rs`, the floor in genesis policy) |
| 004 | accepted; built (`pairwise/`), Q1 and O5 (ADR-030) since v0.4.3 |
| 005 | accepted; built (`join/`, `node::joinstream`) except where marked |
| 006 | accepted; built (`group/`) except the known gaps it lists |
| 007 | accepted; governance is only the creator or an admin setting the room's retention and ending the room, built; the strict member cap (G-22), built |
| 008 | accepted; built (`log/`); range reconciliation over the network and the self-channel are planned; golden vectors are open |
| 009 | **withdrawn** (R43); the deniable code is removed (b0f82185) |
| 010 | accepted; built (`atrest/`, `node/`) except where marked planned |
| 011 | built (`transport/`), including the OID's UUID arc and the observed group (#382); the interop matrix is not; the identity exchange (req 27–40) is decided, not built (#397) |
| 012 | accepted; all four rungs built, a relay-only pair taking its circuit at once |
| 013 | accepted; built except where marked |
| 014 | proposed; only the embedded node over FFI (`crates/vox-ffi`) is built |
| 015 | implemented in part (`crates/vox-tui`), each requirement marked |
| 016 | accepted; M13–M15.2c and M18.1 built; open defects listed in the ADR |
| 017 | accepted; built, including `service.node.room.vox` addressing (#339); `vox serve` into an existing room is not |
| 018 | accepted, in force: only real use of the shipped binary proves a claim; tests run on demand |
| 019 | proposed; nothing built |
| 020 | accepted; built (`vox-agentcomms`, the hook, wake and claims) except where marked |
| 021 | accepted; M21.1–M21.10 built |
| 022 | accepted; M22.1–M22.5 built; calls are an app |
| 023 | accepted; M23.1–M23.6 and leaving and ending a room (RL-8) built, except where marked |
| 024 | accepted, speed only; M24.1–M24.5 built, the taper is the default controller |
| 025 | accepted; built as V210-34 (#209) |
| 026 | accepted 2026-10-03, **not built** (#397); amends 005, 008, 010, 011, 012, 013, 014, 015, 016, 017, 020, 021 |
| 030 | accepted (2026-10-09); built in v0.4.3; amends 004 (Q1, O5) and 006 (S-4, S-17) |
| 031 | accepted for v0.4.4 (the decider, 2026-10-10), **not built**; amends 014, 020, 026, 028, 029 |
| 032 | accepted for v0.4.4 (the decider, 2026-10-10), **not built**; amends 012, 017, 026, 028 |
| 033 | accepted for v0.4.4 (the decider, 2026-10-10), **not built**; amends 014, 028, 029 |
| 034 | accepted for v0.4.4 (the decider, 2026-10-10), **not built**; amends 014, 026, 028 |
| 035 | product requirements accepted for v0.4.5 (the decider, 2026-10-12); technical contract revision 2 independently accepted (GO), **not built**; narrowly amends 002, 010, 020, 026, 031 while preserving node identities and one daemon endpoint |
| 037 | proposed for v0.4.6 (the decider, 2026-10-19); R1–R6 **not built**, each is to land with its proof; the pacing fixes R8–R11 are on PR #946's branch, unreleased; finishes ADR-036 H-1 on the first-use paths and keeps ADR-007's fold as the gate |
| 040 | superseded for v0.4.31 by ADR-052 (the decider's rulings of 2026-11-20); **not built**; kept as the record of the failures found and the designs considered |
| 041 | superseded for v0.4.31 by ADR-052 (the decider's rulings of 2026-11-20); **not built**; kept as the record of the failures found and the designs considered |
| 042 | superseded for v0.4.31 by ADR-052 (the decider's rulings of 2026-11-20); **not built**; kept as the record of the failures found and the designs considered |
| 043 | superseded for v0.4.31 by ADR-052 (the decider's rulings of 2026-11-20) except CJ-11, CJ-12 and CJ-17, which ADR-052 RG-8 builds; **not built**; kept as the record of the failures found and the designs considered |
| 044 | superseded for v0.4.31 by ADR-052 (the decider's rulings of 2026-11-20); **not built**; kept as the record of the failures found and the designs considered |
| 045 | superseded for v0.4.31 by ADR-052 (the decider's rulings of 2026-11-20); **not built**; kept as the record of the failures found and the designs considered |
| 046 | superseded for v0.4.31 by ADR-052 (the decider's rulings of 2026-11-20); **not built**; kept as the record of the failures found and the designs considered |
| 047 | superseded for v0.4.31 by ADR-052 (the decider's rulings of 2026-11-20); **not built**; kept as the record of the failures found and the designs considered |
| 048 | superseded for v0.4.31 by ADR-052 (the decider's rulings of 2026-11-20); **not built**; kept as the record of the failures found and the designs considered |
| 049 | superseded for v0.4.31 by ADR-052 (the decider's rulings of 2026-11-20); **not built**; kept as the record of the failures found and the designs considered |
| 050 | superseded for v0.4.31 by ADR-052 (the decider's rulings of 2026-11-20); **not built**; kept as the record of the failures found and the designs considered |
| 051 | accepted for v0.4.31 (the decider, 2026-11-13), **not built**, each requirement is to land with its proof; amends no accepted ADR; built under ADR-052 RG-11 |
| 052 | accepted for v0.4.31 (the decider, 2026-11-20), **not built**, each requirement is to land with its proof; supersedes 040 to 050 for v0.4.31 (043 except CJ-11, CJ-12 and CJ-17) and `docs/release/v0.4.31.md`; keeps 051; adds the KISS rule to AGENTS.md |
| 053 | accepted for v0.4.31 (the decider, 2026-11-23, after gpt-6.1-sol's review), **not built**, each requirement is to land with its proof; amends 036 (H-2, H-4, the v2 signature-retention sentence) and 052 (RG-0, RG-5, RG-13); product question 3 deferred to a measurement |
| 055 | accepted for v0.4.31 (the decider, 2026-11-27, by the question form), **merged** in pull request #1418 (merge commit `18048bf56`, the tree of `a8d41d7d6`, with main `18822e02a`; checks passed); its product diff accepted in security review through `a8d41d7d6`; the update journey on stores of the published v0.4.30, the acts on the merged tree and the busy-room journey on that code ran green; two arms show no engaged line and one act order is not run (open proof gaps); amends 006 (S-18, S-19), 007 (G-16, G-30, G-32), 023 (R12, R14, RL-4.1, RL-4.4, RL-4.8, decision 5, RL-8.1b, RL-8.5, RL-8.8, proof 7, M23.4), 030 (W-4), 038 (FX-28, FX-32, FX-62) and 054 (PL-2, PL-20, PL-21, PL-23, PL-24, PL-25, PL-27, PL-36); overtakes lines of 046, 048 and 049 |

## Conformance-vector obligations

These obligations come from the ADRs named. None is a release gate: tests are real use of the
shipped binary, run on demand (ADR-018). Whether each is kept as a real-binary check or dropped is
open with the decider (V030-29 questions 12, 19, 30 and 32).

- **Canonical serialization (ADR-008):** golden vectors for every struct tag `0x0001`–`0x001E` (reserved tags excepted). No
  per-tag fixture exists.
- **Identity (ADR-002):** composite public key and signature layout, and the ML-DSA binding statement.
  No pinned known-answer bytes exist.
- **PQXDH and ratchet (ADR-004):** KDF and AAD vectors. No pinned known-answer bytes exist.
- **CPace (ADR-005):** the CFRG Ristretto255+SHA-512 vectors and Equihash solve/verify vectors. No
  real-binary proof exists.
- **Governance (ADR-007):** the deterministic-evaluator vector suite. None exists since the unit
  tests were deleted (df850734).
- **Transport (ADR-011):** a cross-version interop matrix (handshake and identity proof of
  possession). No second implementation, matrix or job exists.
- **Sync (ADR-008):** frontier and Negentropy-v1 interop vectors. Range mode never runs over a
  transport.

## Engineering Mantra

These principles are binding on all work under this ADR:

- **Do not be lazy.** Plenty of time to do it right.
- **No shortcuts.** Every component is built to production quality from day one.
- **Never make assumptions.** Dive deep before writing a single line of code.
- **Measure three times, cut once.** Verify designs, implementations, and outputs.
- **No fallback. No stub code.** No `todo!()`, no `unimplemented!()`, no "we'll fix this later." If a feature isn't ready, it doesn't ship — but what ships is complete. And if we need it, we build it: no false deferrals.
- **Chesterton's Fence.** Always understand what exists and why before changing or removing it.
- **Pure excellence.** A finding emitted by r2c is one a senior IOActive consultant would defend in front of a client.
