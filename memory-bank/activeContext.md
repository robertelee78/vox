# activeContext

## Current focus

Build [v0.5.0](https://github.com/robertelee78/vox/milestone/9), whose main want is the iOS app ("one of the biggest wants that I have for v0.5.0 is iOS app", the decider, 2026-12-07). This checkpoint is observed 2026-12-07 PST at origin/main `63188a15d` (v0.4.43 was published the same day). It is a dated snapshot: fetch current Git and tracker state before deciding what is next.

## Decisions (the decider, 2026-12-07, by question form)

- The phone is for steering agents away from the desk (read rooms, answer asks, approve Session prompts) and for ordinary chat with people, which must work with none of his computers running. So the phone hosts its own embedded node (`VoxNode`, PRD-001 R30, ADR-026 S-4). The remote-over-app-stream idea is dropped.
- Phone and Mac are two room members; no linked devices. Rooms are joined one at a time from a link.
- Reach is from anywhere through his own public anchor. Delivery to a closed phone follows PRD-001 R11: an always-on member, or both open together. The always-on member is an ordinary node he runs beside his anchor; the anchor stores nothing.
- A closed phone is told of activity by a visible generic push, sent only by always-on member nodes he operates; his Apple push key stays on his machines.
- Secrets are usable only while the phone is unlocked; device unlock alone reopens Vox.
- One computer-side action lets the phone drive that computer's agent nodes, current and future (not the Mac-app node). One Remove Phone on any paired computer withdraws it everywhere. Pair-once daemon trust on the phone is not in v0.5.0.
- iOS 27, iPhone only, public TestFlight. If Apple's review demands a privacy or trust change, the decision returns to him.
- Order: a chat beta first (rooms, read, post, asks and answers, push), then Sessions with five controls (approve/reject, answer, type a prompt, interrupt, read the transcript).
- Calls (#79) and search (#627) moved to v0.5.1. Android is not a first platform.
- A relay cannot hold messages for a room it is not a member of: ruled 2026-11-13 (ADR-046, answer to Q5, row 40).

## Design and plan

- ADR-057 "The iOS App" is Accepted (2026-12-07) and on main (PR #1610). Its rulings are IO-1 to IO-19; its work breakdown is H-1 to H-26. Two review passes by gpt-6.1-sol were applied; the final text had no third pass. Nothing is built.
- Spikes run: SP-1 (an embedded node in an iPhone simulator joined a scratch daemon's room, read an ask, posted and answered) and SP-2 (remote over an app stream: not worth building). Planned: SP-3 physical iPhone, SP-4 anchor plus member on one daemon, SP-5 push end to end.
- The embedded node lacks ask/answer posts, Sessions, drive, keyring listing and anchor choice; the Mac app's `VoxClient` has them (`crates/vox-ffi/src/client.rs`).

## Where the work is

- Tracker: root epic #1611, section epics #1612 to #1617, stories #1618 to #1643, Project https://github.com/users/robertelee78/projects/80 (public). All 26 stories are Ready in milestone v0.5.0 with dependency links. `awa ready --root 1611` gives the startable ones (at creation: #1618 to #1622, #1627, #1634, #1643).
- Gotcha: a fresh `--draft` of root 1611 proposes renaming the Section options back to the epic titles; set the numbered `section_label`s again in the manifest before applying.
- v0.5.1 (milestone 47) holds calls #79 and search #627. #78 was ruled Won't do as replaced by ADR-057's stories. #1107 is closed, attributed to v0.4.35.
- `git push` on this machine defaults to the wrong GitHub account; push with `GH_TOKEN=$(gh auth token --user robertelee78)` and gh's credential helper.

## Incident, 2026-12-07 19:23 PST

`/opt/vox` was removed by mistake and cloned fresh. Everything pushed and all tracker state survived. Lost: local-only branch history, any stash, uncommitted changes in `/opt/vox`, and the git link of every worktree under `/opt/vox-worktrees`. The worktree folders that differed from GitHub were saved as branches `recovered/<name>` in `~/vox-recovery-20261207/repo.git`, with patches beside it. Lesson: push work branches and share memory (`am share`) before ending a session; uncommitted memory edits were among what was lost.

## Standing safety

Every development `vox` process sets both VOX_DATA_DIR and VOX_CONFIG_DIR to scratch. Never sudo. Keep /opt/vox on main; develop in worktrees under /opt/vox-worktrees. App UI proofs run in the Tart guest `vox-app-proofs`, never on the host screen. Subagents have run `vox agent status --harness omp` against the real profile when told only "never run vox without scratch dirs": name that command explicitly when briefing them.

## Checkpoint provenance

```json
{
  "harness": "omp",
  "observed": "2026-12-07",
  "main": "63188a15d"
}
```
