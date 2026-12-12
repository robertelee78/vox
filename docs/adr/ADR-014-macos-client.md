# ADR-014: The macOS App

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC 2119] [RFC 8174] when, and only when, they appear in all capitals, as shown here.

**Status**: Accepted for v0.4.0 (the decider, 2026-10-05); M-15, M-20 and M-21 amended to remove
the lanes view (the decider, 2026-10-06); M-29b added for v0.4.11 (the decider, 2026-10-30)
and amended for target-version updater ownership, intact signed-bundle replacement with
archive rollback, and separate plan/result review (the decider, 2026-10-31); M-29d added for
v0.4.41: a rollback always reaches a working version (the decider, 2026-12-04), and set aside,
not to be built (the decider, 2026-12-05).
Nothing in this ADR is built unless a requirement says so.
**Date**: 2026-10-05
**Deciders**: Robert E. Lee
**Tags**: client, macos, swiftui, appkit, daemon-client, packaging
**Related**: ADR-001, ADR-013, ADR-015, ADR-017, ADR-018, ADR-020, ADR-026, ADR-028, ADR-029

## Context

Vox.app is the native macOS client for v0.4.0. ADR-028 defines what a person sees and does in it,
the same as in the TUI; this ADR defines how the app is built, packaged, installed and proved. The
app is a client of the account's daemon (ADR-026 S-4), like the TUI and every `vox` verb. The iOS
app (v0.5.0, ADR-057) hosts its own node and is not covered here; calls are not in v0.5.0.
*(Amended 2026-12-07 by ADR-057 IO-2, IO-9.)*

## Requirements

### 1. Architecture

- **M-1.** Vox.app MUST be a native SwiftUI app, with AppKit where SwiftUI lacks a surface (the
  menu bar extra, `NSVisualEffectView`, services, the share extension). Electron and Tauri MUST NOT
  be used (ADR-028 A-1).
- **M-2.** The app MUST NOT host a node. It MUST be a client of the daemon's control socket,
  `<data root>/.daemon/vox.sock` (ADR-026 C-1), speaking IPC protocol version 9 or later exactly as
  `vox` does.
- **M-3.** The protocol MUST be spoken by Rust, not reimplemented in Swift: the app links a Rust
  static library that wraps `vox-core`'s own client (`node::daemonipc::DaemonClient` and
  `node::ipc` frames) and exposes it to Swift through UniFFI. Reasons:
  - one implementation of the framing, canonical CBOR, the `Use { node }` opening, paging and the
    version check, so a protocol change is a compile error in the app, not a silent misread;
  - passphrases stay in zeroizing Rust buffers end to end (ADR-026 C-6), never Swift `String`s;
  - ADR-001 principle 10 (Rust-maximal; Swift only for native UX).
  Rejected: a Swift reimplementation of the frames (a second implementation of about 6,000 lines
  of protocol, drifting at every bump); driving `vox` subprocesses and parsing their output (not
  every request has a `--json` form, event streams need a long-lived process, and passphrases
  would cross a pipe).
- **M-4.** The Rust library MUST be `crates/vox-ffi`, holding two UniFFI objects in one
  XCFramework: `VoxClient`, the daemon client this app uses, and `VoxNode`, the in-process node,
  kept only for the iOS app (ADR-026 S-4's exception). `VoxClient` MUST expose, as Swift `async`
  calls and an event stream, what the TUI uses over the socket: node list, attach and detach;
  rooms, roster, read (paged), tail events, post (with `to`, `re`, `urgent`), create, join, link,
  leave, end, retention, admin; trust add, list, rename, remove; services list, add, remove;
  forward and its close; shares and pulls (ADR-028 §5); status; and the decision record (ADR-028
  §7). Requests the daemon does not yet serve are to be added to the protocol first, used by the
  TUI and the app alike.
- **M-5.** Nothing but rendered state MUST cross into Swift: decrypted text for display, aliases,
  fingerprints, trust states, addresses, counts and paths. Keys, sender keys and room secrets MUST
  NOT. A passphrase typed in the app MUST go into `VoxClient` at once and MUST NOT be stored by
  Swift, except in the Keychain under ADR-028 K-10.
  Known limit: in passing a passphrase's bytes from Swift's `Data` to `Passphrase`, UniFFI's
  generated code copies them into a Swift byte array and a `RustBuffer`, and frees both unwiped;
  every buffer Rust owns after that (the `Passphrase` object, each request's copy, the encoded
  frame) is zeroized when dropped.
- **M-6.** The app MUST act as one node, chosen at first run and shown in the sidebar
  (ADR-028 E-4). It MUST attach that node on launch, or find it attached, asking for its
  passphrase when it needs one. The app MUST keep the node attached after it quits only when the
  person chose Keep Running (M-8) and either stored the node's passphrase in the Keychain when
  attaching it (ADR-028 K-10) or the node needs none; then the daemon keeps it as `--keep` does,
  and attaches it again whenever it starts. The passphrase MUST be stored by the daemon, only
  once it is proved: by attaching the node with it, or, for a node attached already, by checking
  it against the node's vault. It MUST be read back by the daemon alone, never on the daemon's
  async workers, and MUST be in the Keychain only while the daemon's attach file keeps the node
  with it. A store that fails MUST leave the node not kept and nothing stored, so the person can
  simply ask again. In every other case quitting MUST detach the node (ADR-028 A-4), unless
  another client holds it or it was kept by hand.
- **M-7.** Every user-visible failure MUST be the daemon's sentence, shown where the action was
  taken, never a generic error.

### 2. The daemon and the LAN helper

- **M-8.** The user-level daemon MUST be registered as a login item with
  `SMAppService.agent(plistName:)`, from a launch agent plist inside the bundle
  (`Contents/Library/LaunchAgents/us.vox.daemon.plist`) running the bundle's own `vox daemon`
  (ADR-028 A-5). The app MUST ask once, at first run, and say what it does: Vox keeps your rooms
  reachable while you are logged in, even with the app closed. Choosing Keep Running also keeps the
  node attached after quit, by M-6's rule; when the person declines to store the passphrase, the
  app MUST say plainly that the rooms are reachable only while Vox is open.
- **M-9.** The app MUST start and reach that daemon; it MUST NOT start a second one for the same
  data root (ADR-026 D-1). With the login item declined, the app MUST start the daemon as `vox`
  does (ADR-026 S-2). With Keep Running on, the app, the updater and `vox daemon --restart` enroll
  the login item for the data root (`<data root>.control/manager`). The login item's daemon, finding
  the data root served by a daemon a client started (`--as-detached`, or one serving `unsupervised`
  after launchd refused), MUST take the root over: holding the restart lease, it asks that daemon to
  stop by product request and serves once it has; finding it served by a daemon a person runs in a
  terminal, or by another login-item daemon still stopping, it MUST wait and serve once that one
  stops (ADR-041 RS-2, RS-5). No client starts a daemon of its own while the login item is enrolled
  and launchd can run it; when launchd refuses, the client's daemon serves `unsupervised` until the
  login item's takes over (the decider, 2026-11-13, Q4). launchd restarts the login item after any
  signal stop (RS-5). A waiting login-item daemon takes the restart lease for each lock attempt and
  binds to the data root it finds when it takes the lock (ADR-041 RS-13, RS-15). *(Amended
  2026-11-13 by ADR-041.)*
- **M-10.** The family LAN's root part MUST be a privileged helper registered with
  `SMAppService.daemon(plistName:)` (`Contents/Library/LaunchDaemons/us.vox.lanhelper.plist`),
  approved once by the person in System Settings. It replaces `sudo vox lan helper` on macOS. It
  MUST run the bundle's `vox lan helper` and do only what that helper does today:
  - accept a connection on `/var/run/vox-lan.sock` only from the uid that registered it (checked
    with `getpeereid`);
  - check that the requested addresses are a family LAN's (`100.64.0.0/10`, `fd00::/8`);
  - create a `utun`, address it, route the room's /24 and /64 to it;
  - hand the descriptor to the user daemon (`SCM_RIGHTS`) and keep nothing.
- **M-11.** The helper MUST never open a node, a store, a keyring or a passphrase, never see room
  data and never touch the network. The interface MUST live only as long as the user daemon holds
  its descriptor.
- **M-12.** The app MUST offer the family LAN (ADR-013) only after the helper is approved, and
  MUST say what approval grants: one root process that creates network interfaces for Vox and
  nothing else.

### 3. Windows, views and keyboard

- **M-13.** The main window MUST follow ADR-028 W-1: a sidebar (the acting node, rooms grouped as
  W-2, nodes on this machine), the room's timeline, an inspector (members with trust glyphs, the
  member's keyring card, the room's services with copy commands), and a status bar (node, peers,
  keyring window). Keyring, Services and the decision record MUST be views of this window, chosen
  in the sidebar or by key.
- **M-14.** The timeline MUST show service cards, file offers with thumbnails, link cards, `read
  by` and `pulled by` lines, retention lines and late rows inline (ADR-028 R-6, R-7, F-7, F-9,
  F-10).
- **M-15.** The composer MUST carry the To: selector and the urgent switch (ADR-028 W-4), and a
  room MUST list its Sessions (ADR-029 §8). There MUST be no lanes view (ADR-028 W-3, removed by the
  decider, 2026-10-06).
- **M-16.** The keyring view MUST list the nodes in the keyring by alias with fingerprint art and
  grouped fingerprint, and offer add (paste or type the fingerprint), rename, compare and
  remove, each stating its effect first (ADR-028 K-1–K-6, E-5).
- **M-17.** The services view MUST list every service the node can see and its own shares, with
  the copy box (readable shown, canonical copied) and the needs lines, and offer one-step sharing
  from the services listening on this Mac (ADR-028 S-1–S-5).
- **M-18.** The decision record MUST be a timeline view, newest first, filterable by room and by
  node (ADR-028 D-3).
- **M-19.** A command palette (⌘K) MUST reach every action, as `:` does in the TUI.
- **M-20.** The keyboard map MUST be:

  | Key | Action |
  |---|---|
  | ⌘K | Command palette |
  | ⌘1 … ⌘9 | Room by sidebar position |
  | ⌘J | Next room that needs you (ADR-028 R-8, W-2) |
  | ⌘N | New room |
  | ⌘⇧J | Join a room (room link and passphrase) |
  | ⌘L | Copy this room's link |
  | ⌘O | Attach a file to this room |
  | ⌘⇧C | Copy the selected service's command |
  | ⌘I | Show this node's fingerprint |
  | ⌘⇧K | Keyring view |
  | ⌘⇧S | Services view |
  | ⌘⇧D | Decision record |
  | ⌘R | Reply to the selected message |
  | ⌘↩ | Send urgent |

- **M-21.** The menus MUST be: File (New Room, Join Room…, Attach File…, Share Service…); Room
  (Copy Room Link, Rename…, Retention…, Admins…, Leave, End for Everyone…); Node (Attach, Detach,
  Show Fingerprint); Keyring (Add…, Compare…, Rename…, Remove…); View (Room, Keyring,
  Services, Decision Record).
- **M-22.** A menu bar extra MUST follow ADR-028 A-3, offered at first run and off unless the person
  turns it on.
- **M-23.** Notifications MUST be local (`UserNotifications`), grouped by room, with message text
  hidden by default (ADR-028 R-10); an urgent message addressed to this node MAY be time-sensitive.
  There MUST be no APNs or other remote push.
- **M-24.** A pulled file MUST open with Quick Look from its card. A share extension ("Share to Vox
  room") and a Finder Services item MUST attach a file to a chosen room with a To: and a note
  (ADR-028 F-1). Drag and drop onto the timeline MUST do the same.
- **M-25.** The app MUST use the token file for every colour, type and motion value (ADR-028 L-1),
  with the Swift asset catalogue generated from it at build time, and MUST respect Reduce Motion,
  Reduce Transparency and Increase Contrast (ADR-028 L-5). Every control MUST have an
  accessibility label that states its state in words (ADR-028 E-6).

### 4. ADR-028 requirements the app must meet

The app MUST meet, and each story is to cite: E-1–E-6; K-1–K-20; R-1–R-10; S-1, S-1a, S-1b, S-3,
S-4 (S-2 and S-5 are the daemon's); F-1, F-3, F-4, F-6 (the hook's part is the agent's node), F-7,
F-9–F-11; RR-1, RR-3, RR-4 (RR-2 is the daemon's); D-3; L-1–L-10; W-1–W-6; A-1–A-5; I-1–I-3.

### 5. Packaging, install and update

- **M-26.** The bundle MUST be `Vox.app`, identifier `us.vox.app`, with the release's `vox` binary
  inside at `Contents/Helpers/vox` (identifier `us.vox.cli`, unchanged), the two plists of M-8 and
  M-10, and the share extension.
- **M-26a.** On macOS, Vox MUST support only Apple Silicon (`aarch64-apple-darwin`) on macOS 13 or
  later, the floor `SMAppService` needs; this one floor applies to `Vox.app` and to `vox`. The
  Intel macOS target (`x86_64-apple-darwin`) MUST NOT be built, signed, recorded or published.
  On an Intel Mac, or on macOS before 13, `install.sh` MUST stop before downloading anything and
  say plainly that this Mac is not supported. Linux (`x86_64-unknown-linux-gnu`) is unchanged.
  The README and the manual's install chapter are to list these targets when v0.4.0 ships.
- **M-27.** `release.yml`'s one macOS job MUST build `vox` and the app for `aarch64-apple-darwin`
  only, with `MACOSX_DEPLOYMENT_TARGET=13.0` asserted by the signer, sign every executable in it inside-out with the Developer ID by fingerprint,
  with the hardened runtime and a secure timestamp, notarize the bundle, staple it, and publish it
  as `Vox-<version>-<triple>.zip` with a record and proof receipt like `vox`'s (ADR-015 17.2,
  17.16–17.19). A release MUST NOT publish one without the other (ADR-028 I-3).
- **M-28.** On macOS `install.sh` MUST install `Vox.app` to `/Applications` when writable, else
  `~/Applications`, after verifying its size, SHA-256, signature, team and notarization
  (ADR-028 I-2), and MUST make `~/.local/bin/vox` a symbolic link to the app's `Contents/Helpers/
  vox`, so the CLI, the daemon and the app are one binary of one version.
- **M-29.** `vox update`, and the app's own "Update Vox" offer, MUST replace the whole bundle
  atomically after verifying it, retaining the previous installation for explicit offline
  `--rollback`. Automatic CLI, app and daemon handoff follows M-29b (ADR-028 I-3).
  An install not made by `install.sh` MUST be refused, as today (ADR-015 17.10).
- **M-29a.** Retained rollback state MUST NOT be a launchable second Vox application. The
  updater MUST preserve the previous signed bundle in a verified archive, prepared before
  publication; it MUST NOT disable a signed bundle by renaming or editing its `Info.plist`.
  Restoration MUST extract into private same-volume replacement storage and verify the
  archived bundle's integrity, version and original Developer ID before publication. Rollback
  MUST remain available without a release lookup, download, new signing key or online
  notarization request. An update or rollback MUST preserve the version it replaces as the
  next rollback archive. A failed preparation MUST preserve the existing installation and
  prior rollback authority.
  Displaced and staged applications MUST NOT remain registered or selectable as Vox after
  completion. Opening Vox from the Dock, Spotlight, Launchpad or by identifier MUST select
  the current installed bundle. Required retirement MUST finish before new-version app or
  daemon handoff; on a retirement or publication refusal the updater MUST automatically
  restore the previous verified installation and its captured startup intent, not require
  operator cleanup. An unconfirmed restoration MUST preserve its journal and both recoverable
  payloads and report the exact failure, never delete data or claim success.
  Each release's `CFBundleVersion` MUST grow with its version in Apple's documented form
  (three integers, the first above zero): the version with its major raised by one.
  This preserves the 2026-10-19 one-launchable-app decision while replacing its failed
  plist-mutation mechanism.
- **M-29b.** `vox update` alone MUST complete the upgrade of the CLI, app and daemon. When
  Vox.app was running, the updater MUST hand it off to the newly installed app without requiring
  a manual quit, restart, kill or repair command. It MUST target only the app belonging to the
  installation being updated, MUST NOT launch an app that was not running, and MUST report an
  unsuccessful handoff rather than claim completion. Bundle verification, atomic replacement
  and rollback still apply.
  For an upgrade to a newer release, the installed binary MUST find, download and verify that
  release's updater, then explicitly transfer control to it in the same invocation, before
  changing installed state or stopping the app or daemon. The verified target-version updater
  MUST own the installation lock, recovery, publication, app/daemon handoff, cleanup and final
  reporting. The bootstrap MUST only wait for and propagate its result after transfer; it
  MUST NOT install first, finish the transaction afterward, or delegate through an unrelated
  plugin/setup command. Acquiring the new logic MUST NOT require another invocation.
  The selected release MUST remain pinned through engine and app downloads. The target MUST
  compare against the actually installed version, not its own temporary executable's version,
  and MUST preserve the captured app's installation, profile and startup intent. Completed
  handoff components MUST NOT be repeated during repair; ambiguous recovery state MUST be
  refused without discarding the record or data. A completed installation or local repair MUST
  NOT be reported as a completed upgrade while required handoff or cleanup has failed.
  `--check` MUST remain read-only, and rollback and retained local repair MUST remain available
  without downloading a newer engine. If that download fails, completed local repair MUST be
  distinguished from the failed upgrade. These boundaries also govern the shared updater's
  standalone-install path; ADR-015's transport and platform-trust requirements remain in force.
  The execution plan is [Target-owned updater](../design/updater-owner-plan.md). The ADR and
  related tasks MUST be updated before independent plan review; execution MUST follow that
  review, and the executed result MUST receive separate independent review before merge or
  release. An existing candidate or its implementation review MUST NOT substitute for plan
  approval. Verification MUST distinguish a bootstrap-capable two-version journey from the
  first upgrade by an older public binary: new code cannot retroactively change that caller.
- **M-29c.** The macOS installer MUST follow the established intact-bundle replacement pattern
  documented in the execution plan: owner-private replacement storage on the installation's
  volume, authenticated complete bundles, atomic exchange, and recoverable displaced state.
  The implementation MUST use supported macOS filesystem interfaces and preserve Apple code
  signing and update-security policy; it MUST NOT weaken platform protections, require sudo,
  or ask the operator to repair an ordinarily refused filesystem transition.
  Persisted filesystem identities MUST use the volume's persistent UUID, full-width object
  number and birth time; a changed transient device number alone MUST NOT strand the same
  object. Missing or malformed durable evidence, a different object or volume, or invalid
  archive authority MUST retain the transaction and refuse rather than weaken verification.
  Old journals MUST NOT be assigned a fabricated historical volume identity. A committed
  archive-bearing legacy transaction with completed app handoff and missing daemon handoff MAY
  readopt the present target only after authenticating the exact signed payload and rollback
  authority, recording a new durable receipt, and preserving the original identity evidence.
  This is present-payload authorization, not proof of historical filesystem identity. A
  committed rollback MUST use its authenticated local prior archive without requiring network.
  Unsafe or ambiguous recovery MUST preserve its evidence and direct the operator to support,
  not require editing the journal. A previous-version caller can acquire this recovery only
  through a verified newer updater or another already-installed engine containing it.
  Sparkle 2.10.1's released installer is the researched reference, not an assumed drop-in
  transaction API. Its public updater does not supply Vox's pinned local-archive, single-owner
  journal and explicit offline-rollback interface. The implementation MUST NOT silently drop
  those requirements, invoke private Sparkle runtime APIs, or maintain an unreviewed Sparkle
  fork. Reusing the documented replacement pattern under Vox's verified target-version owner
  MUST be identified honestly as such, not represented as installing through Sparkle.
  Normal successful updates MUST emit one concise final outcome. Unchanged completion,
  skill-file and plugin bookkeeping MUST NOT obscure it; an incomplete integration or handoff
  MUST be reported as its actual scoped result, not inferred from file presence. Success and
  next-step advice MUST follow required completion, and failure MUST retain precise
  operation/path diagnostics without duplicated repair instructions.
  Daemon endpoint cleanup MUST be fenced to the endpoint identity owned by that process:
  a predecessor's shutdown MUST NOT unlink a successor's socket at the same pathname.
- **M-29d. A rollback always reaches a working version.** *Set aside, not to be built* (the
  decider, 2026-12-05: "let's move all the rollback to not do"). Nothing of M-29d is built,
  its stories are to be closed as not planned, and what it found of v0.4.37's rollback stands
  as found. The text below is kept as it was decided (the decider, 2026-12-04; moved from
  v0.4.39 the same day: "I don't care at all about rollback right now -- I only care about
  getting vox working again", so v0.4.39 carries only ADR-052 amendment 3; and left out of
  v0.4.40 by his choice of that release's content, so it is to ship in v0.4.41, a release of
  the updater alone, whose proof needs a Linux install and the disposable Mac).
  The decider, after v0.4.37 left him unable to post and unable to roll back: "the goal of the
  rollback is to get back to a working version in case we fucked something up like this last
  release -- I've been dead in the water for an hour with no recovery path". This amends
  M-29, M-29a and ADR-026 F-4. It governs both the app-bundle path and the shared updater's
  standalone (Linux) path.
  - *What was found.* v0.4.37's `vox update --rollback` refused every rollback that had a kept
    version, on both paths (`update/bundle.rs` `rollback`, `update.rs` `do_rollback`). It
    printed "rollback compatibility cannot be established; current installation and data
    unchanged". #1475 asked it to refuse when compatibility was unknown, but its constraints
    forbade a compatibility check, so compatibility was always unknown. On the decider's Mac the
    kept version was 0.4.36 (`/Applications/.Vox.app.rollback.json`), and the data had been
    marked format 5 by 0.4.37 (`.daemon/format`). 0.4.36 reads formats up to 4 and refuses a
    newer marker at startup (ADR-026 F-3), so a plain swap would also have left him with a Vox
    that does not start. Data-root formats by the release that introduced them: 1 at v0.4.1,
    2 at v0.4.4, 3 at v0.4.5, 4 at v0.4.6, 5 at v0.4.37.
  - *What the decider wants from a rollback.* "the biggest thing that I care about with a
    rollback is new messages from that point forward working again"; "I don't really care
    about historical data for the most part at least not right now"; "If we can retain prior
    data safely and still use it safely great if not as long as the new works that is the
    higher priority". A rollback MUST leave the kept version running with its nodes Ready, in
    its rooms, posting and receiving.
  - *A rollback swaps the binary and keeps the current data.* `vox update --rollback` MUST
    swap to the kept version and start it on the current data, with everything received since
    the update. Nothing is copied back, converted or rewound. Restoring older data would also
    rewind each room's encryption state, and the old version would then reuse message keys
    and nonces it had already used (design review, 2026-12-04). It MAY refuse only when no
    version was kept, when an earlier update, handoff or rollback is unfinished, when
    M-29a/M-29c's integrity and identity checks fail, or when the kept version is older than
    the oldest release that opens the current data (below). A refusal names its reason and
    changes nothing.
  - *Each release writes only what the release before it opens and modifies.* A change to the
    data's shape MUST be made in two releases. The first reads, safely ignores and preserves
    the new shape, and the second writes it. "Safely ignores" never waives trust, revocation,
    retention or unsupported-format protections. A rollback by one release therefore always
    meets data the kept version opens.
  - *Each release states the oldest release that opens its data.* The updater carries this
    version. An update skips releases (`vox update` installs the newest), so the kept version
    can be older than the previous release. When the installed version is older than the
    target's "oldest release that opens its data", the update MUST say beforehand that it
    leaves no way back to the installed version, and a later rollback to it MUST refuse with
    that reason, because swapping would leave a Vox that does not start. For v0.4.41 that
    version is 0.4.37: 0.4.36 and older cannot open format 5. Releases already published
    cannot change, so the rollback of v0.4.37 through v0.4.40 still refuses.
  - *Proof.* Each release's proof includes a real rollback to the previous release on data
    the new release wrote, and an update that skips a release followed by its rollback, each
    ending with a post that lands and a post that arrives. Where the skipped-release rollback
    must refuse, the proof shows the warning before the update and the named refusal.

- **M-29e.** Accepted for v0.4.44 (2026-12-11, ADR-058): CLI lifecycle operations on a Mac MUST NOT require a
  graphical login. Proven GUI-domain absence is distinct from an ownership-query failure;
  unknown ownership still refuses before stop or publication. ADR-058 HF-1 defines the
  ownership, target-engine, credential and proof boundaries. The set-aside M-29d stays set aside.

### 6. Proof

- **M-30.** The app's claims MUST be proved by real use of the shipped app (ADR-018): an XCUITest
  suite (`apps/macos/VoxAppProofs`) MUST launch the **signed release build** of `Vox.app` with
  `VOX_DATA_DIR` and `VOX_CONFIG_DIR` set to scratch directories, against a real daemon run from
  the same bundle, with a second node in another scratch data root as the peer, and assert what is
  on screen through accessibility. The suite is quality-engineering work, not a gate (decider,
  2026-10-07: "valuable … but absolutely not something to add to the CI"): it MUST NOT run in CI,
  and it carries no mutant requirement; a broken step is fixed, not answered with more test work.
- **M-31.** The suite MUST cover at least: first run to an attached node; create, room link, join
  and trust both ways with a message read each way and `read by` shown; a service shared and its
  canonical command copied and used; a file attached with a To: and pulled by the peer, `pulled
  by` shown; untrust cutting a live forward; quit detaching the node; the decision record showing a
  refused join.
- **M-32.** The suite MUST run only on demand (to take the app through its pieces, or to
  troubleshoot), and MUST be run once on the final release candidate before the tag. Not run, it
  MUST say that it did not run.
- **M-32a.** *Accepted for v0.4.4 (the decider's Q&A, 2026-10-10; #684); not built:* the suite and the app's UI
  evaluations MUST run in a macOS guest VM on the same Mac (Virtualization.framework), with no
  `sudo`, so that nothing they do appears on or takes the host's screen, keyboard focus or
  pasteboard. The decider: "a vm or some such where I don't lose ability to use my laptop during
  UX/app testing". Results and screenshots MUST be copied back to the host. Run on the host
  instead, the suite MUST say so before it takes the screen.
- **M-33.** What no automated proof can reach MUST be listed as manual checks in
  `docs/release/optional-proofs.md`, run by a person before tagging, and MUST NOT be claimed as
  proven otherwise: approving the login item and the LAN helper in System Settings; a notification
  arriving under Focus; the share extension from another app; Quick Look; the menu bar extra.
- **M-34.** Screenshots for documentation and release notes MUST be rendered offscreen from demo
  data in a scratch data root made for them, never from a real data root. They show the look; they
  are not product proof.

### 7. Out of scope

The iOS app (v0.5.0, ADR-057), with showing and scanning fingerprint QR codes (ADR-028 K-1, K-5),
and calls (not in v0.5.0, ADR-057 IO-9).
*(Amended 2026-12-07 by ADR-057 IO-2, IO-9.)*

Dictation of its own (decider, 2026-10-07). The composer is a standard text field, so the
system's built-in Dictation types into it as into any text field, on the Mac and in the iOS app;
Vox adds no dictation of its own. Because the system decides whether Dictation runs on the device
or on Apple's servers, and no setting or API lets an app require on-device, the manual MUST say so
in one line and name swictation for dictation that stays on the Mac.

## Superseded and amended lines

| ADR line | Was | Now |
|---|---|---|
| ADR-015 17.9 | On macOS too, the binary is published by renaming a candidate beside it, keeping `.previous` | On macOS the whole `Vox.app` bundle is swapped and the previous bundle kept for `--rollback`; `~/.local/bin/vox` is a link into it (M-28, M-29). Linux unchanged |
| ADR-015 17.10 | The installer's marker sits beside the binary in place | On macOS the marker belongs to the installed bundle; `~/.local/bin/vox` is its link (M-28) |
| ADR-015 17.15 | Targets include `x86_64-apple-darwin`; macOS floor 11.0 | Targets are `x86_64-unknown-linux-gnu` and `aarch64-apple-darwin`; macOS floor 13.0 (M-26a) |
| ADR-015 17.16–17.19 | Signing, notarization and receipts per macOS target | Also for `Vox.app`; one macOS target (M-27) |
| ADR-026 F-4 | "Replacing only a binary MUST NOT be described as a safe rollback after newer-format data has been written" | Each release writes only data the previous release opens, so a rollback by one release swaps the binary and keeps the current data (M-29d). Data written by 0.4.37 or later cannot reach 0.4.36 or older |

## Consequences

- The app and the TUI share one protocol client, so every request is built once, in Rust.
- `crates/vox-ffi` serves two clients: `VoxClient` here and `VoxNode` for iOS.
- macOS installs carry the CLI inside the app; `~/.local/bin/vox` is a link to it.
- Two system approvals exist on macOS: the login item and, for the family LAN only, the helper.
- The app's proofs need a GUI session and a signed build, so they run before tagging, not in CI.

## Related ADRs

ADR-001 (principle 10), ADR-013 (the family LAN), ADR-015 (release and update), ADR-017
(services), ADR-018 (proof), ADR-020 (agents), ADR-026 (the daemon and its clients), ADR-028 (the
experience this app implements).
