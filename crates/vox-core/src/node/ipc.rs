//! ADR-020 §7 — the node's local control socket: the seam that carries
//! [`NodeEvent`]s to **out-of-process** clients.
//!
//! Agent comms puts several agent sessions on one harness node (ADR-020 §2: one
//! node per `(host, harness)`, many sessions). M19.1a made the in-process
//! fan-out safe — emission never blocks and a lagging subscriber is told so.
//! This module carries that same stream across a process boundary, preserving
//! the same property: **no client can stall the node, and no client can disturb
//! another.**
//!
//! ## What this is not
//!
//! It is deliberately **not** a mirror of [`NodeCommand`](super::api::NodeCommand). That enum carries
//! [`Secret`](super::api::Secret) — passphrases — and reaches `CreateIdentity` and
//! `Revoke`. An agent session runs model-authored code and
//! has no business issuing any of those, so the socket speaks its own narrow
//! vocabulary and this milestone carries **events only**. Requests that let a
//! client *act* arrive with the agent-comms protocol (ADR-020 §4), scoped to what
//! an app legitimately needs.
//!
//! Being honest about what that buys: the socket is `0600`, so only this uid can
//! open it — and that uid can already read `vault.cbor` in the same directory.
//! The narrow surface is therefore **accident prevention, not a security
//! boundary**, and must not be described as one. The boundary is the file mode.
//!
//! ## Wire
//!
//! Frames are length-delimited exactly as [`crate::transport::framing`] does it
//! on QUIC — a 4-byte big-endian length, then that many bytes — with a cap so a
//! client cannot announce a huge length to force an allocation. Each frame body
//! is canonical fixed-arity CBOR (ADR-008's house encoding, via
//! [`crate::cbor`]), a `[tag, ..fields]` array. No domain-separation label: these
//! frames are neither signed nor authenticated, because the file mode is what
//! authorises the peer.
//!
//! ## Lifecycle facts, measured rather than assumed (M19.1b spike)
//!
//! - `UnixListener::bind` yields a **0755** socket (the mode comes from the
//!   umask), so the explicit `chmod` to `0600` is REQUIRED, not belt-and-braces. It is
//!   done under a staging name before the socket is renamed into place, so the path a
//!   client connects to is never there at any other mode (V210-72).
//! - A leftover socket file from a process that died makes `bind` fail with
//!   `AddrInUse` (errno 48), so the stale file is unlinked first — deliberately,
//!   rather than inheriting a confusing "address in use".
//! - A client that dies reads as a clean EOF and writing to it fails with
//!   `BrokenPipe`; both are isolated to that connection.

use std::future::Future;
use std::path::{Path, PathBuf};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

use crate::cbor::{Decoder, Encoder};
use crate::error::{Error, IpcHandshake, Result};
use crate::hash::Digest32;
use crate::node::actor::{EventStream, EventStreamItem, NodeHandle};
use crate::node::api::{HistoryCursor, MessageRow, NodeEvent};

#[path = "ipc_in_process.rs"]
mod in_process;
#[path = "ipc_omp_media.rs"]
mod ipc_omp_media;
pub use in_process::in_process;

/// The only cross-release compatibility guard: package versions do not gate clients.
/// Bump when an older peer cannot safely honor the contract, including additive tags it
/// rejects, saved OMP fence files, and the extension/watcher line protocol. A client that
/// sees a protocol it does not know MUST disconnect rather than guess.
///
/// 6: the app API (`node::appipc`, ADR-022 M22.5). 7: a row carries where it arrived
/// and whether it arrived late, and `Order` asks for the room's whole order (ADR-023
/// decision 1). Both 6s were bumped on separate branches; the merged build is 7.
///
/// v0.2.10's changes are carried at 7 without a bump, as v0.2.10 carried them at 5: `Rooms` is
/// paged (an unpaged request is still read as the first page), and its new events
/// (`SyncFailed`, `RoomNotRemembered`) are additive tags.
///
/// 8: a row says whether its body is **not received yet** (V030-10, [`MessageRow::owed`]).
///
/// 9: one daemon serves every node of a data root on one socket (ADR-026 §4). A connection opens
/// with the daemon's hello and the client's `Use` or daemon request
/// ([`crate::node::daemonipc`]); a request in flight when its node detaches is answered
/// [`Frame::NodeDetached`].
/// 10: `Using` identifies the attachment incarnation; derived connections can require it.
/// 11: stale-safe operator repository decision and replacement requests; typed registration
/// refusals distinguish retryable mutations from invalid ownership.
/// 12: the node snapshot reply says whether its keyring is known (13 fields; v0.4.30 read 12), so
/// a client of another build is refused at the handshake instead of failing to read node state.
/// 13: forward only (v0.4.31): a trust request carries no history choice, so a client of an
/// older build that still offers one is refused at the handshake.
pub const PROTOCOL_VERSION: u64 = 13;

/// Largest frame accepted in either direction.
///
/// Comfortably above the largest event — `InviteLink`'s URL and a `NewEntry`'s
/// text are the only unbounded-ish fields, and message text is already capped at
/// [`crate::node::content::MAX_TEXT_LEN`] (64 KiB).
pub const MAX_FRAME: usize = 256 * 1024;

/// What one `Rows` reply may carry, counted as text plus [`ROW_OVERHEAD`] per row.
/// Half a frame, so an estimate that ran short would still fit.
pub const ROWS_BUDGET: usize = MAX_FRAME / 2;

/// The environment variable [`frame_limit`] reads. **Test-only.**
#[cfg(feature = "test-knobs")]
pub const TEST_MAX_FRAME_ENV: &str = "VOX_TEST_MAX_FRAME";

/// The smallest frame `VOX_TEST_MAX_FRAME` may set: half of it still carries the largest room
/// or trusted-identity entry, so a listing still pages.
pub const MIN_TEST_FRAME: usize = 4 * 1024;

/// The largest frame accepted in force: [`MAX_FRAME`], or **lower**, read once from
/// [`TEST_MAX_FRAME_ENV`]. **Test-only: for proofs; nothing in a real deployment sets it.**
///
/// #189's proof shows that `vox room list` and `vox trust list` name every entry past one frame,
/// through the shipped binary. At the real 256 KiB frame that takes about 1,540 rooms, each
/// sealed with production Argon2id, which makes the real-limit journey needlessly expensive; the
/// decider puts a node's realistic ceiling at a couple of hundred rooms. With a smaller frame, a
/// couple of hundred rooms outgrow one, so a reply that is not paged fails exactly as the defect
/// did ("ipc frame length"), and a paged one crosses several pages. It only ever lowers the limit,
/// clamped to [`MIN_TEST_FRAME`]..=[`MAX_FRAME`]; unset, empty or unparsable is [`MAX_FRAME`]. Under it, a
/// single row larger than half the frame (a long message) is refused, so a proof that sets it
/// keeps its rows small.
#[cfg(feature = "test-knobs")]
#[must_use]
pub fn frame_limit() -> usize {
    static LIMIT: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *LIMIT.get_or_init(|| {
        std::env::var(TEST_MAX_FRAME_ENV)
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .map_or(MAX_FRAME, |n| n.clamp(MIN_TEST_FRAME, MAX_FRAME))
    })
}

/// The largest frame accepted: [`MAX_FRAME`]. The proof-only lower limit is not compiled in
/// without the `test-knobs` feature (V210-105).
#[cfg(not(feature = "test-knobs"))]
#[must_use]
pub const fn frame_limit() -> usize {
    MAX_FRAME
}

/// What one reply may carry in force: half of [`frame_limit`] ([`ROWS_BUDGET`] unless a proof
/// lowered the frame).
#[must_use]
pub fn rows_budget() -> usize {
    frame_limit() / 2
}

/// Everything a row carries besides its text — two 32-byte hashes, a timestamp and the
/// CBOR around them — rounded up.
pub const ROW_OVERHEAD: usize = 128;

/// At most this many entries in one page of a `Rooms` or `Trusted` reply. Bytes bound
/// a page too ([`ROWS_BUDGET`]); the count keeps pages small enough that a proof can
/// show paging with a hundred entries rather than thousands.
pub const PAGE_ENTRIES: usize = 64;

/// What a `Read` from a cursor answers when the cursor names a message that came back after a
/// removal took it away (ADR-053 MP-11). It arrived again, so the hash no longer says where the
/// reader was; continuing from its new arrival would skip what arrived while it was away. The
/// numeric position a feed prints (`--since @<arrival>:<instance>`) does not move.
pub const CAME_BACK: &str = "this message came back after it was taken away; its place in \
                             arrival moved; continue from the position printed with the last page";

/// Everything a `Rooms` or `Trusted` entry carries besides its name — a 32-byte id,
/// a flag and the CBOR around them — rounded up.
pub const ENTRY_OVERHEAD: usize = 64;

// A page always carries at least one entry, so the largest entry must fit by itself.
const _: () = assert!(
    crate::node::channel::MAX_LOCAL_NAME_LEN + ENTRY_OVERHEAD <= ROWS_BUDGET
        && crate::node::trust::MAX_PETNAME + ENTRY_OVERHEAD <= ROWS_BUDGET
);

// A reply always carries at least one row, so the largest row must fit a frame by itself.
const _: () = assert!(crate::node::content::MAX_TEXT_LEN + ROW_OVERHEAD <= ROWS_BUDGET);

// ---- frame tags ------------------------------------------------------------
// Node → client.
const T_HELLO: u64 = 1;
const T_LAGGED: u64 = 2;
const T_NEW_ENTRY: u64 = 10;
// 11 and 12 were `Unlocked` and `Locked`: there is no lock (ADR-026 N-2). Never reuse them.
const T_CHANNEL_OPENED: u64 = 13;
const T_CHANNEL_CLOSED: u64 = 14;
const T_PEER_JOINED: u64 = 15;
/// `[2525, fingerprint, drive]` — [`NodeEvent::CapabilityChanged`] (ADR-028 K-14).
const T_CAPABILITY_CHANGED: u64 = 2525;
/// `[2526, channel_id, session_id]` — [`NodeEvent::SessionEntry`] (ADR-029 CL-2).
const T_SESSION_ENTRY: u64 = 2526;
const T_SENDER_KEY: u64 = 16;
const T_FORWARDING: u64 = 17;
const T_INVITE_LINK: u64 = 18;
const T_JOINED: u64 = 19;
const T_CONSENTED: u64 = 20;
const T_REVOKED: u64 = 21;
const T_TUNNEL_SERVED: u64 = 22;
const T_PROXY_UP: u64 = 23;
const T_SYNCED: u64 = 24;
const T_SHUTDOWN: u64 = 25;
/// Deliberately **not** the next number in the sequence: 1711 is the milestone this event
/// belongs to (ADR-017 M17.11), and taking a number far from the sequential range keeps
/// this additive tag from colliding with one a concurrently-developed branch assigns. The
/// tag space is sparse and `u64`; there is nothing to save by packing it.
const T_REACH_WITHDRAWN: u64 = 1711;
/// Additive, and deliberately away from the sequential range (see above).
const T_PROXY_REFUSED: u64 = 1712;
/// Additive, and deliberately away from the sequential range (see above).
const T_STILL_RELAYED: u64 = 1713;
/// `NodeEvent::TunnelClosed` (V030-11). Additive, numbered for the item.
const T_TUNNEL_CLOSED: u64 = 3011;
/// Additive, and deliberately away from the sequential range (see above).
const T_JOIN_FAILED: u64 = 1714;
/// Additive, and deliberately away from the sequential range (see above).
const T_STALLED: u64 = 1715;

/// `NodeEvent::PeerUnreachable`.
const T_PEER_UNREACHABLE: u64 = 1716;
/// `NodeEvent::PublishRefused`. Additive, and deliberately away from the sequential range.
const T_PUBLISH_REFUSED: u64 = 1717;
/// `NodeEvent::PublishCured` (V210-51). Additive, away from both the sequential range and the tags
/// the v0.3.0 line uses.
const T_PUBLISH_CURED: u64 = 2091;
/// `NodeEvent::ConnectionNote` (#229's diagnostics). Additive, beside `T_PUBLISH_CURED`.
const T_CONNECTION_NOTE: u64 = 2092;
/// `NodeEvent::NodeNote` (V210-167). Additive, away from the tags beside it.
const T_NODE_NOTE: u64 = 2392;
/// `NodeEvent::NetworkChanged` (ADR-012 N-52). Additive, away from the tags beside it.
const T_NETWORK_CHANGED: u64 = 3149;
/// `NodeEvent::HandshakesQueued` (V210-86). Additive, away from the tags beside it.
const T_HANDSHAKES_QUEUED: u64 = 2186;
/// `NodeEvent::AddressWithheld` (V210-96). Additive, away from the sequential range and the tags
/// other lines use.
const T_ADDRESS_WITHHELD: u64 = 2296;
/// `NodeEvent::AddressNote` (V210-96). Additive, beside `T_ADDRESS_WITHHELD`.
const T_ADDRESS_NOTE: u64 = 2297;
/// [`NodeEvent::JoinSteps`]: where a join's time went.
const T_JOIN_STEPS: u64 = 1718;
/// [`NodeEvent::JoinStep`] (V210-85): the step a join is in now. Additive, away from the other
/// additive tags.
const T_JOIN_STEP: u64 = 2285;
/// `NodeEvent::KeyNotTaken`.
const T_KEY_NOT_TAKEN: u64 = 1719;
/// `NodeEvent::WaitingForProfile` (V210-100). Additive, away from the sequential range and from
/// the tags the v0.3.0 line uses.
const T_WAITING_FOR_PROFILE: u64 = 2100;
/// A sync session with a peer did not complete, and why (#202).
const T_SYNC_FAILED: u64 = 1720;
/// [`NodeEvent::RoomNotRemembered`] (#208). Additive, and far from the other additive tags so a
/// concurrently-developed branch that takes 1721 does not collide with it.
const T_ROOM_NOT_REMEMBERED: u64 = 2081;
/// `NodeEvent::RetentionAboveRoom` (V030-32): a node file value above the room's, ignored.
const T_RETENTION_ABOVE_ROOM: u64 = 3803;
const T_OK: u64 = 3;
/// [`Frame::JoinedRecovering`].
const T_JOINED_RECOVERING: u64 = 11650010;
/// [`Frame::TrustedKeyPending`].
const T_TRUSTED_KEY_PENDING: u64 = 11650011;
const T_ERROR: u64 = 4;
const T_ROWS: u64 = 5;
const T_HISTORY_DEMAND_REQ: u64 = 94101;
const T_HISTORY_DEMAND: u64 = 94102;
const T_FILTERED_ROWS: u64 = 87201;
const T_MEMBERS: u64 = 6;
/// [`Frame::MemberConsents`] (V030-17).
const T_CONSENTS: u64 = 3271;
/// Atomic room membership observation and its request.
const T_MEMBER_OBSERVATION: u64 = 11650002;
const T_MEMBER_OBSERVATION_REQ: u64 = 11650001;
const T_ROOMS: u64 = 7;

const T_BOUND: u64 = 8;
/// `Frame::OwnRetention` (V030-32).
const T_OWN_RETENTION: u64 = 3802;
const T_LINK: u64 = 9;
/// Protocol 5. 8 and 9 were taken (`T_BOUND`, `T_LINK`), which a first attempt at this
/// collided with — the decoder then read a trusted list as a bound address and said
/// "malformed identity bundle", three layers from the cause.
const T_TRUSTED: u64 = 26;
/// Protocol 6: the room's whole order, as `(entry hash, clock)` pairs.
const T_ORDER_ROWS: u64 = 27;
/// The services a [`Request::Services`] asked for (V030-24).
const T_SERVICES: u64 = 28;
// Client → node.
const T_SUBSCRIBE: u64 = 1;
const T_POST: u64 = 2;
const T_READ: u64 = 3;
const T_ROSTER: u64 = 4;
/// [`Request::MemberConsents`] (V030-17).
const T_CONSENTS_REQ: u64 = 3270;
const T_ROOMS_REQ: u64 = 5;
// Protocol 3 — the service verbs an agent needs for file exchange (ADR-020 §11).
// They exist on this socket, rather than as one-shot verbs that open the profile,
// because redb is single-writer: a verb that started its own node could not run
// while `vox daemon` held the profile, which is exactly when an agent needs it.
const T_ADD_SERVICE: u64 = 6;
const T_REMOVE_SERVICE: u64 = 7;
const T_FORWARD: u64 = 8;
const T_STOP_FORWARD: u64 = 9;
// 10 was `T_GRANT`, the withdrawn `dial:`/`bind:` grant (ADR-017 decision 3). Never reuse it.
// Protocol 4 — joining and creating a room over the socket (ADR-020 §12).
// Without these, a room can only be created or joined from the TUI, so an agent on
// a host with no terminal has a daemon that can *hold* rooms and no way to ever
// get one onto it. `vox daemon` made the feature runnable headless; these make it
// reachable headless.
const T_JOIN: u64 = 11;
/// Additive local room-passphrase authentication (ADR-031 RM-3).
const T_CHECK_ROOM_PASSPHRASE: u64 = 31728;
const T_CREATE: u64 = 12;
const T_INVITE: u64 = 13;
// Protocol 5 — the trust keyring, **gated on the identity passphrase** (ADR-020 §3, §7).
//
// §7 keeps keyring edits off this socket because an agent session runs model-authored
// code, and that reasoning stands. But the consequence was that `vox trust add` — the
// act that decides who may read you, and therefore unavoidable — could not be run at all
// while a `vox daemon` held the profile, which is the documented way to run agent comms.
// A person setting up two agents hit "Database already open. Cannot acquire lock." on the
// one command they could not skip.
//
// So the keyring is reachable here. The socket's file mode is the boundary: whoever runs as
// this user is this user. A change needs the identity passphrase once 30 minutes have passed
// since it was last entered, which the node decides for every client alike (V210-159); a read
// needs none (V210-165).
const T_TRUST: u64 = 14;
const T_UNTRUST: u64 = 15;
const T_TRUST_LIST: u64 = 16;
const T_PRESENTATION: u64 = 7960;
const T_PRESENTATIONS: u64 = 7961;
const T_PRESENTED: u64 = 7962;
const T_PEER_SOFTWARE_REQ: u64 = 14540;
const T_PEER_SOFTWARE: u64 = 14541;
// Setting a room's retention deletes what is already stored (ADR-023 decision 2), so it is an
// operator decision like the keyring and carries the identity passphrase the same way.
const T_RETENTION: u64 = 23;
/// [`Request::SetStepRetention`] (ADR-031 SA-9): independent Session-step lifetime.
const T_STEP_RETENTION: u64 = 7891;
// Protocol 6 — every entry the node holds for a room, in the room's one order
// (PRD-001 R13), readable or not. What "the same order on every node" is checked
// against, because a node's timeline shows only the rows it holds keys for.
const T_ORDER: u64 = 24;
// Renaming a trusted identity keeps its history grant (PRD-001 R12, R20's `vox name`).
const T_RENAME: u64 = 25;
/// `[525, target, drive, identity_passphrase]` — [`Request::SetCapability`] (ADR-028 K-14).
const T_SET_CAPABILITY: u64 = 525;
// **Liveness** (V210-83). Answered by the actor and changes nothing, so a client waiting on a long
// request can tell a node at work from a suspended or stuck one. Not a protocol bump: a node that
// does not know it answers with an error, and any answer is proof of life.
const T_PING: u64 = 17;
// V210-120: a room's structured posts by `type`, and rows by entry hash, so a client that needs a
// room's coordination posts, or one row, does not read the whole room for them. Numbered far from
// the others so a concurrently-developed branch taking 18 does not collide.
const T_STRUCTURED: u64 = 120;
const T_FIND: u64 = 121;
const T_COUNT_REQ: u64 = 122;
// #636: a room's messages by tag, and by tag and sender. Numbered by its story.
const T_TAGGED: u64 = 636;
/// A thread's readable replies, by its root (ADR-033 TH-4).
const T_THREAD: u64 = 755;
/// The retained, readable replies behind a thread summary (#754).
const T_THREAD_SUMMARY_REQ: u64 = 7540;
const T_THREAD_SUMMARY: u64 = 7541;
const T_ROOM_DISPLAY_REVISION_REQ: u64 = 7542;
const T_ROOM_DISPLAY_REVISION: u64 = 7543;
const T_ROOM_READ_REVISION_REQ: u64 = 7544;
const T_ENTRY_PREFIX_REQ: u64 = 7545;
/// How many matches an [`Request::EntryPrefix`] answer names; one more says there are more.
pub const PREFIX_MATCHES: usize = 32;
// ADR-028 RR-1: entries shown or drained, for a read record. Numbered by its story (#503).
const T_MARK_READ: u64 = 503;
// V210-164: leaving a room over the socket, as joining and creating one are. Numbered by its item,
// far from the others, like V210-120's.
const T_LEAVE: u64 = 164;
/// ADR-026 C-7: open and close a room over the socket (protocol 9).
const T_OPEN_ROOM: u64 = 4400;
const T_CLOSE_ROOM: u64 = 4401;
/// [`Frame::Count`] (V210-120), in the frame and event tag space, far from the others.
const T_COUNT: u64 = 1200;
// What this node's person has not read in a room, for a client starting (ADR-028 R-8): answered
// with [`Frame::Rows`]. Numbered by the unread levels' item (#484), far from the others.
const T_UNREAD_REQ: u64 = 2484;
// The services a room offers (V030-24): `vox service list` with a daemon running. `add` and
// `remove` reached the daemon (V030-06) while `list` still opened the profile, which the daemon
// holds, so a service just added could not be listed. Not a protocol bump: additive, and a node
// that does not know it answers with an error.
const T_SERVICES_REQ: u64 = 18;
// V210-168: ask every member whether it holds a claim this node posted.
const T_AGREE: u64 = 123;
/// [`Frame::Agreement`] (V210-168).
const T_AGREEMENT: u64 = 1201;
// A room's lifecycle (V030-08): end, admins and the creator's idle end; a leave is `T_LEAVE`.
// Not gated on the identity passphrase: tearing down a room the work is done in is an agent's
// call to make. 31 was `vox room forget`, removed (the decider, 2026-10-03): reserved.
const T_END: u64 = 32;
const T_IDLE_END: u64 = 33;
const T_SET_ADMIN: u64 = 34;
const T_ADMINS: u64 = 35;
/// `[36, channel_id, name]` — [`Request::RenameRoom`] (ADR-028 R-1).
const T_RENAME_ROOM: u64 = 36;
/// Exact room-member governance requests, additive to the existing IPC protocol.
const T_REMOVE_ROOM_MEMBER: u64 = 11710;
const T_READMIT_ROOM_MEMBER: u64 = 11711;
/// Room anchor governance (ADR-032 AN-5); no identity-passphrase gate.
const T_ROOM_ANCHORS: u64 = 781;
/// Read one room's signed anchor configuration, without machine/other-room sources.
const T_ROOM_ANCHORS_READ: u64 = 782;
/// The exact room-owned anchors returned by [`Request::RoomAnchors`].
const T_ROOM_ANCHORS_CONFIG: u64 = 783;
/// Creation's exact link preview, with no search, dial or room mutation (ADR-032 AN-10).
const T_LINK_PREVIEW_REQ: u64 = 7850;
const T_LINK_PREVIEW: u64 = 7851;
/// `NodeEvent::RoomEnded` and `NodeEvent::RoomRemoved` (V030-08). Additive.
const T_ROOM_ENDED: u64 = 2440;
const T_ROOM_REMOVED: u64 = 2441;
// File shares the daemon serves (ADR-028 F-1, F-2). Additive.
const T_SHARE: u64 = 4930;
const T_SHARE_STOP: u64 = 4931;
const T_SHARE_LIST: u64 = 4932;
/// [`Frame::Shares`].
const T_SHARES: u64 = 4933;
// The rooms a node deleted for having ended (V030-08, #1206). Additive.
const T_ENDED_ROOMS_REQ: u64 = 5206;
/// [`Frame::EndedRooms`].
const T_ENDED_ROOMS: u64 = 5207;
// Session entries, sealed to members with drive (ADR-029 SC-1, SC-2). Additive.
/// `[5430, channel_id, session_id, body]` — [`Request::AppendSession`].
const T_SESSION_APPEND: u64 = 5430;
/// `[5431, channel_id]` — [`Request::SessionEntries`].
const T_SESSION_ENTRIES: u64 = 5431;
/// [`Frame::SessionEntries`].
const T_SESSION_ROWS: u64 = 5432;
/// `[5435, channel_id, before, which, session_id]` — [`Request::SessionPage`]; an empty `before`
/// is the newest page; `which` is 0 every Session, 1 the Session `session_id`, 2 files out
/// (ADR-034 FR-4, FR-5). An optional final `limit` selects fewer logical origins; omitted or
/// zero preserves the usual page size. Request/exact filters keep their fields before it.
const T_SESSION_PAGE_REQ: u64 = 5435;
/// `[5436, [row, …], older, instance]` — [`Frame::SessionPage`].
const T_SESSION_PAGE: u64 = 5436;
/// Additive coverage-aware page; the legacy four-element reply remains unchanged.
const T_SESSION_PAGE_GAP_REQ: u64 = 5439;
const T_SESSION_PAGE_GAP: u64 = 5440;
/// One authorized OMP media page and its reply.
const T_OMP_MEDIA_REQ: u64 = 89911;
const T_OMP_MEDIA: u64 = 89912;
/// `[5437, channel_id, after]` — [`Request::SessionsPage`]; an empty `after` is the start
/// (ADR-034 FR-1).
const T_SESSIONS_PAGE_REQ: u64 = 5437;
/// `[5438, [session, …], [[entries, newest, waiting] | [], …], more, [member, …], provisional]` —
/// [`Frame::SessionsPage`]; the members are the ones the page could not answer for yet.
const T_SESSIONS_PAGE: u64 = 5438;
/// A page names at most this many refreshing members; the count is checked before anything
/// is reserved for it.
const SESSIONS_PAGE_REFRESHING: usize = 1024;
/// Exact Session metadata, using the existing bounded SessionsPage reply.
const T_SESSION_LOOKUP: u64 = 8721;
/// Whole-id selection across listed members, with no historical metadata walk.
const T_SESSION_SELECT_EXACT: u64 = 89913;
/// Opaque selection basis, independent of ordinary Session activity.
const T_SESSION_SELECTION_REVISION_REQ: u64 = 89901;
const T_SESSION_SELECTION_REVISION: u64 = 89902;
const T_SESSIONS_WAITING_REQ: u64 = 8722;
const T_SESSIONS_WAITING: u64 = 8723;
const T_SESSIONS_PENDING_REQ: u64 = 8726;
const T_SESSIONS_PENDING: u64 = 8727;
const T_SESSION_LIFECYCLE_REQ: u64 = 8724;
const T_SESSION_LIFECYCLE: u64 = 8725;
// Saved room-instance arrival cursors survive retention without per-message client dedup sets.
const T_ARRIVAL_HEAD_REQ: u64 = 8728;
const T_ARRIVAL_HEAD: u64 = 8729;
const T_ARRIVAL_PAGE_REQ: u64 = 8731;
const T_ARRIVAL_PAGE: u64 = 8732;
const T_OPERATION_PAGE_REQ: u64 = 8733;
const T_OPERATION_PAGE: u64 = 8734;
const T_UNREAD_SUMMARY_REQ: u64 = 8735;
const T_UNREAD_SUMMARY: u64 = 8736;
const T_MARK_READ_AT: u64 = 8737;
const T_SESSIONS_OPEN_REQ: u64 = 8738;
const T_THREAD_PAGE_REQ: u64 = 8739;
const T_THREAD_PAGE: u64 = 8740;
const T_FOOTERS_REQ: u64 = 8741;
const T_FOOTERS: u64 = 8742;
const T_ROOM_VIEW_PAGE_REQ: u64 = 8743;
const T_ROOM_VIEW_FIND: u64 = 8744;
const T_POST_AT: u64 = 8745;
const T_WORK_BOARD_REQ: u64 = 8746;
const T_WORK_BOARD: u64 = 8747;
// One current private opening for a membership caption; never an activity-history scan.
const T_SESSION_JOIN: u64 = 8748;
const T_ROOM_VIEW_REVISION: u64 = 8749;
const T_MEMBER_HELLOS_REQ: u64 = 8752;
const T_MEMBER_HELLOS: u64 = 8753;
/// Rows per bounded current-member HELLO metadata page.
pub const MEMBER_HELLO_ROWS: usize = 64;
const T_ROOM_PAGE_REQ: u64 = 5492;
const T_ROOM_PAGE: u64 = 5493;

/// At most this many entries in one page of a Session (ADR-034 FR-7): bytes bound a page too.
pub const SESSION_PAGE_ROWS: usize = 200;

/// A logical activity may be larger than an ordinary page, but never unbounded.
/// Raw Session pages remain available when stored parts or outcomes exceed this limit.
pub(crate) const SESSION_READ_ROWS: usize = 4096;
pub(crate) const SESSION_READ_BYTES: usize = 128 * 1024 * 1024;
pub(crate) const SESSION_READ_LIMIT: &str = "this Session activity exceeds the bounded reader limit; use vox room session ROOM SESSION --raw, then --before ENTRY for older raw pages";

/// At most this many Sessions in one page of a room's Sessions list: each costs the daemon a look
/// at its newest entries ([`SessionSummary`]).
pub const SESSIONS_PAGE_ROWS: usize = 64;

// Pulling one offer on request, and where pulls stand (ADR-028 F-3; D5). Additive.
/// `[5460, channel_id, entry]` — [`Request::Pull`].
const T_PULL: u64 = 5460;
/// `[5461, path]` — [`Frame::Pulled`].
const T_PULLED: u64 = 5461;
/// `[5464, channel_id]` — [`Request::KeyWaits`].
const T_KEY_WAITS_REQ: u64 = 5464;
/// `[5465, [[member, why], …]]` — [`Frame::KeyWaits`].
const T_KEY_WAITS: u64 = 5465;
/// `[5462, channel_id]` — [`Request::PullStates`].
const T_PULL_STATES_REQ: u64 = 5462;
/// `[8730, channel_id, [entry, …]]` — states for at most 64 displayed offers.
const T_PULL_STATES_FOR: u64 = 8730;
/// `[5463, [[entry, kind, bytes, of, why], …]]` — [`Frame::PullStates`]; kind 0 pulling,
/// 1 waiting, 2 failed.
const T_PULL_STATES: u64 = 5463;
const T_SESSIONS_REQ: u64 = 4940;
const T_SESSIONS: u64 = 4941;
/// `[5450, limit]` — [`Request::Decisions`] (#563).
const T_DECISIONS_REQ: u64 = 5450;
/// [`Frame::Decisions`].
const T_DECISIONS: u64 = 5451;
/// [`Frame::Appended`].
const T_APPENDED: u64 = 5433;
/// `[5434, channel_id, path, envelope, to]` — [`Request::SessionShare`]; `to` is `[0, session
/// id]` out of a Session, `[1, node]` into one (ADR-029 DR-1, #546).
const T_SESSION_SHARE: u64 = 5434;

/// Which way a file goes through a Session (ADR-029 DR-1; #546).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionTo {
    /// Out of this node's Session with this harness session id, to its members with drive.
    Session(String),
    /// Into a Session on this node: the Session's node.
    Node(Digest32),
}
const T_INDIVIDUAL_TRUST_REQ: u64 = 8011;
const T_INDIVIDUAL_TRUST: u64 = 8012;
const T_OFFERS_REQ: u64 = 4950;
const T_DISMISS_OFFER: u64 = 4951;
const T_OFFERS: u64 = 4952;

/// What a client sends.
///
/// Deliberately narrow (ADR-020 §7): an app client posts, reads and looks at the
/// roster. It cannot create an identity, unlock, revoke, or edit the trust
/// keyring — those carry passphrases or are operator decisions, and an agent
/// session runs model-authored code. The file mode is the actual boundary; this
/// is accident prevention on top of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// Fetch bytes only for one exact readable OMP media activity.
    OmpMedia {
        /// Room containing the activity.
        channel_id: Digest32,
        /// Session owner's node.
        node: Digest32,
        /// Native session identifier.
        session_id: String,
        /// Session opening identifier.
        opening: Digest32,
        /// Activity entry identifying the attachment.
        entry: Digest32,
        /// Room instance.
        instance: [u8; 16],
        /// Continuation for a previously authorized transfer.
        cursor: Option<String>,
    },
    /// Explicit peer-history demand. All ordinary room pages remain cache-only.
    HistoryDemand {
        /// Selected room.
        channel_id: Digest32,
        /// Exact saved room incarnation.
        instance: [u8; 16],
        /// Bounded local action; continuation requires a new explicit resume.
        action: crate::node::api::HistoryDemandAction,
    },
    /// One stateless daemon-folded work-board page (ADR-033 WD).
    WorkBoard {
        /// Selected readable room.
        channel_id: Digest32,
        /// JSON encoding of work_board::Query, bounded by the ordinary IPC frame.
        query: String,
    },
    /// Recipient pages for an exact displayed selection on the saved room instance.
    Footers {
        /// Selected room.
        channel_id: Digest32,
        /// Expected saved-room identity.
        instance: [u8; 16],
        /// At most 128 exact messages; continuation applies per card.
        entries: Vec<crate::node::api::FooterSelection>,
        /// At most 8 per recipient kind for a batch, or 64 for one card.
        limit: usize,
    },
    /// The selected room's saved instance and newest readable arrival, without loading bodies.
    ArrivalHead {
        /// The room on this held node.
        channel_id: Digest32,
    },
    /// One bounded arrival page after an instance-bound cursor, including late readable rows.
    ArrivalPage {
        /// The room on this held node.
        channel_id: Digest32,
        /// The last scanned arrival; zero starts an empty room's future feed.
        after: crate::node::api::HistoryCursor,
    },
    /// Bounded operation members from the sealed selected index, with no retained query state.
    OperationPage {
        /// Selected room and author; an operation id is scoped to its author.
        channel_id: Digest32,
        /// The operation's author.
        author: Digest32,
        /// Exact operation id, not its hashed index alone.
        op: String,
        /// Fixed saved-room instance and last included readable arrival.
        through: crate::node::api::HistoryCursor,
        /// Last examined canonical `(created_millis, hash)` key.
        after: Option<(u64, Digest32)>,
        /// Exact selected operation root returned by the first page.
        revision: Option<u64>,
    },
    /// One stateless bounded governance page on the room-page transport.
    GovernancePage {
        /// Room whose current governance is selected.
        channel_id: Digest32,
        /// Exact lookup or page selection, including any continuation and revision.
        query: crate::node::api::GovernanceQuery,
    },

    /// One bounded reverse HELLO page, or an unchanged completed-selection check.
    MemberHellos {
        /// Selected open room.
        channel_id: Digest32,
        /// Required when continuing a saved selection.
        instance: Option<[u8; 16]>,
        /// Last observed metadata revision; changed selections restart explicitly.
        revision: Option<Digest32>,
        /// Exclusive canonical cursor, absent for a newest page or completed check.
        before: Option<(u64, Digest32)>,
    },
    /// A bounded canonical page selected by its displayed message domain before budgeting.
    RoomViewPage {
        /// Selected room.
        channel_id: Digest32,
        /// General/All roots or one exact raw tag (including matching replies).
        view: crate::node::api::RoomView,
        /// Saved room identity; mandatory when continuing an older page.
        instance: Option<[u8; 16]>,
        /// Exclusive first displayed entry, or none for newest.
        before: Option<Digest32>,
        /// Requested row bound; zero uses the daemon's page bound.
        limit: u64,
    },
    /// Revalidate a bounded held selection against the same view domain and room instance.
    RoomViewFind {
        /// Selected room.
        channel_id: Digest32,
        /// The domain that selected these entries.
        view: crate::node::api::RoomView,
        /// Saved room identity.
        instance: [u8; 16],
        /// At most MAX_FIND exact ids, read atomically within the normal row byte budget.
        entries: Vec<Digest32>,
    },
    /// Current selected-ID visibility and immutable body locators, with actor/name fences.
    RoomViewRevision {
        /// Selected room.
        channel_id: Digest32,
        /// The domain that selected these entries.
        view: crate::node::api::RoomView,
        /// Saved room identity.
        instance: [u8; 16],
        /// At most MAX_ROOM_SELECTION exact ids; no bodies are returned.
        entries: Vec<Digest32>,
    },
    /// A room's newest bounded history page, or the page before an entry (ADR-034 FR-4/5).
    RoomPage {
        /// The room.
        channel_id: Digest32,
        /// The first entry of the page already shown, or none for newest.
        before: Option<Digest32>,
        /// The most rows requested; zero uses the daemon's bounded page size.
        limit: u64,
    },
    /// A bounded previous/next page of one thread in the room's order (its display index).
    ThreadPage {
        /// Selected room.
        channel_id: Digest32,
        /// Canonical thread root.
        root: Digest32,
        /// Exclusive first held reply when moving earlier.
        before: Option<Digest32>,
        /// Exclusive last held reply when moving later; cannot accompany before.
        after: Option<Digest32>,
    },
    /// Begin streaming events. Everything emitted from this point reaches this
    /// client; nothing before it does. **Terminal** — the connection becomes a
    /// stream and serves no further requests.
    Subscribe,
    /// Entries of a room shown to this node's person or drained into its agent's turn (ADR-028
    /// RR-1): the node posts a read record for them, batched (RR-2). At most
    /// [`crate::node::content::MAX_READ_HASHES`]; a client with more sends more requests.
    MarkRead {
        /// The room.
        channel_id: Digest32,
        /// The entries shown.
        entries: Vec<Digest32>,
    },
    /// Mark a bounded page only in the room incarnation from which it was read.
    MarkReadAt {
        /// The room.
        channel_id: Digest32,
        /// Captured saved-room incarnation.
        instance: [u8; 16],
        /// Entries shown; an empty page validates completion without adding marks.
        entries: Vec<Digest32>,
    },
    /// Scalar facts under the existing bounded unread rule.
    UnreadSummary {
        /// The room.
        channel_id: Digest32,
    },
    /// Append a message to a room.
    Post {
        /// The room.
        channel_id: Digest32,
        /// The message text (an agent-comms envelope is JSON in here).
        text: String,
        /// Whether the node fetches a link card for its first URL (ADR-028 F-10): `vox room post
        /// --no-card` says not to.
        card: bool,
    },
    /// Append only to the saved room incarnation captured by a native composer.
    PostAt {
        /// The room.
        channel_id: Digest32,
        /// Captured saved-room incarnation.
        instance: [u8; 16],
        /// The text or agent-comms envelope.
        text: String,
        /// Fetch a link card as for Post.
        card: bool,
    },
    /// Read a room's rendered timeline, optionally only what follows a cursor.
    Read {
        /// The room.
        channel_id: Digest32,
        /// Return only entries **after** this one. Absent reads from the start.
        since: Option<Digest32>,
        /// Continue a read that has no cursor after this row, in the room's order: the page
        /// mark of a read that came in pages. It is not `since`, which is a feed by arrival
        /// (see the server): paging the room by `since` would skip every late arrival that
        /// landed above the page boundary. Only with no `since`.
        after: Option<Digest32>,
        /// Cap on rows returned; 0 uses the server's row and byte page bounds.
        limit: u64,
    },
    /// Every entry the node holds for a room, in display order: each entry's display key is
    /// fixed when its header is first published here and never moves. The timeline is a
    /// subsequence of it.
    Order {
        /// The room.
        channel_id: Digest32,
        /// Exclusive display key from the previous page.
        after: Option<(u64, Digest32)>,
        /// The previous page's token: it changes only when the saved room is replaced, or
        /// when the answering Vox keys its order differently; a change requires a restart.
        revision: Option<u64>,
    },
    /// The members of a room.
    Roster {
        /// The room.
        channel_id: Digest32,
    },
    /// One saved-room instance's membership and consent projection.
    MemberObservation {
        /// The room.
        channel_id: Digest32,
    },
    /// What is said of members of a room about this identity's key (ADR-030 D-5, W-4): that it
    /// waits, and why, or that the member runs an older Vox.
    KeyWaits {
        /// The room.
        channel_id: Digest32,
    },
    /// Who this identity consents to reading it in a room, and who consents to it: both
    /// directions of trust, off the room's log (V030-17).
    MemberConsents {
        /// The room.
        channel_id: Digest32,
    },
    /// The rooms this node holds, in room-id order, after `after` — one page of them.
    /// [`IpcClient::rooms`] asks for every page.
    Rooms {
        /// The last room of the previous page, or `None` for the first.
        after: Option<Digest32>,
    },
    /// Offer a local TCP endpoint as a room-bound service (ADR-013). Unless `persist`, only for
    /// as long as this connection stays open: it is withdrawn when the connection closes, however
    /// the client ends, and never persisted (V210-72). A [`Request::Forward`] likewise.
    AddService {
        /// The room.
        channel_id: Digest32,
        /// The service's tag, which is also how members name it.
        service_tag: String,
        /// The local endpoint to carry connections to.
        local: String,
        /// Kept: offered until removed, across this node's restarts, as `vox service add` offers
        /// it without a daemon (V030-06). Not withdrawn when the connection closes.
        persist: bool,
    },
    /// The services this node offers in a room, answered with [`Frame::Services`] (V030-24).
    Services {
        /// The room.
        channel_id: Digest32,
        /// Continue strictly after the last inspected service slot.
        after: Option<(Digest32, Digest32)>,
        /// The revision returned by the first page.
        revision: Option<u64>,
    },
    /// Share a file or a folder (ADR-028 F-1, F-2): the daemon hashes it, serves it and posts
    /// `envelope` as its announcement, answered with [`Frame::Shares`] holding the one share once
    /// it is served. The daemon serves it until its message expires, it is stopped, this node
    /// leaves the room or the room ends; not for as long as this connection.
    Share {
        /// The room.
        channel_id: Digest32,
        /// The file or folder, absolute.
        path: String,
        /// The announcement as addressed (see [`crate::node::shares::ShareRequest`]).
        envelope: String,
        /// Stop after this many completed fetches; `0` for none.
        count: u64,
        /// Stop after this many seconds; `0` for none.
        for_secs: u64,
    },
    /// Stop this node's shares in a room that `selector` names, answered with [`Frame::Shares`]
    /// holding those stopped.
    ShareStop {
        /// The room.
        channel_id: Digest32,
        /// A name, a tag, or a prefix of a SHA-256 or of the announcement's entry.
        selector: String,
    },
    /// This node's shares in a room, answered with [`Frame::Shares`].
    ShareList {
        /// The room.
        channel_id: Digest32,
    },
    /// The rooms this node deleted for having ended for everyone (V030-08, #1206), answered
    /// with [`Frame::EndedRooms`]: what a verb says of a room name that no longer resolves.
    EndedRooms,
    /// Append one entry of a Session (ADR-029 SC-1), sealed under this node's drive key so only
    /// members it trusts with drive read it (SC-2). The session's hook sends it; it never shows in
    /// the room's timeline (SC-4).
    AppendSession {
        /// The room the session works in.
        channel_id: Digest32,
        /// The harness's own session id (SE-2).
        session_id: String,
        /// The activity item, in the harnesses' shared format.
        body: String,
    },
    /// Share a file through a Session (ADR-029 DR-1.7, DR-1.8; #546), answered as
    /// [`Request::Share`] is. Out of a Session: announced as its drive-sealed `file` entry and
    /// served to members with drive. Into a Session on another node: announced to nobody (the
    /// driver's drive request says it to that node) and served to that node once.
    SessionShare {
        /// The room.
        channel_id: Digest32,
        /// The file or folder, absolute.
        path: String,
        /// A file envelope carrying the note, as [`Request::Share`]'s.
        envelope: String,
        /// Which way it goes.
        to: SessionTo,
    },
    /// The Session entries this node can read in a room (ADR-029 SC-2): its own, and those of
    /// each node that released it its drive key. Answered with [`Frame::SessionEntries`], all in
    /// one frame, or with a plain error when they do not fit one (ADR-034 FR-2).
    ///
    /// The previous release's read, served for its clients only, and only while the room's
    /// entries fit one reply: this build reads them a page at a time ([`Request::SessionPage`]).
    SessionEntries {
        /// The room.
        channel_id: Digest32,
    },
    /// One page of the Session entries this node can read in a room (ADR-034 FR-4, FR-5),
    /// answered with [`Frame::SessionPage`]: the newest of `which`'s entries before `before`, in
    /// the order this node opened or wrote them, at most [`SESSION_PAGE_ROWS`] and
    /// [`rows_budget`] bytes, and at least one while any are older. The daemon finds them by
    /// index: a page costs what it carries, however long the history.
    SessionPage {
        /// The room.
        channel_id: Digest32,
        /// Whose entries.
        which: crate::node::drive::SessionFilter,
        /// The first entry of the page after this one; `None` for the newest page.
        before: Option<Digest32>,
        /// A smaller origin count for a bounded consumer; zero keeps [`SESSION_PAGE_ROWS`].
        /// Applied before selection, so `older` and the returned cursor remain authoritative.
        limit: u64,
    },
    /// A Session page and room-level coverage from one revision-fenced saved snapshot.
    SessionPageWithGap {
        /// Selected readable room.
        channel_id: Digest32,
        /// Session selection, with the same semantics as [`Request::SessionPage`].
        which: crate::node::drive::SessionFilter,
        /// First entry of the following page; absent selects the newest page.
        before: Option<Digest32>,
        /// Smaller origin budget; zero keeps [`SESSION_PAGE_ROWS`].
        limit: u64,
    },
    /// A room's Sessions (ADR-029), as its log says, answered with [`Frame::Sessions`], all in one
    /// frame, or with a plain error when they do not fit one (ADR-034 FR-2).
    ///
    /// The previous release's read, served for its clients only: this build reads them in pages
    /// ([`Request::SessionsPage`], [`IpcClient::sessions_page`]).
    Sessions {
        /// The room.
        channel_id: Digest32,
    },
    /// One page of a room's Sessions (ADR-034 FR-1), answered with [`Frame::SessionsPage`]: oldest
    /// opening first, after the Session `after` opened, at most [`rows_budget`] bytes and at least
    /// one while any remain.
    SessionsPage {
        /// The room.
        channel_id: Digest32,
        /// The opening entry of the last Session of the page before; `None` from the start.
        after: Option<Digest32>,
    },
    /// One indexed page of currently open Sessions this node may drive.
    /// Uses SessionsPage; ended history is not walked to produce this live selection.
    SessionsOpenPage {
        /// Selected room.
        channel_id: Digest32,
        /// Exclusive opening from the previous page.
        after: Option<Digest32>,
    },
    /// One deterministic current opening for a member's existing join caption.
    /// Uses SessionsPage with at most one row, bounded by the page byte budget.
    /// No drive authority and no open Session both return an empty page.
    SessionJoin {
        /// The selected room.
        channel_id: Digest32,
        /// The authenticated member whose current opening is selected.
        node: Digest32,
    },
    /// Exact number of answerable requests across every currently readable open Session.
    SessionsWaiting {
        /// The room.
        channel_id: Digest32,
    },
    /// Current consistency basis for bounded Session selection.
    SessionSelectionRevision {
        /// The room.
        channel_id: Digest32,
    },
    /// One bounded page of pending targets across all currently open readable Sessions.
    SessionsPending {
        /// The room.
        channel_id: Digest32,
        /// Last examined arrival in the same saved/authority revision.
        after: Option<crate::node::sessions::PendingCursor>,
    },
    /// The latest opening of this exact node/session, at most one row, or a refusal.
    /// Uses [`Frame::SessionsPage`]; `more` is always false.
    SessionLookup {
        /// The room.
        channel_id: Digest32,
        /// The authenticated Session author.
        node: Digest32,
        /// The complete harness Session id.
        id: String,
    },
    /// Select a whole id among listed members, refusing duplicate-node ambiguity.
    /// Uses [`Frame::SessionsPage`] with at most one readable row and no continuation.
    SessionSelectExact {
        /// The room.
        channel_id: Digest32,
        /// Restrict selection to this member, when named.
        node: Option<Digest32>,
        /// Selection text; a miss may subsequently be searched as a prefix or name.
        id: String,
    },
    /// Chronological opening/end notices for All, bounded independently of the
    /// metadata list. No ordinary-message lower bound is needed in Session-only rooms.
    SessionLifecycle {
        /// The room.
        channel_id: Digest32,
        /// Strictly older than this notice, or newest when absent.
        before: Option<crate::node::sessions::LifecycleCursor>,
        /// Inclusive lower time bound of the loaded ordinary-message page.
        not_before: Option<u64>,
    },
    /// Pull the file the message `entry` of a room offers, now, as `vox room get` does (ADR-028
    /// F-3; D5): whoever it is addressed to, verified before it is kept. Answered
    /// [`Frame::Pulled`] once it has landed, or [`Frame::Error`] saying why not.
    Pull {
        /// The room.
        channel_id: Digest32,
        /// The share's announcement.
        entry: Digest32,
    },
    /// Where the pulls of a room's offers stand that are not done, answered
    /// [`Frame::PullStates`].
    PullStates {
        /// The room.
        channel_id: Digest32,
    },
    /// Where only the requested file offers stand, answered [`Frame::PullStates`].
    PullStatesFor {
        /// The room.
        channel_id: Digest32,
        /// At most 64 displayed announcement hashes.
        entries: Vec<Digest32>,
    },
    /// This node's decision record, newest first (ADR-028 D-3), answered with
    /// [`Frame::Decisions`]: read by the node, which alone opens it (#563).
    Decisions {
        /// The most events to answer with, or zero for the complete retained record.
        limit: u64,
    },
    /// The members offered to this node's keyring (ADR-028 K-15 – K-18), answered with
    /// [`Frame::Offers`].
    Offers,
    /// Current signed computer-policy eligibility, independent of a stale offers snapshot.
    IndividualTrustEligibility {
        /// The complete node fingerprint whose individual trust the client would manage.
        member: Digest32,
    },
    /// Dismiss the offer of `member` (ADR-028 K-18): on this node alone, and silently.
    DismissOffer {
        /// The member offered.
        member: Digest32,
    },
    /// Stop offering a service.
    RemoveService {
        /// The room.
        channel_id: Digest32,
        /// The service's tag.
        service_tag: String,
    },
    /// Forward a local port to a member's service over the overlay.
    ///
    /// Answers [`Frame::Bound`] with the address actually bound, because a
    /// request for port 0 is resolved by the OS and the caller cannot know it.
    Forward {
        /// The room.
        channel_id: Digest32,
        /// The member offering the service.
        host: Digest32,
        /// The service's tag.
        service_tag: String,
        /// The local address to bind; port 0 lets the OS choose.
        local: String,
    },
    /// Stop a forward previously bound at this address.
    StopForward {
        /// The address [`Frame::Bound`] reported.
        local: String,
    },
    /// Join a room from an invite link.
    ///
    /// The passphrase travels over a `0600` socket on the local machine, which is
    /// the same trust boundary the node's own unlocked identity already sits
    /// behind — anything that can speak this socket can already read the rooms.
    Join {
        /// The `vox://` address.
        link: String,
        /// The room's passphrase, which the link does not carry.
        passphrase: zeroize::Zeroizing<String>,
    },
    /// Authenticate a held room's passphrase with the join exchange, without admission.
    CheckRoomPassphrase {
        /// The held room.
        channel_id: Digest32,
        /// Collected in the operator's terminal, carried only on the local socket.
        passphrase: zeroize::Zeroizing<String>,
    },
    /// Create a room on this node.
    Create {
        /// The room's shared name, one DNS label (ADR-028 R-1, R-2).
        name: String,
        /// The room's passphrase.
        passphrase: zeroize::Zeroizing<String>,
        /// The anchors explicitly kept for this room before creation.
        anchors: crate::nat::bootstrap::BootstrapSet,
    },
    /// Mint an invite link for a room.
    ///
    /// Answers [`Frame::Link`]. The link is rendezvous information, not a
    /// credential: it names the room and where to look, carries no passphrase, and
    /// since M17.6 joining with it grants nothing at all.
    Invite {
        /// The room.
        channel_id: Digest32,
    },
    /// Open a closed room with its passphrase (ADR-026 C-7): what the TUI, as a client of the
    /// daemon, does when a person types a room's passphrase.
    OpenRoom {
        /// The room.
        channel_id: Digest32,
        /// The room's passphrase.
        passphrase: zeroize::Zeroizing<String>,
    },
    /// Close an open room, wiping its key (ADR-026 C-7).
    CloseRoom {
        /// The room.
        channel_id: Digest32,
    },
    /// Leave a room (V210-164): the node says so in the room, and deletes it once another
    /// member has that. Answers [`Frame::Ok`] once it is deleted.
    Leave {
        /// The room.
        channel_id: Digest32,
    },
    /// Add an identity to the trust keyring. Needs the identity passphrase once more than
    /// [`KEYRING_WINDOW_MS`](crate::node::actor::KEYRING_WINDOW_MS) have passed since it was
    /// last entered (V210-159).
    Trust {
        /// Who to trust, as a full fingerprint.
        target: Digest32,
        /// The petname to file it under.
        petname: String,
        /// The identity passphrase, or empty for none: within the window none is needed.
        identity_passphrase: zeroize::Zeroizing<String>,
        /// Whether the entry carries drive as well as read (ADR-028 K-14, K-16).
        drive: bool,
    },
    /// Change what a trusted identity's entry grants, read or read + drive (ADR-028 K-14): a
    /// keyring change, behind the passphrase gate as [`Request::Trust`] is.
    SetCapability {
        /// The trusted identity, as a full fingerprint.
        target: Digest32,
        /// Whether its entry carries drive from now on.
        drive: bool,
        /// The identity passphrase, or empty for none: within the window none is needed.
        identity_passphrase: zeroize::Zeroizing<String>,
    },
    /// Set a room's retention (ADR-023 decision 2). **Not gated on the identity passphrase**
    /// (ADR-028 K-11, ADR-010 AR-28 as amended): the passphrase is asked for only to attach a node
    /// and to change its keyring. Who may set it for every member is the room's governance.
    SetRetention {
        /// The room.
        channel_id: Digest32,
        /// Seconds a message body is kept; `0` keeps it forever.
        ttl: u64,
    },
    /// Set Session-step retention independently of room messages (ADR-031 SA-9). An admin
    /// changes the room rule; another member can shorten only this node's lifetime.
    SetStepRetention {
        /// The room.
        channel_id: Digest32,
        /// Seconds a Session step is kept; zero means forever, still bounded by messages.
        seconds: u64,
    },
    /// Preview the link routes for explicitly selected anchors on this node.
    LinkPreview {
        /// The full proposed room configuration; the preview alone applies the link cap.
        anchors: crate::nat::bootstrap::BootstrapSet,
    },
    /// Read an open room's own signed anchors, answered as [`Frame::RoomAnchors`].
    /// Stale or unavailable observations are errors, never an empty configuration.
    RoomAnchors {
        /// The room.
        channel_id: Digest32,
    },
    /// Add/remove room anchors by appending the resulting complete signed set (ADR-032 AN-5).
    ChangeRoomAnchors {
        /// The room.
        channel_id: Digest32,
        /// Anchors to add, replacing addresses for an identity already present.
        add: crate::nat::bootstrap::BootstrapSet,
        /// The anchor to remove, if any.
        remove: Option<Digest32>,
    },
    /// Name a room for every member (ADR-028 R-1); its creator or an admin only, as the room's
    /// governance says. **Not gated on the identity passphrase** (ADR-028 K-11): it is asked for
    /// only to attach a node and to change its keyring.
    RenameRoom {
        /// The room.
        channel_id: Digest32,
        /// The new name, one DNS label.
        name: String,
    },
    /// Remove one exact room member, without changing global trust.
    RemoveRoomMember {
        /// The room.
        channel_id: Digest32,
        /// The member fingerprint.
        member: Digest32,
    },
    /// Creator readmission; ordinary admission and trust remain required.
    ReadmitRoomMember {
        /// The room.
        channel_id: Digest32,
        /// The member fingerprint.
        member: Digest32,
    },
    /// End a room for everyone (V030-08); its creator only.
    End {
        /// The room.
        channel_id: Digest32,
    },
    /// Make a member an admin of a room, or take it back (V030-08); its creator only.
    SetAdmin {
        /// The room.
        channel_id: Digest32,
        /// The member.
        member: Digest32,
        /// `true` to add, `false` to remove.
        admin: bool,
    },
    /// A room's admins, its creator first (V030-08): answered as [`Frame::Members`].
    Admins {
        /// The room.
        channel_id: Digest32,
    },
    /// Choose a room's idle end (V030-08); its creator only.
    IdleEnd {
        /// The room.
        channel_id: Digest32,
        /// Seconds with nothing said before it ends.
        idle_secs: u64,
    },
    /// Remove an identity from the trust keyring. Needs the passphrase as [`Request::Trust`] does.
    Untrust {
        /// Who to stop trusting.
        target: Digest32,
        /// The identity passphrase, or empty for none.
        identity_passphrase: zeroize::Zeroizing<String>,
    },
    /// Rename an identity already in the trust keyring, keeping what its consents release
    /// (the history grant, PRD-001 R12). Needs the passphrase as [`Request::Trust`] does: a
    /// keyring change (V210-159). A rename through `Trust` would reset a full-history grant to
    /// from-now-on as a side effect.
    Rename {
        /// Who to rename, as a full fingerprint.
        target: Digest32,
        /// The new petname.
        petname: String,
        /// The identity passphrase, or empty for none.
        identity_passphrase: zeroize::Zeroizing<String>,
    },
    /// Read the trust keyring: who this node trusts and the name it gave each. A read, so the
    /// node checks no passphrase.
    /// One authenticated remote self-name; empty when not known. No trust change.
    Presentation {
        /// The fingerprint to look up.
        target: Digest32,
    },
    /// Paged remote presentation metadata, independent of the sealed keyring.
    Presentations {
        /// Last fingerprint of the previous page.
        after: Option<Digest32>,
    },
    /// Current authenticated peer software, independent of names and trust.
    PeerSoftware {
        /// Last fingerprint on the preceding bounded page.
        after: Option<Digest32>,
    },
    /// Read sealed local aliases and grants, distinct from remote presentations.
    TrustList {
        /// Carried on the wire and not checked.
        identity_passphrase: zeroize::Zeroizing<String>,
        /// The last fingerprint of the previous page, or `None` for the first.
        after: Option<Digest32>,
        /// Whether the node answers once its keyring is known, while it applies a computer trust
        /// revision, up to [`ANSWER_WITHIN`]; without it, an unknown keyring is said at once.
        wait: bool,
    },
    /// Answered `Ok` by the node's actor, changing nothing: proof it is taking commands.
    Ping,
    /// A room's **structured posts** (V210-120): every row whose body is a JSON object with a
    /// `type` in `types`, or whose operation id is in `ops`, oldest first, answered as
    /// [`Frame::Rows`] and paged like [`Request::Read`]. The node knows no `type`'s meaning; see
    /// [`crate::node::api::structured_kind`]. A row matched by an id's hash alone may carry
    /// another id: the client checks.
    Structured {
        /// The room.
        channel_id: Digest32,
        /// The `type` values wanted.
        types: Vec<String>,
        /// The operation ids wanted; at most [`MAX_FIND`] with `types`.
        ops: Vec<String>,
        /// Return only matching rows **after** this one. Absent reads from the first. One naming
        /// a message that came back after a removal took it away is refused ([`CAME_BACK`]).
        since: Option<Digest32>,
        /// Return only matching rows after this position, the last row's arrival in this saved
        /// room: how a read continues, since a message that comes back arrives again and its
        /// hash no longer says where the reader was (ADR-053 MP-11). One of another saved copy
        /// of the room is refused. Sent only when set, so an older node still answers a first
        /// page.
        resume: Option<HistoryCursor>,
    },
    /// A room's messages carrying every tag in `tags` (#636), and only `from`'s when it is
    /// named, in arrival order, answered as [`Frame::FilteredRows`]. Its explicit scan cursor
    /// advances even through a page with no matching row. Found through the room's index ([`crate::node::api::message_tags`]), which
    /// holds only the tags of messages this node can read. A node from before tags answers
    /// that it does not know the request.
    Tagged {
        /// The room.
        channel_id: Digest32,
        /// The tags every row carries; 1 to [`vox_agentcomms::envelope::MAX_TAGS`].
        tags: Vec<String>,
        /// Only this author's rows, when named.
        from: Option<Digest32>,
        /// Return only matching rows **after** this one. Absent reads from the first.
        since: Option<Digest32>,
        /// Scan continuation from the preceding bounded filtered page, even if it had no match.
        resume: Option<u64>,
    },
    /// A thread's readable replies, indexed by its General message, in arrival order. The
    /// root is read with `Find`. Opaque owed rows cannot establish thread membership and
    /// are neither replies nor cursors. Pages are bounded by both row count and bytes.
    Thread {
        /// The room.
        channel_id: Digest32,
        /// The General message's entry hash.
        root: Digest32,
        /// Only replies after this matching row; one naming a message that came back after a
        /// removal took it away is refused ([`CAME_BACK`]).
        since: Option<Digest32>,
        /// Only replies after this position, as [`Request::Structured`]'s `resume`.
        resume: Option<HistoryCursor>,
    },
    /// A thread's exact readable reply count and latest send time, with one bounded page of
    /// authors in fingerprint order. The room's existing thread index supplies the summary.
    ThreadSummary {
        /// The room.
        channel_id: Digest32,
        /// The General message's entry hash.
        root: Digest32,
        /// Only authors after this fingerprint; absent starts the author list.
        after_author: Option<Digest32>,
    },
    /// One open room's opaque published-display token, without reading its history.
    RoomDisplayRevision {
        /// The selected node's room.
        channel_id: Digest32,
    },
    /// The token a read spanning requests compares, as [`Frame::RoomDisplayRevision`]: it
    /// moves only when the open or saved room was replaced. An arrival, a body filled in or a
    /// row taken away does not move it: no admission reorders rows already read.
    RoomReadRevision {
        /// The selected node's room.
        channel_id: Digest32,
    },
    /// The readable messages whose id starts with `prefix`, from one snapshot, as
    /// [`Frame::Order`]: none, one, or the first few and one more when it is ambiguous.
    EntryPrefix {
        /// The selected node's room.
        channel_id: Digest32,
        /// Lowercase base32.
        prefix: String,
    },
    /// How many rows of a room follow `since` (all of them when absent), as [`Frame::Count`]
    /// (V210-120): what a reader that reads a page at a time says is still waiting.
    Count {
        /// The room.
        channel_id: Digest32,
        /// Count only rows **after** this one.
        since: Option<Digest32>,
    },
    /// What this node's person has not read in a room, oldest first, as [`Frame::Rows`]: the rows
    /// after the newest one this node recorded as read, by someone else (ADR-028 R-8). A client
    /// counts its unread from these when it starts, then from the node's events.
    Unread {
        /// The room.
        channel_id: Digest32,
    },
    /// The rows of a room with these entry hashes, those it holds, as [`Frame::Rows`] (V210-120).
    Find {
        /// The room.
        channel_id: Digest32,
        /// The entry hashes wanted; at most [`MAX_FIND`].
        entries: Vec<Digest32>,
    },
    /// Ask every other member of a room whether it holds this node's post `entry`, and compare
    /// the posts of `types` each holds with this node's own (V210-168), answered as
    /// [`Frame::Agreement`]. What a claim waits for before it says "you hold it".
    Agree {
        /// The room.
        channel_id: Digest32,
        /// The post.
        entry: Digest32,
        /// The `type`s compared; at most [`crate::node::agreestream::MAX_TYPES`].
        types: Vec<String>,
    },
}

/// The most entries one [`Request::Find`] may name.
pub const MAX_FIND: usize = 64;
/// The maximum exact IDs held by one native room window, independent of history size.
pub const MAX_ROOM_SELECTION: usize = 128;
/// A selected chunk is too large for one atomic actor turn. The client may split only
/// this refusal; a changed selection or failed authority check must remain a failure.
pub const ROOM_VIEW_CHUNK_TOO_LARGE: &str =
    "the selected room chunk exceeds its byte budget; request fewer messages";
/// A room's Sessions changed while a Session answer was read (each answer is read under one
/// revision), or since the revision a continuing cursor names. A selection that carries no
/// revision is read again ([`IpcClient::session_selection`]); a stale cursor starts over.
pub const SESSIONS_CHANGED: &str = "the room's Sessions changed; refresh the listing";
/// A Session page was torn by a fold of the room's Session activity while it was read. A page
/// with a cursor is asked again once (the cursor's interval is what the refusal protects); the
/// newest page, which pins nothing, may be asked again while [`newest_session_page_patience`]
/// holds (#1763): by [`IpcClient::session_page_patient`] for a one-shot reader, or by a client
/// that shares its connection, attempt by attempt, so no wait holds what others need.
/// A page the node ends partway while it still runs, its first row already out, is this refusal
/// too ([`IpcClient::session_page_limited`]).
pub const SESSION_ACTIVITY_CHANGED: &str = "the room's Session activity changed; refresh the page";
/// How long a Session list page is asked again while the room's Sessions move or its saved
/// history refreshes ([`IpcClient::session_selection`]), and how often.
pub const SESSION_PAGE_PATIENCE: std::time::Duration = std::time::Duration::from_secs(10);
/// How often such a page is asked again.
pub const SESSION_PAGE_POLL: std::time::Duration = std::time::Duration::from_millis(50);

/// Whether a newest Session page torn by moving activity, first asked at `began`, is asked again
/// (#1763): the one policy, wherever the asking is done. Never a page with a cursor (`before`).
#[must_use]
pub fn newest_session_page_patience(before: Option<Digest32>, began: std::time::Instant) -> bool {
    before.is_none() && began.elapsed() < SESSION_PAGE_PATIENCE
}

#[path = "ipc_governance.rs"]
mod governance_page;
#[path = "ipc_session_activity.rs"]
mod session_activity;

fn encode_room_view(e: &mut Encoder, view: &crate::node::api::RoomView) {
    use crate::node::api::RoomView;
    match view {
        RoomView::General => {
            e.array(1).uint(0);
        }
        RoomView::All => {
            e.array(1).uint(1);
        }
        RoomView::Tag(tag) => {
            e.array(2).uint(2).text(tag);
        }
    }
}
fn decode_room_view(d: &mut Decoder<'_>) -> Result<crate::node::api::RoomView> {
    use crate::node::api::RoomView;
    match (d.array()?, d.uint()?) {
        (1, 0) => Ok(RoomView::General),
        (1, 1) => Ok(RoomView::All),
        (2, 2) => {
            let tag = d.text()?;
            if !vox_agentcomms::envelope::is_valid_tag(tag) {
                return Err(Error::MalformedIpc("room history tag"));
            }
            Ok(RoomView::Tag(tag.to_owned()))
        }
        _ => Err(Error::MalformedIpc("room history view")),
    }
}

impl Request {
    /// Canonical CBOR body (unframed).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        match self {
            Request::UnreadSummary { channel_id } => {
                e.array(2).uint(T_UNREAD_SUMMARY_REQ).bytes(channel_id);
            }
            Request::MarkReadAt {
                channel_id,
                instance,
                entries,
            } => {
                e.array(4)
                    .uint(T_MARK_READ_AT)
                    .bytes(channel_id)
                    .bytes(instance)
                    .array(entries.len());
                for entry in entries {
                    e.bytes(entry);
                }
            }
            Request::Footers {
                channel_id,
                instance,
                entries,
                limit,
            } => {
                e.array(5)
                    .uint(T_FOOTERS_REQ)
                    .bytes(channel_id)
                    .bytes(instance)
                    .uint(*limit as u64)
                    .array(entries.len());
                for selection in entries {
                    e.array(3)
                        .bytes(&selection.entry)
                        .bytes(selection.read_after.as_ref().map_or(&[][..], |v| &v[..]));
                    encode_optional_u64(&mut e, selection.pulled_after);
                }
            }
            Request::ArrivalHead { channel_id } => {
                e.array(2).uint(T_ARRIVAL_HEAD_REQ).bytes(channel_id);
            }
            Request::ArrivalPage { channel_id, after } => {
                e.array(3).uint(T_ARRIVAL_PAGE_REQ).bytes(channel_id);
                encode_history_cursor(&mut e, *after);
            }
            Request::OperationPage {
                channel_id,
                author,
                op,
                through,
                after,
                revision,
            } => {
                e.array(7)
                    .uint(T_OPERATION_PAGE_REQ)
                    .bytes(channel_id)
                    .bytes(author)
                    .text(op);
                encode_history_cursor(&mut e, *through);
                encode_order_cursor(&mut e, *after);
                encode_optional_u64(&mut e, *revision);
            }
            Request::GovernancePage { channel_id, query } => {
                e.array(3).uint(T_ROOM_PAGE_REQ).bytes(channel_id);
                governance_page::put_query(&mut e, query);
            }
            Request::HistoryDemand {
                channel_id,
                instance,
                action,
            } => {
                // This concrete derived type contains only JSON-representable primitives;
                // to_string has no external writer and cannot reject any of its values.
                #[allow(clippy::expect_used)]
                let json = serde_json::to_string(action).expect("bounded history action");
                e.array(4)
                    .uint(T_HISTORY_DEMAND_REQ)
                    .bytes(channel_id)
                    .bytes(instance)
                    .text(&json);
            }
            Request::RoomViewPage {
                channel_id,
                view,
                instance,
                before,
                limit,
            } => {
                e.array(6).uint(T_ROOM_VIEW_PAGE_REQ).bytes(channel_id);
                encode_room_view(&mut e, view);
                e.bytes(instance.as_ref().map_or(&[][..], |value| &value[..]))
                    .bytes(before.as_ref().map_or(&[][..], |value| &value[..]))
                    .uint(*limit);
            }
            Request::MemberHellos {
                channel_id,
                instance,
                revision,
                before,
            } => {
                e.array(5)
                    .uint(T_MEMBER_HELLOS_REQ)
                    .bytes(channel_id)
                    .bytes(instance.as_ref().map_or(&[][..], |v| &v[..]))
                    .bytes(revision.as_ref().map_or(&[][..], |v| &v[..]));
                encode_order_cursor(&mut e, *before);
            }
            Request::RoomViewFind {
                channel_id,
                view,
                instance,
                entries,
            } => {
                e.array(5).uint(T_ROOM_VIEW_FIND).bytes(channel_id);
                encode_room_view(&mut e, view);
                e.bytes(instance).array(entries.len());
                for entry in entries {
                    e.bytes(entry);
                }
            }
            Request::RoomViewRevision {
                channel_id,
                view,
                instance,
                entries,
            } => {
                e.array(5).uint(T_ROOM_VIEW_REVISION).bytes(channel_id);
                encode_room_view(&mut e, view);
                e.bytes(instance).array(entries.len());
                for entry in entries {
                    e.bytes(entry);
                }
            }
            Request::RoomPage {
                channel_id,
                before,
                limit,
            } => {
                e.array(4)
                    .uint(T_ROOM_PAGE_REQ)
                    .bytes(channel_id)
                    .bytes(before.as_ref().map_or(&[][..], |d| &d[..]))
                    .uint(*limit);
            }
            Request::ThreadPage {
                channel_id,
                root,
                before,
                after,
            } => {
                e.array(5)
                    .uint(T_THREAD_PAGE_REQ)
                    .bytes(channel_id)
                    .bytes(root)
                    .bytes(before.as_ref().map_or(&[][..], |hash| &hash[..]))
                    .bytes(after.as_ref().map_or(&[][..], |hash| &hash[..]));
            }
            Request::Subscribe => {
                e.array(1).uint(T_SUBSCRIBE);
            }
            Request::Ping => {
                e.array(1).uint(T_PING);
            }
            Request::WorkBoard { channel_id, query } => {
                e.array(3)
                    .uint(T_WORK_BOARD_REQ)
                    .bytes(channel_id)
                    .text(query);
            }
            Request::Structured {
                channel_id,
                types,
                ops,
                since,
                resume,
            } => {
                e.array(5 + usize::from(resume.is_some()))
                    .uint(T_STRUCTURED)
                    .bytes(channel_id)
                    .array(types.len());
                for t in types {
                    e.text(t);
                }
                e.array(ops.len());
                for o in ops {
                    e.text(o);
                }
                e.bytes(since.as_ref().map_or(&[][..], |d| &d[..]));
                if let Some(resume) = resume {
                    encode_history_cursor(&mut e, *resume);
                }
            }
            Request::Tagged {
                channel_id,
                tags,
                from,
                since,
                resume,
            } => {
                e.array(6)
                    .uint(T_TAGGED)
                    .bytes(channel_id)
                    .array(tags.len());
                for t in tags {
                    e.text(t);
                }
                e.bytes(from.as_ref().map_or(&[][..], |d| &d[..]));
                e.bytes(since.as_ref().map_or(&[][..], |d| &d[..]));
                encode_optional_u64(&mut e, *resume);
            }
            Request::Thread {
                channel_id,
                root,
                since,
                resume,
            } => {
                e.array(4 + usize::from(resume.is_some()))
                    .uint(T_THREAD)
                    .bytes(channel_id)
                    .bytes(root)
                    .bytes(since.as_ref().map_or(&[][..], |d| &d[..]));
                if let Some(resume) = resume {
                    encode_history_cursor(&mut e, *resume);
                }
            }
            Request::ThreadSummary {
                channel_id,
                root,
                after_author,
            } => {
                e.array(4)
                    .uint(T_THREAD_SUMMARY_REQ)
                    .bytes(channel_id)
                    .bytes(root)
                    .bytes(after_author.as_ref().map_or(&[][..], |d| &d[..]));
            }
            Request::Count { channel_id, since } => {
                e.array(3)
                    .uint(T_COUNT_REQ)
                    .bytes(channel_id)
                    .bytes(since.as_ref().map_or(&[][..], |d| &d[..]));
            }
            Request::RoomDisplayRevision { channel_id } => {
                e.array(2)
                    .uint(T_ROOM_DISPLAY_REVISION_REQ)
                    .bytes(channel_id);
            }
            Request::RoomReadRevision { channel_id } => {
                e.array(2).uint(T_ROOM_READ_REVISION_REQ).bytes(channel_id);
            }
            Request::EntryPrefix { channel_id, prefix } => {
                e.array(3)
                    .uint(T_ENTRY_PREFIX_REQ)
                    .bytes(channel_id)
                    .text(prefix);
            }
            Request::Unread { channel_id } => {
                e.array(2).uint(T_UNREAD_REQ).bytes(channel_id);
            }
            Request::Find {
                channel_id,
                entries,
            } => {
                e.array(3)
                    .uint(T_FIND)
                    .bytes(channel_id)
                    .array(entries.len());
                for h in entries {
                    e.bytes(h);
                }
            }
            Request::Post {
                channel_id,
                text,
                card,
            } => {
                e.array(4)
                    .uint(T_POST)
                    .bytes(channel_id)
                    .text(text)
                    .uint(u64::from(*card));
            }
            Request::PostAt {
                channel_id,
                instance,
                text,
                card,
            } => {
                e.array(5)
                    .uint(T_POST_AT)
                    .bytes(channel_id)
                    .bytes(instance)
                    .text(text)
                    .uint(u64::from(*card));
            }
            Request::MarkRead {
                channel_id,
                entries,
            } => {
                e.array(3)
                    .uint(T_MARK_READ)
                    .bytes(channel_id)
                    .array(entries.len());
                for h in entries {
                    e.bytes(h);
                }
            }
            Request::Agree {
                channel_id,
                entry,
                types,
            } => {
                e.array(4)
                    .uint(T_AGREE)
                    .bytes(channel_id)
                    .bytes(entry)
                    .array(types.len());
                for t in types {
                    e.text(t);
                }
            }
            Request::Read {
                channel_id,
                since,
                after,
                limit,
            } => {
                e.array(5)
                    .uint(T_READ)
                    .bytes(channel_id)
                    // An absent cursor is the empty byte string, so the arity is
                    // fixed — ADR-008's canonical encoding has no optionals.
                    .bytes(since.as_ref().map_or(&[][..], |d| &d[..]))
                    .bytes(after.as_ref().map_or(&[][..], |d| &d[..]))
                    .uint(*limit);
            }
            Request::Roster { channel_id } => {
                e.array(2).uint(T_ROSTER).bytes(channel_id);
            }
            Request::MemberObservation { channel_id } => {
                e.array(2).uint(T_MEMBER_OBSERVATION_REQ).bytes(channel_id);
            }
            Request::KeyWaits { channel_id } => {
                e.array(2).uint(T_KEY_WAITS_REQ).bytes(channel_id);
            }
            Request::MemberConsents { channel_id } => {
                e.array(2).uint(T_CONSENTS_REQ).bytes(channel_id);
            }
            Request::Order {
                channel_id,
                after,
                revision,
            } => {
                e.array(4).uint(T_ORDER).bytes(channel_id);
                encode_order_cursor(&mut e, *after);
                encode_optional_u64(&mut e, *revision);
            }
            Request::Services {
                channel_id,
                after,
                revision,
            } => {
                e.array(4).uint(T_SERVICES_REQ).bytes(channel_id);
                governance_page::put_pair(&mut e, *after);
                encode_optional_u64(&mut e, *revision);
            }
            Request::Share {
                channel_id,
                path,
                envelope,
                count,
                for_secs,
            } => {
                e.array(6)
                    .uint(T_SHARE)
                    .bytes(channel_id)
                    .text(path)
                    .text(envelope)
                    .uint(*count)
                    .uint(*for_secs);
            }
            Request::ShareStop {
                channel_id,
                selector,
            } => {
                e.array(3)
                    .uint(T_SHARE_STOP)
                    .bytes(channel_id)
                    .text(selector);
            }
            Request::Sessions { channel_id } => {
                e.array(2).uint(T_SESSIONS_REQ).bytes(channel_id);
            }
            Request::SessionsOpenPage { channel_id, after } => {
                e.array(3).uint(T_SESSIONS_OPEN_REQ).bytes(channel_id);
                e.bytes(after.as_ref().map_or(&[][..], |hash| &hash[..]));
            }
            Request::SessionJoin { channel_id, node } => {
                e.array(3)
                    .uint(T_SESSION_JOIN)
                    .bytes(channel_id)
                    .bytes(node);
            }
            Request::SessionsPending { channel_id, after } => {
                e.array(3).uint(T_SESSIONS_PENDING_REQ).bytes(channel_id);
                put_pending_cursor(&mut e, *after);
            }
            Request::SessionsWaiting { channel_id } => {
                e.array(2).uint(T_SESSIONS_WAITING_REQ).bytes(channel_id);
            }
            Request::SessionSelectionRevision { channel_id } => {
                e.array(2)
                    .uint(T_SESSION_SELECTION_REVISION_REQ)
                    .bytes(channel_id);
            }
            Request::SessionLookup {
                channel_id,
                node,
                id,
            } => {
                e.array(4)
                    .uint(T_SESSION_LOOKUP)
                    .bytes(channel_id)
                    .bytes(node)
                    .text(id);
            }
            Request::SessionSelectExact {
                channel_id,
                node,
                id,
            } => {
                e.array(4)
                    .uint(T_SESSION_SELECT_EXACT)
                    .bytes(channel_id)
                    .bytes(node.as_ref().map_or(&[][..], |node| &node[..]))
                    .text(id);
            }
            Request::SessionLifecycle {
                channel_id,
                before,
                not_before,
            } => {
                e.array(4).uint(T_SESSION_LIFECYCLE_REQ).bytes(channel_id);
                e.array(usize::from(before.is_some()));
                if let Some(cursor) = before {
                    put_lifecycle_cursor(&mut e, cursor);
                }
                e.array(usize::from(not_before.is_some()));
                if let Some(lower) = not_before {
                    e.uint(*lower);
                }
            }
            Request::SessionsPage { channel_id, after } => {
                e.array(3)
                    .uint(T_SESSIONS_PAGE_REQ)
                    .bytes(channel_id)
                    .bytes(after.as_ref().map_or(&[][..], |d| &d[..]));
            }
            Request::Decisions { limit } => {
                e.array(2).uint(T_DECISIONS_REQ).uint(*limit);
            }
            Request::IndividualTrustEligibility { member } => {
                e.array(2).uint(T_INDIVIDUAL_TRUST_REQ).bytes(member);
            }
            Request::Offers => {
                e.array(1).uint(T_OFFERS_REQ);
            }
            Request::DismissOffer { member } => {
                e.array(2).uint(T_DISMISS_OFFER).bytes(member);
            }
            Request::ShareList { channel_id } => {
                e.array(2).uint(T_SHARE_LIST).bytes(channel_id);
            }
            Request::EndedRooms => {
                e.array(1).uint(T_ENDED_ROOMS_REQ);
            }
            Request::OmpMedia {
                channel_id,
                node,
                session_id,
                opening,
                entry,
                instance,
                cursor,
            } => {
                e.array(8)
                    .uint(T_OMP_MEDIA_REQ)
                    .bytes(channel_id)
                    .bytes(node)
                    .text(session_id)
                    .bytes(opening)
                    .bytes(entry)
                    .bytes(instance)
                    .text(cursor.as_deref().unwrap_or(""));
            }
            Request::AppendSession {
                channel_id,
                session_id,
                body,
            } => {
                e.array(4)
                    .uint(T_SESSION_APPEND)
                    .bytes(channel_id)
                    .text(session_id)
                    .text(body);
            }
            Request::SessionEntries { channel_id } => {
                e.array(2).uint(T_SESSION_ENTRIES).bytes(channel_id);
            }
            Request::SessionPage {
                channel_id,
                which,
                before,
                limit,
            }
            | Request::SessionPageWithGap {
                channel_id,
                which,
                before,
                limit,
            } => {
                use crate::node::drive::SessionFilter;
                let (kind, id) = match which {
                    SessionFilter::All => (0, ""),
                    SessionFilter::Session(id) => (1, id.as_str()),
                    SessionFilter::FilesOut => (2, ""),
                    SessionFilter::SessionRaw(id) => (5, id.as_str()),
                    SessionFilter::Pending(id) => (3, id.as_str()),
                    SessionFilter::Request { session_id, .. } => (4, session_id.as_str()),
                    SessionFilter::Entries { session_id, .. } => (6, session_id.as_str()),
                };
                let fields = match kind {
                    4 => 6,
                    6 => 8,
                    _ => 5,
                };
                e.array(fields + usize::from(*limit != 0))
                    .uint(if matches!(self, Request::SessionPageWithGap { .. }) {
                        T_SESSION_PAGE_GAP_REQ
                    } else {
                        T_SESSION_PAGE_REQ
                    })
                    .bytes(channel_id)
                    .bytes(before.as_ref().map_or(&[][..], |d| &d[..]))
                    .uint(kind)
                    .text(id);
                if let SessionFilter::Request { reference, .. } = which {
                    e.text(reference);
                }
                if let SessionFilter::Entries {
                    node,
                    entries,
                    instance,
                    ..
                } = which
                {
                    e.bytes(node).bytes(instance).array(entries.len());
                    for hash in entries {
                        e.bytes(hash);
                    }
                }
                if *limit != 0 {
                    e.uint(*limit);
                }
            }
            Request::Pull { channel_id, entry } => {
                e.array(3).uint(T_PULL).bytes(channel_id).bytes(entry);
            }
            Request::PullStates { channel_id } => {
                e.array(2).uint(T_PULL_STATES_REQ).bytes(channel_id);
            }
            Request::PullStatesFor {
                channel_id,
                entries,
            } => {
                e.array(3)
                    .uint(T_PULL_STATES_FOR)
                    .bytes(channel_id)
                    .array(entries.len());
                for entry in entries {
                    e.bytes(entry);
                }
            }
            Request::SessionShare {
                channel_id,
                path,
                envelope,
                to,
            } => {
                e.array(5)
                    .uint(T_SESSION_SHARE)
                    .bytes(channel_id)
                    .text(path)
                    .text(envelope)
                    .array(2);
                match to {
                    SessionTo::Session(id) => e.uint(0).text(id),
                    SessionTo::Node(n) => e.uint(1).bytes(n),
                };
            }
            Request::Rooms { after } => {
                e.array(2)
                    .uint(T_ROOMS_REQ)
                    .bytes(after.as_ref().map_or(&[][..], |d| &d[..]));
            }
            Request::AddService {
                channel_id,
                service_tag,
                local,
                persist,
            } => {
                e.array(5)
                    .uint(T_ADD_SERVICE)
                    .bytes(channel_id)
                    .text(service_tag)
                    .text(local)
                    .uint(u64::from(*persist));
            }
            Request::RemoveService {
                channel_id,
                service_tag,
            } => {
                e.array(3)
                    .uint(T_REMOVE_SERVICE)
                    .bytes(channel_id)
                    .text(service_tag);
            }
            Request::Forward {
                channel_id,
                host,
                service_tag,
                local,
            } => {
                e.array(5)
                    .uint(T_FORWARD)
                    .bytes(channel_id)
                    .bytes(host)
                    .text(service_tag)
                    .text(local);
            }
            Request::StopForward { local } => {
                e.array(2).uint(T_STOP_FORWARD).text(local);
            }
            Request::Join { link, passphrase } => {
                e.array(3).uint(T_JOIN).text(link).text(passphrase);
            }
            Request::CheckRoomPassphrase {
                channel_id,
                passphrase,
            } => {
                e.array(3)
                    .uint(T_CHECK_ROOM_PASSPHRASE)
                    .bytes(channel_id)
                    .text(passphrase);
            }
            Request::Create {
                name,
                passphrase,
                anchors,
            } => {
                e.array(4)
                    .uint(T_CREATE)
                    .text(name)
                    .text(passphrase)
                    .bytes(&anchors.to_bytes());
            }
            Request::LinkPreview { anchors } => {
                e.array(2)
                    .uint(T_LINK_PREVIEW_REQ)
                    .bytes(&anchors.to_bytes());
            }
            Request::RoomAnchors { channel_id } => {
                e.array(2).uint(T_ROOM_ANCHORS_READ).bytes(channel_id);
            }
            Request::ChangeRoomAnchors {
                channel_id,
                add,
                remove,
            } => {
                e.array(4)
                    .uint(T_ROOM_ANCHORS)
                    .bytes(channel_id)
                    .bytes(&add.to_bytes())
                    .bytes(remove.as_ref().map_or(&[][..], |id| &id[..]));
            }
            Request::RenameRoom { channel_id, name } => {
                e.array(3).uint(T_RENAME_ROOM).bytes(channel_id).text(name);
            }
            Request::RemoveRoomMember { channel_id, member } => {
                e.array(3)
                    .uint(T_REMOVE_ROOM_MEMBER)
                    .bytes(channel_id)
                    .bytes(member);
            }
            Request::ReadmitRoomMember { channel_id, member } => {
                e.array(3)
                    .uint(T_READMIT_ROOM_MEMBER)
                    .bytes(channel_id)
                    .bytes(member);
            }
            Request::Invite { channel_id } => {
                e.array(2).uint(T_INVITE).bytes(channel_id);
            }
            Request::OpenRoom {
                channel_id,
                passphrase,
            } => {
                e.array(3)
                    .uint(T_OPEN_ROOM)
                    .bytes(channel_id)
                    .text(passphrase);
            }
            Request::CloseRoom { channel_id } => {
                e.array(2).uint(T_CLOSE_ROOM).bytes(channel_id);
            }
            Request::Leave { channel_id } => {
                e.array(2).uint(T_LEAVE).bytes(channel_id);
            }
            Request::SetAdmin {
                channel_id,
                member,
                admin,
            } => {
                e.array(4)
                    .uint(T_SET_ADMIN)
                    .bytes(channel_id)
                    .bytes(member)
                    .uint(u64::from(*admin));
            }
            Request::Admins { channel_id } => {
                e.array(2).uint(T_ADMINS).bytes(channel_id);
            }
            Request::End { channel_id } => {
                e.array(2).uint(T_END).bytes(channel_id);
            }
            Request::IdleEnd {
                channel_id,
                idle_secs,
            } => {
                e.array(3)
                    .uint(T_IDLE_END)
                    .bytes(channel_id)
                    .uint(*idle_secs);
            }
            Request::Trust {
                target,
                petname,
                identity_passphrase,
                drive,
            } => {
                e.array(5)
                    .uint(T_TRUST)
                    .bytes(target)
                    .text(petname)
                    .text(identity_passphrase)
                    .uint(u64::from(*drive));
            }
            Request::SetCapability {
                target,
                drive,
                identity_passphrase,
            } => {
                e.array(4)
                    .uint(T_SET_CAPABILITY)
                    .bytes(target)
                    .uint(u64::from(*drive))
                    .text(identity_passphrase);
            }
            Request::Rename {
                target,
                petname,
                identity_passphrase,
            } => {
                e.array(4)
                    .uint(T_RENAME)
                    .bytes(target)
                    .text(petname)
                    .text(identity_passphrase);
            }
            Request::SetRetention { channel_id, ttl } => {
                e.array(3).uint(T_RETENTION).bytes(channel_id).uint(*ttl);
            }
            Request::SetStepRetention {
                channel_id,
                seconds,
            } => {
                e.array(3)
                    .uint(T_STEP_RETENTION)
                    .bytes(channel_id)
                    .uint(*seconds);
            }
            Request::Untrust {
                target,
                identity_passphrase,
            } => {
                e.array(3)
                    .uint(T_UNTRUST)
                    .bytes(target)
                    .text(identity_passphrase);
            }
            Request::Presentation { target } => {
                e.array(2).uint(T_PRESENTATION).bytes(target);
            }
            Request::Presentations { after } => {
                e.array(2)
                    .uint(T_PRESENTATIONS)
                    .bytes(after.as_ref().map_or(&[][..], |d| &d[..]));
            }
            Request::PeerSoftware { after } => {
                e.array(2)
                    .uint(T_PEER_SOFTWARE_REQ)
                    .bytes(after.as_ref().map_or(&[][..], |d| &d[..]));
            }
            Request::TrustList {
                identity_passphrase,
                after,
                wait,
            } => {
                e.array(4)
                    .uint(T_TRUST_LIST)
                    .text(identity_passphrase)
                    .bytes(after.as_ref().map_or(&[][..], |d| &d[..]))
                    .uint(u64::from(*wait));
            }
        }
        e.finish()
    }

    /// Parse one request body.
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(b);
        let n = d.array().map_err(|_| Error::MalformedIpc("ipc request"))?;
        let tag = d
            .uint()
            .map_err(|_| Error::MalformedIpc("ipc request tag"))?;
        match (tag, n) {
            (T_UNREAD_SUMMARY_REQ, 2) => {
                let channel_id = digest(&mut d)?;
                d.finish()?;
                Ok(Request::UnreadSummary { channel_id })
            }
            (T_MARK_READ_AT, 4) => {
                let channel_id = digest(&mut d)?;
                let instance = d
                    .bytes()?
                    .try_into()
                    .map_err(|_| Error::MalformedIpc("read mark instance"))?;
                let n = d.array()?;
                if n > crate::node::content::MAX_READ_HASHES {
                    return Err(Error::MalformedIpc("ipc too many entries"));
                }
                let mut entries = Vec::with_capacity(n);
                for _ in 0..n {
                    entries.push(digest(&mut d)?);
                }
                d.finish()?;
                Ok(Request::MarkReadAt {
                    channel_id,
                    instance,
                    entries,
                })
            }
            (T_FOOTERS_REQ, 5) => {
                let channel_id = digest(&mut d)?;
                let instance = d
                    .bytes()?
                    .try_into()
                    .map_err(|_| Error::MalformedIpc("footer instance"))?;
                let limit =
                    usize::try_from(d.uint()?).map_err(|_| Error::MalformedIpc("footer limit"))?;
                let n = d.array()?;
                if n > 128 || limit == 0 || limit > if n == 1 { 64 } else { 8 } {
                    return Err(Error::MalformedIpc("footer bounds"));
                }
                let mut entries = Vec::with_capacity(n);
                for _ in 0..n {
                    if d.array()? != 3 {
                        return Err(Error::MalformedIpc("footer selection"));
                    }
                    entries.push(crate::node::api::FooterSelection {
                        entry: digest(&mut d)?,
                        read_after: optional_digest(&mut d)?,
                        pulled_after: optional_u64(&mut d)?,
                    });
                }
                d.finish()?;
                Ok(Request::Footers {
                    channel_id,
                    instance,
                    entries,
                    limit,
                })
            }
            (T_ARRIVAL_HEAD_REQ, 2) => {
                let channel_id = digest(&mut d)?;
                d.finish()?;
                Ok(Request::ArrivalHead { channel_id })
            }
            (T_ARRIVAL_PAGE_REQ, 3) => {
                let channel_id = digest(&mut d)?;
                let after = history_cursor(&mut d)?;
                d.finish()?;
                Ok(Request::ArrivalPage { channel_id, after })
            }
            (T_OPERATION_PAGE_REQ, 7) => {
                let channel_id = digest(&mut d)?;
                let author = digest(&mut d)?;
                let op = text(&mut d, "operation id")?;
                let through = history_cursor(&mut d)?;
                let after = order_cursor(&mut d)?;
                let revision = optional_u64(&mut d)?;
                d.finish()?;
                Ok(Request::OperationPage {
                    channel_id,
                    author,
                    op,
                    through,
                    after,
                    revision,
                })
            }
            (T_SUBSCRIBE, 1) => {
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::Subscribe)
            }
            (T_PING, 1) => {
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::Ping)
            }
            (T_POST, 4) => {
                let channel_id = digest(&mut d)?;
                let text = d
                    .text()
                    .map_err(|_| Error::MalformedIpc("ipc post text"))?
                    .to_owned();
                let card = d.uint().map_err(|_| Error::MalformedIpc("ipc post card"))? != 0;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::Post {
                    channel_id,
                    text,
                    card,
                })
            }
            (T_POST_AT, 5) => {
                let channel_id = digest(&mut d)?;
                let instance = d
                    .bytes()?
                    .try_into()
                    .map_err(|_| Error::MalformedIpc("ipc post room instance"))?;
                let text = d.text()?.to_owned();
                let card = d.uint()? != 0;
                d.finish()?;
                Ok(Request::PostAt {
                    channel_id,
                    instance,
                    text,
                    card,
                })
            }
            (T_READ, 5) => {
                let channel_id = digest(&mut d)?;
                let mut hash = |what: &'static str| -> Result<Option<Digest32>> {
                    let b = d.bytes().map_err(|_| Error::MalformedIpc(what))?;
                    if b.is_empty() {
                        return Ok(None);
                    }
                    Digest32::try_from(b)
                        .map(Some)
                        .map_err(|_| Error::MalformedIpc(what))
                };
                let since = hash("ipc cursor")?;
                let after = hash("ipc page mark")?;
                let limit = d.uint().map_err(|_| Error::MalformedIpc("ipc limit"))?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::Read {
                    channel_id,
                    since,
                    after,
                    limit,
                })
            }
            (T_MEMBER_HELLOS_REQ, 5) => {
                let channel_id = digest(&mut d)?;
                let raw = d.bytes()?;
                let instance = if raw.is_empty() {
                    None
                } else {
                    Some(
                        raw.try_into()
                            .map_err(|_| Error::MalformedIpc("member metadata instance"))?,
                    )
                };
                let revision = optional_digest(&mut d)?;
                let before = order_cursor(&mut d)?;
                d.finish()?;
                Ok(Request::MemberHellos {
                    channel_id,
                    instance,
                    revision,
                    before,
                })
            }
            (T_HISTORY_DEMAND_REQ, 4) => {
                let channel_id = digest(&mut d)?;
                let instance = d
                    .bytes()?
                    .try_into()
                    .map_err(|_| Error::MalformedIpc("history demand instance"))?;
                let text = d.text()?;
                if text.len() > 1024 {
                    return Err(Error::MalformedIpc("history demand action bound"));
                }
                let action = serde_json::from_str(text)
                    .map_err(|_| Error::MalformedIpc("history demand action"))?;
                d.finish()?;
                Ok(Request::HistoryDemand {
                    channel_id,
                    instance,
                    action,
                })
            }
            (T_ROOM_VIEW_PAGE_REQ, 6) => {
                let channel_id = digest(&mut d)?;
                let view = decode_room_view(&mut d)?;
                let bytes = d.bytes()?;
                let instance = if bytes.is_empty() {
                    None
                } else {
                    Some(
                        bytes
                            .try_into()
                            .map_err(|_| Error::MalformedIpc("room view instance"))?,
                    )
                };
                let before = optional_digest(&mut d)?;
                let limit = d.uint()?;
                d.finish()?;
                Ok(Request::RoomViewPage {
                    channel_id,
                    view,
                    instance,
                    before,
                    limit,
                })
            }
            (T_ROOM_VIEW_FIND | T_ROOM_VIEW_REVISION, 5) => {
                let channel_id = digest(&mut d)?;
                let view = decode_room_view(&mut d)?;
                let instance = d
                    .bytes()?
                    .try_into()
                    .map_err(|_| Error::MalformedIpc("room view instance"))?;
                let count = d.array()?;
                if count
                    > if tag == T_ROOM_VIEW_FIND {
                        MAX_FIND
                    } else {
                        MAX_ROOM_SELECTION
                    }
                {
                    return Err(Error::MalformedIpc("ipc too many entries"));
                }
                let mut entries = Vec::with_capacity(count);
                for _ in 0..count {
                    entries.push(digest(&mut d)?);
                }
                d.finish()?;
                Ok(if tag == T_ROOM_VIEW_FIND {
                    Request::RoomViewFind {
                        channel_id,
                        view,
                        instance,
                        entries,
                    }
                } else {
                    Request::RoomViewRevision {
                        channel_id,
                        view,
                        instance,
                        entries,
                    }
                })
            }
            (T_ROOM_PAGE_REQ, 3) => {
                let channel_id = digest(&mut d)?;
                let query = governance_page::query(&mut d)?;
                d.finish()?;
                Ok(Request::GovernancePage { channel_id, query })
            }
            (T_ROOM_PAGE_REQ, 4) => {
                let channel_id = digest(&mut d)?;
                let before = optional_digest(&mut d)?;
                let limit = d
                    .uint()
                    .map_err(|_| Error::MalformedIpc("ipc room page limit"))?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc room page trailing"))?;
                Ok(Request::RoomPage {
                    channel_id,
                    before,
                    limit,
                })
            }
            (T_ROSTER, 2) => {
                let channel_id = digest(&mut d)?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::Roster { channel_id })
            }
            (T_MEMBER_OBSERVATION_REQ, 2) => {
                let channel_id = digest(&mut d)?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::MemberObservation { channel_id })
            }
            (T_KEY_WAITS_REQ, 2) => {
                let channel_id = digest(&mut d)?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::KeyWaits { channel_id })
            }
            (T_CONSENTS_REQ, 2) => {
                let channel_id = digest(&mut d)?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::MemberConsents { channel_id })
            }
            (T_ORDER, 4) => {
                let channel_id = digest(&mut d)?;
                let after = order_cursor(&mut d)?;
                let revision = optional_u64(&mut d)?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::Order {
                    channel_id,
                    after,
                    revision,
                })
            }
            (T_SERVICES_REQ, 4) => {
                let channel_id = digest(&mut d)?;
                let after = governance_page::pair(&mut d)?;
                let revision = optional_u64(&mut d)?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::Services {
                    channel_id,
                    after,
                    revision,
                })
            }
            // The unpaged form (no `after`), as any release before #189 sends it: read as the first
            // page. Refused, a worker on an older release died at its first room lookup with
            // "ipc request unknown tag" and never reached the version check that exists to refuse it
            // by name (ADR-021 M21.1, work_version_proof).
            (T_ROOMS_REQ, 1) => {
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::Rooms { after: None })
            }
            (T_ROOMS_REQ, 2) => {
                let after = optional_digest(&mut d)?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::Rooms { after })
            }
            (T_WORK_BOARD_REQ, 3) => {
                let channel_id = digest(&mut d)?;
                let query = text(&mut d, "work board query")?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("work board trailing"))?;
                Ok(Request::WorkBoard { channel_id, query })
            }
            (T_STRUCTURED, arity @ (5 | 6)) => {
                let channel_id = digest(&mut d)?;
                let n = d.array().map_err(|_| Error::MalformedIpc("ipc types"))?;
                if n > MAX_FIND {
                    return Err(Error::MalformedIpc("ipc too many types"));
                }
                let mut types = Vec::with_capacity(n);
                for _ in 0..n {
                    types.push(text(&mut d, "ipc type")?);
                }
                let m = d.array().map_err(|_| Error::MalformedIpc("ipc ops"))?;
                if n + m > MAX_FIND {
                    return Err(Error::MalformedIpc("ipc too many operation ids"));
                }
                let mut ops = Vec::with_capacity(m);
                for _ in 0..m {
                    ops.push(text(&mut d, "ipc op")?);
                }
                let since = optional_digest(&mut d)?;
                let resume = (arity == 6).then(|| history_cursor(&mut d)).transpose()?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::Structured {
                    channel_id,
                    types,
                    ops,
                    since,
                    resume,
                })
            }
            (T_TAGGED, 6) => {
                let channel_id = digest(&mut d)?;
                let n = d.array().map_err(|_| Error::MalformedIpc("ipc tags"))?;
                if n == 0 || n > vox_agentcomms::envelope::MAX_TAGS {
                    return Err(Error::MalformedIpc("ipc tags: one to eight"));
                }
                let mut tags = Vec::with_capacity(n);
                for _ in 0..n {
                    tags.push(text(&mut d, "ipc tag")?);
                }
                let from = optional_digest(&mut d)?;
                let since = optional_digest(&mut d)?;
                let resume = optional_u64(&mut d)?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::Tagged {
                    channel_id,
                    tags,
                    from,
                    since,
                    resume,
                })
            }
            (T_THREAD, arity @ (4 | 5)) => {
                let channel_id = digest(&mut d)?;
                let root = digest(&mut d)?;
                let since = optional_digest(&mut d)?;
                let resume = (arity == 5).then(|| history_cursor(&mut d)).transpose()?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::Thread {
                    channel_id,
                    root,
                    since,
                    resume,
                })
            }
            (T_THREAD_SUMMARY_REQ, 4) => {
                let channel_id = digest(&mut d)?;
                let root = digest(&mut d)?;
                let after_author = optional_digest(&mut d)?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::ThreadSummary {
                    channel_id,
                    root,
                    after_author,
                })
            }
            (T_COUNT_REQ, 3) => {
                let channel_id = digest(&mut d)?;
                let since = optional_digest(&mut d)?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::Count { channel_id, since })
            }
            (T_ROOM_DISPLAY_REVISION_REQ, 2) => {
                let channel_id = digest(&mut d)?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::RoomDisplayRevision { channel_id })
            }
            (T_ROOM_READ_REVISION_REQ, 2) => {
                let channel_id = digest(&mut d)?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::RoomReadRevision { channel_id })
            }
            (T_ENTRY_PREFIX_REQ, 3) => {
                let channel_id = digest(&mut d)?;
                let prefix = d.text()?.to_owned();
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::EntryPrefix { channel_id, prefix })
            }
            (T_UNREAD_REQ, 2) => {
                let channel_id = digest(&mut d)?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::Unread { channel_id })
            }
            (T_AGREE, 4) => {
                let channel_id = digest(&mut d)?;
                let entry = digest(&mut d)?;
                let n = d.array().map_err(|_| Error::MalformedIpc("ipc types"))?;
                if n > crate::node::agreestream::MAX_TYPES {
                    return Err(Error::MalformedIpc("ipc too many types"));
                }
                let mut types = Vec::with_capacity(n);
                for _ in 0..n {
                    types.push(text(&mut d, "ipc type")?);
                }
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::Agree {
                    channel_id,
                    entry,
                    types,
                })
            }
            (T_MARK_READ, 3) => {
                let channel_id = digest(&mut d)?;
                let n = d.array().map_err(|_| Error::MalformedIpc("ipc entries"))?;
                if n > crate::node::content::MAX_READ_HASHES {
                    return Err(Error::MalformedIpc("ipc too many entries"));
                }
                let mut entries = Vec::with_capacity(n);
                for _ in 0..n {
                    entries.push(digest(&mut d)?);
                }
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::MarkRead {
                    channel_id,
                    entries,
                })
            }
            (T_FIND, 3) => {
                let channel_id = digest(&mut d)?;
                let n = d.array().map_err(|_| Error::MalformedIpc("ipc entries"))?;
                if n > MAX_FIND {
                    return Err(Error::MalformedIpc("ipc too many entries"));
                }
                let mut entries = Vec::with_capacity(n);
                for _ in 0..n {
                    entries.push(digest(&mut d)?);
                }
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::Find {
                    channel_id,
                    entries,
                })
            }
            (T_TRUST, 5) => {
                let target = digest(&mut d)?;
                let petname = text(&mut d, "ipc petname")?;
                let identity_passphrase = secret_text(&mut d, "ipc identity passphrase")?;
                let drive = flag(&mut d, "ipc drive")?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::Trust {
                    target,
                    petname,
                    identity_passphrase,
                    drive,
                })
            }
            // A trust request that still carries a history choice is refused, not read without
            // it: older history is no longer released.
            (T_TRUST, 6) => Err(Error::MalformedIpc(
                "a trust request no longer takes a history choice: a member reads from its \
                 trust point on",
            )),
            (T_SET_CAPABILITY, 4) => {
                let target = digest(&mut d)?;
                let drive = flag(&mut d, "ipc drive")?;
                let identity_passphrase = secret_text(&mut d, "ipc identity passphrase")?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::SetCapability {
                    target,
                    drive,
                    identity_passphrase,
                })
            }
            (T_RENAME, 4) => {
                let target = digest(&mut d)?;
                let petname = text(&mut d, "ipc petname")?;
                let identity_passphrase = secret_text(&mut d, "ipc identity passphrase")?;
                d.finish()
                    .map_err(|_| Error::MalformedBundle("ipc request trailing"))?;
                Ok(Request::Rename {
                    target,
                    petname,
                    identity_passphrase,
                })
            }
            (T_LINK_PREVIEW_REQ, 2) => {
                let anchors = crate::nat::bootstrap::BootstrapSet::from_bytes(d.bytes()?)?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::LinkPreview { anchors })
            }
            (T_ROOM_ANCHORS_READ, 2) => {
                let channel_id = digest(&mut d)?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::RoomAnchors { channel_id })
            }
            (T_ROOM_ANCHORS, 4) => {
                let channel_id = digest(&mut d)?;
                let add = crate::nat::bootstrap::BootstrapSet::from_bytes(d.bytes()?)?;
                let remove = optional_digest(&mut d)?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::ChangeRoomAnchors {
                    channel_id,
                    add,
                    remove,
                })
            }
            (T_RENAME_ROOM, 3) => {
                let channel_id = digest(&mut d)?;
                let name = text(&mut d, "ipc room name")?;
                d.finish()
                    .map_err(|_| Error::MalformedBundle("ipc request trailing"))?;
                Ok(Request::RenameRoom { channel_id, name })
            }
            (T_REMOVE_ROOM_MEMBER | T_READMIT_ROOM_MEMBER, 3) => {
                let channel_id = digest(&mut d)?;
                let member = digest(&mut d)?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                if tag == T_REMOVE_ROOM_MEMBER {
                    Ok(Request::RemoveRoomMember { channel_id, member })
                } else {
                    Ok(Request::ReadmitRoomMember { channel_id, member })
                }
            }
            (T_STEP_RETENTION, 3) => {
                let channel_id = digest(&mut d)?;
                let seconds = d
                    .uint()
                    .map_err(|_| Error::MalformedIpc("ipc step retention"))?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::SetStepRetention {
                    channel_id,
                    seconds,
                })
            }
            (T_RETENTION, 3) => {
                let channel_id = digest(&mut d)?;
                let ttl = d.uint().map_err(|_| Error::MalformedBundle("ipc ttl"))?;
                d.finish()
                    .map_err(|_| Error::MalformedBundle("ipc request trailing"))?;
                Ok(Request::SetRetention { channel_id, ttl })
            }
            (T_UNTRUST, 3) => {
                let target = digest(&mut d)?;
                let identity_passphrase = secret_text(&mut d, "ipc identity passphrase")?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::Untrust {
                    target,
                    identity_passphrase,
                })
            }
            (T_PRESENTATION, 2) => {
                let target = digest(&mut d)?;
                d.finish()?;
                Ok(Request::Presentation { target })
            }
            (T_PRESENTATIONS, 2) => {
                let after = optional_digest(&mut d)?;
                d.finish()?;
                Ok(Request::Presentations { after })
            }
            (T_PEER_SOFTWARE_REQ, 2) => {
                let after = optional_digest(&mut d)?;
                d.finish()?;
                Ok(Request::PeerSoftware { after })
            }
            // The unpaged form, as for `Rooms` above.
            (T_TRUST_LIST, 2) => {
                let identity_passphrase = secret_text(&mut d, "ipc identity passphrase")?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::TrustList {
                    identity_passphrase,
                    after: None,
                    wait: false,
                })
            }
            (T_TRUST_LIST, 3 | 4) => {
                let identity_passphrase = secret_text(&mut d, "ipc identity passphrase")?;
                let after = optional_digest(&mut d)?;
                let wait = n == 4 && flag(&mut d, "ipc trust list wait")?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::TrustList {
                    identity_passphrase,
                    after,
                    wait,
                })
            }
            (T_SHARE, 6) => {
                let channel_id = digest(&mut d)?;
                let path = text(&mut d, "ipc share path")?;
                let envelope = text(&mut d, "ipc share envelope")?;
                let count = d
                    .uint()
                    .map_err(|_| Error::MalformedIpc("ipc share count"))?;
                let for_secs = d.uint().map_err(|_| Error::MalformedIpc("ipc share for"))?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::Share {
                    channel_id,
                    path,
                    envelope,
                    count,
                    for_secs,
                })
            }
            (T_SHARE_STOP, 3) => {
                let channel_id = digest(&mut d)?;
                let selector = text(&mut d, "ipc share selector")?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::ShareStop {
                    channel_id,
                    selector,
                })
            }
            (T_SHARE_LIST, 2) => {
                let channel_id = digest(&mut d)?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::ShareList { channel_id })
            }
            (T_ENDED_ROOMS_REQ, 1) => {
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::EndedRooms)
            }
            (T_SESSION_APPEND, 4) => {
                let channel_id = digest(&mut d)?;
                let session_id = text(&mut d, "ipc session id")?;
                let body = text(&mut d, "ipc session entry")?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::AppendSession {
                    channel_id,
                    session_id,
                    body,
                })
            }
            (T_SESSION_SHARE, 5) => {
                let channel_id = digest(&mut d)?;
                let path = text(&mut d, "ipc share path")?;
                let envelope = text(&mut d, "ipc share envelope")?;
                if d.array()
                    .map_err(|_| Error::MalformedIpc("ipc session share to"))?
                    != 2
                {
                    return Err(Error::MalformedIpc("ipc session share to arity"));
                }
                let to = match d
                    .uint()
                    .map_err(|_| Error::MalformedIpc("ipc session share way"))?
                {
                    0 => SessionTo::Session(text(&mut d, "ipc session id")?),
                    1 => SessionTo::Node(digest(&mut d)?),
                    _ => return Err(Error::MalformedIpc("ipc session share way")),
                };
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::SessionShare {
                    channel_id,
                    path,
                    envelope,
                    to,
                })
            }
            (T_OMP_MEDIA_REQ, 8) => {
                let channel_id = digest(&mut d)?;
                let node = digest(&mut d)?;
                let session_id = text(&mut d, "media Session")?;
                let opening = digest(&mut d)?;
                let entry = digest(&mut d)?;
                let instance = d
                    .bytes()?
                    .try_into()
                    .map_err(|_| Error::MalformedIpc("media room instance"))?;
                let cursor = text(&mut d, "media cursor")?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::OmpMedia {
                    channel_id,
                    node,
                    session_id,
                    opening,
                    entry,
                    instance,
                    cursor: (!cursor.is_empty()).then_some(cursor),
                })
            }
            (T_SESSION_ENTRIES, 2) => {
                let channel_id = digest(&mut d)?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::SessionEntries { channel_id })
            }
            (T_SESSIONS_PENDING_REQ, 3) => {
                let channel_id = digest(&mut d)?;
                let after = read_pending_cursor(&mut d)?;
                d.finish()?;
                Ok(Request::SessionsPending { channel_id, after })
            }
            (T_SESSIONS_WAITING_REQ, 2) => {
                let channel_id = digest(&mut d)?;
                d.finish()?;
                Ok(Request::SessionsWaiting { channel_id })
            }
            (T_SESSION_SELECTION_REVISION_REQ, 2) => {
                let channel_id = digest(&mut d)?;
                d.finish()?;
                Ok(Request::SessionSelectionRevision { channel_id })
            }
            (T_SESSION_JOIN, 3) => {
                let channel_id = digest(&mut d)?;
                let node = digest(&mut d)?;
                d.finish()?;
                Ok(Request::SessionJoin { channel_id, node })
            }
            (T_SESSION_LOOKUP, 4) => {
                let channel_id = digest(&mut d)?;
                let node = digest(&mut d)?;
                let id = d
                    .text()
                    .map_err(|_| Error::MalformedIpc("ipc Session id"))?;
                if !vox_agentcomms::envelope::is_valid_name(id, vox_agentcomms::envelope::MAX_NAME)
                {
                    return Err(Error::MalformedIpc("ipc Session id"));
                }
                let id = id.to_owned();
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::SessionLookup {
                    channel_id,
                    node,
                    id,
                })
            }
            (T_SESSION_SELECT_EXACT, 4) => {
                let channel_id = digest(&mut d)?;
                let node = d.bytes()?;
                let node = if node.is_empty() {
                    None
                } else {
                    Some(
                        node.try_into()
                            .map_err(|_| Error::MalformedIpc("ipc Session node"))?,
                    )
                };
                // A selection may be a legal name rather than a legal harness id.
                // An exact miss must leave the prefix/name search available.
                let id = d.text()?.to_owned();
                d.finish()?;
                Ok(Request::SessionSelectExact {
                    channel_id,
                    node,
                    id,
                })
            }
            (T_SESSION_LIFECYCLE_REQ, 4) => {
                let channel_id = digest(&mut d)?;
                let before = match d.array()? {
                    0 => None,
                    1 => Some(read_lifecycle_cursor(&mut d)?),
                    _ => return Err(Error::MalformedIpc("Session lifecycle cursor option")),
                };
                let not_before = match d.array()? {
                    0 => None,
                    1 => Some(d.uint()?),
                    _ => return Err(Error::MalformedIpc("Session lifecycle lower bound")),
                };
                d.finish()?;
                Ok(Request::SessionLifecycle {
                    channel_id,
                    before,
                    not_before,
                })
            }
            (T_THREAD_PAGE_REQ, 5) => {
                let channel_id = digest(&mut d)?;
                let root = digest(&mut d)?;
                let before = optional_digest(&mut d)?;
                let after = optional_digest(&mut d)?;
                if before.is_some() && after.is_some() {
                    return Err(Error::MalformedIpc("thread page direction"));
                }
                d.finish()?;
                Ok(Request::ThreadPage {
                    channel_id,
                    root,
                    before,
                    after,
                })
            }
            (T_SESSIONS_OPEN_REQ, 3) => {
                let channel_id = digest(&mut d)?;
                let after = optional_digest(&mut d)?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::SessionsOpenPage { channel_id, after })
            }
            (T_SESSIONS_PAGE_REQ, 3) => {
                let channel_id = digest(&mut d)?;
                let after = optional_digest(&mut d)?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::SessionsPage { channel_id, after })
            }
            (tag @ (T_SESSION_PAGE_REQ | T_SESSION_PAGE_GAP_REQ), 5..=9) => {
                use crate::node::drive::SessionFilter;
                let channel_id = digest(&mut d)?;
                let before = optional_digest(&mut d)?;
                let kind = d
                    .uint()
                    .map_err(|_| Error::MalformedIpc("ipc session page kind"))?;
                let id = text(&mut d, "ipc session page id")?;
                let fields = match kind {
                    4 => 6,
                    6 => 8,
                    _ => 5,
                };
                if n != fields && n != fields + 1 {
                    return Err(Error::MalformedIpc("ipc session page fields"));
                }
                let which = match kind {
                    0 => SessionFilter::All,
                    1 => SessionFilter::Session(id),
                    2 => SessionFilter::FilesOut,
                    3 => SessionFilter::Pending(id),
                    5 => SessionFilter::SessionRaw(id),
                    4 => SessionFilter::Request {
                        session_id: id,
                        reference: text(&mut d, "ipc request reference")?,
                    },
                    6 => {
                        let node = digest(&mut d)?;
                        let instance = d
                            .bytes()?
                            .try_into()
                            .map_err(|_| Error::MalformedIpc("Session room instance"))?;
                        let count = d.array()?;
                        if count > 128 {
                            return Err(Error::MalformedIpc("too many held Session IDs"));
                        }
                        let mut entries = Vec::with_capacity(count);
                        for _ in 0..count {
                            entries.push(digest(&mut d)?);
                        }
                        SessionFilter::Entries {
                            node,
                            session_id: id,
                            entries,
                            instance,
                        }
                    }
                    _ => return Err(Error::MalformedIpc("ipc session page kind")),
                };
                let limit = if n == fields + 1 { d.uint()? } else { 0 };
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(if tag == T_SESSION_PAGE_GAP_REQ {
                    Request::SessionPageWithGap {
                        channel_id,
                        which,
                        before,
                        limit,
                    }
                } else {
                    Request::SessionPage {
                        channel_id,
                        which,
                        before,
                        limit,
                    }
                })
            }
            (T_PULL, 3) => {
                let channel_id = digest(&mut d)?;
                let entry = digest(&mut d)?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::Pull { channel_id, entry })
            }
            (T_PULL_STATES_REQ, 2) => {
                let channel_id = digest(&mut d)?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::PullStates { channel_id })
            }
            (T_PULL_STATES_FOR, 3) => {
                let channel_id = digest(&mut d)?;
                let count = d
                    .array()
                    .map_err(|_| Error::MalformedIpc("ipc pull entries array"))?;
                if count > 64 {
                    return Err(Error::MalformedIpc("ipc pull entries exceed 64"));
                }
                let mut entries = Vec::with_capacity(count);
                for _ in 0..count {
                    entries.push(digest(&mut d)?);
                }
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::PullStatesFor {
                    channel_id,
                    entries,
                })
            }
            (T_SESSIONS_REQ, 2) => {
                let channel_id = digest(&mut d)?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::Sessions { channel_id })
            }
            (T_DECISIONS_REQ, 2) => {
                let limit = d
                    .uint()
                    .map_err(|_| Error::MalformedIpc("ipc decisions limit"))?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::Decisions { limit })
            }
            (T_INDIVIDUAL_TRUST_REQ, 2) => {
                let member = digest(&mut d)?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::IndividualTrustEligibility { member })
            }
            (T_OFFERS_REQ, 1) => {
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::Offers)
            }
            (T_DISMISS_OFFER, 2) => {
                let member = digest(&mut d)?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::DismissOffer { member })
            }
            (T_ADD_SERVICE, 5) => {
                let channel_id = digest(&mut d)?;
                let service_tag = text(&mut d, "ipc service tag")?;
                let local = text(&mut d, "ipc local address")?;
                let persist = flag(&mut d, "ipc service persist")?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::AddService {
                    channel_id,
                    service_tag,
                    local,
                    persist,
                })
            }
            (T_REMOVE_SERVICE, 3) => {
                let channel_id = digest(&mut d)?;
                let service_tag = text(&mut d, "ipc service tag")?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::RemoveService {
                    channel_id,
                    service_tag,
                })
            }
            (T_FORWARD, 5) => {
                let channel_id = digest(&mut d)?;
                let host = digest(&mut d)?;
                let service_tag = text(&mut d, "ipc service tag")?;
                let local = text(&mut d, "ipc local address")?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::Forward {
                    channel_id,
                    host,
                    service_tag,
                    local,
                })
            }
            (T_STOP_FORWARD, 2) => {
                let local = text(&mut d, "ipc local address")?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::StopForward { local })
            }
            (T_CHECK_ROOM_PASSPHRASE, 3) => {
                let channel_id = digest(&mut d)?;
                let passphrase = zeroize::Zeroizing::new(d.text()?.to_owned());
                d.finish()?;
                Ok(Request::CheckRoomPassphrase {
                    channel_id,
                    passphrase,
                })
            }
            (T_JOIN, 3) => {
                let link = text(&mut d, "ipc join link")?;
                let passphrase = secret_text(&mut d, "ipc join passphrase")?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::Join { link, passphrase })
            }
            (T_CREATE, 4) => {
                let name = text(&mut d, "ipc create name")?;
                let passphrase = secret_text(&mut d, "ipc create passphrase")?;
                let anchors = crate::nat::bootstrap::BootstrapSet::from_bytes(d.bytes()?)?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::Create {
                    name,
                    passphrase,
                    anchors,
                })
            }
            (T_INVITE, 2) => {
                let channel_id = digest(&mut d)?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::Invite { channel_id })
            }
            (T_OPEN_ROOM, 3) => {
                let channel_id = digest(&mut d)?;
                let passphrase = secret_text(&mut d, "ipc open room passphrase")?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::OpenRoom {
                    channel_id,
                    passphrase,
                })
            }
            (T_CLOSE_ROOM, 2) => {
                let channel_id = digest(&mut d)?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::CloseRoom { channel_id })
            }
            (T_LEAVE | T_END, 2) => {
                let channel_id = digest(&mut d)?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(if tag == T_LEAVE {
                    Request::Leave { channel_id }
                } else {
                    Request::End { channel_id }
                })
            }
            (T_SET_ADMIN, 4) => {
                let channel_id = digest(&mut d)?;
                let member = digest(&mut d)?;
                let admin = d.uint().map_err(|_| Error::MalformedIpc("ipc admin"))? != 0;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::SetAdmin {
                    channel_id,
                    member,
                    admin,
                })
            }
            (T_ADMINS, 2) => {
                let channel_id = digest(&mut d)?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::Admins { channel_id })
            }
            (T_IDLE_END, 3) => {
                let channel_id = digest(&mut d)?;
                let idle_secs = d.uint().map_err(|_| Error::MalformedIpc("ipc idle end"))?;
                d.finish()
                    .map_err(|_| Error::MalformedIpc("ipc request trailing"))?;
                Ok(Request::IdleEnd {
                    channel_id,
                    idle_secs,
                })
            }
            _ => Err(Error::UnknownIpcRequest),
        }
    }
}

/// A service a member shares in a room, as [`Frame::Services`] carries it (V030-25).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedService {
    /// Its readable address, in this node's own aliases for the node and the room where it has
    /// them (ADR-028 S-1a): for showing only.
    pub address: String,
    /// Its canonical address, every part an identifier (ADR-028 S-1): what is copied or sent.
    pub canonical: String,
    /// Who shares it: this node's name for them, or `you`.
    pub by: String,
    /// Whether it carries datagrams.
    pub udp: bool,
    /// What its sharer's node detected it to be (ADR-028 S-2).
    pub kind: String,
    /// Whether the sharer trusts this node, as the room's log says (it consents to this node
    /// reading it): reach is the sharer's decision (ADR-017 decision 3).
    pub trusts_you: bool,
    /// Whether this node holds a live connection to the sharer now.
    pub online: bool,
}

/// One room as the daemon lists it: id, local name, open, over (words or empty), preparing,
/// what preparation waits for and since when (unix ms), and the automatic reopen failure.
pub type RoomRow = (
    Digest32,
    String,
    bool,
    String,
    bool,
    Option<(String, u64)>,
    Option<String>,
);

/// What the node sends.
///
/// Not `#[non_exhaustive]`, for the same reason as
/// [`EventStreamItem`]: a catch-all arm is
/// how a `Lagged` report comes to be silently swallowed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// A bounded image page. A cursor is scoped to this connection.
    OmpMedia {
        /// Image bytes in this page.
        bytes: Vec<u8>,
        /// Continuation for the next page, if any.
        cursor: Option<String>,
    },
    /// Durable progress of the explicitly selected bounded history operation.
    HistoryDemand {
        /// Current redaction-safe progress for the bounded operation.
        status: crate::node::api::HistoryDemandStatus,
    },
    /// One daemon-owned work-board projection, never a client-side fold.
    WorkBoard {
        /// JSON encoding of work_board::Page, bounded to one displayed page.
        page: String,
    },
    /// Bounded exact message footers, with independent per-card recipient continuations.
    Footers {
        /// Saved-room instance used by the query.
        instance: [u8; 16],
        /// At most 128 cards; at most 8 identities/kind/card, or 64 for a single card.
        rows: Vec<crate::node::api::MessageFooter>,
    },
    /// One bounded exact operation selection. Empty rows with `next` still require continuation.
    OperationPage {
        /// Readable matching rows in canonical `(created_millis, hash)` order.
        rows: Vec<MessageRow>,
        /// Last examined canonical key, absent only when this fixed-cap pass is complete.
        next: Option<(u64, Digest32)>,
        /// Exact immutable root of this selected operation.
        revision: u64,
        /// First known conflicting arrival, retained after its body expires and bounded by the requested horizon.
        conflict_at: Option<u64>,
    },
    /// Counts and first boundary without unread message bodies.
    UnreadSummary {
        /// Facts from one current room snapshot.
        summary: crate::node::api::UnreadSummary,
    },
    /// The current saved room instance and its newest readable arrival.
    ArrivalHead {
        /// This cursor has no dependency on retaining the newest message body.
        head: crate::node::api::HistoryCursor,
    },
    /// A bounded arrival page. A different instance requires an explicit client reanchor.
    ArrivalPage {
        /// Complete readable rows, in strictly increasing local arrival order.
        rows: Vec<MessageRow>,
        /// The saved room instance from the same read snapshot as these rows.
        instance: [u8; 16],
        /// Continue here, including after an empty filtered page; absent at this scan's end.
        next: Option<crate::node::api::HistoryCursor>,
    },
    /// A bounded governance result with explicit continuation and revision.
    GovernancePage {
        /// Selected result; an empty listing with a continuation is not exhausted.
        page: crate::node::api::GovernancePage,
    },

    /// One bounded history page, oldest row first, and the number of older rows (FR-4).
    RoomPage {
        /// The selected messages.
        rows: Vec<MessageRow>,
        /// How many rows precede the first selected message.
        older: u64,
        /// The room's governance fold was behind its receipt frontier at this read (ADR-037
        /// R3): the page is provisional, and the reader says so before the rows.
        provisional: bool,
    },
    /// Sent once on connect, before anything else.
    Hello {
        /// The [`PROTOCOL_VERSION`] this node speaks.
        protocol: u64,
        /// **Who this client is**: the node's own identity fingerprint, or `None`
        /// if no identity exists yet.
        ///
        /// Added in protocol 2 for the work board (ADR-020 §5). Without it a
        /// client cannot answer "did my claim win?" — `resolve` returns an owner
        /// fingerprint and the client had no way to tell whether that was itself.
        /// A claim that cannot report whether it was won is useless for splitting
        /// work, which is the whole point of claims.
        me: Option<Digest32>,
    },
    /// This client fell behind and `missed` events were dropped **for it alone**.
    ///
    /// Not an error: an event is a wake, not the delivery mechanism. The client
    /// re-reads the ADR-008 log from its cursor (ADR-020 §7).
    Lagged {
        /// How many events were dropped for this client alone.
        missed: u64,
    },
    /// A node event.
    Event(NodeEvent),
    /// The node this connection acts as detached while a request was in flight, or before it was
    /// made (ADR-026 L-3). Distinct from [`Frame::Error`]: it says the request was not done
    /// because the node is gone, and a client MUST NOT attach the node again to retry it.
    NodeDetached {
        /// The node.
        node: crate::node::daemonipc::NodeName,
    },
    /// A request succeeded and carries nothing further.
    Ok,
    /// A join succeeded, and this node's own history in the room is still being recovered
    /// ([`crate::node::api::Outcome::JoinedRecovering`]).
    JoinedRecovering,
    /// A trust succeeded, and a key it owes is still being delivered
    /// ([`crate::node::api::Outcome::TrustedKeyPending`]).
    TrustedKeyPending,
    /// A request failed. The reason is for a person to read, not to branch on.
    Error {
        /// Why it failed.
        reason: String,
    },
    /// Where every other member stands on a post, answering [`Request::Agree`] (V210-168).
    Agreement {
        /// The report.
        report: crate::node::agreestream::Report,
    },
    /// How many rows a [`Request::Count`] found, and the room's newest row.
    Count {
        /// The count.
        n: u64,
        /// The entry hash of the room's newest row, if it has any.
        last: Option<Digest32>,
    },
    /// Bounded metadata independent of the selected message window.
    MemberHellos(crate::node::api::MemberHelloPage),
    /// The answer to [`Request::ThreadSummary`], independent of the client's loaded timeline.
    ThreadSummary {
        /// All retained readable replies, excluding the starting message.
        reply_count: u64,
        /// Latest reply send time in milliseconds, zero when no reply is retained.
        last_reply_millis: u64,
        /// At most [`PAGE_ENTRIES`] distinct author fingerprints.
        authors: Vec<Digest32>,
        /// Continue after this author when another page remains.
        next_author: Option<Digest32>,
    },
    /// One bounded thread window, in arrival order, with exclusive navigation cursors.
    ThreadPage {
        /// Readable replies only.
        rows: Vec<MessageRow>,
        /// Fetch earlier replies before this entry, or no earlier page.
        before: Option<Digest32>,
        /// Fetch later replies after this entry, or no later page.
        after: Option<Digest32>,
    },
    /// The selected room's display token; only comparable on the same held node connection.
    RoomDisplayRevision {
        /// Opaque equality token, never an authorization grant or a read cursor.
        revision: Digest32,
    },
    /// The rows a [`Request::Read`] asked for, oldest first.
    /// One bounded filtered page; `next` advances the index scan even with no matching rows.
    FilteredRows {
        /// Readable matches in this page.
        rows: Vec<MessageRow>,
        /// Resume strictly after this local arrival id, or finish when absent.
        next: Option<u64>,
    },
    /// Rendered message rows, streamed within the existing bounded reply framing.
    Rows {
        /// The rendered entries.
        rows: Vec<MessageRow>,
    },
    /// The order a [`Request::Order`] asked for, or the matches of a [`Request::EntryPrefix`].
    Order {
        /// `(entry hash, clock in ms)`, first to last.
        entries: Vec<(Digest32, u64)>,
        /// Next exclusive key, absent at the end.
        next: Option<(u64, Digest32)>,
        /// Revision binding all pages of this read.
        revision: u64,
    },
    /// The members a [`Request::Roster`] asked for.
    Members {
        /// Member fingerprints, in the order the node holds them.
        members: Vec<Digest32>,
    },
    /// One saved-room instance's membership and consent, including retained-projection failure.
    MemberObservation {
        /// Saved room instance.
        instance: [u8; 16],
        /// Current or retained room members.
        members: Vec<Digest32>,
        /// Members whose room consent for this identity has been observed.
        inbound: Vec<Digest32>,
        /// Key delivery status for this room.
        waits: Vec<(Digest32, String)>,
        /// Actual reason the retained projection is not current, or empty when current.
        failure: String,
    },
    /// The answer to a [`Request::KeyWaits`]: `(member, said)`, what is said after its name, in
    /// member order.
    KeyWaits {
        /// Each member the key waits for, and why.
        waits: Vec<(Digest32, String)>,
    },
    /// The answer to a [`Request::SetRetention`] from a member who is not the room's creator or
    /// an admin (V030-32): it set **its own node's** retention for the room, `own` seconds, while
    /// the room keeps `room` (`0` = forever). Its own frame, so the CLI says plainly that nothing
    /// changed for anyone else.
    OwnRetention {
        /// This node's retention for the room now, seconds.
        own: u64,
        /// The room's retention, seconds.
        room: u64,
    },
    /// What a [`Request::MemberConsents`] asked for, each in fingerprint order.
    MemberConsents {
        /// The members this identity consents to reading it.
        outbound: Vec<Digest32>,
        /// The members that consent to this identity reading them.
        inbound: Vec<Digest32>,
    },
    /// The address a [`Request::Forward`] actually bound.
    ///
    /// Its own frame rather than a reused `Ok`, because a forward asked for port
    /// 0 is resolved by the OS and the caller has no other way to learn it.
    Bound {
        /// The bound local address.
        local: String,
    },
    /// Exact creation link routes, without adding machine or other-room anchors.
    LinkPreview {
        /// The node whose current direct route is included, when it has one.
        node: Digest32,
        /// Ordered room anchors followed by this node's direct route, at most four.
        routes: Vec<crate::nat::bootstrap::BootstrapNode>,
        /// Room anchors retained in configuration but outside the link cap.
        omitted: usize,
    },
    /// The room's complete signed anchor configuration.
    RoomAnchors {
        /// The room-owned fingerprints and their exact addresses.
        anchors: crate::nat::bootstrap::BootstrapSet,
    },
    /// The invite link a [`Request::Invite`] asked for.
    Link {
        /// The `vox://` address.
        url: String,
        /// What it carries ([`NodeEvent::AddressNote`]); empty when none was said. Additive: a
        /// two-element frame decodes with none.
        note: String,
    },
    /// The trust keyring a [`Request::TrustList`] asked for.
    /// Authenticated remote metadata, never a keyring entry.
    Presented {
        /// Fingerprints and authenticated self-names in fingerprint order.
        entries: Vec<(Digest32, String)>,
    },
    /// Bounded current-connection metadata; None values explicitly mean unknown.
    PeerSoftware {
        /// The selected node's application-owned local release.
        application_release: Option<String>,
        /// Current connections, sorted by fingerprint; None metadata means unknown.
        entries: Vec<(Digest32, Option<crate::node::api::PeerSoftware>)>,
    },
    /// Sealed local aliases and their grants.
    Trusted {
        /// `(fingerprint, petname, capability)` in fingerprint order (ADR-028 K-14).
        entries: Vec<(Digest32, String, crate::node::trust::Capability)>,
    },
    /// The rooms a [`Request::Rooms`] asked for.
    Rooms {
        /// `(channel_id, local name, open, over)` per room; `over` says, in plain words, that
        /// the room ended (V030-08), and is empty while it goes on. A room this identity left
        /// is not listed (ADR-023 RL-8.1a).
        rooms: Vec<RoomRow>,
    },
    /// The services a [`Request::Services`] asked for: the room's local name, and
    /// `(service tag, local address)` per service, as the node offers them.
    Services {
        /// The room's local name.
        room: String,
        /// `(service tag, local address)`, in the node's order.
        services: Vec<(String, String)>,
        /// What every member shares in the room (V030-25), with both forms of each address.
        shared: Vec<SharedService>,
        /// More inspected slots remain, even when this page has no active shares.
        next: Option<(Digest32, Digest32)>,
        /// Keep this revision for the continuation.
        revision: u64,
    },
    /// File shares, as a [`Request::Share`], [`Request::ShareStop`] or [`Request::ShareList`]
    /// asked for.
    Shares {
        /// Each share.
        shares: Vec<crate::node::shares::ShareRow>,
    },
    /// The rooms this node deleted for having ended (V030-08, #1206), as a
    /// [`Request::EndedRooms`] asked for: oldest noted first; and the rooms it is leaving,
    /// hidden until a member has the departure, so a verb can say "you left" of one.
    EndedRooms {
        /// Each ended room.
        rooms: Vec<crate::node::ended_rooms::EndedRoom>,
        /// Each room being left.
        leaving: Vec<crate::node::api::LeavingRoom>,
    },
    /// The exact entry appended by [`Request::AppendSession`] or [`Request::RenameRoom`].
    Appended {
        /// Its entry hash.
        entry: Digest32,
    },
    /// Session entries, as a [`Request::SessionEntries`] asked for, in the order this node
    /// opened or wrote them.
    SessionEntries {
        /// Each entry.
        rows: Vec<crate::node::drive::SessionRow>,
    },
    /// One page of Session entries, as a [`Request::SessionPage`] asked for.
    SessionPage {
        /// Each entry, in the order this node opened or wrote them.
        rows: Vec<crate::node::drive::SessionRow>,
        /// How many older entries there are: ask again with the first as `before` for them.
        older: u64,
        /// The saved-room identity under the same authority/revision fence as the rows.
        instance: [u8; 16],
        /// The Session's activity index is catching up: these are the rows indexed so far,
        /// and a later page may show more (ADR-056 D-4).
        catching_up: bool,
    },
    /// Coverage-aware page. The status concerns the room, not the selected Session alone.
    SessionPageWithGap {
        /// Readable entries in their opened or authored order.
        rows: Vec<crate::node::drive::SessionRow>,
        /// Number of older locally readable origins, not remote coverage.
        older: u64,
        /// Saved room identity captured with these rows.
        instance: [u8; 16],
        /// Durable coverage revision captured under the page's authority fence.
        gap_revision: u64,
        /// Room-level uncertainty, independent of local pagination.
        gap_status: crate::node::api::SessionGapStatus,
        /// The Session's activity index is catching up: these are the rows indexed so far,
        /// and a later page may show more (ADR-056 D-4).
        catching_up: bool,
    },
    /// A room's Sessions, oldest opening first, as a [`Request::Sessions`] asked for.
    Sessions {
        /// Each Session.
        sessions: Vec<crate::node::sessions::SessionRow>,
    },
    /// One page of a room's Sessions, as a [`Request::SessionsPage`] asked for.
    SessionsPage {
        /// Each Session, oldest opening first.
        sessions: Vec<crate::node::sessions::SessionRow>,
        /// Authorized private summaries in row order; absent for metadata-only rows.
        summaries: Vec<Option<SessionSummary>>,
        /// Whether more follow the last: ask again with its opening as `after`.
        more: bool,
        /// The members whose Sessions this page could not answer for yet: their Session
        /// control effects are still refreshing on this node (ADR-037 R4). Their Sessions are
        /// not among `sessions`; each is named so a client can say it is fetching them now
        /// (ADR-036 H-1), never dropped silently.
        refreshing: Vec<Digest32>,
        /// The page came from a Session fold that is behind the room's inputs or has not run
        /// yet: it shows what was last published, and a later page may show more.
        provisional: bool,
    },
    /// Opaque consistency basis for bounded Session selection.
    SessionSelectionRevision {
        /// The room's selection basis.
        revision: Digest32,
    },
    /// The current number of answerable requests across all open Sessions.
    SessionsWaiting {
        /// Current-room answerable request count, not only the displayed page.
        waiting: u64,
        /// The count is catching up: it is what the view held (ADR-056 D-4).
        catching_up: bool,
    },
    /// At most 64 fixed-size pending targets; an empty page can still advance its scan cursor.
    SessionsPendingPage {
        /// Current open request origins, oldest retained arrival first.
        targets: Vec<crate::node::sessions::PendingTarget>,
        /// More saved inputs remain; absence means this revision was exhausted.
        next: Option<crate::node::sessions::PendingCursor>,
        /// The list is catching up: a request missing from it is not proven answered.
        catching_up: bool,
    },
    /// A bounded opening/end notice page, oldest first within this page.
    SessionLifecyclePage {
        /// Complete current labels and exact lifecycle positions.
        rows: Vec<crate::node::sessions::LifecycleRow>,
        /// More older notices remain within the request's inclusive lower bound.
        older: bool,
    },
    /// Where a [`Request::Pull`] put the verified copy.
    Pulled {
        /// Its path.
        path: String,
    },
    /// Each pull of a room's offers that is not done, as a [`Request::PullStates`] asked for.
    PullStates {
        /// The announcement each is of, and where it stands.
        states: Vec<(Digest32, crate::node::pulls::PullState)>,
    },
    /// The decision record's newest events, as a [`Request::Decisions`] asked for.
    Decisions {
        /// Each event, newest first.
        events: Vec<crate::node::decisions::Event>,
    },
    /// Current eligibility for individual Trust controls, not a mutation authorization token.
    IndividualTrustEligibility {
        /// Whether ordinary individual trust is outside the current computer policy.
        can_manage: bool,
        /// A user-facing reason when unavailable; empty when eligible.
        reason: String,
    },
    /// The members offered to the keyring, as a [`Request::Offers`] asked for.
    Offers {
        /// Each offer, in fingerprint order.
        offers: Vec<crate::node::api::Offer>,
    },
}

fn encode_row(e: &mut Encoder, row: &MessageRow) {
    e.array(7)
        .bytes(&row.entry_hash)
        .bytes(&row.author)
        .uint(row.created_millis)
        .text(&row.text)
        .uint(row.arrival)
        .uint(u64::from(row.late))
        .uint(u64::from(row.owed));
}

impl Frame {
    /// Canonical CBOR body (unframed).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        match self {
            Frame::OperationPage {
                rows,
                next,
                revision,
                conflict_at,
            } => {
                e.array(5).uint(T_OPERATION_PAGE).array(rows.len());
                for row in rows {
                    encode_row(&mut e, row);
                }
                encode_order_cursor(&mut e, *next);
                e.uint(*revision);
                encode_optional_u64(&mut e, *conflict_at);
            }
            Frame::UnreadSummary { summary } => {
                e.array(7)
                    .uint(T_UNREAD_SUMMARY)
                    .uint(summary.addressed)
                    .uint(summary.urgent)
                    .uint(summary.new)
                    .uint(summary.coordination)
                    .bytes(summary.first.as_ref().map_or(&[][..], |h| &h[..]))
                    .uint(u64::from(summary.scan_limited));
            }
            Frame::Footers { instance, rows } => {
                e.array(3).uint(T_FOOTERS).bytes(instance).array(rows.len());
                for row in rows {
                    e.array(8)
                        .bytes(&row.entry)
                        .uint(u64::from(row.present))
                        .uint(row.held)
                        .uint(row.others);
                    e.array(row.read_by.len());
                    for member in &row.read_by {
                        e.bytes(member);
                    }
                    e.bytes(row.read_after.as_ref().map_or(&[][..], |v| &v[..]));
                    e.array(row.pulled_by.len());
                    for member in &row.pulled_by {
                        e.bytes(member);
                    }
                    encode_optional_u64(&mut e, row.pulled_after);
                }
            }
            Frame::ArrivalHead { head } => {
                e.array(2).uint(T_ARRIVAL_HEAD);
                encode_history_cursor(&mut e, *head);
            }
            Frame::ArrivalPage {
                rows,
                instance,
                next,
            } => {
                e.array(4).uint(T_ARRIVAL_PAGE).array(rows.len());
                for row in rows {
                    encode_row(&mut e, row);
                }
                e.bytes(instance);
                match next {
                    Some(cursor) => {
                        e.array(1);
                        encode_history_cursor(&mut e, *cursor);
                    }
                    None => {
                        e.array(0);
                    }
                }
            }
            Frame::WorkBoard { page } => {
                e.array(2).uint(T_WORK_BOARD).text(page);
            }
            Frame::GovernancePage { page } => {
                e.array(2).uint(T_ROOM_PAGE);
                governance_page::put_page(&mut e, page);
            }
            Frame::HistoryDemand { status } => {
                // This concrete derived type contains only JSON-representable primitives;
                // to_string has no external writer and cannot reject any of its values.
                #[allow(clippy::expect_used)]
                let json = serde_json::to_string(status).expect("bounded history status");
                e.array(2).uint(T_HISTORY_DEMAND).text(&json);
            }
            Frame::RoomPage {
                rows,
                older,
                provisional,
            } => {
                e.array(4)
                    .uint(T_ROOM_PAGE)
                    .bytes(&Frame::Rows { rows: rows.clone() }.to_bytes())
                    .uint(*older)
                    .uint(u64::from(*provisional));
            }
            Frame::Hello { protocol, me } => {
                // An absent identity is the empty byte string, so the arity stays
                // fixed — ADR-008's canonical encoding has no optionals.
                e.array(3)
                    .uint(T_HELLO)
                    .uint(*protocol)
                    .bytes(me.as_ref().map_or(&[][..], |d| &d[..]));
            }
            Frame::Lagged { missed } => {
                e.array(2).uint(T_LAGGED).uint(*missed);
            }
            Frame::Event(ev) => encode_event(&mut e, ev),
            Frame::NodeDetached { node } => {
                e.array(2)
                    .uint(crate::node::daemonipc::T_NODE_DETACHED)
                    .text(node.as_str());
            }
            Frame::Ok => {
                e.array(1).uint(T_OK);
            }
            Frame::JoinedRecovering => {
                e.array(1).uint(T_JOINED_RECOVERING);
            }
            Frame::TrustedKeyPending => {
                e.array(1).uint(T_TRUSTED_KEY_PENDING);
            }
            Frame::Error { reason } => {
                e.array(2).uint(T_ERROR).text(reason);
            }
            Frame::Agreement { report } => {
                e.array(2).uint(T_AGREEMENT);
                crate::node::agreestream::encode_report(&mut e, report);
            }
            Frame::Count { n, last } => {
                e.array(3)
                    .uint(T_COUNT)
                    .uint(*n)
                    .bytes(last.as_ref().map_or(&[][..], |d| &d[..]));
            }
            Frame::ThreadSummary {
                reply_count,
                last_reply_millis,
                authors,
                next_author,
            } => {
                e.array(5)
                    .uint(T_THREAD_SUMMARY)
                    .uint(*reply_count)
                    .uint(*last_reply_millis)
                    .array(authors.len());
                for author in authors {
                    e.bytes(author);
                }
                e.bytes(next_author.as_ref().map_or(&[][..], |d| &d[..]));
            }
            Frame::ThreadPage {
                rows,
                before,
                after,
            } => {
                e.array(4).uint(T_THREAD_PAGE).array(rows.len());
                for row in rows {
                    encode_row(&mut e, row);
                }
                e.bytes(before.as_ref().map_or(&[][..], |hash| &hash[..]))
                    .bytes(after.as_ref().map_or(&[][..], |hash| &hash[..]));
            }
            Frame::MemberHellos(page) => {
                e.array(6)
                    .uint(T_MEMBER_HELLOS)
                    .bytes(&page.instance)
                    .bytes(&page.revision)
                    .uint(u64::from(page.unchanged))
                    .array(page.rows.len());
                for row in &page.rows {
                    encode_row(&mut e, row);
                }
                encode_order_cursor(&mut e, page.next);
            }
            Frame::FilteredRows { rows, next } => {
                e.array(3).uint(T_FILTERED_ROWS).array(rows.len());
                for row in rows {
                    encode_row(&mut e, row);
                }
                encode_optional_u64(&mut e, *next);
            }
            Frame::Rows { rows } => {
                e.array(2).uint(T_ROWS).array(rows.len());
                for r in rows {
                    encode_row(&mut e, r);
                }
            }
            Frame::RoomDisplayRevision { revision } => {
                e.array(2).uint(T_ROOM_DISPLAY_REVISION).bytes(revision);
            }
            Frame::Order {
                entries,
                next,
                revision,
            } => {
                e.array(4).uint(T_ORDER_ROWS).array(entries.len());
                for (h, clock) in entries {
                    e.array(2).bytes(h).uint(*clock);
                }
                encode_order_cursor(&mut e, *next);
                e.uint(*revision);
            }
            Frame::LinkPreview {
                node,
                routes,
                omitted,
            } => {
                e.array(4)
                    .uint(T_LINK_PREVIEW)
                    .bytes(node)
                    .array(routes.len());
                for route in routes {
                    route.encode_into(&mut e);
                }
                e.uint(*omitted as u64);
            }
            Frame::RoomAnchors { anchors } => {
                e.array(2)
                    .uint(T_ROOM_ANCHORS_CONFIG)
                    .bytes(&anchors.to_bytes());
            }
            Frame::Members { members } => {
                e.array(2).uint(T_MEMBERS).array(members.len());
                for m in members {
                    e.bytes(m);
                }
            }
            Frame::MemberObservation {
                instance,
                members,
                inbound,
                waits,
                failure,
            } => {
                e.array(6)
                    .uint(T_MEMBER_OBSERVATION)
                    .bytes(instance)
                    .array(members.len());
                for member in members {
                    e.bytes(member);
                }
                e.array(inbound.len());
                for member in inbound {
                    e.bytes(member);
                }
                e.array(waits.len());
                for (member, why) in waits {
                    e.array(2).bytes(member).text(why);
                }
                e.text(failure);
            }
            Frame::KeyWaits { waits } => {
                e.array(2).uint(T_KEY_WAITS).array(waits.len());
                for (m, why) in waits {
                    e.array(2).bytes(m).text(why);
                }
            }
            Frame::MemberConsents { outbound, inbound } => {
                e.array(3).uint(T_CONSENTS).array(outbound.len());
                for m in outbound {
                    e.bytes(m);
                }
                e.array(inbound.len());
                for m in inbound {
                    e.bytes(m);
                }
            }
            Frame::Bound { local } => {
                e.array(2).uint(T_BOUND).text(local);
            }
            Frame::OwnRetention { own, room } => {
                e.array(3).uint(T_OWN_RETENTION).uint(*own).uint(*room);
            }
            Frame::Link { url, note } if note.is_empty() => {
                e.array(2).uint(T_LINK).text(url);
            }
            Frame::Link { url, note } => {
                e.array(3).uint(T_LINK).text(url).text(note);
            }
            Frame::Rooms { rooms } => {
                e.array(2).uint(T_ROOMS).array(rooms.len());
                for (id, name, open, over, preparing, waiting, open_failure) in rooms {
                    let (what, since) = waiting
                        .as_ref()
                        .map_or(("", 0), |(what, since)| (what.as_str(), *since));
                    e.array(8)
                        .bytes(id)
                        .text(name)
                        .uint(u64::from(*open))
                        .text(over)
                        .uint(u64::from(*preparing))
                        .text(what)
                        .uint(since)
                        .text(open_failure.as_deref().unwrap_or(""));
                }
            }
            Frame::Presented { entries } => {
                e.array(2).uint(T_PRESENTED).array(entries.len());
                for (id, name) in entries {
                    e.array(2).bytes(id).text(name);
                }
            }
            Frame::PeerSoftware {
                application_release,
                entries,
            } => {
                e.array(3).uint(T_PEER_SOFTWARE);
                if let Some(release) = application_release {
                    e.text(release);
                } else {
                    e.null();
                }
                e.array(entries.len());
                for (peer, software) in entries {
                    e.array(2).bytes(peer);
                    if let Some(software) = software {
                        e.array(3);
                        if let Some(release) = &software.application.release {
                            e.text(release);
                        } else {
                            e.null();
                        }
                        e.uint(software.history_protocol);
                        if let Some(rules) = &software.application.claim_rules {
                            e.text(rules);
                        } else {
                            e.null();
                        }
                    } else {
                        e.null();
                    }
                }
            }
            Frame::Trusted { entries } => {
                e.array(2).uint(T_TRUSTED).array(entries.len());
                for (id, petname, capability) in entries {
                    e.array(3)
                        .bytes(id)
                        .text(petname)
                        .uint(u64::from(capability.drive()));
                }
            }
            Frame::Services {
                room,
                services,
                shared,
                next,
                revision,
            } => {
                e.array(6).uint(T_SERVICES).text(room).array(services.len());
                for (tag, local) in services {
                    e.array(2).text(tag).text(local);
                }
                e.array(shared.len());
                for s in shared {
                    e.array(7)
                        .text(&s.address)
                        .text(&s.canonical)
                        .text(&s.by)
                        .uint(u64::from(s.udp))
                        .text(&s.kind)
                        .uint(u64::from(s.trusts_you))
                        .uint(u64::from(s.online));
                }
                governance_page::put_pair(&mut e, *next);
                e.uint(*revision);
            }
            Frame::Shares { shares } => {
                e.array(2).uint(T_SHARES).array(shares.len());
                for r in shares {
                    e.array(7)
                        .text(&r.tag)
                        .text(&r.name)
                        .uint(r.size)
                        .text(&r.sha256)
                        .text(&r.entry)
                        .uint(r.fetched)
                        .uint(r.files);
                }
            }
            Frame::EndedRooms { rooms, leaving } => {
                e.array(3).uint(T_ENDED_ROOMS).array(rooms.len());
                for r in rooms {
                    e.array(5)
                        .bytes(&r.channel_id)
                        .text(r.name.as_deref().unwrap_or_default())
                        .bytes(r.by.as_ref().map_or(&[][..], |by| &by[..]))
                        .uint(r.ended_ms)
                        .uint(r.noted_ms);
                }
                e.array(leaving.len());
                for r in leaving {
                    e.array(2)
                        .bytes(&r.channel_id)
                        .text(r.name.as_deref().unwrap_or_default());
                }
            }
            Frame::OmpMedia { bytes, cursor } => {
                e.array(3)
                    .uint(T_OMP_MEDIA)
                    .bytes(bytes)
                    .text(cursor.as_deref().unwrap_or(""));
            }
            Frame::Appended { entry } => {
                e.array(2).uint(T_APPENDED).bytes(entry);
            }
            Frame::SessionEntries { rows } => {
                e.array(2).uint(T_SESSION_ROWS);
                encode_session_rows(&mut e, rows);
            }
            Frame::SessionPage {
                rows,
                older,
                instance,
                catching_up,
            } => {
                e.array(5).uint(T_SESSION_PAGE);
                encode_session_rows(&mut e, rows);
                e.uint(*older).bytes(instance).uint(u64::from(*catching_up));
            }
            Frame::SessionPageWithGap {
                rows,
                older,
                instance,
                gap_revision,
                gap_status,
                catching_up,
            } => {
                e.array(7).uint(T_SESSION_PAGE_GAP);
                encode_session_rows(&mut e, rows);
                e.uint(*older).bytes(instance).uint(*gap_revision);
                put_session_gap_status(&mut e, gap_status);
                e.uint(u64::from(*catching_up));
            }
            Frame::Pulled { path } => {
                e.array(2).uint(T_PULLED).text(path);
            }
            Frame::PullStates { states } => {
                use crate::node::pulls::PullState;
                e.array(2).uint(T_PULL_STATES).array(states.len());
                for (entry, state) in states {
                    let (kind, bytes, of, why) = match state {
                        PullState::Pulling { bytes, of } => (0, *bytes, *of, ""),
                        PullState::Waiting { why } => (1, 0, 0, why.as_str()),
                        PullState::Failed { why } => (2, 0, 0, why.as_str()),
                    };
                    e.array(5)
                        .bytes(entry)
                        .uint(kind)
                        .uint(bytes)
                        .uint(of)
                        .text(why);
                }
            }
            Frame::Sessions { sessions } => {
                e.array(2).uint(T_SESSIONS);
                crate::node::sessions::put_rows(&mut e, sessions);
            }
            Frame::SessionsPage {
                sessions,
                summaries,
                more,
                refreshing,
                provisional,
            } => {
                e.array(6).uint(T_SESSIONS_PAGE);
                crate::node::sessions::put_rows(&mut e, sessions);
                e.array(summaries.len());
                for summary in summaries {
                    if let Some(summary) = summary {
                        e.array(3)
                            .uint(summary.entries)
                            .bytes(summary.newest.as_ref().map_or(&[][..], |d| &d[..]))
                            .uint(u64::from(summary.waiting));
                    } else {
                        e.array(0);
                    }
                }
                e.uint(u64::from(*more));
                e.array(refreshing.len());
                for member in refreshing {
                    e.bytes(member);
                }
                e.uint(u64::from(*provisional));
            }
            Frame::SessionSelectionRevision { revision } => {
                e.array(2)
                    .uint(T_SESSION_SELECTION_REVISION)
                    .bytes(revision);
            }
            Frame::SessionsWaiting {
                waiting,
                catching_up,
            } => {
                e.array(3)
                    .uint(T_SESSIONS_WAITING)
                    .uint(*waiting)
                    .uint(u64::from(*catching_up));
            }
            Frame::SessionsPendingPage {
                targets,
                next,
                catching_up,
            } => {
                e.array(4).uint(T_SESSIONS_PENDING).array(targets.len());
                for target in targets {
                    e.array(4)
                        .bytes(&target.node)
                        .text(&target.id)
                        .bytes(&target.opening)
                        .bytes(&target.entry);
                }
                put_pending_cursor(&mut e, *next);
                e.uint(u64::from(*catching_up));
            }
            Frame::SessionLifecyclePage { rows, older } => {
                e.array(4).uint(T_SESSION_LIFECYCLE);
                e.array(rows.len());
                for row in rows {
                    crate::node::sessions::put_row(&mut e, &row.session);
                }
                e.array(rows.len());
                for row in rows {
                    put_lifecycle_cursor(&mut e, &row.cursor);
                }
                e.uint(u64::from(*older));
            }
            Frame::Decisions { events } => {
                e.array(2).uint(T_DECISIONS).array(events.len());
                for ev in events {
                    e.array(7).uint(ev.at_ms).text(&ev.asked).text(&ev.by);
                    match &ev.alias {
                        Some(a) => {
                            e.array(1).text(a);
                        }
                        None => {
                            e.array(0);
                        }
                    }
                    e.text(&ev.decided).text(&ev.why);
                    match &ev.room {
                        Some(r) => {
                            e.array(1).text(r);
                        }
                        None => {
                            e.array(0);
                        }
                    }
                }
            }
            Frame::IndividualTrustEligibility { can_manage, reason } => {
                e.array(3)
                    .uint(T_INDIVIDUAL_TRUST)
                    .uint(u64::from(*can_manage))
                    .text(reason);
            }
            Frame::Offers { offers } => {
                e.array(2).uint(T_OFFERS);
                crate::node::offers::put_offers(&mut e, offers);
            }
        }
        e.finish()
    }

    /// Parse one frame body.
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(b);
        let n = d.array().map_err(|_| Error::MalformedIpc("ipc frame"))?;
        let tag = d.uint().map_err(|_| Error::MalformedIpc("ipc frame tag"))?;
        let out = decode_body(&mut d, tag, n)?;
        d.finish()
            .map_err(|_| Error::MalformedIpc("ipc frame trailing"))?;
        Ok(out)
    }
}

fn digest(d: &mut Decoder<'_>) -> Result<Digest32> {
    let b = d.bytes().map_err(|_| Error::MalformedIpc("ipc digest"))?;
    Digest32::try_from(b).map_err(|_| Error::MalformedIpc("ipc digest length"))
}

fn encode_order_cursor(e: &mut Encoder, cursor: Option<(u64, Digest32)>) {
    match cursor {
        Some((clock, hash)) => {
            e.array(2).uint(clock).bytes(&hash);
        }
        None => {
            e.array(0);
        }
    }
}
fn order_cursor(d: &mut Decoder<'_>) -> Result<Option<(u64, Digest32)>> {
    match d.array().map_err(|_| Error::MalformedIpc("order cursor"))? {
        0 => Ok(None),
        2 => Ok(Some((
            d.uint()
                .map_err(|_| Error::MalformedIpc("order cursor clock"))?,
            digest(d)?,
        ))),
        _ => Err(Error::MalformedIpc("order cursor arity")),
    }
}

fn encode_history_cursor(e: &mut Encoder, cursor: crate::node::api::HistoryCursor) {
    e.array(2).bytes(&cursor.instance).uint(cursor.arrival);
}

fn history_cursor(d: &mut Decoder<'_>) -> Result<crate::node::api::HistoryCursor> {
    if d.array()? != 2 {
        return Err(Error::MalformedIpc("arrival cursor arity"));
    }
    let instance = d
        .bytes()?
        .try_into()
        .map_err(|_| Error::MalformedIpc("arrival cursor instance"))?;
    Ok(crate::node::api::HistoryCursor {
        instance,
        arrival: d.uint()?,
    })
}

fn encode_optional_u64(e: &mut Encoder, value: Option<u64>) {
    match value {
        Some(value) => {
            e.array(1).uint(value);
        }
        None => {
            e.array(0);
        }
    }
}
fn optional_u64(d: &mut Decoder<'_>) -> Result<Option<u64>> {
    match d
        .array()
        .map_err(|_| Error::MalformedIpc("ipc scalar cursor"))?
    {
        0 => Ok(None),
        1 => Ok(Some(
            d.uint()
                .map_err(|_| Error::MalformedIpc("ipc scalar cursor"))?,
        )),
        _ => Err(Error::MalformedIpc("ipc scalar cursor arity")),
    }
}

/// A page cursor: empty bytes for "from the start", else a digest.
fn optional_digest(d: &mut Decoder<'_>) -> Result<Option<Digest32>> {
    let b = d.bytes().map_err(|_| Error::MalformedIpc("ipc cursor"))?;
    if b.is_empty() {
        return Ok(None);
    }
    Digest32::try_from(b)
        .map(Some)
        .map_err(|_| Error::MalformedIpc("ipc cursor length"))
}

/// A CBOR text string, named so a decode failure says which field it was.
fn text(d: &mut Decoder<'_>, what: &'static str) -> Result<String> {
    Ok(d.text().map_err(|_| Error::MalformedIpc(what))?.to_owned())
}

/// A 0/1 flag; any other value is malformed rather than read as true.
fn flag(d: &mut Decoder<'_>, what: &'static str) -> Result<bool> {
    match d.uint().map_err(|_| Error::MalformedBundle(what))? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Error::MalformedBundle(what)),
    }
}

/// A passphrase field, decoded into a buffer that is wiped when dropped (V210-94): a request that
/// fails to decode after it is returns an error, and a plain `String` would free a copy unwiped.
/// The decoded [`Request`] keeps it in that buffer, as every client that builds one does.
fn secret_text(d: &mut Decoder<'_>, what: &'static str) -> Result<zeroize::Zeroizing<String>> {
    Ok(zeroize::Zeroizing::new(text(d, what)?))
}

fn addr(d: &mut Decoder<'_>) -> Result<std::net::SocketAddr> {
    d.text()
        .map_err(|_| Error::MalformedIpc("ipc addr"))?
        .parse()
        .map_err(|_| Error::MalformedIpc("ipc addr syntax"))
}

/// Session entries as [`Frame::SessionEntries`] and [`Frame::SessionPage`] carry them.
fn encode_session_rows(e: &mut Encoder, rows: &[crate::node::drive::SessionRow]) {
    e.array(rows.len());
    for r in rows {
        e.array(5)
            .bytes(&r.entry_hash)
            .bytes(&r.author)
            .uint(r.created_millis)
            .text(&r.session_id)
            .text(&r.body);
    }
}

/// The Session entries [`encode_session_rows`] wrote.
fn decode_session_rows(d: &mut Decoder<'_>) -> Result<Vec<crate::node::drive::SessionRow>> {
    let count = d
        .array()
        .map_err(|_| Error::MalformedIpc("ipc session entries array"))?;
    if count > SESSION_READ_ROWS {
        return Err(Error::StreamRefused(SESSION_READ_LIMIT));
    }
    let mut rows = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        if d.array()
            .map_err(|_| Error::MalformedIpc("ipc session entry row"))?
            != 5
        {
            return Err(Error::MalformedIpc("ipc session entry arity"));
        }
        let entry_hash = digest(d)?;
        let author = digest(d)?;
        let created_millis = d
            .uint()
            .map_err(|_| Error::MalformedIpc("ipc session entry time"))?;
        let session_id = text(d, "ipc session id")?;
        let body = text(d, "ipc session entry body")?;
        if session_id.is_empty()
            || session_id.len() > crate::node::content::MAX_SESSION_ID_LEN
            || body.len() > crate::node::content::MAX_TEXT_LEN
        {
            return Err(Error::MalformedIpc("ipc Session record exceeds its bound"));
        }
        rows.push(crate::node::drive::SessionRow {
            entry_hash,
            author,
            created_millis,
            session_id,
            body,
        });
    }
    Ok(rows)
}

fn encode_event(e: &mut Encoder, ev: &NodeEvent) {
    match ev {
        NodeEvent::NewEntry { channel_id, row } => {
            e.array(8)
                .uint(T_NEW_ENTRY)
                .bytes(channel_id)
                .bytes(&row.entry_hash)
                .bytes(&row.author)
                .uint(row.created_millis)
                .text(&row.text)
                .uint(row.arrival)
                .uint(u64::from(row.late));
        }
        NodeEvent::WaitingForProfile => {
            e.array(1).uint(T_WAITING_FOR_PROFILE);
        }
        NodeEvent::CapabilityChanged { fingerprint, drive } => {
            e.array(3)
                .uint(T_CAPABILITY_CHANGED)
                .bytes(fingerprint)
                .uint(u64::from(*drive));
        }
        NodeEvent::SessionEntry {
            channel_id,
            session_id,
        } => {
            e.array(3)
                .uint(T_SESSION_ENTRY)
                .bytes(channel_id)
                .text(session_id);
        }
        NodeEvent::Shutdown => {
            e.array(1).uint(T_SHUTDOWN);
        }
        NodeEvent::ChannelOpened { channel_id } => {
            e.array(2).uint(T_CHANNEL_OPENED).bytes(channel_id);
        }
        NodeEvent::ChannelClosed { channel_id } => {
            e.array(2).uint(T_CHANNEL_CLOSED).bytes(channel_id);
        }
        NodeEvent::PeerJoined { channel_id, peer } => {
            e.array(3).uint(T_PEER_JOINED).bytes(channel_id).bytes(peer);
        }
        NodeEvent::KeyNotTaken {
            channel_id,
            peer,
            why,
        } => {
            e.array(4)
                .uint(T_KEY_NOT_TAKEN)
                .bytes(channel_id)
                .bytes(peer)
                .text(why);
        }
        NodeEvent::SenderKeyReceived {
            channel_id,
            peer,
            backfilled,
        } => {
            e.array(4)
                .uint(T_SENDER_KEY)
                .bytes(channel_id)
                .bytes(peer)
                .uint(*backfilled);
        }
        NodeEvent::Forwarding {
            channel_id,
            host,
            service_tag,
            local,
        } => {
            e.array(5)
                .uint(T_FORWARDING)
                .bytes(channel_id)
                .bytes(host)
                .text(service_tag)
                .text(&local.to_string());
        }
        NodeEvent::Stalled { what, millis } => {
            e.array(3).uint(T_STALLED).text(what).uint(*millis);
        }
        NodeEvent::PublishRefused {
            channel_id,
            what,
            why,
        } => {
            e.array(4)
                .uint(T_PUBLISH_REFUSED)
                .bytes(channel_id)
                .text(what)
                .text(why);
        }
        NodeEvent::PublishCured { channel_id, what } => {
            e.array(3)
                .uint(T_PUBLISH_CURED)
                .bytes(channel_id)
                .text(what);
        }
        NodeEvent::ConnectionNote { peer, note } => {
            e.array(3).uint(T_CONNECTION_NOTE).bytes(peer).text(note);
        }
        NodeEvent::NodeNote { note } => {
            e.array(2).uint(T_NODE_NOTE).text(note);
        }
        NodeEvent::NetworkChanged { summary } => {
            e.array(2).uint(T_NETWORK_CHANGED).text(summary);
        }
        NodeEvent::RetentionAboveRoom {
            channel_id,
            node,
            room,
        } => {
            e.array(4)
                .uint(T_RETENTION_ABOVE_ROOM)
                .bytes(channel_id)
                .uint(*node)
                .uint(*room);
        }
        NodeEvent::RoomEnded {
            channel_id,
            handed,
            members,
        } => {
            e.array(4)
                .uint(T_ROOM_ENDED)
                .bytes(channel_id)
                .uint(*handed as u64)
                .uint(*members as u64);
        }
        NodeEvent::RoomRemoved { channel_id } => {
            e.array(2).uint(T_ROOM_REMOVED).bytes(channel_id);
        }
        NodeEvent::HandshakesQueued {
            waited,
            most_waiting,
            most_running,
            refused,
            longest_ms,
        } => {
            e.array(6)
                .uint(T_HANDSHAKES_QUEUED)
                .uint(*waited as u64)
                .uint(*most_waiting as u64)
                .uint(*most_running as u64)
                .uint(*refused as u64)
                .uint(*longest_ms);
        }
        NodeEvent::SyncFailed {
            channel_id,
            peer,
            reason,
        } => {
            e.array(4)
                .uint(T_SYNC_FAILED)
                .bytes(channel_id)
                .bytes(peer)
                .text(reason);
        }
        NodeEvent::JoinFailed { reason } => {
            e.array(2).uint(T_JOIN_FAILED).text(reason);
        }
        NodeEvent::AddressNote { channel_id, note } => {
            e.array(3).uint(T_ADDRESS_NOTE).bytes(channel_id).text(note);
        }
        NodeEvent::AddressWithheld { channel_id, reason } => {
            e.array(3)
                .uint(T_ADDRESS_WITHHELD)
                .bytes(channel_id)
                .text(reason);
        }
        NodeEvent::RoomNotRemembered { channel_id, why } => {
            e.array(3)
                .uint(T_ROOM_NOT_REMEMBERED)
                .bytes(channel_id)
                .text(why);
        }
        NodeEvent::JoinSteps { joined, steps } => {
            e.array(3)
                .uint(T_JOIN_STEPS)
                .uint(u64::from(*joined))
                .text(steps);
        }
        NodeEvent::JoinStep { step } => {
            e.array(2).uint(T_JOIN_STEP).text(step);
        }
        NodeEvent::StillRelayed { peer, reason } => {
            e.array(3).uint(T_STILL_RELAYED).bytes(peer).text(reason);
        }
        NodeEvent::TunnelClosed { reason } => {
            e.array(2).uint(T_TUNNEL_CLOSED).text(reason);
        }
        NodeEvent::ProxyRefused { reason } => {
            e.array(2).uint(T_PROXY_REFUSED).text(reason);
        }
        NodeEvent::PeerUnreachable { peer, why } => {
            e.array(3).uint(T_PEER_UNREACHABLE).bytes(peer).text(why);
        }
        NodeEvent::ReachWithdrawn { channel_id, port } => {
            e.array(3)
                .uint(T_REACH_WITHDRAWN)
                .bytes(channel_id)
                .uint(u64::from(*port));
        }
        NodeEvent::InviteLink { channel_id, url } => {
            e.array(3).uint(T_INVITE_LINK).bytes(channel_id).text(url);
        }
        NodeEvent::Joined {
            channel_id,
            responder,
        } => {
            e.array(3).uint(T_JOINED).bytes(channel_id).bytes(responder);
        }
        NodeEvent::Consented { channel_id, target } => {
            e.array(3).uint(T_CONSENTED).bytes(channel_id).bytes(target);
        }
        NodeEvent::Revoked {
            channel_id,
            target,
            generation,
            rekeyed,
        } => {
            e.array(5)
                .uint(T_REVOKED)
                .bytes(channel_id)
                .bytes(target)
                .uint(*generation)
                .uint(*rekeyed);
        }
        NodeEvent::TunnelServed {
            channel_id,
            client,
            service_tag,
        } => {
            e.array(4)
                .uint(T_TUNNEL_SERVED)
                .bytes(channel_id)
                .bytes(client)
                .text(service_tag);
        }
        NodeEvent::ProxyUp {
            channel_id,
            hostname,
            bind,
        } => {
            e.array(4)
                .uint(T_PROXY_UP)
                .bytes(channel_id)
                .text(hostname)
                .text(&bind.to_string());
        }
        NodeEvent::Synced {
            channel_id,
            applied,
            rendered,
        } => {
            e.array(4)
                .uint(T_SYNCED)
                .bytes(channel_id)
                .uint(*applied)
                .uint(*rendered);
        }
    }
    // Deliberately no catch-all. `NodeEvent` is `#[non_exhaustive]`, but that
    // only obliges *other* crates; inside `vox-core` this match is exhaustive,
    // so adding a variant upstream breaks this build until it is given a codec
    // arm. A `_` here would instead drop the new event silently — the compiler
    // is a better guard than any runtime fallback.
}

fn decode_body(d: &mut Decoder<'_>, tag: u64, n: usize) -> Result<Frame> {
    let ev = match (tag, n) {
        (T_HELLO, 3) => {
            let protocol = d.uint().map_err(|_| Error::MalformedIpc("ipc hello"))?;
            let fp = d
                .bytes()
                .map_err(|_| Error::MalformedIpc("ipc hello identity"))?;
            let me = if fp.is_empty() {
                None
            } else {
                Some(
                    Digest32::try_from(fp)
                        .map_err(|_| Error::MalformedIpc("ipc hello identity length"))?,
                )
            };
            return Ok(Frame::Hello { protocol, me });
        }
        (crate::node::daemonipc::T_NODE_DETACHED, 2) => {
            let node = d
                .text()
                .map_err(|_| Error::MalformedIpc("ipc node detached"))?;
            return Ok(Frame::NodeDetached {
                node: crate::node::daemonipc::NodeName::parse(node)
                    .map_err(|_| Error::MalformedIpc("ipc node detached name"))?,
            });
        }
        (T_LAGGED, 2) => {
            return Ok(Frame::Lagged {
                missed: d.uint().map_err(|_| Error::MalformedIpc("ipc lagged"))?,
            })
        }
        (T_OK, 1) => return Ok(Frame::Ok),
        (T_JOINED_RECOVERING, 1) => return Ok(Frame::JoinedRecovering),
        (T_TRUSTED_KEY_PENDING, 1) => return Ok(Frame::TrustedKeyPending),
        (T_ERROR, 2) => {
            return Ok(Frame::Error {
                reason: d
                    .text()
                    .map_err(|_| Error::MalformedIpc("ipc error reason"))?
                    .to_owned(),
            })
        }
        (T_AGREEMENT, 2) => {
            let report = crate::node::agreestream::decode_report(d)?;
            return Ok(Frame::Agreement { report });
        }
        (T_COUNT, 3) => {
            let n = d.uint().map_err(|_| Error::MalformedIpc("ipc count"))?;
            let last = optional_digest(d)?;
            return Ok(Frame::Count { n, last });
        }
        (T_THREAD_SUMMARY, 5) => {
            let reply_count = d
                .uint()
                .map_err(|_| Error::MalformedIpc("ipc thread count"))?;
            let last_reply_millis = d
                .uint()
                .map_err(|_| Error::MalformedIpc("ipc thread time"))?;
            let n = d
                .array()
                .map_err(|_| Error::MalformedIpc("ipc thread authors"))?;
            if n > PAGE_ENTRIES {
                return Err(Error::MalformedIpc("ipc too many thread authors"));
            }
            let mut authors = Vec::with_capacity(n);
            for _ in 0..n {
                authors.push(digest(d)?);
            }
            let next_author = optional_digest(d)?;
            return Ok(Frame::ThreadSummary {
                reply_count,
                last_reply_millis,
                authors,
                next_author,
            });
        }
        (T_ROOM_DISPLAY_REVISION, 2) => {
            return Ok(Frame::RoomDisplayRevision {
                revision: digest(d)?,
            });
        }
        (T_UNREAD_SUMMARY, 7) => {
            let summary = crate::node::api::UnreadSummary {
                addressed: d.uint()?,
                urgent: d.uint()?,
                new: d.uint()?,
                coordination: d.uint()?,
                first: optional_digest(d)?,
                scan_limited: match d.uint()? {
                    0 => false,
                    1 => true,
                    _ => return Err(Error::MalformedIpc("unread summary limit")),
                },
            };
            let limit = crate::node::channel::UNREAD_LOOKED as u64;
            if summary.addressed > limit
                || summary.new > limit
                || summary.coordination > limit
                || summary.addressed + summary.new + summary.coordination > limit
                || summary.urgent > summary.addressed
            {
                return Err(Error::MalformedIpc("unread summary counts"));
            }
            return Ok(Frame::UnreadSummary { summary });
        }
        (T_WORK_BOARD, 2) => {
            let page = text(d, "work board page")?;
            return Ok(Frame::WorkBoard { page });
        }
        (T_FOOTERS, 3) => {
            let instance = d
                .bytes()?
                .try_into()
                .map_err(|_| Error::MalformedIpc("footer instance"))?;
            let n = d.array()?;
            if n > 128 {
                return Err(Error::MalformedIpc("footer count"));
            }
            let max = if n == 1 { 64 } else { 8 };
            let mut rows = Vec::with_capacity(n);
            for _ in 0..n {
                if d.array()? != 8 {
                    return Err(Error::MalformedIpc("footer row"));
                }
                let entry = digest(d)?;
                let present = match d.uint()? {
                    0 => false,
                    1 => true,
                    _ => return Err(Error::MalformedIpc("footer presence")),
                };
                let held = d.uint()?;
                let others = d.uint()?;
                let count = d.array()?;
                if count > max {
                    return Err(Error::MalformedIpc("footer readers"));
                }
                let mut read_by = Vec::with_capacity(count);
                for _ in 0..count {
                    read_by.push(digest(d)?);
                }
                let read_after = optional_digest(d)?;
                let count = d.array()?;
                if count > max {
                    return Err(Error::MalformedIpc("footer pullers"));
                }
                let mut pulled_by = Vec::with_capacity(count);
                for _ in 0..count {
                    pulled_by.push(digest(d)?);
                }
                let pulled_after = optional_u64(d)?;
                rows.push(crate::node::api::MessageFooter {
                    entry,
                    present,
                    read_by,
                    read_after,
                    held,
                    others,
                    pulled_by,
                    pulled_after,
                });
            }
            return Ok(Frame::Footers { instance, rows });
        }
        (T_ARRIVAL_HEAD, 2) => {
            return Ok(Frame::ArrivalHead {
                head: history_cursor(d)?,
            });
        }
        (T_THREAD_PAGE, 4) => {
            let Frame::Rows { rows } = decode_body(d, T_ROWS, 2)? else {
                return Err(Error::MalformedIpc("thread page rows"));
            };
            if rows.len() > PAGE_ENTRIES {
                return Err(Error::MalformedIpc("thread page row count"));
            }
            let before = optional_digest(d)?;
            let after = optional_digest(d)?;
            return Ok(Frame::ThreadPage {
                rows,
                before,
                after,
            });
        }
        (T_OPERATION_PAGE, 5) => {
            let Frame::Rows { rows } = decode_body(d, T_ROWS, 2)? else {
                return Err(Error::MalformedIpc("operation page rows"));
            };
            if rows.len() > PAGE_ENTRIES {
                return Err(Error::MalformedIpc("operation page row count"));
            }
            let next = order_cursor(d)?;
            let revision = d.uint()?;
            let conflict_at = optional_u64(d)?;
            return Ok(Frame::OperationPage {
                rows,
                next,
                revision,
                conflict_at,
            });
        }
        (T_ARRIVAL_PAGE, 4) => {
            let Frame::Rows { rows } = decode_body(d, T_ROWS, 2)? else {
                return Err(Error::MalformedIpc("arrival page rows"));
            };
            if rows.len() > PAGE_ENTRIES {
                return Err(Error::MalformedIpc("arrival page row count"));
            }
            let instance = d
                .bytes()?
                .try_into()
                .map_err(|_| Error::MalformedIpc("arrival page instance"))?;
            let next = match d.array()? {
                0 => None,
                1 => Some(history_cursor(d)?),
                _ => return Err(Error::MalformedIpc("arrival page continuation")),
            };
            if next.is_some_and(|cursor| cursor.instance != instance) {
                return Err(Error::MalformedIpc("arrival page cursor instance"));
            }
            return Ok(Frame::ArrivalPage {
                rows,
                instance,
                next,
            });
        }
        (T_HISTORY_DEMAND, 2) => {
            let text = d.text()?;
            if text.len() > 4096 {
                return Err(Error::MalformedIpc("history demand status bound"));
            }
            let status: crate::node::api::HistoryDemandStatus = serde_json::from_str(text)
                .map_err(|_| Error::MalformedIpc("history demand status"))?;
            if status.headers > 128
                || status.wire_bytes > crate::node::api::MAX_HISTORY_STATUS_WIRE_BYTES
                || status.detail.len() > 512
            {
                return Err(Error::MalformedIpc("history demand status limits"));
            }
            return Ok(Frame::HistoryDemand { status });
        }
        (T_ROOM_PAGE, 2) => {
            return Ok(Frame::GovernancePage {
                page: governance_page::page(d)?,
            })
        }
        (T_ROOM_PAGE, 4) => {
            let body = d
                .bytes()
                .map_err(|_| Error::MalformedIpc("ipc room page rows"))?;
            let mut inner = Decoder::new(body);
            if inner.array().ok() != Some(2) || inner.uint().ok() != Some(T_ROWS) {
                return Err(Error::MalformedIpc("ipc room page rows"));
            }
            let Frame::Rows { rows } = Frame::from_bytes(body)? else {
                return Err(Error::MalformedIpc("ipc room page rows"));
            };
            let older = d
                .uint()
                .map_err(|_| Error::MalformedIpc("ipc room page older"))?;
            let provisional = match d.uint() {
                Ok(0) => false,
                Ok(1) => true,
                _ => return Err(Error::MalformedIpc("ipc room page provisional")),
            };
            return Ok(Frame::RoomPage {
                rows,
                older,
                provisional,
            });
        }
        (T_MEMBER_HELLOS, 6) => {
            let instance = d
                .bytes()?
                .try_into()
                .map_err(|_| Error::MalformedIpc("member metadata instance"))?;
            let revision = digest(d)?;
            let unchanged = flag(d, "member metadata unchanged")?;
            let Frame::Rows { rows } = decode_body(d, T_ROWS, 2)? else {
                return Err(Error::MalformedIpc("member metadata rows"));
            };
            if rows.len() > MEMBER_HELLO_ROWS
                || rows
                    .iter()
                    .any(|row| row.owed || row.text.len() > crate::node::content::MAX_TEXT_LEN)
                || (rows.len() > 1
                    && rows
                        .iter()
                        .map(|row| row.text.len().saturating_add(ROW_OVERHEAD))
                        .sum::<usize>()
                        > rows_budget())
            {
                return Err(Error::MalformedIpc("member metadata page exceeds budget"));
            }
            let next = order_cursor(d)?;
            if unchanged && (!rows.is_empty() || next.is_some()) {
                return Err(Error::MalformedIpc("unchanged member metadata has rows"));
            }
            return Ok(Frame::MemberHellos(crate::node::api::MemberHelloPage {
                instance,
                revision,
                unchanged,
                rows,
                next,
            }));
        }
        (T_FILTERED_ROWS, 3) => {
            let Frame::Rows { rows } = decode_body(d, T_ROWS, 2)? else {
                return Err(Error::MalformedIpc("filtered rows"));
            };
            return Ok(Frame::FilteredRows {
                rows,
                next: optional_u64(d)?,
            });
        }
        (T_ROWS, 2) => {
            let n = d.array().map_err(|_| Error::MalformedIpc("ipc rows"))?;
            let mut rows = Vec::with_capacity(n.min(1024));
            for _ in 0..n {
                let arity = d.array().map_err(|_| Error::MalformedIpc("ipc row"))?;
                if arity != 7 {
                    return Err(Error::MalformedIpc("ipc row arity"));
                }
                rows.push(MessageRow {
                    entry_hash: digest(d)?,
                    author: digest(d)?,
                    created_millis: d.uint().map_err(|_| Error::MalformedIpc("ipc millis"))?,
                    text: d
                        .text()
                        .map_err(|_| Error::MalformedIpc("ipc text"))?
                        .to_owned(),
                    arrival: d
                        .uint()
                        .map_err(|_| Error::MalformedBundle("ipc arrival"))?,
                    late: flag(d, "ipc late")?,
                    owed: flag(d, "ipc owed")?,
                });
            }
            return Ok(Frame::Rows { rows });
        }
        (T_ORDER_ROWS, 4) => {
            let n = d.array().map_err(|_| Error::MalformedBundle("ipc order"))?;
            let mut entries = Vec::with_capacity(n.min(1024));
            for _ in 0..n {
                if d.array()
                    .map_err(|_| Error::MalformedBundle("ipc order entry"))?
                    != 2
                {
                    return Err(Error::MalformedBundle("ipc order entry arity"));
                }
                let h = digest(d)?;
                let clock = d
                    .uint()
                    .map_err(|_| Error::MalformedBundle("ipc order clock"))?;
                entries.push((h, clock));
            }
            let next = order_cursor(d)?;
            let revision = d
                .uint()
                .map_err(|_| Error::MalformedIpc("order revision"))?;
            return Ok(Frame::Order {
                entries,
                next,
                revision,
            });
        }
        (T_LINK_PREVIEW, 4) => {
            let node = digest(d)?;
            let n = d.array()?;
            if n > crate::node::link::MAX_LINK_ANCHORS {
                return Err(Error::MalformedIpc("link preview route count"));
            }
            let mut routes = Vec::with_capacity(n);
            for _ in 0..n {
                routes.push(crate::nat::bootstrap::BootstrapNode::decode_from(d)?);
            }
            let omitted = d.uint()?;
            if omitted > crate::nat::bootstrap::MAX_BOOTSTRAP_NODES as u64 {
                return Err(Error::MalformedIpc("link preview omitted count"));
            }
            return Ok(Frame::LinkPreview {
                node,
                routes,
                omitted: omitted as usize,
            });
        }
        (T_ROOM_ANCHORS_CONFIG, 2) => {
            return Ok(Frame::RoomAnchors {
                anchors: crate::nat::bootstrap::BootstrapSet::from_bytes(d.bytes()?)?,
            });
        }
        (T_MEMBERS, 2) => {
            let n = d.array().map_err(|_| Error::MalformedIpc("ipc members"))?;
            let mut members = Vec::with_capacity(n.min(1024));
            for _ in 0..n {
                members.push(digest(d)?);
            }
            return Ok(Frame::Members { members });
        }
        (T_MEMBER_OBSERVATION, 6) => {
            let instance = d
                .bytes()?
                .try_into()
                .map_err(|_| Error::MalformedIpc("ipc member observation instance"))?;
            let count = d
                .array()
                .map_err(|_| Error::MalformedIpc("ipc observation members"))?;
            let mut members = Vec::with_capacity(count.min(1024));
            for _ in 0..count {
                members.push(digest(d)?);
            }
            let count = d
                .array()
                .map_err(|_| Error::MalformedIpc("ipc observation consents"))?;
            let mut inbound = Vec::with_capacity(count.min(1024));
            for _ in 0..count {
                inbound.push(digest(d)?);
            }
            let count = d
                .array()
                .map_err(|_| Error::MalformedIpc("ipc observation key waits"))?;
            let mut waits = Vec::with_capacity(count.min(1024));
            for _ in 0..count {
                if d.array()
                    .map_err(|_| Error::MalformedIpc("ipc observation key wait"))?
                    != 2
                {
                    return Err(Error::MalformedIpc("ipc observation key wait"));
                }
                waits.push((digest(d)?, text(d, "ipc observation key wait reason")?));
            }
            let failure = text(d, "ipc observation failure")?;
            return Ok(Frame::MemberObservation {
                instance,
                members,
                inbound,
                waits,
                failure,
            });
        }
        (T_KEY_WAITS, 2) => {
            let n = d
                .array()
                .map_err(|_| Error::MalformedIpc("ipc key waits"))?;
            let mut waits = Vec::with_capacity(n.min(1024));
            for _ in 0..n {
                if d.array().map_err(|_| Error::MalformedIpc("ipc key wait"))? != 2 {
                    return Err(Error::MalformedIpc("ipc key wait"));
                }
                let m = digest(d)?;
                waits.push((m, text(d, "ipc key wait why")?));
            }
            return Ok(Frame::KeyWaits { waits });
        }
        (T_OWN_RETENTION, 3) => {
            return Ok(Frame::OwnRetention {
                own: d
                    .uint()
                    .map_err(|_| Error::MalformedIpc("ipc own retention"))?,
                room: d
                    .uint()
                    .map_err(|_| Error::MalformedIpc("ipc room retention"))?,
            });
        }
        (T_CONSENTS, 3) => {
            let mut set = |what: &'static str| -> Result<Vec<Digest32>> {
                let n = d.array().map_err(|_| Error::MalformedIpc(what))?;
                let mut out = Vec::with_capacity(n.min(1024));
                for _ in 0..n {
                    out.push(digest(d)?);
                }
                Ok(out)
            };
            let outbound = set("ipc trust grants outbound")?;
            let inbound = set("ipc trust grants inbound")?;
            return Ok(Frame::MemberConsents { outbound, inbound });
        }
        (T_BOUND, 2) => {
            return Ok(Frame::Bound {
                local: text(d, "ipc bound address")?,
            });
        }
        (T_LINK, 2) => {
            return Ok(Frame::Link {
                url: text(d, "ipc link")?,
                note: String::new(),
            });
        }
        (T_LINK, 3) => {
            return Ok(Frame::Link {
                url: text(d, "ipc link")?,
                note: text(d, "ipc link note")?,
            });
        }
        (T_ROOMS, 2) => {
            let n = d.array().map_err(|_| Error::MalformedIpc("ipc rooms"))?;
            let mut rooms = Vec::with_capacity(n.min(1024));
            for _ in 0..n {
                let arity = d.array().map_err(|_| Error::MalformedIpc("ipc room"))?;
                if arity != 8 {
                    return Err(Error::MalformedIpc("ipc room arity"));
                }
                let id = digest(d)?;
                let name = d
                    .text()
                    .map_err(|_| Error::MalformedIpc("ipc room name"))?
                    .to_owned();
                let open = d.uint().map_err(|_| Error::MalformedIpc("ipc room open"))? != 0;
                let over = d
                    .text()
                    .map_err(|_| Error::MalformedIpc("ipc room over"))?
                    .to_owned();
                let preparing = d
                    .uint()
                    .map_err(|_| Error::MalformedIpc("ipc room preparing"))?
                    != 0;
                let what = d
                    .text()
                    .map_err(|_| Error::MalformedIpc("ipc room waiting"))?;
                let since = d
                    .uint()
                    .map_err(|_| Error::MalformedIpc("ipc room waiting since"))?;
                let waiting = (!what.is_empty()).then(|| (what.to_owned(), since));
                let failure = d
                    .text()
                    .map_err(|_| Error::MalformedIpc("ipc room open failure"))?;
                let open_failure = (!failure.is_empty()).then(|| failure.to_owned());
                if open && preparing || open_failure.is_some() && (open || preparing) {
                    return Err(Error::MalformedIpc("ipc room availability"));
                }
                rooms.push((id, name, open, over, preparing, waiting, open_failure));
            }
            return Ok(Frame::Rooms { rooms });
        }
        (T_SERVICES, 6) => {
            let room = text(d, "ipc services room")?;
            let count = d
                .array()
                .map_err(|_| Error::MalformedIpc("ipc services array"))?;
            let mut services = Vec::with_capacity(count.min(1024));
            for _ in 0..count {
                let arity = d
                    .array()
                    .map_err(|_| Error::MalformedIpc("ipc service row"))?;
                if arity != 2 {
                    return Err(Error::MalformedIpc("ipc service row arity"));
                }
                services.push((text(d, "ipc service tag")?, text(d, "ipc service address")?));
            }
            let count = d
                .array()
                .map_err(|_| Error::MalformedIpc("ipc shared array"))?;
            if count > 64 {
                return Err(Error::MalformedIpc("ipc shared page bound"));
            }
            let mut shared = Vec::with_capacity(count);
            for _ in 0..count {
                if d.array()
                    .map_err(|_| Error::MalformedIpc("ipc shared row"))?
                    != 7
                {
                    return Err(Error::MalformedIpc("ipc shared row arity"));
                }
                let address = text(d, "ipc shared address")?;
                let canonical = text(d, "ipc shared canonical address")?;
                let by = text(d, "ipc shared sharer")?;
                let udp = d
                    .uint()
                    .map_err(|_| Error::MalformedIpc("ipc shared udp"))?
                    != 0;
                let kind = text(d, "ipc shared kind")?;
                let trusts_you = d
                    .uint()
                    .map_err(|_| Error::MalformedIpc("ipc shared trusts you"))?
                    != 0;
                let online = d
                    .uint()
                    .map_err(|_| Error::MalformedIpc("ipc shared online"))?
                    != 0;
                shared.push(SharedService {
                    address,
                    canonical,
                    by,
                    udp,
                    kind,
                    trusts_you,
                    online,
                });
            }
            return Ok(Frame::Services {
                room,
                services,
                shared,
                next: governance_page::pair(d)?,
                revision: d.uint()?,
            });
        }
        (T_SHARES, 2) => {
            let count = d
                .array()
                .map_err(|_| Error::MalformedIpc("ipc shares array"))?;
            let mut shares = Vec::with_capacity(count.min(1024));
            for _ in 0..count {
                if d.array()
                    .map_err(|_| Error::MalformedIpc("ipc share row"))?
                    != 7
                {
                    return Err(Error::MalformedIpc("ipc share row arity"));
                }
                let tag = text(d, "ipc share tag")?;
                let name = text(d, "ipc share name")?;
                let size = d
                    .uint()
                    .map_err(|_| Error::MalformedIpc("ipc share size"))?;
                let sha256 = text(d, "ipc share sha256")?;
                let entry = text(d, "ipc share entry")?;
                let fetched = d
                    .uint()
                    .map_err(|_| Error::MalformedIpc("ipc share fetched"))?;
                let files = d
                    .uint()
                    .map_err(|_| Error::MalformedIpc("ipc share files"))?;
                shares.push(crate::node::shares::ShareRow {
                    tag,
                    name,
                    size,
                    sha256,
                    entry,
                    fetched,
                    files,
                });
            }
            return Ok(Frame::Shares { shares });
        }
        (T_ENDED_ROOMS, 3) => {
            let count = d
                .array()
                .map_err(|_| Error::MalformedIpc("ipc ended rooms array"))?;
            if count > crate::node::ended_rooms::KEPT {
                return Err(Error::MalformedIpc("ipc ended rooms count"));
            }
            let mut rooms = Vec::with_capacity(count);
            for _ in 0..count {
                if d.array()
                    .map_err(|_| Error::MalformedIpc("ipc ended room"))?
                    != 5
                {
                    return Err(Error::MalformedIpc("ipc ended room arity"));
                }
                let channel_id = digest(d)?;
                let name = text(d, "ipc ended room name")?;
                let by = d
                    .bytes()
                    .map_err(|_| Error::MalformedIpc("ipc ended room by"))?;
                let by = if by.is_empty() {
                    None
                } else {
                    Some(
                        Digest32::try_from(by)
                            .map_err(|_| Error::MalformedIpc("ipc ended room by length"))?,
                    )
                };
                let ended_ms = d
                    .uint()
                    .map_err(|_| Error::MalformedIpc("ipc ended room ended"))?;
                let noted_ms = d
                    .uint()
                    .map_err(|_| Error::MalformedIpc("ipc ended room noted"))?;
                rooms.push(crate::node::ended_rooms::EndedRoom {
                    channel_id,
                    name: (!name.is_empty()).then_some(name),
                    by,
                    ended_ms,
                    noted_ms,
                });
            }
            let count = d
                .array()
                .map_err(|_| Error::MalformedIpc("ipc leaving rooms array"))?;
            if count > 4096 {
                return Err(Error::MalformedIpc("ipc leaving rooms count"));
            }
            let mut leaving = Vec::with_capacity(count);
            for _ in 0..count {
                if d.array()
                    .map_err(|_| Error::MalformedIpc("ipc leaving room"))?
                    != 2
                {
                    return Err(Error::MalformedIpc("ipc leaving room arity"));
                }
                let channel_id = digest(d)?;
                let name = text(d, "ipc leaving room name")?;
                leaving.push(crate::node::api::LeavingRoom {
                    channel_id,
                    name: (!name.is_empty()).then_some(name),
                });
            }
            return Ok(Frame::EndedRooms { rooms, leaving });
        }
        (T_OMP_MEDIA, 3) => {
            let bytes = d.bytes()?.to_vec();
            if bytes.len() > 64 * 1024 {
                return Err(Error::MalformedIpc("media page exceeds its bound"));
            }
            let cursor = text(d, "media cursor")?;
            return Ok(Frame::OmpMedia {
                bytes,
                cursor: (!cursor.is_empty()).then_some(cursor),
            });
        }
        (T_APPENDED, 2) => {
            let entry = digest(d)?;
            return Ok(Frame::Appended { entry });
        }
        (T_SESSION_ROWS, 2) => {
            let rows = decode_session_rows(d)?;
            return Ok(Frame::SessionEntries { rows });
        }
        (T_SESSION_PAGE, 5) => {
            let rows = decode_session_rows(d)?;
            let older = d
                .uint()
                .map_err(|_| Error::MalformedIpc("ipc session page older"))?;
            let instance = d
                .bytes()?
                .try_into()
                .map_err(|_| Error::MalformedIpc("Session room instance"))?;
            let catching_up = flag(d, "ipc session page catching up")?;
            return Ok(Frame::SessionPage {
                rows,
                older,
                instance,
                catching_up,
            });
        }
        (T_SESSION_PAGE_GAP, 7) => {
            let rows = decode_session_rows(d)?;
            let older = d.uint()?;
            let instance = d
                .bytes()?
                .try_into()
                .map_err(|_| Error::MalformedIpc("Session room instance"))?;
            let gap_revision = d.uint()?;
            let gap_status = read_session_gap_status(d)?;
            let catching_up = flag(d, "ipc session page catching up")?;
            return Ok(Frame::SessionPageWithGap {
                rows,
                older,
                instance,
                gap_revision,
                gap_status,
                catching_up,
            });
        }
        (T_PULLED, 2) => {
            let path = text(d, "ipc pulled path")?;
            return Ok(Frame::Pulled { path });
        }
        (T_PULL_STATES, 2) => {
            use crate::node::pulls::PullState;
            let count = d
                .array()
                .map_err(|_| Error::MalformedIpc("ipc pull states array"))?;
            let mut states = Vec::with_capacity(count.min(1024));
            for _ in 0..count {
                if d.array()
                    .map_err(|_| Error::MalformedIpc("ipc pull state row"))?
                    != 5
                {
                    return Err(Error::MalformedIpc("ipc pull state arity"));
                }
                let entry = digest(d)?;
                let kind = d
                    .uint()
                    .map_err(|_| Error::MalformedIpc("ipc pull state kind"))?;
                let bytes = d
                    .uint()
                    .map_err(|_| Error::MalformedIpc("ipc pull state bytes"))?;
                let of = d
                    .uint()
                    .map_err(|_| Error::MalformedIpc("ipc pull state size"))?;
                let why = text(d, "ipc pull state why")?;
                let state = match kind {
                    0 => PullState::Pulling { bytes, of },
                    1 => PullState::Waiting { why },
                    2 => PullState::Failed { why },
                    _ => return Err(Error::MalformedIpc("ipc pull state kind")),
                };
                states.push((entry, state));
            }
            return Ok(Frame::PullStates { states });
        }
        (T_SESSIONS, 2) => {
            let sessions = crate::node::sessions::read_rows(d)?;
            return Ok(Frame::Sessions { sessions });
        }
        (T_SESSIONS_PAGE, 6) => {
            let bad = || Error::MalformedIpc("ipc session summary");
            let sessions = crate::node::sessions::read_rows_bounded(d, SESSIONS_PAGE_ROWS)?;
            let n = d.array().map_err(|_| bad())?;
            if n != sessions.len() {
                return Err(bad());
            }
            let mut summaries = Vec::with_capacity(n);
            for session in &sessions {
                match d.array().map_err(|_| bad())? {
                    // A drivable row without a summary is one whose author is still being
                    // read: checked against `refreshing` below.
                    0 => summaries.push(None),
                    3 if session.can_drive => {
                        let entries = d.uint().map_err(|_| bad())?;
                        let newest = optional_digest(d)?;
                        let waiting =
                            u32::try_from(d.uint().map_err(|_| bad())?).map_err(|_| bad())?;
                        summaries.push(Some(SessionSummary {
                            entries,
                            newest,
                            waiting,
                        }));
                    }
                    _ => return Err(bad()),
                }
            }
            let more = flag(d, "ipc sessions page more")?;
            // At most one member per held drive key; a page never names more members
            // than a room can hold, so the count is bounded before anything is reserved.
            let n = d
                .array()
                .map_err(|_| Error::MalformedIpc("ipc sessions page refreshing"))?;
            if n > SESSIONS_PAGE_REFRESHING {
                return Err(Error::MalformedIpc("ipc sessions page refreshing count"));
            }
            let mut refreshing = Vec::with_capacity(n);
            for _ in 0..n {
                refreshing.push(digest(d)?);
            }
            // A row shows its last decided drive while its author is being read, with no
            // summary until that author is decided (ADR-056 D-4); any other drivable row has
            // one.
            if sessions.iter().zip(&summaries).any(|(session, summary)| {
                session.can_drive && summary.is_none() && !refreshing.contains(&session.node)
            }) {
                return Err(bad());
            }
            let provisional = flag(d, "ipc sessions page provisional")?;
            return Ok(Frame::SessionsPage {
                sessions,
                summaries,
                more,
                refreshing,
                provisional,
            });
        }
        (T_SESSION_SELECTION_REVISION, 2) => {
            return Ok(Frame::SessionSelectionRevision {
                revision: digest(d)?,
            });
        }
        (T_SESSIONS_PENDING, 4) => {
            let count = d.array()?;
            if count > 64 {
                return Err(Error::MalformedIpc("Session pending page count"));
            }
            let mut targets = Vec::with_capacity(count);
            for _ in 0..count {
                if d.array()? != 4 {
                    return Err(Error::MalformedIpc("Session pending target"));
                }
                let node = digest(d)?;
                let id = d.text()?;
                if id.is_empty() || id.len() > crate::node::content::MAX_SESSION_ID_LEN {
                    return Err(Error::MalformedIpc("Session pending id"));
                }
                let id = id.to_owned();
                let opening = digest(d)?;
                let entry = digest(d)?;
                targets.push(crate::node::sessions::PendingTarget {
                    node,
                    id,
                    opening,
                    entry,
                });
            }
            let next = read_pending_cursor(d)?;
            let catching_up = flag(d, "ipc Session pending catching up")?;
            return Ok(Frame::SessionsPendingPage {
                targets,
                next,
                catching_up,
            });
        }
        (T_SESSIONS_WAITING, 3) => {
            let waiting = d.uint()?;
            let catching_up = flag(d, "ipc Session waiting catching up")?;
            return Ok(Frame::SessionsWaiting {
                waiting,
                catching_up,
            });
        }
        (T_SESSION_LIFECYCLE, 4) => {
            let sessions = crate::node::sessions::read_rows_bounded(d, SESSIONS_PAGE_ROWS)?;
            let n = d.array()?;
            if n != sessions.len() || n > SESSIONS_PAGE_ROWS {
                return Err(Error::MalformedIpc("Session lifecycle rows"));
            }
            let mut rows = Vec::with_capacity(n);
            for session in sessions {
                let cursor = read_lifecycle_cursor(d)?;
                if cursor.opening != session.opening
                    || Some(cursor.at_millis)
                        != if cursor.ended {
                            session.ended_millis
                        } else {
                            Some(session.opened_millis)
                        }
                {
                    return Err(Error::MalformedIpc("Session lifecycle row binding"));
                }
                rows.push(crate::node::sessions::LifecycleRow { session, cursor });
            }
            let older = flag(d, "Session lifecycle older")?;
            return Ok(Frame::SessionLifecyclePage { rows, older });
        }
        (T_DECISIONS, 2) => {
            let bad = || Error::MalformedIpc("ipc decisions");
            let n = d.array().map_err(|_| bad())?;
            let mut events = Vec::with_capacity(n.min(1_024));
            for _ in 0..n {
                if d.array().map_err(|_| bad())? != 7 {
                    return Err(bad());
                }
                let at_ms = d.uint().map_err(|_| bad())?;
                let asked = text(d, "ipc decision asked")?;
                let by = text(d, "ipc decision by")?;
                let alias = match d.array().map_err(|_| bad())? {
                    0 => None,
                    1 => Some(text(d, "ipc decision alias")?),
                    _ => return Err(bad()),
                };
                let decided = text(d, "ipc decision decided")?;
                let why = text(d, "ipc decision why")?;
                let room = match d.array().map_err(|_| bad())? {
                    0 => None,
                    1 => Some(text(d, "ipc decision room")?),
                    _ => return Err(bad()),
                };
                events.push(crate::node::decisions::Event {
                    at_ms,
                    asked,
                    by,
                    alias,
                    decided,
                    why,
                    room,
                });
            }
            return Ok(Frame::Decisions { events });
        }
        (T_INDIVIDUAL_TRUST, 3) => {
            return Ok(Frame::IndividualTrustEligibility {
                can_manage: flag(d, "ipc individual trust eligibility")?,
                reason: text(d, "ipc individual trust reason")?,
            });
        }
        (T_OFFERS, 2) => {
            let offers = crate::node::offers::read_offers(d)?;
            return Ok(Frame::Offers { offers });
        }
        (T_PRESENTED, 2) => {
            let n = d.array()?;
            if n > 4096 {
                return Err(Error::MalformedIpc("too many presented names"));
            }
            let mut entries = Vec::with_capacity(n);
            for _ in 0..n {
                if d.array()? != 2 {
                    return Err(Error::MalformedIpc("presented name"));
                }
                entries.push((digest(d)?, d.text()?.to_owned()));
            }
            return Ok(Frame::Presented { entries });
        }
        (T_PEER_SOFTWARE, 3) => {
            let application_release = crate::node::presentation::read_field(d)?;
            let n = d.array()?;
            if n > PAGE_ENTRIES {
                return Err(Error::MalformedIpc("peer software page too large"));
            }
            let mut entries = Vec::with_capacity(n);
            let mut previous = None;
            for _ in 0..n {
                if d.array()? != 2 {
                    return Err(Error::MalformedIpc("peer software row"));
                }
                let peer = digest(d)?;
                if previous.is_some_and(|p| p >= peer) {
                    return Err(Error::MalformedIpc("peer software page not sorted"));
                }
                previous = Some(peer);
                let software = if d.null() {
                    None
                } else {
                    if d.array()? != 3 {
                        return Err(Error::MalformedIpc("peer software metadata"));
                    }
                    let release = crate::node::presentation::read_field(d)?;
                    let history_protocol = d.uint()?;
                    let claim_rules = crate::node::presentation::read_field(d)?;
                    Some(crate::node::api::PeerSoftware {
                        application: crate::node::actor::ApplicationInfo {
                            release,
                            claim_rules,
                        },
                        history_protocol,
                    })
                };
                entries.push((peer, software));
            }
            return Ok(Frame::PeerSoftware {
                application_release,
                entries,
            });
        }
        (T_TRUSTED, 2) => {
            let count = d
                .array()
                .map_err(|_| Error::MalformedIpc("ipc trusted array"))?;
            let mut entries = Vec::with_capacity(count.min(1024));
            for _ in 0..count {
                let arity = d
                    .array()
                    .map_err(|_| Error::MalformedIpc("ipc trusted row"))?;
                if arity != 3 {
                    return Err(Error::MalformedIpc("ipc trusted row arity"));
                }
                let id = digest(d)?;
                let petname = d
                    .text()
                    .map_err(|_| Error::MalformedIpc("ipc trusted petname"))?
                    .to_owned();
                let capability = if flag(d, "ipc trusted capability")? {
                    crate::node::trust::Capability::ReadDrive
                } else {
                    crate::node::trust::Capability::Read
                };
                entries.push((id, petname, capability));
            }
            return Ok(Frame::Trusted { entries });
        }
        (T_NEW_ENTRY, 8) => {
            let channel_id = digest(d)?;
            let entry_hash = digest(d)?;
            let author = digest(d)?;
            let created_millis = d.uint().map_err(|_| Error::MalformedIpc("ipc millis"))?;
            let text = d
                .text()
                .map_err(|_| Error::MalformedIpc("ipc text"))?
                .to_owned();
            let arrival = d
                .uint()
                .map_err(|_| Error::MalformedBundle("ipc arrival"))?;
            let late = flag(d, "ipc late")?;
            NodeEvent::NewEntry {
                channel_id,
                row: MessageRow {
                    entry_hash,
                    author,
                    created_millis,
                    text,
                    arrival,
                    late,
                    owed: false,
                },
            }
        }
        (T_WAITING_FOR_PROFILE, 1) => NodeEvent::WaitingForProfile,
        (T_SHUTDOWN, 1) => NodeEvent::Shutdown,
        (T_CHANNEL_OPENED, 2) => NodeEvent::ChannelOpened {
            channel_id: digest(d)?,
        },
        (T_CAPABILITY_CHANGED, 3) => NodeEvent::CapabilityChanged {
            fingerprint: digest(d)?,
            drive: flag(d, "ipc event drive")?,
        },
        (T_SESSION_ENTRY, 3) => NodeEvent::SessionEntry {
            channel_id: digest(d)?,
            session_id: text(d, "ipc event session id")?,
        },
        (T_CHANNEL_CLOSED, 2) => NodeEvent::ChannelClosed {
            channel_id: digest(d)?,
        },
        (T_PEER_JOINED, 3) => NodeEvent::PeerJoined {
            channel_id: digest(d)?,
            peer: digest(d)?,
        },
        (T_KEY_NOT_TAKEN, 4) => NodeEvent::KeyNotTaken {
            channel_id: digest(d)?,
            peer: digest(d)?,
            why: d
                .text()
                .map_err(|_| Error::MalformedIpc("ipc why"))?
                .to_owned(),
        },
        (T_SENDER_KEY, 4) => NodeEvent::SenderKeyReceived {
            channel_id: digest(d)?,
            peer: digest(d)?,
            backfilled: d.uint().map_err(|_| Error::MalformedIpc("ipc n"))?,
        },
        (T_FORWARDING, 5) => NodeEvent::Forwarding {
            channel_id: digest(d)?,
            host: digest(d)?,
            service_tag: d
                .text()
                .map_err(|_| Error::MalformedIpc("ipc tag"))?
                .to_owned(),
            local: addr(d)?,
        },
        (T_STALLED, 3) => NodeEvent::Stalled {
            what: d
                .text()
                .map_err(|_| Error::MalformedIpc("ipc stall what"))?
                .to_owned(),
            millis: d.uint().map_err(|_| Error::MalformedIpc("ipc stall ms"))?,
        },
        (T_SYNC_FAILED, 4) => NodeEvent::SyncFailed {
            channel_id: digest(d)?,
            peer: digest(d)?,
            reason: d
                .text()
                .map_err(|_| Error::MalformedIpc("ipc sync failed reason"))?
                .to_owned(),
        },
        (T_ROOM_NOT_REMEMBERED, 3) => NodeEvent::RoomNotRemembered {
            channel_id: digest(d)?,
            why: d
                .text()
                .map_err(|_| Error::MalformedIpc("ipc room not remembered why"))?
                .to_owned(),
        },
        (T_ROOM_ENDED, 4) => NodeEvent::RoomEnded {
            channel_id: digest(d)?,
            handed: usize::try_from(
                d.uint()
                    .map_err(|_| Error::MalformedIpc("ipc room quiet"))?,
            )
            .unwrap_or(usize::MAX),
            members: usize::try_from(
                d.uint()
                    .map_err(|_| Error::MalformedIpc("ipc room quiet"))?,
            )
            .unwrap_or(usize::MAX),
        },
        (T_ROOM_REMOVED, 2) => NodeEvent::RoomRemoved {
            channel_id: digest(d)?,
        },
        (T_HANDSHAKES_QUEUED, 6) => {
            let mut count = |what| {
                d.uint()
                    .ok()
                    .and_then(|n| usize::try_from(n).ok())
                    .ok_or(Error::MalformedIpc(what))
            };
            NodeEvent::HandshakesQueued {
                waited: count("ipc handshakes waited")?,
                most_waiting: count("ipc handshakes most waiting")?,
                most_running: count("ipc handshakes most running")?,
                refused: count("ipc handshakes refused")?,
                longest_ms: d
                    .uint()
                    .map_err(|_| Error::MalformedIpc("ipc handshakes longest"))?,
            }
        }
        (T_ADDRESS_NOTE, 3) => NodeEvent::AddressNote {
            channel_id: digest(d)?,
            note: d
                .text()
                .map_err(|_| Error::MalformedIpc("ipc address note"))?
                .to_owned(),
        },
        (T_ADDRESS_WITHHELD, 3) => NodeEvent::AddressWithheld {
            channel_id: digest(d)?,
            reason: d
                .text()
                .map_err(|_| Error::MalformedIpc("ipc address withheld"))?
                .to_owned(),
        },
        (T_RETENTION_ABOVE_ROOM, 4) => NodeEvent::RetentionAboveRoom {
            channel_id: digest(d)?,
            node: d
                .uint()
                .map_err(|_| Error::MalformedIpc("ipc retention node"))?,
            room: d
                .uint()
                .map_err(|_| Error::MalformedIpc("ipc retention room"))?,
        },
        (T_CONNECTION_NOTE, 3) => NodeEvent::ConnectionNote {
            peer: digest(d)?,
            note: d
                .text()
                .map_err(|_| Error::MalformedIpc("ipc connection note"))?
                .to_owned(),
        },
        (T_NODE_NOTE, 2) => NodeEvent::NodeNote {
            note: d
                .text()
                .map_err(|_| Error::MalformedIpc("ipc node note"))?
                .to_owned(),
        },
        (T_NETWORK_CHANGED, 2) => NodeEvent::NetworkChanged {
            summary: d
                .text()
                .map_err(|_| Error::MalformedIpc("ipc network changed"))?
                .to_owned(),
        },
        (T_PUBLISH_CURED, 3) => NodeEvent::PublishCured {
            channel_id: digest(d)?,
            what: d
                .text()
                .map_err(|_| Error::MalformedIpc("ipc publish cured what"))?
                .to_owned(),
        },
        (T_PUBLISH_REFUSED, 4) => NodeEvent::PublishRefused {
            channel_id: digest(d)?,
            what: d
                .text()
                .map_err(|_| Error::MalformedIpc("ipc publish what"))?
                .to_owned(),
            why: d
                .text()
                .map_err(|_| Error::MalformedIpc("ipc publish why"))?
                .to_owned(),
        },
        (T_JOIN_STEPS, 3) => NodeEvent::JoinSteps {
            joined: match d.uint()? {
                0 => false,
                1 => true,
                _ => return Err(Error::MalformedIpc("ipc join steps flag")),
            },
            steps: d
                .text()
                .map_err(|_| Error::MalformedIpc("ipc join steps"))?
                .to_owned(),
        },
        (T_JOIN_STEP, 2) => NodeEvent::JoinStep {
            step: d
                .text()
                .map_err(|_| Error::MalformedIpc("ipc join step"))?
                .to_owned(),
        },
        (T_JOIN_FAILED, 2) => NodeEvent::JoinFailed {
            reason: d
                .text()
                .map_err(|_| Error::MalformedIpc("ipc join reason"))?
                .to_owned(),
        },
        (T_STILL_RELAYED, 3) => NodeEvent::StillRelayed {
            peer: digest(d)?,
            reason: d
                .text()
                .map_err(|_| Error::MalformedIpc("ipc relayed reason"))?
                .to_owned(),
        },
        (T_PROXY_REFUSED, 2) => NodeEvent::ProxyRefused {
            reason: d
                .text()
                .map_err(|_| Error::MalformedIpc("ipc proxy refusal reason"))?
                .to_owned(),
        },
        (T_TUNNEL_CLOSED, 2) => NodeEvent::TunnelClosed {
            reason: d
                .text()
                .map_err(|_| Error::MalformedIpc("ipc tunnel close reason"))?
                .to_owned(),
        },
        (T_PEER_UNREACHABLE, 3) => NodeEvent::PeerUnreachable {
            peer: digest(d)?,
            why: d
                .text()
                .map_err(|_| Error::MalformedIpc("ipc unreachable reason"))?
                .to_owned(),
        },
        (T_REACH_WITHDRAWN, 3) => NodeEvent::ReachWithdrawn {
            channel_id: digest(d)?,
            port: u16::try_from(d.uint().map_err(|_| Error::MalformedIpc("ipc port"))?)
                .map_err(|_| Error::MalformedIpc("ipc port range"))?,
        },
        (T_INVITE_LINK, 3) => NodeEvent::InviteLink {
            channel_id: digest(d)?,
            url: d
                .text()
                .map_err(|_| Error::MalformedIpc("ipc url"))?
                .to_owned(),
        },
        (T_JOINED, 3) => NodeEvent::Joined {
            channel_id: digest(d)?,
            responder: digest(d)?,
        },
        (T_CONSENTED, 3) => NodeEvent::Consented {
            channel_id: digest(d)?,
            target: digest(d)?,
        },
        (T_REVOKED, 5) => NodeEvent::Revoked {
            channel_id: digest(d)?,
            target: digest(d)?,
            generation: d.uint().map_err(|_| Error::MalformedIpc("ipc gen"))?,
            rekeyed: d.uint().map_err(|_| Error::MalformedIpc("ipc rekeyed"))?,
        },
        (T_TUNNEL_SERVED, 4) => NodeEvent::TunnelServed {
            channel_id: digest(d)?,
            client: digest(d)?,
            service_tag: d
                .text()
                .map_err(|_| Error::MalformedIpc("ipc tag"))?
                .to_owned(),
        },
        (T_PROXY_UP, 4) => NodeEvent::ProxyUp {
            channel_id: digest(d)?,
            hostname: d
                .text()
                .map_err(|_| Error::MalformedIpc("ipc host"))?
                .to_owned(),
            bind: addr(d)?,
        },
        (T_SYNCED, 4) => NodeEvent::Synced {
            channel_id: digest(d)?,
            applied: d.uint().map_err(|_| Error::MalformedIpc("ipc applied"))?,
            rendered: d.uint().map_err(|_| Error::MalformedIpc("ipc rendered"))?,
        },
        _ => return Err(Error::MalformedIpc("ipc frame unknown tag")),
    };
    Ok(Frame::Event(ev))
}

// ---- transport -------------------------------------------------------------

/// The largest frame body [`read_frame`] reads past when it is over the limit: a length larger is
/// not a frame anyone sent.
const DRAIN_AT_MOST: usize = 64 * MAX_FRAME;

/// How long [`read_frame`] reads past a frame over the limit.
const DRAIN_WITHIN: std::time::Duration = std::time::Duration::from_secs(2);

/// Write one length-prefixed frame, mirroring [`crate::transport::framing`].
///
/// A write that fails is the connection ending under it ([`IpcHandshake::Cut`]), never a
/// malformed message (V210-101): nothing was received to be malformed.
///
/// **Never over the frame limit** (ADR-034 FR-2): a body larger than [`frame_limit`] is refused
/// here, unwritten, since the reader would refuse it and its frames would no longer line up.
pub async fn write_frame(s: &mut UnixStream, body: &[u8]) -> Result<()> {
    if body.len() > frame_limit() {
        return Err(Error::SizeLimitExceeded("ipc frame length"));
    }
    let len =
        u32::try_from(body.len()).map_err(|_| Error::SizeLimitExceeded("ipc frame length"))?;
    s.write_all(&len.to_be_bytes())
        .await
        .map_err(|_| Error::Ipc(IpcHandshake::Cut))?;
    s.write_all(body)
        .await
        .map_err(|_| Error::Ipc(IpcHandshake::Cut))?;
    Ok(())
}

/// Read one length-prefixed frame of at most `MAX_FRAME` bytes. The connection ending, at a
/// frame boundary **or part-way through a frame**, is the peer hanging up → `Ok(None)`.
///
/// Part-way counts too (V210-101): a node killed while it writes a reply larger than the socket's
/// buffer leaves the reader a length and part of a body, then EOF. That is a hang-up, not a
/// malformed message, and so is a read the OS fails (a reset): neither is bytes that arrived and
/// did not parse, the one case "malformed" names.
pub async fn read_frame(s: &mut UnixStream) -> Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    if s.read_exact(&mut len_buf).await.is_err() {
        return Ok(None);
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > frame_limit() {
        // **Read past it before saying so** (ADR-034 FR-3): what is left of the body would be read
        // as the next frame's length. Bounded in bytes and in time, since a length read out of
        // step may be any number; the connection is to be dropped either way.
        if len <= DRAIN_AT_MOST {
            let mut rest = tokio::io::AsyncReadExt::take(&mut *s, len as u64);
            let _ = tokio::time::timeout(
                DRAIN_WITHIN,
                tokio::io::copy(&mut rest, &mut tokio::io::sink()),
            )
            .await;
        }
        return Err(Error::SizeLimitExceeded("ipc frame length"));
    }
    let mut body = vec![0u8; len];
    if s.read_exact(&mut body).await.is_err() {
        // What did arrive may be part of a passphrase (V210-94).
        zeroize::Zeroize::zeroize(&mut body);
        return Ok(None);
    }
    Ok(Some(body))
}

// A collection is carried in byte pages so even a single member-written field can cross a
// frame without being cut. Logical history pages remain separately bounded by SessionPage and
// Read; this envelope only carries the selected reply, and does not fetch another history page.
const T_REPLY_PAGE: u64 = 5490;
const T_REPLY_NEXT: u64 = 5491;

/// Carry a complete collection reply across frame-sized pages. The next byte offset is its
/// cursor; the client must ask for that cursor before the daemon sends more (ADR-034 FR-7/8).
pub(crate) async fn write_reply(s: &mut UnixStream, body: &[u8]) -> Result<()> {
    if body.len() <= rows_budget() {
        return write_frame(s, body).await;
    }
    let mut start = 0;
    while start < body.len() {
        let end = start.saturating_add(rows_budget()).min(body.len());
        let more = end < body.len();
        let mut e = Encoder::new();
        e.array(4)
            .uint(T_REPLY_PAGE)
            .uint(start as u64)
            .uint(u64::from(more))
            .bytes(&body[start..end]);
        write_frame(s, &e.finish()).await?;
        if more {
            let next = read_frame(s).await?.ok_or(Error::Ipc(IpcHandshake::Cut))?;
            let mut d = Decoder::new(&next);
            if !matches!((d.array(), d.uint(), d.uint()), (Ok(2), Ok(T_REPLY_NEXT), Ok(cursor)) if cursor == end as u64)
                || d.finish().is_err()
            {
                return Err(Error::MalformedIpc("ipc reply page cursor"));
            }
        }
        start = end;
    }
    Ok(())
}

/// One exact Find answer, encoded a row at a time. Only the selected hashes survive a
/// client wait; no history snapshot or room lock does. A changed room aborts the answer
/// explicitly rather than returning a partial or falsely absent result.
async fn write_found(
    stream: &mut UnixStream,
    handle: &NodeHandle,
    channel_id: Digest32,
    selection: crate::node::channel::history::Query,
    writing: &std::sync::atomic::AtomicBool,
) -> Result<bool> {
    use crate::node::channel::history::{Query, Reply};
    let located = tokio::select! {
        result = handle.room_history(channel_id, selection) => result,
        () = subscriber_gone(stream) => return Ok(false),
    };
    let (entries, revision) = match located {
        Ok(Reply::Located { entries, revision }) => (entries, revision),
        Ok(_) => return Err(Error::MalformedIpc("unexpected room history answer")),
        Err(reason) => {
            found_frame(stream, &Frame::Error { reason }.to_bytes(), writing).await?;
            return Ok(true);
        }
    };
    let mut header = Encoder::new();
    header.array(2).uint(T_ROWS).array(entries.len());
    if entries.is_empty() {
        found_frame(stream, &header.finish(), writing).await?;
        return Ok(true);
    }
    let mut offset = 0usize;
    reply_part(stream, &header.finish(), &mut offset, true, writing).await?;
    for (i, entry) in entries.iter().enumerate() {
        // reply_part consumed the preceding ReplyNext before this actor wait. Client
        // cancellation must not race that cursor read or consume stream framing.
        let (exact, bounds) = tokio::select! {
            result = collecting(handle.room_history(
                channel_id,
                Query::Exact {
                    entry: *entry,
                    revision: revision.clone(),
                },
            )) => result,
            () = subscriber_gone(stream) => return Ok(false),
        };
        let row = match exact {
            Ok(Reply::Exact(row)) => row,
            Ok(_) => return Err(Error::MalformedIpc("unexpected room history answer")),
            Err(reason) => {
                found_frame(stream, &Frame::Error { reason }.to_bytes(), writing).await?;
                return Ok(true);
            }
        };
        let mut encoded = Encoder::new();
        encode_row(&mut encoded, &row);
        drop(row);
        let encoded = encoded.finish();
        let mut start = 0;
        while start < encoded.len() {
            let end = start.saturating_add(rows_budget()).min(encoded.len());
            let more = end < encoded.len() || i + 1 < entries.len();
            reply_body_part(
                stream,
                &encoded[start..end],
                &mut offset,
                more,
                writing,
                &bounds,
            )
            .await?;
            start = end;
        }
    }
    Ok(true)
}

fn put_session_gap_status(e: &mut Encoder, status: &crate::node::api::SessionGapStatus) {
    use crate::node::api::SessionGapStatus as S;
    match status {
        S::UnknownCoverage => {
            e.array(1).uint(0);
        }
        S::FollowingFromBoundary {
            donor,
            incarnation,
            after,
        } => {
            e.array(4)
                .uint(1)
                .bytes(donor)
                .bytes(incarnation)
                .uint(*after);
        }
        S::Recoverable { selector } => {
            e.array(2).uint(2).bytes(selector);
        }
        S::Recovering { selector } => {
            e.array(2).uint(3).bytes(selector);
        }
        S::ExaminedAtCurrentAuthority {
            donor,
            incarnation,
            through,
        } => {
            e.array(4)
                .uint(4)
                .bytes(donor)
                .bytes(incarnation)
                .uint(*through);
        }
        S::Blocked { selector, reason } => {
            e.array(3).uint(5).bytes(selector).text(reason);
        }
        S::Unavailable { selector, reason } => {
            e.array(3).uint(6).bytes(selector).text(reason);
        }
    }
}

fn read_session_gap_status(d: &mut Decoder<'_>) -> Result<crate::node::api::SessionGapStatus> {
    use crate::node::api::SessionGapStatus as S;
    let n = d.array()?;
    let tag = d.uint()?;
    let selector = |d: &mut Decoder<'_>| -> Result<[u8; 16]> {
        d.bytes()?
            .try_into()
            .map_err(|_| Error::MalformedIpc("Session gap selector"))
    };
    Ok(match (tag, n) {
        (0, 1) => S::UnknownCoverage,
        (1, 4) => S::FollowingFromBoundary {
            donor: digest(d)?,
            incarnation: digest(d)?,
            after: d.uint()?,
        },
        (2, 2) => S::Recoverable {
            selector: selector(d)?,
        },
        (3, 2) => S::Recovering {
            selector: selector(d)?,
        },
        (4, 4) => S::ExaminedAtCurrentAuthority {
            donor: digest(d)?,
            incarnation: digest(d)?,
            through: d.uint()?,
        },
        (5 | 6, 3) => {
            let selector = selector(d)?;
            let reason = d
                .text()
                .map_err(|_| Error::MalformedIpc("Session gap reason"))?;
            if reason.len() > 4096 {
                return Err(Error::MalformedIpc("Session gap reason bound"));
            }
            let reason = reason.to_owned();
            if tag == 5 {
                S::Blocked { selector, reason }
            } else {
                S::Unavailable { selector, reason }
            }
        }
        _ => return Err(Error::MalformedIpc("Session gap status")),
    })
}

/// Validate and stream one bounded activity page. Preflight retains bounded multipart
/// coordinates and emitted locators; emission retains those locators and one row.
/// No room snapshot crosses an await.
#[allow(clippy::too_many_arguments)] // The selected page and its two physical-stream fences.
async fn write_session_activity(
    stream: &mut UnixStream,
    handle: &NodeHandle,
    room: Digest32,
    mut which: crate::node::drive::SessionFilter,
    before: Option<Digest32>,
    page_limit: Option<usize>,
    with_gap: bool,
    writing: &std::sync::atomic::AtomicBool,
    started: &std::sync::atomic::AtomicBool,
) -> Result<bool> {
    use crate::node::channel::session_projection::{
        ActivityCursor as Cursor, ActivityQuery as Query, ActivityReply as Reply,
    };
    use crate::node::drive::SessionFilter;
    // The legacy whole-room read still refuses a partial answer. Paged readers may choose
    // fewer origins without changing the index's order, byte budget or companion semantics.
    let whole = page_limit.is_none();
    macro_rules! answer {
        ($query:expr) => {{
            let answer = tokio::select! {
                result = handle.session_activity(room,$query) => result,
                () = subscriber_gone(stream) => return Ok(false),
            };
            match answer {
                Ok(reply) => reply,
                Err(reason) => {
                    if started.load(std::sync::atomic::Ordering::Relaxed)
                        || writing.load(std::sync::atomic::Ordering::Relaxed)
                    {
                        return Ok(false);
                    }
                    found_frame(stream, &Frame::Error { reason }.to_bytes(), writing).await?;
                    return Ok(true);
                }
            }
        }};
    }
    let mut revision = None;
    if let SessionFilter::Session(typed) | SessionFilter::SessionRaw(typed) = &which {
        let typed = typed.clone();
        let visible = matches!(&which, SessionFilter::Session(_));
        let (mut after, mut candidate) = (None, None);
        loop {
            let Reply::Resolved {
                candidate: found,
                next,
                ambiguous,
                revision: current,
            } = answer!(Query::Resolve {
                typed: typed.clone(),
                visible,
                after,
                candidate,
                revision,
            })
            else {
                return Err(Error::MalformedIpc(
                    "unexpected Session activity resolution",
                ));
            };
            revision = Some(current);
            candidate = found;
            after = next;
            if ambiguous || after.is_none() {
                break;
            }
        }
        let id = candidate.unwrap_or_default();
        which = if visible {
            SessionFilter::Session(id)
        } else {
            SessionFilter::SessionRaw(id)
        };
    }
    let Reply::Selected(plan) = answer!(Query::Select {
        which,
        before,
        max_rows: page_limit.unwrap_or(SESSION_PAGE_ROWS),
        max_bytes: session_page_bytes(),
        revision
    }) else {
        return Err(Error::MalformedIpc("unexpected Session activity selection"));
    };
    if whole && plan.older != 0 {
        found_frame(
            stream,
            &Frame::Error {
                reason: "this room's Session entries require SessionPage".into(),
            }
            .to_bytes(),
            writing,
        )
        .await?;
        return Ok(true);
    }
    let Reply::Validated = answer!(Query::Validate { plan: plan.clone() }) else {
        return Err(Error::MalformedIpc(
            "unexpected Session activity validation",
        ));
    };
    let mut preflight = session_activity::Preflight::new(plan.visible);
    // A page can select the same part/outcome through several origins. Keep the first
    // occurrence without asking the actor to re-read every preceding origin. The accepted
    // locators, in order, are what is sent: at most SESSION_READ_ROWS, scoped to this request,
    // never accumulated across pages or retained by the actor. A row that reads as not there
    // (gone, or past its deadline and not removed yet) is left out once, not met again.
    let mut emitted = std::collections::BTreeSet::new();
    let mut accepted = Vec::new();
    let mut cursor = Cursor::default();
    loop {
        let Reply::Companions { arrivals, next } = answer!(Query::Companions {
            plan: plan.clone(),
            cursor
        }) else {
            return Err(Error::MalformedIpc("unexpected Session activity locators"));
        };
        for arrival in arrivals {
            if emitted.contains(&arrival) {
                continue;
            }
            let Reply::Row(row) = answer!(Query::Row {
                plan: plan.clone(),
                arrival
            }) else {
                return Err(Error::MalformedIpc("unexpected Session activity row"));
            };
            // A row whose record is gone or expired reads as not there (ADR-056 D-4).
            let Some((row, _)) = row else {
                if crate::node::mp11_mutant(
                    "VOX_MUTANT_D56_PAGE_MEETS_GONE_ROW",
                    "a Session page sends again a row it found not there",
                ) {
                    accepted.push(arrival);
                }
                continue;
            };
            if let Err(reason) = preflight.push(&row) {
                found_frame(
                    stream,
                    &Frame::Error {
                        reason: reason.into(),
                    }
                    .to_bytes(),
                    writing,
                )
                .await?;
                return Ok(true);
            }
            emitted.insert(arrival);
            accepted.push(arrival);
        }
        match next {
            Some(next) => cursor = next,
            None => break,
        }
    }
    let count = preflight.finish();
    let Reply::Validated = answer!(Query::Validate { plan: plan.clone() }) else {
        return Err(Error::MalformedIpc(
            "unexpected Session activity validation",
        ));
    };
    let mut prefix = Encoder::new();
    prefix
        .array(if whole {
            2
        } else if with_gap {
            7
        } else {
            5
        })
        .uint(if whole {
            T_SESSION_ROWS
        } else if with_gap {
            T_SESSION_PAGE_GAP
        } else {
            T_SESSION_PAGE
        })
        .array(count);
    if count == 0 {
        if !whole {
            prefix.uint(plan.older).bytes(&plan.instance());
            if with_gap {
                prefix.uint(plan.gap().revision);
                put_session_gap_status(&mut prefix, &plan.gap().status);
            }
            prefix.uint(u64::from(plan.provisional()));
        }
        found_frame(stream, &prefix.finish(), writing).await?;
        return Ok(true);
    }
    let mut offset = 0usize;
    started.store(true, std::sync::atomic::Ordering::Relaxed);
    reply_part(stream, &prefix.finish(), &mut offset, true, writing).await?;
    let mut sent = 0usize;
    for arrival in accepted {
        let Reply::Row(row) = answer!(Query::Row {
            plan: plan.clone(),
            arrival
        }) else {
            return Err(Error::MalformedIpc("unexpected Session activity row"));
        };
        // Counted, then gone before it was sent: the page already said how many.
        let Some((row, expiring)) = row else {
            return Err(Error::MalformedIpc("Session activity row count changed"));
        };
        let bounds = [handle.bound(room, expiring)?];
        sent = sent
            .checked_add(1)
            .ok_or(Error::SizeLimitExceeded("Session activity row count"))?;
        if sent > count {
            return Err(Error::MalformedIpc("Session activity row count changed"));
        }
        let mut e = Encoder::new();
        e.array(5)
            .bytes(&row.entry_hash)
            .bytes(&row.author)
            .uint(row.created_millis)
            .text(&row.session_id)
            .text(&row.body);
        drop(row);
        let encoded = zeroize::Zeroizing::new(e.finish());
        for part in encoded.chunks(rows_budget()) {
            reply_body_part(stream, part, &mut offset, true, writing, &bounds).await?;
        }
    }
    if sent != count {
        return Err(Error::MalformedIpc("Session activity row count changed"));
    }
    let Reply::Validated = answer!(Query::Validate { plan: plan.clone() }) else {
        return Err(Error::MalformedIpc(
            "unexpected Session activity validation",
        ));
    };
    if !whole {
        let mut e = Encoder::new();
        e.uint(plan.older).bytes(&plan.instance());
        if with_gap {
            e.uint(plan.gap().revision);
            put_session_gap_status(&mut e, &plan.gap().status);
        }
        e.uint(u64::from(plan.provisional()));
        reply_part(stream, &e.finish(), &mut offset, false, writing).await?;
    } else {
        // Finish only after the final authority/gap check, including legacy whole-room reads.
        reply_part(stream, &[], &mut offset, false, writing).await?;
    }
    Ok(true)
}

/// Read a projection one bounded actor step at a time. Listings answer from the published
/// fold at once (ADR-037 R4); only an exact selection whose absence that fold cannot yet
/// prove is told to retry, and this waits for the fold's next steps. This retains only one
/// request and does not enqueue a waiter for every saved Session.
async fn session_projection(
    handle: &NodeHandle,
    room: Digest32,
    query: crate::node::channel::session_projection::Query,
) -> std::result::Result<crate::node::channel::session_projection::Reply, String> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        match handle.session_projection(room, query.clone()).await {
            Err(reason)
                if reason == "the room is refreshing saved Sessions; retry"
                    && tokio::time::Instant::now() < deadline =>
            {
                tokio::task::yield_now().await
            }
            answer => return answer,
        }
    }
}

fn text_header(bytes: u64) -> Vec<u8> {
    let mut e = Encoder::new();
    e.uint(bytes);
    let mut header = e.finish();
    // The same canonical argument encoding is used by unsigned integers and text.
    // Only the major type differs; no field-sized allocation occurs here.
    header[0] |= 0x60;
    header
}

fn put_pending_cursor(e: &mut Encoder, cursor: Option<crate::node::sessions::PendingCursor>) {
    e.array(usize::from(cursor.is_some()));
    if let Some(c) = cursor {
        e.array(2).bytes(&c.revision).uint(c.after);
    }
}
fn read_pending_cursor(
    d: &mut Decoder<'_>,
) -> Result<Option<crate::node::sessions::PendingCursor>> {
    match d.array()? {
        0 => Ok(None),
        1 => {
            if d.array()? != 2 {
                return Err(Error::MalformedIpc("Session pending cursor"));
            }
            let revision = digest(d)?;
            let after = d.uint()?;
            if after == 0 {
                return Err(Error::MalformedIpc("Session pending arrival"));
            }
            Ok(Some(crate::node::sessions::PendingCursor {
                revision,
                after,
            }))
        }
        _ => Err(Error::MalformedIpc("Session pending cursor option")),
    }
}

fn put_lifecycle_cursor(e: &mut Encoder, cursor: &crate::node::sessions::LifecycleCursor) {
    e.array(3)
        .uint(cursor.at_millis)
        .bytes(&cursor.opening)
        .uint(u64::from(cursor.ended));
}
fn read_lifecycle_cursor(d: &mut Decoder<'_>) -> Result<crate::node::sessions::LifecycleCursor> {
    if d.array()? != 3 {
        return Err(Error::MalformedIpc("Session lifecycle cursor"));
    }
    Ok(crate::node::sessions::LifecycleCursor {
        at_millis: d.uint()?,
        opening: digest(d)?,
        ended: flag(d, "Session lifecycle ended")?,
    })
}

/// Existing SessionsPage wire bytes, produced from at most one logical page of
/// compact references. Arbitrarily large metadata is decoded a bounded chunk at
/// a time, with current room/drive checks before every continuation.
#[allow(clippy::too_many_arguments)]
async fn write_sessions(
    stream: &mut UnixStream,
    handle: &NodeHandle,
    room: Digest32,
    after: Option<Digest32>,
    whole: bool,
    open_only: bool,
    selection: Option<crate::node::channel::session_projection::Query>,
    lifecycle: Option<(Option<crate::node::sessions::LifecycleCursor>, Option<u64>)>,
    writing: &std::sync::atomic::AtomicBool,
) -> Result<bool> {
    use crate::node::channel::session_projection::{FieldKind, Query, Reply};
    let query = if let Some((before, not_before)) = lifecycle {
        Query::Lifecycle {
            before,
            not_before,
            limit: SESSIONS_PAGE_ROWS,
        }
    } else {
        selection.unwrap_or(Query::Page {
            open_only,
            after,
            revision: None,
            limit: SESSIONS_PAGE_ROWS,
        })
    };
    let selected = tokio::select! {
        result = session_projection(handle, room, query) => result,
        () = subscriber_gone(stream) => return Ok(false),
    };
    let (rows, more, revision, cursors) = match selected {
        Ok(Reply::Page {
            rows,
            more,
            revision,
        }) => (rows, more, revision, None),
        Ok(Reply::Lifecycle {
            rows,
            older,
            revision,
        }) => {
            let (rows, cursors): (Vec<_>, Vec<_>) = rows.into_iter().unzip();
            (rows, older, revision, Some(cursors))
        }
        Ok(_) => return Err(Error::MalformedIpc("unexpected Session selection answer")),
        Err(reason) => {
            found_frame(stream, &Frame::Error { reason }.to_bytes(), writing).await?;
            return Ok(true);
        }
    };
    // What this page could not answer for: named on the wire, never dropped (ADR-037 R4).
    let refreshing = revision.refreshing().to_vec();
    let mut provisional = revision.provisional();
    // The old whole-list request cannot demand an unlimited retained collection.
    // Current clients use SessionsPage; a partial whole list is never called complete.
    if whole && more {
        found_frame(
            stream,
            &Frame::Error {
                reason: "this room's Sessions require SessionsPage".into(),
            }
            .to_bytes(),
            writing,
        )
        .await?;
        return Ok(true);
    }
    let mut prefix = Encoder::new();
    prefix
        .array(if whole {
            2
        } else if cursors.is_some() {
            4
        } else {
            6
        })
        .uint(if whole {
            T_SESSIONS
        } else if cursors.is_some() {
            T_SESSION_LIFECYCLE
        } else {
            T_SESSIONS_PAGE
        })
        .array(rows.len());
    let mut offset = 0usize;
    if rows.is_empty() && whole {
        found_frame(stream, &prefix.finish(), writing).await?;
        return Ok(true);
    }
    reply_part(stream, &prefix.finish(), &mut offset, true, writing).await?;
    let mut summaries = Vec::with_capacity(rows.len());
    for (at, row) in rows.iter().enumerate() {
        let mut prefix = Encoder::new();
        prefix.array(11).bytes(&row.node).text(&row.id);
        reply_part(stream, &prefix.finish(), &mut offset, true, writing).await?;
        for (which, field) in [
            (FieldKind::Name, row.name),
            (FieldKind::Harness, row.harness),
            (FieldKind::Cwd, row.cwd),
        ] {
            reply_part(
                stream,
                &text_header(field.map_or(0, |f| f.bytes)),
                &mut offset,
                true,
                writing,
            )
            .await?;
            let Some(listed) = field.filter(|f| f.bytes != 0) else {
                continue;
            };
            let mut after = None;
            let mut sent = 0u64;
            loop {
                let answer = tokio::select! {
                    result = handle.session_projection(room, Query::Text { opening: row.opening, field: which, listed, after, revision: revision.clone() }) => result,
                    () = subscriber_gone(stream) => return Ok(false),
                };
                let page = match answer {
                    Ok(Reply::Text(page)) => page,
                    Ok(_) => return Err(Error::MalformedIpc("unexpected Session field answer")),
                    Err(reason) => {
                        found_frame(stream, &Frame::Error { reason }.to_bytes(), writing).await?;
                        return Ok(true);
                    }
                };
                sent = sent
                    .checked_add(page.bytes.len() as u64)
                    .ok_or(Error::SizeLimitExceeded("Session metadata length"))?;
                if sent > field.map_or(0, |f| f.bytes)
                    || (page.next.is_some() && (page.bytes.is_empty() || page.next == after))
                {
                    return Err(Error::MalformedIpc("Session field did not advance"));
                }
                if !page.bytes.is_empty() {
                    reply_part(stream, &page.bytes, &mut offset, true, writing).await?;
                }
                after = page.next;
                if after.is_none() {
                    break;
                }
            }
            if sent != field.map_or(0, |f| f.bytes) {
                return Err(Error::MalformedIpc("Session field length changed"));
            }
        }
        if !whole && cursors.is_none() {
            // A summary is read only for an author whose drive is decided: a refreshing one's
            // row shows its last decided `can_drive`, and the member is named among
            // `refreshing`, with no summary until its controls arrive.
            if row.can_drive && !refreshing.contains(&row.node) {
                let summary = tokio::select! {
                    answer=handle.session_projection(room,Query::Summary{opening:row.opening,revision:revision.clone()})=>answer,
                    ()=subscriber_gone(stream)=>return Ok(false),
                };
                match summary {
                    Ok(Reply::Summary {
                        summary,
                        catching_up,
                    }) => {
                        // A Session's activity catching up marks the listing (ADR-056 D-4).
                        provisional |= catching_up;
                        summaries.push(Some(summary));
                    }
                    Ok(_) => return Err(Error::MalformedIpc("unexpected Session summary answer")),
                    Err(reason) => {
                        found_frame(stream, &Frame::Error { reason }.to_bytes(), writing).await?;
                        return Ok(true);
                    }
                }
            } else {
                summaries.push(None);
            }
        }
        // Last, after its text and summary were read: the row is still the one listed (retained,
        // its author's standing, ended as listed), or the page is refused as changed.
        let checked = tokio::select! {
            result = handle.session_projection(room, Query::Validate { opening: row.opening, ended: row.ended, revision: revision.clone() }) => result,
            () = subscriber_gone(stream) => return Ok(false),
        };
        match checked {
            Ok(Reply::Valid) => {}
            Ok(_) => return Err(Error::MalformedIpc("unexpected Session revision answer")),
            Err(reason) => {
                found_frame(stream, &Frame::Error { reason }.to_bytes(), writing).await?;
                return Ok(true);
            }
        }
        let mut suffix = Encoder::new();
        suffix
            .uint(u64::from(row.open))
            .uint(row.opened_millis)
            .uint(row.ended_millis.unwrap_or(0))
            .bytes(&row.opening)
            .bytes(row.ended.as_ref().map_or(&[][..], |hash| &hash[..]))
            .uint(u64::from(row.can_drive));
        reply_part(
            stream,
            &suffix.finish(),
            &mut offset,
            !whole || at + 1 < rows.len(),
            writing,
        )
        .await?;
    }
    if !whole {
        let mut suffix = Encoder::new();
        let lifecycle_page = cursors.is_some();
        if let Some(cursors) = cursors {
            suffix.array(cursors.len());
            for cursor in cursors {
                put_lifecycle_cursor(&mut suffix, &cursor);
            }
        } else {
            suffix.array(summaries.len());
            for summary in summaries {
                if let Some(summary) = summary {
                    suffix
                        .array(3)
                        .uint(summary.entries)
                        .bytes(summary.newest.as_ref().map_or(&[][..], |hash| &hash[..]))
                        .uint(u64::from(summary.waiting));
                } else {
                    suffix.array(0);
                }
            }
        }
        suffix.uint(u64::from(more));
        if !lifecycle_page {
            suffix.array(refreshing.len());
            for member in &refreshing {
                suffix.bytes(member);
            }
            suffix.uint(u64::from(provisional));
        }
        reply_part(stream, &suffix.finish(), &mut offset, false, writing).await?;
    }
    Ok(true)
}

/// Bodies of one room in prepared output, and what they may not outlive (ADR-056 D-5).
#[derive(Clone)]
pub(crate) struct Bound {
    pub(crate) store: std::sync::Weak<crate::node::store::Store>,
    pub(crate) expiring: crate::node::sessionstream::Expiring,
}

tokio::task_local! {
    /// What the bodies read for the reply being prepared on this connection may not outlive:
    /// each history or Session activity read through the node's handle adds its own.
    static BOUNDS: std::cell::RefCell<Vec<Bound>>;
}

/// `bound` goes with the reply being prepared, when one is (`collecting`).
pub(crate) fn note_bound(bound: Bound) {
    let _ = BOUNDS.try_with(|bounds| bounds.borrow_mut().push(bound));
}

/// `prepare`'s output, and the bounds of the bodies it read.
async fn collecting<T>(prepare: impl Future<Output = T>) -> (T, Vec<Bound>) {
    BOUNDS
        .scope(std::cell::RefCell::new(Vec::new()), async {
            let output = prepare.await;
            (output, BOUNDS.with(std::cell::RefCell::take))
        })
        .await
}

/// `write`, checked against `bounds` at every poll (`sessionstream::write_checked`): a write the
/// reader held back with backpressure does not resume past a body's deadline or a change of its
/// room's retention. Its output stops there, unfinished, and the connection ends. The check and
/// each poll hold the store's emission fence shared, never its writer: this reply holds a read
/// that a give-back pass holding the writer waits for. Every bound of a reply is of this node's
/// one store, so the first's fence is theirs.
pub(crate) async fn write_bound<T>(
    bounds: &[Bound],
    write: impl Future<Output = Result<T>>,
) -> Result<T> {
    if bounds.is_empty() {
        return write.await;
    }
    let clock = crate::time::millis_clock_with_test_skew();
    // Nothing of this frame is written yet: a body that passed its deadline, or a retention
    // that changed, since the read selected it is the reader's to ask for again
    // ([`crate::node::api::HISTORY_ASK_AGAIN`]), not a failed read.
    let now = clock();
    if let Err(error) = bounds.iter().try_for_each(|bound| bound_at(bound, now)) {
        return Err(match error {
            Error::StreamRefused(_) if !expired_read_fails() => {
                Error::StreamRefused(crate::node::api::HISTORY_ASK_AGAIN)
            }
            error => error,
        });
    }
    // The fence alone is kept, not the store: a node that locks drops its store, and the
    // reply ends at its next poll (`bound_at`).
    let emission = match bounds[0].store.upgrade() {
        Some(store) => std::sync::Arc::clone(store.emission()),
        None => return Err(Error::AtRestLocked),
    };
    crate::node::sessionstream::write_checked(
        &emission,
        || {
            let now = clock();
            bounds.iter().try_for_each(|bound| bound_at(bound, now))
        },
        write,
    )
    .await
}

/// Whether `request` only reads, and its reply may carry bodies bounded by their deadlines
/// ([`write_bound`]): one the node ended partway is asked again once ([`IpcClient::request`]),
/// since asking again changes nothing. A request that changes anything is never in this list.
fn read_may_be_cut(request: &Request) -> bool {
    matches!(
        request,
        Request::Read { .. }
            | Request::RoomPage { .. }
            | Request::RoomViewPage { .. }
            | Request::RoomViewFind { .. }
            | Request::ThreadPage { .. }
            | Request::Thread { .. }
            | Request::ArrivalPage { .. }
            | Request::OperationPage { .. }
            | Request::Structured { .. }
            | Request::Tagged { .. }
            | Request::Find { .. }
            | Request::Unread { .. }
            | Request::SessionEntries { .. }
            | Request::SessionPage { .. }
            | Request::SessionPageWithGap { .. }
            | Request::Sessions { .. }
            | Request::SessionsPage { .. }
            | Request::SessionsOpenPage { .. }
            | Request::SessionJoin { .. }
            | Request::SessionLookup { .. }
            | Request::SessionSelectExact { .. }
            | Request::SessionLifecycle { .. }
            | Request::OmpMedia { .. }
    )
}

/// `VOX_MUTANT_EXPIRED_READ_FAILS` (test-knobs only): a read whose body expired as it was
/// answered fails, as before: the node ends its connection unanswered and the client does not
/// ask again; said once.
fn expired_read_fails() -> bool {
    #[cfg(feature = "test-knobs")]
    if std::env::var_os("VOX_MUTANT_EXPIRED_READ_FAILS").is_some() {
        static SAID: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if !SAID.swap(true, std::sync::atomic::Ordering::Relaxed) {
            eprintln!(
                "vox: VOX_MUTANT_EXPIRED_READ_FAILS engaged: a read whose body expired as it was \
                 answered fails"
            );
        }
        return true;
    }
    false
}

/// Whether `bound`'s bodies may still be written now ([`write_bound`] checks the same at every
/// write).
pub(crate) fn bound_current(bound: &Bound) -> Result<()> {
    bound_at(bound, (crate::time::millis_clock_with_test_skew())())
}

/// `bound` at `now`: its store still open (a locked node ends the reply) and its bodies within
/// their deadline and retention basis (`sessionstream::Expiring::check`). It takes no lock;
/// [`write_bound`] holds the emission fence around it.
fn bound_at(bound: &Bound, now: u64) -> Result<()> {
    if bound.store.strong_count() == 0 {
        return Err(Error::AtRestLocked);
    }
    bound.expiring.check(now)
}

/// [`reply_part`] for bytes of bodies bounded by `bounds` ([`write_bound`]).
async fn reply_body_part(
    stream: &mut UnixStream,
    bytes: &[u8],
    offset: &mut usize,
    more: bool,
    writing: &std::sync::atomic::AtomicBool,
    bounds: &[Bound],
) -> Result<()> {
    let page = reply_page(bytes, *offset, more);
    if let Err(error) = write_bound(bounds, found_frame(stream, &page, writing)).await {
        if asks_again(&error) {
            // The client's reply ends with this error in place of the part (`read_reply`), and
            // the connection stays in step for its next request.
            let reason = crate::node::api::HISTORY_ASK_AGAIN.to_owned();
            found_frame(stream, &Frame::Error { reason }.to_bytes(), writing).await?;
        }
        return Err(error);
    }
    reply_next(stream, bytes.len(), offset, more).await
}

/// Whether a reply refused with `error` was answered with
/// [`crate::node::api::HISTORY_ASK_AGAIN`] instead: none of it was written.
fn asks_again(error: &Error) -> bool {
    matches!(error, Error::StreamRefused(reason) if *reason == crate::node::api::HISTORY_ASK_AGAIN)
}

async fn reply_part(
    stream: &mut UnixStream,
    bytes: &[u8],
    offset: &mut usize,
    more: bool,
    writing: &std::sync::atomic::AtomicBool,
) -> Result<()> {
    found_frame(stream, &reply_page(bytes, *offset, more), writing).await?;
    reply_next(stream, bytes.len(), offset, more).await
}

fn reply_page(bytes: &[u8], offset: usize, more: bool) -> Vec<u8> {
    let mut encoded = Encoder::new();
    encoded
        .array(4)
        .uint(T_REPLY_PAGE)
        .uint(offset as u64)
        .uint(u64::from(more))
        .bytes(bytes);
    encoded.finish()
}

/// After a part of `len` bytes is written: the offset it reaches, and, when more follows, the
/// client's request for it.
async fn reply_next(
    stream: &mut UnixStream,
    len: usize,
    offset: &mut usize,
    more: bool,
) -> Result<()> {
    *offset = offset
        .checked_add(len)
        .ok_or(Error::SizeLimitExceeded("ipc reply offset"))?;
    if more {
        let next = read_frame(stream)
            .await?
            .ok_or(Error::Ipc(IpcHandshake::Cut))?;
        let mut d = Decoder::new(&next);
        if !matches!((d.array(), d.uint(), d.uint()), (Ok(2), Ok(T_REPLY_NEXT), Ok(cursor)) if cursor == *offset as u64)
            || d.finish().is_err()
        {
            return Err(Error::MalformedIpc("ipc reply page cursor"));
        }
    }
    Ok(())
}

// A detach may cancel either of write_frame's writes. Track that interval so the
// caller closes a possibly partial frame instead of appending another frame inside it.
async fn found_frame(
    stream: &mut UnixStream,
    bytes: &[u8],
    writing: &std::sync::atomic::AtomicBool,
) -> Result<()> {
    use std::sync::atomic::Ordering::Relaxed;
    writing.store(true, Relaxed);
    let result = write_frame(stream, bytes).await;
    writing.store(false, Relaxed);
    result
}

/// Only evidence files may cross ordinary request frames. Reuse the existing
/// page/cursor exchange, as for an account opening. Reject other prefixes before
/// requesting more bytes, and do not let an interrupted upload turn into a command.
#[cfg(feature = "authority-candidate")]
async fn read_node_request(s: &mut UnixStream) -> Result<Option<Vec<u8>>> {
    let Some(body) = read_frame(s).await? else {
        return Ok(None);
    };
    let mut d = Decoder::new(&body);
    if !matches!((d.array(), d.uint()), (Ok(4), Ok(T_REPLY_PAGE))) {
        return Ok(Some(body));
    }
    let _cursor = d.uint()?;
    let _more = d.uint()?;
    let mut prefix = Decoder::new(d.bytes()?);
    if prefix.array()? != 3
        || prefix.uint()? != T_ROOM_PAGE_REQ
        || prefix.bytes()?.len() != 32
        || prefix.array()? != 4
        || !matches!(prefix.uint()?, 7 | 8)
    {
        return Err(Error::MalformedIpc("unexpected paged request"));
    }
    read_parts(
        s,
        body,
        Some(crate::node::api::AUTHORITY_ARTIFACT_MAX + 128),
    )
    .await
}

#[cfg(not(feature = "authority-candidate"))]
use self::read_frame as read_node_request;

/// Read a collection's pages, joining a row that crosses a frame without dropping any bytes.
pub(crate) async fn read_reply(s: &mut UnixStream) -> Result<Option<Vec<u8>>> {
    let Some(body) = read_frame(s).await? else {
        return Ok(None);
    };
    read_parts(s, body, None).await
}

async fn read_parts(
    s: &mut UnixStream,
    mut body: Vec<u8>,
    upload_limit: Option<usize>,
) -> Result<Option<Vec<u8>>> {
    let mut joined = Vec::new();
    let mut bounded_session = None;
    loop {
        let mut d = Decoder::new(&body);
        if !matches!((d.array(), d.uint()), (Ok(4), Ok(T_REPLY_PAGE))) {
            return if joined.is_empty()
                || (upload_limit.is_none()
                    && matches!(
                        Frame::from_bytes(&body),
                        Ok(Frame::Error { .. } | Frame::NodeDetached { .. })
                    ))
            {
                Ok(Some(body))
            } else {
                Err(Error::MalformedIpc("ipc reply page missing"))
            };
        }
        let bad = || Error::MalformedIpc("ipc reply page");
        let cursor = d.uint().map_err(|_| bad())?;
        let more = match d.uint().map_err(|_| bad())? {
            0 => false,
            1 => true,
            _ => return Err(bad()),
        };
        let part = d.bytes().map_err(|_| bad())?;
        if cursor != joined.len() as u64 || (more && part.is_empty()) {
            return Err(bad());
        }
        if upload_limit.is_some_and(|limit| part.len() > limit.saturating_sub(joined.len())) {
            return Err(Error::SizeLimitExceeded("room authority upload"));
        }
        if bounded_session != Some(false)
            && joined
                .len()
                .checked_add(part.len())
                .is_none_or(|bytes| bytes > SESSION_READ_BYTES)
        {
            // No ReplyNext follows a refused aggregate. Close so a reused client cannot
            // confuse a partly consumed response with a later request's response.
            let _ = s.shutdown().await;
            return Err(Error::StreamRefused(SESSION_READ_LIMIT));
        }
        joined.extend_from_slice(part);
        if bounded_session.is_none() {
            // A transport page may split even the prefix. Keep the conservative bound until
            // enough bytes identify this reply, instead of trusting its first fragment.
            let mut prefix = Decoder::new(&joined);
            if let (Ok(_), Ok(tag)) = (prefix.array(), prefix.uint()) {
                // A malformed arity is still bounded before the full decoder refuses it.
                bounded_session = Some(matches!(
                    tag,
                    T_SESSION_ROWS | T_SESSION_PAGE | T_SESSION_PAGE_GAP
                ));
            }
        }
        d.finish().map_err(|_| bad())?;
        if !more {
            return Ok(Some(joined));
        }
        let mut next = Encoder::new();
        next.array(2).uint(T_REPLY_NEXT).uint(joined.len() as u64);
        write_frame(s, &next.finish()).await?;
        body = read_frame(s).await?.ok_or(Error::Ipc(IpcHandshake::Cut))?;
    }
}

/// A failed exchange with the node at `path`, with the connection ending under a write named as
/// the hang-up it is ([`hung_up`]).
pub(crate) async fn named(path: &Path, e: Error) -> Error {
    match e {
        Error::Ipc(IpcHandshake::Cut) => hung_up(path).await,
        e => e,
    }
}

// ---- server ----------------------------------------------------------------

/// A bound control socket. Dropping it stops accepting; the next owner removes its stale path.
#[derive(Debug)]
pub struct IpcServer {
    path: PathBuf,
    task: tokio::task::JoinHandle<()>,
}

impl IpcServer {
    /// The bound path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for IpcServer {
    fn drop(&mut self) {
        self.task.abort();
        // A successor may have replaced this pathname. Even an inode check followed by unlink
        // races that replacement, so teardown never removes it. `place_socket` already removes
        // the stale endpoint when the next owner binds.
    }
}

/// How long a client waits for a node to greet it, and for `vox status` to be answered. Both are
/// served off the actor the moment they are asked, so a node that takes this long is not busy: it
/// is suspended or stuck, and waiting longer only hides that.
pub const ANSWER_WITHIN: std::time::Duration = std::time::Duration::from_secs(10);

/// The error for a node that closed the connection before replying (V210-101): never "malformed",
/// since nothing arrived to be malformed. A fresh connection, bounded, tells a node that is gone
/// from one that ended this request itself.
///
/// **Running means greeting, not accepting**: a process being killed closes its connections and
/// its listening socket in whatever order the kernel takes, and a connect in between lands in the
/// backlog of a listener about to close. Measured: a daemon SIGKILLed mid-request was reported
/// "still running". Only a hello read back counts.
pub async fn hung_up(path: &Path) -> Error {
    let still_running = matches!(
        tokio::time::timeout(ANSWER_WITHIN, async {
            let mut s = connect_own(path).await?;
            read_frame(&mut s).await
        })
        .await,
        Ok(Ok(Some(_)))
    );
    Error::Ipc(IpcHandshake::HungUp { still_running })
}

/// The error for a node that did not answer within [`ANSWER_WITHIN`].
#[must_use]
pub fn silent() -> Error {
    Error::Ipc(IpcHandshake::Silent {
        secs: ANSWER_WITHIN.as_secs(),
    })
}

/// How long a node's actor may take to answer a [`Request::Ping`] before it is called stuck.
///
/// The actor reports itself busy past five seconds (`STALL_BUDGET`), and does its long work —
/// joins, passphrase checks, dials — off itself. Twelve times that is not a busy actor.
pub const ACTOR_WITHIN: std::time::Duration = std::time::Duration::from_secs(60);

/// Run `exchange` — one request on a connection to the node at `path` — for as long as that
/// node shows it is still answering.
///
/// Every [`ANSWER_WITHIN`] the exchange is still waiting, a second connection asks the node to
/// greet (within [`ANSWER_WITHIN`]) and its actor to answer a [`Request::Ping`] (within
/// [`ACTOR_WITHIN`]). A suspended node greets nobody; a stuck actor pings nobody back. Either
/// fails the exchange with an error that says which, instead of the wait that never ended
/// (V210-83). A node that is merely slow at this request answers both, and is waited for.
async fn while_answering<T>(
    path: &Path,
    node: Option<&crate::node::paths::NodeName>,
    attachment: Option<Digest32>,
    connector: Option<&std::sync::Arc<dyn NodeConnector>>,
    exchange: impl Future<Output = Result<T>>,
) -> Result<T> {
    tokio::pin!(exchange);
    loop {
        tokio::select! {
            // The answer wins a tie: a request answered as a check fails was answered.
            biased;
            out = &mut exchange => return out,
            alive = async {
                tokio::time::sleep(ANSWER_WITHIN).await;
                still_answering(path, node, attachment, connector).await
            } => alive?,
        }
    }
}

/// A new connection to the node at `path`, as one already open there: on the daemon's socket,
/// to the same attachment, holding it when `hold`.
async fn open_like(
    path: &Path,
    node: Option<&crate::node::paths::NodeName>,
    attachment: Option<Digest32>,
    connector: Option<&std::sync::Arc<dyn NodeConnector>>,
    hold: bool,
) -> Result<IpcClient> {
    match (node, attachment) {
        (Some(node), Some(attachment)) => {
            let at = NodeSocket::one_shot(path.to_owned(), node.clone())
                .for_attachment(attachment, hold);
            match connector {
                Some(connector) => std::sync::Arc::clone(connector).connect(&at).await,
                None => IpcClient::open_at(&at).await,
            }
        }
        (None, None) => IpcClient::open(path).await,
        _ => Err(Error::MalformedIpc("ipc attachment missing")),
    }
}

/// Whether the node at `path` greets a new connection and its actor answers a ping, or why not.
/// On the daemon's socket the new connection requires the same attachment.
async fn still_answering(
    path: &Path,
    node: Option<&crate::node::paths::NodeName>,
    attachment: Option<Digest32>,
    connector: Option<&std::sync::Arc<dyn NodeConnector>>,
) -> Result<()> {
    let mut probe = match open_like(path, node, attachment, connector, false).await {
        Ok(c) => c,
        Err(Error::Ipc(IpcHandshake::Silent { secs })) => {
            return Err(Error::Ipc(IpcHandshake::StoppedAnswering { secs }))
        }
        Err(e) => return Err(e),
    };
    // A bare exchange, not `request`, which would check on the check.
    let ping = async {
        if let Err(e) = write_frame(&mut probe.stream, &Request::Ping.to_bytes()).await {
            return Err(named(path, e).await);
        }
        read_frame(&mut probe.stream).await
    };
    match tokio::time::timeout(ACTOR_WITHIN, ping).await {
        // Any answer, even an error from a node too old to know the ping, is an answer.
        Ok(Ok(Some(_))) => Ok(()),
        Ok(Ok(None)) => Err(hung_up(path).await),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(Error::Ipc(IpcHandshake::Stuck {
            secs: ACTOR_WITHIN.as_secs(),
        })),
    }
}

/// Place a listening socket at `path`, `0600`, by binding a staging name and renaming it into
/// place, so no client ever finds the socket with a wider mode.
///
/// The directory is made private to this user first ([`prepare_socket_dir`]), and one that is
/// not is refused: whoever owns the directory can replace the socket in it. The stale socket file
/// of a process that died is **unlinked first**: `bind` fails with `AddrInUse` otherwise
/// (measured), and inheriting that error would report a dead predecessor as a live conflict. The
/// staging name is chmod'd to `0600` before the rename because `bind` itself yields `0755` from
/// the umask (also measured), so `path` is never a socket at any other mode (V210-72).
///
/// [`prepare_socket_dir`]: crate::node::paths::prepare_socket_dir
fn place_socket(path: &Path) -> Result<UnixListener> {
    crate::node::paths::prepare_socket_dir(path)?;
    // Never longer than `path`, so it fits wherever `path` does.
    let staging = path.with_extension("new");
    for stale in [staging.as_path(), path] {
        if std::fs::symlink_metadata(stale).is_ok() {
            std::fs::remove_file(stale).map_err(|e| Error::Path {
                op: "unlink stale control socket",
                detail: format!("{}: {e}", stale.display()),
            })?;
        }
    }
    let listener = UnixListener::bind(&staging).map_err(|e| Error::Path {
        op: "bind control socket",
        detail: format!("{}: {e}", staging.display()),
    })?;
    let placed = {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| Error::Path {
                op: "chmod control socket",
                detail: format!("{}: {e}", staging.display()),
            })
            .and_then(|()| {
                std::fs::rename(&staging, path).map_err(|e| Error::Path {
                    op: "place control socket",
                    detail: format!("{}: {e}", path.display()),
                })
            })
    };
    if let Err(e) = placed {
        let _ = std::fs::remove_file(&staging);
        return Err(e);
    }
    Ok(listener)
}

/// What a client opened over its connection and has not closed: a file offer's service,
/// a get's forward.
///
/// **They last as long as the connection** (V210-72). `vox room send` (since replaced by
/// `vox share`) and `vox room get` withdrew them only on Ctrl-C, so a SIGTERM, a SIGHUP, a closed terminal or a crash left
/// the offer's service registered — persisted, and pointing at a port some later process
/// could take — and the get's forward listening. The daemon sees the connection close
/// however the process ends, so it withdraws them itself.
#[derive(Default)]
struct Held {
    services: Vec<(Digest32, String)>,
    forwards: Vec<String>,
}

impl Held {
    /// What `request` would open or close, taken before it is served (a request is not
    /// cloned for this: some carry passphrases).
    fn intent(request: &Request) -> Intent {
        match request {
            // A kept offer outlives the connection that made it, as `vox service add` means it to.
            Request::AddService { persist: true, .. } => Intent::Nothing,
            Request::AddService {
                channel_id,
                service_tag,
                ..
            } => Intent::Offer(*channel_id, service_tag.clone()),
            Request::RemoveService {
                channel_id,
                service_tag,
            } => Intent::Withdraw(*channel_id, service_tag.clone()),
            Request::Forward { .. } => Intent::Forward,
            Request::StopForward { local } => Intent::StopForward(local.clone()),
            _ => Intent::Nothing,
        }
    }

    /// Note what `intent` did, given the node's `reply`.
    fn note(&mut self, intent: Intent, reply: &Frame) {
        match (intent, reply) {
            (Intent::Offer(c, t), Frame::Ok) => self.services.push((c, t)),
            (Intent::Withdraw(c, t), _) => self.services.retain(|(hc, ht)| !(*hc == c && *ht == t)),
            (Intent::Forward, Frame::Bound { local }) => self.forwards.push(local.clone()),
            (Intent::StopForward(local), _) => self.forwards.retain(|l| *l != local),
            _ => {}
        }
    }

    /// Withdraw everything still held.
    async fn release(self, handle: &NodeHandle) {
        for (channel_id, service_tag) in self.services {
            let _ = handle
                .apply(crate::node::api::NodeCommand::RemoveService {
                    channel_id,
                    service_tag,
                })
                .await;
        }
        for local in self.forwards {
            if let Ok(local) = local.parse() {
                let _ = handle
                    .apply(crate::node::api::NodeCommand::StopForward { local })
                    .await;
            }
        }
    }
}

/// See [`Held::intent`].
enum Intent {
    Offer(Digest32, String),
    Withdraw(Digest32, String),
    Forward,
    StopForward(String),
    Nothing,
}

/// Wait until `detached` says the node detached (ADR-026 L-3); for ever when there is none to
/// watch, or its sender is gone without saying so.
async fn node_detached(detached: &mut Option<tokio::sync::watch::Receiver<bool>>) {
    match detached {
        Some(rx) => {
            if rx.wait_for(|d| *d).await.is_err() {
                std::future::pending::<()>().await;
            }
        }
        None => std::future::pending::<()>().await,
    }
}

/// Serve requests, and stream once subscribed, until either side stops — or until the node
/// detaches (`detached`, ADR-026 L-3): a request in flight then, or the next one, is answered
/// [`Frame::NodeDetached`] and the connection ends, so a client holding a session sees its node
/// go and is never left on a dead one (L-7).
async fn serve_requests(
    mut stream: UnixStream,
    handle: &NodeHandle,
    held: &mut Held,
    mut detached: Option<(
        crate::node::paths::NodeName,
        tokio::sync::watch::Receiver<bool>,
    )>,
    extension: Option<std::sync::Arc<dyn Extension>>,
) -> Result<()> {
    let (node, mut watch) = match detached.take() {
        Some((node, rx)) => (Some(node), Some(rx)),
        None => (None, None),
    };
    let gone = |node: &Option<crate::node::paths::NodeName>| {
        node.clone()
            .map(|node| Frame::NodeDetached { node }.to_bytes())
    };
    let mut media = ipc_omp_media::Cache::default();
    // Serve requests until the client hangs up, or until it subscribes — which is
    // terminal, because from then on the connection is a one-way stream.
    loop {
        let next = tokio::select! {
            next = read_node_request(&mut stream) => next?,
            () = node_detached(&mut watch) => {
                if let Some(b) = gone(&node) {
                    let _ = write_frame(&mut stream, &b).await;
                }
                return Ok(());
            }
        };
        let Some(body) = next else {
            return Ok(());
        };
        // **Wiped as soon as it is decoded** (V210-94): a request can carry a room or identity
        // passphrase, and the frame is needed for nothing past its decoding. Freed as it was, it
        // kept a copy in memory after the node locked; held to the end of the request — which for
        // a join is the end of the join — it was still there when the lock reported done.
        // Measured through the shipped binary both times: one copy of a join's room passphrase.
        let body = zeroize::Zeroizing::new(body);
        // ADR-026 S-5: a request the daemon serves itself takes the connection for good.
        if let Some(ext) = extension.as_ref().filter(|e| e.claims(&body)) {
            let serving = ext.serve(body.to_vec(), stream, handle.clone());
            tokio::select! {
                () = serving => {}
                () = node_detached(&mut watch) => {}
            }
            return Ok(());
        }
        // PRD-001 R20: resolving a `.vox` name serves on; `vox up` holds the connection.
        if let Some(req) = crate::node::nameipc::NameRequest::parse(&body) {
            let served = tokio::select! {
                served = crate::node::nameipc::serve(&mut stream, handle, req) => served?,
                () = node_detached(&mut watch) => false,
            };
            if served {
                continue;
            }
            return Ok(());
        }
        // PRD-001 R35: `vox status`. Answered, and the connection serves on.
        if crate::node::status::is_request(&body) {
            crate::node::status::serve(&mut stream, handle).await?;
            continue;
        }
        // ADR-026 C-7: what a client that draws the node's rooms needs, the TUI first. Answered,
        // and the connection serves on.
        if crate::node::snapshot::is_request(&body) {
            write_reply(&mut stream, &crate::node::snapshot::answer(handle)).await?;
            continue;
        }
        // V030-11: `vox tunnel close`. The live tunnels are kept in this process, so it is
        // answered here, and the connection serves on.
        if let Some(which) = crate::node::status::close_request(&body) {
            // Only this node's own tunnels: a process may host several (ADR-026 P-1).
            let me = handle
                .view()
                .identity
                .map(|i| i.fingerprint)
                .unwrap_or_default();
            crate::node::status::serve_close(&mut stream, &me, &which).await?;
            continue;
        }
        // Protocol 6: an app request turns the connection into an app connection for
        // the rest of its life (ADR-022 decision 7, `node::appipc`).
        if let Some(app) = crate::node::appipc::AppRequest::parse(&body) {
            return match app {
                Ok(app) => tokio::select! {
                    r = crate::node::appipc::serve(stream, handle.clone(), app) => r,
                    () = node_detached(&mut watch) => Ok(()),
                },
                Err(e) => {
                    write_frame(
                        &mut stream,
                        &Frame::Error {
                            reason: e.to_string(),
                        }
                        .to_bytes(),
                    )
                    .await
                }
            };
        }
        let request = Request::from_bytes(&body);
        drop(body);
        let request = match request {
            Ok(r) => r,
            Err(e) => {
                // A request this build does not understand ends the connection
                // rather than being skipped: a client that cannot be understood
                // must not be left believing it was served. A client that took the
                // reply as an answer finds the connection ended, and is told the log
                // says why: so it does.
                eprintln!(
                    "vox: a client's request this node cannot read ended its connection: {e}; \
                     a `vox` of another build than this daemon's sends such requests"
                );
                let _ = write_frame(
                    &mut stream,
                    &Frame::Error {
                        reason: e.to_string(),
                    }
                    .to_bytes(),
                )
                .await;
                return Ok(());
            }
        };
        if matches!(request, Request::OmpMedia { .. }) {
            let reply = tokio::select! {
                reply = media.page(handle, &request) => reply,
                () = node_detached(&mut watch) => {
                    if let Some(body) = gone(&node) { let _ = write_frame(&mut stream, &body).await; }
                    return Ok(());
                },
            };
            match reply {
                Ok((reply, bound)) => {
                    write_bound(
                        std::slice::from_ref(&bound),
                        write_frame(&mut stream, &reply.to_bytes()),
                    )
                    .await?;
                }
                Err(reason) => {
                    write_frame(&mut stream, &Frame::Error { reason }.to_bytes()).await?
                }
            }
            continue;
        }
        if matches!(request, Request::Subscribe) {
            // Subscribe BEFORE acknowledging, so nothing emitted between the
            // request and the first read is missed.
            let events = handle.subscribe();
            write_frame(&mut stream, &Frame::Ok.to_bytes()).await?;
            // **What it missed, said first** (#407): a board connection made before this client
            // subscribed — at its attach, say — was noted then, to nobody. The same note, now.
            for (peer, note) in handle.view().boards_connected {
                let frame =
                    Frame::Event(crate::node::api::NodeEvent::ConnectionNote { peer, note });
                write_frame(&mut stream, &frame.to_bytes()).await?;
            }
            let writing = std::sync::atomic::AtomicBool::new(false);
            return tokio::select! {
                // Detach is signalled before the actor/event stream stops. Prefer that
                // authoritative terminal fact when both have become ready.
                biased;
                () = node_detached(&mut watch) => {
                    // Cancelling a partially written event must close the stream, not
                    // append a terminal frame into the middle of that event's bytes.
                    if !writing.load(std::sync::atomic::Ordering::Relaxed) {
                        if let Some(body) = gone(&node) {
                            let _ = write_frame(&mut stream, &body).await;
                        }
                    }
                    Ok(())
                },
                r = pump(&mut stream, handle, events, &writing) => r,
            };
        }
        let activity = match &request {
            Request::SessionPage {
                channel_id,
                which,
                before,
                limit,
            }
            | Request::SessionPageWithGap {
                channel_id,
                which,
                before,
                limit,
            } => {
                let limit = if *limit == 0 {
                    SESSION_PAGE_ROWS
                } else {
                    usize::try_from(*limit)
                        .unwrap_or(usize::MAX)
                        .min(SESSION_PAGE_ROWS)
                };
                Some((*channel_id, which.clone(), *before, Some(limit)))
            }
            Request::SessionEntries { channel_id } => Some((
                *channel_id,
                crate::node::drive::SessionFilter::All,
                None,
                None,
            )),
            _ => None,
        };
        if let Some((room, which, before, page_limit)) = activity {
            let writing = std::sync::atomic::AtomicBool::new(false);
            let started = std::sync::atomic::AtomicBool::new(false);
            tokio::select! {
                result = write_session_activity(&mut stream,handle,room,which,before,page_limit,matches!(request, Request::SessionPageWithGap { .. }),&writing,&started) => {
                    if !result? { return Ok(()); }
                },
                () = node_detached(&mut watch) => {
                    if !writing.load(std::sync::atomic::Ordering::Relaxed)
                        && !started.load(std::sync::atomic::Ordering::Relaxed) {
                        if let Some(body) = gone(&node) { let _ = write_frame(&mut stream,&body).await; }
                    }
                    return Ok(());
                },
            }
            continue;
        }
        let sessions = match &request {
            Request::Sessions { channel_id } => Some((*channel_id, None, true, false, None, None)),
            Request::SessionsPage { channel_id, after } => {
                Some((*channel_id, *after, false, false, None, None))
            }
            Request::SessionsOpenPage { channel_id, after } => {
                Some((*channel_id, *after, false, true, None, None))
            }
            Request::SessionLookup {
                channel_id,
                node,
                id,
            } => Some((
                *channel_id,
                None,
                false,
                false,
                Some(crate::node::channel::session_projection::Query::Exact {
                    node: *node,
                    id: id.clone(),
                }),
                None,
            )),
            Request::SessionSelectExact {
                channel_id,
                node,
                id,
            } => Some((
                *channel_id,
                None,
                false,
                false,
                Some(
                    crate::node::channel::session_projection::Query::SelectExact {
                        node: *node,
                        id: id.clone(),
                    },
                ),
                None,
            )),
            Request::SessionJoin { channel_id, node } => Some((
                *channel_id,
                None,
                false,
                true,
                Some(crate::node::channel::session_projection::Query::Join { node: *node }),
                None,
            )),
            Request::SessionLifecycle {
                channel_id,
                before,
                not_before,
            } => Some((
                *channel_id,
                None,
                false,
                false,
                None,
                Some((*before, *not_before)),
            )),
            _ => None,
        };
        if let Some((room, after, whole, open_only, selection, lifecycle)) = sessions {
            let writing = std::sync::atomic::AtomicBool::new(false);
            tokio::select! {
                result = write_sessions(&mut stream, handle, room, after, whole, open_only, selection, lifecycle, &writing) => {
                    match result {
                        Err(error) if asks_again(&error) => {}
                        result => if !result? { return Ok(()); },
                    }
                },
                () = node_detached(&mut watch) => {
                    if !writing.load(std::sync::atomic::Ordering::Relaxed) {
                        if let Some(body) = gone(&node) { let _ = write_frame(&mut stream, &body).await; }
                    }
                    return Ok(());
                },
            }
            continue;
        }
        let found = match &request {
            Request::Find {
                channel_id,
                entries,
            } => Some((
                *channel_id,
                crate::node::channel::history::Query::Locate {
                    entries: entries.clone(),
                },
            )),
            Request::Unread { channel_id } => Some((
                *channel_id,
                crate::node::channel::history::Query::LocateUnread,
            )),
            _ => None,
        };
        if let Some((channel_id, selection)) = found {
            let writing = std::sync::atomic::AtomicBool::new(false);
            tokio::select! {
                result = write_found(&mut stream, handle, channel_id, selection, &writing) => {
                    match result {
                        Err(error) if asks_again(&error) => {}
                        result => if !result? { return Ok(()); },
                    }
                }
                () = node_detached(&mut watch) => {
                    if !writing.load(std::sync::atomic::Ordering::Relaxed) {
                        if let Some(b) = gone(&node) {
                            let _ = write_frame(&mut stream, &b).await;
                        }
                    }
                    return Ok(());
                }
            }
            continue;
        }
        let intent = Held::intent(&request);
        let what = request_name(&request);
        let reply = tokio::select! {
            reply = collecting(serve_request(handle, request)) => reply,
            // **A client that hangs up mid-request is noticed then, not when the request ends**
            // (ADR-026 L-3): a `vox connect` stopped during its join kept its connection — and the
            // hold it carries on its node — until the join finished, so an implicit node's detach,
            // and the goodbye its connections owe their peers, waited on a join nobody wanted.
            // The request is abandoned; what it started in the node goes on, or stops with the
            // node.
            () = subscriber_gone(&stream) => return Ok(()),
            () = node_detached(&mut watch) => {
                if let Some(b) = gone(&node) {
                    let _ = write_frame(&mut stream, &b).await;
                }
                return Ok(());
            }
        };
        let (reply, bounds) = reply;
        held.note(intent, &reply);
        if matches!(
            reply,
            Frame::Rows { .. }
                | Frame::OperationPage { .. }
                | Frame::ArrivalPage { .. }
                | Frame::FilteredRows { .. }
                | Frame::MemberHellos(..)
                | Frame::RoomPage { .. }
                | Frame::ThreadPage { .. }
                | Frame::GovernancePage { .. }
                | Frame::WorkBoard { .. }
                | Frame::Order { .. }
                | Frame::Members { .. }
                | Frame::MemberObservation { .. }
                | Frame::KeyWaits { .. }
                | Frame::MemberConsents { .. }
                | Frame::Trusted { .. }
                | Frame::Presented { .. }
                | Frame::PeerSoftware { .. }
                | Frame::Rooms { .. }
                | Frame::Services { .. }
                | Frame::Shares { .. }
                | Frame::SessionPage { .. }
                | Frame::SessionPageWithGap { .. }
                | Frame::Sessions { .. }
                | Frame::SessionsPage { .. }
                | Frame::SessionLifecyclePage { .. }
                | Frame::PullStates { .. }
                | Frame::Decisions { .. }
                | Frame::Offers { .. }
        ) {
            // A collection is a read: one whose body expired before any of it was written is
            // asked again by the client (`IpcClient::request`), never failed.
            if let Err(error) =
                write_bound(&bounds, write_reply(&mut stream, &reply.to_bytes())).await
            {
                if !asks_again(&error) {
                    return Err(error);
                }
                let reason = crate::node::api::HISTORY_ASK_AGAIN.to_owned();
                write_frame(&mut stream, &Frame::Error { reason }.to_bytes()).await?;
            }
        } else {
            write_bound(&bounds, write_frame(&mut stream, &fitted(&reply, &what))).await?;
        }
    }
}

/// `reply`'s bytes, or, when they would not fit one frame, a plain error saying so in their place
/// (ADR-034 FR-2): the daemon never writes a frame its client would refuse.
fn fitted(reply: &Frame, what: &str) -> Vec<u8> {
    let bytes = reply.to_bytes();
    if bytes.len() <= frame_limit() {
        return bytes;
    }
    Frame::Error {
        reason: format!(
            "the answer to {what} was too large to send: {} bytes, and one reply holds at most {}",
            bytes.len(),
            frame_limit()
        ),
    }
    .to_bytes()
}

/// The name of `request`'s kind (`SessionEntries`), for a sentence about it: the start of its
/// `Debug`, which stops there, so no field (a passphrase) is ever formatted.
fn request_name(request: &Request) -> String {
    struct Head(String);
    impl std::fmt::Write for Head {
        fn write_str(&mut self, s: &str) -> std::fmt::Result {
            match s.find([' ', '{', '(']) {
                Some(end) => {
                    self.0.push_str(&s[..end]);
                    Err(std::fmt::Error)
                }
                None => {
                    self.0.push_str(s);
                    Ok(())
                }
            }
        }
    }
    let mut head = Head(String::new());
    let _ = std::fmt::write(&mut head, format_args!("{request:?}"));
    head.0
}

// ---- the account socket (ADR-026 §4) ---------------------------------------------------------

/// A connection's right to act as one attached node, as the daemon's router grants it for a
/// `Use` (ADR-026 C-2).
pub struct Lease {
    /// The node.
    pub node: crate::node::paths::NodeName,
    /// The exact attachment incarnation granted to this connection.
    pub attachment: Digest32,
    /// Its handle.
    pub handle: NodeHandle,
    /// Turns `true` when the node detaches (L-3).
    pub detached: tokio::sync::watch::Receiver<bool>,
    /// What the connection holds of the node (L-3, L-7): dropped when the connection ends, after
    /// what it opened is withdrawn, which may detach a node attached implicitly.
    pub hold: Option<Box<dyn std::any::Any + Send + Sync>>,
    /// A request the daemon serves itself, beyond the node's vocabulary, if it has one.
    pub extension: Option<std::sync::Arc<dyn Extension>>,
    /// What attaching the node said, when this `Use` attached it ([`DaemonFrame::Using`]).
    ///
    /// [`DaemonFrame::Using`]: crate::node::daemonipc::DaemonFrame::Using
    pub notes: Vec<String>,
}

/// A request the daemon's own build serves on a node's connection, beyond what this crate knows:
/// `vox lan up`, whose device comes from a root helper the daemon asks as its user (ADR-026 S-5).
/// It takes the connection for the rest of its life, as an app request does.
pub trait Extension: Send + Sync + 'static {
    /// Whether `body`, a frame the client sent, is this extension's request.
    fn claims(&self, body: &[u8]) -> bool;
    /// Serve the request in `body` on `stream` as the node `handle`, until the client goes.
    fn serve(
        &self,
        body: Vec<u8>,
        stream: UnixStream,
        handle: NodeHandle,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;
}

/// What the account socket asks of the daemon: implemented by its router.
pub trait Dispatch: Send + Sync + 'static {
    /// The hello every connection is greeted with ([`crate::node::daemonipc::DaemonFrame::Hello`]).
    fn hello(&self) -> crate::node::daemonipc::DaemonFrame;
    /// Grant a `Use`, or refuse it.
    fn use_node(
        &self,
        using: crate::node::daemonipc::UseNode,
    ) -> impl std::future::Future<Output = std::result::Result<Lease, crate::node::daemonipc::Refusal>>
           + Send;
    /// Answer a daemon request (not `Subscribe`, which the socket serves from [`Dispatch::events`]).
    fn daemon(
        &self,
        request: crate::node::daemonipc::DaemonRequest,
    ) -> impl std::future::Future<Output = crate::node::daemonipc::DaemonFrame> + Send;
    /// A new subscription to the daemon's events.
    fn events(&self) -> tokio::sync::broadcast::Receiver<crate::node::daemonipc::DaemonEvent>;
    /// Where the socket counts its open connections, if the daemon wants them counted (an
    /// auto-started daemon exits once it has no node and no connection, ADR-026 L-8).
    fn connections(&self) -> Option<std::sync::Arc<std::sync::atomic::AtomicUsize>> {
        None
    }
    /// Say, in this process's log (its stderr: a detached daemon's `.daemon/log`), that a
    /// request was ended with no reply, and why (#666).
    fn unanswered(&self, why: &str) {
        eprintln!("vox daemon: {why}");
    }
}

/// One counted connection: counted while it lives.
struct Counted(Option<std::sync::Arc<std::sync::atomic::AtomicUsize>>);

impl Counted {
    fn new(n: Option<std::sync::Arc<std::sync::atomic::AtomicUsize>>) -> Self {
        if let Some(n) = &n {
            n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        Self(n)
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        if let Some(n) = &self.0 {
            n.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

/// Bind the account's one control socket at `path` (ADR-026 C-1): mode `0600`, every peer checked
/// as this user and never uid 0, each connection served by `dispatch`.
///
/// # Errors
/// If the socket cannot be placed.
pub fn bind_account<D: Dispatch>(dispatch: std::sync::Arc<D>, path: PathBuf) -> Result<IpcServer> {
    // `.daemon/` is the daemon's own, made private here if the lock has not made it yet. **Not
    // the shared fallback** (`/tmp/vox-<uid>-<16 hex>`, for a data root whose socket path is too long):
    // `create_private_dir` follows a symlink and changes the mode of whatever it points at, and
    // anyone can plant one there. `place_socket` creates or refuses that one itself, by lstat.
    if let Some(dir) = path.parent() {
        if !crate::node::paths::is_socket_fallback_dir(dir) {
            crate::node::paths::create_private_dir(dir)?;
        }
    }
    let listener = place_socket(&path)?;
    let me = crate::node::paths::my_uid();
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                // **An accept error is not the end of the socket** (V210-72). They are
                // transient — the process or the system out of descriptors (EMFILE, ENFILE), a
                // connection aborted before it was taken (ECONNABORTED), no buffer space — and
                // returning here would end the control socket for good while the daemon ran on.
                // The pause keeps an exhausted descriptor table from being spun on; the
                // connection waits in the backlog meanwhile.
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            };
            if !admitted(stream.peer_cred().ok().map(|c| c.uid()), me) {
                continue;
            }
            let dispatch = std::sync::Arc::clone(&dispatch);
            let counted = Counted::new(dispatch.connections());
            tokio::spawn(async move {
                // **A request ended without a reply is said in the daemon's log** (#666): the
                // client tells its person "its log says why", so the log must. The client gone
                // (a cut write) is no request ended by the daemon, and says nothing.
                let served = tokio::spawn(serve_account(stream, std::sync::Arc::clone(&dispatch)));
                match served.await {
                    Ok(Ok(()) | Err(Error::Ipc(IpcHandshake::Cut))) => {}
                    Ok(Err(e)) => dispatch.unanswered(&format!(
                        "a client's request was ended without a reply: {e}"
                    )),
                    Err(e) if e.is_panic() => {
                        let payload = e.into_panic();
                        let why = payload
                            .downcast_ref::<&str>()
                            .map(|s| (*s).to_owned())
                            .or_else(|| payload.downcast_ref::<String>().cloned())
                            .unwrap_or_else(|| "a panic with no message".to_owned());
                        dispatch.unanswered(&format!(
                            "a client's request was ended without a reply: serving it panicked: \
                             {why}"
                        ));
                    }
                    Err(_) => {}
                }
                drop(counted);
            });
        }
    });
    Ok(IpcServer { path, task })
}

/// Whether a peer of uid `peer` may use the account socket of a daemon running as `me`: only the
/// same user, and **never root** (ADR-026 C-1, S-5), even a daemon run as root.
fn admitted(peer: Option<u32>, me: u32) -> bool {
    peer.is_some_and(|p| p == me && p != 0)
}

/// One connection to the account socket: the daemon's hello, the client's opening, then the
/// node's requests or the daemon's answer.
async fn serve_account<D: Dispatch>(
    mut stream: UnixStream,
    dispatch: std::sync::Arc<D>,
) -> Result<()> {
    use crate::node::daemonipc::{DaemonFrame, DaemonRequest, Opening};
    write_frame(&mut stream, &dispatch.hello().to_bytes()).await?;
    let Some(body) = read_reply(&mut stream).await? else {
        return Ok(());
    };
    // Wiped once decoded: an opening can carry passphrases (C-6).
    let body = zeroize::Zeroizing::new(body);
    let opening = Opening::from_bytes(&body);
    drop(body);
    match opening {
        Err(e) => {
            write_frame(
                &mut stream,
                &Frame::Error {
                    reason: e.to_string(),
                }
                .to_bytes(),
            )
            .await
        }
        Ok(Opening::Use(using)) => match dispatch.use_node(using).await {
            Err(refusal) => {
                write_frame(&mut stream, &DaemonFrame::Refused(refusal).to_bytes()).await
            }
            Ok(lease) => serve_node(stream, lease).await,
        },
        Ok(Opening::Daemon(DaemonRequest::Subscribe)) => {
            let mut events = dispatch.events();
            write_frame(&mut stream, &DaemonFrame::Ok.to_bytes()).await?;
            loop {
                // Noticed even with no event to send (see `pump`).
                let next = tokio::select! {
                    next = events.recv() => next,
                    () = subscriber_gone(&stream) => return Ok(()),
                };
                match next {
                    Ok(ev) => {
                        write_frame(&mut stream, &DaemonFrame::Event(ev).to_bytes()).await?;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return Ok(()),
                }
            }
        }
        Ok(Opening::Daemon(request)) => {
            let answer = dispatch.daemon(request).await;
            write_frame(&mut stream, &answer.to_bytes()).await
        }
    }
}

/// Serve a granted `Use`: say `Using`, then the node's requests until the client goes or the node
/// detaches; then withdraw what the connection opened and let go of the node.
///
/// # Errors
/// If the `Using` cannot be written.
pub async fn serve_node(mut stream: UnixStream, lease: Lease) -> Result<()> {
    let Lease {
        node,
        attachment,
        handle,
        detached,
        hold,
        extension,
        notes,
    } = lease;
    let using = crate::node::daemonipc::DaemonFrame::Using {
        node: node.clone(),
        me: handle.view().identity.map(|i| i.fingerprint),
        attachment,
        notes,
    };
    let wrote = write_frame(&mut stream, &using.to_bytes()).await;
    let mut held = Held::default();
    // What ended the connection is returned, not dropped (#679): a request it ended without a
    // reply (a frame past the limit, say) is said in the daemon's log by whoever serves it.
    let served = if wrote.is_ok() {
        serve_requests(
            stream,
            &handle,
            &mut held,
            Some((node, detached.clone())),
            extension,
        )
        .await
    } else {
        Ok(())
    };
    // A detached node has nothing left to withdraw from: its actor has stopped.
    if !*detached.borrow() {
        held.release(&handle).await;
    }
    drop(hold);
    wrote.and(served)
}

/// Apply `command` and answer `Ok`, or the outcome as an error.
async fn plain(handle: &NodeHandle, command: crate::node::api::NodeCommand) -> Frame {
    match handle.apply(command).await {
        crate::node::api::Outcome::Done => Frame::Ok,
        other => Frame::Error {
            reason: other.to_string(),
        },
    }
}

/// Prove the caller holds the identity passphrase, or say why not. A right one is an entry of it,
/// so the node's keyring window starts again (V210-159).
async fn verify_operator(
    handle: &NodeHandle,
    mut passphrase: zeroize::Zeroizing<String>,
) -> std::result::Result<(), Frame> {
    match handle
        .apply(crate::node::api::NodeCommand::VerifyPassphrase {
            passphrase: crate::node::api::Secret::new(
                std::mem::take(&mut *passphrase).into_bytes(),
            ),
        })
        .await
    {
        crate::node::api::Outcome::Done => Ok(()),
        crate::node::api::Outcome::Failed(crate::node::api::Fault::WrongPassphrase) => {
            Err(Frame::Error {
                reason: "the identity passphrase does not match; the trust keyring is only \
                         editable by whoever holds it"
                    .to_owned(),
            })
        }
        // Only a wrong passphrase is one. A node with no identity, or shutting down, or a check
        // that failed inside, was reported as a mistyped passphrase, and the person retyped a
        // right one (V210-83).
        other => Err(Frame::Error {
            reason: other.to_string(),
        }),
    }
}

/// [`verify_operator`] for a passphrase that was given; for none (the empty string), the node's
/// keyring window decides.
///
/// **The empty string is also a passphrase** (V030-36): an identity may have none. So an empty
/// one is checked too, and a match counts as the passphrase entered, opening the window; a
/// mismatch is "none given", not a wrong passphrase. Without that, an identity with no
/// passphrase could never change its keyring once the window had passed.
///
/// Answers whether the passphrase was proved: a proved change is made as
/// [`NodeCommand::Proved`](crate::node::api::NodeCommand::Proved), which the window does not
/// refuse.
async fn verify_given(
    handle: &NodeHandle,
    passphrase: zeroize::Zeroizing<String>,
) -> std::result::Result<bool, Frame> {
    if passphrase.is_empty() {
        return Ok(verify_operator(handle, passphrase).await.is_ok());
    }
    verify_operator(handle, passphrase).await.map(|()| true)
}

/// **For proofs only.** When set, a keyring change whose passphrase was just proved waits this
/// many milliseconds between the check and the change, which stands for a daemon too busy to
/// make it at once, past the keyring window. Nothing a person runs sets it; unset, nothing
/// changes. Not compiled in without the `test-knobs` feature.
#[cfg(feature = "test-knobs")]
pub const TEST_PROVED_CHANGE_DELAY_ENV: &str = "VOX_TEST_PROVED_CHANGE_DELAY_MS";

/// `change`, as [`NodeCommand::Proved`](crate::node::api::NodeCommand::Proved) when its
/// passphrase was just proved.
async fn proved_if(
    proved: bool,
    change: crate::node::api::NodeCommand,
) -> crate::node::api::NodeCommand {
    if !proved {
        return change;
    }
    #[cfg(feature = "test-knobs")]
    if let Some(ms) = std::env::var(TEST_PROVED_CHANGE_DELAY_ENV)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
    {
        tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
    }
    crate::node::api::NodeCommand::Proved {
        change: Box::new(change),
    }
}

/// What one page of a Session may carry of body and id: the row budget, less each row's overhead.
fn session_page_bytes() -> usize {
    rows_budget().saturating_sub(SESSION_PAGE_ROWS * ROW_OVERHEAD)
}

/// What the daemon's index says of one Session (ADR-034 FR-5), so a client lists Sessions and
/// counts what waits in them without reading their entries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionSummary {
    /// How many entries this node holds of it, the drive entries naming it among them.
    pub entries: u64,
    /// Its newest entry, if it has one here.
    pub newest: Option<Digest32>,
    /// The requests waiting in it that this node may answer: none without drive, or once it ended.
    pub waiting: u32,
}

// A page always carries at least one Session entry, so the largest must fit by itself.
const _: () = assert!(
    crate::node::content::MAX_TEXT_LEN + crate::node::content::MAX_SESSION_ID_LEN + ROW_OVERHEAD
        <= ROWS_BUDGET
);

/// One page of a collection reply: entries in id order, strictly after `after`, at most
/// [`PAGE_ENTRIES`] of them and at most [`ROWS_BUDGET`] bytes, and at least one while any
/// remain.
///
/// **Every collection reply is paged** (V210-16). `Rooms` used to be the whole list in one
/// frame, and the client refuses a frame over `MAX_FRAME`: past about 1,540 rooms at the
/// longest local name, `vox room list` and every command that resolves a room by name
/// stopped working, and rooms are unbounded. `Trusted` is bounded — the keyring holds at
/// most `MAX_TRUSTED` (1,024) entries, about 100 KiB — and is paged the same way so that
/// no collection reply depends on a cap elsewhere staying small.
/// Ordering by id rather than by position means a page boundary survives a room being
/// added or removed between pages: the next page starts at the first id past the cursor.
fn page<T>(
    mut items: Vec<T>,
    after: Option<Digest32>,
    key: impl Fn(&T) -> (Digest32, usize),
) -> Vec<T> {
    items.sort_by_key(|t| key(t).0);
    let mut out = Vec::new();
    let mut bytes = 0usize;
    for t in items {
        let (id, len) = key(&t);
        if after.is_some_and(|a| id <= a) {
            continue;
        }
        let cost = len + ENTRY_OVERHEAD;
        if !out.is_empty() && (out.len() >= PAGE_ENTRIES || bytes + cost > rows_budget()) {
            break;
        }
        bytes += cost;
        out.push(t);
    }
    out
}

/// `text` on one line, so a detail line in a [`Frame::Error`] stays one line.
fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Both post paths use identical envelope/card handling; checked posts keep the captured
/// incarnation through every sync retry and validate it at final append admission.
async fn serve_post(
    handle: &NodeHandle,
    channel_id: Digest32,
    text: String,
    card: bool,
    instance: Option<[u8; 16]>,
) -> Frame {
    // A stale or explicit target cannot publish this session into another repository's
    // room, including an automatic coordination hello. Check before any append or fetch.
    if let Ok(env) = vox_agentcomms::envelope::Envelope::parse(&text) {
        if let Err(reason) =
            crate::node::sessions::check_working_room(handle.paths(), &env.from, &channel_id)
        {
            return Frame::Error { reason };
        }
    }
    // **A link card is fetched here, by the sender's node, once** (ADR-028 F-10), and
    // travels in the message: no reader's node ever contacts the linked site.
    let text = if card {
        crate::node::card::attach(&text).await
    } else {
        text
    };
    // **The session's name, filled by its node** (ADR-029 MD-2): whatever verb or client
    // posted, a message from a registered session carries the name its harness gives.
    let text = crate::node::sessions::fill_name(handle.paths(), &text);
    // **A post too long says how long, against what, and why** (#549): a post from a
    // session carries the session's id and name around its words, so words that fit
    // alone may not fit with them. "That is longer than this field allows" named no field.
    let max = crate::node::content::MAX_TEXT_LEN;
    if text.len() > max {
        let from_session = vox_agentcomms::envelope::Envelope::parse(&text)
            .is_ok_and(|e| !e.from.trim().is_empty());
        return Frame::Error {
            reason: format!(
                "this post is {} bytes as the room keeps it{}; a post holds at most {max} \
                 bytes (64 KiB), so it must be {} bytes shorter",
                text.len(),
                if from_session {
                    ", with the id and name of the session posting it"
                } else {
                    ""
                },
                text.len() - max
            ),
        };
    }
    match room_write(handle, channel_id, || match instance {
        Some(instance) => crate::node::api::NodeCommand::SendTextAt {
            channel_id,
            text: text.clone(),
            instance,
        },
        None => crate::node::api::NodeCommand::SendText {
            channel_id,
            text: text.clone(),
        },
    })
    .await
    {
        crate::node::api::Outcome::Done => Frame::Ok,
        other => Frame::Error {
            reason: other.to_string(),
        },
    }
}

/// How long a room write waits for its room to become writable by itself.
const WRITABLE_WITHIN: std::time::Duration = std::time::Duration::from_secs(30);

/// Apply the room write `command` makes, waiting up to [`WRITABLE_WITHIN`] while the room is not
/// writable yet and becomes so by itself (ADR-056 D-6): a room just joined, until its first sync
/// with another member ends (V210-164), so `vox room join … && vox room post …` works; and a room
/// whose own history this node is recovering, until that recovery completes. Each publication of
/// the room's state is checked, and the write is tried again only once it says the room is
/// writable; nothing is asked again on a clock. Own history that conflicts never resolves by
/// itself, and a room no longer open is not waited for: those are refused at once.
async fn room_write(
    handle: &NodeHandle,
    channel_id: Digest32,
    command: impl Fn() -> crate::node::api::NodeCommand,
) -> crate::node::api::Outcome {
    use crate::node::api::{Fault, Outcome};
    // Whether the room is writable now, or `None` when waiting cannot make it so: its own
    // history conflicts, or it is no longer open. An open room's detail may be missing for a
    // moment (`NodeHandle::open_detail`); that is waited for.
    let writable = |view: &crate::node::api::NodeView| match view
        .open_channels
        .iter()
        .find(|detail| detail.channel_id == channel_id)
    {
        Some(detail) if detail.own_history_forked => None,
        Some(detail) => Some(detail.synced && !detail.own_history_behind),
        None => view
            .channels
            .iter()
            .any(|room| room.channel_id == channel_id && room.open)
            .then_some(false),
    };
    let deadline = tokio::time::Instant::now() + WRITABLE_WITHIN;
    let mut view = handle.watch();
    loop {
        // Seen before the write is tried, so a publication after its refusal ends the wait.
        view.borrow_and_update();
        let refused = handle.apply(command()).await;
        if !matches!(
            refused,
            Outcome::Failed(Fault::RoomNotSynced | Fault::OwnHistoryBehind)
        ) || writable(&view.borrow()).is_none()
        {
            return refused;
        }
        let waited = tokio::time::timeout_at(deadline, async {
            loop {
                if view.changed().await.is_err() {
                    return false;
                }
                match writable(&view.borrow_and_update()) {
                    Some(false) => {}
                    Some(true) => return true,
                    None => return false,
                }
            }
        })
        .await;
        if !matches!(waited, Ok(true)) {
            return refused;
        }
    }
}

/// One page of a room's messages in `selection` by arrival, for [`Request::Structured`] and
/// [`Request::Thread`]: after the message `since` names, or after the position `resume`. A
/// position is answered only in the saved copy of the room it was taken in; the node's page of
/// another starts from that copy's first message, so it is refused rather than read as more.
async fn selected_rows(
    handle: &NodeHandle,
    channel_id: Digest32,
    selection: crate::node::channel::history::Selection,
    since: Option<Digest32>,
    resume: Option<HistoryCursor>,
) -> Frame {
    use crate::node::channel::history::{Query, Reply};
    let query = match (since, resume) {
        (Some(_), Some(_)) => {
            return Frame::Error {
                reason: "a read continues after a message or a position, not both".into(),
            }
        }
        (_, Some(at)) => Query::CursorPage {
            after: Some(at),
            selection: Some(selection),
            limit: PAGE_ENTRIES,
        },
        (since, None) => Query::Filtered {
            selection,
            since,
            resume: None,
            limit: PAGE_ENTRIES,
        },
    };
    match handle.room_history(channel_id, query).await {
        Ok(Reply::Page { rows, .. }) => Frame::Rows { rows },
        Ok(Reply::CursorPage(page)) if resume.is_some_and(|at| at.instance == page.instance) => {
            Frame::Rows { rows: page.rows }
        }
        Ok(Reply::CursorPage(_)) => Frame::Error {
            reason: "the saved room changed while reading; read again".into(),
        },
        Ok(_) => Frame::Error {
            reason: "unexpected history answer".into(),
        },
        Err(reason) => Frame::Error { reason },
    }
}

/// Answer one request against the node.
///
/// Every failure comes back as [`Frame::Error`] rather than ending the
/// connection: a client that asked for a room it does not have should be told so
/// and be able to ask something else.
async fn serve_request(handle: &NodeHandle, request: Request) -> Frame {
    // A preparing room is not empty, closed, or waiting for another passphrase. Refuse
    // its operation promptly without blocking node controls or creating a second opener.
    let room = match &request {
        Request::HistoryDemand {
            action:
                crate::node::api::HistoryDemandAction::Status
                | crate::node::api::HistoryDemandAction::Cancel { .. },
            ..
        } => None,
        Request::HistoryDemand { channel_id, .. }
        | Request::WorkBoard { channel_id, .. }
        | Request::Footers { channel_id, .. }
        | Request::ArrivalHead { channel_id, .. }
        | Request::ArrivalPage { channel_id, .. }
        | Request::OperationPage { channel_id, .. }
        | Request::GovernancePage { channel_id, .. }
        | Request::MemberHellos { channel_id, .. }
        | Request::RoomViewPage { channel_id, .. }
        | Request::RoomViewFind { channel_id, .. }
        | Request::RoomViewRevision { channel_id, .. }
        | Request::RoomPage { channel_id, .. }
        | Request::ThreadPage { channel_id, .. }
        | Request::MarkRead { channel_id, .. }
        | Request::MarkReadAt { channel_id, .. }
        | Request::UnreadSummary { channel_id, .. }
        | Request::Post { channel_id, .. }
        | Request::PostAt { channel_id, .. }
        | Request::Read { channel_id, .. }
        | Request::Order { channel_id, .. }
        | Request::Roster { channel_id, .. }
        | Request::MemberObservation { channel_id, .. }
        | Request::KeyWaits { channel_id, .. }
        | Request::MemberConsents { channel_id, .. }
        | Request::AddService { channel_id, .. }
        | Request::Services { channel_id, .. }
        | Request::Share { channel_id, .. }
        | Request::ShareStop { channel_id, .. }
        | Request::ShareList { channel_id, .. }
        | Request::AppendSession { channel_id, .. }
        | Request::SessionShare { channel_id, .. }
        | Request::OmpMedia { channel_id, .. }
        | Request::SessionEntries { channel_id, .. }
        | Request::SessionPage { channel_id, .. }
        | Request::SessionPageWithGap { channel_id, .. }
        | Request::Sessions { channel_id, .. }
        | Request::SessionsPage { channel_id, .. }
        | Request::SessionsOpenPage { channel_id, .. }
        | Request::SessionJoin { channel_id, .. }
        | Request::SessionsWaiting { channel_id, .. }
        | Request::SessionsPending { channel_id, .. }
        | Request::SessionLookup { channel_id, .. }
        | Request::SessionSelectExact { channel_id, .. }
        | Request::SessionSelectionRevision { channel_id, .. }
        | Request::SessionLifecycle { channel_id, .. }
        | Request::Pull { channel_id, .. }
        | Request::PullStates { channel_id, .. }
        | Request::PullStatesFor { channel_id, .. }
        | Request::RemoveService { channel_id, .. }
        | Request::Forward { channel_id, .. }
        | Request::CheckRoomPassphrase { channel_id, .. }
        | Request::Invite { channel_id, .. }
        | Request::OpenRoom { channel_id, .. }
        | Request::Leave { channel_id, .. }
        | Request::SetRetention { channel_id, .. }
        | Request::SetStepRetention { channel_id, .. }
        | Request::RoomAnchors { channel_id, .. }
        | Request::ChangeRoomAnchors { channel_id, .. }
        | Request::RenameRoom { channel_id, .. }
        | Request::RemoveRoomMember { channel_id, .. }
        | Request::ReadmitRoomMember { channel_id, .. }
        | Request::End { channel_id, .. }
        | Request::SetAdmin { channel_id, .. }
        | Request::Admins { channel_id, .. }
        | Request::IdleEnd { channel_id, .. }
        | Request::Structured { channel_id, .. }
        | Request::Tagged { channel_id, .. }
        | Request::Thread { channel_id, .. }
        | Request::ThreadSummary { channel_id, .. }
        | Request::RoomDisplayRevision { channel_id, .. }
        | Request::RoomReadRevision { channel_id, .. }
        | Request::EntryPrefix { channel_id, .. }
        | Request::Count { channel_id, .. }
        | Request::Unread { channel_id, .. }
        | Request::Find { channel_id, .. }
        | Request::Agree { channel_id, .. } => Some(channel_id),
        _ => None,
    };
    if !matches!(
        request,
        Request::OpenRoom { .. } | Request::Leave { .. } | Request::CheckRoomPassphrase { .. }
    ) {
        let view = handle.view();
        if let Some(failure) = room
            .and_then(|id| view.channels.iter().find(|c| c.channel_id == *id))
            .and_then(|channel| channel.open_failure.as_ref())
        {
            return Frame::Error {
                reason: failure.clone(),
            };
        }
    }
    if room.is_some_and(|id| {
        handle
            .view()
            .channels
            .iter()
            .any(|c| c.channel_id == *id && c.preparing)
    }) {
        // With what it waits for, when the room has said: a stuck room and a slow one
        // read differently (#991).
        let waiting = room.and_then(|id| {
            handle
                .view()
                .channels
                .iter()
                .find(|c| c.channel_id == *id)
                .and_then(|c| c.waiting.clone())
        });
        return Frame::Error {
            reason: match waiting {
                Some((what, since)) => format!(
                    "{}; it waits for {what}, {}",
                    crate::node::api::Fault::RoomPreparing.explain(),
                    crate::node::status::since_text(since)
                ),
                None => crate::node::api::Fault::RoomPreparing.explain().into(),
            },
        };
    }
    let frame = match request {
        Request::OperationPage {
            channel_id,
            author,
            op,
            through,
            after,
            revision,
        } => {
            use crate::node::channel::history::{Query, Reply};
            match handle
                .room_history(
                    channel_id,
                    Query::OperationPage {
                        author,
                        op,
                        through,
                        after,
                        revision,
                    },
                )
                .await
            {
                Ok(Reply::OperationPage {
                    rows,
                    next,
                    revision,
                    conflict_at,
                    ..
                }) => Frame::OperationPage {
                    rows,
                    next,
                    revision,
                    conflict_at,
                },
                Ok(_) => Frame::Error {
                    reason: "unexpected operation page reply".into(),
                },
                Err(reason) => Frame::Error { reason },
            }
        }
        Request::UnreadSummary { channel_id } => {
            use crate::node::channel::history::{Query, Reply};
            match handle.room_history(channel_id, Query::UnreadSummary).await {
                Ok(Reply::UnreadSummary(summary)) => Frame::UnreadSummary { summary },
                Ok(_) => Frame::Error {
                    reason: "unexpected unread summary reply".into(),
                },
                Err(reason) => Frame::Error { reason },
            }
        }
        Request::MarkReadAt {
            channel_id,
            instance,
            entries,
        } => match handle
            .apply(crate::node::api::NodeCommand::MarkRead {
                channel_id,
                entries,
                expected_instance: Some(instance),
            })
            .await
        {
            crate::node::api::Outcome::Done => Frame::Ok,
            other => Frame::Error {
                reason: other.to_string(),
            },
        },
        Request::Footers {
            channel_id,
            instance,
            entries,
            limit,
        } => {
            use crate::node::channel::history::{Query, Reply};
            let answer = async {
                let (mut rows, tags) = match handle
                    .room_history(
                        channel_id,
                        Query::Footers {
                            instance,
                            entries: entries.clone(),
                            limit,
                        },
                    )
                    .await?
                {
                    Reply::Footers { rows, tags } => (rows, tags),
                    _ => return Err("unexpected footer reply".to_owned()),
                };
                let shares = std::sync::Arc::clone(handle.shares());
                rows = tokio::task::spawn_blocking(move || -> std::result::Result<_, String> {
                    for ((row, tag), selection) in rows.iter_mut().zip(tags).zip(entries) {
                        if let Some(tag) = tag {
                            (row.pulled_by, row.pulled_after) = shares.pulled_page(
                                channel_id,
                                row.entry,
                                &tag,
                                selection.pulled_after,
                                limit,
                            )?;
                        }
                    }
                    Ok(rows)
                })
                .await
                .map_err(|error| error.to_string())??;
                if handle
                    .history_reader()
                    .arrival_head(channel_id)
                    .await?
                    .instance
                    != instance
                {
                    return Err("the saved room changed; open its current page again".into());
                }
                let reply = Frame::Footers { instance, rows };
                if reply.to_bytes().len() > 128 * 1024 {
                    return Err("message footer page exceeds 128 KiB; select fewer messages".into());
                }
                Ok(reply)
            }
            .await;
            answer.unwrap_or_else(|reason| Frame::Error { reason })
        }
        Request::HistoryDemand {
            channel_id,
            instance,
            action,
        } => {
            let (reply, receive) = tokio::sync::oneshot::channel();
            match handle
                .apply(crate::node::api::NodeCommand::HistoryDemand {
                    channel_id,
                    instance,
                    action,
                    reply,
                })
                .await
            {
                crate::node::api::Outcome::Done => match receive.await {
                    Ok(Ok(status)) => Frame::HistoryDemand { status },
                    Ok(Err(reason)) => Frame::Error { reason },
                    Err(_) => Frame::Error {
                        reason: "history demand preparation stopped".into(),
                    },
                },
                other => Frame::Error {
                    reason: other.to_string(),
                },
            }
        }
        Request::ArrivalHead { channel_id } => {
            match handle.history_reader().arrival_head(channel_id).await {
                Ok(head) => Frame::ArrivalHead { head },
                Err(reason) => Frame::Error { reason },
            }
        }
        Request::ArrivalPage { channel_id, after } => {
            match handle
                .history_reader()
                .arrival_page(channel_id, Some(after), PAGE_ENTRIES)
                .await
            {
                Ok(page) => Frame::ArrivalPage {
                    rows: page.rows,
                    instance: page.instance,
                    next: page.next,
                },
                Err(reason) => Frame::Error { reason },
            }
        }
        Request::GovernancePage { channel_id, query } => {
            use crate::node::channel::history::{Query, Reply};
            match handle
                .room_history(channel_id, Query::Governance(query))
                .await
            {
                Ok(Reply::Governance(page)) => Frame::GovernancePage { page },
                Ok(_) => Frame::Error {
                    reason: "unexpected governance page reply".into(),
                },
                Err(reason) => Frame::Error { reason },
            }
        }
        Request::RoomViewPage {
            channel_id,
            view,
            instance,
            before,
            limit,
        } => {
            use crate::node::channel::history::{Query, Reply};
            let limit = if limit == 0 {
                SESSION_PAGE_ROWS
            } else {
                usize::try_from(limit)
                    .unwrap_or(usize::MAX)
                    .min(SESSION_PAGE_ROWS)
            };
            match handle
                .room_history(
                    channel_id,
                    Query::ViewPage {
                        view,
                        instance,
                        before,
                        limit,
                    },
                )
                .await
            {
                Ok(Reply::Older {
                    rows,
                    older,
                    provisional,
                }) => Frame::RoomPage {
                    rows,
                    older,
                    provisional,
                },
                Ok(_) => Frame::Error {
                    reason: "unexpected selected room history answer".into(),
                },
                Err(reason) => Frame::Error { reason },
            }
        }
        Request::RoomPage {
            channel_id,
            before,
            limit,
        } => {
            use crate::node::channel::history::{Query, Reply};
            let limit = if limit == 0 {
                SESSION_PAGE_ROWS
            } else {
                usize::try_from(limit)
                    .unwrap_or(usize::MAX)
                    .min(SESSION_PAGE_ROWS)
            };
            match handle
                .room_history(channel_id, Query::Older { before, limit })
                .await
            {
                Ok(Reply::Older {
                    rows,
                    older,
                    provisional,
                }) => Frame::RoomPage {
                    rows,
                    older,
                    provisional,
                },
                Ok(_) => Frame::Error {
                    reason: "unexpected room history answer".into(),
                },
                Err(reason) => Frame::Error { reason },
            }
        }
        // Handled by the caller; the connection becomes a stream.
        Request::Subscribe => Frame::Ok,
        Request::Ping => match handle.apply(crate::node::api::NodeCommand::Ping).await {
            crate::node::api::Outcome::Done => Frame::Ok,
            other => Frame::Error {
                reason: other.to_string(),
            },
        },
        // A keyring change (V210-159). A passphrase given is checked first, and the command is
        // only issued if it passes; a right one is also an entry of it, so the window starts
        // again. None given is the empty string, and the node then allows the change only
        // within its window since the passphrase was last entered, and otherwise refuses it
        // with `Fault::PassphraseNeeded`, which the client answers by asking for it.
        Request::Trust {
            target,
            petname,
            identity_passphrase,
            drive,
        } => match verify_given(handle, identity_passphrase).await {
            Err(f) => f,
            Ok(proved) => match handle
                .apply(
                    proved_if(
                        proved,
                        crate::node::api::NodeCommand::TrustWith {
                            fingerprint: target,
                            petname,
                            capability: Some(if drive {
                                crate::node::trust::Capability::ReadDrive
                            } else {
                                crate::node::trust::Capability::Read
                            }),
                        },
                    )
                    .await,
                )
                .await
            {
                crate::node::api::Outcome::Done => Frame::Ok,
                crate::node::api::Outcome::TrustedKeyPending => Frame::TrustedKeyPending,
                other => Frame::Error {
                    reason: other.to_string(),
                },
            },
        },
        Request::LinkPreview { anchors } => {
            let view = handle.view();
            let Some(identity) = view.identity.filter(|_| !view.locked && !view.locking) else {
                return Frame::Error {
                    reason: "the creating node is not ready".into(),
                };
            };
            let endpoints = view
                .listening
                .iter()
                .map(|a| crate::nat::multiaddr::Multiaddr::parse(a))
                .collect::<Result<Vec<_>>>()
                .and_then(crate::nat::multiaddr::EndpointList::new);
            let endpoints = match endpoints {
                Ok(endpoints) => Some(endpoints),
                Err(e) => {
                    return Frame::Error {
                        reason: format!("the node's link addresses could not be read: {e}"),
                    }
                }
            };
            let (routes, omitted) =
                crate::node::link::preview_routes(&anchors, identity.fingerprint, endpoints);
            Frame::LinkPreview {
                node: identity.fingerprint,
                routes,
                omitted,
            }
        }
        Request::RoomAnchors { channel_id } => {
            let view = handle.view();
            if !view
                .open_channels
                .iter()
                .any(|room| room.channel_id == channel_id)
            {
                return Frame::Error {
                    reason: "room not open".into(),
                };
            }
            if let Some(error) = view.anchor_inventory_error {
                return Frame::Error {
                    reason: format!("room anchors could not be read: {error}"),
                };
            }
            match view
                .room_anchors
                .iter()
                .find(|room| room.room == channel_id)
            {
                Some(room) if !room.stale => Frame::RoomAnchors {
                    anchors: room.anchors.clone(),
                },
                Some(_) => Frame::Error {
                    reason: "room anchors have not refreshed yet; try again".into(),
                },
                None => Frame::Error {
                    reason: "room anchors are not available yet; try again".into(),
                },
            }
        }
        Request::ChangeRoomAnchors {
            channel_id,
            add,
            remove,
        } => match room_write(handle, channel_id, || {
            crate::node::api::NodeCommand::ChangeRoomAnchors {
                channel_id,
                add: add.clone(),
                remove,
            }
        })
        .await
        {
            crate::node::api::Outcome::Done => Frame::Ok,
            other => Frame::Error {
                reason: other.to_string(),
            },
        },
        // Not gated on the passphrase (ADR-028 K-11): the room's governance says who may.
        Request::RenameRoom { channel_id, name } => match room_write(handle, channel_id, || {
            crate::node::api::NodeCommand::RenameRoom {
                channel_id,
                name: name.clone(),
            }
        })
        .await
        {
            crate::node::api::Outcome::Appended(entry) => Frame::Appended { entry },
            other => Frame::Error {
                reason: other.to_string(),
            },
        },
        Request::RemoveRoomMember { channel_id, member } => {
            match room_write(handle, channel_id, || {
                crate::node::api::NodeCommand::RemoveRoomMember { channel_id, member }
            })
            .await
            {
                crate::node::api::Outcome::Appended(entry) => Frame::Appended { entry },
                other => Frame::Error {
                    reason: other.to_string(),
                },
            }
        }
        Request::ReadmitRoomMember { channel_id, member } => {
            match room_write(handle, channel_id, || {
                crate::node::api::NodeCommand::ReadmitRoomMember { channel_id, member }
            })
            .await
            {
                crate::node::api::Outcome::Appended(entry) => Frame::Appended { entry },
                other => Frame::Error {
                    reason: other.to_string(),
                },
            }
        }
        // Not gated on the passphrase (ADR-028 K-11): the node's governance says who may.
        Request::SetStepRetention {
            channel_id,
            seconds,
        } => match room_write(handle, channel_id, || {
            crate::node::api::NodeCommand::SetStepRetention {
                channel_id,
                seconds,
            }
        })
        .await
        {
            crate::node::api::Outcome::Done => Frame::Ok,
            crate::node::api::Outcome::OwnRetention { own, room } => {
                Frame::OwnRetention { own, room }
            }
            other => Frame::Error {
                reason: other.to_string(),
            },
        },
        Request::SetRetention { channel_id, ttl } => match room_write(handle, channel_id, || {
            crate::node::api::NodeCommand::SetRetention { channel_id, ttl }
        })
        .await
        {
            crate::node::api::Outcome::Done => Frame::Ok,
            crate::node::api::Outcome::OwnRetention { own, room } => {
                Frame::OwnRetention { own, room }
            }
            other => Frame::Error {
                reason: other.to_string(),
            },
        },
        Request::Untrust {
            target,
            identity_passphrase,
        } => match verify_given(handle, identity_passphrase).await {
            Err(f) => f,
            Ok(proved) => match handle
                .apply(
                    proved_if(
                        proved,
                        crate::node::api::NodeCommand::Untrust {
                            fingerprint: target,
                        },
                    )
                    .await,
                )
                .await
            {
                crate::node::api::Outcome::Done => Frame::Ok,
                other => Frame::Error {
                    reason: other.to_string(),
                },
            },
        },
        Request::Rename {
            target,
            petname,
            identity_passphrase,
        } => match verify_given(handle, identity_passphrase).await {
            Err(f) => f,
            Ok(proved) => match handle
                .apply(
                    proved_if(
                        proved,
                        crate::node::api::NodeCommand::Rename {
                            fingerprint: target,
                            petname,
                        },
                    )
                    .await,
                )
                .await
            {
                crate::node::api::Outcome::Done => Frame::Ok,
                other => Frame::Error {
                    reason: other.to_string(),
                },
            },
        },
        // **A read, so no passphrase** (V210-162, V210-165): the names this node gave its
        // members are how every surface on this account names an author, the agent drain
        // included, and the OS account is the boundary. Only a change to the keyring is gated.
        Request::Presentation { target } => Frame::Presented {
            entries: handle
                .view()
                .presented
                .into_iter()
                .filter(|(fp, _)| *fp == target)
                .collect(),
        },
        Request::Presentations { after } => Frame::Presented {
            entries: page(handle.view().presented, after, |(fp, name)| {
                (*fp, name.len())
            }),
        },
        Request::PeerSoftware { after } => {
            let view = handle.view();
            Frame::PeerSoftware {
                application_release: view.application_info.and_then(|a| a.release),
                entries: page(view.peer_software, after, |(fp, _)| (*fp, 192)),
            }
        }
        Request::TrustList { after, wait, .. } => {
            handle.reconcile_local_folders();
            // Never an empty list for a keyring that is not known: every reader (`vox trust
            // list` and the commands that check the keyring first, the app) says why instead.
            // A command that needs it waits for it (ADR-056 D-6); best-effort naming does not.
            let keyring = if wait {
                handle.keyring_when_known(ANSWER_WITHIN).await
            } else {
                handle.keyring()
            };
            let crate::node::api::Keyring { trusted, drive } = match keyring {
                Ok(keyring) => keyring,
                Err(unknown) => {
                    return Frame::Error {
                        reason: unknown.explain().into(),
                    }
                }
            };
            let rows = trusted
                .into_iter()
                .map(|(id, petname)| {
                    let capability = if drive.contains(&id) {
                        crate::node::trust::Capability::ReadDrive
                    } else {
                        crate::node::trust::Capability::Read
                    };
                    (id, petname, capability)
                })
                .collect();
            Frame::Trusted {
                entries: page(rows, after, |(id, petname, _)| (*id, petname.len())),
            }
        }
        // A keyring change (ADR-028 K-14), gated as `Request::Trust` is.
        Request::SetCapability {
            target,
            drive,
            identity_passphrase,
        } => match verify_given(handle, identity_passphrase).await {
            Err(f) => f,
            Ok(proved) => match handle
                .apply(
                    proved_if(
                        proved,
                        crate::node::api::NodeCommand::SetCapability {
                            fingerprint: target,
                            capability: if drive {
                                crate::node::trust::Capability::ReadDrive
                            } else {
                                crate::node::trust::Capability::Read
                            },
                        },
                    )
                    .await,
                )
                .await
            {
                crate::node::api::Outcome::Done => Frame::Ok,
                other => Frame::Error {
                    reason: other.to_string(),
                },
            },
        },
        Request::MarkRead {
            channel_id,
            entries,
        } => match handle
            .apply(crate::node::api::NodeCommand::MarkRead {
                channel_id,
                entries,
                expected_instance: None,
            })
            .await
        {
            crate::node::api::Outcome::Done => Frame::Ok,
            other => Frame::Error {
                reason: other.to_string(),
            },
        },
        Request::Post {
            channel_id,
            text,
            card,
        } => serve_post(handle, channel_id, text, card, None).await,
        Request::PostAt {
            channel_id,
            instance,
            text,
            card,
        } => serve_post(handle, channel_id, text, card, Some(instance)).await,
        Request::Read {
            channel_id,
            since,
            after,
            limit,
        } => {
            use crate::node::channel::history::{Query, Reply};
            let limit = if limit == 0 {
                PAGE_ENTRIES
            } else {
                usize::try_from(limit)
                    .unwrap_or(usize::MAX)
                    .min(PAGE_ENTRIES)
            };
            match handle
                .room_history(
                    channel_id,
                    Query::Read {
                        since,
                        after,
                        limit,
                    },
                )
                .await
            {
                Ok(Reply::Rows(rows)) => Frame::Rows { rows },
                Ok(_) => Frame::Error {
                    reason: "unexpected room history answer".into(),
                },
                Err(reason) => Frame::Error { reason },
            }
        }
        Request::Order {
            channel_id,
            after,
            revision,
        } => {
            use crate::node::channel::history::{Query, Reply};
            match handle
                .room_history(
                    channel_id,
                    Query::Order {
                        after,
                        revision,
                        limit: PAGE_ENTRIES,
                    },
                )
                .await
            {
                Ok(Reply::Order {
                    entries,
                    next,
                    revision,
                }) => Frame::Order {
                    entries,
                    next,
                    revision,
                },
                Ok(_) => Frame::Error {
                    reason: "unexpected room order answer".into(),
                },
                Err(reason) => Frame::Error { reason },
            }
        }
        // V210-120: only the rows asked for, found through the room's index of structured posts,
        // so a client after a room's coordination posts no longer reads every row of the room.
        Request::Structured {
            channel_id,
            types,
            ops,
            since,
            resume,
        } => {
            use crate::node::channel::history::{Filter, Selection};
            let filters = types
                .into_iter()
                .map(Filter::Type)
                .chain(ops.into_iter().map(Filter::Op))
                .collect();
            selected_rows(handle, channel_id, Selection::Any(filters), since, resume).await
        }
        Request::Thread {
            channel_id,
            root,
            since,
            resume,
        } => {
            use crate::node::channel::history::{Filter, Selection};
            let selection = Selection::Any(vec![Filter::Thread(root)]);
            selected_rows(handle, channel_id, selection, since, resume).await
        }
        Request::ThreadPage {
            channel_id,
            root,
            before,
            after,
        } => {
            use crate::node::channel::history::{Query, Reply};
            match handle
                .room_history(
                    channel_id,
                    Query::ThreadPage {
                        root,
                        before,
                        after,
                    },
                )
                .await
            {
                Ok(Reply::ThreadPage {
                    rows,
                    before,
                    after,
                }) => Frame::ThreadPage {
                    rows,
                    before,
                    after,
                },
                Ok(_) => Frame::Error {
                    reason: "unexpected thread page answer".into(),
                },
                Err(reason) => Frame::Error { reason },
            }
        }
        Request::RoomViewFind {
            channel_id,
            view,
            instance,
            entries,
        } => {
            use crate::node::channel::history::{Query, Reply};
            match handle
                .room_history(
                    channel_id,
                    Query::ViewRows {
                        view,
                        instance,
                        entries,
                    },
                )
                .await
            {
                Ok(Reply::Rows(rows)) => Frame::Rows { rows },
                Ok(_) => Frame::Error {
                    reason: "unexpected held room answer".into(),
                },
                Err(reason) => Frame::Error { reason },
            }
        }
        Request::MemberHellos {
            channel_id,
            instance,
            revision,
            before,
        } => {
            use crate::node::channel::history::{Query, Reply};
            match handle
                .room_history(
                    channel_id,
                    Query::MemberHellos {
                        instance,
                        revision,
                        before,
                    },
                )
                .await
            {
                Ok(Reply::MemberHellos(page)) => Frame::MemberHellos(page),
                Ok(_) => Frame::Error {
                    reason: "unexpected member metadata answer".into(),
                },
                Err(reason) => Frame::Error { reason },
            }
        }

        Request::RoomViewRevision {
            channel_id,
            view,
            instance,
            entries,
        } => {
            match handle
                .room_view_revision(&channel_id, view, instance, entries)
                .await
            {
                Ok(revision) => Frame::RoomDisplayRevision { revision },
                Err(reason) => Frame::Error { reason },
            }
        }
        Request::RoomDisplayRevision { channel_id } => {
            match handle.room_display_revision(&channel_id).await {
                Ok(revision) => Frame::RoomDisplayRevision { revision },
                Err(reason) => Frame::Error { reason },
            }
        }
        Request::RoomReadRevision { channel_id } => {
            match handle.room_read_revision(&channel_id).await {
                Ok(revision) => Frame::RoomDisplayRevision { revision },
                Err(reason) => Frame::Error { reason },
            }
        }
        Request::EntryPrefix { channel_id, prefix } => {
            use crate::node::channel::history::{Query, Reply};
            match handle
                .room_history(channel_id, Query::Prefix { prefix })
                .await
            {
                Ok(Reply::Order {
                    entries,
                    next,
                    revision,
                }) => Frame::Order {
                    entries,
                    next,
                    revision,
                },
                Ok(_) => Frame::Error {
                    reason: "unexpected room prefix answer".into(),
                },
                Err(reason) => Frame::Error { reason },
            }
        }
        Request::ThreadSummary {
            channel_id,
            root,
            after_author,
        } => {
            use crate::node::channel::history::{Query, Reply};
            match handle
                .room_history(channel_id, Query::ThreadSummary { root, after_author })
                .await
            {
                Ok(Reply::ThreadSummary {
                    count,
                    last,
                    authors,
                    next,
                }) => Frame::ThreadSummary {
                    reply_count: count,
                    last_reply_millis: last,
                    authors,
                    next_author: next,
                },
                Ok(_) => Frame::Error {
                    reason: "unexpected history answer".into(),
                },
                Err(reason) => Frame::Error { reason },
            }
        }
        Request::Tagged {
            channel_id,
            tags,
            from,
            since,
            resume,
        } => {
            use crate::node::channel::history::{Filter, Query, Reply, Selection};
            let filters = tags
                .into_iter()
                .map(Filter::Tag)
                .chain(from.map(Filter::Author))
                .collect();
            match handle
                .room_history(
                    channel_id,
                    Query::Filtered {
                        selection: Selection::All(filters),
                        since,
                        resume,
                        limit: PAGE_ENTRIES,
                    },
                )
                .await
            {
                Ok(Reply::Page { rows, next }) => Frame::FilteredRows { rows, next },
                Ok(_) => Frame::Error {
                    reason: "unexpected history answer".into(),
                },
                Err(reason) => Frame::Error { reason },
            }
        }
        Request::Count { channel_id, since } => {
            use crate::node::channel::history::{Query, Reply};
            match handle
                .room_history(channel_id, Query::Count { since })
                .await
            {
                Ok(Reply::Count { n, last }) => Frame::Count { n, last },
                Ok(_) => Frame::Error {
                    reason: "unexpected room history answer".into(),
                },
                Err(reason) => Frame::Error { reason },
            }
        }
        // Searched from the newest row back: what a client looks up (a reply's parent) is
        // usually recent.
        // The rows the view says are unread here, as the timeline holds them (ADR-028 R-8).
        Request::Unread { .. } => Frame::Error {
            reason: "Unread requires a reply stream".into(),
        },
        // The server streams exact Find rows without materializing all requested bodies.
        Request::Find { .. } => Frame::Error {
            reason: "Find requires a reply stream".into(),
        },
        // Open or not by the node's own count, not by whether the view has caught up with an
        // open (V210-149): the one-shot form asks the same question the same way.
        Request::Share {
            channel_id,
            path,
            envelope,
            count,
            for_secs,
        } => match handle
            .shares()
            .start(crate::node::shares::ShareRequest {
                channel_id,
                path: PathBuf::from(path),
                envelope,
                count,
                for_secs,
                session: None,
            })
            .await
        {
            Ok(row) => Frame::Shares { shares: vec![row] },
            Err(reason) => Frame::Error { reason },
        },
        Request::SessionShare {
            channel_id,
            path,
            envelope,
            to,
        } => match handle
            .shares()
            .start(crate::node::shares::ShareRequest {
                channel_id,
                path: PathBuf::from(path),
                envelope,
                // Into a Session: one fetch, by its node.
                count: u64::from(matches!(to, SessionTo::Node(_))),
                for_secs: 0,
                session: Some(match to {
                    SessionTo::Session(session_id) => {
                        crate::node::shares::SessionShare::Out { session_id }
                    }
                    SessionTo::Node(node) => crate::node::shares::SessionShare::In { node },
                }),
            })
            .await
        {
            Ok(row) => Frame::Shares { shares: vec![row] },
            Err(reason) => Frame::Error { reason },
        },
        Request::ShareStop {
            channel_id,
            selector,
        } => Frame::Shares {
            shares: handle.shares().stop(&channel_id, &selector).await,
        },
        Request::ShareList { channel_id } => Frame::Shares {
            shares: handle.shares().list(&channel_id).await,
        },
        Request::EndedRooms => {
            // Sealed under the identity: a locked node answers none of it.
            let view = handle.view();
            if view.locked || view.locking {
                Frame::Error {
                    reason: crate::node::api::Fault::Locked.explain().into(),
                }
            } else {
                Frame::EndedRooms {
                    rooms: view.ended,
                    leaving: view.leaving,
                }
            }
        }
        Request::AppendSession {
            channel_id,
            session_id,
            body,
        } => match handle
            .apply(crate::node::api::NodeCommand::AppendSession {
                channel_id,
                session_id,
                body,
            })
            .await
        {
            crate::node::api::Outcome::Appended(entry) => Frame::Appended { entry },
            other => Frame::Error {
                reason: other.to_string(),
            },
        },
        Request::Pull { channel_id, entry } => match handle.pulls().get(channel_id, entry).await {
            Ok(path) => Frame::Pulled {
                path: path.to_string_lossy().into_owned(),
            },
            Err(reason) => Frame::Error { reason },
        },
        Request::PullStates { channel_id } => match handle.pulls().states(&channel_id).await {
            Ok(states) => Frame::PullStates { states },
            Err(reason) => Frame::Error { reason },
        },
        Request::PullStatesFor {
            channel_id,
            entries,
        } => match handle.pulls().states_for(&channel_id, &entries).await {
            Ok(states) => Frame::PullStates { states },
            Err(reason) => Frame::Error { reason },
        },
        Request::SessionEntries { .. }
        | Request::SessionPage { .. }
        | Request::SessionPageWithGap { .. }
        | Request::OmpMedia { .. } => Frame::Error {
            reason: "Session activity requires the streaming IPC handler".into(),
        },
        // Newest first. The reply envelope carries every event across pages, without a byte cap.
        Request::Decisions { limit } => Frame::Decisions {
            events: handle.decisions().recent(
                if limit == 0 {
                    usize::MAX
                } else {
                    usize::try_from(limit).unwrap_or(usize::MAX)
                },
                None,
            ),
        },
        Request::IndividualTrustEligibility { member } => {
            let (can_manage, reason) = handle.individual_trust_eligibility(member);
            Frame::IndividualTrustEligibility { can_manage, reason }
        }
        Request::Offers => Frame::Offers {
            offers: handle.view().offers.clone(),
        },
        Request::DismissOffer { member } => match handle
            .apply(crate::node::api::NodeCommand::DismissOffer { member })
            .await
        {
            crate::node::api::Outcome::Done => Frame::Ok,
            other => Frame::Error {
                reason: other.to_string(),
            },
        },
        Request::SessionSelectionRevision { channel_id } => {
            match handle.session_selection_revision(channel_id).await {
                Ok(revision) => Frame::SessionSelectionRevision { revision },
                Err(reason) => Frame::Error { reason },
            }
        }
        Request::SessionsPending { channel_id, after } => {
            use crate::node::channel::session_projection::{Query, Reply};
            match handle
                .session_projection(channel_id, Query::Pending { after })
                .await
            {
                Ok(Reply::Pending {
                    targets,
                    next,
                    catching_up,
                }) => Frame::SessionsPendingPage {
                    targets,
                    next,
                    catching_up,
                },
                Ok(_) => Frame::Error {
                    reason: "unexpected Session pending answer".into(),
                },
                Err(reason) => Frame::Error { reason },
            }
        }
        Request::SessionsWaiting { channel_id } => {
            use crate::node::channel::session_projection::{Query, Reply};
            match handle.session_projection(channel_id, Query::Waiting).await {
                Ok(Reply::Waiting {
                    waiting,
                    catching_up,
                }) => Frame::SessionsWaiting {
                    waiting,
                    catching_up,
                },
                Ok(_) => Frame::Error {
                    reason: "unexpected Session waiting answer".into(),
                },
                Err(reason) => Frame::Error { reason },
            }
        }
        Request::Sessions { .. }
        | Request::SessionsPage { .. }
        | Request::SessionsOpenPage { .. }
        | Request::SessionLookup { .. }
        | Request::SessionSelectExact { .. }
        | Request::SessionJoin { .. }
        | Request::SessionLifecycle { .. } => Frame::Error {
            reason: "Sessions require a reply stream".into(),
        },
        Request::Services {
            channel_id,
            after,
            revision,
        } => match handle.open_detail(channel_id).await {
            Some(detail) => match handle.shared_page(channel_id, after, revision).await {
                Ok((shared, next, revision)) => Frame::Services {
                    room: crate::node::resolver::room_shown_here(
                        detail.name.as_deref(),
                        &channel_id,
                        handle.view().channels.iter().map(|c| c.name.as_deref()),
                    ),
                    services: detail
                        .services
                        .iter()
                        .map(|(tag, local)| (tag.clone(), local.to_string()))
                        .collect(),
                    shared,
                    next,
                    revision,
                },
                Err(reason) => Frame::Error { reason },
            },
            None => Frame::Error {
                reason: "room not open".into(),
            },
        },
        Request::Agree {
            channel_id,
            entry,
            types,
        } => {
            let (report, wait) = tokio::sync::oneshot::channel();
            match handle
                .apply(crate::node::api::NodeCommand::Agree {
                    channel_id,
                    entry,
                    types,
                    report,
                })
                .await
            {
                crate::node::api::Outcome::Done => match wait.await {
                    Ok(report) => Frame::Agreement { report },
                    Err(_) => Frame::Error {
                        reason: "the node stopped before its members answered".into(),
                    },
                },
                other => Frame::Error {
                    reason: other.to_string(),
                },
            }
        }
        // **Not paged, and bounded by the room's member cap** (ADR-034 FR-1): a room holds at
        // most `AUTHORS_HARD_LIMIT` (2,048) members, and a member is a 32-byte key, so a roster is
        // at most ~68 KiB of a 256 KiB frame (V210-16).
        // Bounded like the roster: at most one line for each of a room's members.
        Request::KeyWaits { channel_id } => Frame::KeyWaits {
            waits: handle
                .view()
                .key_waits
                .iter()
                .filter(|(room, _, _)| *room == channel_id)
                .map(|(_, member, why)| (*member, why.clone()))
                .collect(),
        },
        Request::WorkBoard { channel_id, query } => {
            let query = match serde_json::from_str::<crate::node::work_board::Query>(&query) {
                Ok(query) => query,
                Err(_) => {
                    return Frame::Error {
                        reason: "invalid work board selection".into(),
                    }
                }
            };
            match crate::node::work_board::page(handle, channel_id, query).await {
                Ok(page) => match serde_json::to_string(&page) {
                    Ok(page) => Frame::WorkBoard { page },
                    Err(error) => Frame::Error {
                        reason: error.to_string(),
                    },
                },
                Err(reason) => Frame::Error { reason },
            }
        }
        Request::Roster { channel_id } => {
            let view = handle.view();
            match view
                .open_channels
                .iter()
                .find(|d| d.channel_id == channel_id)
            {
                Some(detail) => Frame::Members {
                    members: detail.members.clone(),
                },
                None => Frame::Error {
                    reason: "room not open".into(),
                },
            }
        }
        Request::MemberObservation { channel_id } => {
            // Proofs can fail one real authenticated RPC without replacing its data.
            #[cfg(feature = "test-knobs")]
            if let Some(path) = std::env::var_os("VOX_TEST_MEMBER_OBSERVATION_FAIL_FILE")
                .filter(|path| !path.is_empty())
                .map(std::path::PathBuf::from)
            {
                let room = crate::node::link::b32_encode(&channel_id);
                if std::fs::read_to_string(&path).ok().as_deref() == Some(room.as_str())
                    && std::fs::rename(&path, path.with_extension("consumed")).is_ok()
                {
                    return Frame::Error {
                        reason: "the room membership observation was refused by the node".into(),
                    };
                }
            }
            let view = handle.view();
            match view
                .open_channels
                .iter()
                .find(|detail| detail.channel_id == channel_id)
            {
                Some(detail) => Frame::MemberObservation {
                    instance: detail.history_instance,
                    members: detail.members.clone(),
                    inbound: detail.consenting.clone(),
                    waits: view
                        .key_waits
                        .iter()
                        .filter(|(room, _, _)| *room == channel_id)
                        .map(|(_, member, why)| (*member, why.clone()))
                        .collect(),
                    failure: detail.projection_failure.clone().unwrap_or_default(),
                },
                None => Frame::Error {
                    reason: "room not open".into(),
                },
            }
        }
        // Bounded like the roster: two sets of at most a room's members.
        Request::MemberConsents { channel_id } => {
            let view = handle.view();
            match view
                .open_channels
                .iter()
                .find(|d| d.channel_id == channel_id)
            {
                Some(detail) => Frame::MemberConsents {
                    outbound: detail.member_consent.clone(),
                    inbound: detail.consenting.clone(),
                },
                None => Frame::Error {
                    reason: "room not open".into(),
                },
            }
        }
        Request::AddService {
            channel_id,
            service_tag,
            local,
            persist,
        } => {
            let Ok(local) = local.parse() else {
                return Frame::Error {
                    reason: format!("not a local address: {local:?}"),
                };
            };
            // A share says what it is (ADR-028 S-2), detected here, off the node's actor; a
            // transient offer (a file being handed over) is no share and is not probed.
            let udp = crate::tunnel::udp::is_udp(&service_tag);
            let kind = if persist {
                crate::node::probe::detect(local, udp).await
            } else {
                crate::governance::share::ServiceKind::plain(udp)
            };
            match handle
                .apply(crate::node::api::NodeCommand::AddService {
                    channel_id,
                    service_tag,
                    local,
                    kind,
                    // Offered over this socket, it lasts as long as the client's connection
                    // (`Held`), and so never outlives this node's run either — unless the client
                    // asked for it kept, as `vox service add` does (V030-06).
                    persist,
                })
                .await
            {
                crate::node::api::Outcome::Done => Frame::Ok,
                other => Frame::Error {
                    reason: other.to_string(),
                },
            }
        }
        Request::RemoveService {
            channel_id,
            service_tag,
        } => match handle
            .apply(crate::node::api::NodeCommand::RemoveService {
                channel_id,
                service_tag,
            })
            .await
        {
            crate::node::api::Outcome::Done => Frame::Ok,
            other => Frame::Error {
                reason: other.to_string(),
            },
        },
        Request::Forward {
            channel_id,
            host,
            service_tag,
            local,
        } => {
            let Ok(local) = local.parse() else {
                return Frame::Error {
                    reason: format!("not a local address: {local:?}"),
                };
            };
            // The answer names the forward this request opened. Reading it from the event
            // stream instead took *any* forward's `Forwarding`, so two requests at once could be
            // handed the same address (see `Outcome::Bound`).
            match handle
                .apply(crate::node::api::NodeCommand::Forward {
                    channel_id,
                    host,
                    service_tag,
                    local,
                })
                .await
            {
                crate::node::api::Outcome::Bound(bound) => Frame::Bound {
                    local: bound.to_string(),
                },
                other => Frame::Error {
                    reason: other.to_string(),
                },
            }
        }
        Request::StopForward { local } => {
            let Ok(local) = local.parse() else {
                return Frame::Error {
                    reason: format!("not a local address: {local:?}"),
                };
            };
            match handle
                .apply(crate::node::api::NodeCommand::StopForward { local })
                .await
            {
                crate::node::api::Outcome::Done => Frame::Ok,
                other => Frame::Error {
                    reason: other.to_string(),
                },
            }
        }
        Request::CheckRoomPassphrase {
            channel_id,
            mut passphrase,
        } => {
            match handle
                .apply(crate::node::api::NodeCommand::CheckRoomPassphrase {
                    channel_id,
                    passphrase: crate::node::api::Secret::new(
                        std::mem::take(&mut *passphrase).into_bytes(),
                    ),
                })
                .await
            {
                crate::node::api::Outcome::Done => Frame::Ok,
                other => Frame::Error {
                    reason: other.to_string(),
                },
            }
        }
        Request::Join {
            link,
            mut passphrase,
        } => {
            // Subscribe before asking: a failed join's steps and responders' reasons are raised
            // as events just before the outcome is answered, and one emitted between the command
            // and the wait would be lost.
            let mut events = handle.subscribe();
            match handle
                .apply(crate::node::api::NodeCommand::JoinChannel {
                    link,
                    passphrase: crate::node::api::Secret::new(
                        std::mem::take(&mut *passphrase).into_bytes(),
                    ),
                })
                .await
            {
                crate::node::api::Outcome::Done => Frame::Ok,
                crate::node::api::Outcome::JoinedRecovering => Frame::JoinedRecovering,
                // The outcome is named, not reduced to "it failed". `Unreachable` and a
                // refused passphrase call for completely different responses from whoever
                // is holding the link, and this is the only place that knows which it was.
                // The fault's name, which `vox room join` turns into the same guidance `vox
                // connect` gives (`tunnel_cli::join_advice`, V29-12).
                //
                // **And where it stopped (#192).** The join records each step it took and what
                // each responder said; `vox room join` printed neither, so a red that happened
                // once could not be placed. They follow the fault's name, one per line:
                // `steps: …`, then `said: …`.
                other => {
                    // The name `vox room join` reads back with `Fault::from_name` (V210-114).
                    let mut reason = match other {
                        crate::node::api::Outcome::Failed(fault) => {
                            format!("Failed({})", fault.name())
                        }
                        other => other.to_string(),
                    };
                    let (mut steps, mut said) = (None, None);
                    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(1);
                    while steps.is_none() || said.is_none() {
                        match tokio::time::timeout_at(deadline, events.next()).await {
                            Ok(Some(EventStreamItem::Event(NodeEvent::JoinSteps {
                                joined: false,
                                steps: s,
                            }))) if steps.is_none() => steps = Some(s),
                            Ok(Some(EventStreamItem::Event(NodeEvent::JoinFailed {
                                reason: r,
                            }))) if said.is_none() => said = Some(r),
                            Ok(Some(_)) => {}
                            Ok(None) | Err(_) => break,
                        }
                    }
                    for (label, text) in [("steps", steps), ("said", said)] {
                        if let Some(text) = text.filter(|t| !t.is_empty()) {
                            reason.push_str(&format!("\n{label}: {}", one_line(&text)));
                        }
                    }
                    Frame::Error { reason }
                }
            }
        }
        Request::Create {
            name,
            mut passphrase,
            anchors,
        } => match handle
            .apply(crate::node::api::NodeCommand::CreateChannel {
                name,
                anchors,
                passphrase: crate::node::api::Secret::new(
                    std::mem::take(&mut *passphrase).into_bytes(),
                ),
            })
            .await
        {
            crate::node::api::Outcome::Done => Frame::Ok,
            other => Frame::Error {
                reason: other.to_string(),
            },
        },
        Request::OpenRoom {
            channel_id,
            mut passphrase,
        } => {
            plain(
                handle,
                crate::node::api::NodeCommand::OpenChannel {
                    channel_id,
                    passphrase: crate::node::api::Secret::new(
                        std::mem::take(&mut *passphrase).into_bytes(),
                    ),
                },
            )
            .await
        }
        Request::CloseRoom { channel_id } => {
            plain(
                handle,
                crate::node::api::NodeCommand::CloseChannel { channel_id },
            )
            .await
        }
        Request::Leave { channel_id } => {
            plain(
                handle,
                crate::node::api::NodeCommand::LeaveRoom { channel_id },
            )
            .await
        }
        Request::End { channel_id } => match room_write(handle, channel_id, || {
            crate::node::api::NodeCommand::EndRoom { channel_id }
        })
        .await
        {
            crate::node::api::Outcome::Done => Frame::Ok,
            other => Frame::Error {
                reason: other.to_string(),
            },
        },
        Request::SetAdmin {
            channel_id,
            member,
            admin,
        } => match room_write(handle, channel_id, || {
            crate::node::api::NodeCommand::SetAdmin {
                channel_id,
                member,
                admin,
            }
        })
        .await
        {
            crate::node::api::Outcome::Done => Frame::Ok,
            other => Frame::Error {
                reason: other.to_string(),
            },
        },
        Request::Admins { channel_id } => {
            use crate::node::channel::history::{Query, Reply};
            match handle
                .room_history(
                    channel_id,
                    Query::Governance(crate::node::api::GovernanceQuery::Admins {
                        after: None,
                        revision: None,
                    }),
                )
                .await
            {
                Ok(Reply::Governance(page)) => Frame::GovernancePage { page },
                Ok(_) => Frame::Error {
                    reason: "unexpected admin page reply".into(),
                },
                Err(reason) => Frame::Error { reason },
            }
        }
        Request::IdleEnd {
            channel_id,
            idle_secs,
        } => match room_write(handle, channel_id, || {
            crate::node::api::NodeCommand::ChooseIdleEnd {
                channel_id,
                idle_secs,
            }
        })
        .await
        {
            crate::node::api::Outcome::Done => Frame::Ok,
            other => Frame::Error {
                reason: other.to_string(),
            },
        },
        Request::Invite { channel_id } => {
            // Subscribe before asking: the link arrives as an event, and one emitted
            // between the command and the wait would be lost.
            let mut events = handle.subscribe();
            match handle
                .apply(crate::node::api::NodeCommand::Invite { channel_id })
                .await
            {
                crate::node::api::Outcome::Done => {}
                other => {
                    // **With why** (V210-96): an address withheld because it would lead nowhere
                    // says so, naming each anchor and what kept the room off it, in place of the
                    // fault's general advice — which speaks of an anchor even when none was named.
                    let mut reason = other.to_string();
                    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(1);
                    while let Ok(Some(item)) =
                        tokio::time::timeout_at(deadline, events.next()).await
                    {
                        if let EventStreamItem::Event(NodeEvent::AddressWithheld {
                            channel_id: c,
                            reason: why,
                        }) = item
                        {
                            if c == channel_id {
                                reason = format!("the address was not handed out: {why}");
                                break;
                            }
                        }
                    }
                    return Frame::Error { reason };
                }
            }
            match tokio::time::timeout(std::time::Duration::from_secs(10), async {
                loop {
                    match events.next().await {
                        Some(EventStreamItem::Event(NodeEvent::InviteLink {
                            channel_id: c,
                            url,
                        })) if c == channel_id => return Some(url),
                        Some(_) => {}
                        None => return None,
                    }
                }
            })
            .await
            {
                Ok(Some(url)) => {
                    // And what it carries, which the node says right after it (V210-96).
                    let mut note = String::new();
                    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(1);
                    while let Ok(Some(item)) =
                        tokio::time::timeout_at(deadline, events.next()).await
                    {
                        if let EventStreamItem::Event(NodeEvent::AddressNote {
                            channel_id: c,
                            note: said,
                        }) = item
                        {
                            if c == channel_id {
                                note = said;
                                break;
                            }
                        }
                    }
                    Frame::Link { url, note }
                }
                Ok(None) => Frame::Error {
                    reason: "the node stopped before the link was minted".into(),
                },
                Err(_) => Frame::Error {
                    reason: "the node did not mint a link".into(),
                },
            }
        }
        Request::Rooms { after } => {
            let view = handle.view();
            let rooms = view
                .channels
                .iter()
                .map(|c| {
                    (
                        c.channel_id,
                        c.name.clone().unwrap_or_default(),
                        c.open,
                        c.over.clone().unwrap_or_default(),
                        c.preparing,
                        c.waiting.clone(),
                        c.open_failure.clone(),
                    )
                })
                .collect();
            Frame::Rooms {
                rooms: page(rooms, after, |(id, name, _, over, _, waiting, failure)| {
                    (
                        *id,
                        name.len()
                            + over.len()
                            + waiting.as_ref().map_or(0, |(what, _)| what.len() + 8)
                            + failure.as_ref().map_or(0, String::len),
                    )
                }),
            }
        }
    };
    // A failed room write retains the operating system's cause through the public reply.
    if let Frame::Error { reason } = &frame {
        if reason == crate::node::api::Fault::Storage.explain() {
            if let Ok(status) = handle.status().await {
                let causes = status
                    .unhealthy
                    .iter()
                    .filter(|u| u.key.starts_with("room-store:"))
                    .map(|u| u.message.as_str())
                    .collect::<Vec<_>>();
                if !causes.is_empty() {
                    return Frame::Error {
                        reason: causes.join("; "),
                    };
                }
            }
        }
    }
    frame
}

/// Forward a subscription to a client until the client goes away or the node
/// stops. Any write failure ends **this** connection and nothing else — a client
/// that died mid-stream shows up as `BrokenPipe` here (measured).
async fn pump(
    stream: &mut UnixStream,
    handle: &NodeHandle,
    mut events: EventStream,
    writing: &std::sync::atomic::AtomicBool,
) -> Result<()> {
    loop {
        // **A subscriber that hangs up is noticed on a quiet node too**: waiting only on events
        // left its connection — and the hold it carries on its node (ADR-026 L-3) — open until
        // the node next said something, which on a quiet node is never, so an auto-started daemon
        // never reached its idle exit (L-8).
        let item = tokio::select! {
            item = events.next() => item,
            () = subscriber_gone(stream) => return Ok(()),
        };
        let Some(item) = item else {
            return Ok(());
        };
        let (frame, bounds) = match item {
            EventStreamItem::Event(NodeEvent::NewEntry { channel_id, row }) => {
                match new_entry_bounds(handle, channel_id, row.entry_hash).await {
                    Some(bounds) => (
                        Frame::Event(NodeEvent::NewEntry { channel_id, row }),
                        bounds,
                    ),
                    // Gone or past its deadline by now: the subscriber is told it missed an
                    // event, and reads the room again.
                    None => (Frame::Lagged { missed: 1 }, Vec::new()),
                }
            }
            EventStreamItem::Event(ev) => (Frame::Event(ev), Vec::new()),
            EventStreamItem::Lagged(missed) => (Frame::Lagged { missed }, Vec::new()),
        };
        writing.store(true, std::sync::atomic::Ordering::Relaxed);
        if write_bound(&bounds, write_frame(stream, &frame.to_bytes()))
            .await
            .is_err()
        {
            return Ok(());
        }
        writing.store(false, std::sync::atomic::Ordering::Relaxed);
    }
}

/// What a new row's body may not outlive (ADR-056 D-5), read again as an exact row is read for a
/// page: none when the row is gone or expired by now.
async fn new_entry_bounds(
    handle: &NodeHandle,
    room: Digest32,
    entry: Digest32,
) -> Option<Vec<Bound>> {
    use crate::node::channel::history::{Query, Reply};
    // A row posted meanwhile changes the room's revision; the exact read is tried again then.
    for _ in 0..4 {
        let Ok(Reply::Located { entries, revision }) = handle
            .room_history(
                room,
                Query::Locate {
                    entries: vec![entry],
                },
            )
            .await
        else {
            return None;
        };
        if !entries.contains(&entry) {
            return None;
        }
        let (exact, bounds) =
            collecting(handle.room_history(room, Query::Exact { entry, revision })).await;
        if let Ok(Reply::Exact(_)) = exact {
            return Some(bounds);
        }
    }
    None
}

/// Resolves once the client of a subscription has gone: its end of `stream` is closed or failed.
/// A subscriber sends nothing after subscribing; anything it does send is read and dropped.
pub(crate) async fn subscriber_gone(stream: &UnixStream) {
    let mut buf = [0u8; 256];
    loop {
        if stream.readable().await.is_err() {
            return;
        }
        match stream.try_read(&mut buf) {
            Ok(0) => return,
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => return,
        }
    }
}

// ---- client ----------------------------------------------------------------

/// Reopen an account-owned node connection through its original admission policy.
/// A new peer must be checked afresh; attachment identity is still checked by the reader.
pub trait NodeConnector: std::fmt::Debug + Send + Sync + 'static {
    /// Open a new connection without inheriting authority from a previous peer.
    fn connect<'a>(
        self: std::sync::Arc<Self>,
        at: &'a NodeSocket,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<IpcClient>> + Send + 'a>>;
}

/// A connected client of a node's control socket.
#[derive(Debug)]
pub struct IpcClient {
    stream: UnixStream,
    me: Option<Digest32>,
    /// The daemon attachment this connection belongs to; absent on a direct node socket.
    attachment: Option<Digest32>,
    /// Where the node listens, so a request that waits can check it is still answering.
    path: PathBuf,
    /// The node this connection acts as on the daemon's socket (ADR-026 C-2), which a check on a
    /// waiting request names in its own `Use`; `None` for a node's own socket.
    node: Option<crate::node::paths::NodeName>,
    /// What attaching the node said, when this connection's `Use` attached it.
    notes: Vec<String>,
    /// Whether an exchange on it failed (ADR-034 WT-2, FR-3): its frames may no longer line up,
    /// so its next reply might be an earlier request's. It must not be used again.
    broken: bool,
    /// App-owned connections also bound background requests, which bypass the exported FFI
    /// call wrapper. A stalled listener must not hold the app's mutex forever (WT-1).
    answer_within: Option<std::time::Duration>,
    session_gap_supported: Option<bool>,
    connector: Option<std::sync::Arc<dyn NodeConnector>>,
}

#[path = "ipc_in_process_socket.rs"]
mod in_process_socket;
pub use in_process_socket::in_process_socket;

/// Where a client of the daemon reaches its node (ADR-026 C-2): the account's one socket, and the
/// `Use` every connection to it opens with. A CLI process acts as one node, so every connection it
/// makes carries the same `Use`.
#[derive(Clone)]
pub struct NodeSocket {
    /// `<data root>/.daemon/vox.sock`.
    pub path: PathBuf,
    /// What each connection opens with.
    pub using: crate::node::daemonipc::UseNode,
    /// A fingerprint selector pins the actual `Using` identity before any node request.
    pub expected_identity: Option<Digest32>,
    /// Called once if the daemon has not greeted within a second
    /// ([`crate::node::daemonipc::DaemonClient::open_noting`]); the caller says the wait where its
    /// user sees it.
    pub waiting: Option<fn()>,
    /// Local connection policy for fresh peers; never serialized or inherited as permission.
    pub connector: Option<std::sync::Arc<dyn NodeConnector>>,
}

impl std::fmt::Debug for NodeSocket {
    // Not derived: the `Use` may carry a passphrase.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeSocket")
            .field("path", &self.path)
            .field("node", &self.using.node)
            .field("attach", &self.using.attach)
            .finish_non_exhaustive()
    }
}

impl NodeSocket {
    /// A one-shot verb's socket: the node must be attached already (ADR-026 L-2).
    #[must_use]
    pub fn one_shot(path: PathBuf, node: crate::node::paths::NodeName) -> Self {
        Self {
            path,
            using: crate::node::daemonipc::UseNode {
                node,
                attach: crate::node::daemonipc::AttachMode::No,
                passphrase: None,
                anchors: Vec::new(),
            },
            waiting: None,
            expected_identity: None,
            connector: None,
        }
    }

    /// Connect only to this attachment incarnation, without retaining attach credentials.
    #[must_use]
    pub fn for_attachment(&self, attachment: Digest32, hold: bool) -> Self {
        let mut at = Self {
            waiting: self.waiting,
            expected_identity: self.expected_identity,
            connector: self.connector.clone(),
            ..Self::one_shot(self.path.clone(), self.using.node.clone())
        };
        at.using.attach = crate::node::daemonipc::AttachMode::Existing { attachment, hold };
        at
    }
}

/// Open a connection to the daemon at `at.path` acting as `at.using.node`: read the daemon's hello,
/// send the `Use`, and read `Using`. Returns the connection, ready for node-level requests, and the
/// node's fingerprint.
///
/// # Errors
/// As [`crate::node::daemonipc::DaemonClient::open`]; [`IpcHandshake::Refused`], in the daemon's
/// words, when it refuses the `Use`; [`IpcHandshake::NotHello`] for any other answer.
pub async fn open_as(at: &NodeSocket) -> Result<(UnixStream, Option<Digest32>)> {
    open_as_noting(at).await.map(|(s, me, _)| (s, me))
}

/// [`open_as`], with what attaching the node said when this `Use` attached it.
///
/// # Errors
/// As [`open_as`].
pub async fn open_as_noting(
    at: &NodeSocket,
) -> Result<(UnixStream, Option<Digest32>, Vec<String>)> {
    if let Some(connector) = &at.connector {
        let client = std::sync::Arc::clone(connector).connect(at).await?;
        return Ok((client.stream, client.me, client.notes));
    }
    open_as_attached(at)
        .await
        .map(|(stream, me, _, notes)| (stream, me, notes))
}

async fn open_as_attached(
    at: &NodeSocket,
) -> Result<(UnixStream, Option<Digest32>, Digest32, Vec<String>)> {
    use crate::node::daemonipc::{DaemonClient, Refusal};
    let daemon = DaemonClient::open_noting(&at.path, at.waiting).await?;
    let pid = daemon.pid;
    match use_daemon_attached(daemon, at).await? {
        Ok(attached) => Ok(attached),
        Err(Refusal::Stopping) => Err(Error::Ipc(IpcHandshake::DaemonStopping { pid })),
        Err(refusal) => Err(Error::Ipc(IpcHandshake::Refused {
            reason: refusal.to_string(),
        })),
    }
}

async fn use_daemon_attached(
    daemon: crate::node::daemonipc::DaemonClient,
    at: &NodeSocket,
) -> Result<
    std::result::Result<
        (UnixStream, Option<Digest32>, Digest32, Vec<String>),
        crate::node::daemonipc::Refusal,
    >,
> {
    use crate::node::daemonipc::{DaemonClient, DaemonFrame, Opening};
    let DaemonClient { mut stream, .. } = daemon;
    // Wiped once sent: it may carry the identity passphrase (C-6).
    let opening = zeroize::Zeroizing::new(Opening::Use(at.using.clone()).to_bytes());
    if let Err(e) = write_frame(&mut stream, &opening).await {
        return Err(named(&at.path, e).await);
    }
    drop(opening);
    let Some(answer) = read_frame(&mut stream).await? else {
        return Err(hung_up(&at.path).await);
    };
    match DaemonFrame::from_bytes(&answer)? {
        DaemonFrame::Using {
            me,
            attachment,
            notes,
            ..
        } => {
            if at.expected_identity.is_some() && me != at.expected_identity {
                return Err(Error::Ipc(IpcHandshake::Refused {
                    reason: "the selected node's identity changed; no node request was sent".into(),
                }));
            }
            Ok(Ok((stream, me, attachment, notes)))
        }
        DaemonFrame::Refused(refusal) => Ok(Err(refusal)),
        _ => Err(Error::Ipc(IpcHandshake::NotHello)),
    }
}

/// Connect to the control socket at `path` only if it is this user's own (V210-72).
///
/// A client sends the node passphrases, so it checks before connecting that `path` is a
/// socket owned by this uid — not a symlink, not another user's — and after connecting
/// that the process serving it runs as this uid too. Another user can satisfy neither.
///
/// # Errors
/// [`IpcHandshake::Unreachable`] if nothing is there or nothing listens;
/// [`IpcHandshake::NotYours`] if it, or what serves it, belongs to someone else.
pub async fn connect_own(path: &Path) -> Result<UnixStream> {
    // **Root is refused before anything is tried** (ADR-026 C-1): the daemon admits no uid 0, so a
    // root client was dropped without a word, and `vox serve` waited out its start bound and blamed
    // the daemon's start.
    if crate::node::paths::my_uid() == 0 {
        return Err(Error::Ipc(IpcHandshake::Root));
    }
    let unreachable = |e: std::io::Error| {
        Error::Ipc(IpcHandshake::Unreachable {
            reason: e.to_string(),
        })
    };
    std::fs::symlink_metadata(path).map_err(unreachable)?;
    crate::node::paths::check_socket_owner(path).map_err(|e| {
        Error::Ipc(IpcHandshake::NotYours {
            detail: match e {
                Error::Path { detail, .. } => detail,
                other => other.to_string(),
            },
        })
    })?;
    let stream = UnixStream::connect(path).await.map_err(unreachable)?;
    let me = crate::node::paths::my_uid();
    match stream.peer_cred() {
        Ok(c) if c.uid() == me => Ok(stream),
        Ok(c) => Err(Error::Ipc(IpcHandshake::NotYours {
            detail: format!(
                "{} is served by uid {}, not by you (uid {me})",
                path.display(),
                c.uid()
            ),
        })),
        // **A peer that has already hung up cannot be asked who it is** (V210-72): macOS's
        // LOCAL_PEERCRED answers ENOTCONN once the server has closed, and that was reported as
        // a refusal where the truth is "the node closed the connection before greeting". Only
        // a peer that is provably gone falls through — nothing sent on this connection can
        // reach anyone — and the caller then reports what it reads. A live peer that will not
        // say who it is stays refused.
        Err(_) if peer_is_gone(&stream) => Ok(stream),
        Err(e) => Err(Error::Ipc(IpcHandshake::NotYours {
            detail: format!("cannot tell who serves {}: {e}", path.display()),
        })),
    }
}

/// Whether the other end of `stream` has hung up: the socket reports a hang-up, or a peek
/// finds the end of the stream. Neither consumes anything the peer sent before it went.
fn peer_is_gone(stream: &UnixStream) -> bool {
    use rustix::event::{poll, PollFd, PollFlags, Timespec};
    use rustix::net::{recv, RecvFlags};
    let mut fds = [PollFd::new(stream, PollFlags::IN)];
    let now = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if poll(&mut fds, Some(&now)).is_ok() && fds[0].revents().contains(PollFlags::HUP) {
        return true;
    }
    let mut byte = [0u8; 1];
    matches!(
        recv(stream, &mut byte, RecvFlags::PEEK | RecvFlags::DONTWAIT),
        Ok((_, 0))
    )
}

impl IpcClient {
    /// This client's own identity fingerprint, as the node reported it at hello,
    /// or `None` if the node has no identity yet.
    ///
    /// This is what lets a client tell its own claims from everyone else's.
    #[must_use]
    pub fn me(&self) -> Option<Digest32> {
        self.me
    }

    /// The exact daemon attachment for this connection, or `None` for a direct node socket.
    #[must_use]
    pub fn attachment(&self) -> Option<Digest32> {
        self.attachment
    }

    /// The local node selected by this connection's `Use`, for contextual command output.
    #[must_use]
    pub fn node_name(&self) -> Option<&crate::node::paths::NodeName> {
        self.node.as_ref()
    }

    /// Connect to the daemon's socket at `path` and act as the node `using.node` (ADR-026 C-2):
    /// read the daemon's hello, send the `Use`, and read its answer. `Ok(Err(refusal))` is the
    /// daemon's answer, not a failure to reach it: a node not attached for a one-shot verb, a
    /// wrong passphrase.
    ///
    /// # Errors
    /// As [`crate::node::daemonipc::DaemonClient::open`], or if the daemon answers the `Use`
    /// with anything but `Using` or `Refused`.
    pub async fn open_node(
        path: &Path,
        using: crate::node::daemonipc::UseNode,
    ) -> Result<std::result::Result<Self, crate::node::daemonipc::Refusal>> {
        use crate::node::daemonipc::{DaemonClient, DaemonFrame, Opening};
        let DaemonClient { mut stream, .. } = DaemonClient::open(path).await?;
        write_frame(&mut stream, &Opening::Use(using).to_bytes()).await?;
        let Some(answer) = read_frame(&mut stream).await? else {
            return Err(Error::Ipc(IpcHandshake::ClosedBeforeHello));
        };
        match DaemonFrame::from_bytes(&answer)? {
            DaemonFrame::Using {
                me,
                node,
                attachment,
                notes,
            } => Ok(Ok(Self {
                stream,
                me,
                attachment: Some(attachment),
                path: path.to_owned(),
                node: Some(node),
                notes,
                broken: false,
                answer_within: None,
                session_gap_supported: None,
                connector: None,
            })),
            DaemonFrame::Refused(r) => Ok(Err(r)),
            _ => Err(Error::Ipc(IpcHandshake::NotHello)),
        }
    }

    /// Wait until the daemon ends this connection: it closed it, or said the node detached
    /// (ADR-026 L-7). Only for a connection held without requests in flight.
    pub async fn closed(&mut self) {
        while let Ok(Some(body)) = read_frame(&mut self.stream).await {
            if matches!(Frame::from_bytes(&body), Ok(Frame::NodeDetached { .. })) {
                return;
            }
        }
    }

    /// Connect and check the protocol version, without subscribing.
    ///
    /// Use this for a client that issues requests. [`IpcClient::subscribe`] turns
    /// the connection into an event stream, after which no further request can be
    /// sent on it.
    pub async fn open(path: &Path) -> Result<Self> {
        // **Bounded** (V210-83): a node greets the moment it accepts, off its actor, and one
        // that does not is suspended or stuck. Every verb that attaches waited for ever on it.
        // The bound covers `connect_own` too, so the owner and peer checks (#263) stay first.
        let (stream, hello) = tokio::time::timeout(ANSWER_WITHIN, async {
            let mut stream = connect_own(path).await?;
            let hello = read_frame(&mut stream).await?;
            Ok::<_, Error>((stream, hello))
        })
        .await
        .map_err(|_| silent())??;
        let Some(hello) = hello else {
            return Err(Error::Ipc(IpcHandshake::ClosedBeforeHello));
        };
        let me = match Frame::from_bytes(&hello)? {
            Frame::Hello { protocol, me } if protocol == PROTOCOL_VERSION => me,
            Frame::Hello { protocol, .. } => {
                return Err(Error::Ipc(IpcHandshake::Protocol {
                    mine: PROTOCOL_VERSION,
                    theirs: protocol,
                }))
            }
            _ => return Err(Error::Ipc(IpcHandshake::NotHello)),
        };
        Ok(Self {
            stream,
            me,
            attachment: None,
            path: path.to_owned(),
            node: None,
            notes: Vec::new(),
            broken: false,
            answer_within: None,
            session_gap_supported: None,
            connector: None,
        })
    }

    /// Connect to the daemon at `at` acting as its node ([`open_as`]).
    ///
    /// # Errors
    /// As [`open_as`].
    pub async fn open_at(at: &NodeSocket) -> Result<Self> {
        if let Some(connector) = &at.connector {
            return std::sync::Arc::clone(connector).connect(at).await;
        }
        let (stream, me, attachment, notes) = open_as_attached(at).await?;
        Ok(Self {
            stream,
            me,
            attachment: Some(attachment),
            path: at.path.clone(),
            node: Some(at.using.node.clone()),
            notes,
            broken: false,
            answer_within: None,
            session_gap_supported: None,
            connector: None,
        })
    }

    /// Send Use on this exact daemon connection, preserving the caller's identity selection.
    /// `connector` is retained only for future opens, never as authority for a replacement peer.
    ///
    /// # Errors
    /// As `open_at`; a daemon refusal remains a typed response.
    pub async fn from_daemon(
        daemon: crate::node::daemonipc::DaemonClient,
        at: &NodeSocket,
        connector: Option<std::sync::Arc<dyn NodeConnector>>,
    ) -> Result<std::result::Result<Self, crate::node::daemonipc::Refusal>> {
        Ok(use_daemon_attached(daemon, at)
            .await?
            .map(|(stream, me, attachment, notes)| Self {
                stream,
                me,
                attachment: Some(attachment),
                path: at.path.clone(),
                node: Some(at.using.node.clone()),
                notes,
                broken: false,
                answer_within: None,
                session_gap_supported: None,
                connector,
            }))
    }

    /// What attaching the node said, when this connection's `Use` attached it: for a verb that
    /// holds a session to print in the person's own terminal (PRD-001 R23, R36).
    #[must_use]
    pub fn attach_notes(&self) -> &[String] {
        &self.notes
    }

    /// Apply a fixed total deadline to every exchange, including background requests.
    #[must_use]
    pub fn with_answer_bound(mut self, within: std::time::Duration) -> Self {
        self.answer_within = Some(within);
        self
    }

    /// Send one request and read its answer.
    ///
    /// A [`Frame::Error`] is returned as `Ok(Frame::Error { .. })`, not as an
    /// `Err`: "this room is not open" is an answer, and the connection stays
    /// usable for the next question.
    ///
    /// **Bounded by the node's liveness, not by a length of time** (V210-83). Only the greeting
    /// was bounded, so a node suspended, or whose actor stuck, after it greeted left every request
    /// waiting for ever. A join or a passphrase check may rightly take minutes, so no fixed wait
    /// fits every request; instead, while one waits, the node is asked every [`ANSWER_WITHIN`]
    /// whether it is still greeting and its actor still taking commands ([`ACTOR_WITHIN`]), and
    /// the request fails, naming which, once it is not.
    ///
    /// Any failure leaves the connection [broken](Self::is_broken).
    ///
    /// **A read whose body expired as it was answered is asked again** (ADR-056 D-5): the node
    /// wrote none of it ([`crate::node::api::HISTORY_ASK_AGAIN`]), and asked later it no longer
    /// selects that body, so each try carries fewer. Past [`ANSWER_WITHIN`] of tries the answer
    /// is returned as it is. A read the node ended partway while it still runs (a body crossed
    /// its deadline mid-write, and no byte of it went) is asked again once, on a new connection
    /// to the same attachment (`read_may_be_cut`).
    pub async fn request(&mut self, req: &Request) -> Result<Frame> {
        let began = std::time::Instant::now();
        let mut cut = false;
        loop {
            let frame = match self.request_once(req).await {
                Err(Error::Ipc(
                    IpcHandshake::Cut
                    | IpcHandshake::HungUp {
                        still_running: true,
                    },
                )) if !cut && read_may_be_cut(req) && !expired_read_fails() => {
                    cut = true;
                    self.reopen_reader().await?;
                    continue;
                }
                frame => frame?,
            };
            if !matches!(&frame, Frame::Error { reason }
                if reason == crate::node::api::HISTORY_ASK_AGAIN)
                || began.elapsed() >= ANSWER_WITHIN
            {
                return Ok(frame);
            }
            // The clock moves past the deadline that refused it before the read is asked again.
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }

    async fn request_once(&mut self, req: &Request) -> Result<Frame> {
        let answer_within = self.answer_within;
        if self.broken {
            return Err(Error::MalformedIpc(
                "the connection broke; open a new connection",
            ));
        }
        // A caller may cancel this future at any await, including a half-written frame. Leave
        // it broken in that case too; only a complete exchange makes it reusable (WT-2).
        self.broken = true;
        let Self {
            stream,
            path,
            node,
            attachment,
            connector,
            ..
        } = self;
        let exchange = async {
            // Wiped once sent: it may carry a passphrase (V210-94).
            let sent = {
                let body = zeroize::Zeroizing::new(req.to_bytes());
                #[cfg(feature = "authority-candidate")]
                let upload = matches!(
                    req,
                    Request::GovernancePage {
                        query: crate::node::api::GovernanceQuery::Authority { .. }
                            | crate::node::api::GovernanceQuery::Sender { .. },
                        ..
                    }
                );
                #[cfg(not(feature = "authority-candidate"))]
                let upload = false;
                if upload {
                    write_reply(stream, &body).await
                } else {
                    write_frame(stream, &body).await
                }
            };
            if let Err(e) = sent {
                return Err(named(path, e).await);
            }
            let Some(body) = read_reply(stream).await? else {
                return Err(hung_up(path).await);
            };
            Frame::from_bytes(&body)
        };
        let answering = while_answering(
            path,
            node.as_ref(),
            *attachment,
            connector.as_ref(),
            exchange,
        );
        let out = match answer_within {
            Some(within) => {
                tokio::time::timeout(within, answering)
                    .await
                    .unwrap_or(Err(Error::Ipc(IpcHandshake::RequestTimedOut {
                        secs: within.as_secs(),
                    })))
            }
            None => answering.await,
        };
        self.broken = out.is_err();
        out
    }

    /// Whether an exchange on this connection failed (ADR-034 WT-2, FR-3): a reply that did not
    /// arrive whole, could not be read, or did not come at all. Its frames may no longer line up
    /// with its requests, so a client that holds it drops it and opens another.
    #[must_use]
    pub fn is_broken(&self) -> bool {
        self.broken
    }

    /// Send one request body this module has no [`Request`] for — a status, a tunnel close, a
    /// snapshot ([`crate::node::snapshot`]) — and return the one reply body, bounded as
    /// [`IpcClient::request`] is.
    ///
    /// # Errors
    /// If the node cannot be reached, or hangs up before it answers.
    pub async fn exchange(&mut self, body: &[u8]) -> Result<Vec<u8>> {
        let answer_within = self.answer_within;
        if self.broken {
            return Err(Error::MalformedIpc(
                "the connection broke; open a new connection",
            ));
        }
        self.broken = true;
        let Self {
            stream,
            path,
            node,
            attachment,
            connector,
            ..
        } = self;
        let exchange = async {
            if let Err(e) = write_frame(stream, body).await {
                return Err(named(path, e).await);
            }
            match read_reply(stream).await? {
                Some(reply) => Ok(reply),
                None => Err(hung_up(path).await),
            }
        };
        let answering = while_answering(
            path,
            node.as_ref(),
            *attachment,
            connector.as_ref(),
            exchange,
        );
        let out = match answer_within {
            Some(within) => {
                tokio::time::timeout(within, answering)
                    .await
                    .unwrap_or(Err(Error::Ipc(IpcHandshake::RequestTimedOut {
                        secs: within.as_secs(),
                    })))
            }
            None => answering.await,
        };
        self.broken = out.is_err();
        out
    }

    /// Every row after `since`, however many replies that takes — as one
    /// [`Frame::Rows`], or the first reply that was not rows (an error).
    ///
    /// A reply is bounded by bytes (see [`ROWS_BUDGET`]), so a room's history comes in
    /// pages; this asks again from the last row until a reply is empty.
    ///
    /// # Errors
    /// If the node cannot be reached or answers with a malformed frame.
    pub async fn read_rows(
        &mut self,
        channel_id: Digest32,
        since: Option<Digest32>,
    ) -> Result<Frame> {
        // A read of the whole room is in the room's order, so its next page follows the last
        // row as a page mark: as a cursor it would become the feed by arrival, and lose every
        // late arrival above the page boundary. A read from a cursor is that feed: its next page
        // follows the last row's arrival as a position, never its hash, which the node refuses
        // once it names a message that came back (ADR-053 MP-11, [`CAME_BACK`]).
        let mut all = Vec::new();
        if let Some(since) = since {
            let instance = match self.request(&Request::ArrivalHead { channel_id }).await? {
                Frame::ArrivalHead { head } => head.instance,
                other => return Ok(other),
            };
            match self
                .request(&Request::Read {
                    channel_id,
                    since: Some(since),
                    after: None,
                    limit: 0,
                })
                .await?
            {
                Frame::Rows { rows } => all = rows,
                other => return Ok(other),
            }
            let Some(last) = all.last() else {
                return Ok(Frame::Rows { rows: all });
            };
            let mut after = HistoryCursor {
                instance,
                arrival: last.arrival,
            };
            loop {
                match self
                    .request(&Request::ArrivalPage { channel_id, after })
                    .await?
                {
                    Frame::ArrivalPage {
                        rows,
                        instance: answered,
                        next,
                    } => {
                        if answered != instance {
                            return Err(Error::MalformedIpc(
                                "the saved room changed while reading",
                            ));
                        }
                        // A node that ignored the position is an error, not a hang.
                        if rows.first().is_some_and(|r| r.arrival <= after.arrival) {
                            return Err(Error::MalformedIpc("ipc rows page did not advance"));
                        }
                        all.extend(rows);
                        match next {
                            Some(next) if next.arrival > after.arrival => after = next,
                            Some(_) => {
                                return Err(Error::MalformedIpc("ipc rows page did not advance"))
                            }
                            None => return Ok(Frame::Rows { rows: all }),
                        }
                    }
                    other => return Ok(other),
                }
            }
        }
        let mut mark = None;
        loop {
            match self
                .request(&Request::Read {
                    channel_id,
                    since: None,
                    after: mark,
                    limit: 0,
                })
                .await?
            {
                Frame::Rows { rows } => {
                    let Some(last) = rows.last() else {
                        return Ok(Frame::Rows { rows: all });
                    };
                    // A page that ends where the last one did would be asked for again
                    // forever; a node that ignored the mark is an error, not a hang.
                    if mark == Some(last.entry_hash) {
                        return Err(Error::MalformedIpc("ipc rows page did not advance"));
                    }
                    mark = Some(last.entry_hash);
                    all.extend(rows);
                }
                other => return Ok(other),
            }
        }
    }

    /// A room's structured posts of `types`, and those whose operation id is in `ops`, however
    /// many replies that takes ([`Request::Structured`], V210-120). Rows matched by an id's hash
    /// alone are included: filter on the id. Its next page follows the last row's arrival as a
    /// position, never its hash, which the node refuses once it names a message that came back
    /// (ADR-053 MP-11, [`CAME_BACK`]).
    ///
    /// # Errors
    /// If the node cannot be reached or answers with a malformed frame.
    pub async fn read_structured(
        &mut self,
        channel_id: Digest32,
        types: &[&str],
        ops: &[String],
    ) -> Result<Frame> {
        let instance = match self.request(&Request::ArrivalHead { channel_id }).await? {
            Frame::ArrivalHead { head } => head.instance,
            other => return Ok(other),
        };
        let mut all: Vec<MessageRow> = Vec::new();
        loop {
            let resume = all.last().map(|last| HistoryCursor {
                instance,
                arrival: last.arrival,
            });
            match self
                .request(&Request::Structured {
                    channel_id,
                    types: types.iter().map(|t| (*t).to_owned()).collect(),
                    ops: ops.to_vec(),
                    since: None,
                    resume,
                })
                .await?
            {
                Frame::Rows { rows } => {
                    let Some(first) = rows.first() else {
                        return Ok(Frame::Rows { rows: all });
                    };
                    // A node that ignored the position is an error, not a hang.
                    if resume.is_some_and(|at| first.arrival <= at.arrival) {
                        return Err(Error::MalformedIpc("ipc rows page did not advance"));
                    }
                    all.extend(rows);
                }
                other => return Ok(other),
            }
        }
    }

    /// A room's messages carrying every tag in `tags`, only `from`'s when named, however many
    /// replies that takes ([`Request::Tagged`], #636).
    ///
    /// # Errors
    /// If the node cannot be reached or answers with a malformed frame.
    pub async fn read_tagged(
        &mut self,
        channel_id: Digest32,
        tags: &[String],
        from: Option<Digest32>,
    ) -> Result<Frame> {
        let mut all = Vec::new();
        let mut cursor = None;
        loop {
            match self
                .request(&Request::Tagged {
                    channel_id,
                    tags: tags.to_vec(),
                    from,
                    since: None,
                    resume: cursor,
                })
                .await?
            {
                Frame::FilteredRows { rows, next } => {
                    all.extend(rows);
                    let Some(next) = next else {
                        return Ok(Frame::Rows { rows: all });
                    };
                    if cursor.is_some_and(|old| next <= old) {
                        return Err(Error::MalformedIpc("filtered page did not advance"));
                    }
                    cursor = Some(next);
                }
                other => return Ok(other),
            }
        }
    }

    /// Every room this node holds, however many pages that takes — as one
    /// [`Frame::Rooms`], or the first reply that was not rooms (an error).
    ///
    /// # Errors
    /// If the node cannot be reached or answers with a malformed frame.
    pub async fn rooms(&mut self) -> Result<Frame> {
        let mut all = Vec::new();
        let mut after = None;
        loop {
            match self.request(&Request::Rooms { after }).await? {
                Frame::Rooms { rooms } => {
                    let Some(last) = rooms.last() else {
                        return Ok(Frame::Rooms { rooms: all });
                    };
                    if after.is_some_and(|a| last.0 <= a) {
                        return Err(Error::MalformedIpc("ipc rooms page did not advance"));
                    }
                    after = Some(last.0);
                    all.extend(rooms);
                }
                other => return Ok(other),
            }
        }
    }

    /// One page of a room's Session entries (ADR-034 FR-4): `which`'s newest before `before`, or
    /// the newest when `None`, as one [`Frame::SessionPageWithGap`]. A legacy daemon's page
    /// is explicitly marked [`crate::node::api::SessionGapStatus::UnknownCoverage`].
    /// Never fetches another history page without the caller asking; one interrupted or
    /// revision-changed page is retried once, retaining no partial rows.
    ///
    /// # Errors
    /// If the node cannot be reached or answers with a malformed frame.
    pub async fn session_page(
        &mut self,
        channel_id: Digest32,
        which: crate::node::drive::SessionFilter,
        before: Option<Digest32>,
    ) -> Result<Frame> {
        self.session_page_limited(channel_id, which, before, 0, false)
            .await
    }

    /// [`IpcClient::session_page`] for a one-shot reader that holds this connection for nothing
    /// else (`vox room session`): a newest page torn by moving activity is asked again while
    /// [`newest_session_page_patience`] holds.
    ///
    /// # Errors
    /// As [`IpcClient::session_page`].
    pub async fn session_page_patient(
        &mut self,
        channel_id: Digest32,
        which: crate::node::drive::SessionFilter,
        before: Option<Digest32>,
    ) -> Result<Frame> {
        self.session_page_limited(channel_id, which, before, 0, true)
            .await
    }

    /// A Session page with a smaller origin budget. Zero preserves the normal page size;
    /// a positive limit is capped at [`SESSION_PAGE_ROWS`]. Counts and cursors come from the
    /// same indexed selection, never from dropping rendered lines after the page was read.
    /// Complete multipart activities and their outcomes retain the existing byte rules.
    ///
    /// # Errors
    /// As [`IpcClient::session_page`].
    pub async fn session_page_limited(
        &mut self,
        channel_id: Digest32,
        which: crate::node::drive::SessionFilter,
        before: Option<Digest32>,
        limit: u64,
        patient: bool,
    ) -> Result<Frame> {
        let mut retry = false;
        let began = std::time::Instant::now();
        loop {
            let supported = self.session_gap_supported != Some(false);
            let request = if supported {
                Request::SessionPageWithGap {
                    channel_id,
                    which: which.clone(),
                    before,
                    limit,
                }
            } else {
                Request::SessionPage {
                    channel_id,
                    which: which.clone(),
                    before,
                    limit,
                }
            };
            // A page the node ended partway while it still runs was torn as it was written: once
            // its first row is out, a fold's refusal can only end the connection. After the one
            // re-ask on a new connection (`Self::request`) it is the same refusal, under the same
            // policy, never a failure of the connection (#1763).
            let reply = match self.request(&request).await {
                Err(Error::Ipc(
                    IpcHandshake::Cut
                    | IpcHandshake::HungUp {
                        still_running: true,
                    },
                )) => {
                    self.reopen_reader().await?;
                    Ok(Frame::Error {
                        reason: Error::StreamRefused(SESSION_ACTIVITY_CHANGED).to_string(),
                    })
                }
                reply => reply,
            };
            match reply {
                Ok(Frame::Error { reason })
                    if supported && reason == Error::UnknownIpcRequest.to_string() =>
                {
                    self.broken = true;
                    self.reopen_reader().await?;
                    self.session_gap_supported = Some(false);
                }
                Ok(Frame::SessionPage {
                    rows,
                    older,
                    instance,
                    catching_up,
                }) if !supported => {
                    return Ok(Frame::SessionPageWithGap {
                        rows,
                        older,
                        instance,
                        gap_revision: 0,
                        gap_status: crate::node::api::SessionGapStatus::UnknownCoverage,
                        catching_up,
                    });
                }
                Ok(Frame::Error { reason })
                    if (!retry || (patient && newest_session_page_patience(before, began)))
                        && reason == Error::StreamRefused(SESSION_ACTIVITY_CHANGED).to_string() =>
                {
                    if retry {
                        tokio::time::sleep(SESSION_PAGE_POLL).await;
                    }
                    retry = true;
                }
                // An interrupted page was asked again once already (`Self::request`).
                Ok(other) => {
                    if matches!(other, Frame::SessionPageWithGap { .. }) {
                        self.session_gap_supported = Some(true);
                    }
                    return Ok(self.older_daemon(other));
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Replace this connection, broken by a cut reply, with a new one to the same node and
    /// attachment, holding it as a reader that waits on it does, with the same bound.
    async fn reopen_reader(&mut self) -> Result<()> {
        let (bound, supported) = (self.answer_within, self.session_gap_supported);
        let mut next = open_like(
            &self.path,
            self.node.as_ref(),
            self.attachment,
            self.connector.as_ref(),
            true,
        )
        .await?;
        if next.me != self.me || next.attachment != self.attachment {
            return Err(Error::MalformedIpc("reader attachment changed"));
        }
        next.answer_within = bound;
        next.session_gap_supported = supported;
        *self = next;
        Ok(())
    }

    /// One bounded page of a room's Sessions. `after` is the last opening of the
    /// previous page. Callers retain only the page they display or consume.
    ///
    /// # Errors
    /// The node cannot be reached or answers with a malformed frame.
    pub async fn sessions_page(
        &mut self,
        channel_id: Digest32,
        after: Option<Digest32>,
    ) -> Result<Frame> {
        let reply = self
            .request(&Request::SessionsPage { channel_id, after })
            .await?;
        Ok(self.older_daemon(reply))
    }

    pub(crate) async fn session_selection_revision(
        &mut self,
        channel_id: Digest32,
    ) -> Result<Frame> {
        let reply = self
            .request(&Request::SessionSelectionRevision { channel_id })
            .await?;
        Ok(self.older_daemon(reply))
    }

    /// Bounded targets for every pending request, independent of the metadata display page.
    ///
    /// # Errors
    /// The node cannot be reached, the selection changed, or the reply is malformed.
    pub async fn sessions_pending(
        &mut self,
        channel_id: Digest32,
        after: Option<crate::node::sessions::PendingCursor>,
    ) -> Result<Frame> {
        let reply = self
            .request(&Request::SessionsPending { channel_id, after })
            .await?;
        Ok(self.older_daemon(reply))
    }

    /// Exact waiting count for all currently readable open Sessions in the room.
    ///
    /// # Errors
    /// The node cannot be reached or answers with a malformed frame.
    pub async fn sessions_waiting(&mut self, channel_id: Digest32) -> Result<Frame> {
        let reply = self
            .request(&Request::SessionsWaiting { channel_id })
            .await?;
        Ok(self.older_daemon(reply))
    }

    /// One bounded chronological lifecycle page for the All timeline. The oldest
    /// returned cursor continues backward; `older` is scoped to `not_before`.
    ///
    /// # Errors
    /// The node cannot be reached or answers with a malformed frame.
    pub async fn session_lifecycle(
        &mut self,
        channel_id: Digest32,
        before: Option<crate::node::sessions::LifecycleCursor>,
        not_before: Option<u64>,
    ) -> Result<Frame> {
        let reply = self
            .request(&Request::SessionLifecycle {
                channel_id,
                before,
                not_before,
            })
            .await?;
        Ok(self.older_daemon(reply))
    }

    /// Metadata and summary for one exact Session, using at most one logical row.
    ///
    /// # Errors
    /// The node cannot be reached or answers with a malformed frame.
    pub async fn session_lookup(
        &mut self,
        channel_id: Digest32,
        node: Digest32,
        id: String,
    ) -> Result<Frame> {
        let reply = self
            .request(&Request::SessionLookup {
                channel_id,
                node,
                id,
            })
            .await?;
        Ok(self.older_daemon(reply))
    }

    pub(crate) async fn session_select_exact(
        &mut self,
        channel_id: Digest32,
        node: Option<Digest32>,
        id: String,
    ) -> Result<Frame> {
        let reply = self
            .request(&Request::SessionSelectExact {
                channel_id,
                node,
                id,
            })
            .await?;
        Ok(self.older_daemon(reply))
    }

    /// A Session selection that carries no revision ([`Request::SessionsPage`],
    /// [`Request::SessionsOpenPage`], [`Request::SessionLookup`], [`Request::SessionJoin`]),
    /// asked again while the node refuses it as [`SESSIONS_CHANGED`] because the room's
    /// Sessions moved, or as [`crate::node::api::HISTORY_REFRESHING`] while the room's saved
    /// history refreshes: a person's listing shows what is decided, marked when behind, and does
    /// not fail because a view moved under it (ADR-056 D-4). Every reader of a room's Session
    /// list reads its pages here: the CLI, the TUI and the app. Each answer is read under one
    /// revision and binds no later request, so a torn answer is read again whole, as its words
    /// ask, and no caller keeps rows from before the change. A refusal that no move of the
    /// room's Session selection revision explains is answered as it came, so a node that keeps
    /// refusing is not asked again for ever; so is any refusal once
    /// [`SESSION_PAGE_PATIENCE`] has passed. One such refusal is a page continuing after a
    /// Session that has left its listing (its node left the room, or lost Drive for the open
    /// page): asking for that cursor again cannot answer, so whoever holds the listing's earlier
    /// pages starts it over from its first page. A `--to` selection reads its pages without
    /// this, and refuses a room that moved under it (`sessions::selection`).
    ///
    /// # Errors
    /// The node cannot be reached or answers with a malformed frame, or `req` is not one of
    /// these selections (a cursor bound to a revision must start over, not be asked again).
    pub async fn session_selection(&mut self, req: &Request) -> Result<Frame> {
        let (Request::SessionsPage { channel_id, .. }
        | Request::SessionsOpenPage { channel_id, .. }
        | Request::SessionLookup { channel_id, .. }
        | Request::SessionSelectExact { channel_id, .. }
        | Request::SessionJoin { channel_id, .. }) = req
        else {
            return Err(Error::MalformedIpc("not a Session selection"));
        };
        let refreshing = |reason: &str| reason.contains(crate::node::api::HISTORY_REFRESHING);
        let began = std::time::Instant::now();
        let mut moved_to = None;
        loop {
            let reply = self.request(req).await?;
            let reply = self.older_daemon(reply);
            let Frame::Error { reason } = &reply else {
                return Ok(reply);
            };
            if !(reason == SESSIONS_CHANGED || refreshing(reason))
                || began.elapsed() >= SESSION_PAGE_PATIENCE
                || crate::node::mp11_mutant(
                    "VOX_MUTANT_D56_LISTING_NOT_REASKED",
                    "a Session page torn by a move is not asked again",
                )
            {
                return Ok(reply);
            }
            if reason == SESSIONS_CHANGED {
                match self.session_selection_revision(*channel_id).await {
                    Ok(Frame::SessionSelectionRevision { revision }) => {
                        if moved_to == Some(revision) {
                            return Ok(reply);
                        }
                        moved_to = Some(revision);
                    }
                    // The revision itself waits for the refresh: asked again after it.
                    Ok(Frame::Error { reason }) if refreshing(&reason) => {}
                    Err(Error::StreamRefused(reason)) if refreshing(reason) => {}
                    Ok(_) => return Ok(reply),
                    Err(error) => return Err(error),
                }
            }
            tokio::time::sleep(SESSION_PAGE_POLL).await;
        }
    }

    /// `reply` as this client says it: a daemon that does not know a request this build makes is
    /// older than it, and needs restarting on this version. Such a daemon ends the connection after
    /// saying so, so this one is [broken](Self::is_broken).
    fn older_daemon(&mut self, reply: Frame) -> Frame {
        match reply {
            Frame::Error { reason } if reason == Error::UnknownIpcRequest.to_string() => {
                self.broken = true;
                Frame::Error {
                    reason: "the vox daemon is older than this vox and cannot read this in pages: \
                             restart the daemon so it is this vox's version"
                        .into(),
                }
            }
            other => other,
        }
    }

    /// The whole trust keyring, however many pages that takes — as one
    /// [`Frame::Trusted`], or the first reply that was not (an error). While the node applies a
    /// computer trust revision it answers once that is applied, up to [`ANSWER_WITHIN`]: what a
    /// command that needs the keyring asks.
    ///
    /// # Errors
    /// If the node cannot be reached or answers with a malformed frame.
    pub async fn trusted(&mut self, identity_passphrase: &str) -> Result<Frame> {
        self.trusted_paged(identity_passphrase, true).await
    }

    /// [`Self::trusted`], answered at once: an error while the keyring is not known. For naming
    /// that is shown by fingerprint when it cannot be done, which nothing waits for.
    ///
    /// # Errors
    /// If the node cannot be reached or answers with a malformed frame.
    pub async fn trusted_now(&mut self, identity_passphrase: &str) -> Result<Frame> {
        self.trusted_paged(identity_passphrase, false).await
    }

    async fn trusted_paged(&mut self, identity_passphrase: &str, wait: bool) -> Result<Frame> {
        let mut all = Vec::new();
        let mut after = None;
        loop {
            match self
                .request(&Request::TrustList {
                    identity_passphrase: zeroize::Zeroizing::new(identity_passphrase.to_owned()),
                    after,
                    wait,
                })
                .await?
            {
                Frame::Trusted { entries } => {
                    let Some(last) = entries.last() else {
                        return Ok(Frame::Trusted { entries: all });
                    };
                    if after.is_some_and(|a| last.0 <= a) {
                        return Err(Error::MalformedIpc("ipc trusted page did not advance"));
                    }
                    after = Some(last.0);
                    all.extend(entries);
                }
                other => return Ok(other),
            }
        }
    }

    /// Read the bounded remote presentation cache in pages. Older daemons return an error.
    pub async fn presented_names(&mut self) -> Result<Vec<(Digest32, String)>> {
        let mut all = Vec::new();
        let mut after = None;
        loop {
            match self.request(&Request::Presentations { after }).await? {
                Frame::Presented { entries } => {
                    let Some(last) = entries.last() else {
                        return Ok(all);
                    };
                    if after.is_some_and(|a| last.0 <= a) {
                        return Err(Error::MalformedIpc("presented page did not advance"));
                    }
                    after = Some(last.0);
                    all.extend(entries);
                }
                _ => return Ok(Vec::new()),
            }
        }
    }

    /// None means this daemon does not support the observation, not a known empty cache.
    pub async fn peer_software(&self) -> Result<Option<crate::node::api::PeerSoftwareObservation>> {
        // An older daemon may close an unrecognized operation's connection. Keep optional
        // metadata off the caller's working connection, and pin this observation's attachment.
        let mut client = if let Some(node) = &self.node {
            let at = NodeSocket::one_shot(self.path.clone(), node.clone());
            match &self.connector {
                Some(connector) => std::sync::Arc::clone(connector).connect(&at).await?,
                None => Self::open_at(&at).await?,
            }
        } else {
            Self::open(&self.path).await?
        };
        if client.me != self.me || client.attachment != self.attachment {
            return Err(Error::MalformedIpc("peer software attachment changed"));
        }
        client.answer_within = self.answer_within;
        let mut all = Vec::new();
        let mut after = None;
        loop {
            match client.request(&Request::PeerSoftware { after }).await? {
                Frame::PeerSoftware {
                    application_release,
                    entries,
                } => {
                    let Some(last) = entries.last() else {
                        return Ok(Some(crate::node::api::PeerSoftwareObservation {
                            application_release,
                            peers: all,
                        }));
                    };
                    if after.is_some_and(|a| entries.first().is_some_and(|first| first.0 <= a)) {
                        return Err(Error::MalformedIpc("peer software page did not advance"));
                    }
                    after = Some(last.0);
                    all.extend(entries);
                    if all.len() > 4096 {
                        return Err(Error::MalformedIpc("peer software cache too large"));
                    }
                }
                Frame::Error { reason } if reason == Error::UnknownIpcRequest.to_string() => {
                    return Ok(None)
                }
                Frame::Error { .. } => return Err(Error::MalformedIpc("peer software refused")),
                _ => return Err(Error::MalformedIpc("unexpected peer software reply")),
            }
        }
    }

    /// Turn this connection into an event stream. Terminal: no further request
    /// may be sent on it.
    pub async fn subscribe(&mut self) -> Result<()> {
        match self.request(&Request::Subscribe).await? {
            Frame::Ok => Ok(()),
            Frame::Error { reason } => {
                let _ = reason;
                Err(Error::MalformedIpc("ipc subscribe refused"))
            }
            _ => Err(Error::MalformedIpc("ipc unexpected subscribe reply")),
        }
    }

    /// Connect, check the protocol version, and subscribe — [`open`](Self::open)
    /// followed by [`subscribe`](Self::subscribe), for a client that only wants
    /// the event stream.
    pub async fn connect(path: &Path) -> Result<Self> {
        let mut client = Self::open(path).await?;
        client.subscribe().await?;
        Ok(client)
    }

    /// The next frame, or `None` once the node has gone.
    pub async fn next(&mut self) -> Result<Option<Frame>> {
        match read_frame(&mut self.stream).await? {
            Some(body) => Ok(Some(Frame::from_bytes(&body)?)),
            None => Ok(None),
        }
    }
}
