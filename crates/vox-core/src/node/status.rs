//! PRD-001 R35 and R38 — **what this node is doing, and whether it is well**: the report
//! behind `vox status`, its JSON form, and the Prometheus text `vox daemon --metrics`
//! serves.
//!
//! Every fact here is **read** from state the node already keeps — the published view,
//! the connection manager, the sync schedules, the app layer and each connection's
//! datagram router — plus small observations kept by [`StatusBook`]: received-entry times,
//! per-member live-window progress, and when peers were last seen connected.
//! Nothing here schedules work, and nothing the node does waits on it.
//!
//! ## What "unhealthy" means
//!
//! A line in [`StatusReport::unhealthy`] is something an operator should look at:
//!
//! - a room with other members and no new sync entries in [`STALE_SYNC_MS`] while nobody is connected;
//! - a connected member missing at least twenty live entries with no observed walk progress
//!   for [`NOT_RECEIVING_AFTER`] milliseconds. A newer head of the member's feed is not receipt
//!   progress; an entry of it admitted here is.
//! - a **trusted** member of an open room this node was connected to and has not been for
//!   [`PEER_UNREACHABLE_MS`];
//! - an **anchor** this node keeps that it has not reached for [`ANCHOR_UNREACHABLE_MS`], while
//!   this node needs one. An anchor only bridges hosts that cannot otherwise find each other
//!   (ADR-012), so an anchor this node does not need alarms no one: the line is raised only while
//!   an open room has a trusted member this node does not hold a direct connection to (one it
//!   reaches over a relay, or not at all for [`PEER_UNREACHABLE_MS`]). Every member reached
//!   directly, or no member at all,
//!   and a lost anchor costs nothing now. The line says what it costs and what it does not.
//!
//! An untrusted member that is offline is not flagged: nothing this node does depends on
//! reaching it. A trusted one is who this node reads, and is read by.
//!
//! ## What is not knowable yet
//!
//! Whether a room has an **always-on member** is ADR-023's question and nothing records
//! it yet, so the report says so and shows when each member was last seen instead.
//! "Direct" covers both a dialled and a hole-punched path: which rung won is not kept
//! once the connection is filed.
//!
//! ## ADR-025 S0b's sync counters
//!
//! Beside the report, `vox status --json` carries a `"sync"` row per `(room, peer)` with
//! completed and partial exchanges, failures, and bounded-serving observations, and a `"reach"`
//! row per peer counting reachability ladders and outbound circuits (V210-53).
//!
//! `"tunnels"` lists every live tunnel (V210-81): the member, the service, which way it was
//! opened, and when it was opened and last moved a byte.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

use crate::cbor::{Decoder, Encoder};
use crate::error::{Error, Result};
use crate::hash::Digest32;
use crate::node::actor::NodeHandle;
use crate::node::app::AppStats;
use crate::node::ipc::{read_frame, write_frame, Frame};
use crate::node::link::b32_encode;
use crate::transport::router::DatagramStats;

/// The no-new-entry threshold for a room cut off from every other member.
pub const STALE_SYNC_MS: u64 = 10 * 60 * 1_000;

/// A connected member's live deficit must show no walk progress for this many milliseconds.
pub const NOT_RECEIVING_AFTER: u64 = 60_000;

/// How many live entries a connected member must be missing before [`NOT_RECEIVING_AFTER`] runs.
const NOT_RECEIVING_BEHIND: u64 = 20;

/// The stale threshold in the unit a person reads: minutes, or seconds under a minute.
fn stale_words(ms: u64) -> String {
    if ms >= 60_000 {
        format!("{} minutes", ms / 60_000)
    } else {
        format!("{} seconds", ms.div_ceil(1_000))
    }
}

/// An anchor this node keeps and has not reached for this long is flagged (PRD-001 R37). Long
/// enough that an anchor restarting, which members are back from within seconds (V210-86), never
/// interrupts anyone.
pub const ANCHOR_UNREACHABLE_MS: u64 = 60_000;

/// A trusted member this node was connected to is flagged once it has been out of contact for
/// this long, and only then counts as a member an anchor would have to bridge. A connection
/// that is replaced is back within seconds: flagged at once, it raised an alert and its
/// "recovered" five seconds apart, hundreds of times a day (ADR-052 amendment 4).
pub const PEER_UNREACHABLE_MS: u64 = 60_000;

/// The ledgers this module keeps beside the node's own state. Every time here is unix
/// milliseconds.
#[derive(Debug, Default)]
pub struct StatusBook {
    /// Room → when a sync last saved room history this node did not hold before there: an entry,
    /// a header or body, a signed head, a proof or a room context. Not that a message arrived.
    pub room_synced: BTreeMap<Digest32, u64>,
    /// Peer → when a sync with it last saved room history this node did not hold before, in any
    /// room (the same rule as `room_synced`).
    pub member_synced: BTreeMap<Digest32, u64>,
    /// Latest receipt position and the start of its >=20-entry no-progress observation.
    pub(crate) receipt_waits: BTreeMap<(Digest32, Digest32), ReceiptWait>,
    /// Peer → when this node last saw a live connection to it.
    pub last_seen: BTreeMap<Digest32, u64>,
    /// When the node started: a room that has not synced *yet*
    /// is not stale until it has had [`STALE_SYNC_MS`] to do so.
    pub started: u64,
}

#[derive(Debug)]
pub(crate) struct ReceiptWait {
    window: Option<(u64, u64)>,
    verified: u64,
    since: Option<u64>,
}

impl StatusBook {
    /// Observe once per status report. Re-selection alone is not a received entry.
    pub(crate) fn observe_receipt(&mut self, room: Digest32, member: &mut MemberStatus, now: u64) {
        let key = (room, member.id);
        if member.me || !member.connected {
            self.receipt_waits.remove(&key);
            member.receipt_wait_ms = None;
            return;
        }
        let verified = member.verified_through.unwrap_or(0);
        let wait = self.receipt_waits.entry(key).or_insert(ReceiptWait {
            window: member.live_window,
            verified,
            since: None,
        });
        // Progress is a position of the feed admitted here: the committed size less what is
        // still owed grew. A newer head committed alone grows both and is not a receipt.
        let walked = match (wait.window, member.live_window) {
            (Some((old_through, old_owed)), Some((through, owed))) => {
                through.saturating_sub(owed) > old_through.saturating_sub(old_owed)
            }
            (_, None) => verified > wait.verified,
            _ => false,
        };
        if !member.behind() {
            wait.since = None;
        } else if walked {
            wait.since = Some(now);
        } else {
            wait.since.get_or_insert(now);
        }
        wait.window = member.live_window;
        wait.verified = verified;
        member.receipt_wait_ms = wait.since.map(|since| now.saturating_sub(since));
    }
}

/// One member of a room, as this node sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberStatus {
    /// Its identity.
    pub id: Digest32,
    /// Whether it is this node.
    pub me: bool,
    /// Whether this node's keyring trusts it.
    pub trusted: bool,
    /// Whether this member's grant to us is observed. Unknown while the projection is stale.
    pub inbound_consent: Option<bool>,
    /// Local progress through this author's control history, when a snapshot exists.
    pub controls: Option<ControlProgress>,
    /// Does a live room connection list the next control position or coverage interval?
    /// An offer is a locator, not evidence of receipt or of permission.
    pub control_offer: Option<bool>,
    /// Whether this node has a live connection to it now.
    pub connected: bool,
    /// The latest failed dial received the daemon's uniform node-unavailable refusal.
    pub daemon_answered: bool,
    /// Highest own-feed position this member advertised in this port incarnation.
    /// This is an unauthoritative locator, not a received message or a verified deficit.
    pub advertised_through: Option<u64>,
    /// When this node last saw it connected (now, if it is), unix milliseconds.
    pub last_seen: Option<u64>,
    /// When a sync with it last saved room history this node did not hold before (an entry, a
    /// header or body, a signed head, a proof or a room context), unix milliseconds.
    pub last_sync: Option<u64>,
    /// What is said of it about this identity's key in this room, after its name, if anything
    /// (ADR-030 D-5, W-4): that the key waits, and why, or that it runs an older Vox.
    pub key_waits: Option<String>,
    /// Last authenticated position this member said it holds in this node's room feed.
    pub held_through: Option<u64>,
    /// Latest rendered message position this node can show for this member.
    pub holds_through: Option<u64>,
    /// Authenticated header position only; it may have no showable message body.
    pub verified_through: Option<u64>,
    /// The member's feed as the published record of what this node holds has it: its committed
    /// size here and the positions still owed below it (from the floor, less the runs admission
    /// completed at either end); none before a head of it is committed here.
    pub live_window: Option<(u64, u64)>,
    /// Time observed >=20 live entries behind without walking an entry, milliseconds.
    pub receipt_wait_ms: Option<u64>,
    /// Whether this member is still owed, or is actively being sent, any generation of this
    /// node's sender key in this room.
    pub key_delivery_pending: bool,
    /// Why a post of it held here is not shown, while one is: the current fact of the render
    /// gate that holds it back ([`NOT_SHOWN_NO_GRANT`], [`NOT_SHOWN_NO_KEY`]).
    pub not_shown: Option<&'static str>,
}

/// A post of the member is held here and not shown, and no grant of it to this node is in force
/// in the room's log as folded here.
pub const NOT_SHOWN_NO_GRANT: &str =
    "some of its posts held here are not shown: no current grant from this member is recorded here";
/// A post of the member is held here and not shown, and no sender key of it is held here.
pub const NOT_SHOWN_NO_KEY: &str =
    "some of its posts held here are not shown: no sender key from this member is held here";

impl MemberStatus {
    /// An observation about receiving from this member, safe for the unnamed
    /// phone report. No peer-supplied reason or other member's name enters it.
    #[must_use]
    pub fn read_progress(&self) -> String {
        let mut detail = String::new();
        if let Some(c) = self.controls {
            let _ = write!(
                detail,
                "Controls through {}: {} of {} admitted",
                c.through, c.admitted, c.known
            );
            if let Some(last) = c.last {
                let _ = write!(detail, " · Last admitted: {last}");
            }
            if let Some(next) = c.next {
                let _ = write!(detail, " · Next needed: {next}");
            } else if c.through < c.head.saturating_sub(1) {
                let _ = write!(
                    detail,
                    " · Coverage not yet verified from {}",
                    c.through + 1
                );
            }
            if let Some(offered) = self.control_offer {
                let what = if c.next.is_some() {
                    "control position (header or body)"
                } else {
                    "coverage through the committed head"
                };
                let _ = write!(
                    detail,
                    "\nNext {what}: {}",
                    if offered {
                        "advertised by a connected provider"
                    } else {
                        "no connected provider advertising it"
                    }
                );
            }
            if let Some(position) = c.pending_effect {
                let _ = write!(detail, "\nAdmitted but not yet applied at {position}");
            }
            let end = c.kinds.through.max(c.through);
            if end == 0 {
                detail.push_str("\nNo verified control interval yet");
            } else {
                let partial = if c.admitted < c.known || end > c.through {
                    " (partial)"
                } else {
                    ""
                };
                let _ = write!(
                    detail,
                    "\nVerified control headers, positions 1–{end}{partial}: {}",
                    c.kinds
                );
            }
        } else {
            detail.push_str("Control history unavailable");
        }
        detail
    }

    /// A connected member has >=20 missing live entries and no observed walk for 60 seconds.
    /// This excludes older on-demand history and bodies marked owed after a peer reported
    /// them unavailable; held but undecryptable bodies are named by `key_waits` and
    /// `key_delivery_pending`, not a new message counter.
    fn not_receiving(&self) -> bool {
        self.behind()
            && self
                .receipt_wait_ms
                .is_some_and(|age| age > NOT_RECEIVING_AFTER)
    }

    fn missing_live_entries(&self) -> u64 {
        let (through, remaining) = self
            .live_window
            .unwrap_or((self.verified_through.unwrap_or(0), 0));
        self.advertised_through.map_or(0, |advertised| {
            advertised.saturating_sub(through).saturating_add(remaining)
        })
    }

    fn behind(&self) -> bool {
        !self.me && self.connected && self.missing_live_entries() >= NOT_RECEIVING_BEHIND
    }
}

/// One room that is still preparing: not open, not closed, and saying what it waits for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparingRoom {
    /// The room.
    pub id: Digest32,
    /// Its local name, empty while unknown.
    pub name: String,
    /// What it waits for, in words, and since when (unix ms); `None` before its first turn.
    pub waiting: Option<(String, u64)>,
}

/// Validated signed controls, not a count of applied permissions or messages.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ControlKinds {
    through: u64,
    counts: [u64; 8],
}

impl ControlKinds {
    pub(crate) fn observe(&mut self, seq: u64, kind: crate::log::history::SignedEntryKind) {
        self.through = self.through.max(seq);
        // The signed wire tags for control kinds are contiguous from one.
        self.counts[kind as usize - 1] += 1;
    }
}

impl std::fmt::Display for ControlKinds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use crate::log::history::SignedEntryKind as Kind;
        if self.through == 0 {
            return f.write_str("none");
        }
        let mut separator = "";
        for (kind, label) in [
            (Kind::Governance, "governance"),
            (Kind::Checkpoint, "checkpoints"),
            (Kind::StepPolicy, "step policies"),
            (Kind::SessionFloor, "Session floors"),
            (Kind::PrivateSupport, "private support"),
            (Kind::KeyPackage, "key packages"),
            (Kind::ContextUpdate, "context updates"),
            (Kind::Termination, "terminations"),
        ] {
            let count = self.counts[kind as usize - 1];
            if count != 0 {
                write!(f, "{separator}{label} {count}")?;
                separator = "; ";
            }
        }
        Ok(())
    }
}

/// Progress within the verified control interval beginning at position one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlProgress {
    /// Last position covered, including stretches with no controls.
    pub through: u64,
    /// How many controls the interval contains.
    pub known: usize,
    /// How many of those controls have a published header.
    pub admitted: usize,
    /// Earliest enumerated control in the interval without a published header.
    pub next: Option<u64>,
    /// Last control admitted in the covered prefix.
    pub last: Option<u64>,
    /// First admitted control still waiting on its local effect.
    pub pending_effect: Option<u64>,
    /// End of this author's committed history on this node.
    pub head: u64,
    /// Breakdown of already validated controls, including those outside the prefix.
    pub kinds: ControlKinds,
}

/// One outstanding history dependency, not necessarily the only one blocking a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoryWait {
    /// Whose history is needed, including a possible former member.
    pub author: Digest32,
    /// What the reader is waiting for, without entry contents or hashes.
    pub kind: &'static str,
    /// The feed position or interval in the request.
    pub range: (u64, u64),
}

/// One open room.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomStatus {
    /// The room.
    pub id: Digest32,
    /// Its local name.
    pub name: String,
    /// Its epoch.
    pub epoch: u64,
    /// When a sync last saved room history this node did not hold before here (an entry, a
    /// header or body, a signed head, a proof or a room context), unix milliseconds.
    pub last_sync: Option<u64>,
    /// The retention this node applies here, seconds (`0` forever): the shorter of the room's
    /// and the node's own (ADR-023 decision 2).
    ///
    /// This and the three below come from the room as the node last published it, so they are
    /// answered while a sync session holds the room. Read from the room itself they were `null`
    /// for as long as a session ran: a person reading `vox status` saw no retention, "(busy)" for
    /// the keys held and no frozen member, with no reason (#58, #59).
    pub retention: u64,
    /// Effective Session activity lifetime in seconds; zero means forever.
    pub step_retention: u64,
    /// How many generations of this node's own sender key it still holds here (PRD-001
    /// R14: one, unless a member that stays entitled has not yet taken an older one it is owed
    /// as catch-up).
    pub key_generations: usize,
    /// How many generations of other members' sender keys it holds here (PRD-001 R14 on the
    /// receiving side: a generation read to the end is deleted).
    pub received_key_generations: usize,
    /// Whether this room still owes a bounded retained key-package processing turn.
    pub key_packages_pending: bool,
    /// Logged key packages waiting for this room's governance-ready transition.
    pub key_packages_waiting_on_authority: bool,
    /// A parked interval can contain unread text or requests, even when the local count is zero.
    pub older_messages_not_loaded: bool,
    /// Automatic room evidence progress. Never a claim that message access was granted.
    #[cfg(feature = "authority-candidate")]
    pub fence_progress: String,
    /// Anonymous connection totals for the phone's shareable delivery report.
    #[cfg(feature = "authority-candidate")]
    pub fence_transfers: String,
    /// Whether a saved keyring change (`vox trust remove`, `vox trust add`) is still being
    /// applied here: until it is, this node's posts here wait for it.
    pub trust_applying: bool,
    /// Revision of the room's checked governance projection.
    pub governance_revision: u64,
    /// Whether retained ciphertext still has bounded rendering work queued.
    pub render_backfill_pending: bool,
    /// Authors this node froze here for signing two entries at one position (ADR-008).
    pub frozen: Vec<Digest32>,
    /// Entries this node refused here as at or below their author's checkpoint since it opened
    /// the room (ADR-023 decision 3).
    pub refused_below_checkpoint: u64,
    /// The rows this node shows of the room, as it was last published: every row `vox room
    /// read` pages through, a body not received yet counting as the placeholder a person sees
    /// for it (ADR-038 FX-16, #995). Found 2026-10-20: a member reading 115 rows of a room he
    /// had joined late was counted as holding 5, the length of his contiguous feed.
    pub entries: u64,
    /// Accepted log entries in the contiguous feed, as the room was last published: messages,
    /// and what no person is shown, such as read records (ADR-028 §6). What the room costs this
    /// node in storage and every sync in traffic, which a count of rows does not say.
    pub log_entries: u64,
    /// Last contiguous authenticated position in this node's own room feed.
    pub own_feed_through: u64,
    /// One example per type of outstanding history dependency, not an exhaustive list.
    pub history_waits: Vec<HistoryWait>,
    /// Its members.
    pub members: Vec<MemberStatus>,
}

impl RoomStatus {
    /// A connected member has a >=20-entry live deficit with no observed walk for 60 seconds.
    #[must_use]
    pub fn not_receiving(&self) -> bool {
        self.members.iter().any(MemberStatus::not_receiving)
    }
}

/// One connected peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerStatus {
    /// Its identity.
    pub id: Digest32,
    /// `direct` (dialled or hole-punched) or `relayed`.
    pub path: &'static str,
    /// The relay carrying it, when relayed and known.
    pub relay: Option<Digest32>,
    /// QUIC's smoothed round-trip time, milliseconds.
    pub rtt_ms: u64,
    /// This connection's datagram counters.
    pub datagrams: DatagramStats,
    /// The TLS key-exchange group its handshake negotiated, as rustls observed it (V030-33).
    pub tls_group: u16,
    /// Its receiver-overflow reports, both ways, and what this end's controller made of the
    /// peer's (ADR-024 RO-7).
    pub overflow: crate::transport::overflow::OverflowStats,
}

/// A local port forwarded to a member's service (the dial side): a door, which carries a tunnel
/// only while something is connected through it. The tunnels themselves are in the one list of
/// live tunnels ([`crate::transport::quic::live_tunnels`], V210-81).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardStatus {
    /// The room.
    pub channel_id: Digest32,
    /// The member hosting it.
    pub host: Digest32,
    /// The service.
    pub service_tag: String,
    /// Where it listens locally.
    pub local: SocketAddr,
}

/// The machine's gateways (ADR-012 N-53, N-54), for IPv4 and IPv6.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GatewayStatus {
    /// IPv4.
    pub ipv4: GatewayFamily,
    /// IPv6.
    pub ipv6: GatewayFamily,
}

/// One family's gateway: the default route's next hop, as the operating system says it (N-53).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GatewayFamily {
    /// The next hop and the interface it leaves by; `None` with no default route of the family.
    pub next_hop: Option<crate::nat::portmap::gateway::Hop>,
    /// The gateway candidates the last discovery or renewal asked, and which answered on which
    /// rung (N-54).
    pub ask: crate::nat::reachability::GatewayAsk,
}

impl GatewayFamily {
    fn to_json(&self) -> String {
        let hop = self.next_hop.as_ref().map_or("null".to_owned(), |h| {
            format!(
                "{{\"address\":{},\"interface\":{},\"index\":{}}}",
                q(&h.addr.to_string()),
                h.interface.as_deref().map_or("null".to_owned(), q),
                h.index
            )
        });
        let asked = self
            .ask
            .asked
            .iter()
            .map(|a| q(a))
            .collect::<Vec<_>>()
            .join(",");
        let answered = self
            .ask
            .answered
            .as_ref()
            .map_or("null".to_owned(), |(at, m)| {
                // What it granted: the external address and port, and the lifetime (N-54).
                let (external, lifetime) = self.ask.granted.unwrap_or((None, 0));
                format!(
                    "{{\"address\":{},\"rung\":{},\"external\":{},\"lifetime\":{lifetime}}}",
                    q(at),
                    q(m.rung()),
                    external.map_or("null".to_owned(), |e| q(&e.to_string()))
                )
            });
        format!(
            "{{\"next_hop\":{hop},\"asked\":[{asked}],\"answered\":{answered},\"renewal\":{}}}",
            self.ask.renewal
        )
    }
}

/// Everything `vox status` shows.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StatusReport {
    /// Current authenticated software observations; unknown is not equal or incompatible.
    pub peer_software: Vec<(Digest32, Option<crate::node::api::PeerSoftware>)>,
    /// Application-owned local release, absent for legitimate standalone embedders.
    pub application_release: Option<String>,
    /// Why the sync lanes stand as they do, pre-rendered JSON (ADR-038 FX-16): slots, budget
    /// lanes, the bounded lane's flow slots, the history request and each port's last start.
    pub lanes: String,
    /// The account daemon's bounded diagnostic log (ADR-034 LG-3).
    pub log_path: String,
    /// When this was taken, unix milliseconds.
    pub now: u64,
    /// The node's most recent refusals, newest first, from its decision record (ADR-028 D-3).
    pub refusals: Vec<crate::node::decisions::Event>,
    /// How many seconds a keyring change still goes without the identity passphrase, or `None`
    /// when the next one will ask for it (ADR-028 K-9).
    pub keyring_open_secs: Option<u64>,
    /// When the node started, unix milliseconds.
    pub started: u64,
    /// This node.
    pub identity: Option<Digest32>,
    /// Whether it is on the network.
    pub networked: bool,
    /// Whether the actor has bounded governance maintenance queued. A room's displayed
    /// projection remains the last complete one while this is true.
    pub governance_pending: bool,
    /// What the node's store holds, and whether it is giving disk space back or waits for
    /// reads to end to go on (RG-13), said without waiting for its writer; the error when the
    /// measuring task failed. `None` while the store is not open for writing.
    pub store: Option<std::result::Result<crate::node::store::StoreSpace, String>>,
    /// When the machine's network last changed, unix milliseconds, and the change in one line
    /// (ADR-012 N-52); `None` if it has not since the daemon started.
    pub network_changed: Option<(u64, String)>,
    /// Where it listens.
    pub listening: Vec<String>,
    /// Its open rooms.
    pub rooms: Vec<RoomStatus>,
    /// Its rooms still preparing, each with what it waits for (ADR-038 FX-16, #991).
    pub preparing: Vec<PreparingRoom>,
    /// Rooms this identity left that it holds hidden until another member has the departure,
    /// or for seven days (ADR-023 RL-8.1a). The one thing said of them.
    pub leaving: Vec<crate::node::api::LeavingRoom>,
    /// Its live connections.
    pub peers: Vec<PeerStatus>,
    /// How many circuits it carries for others.
    pub relaying: usize,
    /// Ports it forwards to others' services.
    pub forwards: Vec<ForwardStatus>,
    /// Datagram counters, summed over every connection.
    pub datagrams: DatagramStats,
    /// The app layer's counters.
    pub app: AppStats,
    /// Every live UDP flow, hosted or dialled, with its own counters (ADR-022 6.9, V030-34).
    pub udp_flows: Vec<crate::tunnel::udp::FlowInfo>,
    /// The anchors this node keeps, and whether it reaches them.
    pub anchors: Vec<AnchorStatus>,
    /// What needs looking at.
    pub unhealthy: Vec<Unhealthy>,
    /// Rooms that recovered from their most recent failed write.
    pub recovered: Vec<Unhealthy>,
    /// The machine's gateways, per address family (ADR-012 N-53, N-54).
    pub gateway: GatewayStatus,
    /// How long this node gives a tunnel whose bytes wait before closing it as stuck (V030-11):
    /// its own setting, not the process's (ADR-026 P-1). Said in the JSON's
    /// `tunnel_stuck_after`, by [`SyncBook::sections_json`].
    pub tunnel_stuck_after: std::time::Duration,
}

/// One anchor this node keeps: configured, or named by an open room.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorStatus {
    /// Its identity.
    pub id: Digest32,
    /// An authenticated connection is currently held, not inferred from a missing timestamp.
    pub reached: bool,
    /// Since when this node has not reached it (unix milliseconds); `None` while it is reached.
    pub unreached_since: Option<u64>,
}

/// One condition that needs looking at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unhealthy {
    /// A stable name for the condition — including `room-not-receiving:<room>`,
    /// `peer-unreachable:<room>:<peer>`, `room-stale:<room>` and `anchor-unreachable:<anchor>` —
    /// so a notifier can tell it starting from it continuing (PRD-001 R37).
    pub key: String,
    /// What a person reads. May change while the condition holds ("last seen 12s ago").
    pub message: String,
}

fn short(d: &Digest32) -> String {
    b32_encode(d).chars().take(12).collect()
}

const RETAINED_POOL_HEALTH: &str = "retained continuation is waiting for the flow-state pool";

impl StatusReport {
    /// Work out the unhealthy lines from the rest of the report. `retained_pool_rooms` comes
    /// from the actor's exact retained Flow ownership, not from elapsed time or a full-pool
    /// guess: a room is attributed to the flow-state pool if and only if it owns one of those
    /// continuations.
    pub fn diagnose(&mut self, retained_pool_rooms: &BTreeSet<Digest32>) {
        let mut out = Vec::new();
        for room in &self.rooms {
            let others = room.members.iter().filter(|m| !m.me).count();
            if others == 0 || !self.networked {
                continue;
            }
            if let Some(member) = room.members.iter().find(|member| member.not_receiving()) {
                out.push(Unhealthy {
                    key: format!("room-not-receiving:{}", b32_encode(&room.id)),
                    message: format!(
                        "room {} ({}): not receiving from connected member {}; member advertised through entry {}, and this node has been at least {} live entries behind it for over {}s ({} missing now); check that member's vox status and daemon log",
                        short(&room.id), room.name, short(&member.id),
                        member.advertised_through.unwrap_or(0),
                        NOT_RECEIVING_BEHIND,
                        NOT_RECEIVING_AFTER / 1_000,
                        member.missing_live_entries(),
                    ),
                });
            }
            // A room cut off from every other member alarms after ten quiet minutes.
            // Connected stalls use the per-member receipt observation above.
            let since = room.last_sync.unwrap_or(self.started);
            let stale = self.now.saturating_sub(since) > STALE_SYNC_MS;
            let retained_by_pool = retained_pool_rooms.contains(&room.id);
            let retained_cause = retained_by_pool.then_some(RETAINED_POOL_HEALTH);
            if stale
                && !room
                    .members
                    .iter()
                    .any(|member| !member.me && member.connected)
            {
                out.push(Unhealthy {
                    key: format!("room-stale:{}", b32_encode(&room.id)),
                    message: format!(
                        "room {} ({}): no new sync entries in {}{}",
                        short(&room.id),
                        room.name,
                        stale_words(STALE_SYNC_MS),
                        retained_cause.map_or_else(String::new, |cause| format!("; {cause}"))
                    ),
                });
            } else if let Some(cause) = retained_cause {
                // A retained continuation is an invariant-pressure condition worth showing now;
                // waiting ten minutes would hide the product-owned cause that can already be
                // named exactly. The stale form above uses the same per-room ownership predicate.
                out.push(Unhealthy {
                    key: format!("room-flow-state-pool:{}", b32_encode(&room.id)),
                    message: format!("room {} ({}): {cause}", short(&room.id), room.name),
                });
            }
            for m in &room.members {
                if m.me || !m.trusted || m.connected {
                    continue;
                }
                if let Some(seen) = m
                    .last_seen
                    .filter(|seen| self.now.saturating_sub(*seen) > PEER_UNREACHABLE_MS)
                {
                    out.push(Unhealthy {
                        key: format!(
                            "peer-unreachable:{}:{}",
                            b32_encode(&room.id),
                            b32_encode(&m.id)
                        ),
                        message: format!(
                            "room {} ({}): trusted member {} {}; last seen {}s ago",
                            short(&room.id),
                            room.name,
                            short(&m.id),
                            if m.daemon_answered {
                                "daemon answered, but node is not available there (it may not be attached); ask its operator to check vox node list and whether the address is wrong or stale"
                            } else {
                                "unreachable"
                            },
                            self.now.saturating_sub(seen) / 1_000
                        ),
                    });
                }
            }
        }
        // Whether this node needs an anchor now (ADR-012: an anchor only bridges): some open room
        // has a trusted member it holds no direct connection to. A member whose connection
        // dropped less than [`PEER_UNREACHABLE_MS`] ago is not yet one.
        let direct = |id: &Digest32| self.peers.iter().any(|p| p.id == *id && p.path == "direct");
        let briefly_away = |m: &MemberStatus| {
            !m.connected
                && m.last_seen
                    .is_some_and(|seen| self.now.saturating_sub(seen) <= PEER_UNREACHABLE_MS)
        };
        let needs_a_bridge = self.rooms.iter().any(|room| {
            room.members
                .iter()
                .any(|m| !m.me && m.trusted && !direct(&m.id) && !briefly_away(m))
        });
        if self.networked && needs_a_bridge {
            for a in &self.anchors {
                let Some(since) = a.unreached_since else {
                    continue;
                };
                let for_ms = self.now.saturating_sub(since);
                if for_ms > ANCHOR_UNREACHABLE_MS {
                    let for_secs = for_ms / 1_000;
                    out.push(Unhealthy {
                        key: format!("anchor-unreachable:{}", b32_encode(&a.id)),
                        message: format!(
                            "anchor {} unreachable for {for_secs}s: a host that can find this \
                             node only through it cannot reach it until it is back; peers this \
                             node reaches directly are unaffected",
                            short(&a.id)
                        ),
                    });
                }
            }
        }
        self.unhealthy = out;
    }

    /// The report as JSON (what `vox status --json` prints). Hand-written, because the
    /// shape is small and fixed and the crate carries no serializer.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut j = String::from("{\"status\":\"Ready\",");
        let _ = write!(j, "\"now_ms\":{},", self.now);
        let _ = write!(
            j,
            "\"uptime_ms\":{},",
            self.now.saturating_sub(self.started)
        );
        let _ = write!(j, "\"not_receiving_after_ms\":{},", NOT_RECEIVING_AFTER);
        let _ = write!(
            j,
            "\"application_release\":{},",
            self.application_release
                .as_deref()
                .map_or_else(|| "null".to_owned(), q)
        );
        let _ = write!(j, "\"peer_software\":[{}],", list(self.peer_software.iter().map(|(peer, software)| {
            let release = software.as_ref().and_then(|s| s.application.release.as_deref());
            let rules = software.as_ref().and_then(|s| s.application.claim_rules.as_deref());
            format!("{{\"peer\":{},\"application_release\":{},\"history_protocol\":{},\"claim_rules\":{}}}",
                q(&b32_encode(peer)), release.map_or_else(|| "null".to_owned(), q),
                software.as_ref().map_or_else(|| "null".to_owned(), |s| s.history_protocol.to_string()),
                rules.map_or_else(|| "null".to_owned(), q))
        })));
        let _ = write!(
            j,
            "\"version_warnings\":[{}],",
            list(self.peer_software.iter().filter_map(|(peer, software)| {
                crate::node::api::version_warning(
                    self.application_release.as_deref(),
                    software
                        .as_ref()
                        .and_then(|s| s.application.release.as_deref()),
                )
                .map(|message| {
                    format!(
                        "{{\"peer\":{},\"message\":{}}}",
                        q(&b32_encode(peer)),
                        q(&message)
                    )
                })
            }))
        );
        let _ = write!(j, "\"full_flushes\":{},", super::store::full_flushes());
        let _ = write!(j, "\"log_path\":{},", q(&self.log_path));
        let _ = write!(
            j,
            "\"identity\":{},",
            self.identity.map_or("null".into(), |d| q(&b32_encode(&d)))
        );
        let _ = write!(j, "\"networked\":{},", self.networked);
        let _ = write!(j, "\"governance_pending\":{},", self.governance_pending);
        let _ = write!(
            j,
            "\"store\":{},",
            match &self.store {
                None => "null".to_owned(),
                Some(Ok(space)) => format!(
                    "{{\"held_bytes\":{},\"held_now\":{},\"giving_back\":{},\"waiting_for_reads\":{}}}",
                    space
                        .held_bytes
                        .map_or_else(|| "null".to_owned(), |held| held.to_string()),
                    space.held_now,
                    space.giving_back,
                    space.waiting_for_reads
                ),
                Some(Err(error)) => format!("{{\"held_error\":{}}}", q(error)),
            }
        );
        let _ = write!(
            j,
            "\"keyring_open_secs\":{},",
            self.keyring_open_secs
                .map_or_else(|| "null".to_owned(), |s| s.to_string())
        );
        let _ = write!(
            j,
            "\"network_changed\":{},",
            self.network_changed.as_ref().map_or_else(
                || "null".to_owned(),
                |(at, said)| format!("{{\"at_ms\":{at},\"change\":{}}}", q(said))
            )
        );
        let _ = write!(
            j,
            "\"listening\":[{}],",
            list(self.listening.iter().map(|s| q(s)))
        );
        let _ = write!(
            j,
            "\"gateway\":{{\"ipv4\":{},\"ipv6\":{}}},",
            self.gateway.ipv4.to_json(),
            self.gateway.ipv6.to_json()
        );
        let _ = write!(
            j,
            "\"always_on_member\":{},",
            q("not recorded: Vox does not track which member stays online; each member's last seen time says when it was last heard from")
        );
        let rooms = self.rooms.iter().map(|r| {
            let members = r.members.iter().map(|m| {
                let software = self.peer_software.binary_search_by_key(&m.id, |(peer, _)| *peer)
                    .ok().and_then(|i| self.peer_software[i].1.as_ref());
                let release = if m.me { self.application_release.as_deref() }
                    else { software.and_then(|s| s.application.release.as_deref()) };
                let warning = crate::node::api::version_warning(self.application_release.as_deref(), release);
                format!(
                    "{{\"id\":{},\"me\":{},\"trusted\":{},\"connected\":{},\"daemon_answered\":{},\"advertised_through\":{},\"last_seen_ms\":{},\"last_sync_ms\":{},\"key_waits\":{},\"held_through\":{},\"holds_through\":{},\"verified_through\":{},\"missing_live_entries\":{},\"receipt_wait_ms\":{},\"key_delivery_pending\":{},\"not_shown\":{},\"application_release\":{},\"history_protocol\":{},\"claim_rules\":{},\"version_warning\":{},\"inbound_consent\":{},\"read_progress\":{}}}",
                    q(&b32_encode(&m.id)),
                    m.me,
                    m.trusted,
                    m.connected,
                    m.daemon_answered,
                    opt(m.advertised_through),
                    opt(m.last_seen),
                    opt(m.last_sync),
                    m.key_waits.as_deref().map_or_else(|| "null".to_owned(), q),
                    opt(m.held_through),
                    opt(m.holds_through),
                    opt(m.verified_through),
                    m.missing_live_entries(),
                    opt(m.receipt_wait_ms),
                    m.key_delivery_pending,
                    m.not_shown.map_or_else(|| "null".to_owned(), q),
                    release.map_or_else(|| "null".to_owned(), q),
                    software.map_or_else(|| "null".to_owned(), |s| s.history_protocol.to_string()),
                    software.and_then(|s| s.application.claim_rules.as_deref()).map_or_else(|| "null".to_owned(), q),
                    warning.as_deref().map_or_else(|| "null".to_owned(), q),
                    match m.inbound_consent {Some(true) => "true", Some(false) => "false", None => "null"},
                    q(&m.read_progress())
                )
            });
            let frozen = list(r.frozen.iter().map(|d| q(&b32_encode(d))));
            let waits = list(r.history_waits.iter().map(|w| {
                format!("{{\"author\":{},\"kind\":{},\"first\":{},\"last\":{}}}",
                    q(&b32_encode(&w.author)), q(w.kind), w.range.0, w.range.1)
            }));
            #[cfg(feature = "authority-candidate")]
            let evidence = format!("\"room_evidence\":{},", q(&format!("{}; {}", r.fence_progress, r.fence_transfers)));
            #[cfg(not(feature = "authority-candidate"))]
            let evidence = "";
            format!(
                "{{{evidence}\"older_messages_not_loaded\":{},\"id\":{},\"name\":{},\"epoch\":{},\"last_sync_ms\":{},\"not_receiving\":{},\"retention\":{},\"step_retention\":{},\"key_generations\":{},\"received_key_generations\":{},\"key_packages_pending\":{},\"key_packages_waiting_on_authority\":{},\"trust_applying\":{},\"governance_revision\":{},\"render_backfill_pending\":{},\"frozen\":[{}],\"refused_below_checkpoint\":{},\"entries\":{},\"log_entries\":{},\"own_feed_through\":{},\"history_waits\":[{}],\"members\":[{}]}}",
                r.older_messages_not_loaded,
                q(&b32_encode(&r.id)),
                q(&r.name),
                r.epoch,
                opt(r.last_sync),
                r.not_receiving(),
                r.retention,
                r.step_retention,
                r.key_generations,
                r.received_key_generations,
                r.key_packages_pending,
                r.key_packages_waiting_on_authority,
                r.trust_applying,
                r.governance_revision,
                r.render_backfill_pending,
                frozen,
                r.refused_below_checkpoint,
                r.entries,
                r.log_entries,
                r.own_feed_through,
                waits,
                list(members)
            )
        });
        let _ = write!(j, "\"rooms\":[{}],", list(rooms));
        let preparing = self.preparing.iter().map(|r| {
            format!(
                "{{\"id\":{},\"name\":{},\"waiting\":{},\"since_ms\":{}}}",
                q(&b32_encode(&r.id)),
                q(&r.name),
                r.waiting
                    .as_ref()
                    .map_or_else(|| "null".to_owned(), |(what, _)| q(what)),
                r.waiting
                    .as_ref()
                    .map_or_else(|| "null".to_owned(), |(_, since)| since.to_string())
            )
        });
        let _ = write!(j, "\"preparing\":[{}],", list(preparing));
        let leaving = self.leaving.iter().map(|r| {
            format!(
                "{{\"id\":{},\"name\":{}}}",
                q(&b32_encode(&r.channel_id)),
                q(r.name.as_deref().unwrap_or_default())
            )
        });
        let _ = write!(j, "\"leaving\":[{}],", list(leaving));
        let refusals = self.refusals.iter().map(|e| {
            serde_json::json!({
                "at_ms": e.at_ms,
                "asked": e.asked,
                "by": e.by,
                "alias": e.alias,
                "why": e.why,
            })
            .to_string()
        });
        let _ = write!(j, "\"refusals\":[{}],", list(refusals));
        let peers = self.peers.iter().map(|p| {
            format!(
                "{{\"id\":{},\"path\":{},\"relay\":{},\"rtt_ms\":{},\"tls_group\":{},\"datagrams\":{},\"overflow\":{{\"reports_sent\":{},\"reports_received\":{},\"credit_packets\":{},\"cuts_skipped\":{},\"cuts_undone\":{}}}}}",
                q(&b32_encode(&p.id)),
                q(p.path),
                p.relay.map_or("null".into(), |d| q(&b32_encode(&d))),
                p.rtt_ms,
                q(&format!("{:?}", rustls::NamedGroup::from(p.tls_group))),
                dgram_json(&p.datagrams),
                p.overflow.reports_sent,
                p.overflow.reports_received,
                p.overflow.credit_packets,
                p.overflow.cuts_skipped,
                p.overflow.cuts_undone
            )
        });
        let _ = write!(j, "\"peers\":[{}],", list(peers));
        let _ = write!(j, "\"relaying\":{},", self.relaying);
        let forwards = self.forwards.iter().map(|t| {
            format!(
                "{{\"host\":{},\"room\":{},\"service\":{},\"local\":{}}}",
                q(&b32_encode(&t.host)),
                q(&b32_encode(&t.channel_id)),
                q(&t.service_tag),
                q(&t.local.to_string())
            )
        });
        let _ = write!(j, "\"forwards\":[{}],", list(forwards));
        let _ = write!(j, "\"datagrams\":{},", dgram_json(&self.datagrams));
        let a = &self.app;
        let _ = write!(
            j,
            "\"app\":{{\"inbound\":{},\"accepted\":{},\"opened\":{},\"refused_untrusted\":{},\"refused_busy\":{},\"refused_no_listener\":{},\"refused_unaccepted\":{},\"refused_locally\":{},\"withdrawn\":{}}},",
            a.inbound,
            a.accepted,
            a.opened,
            a.refused_untrusted,
            a.refused_busy,
            a.refused_no_listener,
            a.refused_unaccepted,
            a.refused_locally,
            a.withdrawn
        );
        // **Each UDP flow apart** (ADR-022 6.9, V030-34): the summed datagram counters above
        // cannot say which flow lost what, and a flow's own counts are what a person checks
        // against the packets their program sent.
        let flows = self.udp_flows.iter().map(|f| {
            format!(
                "{{\"peer\":{},\"service\":{},\"to\":{},\"from\":{},\"dropped\":{},\"idle_ms\":{}}}",
                q(&b32_encode(&f.peer)),
                q(&f.label),
                f.to_peer,
                f.from_peer,
                f.dropped,
                u64::try_from(f.idle.as_millis()).unwrap_or(u64::MAX)
            )
        });
        let _ = write!(j, "\"udp_flows\":[{}],", list(flows));
        let _ = write!(
            j,
            "\"anchors\":[{}],",
            list(self.anchors.iter().map(|a| format!(
                "{{\"id\":{},\"reached\":{},\"unreached_since_ms\":{}}}",
                q(&b32_encode(&a.id)),
                a.reached,
                opt(a.unreached_since)
            )))
        );
        let _ = write!(
            j,
            "\"lanes\":{},",
            if self.lanes.is_empty() {
                "{}"
            } else {
                self.lanes.as_str()
            }
        );
        let _ = write!(
            j,
            "\"unhealthy\":[{}],",
            list(self.unhealthy.iter().map(|u| format!(
                "{{\"key\":{},\"message\":{}}}",
                q(&u.key),
                q(&u.message)
            )))
        );
        let _ = write!(
            j,
            "\"recovered\":[{}]",
            list(self.recovered.iter().map(|u| format!(
                "{{\"key\":{},\"message\":{}}}",
                q(&u.key),
                q(&u.message)
            )))
        );
        j.push('}');
        j
    }

    /// The report as Prometheus text exposition for the node named `node`, alone (see
    /// [`StatusReport::to_prometheus_rows`]).
    #[must_use]
    pub fn to_prometheus(&self, node: &str) -> String {
        let mut out = Families::default();
        self.to_prometheus_rows(node, &mut out);
        out.render()
    }

    /// Add this report's samples, each labelled `node="<node>"` (ADR-026 P-1), to `out`, which
    /// may already hold other nodes' samples of the same families: a scrape of a daemon is one
    /// exposition with each family's `HELP` and `TYPE` once, and every node's samples under it.
    pub fn to_prometheus_rows(&self, node: &str, out: &mut Families) {
        let me = node_label(node);
        let mut gauge = |name: &'static str, help: &'static str, rows: Vec<(String, u64)>| {
            out.family(name, help, Kind::Gauge);
            for (labels, v) in rows {
                out.sample(name, &me, &labels, v);
            }
        };
        gauge(
            "vox_up",
            "1 while the node answers.",
            vec![(String::new(), 1)],
        );
        gauge(
            "vox_networked",
            "1 when the node is on the network.",
            vec![(String::new(), u64::from(self.networked))],
        );
        gauge(
            "vox_peers_connected",
            "Live connections.",
            vec![(String::new(), self.peers.len() as u64)],
        );
        gauge(
            "vox_peer_relayed",
            "1 when the path to this peer runs through a relay, 0 when direct.",
            self.peers
                .iter()
                .map(|p| {
                    (
                        format!(
                            "{{peer=\"{}\",relay=\"{}\"}}",
                            b32_encode(&p.id),
                            p.relay.map(|r| b32_encode(&r)).unwrap_or_default()
                        ),
                        u64::from(p.path == "relayed"),
                    )
                })
                .collect(),
        );
        gauge(
            "vox_peer_rtt_milliseconds",
            "QUIC smoothed round-trip time per peer.",
            self.peers
                .iter()
                .map(|p| (format!("{{peer=\"{}\"}}", b32_encode(&p.id)), p.rtt_ms))
                .collect(),
        );
        gauge(
            "vox_room_members",
            "Members per open room.",
            self.rooms
                .iter()
                .map(|r| {
                    (
                        format!("{{room=\"{}\"}}", b32_encode(&r.id)),
                        r.members.len() as u64,
                    )
                })
                .collect(),
        );
        gauge(
            "vox_room_last_sync_seconds",
            "When a sync last saved room history this node did not hold before in the room (0: never).",
            self.rooms
                .iter()
                .map(|r| {
                    (
                        format!("{{room=\"{}\"}}", b32_encode(&r.id)),
                        r.last_sync.map_or(0, |ms| ms / 1_000),
                    )
                })
                .collect(),
        );
        gauge(
            "vox_relaying_circuits",
            "Circuits carried for other peers.",
            vec![(String::new(), self.relaying as u64)],
        );
        // Only this node's: a process may host several (ADR-026 P-1).
        let live = self
            .identity
            .map(|me| crate::transport::quic::live_tunnels(&me))
            .unwrap_or_default();
        gauge(
            "vox_tunnels_served",
            "Tunnels being served now.",
            vec![(
                String::new(),
                live.iter().filter(|t| !t.outbound).count() as u64,
            )],
        );
        gauge(
            "vox_tunnels_dialed",
            "Tunnels this node opened to members' services, now.",
            vec![(
                String::new(),
                live.iter().filter(|t| t.outbound).count() as u64,
            )],
        );
        gauge(
            "vox_forwards",
            "Local forwards to members' services.",
            vec![(String::new(), self.forwards.len() as u64)],
        );
        gauge(
            "vox_udp_flows",
            "Live UDP flows, hosted or dialled.",
            vec![(String::new(), self.udp_flows.len() as u64)],
        );
        // Per flow (ADR-022 6.9, V030-34). Counters of a live flow: a flow that ends leaves the
        // listing, as a tunnel does.
        let flow_labels = |f: &crate::tunnel::udp::FlowInfo| {
            format!(
                "{{peer=\"{}\",service=\"{}\"}}",
                b32_encode(&f.peer),
                f.label
            )
        };
        for (name, help, read) in [
            (
                "vox_udp_flow_to_peer",
                "Packets this UDP flow put on its tunnel toward the peer.",
                (|f: &crate::tunnel::udp::FlowInfo| f.to_peer) as fn(&_) -> u64,
            ),
            (
                "vox_udp_flow_from_peer",
                "Packets this UDP flow delivered from the peer to the local UDP side.",
                |f| f.from_peer,
            ),
            (
                "vox_udp_flow_dropped",
                "Packets this UDP flow dropped because the local socket or its queue was full.",
                |f| f.dropped,
            ),
        ] {
            gauge(
                name,
                help,
                self.udp_flows
                    .iter()
                    .map(|f| (flow_labels(f), read(f)))
                    .collect(),
            );
        }
        gauge(
            "vox_unhealthy",
            "Lines `vox status` flags as needing attention.",
            vec![(String::new(), self.unhealthy.len() as u64)],
        );
        let d = &self.datagrams;
        let mut counter = |name: &'static str, help: &'static str, v: u64| {
            out.family(name, help, Kind::Counter);
            out.sample(name, &me, "", v);
        };
        counter(
            "vox_datagrams_sent_total",
            "Datagrams handed to QUIC.",
            d.sent,
        );
        counter(
            "vox_datagrams_delivered_total",
            "Datagrams delivered to a flow.",
            d.delivered,
        );
        counter(
            "vox_datagrams_fragmented_total",
            "Packets sent as fragments.",
            d.fragmented,
        );
        counter(
            "vox_datagrams_dropped_total",
            "Datagrams dropped: unknown flow, full inbox, malformed, reassembly, or unsendable.",
            d.unknown_flow
                + d.inbox_full
                + d.malformed
                + d.unknown_context
                + d.reassembly_expired
                + d.reassembly_evicted
                + d.reassembly_rejected
                + d.send_dropped,
        );
        let a = &self.app;
        counter(
            "vox_app_streams_inbound_total",
            "App streams that arrived.",
            a.inbound,
        );
        counter(
            "vox_app_streams_accepted_total",
            "App streams accepted.",
            a.accepted,
        );
        counter(
            "vox_app_streams_opened_total",
            "App streams opened.",
            a.opened,
        );
        counter(
            "vox_app_streams_refused_total",
            "App streams refused, for any reason.",
            a.refused_untrusted
                + a.refused_busy
                + a.refused_no_listener
                + a.refused_unaccepted
                + a.refused_locally,
        );
    }
}

/// A metric family's type, as its `# TYPE` line says it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A value that goes up and down.
    Gauge,
    /// A value that only goes up.
    Counter,
}

/// A Prometheus exposition being built from several nodes' reports and the daemon's own gauges:
/// each family's `HELP` and `TYPE` lines once, then every sample of it, in the order the
/// families were first named. Two `TYPE` lines for one family make a scraper refuse the whole
/// exposition, which is why a daemon's nodes cannot each render their own text and be joined.
#[derive(Debug, Default)]
pub struct Families {
    order: Vec<&'static str>,
    families: BTreeMap<&'static str, Family>,
}

#[derive(Debug)]
struct Family {
    help: &'static str,
    kind: Kind,
    samples: Vec<String>,
}

impl Families {
    /// Name the family `name`, so its `HELP` and `TYPE` are written even when no sample follows.
    /// A family named again keeps what it was first named with.
    pub fn family(&mut self, name: &'static str, help: &'static str, kind: Kind) {
        if !self.families.contains_key(name) {
            self.order.push(name);
            self.families.insert(
                name,
                Family {
                    help,
                    kind,
                    samples: Vec::new(),
                },
            );
        }
    }

    /// One sample of the family `name` (named first with [`Families::family`]): `node` is the
    /// node's own label (`node="…"`, or empty for a daemon-wide value) and comes first; `labels`
    /// is the rest, either `{a="…",b="…"}` or empty.
    pub fn sample(&mut self, name: &'static str, node: &str, labels: &str, value: u64) {
        let rest = labels
            .strip_prefix('{')
            .and_then(|l| l.strip_suffix('}'))
            .unwrap_or(labels);
        let set = match (node.is_empty(), rest.is_empty()) {
            (true, true) => String::new(),
            (false, true) => format!("{{{node}}}"),
            (true, false) => format!("{{{rest}}}"),
            (false, false) => format!("{{{node},{rest}}}"),
        };
        if let Some(f) = self.families.get_mut(name) {
            f.samples.push(format!("{name}{set} {value}"));
        }
    }

    /// The exposition text.
    #[must_use]
    pub fn render(&self) -> String {
        let mut m = String::new();
        for name in &self.order {
            let Some(f) = self.families.get(name) else {
                continue;
            };
            let kind = match f.kind {
                Kind::Gauge => "gauge",
                Kind::Counter => "counter",
            };
            let _ = writeln!(m, "# HELP {name} {}", f.help);
            let _ = writeln!(m, "# TYPE {name} {kind}");
            for line in &f.samples {
                let _ = writeln!(m, "{line}");
            }
        }
        m
    }
}

/// `node="<name>"`, with the value escaped as the exposition format asks (backslash, quote and
/// newline), since a profile's name is the person's.
fn node_label(node: &str) -> String {
    let mut v = String::with_capacity(node.len());
    for c in node.chars() {
        match c {
            '\\' => v.push_str("\\\\"),
            '"' => v.push_str("\\\""),
            '\n' => v.push_str("\\n"),
            c => v.push(c),
        }
    }
    format!("node=\"{v}\"")
}

/// What a daemon counts of itself, beside its nodes' reports (ADR-026 P-1): how many nodes are
/// attached, and how many of their actors have panicked since it started (L-6).
#[derive(Debug, Default)]
pub struct DaemonMetrics {
    /// Nodes attached now.
    pub nodes_attached: std::sync::atomic::AtomicU64,
    /// Node actors that panicked since the daemon started.
    pub node_panics: std::sync::atomic::AtomicU64,
}

impl DaemonMetrics {
    /// Add the daemon's own families to `out`, unlabelled.
    pub fn to_prometheus_rows(&self, out: &mut Families) {
        use std::sync::atomic::Ordering::Relaxed;
        out.family(
            "vox_daemon_nodes_attached",
            "Nodes attached to this daemon.",
            Kind::Gauge,
        );
        out.sample(
            "vox_daemon_nodes_attached",
            "",
            "",
            self.nodes_attached.load(Relaxed),
        );
        out.family(
            "vox_daemon_node_panics_total",
            "Node actors that panicked since the daemon started; each one detached its node.",
            Kind::Counter,
        );
        out.sample(
            "vox_daemon_node_panics_total",
            "",
            "",
            self.node_panics.load(Relaxed),
        );
    }
}

fn q(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn opt(v: Option<u64>) -> String {
    v.map_or("null".into(), |v| v.to_string())
}

fn list(items: impl Iterator<Item = String>) -> String {
    items.collect::<Vec<_>>().join(",")
}

fn dgram_json(d: &DatagramStats) -> String {
    format!(
        "{{\"sent\":{},\"delivered\":{},\"fragmented\":{},\"unknown_flow\":{},\"inbox_full\":{},\"malformed\":{},\"send_dropped\":{}}}",
        d.sent,
        d.delivered,
        d.fragmented,
        d.unknown_flow,
        d.inbox_full,
        d.malformed + d.unknown_context,
        d.send_dropped
    )
}

/// Add `b` into `a`, field by field.
pub fn add_stats(a: &mut DatagramStats, b: &DatagramStats) {
    a.delivered += b.delivered;
    a.unknown_flow += b.unknown_flow;
    a.inbox_full += b.inbox_full;
    a.malformed += b.malformed;
    a.unknown_context += b.unknown_context;
    a.reassembly_expired += b.reassembly_expired;
    a.reassembly_evicted += b.reassembly_evicted;
    a.reassembly_rejected += b.reassembly_rejected;
    a.sent += b.sent;
    a.fragmented += b.fragmented;
    a.send_dropped += b.send_dropped;
}

// ---- ADR-025 S0b: sync and reach counters ----------------------------------

/// Why a sync round ran (ADR-038 FX-15, #996): the need `vox status` names for each completed
/// round of a lane, so a round with no need a person can read is seen as one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoundReason {
    /// A head the peer told this node of, and this node fetched: its inventory, or a third
    /// party's head it named; the follow-ups such a fetch needs count here too. In a room of the
    /// current history format every Range a connection's loop asked of the peer's Have is one.
    Hint,
    /// This node appended in the room and owed the peer the announcement (ADR-037 R7). In a room
    /// of the current history format, every Have a connection's loop told the peer is one.
    Announce,
    /// A reader's history page this node asked the peer for (`vox room read --history older`).
    Page,
    /// A request the peer made that this node answered: the peer's round, not this node's.
    Served,
}

impl RoundReason {
    /// The name `vox status --json` prints.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Hint => "hint",
            Self::Announce => "announce",
            Self::Page => "page",
            Self::Served => "served",
        }
    }
}

/// How many of a lane's completed rounds ran for each [`RoundReason`]; they add up to
/// `completed`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RoundReasons {
    /// The peer's hints.
    pub hint: u64,
    /// Own appends announced.
    pub announce: u64,
    /// A reader's pages.
    pub page: u64,
    /// The peer's requests this node answered.
    pub served: u64,
}

impl RoundReasons {
    /// Count one completed round that ran for `reason`.
    pub fn count(&mut self, reason: RoundReason) {
        let slot = match reason {
            RoundReason::Hint => &mut self.hint,
            RoundReason::Announce => &mut self.announce,
            RoundReason::Page => &mut self.page,
            RoundReason::Served => &mut self.served,
        };
        *slot = slot.saturating_add(1);
    }

    /// The JSON object `vox status --json` prints for `reasons`.
    #[must_use]
    pub fn json(&self) -> String {
        format!(
            "{{\"hint\":{},\"announce\":{},\"page\":{},\"served\":{}}}",
            self.hint, self.announce, self.page, self.served
        )
    }
}

/// One `(room, peer)`'s counters and exact current diagnostic facts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PortCounters {
    #[cfg(feature = "authority-candidate")]
    pub(crate) evidence: crate::node::history_stream::fence::TransferTotals,
    /// Inbound sessions this node refused with `SessionBusy`.
    pub busy_refused: u64,
    /// Rounds that ended with every requested entry received: those this node asked (see
    /// `fetched_completed`) and the old flows' rounds it answered (see `served_completed`).
    pub completed: u64,
    /// Why each of them ran (ADR-038 FX-15, #996): one count per `completed`.
    pub reasons: RoundReasons,
    /// Completed rounds, in either direction, that moved nothing: a round this node ran that
    /// fetched no head, header, context, proof, body or hint it lacked, or a round it served
    /// whose inventory exchange added no hint and that asked for no object (ADR-038 FX-29). In
    /// a quiet room every round is one; a lane whose `completed` climbs faster than its
    /// `empty` is pulling or serving something. Every Have a loop told is one.
    pub empty: u64,
    /// Completed rounds this node asked of the peer: the old flows' outbound rounds, and each
    /// exchange of the connection's loop (a Range answered, a Have taken).
    pub fetched_completed: u64,
    /// Of `fetched_completed`, those that saved nothing this node did not hold.
    pub fetched_empty: u64,
    /// Completed rounds of the old flows on which the peer asked and this node answered. A
    /// loop's Have or Range this node answers is the peer's exchange, not a round here.
    pub served_completed: u64,
    /// Completed inbound bounded-history rounds that served nothing and accepted no new hint.
    pub served_empty: u64,
    /// Worker turns, and loop exchanges, that committed or accepted at least one history item
    /// this node did not already hold. Counted at the commit edge even if the enclosing attempt
    /// is later stale, cancelled, superseded or failed, so zero means no durable fetched-side
    /// work occurred.
    pub history_fetched: u64,
    /// Requests of the peer, a loop's Range included, in which this node actually sent at
    /// least one history object or newly accepted a peer inventory hint, including a round
    /// that later ended partial, failed, or stale.
    pub history_served: u64,
    /// New exact advertised-head decisions durably remembered after this peer could not serve
    /// an unavailable newest body. Repeating an unchanged standing refusal does not increment it.
    pub history_declined: u64,
    /// Sessions that ended without error but left requested entries unreceived (a bounded serve).
    pub partial: u64,
    /// Rounds that failed: this node's or the old flows' rounds it answered, and each end of a
    /// connection's loop with an error.
    pub failed: u64,
    /// The last failure's reason, kept after rounds complete again as diagnostic history
    /// (`vox status --json` `last_failure`). Set through `PortCounters::note_failure`.
    pub last_failure: Option<String>,
    /// The rounds with this peer that had ended without error (`completed` + `partial`) when
    /// `last_failure` was recorded. The failure stands while that count has not grown
    /// ([`PortCounters::last_failure_stands`]).
    pub last_failure_at: u64,
    /// Start of this uninterrupted run of failed syncs, cleared by a successful session.
    pub failing_since: Option<std::time::Instant>,
    /// Consecutive sessions that failed in either direction.
    pub consecutive_failures: u32,
    /// Actual record frames received in complete board replies; unchanged replies add zero.
    pub board_records_received: u64,
    /// Received by anchor reads, rather than member-sync setup.
    pub board_anchor_records_received: u64,
    /// Received by member-sync setup.
    pub board_sync_records_received: u64,
    /// Member-sync setup encounters with an occupied exact room/peer exchange owner.
    pub board_sync_owner_waits: u64,
    /// Offered record frames for which the peer returned a complete acceptance or refusal.
    pub board_records_offered: u64,
    /// Board offers that failed or were cancelled before completion.
    pub board_offer_failures: u64,
    /// The sessions running on the port now, by token: which end opened each, the step it is at,
    /// since when, and when it started (V210-110). A session that never ends was otherwise only a counter that did
    /// not move; with this, `vox status` says which session is stuck, and at which step.
    pub running: BTreeMap<u64, (bool, SyncStep, std::time::Instant, std::time::Instant)>,
}

impl PortCounters {
    /// The rounds with this peer, in either direction, that ended without error: completed, or
    /// answered short of all that was asked (`partial`).
    fn answered(&self) -> u64 {
        self.completed.saturating_add(self.partial)
    }

    /// A round with this peer failed, for `why`: it stands until a later round with the peer
    /// ends without error.
    pub(crate) fn note_failure(&mut self, why: String) {
        self.last_failure = Some(why);
        self.last_failure_at = self.answered();
    }

    /// A round this node asked of the peer ended without error: a port round of the old flows,
    /// or an exchange of a connection's loop (its Range answered, or its Have taken). `brought`:
    /// it saved history this node did not hold before; one that did not is `empty`.
    pub(crate) fn note_fetched(&mut self, reason: RoundReason, brought: bool) {
        self.completed += 1;
        self.consecutive_failures = 0;
        self.failing_since = None;
        self.reasons.count(reason);
        self.fetched_completed += 1;
        if !brought {
            self.empty += 1;
            self.fetched_empty += 1;
        }
    }

    /// `last_failure` is still the peer's latest outcome: no round with the peer has ended
    /// without error since it (`vox status --json` `last_failure_stands`). `vox status` names the
    /// failure only while it stands, so a peer that answers again does not carry an old reason.
    #[must_use]
    pub fn last_failure_stands(&self) -> bool {
        self.last_failure.is_some() && self.answered() <= self.last_failure_at
    }
}

/// The step a sync session is at (V210-110).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncStep {
    /// Reading the peer's board for who has joined, and offering it what this node's holds (an
    /// outbound session's first step).
    Setup,
    /// Opening the sync stream (outbound).
    Opening,
    /// Exchanging entries (either direction).
    Exchanging,
}

impl SyncStep {
    /// The name `vox status --json` prints.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Setup => "setup",
            Self::Opening => "opening",
            Self::Exchanging => "exchanging",
        }
    }
}

/// One running session's place in the book: it moves the session's step, and its drop removes
/// the session, however the session ends (it is held by the port's attempt, V210-110).
pub struct Running {
    book: SharedSyncBook,
    room: Digest32,
    peer: Digest32,
    token: u64,
}

impl Running {
    /// List a session as running on `(room, peer)` from now, at `step`.
    #[must_use]
    pub fn start(
        book: &SharedSyncBook,
        room: Digest32,
        peer: Digest32,
        token: u64,
        outbound: bool,
        step: SyncStep,
    ) -> Self {
        SyncBook::with(book, room, peer, |c| {
            let now = std::time::Instant::now();
            c.running.insert(token, (outbound, step, now, now));
        });
        Self {
            book: Arc::clone(book),
            room,
            peer,
            token,
        }
    }

    /// A handle that moves this session's step and never removes it, for the session's task.
    #[must_use]
    pub fn stepper(&self) -> Stepper {
        Stepper {
            book: Arc::clone(&self.book),
            room: self.room,
            peer: self.peer,
            token: self.token,
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let token = self.token;
        SyncBook::with_existing(&self.book, self.room, self.peer, |c| {
            c.running.remove(&token);
        });
    }
}

impl std::fmt::Debug for Running {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Running")
            .field("token", &self.token)
            .finish_non_exhaustive()
    }
}

/// Moves a running session's step (see [`Running::stepper`]). A session already gone stays gone.
pub struct Stepper {
    book: SharedSyncBook,
    room: Digest32,
    peer: Digest32,
    token: u64,
}

impl Stepper {
    /// The session is at `step` from now.
    pub fn step(&self, step: SyncStep) {
        let token = self.token;
        SyncBook::with_existing(&self.book, self.room, self.peer, |c| {
            if let Some(r) = c.running.get_mut(&token) {
                *r = (r.0, step, std::time::Instant::now(), r.3);
            }
        });
    }
}

/// Why a publish round started (V210-68): one round per `(room, board)`, counted by what asked
/// for it, so a count of rounds can be accounted for in full.
///
/// A publish asked for while a round to the same board is in flight runs once that round ends,
/// and is counted under **what asked for it**, not as a cause of its own: "it was asked for during
/// another round" says when it ran, not why, and a round counted that way could not be accounted
/// for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PublishCause {
    /// The scheduled renewal of the room's own records.
    Renewal,
    /// An anchor connected (or came back): it holds none of this node's records yet.
    AnchorReturned,
    /// A board passed on news of a record, which this node's anchors are given too.
    BoardNews,
    /// This node learned its public addresses, which its records must name.
    Addresses,
    /// A board refused one of this node's **own** records as stale, so the node republishes its
    /// records to that board (`NetEvent::RepublishTo`).
    AskedAgain,
    /// A round that failed, retried.
    Retry,
    /// A sync that brought governance, which changes the records.
    Governance,
    /// A join, on either side.
    Join,
    /// The room was created, opened, reopened or served.
    Opened,
}

impl PublishCause {
    /// Every cause, in the order `vox status --json` lists them.
    pub const ALL: [PublishCause; 9] = [
        Self::Renewal,
        Self::AnchorReturned,
        Self::BoardNews,
        Self::Addresses,
        Self::AskedAgain,
        Self::Retry,
        Self::Governance,
        Self::Join,
        Self::Opened,
    ];

    /// The name `vox status --json` uses.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Renewal => "renewal",
            Self::AnchorReturned => "anchor_returned",
            Self::BoardNews => "board_news",
            Self::Addresses => "addresses",
            Self::AskedAgain => "asked_again",
            Self::Retry => "retry",
            Self::Governance => "governance",
            Self::Join => "join",
            Self::Opened => "opened",
        }
    }
}

/// Every `(room, peer)`'s counters.
#[derive(Debug, Default)]
pub struct SyncBook {
    ports: BTreeMap<(Digest32, Digest32), PortCounters>,
    /// How many reachability ladders this node has run to each peer (`NodeNet::reach`): one per
    /// dial that found no connection to reuse and no other reach to the same peer under way to
    /// wait on (V210-53, #232). What no person can see directly — two dials where one would do.
    ladders: BTreeMap<Digest32, u64>,
    /// Publish rounds this node started (one per `(room, board)` round that went out): what no
    /// person can see directly, and what a storm of rounds looks like (#179).
    publish_rounds: u64,
    /// The same rounds by what asked for each (V210-68).
    publish_by_cause: BTreeMap<PublishCause, u64>,
    /// Asks for a publish folded into one already waiting on a round in flight, by what asked:
    /// they went out in that round and are counted under its cause, so without these a round
    /// could be accounted for and an ask could not.
    publish_merged: BTreeMap<PublishCause, u64>,
    /// Scheduled renewals of a room's own records (V210-68): one per room per half of the
    /// records' lifetime, whatever the traffic and however many boards the round then reaches.
    renewals: u64,
    /// Records by others that taught this node's board something and were passed on
    /// (`NetEvent::BoardGrew`, #179): a member's routine refresh is not one.
    board_news: u64,
    /// The prekey ring as the running node last maintained it (V210-77), or `None` while it
    /// holds no ring.
    prekeys: Option<PrekeyCounts>,
    /// Each open room's stored entries set aside when it opened (V210-74), as `author#seq: why`.
    set_aside: BTreeMap<Digest32, crate::node::channel::SetAside>,
    /// The node's connections, read when a status is asked for, so each peer's row can say which
    /// connection this node holds for it (V29-15, #50): two ends that name different ones are
    /// using connections the other has retired. Weak: the book outlives no network.
    connections: Option<std::sync::Weak<crate::node::net::ConnectionManager>>,
}

/// What the prekey ring holds, and what keeping it up has done since the node started.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PrekeyCounts {
    /// One-time prekeys left to offer.
    pub one_time: usize,
    /// Consumed one-time prekeys still retained for a concurrent duplicate use.
    pub consumed: usize,
    /// The id of the signed prekey offered now.
    pub signed_prekey: u64,
    /// Signed-prekey rotations the running node made.
    pub rotated: u64,
    /// One-time prekeys the running node added.
    pub refilled: u64,
    /// Sessions the running node set up with its previous signed prekey: started just before a
    /// rotation, completed after it.
    pub previous_used: u64,
    /// Unused one-time prekeys the running node retired, a cadence old (ADR-030 P-1).
    pub retired: u64,
    /// Retired one-time prekeys held, unadvertised, in their one-hour grace.
    pub retired_held: usize,
    /// Sessions the running node set up with a retired one-time prekey in its grace: a delivery in
    /// flight when the prekey was retired.
    pub retired_used: u64,
    /// The root-signed creation time (ms) of the oldest one-time prekey it offers, or `None`.
    pub oldest_one_time: Option<u64>,
}

/// What [`SyncBook::note_prekeys`] records about the ring, read from it after its maintenance.
#[derive(Debug, Clone, Copy, Default)]
pub struct PrekeyNote {
    /// One-time prekeys left to offer.
    pub one_time: usize,
    /// Consumed one-time prekeys retained.
    pub consumed: usize,
    /// The signed prekey offered now.
    pub signed_prekey: u64,
    /// This maintenance rotated the signed prekey.
    pub rotated: bool,
    /// One-time prekeys this maintenance added.
    pub added: usize,
    /// Sessions set up with the previous signed prekey.
    pub previous_used: u64,
    /// One-time prekeys this maintenance retired.
    pub retired: usize,
    /// Retired one-time prekeys in their grace.
    pub retired_held: usize,
    /// Sessions set up with a retired one-time prekey in its grace.
    pub retired_used: u64,
    /// The oldest offered one-time prekey's creation time.
    pub oldest_one_time: Option<u64>,
}

/// The book as the actor and the handles share it.
pub type SharedSyncBook = Arc<Mutex<SyncBook>>;

impl SyncBook {
    /// Node-wide dial attempts and this room's exchange counters, without opening a port.
    #[must_use]
    pub fn peer_activity(&self, room: Digest32, peer: Digest32) -> (u64, Option<&PortCounters>) {
        (
            self.ladders.get(&peer).copied().unwrap_or_default(),
            self.ports.get(&(room, peer)),
        )
    }

    pub(crate) fn daemon_answered(book: &SharedSyncBook, room: Digest32, peer: Digest32) -> bool {
        book.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .ports
            .get(&(room, peer))
            .and_then(|port| port.last_failure.as_deref())
            .is_some_and(|why| why.contains("the daemon answered at"))
    }

    /// An authenticated connection supersedes an earlier node-unavailable dial.
    pub(crate) fn note_connected(book: &SharedSyncBook, peer: Digest32) {
        let mut book = book.lock().unwrap_or_else(PoisonError::into_inner);
        for ((_, member), counts) in &mut book.ports {
            if *member == peer
                && counts
                    .last_failure
                    .as_deref()
                    .is_some_and(|why| why.contains("the daemon answered at"))
            {
                counts.last_failure = None;
            }
        }
    }

    /// Read, at each status request, which connection `manager` holds for each peer.
    pub fn read_connections_from(
        &mut self,
        manager: &std::sync::Arc<crate::node::net::ConnectionManager>,
    ) {
        self.connections = Some(std::sync::Arc::downgrade(manager));
    }

    /// Peers this node has failed to reach for 30 seconds (two or more failed reaches in a
    /// row, `NetEvent::ReachFailed`), in the person's status report. Nothing is retried on a
    /// timer for sync: the room syncs with the peer again over the next connection to it, and
    /// a round that ends without error clears this condition at once.
    pub fn failing_peers(book: &SharedSyncBook) -> Vec<Unhealthy> {
        let b = book.lock().unwrap_or_else(PoisonError::into_inner);
        b.ports
            .iter()
            .filter_map(|((room, peer), c)| {
                if c.consecutive_failures < 2 || c.failing_since?.elapsed().as_secs() < 30 {
                    return None;
                }
                Some(Unhealthy {
                    key: format!("sync-failing:{}:{}", b32_encode(room), b32_encode(peer)),
                    message: format!(
                        "room {}: peer {} sync failing: {}; it syncs again over the next connection to it",
                        short(room),
                        short(peer),
                        c.last_failure
                            .as_deref()
                            .unwrap_or("the peer did not answer")
                    ),
                })
            })
            .collect()
    }

    /// A new shared, empty book.
    #[must_use]
    pub fn shared() -> SharedSyncBook {
        Arc::new(Mutex::new(Self::default()))
    }

    /// Update one port's counters.
    pub fn with(
        book: &SharedSyncBook,
        room: Digest32,
        peer: Digest32,
        f: impl FnOnce(&mut PortCounters),
    ) {
        let mut b = book.lock().unwrap_or_else(PoisonError::into_inner);
        f(b.ports.entry((room, peer)).or_default());
    }

    /// A late step or cleanup must not recreate counters after the node left.
    pub(crate) fn with_existing(
        book: &SharedSyncBook,
        room: Digest32,
        peer: Digest32,
        f: impl FnOnce(&mut PortCounters),
    ) {
        let mut b = book.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(counters) = b.ports.get_mut(&(room, peer)) {
            f(counters);
        }
    }

    /// Forget every count kept for `room`: this node left it (V210-164).
    pub fn forget_room(book: &SharedSyncBook, room: &Digest32) {
        let mut b = book.lock().unwrap_or_else(PoisonError::into_inner);
        b.ports.retain(|(r, _), _| r != room);
        b.set_aside.remove(room);
    }

    /// Count one scheduled renewal of a room's own records (V210-68).
    pub fn note_renewal(book: &SharedSyncBook) {
        book.lock().unwrap_or_else(PoisonError::into_inner).renewals += 1;
    }

    /// Count one publish round started, and what asked for it.
    pub fn note_publish_round(book: &SharedSyncBook, cause: PublishCause) {
        let mut b = book.lock().unwrap_or_else(PoisonError::into_inner);
        b.publish_rounds += 1;
        *b.publish_by_cause.entry(cause).or_default() += 1;
    }

    /// Count one ask for a publish folded into a round already waiting to run (see
    /// `publish_merged`).
    pub fn note_publish_merged(book: &SharedSyncBook, cause: PublishCause) {
        let mut b = book.lock().unwrap_or_else(PoisonError::into_inner);
        *b.publish_merged.entry(cause).or_default() += 1;
    }

    /// What `room` set aside when it opened (V210-74); nothing, and the room is not listed.
    pub fn note_set_aside(
        book: &SharedSyncBook,
        room: Digest32,
        entries: &crate::node::channel::SetAside,
    ) {
        let mut b = book.lock().unwrap_or_else(PoisonError::into_inner);
        if entries.is_empty() {
            b.set_aside.remove(&room);
        } else {
            b.set_aside.insert(room, entries.clone());
        }
    }

    /// Count one record of news on this node's board, passed on.
    pub fn note_board_news(book: &SharedSyncBook) {
        book.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .board_news += 1;
    }

    /// Record the ring as it stands after a maintenance that `rotated` and added `added`, and
    /// how many sessions it has set up with its previous signed prekey.
    pub fn note_prekeys(book: &SharedSyncBook, n: PrekeyNote) {
        let mut b = book.lock().unwrap_or_else(PoisonError::into_inner);
        let c = b.prekeys.get_or_insert_with(PrekeyCounts::default);
        c.one_time = n.one_time;
        c.consumed = n.consumed;
        c.signed_prekey = n.signed_prekey;
        c.rotated += u64::from(n.rotated);
        c.refilled += u64::try_from(n.added).unwrap_or(u64::MAX);
        c.previous_used = n.previous_used;
        c.retired += u64::try_from(n.retired).unwrap_or(u64::MAX);
        c.retired_held = n.retired_held;
        c.retired_used = n.retired_used;
        c.oldest_one_time = n.oldest_one_time;
    }

    /// Count one reachability ladder run to `peer`.
    pub fn note_ladder(book: &SharedSyncBook, peer: Digest32) {
        let mut b = book.lock().unwrap_or_else(PoisonError::into_inner);
        *b.ladders.entry(peer).or_default() += 1;
    }

    /// The counters as `vox status --json` carries them: its `"sync"`, `"reach"`,
    /// `"equivocations"`, `"publish"`, `"prekeys"` and `"set_aside"` members, without the enclosing braces, for [`serve`] to add beside
    /// [`StatusReport::to_json`]'s. `equivocations` is each `(room, author, position)` the node
    /// holds back (V210-63). `me` is the node whose tunnels and counts are said, and
    /// `stuck_after` that node's stuck-tunnel setting (ADR-026 P-1).
    #[must_use]
    pub fn sections_json(
        book: &SharedSyncBook,
        equivocations: &[(Digest32, Digest32, u64)],
        me: &Digest32,
        stuck_after: std::time::Duration,
    ) -> String {
        // Read before the book is held: the manager takes a lock of its own.
        let manager = book
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .connections
            .as_ref()
            .and_then(std::sync::Weak::upgrade);
        let held: BTreeMap<Digest32, (String, crate::node::net::PathClass)> = manager
            .as_ref()
            .map(|m| {
                m.held_connections()
                    .into_iter()
                    .map(|(peer, tag, path)| (peer, (tag, path)))
                    .collect()
            })
            .unwrap_or_default();
        let mut retired: BTreeMap<Digest32, Vec<String>> = BTreeMap::new();
        for (peer, tag) in manager.map(|m| m.retired_connections()).unwrap_or_default() {
            retired.entry(peer).or_default().push(q(&tag));
        }
        let b = book.lock().unwrap_or_else(PoisonError::into_inner);
        let mut s = String::from("\"sync\":[");
        for (i, ((room, peer), c)) in b.ports.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            let _ = write!(
                s,
                "{{\"room\":\"{}\",\"peer\":\"{}\",\"busy_refused\":{},\
                 \"completed\":{},\"reasons\":{},\"empty\":{},\"fetched_completed\":{},\"fetched_empty\":{},\
                 \"served_completed\":{},\"served_empty\":{},\"history_fetched\":{},\"history_served\":{},\
                 \"history_declined\":{},\
                 \"partial\":{},\"failed\":{},\"last_failure\":{},\"last_failure_stands\":{},\
                 \"board_records_received\":{},\"board_anchor_records_received\":{},\
                 \"board_sync_records_received\":{},\"board_sync_owner_waits\":{},\
                 \"board_records_offered\":{},\"board_offer_failures\":{},\
                 \"running\":[{}]}}",
                b32_encode(room),
                b32_encode(peer),
                c.busy_refused,
                c.completed,
                c.reasons.json(),
                c.empty,
                c.fetched_completed,
                c.fetched_empty,
                c.served_completed,
                c.served_empty,
                c.history_fetched,
                c.history_served,
                c.history_declined,
                c.partial,
                c.failed,
                c.last_failure
                    .as_deref()
                    .map_or_else(|| "null".to_owned(), q),
                c.last_failure_stands(),
                c.board_records_received,
                c.board_anchor_records_received,
                c.board_sync_records_received,
                c.board_sync_owner_waits,
                c.board_records_offered,
                c.board_offer_failures,
                c.running
                    .values()
                    .map(|(outbound, step, since, started)| format!(
                        "{{\"dir\":\"{}\",\"step\":\"{}\",\"for_ms\":{},\"age_ms\":{}}}",
                        if *outbound { "out" } else { "in" },
                        step.name(),
                        since.elapsed().as_millis(),
                        started.elapsed().as_millis()
                    ))
                    .collect::<Vec<_>>()
                    .join(","),
            );
        }
        s.push_str("],\"reach\":[");
        // Ladders from this book; circuits counted where every outbound circuit is asked for
        // (`circuitstream::connect_through`). Every peer either names, in one row.
        // Dial-backs (V030-22) counted where each is asked for, in the ladder.
        let circuits = crate::node::circuitstream::outbound_circuits(me);
        let dial_backs = crate::node::coordstream::dial_backs(me);
        let peers: std::collections::BTreeSet<&Digest32> = b
            .ladders
            .keys()
            .chain(circuits.keys())
            .chain(dial_backs.keys())
            .chain(held.keys())
            .chain(retired.keys())
            .collect();
        for (i, peer) in peers.into_iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            let (asked, answered) = dial_backs.get(peer).copied().unwrap_or((0, 0));
            // The connection held for the peer, by the tag both ends' notes use, and its path.
            let (connection, path) = held.get(peer).map_or_else(
                || ("null".to_owned(), "null".to_owned()),
                |(tag, path)| {
                    let path = match path {
                        crate::node::net::PathClass::Direct => "direct",
                        crate::node::net::PathClass::Relayed => "relayed",
                        crate::node::net::PathClass::Severed => "severed",
                    };
                    (q(tag), q(path))
                },
            );
            // And the ones displaced but still open, read until their grace ends (#335).
            let retired = retired.get(peer).map(|t| t.join(",")).unwrap_or_default();
            let _ = write!(
                s,
                "{{\"peer\":\"{}\",\"ladders\":{},\"circuits\":{},\"dial_backs\":{asked},\
                 \"dial_backs_answered\":{answered},\"connection\":{connection},\"path\":{path},\
                 \"retired\":[{retired}]}}",
                b32_encode(peer),
                b.ladders.get(peer).copied().unwrap_or(0),
                circuits.get(peer).copied().unwrap_or(0)
            );
        }
        // **Who this node holds back for equivocating, and where** (V210-63): each an author seen
        // signing two different messages at one position in a room. For agents, as full ids; a
        // person reads it in `vox room read`.
        s.push_str("],\"equivocations\":[");
        for (i, (room, author, position)) in equivocations.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            let _ = write!(
                s,
                "{{\"room\":\"{}\",\"author\":\"{}\",\"position\":{position}}}",
                b32_encode(room),
                b32_encode(author),
            );
        }
        let _ = write!(
            s,
            "],\"publish\":{{\"rounds\":{},\"by_cause\":{{",
            b.publish_rounds
        );
        for (i, cause) in PublishCause::ALL.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            let n = b.publish_by_cause.get(cause).copied().unwrap_or(0);
            let _ = write!(s, "\"{}\":{n}", cause.name());
        }
        s.push_str("},\"merged\":{");
        for (i, cause) in PublishCause::ALL.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            let n = b.publish_merged.get(cause).copied().unwrap_or(0);
            let _ = write!(s, "\"{}\":{n}", cause.name());
        }
        let _ = write!(
            s,
            "}},\"renewals\":{},\"board_news\":{}}},\"prekeys\":",
            b.renewals, b.board_news
        );
        match b.prekeys {
            Some(p) => {
                let _ = write!(
                    s,
                    "{{\"one_time\":{},\"consumed\":{},\"signed_prekey\":{},\"rotated\":{},\
                     \"refilled\":{},\"previous_used\":{},\"retired\":{},\"retired_held\":{},\
                     \"retired_used\":{},\"oldest_one_time\":{}}}",
                    p.one_time,
                    p.consumed,
                    p.signed_prekey,
                    p.rotated,
                    p.refilled,
                    p.previous_used,
                    p.retired,
                    p.retired_held,
                    p.retired_used,
                    p.oldest_one_time
                        .map_or_else(|| "null".to_owned(), |t| t.to_string())
                );
            }
            None => s.push_str("null"),
        }
        s.push_str(",\"set_aside\":[");
        for (i, (room, entries)) in b.set_aside.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            let list: Vec<String> = entries.entries().iter().map(|e| q(e)).collect();
            let _ = write!(
                s,
                "{{\"room\":\"{}\",\"entries\":[{}],\"omitted\":{}}}",
                b32_encode(room),
                list.join(","),
                entries.omitted()
            );
        }
        // **Every live tunnel** (V210-81): the member, the service, which way it was opened, and
        // when it was opened and last moved a byte (unix milliseconds), so a stale one is visible.
        s.push_str("],\"tunnels\":[");
        // Only this node's tunnels: a process may host several (ADR-026 P-1).
        for (i, t) in crate::transport::quic::live_tunnels(me).iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            let _ = write!(
                s,
                "{{\"id\":{},\"peer\":\"{}\",\"service\":{},\"direction\":\"{}\",\
                 \"opened_ms\":{},\"last_moved_ms\":{}}}",
                t.id,
                b32_encode(&t.peer),
                q(&t.service),
                if t.outbound { "out" } else { "in" },
                t.opened,
                t.last_moved
            );
        }
        // **Tunnels that ended for a reason a person should see** (V030-11): closed here, closed
        // at the other end, or closed as stuck, with why; and how long a stuck tunnel is given.
        s.push_str("],\"closed_tunnels\":[");
        for (i, t) in crate::transport::quic::closed_tunnels(me)
            .iter()
            .enumerate()
        {
            if i > 0 {
                s.push(',');
            }
            let _ = write!(
                s,
                "{{\"id\":{},\"peer\":\"{}\",\"service\":{},\"direction\":\"{}\",\
                 \"opened_ms\":{},\"closed_ms\":{},\"why\":{}}}",
                t.id,
                b32_encode(&t.peer),
                q(&t.service),
                if t.outbound { "out" } else { "in" },
                t.opened,
                t.closed,
                q(&t.why)
            );
        }
        let _ = write!(s, "],\"tunnel_stuck_after\":{}", stuck_after.as_secs());
        s
    }
}

// ---- IPC -------------------------------------------------------------------
// Additive to protocol 6, away from the sequential tags as the other late ones are.

const T_STATUS: u64 = 2301;
const T_STATUS_REPORT: u64 = 2302;
const T_TUNNEL_CLOSE: u64 = 2303;
const T_TUNNEL_CLOSED: u64 = 2304;

/// What `vox tunnel close` says it closed (V030-11): each tunnel as `vox status` lists it.
#[must_use]
pub fn closed_said(closed: &[crate::transport::quic::LiveTunnel]) -> String {
    closed
        .iter()
        .map(|t| {
            format!(
                "tunnel {} {} {} for {}",
                t.id,
                if t.outbound { "to" } else { "from" },
                b32_encode(&t.peer).chars().take(12).collect::<String>(),
                t.service
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Whether `body` is a tunnel-close request (V030-11), and if so what it names.
#[must_use]
pub fn close_request(body: &[u8]) -> Option<crate::transport::quic::TunnelSelector> {
    let mut d = Decoder::new(body);
    if !matches!((d.array(), d.uint()), (Ok(4), Ok(T_TUNNEL_CLOSE))) {
        return None;
    }
    let mut field = || d.text().ok().filter(|t| !t.is_empty()).map(str::to_owned);
    let (id, member, service) = (field(), field(), field());
    Some(crate::transport::quic::TunnelSelector {
        id: id.and_then(|i| i.parse().ok()),
        member,
        service,
    })
}

/// Close what `which` names, here in the node, and answer with what was closed.
///
/// # Errors
/// If the reply cannot be written.
pub async fn serve_close(
    stream: &mut UnixStream,
    owner: &Digest32,
    which: &crate::transport::quic::TunnelSelector,
) -> Result<()> {
    // Nothing closed and a reason: the selector named more than one member.
    let (n, said) = match crate::transport::quic::close_tunnels(
        owner,
        which,
        "closed by a person on this side",
    ) {
        Ok(closed) => (closed.len() as u64, closed_said(&closed)),
        Err(refused) => (0, refused),
    };
    let mut e = Encoder::new();
    e.array(3).uint(T_TUNNEL_CLOSED).uint(n).text(&said);
    write_frame(stream, &e.finish()).await
}

/// Ask the node `client` acts as, on the daemon's account socket (ADR-026 C-2), to close the
/// tunnels `which` names: how many it closed, and each as `vox status` lists it — or none, and
/// why not, when `which` named more than one member. The TUI and `vox tunnel close` use it.
///
/// # Errors
/// If the node cannot be reached or answers something else.
pub async fn request_close_on(
    client: &mut crate::node::ipc::IpcClient,
    which: &crate::transport::quic::TunnelSelector,
) -> Result<(u64, String)> {
    let body = client.exchange(&close_body(which)).await?;
    close_reply(&body)
}

fn close_body(which: &crate::transport::quic::TunnelSelector) -> Vec<u8> {
    let mut e = Encoder::new();
    e.array(4)
        .uint(T_TUNNEL_CLOSE)
        .text(&which.id.map(|i| i.to_string()).unwrap_or_default())
        .text(which.member.as_deref().unwrap_or_default())
        .text(which.service.as_deref().unwrap_or_default());
    e.finish()
}

fn close_reply(body: &[u8]) -> Result<(u64, String)> {
    let mut d = Decoder::new(body);
    if let (Ok(3), Ok(T_TUNNEL_CLOSED)) = (d.array(), d.uint()) {
        let n = d
            .uint()
            .map_err(|_| Error::MalformedIpc("ipc tunnel-close reply"))?;
        let said = d
            .text()
            .map_err(|_| Error::MalformedIpc("ipc tunnel-close reply"))?;
        return Ok((n, said.to_owned()));
    }
    Err(Error::MalformedIpc("ipc tunnel-close reply"))
}

/// Whether `body` is a status request.
#[must_use]
pub fn is_request(body: &[u8]) -> bool {
    let mut d = Decoder::new(body);
    matches!((d.array(), d.uint()), (Ok(1), Ok(T_STATUS)))
}

/// Answer a status request on the control socket.
///
/// # Errors
/// If the reply cannot be written.
pub async fn serve(stream: &mut UnixStream, handle: &NodeHandle) -> Result<()> {
    let body = match handle.status().await {
        Ok(report) => {
            // ADR-025 S0b's counters join the report as its `sync` and `reach` members, and the
            // rooms' equivocations as `equivocations` (V210-63).
            let equivocations: Vec<(Digest32, Digest32, u64)> = handle
                .view()
                .open_channels
                .iter()
                .flat_map(|d| {
                    d.equivocations
                        .iter()
                        .map(move |(author, seq)| (d.channel_id, *author, *seq))
                })
                .collect();
            let mut json = report.to_json();
            json.pop();
            json.push(',');
            let me = report.identity.unwrap_or_default();
            json.push_str(&SyncBook::sections_json(
                handle.sync_book(),
                &equivocations,
                &me,
                report.tunnel_stuck_after,
            ));
            json.push('}');
            let mut e = Encoder::new();
            e.array(2).uint(T_STATUS_REPORT).text(&json);
            e.finish()
        }
        Err(e) => Frame::Error {
            reason: e.to_string(),
        }
        .to_bytes(),
    };
    // **Never over the frame limit** (ADR-034 FR-2): said instead, as the snapshot says it.
    let body = if body.len() > crate::node::ipc::frame_limit() {
        Frame::Error {
            reason: format!(
                "this node's status takes {} bytes, more than one control frame carries ({})",
                body.len(),
                crate::node::ipc::frame_limit()
            ),
        }
        .to_bytes()
    } else {
        body
    };
    write_frame(stream, &body).await
}

/// Ask the node `at` names for its status, as JSON.
///
/// **Bounded by [`ANSWER_WITHIN`](crate::node::ipc::ANSWER_WITHIN)** (V210-83): a suspended node's
/// socket still accepts, and `vox status` against one waited for ever.
///
/// # Errors
/// If the node cannot be reached, does not answer in time, or answers something else.
pub async fn request(at: &crate::node::ipc::NodeSocket) -> Result<String> {
    let deadline = tokio::time::Instant::now() + crate::node::ipc::ANSWER_WITHIN;
    let report = tokio::time::timeout_at(deadline, ask(at))
        .await
        .map_err(|_| crate::node::ipc::silent())??;
    let mut value: serde_json::Value =
        serde_json::from_str(&report).map_err(|_| Error::MalformedIpc("ipc status JSON"))?;
    // Retain the selected node's dial scope as diagnostics; the primary list is
    // this daemon's complete manual and saved-room inventory (ADR-032 AN-12).
    value["node_anchors"] = value["anchors"].take();
    let anchors = tokio::time::timeout_at(deadline, request_anchors(at))
        .await
        .unwrap_or_else(|_| Err(anchor_inventory_timeout()));
    set_anchor_inventory(&mut value, anchors);
    Ok(value.to_string())
}

/// Add machine inventory or its actual refusal without discarding a node's status.
pub fn set_anchor_inventory(
    report: &mut serde_json::Value,
    anchors: Result<Vec<crate::node::daemonipc::AnchorInfo>>,
) {
    match anchors {
        Ok(anchors) => {
            report["anchors"] =
                serde_json::Value::Array(anchors.iter().map(|a| a.to_json()).collect());
        }
        Err(error) => {
            report["anchors"] = serde_json::Value::Null;
            report["anchor_inventory_error"] = error.to_string().into();
        }
    }
}

fn anchor_inventory_timeout() -> Error {
    Error::Path {
        op: "read machine anchors",
        detail: "the daemon's anchor inventory did not answer in time".to_owned(),
    }
}

/// Read the daemon's anchor inventory without selecting or unlocking a node.
///
/// # Errors
/// The daemon refuses the inventory, cannot answer within the ordinary IPC deadline, or
/// sends a malformed answer. A failed read is never an empty inventory.
pub async fn request_anchors(
    at: &crate::node::ipc::NodeSocket,
) -> Result<Vec<crate::node::daemonipc::AnchorInfo>> {
    use crate::node::daemonipc::{DaemonClient, DaemonFrame, DaemonRequest};
    tokio::time::timeout(crate::node::ipc::ANSWER_WITHIN, async {
        let mut daemon = DaemonClient::open_noting(&at.path, at.waiting).await?;
        match daemon.request(DaemonRequest::Anchors).await? {
            DaemonFrame::Anchors(anchors) => Ok(anchors),
            DaemonFrame::Refused(why) => Err(Error::Path {
                op: "read machine anchors",
                detail: why.to_string(),
            }),
            DaemonFrame::AnchorFailed(why) => Err(Error::Path {
                op: "read machine anchors",
                detail: why,
            }),
            _ => Err(Error::MalformedIpc("ipc machine anchors")),
        }
    })
    .await
    .map_err(|_| anchor_inventory_timeout())?
}

async fn ask(at: &crate::node::ipc::NodeSocket) -> Result<String> {
    let mut e = Encoder::new();
    e.array(1).uint(T_STATUS);
    let body = exchange(at, e.finish()).await?;
    let mut d = Decoder::new(&body);
    if let (Ok(2), Ok(T_STATUS_REPORT)) = (d.array(), d.uint()) {
        return d
            .text()
            .map(str::to_owned)
            .map_err(|_| Error::MalformedIpc("ipc status reply"));
    }
    match Frame::from_bytes(&body)? {
        Frame::Error { reason } => Err(Error::Path {
            op: "vox status",
            detail: reason,
        }),
        _ => Err(Error::MalformedIpc("ipc status reply")),
    }
}

/// Greet the daemon as the node `at` names (ADR-026 C-2), send it `request`, and return its one
/// reply.
async fn exchange(at: &crate::node::ipc::NodeSocket, request: Vec<u8>) -> Result<Vec<u8>> {
    let (mut stream, _) = crate::node::ipc::open_as(at).await?;
    // A connection that ends is named as such, never as a malformed message (V210-101); and none
    // of this is an identity bundle, which `MalformedBundle` said.
    if let Err(e) = write_frame(&mut stream, &request).await {
        return Err(crate::node::ipc::named(&at.path, e).await);
    }
    let Some(body) = read_frame(&mut stream).await? else {
        return Err(crate::node::ipc::hung_up(&at.path).await);
    };
    Ok(body)
}

// ---- metrics endpoint ------------------------------------------------------

/// Bind the metrics endpoint, **loopback only**: the counters name every peer and room
/// this node talks to, which is exactly what a relay operator must not learn, so they
/// are not offered to the network. The same rule `vox forward` enforces.
///
/// # Errors
/// If `addr` is not a loopback address, or cannot be bound.
pub async fn bind_metrics(addr: SocketAddr) -> Result<tokio::net::TcpListener> {
    if !addr.ip().is_loopback() {
        return Err(Error::AppRefused(format!(
            "--metrics {addr}: the metrics endpoint binds loopback only (127.0.0.1 or ::1); \
             it names every peer and room this node talks to"
        )));
    }
    tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| Error::Path {
            op: "bind metrics endpoint",
            detail: format!("{addr}: {e}"),
        })
}

/// The most of a request's head [`read_request_head`] reads: far more than a scraper's request
/// line and headers, so a client cannot hold the reader on a head without end.
const REQUEST_HEAD_MAX: usize = 16 * 1024;

/// Read `sock` until the end of an HTTP request's head (`\r\n\r\n`), the peer's end of stream,
/// [`REQUEST_HEAD_MAX`] bytes, or `within`, whichever comes first (V210-126).
async fn read_request_head(sock: &mut tokio::net::TcpStream, within: std::time::Duration) {
    let deadline = tokio::time::Instant::now() + within;
    let mut head: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 2048];
    while head.len() < REQUEST_HEAD_MAX {
        match tokio::time::timeout_at(deadline, sock.read(&mut chunk)).await {
            Ok(Ok(n)) if n > 0 => {
                // Only the last three bytes of what came before can begin the terminator.
                let from = head.len().saturating_sub(3);
                head.extend_from_slice(&chunk[..n]);
                if head[from..].windows(4).any(|w| w == b"\r\n\r\n") {
                    return;
                }
            }
            _ => return,
        }
    }
}

/// How long [`drain_after_answer`] goes on discarding what a client still sends.
const DRAIN_AFTER_ANSWER: std::time::Duration = std::time::Duration::from_secs(2);

/// After the answer and its FIN: read and discard what the client still sends, until it closes
/// its end or `within` passes (V030-23). Closing with unread input makes the OS reset the
/// connection, and on macOS that reset can overtake the answer, so a client whose head was cut
/// off at [`REQUEST_HEAD_MAX`] or never ended lost a response it had already been sent.
async fn drain_after_answer(sock: &mut tokio::net::TcpStream, within: std::time::Duration) {
    let deadline = tokio::time::Instant::now() + within;
    let mut chunk = [0u8; 2048];
    while let Ok(Ok(n)) = tokio::time::timeout_at(deadline, sock.read(&mut chunk)).await {
        if n == 0 {
            return;
        }
    }
}

/// Serve Prometheus text for the one node `handle`, named `node`, on every connection to
/// `listener`, until it is dropped: a process that hosts one node and no daemon (`vox lan up`).
pub async fn serve_metrics(listener: tokio::net::TcpListener, node: String, handle: NodeHandle) {
    serve_metrics_for(listener, None, move || vec![(node.clone(), handle.clone())]).await;
}

/// Serve Prometheus text on every connection to `listener`, until it is dropped: the daemon's own
/// families from `daemon`, then those of every node `nodes` lists at the time of the scrape, each
/// sample labelled with its node's name. A node that does not answer is `vox_up 0` for that node.
pub async fn serve_metrics_for<F>(
    listener: tokio::net::TcpListener,
    daemon: Option<std::sync::Arc<DaemonMetrics>>,
    nodes: F,
) where
    F: Fn() -> Vec<(String, NodeHandle)> + Send + Sync + 'static,
{
    let nodes = std::sync::Arc::new(nodes);
    while let Ok((mut sock, _)) = listener.accept().await {
        let (daemon, nodes) = (daemon.clone(), std::sync::Arc::clone(&nodes));
        tokio::spawn(async move {
            // The request itself is not interpreted: every path answers the metrics. But it is
            // **read to its end** first, the blank line after its headers, within the same 2 s
            // (V210-126): one read took only the first segment of a request that arrived in
            // pieces, and closing with the rest unread made the OS reset the connection, so the
            // scraper lost the answer (`Connection reset by peer`).
            read_request_head(&mut sock, std::time::Duration::from_secs(2)).await;
            let mut out = Families::default();
            if let Some(d) = &daemon {
                d.to_prometheus_rows(&mut out);
            }
            for (name, handle) in nodes() {
                match handle.status().await {
                    Ok(r) => r.to_prometheus_rows(&name, &mut out),
                    Err(_) => {
                        out.family("vox_up", "1 while the node answers.", Kind::Gauge);
                        out.sample("vox_up", &node_label(&name), "", 0);
                    }
                }
            }
            let body = out.render();
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(head.as_bytes()).await;
            let _ = sock.write_all(body.as_bytes()).await;
            // Half-closed, so the answer is followed by a FIN, then drained, so whatever of the
            // request was never read cannot turn the close into a reset (V030-23).
            let _ = sock.shutdown().await;
            drain_after_answer(&mut sock, DRAIN_AFTER_ANSWER).await;
        });
    }
}

/// "for 3 min" / "for 2 h 5 min" / "for 12 s": how long since `since_ms` (unix milliseconds),
/// as a person says it; "since just now" under a second.
pub fn since_text(since_ms: u64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(since_ms);
    let secs = now.saturating_sub(since_ms) / 1000;
    match secs {
        0 => "since just now".to_owned(),
        1..=59 => format!("for {secs} s"),
        60..=3599 => format!("for {} min", secs / 60),
        _ => format!("for {} h {} min", secs / 3600, (secs % 3600) / 60),
    }
}
