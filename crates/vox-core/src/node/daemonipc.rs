//! IPC version 10: the daemon's side of the control socket (ADR-026 §4).
//!
//! One socket serves a data root's daemon and every node attached to it (C-1). A connection opens
//! with the daemon's [`DaemonFrame::Hello`], which names the daemon's version and its attached
//! nodes (C-4). The client's first frame is an [`Opening`]:
//!
//! - [`Opening::Use`] names the node this connection acts as, **once** (C-2). The daemon answers
//!   [`DaemonFrame::Using`] or [`DaemonFrame::Refused`]; after `Using`, the connection carries the
//!   node-level [`crate::node::ipc::Request`]s and [`crate::node::ipc::Frame`]s unchanged, against
//!   that node. A request in flight when the node detaches is answered
//!   [`crate::node::ipc::Frame::NodeDetached`] (L-3).
//! - [`Opening::Daemon`] is a [`DaemonRequest`], which needs no node: list, attach, detach, end an
//!   agent session, status, metrics, subscribe to [`DaemonEvent`]s, stop.
//!
//! **There is no lock and no unlock** (ADR-026 N-2): a node takes its passphrase once, when it
//! attaches, and runs in full until it detaches. A passphrase crosses the socket only in an attach
//! (C-6), in a zeroizing buffer at each end; one taken from an environment variable is resolved by
//! the client, never by the daemon.
//!
//! Tags are 4000 and up, apart from every node-level tag, as the other additive ranges are.

use zeroize::Zeroizing;

use crate::cbor::{Decoder, Encoder};
use crate::error::{Error, Result};
use crate::hash::Digest32;

// ---- names -------------------------------------------------------------------------------------

pub use crate::node::paths::NodeName;

// ---- tags --------------------------------------------------------------------------------------

// Daemon → client.
const T_DAEMON_HELLO: u64 = 4000;
const T_USING: u64 = 4001;
const T_REFUSED: u64 = 4002;
/// Shared with the node-level frames: [`crate::node::ipc::Frame::NodeDetached`].
pub(crate) const T_NODE_DETACHED: u64 = 4003;
const T_NODES: u64 = 4004;
const T_ATTACHED_INFO: u64 = 4005;
const T_DAEMON_OK: u64 = 4006;
const T_COMPUTER_STATUS: u64 = 4040;
const T_COMPUTER_FAILED: u64 = 4041;
const T_REQ_COMPUTER_STATUS: u64 = 4140;
const T_REQ_COMPUTER_BEGIN: u64 = 4141;
const T_REQ_COMPUTER_PREVIEW: u64 = 4142;
const T_REQ_COMPUTER_APPROVE: u64 = 4143;
const T_REQ_COMPUTER_CANCEL: u64 = 4144;
const T_REQ_COMPUTER_PERSONAL: u64 = 4145;
const T_REQ_COMPUTER_REMOVE: u64 = 4146;
const T_REQ_COMPUTER_BINDING: u64 = 4147;
const T_REQ_COMPUTER_NODE_STATUS: u64 = 4148;
const T_REQ_COMPUTER_PHONE: u64 = 4160;
const T_REQ_COMPUTER_PHONE_REMOVE: u64 = 4161;
const T_COMPUTER_NODE_STATUS: u64 = 4042;
const T_DAEMON_EVENT: u64 = 4007;
const T_METRICS: u64 = 4008;
const T_DAEMON_STATUS: u64 = 4009;
const T_SESSION_ENDED: u64 = 4010;
const T_SESSION_REGISTERED: u64 = 4011;
const T_ROOM_ASKS: u64 = 4012;
const T_ROOM_ANSWER: u64 = 4013;
const T_ANCHORS: u64 = 4014;
const T_ANCHOR_FAILED: u64 = 4015;
const T_ROOM_DECISION: u64 = 4018;
const T_REQ_ROOM_DECISION: u64 = 4148;
const T_REQ_ROOM_REPLACE: u64 = 4149;
const T_REQ_ROOM_ANSWER_BIND: u64 = 4150;
const T_REQ_ROOM_DECISION_EXPLICIT: u64 = 4151;
const T_REQ_ROOM_DECISION_CANCEL: u64 = 4152;
const T_ANCHORS_FOUND: u64 = 4017;
/// 4020–4029: the Session activity sink (ADR-029 §2, §3).
const T_SESSION_ANSWER: u64 = 4020;
const T_SESSION_ACTIVITY: u64 = 4021;

// Client → daemon: the opening frame.
const T_USE: u64 = 4100;
const T_USE_EXISTING: u64 = 4131;
const T_REQ_NODES: u64 = 4101;
const T_REQ_ATTACH: u64 = 4102;
const T_REQ_DETACH: u64 = 4103;
const T_REQ_SESSION_END: u64 = 4104;
const T_REQ_STATUS: u64 = 4105;
const T_REQ_METRICS: u64 = 4106;
const T_REQ_SUBSCRIBE: u64 = 4107;
const T_REQ_STOP: u64 = 4108;
const T_REQ_SESSION_REGISTER: u64 = 4109;
const T_REQ_SESSION_ROOM: u64 = 4110;
/// Additive native command: the ordinary SessionRoom tag and four-item shape stay unchanged.
const T_REQ_SESSION_ROOM_NATIVE: u64 = 4153;
const T_REQ_SESSION_END_NATIVE: u64 = 4154;
/// Maximum native command authority proof accepted before allocating its text.
pub const MAX_NATIVE_SESSION_PROOF_BYTES: usize = 32 * 1024;
const T_REQ_UNKEEP: u64 = 4111;
const T_REQ_ROOM_ASKS: u64 = 4112;
const T_REQ_ROOM_BIND: u64 = 4113;
const T_REQ_ROOM_DECLINE: u64 = 4114;
const T_REQ_DETACH_FOR_RENAME: u64 = 4115;
const T_REQ_RENAME_NODE: u64 = 4155;
const T_REQ_ANCHORS: u64 = 4116;
const T_REQ_ANCHOR_ADD: u64 = 4117;
const T_REQ_ANCHOR_REMOVE: u64 = 4118;
const T_REQ_ANCHOR_RESOLVE: u64 = 4119;
const T_REQ_ANCHOR_SEARCH: u64 = 4130;
/// 4120–4129: the Session activity sink (ADR-029 §2, §3).
const T_REQ_SESSION_ACTIVITY: u64 = 4120;
const T_REQ_SESSION_ASK: u64 = 4121;

// Events.
const T_EV_ATTACHED: u64 = 4200;
const T_EV_DETACHED: u64 = 4201;

// Refusals.
const T_REF_NOT_ATTACHED: u64 = 4300;
const T_REF_NO_SUCH_NODE: u64 = 4301;
const T_REF_WRONG_PASSPHRASE: u64 = 4302;
const T_REF_NO_IDENTITY: u64 = 4303;
const T_REF_BAD_NAME: u64 = 4304;
const T_REF_FAILED: u64 = 4305;
const T_REF_STOPPING: u64 = 4306;
const T_REF_NODE_IN_USE: u64 = 4307;
const T_REF_STILL_DETACHING: u64 = 4308;
const T_REF_REGISTRATION_RETRYABLE: u64 = 4309;
const T_REF_REGISTRATION_INVALID: u64 = 4310;

// Small enums.
const STATE_DETACHED: u64 = 0;
const STATE_ATTACHING: u64 = 1;
const STATE_ATTACHED: u64 = 2;
const STATE_DETACHING: u64 = 3;

const ATTACH_NO: u64 = 0;
const ATTACH_HOLD: u64 = 1;

const CAUSE_REQUESTED: u64 = 0;
const CAUSE_LAST_HOLDER: u64 = 1;
const CAUSE_DAEMON_STOPPING: u64 = 2;
const CAUSE_PANICKED: u64 = 3;
const CAUSE_STOPPED: u64 = 4;
const CAUSE_RENAME: u64 = 5;

// ---- types -------------------------------------------------------------------------------------

/// Where a node is in its life on the daemon (ADR-026 L-1). There is no locked state (N-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeState {
    /// On disk, not running.
    Detached,
    /// Being attached: its files are opening and its passphrase is being checked. A second attach
    /// waits for this one (L-2).
    Attaching,
    /// Running in full.
    Attached,
    /// Being detached: its tasks and connections are closing (L-3).
    Detaching,
}

/// The two states a person sees (ADR-031 CW-1). Mechanical transitions have no label yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeStatus {
    /// Its identity is open and its node is running.
    Ready,
    /// Its identity needs a passphrase before it can run.
    Locked,
}

impl NodeStatus {
    /// The same words in every client.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "Ready",
            Self::Locked => "Locked",
        }
    }
}

/// One node as the daemon reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeInfo {
    /// Its name.
    pub name: NodeName,
    /// Where it is in its life.
    pub state: NodeState,
    /// Ready or Locked; absent only while a start or stop is in flight.
    pub status: Option<NodeStatus>,
    /// Its identity's fingerprint, once known.
    pub fingerprint: Option<Digest32>,
    /// Attached implicitly, so it detaches when its last holder goes (L-3).
    pub implicit: bool,
    /// Recorded with `--keep`, so it is attached again when the daemon starts (L-4).
    pub keep: bool,
}

/// How a `Use` attaches a node that is not attached (ADR-026 L-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachMode {
    /// Never: a one-shot verb (`room`, `status`, `share`, `app`). The daemon refuses with
    /// [`Refusal::NotAttached`], which says how to attach it.
    No,
    /// Attach it implicitly if it is not attached, and hold it while this connection is open: a
    /// verb that holds a session (`serve`, `connect`, `up`, `forward`, `lan up`) or the TUI.
    Hold,
    /// Act only as this exact already-attached incarnation, optionally holding it.
    Existing {
        /// Opaque identifier returned by the original `Using`.
        attachment: Digest32,
        /// Hold the attachment until this connection closes.
        hold: bool,
    },
}

/// The opening `Use`: the node this connection acts as (ADR-026 C-2).
///
/// The client resolves the node itself (C-3), from its flag, the hello's attached nodes and the
/// nodes on disk, so `node` is always a name here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UseNode {
    /// The node.
    pub node: NodeName,
    /// Whether, and how, to attach it if it is not attached.
    pub attach: AttachMode,
    /// The identity passphrase, for an attach this `Use` may cause; `None` for a node that needs
    /// none, or for [`AttachMode::No`] and [`AttachMode::Existing`]. Resolved by the client (C-6).
    pub passphrase: Option<Zeroizing<String>>,
    /// Anchor specs (`--anchor`) the node is attached with, if this `Use` attaches it.
    pub anchors: Vec<String>,
}

/// Where a `--keep` node's passphrase comes from when the daemon starts (ADR-026 L-4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeepSource {
    /// It needs none.
    None,
    /// The first line of this file; the rest open rooms, as a piped `vox daemon`'s do.
    File(std::path::PathBuf),
    /// Stored by the daemon in the macOS login keychain under this account (ADR-028 K-10), when
    /// Vox.app asks it to keep the node it attaches with that passphrase (ADR-014 M-6). A client
    /// asks with any account; the daemon stores it under the node's own directory.
    Keychain(String),
}

/// A request to the daemon itself, with no `Use` (ADR-026 C-2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonRequest {
    /// The daemon's manual and saved-room anchor list, with provenance. Needs no node.
    Anchors,
    /// Explicit TTL-one LAN search; no room identity or persistent source.
    AnchorSearch,
    /// Resolve an anchor input without adding a machine or room source.
    AnchorResolve {
        /// Explicit fingerprint@address, or host:port for authenticated lookup.
        input: String,
    },
    /// Keep a manual fingerprint@address or look up an anchor at host:port.
    AnchorAdd {
        /// Fingerprint@address, or an address for bounded identity lookup.
        input: String,
    },
    /// Remove only the manual source for this fingerprint, preserving room sources.
    AnchorRemove {
        /// Anchor whose manual source is to be removed.
        fingerprint: Digest32,
    },
    /// Read this installation's computer trust and pending approval.
    ComputerStatus,
    /// Read one local or explicitly paired computer's node lifecycle without reconciliation.
    ComputerNodeStatus {
        /// None selects this computer; Some is an exact current paired computer identity.
        computer: Option<Digest32>,
        /// Full target node identity.
        target: Digest32,
    },
    /// Operator starts an expiring one-time invitation.
    ComputerBegin,
    /// Prove a pairing secret before offering the peer for approval.
    ComputerPreview {
        /// Secret-bearing one-time link; never logged.
        link: Zeroizing<String>,
    },
    /// Sign precisely the authenticated operation displayed by the app or terminal.
    ComputerApprove {
        /// Displayed immutable operation identity.
        operation: String,
    },
    /// Cancel the displayed, uncommitted invitation or operation.
    ComputerCancel {
        /// Displayed invitation or operation identity.
        operation: String,
    },
    /// Save the app's selected node after verifying its live local identity; empty clears it.
    ComputerPersonal {
        /// Local node name; resolved only through an attached actor.
        node: String,
    },
    /// Approve a phone, after the person was shown [`crate::node::computer::PHONE_POLICY`]: this
    /// computer's agent nodes, current and future, grant it read and drive (ADR-057 IO-17). Like
    /// every computer-trust request it is the login account's to make (ADR-035, ruling R23).
    ComputerPhone {
        /// The phone's full node fingerprint.
        phone: String,
        /// The name the agent nodes give it.
        name: String,
    },
    /// Remove Phone, after the person was shown [`crate::node::computer::PHONE_REMOVAL`]: the
    /// approval is withdrawn here and on every paired computer (ADR-057 IO-17); the login
    /// account's to make, like approving it.
    ComputerPhoneRemove {
        /// The phone's full node fingerprint.
        phone: String,
    },
    /// Operator confirms removal of this exact computer at the displayed policy frontier.
    ComputerRemove {
        /// Full management fingerprint.
        computer: String,
        /// Exact displayed frontier.
        frontier: String,
        /// Retain room membership instead of evicting the computer's nodes.
        keep_rooms: bool,
        /// Reviewed room scope; absent for an already-confirmed script/app request.
        rooms: Option<Vec<crate::node::computer::RemovalRoom>>,
    },
    /// Operator-approved source release or destination transfer/recovery.
    ComputerBinding {
        /// release / transfer / recover.
        action: String,
        /// Full retained node fingerprint.
        node: String,
        /// Active destination for release; empty otherwise.
        destination: String,
        /// Exact displayed policy frontier.
        frontier: String,
    },
    /// Every node on disk, with its state: answered [`DaemonFrame::Nodes`].
    Nodes,
    /// Attach `node` explicitly (`vox node attach`): it stays attached until `Detach` or the
    /// daemon stops. Answered [`DaemonFrame::Attached`] or [`DaemonFrame::Refused`].
    Attach {
        /// The node.
        node: NodeName,
        /// Its identity passphrase, if it has one.
        passphrase: Option<Zeroizing<String>>,
        /// Recorded in the attach file, with where its passphrase comes from (L-4); `None`
        /// attaches it for this daemon's life only.
        keep: Option<KeepSource>,
        /// Room passphrases, one per line as a piped `vox daemon` takes them.
        rooms: Vec<Zeroizing<String>>,
        /// Anchor specs it is attached with.
        anchors: Vec<String>,
    },
    /// Detach `node` (L-3). Answered [`DaemonFrame::Ok`] once it has detached.
    Detach {
        /// The node.
        node: NodeName,
    },
    /// Release a node's actor and store while preserving its remembered state: a failed
    /// rename's restore suspends a node again this way, so it keeps its restart credentials.
    DetachForRename {
        /// The node.
        node: NodeName,
    },
    /// Rename `old` to `new` (`vox node rename`): the daemon stops `old` if it runs and moves
    /// its folder itself, keeping the name from being attached until the move is over. Answered
    /// [`DaemonFrame::Ok`] once moved, or refused with nothing moved.
    RenameNode {
        /// The node's name now.
        old: NodeName,
        /// The name it is to have.
        new: NodeName,
    },
    /// Stop keeping `node` (L-4, ADR-014 M-6): its line leaves the attach file, with any
    /// Keychain item it names, and it is not attached again when the daemon starts. Attached and
    /// held, it then detaches when its last holder goes, as a node never kept does; it is not
    /// detached now. Answered [`DaemonFrame::Ok`].
    Unkeep {
        /// The node.
        node: NodeName,
    },
    /// Unregister an agent session of `node`, and detach the node if that was its last holder,
    /// in one decision (L-3). Answered [`DaemonFrame::SessionEnded`].
    SessionEnd {
        /// The node.
        node: NodeName,
        /// The harness's session id.
        session: String,
        /// The harness's own reason (Claude Code's `SessionEnd` `reason`): `resume` keeps the
        /// session's Session open (ADR-029 SE-4); empty when the harness gave none.
        reason: String,
    },
    /// End only the exact native Session whose live command authority the host verifies.
    SessionEndNative {
        /// Exact local node receiving the lifecycle effect.
        node: NodeName,
        /// Actual native Session identifier.
        session: String,
        /// Native lifecycle end reason.
        reason: String,
        /// Mandatory bounded versioned proof of the original live tool authority.
        native: String,
    },
    /// Register (or refresh) an agent session of `node` (ADR-020 6.10, ADR-026 D-3): the session
    /// becomes a holder of its node. **A session never attaches its node** (ADR-028 K-13): a node
    /// not attached is refused [`Refusal::NotAttached`], and the operator attaches it outside the
    /// session. Answered [`DaemonFrame::Attached`] or [`DaemonFrame::Refused`].
    SessionRegister {
        /// The node.
        node: NodeName,
        /// The harness's session id.
        session: String,
        /// The session's record as the client built it from its harness's environment (the
        /// daemon stores it; the client's environment is never the daemon's).
        record: String,
        /// When the session's room is one the node is not a member of (ADR-029 RB-3): the room's
        /// link and passphrase, for the daemon to join in the background. Never stored, never
        /// logged.
        join: Option<(String, Zeroizing<String>)>,
    },
    /// Move an agent session of `node` to the room `room` (ADR-029 RB-5, `vox agent room`): its
    /// Session ends in the room it worked in, and one opens in `room`. Answered
    /// [`DaemonFrame::SessionRegistered`] or [`DaemonFrame::Refused`].
    SessionRoom {
        /// The node.
        node: NodeName,
        /// The harness's session id.
        session: String,
        /// The room, its id in base32.
        room: String,
    },
    /// Move only the exact native Session whose live command authority the host verifies.
    SessionRoomNative {
        /// Exact local node receiving the room move.
        node: NodeName,
        /// Actual native Session identifier.
        session: String,
        /// Destination room identifier in base32.
        room: String,
        /// Mandatory bounded versioned proof of the original live tool authority.
        native: String,
    },
    /// The directories harness sessions started in that no room is bound to, and that the operator
    /// has not said no for (ADR-029 RB-5): what Vox asks the person. Answered
    /// [`DaemonFrame::RoomAsks`].
    RoomAsks,
    /// The person's answer to an ask: bind `dir` to the room `link` names, joined with
    /// `passphrase` (ADR-029 RB-6); or, with `link` empty, join the room the room map binds `dir`
    /// to already, with the map's own link and passphrase (RB-5a). The daemon joins a node whose session asked, which checks the
    /// passphrase; writes the room map, replacing what it held for `dir`; and puts every session
    /// that asked there in the room. The passphrase is the person's, typed in the client, never
    /// an agent's. Answered [`DaemonFrame::RoomAnswer`].
    RoomBind {
        /// The directory, absolute.
        dir: String,
        /// The room's link (`vox://…`).
        link: String,
        /// The room's passphrase; empty when it has none.
        passphrase: Zeroizing<String>,
    },
    /// The person's no to an ask: `dir` is recorded in the room map as bound to no room (ADR-029
    /// RB-7), and no session started there is asked again. Answered [`DaemonFrame::RoomAnswer`].
    RoomDecline {
        /// The directory, absolute.
        dir: String,
    },
    /// Capture the effective repository decision for an operator replacement.
    RoomDecision {
        /// The directory of a pending repository ask.
        dir: String,
    },
    /// Inspect the exact directory chosen by an operator, independently of pending asks.
    RoomDecisionExplicit {
        /// The exact directory selected by the operator.
        dir: String,
    },
    /// Discard an unused inspection token.
    RoomDecisionCancel {
        /// The opaque, unused decision token.
        token: String,
    },
    /// Replace the captured decision, authenticating a nonempty link on `node` first.
    RoomReplace {
        /// The opaque token returned by the inspection.
        token: String,
        /// The new room link, or empty to decline this scope.
        link: String,
        /// The new room's passphrase, never included in the decision.
        passphrase: Zeroizing<String>,
        /// The attached node used to authenticate and join the new room.
        node: String,
    },
    /// Bind an asked repository using the decision inspected before the answer.
    RoomAnswerBind {
        /// The directory of the pending ask.
        dir: String,
        /// The opaque token for its inspected decision.
        token: String,
        /// The selected room's link.
        link: String,
        /// The selected room's passphrase.
        passphrase: Zeroizing<String>,
    },
    /// The daemon's own status: answered [`DaemonFrame::Status`].
    Status,
    /// The metrics, as Prometheus text: answered [`DaemonFrame::Metrics`].
    Metrics,
    /// Every later [`DaemonEvent`], as [`DaemonFrame::Event`]s, until the connection closes.
    Subscribe,
    /// Detach every node and stop the daemon. Answered [`DaemonFrame::Ok`] once it has begun.
    Stop,
    /// A harness session's activity for its Session (ADR-029 SC-1): `bodies` are entries in the
    /// shared activity format, already split to fit, in the harness's order. Answered
    /// [`DaemonFrame::SessionActivity`] distinguishes committed local acceptance from a
    /// volatile hold or refusal. A hook never waits for network delivery inside a turn.
    SessionActivity {
        /// The session's node.
        node: NodeName,
        /// The harness's session id.
        session: String,
        /// The entries.
        bodies: Vec<String>,
        /// The tool call these entries start, when they start one: the daemon ties a later
        /// permission request to it (the harness's request names no call).
        call: Option<ToolCall>,
    },
    /// A harness asks its operator for an approval or an answer (ADR-029 DR-3, DR-4): `body` is
    /// the `approval` or `question` entry, without its `ref`. The daemon ties it to the one open
    /// tool call it matches, posts it, and answers [`DaemonFrame::SessionAnswer`] with the first
    /// answer a member with drive gives in the Session, or with none once the harness has settled
    /// the request itself.
    SessionAsk {
        /// The session's node.
        node: NodeName,
        /// The harness's session id.
        session: String,
        /// The entry.
        body: String,
        /// What the request is about: matched against the session's open tool calls.
        call: ToolCall,
        /// The session's transcript, where the harness records how the request was settled.
        transcript: String,
    },
}

/// A tool call a harness has started, as a permission request is matched against it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolCall {
    /// The harness's id for the call; empty in a [`DaemonRequest::SessionAsk`], which is what the
    /// daemon finds.
    pub id: String,
    /// The tool.
    pub tool: String,
    /// The sub-agent making it, or empty for the session itself.
    pub agent: String,
    /// The SHA-256 of the tool's input as the harness gave it, hex.
    pub input: String,
}

/// A client's first frame (ADR-026 C-2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Opening {
    /// This connection acts as one node.
    Use(UseNode),
    /// This connection asks the daemon.
    Daemon(DaemonRequest),
}

/// Why a node detached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DetachCause {
    /// `vox node detach`, or a `Detach` request.
    Requested,
    /// Its store is released during a node rename, with remembered credentials preserved.
    Rename,
    /// It was attached implicitly and its last holder went (L-3).
    LastHolder,
    /// The daemon is stopping.
    DaemonStopping,
    /// Its actor panicked (L-6); the panic's message.
    Panicked(String),
    /// Its actor stopped on its own.
    Stopped,
}

/// What the daemon tells a subscriber (ADR-026 C-4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonEvent {
    /// `node` attached, as `fingerprint`.
    Attached {
        /// The node.
        node: NodeName,
        /// Its identity's fingerprint, if it has one yet.
        fingerprint: Option<Digest32>,
    },
    /// `node` detached.
    Detached {
        /// The node.
        node: NodeName,
        /// Why.
        cause: DetachCause,
    },
}

/// What happened to one batch of mirrored Session activity. Only Committed survives restart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionAdmission {
    /// Every applicable item has a durable receipt in this inclusive sequence range.
    /// Repeated adapter source events reference their original sequences.
    Committed {
        /// Lowest durable sequence covered by this batch.
        first: u64,
        /// Highest durable sequence covered by this batch.
        last: u64,
    },
    /// Retained only in the bounded volatile tail; no restart guarantee.
    Held(String),
    /// This submission was refused; it did not retain new activity. Earlier source receipts
    /// still stand. The producer must not claim new acceptance or silently replay it.
    Refused(String),
    /// The receipt disappeared; do not claim either acceptance or rejection, or replay it.
    Unconfirmed(String),
    /// This activity has no applicable Session or was an intentionally suppressed copy.
    Skipped,
}

impl SessionAdmission {
    /// The sink owns the activity (possibly only in memory), or it deliberately did not apply.
    #[must_use]
    pub fn taken(&self) -> bool {
        !matches!(self, Self::Refused(_) | Self::Unconfirmed(_))
    }
}

/// A temporary reason a registration mutation could not be completed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistrationRetryReason {
    /// A registration or ownership mutation lock is busy.
    LockBusy,
    /// The same Session is still ending.
    SessionEnding,
    /// The Session's last update was still being saved after [`DETACHING_PATIENCE`].
    SessionSaving,
}

/// Why the daemon would not do what a `Use` or a [`DaemonRequest`] asked. Each says what to do; none
/// names another node's secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// This connection cannot use the requested attachment; choose the node again or unlock it.
    NotAttached {
        /// The node.
        node: NodeName,
    },
    /// No node by that name is on disk.
    NoSuchNode {
        /// The node.
        node: NodeName,
    },
    /// The passphrase does not open the node's identity.
    WrongPassphrase {
        /// The node.
        node: NodeName,
    },
    /// The node has no identity yet.
    NoIdentity {
        /// The node.
        node: NodeName,
    },
    /// The name is not a node's name (N-1a): what was given, and why.
    BadName {
        /// What was given.
        given: String,
        /// Why it is not a name.
        why: String,
    },
    /// The node could not be attached or detached; the reason, for a person.
    Failed {
        /// The node.
        node: NodeName,
        /// Why, in plain words.
        why: String,
    },
    /// The daemon is stopping, and attaches nothing more.
    Stopping,
    /// Another process holds the node's directory: an older `vox` still running as it.
    NodeInUse {
        /// The node.
        node: NodeName,
    },
    /// The node is detaching, and its stop did not finish within the daemon's bound for a
    /// request to wait on it ([`DETACHING_PATIENCE`]): a secret work it was doing still holds it.
    StillDetaching {
        /// The node.
        node: NodeName,
    },
    /// A registration mutation may be retried after the indicated condition clears.
    RegistrationRetryable {
        /// The node.
        node: NodeName,
        /// A fixed, non-secret retry reason.
        reason: RegistrationRetryReason,
    },
    /// OMP registration ownership is absent or invalid; reload the running extension.
    RegistrationInvalid {
        /// The node.
        node: NodeName,
    },
}

/// The longest a request waits for a node that is detaching before it is refused
/// ([`Refusal::StillDetaching`]): a detach waits for the node's secret work, however long that
/// takes (ADR-026 L-3), and nothing asking for the node may wait without a bound with it.
pub const DETACHING_PATIENCE: std::time::Duration = std::time::Duration::from_secs(8);

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAttached { node } => write!(
                f,
                "node {node} is not attached to this connection; choose it again if Ready, or unlock it if Locked: {}",
                vox_text::shell::command(&["vox", "node", "unlock", "--", node.as_str()])
            ),
            Self::NoSuchNode { node } => write!(f, "there is no node {node}"),
            Self::WrongPassphrase { node } => {
                write!(f, "that passphrase does not open node {node}'s identity")
            }
            Self::NoIdentity { node } => write!(f, "node {node} has no identity yet"),
            Self::BadName { given, why } => write!(f, "{given:?} is not a node's name: {why}"),
            Self::Failed { node, why } => write!(f, "node {node}: {why}"),
            Self::Stopping => f.write_str("the daemon is stopping"),
            Self::NodeInUse { node } => write!(
                f,
                "another vox is still running as node {node}; stop it, then try again"
            ),
            Self::StillDetaching { node } => write!(
                f,
                "node {node}'s work is still stopping; try again once it has finished"
            ),
            Self::RegistrationRetryable { node, reason } => write!(
                f,
                "node {node}: registration temporarily unavailable ({})",
                match reason {
                    RegistrationRetryReason::LockBusy => "registration lock busy",
                    RegistrationRetryReason::SessionEnding => "Session ending",
                    RegistrationRetryReason::SessionSaving => "Session update still being saved",
                }
            ),
            Self::RegistrationInvalid { node } => write!(
                f,
                "node {node}: OMP registration ownership is invalid; restart OMP and resume the same conversation to load the updated extension"
            ),
        }
    }
}

/// The daemon's own status (answering [`DaemonRequest::Status`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonStatus {
    /// The daemon's `vox` version.
    pub version: String,
    /// Its process id.
    pub pid: u32,
    /// The address its one UDP socket listens on, once bound (D-3); empty before.
    pub listen: String,
    /// Every node on disk, with its state.
    pub nodes: Vec<NodeInfo>,
    /// Node actors that panicked since it started (L-6).
    pub panics: u64,
}

/// One identity in the machine's anchor list. Sources are recorded configuration, never a
/// network discovery guess. Reach projections are supplied separately by the daemon's dials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorInfo {
    /// The authenticated anchor fingerprint.
    pub fingerprint: Digest32,
    /// Configured addresses from its sources, deduplicated.
    pub addresses: Vec<String>,
    /// Why this machine uses it.
    pub sources: Vec<AnchorSource>,
    /// Actual observations from active nodes of this daemon; None means not observed.
    pub reach: Option<AnchorReach>,
}

/// A current authenticated connection and the daemon's actual dial history, never configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorReach {
    /// At least one observing node currently holds an authenticated connection.
    pub connected: bool,
    /// Most recent successful authenticated anchor dial, Unix milliseconds.
    pub last_reached_ms: Option<u64>,
    /// All observing nodes have been without a connection since this time, Unix milliseconds.
    pub unreached_since_ms: Option<u64>,
}

impl AnchorInfo {
    /// The same truthful reach sentence for terminal and native displays.
    #[must_use]
    pub fn reach_words(&self, now_ms: u64) -> String {
        let Some(reach) = &self.reach else {
            return "not observed by a running node".into();
        };
        if reach.connected {
            let Some(at) = reach.last_reached_ms else {
                return "connected; dial time unavailable".into();
            };
            let seconds = now_ms.saturating_sub(at) / 1000;
            let ago = if seconds < 60 {
                format!("{seconds} s")
            } else if seconds < 3600 {
                format!("{} min", seconds / 60)
            } else {
                format!("{} h", seconds / 3600)
            };
            return format!("reached {ago} ago (connected)");
        }
        match reach.unreached_since_ms {
            Some(at) => format!(
                "not reached since {:02}:{:02} UTC",
                (at / 3_600_000) % 24,
                (at / 60_000) % 60
            ),
            None => "not connected; awaiting the next dial observation".into(),
        }
    }

    /// The common public JSON record used by anchor list, status and native clients.
    #[must_use]
    pub fn to_json(&self) -> serde_json::Value {
        use crate::node::link::b32_encode;
        let sources: Vec<_> = self
            .sources
            .iter()
            .map(|source| match source {
                AnchorSource::AddedByHand => serde_json::json!({"kind":"added-by-hand"}),
                AnchorSource::Room { room, name, stale } => serde_json::json!({
                    "kind":"room", "room":b32_encode(room), "name":name, "stale":stale,
                }),
            })
            .collect();
        serde_json::json!({
            "fingerprint":b32_encode(&self.fingerprint), "addresses":self.addresses,
            "sources":sources, "reach_text":self.reach_words(crate::transport::quic::unix_now_ms()),
            "reach":self.reach.as_ref().map(|reach| serde_json::json!({
                "connected":reach.connected, "last_reached_ms":reach.last_reached_ms,
                "unreached_since_ms":reach.unreached_since_ms,
            })),
        })
    }
}

/// Why an anchor belongs in the machine's list.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum AnchorSource {
    /// Manual configuration or a command-line anchor.
    AddedByHand,
    /// A saved room's own anchor configuration, last-known when it cannot be refreshed.
    Room {
        /// Room identity, distinguishing rooms even if their names match.
        room: Digest32,
        /// The last observed shared name; empty for an unnamed room.
        name: String,
        /// At least one saved local observation could not be read now (closed, locked or busy).
        stale: bool,
    },
}

/// A directory harness sessions started in that they cannot work in a room from (ADR-029 RB-5a):
/// no room is bound to it, or one is and their node is not in it. What Vox asks the person, and
/// the sessions that wait on the answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomAsk {
    /// The directory, absolute.
    pub dir: String,
    /// The room the room map binds it to, its id in base32, which the sessions' nodes are not in;
    /// empty when no room is bound to it.
    pub room: String,
    /// The sessions started there that work in no room.
    pub sessions: Vec<AskingSession>,
}

impl RoomAsk {
    /// What the ask says, the same in the app, the TUI and `vox agent status` (ADR-028 E-1):
    /// "Claude Code in /opt/vox has no room".
    #[must_use]
    pub fn sentence(&self) -> String {
        let mut nodes: Vec<&str> = Vec::new();
        for s in &self.sessions {
            if !nodes.contains(&s.node.as_str()) {
                nodes.push(s.node.as_str());
            }
        }
        let mut who: Vec<&str> = Vec::new();
        for s in &self.sessions {
            let w = harness_words(&s.harness);
            if !who.contains(&w) {
                who.push(w);
            }
        }
        let who = match who.as_slice() {
            [] => "A session".to_owned(),
            [one] => (*one).to_owned(),
            [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
        };
        if self.room.is_empty() {
            return format!("{who} in {} has no room", self.dir);
        }
        let room: String = self.room.chars().take(12).collect();
        match nodes.as_slice() {
            [one] => format!(
                "{who} in {}: its node {one} isn't in room {room}. Join it?",
                self.dir
            ),
            many => format!(
                "{who} in {}: their nodes {} aren't in room {room}. Join it?",
                self.dir,
                many.join(", ")
            ),
        }
    }
}

/// A harness as a person names it: `claude` is Claude Code.
#[must_use]
pub fn harness_words(harness: &str) -> &str {
    match harness {
        "claude" => "Claude Code",
        "codex" => "Codex",
        "opencode" => "OpenCode",
        "omp" => "Oh My Pi",
        other => other,
    }
}

/// A session waiting on a [`RoomAsk`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AskingSession {
    /// Its node.
    pub node: NodeName,
    /// The harness's session id.
    pub session: String,
    /// `claude`, `codex` or `opencode`.
    pub harness: String,
}

/// What the daemon sends on a connection before a `Use` takes it to the node level, and in answer to
/// a [`DaemonRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DaemonFrame {
    /// The shared anchor list, in fingerprint order.
    Anchors(Vec<AnchorInfo>),
    /// A machine anchor operation failed, without selecting a node.
    AnchorFailed(String),
    /// Concrete pinned choices from explicit lookup or LAN search; empty is a completed search.
    AnchorsFound(crate::nat::bootstrap::BootstrapSet),
    /// Typed computer status encoded as public JSON, including the local one-time link.
    ComputerStatus(String),
    /// Single-target, read-only lifecycle observation, independent of all-policy status.
    ComputerNodeStatus(crate::node::computer::ComputerNodeStatus),
    /// A computer operation failed; no node identity is involved.
    ComputerFailed(String),
    /// Sent once on connect, before anything else (C-4).
    Hello {
        /// The IPC protocol this daemon speaks: [`crate::node::ipc::PROTOCOL_VERSION`].
        protocol: u64,
        /// Its `vox` version.
        version: String,
        /// Its process id.
        pid: u32,
        /// The nodes attached now (C-3's second step reads these).
        attached: Vec<NodeInfo>,
    },
    /// The `Use` was taken: from here the connection acts as `node`, whose identity is `me`.
    Using {
        /// The node.
        node: NodeName,
        /// Its identity's fingerprint, or `None` if it has none yet.
        me: Option<Digest32>,
        /// Opaque identifier of this attachment incarnation.
        attachment: Digest32,
        /// What attaching the node said, when this `Use` attached it: each line the daemon also
        /// logs (a skipped anchors line, a node carrying on with no anchor), for the client to
        /// print in the person's own terminal (PRD-001 R23, R36). Empty when it was attached.
        notes: Vec<String>,
    },
    /// The `Use` or request was refused.
    Refused(Refusal),
    /// The nodes a [`DaemonRequest::Nodes`] asked for.
    Nodes(Vec<NodeInfo>),
    /// The node a [`DaemonRequest::Attach`] attached, and what attaching it said when this request
    /// attached it (a skipped anchors line, a node carrying on with no anchor), for the client to
    /// print in the person's own terminal (PRD-001 R23, R36). Empty when it was attached already.
    Attached(NodeInfo, Vec<String>),
    /// A daemon request succeeded and carries nothing further.
    Ok,
    /// What a [`DaemonRequest::SessionRegister`] or [`DaemonRequest::SessionRoom`] did (ADR-029 §6):
    /// the node, the room the session works in now, whether the session is new to this node, and
    /// what a join of its room under way, or the last one that failed, says.
    SessionRegistered {
        /// The node, as [`DaemonFrame::Attached`] carries it.
        info: NodeInfo,
        /// The room the session works in, its id in base32; `None` for none.
        room: Option<String>,
        /// The session is new: no registration and no Session of it before this one.
        new: bool,
        /// `joining <room>…`, or why the join could not; `None` when no join is under way.
        joining: Option<String>,
    },
    /// What a [`DaemonRequest::SessionEnd`] did: whether the session was registered, and whether
    /// the node detached because it was the last holder.
    SessionEnded {
        /// The session was registered, and is not now.
        was_registered: bool,
        /// The node detached with it.
        detached: bool,
    },
    /// The answer to a [`DaemonRequest::SessionAsk`]: what the hook gives its harness, or
    /// nothing when the harness settled the request without Vox.
    SessionAnswer(Option<String>),
    /// Local durable/volatile admission of one activity batch.
    SessionActivity(SessionAdmission),
    /// What a [`DaemonRequest::RoomAsks`] asked for: one per directory, oldest session first.
    RoomAsks(Vec<RoomAsk>),
    /// Non-secret description and opaque daemon-local replacement token.
    RoomDecision {
        /// Opaque, single-use daemon-local token, invalid after expiry or restart.
        token: String,
        /// Canonical directory affected by this decision.
        target: String,
        /// Effective source block, or empty if unbound.
        source: String,
        /// Effective room id, `none`, or empty if unbound.
        room: String,
    },
    /// The reported outcome of a repository decision or ask. When durability is uncertain,
    /// `done` is false and `said` explains that the change may already be visible.
    RoomAnswer {
        /// The requested outcome was confirmed, including map durability when changed.
        done: bool,
        /// One line per thing said.
        said: Vec<String>,
    },
    /// The daemon's status.
    Status(DaemonStatus),
    /// Prometheus text (answering [`DaemonRequest::Metrics`]).
    Metrics(String),
    /// An event, after [`DaemonRequest::Subscribe`].
    Event(DaemonEvent),
}

// ---- encoding ----------------------------------------------------------------------------------

fn malformed(what: &'static str) -> impl FnOnce(crate::cbor::CborError) -> Error {
    move |_| Error::MalformedIpc(what)
}

fn name(d: &mut Decoder<'_>, what: &'static str) -> Result<NodeName> {
    let s = d.text().map_err(malformed(what))?;
    NodeName::parse(s).map_err(|_| Error::MalformedIpc(what))
}

fn text(d: &mut Decoder<'_>, what: &'static str) -> Result<String> {
    Ok(d.text().map_err(malformed(what))?.to_owned())
}

fn native_proof(d: &mut Decoder<'_>) -> Result<String> {
    let proof = d
        .text()
        .map_err(malformed("ipc native session authority"))?;
    if proof.is_empty() || proof.len() > MAX_NATIVE_SESSION_PROOF_BYTES {
        return Err(Error::MalformedIpc("ipc native session authority bound"));
    }
    Ok(proof.to_owned())
}

fn flag(d: &mut Decoder<'_>, what: &'static str) -> Result<bool> {
    match d.uint().map_err(malformed(what))? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Error::MalformedIpc(what)),
    }
}

/// An absent fingerprint is the empty byte string, so the arity stays fixed: ADR-008's canonical
/// encoding has no optionals.
fn put_fp(e: &mut Encoder, fp: Option<&Digest32>) {
    e.bytes(fp.map_or(&[][..], |d| &d[..]));
}

fn fp(d: &mut Decoder<'_>, what: &'static str) -> Result<Option<Digest32>> {
    let b = d.bytes().map_err(malformed(what))?;
    if b.is_empty() {
        return Ok(None);
    }
    Digest32::try_from(b)
        .map(Some)
        .map_err(|_| Error::MalformedIpc(what))
}

fn attachment(d: &mut Decoder<'_>, what: &'static str) -> Result<Digest32> {
    Digest32::try_from(d.bytes().map_err(malformed(what))?).map_err(|_| Error::MalformedIpc(what))
}

/// An optional secret: `[]` for none, `[text]` for one. A secret is never told apart from an empty
/// one by a sentinel string.
fn put_secret(e: &mut Encoder, s: Option<&Zeroizing<String>>) {
    match s {
        None => {
            e.array(0);
        }
        Some(s) => {
            e.array(1).text(s);
        }
    }
}

fn secret(d: &mut Decoder<'_>, what: &'static str) -> Result<Option<Zeroizing<String>>> {
    match d.array().map_err(malformed(what))? {
        0 => Ok(None),
        1 => Ok(Some(Zeroizing::new(text(d, what)?))),
        _ => Err(Error::MalformedIpc(what)),
    }
}

fn put_call(e: &mut Encoder, c: &ToolCall) {
    e.array(4)
        .text(&c.id)
        .text(&c.tool)
        .text(&c.agent)
        .text(&c.input);
}

fn call(d: &mut Decoder<'_>) -> Result<ToolCall> {
    if d.array().map_err(malformed("ipc tool call"))? != 4 {
        return Err(Error::MalformedIpc("ipc tool call"));
    }
    Ok(ToolCall {
        id: text(d, "ipc tool call id")?,
        tool: text(d, "ipc tool call tool")?,
        agent: text(d, "ipc tool call agent")?,
        input: text(d, "ipc tool call input")?,
    })
}

fn put_texts(e: &mut Encoder, v: &[String]) {
    e.array(v.len());
    for s in v {
        e.text(s);
    }
}

fn texts(d: &mut Decoder<'_>, what: &'static str) -> Result<Vec<String>> {
    let n = d.array().map_err(malformed(what))?;
    let mut v = Vec::with_capacity(n.min(256));
    for _ in 0..n {
        v.push(text(d, what)?);
    }
    Ok(v)
}

fn put_state(e: &mut Encoder, s: NodeState) {
    e.uint(match s {
        NodeState::Detached => STATE_DETACHED,
        NodeState::Attaching => STATE_ATTACHING,
        NodeState::Attached => STATE_ATTACHED,
        NodeState::Detaching => STATE_DETACHING,
    });
}

fn state(d: &mut Decoder<'_>) -> Result<NodeState> {
    Ok(match d.uint().map_err(malformed("ipc node state"))? {
        STATE_DETACHED => NodeState::Detached,
        STATE_ATTACHING => NodeState::Attaching,
        STATE_ATTACHED => NodeState::Attached,
        STATE_DETACHING => NodeState::Detaching,
        _ => return Err(Error::MalformedIpc("ipc node state")),
    })
}

fn put_info(e: &mut Encoder, i: &NodeInfo) {
    e.array(6).text(i.name.as_str());
    put_state(e, i.state);
    put_fp(e, i.fingerprint.as_ref());
    e.uint(u64::from(i.implicit)).uint(u64::from(i.keep));
    e.uint(match i.status {
        None => 0,
        Some(NodeStatus::Ready) => 1,
        Some(NodeStatus::Locked) => 2,
    });
}

fn info(d: &mut Decoder<'_>) -> Result<NodeInfo> {
    let fields = d.array().map_err(malformed("ipc node info"))?;
    // A v0.4.30 daemon still sends a 7th field (its startup compaction notice) during an update.
    if fields != 6 && fields != 7 {
        return Err(Error::MalformedIpc("ipc node info"));
    }
    let info = NodeInfo {
        name: name(d, "ipc node info name")?,
        state: state(d)?,
        fingerprint: fp(d, "ipc node info fingerprint")?,
        implicit: flag(d, "ipc node info implicit")?,
        keep: flag(d, "ipc node info keep")?,
        status: match d.uint().map_err(malformed("ipc node status"))? {
            0 => None,
            1 => Some(NodeStatus::Ready),
            2 => Some(NodeStatus::Locked),
            _ => return Err(Error::MalformedIpc("ipc node status")),
        },
    };
    if fields == 7 {
        let read = d.array().ok().filter(|n| *n == 3).and_then(|_| {
            d.text().ok()?;
            d.uint().ok()?;
            d.uint().ok()
        });
        read.ok_or(Error::MalformedIpc("ipc node startup"))?;
    }
    Ok(info)
}

fn put_infos(e: &mut Encoder, v: &[NodeInfo]) {
    e.array(v.len());
    for i in v {
        put_info(e, i);
    }
}

fn infos(d: &mut Decoder<'_>) -> Result<Vec<NodeInfo>> {
    let n = d.array().map_err(malformed("ipc node list"))?;
    let mut v = Vec::with_capacity(n.min(256));
    for _ in 0..n {
        v.push(info(d)?);
    }
    Ok(v)
}

fn put_refusal(e: &mut Encoder, r: &Refusal) {
    match r {
        Refusal::NotAttached { node } => {
            e.array(2).uint(T_REF_NOT_ATTACHED).text(node.as_str());
        }
        Refusal::NoSuchNode { node } => {
            e.array(2).uint(T_REF_NO_SUCH_NODE).text(node.as_str());
        }
        Refusal::WrongPassphrase { node } => {
            e.array(2).uint(T_REF_WRONG_PASSPHRASE).text(node.as_str());
        }
        Refusal::NoIdentity { node } => {
            e.array(2).uint(T_REF_NO_IDENTITY).text(node.as_str());
        }
        Refusal::BadName { given, why } => {
            e.array(3).uint(T_REF_BAD_NAME).text(given).text(why);
        }
        Refusal::Failed { node, why } => {
            e.array(3).uint(T_REF_FAILED).text(node.as_str()).text(why);
        }
        Refusal::Stopping => {
            e.array(1).uint(T_REF_STOPPING);
        }
        Refusal::NodeInUse { node } => {
            e.array(2).uint(T_REF_NODE_IN_USE).text(node.as_str());
        }
        Refusal::StillDetaching { node } => {
            e.array(2).uint(T_REF_STILL_DETACHING).text(node.as_str());
        }
        Refusal::RegistrationRetryable { node, reason } => {
            e.array(3)
                .uint(T_REF_REGISTRATION_RETRYABLE)
                .text(node.as_str())
                .uint(match reason {
                    RegistrationRetryReason::LockBusy => 0,
                    RegistrationRetryReason::SessionEnding => 1,
                    RegistrationRetryReason::SessionSaving => 2,
                });
        }
        Refusal::RegistrationInvalid { node } => {
            e.array(2)
                .uint(T_REF_REGISTRATION_INVALID)
                .text(node.as_str());
        }
    }
}

fn refusal(d: &mut Decoder<'_>) -> Result<Refusal> {
    let n = d.array().map_err(malformed("ipc refusal"))?;
    let tag = d.uint().map_err(malformed("ipc refusal tag"))?;
    let w = "ipc refusal node";
    Ok(match (tag, n) {
        (T_REF_NOT_ATTACHED, 2) => Refusal::NotAttached { node: name(d, w)? },
        (T_REF_NO_SUCH_NODE, 2) => Refusal::NoSuchNode { node: name(d, w)? },
        (T_REF_WRONG_PASSPHRASE, 2) => Refusal::WrongPassphrase { node: name(d, w)? },
        (T_REF_NO_IDENTITY, 2) => Refusal::NoIdentity { node: name(d, w)? },
        (T_REF_BAD_NAME, 3) => Refusal::BadName {
            given: text(d, "ipc refusal given")?,
            why: text(d, "ipc refusal why")?,
        },
        (T_REF_FAILED, 3) => Refusal::Failed {
            node: name(d, w)?,
            why: text(d, "ipc refusal why")?,
        },
        (T_REF_STOPPING, 1) => Refusal::Stopping,
        (T_REF_NODE_IN_USE, 2) => Refusal::NodeInUse { node: name(d, w)? },
        (T_REF_STILL_DETACHING, 2) => Refusal::StillDetaching { node: name(d, w)? },
        (T_REF_REGISTRATION_RETRYABLE, 3) => {
            let node = name(d, w)?;
            let reason = match d
                .uint()
                .map_err(malformed("ipc registration retry reason"))?
            {
                0 => RegistrationRetryReason::LockBusy,
                1 => RegistrationRetryReason::SessionEnding,
                2 => RegistrationRetryReason::SessionSaving,
                _ => return Err(Error::MalformedIpc("ipc registration retry reason")),
            };
            Refusal::RegistrationRetryable { node, reason }
        }
        (T_REF_REGISTRATION_INVALID, 2) => Refusal::RegistrationInvalid { node: name(d, w)? },
        _ => return Err(Error::MalformedIpc("ipc refusal tag")),
    })
}

fn put_cause(e: &mut Encoder, c: &DetachCause) {
    match c {
        DetachCause::Requested => {
            e.array(1).uint(CAUSE_REQUESTED);
        }
        DetachCause::LastHolder => {
            e.array(1).uint(CAUSE_LAST_HOLDER);
        }
        DetachCause::DaemonStopping => {
            e.array(1).uint(CAUSE_DAEMON_STOPPING);
        }
        DetachCause::Panicked(m) => {
            e.array(2).uint(CAUSE_PANICKED).text(m);
        }
        DetachCause::Stopped => {
            e.array(1).uint(CAUSE_STOPPED);
        }
        DetachCause::Rename => {
            e.array(1).uint(CAUSE_RENAME);
        }
    }
}

fn cause(d: &mut Decoder<'_>) -> Result<DetachCause> {
    let n = d.array().map_err(malformed("ipc detach cause"))?;
    let tag = d.uint().map_err(malformed("ipc detach cause"))?;
    Ok(match (tag, n) {
        (CAUSE_REQUESTED, 1) => DetachCause::Requested,
        (CAUSE_LAST_HOLDER, 1) => DetachCause::LastHolder,
        (CAUSE_DAEMON_STOPPING, 1) => DetachCause::DaemonStopping,
        (CAUSE_PANICKED, 2) => DetachCause::Panicked(text(d, "ipc panic message")?),
        (CAUSE_STOPPED, 1) => DetachCause::Stopped,
        (CAUSE_RENAME, 1) => DetachCause::Rename,
        _ => return Err(Error::MalformedIpc("ipc detach cause")),
    })
}

impl Opening {
    /// Canonical CBOR body (unframed). In a buffer wiped when dropped: an attach carries
    /// passphrases (C-6).
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut e = Encoder::for_secrets();
        match self {
            Opening::Use(u) => match u.attach {
                AttachMode::Existing { attachment, hold } => {
                    e.array(4)
                        .uint(T_USE_EXISTING)
                        .text(u.node.as_str())
                        .bytes(&attachment);
                    e.uint(u64::from(hold));
                }
                mode => {
                    e.array(5).uint(T_USE).text(u.node.as_str());
                    e.uint(match mode {
                        AttachMode::No => ATTACH_NO,
                        AttachMode::Hold => ATTACH_HOLD,
                        AttachMode::Existing { .. } => unreachable!(),
                    });
                    put_secret(&mut e, u.passphrase.as_ref());
                    put_texts(&mut e, &u.anchors);
                }
            },
            Opening::Daemon(r) => match r {
                DaemonRequest::Nodes => {
                    e.array(1).uint(T_REQ_NODES);
                }
                DaemonRequest::Attach {
                    node,
                    passphrase,
                    keep,
                    rooms,
                    anchors,
                } => {
                    e.array(6).uint(T_REQ_ATTACH).text(node.as_str());
                    put_secret(&mut e, passphrase.as_ref());
                    match keep {
                        None => {
                            e.array(0);
                        }
                        Some(KeepSource::None) => {
                            e.array(1).text("");
                        }
                        Some(KeepSource::File(p)) => {
                            e.array(1).text(&p.to_string_lossy());
                        }
                        Some(KeepSource::Keychain(account)) => {
                            e.array(2).text("keychain").text(account);
                        }
                    }
                    e.array(rooms.len());
                    for r in rooms {
                        e.text(r);
                    }
                    put_texts(&mut e, anchors);
                }
                DaemonRequest::Detach { node } => {
                    e.array(2).uint(T_REQ_DETACH).text(node.as_str());
                }
                DaemonRequest::DetachForRename { node } => {
                    e.array(2).uint(T_REQ_DETACH_FOR_RENAME).text(node.as_str());
                }
                DaemonRequest::RenameNode { old, new } => {
                    e.array(3)
                        .uint(T_REQ_RENAME_NODE)
                        .text(old.as_str())
                        .text(new.as_str());
                }
                DaemonRequest::Unkeep { node } => {
                    e.array(2).uint(T_REQ_UNKEEP).text(node.as_str());
                }
                DaemonRequest::SessionEnd {
                    node,
                    session,
                    reason,
                } => {
                    e.array(4)
                        .uint(T_REQ_SESSION_END)
                        .text(node.as_str())
                        .text(session)
                        .text(reason);
                }
                DaemonRequest::SessionEndNative {
                    node,
                    session,
                    reason,
                    native,
                } => {
                    e.array(5)
                        .uint(T_REQ_SESSION_END_NATIVE)
                        .text(node.as_str())
                        .text(session)
                        .text(reason)
                        .text(native);
                }
                DaemonRequest::SessionRoom {
                    node,
                    session,
                    room,
                } => {
                    e.array(4)
                        .uint(T_REQ_SESSION_ROOM)
                        .text(node.as_str())
                        .text(session)
                        .text(room);
                }
                DaemonRequest::SessionRoomNative {
                    node,
                    session,
                    room,
                    native,
                } => {
                    e.array(5)
                        .uint(T_REQ_SESSION_ROOM_NATIVE)
                        .text(node.as_str())
                        .text(session)
                        .text(room)
                        .text(native);
                }
                DaemonRequest::SessionRegister {
                    node,
                    session,
                    record,
                    join,
                } => {
                    e.array(6)
                        .uint(T_REQ_SESSION_REGISTER)
                        .text(node.as_str())
                        .text(session)
                        .text(record);
                    // The join's link, empty for none, then its passphrase.
                    e.text(join.as_ref().map_or("", |(link, _)| link.as_str()));
                    put_secret(&mut e, join.as_ref().map(|(_, p)| p));
                }
                DaemonRequest::RoomAsks => {
                    e.array(1).uint(T_REQ_ROOM_ASKS);
                }
                DaemonRequest::RoomBind {
                    dir,
                    link,
                    passphrase,
                } => {
                    e.array(4).uint(T_REQ_ROOM_BIND).text(dir).text(link);
                    put_secret(&mut e, Some(passphrase));
                }
                DaemonRequest::RoomDecline { dir } => {
                    e.array(2).uint(T_REQ_ROOM_DECLINE).text(dir);
                }
                DaemonRequest::RoomDecision { dir } => {
                    e.array(2).uint(T_REQ_ROOM_DECISION).text(dir);
                }
                DaemonRequest::RoomDecisionExplicit { dir } => {
                    e.array(2).uint(T_REQ_ROOM_DECISION_EXPLICIT).text(dir);
                }
                DaemonRequest::RoomDecisionCancel { token } => {
                    e.array(2).uint(T_REQ_ROOM_DECISION_CANCEL).text(token);
                }
                DaemonRequest::RoomReplace {
                    token,
                    link,
                    passphrase,
                    node,
                } => {
                    e.array(5).uint(T_REQ_ROOM_REPLACE).text(token).text(link);
                    put_secret(&mut e, Some(passphrase));
                    e.text(node);
                }
                DaemonRequest::RoomAnswerBind {
                    dir,
                    token,
                    link,
                    passphrase,
                } => {
                    e.array(5)
                        .uint(T_REQ_ROOM_ANSWER_BIND)
                        .text(dir)
                        .text(token)
                        .text(link);
                    put_secret(&mut e, Some(passphrase));
                }
                DaemonRequest::Status => {
                    e.array(1).uint(T_REQ_STATUS);
                }
                DaemonRequest::AnchorAdd { input } => {
                    e.array(2).uint(T_REQ_ANCHOR_ADD).text(input);
                }
                DaemonRequest::AnchorResolve { input } => {
                    e.array(2).uint(T_REQ_ANCHOR_RESOLVE).text(input);
                }
                DaemonRequest::AnchorRemove { fingerprint } => {
                    e.array(2).uint(T_REQ_ANCHOR_REMOVE).bytes(fingerprint);
                }
                DaemonRequest::Anchors => {
                    e.array(1).uint(T_REQ_ANCHORS);
                }
                DaemonRequest::AnchorSearch => {
                    e.array(1).uint(T_REQ_ANCHOR_SEARCH);
                }
                DaemonRequest::Metrics => {
                    e.array(1).uint(T_REQ_METRICS);
                }
                DaemonRequest::Subscribe => {
                    e.array(1).uint(T_REQ_SUBSCRIBE);
                }
                DaemonRequest::ComputerStatus => {
                    e.array(1).uint(T_REQ_COMPUTER_STATUS);
                }
                DaemonRequest::ComputerNodeStatus { computer, target } => {
                    e.array(3).uint(T_REQ_COMPUTER_NODE_STATUS);
                    put_fp(&mut e, computer.as_ref());
                    e.bytes(target);
                }
                DaemonRequest::ComputerBegin => {
                    e.array(1).uint(T_REQ_COMPUTER_BEGIN);
                }
                DaemonRequest::ComputerPreview { link } => {
                    e.array(2).uint(T_REQ_COMPUTER_PREVIEW).text(link);
                }
                DaemonRequest::ComputerApprove { operation } => {
                    e.array(2).uint(T_REQ_COMPUTER_APPROVE).text(operation);
                }
                DaemonRequest::ComputerCancel { operation } => {
                    e.array(2).uint(T_REQ_COMPUTER_CANCEL).text(operation);
                }
                DaemonRequest::ComputerBinding {
                    action,
                    node,
                    destination,
                    frontier,
                } => {
                    e.array(5)
                        .uint(T_REQ_COMPUTER_BINDING)
                        .text(action)
                        .text(node)
                        .text(destination)
                        .text(frontier);
                }
                DaemonRequest::ComputerPersonal { node } => {
                    e.array(2).uint(T_REQ_COMPUTER_PERSONAL).text(node);
                }
                DaemonRequest::ComputerPhone { phone, name } => {
                    e.array(3).uint(T_REQ_COMPUTER_PHONE).text(phone).text(name);
                }
                DaemonRequest::ComputerPhoneRemove { phone } => {
                    e.array(2).uint(T_REQ_COMPUTER_PHONE_REMOVE).text(phone);
                }
                DaemonRequest::ComputerRemove {
                    computer,
                    frontier,
                    keep_rooms,
                    rooms,
                } => {
                    e.array(5)
                        .uint(T_REQ_COMPUTER_REMOVE)
                        .text(computer)
                        .text(frontier)
                        .uint(u64::from(*keep_rooms));
                    crate::node::computer::RemovalRoom::put_review(&mut e, rooms);
                }
                DaemonRequest::Stop => {
                    e.array(1).uint(T_REQ_STOP);
                }
                DaemonRequest::SessionActivity {
                    node,
                    session,
                    bodies,
                    call,
                } => {
                    e.array(5)
                        .uint(T_REQ_SESSION_ACTIVITY)
                        .text(node.as_str())
                        .text(session);
                    put_texts(&mut e, bodies);
                    match call {
                        None => {
                            e.array(0);
                        }
                        Some(c) => {
                            e.array(1);
                            put_call(&mut e, c);
                        }
                    }
                }
                DaemonRequest::SessionAsk {
                    node,
                    session,
                    body,
                    call,
                    transcript,
                } => {
                    e.array(6)
                        .uint(T_REQ_SESSION_ASK)
                        .text(node.as_str())
                        .text(session)
                        .text(body);
                    put_call(&mut e, call);
                    e.text(transcript);
                }
            },
        }
        Zeroizing::new(e.finish())
    }

    /// Parse a client's opening frame.
    ///
    /// # Errors
    /// [`Error::MalformedIpc`] for anything that is not exactly one opening.
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(b);
        let n = d.array().map_err(malformed("ipc opening"))?;
        let tag = d.uint().map_err(malformed("ipc opening tag"))?;
        let out = match (tag, n) {
            (T_USE, 5) => {
                let node = name(&mut d, "ipc use node")?;
                let attach = match d.uint().map_err(malformed("ipc use attach"))? {
                    ATTACH_NO => AttachMode::No,
                    ATTACH_HOLD => AttachMode::Hold,
                    _ => return Err(Error::MalformedIpc("ipc use attach")),
                };
                let passphrase = secret(&mut d, "ipc use passphrase")?;
                let anchors = texts(&mut d, "ipc use anchors")?;
                Opening::Use(UseNode {
                    node,
                    attach,
                    passphrase,
                    anchors,
                })
            }
            (T_USE_EXISTING, 4) => Opening::Use(UseNode {
                node: name(&mut d, "ipc use node")?,
                attach: AttachMode::Existing {
                    attachment: attachment(&mut d, "ipc use attachment")?,
                    hold: flag(&mut d, "ipc use hold")?,
                },
                passphrase: None,
                anchors: Vec::new(),
            }),
            (T_REQ_NODES, 1) => Opening::Daemon(DaemonRequest::Nodes),
            (T_REQ_ATTACH, 6) => {
                let node = name(&mut d, "ipc attach node")?;
                let passphrase = secret(&mut d, "ipc attach passphrase")?;
                let keep = match d.array().map_err(malformed("ipc attach keep"))? {
                    0 => None,
                    1 => {
                        let p = text(&mut d, "ipc attach keep")?;
                        Some(if p.is_empty() {
                            KeepSource::None
                        } else {
                            KeepSource::File(p.into())
                        })
                    }
                    2 => {
                        if text(&mut d, "ipc attach keep")? != "keychain" {
                            return Err(Error::MalformedIpc("ipc attach keep"));
                        }
                        Some(KeepSource::Keychain(text(&mut d, "ipc attach keep")?))
                    }
                    _ => return Err(Error::MalformedIpc("ipc attach keep")),
                };
                let n = d.array().map_err(malformed("ipc attach rooms"))?;
                let mut rooms = Vec::with_capacity(n.min(256));
                for _ in 0..n {
                    rooms.push(Zeroizing::new(text(&mut d, "ipc attach room passphrase")?));
                }
                let anchors = texts(&mut d, "ipc attach anchors")?;
                Opening::Daemon(DaemonRequest::Attach {
                    node,
                    passphrase,
                    keep,
                    rooms,
                    anchors,
                })
            }
            (T_REQ_DETACH, 2) => Opening::Daemon(DaemonRequest::Detach {
                node: name(&mut d, "ipc detach node")?,
            }),
            (T_REQ_DETACH_FOR_RENAME, 2) => Opening::Daemon(DaemonRequest::DetachForRename {
                node: name(&mut d, "ipc detach node")?,
            }),
            (T_REQ_RENAME_NODE, 3) => Opening::Daemon(DaemonRequest::RenameNode {
                old: name(&mut d, "ipc rename node old")?,
                new: name(&mut d, "ipc rename node new")?,
            }),
            (T_REQ_UNKEEP, 2) => Opening::Daemon(DaemonRequest::Unkeep {
                node: name(&mut d, "ipc unkeep node")?,
            }),
            (T_REQ_SESSION_END, 4) => Opening::Daemon(DaemonRequest::SessionEnd {
                node: name(&mut d, "ipc session end node")?,
                session: text(&mut d, "ipc session end session")?,
                reason: text(&mut d, "ipc session end reason")?,
            }),
            (T_REQ_SESSION_END_NATIVE, 5) => Opening::Daemon(DaemonRequest::SessionEndNative {
                node: name(&mut d, "ipc native session end node")?,
                session: text(&mut d, "ipc native session end session")?,
                reason: text(&mut d, "ipc native session end reason")?,
                native: native_proof(&mut d)?,
            }),
            (T_REQ_SESSION_ROOM, 4) => Opening::Daemon(DaemonRequest::SessionRoom {
                node: name(&mut d, "ipc session room node")?,
                session: text(&mut d, "ipc session room session")?,
                room: text(&mut d, "ipc session room room")?,
            }),
            (T_REQ_SESSION_ROOM_NATIVE, 5) => {
                let node = name(&mut d, "ipc native session room node")?;
                let session = text(&mut d, "ipc native session room session")?;
                let room = text(&mut d, "ipc native session room room")?;
                let native = native_proof(&mut d)?;
                Opening::Daemon(DaemonRequest::SessionRoomNative {
                    node,
                    session,
                    room,
                    native,
                })
            }
            (T_REQ_SESSION_REGISTER, 6) => {
                let node = name(&mut d, "ipc session register node")?;
                let session = text(&mut d, "ipc session register session")?;
                let record = text(&mut d, "ipc session register record")?;
                let link = text(&mut d, "ipc session register join link")?;
                let pass = secret(&mut d, "ipc session register join passphrase")?;
                Opening::Daemon(DaemonRequest::SessionRegister {
                    node,
                    session,
                    record,
                    join: (!link.is_empty()).then(|| (link, pass.unwrap_or_default())),
                })
            }
            (T_REQ_ROOM_ASKS, 1) => Opening::Daemon(DaemonRequest::RoomAsks),
            (T_REQ_ROOM_BIND, 4) => Opening::Daemon(DaemonRequest::RoomBind {
                dir: text(&mut d, "ipc room bind dir")?,
                link: text(&mut d, "ipc room bind link")?,
                passphrase: secret(&mut d, "ipc room bind passphrase")?.unwrap_or_default(),
            }),
            (T_REQ_ROOM_DECLINE, 2) => Opening::Daemon(DaemonRequest::RoomDecline {
                dir: text(&mut d, "ipc room decline dir")?,
            }),
            (T_REQ_ROOM_DECISION, 2) => Opening::Daemon(DaemonRequest::RoomDecision {
                dir: text(&mut d, "ipc room decision dir")?,
            }),
            (T_REQ_ROOM_DECISION_EXPLICIT, 2) => {
                Opening::Daemon(DaemonRequest::RoomDecisionExplicit {
                    dir: text(&mut d, "ipc explicit room decision dir")?,
                })
            }
            (T_REQ_ROOM_DECISION_CANCEL, 2) => Opening::Daemon(DaemonRequest::RoomDecisionCancel {
                token: text(&mut d, "ipc room decision token")?,
            }),
            (T_REQ_ROOM_REPLACE, 5) => Opening::Daemon(DaemonRequest::RoomReplace {
                token: text(&mut d, "ipc room replacement token")?,
                link: text(&mut d, "ipc room replacement link")?,
                passphrase: secret(&mut d, "ipc room replacement passphrase")?.unwrap_or_default(),
                node: text(&mut d, "ipc room replacement node")?,
            }),
            (T_REQ_ROOM_ANSWER_BIND, 5) => Opening::Daemon(DaemonRequest::RoomAnswerBind {
                dir: text(&mut d, "ipc room answer dir")?,
                token: text(&mut d, "ipc room answer token")?,
                link: text(&mut d, "ipc room answer link")?,
                passphrase: secret(&mut d, "ipc room answer passphrase")?.unwrap_or_default(),
            }),
            (T_REQ_STATUS, 1) => Opening::Daemon(DaemonRequest::Status),
            (T_REQ_ANCHORS, 1) => Opening::Daemon(DaemonRequest::Anchors),
            (T_REQ_ANCHOR_SEARCH, 1) => Opening::Daemon(DaemonRequest::AnchorSearch),
            (T_REQ_ANCHOR_ADD, 2) => Opening::Daemon(DaemonRequest::AnchorAdd {
                input: text(&mut d, "ipc anchor input")?,
            }),
            (T_REQ_ANCHOR_RESOLVE, 2) => Opening::Daemon(DaemonRequest::AnchorResolve {
                input: text(&mut d, "ipc anchor lookup input")?,
            }),
            (T_REQ_ANCHOR_REMOVE, 2) => Opening::Daemon(DaemonRequest::AnchorRemove {
                fingerprint: fp(&mut d, "ipc anchor fingerprint")?
                    .ok_or(Error::MalformedIpc("ipc anchor fingerprint"))?,
            }),
            (T_REQ_METRICS, 1) => Opening::Daemon(DaemonRequest::Metrics),
            (T_REQ_SUBSCRIBE, 1) => Opening::Daemon(DaemonRequest::Subscribe),
            (T_REQ_COMPUTER_BINDING, 5) => Opening::Daemon(DaemonRequest::ComputerBinding {
                action: text(&mut d, "binding action")?,
                node: text(&mut d, "node fingerprint")?,
                destination: text(&mut d, "destination computer")?,
                frontier: text(&mut d, "computer frontier")?,
            }),
            (T_REQ_COMPUTER_PERSONAL, 2) => Opening::Daemon(DaemonRequest::ComputerPersonal {
                node: text(&mut d, "selected node")?,
            }),
            (T_REQ_COMPUTER_PHONE, 3) => Opening::Daemon(DaemonRequest::ComputerPhone {
                phone: text(&mut d, "phone fingerprint")?,
                name: text(&mut d, "phone name")?,
            }),
            (T_REQ_COMPUTER_PHONE_REMOVE, 2) => {
                Opening::Daemon(DaemonRequest::ComputerPhoneRemove {
                    phone: text(&mut d, "phone fingerprint")?,
                })
            }
            (T_REQ_COMPUTER_REMOVE, 5) => Opening::Daemon(DaemonRequest::ComputerRemove {
                computer: text(&mut d, "computer fingerprint")?,
                frontier: text(&mut d, "computer frontier")?,
                keep_rooms: match d.uint()? {
                    0 => false,
                    1 => true,
                    _ => return Err(Error::MalformedIpc("computer removal choice")),
                },
                rooms: crate::node::computer::RemovalRoom::read_review(&mut d)?,
            }),
            (T_REQ_COMPUTER_STATUS, 1) => Opening::Daemon(DaemonRequest::ComputerStatus),
            (T_REQ_COMPUTER_NODE_STATUS, 3) => Opening::Daemon(DaemonRequest::ComputerNodeStatus {
                computer: fp(&mut d, "diagnostic computer")?,
                target: d
                    .bytes()?
                    .try_into()
                    .map_err(|_| Error::MalformedIpc("diagnostic target"))?,
            }),
            (T_REQ_COMPUTER_BEGIN, 1) => Opening::Daemon(DaemonRequest::ComputerBegin),
            (T_REQ_COMPUTER_PREVIEW, 2) => Opening::Daemon(DaemonRequest::ComputerPreview {
                link: Zeroizing::new(text(&mut d, "computer pairing link")?),
            }),
            (T_REQ_COMPUTER_APPROVE, 2) => Opening::Daemon(DaemonRequest::ComputerApprove {
                operation: text(&mut d, "computer approval")?,
            }),
            (T_REQ_COMPUTER_CANCEL, 2) => Opening::Daemon(DaemonRequest::ComputerCancel {
                operation: text(&mut d, "computer cancellation")?,
            }),
            (T_REQ_STOP, 1) => Opening::Daemon(DaemonRequest::Stop),
            (T_REQ_SESSION_ACTIVITY, 5) => {
                let node = name(&mut d, "ipc session activity node")?;
                let session = text(&mut d, "ipc session activity session")?;
                if session.is_empty() || session.len() > crate::node::content::MAX_SESSION_ID_LEN {
                    return Err(Error::MalformedIpc("ipc session activity session"));
                }
                let count = d
                    .array()
                    .map_err(malformed("ipc session activity bodies"))?;
                if count > crate::node::session_ingress::MAX_BATCH_ITEMS {
                    return Err(Error::SizeLimitExceeded("Session activity batch"));
                }
                let mut bodies = Vec::with_capacity(count);
                let mut bytes = 0usize;
                for _ in 0..count {
                    let body = d.text().map_err(malformed("ipc session activity body"))?;
                    bytes = bytes
                        .checked_add(body.len())
                        .ok_or(Error::SizeLimitExceeded("Session activity batch"))?;
                    if bytes > crate::node::session_ingress::MAX_BATCH_BYTES {
                        return Err(Error::SizeLimitExceeded("Session activity batch"));
                    }
                    bodies.push(body.to_owned());
                }
                let call = match d.array().map_err(malformed("ipc session activity call"))? {
                    0 => None,
                    1 => Some(call(&mut d)?),
                    _ => return Err(Error::MalformedIpc("ipc session activity call")),
                };
                Opening::Daemon(DaemonRequest::SessionActivity {
                    node,
                    session,
                    bodies,
                    call,
                })
            }
            (T_REQ_SESSION_ASK, 6) => Opening::Daemon(DaemonRequest::SessionAsk {
                node: name(&mut d, "ipc session ask node")?,
                session: text(&mut d, "ipc session ask session")?,
                body: text(&mut d, "ipc session ask body")?,
                call: call(&mut d)?,
                transcript: text(&mut d, "ipc session ask transcript")?,
            }),
            _ => return Err(Error::MalformedIpc("ipc opening tag")),
        };
        d.finish().map_err(malformed("ipc opening trailing"))?;
        Ok(out)
    }
}

impl DaemonFrame {
    /// Canonical CBOR body (unframed).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        match self {
            DaemonFrame::Hello {
                protocol,
                version,
                pid,
                attached,
            } => {
                e.array(5)
                    .uint(T_DAEMON_HELLO)
                    .uint(*protocol)
                    .text(version)
                    .uint(u64::from(*pid));
                put_infos(&mut e, attached);
            }
            DaemonFrame::Using {
                node,
                me,
                attachment,
                notes,
            } => {
                e.array(5).uint(T_USING).text(node.as_str());
                put_fp(&mut e, me.as_ref());
                put_texts(&mut e, notes);
                e.bytes(attachment);
            }
            DaemonFrame::Refused(r) => {
                e.array(2).uint(T_REFUSED);
                put_refusal(&mut e, r);
            }
            DaemonFrame::Nodes(v) => {
                e.array(2).uint(T_NODES);
                put_infos(&mut e, v);
            }
            DaemonFrame::Attached(i, notes) => {
                e.array(3).uint(T_ATTACHED_INFO);
                put_info(&mut e, i);
                put_texts(&mut e, notes);
            }
            DaemonFrame::ComputerStatus(json) => {
                e.array(2).uint(T_COMPUTER_STATUS).text(json);
            }
            DaemonFrame::ComputerNodeStatus(status) => {
                e.array(4)
                    .uint(T_COMPUTER_NODE_STATUS)
                    .bytes(&status.computer)
                    .bytes(&status.target);
                status.result.encode(&mut e);
            }
            DaemonFrame::ComputerFailed(why) => {
                e.array(2).uint(T_COMPUTER_FAILED).text(why);
            }
            DaemonFrame::SessionActivity(outcome) => match outcome {
                SessionAdmission::Committed { first, last } => {
                    e.array(4)
                        .uint(T_SESSION_ACTIVITY)
                        .uint(0)
                        .uint(*first)
                        .uint(*last);
                }
                SessionAdmission::Held(why) => {
                    e.array(3).uint(T_SESSION_ACTIVITY).uint(1).text(why);
                }
                SessionAdmission::Refused(why) => {
                    e.array(3).uint(T_SESSION_ACTIVITY).uint(2).text(why);
                }
                SessionAdmission::Skipped => {
                    e.array(2).uint(T_SESSION_ACTIVITY).uint(3);
                }
                SessionAdmission::Unconfirmed(why) => {
                    e.array(3).uint(T_SESSION_ACTIVITY).uint(4).text(why);
                }
            },
            DaemonFrame::Ok => {
                e.array(1).uint(T_DAEMON_OK);
            }
            DaemonFrame::SessionRegistered {
                info,
                room,
                new,
                joining,
            } => {
                e.array(5).uint(T_SESSION_REGISTERED);
                put_info(&mut e, info);
                e.text(room.as_deref().unwrap_or_default())
                    .uint(u64::from(*new))
                    .text(joining.as_deref().unwrap_or_default());
            }
            DaemonFrame::SessionEnded {
                was_registered,
                detached,
            } => {
                e.array(3)
                    .uint(T_SESSION_ENDED)
                    .uint(u64::from(*was_registered))
                    .uint(u64::from(*detached));
            }
            DaemonFrame::SessionAnswer(a) => {
                // An absent answer is the empty text: the arity stays fixed (ADR-008).
                e.array(2)
                    .uint(T_SESSION_ANSWER)
                    .text(a.as_deref().unwrap_or(""));
            }
            DaemonFrame::RoomAsks(asks) => {
                e.array(2).uint(T_ROOM_ASKS).array(asks.len());
                for a in asks {
                    e.array(3)
                        .text(&a.dir)
                        .text(&a.room)
                        .array(a.sessions.len());
                    for s in &a.sessions {
                        e.array(3)
                            .text(s.node.as_str())
                            .text(&s.session)
                            .text(&s.harness);
                    }
                }
            }
            DaemonFrame::RoomAnswer { done, said } => {
                e.array(3).uint(T_ROOM_ANSWER).uint(u64::from(*done));
                put_texts(&mut e, said);
            }
            DaemonFrame::RoomDecision {
                token,
                target,
                source,
                room,
            } => {
                e.array(5)
                    .uint(T_ROOM_DECISION)
                    .text(token)
                    .text(target)
                    .text(source)
                    .text(room);
            }
            DaemonFrame::Status(s) => {
                e.array(6)
                    .uint(T_DAEMON_STATUS)
                    .text(&s.version)
                    .uint(u64::from(s.pid))
                    .text(&s.listen);
                put_infos(&mut e, &s.nodes);
                e.uint(s.panics);
            }
            DaemonFrame::Anchors(anchors) => {
                e.array(2).uint(T_ANCHORS).array(anchors.len());
                for anchor in anchors {
                    e.array(4).bytes(&anchor.fingerprint);
                    put_texts(&mut e, &anchor.addresses);
                    e.array(anchor.sources.len());
                    for source in &anchor.sources {
                        match source {
                            AnchorSource::AddedByHand => {
                                e.array(1).uint(0);
                            }
                            AnchorSource::Room { room, name, stale } => {
                                e.array(4)
                                    .uint(1)
                                    .bytes(room)
                                    .text(name)
                                    .uint(u64::from(*stale));
                            }
                        }
                    }
                    if let Some(reach) = &anchor.reach {
                        e.array(3).uint(u64::from(reach.connected));
                        e.uint(reach.last_reached_ms.unwrap_or(0));
                        e.uint(reach.unreached_since_ms.unwrap_or(0));
                    } else {
                        e.array(0);
                    }
                }
            }
            DaemonFrame::AnchorFailed(why) => {
                e.array(2).uint(T_ANCHOR_FAILED).text(why);
            }
            DaemonFrame::AnchorsFound(anchors) => {
                e.array(2).uint(T_ANCHORS_FOUND).bytes(&anchors.to_bytes());
            }
            DaemonFrame::Metrics(text) => {
                e.array(2).uint(T_METRICS).text(text);
            }
            DaemonFrame::Event(ev) => {
                e.array(2).uint(T_DAEMON_EVENT);
                match ev {
                    DaemonEvent::Attached { node, fingerprint } => {
                        e.array(3).uint(T_EV_ATTACHED).text(node.as_str());
                        put_fp(&mut e, fingerprint.as_ref());
                    }
                    DaemonEvent::Detached { node, cause } => {
                        e.array(3).uint(T_EV_DETACHED).text(node.as_str());
                        put_cause(&mut e, cause);
                    }
                }
            }
        }
        e.finish()
    }

    /// Parse one frame the daemon sent.
    ///
    /// # Errors
    /// [`Error::MalformedIpc`] for anything that is not exactly one daemon frame. A node-level
    /// `Hello` (protocol 8 and before) is malformed here: an older daemon is not this one.
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(b);
        let n = d.array().map_err(malformed("ipc daemon frame"))?;
        let tag = d.uint().map_err(malformed("ipc daemon frame tag"))?;
        let out = match (tag, n) {
            (T_DAEMON_HELLO, 5) => {
                let protocol = d.uint().map_err(malformed("ipc daemon hello protocol"))?;
                let version = text(&mut d, "ipc daemon hello version")?;
                let pid = u32::try_from(d.uint().map_err(malformed("ipc daemon hello pid"))?)
                    .map_err(|_| Error::MalformedIpc("ipc daemon hello pid"))?;
                let attached = infos(&mut d)?;
                DaemonFrame::Hello {
                    protocol,
                    version,
                    pid,
                    attached,
                }
            }
            (T_USING, 5) => DaemonFrame::Using {
                node: name(&mut d, "ipc using node")?,
                me: fp(&mut d, "ipc using identity")?,
                notes: texts(&mut d, "ipc using notes")?,
                attachment: attachment(&mut d, "ipc using attachment")?,
            },
            (T_REFUSED, 2) => DaemonFrame::Refused(refusal(&mut d)?),
            (T_NODES, 2) => DaemonFrame::Nodes(infos(&mut d)?),
            (T_ANCHORS, 2) => {
                let n = d.array().map_err(malformed("ipc anchors"))?;
                let mut anchors = Vec::with_capacity(n.min(256));
                for _ in 0..n {
                    if d.array().map_err(malformed("ipc anchor"))? != 4 {
                        return Err(Error::MalformedIpc("ipc anchor arity"));
                    }
                    let fingerprint = fp(&mut d, "ipc anchor fingerprint")?
                        .ok_or(Error::MalformedIpc("ipc anchor fingerprint"))?;
                    let addresses = texts(&mut d, "ipc anchor addresses")?;
                    let m = d.array().map_err(malformed("ipc anchor sources"))?;
                    let mut sources = Vec::with_capacity(m.min(256));
                    for _ in 0..m {
                        let arity = d.array().map_err(malformed("ipc anchor source"))?;
                        let tag = d.uint().map_err(malformed("ipc anchor source tag"))?;
                        sources.push(match (tag, arity) {
                            (0, 1) => AnchorSource::AddedByHand,
                            (1, 4) => AnchorSource::Room {
                                room: fp(&mut d, "ipc anchor source room")?
                                    .ok_or(Error::MalformedIpc("ipc anchor source room"))?,
                                name: text(&mut d, "ipc anchor source room name")?,
                                stale: match d
                                    .uint()
                                    .map_err(malformed("ipc anchor source freshness"))?
                                {
                                    0 => false,
                                    1 => true,
                                    _ => {
                                        return Err(Error::MalformedIpc(
                                            "ipc anchor source freshness",
                                        ))
                                    }
                                },
                            },
                            _ => return Err(Error::MalformedIpc("ipc anchor source")),
                        });
                    }
                    let reach = match d.array().map_err(malformed("ipc anchor reach"))? {
                        0 => None,
                        3 => {
                            let connected = match d.uint()? {
                                0 => false,
                                1 => true,
                                _ => return Err(Error::MalformedIpc("ipc anchor connected")),
                            };
                            let reached = d.uint()?;
                            let unreached = d.uint()?;
                            Some(AnchorReach {
                                connected,
                                last_reached_ms: (reached != 0).then_some(reached),
                                unreached_since_ms: (unreached != 0).then_some(unreached),
                            })
                        }
                        _ => return Err(Error::MalformedIpc("ipc anchor reach")),
                    };
                    anchors.push(AnchorInfo {
                        fingerprint,
                        addresses,
                        sources,
                        reach,
                    });
                }
                DaemonFrame::Anchors(anchors)
            }
            (T_ATTACHED_INFO, 3) => {
                DaemonFrame::Attached(info(&mut d)?, texts(&mut d, "ipc attached notes")?)
            }
            (T_ANCHOR_FAILED, 2) => DaemonFrame::AnchorFailed(text(&mut d, "anchor failure")?),
            (T_ANCHORS_FOUND, 2) => DaemonFrame::AnchorsFound(
                crate::nat::bootstrap::BootstrapSet::from_bytes(d.bytes()?)?,
            ),
            (T_COMPUTER_STATUS, 2) => DaemonFrame::ComputerStatus(text(&mut d, "computer status")?),
            (T_COMPUTER_NODE_STATUS, 4) => {
                DaemonFrame::ComputerNodeStatus(crate::node::computer::ComputerNodeStatus {
                    computer: d
                        .bytes()?
                        .try_into()
                        .map_err(|_| Error::MalformedIpc("diagnostic computer"))?,
                    target: d
                        .bytes()?
                        .try_into()
                        .map_err(|_| Error::MalformedIpc("diagnostic target"))?,
                    result: crate::node::computer::NodeDiagnostic::decode(&mut d)?,
                })
            }
            (T_COMPUTER_FAILED, 2) => {
                DaemonFrame::ComputerFailed(text(&mut d, "computer refusal")?)
            }
            (T_SESSION_ACTIVITY, n @ (2..=4)) => {
                let kind = d.uint().map_err(malformed("ipc Session admission"))?;
                let outcome = match (kind, n) {
                    (0, 4) => {
                        let first = d.uint().map_err(malformed("ipc Session first sequence"))?;
                        let last = d.uint().map_err(malformed("ipc Session last sequence"))?;
                        if first == 0 || last < first {
                            return Err(Error::MalformedIpc("ipc Session sequence range"));
                        }
                        SessionAdmission::Committed { first, last }
                    }
                    (1, 3) => SessionAdmission::Held(text(&mut d, "ipc Session held")?),
                    (2, 3) => SessionAdmission::Refused(text(&mut d, "ipc Session refused")?),
                    (3, 2) => SessionAdmission::Skipped,
                    (4, 3) => {
                        SessionAdmission::Unconfirmed(text(&mut d, "ipc Session unconfirmed")?)
                    }
                    _ => return Err(Error::MalformedIpc("ipc Session admission kind")),
                };
                DaemonFrame::SessionActivity(outcome)
            }
            (T_DAEMON_OK, 1) => DaemonFrame::Ok,
            (T_SESSION_REGISTERED, 5) => {
                let info = info(&mut d)?;
                let room = text(&mut d, "ipc session registered room")?;
                let new = flag(&mut d, "ipc session registered new")?;
                let joining = text(&mut d, "ipc session registered joining")?;
                DaemonFrame::SessionRegistered {
                    info,
                    room: (!room.is_empty()).then_some(room),
                    new,
                    joining: (!joining.is_empty()).then_some(joining),
                }
            }
            (T_SESSION_ENDED, 3) => DaemonFrame::SessionEnded {
                was_registered: flag(&mut d, "ipc session ended registered")?,
                detached: flag(&mut d, "ipc session ended detached")?,
            },
            (T_SESSION_ANSWER, 2) => {
                let a = text(&mut d, "ipc session answer")?;
                DaemonFrame::SessionAnswer((!a.is_empty()).then_some(a))
            }
            (T_DAEMON_STATUS, 6) => {
                let version = text(&mut d, "ipc daemon status version")?;
                let pid = u32::try_from(d.uint().map_err(malformed("ipc daemon status pid"))?)
                    .map_err(|_| Error::MalformedIpc("ipc daemon status pid"))?;
                let listen = text(&mut d, "ipc daemon status listen")?;
                let nodes = infos(&mut d)?;
                let panics = d.uint().map_err(malformed("ipc daemon status panics"))?;
                DaemonFrame::Status(DaemonStatus {
                    version,
                    pid,
                    listen,
                    nodes,
                    panics,
                })
            }
            (T_ROOM_ASKS, 2) => {
                let n = d.array().map_err(malformed("ipc room asks"))?;
                let mut asks = Vec::with_capacity(n.min(256));
                for _ in 0..n {
                    if d.array().map_err(malformed("ipc room ask"))? != 3 {
                        return Err(Error::MalformedIpc("ipc room ask"));
                    }
                    let dir = text(&mut d, "ipc room ask dir")?;
                    let room = text(&mut d, "ipc room ask room")?;
                    let m = d.array().map_err(malformed("ipc room ask sessions"))?;
                    let mut sessions = Vec::with_capacity(m.min(256));
                    for _ in 0..m {
                        if d.array().map_err(malformed("ipc room ask session"))? != 3 {
                            return Err(Error::MalformedIpc("ipc room ask session"));
                        }
                        sessions.push(AskingSession {
                            node: name(&mut d, "ipc room ask node")?,
                            session: text(&mut d, "ipc room ask session")?,
                            harness: text(&mut d, "ipc room ask harness")?,
                        });
                    }
                    asks.push(RoomAsk {
                        dir,
                        room,
                        sessions,
                    });
                }
                DaemonFrame::RoomAsks(asks)
            }
            (T_ROOM_ANSWER, 3) => DaemonFrame::RoomAnswer {
                done: flag(&mut d, "ipc room answer done")?,
                said: texts(&mut d, "ipc room answer said")?,
            },
            (T_ROOM_DECISION, 5) => DaemonFrame::RoomDecision {
                token: text(&mut d, "ipc room decision token")?,
                target: text(&mut d, "ipc room decision target")?,
                source: text(&mut d, "ipc room decision source")?,
                room: text(&mut d, "ipc room decision room")?,
            },
            (T_METRICS, 2) => DaemonFrame::Metrics(text(&mut d, "ipc metrics")?),
            (T_DAEMON_EVENT, 2) => {
                let n = d.array().map_err(malformed("ipc daemon event"))?;
                let tag = d.uint().map_err(malformed("ipc daemon event tag"))?;
                DaemonFrame::Event(match (tag, n) {
                    (T_EV_ATTACHED, 3) => DaemonEvent::Attached {
                        node: name(&mut d, "ipc event node")?,
                        fingerprint: fp(&mut d, "ipc event fingerprint")?,
                    },
                    (T_EV_DETACHED, 3) => DaemonEvent::Detached {
                        node: name(&mut d, "ipc event node")?,
                        cause: cause(&mut d)?,
                    },
                    _ => return Err(Error::MalformedIpc("ipc daemon event tag")),
                })
            }
            _ => return Err(Error::MalformedIpc("ipc daemon frame tag")),
        };
        d.finish().map_err(malformed("ipc daemon frame trailing"))?;
        Ok(out)
    }
}

// ---- client ------------------------------------------------------------------------------------

/// A connection to the daemon that has read its hello and not yet sent its opening.
#[derive(Debug)]
pub struct DaemonClient {
    /// The connection.
    pub(crate) stream: tokio::net::UnixStream,
    /// The daemon's version.
    pub version: String,
    /// The daemon's process id.
    pub pid: u32,
    /// The nodes attached when it greeted (ADR-026 C-3's second step).
    pub attached: Vec<NodeInfo>,
}

/// A daemon's greeting, read without sending it any request. Used to restart an older local
/// daemon: the connection is already closed when this value is returned.
#[derive(Debug)]
pub struct DaemonGreeting {
    /// The protocol advertised in this greeting, not permission to issue requests.
    pub protocol: u64,
    /// Its release.
    pub version: String,
    /// The process serving the checked, own-user socket.
    pub pid: u32,
    /// Nodes it greeted with.
    pub attached: Vec<NodeInfo>,
}

/// An authenticated daemon greeting whose connection stays held without a request capability.
/// Keeping the stream prevents a detached replacement from retiring while its nodes prepare.
#[derive(Debug)]
pub struct DaemonObservation {
    stream: tokio::net::UnixStream,
    /// The advertised control protocol; callers deciding readiness must check it.
    pub protocol: u64,
    /// The daemon's release.
    pub version: String,
    /// The process serving the checked, own-user socket.
    pub pid: u32,
    /// Nodes attached when it greeted.
    pub attached: Vec<NodeInfo>,
}

impl DaemonObservation {
    /// Use this exact authenticated connection for requests, without opening another peer.
    ///
    /// # Errors
    /// The held daemon uses a different control protocol.
    pub fn into_client(self) -> Result<DaemonClient> {
        if self.protocol != crate::node::ipc::PROTOCOL_VERSION {
            return Err(Error::Ipc(crate::error::IpcHandshake::Protocol {
                mine: crate::node::ipc::PROTOCOL_VERSION,
                theirs: self.protocol,
            }));
        }
        Ok(DaemonClient {
            stream: self.stream,
            version: self.version,
            pid: self.pid,
            attached: self.attached,
        })
    }
}

impl DaemonClient {
    /// Observe a local daemon without sending it anything, including across release versions.
    /// The returned value holds no connection and cannot issue a request.
    pub async fn observe(path: &std::path::Path) -> Result<DaemonGreeting> {
        let d = Self::observe_held(path).await?;
        Ok(DaemonGreeting {
            protocol: d.protocol,
            version: d.version,
            pid: d.pid,
            attached: d.attached,
        })
    }

    /// Observe a local daemon across release versions while retaining its connection.
    /// The updater holds this greeting while it waits for remembered nodes, so a newly
    /// restarted detached daemon with no Ready node cannot retire as idle underneath it.
    pub async fn observe_held(path: &std::path::Path) -> Result<DaemonObservation> {
        // An observer may already own restart admission; only ordinary clients wait for it.
        let d = Self::greet(path, None, false).await?;
        // A restart may signal this process. Bind the Hello pid to the kernel's peer identity,
        // rather than trusting a number supplied in the greeting or in a stale lock file.
        let peer = d
            .stream
            .peer_cred()
            .ok()
            .and_then(|c| c.pid())
            .and_then(|p| u32::try_from(p).ok());
        if peer != Some(d.pid) {
            return Err(Error::Ipc(crate::error::IpcHandshake::NotYours {
                detail: "the daemon's process id does not match its control socket".into(),
            }));
        }
        Ok(d)
    }
    /// Connect to the daemon's socket at `path`, checked as this user's own, and read its hello
    /// within [`crate::node::ipc::ANSWER_WITHIN`].
    ///
    /// # Errors
    /// [`crate::error::IpcHandshake`] if nothing is there, it is not this user's, it closes before
    /// greeting, greets with another protocol, or greets with something that is not a daemon's
    /// hello (a node of protocol 8 or before).
    pub async fn open(path: &std::path::Path) -> Result<Self> {
        Self::open_noting(path, None).await
    }

    /// [`DaemonClient::open`], calling `waiting` once if the daemon has not greeted within
    /// [`crate::node::profile::LOCK_PATIENCE`], so the caller can say so where its user will see it.
    ///
    /// **A wait for the daemon is never silent** (V210-100, ADR-026): a daemon busy migrating or
    /// attaching a node, or one stopped (Ctrl-Z), takes the connection and greets only when it can;
    /// a client that waited with nothing on the screen looked hung, for up to
    /// [`crate::node::ipc::ANSWER_WITHIN`].
    ///
    /// # Errors
    /// As [`DaemonClient::open`].
    pub async fn open_noting(path: &std::path::Path, waiting: Option<fn()>) -> Result<Self> {
        let daemon = Self::greet(path, waiting, true).await?;
        if daemon.protocol != crate::node::ipc::PROTOCOL_VERSION {
            return Err(Error::Ipc(crate::error::IpcHandshake::Protocol {
                mine: crate::node::ipc::PROTOCOL_VERSION,
                theirs: daemon.protocol,
            }));
        }
        Ok(Self {
            stream: daemon.stream,
            version: daemon.version,
            pid: daemon.pid,
            attached: daemon.attached,
        })
    }

    async fn greet(
        path: &std::path::Path,
        waiting: Option<fn()>,
        wait_for_restart: bool,
    ) -> Result<DaemonObservation> {
        use crate::error::IpcHandshake;
        use crate::node::ipc::{connect_own, read_frame, silent, ANSWER_WITHIN, PROTOCOL_VERSION};
        let mut unreachable = None;
        let answer = {
            let greeted = tokio::time::timeout(ANSWER_WITHIN, async {
                let mut restart = None;
                let mut stream = loop {
                    match connect_own(path).await {
                        Ok(stream) => break stream,
                        Err(error @ Error::Ipc(IpcHandshake::Unreachable { .. }))
                            if wait_for_restart =>
                        {
                            // A replacement owns admission before stopping the old daemon. Readers
                            // wait for its socket too, without starting a competing daemon.
                            if restart.is_none() {
                                restart = match std::fs::File::open(
                                    path.with_file_name("restart-lock"),
                                ) {
                                    Ok(file) => Some(file),
                                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                                        return Err(error)
                                    }
                                    Err(e) => {
                                        return Err(Error::Ipc(IpcHandshake::Refused {
                                            reason: format!("cannot check the daemon restart: {e}"),
                                        }))
                                    }
                                };
                            }
                            let Some(file) = restart.as_ref() else {
                                return Err(error);
                            };
                            match file.try_lock_shared() {
                                Ok(()) => break connect_own(path).await?,
                                Err(std::fs::TryLockError::WouldBlock) => {}
                                Err(std::fs::TryLockError::Error(e)) => {
                                    return Err(Error::Ipc(IpcHandshake::Refused {
                                        reason: format!("cannot check the daemon restart: {e}"),
                                    }))
                                }
                            }
                            unreachable = Some(error);
                            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        }
                        Err(error) => return Err(error),
                    }
                };
                unreachable = None;
                let hello = read_frame(&mut stream).await?;
                Ok::<_, Error>((stream, hello))
            });
            tokio::pin!(greeted);
            tokio::select! {
                out = &mut greeted => out,
                () = tokio::time::sleep(crate::node::profile::LOCK_PATIENCE), if waiting.is_some() => {
                    if let Some(say) = waiting {
                        say();
                    }
                    greeted.await
                }
            }
        };
        let (stream, hello) = answer.map_err(|_| unreachable.unwrap_or_else(silent))??;
        let Some(hello) = hello else {
            return Err(Error::Ipc(IpcHandshake::ClosedBeforeHello));
        };
        // An older daemon greets with a node-level hello, which is not a daemon frame: its
        // protocol is read from it so the refusal names both versions.
        if let Ok(crate::node::ipc::Frame::Hello { protocol, .. }) =
            crate::node::ipc::Frame::from_bytes(&hello)
        {
            return Err(Error::Ipc(IpcHandshake::Protocol {
                mine: PROTOCOL_VERSION,
                theirs: protocol,
            }));
        }
        match DaemonFrame::from_bytes(&hello) {
            Ok(DaemonFrame::Hello {
                protocol,
                version,
                pid,
                attached,
            }) => Ok(DaemonObservation {
                stream,
                protocol,
                version,
                pid,
                attached,
            }),
            _ => Err(Error::Ipc(IpcHandshake::NotHello)),
        }
    }

    /// Send `request` as this connection's opening, and read the daemon's answer. After
    /// [`DaemonRequest::Subscribe`], read the events with [`DaemonClient::next`].
    ///
    /// # Errors
    /// If the connection fails or closes before an answer, or the answer is malformed.
    pub async fn request(&mut self, request: DaemonRequest) -> Result<DaemonFrame> {
        crate::node::ipc::write_reply(&mut self.stream, &Opening::Daemon(request).to_bytes())
            .await?;
        self.next()
            .await?
            .ok_or(Error::Ipc(crate::error::IpcHandshake::ClosedBeforeHello))
    }

    /// The next frame the daemon sends, or `None` once it closes the connection.
    ///
    /// # Errors
    /// If the connection fails or the frame is malformed.
    pub async fn next(&mut self) -> Result<Option<DaemonFrame>> {
        match crate::node::ipc::read_frame(&mut self.stream).await? {
            Some(b) => DaemonFrame::from_bytes(&b).map(Some),
            None => Ok(None),
        }
    }
}

/// The nodes the daemon at `path` has attached, read from its hello with a plain blocking
/// connection, so a caller with no runtime, or on a blocking thread, can ask; none when nothing
/// answers within `wait`. Nothing is sent: the hello names no secret, and a socket that is not
/// this user's is not read.
#[must_use]
pub fn attached_nodes(path: &std::path::Path, wait: std::time::Duration) -> Vec<NodeName> {
    attached_node_infos(path, wait)
        .into_iter()
        .map(|n| n.name)
        .collect()
}

/// Attached identities from the daemon's live hello. Like [`attached_nodes`], bounded and
/// read-only; an unreachable daemon supplies no selectable identity.
#[must_use]
pub fn attached_node_infos(path: &std::path::Path, wait: std::time::Duration) -> Vec<NodeInfo> {
    use std::io::Read as _;
    if crate::node::paths::check_socket_owner(path).is_err() {
        return Vec::new();
    }
    let Ok(mut s) = std::os::unix::net::UnixStream::connect(path) else {
        return Vec::new();
    };
    let _ = s.set_read_timeout(Some(wait));
    let mut len = [0u8; 4];
    if s.read_exact(&mut len).is_err() {
        return Vec::new();
    }
    let len = u32::from_be_bytes(len) as usize;
    if len > crate::node::ipc::MAX_FRAME {
        return Vec::new();
    }
    let mut body = vec![0u8; len];
    if s.read_exact(&mut body).is_err() {
        return Vec::new();
    }
    match DaemonFrame::from_bytes(&body) {
        Ok(DaemonFrame::Hello { attached, .. }) => attached
            .into_iter()
            .filter(|n| n.state == NodeState::Attached)
            .collect(),
        _ => Vec::new(),
    }
}

/// **Why a client could not reach the daemon, in the one sentence every client shows** (ADR-028
/// E-7): what failed, what to do, and the socket with the system's own reason. `node` is the node
/// the client was to act as, when it names one. The CLI and the app both say this; neither words it
/// itself.
#[must_use]
pub fn unreached(socket: &std::path::Path, node: Option<&str>, e: crate::error::Error) -> String {
    use crate::error::{Error, IpcHandshake};
    let path = socket.display();
    match e {
        // The cause stays named (#191): the OS's reason the connect failed, beside the socket.
        Error::Ipc(IpcHandshake::Unreachable { reason }) => {
            let (detached, attach) = node.map_or((String::new(), String::new()), |n| {
                (
                    format!(", so node {n} cannot be used until it starts"),
                    format!(", or `{}`", vox_text::shell::command(&["vox", "node", "unlock", "--", n])),
                )
            });
            format!(
                "no vox daemon is running for this data root{detached}.\n\
                 \x20      Start one:  vox daemon      (Vox.app starts one when it opens{attach})\n\
                 \x20      Socket: {path} ({reason})"
            )
        }
        Error::Ipc(IpcHandshake::Refused { reason }) => reason,
        Error::Ipc(h @ IpcHandshake::DaemonStopping { .. }) => h.to_string(),
        Error::Ipc(h @ IpcHandshake::ClosedBeforeHello) => {
            format!("the daemon's socket at {path} accepted, but {h}: it may be stopping. Try again.")
        }
        Error::Ipc(h) => format!("{h}. Socket: {path}"),
        other => format!("the daemon at {path} did not answer ({other}). Try again; if it still does not answer, stop it and start it again."),
    }
}
