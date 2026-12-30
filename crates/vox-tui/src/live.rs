//! The TUI's [`CoreHandle`] as a **client of the account's daemon** (ADR-026 S-4, ADR-015 1.2,
//! 9.1): it holds no node of its own and no node lock.
//!
//! [`DaemonCore`] acts as one node, named once per connection with a `Use` (C-2). It **projects**
//! what the daemon says of that node into the TUI's [`ViewModel`] and maps each UI [`Command`] onto
//! a request, blocking the (synchronous, crossterm-owning) UI thread on the daemon's answer.
//! UI-local state that is not the node's business lives here: which room is on screen, and unread
//! counts (read as scalar facts when the node's events say they changed).
//!
//! - **What is drawn** comes from a [`NodeSnapshot`] (rooms, members, consents, shares, keyring,
//!   connected peers, this node's tunnels), asked again when an event says something changed and
//!   once a second besides; and from the room on screen, read in pages once and then extended from
//!   its newest row as events say rows arrived (`Timeline`), so a frame never costs a room's
//!   whole history.
//! - **Events** come on two connections of their own, read by tasks on the runtime: the node's
//!   (a subscribed `Use` of the same node), and the daemon's (attach and detach of every node,
//!   C-4), which the header's node list is kept from.
//! - **There is no lock** (N-2): a node takes its passphrase once, when it attaches. A node that
//!   is attached is used at once; one that is not asks for its passphrase in the masked prompt and
//!   is attached with it ([`Command::Attach`]). A node the daemon detaches says so, and asks again.
//!   An identity is made here, in the client, and then attached (C-5).
//!
//! Secrets cross once, inward: a [`SecretString`] from a masked prompt goes into the `Use` or the
//! request in a zeroizing buffer and is dropped. Every outcome maps to the closed
//! [`CommandStatus`] / [`UiError`] set where the daemon's answer names a [`Fault`]; any other
//! answer is the daemon's own sentence for a person, which carries no plaintext or key.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use secrecy::{ExposeSecret, SecretString};
use vox_core::hash::Digest32;
use vox_core::node::api::{Fault, HistoryCursor, MessageRow, NodeEvent};
use vox_core::node::daemonipc::{
    AttachMode, DaemonEvent, DaemonFrame, DaemonRequest, DetachCause, Refusal, UseNode,
};
use vox_core::node::ipc::{Frame, IpcClient, Request};
use vox_core::node::link::b32_decode;
use vox_core::node::paths::{Account, NodeName};
use vox_core::node::snapshot::{KeyringState, NodeSnapshot, OpenRoomSnap, TrustOf};
use zeroize::Zeroizing;

use crate::app::CoreHandle;
use crate::viewmodel::{
    ChannelSummary, ChannelView, Command, CommandStatus, ImageView, MemberView, MessageView,
    NoticeView, QuoteView, Reachability, SyncStatus, ThreadSummaryView, ThreadView, Trust, UiError,
    ViewModel,
};
use vox_agentcomms::attention::{group, RoomGroup};

/// How often the snapshot is asked again when no event has said anything changed: connections,
/// tunnels and their last moved byte change without a room event.
const SNAPSHOT_EVERY: Duration = Duration::from_secs(1);
/// Said over a Session page whose activity index is catching up (ADR-056 D-4).
pub(crate) const CATCHING_UP: &str =
    "note: this Session's activity is catching up; it shows what is indexed so far.";

/// Events retained while the UI is busy. Producers await space without blocking the runtime;
/// upstream broadcast lag remains an explicit event and causes authoritative rereads.
const EVENT_QUEUE: usize = 256;

/// What one check of a pulled image found: its announcement, and where it stands.
type ImageCheck = (Digest32, crate::viewmodel::ImageState);

/// The largest image file the TUI hashes and draws (ADR-028 F-11): a bigger one is a file, not a
/// picture to show inline.
const MAX_DRAWN_BYTES: u64 = 64 * 1024 * 1024;

/// How much of a quoted message a reply shows: its first line, to this many characters.
const QUOTE_CHARS: usize = 80;

/// How the TUI takes its node (ADR-026 L-2, S-4; the decider's ruling of 2026-10-03): it holds it
/// implicitly, so quitting or SIGHUP drops only its hold, and a node it was the last holder of
/// detaches. A node attached by hand or with `--keep` stays attached.
const HOW_THE_TUI_ATTACHES: AttachMode = AttachMode::Hold;

/// What the event tasks tell the UI thread.
enum Ev {
    /// A node event of the node this TUI acts as.
    Node(NodeEvent),
    /// Events were dropped for this client: everything is read again.
    Lagged,
    /// The node this TUI acts as detached (L-3).
    Detached,
    /// A daemon event: some node attached or detached.
    Daemon(DaemonEvent),
    /// The daemon closed its connection: it stopped.
    DaemonGone,
    /// Completion from one independent private read; the token rejects A → B → A races.
    Attention(Box<AttentionResult>),
}

struct AttentionResult {
    token: std::sync::Arc<()>,
    selected: crate::session_cli::AttentionSelection,
    result: Result<vox_core::node::attention::Page, String>,
}

/// The node this TUI is acting as, once it is attached.
struct Conn {
    /// Requests and their answers. Holds the node while it is open (L-3, L-7).
    client: IpcClient,
    /// The node's event stream.
    events: tokio::task::JoinHandle<()>,
}

impl Drop for Conn {
    fn drop(&mut self) {
        self.events.abort();
    }
}

/// How often the TUI asks whether the daemon's `.vox` proxy runs: it changes only when the
/// daemon starts or its port is taken, so not with every snapshot.
const PROXY_EVERY: Duration = Duration::from_secs(5);

/// One complete Session row as the currently displayed page presents it. Its node is named from
/// the keyring alone, marked not in it only while the keyring is known.
fn session_view(
    row: &vox_core::node::sessions::SessionRow,
    waiting: bool,
    keyring: &KeyringState,
    me: Option<Digest32>,
) -> crate::viewmodel::SessionView {
    let node_alias = crate::ident::author_for(
        crate::ident::Keyring::of_state(keyring),
        me.as_ref(),
        &row.node,
    );
    crate::viewmodel::SessionView {
        node: row.node,
        id: row.id.clone(),
        name: row.name.clone(),
        label: vox_agentcomms::envelope::session_label(&node_alias, row.name.as_deref(), &row.id),
        node_alias,
        opened: row.opened_millis,
        opening: row.opening,
        ended: (!row.open).then(|| row.ended_millis.unwrap_or(row.opened_millis)),
        can_drive: row.can_drive,
        waiting,
    }
}

struct SessionListing {
    room: Digest32,
    after: Option<Digest32>,
    next: Option<Digest32>,
    revision: Digest32,
    rows: Vec<vox_core::node::sessions::SessionRow>,
    summaries: Vec<Option<vox_core::node::ipc::SessionSummary>>,
}

/// The TUI's binding to the daemon.
pub struct DaemonCore {
    rt: tokio::runtime::Handle,
    account: Account,
    /// The node this TUI acts as: the one whose rooms are on screen.
    node: NodeName,
    /// The node's connection, once attached.
    conn: Option<Conn>,
    /// Whether the node has an identity on disk.
    has_identity: bool,
    /// Anchor specs (`--anchor`) a node this TUI attaches is attached with.
    anchors: Vec<String>,
    /// The nodes attached to the daemon now, by name (the header's list).
    attached: Vec<String>,
    /// Every node on this machine's disk, by name, read with each snapshot (ADR-028 W-1, #511).
    machine_nodes: Vec<(String, Option<String>)>,
    tx: tokio::sync::mpsc::Sender<Ev>,
    rx: tokio::sync::mpsc::Receiver<Ev>,
    /// The daemon's event task.
    daemon_events: tokio::task::JoinHandle<()>,
    snapshot: NodeSnapshot,
    footer_room: Option<Digest32>,
    footer_own: Own,
    /// Only the selected room's currently requested governance pages.
    governance: Option<SelectedGovernance>,
    shown_entries: Vec<Digest32>,
    service_window: Vec<(Digest32, Digest32, String)>,
    service_window_next: usize,
    service_window_rows: Vec<(Digest32, vox_core::node::channel::Share)>,

    presented: Vec<(Digest32, String)>,
    peer_software: Option<vox_core::node::api::PeerSoftwareObservation>,
    /// Storage failures by room id; a recovery replaces the failure with a notice.
    room_save_errors: BTreeMap<Digest32, String>,
    recovered_rooms: BTreeSet<String>,
    /// When the snapshot was last asked for; `None` asks now.
    asked: Option<Instant>,
    /// Whether the daemon's `.vox` proxy runs, and where, as last asked: the Shared pane's
    /// proxy-running fact (ADR-028 S-3). `None` until asked.
    proxy: Option<Result<std::net::SocketAddr, String>>,
    /// When the proxy was last asked about.
    proxy_asked: Option<Instant>,
    /// The room on screen (drives `ViewModel::active` and unread resets).
    active: Option<Digest32>,
    /// The Session the room's timeline shows: its room, node and session id (ADR-029 CL-2).
    shown_session: Option<(Digest32, Digest32, String)>,
    room_view: vox_core::node::api::RoomView,
    session_listing: Option<SessionListing>,
    ended_listing: Option<SessionListing>,
    selected_session: Option<vox_core::node::sessions::SessionRow>,
    session_before: Option<Digest32>,
    session_instance: Option<[u8; 16]>,
    session_gap: Option<vox_core::node::api::SessionGapSnapshot>,
    attention_token: std::sync::Arc<()>,
    attention_task: Option<tokio::task::JoinHandle<()>>,
    attention_selected: Option<crate::session_cli::AttentionSelection>,
    attention_page: Option<vox_core::node::attention::Page>,
    attention_pending: Option<Result<vox_core::node::attention::Page, String>>,
    attention_error: Option<String>,
    attention_later: bool,
    attention_dirty: bool,
    /// Its lines, as last read, for a member with drive (SC-1).
    session_lines: Vec<crate::viewmodel::SessionLineView>,
    /// Its currently displayed page, oldest first. An older page replaces this one; End
    /// returns to the newest page (ADR-034 FR-4).
    session_rows: Vec<vox_core::node::drive::SessionRow>,
    /// How many of its entries are older than the first held.
    session_older: u64,
    /// The person went up past the oldest line shown: the page before it is to be read.
    session_want_older: bool,
    /// Its entries are to be read again on the next frame: it was just shown or driven, or the
    /// node said it has news (`NodeEvent::SessionEntry`).
    session_stale: bool,
    /// Per room, the approvals and questions waiting on this node in Sessions it may drive there
    /// (ADR-029 CL-2): what puts a room under needs you.
    /// Each room's waiting count, and whether it is catching up (ADR-056 D-4).
    waiting: BTreeMap<Digest32, (usize, bool)>,
    /// The room's exact pending-request counts are to be read again: the node said a Session has news, or one was driven.
    waiting_stale: bool,
    /// The Sessions this node may drive, room by room, when they were last counted: a Session
    /// opened, ended or given drive since is counted again.
    waiting_of: Vec<(Digest32, Digest32)>,
    /// Unread per room off screen, at three levels (ADR-028 R-8, #484).
    unread: BTreeMap<Digest32, RoomUnread>,
    /// Rooms whose unread was counted from the node's durable read state. Events make an
    /// existing count dirty; a lost event invalidates all counts.
    seeded: BTreeSet<Digest32>,
    /// Rooms off screen that rows have arrived in since the last frame, and how many rows: each
    /// is a notification to raise, once per room (ADR-028 R-10).
    arrived: BTreeMap<Digest32, usize>,
    /// Rooms already notified and not looked at since: a room raises one notification until it
    /// comes on screen, however many messages follow (R-10, grouped by room).
    notified: BTreeSet<Digest32>,
    /// Where this node's notifications go (`notify::command`), or `None` for the terminal; and
    /// whether they are off (`notify = off`). Read from the node's settings when the TUI opens.
    notify_to: Option<std::ffi::OsString>,
    notify_off: bool,
    /// The most recent public notice: a room link, a join, a trust grant, a detach.
    notice: Option<String>,
    /// The newest join seen in a room this node holds open (ADR-028 K-7): the room, the newcomer,
    /// and the line it put in [`Self::notice`]. Said again as the room's consent grants say more
    /// members trust it, while nothing has replaced that line.
    joined: Option<(Digest32, Digest32, String)>,
    /// The names two rooms here share, each already said once (ADR-028 R-3).
    clashes_said: std::collections::BTreeSet<String>,
    /// Each `(room, member)` a room's log has shown trusting this node, while this TUI runs: its
    /// trust is said once, when first shown ([`Self::note_trust`]).
    trusting: BTreeSet<(Digest32, Digest32)>,
    /// The room on screen's rows, as read.
    timeline: Option<Timeline>,
    member_platforms: Option<MemberPlatforms>,
    /// Summaries are refreshed with room changes, never from a draw or a loaded-row count.
    thread_summaries: BTreeMap<Digest32, ThreadSummary>,
    threads_stale: bool,
    /// Only roots actually drawn (and the expanded root) need summaries resident here.
    thread_roots: BTreeSet<Digest32>,
    /// Only the explicitly opened thread's current bounded page is retained.
    thread: Option<OpenThread>,
    /// The messages already told to the node as shown (ADR-028 RR-1).
    marked: std::collections::BTreeSet<Digest32>,
    /// Image shares whose pulled copy has been checked off this thread, and what it came to
    /// (ADR-028 F-11): only a verified, decoded one is drawn.
    images: BTreeMap<Digest32, crate::viewmodel::ImageState>,
    /// Pull records already handed to a check: a copy is hashed once.
    checked: std::collections::BTreeSet<Digest32>,
    /// Where the checks say what they found.
    image_checks: (mpsc::Sender<ImageCheck>, mpsc::Receiver<ImageCheck>),
    /// One verification at a time, even while the person changes pages quickly.
    image_pending: Option<Digest32>,
    /// Only actually drawn image offers may retain decoded presentation state.
    image_visible: BTreeSet<Digest32>,
    /// The last time the node did not take what the room on screen showed, and what the room was
    /// then: it is not asked again until the room has changed and [`MARK_RETRY`] has passed, or
    /// ever, for a room that is over.
    mark_refused: Option<MarkRefused>,
    /// This node's decision record as last read, and when (ADR-028 D-3).
    decisions: (Option<Instant>, Vec<vox_core::node::decisions::Event>),
    /// What Vox asks the person, and when it was last read (ADR-029 RB-5).
    room_asks: (Option<Instant>, Vec<crate::viewmodel::RoomAskView>),
    /// What listens on this machine, as the share flow last listed it (ADR-028 S-4).
    listening: Vec<vox_core::node::probe::Listening>,
    /// The service the share flow is about to offer, with what was said of it.
    serve_preview: Option<crate::viewmodel::ServePreview>,
    /// Why the TUI cannot go on: the daemon stopped.
    ended: Option<String>,
    /// Cancelled when the TUI is asked to stop (SIGHUP, SIGTERM): a wait on the daemon is given up
    /// then, so a stop is never held behind an answer (ADR-026 S-4).
    stop: tokio_util::sync::CancellationToken,
}

/// **A room's unread, at three levels** (ADR-028 R-8, #484), for a room off screen.
///
/// Events only mark these counts dirty. The node computes their levels from its durable read
/// state under the newest-1,000-rows, until-first-read rule; a limited scan is shown explicitly.
#[derive(Debug, Default)]
struct RoomUnread {
    to_you: usize,
    urgent: usize,
    new: usize,
    coordination: usize,
    /// Rows arrived since the last authoritative count. Multiple events coalesce.
    dirty: bool,
    /// The authoritative recovery examined only the newest 1,000 rows.
    scan_limited: bool,
}

/// One selected governance page per kind, with revision-bound continuations.
struct SelectedGovernance {
    room: Digest32,
    revision: u64,
    notices: Vec<vox_core::node::channel::RoomNotice>,
    notices_cursor: Option<(u64, Digest32)>,
    notices_next: Option<(u64, Digest32)>,
    notices_want: bool,
    shares: Vec<vox_core::node::channel::Share>,
    shares_cursor: Option<(Digest32, Digest32)>,
    shares_next: Option<(Digest32, Digest32)>,
    shares_want: bool,
}
impl SelectedGovernance {
    fn new(room: Digest32, revision: u64) -> Self {
        Self {
            room,
            revision,
            notices: Vec::new(),
            notices_cursor: None,
            notices_next: None,
            notices_want: true,
            shares: Vec::new(),
            shares_cursor: None,
            shares_next: None,
            shares_want: true,
        }
    }
}

/// One displayed room page in canonical room order. Older navigation replaces it; End
/// returns to the newest page. Events refresh the same page without collecting the arrival
/// feed, whose cursor remains a separate fact used for unread accounting.
struct Timeline {
    channel_id: Digest32,
    rows: Vec<MessageRow>,
    /// Exclusive display-order boundary of the currently shown page.
    before: Option<Digest32>,
    /// Messages before the currently shown page.
    older: u64,
    /// The person scrolled above the oldest shown message.
    want_older: bool,
    /// End returns to the latest page without discarding the visible page before a successful read.
    want_latest: bool,
    /// Saved-room incarnation and exact selected domain for this page.
    instance: [u8; 16],
    view: vox_core::node::api::RoomView,
    /// The row that arrived last, the feed's cursor.
    cursor: Option<Digest32>,
    /// Rows have arrived since the last read.
    stale: bool,
    /// The projection, and what it was projected with.
    projected: Option<Projected>,
}

enum PageFailure {
    Detached,
    Refused(String),
}

impl From<String> for PageFailure {
    fn from(why: String) -> Self {
        Self::Refused(why)
    }
}
impl From<&str> for PageFailure {
    fn from(why: &str) -> Self {
        Self::Refused(why.to_owned())
    }
}

/// Fence a multi-request visible page without retaining a database snapshot or lock. The read
/// token moves only when the room it reads was replaced; rows already read never reorder.
async fn page_revision(client: &mut IpcClient, room: Digest32) -> Result<Digest32, PageFailure> {
    match client
        .request(&Request::RoomReadRevision { channel_id: room })
        .await
        .map_err(|e| format!("the room's state could not be read: {e}"))?
    {
        Frame::RoomDisplayRevision { revision } => Ok(revision),
        Frame::Error { reason } => Err(reason.into()),
        Frame::NodeDetached { .. } => Err(PageFailure::Detached),
        _ => Err("the node did not answer the room's state".into()),
    }
}

#[derive(PartialEq, Eq)]
struct ThreadSummary {
    replies: u64,
    last_reply: u64,
    authors: Vec<Digest32>,
    more_authors: bool,
}

struct OpenThread {
    root: Digest32,
    /// Where the page shown starts: after this arrival, or the thread's first reply.
    since: Option<HistoryCursor>,
    /// The saved copy of the room its pages were read in.
    instance: Option<[u8; 16]>,
    next: bool,
    rows: Vec<MessageRow>,
    projected: Option<Projected>,
    stale: bool,
    more: bool,
}

/// The same canonical field used by the daemon's thread index. An owed row reveals no metadata.
fn thread_root(row: &MessageRow) -> Option<Digest32> {
    if row.owed {
        return None;
    }
    vox_agentcomms::envelope::Envelope::parse(&row.text)
        .ok()?
        .thread
        .and_then(|root| b32_decode(root.trim(), "thread").ok())
}

/// At most one small platform claim per current member, independent of loaded messages.
struct MemberPlatforms {
    room: Digest32,
    instance: Option<[u8; 16]>,
    revision: Option<Digest32>,
    before: Option<(u64, Digest32)>,
    members: BTreeSet<Digest32>,
    claims: BTreeMap<Digest32, String>,
    pending: bool,
    error: Option<String>,
}

/// How many of the node's decisions, newest first, the TUI's decision screen holds.
const DECISIONS_SHOWN: usize = 500;
/// The least time between two asks to record what a room showed, after the node did not take one.
const MARK_RETRY: Duration = Duration::from_secs(3);

/// `VOX_TEST_OWED_ROW=marked` (proofs only, a `test-knobs` build): the TUI submits the messages
/// it shows as not received yet with the rest of what it showed, as it did before they were left
/// out of read marks. Silent: the TUI's stderr is its terminal.
#[cfg(feature = "test-knobs")]
fn read_marks_owed() -> bool {
    static ON: std::sync::LazyLock<bool> = std::sync::LazyLock::new(|| {
        std::env::var("VOX_TEST_OWED_ROW").is_ok_and(|mode| mode == "marked")
    });
    *ON
}
#[cfg(not(feature = "test-knobs"))]
const fn read_marks_owed() -> bool {
    false
}

/// A [`DaemonCore::shown`] the node did not take.
struct MarkRefused {
    channel_id: Digest32,
    at: Instant,
    /// The room as it was then: its rows and the node's detail of it.
    room: (usize, Option<OpenRoomSnap>),
    /// The room is over (ended, or left): nothing it shows is recorded again.
    over: bool,
}

/// What the node says of this node's own recent messages in the room on screen (ADR-028 R-6).
#[derive(Clone, Default, PartialEq, Eq)]
struct Own {
    /// `(entry, readers)`, from the read records the node can open.
    read_by: Vec<(Digest32, Vec<Digest32>)>,
    /// `(entry, how many other members' nodes hold it)`.
    held: Vec<(Digest32, u64)>,
    /// `(entry, members)` who pulled this node's share whole (ADR-028 F-7).
    pulled_by: Vec<(Digest32, Vec<Digest32>)>,
    /// How many other members the room has.
    others: u64,
    read_more: BTreeSet<Digest32>,
    pulled_more: BTreeSet<Digest32>,
}

struct Projected {
    /// How many images were verified when this was projected: one more projects again.
    verified: usize,
    me: Option<Digest32>,
    trusted: Vec<(Digest32, String)>,
    /// Whether the keyring was known: authors are said to be outside it only then.
    keyring_known: bool,
    own: Own,
    /// The names the rows' addresses were written readable with (ADR-028 S-1a).
    names: vox_core::node::resolver::VoxResolver,
    len: usize,
    rows: std::sync::Arc<Vec<MessageView>>,
    /// Where each row is, by entry hash: in `rows`, and in the rows held. What changes with
    /// [`Own`] is projected again for its rows alone.
    at: std::collections::HashMap<Digest32, (usize, usize)>,
}

impl std::fmt::Debug for DaemonCore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DaemonCore")
            .field("node", &self.node.as_str())
            .field("attached", &self.conn.is_some())
            .finish_non_exhaustive()
    }
}

/// Said under a message this node sent that no other member's node is known to hold (ADR-028 R-6).
pub const ONLY_HERE: &str = vox_text::read::ONLY_HERE;

/// Short display form of a fingerprint (first 8 hex chars).
#[must_use]
pub fn short_id(id: &Digest32) -> String {
    let mut s = String::with_capacity(8);
    for b in &id[..4] {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Wait for `work` on `rt`, unless `stop` is cancelled first: `None` then.
fn until_stopped<F: std::future::Future>(
    rt: &tokio::runtime::Handle,
    stop: &tokio_util::sync::CancellationToken,
    work: F,
) -> Option<F::Output> {
    rt.block_on(async {
        tokio::select! {
            out = work => Some(out),
            () = stop.cancelled() => None,
        }
    })
}

/// Why a request to the daemon did not get the node's answer.
enum Lost {
    /// The node detached (L-3): it is not retried, and the TUI asks for it again.
    Detached,
    /// The daemon is gone, or the connection broke: what happened.
    Gone(String),
}

impl DaemonCore {
    /// Bind to `node` on `account`'s daemon, which must be running (see `app::run_live`). An
    /// attached node is used at once; one that is not waits for its passphrase.
    ///
    /// # Errors
    /// If the daemon does not answer, or its event stream cannot be opened.
    pub fn new(
        rt: tokio::runtime::Handle,
        account: Account,
        node: NodeName,
        anchors: Vec<String>,
        stop: tokio_util::sync::CancellationToken,
    ) -> Result<Self, crate::app::AppError> {
        let (tx, rx) = tokio::sync::mpsc::channel(EVENT_QUEUE);
        let (attached, daemon_events) = rt.block_on(async {
            let mut daemon = crate::account_client::AccountClient::open(&account, None).await?;
            let attached: Vec<String> = daemon
                .attached
                .iter()
                .map(|n| n.name.as_str().to_owned())
                .collect();
            match daemon.request(DaemonRequest::Subscribe).await? {
                DaemonFrame::Ok => {}
                other => {
                    return Err(crate::app::AppError::Usage(format!(
                        "the daemon would not send its events: {other:?}"
                    )))
                }
            }
            let tx = tx.clone();
            let task = tokio::spawn(async move {
                loop {
                    match daemon.next().await {
                        Ok(Some(DaemonFrame::Event(ev))) => {
                            if tx.send(Ev::Daemon(ev)).await.is_err() {
                                return;
                            }
                        }
                        Ok(Some(_)) => {}
                        Ok(None) | Err(_) => {
                            let _ = tx.send(Ev::DaemonGone).await;
                            return;
                        }
                    }
                }
            });
            Ok::<_, crate::app::AppError>((attached, task))
        })?;
        let (notify_to, notify_off) = account
            .node_paths(&node)
            .map(|p| (crate::notify::command(&p), crate::notify::disabled(&p)))
            .unwrap_or((None, false));
        let mut core = Self {
            has_identity: account.nodes_on_disk().contains(&node),
            anchors,
            rt,
            account,
            node,
            conn: None,
            attached,
            machine_nodes: Vec::new(),
            tx,
            rx,
            daemon_events,
            snapshot: NodeSnapshot::default(),
            footer_room: None,
            footer_own: Own::default(),
            governance: None,
            shown_entries: Vec::new(),
            service_window: Vec::new(),
            service_window_next: 0,
            service_window_rows: Vec::new(),
            presented: Vec::new(),
            peer_software: None,
            room_save_errors: BTreeMap::new(),
            recovered_rooms: BTreeSet::new(),
            asked: None,
            proxy: None,
            proxy_asked: None,
            active: None,
            unread: BTreeMap::new(),
            seeded: BTreeSet::new(),
            shown_session: None,
            room_view: vox_core::node::api::RoomView::General,
            session_listing: None,
            ended_listing: None,
            selected_session: None,
            session_before: None,
            session_instance: None,
            session_gap: None,
            attention_token: std::sync::Arc::new(()),
            attention_task: None,
            attention_selected: None,
            attention_page: None,
            attention_pending: None,
            attention_error: None,
            attention_later: false,
            attention_dirty: true,
            session_lines: Vec::new(),
            session_rows: Vec::new(),
            session_older: 0,
            session_want_older: false,
            session_stale: true,
            waiting: BTreeMap::new(),
            waiting_stale: true,
            waiting_of: Vec::new(),
            arrived: BTreeMap::new(),
            notified: BTreeSet::new(),
            notify_to,
            notify_off,
            notice: None,
            joined: None,
            clashes_said: std::collections::BTreeSet::new(),
            trusting: BTreeSet::new(),
            timeline: None,
            member_platforms: None,
            thread_summaries: BTreeMap::new(),
            threads_stale: true,
            thread_roots: BTreeSet::new(),
            thread: None,
            marked: std::collections::BTreeSet::new(),
            images: BTreeMap::new(),
            checked: std::collections::BTreeSet::new(),
            image_checks: mpsc::channel(),
            image_pending: None,
            image_visible: BTreeSet::new(),
            mark_refused: None,
            decisions: (None, Vec::new()),
            room_asks: (None, Vec::new()),
            listening: Vec::new(),
            serve_preview: None,
            ended: None,
            stop,
        };
        let no_passphrase = core.has_identity
            && core
                .account
                .node_paths_as_they_are(&core.node)
                .requires_passphrase()
                .is_ok_and(|required| !required);
        if no_passphrase || core.attached.iter().any(|n| n == core.node.as_str()) {
            // Attached already: it took its passphrase when it attached, and is used as it is.
            let status = core.attach(None);
            if !matches!(status, CommandStatus::Done) {
                core.notice = Some(status.message());
            }
        }
        Ok(core)
    }

    /// The node this TUI acts as.
    #[must_use]
    pub fn node(&self) -> &NodeName {
        &self.node
    }

    /// Take the node with a `Use` that holds it (L-2), attaching it with `passphrase` if it is
    /// not attached, and start its event stream.
    fn attach(&mut self, passphrase: Option<Zeroizing<String>>) -> CommandStatus {
        if !cfg!(target_os = "macos") && passphrase.as_ref().is_some_and(|p| !p.is_empty()) {
            return CommandStatus::Said(format!(
                "Unlock node {} with vox node unlock and --passphrase-file naming a private persistent file; this system has no Keychain to remember a typed passphrase",
                self.node
            ));
        }
        let socket = self.account.socket();
        let using = |passphrase| UseNode {
            node: self.node.clone(),
            attach: HOW_THE_TUI_ATTACHES,
            passphrase,
            anchors: self.anchors.clone(),
        };
        let first = using(None);
        let tx = self.tx.clone();
        let mut unlock_notes = Vec::new();
        let opened = until_stopped(&self.rt, &self.stop, async {
            if let Some(passphrase) = passphrase {
                let keep = if passphrase.is_empty() {
                    vox_core::node::daemonipc::KeepSource::None
                } else {
                    vox_core::node::daemonipc::KeepSource::Keychain(String::new())
                };
                let mut daemon =
                    crate::account_client::AccountClient::open(&self.account, None).await?;
                match daemon
                    .request(DaemonRequest::Attach {
                        node: self.node.clone(),
                        passphrase: Some(passphrase),
                        keep: Some(keep),
                        rooms: Vec::new(),
                        anchors: self.anchors.clone(),
                    })
                    .await?
                {
                    DaemonFrame::Attached(info, notes) if info.keep => unlock_notes = notes,
                    DaemonFrame::Attached(_, notes) => {
                        return Ok(Err(Refusal::Failed {
                            node: self.node.clone(),
                            why: format!("Ready but not remembered: {}", notes.join("; ")),
                        }))
                    }
                    DaemonFrame::Refused(r) => return Ok(Err(r)),
                    _ => {
                        return Ok(Err(Refusal::Failed {
                            node: self.node.clone(),
                            why: "the daemon did not confirm the unlock".into(),
                        }))
                    }
                }
            }
            let at = vox_core::node::ipc::NodeSocket {
                using: first,
                ..vox_core::node::ipc::NodeSocket::one_shot(socket.clone(), self.node.clone())
            };
            let client =
                match crate::account_client::AccountClient::open_node(&self.account, &at).await {
                    Ok(Ok(c)) => c,
                    Ok(Err(refusal)) => return Ok(Err(refusal)),
                    Err(e) => return Err(e),
                };
            let Some(attachment) = client.attachment() else {
                return Ok(Err(Refusal::Failed {
                    node: self.node.clone(),
                    why: "the daemon did not identify the node attachment".into(),
                }));
            };
            // The event connection does not hold the node and must use this exact attachment.
            let events_at =
                vox_core::node::ipc::NodeSocket::one_shot(socket.clone(), self.node.clone())
                    .for_attachment(attachment, false);
            let mut events =
                match crate::account_client::AccountClient::open_node(&self.account, &events_at)
                    .await?
                {
                    Ok(c) => c,
                    Err(refusal) => return Ok(Err(refusal)),
                };
            events.subscribe().await?;
            let task = tokio::spawn(async move {
                loop {
                    let ev = match events.next().await {
                        Ok(Some(Frame::Event(ev))) => Ev::Node(ev),
                        Ok(Some(Frame::Lagged { .. })) => Ev::Lagged,
                        Ok(Some(Frame::NodeDetached { .. })) => Ev::Detached,
                        Ok(Some(_)) => continue,
                        Ok(None) | Err(_) => Ev::DaemonGone,
                    };
                    let last = matches!(ev, Ev::Detached | Ev::DaemonGone);
                    if tx.send(ev).await.is_err() || last {
                        return;
                    }
                }
            });
            Ok(Ok(Conn {
                client,
                events: task,
            }))
        });
        let Some(opened) = opened else {
            return CommandStatus::Said("stopping".into());
        };
        match opened {
            Ok(Ok(conn)) => {
                // What attaching the node said (a skipped anchors line, carrying on with no
                // anchor), in the TUI's notice line: the daemon writes it only to its log (R23).
                let mut notes = unlock_notes;
                notes.extend_from_slice(conn.client.attach_notes());
                self.invalidate_attention();
                self.session_instance = None;
                self.conn = Some(conn);
                self.has_identity = true;
                self.asked = None;
                self.timeline = None;
                self.member_platforms = None;
                self.thread = None;
                self.thread_summaries.clear();
                self.thread_roots.clear();
                self.threads_stale = true;
                if notes.is_empty() {
                    return CommandStatus::Done;
                }
                let said = notes.join("; ");
                self.notice = Some(said.clone());
                // Also as the attach's own answer: the status line shows a command's answer over
                // the notice line, so a bare "done" hid what the attach said.
                CommandStatus::Said(said)
            }
            Ok(Err(refusal)) => refused(&refusal),
            Err(e) => CommandStatus::Said(format!("the daemon could not be reached: {e}")),
        }
    }

    /// Make the node's identity here, in the client (ADR-026 C-5), then attach it with the same
    /// passphrase.
    fn create_identity(
        &mut self,
        passphrase: &SecretString,
        waiting: &mut dyn FnMut(),
    ) -> CommandStatus {
        let paths = match self.account.node_paths(&self.node) {
            Ok(p) => p,
            Err(e) => return fault_status(vox_core::node::actor::fault_of(&e)),
        };
        let pass = Zeroizing::new(passphrase.expose_secret().to_owned());
        // Whether it had one when this TUI looked (at start, or at `:node`): one there now that was
        // not then was made by another vox meanwhile (V210-100).
        let had = self.has_identity;
        let (said_tx, said_rx) = mpsc::channel::<()>();
        let made = {
            let pass = pass.clone();
            self.rt.spawn_blocking(move || {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());
                let waiting = move || {
                    let _ = said_tx.send(());
                };
                vox_core::node::profile::Profile::create_noting(
                    paths,
                    pass.as_bytes(),
                    now,
                    vox_core::atrest::sek::Argon2Profile::default(),
                    &waiting,
                )
                // Dropped here: the node directory's lock goes with it, for the daemon to take.
                .map(drop)
            })
        };
        tokio::pin!(made);
        let made = loop {
            let tick = self.rt.block_on(async {
                tokio::time::timeout(Duration::from_millis(100), &mut made).await
            });
            if said_rx.try_recv().is_ok() {
                waiting();
            }
            if let Ok(done) = tick {
                break done;
            }
            if self.stop.is_cancelled() {
                return CommandStatus::Said("stopping".into());
            }
        };
        match made {
            Ok(Ok(())) => {
                // It has one from here on, whether or not this attach succeeds: a later attach
                // (after an unlock elsewhere) must not be held back as "no identity yet".
                self.has_identity = true;
                self.attach(Some(pass))
            }
            // **Another vox made it first** (V210-100): this node had no identity when the TUI
            // asked, so one that exists now was made elsewhere.
            Ok(Err(vox_core::error::Error::Profile(_))) if !had => {
                // It has one now: what is left is to attach it with its passphrase.
                self.has_identity = true;
                CommandStatus::Failed(UiError::IdentityMadeElsewhere)
            }
            Ok(Err(vox_core::error::Error::Profile(_))) => fault_status(Fault::IdentityExists),
            Ok(Err(vox_core::error::Error::ProfileBusy)) => fault_status(Fault::ProfileBusy),
            // The identity file, the store, or a directory: in the fault's own words.
            Ok(Err(e)) => fault_status(vox_core::node::actor::fault_of(&e)),
            Err(_) => CommandStatus::Failed(UiError::Internal),
        }
    }

    /// Send `request` on the node's connection.
    fn request(&mut self, request: &Request) -> Result<Frame, Lost> {
        let Some(conn) = self.conn.as_mut() else {
            return Err(Lost::Detached);
        };
        let Some(answer) = until_stopped(&self.rt, &self.stop, conn.client.request(request)) else {
            return Err(Lost::Gone("stopping".into()));
        };
        self.answered(answer)
    }

    /// One page of a room's Session entries (ADR-034 FR-4): `which`'s newest before `before`, or
    /// the newest when `None`, and how many are older; `None` when the node did not answer with
    /// a page.
    fn session_page(
        &mut self,
        room: Digest32,
        which: vox_core::node::drive::SessionFilter,
        before: Option<Digest32>,
    ) -> Option<(
        Vec<vox_core::node::drive::SessionRow>,
        u64,
        [u8; 16],
        vox_core::node::api::SessionGapSnapshot,
    )> {
        let conn = self.conn.as_mut()?;
        let answer = until_stopped(
            &self.rt,
            &self.stop,
            conn.client.session_page(room, which, before),
        )?;
        match self.answered(answer) {
            Ok(Frame::SessionPageWithGap {
                rows,
                older,
                instance,
                gap_revision,
                gap_status,
                catching_up,
            }) => {
                if catching_up {
                    // What is indexed so far is shown, and said to be so (ADR-056 D-4).
                    self.notice = Some(CATCHING_UP.into());
                }
                let next = rows.first().map(|r| r.entry_hash);
                if older > 0 && (next.is_none() || next == before) {
                    self.session_gap = None;
                    self.notice = Some("the Session activity page made no progress".into());
                    None
                } else {
                    Some((
                        rows,
                        older,
                        instance,
                        vox_core::node::api::SessionGapSnapshot {
                            revision: gap_revision,
                            status: gap_status,
                        },
                    ))
                }
            }
            Ok(Frame::Error { reason }) => {
                self.session_gap = None;
                self.notice = Some(reason);
                None
            }
            Err(lost) => {
                self.session_gap = None;
                self.notice = Some(lost_status(lost).message());
                None
            }
            _ => {
                self.session_gap = None;
                self.notice = Some("the daemon did not answer the Session activity page".into());
                None
            }
        }
    }

    /// What the daemon's `answer` means here: a detach and a lost daemon said once.
    fn answered(&mut self, answer: vox_core::error::Result<Frame>) -> Result<Frame, Lost> {
        match answer {
            Ok(Frame::NodeDetached { .. }) => {
                self.detached();
                Err(Lost::Detached)
            }
            Ok(frame) => Ok(frame),
            Err(e) => {
                let why = format!("the vox daemon stopped answering: {e}");
                self.ended.get_or_insert(why.clone());
                Err(Lost::Gone(why))
            }
        }
    }

    /// Send `request`, and say how it went. A passphrase it carries is wiped once it is sent.
    fn send(&mut self, mut request: Request) -> CommandStatus {
        let answer = self.request(&request);
        wipe(&mut request);
        match answer {
            Ok(
                Frame::Ok
                | Frame::Appended { .. }
                | Frame::Bound { .. }
                | Frame::OwnRetention { .. },
            ) => {
                self.asked = None;
                CommandStatus::Done
            }
            // Joined again while its own history is still being recovered: said, not "done".
            Ok(Frame::JoinedRecovering) => {
                self.asked = None;
                CommandStatus::Said(format!(
                    "joined; {}",
                    vox_core::node::api::Outcome::RECOVERING
                ))
            }
            // A trust saved whose key is still being delivered: said, never an error.
            Ok(Frame::TrustedKeyPending) => {
                self.asked = None;
                CommandStatus::Said(one_line(vox_core::node::api::Outcome::KEY_PENDING))
            }
            // **The link is the answer** (#406): set only as a notice, it sat under the "done" this
            // command's own status puts over every notice, and `:link` showed a person nothing to
            // give anyone. A room link is no secret: the passphrase travels apart.
            Ok(Frame::Link { url, .. }) => {
                // Add to room (ADR-028 W-5): the link, and that its passphrase goes another way.
                let said = format!("room link: {url} — send its passphrase another way");
                self.notice = Some(said.clone());
                CommandStatus::Said(said)
            }
            Ok(Frame::Error { reason }) => failed(&reason),
            Ok(_) => CommandStatus::Failed(UiError::Internal),
            Err(lost) => lost_status(lost),
        }
    }

    /// The node detached: forget its connection and what was drawn of it.
    fn detached(&mut self) {
        self.invalidate_attention();
        self.session_instance = None;
        self.conn = None;
        self.peer_software = None;
        self.active = None;
        self.timeline = None;
        self.member_platforms = None;
        self.image_visible.clear();
        self.images.clear();
        self.checked.clear();
        self.thread = None;
        self.thread_summaries.clear();
        self.thread_roots.clear();
        self.snapshot = NodeSnapshot::default();
        self.footer_room = None;
        self.footer_own = Own::default();
        self.session_listing = None;
        self.ended_listing = None;
        self.selected_session = None;
        self.session_rows.clear();
        self.session_lines.clear();
        self.session_gap = None;
        self.waiting.clear();
        self.waiting_of.clear();
        self.unread.clear();
        self.seeded.clear();
        self.arrived.clear();
        self.notified.clear();
        self.room_save_errors.clear();
        self.recovered_rooms.clear();
        self.notice = Some(format!(
            "the connection to node {} ended; Vox is reading its current status",
            self.node
        ));
    }

    /// **One notification per room, naming who wrote, never what** (ADR-028 R-10): for each room
    /// off screen that rows arrived in, and that has not been notified since it was last on screen,
    /// read who wrote the rows that arrived and raise one notification. The message text is never
    /// read into it: a notification shows on a locked screen and to whoever stands near it.
    fn notify_arrivals(&mut self) {
        let arrived = std::mem::take(&mut self.arrived);
        if self.notify_off {
            return;
        }
        for (cid, n) in arrived {
            if self.notified.contains(&cid) || self.active == Some(cid) {
                continue;
            }
            let Some(conn) = self.conn.as_mut() else {
                return;
            };
            let Some(Ok(Frame::Rows { mut rows })) = until_stopped(
                &self.rt,
                &self.stop,
                conn.client.request(&Request::Unread { channel_id: cid }),
            ) else {
                continue;
            };
            // The rows that arrived: the newest `n` by arrival, from a member other than this node.
            rows.retain(|r| !r.owed);
            rows.sort_by_key(|r| std::cmp::Reverse(r.arrival));
            let me = self.snapshot.me;
            let mut from: Vec<String> = Vec::new();
            for r in rows.iter().take(n).filter(|r| Some(r.author) != me) {
                let name = self.member_name(&r.author);
                if !from.contains(&name) {
                    from.push(name);
                }
            }
            if from.is_empty() {
                continue;
            }
            let room = self
                .snapshot
                .rooms
                .iter()
                .find(|r| r.channel_id == cid)
                .and_then(|r| r.name.clone())
                .unwrap_or_else(|| vox_core::node::link::b32_encode(&cid)[..12].to_owned());
            let note = crate::notify::Note {
                title: format!("Vox: {room}"),
                body: format!(
                    "new message{} from {}",
                    if n == 1 { "" } else { "s" },
                    from.join(", ")
                ),
            };
            crate::notify::raise_from_tui(&note, self.notify_to.as_deref());
            self.notified.insert(cid);
        }
    }

    /// Fold the events waiting into UI-local state.
    fn drain_events(&mut self) {
        self.drain_queued();
        self.notify_arrivals();
    }

    fn drain_queued(&mut self) {
        let mut lagged = false;
        // A busy producer must not keep one UI refresh draining forever.
        for _ in 0..EVENT_QUEUE {
            let Ok(ev) = self.rx.try_recv() else {
                break;
            };
            match ev {
                Ev::Node(ev) => self.on_node_event(ev),
                Ev::Attention(result) => {
                    let AttentionResult {
                        token,
                        selected,
                        result,
                    } = *result;
                    if std::sync::Arc::ptr_eq(&token, &self.attention_token)
                        && self.attention_selected.as_ref() == Some(&selected)
                    {
                        self.attention_task = None;
                        self.attention_pending = Some(result);
                    }
                }
                Ev::Lagged => {
                    self.invalidate_attention();
                    lagged = true;
                    self.threads_stale = true;
                    self.asked = None;
                    self.unread.clear();
                    self.seeded.clear();
                    self.arrived.clear();
                    // Events were lost: a Session's news among them, maybe.
                    self.session_stale = true;
                    self.waiting_stale = true;
                    if let Some(t) = self.timeline.as_mut() {
                        t.stale = true;
                    }
                }
                Ev::Detached => {
                    if self.conn.is_some() {
                        self.detached();
                    }
                }
                Ev::Daemon(DaemonEvent::Attached { node, .. }) => {
                    if !self.attached.iter().any(|n| n == node.as_str()) {
                        self.attached.push(node.as_str().to_owned());
                        self.attached.sort();
                    }
                }
                Ev::Daemon(DaemonEvent::Detached { node, cause }) => {
                    self.attached.retain(|n| n != node.as_str());
                    if node == self.node {
                        if self.conn.is_some() {
                            self.detached();
                        }
                        if let DetachCause::Panicked(_) = cause {
                            self.notice = Some(format!(
                                "node {} could not stay Ready: its work failed",
                                self.node
                            ));
                        }
                    }
                }
                Ev::DaemonGone => {
                    self.invalidate_attention();
                    self.ended
                        .get_or_insert_with(|| "the vox daemon stopped".to_owned());
                }
            }
        }
        if lagged {
            self.notice = Some(
                "some live notices were missed; room state and unread counts are being refreshed"
                    .into(),
            );
        }
    }

    fn on_node_event(&mut self, ev: NodeEvent) {
        let invalidates_attention = match &ev {
            NodeEvent::CapabilityChanged { .. } | NodeEvent::Shutdown => true,
            NodeEvent::SessionEntry { channel_id, .. }
            | NodeEvent::NewEntry { channel_id, .. }
            | NodeEvent::Synced { channel_id, .. }
            | NodeEvent::SenderKeyReceived { channel_id, .. }
            | NodeEvent::Consented { channel_id, .. }
            | NodeEvent::Revoked { channel_id, .. }
            | NodeEvent::ChannelClosed { channel_id }
            | NodeEvent::RoomEnded { channel_id, .. }
            | NodeEvent::RoomRemoved { channel_id, .. } => self.active == Some(*channel_id),
            _ => false,
        };
        if invalidates_attention {
            self.invalidate_attention();
            self.session_stale = true;
        }
        // Most events change what is drawn: ask for the snapshot again on the next frame.
        self.asked = None;
        let rows_in = |me: &mut Self, channel_id: Digest32, n: usize| {
            if me.active == Some(channel_id) {
                me.threads_stale = true;
                if let Some(t) = me.timeline.as_mut() {
                    t.stale = true;
                }
            } else {
                // A Synced with no new row may still have taken rows away (ADR-053 MP-11).
                me.unread.entry(channel_id).or_default().dirty = true;
                if n > 0 {
                    *me.arrived.entry(channel_id).or_insert(0) += n;
                }
            }
        };
        match ev {
            NodeEvent::NewEntry { channel_id, .. } => rows_in(self, channel_id, 1),
            // Session activity and coverage are separate from the room's conversation
            // (ADR-029 SC-1, CL-2). Re-read the Session and waiting count, not room unread.
            NodeEvent::SessionEntry { channel_id, .. } => {
                if self
                    .shown_session
                    .as_ref()
                    .is_some_and(|(room, _, _)| *room == channel_id)
                {
                    self.session_stale = true;
                }
                self.waiting_stale = true;
            }
            NodeEvent::Shutdown => self.active = None,
            NodeEvent::ChannelClosed { channel_id } => {
                if self.active == Some(channel_id) {
                    self.active = None;
                }
            }
            // The network events, surfaced as short public notices. A link, a fingerprint prefix
            // and a count are all public facts; nothing here can carry plaintext or key material
            // (ADR-015).
            NodeEvent::InviteLink { url, .. } => {
                self.notice = Some(format!(
                    "room link: {url} — send its passphrase another way"
                ));
            }
            NodeEvent::AddressNote { note, .. }
            | NodeEvent::NodeNote { note }
            | NodeEvent::NetworkChanged { summary: note } => {
                self.notice = Some(note);
            }
            NodeEvent::AddressWithheld { reason, .. } => {
                self.notice = Some(format!("no room link: {reason}"));
            }
            // **A join this node refused, or one that did not complete, is the operator's to
            // see** (#406): a refusal is security-relevant, and the TUI is the client a person
            // watches. The reason names the joiner and the step, never a passphrase (the node
            // words it so: `answering <joiner>: join proof-of-possession failed`).
            NodeEvent::JoinFailed { reason } => {
                self.notice = Some(format!("a join did not complete — {reason}"));
            }
            NodeEvent::Joined { responder, .. } => {
                self.notice = Some(format!("joined via {}", self.member_name(&responder)));
            }
            NodeEvent::PeerJoined { channel_id, peer } => self.say_joined(channel_id, peer),
            // A consent this node issued, and a key a member sent, are not said as trust: each
            // comes again over a trust that already stands (a member's next key generation after
            // another member left, a grant issued again). Said each time, they told as news what
            // was not, and took a join's line, and the trust it offers, away. Trust is said once,
            // where it starts ([`Self::note_trust`]).
            NodeEvent::SenderKeyReceived {
                channel_id,
                peer,
                backfilled,
            } => {
                // **Counted here, and only here.** A key arriving renders what this node already
                // held as ciphertext — messages that were unreadable a moment ago and are new to
                // whoever is looking. `Synced.rendered` below counts rows a sync renders, which is
                // a disjoint set: a backfilled row was stored by an earlier sync that could not
                // render it, so it is counted once, here.
                rows_in(self, channel_id, backfilled as usize);
                if backfilled > 0 {
                    self.notice = Some(format!(
                        "{backfilled} earlier message(s) from {} now readable",
                        self.member_name(&peer)
                    ));
                }
            }
            NodeEvent::Synced {
                channel_id,
                rendered,
                ..
            } => rows_in(self, channel_id, rendered as usize),
            _ => {}
        }
    }

    /// **Trust is said once, where it starts** (ADR-028 K-7, as a join is). That this node now
    /// trusts a member is its keyring's to say: the keyring is what its person changes, while a
    /// room's grants can be issued again over a trust that stands. That a member trusts this node
    /// is said the first time a room's log shows it while this TUI runs, in a room the snapshot
    /// before held open with that member in it; shown again after a grant issued again, it is not
    /// said again. A member just listed is its join's to say ([`Self::note_joins`]).
    fn note_trust(&mut self, before: &NodeSnapshot) {
        let mut trusts_you = None;
        for room in &self.snapshot.open {
            let was = before.open.iter().find(|o| o.channel_id == room.channel_id);
            // A trust taken back, as the log signs it, is forgotten: given again, it is news.
            for m in &room.withdrawn {
                self.trusting.remove(&(room.channel_id, *m));
            }
            for m in &room.consenting {
                if self.trusting.insert((room.channel_id, *m))
                    && was.is_some_and(|was| was.members.contains(m))
                {
                    trusts_you = Some(*m);
                }
            }
        }
        let mut said = trusts_you.map(|m| format!("{} trusts you", self.member_name(&m)));
        if let (Some(was), Some(now)) = (before.keyring.known(), self.snapshot.keyring.known()) {
            if let Some((fp, _)) = now
                .trusted
                .iter()
                .find(|(fp, _)| !was.trusted.iter().any(|(held, _)| held == fp))
            {
                said = Some(format!("you now trust {}", self.member_name(fp)));
            }
        }
        if said.is_some() {
            self.notice = said;
        }
    }

    /// **A newcomer, and who trusts it** (ADR-028 K-7): a member in a room this node holds open
    /// that the snapshot before did not list is said as joined. Every member's TUI says it, not
    /// only the one that answered the join. And while that line stands, it is said again as the
    /// room's consent grants name more members trusting the newcomer.
    fn note_joins(&mut self, before: &NodeSnapshot) {
        let me = self.snapshot.me;
        let mut newcomer = None;
        for room in &self.snapshot.open {
            // A room just opened lists everyone already in it: none of them just joined.
            let Some(was) = before.open.iter().find(|o| o.channel_id == room.channel_id) else {
                continue;
            };
            if let Some(m) = room
                .members
                .iter()
                .rev()
                .find(|m| Some(**m) != me && !was.members.contains(m))
            {
                newcomer = Some((room.channel_id, *m));
            }
        }
        if let Some((room, peer)) = newcomer {
            self.say_joined(room, peer);
        } else if let Some((room, peer, said)) = self.joined.clone() {
            if self.notice.as_deref() == Some(said.as_str()) {
                self.say_joined(room, peer);
            }
        }
    }

    /// Say that `peer` joined `room`, and which members this node trusts trust it (K-7): from the
    /// consent grants on the room's log, never adding it to any keyring.
    fn say_joined(&mut self, room: Digest32, peer: Digest32) {
        let line = {
            let ring = self.ring();
            let shown = ring.shown();
            let by: &[Digest32] = self
                .snapshot
                .open
                .iter()
                .find(|o| o.channel_id == room)
                .and_then(|o| o.trusted_by.iter().find(|(m, _)| *m == peer))
                .map_or(&[], |(_, by)| by);
            // Who in the keyring trusts it is said only while the keyring is known.
            let who = ring
                .keyring
                .known()
                .map(|keyring| {
                    let trusters: Vec<String> = keyring
                        .trusted
                        .iter()
                        .filter(|(fp, _)| by.contains(fp))
                        .map(|(fp, _)| ring.member_in(&shown, fp))
                        .collect();
                    format!(" {}", vox_text::offer::trusted_by(&trusters))
                })
                .unwrap_or_default();
            // Trust is offered where it matters (ADR-028 K-5), with the one action used
            // everywhere: to a member the known keyring does not hold.
            let offer = match ring.trust(&peer) {
                TrustOf::NotTrusted => format!(" · {}", crate::ident::trust_hint(&peer)),
                TrustOf::Trusted { .. } | TrustOf::NotKnown => String::new(),
            };
            format!("{} joined.{who}{offer}", ring.member_in(&shown, &peer))
        };
        self.notice = Some(line.clone());
        self.joined = Some((room, peer, line));
    }

    /// The node's keyring as the TUI reads it for a person ([`Ring`]).
    fn ring(&self) -> Ring<'_> {
        Ring {
            keyring: &self.snapshot.keyring,
            presented: &self.presented,
            me: self.snapshot.me,
        }
    }

    /// A member as the TUI names it ([`Ring::member`]).
    fn member_name(&self, fp: &Digest32) -> String {
        self.ring().member(fp)
    }

    /// Ask for the snapshot when an event said something changed, or a second has passed.
    fn refresh(&mut self) {
        if self.asked.is_some_and(|at| at.elapsed() < SNAPSHOT_EVERY) {
            return;
        }
        self.asked = Some(Instant::now());
        let listed = until_stopped(&self.rt, &self.stop, async {
            let mut daemon =
                crate::account_client::AccountClient::open(&self.account, None).await?;
            daemon.request(DaemonRequest::Nodes).await
        });
        match listed {
            Some(Ok(DaemonFrame::Nodes(nodes))) => {
                // Use the same attached state as the daemon's hello, including an attached
                // node whose displayed status is Locked. Broadcast notices can lag.
                self.attached = nodes
                    .iter()
                    .filter(|n| n.state == vox_core::node::daemonipc::NodeState::Attached)
                    .map(|n| n.name.to_string())
                    .collect();
                self.attached.sort();
                self.machine_nodes = nodes
                    .into_iter()
                    .map(|n| (n.name.to_string(), n.status.map(|s| s.as_str().to_owned())))
                    .collect();
                // Never a node this TUI does not know has an identity: its first-run prompt is
                // still the person's, and one made meanwhile by another vox is named when the
                // person answers it (V210-100); attaching here would make that answer "already
                // has an identity" instead.
                if self.conn.is_none()
                    && self.has_identity
                    && self.machine_nodes.iter().any(|(name, status)| {
                        name == self.node.as_str() && status.as_deref() == Some("Ready")
                    })
                {
                    let result = self.attach(None);
                    if !matches!(result, CommandStatus::Done) {
                        self.notice = Some(result.message());
                    }
                }
            }
            Some(Ok(DaemonFrame::Refused(r))) => {
                self.machine_nodes.clear();
                self.notice = Some(r.to_string());
            }
            Some(Err(e)) => {
                self.machine_nodes.clear();
                self.notice = Some(format!("cannot read the nodes: {e}"));
            }
            _ => {}
        }
        if self.conn.is_none() {
            return;
        }
        self.ask_proxy();
        self.ask_storage_health();
        let body = vox_core::node::snapshot::request_body();
        let Some(conn) = self.conn.as_mut() else {
            return;
        };
        let Some(answer) = until_stopped(&self.rt, &self.stop, conn.client.exchange(&body)) else {
            return;
        };
        if let Some(Ok(names)) = until_stopped(&self.rt, &self.stop, conn.client.presented_names())
        {
            self.presented = names;
        }
        self.peer_software = until_stopped(&self.rt, &self.stop, conn.client.peer_software())
            .and_then(Result::ok)
            .flatten();
        match answer {
            Ok(reply) => match NodeSnapshot::from_bytes(&reply) {
                Ok(Some(s)) => {
                    // While the node applies a new computer trust revision its keyring is not
                    // known: the keyring held is kept, and with none held nothing is taken in.
                    // After its trust storage failed it is not known until the daemon restarts.
                    use vox_core::node::api::KeyringUnknown;
                    let said = |why: KeyringUnknown| why.explain().lines().next().map(str::to_owned);
                    let Some(s) = s.over(&self.snapshot) else {
                        self.notice = said(KeyringUnknown::Applying);
                        return;
                    };
                    // Either notice stands only while the keyring it speaks of is not known; the
                    // suspension is said once, when it begins.
                    let suspended = said(KeyringUnknown::Suspended);
                    if s.keyring == KeyringState::Suspended {
                        if self.snapshot.keyring != KeyringState::Suspended {
                            self.notice = suspended;
                        }
                    } else if self.notice == said(KeyringUnknown::Applying)
                        || self.notice == suspended
                    {
                        self.notice = None;
                    }
                    let before = std::mem::replace(&mut self.snapshot, s);
                    if let Some(cid) = self.active {
                        let revision = |snapshot: &NodeSnapshot| {
                            snapshot
                                .open
                                .iter()
                                .find(|room| room.channel_id == cid)
                                .map(|room| room.display_revision)
                        };
                        if revision(&before) != revision(&self.snapshot) {
                            self.threads_stale = true;
                            if let Some(t) = self.timeline.as_mut().filter(|t| t.channel_id == cid)
                            {
                                t.stale = true;
                            }
                        }
                    }
                    self.note_trust(&before);
                    self.note_joins(&before);
                    self.check_pulls();
                    self.refresh_footers();
                    self.refresh_member_platforms();
                }
                Ok(None) => match Frame::from_bytes(&reply) {
                    Ok(Frame::NodeDetached { .. }) => self.detached(),
                    Ok(Frame::Error { reason }) => {
                        self.member_platforms_unavailable(format!("Platform information unavailable: {reason}"));
                        self.notice = Some(reason);
                    }
                    _ => self.member_platforms_unavailable("Platform information unavailable: the node did not return its current state.".into()),
                },
                Err(e) => {
                    self.member_platforms_unavailable(format!("Platform information unavailable: {e}"));
                    self.notice = Some(format!("the daemon's answer did not read: {e}"));
                }
            },
            Err(e) => {
                self.member_platforms_unavailable(format!("Platform information unavailable: {e}"));
                self.ended
                    .get_or_insert(format!("the vox daemon stopped answering: {e}"));
            }
        }
    }

    fn member_platforms_unavailable(&mut self, reason: String) {
        if let Some(page) = &mut self.member_platforms {
            page.claims.clear();
            page.instance = None;
            page.revision = None;
            page.before = None;
            page.pending = false;
            page.error = Some(reason);
        }
    }

    /// One metadata page per existing snapshot refresh, never a synchronous history drain.
    fn refresh_member_platforms(&mut self) {
        let Some(room) = self
            .active
            .filter(|room| self.snapshot.open.iter().any(|r| r.channel_id == *room))
        else {
            self.member_platforms = None;
            return;
        };
        let members: BTreeSet<_> = self
            .snapshot
            .open
            .iter()
            .find(|r| r.channel_id == room)
            .into_iter()
            .flat_map(|r| r.members.iter().copied())
            .collect();
        if self
            .member_platforms
            .as_ref()
            .is_none_or(|p| p.room != room || p.members != members)
        {
            self.member_platforms = Some(MemberPlatforms {
                room,
                members,
                instance: None,
                revision: None,
                before: None,
                claims: BTreeMap::new(),
                pending: true,
                error: None,
            });
        }
        let Some(selected) = self.member_platforms.as_ref() else {
            return;
        };
        let request = Request::MemberHellos {
            channel_id: room,
            instance: selected.instance,
            revision: selected.revision,
            before: selected.before,
        };
        let Some(conn) = self.conn.as_mut() else {
            self.member_platforms = None;
            return;
        };
        let answer = until_stopped(&self.rt, &self.stop, conn.client.request(&request));
        let Some(selected) = self.member_platforms.as_mut() else {
            return;
        };
        match answer {
            Some(Ok(Frame::MemberHellos(page))) => {
                if selected.revision != Some(page.revision)
                    || selected.instance != Some(page.instance)
                {
                    selected.claims.clear();
                }
                for row in &page.rows {
                    if !selected.members.contains(&row.author)
                        || selected.claims.contains_key(&row.author)
                    {
                        continue;
                    }
                    let Ok(env) = vox_agentcomms::envelope::Envelope::parse(&row.text) else {
                        continue;
                    };
                    if env.kind != vox_agentcomms::envelope::HELLO {
                        continue;
                    }
                    if let Some(said) = crate::platform::claim(&env.data) {
                        selected.claims.insert(row.author, said);
                    }
                }
                selected.instance = Some(page.instance);
                selected.revision = Some(page.revision);
                selected.before = if selected
                    .members
                    .iter()
                    .all(|m| selected.claims.contains_key(m))
                {
                    None
                } else {
                    page.next
                };
                selected.pending = selected.before.is_some();
                selected.error = None;
            }
            Some(Ok(Frame::NodeDetached { .. })) => {
                self.detached();
            }
            other => {
                selected.claims.clear();
                selected.instance = None;
                selected.revision = None;
                selected.before = None;
                selected.pending = false;
                selected.error = Some(match other {
                    Some(Ok(Frame::Error { reason })) => {
                        format!("Platform information unavailable: {reason}")
                    }
                    Some(Err(error)) => format!("Platform information unavailable: {error}"),
                    _ => {
                        "Platform information unavailable: the node did not return metadata.".into()
                    }
                });
            }
        }
    }

    fn refresh_footers(&mut self) {
        let Some(room) = self.active else {
            self.footer_room = None;
            self.footer_own = Own::default();
            return;
        };
        let entries: Vec<_> = self
            .timeline
            .iter()
            .flat_map(|t| t.rows.iter())
            .chain(self.thread.iter().flat_map(|t| t.rows.iter()))
            .filter(|row| self.snapshot.me == Some(row.author))
            .map(|row| row.entry_hash)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let Some(conn) = self.conn.as_mut() else {
            return;
        };
        let answer = until_stopped(&self.rt, &self.stop, async {
            let instance = match conn
                .client
                .request(&Request::ArrivalHead { channel_id: room })
                .await
                .map_err(|e| e.to_string())?
            {
                Frame::ArrivalHead { head } => head.instance,
                Frame::Error { reason } => return Err(reason),
                _ => return Err("unexpected footer room identity".to_owned()),
            };
            let mut own = Own::default();
            for chunk in entries.chunks(128) {
                let selected = chunk
                    .iter()
                    .map(|entry| vox_core::node::api::FooterSelection {
                        entry: *entry,
                        read_after: None,
                        pulled_after: None,
                    })
                    .collect();
                match conn
                    .client
                    .request(&Request::Footers {
                        channel_id: room,
                        instance,
                        entries: selected,
                        limit: 8,
                    })
                    .await
                    .map_err(|e| e.to_string())?
                {
                    Frame::Footers {
                        instance: actual,
                        rows,
                    } if actual == instance => {
                        for row in rows {
                            if !row.present {
                                continue;
                            }
                            if row.read_after.is_some() {
                                own.read_more.insert(row.entry);
                            }
                            if row.pulled_after.is_some() {
                                own.pulled_more.insert(row.entry);
                            }
                            own.read_by.push((row.entry, row.read_by));
                            own.pulled_by.push((row.entry, row.pulled_by));
                            own.held.push((row.entry, row.held));
                            own.others = row.others;
                        }
                    }
                    Frame::Error { reason } => return Err(reason),
                    _ => return Err("unexpected message footers".to_owned()),
                }
            }
            Ok(own)
        });
        match answer {
            Some(Ok(own)) => {
                self.footer_room = Some(room);
                self.footer_own = own;
            }
            Some(Err(reason)) => {
                self.footer_room = None;
                self.footer_own = Own::default();
                self.notice = Some(reason);
            }
            None => {}
        }
    }

    /// Status carries the OS write failure without adding private storage state to a snapshot.
    fn ask_storage_health(&mut self) {
        let at = vox_core::node::ipc::NodeSocket {
            connector: Some(crate::account_client::connector(self.account.clone())),
            ..vox_core::node::ipc::NodeSocket::one_shot(self.account.socket(), self.node.clone())
        };
        let Some(Ok(json)) =
            until_stopped(&self.rt, &self.stop, vox_core::node::status::request(&at))
        else {
            return;
        };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&json) else {
            return;
        };
        self.room_save_errors.clear();
        if let Some(rows) = v["unhealthy"].as_array() {
            for row in rows {
                if let Some(id) = row["key"]
                    .as_str()
                    .and_then(|k| k.strip_prefix("room-store:"))
                    .and_then(|id| b32_decode(id, "room").ok())
                {
                    self.room_save_errors.insert(
                        id,
                        row["message"].as_str().unwrap_or("cannot save").to_owned(),
                    );
                }
            }
        }
        let mut recovered = BTreeSet::new();
        if let Some(rows) = v["recovered"].as_array() {
            for row in rows {
                let Some(key) = row["key"].as_str() else {
                    continue;
                };
                if !self.recovered_rooms.contains(key) {
                    self.notice = row["message"].as_str().map(str::to_owned);
                }
                recovered.insert(key.to_owned());
            }
        }
        self.recovered_rooms = recovered;
    }

    /// Ask the daemon whether its `.vox` proxy runs, every [`PROXY_EVERY`], on a connection of
    /// its own that attaches nothing: the Shared pane's proxy-running fact.
    fn ask_proxy(&mut self) {
        if self
            .proxy_asked
            .is_some_and(|at| at.elapsed() < PROXY_EVERY)
        {
            return;
        }
        self.proxy_asked = Some(Instant::now());
        let at = vox_core::node::ipc::NodeSocket {
            path: self.account.socket(),
            using: UseNode {
                node: self.node.clone(),
                attach: AttachMode::No,
                passphrase: None,
                anchors: Vec::new(),
            },
            waiting: None,
            expected_identity: None,
            connector: Some(crate::account_client::connector(self.account.clone())),
        };
        let asked = until_stopped(&self.rt, &self.stop, vox_core::node::nameipc::proxy(&at));
        if let Some(asked) = asked {
            self.proxy = Some(asked.map_err(|e| match e {
                vox_core::error::Error::AppRefused(reason) => reason,
                other => other.to_string(),
            }));
        }
    }

    /// Read only unseeded or dirty off-screen rooms. Only scalar facts per currently open room
    /// survive the request, including its scan limit; no unread message bodies are collected.
    fn count_unread(&mut self) {
        self.unread.retain(|cid, _| {
            self.snapshot
                .open
                .iter()
                .any(|room| room.channel_id == *cid)
        });
        self.seeded.retain(|cid| {
            self.snapshot
                .open
                .iter()
                .any(|room| room.channel_id == *cid)
        });
        self.notified.retain(|cid| {
            self.snapshot
                .open
                .iter()
                .any(|room| room.channel_id == *cid)
        });
        let due: Vec<_> = self
            .snapshot
            .open
            .iter()
            .map(|room| room.channel_id)
            .filter(|cid| {
                Some(*cid) != self.active
                    && (!self.seeded.contains(cid) || self.unread.get(cid).is_some_and(|u| u.dirty))
            })
            .collect();
        for cid in due {
            let Some(conn) = self.conn.as_mut() else {
                return;
            };
            let answer = until_stopped(
                &self.rt,
                &self.stop,
                conn.client
                    .request(&Request::UnreadSummary { channel_id: cid }),
            );
            let summary = match answer {
                Some(Ok(Frame::UnreadSummary { summary })) => summary,
                Some(Ok(Frame::Error { reason })) => {
                    self.notice = Some(reason);
                    continue;
                }
                _ => continue,
            };
            self.unread.insert(
                cid,
                RoomUnread {
                    to_you: usize::try_from(summary.addressed).unwrap_or(usize::MAX),
                    urgent: usize::try_from(summary.urgent).unwrap_or(usize::MAX),
                    new: usize::try_from(summary.new).unwrap_or(usize::MAX),
                    coordination: usize::try_from(summary.coordination).unwrap_or(usize::MAX),
                    scan_limited: summary.scan_limited,
                    ..RoomUnread::default()
                },
            );
            self.seeded.insert(cid);
        }
    }

    /// **Verify what this node pulled of the room on screen's image shares** (ADR-028 F-11): each
    /// visible pull record new here is handed to the single in-flight worker, which hashes and decodes the
    /// copy ([`crate::images::verify_and_decode`]), so a large file never holds up a frame. The
    /// daemon checked it as it pulled; this checks the file that is there now, which is what is
    /// drawn. What the checks found is taken in here too.
    fn check_pulls(&mut self) {
        while let Ok((entry, state)) = self.image_checks.1.try_recv() {
            if self.image_pending == Some(entry) {
                self.image_pending = None;
            }
            if self.image_visible.contains(&entry) {
                self.images.insert(entry, state);
            }
        }
        if self.image_pending.is_some() {
            return;
        }
        let Some(t) = self.timeline.as_ref() else {
            return;
        };
        let Ok(paths) = self.account.node_paths(&self.node) else {
            return;
        };
        for row in &t.rows {
            if !self.image_visible.contains(&row.entry_hash)
                || self.checked.contains(&row.entry_hash)
            {
                continue;
            }
            let Ok(e) = vox_agentcomms::envelope::Envelope::parse(&row.text) else {
                continue;
            };
            let (Some(sha), Some(size)) = (
                e.data.get("sha256").and_then(serde_json::Value::as_str),
                e.data.get("size").and_then(serde_json::Value::as_u64),
            ) else {
                continue;
            };
            if e.data.get("image").is_none() {
                continue;
            }
            let Some(p) = vox_core::node::pulls::recorded_entry(&paths, &row.entry_hash)
                .filter(|p| p.room == t.channel_id)
            else {
                continue;
            };
            self.checked.insert(p.entry);
            if size > MAX_DRAWN_BYTES {
                self.images.insert(
                    p.entry,
                    crate::viewmodel::ImageState::NotDrawn(crate::images::PAST_LIMITS),
                );
                continue;
            }
            let (tx, sha, entry) = (self.image_checks.0.clone(), sha.to_owned(), p.entry);
            let spawned = std::thread::Builder::new()
                .name("vox-image-check".into())
                .spawn(move || {
                    let _ = tx.send((entry, crate::images::verify_and_decode(&p.path, size, &sha)));
                });
            if spawned.is_err() {
                // Not checked now; looked at again on the next draw.
                self.checked.remove(&entry);
            } else {
                self.image_pending = Some(entry);
                break;
            }
        }
    }

    /// Send `act` to the Session `id` of `node` in `room`, through the one sender `vox room
    /// session` uses, and say what came of it in its words (ADR-029 DR-1, DR-6, CL-1).
    fn drive(
        &mut self,
        room: Digest32,
        node: Digest32,
        id: &str,
        act: crate::viewmodel::DriveAct,
    ) -> CommandStatus {
        use crate::session_drive_ui as d;
        use crate::viewmodel::DriveAct;
        let names = Ring {
            keyring: &self.snapshot.keyring,
            presented: &self.presented,
            me: self.snapshot.me,
        };
        let alias = names.author(&node);
        let row = match self.lookup_session(room, node, id) {
            Ok(Some(row)) => row,
            Ok(None) => {
                return CommandStatus::Said(format!("no Session in this room is named {id}"))
            }
            Err(why) => return CommandStatus::Said(why),
        };
        let t = d::Target {
            room,
            node,
            session: id.to_owned(),
            label: vox_agentcomms::envelope::session_label(&alias, row.name.as_deref(), id),
            node_alias: alias.clone(),
            can_drive: row.can_drive,
        };
        let paths = match self.account.node_paths(&self.node) {
            Ok(p) => p,
            Err(e) => return CommandStatus::Said(format!("not sent to {}: {e}", t.label)),
        };
        let said = until_stopped(&self.rt, &self.stop, async {
            match &act {
                DriveAct::Say(text) => d::say(&paths, &t, text).await,
                DriveAct::Slash(text) => d::slash(&paths, &t, text).await,
                DriveAct::Interrupt => d::interrupt(&paths, &t).await,
                DriveAct::Stop => d::stop(&paths, &t).await,
                DriveAct::Approve(r, occurrence) => d::approve(&paths, &t, r, occurrence).await,
                DriveAct::Reject(r, occurrence, why) => {
                    d::reject(&paths, &t, r, occurrence, why.as_deref()).await
                }
                DriveAct::Answer(r, occurrence, answers) => {
                    d::answer(&paths, &t, r, occurrence, answers).await
                }
                DriveAct::File(path, note) => {
                    d::file(&paths, &t, std::path::Path::new(path), note.as_deref()).await
                }
            }
        });
        // What the Session says of it is read again at once.
        self.session_stale = true;
        self.waiting_stale = true;
        match said {
            Some(Ok(s) | Err(s)) => CommandStatus::Said(s),
            None => CommandStatus::Said(format!("not sent to {}: the TUI is stopping", t.label)),
        }
    }

    fn lookup_session(
        &mut self,
        room: Digest32,
        node: Digest32,
        id: &str,
    ) -> Result<Option<vox_core::node::sessions::SessionRow>, String> {
        let conn = self.conn.as_mut().ok_or("the node is not Ready")?;
        let answer = until_stopped(
            &self.rt,
            &self.stop,
            conn.client.session_lookup(room, node, id.to_owned()),
        )
        .ok_or("the TUI is stopping")?;
        match self
            .answered(answer)
            .map_err(|e| lost_status(e).message())?
        {
            Frame::SessionsPage {
                mut sessions,
                summaries,
                more: false,
                ..
            } if sessions.len() <= 1
                && sessions.len() == summaries.len()
                && sessions.iter().all(|s| s.node == node && s.id == id) =>
            {
                Ok(sessions.pop())
            }
            Frame::Error { reason } => Err(reason),
            _ => Err("the daemon did not answer the selected Session".into()),
        }
    }

    fn load_sessions_page(
        &mut self,
        room: Digest32,
        after: Option<Digest32>,
        ended: bool,
    ) -> Result<(), String> {
        let revision = self
            .snapshot
            .open
            .iter()
            .find(|r| r.channel_id == room)
            .map(|r| r.session_revision)
            .ok_or("the room is not open")?;
        let conn = self.conn.as_mut().ok_or("the node is not Ready")?;
        let request = if ended {
            Request::SessionsPage {
                channel_id: room,
                after,
            }
        } else {
            Request::SessionsOpenPage {
                channel_id: room,
                after,
            }
        };
        // A page torn by the room's Sessions moving under it is asked again, not shown as an
        // error or an empty list (`IpcClient::session_selection`, ADR-056 D-4).
        let answer = until_stopped(
            &self.rt,
            &self.stop,
            conn.client.session_selection(&request),
        )
        .ok_or("the TUI is stopping")?;
        match self
            .answered(answer)
            .map_err(|e| lost_status(e).message())?
        {
            Frame::SessionsPage {
                sessions,
                summaries,
                more,
                ..
            } => {
                if sessions.len() != summaries.len() {
                    return Err("the Session page has mismatched summaries".into());
                }
                let next = more.then(|| sessions.last().map(|s| s.opening)).flatten();
                if more && (next.is_none() || next == after) {
                    return Err("the Session page made no progress".into());
                }
                let listing = if ended {
                    &mut self.ended_listing
                } else {
                    &mut self.session_listing
                };
                *listing = Some(SessionListing {
                    room,
                    after,
                    next,
                    revision,
                    rows: sessions,
                    summaries,
                });
                Ok(())
            }
            Frame::Error { reason } => Err(reason),
            _ => Err("the daemon did not answer the Session page".into()),
        }
    }

    fn read_sessions_page(&mut self) {
        let Some(room) = self.active else {
            self.session_listing = None;
            self.ended_listing = None;
            return;
        };
        let Some(revision) = self
            .snapshot
            .open
            .iter()
            .find(|r| r.channel_id == room)
            .map(|r| r.session_revision)
        else {
            return;
        };
        for ended in [false, true] {
            let listing = if ended {
                &self.ended_listing
            } else {
                &self.session_listing
            };
            let current = listing.as_ref().filter(|p| p.room == room);
            // History is read only after the person opens its menu; each refresh is one page.
            if (ended && current.is_none()) || current.is_some_and(|p| p.revision == revision) {
                continue;
            }
            let after = current.and_then(|p| p.after);
            if let Err(why) = self.load_sessions_page(room, after, ended) {
                self.notice = Some(why);
                // A refused projection cannot authorize stale tabs or history metadata.
                if ended {
                    self.ended_listing = None;
                } else {
                    self.session_listing = None;
                }
            }
            self.invalidate_attention();
            self.session_stale = true;
        }
    }

    /// Exact authorized room totals come from the daemon's sealed aggregate; displayed
    /// metadata pages alone never stand for the entire room's pending requests.
    fn count_waiting(&mut self) {
        let rooms: Vec<_> = self
            .snapshot
            .open
            .iter()
            .map(|r| (r.channel_id, r.session_revision))
            .collect();
        if !self.waiting_stale && rooms == self.waiting_of {
            return;
        }
        let mut complete = true;
        for (room, revision) in &rooms {
            if !self.waiting_stale && self.waiting_of.contains(&(*room, *revision)) {
                continue;
            }
            let Some(conn) = self.conn.as_mut() else {
                return;
            };
            let Some(answer) =
                until_stopped(&self.rt, &self.stop, conn.client.sessions_waiting(*room))
            else {
                return;
            };
            match self.answered(answer) {
                Ok(Frame::SessionsWaiting {
                    waiting,
                    catching_up,
                }) => {
                    self.waiting.insert(
                        *room,
                        (usize::try_from(waiting).unwrap_or(usize::MAX), catching_up),
                    );
                }
                Ok(Frame::Error { reason }) => {
                    self.notice = Some(reason);
                    complete = false;
                }
                Err(error) => {
                    self.notice = Some(lost_status(error).message());
                    complete = false;
                }
                _ => {
                    self.notice = Some("the daemon did not answer pending Session requests".into());
                    complete = false;
                }
            }
        }
        self.waiting
            .retain(|room, _| rooms.iter().any(|(r, _)| r == room));
        if complete {
            self.waiting_of = rooms;
            self.waiting_stale = false;
        }
    }

    fn invalidate_attention(&mut self) {
        if let Some(task) = self.attention_task.take() {
            task.abort();
        }
        self.attention_token = std::sync::Arc::new(());
        self.attention_selected = None;
        self.attention_page = None;
        self.attention_pending = None;
        self.attention_error = None;
        self.attention_later = false;
        self.attention_dirty = true;
    }

    fn attention_current(&self) -> Option<crate::session_cli::AttentionSelection> {
        if self.conn.is_none() || self.ended.is_some() || self.session_stale {
            return None;
        }
        let (room, owner, id) = self.shown_session.as_ref()?;
        if self.active != Some(*room) {
            return None;
        }
        let row = self.selected_session.as_ref()?;
        if row.node != *owner || row.id != *id || !row.open || !row.can_drive {
            return None;
        }
        Some(crate::session_cli::AttentionSelection {
            actor: self.snapshot.me?,
            room: *room,
            owner: *owner,
            session: id.clone(),
            opening: row.opening,
            instance: self.session_instance?,
        })
    }

    fn request_attention(&mut self, next: bool) {
        let Some(selected) = self.attention_current() else {
            self.invalidate_attention();
            self.attention_error = Some("select an open Session with drive access first".into());
            return;
        };
        let after = if next {
            if self.attention_selected.as_ref() != Some(&selected) {
                return;
            }
            let Some(after) = self.attention_page.as_ref().and_then(|p| p.next) else {
                return;
            };
            Some(after)
        } else {
            None
        };
        self.invalidate_attention();
        self.attention_dirty = false;
        self.attention_later = next;
        self.attention_selected = Some(selected.clone());
        let Some(attachment) = self.conn.as_ref().and_then(|conn| conn.client.attachment()) else {
            self.attention_error = Some("the daemon did not identify the node attachment".into());
            return;
        };
        let paths = match self.account.node_paths(&self.node) {
            Ok(paths) => paths,
            Err(e) => {
                self.attention_error = Some(e.to_string());
                return;
            }
        };
        let mut at = match crate::client::one_shot(&paths) {
            Ok(at) => at.for_attachment(attachment, false),
            Err(e) => {
                self.attention_error = Some(e.to_string());
                return;
            }
        };
        at.expected_identity = Some(selected.actor);
        at.waiting = None; // A worker must not write diagnostic text over the terminal UI.
        let token = self.attention_token.clone();
        let tx = self.tx.clone();
        self.attention_task = Some(self.rt.spawn(async move {
            let result = crate::session_cli::attention_page(&at, &selected, after).await;
            let _ = tx
                .send(Ev::Attention(Box::new(AttentionResult {
                    token,
                    selected,
                    result,
                })))
                .await;
        }));
    }

    fn update_attention(&mut self) {
        let Some(current) = self.attention_current() else {
            if self.attention_selected.is_some() {
                self.invalidate_attention();
            }
            return;
        };
        if self
            .attention_selected
            .as_ref()
            .is_some_and(|old| *old != current)
        {
            self.invalidate_attention();
        }
        if self.attention_dirty {
            self.request_attention(false);
        } else if let Some(result) = self.attention_pending.take() {
            if self.attention_selected.as_ref() == Some(&current) {
                match result {
                    Ok(page) => {
                        self.attention_page = Some(page);
                        self.attention_error = None;
                    }
                    Err(why) => {
                        self.attention_page = None;
                        self.attention_error =
                            Some(vox_text::shown(&why, vox_core::node::attention::MAX_BYTES));
                    }
                }
            }
        }
    }

    fn attention_view(&self, room: Digest32) -> Option<crate::viewmodel::SessionAttentionView> {
        let current = self.attention_current()?;
        if current.room != room {
            return None;
        }
        let mut lines = Vec::new();
        if let Some(page) = &self.attention_page {
            if page.rows.is_empty() && !page.preparing {
                lines.push("No observations on this page.".into());
            }
            for row in &page.rows {
                lines.push(format!(
                    "{} · message {}",
                    crate::session_cli::attention_words(row),
                    vox_core::node::link::b32_encode(&row.source)
                ));
                lines.push(format!("  observed {} ms since Unix epoch", row.at_millis));
                if let Some(answer) = row.answer {
                    lines.push(format!(
                        "  answer: {}",
                        vox_core::node::link::b32_encode(&answer)
                    ));
                }
                if let Some(reason) = &row.reason {
                    lines.push(format!(
                        "  {}",
                        vox_text::shown(reason, vox_core::node::attention::MAX_BYTES)
                    ));
                }
            }
        }
        Some(crate::viewmodel::SessionAttentionView {
            lines,
            preparing: self.attention_page.as_ref().is_some_and(|p| p.preparing),
            loading: self.attention_task.is_some(),
            error: self.attention_error.clone(),
            more: self
                .attention_page
                .as_ref()
                .is_some_and(|p| p.next.is_some()),
            later: self.attention_later,
        })
    }

    /// Read the shown Session's entries when they are stale, and draw them as `vox room
    /// session` does (ADR-029 SC-1, CL-1). Entries this node cannot open are not among them: a
    /// member without drive reads none (SC-2).
    fn read_session(&mut self) {
        let Some((room, node, id)) = self.shown_session.clone() else {
            return;
        };
        if Some(room) != self.active {
            return;
        }
        if !self.session_stale && !self.session_want_older {
            return;
        }
        let which = vox_core::node::drive::SessionFilter::Session(id.clone());
        if std::mem::take(&mut self.session_want_older) && self.session_older > 0 {
            if let Some(first) = self.session_rows.first().map(|r| r.entry_hash) {
                if let Some((rows, older, instance, gap)) =
                    self.session_page(room, which.clone(), Some(first))
                {
                    self.session_instance = Some(instance);
                    self.session_gap = Some(gap);
                    self.session_before = Some(first);
                    self.session_rows = rows;
                    self.session_older = older;
                }
            }
        }
        if std::mem::take(&mut self.session_stale) {
            let selected = match self.lookup_session(room, node, &id) {
                Ok(row) => row,
                Err(why) => {
                    self.notice = Some(why);
                    self.session_gap = None;
                    self.session_stale = true;
                    return;
                }
            };
            let Some((rows, older, instance, gap)) =
                self.session_page(room, which, self.session_before)
            else {
                self.session_stale = true;
                return;
            };
            self.session_instance = Some(instance);
            self.session_gap = Some(gap);
            self.selected_session = selected;
            self.session_rows = rows;
            self.session_older = older;
        }
        // The Session's own entries and the drive entries naming it, in written order: as
        // `vox room session` takes them.
        let mine = crate::session_cli::of_session(self.session_rows.clone(), &id, &node);
        let me = self.snapshot.me;
        let names = Ring {
            keyring: &self.snapshot.keyring,
            presented: &self.presented,
            me,
        };
        let label = self
            .selected_session
            .as_ref()
            .filter(|x| x.node == node && x.id == id)
            .map_or_else(
                || vox_agentcomms::envelope::session_label(&names.author(&node), None, &id),
                |x| {
                    vox_agentcomms::envelope::session_label(
                        &names.author(&node),
                        x.name.as_deref(),
                        &x.id,
                    )
                },
            );
        // A waiting question's questions, from its entry, for an answer (DR-1.5).
        let questions = |reference: &str, occurrence: &str| {
            mine.iter()
                .filter_map(|r| serde_json::from_str::<serde_json::Value>(&r.body).ok())
                .find(|v| {
                    v["kind"] == "question"
                        && v["ref"] == reference
                        && v["occurrence"] == occurrence
                })
                .map(|v| crate::session_drive_ui::questions(&v))
                .unwrap_or_default()
        };
        self.session_lines = crate::session_cli::lines(&mine, &label, &names)
            .into_iter()
            .map(|l| crate::viewmodel::SessionLineView {
                questions: if l.waiting == Some(crate::session_cli::Waiting::Question) {
                    questions(
                        &l.reference,
                        l.request
                            .as_ref()
                            .map(|q| q.occurrence.as_str())
                            .unwrap_or_default(),
                    )
                } else {
                    Vec::new()
                },
                text: l.text,
                details: l.details,
                occurrence: l
                    .request
                    .as_ref()
                    .map(|q| q.occurrence.clone())
                    .unwrap_or_default(),
                reference: l.reference,
                waiting: l.waiting,
            })
            .collect();
    }

    fn read_timeline(&mut self) {
        let Some(cid) = self.active else {
            self.timeline = None;
            self.member_platforms = None;
            return;
        };
        if !self.snapshot.open.iter().any(|o| o.channel_id == cid) {
            return;
        }
        let current = self
            .timeline
            .as_mut()
            .filter(|t| t.channel_id == cid && t.view == self.room_view);
        let instance = current.as_ref().map(|t| t.instance);
        let before = match current {
            Some(t) => {
                let latest = std::mem::take(&mut t.want_latest);
                let older = std::mem::take(&mut t.want_older);
                if latest {
                    None
                } else if older && t.older > 0 {
                    let Some(first) = t.rows.first() else {
                        self.notice =
                            Some("the room page has no continuation; press End to refresh".into());
                        return;
                    };
                    Some(first.entry_hash)
                } else if t.stale {
                    t.before
                } else {
                    return;
                }
            }
            None => None,
        };
        let Some(conn) = self.conn.as_mut() else {
            return;
        };
        let view = self.room_view.clone();
        let answer = until_stopped(&self.rt, &self.stop, async {
            let stamp = page_revision(&mut conn.client, cid).await?;
            let actual = match conn
                .client
                .request(&Request::ArrivalHead { channel_id: cid })
                .await
                .map_err(|e| format!("the saved room could not be read: {e}"))?
            {
                Frame::ArrivalHead { head } => head.instance,
                Frame::Error { reason } => return Err(reason.into()),
                Frame::NodeDetached { .. } => return Err(PageFailure::Detached),
                _ => return Err("the daemon did not answer the saved room identity".into()),
            };
            if instance.is_some_and(|saved| saved != actual) {
                return Err("the saved room changed; select the room again".into());
            }
            let (rows, older) = match conn
                .client
                .request(&Request::RoomViewPage {
                    channel_id: cid,
                    view: view.clone(),
                    instance: Some(actual),
                    before,
                    limit: 0,
                })
                .await
                .map_err(|e| format!("the room page could not be read: {e}"))?
            {
                Frame::RoomPage { rows, older, .. } => (rows, older),
                Frame::Error { reason } => return Err(reason.into()),
                Frame::NodeDetached { .. } => return Err(PageFailure::Detached),
                _ => return Err("the daemon did not answer the room page".into()),
            };
            if older > 0
                && (rows.is_empty() || rows.first().is_some_and(|r| Some(r.entry_hash) == before))
            {
                return Err("the room page made no progress; press End to refresh".into());
            }
            if page_revision(&mut conn.client, cid).await? != stamp {
                return Err(
                    "the room changed while reading its page; the previous page remains shown"
                        .into(),
                );
            }
            match conn
                .client
                .request(&Request::ArrivalHead { channel_id: cid })
                .await
                .map_err(|e| format!("the saved room could not be read: {e}"))?
            {
                Frame::ArrivalHead { head } if head.instance == actual => {}
                Frame::ArrivalHead { .. } => {
                    return Err("the saved room changed; select the room again".into());
                }
                Frame::Error { reason } => return Err(reason.into()),
                Frame::NodeDetached { .. } => return Err(PageFailure::Detached),
                _ => return Err("the daemon did not answer the saved room identity".into()),
            }
            Ok::<_, PageFailure>((rows, older, actual))
        });
        let (rows, older, instance) = match answer {
            Some(Ok(page)) => page,
            Some(Err(PageFailure::Detached)) => {
                self.detached();
                return;
            }
            Some(Err(PageFailure::Refused(why))) => {
                self.notice = Some(why);
                self.asked = None;
                return;
            }
            None => return,
        };
        let newest = rows
            .iter()
            .filter(|r| !r.owed)
            .max_by_key(|r| r.arrival)
            .map(|r| r.entry_hash);
        match self
            .timeline
            .as_mut()
            .filter(|t| t.channel_id == cid && t.view == self.room_view)
        {
            Some(t) => {
                if before.is_none() {
                    t.cursor = newest.or(t.cursor);
                }
                t.before = before;
                t.rows = rows;
                t.older = older;
                t.instance = instance;
                t.stale = false;
                t.projected = None;
            }
            None => {
                self.timeline = Some(Timeline {
                    channel_id: cid,
                    before,
                    cursor: newest,
                    rows,
                    older,
                    instance,
                    view: self.room_view.clone(),
                    want_older: false,
                    want_latest: false,
                    stale: false,
                    projected: None,
                });
            }
        }
        if let Some(t) = self.timeline.as_ref() {
            let shown: BTreeSet<_> = t.rows.iter().map(|r| r.entry_hash).collect();
            self.marked.retain(|h| shown.contains(h));
            self.checked.retain(|h| shown.contains(h));
            self.images.retain(|h, _| shown.contains(h));
        }
        self.threads_stale = true;
    }

    /// Read summaries for General's loaded roots and one explicitly opened reply page.
    /// Nothing drains a thread, and a failed read never leaves old replies looking current.
    fn read_threads(&mut self) {
        let Some(cid) = self.active else {
            self.thread = None;
            self.thread_summaries.clear();
            return;
        };
        let changed = std::mem::take(&mut self.threads_stale);
        if changed {
            if let Some(thread) = self.thread.as_mut().filter(|_| changed) {
                thread.stale = true;
            }
            // Only on-screen roots, not every loaded message or the whole room.
            let mut roots = self.thread_roots.clone();
            roots.extend(self.thread.as_ref().map(|t| t.root));
            self.thread_summaries.retain(|root, _| roots.contains(root));
            for root in roots {
                let Some(conn) = self.conn.as_mut() else {
                    return;
                };
                let Some(answer) = until_stopped(
                    &self.rt,
                    &self.stop,
                    conn.client.request(&Request::ThreadSummary {
                        channel_id: cid,
                        root,
                        after_author: None,
                    }),
                ) else {
                    return;
                };
                match self.answered(answer) {
                    Ok(Frame::ThreadSummary {
                        reply_count,
                        last_reply_millis,
                        authors,
                        next_author,
                    }) => {
                        let summary = ThreadSummary {
                            replies: reply_count,
                            last_reply: last_reply_millis,
                            authors,
                            more_authors: next_author.is_some(),
                        };
                        if self.thread_summaries.get(&root) != Some(&summary) {
                            if let Some(t) = self.thread.as_mut().filter(|t| t.root == root) {
                                t.stale = true;
                            }
                        }
                        self.thread_summaries.insert(root, summary);
                    }
                    Ok(Frame::Error { reason }) => {
                        self.thread_summaries.remove(&root);
                        self.notice = Some(format!("thread summary unavailable: {reason}"));
                    }
                    _ => {
                        self.thread_summaries.remove(&root);
                    }
                }
            }
        }
        let Some(thread) = self.thread.as_ref().filter(|t| t.stale) else {
            return;
        };
        // A page continues after the last reply's arrival in the saved copy its first page was
        // read in, never after its hash, which the node refuses once it names a message that
        // came back after a removal took it away (ADR-053 MP-11).
        let (root, since, next) = (
            thread.root,
            if thread.next {
                thread
                    .instance
                    .zip(thread.rows.last())
                    .map(|(instance, r)| HistoryCursor {
                        instance,
                        arrival: r.arrival,
                    })
            } else {
                thread.since
            },
            thread.next,
        );
        let Some(conn) = self.conn.as_mut() else {
            return;
        };
        let Some(answer) = until_stopped(&self.rt, &self.stop, async {
            let instance = match since {
                Some(at) => at.instance,
                None => match conn
                    .client
                    .request(&Request::ArrivalHead { channel_id: cid })
                    .await?
                {
                    Frame::ArrivalHead { head } => head.instance,
                    other => return Ok((other, None)),
                },
            };
            let page = conn
                .client
                .request(&Request::Thread {
                    channel_id: cid,
                    root,
                    since: None,
                    resume: since,
                })
                .await?;
            Ok::<_, vox_core::error::Error>((page, Some(instance)))
        }) else {
            return;
        };
        let (answer, instance) = match answer {
            Ok((page, instance)) => (Ok(page), instance),
            Err(e) => (Err(e), None),
        };
        match self.answered(answer) {
            Ok(Frame::Rows { rows }) => {
                if let Some(thread) = self.thread.as_mut() {
                    thread.stale = false;
                    thread.next = false;
                    if next && rows.is_empty() {
                        thread.more = false;
                        self.notice = Some("No further replies in this thread".to_owned());
                    } else {
                        thread.since = since;
                        thread.instance = instance;
                        thread.rows = rows.into_iter().filter(|r| r.entry_hash != root).collect();
                        thread.projected = None;
                        thread.more = !thread.rows.is_empty();
                    }
                }
            }
            Ok(Frame::Error { reason }) => {
                self.thread = None;
                self.notice = Some(format!(
                    "thread unavailable: {reason}; open it again to read its first page"
                ));
            }
            _ => {
                self.thread = None;
            }
        }
    }

    /// The room on screen's rows for the UI: only the rows added since the last frame are
    /// projected, unless who the authors are changed (a keyring rename) or a row was replaced.
    fn project_timeline(
        &mut self,
        me: Option<Digest32>,
        keyring: &KeyringState,
        own: &Own,
        names: &vox_core::node::resolver::VoxResolver,
        thread: bool,
    ) -> std::sync::Arc<Vec<MessageView>> {
        let ring = Ring {
            keyring,
            presented: &self.presented,
            me,
        };
        let shown_names = ring.shown();
        let images = &self.images;
        let (held, projected, general) = if thread {
            let Some(t) = self.thread.as_mut() else {
                return std::sync::Arc::default();
            };
            (
                &t.rows,
                &mut t.projected,
                self.timeline.as_ref().map(|t| &t.rows),
            )
        } else {
            let Some(t) = self.timeline.as_mut() else {
                return std::sync::Arc::default();
            };
            (&t.rows, &mut t.projected, None)
        };
        // **An image a message shares** (ADR-028 F-9, F-11): as announced, with this node's copy
        // once it is verified here.
        let image_of = |r: &MessageRow| {
            let e = vox_agentcomms::envelope::Envelope::parse(&r.text).ok()?;
            if e.kind != crate::room_cli::FILE {
                return None;
            }
            let image = e.data.get("image")?;
            Some(ImageView {
                name: e.data.get("name")?.as_str()?.to_owned(),
                width: image.get("width")?.as_u64()?,
                height: image.get("height")?.as_u64()?,
                state: images
                    .get(&r.entry_hash)
                    .cloned()
                    .unwrap_or(crate::viewmodel::ImageState::Unverified),
            })
        };
        let name_of = |author: &Digest32| {
            if me == Some(*author) {
                "you".to_owned()
            } else {
                ring.member_in(&shown_names, author)
            }
        };
        // **One level** (ADR-028 R-9, #485): the entry `re` names, as this room holds it.
        let quote_of = |r: &MessageRow| {
            let re = vox_agentcomms::envelope::Envelope::parse(&r.text)
                .ok()?
                .re
                .and_then(|re| b32_decode(&re.trim().to_ascii_lowercase(), "re").ok())?;
            let text = held
                .iter()
                .chain(general.into_iter().flat_map(|rows| rows.iter()))
                .find(|p| p.entry_hash == re && !p.owed)
                .map(|p| {
                    let words = crate::agent_hook::words(&p.text);
                    let first = words.lines().next().unwrap_or_default();
                    let cut: String = first.chars().take(QUOTE_CHARS).collect();
                    let more =
                        if first.chars().count() > QUOTE_CHARS || words.lines().nth(1).is_some() {
                            "…"
                        } else {
                            ""
                        };
                    format!("{}: {cut}{more}", name_of(&p.author))
                });
            Some(QuoteView {
                entry_hash: re,
                text,
            })
        };
        let readers = |r: &MessageRow| -> String {
            if me != Some(r.author) {
                return String::new();
            }
            let Some((_, who)) = own.read_by.iter().find(|(e, _)| *e == r.entry_hash) else {
                return String::new();
            };
            let mut names: Vec<String> = who
                .iter()
                .map(|fp| ring.member_in(&shown_names, fp))
                .collect();
            names.sort();
            if own.read_more.contains(&r.entry_hash) {
                names.push("more readers — vox room read --json shows all".into());
            }
            names.join(", ")
        };
        // Who pulled a share it sent, whole, from its daemon's own record (ADR-028 F-7).
        let pullers = |r: &MessageRow| -> String {
            if me != Some(r.author) {
                return String::new();
            }
            let Some((_, who)) = own.pulled_by.iter().find(|(e, _)| *e == r.entry_hash) else {
                return String::new();
            };
            let mut names: Vec<String> = who
                .iter()
                .map(|fp| ring.member_in(&shown_names, fp))
                .collect();
            names.sort();
            if own.pulled_more.contains(&r.entry_hash) {
                names.push("more recipients — vox room read --json shows all".into());
            }
            names.join(", ")
        };
        // Where a message it sent is, while no member is known to have read it (ADR-028 R-6):
        // from what other members' nodes said they hold, never from what was sent them.
        let whereabouts = |r: &MessageRow| -> String {
            if me != Some(r.author) {
                return String::new();
            }
            match own.held.iter().find(|(e, _)| *e == r.entry_hash) {
                None => String::new(),
                Some((_, n)) => vox_text::read::whereabouts(*n, own.others),
            }
        };
        let view_of = |r: &MessageRow| MessageView {
            entry_hash: r.entry_hash,
            author: r.author,
            author_nick: match ring.trust(&r.author) {
                // A node not in the known keyring is offered the one trust action (ADR-028 K-5).
                TrustOf::NotTrusted if me != Some(r.author) => format!(
                    "{} (not in keyring · {})",
                    name_of(&r.author),
                    crate::ident::trust_hint(&r.author)
                ),
                TrustOf::NotTrusted | TrustOf::Trusted { .. } | TrustOf::NotKnown => {
                    name_of(&r.author)
                }
            },
            // The wire names addressees by fingerprint; the timeline by this node's own names.
            addressed: if r.owed {
                String::new()
            } else {
                crate::agent_hook::addressed(
                    &r.text,
                    me.as_ref(),
                    crate::ident::Keyring::of(keyring.known().map(|_| &shown_names[..])),
                )
            },
            // Milliseconds: the timeline orders by it (a whole second put a room's change made
            // just after a post above it); only a display rounds it.
            timestamp: r.created_millis,
            // As `vox room read` and the drain show it, a structured post by its words (#406), and
            // an address in it readable, in this node's names (ADR-028 S-1a).
            body: Some(if r.owed {
                vox_core::node::api::NOT_RECEIVED_YET.to_owned()
            } else {
                names.readable_in(&crate::agent_hook::words(&r.text))
            }),
            late: r.late,
            read_by: readers(r),
            pulled_by: pullers(r),
            whereabouts: whereabouts(r),
            quote: if r.owed { None } else { quote_of(r) },
            image: if r.owed { None } else { image_of(r) },
            tags: vox_core::node::api::message_tags(&r.text),
            thread: thread_root(r),
        };
        // A quote whose message arrives after its reply is projected again with it.
        let quoted_late = |p: &Projected| {
            p.rows.iter().any(|v| {
                v.quote.as_ref().is_some_and(|q| {
                    q.text.is_none() && held[p.len..].iter().any(|r| r.entry_hash == q.entry_hash)
                })
            })
        };
        match projected.as_mut() {
            Some(p)
                if p.me == me
                    && p.verified == images.len()
                    && p.trusted == shown_names
                    && p.keyring_known == keyring.known().is_some()
                    && p.names == *names
                    && p.len <= held.len()
                    && !quoted_late(p) =>
            {
                if p.len < held.len() {
                    // A Session's opening and end are not the room's conversation (ADR-029 CL-2).
                    let rows = std::sync::Arc::make_mut(&mut p.rows);
                    for (i, r) in held.iter().enumerate().skip(p.len) {
                        if !crate::agent_hook::is_session_record(r) {
                            p.at.insert(r.entry_hash, (rows.len(), i));
                            rows.push(view_of(r));
                        }
                    }
                    p.len = held.len();
                }
                // **Who read, holds or pulled this node's messages changes with each one it
                // sends**, and only those messages say it (ADR-028 R-6, F-7): they are projected
                // again, not the room. Projecting the whole room again for it made each frame
                // after a send cost the room's history.
                if p.own != *own {
                    let mine = |o: &Own| -> Vec<Digest32> {
                        o.read_by
                            .iter()
                            .map(|(e, _)| *e)
                            .chain(o.held.iter().map(|(e, _)| *e))
                            .chain(o.pulled_by.iter().map(|(e, _)| *e))
                            .collect()
                    };
                    let mut again = mine(&p.own);
                    again.extend(mine(own));
                    again.sort_unstable();
                    again.dedup();
                    let rows = std::sync::Arc::make_mut(&mut p.rows);
                    for e in again {
                        if let Some(&(v, h)) = p.at.get(&e) {
                            let r = &held[h];
                            rows[v].read_by = readers(r);
                            rows[v].pulled_by = pullers(r);
                            rows[v].whereabouts = whereabouts(r);
                        }
                    }
                    p.own = own.clone();
                }
                std::sync::Arc::clone(&p.rows)
            }
            _ => {
                let mut at = std::collections::HashMap::new();
                let mut rows = Vec::new();
                for (i, r) in held.iter().enumerate() {
                    if !crate::agent_hook::is_session_record(r) {
                        at.insert(r.entry_hash, (rows.len(), i));
                        rows.push(view_of(r));
                    }
                }
                let rows = std::sync::Arc::new(rows);
                *projected = Some(Projected {
                    verified: images.len(),
                    me,
                    trusted: shown_names.clone(),
                    keyring_known: keyring.known().is_some(),
                    own: own.clone(),
                    names: names.clone(),
                    len: held.len(),
                    rows: std::sync::Arc::clone(&rows),
                    at,
                });
                rows
            }
        }
    }

    fn read_governance(&mut self) {
        use vox_core::node::api::{GovernancePage as Page, GovernanceQuery as Query};
        let Some(room) = self.active else {
            self.governance = None;
            self.service_window.clear();
            self.service_window_rows.clear();
            return;
        };
        let Some(revision) = self
            .snapshot
            .open
            .iter()
            .find(|r| r.channel_id == room)
            .map(|r| r.governance_revision)
        else {
            return;
        };
        if self
            .governance
            .as_ref()
            .is_none_or(|g| g.room != room || g.revision != revision)
        {
            self.governance = Some(SelectedGovernance::new(room, revision));
            self.service_window.clear();
            self.service_window_rows.clear();
            self.service_window_next = 0;
        }
        let Some(conn) = self.conn.as_mut() else {
            return;
        };
        let Some(g) = self.governance.as_mut() else {
            return;
        };
        for notices in [true, false] {
            let wanted = if notices {
                g.notices_want
            } else {
                g.shares_want
            };
            if !wanted {
                continue;
            }
            let query = if notices {
                Query::Notices {
                    before: g.notices_cursor,
                    revision: Some(g.revision),
                }
            } else {
                Query::Shares {
                    after: g.shares_cursor,
                    revision: Some(g.revision),
                }
            };
            match until_stopped(
                &self.rt,
                &self.stop,
                conn.client.request(&Request::GovernancePage {
                    channel_id: room,
                    query,
                }),
            ) {
                Some(Ok(Frame::GovernancePage {
                    page: Page::Notices { rows, before, .. },
                })) => {
                    g.notices = rows;
                    g.notices_next = before;
                    g.notices_want = false;
                }
                Some(Ok(Frame::GovernancePage {
                    page: Page::Shares { rows, next, .. },
                })) => {
                    g.shares = rows;
                    g.shares_next = next;
                    g.shares_want = false;
                }
                Some(Ok(Frame::Error { reason })) => {
                    self.notice = Some(reason);
                    return;
                }
                Some(Err(e)) => {
                    self.notice = Some(e.to_string());
                    return;
                }
                _ => return,
            }
        }
        let selected: BTreeSet<_> = self
            .timeline
            .iter()
            .flat_map(|t| t.rows.iter())
            .chain(self.thread.iter().flat_map(|t| t.rows.iter()))
            .filter(|r| self.shown_entries.contains(&r.entry_hash))
            .flat_map(|r| vox_core::node::resolver::canonical_services(&r.text))
            .collect();
        let selected: Vec<_> = selected.into_iter().collect();
        if selected != self.service_window {
            self.service_window = selected;
            self.service_window_next = 0;
            self.service_window_rows.clear();
        }
        for _ in 0..64 {
            let Some((channel_id, host, selector)) =
                self.service_window.get(self.service_window_next).cloned()
            else {
                break;
            };
            match until_stopped(
                &self.rt,
                &self.stop,
                conn.client.request(&Request::GovernancePage {
                    channel_id,
                    query: Query::Service { host, selector },
                }),
            ) {
                Some(Ok(Frame::GovernancePage {
                    page: Page::Service { share, .. },
                })) => {
                    if let Some(share) = share {
                        self.service_window_rows.push((channel_id, share));
                    }
                    self.service_window_next += 1;
                }
                Some(Ok(Frame::Error { reason })) => {
                    self.notice = Some(reason);
                    break;
                }
                _ => break,
            }
        }
    }

    fn project(&mut self) -> ViewModel {
        let snap = self.snapshot.clone();
        let me = snap.me;
        // A room is reachable when this node holds a connection to another of its members. A
        // closed room's members are under its lock, and this node does not sync it: offline.
        let reachability = |cid: &Digest32| {
            let online = snap.open.iter().any(|d| {
                d.channel_id == *cid
                    && d.members
                        .iter()
                        .any(|m| me != Some(*m) && snap.connected_peers.binary_search(m).is_ok())
            });
            if online {
                Reachability::Online
            } else {
                Reachability::Offline
            }
        };
        // **Two rooms of one name are each shown by their room ID** (ADR-028 R-3), and why is said
        // once, when it starts.
        let names_here = || snap.rooms.iter().map(|r| r.name.as_deref());
        let clashing = crate::room_cli::clashing_names(names_here().flatten());
        for name in &clashing {
            if self.clashes_said.insert((*name).to_owned()) {
                self.notice = Some(format!(
                    "{} rooms here are called {name}, so each is shown by its room ID until one \
                     is renamed",
                    names_here().filter(|n| *n == Some(*name)).count()
                ));
            }
        }
        self.clashes_said.retain(|n| clashing.contains(n.as_str()));
        let mut channels: Vec<ChannelSummary> = snap
            .rooms
            .iter()
            .map(|c| ChannelSummary {
                open: c.open,
                preparing: c.preparing,
                open_failure: c.open_failure.clone(),
                channel_id: c.channel_id,
                name: if let Some(cause) = self.room_save_errors.get(&c.channel_id) {
                    cause.clone()
                } else {
                    match (&c.name, c.open) {
                        (Some(n), _) => vox_core::node::resolver::room_shown_here(
                            Some(n),
                            &c.channel_id,
                            names_here(),
                        ),
                        (None, true) => vox_core::node::resolver::room_shown(None, &c.channel_id),
                        (None, false) if c.preparing || c.open_failure.is_some() => {
                            short_id(&c.channel_id)
                        }
                        (None, false) => format!("(closed {})", short_id(&c.channel_id)),
                    }
                },
                to_you: self.unread.get(&c.channel_id).map_or(0, |u| u.to_you),
                urgent: self.unread.get(&c.channel_id).map_or(0, |u| u.urgent),
                waiting: self.waiting.get(&c.channel_id).map_or(0, |w| w.0),
                waiting_catching_up: self.waiting.get(&c.channel_id).is_some_and(|w| w.1),
                unread: self.unread.get(&c.channel_id).map_or(0, |u| u.new),
                coordination: self.unread.get(&c.channel_id).map_or(0, |u| u.coordination),
                older_messages_not_loaded: snap
                    .open
                    .iter()
                    .any(|d| d.channel_id == c.channel_id && d.older_messages_not_loaded),
                // A Session waiting on this node, for a member with drive, needs the person
                // (ADR-028 W-2 as amended, ADR-029 CL-2).
                group: if self.waiting.get(&c.channel_id).is_some_and(|w| w.0 > 0) {
                    RoomGroup::NeedsYou
                } else {
                    self.unread
                        .get(&c.channel_id)
                        .map_or(RoomGroup::Quiet, |u| group(u.to_you, u.new, u.coordination))
                },
                reachability: reachability(&c.channel_id),
            })
            .collect();
        // Grouped as the sidebar lists them (ADR-028 W-2, #511): what needs the person first.
        channels.sort_by_key(|c| c.group);
        let machine_nodes = self.machine_nodes.clone();
        // This node's names, for every address the views write readable (ADR-028 S-1a).
        let mut names = vox_core::node::resolver::VoxResolver::of_snapshot(&snap);
        if let Some(g) = &self.governance {
            for share in &g.shares {
                names.add_share(g.room, share.host, &share.name, share.udp);
            }
        }
        for (room, share) in &self.service_window_rows {
            names.add_share(*room, share.host, &share.name, share.udp);
        }
        let mut thread_replies = std::sync::Arc::default();
        let timeline = self.active.and_then(|cid| {
            snap.open.iter().find(|d| d.channel_id == cid)?;
            let own = if self.footer_room == Some(cid) {
                self.footer_own.clone()
            } else {
                Own::default()
            };
            thread_replies = self.project_timeline(me, &snap.keyring, &own, &names, true);
            Some(self.project_timeline(me, &snap.keyring, &own, &names, false))
        });
        let ring = Ring {
            keyring: &snap.keyring,
            presented: &self.presented,
            me,
        };
        let shown = ring.shown();
        let active = self.active.and_then(|cid| {
            snap.open
                .iter()
                .find(|d| d.channel_id == cid)
                .map(|d| ChannelView {
                    channel_id: d.channel_id,
                    name: vox_core::node::resolver::room_shown_here(
                        d.name.as_deref(),
                        &d.channel_id,
                        names_here(),
                    ),
                    retention: vox_core::node::retention::describe(d.retention),
                    notices_more: self
                        .governance
                        .as_ref()
                        .is_some_and(|g| g.room == d.channel_id && g.notices_next.is_some()),
                    shared_more: self
                        .governance
                        .as_ref()
                        .is_some_and(|g| g.room == d.channel_id && g.shares_next.is_some()),
                    notices: self
                        .governance
                        .as_ref()
                        .filter(|g| g.room == d.channel_id)
                        .into_iter()
                        .flat_map(|g| g.notices.iter())
                        .map(|n| NoticeView {
                            timestamp: n.created_millis,
                            after: n.after,
                            text: format!(
                                "{} {}",
                                if me == Some(n.author) {
                                    "you".to_owned()
                                } else {
                                    ring.member_in(&shown, &n.author)
                                },
                                n.what
                            ),
                        })
                        .collect(),
                    members: d
                        .members
                        .iter()
                        .map(|m| {
                            let is_me = me == Some(*m);
                            let software = self
                                .peer_software
                                .as_ref()
                                .and_then(|observation| observation.peer(m))
                                .cloned();
                            let software_warning = vox_core::node::api::version_warning(
                                self.peer_software.as_ref().and_then(|observation| {
                                    observation.application_release.as_deref()
                                }),
                                software
                                    .as_ref()
                                    .and_then(|s| s.application.release.as_deref()),
                            );
                            MemberView {
                                id: *m,
                                software,
                                software_warning,
                                software_observation_supported: self.peer_software.is_some(),
                                machine: self
                                    .member_platforms
                                    .as_ref()
                                    .filter(|p| p.room == d.channel_id)
                                    .and_then(|p| p.claims.get(m))
                                    .cloned(),
                                machine_note: self
                                    .member_platforms
                                    .as_ref()
                                    .filter(|p| p.room == d.channel_id)
                                    .map_or_else(
                                        || Some("Platform information is still being read.".into()),
                                        |p| {
                                            p.error.clone().or_else(|| {
                                                (p.pending && !p.claims.contains_key(m)).then(
                                                    || {
                                                        "Platform information is still being read."
                                                            .into()
                                                    },
                                                )
                                            })
                                        },
                                    ),
                                capability: match ring.trust(m) {
                                    TrustOf::Trusted { drive } if !is_me => Some(if drive {
                                        vox_core::node::trust::Capability::ReadDrive
                                    } else {
                                        vox_core::node::trust::Capability::Read
                                    }),
                                    TrustOf::Trusted { .. }
                                    | TrustOf::NotTrusted
                                    | TrustOf::NotKnown => None,
                                },
                                // The members pane says "not in keyring" on the member's state
                                // line (ADR-028 L-4), so a member without a name is its
                                // fingerprint alone, which fits beside its trust glyph.
                                nickname: if is_me {
                                    "you".to_owned()
                                } else {
                                    crate::ident::alias_of(&shown, m)
                                        .unwrap_or_else(|| crate::ident::author_id(m))
                                },
                                // Off the keyring and the room's log: this node releases its key
                                // only to a member its keyring trusts (V210-148), and takes a
                                // member's key only if it trusts it.
                                trust: {
                                    let reads_you = d.member_consent.binary_search(m).is_ok();
                                    let trusts_you = d.consenting.binary_search(m).is_ok();
                                    if is_me {
                                        Trust::You
                                    } else {
                                        match ring.trust(m) {
                                            TrustOf::Trusted { .. } => Trust::Trusted {
                                                reads_you,
                                                trusts_you,
                                            },
                                            TrustOf::NotTrusted => Trust::NotTrusted { reads_you },
                                            TrustOf::NotKnown => Trust::NotKnown,
                                        }
                                    }
                                },
                            }
                        })
                        .collect(),
                    timeline: timeline.clone().unwrap_or_default(),
                    threads: self
                        .thread_summaries
                        .iter()
                        .map(|(root, summary)| {
                            (
                                *root,
                                ThreadSummaryView {
                                    replies: summary.replies,
                                    last_reply: summary.last_reply,
                                    authors: summary
                                        .authors
                                        .iter()
                                        .map(|author| {
                                            if me == Some(*author) {
                                                "you".to_owned()
                                            } else {
                                                self.member_name(author)
                                            }
                                        })
                                        .collect::<Vec<_>>()
                                        .join(", "),
                                    more_authors: summary.more_authors,
                                },
                            )
                        })
                        .collect(),
                    expanded_thread: self.thread.as_ref().map(|t| ThreadView {
                        root: t.root,
                        replies: std::sync::Arc::clone(&thread_replies),
                        first_page: t.since.is_none(),
                        more: t.more,
                    }),
                    room_older: self
                        .timeline
                        .as_ref()
                        .filter(|t| t.channel_id == d.channel_id)
                        .map_or(0, |t| t.older),
                    older_messages_not_loaded: d.older_messages_not_loaded,
                    page: self
                        .timeline
                        .as_ref()
                        .filter(|t| t.channel_id == d.channel_id)
                        .map(|t| crate::viewmodel::RoomPagePosition { before: t.before })
                        .unwrap_or_default(),
                    // What is shared here, in this operator's own words (V030-25): the same
                    // addresses `vox service list` prints.
                    shared: {
                        self.governance
                            .as_ref()
                            .filter(|g| g.room == d.channel_id)
                            .into_iter()
                            .flat_map(|g| g.shares.iter())
                            .map(|s| {
                                let who = if me == Some(s.host) {
                                    "you".to_owned()
                                } else {
                                    names.alias_of(&s.host)
                                };
                                // Its kind, as its sharer's node detected it (ADR-028 S-2).
                                let kind = s.kind;
                                let udp = if s.udp && kind.as_str() != "udp" {
                                    "/udp"
                                } else {
                                    ""
                                };
                                // A sharer not in the known keyring cannot be reached until each
                                // trusts the other: the one trust action is offered (K-5).
                                let offer = match ring.trust(&s.host) {
                                    TrustOf::NotTrusted if me != Some(s.host) => format!(
                                        "  (not in keyring · {})",
                                        crate::ident::trust_hint(&s.host)
                                    ),
                                    TrustOf::NotTrusted
                                    | TrustOf::Trusted { .. }
                                    | TrustOf::NotKnown => String::new(),
                                };
                                let address = names.address_of(&d.channel_id, &s.host, &s.name);
                                let line = format!("{address} by {who}  {kind}{udp}{offer}");
                                let svc = vox_core::node::ipc::SharedService {
                                    address,
                                    canonical: vox_core::node::resolver::canonical_address(
                                        &d.channel_id,
                                        &s.host,
                                        &s.name,
                                    ),
                                    by: who,
                                    udp: s.udp,
                                    kind: kind.as_str().to_owned(),
                                    trusts_you: me == Some(s.host)
                                        || d.consenting.binary_search(&s.host).is_ok(),
                                    online: me == Some(s.host)
                                        || snap.connected_peers.binary_search(&s.host).is_ok(),
                                };
                                crate::viewmodel::SharedView {
                                    line,
                                    browser_hint: crate::tunnel_cli::service_browser_hint(
                                        &svc,
                                        self.proxy.as_ref(),
                                    ),
                                    copy: crate::tunnel_cli::service_commands(
                                        &svc,
                                        self.node.as_str(),
                                    )
                                    .into_iter()
                                    .next()
                                    .map(|(_, c)| c)
                                    .unwrap_or_default(),
                                    ready: crate::tunnel_cli::service_needs(
                                        &svc,
                                        self.proxy.as_ref(),
                                    )
                                    .into_iter()
                                    .map(|(need, holds, otherwise)| {
                                        crate::tunnel_cli::service_tick(&need, holds, &otherwise)
                                    })
                                    .collect(),
                                }
                            })
                            .collect()
                    },
                    session_lines: if self
                        .shown_session
                        .as_ref()
                        .is_some_and(|(room, _, _)| *room == d.channel_id)
                    {
                        self.session_lines.clone()
                    } else {
                        Vec::new()
                    },
                    session_older: if self
                        .shown_session
                        .as_ref()
                        .is_some_and(|(room, _, _)| *room == d.channel_id)
                    {
                        self.session_older
                    } else {
                        0
                    },
                    session_before: self
                        .shown_session
                        .as_ref()
                        .filter(|(room, _, _)| *room == d.channel_id)
                        .and(self.session_before),
                    session_instance: self
                        .shown_session
                        .as_ref()
                        .filter(|(room, _, _)| *room == d.channel_id)
                        .and(self.session_instance),
                    session_gap: self
                        .shown_session
                        .as_ref()
                        .filter(|(room, _, _)| *room == d.channel_id)
                        .and(self.session_gap.clone()),
                    sessions: self
                        .session_listing
                        .as_ref()
                        .filter(|p| p.room == d.channel_id)
                        .map(|p| {
                            p.rows
                                .iter()
                                .zip(&p.summaries)
                                .map(|(row, summary)| {
                                    session_view(
                                        row,
                                        summary.as_ref().is_some_and(|summary| summary.waiting > 0),
                                        &snap.keyring,
                                        me,
                                    )
                                })
                                .collect()
                        })
                        .unwrap_or_default(),
                    sessions_first: self
                        .session_listing
                        .as_ref()
                        .is_some_and(|p| p.room == d.channel_id && p.after.is_some()),
                    sessions_more: self
                        .session_listing
                        .as_ref()
                        .is_some_and(|p| p.room == d.channel_id && p.next.is_some()),
                    session_attention: self.attention_view(d.channel_id),
                    selected_session: self
                        .selected_session
                        .as_ref()
                        .filter(|s| {
                            self.shown_session.as_ref().is_some_and(|(r, n, id)| {
                                *r == d.channel_id && *n == s.node && *id == s.id
                            })
                        })
                        .map(|s| session_view(s, false, &snap.keyring, me)),
                    ended_sessions: self
                        .ended_listing
                        .as_ref()
                        .filter(|p| p.room == d.channel_id)
                        .map(|p| {
                            p.rows
                                .iter()
                                .zip(&p.summaries)
                                .filter(|(row, _)| !row.open && row.can_drive)
                                .map(|(row, summary)| {
                                    session_view(
                                        row,
                                        summary.as_ref().is_some_and(|summary| summary.waiting > 0),
                                        &snap.keyring,
                                        me,
                                    )
                                })
                                .collect()
                        })
                        .unwrap_or_default(),
                    ended_more: self
                        .ended_listing
                        .as_ref()
                        .is_some_and(|p| p.room == d.channel_id && p.next.is_some()),
                    // **Every member held back, each on its own line** (V210-66).
                    held_back: self
                        .room_save_errors
                        .get(&d.channel_id)
                        .cloned()
                        .into_iter()
                        .chain(d.equivocations.iter().map(|(author, seq)| {
                            crate::ident::equivocation_notice(&ring.member_in(&shown, author), *seq)
                        }))
                        .collect(),
                    reachability: reachability(&cid),
                })
        });
        // Health and a bounded unread scan remain visible when action notices are dismissed.
        let mut notice = self
            .room_save_errors
            .values()
            .next()
            .cloned()
            .or_else(|| self.notice.clone());
        if self.unread.values().any(|u| u.scan_limited) {
            const LIMIT: &str =
                "unread counts are lower bounds: only the newest 1,000 rows were examined";
            notice = Some(match notice {
                Some(current) => format!("{current}; {LIMIT}"),
                None => LIMIT.into(),
            });
        }
        ViewModel {
            notice,
            channels,
            active,
            sync: match snap.connected_peers.len() {
                0 => SyncStatus::Idle,
                n => SyncStatus::Connected(n),
            },
            attached: self.conn.is_some(),
            node: self.node.as_str().to_owned(),
            nodes: self.attached.clone(),
            machine_nodes,
            mlock_active: snap.mlock_active,
            keyring_open_secs: snap.keyring_open_secs,
            has_identity: self.has_identity,
            tunnels: snap.tunnels,
            closed_tunnels: snap.closed_tunnels,
            keyring: snap.keyring.known().map(|keyring| keyring.trusted.clone()),
            presented: self.presented.clone(),
            offers: snap.offers.clone(),
            room_asks: self.room_asks(),
            decisions: self.decisions(),
            listening: self
                .listening
                .iter()
                .map(|l| crate::viewmodel::ListeningView {
                    line: crate::tunnel_cli::listing_line(l),
                    port: l.port,
                    udp: l.udp,
                })
                .collect(),
            serve_preview: self.serve_preview.clone(),
        }
    }

    /// List what listens on this machine (ADR-028 S-4), as `vox serve` does.
    fn probe_listening(&mut self) {
        // Spawned inside the runtime: `spawn_blocking` made outside it panics.
        self.listening = self
            .rt
            .block_on(async { tokio::task::spawn_blocking(vox_core::node::probe::listening).await })
            .unwrap_or_default();
    }

    /// What offering the service on `port` in `channel_id` would do, said before it is done
    /// (ADR-028 S-4), as `vox serve` says it: the name it is offered under, the address members
    /// reach it at, who can reach it and who cannot, and each warning.
    fn preview_serve(
        &mut self,
        channel_id: Digest32,
        port: u16,
        udp: Option<bool>,
    ) -> CommandStatus {
        if self.listening.is_empty() {
            self.probe_listening();
        }
        let Some(chosen) = self
            .listening
            .iter()
            .find(|l| l.port == port && udp.is_none_or(|u| l.udp == u))
            .cloned()
        else {
            return CommandStatus::Said(format!(
                "nothing listening on port {port} can be seen from here; {}",
                crate::tunnel_cli::MAY_BE_MISSING
            ));
        };
        let local = chosen.endpoint();
        let name = self.rt.block_on(crate::tunnel_cli::suggested_name(&chosen));
        let tag = crate::tunnel_cli::tag_of(name.clone(), chosen.udp);
        let warnings = self.rt.block_on(crate::tunnel_cli::exposure_warnings(
            &[(chosen.port, tag.clone())],
            Some(local),
        ));
        let snap = &self.snapshot;
        let me = snap.me;
        let names = vox_core::node::resolver::VoxResolver::of_snapshot(snap);
        let members: Vec<Digest32> = snap
            .open
            .iter()
            .find(|o| o.channel_id == channel_id)
            .map(|o| o.members.clone())
            .unwrap_or_default();
        let ring = self.ring();
        let shown = ring.shown();
        let (mut can, mut cannot, mut unknown) = (Vec::new(), Vec::new(), Vec::new());
        for m in members.iter().filter(|m| Some(**m) != me) {
            let name = ring.member_in(&shown, m);
            match ring.trust(m) {
                TrustOf::Trusted { .. } => can.push(name),
                TrustOf::NotTrusted => cannot.push(name),
                TrustOf::NotKnown => unknown.push(name),
            }
        }
        let address = me.map_or_else(
            || format!("{name}.<you>.<the room>.vox"),
            |me| names.address_of(&channel_id, &me, &name),
        );
        let mut lines = vec![
            format!(
                "share {}",
                crate::tunnel_cli::listing_line(&chosen).trim_end()
            ),
            format!("as {tag}: members will reach it as {address}"),
        ];
        if ring.keyring.known().is_some() {
            lines.push(format!(
                "who can reach it: {}",
                if can.is_empty() {
                    "nobody yet: you trust no member of this room".to_owned()
                } else {
                    can.join(", ")
                }
            ));
            lines.push(format!(
                "who cannot: {}",
                if cannot.is_empty() {
                    "nobody else is in the room".to_owned()
                } else {
                    // Each named as the keyring has it, which says it is not in it.
                    cannot.join(", ")
                }
            ));
        } else {
            // The keyring is not known now: who is in it, and so who can reach the service, is
            // not said (`vox trust list` says why).
            lines.push(format!(
                "who can reach it: not known just now: this node's keyring is not known yet \
                 (`vox trust list` says why); {}",
                if unknown.is_empty() {
                    "nobody else is in the room".to_owned()
                } else {
                    format!("members: {}", unknown.join(", "))
                }
            ));
        }
        lines.extend(warnings.into_iter().map(|w| format!("warning: {w}")));
        self.serve_preview = Some(crate::viewmodel::ServePreview {
            channel_id,
            tag,
            local,
            lines,
        });
        CommandStatus::Done
    }

    /// Offer the previewed service in its room (ADR-028 S-4), as `vox service add` does: offered
    /// until removed, across the daemon's restarts.
    fn offer_service(&mut self) -> CommandStatus {
        let Some(p) = self.serve_preview.take() else {
            return CommandStatus::Said("nothing to share: pick a service first".into());
        };
        match self.request(&Request::AddService {
            channel_id: p.channel_id,
            service_tag: p.tag.clone(),
            local: p.local.to_string(),
            persist: true,
        }) {
            Ok(Frame::Ok) => {
                self.asked = None;
                let said = format!("offering {} at {} in this room", p.tag, p.local);
                self.notice = Some(said.clone());
                CommandStatus::Said(said)
            }
            Ok(Frame::Error { reason }) => {
                CommandStatus::Said(format!("cannot offer {}: {reason}", p.tag))
            }
            Ok(other) => CommandStatus::Said(format!(
                "cannot offer {}: {}",
                p.tag,
                crate::client::unexpected(&other)
            )),
            Err(_) => CommandStatus::Failed(UiError::NotAttached),
        }
    }

    /// This node's decision record, newest first: read from its files at most once a
    /// [`SNAPSHOT_EVERY`], like the snapshot, since a frame is drawn far more often than a node
    /// decides (ADR-028 D-3).
    fn decisions(&mut self) -> Vec<vox_core::node::decisions::Event> {
        if self
            .decisions
            .0
            .is_none_or(|at| at.elapsed() >= SNAPSHOT_EVERY)
        {
            // Read by the node, which alone opens the sealed record (#563).
            let events = match self.request(&Request::Decisions {
                limit: DECISIONS_SHOWN as u64,
            }) {
                Ok(Frame::Decisions { events }) => events,
                _ => self.decisions.1.clone(),
            };
            self.decisions = (Some(Instant::now()), events);
        }
        self.decisions.1.clone()
    }

    /// What Vox asks the person (ADR-029 RB-5a), as the daemon works it out, at most once a
    /// [`SNAPSHOT_EVERY`]; what was read last when the daemon does not answer.
    fn room_asks(&mut self) -> Vec<crate::viewmodel::RoomAskView> {
        if self
            .room_asks
            .0
            .is_none_or(|at| at.elapsed() >= SNAPSHOT_EVERY)
        {
            let account = self.account.clone();
            let read = self
                .rt
                .block_on(async move { crate::room_ask::fetch(&account).await });
            let views = match read {
                Ok(asks) => asks
                    .iter()
                    .map(|a| crate::viewmodel::RoomAskView {
                        sentence: a.sentence(),
                        answers: crate::room_ask::answers(a, &self.account.data_root)
                            .into_iter()
                            .map(|(what, how, _)| (what.to_owned(), how))
                            .collect(),
                    })
                    .collect(),
                Err(_) => self.room_asks.1.clone(),
            };
            self.room_asks = (Some(Instant::now()), views);
        }
        self.room_asks.1.clone()
    }
}

impl Drop for DaemonCore {
    fn drop(&mut self) {
        if let Some(task) = self.attention_task.take() {
            task.abort();
        }
        self.rx.close();
        self.daemon_events.abort();
    }
}

/// Wipe the passphrase `request` carries, if it carries one, before it is dropped: a `String`
/// freed as it was keeps its bytes in freed memory (V210-94).
fn wipe(request: &mut Request) {
    use zeroize::Zeroize as _;
    match request {
        Request::Create { passphrase, .. }
        | Request::OpenRoom { passphrase, .. }
        | Request::CheckRoomPassphrase { passphrase, .. }
        | Request::Join { passphrase, .. } => passphrase.zeroize(),
        Request::Trust {
            identity_passphrase,
            ..
        } => identity_passphrase.zeroize(),
        _ => {}
    }
}

/// How a request that got no answer from the node is said.
fn lost_status(lost: Lost) -> CommandStatus {
    match lost {
        Lost::Detached => CommandStatus::Failed(UiError::NotAttached),
        Lost::Gone(why) => CommandStatus::Said(why),
    }
}

/// A daemon's refusal of a `Use`, as the TUI says it: a failed unlock in the daemon's words,
/// which carry the fault's own (the identity file that could not be written, say), on one line.
fn refused(refusal: &Refusal) -> CommandStatus {
    CommandStatus::Said(one_line(&refusal.to_string()))
}

/// A node's error answer, as the TUI says it: in the words vox-core gives the fault it names, or the
/// node's own sentence when it names none (ADR-028 E-7).
fn failed(reason: &str) -> CommandStatus {
    match Fault::from_explanation(reason) {
        Some(f) => fault_status(f),
        None => CommandStatus::Said(reason.lines().next().unwrap_or_default().to_owned()),
    }
}

/// How the TUI says fault `f`: the sentence vox-core writes for it, once, which the CLI and the app
/// show too (ADR-028 E-7), its advice after a dash on one status line. The TUI never rewords it.
fn fault_status(f: Fault) -> CommandStatus {
    CommandStatus::Said(one_line(f.explain()))
}

/// `text`'s lines as one status line: a fault's advice follows its cause after a dash.
fn one_line(text: &str) -> String {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" — ")
}

impl CoreHandle for DaemonCore {
    fn view(&mut self) -> ViewModel {
        self.drain_events();
        self.refresh();
        // If the room on screen is no longer open (closed, left), fall back.
        if let Some(cid) = self.active {
            if self.conn.is_some() && !self.snapshot.open.iter().any(|d| d.channel_id == cid) {
                self.active = None;
            }
        }
        self.read_timeline();
        self.read_threads();
        self.read_sessions_page();
        self.read_governance();
        self.read_session();
        self.update_attention();
        self.count_waiting();
        self.count_unread();
        self.project()
    }

    fn apply(&mut self, command: Command) -> CommandStatus {
        self.apply_noting(command, &mut || {})
    }

    fn shown(&mut self, entries: &[Digest32]) {
        self.image_visible = entries.iter().copied().collect();
        self.images
            .retain(|entry, _| self.image_visible.contains(entry));
        self.checked
            .retain(|entry| self.image_visible.contains(entry));
        self.check_pulls();
        self.shown_entries = entries.to_vec();
        let Some(cid) = self.active else {
            return;
        };
        let roots = self
            .timeline
            .as_ref()
            .into_iter()
            .flat_map(|t| t.rows.iter())
            .filter(|r| entries.contains(&r.entry_hash) && !r.owed && thread_root(r).is_none())
            .map(|r| r.entry_hash)
            .collect();
        if self.thread_roots != roots {
            self.thread_roots = roots;
            self.threads_stale = true;
        }
        // Each message is told to the node once; the node keeps what it has recorded. A message
        // not received yet was not read: the node refuses a batch naming one, so it is left out
        // (as the agent hook leaves it out), and is told once its text has taken its place.
        let owed: BTreeSet<Digest32> = self
            .timeline
            .as_ref()
            .into_iter()
            .flat_map(|t| t.rows.iter())
            .filter(|r| r.owed && !read_marks_owed())
            .map(|r| r.entry_hash)
            .collect();
        let new: Vec<Digest32> = entries
            .iter()
            .filter(|h| !self.marked.contains(*h) && !owed.contains(*h))
            .copied()
            .collect();
        if new.is_empty() {
            return;
        }
        // A refusal is not asked again every frame: only once the room has changed, and
        // `MARK_RETRY` has passed, and never for a room that is over.
        let room = (
            self.timeline.as_ref().map_or(0, |t| t.rows.len()),
            self.snapshot
                .open
                .iter()
                .find(|o| o.channel_id == cid)
                .cloned(),
        );
        if let Some(r) = self.mark_refused.as_ref().filter(|r| r.channel_id == cid) {
            if r.over || r.room == room || r.at.elapsed() < MARK_RETRY {
                return;
            }
        }
        let Some(conn) = self.conn.as_mut() else {
            return;
        };
        let request = Request::MarkRead {
            channel_id: cid,
            entries: new.clone(),
        };
        match until_stopped(&self.rt, &self.stop, conn.client.request(&request)) {
            Some(Ok(Frame::Ok)) => {
                self.marked.extend(new);
                self.mark_refused = None;
            }
            Some(Ok(Frame::NodeDetached { .. })) => self.detached(),
            Some(Ok(Frame::Error { reason })) => {
                let over = matches!(
                    Fault::from_explanation(&reason),
                    Some(Fault::RoomEnded | Fault::RoomLeft)
                );
                self.mark_refused = Some(MarkRefused {
                    channel_id: cid,
                    at: Instant::now(),
                    room,
                    over,
                });
            }
            Some(Ok(_)) | None => {}
            Some(Err(e)) => {
                self.ended
                    .get_or_insert(format!("the vox daemon stopped answering: {e}"));
            }
        }
    }

    fn apply_noting(&mut self, command: Command, waiting: &mut dyn FnMut()) -> CommandStatus {
        // The TUI refuses before prompting too; keep dispatch itself behind the same mark check.
        if matches!(command, Command::Trust { .. } | Command::AcceptOffer { .. }) {
            if let Some(why) = crate::coord::trust_widening_refusal() {
                return CommandStatus::Said(why.into());
            }
        }
        let secret = |s: &SecretString| s.expose_secret().to_owned();
        match command {
            Command::ProbeListening => {
                self.serve_preview = None;
                self.probe_listening();
                CommandStatus::Done
            }
            Command::PreviewServe {
                channel_id,
                port,
                udp,
            } => self.preview_serve(channel_id, port, udp),
            Command::OfferService => self.offer_service(),
            Command::CancelServe => {
                self.serve_preview = None;
                CommandStatus::Done
            }
            Command::CreateIdentity { passphrase } => self.create_identity(&passphrase, waiting),
            Command::Attach { passphrase } => {
                if self.conn.is_some() {
                    return CommandStatus::Done;
                }
                self.attach(Some(Zeroizing::new(passphrase.expose_secret().to_owned())))
            }
            Command::CreateChannel { name, passphrase } => self.send(Request::Create {
                name,
                anchors: vox_core::nat::bootstrap::BootstrapSet::new(),
                passphrase: Zeroizing::new(secret(&passphrase)),
            }),
            Command::RenameRoom { channel_id, name } => {
                match self.request(&Request::RenameRoom { channel_id, name }) {
                    Ok(Frame::Appended { entry }) => CommandStatus::Said(format!(
                        "room renamed · entry {}",
                        vox_core::node::link::b32_encode(&entry)
                    )),
                    Ok(Frame::Error { reason }) => failed(&reason),
                    Ok(_) => CommandStatus::Failed(UiError::Internal),
                    Err(lost) => lost_status(lost),
                }
            }
            Command::AcceptOffer {
                target,
                petname,
                drive,
                identity_passphrase,
            } => match self.send(Request::Trust {
                target,
                petname: petname.clone(),
                identity_passphrase: Zeroizing::new(secret(&identity_passphrase)),
                drive,
            }) {
                CommandStatus::Done => CommandStatus::Said(format!(
                    "you now trust {petname} ({}): it may read what you write in every room you \
                     share; it is offered you back",
                    if drive { "read + drive" } else { "read" }
                )),
                other => other,
            },
            Command::DismissOffer { member } => match self.send(Request::DismissOffer { member }) {
                CommandStatus::Done => CommandStatus::Said(format!(
                    "dismissed the offer of {} on this node alone: it is not told, and stays \
                         out of your keyring",
                    crate::ident::author_id(&member)
                )),
                other => other,
            },
            Command::Trust {
                target,
                petname,
                identity_passphrase,
            } => match self.send(Request::Trust {
                target,
                petname: petname.clone(),
                identity_passphrase: Zeroizing::new(secret(&identity_passphrase)),
                drive: false,
            }) {
                CommandStatus::Done => CommandStatus::Said(format!(
                    "you now trust {petname}: it may read what you write in every room you share"
                )),
                other => other,
            },
            Command::OpenChannel {
                channel_id,
                passphrase,
            } => self.send(Request::OpenRoom {
                channel_id,
                passphrase: Zeroizing::new(secret(&passphrase)),
            }),
            Command::CloseTunnel { id } => {
                let which = vox_core::transport::quic::TunnelSelector {
                    id: Some(id),
                    ..Default::default()
                };
                // By number, so it names one tunnel and is never refused as ambiguous; and only
                // this node's (ADR-026 P-1): the daemon closes it among this node's own.
                let Some(conn) = self.conn.as_mut() else {
                    return CommandStatus::Failed(UiError::NotAttached);
                };
                match until_stopped(
                    &self.rt,
                    &self.stop,
                    vox_core::node::status::request_close_on(&mut conn.client, &which),
                )
                .unwrap_or(Err(vox_core::error::Error::MalformedIpc("stopping")))
                {
                    Ok((0, _)) => CommandStatus::Failed(UiError::NoSuchTunnel),
                    Ok(_) => {
                        self.asked = None;
                        CommandStatus::Done
                    }
                    Err(e) => CommandStatus::Said(format!("the tunnel was not closed: {e}")),
                }
            }
            Command::CloseChannel { channel_id } => {
                if self.active == Some(channel_id) {
                    self.active = None;
                }
                self.send(Request::CloseRoom { channel_id })
            }
            Command::LeaveRoom { channel_id } => {
                // Answered once the departure is durable: the room is gone from the list then,
                // and its members are told as they are reached (ADR-023 RL-8.1a). What it did
                // is said, not "done" (ADR-028 E-5).
                let status = self.send(Request::Leave { channel_id });
                if !matches!(status, CommandStatus::Done) {
                    return status;
                }
                if self.active == Some(channel_id) {
                    self.active = None;
                }
                CommandStatus::Said(
                    "left the room: its other members see that you left as they are reached; \
                     this node no longer lists it"
                        .to_owned(),
                )
            }
            Command::EndRoom { channel_id } => match self.send(Request::End { channel_id }) {
                CommandStatus::Done => CommandStatus::Said(
                    "ended the room for everyone: every member's node takes no new message in it \
                     once it has this, passes the end on, and deletes it"
                        .to_owned(),
                ),
                other => other,
            },
            Command::RoomPause {
                channel_id,
                nodes,
                paused,
            } => {
                let paths = match self.account.node_paths(&self.node) {
                    Ok(paths) => paths,
                    Err(e) => return CommandStatus::Said(e.to_string()),
                };
                let result = until_stopped(
                    &self.rt,
                    &self.stop,
                    crate::room_pause::summarize(&paths, channel_id, &nodes, paused),
                );
                CommandStatus::RoomPauseReport(match result {
                    Some(Ok(said)) => said,
                    Some(Err(e)) => vec![e.to_string()],
                    None => vec!["room operation stopped; already acknowledged pauses remain saved; an outstanding target's outcome is unknown".into()],
                })
            }
            Command::Drive {
                channel_id,
                session: (node, id),
                act,
            } => self.drive(channel_id, node, &id, act),
            Command::SessionGapAction {
                channel_id,
                instance,
                revision,
                selector,
                acknowledge,
            } => {
                let expected = if acknowledge {
                    "acknowledge-session-gap"
                } else {
                    "recover-session-gap"
                };
                if self.active != Some(channel_id)
                    || self.shown_session.is_none()
                    || self.session_instance != Some(instance)
                    || !self.session_gap.as_ref().is_some_and(|gap| {
                        gap.revision == revision
                            && gap
                                .status
                                .actions()
                                .any(|(action, saved)| action == expected && *saved == selector)
                    })
                {
                    return CommandStatus::Said(
                        "Session coverage changed; refresh the selected Session before acting"
                            .into(),
                    );
                }
                let action = if acknowledge {
                    vox_core::node::api::HistoryDemandAction::AcknowledgeSessionGap { selector }
                } else {
                    vox_core::node::api::HistoryDemandAction::RecoverSessionGap { selector }
                };
                let result = self.request(&Request::HistoryDemand {
                    channel_id,
                    instance,
                    action,
                });
                self.session_gap = None;
                self.session_stale = true;
                match result {
                    Ok(Frame::HistoryDemand { status })
                        if status.room == channel_id && status.instance == instance =>
                    {
                        CommandStatus::Said(status.detail)
                    }
                    Ok(Frame::Error { reason }) => CommandStatus::Said(reason),
                    Err(lost) => lost_status(lost),
                    _ => CommandStatus::Said(
                        "Session gap action outcome is unknown; refresh coverage before retrying"
                            .into(),
                    ),
                }
            }
            Command::SessionAttention {
                channel_id,
                session: (node, id),
                next,
            } => {
                if self.active == Some(channel_id)
                    && self.shown_session.as_ref() == Some(&(channel_id, node, id))
                {
                    self.request_attention(next);
                    CommandStatus::Done
                } else {
                    CommandStatus::Said("select an open Session with drive access first".into())
                }
            }
            Command::ShowSession {
                channel_id,
                session,
                view,
            } => {
                self.invalidate_attention();
                self.session_instance = None;
                self.session_gap = None;
                if self.room_view != view {
                    self.timeline = None;
                    self.thread_summaries.clear();
                    self.thread_roots.clear();
                    self.marked.clear();
                }
                self.room_view = view;
                self.thread = None;
                self.shown_session = session.map(|(node, id)| (channel_id, node, id));
                self.session_lines.clear();
                self.session_rows.clear();
                self.selected_session = None;
                self.session_before = None;
                self.session_older = 0;
                self.session_want_older = false;
                self.session_stale = true;
                CommandStatus::Done
            }
            Command::FindSession { channel_id, typed } => {
                let Some(conn) = self.conn.as_mut() else {
                    return CommandStatus::NotConnected;
                };
                let names = Ring {
                    keyring: &self.snapshot.keyring,
                    presented: &self.presented,
                    me: self.snapshot.me,
                };
                let selected = until_stopped(
                    &self.rt,
                    &self.stop,
                    vox_core::node::sessions::selection::resolve(
                        &mut conn.client,
                        channel_id,
                        None,
                        &typed,
                        true,
                        |row| {
                            vox_agentcomms::envelope::session_label(
                                &names.author(&row.node),
                                row.name.as_deref(),
                                &row.id,
                            )
                        },
                    ),
                );
                match selected {
                    Some(Ok(row)) => {
                        self.invalidate_attention();
                        self.session_instance = None;
                        self.session_gap = None;
                        let node = row.node;
                        let id = row.id.clone();
                        self.thread = None;
                        self.room_view = vox_core::node::api::RoomView::General;
                        self.shown_session = Some((channel_id, node, id.clone()));
                        self.selected_session = Some(row);
                        self.session_lines.clear();
                        self.session_rows.clear();
                        self.session_before = None;
                        self.session_older = 0;
                        self.session_want_older = false;
                        self.session_stale = true;
                        CommandStatus::SessionShown {
                            room: channel_id,
                            node,
                            id,
                        }
                    }
                    Some(Err(why)) => CommandStatus::Said(why),
                    None => CommandStatus::NotConnected,
                }
            }
            Command::SessionsPage {
                channel_id,
                first,
                ended,
            } => {
                let listing = if ended {
                    &self.ended_listing
                } else {
                    &self.session_listing
                };
                let after = if first {
                    None
                } else {
                    let Some(next) = listing
                        .as_ref()
                        .filter(|p| p.room == channel_id)
                        .and_then(|p| p.next)
                    else {
                        return CommandStatus::Said("there is no next Session page".into());
                    };
                    Some(next)
                };
                match self.load_sessions_page(channel_id, after, ended) {
                    Ok(()) => CommandStatus::Done,
                    Err(why) => {
                        if ended {
                            self.ended_listing = None;
                        } else {
                            self.session_listing = None;
                        }
                        CommandStatus::Said(why)
                    }
                }
            }
            Command::LatestSession { channel_id } => {
                if self
                    .shown_session
                    .as_ref()
                    .is_some_and(|(r, _, _)| *r == channel_id)
                {
                    self.session_before = None;
                    self.session_stale = true;
                }
                CommandStatus::Done
            }
            Command::OlderSession {
                channel_id,
                session: (node, id),
            } => {
                if self.shown_session.as_ref() == Some(&(channel_id, node, id)) {
                    self.session_want_older = true;
                }
                CommandStatus::Done
            }
            Command::LatestRoom { channel_id } => {
                if let Some(t) = self
                    .timeline
                    .as_mut()
                    .filter(|t| t.channel_id == channel_id)
                {
                    t.want_latest = true;
                }
                CommandStatus::Done
            }
            Command::GovernancePage {
                channel_id,
                notices,
                first,
            } => {
                if let Some(g) = self.governance.as_mut().filter(|g| g.room == channel_id) {
                    if notices {
                        if first || g.notices_next.is_some() {
                            g.notices_cursor = if first { None } else { g.notices_next };
                            g.notices_want = true;
                        }
                    } else if first || g.shares_next.is_some() {
                        g.shares_cursor = if first { None } else { g.shares_next };
                        g.shares_want = true;
                    }
                }
                CommandStatus::Done
            }
            Command::OlderRoom { channel_id } => {
                let gap =
                    self.snapshot.open.iter().any(|room| {
                        room.channel_id == channel_id && room.older_messages_not_loaded
                    });
                let Some(t) = self
                    .timeline
                    .as_mut()
                    .filter(|t| t.channel_id == channel_id)
                else {
                    return CommandStatus::Said("the room page is not ready".into());
                };
                if t.older > 0 {
                    t.want_older = true;
                    return CommandStatus::Done;
                }
                if !gap {
                    return CommandStatus::Done;
                }
                let instance = t.instance;
                let action = match t.rows.first() {
                    Some(row) => vox_core::node::api::HistoryDemandAction::Older {
                        before: row.entry_hash,
                    },
                    None => vox_core::node::api::HistoryDemandAction::Newest,
                };
                match self.request(&Request::HistoryDemand {
                    channel_id,
                    instance,
                    action,
                }) {
                    Ok(Frame::HistoryDemand { status })
                        if status.room == channel_id && status.instance == instance =>
                    {
                        CommandStatus::Said(status.detail)
                    }
                    Ok(Frame::Error { reason }) => CommandStatus::Said(reason),
                    Err(lost) => lost_status(lost),
                    _ => CommandStatus::Said("history request outcome is unknown".into()),
                }
            }
            Command::ShowThread { channel_id, root } => {
                if self.active == Some(channel_id) {
                    self.thread = root.map(|root| OpenThread {
                        root,
                        since: None,
                        instance: None,
                        next: false,
                        rows: Vec::new(),
                        projected: None,
                        stale: true,
                        more: false,
                    });
                }
                CommandStatus::Done
            }
            Command::NextThreadPage { channel_id, root } => {
                if self.active == Some(channel_id) {
                    if let Some(t) = self.thread.as_mut().filter(|t| t.root == root && t.more) {
                        if !t.rows.is_empty() {
                            t.next = true;
                            t.stale = true;
                        }
                    }
                }
                CommandStatus::Done
            }
            Command::SelectChannel { channel_id } => {
                self.invalidate_attention();
                self.session_instance = None;
                self.session_stale = true;
                if self.active != channel_id {
                    self.room_view = vox_core::node::api::RoomView::General;
                    self.ended_listing = None;
                    self.thread = None;
                    self.thread_summaries.clear();
                    self.thread_roots.clear();
                    self.threads_stale = true;
                }
                // Leaving an older window does not imply the entire room was read. Recount
                // from durable read state, including any marks the node refused to save.
                if let Some(t) = self
                    .timeline
                    .as_ref()
                    .filter(|t| Some(t.channel_id) != channel_id)
                {
                    self.unread.insert(
                        t.channel_id,
                        RoomUnread {
                            dirty: true,
                            ..RoomUnread::default()
                        },
                    );
                }
                if self.active != channel_id {
                    self.member_platforms = None;
                }
                self.active = channel_id;
                if let Some(cid) = channel_id {
                    self.unread.remove(&cid);
                    // Looked at: the next message there is news again.
                    self.notified.remove(&cid);
                }
                CommandStatus::Done
            }
            Command::ShareFile {
                channel_id,
                path,
                note,
                to,
                urgent,
            } => {
                let Ok(paths) = self.account.node_paths(&self.node) else {
                    return CommandStatus::Failed(UiError::NotAttached);
                };
                let opts = crate::share_cli::ShareOpts {
                    to: to.iter().map(vox_core::node::link::b32_encode).collect(),
                    urgent,
                    note: (!note.is_empty()).then_some(note),
                    ..crate::share_cli::ShareOpts::default()
                };
                let room = vox_core::node::link::b32_encode(&channel_id);
                let offered = until_stopped(
                    &self.rt,
                    &self.stop,
                    crate::share_cli::offer(
                        &paths,
                        &room,
                        std::path::Path::new(path.trim()),
                        &opts,
                        |_, _, _| {},
                    ),
                );
                if let Some(t) = self
                    .timeline
                    .as_mut()
                    .filter(|t| t.channel_id == channel_id)
                {
                    t.stale = true;
                }
                match offered {
                    Some(Ok(o)) => {
                        let mut said = vec![if o.row.files > 0 {
                            format!(
                                "sharing {}/ ({} files, {} bytes) as {}",
                                o.row.name, o.row.files, o.row.size, o.row.tag
                            )
                        } else {
                            format!(
                                "sharing {} ({} bytes) as {}",
                                o.row.name, o.row.size, o.row.tag
                            )
                        }];
                        if !o.to.is_empty() {
                            let ring = self.ring();
                            let shown = ring.shown();
                            let names: Vec<String> =
                                o.to.iter()
                                    .filter_map(|fp| crate::ident::recipient(fp))
                                    .map(|fp| ring.member_in(&shown, &fp))
                                    .collect();
                            said.push(format!("for {}", names.join(", ")));
                        }
                        said.extend(o.notes);
                        CommandStatus::Said(said.join(" · "))
                    }
                    Some(Err(e)) => CommandStatus::Said(e.to_string()),
                    None => CommandStatus::NotConnected,
                }
            }
            Command::PostAddressed {
                channel_id,
                text,
                to,
                urgent,
                re,
            } => {
                let Ok(paths) = self.account.node_paths(&self.node) else {
                    return CommandStatus::Failed(UiError::NotAttached);
                };
                let opts = crate::room_cli::PostOpts {
                    to: to.iter().map(vox_core::node::link::b32_encode).collect(),
                    urgent,
                    re: re.as_ref().map(vox_core::node::link::b32_encode),
                    ..crate::room_cli::PostOpts::default()
                };
                let room = vox_core::node::link::b32_encode(&channel_id);
                let posted = until_stopped(
                    &self.rt,
                    &self.stop,
                    crate::room_cli::post_structured(&paths, &room, &text, &opts),
                );
                if let Some(t) = self
                    .timeline
                    .as_mut()
                    .filter(|t| t.channel_id == channel_id)
                {
                    t.stale = true;
                }
                match posted {
                    Some(Ok(report)) => {
                        let said = report.said();
                        if said.is_empty() {
                            CommandStatus::Done
                        } else {
                            CommandStatus::Said(said.join(" · "))
                        }
                    }
                    Some(Err(e)) => CommandStatus::Said(e.to_string()),
                    None => CommandStatus::NotConnected,
                }
            }
            Command::Reply {
                channel_id,
                re,
                text,
            } => {
                // The same lookup and thread rule as addressed replies and `room post --re`,
                // even when the parent has scrolled out of the loaded timeline (ADR-033 TH-3).
                self.apply(Command::PostAddressed {
                    channel_id,
                    text,
                    to: Vec::new(),
                    urgent: false,
                    re: Some(re),
                })
            }
            Command::SendText { channel_id, text } => {
                let Ok(paths) = self.account.node_paths(&self.node) else {
                    return CommandStatus::Failed(UiError::NotAttached);
                };
                let text =
                    match crate::room_cli::prepare_post_origin(&paths, channel_id, &text, None) {
                        Ok(text) => text,
                        Err(error) => return CommandStatus::Said(error.to_string()),
                    };
                let Some(conn) = self.conn.as_mut() else {
                    return CommandStatus::NotConnected;
                };
                let text = match until_stopped(
                    &self.rt,
                    &self.stop,
                    crate::room_cli::prepare_reply(&mut conn.client, channel_id, &text),
                ) {
                    Some(Ok(text)) => text,
                    Some(Err(error)) => return CommandStatus::Said(error.to_string()),
                    None => return CommandStatus::NotConnected,
                };
                match until_stopped(
                    &self.rt,
                    &self.stop,
                    crate::room_cli::announce_post_origin(
                        &paths,
                        &mut conn.client,
                        channel_id,
                        &text,
                    ),
                ) {
                    Some(Ok(())) => {}
                    Some(Err(error)) => return CommandStatus::Said(error.to_string()),
                    None => return CommandStatus::NotConnected,
                }
                // A link card, fetched by this node (ADR-028 F-10).
                let status = self.send(Request::Post {
                    channel_id,
                    text,
                    card: true,
                });
                if let Some(t) = self
                    .timeline
                    .as_mut()
                    .filter(|t| t.channel_id == channel_id)
                {
                    t.stale = true;
                }
                status
            }
            Command::Join { link, passphrase } => self.send(Request::Join {
                link,
                passphrase: Zeroizing::new(secret(&passphrase)),
            }),
            Command::Invite { channel_id } => self.send(Request::Invite { channel_id }),
        }
    }

    fn startup_notice(&self) -> Option<String> {
        self.notice.clone()
    }

    fn ended(&self) -> Option<String> {
        self.ended.clone()
    }
}

/// How the terminal app names members against its node's keyring, which may not be known (ledger
/// 58, P2): the one way the app reads the keyring for a person. A member is said to be outside the
/// keyring, or offered trust, only while the keyring is known; [`Ring::trust`] has three answers.
/// As `vox room session` does, a Session's node is "you", this node's name for it, or its
/// fingerprint (ADR-029 CL-1).
#[derive(Clone, Copy)]
struct Ring<'a> {
    keyring: &'a KeyringState,
    presented: &'a [(Digest32, String)],
    me: Option<Digest32>,
}

impl Ring<'_> {
    fn trust(&self, fp: &Digest32) -> TrustOf {
        self.keyring.trust(fp)
    }

    /// Every name this node has for a member, each with its fingerprint and, while the keyring is
    /// known, whether it is in it (`crate::ident::display_names`). Display entries only.
    fn shown(&self) -> Vec<(Digest32, String)> {
        crate::ident::display_names(
            crate::ident::Keyring::of_state(self.keyring),
            self.presented,
        )
    }

    /// A member named from `shown` ([`Ring::shown`]): its name, else its fingerprint, marked not in
    /// the keyring only while the keyring is known.
    fn member_in(&self, shown: &[(Digest32, String)], fp: &Digest32) -> String {
        match self.keyring.known() {
            Some(_) => crate::ident::member_name(crate::ident::Keyring::Known(shown), fp),
            None => {
                crate::ident::alias_of(shown, fp).unwrap_or_else(|| crate::ident::author_id(fp))
            }
        }
    }

    fn member(&self, fp: &Digest32) -> String {
        self.member_in(&self.shown(), fp)
    }

    /// [`Ring::member`], but "you" for this node.
    fn author(&self, fp: &Digest32) -> String {
        if self.me == Some(*fp) {
            crate::ident::YOU.to_owned()
        } else {
            self.member(fp)
        }
    }
}

impl crate::session_cli::Names for Ring<'_> {
    fn alias(&self, fp: &Digest32) -> String {
        self.author(fp)
    }
    fn is_me(&self, by: &str) -> bool {
        vox_core::node::link::b32_decode(by, "fingerprint").is_ok_and(|fp| self.me == Some(fp))
    }
    fn alias_b32(&self, by: &str) -> String {
        match vox_core::node::link::b32_decode(by, "fingerprint") {
            Ok(fp) => self.author(&fp),
            Err(_) => by.chars().take(12).collect(),
        }
    }
}
