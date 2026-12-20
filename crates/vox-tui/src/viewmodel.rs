//! The typed core↔UI boundary (ADR-015 §"Typed core↔UI boundary").
//!
//! core→UI carries **latest-wins state** ([`ViewModel`]); UI→core carries
//! [`Command`]s.
//!
//! ## Binding contract: no secrets cross here
//! Every type in this module carries **only rendered/redacted view data** —
//! identity *fingerprints* (public), nicknames, already-decrypted display text,
//! and enum state. It deliberately holds **no** raw keys, SKDMs, passphrases, the
//! SEK, or `self_seed`; those never leave `vox-core` secret types. The composer
//! passphrase a [`Command`] must carry on create/join is wrapped in
//! [`secrecy::SecretString`] so it is redacted in logs and zeroized on drop — the
//! single, deliberate exception, and even it is a transient input, never retained
//! in a [`ViewModel`].

use secrecy::SecretString;
use vox_core::hash::Digest32;

/// Where a member stands with you here: trust is yours to give, per member (ADR-020 §3). Your node
/// takes a member's key only if your trust keyring names it, and releases yours only to such a
/// member (V210-148). Read off the keyring and the room's log; nothing in the TUI sets it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trust {
    /// The member is you.
    You,
    /// Your keyring names the member: your node takes its key and releases yours to it.
    Trusted {
        /// Whether it holds your key here, so it can read what you write.
        reads_you: bool,
        /// Whether it released its key to you here, which a node does only for a member its
        /// keyring trusts: so it trusts you too (ADR-028 L-4's `⇄`).
        trusts_you: bool,
    },
    /// Your keyring does not name the member: your node refuses its key, so you cannot read it.
    NotTrusted {
        /// Whether it still holds your key here.
        reads_you: bool,
    },
    /// Your node's keyring is not known now (it is applying a new computer trust revision, or its
    /// trust storage failed), so whether it names the member cannot be said.
    NotKnown,
}

/// A member as surfaced to the UI (ADR-015 member pane). Fingerprints and nicknames
/// only — no key material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberView {
    /// The member's composite-identity fingerprint (public).
    pub id: Digest32,
    /// A local, user-assigned nickname (or a short fingerprint if unset).
    pub nickname: String,
    /// Where the member stands with you.
    pub trust: Trust,
    /// What your keyring entry for it grants, read or read + drive (ADR-028 K-14); `None` for
    /// you and for a member not in your keyring.
    pub capability: Option<vox_core::node::trust::Capability>,
    /// The machine its newest `hello` in the room says it runs on (ADR-020 §4.9b), its own claim:
    /// `macOS 26.2 (aarch64)`. `None` when none of its sessions has said.
    pub machine: Option<String>,
    /// Pending or unavailable is distinct from a complete scan with no platform claim.
    pub machine_note: Option<String>,
    /// Current authenticated connection metadata, unknown when absent.
    pub software: Option<vox_core::node::api::PeerSoftware>,
    /// False when this daemon's optional metadata operation is unsupported or unavailable.
    pub software_observation_supported: bool,
    /// Informational only; never part of health, consent or key status.
    pub software_warning: Option<String>,
}

/// One line the timeline tells about the room, not a message (ADR-028 E-5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoticeView {
    /// When, milliseconds since the Unix epoch, as a message's `timestamp` is: the timeline orders
    /// by it, so it is never rounded (a change made just after a post, in the same second, drew
    /// above it).
    pub timestamp: u64,
    /// The whole line: `ann renamed the room to family`.
    pub text: String,
    /// The message it follows in the room's order, where it is drawn (#562); `None`, or a message
    /// not in the timeline, places it by `timestamp`.
    pub after: Option<Digest32>,
}

/// A timeline entry as surfaced to the UI. Carries decrypted display text only when
/// the entry is render-gated *to you*; otherwise an honest non-leaking marker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageView {
    /// The message's entry hash.
    pub entry_hash: Digest32,
    /// The author's composite-identity fingerprint (public).
    pub author: Digest32,
    /// The author's local nickname.
    pub author_nick: String,
    /// Who an addressed message is to, as this node names each (PRD-001 R15): `to you, bob`,
    /// or empty for a message to the whole room.
    pub addressed: String,
    /// Wall-clock send time (epoch-milliseconds) as recorded in the entry; rounded only where it
    /// is shown.
    pub timestamp: u64,
    /// The rendered body if decryptable to you, else `None` (shown as a marker).
    pub body: Option<String>,
    /// It arrived after rows below it had already been shown: a member who was offline,
    /// or a sync that caught up (ADR-023 decision 1). Shown in its true place, marked.
    pub late: bool,
    /// Under a message this node sent, who has read it, by this node's names for them, as the
    /// read records it can open say (ADR-028 R-6, RR-3): `ann, bea`; empty when it knows of no
    /// reader. A member that does not trust this node is never here, read or not.
    pub read_by: String,
    /// Under a share this node sent, who has pulled it whole, by this node's names for them, from
    /// its daemon's record of completed fetches (ADR-028 F-7): `agent-2`; empty when nobody has.
    pub pulled_by: String,
    /// Under a message this node sent that no member is known to have read, where it is (ADR-028
    /// R-6): "only on this machine", or "on N of M members' nodes" from what their nodes said they
    /// hold. Empty when the node does not say.
    pub whereabouts: String,
    /// The one message this replies to, quoted (ADR-028 R-9, #485): the entry its `re` names,
    /// never that one's own quote or the thread's root.
    pub quote: Option<QuoteView>,
    /// An image this message shares (ADR-028 F-9, F-11): drawn inline once verified.
    pub image: Option<ImageView>,
    /// What it relates to, as its sender tagged it (#636): `task:#636`, `project:vox`.
    pub tags: Vec<String>,
    /// Canonical General root from the readable envelope, independent of its immediate quote.
    pub thread: Option<Digest32>,
}

/// The daemon's summary of every retained readable reply, not just a loaded room page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThreadSummaryView {
    /// Replies excluding the starting message.
    pub replies: u64,
    /// Latest reply send time, in epoch milliseconds.
    pub last_reply: u64,
    /// One bounded page of repliers, named locally.
    pub authors: String,
    /// More repliers exist beyond the names shown.
    pub more_authors: bool,
}

/// One bounded page of an expanded thread, replaced when the person asks for the next page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThreadView {
    /// The starting message in General.
    pub root: Digest32,
    /// Replies in the daemon's thread order.
    pub replies: std::sync::Arc<Vec<MessageView>>,
    /// Whether this is the page from the beginning of the thread.
    pub first_page: bool,
    /// The person may request a following page; an empty answer marks the end.
    pub more: bool,
}

/// **An image a message shares** (ADR-028 F-11, #502): drawn only once this node's copy is verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageView {
    /// Its file name, as announced.
    pub name: String,
    /// Its width and height in pixels, as announced.
    pub width: u64,
    /// Its height.
    pub height: u64,
    /// Where this node's copy stands: drawn only once it is verified and decoded.
    pub state: ImageState,
}

/// **Where a shared image stands on this node** (ADR-028 F-11): its copy is hashed and decoded
/// off the TUI's thread, and only an image that is both verified and decoded is drawn.
#[derive(Clone, Debug)]
pub enum ImageState {
    /// Not pulled here, its copy not yet checked, or its bytes not what was announced.
    Unverified,
    /// Verified, and decoded within the limits the sharer's daemon decodes with (and scaled to
    /// at most [`crate::images::DECODED_EDGE`] on its longest edge): ready to draw.
    Ready(std::sync::Arc<image::DynamicImage>),
    /// Verified, and not drawn here: why, in words.
    NotDrawn(&'static str),
}

impl PartialEq for ImageState {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Unverified, Self::Unverified) => true,
            (Self::Ready(a), Self::Ready(b)) => std::sync::Arc::ptr_eq(a, b),
            (Self::NotDrawn(a), Self::NotDrawn(b)) => a == b,
            _ => false,
        }
    }
}

impl Eq for ImageState {}

/// **A reply's quote: one level** (ADR-028 R-9, #485): the message its `re` names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuoteView {
    /// The quoted entry, which selecting the quote jumps to.
    pub entry_hash: Digest32,
    /// `alice: its first line`, or `None` while this room does not hold that entry.
    pub text: Option<String>,
}

impl MessageView {
    /// `true` if this entry decrypted to displayable text for you.
    #[must_use]
    pub fn is_decryptable(&self) -> bool {
        self.body.is_some()
    }
}

/// Per-channel reachability, surfaced honestly (ADR-015 emergent availability).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Reachability {
    /// At least one peer (or your node) is reachable; sync can make progress.
    Online,
    /// A two-member channel where the other side (or your node) must be online.
    NeedsPeerOrNode,
    /// No reachable peer; outbound is queued, nothing arrives. The safe default.
    #[default]
    Offline,
}

/// A channel summary for the home list (ADR-015 home = channel list).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelSummary {
    /// Whether the channel is **open** (its SEK unlocked) in this session. A closed
    /// channel's local name is under the channel lock (ADR-010 double-lock), so it
    /// is listed by a short id until opened.
    pub open: bool,
    /// Saved room history is preparing locally.
    pub preparing: bool,
    /// The daemon's reason a saved room could not reopen.
    pub open_failure: Option<String>,
    /// The channelID (`SHA-256(genesis)`).
    pub channel_id: Digest32,
    /// The room's shared name (ADR-028 R-1), or its short id while it has none or is closed.
    pub name: String,
    /// Unread messages addressed to this node (their `to` names it): the first level (ADR-028
    /// R-8, #484).
    pub to_you: usize,
    /// Addressed unread messages marked urgent by their sender.
    pub urgent: usize,
    /// Other unread messages: the second level.
    pub unread: usize,
    /// Unread coordination traffic (presence, progress, claims), counted only: the third level.
    pub coordination: usize,
    /// Older messages may contain unread text or questions.
    pub older_messages_not_loaded: bool,
    /// Approvals and questions waiting on this node in Sessions it may drive here (ADR-029
    /// CL-2).
    pub waiting: usize,
    /// The waiting count is catching up: it is what the room's view held (ADR-056 D-4).
    pub waiting_catching_up: bool,
    /// What the room needs from the person, which group the sidebar lists it under (ADR-028 W-2,
    /// #511).
    pub group: vox_agentcomms::attention::RoomGroup,
    /// Channel reachability.
    pub reachability: Reachability,
}

/// The bounded selected-domain page currently published, independent of changing row contents.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct RoomPagePosition {
    /// Exclusive ordinary display-order boundary.
    pub before: Option<Digest32>,
}

/// The fully-rendered active-channel view.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct ChannelView {
    /// The channelID.
    pub channel_id: Digest32,
    /// The room's shared name (ADR-028 R-1), or its short id while it has none.
    pub name: String,
    /// What a person is told happened to the room, in its order, each with who did it, by
    /// this node's name for them: `ann renamed the room to family` (ADR-028 E-5).
    pub notices: Vec<NoticeView>,
    /// The selected notice page has an older continuation.
    pub notices_more: bool,
    /// The selected service page has a continuation, including empty filtered pages.
    pub shared_more: bool,
    /// The retention this node applies here, as a person reads it ("1 week", "forever"): what the
    /// room's header always shows (ADR-028 R-7).
    pub retention: String,
    /// The members, in display order.
    pub members: Vec<MemberView>,
    /// The render-gated timeline, oldest-first. Shared with the core, which adds a new
    /// message's row to it rather than projecting the whole room again on every frame
    /// (V210-120).
    pub timeline: std::sync::Arc<Vec<MessageView>>,
    /// Messages before the oldest room page on screen; Up at the first loads another page.
    pub room_older: u64,
    /// Older messages remain on demand rather than in the local page.
    pub older_messages_not_loaded: bool,
    /// Published page position; navigation changes only after a successful read.
    pub page: RoomPagePosition,
    /// Authoritative summaries for the General messages loaded here.
    pub threads: std::collections::BTreeMap<Digest32, ThreadSummaryView>,
    /// At most one thread's bounded reply page.
    pub expanded_thread: Option<ThreadView>,
    /// One notice per member this node holds back for equivocating here (V210-63, V210-66), by
    /// the name this operator gave them; drawn above the timeline, **each on its own line**.
    pub held_back: Vec<String>,
    /// The services shared in the room (V030-25, ADR-028 S-3).
    pub shared: Vec<SharedView>,
    /// The displayed bounded metadata page, in daemon opening order (ADR-029 CL-2).
    pub sessions: Vec<SessionView>,
    /// This is a later metadata page; the first page remains directly reachable.
    pub sessions_first: bool,
    /// More metadata follows this displayed page.
    pub sessions_more: bool,
    /// One requested history page, filtered to ended Sessions.
    pub ended_sessions: Vec<SessionView>,
    /// More metadata remains, even if this page has no ended Sessions.
    pub ended_more: bool,
    /// Exact selected identity, independent of the displayed metadata page.
    pub selected_session: Option<SessionView>,
    /// One private selected-Session attention page; never a General roster or count.
    pub session_attention: Option<SessionAttentionView>,
    /// The lines of the Session on screen, for a member with drive (ADR-029 SC-1): one per
    /// activity, in the words `vox room session` prints. Empty while none is shown.
    pub session_lines: Vec<SessionLineView>,
    /// How many older entries the Session on screen has before its lines (ADR-034 FR-4): a page
    /// of them loads when the person goes up past the oldest line shown.
    pub session_older: u64,
    /// Exclusive boundary of the currently published selected-Session activity page.
    pub session_before: Option<Digest32>,
    /// Saved room identity and room-level coverage, independent of local pagination.
    pub session_instance: Option<[u8; 16]>,
    pub session_gap: Option<vox_core::node::api::SessionGapSnapshot>,
    /// This channel's reachability.
    pub reachability: Reachability,
}

/// One service shared in a room, as the TUI shows it (ADR-028 S-3).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SharedView {
    /// `<address> by <who>  <kind>`: its readable address in this operator's own aliases
    /// (fingerprints where it has none), who shared it, and what it is.
    pub line: String,
    /// The command a copy gives, carrying the canonical address (S-1) so it works pasted on any
    /// member's machine: the first of its kind's commands.
    pub copy: String,
    /// What reaching it needs, each fact `✓ <fact>` or `missing: <fact> — <fix>` (ADR-028 S-3,
    /// the readiness ticks `vox service list` and the app show).
    pub ready: Vec<String>,
    /// Browser setup guidance, without claiming the browser's configuration was checked.
    pub browser_hint: Option<String>,
}

/// Rendered observations for exactly the current drive-authorized open Session.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SessionAttentionView {
    /// Bounded page rendered as plain lines, including source and observation time.
    pub lines: Vec<String>,
    /// Thread audiences are unresolved; this page cannot establish complete absence.
    pub preparing: bool,
    /// A current query is running independently of the TUI connection.
    pub loading: bool,
    /// Query failure is uncertainty, not a receiver Unavailable observation.
    pub error: Option<String>,
    /// The sealed current page has a continuation.
    pub more: bool,
    /// This is a later page; Refresh returns to first.
    pub later: bool,
}

/// One Session in a room, as the TUI lists it (ADR-029 SE-3, CL-2).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SessionView {
    /// The node whose harness session it is.
    pub node: Digest32,
    /// The harness's own session id, as its node claims it (SE-2, MD-3).
    pub id: String,
    /// The session's current name, as its node claims it (MD-1); `None` when the harness gives
    /// none.
    pub name: Option<String>,
    /// `codex@device-2 · gso-cap · 3f0c25bf`: this node's alias for the session's node, the
    /// session's name, and its short id (SE-3).
    pub label: String,
    /// This node's alias for the session's node, as the label begins.
    pub node_alias: String,
    /// When it opened, milliseconds since the Unix epoch.
    pub opened: u64,
    /// Exact opening identity, not just a reused Session display id.
    pub opening: Digest32,
    /// When it ended, milliseconds since the Unix epoch; `None` while it is open (SE-5).
    pub ended: Option<u64>,
    /// Whether the session's node trusts this node with drive (SC-2, CL-3).
    pub can_drive: bool,
    /// An approval or a question in it waits on this node (CL-2).
    pub waiting: bool,
}

/// What a driver sends a Session (ADR-029 DR-1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DriveAct {
    /// Text typed into the session as its operator.
    Say(String),
    /// A slash command: `/compact`, `/clear`, `/rename <name>`.
    Slash(String),
    /// Interrupt it (its Esc).
    Interrupt,
    /// Stop it (its Ctrl-C).
    Stop,
    /// Approve the approval request with this ref (DR-1.4).
    Approve(String, String),
    /// Reject the approval request with this ref, with the reason the model is given, if any.
    Reject(String, String, Option<String>),
    /// Answer the question request with this ref: for each question, an option's number as shown
    /// or text typed as the answer (DR-1.5).
    Answer(
        String,
        String,
        Vec<(crate::session_drive_ui::Question, String)>,
    ),
    /// Send the session the file or folder at this path, with a note (DR-1.7).
    File(String, Option<String>),
}

/// One activity of a Session, as the reader sees it (ADR-029 SC-1).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SessionLineView {
    /// The one line.
    pub text: String,
    /// Its full input and output, labelled, in order: Details.
    pub details: Vec<(String, String)>,
    /// The harness's id for the request it is about (`ref`), empty for none.
    pub reference: String,
    /// Owner-minted occurrence of the displayed request.
    pub occurrence: String,
    /// What it waits for from a driver: an open approval or question, or `None` (DR-1.4, DR-1.5).
    pub waiting: Option<crate::session_cli::Waiting>,
    /// A waiting question's questions and their options, for an answer.
    pub questions: Vec<crate::session_drive_ui::Question>,
}

/// Overall sync status surfaced in the status bar: what the node can say, which is how many
/// peers it holds a connection to (V210-82). It keeps no gauge of sessions in flight or of being
/// caught up, so the bar claims neither.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum SyncStatus {
    /// Not connected to any peer/node.
    #[default]
    Idle,
    /// Connected to this many peers (at least one), with which rooms sync.
    Connected(usize),
}

/// A room ask as the TUI draws it (ADR-029 RB-5a): what it says, and what answers it at a
/// terminal, each with what it does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomAskView {
    /// "Claude Code in /opt/vox has no room".
    pub sentence: String,
    /// `(what it does, the command)`.
    pub answers: Vec<(String, String)>,
}

/// The latest-wins UI state (core→UI over a `watch`). Cloneable and free of
/// secrets, so it is safe to broadcast.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct ViewModel {
    /// The home channel list.
    pub channels: Vec<ChannelSummary>,
    /// The active channel, if one is open.
    pub active: Option<ChannelView>,
    /// Overall sync status.
    pub sync: SyncStatus,
    /// Whether the node this TUI acts as is attached to the daemon and this TUI uses it. There is
    /// no locked state (ADR-026 N-2): a node not attached waits for its passphrase to attach it.
    pub attached: bool,
    /// The node this TUI acts as: whose rooms are on screen (ADR-026 S-4).
    pub node: String,
    /// The nodes attached to the daemon now, by name, kept from its attach and detach events
    /// (ADR-015 9.1).
    pub nodes: Vec<String>,
    /// How many seconds a keyring change still goes without the identity passphrase, or `None`
    /// when the next one will ask for it (ADR-028 K-9).
    pub keyring_open_secs: Option<u64>,
    /// Every node on this machine, by name, and whether it is attached (ADR-028 W-1, #511).
    pub machine_nodes: Vec<(String, Option<String>)>,
    /// Whether `mlock` is in effect; `false` surfaces the documented zeroize-only
    /// degradation warning (ADR-015 memory-protection honesty).
    pub mlock_active: bool,
    /// Whether the profile has an identity at all (`false` ⇒ onboarding: create one).
    pub has_identity: bool,
    /// A short, non-secret line the core wants shown: the most recent invite link,
    /// join, consent or sync notice. Public facts only — never plaintext or key
    /// material (ADR-015's rule for the status channel), and never free-form text
    /// derived from a message.
    pub notice: Option<String>,
    /// Every live tunnel, as `vox status` lists them (V030-11).
    pub tunnels: Vec<vox_core::transport::quic::LiveTunnel>,
    /// The tunnels that ended for a reason a person should see, with that reason (V030-11).
    pub closed_tunnels: Vec<vox_core::transport::quic::ClosedTunnel>,
    /// The trust keyring, `(fingerprint, alias)`, for the keyring view (ADR-028 W-1, K-1); `None`
    /// until the node has answered it (it may be applying a new computer trust revision).
    pub keyring: Option<Vec<(vox_core::hash::Digest32, String)>>,
    /// Authenticated remote self-names, independent of keyring/drive state.
    pub presented: Vec<(vox_core::hash::Digest32, String)>,
    /// The members offered to the keyring (ADR-028 K-15 – K-18), in fingerprint order.
    pub offers: Vec<vox_core::node::api::Offer>,
    /// The directories harness sessions started in with no room bound to them (ADR-029 RB-5):
    /// what Vox asks the person, under needs you.
    pub room_asks: Vec<RoomAskView>,
    /// What this node decided, newest first, from its decision record (ADR-028 D-3).
    pub decisions: Vec<vox_core::node::decisions::Event>,
    /// What listens on this machine, for sharing one into a room (ADR-028 S-4), as `vox serve`
    /// lists it; empty until the share flow asks.
    pub listening: Vec<ListeningView>,
    /// The service the share flow is about to offer, and what is said before it is (S-4).
    pub serve_preview: Option<ServePreview>,
}

/// One service listening on this machine, as the share flow lists it (ADR-028 S-4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListeningView {
    /// Its program, where it listens, and over what: `vox serve`'s line.
    pub line: String,
    /// Its port.
    pub port: u16,
    /// Whether it takes datagrams.
    pub udp: bool,
}

/// A service about to be offered in a room, and what the person is told first (ADR-028 S-4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServePreview {
    /// The room.
    pub channel_id: Digest32,
    /// The tag it is offered under: its suggested name, `udp/` before it for datagrams.
    pub tag: String,
    /// Where it listens, which the room's members are carried to.
    pub local: std::net::SocketAddr,
    /// What is said before it is offered: its address, who can reach it and who cannot, and
    /// each warning.
    pub lines: Vec<String>,
}

/// The TUI's own failures: states of this client that no node fault names (ADR-015 §"Error &
/// offline UX"). Each renders to a fixed human string, so an error can never carry plaintext, a
/// key, or a passphrase into the UI or logs. A node's fault is never mapped here: it is shown in
/// the one sentence vox-core writes for it (`Fault::explain`, ADR-028 E-7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UiError {
    /// The profile had no identity when this TUI started, and another vox created one since:
    /// nothing was created here (V210-100, the CLI's V210-91 refusal).
    IdentityMadeElsewhere,
    /// The node this TUI acts as is not attached: give its passphrase (`:attach`).
    NotAttached,
    /// The tunnel to close is no longer open (V030-11).
    NoSuchTunnel,
    /// An unexpected internal error (never carries detail).
    Internal,
}

impl UiError {
    /// The fixed, redaction-safe human string for this error.
    #[must_use]
    pub fn message(self) -> &'static str {
        match self {
            UiError::IdentityMadeElsewhere => {
                "another vox created this node's identity at the same time; nothing was created here — :unlock with its passphrase"
            }
            UiError::NotAttached => "this action needs a Ready node — choose one, or :unlock a Locked node",
            UiError::NoSuchTunnel => "that tunnel is no longer open — the tunnels pane lists those that are",
            UiError::Internal => "internal error — the node's log says what failed",
        }
    }
}

impl std::fmt::Display for UiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

/// The bounded result of applying a [`Command`] (core→UI status line). A **typed**
/// status, not a free string, so a core implementation cannot surface arbitrary
/// plaintext/secret detail through the status channel (the same redaction guarantee
/// as [`UiError`]). Each variant maps to a fixed human string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommandStatus {
    /// The command succeeded.
    Done,
    /// A typed Session selection resolved across the room's pages.
    SessionShown {
        /// Its room.
        room: Digest32,
        /// Its node.
        node: Digest32,
        /// Its exact Session id.
        id: String,
    },
    /// The action needs a running node that is not attached.
    NeedsNode,
    /// Not connected; the action could not be performed.
    NotConnected,
    /// The action was accepted/queued (informational).
    Queued,
    /// A typed error occurred.
    Failed(UiError),
    /// The daemon's own sentence for a person, where its answer names no fault the UI knows: a
    /// refusal naming a node, a daemon that stopped. Never plaintext or key material: the daemon
    /// and the node word these for a person, from fixed texts and public facts.
    Said(String),
    /// Complete bounded current-node results of one room pause/resume action, scrollable.
    RoomPauseReport(Vec<String>),
}

impl CommandStatus {
    /// The fixed, redaction-safe human string for this status.
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            CommandStatus::Done | CommandStatus::SessionShown { .. } => "done".to_owned(),
            CommandStatus::RoomPauseReport(_) => {
                "room pause results: scroll to see every target; Esc closes".into()
            }
            CommandStatus::NeedsNode => "needs a Ready node (unlock one to proceed)".to_owned(),
            CommandStatus::NotConnected => "not connected: action not performed".to_owned(),
            CommandStatus::Queued => "queued".to_owned(),
            CommandStatus::Failed(e) => e.message().to_owned(),
            CommandStatus::Said(s) => s.clone(),
        }
    }
}

/// A UI→core command (`mpsc`). The few secret-bearing inputs are wrapped in
/// [`SecretString`] and consumed immediately by the core (never stored in a
/// [`ViewModel`]).
#[derive(Debug)]
pub enum Command {
    /// Create this profile's identity (onboarding; masked prompt).
    CreateIdentity {
        /// The identity passphrase (redacted/zeroized).
        passphrase: SecretString,
    },
    /// Attach the node this TUI acts as, with its identity passphrase (masked prompt): the one
    /// time a node takes it (ADR-026 N-2).
    Attach {
        /// The identity passphrase (redacted/zeroized).
        passphrase: SecretString,
    },
    /// Open a closed channel: its passphrase is the second lock factor.
    OpenChannel {
        /// The channelID.
        channel_id: Digest32,
        /// The channel passphrase (redacted/zeroized).
        passphrase: SecretString,
    },
    /// Close an open channel (wipes its SEK from memory).
    CloseChannel {
        /// The channelID.
        channel_id: Digest32,
    },
    /// Leave a room (V210-164): the other members are told, then the room is deleted here.
    LeaveRoom {
        /// The channelID.
        channel_id: Digest32,
    },
    /// End a room for everyone (V030-08); its creator only.
    EndRoom {
        /// The channelID.
        channel_id: Digest32,
    },
    /// Close one live tunnel, by its number (V030-11). Nobody is untrusted and no service
    /// removed; its far end is told it was closed.
    CloseTunnel {
        /// The tunnel's number ([`vox_core::transport::quic::LiveTunnel::id`]).
        id: u64,
    },
    /// The UI's active channel changed (`None` = back at the channel list); the
    /// core projects `ViewModel::active` and unread counts from it.
    SelectChannel {
        /// The channel now on screen, if any.
        channel_id: Option<Digest32>,
    },
    /// Pause/resume the whole active room or selected node names (ADR-033 PA-1).
    RoomPause {
        /// Exact active room.
        channel_id: Digest32,
        /// Empty selects its whole current roster; otherwise aliases/fingerprints.
        nodes: Vec<String>,
        /// Pause or resume.
        paused: bool,
    },
    /// Drive the Session on screen (ADR-029 DR-1): what it is sent, said back in words.
    Drive {
        /// The room.
        channel_id: Digest32,
        /// The Session's node and the harness's session id.
        session: (Digest32, String),
        /// What it is sent.
        act: DriveAct,
    },
    /// The Session the room's timeline now shows, by its node and session id; `None` for General
    /// or an exact tag (ADR-033 LY-3).
    ShowSession {
        /// The room.
        channel_id: Digest32,
        /// The Session's node and the harness's session id.
        session: Option<(Digest32, String)>,
        /// General or an exact tag; ignored while a Session is selected.
        view: vox_core::node::api::RoomView,
    },
    /// Explicit saved room Session discontinuity action, pinned to the displayed snapshot.
    SessionGapAction {
        channel_id: Digest32,
        instance: [u8; 16],
        revision: u64,
        selector: [u8; 16],
        acknowledge: bool,
    },
    /// Read one private attention page for the selected Session, without blocking the TUI.
    SessionAttention {
        /// The selected room.
        channel_id: Digest32,
        /// The selected Session owner and exact id.
        session: (Digest32, String),
        /// Continue the displayed page; false refreshes the first page.
        next: bool,
    },
    /// Resolve an explicit typed Session name/id across bounded pages before showing it.
    FindSession {
        /// The current room.
        channel_id: Digest32,
        /// Name, whole id or an id prefix.
        typed: String,
    },
    /// Replace the displayed Session metadata page, returning to first or continuing next.
    SessionsPage {
        /// The room.
        channel_id: Digest32,
        /// Page the Ended menu instead of the live tabs.
        ended: bool,
        /// Start at the first page instead of following the next cursor.
        first: bool,
    },
    /// Return the selected Session to its latest activity page.
    LatestSession {
        /// The selected room.
        channel_id: Digest32,
    },
    /// Load the page of the shown Session's entries before the oldest it shows (ADR-034 FR-4):
    /// the person went up past it.
    OlderSession {
        /// The room.
        channel_id: Digest32,
        /// The Session's node and the harness's session id.
        session: (Digest32, String),
    },
    /// Return the selected ordinary timeline to its newest page.
    LatestRoom {
        /// The room on screen.
        channel_id: Digest32,
    },
    /// Load the room page before its oldest shown message.
    GovernancePage {
        channel_id: Digest32,
        notices: bool,
        first: bool,
    },
    OlderRoom {
        /// The room on screen.
        channel_id: Digest32,
    },
    /// Expand a General message's replies, or collapse the open thread.
    ShowThread {
        /// The room on screen.
        channel_id: Digest32,
        /// The General root; absent collapses it.
        root: Option<Digest32>,
    },
    /// Replace the expanded reply page with its next bounded page.
    NextThreadPage {
        /// The room on screen.
        channel_id: Digest32,
        /// The open General root.
        root: Digest32,
    },
    /// Create a room under its shared name (ADR-028 R-1) with an out-of-band passphrase.
    CreateChannel {
        /// The room's name, one DNS label.
        name: String,
        /// The channel passphrase (out-of-band; redacted/zeroized).
        passphrase: SecretString,
    },
    /// Join a channel from a `vox://` invite link plus the passphrase, which travels
    /// out of band and is deliberately **not** in the link (ADR-016).
    Join {
        /// The `vox://` invite link.
        link: String,
        /// The channel passphrase (out-of-band; redacted/zeroized).
        passphrase: SecretString,
    },
    /// Name a room for every member (ADR-028 R-1); its creator or an admin only.
    RenameRoom {
        /// The room.
        channel_id: Digest32,
        /// The new name, one DNS label. No passphrase is asked for (ADR-028 K-11).
        name: String,
    },
    /// Accept the offer of a node (ADR-028 K-16): add it to the keyring under a name, granting
    /// read, or read + drive, as `vox trust add` does.
    AcceptOffer {
        /// The node.
        target: Digest32,
        /// The person's name for it.
        petname: String,
        /// Whether it may drive this node's sessions too (ADR-028 K-14).
        drive: bool,
        /// The identity passphrase, empty while the keyring window is open (redacted/zeroized).
        identity_passphrase: SecretString,
    },
    /// Dismiss the offer of a node (ADR-028 K-18): on this node alone, and silently.
    DismissOffer {
        /// The node.
        member: Digest32,
    },
    /// Add a node to the keyring under a name (ADR-028 K-3, K-5), as `vox trust add` does, once
    /// the person has compared its fingerprint.
    Trust {
        /// The node.
        target: Digest32,
        /// The person's name for it.
        petname: String,
        /// The identity passphrase, empty while the keyring window is open (redacted/zeroized).
        identity_passphrase: SecretString,
    },
    /// Ask for a `vox://` invite link for a channel this node holds open. The link
    /// comes back as a notice; it carries no secret.
    Invite {
        /// The channel to invite to.
        channel_id: Digest32,
    },
    /// Send text to a channel.
    SendText {
        /// The target channel.
        channel_id: Digest32,
        /// The plaintext to send (becomes ciphertext in the core).
        text: String,
    },
    /// List what listens on this machine, for the share flow (ADR-028 S-4).
    ProbeListening,
    /// Say what offering the service listening on `port` in a room would do, before it is done
    /// (S-4): `udp` picks one of two on the same port; `None` takes the first.
    PreviewServe {
        /// The room.
        channel_id: Digest32,
        /// The service's port.
        port: u16,
        /// Datagrams or connections, when the person picked one.
        udp: Option<bool>,
    },
    /// Offer the previewed service in its room (S-4), as `vox service add` does.
    OfferService,
    /// Drop the share flow's preview.
    CancelServe,
    /// Share a file or folder in a room from the composer (ADR-028 F-1): its note the composer's
    /// words, addressed and urgent as the composer is, as `vox share` does.
    ShareFile {
        /// The room.
        channel_id: Digest32,
        /// The file or folder, as the person typed it.
        path: String,
        /// The note: the composer's words, if any.
        note: String,
        /// The members it is for.
        to: Vec<Digest32>,
        /// Whether it may interrupt their agents.
        urgent: bool,
    },
    /// Post `text` to a channel addressed, urgent, or both (ADR-028 W-4): the one way a
    /// structured message is posted, as `vox room post --to … --urgent` posts it.
    PostAddressed {
        /// The target channel.
        channel_id: Digest32,
        /// The message's words.
        text: String,
        /// The members it is to.
        to: Vec<Digest32>,
        /// Whether it may interrupt their agents.
        urgent: bool,
        /// The entry it replies to, if it is a reply.
        re: Option<Digest32>,
    },
    /// Send `text` to a channel as a reply to its entry `re` (ADR-028 R-9, #485).
    Reply {
        /// The target channel.
        channel_id: Digest32,
        /// The entry replied to.
        re: Digest32,
        /// The reply's words.
        text: String,
    },
}
