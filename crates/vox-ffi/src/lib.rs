//! **Vox for native apps** (PRD-001 R30/R31, ADR-014): two UniFFI objects in one library.
//!
//! - [`VoxClient`] is the macOS app's: a client of the account's vox daemon, as the TUI and every
//!   `vox` verb are (ADR-014 M-2–M-5). It hosts no node.
//! - [`VoxNode`] is the iOS app's: a phone cannot run a daemon beside an app, so the app runs the
//!   node, inside its own process (ADR-026 S-4's exception).
//!
//! The boundary is UniFFI, as ADR-014 decided, because it is typed and memory-safe, it speaks
//! Swift's `async`/`await`, and the same bindings serve macOS and iOS.
//!
//! What crosses the boundary, and what does not:
//!
//! - **In:** a data root or profile directory, passphrases (as a [`Passphrase`] handle whose bytes
//!   Rust holds and wipes, consumed by the core and never returned), room links, text, labels,
//!   bytes for app streams.
//! - **Out:** fingerprints and room ids as base32 text, rendered messages, event notices, and the
//!   bytes of app streams and datagrams. **No key material**: signing, sealing and unsealing stay
//!   inside the core (ADR-014's FFI contract).
//!
//! Every call that waits is `async`, so a UI thread never blocks on the core; the work runs on the
//! library's own runtime and the foreign side only awaits it. Events arrive through a listener the
//! app implements ([`ClientListener`], [`EventListener`]).
//!
//! **What [`VoxNode`] does not have:** tunnels (`vox up`, forwards, services). An app that wants a
//! byte stream to another member's app uses the app API ([`VoxNode::app_open`],
//! [`VoxNode::app_listen`]) instead.

use std::sync::{Arc, Mutex, PoisonError};

use tokio::runtime::{Handle, Runtime};
use vox_core::hash::Digest32;
use vox_core::node::actor::{EventStreamItem, NodeHandle};
use vox_core::node::api::{NodeCommand, NodeEvent, Outcome, Secret};
use vox_core::node::link::{b32_decode, b32_encode};

uniffi::setup_scaffolding!();

mod asks;
mod chat;
mod client;
mod computer;
mod network;
mod node_computer;
mod node_drive;
mod node_files;
mod node_read;
mod node_rooms;
mod node_sessions;
mod phone;
mod reply;
pub use chat::{RoomPage, ThreadWindow};
pub use client::{
    config_dir, room_group, room_group_words, AnchorReachSummary, AnchorSourceSummary,
    AnchorSummary, ClientListener, DecisionEvent, FfiMessageTag, FileOffer, FileShare,
    IndividualTrustEligibility, Member, MemberWork, MemberWorkPage, MessageFooter, MessageFooters,
    NodeSummary, NodeView, NoticeCursor, OfferedService, Passphrase, PulledFile, ReadBy,
    RoomAdmins, RoomAnchorAuthority, RoomAnchorConfiguration, RoomAnchorEndpoint, RoomConsentPage,
    RoomConsents, RoomGroup, RoomLink, RoomLinkPreview, RoomMessage, RoomNotices, RoomServices,
    RoomSummary, RoomUnread, RoomView, ServiceCursor, SharedService, ThreadAuthor, ThreadSummary,
    TrustedNode, UnreadLevel, VoxClient,
};
pub use computer::{
    ComputerApplication, ComputerBindingAction, ComputerGroupConflict, ComputerGroupRetirement,
    ComputerIdentity, ComputerNode, ComputerNodeLifecycle, ComputerNodeObservation,
    ComputerNodeStatus, ComputerRemoval, ComputerRemovalRoom, ComputerStatus, ExchangeRecord,
    PairingPreview,
};
pub use reply::PostType;

/// Anything that went wrong, with the core's reason.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum VoxError {
    /// The connection to the daemon could not be established. A later healthy daemon and
    /// held-node read may retire this background fault without hiding an operation refusal.
    #[error("{reason}")]
    Unreachable {
        /// The existing daemon connection sentence, unchanged for a person.
        reason: String,
    },
    /// The daemon connection ended before its answer. The request outcome is unknown;
    /// only a background read may retire this observation after later healthy reads.
    #[error("{reason}")]
    ReadInterrupted {
        /// The existing interruption sentence, unchanged for a person.
        reason: String,
    },
    /// The operation failed.
    #[error("{reason}")]
    Failed {
        /// Why, for a person.
        reason: String,
    },
    /// The node this client acted as was detached, so the request was not done; a client must
    /// not attach it again just to retry (ADR-026 L-3).
    #[error("{reason}")]
    Detached {
        /// What happened, for a person.
        reason: String,
    },
    /// A keyring change needs the identity passphrase: none was entered for one within the keyring
    /// window (ADR-026 N-2, ADR-028 K-12). A client asks for it and makes the same change again.
    #[error("{reason}")]
    PassphraseNeeded {
        /// The node's sentence, for a person.
        reason: String,
    },
    /// The passphrase given does not open the node's identity: asked for again where it was
    /// typed (P4).
    #[error("{reason}")]
    WrongPassphrase {
        /// The daemon's sentence, for a person.
        reason: String,
    },
    /// Another process holds the node (an older `vox` still running as it): no passphrase fixes
    /// it (P4).
    #[error("{reason}")]
    Busy {
        /// The daemon's sentence, for a person.
        reason: String,
    },
    /// The request was sent and the daemon stopped answering before it said: whether it was done
    /// is not known (a client says so, never "failed").
    #[error("{reason}")]
    Unknown {
        /// What happened, for a person.
        reason: String,
    },
    /// The room's Session activity moved while a page was read, so the page was not answered:
    /// nothing about access or the node, and the newest page read again shows what moved (#1763).
    #[error("{reason}")]
    ActivityChanged {
        /// The node's sentence, for a person.
        reason: String,
    },
}

fn failed(reason: impl Into<String>) -> VoxError {
    VoxError::Failed {
        reason: reason.into(),
    }
}

/// `_what` names the call for a reader of the code; a person reads only the fault's sentence.
fn outcome(_what: &str, out: Outcome) -> Result<(), VoxError> {
    match out {
        Outcome::Done
        | Outcome::Bound(_)
        | Outcome::OwnRetention { .. }
        | Outcome::Appended(_)
        | Outcome::JoinedRecovering
        // A saved trust whose key is still being delivered: the request succeeded.
        | Outcome::TrustedKeyPending => Ok(()),
        // The one sentence vox-core writes for the fault (ADR-028 E-7), never its variant's name
        // and never prefixed with the call's. The passphrase gate's is typed, as the daemon
        // client's is, so the app asks for the passphrase and makes the same change again (D1).
        Outcome::Failed(vox_core::node::api::Fault::PassphraseNeeded) => {
            Err(VoxError::PassphraseNeeded {
                reason: vox_core::node::api::Fault::PassphraseNeeded
                    .explain()
                    .to_owned(),
            })
        }
        Outcome::Failed(f) => Err(failed(f.explain())),
    }
}

/// Internal room, entry and cursor IDs retain their canonical wire grammar.
fn digest(text: &str, what: &'static str) -> Result<Digest32, VoxError> {
    b32_decode(text.trim(), what).map_err(|e| failed(e.to_string()))
}

/// Fingerprint arguments share the CLI's person-input parser, including copied identities.
fn input_fingerprint(text: &str) -> Result<Digest32, VoxError> {
    vox_core::node::link::copied_identity(text)
        .map(|(fp, _)| fp)
        .map_err(|e| failed(e.to_string()))
}

/// A passphrase handle's bytes for one command, wiped when the core drops them (ADR-057 IO-13).
fn secret(passphrase: &Passphrase) -> Secret {
    Secret::new(passphrase.copy().as_bytes().to_vec())
}

/// A node's fingerprint as a person reads it (ADR-028 K-1, L-9): what the app draws wherever it
/// shows a node, the same as `vox status` and the TUI draw.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FingerprintCard {
    /// The whole fingerprint in groups of four, separated by spaces.
    pub grouped: String,
    /// Its art: five rows of five cells, each cell two characters of `◢◣◤◥`. Shown beside the
    /// text, never instead of it. Empty for text that is not a fingerprint.
    pub art: Vec<String>,
}

/// The card for `fingerprint` (base32, as every other call gives it).
#[uniffi::export]
#[must_use]
pub fn fingerprint_card(fingerprint: String) -> FingerprintCard {
    FingerprintCard {
        grouped: vox_text::fingerprint::grouped(&fingerprint),
        art: vox_text::fingerprint::art(&fingerprint).unwrap_or_default(),
    }
}

/// Which of `others` (the keyring's other aliases) `alias` would be taken for (ADR-028 K-4): the
/// first that equals it but for case, by the one rule every client follows
/// ([`vox_text::alias::clashes`]); `None` when none does. What the app's add, rename and accept
/// forms warn of before the alias is given.
#[uniffi::export]
#[must_use]
pub fn clashing_alias(others: Vec<String>, alias: String) -> Option<String> {
    others
        .into_iter()
        .find(|other| vox_text::alias::clashes(&[(0_u8, other.clone())], &1, &alias))
}

/// A room this node holds.
#[derive(Debug, Clone, uniffi::Record)]
pub struct Room {
    /// The room's id, base32.
    pub id: String,
    /// This device's name for it; empty while the room is closed.
    pub name: String,
    /// Whether it is open (its key unlocked) now.
    pub open: bool,
    /// Saved room history is preparing locally.
    pub preparing: bool,
    /// While preparing, what the room waits for, in words; empty when it has not said.
    pub waiting: String,
    /// Since when it waits for that, unix milliseconds; 0 when it has not said.
    pub waiting_since_ms: u64,
    /// A verified current view has parked older messages for explicit retrieval.
    pub older_messages_not_loaded: bool,
}

/// One rendered message.
#[derive(Debug, Clone, uniffi::Record)]
pub struct Message {
    /// The entry's hash, base32 — also the read cursor.
    pub id: String,
    /// Its author's fingerprint, base32.
    pub author: String,
    /// When its author sent it, milliseconds since the Unix epoch.
    pub created_millis: u64,
    /// The text.
    pub text: String,
}

/// One bounded display page from an embedded node.
#[derive(Debug, Clone, uniffi::Record)]
pub struct MessagePage {
    /// Messages in canonical display order, oldest first within this page.
    pub messages: Vec<Message>,
    /// Number of earlier visible rows. Continue before the first message's id.
    pub older: u64,
    /// The room's governance fold was behind what the node has received when this page was
    /// read (ADR-037 R3): a control entry it holds is not folded yet, so the page may still be
    /// re-ordered or withdrawn. Shown as provisional, never as final, while true.
    pub provisional: bool,
}

/// An incoming app stream, waiting for [`AppListener::accept`].
#[derive(Debug, Clone, uniffi::Record)]
pub struct AppIncoming {
    /// What `accept` takes.
    pub id: u64,
    /// The room, base32.
    pub room: String,
    /// The opener's fingerprint, base32.
    pub peer: String,
    /// The label chosen.
    pub label: String,
}

/// What the app hears from its node.
#[uniffi::export(with_foreign)]
pub trait EventListener: Send + Sync {
    /// A message became readable in `room`.
    fn on_message(&self, room: String, message: Message);
    /// Anything else the node reports, as a sentence: a peer joined, a room opened, a
    /// peer unreachable.
    fn on_notice(&self, text: String);
}

/// A Vox node running inside this process.
#[derive(uniffi::Object)]
pub struct VoxNode {
    /// The node's own runtime. Held behind a lock so [`VoxNode::stop`] can shut it down.
    runtime: Mutex<Option<Runtime>>,
    rt: Handle,
    /// The node, until [`VoxNode::stop`] takes it.
    node: Mutex<Option<NodeHandle>>,
    /// The node's name, which its computer knows it by.
    name: vox_core::node::paths::NodeName,
    /// This phone's computer (ADR-057 IO-17), until [`VoxNode::stop`] takes it.
    computer: Mutex<Option<vox_core::node::computer::ComputerHost>>,
    /// Admits a call to the node or its computer: each copy of either outside the node's runtime
    /// is held with a read guard of it ([`Admitted`]), and [`VoxNode::stop`] takes it to write
    /// once it has taken both, so that when it returns nobody holds either (ADR-057 IO-13).
    gate: Arc<tokio::sync::RwLock<()>>,
    /// Set first by [`VoxNode::stop`]: no call is admitted after it.
    closing: std::sync::atomic::AtomicBool,
    /// One stop at a time.
    stopping: tokio::sync::Mutex<()>,
    /// Set once the runtime a stop took has been dropped, with every task it ran: what every
    /// stop waits for before it returns.
    dropped: Arc<tokio::sync::watch::Sender<bool>>,
}

/// A copy of the node or of its computer, admitted by [`VoxNode`]'s gate for as long as it
/// lives.
pub(crate) struct Admitted<T> {
    value: T,
    _gate: tokio::sync::OwnedRwLockReadGuard<()>,
}

impl<T> std::ops::Deref for Admitted<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.value
    }
}

impl VoxNode {
    /// `slot`'s value, admitted, while the node runs; "the node stopped" once it is stopping.
    fn admit<T: Clone>(&self, slot: &Mutex<Option<T>>) -> Result<Admitted<T>, VoxError> {
        let stopped = || failed("the node stopped");
        if self.closing.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(stopped());
        }
        let gate = Arc::clone(&self.gate)
            .try_read_owned()
            .map_err(|_| stopped())?;
        let value = slot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .ok_or_else(stopped)?;
        Ok(Admitted { value, _gate: gate })
    }

    /// The node, while it runs.
    fn node(&self) -> Result<Admitted<NodeHandle>, VoxError> {
        self.admit(&self.node)
    }

    /// This phone's computer, while the node runs.
    pub(crate) fn computer(
        &self,
    ) -> Result<Admitted<vox_core::node::computer::ComputerHost>, VoxError> {
        self.admit(&self.computer)
    }

    /// Run `fut` on the node's runtime and await it from wherever the caller is — the
    /// foreign executor, typically. The work never runs on the caller's thread.
    async fn on_node<T, F>(&self, fut: F) -> Result<T, VoxError>
    where
        T: Send + 'static,
        F: std::future::Future<Output = Result<T, VoxError>> + Send + 'static,
    {
        self.rt
            .spawn(fut)
            .await
            .map_err(|_| failed("the node stopped"))?
    }

    async fn apply(&self, what: &'static str, cmd: NodeCommand) -> Result<(), VoxError> {
        let node = self.node()?;
        self.on_node(async move { outcome(what, node.apply(cmd).await) })
            .await
    }

    /// A keyring change: given the identity passphrase, checked first and made as proved, which
    /// opens the keyring window; given none, made only while the window is open (ADR-028 K-12).
    async fn keyring_change(
        &self,
        what: &'static str,
        change: NodeCommand,
        passphrase: Option<Arc<Passphrase>>,
    ) -> Result<(), VoxError> {
        let Some(passphrase) = passphrase else {
            return self.apply(what, change).await;
        };
        self.apply(
            "checking the identity passphrase",
            NodeCommand::VerifyPassphrase {
                passphrase: secret(&passphrase),
            },
        )
        .await?;
        self.apply(
            what,
            NodeCommand::Proved {
                change: Box::new(change),
            },
        )
        .await
    }
}

#[uniffi::export]
impl VoxNode {
    /// Start a node on `data_dir`, creating its identity under `passphrase` on first use
    /// and unlocking it afterwards, listening on `listen` (e.g. `[::]:0`: both families, which
    /// an iPhone on an IPv6-only network needs to reach anyone, ADR-057 IO-4). Every room it
    /// held open when it last stopped opens again with no passphrase asked (ADR-010 AR-25); a
    /// room closed on purpose stays closed until [`Self::open_room`] (AR-26).
    ///
    /// The node started is the one `data_dir` holds (`phone::node_on_disk`), or `default` in a
    /// directory that holds none; the iPhone's node is made by name with [`Self::make`].
    ///
    /// The data root is a computer (ADR-057 IO-17): its computer starts first, then the node, as
    /// that computer's selected personal node (`phone.rs`). `computer_name` names the computer
    /// when this start creates it (the device's name as iOS gives it to the app); a computer made
    /// before keeps its name.
    ///
    /// The iOS app starts it through `VoxNodeProfile.start` (`swift/VoxNodeProfile.swift`), which
    /// first keeps the directory out of backups and readable only while the device is unlocked
    /// (ADR-057 IO-13).
    ///
    /// # Errors
    /// A wrong passphrase, an unusable directory, an address that will not bind, or a computer
    /// state that cannot open.
    #[uniffi::constructor]
    pub async fn start(
        data_dir: String,
        computer_name: String,
        passphrase: Arc<Passphrase>,
        listen: String,
    ) -> Result<Arc<Self>, VoxError> {
        let name = phone::node_on_disk(data_dir.clone()).unwrap_or_else(|| "default".to_owned());
        let name =
            vox_core::node::paths::NodeName::parse(&name).map_err(|e| failed(e.to_string()))?;
        Self::launch(data_dir, name, computer_name, passphrase, listen).await
    }

    /// This node's identity fingerprint, base32 — what others `trust`.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        self.node()
            .ok()
            .and_then(|node| node.view().identity)
            .map(|i| b32_encode(&i.fingerprint))
            .unwrap_or_default()
    }

    /// Stop the node: what the app calls when the phone locks or the app leaves the foreground
    /// (ADR-057 IO-13). Secret-using work stops, every room is locked and its key wiped, the
    /// identity's keys and derived material are wiped, and the network is torn down. This phone's
    /// computer stops with it: its follower ends, and its management role, its signer and its
    /// presence are dropped. No call is admitted once it begins (each says the node stopped), and
    /// it returns once the store is closed, every task the node ran has been dropped and no call
    /// still holds the node or its computer: nothing of either is held after it, whether or not
    /// the app keeps this object. Every stop returns only once that teardown has finished,
    /// whichever stop began it and even when that stop's caller stopped waiting for it. Rooms open
    /// now stay remembered, and open again at the next [`Self::start`].
    pub async fn stop(&self) {
        self.closing
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let _one = self.stopping.lock().await;
        let computer = self
            .computer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(computer) = &computer {
            computer.detached(&self.name);
            computer.stop();
        }
        let node = self
            .node
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(node) = &node {
            let node = node.clone();
            let _ = self
                .rt
                .spawn(async move {
                    let _ = node.apply(NodeCommand::Shutdown).await;
                })
                .await;
        }
        drop((node, computer));
        let runtime = self
            .runtime
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(runtime) = runtime {
            // Dropping the runtime returns once every task on it has been dropped: the actor,
            // the management role's, the presence's, every listener's and every admitted call's
            // running there, with the copies of the node and of its computer they held, however
            // long they had to wait. On a thread of its own, so that the app's executor is not
            // held while it waits, and so that it runs to its end whether or not this stop's
            // caller keeps waiting: it is taken and handed over with no wait in between.
            let dropped = Arc::clone(&self.dropped);
            std::thread::spawn(move || {
                drop(runtime);
                dropped.send_replace(true);
            });
        }
        // Whichever stop handed the runtime over, every stop waits for it to be dropped.
        let _ = self.dropped.subscribe().wait_for(|dropped| *dropped).await;
        // What is left: a call admitted before the stop began that still holds its copy outside
        // the runtime, between taking it and handing it to the runtime, which now refuses it.
        drop(self.gate.write().await);
    }

    /// Every room this node holds.
    #[must_use]
    pub fn rooms(&self) -> Vec<Room> {
        self.node()
            .map(|node| {
                let view = node.view();
                view.channels
                    .into_iter()
                    .map(|c| {
                        let older_messages_not_loaded = view
                            .open_channels
                            .iter()
                            .find(|detail| detail.channel_id == c.channel_id)
                            .is_some_and(|detail| detail.older_messages_not_loaded);
                        (c, older_messages_not_loaded)
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default()
            .into_iter()
            .map(|(c, older_messages_not_loaded)| Room {
                id: b32_encode(&c.channel_id),
                name: c.name.unwrap_or_default(),
                open: c.open,
                preparing: c.preparing,
                waiting: c
                    .waiting
                    .as_ref()
                    .map(|(what, _)| what.clone())
                    .unwrap_or_default(),
                waiting_since_ms: c.waiting.as_ref().map_or(0, |(_, since)| *since),
                older_messages_not_loaded,
            })
            .collect()
    }

    /// Create a room; returns its id.
    ///
    /// # Errors
    /// If the node refuses.
    pub async fn create_room(
        &self,
        name: String,
        passphrase: Arc<Passphrase>,
    ) -> Result<String, VoxError> {
        let before: Vec<Digest32> = self
            .node()?
            .view()
            .channels
            .iter()
            .map(|c| c.channel_id)
            .collect();
        self.apply(
            "creating the room",
            NodeCommand::CreateChannel {
                name,
                anchors: vox_core::nat::bootstrap::BootstrapSet::new(),
                passphrase: secret(&passphrase),
            },
        )
        .await?;
        self.node()?
            .view()
            .channels
            .iter()
            .find(|c| !before.contains(&c.channel_id))
            .map(|c| b32_encode(&c.channel_id))
            .ok_or_else(|| failed("the room was created but is not listed"))
    }

    /// Open a room this node holds but has closed: one closed on purpose, or one that did not
    /// open again at start.
    ///
    /// # Errors
    /// A wrong passphrase, or no such room.
    pub async fn open_room(
        &self,
        room: String,
        passphrase: Arc<Passphrase>,
    ) -> Result<(), VoxError> {
        let channel_id = digest(&room, "room id")?;
        self.apply(
            "opening the room",
            NodeCommand::OpenChannel {
                channel_id,
                passphrase: secret(&passphrase),
            },
        )
        .await
    }

    /// Close a room on purpose: its key is wiped and it is no longer opened at
    /// [`Self::start`]; opening it again asks for its passphrase (ADR-010 AR-26).
    ///
    /// # Errors
    /// No such open room.
    pub async fn close_room(&self, room: String) -> Result<(), VoxError> {
        let channel_id = digest(&room, "room id")?;
        self.apply("closing the room", NodeCommand::CloseChannel { channel_id })
            .await
    }

    /// Join a room from a `vox://` link; returns its id.
    ///
    /// # Errors
    /// A wrong passphrase, or no member could be reached.
    pub async fn join_room(
        &self,
        link: String,
        passphrase: Arc<Passphrase>,
    ) -> Result<String, VoxError> {
        let before: Vec<Digest32> = self
            .node()?
            .view()
            .channels
            .iter()
            .map(|c| c.channel_id)
            .collect();
        self.apply(
            "joining the room",
            NodeCommand::JoinChannel {
                link,
                passphrase: secret(&passphrase),
            },
        )
        .await?;
        self.node()?
            .view()
            .channels
            .iter()
            .find(|c| !before.contains(&c.channel_id))
            .map(|c| b32_encode(&c.channel_id))
            .ok_or_else(|| failed("joined, but the room is not listed"))
    }

    /// A `vox://` link for a room, for someone else to join with.
    ///
    /// # Errors
    /// If the room is not open.
    pub async fn invite(&self, room: String) -> Result<String, VoxError> {
        let channel_id = digest(&room, "room id")?;
        let node = self.node()?;
        self.on_node(async move {
            let mut events = node.subscribe();
            outcome(
                "making the room link",
                node.apply(NodeCommand::Invite { channel_id }).await,
            )?;
            loop {
                match events.next().await {
                    Some(EventStreamItem::Event(NodeEvent::InviteLink { channel_id: c, url }))
                        if c == channel_id =>
                    {
                        return Ok(url)
                    }
                    Some(_) => {}
                    None => return Err(failed("the node stopped")),
                }
            }
        })
        .await
    }

    /// Post a message to a room.
    ///
    /// # Errors
    /// If the room is not open.
    pub async fn post(&self, room: String, text: String) -> Result<(), VoxError> {
        let channel_id = digest(&room, "room id")?;
        self.apply("posting", NodeCommand::SendText { channel_id, text })
            .await
    }

    /// Post a `say`, an `ask` or an `answer` to a room, as a reply to message `re` (its id)
    /// when that is not empty, addressed `to` members (whole fingerprints, or one Session of one
    /// as `<fingerprint>/<session id>`; none: the room) and `urgent`, by the one set of rules
    /// [`VoxClient::post`] follows: a reply spends a hop of its parent's, joins its parent's
    /// thread and carries that thread's tags, so every member reads it as if a daemon client had
    /// posted it (ADR-057 H-1; ADR-028 K-4; ADR-033 CO-2).
    ///
    /// # Errors
    /// An empty message, a `re` that is not a message id, an addressee that is not a whole
    /// fingerprint or a Session not open in the room, a parent this node cannot read (nothing is
    /// posted), or the room not open.
    pub async fn post_message(
        &self,
        room: String,
        kind: PostType,
        text: String,
        re: String,
        to: Vec<String>,
        urgent: bool,
    ) -> Result<(), VoxError> {
        let channel_id = digest(&room, "room id")?;
        let mut env = reply::draft(kind.kind(), &text, &re)?;
        let sessions = client::address(&mut env, &to, urgent)?;
        let mut saved = reply::Saved {
            history: self.node()?.history_reader(),
            channel_id,
        };
        let node = self.node()?;
        self.on_node(async move {
            if !sessions.is_empty() {
                let mut c =
                    vox_core::node::ipc::in_process(&node).map_err(|e| failed(e.to_string()))?;
                client::sessions_addressable(&mut c, channel_id, &sessions).await?;
            }
            reply::apply(&mut env, &mut saved, "posted").await?;
            let text = env.to_text();
            outcome(
                "posting",
                node.apply(NodeCommand::SendText { channel_id, text }).await,
            )
        })
        .await
    }

    /// Read one bounded display page, newest when `before` is absent. Continue before
    /// the first returned message while `older` is nonzero; no retained history is truncated.
    ///
    /// # Errors
    /// The room/cursor is unavailable or its saved history could not be read.
    pub async fn read_page(
        &self,
        room: String,
        before: Option<String>,
    ) -> Result<MessagePage, VoxError> {
        let channel_id = digest(&room, "room id")?;
        let before = before
            .as_deref()
            .map(|h| digest(h, "message id"))
            .transpose()?;
        let history = self.node()?.history_reader();
        self.on_node(async move {
            let page = history
                .older_page(channel_id, before, 64)
                .await
                .map_err(failed)?;
            Ok(MessagePage {
                messages: page.rows.iter().map(message).collect(),
                older: page.older,
                provisional: page.provisional,
            })
        })
        .await
    }

    /// Deliver newly readable messages without retaining every delivered hash.
    /// Existing readable history is available through [`VoxNode::read_page`].
    pub fn subscribe(&self, listener: Arc<dyn EventListener>) {
        let Ok(node) = self.node() else {
            return;
        };
        let mut events = node.subscribe();
        let history = node.history_reader();
        let mut delivered: std::collections::HashMap<Digest32, vox_core::node::api::HistoryCursor> =
            node.view()
                .open_channels
                .iter()
                .map(|room| {
                    (
                        room.channel_id,
                        vox_core::node::api::HistoryCursor {
                            instance: room.history_instance,
                            arrival: room.last_arrival.unwrap_or(0),
                        },
                    )
                })
                .collect();
        let mut view = node.watch();
        self.rt.spawn(async move {
            let mut retry = tokio::time::interval(std::time::Duration::from_secs(2));
            let mut more = false;
            loop {
                if !more {
                    tokio::select! {
                        item = events.next() => match item {
                            None => return,
                            Some(EventStreamItem::Event(NodeEvent::NewEntry {..} | NodeEvent::SessionEntry {..})) => {},
                            Some(EventStreamItem::Event(other)) => listener.on_notice(other.words()),
                            Some(EventStreamItem::Lagged(n)) => listener.on_notice(format!("missed {n} events; rereading saved arrivals")),
                        },
                        changed = view.changed() => { if changed.is_err() {return;} },
                        _ = retry.tick() => {},
                    }
                } else { tokio::task::yield_now().await; }
                more = false;
                let rooms: Vec<_> = {
                    let current = view.borrow_and_update();
                    delivered.retain(|room,_| current.channels.iter().any(|c|c.channel_id == *room));
                    current.open_channels.iter().map(|r|r.channel_id).collect()
                };
                for room in rooms {
                    let after = delivered.get(&room).copied();
                    match history.arrival_page(room,after,64).await {
                        Ok(page) => {
                            // A page read while the room's fold is behind is provisional
                            // (ADR-037 R3): said once per page that is, before its rows.
                            if page.provisional && !page.rows.is_empty() {
                                listener.on_notice(format!("room {}: still folding its control entries; the messages shown are provisional", b32_encode(&room)));
                            }
                            for row in page.rows {
                                listener.on_message(b32_encode(&room),message(&row));
                                delivered.insert(room,vox_core::node::api::HistoryCursor {instance:page.instance, arrival:row.arrival});
                            }
                            more |= page.next.is_some();
                        }
                        Err(e) => listener.on_notice(format!("could not read messages; will retry: {e}")),
                    }
                }
            }
        });
    }

    /// Trust an identity, node-wide, under `name` (ADR-020 §3): it may read what this
    /// node writes, and open app streams to it. A keyring change: `passphrase`, the identity's,
    /// is checked and opens the keyring window; with none, the change is made only while that
    /// window is open (ADR-028 K-12).
    ///
    /// # Errors
    /// A malformed fingerprint, the passphrase needed or wrong, or the keyring could not be saved.
    pub async fn trust(
        &self,
        fingerprint: String,
        name: String,
        passphrase: Option<Arc<Passphrase>>,
    ) -> Result<(), VoxError> {
        let fingerprint = input_fingerprint(&fingerprint)?;
        self.keyring_change(
            "trusting",
            NodeCommand::Trust {
                fingerprint,
                petname: name,
            },
            passphrase,
        )
        .await
    }

    /// Stop trusting an identity, and change the lock (ADR-017 M17.14). A keyring change, as
    /// [`Self::trust`].
    ///
    /// # Errors
    /// A malformed fingerprint, one that was not trusted, or the passphrase needed or wrong.
    pub async fn untrust(
        &self,
        fingerprint: String,
        passphrase: Option<Arc<Passphrase>>,
    ) -> Result<(), VoxError> {
        let fingerprint = input_fingerprint(&fingerprint)?;
        self.keyring_change(
            "removing from the keyring",
            NodeCommand::Untrust { fingerprint },
            passphrase,
        )
        .await
    }

    /// Listen for app streams speaking `label`, in `room` or (empty) any room.
    ///
    /// # Errors
    /// A label that is not one, or another listener for it.
    pub fn app_listen(&self, room: String, label: String) -> Result<Arc<AppListener>, VoxError> {
        let room = if room.is_empty() {
            None
        } else {
            Some(digest(&room, "room id")?)
        };
        let node = self.node()?;
        let inner = node
            .app()
            .listen(room, &label)
            .map_err(|e| failed(e.to_string()))?;
        Ok(Arc::new(AppListener {
            inner: Arc::new(tokio::sync::Mutex::new(inner)),
            hub: Arc::clone(node.app()),
            rt: self.rt.clone(),
        }))
    }

    /// Open an app stream to `peer` in `room`, speaking the first of `labels` it listens
    /// for, with a datagram flow if `datagrams`.
    ///
    /// # Errors
    /// The peer is not in this node's keyring, refused, or could not be reached.
    pub async fn app_open(
        &self,
        room: String,
        peer: String,
        labels: Vec<String>,
        datagrams: bool,
    ) -> Result<Arc<AppStream>, VoxError> {
        let (room, peer) = (digest(&room, "room id")?, input_fingerprint(&peer)?);
        let hub = Arc::clone(self.node()?.app());
        let stream = self
            .on_node(async move {
                hub.open(room, peer, labels, datagrams)
                    .await
                    .map_err(|e| failed(e.to_string()))
            })
            .await?;
        Ok(Arc::new(AppStream {
            inner: Arc::new(stream),
            rt: self.rt.clone(),
        }))
    }
}

fn message(row: &vox_core::node::api::MessageRow) -> Message {
    Message {
        id: b32_encode(&row.entry_hash),
        author: b32_encode(&row.author),
        created_millis: row.created_millis,
        text: row.text.clone(),
    }
}

/// A listening registration for app streams. Dropping it stops listening.
#[derive(uniffi::Object)]
pub struct AppListener {
    inner: Arc<tokio::sync::Mutex<vox_core::node::app::AppListener>>,
    hub: Arc<vox_core::node::app::AppHub>,
    rt: Handle,
}

#[uniffi::export]
impl AppListener {
    /// The next incoming stream, or `None` once the node has stopped.
    pub async fn next(&self) -> Option<AppIncoming> {
        let inner = Arc::clone(&self.inner);
        self.rt
            .spawn(async move { inner.lock().await.next().await })
            .await
            .ok()
            .flatten()
            .map(|i| AppIncoming {
                id: i.id,
                room: b32_encode(&i.channel_id),
                peer: b32_encode(&i.peer),
                label: i.label,
            })
    }

    /// Accept incoming stream `id`.
    ///
    /// # Errors
    /// If it is no longer waiting.
    pub async fn accept(&self, id: u64) -> Result<Arc<AppStream>, VoxError> {
        let hub = Arc::clone(&self.hub);
        let stream = self
            .rt
            .spawn(async move { hub.accept(id).await.map_err(|e| failed(e.to_string())) })
            .await
            .map_err(|_| failed("the node stopped"))??;
        Ok(Arc::new(AppStream {
            inner: Arc::new(stream),
            rt: self.rt.clone(),
        }))
    }
}

/// A live app stream to another member's app, with its datagram flow if one was asked
/// for. Ends when dropped, or when trust is withdrawn on either side.
#[derive(uniffi::Object)]
pub struct AppStream {
    inner: Arc<vox_core::node::app::AppStream>,
    rt: Handle,
}

#[uniffi::export]
impl AppStream {
    /// The label both sides speak.
    #[must_use]
    pub fn label(&self) -> String {
        self.inner.info().label.clone()
    }

    /// The other side's fingerprint, base32.
    #[must_use]
    pub fn peer(&self) -> String {
        b32_encode(&self.inner.info().peer)
    }

    /// Up to `max` bytes, or `None` at the peer's end of stream.
    ///
    /// # Errors
    /// The stream failed, or trust was withdrawn.
    pub async fn read(&self, max: u32) -> Result<Option<Vec<u8>>, VoxError> {
        let inner = Arc::clone(&self.inner);
        self.rt
            .spawn(async move {
                let mut buf = vec![0u8; max.max(1) as usize];
                match inner.read(&mut buf).await {
                    Ok(Some(n)) => {
                        buf.truncate(n);
                        Ok(Some(buf))
                    }
                    Ok(None) => Ok(None),
                    Err(e) => Err(failed(e.to_string())),
                }
            })
            .await
            .map_err(|_| failed("the node stopped"))?
    }

    /// Write all of `data`.
    ///
    /// # Errors
    /// The stream failed, or trust was withdrawn.
    pub async fn write(&self, data: Vec<u8>) -> Result<(), VoxError> {
        let inner = Arc::clone(&self.inner);
        self.rt
            .spawn(async move {
                inner
                    .write_all(&data)
                    .await
                    .map_err(|e| failed(e.to_string()))
            })
            .await
            .map_err(|_| failed("the node stopped"))?
    }

    /// End this side's half of the stream.
    pub async fn finish(&self) {
        let inner = Arc::clone(&self.inner);
        let _ = self.rt.spawn(async move { inner.finish().await }).await;
    }

    /// Send one datagram on the flow. Like UDP, delivery is not confirmed.
    ///
    /// # Errors
    /// No flow was asked for, it ended, or trust was withdrawn.
    pub fn send_datagram(&self, data: Vec<u8>) -> Result<(), VoxError> {
        self.inner
            .send_datagram(&data)
            .map_err(|e| failed(e.to_string()))
    }

    /// The next datagram, or `None` once the flow has ended.
    pub async fn recv_datagram(&self) -> Option<Vec<u8>> {
        let inner = Arc::clone(&self.inner);
        self.rt
            .spawn(async move { inner.recv_datagram().await })
            .await
            .ok()
            .flatten()
    }
}

/// Whether `text` reads as a computer pairing code, by the parser that previewing a pasted code
/// reads it with: what a scanned QR code is checked with before Add Computer reviews it (ADR-057
/// IO-23, H-37).
#[uniffi::export]
#[must_use]
pub fn is_computer_pairing_code(text: String) -> bool {
    vox_core::node::computer::is_pairing_code(text.trim())
}

/// Parsed supported copied identity; its name is only a user-editable hint.
#[derive(Debug, Clone, uniffi::Record)]
pub struct CopiedIdentity {
    /// The whole bare fingerprint.
    pub fingerprint: String,
    /// An editable user-supplied hint; never authenticated metadata.
    pub name: Option<String>,
}
/// Read a copied name-plus-fingerprint or bare fingerprint.
#[uniffi::export]
pub fn parse_copied_identity(text: String) -> Result<CopiedIdentity, VoxError> {
    let (fp, name) =
        vox_core::node::link::copied_identity(&text).map_err(|e| failed(e.to_string()))?;
    Ok(CopiedIdentity {
        fingerprint: b32_encode(&fp),
        name,
    })
}

/// Whether `text` reads as a room link, by the parser `join_room` reads it with: what a scanned QR
/// code is checked with before it fills the join screen's link field (ADR-057 IO-23, H-33).
#[uniffi::export]
#[must_use]
pub fn is_room_link(text: String) -> bool {
    vox_core::node::link::InviteLink::parse(text.trim()).is_ok()
}
