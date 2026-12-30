//! **A room on the phone, as the Mac app shows one** (ADR-057 H-7, IO-18): the embedded node's
//! messages rendered by the one rule the daemon client renders them by ([`rendered`]: their
//! kind, text, addressing and reply, their authors by the keyring's aliases, K-3, K-4), and the
//! trust offers the phone answers before the members it trusts read what it writes (ADR-028
//! K-15 – K-18). Reads of the node's own view and history; the record shapes are
//! [`VoxClient`](crate::VoxClient)'s.

use std::collections::HashMap;

use vox_core::node::api::{NodeCommand, HISTORY_REFRESHING};
use vox_core::node::link::b32_encode;

use crate::client::{
    fenced_thread_window, footers_of, offer_info, rendered, room_read_fence, roster_of, shown_name,
    shown_names, thread_root_row, FfiHistoryDemandStatus, Member, MessageFooters, OfferInfo,
    RoomMessage,
};
use crate::{digest, failed, input_fingerprint, VoxError, VoxNode};

/// One bounded page of a room ([`vox_core::node::ipc::PAGE_ENTRIES`] rows at most), as
/// [`VoxNode::read_page`] pages it, its messages rendered.
#[derive(Debug, Clone, uniffi::Record)]
pub struct RoomPage {
    /// Messages in the room's display order, oldest first within this page.
    pub messages: Vec<RoomMessage>,
    /// Number of earlier visible rows. Continue before the first message's id.
    pub older: u64,
    /// The room's governance fold was behind when this page was read (ADR-037 R3): shown as
    /// provisional, never as final.
    pub provisional: bool,
    /// The room is refreshing its saved history (just joined, or its retention changed) and
    /// answered nothing: read again in a moment. A wait, never a failure (ADR-057 H-7).
    pub refreshing: bool,
    /// The saved room instance the page was read from, 16 bytes: what an exact-message footer
    /// read ([`VoxNode::message_footers`]) is asked against.
    pub instance: Vec<u8>,
}

/// One bounded window of a thread ([`VoxNode::thread_page`]), its replies rendered.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ThreadWindow {
    /// The replies, in the thread's order.
    pub messages: Vec<RoomMessage>,
    /// Pass as `before` for the replies before these; none at the thread's first.
    pub before: Option<String>,
    /// Pass as `after` for the replies after these; none at the thread's newest.
    pub after: Option<String>,
    /// The saved room instance the window was read from, as [`RoomPage::instance`].
    pub instance: Vec<u8>,
}

/// This node's keyring names as every reader is shown them: each alias made safe to show, as the
/// daemon client makes it ([`shown_name`]), then told apart ([`shown_names`]); and this node.
fn names_and_me(
    view: &vox_core::node::api::NodeView,
) -> (HashMap<vox_core::hash::Digest32, String>, Option<String>) {
    let entries: Vec<_> = view
        .trusted
        .iter()
        .map(|(fp, name)| (*fp, shown_name(name)))
        .collect();
    (
        shown_names(&entries),
        view.identity.as_ref().map(|i| b32_encode(&i.fingerprint)),
    )
}

#[uniffi::export]
impl VoxNode {
    /// Request or inspect one bounded history operation for the exact saved room.
    /// `request` carries the saved request, or the exact saved selector for a Session gap action.
    /// Private recovery requires `peer`; optional `author` and `before` must be supplied together.
    #[allow(clippy::too_many_arguments)] // Existing history action with its explicit private selectors.
    pub async fn room_history_demand(
        &self,
        room: String,
        instance: Vec<u8>,
        action: String,
        before: Option<String>,
        peer: Option<String>,
        author: Option<String>,
        request: Option<Vec<u8>>,
    ) -> Result<FfiHistoryDemandStatus, VoxError> {
        use vox_core::node::api::{
            HistoryDemandAction as Action, HistoryDemandPhase as Phase, PrivateHistorySelection,
        };
        use vox_core::node::ipc::{Frame, Request};
        let channel_id = digest(&room, "room id")?;
        let instance: [u8; 16] = instance
            .try_into()
            .map_err(|_| failed("The saved room identity must contain exactly 16 bytes."))?;
        let request: Option<[u8; 16]> = request
            .map(|value| {
                value
                    .try_into()
                    .map_err(|_| failed("The history request must contain exactly 16 bytes."))
            })
            .transpose()?;
        if action != "private-recover" && (peer.is_some() || author.is_some()) {
            return Err(failed("Private history selectors require private-recover."));
        }
        let action = match action.as_str() {
            "private-recover" if request.is_none() => {
                Action::PrivateRecover {
                    peer: input_fingerprint(peer.as_deref().ok_or_else(|| {
                        failed("Private recovery requires its donor fingerprint.")
                    })?)?,
                    selection: match (author.as_deref(), before.as_deref()) {
                        (Some(author), Some(entry)) => Some(PrivateHistorySelection::Before {
                            author: input_fingerprint(author)?,
                            entry: digest(entry, "entry")?,
                        }),
                        (None, None) => None,
                        _ => {
                            return Err(failed(
                                "Private recovery requires author and before together.",
                            ))
                        }
                    },
                }
            }
            "newest" if request.is_none() && before.is_none() => Action::Newest,
            "older" if request.is_none() => Action::Older {
                before: digest(
                    before
                        .as_deref()
                        .ok_or_else(|| failed("Older history requires its displayed entry."))?,
                    "entry",
                )?,
            },
            "status" if request.is_none() && before.is_none() => Action::Status,
            "resume" if before.is_none() => Action::Resume {
                request: request.ok_or_else(|| failed("Resume requires the saved request."))?,
            },
            "cancel" if before.is_none() => Action::Cancel {
                request: request.ok_or_else(|| failed("Cancel requires the saved request."))?,
            },
            "recover-session-gap" if before.is_none() => Action::RecoverSessionGap {
                selector: request
                    .ok_or_else(|| failed("Recovery requires the saved gap selector."))?,
            },
            "acknowledge-session-gap" if before.is_none() => Action::AcknowledgeSessionGap {
                selector: request
                    .ok_or_else(|| failed("Acknowledgement requires the saved gap selector."))?,
            },
            _ => return Err(failed("The history action or its arguments are invalid.")),
        };
        let node = self.node()?;
        self.on_node(async move {
            let mut c =
                vox_core::node::ipc::in_process(&node).map_err(|e| failed(e.to_string()))?;
            match crate::client::ask(
                &mut c,
                &Request::HistoryDemand {
                    channel_id,
                    instance,
                    action,
                },
            )
            .await?
            {
                Frame::HistoryDemand { status }
                    if status.room == channel_id && status.instance == instance =>
                {
                    let phase = match status.phase {
                        Phase::Idle => "idle",
                        Phase::Cached => "cached",
                        Phase::Preparing => "preparing",
                        Phase::Pending => "pending",
                        Phase::More => "more",
                        Phase::Paused => "paused",
                        Phase::Unavailable => "unavailable",
                        Phase::Complete => "complete",
                        Phase::Cancelled => "cancelled",
                        Phase::Busy => "busy",
                    };
                    Ok(FfiHistoryDemandStatus {
                        room: b32_encode(&channel_id),
                        instance: instance.to_vec(),
                        request: status.request.map(|id| id.to_vec()),
                        phase: phase.into(),
                        detail: status.detail,
                        remaining: status.remaining as u64,
                        offset: status.offset,
                    })
                }
                other => Err(crate::client::unexpected(&other)),
            }
        })
        .await
    }

    /// Recover eligible history for the exact saved gap without acknowledging older coverage.
    pub async fn recover_session_gap(
        &self,
        room: String,
        instance: Vec<u8>,
        selector: String,
    ) -> Result<FfiHistoryDemandStatus, VoxError> {
        let selector =
            vox_core::node::api::parse_session_gap_selector(&selector).ok_or_else(|| {
                failed("The Session gap selector must be exactly 32 lowercase hex digits.")
            })?;
        self.room_history_demand(
            room,
            instance,
            "recover-session-gap".into(),
            None,
            None,
            None,
            Some(selector.to_vec()),
        )
        .await
    }

    /// End only the old gap's recovery obligation, not records, receipts or key obligations.
    pub async fn acknowledge_session_gap(
        &self,
        room: String,
        instance: Vec<u8>,
        selector: String,
    ) -> Result<FfiHistoryDemandStatus, VoxError> {
        let selector =
            vox_core::node::api::parse_session_gap_selector(&selector).ok_or_else(|| {
                failed("The Session gap selector must be exactly 32 lowercase hex digits.")
            })?;
        self.room_history_demand(
            room,
            instance,
            "acknowledge-session-gap".into(),
            None,
            None,
            None,
            Some(selector.to_vec()),
        )
        .await
    }

    /// Read one page of `room`, newest when `before` is absent, as [`Self::read_page`] reads it,
    /// each message rendered as the daemon client renders it, its author named by this node's
    /// keyring.
    ///
    /// # Errors
    /// A malformed id, or a room or cursor this node cannot read.
    pub async fn read_room(
        &self,
        room: String,
        before: Option<String>,
    ) -> Result<RoomPage, VoxError> {
        let channel_id = digest(&room, "room id")?;
        let before = before
            .as_deref()
            .map(|h| digest(h, "message id"))
            .transpose()?;
        let node = self.node()?;
        let (names, me) = names_and_me(&node.view());
        let history = node.history_reader();
        self.on_node(async move {
            // The page and the saved room instance it is of are read together: the instance
            // before and after the read the same, or the read is made again (a room removed and
            // joined again between them).
            let mut c =
                vox_core::node::ipc::in_process(&node).map_err(|e| failed(e.to_string()))?;
            let (read, instance) = loop {
                // A room refreshing its saved history may not say its instance yet: waited on as
                // the read itself is (`refreshing`).
                let (held, _) = match room_read_fence(&mut c, channel_id).await {
                    Err(e) if e.to_string().contains(HISTORY_REFRESHING) => {
                        return Ok(RoomPage {
                            messages: Vec::new(),
                            older: 0,
                            provisional: false,
                            refreshing: true,
                            instance: Vec::new(),
                        })
                    }
                    held => held?,
                };
                // The largest page a read is given (`read_page` asks 64, the same bound).
                let read = history
                    .older_page(channel_id, before, vox_core::node::ipc::PAGE_ENTRIES)
                    .await;
                if room_read_fence(&mut c, channel_id).await?.0 == held {
                    break (read, held.to_vec());
                }
            };
            match read {
                Ok(page) => Ok(RoomPage {
                    messages: page
                        .rows
                        .iter()
                        .map(|r| rendered(r, &names, me.as_deref()))
                        .collect(),
                    older: page.older,
                    provisional: page.provisional,
                    refreshing: false,
                    instance,
                }),
                Err(e) if e.contains(HISTORY_REFRESHING) => Ok(RoomPage {
                    messages: Vec::new(),
                    older: 0,
                    provisional: false,
                    refreshing: true,
                    instance,
                }),
                Err(e) => Err(failed(e)),
            }
        })
        .await
    }

    /// The members offered to this node's keyring (ADR-028 K-15 – K-18), in fingerprint order,
    /// each with the name its node presents; empty while the identity is locked.
    #[must_use]
    pub fn offers(&self) -> Vec<OfferInfo> {
        let Ok(node) = self.node() else {
            return Vec::new();
        };
        let view = node.view();
        let presented: HashMap<_, _> = view.presented.into_iter().collect();
        view.offers
            .into_iter()
            .map(|o| offer_info(o, &presented))
            .collect()
    }

    /// Dismiss `fingerprint`'s offer, on this node alone and silently (K-18).
    ///
    /// # Errors
    /// A malformed fingerprint, or the node's refusal.
    pub async fn dismiss_offer(&self, fingerprint: String) -> Result<(), VoxError> {
        let member = input_fingerprint(&fingerprint)?;
        self.apply("dismissing the offer", NodeCommand::DismissOffer { member })
            .await
    }

    /// The members of `room`, with this node's names for them, as `vox room roster` gives them:
    /// whom the composer can address (ADR-028 K-4).
    ///
    /// # Errors
    /// A malformed room id, or the node's refusal.
    pub async fn roster(&self, room: String) -> Result<Vec<Member>, VoxError> {
        let channel_id = digest(&room, "room id")?;
        let node = self.node()?;
        self.on_node(async move {
            let mut c =
                vox_core::node::ipc::in_process(&node).map_err(|e| failed(e.to_string()))?;
            roster_of(&mut c, channel_id).await
        })
        .await
    }

    /// One bounded window of the thread starting at `root` (its first replies when neither
    /// cursor is given), as the daemon client pages it: what a thread screen reads, never the
    /// room's history between the thread and the newest (ADR-033 TH-2). A continuation gives
    /// `instance`, the saved room its cursor came from ([`ThreadWindow::instance`]): a room
    /// replaced since is refused, as the daemon client refuses it.
    ///
    /// # Errors
    /// A malformed id or cursor, or the node's refusal.
    pub async fn thread_page(
        &self,
        room: String,
        root: String,
        instance: Option<Vec<u8>>,
        before: Option<String>,
        after: Option<String>,
    ) -> Result<ThreadWindow, VoxError> {
        let channel_id = digest(&room, "room id")?;
        let root = digest(&root, "thread root")?;
        let before = before
            .as_deref()
            .map(|id| digest(id, "thread reply"))
            .transpose()?;
        let after = after
            .as_deref()
            .map(|id| digest(id, "thread reply"))
            .transpose()?;
        let expected: Option<[u8; 16]> = instance
            .map(|bytes| {
                bytes
                    .try_into()
                    .map_err(|_| failed("invalid saved room instance"))
            })
            .transpose()?;
        let node = self.node()?;
        let (names, me) = names_and_me(&node.view());
        self.on_node(async move {
            let mut c =
                vox_core::node::ipc::in_process(&node).map_err(|e| failed(e.to_string()))?;
            let (instance, rows, before, after) =
                fenced_thread_window(&mut c, channel_id, root, expected, before, after).await?;
            Ok(ThreadWindow {
                messages: rows
                    .iter()
                    .map(|r| rendered(r, &names, me.as_deref()))
                    .collect(),
                before: before.as_ref().map(b32_encode),
                after: after.as_ref().map(b32_encode),
                instance: instance.to_vec(),
            })
        })
        .await
    }

    /// The thread's starting message `root`, found by its id alone; none when it is missing,
    /// expired or not readable.
    ///
    /// # Errors
    /// A malformed id, or the node's refusal.
    pub async fn thread_root(
        &self,
        room: String,
        root: String,
    ) -> Result<Option<RoomMessage>, VoxError> {
        let channel_id = digest(&room, "room id")?;
        let root = digest(&root, "thread root")?;
        let node = self.node()?;
        let (names, me) = names_and_me(&node.view());
        self.on_node(async move {
            let mut c =
                vox_core::node::ipc::in_process(&node).map_err(|e| failed(e.to_string()))?;
            Ok(thread_root_row(&mut c, channel_id, root)
                .await?
                .map(|r| rendered(&r, &names, me.as_deref())))
        })
        .await
    }

    /// The exact footers of this node's own displayed messages `ids` (at most 128) in `room`'s
    /// saved `instance` ([`RoomPage::instance`]): who read each, else where it is (ADR-028 R-6),
    /// as the daemon client reads them for the messages a timeline shows.
    ///
    /// # Errors
    /// More than 128 ids, a malformed id or instance, or the node's refusal.
    pub async fn message_footers(
        &self,
        room: String,
        instance: Vec<u8>,
        ids: Vec<String>,
    ) -> Result<MessageFooters, VoxError> {
        if ids.len() > 128 {
            return Err(failed(
                "A footer selection may contain at most 128 messages.",
            ));
        }
        let channel_id = digest(&room, "room id")?;
        let instance: [u8; 16] = instance
            .try_into()
            .map_err(|_| failed("The saved room identity must contain exactly 16 bytes."))?;
        let entries = ids
            .iter()
            .map(|id| {
                Ok(vox_core::node::api::FooterSelection {
                    entry: digest(id, "message id")?,
                    read_after: None,
                    pulled_after: None,
                })
            })
            .collect::<Result<Vec<_>, VoxError>>()?;
        let node = self.node()?;
        self.on_node(async move {
            let mut c =
                vox_core::node::ipc::in_process(&node).map_err(|e| failed(e.to_string()))?;
            footers_of(&mut c, channel_id, instance, entries, 8).await
        })
        .await
    }
}
