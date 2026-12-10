//! **A room on the phone, as the Mac app shows one** (ADR-057 H-7, IO-18): the embedded node's
//! messages rendered by the one rule the daemon client renders them by ([`rendered`]: their
//! kind, text, addressing and reply, their authors by the keyring's aliases, K-3, K-4), and the
//! trust offers the phone answers before the members it trusts read what it writes (ADR-028
//! K-15 – K-18). Reads of the node's own view and history; the record shapes are
//! [`VoxClient`](crate::VoxClient)'s.

use std::collections::HashMap;

use vox_core::node::api::{NodeCommand, HISTORY_REFRESHING};
use vox_core::node::link::b32_encode;

use crate::client::{offer_info, rendered, roster_of, shown_names, Member, OfferInfo, RoomMessage};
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
}

#[uniffi::export]
impl VoxNode {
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
        let view = self.node.view();
        let names = shown_names(&view.trusted);
        let me = view.identity.map(|i| b32_encode(&i.fingerprint));
        let history = self.node.history_reader();
        self.on_node(async move {
            // The largest page a read is given (`read_page` asks 64, the same bound).
            match history
                .older_page(channel_id, before, vox_core::node::ipc::PAGE_ENTRIES)
                .await
            {
                Ok(page) => Ok(RoomPage {
                    messages: page
                        .rows
                        .iter()
                        .map(|r| rendered(r, &names, me.as_deref()))
                        .collect(),
                    older: page.older,
                    provisional: page.provisional,
                    refreshing: false,
                }),
                Err(e) if e.contains(HISTORY_REFRESHING) => Ok(RoomPage {
                    messages: Vec::new(),
                    older: 0,
                    provisional: false,
                    refreshing: true,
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
        let view = self.node.view();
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
        let node = self.node.clone();
        self.on_node(async move {
            let mut c =
                vox_core::node::ipc::in_process(&node).map_err(|e| failed(e.to_string()))?;
            roster_of(&mut c, channel_id).await
        })
        .await
    }
}
