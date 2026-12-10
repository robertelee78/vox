//! **The asks waiting on this node** (ADR-057 H-8, IO-1; ADR-028 W-2): a room's `ask` messages
//! addressed to this node that it has not answered, so the phone's room list marks the room until
//! the person answers. Read from the room's structured index (the sealed `ask` and `answer`
//! types), every page of it: an ask is waiting however many messages came after it.

use std::collections::HashSet;

use vox_agentcomms::envelope::{addressee, work};
use vox_core::node::link::b32_encode;

use crate::client::{rendered, shown_names, RoomMessage};
use crate::{digest, failed, VoxError, VoxNode};

#[uniffi::export]
impl VoxNode {
    /// The asks in `room` addressed to this node (its fingerprint, or one of its Sessions) that
    /// this node has not answered with an `answer` in reply to them, in arrival order, each
    /// rendered as [`Self::read_room`] renders a message. Empty while the identity is locked.
    ///
    /// # Errors
    /// A malformed id, or a room this node cannot read (one refreshing its saved history too).
    pub async fn asks_for_you(&self, room: String) -> Result<Vec<RoomMessage>, VoxError> {
        let channel_id = digest(&room, "room id")?;
        let view = self.node.view();
        let Some(me) = view.identity.map(|i| b32_encode(&i.fingerprint)) else {
            return Ok(Vec::new());
        };
        let names = shown_names(&view.trusted);
        let history = self.node.history_reader();
        self.on_node(async move {
            let mut asks = Vec::new();
            let mut answered = HashSet::new();
            let mut after = None;
            loop {
                let page = history
                    .typed_page(
                        channel_id,
                        vec![work::ASK.to_owned(), work::ANSWER.to_owned()],
                        after,
                        vox_core::node::ipc::PAGE_ENTRIES,
                    )
                    .await
                    .map_err(failed)?;
                for row in &page.rows {
                    let message = rendered(row, &names, Some(&me));
                    if message.kind == work::ANSWER {
                        if message.author == me {
                            answered.insert(message.re);
                        }
                    } else if message.to.iter().any(|t| addressee(t).0 == me) {
                        asks.push(message);
                    }
                }
                let Some(next) = page.next else { break };
                after = Some(next);
            }
            asks.retain(|ask| !answered.contains(&ask.id));
            Ok(asks)
        })
        .await
    }
}
