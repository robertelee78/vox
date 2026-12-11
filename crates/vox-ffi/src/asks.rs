//! **The asks waiting on this node, and its answers** (ADR-057 H-8, IO-1; ADR-028 W-2): a room's
//! `ask` messages addressed to this node that it has not answered, so the phone's room list marks
//! the room until the person answers; and the answer this node last posted to an ask, so the
//! screen it was sent from shows it. Read from the room's structured index (the sealed `ask` and
//! `answer` types), every page of it: an ask is waiting however many messages came after it.

use std::collections::{HashMap, HashSet};

use vox_agentcomms::envelope::{addressee, work};
use vox_core::hash::Digest32;
use vox_core::node::actor::HistoryReader;
use vox_core::node::link::b32_encode;

use crate::client::{rendered, shown_names, RoomMessage};
use crate::{digest, failed, VoxError, VoxNode};

/// Every message of `types` in `room`, in arrival order, rendered for the reader `me`.
async fn structured(
    history: &HistoryReader,
    channel_id: Digest32,
    types: &[&str],
    names: &HashMap<Digest32, String>,
    me: &str,
) -> Result<Vec<RoomMessage>, VoxError> {
    let mut out = Vec::new();
    let mut after = None;
    loop {
        let page = history
            .typed_page(
                channel_id,
                types.iter().map(|t| (*t).to_owned()).collect(),
                after,
                vox_core::node::ipc::PAGE_ENTRIES,
            )
            .await
            .map_err(failed)?;
        out.extend(page.rows.iter().map(|row| rendered(row, names, Some(me))));
        let Some(next) = page.next else { break };
        after = Some(next);
    }
    Ok(out)
}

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
        let node = self.node()?;
        let view = node.view();
        let Some(me) = view.identity.map(|i| b32_encode(&i.fingerprint)) else {
            return Ok(Vec::new());
        };
        let names = shown_names(&view.trusted);
        self.on_node(async move {
            let history = node.history_reader();
            let rows = structured(
                &history,
                channel_id,
                &[work::ASK, work::ANSWER],
                &names,
                &me,
            )
            .await?;
            let answered: HashSet<&str> = rows
                .iter()
                .filter(|m| m.kind == work::ANSWER && m.author == me)
                .map(|m| m.re.as_str())
                .collect();
            Ok(rows
                .iter()
                .filter(|m| {
                    m.kind == work::ASK
                        && m.to.iter().any(|t| addressee(t).0 == me)
                        && !answered.contains(m.id.as_str())
                })
                .cloned()
                .collect())
        })
        .await
    }

    /// The `answer` to the ask `ask` (its id) in `room` that this node posted last, by arrival:
    /// after this node posts one, that one. None when it has posted none, or its identity is
    /// locked.
    ///
    /// # Errors
    /// A malformed id, or a room this node cannot read (one refreshing its saved history too).
    pub async fn your_answer(
        &self,
        room: String,
        ask: String,
    ) -> Result<Option<RoomMessage>, VoxError> {
        let channel_id = digest(&room, "room id")?;
        let node = self.node()?;
        let view = node.view();
        let Some(me) = view.identity.map(|i| b32_encode(&i.fingerprint)) else {
            return Ok(None);
        };
        let names = shown_names(&view.trusted);
        self.on_node(async move {
            let history = node.history_reader();
            let answers = structured(&history, channel_id, &[work::ANSWER], &names, &me).await?;
            Ok(answers
                .into_iter()
                .rev()
                .find(|m| m.author == me && m.re == ask))
        })
        .await
    }
}
