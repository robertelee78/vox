//! **The reply rules, once** (ADR-020 §9, ADR-033 TH-1, TH-3, TH-5; ADR-057 H-1): a reply spends
//! a hop of its parent's budget, belongs to its parent's thread, and carries the thread's
//! starting tags; a reply to a message this node cannot read is refused. The daemon client
//! ([`crate::VoxClient`]) and the embedded node ([`crate::VoxNode`]) both post through
//! [`apply`]; each gives only how it reads one entry of the room.

use std::collections::HashMap;
use std::future::Future;

use vox_agentcomms::envelope::{self, Envelope};
use vox_core::hash::Digest32;
use vox_core::node::link::b32_decode;

use crate::{digest, failed, VoxError};

/// What an embedded node posts (ADR-020 §4): a person's message, or a question or its answer.
/// A reply is any of them with the message it replies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum PostType {
    /// Plain words, `say`: what a person typing into the room produces.
    Say,
    /// A question for the room or for whom it addresses, `ask`.
    Ask,
    /// The answer to an `ask`, `answer`, posted as a reply to it.
    Answer,
}

impl PostType {
    /// The envelope's `type`.
    pub(crate) fn kind(self) -> &'static str {
        match self {
            Self::Say => envelope::SAY,
            Self::Ask => envelope::work::ASK,
            Self::Answer => envelope::work::ANSWER,
        }
    }
}

/// A message of `kind` saying `text`, replying to message `re` (its id) when that is not empty:
/// what both posting paths start from, before [`apply`].
///
/// # Errors
/// An empty message, or a `re` that is not a message id.
pub(crate) fn draft(kind: &str, text: &str, re: &str) -> Result<Envelope, VoxError> {
    if text.trim().is_empty() {
        return Err(failed("refusing to post an empty message"));
    }
    if !re.is_empty() {
        digest(re, "message id")?;
    }
    let mut env = Envelope::new(kind, text);
    env.re = (!re.is_empty()).then(|| re.trim().to_owned());
    Ok(env)
}

/// How a posting path reads one entry of the room a reply is posted to.
pub(crate) trait Entries: Send {
    /// Entry `hash`'s text when this node can read it; `None` when it holds the entry only owed
    /// or not at all.
    fn readable(
        &mut self,
        hash: Digest32,
    ) -> impl Future<Output = Result<Option<String>, VoxError>> + Send;
}

/// An embedded node's room, as [`apply`] reads a reply's parents: from its saved history.
pub(crate) struct Saved {
    pub(crate) history: vox_core::node::actor::HistoryReader,
    pub(crate) channel_id: Digest32,
}

impl Entries for Saved {
    async fn readable(&mut self, hash: Digest32) -> Result<Option<String>, VoxError> {
        let rows = self
            .history
            .exact(self.channel_id, vec![hash])
            .await
            .map_err(failed)?;
        Ok(rows
            .into_iter()
            .find(|r| r.entry_hash == hash && !r.owed)
            .map(|r| r.text))
    }
}

/// Give `env`, when it replies (`re`), its hop budget, its thread and that thread's tags, reading
/// each entry through `entries`. A parent this node cannot read is refused, and `nothing` says
/// what was not done ("posted", "shared").
///
/// # Errors
/// The parent cannot be read, the tags together exceed the limit, or reading an entry failed.
pub(crate) async fn apply(
    env: &mut Envelope,
    entries: &mut impl Entries,
    nothing: &str,
) -> Result<(), VoxError> {
    let Some(re) = env.re.clone() else {
        return Ok(());
    };
    // The texts up the `re` chain, by entry hash, at most `DEFAULT_HOPS` + 1 of them.
    let mut chain = HashMap::new();
    let mut next = b32_decode(re.trim(), "re").ok();
    while let Some(hash) = next.take() {
        if chain.len() > envelope::DEFAULT_HOPS as usize {
            break;
        }
        let Some(text) = entries.readable(hash).await? else {
            break;
        };
        next = Envelope::parse(&text)
            .ok()
            .and_then(|e| e.re)
            .and_then(|r| b32_decode(r.trim(), "re").ok())
            .filter(|h| !chain.contains_key(h));
        chain.insert(hash, text);
    }
    // Scoped: the closure is not held across the await below.
    let thread = {
        let parent = |h: &str| {
            let hash = b32_decode(h.trim(), "re").ok()?;
            chain.get(&hash).cloned()
        };
        env.hops = envelope::reply_hops_by(&re, parent);
        envelope::reply_thread_by(&re, parent)
    };
    env.thread = Some(thread.ok_or_else(|| {
        failed(format!(
            "cannot reply to {re}: this node cannot read that message; nothing was {nothing}"
        ))
    })?);
    if let Some(root) = env.thread.as_deref().and_then(|h| digest(h, "thread").ok()) {
        if let Some(starting) = entries.readable(root).await? {
            env.tags = envelope::inherit_thread_tags(&env.tags, &starting).map_err(failed)?;
        }
    }
    Ok(())
}
