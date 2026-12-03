//! Exact arrival-bounded retention rectangles in the existing sealed page tree.
//!
//! Each radix prefix stores the maximum floor of bounds with that prefix. Insertion
//! touches at most 65 aggregates; a suffix query decomposes `[arrival, MAX]` into at
//! most 65 disjoint prefixes. Neither operation materializes the lifetime frontier.

use super::*;
use crate::node::retention::{Fence, FenceRead};

fn prefix(depth: u8, bound: u64) -> Key {
    let mut key = [0; 64];
    key[0] = depth;
    let bits = if depth == 0 {
        0
    } else {
        bound & (u64::MAX << (64 - u32::from(depth)))
    };
    key[1..9].copy_from_slice(&bits.to_be_bytes());
    key
}

fn aggregate(
    source: &Source<'_>,
    sek: &Sek,
    room: &Digest32,
    root: u64,
    key: &Key,
) -> Result<Option<u64>> {
    source
        .find_value(sek, room, root, key)?
        .map(|value| match value {
            Value::Number(floor) => Ok(floor),
            _ => Err(invalid("retention frontier value kind")),
        })
        .transpose()
}

fn floor(
    source: &Source<'_>,
    sek: &Sek,
    room: &Digest32,
    root: u64,
    arrival: u64,
) -> Result<Option<u64>> {
    if root == 0 {
        return Ok(None);
    }
    if arrival == 0 {
        return aggregate(source, sek, room, root, &prefix(0, 0));
    }
    let mut found = aggregate(source, sek, room, root, &prefix(64, arrival))?;
    for depth in 1..=64 {
        let bit = 1u64 << (64 - u32::from(depth));
        if arrival & bit == 0 {
            found = found.max(aggregate(
                source,
                sek,
                room,
                root,
                &prefix(depth, arrival | bit),
            )?);
        }
    }
    Ok(found)
}

/// Borrows the exact source already selected by an index operation, including its cache.
pub(super) struct Reader<'a, 's> {
    source: &'a Source<'s>,
    sek: &'a Sek,
    room: &'a Digest32,
}
impl<'a, 's> Reader<'a, 's> {
    pub(super) fn new(source: &'a Source<'s>, sek: &'a Sek, room: &'a Digest32) -> Self {
        Self { source, sek, room }
    }
}
impl FenceRead for Reader<'_, '_> {
    fn fence_floor(&self, root: u64, arrival: u64) -> Result<Option<u64>> {
        floor(self.source, self.sek, self.room, root, arrival)
    }
}

struct TransactionReader<'a, 's> {
    transaction: Transaction<'a, 's>,
    sek: &'a Sek,
    room: &'a Digest32,
}
impl FenceRead for TransactionReader<'_, '_> {
    fn fence_floor(&self, root: u64, arrival: u64) -> Result<Option<u64>> {
        floor(
            &self.transaction.source(),
            self.sek,
            self.room,
            root,
            arrival,
        )
    }
}

/// Uses only the supplied snapshot, never a newly acquired store generation.
pub(crate) fn fence_snapshot<'a>(
    snapshot: &'a Snapshot,
    sek: &'a Sek,
    room: &'a Digest32,
) -> impl FenceRead + 'a {
    let transaction: Transaction<'a, 'a> = Transaction::Snapshot(snapshot);
    TransactionReader {
        transaction,
        sek,
        room,
    }
}

/// Reads the supplied native batch, including its own uncommitted index changes.
pub(crate) fn fence_batch<'a, 's: 'a>(
    batch: &'a Batch<'s>,
    sek: &'a Sek,
    room: &'a Digest32,
) -> impl FenceRead + 'a {
    let transaction: Transaction<'a, 'a> = Transaction::Batch(batch);
    TransactionReader {
        transaction,
        sek,
        room,
    }
}

impl FenceRead for Read<'_> {
    fn fence_floor(&self, root: u64, arrival: u64) -> Result<Option<u64>> {
        floor(&self.source(), self.sek, self.channel, root, arrival)
    }
}
impl FenceRead for View<'_, '_> {
    fn fence_floor(&self, root: u64, arrival: u64) -> Result<Option<u64>> {
        floor(
            &self.transaction.source(),
            self.sek,
            self.channel,
            root,
            arrival,
        )
    }
}
impl FenceRead for RenderView<'_> {
    fn fence_floor(&self, root: u64, arrival: u64) -> Result<Option<u64>> {
        self.order.read.fence_floor(root, arrival)
    }
}
impl FenceRead for Write<'_, '_> {
    fn fence_floor(&self, root: u64, arrival: u64) -> Result<Option<u64>> {
        // Session trees also reuse Write, but fences always live in EntryIndex.
        floor(
            &Source::Batch(self.batch),
            self.sek,
            self.channel,
            root,
            arrival,
        )
    }
}
impl Write<'_, '_> {
    /// Queues all frontier pages in this writer's batch. The caller seals this writer and
    /// saves the returned descriptor with its projection in the same native transaction.
    pub(crate) fn persist_retention_fence(&mut self, fence: Fence) -> Result<Fence> {
        let Some(pending) = fence.pending() else {
            return Ok(fence);
        };
        if matches!(self.directory.phase, Phase::Building | Phase::Rebuilding) {
            return Err(Error::StreamRefused(crate::node::api::HISTORY_REFRESHING));
        }
        if self.kind != SegmentKind::EntryIndex || fence.root() >= self.directory.next_page {
            return Err(invalid("retention frontier writer or root"));
        }
        let mut root = fence.root();
        if self
            .fence_floor(root, pending.seen_by)?
            .is_some_and(|floor| floor >= pending.floor)
        {
            return Ok(fence.committed(root, pending.floor));
        }
        for depth in 0..=64 {
            let key = prefix(depth, pending.seen_by);
            let saved = aggregate(
                &Source::Batch(self.batch),
                self.sek,
                self.channel,
                root,
                &key,
            )?;
            if saved.is_none_or(|saved| saved < pending.floor) {
                root = self.change_value(root, key, Some(Value::Number(pending.floor)))?;
            }
        }
        Ok(fence.committed(root, pending.floor))
    }
}
