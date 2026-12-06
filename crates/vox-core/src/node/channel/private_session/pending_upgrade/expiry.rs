//! One native private expiry quantum, shared by maintenance and receiver replay.
use super::*;

/// Remove up to one quantum of expired private Session items, the records with their canonical
/// index rows and the openers held with them, in one Store transaction (ADR-056 D-5: a batch is
/// one change, not one per record). Returns how many, and whether nothing expired is left: the
/// walk found none before its bounds.
pub(in crate::node::channel) fn sweep_private(
    store: &Store,
    sek: &Sek,
    room: &Digest32,
    now: u64,
    expiry: crate::node::retention::Expiry,
    mut committed: impl FnMut(Digest32),
) -> Result<(usize, bool)> {
    let snapshot = store.snapshot()?;
    let clock = super::super::super::retention_clock::read_snapshot(&snapshot, sek, room)?;
    if clock.generation != expiry.generation {
        return Err(Error::StreamRefused(floor_index::REFRESHING));
    }
    let now = now.max(clock.observed_ms);
    // Select from one snapshot: each candidate's age key is where the next seek starts.
    let mut selected: Vec<u64> = Vec::new();
    let mut bytes = 0usize;
    // One seek key serves both age trees, so a seek past a candidate of one may pass an older
    // candidate of the other: that one waits for the next batch, which comes at once while
    // anything due is left (`ChannelState::retention_batch_due`). So the walk is complete only
    // when it finds nothing at all.
    let mut after = None;
    let mut complete = false;
    let mut progress = None;
    for _ in 0..WORK_ROWS {
        let id = match private_index::next_expired(&snapshot, sek, room, now, expiry, after)? {
            private_index::ExpiryStep::Complete => {
                complete = selected.is_empty();
                break;
            }
            private_index::ExpiryStep::Found(id) => id,
            private_index::ExpiryStep::Progress(expected, next, revision) => {
                progress = Some((expected, next, revision));
                break;
            }
        };
        // A fence walk finds from its saved cursor, not from `after`: its next candidate waits
        // for the next batch.
        if selected.contains(&id) {
            break;
        }
        let segment = snapshot
            .get_segment_bounded(
                room,
                SegmentKind::PrivateSession,
                id,
                2 * crate::node::sessionstream::MAX_RECORD,
            )?
            .ok_or(Error::MalformedAtRest("Session expiry locator missing"))?;
        let saved = Stored::read(&open_segment(
            sek,
            SegmentKind::PrivateSession,
            id,
            &segment,
        )?)?;
        let size = saved.record.message.ciphertext.len();
        if bytes != 0 && bytes.saturating_add(size) > WORK_BYTES {
            break;
        }
        bytes = bytes.saturating_add(size);
        if !expired(
            &saved,
            now,
            expiry,
            &entry_store::fence_snapshot(&snapshot, sek, room),
        )? {
            return Err(Error::MalformedAtRest("Session expiry fact differs"));
        }
        let (_, base) = super::super::aged(&saved);
        let mut key = [0; 64];
        key[..8].copy_from_slice(&base.to_be_bytes());
        key[8..16].copy_from_slice(&id.to_be_bytes());
        after = Some(key);
        selected.push(id);
    }
    drop(snapshot);
    // The fence walk's progress is saved only by a batch that removes nothing: a removal
    // moves the activity revision that progress was read under.
    let progress = progress.filter(|_| selected.is_empty());
    if selected.is_empty() && progress.is_none() {
        return Ok((0, complete));
    }
    let mut batch = store.batch()?;
    if !super::super::super::retention_clock::matches_policy(&batch, sek, room, expiry.generation)?
    {
        return Err(Error::StreamRefused(floor_index::REFRESHING));
    }
    let mut removed = Vec::with_capacity(selected.len());
    for id in selected {
        let Some(segment) = batch.get_segment(room, SegmentKind::PrivateSession, id)? else {
            continue;
        };
        let saved = Stored::read(&open_segment(
            sek,
            SegmentKind::PrivateSession,
            id,
            &segment,
        )?)?;
        if !expired(
            &saved,
            now,
            expiry,
            &entry_store::fence_batch(&batch, sek, room),
        )? {
            return Err(Error::StreamRefused(floor_index::REFRESHING));
        }
        batch.delete_segment(room, SegmentKind::PrivateSession, id)?;
        private_index::remove(&mut batch, sek, room, id, &saved)?;
        removed.push(saved.record.hash());
    }
    if let Some((expected, next, revision)) = progress {
        if !private_index::save_expiry_progress(&mut batch, sek, room, expected, next, revision)? {
            return Err(Error::StreamRefused(floor_index::REFRESHING));
        }
    }
    batch.derived();
    batch.commit()?;
    for hash in &removed {
        committed(*hash);
    }
    Ok((removed.len(), complete))
}
