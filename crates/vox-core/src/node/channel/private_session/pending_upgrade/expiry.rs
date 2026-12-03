//! One native private expiry quantum, shared by maintenance and receiver replay.
use super::*;

/// Remove up to one quantum of expired private Session items. Returns how many, and whether
/// nothing expired is left: the walk found none before its bounds.
pub(in crate::node::channel) fn sweep_private(
    store: &Store,
    sek: &Sek,
    room: &Digest32,
    now: u64,
    expiry: crate::node::retention::Expiry,
    mut committed: impl FnMut(Digest32),
) -> Result<(usize, bool)> {
    let mut count = 0usize;
    let mut bytes = 0usize;
    for _ in 0..WORK_ROWS {
        let snapshot = store.snapshot()?;
        let clock = super::super::super::retention_clock::read_snapshot(&snapshot, sek, room)?;
        if clock.generation != expiry.generation {
            return Err(Error::StreamRefused(floor_index::REFRESHING));
        }
        let now = now.max(clock.observed_ms);
        let id = match private_index::next_expired(&snapshot, sek, room, now, expiry)? {
            private_index::ExpiryStep::Complete => return Ok((count, true)),
            private_index::ExpiryStep::Found(id) => id,
            private_index::ExpiryStep::Progress(expected, next, revision) => {
                drop(snapshot);
                let mut batch = store.batch()?;
                if !super::super::super::retention_clock::matches_policy(
                    &batch,
                    sek,
                    room,
                    expiry.generation,
                )? {
                    return Err(Error::StreamRefused(floor_index::REFRESHING));
                }
                if !private_index::save_expiry_progress(
                    &mut batch, sek, room, expected, next, revision,
                )? {
                    return Err(Error::StreamRefused(floor_index::REFRESHING));
                }
                batch.derived();
                batch.commit()?;
                return Ok((count, false));
            }
        };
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
        drop(snapshot);
        let mut batch = store.batch()?;
        if !super::super::super::retention_clock::matches_policy(
            &batch,
            sek,
            room,
            expiry.generation,
        )? {
            return Err(Error::StreamRefused(floor_index::REFRESHING));
        }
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
        batch.derived();
        batch.delete_segment(room, SegmentKind::PrivateSession, id)?;
        private_index::remove(&mut batch, sek, room, id, &saved)?;
        batch.commit()?;
        count = count.saturating_add(1);
        committed(saved.record.hash());
    }
    Ok((count, false))
}
