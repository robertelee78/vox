//! Per-room retention observation and first-receipt ordering, committed with their owner.
use super::{
    open_segment, seal_segment, Decoder, Digest32, Encoder, Error, Result, SegmentKind, Sek,
};
use crate::node::store::{Batch, Snapshot};

const SEG_RETENTION_CLOCK: u64 = 34;
const MAX_BYTES: usize = 96;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Clock {
    pub observed_ms: u64,
    pub arrival: u64,
    /// Changes only with the committed effective policy/fence, not ordinary clock progress.
    pub generation: u64,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Arrival {
    pub first_seen_ms: u64,
    pub sequence: u64,
}

fn parse(bytes: &[u8]) -> Result<Clock> {
    let mut d = Decoder::new(bytes);
    if d.array()? != 4 || d.uint()? != 1 {
        return Err(Error::MalformedAtRest("retention clock format"));
    }
    let clock = Clock {
        observed_ms: d.uint()?,
        arrival: d.uint()?,
        generation: d.uint()?,
    };
    d.finish()?;
    Ok(clock)
}

pub(super) fn read_snapshot(snapshot: &Snapshot, sek: &Sek, room: &Digest32) -> Result<Clock> {
    snapshot
        .get_segment_bounded(
            room,
            SegmentKind::KeyMaterial,
            SEG_RETENTION_CLOCK,
            MAX_BYTES,
        )?
        .map(|sealed| {
            parse(&open_segment(
                sek,
                SegmentKind::KeyMaterial,
                SEG_RETENTION_CLOCK,
                &sealed,
            )?)
        })
        .transpose()
        .map(|clock| clock.unwrap_or_default())
}

pub(super) fn read_batch(batch: &Batch<'_>, sek: &Sek, room: &Digest32) -> Result<Clock> {
    batch
        .get_segment_bounded(
            room,
            SegmentKind::KeyMaterial,
            SEG_RETENTION_CLOCK,
            MAX_BYTES,
        )?
        .map(|sealed| {
            parse(&open_segment(
                sek,
                SegmentKind::KeyMaterial,
                SEG_RETENTION_CLOCK,
                &sealed,
            )?)
        })
        .transpose()
        .map(|clock| clock.unwrap_or_default())
}

fn save(batch: &mut Batch<'_>, sek: &Sek, room: &Digest32, clock: Clock) -> Result<()> {
    let mut e = Encoder::new();
    e.array(4)
        .uint(1)
        .uint(clock.observed_ms)
        .uint(clock.arrival)
        .uint(clock.generation);
    let sealed = seal_segment(
        sek,
        SegmentKind::KeyMaterial,
        SEG_RETENTION_CLOCK,
        &e.finish(),
    )?;
    batch.put_segment(room, SegmentKind::KeyMaterial, SEG_RETENTION_CLOCK, &sealed)
}

/// First receipt and its sequence share the record's transaction. Refill keeps its old sequence.
pub(super) fn arrive(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    wall_ms: u64,
) -> Result<Arrival> {
    let mut clock = read_batch(batch, sek, room)?;
    clock.arrival = clock.arrival.checked_add(1).ok_or(Error::MalformedAtRest(
        "retention arrival sequence exhausted",
    ))?;
    save(batch, sek, room, clock)?;
    Ok(Arrival {
        first_seen_ms: wall_ms.max(clock.observed_ms),
        sequence: clock.arrival,
    })
}

/// The caller durably commits a newly observable expiry before publishing it to readers.
pub(super) fn observe(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    now_ms: u64,
) -> Result<Clock> {
    let mut clock = read_batch(batch, sek, room)?;
    if now_ms > clock.observed_ms {
        clock.observed_ms = now_ms;
        save(batch, sek, room, clock)?;
    }
    Ok(clock)
}

/// Publish this revision in the same ruled transaction as its effective policy and roots.
pub(super) fn advance_policy(batch: &mut Batch<'_>, sek: &Sek, room: &Digest32) -> Result<Clock> {
    let mut clock = read_batch(batch, sek, room)?;
    clock.generation = clock
        .generation
        .checked_add(1)
        .ok_or(Error::MalformedAtRest(
            "retention policy generation exhausted",
        ))?;
    save(batch, sek, room, clock)?;
    Ok(clock)
}

pub(super) fn matches_policy(
    batch: &Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    expected: u64,
) -> Result<bool> {
    Ok(read_batch(batch, sek, room)?.generation == expected)
}

/// Promotion and authored rendering can meet in one batch; allocate first sight only once.
pub(super) fn arrive_for_log(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    log: u64,
    wall_ms: u64,
) -> Result<Arrival> {
    if let Some(sealed) = batch.get_segment_bounded(room, SegmentKind::Index, log, MAX_BYTES)? {
        let (first_seen_ms, _, sequence) =
            super::parse_first_seen(&open_segment(sek, SegmentKind::Index, log, &sealed)?)?;
        return Ok(Arrival {
            first_seen_ms,
            sequence,
        });
    }
    arrive(batch, sek, room, wall_ms)
}
