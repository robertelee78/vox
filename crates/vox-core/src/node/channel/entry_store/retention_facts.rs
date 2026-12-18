//! Fixed-size sealed retention facts. Age indexes select a bounded due prefix; changing
//! the local/shared TTL changes only the cutoff, never rewrites every retained row.

use super::dag_facts::successor;
use super::*;
use crate::node::retention::{Fence, Tracked};

pub(crate) const DUE_ENTRIES: usize = 64;
pub(crate) const DUE_PAYLOAD_BYTES: usize = 1024 * 1024;
const DUE_BYTES: usize = 16 * 1024;

/// Last inspected `(age base, hash)` per fence kind, scoped by the saved policy generation.
pub(crate) type RetentionCursor = [Option<(u64, Digest32)>; 2];
/// Selected due rows, remaining work, and the next bounded scan cursor.
type RetentionDue = (Vec<(Digest32, Tracked)>, bool, RetentionCursor);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Roots {
    hash: u64,
    age: u64,
    steps: u64,
}
impl Roots {
    pub(super) fn write(self, e: &mut Encoder) {
        e.array(3).uint(self.hash).uint(self.age).uint(self.steps);
    }
    pub(super) fn read(d: &mut Decoder<'_>) -> Result<Self> {
        if d.array()? != 3 {
            return Err(invalid("retention roots arity"));
        }
        Ok(Self {
            hash: d.uint()?,
            age: d.uint()?,
            steps: d.uint()?,
        })
    }
    pub(super) fn valid_for(self, next: u64) -> bool {
        [self.hash, self.age, self.steps]
            .iter()
            .all(|id| *id < next)
    }
}
fn option(e: &mut Encoder, value: Option<u64>) {
    match value {
        Some(n) => {
            e.array(1).uint(n);
        }
        None => {
            e.array(0);
        }
    }
}
fn read_option(d: &mut Decoder<'_>) -> Result<Option<u64>> {
    match d.array()? {
        0 => Ok(None),
        1 => Ok(Some(d.uint()?)),
        _ => Err(invalid("retention optional id")),
    }
}
/// New facts have eight fields, including the explicit returned flag and arrival sequence.
/// Legacy six/seven-field facts retain their original meaning and sequence zero.
pub(super) fn write_fact(t: Tracked, e: &mut Encoder) {
    e.array(8).uint(5).uint(t.log_id).uint(t.first_seen_ms);
    option(e, t.claimed_ms);
    option(e, t.cache_id);
    e.uint(u64::from(t.steps))
        .uint(u64::from(t.returned))
        .uint(t.arrival);
}
pub(super) fn read_fact(d: &mut Decoder<'_>, arity: usize) -> Result<Tracked> {
    if !matches!(arity, 6..=8) {
        return Err(invalid("retention fact arity"));
    }
    let t = Tracked {
        log_id: d.uint()?,
        first_seen_ms: d.uint()?,
        claimed_ms: read_option(d)?,
        cache_id: read_option(d)?,
        steps: flag(d)?,
        returned: arity >= 7 && flag(d)?,
        arrival: if arity == 8 { d.uint()? } else { 0 },
    };
    if t.log_id == 0 || t.cache_id == Some(0) {
        return Err(invalid("retention zero location"));
    }
    if arity == 7 && !t.returned {
        return Err(invalid("retention returned mark"));
    }
    Ok(t)
}
fn fact(value: Value) -> Result<Tracked> {
    match value {
        Value::Retained(t) => Ok(t),
        _ => Err(invalid("retention value kind")),
    }
}
fn age_key(base: u64, hash: Digest32) -> Key {
    let mut k = [0; 64];
    k[..8].copy_from_slice(&base.to_be_bytes());
    k[8..40].copy_from_slice(&hash);
    k
}
fn age_parts(key: Key) -> Result<(u64, Digest32)> {
    if key[40..].iter().any(|b| *b != 0) {
        return Err(invalid("retention age key"));
    }
    Ok((
        u64::from_be_bytes(key[..8].try_into().map_err(|_| invalid("retention age"))?),
        key[8..40]
            .try_into()
            .map_err(|_| invalid("retention hash"))?,
    ))
}
fn get(
    source: &Source<'_>,
    sek: &Sek,
    room: &Digest32,
    roots: Roots,
    hash: &Digest32,
) -> Result<Option<Tracked>> {
    source
        .find_value(sek, room, roots.hash, &hashed(hash))?
        .map(fact)
        .transpose()
}
/// One age-index head, with no walk over first-sight exceptions.
fn next_age(
    source: &Source<'_>,
    sek: &Sek,
    room: &Digest32,
    root: u64,
    after: Option<Key>,
    reach: Option<u64>,
) -> Result<Option<(Key, Tracked)>> {
    let Some(reach) = reach else {
        return Ok(None);
    };
    let key = match after {
        Some(key) => match successor(key) {
            Some(key) => key,
            None => return Ok(None),
        },
        None => [0; 64],
    };
    let Some((key, value)) = source.first(sek, room, root, &key, 0)? else {
        return Ok(None);
    };
    let (base, _) = age_parts(key)?;
    let tracked = fact(value)?;
    if base != tracked.base() {
        return Err(invalid("retention age differs"));
    }
    Ok((base <= reach).then_some((key, tracked)))
}
/// The newest due age by lifetime.
fn cutoff(now: u64, ttl: u64) -> Option<u64> {
    (ttl != 0).then(|| now.saturating_sub(ttl.saturating_mul(1_000)))
}
#[allow(clippy::too_many_arguments)]
fn due(
    source: &Source<'_>,
    sek: &Sek,
    room: &Digest32,
    roots: Roots,
    now: u64,
    ttl: u64,
    step_ttl: u64,
    fence: [Fence; 2],
    limit: usize,
    mut cursor: RetentionCursor,
) -> Result<RetentionDue> {
    let limit = limit
        .min(DUE_ENTRIES)
        .min(DUE_BYTES / std::mem::size_of::<(Digest32, Tracked)>());
    let mut rows = Vec::new();
    // TTL selection always starts at the current heads. A fence cursor must never hide
    // rows newly made due by an advancing clock.
    let mut after = None;
    loop {
        let regular = next_age(source, sek, room, roots.age, after, cutoff(now, ttl))?;
        let steps = next_age(source, sek, room, roots.steps, after, cutoff(now, step_ttl))?;
        let next = match (regular, steps) {
            (Some(a), Some(b)) => Some(if a.0 <= b.0 { a } else { b }),
            (a, None) => a,
            (None, b) => b,
        };
        let Some((key, tracked)) = next else {
            break;
        };
        if rows.len() == limit {
            return Ok((rows, true, cursor));
        }
        let (_, hash) = age_parts(key)?;
        if get(source, sek, room, roots, &hash)? != Some(tracked) {
            return Err(invalid("retention age locator differs"));
        }
        rows.push((hash, tracked));
        after = Some(key);
    }
    let read = retention_frontier::Reader::new(source, sek, room);
    let mut more = false;
    for (kind, root) in [roots.age, roots.steps].into_iter().enumerate() {
        let mut exhausted = false;
        for _ in 0..DUE_ENTRIES {
            let after = cursor[kind].map(|(base, hash)| age_key(base, hash));
            let Some((key, tracked)) =
                next_age(source, sek, room, root, after, fence[kind].reach())?
            else {
                exhausted = true;
                break;
            };
            let (base, hash) = age_parts(key)?;
            if fence[kind].covers(base, tracked.first_seen_ms, tracked.arrival, &read)?
                && !rows.iter().any(|(selected, _)| *selected == hash)
            {
                // Never advance over a covered row the caller has not received.
                if rows.len() == limit {
                    break;
                }
                if get(source, sek, room, roots, &hash)? != Some(tracked) {
                    return Err(invalid("retention age locator differs"));
                }
                rows.push((hash, tracked));
            }
            cursor[kind] = Some((base, hash));
        }
        more |= !exhausted;
    }
    rows.sort_unstable_by_key(|(hash, tracked)| (tracked.base(), *hash));
    Ok((rows, more, cursor))
}

impl Write<'_, '_> {
    pub(crate) fn retention(&self, hash: &Digest32) -> Result<Option<Tracked>> {
        get(
            &Source::Batch(self.batch),
            self.sek,
            self.channel,
            self.render_roots()?.retained,
            hash,
        )
    }
    pub(crate) fn set_retention(&mut self, hash: Digest32, value: Option<Tracked>) -> Result<()> {
        let mut roots = self.render_roots()?;
        let old = get(
            &Source::Batch(self.batch),
            self.sek,
            self.channel,
            roots.retained,
            &hash,
        )?;
        if old == value {
            return Ok(());
        }
        // A refill can reveal an older base behind a durable fence-walk cursor. Reset it
        // in this same batch, but not for cache-only updates or ordinary uncovered arrivals.
        if let Some(new) = value.filter(|new| {
            old.is_none_or(|old| {
                old.base() != new.base()
                    || old.first_seen_ms != new.first_seen_ms
                    || old.arrival != new.arrival
                    || old.steps != new.steps
            })
        }) {
            if let Some(saved) = self
                .directory
                .restart
                .as_ref()
                .and_then(|restart| restart.projection.as_deref())
            {
                let mut state = super::super::history::State::from_bytes(saved)?;
                if state.walk_after != [None; 2]
                    && state.fence[usize::from(new.steps)].covers(
                        new.base(),
                        new.first_seen_ms,
                        new.arrival,
                        self,
                    )?
                {
                    state.walk_after = [None; 2];
                    self.note_projection(state.to_bytes()?)?;
                }
            }
        }
        if let Some(old) = old {
            let key = age_key(old.base(), hash);
            roots.retained.age = self.change_value(roots.retained.age, key, None)?;
            if old.steps {
                roots.retained.steps = self.change_value(roots.retained.steps, key, None)?;
            }
        }
        roots.retained.hash = self.change_value(
            roots.retained.hash,
            hashed(&hash),
            value.map(Value::Retained),
        )?;
        if let Some(t) = value {
            if t.log_id == 0 || t.cache_id == Some(0) {
                return Err(invalid("retention zero location"));
            }
            let key = age_key(t.base(), hash);
            roots.retained.age =
                self.change_value(roots.retained.age, key, Some(Value::Retained(t)))?;
            if t.steps {
                roots.retained.steps =
                    self.change_value(roots.retained.steps, key, Some(Value::Retained(t)))?;
            }
        }
        self.set_render_roots(roots)
    }
    pub(crate) fn retention_rendered(
        &mut self,
        hash: &Digest32,
        created: u64,
        cache: Option<u64>,
    ) -> Result<()> {
        if let Some(mut t) = self.retention(hash)? {
            t.claimed_ms = Some(created);
            t.cache_id = cache;
            self.set_retention(*hash, Some(t))?;
        }
        Ok(())
    }
}
impl View<'_, '_> {
    pub(crate) fn retention(&self, hash: &Digest32) -> Result<Option<Tracked>> {
        if self.directory.retention_stage != 2 {
            return Err(invalid("retention index not ready"));
        }
        get(
            &self.transaction.source(),
            self.sek,
            self.channel,
            self.directory.active.retained,
            hash,
        )
    }
}
impl Read<'_> {
    pub(crate) fn retention_ready(&self) -> bool {
        self.directory.retention_stage == 2
    }
    pub(crate) fn retention(&self, hash: &Digest32) -> Result<Option<Tracked>> {
        if self.directory.retention_stage != 2 {
            return Err(invalid("retention index not ready"));
        }
        get(
            &self.source(),
            self.sek,
            self.channel,
            self.directory.active.retained,
            hash,
        )
    }
    /// A sparse body can expire before its effect is visible in the DAG. Resolve only
    /// the committed log row selected by retention, never a provisional replacement.
    pub(crate) fn retention_entry(&self, hash: &Digest32, log: u64) -> Result<Entry> {
        let source = self.source();
        let roots = self.directory.active;
        let at = source
            .find(self.sek, self.channel, roots.hash, &hashed(hash))?
            .ok_or(invalid("pruned entry missing"))?;
        if at.log != log {
            return Err(invalid("retention log locator differs"));
        }
        let entry = indexed_entry(
            &source,
            self.sek,
            self.channel,
            roots,
            SegmentKind::LogDb,
            at,
        )?;
        if entry.entry_hash() != *hash {
            return Err(invalid("retention entry hash differs"));
        }
        Ok(entry)
    }
    pub(crate) fn retention_due(
        &self,
        now: u64,
        ttl: u64,
        step_ttl: u64,
        fence: [Fence; 2],
        limit: usize,
        cursor: RetentionCursor,
    ) -> Result<RetentionDue> {
        if self.directory.retention_stage != 2 {
            return Err(invalid("retention index not ready"));
        }
        due(
            &self.source(),
            self.sek,
            self.channel,
            self.directory.active.retained,
            now,
            ttl,
            step_ttl,
            fence,
            limit,
            cursor,
        )
    }
}
impl RenderView<'_> {
    pub(crate) fn retention(&self, hash: &Digest32) -> Result<Option<Tracked>> {
        self.order.read.retention(hash)
    }
}

impl Read<'_> {
    /// The next TTL crossing strictly after an already durable observation. Two age-index
    /// seeks suffice; fences may make a crossing redundant, but never require a row scan.
    pub(crate) fn next_retention_expiry(
        &self,
        after_ms: u64,
        ttl: [u64; 2],
    ) -> Result<Option<u64>> {
        if self.directory.retention_stage != 2 {
            return Err(invalid("retention index not ready"));
        }
        if after_ms == u64::MAX {
            return Ok(None);
        }
        let roots = self.directory.active.retained;
        let source = self.source();
        let mut next: Option<u64> = None;
        for (root, ttl) in [(roots.age, ttl[0]), (roots.steps, ttl[1])] {
            if ttl == 0 {
                continue;
            }
            let lifetime = ttl.saturating_mul(1_000);
            // Skip every hash at the last crossed age, not merely the first such row.
            // Before one lifetime has elapsed, age zero still has a future crossing.
            let base = if after_ms < lifetime {
                0
            } else {
                after_ms - lifetime + 1
            };
            let Some((key, value)) =
                source.first(self.sek, self.channel, root, &age_key(base, [0; 32]), 0)?
            else {
                continue;
            };
            let (base, hash) = age_parts(key)?;
            let tracked = fact(value)?;
            if base != tracked.base()
                || get(&source, self.sek, self.channel, roots, &hash)? != Some(tracked)
            {
                return Err(invalid("retention age locator differs"));
            }
            let expires = base.saturating_add(lifetime);
            next = Some(next.map_or(expires, |next| next.min(expires)));
        }
        Ok(next)
    }
}
