//! Private wire/cache records remain in PrivateSession. This catalog holds only sealed
//! locators, updated in the same transaction as the authenticated wire and ratchet state.

use crate::atrest::sek::Sek;
use crate::atrest::store::{open_segment, seal_segment, SegmentKind};
use crate::cbor::{Decoder, Encoder};
use crate::error::{Error, Result};
use crate::hash::Digest32;
use crate::node::store::{Batch, Snapshot};

use super::super::private_session::Stored;
use super::record::{Key, Position, Source};
use super::storage::{Read, Tree, Write};

// This small checkpoint certifies the existing private locator roots. It is committed
// with each verified row/index write, never ahead of the effects it acknowledges.
const RESTART: u64 = 22;

#[derive(Clone, Default)]
pub(in crate::node::channel) struct Restart {
    pub complete: bool,
    pub after: Option<u64>,
    pub next: u64,
    pub pending: bool,
    pub pending_after: Option<u64>,
    pub pending_through: u64,
}

impl Restart {
    fn read(sek: &Sek, segment: &crate::atrest::store::SealedSegment) -> Result<Self> {
        if segment.ciphertext.len() > 256 {
            return Err(Error::MalformedAtRest("private restart size"));
        }
        let bytes = open_segment(sek, SegmentKind::KeyMaterial, RESTART, segment)?;
        let mut d = Decoder::new(&bytes);
        if d.array()? != 7 || d.uint()? != 1 {
            return Err(Error::MalformedAtRest("private restart version"));
        }
        let complete = flag(&mut d)?;
        let after = optional(&mut d)?;
        let next = d.uint()?;
        let pending = flag(&mut d)?;
        let pending_after = optional(&mut d)?;
        let pending_through = d.uint()?;
        d.finish()?;
        if next == 0
            || after.is_some_and(|id| id >= next)
            || pending_through > next
            || pending_after.is_some_and(|id| id >= pending_through)
        {
            return Err(Error::MalformedAtRest("private restart cursor"));
        }
        Ok(Self {
            complete,
            after,
            next,
            pending,
            pending_after,
            pending_through,
        })
    }
    pub fn queue(&self, batch: &mut Batch<'_>, sek: &Sek, room: &Digest32) -> Result<()> {
        if self.complete && !super::storage::exists_in(batch, room)? {
            // Empty new rooms have no locator writes yet. Publish their empty index with
            // this checkpoint; saved bodies without an index are never certified complete.
            if batch
                .last_segment_id(room, SegmentKind::PrivateSession)?
                .is_some()
            {
                return Err(Error::MalformedAtRest("private restart index missing"));
            }
            Write::open(batch, sek, room)?.seal()?;
        }
        let mut e = Encoder::new();
        e.array(7).uint(1).uint(u64::from(self.complete));
        put_optional(&mut e, self.after);
        e.uint(self.next.max(1)).uint(u64::from(self.pending));
        put_optional(&mut e, self.pending_after);
        e.uint(self.pending_through);
        let segment = seal_segment(sek, SegmentKind::KeyMaterial, RESTART, &e.finish())?;
        batch.put_segment(room, SegmentKind::KeyMaterial, RESTART, &segment)
    }
}
fn flag(d: &mut Decoder<'_>) -> Result<bool> {
    match d.uint()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Error::MalformedAtRest("private restart flag")),
    }
}
fn optional(d: &mut Decoder<'_>) -> Result<Option<u64>> {
    match d.array()? {
        0 => Ok(None),
        1 => Ok(Some(d.uint()?)),
        _ => Err(Error::MalformedAtRest("private restart optional cursor")),
    }
}
fn put_optional(e: &mut Encoder, value: Option<u64>) {
    e.array(usize::from(value.is_some()));
    if let Some(value) = value {
        e.uint(value);
    }
}
pub(in crate::node::channel) fn restart(
    snapshot: &Snapshot,
    sek: &Sek,
    room: &Digest32,
) -> Result<Restart> {
    let state = snapshot
        .get_segment(room, SegmentKind::KeyMaterial, RESTART)?
        .map(|s| Restart::read(sek, &s))
        .transpose()?
        .unwrap_or_else(|| Restart {
            next: 1,
            ..Default::default()
        });
    if state.complete && Read::existing(snapshot, sek, room)?.is_none() {
        return Err(Error::MalformedAtRest("private restart index missing"));
    }
    Ok(state)
}

/// Fresh create/join already has an empty room transaction; certify that exact empty index.
pub(in crate::node::channel) fn initialize(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
) -> Result<()> {
    if batch
        .last_segment_id(room, SegmentKind::PrivateSession)?
        .is_some()
    {
        return Err(Error::MalformedAtRest(
            "private initialization is not empty",
        ));
    }
    Restart {
        complete: true,
        next: 1,
        ..Default::default()
    }
    .queue(batch, sek, room)
}

fn restart_in(batch: &Batch<'_>, sek: &Sek, room: &Digest32) -> Result<Restart> {
    batch
        .get_segment(room, SegmentKind::KeyMaterial, RESTART)?
        .map(|s| Restart::read(sek, &s))
        .transpose()
        .map(|s| {
            s.unwrap_or_else(|| Restart {
                next: 1,
                ..Default::default()
            })
        })
}
pub(in crate::node::channel) fn unread_after(
    snapshot: &Snapshot,
    sek: &Sek,
    room: &Digest32,
    after: Option<u64>,
) -> Result<Option<u64>> {
    let Some(read) = Read::existing(snapshot, sek, room)? else {
        return Ok(None);
    };
    read.next(Tree::PrivateUnread, after.map(arrival_key))
        .map(|v| v.map(|(_, id)| id))
}

fn hash_key(hash: &Digest32) -> Key {
    let mut key = [0; 64];
    key[..32].copy_from_slice(hash);
    key
}

fn arrival_key(id: u64) -> Key {
    let mut key = [0; 64];
    key[..8].copy_from_slice(&id.to_be_bytes());
    key
}

pub(in crate::node::channel) fn find(
    snapshot: &Snapshot,
    sek: &Sek,
    room: &Digest32,
    hash: &Digest32,
) -> Result<Option<u64>> {
    match Read::existing(snapshot, sek, room)? {
        Some(read) => read.find(Tree::PrivateHash, &hash_key(hash)),
        None => Ok(None),
    }
}

pub(in crate::node::channel) fn find_in(
    batch: &Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    hash: &Digest32,
) -> Result<Option<u64>> {
    super::storage::find_in(batch, sek, room, Tree::PrivateHash, &hash_key(hash))
}

/// Exact logical lifecycle content. The row remains authoritative; this fixed locator only
/// avoids scanning every retained private record before refreshing one grant.
fn refresh_key(author: &Digest32, created: u64, body: &str) -> Key {
    let mut key = [0; 64];
    key[..32].copy_from_slice(author);
    key[32..].copy_from_slice(&crate::hash::sha256_concat(&[
        b"vox/private-session-refresh/v1",
        &created.to_be_bytes(),
        body.as_bytes(),
    ]));
    key
}

pub(in crate::node::channel) fn matching_lifecycle(
    snapshot: &Snapshot,
    sek: &Sek,
    room: &Digest32,
    author: &Digest32,
    created: u64,
    body: &str,
) -> Result<Option<u64>> {
    match Read::existing(snapshot, sek, room)? {
        Some(read) => read.find(Tree::RefreshRecords, &refresh_key(author, created, body)),
        None => Ok(None),
    }
}

#[cfg(not(feature = "authority-candidate"))]
pub(in crate::node::channel) fn candidate_after(
    snapshot: &Snapshot,
    sek: &Sek,
    room: &Digest32,
    after: Option<Key>,
) -> Result<Option<(Key, u64)>> {
    let Some(read) = Read::existing(snapshot, sek, room)? else {
        return Ok(None);
    };
    let Some((key, descriptor)) = read.next(Tree::Candidates, after)? else {
        return Ok(None);
    };
    let bytes = read.descriptor(descriptor)?;
    let mut d = crate::cbor::Decoder::new(&bytes);
    let source = Source::read(&mut d)?;
    d.finish()?;
    if !source.position.private || source.position.key() != key {
        return Err(Error::MalformedAtRest("private Session candidate binding"));
    }
    Ok(Some((key, source.id)))
}

fn age(saved: &Stored, id: u64) -> (Tree, Key) {
    let lifecycle = saved
        .row
        .as_ref()
        .is_some_and(|r| crate::node::sessions::is_record(&r.body));
    let claimed = saved
        .row
        .as_ref()
        .map(|r| r.created_millis)
        .or_else(|| saved.record.legacy_claimed_ms())
        .unwrap_or(saved.first_seen);
    let mut key = [0; 64];
    key[..8].copy_from_slice(&saved.first_seen.min(claimed).to_be_bytes());
    key[8..16].copy_from_slice(&id.to_be_bytes());
    (
        if lifecycle {
            Tree::PrivateAge
        } else {
            Tree::PrivateStepAge
        },
        key,
    )
}

const EXPIRY_CURSOR: u64 = 35;
const EXPIRY_QUANTUM: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::node::channel) struct ExpiryCursor {
    generation: u64,
    bound: u64,
    kind: u64,
    after: Option<Key>,
}

pub(in crate::node::channel) enum ExpiryStep {
    Found(u64),
    Progress(Option<ExpiryCursor>, ExpiryCursor, u64),
    Complete,
}

fn expiry_cursor(
    segment: Option<crate::atrest::store::SealedSegment>,
    sek: &Sek,
) -> Result<Option<ExpiryCursor>> {
    let Some(segment) = segment else {
        return Ok(None);
    };
    let bytes = open_segment(sek, SegmentKind::KeyMaterial, EXPIRY_CURSOR, &segment)?;
    let mut d = Decoder::new(&bytes);
    if d.array()? != 5 || d.uint()? != 1 {
        return Err(Error::MalformedAtRest("private expiry cursor version"));
    }
    let generation = d.uint()?;
    let bound = d.uint()?;
    let kind = d.uint()?;
    let key = d.bytes()?;
    let after = if key.is_empty() {
        None
    } else {
        Some(
            key.try_into()
                .map_err(|_| Error::MalformedAtRest("private expiry cursor key"))?,
        )
    };
    d.finish()?;
    if kind > 2 || (kind == 2 && after.is_some()) {
        return Err(Error::MalformedAtRest("private expiry cursor position"));
    }
    Ok(Some(ExpiryCursor {
        generation,
        bound,
        kind,
        after,
    }))
}

pub(in crate::node::channel) fn save_expiry_progress(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    expected: Option<ExpiryCursor>,
    next: ExpiryCursor,
    revision: u64,
) -> Result<bool> {
    let current = expiry_cursor(
        batch.get_segment(room, SegmentKind::KeyMaterial, EXPIRY_CURSOR)?,
        sek,
    )?;
    if current != expected {
        return Ok(false);
    }
    if Write::open(batch, sek, room)?.header.activity_generation != revision {
        return Ok(false);
    }
    let mut e = Encoder::new();
    e.array(5)
        .uint(1)
        .uint(next.generation)
        .uint(next.bound)
        .uint(next.kind);
    e.bytes(next.after.as_ref().map_or(&[][..], |key| &key[..]));
    let segment = seal_segment(sek, SegmentKind::KeyMaterial, EXPIRY_CURSOR, &e.finish())?;
    batch.put_segment(room, SegmentKind::KeyMaterial, EXPIRY_CURSOR, &segment)?;
    Ok(true)
}

/// Ordinary TTL candidates are sought independently; fence-only work advances a bounded cursor.
/// `after`: an age key the TTL seek starts past, so one batch can take several candidates of
/// the same snapshot (`pending_upgrade::sweep_private`).
pub(in crate::node::channel) fn next_expired(
    snapshot: &Snapshot,
    sek: &Sek,
    room: &Digest32,
    now: u64,
    expiry: crate::node::retention::Expiry,
    after: Option<Key>,
) -> Result<ExpiryStep> {
    let Some(read) = Read::existing(snapshot, sek, room)? else {
        return Ok(ExpiryStep::Complete);
    };
    let trees = [Tree::PrivateAge, Tree::PrivateStepAge];
    for (kind, tree) in trees.into_iter().enumerate() {
        if expiry.ttl[kind] == 0 {
            continue;
        }
        if let Some((key, id)) = read.next(tree, after)? {
            let base = u64::from_be_bytes(
                key[..8]
                    .try_into()
                    .map_err(|_| Error::MalformedAtRest("Session age key"))?,
            );
            let indexed = u64::from_be_bytes(
                key[8..16]
                    .try_into()
                    .map_err(|_| Error::MalformedAtRest("Session age locator"))?,
            );
            if indexed != id {
                return Err(Error::MalformedAtRest("Session age locator differs"));
            }
            if base <= now.saturating_sub(expiry.ttl[kind].saturating_mul(1000)) {
                return Ok(ExpiryStep::Found(id));
            }
        }
    }
    let expected = expiry_cursor(
        snapshot.get_segment(room, SegmentKind::KeyMaterial, EXPIRY_CURSOR)?,
        sek,
    )?;
    let mut cursor = match expected.filter(|cursor| cursor.generation == expiry.generation) {
        Some(cursor) => cursor,
        None => ExpiryCursor {
            generation: expiry.generation,
            bound: super::super::retention_clock::read_snapshot(snapshot, sek, room)?.arrival,
            kind: 0,
            after: None,
        },
    };
    if cursor.kind == 2 {
        return Ok(ExpiryStep::Complete);
    }
    let mut walked = 0;
    while cursor.kind < 2 && walked < EXPIRY_QUANTUM {
        let kind = cursor.kind as usize;
        let Some(reach) = expiry.fence[kind].reach() else {
            cursor.kind += 1;
            cursor.after = None;
            continue;
        };
        let Some((key, id)) = read.next(trees[kind], cursor.after)? else {
            cursor.kind += 1;
            cursor.after = None;
            continue;
        };
        let base = u64::from_be_bytes(
            key[..8]
                .try_into()
                .map_err(|_| Error::MalformedAtRest("Session age key"))?,
        );
        let indexed = u64::from_be_bytes(
            key[8..16]
                .try_into()
                .map_err(|_| Error::MalformedAtRest("Session age locator"))?,
        );
        if indexed != id {
            return Err(Error::MalformedAtRest("Session age locator differs"));
        }
        if base > reach {
            cursor.kind += 1;
            cursor.after = None;
            continue;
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
        if expiry.expired(
            kind,
            base,
            saved.first_seen,
            saved.arrival,
            now,
            &super::super::entry_store::fence_snapshot(snapshot, sek, room),
        )? {
            return Ok(ExpiryStep::Found(id));
        }
        cursor.after = Some(key);
        walked += 1;
    }
    Ok(ExpiryStep::Progress(
        expected,
        cursor,
        read.header.activity_generation,
    ))
}

/// Earliest age-based expiration strictly after the durable observation.
pub(in crate::node::channel) fn next_expiry_after(
    snapshot: &Snapshot,
    sek: &Sek,
    room: &Digest32,
    after_ms: u64,
    ttl: [u64; 2],
) -> Result<Option<u64>> {
    let Some(read) = Read::existing(snapshot, sek, room)? else {
        return Ok(None);
    };
    let mut earliest = None;
    for (kind, tree) in [Tree::PrivateAge, Tree::PrivateStepAge]
        .into_iter()
        .enumerate()
    {
        if ttl[kind] == 0 {
            continue;
        }
        let duration = ttl[kind].saturating_mul(1000);
        let minimum = after_ms.saturating_sub(duration);
        let mut after = [0xff; 64];
        after[..8].copy_from_slice(&minimum.to_be_bytes());
        let cursor = Some(after);
        if let Some((key, id)) = read.next(tree, cursor)? {
            let base = u64::from_be_bytes(
                key[..8]
                    .try_into()
                    .map_err(|_| Error::MalformedAtRest("Session age key"))?,
            );
            let indexed = u64::from_be_bytes(
                key[8..16]
                    .try_into()
                    .map_err(|_| Error::MalformedAtRest("Session age locator"))?,
            );
            if indexed != id {
                return Err(Error::MalformedAtRest("Session age locator differs"));
            }
            let Some(due) = base.checked_add(duration) else {
                continue;
            };
            if due > after_ms {
                earliest = Some(earliest.map_or(due, |old: u64| old.min(due)));
            }
        }
    }
    Ok(earliest)
}

/// Authenticated observations only. A generation is never a permission or key, and expiry
/// cannot lower it. `through` distinguishes a complete negative lookup from pending repair.
#[derive(Default, Clone, Copy)]
pub(in crate::node::channel) struct Control {
    pub generation: Option<u64>,
    pub support: Option<Digest32>,
    pub through: u64,
    /// Conservative maximum over authenticated, held public Drive bodies, independent of
    /// private records and the legacy remote-generation denial fact.
    pub public_generation: Option<(u64, u64)>,
    /// Positions inspected for that bound. Late body acquisition merges in the same batch.
    /// Zero on an old descriptor is unknown, not a negative generation observation.
    pub public_observed_through: u64,
}
impl Control {
    fn read(bytes: &[u8]) -> Result<Self> {
        let mut d = crate::cbor::Decoder::new(bytes);
        let len = d.array()?;
        let version = d.uint()?;
        if !matches!((version, len), (1, 4) | (2, 6)) {
            return Err(Error::MalformedAtRest("Session control fact"));
        }
        let generation = match d.array()? {
            0 => None,
            1 => Some(d.uint()?),
            _ => return Err(Error::MalformedAtRest("Session generation fact")),
        };
        let support = match d.bytes()? {
            [] => None,
            b => Some(
                b.try_into()
                    .map_err(|_| Error::MalformedAtRest("Session support fact"))?,
            ),
        };
        let through = d.uint()?;
        let (public_generation, public_observed_through) = if version == 2 {
            let bound = match d.array()? {
                0 => None,
                2 => Some((d.uint()?, d.uint()?)),
                _ => return Err(Error::MalformedAtRest("public Drive generation bound")),
            };
            (bound, d.uint()?)
        } else {
            (None, 0)
        };
        d.finish()?;
        Ok(Self {
            generation,
            support,
            through,
            public_generation,
            public_observed_through,
        })
    }
    fn bytes(self) -> Vec<u8> {
        let mut e = Encoder::new();
        let observed = self.public_generation.is_some() || self.public_observed_through != 0;
        e.array(if observed { 6 } else { 4 })
            .uint(if observed { 2 } else { 1 })
            .array(usize::from(self.generation.is_some()));
        if let Some(generation) = self.generation {
            e.uint(generation);
        }
        e.bytes(self.support.as_ref().map_or(&[][..], |h| &h[..]))
            .uint(self.through);
        if observed {
            e.array(if self.public_generation.is_some() {
                2
            } else {
                0
            });
            if let Some((generation, iteration)) = self.public_generation {
                e.uint(generation).uint(iteration);
            }
            e.uint(self.public_observed_through);
        }
        e.finish()
    }
}

pub(in crate::node::channel) fn control(
    snapshot: &Snapshot,
    sek: &Sek,
    room: &Digest32,
    author: &Digest32,
) -> Result<Control> {
    let Some(read) = Read::existing(snapshot, sek, room)? else {
        return Ok(Control::default());
    };
    let Some(id) = read.find(Tree::Controls, &hash_key(author))? else {
        return Ok(Control::default());
    };
    Control::read(&read.descriptor(id)?)
}

pub(in crate::node::channel) fn control_in(
    batch: &Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    author: &Digest32,
) -> Result<Control> {
    let Some(id) = super::storage::find_in(batch, sek, room, Tree::Controls, &hash_key(author))?
    else {
        return Ok(Control::default());
    };
    let sealed = batch
        .get_segment(room, crate::atrest::store::SegmentKind::SessionIndex, id)?
        .ok_or(Error::MalformedAtRest("Session control descriptor missing"))?;
    if sealed.ciphertext.len() > 128 + crate::atrest::sek::TAG_LEN {
        return Err(Error::MalformedAtRest("Session control descriptor size"));
    }
    Control::read(&crate::atrest::store::open_segment(
        sek,
        crate::atrest::store::SegmentKind::SessionIndex,
        id,
        &sealed,
    )?)
}

fn merge_control(index: &mut Write<'_, '_>, author: &Digest32, seen: Control) -> Result<()> {
    let key = hash_key(author);
    let old_id = index.find(Tree::Controls, &key)?;
    let old = old_id
        .map(|id| index.descriptor(id).and_then(|bytes| Control::read(&bytes)))
        .transpose()?
        .unwrap_or_default();
    let merged = Control {
        generation: old.generation.into_iter().chain(seen.generation).max(),
        support: old.support.or(seen.support),
        through: old.through.max(seen.through),
        public_generation: old
            .public_generation
            .into_iter()
            .chain(seen.public_generation)
            .max(),
        public_observed_through: old
            .public_observed_through
            .max(seen.public_observed_through),
    };
    if old.generation == merged.generation
        && old.support == merged.support
        && old.through == merged.through
        && old.public_generation == merged.public_generation
        && old.public_observed_through == merged.public_observed_through
    {
        return Ok(());
    }
    let id = match old_id {
        Some(id) => {
            index.replace_descriptor(id, &merged.bytes())?;
            id
        }
        None => index.put_descriptor(&merged.bytes())?,
    };
    index.set(Tree::Controls, key, Some(id))
}

pub(in crate::node::channel) fn observe_control(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    author: &Digest32,
    seen: Control,
) -> Result<()> {
    let mut index = Write::open(batch, sek, room)?;
    merge_control(&mut index, author, seen)?;
    index.seal()
}

/// The caller authenticated the outer entry. Match the original own-feed scan's public-body
/// predicate, not the narrower remote denial fact. An unpublished promotion may raise only
/// the conservative bound; its prefix moves with the later atomic root publication.
pub(in crate::node::channel) fn observe_public_generation(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    entry: &crate::log::entry::Entry,
    published: bool,
) -> Result<()> {
    if entry.skeleton.channel_id != *room {
        return Err(Error::MalformedAtRest(
            "public Drive observation room binding",
        ));
    }
    let author = entry.skeleton.author_id;
    let old = control_in(batch, sek, room, &author)?;
    let public_generation = entry
        .payload
        .as_deref()
        .and_then(|body| crate::group::message::GroupMessage::from_wire(body).ok())
        .filter(|message| message.header.channel_id == crate::node::drive::drive_channel(room))
        .map(|message| (message.header.chain_id, message.header.iteration));
    let through =
        if published && old.public_observed_through.checked_add(1) == Some(entry.skeleton.seq) {
            entry.skeleton.seq
        } else {
            0
        };
    if public_generation.is_none_or(|bound| old.public_generation.is_some_and(|old| old >= bound))
        && through <= old.public_observed_through
    {
        return Ok(());
    }
    // Older writers do not observe ordinary refills. They must refuse this profile before
    // any write, rather than silently leaving a completed bound stale after rollback.
    batch.require_schema(3)?;
    observe_control(
        batch,
        sek,
        room,
        &author,
        Control {
            public_generation,
            public_observed_through: through,
            ..Control::default()
        },
    )
}

/// All authenticated promotion bodies raised the conservative maximum before this switch.
/// Only an already-covered adjacent prefix can advance; a legacy gap remains baseline work.
pub(in crate::node::channel) fn publish_public_generation(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    author: &Digest32,
    from: u64,
    through: u64,
) -> Result<()> {
    let old = control_in(batch, sek, room, author)?;
    if from == 0 || old.public_observed_through < from - 1 || old.public_observed_through >= through
    {
        return Ok(());
    }
    batch.require_schema(3)?;
    observe_control(
        batch,
        sek,
        room,
        author,
        Control {
            public_observed_through: through,
            ..Control::default()
        },
    )
}

/// Caller has authenticated this exact entry and publishes it in the same Batch. This helper
/// must never run on an unpublished promotion chunk. Bodyless gaps are caught up separately.
/// Returns the author's announced drive-key generation when this entry's floor raised it.
pub(in crate::node::channel) fn observe_public(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    entry: &crate::log::entry::Entry,
    current_epoch: u64,
) -> Result<Option<u64>> {
    if entry.skeleton.channel_id != *room {
        return Err(Error::MalformedAtRest("Session control room binding"));
    }
    observe_public_generation(batch, sek, room, entry, true)?;
    let author = entry.skeleton.author_id;
    let mut index = Write::open(batch, sek, room)?;
    let old = index
        .find(Tree::Controls, &hash_key(&author))?
        .map(|id| index.descriptor(id).and_then(|bytes| Control::read(&bytes)))
        .transpose()?
        .unwrap_or_default();
    let mut seen = Control::default();
    if old.through.checked_add(1) == Some(entry.skeleton.seq) {
        seen.through = entry.skeleton.seq;
    }
    if let Some(body) = &entry.payload {
        if body.as_slice() == super::super::private_session::support_body(room, &author) {
            seen.support = Some(entry.entry_hash());
        }
        if let Ok(message) = crate::group::message::GroupMessage::from_wire(body) {
            if message.header.channel_id == crate::node::drive::drive_channel(room)
                && message.header.author_id == author
                && message.header.epoch == entry.skeleton.epoch
            {
                seen.generation = Some(message.header.chain_id);
            }
        }
    }
    merge_control(&mut index, &author, seen)?;
    let (floors, announced) = super::floor_index::observe(&mut index, room, entry, current_epoch)?;
    index.seal()?;
    if floors {
        // A Session floor or its signed source changed: in this same transaction, the room's
        // private permission generation moves (`permission_generation`).
        raise_permission_generation(batch, room)?;
    }
    Ok(announced)
}

/// A committed fact that per-record private permission reads changed in `batch`'s transaction
/// (a Session floor or its signed source, `observe_public`; a per-record eligibility decision
/// completed, `governance::member_fold::advance_eligibility`): the room's private permission
/// generation moves with it, once per transaction that changed it.
pub(in crate::node::channel) fn raise_permission_generation(
    batch: &mut Batch<'_>,
    room: &Digest32,
) -> Result<()> {
    batch.update_meta(&permission_key(room), |was| {
        let was = was
            .and_then(|bytes| <[u8; 8]>::try_from(bytes).ok())
            .map_or(0, u64::from_be_bytes);
        Ok((was.wrapping_add(1).to_be_bytes().to_vec(), ()))
    })
}

fn permission_key(room: &Digest32) -> String {
    use std::fmt::Write as _;
    let mut key = String::with_capacity(96);
    key.push_str("room-private-permission/");
    for byte in room {
        let _ = write!(key, "{byte:02x}");
    }
    key
}

/// How many times a committed transaction changed a fact per-record private permission reads
/// besides membership, removal, readiness and the keyring (`raise_permission_generation`):
/// read with each room publication, it is part of what tells a connection's teller to decide
/// again what it may tell (`history_stream::pull` tell).
pub(in crate::node::channel) fn permission_generation(
    store: &crate::node::store::Store,
    room: &Digest32,
) -> Result<u64> {
    Ok(store
        .get_meta_prefix::<8>(&permission_key(room))?
        .map_or(0, u64::from_be_bytes))
}

fn candidate(saved: &Stored, id: u64) -> Option<Source> {
    let row = saved.row.as_ref()?;
    if !super::locality::candidate(&row.body) {
        return None;
    }
    Some(Source {
        position: Position {
            created: row.created_millis,
            private: true,
            order: id,
            hash: row.entry_hash,
        },
        author: row.author,
        id,
    })
}

fn row_body(saved: &Stored) -> Result<&str> {
    Ok(&saved
        .row
        .as_ref()
        .ok_or(Error::MalformedAtRest("Session candidate row missing"))?
        .body)
}

/// Called while the original PrivateSession record and any receiver-chain advancement are
/// still queued in this Batch. No reader can see a locator without the matching saved row.
pub(in crate::node::channel) fn put(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    id: u64,
    saved: &Stored,
) -> Result<()> {
    let cursor = expiry_cursor(
        batch.get_segment(room, SegmentKind::KeyMaterial, EXPIRY_CURSOR)?,
        sek,
    )?;
    let (_, age_key) = age(saved, id);
    let kind = u64::from(
        !saved
            .row
            .as_ref()
            .is_some_and(|row| crate::node::sessions::is_record(&row.body)),
    );
    if cursor.is_some_and(|cursor| {
        saved.arrival <= cursor.bound
            && (kind < cursor.kind
                || (kind == cursor.kind && cursor.after.is_some_and(|after| age_key <= after)))
    }) {
        batch.delete_segment(room, SegmentKind::KeyMaterial, EXPIRY_CURSOR)?;
    }
    let mut index = Write::open(batch, sek, room)?;
    index.header.activity_generation =
        index
            .header
            .activity_generation
            .checked_add(1)
            .ok_or(Error::MalformedAtRest(
                "Session activity revision exhausted",
            ))?;
    merge_control(
        &mut index,
        &saved.record.message.header.author_id,
        Control {
            generation: Some(saved.record.message.header.chain_id),
            ..Control::default()
        },
    )?;
    let hash = saved.record.hash();
    if id == 0 {
        return Err(Error::MalformedAtRest("private Session id is zero"));
    }
    if index
        .find(Tree::PrivateHash, &hash_key(&hash))?
        .is_some_and(|old| old != id)
    {
        return Err(Error::MalformedAtRest(
            "private Session hash has two locators",
        ));
    }
    let (tree, key) = age(saved, id);
    index.set(tree, key, Some(id))?;
    index.set(Tree::PrivateHash, hash_key(&hash), Some(id))?;
    index.set(Tree::PrivateArrival, arrival_key(id), Some(id))?;
    index.set(
        Tree::PrivateUnread,
        arrival_key(id),
        saved.row.is_none().then_some(id),
    )?;
    if let Some(row) = saved
        .row
        .as_ref()
        .filter(|r| crate::node::sessions::is_record(&r.body))
    {
        let key = refresh_key(&row.author, row.created_millis, &row.body);
        if index
            .find(Tree::RefreshRecords, &key)?
            .is_none_or(|old| old <= id)
        {
            index.set(Tree::RefreshRecords, key, Some(id))?;
        }
    }
    let session = candidate(saved, id);
    if let Some(source) = session {
        index.header.private_generation =
            index
                .header
                .private_generation
                .checked_add(1)
                .ok_or(Error::MalformedAtRest(
                    "Session candidate revision exhausted",
                ))?;
        let key = source.position.key();
        if let Some(old) = index.find(Tree::Candidates, &key)? {
            index.delete_descriptor(old)?;
        }
        let mut e = Encoder::new();
        source.put(&mut e);
        let descriptor = index.put_descriptor(&e.finish())?;
        index.set(Tree::Candidates, key, Some(descriptor))?;
    }
    if let Some(row) = saved
        .row
        .as_ref()
        .filter(|row| crate::node::drive::is_file_out(row))
    {
        index.set(Tree::Files, arrival_key(id), Some(id))?;
        if hash != row.entry_hash {
            return Err(Error::MalformedAtRest("Session file hash binding"));
        }
    }
    if let Some(row) = &saved.row {
        super::activity_index::put(&mut index, id, row)?;
    }
    index.seal()?;
    // The Session view learns which Session changed, in this transaction; its fold is not
    // restarted by it (ADR-056 D-1, D-2).
    if let Some(source) = session {
        super::locality::observe(batch, sek, room, source, row_body(saved)?, true)?;
    }
    let mut state = restart_in(batch, sek, room)?;
    state.next = state.next.max(
        id.checked_add(1)
            .ok_or(Error::MalformedAtRest("private Session id exhausted"))?,
    );
    if saved.row.is_none() {
        state.pending = true;
        state.pending_after = None;
        state.pending_through = state.next;
    }
    state.queue(batch, sek, room)
}

pub(in crate::node::channel) fn remove(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    id: u64,
    saved: &Stored,
) -> Result<()> {
    let mut index = Write::open(batch, sek, room)?;
    #[cfg(feature = "authority-candidate")]
    super::current_view::remove(&mut index, id, saved)?;
    super::activity_index::remove(&mut index, id)?;
    index.header.activity_generation =
        index
            .header
            .activity_generation
            .checked_add(1)
            .ok_or(Error::MalformedAtRest(
                "Session activity revision exhausted",
            ))?;
    let (tree, key) = age(saved, id);
    index.set(tree, key, None)?;
    index.set(Tree::PrivateHash, hash_key(&saved.record.hash()), None)?;
    index.set(Tree::PrivateArrival, arrival_key(id), None)?;
    index.set(Tree::PrivateUnread, arrival_key(id), None)?;
    index.set(Tree::Files, arrival_key(id), None)?;
    if let Some(row) = saved
        .row
        .as_ref()
        .filter(|r| crate::node::sessions::is_record(&r.body))
    {
        let key = refresh_key(&row.author, row.created_millis, &row.body);
        if index.find(Tree::RefreshRecords, &key)? == Some(id) {
            index.set(Tree::RefreshRecords, key, None)?;
        }
    }
    let session = candidate(saved, id);
    if let Some(source) = session {
        index.header.private_generation =
            index
                .header
                .private_generation
                .checked_add(1)
                .ok_or(Error::MalformedAtRest(
                    "Session candidate revision exhausted",
                ))?;
        let key = source.position.key();
        if let Some(old) = index.find(Tree::Candidates, &key)? {
            index.set(Tree::Candidates, key, None)?;
            index.delete_descriptor(old)?;
        }
    }
    index.seal()?;
    if let Some(source) = session {
        super::locality::observe(batch, sek, room, source, row_body(saved)?, false)?;
    }
    Ok(())
}

/// Arrival locators are sealed index data; callers bound body reads separately.
pub(in crate::node::channel) fn arrival_before(
    snapshot: &Snapshot,
    sek: &Sek,
    room: &Digest32,
    before: Option<u64>,
) -> Result<Option<u64>> {
    let Some(read) = Read::existing(snapshot, sek, room)? else {
        return Ok(None);
    };
    read.previous(Tree::PrivateArrival, before.map(arrival_key))
        .map(|p| p.map(|(_, id)| id))
}
