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
    let mut index = Write::open(batch, sek, room)?;
    index.header.private_author_ready = true;
    index.seal()?;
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

/// An original author's signed coordinates, never this carrier's arrival id or counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::node::channel) struct AuthorPosition {
    pub epoch: u64,
    pub generation: u64,
    pub iteration: u64,
}

/// The locator is local-only. Only `author`, `position` and the original hash may describe a
/// record on an author-scoped wire; `id` and the descriptor allocator never leave this node.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::node::channel) struct AuthorRecord {
    pub author: Digest32,
    pub position: AuthorPosition,
    pub id: u64,
    pub hash: Digest32,
}

impl AuthorRecord {
    fn original(
        room: &Digest32,
        id: u64,
        record: &crate::node::sessionstream::Record,
        hash: Digest32,
    ) -> Result<Self> {
        let channel = if record.uses_private_policy() {
            crate::node::drive::policy_drive_channel(room)
        } else {
            crate::node::drive::drive_channel(room)
        };
        if id == 0 || record.room != *room || record.message.header.channel_id != channel {
            return Err(Error::MalformedAtRest("private author record binding"));
        }
        let header = &record.message.header;
        Ok(Self {
            author: header.author_id,
            position: AuthorPosition {
                epoch: header.epoch,
                generation: header.chain_id,
                iteration: header.iteration,
            },
            id,
            hash,
        })
    }

    fn bytes(self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.array(7)
            .uint(1)
            .bytes(&self.author)
            .uint(self.position.epoch)
            .uint(self.position.generation)
            .uint(self.position.iteration)
            .uint(self.id)
            .bytes(&self.hash);
        e.finish()
    }

    fn read(bytes: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(bytes);
        if d.array()? != 7 || d.uint()? != 1 {
            return Err(Error::MalformedAtRest("private author descriptor version"));
        }
        let author = d
            .bytes()?
            .try_into()
            .map_err(|_| Error::MalformedAtRest("private author descriptor author"))?;
        let position = AuthorPosition {
            epoch: d.uint()?,
            generation: d.uint()?,
            iteration: d.uint()?,
        };
        let id = d.uint()?;
        let hash = d
            .bytes()?
            .try_into()
            .map_err(|_| Error::MalformedAtRest("private author descriptor hash"))?;
        d.finish()?;
        if id == 0 {
            return Err(Error::MalformedAtRest("private author descriptor locator"));
        }
        Ok(Self {
            author,
            position,
            id,
            hash,
        })
    }

    fn key(self) -> Key {
        author_position_key(&self.author, self.position)
    }
}

fn author_position_key(author: &Digest32, position: AuthorPosition) -> Key {
    let mut key = hash_key(author);
    key[32..40].copy_from_slice(&position.epoch.to_be_bytes());
    key[40..48].copy_from_slice(&position.generation.to_be_bytes());
    key[48..56].copy_from_slice(&position.iteration.to_be_bytes());
    key
}

/// No partial inventory is a negative answer. This readiness is deliberately independent of
/// the old private/metadata indexes and of room/public-chat readiness.
pub(in crate::node::channel) enum AuthorIndex<T> {
    Unready,
    Ready(T),
}

pub(in crate::node::channel) enum AuthorPage {
    /// Ascending signed position, strictly past this author's supplied position.
    After(AuthorPosition),
    /// Descending signed position, strictly before this author's supplied position.
    Before(AuthorPosition),
}

const AUTHOR_ROWS: usize = 64;
const AUTHOR_BYTES: usize = 1024 * 1024;

pub(in crate::node::channel) fn author_ready(
    snapshot: &Snapshot,
    sek: &Sek,
    room: &Digest32,
) -> Result<bool> {
    Ok(Read::existing(snapshot, sek, room)?.is_some_and(|read| read.header.private_author_ready))
}

fn ready_authors<'a>(
    snapshot: &'a Snapshot,
    sek: &'a Sek,
    room: &'a Digest32,
) -> Result<Option<Read<'a>>> {
    Ok(Read::existing(snapshot, sek, room)?.filter(|read| read.header.private_author_ready))
}

fn author_descriptor(read: &Read<'_>, key: Key, descriptor: u64) -> Result<AuthorRecord> {
    let record = AuthorRecord::read(&read.descriptor(descriptor)?)?;
    if record.key() != key {
        return Err(Error::MalformedAtRest(
            "private author descriptor coordinates",
        ));
    }
    Ok(record)
}

/// Authorize the requester under current private policy before selecting ciphertext.
pub(in crate::node::channel) fn author_latest(
    snapshot: &Snapshot,
    sek: &Sek,
    room: &Digest32,
    author: &Digest32,
) -> Result<AuthorIndex<Option<AuthorRecord>>> {
    let Some(read) = ready_authors(snapshot, sek, room)? else {
        return Ok(AuthorIndex::Unready);
    };
    let Some(descriptor) = read.find(Tree::PrivateAuthors, &hash_key(author))? else {
        return Ok(AuthorIndex::Ready(None));
    };
    let record = AuthorRecord::read(&read.descriptor(descriptor)?)?;
    if record.author != *author
        || read.find(Tree::PrivateAuthorRecords, &record.key())? != Some(descriptor)
    {
        return Err(Error::MalformedAtRest("private author tip binding"));
    }
    Ok(AuthorIndex::Ready(Some(record)))
}

/// Oldest retained original for one authorized author, using one bounded index seek.
pub(in crate::node::channel) fn author_oldest(
    snapshot: &Snapshot,
    sek: &Sek,
    room: &Digest32,
    author: &Digest32,
    epoch: u64,
) -> Result<AuthorIndex<Option<AuthorRecord>>> {
    let Some(read) = ready_authors(snapshot, sek, room)? else {
        return Ok(AuthorIndex::Unready);
    };
    let start = author_position_key(
        author,
        AuthorPosition {
            epoch,
            generation: 0,
            iteration: 0,
        },
    );
    let first = match read.find(Tree::PrivateAuthorRecords, &start)? {
        Some(descriptor) => Some((start, descriptor)),
        None => read.next(Tree::PrivateAuthorRecords, Some(start))?,
    };
    let Some((key, descriptor)) = first else {
        return Ok(AuthorIndex::Ready(None));
    };
    if &key[..32] != author || key[32..40] != epoch.to_be_bytes() {
        return Ok(AuthorIndex::Ready(None));
    }
    Ok(AuthorIndex::Ready(Some(author_descriptor(
        &read, key, descriptor,
    )?)))
}

pub(in crate::node::channel) fn author_records(
    snapshot: &Snapshot,
    sek: &Sek,
    room: &Digest32,
    author: &Digest32,
    page: AuthorPage,
    limit: usize,
) -> Result<AuthorIndex<Vec<AuthorRecord>>> {
    let Some(read) = ready_authors(snapshot, sek, room)? else {
        return Ok(AuthorIndex::Unready);
    };
    let (forward, mut cursor) = match page {
        AuthorPage::After(position) => (true, author_position_key(author, position)),
        AuthorPage::Before(position) => (false, author_position_key(author, position)),
    };
    let mut out = Vec::with_capacity(limit.min(AUTHOR_ROWS));
    for _ in 0..limit.min(AUTHOR_ROWS) {
        let next = if forward {
            read.next(Tree::PrivateAuthorRecords, Some(cursor))?
        } else {
            read.previous(Tree::PrivateAuthorRecords, Some(cursor))?
        };
        let Some((key, descriptor)) = next else {
            break;
        };
        if &key[..32] != author {
            break;
        }
        out.push(author_descriptor(&read, key, descriptor)?);
        cursor = key;
    }
    Ok(AuthorIndex::Ready(out))
}

pub(in crate::node::channel) fn author_exact(
    snapshot: &Snapshot,
    sek: &Sek,
    room: &Digest32,
    author: &Digest32,
    position: AuthorPosition,
) -> Result<AuthorIndex<Option<AuthorRecord>>> {
    let Some(read) = ready_authors(snapshot, sek, room)? else {
        return Ok(AuthorIndex::Unready);
    };
    let key = author_position_key(author, position);
    let record = read
        .find(Tree::PrivateAuthorRecords, &key)?
        .map(|descriptor| author_descriptor(&read, key, descriptor))
        .transpose()?;
    Ok(AuthorIndex::Ready(record))
}

/// Conservative retirement proof, not a decoded/readable-body test. Ready(true) means no
/// retained original ciphertext remains for this author's exact epoch and generation,
/// including unread originals. Ready(false) and Unready cannot justify retiring a delivery.
/// This includes skipped legacy coordinate conflicts: those have separate retention-only
/// locators, never served as author records. Native expiry removes originals and their
/// locators atomically; deferred expiry keeps deliveries conservatively rather than turning
/// a pending sweep into a false absence.
pub(in crate::node::channel) fn author_generation_empty(
    snapshot: &Snapshot,
    sek: &Sek,
    room: &Digest32,
    author: &Digest32,
    epoch: u64,
    generation: u64,
) -> Result<AuthorIndex<bool>> {
    let Some(read) = ready_authors(snapshot, sek, room)? else {
        return Ok(AuthorIndex::Unready);
    };
    let mut upper = author_position_key(
        author,
        AuthorPosition {
            epoch,
            generation,
            iteration: u64::MAX,
        },
    );
    // Every actual coordinate key has an all-zero final suffix. This exclusive upper
    // bound includes iteration u64::MAX without overflowing generation, epoch or author.
    upper[56..].fill(0xff);
    let last = read.previous(Tree::PrivateAuthorRecords, Some(upper))?;
    if last.is_some_and(|(key, _)| key[..48] == upper[..48]) {
        return Ok(AuthorIndex::Ready(false));
    }
    // Stored ids are nonzero, so this exclusive lower bound includes every conflict.
    let lower = conflict_key(author, epoch, generation, 0);
    let conflict = read.next(Tree::Controls, Some(lower))?;
    Ok(AuthorIndex::Ready(
        conflict.is_none_or(|(key, _)| key[..56] != lower[..56]),
    ))
}

// Controls' original author keys have an all-zero suffix. This disjoint namespace holds
// one exact locator per skipped primary original, not a control or a selectable author row.
fn conflict_key(author: &Digest32, epoch: u64, generation: u64, id: u64) -> Key {
    let mut key = hash_key(author);
    key[32..40].copy_from_slice(b"pvtcf001");
    key[40..48].copy_from_slice(&epoch.to_be_bytes());
    key[48..56].copy_from_slice(&generation.to_be_bytes());
    key[56..64].copy_from_slice(&id.to_be_bytes());
    key
}

fn conflict_in(index: &Write<'_, '_>, record: AuthorRecord) -> Result<Option<u64>> {
    let key = conflict_key(
        &record.author,
        record.position.epoch,
        record.position.generation,
        record.id,
    );
    let descriptor = index.find(Tree::Controls, &key)?;
    if let Some(descriptor) = descriptor {
        if AuthorRecord::read(&index.descriptor(descriptor)?)? != record {
            return Err(Error::MalformedAtRest("private conflict locator binding"));
        }
    }
    Ok(descriptor)
}

fn put_conflict(index: &mut Write<'_, '_>, record: AuthorRecord) -> Result<()> {
    if conflict_in(index, record)?.is_some() {
        return Ok(());
    }
    let descriptor = index.put_descriptor(&record.bytes())?;
    index.set(
        Tree::Controls,
        conflict_key(
            &record.author,
            record.position.epoch,
            record.position.generation,
            record.id,
        ),
        Some(descriptor),
    )
}

fn remove_conflict(index: &mut Write<'_, '_>, record: AuthorRecord) -> Result<()> {
    let Some(descriptor) = conflict_in(index, record)? else {
        return Ok(());
    };
    index.set(
        Tree::Controls,
        conflict_key(
            &record.author,
            record.position.epoch,
            record.position.generation,
            record.id,
        ),
        None,
    )?;
    index.delete_descriptor(descriptor)
}

fn put_author(index: &mut Write<'_, '_>, record: AuthorRecord) -> Result<()> {
    // Upgrading a skipped original after the first expires must not promote it. Only an
    // explicit native rebuild can reconsider originals that lost their first-coordinate tie.
    if conflict_in(index, record)?.is_some() {
        return Ok(());
    }
    let key = record.key();
    let descriptor = match index.find(Tree::PrivateAuthorRecords, &key)? {
        Some(descriptor) => {
            let first = AuthorRecord::read(&index.descriptor(descriptor)?)?;
            if first.key() != key {
                return Err(Error::MalformedAtRest(
                    "private author descriptor coordinates",
                ));
            }
            // Legacy admission can retain different signed originals at one coordinate.
            // Keep the first selectable locator without replacing its original or poisoning
            // the room. The later original gets only a retention-presence locator so its
            // ciphertext still prevents premature retirement of a sealed delivery.
            if first != record {
                return put_conflict(index, record);
            }
            descriptor
        }
        None => {
            let descriptor = index.put_descriptor(&record.bytes())?;
            index.set(Tree::PrivateAuthorRecords, key, Some(descriptor))?;
            descriptor
        }
    };
    let author_key = hash_key(&record.author);
    let latest = index
        .find(Tree::PrivateAuthors, &author_key)?
        .map(|id| AuthorRecord::read(&index.descriptor(id)?))
        .transpose()?;
    if let Some(latest) = latest {
        if latest.author != record.author {
            return Err(Error::MalformedAtRest("private author tip binding"));
        }
        if latest.position >= record.position {
            return Ok(());
        }
    }
    index.set(Tree::PrivateAuthors, author_key, Some(descriptor))
}

fn remove_author(index: &mut Write<'_, '_>, record: AuthorRecord) -> Result<()> {
    remove_conflict(index, record)?;
    let key = record.key();
    let Some(descriptor) = index.find(Tree::PrivateAuthorRecords, &key)? else {
        // This original may be unvisited migration work, or an unindexed legacy conflict
        // whose first original has already expired. Neither owns an author locator.
        return Ok(());
    };
    let first = AuthorRecord::read(&index.descriptor(descriptor)?)?;
    if first.key() != key {
        return Err(Error::MalformedAtRest(
            "private author descriptor coordinates",
        ));
    }
    if first != record {
        return Ok(());
    }
    let author_key = hash_key(&record.author);
    if index.find(Tree::PrivateAuthors, &author_key)? == Some(descriptor) {
        let previous = match index.previous(Tree::PrivateAuthorRecords, Some(key))? {
            Some((key, id)) if key[..32] == record.author => Some(id),
            _ => None,
        };
        index.set(Tree::PrivateAuthors, author_key, previous)?;
    }
    index.set(Tree::PrivateAuthorRecords, key, None)?;
    index.delete_descriptor(descriptor)
}

/// One native maintenance quantum, never called by a read selector. Its progress and every
/// derived locator are queued in the caller's Batch; only that Batch's commit publishes them.
/// It reads at most 64 existing sealed originals and 1 MiB, without opening cached Session
/// plaintext or modifying the old restart/arrival/receiver state.
pub(in crate::node::channel) fn advance_author_index(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
) -> Result<bool> {
    let index = Write::open(batch, sek, room)?;
    if index.header.private_author_ready {
        return Ok(true);
    }
    let mut after = index.header.private_author_after;
    drop(index);
    let mut records = Vec::with_capacity(AUTHOR_ROWS);
    let mut bytes = 0usize;
    let mut complete = false;
    for _ in 0..AUTHOR_ROWS {
        let Some(id) = batch.segment_id_after(room, SegmentKind::PrivateSession, after)? else {
            complete = true;
            break;
        };
        let size = batch
            .segment_stored_bytes(room, SegmentKind::PrivateSession, id)?
            .ok_or(Error::MalformedAtRest(
                "private author migration source missing",
            ))?;
        if size > AUTHOR_BYTES {
            return Err(Error::MalformedAtRest(
                "private author migration source size",
            ));
        }
        if bytes.saturating_add(size) > AUTHOR_BYTES {
            break;
        }
        bytes += size;
        let segment = batch
            .get_segment_bounded(
                room,
                SegmentKind::PrivateSession,
                id,
                2 * crate::node::sessionstream::MAX_RECORD,
            )?
            .ok_or(Error::MalformedAtRest(
                "private author migration source missing",
            ))?;
        let plaintext = open_segment(sek, SegmentKind::PrivateSession, id, &segment)?;
        let mut d = Decoder::new(&plaintext);
        if !matches!(
            (d.array()?, d.uint()?),
            (4, 1) | (7, 2) | (8, 3) | (8, 4) | (9, 5)
        ) {
            return Err(Error::MalformedAtRest(
                "private author migration source version",
            ));
        }
        let original = crate::node::sessionstream::Record::read(d.bytes()?)?;
        records.push(AuthorRecord::original(
            room,
            id,
            &original,
            original.hash(),
        )?);
        after = Some(id);
    }
    let mut index = Write::open(batch, sek, room)?;
    for record in records {
        put_author(&mut index, record)?;
    }
    index.header.private_author_after = after;
    index.header.private_author_ready = complete;
    index.seal()?;
    Ok(complete)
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
}
impl Control {
    fn read(bytes: &[u8]) -> Result<Self> {
        let mut d = crate::cbor::Decoder::new(bytes);
        if d.array()? != 4 || d.uint()? != 1 {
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
        d.finish()?;
        Ok(Self {
            generation,
            support,
            through,
        })
    }
    fn bytes(self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.array(4)
            .uint(1)
            .array(usize::from(self.generation.is_some()));
        if let Some(generation) = self.generation {
            e.uint(generation);
        }
        e.bytes(self.support.as_ref().map_or(&[][..], |h| &h[..]))
            .uint(self.through);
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
    };
    if old.generation == merged.generation
        && old.support == merged.support
        && old.through == merged.through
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
    put_author(
        &mut index,
        AuthorRecord::original(room, id, &saved.record, hash)?,
    )?;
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
    let hash = saved.record.hash();
    remove_author(
        &mut index,
        AuthorRecord::original(room, id, &saved.record, hash)?,
    )?;
    let (tree, key) = age(saved, id);
    index.set(tree, key, None)?;
    index.set(Tree::PrivateHash, hash_key(&hash), None)?;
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
