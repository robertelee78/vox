//! A local author's current Session selection. This is not an arrival-order
//! fold over other authors. Original appends update it with the signed record;
//! the author's native Drive preparation also selects retained active inputs.
//! The entries are locators, not permissions; the private server opens and
//! authorizes each selected record.
use super::super::private_session::Stored;
use super::super::ChannelState;
use super::activity_index::{self, member_key, Kind};
use super::activity_state::ActivityTree;
use super::record::{Descriptor, Key, Part, Source};
use super::storage::{Read, Tree, Write};
use crate::atrest::sek::Sek;
use crate::atrest::store::{open_segment, SegmentKind};
use crate::error::{Error, Result};
use crate::hash::Digest32;
use crate::log::entry::Entry;
use crate::log::history::SignedEntryKind;
use crate::node::channel::pending_session::EndSelector;
use crate::node::store::{Batch, Snapshot, Store};
use vox_agentcomms::envelope::{Envelope, SESSION, SESSION_END};

const INDEX: Tree = Tree::CurrentByAuthor;
// The first three runs are the directory. Read openings before requests,
// and all pending occurrences before a sibling's potentially long turn.
const OPEN: u8 = 1;
const WAITING: u8 = 2;
const TURN: u8 = 3;
const METADATA: u8 = 4;
const PART: u8 = 5;
const DECIDED: u8 = 6;
// Point-only locators sit beyond the page walk's terminal DECIDED run.
const PACKAGE: u8 = 7;
const RETAINED_FLOOR: u8 = 8;
const GENERATION_PACKAGE: u8 = 9;

fn retained_floor_key(key: &crate::node::drive::SessionFloorKey) -> Key {
    let scope = crate::hash::sha256_concat(&[
        b"vox/current-retained-floor/v1",
        &key.0,
        &key.1,
        &key.2.to_be_bytes(),
        &key.3.to_be_bytes(),
    ]);
    self::key(RETAINED_FLOOR, &scope, 0)
}

/// A local operation receipt, never an entitlement or a key. Its binding
/// includes the live witness's control frontier and the actual retained key.
pub(in crate::node::channel) fn remember_floor(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    key: &crate::node::drive::SessionFloorKey,
    binding: &Digest32,
) -> Result<()> {
    let key = retained_floor_key(key);
    let mut index = Write::open(batch, sek, room)?;
    if let Some(id) = index.find(INDEX, &key)? {
        if index.descriptor(id)?.as_slice() == binding {
            return Ok(());
        }
        index.replace_descriptor(id, binding)?;
    } else {
        let id = index.put_descriptor(binding)?;
        index.set(INDEX, key, Some(id))?;
    }
    index.seal()
}

pub(in crate::node::channel) fn remembers_floor(
    transaction: super::super::entry_store::Transaction<'_, '_>,
    sek: &Sek,
    room: &Digest32,
    key: &crate::node::drive::SessionFloorKey,
    binding: &Digest32,
) -> Result<bool> {
    use super::super::entry_store::Transaction;
    let key = retained_floor_key(key);
    let bytes = match transaction {
        Transaction::Snapshot(snapshot) => {
            let Some(read) = Read::existing(snapshot, sek, room)? else {
                return Ok(false);
            };
            read.find(INDEX, &key)?
                .map(|id| read.descriptor(id))
                .transpose()?
        }
        Transaction::Batch(batch) => super::storage::find_in(batch, sek, room, INDEX, &key)?
            .map(|id| super::storage::descriptor_in(batch, sek, room, id))
            .transpose()?,
    };
    Ok(bytes.is_some_and(|bytes| bytes.as_slice() == binding))
}

fn key(kind: u8, scope: &Digest32, position: u64) -> Key {
    let mut k = [0; 64];
    k[0] = kind;
    k[1..33].copy_from_slice(scope);
    k[33..41].copy_from_slice(&position.to_be_bytes());
    k
}

/// Called only for an original native Drive KeyPackage in its public append batch.
pub(in crate::node::channel) fn released_package(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    entry: &Entry,
    generation: u64,
) -> Result<()> {
    let recipient = entry
        .skeleton
        .v2
        .as_ref()
        .filter(|header| header.kind == SignedEntryKind::KeyPackage)
        .and_then(|header| header.recipient)
        .ok_or(Error::MalformedAtRest("current Drive package header"))?;
    let mut index = Write::open(batch, sek, room)?;
    let key = key(PACKAGE, &recipient, 0);
    let mut encoded = crate::cbor::Encoder::new();
    encoded.array(2).uint(entry.skeleton.seq).uint(generation);
    let encoded = encoded.finish();
    if let Some(id) = index.find(INDEX, &key)? {
        index.replace_descriptor(id, &encoded)?;
    } else {
        let id = index.put_descriptor(&encoded)?;
        index.set(INDEX, key, Some(id))?;
    }
    // Keep the latest release above, and the original release for each Drive
    // generation. A later unrelated holder's withdrawal must not erase the
    // only native transport an offline, continuously entitled reader can open.
    let generation_key = self::key(GENERATION_PACKAGE, &recipient, generation);
    if index.find(INDEX, &generation_key)?.is_none() {
        let id = index.put_descriptor(&encoded)?;
        index.set(INDEX, generation_key, Some(id))?;
    }
    index.seal()
}

/// Select the original release without walking public or private history.
pub(in crate::node::channel) fn package(
    snapshot: &Snapshot,
    sek: &Sek,
    room: &Digest32,
    recipient: &Digest32,
) -> Result<Option<(u64, u64)>> {
    let Some(read) = Read::existing(snapshot, sek, room)? else {
        return Ok(None);
    };
    let Some(id) = read.find(INDEX, &key(PACKAGE, recipient, 0))? else {
        return Ok(None);
    };
    let bytes = read.descriptor(id)?;
    let mut d = crate::cbor::Decoder::new(&bytes);
    if d.array()? != 2 {
        return Err(Error::MalformedAtRest("current Drive package locator"));
    }
    let value = (d.uint()?, d.uint()?);
    d.finish()?;
    Ok(Some(value))
}

/// Exact-generation lookup; absence is not permission to synthesize a release.
pub(in crate::node::channel) fn generation_package(
    snapshot: &Snapshot,
    sek: &Sek,
    room: &Digest32,
    recipient: &Digest32,
    generation: u64,
) -> Result<Option<u64>> {
    let Some(read) = Read::existing(snapshot, sek, room)? else {
        return Ok(None);
    };
    let Some(id) = read.find(INDEX, &key(GENERATION_PACKAGE, recipient, generation))? else {
        return Ok(None);
    };
    let bytes = read.descriptor(id)?;
    let mut d = crate::cbor::Decoder::new(&bytes);
    if d.array()? != 2 {
        return Err(Error::MalformedAtRest("current Drive package locator"));
    }
    let seq = d.uint()?;
    if d.uint()? != generation {
        return Err(Error::MalformedAtRest("current Drive package generation"));
    }
    d.finish()?;
    Ok(Some(seq))
}

/// Select only the already-published local author's active metadata and unresolved
/// occurrences. The old native writer did not maintain CurrentByAuthor. Its existing
/// live indexes supply exact signed locators without opening ended Sessions or walking
/// activity history. This neither reauthors records nor supplies keys or permissions.
pub(in crate::node::channel) fn bootstrap(
    store: &Store,
    sek: &Sek,
    room: &Digest32,
    author: &Digest32,
    retained: impl Fn(&Stored) -> Result<bool>,
) -> Result<()> {
    let snapshot = store.snapshot()?;
    let Some(read) = Read::existing(&snapshot, sek, room)? else {
        return Ok(());
    };
    if !read.header.ready
        || !read.header.locality
        || !read.header.activity.caught_up()
        || !read.activity_authored()
        || read.next(Tree::MetadataDirty, None)?.is_some()
    {
        return Ok(());
    }
    let Some(root) = read.find(Tree::ChronOpenSessions, &activity_index::hash_key(author))? else {
        return Ok(());
    };
    // Original appends maintain these locators from now on. An unchanged active
    // view needs no writer and no private-body reads, including on repeated Drive
    // preparation after restart. The repair below publishes all additions atomically.
    if !bootstrap_needed(&read, root, author)? {
        return Ok(());
    }
    let mut batch = store.batch()?;
    batch.derived();
    let mut index = Write::open(&mut batch, sek, room)?;
    let mut changed = false;
    let mut after = None;
    while let Some((position, id)) = read.nested_next(root, after)? {
        after = Some(position);
        let bytes = read.descriptor(id)?;
        let mut d = crate::cbor::Decoder::new(&bytes);
        let row = Descriptor::read(&mut d)?;
        d.finish()?;
        if row.node != *author || row.position.key() != position || row.ended.is_some() {
            return Err(Error::MalformedAtRest("current Session bootstrap opening"));
        }
        if !row.opening.position.private {
            continue;
        }
        let group = activity_index::group(&row.id, author);
        let first = record(&snapshot, sek, room, row.opening.id)?;
        if !source_matches(&first, row.opening, &row.id) || !retained(&first)? {
            continue;
        }
        let opening_key = key(OPEN, &group, 0);
        if index.find(INDEX, &opening_key)?.is_none() {
            index.set(INDEX, opening_key, Some(row.opening.id))?;
            changed = true;
        }
        // Each field can select a different original metadata bundle. Follow only its
        // exact part directory, never all metadata events of this active Session.
        for source in std::iter::once(row.opening).chain(
            [row.name, row.harness, row.cwd]
                .into_iter()
                .flatten()
                .map(|field| field.envelope.first),
        ) {
            if !source.position.private
                || index
                    .find(INDEX, &key(METADATA, &group, source.id))?
                    .is_some()
            {
                continue;
            }
            let saved = record(&snapshot, sek, room, source.id)?;
            if !source_matches(&saved, source, &row.id) || !retained(&saved)? {
                continue;
            }
            let body = &saved
                .row
                .as_ref()
                .ok_or(Error::MalformedAtRest("current Session bootstrap metadata"))?
                .body;
            if !Envelope::parse(body).is_ok_and(|env| env.kind == SESSION) {
                continue;
            }
            index.set(INDEX, key(METADATA, &group, source.id), Some(source.id))?;
            changed = true;
            let mut part_after = None;
            while let Some((position, id)) = read.next(
                Tree::Parts,
                part_after.or_else(|| Some(Part::key(&source.position.hash, 0))),
            )? {
                if position[..32] != source.position.hash {
                    break;
                }
                part_after = Some(position);
                let bytes = read.descriptor(id)?;
                let mut d = crate::cbor::Decoder::new(&bytes);
                let part = Part::read(&mut d)?;
                d.finish()?;
                if position != Part::key(&source.position.hash, part.offset) {
                    return Err(Error::MalformedAtRest("current Session bootstrap part"));
                }
                let saved = record(&snapshot, sek, room, part.source.id)?;
                if source_matches(&saved, part.source, &row.id) && retained(&saved)? {
                    index.set(
                        INDEX,
                        key(METADATA, &group, part.source.id),
                        Some(part.source.id),
                    )?;
                }
            }
        }
        let mut pending_after = Some(activity_index::hash_key(&group));
        while let Some((position, _)) =
            read.activity_next(ActivityTree::RawPending, pending_after)?
        {
            if position[..32] != group {
                break;
            }
            pending_after = Some(position);
            let mut global = position;
            global[..32].fill(0);
            let id = read
                .find(Tree::ActivityCreated, &global)?
                .ok_or(Error::MalformedAtRest("current Session bootstrap pending"))?;
            let fact = activity_index::fact(&read, id)?;
            if fact.group() != group {
                return Err(Error::MalformedAtRest(
                    "current Session bootstrap occurrence",
                ));
            }
            let Some(occurrence) = fact.association.filter(|_| {
                matches!(fact.kind, Kind::Approval | Kind::Question) && fact.answerable
            }) else {
                continue;
            };
            if index.find(INDEX, &key(PART, &occurrence, id))?.is_some() {
                continue;
            }
            let saved = record(&snapshot, sek, room, id)?;
            if saved.record.hash() != fact.hash || !retained(&saved)? {
                continue;
            }
            if fact.part.is_none_or(|(number, _)| number == 1) {
                index.set(INDEX, key(WAITING, &occurrence, 0), Some(id))?;
            }
            index.set(INDEX, key(PART, &occurrence, id), Some(id))?;
            changed = true;
        }
    }
    if changed {
        index.seal()?;
        batch.commit()?;
    }
    Ok(())
}

/// Runtime progress over the local author's active metadata, never a history receipt.
#[derive(Clone, Default)]
pub(in crate::node::channel) struct RefreshCursor {
    started: bool,
    after: Option<Key>,
    selected: Option<Descriptor>,
    field: usize,
}

pub(in crate::node::channel) struct RefreshSource {
    source: Source,
    session: String,
    position: Key,
    parts: Option<u64>,
    pub opening: bool,
}

pub(in crate::node::channel) enum RefreshNext {
    Source(std::sync::Arc<RefreshSource>),
    Progressed,
    Complete,
    Waiting,
}

pub(in crate::node::channel) fn refresh_ready(
    snapshot: &Snapshot,
    sek: &Sek,
    room: &Digest32,
) -> Result<bool> {
    let Some(read) = Read::existing(snapshot, sek, room)? else {
        return Ok(false);
    };
    Ok(read.header.ready
        && read.header.locality
        && read
            .header
            .published
            .is_some_and(|(_, private)| private == read.header.private_generation)
        && read.next(Tree::MetadataDirty, None)?.is_none())
}

/// Public originals retain their existing migration stage. This selector visits only
/// current private opening/field originals, not the private transcript catalog.
pub(in crate::node::channel) fn refresh_next(
    snapshot: &Snapshot,
    sek: &Sek,
    room: &Digest32,
    author: &Digest32,
    through: u64,
    cursor: &mut RefreshCursor,
) -> Result<RefreshNext> {
    if !cursor.started {
        if !refresh_ready(snapshot, sek, room)? {
            return Ok(RefreshNext::Waiting);
        }
        cursor.started = true;
    }
    let read = Read::open(snapshot, sek, room)?;
    if let Some(row) = &cursor.selected {
        let fields = [row.name, row.harness, row.cwd];
        let sources = [
            Some(row.opening),
            row.name.map(|field| field.envelope.first),
            row.harness.map(|field| field.envelope.first),
            row.cwd.map(|field| field.envelope.first),
        ];
        if cursor.field < sources.len() {
            let field = cursor.field;
            cursor.field += 1;
            if let Some(source) = sources[field].filter(|source| {
                source.position.private
                    && source.id < through
                    && !sources[..field].contains(&Some(*source))
            }) {
                if field == 0
                    && read
                        .find(
                            INDEX,
                            &key(OPEN, &activity_index::group(&row.id, author), 0),
                        )?
                        .is_none()
                {
                    // An active private descriptor without its native current
                    // locator is unfinished bootstrap, not an empty current set.
                    cursor.field = field;
                    return Ok(RefreshNext::Waiting);
                }
                let parts = fields
                    .into_iter()
                    .flatten()
                    .find(|field| field.envelope.first == source)
                    .map(|field| field.envelope.parts);
                return Ok(RefreshNext::Source(std::sync::Arc::new(RefreshSource {
                    source,
                    session: row.id.clone(),
                    position: row.position.key(),
                    parts,
                    opening: field == 0,
                })));
            }
            return Ok(RefreshNext::Progressed);
        }
        cursor.selected = None;
    }
    let Some(root) = read.find(Tree::ChronOpenSessions, &activity_index::hash_key(author))? else {
        return Ok(RefreshNext::Complete);
    };
    let Some((position, id)) = read.nested_next(root, cursor.after)? else {
        return Ok(RefreshNext::Complete);
    };
    cursor.after = Some(position);
    let bytes = read.descriptor(id)?;
    let mut decoder = crate::cbor::Decoder::new(&bytes);
    let row = Descriptor::read(&mut decoder)?;
    decoder.finish()?;
    if row.node != *author || row.position.key() != position || row.ended.is_some() {
        return Err(Error::MalformedAtRest("current refresh opening binding"));
    }
    cursor.selected = Some(row);
    cursor.field = 0;
    Ok(RefreshNext::Progressed)
}

impl RefreshSource {
    pub fn session(&self) -> &str {
        &self.session
    }

    pub fn parts(&self) -> Option<u64> {
        self.parts
    }

    /// A yielded refresh must not resurrect an opening the author has since ended.
    pub fn active(&self, snapshot: &Snapshot, sek: &Sek, room: &Digest32) -> Result<bool> {
        let read = Read::open(snapshot, sek, room)?;
        let group = activity_index::hash_key(&crate::hash::sha256_concat(&[
            b"vox/session-projection/id/v1",
            &self.source.author,
            self.session.as_bytes(),
        ]));
        let Some(id) = read.find(Tree::Groups, &group)? else {
            return Ok(false);
        };
        let bytes = read.descriptor(id)?;
        let mut decoder = crate::cbor::Decoder::new(&bytes);
        let row = Descriptor::read(&mut decoder)?;
        decoder.finish()?;
        Ok(row.node == self.source.author
            && row.id == self.session
            && row.position.key() == self.position
            && row.ended.is_none()
            && read
                .find(
                    INDEX,
                    &key(
                        OPEN,
                        &activity_index::group(&self.session, &self.source.author),
                        0,
                    ),
                )?
                .is_some())
    }

    pub fn record(
        &self,
        snapshot: &Snapshot,
        sek: &Sek,
        room: &Digest32,
        number: u64,
        after: &mut Option<Key>,
    ) -> Result<Stored> {
        let source = if number == 1 {
            self.source
        } else {
            let read = Read::open(snapshot, sek, room)?;
            let first = self.source.position.hash;
            let Some((key, id)) =
                read.next(Tree::Parts, (*after).or(Some(Part::key(&first, 0))))?
            else {
                return Err(Error::StreamRefused(
                    super::super::session_projection::floor_index::REFRESHING,
                ));
            };
            if key[..32] != first {
                return Err(Error::StreamRefused(
                    super::super::session_projection::floor_index::REFRESHING,
                ));
            }
            let bytes = read.descriptor(id)?;
            let mut decoder = crate::cbor::Decoder::new(&bytes);
            let part = Part::read(&mut decoder)?;
            decoder.finish()?;
            if key != Part::key(&first, part.offset)
                || part.number != number
                || part.source.author != self.source.author
                || !part.source.position.private
            {
                return Err(Error::MalformedAtRest("current refresh part binding"));
            }
            *after = Some(key);
            part.source
        };
        let saved = record(snapshot, sek, room, source.id)?;
        if !source_matches(&saved, source, &self.session) {
            return Err(Error::MalformedAtRest("current refresh source binding"));
        }
        Ok(saved)
    }
}
fn bootstrap_needed(read: &Read<'_>, root: u64, author: &Digest32) -> Result<bool> {
    let mut after = None;
    while let Some((position, id)) = read.nested_next(root, after)? {
        after = Some(position);
        let bytes = read.descriptor(id)?;
        let mut d = crate::cbor::Decoder::new(&bytes);
        let row = Descriptor::read(&mut d)?;
        d.finish()?;
        if row.node != *author || row.position.key() != position || row.ended.is_some() {
            return Err(Error::MalformedAtRest("current Session bootstrap opening"));
        }
        if !row.opening.position.private {
            continue;
        }
        let group = activity_index::group(&row.id, author);
        if read.find(INDEX, &key(OPEN, &group, 0))?.is_none() {
            return Ok(true);
        }
        for source in std::iter::once(row.opening).chain(
            [row.name, row.harness, row.cwd]
                .into_iter()
                .flatten()
                .map(|field| field.envelope.first),
        ) {
            if source.position.private
                && read
                    .find(INDEX, &key(METADATA, &group, source.id))?
                    .is_none()
            {
                return Ok(true);
            }
        }
        let mut pending_after = Some(activity_index::hash_key(&group));
        while let Some((position, _)) =
            read.activity_next(ActivityTree::RawPending, pending_after)?
        {
            if position[..32] != group {
                break;
            }
            pending_after = Some(position);
            let mut global = position;
            global[..32].fill(0);
            let id = read
                .find(Tree::ActivityCreated, &global)?
                .ok_or(Error::MalformedAtRest("current Session bootstrap pending"))?;
            let fact = activity_index::fact(read, id)?;
            if fact.group() != group {
                return Err(Error::MalformedAtRest(
                    "current Session bootstrap occurrence",
                ));
            }
            if let Some(occurrence) = fact
                .association
                .filter(|_| matches!(fact.kind, Kind::Approval | Kind::Question) && fact.answerable)
            {
                if read.find(INDEX, &key(PART, &occurrence, id))?.is_none() {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

fn source_matches(saved: &Stored, source: Source, session: &str) -> bool {
    saved.record.hash() == source.position.hash
        && saved.record.message.header.author_id == source.author
        && saved.record.legacy_entry().is_none()
        && saved.row.as_ref().is_some_and(|row| {
            row.entry_hash == source.position.hash
                && row.author == source.author
                && row.created_millis == source.position.created
                && row.session_id == session
        })
}

fn record(snapshot: &Snapshot, sek: &Sek, room: &Digest32, id: u64) -> Result<Stored> {
    let segment = snapshot
        .get_segment_bounded(
            room,
            SegmentKind::PrivateSession,
            id,
            2 * crate::node::sessionstream::MAX_RECORD,
        )?
        .ok_or(Error::MalformedAtRest("current Session opening missing"))?;
    Stored::read(&open_segment(
        sek,
        SegmentKind::PrivateSession,
        id,
        &segment,
    )?)
}

// Connection-local progress only: active-opening position, pending position within
// that opening's group, and that group. Never serialized or used as a history cursor.
type HintCursor = (Option<Key>, Option<Key>, Option<Digest32>);

impl ChannelState {
    /// Reader-known originals only. One hint leaves room for every bounded native
    /// resolution part; no history-sized list or attempted-hash set is held.
    pub(crate) fn private_reconcile_hints(
        &self,
        store: &Store,
        author: &Digest32,
        cursor: HintCursor,
    ) -> Result<Option<(Vec<Digest32>, Option<HintCursor>)>> {
        let view = self
            .entries
            .render_view(store, &self.sek, &self.channel_id)?;
        let (known, refreshing) = self.drive_from_known_view(&view)?;
        if !known.contains(author) || refreshing.contains(author) || self.has_left(author) {
            return Ok(None);
        }
        let Some(read) = Read::existing(view.snapshot(), &self.sek, &self.channel_id)? else {
            return Ok(None);
        };
        if !read.header.ready
            || !read.header.locality
            || !read.header.activity.caught_up()
            || !read.activity_authored()
            || read.next(Tree::MetadataDirty, None)?.is_some()
        {
            return Ok(None);
        }
        let root = read
            .find(Tree::ChronOpenSessions, &activity_index::hash_key(author))?
            .unwrap_or(0);
        let mut cursor = cursor;
        let mut hashes = Vec::with_capacity(crate::node::sessionstream::current::RECONCILE_HINTS);
        // One looking quantum remains bounded even when expiry has retired inputs
        // whose ordinary projection cleanup has not removed their live locators yet.
        for _ in 0..32 {
            if hashes.len() == crate::node::sessionstream::current::RECONCILE_HINTS {
                hashes.sort_unstable();
                hashes.dedup();
                return Ok(Some((hashes, Some(cursor))));
            }
            if let Some(group) = cursor.2 {
                let next = read.activity_next(
                    ActivityTree::RawPending,
                    cursor.1.or_else(|| Some(activity_index::hash_key(&group))),
                )?;
                if let Some((position, _)) = next.filter(|(position, _)| position[..32] == group) {
                    cursor.1 = Some(position);
                    let mut global = position;
                    global[..32].fill(0);
                    let Some(id) = read.find(Tree::ActivityCreated, &global)? else {
                        continue;
                    };
                    let Some(fact) = activity_index::fact_if(&read, id)? else {
                        continue;
                    };
                    if fact.author != *author
                        || fact.group() != group
                        || !fact.answerable
                        || !matches!(fact.kind, Kind::Approval | Kind::Question)
                        || fact.association.is_none()
                        || fact.part.is_some_and(|(number, _)| number != 1)
                    {
                        continue;
                    }
                    let saved = record(view.snapshot(), &self.sek, &self.channel_id, id)?;
                    if saved.record.hash() == fact.hash
                        && saved.record.message.header.author_id == *author
                        && saved.record.legacy_entry().is_none()
                        && !super::super::private_session::expired(
                            &saved,
                            self.now_hint,
                            self.expiry(),
                            &super::super::entry_store::fence_snapshot(
                                view.snapshot(),
                                &self.sek,
                                &self.channel_id,
                            ),
                        )?
                    {
                        hashes.push(fact.hash);
                    }
                    continue;
                }
                cursor.2 = None;
                cursor.1 = None;
            }
            let Some((position, id)) = read.nested_next(root, cursor.0)? else {
                hashes.sort_unstable();
                hashes.dedup();
                return Ok(Some((hashes, None)));
            };
            cursor.0 = Some(position);
            let bytes = read.descriptor(id)?;
            let mut d = crate::cbor::Decoder::new(&bytes);
            let row = Descriptor::read(&mut d)?;
            d.finish()?;
            if row.node != *author || row.position.key() != position || row.ended.is_some() {
                return Err(Error::MalformedAtRest("Session reconciliation opening"));
            }
            if !row.opening.position.private
                || super::private_index::find(
                    view.snapshot(),
                    &self.sek,
                    &self.channel_id,
                    &row.opening.position.hash,
                )? != Some(row.opening.id)
            {
                continue;
            }
            let saved = record(view.snapshot(), &self.sek, &self.channel_id, row.opening.id)?;
            if saved.record.legacy_entry().is_some() {
                continue;
            }
            if !source_matches(&saved, row.opening, &row.id) {
                return Err(Error::MalformedAtRest("Session reconciliation original"));
            }
            if super::super::private_session::expired(
                &saved,
                self.now_hint,
                self.expiry(),
                &super::super::entry_store::fence_snapshot(
                    view.snapshot(),
                    &self.sek,
                    &self.channel_id,
                ),
            )? {
                continue;
            }
            cursor.2 = Some(activity_index::group(&row.id, author));
            hashes.push(row.opening.position.hash);
        }
        hashes.sort_unstable();
        hashes.dedup();
        Ok(Some((hashes, Some(cursor))))
    }
}

pub(in crate::node::channel) struct EndRecords {
    pub original: Stored,
    pub ended: Stored,
}

fn opening_descriptor(
    read: &Read<'_>,
    snapshot: &Snapshot,
    sek: &Sek,
    room: &Digest32,
    author: &Digest32,
    original: &Stored,
) -> Result<Option<(u64, Descriptor)>> {
    let Some(row) = original.row.as_ref() else {
        return Ok(None);
    };
    let hash = original.record.hash();
    let opening_hash = if read
        .find(Tree::OpeningHash, &activity_index::hash_key(&hash))?
        .is_some()
    {
        hash
    } else {
        let Some(id) = super::private_index::matching_lifecycle(
            snapshot,
            sek,
            room,
            author,
            row.created_millis,
            &row.body,
        )?
        else {
            return Ok(None);
        };
        let copy = record(snapshot, sek, room, id)?;
        let Some(copy_row) = copy.row.as_ref() else {
            return Ok(None);
        };
        if copy.record.legacy_entry().is_some()
            || copy.record.message.header.author_id != *author
            || copy_row.author != *author
            || copy_row.session_id != row.session_id
            || copy_row.created_millis != row.created_millis
            || copy_row.body != row.body
        {
            return Ok(None);
        }
        copy.record.hash()
    };
    let Some(id) = read.find(Tree::OpeningHash, &activity_index::hash_key(&opening_hash))? else {
        return Ok(None);
    };
    let bytes = read.descriptor(id)?;
    let mut decoder = crate::cbor::Decoder::new(&bytes);
    let descriptor = Descriptor::read(&mut decoder)?;
    decoder.finish()?;
    if descriptor.node != *author
        || descriptor.id != row.session_id
        || descriptor.opening.position.hash != opening_hash
    {
        return Ok(None);
    }
    Ok(Some((id, descriptor)))
}

/// Resolve the presented opening's own closed instance, even if the id reopened later.
pub(in crate::node::channel) fn reconcile_end(
    snapshot: &Snapshot,
    sek: &Sek,
    room: &Digest32,
    author: &Digest32,
    selector: EndSelector,
) -> Result<Option<EndRecords>> {
    let Some(original_id) = super::private_index::find(snapshot, sek, room, &selector.original)?
    else {
        return Ok(None);
    };
    let original = record(snapshot, sek, room, original_id)?;
    let Some(row) = original.row.as_ref() else {
        return Ok(None);
    };
    if original.record.hash() != selector.original
        || original.record.message.header.author_id != *author
        || original.record.legacy_entry().is_some()
        || row.author != *author
        || row.entry_hash != selector.original
        || !Envelope::parse(&row.body).is_ok_and(|env| env.kind == SESSION)
    {
        return Ok(None);
    }
    let read = Read::open(snapshot, sek, room)?;
    if read
        .find(
            Tree::MetadataDirty,
            &super::locality::group(author, &row.session_id),
        )?
        .is_some()
    {
        return Ok(None);
    }
    let Some((_, descriptor)) = opening_descriptor(&read, snapshot, sek, room, author, &original)?
    else {
        return Ok(None);
    };
    let Some(source) = descriptor.ended else {
        return Ok(None);
    };
    if !source.position.private || source.author != *author {
        return Ok(None);
    }
    let end = record(snapshot, sek, room, source.id)?;
    if !source_matches(&end, source, &row.session_id) {
        return Ok(None);
    }
    let Some(end_row) = end.row.as_ref() else {
        return Ok(None);
    };
    if !Envelope::parse(&end_row.body).is_ok_and(|env| env.kind == SESSION_END) {
        return Ok(None);
    }
    let Some(id) = super::private_index::find(snapshot, sek, room, &selector.ended)? else {
        return Ok(None);
    };
    let selected = record(snapshot, sek, room, id)?;
    if selected.record.hash() != selector.ended
        || selected.record.message.header.author_id != *author
        || selected.record.legacy_entry().is_some()
        || !selected.row.as_ref().is_some_and(|selected| {
            selected.author == *author
                && selected.session_id == row.session_id
                && selected.entry_hash == selector.ended
                && selected.created_millis == end_row.created_millis
                && selected.body == end_row.body
        })
    {
        return Ok(None);
    }
    Ok(Some(EndRecords {
        original,
        ended: selected,
    }))
}

/// Point-select one actual disposition of an already checked, permitted local
/// original. Unknown, still waiting and retired inputs say
/// nothing; they never manufacture a resolution or permission.
pub(in crate::node::channel) fn disposition(
    snapshot: &Snapshot,
    sek: &Sek,
    room: &Digest32,
    author: &Digest32,
    id: u64,
    original: &Stored,
) -> Result<Option<Vec<u64>>> {
    let Some(read) = Read::existing(snapshot, sek, room)? else {
        return Err(Error::StreamRefused(super::floor_index::PREPARING));
    };
    if !read.header.ready || !read.activity_authored() {
        return Err(Error::StreamRefused(super::floor_index::PREPARING));
    }
    let Some(row) = original.row.as_ref() else {
        return Ok(None);
    };
    let hash = original.record.hash();
    if row.author != *author || row.entry_hash != hash {
        return Ok(None);
    }
    if Envelope::parse(&row.body).is_ok_and(|env| env.kind == SESSION) {
        if read
            .find(
                Tree::MetadataDirty,
                &super::locality::group(author, &row.session_id),
            )?
            .is_some()
        {
            // The caller has already authorized this exact native original.
            // Wait on the native projection publication, never sign absence.
            return Err(Error::StreamRefused(super::floor_index::PREPARING));
        }
        // An ordinary key refresh can retain the original opening while publishing
        // an identical logical copy. Resolve only that exact native lifecycle body,
        // never the current group (which may now be a different reopened Session).
        let Some((_, opening)) = opening_descriptor(&read, snapshot, sek, room, author, original)?
        else {
            return Ok(None);
        };
        let Some(ended) = opening.ended else {
            return Ok(None);
        };
        if opening.node != *author
            || opening.id != row.session_id
            || !ended.position.private
            || ended.author != *author
            || super::private_index::find(snapshot, sek, room, &ended.position.hash)?
                != Some(ended.id)
        {
            return Ok(None);
        }
        let saved = record(snapshot, sek, room, ended.id)?;
        if !source_matches(&saved, ended, &row.session_id)
            || !saved.row.as_ref().is_some_and(|row| {
                Envelope::parse(&row.body).is_ok_and(|env| env.kind == SESSION_END)
            })
        {
            return Ok(None);
        }
        let row = saved
            .row
            .as_ref()
            .ok_or(Error::MalformedAtRest("Session END row missing"))?;
        let latest = super::private_index::matching_lifecycle(
            snapshot,
            sek,
            room,
            author,
            row.created_millis,
            &row.body,
        )?
        .unwrap_or(ended.id);
        let copy = record(snapshot, sek, room, latest)?;
        if copy.record.legacy_entry().is_some()
            || copy.record.message.header.author_id != *author
            || !copy.row.as_ref().is_some_and(|copy| {
                copy.author == *author
                    && copy.session_id == row.session_id
                    && copy.created_millis == row.created_millis
                    && copy.body == row.body
            })
        {
            return Ok(None);
        }
        return Ok(Some(vec![latest]));
    }
    let Some(fact) = activity_index::fact_if(&read, id)? else {
        return Ok(None);
    };
    let Some(occurrence) = fact.association.filter(|_| {
        fact.author == *author
            && fact.hash == hash
            && fact.session == row.session_id
            && matches!(fact.kind, Kind::Approval | Kind::Question)
    }) else {
        return Ok(None);
    };
    let scope = super::activity_fold::authored_reference(&fact, &occurrence);
    let mut before = Some(activity_index::ordered_key(&scope, &[255; 32]));
    let mut parts = Vec::new();
    let mut total = None;
    let mut expected = None;
    for _ in 0..crate::node::sessionstream::current::RECONCILE_RECORDS {
        let Some((position, _)) = read.activity_previous(ActivityTree::Outcomes, before)? else {
            return Ok(None);
        };
        if position[..32] != scope {
            return Ok(None);
        }
        before = Some(position);
        let mut global = position;
        global[..32].fill(0);
        let Some(id) = read.find(Tree::ActivityCreated, &global)? else {
            return Ok(None);
        };
        let Some(outcome) = activity_index::fact_if(&read, id)? else {
            return Ok(None);
        };
        if outcome.author != *author
            || outcome.session != row.session_id
            || outcome.association != Some(occurrence)
            || outcome.kind != Kind::Resolved
            || super::private_index::find(snapshot, sek, room, &outcome.hash)? != Some(id)
        {
            return Ok(None);
        }
        match outcome.part {
            None if parts.is_empty() => return Ok(Some(vec![id])),
            Some((number, count)) => {
                if count == 0
                    || count > crate::node::sessionstream::current::RECONCILE_RECORDS as u64
                    || number == 0
                    || number > count
                    || total.is_some_and(|total| total != count)
                    || expected.is_some_and(|expected| expected != number)
                {
                    return Ok(None);
                }
                if parts.is_empty() && number != count {
                    // A later append may never arrive. Silence changes no state
                    // and cannot hold this origin's other private activity.
                    return Ok(None);
                }
                total = Some(count);
                expected = Some(number.saturating_sub(1));
                parts.push(id);
                if number == 1 {
                    parts.reverse();
                    return Ok(Some(parts));
                }
            }
            _ => return Ok(None),
        }
    }
    Ok(None)
}

/// A point-selected active opening and its exact metadata successors. Holding this
/// snapshot keeps a multi-part copy independent of the new records it appends.
pub(in crate::node::channel) struct Opening<'a> {
    read: Read<'a>,
    snapshot: &'a Snapshot,
    sek: &'a Sek,
    room: &'a Digest32,
    group: Digest32,
    pub id: u64,
}

impl Opening<'_> {
    pub fn record(&self, id: u64) -> Result<Stored> {
        record(self.snapshot, self.sek, self.room, id)
    }

    pub fn next(&self, after: u64) -> Result<Option<u64>> {
        let after = key(METADATA, &self.group, after);
        Ok(self
            .read
            .next(INDEX, Some(after))?
            .filter(|(k, _)| k[..33] == after[..33])
            .map(|(_, id)| id))
    }
}

pub(in crate::node::channel) fn opening<'a>(
    snapshot: &'a Snapshot,
    sek: &'a Sek,
    room: &'a Digest32,
    author: &Digest32,
    session: &str,
) -> Result<Option<Opening<'a>>> {
    let read = Read::open(snapshot, sek, room)?;
    let group = activity_index::group(session, author);
    let Some(id) = read.find(INDEX, &key(OPEN, &group, 0))? else {
        return Ok(None);
    };
    Ok(Some(Opening {
        read,
        snapshot,
        sek,
        room,
        group,
        id,
    }))
}

pub(in crate::node::channel) fn authored(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    id: u64,
    saved: &Stored,
    current_opening: Option<u64>,
    preserve_current: bool,
) -> Result<()> {
    let row = saved
        .row
        .as_ref()
        .ok_or(Error::Profile("missing authored Session row"))?;
    let group = activity_index::group(&row.session_id, &row.author);
    let mut index = Write::open(batch, sek, room)?;
    if let Ok(env) = Envelope::parse(&row.body) {
        match env.kind.as_str() {
            SESSION => {
                let part = serde_json::from_str::<serde_json::Value>(&row.body)
                    .ok()
                    .and_then(|v| v["part"][0].as_u64())
                    .unwrap_or(1);
                // A refresh keeps the complete old opening selected until its
                // last part commits, then publishes its new first part atomically.
                if let Some(opening) = current_opening.or_else(|| (part == 1).then_some(id)) {
                    index.set(INDEX, key(OPEN, &group, 0), Some(opening))?;
                }
                index.set(INDEX, key(METADATA, &group, id), Some(id))?;
                return index.seal();
            }
            SESSION_END => {
                // An END repair repeats an already-authored fact for its old
                // instance; a later instance owns any live opening and turn.
                if !preserve_current {
                    index.set(INDEX, key(OPEN, &group, 0), None)?;
                    index.set(INDEX, key(TURN, &group, 0), None)?;
                }
                index.set(INDEX, key(DECIDED, &[0; 32], id), Some(id))?;
                return index.seal();
            }
            _ => {}
        }
    }
    if serde_json::from_str::<serde_json::Value>(&row.body)
        .is_ok_and(|v| v["kind"] == "turn-start" && v.get("part").is_none())
    {
        index.set(INDEX, key(TURN, &group, 0), Some(id))?;
        return index.seal();
    }
    let Some(locator) = index.find(Tree::ActivityFacts, &activity_index::arrival_key(id))? else {
        return Ok(());
    };
    let fact = activity_index::Fact::read(&index.descriptor(locator)?)?;
    let Some(occurrence) = fact.association else {
        return Ok(());
    };
    match fact.kind {
        Kind::Approval | Kind::Question if fact.answerable => {
            if fact.part.is_none_or(|(part, _)| part == 1) {
                index.set(INDEX, key(WAITING, &occurrence, 0), Some(id))?;
            }
            index.set(INDEX, key(PART, &occurrence, id), Some(id))?;
        }
        Kind::Resolved => {
            index.set(INDEX, key(WAITING, &occurrence, 0), None)?;
            // A returning reader may have seen the request but missed its
            // disposition. Select changes after the reader's actual cursor.
            index.set(INDEX, key(DECIDED, &[0; 32], id), Some(id))?;
        }
        _ => return Ok(()),
    }
    index.seal()
}

pub(super) fn remove(index: &mut Write<'_, '_>, id: u64, saved: &Stored) -> Result<()> {
    let Some(row) = &saved.row else { return Ok(()) };
    let group = activity_index::group(&row.session_id, &row.author);
    let mut clear = |k: Key| -> Result<()> {
        if index.find(INDEX, &k)? == Some(id) {
            index.set(INDEX, k, None)?;
        }
        Ok(())
    };
    if crate::node::sessions::is_record(&row.body) {
        clear(key(OPEN, &group, 0))?;
        clear(key(DECIDED, &[0; 32], id))?;
        clear(key(METADATA, &group, id))?;
    } else {
        clear(key(TURN, &group, 0))?;
        clear(key(DECIDED, &[0; 32], id))?;
        if let Some(fact) = index.find(Tree::ActivityFacts, &activity_index::arrival_key(id))? {
            let fact = activity_index::Fact::read(&index.descriptor(fact)?)?;
            if let Some(occurrence) = fact.association {
                for k in [key(WAITING, &occurrence, 0), key(PART, &occurrence, id)] {
                    if index.find(INDEX, &k)? == Some(id) {
                        index.set(INDEX, k, None)?;
                    }
                }
            }
        }
    }
    Ok(())
}

/// Sealed by the serving author before leaving this node. `row` is the
/// directory position, `after` the position within that one selection.
pub(in crate::node::channel) struct Resume {
    pub row: Key,
    pub after: u64,
}

// Only the origin can resume this walk. The cursor contains no room text
// and discloses neither hidden group identities nor skipped record numbers.
impl Resume {
    pub fn seal(&self, sek: &Sek, binding: &Digest32) -> Result<Vec<u8>> {
        use aes_gcm::{
            aead::{Aead, Payload},
            Aes256Gcm, KeyInit,
        };
        let key = sek.key_bytes()?;
        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| Error::AtRestLocked)?;
        let nonce = crate::identity::rng::random_array::<12>()?;
        let mut plain = [0u8; 72];
        plain[..64].copy_from_slice(&self.row);
        plain[64..].copy_from_slice(&self.after.to_be_bytes());
        let mut token = nonce.to_vec();
        token.extend(
            cipher
                .encrypt(
                    &nonce.into(),
                    Payload {
                        msg: &plain,
                        aad: binding,
                    },
                )
                .map_err(|_| Error::AtRestLocked)?,
        );
        Ok(token)
    }
    pub fn open(token: &[u8], sek: &Sek, binding: &Digest32) -> Result<Option<Self>> {
        use aes_gcm::{
            aead::{Aead, Payload},
            Aes256Gcm, KeyInit,
        };
        if token.is_empty() {
            return Ok(None);
        }
        let key = sek.key_bytes()?;
        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| Error::AtRestLocked)?;
        if token.len() != 100 {
            // A caller-held token under an older stamp is just a stale cursor:
            // walk the current directory again instead of refusing the exchange.
            return Ok(None);
        }
        let nonce: [u8; 12] = token[..12].try_into().map_err(|_| Error::AtRestLocked)?;
        let Ok(plain) = cipher.decrypt(
            &nonce.into(),
            Payload {
                msg: &token[12..],
                aad: binding,
            },
        ) else {
            return Ok(None);
        };
        Ok(Some(Self {
            row: plain[..64]
                .try_into()
                .map_err(|_| Error::MalformedAtRest("current Session resume row"))?,
            after: u64::from_be_bytes(
                plain[64..]
                    .try_into()
                    .map_err(|_| Error::MalformedAtRest("current Session resume position"))?,
            ),
        }))
    }
}

pub(in crate::node::channel) struct Selection {
    pub records: Vec<u64>,
    pub next: Option<Resume>,
}

pub(in crate::node::channel) fn page(
    snapshot: &Snapshot,
    sek: &Sek,
    room: &Digest32,
    resume: Option<Resume>,
    seen: u64,
    through: u64,
) -> Result<Selection> {
    let read = Read::open(snapshot, sek, room)?;
    let mut records = Vec::new();
    let mut cursor = resume.unwrap_or(Resume {
        row: [0; 64],
        after: 0,
    });
    // At most eight maximum-size original records fit alongside the signed view.
    // Independently bound directory work on expired or empty selections.
    for _ in 0..32 {
        if records.len() == 8 {
            break;
        }
        if cursor.row[0] == DECIDED {
            if seen == 0 {
                return Ok(Selection {
                    records,
                    next: None,
                });
            }
            let after = key(DECIDED, &[0; 32], cursor.after.max(seen));
            let Some((k, id)) = read.next(INDEX, Some(after))? else {
                return Ok(Selection {
                    records,
                    next: None,
                });
            };
            if k[0] != DECIDED || id > through {
                return Ok(Selection {
                    records,
                    next: None,
                });
            }
            records.push(id);
            cursor.after = id;
            continue;
        }
        if cursor.after == 0 {
            let next = read.next(INDEX, Some(cursor.row))?;
            let Some((k, id)) = next.filter(|(k, _)| k[0] <= TURN) else {
                cursor.row = key(DECIDED, &[0; 32], 0);
                continue;
            };
            cursor.row = k;
            if id > through {
                continue;
            }
            if k[0] == WAITING {
                let fact = activity_index::fact(&read, id)?;
                if read.find(INDEX, &key(OPEN, &fact.group(), 0))?.is_none() {
                    continue;
                }
            }
            records.push(id);
            cursor.after = id;
            continue;
        }
        let group = cursor.row[1..33]
            .try_into()
            .map_err(|_| Error::MalformedBundle("Session group"))?;
        let (tree, after, scope) = match cursor.row[0] {
            OPEN => (INDEX, key(METADATA, &group, cursor.after), 33),
            WAITING => (INDEX, key(PART, &group, cursor.after), 33),
            TURN => (Tree::ActivityRaw, member_key(&group, cursor.after), 32),
            _ => return Err(Error::MalformedBundle("Session directory phase")),
        };
        if let Some((_, id)) = read
            .next(tree, Some(after))?
            .filter(|(k, id)| k[..scope] == after[..scope] && *id <= through)
        {
            cursor.after = id;
            records.push(id);
        } else {
            cursor.after = 0;
        }
    }
    Ok(Selection {
        records,
        next: Some(cursor),
    })
}
