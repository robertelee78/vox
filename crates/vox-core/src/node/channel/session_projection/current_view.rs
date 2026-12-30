//! A local author's current Session selection. This is not an arrival-order
//! fold over other authors. Only an original private append updates it, in
//! the same transaction as the signed record. The entries are locators, not
//! permissions; the private server opens and authorizes each selected record.
use super::super::private_session::Stored;
use super::activity_index::{self, member_key, Kind};
use super::record::Key;
use super::storage::{Read, Tree, Write};
use crate::atrest::sek::Sek;
use crate::atrest::store::{open_segment, SegmentKind};
use crate::error::{Error, Result};
use crate::hash::Digest32;
use crate::log::entry::Entry;
use crate::log::history::SignedEntryKind;
use crate::node::store::{Batch, Snapshot};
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
// Only an original local append moves this marker. Incoming private activity and
// retention cannot change another author's Current stamp.
const OWN_TIP: u8 = 10;
/// A Session's end (`SESSION_END`), one per group. With its `ENDED_OPENING` it is the ended
/// lifecycle the page walk serves after the active work and the request dispositions, which
/// wait for the reader's seen point under `DECIDED`.
const ENDED: u8 = 11;
/// The opening an ended Session's end closed (a refresh's copy of it once published), which the
/// ended walk serves with that end.
const ENDED_OPENING: u8 = 12;
/// The ended pairings in newest-first change order, one `run_key` per pairing naming its end:
/// the walk reads it backwards and stops at the reader's seen point without touching every
/// retained ended Session.
const ENDED_RUN: u8 = 13;

pub(in crate::node::channel) fn own_tip(
    snapshot: &Snapshot,
    sek: &Sek,
    room: &Digest32,
    author: &Digest32,
) -> Result<Option<(u64, crate::node::sessionstream::scoped::Coordinate)>> {
    let Some(read) = Read::existing(snapshot, sek, room)? else {
        return Ok(None);
    };
    let Some(id) = read.find(INDEX, &key(OWN_TIP, author, 0))? else {
        return Ok(None);
    };
    let bytes = read.descriptor(id)?;
    let mut d = crate::cbor::Decoder::new(&bytes);
    if d.array()? != 2 {
        return Err(Error::MalformedAtRest("current own tip"));
    }
    let id = d.uint()?;
    let at = crate::node::sessionstream::scoped::Coordinate::read(&mut d)?;
    d.finish()?;
    Ok(Some((id, at)))
}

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

/// The created time of the selected lifecycle record `id`, read from its own row in the batch as
/// `Opening::record` reads one from a snapshot. The fold's instance rule (`build.rs`) binds a
/// refresh's copy to the lifecycle it copies by this time, which the copy keeps, so the
/// directory applies the same rule with no original-versus-copy test. A lifecycle record has no
/// activity fact. `None` when no row of it is readable: the lifecycle it selected then stays as
/// it was, rather than the write failing.
fn selected_created(batch: &Batch<'_>, sek: &Sek, room: &Digest32, id: u64) -> Result<Option<u64>> {
    let Some(sealed) = batch.get_segment_bounded(
        room,
        SegmentKind::PrivateSession,
        id,
        2 * crate::node::sessionstream::MAX_RECORD,
    )?
    else {
        return Ok(None);
    };
    let plain = open_segment(sek, SegmentKind::PrivateSession, id, &sealed)?;
    Ok(Stored::read(&plain)
        .ok()
        .and_then(|stored| stored.row.map(|row| row.created_millis)))
}

/// The lifecycle records a group's selection names, read before the write opens: its active
/// opening, its ended pairing's end and that pairing's opening.
#[derive(Clone, Copy)]
struct Selected {
    active: Option<u64>,
    ended: Option<u64>,
    ended_opening: Option<u64>,
    active_at: Option<u64>,
    ended_at: Option<u64>,
    ended_opening_at: Option<u64>,
}

impl Selected {
    fn of(batch: &Batch<'_>, sek: &Sek, room: &Digest32, group: &Digest32) -> Result<Self> {
        let locator = |k: Key| -> Result<Option<u64>> {
            super::storage::find_in(batch, sek, room, INDEX, &k)
        };
        let active = locator(key(OPEN, group, 0))?;
        let ended = locator(key(ENDED, group, 0))?;
        let ended_opening = locator(key(ENDED_OPENING, group, 0))?;
        let created = |id: Option<u64>| match id {
            Some(id) => selected_created(batch, sek, room, id),
            None => Ok(None),
        };
        Ok(Self {
            active_at: created(active)?,
            ended_at: created(ended)?,
            ended_opening_at: created(ended_opening)?,
            active,
            ended,
            ended_opening,
        })
    }

    /// An ended pairing's run position: its newest record.
    fn change(&self) -> Option<u64> {
        self.ended
            .map(|end| self.ended_opening.map_or(end, |opening| opening.max(end)))
    }
}

/// An ended pairing's run entry: kind, its change position, then its group, so the run reads
/// newest change first and each entry names its own group without another lookup.
fn run_key(group: &Digest32, change: u64) -> Key {
    let mut k = [0; 64];
    k[0] = ENDED_RUN;
    k[1..9].copy_from_slice(&change.to_be_bytes());
    k[9..41].copy_from_slice(group);
    k
}

fn run_group(k: &Key) -> Result<Digest32> {
    k[9..41]
        .try_into()
        .map_err(|_| Error::MalformedBundle("Session ended run group"))
}

fn ended_run_clear(index: &mut Write<'_, '_>, group: &Digest32, change: Option<u64>) -> Result<()> {
    if let Some(change) = change {
        index.set(INDEX, run_key(group, change), None)?;
    }
    Ok(())
}

fn ended_run_set(
    index: &mut Write<'_, '_>,
    group: &Digest32,
    end: u64,
    opening: Option<u64>,
) -> Result<()> {
    let change = opening.map_or(end, |opening| opening.max(end));
    index.set(INDEX, run_key(group, change), Some(end))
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
        let segment = self
            .snapshot
            .get_segment_bounded(
                self.room,
                SegmentKind::PrivateSession,
                id,
                2 * crate::node::sessionstream::MAX_RECORD,
            )?
            .ok_or(Error::MalformedAtRest("current Session opening missing"))?;
        Stored::read(&open_segment(
            self.sek,
            SegmentKind::PrivateSession,
            id,
            &segment,
        )?)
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

/// Exact published lifecycle, independent of the raw author-history index. Drive
/// refresh runs after the existing Session projection prerequisite under the same
/// publication owner; a partial replacement must keep this older complete opening.
pub(in crate::node::channel) fn active_session(
    snapshot: &Snapshot,
    sek: &Sek,
    room: &Digest32,
    author: &Digest32,
    session: &str,
) -> Result<bool> {
    let read = Read::open(snapshot, sek, room)?;
    if !read.header.ready || read.header.published.is_none() {
        return Err(Error::StreamRefused(super::floor_index::PREPARING));
    }
    let group = activity_index::group(session, author);
    let mut k = [0; 64];
    k[..32].copy_from_slice(&group);
    let Some(id) = read.find(Tree::Groups, &k)? else {
        return Ok(false);
    };
    let bytes = read.descriptor(id)?;
    let mut d = crate::cbor::Decoder::new(&bytes);
    let descriptor = super::record::Descriptor::read(&mut d)?;
    d.finish()?;
    if descriptor.node != *author || descriptor.id != session {
        return Err(Error::MalformedAtRest("current Session lifecycle binding"));
    }
    Ok(descriptor.ended.is_none())
}

pub(in crate::node::channel) fn authored(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    id: u64,
    saved: &Stored,
    current_opening: Option<u64>,
) -> Result<()> {
    let row = saved
        .row
        .as_ref()
        .ok_or(Error::Profile("missing authored Session row"))?;
    let group = activity_index::group(&row.session_id, &row.author);
    // The group's selection is read before the write opens the index; only a lifecycle
    // record moves it.
    let selected = match Envelope::parse(&row.body) {
        Ok(env) if matches!(env.kind.as_str(), SESSION | SESSION_END) => {
            Some(Selected::of(batch, sek, room, &group)?)
        }
        _ => None,
    };
    let mut index = Write::open(batch, sek, room)?;
    let tip_key = key(OWN_TIP, &row.author, 0);
    let mut tip = crate::cbor::Encoder::new();
    tip.array(2).uint(id);
    crate::node::sessionstream::scoped::Coordinate::of(&saved.record).put(&mut tip);
    let tip = tip.finish();
    if let Some(descriptor) = index.find(INDEX, &tip_key)? {
        index.replace_descriptor(descriptor, &tip)?;
    } else {
        let descriptor = index.put_descriptor(&tip)?;
        index.set(INDEX, tip_key, Some(descriptor))?;
    }
    if let Ok(env) = Envelope::parse(&row.body) {
        match env.kind.as_str() {
            SESSION => {
                let part = serde_json::from_str::<serde_json::Value>(&row.body)
                    .ok()
                    .and_then(|v| v["part"][0].as_u64())
                    .unwrap_or(1);
                // A refresh keeps the complete old opening selected until its
                // last part commits, then publishes its new first part atomically.
                let mut obsolete = false;
                if let Some(opening) = current_opening.or_else(|| (part == 1).then_some(id)) {
                    match current_opening {
                        // `refresh_current_opening`'s copy of the active opening, as before.
                        Some(_) => {
                            index.set(INDEX, key(OPEN, &group, 0), Some(opening))?;
                        }
                        None => {
                            // The fold's instance rule (`build.rs`): a lifecycle record belongs
                            // to the selected instance its created time falls in. A copy keeps
                            // its original's time; an opening after the end is the Session
                            // opening again.
                            if let Some(selected) = selected {
                                match (selected.active, selected.ended) {
                                    (None, None) => {
                                        index.set(INDEX, key(OPEN, &group, 0), Some(opening))?;
                                    }
                                    (Some(_), None) => {
                                        if selected
                                            .active_at
                                            .is_some_and(|at| row.created_millis < at)
                                        {
                                            obsolete = true;
                                        } else {
                                            index.set(
                                                INDEX,
                                                key(OPEN, &group, 0),
                                                Some(opening),
                                            )?;
                                        }
                                    }
                                    (_, Some(end)) => {
                                        let created = row.created_millis;
                                        if selected.ended_opening_at.is_some_and(|at| created < at)
                                        {
                                            obsolete = true;
                                        } else if let Some(ended_at) = selected.ended_at {
                                            let change = selected.change();
                                            if created <= ended_at {
                                                index.set(
                                                    INDEX,
                                                    key(ENDED_OPENING, &group, 0),
                                                    Some(opening),
                                                )?;
                                                ended_run_clear(&mut index, &group, change)?;
                                                ended_run_set(
                                                    &mut index,
                                                    &group,
                                                    end,
                                                    Some(opening),
                                                )?;
                                            } else {
                                                ended_run_clear(&mut index, &group, change)?;
                                                index.set(INDEX, key(ENDED, &group, 0), None)?;
                                                index.set(
                                                    INDEX,
                                                    key(ENDED_OPENING, &group, 0),
                                                    None,
                                                )?;
                                                index.set(
                                                    INDEX,
                                                    key(OPEN, &group, 0),
                                                    Some(opening),
                                                )?;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if !obsolete {
                    index.set(INDEX, key(METADATA, &group, id), Some(id))?;
                }
                return index.seal();
            }
            SESSION_END => {
                // The fold's instance rule again. The Session's own end moves the opening from
                // the active run to the pairing it closes; a copy of an ended pairing's end
                // replaces it; an earlier instance's end, original or copied, changes nothing,
                // so a reopened Session is never ended by one. HEAD always cleared TURN on an
                // end; only an obsolete end arriving for an active instance preserves it.
                if let Some(selected) = selected {
                    let change = selected.change();
                    let created = row.created_millis;
                    match (selected.active, selected.ended) {
                        (Some(_), _) if selected.active_at.is_some_and(|at| created < at) => {}
                        (Some(opening), _) => {
                            index.set(INDEX, key(OPEN, &group, 0), None)?;
                            index.set(INDEX, key(TURN, &group, 0), None)?;
                            index.set(INDEX, key(ENDED_OPENING, &group, 0), Some(opening))?;
                            index.set(INDEX, key(ENDED, &group, 0), Some(id))?;
                            ended_run_clear(&mut index, &group, change)?;
                            ended_run_set(&mut index, &group, id, Some(opening))?;
                        }
                        (None, Some(_)) if selected.ended_at == Some(created) => {
                            index.set(INDEX, key(TURN, &group, 0), None)?;
                            index.set(INDEX, key(ENDED, &group, 0), Some(id))?;
                            ended_run_clear(&mut index, &group, change)?;
                            ended_run_set(&mut index, &group, id, selected.ended_opening)?;
                        }
                        (None, Some(_)) => {
                            index.set(INDEX, key(TURN, &group, 0), None)?;
                        }
                        (None, None) => {
                            // An opening may have expired or a directory predate this record.
                            // Keep the end reachable to a cursor reader on its own.
                            index.set(INDEX, key(TURN, &group, 0), None)?;
                            index.set(INDEX, key(ENDED, &group, 0), Some(id))?;
                            ended_run_set(&mut index, &group, id, None)?;
                        }
                    }
                }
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
        return index.seal();
    };
    let fact = activity_index::Fact::read(&index.descriptor(locator)?)?;
    let Some(occurrence) = fact.association else {
        return index.seal();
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
        _ => return index.seal(),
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
        // The ended walk serves an end only with the opening it closed: whichever is removed
        // ends that pairing and its run entry, so no orphan end stays reachable.
        let ended = index.find(INDEX, &key(ENDED, &group, 0))?;
        let ended_opening = index.find(INDEX, &key(ENDED_OPENING, &group, 0))?;
        if ended == Some(id) || ended_opening == Some(id) {
            let change = ended.map(|end| ended_opening.map_or(end, |opening| opening.max(end)));
            ended_run_clear(index, &group, change)?;
            index.set(INDEX, key(ENDED_OPENING, &group, 0), None)?;
            index.set(INDEX, key(ENDED, &group, 0), None)?;
        }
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
#[derive(Clone)]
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
    /// Resume before each selected record, so the byte budget can stop before it.
    pub before: Vec<Resume>,
    pub next: Option<Resume>,
}

/// No raw author-index readiness dependency: this is the existing authored directory.
pub(in crate::node::channel) fn scoped_page(
    snapshot: &Snapshot,
    sek: &Sek,
    room: &Digest32,
    resume: Option<Resume>,
    seen: Option<crate::node::sessionstream::scoped::Coordinate>,
    through: u64,
) -> Result<Selection> {
    page_inner(snapshot, sek, room, resume, seen, through)
}

fn page_inner(
    snapshot: &Snapshot,
    sek: &Sek,
    room: &Digest32,
    resume: Option<Resume>,
    seen: Option<crate::node::sessionstream::scoped::Coordinate>,
    through: u64,
) -> Result<Selection> {
    let read = Read::open(snapshot, sek, room)?;
    let mut records = Vec::new();
    let mut before = Vec::new();
    let mut cursor = resume.unwrap_or(Resume {
        row: [0; 64],
        after: 0,
    });
    // Set once the ended walk has passed its last group.
    let mut finished = false;
    // At most eight maximum-size original records fit alongside the signed view.
    // Independently bound directory work on expired or empty selections.
    for _ in 0..32 {
        if records.len() == 8 {
            break;
        }
        let checkpoint = cursor.clone();
        if cursor.row[0] == DECIDED {
            let selected = match seen {
                None => None,
                Some(_) => read.previous(
                    INDEX,
                    Some(key(
                        DECIDED,
                        &[0; 32],
                        if cursor.after == 0 {
                            u64::MAX
                        } else {
                            cursor.after
                        },
                    )),
                )?,
            };
            let Some((_, id)) = selected.filter(|(k, _)| k[0] == DECIDED) else {
                // The request dispositions are done, at once for a reader with no seen point:
                // the ended lifecycle follows them, newest change first.
                cursor = Resume {
                    row: run_key(&[0; 32], u64::MAX),
                    after: 0,
                };
                continue;
            };
            cursor.after = id;
            if id > through {
                continue;
            }
            if let Some(seen) = seen {
                // Read only the original header, not cached Session plaintext, and stop
                // the newest-first run as soon as it reaches this author's seen point.
                if coordinate_of(snapshot, sek, room, id)? <= seen {
                    cursor = Resume {
                        row: run_key(&[0; 32], u64::MAX),
                        after: 0,
                    };
                    continue;
                }
            }
            before.push(checkpoint);
            records.push(id);
            continue;
        }
        if cursor.row[0] == ENDED_RUN {
            // The ended walk, newest change first over the run index: each retained ended
            // Session with the opening its end closed and that opening's metadata, for a reader
            // with no seen point; for a reader with one, only the pairings whose opening or end
            // is above it, stopping once both are at or below it, since an author's record ids
            // and coordinates rise together. It follows the active work and the request
            // dispositions, so nothing pending waits on retained lifecycle. The row is the
            // pairing's run entry, whose value is its end; `after` is 0 at the pairing's start,
            // else the last metadata selected. Each record's checkpoint re-enters its own
            // sub-position, so a page cut at eight records, at the step bound or by the byte
            // budget resumes without skipping or repeating an end. A reader's seen point is its
            // connection's latest coordinate, as the disposition walk above assumes.
            let previous = |row: &Key| -> Result<Option<Key>> {
                Ok(read
                    .previous(INDEX, Some(*row))?
                    .filter(|(k, _)| k[0] == ENDED_RUN)
                    .map(|(k, _)| k))
            };
            let Some(end) = read.find(INDEX, &cursor.row)? else {
                let Some(next) = previous(&cursor.row)? else {
                    finished = true;
                    break;
                };
                cursor.row = next;
                cursor.after = 0;
                continue;
            };
            let group = run_group(&cursor.row)?;
            let opening = read.find(INDEX, &key(ENDED_OPENING, &group, 0))?;
            if cursor.after == 0 {
                // An end is served only with the opening it closed, and to a reader with a
                // seen point only when the opening or the end is above it. Without an
                // opening, a cursor reader still learns an end above its point, but a reader
                // with no cursor skips it as the directory always did.
                let mut end_alone = false;
                let taken = match (opening, seen) {
                    (None, None) => false,
                    (None, Some(seen)) => {
                        let end_at = coordinate_of(snapshot, sek, room, end)?;
                        if end_at <= seen {
                            finished = true;
                            break;
                        }
                        end_alone = true;
                        true
                    }
                    (Some(_), None) => true,
                    (Some(opening), Some(seen)) => {
                        let end_at = coordinate_of(snapshot, sek, room, end)?;
                        let opening_at = coordinate_of(snapshot, sek, room, opening)?;
                        if end_at <= seen && opening_at <= seen {
                            finished = true;
                            break;
                        }
                        end_at > seen || opening_at > seen
                    }
                };
                if end_alone {
                    if end > through {
                        let Some(next) = previous(&cursor.row)? else {
                            finished = true;
                            break;
                        };
                        cursor.row = next;
                        cursor.after = 0;
                        continue;
                    }
                    before.push(checkpoint);
                    records.push(end);
                    let Some(next) = previous(&cursor.row)? else {
                        finished = true;
                        break;
                    };
                    cursor.row = next;
                    cursor.after = 0;
                    continue;
                }
                let Some(opening) = opening.filter(|o| taken && *o <= through && end <= through)
                else {
                    let Some(next) = previous(&cursor.row)? else {
                        finished = true;
                        break;
                    };
                    cursor.row = next;
                    cursor.after = 0;
                    continue;
                };
                before.push(checkpoint);
                records.push(opening);
                cursor.after = opening;
                continue;
            }
            // Only the pairing's own parts: its metadata runs from its opening up to its end
            // when the end is the later record, else up to the author's tip, so a multipart
            // opening copied after the end (a grant, then the end, then a refresh) is served
            // whole and the active instance's later parts stay out.
            let after = key(METADATA, &group, cursor.after);
            if let Some((_, id)) = read
                .next(INDEX, Some(after))?
                .filter(|(k, id)| k[..33] == after[..33] && *id <= through)
                .filter(|(_, id)| opening.is_none_or(|o| end <= o || *id < end))
            {
                before.push(cursor.clone());
                cursor.after = id;
                records.push(id);
                continue;
            }
            before.push(cursor.clone());
            records.push(end);
            let Some(next) = previous(&cursor.row)? else {
                finished = true;
                break;
            };
            cursor.row = next;
            cursor.after = 0;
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
            before.push(checkpoint);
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
            before.push(cursor.clone());
            cursor.after = id;
            records.push(id);
        } else {
            cursor.after = 0;
        }
    }
    Ok(Selection {
        records,
        before,
        next: (!finished).then_some(cursor),
    })
}

/// The coordinate of the original record `id`, from its header alone: never cached Session
/// plaintext.
fn coordinate_of(
    snapshot: &Snapshot,
    sek: &Sek,
    room: &Digest32,
    id: u64,
) -> Result<crate::node::sessionstream::scoped::Coordinate> {
    let segment = snapshot
        .get_segment_bounded(
            room,
            SegmentKind::PrivateSession,
            id,
            2 * crate::node::sessionstream::MAX_RECORD,
        )?
        .ok_or(Error::MalformedAtRest("current disposition missing"))?;
    let plain = open_segment(sek, SegmentKind::PrivateSession, id, &segment)?;
    let mut d = crate::cbor::Decoder::new(&plain);
    if !matches!(
        (d.array()?, d.uint()?),
        (4, 1) | (7, 2) | (8, 3) | (8, 4) | (9, 5)
    ) {
        return Err(Error::MalformedAtRest("current disposition version"));
    }
    let original = crate::node::sessionstream::Record::read(d.bytes()?)?;
    Ok(crate::node::sessionstream::scoped::Coordinate::of(
        &original,
    ))
}
