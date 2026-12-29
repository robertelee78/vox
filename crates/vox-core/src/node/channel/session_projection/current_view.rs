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
                if let Some(opening) = current_opening.or_else(|| (part == 1).then_some(id)) {
                    index.set(INDEX, key(OPEN, &group, 0), Some(opening))?;
                }
                index.set(INDEX, key(METADATA, &group, id), Some(id))?;
                return index.seal();
            }
            SESSION_END => {
                index.set(INDEX, key(OPEN, &group, 0), None)?;
                index.set(INDEX, key(TURN, &group, 0), None)?;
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
    // At most eight maximum-size original records fit alongside the signed view.
    // Independently bound directory work on expired or empty selections.
    for _ in 0..32 {
        if records.len() == 8 {
            break;
        }
        let checkpoint = cursor.clone();
        if cursor.row[0] == DECIDED {
            let selected = match seen {
                None => {
                    return Ok(Selection {
                        records,
                        before,
                        next: None,
                    });
                }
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
                return Ok(Selection {
                    records,
                    before,
                    next: None,
                });
            };
            cursor.after = id;
            if id > through {
                continue;
            }
            if let Some(seen) = seen {
                // Read only the original header, not cached Session plaintext, and stop
                // the newest-first run as soon as it reaches this author's seen point.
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
                if crate::node::sessionstream::scoped::Coordinate::of(&original) <= seen {
                    return Ok(Selection {
                        records,
                        before,
                        next: None,
                    });
                }
            }
            before.push(checkpoint);
            records.push(id);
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
        next: Some(cursor),
    })
}
