//! A bounded, unpublished fold of the room's Session inputs. Each call commits at most one
//! ordinary page of work. Root publication is one atomic header change; an interrupted fold
//! is never confused with an empty set of Sessions.

use sha2::{Digest, Sha256};
use vox_agentcomms::envelope::{Envelope, SESSION, SESSION_END};

use crate::cbor::{Decoder, Encoder};
use crate::error::{Error, Result};
use crate::hash::{sha256_concat, Digest32};
use crate::node::store::Store;

use super::metadata;
use super::record::{Descriptor, EnvelopeRef, Field, Key, Part, Position, Source};
use super::source::EnvelopeInput;
use super::storage::{Building, Read, Tree, Write};
use super::text::{Input, StringRef};

const WORK_ROWS: usize = 32;
fn invalid(why: &'static str) -> Error {
    Error::MalformedAtRest(why)
}

fn hash_key(hash: &Digest32) -> Key {
    let mut key = [0; 64];
    key[..32].copy_from_slice(hash);
    key
}

fn source(bytes: &[u8]) -> Result<Source> {
    let mut d = Decoder::new(bytes);
    let source = Source::read(&mut d)?;
    d.finish()?;
    Ok(source)
}

fn put_source(index: &mut Write<'_, '_>, source: Source, body: &str) -> Result<()> {
    super::locality::backfill_source(index, source, body)?;
    let logical = crate::node::sessions::is_record(body).then(|| {
        hash_key(&sha256_concat(&[
            b"vox/session-record/v1",
            &source.author,
            &source.position.created.to_be_bytes(),
            body.as_bytes(),
        ]))
    });
    if let Some(key) = logical {
        if let Some(old_id) = index.find(Tree::LogicalRecords, &key)? {
            let old = self::source(&index.descriptor(old_id)?)?;
            // Refresh dedup precedes chronological folding: private insertion order follows
            // every public row, matching the old fold's stable source ordering.
            if (old.position.private, old.position.order, old.position.hash)
                >= (
                    source.position.private,
                    source.position.order,
                    source.position.hash,
                )
            {
                return Ok(());
            }
            index.set(Tree::Gathered, old.position.key(), None)?;
            index.delete_descriptor(old_id)?;
        }
    }
    let mut e = Encoder::new();
    source.put(&mut e);
    let id = index.put_descriptor(&e.finish())?;
    index.set(Tree::Gathered, source.position.key(), Some(id))?;
    if let Some(key) = logical {
        index.set(Tree::LogicalRecords, key, Some(id))?;
    }
    Ok(())
}

/// One fixed-size assembly cursor per active bundle, kept in the sealed tree rather than
/// in a map resident with the room. Old/reordered parts retire this cursor, not any authority.
struct Bundle {
    first: Source,
    next: u64,
    bytes: u64,
}
impl Bundle {
    fn read(bytes: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(bytes);
        if d.array()? != 3 {
            return Err(invalid("Session bundle state"));
        }
        let bundle = Self {
            first: Source::read(&mut d)?,
            next: d.uint()?,
            bytes: d.uint()?,
        };
        d.finish()?;
        if bundle.next == 0 {
            return Err(invalid("Session bundle next part"));
        }
        Ok(bundle)
    }
    fn bytes(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.array(3);
        self.first.put(&mut e);
        e.uint(self.next).uint(self.bytes);
        e.finish()
    }
}

fn put_envelope(index: &mut Write<'_, '_>, envelope: EnvelopeRef) -> Result<()> {
    let mut e = Encoder::new();
    envelope.put(&mut e);
    let id = index.put_descriptor(&e.finish())?;
    index.set(Tree::Envelopes, envelope.first.position.key(), Some(id))
}

fn assemble(index: &mut Write<'_, '_>, source: Source, body: &str) -> Result<()> {
    let Ok(env) = Envelope::parse(body) else {
        return Ok(());
    };
    if !matches!(env.kind.as_str(), SESSION | SESSION_END) {
        return put_envelope(
            index,
            EnvelopeRef {
                first: source,
                bundle: None,
                parts: 1,
                bytes: body.len() as u64,
            },
        );
    }
    let Some(tag) = env.data["session_parts"].as_str() else {
        return put_envelope(
            index,
            EnvelopeRef {
                first: source,
                bundle: None,
                parts: 1,
                bytes: body.len() as u64,
            },
        );
    };
    let Ok(tag_hash) = crate::node::link::b32_decode(tag, "Session metadata bundle") else {
        return Ok(());
    };
    if crate::node::link::b32_encode(&tag_hash) != tag {
        return Ok(());
    }
    let Ok(value) = serde_json::from_str::<serde_json::Value>(body) else {
        return Ok(());
    };
    let Some(part) = value["part"].as_array() else {
        return Ok(());
    };
    let (Some(number), Some(count)) = (
        part.first().and_then(serde_json::Value::as_u64),
        part.get(1).and_then(serde_json::Value::as_u64),
    ) else {
        return Ok(());
    };
    if number == 0 || count == 0 || number > count {
        return Ok(());
    }
    let mut key = [0; 64];
    key[..32].copy_from_slice(&source.author);
    key[32..].copy_from_slice(&tag_hash);
    if number == 1 {
        if let Some(old) = index.find(Tree::Bundles, &key)? {
            index.delete_descriptor(old)?;
        }
        let start = Bundle {
            first: source,
            next: 1,
            bytes: 0,
        };
        let id = index.put_descriptor(&start.bytes())?;
        index.set(Tree::Bundles, key, Some(id))?;
    }
    let Some(id) = index.find(Tree::Bundles, &key)? else {
        return Ok(());
    };
    let mut bundle = Bundle::read(&index.descriptor(id)?)?;
    if bundle.next != number {
        index.set(Tree::Bundles, key, None)?;
        index.delete_descriptor(id)?;
        return Ok(());
    }
    let length = env.body.len() as u64;
    if length != 0 {
        let part = Part {
            source,
            offset: bundle.bytes,
            bytes: length,
            number,
        };
        let mut e = Encoder::new();
        part.put(&mut e);
        let part_key = Part::key(&bundle.first.position.hash, bundle.bytes);
        let part_id = index.put_descriptor(&e.finish())?;
        index.set(
            Tree::Parts,
            Part::key(&bundle.first.position.hash, bundle.bytes),
            Some(part_id),
        )?;
        super::locality::backfill_part(index, source, body, part_key, part_id)?;
    }
    bundle.bytes = bundle
        .bytes
        .checked_add(length)
        .ok_or_else(|| invalid("Session bundle length exhausted"))?;
    if number == count {
        index.set(Tree::Bundles, key, None)?;
        index.delete_descriptor(id)?;
        if bundle.bytes != 0 {
            put_envelope(
                index,
                EnvelopeRef {
                    first: bundle.first,
                    bundle: Some(tag_hash),
                    parts: number,
                    bytes: bundle.bytes,
                },
            )?;
        }
    } else {
        bundle.next = number
            .checked_add(1)
            .ok_or_else(|| invalid("Session part number exhausted"))?;
        index.replace_descriptor(id, &bundle.bytes())?;
    }
    Ok(())
}

pub(super) struct Event {
    pub source: Source,
    kind: u8,
    pub id: String,
    name: Option<Field>,
    harness: Option<Field>,
    cwd: Option<Field>,
}
impl Event {
    pub fn bytes(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.array(6);
        self.source.put(&mut e);
        e.uint(u64::from(self.kind)).text(&self.id);
        for field in [self.name, self.harness, self.cwd] {
            e.array(usize::from(field.is_some()));
            if let Some(field) = field {
                field.put(&mut e);
            }
        }
        e.finish()
    }
    pub fn read(bytes: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(bytes);
        let fields = d.array()?;
        if !matches!(fields, 5 | 6) {
            return Err(invalid("Session event arity"));
        }
        let source = Source::read(&mut d)?;
        let kind = u8::try_from(d.uint()?).map_err(|_| invalid("Session event kind"))?;
        if kind > 2 {
            return Err(invalid("Session event kind"));
        }
        let id = d.text()?;
        if !vox_agentcomms::envelope::is_valid_name(id, vox_agentcomms::envelope::MAX_NAME) {
            return Err(invalid("Session event id"));
        }
        let id = id.to_owned();
        let mut field = || -> Result<Option<Field>> {
            match d.array()? {
                0 => Ok(None),
                1 => Field::read(&mut d).map(Some),
                _ => Err(invalid("Session event field")),
            }
        };
        let name = field()?;
        let harness = field()?;
        let cwd = if fields == 6 { field()? } else { None };
        d.finish()?;
        Ok(Self {
            source,
            kind,
            id,
            name,
            harness,
            cwd,
        })
    }
}

pub(super) fn interpret(read: &Read<'_>, envelope: EnvelopeRef) -> Result<Option<Event>> {
    let mut input = EnvelopeInput::new(read, envelope);
    let result = (|| {
        if let Some(expected) = envelope.bundle {
            let mut hash = Sha256::new();
            let mut offset = 0;
            let mut buffer = [0; 8192];
            while offset < input.len() {
                let n = input.read_at(offset, &mut buffer)?;
                if n == 0 {
                    return Err(invalid("Session complete bundle ended early"));
                }
                offset = offset
                    .checked_add(n as u64)
                    .ok_or_else(|| invalid("Session bundle offset exhausted"))?;
                hash.update(&buffer[..n]);
            }
            let actual: Digest32 = hash.finalize().into();
            if actual != expected {
                return Ok(None);
            }
        }
        let Some(meta) = metadata::parse(&mut input)? else {
            return Ok(None);
        };
        if meta.from.trim().is_empty() || (envelope.bundle.is_some() && meta.kind != SESSION) {
            return Ok(None);
        }
        let kind = match meta.kind.as_str() {
            SESSION => 1,
            SESSION_END => 2,
            _ => 0,
        };
        if kind == 0 && meta.name.is_none() {
            return Ok(None);
        }
        let field = |text: StringRef| Field {
            envelope,
            start: text.start,
            end: text.end,
            bytes: text.bytes,
            hash: text.hash,
        };
        Ok(Some(Event {
            source: envelope.first,
            kind,
            id: meta.from,
            name: meta.name.map(field),
            harness: meta.harness.map(field),
            cwd: (kind == 1).then_some(meta.cwd).flatten().map(field),
        }))
    })();
    if input.retired() {
        Ok(None)
    } else {
        result
    }
}

fn opening_fingerprint_add(
    index: &mut Write<'_, '_>,
    author: &Digest32,
    opening: &Digest32,
    old: Option<&Digest32>,
) -> Result<()> {
    let item =
        |opening: &Digest32| sha256_concat(&[b"vox/session-opening-set/v1", author, opening]);
    let new = item(opening);
    let old = old.map(item);
    for lane in 0..4 {
        let offset = lane as usize * 8;
        let value = |digest: &Digest32| {
            u64::from_be_bytes(std::array::from_fn(|byte| digest[offset + byte]))
        };
        let key = super::storage::opening_lane_key(author, lane);
        let sum = index
            .find(Tree::Counts, &key)?
            .unwrap_or(0)
            .wrapping_add(value(&new))
            .wrapping_sub(old.as_ref().map_or(0, value));
        index.set(Tree::Counts, key, (sum != 0).then_some(sum))?;
    }
    Ok(())
}

pub(super) fn fold(index: &mut Write<'_, '_>, event: Event) -> Result<()> {
    let group = hash_key(&sha256_concat(&[
        b"vox/session-projection/id/v1",
        &event.source.author,
        event.id.as_bytes(),
    ]));
    let prior = index.find(Tree::Groups, &group)?;
    let mut row = if let Some(id) = prior {
        let bytes = index.descriptor(id)?;
        let mut d = Decoder::new(&bytes);
        let row = Descriptor::read(&mut d)?;
        d.finish()?;
        if row.node != event.source.author || row.id != event.id {
            return Err(invalid("Session group binding"));
        }
        Some(row)
    } else {
        None
    };
    let old_opening = row.as_ref().map(|row| row.opening.position.hash);
    let was_open = row.as_ref().is_some_and(|row| row.ended.is_none());
    let mut new = false;
    match (event.kind, row.as_mut()) {
        (1, Some(row)) if row.ended.is_none() => {
            if row.opening.position.created == event.source.position.created {
                row.opening = event.source;
            }
            if event.cwd.is_some() {
                row.cwd = event.cwd;
            }
            if event.name.is_some() {
                row.name = event.name;
                row.named_at = event.source.position;
            }
        }
        (1, _) => {
            new = true;
            row = Some(Descriptor {
                node: event.source.author,
                id: event.id,
                opening: event.source,
                position: event.source.position,
                name: event.name,
                harness: event.harness,
                cwd: event.cwd,
                named_at: event.source.position,
                ended: None,
            });
        }
        (2, Some(row)) if row.ended.is_none() => {
            row.ended = Some(event.source);
        }
        (2, Some(row))
            if row
                .ended
                .is_some_and(|end| end.position.created == event.source.position.created) =>
        {
            row.ended = Some(event.source);
        }
        (0, Some(row)) if row.ended.is_none() && event.source.position > row.named_at => {
            row.name = event.name;
            row.named_at = event.source.position;
        }
        _ => return Ok(()),
    }
    let Some(row) = row else {
        return Ok(());
    };
    let mut e = Encoder::new();
    row.put(&mut e);
    let bytes = e.finish();
    let id = if !new {
        let id = prior.ok_or_else(|| invalid("Session update missing its row"))?;
        index.replace_descriptor(id, &bytes)?;
        id
    } else {
        let id = index.put_descriptor(&bytes)?;
        super::locality::backfill_opening(index, &row, id)?;
        id
    };
    if !new {
        if let Some(old) = old_opening.filter(|old| *old != row.opening.position.hash) {
            index.set(Tree::OpeningHash, hash_key(&old), None)?;
            opening_fingerprint_add(index, &row.node, &row.opening.position.hash, Some(&old))?;
        }
    } else {
        let key = hash_key(&row.node);
        let count = index
            .find(Tree::Counts, &key)?
            .unwrap_or(0)
            .checked_add(1)
            .ok_or_else(|| invalid("Session opening count exhausted"))?;
        index.set(Tree::Counts, key, Some(count))?;
        opening_fingerprint_add(index, &row.node, &row.opening.position.hash, None)?;
    }
    let is_open = row.ended.is_none();
    if new || was_open != is_open {
        let key = hash_key(&row.node);
        let old = index.find(Tree::OpenCounts, &key)?.unwrap_or(0);
        let count = if is_open {
            old.checked_add(1)
        } else {
            old.checked_sub(1)
        }
        .ok_or_else(|| invalid("Session open count invalid"))?;
        index.set(Tree::OpenCounts, key, Some(count))?;
    }
    index.set(
        Tree::OpeningHash,
        hash_key(&row.opening.position.hash),
        Some(id),
    )?;
    index.set(Tree::Groups, group, Some(id))?;
    let mut key = [0; 64];
    key[..8].copy_from_slice(&id.to_be_bytes());
    index.set(Tree::Openings, key, Some(id))?;
    super::locality::chronological(index, &row, id, true, false)?;
    let mut key = [0; 64];
    key[..32].copy_from_slice(&row.node);
    key[32..40].copy_from_slice(&id.to_be_bytes());
    index.set(Tree::AuthorOpenings, key, Some(id))?;
    index.set(Tree::OpenSessions, key, is_open.then_some(id))?;
    index.set(
        Tree::Lifecycle,
        super::query::lifecycle_key(&row.node, row.position.created, id, false),
        Some(id),
    )?;
    if let Some(end) = row.ended {
        index.set(
            Tree::Lifecycle,
            super::query::lifecycle_key(&row.node, end.position.created, id, true),
            Some(id),
        )?;
    }
    Ok(())
}

fn advance_phase(index: &mut Write<'_, '_>, phase: u8) -> Result<()> {
    let work = index
        .header
        .building
        .as_mut()
        .ok_or_else(|| invalid("Session work state absent"))?;
    work.phase = phase;
    work.cursor = None;
    Ok(())
}

/// Start the fold of one marked Session (or multipart unit), the first marked after `after`,
/// else the first. Its mark says a fold has it; a change meanwhile marks it changed again, and
/// publication then leaves it marked for another fold (`locality::publish`).
fn start_target(
    index: &mut Write<'_, '_>,
    current: (u64, u64),
    after: Option<Key>,
) -> Result<bool> {
    let next = match after {
        Some(after) => index.canonical_next(Tree::MetadataDirty, Some(after))?,
        None => None,
    };
    let Some((target, _)) = (match next {
        Some(next) => Some(next),
        None => index.canonical_next(Tree::MetadataDirty, None)?,
    }) else {
        return Ok(false);
    };
    index.canonical_set(Tree::MetadataDirty, target, Some(super::locality::FOLDING))?;
    let mut work = Building::new(current.0, current.1);
    work.target = Some(target);
    work.phase = 2;
    index.header.building = Some(work);
    Ok(true)
}

#[cfg(feature = "test-knobs")]
fn backfill_probe(room: &Digest32, publication: bool) -> Result<()> {
    let Some(directory) = std::env::var_os("VOX_TEST_HOLD_SESSION_BACKFILL") else {
        return Ok(());
    };
    let directory = std::path::PathBuf::from(directory);
    let room = crate::node::link::b32_encode(room);
    let run = || -> std::io::Result<()> {
        if publication {
            if std::fs::read_to_string(directory.join("engaged"))
                .ok()
                .as_deref()
                == Some(room.as_str())
            {
                std::fs::write(directory.join("published"), &room)?;
                eprintln!("RG13 backfill published {room}");
            }
        } else if std::fs::read_to_string(directory.join("arm"))
            .ok()
            .as_deref()
            == Some(room.as_str())
        {
            std::fs::remove_file(directory.join("arm"))?;
            std::fs::write(directory.join("engaged"), &room)?;
            eprintln!("RG13 backfill held before writer {room}");
            while !directory.join("release").exists() {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        }
        Ok(())
    };
    run().map_err(|error| Error::Path {
        op: "stage Session backfill proof",
        detail: error.to_string(),
    })
}

/// One ordinary page of work. The caller drives this from actor maintenance, not a client
/// wait loop. A reader sees the old valid generation or an explicit refreshing refusal.
pub(super) fn advance_owned(
    entries: &super::super::entry_store::EntryIndex,
    dag: &crate::log::dag::Dag,
    store: &Store,
    sek: &crate::atrest::sek::Sek,
    room: &crate::hash::Digest32,
    policy: super::source::SourcePolicy,
    now: u64,
) -> Result<bool> {
    let view = entries.render_view(store, sek, room)?;
    let public = view.session_revision();
    let snapshot = view.snapshot();
    let captured = Read::existing(snapshot, sek, room)?
        .map(|read| read.with_source_policy(policy, dag, &view, now));
    let header = captured
        .as_ref()
        .map(|read| read.header.clone())
        .unwrap_or_default();
    #[cfg(feature = "test-knobs")]
    if !header.locality && header.ready && header.published.is_some() {
        backfill_probe(room, false)?;
    }
    let fingerprint_ready = captured
        .as_ref()
        .map(|read| read.find(Tree::Counts, &super::storage::OPENING_FINGERPRINT_MARKER))
        .transpose()?
        .flatten()
        .is_some();
    // A fold interrupted in an older binary may already have processed openings without
    // lanes. Retire its work roots, rather than publishing a partial fingerprint.
    let work_fingerprint_ready = if header.building.as_ref().is_some_and(|work| work.phase != 7) {
        Read::open(snapshot, sek, room)?
            .work()?
            .find(Tree::Counts, &super::storage::OPENING_FINGERPRINT_MARKER)?
            .is_some()
    } else {
        true
    };
    let mut batch = store.batch()?;
    batch.derived();
    let mut index = Write::open(&mut batch, sek, room)?;
    let current = (public, header.private_generation);
    let mut started = false;
    if index.header.building.is_some() {
        // ADR-056 D-2: a fold is never restarted because its source changed. A change to a
        // Session marks that Session (`locality::source_change`), and a whole-room pass keeps
        // the change in the copy it builds. Only a fold an older binary began, which processed
        // openings without lanes, is retired; its target stays marked for the next fold.
        let retired = index
            .header
            .building
            .as_mut()
            .filter(|work| {
                work.phase != 7
                    && (!work_fingerprint_ready
                        || ((work.public, work.private) != current
                            && crate::node::mp11_mutant(
                                "VOX_MUTANT_D56_SESSION_FOLD_RESTARTS",
                                "a Session fold starts again whenever the room's Sessions change",
                            )))
            })
            .map(|work| {
                work.phase = 7;
                work.cursor = None;
                work.cleanup = 0;
                work.target
            });
        if let Some(Some(target)) = retired {
            index.canonical_set(Tree::MetadataDirty, target, Some(super::locality::CHANGED))?;
        }
    } else if !fingerprint_ready || !header.locality {
        // The whole-room pass is a migration of an index without per-Session locality, or
        // its repair; it is not how a change is applied.
        index.header.building = Some(Building::new(current.0, current.1));
        started = true;
    } else if start_target(&mut index, current, None)? {
        started = true;
    } else if index.header.published != Some(current) {
        // Every change a Session row reads marks its Session; none is marked, so the inputs
        // that moved the revisions change no row. The published view is complete to them.
        index.header.published = Some(current);
        index.seal()?;
        batch.commit()?;
        return Ok(true);
    } else {
        return Ok(false);
    }
    let state = index
        .header
        .building
        .clone()
        .ok_or_else(|| invalid("Session build absent"))?;
    let mut index = index.work()?;
    if started {
        index.set(
            Tree::Counts,
            super::storage::OPENING_FINGERPRINT_MARKER,
            Some(1),
        )?;
    }
    let mut cursor = state.cursor;
    let mut followed = None;
    match state.phase {
        1 => {
            for _ in 0..WORK_ROWS {
                let after = cursor
                    .map(|key| Position::from_key(&key).map(|p| (p.created, p.order, p.hash)))
                    .transpose()?;
                let Some(((created, clock, hash), fact)) = view.session_candidate(after)? else {
                    advance_phase(&mut index, 2)?;
                    break;
                };
                let position = Position {
                    created,
                    private: false,
                    order: clock,
                    hash,
                };
                let entry = view
                    .order()
                    .entry(&hash)?
                    .ok_or_else(|| invalid("Session public candidate entry missing"))?;
                match super::super::governance::content_eligibility_in(
                    view.read_index(),
                    &entry,
                    now,
                )? {
                    super::super::governance::ContentEligibility::Eligible => {}
                    super::super::governance::ContentEligibility::Ineligible => {
                        cursor = Some(position.key());
                        continue;
                    }
                    super::super::governance::ContentEligibility::Refreshing => {
                        return Err(Error::Profile(super::super::governance::REFRESHING));
                    }
                }
                let row = view
                    .row(&hash)?
                    .ok_or_else(|| invalid("Session public candidate missing"))?;
                let source = Source {
                    position,
                    author: row.author,
                    id: fact.cache,
                };
                if let Some(read) = &captured {
                    if !read.retained(source)? {
                        cursor = Some(position.key());
                        continue;
                    }
                }
                put_source(&mut index, source, &row.text)?;
                cursor = Some(position.key());
            }
        }
        2 if state.target.is_some() => {
            let target = state
                .target
                .ok_or_else(|| invalid("Session target missing"))?;
            for _ in 0..WORK_ROWS {
                let Some((key, source)) = super::locality::next_source(&index, &target, cursor)?
                else {
                    advance_phase(&mut index, 3)?;
                    break;
                };
                if let Some(body) = captured
                    .as_ref()
                    .map(|read| read.source(source))
                    .transpose()?
                    .flatten()
                {
                    put_source(&mut index, source, &body)?;
                }
                cursor = Some(key);
            }
        }
        2 => {
            if let Some(read) = &captured {
                for _ in 0..WORK_ROWS {
                    let Some((key, id)) = read.next(Tree::Candidates, cursor)? else {
                        advance_phase(&mut index, 3)?;
                        break;
                    };
                    let source = source(&read.descriptor(id)?)?;
                    if let Some(body) = read.source(source)? {
                        put_source(&mut index, source, &body)?;
                    }
                    cursor = Some(key);
                }
            } else {
                advance_phase(&mut index, 3)?;
            }
        }
        3 => {
            let read = Read::open(snapshot, sek, room)?
                .with_source_policy(policy, dag, &view, now)
                .work()?;
            for _ in 0..WORK_ROWS {
                let Some((key, id)) = read.next(Tree::Gathered, cursor)? else {
                    advance_phase(&mut index, 4)?;
                    break;
                };
                let source = source(&read.descriptor(id)?)?;
                if let Some(body) = read.source(source)? {
                    assemble(&mut index, source, &body)?;
                }
                cursor = Some(key);
            }
        }
        4 => {
            let read = Read::open(snapshot, sek, room)?
                .with_source_policy(policy, dag, &view, now)
                .work()?;
            // At most one metadata envelope is interpreted per turn. Its fields stream from
            // individual records; no declared part count controls a resident allocation.
            if let Some((key, id)) = read.next(Tree::Envelopes, cursor)? {
                let bytes = read.descriptor(id)?;
                let mut d = Decoder::new(&bytes);
                let envelope = EnvelopeRef::read(&mut d)?;
                d.finish()?;
                if let Some(event) = interpret(&read, envelope)? {
                    if let Some(body) = read.source(envelope.first)? {
                        super::locality::backfill_event(&mut index, envelope.first, &body, &event)?;
                    }
                    let id = index.put_descriptor(&event.bytes())?;
                    index.set(Tree::Events, key, Some(id))?;
                }
                cursor = Some(key);
            } else {
                advance_phase(&mut index, 5)?;
            }
        }
        5 if state.target.is_some() => {
            advance_phase(&mut index, 6)?;
        }
        5 => {
            for _ in 0..WORK_ROWS {
                let Some((key, id)) = index.next(Tree::Events, cursor)? else {
                    advance_phase(&mut index, 6)?;
                    break;
                };
                let event = Event::read(&index.descriptor(id)?)?;
                let retained = match &captured {
                    Some(read) => read.retained(event.source)?,
                    None => true,
                };
                if retained {
                    fold(&mut index, event)?;
                }
                cursor = Some(key);
            }
        }
        6 if state.target.is_some() => {
            let published =
                Read::open(snapshot, sek, room)?.with_source_policy(policy, dag, &view, now);
            let working = Read::open(snapshot, sek, room)?
                .with_source_policy(policy, dag, &view, now)
                .work()?;
            let groups = published.root(Tree::Groups)?;
            super::locality::publish(
                &mut index,
                state
                    .target
                    .ok_or_else(|| invalid("Session target missing"))?,
                &published,
                &working,
                current,
                groups,
            )?;
            followed = Some(groups);
        }
        6 => {
            index.set(
                Tree::Counts,
                super::storage::OPENING_FINGERPRINT_MARKER,
                Some(1),
            )?;
            index.publish()?;
            // Each change since the pass began is marked in the copy just published, so the
            // copy is complete to the current revisions once those Sessions are refolded.
            index.header.published = Some(current);
        }
        7 => {
            if index.cleanup(WORK_ROWS)? {
                // ADR-056 D-1: the next changed Session is the one after this target, so a
                // Session that keeps changing never holds the others back.
                if let Some(last) = state.target {
                    if start_target(&mut index, current, Some(last))? {
                        index = index.work()?;
                        index.set(
                            Tree::Counts,
                            super::storage::OPENING_FINGERPRINT_MARKER,
                            Some(1),
                        )?;
                    }
                }
            }
        }
        _ => return Err(invalid("Session build phase")),
    }
    if let Some(work) = &mut index.header.building {
        if work.phase == state.phase && state.phase != 7 {
            work.cursor = cursor;
        }
    }
    index.seal()?;
    if let Some(groups) = followed {
        // The waiting count was kept in step Session by Session (`waiting::opened`): it now
        // stands for the published groups, so it is not counted again.
        let mut published = Write::open(&mut batch, sek, room)?;
        super::waiting::follow(&mut published, groups)?;
        published.seal()?;
    }
    batch.commit()?;
    #[cfg(feature = "test-knobs")]
    if !header.locality && state.phase == 6 && state.target.is_none() {
        backfill_probe(room, true)?;
    }
    Ok(true)
}
