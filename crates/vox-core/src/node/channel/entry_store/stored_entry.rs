//! Local representation only: the immutable sparse Header remains the signed owner.
use super::*;
use crate::hash::sha256;
use crate::log::history::{SignedEntryKind, MAX_HEADER_BYTES};

// Not a network struct tag. Even an unsupported local version must never reach Entry's codec.
const PREFIX: &[u8] = b"\0vox/log-header\0";
const REFERENCE_BYTES: usize = 256;
const CURSOR: u64 = 36;
const CURSOR_BYTES: usize = 128;

struct HeaderRef {
    room: Digest32,
    author: Digest32,
    seq: u64,
    hash: Digest32,
    canonical: u64,
    digest: Digest32,
}

impl HeaderRef {
    fn wire(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.array(7)
            .uint(1)
            .bytes(&self.room)
            .bytes(&self.author)
            .uint(self.seq)
            .bytes(&self.hash)
            .uint(self.canonical)
            .bytes(&self.digest);
        let mut wire = PREFIX.to_vec();
        wire.extend_from_slice(&e.finish());
        wire
    }

    fn parse(wire: &[u8]) -> Result<Self> {
        if wire.len() > REFERENCE_BYTES {
            return Err(invalid("stored header reference size"));
        }
        let mut d = Decoder::new(&wire[PREFIX.len()..]);
        if d.array()? != 7 || d.uint()? != 1 {
            return Err(invalid("stored header reference version"));
        }
        let reference = Self {
            room: digest(&mut d)?,
            author: digest(&mut d)?,
            seq: d.uint()?,
            hash: digest(&mut d)?,
            canonical: d.uint()?,
            digest: digest(&mut d)?,
        };
        d.finish()?;
        if reference.seq == 0 || reference.canonical == 0 || reference.wire() != wire {
            return Err(invalid("stored header reference canonical encoding"));
        }
        Ok(reference)
    }
}

fn digest(d: &mut Decoder<'_>) -> Result<Digest32> {
    d.bytes()?
        .try_into()
        .map_err(|_| invalid("stored header reference digest"))
}

fn content_header(entry: &Entry) -> bool {
    entry.payload.is_none()
        && entry.is_signed()
        && entry
            .skeleton
            .v2
            .as_ref()
            .is_some_and(|v| v.kind == SignedEntryKind::Content)
}

impl Source<'_> {
    fn reference_entry(
        &self,
        sek: &Sek,
        room: &Digest32,
        log: u64,
        wire: &[u8],
        roots: Option<Roots>,
    ) -> Result<Entry> {
        let reference = HeaderRef::parse(wire)?;
        if reference.room != *room {
            return Err(invalid("stored header reference room"));
        }
        let roots = match roots {
            Some(roots) => roots,
            None => {
                let directory = self
                    .open(sek, room, SegmentKind::EntryIndex, DIRECTORY)?
                    .ok_or(invalid("stored header directory missing"))?;
                Directory::parse(&directory)?.active
            }
        };
        let at = Locator {
            author: reference.author,
            seq: reference.seq,
            log,
        };
        if !self.published_header_location(sek, room, roots, &reference.hash, at)? {
            return Err(invalid("stored header reference publication"));
        }
        let (canonical, header) = self
            .canonical_header(sek, room, roots.sparse, &reference.hash)?
            .ok_or(invalid("stored header reference owner missing"))?;
        if canonical != reference.canonical || sha256(&header) != reference.digest {
            return Err(invalid("stored header reference owner differs"));
        }
        let entry = Entry::from_wire(&header)?;
        if !content_header(&entry)
            || entry.skeleton.channel_id != *room
            || entry.skeleton.author_id != reference.author
            || entry.skeleton.seq != reference.seq
            || entry.entry_hash() != reference.hash
            || entry.header_wire().as_slice() != header.as_slice()
        {
            return Err(invalid("stored header reference identity"));
        }
        Ok(entry)
    }

    pub(super) fn stored_entry(
        &self,
        sek: &Sek,
        room: &Digest32,
        log: u64,
        wire: &[u8],
        roots: Option<Roots>,
    ) -> Result<Entry> {
        if wire.starts_with(PREFIX) {
            self.reference_entry(sek, room, log, wire, roots)
        } else {
            Entry::from_wire(wire)
        }
    }

    pub(super) fn stored_header(
        &self,
        sek: &Sek,
        room: &Digest32,
        log: u64,
        wire: &[u8],
        roots: Option<Roots>,
    ) -> Result<(Entry, bool)> {
        if wire.starts_with(PREFIX) {
            self.reference_entry(sek, room, log, wire, roots)
                .map(|entry| (entry, false))
        } else {
            Entry::header_from_wire(wire)
        }
    }

    fn published_header_location(
        &self,
        sek: &Sek,
        room: &Digest32,
        roots: Roots,
        hash: &Digest32,
        at: Locator,
    ) -> Result<bool> {
        Ok(roots.sparse.enabled
            && self.sparse_effect_finished(sek, room, roots.sparse, hash)?
            && self.find(sek, room, roots.hash, &hashed(hash))? == Some(at)
            && self.find(sek, room, roots.sequence, &position(&at.author, at.seq))? == Some(at))
    }
}

impl Write<'_, '_> {
    /// Only already-published bodyless Content is eligible. This changes no causal,
    /// retention, first-seen, missing, owed or refill-authorization fact.
    pub(crate) fn deduplicate_bodyless(&mut self, entry: &Entry, log: u64) -> Result<bool> {
        if self.directory.phase != Phase::Idle
            || !self.directory.active.sparse.enabled
            || !content_header(entry)
        {
            return Ok(false);
        }
        let raw = Source::Batch(self.batch)
            .open_bounded(
                self.sek,
                self.channel,
                SegmentKind::LogDb,
                log,
                MAX_HEADER_BYTES,
            )?
            .ok_or(invalid("bodyless source missing"))?;
        self.deduplicate_bodyless_wire(entry, log, &raw)
    }

    fn deduplicate_bodyless_wire(&mut self, entry: &Entry, log: u64, raw: &[u8]) -> Result<bool> {
        let source = Source::Batch(self.batch);
        let roots = self.directory.active;
        let hash = entry.entry_hash();
        let at = Locator {
            author: entry.skeleton.author_id,
            seq: entry.skeleton.seq,
            log,
        };
        if entry.skeleton.channel_id != *self.channel {
            return Err(invalid("bodyless source room differs"));
        }
        if !source.published_header_location(self.sek, self.channel, roots, &hash, at)? {
            return Ok(false);
        }
        let Some((canonical, header)) =
            source.canonical_header(self.sek, self.channel, roots.sparse, &hash)?
        else {
            return Ok(false);
        };
        let owner = Entry::from_wire(&header)?;
        if !content_header(&owner)
            || owner.skeleton.channel_id != *self.channel
            || owner.entry_hash() != hash
            || owner.skeleton.author_id != at.author
            || owner.skeleton.seq != at.seq
            || owner.header_wire().as_slice() != header.as_slice()
        {
            return Err(invalid("bodyless canonical header identity"));
        }
        // A valid differently randomized signature owns the same hash but is NOT this copy.
        if entry.header_wire().as_slice() != header.as_slice() {
            return Ok(false);
        }
        if raw.starts_with(PREFIX) {
            source.reference_entry(self.sek, self.channel, log, raw, Some(roots))?;
            return Ok(false);
        }
        if raw != header.as_slice() {
            return Err(invalid("bodyless source changed"));
        }
        let reference = HeaderRef {
            room: *self.channel,
            author: at.author,
            seq: at.seq,
            hash,
            canonical,
            digest: sha256(&header),
        }
        .wire();
        if reference.len() > REFERENCE_BYTES {
            return Err(invalid("bodyless reference size"));
        }
        let sealed = seal_segment(self.sek, SegmentKind::LogDb, log, &reference)?;
        self.batch
            .put_segment(self.channel, SegmentKind::LogDb, log, &sealed)?;
        Ok(true)
    }
}

struct Cursor {
    instance: [u8; 16],
    after: u64,
    high: u64,
    done: bool,
}

impl Cursor {
    fn parse(wire: &[u8]) -> Result<Self> {
        if wire.len() > CURSOR_BYTES {
            return Err(invalid("bodyless cleanup cursor size"));
        }
        let mut d = Decoder::new(wire);
        if d.array()? != 5 || d.uint()? != 1 {
            return Err(invalid("bodyless cleanup cursor version"));
        }
        let cursor = Self {
            instance: d
                .bytes()?
                .try_into()
                .map_err(|_| invalid("bodyless cleanup instance"))?,
            after: d.uint()?,
            high: d.uint()?,
            done: flag(&mut d)?,
        };
        d.finish()?;
        if cursor.instance == [0; 16]
            || cursor.after > cursor.high
            || (cursor.done && cursor.after != cursor.high)
            || cursor.wire() != wire
        {
            return Err(invalid("bodyless cleanup cursor identity"));
        }
        Ok(cursor)
    }

    fn wire(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.array(5)
            .uint(1)
            .bytes(&self.instance)
            .uint(self.after)
            .uint(self.high)
            .uint(u64::from(self.done));
        e.finish()
    }
}

impl Write<'_, '_> {
    /// One fair-maintenance slice, never an opening-time scan. Everything inspected,
    /// replaced and checkpointed belongs to this Batch; no prepared raw row can go stale.
    pub(crate) fn cleanup_bodyless_headers(&mut self, instance: [u8; 16]) -> Result<bool> {
        if self.directory.history_instance != instance
            || self.directory.phase != Phase::Idle
            || !self.directory.active.sparse.enabled
        {
            return Ok(false);
        }
        let prior = Source::Batch(self.batch).open_bounded(
            self.sek,
            self.channel,
            SegmentKind::KeyMaterial,
            CURSOR,
            CURSOR_BYTES,
        )?;
        let cursor = prior.as_ref().map(|wire| Cursor::parse(wire)).transpose()?;
        let mut cursor = match cursor {
            Some(cursor) if cursor.instance == instance => cursor,
            _ => Cursor {
                instance,
                after: 0,
                high: self
                    .batch
                    .last_segment_id(self.channel, SegmentKind::LogDb)?
                    .unwrap_or(0),
                done: false,
            },
        };
        if cursor.done {
            return Ok(false);
        }
        let mut bytes = 0usize;
        for _ in 0..DUE_ENTRIES {
            let next = self.batch.segment_id_after(
                self.channel,
                SegmentKind::LogDb,
                Some(cursor.after),
            )?;
            let Some(log) = next.filter(|log| *log <= cursor.high) else {
                cursor.after = cursor.high;
                cursor.done = true;
                break;
            };
            let size = self
                .batch
                .segment_stored_bytes(self.channel, SegmentKind::LogDb, log)?
                .ok_or(invalid("bodyless cleanup source missing"))?;
            // Any eligible v2 header fits MAX_HEADER_BYTES. Larger full rows need no decode.
            if size > MAX_HEADER_BYTES + 64 {
                cursor.after = log;
                continue;
            }
            // Reserve the canonical owner read too; neither row is copied twice.
            let charge = size.saturating_add(MAX_HEADER_BYTES);
            if charge > DUE_PAYLOAD_BYTES.saturating_sub(bytes) {
                break;
            }
            let source = Source::Batch(self.batch);
            let raw = source
                .open_bounded(
                    self.sek,
                    self.channel,
                    SegmentKind::LogDb,
                    log,
                    MAX_HEADER_BYTES,
                )?
                .ok_or(invalid("bodyless cleanup source missing"))?;
            let (entry, held) = source.stored_header(
                self.sek,
                self.channel,
                log,
                &raw,
                Some(self.directory.active),
            )?;
            bytes += charge;
            if !held && !raw.starts_with(PREFIX) && content_header(&entry) {
                self.deduplicate_bodyless_wire(&entry, log, &raw)?;
            }
            cursor.after = log;
            if log == cursor.high {
                cursor.done = true;
                break;
            }
        }
        let sealed = seal_segment(self.sek, SegmentKind::KeyMaterial, CURSOR, &cursor.wire())?;
        self.batch
            .put_segment(self.channel, SegmentKind::KeyMaterial, CURSOR, &sealed)?;
        Ok(true)
    }
}
