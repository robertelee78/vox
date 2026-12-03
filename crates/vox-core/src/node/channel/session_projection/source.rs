//! Short, authenticated source reads. A bundle reader retains one ordinary record's body,
//! independent of the number of parts or the total metadata length.

use crate::atrest::sek::{Sek, TAG_LEN};
use crate::atrest::store::{open_segment, SegmentKind};
use crate::cbor::Decoder;
use crate::error::{Error, Result};
use crate::hash::Digest32;
use crate::node::store::Snapshot;

use super::record::{EnvelopeRef, Part, Source};
use super::storage::{Read, Tree};
use super::text::Input;

/// The lifetimes in force and their fences (`ChannelState::expiry`): a metadata source the
/// shorter lifetime expired stays expired after a lengthening, as the Session item itself does.
pub(super) type SourcePolicy = crate::node::retention::Expiry;

pub(super) struct Eligibility<'a> {
    pub policy: SourcePolicy,
    pub room: &'a Digest32,
    pub dag: &'a crate::log::dag::Dag,
    pub view: &'a super::super::entry_store::RenderView<'a>,
    pub now: u64,
}

/// A published locator may outlive its selected source while the bounded fold rebuilds.
/// Retirement is proved from the exact current locator in this same snapshot, never inferred
/// from an unrelated revision change or from a missing body alone.
pub(super) fn retained(read: &Read<'_>, scope: &Eligibility<'_>, source: Source) -> Result<bool> {
    let snapshot = scope.view.snapshot();
    let room = scope.room;
    let sek = scope.view.key();
    let retention_now = scope
        .now
        .max(super::super::retention_clock::read_snapshot(snapshot, sek, room)?.observed_ms);
    if source.position.private {
        let mut key = [0; 64];
        key[..32].copy_from_slice(&source.position.hash);
        let current = read.canonical_find(Tree::PrivateHash, &key)?;
        let Some(descriptor) = read.canonical_find(Tree::Candidates, &source.position.key())?
        else {
            if current.is_some() {
                return Err(invalid("Session metadata candidate missing"));
            }
            return Ok(false);
        };
        let bytes = read.descriptor(descriptor)?;
        let mut d = Decoder::new(&bytes);
        let candidate = Source::read(&mut d)?;
        d.finish()?;
        if candidate != source || current != Some(source.id) {
            return Err(invalid("Session metadata candidate binding"));
        }
        let sealed = snapshot
            .get_segment(room, SegmentKind::PrivateSession, source.id)?
            .ok_or_else(|| invalid("Session metadata source missing"))?;
        if sealed.ciphertext.len()
            > (2 * crate::node::sessionstream::MAX_RECORD).saturating_add(TAG_LEN)
        {
            return Err(invalid("Session metadata source exceeds record format"));
        }
        let bytes = open_segment(sek, SegmentKind::PrivateSession, source.id, &sealed)?;
        let saved = super::super::private_session::Stored::read(&bytes)?;
        let row = saved
            .row
            .as_ref()
            .ok_or_else(|| invalid("Session metadata source is not readable"))?;
        if row.entry_hash != source.position.hash
            || row.author != source.author
            || row.created_millis != source.position.created
        {
            return Err(invalid("Session metadata source binding"));
        }
        let kind = usize::from(!crate::node::sessions::is_record(&row.body));
        let claimed = row.created_millis;
        return Ok(!scope.policy.expired(
            kind,
            saved.first_seen.min(claimed),
            saved.first_seen,
            saved.arrival,
            retention_now,
            scope.view,
        )?);
    }
    let Some(fact) = scope.view.fact(&source.position.hash)? else {
        return Ok(false);
    };
    if fact.created != source.position.created {
        return Err(invalid("Session metadata source binding"));
    }
    let entry = scope
        .dag
        .get_by_hash(scope.view.read_index(), &source.position.hash)?
        .ok_or_else(|| invalid("Session metadata entry missing"))?;
    if entry.skeleton.channel_id != *room || entry.skeleton.author_id != source.author {
        return Err(invalid("Session metadata source binding"));
    }
    match super::super::governance::content_eligibility_in(
        scope.view.read_index(),
        &entry,
        scope.now,
    )? {
        super::super::governance::ContentEligibility::Eligible => {}
        super::super::governance::ContentEligibility::Ineligible => return Ok(false),
        super::super::governance::ContentEligibility::Refreshing => {
            return Err(Error::Profile(super::super::governance::REFRESHING));
        }
    }
    let row = scope
        .view
        .row(&source.position.hash)?
        .ok_or_else(|| invalid("Session metadata source missing"))?;
    if row.author != source.author || row.created_millis != source.position.created {
        return Err(invalid("Session metadata source binding"));
    }
    let tracked = scope
        .view
        .retention(&source.position.hash)?
        .ok_or_else(|| invalid("Session metadata retention missing"))?;
    if tracked.cache_id != Some(fact.cache) {
        return Err(invalid("Session metadata retention binding"));
    }
    if fact.cache != source.id {
        // All replacement body, age and author bindings above remain mandatory.
        return Ok(false);
    }
    if entry
        .payload
        .as_deref()
        .is_some_and(super::super::retained_control)
    {
        return Ok(true);
    }
    Ok(!scope.policy.expired(
        usize::from(tracked.steps),
        tracked.base(),
        tracked.first_seen_ms,
        tracked.arrival,
        retention_now,
        scope.view,
    )?)
}

fn invalid(why: &'static str) -> Error {
    Error::MalformedAtRest(why)
}

/// A source descriptor is an authenticated locator, not authority. Current room/drive
/// eligibility is checked by the actor for each query/chunk before this reader is created.
pub(super) fn body(
    snapshot: &Snapshot,
    sek: &Sek,
    room: &Digest32,
    source: Source,
) -> Result<String> {
    let kind = if source.position.private {
        SegmentKind::PrivateSession
    } else {
        SegmentKind::PlaintextCache
    };
    let sealed = snapshot
        .get_segment(room, kind, source.id)?
        .ok_or_else(|| invalid("Session metadata source missing"))?;
    // These are existing record limits, not new limits on assembled metadata fields.
    let max = if source.position.private {
        2 * crate::node::sessionstream::MAX_RECORD
    } else {
        crate::node::content::MAX_TEXT_LEN + 1024
    };
    if sealed.ciphertext.len() > max.saturating_add(TAG_LEN) {
        return Err(invalid("Session metadata source exceeds record format"));
    }
    let bytes = open_segment(sek, kind, source.id, &sealed)?;
    let (hash, author, created, text) = if source.position.private {
        let saved = super::super::private_session::Stored::read(&bytes)?;
        let row = saved
            .row
            .ok_or_else(|| invalid("Session metadata source is not readable"))?;
        (row.entry_hash, row.author, row.created_millis, row.body)
    } else {
        let super::super::CacheRow::Text(row) = super::super::parse_cache(&bytes)? else {
            return Err(invalid("Session metadata source cache kind"));
        };
        (row.entry_hash, row.author, row.created_millis, row.text)
    };
    if hash != source.position.hash || author != source.author || created != source.position.created
    {
        return Err(invalid("Session metadata source binding"));
    }
    Ok(text)
}

pub(super) struct EnvelopeInput<'a> {
    read: &'a Read<'a>,
    envelope: EnvelopeRef,
    loaded: Option<(u64, String)>,
    retired: bool,
}

impl<'a> EnvelopeInput<'a> {
    pub fn new(read: &'a Read<'a>, envelope: EnvelopeRef) -> Self {
        Self {
            read,
            envelope,
            loaded: None,
            retired: false,
        }
    }

    pub fn retired(&self) -> bool {
        self.retired
    }

    fn source(&mut self, source: Source) -> Result<String> {
        match self.read.source(source)? {
            Some(text) => Ok(text),
            None => {
                self.retired = true;
                Err(Error::Profile("Session metadata source retired"))
            }
        }
    }

    fn load(&mut self, offset: u64) -> Result<()> {
        if self
            .loaded
            .as_ref()
            .is_some_and(|(start, text)| offset >= *start && offset - *start < text.len() as u64)
        {
            return Ok(());
        }
        if self.envelope.bundle.is_none() {
            let text = self.source(self.envelope.first)?;
            if text.len() as u64 != self.envelope.bytes {
                return Err(invalid("Session metadata source length changed"));
            }
            self.loaded = Some((0, text));
            return Ok(());
        }
        let first = self.envelope.first.position.hash;
        let mut bound = Part::key(&first, offset);
        // last_before is exclusive. The unused final byte includes the exact offset key.
        bound[63] = 1;
        let (key, id) = self
            .read
            .previous(Tree::Parts, Some(bound))?
            .ok_or_else(|| invalid("Session metadata part missing"))?;
        if key[..32] != first {
            return Err(invalid("Session metadata part bundle differs"));
        }
        let bytes = self.read.descriptor(id)?;
        let mut d = Decoder::new(&bytes);
        let part = Part::read(&mut d)?;
        d.finish()?;
        if key != Part::key(&first, part.offset)
            || part.source.author != self.envelope.first.author
            || part.number > self.envelope.parts
            || offset < part.offset
            || offset - part.offset >= part.bytes
        {
            return Err(invalid("Session metadata part range"));
        }
        let text = self.source(part.source)?;
        let envelope = vox_agentcomms::envelope::Envelope::parse(&text)
            .map_err(|_| invalid("Session metadata part envelope changed"))?;
        if envelope.body.len() as u64 != part.bytes {
            return Err(invalid("Session metadata part body changed"));
        }
        self.loaded = Some((part.offset, envelope.body));
        Ok(())
    }
}

impl Input for EnvelopeInput<'_> {
    fn len(&self) -> u64 {
        self.envelope.bytes
    }

    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> Result<usize> {
        if offset > self.envelope.bytes {
            return Err(invalid("Session metadata source offset"));
        }
        if offset == self.envelope.bytes || out.is_empty() {
            return Ok(0);
        }
        self.load(offset)?;
        let (start, text) = self
            .loaded
            .as_ref()
            .ok_or_else(|| invalid("Session source not loaded"))?;
        let at =
            usize::try_from(offset - *start).map_err(|_| invalid("Session source offset width"))?;
        let remaining = &text.as_bytes()[at..];
        let n = out.len().min(remaining.len());
        out[..n].copy_from_slice(&remaining[..n]);
        Ok(n)
    }
}
