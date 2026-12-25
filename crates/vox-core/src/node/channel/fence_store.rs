//! Candidate evidence is separate from ordinary verification cursors and permissions.
//! Every mutation uses the room's existing writer, allocator and sealed transaction. Incoming
//! pages stay hidden until a guarded atomic switch; deleting a generation deletes its pages,
//! never another generation's content-deduplicated storage.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{entry_store, ChannelState, Store};
use crate::atrest::sek::WeakSek;
use crate::cbor::{Decoder, Encoder};
use crate::error::{Error, Result};
use crate::hash::{sha256, sha256_concat, Digest32};
use crate::node::fence_post::{
    Evidence, Manifest, Subject, MAX_BYTES, MAX_MANIFEST_BYTES, PAGE_BYTES,
};

const MAX_SUBJECTS: u64 = 3 * 2048 + 256;
const MAX_FOREIGN: u64 = 256;
const MAX_INCOMING: u64 = 64;
const MAX_RESERVED: u64 = 512 * 1024 * 1024;
const MAX_INCOMING_BYTES: u64 = 64 * 1024 * 1024;
const INCOMING_TTL_MS: u64 = 24 * 60 * 60 * 1000;
const MAX_PINS: usize = 4096;
const SLOT_BYTES: usize = 1024;
const STATS: [u8; 64] = [0; 64];
type Key = [u8; 64];

fn invalid(why: &'static str) -> Error {
    Error::MalformedAtRest(why)
}
fn pending(why: &'static str) -> Error {
    Error::Profile(why)
}
fn digest(d: &mut Decoder<'_>) -> Result<Digest32> {
    d.bytes()?
        .try_into()
        .map_err(|_| invalid("fence store digest"))
}
fn subject_key(subject: Subject) -> Key {
    let mut e = Encoder::new();
    subject.encode(&mut e);
    let mut key = [0; 64];
    key[0] = 1;
    key[1..33].copy_from_slice(&sha256(&e.finish()));
    key
}
fn object_key(id: &Digest32) -> Key {
    let mut key = [0; 64];
    key[0] = 2;
    key[1..33].copy_from_slice(id);
    key
}
fn page_key(id: &Digest32, index: usize) -> Key {
    let mut key = object_key(id);
    key[0] = 3;
    key[33..37].copy_from_slice(&(index as u32).to_be_bytes());
    key
}
fn before(mut hash: Digest32) -> Option<Digest32> {
    for index in (0..hash.len()).rev() {
        if hash[index] != 0 {
            hash[index] -= 1;
            return Some(hash);
        }
        hash[index] = 255;
    }
    None
}
fn reclaim_before(subject: Subject) -> Option<Digest32> {
    let key = subject_key(subject);
    let mut hash = [0; 32];
    hash.copy_from_slice(&key[1..33]);
    before(hash)
}
fn foreign(subject: Subject, me: Digest32) -> bool {
    match subject {
        Subject::Authority(_) => false,
        Subject::AuthorityFor { signer, recipient } => signer != me && recipient != me,
        Subject::Sender { sender, recipient } => sender != me && recipient != me,
    }
}

pub(super) trait Records {
    fn record(&self, key: &Key, limit: usize) -> Result<Option<Zeroizing<Vec<u8>>>>;
}
impl Records for entry_store::Read<'_> {
    fn record(&self, key: &Key, limit: usize) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.fence_record(key, limit)
    }
}
impl Records for entry_store::View<'_, '_> {
    fn record(&self, key: &Key, limit: usize) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.fence_record(key, limit)
    }
}

pub(super) fn active(read: &impl Records, subject: Subject, id: Digest32) -> Result<bool> {
    Ok(Slot::load(read, subject)?
        .and_then(|slot| slot.current)
        .is_some_and(|hold| hold.serve && hold.id == id))
}

impl Records for entry_store::Write<'_, '_> {
    fn record(&self, key: &Key, limit: usize) -> Result<Option<Zeroizing<Vec<u8>>>> {
        self.fence_record(key, limit)
    }
}

#[derive(Default)]
struct Stats {
    subjects: u64,
    foreign: u64,
    reserved: u64,
    incoming: u64,
    incoming_bytes: u64,
    after: Option<Digest32>,
}
impl Stats {
    fn load(read: &impl Records) -> Result<Self> {
        let Some(bytes) = read.record(&STATS, 256)? else {
            return Ok(Self::default());
        };
        let mut d = Decoder::new(&bytes);
        if d.array()? != 7 || d.uint()? != 1 {
            return Err(invalid("fence store accounting format"));
        }
        let result = Self {
            subjects: d.uint()?,
            foreign: d.uint()?,
            reserved: d.uint()?,
            incoming: d.uint()?,
            incoming_bytes: d.uint()?,
            after: match d.array()? {
                0 => None,
                1 => Some(digest(&mut d)?),
                _ => return Err(invalid("fence maintenance cursor")),
            },
        };
        d.finish()?;
        if result.subjects > MAX_SUBJECTS
            || result.foreign > MAX_FOREIGN
            || result.reserved > MAX_RESERVED
            || result.incoming > MAX_INCOMING
            || result.incoming_bytes > MAX_INCOMING_BYTES
        {
            return Err(invalid("fence store accounting bounds"));
        }
        Ok(result)
    }
    fn save(&self, write: &mut entry_store::Write<'_, '_>) -> Result<()> {
        let mut e = Encoder::new();
        e.array(7)
            .uint(1)
            .uint(self.subjects)
            .uint(self.foreign)
            .uint(self.reserved)
            .uint(self.incoming)
            .uint(self.incoming_bytes);
        match self.after {
            Some(after) => {
                e.array(1).bytes(&after);
            }
            None => {
                e.array(0);
            }
        }
        write.fence_replace(STATS, Some(&e.finish()))
    }
}

#[derive(Clone)]
struct Hold {
    id: Digest32,
    binding: Digest32,
    started_ms: u64,
    pages: [u64; 2],
    serve: bool,
}
impl Hold {
    fn has(&self, index: usize) -> bool {
        index < 128 && self.pages[index / 64] & (1 << (index % 64)) != 0
    }
    fn set(&mut self, index: usize) {
        self.pages[index / 64] |= 1 << (index % 64);
    }
    fn clear(&mut self, index: usize) {
        self.pages[index / 64] &= !(1 << (index % 64));
    }
    fn complete(&self, manifest: &Manifest) -> bool {
        (0..manifest.pages.len()).all(|i| self.has(i))
    }
    fn encode(value: Option<&Self>, e: &mut Encoder) {
        if let Some(value) = value {
            e.array(6)
                .bytes(&value.id)
                .bytes(&value.binding)
                .uint(value.started_ms)
                .uint(value.pages[0])
                .uint(value.pages[1])
                .uint(u64::from(value.serve));
        } else {
            e.array(0);
        }
    }
    fn decode(d: &mut Decoder<'_>) -> Result<Option<Self>> {
        match d.array()? {
            0 => Ok(None),
            6 => {
                let result = Self {
                    id: digest(d)?,
                    binding: digest(d)?,
                    started_ms: d.uint()?,
                    pages: [d.uint()?, d.uint()?],
                    serve: match d.uint()? {
                        0 => false,
                        1 => true,
                        _ => return Err(invalid("fence serving flag")),
                    },
                };
                Ok(Some(result))
            }
            _ => Err(invalid("fence hold format")),
        }
    }
}
struct Slot {
    subject: Subject,
    current: Option<Hold>,
    incoming: Option<Hold>,
    retired: Option<Hold>,
    // One current original-source contradiction, not an assertion of feed fork. Repackaging
    // the same invalid artifact cannot make it eligible again after its pages are deleted.
    blocked: Option<Digest32>,
}
impl Slot {
    fn parse(bytes: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(bytes);
        if d.array()? != 6 || d.uint()? != 1 {
            return Err(invalid("fence subject format"));
        }
        let result = Self {
            subject: Subject::decode(&mut d)?,
            current: Hold::decode(&mut d)?,
            incoming: Hold::decode(&mut d)?,
            retired: Hold::decode(&mut d)?,
            blocked: match d.array()? {
                0 => None,
                1 => Some(digest(&mut d)?),
                _ => return Err(invalid("fence blocked digest")),
            },
        };
        d.finish()?;
        Ok(result)
    }
    fn load(read: &impl Records, subject: Subject) -> Result<Option<Self>> {
        read.record(&subject_key(subject), SLOT_BYTES)?
            .map(|bytes| {
                let slot = Self::parse(&bytes)?;
                if slot.subject != subject {
                    return Err(invalid("fence subject locator"));
                }
                Ok(slot)
            })
            .transpose()
    }
    fn save(&self, write: &mut entry_store::Write<'_, '_>) -> Result<()> {
        let mut e = Encoder::new();
        e.array(6).uint(1);
        self.subject.encode(&mut e);
        Hold::encode(self.current.as_ref(), &mut e);
        Hold::encode(self.incoming.as_ref(), &mut e);
        Hold::encode(self.retired.as_ref(), &mut e);
        match self.blocked {
            Some(blocked) => {
                e.array(1).bytes(&blocked);
            }
            None => {
                e.array(0);
            }
        }
        let previous = Self::load(write, self.subject)?;
        let held = |slot: &Self| slot.current.as_ref().filter(|h| h.serve).map(|h| h.id);
        if previous.as_ref().and_then(held) != held(self) {
            let key = subject_key(self.subject);
            if let Subject::AuthorityFor { recipient, .. } = self.subject {
                let stamp = super::current::inventory_slot(&recipient);
                let prior = write.fence_record(&stamp, 32)?.unwrap_or_default();
                let next = sha256_concat(&[
                    b"vox/issuer-selection/v1",
                    &prior,
                    &key,
                    &held(self).unwrap_or_default(),
                ]);
                write.fence_replace(stamp, Some(&next))?;
            }
            write.current_service_changed(&key)?;
        }
        write.fence_replace(subject_key(self.subject), Some(&e.finish()))
    }
    fn exact(&self, id: Digest32, incoming: bool) -> Option<&Hold> {
        self.current
            .iter()
            .chain(self.retired.iter())
            .chain(self.incoming.iter().filter(|_| incoming))
            .find(|hold| hold.id == id)
    }
}
fn manifest(read: &impl Records, subject: Subject, id: Digest32) -> Result<Manifest> {
    let bytes = read
        .record(&object_key(&id), MAX_MANIFEST_BYTES)?
        .ok_or(invalid("fence manifest missing"))?;
    let manifest = Manifest::from_wire(&bytes)?;
    if manifest.id() != id
        || manifest.subject != subject
        || manifest.pages.len() > 128
        || manifest.length > MAX_BYTES as u64
    {
        return Err(invalid("fence manifest locator"));
    }
    Ok(manifest)
}
fn plan(read: &impl Records, subject: Subject, hold: &Hold) -> Result<PagePlan> {
    let manifest = manifest(read, subject, hold.id)?;
    let missing = (0..manifest.pages.len())
        .filter(|i| !hold.has(*i))
        .map(|i| i as u32)
        .collect();
    Ok(PagePlan {
        manifest,
        binding: hold.binding,
        missing,
    })
}
fn collect(read: &impl Records, subject: Subject, hold: &Hold) -> Result<Option<Evidence>> {
    let manifest = manifest(read, subject, hold.id)?;
    if !hold.complete(&manifest) {
        return Ok(None);
    }
    let mut bytes = Vec::with_capacity(manifest.length as usize);
    for index in 0..manifest.pages.len() {
        let page = read
            .record(&page_key(&hold.id, index), PAGE_BYTES)?
            .ok_or(invalid("fence complete page missing"))?;
        manifest.check_page(index, &page)?;
        bytes.extend_from_slice(&page);
    }
    if bytes.len() != manifest.length as usize || sha256(&bytes) != manifest.digest {
        return Err(invalid("fence whole artifact digest"));
    }
    Ok(Some(Evidence { manifest, bytes }))
}

pub(crate) struct PagePlan {
    pub(crate) manifest: Manifest,
    pub(crate) binding: Digest32,
    pub(crate) missing: Vec<u32>,
}
pub(crate) struct HoldSummary {
    pub(crate) manifest: Manifest,
    pub(crate) binding: Digest32,
}
pub(crate) struct HoldPage {
    pub(crate) holds: Vec<HoldSummary>,
    pub(crate) next: Option<Digest32>,
}
#[derive(Default)]
pub(crate) struct Pins(BTreeMap<(Digest32, Digest32), Weak<Pin>>);

/// A stalled connection must not keep a retired generation alive indefinitely.
/// Only holders and in-flight writes own the sender. A waiter never owns a pin.
pub(crate) struct Pin {
    valid: AtomicBool,
    released: tokio::sync::watch::Sender<()>,
    deadline: tokio::time::Instant,
}

impl Pin {
    pub(crate) fn valid(&self) -> bool {
        self.valid.load(Ordering::Acquire) && tokio::time::Instant::now() < self.deadline
    }
}

pub(crate) struct Release {
    edge: tokio::sync::watch::Receiver<()>,
    deadline: tokio::time::Instant,
}

impl Release {
    pub(crate) async fn wait(mut self) {
        let _ = tokio::time::timeout_at(self.deadline, self.edge.changed()).await;
    }
}

pub(crate) enum Reclaim {
    Ready,
    More,
    Pinned(Release),
}
impl Pins {
    fn release(&self, room: Digest32, id: Digest32) -> Option<Release> {
        let pin = self.0.get(&(room, id))?.upgrade()?;
        pin.valid().then(|| Release {
            edge: pin.released.subscribe(),
            deadline: pin.deadline,
        })
    }
    fn invalidate(&mut self, room: Digest32, id: Digest32) {
        if let Some(pin) = self.0.remove(&(room, id)).and_then(|pin| pin.upgrade()) {
            pin.valid.store(false, Ordering::Release);
            pin.released.send_replace(());
        }
    }
    fn acquire(&mut self, room: Digest32, id: Digest32) -> Result<Arc<Pin>> {
        if let Some(pin) = self
            .0
            .get(&(room, id))
            .and_then(Weak::upgrade)
            .filter(|p| p.valid())
        {
            return Ok(pin);
        }
        self.0
            .retain(|_, pin| pin.upgrade().is_some_and(|p| p.valid()));
        if self.0.len() >= MAX_PINS {
            return Err(pending("room evidence serving credits are occupied"));
        }
        let pin = Arc::new(Pin {
            valid: AtomicBool::new(true),
            released: tokio::sync::watch::Sender::new(()),
            deadline: tokio::time::Instant::now() + std::time::Duration::from_secs(60),
        });
        self.0.insert((room, id), Arc::downgrade(&pin));
        Ok(pin)
    }
}

/// A connection retains only this exact generation pin, never a database snapshot, key,
/// plaintext artifact or authorization. Lock revokes the weak key; invalidation revokes the pin.
pub(crate) struct FenceHold {
    pin: Arc<Pin>,
    sek: WeakSek,
    room: Digest32,
    subject: Subject,
    manifest: Manifest,
    binding: Digest32,
}
impl FenceHold {
    pub(crate) fn manifest(&self) -> &Manifest {
        &self.manifest
    }
    pub(crate) fn binding(&self) -> Digest32 {
        self.binding
    }
    pub(crate) fn validity(&self) -> Arc<Pin> {
        Arc::clone(&self.pin)
    }
    pub(crate) fn page(&self, store: &Store, index: usize) -> Result<Option<Vec<u8>>> {
        if !self.pin.valid() {
            return Ok(None);
        }
        self.sek.with(|sek| {
            let entries = entry_store::EntryIndex::default();
            let read = entries.read(store, sek, &self.room)?;
            let Some(slot) = Slot::load(&read, self.subject)? else {
                return Ok(None);
            };
            if !slot
                .exact(self.manifest.id(), false)
                .is_some_and(|hold| hold.serve && hold.binding == self.binding)
                || !self.pin.valid()
            {
                return Ok(None);
            }
            read_page(&read, &self.manifest, index)
        })
    }
}
fn read_page(read: &impl Records, manifest: &Manifest, index: usize) -> Result<Option<Vec<u8>>> {
    if manifest.page_len(index).is_none() {
        return Ok(None);
    }
    read.record(&page_key(&manifest.id(), index), PAGE_BYTES)?
        .map(|page| {
            manifest.check_page(index, &page)?;
            Ok(page.to_vec())
        })
        .transpose()
}

impl ChannelState {
    /// Scheduling eligibility only. Publication and every egress retain their independent
    /// original-source, recipient and current-authorization checks.
    pub(crate) fn fence_carrier(&self, store: &Store) -> Result<bool> {
        self.is_admin(store, &self.me(), crate::time::Ms(self.now_hint))
    }
    pub(super) fn fence_write<T>(
        &self,
        store: &Store,
        operation: impl FnOnce(&mut entry_store::Write<'_, '_>, &mut Pins) -> Result<T>,
    ) -> Result<T> {
        if self.post_pending() {
            return Err(pending("room publication is busy; retry this operation"));
        }
        if self.poisoned.get() {
            return Err(self.save_failure());
        }
        // Pin acquisition, retirement and invalidation have the same order. Nothing holds a
        // pin-map guard, writer or snapshot over network I/O.
        let mut pins = store
            .fence_pins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut batch = store.batch()?;
        batch.ruled();
        let mut write = self
            .entries
            .write(&mut batch, &self.sek, &self.channel_id)?;
        let segments = write.segments_written();
        let result = operation(&mut write, &mut pins)?;
        if write.unchanged(segments) {
            return Ok(result);
        }
        let before = write.fence_revision();
        write.seal()?;
        let after = write.fence_revision();
        if let Some(resource) = self.history_read_resource() {
            resource.commit_evidence(batch, before, after)?;
        } else {
            batch.commit()?;
        }
        Ok(result)
    }
    pub(crate) fn fence_summary(
        &self,
        store: &Store,
        subject: Subject,
    ) -> Result<Option<HoldSummary>> {
        let read = self.entries.read(store, &self.sek, &self.channel_id)?;
        let Some(slot) = Slot::load(&read, subject)? else {
            return Ok(None);
        };
        slot.current
            .filter(|hold| hold.serve)
            .map(|hold| {
                Ok(HoldSummary {
                    manifest: manifest(&read, subject, hold.id)?,
                    binding: hold.binding,
                })
            })
            .transpose()
    }
    /// The cursor advances over every current subject slot, including hidden incoming,
    /// retired-only and conflict slots. It never enumerates historical generation IDs.
    pub(crate) fn fence_summaries(
        &self,
        store: &Store,
        after: Option<Digest32>,
        limit: usize,
    ) -> Result<HoldPage> {
        let read = self.entries.read(store, &self.sek, &self.channel_id)?;
        let mut key = [0; 64];
        key[0] = 1;
        if let Some(after) = after {
            key[1..33].copy_from_slice(&after);
            key[63] = 1;
        }
        let mut holds = Vec::new();
        let mut next = after;
        for _ in 0..limit.clamp(1, 64) {
            let Some((found, bytes)) = read.fence_after(&key)? else {
                return Ok(HoldPage { holds, next: None });
            };
            let slot = Slot::parse(&bytes)?;
            if let Some(hold) = slot.current.filter(|hold| hold.serve) {
                holds.push(HoldSummary {
                    manifest: manifest(&read, slot.subject, hold.id)?,
                    binding: hold.binding,
                });
            }
            next = Some(
                found[1..33]
                    .try_into()
                    .map_err(|_| invalid("fence summary cursor"))?,
            );
            key = found;
            key[63] = 1;
        }
        Ok(HoldPage { holds, next })
    }
    pub(crate) fn fence_manifest(
        &self,
        store: &Store,
        subject: Subject,
    ) -> Result<Option<Manifest>> {
        Ok(self
            .fence_summary(store, subject)?
            .map(|summary| summary.manifest))
    }
    pub(crate) fn fence_load(&self, store: &Store, subject: Subject) -> Result<Option<Evidence>> {
        let read = self.entries.read(store, &self.sek, &self.channel_id)?;
        let Some(slot) = Slot::load(&read, subject)? else {
            return Ok(None);
        };
        match slot.current.filter(|hold| hold.serve) {
            Some(hold) => collect(&read, subject, &hold),
            None => Ok(None),
        }
    }
    pub(crate) fn fence_plan(&self, store: &Store, subject: Subject) -> Result<Option<PagePlan>> {
        let read = self.entries.read(store, &self.sek, &self.channel_id)?;
        let Some(slot) = Slot::load(&read, subject)? else {
            return Ok(None);
        };
        slot.incoming
            .as_ref()
            .map(|hold| plan(&read, subject, hold))
            .transpose()
    }
    pub(crate) fn fence_begin(
        &self,
        store: &Store,
        proposed: &Manifest,
        binding: Digest32,
        now_ms: u64,
    ) -> Result<PagePlan> {
        if proposed.room != self.channel_id || proposed.epoch != self.epoch {
            return Err(pending("room evidence targets another room incarnation"));
        }
        let key = self
            .authors
            .get(&proposed.owner)
            .ok_or(pending("room evidence owner key is missing"))?;
        proposed.verify(key)?;
        // Reparse canonical bounded bytes before copying any peer-supplied page count/length.
        let wire = proposed.to_wire();
        let proposed = Manifest::from_wire(&wire)?;
        match self.fence_begin_verified(store, &proposed, &wire, binding, now_ms) {
            Err(Error::SizeLimitExceeded("room evidence storage credits")) => {
                // The failed allocation committed nothing. Run only one ordinary cleanup
                // quantum here, not a scan or retry loop under a native writer.
                self.fence_maintenance(store, now_ms)?;
                Err(pending(
                    "room evidence storage credits await bounded reclamation",
                ))
            }
            result => result,
        }
    }
    fn fence_begin_verified(
        &self,
        store: &Store,
        proposed: &Manifest,
        wire: &[u8],
        binding: Digest32,
        now_ms: u64,
    ) -> Result<PagePlan> {
        self.fence_write(store, |write, _| {
            let mut stats = Stats::load(write)?;
            let existing = Slot::load(write, proposed.subject)?;
            let new_subject = existing.is_none();
            let mut slot = existing.unwrap_or(Slot {
                subject: proposed.subject,
                current: None,
                incoming: None,
                retired: None,
                blocked: None,
            });
            let id = proposed.id();
            if slot.blocked == Some(proposed.digest) {
                return Err(pending(
                    "room evidence contradicts retained original sources",
                ));
            }
            if let Some(hold) = slot
                .current
                .as_ref()
                .filter(|hold| hold.id == id && hold.serve)
            {
                return plan(write, proposed.subject, hold);
            }
            if let Some(hold) = &slot.incoming {
                if hold.id != id || hold.binding != binding {
                    return Err(pending(
                        "discard the previous incoming room evidence before replacing it",
                    ));
                }
                return plan(write, proposed.subject, hold);
            }
            if slot.retired.is_some() {
                return Err(pending(
                    "previous room evidence generation awaits bounded reclamation",
                ));
            }
            let is_foreign = foreign(proposed.subject, self.me());
            if (new_subject && stats.subjects >= MAX_SUBJECTS)
                || (new_subject && is_foreign && stats.foreign >= MAX_FOREIGN)
                || stats.incoming >= MAX_INCOMING
                || stats.reserved.saturating_add(proposed.length) > MAX_RESERVED
                || stats.incoming_bytes.saturating_add(proposed.length) > MAX_INCOMING_BYTES
            {
                return Err(Error::SizeLimitExceeded("room evidence storage credits"));
            }
            if new_subject {
                stats.subjects += 1;
                if is_foreign {
                    stats.foreign += 1;
                }
            }
            stats.reserved += proposed.length;
            stats.incoming_bytes += proposed.length;
            stats.incoming += 1;
            write.fence_replace(object_key(&id), Some(wire))?;
            slot.incoming = Some(Hold {
                id,
                binding,
                started_ms: now_ms,
                pages: [0; 2],
                serve: false,
            });
            slot.save(write)?;
            stats.save(write)?;
            plan(
                write,
                proposed.subject,
                slot.incoming
                    .as_ref()
                    .ok_or(invalid("fence incoming missing"))?,
            )
        })
    }
    /// Select a signed replacement without ever displacing current usable evidence. None
    /// means retirement or exhausted credits await bounded reclamation; the existing scheduler
    /// retains the one proposed manifest and retries after a maintenance turn.
    pub(crate) fn fence_replace_incoming(
        &self,
        store: &Store,
        proposed: &Manifest,
        binding: Digest32,
        now_ms: u64,
    ) -> Result<Option<PagePlan>> {
        if proposed.room != self.channel_id || proposed.epoch != self.epoch {
            return Err(pending("room evidence targets another room incarnation"));
        }
        let key = self
            .authors
            .get(&proposed.owner)
            .ok_or(pending("room evidence owner key is missing"))?;
        proposed.verify(key)?;
        let wire = proposed.to_wire();
        let proposed = Manifest::from_wire(&wire)?;
        let (start, ready) = self.fence_write(store, |write, _| {
            let Some(mut slot) = Slot::load(write, proposed.subject)? else {
                return Ok((true, None));
            };
            if slot.blocked == Some(proposed.digest) {
                return Err(pending(
                    "room evidence contradicts retained original sources",
                ));
            }
            let Some(incoming) = slot.incoming.as_mut() else {
                if slot.retired.is_some() {
                    return Ok((false, None));
                }
                return Ok((true, None));
            };
            let previous = manifest(write, proposed.subject, incoming.id)?;
            if previous.owner != proposed.owner {
                return Err(pending("replacement room evidence has another owner"));
            }
            if incoming.id == proposed.id() {
                // Bytes and their page checks survive a connection/restart or a changed
                // local authorization token. This is hidden staging, not renewed authority.
                incoming.binding = binding;
                let ready = plan(write, proposed.subject, incoming)?;
                slot.save(write)?;
                return Ok((false, Some(ready)));
            }
            if slot.retired.is_some() {
                return Ok((false, None));
            }
            // This also retires a byte-complete but unadmitted incoming generation. Neither
            // completeness nor a failed adoption is permission to replace current evidence.
            let mut stats = Stats::load(write)?;
            slot.retired = slot.incoming.take();
            stats.incoming = stats
                .incoming
                .checked_sub(1)
                .ok_or(invalid("fence replacement incoming accounting"))?;
            stats.incoming_bytes = stats
                .incoming_bytes
                .checked_sub(previous.length)
                .ok_or(invalid("fence replacement byte accounting"))?;
            stats.after = reclaim_before(proposed.subject);
            slot.save(write)?;
            stats.save(write)?;
            Ok((false, None))
        })?;
        if start {
            // Begin rereads the live root under its own writer. An intervening actor/peer
            // can only make it refuse, never overwrite that actor's incoming/current state.
            match self.fence_begin_verified(store, &proposed, &wire, binding, now_ms) {
                Ok(plan) => Ok(Some(plan)),
                // Reuse the client's existing bounded maintenance continuation, including
                // when credits belong to abandoned transfers of a different subject.
                Err(Error::SizeLimitExceeded("room evidence storage credits")) => Ok(None),
                Err(error) => Err(error),
            }
        } else {
            Ok(ready)
        }
    }

    pub(crate) fn fence_put_page(
        &self,
        store: &Store,
        subject: Subject,
        id: Digest32,
        index: usize,
        bytes: &[u8],
        binding: Digest32,
    ) -> Result<PagePlan> {
        self.fence_write(store, |write, _| {
            let mut slot =
                Slot::load(write, subject)?.ok_or(pending("room evidence transfer is missing"))?;
            let hold = slot
                .incoming
                .as_mut()
                .ok_or(pending("room evidence transfer is not incoming"))?;
            if hold.id != id || hold.binding != binding {
                return Err(pending("room evidence transfer generation changed"));
            }
            let manifest = manifest(write, subject, id)?;
            manifest.check_page(index, bytes)?;
            // Exact transfer identity owns each page. A duplicate must be byte-identical;
            // another generation never borrows its data or its validation mark.
            if hold.has(index) {
                let old = write
                    .record(&page_key(&id, index), PAGE_BYTES)?
                    .ok_or(invalid("fence duplicate page missing"))?;
                if old.as_slice() != bytes {
                    return Err(invalid("fence duplicate page differs"));
                }
            } else {
                write.fence_replace(page_key(&id, index), Some(bytes))?;
                hold.set(index);
                slot.save(write)?;
            }
            plan(
                write,
                subject,
                slot.incoming
                    .as_ref()
                    .ok_or(invalid("fence incoming missing"))?,
            )
        })
    }
    /// Completion is not admission. The returned bytes are checked again by the independent
    /// authority/sender verifier; no key or verification cursor is installed here.
    pub(crate) fn fence_finish(
        &self,
        store: &Store,
        subject: Subject,
        id: Digest32,
    ) -> Result<Option<Evidence>> {
        let read = self.entries.read(store, &self.sek, &self.channel_id)?;
        let Some(slot) = Slot::load(&read, subject)? else {
            return Ok(None);
        };
        match slot
            .incoming
            .as_ref()
            .filter(|hold| hold.id == id)
            .or_else(|| {
                slot.current
                    .as_ref()
                    .filter(|hold| hold.id == id && hold.serve)
            }) {
            Some(hold) => collect(&read, subject, hold),
            None => Ok(None),
        }
    }
    pub(crate) fn fence_promote(
        &self,
        store: &Store,
        subject: Subject,
        id: Digest32,
        binding: Digest32,
        guard: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        self.fence_promote_checked(store, subject, id, binding, |_| guard())
    }
    pub(crate) fn fence_promote_checked(
        &self,
        store: &Store,
        subject: Subject,
        id: Digest32,
        binding: Digest32,
        guard: impl FnOnce(&crate::node::store::Batch<'_>) -> Result<()>,
    ) -> Result<()> {
        let changed = self.fence_write(store, |write, _| {
            let mut slot =
                Slot::load(write, subject)?.ok_or(pending("room evidence transfer is missing"))?;
            if slot
                .current
                .as_ref()
                .is_some_and(|hold| hold.id == id && hold.serve)
            {
                write.fence_guard(guard)?;
                let current = slot
                    .current
                    .as_mut()
                    .ok_or(invalid("fence current missing"))?;
                current.binding = binding;
                slot.save(write)?;
                return Ok(false);
            }
            if slot.retired.is_some() {
                return Err(pending(
                    "previous room evidence generation awaits reclamation",
                ));
            }
            let hold = slot
                .incoming
                .as_ref()
                .ok_or(pending("room evidence transfer is not incoming"))?;
            if hold.id != id || hold.binding != binding {
                return Err(pending(
                    "room evidence generation changed before publication",
                ));
            }
            let manifest = manifest(write, subject, id)?;
            if slot.blocked == Some(manifest.digest) {
                return Err(pending(
                    "room evidence contradicts retained original sources",
                ));
            }
            if !hold.complete(&manifest) {
                return Err(pending("room evidence still lacks pages"));
            }
            let mut hash = Sha256::new();
            for index in 0..manifest.pages.len() {
                let page = write
                    .record(&page_key(&id, index), PAGE_BYTES)?
                    .ok_or(invalid("fence page missing before publication"))?;
                manifest.check_page(index, &page)?;
                hash.update(page.as_slice());
            }
            let computed: Digest32 = hash.finalize().into();
            if computed != manifest.digest {
                return Err(invalid("fence whole artifact digest before publication"));
            }
            let mut stats = Stats::load(write)?;
            // The caller rechecks its current original sources and generation while the
            // native writer is owned, immediately before the only visible root switch.
            write.fence_guard(guard)?;
            let mut incoming = slot
                .incoming
                .take()
                .ok_or(invalid("fence incoming missing"))?;
            incoming.serve = true;
            slot.retired = slot.current.take();
            slot.current = Some(incoming);
            if slot.retired.is_some() {
                stats.after = reclaim_before(subject);
            }
            stats.incoming -= 1;
            stats.incoming_bytes -= manifest.length;
            slot.save(write)?;
            stats.save(write)?;
            Ok(true)
        })?;
        if changed {
            self.publish_room_snapshot(store);
        }
        Ok(())
    }
    pub(crate) fn fence_discard(
        &self,
        store: &Store,
        subject: Subject,
        id: Digest32,
    ) -> Result<()> {
        self.fence_discard_checked(store, subject, id, |_| Ok(()))
    }
    pub(crate) fn fence_discard_checked(
        &self,
        store: &Store,
        subject: Subject,
        id: Digest32,
        guard: impl FnOnce(&crate::node::store::Batch<'_>) -> Result<()>,
    ) -> Result<()> {
        self.fence_write(store, |write, _| {
            write.fence_guard(guard)?;
            let Some(mut slot) = Slot::load(write, subject)? else {
                return Ok(());
            };
            let Some(hold) = slot.incoming.as_ref().filter(|hold| hold.id == id) else {
                return Ok(());
            };
            if slot.retired.is_some() {
                return Err(pending(
                    "previous room evidence generation awaits reclamation",
                ));
            }
            let manifest = manifest(write, subject, hold.id)?;
            let mut stats = Stats::load(write)?;
            slot.retired = slot.incoming.take();
            stats.after = reclaim_before(subject);
            stats.incoming -= 1;
            stats.incoming_bytes -= manifest.length;
            slot.save(write)?;
            stats.save(write)
        })
    }
    /// Original-source conflicts override serving pins immediately. An invalid generation
    /// remains hidden while its bounded deletion runs; it can never be pinned again.
    pub(crate) fn fence_invalidate(
        &self,
        store: &Store,
        subject: Subject,
        id: Digest32,
    ) -> Result<()> {
        let changed = self.fence_write(store, |write, pins| {
            let Some(mut slot) = Slot::load(write, subject)? else {
                return Ok(false);
            };
            let mut found = false;
            let mut changed = false;
            for hold in slot
                .current
                .iter_mut()
                .chain(slot.retired.iter_mut())
                .chain(slot.incoming.iter_mut())
            {
                if hold.id == id {
                    changed |= hold.serve;
                    hold.serve = false;
                    found = true;
                }
            }
            if found {
                slot.blocked = Some(manifest(write, subject, id)?.digest);
                slot.save(write)?;
                let mut stats = Stats::load(write)?;
                stats.after = reclaim_before(subject);
                stats.save(write)?;
            }
            pins.invalidate(self.channel_id, id);
            Ok(changed)
        })?;
        if changed {
            self.publish_room_snapshot(store);
        }
        Ok(())
    }
    /// Temporary loss of a carrier or recipient retires this exact copy, not the owner's
    /// assertion. A later independently checked copy may be staged again without a tombstone.
    pub(crate) fn fence_retire(&self, store: &Store, subject: Subject, id: Digest32) -> Result<()> {
        let changed = self.fence_write(store, |write, pins| {
            let Some(mut slot) = Slot::load(write, subject)? else {
                return Ok(false);
            };
            let mut stats = Stats::load(write)?;
            let mut changed = false;
            let mut found = false;
            for hold in slot.current.iter_mut().chain(slot.retired.iter_mut()) {
                if hold.id == id {
                    changed |= hold.serve;
                    hold.serve = false;
                    found = true;
                }
            }
            if slot.incoming.as_ref().is_some_and(|hold| hold.id == id) {
                if slot.retired.is_some() {
                    return Err(pending(
                        "previous room evidence generation awaits reclamation",
                    ));
                }
                let manifest = manifest(write, subject, id)?;
                slot.retired = slot.incoming.take();
                stats.incoming = stats
                    .incoming
                    .checked_sub(1)
                    .ok_or(invalid("fence retirement incoming accounting"))?;
                stats.incoming_bytes = stats
                    .incoming_bytes
                    .checked_sub(manifest.length)
                    .ok_or(invalid("fence retirement byte accounting"))?;
                found = true;
            }
            if found {
                stats.after = reclaim_before(subject);
                slot.save(write)?;
                stats.save(write)?;
            }
            pins.invalidate(self.channel_id, id);
            Ok(changed)
        })?;
        if changed {
            self.publish_room_snapshot(store);
        }
        Ok(())
    }
    pub(crate) fn fence_hold(
        &self,
        store: &Store,
        subject: Subject,
        id: Digest32,
    ) -> Result<Option<FenceHold>> {
        let mut pins = store
            .fence_pins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let read = self.entries.read(store, &self.sek, &self.channel_id)?;
        let Some(slot) = Slot::load(&read, subject)? else {
            return Ok(None);
        };
        let Some(hold) = slot.exact(id, false).filter(|hold| hold.serve) else {
            return Ok(None);
        };
        Ok(Some(FenceHold {
            pin: pins.acquire(self.channel_id, id)?,
            sek: self.sek.reader(),
            room: self.channel_id,
            subject,
            manifest: manifest(&read, subject, id)?,
            binding: hold.binding,
        }))
    }
    /// A global cleanup cursor may have passed this subject. Select it directly
    /// and subscribe to its exact generation under the same pin lock as deletion.
    pub(crate) fn fence_reclaim(&self, store: &Store, subject: Subject) -> Result<Reclaim> {
        self.fence_write(store, |write, pins| {
            let Some(mut slot) = Slot::load(write, subject)? else {
                return Ok(Reclaim::Ready);
            };
            let Some(retired) = &slot.retired else {
                return Ok(Reclaim::Ready);
            };
            if let Some(release) = pins.release(self.channel_id, retired.id) {
                return Ok(Reclaim::Pinned(release));
            }
            let mut stats = Stats::load(write)?;
            self.reclaim_pages(write, &mut slot, &mut stats)?;
            stats.save(write)?;
            Ok(Reclaim::More)
        })
    }

    fn reclaim_pages(
        &self,
        write: &mut entry_store::Write<'_, '_>,
        slot: &mut Slot,
        stats: &mut Stats,
    ) -> Result<()> {
        let retired = slot
            .retired
            .as_mut()
            .ok_or(invalid("fence retired generation missing"))?;
        retired.serve = false;
        let manifest = manifest(write, slot.subject, retired.id)?;
        let mut removed = 0;
        for index in 0..manifest.pages.len() {
            if retired.has(index) {
                write.fence_replace(page_key(&retired.id, index), None)?;
                retired.clear(index);
                removed += 1;
                if removed == 4 {
                    break;
                }
            }
        }
        if retired.pages == [0; 2] {
            write.fence_replace(object_key(&retired.id), None)?;
            stats.reserved = stats
                .reserved
                .checked_sub(manifest.length)
                .ok_or(invalid("fence reserved accounting"))?;
            slot.retired = None;
        }
        if slot.current.is_none()
            && slot.incoming.is_none()
            && slot.retired.is_none()
            && slot.blocked.is_none()
        {
            write.fence_replace(subject_key(slot.subject), None)?;
            stats.subjects = stats
                .subjects
                .checked_sub(1)
                .ok_or(invalid("fence subject accounting"))?;
            if foreign(slot.subject, self.me()) {
                stats.foreign = stats
                    .foreign
                    .checked_sub(1)
                    .ok_or(invalid("fence foreign accounting"))?;
            }
        } else {
            slot.save(write)?;
        }
        Ok(())
    }

    /// Visit at most sixteen current subjects and delete at most four immutable pages.
    /// Accounting charges declared length at Begin, so a malicious sparse transfer cannot
    /// evade credits by withholding pages. Expiry/discard never touches current usable data.
    pub(crate) fn fence_maintenance(&self, store: &Store, now_ms: u64) -> Result<bool> {
        self.fence_write(store, |write, pins| {
            let mut stats = Stats::load(write)?;
            let mut key = [0; 64];
            key[0] = 1;
            if let Some(after) = stats.after {
                key[1..33].copy_from_slice(&after);
                key[63] = 1;
            }
            for _ in 0..16 {
                let Some((found, bytes)) = write.fence_after(&key)? else {
                    stats.after = None;
                    stats.save(write)?;
                    return Ok(false);
                };
                if found[0] != 1 {
                    stats.after = None;
                    stats.save(write)?;
                    return Ok(false);
                }
                let mut slot = Slot::parse(&bytes)?;
                stats.after = Some(
                    found[1..33]
                        .try_into()
                        .map_err(|_| invalid("fence subject cursor"))?,
                );
                key = found;
                key[63] = 1;
                if slot.retired.is_none()
                    && slot.incoming.as_ref().is_some_and(|hold| {
                        now_ms.saturating_sub(hold.started_ms) >= INCOMING_TTL_MS
                    })
                {
                    let hold = slot
                        .incoming
                        .take()
                        .ok_or(invalid("fence expired incoming missing"))?;
                    let manifest = manifest(write, slot.subject, hold.id)?;
                    stats.incoming -= 1;
                    stats.incoming_bytes -= manifest.length;
                    slot.retired = Some(hold);
                }
                if slot.retired.is_none() && slot.current.as_ref().is_some_and(|hold| !hold.serve) {
                    slot.retired = slot.current.take();
                }
                let Some(retired) = slot.retired.as_mut() else {
                    continue;
                };
                if pins.release(self.channel_id, retired.id).is_some() {
                    continue;
                }
                self.reclaim_pages(write, &mut slot, &mut stats)?;
                // Resume the same subject if it still owes pages, not after a complete room
                // scan; every turn is bounded independently of room size and archive age.
                if slot.retired.is_some() {
                    stats.after = before(
                        found[1..33]
                            .try_into()
                            .map_err(|_| invalid("fence subject cursor"))?,
                    );
                }
                stats.save(write)?;
                return Ok(true);
            }
            stats.save(write)?;
            Ok(true)
        })
    }
}
