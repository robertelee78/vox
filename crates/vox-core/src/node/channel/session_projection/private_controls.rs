//! Primary original private controls, in the room's existing Store and Batch. Unlike
//! Session projections this directory is never rebuilt from activity. The existing sealed
//! B-tree allocator supplies bounded lookups; originals and their root commit together.

use crate::atrest::sek::{Sek, TAG_LEN};
use crate::atrest::store::{open_segment, seal_segment, SegmentKind};
use crate::cbor::{Decoder, Encoder};
use crate::error::{Error, Result};
use crate::hash::{sha256_concat, Digest32};
use crate::node::channel::entry_store::session_tree;
use crate::node::channel::private_policy::{
    Body, CurrentMembership, PolicyStamp, Position, VerifiedControl, VerifiedOffer, MAX_CONTROL,
};
use crate::node::store::{Batch, Snapshot};

use super::record::Key;

const KIND: SegmentKind = SegmentKind::PrivateControl;
const HEADER: u64 = 0;

#[derive(Clone, Copy)]
pub(in crate::node::channel) enum Slot {
    Current {
        author: Digest32,
        recipient: Digest32,
    },
    Denial {
        author: Digest32,
        recipient: Digest32,
    },
    Delivery {
        author: Digest32,
        recipient: Digest32,
        generation: u64,
    },
}

impl Slot {
    fn key(self) -> Key {
        let (domain, author, recipient, generation) = match self {
            Self::Current { author, .. } => (
                b"vox/private-control-state/v1\0".as_slice(),
                author,
                [0; 32],
                0,
            ),
            Self::Denial { author, recipient } => (
                b"vox/private-control-denial/v1\0".as_slice(),
                author,
                recipient,
                0,
            ),
            Self::Delivery {
                author,
                recipient,
                generation,
            } => (
                b"vox/private-control-delivery/v1\0".as_slice(),
                author,
                recipient,
                generation,
            ),
        };
        let mut key = [0; 64];
        key[..32].copy_from_slice(&sha256_concat(&[domain, &author, &recipient]));
        key[32..40].copy_from_slice(&generation.to_be_bytes());
        key
    }

    fn matches(self, control: &VerifiedControl) -> bool {
        match (self, &control.body) {
            (Self::Current { author, recipient }, Body::State { holders, .. }) => {
                control.author == author && holders.contains_key(&recipient)
            }
            (Self::Current { author, recipient }, Body::Denial { recipient: to, .. })
            | (Self::Denial { author, recipient }, Body::Denial { recipient: to, .. }) => {
                control.author == author && recipient == *to
            }
            (
                Self::Delivery {
                    author,
                    recipient,
                    generation,
                },
                Body::Delivery {
                    recipient: to,
                    mark,
                    ..
                },
            ) => control.author == author && recipient == *to && mark.generation == generation,
            _ => false,
        }
    }
}

pub(in crate::node::channel) struct Saved {
    pub control: VerifiedControl,
    pub stamp: PolicyStamp,
    /// A denial reveals no new activity coordinate, but must not forget a previously
    /// verified state's effective point when a later regrant arrives.
    pub effective_high_water: Option<Position>,
    /// Fixed protocol boundary, retained even when Current contains only a denial.
    pub introduced: Option<Position>,
}

struct Header {
    next: u64,
    root: u64,
}

fn bad() -> Error {
    Error::MalformedAtRest("private primary control directory")
}

impl Header {
    fn read(bytes: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(bytes);
        if d.array()? != 3 || d.uint()? != 2 {
            return Err(bad());
        }
        let next = d.uint()?;
        let root = d.uint()?;
        d.finish()?;
        if next == 0 || root >= next {
            return Err(bad());
        }
        Ok(Self { next, root })
    }

    fn in_batch(batch: &Batch<'_>, sek: &Sek, room: &Digest32) -> Result<Self> {
        match batch.get_segment(room, KIND, HEADER)? {
            Some(segment) if segment.ciphertext.len() <= 64 + TAG_LEN => {
                Self::read(&open_segment(sek, KIND, HEADER, &segment)?)
            }
            Some(_) => Err(bad()),
            None if batch.last_segment_id(room, KIND)?.is_some() => Err(bad()),
            None => Ok(Self { next: 1, root: 0 }),
        }
    }

    fn queue(&self, batch: &mut Batch<'_>, sek: &Sek, room: &Digest32) -> Result<()> {
        let mut e = Encoder::new();
        e.array(3).uint(2).uint(self.next).uint(self.root);
        let sealed = seal_segment(sek, KIND, HEADER, &e.finish())?;
        batch.put_segment(room, KIND, HEADER, &sealed)
    }
}

impl Saved {
    fn read(bytes: &[u8], stamp: PolicyStamp) -> Result<Self> {
        if bytes.len() > MAX_CONTROL + 64 {
            return Err(bad());
        }
        let mut d = Decoder::new(bytes);
        if d.array()? != 4 || d.uint()? != 1 {
            return Err(bad());
        }
        let control = VerifiedControl::from_sealed_primary_store(d.bytes()?)?;
        let effective_high_water = match d.array()? {
            0 => None,
            2 => Some(Position {
                generation: d.uint()?,
                iteration: d.uint()?,
            }),
            _ => return Err(bad()),
        };
        let introduced = match d.array()? {
            0 => None,
            2 => Some(Position {
                generation: d.uint()?,
                iteration: d.uint()?,
            }),
            _ => return Err(bad()),
        };
        d.finish()?;
        if let Body::State {
            introduced: boundary,
            effective,
            ..
        } = &control.body
        {
            if introduced != Some(*boundary) || effective_high_water != Some(*effective) {
                return Err(bad());
            }
        }
        Ok(Self {
            control,
            stamp,
            effective_high_water,
            introduced,
        })
    }

    fn wire(
        control: &VerifiedControl,
        effective: Option<Position>,
        introduced: Option<Position>,
    ) -> Vec<u8> {
        let mut e = Encoder::new();
        e.array(4).uint(1).bytes(&control.wire());
        e.array(if effective.is_some() { 2 } else { 0 });
        if let Some(position) = effective {
            e.uint(position.generation).uint(position.iteration);
        }
        e.array(if introduced.is_some() { 2 } else { 0 });
        if let Some(position) = introduced {
            e.uint(position.generation).uint(position.iteration);
        }
        e.finish()
    }
}

fn snapshot_header(snapshot: &Snapshot, sek: &Sek, room: &Digest32) -> Result<Option<Header>> {
    let Some(segment) = snapshot.get_segment(room, KIND, HEADER)? else {
        return if snapshot.last_segment_id(room, KIND)?.is_some() {
            Err(bad())
        } else {
            Ok(None)
        };
    };
    if segment.ciphertext.len() > 64 + TAG_LEN {
        return Err(bad());
    }
    Ok(Some(Header::read(&open_segment(
        sek, KIND, HEADER, &segment,
    )?)?))
}

pub(in crate::node::channel) fn read(
    snapshot: &Snapshot,
    sek: &Sek,
    room: &Digest32,
    slot: Slot,
) -> Result<Option<Saved>> {
    let Some(header) = snapshot_header(snapshot, sek, room)? else {
        return Ok(None);
    };
    let Some(id) =
        session_tree::Read::snapshot(snapshot, sek, room, KIND).find(header.root, &slot.key())?
    else {
        return Ok(None);
    };
    let segment = snapshot.get_segment(room, KIND, id)?.ok_or_else(bad)?;
    if segment.ciphertext.len() > MAX_CONTROL + 64 + TAG_LEN {
        return Err(bad());
    }
    let saved = Saved::read(
        &open_segment(sek, KIND, id, &segment)?,
        PolicyStamp {
            id,
            nonce: segment.nonce,
        },
    )?;
    if saved.control.room != *room || !slot.matches(&saved.control) {
        return Err(bad());
    }
    Ok(Some(saved))
}

pub(in crate::node::channel) fn read_in(
    batch: &Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    slot: Slot,
) -> Result<Option<Saved>> {
    let header = Header::in_batch(batch, sek, room)?;
    let Some(id) =
        session_tree::Read::batch(batch, sek, room, KIND).find(header.root, &slot.key())?
    else {
        return Ok(None);
    };
    let segment = batch
        .get_segment_bounded(room, KIND, id, MAX_CONTROL + 64)?
        .ok_or_else(bad)?;
    let saved = Saved::read(
        &open_segment(sek, KIND, id, &segment)?,
        PolicyStamp {
            id,
            nonce: segment.nonce,
        },
    )?;
    if saved.control.room != *room || !slot.matches(&saved.control) {
        return Err(bad());
    }
    Ok(Some(saved))
}

/// The caller's single Batch also owns the chain, unbroken starts and delivery intents.
/// Only verified originals can enter primary storage. No commit or emission occurs here.
pub(in crate::node::channel) fn queue(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    slot: Slot,
    control: &VerifiedControl,
    refetch_unopenable: bool,
) -> Result<bool> {
    queue_control(batch, sek, room, slot, control, refetch_unopenable, None)
}

/// Only a native current-membership capture can reset an author's private boundary.
pub(in crate::node::channel) fn queue_current_for_membership(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    slot: Slot,
    control: &VerifiedControl,
    membership: &CurrentMembership,
) -> Result<bool> {
    if !matches!(slot, Slot::Current { .. })
        || membership.author != control.author
        || membership.value != control.author_membership
    {
        return Err(Error::StreamRefused(
            "private Session membership witness differs",
        ));
    }
    crate::node::channel::governance::check_removal_generation_in(
        batch,
        sek,
        room,
        membership.removal,
    )?;
    queue_control(batch, sek, room, slot, control, false, Some(membership))
}

fn queue_control(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    slot: Slot,
    control: &VerifiedControl,
    refetch_unopenable: bool,
    membership: Option<&CurrentMembership>,
) -> Result<bool> {
    if control.room != *room || !slot.matches(control) {
        return Err(Error::StreamRefused(
            "private Session control does not match its slot",
        ));
    }
    let mut header = Header::in_batch(batch, sek, room)?;
    let key = slot.key();
    let old_id = session_tree::Read::batch(batch, sek, room, KIND).find(header.root, &key)?;
    let old = old_id
        .map(|id| {
            let segment = batch.get_segment(room, KIND, id)?.ok_or_else(bad)?;
            if segment.ciphertext.len() > MAX_CONTROL + 64 + TAG_LEN {
                return Err(bad());
            }
            Saved::read(
                &open_segment(sek, KIND, id, &segment)?,
                PolicyStamp {
                    id,
                    nonce: segment.nonce,
                },
            )
        })
        .transpose()?;
    let mut effective = old.as_ref().and_then(|saved| saved.effective_high_water);
    let mut introduced = old.as_ref().and_then(|saved| saved.introduced);
    let membership_changed = old
        .as_ref()
        .is_some_and(|saved| saved.control.author_membership != control.author_membership);
    if let Some(old) = &old {
        if old.control.room != *room || !slot.matches(&old.control) {
            return Err(bad());
        }
        if old.control.epoch != control.epoch {
            return Err(Error::StreamRefused(
                "private Session control epoch changed",
            ));
        }
        if membership_changed {
            if membership.is_none() || control.author_membership <= old.control.author_membership {
                return Err(Error::StreamRefused(
                    "private Session author membership changed",
                ));
            }
            introduced = None;
        } else if control.revision < old.control.revision || control.hash() == old.control.hash() {
            return Ok(false);
        }
        if !membership_changed && control.revision == old.control.revision {
            let refetch = refetch_unopenable
                && matches!(slot, Slot::Delivery { .. })
                && matches!((&old.control.body, &control.body),
                    (Body::Delivery { recipient: a, grant: ga, mark: ma, .. },
                     Body::Delivery { recipient: b, grant: gb, mark: mb, .. })
                     if a == b && ga == gb && ma == mb);
            if !refetch {
                return Err(Error::StreamRefused("conflicting private Session control"));
            }
        }
    }
    if let Body::State {
        introduced: boundary,
        effective: next,
        ..
    } = &control.body
    {
        if introduced.is_none()
            && effective.is_some_and(|old| boundary.generation <= old.generation)
        {
            return Err(Error::StreamRefused(
                "private Session new membership reused an old generation",
            ));
        }
        if introduced.is_some_and(|old| old != *boundary) {
            return Err(Error::StreamRefused(
                "private Session protocol boundary changed",
            ));
        }
        introduced = Some(*boundary);
        if effective.is_some_and(|old| *next < old) {
            return Err(Error::StreamRefused(
                "private Session policy moved backwards",
            ));
        }
        effective = Some(*next);
    }
    if matches!(slot, Slot::Delivery { .. })
        && old_id.is_none()
        && delivery_count(batch, sek, room, &header, &control.author)? >= MAX_DELIVERIES_PER_AUTHOR
    {
        return Err(Error::StreamRefused(
            "private Session author delivery capacity",
        ));
    }
    if membership_changed {
        prune_author_membership(batch, sek, room, &control.author, control.author_membership)?;
        header = Header::in_batch(batch, sek, room)?;
    }
    if matches!(slot, Slot::Delivery { .. }) && old_id.is_some() {
        remove(batch, sek, room, slot)?;
        header = Header::in_batch(batch, sek, room)?;
    }
    let id = header.next;
    header.next = id.checked_add(1).ok_or_else(bad)?;
    let wire = Saved::wire(control, effective, introduced);
    let sealed = seal_segment(sek, KIND, id, &wire)?;
    batch.put_segment(room, KIND, id, &sealed)?;
    let mut pages = session_tree::Write::new(batch, sek, room, KIND, header.next)?;
    header.root = pages.set(header.root, key, Some(id))?;
    header.next = pages.next_page();
    drop(pages);
    if !matches!(slot, Slot::Delivery { .. }) {
        if let Some(id) = old_id {
            batch.delete_segment(room, KIND, id)?;
        }
    }
    if matches!(slot, Slot::Delivery { .. }) {
        catalog_insert(batch, sek, room, &mut header, control, id, wire.len())?;
    }
    header.queue(batch, sek, room)?;
    Ok(true)
}

const MAX_DELIVERIES_PER_AUTHOR: usize = crate::node::drive::MAX_SEALED_DRIVE_DELIVERIES;
const MAX_DELIVERY_DESCRIPTOR: usize = 256;
const MAX_DELIVERY_PAGE_BYTES: usize = 1024 * 1024;

struct DeliveryDescription {
    author: Digest32,
    recipient: Digest32,
    epoch: u64,
    author_membership: u64,
    grant: crate::node::channel::private_policy::Grant,
    revision: u64,
    mark: Position,
    primary: u64,
    bytes: usize,
}

impl DeliveryDescription {
    fn original(control: &VerifiedControl, primary: u64, bytes: usize) -> Result<Self> {
        let Body::Delivery {
            recipient,
            grant,
            mark,
            ..
        } = &control.body
        else {
            return Err(bad());
        };
        Ok(Self {
            author: control.author,
            recipient: *recipient,
            epoch: control.epoch,
            author_membership: control.author_membership,
            grant: *grant,
            revision: control.revision,
            mark: *mark,
            primary,
            bytes,
        })
    }

    fn slot(&self) -> Slot {
        Slot::Delivery {
            author: self.author,
            recipient: self.recipient,
            generation: self.mark.generation,
        }
    }

    fn wire(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.array(13)
            .uint(1)
            .bytes(&self.author)
            .bytes(&self.recipient)
            .uint(self.epoch)
            .uint(self.author_membership)
            .uint(self.grant.membership)
            .uint(self.grant.start.generation)
            .uint(self.grant.start.iteration)
            .uint(self.revision)
            .uint(self.mark.generation)
            .uint(self.mark.iteration)
            .uint(self.primary)
            .uint(self.bytes as u64);
        e.finish()
    }

    fn read(bytes: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(bytes);
        if d.array()? != 13 || d.uint()? != 1 {
            return Err(bad());
        }
        let author = d.bytes()?.try_into().map_err(|_| bad())?;
        let recipient = d.bytes()?.try_into().map_err(|_| bad())?;
        let epoch = d.uint()?;
        let author_membership = d.uint()?;
        let grant = crate::node::channel::private_policy::Grant {
            membership: d.uint()?,
            start: Position {
                generation: d.uint()?,
                iteration: d.uint()?,
            },
        };
        let revision = d.uint()?;
        let mark = Position {
            generation: d.uint()?,
            iteration: d.uint()?,
        };
        let primary = d.uint()?;
        let bytes = usize::try_from(d.uint()?).map_err(|_| bad())?;
        d.finish()?;
        if primary == 0
            || revision == 0
            || grant.start > mark
            || bytes > MAX_CONTROL + 64
            || bytes == 0
        {
            return Err(bad());
        }
        Ok(Self {
            author,
            recipient,
            epoch,
            author_membership,
            grant,
            revision,
            mark,
            primary,
            bytes,
        })
    }

    fn accepted_by(&self, current: &VerifiedControl) -> bool {
        current.author == self.author
            && current.epoch == self.epoch
            && current.author_membership == self.author_membership
            && current.revision >= self.revision
            && matches!(&current.body, Body::State { effective, holders, .. }
                if effective.generation >= self.mark.generation
                    && holders.get(&self.recipient) == Some(&self.grant) && self.mark >= self.grant.start)
    }

    fn matches(&self, saved: &Saved) -> bool {
        saved.stamp.id == self.primary
            && saved.control.author == self.author
            && saved.control.epoch == self.epoch
            && saved.control.author_membership == self.author_membership
            && saved.control.revision == self.revision
            && matches!(&saved.control.body, Body::Delivery { recipient, grant, mark, .. }
                if *recipient == self.recipient && *grant == self.grant && *mark == self.mark)
    }
}

fn delivery_prefix(author: &Digest32) -> Digest32 {
    sha256_concat(&[b"vox/private-delivery-catalog/v1\0", author])
}

fn delivery_key(author: &Digest32, local_id: u64) -> Key {
    let mut key = [0; 64];
    key[..32].copy_from_slice(&delivery_prefix(author));
    key[32..40].copy_from_slice(&local_id.to_be_bytes());
    key
}

fn delivery_count_key(author: &Digest32) -> Key {
    let mut key = [0; 64];
    key[..32].copy_from_slice(&sha256_concat(&[
        b"vox/private-delivery-count/v1\0",
        author,
    ]));
    key
}

fn replace_small(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    header: &mut Header,
    key: Key,
    bytes: Option<&[u8]>,
) -> Result<()> {
    let old = session_tree::Read::batch(batch, sek, room, KIND).find(header.root, &key)?;
    let id = if let Some(bytes) = bytes {
        let id = header.next;
        header.next = id.checked_add(1).ok_or_else(bad)?;
        let sealed = seal_segment(sek, KIND, id, bytes)?;
        batch.put_segment(room, KIND, id, &sealed)?;
        Some(id)
    } else {
        None
    };
    let mut pages = session_tree::Write::new(batch, sek, room, KIND, header.next)?;
    header.root = pages.set(header.root, key, id)?;
    header.next = pages.next_page();
    drop(pages);
    if let Some(old) = old {
        batch.delete_segment(room, KIND, old)?;
    }
    Ok(())
}

fn delivery_count(
    batch: &Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    header: &Header,
    author: &Digest32,
) -> Result<usize> {
    let tree = session_tree::Read::batch(batch, sek, room, KIND);
    let Some(id) = tree.find(header.root, &delivery_count_key(author))? else {
        if tree
            .first_at_or_after(header.root, delivery_key(author, 0))?
            .is_some_and(|(key, _)| key[..32] == delivery_prefix(author))
        {
            return Err(bad());
        }
        return Ok(0);
    };
    let segment = batch
        .get_segment_bounded(room, KIND, id, 32)?
        .ok_or_else(bad)?;
    let wire = open_segment(sek, KIND, id, &segment)?;
    let mut d = Decoder::new(&wire);
    if d.array()? != 2 || d.uint()? != 1 {
        return Err(bad());
    }
    let count = usize::try_from(d.uint()?).map_err(|_| bad())?;
    d.finish()?;
    if count == 0 || count > MAX_DELIVERIES_PER_AUTHOR {
        return Err(bad());
    }
    Ok(count)
}

fn set_delivery_count(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    header: &mut Header,
    author: &Digest32,
    count: usize,
) -> Result<()> {
    if count == 0 {
        replace_small(batch, sek, room, header, delivery_count_key(author), None)
    } else {
        let mut e = Encoder::new();
        e.array(2).uint(1).uint(count as u64);
        replace_small(
            batch,
            sek,
            room,
            header,
            delivery_count_key(author),
            Some(&e.finish()),
        )
    }
}

fn catalog_insert(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    header: &mut Header,
    control: &VerifiedControl,
    primary: u64,
    bytes: usize,
) -> Result<()> {
    let count = delivery_count(batch, sek, room, header, &control.author)?;
    if count >= MAX_DELIVERIES_PER_AUTHOR {
        return Err(Error::StreamRefused(
            "private Session author delivery capacity",
        ));
    }
    let descriptor = DeliveryDescription::original(control, primary, bytes)?;
    replace_small(
        batch,
        sek,
        room,
        header,
        delivery_key(&control.author, primary),
        Some(&descriptor.wire()),
    )?;
    set_delivery_count(batch, sek, room, header, &control.author, count + 1)
}

fn catalog_remove(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    header: &mut Header,
    author: &Digest32,
    primary: u64,
    slot: Slot,
) -> Result<()> {
    let key = delivery_key(author, primary);
    let id = session_tree::Read::batch(batch, sek, room, KIND)
        .find(header.root, &key)?
        .ok_or_else(bad)?;
    let segment = batch
        .get_segment_bounded(room, KIND, id, MAX_DELIVERY_DESCRIPTOR)?
        .ok_or_else(bad)?;
    let descriptor = DeliveryDescription::read(&open_segment(sek, KIND, id, &segment)?)?;
    if descriptor.author != *author
        || descriptor.primary != primary
        || descriptor.slot().key() != slot.key()
    {
        return Err(bad());
    }
    let count = delivery_count(batch, sek, room, header, author)?
        .checked_sub(1)
        .ok_or_else(bad)?;
    replace_small(batch, sek, room, header, key, None)?;
    set_delivery_count(batch, sek, room, header, author, count)
}

pub(in crate::node::channel) struct DeliveryPage {
    pub deliveries: Vec<Saved>,
    /// Native local object locator only; never a private wire cursor.
    pub next: Option<u64>,
    pub complete: bool,
}

pub(in crate::node::channel) struct DeliveryCleanup {
    pub next: Option<u64>,
    pub complete: bool,
    pub removed: usize,
}

/// The caller must gate the author, carrier and requester against current policy BEFORE
/// this lookup. Only originals are returned, at most 32 and at most 1 MiB encoded.
pub(in crate::node::channel) fn list_deliveries(
    snapshot: &Snapshot,
    sek: &Sek,
    room: &Digest32,
    author: &Digest32,
    after: Option<u64>,
    limit: usize,
) -> Result<DeliveryPage> {
    if limit == 0 || limit > 32 {
        return Err(Error::StreamRefused("private delivery page bound"));
    }
    let Some(segment) = snapshot.get_segment(room, KIND, HEADER)? else {
        if snapshot.last_segment_id(room, KIND)?.is_some() {
            return Err(bad());
        }
        return Ok(DeliveryPage {
            deliveries: Vec::new(),
            next: None,
            complete: true,
        });
    };
    if segment.ciphertext.len() > 64 + TAG_LEN {
        return Err(bad());
    }
    let header = Header::read(&open_segment(sek, KIND, HEADER, &segment)?)?;
    let tree = session_tree::Read::snapshot(snapshot, sek, room, KIND);
    let mut row = match after {
        Some(id) => tree.first_after(header.root, Some(delivery_key(author, id)))?,
        None => tree.first_at_or_after(header.root, delivery_key(author, 0))?,
    };
    let prefix = delivery_prefix(author);
    let mut deliveries = Vec::new();
    let mut bytes = 0;
    let mut next = after;
    while let Some((key, descriptor_id)) = row.filter(|(key, _)| key[..32] == prefix) {
        let segment = snapshot
            .get_segment(room, KIND, descriptor_id)?
            .ok_or_else(bad)?;
        if segment.ciphertext.len() > MAX_DELIVERY_DESCRIPTOR + TAG_LEN {
            return Err(bad());
        }
        let descriptor =
            DeliveryDescription::read(&open_segment(sek, KIND, descriptor_id, &segment)?)?;
        if descriptor.author != *author || delivery_key(author, descriptor.primary) != key {
            return Err(bad());
        }
        if deliveries.len() == limit || bytes + descriptor.bytes > MAX_DELIVERY_PAGE_BYTES {
            return Ok(DeliveryPage {
                deliveries,
                next,
                complete: false,
            });
        }
        let saved = read(snapshot, sek, room, descriptor.slot())?.ok_or_else(bad)?;
        if !descriptor.matches(&saved) {
            return Err(bad());
        }
        bytes += descriptor.bytes;
        next = Some(descriptor.primary);
        deliveries.push(saved);
        row = tree.first_after(header.root, Some(key))?;
    }
    Ok(DeliveryPage {
        deliveries,
        next: None,
        complete: true,
    })
}

fn retire_matching(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    author: &Digest32,
    after: Option<u64>,
    limit: usize,
    discard: impl Fn(&DeliveryDescription) -> bool,
) -> Result<DeliveryCleanup> {
    let mut header = Header::in_batch(batch, sek, room)?;
    let mut row = match after {
        Some(id) => session_tree::Read::batch(batch, sek, room, KIND)
            .first_after(header.root, Some(delivery_key(author, id)))?,
        None => session_tree::Read::batch(batch, sek, room, KIND)
            .first_at_or_after(header.root, delivery_key(author, 0))?,
    };
    let prefix = delivery_prefix(author);
    let mut scanned = 0;
    let mut removed = 0;
    let mut next = after;
    while let Some((key, id)) = row.filter(|(key, _)| key[..32] == prefix) {
        if scanned == limit {
            return Ok(DeliveryCleanup {
                next,
                complete: false,
                removed,
            });
        }
        let segment = batch
            .get_segment_bounded(room, KIND, id, MAX_DELIVERY_DESCRIPTOR)?
            .ok_or_else(bad)?;
        let descriptor = DeliveryDescription::read(&open_segment(sek, KIND, id, &segment)?)?;
        if descriptor.author != *author || delivery_key(author, descriptor.primary) != key {
            return Err(bad());
        }
        if session_tree::Read::batch(batch, sek, room, KIND)
            .find(header.root, &descriptor.slot().key())?
            != Some(descriptor.primary)
        {
            return Err(bad());
        }
        next = Some(descriptor.primary);
        scanned += 1;
        if discard(&descriptor) {
            remove(batch, sek, room, descriptor.slot())?;
            header = Header::in_batch(batch, sek, room)?;
            removed += 1;
        }
        row = session_tree::Read::batch(batch, sek, room, KIND)
            .first_after(header.root, Some(key))?;
    }
    Ok(DeliveryCleanup {
        next: None,
        complete: true,
        removed,
    })
}

fn prune_author_membership(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    author: &Digest32,
    membership: u64,
) -> Result<()> {
    let result = retire_matching(
        batch,
        sek,
        room,
        author,
        None,
        MAX_DELIVERIES_PER_AUTHOR,
        |descriptor| descriptor.author_membership != membership,
    )?;
    if !result.complete {
        return Err(bad());
    }
    Ok(())
}

/// New Current already denies obsolete grants before this bounded physical cleanup.
/// No package ciphertext is opened while walking/deleting catalog descriptors.
#[allow(clippy::too_many_arguments)] // Existing bounded cleanup carries one exact author, carrier and policy.
pub(in crate::node::channel) fn relay_retire_old_grants(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    author: &Digest32,
    carrier: Digest32,
    current: &VerifiedControl,
    after: Option<u64>,
    limit: usize,
) -> Result<DeliveryCleanup> {
    if limit == 0 || limit > 32 || current.room != *room || current.author != *author {
        return Err(Error::StreamRefused("private delivery cleanup bound"));
    }
    if matches!(&current.body, Body::Delivery { .. }) {
        return Err(Error::StreamRefused(
            "private delivery cleanup requires Current",
        ));
    }
    if read_in(
        batch,
        sek,
        room,
        Slot::Current {
            author: *author,
            recipient: carrier,
        },
    )?
    .is_none_or(|saved| saved.control.hash() != current.hash())
    {
        return Err(Error::StreamRefused(
            "private delivery cleanup Current changed",
        ));
    }
    retire_matching(batch, sek, room, author, after, limit, |descriptor| {
        !descriptor.accepted_by(current)
    })
}

/// Only call after the native retained-body owner proved this author's generation empty.
pub(in crate::node::channel) fn relay_retire_empty_generation(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    author: &Digest32,
    generation: u64,
    after: Option<u64>,
    limit: usize,
) -> Result<DeliveryCleanup> {
    if limit == 0 || limit > 32 {
        return Err(Error::StreamRefused("private delivery cleanup bound"));
    }
    retire_matching(batch, sek, room, author, after, limit, |descriptor| {
        descriptor.mark.generation == generation
    })
}

fn spent_key(offer: &VerifiedOffer) -> Key {
    let mut key = [0; 64];
    key[..32].copy_from_slice(&sha256_concat(&[
        b"vox/private-offer-spent/v1\0",
        &offer.author(),
        &offer.recipient(),
    ]));
    key[32..40].copy_from_slice(&offer.otp_id().to_be_bytes());
    key
}

/// The exact original offer and Delivery bound to one spent remote private OTP.
pub(in crate::node::channel) struct SpentOffer {
    pub original_offer: Digest32,
    pub original_delivery: Digest32,
    pub generation: Option<u64>,
}

fn read_spent(bytes: &[u8]) -> Result<SpentOffer> {
    let mut d = Decoder::new(bytes);
    let fields = d.array()?;
    let version = d.uint()?;
    let original_offer = d.bytes()?.try_into().map_err(|_| bad())?;
    let original_delivery = d.bytes()?.try_into().map_err(|_| bad())?;
    let generation = match (fields, version) {
        (3, 1) => None,
        (4, 2) => Some(d.uint()?),
        _ => return Err(bad()),
    };
    d.finish()?;
    Ok(SpentOffer {
        original_offer,
        original_delivery,
        generation,
    })
}

pub(in crate::node::channel) fn spent_offer(
    snapshot: &Snapshot,
    sek: &Sek,
    room: &Digest32,
    offer: &VerifiedOffer,
) -> Result<Option<SpentOffer>> {
    let Some(header) = snapshot_header(snapshot, sek, room)? else {
        return Ok(None);
    };
    let Some(id) = session_tree::Read::snapshot(snapshot, sek, room, KIND)
        .find(header.root, &spent_key(offer))?
    else {
        return Ok(None);
    };
    let segment = snapshot.get_segment(room, KIND, id)?.ok_or_else(bad)?;
    if segment.ciphertext.len() > 256 {
        return Err(bad());
    }
    Ok(Some(read_spent(&open_segment(sek, KIND, id, &segment)?)?))
}

/// An exact remote private OTP is spent in the same transaction that stores its original
/// delivery. Retrying those bytes is idempotent; a second seal may not name that offer.
pub(in crate::node::channel) fn queue_spent_offer(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    offer: &VerifiedOffer,
    generation: u64,
    delivery_hash: Digest32,
) -> Result<()> {
    if offer.room() != *room {
        return Err(bad());
    }
    let mut header = Header::in_batch(batch, sek, room)?;
    let key = spent_key(offer);
    if let Some(id) = session_tree::Read::batch(batch, sek, room, KIND).find(header.root, &key)? {
        let segment = batch
            .get_segment_bounded(room, KIND, id, 128)?
            .ok_or_else(bad)?;
        let bytes = open_segment(sek, KIND, id, &segment)?;
        let original = read_spent(&bytes)?;
        return if original.original_offer == offer.hash()
            && original.original_delivery == delivery_hash
        {
            Ok(())
        } else {
            Err(Error::StreamRefused(
                "private prekey offer was already spent",
            ))
        };
    }
    let mut e = Encoder::new();
    e.array(4)
        .uint(2)
        .bytes(&offer.hash())
        .bytes(&delivery_hash)
        .uint(generation);
    let id = header.next;
    header.next = id.checked_add(1).ok_or_else(bad)?;
    let sealed = seal_segment(sek, KIND, id, &e.finish())?;
    batch.put_segment(room, KIND, id, &sealed)?;
    let mut pages = session_tree::Write::new(batch, sek, room, KIND, header.next)?;
    header.root = pages.set(header.root, key, Some(id))?;
    header.next = pages.next_page();
    drop(pages);
    header.queue(batch, sek, room)
}

/// A compact native install proof, not a retained package or a peer assertion.
/// Fields are private: only a verified original committed with its receiver creates Held.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct HeldReceipt {
    room: Digest32,
    author: Digest32,
    recipient: Digest32,
    epoch: u64,
    author_membership: u64,
    grant: crate::node::channel::private_policy::Grant,
    revision: u64,
    mark: Position,
    original: Digest32,
}

impl HeldReceipt {
    fn delivery(control: &VerifiedControl) -> Result<Self> {
        let Body::Delivery {
            recipient,
            grant,
            mark,
            ..
        } = &control.body
        else {
            return Err(Error::StreamRefused(
                "private receipt requires original Delivery",
            ));
        };
        Ok(Self {
            room: control.room,
            author: control.author,
            recipient: *recipient,
            epoch: control.epoch,
            author_membership: control.author_membership,
            grant: *grant,
            revision: control.revision,
            mark: *mark,
            original: control.hash(),
        })
    }

    pub(crate) fn author(&self) -> Digest32 {
        self.author
    }
    pub(crate) fn recipient(&self) -> Digest32 {
        self.recipient
    }
    pub(crate) fn epoch(&self) -> u64 {
        self.epoch
    }
    pub(crate) fn mark(&self) -> Position {
        self.mark
    }

    pub(crate) fn covers_delivery(&self, control: &VerifiedControl) -> bool {
        matches!(&control.body, Body::Delivery { recipient, grant, mark, .. }
            if self.room == control.room && self.author == control.author
                && self.epoch == control.epoch && self.author_membership == control.author_membership
                && self.recipient == *recipient && self.grant == *grant
                && self.mark.generation == mark.generation && self.revision >= control.revision)
    }

    pub(crate) fn permitted_by(
        &self,
        state: &VerifiedControl,
        carrier: &Digest32,
        membership: impl FnMut(&Digest32) -> Option<u64>,
    ) -> bool {
        state.room == self.room
            && state.author == self.author
            && state.epoch == self.epoch
            && state.author_membership == self.author_membership
            && state.revision >= self.revision
            && matches!(&state.body, Body::State { holders, .. }
                if holders.get(&self.recipient) == Some(&self.grant))
            && state.permits(
                carrier,
                &self.recipient,
                &self.author,
                self.epoch,
                self.mark,
                membership,
            ) != crate::node::channel::private_policy::Permission::Refused
    }

    fn wire(&self, rejected: bool) -> Vec<u8> {
        let mut e = Encoder::new();
        e.array(14)
            .uint(1)
            .uint(u64::from(rejected))
            .bytes(&self.room)
            .bytes(&self.author)
            .bytes(&self.recipient)
            .uint(self.epoch)
            .uint(self.author_membership)
            .uint(self.grant.membership)
            .uint(self.grant.start.generation)
            .uint(self.grant.start.iteration)
            .uint(self.revision)
            .uint(self.mark.generation)
            .uint(self.mark.iteration)
            .bytes(&self.original);
        e.finish()
    }

    fn read(bytes: &[u8]) -> Result<(Self, bool)> {
        let mut d = Decoder::new(bytes);
        if d.array()? != 14 || d.uint()? != 1 {
            return Err(bad());
        }
        let rejected = match d.uint()? {
            0 => false,
            1 => true,
            _ => return Err(bad()),
        };
        let room = d.bytes()?.try_into().map_err(|_| bad())?;
        let author = d.bytes()?.try_into().map_err(|_| bad())?;
        let recipient = d.bytes()?.try_into().map_err(|_| bad())?;
        let epoch = d.uint()?;
        let author_membership = d.uint()?;
        let grant = crate::node::channel::private_policy::Grant {
            membership: d.uint()?,
            start: Position {
                generation: d.uint()?,
                iteration: d.uint()?,
            },
        };
        let revision = d.uint()?;
        let mark = Position {
            generation: d.uint()?,
            iteration: d.uint()?,
        };
        let original = d.bytes()?.try_into().map_err(|_| bad())?;
        d.finish()?;
        if revision == 0 || grant.start > mark {
            return Err(bad());
        }
        Ok((
            Self {
                room,
                author,
                recipient,
                epoch,
                author_membership,
                grant,
                revision,
                mark,
                original,
            },
            rejected,
        ))
    }
}

const MAX_RECEIVER_OUTCOME: usize = 384;

fn outcome_prefix(recipient: &Digest32, rejected: bool) -> Digest32 {
    sha256_concat(&[
        b"vox/private-receiver-outcome/v1\0",
        recipient,
        &[u8::from(rejected)],
    ])
}

fn outcome_key(author: &Digest32, recipient: &Digest32, generation: u64, rejected: bool) -> Key {
    let mut key = [0; 64];
    key[..32].copy_from_slice(&outcome_prefix(recipient, rejected));
    key[32..].copy_from_slice(&sha256_concat(&[author, &generation.to_be_bytes()]));
    key
}

fn read_outcome_in(
    batch: &Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    author: &Digest32,
    recipient: &Digest32,
    generation: u64,
    rejected: bool,
) -> Result<Option<(HeldReceipt, bool)>> {
    let header = Header::in_batch(batch, sek, room)?;
    let key = outcome_key(author, recipient, generation, rejected);
    let Some(id) = session_tree::Read::batch(batch, sek, room, KIND).find(header.root, &key)?
    else {
        return Ok(None);
    };
    let segment = batch
        .get_segment_bounded(room, KIND, id, MAX_RECEIVER_OUTCOME)?
        .ok_or_else(bad)?;
    let outcome = HeldReceipt::read(&open_segment(sek, KIND, id, &segment)?)?;
    if outcome.0.room != *room
        || outcome.0.author != *author
        || outcome.0.recipient != *recipient
        || outcome.0.mark.generation != generation
        || outcome.1 != rejected
    {
        return Err(bad());
    }
    Ok(Some(outcome))
}

pub(in crate::node::channel) fn read_held(
    snapshot: &Snapshot,
    sek: &Sek,
    room: &Digest32,
    author: &Digest32,
    recipient: &Digest32,
    generation: u64,
) -> Result<Option<HeldReceipt>> {
    let Some(segment) = snapshot.get_segment(room, KIND, HEADER)? else {
        return if snapshot.last_segment_id(room, KIND)?.is_some() {
            Err(bad())
        } else {
            Ok(None)
        };
    };
    if segment.ciphertext.len() > 64 + TAG_LEN {
        return Err(bad());
    }
    let header = Header::read(&open_segment(sek, KIND, HEADER, &segment)?)?;
    let Some(id) = session_tree::Read::snapshot(snapshot, sek, room, KIND).find(
        header.root,
        &outcome_key(author, recipient, generation, false),
    )?
    else {
        return Ok(None);
    };
    let segment = snapshot.get_segment(room, KIND, id)?.ok_or_else(bad)?;
    if segment.ciphertext.len() > MAX_RECEIVER_OUTCOME + TAG_LEN {
        return Err(bad());
    }
    let (receipt, rejected) = HeldReceipt::read(&open_segment(sek, KIND, id, &segment)?)?;
    if receipt.room != *room
        || receipt.author != *author
        || receipt.recipient != *recipient
        || receipt.mark.generation != generation
        || rejected
    {
        return Err(bad());
    }
    Ok(Some(receipt))
}

pub(in crate::node::channel) fn read_held_in(
    batch: &Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    author: &Digest32,
    recipient: &Digest32,
    generation: u64,
) -> Result<Option<HeldReceipt>> {
    Ok(
        read_outcome_in(batch, sek, room, author, recipient, generation, false)?
            .and_then(|(receipt, rejected)| (!rejected).then_some(receipt)),
    )
}

/// Exact rejected bytes never spend a second private OTP. A fresh original at the same
/// revision remains eligible; only the last rejected hash occupies this generation's slot.
pub(in crate::node::channel) fn is_rejected_in(
    batch: &Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    control: &VerifiedControl,
) -> Result<bool> {
    let receipt = HeldReceipt::delivery(control)?;
    Ok(read_outcome_in(
        batch,
        sek,
        room,
        &receipt.author,
        &receipt.recipient,
        receipt.mark.generation,
        true,
    )?
    .is_some_and(|(old, rejected)| rejected && old.original == receipt.original))
}

/// Retire only this exact full own Delivery. Never removes Current or Denial.
pub(in crate::node::channel) fn retire_own_delivery(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    control: &VerifiedControl,
) -> Result<bool> {
    let receipt = HeldReceipt::delivery(control)?;
    let slot = Slot::Delivery {
        author: receipt.author,
        recipient: receipt.recipient,
        generation: receipt.mark.generation,
    };
    if read_in(batch, sek, room, slot)?
        .is_some_and(|saved| saved.control.hash() == receipt.original)
    {
        remove(batch, sek, room, slot)
    } else {
        Ok(false)
    }
}

fn queue_outcome(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    control: &VerifiedControl,
    retained: &std::collections::BTreeSet<(Digest32, u64)>,
    rejected: bool,
) -> Result<HeldReceipt> {
    let receipt = HeldReceipt::delivery(control)?;
    if receipt.room != *room
        || retained.len() > crate::node::drive::MAX_DRIVE_CHAINS + 1
        || !retained.contains(&(receipt.author, receipt.mark.generation))
    {
        return Err(Error::StreamRefused(
            "private receiver outcome exceeds native receiver bound",
        ));
    }
    retire_own_delivery(batch, sek, room, control)?;
    let mut header = Header::in_batch(batch, sek, room)?;
    for namespace in [false, true] {
        let prefix = outcome_prefix(&receipt.recipient, namespace);
        let mut after = [0; 64];
        after[..32].copy_from_slice(&prefix);
        let mut row = session_tree::Read::batch(batch, sek, room, KIND)
            .first_at_or_after(header.root, after)?;
        let mut scanned = 0;
        while let Some((key, id)) = row.filter(|(key, _)| key[..32] == prefix) {
            scanned += 1;
            if scanned > crate::node::drive::MAX_DRIVE_CHAINS + 1 {
                return Err(bad());
            }
            let segment = batch
                .get_segment_bounded(room, KIND, id, MAX_RECEIVER_OUTCOME)?
                .ok_or_else(bad)?;
            let (old, was_rejected) = HeldReceipt::read(&open_segment(sek, KIND, id, &segment)?)?;
            if old.room != *room
                || old.recipient != receipt.recipient
                || was_rejected != namespace
                || outcome_key(&old.author, &old.recipient, old.mark.generation, namespace) != key
            {
                return Err(bad());
            }
            if !retained.contains(&(old.author, old.mark.generation)) {
                let mut pages = session_tree::Write::new(batch, sek, room, KIND, header.next)?;
                header.root = pages.set(header.root, key, None)?;
                header.next = pages.next_page();
                drop(pages);
                batch.delete_segment(room, KIND, id)?;
            }
            row = session_tree::Read::batch(batch, sek, room, KIND)
                .first_after(header.root, Some(key))?;
        }
    }
    if !rejected {
        let rejected_key = outcome_key(
            &receipt.author,
            &receipt.recipient,
            receipt.mark.generation,
            true,
        );
        if let Some(id) =
            session_tree::Read::batch(batch, sek, room, KIND).find(header.root, &rejected_key)?
        {
            let mut pages = session_tree::Write::new(batch, sek, room, KIND, header.next)?;
            header.root = pages.set(header.root, rejected_key, None)?;
            header.next = pages.next_page();
            drop(pages);
            batch.delete_segment(room, KIND, id)?;
        }
    }
    let key = outcome_key(
        &receipt.author,
        &receipt.recipient,
        receipt.mark.generation,
        rejected,
    );
    let old = session_tree::Read::batch(batch, sek, room, KIND).find(header.root, &key)?;
    let id = header.next;
    header.next = id.checked_add(1).ok_or_else(bad)?;
    let sealed = seal_segment(sek, KIND, id, &receipt.wire(rejected))?;
    batch.put_segment(room, KIND, id, &sealed)?;
    let mut pages = session_tree::Write::new(batch, sek, room, KIND, header.next)?;
    header.root = pages.set(header.root, key, Some(id))?;
    header.next = pages.next_page();
    drop(pages);
    if let Some(id) = old {
        batch.delete_segment(room, KIND, id)?;
    }
    header.queue(batch, sek, room)?;
    Ok(receipt)
}

/// Called only after the existing native ReceiverChain verifier/merge has succeeded;
/// its caller commits the receiver and this proof in the same durable Batch.
pub(in crate::node::channel) fn queue_held(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    control: &VerifiedControl,
    retained: &std::collections::BTreeSet<(Digest32, u64)>,
) -> Result<HeldReceipt> {
    queue_outcome(batch, sek, room, control, retained, false)
}

pub(in crate::node::channel) fn queue_rejected(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    control: &VerifiedControl,
    retained: &std::collections::BTreeSet<(Digest32, u64)>,
) -> Result<()> {
    queue_outcome(batch, sek, room, control, retained, true).map(|_| ())
}

/// A receiver's durably-held generation, or a regrant superseding an old denial, retires
/// only that exact primary object. Native key-retirement and exclusion checks remain separate.
pub(in crate::node::channel) fn remove(
    batch: &mut Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    slot: Slot,
) -> Result<bool> {
    let mut header = Header::in_batch(batch, sek, room)?;
    let key = slot.key();
    let Some(id) = session_tree::Read::batch(batch, sek, room, KIND).find(header.root, &key)?
    else {
        return Ok(false);
    };
    if let Slot::Delivery { author, .. } = slot {
        catalog_remove(batch, sek, room, &mut header, &author, id, slot)?;
    }
    let mut pages = session_tree::Write::new(batch, sek, room, KIND, header.next)?;
    header.root = pages.set(header.root, key, None)?;
    header.next = pages.next_page();
    drop(pages);
    batch.delete_segment(room, KIND, id)?;
    header.queue(batch, sek, room)?;
    Ok(true)
}
