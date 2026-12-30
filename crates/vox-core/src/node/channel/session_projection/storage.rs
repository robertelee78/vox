//! Session projection pages in the room's existing Store. Tree pages and compact descriptor
//! rows share one allocator and one Batch; only the committed header publishes their roots.

use crate::atrest::sek::{Sek, TAG_LEN};
use crate::atrest::store::{open_segment, seal_segment, SegmentKind};
use crate::cbor::{Decoder, Encoder};
use crate::error::{Error, Result};
use crate::hash::Digest32;
use crate::node::store::{Batch, Snapshot};
use zeroize::Zeroizing;

use super::super::entry_store::session_tree;
use super::super::entry_store::session_tree::Weight;
use super::activity_state::{ActivityState, ActivityTree, Roots};
use super::record::Key;

const KIND: SegmentKind = SegmentKind::SessionIndex;
const HEADER: u64 = 0;
// Descriptors contain source references, never the referenced text. This bounds decoded
// descriptor allocation and is not a bound on any member-written metadata field.
const DESCRIPTOR_BYTES: usize = 16 * 1024;

// Counts' original author keys have an all-zero suffix. These namespaces contain only
// derived opening-set lanes and a publication marker, never descriptor identifiers.
pub(super) fn opening_lane_key(author: &Digest32, lane: u8) -> Key {
    let mut key = [0; 64];
    key[..32].copy_from_slice(author);
    key[32] = 1;
    key[33] = lane;
    key
}

pub(super) const OPENING_FINGERPRINT_MARKER: Key = {
    let mut key = [0; 64];
    key[32] = 2;
    key
};

#[derive(Clone, Copy)]
pub(super) enum Tree {
    PrivateHash,
    PrivateArrival,
    Candidates,
    Groups,
    Openings,
    Parts,
    LogicalRecords,
    Files,
    Activities,
    Requests,
    Outcomes,
    Pending,
    Gathered,
    Bundles,
    Envelopes,
    Events,
    OpeningHash,
    Counts,
    AuthorOpenings,
    OpenCounts,
    ActivityFacts,
    ActivityRaw,
    ActivityCounts,
    ActivitySessions,
    ActivityCreated,
    Lifecycle,
    RefreshRecords,
    PrivateAge,
    PrivateStepAge,
    Controls,
    Floors,
    FloorAuthors,
    FloorSelf,
    FloorContinuity,
    FloorFirst,
    OpenSessions,
    PrivateUnread,
    /// Signed floor source hashes, keyed by author and source sequence.
    FloorSources,
    /// Bounded reconstruction of floor-source provenance from retained public entries.
    FloorReplay,
    /// Bounded author-restoration proof for individual signed floor entries.
    FloorAuthorization,
    /// Bounded selection of signed, currently authorized recipient floors.
    FloorSelection,
    MetadataUnits,
    MetadataDirty,
    MetadataEvents,
    MetadataOpenings,
    ChronOpenings,
    ChronOpenSessions,
    #[cfg(feature = "authority-candidate")]
    CurrentByAuthor,
    PrivateAuthorRecords,
    PrivateAuthors,
}

// Slot 47 belongs to CurrentByAuthor even when that feature is disabled. Never reuse a
// feature-dependent on-disk slot: both the old 47-root and 48-root headers remain readable.
const TREES: usize = 50;

impl Tree {
    fn index(self) -> usize {
        match self {
            Self::PrivateHash => 0,
            Self::PrivateArrival => 1,
            Self::Candidates => 2,
            Self::Groups => 3,
            Self::Openings => 4,
            Self::Parts => 5,
            Self::LogicalRecords => 6,
            Self::Files => 7,
            Self::Activities => 8,
            Self::Requests => 9,
            Self::Outcomes => 10,
            Self::Pending => 11,
            Self::Gathered => 12,
            Self::Bundles => 13,
            Self::Envelopes => 14,
            Self::Events => 15,
            Self::OpeningHash => 16,
            Self::Counts => 17,
            Self::AuthorOpenings => 18,
            Self::OpenCounts => 19,
            Self::ActivityFacts => 20,
            Self::ActivityRaw => 21,
            Self::ActivityCounts => 22,
            Self::ActivitySessions => 23,
            Self::ActivityCreated => 24,
            Self::Lifecycle => 25,
            Self::RefreshRecords => 26,
            Self::PrivateAge => 27,
            Self::PrivateStepAge => 28,
            Self::Controls => 29,
            Self::Floors => 30,
            Self::FloorAuthors => 31,
            Self::FloorSelf => 32,
            Self::FloorContinuity => 33,
            Self::FloorFirst => 34,
            Self::OpenSessions => 35,
            Self::PrivateUnread => 36,
            Self::FloorSources => 37,
            Self::FloorReplay => 38,
            Self::FloorAuthorization => 39,
            Self::FloorSelection => 40,
            Self::MetadataUnits => 41,
            Self::MetadataDirty => 42,
            Self::MetadataEvents => 43,
            Self::MetadataOpenings => 44,
            Self::ChronOpenings => 45,
            Self::ChronOpenSessions => 46,
            #[cfg(feature = "authority-candidate")]
            Self::CurrentByAuthor => 47,
            Self::PrivateAuthorRecords => 48,
            Self::PrivateAuthors => 49,
        }
    }
}

fn invalid(why: &'static str) -> Error {
    Error::MalformedAtRest(why)
}

#[derive(Clone)]
pub(super) struct Header {
    roots: [u64; TREES],
    next: u64,
    pub revision: u64,
    pub private_after: Option<u64>,
    pub public_after: Option<(u64, u64, Digest32)>,
    pub ready: bool,
    pub private_generation: u64,
    pub activity_generation: u64,
    pub published: Option<(u64, u64)>,
    pub publication: u64,
    pub building: Option<Building>,
    pub activity: ActivityState,
    pub locality: bool,
    pub private_author_ready: bool,
    pub private_author_after: Option<u64>,
}

/// Fixed-size progress, never a list of sources, fields, or pages. Work roots stay
/// unpublished until the whole fold has succeeded. Cleanup is itself a bounded walk.
#[derive(Clone)]
pub(super) struct Building {
    pub public: u64,
    pub private: u64,
    pub phase: u8,
    pub cursor: Option<Key>,
    roots: [u64; TREES],
    pub cleanup: usize,
    pub target: Option<Key>,
}

impl Building {
    pub fn new(public: u64, private: u64) -> Self {
        Self {
            public,
            private,
            phase: 1,
            cursor: None,
            roots: [0; TREES],
            cleanup: 0,
            target: None,
        }
    }
}

impl Default for Header {
    fn default() -> Self {
        Self {
            roots: [0; TREES],
            next: 1,
            revision: 0,
            private_after: None,
            public_after: None,
            ready: false,
            private_generation: 0,
            activity_generation: 0,
            published: None,
            publication: 0,
            building: None,
            activity: ActivityState::default(),
            locality: false,
            private_author_ready: false,
            private_author_after: None,
        }
    }
}

impl Header {
    fn bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut e = Encoder::new();
        e.array(16)
            .uint(3)
            .uint(self.next)
            .uint(self.revision)
            .array(TREES);
        for root in self.roots {
            e.uint(root);
        }
        e.array(usize::from(self.private_after.is_some()));
        if let Some(after) = self.private_after {
            e.uint(after);
        }
        e.array(usize::from(self.public_after.is_some()));
        if let Some((created, clock, hash)) = self.public_after {
            e.array(3).uint(created).uint(clock).bytes(&hash);
        }
        e.uint(u64::from(self.ready));
        e.uint(self.private_generation);
        e.uint(self.activity_generation);
        e.array(usize::from(self.published.is_some()));
        if let Some((public, private)) = self.published {
            e.array(2).uint(public).uint(private);
        }
        e.array(usize::from(self.building.is_some()));
        if let Some(work) = &self.building {
            e.array(7)
                .uint(work.public)
                .uint(work.private)
                .uint(u64::from(work.phase))
                .bytes(work.cursor.as_ref().map_or(&[][..], |key| &key[..]))
                .array(TREES);
            for root in work.roots {
                e.uint(root);
            }
            e.uint(work.cleanup as u64)
                .bytes(work.target.as_ref().map_or(&[][..], |key| &key[..]));
        }
        self.activity.put(&mut e);
        e.uint(u64::from(self.locality)).uint(self.publication);
        e.uint(u64::from(self.private_author_ready))
            .array(usize::from(self.private_author_after.is_some()));
        if let Some(after) = self.private_author_after {
            e.uint(after);
        }
        Zeroizing::new(e.finish())
    }

    fn read(bytes: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(bytes);
        let shape = (d.array()?, d.uint()?);
        if !matches!(shape, (12, 1) | (14, 2) | (16, 3)) {
            return Err(invalid("Session index header version"));
        }
        let next = d.uint()?;
        let revision = d.uint()?;
        let stored_trees = d.array()?;
        // These are append-only derived roots within the current development format. Keep
        // every original locator; startup streams the absent private/control facts.
        if next == 0
            || (stored_trees != TREES
                && !matches!(
                    stored_trees,
                    26 | 29 | 30 | 35 | 36 | 37 | 38 | 39 | 40 | 41 | 47 | 48
                ))
        {
            return Err(invalid("Session index header roots"));
        }
        let mut roots = [0; TREES];
        for root in &mut roots[..stored_trees] {
            *root = d.uint()?;
            if *root >= next {
                return Err(invalid("Session index root exceeds allocator"));
            }
        }
        let private_after = match d.array()? {
            0 => None,
            1 => Some(d.uint()?),
            _ => return Err(invalid("Session index private cursor")),
        };
        let public_after = match d.array()? {
            0 => None,
            1 => {
                if d.array()? != 3 {
                    return Err(invalid("Session index public cursor arity"));
                }
                Some((
                    d.uint()?,
                    d.uint()?,
                    d.bytes()?
                        .try_into()
                        .map_err(|_| invalid("Session index public cursor hash"))?,
                ))
            }
            _ => return Err(invalid("Session index public cursor")),
        };
        let mut ready = match d.uint()? {
            0 => false,
            1 => true,
            _ => return Err(invalid("Session index ready state")),
        };
        let private_generation = d.uint()?;
        let activity_generation = d.uint()?;
        let mut published = match d.array()? {
            0 => None,
            1 => {
                if d.array()? != 2 {
                    return Err(invalid("Session published revision"));
                }
                Some((d.uint()?, d.uint()?))
            }
            _ => return Err(invalid("Session published revision option")),
        };
        let mut building = match d.array()? {
            0 => None,
            1 => {
                let fields = d.array()?;
                if fields != if shape.1 == 1 { 6 } else { 7 } {
                    return Err(invalid("Session build state"));
                }
                let public = d.uint()?;
                let private = d.uint()?;
                let phase = u8::try_from(d.uint()?).map_err(|_| invalid("Session build phase"))?;
                if !(1..=7).contains(&phase) {
                    return Err(invalid("Session build phase"));
                }
                let cursor = match d.bytes()? {
                    [] => None,
                    bytes => Some(
                        bytes
                            .try_into()
                            .map_err(|_| invalid("Session build cursor"))?,
                    ),
                };
                if d.array()? != stored_trees {
                    return Err(invalid("Session build roots"));
                }
                let mut roots = [0; TREES];
                for root in &mut roots[..stored_trees] {
                    *root = d.uint()?;
                    if *root >= next {
                        return Err(invalid("Session work root exceeds allocator"));
                    }
                }
                let cleanup =
                    usize::try_from(d.uint()?).map_err(|_| invalid("Session cleanup index"))?;
                if cleanup > TREES {
                    return Err(invalid("Session cleanup index"));
                }
                let target = if fields == 7 {
                    match d.bytes()? {
                        [] => None,
                        key => Some(
                            key.try_into()
                                .map_err(|_| invalid("Session metadata target"))?,
                        ),
                    }
                } else {
                    None
                };
                Some(Building {
                    public,
                    private,
                    phase,
                    cursor,
                    roots,
                    cleanup,
                    target,
                })
            }
            _ => return Err(invalid("Session build state option")),
        };
        let activity = ActivityState::read(&mut d, next)?;
        let locality = if shape.1 >= 2 {
            match d.uint()? {
                0 => false,
                1 => true,
                _ => return Err(invalid("Session metadata locator readiness")),
            }
        } else {
            false
        };
        let publication = if shape.1 >= 2 { d.uint()? } else { 0 };
        let private_author_ready = if shape.1 >= 3 {
            match d.uint()? {
                0 => false,
                1 => true,
                _ => return Err(invalid("private author index readiness")),
            }
        } else {
            false
        };
        let private_author_after = if shape.1 >= 3 {
            match d.array()? {
                0 => None,
                1 => Some(d.uint()?),
                _ => return Err(invalid("private author index cursor")),
            }
        } else {
            None
        };
        d.finish()?;
        if stored_trees < 36 {
            // Preserve all original private locators and bodies. The new derived open-only
            // selector is unpublished until the existing bounded metadata fold fills it.
            ready = false;
            published = None;
            if let Some(work) = &mut building {
                work.phase = 7;
                work.cursor = None;
                work.cleanup = 0;
            }
        }
        if shape.1 == 1 {
            // An old partial fold has no source/group membership for its earlier turns.
            // Retire only that unpublished work; the old published projection stays readable.
            if let Some(work) = &mut building {
                work.phase = 7;
                work.cursor = None;
                work.cleanup = 0;
            }
        }
        Ok(Self {
            roots,
            next,
            revision,
            private_after,
            public_after,
            ready,
            private_generation,
            activity_generation,
            published,
            building,
            activity,
            locality,
            publication,
            private_author_ready,
            private_author_after,
        })
    }
}

pub(super) struct Read<'a> {
    snapshot: &'a Snapshot,
    sek: &'a Sek,
    room: &'a Digest32,
    pub header: Header,
    working: bool,
    sources: Option<super::source::Eligibility<'a>>,
}

impl<'a> Read<'a> {
    pub fn with_sources(
        mut self,
        channel: &'a super::super::ChannelState,
        view: &'a super::super::entry_store::RenderView<'a>,
        now: u64,
    ) -> Self {
        self.sources = Some(super::source::Eligibility {
            policy: channel.expiry(),
            room: self.room,
            dag: &channel.dag,
            view,
            now,
        });
        self
    }

    pub fn with_source_policy(
        mut self,
        policy: super::source::SourcePolicy,
        dag: &'a crate::log::dag::Dag,
        view: &'a super::super::entry_store::RenderView<'a>,
        now: u64,
    ) -> Self {
        self.sources = Some(super::source::Eligibility {
            policy,
            room: self.room,
            dag,
            view,
            now,
        });
        self
    }

    pub fn waiting_find(&self, root: u64, key: &Key) -> Result<Option<u64>> {
        session_tree::Read::snapshot(self.snapshot, self.sek, self.room, KIND).find(root, key)
    }
    pub fn nested_next(&self, root: u64, after: Option<Key>) -> Result<Option<(Key, u64)>> {
        session_tree::Read::snapshot(self.snapshot, self.sek, self.room, KIND)
            .first_after(root, after)
    }
    /// The published root holding `tree`'s members; under the stored-rank form, the slot
    /// that holds the same members, or none.
    pub fn activity_root_of(&self, tree: ActivityTree) -> u64 {
        match &self.header.activity.published {
            Roots::Counted(roots) => roots[tree.index()],
            Roots::Arrival(roots) => roots.get(tree.index()).copied().unwrap_or(0),
            Roots::Discard(_) => 0,
            Roots::Legacy(roots) => tree.legacy().map_or(0, |slot| roots[slot]),
        }
    }
    /// Whether the published roots are the stored-rank form (ADR-056 D-2), read as kept.
    pub fn activity_legacy(&self) -> bool {
        matches!(self.header.activity.published, Roots::Legacy(_))
    }
    /// The selector suffix is recorded creation time, sequence and immutable entry hash.
    pub fn activity_authored(&self) -> bool {
        matches!(self.header.activity.published, Roots::Counted(_))
    }
    /// One stored-rank slot of a published stored-rank form.
    pub fn legacy_find(&self, slot: usize, key: &Key) -> Result<Option<u64>> {
        let Roots::Legacy(roots) = &self.header.activity.published else {
            return Ok(None);
        };
        session_tree::Read::snapshot(self.snapshot, self.sek, self.room, KIND)
            .find(roots[slot], key)
    }
    pub fn legacy_previous(&self, slot: usize, before: Option<Key>) -> Result<Option<(Key, u64)>> {
        let Roots::Legacy(roots) = &self.header.activity.published else {
            return Ok(None);
        };
        session_tree::Read::snapshot(self.snapshot, self.sek, self.room, KIND)
            .last_before(roots[slot], before)
    }
    /// What a counted tree's members keyed in `[from, to)` weigh.
    pub fn activity_weight(&self, tree: ActivityTree, from: &Key, to: &Key) -> Result<Weight> {
        let read = session_tree::Read::snapshot(self.snapshot, self.sek, self.room, KIND);
        let root = self.activity_root_of(tree);
        read.weight_before(root, to)?
            .less(read.weight_before(root, from)?)
    }
    pub fn activity_find(&self, tree: ActivityTree, key: &Key) -> Result<Option<u64>> {
        session_tree::Read::snapshot(self.snapshot, self.sek, self.room, KIND)
            .find(self.activity_root_of(tree), key)
    }
    pub fn activity_next(
        &self,
        tree: ActivityTree,
        after: Option<Key>,
    ) -> Result<Option<(Key, u64)>> {
        session_tree::Read::snapshot(self.snapshot, self.sek, self.room, KIND)
            .first_after(self.activity_root_of(tree), after)
    }
    pub fn activity_previous(
        &self,
        tree: ActivityTree,
        before: Option<Key>,
    ) -> Result<Option<(Key, u64)>> {
        session_tree::Read::snapshot(self.snapshot, self.sek, self.room, KIND)
            .last_before(self.activity_root_of(tree), before)
    }
    pub fn open(snapshot: &'a Snapshot, sek: &'a Sek, room: &'a Digest32) -> Result<Self> {
        Self::existing(snapshot, sek, room)?
            .ok_or_else(|| invalid("Session projection is not prepared"))
    }

    pub fn existing(
        snapshot: &'a Snapshot,
        sek: &'a Sek,
        room: &'a Digest32,
    ) -> Result<Option<Self>> {
        let Some(sealed) = snapshot.get_segment(room, KIND, HEADER)? else {
            return Ok(None);
        };
        if sealed.ciphertext.len() > DESCRIPTOR_BYTES + TAG_LEN {
            return Err(invalid("Session header exceeds its format"));
        }
        let bytes = open_segment(sek, KIND, HEADER, &sealed)?;
        let header = Header::read(&bytes)?;
        Ok(Some(Self {
            snapshot,
            sek,
            room,
            header,
            working: false,
            sources: None,
        }))
    }

    pub fn find(&self, tree: Tree, key: &Key) -> Result<Option<u64>> {
        session_tree::Read::snapshot(self.snapshot, self.sek, self.room, KIND)
            .find(self.root(tree)?, key)
    }

    /// Canonical input locators are never staged projection roots, including during a build.
    pub fn canonical_find(&self, tree: Tree, key: &Key) -> Result<Option<u64>> {
        session_tree::Read::snapshot(self.snapshot, self.sek, self.room, KIND)
            .find(self.header.roots[tree.index()], key)
    }

    pub fn source(&self, source: super::record::Source) -> Result<Option<String>> {
        if let Some(eligibility) = &self.sources {
            if !super::source::retained(self, eligibility, source)? {
                return Ok(None);
            }
        }
        super::source::body(self.snapshot, self.sek, self.room, source).map(Some)
    }

    pub fn retained(&self, source: super::record::Source) -> Result<bool> {
        match &self.sources {
            Some(eligibility) => super::source::retained(self, eligibility, source),
            None => Ok(true),
        }
    }

    pub fn next(&self, tree: Tree, after: Option<Key>) -> Result<Option<(Key, u64)>> {
        session_tree::Read::snapshot(self.snapshot, self.sek, self.room, KIND)
            .first_after(self.root(tree)?, after)
    }

    pub fn previous(&self, tree: Tree, before: Option<Key>) -> Result<Option<(Key, u64)>> {
        session_tree::Read::snapshot(self.snapshot, self.sek, self.room, KIND)
            .last_before(self.root(tree)?, before)
    }

    pub fn work(mut self) -> Result<Self> {
        if self.header.building.is_none() {
            return Err(invalid("Session work roots absent"));
        }
        self.working = true;
        Ok(self)
    }

    pub(super) fn root(&self, tree: Tree) -> Result<u64> {
        if self.working {
            Ok(self
                .header
                .building
                .as_ref()
                .ok_or_else(|| invalid("Session work roots absent"))?
                .roots[tree.index()])
        } else {
            Ok(self.header.roots[tree.index()])
        }
    }

    pub fn descriptor(&self, id: u64) -> Result<Zeroizing<Vec<u8>>> {
        if id == HEADER || id >= self.header.next {
            return Err(invalid("Session descriptor id"));
        }
        let sealed = self
            .snapshot
            .get_segment(self.room, KIND, id)?
            .ok_or_else(|| invalid("Session descriptor missing"))?;
        // Check sealed length before decrypting and allocating its plaintext.
        if sealed.ciphertext.len() > DESCRIPTOR_BYTES + TAG_LEN {
            return Err(invalid("Session descriptor exceeds its format"));
        }
        let bytes = open_segment(self.sek, KIND, id, &sealed)?;
        if bytes.len() > DESCRIPTOR_BYTES {
            return Err(invalid("Session descriptor exceeds its format"));
        }
        Ok(bytes)
    }
}

pub(super) struct Write<'a, 's> {
    batch: &'a mut Batch<'s>,
    sek: &'a Sek,
    room: &'a Digest32,
    pub header: Header,
    working: bool,
    activity_working: bool,
}

pub(super) fn exists_in(batch: &Batch<'_>, room: &Digest32) -> Result<bool> {
    Ok(batch.get_segment(room, KIND, HEADER)?.is_some())
}

pub(super) fn find_in(
    batch: &Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    tree: Tree,
    key: &Key,
) -> Result<Option<u64>> {
    let Some(sealed) = batch.get_segment(room, KIND, HEADER)? else {
        return Ok(None);
    };
    if sealed.ciphertext.len() > DESCRIPTOR_BYTES + TAG_LEN {
        return Err(invalid("Session header exceeds its format"));
    }
    let header = Header::read(&open_segment(sek, KIND, HEADER, &sealed)?)?;
    session_tree::Read::batch(batch, sek, room, KIND).find(header.roots[tree.index()], key)
}

pub(super) fn descriptor_in(
    batch: &Batch<'_>,
    sek: &Sek,
    room: &Digest32,
    id: u64,
) -> Result<Zeroizing<Vec<u8>>> {
    if id == HEADER {
        return Err(invalid("Session descriptor id"));
    }
    let sealed = batch
        .get_segment(room, KIND, id)?
        .ok_or_else(|| invalid("Session descriptor missing"))?;
    if sealed.ciphertext.len() > DESCRIPTOR_BYTES + TAG_LEN {
        return Err(invalid("Session descriptor exceeds its format"));
    }
    open_segment(sek, KIND, id, &sealed)
}

impl<'a, 's> Write<'a, 's> {
    pub fn activity_is_working(&self) -> bool {
        self.activity_working
    }
    pub fn waiting_find(&self, root: u64, key: &Key) -> Result<Option<u64>> {
        session_tree::Read::batch(self.batch, self.sek, self.room, KIND).find(root, key)
    }
    pub fn waiting_next(&self, root: u64, after: Option<Key>) -> Result<Option<(Key, u64)>> {
        session_tree::Read::batch(self.batch, self.sek, self.room, KIND).first_after(root, after)
    }
    pub fn waiting_set(&mut self, root: u64, key: Key, value: Option<u64>) -> Result<u64> {
        let mut pages =
            session_tree::Write::new(self.batch, self.sek, self.room, KIND, self.header.next)?;
        let root = pages.set(root, key, value)?;
        self.header.next = pages.next_page();
        Ok(root)
    }
    /// Point the activity trees at the pass's copy (`true`) or the published roots.
    pub fn activity_copy(&mut self, copy: bool) -> Result<()> {
        if copy && self.header.activity.pass.is_none() {
            return Err(invalid("Session activity pass absent"));
        }
        self.activity_working = copy;
        Ok(())
    }
    fn activity_root(&self, tree: ActivityTree) -> Result<u64> {
        if self.activity_working {
            return Ok(self
                .header
                .activity
                .pass
                .as_ref()
                .ok_or_else(|| invalid("Session activity pass absent"))?
                .roots[tree.index()]);
        }
        match &self.header.activity.published {
            Roots::Counted(roots) => Ok(roots[tree.index()]),
            // Old forms remain readable, never changed using new selector semantics.
            Roots::Legacy(_) | Roots::Arrival(_) | Roots::Discard(_) => {
                Err(invalid("Session activity old form is not written"))
            }
        }
    }
    pub fn activity_find(&self, tree: ActivityTree, key: &Key) -> Result<Option<u64>> {
        session_tree::Read::batch(self.batch, self.sek, self.room, KIND)
            .find(self.activity_root(tree)?, key)
    }
    pub fn activity_next(
        &self,
        tree: ActivityTree,
        after: Option<Key>,
    ) -> Result<Option<(Key, u64)>> {
        session_tree::Read::batch(self.batch, self.sek, self.room, KIND)
            .first_after(self.activity_root(tree)?, after)
    }
    pub fn activity_previous(
        &self,
        tree: ActivityTree,
        before: Option<Key>,
    ) -> Result<Option<(Key, u64)>> {
        session_tree::Read::batch(self.batch, self.sek, self.room, KIND)
            .last_before(self.activity_root(tree)?, before)
    }
    pub fn activity_set(&mut self, tree: ActivityTree, key: Key, value: Option<u64>) -> Result<()> {
        let old = self.activity_root(tree)?;
        let mut pages =
            session_tree::Write::new(self.batch, self.sek, self.room, KIND, self.header.next)?;
        let root = if tree.counted() {
            pages.set_counted(old, key, value)?
        } else {
            pages.set(old, key, value)?
        };
        self.header.next = pages.next_page();
        if self.activity_working {
            self.header
                .activity
                .pass
                .as_mut()
                .ok_or_else(|| invalid("Session activity pass absent"))?
                .roots[tree.index()] = root;
        } else if let Roots::Counted(roots) = &mut self.header.activity.published {
            roots[tree.index()] = root;
        }
        Ok(())
    }
    /// Frees whole trees; pages are deleted, no key is rewritten.
    pub fn drop_activity(&mut self, roots: &Roots) -> Result<()> {
        let mut pages =
            session_tree::Write::new(self.batch, self.sek, self.room, KIND, self.header.next)?;
        for root in roots.all() {
            pages.drop(*root)?;
        }
        self.header.next = pages.next_page();
        Ok(())
    }
    pub fn open(batch: &'a mut Batch<'s>, sek: &'a Sek, room: &'a Digest32) -> Result<Self> {
        let header = match batch.get_segment(room, KIND, HEADER)? {
            Some(sealed) => {
                if sealed.ciphertext.len() > DESCRIPTOR_BYTES + TAG_LEN {
                    return Err(invalid("Session header exceeds its format"));
                }
                Header::read(&open_segment(sek, KIND, HEADER, &sealed)?)?
            }
            None => Header::default(),
        };
        Ok(Self {
            batch,
            sek,
            room,
            header,
            working: false,
            activity_working: false,
        })
    }

    pub fn find(&self, tree: Tree, key: &Key) -> Result<Option<u64>> {
        session_tree::Read::batch(self.batch, self.sek, self.room, KIND).find(self.root(tree)?, key)
    }

    pub fn next(&self, tree: Tree, after: Option<Key>) -> Result<Option<(Key, u64)>> {
        session_tree::Read::batch(self.batch, self.sek, self.room, KIND)
            .first_after(self.root(tree)?, after)
    }

    pub fn previous(&self, tree: Tree, before: Option<Key>) -> Result<Option<(Key, u64)>> {
        session_tree::Read::batch(self.batch, self.sek, self.room, KIND)
            .last_before(self.root(tree)?, before)
    }

    pub fn work(mut self) -> Result<Self> {
        if self.header.building.is_none() {
            return Err(invalid("Session work roots absent"));
        }
        self.working = true;
        Ok(self)
    }
    pub fn canonical_next(&self, tree: Tree, after: Option<Key>) -> Result<Option<(Key, u64)>> {
        session_tree::Read::batch(self.batch, self.sek, self.room, KIND)
            .first_after(self.header.roots[tree.index()], after)
    }
    pub fn canonical_find(&self, tree: Tree, key: &Key) -> Result<Option<u64>> {
        session_tree::Read::batch(self.batch, self.sek, self.room, KIND)
            .find(self.header.roots[tree.index()], key)
    }

    pub fn canonical_set(&mut self, tree: Tree, key: Key, value: Option<u64>) -> Result<()> {
        let working = self.working;
        self.working = false;
        let result = self.set(tree, key, value);
        self.working = working;
        result
    }

    pub fn nested_next(&self, root: u64, after: Option<Key>) -> Result<Option<(Key, u64)>> {
        self.waiting_next(root, after)
    }

    pub(super) fn root(&self, tree: Tree) -> Result<u64> {
        if self.working {
            Ok(self
                .header
                .building
                .as_ref()
                .ok_or_else(|| invalid("Session work roots absent"))?
                .roots[tree.index()])
        } else {
            Ok(self.header.roots[tree.index()])
        }
    }

    pub fn descriptor(&self, id: u64) -> Result<Zeroizing<Vec<u8>>> {
        if id == HEADER || id >= self.header.next {
            return Err(invalid("Session descriptor id"));
        }
        let sealed = self
            .batch
            .get_segment(self.room, KIND, id)?
            .ok_or_else(|| invalid("Session descriptor missing"))?;
        if sealed.ciphertext.len() > DESCRIPTOR_BYTES + TAG_LEN {
            return Err(invalid("Session descriptor exceeds its format"));
        }
        open_segment(self.sek, KIND, id, &sealed)
    }

    pub fn set(&mut self, tree: Tree, key: Key, value: Option<u64>) -> Result<()> {
        let old = self.root(tree)?;
        let mut pages =
            session_tree::Write::new(self.batch, self.sek, self.room, KIND, self.header.next)?;
        let root = pages.set(old, key, value)?;
        self.header.next = pages.next_page();
        if self.working {
            self.header
                .building
                .as_mut()
                .ok_or_else(|| invalid("Session work roots absent"))?
                .roots[tree.index()] = root;
        } else {
            self.header.roots[tree.index()] = root;
        }
        Ok(())
    }

    pub fn put_descriptor(&mut self, bytes: &[u8]) -> Result<u64> {
        if bytes.len() > DESCRIPTOR_BYTES {
            return Err(invalid("Session descriptor exceeds its format"));
        }
        let id = self.header.next;
        self.header.next = id
            .checked_add(1)
            .ok_or_else(|| invalid("Session index allocator exhausted"))?;
        let sealed = seal_segment(self.sek, KIND, id, bytes)?;
        self.batch.put_segment(self.room, KIND, id, &sealed)?;
        Ok(id)
    }

    pub fn delete_descriptor(&mut self, id: u64) -> Result<()> {
        if id == HEADER || id >= self.header.next {
            return Err(invalid("Session descriptor id"));
        }
        self.batch.delete_segment(self.room, KIND, id).map(|_| ())
    }

    pub fn replace_descriptor(&mut self, id: u64, bytes: &[u8]) -> Result<()> {
        if id == 0 || id >= self.header.next || bytes.len() > DESCRIPTOR_BYTES {
            return Err(invalid("Session descriptor replacement"));
        }
        let sealed = seal_segment(self.sek, KIND, id, bytes)?;
        self.batch.put_segment(self.room, KIND, id, &sealed)
    }

    pub fn publish(&mut self) -> Result<()> {
        let work = self
            .header
            .building
            .as_mut()
            .ok_or_else(|| invalid("Session work roots absent"))?;
        for tree in [
            Tree::Groups,
            Tree::Openings,
            Tree::Parts,
            Tree::OpeningHash,
            Tree::Counts,
            Tree::AuthorOpenings,
            Tree::OpenCounts,
            Tree::OpenSessions,
            Tree::Lifecycle,
            Tree::MetadataUnits,
            Tree::MetadataDirty,
            Tree::MetadataEvents,
            Tree::MetadataOpenings,
            Tree::ChronOpenings,
            Tree::ChronOpenSessions,
        ] {
            std::mem::swap(
                &mut self.header.roots[tree.index()],
                &mut work.roots[tree.index()],
            );
        }
        self.header.published = Some((work.public, work.private));
        self.header.publication = self
            .header
            .publication
            .checked_add(1)
            .ok_or_else(|| invalid("Session publication exhausted"))?;
        self.header.ready = true;
        self.header.locality = true;
        work.phase = 7;
        work.cursor = None;
        work.cleanup = 0;
        Ok(())
    }

    /// Retire at most `limit` old records/paths. Shared descriptor references (Groups and
    /// logical dedup) do not own their values; their owning tree deletes each record once.
    pub fn cleanup(&mut self, limit: usize) -> Result<bool> {
        const ALL: &[Tree] = &[
            Tree::PrivateHash,
            Tree::PrivateArrival,
            Tree::Candidates,
            Tree::Groups,
            Tree::Openings,
            Tree::Parts,
            Tree::LogicalRecords,
            Tree::Files,
            Tree::Activities,
            Tree::Requests,
            Tree::Outcomes,
            Tree::Pending,
            Tree::Gathered,
            Tree::Bundles,
            Tree::Envelopes,
            Tree::Events,
            Tree::OpeningHash,
            Tree::Counts,
            Tree::AuthorOpenings,
            Tree::OpenCounts,
            Tree::OpenSessions,
            Tree::ActivityFacts,
            Tree::ActivityRaw,
            Tree::ActivityCounts,
            Tree::ActivitySessions,
            Tree::ActivityCreated,
            Tree::Lifecycle,
            Tree::RefreshRecords,
            Tree::PrivateAge,
            Tree::PrivateStepAge,
            Tree::Controls,
            Tree::Floors,
            Tree::FloorAuthors,
            Tree::FloorSelf,
            Tree::FloorContinuity,
            Tree::FloorFirst,
            Tree::PrivateUnread,
            Tree::FloorSources,
            Tree::FloorReplay,
            Tree::FloorAuthorization,
            Tree::FloorSelection,
            Tree::MetadataUnits,
            Tree::MetadataDirty,
            Tree::MetadataEvents,
            Tree::MetadataOpenings,
            Tree::ChronOpenings,
            Tree::ChronOpenSessions,
            #[cfg(feature = "authority-candidate")]
            Tree::CurrentByAuthor,
            Tree::PrivateAuthorRecords,
            Tree::PrivateAuthors,
        ];
        self.working = true;
        for _ in 0..limit {
            let at = self
                .header
                .building
                .as_ref()
                .ok_or_else(|| invalid("Session work roots absent"))?
                .cleanup;
            let Some(tree) = ALL.get(at).copied() else {
                self.header.building = None;
                self.working = false;
                return Ok(true);
            };
            if let Some((key, id)) = self.next(tree, None)? {
                if super::locality::cleanup(self, tree, key, id)? {
                    continue;
                }
                self.set(tree, key, None)?;
                if !matches!(
                    tree,
                    Tree::Groups
                        | Tree::LogicalRecords
                        | Tree::PrivateHash
                        | Tree::PrivateArrival
                        | Tree::PrivateUnread
                        | Tree::PrivateAuthors
                        | Tree::Files
                        | Tree::OpeningHash
                        | Tree::Counts
                        | Tree::AuthorOpenings
                        | Tree::OpenCounts
                        | Tree::OpenSessions
                        | Tree::ActivityRaw
                        | Tree::ActivityCounts
                        | Tree::ActivitySessions
                        | Tree::ActivityCreated
                        | Tree::Lifecycle
                        | Tree::FloorSelf
                        | Tree::MetadataDirty
                ) {
                    self.delete_descriptor(id)?;
                }
            } else {
                self.header
                    .building
                    .as_mut()
                    .ok_or_else(|| invalid("Session work roots absent"))?
                    .cleanup += 1;
            }
        }
        Ok(false)
    }

    pub fn seal(mut self) -> Result<()> {
        self.header.revision = self
            .header
            .revision
            .checked_add(1)
            .ok_or_else(|| invalid("Session projection revision exhausted"))?;
        let sealed = seal_segment(self.sek, KIND, HEADER, &self.header.bytes())?;
        self.batch.put_segment(self.room, KIND, HEADER, &sealed)
    }
}
