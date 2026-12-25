//! Bounded encrypted entry locators. LogDb remains the authoritative wire storage.
//!
//! Entry locators and DAG facts use immutable, SEK-sealed pages. Only page ids appear outside ciphertext;
//! authors, hashes, sequence numbers, separator keys and locations are all encrypted.
//! A reader pins one redb snapshot for the directory, every page and the final entry.
//! A writer reads its own Batch. Roots are installed only by its durable commit.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};

use zeroize::Zeroizing;

use crate::atrest::sek::Sek;
use crate::atrest::store::{open_segment, seal_segment, SegmentKind};
use crate::cbor::{Decoder, Encoder};
use crate::error::{Error, Result};
use crate::hash::Digest32;
use crate::log::entry::{Entry, EntryRead, EntryWrite};
use crate::node::store::{Batch, Snapshot, Store};

const PAGE_BYTES: usize = 16 * 1024;
const DIRECTORY_BYTES: usize = 1024 * 1024;
const PAGE_ITEMS: usize = 128;
/// The saved projection record's bound (`history::State`), including bounded committed
/// retention frontier descriptors and inline legacy wall-time pairs.
const PROJECTION_BYTES: usize = 1024;
// A one-pair redb leaf has a 4-byte header, a 4-byte value offset and a
// fixed 41-byte SegmentKey. Sealing adds 34 bytes at this size: CBOR array
// and version (2), nonce bytes and header (13), ciphertext header (3), and
// the AES-GCM tag (16). Keep the read bounds above for existing pages.
const PAGE_WRITE_BYTES: usize = 4096 - 4 - 4 - 41 - 34;

fn page_fits_write(page: &Page, encoded_bytes: usize) -> bool {
    #[cfg(feature = "test-knobs")]
    if crate::node::computer::fx28_mutant("locator-pages-unbounded") {
        return match page {
            Page::Leaf(rows) => rows.len() <= PAGE_ITEMS,
            Page::Branch(rows) => rows.len() <= PAGE_ITEMS,
            Page::Ranked(rows) => rows.len() <= PAGE_ITEMS,
            Page::Counted(rows) => rows.len() <= PAGE_ITEMS,
        };
    }
    let _ = page;
    encoded_bytes <= PAGE_WRITE_BYTES
}
const CACHE_BYTES: usize = 4 * 1024 * 1024;
const CACHE_ITEMS: usize = 128;
/// Plaintext page-cache retention is shared across all rooms/nodes in this process. A full
/// pool skips cache admission; saved pages remain readable from the sealed store as usual.
const ALL_CACHE_BYTES: usize = 64 * 1024 * 1024;
static CACHE_USED: AtomicUsize = AtomicUsize::new(0);
const MAX_DEPTH: usize = 64;
const DIRECTORY: u64 = 0;
// One completion bit in the existing sealed per-room KeyMaterial namespace, not a
// directory/schema change. Present with canonical CBOR uint(1) only after the whole scan.
const SEG_PROOF_CACHE_CLEANED: u64 = 30;
type Key = [u8; 64];

mod dag_facts;
mod missing_facts;
mod packages;
mod receipt_facts;
mod render_facts;
mod restart;
mod retention_facts;
mod retention_frontier;
pub(crate) mod sparse;
mod stored_entry;
use restart::RestartState;
pub(crate) mod session_tree;
pub use dag_facts::OrderView;
pub(crate) use render_facts::{Filter, RenderFact, RenderView};
pub(crate) use retention_facts::{RetentionCursor, DUE_ENTRIES, DUE_PAYLOAD_BYTES};
pub(crate) use retention_frontier::{fence_batch, fence_snapshot};

fn flag(d: &mut Decoder<'_>) -> Result<bool> {
    match d.uint()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(invalid("entry directory boolean")),
    }
}

fn invalid(why: &'static str) -> Error {
    Error::MalformedAtRest(why)
}

/// One step of the one-time upgrade of a store written before this version, in words: a line
/// in the daemon log, and to whoever opens the room (`prepare_owned`'s `upgrading`), which shows
/// it as what the room waits for.
/// `upgrading` is called while a store batch, the store's writer, may be held
/// (`reindex_display`): it must never wait on the actor or the runtime.
fn say_upgrade(channel: &Digest32, upgrading: &mut dyn FnMut(&str), what: &str) {
    eprintln!(
        "vox: room {} is upgrading its saved history once after the update: {what}",
        crate::node::link::b32_encode(channel)
    );
    upgrading(what);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Locator {
    pub author: Digest32,
    pub seq: u64,
    pub log: u64,
}

impl Locator {
    fn write(self, e: &mut Encoder) {
        e.array(3).bytes(&self.author).uint(self.seq).uint(self.log);
    }
}

fn position(author: &Digest32, seq: u64) -> Key {
    let mut key = [0; 64];
    key[..32].copy_from_slice(author);
    key[32..40].copy_from_slice(&seq.to_be_bytes());
    key
}

fn hashed(hash: &Digest32) -> Key {
    let mut key = [0; 64];
    key[..32].copy_from_slice(hash);
    key
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Roots {
    sequence: u64,
    hash: u64,
    clock: u64,
    order: u64,
    children: u64,
    referenced: u64,
    rendered: render_facts::Roots,
    retained: retention_facts::Roots,
    read_receipts: u64,
    read_pairs: u64,
    missing_positions: u64,
    read_pending: u64,
    key_packages: u64,
    key_latest: u64,
    key_tip: u64,
    sparse: sparse::Roots,
    /// Display time fixed at an entry's first admitted header publication: hash -> ms.
    /// It is never rewritten; the causal `clock` above stays for semantic consumers only.
    display_time: u64,
    /// The display order `(display_time, hash)` over every published entry.
    display_order: u64,
    /// Every published entry by its signed claimed time `(claimed_ms, hash)`: what a new
    /// post's stamp rises past.
    claimed: u64,
}

impl Roots {
    fn write(self, e: &mut Encoder) {
        e.array(19)
            .uint(self.sequence)
            .uint(self.hash)
            .uint(self.clock)
            .uint(self.order)
            .uint(self.children)
            .uint(self.referenced);
        self.rendered.write(e);
        self.retained.write(e);
        e.uint(self.read_receipts)
            .uint(self.read_pairs)
            .uint(self.missing_positions)
            .uint(self.read_pending)
            .uint(self.key_packages)
            .uint(self.key_latest)
            .uint(self.key_tip);
        self.sparse.write(e);
        e.uint(self.display_time)
            .uint(self.display_order)
            .uint(self.claimed);
    }
    fn read(d: &mut Decoder<'_>) -> Result<Self> {
        let arity = d.array()?;
        if !matches!(arity, 12 | 15 | 16 | 19) {
            return Err(invalid("entry roots arity"));
        }
        Ok(Self {
            sequence: d.uint()?,
            hash: d.uint()?,
            clock: d.uint()?,
            order: d.uint()?,
            children: d.uint()?,
            referenced: d.uint()?,
            rendered: render_facts::Roots::read(d)?,
            retained: retention_facts::Roots::read(d)?,
            read_receipts: d.uint()?,
            read_pairs: d.uint()?,
            missing_positions: d.uint()?,
            read_pending: d.uint()?,
            key_packages: if arity >= 15 { d.uint()? } else { 0 },
            key_latest: if arity >= 15 { d.uint()? } else { 0 },
            key_tip: if arity >= 15 { d.uint()? } else { 0 },
            sparse: if arity >= 16 {
                sparse::Roots::read(d)?
            } else {
                sparse::Roots::default()
            },
            display_time: if arity >= 19 { d.uint()? } else { 0 },
            display_order: if arity >= 19 { d.uint()? } else { 0 },
            claimed: if arity >= 19 { d.uint()? } else { 0 },
        })
    }
}

/// Building roots are never readable history. Switched means the new active roots are
/// committed and only the old pages/spool may be reclaimed. The phase is never inferred
/// from whether a particular candidate row happens to exist.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Idle,
    Rebuilding,
    Building,
    Switched,
}

#[derive(Clone, Debug)]
struct Promotion {
    author: Digest32,
    from: u64,
    through: u64,
    base_hash: Digest32,
    received_ms: u64,
    witness: u64,
    witness_hash: Digest32,
    cursor: u64,
    work: Roots,
    first_log: u64,
    after_log: u64,
    first_page: u64,
    after_page: u64,
    retired: u64,
    bodyless_prefix: bool,
    accepted: Option<crate::log::dag::PublishedFeed>,
    sparse_head: Option<Digest32>,
    /// Exact local request owning a remote sparse publication; never an authority grant.
    sparse_request: Option<[u8; 16]>,
    /// Sealed local cleanup cursor over provisional hash locators, never entry bodies.
    cleanup_hash: Option<Key>,
}

/// An authenticated current v1 tip observed from a peer. This records a missing
/// prerequisite only; it is never an accepted feed, read grant or automatic download request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LegacyRequired {
    pub author: Digest32,
    pub through: u64,
    pub hash: Digest32,
}

/// Durable ownership of one explicitly requested legacy suffix. This is local staging,
/// never a signature, accepted Feed, or permission to restart network work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LegacyProvisionalOwner {
    pub request: [u8; 16],
    pub instance: [u8; 16],
    pub author: Digest32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LegacyProvisionalState {
    pub owner: LegacyProvisionalOwner,
    pub base_seq: u64,
    pub base_hash: Digest32,
    pub tail_seq: u64,
    pub tail_hash: Digest32,
    pub first_claimed_ms: u64,
    pub ended: bool,
    // A signed witness must pass ordinary publication before this is resumable unsigned work.
    pub pending_witness: u64,
}

impl LegacyProvisionalState {
    fn write(self, e: &mut Encoder) {
        e.array(10)
            .bytes(&self.owner.request)
            .bytes(&self.owner.instance)
            .bytes(&self.owner.author)
            .uint(self.base_seq)
            .bytes(&self.base_hash)
            .uint(self.tail_seq)
            .bytes(&self.tail_hash)
            .uint(self.first_claimed_ms)
            .uint(u64::from(self.ended))
            .uint(self.pending_witness);
    }
    fn read(d: &mut Decoder<'_>, arity: usize) -> Result<Self> {
        if arity != 10 {
            return Err(invalid("legacy provisional state arity"));
        }
        Ok(Self {
            owner: LegacyProvisionalOwner {
                request: d
                    .bytes()?
                    .try_into()
                    .map_err(|_| invalid("legacy request"))?,
                instance: d
                    .bytes()?
                    .try_into()
                    .map_err(|_| invalid("legacy instance"))?,
                author: d
                    .bytes()?
                    .try_into()
                    .map_err(|_| invalid("legacy author"))?,
            },
            base_seq: d.uint()?,
            base_hash: d
                .bytes()?
                .try_into()
                .map_err(|_| invalid("legacy base hash"))?,
            tail_seq: d.uint()?,
            tail_hash: d
                .bytes()?
                .try_into()
                .map_err(|_| invalid("legacy tail hash"))?,
            first_claimed_ms: d.uint()?,
            ended: flag(d)?,
            pending_witness: d.uint()?,
        })
    }
}

#[derive(Clone, Debug)]
struct Directory {
    active: Roots,
    provisional: Roots,
    // One detached garbage root, never visible through ordinary entry lookups.
    retired_provisional: Roots,
    legacy_provisional: Option<LegacyProvisionalState>,
    legacy_required: BTreeMap<Digest32, LegacyRequired>,
    // Process-local attachment is deliberately absent from the sealed encoding.
    provisional_attached: bool,
    provisional_hidden: bool,
    next_page: u64,
    next_provisional: u64,
    revision: u64,
    phase: Phase,
    promotion: Option<Promotion>,
    graph_ready: bool,
    origin: Option<u64>,
    work: dag_facts::Work,
    render_epoch: u64,
    render_ready: bool,
    render_cursor: Option<u64>,
    history_instance: [u8; 16],
    retention_stage: u8,
    retention_cursor: Option<u64>,
    read_sent_ms: u64,
    restart: Option<RestartState>,
    next_package: u64,
    packages_ready: bool,
    packages_cursor: Option<u64>,
    /// False only for a store written before display keys were fixed at first publication
    /// (format 13 and earlier): its display selectors are keyed by the causal clock, and its
    /// control facts by head, until the one-time reindex completes. No display or history
    /// reader opens before that (`prepare_owned`).
    display_ready: bool,
    /// The reindex continuation: stage (0 keys, 1 rendered rows, 2 owed rows, 3 to
    /// `LAST_REINDEX_STAGE` control facts by author) and last key.
    display_cursor: Option<(u8, Key)>,
}

/// The last stage of the one-time reindex of a store written before format 14
/// (`display_chunk`): stages 3 to 7 move its control facts from head to author keys
/// (`sparse::Write::migrate_control_chunk`).
const LAST_REINDEX_STAGE: u8 = 7;

impl Default for Directory {
    fn default() -> Self {
        Self {
            active: Roots::default(),
            provisional: Roots::default(),
            retired_provisional: Roots::default(),
            legacy_provisional: None,
            legacy_required: BTreeMap::new(),
            provisional_attached: false,
            provisional_hidden: false,
            next_page: 1,
            next_provisional: 1,
            revision: 0,
            phase: Phase::Rebuilding,
            promotion: None,
            graph_ready: true,
            origin: None,
            work: dag_facts::Work::default(),
            render_epoch: 0,
            render_ready: false,
            render_cursor: None,
            history_instance: [0; 16],
            retention_stage: 0,
            retention_cursor: None,
            read_sent_ms: 0,
            restart: None,
            next_package: 1,
            packages_ready: false,
            packages_cursor: None,
            display_ready: true,
            display_cursor: None,
        }
    }
}

impl Directory {
    fn ensure_instance(&mut self) -> Result<()> {
        if self.history_instance == [0; 16] {
            getrandom::fill(&mut self.history_instance).map_err(|_| Error::Rng)?;
            if self.history_instance == [0; 16] {
                return Err(Error::Rng);
            }
        }
        Ok(())
    }
    fn bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut e = Encoder::new();
        e.array(27).uint(14);
        self.active.write(&mut e);
        self.provisional.write(&mut e);
        e.uint(self.next_page)
            .uint(self.next_provisional)
            .uint(self.revision)
            .uint(match self.phase {
                Phase::Idle => 0,
                Phase::Rebuilding => 1,
                Phase::Building => 2,
                Phase::Switched => 3,
            });
        match &self.promotion {
            None => {
                e.array(0);
            }
            Some(p) => {
                e.array(20)
                    .bytes(&p.author)
                    .uint(p.from)
                    .uint(p.through)
                    .bytes(&p.base_hash)
                    .uint(p.received_ms)
                    .uint(p.witness)
                    .bytes(&p.witness_hash)
                    .uint(p.cursor);
                p.work.write(&mut e);
                e.uint(p.first_log)
                    .uint(p.after_log)
                    .uint(p.first_page)
                    .uint(p.after_page)
                    .uint(p.retired)
                    .uint(u64::from(p.bodyless_prefix))
                    // The slot of the former reorder count, read and discarded by format 13.
                    .uint(0);
                match &p.accepted {
                    Some(state) => {
                        e.array(1);
                        restart::write_feed(state, &mut e);
                    }
                    None => {
                        e.array(0);
                    }
                }
                match p.sparse_head {
                    Some(head) => {
                        e.array(1).bytes(&head);
                    }
                    None => {
                        e.array(0);
                    }
                }
                match p.sparse_request {
                    Some(request) => {
                        e.array(1).bytes(&request);
                    }
                    None => {
                        e.array(0);
                    }
                }
                match p.cleanup_hash {
                    Some(cursor) => {
                        e.array(1).bytes(&cursor);
                    }
                    None => {
                        e.array(0);
                    }
                }
            }
        }
        e.uint(u64::from(self.graph_ready));
        match self.origin {
            Some(origin) => {
                e.array(1).uint(origin);
            }
            None => {
                e.array(0);
            }
        }
        self.work.write(&mut e);
        e.uint(self.render_epoch).uint(u64::from(self.render_ready));
        match self.render_cursor {
            Some(cursor) => {
                e.array(1).uint(cursor);
            }
            None => {
                e.array(0);
            }
        }
        e.bytes(&self.history_instance)
            .uint(u64::from(self.retention_stage));
        match self.retention_cursor {
            Some(id) => {
                e.array(1).uint(id);
            }
            None => {
                e.array(0);
            }
        }
        e.uint(self.read_sent_ms);
        match &self.restart {
            Some(state) => {
                e.array(1);
                state.write(&mut e);
            }
            None => {
                e.array(0);
            }
        }
        e.uint(self.next_package)
            .uint(u64::from(self.packages_ready));
        match self.packages_cursor {
            Some(cursor) => {
                e.array(1).uint(cursor);
            }
            None => {
                e.array(0);
            }
        }
        match self.legacy_provisional {
            Some(state) => state.write(&mut e),
            None => {
                e.array(0);
            }
        }
        e.array(self.legacy_required.len());
        for tip in self.legacy_required.values() {
            e.array(3)
                .bytes(&tip.author)
                .uint(tip.through)
                .bytes(&tip.hash);
        }
        self.retired_provisional.write(&mut e);
        e.uint(u64::from(self.display_ready));
        match &self.display_cursor {
            Some((stage, key)) => {
                e.array(2).uint(u64::from(*stage)).bytes(key);
            }
            None => {
                e.array(0);
            }
        }
        Zeroizing::new(e.finish())
    }
    fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > DIRECTORY_BYTES {
            return Err(invalid("entry directory exceeds bounded author state"));
        }
        let mut d = Decoder::new(bytes);
        let arity = d.array()?;
        let version = d.uint()?;
        // This unpublished format includes durable receipts, pending local read marks,
        // canonical operation members and retained conflict witnesses. Older partial roots
        // cannot be treated as empty without silently losing accepted work.
        if !matches!(
            (arity, version),
            (19, 8) | (23, 9) | (23, 10) | (24, 11) | (25, 12) | (26, 13) | (27, 14)
        ) {
            return Err(invalid("entry directory format"));
        }
        let active = Roots::read(&mut d)?;
        let provisional = Roots::read(&mut d)?;
        let next_page = d.uint()?;
        let next_provisional = d.uint()?;
        let revision = d.uint()?;
        let phase = match d.uint()? {
            0 => Phase::Idle,
            1 => Phase::Rebuilding,
            2 => Phase::Building,
            3 => Phase::Switched,
            _ => return Err(invalid("entry directory phase")),
        };
        let promotion_arity = d.array()?;
        let promotion = match promotion_arity {
            0 => None,
            14 | 16 | 17 | 18 | 19 | 20 => Some(Promotion {
                author: d
                    .bytes()?
                    .try_into()
                    .map_err(|_| invalid("promotion author"))?,
                from: d.uint()?,
                through: d.uint()?,
                base_hash: d
                    .bytes()?
                    .try_into()
                    .map_err(|_| invalid("promotion base hash"))?,
                received_ms: d.uint()?,
                witness: d.uint()?,
                witness_hash: d
                    .bytes()?
                    .try_into()
                    .map_err(|_| invalid("promotion witness"))?,
                cursor: d.uint()?,
                work: Roots::read(&mut d)?,
                first_log: d.uint()?,
                after_log: d.uint()?,
                first_page: d.uint()?,
                after_page: d.uint()?,
                retired: d.uint()?,
                bodyless_prefix: if promotion_arity >= 16 {
                    let prefix = flag(&mut d)?;
                    // Format 13 kept a reorder count here; display keys no longer move.
                    d.uint()?;
                    prefix
                } else {
                    true
                },
                accepted: if promotion_arity >= 17 {
                    match d.array()? {
                        0 => None,
                        1 => Some(restart::read_feed(&mut d)?),
                        _ => return Err(invalid("promotion accepted state")),
                    }
                } else {
                    None
                },
                sparse_head: if promotion_arity >= 18 {
                    match d.array()? {
                        0 => None,
                        1 => Some(
                            d.bytes()?
                                .try_into()
                                .map_err(|_| invalid("sparse promotion head"))?,
                        ),
                        _ => return Err(invalid("sparse promotion head arity")),
                    }
                } else {
                    None
                },
                sparse_request: if promotion_arity >= 19 {
                    match d.array()? {
                        0 => None,
                        1 => Some(
                            d.bytes()?
                                .try_into()
                                .map_err(|_| invalid("sparse publication request"))?,
                        ),
                        _ => return Err(invalid("sparse publication request arity")),
                    }
                } else {
                    None
                },
                cleanup_hash: if promotion_arity >= 20 {
                    match d.array()? {
                        0 => None,
                        1 => Some(
                            d.bytes()?
                                .try_into()
                                .map_err(|_| invalid("promotion cleanup cursor"))?,
                        ),
                        _ => return Err(invalid("promotion cleanup cursor arity")),
                    }
                } else {
                    None
                },
            }),
            _ => return Err(invalid("promotion arity")),
        };
        let graph_ready = if version >= 2 { flag(&mut d)? } else { false };
        let origin = if version >= 2 {
            match d.array()? {
                0 => None,
                1 => Some(d.uint()?),
                _ => return Err(invalid("DAG origin arity")),
            }
        } else {
            None
        };
        if (2..14).contains(&version) {
            // The former display order revision: nothing reads it since keys stopped moving.
            d.uint()?;
        }
        let work = if version >= 2 {
            dag_facts::Work::read(&mut d)?
        } else {
            dag_facts::Work::default()
        };
        let render_epoch = if version >= 3 { d.uint()? } else { 0 };
        let render_ready = version >= 3 && flag(&mut d)?;
        let render_cursor = if version >= 3 {
            match d.array()? {
                0 => None,
                1 => Some(d.uint()?),
                _ => return Err(invalid("render rebuild cursor")),
            }
        } else {
            None
        };
        let history_instance = if version >= 4 {
            let id: [u8; 16] = d
                .bytes()?
                .try_into()
                .map_err(|_| invalid("history instance"))?;
            if id == [0; 16] {
                return Err(invalid("empty history instance"));
            }
            id
        } else {
            [0; 16]
        };
        let retention_stage = if version >= 5 {
            u8::try_from(d.uint()?).map_err(|_| invalid("retention stage"))?
        } else {
            0
        };
        let retention_cursor = if version >= 5 {
            match d.array()? {
                0 => None,
                1 => Some(d.uint()?),
                _ => return Err(invalid("retention cursor")),
            }
        } else {
            None
        };
        let read_sent_ms = d.uint()?;
        let restart = if version >= 9 {
            match d.array()? {
                0 => None,
                1 => Some(RestartState::read(&mut d)?),
                _ => return Err(invalid("restart state option")),
            }
        } else {
            None
        };
        let next_package = if version >= 9 { d.uint()? } else { 1 };
        let packages_ready = version >= 9 && flag(&mut d)?;
        let packages_cursor = if version >= 9 {
            match d.array()? {
                0 => None,
                1 => Some(d.uint()?),
                _ => return Err(invalid("package catalog cursor")),
            }
        } else {
            None
        };
        let legacy_provisional = if version >= 11 {
            let arity = d.array()?;
            if arity == 0 {
                None
            } else {
                Some(LegacyProvisionalState::read(&mut d, arity)?)
            }
        } else {
            None
        };
        let mut legacy_required = BTreeMap::new();
        if version >= 12 {
            let count = d.array()?;
            if count > super::AUTHORS_HARD_LIMIT {
                return Err(invalid("legacy required author bound"));
            }
            let mut previous = None;
            for _ in 0..count {
                if d.array()? != 3 {
                    return Err(invalid("legacy required tip arity"));
                }
                let author: Digest32 = d
                    .bytes()?
                    .try_into()
                    .map_err(|_| invalid("legacy required author"))?;
                let through = d.uint()?;
                let hash = d
                    .bytes()?
                    .try_into()
                    .map_err(|_| invalid("legacy required hash"))?;
                if previous.is_some_and(|old| old >= author)
                    || through == 0
                    || through > crate::log::feed::MAX_SEQ
                    || active.sparse.enabled
                {
                    return Err(invalid("legacy required tip binding or order"));
                }
                legacy_required.insert(
                    author,
                    LegacyRequired {
                        author,
                        through,
                        hash,
                    },
                );
                previous = Some(author);
            }
        }
        let retired_provisional = if version >= 13 {
            Roots::read(&mut d)?
        } else {
            Roots::default()
        };
        let (display_ready, display_cursor) = if version >= 14 {
            let ready = flag(&mut d)?;
            let cursor = match d.array()? {
                0 => None,
                2 => {
                    let stage =
                        u8::try_from(d.uint()?).map_err(|_| invalid("display reindex stage"))?;
                    let key: Key = d
                        .bytes()?
                        .try_into()
                        .map_err(|_| invalid("display reindex cursor"))?;
                    Some((stage, key))
                }
                _ => return Err(invalid("display reindex cursor arity")),
            };
            (ready, cursor)
        } else {
            // Written by a Vox whose display keys moved with late parents: reindex once.
            (false, None)
        };
        // Retired roots can contain only the exact two provisional locator indexes. They
        // are disjoint from the current roots and cannot hide any accepted-history tree.
        if retired_provisional
            != (Roots {
                sequence: retired_provisional.sequence,
                hash: retired_provisional.hash,
                ..Roots::default()
            })
            || (retired_provisional.sequence == 0) != (retired_provisional.hash == 0)
            || (retired_provisional.sequence != 0
                && (retired_provisional.sequence == provisional.sequence
                    || retired_provisional.sequence == active.sequence))
            || (retired_provisional.hash != 0
                && (retired_provisional.hash == provisional.hash
                    || retired_provisional.hash == active.hash))
            || (phase == Phase::Rebuilding && retired_provisional != Roots::default())
        {
            return Err(invalid("retired provisional roots differ"));
        }
        d.finish()?;
        if let Some(state) = legacy_provisional {
            if state.owner.instance != history_instance
                || active.sparse.enabled
                || state.base_seq > state.tail_seq
                || state.tail_seq > crate::log::feed::MAX_SEQ
                || (state.base_seq == 0 && state.base_hash != [0; 32])
                || (state.tail_seq == 0 && state.tail_hash != [0; 32])
                || (state.base_seq == state.tail_seq && state.base_hash != state.tail_hash)
                || (state.pending_witness != 0
                    && (state.pending_witness <= state.base_seq
                        || state.pending_witness > state.tail_seq))
            {
                return Err(invalid("legacy provisional state binding"));
            }
        }
        if next_package == 0
            || active.key_tip >= next_package
            || (packages_ready && packages_cursor.is_some())
            || (display_ready && display_cursor.is_some())
            || display_cursor.is_some_and(|(stage, _)| stage > LAST_REINDEX_STAGE)
            || retention_stage > 2
            || (retention_stage == 2 && retention_cursor.is_some())
            || next_page == 0
            || next_provisional == 0
            || [
                active.sequence,
                active.hash,
                active.clock,
                active.order,
                active.children,
                active.referenced,
                active.read_receipts,
                active.read_pairs,
                active.missing_positions,
                active.read_pending,
                active.key_packages,
                active.key_latest,
                active.display_time,
                active.display_order,
                active.claimed,
                provisional.sequence,
                provisional.hash,
                retired_provisional.sequence,
                retired_provisional.hash,
                provisional.read_receipts,
                provisional.read_pairs,
                provisional.missing_positions,
                provisional.read_pending,
                provisional.key_packages,
                provisional.key_latest,
            ]
            .iter()
            .any(|id| *id >= next_page)
            || !active.rendered.valid_for(next_page)
            || !active.retained.valid_for(next_page)
            || !active.sparse.valid_for(next_page)
            || !provisional.sparse.valid_for(next_page)
            || !work.valid_for(next_page, phase)
            || matches!(phase, Phase::Building | Phase::Switched) != promotion.is_some()
        {
            return Err(invalid("entry directory bounds"));
        }
        if let Some(p) = &promotion {
            if p.from == 0
                || p.through < p.from
                || p.cursor < p.from
                || p.cursor > p.through.saturating_add(1)
                || p.witness == 0
                || p.witness >= next_provisional
                || p.first_log == 0
                || p.after_log < p.first_log
                || p.first_page == 0
                || p.after_page < p.first_page
                || p.after_page > next_page
                || p.work.sequence >= next_page
                || p.work.hash >= next_page
                || p.work.clock >= next_page
                || p.work.order >= next_page
                || p.work.children >= next_page
                || p.work.referenced >= next_page
                || p.work.read_receipts >= next_page
                || p.work.read_pairs >= next_page
                || p.work.missing_positions >= next_page
                || p.work.read_pending >= next_page
                || p.work.key_packages >= next_page
                || p.work.key_latest >= next_page
                || p.work.display_time >= next_page
                || p.work.display_order >= next_page
                || p.work.claimed >= next_page
                || p.work.key_tip >= next_package
                || !p.work.rendered.valid_for(next_page)
                || !p.work.retained.valid_for(next_page)
                || !p.work.sparse.valid_for(next_page)
                || p.retired >= next_page
                || (p.sparse_request.is_some() && p.sparse_head.is_none())
                || (p.sparse_head.is_some()
                    && (p.accepted.is_some() || p.from != p.through || !p.work.sparse.enabled))
            {
                return Err(invalid("promotion bounds"));
            }
        }
        Ok(Self {
            active,
            provisional,
            retired_provisional,
            legacy_provisional,
            legacy_required,
            provisional_attached: false,
            provisional_hidden: false,
            next_page,
            next_provisional,
            revision,
            phase,
            promotion,
            graph_ready,
            origin,
            work,
            render_epoch,
            render_ready,
            render_cursor,
            history_instance,
            retention_stage,
            retention_cursor,
            read_sent_ms,
            restart,
            next_package,
            packages_ready,
            packages_cursor,
            display_ready,
            display_cursor,
        })
    }
}

/// The cache retains bounded canonical plaintext pages, wiped on drop; decoded nodes and
/// complete Entries are owned call-local values. Large legal Entries never enter this cache.
#[derive(Default)]
struct PageCache {
    rows: VecDeque<(u64, Zeroizing<Vec<u8>>)>,
    bytes: usize,
}

impl PageCache {
    fn clear(&mut self) {
        // Free both page allocations and deque storage before returning shared credits.
        self.rows = VecDeque::new();
        CACHE_USED.fetch_sub(std::mem::take(&mut self.bytes), Ordering::Relaxed);
    }
    fn get(&mut self, id: u64) -> Option<Zeroizing<Vec<u8>>> {
        let at = self.rows.iter().position(|(key, _)| *key == id)?;
        let row = self.rows.remove(at)?;
        let found = row.1.clone();
        self.rows.push_back(row);
        Some(found)
    }
    fn put(&mut self, id: u64, bytes: Zeroizing<Vec<u8>>) {
        // Fixed slot overhead plus actual Vec capacity, not merely logical byte length.
        let charge = bytes.capacity() + std::mem::size_of::<(u64, Zeroizing<Vec<u8>>)>() * 2;
        if charge > CACHE_BYTES {
            return;
        }
        let mut released = 0;
        while self.bytes + charge > CACHE_BYTES || self.rows.len() >= CACHE_ITEMS {
            let Some((_, old)) = self.rows.pop_front() else {
                break;
            };
            let old_charge = old.capacity() + std::mem::size_of::<(u64, Zeroizing<Vec<u8>>)>() * 2;
            self.bytes -= old_charge;
            released += old_charge;
            drop(old);
        }
        if released != 0 {
            self.rows.shrink_to_fit();
            CACHE_USED.fetch_sub(released, Ordering::Relaxed);
        }
        if CACHE_USED
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                used.checked_add(charge)
                    .filter(|next| *next <= ALL_CACHE_BYTES)
            })
            .is_err()
        {
            return;
        }
        self.bytes += charge;
        self.rows.push_back((id, bytes));
    }
}

impl Drop for PageCache {
    fn drop(&mut self) {
        self.clear();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Value {
    Entry(Locator),
    Number(u64),
    Present,
    Rendered(RenderFact),
    Owed(render_facts::OwedFact),
    Retained(crate::node::retention::Tracked),
    Operation(render_facts::OperationFact),
}
impl Value {
    fn locator(self) -> Result<Locator> {
        match self {
            Self::Entry(at) => Ok(at),
            _ => Err(invalid("entry locator value kind")),
        }
    }
    fn write(self, e: &mut Encoder) {
        match self {
            Self::Entry(at) => at.write(e),
            Self::Number(number) => {
                e.array(2).uint(1).uint(number);
            }
            Self::Present => {
                e.array(1).uint(2);
            }
            Self::Rendered(fact) => fact.write(e),
            Self::Owed(fact) => fact.write(e),
            Self::Retained(fact) => retention_facts::write_fact(fact, e),
            Self::Operation(fact) => fact.write(e),
        }
    }
    fn read(d: &mut Decoder<'_>) -> Result<Self> {
        match d.array()? {
            3 => {
                let author = d
                    .bytes()?
                    .try_into()
                    .map_err(|_| invalid("entry locator author"))?;
                let seq = d.uint()?;
                let log = d.uint()?;
                if seq == 0 || log == 0 {
                    return Err(invalid("zero entry location"));
                }
                Ok(Self::Entry(Locator { author, seq, log }))
            }
            2 if d.uint()? == 1 => Ok(Self::Number(d.uint()?)),
            1 if d.uint()? == 2 => Ok(Self::Present),
            5 if d.uint()? == 3 => Ok(Self::Rendered(RenderFact::read(d)?)),
            4 => match d.uint()? {
                4 => Ok(Self::Owed(render_facts::OwedFact::read(d)?)),
                6 => Ok(Self::Operation(render_facts::OperationFact::read(d)?)),
                _ => Err(invalid("entry page value kind")),
            },
            arity @ 6..=8 if d.uint()? == 5 => {
                Ok(Self::Retained(retention_facts::read_fact(d, arity)?))
            }
            _ => Err(invalid("entry page value kind")),
        }
    }
}

#[derive(Clone, Debug)]
enum Page {
    Leaf(Vec<(Key, Value)>),
    Branch(Vec<(Key, u64)>),
    Ranked(Vec<(Key, u64, render_facts::Summary)>),
    /// A Session counted branch (ADR-056): each child with its members' count and bytes.
    Counted(Vec<(Key, u64, session_tree::Weight)>),
}

impl Page {
    fn max(&self) -> Result<Key> {
        match self {
            Self::Leaf(rows) => rows.last().map(|r| r.0),
            Self::Branch(rows) => rows.last().map(|r| r.0),
            Self::Ranked(rows) => rows.last().map(|r| r.0),
            Self::Counted(rows) => rows.last().map(|r| r.0),
        }
        .ok_or(invalid("empty entry page"))
    }
    fn split(self) -> Result<(Self, Self)> {
        match self {
            Self::Leaf(mut rows) if rows.len() > 1 => {
                let right = rows.split_off(rows.len() / 2);
                Ok((Self::Leaf(rows), Self::Leaf(right)))
            }
            Self::Branch(mut rows) if rows.len() > 1 => {
                let right = rows.split_off(rows.len() / 2);
                Ok((Self::Branch(rows), Self::Branch(right)))
            }
            Self::Ranked(mut rows) if rows.len() > 1 => {
                let right = rows.split_off(rows.len() / 2);
                Ok((Self::Ranked(rows), Self::Ranked(right)))
            }
            Self::Counted(mut rows) if rows.len() > 1 => {
                let right = rows.split_off(rows.len() / 2);
                Ok((Self::Counted(rows), Self::Counted(right)))
            }
            _ => Err(invalid("entry page row exceeds write bound")),
        }
    }
    fn bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut e = Encoder::new();
        e.array(3).uint(1);
        match self {
            Self::Leaf(rows) => {
                e.uint(0).array(rows.len());
                for (key, value) in rows {
                    e.array(2).bytes(key);
                    value.write(&mut e);
                }
            }
            Self::Branch(rows) => {
                e.uint(1).array(rows.len());
                for (key, id) in rows {
                    e.array(2).bytes(key).uint(*id);
                }
            }
            Self::Ranked(rows) => {
                e.uint(2).array(rows.len());
                for (key, id, summary) in rows {
                    e.array(3).bytes(key).uint(*id);
                    summary.write(&mut e);
                }
            }
            Self::Counted(rows) => {
                e.uint(3).array(rows.len());
                for (key, id, weight) in rows {
                    e.array(4)
                        .bytes(key)
                        .uint(*id)
                        .uint(weight.count)
                        .uint(weight.bytes);
                }
            }
        }
        Zeroizing::new(e.finish())
    }
    fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > PAGE_BYTES {
            return Err(invalid("entry page exceeds bound"));
        }
        let mut d = Decoder::new(bytes);
        if d.array()? != 3 || d.uint()? != 1 {
            return Err(invalid("entry page format"));
        }
        let kind = d.uint()?;
        let count = d.array()?;
        if count == 0 || count > PAGE_ITEMS {
            return Err(invalid("entry page count"));
        }
        let mut previous = None;
        let mut leaves = Vec::new();
        let mut branches = Vec::new();
        let mut ranked = Vec::new();
        let mut counted = Vec::new();
        for _ in 0..count {
            if d.array()?
                != match kind {
                    2 => 3,
                    3 => 4,
                    _ => 2,
                }
            {
                return Err(invalid("entry page row arity"));
            }
            let encoded_key = d.bytes()?;
            if !matches!(encoded_key.len(), 40 | 64) {
                return Err(invalid("entry page key"));
            }
            let mut key = [0; 64];
            key[..encoded_key.len()].copy_from_slice(encoded_key);
            if previous.is_some_and(|p| p >= key) {
                return Err(invalid("entry page key order"));
            }
            previous = Some(key);
            match kind {
                0 => leaves.push((key, Value::read(&mut d)?)),
                1 => {
                    let id = d.uint()?;
                    if id == 0 {
                        return Err(invalid("entry child id"));
                    }
                    branches.push((key, id));
                }
                2 => {
                    let id = d.uint()?;
                    if id == 0 {
                        return Err(invalid("render child id"));
                    }
                    ranked.push((key, id, render_facts::Summary::read(&mut d)?));
                }
                3 => {
                    let id = d.uint()?;
                    let weight = session_tree::Weight {
                        count: d.uint()?,
                        bytes: d.uint()?,
                    };
                    if id == 0 || weight.count == 0 {
                        return Err(invalid("counted child"));
                    }
                    counted.push((key, id, weight));
                }
                _ => return Err(invalid("entry page kind")),
            }
        }
        d.finish()?;
        Ok(match kind {
            0 => Self::Leaf(leaves),
            1 => Self::Branch(branches),
            2 => Self::Ranked(ranked),
            _ => Self::Counted(counted),
        })
    }
}

enum Source<'a> {
    Snapshot(&'a Snapshot),
    Cached(&'a Snapshot, &'a RefCell<PageCache>),
    Batch(&'a Batch<'a>),
    OtherSnapshot(&'a Snapshot, SegmentKind),
    OtherBatch(&'a Batch<'a>, SegmentKind),
}

impl Source<'_> {
    fn open(
        &self,
        sek: &Sek,
        channel: &Digest32,
        kind: SegmentKind,
        id: u64,
    ) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let limit = if kind == SegmentKind::EntryIndex {
            if id == DIRECTORY {
                DIRECTORY_BYTES
            } else {
                PAGE_BYTES
            }
        } else {
            crate::log::history::MAX_ENTRY_WIRE
        };
        self.open_bounded(sek, channel, kind, id, limit)
    }
    fn open_bounded(
        &self,
        sek: &Sek,
        channel: &Digest32,
        kind: SegmentKind,
        id: u64,
        limit: usize,
    ) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let sealed = match self {
            Self::Snapshot(snapshot)
            | Self::Cached(snapshot, _)
            | Self::OtherSnapshot(snapshot, _) => {
                snapshot.get_segment_bounded(channel, kind, id, limit)?
            }
            Self::Batch(batch) | Self::OtherBatch(batch, _) => {
                batch.get_segment_bounded(channel, kind, id, limit)?
            }
        };
        sealed
            .map(|value| open_segment(sek, kind, id, &value))
            .transpose()
    }
    fn page(&self, sek: &Sek, channel: &Digest32, id: u64) -> Result<Page> {
        if let Self::Cached(_, cache) = self {
            if let Some(bytes) = cache.borrow_mut().get(id) {
                return Page::parse(&bytes);
            }
        }
        let kind = match self {
            Self::OtherSnapshot(_, kind) | Self::OtherBatch(_, kind) => *kind,
            _ => SegmentKind::EntryIndex,
        };
        let bytes = self
            .open_bounded(sek, channel, kind, id, PAGE_BYTES)?
            .ok_or(invalid("entry index page missing"))?;
        let page = Page::parse(&bytes)?;
        if let Self::Cached(_, cache) = self {
            cache.borrow_mut().put(id, bytes);
        }
        Ok(page)
    }
    fn find_value(
        &self,
        sek: &Sek,
        channel: &Digest32,
        mut root: u64,
        key: &Key,
    ) -> Result<Option<Value>> {
        if root == 0 {
            return Ok(None);
        }
        for _ in 0..MAX_DEPTH {
            match self.page(sek, channel, root)? {
                Page::Leaf(rows) => {
                    return Ok(rows
                        .binary_search_by_key(key, |r| r.0)
                        .ok()
                        .map(|at| rows[at].1));
                }
                Page::Branch(rows) => match rows.iter().find(|r| r.0 >= *key) {
                    Some((_, next)) => root = *next,
                    None => return Ok(None),
                },
                Page::Ranked(rows) => match rows.iter().find(|r| r.0 >= *key) {
                    Some((_, next, _)) => root = *next,
                    None => return Ok(None),
                },
                Page::Counted(rows) => match rows.iter().find(|r| r.0 >= *key) {
                    Some((_, next, _)) => root = *next,
                    None => return Ok(None),
                },
            }
        }
        Err(invalid("entry index cycle or depth"))
    }
    fn find(&self, sek: &Sek, channel: &Digest32, root: u64, key: &Key) -> Result<Option<Locator>> {
        self.find_value(sek, channel, root, key)?
            .map(Value::locator)
            .transpose()
    }
    fn first(
        &self,
        sek: &Sek,
        channel: &Digest32,
        root: u64,
        key: &Key,
        depth: usize,
    ) -> Result<Option<(Key, Value)>> {
        if root == 0 {
            return Ok(None);
        }
        if depth >= MAX_DEPTH {
            return Err(invalid("entry index cycle or depth"));
        }
        match self.page(sek, channel, root)? {
            Page::Leaf(rows) => Ok(rows.into_iter().find(|r| r.0 >= *key)),
            Page::Ranked(rows) => {
                for (max, child, _) in rows {
                    if max >= *key {
                        if let Some(row) = self.first(sek, channel, child, key, depth + 1)? {
                            return Ok(Some(row));
                        }
                    }
                }
                Ok(None)
            }
            Page::Counted(rows) => {
                for (max, child, _) in rows {
                    if max >= *key {
                        if let Some(row) = self.first(sek, channel, child, key, depth + 1)? {
                            return Ok(Some(row));
                        }
                    }
                }
                Ok(None)
            }
            Page::Branch(rows) => {
                for (max, child) in rows {
                    if max >= *key {
                        if let Some(row) = self.first(sek, channel, child, key, depth + 1)? {
                            return Ok(Some(row));
                        }
                    }
                }
                Ok(None)
            }
        }
    }
}

/// The channel owns only this small directory/cache; Store and SEK are borrowed per call.
#[derive(Default)]
pub(crate) struct EntryIndex {
    cache: RefCell<PageCache>,
    #[cfg(feature = "authority-candidate")]
    original_waits: RefCell<sparse::OriginalWaits>,
    cache_revision: Cell<u64>,
    /// In-memory signal for maintenance scans whose safety depends on retained bodies.
    commit_generation: Cell<u64>,
    legacy_attached: Cell<Option<LegacyProvisionalOwner>>,
    provisional_hidden: Cell<bool>,
}

impl std::fmt::Debug for EntryIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EntryIndex")
            .field("cached_bytes", &self.cache.borrow().bytes)
            .finish()
    }
}

// Held on the stack for one read; boxing the owned snapshot would add an allocation to every read.
#[allow(clippy::large_enum_variant)]
enum ReadSnapshot {
    Query(Snapshot),
    Pending(std::sync::Arc<Snapshot>),
}
impl std::ops::Deref for ReadSnapshot {
    type Target = Snapshot;
    fn deref(&self) -> &Snapshot {
        match self {
            Self::Query(snapshot) => snapshot,
            Self::Pending(snapshot) => snapshot,
        }
    }
}

pub(crate) struct Read<'a> {
    snapshot: ReadSnapshot,
    cache: &'a RefCell<PageCache>,
    #[cfg(feature = "authority-candidate")]
    original_waits: &'a RefCell<sparse::OriginalWaits>,
    sek: &'a Sek,
    channel: &'a Digest32,
    directory: Directory,
}

impl EntryIndex {
    /// Independent bounded read cache with the same accepted/provisional visibility policy.
    pub(crate) fn fork_reader(&self) -> Self {
        Self {
            legacy_attached: Cell::new(self.legacy_attached.get()),
            provisional_hidden: Cell::new(self.provisional_hidden.get()),
            ..Self::default()
        }
    }
    pub(crate) fn copy_reader_visibility(&self, from: &Self) {
        self.legacy_attached.set(from.legacy_attached.get());
        self.provisional_hidden.set(from.provisional_hidden.get());
    }
    pub(crate) fn read<'a>(
        &'a self,
        store: &Store,
        sek: &'a Sek,
        channel: &'a Digest32,
    ) -> Result<Read<'a>> {
        self.read_from(ReadSnapshot::Query(store.snapshot()?), sek, channel)
    }
    pub(crate) fn read_snapshot<'a>(
        &'a self,
        snapshot: std::sync::Arc<Snapshot>,
        sek: &'a Sek,
        channel: &'a Digest32,
    ) -> Result<Read<'a>> {
        self.read_from(ReadSnapshot::Pending(snapshot), sek, channel)
    }
    fn read_from<'a>(
        &'a self,
        snapshot: ReadSnapshot,
        sek: &'a Sek,
        channel: &'a Digest32,
    ) -> Result<Read<'a>> {
        let source = Source::Snapshot(&snapshot);
        let bytes = source
            .open(sek, channel, SegmentKind::EntryIndex, DIRECTORY)?
            .ok_or(invalid("entry index directory missing"))?;
        let mut directory = Directory::parse(&bytes)?;
        directory.provisional_attached = directory
            .legacy_provisional
            .is_some_and(|s| Some(s.owner) == self.legacy_attached.get());
        directory.provisional_hidden = self.provisional_hidden.get();
        if directory.phase == Phase::Rebuilding {
            return Err(invalid("entry index publication incomplete"));
        }
        if self.cache_revision.replace(directory.revision) != directory.revision {
            self.cache.borrow_mut().clear();
        }
        Ok(Read {
            snapshot,
            cache: &self.cache,
            #[cfg(feature = "authority-candidate")]
            original_waits: &self.original_waits,
            sek,
            channel,
            directory,
        })
    }
}

impl Read<'_> {
    pub(crate) fn restart_state(&self) -> Option<&RestartState> {
        self.directory.restart.as_ref()
    }
    pub(crate) fn transaction(&self) -> Transaction<'_, '_> {
        Transaction::Snapshot(&self.snapshot)
    }
    /// The own-feed scan sees visible provisional entries before active ones. Only overlays
    /// of this author within the captured feed can invalidate a cached public-body bound.
    pub(crate) fn public_generation_bound(
        &self,
        author: &Digest32,
        through: u64,
    ) -> Result<Option<Option<(u64, u64)>>> {
        if through == 0 {
            return Ok(None);
        }
        if !self.directory.provisional_hidden
            && (self.directory.legacy_provisional.is_none() || self.directory.provisional_attached)
        {
            if let Some((_, value)) = self.source().first(
                self.sek,
                self.channel,
                self.directory.provisional.sequence,
                &position(author, 1),
                0,
            )? {
                let at = value.locator()?;
                if at.author == *author && at.seq <= through {
                    return Ok(None);
                }
            }
        }
        // This descriptor and the exact active/provisional roots are from the same snapshot,
        // begun no earlier than the caller's captured own-feed head.
        let fact = super::session_projection::private_index::control(
            &self.snapshot,
            self.sek,
            self.channel,
            author,
        )?;
        Ok((fact.public_observed_through >= through).then_some(fact.public_generation))
    }

    /// Baseline only authenticated published bodies, never the provisional overlay.
    pub(crate) fn public_generation_entry(
        &self,
        author: &Digest32,
        seq: u64,
    ) -> Result<Option<Entry>> {
        self.source()
            .find(
                self.sek,
                self.channel,
                self.directory.active.sequence,
                &position(author, seq),
            )?
            .map(|at| {
                indexed_entry(
                    &self.source(),
                    self.sek,
                    self.channel,
                    self.directory.active,
                    SegmentKind::LogDb,
                    at,
                )
            })
            .transpose()
    }
    fn source(&self) -> Source<'_> {
        Source::Cached(&self.snapshot, self.cache)
    }
    pub(crate) fn payload_present(&self, hash: &Digest32) -> Result<bool> {
        let Some(at) = self.source().find(
            self.sek,
            self.channel,
            self.directory.active.hash,
            &hashed(hash),
        )?
        else {
            return Ok(false);
        };
        let wire = self
            .source()
            .open(self.sek, self.channel, SegmentKind::LogDb, at.log)?
            .ok_or(invalid("indexed body source absent"))?;
        let (header, held) = self.source().stored_header(
            self.sek,
            self.channel,
            at.log,
            &wire,
            Some(self.directory.active),
        )?;
        if header.entry_hash() != *hash
            || header.skeleton.channel_id != *self.channel
            || header.skeleton.author_id != at.author
            || header.skeleton.seq != at.seq
        {
            return Err(invalid("indexed body source identity differs"));
        }
        Ok(held)
    }
    pub(crate) fn log_id(&self, hash: &Digest32) -> Result<Option<u64>> {
        Ok(self
            .source()
            .find(
                self.sek,
                self.channel,
                self.directory.active.hash,
                &hashed(hash),
            )?
            .map(|at| at.log))
    }
}

fn indexed_entry(
    source: &Source<'_>,
    sek: &Sek,
    channel: &Digest32,
    roots: Roots,
    kind: SegmentKind,
    at: Locator,
) -> Result<Entry> {
    let wire = source
        .open(sek, channel, kind, at.log)?
        .ok_or(invalid("indexed log entry missing"))?;
    let entry = if kind == SegmentKind::LogDb {
        source.stored_entry(sek, channel, at.log, &wire, Some(roots))?
    } else {
        Entry::from_wire(&wire)?
    };
    if entry.skeleton.author_id != at.author
        || entry.skeleton.seq != at.seq
        || entry.skeleton.channel_id != *channel
    {
        return Err(invalid("indexed log entry identity differs"));
    }
    Ok(entry)
}

fn find_position(
    source: &Source<'_>,
    sek: &Sek,
    channel: &Digest32,
    directory: &Directory,
    author: &Digest32,
    seq: u64,
) -> Result<Option<Entry>> {
    let key = position(author, seq);
    for (root, kind) in [
        (directory.provisional.sequence, SegmentKind::ProvisionalLog),
        (directory.active.sequence, SegmentKind::LogDb),
    ] {
        if kind == SegmentKind::ProvisionalLog
            && (directory.provisional_hidden
                || (directory.legacy_provisional.is_some() && !directory.provisional_attached))
        {
            continue;
        }
        if let Some(at) = source.find(sek, channel, root, &key)? {
            if at.author != *author || at.seq != seq {
                return Err(invalid("sequence locator differs"));
            }
            return indexed_entry(source, sek, channel, directory.active, kind, at).map(Some);
        }
    }
    Ok(None)
}

fn find_hash(
    source: &Source<'_>,
    sek: &Sek,
    channel: &Digest32,
    directory: &Directory,
    hash: &Digest32,
) -> Result<Option<(Digest32, u64)>> {
    for (root, kind) in [
        (directory.provisional.hash, SegmentKind::ProvisionalLog),
        (directory.active.hash, SegmentKind::LogDb),
    ] {
        if kind == SegmentKind::ProvisionalLog
            && (directory.provisional_hidden
                || (directory.legacy_provisional.is_some() && !directory.provisional_attached))
        {
            continue;
        }
        if let Some(at) = source.find(sek, channel, root, &hashed(hash))? {
            if indexed_entry(source, sek, channel, directory.active, kind, at)?.entry_hash()
                != *hash
            {
                return Err(invalid("hash locator differs"));
            }
            return Ok(Some((at.author, at.seq)));
        }
    }
    Ok(None)
}

impl EntryRead for Read<'_> {
    fn get_sparse_published(&self, hash: &Digest32) -> Result<Option<Entry>> {
        self.source()
            .published_sparse_entry(self.sek, self.channel, self.directory.active, hash)
    }
    fn clock(&self, hash: &Digest32) -> Result<Option<u64>> {
        if !self.directory.graph_ready {
            return Err(invalid("DAG facts not yet rebuilt"));
        }
        self.source().number(
            self.sek,
            self.channel,
            self.directory.active.clock,
            &hashed(hash),
        )
    }
    fn order_next(&self, after: Option<(u64, Digest32)>) -> Result<Option<(u64, Digest32)>> {
        self.source()
            .order_next(self.sek, self.channel, self.directory.active.order, after)
    }
    fn order_previous(&self, before: Option<(u64, Digest32)>) -> Result<Option<(u64, Digest32)>> {
        self.source()
            .order_previous(self.sek, self.channel, self.directory.active.order, before)
    }
    fn referenced(&self, author: &Digest32, other: &Digest32) -> Result<u64> {
        let mut key = [0; 64];
        key[..32].copy_from_slice(author);
        key[32..].copy_from_slice(other);
        Ok(self
            .source()
            .number(
                self.sek,
                self.channel,
                self.directory.active.referenced,
                &key,
            )?
            .unwrap_or(0))
    }

    fn get(&self, author: &Digest32, seq: u64) -> Result<Option<Entry>> {
        find_position(
            &self.source(),
            self.sek,
            self.channel,
            &self.directory,
            author,
            seq,
        )
    }
    fn locate(&self, hash: &Digest32) -> Result<Option<(Digest32, u64)>> {
        find_hash(
            &self.source(),
            self.sek,
            self.channel,
            &self.directory,
            hash,
        )
    }
}

/// Startup validates the exact persisted bytes through the ordinary acceptance predicate.
/// Replay never writes, or accepts bytes that differ from its pinned snapshot.
impl EntryWrite for Read<'_> {
    fn put(&mut self, entry: &Entry) -> Result<()> {
        let saved = self
            .get(&entry.skeleton.author_id, entry.skeleton.seq)?
            .ok_or(invalid("replayed entry missing"))?;
        if saved.to_wire() != entry.to_wire() {
            return Err(invalid("replayed entry differs"));
        }
        Ok(())
    }
    fn remove(&mut self, _author: &Digest32, _seq: u64) -> Result<()> {
        Err(invalid("a stored unsigned entry has no signed successor"))
    }
}

/// A write context sees only its own Batch, including earlier tree splits. Dropping the Batch
/// discards its directory as well: no root or cache is changed before commit.
pub(crate) struct Write<'a, 's> {
    kind: SegmentKind,
    batch: &'a mut Batch<'s>,
    sek: &'a Sek,
    channel: &'a Digest32,
    directory: Directory,
    destination: Option<u64>,
    /// The directory as it was opened, to tell a write that changed nothing (`unchanged`).
    opened: Option<Zeroizing<Vec<u8>>>,
}

impl EntryIndex {
    pub(crate) fn write<'a, 's>(
        &self,
        batch: &'a mut Batch<'s>,
        sek: &'a Sek,
        channel: &'a Digest32,
    ) -> Result<Write<'a, 's>> {
        let opened = Source::Batch(batch).open(sek, channel, SegmentKind::EntryIndex, DIRECTORY)?;
        let mut directory = match &opened {
            Some(bytes) => Directory::parse(bytes)?,
            None => Directory::default(),
        };
        directory.ensure_instance()?;
        directory.provisional_attached = directory
            .legacy_provisional
            .is_some_and(|s| Some(s.owner) == self.legacy_attached.get());
        directory.provisional_hidden = self.provisional_hidden.get();
        Ok(Write {
            kind: SegmentKind::EntryIndex,
            batch,
            sek,
            channel,
            directory,
            destination: None,
            opened,
        })
    }
    pub(crate) fn commit_generation(&self) -> u64 {
        self.commit_generation.get()
    }
    pub(crate) fn committed(&self) {
        self.commit_generation
            .set(self.commit_generation.get().wrapping_add(1));
        self.cache.borrow_mut().clear();
    }
}

impl<'s> Write<'_, 's> {
    fn allocate(&mut self) -> Result<u64> {
        let id = self.directory.next_page;
        self.directory.next_page = id
            .checked_add(1)
            .ok_or(invalid("entry page allocator exhausted"))?;
        if let Some(p) = &mut self.directory.promotion {
            p.after_page = self.directory.next_page;
        }
        Ok(id)
    }
    fn put_encoded_page(&mut self, page: &Page, bytes: &[u8]) -> Result<(Key, u64)> {
        let id = self.allocate()?;
        let sealed = seal_segment(self.sek, self.kind, id, bytes)?;
        self.batch
            .put_segment(self.channel, self.kind, id, &sealed)?;
        Ok((page.max()?, id))
    }
    fn put_split_pages(&mut self, page: Page, parts: &mut Vec<(Key, u64)>) -> Result<()> {
        let bytes = page.bytes();
        if page_fits_write(&page, bytes.len()) {
            parts.push(self.put_encoded_page(&page, &bytes)?);
            return Ok(());
        }
        drop(bytes);
        let (left, right) = page.split()?;
        self.put_split_pages(left, parts)?;
        self.put_split_pages(right, parts)
    }
    fn retire(&mut self, id: u64) -> Result<()> {
        if self.directory.phase == Phase::Building {
            let previous = self
                .directory
                .promotion
                .as_ref()
                .ok_or(invalid("promotion missing"))?
                .retired;
            let mut e = Encoder::new();
            e.array(4).uint(1).uint(2).uint(previous).uint(id);
            let ledger = self.allocate()?;
            let sealed = seal_segment(self.sek, self.kind, ledger, &e.finish())?;
            self.batch
                .put_segment(self.channel, self.kind, ledger, &sealed)?;
            self.directory
                .promotion
                .as_mut()
                .ok_or(invalid("promotion missing"))?
                .retired = ledger;
        } else {
            self.batch.delete_segment(self.channel, self.kind, id)?;
        }
        Ok(())
    }
    fn replace(
        &mut self,
        root: u64,
        key: Key,
        value: Option<Value>,
        depth: usize,
    ) -> Result<Vec<(Key, u64)>> {
        if depth >= MAX_DEPTH {
            return Err(invalid("entry index cycle or depth"));
        }
        let old = if root == 0 {
            Page::Leaf(Vec::new())
        } else {
            Source::OtherBatch(self.batch, self.kind).page(self.sek, self.channel, root)?
        };
        let mut parts = Vec::with_capacity(2);
        match old {
            Page::Leaf(mut rows) => {
                match (rows.binary_search_by_key(&key, |r| r.0), value) {
                    (Ok(at), Some(value)) => rows[at].1 = value,
                    (Ok(at), None) => {
                        rows.remove(at);
                    }
                    (Err(at), Some(value)) => rows.insert(at, (key, value)),
                    (Err(_), None) => {
                        return Ok(if root == 0 {
                            Vec::new()
                        } else {
                            vec![(rows.last().ok_or(invalid("empty entry leaf"))?.0, root)]
                        });
                    }
                }
                if !rows.is_empty() {
                    self.put_split_pages(Page::Leaf(rows), &mut parts)?;
                }
            }
            Page::Ranked(_) | Page::Counted(_) => return Err(invalid("ranked page in entry tree")),
            Page::Branch(mut rows) => {
                let at = rows
                    .iter()
                    .position(|r| r.0 >= key)
                    .unwrap_or(rows.len() - 1);
                let children = self.replace(rows[at].1, key, value, depth + 1)?;
                rows.splice(at..=at, children);
                if !rows.is_empty() {
                    self.put_split_pages(Page::Branch(rows), &mut parts)?;
                }
            }
        }
        if root != 0 {
            self.retire(root)?;
        }
        Ok(parts)
    }
    /// Frees every page under `root` without rewriting any: a retired tree is read once,
    /// page by page, and each page is deleted. Deleting its keys one at a time instead
    /// re-sealed a root-to-leaf path per key.
    fn drop_tree(&mut self, root: u64, depth: usize) -> Result<()> {
        if root == 0 {
            return Ok(());
        }
        if depth >= MAX_DEPTH {
            return Err(invalid("entry index cycle or depth"));
        }
        match Source::OtherBatch(self.batch, self.kind).page(self.sek, self.channel, root)? {
            Page::Leaf(_) => {}
            Page::Ranked(_) => return Err(invalid("ranked page in entry tree")),
            Page::Branch(rows) => {
                for (_, child) in rows {
                    self.drop_tree(child, depth + 1)?;
                }
            }
            Page::Counted(rows) => {
                for (_, child, _) in rows {
                    self.drop_tree(child, depth + 1)?;
                }
            }
        }
        self.retire(root)
    }
    fn change_value(&mut self, root: u64, key: Key, value: Option<Value>) -> Result<u64> {
        let mut parts = self.replace(root, key, value, 0)?;
        while parts.len() > 1 {
            let mut next = Vec::new();
            self.put_split_pages(Page::Branch(parts), &mut next)?;
            parts = next;
        }
        Ok(parts.first().map_or(0, |(_, id)| *id))
    }
    fn change(&mut self, root: u64, key: Key, value: Option<Locator>) -> Result<u64> {
        self.change_value(root, key, value.map(Value::Entry))
    }
    fn index(&mut self, mut roots: Roots, entry: &Entry, log: u64) -> Result<Roots> {
        let at = Locator {
            author: entry.skeleton.author_id,
            seq: entry.skeleton.seq,
            log,
        };
        let key = position(&at.author, at.seq);
        if let Some(existing) =
            Source::Batch(self.batch).find(self.sek, self.channel, roots.sequence, &key)?
        {
            if existing != at {
                return Err(invalid("entry position already indexed differently"));
            }
        }
        roots.sequence = self.change(roots.sequence, key, Some(at))?;
        roots.hash = self.change(roots.hash, hashed(&entry.entry_hash()), Some(at))?;
        Ok(roots)
    }
    pub(crate) fn finish_rebuild(&mut self) -> Result<()> {
        if self.directory.phase != Phase::Rebuilding {
            return Err(invalid("not rebuilding entry index"));
        }
        if !self.directory.work.is_empty() {
            return Err(invalid("DAG rebuild incomplete"));
        }
        self.directory.graph_ready =
            self.directory.active.sequence == 0 || self.directory.active.clock != 0;
        self.directory.phase = Phase::Idle;
        self.batch.touch_history_all(self.channel);
        Ok(())
    }
    /// Strict old-wire inspection in the same Batch as the later exact refill.
    pub(crate) fn refill_available(&self, entry: &Entry, log: u64) -> Result<bool> {
        let old_wire = Source::Batch(self.batch)
            .open(self.sek, self.channel, SegmentKind::LogDb, log)?
            .ok_or(invalid("indexed refill source absent"))?;
        let (old, held) = Source::Batch(self.batch).stored_header(
            self.sek,
            self.channel,
            log,
            &old_wire,
            Some(self.directory.active),
        )?;
        if old.header_wire() != entry.header_wire() {
            return Err(invalid("refill header differs"));
        }
        Ok(!held && entry.payload.is_some())
    }
    pub(crate) fn put_committed(&mut self, entry: &Entry, log: u64) -> Result<()> {
        if self.directory.phase != Phase::Idle {
            return Err(invalid("entry index publication in progress"));
        }
        let prior = Source::Batch(self.batch)
            .find(
                self.sek,
                self.channel,
                self.directory.active.hash,
                &hashed(&entry.entry_hash()),
            )?
            .ok_or(invalid("new entry requires prepared DAG publication"))?;
        if prior.log != log
            || prior.author != entry.skeleton.author_id
            || prior.seq != entry.skeleton.seq
        {
            return Err(invalid("entry rewrite location differs"));
        }
        let acquiring_package = if entry
            .payload
            .as_deref()
            .is_some_and(crate::node::keypackage::KeyPackage::is_key_package)
        {
            let previous = self
                .batch
                .get_segment_bounded(
                    self.channel,
                    SegmentKind::LogDb,
                    log,
                    crate::node::keypackage::MAX_KEY_PACKAGE
                        + crate::log::history::MAX_HEADER_BYTES
                        + 9,
                )?
                .ok_or(invalid("key-package previous entry missing"))?;
            let wire = open_segment(self.sek, SegmentKind::LogDb, log, &previous)?;
            let old = Source::Batch(self.batch).stored_entry(
                self.sek,
                self.channel,
                log,
                &wire,
                Some(self.directory.active),
            )?;
            if old.entry_hash() != entry.entry_hash() {
                return Err(invalid("key-package previous entry differs"));
            }
            old.payload.is_none()
        } else {
            false
        };
        let sealed = seal_segment(self.sek, SegmentKind::LogDb, log, &entry.to_wire())?;
        self.batch
            .put_segment(self.channel, SegmentKind::LogDb, log, &sealed)?;
        self.directory.active = self.index(self.directory.active, entry, log)?;
        // A retained package catalog entry must disappear in the same transaction as
        // its body. Refill assigns a new monotonic cursor when the body is acquired again.
        let pruning_package = entry.payload.is_none()
            && entry
                .skeleton
                .v2
                .as_ref()
                .is_some_and(|v| v.kind == crate::log::history::SignedEntryKind::KeyPackage);
        if acquiring_package || pruning_package {
            self.directory.active = self.forget_package_index(self.directory.active, log)?;
        }
        // A package's body stored or withdrawn here is what the held record advertises of its
        // position (`HeldAuthor::position`): it reads the position again at the next publication.
        if entry
            .skeleton
            .v2
            .as_ref()
            .is_some_and(|v| v.kind == crate::log::history::SignedEntryKind::KeyPackage)
        {
            self.batch.touch_history(
                self.channel,
                entry.skeleton.author_id,
                Some(entry.skeleton.seq),
            );
        }
        if entry.skeleton.v2.is_none()
            || Source::Batch(self.batch).sparse_effect_finished(
                self.sek,
                self.channel,
                self.directory.active.sparse,
                &entry.entry_hash(),
            )?
        {
            self.directory.active = self.index_package(self.directory.active, entry, log)?;
        }
        super::session_projection::private_index::observe_public_generation(
            self.batch,
            self.sek,
            self.channel,
            entry,
            true,
        )?;
        self.note_checkpoint_refill(entry)?;
        // A refill settles recovery atomically with its durable wire. Rewriting a body as
        // a skeleton for local retention deliberately does not create recovery work.
        if entry.payload.is_some() {
            self.set_missing(&entry.skeleton.author_id, entry.skeleton.seq, false)?;
            self.set_owed(entry.entry_hash(), None)?;
        }
        Ok(())
    }
    pub(crate) fn stage(&mut self, entry: &Entry) -> Result<u64> {
        if self.directory.provisional_hidden {
            return Err(invalid("legacy provisional cleanup pending"));
        }
        if self.directory.phase != Phase::Idle {
            return Err(invalid("entry index publication in progress"));
        }
        if let Some(state) = self.directory.legacy_provisional {
            if !self.directory.provisional_attached
                || state.owner.author != entry.skeleton.author_id
                || entry.skeleton.channel_id != *self.channel
                || entry.skeleton.v2.is_some()
                || entry.skeleton.seq <= state.base_seq
                || (state.pending_witness != 0 && entry.skeleton.seq != state.pending_witness)
                || entry.skeleton.seq > state.tail_seq.saturating_add(1)
                || (entry.skeleton.seq == state.tail_seq + 1
                    && entry.skeleton.prev_hash != state.tail_hash)
                || (!entry.is_signed() && entry.payload.is_some())
            {
                return Err(invalid("legacy provisional stage ownership or linkage"));
            }
        }
        let existing = Source::Batch(self.batch).find(
            self.sek,
            self.channel,
            self.directory.provisional.sequence,
            &position(&entry.skeleton.author_id, entry.skeleton.seq),
        )?;
        let id = match existing {
            Some(at) => {
                if indexed_entry(
                    &Source::Batch(self.batch),
                    self.sek,
                    self.channel,
                    self.directory.active,
                    SegmentKind::ProvisionalLog,
                    at,
                )?
                .entry_hash()
                    != entry.entry_hash()
                {
                    return Err(invalid("provisional replacement differs"));
                }
                at.log
            }
            None => {
                let id = self.directory.next_provisional;
                self.directory.next_provisional = id
                    .checked_add(1)
                    .ok_or(invalid("provisional allocator exhausted"))?;
                id
            }
        };
        let sealed = seal_segment(self.sek, SegmentKind::ProvisionalLog, id, &entry.to_wire())?;
        self.batch
            .put_segment(self.channel, SegmentKind::ProvisionalLog, id, &sealed)?;
        self.directory.provisional = self.index(self.directory.provisional, entry, id)?;
        if let Some(state) = &mut self.directory.legacy_provisional {
            if entry.skeleton.seq == 1 {
                state.first_claimed_ms = entry.skeleton.claimed_ms;
            }
            if entry.skeleton.seq >= state.tail_seq {
                state.tail_seq = entry.skeleton.seq;
                state.tail_hash = entry.entry_hash();
                state.ended = crate::log::feed::ends_feed(entry);
            }
            if entry.is_signed() {
                state.pending_witness = state.pending_witness.max(entry.skeleton.seq);
            }
        }
        Ok(id)
    }
    pub(crate) fn seal(&mut self) -> Result<()> {
        self.directory.revision = self
            .directory
            .revision
            .checked_add(1)
            .ok_or(invalid("entry index revision exhausted"))?;
        let bytes = self.directory.bytes();
        if bytes.len() > DIRECTORY_BYTES {
            return Err(invalid("entry directory exceeds bounded author state"));
        }
        let sealed = seal_segment(self.sek, SegmentKind::EntryIndex, DIRECTORY, &bytes)?;
        self.batch
            .put_segment(self.channel, SegmentKind::EntryIndex, DIRECTORY, &sealed)
    }

    /// How many segments this write's batch has queued so far: the mark `unchanged` compares.
    pub(crate) fn segments_written(&self) -> u64 {
        self.batch.segments_written()
    }

    /// Whether this write changed nothing: its directory is still the one it opened and its
    /// batch queued no segment since `segments` (`Batch::segments_written`), so sealing and
    /// committing it would only move the revision and empty every reader's cache
    /// (JoinDesign S2).
    pub(crate) fn unchanged(&self, segments: u64) -> bool {
        self.batch.segments_written() == segments
            && self
                .opened
                .as_ref()
                .is_some_and(|opened| **opened == *self.directory.bytes())
    }
}

/// One verified feed interval to publish with its entry effects and DAG facts.
pub(crate) struct Publication<'a> {
    pub witness: &'a Entry,
    pub from: u64,
    pub first_log: u64,
    pub received_ms: u64,
    pub bodyless_prefix: bool,
    pub origin: u64,
    /// Locally verified contexts needed by ordering before the atomic active-root switch.
    pub local_contexts: Option<(
        &'a crate::log::history::ControlContext,
        &'a crate::log::history::ControlContext,
    )>,
}

/// One evidence-validated v2 source entry. Control effects still pass the existing
/// governance fold; this publication never turns a sparse tip into a contiguous feed.
pub(crate) struct SparsePublication<'a> {
    pub request: [u8; 16],
    pub entry: &'a Entry,
    pub validated: &'a super::governance::ValidatedSparseEntry,
    pub first_log: u64,
    pub received_ms: u64,
    pub origin: u64,
}

const PROMOTION_ENTRIES: usize = 64;
const PROMOTION_BYTES: usize = 1024 * 1024;

impl Write<'_, '_> {
    pub(crate) fn initialize_restart(&mut self, epoch: u64) -> Result<()> {
        if self.directory.active.sequence != 0
            || self.directory.phase != Phase::Idle
            || self.directory.restart.is_some()
        {
            return Err(invalid("nonempty restart initialization"));
        }
        self.directory.restart = Some(RestartState::empty(*self.channel, epoch));
        self.directory.packages_ready = true;
        // A room created or joined by this build has no older serving rows to reclaim; its
        // ProofRange rows are receipt-owned witnesses, so the old-row sweep never runs on it.
        if new_room_unmarked_mutant() {
            return Ok(());
        }
        let marker = seal_segment(
            self.sek,
            SegmentKind::KeyMaterial,
            SEG_PROOF_CACHE_CLEANED,
            &[1],
        )?;
        self.batch.put_segment(
            self.channel,
            SegmentKind::KeyMaterial,
            SEG_PROOF_CACHE_CLEANED,
            &marker,
        )?;
        Ok(())
    }
}

/// `VOX_MUTANT_NEW_ROOM_UNMARKED`: a room created or joined by this build starts without the
/// old-row sweep's completion mark, as before this repair. Says so once when first read.
#[cfg(feature = "test-knobs")]
fn new_room_unmarked_mutant() -> bool {
    static ON: std::sync::LazyLock<bool> = std::sync::LazyLock::new(|| {
        let on = std::env::var_os("VOX_MUTANT_NEW_ROOM_UNMARKED").is_some();
        if on {
            eprintln!(
                "vox: VOX_MUTANT_NEW_ROOM_UNMARKED engaged: a new room starts without the \
                 old-row sweep's mark"
            );
        }
        on
    });
    *ON
}

#[cfg(not(feature = "test-knobs"))]
const fn new_room_unmarked_mutant() -> bool {
    false
}

impl Write<'_, '_> {
    pub(crate) fn note_presence(
        &mut self,
        author: Digest32,
        state: super::governance::Presence,
    ) -> Result<()> {
        let restart = self
            .directory
            .restart
            .as_ref()
            .ok_or(invalid("presence without restart state"))?;
        let contiguous = restart
            .feeds
            .get(&author)
            .is_some_and(|f| state.last.0 <= f.seq);
        let sparse = if restart.sparse {
            let source = Source::Batch(self.batch);
            match source.sparse_position_header(
                self.sek,
                self.channel,
                self.directory.active.sparse,
                &author,
                state.last.0,
            )? {
                Some(header) => source.sparse_effect_finished(
                    self.sek,
                    self.channel,
                    self.directory.active.sparse,
                    &header.entry_hash(),
                )?,
                None => false,
            }
        } else {
            false
        };
        if !contiguous && !sparse {
            return Err(invalid("presence beyond a semantically published position"));
        }
        self.directory
            .restart
            .as_mut()
            .ok_or(invalid("presence restart state vanished"))?
            .presence
            .insert(author, state);
        Ok(())
    }
    pub(crate) fn note_swept(&mut self, dag: &crate::log::dag::Dag) -> Result<()> {
        let restart = self
            .directory
            .restart
            .as_mut()
            .ok_or(invalid("sweep without restart state"))?;
        for (author, seq) in dag.swept_positions() {
            if let Some(feed) = restart.feeds.get_mut(author) {
                if *seq > feed.checkpoint.map_or(0, |cp| cp.0) {
                    return Err(invalid("sweep beyond published checkpoint"));
                }
                feed.swept_to = *seq;
            }
        }
        Ok(())
    }
    /// Persist only cursor facts examined by one owned checkpoint-proof page.
    pub(crate) fn note_swept_delta(&mut self, swept: &[(Digest32, u64)]) -> Result<()> {
        let restart = self
            .directory
            .restart
            .as_mut()
            .ok_or(invalid("sweep without restart state"))?;
        for (author, seq) in swept {
            if let Some(feed) = restart.feeds.get_mut(author) {
                if *seq > feed.checkpoint.map_or(0, |cp| cp.0) || *seq < feed.swept_to {
                    return Err(invalid("sweep outside published checkpoint range"));
                }
                feed.swept_to = *seq;
            }
        }
        Ok(())
    }
    pub(crate) fn clear_retained_step_marker(&mut self) -> Result<()> {
        self.directory
            .restart
            .as_mut()
            .ok_or(invalid("legacy completion without restart state"))?
            .retained_step_body = None;
        Ok(())
    }
    pub(crate) fn note_projection(&mut self, bytes: Vec<u8>) -> Result<()> {
        if bytes.len() > PROJECTION_BYTES {
            return Err(invalid("projection state bound"));
        }
        self.directory
            .restart
            .as_mut()
            .ok_or(invalid("projection without restart state"))?
            .projection = Some(bytes);
        Ok(())
    }
    /// The caller already checked the complete feed linkage and the successor's signature.
    /// The signed witness stays in the provisional store until publication and cleanup finish.
    pub(crate) fn begin_promotion(&mut self, publication: Publication<'_>) -> Result<()> {
        let Publication {
            witness,
            from,
            first_log,
            received_ms,
            bodyless_prefix,
            origin,
            local_contexts,
        } = publication;
        self.set_origin(origin)?;
        if self.directory.phase != Phase::Idle
            || !witness.is_signed()
            || from == 0
            || from > witness.skeleton.seq
            || first_log == 0
        {
            return Err(invalid("invalid entry promotion start"));
        }
        let author = witness.skeleton.author_id;
        let source = Source::Batch(self.batch);
        let at = source
            .find(
                self.sek,
                self.channel,
                self.directory.provisional.sequence,
                &position(&author, witness.skeleton.seq),
            )?
            .ok_or(invalid("promotion witness missing"))?;
        let wire = source
            .open(self.sek, self.channel, SegmentKind::ProvisionalLog, at.log)?
            .ok_or(invalid("promotion witness wire missing"))?;
        let saved = Entry::from_wire(&wire)?;
        if saved.to_wire() != witness.to_wire() {
            return Err(invalid("promotion witness differs"));
        }
        let base_hash = if from == 1 {
            [0; 32]
        } else {
            let at = source
                .find(
                    self.sek,
                    self.channel,
                    self.directory.active.sequence,
                    &position(&author, from - 1),
                )?
                .ok_or(invalid("promotion base missing"))?;
            let wire = source
                .open(self.sek, self.channel, SegmentKind::LogDb, at.log)?
                .ok_or(invalid("promotion base wire missing"))?;
            source
                .stored_entry(
                    self.sek,
                    self.channel,
                    at.log,
                    &wire,
                    Some(self.directory.active),
                )?
                .entry_hash()
        };
        let count = witness
            .skeleton
            .seq
            .checked_sub(from)
            .and_then(|v| v.checked_add(1))
            .ok_or(invalid("promotion sequence overflow"))?;
        first_log
            .checked_add(count)
            .ok_or(invalid("promotion log allocator exhausted"))?;
        let restart = self
            .directory
            .restart
            .as_ref()
            .ok_or(invalid("accepted restart state was not prepared"))?;
        if restart.room != *self.channel || restart.epoch != witness.skeleton.epoch {
            return Err(invalid("restart room binding"));
        }
        let accepted = restart.feeds.get(&author).cloned().unwrap_or_default();
        if accepted.seq.checked_add(1) != Some(from) || accepted.hash != base_hash {
            return Err(invalid("restart prefix differs from promotion"));
        }
        self.directory.promotion = Some(Promotion {
            author,
            from,
            through: witness.skeleton.seq,
            base_hash,
            received_ms,
            witness: at.log,
            witness_hash: witness.entry_hash(),
            cursor: from,
            work: self.directory.active,
            first_log,
            after_log: first_log,
            first_page: self.directory.next_page,
            after_page: self.directory.next_page,
            retired: 0,
            bodyless_prefix,
            accepted: Some(accepted),
            sparse_head: None,
            sparse_request: None,
            cleanup_hash: None,
        });
        self.directory.phase = Phase::Building;
        if let Some((pre, post)) = local_contexts {
            self.seed_local_promotion_contexts(witness, pre, post)?;
        }
        Ok(())
    }

    /// Copy at most one bounded chunk, never an entire authenticated suffix. A single legal
    /// large witness is allowed as one entry; the index-page bound is not a message-size cap.
    /// The caller seals this updated descriptor and commits the same Batch after each step.
    pub(crate) fn promotion_chunk(&mut self) -> Result<bool> {
        if self.directory.phase != Phase::Building {
            return Err(invalid("no building promotion"));
        }
        let mut p = self
            .directory
            .promotion
            .clone()
            .ok_or(invalid("promotion missing"))?;
        let mut bytes = 0usize;
        for _ in 0..PROMOTION_ENTRIES {
            if p.cursor > p.through {
                break;
            }
            let source = Source::Batch(self.batch);
            let at = source
                .find(
                    self.sek,
                    self.channel,
                    self.directory.provisional.sequence,
                    &position(&p.author, p.cursor),
                )?
                .ok_or(invalid("promotion suffix missing"))?;
            let wire = source
                .open(self.sek, self.channel, SegmentKind::ProvisionalLog, at.log)?
                .ok_or(invalid("promotion suffix wire missing"))?;
            if bytes != 0 && bytes.saturating_add(wire.len()) > PROMOTION_BYTES {
                break;
            }
            let entry = Entry::from_wire(&wire)?;
            if entry.skeleton.author_id != p.author
                || entry.skeleton.seq != p.cursor
                || entry.skeleton.channel_id != *self.channel
                || (p.cursor < p.through
                    && p.bodyless_prefix
                    && (entry.is_signed() || entry.payload.is_some()))
                || (!p.bodyless_prefix && !entry.is_signed())
                || (p.cursor == p.through
                    && (!entry.is_signed() || entry.entry_hash() != p.witness_hash))
            {
                return Err(invalid("promotion entry differs from authenticated suffix"));
            }
            let previous = if p.cursor == p.from {
                p.base_hash
            } else {
                let at = source
                    .find(
                        self.sek,
                        self.channel,
                        p.work.sequence,
                        &position(&p.author, p.cursor - 1),
                    )?
                    .ok_or(invalid("promotion predecessor missing"))?;
                indexed_entry(
                    &source,
                    self.sek,
                    self.channel,
                    p.work,
                    SegmentKind::LogDb,
                    at,
                )?
                .entry_hash()
            };
            if (entry.skeleton.prev_hash != previous && !crate::log::feed::chain_unchecked())
                || (p.cursor == p.through && at.log != p.witness)
            {
                return Err(invalid("promotion predecessor or witness differs"));
            }
            if p.sparse_head.is_none() {
                restart::advance(
                    p.accepted
                        .as_mut()
                        .ok_or(invalid("promotion restart state missing"))?,
                    &entry,
                )?;
            }
            let log = p
                .first_log
                .checked_add(p.cursor - p.from)
                .ok_or(invalid("promotion log overflow"))?;
            if self
                .batch
                .get_segment(self.channel, SegmentKind::LogDb, log)?
                .is_some()
            {
                return Err(invalid("promotion would overwrite an active log entry"));
            }
            // Single entries (including local posts) stay provisional until the root switch
            // and governance receipt commit together. An earlier LogDb write makes a current
            // room look stale and can cut a live service during a post (#1795). A multi-entry
            // promotion still needs its predecessors in LogDb for the bounded suffix walk.
            if p.from != p.through {
                let sealed = seal_segment(self.sek, SegmentKind::LogDb, log, &wire)?;
                self.batch
                    .put_segment(self.channel, SegmentKind::LogDb, log, &sealed)?;
            }
            // Bodyless skeletons have no decrypt/ratchet effect. Their first-seen facts still
            // land with their wire and locator; the witness effects are queued at publication.
            if p.cursor < p.through && p.bodyless_prefix {
                let arrival = super::retention_clock::arrive(
                    self.batch,
                    self.sek,
                    self.channel,
                    p.received_ms,
                )?;
                let seen = seal_segment(
                    self.sek,
                    SegmentKind::Index,
                    log,
                    &super::first_seen_bytes(arrival.first_seen_ms, false, arrival.sequence),
                )?;
                self.batch
                    .put_segment(self.channel, SegmentKind::Index, log, &seen)?;
            }
            p.work = self.index(p.work, &entry, log)?;
            if p.sparse_head.is_some() {
                self.index_sparse_source(&mut p.work, &entry)?;
            }
            if p.sparse_head.is_none() {
                p.work = self.index_package(p.work, &entry, log)?;
            }
            if entry.payload.is_none() {
                // The membership stays unpublished with this authenticated suffix until the
                // witness's effects and root switch commit together.
                p.work = self.missing_in_roots(p.work, &entry, true)?;
            }
            // The suffix is authenticated, but these roots are not published yet. A maximum
            // can safely overestimate abandoned work; coverage cannot advance until switch.
            super::session_projection::private_index::observe_public_generation(
                self.batch,
                self.sek,
                self.channel,
                &entry,
                false,
            )?;
            self.enqueue_fact(entry.entry_hash())?;
            p.after_log = log
                .checked_add(1)
                .ok_or(invalid("promotion log overflow"))?;
            p.cursor = p
                .cursor
                .checked_add(1)
                .ok_or(invalid("promotion sequence overflow"))?;
            bytes = bytes.saturating_add(wire.len());
        }
        // Tree writes also appended retirement nodes and advanced the page allocator.
        let allocated = self
            .directory
            .promotion
            .as_ref()
            .ok_or(invalid("promotion missing"))?;
        p.after_page = allocated.after_page;
        p.retired = allocated.retired;
        let complete = p.cursor > p.through;
        self.directory.promotion = Some(p);
        Ok(complete)
    }

    /// Queue the root switch in the same Batch as the witness's ratchet/cache/governance
    /// effects. The caller must not publish the new head or stored credit before commit.
    pub(crate) fn publish_promotion(&mut self) -> Result<(u64, u64)> {
        if self.directory.phase != Phase::Building {
            return Err(invalid("no building promotion"));
        }
        let p = self
            .directory
            .promotion
            .as_ref()
            .ok_or(invalid("promotion missing"))?;
        if p.cursor <= p.through || !self.directory.work.is_empty() {
            return Err(invalid("promotion suffix or DAG facts incomplete"));
        }
        if p.from == p.through {
            // A single witness's log record lands with the root switch (`promotion_chunk`).
            if self
                .batch
                .get_segment(self.channel, SegmentKind::LogDb, p.first_log)?
                .is_some()
            {
                return Err(invalid("promotion would overwrite an active log entry"));
            }
            let wire = Source::Batch(self.batch)
                .open(
                    self.sek,
                    self.channel,
                    SegmentKind::ProvisionalLog,
                    p.witness,
                )?
                .ok_or(invalid("promotion witness wire missing"))?;
            if Entry::from_wire(&wire)?.entry_hash() != p.witness_hash {
                return Err(invalid("promotion entry differs from authenticated suffix"));
            }
            let sealed = seal_segment(self.sek, SegmentKind::LogDb, p.first_log, &wire)?;
            self.batch
                .put_segment(self.channel, SegmentKind::LogDb, p.first_log, &sealed)?;
        }
        if p.sparse_head.is_none() {
            let accepted = p
                .accepted
                .clone()
                .ok_or(invalid("promotion accepted state missing"))?;
            if accepted.seq != p.through || accepted.hash != p.witness_hash {
                return Err(invalid("promotion accepted witness differs"));
            }
            let restart = self
                .directory
                .restart
                .as_mut()
                .ok_or(invalid("restart state missing at publication"))?;
            if let Some(state) = &mut self.directory.legacy_provisional {
                if state.owner.author != p.author {
                    return Err(invalid("legacy publication owner differs"));
                }
                state.base_seq = accepted.seq;
                state.base_hash = accepted.hash;
                state.first_claimed_ms = accepted.first_claimed_ms;
                if state.tail_seq <= state.base_seq {
                    state.tail_seq = state.base_seq;
                    state.tail_hash = state.base_hash;
                    state.ended = accepted.ended;
                }
                if state.pending_witness <= state.base_seq {
                    state.pending_witness = 0;
                }
            }
            if let Some(required) = self.directory.legacy_required.get(&p.author).copied() {
                if accepted.ended && accepted.seq < required.through {
                    tracing::warn!(author = ?p.author, accepted_end = accepted.seq,
                        refused_tip = required.through,
                        "discarding legacy history requirement beyond accepted end of feed");
                    self.directory.legacy_required.remove(&p.author);
                } else if accepted.seq >= required.through
                    && Source::Batch(self.batch)
                        .find(self.sek, self.channel, p.work.hash, &hashed(&required.hash))?
                        .is_some_and(|at| {
                            at.author == required.author && at.seq == required.through
                        })
                {
                    self.directory.legacy_required.remove(&p.author);
                }
            }
            restart.feeds.insert(p.author, accepted);
            if restart.feeds.len() > super::AUTHORS_HARD_LIMIT {
                return Err(invalid("restart author bound"));
            }
        }
        let result = (p.through - p.from + 1, p.after_log);
        let (from, author, through) = (p.from, p.author, p.through);
        super::session_projection::private_index::publish_public_generation(
            self.batch,
            self.sek,
            self.channel,
            &author,
            from,
            through,
        )?;
        self.directory.active = p.work;
        self.directory.phase = Phase::Switched;
        for seq in from..=through {
            self.batch.touch_history(self.channel, author, Some(seq));
        }
        self.directory
            .promotion
            .as_mut()
            .ok_or(invalid("promotion missing"))?
            .cursor = from;
        Ok(result)
    }

    /// Cleanup is itself restartable. Building rolls back only unpublished allocations before
    /// LogDb replay; Switched never deletes newly active LogDb, only retired page versions.
    pub(crate) fn cleanup_chunk(&mut self) -> Result<bool> {
        let Some(mut p) = self.directory.promotion.clone() else {
            return Ok(true);
        };
        let mut budget = ProvisionalCleanupBudget::new(&self.directory)?;
        match self.directory.phase {
            Phase::Building => {
                for _ in 0..CLEANUP_ROWS {
                    if p.after_log > p.first_log {
                        if !budget.reserve_deletes(2) {
                            break;
                        }
                        p.after_log -= 1;
                        self.batch
                            .delete_segment(self.channel, SegmentKind::LogDb, p.after_log)?;
                        self.batch
                            .delete_segment(self.channel, SegmentKind::Index, p.after_log)?;
                    } else if p.after_page > p.first_page {
                        if !budget.reserve_deletes(1) {
                            break;
                        }
                        p.after_page -= 1;
                        self.batch.delete_segment(
                            self.channel,
                            SegmentKind::EntryIndex,
                            p.after_page,
                        )?;
                    } else {
                        self.directory.phase = Phase::Idle;
                        self.directory.promotion = None;
                        self.directory.work = dag_facts::Work::default();
                        return Ok(true);
                    }
                }
            }
            Phase::Switched => {
                let mut scanned = 0;
                for _ in 0..CLEANUP_ROWS {
                    if p.retired == 0 {
                        if scanned >= PROVISIONAL_CLEANUP_ENTRIES {
                            break;
                        }
                        let roots = self.directory.provisional;
                        let Some((key, value)) = Source::Batch(self.batch).first(
                            self.sek,
                            self.channel,
                            roots.hash,
                            &p.cleanup_hash.unwrap_or([0; 64]),
                            0,
                        )?
                        else {
                            self.directory.phase = Phase::Idle;
                            self.directory.promotion = None;
                            return Ok(true);
                        };
                        scanned += 1;
                        let at = value.locator()?;
                        if key[32..] != [0; 32]
                            || at.log == 0
                            || at.log >= self.directory.next_provisional
                        {
                            return Err(invalid("promotion cleanup hash locator"));
                        }
                        let exceptional = if at.author == p.author
                            && (p.from..=p.through).contains(&at.seq)
                        {
                            let sequence_key = position(&at.author, at.seq);
                            let pages = self.provisional_delete_pages(roots.hash, &key, at)?
                                + self.provisional_delete_pages(
                                    roots.sequence,
                                    &sequence_key,
                                    at,
                                )?;
                            let Some(exceptional) = budget.reserve_pair(pages) else {
                                if budget.rows == 1 {
                                    return Err(Error::SizeLimitExceeded(
                                        "promotion cleanup storage quantum",
                                    ));
                                }
                                break;
                            };
                            self.directory.provisional.hash = self.change(roots.hash, key, None)?;
                            self.directory.provisional.sequence =
                                self.change(roots.sequence, sequence_key, None)?;
                            self.batch.delete_segment(
                                self.channel,
                                SegmentKind::ProvisionalLog,
                                at.log,
                            )?;
                            p.cursor = p.cursor.saturating_add(1).min(p.through.saturating_add(1));
                            exceptional
                        } else {
                            false
                        };
                        // Every hash key has a zero suffix, so this strictly greater key
                        // exists even for an all-ones hash. Skipped unrelated rows stay intact.
                        let mut next = key;
                        next[63] = 1;
                        p.cleanup_hash = Some(next);
                        if exceptional {
                            break;
                        }
                        continue;
                    }
                    if !budget.reserve_deletes(2) {
                        break;
                    }
                    let ledger = p.retired;
                    let bytes = Source::Batch(self.batch)
                        .open(self.sek, self.channel, SegmentKind::EntryIndex, ledger)?
                        .ok_or(invalid("entry retirement ledger missing"))?;
                    if bytes.len() > PAGE_BYTES {
                        return Err(invalid("entry retirement ledger exceeds bound"));
                    }
                    let mut d = Decoder::new(&bytes);
                    if d.array()? != 4 || d.uint()? != 1 || d.uint()? != 2 {
                        return Err(invalid("entry retirement ledger format"));
                    }
                    let previous = d.uint()?;
                    let retired = d.uint()?;
                    d.finish()?;
                    if retired == 0 || retired >= ledger || previous >= ledger {
                        return Err(invalid("entry retirement ledger order"));
                    }
                    self.batch
                        .delete_segment(self.channel, SegmentKind::EntryIndex, retired)?;
                    self.batch
                        .delete_segment(self.channel, SegmentKind::EntryIndex, ledger)?;
                    p.retired = previous;
                }
            }
            _ => return Err(invalid("unexpected promotion cleanup phase")),
        }
        self.directory.promotion = Some(p);
        Ok(false)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use = "unfinished cleanup must be scheduled as bounded maintenance, never looped at startup"]
pub(crate) enum Preparation {
    Ready,
    /// Current reads/staging are usable; one detached retired root still needs maintenance.
    ReadyWithCleanup,
    /// Current unpublished roots are still awaiting one bounded cleanup/quarantine step.
    CleanupPending,
}

impl EntryIndex {
    /// Check for an explicitly retained v1 recovery before any reopen cleanup can touch it.
    /// An absent or rebuilding directory alone is not evidence of obsolete history.
    pub(crate) fn legacy_history_present(
        &self,
        store: &Store,
        sek: &Sek,
        channel: &Digest32,
    ) -> Result<bool> {
        let snapshot = store.snapshot()?;
        let directory = Source::Snapshot(&snapshot)
            .open(sek, channel, SegmentKind::EntryIndex, DIRECTORY)?
            .map(|bytes| Directory::parse(&bytes))
            .transpose()?;
        let Some(directory) = directory else {
            return Ok(false);
        };
        if directory.legacy_provisional.is_some() || !directory.legacy_required.is_empty() {
            return Ok(true);
        }
        if let Some(promotion) = directory
            .promotion
            .filter(|_| directory.phase == Phase::Building)
        {
            let bytes = Source::Snapshot(&snapshot)
                .open(sek, channel, SegmentKind::ProvisionalLog, promotion.witness)?
                .ok_or(invalid("promotion witness missing"))?;
            let witness = Entry::from_wire(&bytes)?;
            if witness.entry_hash() != promotion.witness_hash
                || witness.skeleton.channel_id != *channel
                || !witness.is_signed()
            {
                return Err(invalid("promotion witness binding differs"));
            }
            return Ok(witness.skeleton.v2.is_none());
        }
        Ok(false)
    }

    /// Reclaim, once per room, the ProofRange rows of builds that kept every fetched or
    /// rebuilt proof. The mark then stops every later scan; rooms created or joined by this
    /// build carry the mark from their first transaction, so receipt-owned pieces survive.
    /// Runs only once the opening room's publication roots are idle, including the deferred
    /// startup path.
    ///
    /// Each slice is a derived (unflushed) commit: a deleted cache row is reclaimed space, not a
    /// fact anyone relies on, so a slice lost to a crash is only scanned and deleted again.
    /// Commits reach the disk in order, so the last transaction, which writes the mark and is
    /// flushed, carries every slice before it: the mark is never on disk without them.
    fn cleanup_old_history_proof_ranges(
        &self,
        store: &Store,
        sek: &Sek,
        channel: &Digest32,
        upgrading: &mut dyn FnMut(&str),
    ) -> Result<()> {
        if let Some(segment) = store.snapshot()?.get_segment_bounded(
            channel,
            SegmentKind::KeyMaterial,
            SEG_PROOF_CACHE_CLEANED,
            1,
        )? {
            let marker = open_segment(
                sek,
                SegmentKind::KeyMaterial,
                SEG_PROOF_CACHE_CLEANED,
                &segment,
            )?;
            if marker.as_slice() != [1] {
                return Err(invalid("proof cache cleanup completion marker"));
            }
            return Ok(());
        }
        let mut after = None;
        let mut said = None;
        loop {
            // Keys are ordered by object hash, so the first byte of the last one visited is
            // where the scan is in the key space: scan position, not a share of the work.
            let through = after.map_or(0, |key: Key| u32::from(key[0]) * 100 / 256);
            if said != Some(through) {
                said = Some(through);
                say_upgrade(
                    channel,
                    upgrading,
                    &format!("step 1 of 9, removing the old proof cache, scan {through}% through"),
                );
            }
            let mut batch = store.batch()?;
            let mut writer = self.write(&mut batch, sek, channel)?;
            if writer.directory.phase != Phase::Idle || !writer.directory.active.sparse.enabled {
                return Ok(());
            }
            let (done, next, changed) = writer.cleanup_history_proof_ranges(after)?;
            if done {
                let marker =
                    seal_segment(sek, SegmentKind::KeyMaterial, SEG_PROOF_CACHE_CLEANED, &[1])?;
                writer.batch.put_segment(
                    channel,
                    SegmentKind::KeyMaterial,
                    SEG_PROOF_CACHE_CLEANED,
                    &marker,
                )?;
            } else {
                writer.batch.derived();
            }
            if changed || done {
                if changed {
                    writer.seal()?;
                }
                batch.commit()?;
                self.committed();
                #[cfg(feature = "test-knobs")]
                if let Some(path) = std::env::var_os("VOX_TEST_HOLD_PROOF_CACHE_CLEANUP") {
                    let path = std::path::PathBuf::from(path);
                    std::fs::write(
                        path.with_extension("committed"),
                        b"room cache batch committed",
                    )
                    .map_err(|error| Error::Storage {
                        op: "proof cleanup marker",
                        detail: error.to_string(),
                    })?;
                    while path.exists() {
                        std::thread::sleep(std::time::Duration::from_millis(20));
                    }
                }
            }
            if done {
                return Ok(());
            }
            after = next;
        }
    }

    /// `upgrading` is told, in words, each step of the one-time upgrade of a store written
    /// before this version (`say_upgrade`); a store that needs none tells it nothing.
    pub(crate) fn prepare_owned(
        &self,
        store: &Store,
        sek: &Sek,
        channel: &Digest32,
        epoch: u64,
        mut paused_owner: impl FnMut(LegacyProvisionalOwner) -> Result<bool>,
        upgrading: &mut dyn FnMut(&str),
    ) -> Result<Preparation> {
        // Current create/join seal these roots and the empty restart state in the same
        // transaction as the manifest and sender. Publication only switches sealed roots;
        // it cannot leave a supported room needing archive replay. Refuse an old/missing
        // bootstrap before any orphan cleanup, preserving all its durable data.
        // Never hold a transaction while the verifier opens node-owned demand.
        let (candidate, display_ready) = {
            let snapshot = store.snapshot()?;
            let directory = Source::Snapshot(&snapshot)
                .open(sek, channel, SegmentKind::EntryIndex, DIRECTORY)?
                .map(|bytes| Directory::parse(&bytes))
                .transpose()?
                .ok_or(Error::Profile(super::UNSUPPORTED_ROOM_FORMAT))?;
            let restart = directory
                .restart
                .as_ref()
                .filter(|_| directory.phase != Phase::Rebuilding)
                .ok_or(Error::Profile(super::UNSUPPORTED_ROOM_FORMAT))?;
            if restart.room != *channel || restart.epoch != epoch {
                return Err(invalid("restart room or epoch differs"));
            }
            if restart.sparse != directory.active.sparse.enabled {
                return Err(invalid(
                    "restart history format differs from published roots",
                ));
            }
            if !directory.graph_ready
                || !directory.render_ready
                || directory.retention_stage != 2
                || !directory.packages_ready
            {
                return Err(invalid("published restart indexes incomplete"));
            }
            (
                directory.legacy_provisional.map(|state| state.owner),
                directory.display_ready,
            )
        };
        self.legacy_attached.set(None);
        self.provisional_hidden.set(true);
        let verified_owner = match candidate {
            Some(owner) => match paused_owner(owner) {
                Ok(true) => Some(owner),
                Ok(false) => None,
                Err(
                    Error::MalformedAtRest(_)
                    | Error::AtRestUnlockFailed
                    | Error::SizeLimitExceeded(_),
                ) => None,
                Err(error) => return Err(error),
            },
            None => None,
        };
        let preserved = {
            let read = self.read(store, sek, channel)?;
            read.directory.legacy_provisional.is_some_and(|state| {
                let owned_phase = read.directory.phase == Phase::Idle
                    || (matches!(read.directory.phase, Phase::Building | Phase::Switched)
                        && read.directory.promotion.as_ref().is_some_and(|p| {
                            p.sparse_head.is_none() && p.author == state.owner.author
                        }));
                Some(state.owner) == verified_owner && owned_phase
            })
        };
        if preserved {
            self.provisional_hidden.set(false); // owned roots remain detached by owner check
        } else {
            // This is the only orphan cleanup quantum performed by open, including when a
            // publication needs many later rollback/retirement transactions. A store still to
            // be reindexed for display finishes that rollback here: the reindex rewrites the
            // active roots and so runs only on an idle index, before any display reader.
            while self.cleanup_orphan_provisional(store, sek, channel, upgrading)?
                == Preparation::CleanupPending
            {
                if display_ready {
                    return Ok(Preparation::CleanupPending);
                }
            }
        }
        // No request remains active across reopen. Recover only the capped verifier-work
        // index, in small transactions, after the existing publication crash cleanup.
        // Retained entries/receipts and authority/key-body obligations are untouched; saved
        // explicit history demand has its own sealed body/cursor and requires Resume.
        let mut after = None;
        loop {
            let mut batch = store.batch()?;
            batch.derived();
            let mut writer = self.write(&mut batch, sek, channel)?;
            if !writer.directory.active.sparse.enabled {
                break;
            }
            let (done, next, changed) = writer.cleanup_abandoned_history_verifiers(after)?;
            if changed {
                writer.seal()?;
                batch.commit()?;
                self.committed();
            }
            if done {
                break;
            }
            after = next;
        }
        if preserved {
            self.cleanup_old_history_proof_ranges(store, sek, channel, upgrading)?;
        }
        self.provisional_hidden.set(false);
        if !display_ready {
            self.reindex_display(store, sek, channel, upgrading)?;
        }
        let read = self.read(store, sek, channel)?;
        Ok(if read.directory.retired_provisional == Roots::default() {
            Preparation::Ready
        } else {
            Preparation::ReadyWithCleanup
        })
    }

    /// One orphan cleanup quantum. A preserved paused owner is never eligible for this path.
    pub(crate) fn cleanup_orphan_provisional(
        &self,
        store: &Store,
        sek: &Sek,
        channel: &Digest32,
        upgrading: &mut dyn FnMut(&str),
    ) -> Result<Preparation> {
        let hidden = self.provisional_hidden.get();
        let mut batch = store.batch()?;
        batch.derived();
        let mut writer = self.write(&mut batch, sek, channel)?;
        let (current_ready, changed) = if hidden {
            match writer.directory.phase {
                Phase::Building | Phase::Switched => {
                    let cleaned = writer.cleanup_chunk()?;
                    let empty = writer.directory.provisional == Roots::default();
                    if cleaned && empty {
                        writer.directory.legacy_provisional = None;
                    }
                    // Never add an unbounded second phase to this publication quantum.
                    (cleaned && empty, true)
                }
                Phase::Idle => writer.quarantine_provisional()?,
                Phase::Rebuilding => return Err(invalid("orphan cleanup during index rebuild")),
            }
        } else if writer.directory.phase == Phase::Idle {
            // A live or paused current owner is unrelated to these retired locators.
            let (_, changed) = writer.reclaim_retired_provisional()?;
            (true, changed)
        } else {
            // Page allocation/retirement belongs to the current publication until Idle.
            (true, false)
        };
        let retired = writer.directory.retired_provisional != Roots::default();
        if changed {
            writer.seal()?;
            drop(writer);
            batch.commit()?;
            self.committed();
        } else {
            drop(writer);
            drop(batch);
        }
        if current_ready {
            self.provisional_hidden.set(false);
            self.cleanup_old_history_proof_ranges(store, sek, channel, upgrading)?;
            Ok(if retired {
                Preparation::ReadyWithCleanup
            } else {
                Preparation::Ready
            })
        } else {
            Ok(Preparation::CleanupPending)
        }
    }
}

// Cleanup counts actual segment puts/deletes, not just logical entries. A deletion
// can split a legacy page as it is rewritten under the encoded write bound. Reserve
// for the split pages, their old pages and possible new roots, as well as the final
// Directory write. Store engine/WAL pages are not segment rows.
const PROVISIONAL_CLEANUP_ENTRIES: usize = 4;
const CLEANUP_ROWS: usize = 64;
const CLEANUP_BYTES: usize = 1024 * 1024;
const CLEANUP_SEAL_OVERHEAD: usize = 64; // AES-GCM nonce/tag plus sealed CBOR framing
const CLEANUP_KEY_BYTES: usize = 64; // (room, kind, id), conservatively encoded
const CLEANUP_DIRECTORY_GROWTH: usize = 128; // root/allocator/revision integer growth

// Each provisional path has at most MAX_DEPTH old pages. A locator row is at
// most 120 encoded bytes and a branch row at most 76; after one child splits,
// an old branch has at most 131 rows. Halving twice leaves at most 32 locator
// rows or 33 branch rows per new page, both below PAGE_WRITE_BYTES. Thus each
// old page produces at most four puts and one delete, and each index needs at
// most one new root. Include the directory and spool operations as well.
const CLEANUP_SINGLE_ROWS: usize = 2 * MAX_DEPTH * 5 + 4;
const CLEANUP_SINGLE_BYTES: usize = CLEANUP_BYTES
    + 2 * MAX_DEPTH
        * (4 * (PAGE_WRITE_BYTES + CLEANUP_SEAL_OVERHEAD + CLEANUP_KEY_BYTES) + CLEANUP_KEY_BYTES)
    + 2 * (PAGE_WRITE_BYTES + CLEANUP_SEAL_OVERHEAD + CLEANUP_KEY_BYTES)
    + CLEANUP_KEY_BYTES;

struct ProvisionalCleanupBudget {
    rows: usize,
    bytes: usize,
}

impl ProvisionalCleanupBudget {
    fn new(directory: &Directory) -> Result<Self> {
        let bytes = directory.bytes().len()
            + CLEANUP_DIRECTORY_GROWTH
            + CLEANUP_SEAL_OVERHEAD
            + CLEANUP_KEY_BYTES;
        if bytes > CLEANUP_BYTES {
            return Err(Error::SizeLimitExceeded(
                "provisional cleanup directory quantum",
            ));
        }
        Ok(Self { rows: 1, bytes })
    }
    fn reserve_deletes(&mut self, count: usize) -> bool {
        // Deletion writes only keys/tombstones; no old ciphertext is loaded or copied.
        let bytes = count.saturating_mul(CLEANUP_KEY_BYTES);
        if self.rows.saturating_add(count) > CLEANUP_ROWS
            || self.bytes.saturating_add(bytes) > CLEANUP_BYTES
        {
            return false;
        }
        self.rows += count;
        self.bytes += bytes;
        true
    }
    // Returns whether this pair consumes the exceptional single-entry quantum.
    fn reserve_pair(&mut self, path_pages: usize) -> Option<bool> {
        let rows = path_pages * 5 + 3;
        let bytes = path_pages
            * (4 * (PAGE_WRITE_BYTES + CLEANUP_SEAL_OVERHEAD + CLEANUP_KEY_BYTES)
                + CLEANUP_KEY_BYTES)
            + 2 * (PAGE_WRITE_BYTES + CLEANUP_SEAL_OVERHEAD + CLEANUP_KEY_BYTES)
            + CLEANUP_KEY_BYTES;
        let total_rows = self.rows + rows;
        let total_bytes = self.bytes + bytes;
        let exceptional = total_rows > CLEANUP_ROWS || total_bytes > CLEANUP_BYTES;
        if exceptional
            && (self.rows != 1
                || total_rows > CLEANUP_SINGLE_ROWS
                || total_bytes > CLEANUP_SINGLE_BYTES)
        {
            return None;
        }
        self.rows = total_rows;
        self.bytes = total_bytes;
        Some(exceptional)
    }
}

impl Write<'_, '_> {
    /// Detach one Idle orphan in constant work. When the retirement slot is occupied,
    /// discard only the bounded current orphan: old garbage must not delay current use.
    fn quarantine_provisional(&mut self) -> Result<(bool, bool)> {
        if self.directory.phase != Phase::Idle {
            return Err(invalid("provisional quarantine requires idle publication"));
        }
        if self.directory.provisional == Roots::default() {
            if self.directory.legacy_provisional.is_none() {
                return Ok((true, false));
            }
            let _budget = ProvisionalCleanupBudget::new(&self.directory)?;
            self.directory.legacy_provisional = None;
            return Ok((true, true));
        }
        if self.directory.retired_provisional != Roots::default() {
            let (roots, mut changed) =
                self.discard_provisional_roots(self.directory.provisional)?;
            self.directory.provisional = roots;
            let done = roots == Roots::default();
            if done {
                changed |= self.directory.legacy_provisional.take().is_some();
            }
            return Ok((done, changed));
        }
        let _budget = ProvisionalCleanupBudget::new(&self.directory)?;
        self.directory.retired_provisional = self.directory.provisional;
        self.directory.provisional = Roots::default();
        self.directory.legacy_provisional = None;
        Ok((true, true))
    }

    /// Reclaim only the detached root; a new stage can hold the same hash/position with
    /// another spool id. Deletion never looks up that position in current/active roots.
    fn reclaim_retired_provisional(&mut self) -> Result<(bool, bool)> {
        let (roots, changed) =
            self.discard_provisional_roots(self.directory.retired_provisional)?;
        self.directory.retired_provisional = roots;
        Ok((roots == Roots::default(), changed))
    }

    /// Count the exact deletion path and verify its locator before any mutation. Ranked
    /// trees and absent keys are storage errors, never permission to delete a nearby row.
    fn provisional_delete_pages(&self, mut root: u64, key: &Key, at: Locator) -> Result<usize> {
        for depth in 1..=MAX_DEPTH {
            if root == 0 {
                return Err(invalid("provisional cleanup locator missing"));
            }
            match Source::Batch(self.batch).page(self.sek, self.channel, root)? {
                Page::Leaf(rows) => {
                    let found = rows
                        .binary_search_by_key(key, |r| r.0)
                        .ok()
                        .map(|index| rows[index].1.locator())
                        .transpose()?;
                    if found != Some(at) {
                        return Err(invalid("provisional cleanup locator differs"));
                    }
                    return Ok(depth);
                }
                Page::Branch(rows) => {
                    root = rows
                        .iter()
                        .find(|r| r.0 >= *key)
                        .ok_or(invalid("provisional cleanup path missing"))?
                        .1;
                }
                Page::Ranked(_) | Page::Counted(_) => {
                    return Err(invalid("ranked provisional cleanup path"))
                }
            }
        }
        Err(invalid("provisional cleanup cycle or depth"))
    }

    /// Return only this root's bounded cleanup result. No bodies are copied or decoded.
    fn discard_provisional_roots(&mut self, mut roots: Roots) -> Result<(Roots, bool)> {
        if self.directory.phase != Phase::Idle {
            return Err(invalid("provisional cleanup requires idle publication"));
        }
        if roots == Roots::default() {
            return Ok((roots, false));
        }
        let mut budget = ProvisionalCleanupBudget::new(&self.directory)?;
        let mut changed = false;
        for _ in 0..PROVISIONAL_CLEANUP_ENTRIES {
            let Some((key, value)) =
                Source::Batch(self.batch).first(self.sek, self.channel, roots.hash, &[0; 64], 0)?
            else {
                if roots.sequence != 0 {
                    return Err(invalid("provisional cleanup locator roots disagree"));
                }
                return Ok((roots, changed));
            };
            let at = value.locator()?;
            if at.log == 0 || at.log >= self.directory.next_provisional {
                return Err(invalid("provisional cleanup log bounds"));
            }
            let sequence_key = position(&at.author, at.seq);
            let pages = self.provisional_delete_pages(roots.hash, &key, at)?
                + self.provisional_delete_pages(roots.sequence, &sequence_key, at)?;
            let Some(exceptional) = budget.reserve_pair(pages) else {
                if !changed {
                    return Err(Error::SizeLimitExceeded(
                        "provisional cleanup storage quantum",
                    ));
                }
                break; // Persist prior progress; this pair has not mutated either tree.
            };
            roots.hash = self.change(roots.hash, key, None)?;
            roots.sequence = self.change(roots.sequence, sequence_key, None)?;
            self.batch
                .delete_segment(self.channel, SegmentKind::ProvisionalLog, at.log)?;
            changed = true;
            if exceptional {
                break;
            }
        }
        if (roots.hash == 0) != (roots.sequence == 0) {
            return Err(invalid("provisional cleanup locator roots disagree"));
        }
        Ok((roots, changed))
    }
}

impl Read<'_> {
    pub(crate) fn legacy_required_any(&self) -> bool {
        !self.directory.legacy_required.is_empty()
    }
}

impl Write<'_, '_> {
    /// Resolve an impossible requirement in the same Batch that persists its refusal.
    /// This releases a blocker only; it never claims the advertised tip was accepted.
    pub(crate) fn resolve_legacy_required_invalid(
        &mut self,
        author: &Digest32,
        refused_from: u64,
    ) -> bool {
        if self
            .directory
            .legacy_required
            .get(author)
            .is_some_and(|tip| tip.through >= refused_from)
        {
            tracing::warn!(
                ?author,
                refused_from,
                "discarding legacy history requirement in refused feed suffix"
            );
            self.directory.legacy_required.remove(author);
            true
        } else {
            false
        }
    }
}

impl Read<'_> {
    pub(crate) fn legacy_provisional(&self) -> Option<LegacyProvisionalState> {
        self.directory.legacy_provisional
    }
}

impl EntryIndex {
    /// One exact-owner cleanup transaction. Foreign work is untouched; no-op paths do not seal.
    pub(crate) fn cleanup_legacy_provisional(
        &self,
        store: &Store,
        sek: &Sek,
        channel: &Digest32,
        owner: LegacyProvisionalOwner,
    ) -> Result<bool> {
        let mut batch = store.batch()?;
        batch.derived();
        let mut writer = self.write(&mut batch, sek, channel)?;
        if writer
            .directory
            .legacy_provisional
            .is_none_or(|s| s.owner != owner)
        {
            return Ok(true);
        }
        if self.legacy_attached.get() == Some(owner) {
            self.legacy_attached.set(None);
        }
        let (done, changed) = if matches!(writer.directory.phase, Phase::Building | Phase::Switched)
        {
            let promotion = writer
                .directory
                .promotion
                .as_ref()
                .ok_or(invalid("legacy cleanup promotion missing"))?;
            if promotion.author != owner.author || promotion.sparse_head.is_some() {
                return Err(invalid("legacy cleanup promotion owner differs"));
            }
            let cleanup_done = writer.cleanup_chunk()?;
            let done = cleanup_done && writer.directory.provisional == Roots::default();
            if done {
                writer.directory.legacy_provisional = None;
            }
            (done, true)
        } else if writer.directory.phase == Phase::Idle {
            writer.quarantine_provisional()?
        } else {
            return Err(invalid("legacy cleanup during rebuild"));
        };
        if changed {
            writer.seal()?;
            batch.commit()?;
            self.committed();
        }
        if done {
            self.provisional_hidden.set(false);
        }
        Ok(done)
    }
}

impl EntryRead for Write<'_, '_> {
    fn get_sparse_published(&self, hash: &Digest32) -> Result<Option<Entry>> {
        Source::Batch(self.batch).published_sparse_entry(
            self.sek,
            self.channel,
            self.directory.active,
            hash,
        )
    }
    fn clock(&self, hash: &Digest32) -> Result<Option<u64>> {
        if !self.directory.graph_ready {
            return Err(invalid("DAG facts not yet rebuilt"));
        }
        Source::Batch(self.batch).number(
            self.sek,
            self.channel,
            self.directory.active.clock,
            &hashed(hash),
        )
    }
    fn order_next(&self, after: Option<(u64, Digest32)>) -> Result<Option<(u64, Digest32)>> {
        Source::Batch(self.batch).order_next(
            self.sek,
            self.channel,
            self.directory.active.order,
            after,
        )
    }
    fn order_previous(&self, before: Option<(u64, Digest32)>) -> Result<Option<(u64, Digest32)>> {
        Source::Batch(self.batch).order_previous(
            self.sek,
            self.channel,
            self.directory.active.order,
            before,
        )
    }
    fn referenced(&self, author: &Digest32, other: &Digest32) -> Result<u64> {
        let mut key = [0; 64];
        key[..32].copy_from_slice(author);
        key[32..].copy_from_slice(other);
        Ok(Source::Batch(self.batch)
            .number(
                self.sek,
                self.channel,
                self.directory.active.referenced,
                &key,
            )?
            .unwrap_or(0))
    }

    fn get(&self, author: &Digest32, seq: u64) -> Result<Option<Entry>> {
        find_position(
            &Source::Batch(self.batch),
            self.sek,
            self.channel,
            &self.directory,
            author,
            seq,
        )
    }
    fn locate(&self, hash: &Digest32) -> Result<Option<(Digest32, u64)>> {
        find_hash(
            &Source::Batch(self.batch),
            self.sek,
            self.channel,
            &self.directory,
            hash,
        )
    }
}

impl Write<'_, '_> {
    /// Local append or retention edits use the same transaction for wire, locator and effects.
    /// Existing positions keep their LogDb id; a new local entry uses exactly `next_log`.
    pub(crate) fn committing(&mut self, next_log: u64) {
        self.destination = Some(next_log);
    }

    pub(crate) fn remove_staged(&mut self, author: &Digest32, seq: u64) -> Result<()> {
        if !matches!(self.directory.phase, Phase::Idle | Phase::Switched) {
            return Err(invalid("remove during entry publication"));
        }
        let key = position(author, seq);
        let roots = self.directory.provisional;
        let Some(at) =
            Source::Batch(self.batch).find(self.sek, self.channel, roots.sequence, &key)?
        else {
            return Ok(());
        };
        let hash = if let Some(p) = self
            .directory
            .promotion
            .as_ref()
            .filter(|p| p.author == *author && p.through == seq)
        {
            p.witness_hash
        } else {
            indexed_entry(
                &Source::Batch(self.batch),
                self.sek,
                self.channel,
                self.directory.active,
                SegmentKind::ProvisionalLog,
                at,
            )?
            .entry_hash()
        };
        self.directory.provisional.sequence = self.change(roots.sequence, key, None)?;
        self.directory.provisional.hash = self.change(roots.hash, hashed(&hash), None)?;
        self.batch
            .delete_segment(self.channel, SegmentKind::ProvisionalLog, at.log)?;
        Ok(())
    }
}

impl EntryWrite for Write<'_, '_> {
    fn put(&mut self, entry: &Entry) -> Result<()> {
        if let Some(next) = self.destination {
            let existing = Source::Batch(self.batch).find(
                self.sek,
                self.channel,
                self.directory.active.sequence,
                &position(&entry.skeleton.author_id, entry.skeleton.seq),
            )?;
            let id = match existing {
                Some(at) => {
                    if indexed_entry(
                        &Source::Batch(self.batch),
                        self.sek,
                        self.channel,
                        self.directory.active,
                        SegmentKind::LogDb,
                        at,
                    )?
                    .entry_hash()
                        != entry.entry_hash()
                    {
                        return Err(invalid("committed replacement differs"));
                    }
                    at.log
                }
                None => {
                    if self
                        .batch
                        .get_segment(self.channel, SegmentKind::LogDb, next)?
                        .is_some()
                    {
                        return Err(invalid("local append would overwrite log"));
                    }
                    self.destination = Some(
                        next.checked_add(1)
                            .ok_or(invalid("log allocator exhausted"))?,
                    );
                    next
                }
            };
            self.put_committed(entry, id)?;
            self.remove_staged(&entry.skeleton.author_id, entry.skeleton.seq)?;
        } else {
            self.stage(entry)?;
        }
        Ok(())
    }
    fn remove(&mut self, author: &Digest32, seq: u64) -> Result<()> {
        self.remove_staged(author, seq)
    }
}

/// A short transaction reference supplied by the caller. Never retained by the room.
#[derive(Clone, Copy)]
pub(crate) enum Transaction<'a, 's> {
    Snapshot(&'a Snapshot),
    Batch(&'a Batch<'s>),
}
impl Transaction<'_, '_> {
    fn source(&self) -> Source<'_> {
        match self {
            Self::Snapshot(s) => Source::Snapshot(s),
            Self::Batch(b) => Source::Batch(b),
        }
    }
    /// Decode a published local row using only this exact Snapshot or Batch.
    /// Ordinary network Entry rows do not open the entry directory.
    pub(crate) fn stored_entry(
        &self,
        sek: &Sek,
        room: &Digest32,
        log: u64,
        wire: &[u8],
    ) -> Result<Entry> {
        self.source().stored_entry(sek, room, log, wire, None)
    }
}

pub(crate) struct View<'a, 's> {
    transaction: Transaction<'a, 's>,
    sek: &'a Sek,
    channel: &'a Digest32,
    directory: Directory,
}
impl EntryIndex {
    pub(crate) fn view<'a, 's>(
        &self,
        transaction: Transaction<'a, 's>,
        sek: &'a Sek,
        channel: &'a Digest32,
    ) -> Result<View<'a, 's>> {
        let bytes = transaction
            .source()
            .open(sek, channel, SegmentKind::EntryIndex, DIRECTORY)?
            .ok_or(invalid("entry index directory missing"))?;
        let mut directory = Directory::parse(&bytes)?;
        directory.provisional_attached = directory
            .legacy_provisional
            .is_some_and(|s| Some(s.owner) == self.legacy_attached.get());
        directory.provisional_hidden = self.provisional_hidden.get();
        Ok(View {
            transaction,
            sek,
            channel,
            directory,
        })
    }
    pub(crate) fn in_batch<'a, 's>(
        &self,
        batch: &'a Batch<'s>,
        sek: &'a Sek,
        channel: &'a Digest32,
    ) -> Result<View<'a, 's>> {
        self.view(Transaction::Batch(batch), sek, channel)
    }
}
impl View<'_, '_> {
    pub(crate) fn sparse_enabled(&self) -> bool {
        self.directory.active.sparse.enabled
    }
    /// The author's published contiguous prefix: every sequence through it is held.
    pub(crate) fn published_through(&self, author: &Digest32) -> u64 {
        self.directory
            .restart
            .as_ref()
            .and_then(|restart| restart.feeds.get(author))
            .map_or(0, |feed| feed.seq)
    }
    pub(crate) fn log_id(&self, hash: &Digest32) -> Result<Option<u64>> {
        Ok(self
            .transaction
            .source()
            .find(
                self.sek,
                self.channel,
                self.directory.active.hash,
                &hashed(hash),
            )?
            .map(|at| at.log))
    }
}
impl EntryRead for View<'_, '_> {
    fn get_sparse_published(&self, hash: &Digest32) -> Result<Option<Entry>> {
        self.transaction.source().published_sparse_entry(
            self.sek,
            self.channel,
            self.directory.active,
            hash,
        )
    }
    fn clock(&self, hash: &Digest32) -> Result<Option<u64>> {
        if !self.directory.graph_ready {
            return Err(invalid("DAG facts not yet rebuilt"));
        }
        self.transaction.source().number(
            self.sek,
            self.channel,
            self.directory.active.clock,
            &hashed(hash),
        )
    }
    fn order_next(&self, after: Option<(u64, Digest32)>) -> Result<Option<(u64, Digest32)>> {
        self.transaction.source().order_next(
            self.sek,
            self.channel,
            self.directory.active.order,
            after,
        )
    }
    fn order_previous(&self, before: Option<(u64, Digest32)>) -> Result<Option<(u64, Digest32)>> {
        self.transaction.source().order_previous(
            self.sek,
            self.channel,
            self.directory.active.order,
            before,
        )
    }
    fn referenced(&self, author: &Digest32, other: &Digest32) -> Result<u64> {
        let mut key = [0; 64];
        key[..32].copy_from_slice(author);
        key[32..].copy_from_slice(other);
        Ok(self
            .transaction
            .source()
            .number(
                self.sek,
                self.channel,
                self.directory.active.referenced,
                &key,
            )?
            .unwrap_or(0))
    }

    fn get(&self, author: &Digest32, seq: u64) -> Result<Option<Entry>> {
        find_position(
            &self.transaction.source(),
            self.sek,
            self.channel,
            &self.directory,
            author,
            seq,
        )
    }
    fn locate(&self, hash: &Digest32) -> Result<Option<(Digest32, u64)>> {
        find_hash(
            &self.transaction.source(),
            self.sek,
            self.channel,
            &self.directory,
            hash,
        )
    }
}

/// Streaming protocol/rollback access. Each staged entry/removal commits its own bounded
/// transaction; this context never holds a write transaction across a network wait.
pub(crate) struct Staging<'a> {
    index: &'a EntryIndex,
    store: &'a Store,
    sek: &'a Sek,
    channel: &'a Digest32,
}
impl EntryIndex {
    pub(crate) fn staging<'a>(
        &'a self,
        store: &'a Store,
        sek: &'a Sek,
        channel: &'a Digest32,
    ) -> Staging<'a> {
        Staging {
            index: self,
            store,
            sek,
            channel,
        }
    }
}
impl EntryRead for Staging<'_> {
    fn clock(&self, hash: &Digest32) -> Result<Option<u64>> {
        self.index
            .read(self.store, self.sek, self.channel)?
            .clock(hash)
    }
    fn order_next(&self, after: Option<(u64, Digest32)>) -> Result<Option<(u64, Digest32)>> {
        self.index
            .read(self.store, self.sek, self.channel)?
            .order_next(after)
    }
    fn order_previous(&self, before: Option<(u64, Digest32)>) -> Result<Option<(u64, Digest32)>> {
        self.index
            .read(self.store, self.sek, self.channel)?
            .order_previous(before)
    }
    fn referenced(&self, author: &Digest32, other: &Digest32) -> Result<u64> {
        self.index
            .read(self.store, self.sek, self.channel)?
            .referenced(author, other)
    }

    fn get_by_hash(&self, hash: &Digest32) -> Result<Option<Entry>> {
        self.index
            .read(self.store, self.sek, self.channel)?
            .get_by_hash(hash)
    }
    fn get(&self, author: &Digest32, seq: u64) -> Result<Option<Entry>> {
        self.index
            .read(self.store, self.sek, self.channel)?
            .get(author, seq)
    }
    fn locate(&self, hash: &Digest32) -> Result<Option<(Digest32, u64)>> {
        self.index
            .read(self.store, self.sek, self.channel)?
            .locate(hash)
    }
}
impl EntryWrite for Staging<'_> {
    fn put(&mut self, entry: &Entry) -> Result<()> {
        let mut batch = self.store.batch()?;
        batch.derived();
        let mut writer = self.index.write(&mut batch, self.sek, self.channel)?;
        writer.stage(entry)?;
        writer.seal()?;
        batch.commit()?;
        self.index.committed();
        Ok(())
    }
    fn remove(&mut self, author: &Digest32, seq: u64) -> Result<()> {
        let mut batch = self.store.batch()?;
        batch.derived();
        let mut writer = self.index.write(&mut batch, self.sek, self.channel)?;
        writer.remove_staged(author, seq)?;
        writer.seal()?;
        batch.commit()?;
        self.index.committed();
        Ok(())
    }
}
