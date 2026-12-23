//! Private Session records, independent of the room DAG (ADR-031 SA-7).
//!
//! A record is root-signed as well as sealed by the drive chain. The outer signature permits
//! verification after a one-use decryption key has been consumed; it never grants permission.
//! Stream 13 is negotiated before any record bytes, so older peers refuse it without seeing an
//! unfamiliar room-log entry. Pages are bounded; the store's incarnation makes cursors safe
//! across reopen, retention and replay. Every page is authorized again by the serving node.

use std::future::Future;

use quinn::{RecvStream, SendStream};

use crate::cbor::{Decoder, Encoder};
use crate::error::{Error, Result};
use crate::group::message::{GroupMessage, PrivateMessage};
use crate::hash::{sha256, Digest32, COMPOSITE_SIG_LEN};
use crate::identity::composite::{CompositePublicKey, CompositeSignature, RootSigner};
use crate::log::entry::Entry;
use crate::node::history_budget::BufferCharge;
use crate::transport::framing::{read_frame, write_frame};
use crate::transport::quic::VoxConnection;
use crate::transport::streams::{open_typed, StreamKind};

#[cfg(feature = "authority-candidate")]
pub(crate) mod current;

const DOMAIN: &[u8] = b"vox/private-session/v1";
const COMPACT_DOMAIN: &[u8] = b"vox/private-session/v3";
pub(crate) const MAX_RECORD: usize = 96 * 1024;
pub(crate) const PAGE_RECORDS: usize = 32;
pub(crate) const MAX_PAGE: usize = 1024 * 1024;
/// Outer framing/cursor overhead; each record additionally has at most five CBOR length bytes.
pub(crate) const PAGE_OVERHEAD: usize = 4096;
/// Wire, decoder copies, one parsed record and encoder/sealing scratch remain charged together.
pub(crate) const PAGE_ENVELOPE: usize = 4 * MAX_PAGE;
/// A current private pull must retain its page while applying it under a second room/store
/// working envelope. Admit both halves together so a set of received pages cannot fill the
/// shared foreground reservation and then all fail to acquire the work needed to finish.
pub(crate) const CURRENT_PAGE_ENVELOPE: usize = 2 * PAGE_ENVELOPE;

pub(crate) struct Record {
    pub room: Digest32,
    pub message: PrivateMessage,
    proof: Proof,
}

enum Proof {
    Private(Box<CompositeSignature>),
    /// Preserve the original author's signature and entry identity during upgrade.
    Legacy(Box<Entry>),
}

impl Record {
    fn signing_input(room: &Digest32, message: &PrivateMessage) -> Vec<u8> {
        let mut e = Encoder::new();
        e.array(2).bytes(room).bytes(&message.wire());
        let mut bytes = if message.is_compact() {
            COMPACT_DOMAIN
        } else {
            DOMAIN
        }
        .to_vec();
        bytes.extend(e.finish());
        bytes
    }

    pub fn new(signer: &dyn RootSigner, room: Digest32, message: PrivateMessage) -> Result<Self> {
        if message.header.author_id != signer.fingerprint()
            || message.header.channel_id != crate::node::drive::drive_channel(&room)
        {
            return Err(Error::MalformedBundle("private Session binding"));
        }
        let signature = signer.sign(&Self::signing_input(&room, &message))?;
        Ok(Self {
            room,
            message,
            proof: Proof::Private(Box::new(signature)),
        })
    }

    pub fn legacy(entry: Entry) -> Result<Self> {
        let message = GroupMessage::from_wire(
            entry
                .payload
                .as_deref()
                .ok_or(Error::MalformedBundle("legacy Session body missing"))?,
        )?;
        Ok(Self {
            room: entry.skeleton.channel_id,
            message: PrivateMessage::from_group(message),
            proof: Proof::Legacy(Box::new(entry)),
        })
    }

    pub fn wire(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        match &self.proof {
            Proof::Private(signature) => {
                e.array(4)
                    .uint(if self.message.is_compact() { 3 } else { 1 })
                    .bytes(&self.room)
                    .bytes(&self.message.wire())
                    .bytes(&signature.to_bytes());
            }
            Proof::Legacy(entry) => {
                e.array(2).uint(2).bytes(&entry.to_wire());
            }
        }
        e.finish()
    }

    pub fn read(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_RECORD {
            return Err(Error::SizeLimitExceeded("private Session record"));
        }
        let mut d = Decoder::new(bytes);
        let record = match (d.array()?, d.uint()?) {
            (4, 1) => {
                let room = digest(&mut d)?;
                let message = PrivateMessage::from_group(GroupMessage::from_wire(d.bytes()?)?);
                let signature: [u8; COMPOSITE_SIG_LEN] = d
                    .bytes()?
                    .try_into()
                    .map_err(|_| Error::InvalidSignatureEncoding)?;
                Self {
                    room,
                    message,
                    proof: Proof::Private(Box::new(CompositeSignature::from_bytes(&signature)?)),
                }
            }
            (4, 3) => {
                let room = digest(&mut d)?;
                let message = PrivateMessage::read_compact(d.bytes()?)?;
                let signature: [u8; COMPOSITE_SIG_LEN] = d
                    .bytes()?
                    .try_into()
                    .map_err(|_| Error::InvalidSignatureEncoding)?;
                Self {
                    room,
                    message,
                    proof: Proof::Private(Box::new(CompositeSignature::from_bytes(&signature)?)),
                }
            }
            (2, 2) => Self::legacy(Entry::from_wire(d.bytes()?)?)?,
            _ => return Err(Error::MalformedBundle("private Session record version")),
        };
        d.finish()?;
        if record.wire() != bytes {
            return Err(Error::MalformedBundle(
                "noncanonical private Session record",
            ));
        }
        Ok(record)
    }

    pub fn verify(&self, room: &Digest32, key: &CompositePublicKey) -> Result<()> {
        if &self.room != room
            || self.message.header.author_id != key.fingerprint()
            || self.message.header.channel_id != crate::node::drive::drive_channel(room)
        {
            return Err(Error::MalformedBundle("private Session binding"));
        }
        match &self.proof {
            Proof::Private(signature) => {
                key.verify(&Self::signing_input(room, &self.message), signature)
            }
            Proof::Legacy(entry) => {
                if entry.skeleton.author_id != self.message.header.author_id
                    || entry.skeleton.epoch != self.message.header.epoch
                {
                    return Err(Error::MalformedBundle("legacy Session binding"));
                }
                entry.verify(key)
            }
        }
    }

    pub fn hash(&self) -> Digest32 {
        match &self.proof {
            Proof::Private(_) => sha256(&self.wire()),
            Proof::Legacy(entry) => entry.entry_hash(),
        }
    }
    pub(crate) fn legacy_entry(&self) -> Option<&Entry> {
        match &self.proof {
            Proof::Legacy(entry) => Some(entry),
            Proof::Private(_) => None,
        }
    }

    pub fn legacy_claimed_ms(&self) -> Option<u64> {
        match &self.proof {
            Proof::Legacy(entry) => Some(entry.skeleton.claimed_ms),
            Proof::Private(_) => None,
        }
    }
}

#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub(crate) struct Cursor {
    pub incarnation: Digest32,
    pub after: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Locator {
    pub id: u64,
    pub hash: Digest32,
}

/// Current delivery never authorizes older private history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Query {
    /// The newest records up to `through`: the donor-local anchor the donor's Have told this
    /// reader (`history_stream::pull` tell), copied unchanged. The donor serves only the fixed
    /// window ending at it, never a search; the reader's own progress stays `Ask::cursor`.
    LiveTail {
        through: Cursor,
    },
    /// An origin's signed, recipient-specific current selection. It neither
    /// advances the live cursor nor acknowledges an omitted archive interval.
    #[cfg(feature = "authority-candidate")]
    Current {
        through: Cursor,
        nonce: [u8; 16],
        resume: Vec<u8>,
    },
    /// Reconcile retained, reader-known native originals at this origin's anchor.
    /// Silence is not a disposition. Only actual signed resolutions/ends are returned.
    #[cfg(feature = "authority-candidate")]
    Reconcile {
        through: Cursor,
        nonce: [u8; 16],
        originals: Box<[Digest32]>,
    },
    ArchiveInventory {
        lo: u64,
        hi: u64,
        before: u64,
    },
    ArchiveRecords {
        lo: u64,
        hi: u64,
        positions: Vec<Locator>,
    },
}
impl Query {
    pub(crate) fn archive(&self) -> bool {
        matches!(
            self,
            Self::ArchiveInventory { .. } | Self::ArchiveRecords { .. }
        )
    }
    #[cfg(feature = "authority-candidate")]
    pub(crate) fn selected(&self) -> bool {
        matches!(self, Self::Current { .. } | Self::Reconcile { .. })
    }
    fn validate(&self) -> Result<()> {
        let interval = |lo: u64, hi: u64| {
            if lo == 0 || lo > hi || hi - lo >= PAGE_RECORDS as u64 {
                Err(Error::MalformedBundle("private history interval"))
            } else {
                Ok(())
            }
        };
        match self {
            #[cfg(feature = "authority-candidate")]
            Self::Current {
                through, resume, ..
            } => {
                if through.after == 0 || resume.len() > current::MAX_TOKEN {
                    return Err(Error::MalformedBundle("current Session request"));
                }
                Ok(())
            }
            #[cfg(feature = "authority-candidate")]
            Self::Reconcile {
                through, originals, ..
            } => {
                if through.after == 0
                    || originals.is_empty()
                    || originals.len() > current::RECONCILE_HINTS
                    || originals.windows(2).any(|pair| pair[0] >= pair[1])
                {
                    return Err(Error::MalformedBundle("Session reconciliation request"));
                }
                Ok(())
            }
            Self::LiveTail { through } => {
                if through.after == 0 {
                    return Err(Error::MalformedBundle("private live anchor"));
                }
                Ok(())
            }
            Self::ArchiveInventory { lo, hi, before } => {
                interval(*lo, *hi)?;
                if *before
                    != hi
                        .checked_add(1)
                        .ok_or(Error::MalformedBundle("private history bound"))?
                {
                    return Err(Error::MalformedBundle("private history inventory boundary"));
                }
                Ok(())
            }
            Self::ArchiveRecords { lo, hi, positions } => {
                interval(*lo, *hi)?;
                if positions.is_empty()
                    || positions.len() > PAGE_RECORDS
                    || positions.iter().any(|p| p.id < *lo || p.id > *hi)
                    || positions.windows(2).any(|p| p[0].id >= p[1].id)
                {
                    return Err(Error::MalformedBundle("private history exact selection"));
                }
                Ok(())
            }
        }
    }
    fn put(&self, e: &mut Encoder) {
        match self {
            #[cfg(feature = "authority-candidate")]
            Self::Current {
                through,
                nonce,
                resume,
            } => {
                e.array(5)
                    .uint(4)
                    .bytes(&through.incarnation)
                    .uint(through.after)
                    .bytes(nonce)
                    .bytes(resume);
            }
            #[cfg(feature = "authority-candidate")]
            Self::Reconcile {
                through,
                nonce,
                originals,
            } => {
                e.array(5)
                    .uint(5)
                    .bytes(&through.incarnation)
                    .uint(through.after)
                    .bytes(nonce)
                    .array(originals.len());
                for hash in originals.iter() {
                    e.bytes(hash);
                }
            }
            Self::LiveTail { through } => {
                e.array(3)
                    .uint(0)
                    .bytes(&through.incarnation)
                    .uint(through.after);
            }
            Self::ArchiveInventory { lo, hi, before } => {
                e.array(4).uint(2).uint(*lo).uint(*hi).uint(*before);
            }
            Self::ArchiveRecords { lo, hi, positions } => {
                e.array(4).uint(3).uint(*lo).uint(*hi);
                put_locators(e, positions);
            }
        }
    }
    fn read(d: &mut Decoder<'_>) -> Result<Self> {
        let query = match (d.array()?, d.uint()?) {
            (3, 0) => Self::LiveTail {
                through: Cursor {
                    incarnation: digest(d)?,
                    after: d.uint()?,
                },
            },
            #[cfg(feature = "authority-candidate")]
            (5, 4) => Self::Current {
                through: Cursor {
                    incarnation: digest(d)?,
                    after: d.uint()?,
                },
                nonce: d
                    .bytes()?
                    .try_into()
                    .map_err(|_| Error::MalformedBundle("current Session challenge"))?,
                resume: d.bytes()?.to_vec(),
            },
            #[cfg(feature = "authority-candidate")]
            (5, 5) => {
                let through = Cursor {
                    incarnation: digest(d)?,
                    after: d.uint()?,
                };
                let nonce = d
                    .bytes()?
                    .try_into()
                    .map_err(|_| Error::MalformedBundle("Session reconciliation challenge"))?;
                let count = d.array()?;
                if count == 0 || count > current::RECONCILE_HINTS {
                    return Err(Error::SizeLimitExceeded("Session reconciliation hints"));
                }
                let mut originals = Vec::with_capacity(count);
                for _ in 0..count {
                    originals.push(digest(d)?);
                }
                Self::Reconcile {
                    through,
                    nonce,
                    originals: originals.into_boxed_slice(),
                }
            }
            (4, 2) => Self::ArchiveInventory {
                lo: d.uint()?,
                hi: d.uint()?,
                before: d.uint()?,
            },
            (4, 3) => Self::ArchiveRecords {
                lo: d.uint()?,
                hi: d.uint()?,
                positions: read_locators(d)?,
            },
            _ => return Err(Error::MalformedBundle("private Session purpose")),
        };
        query.validate()?;
        Ok(query)
    }
}

#[derive(Clone)]
pub(crate) struct Ask {
    /// Local grant revision; never sent to another node.
    pub revision: u64,
    pub room: Digest32,
    pub epoch: u64,
    pub cursor: Cursor,
    pub query: Query,
}

pub(crate) struct Page {
    /// The initiating node's grant revision and query are local, never accepted from the peer.
    pub revision: u64,
    /// Captured local room authorization; never carried on the wire.
    pub removal_generation: Option<u64>,
    pub query: Query,
    pub cursor: Cursor,
    pub more: bool,
    pub records: Vec<Vec<u8>>,
    pub positions: Vec<u64>,
    pub hints: Vec<Locator>,
    #[cfg(feature = "authority-candidate")]
    pub current: Option<current::View>,
    /// What the records it carries may not outlive, as the serving node reckoned it when it
    /// prepared the page (ADR-056 D-5): no byte of it is written once past it, and the peer's
    /// next ask prepares it again. `None` for a page with no records.
    pub expiring: Option<Expiring>,
    /// Keeps the daemon-wide reservation alive through durable application.
    pub charge: BufferCharge,
}

fn digest(d: &mut Decoder<'_>) -> Result<Digest32> {
    d.bytes()?
        .try_into()
        .map_err(|_| Error::MalformedBundle("private Session digest"))
}
fn put_locators(e: &mut Encoder, positions: &[Locator]) {
    e.array(positions.len());
    for position in positions {
        e.array(2).uint(position.id).bytes(&position.hash);
    }
}
fn read_locators(d: &mut Decoder<'_>) -> Result<Vec<Locator>> {
    let count = d.array()?;
    if count > PAGE_RECORDS {
        return Err(Error::SizeLimitExceeded("private history inventory"));
    }
    let mut result = Vec::with_capacity(count);
    for _ in 0..count {
        if d.array()? != 2 {
            return Err(Error::MalformedBundle("private history locator"));
        }
        result.push(Locator {
            id: d.uint()?,
            hash: digest(d)?,
        });
    }
    Ok(result)
}

impl Ask {
    fn wire(&self) -> Result<Vec<u8>> {
        self.query.validate()?;
        let mut e = Encoder::new();
        e.array(6)
            .uint(2)
            .bytes(&self.room)
            .uint(self.epoch)
            .bytes(&self.cursor.incarnation)
            .uint(self.cursor.after);
        self.query.put(&mut e);
        Ok(e.finish())
    }
}

pub(crate) async fn read_ask(recv: &mut RecvStream) -> Result<Ask> {
    let bytes = read_frame(recv, 4096)
        .await?
        .ok_or(Error::MalformedBundle("private Session ask missing"))?;
    let mut d = Decoder::new(&bytes);
    if d.array()? != 6 || d.uint()? != 2 {
        return Err(Error::MalformedBundle("private Session ask version"));
    }
    let ask = Ask {
        revision: 0,
        room: digest(&mut d)?,
        epoch: d.uint()?,
        cursor: Cursor {
            incarnation: digest(&mut d)?,
            after: d.uint()?,
        },
        query: Query::read(&mut d)?,
    };
    d.finish()?;
    Ok(ask)
}

/// What a write of private Session information was decided under: the room's removal
/// generation and `trust`, the keyring incarnation of the Drive holders that decided it (a
/// Drive withdrawal commits a new one). One check for every such write: a served page
/// (`answer`) and a Have's private section (`history_stream::pull`).
#[derive(Clone, Copy)]
pub(crate) struct Authority {
    pub(crate) removal: u64,
    pub(crate) trust: Option<[u8; crate::atrest::sek::NONCE_LEN]>,
}

impl Authority {
    /// Drive `write` only while this authority still holds: at its every physical step, under
    /// the store's emission fence, which every commit takes exclusive as it becomes visible
    /// ([`write_checked`]), so no byte is handed to the stream after a removal or a keyring
    /// change committed.
    pub(crate) async fn write<T>(
        self,
        store: &crate::node::store::Store,
        room: &Digest32,
        write: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        self.write_until(store, room, None, write).await
    }

    /// [`Self::write`], also stopping once what `write` carries is past `expiring`
    /// ([`Expiring::check`]): a page prepared before is not written after (ADR-056 D-5).
    async fn write_until<T>(
        self,
        store: &crate::node::store::Store,
        room: &Digest32,
        expiring: Option<Expiring>,
        write: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        let clock = crate::time::millis_clock_with_test_skew();
        write_checked(
            store.emission(),
            || {
                // Both reads under one hold of the fence: no commit lands between them, nor
                // between them and the poll. Read transactions take no writer, which a long
                // store operation (a give-back pass waiting for reads to end) may hold.
                if crate::node::channel::governance::removal_generation(store, room)?
                    != self.removal
                {
                    return Err(Error::StreamRefused("room authorization changed"));
                }
                if store.get_meta_prefix::<{ crate::atrest::sek::NONCE_LEN }>(
                    crate::node::trust::TRUST_META_KEY,
                )? != self.trust
                {
                    return Err(Error::StreamRefused("private authority changed"));
                }
                match &expiring {
                    Some(expiring) => expiring.check(clock()),
                    None => Ok(()),
                }
            },
            write,
        )
        .await
    }
}

/// Drive `write`, running `still` before its every poll, so that no byte goes to the stream once
/// `still` fails: a write blocked by the peer's flow control and resumed later is checked again
/// when it resumes. The one way an output that may expire or lose its authority is written: a
/// private page (`Authority`), a history answer to a peer (`history_stream::serve`) and a local
/// reply (`ipc::write_bound`).
///
/// `still` and the poll run under `emission` (`Store::emission`) shared, released as the poll
/// returns: never across an await. A commit takes it exclusive as it becomes visible, so a check
/// and the bytes it admits are both before a commit or both after it. It is not the store's
/// writer, which a give-back pass holds while it waits for the reads this write's reply may hold.
pub(crate) async fn write_checked<T>(
    emission: &std::sync::RwLock<()>,
    mut still: impl FnMut() -> Result<()>,
    write: impl Future<Output = Result<T>>,
) -> Result<T> {
    use std::task::Poll;
    let mut write = std::pin::pin!(write);
    std::future::poll_fn(|cx| {
        let _emitting = emission
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match still() {
            Ok(()) => write.as_mut().poll(cx),
            Err(error) => Poll::Ready(Err(error)),
        }
    })
    .await
}

/// `ChannelState::retention_published` before the room's first publication: nothing checked
/// against it passes.
pub(crate) const RETENTION_UNPUBLISHED: u64 = u64::MAX;
/// `ChannelState::retention_published` once its room instance closed: nothing checked against it
/// passes, and no later commit or publication changes it.
pub(crate) const RETENTION_CLOSED: u64 = u64::MAX - 1;
/// `ChannelState::retention_published` after a commit of a retention change failed, which redb
/// may still have made visible: nothing checked against it passes until a later retention
/// commit publishes a generation.
pub(crate) const RETENTION_UNKNOWN: u64 = u64::MAX - 2;

/// What prepared output's bytes may not outlive (ADR-056 D-5): the earliest deadline of the
/// records or bodies it carries (`u64::MAX`: kept forever), the retention generation that
/// deadline was reckoned under, and the room's committed retention generation as the room
/// publishes it (`ChannelState::retention_published`), read at each write under the emission
/// fence ([`write_checked`]). Never on the wire.
#[derive(Clone)]
pub(crate) struct Expiring {
    pub(crate) until: u64,
    pub(crate) generation: u64,
    pub(crate) current: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

impl Expiring {
    /// Join this bound to an output already bound to `first`: the output keeps `first`'s
    /// generation, and its deadline is the earlier of the two. A bound reckoned under another
    /// generation is refused, so the output is never assembled across a retention change: a
    /// later bound must not stand in for an earlier body whose basis it does not share.
    pub(crate) fn join(self, first: Option<Self>) -> Result<Self> {
        match first {
            None => Ok(self),
            Some(first) if first.generation != self.generation => {
                Err(Error::StreamRefused("retention changed"))
            }
            Some(first) => Ok(Self {
                until: first.until.min(self.until),
                ..first
            }),
        }
    }

    /// Refuse once `now` reaches the deadline or the room's committed retention generation is
    /// no longer the one it was reckoned under (a lifetime shortened, a lengthening's fence
    /// moved), or its room instance closed ([`RETENTION_CLOSED`]). Run at every poll of a write,
    /// under the emission fence ([`write_checked`]).
    pub(crate) fn check(&self, now: u64) -> Result<()> {
        if now >= self.until && !writes_expired() {
            return Err(Error::StreamRefused("record expired"));
        }
        if self.current.load(std::sync::atomic::Ordering::Acquire) != self.generation
            && !basis_unchecked()
        {
            return Err(Error::StreamRefused("retention changed"));
        }
        Ok(())
    }
}

/// `VOX_MUTANT_PRIVATE_PAGE_BASIS_UNCHECKED` (test-knobs only): prepared output (a private page,
/// a peer's history answer) is written under a changed retention, its old deadline kept; said
/// once.
fn basis_unchecked() -> bool {
    #[cfg(feature = "test-knobs")]
    if std::env::var_os("VOX_MUTANT_PRIVATE_PAGE_BASIS_UNCHECKED").is_some() {
        static SAID: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if !SAID.swap(true, std::sync::atomic::Ordering::Relaxed) {
            eprintln!(
                "vox: VOX_MUTANT_PRIVATE_PAGE_BASIS_UNCHECKED engaged: a page is written under a \
                 changed retention"
            );
        }
        return true;
    }
    false
}

/// `VOX_MUTANT_PRIVATE_PAGE_WRITES_EXPIRED` (test-knobs only): prepared output (a private page,
/// a peer's history answer) is written past its deadline, as before ADR-056 D-5; said once.
fn writes_expired() -> bool {
    #[cfg(feature = "test-knobs")]
    if std::env::var_os("VOX_MUTANT_PRIVATE_PAGE_WRITES_EXPIRED").is_some() {
        static SAID: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if !SAID.swap(true, std::sync::atomic::Ordering::Relaxed) {
            eprintln!(
                "vox: VOX_MUTANT_PRIVATE_PAGE_WRITES_EXPIRED engaged: a page is written past its \
                 deadline"
            );
        }
        return true;
    }
    false
}

/// `test-knobs` hold: while the file `VOX_TEST_HOLD_PRIVATE_ANSWER_FILE` names exists, a served
/// page that carries records waits before its first byte is written, and marks
/// `<file>.engaged`: a page prepared, not yet written. Never in a build without the feature.
async fn answer_held(page: &Page) {
    #[cfg(feature = "test-knobs")]
    if let Some(path) = std::env::var_os("VOX_TEST_HOLD_PRIVATE_ANSWER_FILE") {
        let path = std::path::PathBuf::from(path);
        if page.records.is_empty() || !path.exists() {
            return;
        }
        let _ = std::fs::write(path.with_extension("engaged"), b"private page held");
        while path.exists() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }
    #[cfg(not(feature = "test-knobs"))]
    let _ = page;
}

/// Write one served page under the authority it was prepared under (`Authority::write`). The
/// stream stays the caller's, so an answer that fails or is ended part-way is refused on it.
pub(crate) async fn answer(
    send: &mut SendStream,
    page: Page,
    store: &crate::node::store::Store,
    room: &Digest32,
    trust: Option<[u8; crate::atrest::sek::NONCE_LEN]>,
) -> Result<()> {
    if page.records.len() > PAGE_RECORDS
        || page.records.len() != page.positions.len()
        || page.hints.len() > PAGE_RECORDS
    {
        return Err(Error::SizeLimitExceeded("private Session page records"));
    }
    answer_held(&page).await;
    let _charge = page.charge;
    let mut e = Encoder::new();
    #[cfg(feature = "authority-candidate")]
    if let Some(view) = &page.current {
        e.array(7).uint(3);
        view.put(&mut e)?;
    } else {
        e.array(6).uint(2);
    }
    #[cfg(not(feature = "authority-candidate"))]
    e.array(6).uint(2);
    e.bytes(&page.cursor.incarnation)
        .uint(page.cursor.after)
        .uint(u64::from(page.more))
        .array(page.records.len());
    for (id, record) in page.positions.into_iter().zip(page.records) {
        if record.len() > MAX_RECORD {
            return Err(Error::SizeLimitExceeded("private Session record"));
        }
        e.array(2).uint(id).bytes(&record);
    }
    put_locators(&mut e, &page.hints);
    let wire = e.finish();
    if wire.len() + 4 > MAX_PAGE {
        return Err(Error::SizeLimitExceeded("private Session page"));
    }
    let removal = page
        .removal_generation
        .ok_or(Error::Profile("private Session authorization missing"))?;
    Authority { removal, trust }
        .write_until(store, room, page.expiring, write_frame(send, &wire))
        .await?;
    send.finish()
        .map_err(|_| Error::Unreachable("private Session answer closed"))
}

/// Ask one page and receive its bounded answer (at most `MAX_PAGE`) in the connection's own
/// memory: no shared admission is held while the peer answers (`history_stream::private`).
pub(crate) async fn pull(conn: &VoxConnection, ask: &Ask) -> Result<Vec<u8>> {
    let (mut send, mut recv) = open_typed(conn, StreamKind::Session).await?;
    write_frame(&mut send, &ask.wire()?).await?;
    send.finish()
        .map_err(|_| Error::Unreachable("private Session request closed"))?;
    read_frame(&mut recv, MAX_PAGE - 4)
        .await?
        .ok_or(Error::MalformedBundle("private Session answer missing"))
}

/// Check a received answer against its ask, under the capacity the loop admitted for checking
/// it and for its later room/store application.
pub(crate) fn read_page(ask: Ask, bytes: &[u8], charge: BufferCharge) -> Result<Page> {
    let mut d = Decoder::new(bytes);
    let shape = (d.array()?, d.uint()?);
    #[cfg(feature = "authority-candidate")]
    let current = match (&ask.query, shape) {
        (query, (7, 3)) if query.selected() => Some(current::View::read(&mut d)?),
        (query, _) if query.selected() => {
            return Err(Error::MalformedBundle("missing current Session view"))
        }
        (_, (6, 2)) => None,
        _ => return Err(Error::MalformedBundle("private Session answer version")),
    };
    #[cfg(not(feature = "authority-candidate"))]
    if shape != (6, 2) {
        return Err(Error::MalformedBundle("private Session answer version"));
    }
    let cursor = Cursor {
        incarnation: digest(&mut d)?,
        after: d.uint()?,
    };
    let more = match d.uint()? {
        0 => false,
        1 => true,
        _ => return Err(Error::MalformedBundle("private Session continuation")),
    };
    let count = d.array()?;
    if count > PAGE_RECORDS {
        return Err(Error::SizeLimitExceeded("private Session page"));
    }
    let mut records = Vec::with_capacity(count);
    let mut positions = Vec::with_capacity(count);
    for _ in 0..count {
        if d.array()? != 2 {
            return Err(Error::MalformedBundle("private Session record locator"));
        }
        positions.push(d.uint()?);
        let record = d.bytes()?;
        if record.len() > MAX_RECORD {
            return Err(Error::SizeLimitExceeded("private Session record"));
        }
        records.push(record.to_vec());
    }
    let hints = read_locators(&mut d)?;
    d.finish()?;
    if ask.query.archive() && cursor.incarnation != ask.cursor.incarnation {
        return Err(Error::MalformedBundle("private history donor changed"));
    }
    match &ask.query {
        #[cfg(feature = "authority-candidate")]
        Query::Current {
            through, resume, ..
        } => {
            let v = current
                .as_ref()
                .ok_or(Error::MalformedBundle("missing current Session view"))?;
            if cursor != *through
                || !hints.is_empty()
                || more == v.next.is_empty()
                || (more && *resume == v.next)
                || positions.iter().any(|id| *id == 0 || *id > through.after)
            {
                return Err(Error::MalformedBundle("current Session page binding"));
            }
        }
        #[cfg(feature = "authority-candidate")]
        Query::Reconcile { through, .. } => {
            let view = current.as_ref().ok_or(Error::MalformedBundle(
                "missing Session reconciliation view",
            ))?;
            if cursor != *through
                || more
                || !view.next.is_empty()
                || !hints.is_empty()
                || records.len() > current::RECONCILE_RECORDS
                || positions.iter().any(|id| *id == 0 || *id > through.after)
            {
                return Err(Error::MalformedBundle(
                    "Session reconciliation page binding",
                ));
            }
        }
        Query::LiveTail { through } => {
            // Either the anchored window (the cursor is the anchor asked for) or the donor's
            // no-result answer, which echoes the reader's own cursor and carries nothing.
            let anchored = cursor == *through;
            let echoed = cursor == ask.cursor && records.is_empty() && !more;
            if !(anchored || echoed)
                || !hints.is_empty()
                || (cursor.incarnation == ask.cursor.incarnation && cursor.after < ask.cursor.after)
                || positions.iter().any(|id| {
                    *id == 0 || *id > cursor.after || cursor.after - *id >= PAGE_RECORDS as u64
                })
                || positions.windows(2).any(|p| p[0] >= p[1])
            {
                return Err(Error::MalformedBundle("private live tail binding"));
            }
        }
        Query::ArchiveInventory { lo, hi, before } => {
            if !records.is_empty()
                || cursor.after < *lo
                || cursor.after > *before
                || hints
                    .iter()
                    .any(|p| p.id < *lo || p.id > *hi || p.id >= *before)
                || hints.windows(2).any(|p| p[0].id >= p[1].id)
            {
                return Err(Error::MalformedBundle("private history inventory binding"));
            }
        }
        Query::ArchiveRecords {
            positions: wanted, ..
        } => {
            if !hints.is_empty()
                || records.is_empty()
                || records.len() > wanted.len()
                || more != (records.len() < wanted.len())
                || positions.last().copied() != Some(cursor.after)
                || positions
                    .iter()
                    .zip(&records)
                    .zip(wanted)
                    .any(|((id, wire), want)| {
                        *id != want.id || Record::read(wire).map_or(true, |r| r.hash() != want.hash)
                    })
            {
                return Err(Error::MalformedBundle("private history body selection"));
            }
        }
    }
    Ok(Page {
        revision: ask.revision,
        removal_generation: None,
        #[cfg(feature = "authority-candidate")]
        current,
        query: ask.query,
        cursor,
        more,
        records,
        positions,
        hints,
        expiring: None,
        charge,
    })
}
