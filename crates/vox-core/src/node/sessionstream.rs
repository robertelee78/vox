//! Private Session records, independent of the room DAG (ADR-031 SA-7).
//!
//! A record is root-signed as well as sealed by the drive chain. The outer signature permits
//! verification after a one-use decryption key has been consumed; it never grants permission.
//! Stream 13 is negotiated before any record bytes, so older peers refuse it without seeing an
//! unfamiliar room-log entry. Pages are bounded; the store's incarnation makes cursors safe
//! across reopen, retention and replay. Every page is authorized again by the serving node.

use std::future::Future;

use quinn::SendStream;

use crate::cbor::{Decoder, Encoder};
use crate::error::{Error, Result};
use crate::group::message::{GroupMessage, PrivateMessage};
use crate::hash::{sha256, Digest32, COMPOSITE_SIG_LEN};
use crate::identity::composite::{CompositePublicKey, CompositeSignature, RootSigner};
use crate::log::entry::Entry;
use crate::node::history_budget::BufferCharge;
use crate::transport::framing::write_frame;

pub(crate) mod scoped;

const DOMAIN: &[u8] = b"vox/private-session/v1";
const COMPACT_DOMAIN: &[u8] = b"vox/private-session/v3";
const POLICY_DOMAIN: &[u8] = b"vox/private-session/v4";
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
    Policy(Box<CompositeSignature>),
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

    fn policy_signing_input(room: &Digest32, message: &PrivateMessage) -> Vec<u8> {
        let mut e = Encoder::new();
        e.array(2).bytes(room).bytes(&message.wire());
        let mut bytes = POLICY_DOMAIN.to_vec();
        bytes.extend(e.finish());
        bytes
    }

    pub fn new(signer: &dyn RootSigner, room: Digest32, message: PrivateMessage) -> Result<Self> {
        if !message.is_compact()
            || message.header.author_id != signer.fingerprint()
            || message.header.channel_id != crate::node::drive::policy_drive_channel(&room)
        {
            return Err(Error::MalformedBundle("private Session binding"));
        }
        let signature = signer.sign(&Self::policy_signing_input(&room, &message))?;
        Ok(Self {
            room,
            message,
            proof: Proof::Policy(Box::new(signature)),
        })
    }

    /// This mode is authenticated only after `verify` succeeds.
    pub(crate) fn uses_private_policy(&self) -> bool {
        matches!(&self.proof, Proof::Policy(_))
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
            Proof::Policy(signature) => {
                e.array(4)
                    .uint(4)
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
            (4, 4) => {
                let room = digest(&mut d)?;
                let message = PrivateMessage::read_compact(d.bytes()?)?;
                let signature: [u8; COMPOSITE_SIG_LEN] = d
                    .bytes()?
                    .try_into()
                    .map_err(|_| Error::InvalidSignatureEncoding)?;
                Self {
                    room,
                    message,
                    proof: Proof::Policy(Box::new(CompositeSignature::from_bytes(&signature)?)),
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
        let channel = if self.uses_private_policy() {
            crate::node::drive::policy_drive_channel(room)
        } else {
            crate::node::drive::drive_channel(room)
        };
        if &self.room != room
            || self.message.header.author_id != key.fingerprint()
            || self.message.header.channel_id != channel
        {
            return Err(Error::MalformedBundle("private Session binding"));
        }
        match &self.proof {
            Proof::Private(signature) => {
                key.verify(&Self::signing_input(room, &self.message), signature)
            }
            Proof::Policy(signature) => {
                key.verify(&Self::policy_signing_input(room, &self.message), signature)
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
            Proof::Private(_) | Proof::Policy(_) => sha256(&self.wire()),
            Proof::Legacy(entry) => entry.entry_hash(),
        }
    }
    pub(crate) fn legacy_entry(&self) -> Option<&Entry> {
        match &self.proof {
            Proof::Legacy(entry) => Some(entry),
            Proof::Private(_) | Proof::Policy(_) => None,
        }
    }

    pub fn legacy_claimed_ms(&self) -> Option<u64> {
        match &self.proof {
            Proof::Legacy(entry) => Some(entry.skeleton.claimed_ms),
            Proof::Private(_) | Proof::Policy(_) => None,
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

fn digest(d: &mut Decoder<'_>) -> Result<Digest32> {
    d.bytes()?
        .try_into()
        .map_err(|_| Error::MalformedBundle("private Session digest"))
}

/// What a write of private Session information was decided under: the room's removal
/// generation and `trust`, the keyring incarnation of the Drive holders that decided it (a
/// Drive withdrawal commits a new one). One check for every such write: a served page
/// (`answer`) and a Have's private section (`history_stream::pull`).
#[derive(Clone, Copy)]
pub(crate) struct Authority {
    pub(crate) removal: u64,
    pub(crate) trust: Option<[u8; crate::atrest::sek::NONCE_LEN]>,
    /// Exact original Current state/denial under which this one author's bytes
    /// were prepared. None belongs only to the obsolete global-cursor protocol.
    pub(crate) author_policy: Option<crate::node::channel::private_policy::PolicyStamp>,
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
    pub(crate) async fn write_until<T>(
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
                if let Some(expected) = self.author_policy {
                    if store.get_segment_nonce(
                        room,
                        crate::atrest::store::SegmentKind::PrivateControl,
                        expected.id,
                    )? != Some(expected.nonce)
                    {
                        return Err(Error::StreamRefused("private author policy changed"));
                    }
                } else {
                    return Err(Error::StreamRefused("obsolete private protocol"));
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

/// A revision-3 answer uses the same physical emission and expiry checks as every
/// private page, but its coordinates and permission stamp belong to one author only.
pub(crate) async fn answer_scoped(
    send: &mut SendStream,
    page: scoped::Page,
    store: &crate::node::store::Store,
    authority: Authority,
    expiring: Option<Expiring>,
    charge: BufferCharge,
) -> Result<()> {
    let _charge = charge;
    let room = page.room;
    let wire = page.wire()?;
    authority
        .write_until(store, &room, expiring, write_frame(send, &wire))
        .await?;
    send.finish()
        .map_err(|_| Error::Unreachable("private scoped answer closed"))
}
