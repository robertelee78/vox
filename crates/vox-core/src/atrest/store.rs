//! The local content store: content-addressed dedup (layer 1 adjacency) and the
//! per-channel SEK-encrypted **segment** store (layer 2) (ADR-010 §"Two distinct
//! encryption layers", §"Local at-rest encryption").
//!
//! ## Layer separation (do not conflate)
//! - **Content encryption is layer 1 (shared), already done by M4/M6.** Each
//!   payload is encrypted *once, by its author* under a Sender-Key-derived content
//!   key with a fresh random nonce (ADR-006). M8 does **not** re-encrypt content.
//!   What M8 adds at this layer is only the **content-addressed object store**:
//!   the author's exact `(nonce ‖ ciphertext)` object is content-addressed by
//!   `CID = SHA-256(object)` and de-duplicated **by identical bytes** — never by
//!   deterministic/convergent encryption (which ADR-010 explicitly rejects because
//!   it leaks plaintext equality). Two members storing the byte-identical author
//!   object share one CID; a different author nonce yields a different object and a
//!   different CID.
//! - **Local at-rest encryption is layer 2 (the double-lock).** The per-channel
//!   local store — log DB, decrypted plaintext/index caches, and per-channel key
//!   material — is encrypted at rest under the channel SEK
//!   ([`crate::atrest::sek::Sek`]), AEAD per **segment** with a fresh random nonce.
//!   This is strictly local; it does not touch the wire/log format, so it cannot
//!   break dedup or replication. Plaintext caches live *inside* a sealed segment,
//!   never written unencrypted (ADR-010 §"App-lock and memory hygiene").
//!
//! ## Why segments, not whole-store
//! AEAD per segment lets the store seal/open independent units (a key-material
//! blob, an index page, a plaintext cache page) without rewriting the whole DB,
//! and gives each its own nonce so no `(SEK, nonce)` pair repeats. The store does
//! not impose a record schema on a segment — callers put their own canonical bytes
//! in — but every segment is bound by AEAD AAD to its `kind` and `segment_id`, so a
//! sealed key-material segment can never be opened as if it were a cache page, and
//! a segment cannot be moved to another slot.

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit};
use zeroize::{Zeroize, Zeroizing};

use crate::atrest::sek::{Sek, NONCE_LEN, TAG_LEN};
use crate::error::{Error, Result};
use crate::hash::{sha256, Digest32};
use crate::identity::rng::random_array;

/// A content identifier: `SHA-256` of the exact author object
/// `(nonce ‖ ciphertext)` (ADR-010 §"content-addressing"). Dedup is by equality
/// of this digest, i.e. by identical bytes.
pub type Cid = Digest32;

/// Compute the CID of an author content object: `SHA-256(nonce ‖ ciphertext)`.
///
/// The argument is the **exact byte object the author produced and replicated**
/// (ADR-006/008) — Vox does not re-encrypt it. Identical objects hash to the same
/// CID (dedup); any difference (including a different author nonce) changes it.
#[must_use]
pub fn content_id(object: &[u8]) -> Cid {
    sha256(object)
}

/// The kind of a SEK-encrypted store segment. Bound into the AEAD AAD so kinds are
/// not interchangeable at rest (a key-material blob cannot be opened as a cache).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SegmentKind {
    /// A page of the log database (skeletons + retained payloads).
    LogDb,
    /// The node-wide trust keyring (ADR-020 §3): which identities this node has
    /// decided to trust, and the petname it calls each of them. Sealed because it
    /// records *who you talk to*, which a stolen disk should not yield.
    Trust,
    /// A decrypted **plaintext** cache page — must only ever exist inside a sealed
    /// segment (ADR-010 forbids unencrypted plaintext caches at rest).
    PlaintextCache,
    /// An index page (search / by-author / by-time indexes).
    Index,
    /// Per-channel key material at rest: sender keys, received SKDMs, and the SEK
    /// *wrap* itself (ADR-010 §"per-channel key material ... the SEK wrap itself").
    KeyMaterial,
    /// The identity's prekey ring (signed prekeys + one-time pool, ADR-002 §2),
    /// sealed under a key derived from the identity factor alone
    /// ([`crate::node::prekeys`], ADR-016 M14.3).
    PrekeyRing,
    /// Authenticated legacy Session subtype evidence, scoped to one room (#804).
    SessionClassification,
    /// Drive-authorized Session wire and cache, independent of the public log (SA-7).
    PrivateSession,
    /// Encrypted entry locators, B-tree pages and their atomic publication directory.
    EntryIndex,
    /// Unpublished wire entries, including unsigned checkpoint suffixes.
    ProvisionalLog,
    /// Sealed Session locators, projection descriptors and metadata part coordinates.
    SessionIndex,
    /// Sealed governance locators, causal facts and checked evaluation work.
    GovernanceIndex,
    /// Node-identity-sealed activity accepted before its room can append it.
    SessionIngress,
    /// Sealed current attention obligations and exact recipient receipts.
    SessionAttention,
    /// One explicit node-wide archive demand and its bounded provisional body pages.
    HistoryDemand,
    /// Exact original signed sender releases, indexed independently of history publication.
    ReceiverReleases,
    /// Bounded own-author receiver slot overrides, bound to the sealed base receiver map.
    ReceiverStates,
    /// Root-signed own-author historical sender releases, indexed by epoch and chain.
    OwnHistoricalKeys,
    /// Original signed private permission and key controls, including unacknowledged
    /// deliveries. Primary state, never a rebuildable Session projection.
    PrivateControl,
}

impl SegmentKind {
    /// The stable AAD tag for this kind.
    const fn aad_tag(self) -> &'static [u8] {
        match self {
            SegmentKind::LogDb => b"vox/seg/log-db/v1",
            SegmentKind::PlaintextCache => b"vox/seg/plaintext-cache/v1",
            SegmentKind::Index => b"vox/seg/index/v1",
            SegmentKind::KeyMaterial => b"vox/seg/key-material/v1",
            SegmentKind::PrekeyRing => b"vox/seg/prekey-ring/v1",
            SegmentKind::Trust => b"vox/seg/trust-keyring/v1",
            SegmentKind::SessionClassification => b"vox/seg/session-classification/v1",
            SegmentKind::PrivateSession => b"vox/seg/private-session/v1",
            SegmentKind::EntryIndex => b"vox/seg/entry-index/v1",
            SegmentKind::ProvisionalLog => b"vox/seg/provisional-log/v1",
            SegmentKind::SessionIndex => b"vox/seg/session-index/v1",
            SegmentKind::GovernanceIndex => b"vox/seg/governance-index/v1",
            SegmentKind::SessionIngress => b"vox/seg/session-ingress/v1",
            SegmentKind::SessionAttention => b"vox/seg/session-attention/v1",
            SegmentKind::HistoryDemand => b"vox/seg/history-demand/v1",
            SegmentKind::ReceiverReleases => b"vox/seg/receiver-releases/v1",
            SegmentKind::ReceiverStates => b"vox/seg/receiver-states/v1",
            SegmentKind::OwnHistoricalKeys => b"vox/seg/own-historical-keys/v1",
            SegmentKind::PrivateControl => b"vox/seg/private-control/v1",
        }
    }
}

/// A sealed store segment: `nonce ‖ AES-256-GCM(SEK, nonce, plaintext)` with AAD
/// binding the segment's `kind` and `segment_id`. Only sealed segments are written
/// to disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedSegment {
    /// The AES-256-GCM nonce.
    pub nonce: [u8; NONCE_LEN],
    /// `AES-256-GCM(SEK, nonce, plaintext)` (ciphertext + 16-byte tag).
    pub ciphertext: Vec<u8>,
}

/// Build the AEAD AAD for a segment: `kind_tag ‖ segment_id(8 BE)`. Binding the id
/// pins a sealed segment to its slot (it cannot be relocated/replayed into another
/// id), and binding the kind keeps kinds non-interchangeable.
fn segment_aad(kind: SegmentKind, segment_id: u64) -> Vec<u8> {
    let tag = kind.aad_tag();
    let mut aad = Vec::with_capacity(tag.len() + 8);
    aad.extend_from_slice(tag);
    aad.extend_from_slice(&segment_id.to_be_bytes());
    aad
}

/// **Seal** a plaintext segment under the SEK (ADR-010 layer 2). A fresh random
/// nonce is sampled; the segment is bound to `(kind, segment_id)` via AAD.
///
/// Callers pass already-canonical plaintext bytes (e.g. a serialized cache page or
/// a serialized key-material blob). The returned [`SealedSegment`] is the only form
/// written at rest.
pub fn seal_segment(
    sek: &Sek,
    kind: SegmentKind,
    segment_id: u64,
    plaintext: &[u8],
) -> Result<SealedSegment> {
    // `key_bytes()` returns `Err(AtRestLocked)` if the app has been locked, so a
    // seal cannot proceed under an invalidated SEK (ADR-010 app-lock enforcement).
    let key = sek.key_bytes()?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| Error::AtRestUnlockFailed)?;
    let nonce = random_array::<NONCE_LEN>()?;
    let aad = segment_aad(kind, segment_id);
    let ct = cipher
        .encrypt(
            &nonce.into(),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| Error::AtRestUnlockFailed)?;
    Ok(SealedSegment {
        nonce,
        ciphertext: ct,
    })
}

/// **Open** a segment sealed by [`seal_segment`]. The same `(kind, segment_id)`
/// must be supplied; a mismatch (or a wrong SEK, or tamper) fails with
/// [`Error::AtRestUnlockFailed`] — so a segment cannot be opened as the wrong kind
/// or in the wrong slot.
///
/// The plaintext is exactly what the at-rest double-lock protects, so it is
/// returned in a [`Zeroizing`] buffer (wiped on drop) rather than a bare `Vec`.
pub fn open_segment(
    sek: &Sek,
    kind: SegmentKind,
    segment_id: u64,
    sealed: &SealedSegment,
) -> Result<Zeroizing<Vec<u8>>> {
    if sealed.ciphertext.len() < TAG_LEN {
        return Err(Error::MalformedAtRest("segment ciphertext too short"));
    }
    // Post-lock open fails with `AtRestLocked` until re-auth (ADR-010).
    let key = sek.key_bytes()?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| Error::AtRestUnlockFailed)?;
    let aad = segment_aad(kind, segment_id);
    cipher
        .decrypt(
            &sealed.nonce.into(),
            Payload {
                msg: &sealed.ciphertext,
                aad: &aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| Error::AtRestUnlockFailed)
}

/// Serialize a [`SealedSegment`] to canonical CBOR (array of 3:
/// `[version, nonce, ciphertext]`).
#[must_use]
pub fn sealed_segment_to_vec(seg: &SealedSegment) -> Vec<u8> {
    use crate::cbor::Encoder;
    let mut e = Encoder::new();
    e.array(3).uint(1).bytes(&seg.nonce).bytes(&seg.ciphertext);
    e.finish()
}

/// Parse a [`SealedSegment`] from canonical CBOR produced by
/// [`sealed_segment_to_vec`].
pub fn sealed_segment_from_slice(buf: &[u8]) -> Result<SealedSegment> {
    let (nonce, ciphertext) = sealed_segment_parts(buf)?;
    Ok(SealedSegment {
        nonce,
        ciphertext: ciphertext.to_vec(),
    })
}

/// Borrow the authenticated segment framing without copying a potentially large body.
/// A nonce is only an immutable-object fence; it grants no decryption or permission.
pub(crate) fn sealed_segment_parts(buf: &[u8]) -> Result<([u8; NONCE_LEN], &[u8])> {
    use crate::cbor::Decoder;
    let mut d = Decoder::new(buf);
    if d.array().map_err(Error::from)? != 3 {
        return Err(Error::MalformedAtRest("sealed segment arity"));
    }
    if d.uint().map_err(Error::from)? != 1 {
        return Err(Error::MalformedAtRest("sealed segment version"));
    }
    let nonce: [u8; NONCE_LEN] = d
        .bytes()
        .map_err(Error::from)?
        .try_into()
        .map_err(|_| Error::MalformedAtRest("sealed segment nonce length"))?;
    let ciphertext = d.bytes().map_err(Error::from)?;
    d.finish().map_err(Error::from)?;
    Ok((nonce, ciphertext))
}

/// A stored content object together with its CID (ADR-010 layer-1 adjacency). The
/// `object` is the author's exact `(nonce ‖ ciphertext)` bytes — already encrypted
/// by M4/M6; M8 only addresses and dedups it.
#[derive(Clone)]
pub struct ContentObject {
    cid: Cid,
    object: Vec<u8>,
}

impl ContentObject {
    /// Wrap an author content object, computing its CID.
    #[must_use]
    pub fn new(object: Vec<u8>) -> Self {
        let cid = content_id(&object);
        Self { cid, object }
    }

    /// The content id.
    #[must_use]
    pub fn cid(&self) -> &Cid {
        &self.cid
    }

    /// The exact author object bytes.
    #[must_use]
    pub fn object(&self) -> &[u8] {
        &self.object
    }

    /// Whether two objects de-duplicate (identical bytes ⇒ identical CID).
    #[must_use]
    pub fn dedups_with(&self, other: &ContentObject) -> bool {
        self.cid == other.cid
    }
}

impl Drop for ContentObject {
    fn drop(&mut self) {
        // The object is ciphertext (already encrypted by M4/M6), not a raw secret,
        // but wiping local copies is cheap defense-in-depth and matches the
        // crate's "leave nothing in freed memory" posture.
        self.object.zeroize();
    }
}
