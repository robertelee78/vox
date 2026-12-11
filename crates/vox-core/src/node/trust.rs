//! ADR-020 §3 — the node-wide **trust keyring**: which identities this node has
//! decided to trust, and the petname it calls each of them.
//!
//! ## Why this exists
//!
//! ADR-007 makes reading a member a deliberate act, taken **per sender**. That is
//! right for people and fatal for agents: five agent identities is twenty manual
//! approvals, with nobody at the keyboard to give them.
//!
//! A genesis "open room" flag was designed for this and **rejected**. The keyring
//! is the decider's answer and it is better on three counts: no wire change, no
//! immutable genesis decision, and it is reversible. Consent is still *delivered*
//! per room — an SKDM is a sender key for one room's log, and there is no way
//! around that — but the **decision** is per identity. Trusting an agent once
//! therefore covers every room shared with it, now and in future.
//!
//! ## The escalation it closes
//!
//! A room cannot be joined without the passphrase
//! ([`ChannelState::join_channel_from_sealed`](crate::node::channel::ChannelState::join_channel_from_sealed)
//! takes a channel secret sealed through Argon2id). But **admission is not joining**:
//! [`admit_author`](crate::node::channel::ChannelState::admit_author) is a *log*
//! fact, and `nat::service` admits a member-bundle record for an author this node
//! does not know when a peer it *does* know publishes it — deliberate vouching, so
//! members learn of each other without meeting.
//!
//! Vouching is harmless under per-sender consent. It becomes an escalation only if
//! auto-consent keys on "admitted author", which the rejected genesis flag would
//! have done: one compromised member could vouch a stranger onto the board and
//! hand it the room. Keyed on the keyring instead, a vouched stranger is not in the
//! keyring and reads **nothing**, however it came to be admitted.
//!
//! ## Petnames
//!
//! The name is local, chosen by this operator, and binds to a fingerprint — a
//! petname. Nothing is looked up, nothing is registered, and two nodes may call the
//! same identity different things without disagreeing about *who* it is, because
//! the fingerprint is the identity and the name is only how this node says it.
//!
//! ## At rest
//!
//! Sealed under a key derived from the vault's `self_seed` ([`TRUST_SEK_INFO`],
//! [`crate::atrest::seal`]), which only the identity passphrase releases. It used to be
//! derived from the Ed25519 `id_proof`, which a quantum adversary can compute from the
//! public key (V210-40, #214). Two consequences, both intended: a stolen disk yields no
//! trust graph without the identity passphrase, and
//! **trust operations require an unlocked identity** — which is correct, since
//! deciding whom to trust is an identity-level act. The sealed blob is then kept in
//! the store's public metadata table, which stays honest: ciphertext is a public
//! fact.

use std::collections::{BTreeMap, BTreeSet};

use crate::atrest::sek::{Sek, NONCE_LEN};
use crate::atrest::store::{open_segment, seal_segment, SealedSegment, SegmentKind};
use crate::cbor::{Decoder, Encoder};
use crate::error::{Error, Result};
use crate::hash::Digest32;
use crate::identity::composite::RootSigner;
use crate::node::store::Store;

/// HKDF label for the keyring's sealing key, taken over `self_seed`.
pub const TRUST_SEK_INFO: &[u8] = b"vox/trust-keyring-sek/v2";

/// Domain-separated context the identity factor is taken over. A fixed value
/// because the keyring is node-wide: it belongs to no channel.
pub const TRUST_CONTEXT_LABEL: &[u8] = b"vox/trust-keyring-context/v1";

/// The metadata key the sealed keyring is stored under.
pub const TRUST_META_KEY: &str = "trust";

/// Only slot; the keyring is a single blob.
pub const TRUST_SEGMENT_ID: u64 = 0;

/// Version 4 keeps manual removals alongside grants, so local trust never undoes a removal
/// after a restart (ADR-031 LT-6). Versions 2 and 3 remain readable without changing grants.
const KEYRING_VERSION: u64 = 4;

/// The version with capabilities but without local-trust removal history.
const KEYRING_VERSION_CAPABILITIES: u64 = 3;

/// The version before the capability: read, never written.
const KEYRING_VERSION_READ_ONLY: u64 = 2;

/// What a keyring entry grants (ADR-028 K-14): **read**, what trust has meant since ADR-020 §3,
/// or **read + drive**, which adds what ADR-029 §3 lets a member do with this node's Sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, PartialOrd, Ord)]
pub enum Capability {
    /// Read only. The default when trusting (K-16).
    #[default]
    Read,
    /// Read, and drive this node's Sessions.
    ReadDrive,
}

impl Capability {
    /// How every client says it: `read` or `read + drive`.
    #[must_use]
    pub fn words(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::ReadDrive => "read + drive",
        }
    }

    /// How `--json` says it: `read` or `read+drive`.
    #[must_use]
    pub fn json(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::ReadDrive => "read+drive",
        }
    }

    /// The capability `--json` or a wire value names, if any.
    #[must_use]
    pub fn from_json(s: &str) -> Option<Self> {
        match s {
            "read" => Some(Self::Read),
            "read+drive" => Some(Self::ReadDrive),
            _ => None,
        }
    }

    /// Whether it carries drive.
    #[must_use]
    pub fn drive(self) -> bool {
        self == Self::ReadDrive
    }
}

/// Most identities one node will ever trust. A bound, not a target: it keeps a
/// corrupt or hostile blob from forcing an unbounded allocation on load.
pub const MAX_TRUSTED: usize = 1024;

/// **For proofs only.** When set to a number below [`MAX_TRUSTED`], [`Keyring::trust_with`] refuses
/// past that many identities instead, through the same refusal: R36's proof shows a full keyring's
/// message without 1,100 production-Argon2id `trust add`s first (#85). Nothing a person runs sets
/// it; unset, nothing changes. Not compiled in without the `test-knobs` feature (V210-105).
#[cfg(feature = "test-knobs")]
pub const TEST_KEYRING_CAP_ENV: &str = "VOX_TEST_KEYRING_CAP";

/// How many identities [`Keyring::trust_with`] takes: [`MAX_TRUSTED`], or the test-only
/// `VOX_TEST_KEYRING_CAP` when it names fewer.
#[must_use]
pub fn trust_cap() -> usize {
    #[cfg(feature = "test-knobs")]
    if let Some(cap) = std::env::var(TEST_KEYRING_CAP_ENV)
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
    {
        return cap.min(MAX_TRUSTED);
    }
    MAX_TRUSTED
}

/// [`trust_cap`] as a person reads it, with thousands grouped: `1,024`. A refusal that names the
/// cap names the one in force, so a test build's lowered cap is never reported as 1,024 (#85).
#[must_use]
pub fn trust_cap_words() -> String {
    let digits = trust_cap().to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// Longest petname. Long enough for `codex@some-long-hostname`, short enough that
/// a name cannot be used to smuggle a payload into a operator's terminal.
pub const MAX_PETNAME: usize = 64;

/// The sealing key for this identity's keyring.
pub fn trust_sek(signer: &dyn RootSigner) -> Result<Sek> {
    crate::atrest::seal::sek(signer, TRUST_SEK_INFO)
}

/// This node's trusted identities, each with the petname this node calls it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Keyring {
    entries: BTreeMap<Digest32, String>,
    /// Identities a build before v0.4.31 trusted with older history (keyring column 1). Nothing
    /// releases older history to them: the forward-only migration (R9) reads this to keep each
    /// one's post-trust catch-up, and it is cleared once every stored room has migrated.
    legacy_full: BTreeSet<Digest32>,
    /// The identities trusted with drive (ADR-028 K-14); everyone else has [`Capability::Read`].
    drive: BTreeSet<Digest32>,
    /// A person's removals and explicit read-only choices forbid automatic local widening.
    /// Kept in the same sealed write as the keyring, independently of decision-log retention.
    local_removals: BTreeSet<Digest32>,
    /// Older roots import the still-retained removal decisions before automatic trust runs.
    local_history_imported: bool,
    /// Entries a phone approval on this computer granted (ADR-057 IO-17): the approval's
    /// generation and whether the entry already held read before (the baseline a withdrawal
    /// restores). Written in the same sealed write as the grant; any other change of the entry
    /// clears it, so the entry is then its person's. Local to this node; it never travels.
    phone_origins: BTreeMap<Digest32, (u64, bool)>,
}

impl Keyring {
    /// An empty keyring — trusting nobody, which is the correct default.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Trust `fingerprint`, calling it `petname`. Re-trusting an identity renames
    /// it rather than adding a second entry: a fingerprint is the identity, so it
    /// can only be in the keyring once.
    ///
    /// The petname must be non-empty, at most [`MAX_PETNAME`] bytes, and free of
    /// control characters — it is displayed in a terminal and used to address
    /// members by name.
    pub fn trust(&mut self, fingerprint: Digest32, petname: &str) -> Result<()> {
        let capability = self.capability(&fingerprint).unwrap_or_default();
        self.trust_as(fingerprint, petname, capability)
    }

    /// [`Keyring::trust`], choosing what the entry grants (ADR-028 K-14). Re-trusting
    /// replaces the choice.
    pub fn trust_as(
        &mut self,
        fingerprint: Digest32,
        petname: &str,
        capability: Capability,
    ) -> Result<()> {
        let name = petname.trim();
        if name.is_empty() || name.len() > MAX_PETNAME {
            return Err(Error::SizeLimitExceeded("petname length"));
        }
        if name.chars().any(char::is_control) {
            return Err(Error::MalformedGovernance("petname control character"));
        }
        if !self.entries.contains_key(&fingerprint) && self.entries.len() >= trust_cap() {
            return Err(Error::SizeLimitExceeded("trusted identities"));
        }
        self.entries.insert(fingerprint, name.to_owned());
        self.local_removals.remove(&fingerprint);
        self.phone_origins.remove(&fingerprint);
        match capability {
            Capability::ReadDrive => self.drive.insert(fingerprint),
            Capability::Read => self.drive.remove(&fingerprint),
        };
        Ok(())
    }

    /// Change what a trusted entry grants. Returns whether `fingerprint` is trusted; an entry
    /// that is not is left alone.
    pub fn set_capability(&mut self, fingerprint: &Digest32, capability: Capability) -> bool {
        if !self.entries.contains_key(fingerprint) {
            return false;
        }
        self.phone_origins.remove(fingerprint);
        match capability {
            Capability::ReadDrive => {
                self.local_removals.remove(fingerprint);
                self.drive.insert(*fingerprint)
            }
            Capability::Read => {
                self.local_removals.insert(*fingerprint);
                self.drive.remove(fingerprint)
            }
        };
        true
    }

    /// What the entry for `fingerprint` grants; `None` when it is not in the keyring.
    #[must_use]
    pub fn capability(&self, fingerprint: &Digest32) -> Option<Capability> {
        self.entries.contains_key(fingerprint).then(|| {
            if self.drive.contains(fingerprint) {
                Capability::ReadDrive
            } else {
                Capability::Read
            }
        })
    }

    /// Whether `fingerprint` is trusted with drive (ADR-028 K-14, ADR-029 §3).
    #[must_use]
    pub fn has_drive(&self, fingerprint: &Digest32) -> bool {
        self.entries.contains_key(fingerprint) && self.drive.contains(fingerprint)
    }

    /// The identities a build before v0.4.31 trusted with older history ([`Self::legacy_full`]
    /// field): what the forward-only migration reads.
    #[must_use]
    pub fn legacy_full(&self) -> &BTreeSet<Digest32> {
        &self.legacy_full
    }

    /// Clear every legacy full-history flag: column 1 is written 0 from then on. Called only
    /// once every stored room holds the forward-only migration marker. Returns whether any was
    /// set.
    pub fn clear_legacy_full(&mut self) -> bool {
        let any = !self.legacy_full.is_empty();
        self.legacy_full.clear();
        any
    }

    /// Stop trusting `fingerprint`. Returns whether it was trusted.
    ///
    /// **This is the ring edit only.** Removal must also *change the lock* —
    /// rotate this identity's sender key and re-key everyone still in the ring, in
    /// every room shared with the removed party — which the node does around this
    /// call (`Node::change_the_lock_against`). The two are separate because the
    /// ring is local and the rotation is a network act: the ring edit lands
    /// unconditionally, the re-keys are best-effort and retried on the tick.
    ///
    /// What rotation can and cannot buy, stated plainly: read access is a sender
    /// key already handed over, so removal cannot take back what the removed party
    /// has. It stops them reading what comes *next*. ADR-007's enforcement honesty
    /// applies and nothing here can say otherwise.
    pub fn untrust(&mut self, fingerprint: &Digest32) -> bool {
        self.legacy_full.remove(fingerprint);
        self.drive.remove(fingerprint);
        self.phone_origins.remove(fingerprint);
        let removed = self.entries.remove(fingerprint).is_some();
        if removed {
            self.local_removals.insert(*fingerprint);
        }
        removed
    }

    /// Identities a manual removal or read-only choice has blacklisted from automatic local trust.
    #[must_use]
    pub fn local_removals(&self) -> &BTreeSet<Digest32> {
        &self.local_removals
    }

    /// Undo the blacklisting [`Self::untrust`] and [`Self::set_capability`] record, for a change
    /// the daemon made rather than the node's person (a phone approval's grant withdrawn).
    pub fn forget_local_removal(&mut self, fingerprint: &Digest32) {
        self.local_removals.remove(fingerprint);
    }

    /// The phone approval that granted this entry, and the baseline before it: `(generation,
    /// held read before)`. `None` for an entry its person made or changed.
    #[must_use]
    pub fn phone_origin(&self, fingerprint: &Digest32) -> Option<(u64, bool)> {
        self.phone_origins.get(fingerprint).copied()
    }

    /// Mark an entry just granted by a phone approval, in the grant's own transaction.
    pub fn set_phone_origin(&mut self, fingerprint: Digest32, generation: u64, had_read: bool) {
        if self.entries.contains_key(&fingerprint) {
            self.phone_origins
                .insert(fingerprint, (generation, had_read));
        }
    }

    /// Computer policy adopting an entry the approval granted with the capability it already
    /// has (ADR-035 CT-4): the entry is the policy's from that write on.
    pub fn forget_phone_origin(&mut self, fingerprint: &Digest32) {
        self.phone_origins.remove(fingerprint);
    }

    /// Whether the retained decision history has already been imported.
    #[must_use]
    pub fn local_history_imported(&self) -> bool {
        self.local_history_imported
    }

    /// Preserve older manual removals before enabling automatic trust. An existing grant means
    /// the person added that identity back; it is never withdrawn by importing older history.
    pub fn import_local_removals(&mut self, removed: impl IntoIterator<Item = Digest32>) {
        for fingerprint in removed {
            if !self.is_trusted(&fingerprint) {
                self.local_removals.insert(fingerprint);
            }
        }
        self.local_history_imported = true;
    }

    /// Whether `fingerprint` is trusted.
    #[must_use]
    pub fn is_trusted(&self, fingerprint: &Digest32) -> bool {
        self.entries.contains_key(fingerprint)
    }

    /// This node's petname for `fingerprint`, if it is trusted.
    #[must_use]
    pub fn petname(&self, fingerprint: &Digest32) -> Option<&str> {
        self.entries.get(fingerprint).map(String::as_str)
    }

    /// Every trusted fingerprint.
    #[must_use]
    pub fn trusted(&self) -> BTreeSet<Digest32> {
        self.entries.keys().copied().collect()
    }

    /// Every entry, in fingerprint order.
    pub fn iter(&self) -> impl Iterator<Item = (&Digest32, &str)> {
        self.entries.iter().map(|(f, n)| (f, n.as_str()))
    }

    /// How many identities are trusted.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether nobody is trusted.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Canonical CBOR body: `[version, [[fingerprint, petname, legacy_full, drive], ..]]`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        // A fifth element only when some entry has a phone origin: a keyring without one is
        // written exactly as before, and one written before reads as having none.
        e.array(if self.phone_origins.is_empty() { 4 } else { 5 })
            .uint(KEYRING_VERSION)
            .array(self.entries.len());
        for (fp, name) in &self.entries {
            e.array(4)
                .bytes(fp)
                .text(name)
                .uint(u64::from(self.legacy_full.contains(fp)))
                .uint(u64::from(self.drive.contains(fp)));
        }
        e.array(self.local_removals.len());
        for fp in &self.local_removals {
            e.bytes(fp);
        }
        e.uint(u64::from(self.local_history_imported));
        if !self.phone_origins.is_empty() {
            e.array(self.phone_origins.len());
            for (fp, (generation, had_read)) in &self.phone_origins {
                e.array(3)
                    .bytes(fp)
                    .uint(*generation)
                    .uint(u64::from(*had_read));
            }
        }
        e.finish()
    }

    /// Parse a keyring body.
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(b);
        let outer = d.array().map_err(|_| Error::MalformedAtRest("keyring"))?;
        if !matches!(outer, 2 | 4 | 5) {
            return Err(Error::MalformedAtRest("keyring arity"));
        }
        let version = d
            .uint()
            .map_err(|_| Error::MalformedAtRest("keyring version"))?;
        // A version-2 keyring has no capability: each entry reads as read (ADR-028 K-14).
        let row_arity = match version {
            KEYRING_VERSION if outer >= 4 => 4,
            KEYRING_VERSION_CAPABILITIES if outer == 2 => 4,
            KEYRING_VERSION_READ_ONLY if outer == 2 => 3,
            _ => return Err(Error::MalformedAtRest("keyring version")),
        };
        let n = d
            .array()
            .map_err(|_| Error::MalformedAtRest("keyring len"))?;
        if n > MAX_TRUSTED {
            return Err(Error::SizeLimitExceeded("trusted identities"));
        }
        let mut entries = BTreeMap::new();
        let mut legacy_full = BTreeSet::new();
        let mut drive = BTreeSet::new();
        for _ in 0..n {
            let pair = d
                .array()
                .map_err(|_| Error::MalformedAtRest("keyring row"))?;
            if pair != row_arity {
                return Err(Error::MalformedAtRest("keyring row arity"));
            }
            let fp = Digest32::try_from(
                d.bytes()
                    .map_err(|_| Error::MalformedAtRest("keyring fingerprint"))?,
            )
            .map_err(|_| Error::MalformedAtRest("keyring fingerprint length"))?;
            let name = d
                .text()
                .map_err(|_| Error::MalformedAtRest("keyring petname"))?
                .to_owned();
            if name.is_empty() || name.len() > MAX_PETNAME {
                return Err(Error::MalformedAtRest("keyring petname length"));
            }
            match d
                .uint()
                .map_err(|_| Error::MalformedAtRest("keyring history"))?
            {
                0 => {}
                1 => {
                    legacy_full.insert(fp);
                }
                _ => return Err(Error::MalformedAtRest("keyring history")),
            }
            if row_arity == 4 {
                match d
                    .uint()
                    .map_err(|_| Error::MalformedAtRest("keyring capability"))?
                {
                    0 => {}
                    1 => {
                        drive.insert(fp);
                    }
                    _ => return Err(Error::MalformedAtRest("keyring capability")),
                }
            }
            entries.insert(fp, name);
        }
        let mut local_removals = BTreeSet::new();
        let mut local_history_imported = false;
        if version == KEYRING_VERSION {
            let n = d
                .array()
                .map_err(|_| Error::MalformedAtRest("local trust removals"))?;
            // Each encoded digest needs at least 34 bytes. Do not reserve from a forged count;
            // removal history must not expire merely because a node has had many past peers.
            if n > b.len() / 34 {
                return Err(Error::MalformedAtRest("local trust removal count"));
            }
            for _ in 0..n {
                let fp = Digest32::try_from(
                    d.bytes()
                        .map_err(|_| Error::MalformedAtRest("local trust removal"))?,
                )
                .map_err(|_| Error::MalformedAtRest("local trust removal fingerprint"))?;
                if drive.contains(&fp) || !local_removals.insert(fp) {
                    return Err(Error::MalformedAtRest(
                        "local trust removal conflicts with keyring",
                    ));
                }
            }
            local_history_imported = match d
                .uint()
                .map_err(|_| Error::MalformedAtRest("local trust import"))?
            {
                0 => false,
                1 => true,
                _ => return Err(Error::MalformedAtRest("local trust import")),
            };
        }
        let mut phone_origins = BTreeMap::new();
        if outer == 5 {
            let n = d
                .array()
                .map_err(|_| Error::MalformedAtRest("keyring phone origins"))?;
            if n == 0 || n > entries.len() {
                return Err(Error::MalformedAtRest("keyring phone origin count"));
            }
            for _ in 0..n {
                let bad = |_| Error::MalformedAtRest("keyring phone origin");
                if d.array().map_err(bad)? != 3 {
                    return Err(Error::MalformedAtRest("keyring phone origin arity"));
                }
                let fp = Digest32::try_from(d.bytes().map_err(bad)?)
                    .map_err(|_| Error::MalformedAtRest("keyring phone origin fingerprint"))?;
                let generation = d.uint().map_err(bad)?;
                let had_read = match d.uint().map_err(bad)? {
                    0 => false,
                    1 => true,
                    _ => return Err(Error::MalformedAtRest("keyring phone origin")),
                };
                if !entries.contains_key(&fp)
                    || phone_origins.insert(fp, (generation, had_read)).is_some()
                {
                    return Err(Error::MalformedAtRest("keyring phone origin conflicts"));
                }
            }
        }
        d.finish()
            .map_err(|_| Error::MalformedAtRest("keyring trailing"))?;
        Ok(Self {
            entries,
            legacy_full,
            drive,
            local_removals,
            local_history_imported,
            phone_origins,
        })
    }

    /// Seal and write the keyring. Requires an unlocked identity.
    pub fn save(&self, store: &Store, signer: &dyn RootSigner) -> Result<()> {
        self.save_checked(store, signer, || Ok(()))
    }

    /// Seal and stage the keyring, then check the caller's causal condition immediately before
    /// the durable transaction commit.
    pub(crate) fn save_checked(
        &self,
        store: &Store,
        signer: &dyn RootSigner,
        before_commit: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let mut batch = store.batch()?;
        self.queue_save(&mut batch, signer)?;
        before_commit()?;
        batch.commit()
    }

    /// Stage the keyring beside its pending delivery and removal records in one transaction.
    /// Returns the incarnation (`TRUST_META_KEY`'s nonce) the commit makes durable.
    pub(crate) fn queue_save(
        &self,
        batch: &mut crate::node::store::Batch<'_>,
        signer: &dyn RootSigner,
    ) -> Result<[u8; NONCE_LEN]> {
        let sek = trust_sek(signer)?;
        let sealed = seal_segment(&sek, SegmentKind::Trust, TRUST_SEGMENT_ID, &self.to_bytes())?;
        let mut blob = Vec::with_capacity(NONCE_LEN + sealed.ciphertext.len());
        blob.extend_from_slice(&sealed.nonce);
        blob.extend_from_slice(&sealed.ciphertext);
        batch.put_meta(TRUST_META_KEY, &blob)?;
        Ok(sealed.nonce)
    }

    /// Read and open the keyring, or an empty one if this node has never trusted
    /// anybody. Requires an unlocked identity.
    pub fn load(store: &Store, signer: &dyn RootSigner) -> Result<Self> {
        Self::load_at(store, signer).map(|(keyring, _)| keyring)
    }

    /// [`Self::load`], with the incarnation (the stored nonce) of exactly the blob it opened.
    pub(crate) fn load_at(
        store: &Store,
        signer: &dyn RootSigner,
    ) -> Result<(Self, Option<[u8; NONCE_LEN]>)> {
        let Some(blob) = store.get_meta(TRUST_META_KEY)? else {
            return Ok((Self::new(), None));
        };
        if blob.len() < NONCE_LEN {
            return Err(Error::MalformedAtRest("keyring blob too short"));
        }
        let (nonce_bytes, ciphertext) = blob.split_at(NONCE_LEN);
        let nonce = <[u8; NONCE_LEN]>::try_from(nonce_bytes)
            .map_err(|_| Error::MalformedAtRest("keyring nonce"))?;
        let sealed = SealedSegment {
            nonce,
            ciphertext: ciphertext.to_vec(),
        };
        let sek = trust_sek(signer)?;
        let plain = open_segment(&sek, SegmentKind::Trust, TRUST_SEGMENT_ID, &sealed)?;
        Ok((Self::from_bytes(&plain)?, Some(nonce)))
    }
}
