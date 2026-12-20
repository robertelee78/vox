//! Bounded keyed current-fact commitments for ADR-059. Authentication of a lookup
//! is deliberately separate from the authority and truth of its owner's statement.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use crate::cbor::{Decoder, Encoder};
use crate::error::{Error, Result};
use crate::hash::{sha256_concat, Digest32};

/// Maximum canonical current-fact value, independent of historical event count.
pub const MAX_VALUE_BYTES: usize = 32 * 1024;
/// Maximum encoded lookup, including its value and at most 256 sibling hashes.
pub const MAX_LOOKUP_BYTES: usize = 48 * 1024;

fn invalid(why: &'static str) -> Error {
    Error::MalformedGovernance(why)
}

/// Closed administrative fact namespaces. None grants sender consent or local trust.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u64)]
pub enum FactKind {
    /// Current administrative issuer standing, with original certificate and Presence.
    Issuer = 0,
    /// Effective exclusion or creator readmission/body cut for an exact identity.
    Membership = 1,
    /// Effective room name source.
    Name = 2,
    /// Effective message retention source.
    Retention = 3,
    /// Effective room-end source.
    End = 4,
    /// Effective idle-end source.
    Idle = 5,
    /// Effective room-anchor policy source.
    Anchors = 6,
    /// Original-source-keyed issuer cutoff.
    Cutoff = 7,
    /// Original-source-keyed effective member removal.
    Removal = 8,
    /// Original-source-keyed creator readmission.
    Readmission = 9,
    /// Original removal hash covered by a readmission.
    Covered = 10,
    /// An issuer's own original latest Presence.
    Presence = 11,
}
impl FactKind {
    fn decode(value: u64) -> Result<Self> {
        Ok(match value {
            0 => Self::Issuer,
            1 => Self::Membership,
            2 => Self::Name,
            3 => Self::Retention,
            4 => Self::End,
            5 => Self::Idle,
            6 => Self::Anchors,
            7 => Self::Cutoff,
            8 => Self::Removal,
            9 => Self::Readmission,
            10 => Self::Covered,
            11 => Self::Presence,
            _ => return Err(invalid("authority fact kind")),
        })
    }
}

/// Exact keyed question. Room-wide policy subjects use the all-zero identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Subject {
    /// Administrative namespace, never a sender-rights namespace.
    pub kind: FactKind,
    /// Exact identity, or zero for a room-wide policy.
    pub identity: Digest32,
}
impl Subject {
    /// Canonical domain-bound lookup key.
    pub fn key(self) -> Digest32 {
        sha256_concat(&[b"vox/authority-subject/v1", &self.to_wire()])
    }
    /// Canonical subject bytes.
    pub fn to_wire(self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.array(3)
            .uint(1)
            .uint(self.kind as u64)
            .bytes(&self.identity);
        e.finish()
    }
    /// Decode a closed, canonical subject without making an authority claim.
    pub fn from_wire(bytes: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(bytes);
        if d.array()? != 3 || d.uint()? != 1 {
            return Err(invalid("authority subject format"));
        }
        let kind = FactKind::decode(d.uint()?)?;
        let identity = digest(&mut d)?;
        d.finish()?;
        if matches!(
            kind,
            FactKind::Name
                | FactKind::Retention
                | FactKind::End
                | FactKind::Idle
                | FactKind::Anchors
        ) && identity != [0; 32]
        {
            return Err(invalid("room-wide authority subject"));
        }
        Ok(Self { kind, identity })
    }
}

fn digest(d: &mut Decoder<'_>) -> Result<Digest32> {
    d.bytes()?
        .try_into()
        .map_err(|_| invalid("authority proof digest"))
}
fn parent(left: &Digest32, right: &Digest32) -> Digest32 {
    sha256_concat(&[b"vox/authority-node/v1", left, right])
}
static DEFAULTS: LazyLock<[Digest32; 257]> = LazyLock::new(|| {
    let mut hashes = [[0; 32]; 257];
    hashes[0] = sha256_concat(&[b"vox/authority-empty/v1"]);
    for height in 1..=256 {
        hashes[height] = parent(&hashes[height - 1], &hashes[height - 1]);
    }
    hashes
});
fn defaults() -> &'static [Digest32; 257] {
    &DEFAULTS
}
fn leaf(key: &Digest32, value: &[u8]) -> Digest32 {
    sha256_concat(&[b"vox/authority-fact/v1", key, &sha256_concat(&[value])])
}
fn prefix(mut key: Digest32, height: usize) -> Digest32 {
    let bits = 256 - height;
    let bytes = bits / 8;
    let rest = bits % 8;
    if rest != 0 {
        key[bytes] &= 0xff << (8 - rest);
    }
    key[bytes + usize::from(rest != 0)..].fill(0);
    key
}
fn right(key: &Digest32, height: usize) -> bool {
    let bit = 255 - height;
    key[bit / 8] & (0x80 >> (bit % 8)) != 0
}
fn sibling(key: Digest32, height: usize) -> Digest32 {
    let mut other = prefix(key, height);
    let bit = 255 - height;
    other[bit / 8] ^= 0x80 >> (bit % 8);
    other
}

/// Incrementally constructed current-value tree. Each insertion updates exactly 256
/// ancestors; a lookup opens at most 256 nodes, never a list of historical acts.
#[derive(Clone, Default)]
pub struct FactTree {
    values: BTreeMap<Digest32, (Subject, Vec<u8>)>,
    nodes: BTreeMap<(u16, Digest32), Digest32>,
}
impl FactTree {
    /// Empty current-fact commitment.
    pub fn new() -> Self {
        Self::default()
    }
    /// Number of present subjects committed by this tree.
    pub fn len(&self) -> usize {
        self.values.len()
    }
    /// Whether the tree has no present subjects.
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }
    /// Canonical empty commitment, including for nested source sets.
    pub fn empty_root() -> Digest32 {
        defaults()[256]
    }
    /// Current root. Construction itself does not establish administrative authority.
    pub fn root(&self) -> Digest32 {
        self.nodes
            .get(&(256, [0; 32]))
            .copied()
            .unwrap_or(defaults()[256])
    }
    /// Insert or replace one source-validated current value. The caller, not this
    /// commitment container, must establish completeness and original-source equivalence.
    pub fn insert(&mut self, subject: Subject, value: Vec<u8>) -> Result<()> {
        if value.len() > MAX_VALUE_BYTES {
            return Err(Error::SizeLimitExceeded("authority fact value"));
        }
        Subject::from_wire(&subject.to_wire())?;
        let key = subject.key();
        if self
            .values
            .get(&key)
            .is_some_and(|(old, _)| *old != subject)
        {
            return Err(invalid("authority subject key collision"));
        }
        let mut hash = leaf(&key, &value);
        self.values.insert(key, (subject, value));
        self.nodes.insert((0, key), hash);
        for height in 0..256 {
            let other = self
                .nodes
                .get(&(height as u16, sibling(key, height)))
                .copied()
                .unwrap_or(defaults()[height]);
            hash = if right(&key, height) {
                parent(&other, &hash)
            } else {
                parent(&hash, &other)
            };
            self.nodes
                .insert(((height + 1) as u16, prefix(key, height + 1)), hash);
        }
        Ok(())
    }
    /// Remove a superseded current fact, updating only its 256 ancestors.
    pub fn remove(&mut self, subject: Subject) {
        let key = subject.key();
        if self.values.remove(&key).is_none() {
            return;
        }
        self.nodes.remove(&(0, key));
        let mut hash = defaults()[0];
        for height in 0..256 {
            let other = self
                .nodes
                .get(&(height as u16, sibling(key, height)))
                .copied()
                .unwrap_or(defaults()[height]);
            hash = if right(&key, height) {
                parent(&other, &hash)
            } else {
                parent(&hash, &other)
            };
            let slot = ((height + 1) as u16, prefix(key, height + 1));
            if hash == defaults()[height + 1] {
                self.nodes.remove(&slot);
            } else {
                self.nodes.insert(slot, hash);
            }
        }
    }

    /// Current subjects only, for bounded publication cursors, never historical events.
    pub fn subjects(&self) -> impl Iterator<Item = Subject> + '_ {
        self.values.values().map(|(subject, _)| *subject)
    }
    /// Borrow one locally constructed current value without constructing a proof.
    /// This is not a remote absence verdict; verify a signed lookup for peer input.
    pub fn get(&self, subject: Subject) -> Option<&[u8]> {
        self.values
            .get(&subject.key())
            .map(|(_, value)| value.as_slice())
    }

    /// Borrow current values for an independently completed local projection.
    pub fn entries(&self) -> impl Iterator<Item = (Subject, &[u8])> + '_ {
        self.values
            .values()
            .map(|(subject, value)| (*subject, value.as_slice()))
    }

    #[cfg(feature = "authority-candidate")]
    pub(crate) fn entries_after(
        &self,
        after: Option<Digest32>,
    ) -> impl Iterator<Item = (Subject, &[u8])> {
        let lower = after.map_or(std::ops::Bound::Unbounded, std::ops::Bound::Excluded);
        self.values
            .range((lower, std::ops::Bound::Unbounded))
            .map(|(_, (subject, value))| (*subject, value.as_slice()))
    }

    /// Prove one present value or exact absence, without enumerating other subjects.
    pub fn lookup(&self, subject: Subject) -> Lookup {
        let key = subject.key();
        let mut bitmap = [0; 32];
        let mut siblings = Vec::new();
        for height in 0..256 {
            let hash = self
                .nodes
                .get(&(height as u16, sibling(key, height)))
                .copied()
                .unwrap_or(defaults()[height]);
            if hash != defaults()[height] {
                bitmap[height / 8] |= 1 << (height % 8);
                siblings.push(hash);
            }
        }
        Lookup {
            subject,
            value: self.values.get(&key).map(|(_, value)| value.clone()),
            bitmap,
            siblings,
        }
    }
}

/// Portable keyed inclusion/absence proof. A verified lookup authenticates only the
/// signed owner's commitment; it cannot establish that owner's independent standing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lookup {
    subject: Subject,
    value: Option<Vec<u8>>,
    bitmap: [u8; 32],
    siblings: Vec<Digest32>,
}
impl Lookup {
    /// The exact question this proof answers.
    pub fn subject(&self) -> Subject {
        self.subject
    }
    /// Verify the expected key and root, returning authenticated bytes or absence.
    /// `None` is meaningful only after the enclosing statement is independently admitted.
    pub fn verify(&self, expected: Subject, root: Digest32) -> Result<Option<&[u8]>> {
        if self.subject != expected
            || self
                .value
                .as_ref()
                .is_some_and(|v| v.len() > MAX_VALUE_BYTES)
            || self.siblings.len()
                != self
                    .bitmap
                    .iter()
                    .map(|b| b.count_ones() as usize)
                    .sum::<usize>()
        {
            return Err(invalid("authority lookup binding"));
        }
        let key = expected.key();
        let mut hash = self
            .value
            .as_ref()
            .map_or(defaults()[0], |value| leaf(&key, value));
        let mut supplied = self.siblings.iter();
        for height in 0..256 {
            let other = if self.bitmap[height / 8] & (1 << (height % 8)) != 0 {
                let hash = *supplied.next().ok_or(invalid("authority proof siblings"))?;
                if hash == defaults()[height] {
                    return Err(invalid("noncanonical authority sibling"));
                }
                hash
            } else {
                defaults()[height]
            };
            hash = if right(&key, height) {
                parent(&other, &hash)
            } else {
                parent(&hash, &other)
            };
        }
        if hash != root {
            return Err(invalid("authority lookup root"));
        }
        Ok(self.value.as_deref())
    }
    /// Deterministic portable proof encoding.
    pub fn to_wire(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.array(5)
            .uint(1)
            .bytes(&self.subject.to_wire())
            .array(usize::from(self.value.is_some()));
        if let Some(value) = &self.value {
            e.bytes(value);
        }
        e.bytes(&self.bitmap).array(self.siblings.len());
        for hash in &self.siblings {
            e.bytes(hash);
        }
        e.finish()
    }
    /// Decode bounds before copying any attacker-sized values or sibling list.
    pub fn from_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_LOOKUP_BYTES {
            return Err(Error::SizeLimitExceeded("authority lookup bytes"));
        }
        let mut d = Decoder::new(bytes);
        if d.array()? != 5 || d.uint()? != 1 {
            return Err(invalid("authority lookup format"));
        }
        let subject = Subject::from_wire(d.bytes()?)?;
        let value = match d.array()? {
            0 => None,
            1 => {
                let bytes = d.bytes()?;
                if bytes.len() > MAX_VALUE_BYTES {
                    return Err(Error::SizeLimitExceeded("authority fact value"));
                }
                Some(bytes.to_vec())
            }
            _ => return Err(invalid("authority lookup value")),
        };
        let bitmap: [u8; 32] = d
            .bytes()?
            .try_into()
            .map_err(|_| invalid("authority proof bitmap"))?;
        let count = d.array()?;
        if count > 256
            || count
                != bitmap
                    .iter()
                    .map(|b| b.count_ones() as usize)
                    .sum::<usize>()
        {
            return Err(invalid("authority proof sibling count"));
        }
        let mut siblings = Vec::with_capacity(count);
        for _ in 0..count {
            siblings.push(digest(&mut d)?);
        }
        d.finish()?;
        Ok(Self {
            subject,
            value,
            bitmap,
            siblings,
        })
    }
}
