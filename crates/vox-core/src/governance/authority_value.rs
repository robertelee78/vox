//! Closed canonical current-value schemas for ADR-059 administrative evidence.

use super::authority_tree::{FactKind, FactTree, MAX_VALUE_BYTES};
use super::capability::{Capability, CapabilitySet};
use crate::cbor::{Decoder, Encoder};
use crate::error::{Error, Result};
use crate::hash::Digest32;
use crate::log::history::EntryReference;

fn invalid(why: &'static str) -> Error {
    Error::MalformedGovernance(why)
}
fn digest(d: &mut Decoder<'_>) -> Result<Digest32> {
    d.bytes()?
        .try_into()
        .map_err(|_| invalid("authority value digest"))
}
fn coordinate(e: &mut Encoder, value: &Option<EntryReference>) {
    e.array(usize::from(value.is_some()));
    if let Some(value) = value {
        value.encode(e);
    }
}
fn read_coordinate(d: &mut Decoder<'_>) -> Result<Option<EntryReference>> {
    match d.array()? {
        0 => Ok(None),
        1 => Ok(Some(EntryReference::decode(d)?)),
        _ => Err(invalid("authority value coordinate")),
    }
}
fn required(d: &mut Decoder<'_>) -> Result<EntryReference> {
    EntryReference::decode(d)
}
fn boolean(d: &mut Decoder<'_>) -> Result<bool> {
    match d.uint()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(invalid("authority value boolean")),
    }
}

/// An original signed effective removal and its exact MP-6 observation cut.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Removal {
    /// Original author, position and entry hash, not an issuer's replacement statement.
    pub source: EntryReference,
    /// Exact target tip in that original source's signed `seen`, if one was named.
    pub witnessed: Option<EntryReference>,
}

/// A proved signed-administration answer, never a positive room-admission roster.
/// Local fork exclusions are deliberately not represented here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Membership {
    /// No signed removal or readmission cut was asserted for this exact subject.
    Unrestricted,
    /// Every currently effective uncovered removal, keyed by its original source hash.
    Removed(std::collections::BTreeMap<Digest32, Removal>),
    /// Exact creator readmission every newly delivered historical body must acknowledge.
    Readmitted(EntryReference),
}
impl Membership {
    /// A concise state name; unrestricted is not a claim of room membership or consent.
    pub fn description(&self) -> &'static str {
        match self {
            Self::Unrestricted => "keyed absence",
            Self::Removed(_) => "removed",
            Self::Readmitted(_) => "readmitted with signed body cut",
        }
    }

    pub(crate) fn from_fact(
        value: Option<Value>,
        mut nested: impl FnMut(Digest32) -> Result<Vec<(FactKind, Digest32, Value)>>,
    ) -> Result<Self> {
        match value {
            None => Ok(Self::Unrestricted),
            Some(Value::Membership {
                removed: false,
                body_cut: Some(cut),
                ..
            }) => Ok(Self::Readmitted(cut)),
            Some(Value::Membership {
                removed: true,
                removals,
                ..
            }) => {
                let mut sources = std::collections::BTreeMap::new();
                for (kind, key, value) in nested(removals)? {
                    let Value::Removal { source, witnessed } = value else {
                        return Err(invalid("membership removal set kind"));
                    };
                    if kind != FactKind::Removal || key != source.hash {
                        return Err(invalid("membership removal set source"));
                    }
                    sources.insert(key, Removal { source, witnessed });
                }
                if sources.is_empty() {
                    return Err(Error::Profile(
                        "Pending: original effective removal support missing",
                    ));
                }
                Ok(Self::Removed(sources))
            }
            _ => Err(invalid("membership answer kind/cut")),
        }
    }
}

/// All shortcut facts have a closed schema and refer to original signed decisions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// An issuer's current administrative standing, never a positive admission roster.
    Issuer {
        /// Original creator certificate; absent only for genesis authority.
        certificate: Option<EntryReference>,
        /// Exact original closed capabilities.
        capabilities: CapabilitySet,
        /// Exact original expiry; zero means no expiry.
        expiry: u64,
        /// Nested original-source-keyed cutoff commitment.
        cutoffs: Digest32,
        /// Issuer's original latest signed Presence, if any.
        presence: Option<EntryReference>,
        /// Explicit creator assertion of standing at the named cut.
        standing: bool,
    },
    /// A signed-administration exclusion or creator readmission; local splits are separate.
    Membership {
        /// True for a current signed exclusion, false for a creator readmission/body cut.
        removed: bool,
        /// Effective current original removals, or canonical empty root after readmission.
        removals: Digest32,
        /// Original covering creator readmissions.
        readmissions: Digest32,
        /// Exact effective creator readmission for a readmitted member.
        body_cut: Option<EntryReference>,
    },
    /// The exact original effective administrative policy/end source.
    Policy {
        /// Closed room-policy subject kind, excluding private step policy.
        kind: FactKind,
        /// Exact original signed effective source.
        source: EntryReference,
    },
    /// One original delegation revocation or membership cutoff.
    Cutoff {
        /// False for delegation revocation; true for Membership's original removal.
        removal: bool,
        /// Exact original cutoff, also the nested lookup key.
        source: EntryReference,
        /// Original named certificate for a delegation revocation.
        certificate: Option<EntryReference>,
        /// Only an original creator transition can restore the cutoff.
        restoration: Option<EntryReference>,
    },
    /// An original effective removal and what that remover had witnessed of its target.
    Removal {
        /// Exact signed removal.
        source: EntryReference,
        /// Exact target coordinate from the removal's authenticated context, if present.
        witnessed: Option<EntryReference>,
    },
    /// An original creator readmission and its exact covered removal set.
    Readmission {
        /// Exact signed creator source.
        source: EntryReference,
        /// Nested commitment to that source's original signed removal hashes.
        covered: Digest32,
    },
    /// One exact hash in a readmission's original signed covered-removal set.
    Covered(Digest32),
    /// Issuer's own original latest Presence and explicit no-later-leave assertion.
    Presence(EntryReference),
}
impl Value {
    /// Closed fact namespace of this value.
    pub fn kind(&self) -> FactKind {
        match self {
            Self::Issuer { .. } => FactKind::Issuer,
            Self::Membership { .. } => FactKind::Membership,
            Self::Policy { kind, .. } => *kind,
            Self::Cutoff { .. } => FactKind::Cutoff,
            Self::Removal { .. } => FactKind::Removal,
            Self::Readmission { .. } => FactKind::Readmission,
            Self::Covered(_) => FactKind::Covered,
            Self::Presence(_) => FactKind::Presence,
        }
    }
    /// Encode the exact reviewed value, refusing ambiguous/invalid state.
    pub fn to_wire(&self) -> Result<Vec<u8>> {
        let mut e = Encoder::new();
        match self {
            Self::Issuer {
                certificate,
                capabilities,
                expiry,
                cutoffs,
                presence,
                standing,
            } => {
                e.array(7).uint(1);
                coordinate(&mut e, certificate);
                e.array(capabilities.len());
                for cap in capabilities.iter() {
                    e.text(&cap.to_token());
                }
                e.uint(*expiry).bytes(cutoffs);
                coordinate(&mut e, presence);
                e.uint(u64::from(*standing));
            }
            Self::Membership {
                removed,
                removals,
                readmissions,
                body_cut,
            } => {
                if *removed == body_cut.is_some()
                    || (!removed && *removals != FactTree::empty_root())
                {
                    return Err(invalid("authority membership state/cut"));
                }
                e.array(5)
                    .uint(1)
                    .uint(if *removed { 1 } else { 2 })
                    .bytes(removals)
                    .bytes(readmissions);
                coordinate(&mut e, body_cut);
            }
            Self::Policy { kind, source } => {
                if !matches!(
                    kind,
                    FactKind::Name
                        | FactKind::Retention
                        | FactKind::End
                        | FactKind::Idle
                        | FactKind::Anchors
                ) {
                    return Err(invalid("nonadministrative authority policy"));
                }
                e.array(3).uint(1).uint(*kind as u64);
                source.encode(&mut e);
            }
            Self::Cutoff {
                removal,
                source,
                certificate,
                restoration,
            } => {
                if *removal == certificate.is_some() {
                    return Err(invalid("authority cutoff kind/certificate"));
                }
                e.array(5).uint(1).uint(u64::from(*removal));
                source.encode(&mut e);
                coordinate(&mut e, certificate);
                coordinate(&mut e, restoration);
            }
            Self::Removal { source, witnessed } => {
                e.array(3).uint(1);
                source.encode(&mut e);
                coordinate(&mut e, witnessed);
            }
            Self::Readmission { source, covered } => {
                e.array(3).uint(1);
                source.encode(&mut e);
                e.bytes(covered);
            }
            Self::Covered(hash) => {
                e.array(2).uint(1).bytes(hash);
            }
            Self::Presence(source) => {
                e.array(3).uint(1);
                source.encode(&mut e);
                e.uint(1);
            }
        }
        let bytes = e.finish();
        if bytes.len() > MAX_VALUE_BYTES {
            return Err(Error::SizeLimitExceeded("authority fact value"));
        }
        Ok(bytes)
    }
    /// Decode a value only under the expected closed subject kind.
    pub fn from_wire(kind: FactKind, bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_VALUE_BYTES {
            return Err(Error::SizeLimitExceeded("authority fact value"));
        }
        let mut d = Decoder::new(bytes);
        let arity = d.array()?;
        if d.uint()? != 1 {
            return Err(invalid("authority value version"));
        }
        let value = match (kind, arity) {
            (FactKind::Issuer, 7) => {
                let certificate = read_coordinate(&mut d)?;
                let count = d.array()?;
                if count > 2 {
                    return Err(invalid("authority capability count"));
                }
                let mut capabilities = CapabilitySet::new();
                let mut previous = None;
                for _ in 0..count {
                    let cap = Capability::from_token(d.text()?)?;
                    if previous.as_ref().is_some_and(|old| *old >= cap) {
                        return Err(invalid("authority capability order"));
                    }
                    previous = Some(cap.clone());
                    capabilities.insert(cap);
                }
                Self::Issuer {
                    certificate,
                    capabilities,
                    expiry: d.uint()?,
                    cutoffs: digest(&mut d)?,
                    presence: read_coordinate(&mut d)?,
                    standing: boolean(&mut d)?,
                }
            }
            (FactKind::Membership, 5) => {
                let removed = match d.uint()? {
                    1 => true,
                    2 => false,
                    _ => return Err(invalid("authority membership state")),
                };
                Self::Membership {
                    removed,
                    removals: digest(&mut d)?,
                    readmissions: digest(&mut d)?,
                    body_cut: read_coordinate(&mut d)?,
                }
            }
            (
                FactKind::Name
                | FactKind::Retention
                | FactKind::End
                | FactKind::Idle
                | FactKind::Anchors,
                3,
            ) => {
                if d.uint()? != kind as u64 {
                    return Err(invalid("authority policy kind"));
                }
                Self::Policy {
                    kind,
                    source: required(&mut d)?,
                }
            }
            (FactKind::Cutoff, 5) => Self::Cutoff {
                removal: boolean(&mut d)?,
                source: required(&mut d)?,
                certificate: read_coordinate(&mut d)?,
                restoration: read_coordinate(&mut d)?,
            },
            (FactKind::Removal, 3) => Self::Removal {
                source: required(&mut d)?,
                witnessed: read_coordinate(&mut d)?,
            },
            (FactKind::Readmission, 3) => Self::Readmission {
                source: required(&mut d)?,
                covered: digest(&mut d)?,
            },
            (FactKind::Covered, 2) => Self::Covered(digest(&mut d)?),
            (FactKind::Presence, 3) => {
                let source = required(&mut d)?;
                if d.uint()? != 1 {
                    return Err(invalid("issuer no-later-leave assertion"));
                }
                Self::Presence(source)
            }
            _ => return Err(invalid("authority value kind/arity")),
        };
        d.finish()?;
        value.to_wire()?;
        Ok(value)
    }
    /// Nested commitments owned by this value, not arbitrary unsigned container roots.
    pub fn nested_roots(&self) -> [Option<Digest32>; 2] {
        match self {
            Self::Issuer { cutoffs, .. } => [Some(*cutoffs), None],
            Self::Membership {
                removals,
                readmissions,
                ..
            } => [Some(*removals), Some(*readmissions)],
            Self::Readmission { covered, .. } => [Some(*covered), None],
            _ => [None, None],
        }
    }

    /// Original coordinates that must be independently authenticated before use.
    pub fn sources(&self) -> Vec<EntryReference> {
        match self {
            Self::Issuer {
                certificate,
                presence,
                ..
            } => certificate.iter().chain(presence.iter()).cloned().collect(),
            Self::Membership { body_cut, .. } => body_cut.iter().cloned().collect(),
            Self::Policy { source, .. }
            | Self::Removal { source, .. }
            | Self::Readmission { source, .. }
            | Self::Presence(source) => vec![source.clone()],
            Self::Cutoff {
                source,
                certificate,
                restoration,
                ..
            } => std::iter::once(source.clone())
                .chain(certificate.iter().cloned())
                .chain(restoration.iter().cloned())
                .collect(),
            Self::Covered(_) => Vec::new(),
        }
    }
}
