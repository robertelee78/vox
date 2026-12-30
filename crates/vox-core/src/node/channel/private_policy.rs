//! Original author-owned permission and key controls, carried only on the private stream.
//! Content keeps its existing signed generation/iteration. The latest complete holder set
//! supplies each recipient's current unbroken start; no permission-history replay is needed.

use std::collections::BTreeMap;

use crate::cbor::{Decoder, Encoder};
use crate::error::{Error, Result};
use crate::hash::{sha256, Digest32, COMPOSITE_SIG_LEN};
use crate::identity::composite::{CompositePublicKey, CompositeSignature, RootSigner};
use crate::node::keypackage::KeyPackage;

mod archive;
pub(crate) mod exchange;
mod offer;
pub(crate) use offer::{Offer, VerifiedOffer};

const DOMAIN: &[u8] = b"vox/private-session-control/v1\0";
pub(crate) const MAX_CONTROL: usize = 256 * 1024;

/// An immutable original in primary sealed storage. Replacing a policy deletes its old
/// object in the same transaction; another author's policy leaves this object untouched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PolicyStamp {
    pub id: u64,
    pub nonce: [u8; crate::atrest::sek::NONCE_LEN],
}

/// Captured only by a room's native publication owner from its verified public
/// membership. It permits replacing an older membership's private revision sequence.
pub(crate) struct CurrentMembership {
    pub(in crate::node::channel) author: Digest32,
    pub(in crate::node::channel) value: u64,
    pub(in crate::node::channel) removal: u64,
}
impl CurrentMembership {
    pub(in crate::node::channel) fn captured(author: Digest32, value: u64, removal: u64) -> Self {
        Self {
            author,
            value,
            removal,
        }
    }
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub(crate) struct Position {
    pub generation: u64,
    pub iteration: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Grant {
    pub membership: u64,
    /// Not the key-release mark: this survives a rotation which changes no permissions.
    pub start: Position,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Body {
    State {
        /// Exact first position governed by this private protocol. Earlier originals
        /// still require their unchanged public-floor verifier as well as current policy.
        introduced: Position,
        effective: Position,
        holders: BTreeMap<Digest32, Grant>,
    },
    /// A former holder receives only its denial, never the remaining holder inventory.
    Denial {
        recipient: Digest32,
        membership: u64,
    },
    Delivery {
        recipient: Digest32,
        grant: Grant,
        mark: Position,
        package: KeyPackage,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Permission {
    Refused,
    Permitted,
    /// Both this current policy and the unchanged original floor predicate must pass.
    LegacyVerifierRequired,
}

pub(crate) struct VerifiedControl(Control);

impl std::ops::Deref for VerifiedControl {
    type Target = Control;

    fn deref(&self) -> &Control {
        &self.0
    }
}

pub(crate) struct Control {
    pub room: Digest32,
    pub author: Digest32,
    pub epoch: u64,
    pub author_membership: u64,
    pub revision: u64,
    pub body: Body,
    signature: Box<CompositeSignature>,
}

fn malformed() -> Error {
    Error::MalformedBundle("private Session control")
}

fn digest(d: &mut Decoder<'_>) -> Result<Digest32> {
    d.bytes()?.try_into().map_err(|_| malformed())
}

impl Control {
    pub fn sign(
        signer: &dyn RootSigner,
        room: Digest32,
        epoch: u64,
        author_membership: u64,
        revision: u64,
        body: Body,
    ) -> Result<VerifiedControl> {
        let author = signer.fingerprint();
        Self::validate(author, author_membership, revision, &body)?;
        let bytes = Self::body_wire(room, author, epoch, author_membership, revision, &body);
        if bytes.len().saturating_add(COMPOSITE_SIG_LEN + 16) > MAX_CONTROL {
            return Err(Error::SizeLimitExceeded("private Session control"));
        }
        let signature = signer.sign(&Self::signing_input(&bytes))?;
        Ok(VerifiedControl(Self {
            room,
            author,
            epoch,
            author_membership,
            revision,
            body,
            signature: Box::new(signature),
        }))
    }

    fn validate(
        author: Digest32,
        author_membership: u64,
        revision: u64,
        body: &Body,
    ) -> Result<()> {
        if revision == 0 {
            return Err(malformed());
        }
        match body {
            Body::State {
                introduced,
                effective,
                holders,
            } => {
                if introduced > effective
                    || holders.len() > super::AUTHORS_HARD_LIMIT
                    || holders
                        .get(&author)
                        .is_none_or(|grant| grant.membership != author_membership)
                    || holders.values().any(|grant| grant.start > *effective)
                {
                    return Err(malformed());
                }
            }
            Body::Denial { recipient, .. } if *recipient == author => return Err(malformed()),
            Body::Delivery {
                recipient,
                grant,
                mark,
                package,
            } => {
                if package.recipient != *recipient || grant.start > *mark || !package.opens() {
                    return Err(malformed());
                }
            }
            Body::Denial { .. } => {}
        }
        Ok(())
    }

    fn body_wire(
        room: Digest32,
        author: Digest32,
        epoch: u64,
        author_membership: u64,
        revision: u64,
        body: &Body,
    ) -> Vec<u8> {
        let (kind, fields) = match body {
            Body::State { .. } => (0, 12),
            Body::Denial { .. } => (1, 9),
            Body::Delivery { .. } => (2, 14),
        };
        let mut e = Encoder::new();
        e.array(fields)
            .uint(1)
            .uint(kind)
            .bytes(&room)
            .bytes(&author)
            .uint(epoch)
            .uint(author_membership)
            .uint(revision);
        match body {
            Body::State {
                introduced,
                effective,
                holders,
            } => {
                e.uint(introduced.generation)
                    .uint(introduced.iteration)
                    .uint(effective.generation)
                    .uint(effective.iteration)
                    .array(holders.len());
                for (recipient, grant) in holders {
                    e.array(4)
                        .bytes(recipient)
                        .uint(grant.membership)
                        .uint(grant.start.generation)
                        .uint(grant.start.iteration);
                }
            }
            Body::Denial {
                recipient,
                membership,
            } => {
                e.bytes(recipient).uint(*membership);
            }
            Body::Delivery {
                recipient,
                grant,
                mark,
                package,
            } => {
                e.bytes(recipient)
                    .uint(grant.membership)
                    .uint(grant.start.generation)
                    .uint(grant.start.iteration)
                    .uint(mark.generation)
                    .uint(mark.iteration)
                    .bytes(&package.to_wire());
            }
        }
        e.finish()
    }

    fn signing_input(body: &[u8]) -> Vec<u8> {
        let mut input = Vec::with_capacity(DOMAIN.len() + body.len());
        input.extend_from_slice(DOMAIN);
        input.extend_from_slice(body);
        input
    }

    pub fn wire(&self) -> Vec<u8> {
        let body = Self::body_wire(
            self.room,
            self.author,
            self.epoch,
            self.author_membership,
            self.revision,
            &self.body,
        );
        let mut e = Encoder::new();
        e.array(2).bytes(&body).bytes(&self.signature.to_bytes());
        e.finish()
    }

    pub fn read(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_CONTROL {
            return Err(Error::SizeLimitExceeded("private Session control"));
        }
        let mut envelope = Decoder::new(bytes);
        if envelope.array()? != 2 {
            return Err(malformed());
        }
        let encoded_body = envelope.bytes()?;
        let signature: [u8; COMPOSITE_SIG_LEN] = envelope
            .bytes()?
            .try_into()
            .map_err(|_| Error::InvalidSignatureEncoding)?;
        envelope.finish()?;
        let mut d = Decoder::new(encoded_body);
        let fields = d.array()?;
        if d.uint()? != 1 {
            return Err(malformed());
        }
        let kind = d.uint()?;
        let room = digest(&mut d)?;
        let author = digest(&mut d)?;
        let epoch = d.uint()?;
        let author_membership = d.uint()?;
        let revision = d.uint()?;
        let body = match (kind, fields) {
            (0, 12) => {
                let introduced = Position {
                    generation: d.uint()?,
                    iteration: d.uint()?,
                };
                let effective = Position {
                    generation: d.uint()?,
                    iteration: d.uint()?,
                };
                let count = d.array()?;
                if count == 0 || count > super::AUTHORS_HARD_LIMIT {
                    return Err(Error::SizeLimitExceeded("private Session holders"));
                }
                let mut holders = BTreeMap::new();
                let mut previous = None;
                for _ in 0..count {
                    if d.array()? != 4 {
                        return Err(malformed());
                    }
                    let recipient = digest(&mut d)?;
                    if previous.is_some_and(|old| old >= recipient) {
                        return Err(malformed());
                    }
                    previous = Some(recipient);
                    let grant = Grant {
                        membership: d.uint()?,
                        start: Position {
                            generation: d.uint()?,
                            iteration: d.uint()?,
                        },
                    };
                    holders.insert(recipient, grant);
                }
                Body::State {
                    introduced,
                    effective,
                    holders,
                }
            }
            (1, 9) => Body::Denial {
                recipient: digest(&mut d)?,
                membership: d.uint()?,
            },
            (2, 14) => Body::Delivery {
                recipient: digest(&mut d)?,
                grant: Grant {
                    membership: d.uint()?,
                    start: Position {
                        generation: d.uint()?,
                        iteration: d.uint()?,
                    },
                },
                mark: Position {
                    generation: d.uint()?,
                    iteration: d.uint()?,
                },
                package: KeyPackage::from_wire(d.bytes()?)?,
            },
            _ => return Err(malformed()),
        };
        d.finish()?;
        Self::validate(author, author_membership, revision, &body)?;
        let control = Self {
            room,
            author,
            epoch,
            author_membership,
            revision,
            body,
            signature: Box::new(CompositeSignature::from_bytes(&signature)?),
        };
        if control.wire() != bytes {
            return Err(malformed());
        }
        Ok(control)
    }

    pub fn verify(
        self,
        room: &Digest32,
        epoch: u64,
        key: &CompositePublicKey,
    ) -> Result<VerifiedControl> {
        if self.room != *room || self.epoch != epoch || self.author != key.fingerprint() {
            return Err(malformed());
        }
        let body = Self::body_wire(
            self.room,
            self.author,
            self.epoch,
            self.author_membership,
            self.revision,
            &self.body,
        );
        key.verify(&Self::signing_input(&body), &self.signature)?;
        Ok(VerifiedControl(self))
    }

    pub fn hash(&self) -> Digest32 {
        sha256(&self.wire())
    }
}

impl VerifiedControl {
    /// Only original controls previously admitted to this node's authenticated primary
    /// store may use this constructor. Network input must use Control::verify.
    pub(in crate::node::channel) fn from_sealed_primary_store(bytes: &[u8]) -> Result<Self> {
        Control::read(bytes).map(Self)
    }

    pub fn current_holder(
        &self,
        recipient: &Digest32,
        mut membership: impl FnMut(&Digest32) -> Option<u64>,
    ) -> bool {
        if membership(&self.author) != Some(self.author_membership) {
            return false;
        }
        match &self.body {
            Body::State { holders, .. } => holders
                .get(recipient)
                .is_some_and(|grant| membership(recipient) == Some(grant.membership)),
            Body::Denial { .. } | Body::Delivery { .. } => false,
        }
    }

    /// The caller supplies currently verified public membership, not peer assertions. This
    /// checks both the carrier's standing and the requester's current unbroken grant before
    /// any private record lookup. A state which predates a generation cannot serve it.
    pub fn permits(
        &self,
        carrier: &Digest32,
        requester: &Digest32,
        record_author: &Digest32,
        record_epoch: u64,
        record: Position,
        mut membership: impl FnMut(&Digest32) -> Option<u64>,
    ) -> Permission {
        let Body::State {
            introduced,
            effective,
            holders,
        } = &self.body
        else {
            return Permission::Refused;
        };
        if *record_author != self.author
            || record_epoch != self.epoch
            || membership(&self.author) != Some(self.author_membership)
            || effective.generation < record.generation
        {
            return Permission::Refused;
        }
        let permitted = holders
            .get(carrier)
            .is_some_and(|grant| membership(carrier) == Some(grant.membership))
            && holders.get(requester).is_some_and(|grant| {
                membership(requester) == Some(grant.membership) && record >= grant.start
            });
        if !permitted {
            Permission::Refused
        } else if record < *introduced {
            Permission::LegacyVerifierRequired
        } else {
            Permission::Permitted
        }
    }

    pub fn accepts_delivery(&self, delivery: &VerifiedControl, recipient: &Digest32) -> bool {
        let (
            Body::State {
                effective, holders, ..
            },
            Body::Delivery {
                recipient: to,
                grant,
                mark,
                ..
            },
        ) = (&self.body, &delivery.body)
        else {
            return false;
        };
        self.room == delivery.room
            && self.epoch == delivery.epoch
            && self.author == delivery.author
            && self.author_membership == delivery.author_membership
            && self.revision >= delivery.revision
            && to == recipient
            && effective.generation >= mark.generation
            && holders.get(recipient) == Some(grant)
            && *mark >= grant.start
    }
}
