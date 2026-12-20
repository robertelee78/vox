//! The signed transfer identity of an immutable FP-2 or FP-3 artifact. The
//! transport cannot confer authority: the receiver verifies the artifact too.

use crate::cbor::{Decoder, Encoder};
use crate::error::{Error, Result};
use crate::hash::{sha256, Digest32, COMPOSITE_SIG_LEN};
use crate::identity::composite::{CompositePublicKey, CompositeSignature, RootSigner};
use crate::wire::{frame, parse_frame, signing_input, StructTag};

pub(crate) const PAGE_BYTES: usize = 192 * 1024;
pub(crate) const MAX_BYTES: usize = crate::node::api::AUTHORITY_ARTIFACT_MAX;
pub(crate) const MAX_MANIFEST_BYTES: usize = 8192;

fn invalid() -> Error {
    Error::MalformedBundle("room evidence manifest binding")
}

fn digest(d: &mut Decoder<'_>) -> Result<Digest32> {
    d.bytes()?.try_into().map_err(|_| invalid())
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub(crate) enum Subject {
    Authority(Digest32),
    AuthorityFor {
        signer: Digest32,
        recipient: Digest32,
    },
    Sender {
        sender: Digest32,
        recipient: Digest32,
    },
}

impl Subject {
    pub(crate) fn owner(self) -> Digest32 {
        match self {
            Self::Authority(owner)
            | Self::AuthorityFor { signer: owner, .. }
            | Self::Sender { sender: owner, .. } => owner,
        }
    }

    fn limit(self) -> usize {
        match self {
            Self::Authority(_) | Self::AuthorityFor { .. } => MAX_BYTES,
            Self::Sender { .. } => crate::governance::sender_statement::MAX_SEALED_SENDER_BYTES,
        }
    }

    pub(crate) fn encode(self, e: &mut Encoder) {
        match self {
            Self::Authority(signer) => {
                e.array(2).uint(0).bytes(&signer);
            }
            Self::AuthorityFor { signer, recipient } => {
                e.array(3).uint(2).bytes(&signer).bytes(&recipient);
            }
            Self::Sender { sender, recipient } => {
                e.array(3).uint(1).bytes(&sender).bytes(&recipient);
            }
        }
    }

    pub(crate) fn decode(d: &mut Decoder<'_>) -> Result<Self> {
        match (d.array()?, d.uint()?) {
            (2, 0) => Ok(Self::Authority(digest(d)?)),
            (3, 2) => Ok(Self::AuthorityFor {
                signer: digest(d)?,
                recipient: digest(d)?,
            }),
            (3, 1) => {
                let sender = digest(d)?;
                let recipient = digest(d)?;
                if sender == recipient {
                    return Err(invalid());
                }
                Ok(Self::Sender { sender, recipient })
            }
            _ => Err(invalid()),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Manifest {
    pub(crate) room: Digest32,
    pub(crate) epoch: u64,
    pub(crate) subject: Subject,
    pub(crate) owner: Digest32,
    pub(crate) revision: Digest32,
    pub(crate) created_ms: u64,
    pub(crate) length: u64,
    pub(crate) digest: Digest32,
    pub(crate) pages: Vec<Digest32>,
    signature: Box<CompositeSignature>,
}

impl Manifest {
    /// `revision` identifies the exact completed generation, not an ordering
    /// oracle. The receiver compares signed branches, never wall clocks.
    pub(crate) fn at_revision(
        room: Digest32,
        epoch: u64,
        subject: Subject,
        revision: Digest32,
        created_ms: u64,
        bytes: &[u8],
        signer: &dyn RootSigner,
    ) -> Result<Self> {
        if subject.owner() != signer.fingerprint()
            || bytes.is_empty()
            || bytes.len() > subject.limit()
            || matches!(subject, Subject::Sender { sender, recipient } if sender == recipient)
        {
            return Err(invalid());
        }
        let owner = subject.owner();
        let length = bytes.len() as u64;
        let digest = sha256(bytes);
        let pages: Vec<_> = bytes.chunks(PAGE_BYTES).map(sha256).collect();
        let signature = signer.sign(&signing_input(
            StructTag::FenceManifest,
            &encode_body(
                &room, epoch, subject, &revision, created_ms, length, &digest, &pages,
            ),
        ))?;
        Ok(Self {
            room,
            epoch,
            subject,
            owner,
            revision,
            created_ms,
            length,
            digest,
            pages,
            signature: Box::new(signature),
        })
    }

    fn body(&self) -> Vec<u8> {
        encode_body(
            &self.room,
            self.epoch,
            self.subject,
            &self.revision,
            self.created_ms,
            self.length,
            &self.digest,
            &self.pages,
        )
    }

    pub(crate) fn verify(&self, key: &CompositePublicKey) -> Result<()> {
        if self.subject.owner() != self.owner
            || key.fingerprint() != self.owner
            || self.length == 0
            || self.length > self.subject.limit() as u64
            || self.pages.len() != (self.length as usize).div_ceil(PAGE_BYTES)
        {
            return Err(invalid());
        }
        key.verify(
            &signing_input(StructTag::FenceManifest, &self.body()),
            &self.signature,
        )
    }

    pub(crate) fn id(&self) -> Digest32 {
        sha256(&self.to_wire())
    }

    pub(crate) fn to_wire(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.array(2)
            .bytes(&self.body())
            .bytes(&self.signature.to_bytes());
        frame(StructTag::FenceManifest, &e.finish())
    }

    pub(crate) fn from_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(invalid());
        }
        let framed = parse_frame(bytes)?;
        if framed.tag != StructTag::FenceManifest {
            return Err(invalid());
        }
        let mut outer = Decoder::new(framed.body);
        if outer.array()? != 2 {
            return Err(invalid());
        }
        let mut d = Decoder::new(outer.bytes()?);
        if d.array()? != 9 || d.uint()? != 1 {
            return Err(invalid());
        }
        let room = digest(&mut d)?;
        let epoch = d.uint()?;
        let subject = Subject::decode(&mut d)?;
        let revision = digest(&mut d)?;
        let created_ms = d.uint()?;
        let length = d.uint()?;
        if length == 0 || length > subject.limit() as u64 {
            return Err(invalid());
        }
        let whole = digest(&mut d)?;
        let count = d.array()?;
        if count != (length as usize).div_ceil(PAGE_BYTES) {
            return Err(invalid());
        }
        let pages = (0..count)
            .map(|_| digest(&mut d))
            .collect::<Result<Vec<_>>>()?;
        d.finish()?;
        let sig: &[u8; COMPOSITE_SIG_LEN] = outer.bytes()?.try_into().map_err(|_| invalid())?;
        let signature = Box::new(CompositeSignature::from_bytes(sig)?);
        outer.finish()?;
        Ok(Self {
            room,
            epoch,
            subject,
            owner: subject.owner(),
            revision,
            created_ms,
            length,
            digest: whole,
            pages,
            signature,
        })
    }

    pub(crate) fn page_len(&self, index: usize) -> Option<usize> {
        self.pages.get(index)?;
        Some((self.length as usize - index * PAGE_BYTES).min(PAGE_BYTES))
    }

    pub(crate) fn check_page(&self, index: usize, bytes: &[u8]) -> Result<()> {
        if self.page_len(index) != Some(bytes.len()) || sha256(bytes) != self.pages[index] {
            return Err(Error::MalformedBundle(
                "room evidence page does not match its manifest",
            ));
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn encode_body(
    room: &Digest32,
    epoch: u64,
    subject: Subject,
    revision: &Digest32,
    created_ms: u64,
    length: u64,
    digest: &Digest32,
    pages: &[Digest32],
) -> Vec<u8> {
    let mut e = Encoder::new();
    e.array(9).uint(1).bytes(room).uint(epoch);
    subject.encode(&mut e);
    e.bytes(revision)
        .uint(created_ms)
        .uint(length)
        .bytes(digest)
        .array(pages.len());
    for page in pages {
        e.bytes(page);
    }
    e.finish()
}

pub(crate) struct Evidence {
    pub(crate) manifest: Manifest,
    pub(crate) bytes: Vec<u8>,
}

impl Evidence {
    pub(crate) fn check(&self, key: &CompositePublicKey) -> Result<()> {
        self.manifest.verify(key)?;
        if self.bytes.len() as u64 != self.manifest.length
            || sha256(&self.bytes) != self.manifest.digest
        {
            return Err(invalid());
        }
        for (i, page) in self.bytes.chunks(PAGE_BYTES).enumerate() {
            self.manifest.check_page(i, page)?;
        }
        Ok(())
    }
}
