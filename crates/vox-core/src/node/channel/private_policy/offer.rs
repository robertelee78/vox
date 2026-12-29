//! A recipient's original, author-bound private delivery offer. The authenticated private
//! transport does not make a relayed bundle authoritative: the recipient signs its exact
//! room, epoch and intended author as well as the native bundle.

use super::*;
use crate::identity::keyagreement::PrekeyBundlePublic;
use crate::node::prekeys::{delivery_bundle, is_private_one_time_id, SpentOneTime};

const DOMAIN: &[u8] = b"vox/private-session-offer/v1\0";
const MAX_OFFER: usize = 32 * 1024;

pub(crate) struct Offer {
    room: Digest32,
    epoch: u64,
    author: Digest32,
    recipient: Digest32,
    bundle: PrekeyBundlePublic,
    signature: Box<CompositeSignature>,
}

pub(crate) struct VerifiedOffer(Offer);

impl Offer {
    fn body(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.array(6)
            .uint(1)
            .bytes(&self.room)
            .uint(self.epoch)
            .bytes(&self.author)
            .bytes(&self.recipient)
            .bytes(&self.bundle.encode_canonical());
        e.finish()
    }

    fn signing_input(body: &[u8]) -> Vec<u8> {
        let mut input = Vec::with_capacity(DOMAIN.len() + body.len());
        input.extend_from_slice(DOMAIN);
        input.extend_from_slice(body);
        input
    }

    fn validate_bundle(bundle: &PrekeyBundlePublic, recipient: Digest32, now: u64) -> Result<()> {
        if CompositePublicKey::fingerprint_of(&bundle.root_pub)? != recipient
            || bundle
                .one_time_prekey
                .as_ref()
                .is_none_or(|key| !is_private_one_time_id(key.prekey_id))
        {
            return Err(malformed());
        }
        delivery_bundle(bundle, now, &[], SpentOneTime::Wait)
            .map(|_| ())
            .map_err(|_| Error::StreamRefused("private prekey offer unavailable"))
    }

    /// The caller must persist the ring's author assignment before emitting this offer.
    pub fn sign(
        signer: &dyn RootSigner,
        room: Digest32,
        epoch: u64,
        author: Digest32,
        bundle: PrekeyBundlePublic,
        now: u64,
    ) -> Result<VerifiedOffer> {
        let recipient = signer.fingerprint();
        Self::validate_bundle(&bundle, recipient, now)?;
        let mut e = Encoder::new();
        e.array(6)
            .uint(1)
            .bytes(&room)
            .uint(epoch)
            .bytes(&author)
            .bytes(&recipient)
            .bytes(&bundle.encode_canonical());
        let signature = signer.sign(&Self::signing_input(&e.finish()))?;
        Ok(VerifiedOffer(Self {
            room,
            epoch,
            author,
            recipient,
            bundle,
            signature: Box::new(signature),
        }))
    }

    pub fn read(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_OFFER {
            return Err(Error::SizeLimitExceeded("private prekey offer"));
        }
        let mut e = Decoder::new(bytes);
        if e.array()? != 2 {
            return Err(malformed());
        }
        let body = e.bytes()?;
        let signature: [u8; COMPOSITE_SIG_LEN] = e
            .bytes()?
            .try_into()
            .map_err(|_| Error::InvalidSignatureEncoding)?;
        e.finish()?;
        let mut d = Decoder::new(body);
        if d.array()? != 6 || d.uint()? != 1 {
            return Err(malformed());
        }
        let offer = Self {
            room: digest(&mut d)?,
            epoch: d.uint()?,
            author: digest(&mut d)?,
            recipient: digest(&mut d)?,
            bundle: PrekeyBundlePublic::decode_canonical(d.bytes()?)?,
            signature: Box::new(CompositeSignature::from_bytes(&signature)?),
        };
        d.finish()?;
        if offer.wire() != bytes {
            return Err(malformed());
        }
        Ok(offer)
    }

    pub fn wire(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.array(2)
            .bytes(&self.body())
            .bytes(&self.signature.to_bytes());
        e.finish()
    }

    pub fn verify(
        self,
        room: Digest32,
        epoch: u64,
        author: Digest32,
        key: &CompositePublicKey,
        now: u64,
    ) -> Result<VerifiedOffer> {
        if self.room != room
            || self.epoch != epoch
            || self.author != author
            || self.recipient != key.fingerprint()
        {
            return Err(malformed());
        }
        key.verify(&Self::signing_input(&self.body()), &self.signature)?;
        Self::validate_bundle(&self.bundle, self.recipient, now)?;
        Ok(VerifiedOffer(self))
    }
}

impl VerifiedOffer {
    pub fn room(&self) -> Digest32 {
        self.0.room
    }
    pub fn epoch(&self) -> u64 {
        self.0.epoch
    }
    pub fn author(&self) -> Digest32 {
        self.0.author
    }
    pub fn recipient(&self) -> Digest32 {
        self.0.recipient
    }
    pub fn otp_id(&self) -> u64 {
        // Only sign/verify construct this type, both requiring a private one-time key.
        self.0
            .bundle
            .one_time_prekey
            .as_ref()
            .expect("verified private offer has OTP")
            .prekey_id
    }
    pub fn fresh_at(&self, now: u64) -> Result<()> {
        Offer::validate_bundle(&self.0.bundle, self.0.recipient, now)
    }

    pub fn bundle(&self) -> &PrekeyBundlePublic {
        &self.0.bundle
    }
    pub fn wire(&self) -> Vec<u8> {
        self.0.wire()
    }
    pub fn hash(&self) -> Digest32 {
        sha256(&self.wire())
    }
}
