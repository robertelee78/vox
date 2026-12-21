//! The origin signs the exact selection, not a donor's arrival high-water
//! mark. The private stream seals this answer to the authenticated recipient;
//! the payloads remain individually Drive-sealed and independently signed.
use super::*;

pub(crate) const MAX_TOKEN: usize = 128;
const DOMAIN_VIEW: &[u8] = b"vox/private-session/current/v1";

pub(crate) struct View {
    pub(crate) membership: u64,
    pub(crate) next: Vec<u8>,
    // Signed recipient floor for each selected generation. The consumer
    // still verifies its own original floor and continuity for every record.
    pub(crate) floors: Vec<(u64, u64)>,
    signature: Option<Box<CompositeSignature>>,
}

fn invalid() -> Error {
    Error::MalformedBundle("current Session binding")
}

impl View {
    pub(crate) fn new(membership: u64, next: Vec<u8>) -> Self {
        Self {
            membership,
            next,
            floors: Vec::new(),
            signature: None,
        }
    }
    fn fields(&self, e: &mut Encoder) {
        e.uint(self.membership)
            .bytes(&self.next)
            .array(self.floors.len());
        for &(iteration, first) in &self.floors {
            e.array(2).uint(iteration).uint(first);
        }
    }
    pub(super) fn put(&self, e: &mut Encoder) -> Result<()> {
        e.array(4);
        self.fields(e);
        e.bytes(&self.signature.as_ref().ok_or_else(invalid)?.to_bytes());
        Ok(())
    }
    pub(super) fn read(d: &mut Decoder<'_>) -> Result<Self> {
        if d.array()? != 4 {
            return Err(invalid());
        }
        let membership = d.uint()?;
        let next = d.bytes()?;
        let count = d.array()?;
        if next.len() > MAX_TOKEN || count > PAGE_RECORDS {
            return Err(invalid());
        }
        let mut view = Self::new(membership, next.to_vec());
        for _ in 0..count {
            if d.array()? != 2 {
                return Err(invalid());
            }
            view.floors.push((d.uint()?, d.uint()?));
        }
        let bytes: &[u8; COMPOSITE_SIG_LEN] = d.bytes()?.try_into().map_err(|_| invalid())?;
        view.signature = Some(Box::new(CompositeSignature::from_bytes(bytes)?));
        Ok(view)
    }
}

impl Page {
    fn selection(
        &self,
        room: &Digest32,
        epoch: u64,
        author: Digest32,
        recipient: Digest32,
    ) -> Result<Vec<u8>> {
        let view = self.current.as_ref().ok_or_else(invalid)?;
        if !matches!(self.query, Query::Current { .. })
            || self.positions.len() != self.records.len()
            || self.records.len() != view.floors.len()
        {
            return Err(invalid());
        }
        let mut e = Encoder::new();
        e.array(10)
            .bytes(DOMAIN_VIEW)
            .bytes(room)
            .uint(epoch)
            .bytes(&author)
            .bytes(&recipient);
        self.query.put(&mut e);
        view.fields(&mut e);
        e.array(self.records.len());
        for ((wire, id), (floor, _)) in self.records.iter().zip(&self.positions).zip(&view.floors) {
            let record = Record::read(wire)?;
            let h = &record.message.header;
            if record.room != *room
                || h.author_id != author
                || h.epoch != epoch
                || h.iteration < *floor
                || record.legacy_entry().is_some()
            {
                return Err(invalid());
            }
            e.array(4)
                .uint(*id)
                .bytes(&sha256(wire))
                .uint(h.chain_id)
                .uint(h.iteration);
        }
        Ok(e.finish())
    }
    pub(crate) fn sign_current(
        &mut self,
        room: &Digest32,
        epoch: u64,
        peer: Digest32,
        signer: &dyn RootSigner,
    ) -> Result<()> {
        let bytes = self.selection(room, epoch, signer.fingerprint(), peer)?;
        self.current.as_mut().ok_or_else(invalid)?.signature = Some(Box::new(signer.sign(&bytes)?));
        Ok(())
    }
    pub(crate) fn verify_current(
        &self,
        room: &Digest32,
        epoch: u64,
        key: &CompositePublicKey,
        recipient: Digest32,
        membership: u64,
    ) -> Result<()> {
        let view = self.current.as_ref().ok_or_else(invalid)?;
        if view.membership != membership {
            return Err(invalid());
        }
        let bytes = self.selection(room, epoch, key.fingerprint(), recipient)?;
        key.verify(&bytes, view.signature.as_ref().ok_or_else(invalid)?)
    }
}
