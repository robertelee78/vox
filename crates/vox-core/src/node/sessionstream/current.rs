//! The origin signs the exact selection, not a donor's arrival high-water
//! mark. The private stream seals this answer to the authenticated recipient;
//! the payloads remain individually Drive-sealed and independently signed.
use super::*;

pub(crate) const MAX_TOKEN: usize = 128;
pub(crate) const RECONCILE_RECORDS: usize = 8;
pub(crate) const RECONCILE_HINTS: usize = 1;
const DOMAIN_VIEW: &[u8] = b"vox/private-session/current/v2";

/// Locators only: all originals still travel through native sparse admission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GenerationSources {
    pub(crate) generation: u64,
    pub(crate) first: u64,
    pub(crate) own: crate::log::history::EntryReference,
    pub(crate) recipient: crate::log::history::EntryReference,
    pub(crate) package: Option<crate::log::history::EntryReference>,
}
impl GenerationSources {
    pub(crate) fn put(&self, e: &mut Encoder) {
        e.array(5).uint(self.generation).uint(self.first);
        self.own.encode(e);
        self.recipient.encode(e);
        e.array(usize::from(self.package.is_some()));
        if let Some(package) = &self.package {
            package.encode(e);
        }
    }
    pub(crate) fn read(d: &mut Decoder<'_>) -> Result<Self> {
        if d.array()? != 5 {
            return Err(invalid());
        }
        Ok(Self {
            generation: d.uint()?,
            first: d.uint()?,
            own: crate::log::history::EntryReference::decode(d)?,
            recipient: crate::log::history::EntryReference::decode(d)?,
            package: match d.array()? {
                0 => None,
                1 => Some(crate::log::history::EntryReference::decode(d)?),
                _ => return Err(invalid()),
            },
        })
    }
}

pub(crate) struct View {
    pub(crate) membership: u64,
    pub(crate) next: Vec<u8>,
    // Signed recipient floor for each selected generation. The consumer
    // still verifies its own original floor and continuity for every record.
    pub(crate) floors: Vec<(u64, u64)>,
    pub(crate) head: Option<Box<crate::log::history::HeadTarget>>,
    pub(crate) sources: Vec<GenerationSources>,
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
            head: None,
            sources: Vec::new(),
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
        e.array(usize::from(self.head.is_some()));
        if let Some(head) = &self.head {
            head.encode(e);
        }
        e.array(self.sources.len());
        for source in &self.sources {
            source.put(e);
        }
    }
    pub(super) fn put(&self, e: &mut Encoder) -> Result<()> {
        e.array(6);
        self.fields(e);
        e.bytes(&self.signature.as_ref().ok_or_else(invalid)?.to_bytes());
        Ok(())
    }
    pub(super) fn read(d: &mut Decoder<'_>) -> Result<Self> {
        if d.array()? != 6 {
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
        view.head = match d.array()? {
            0 => None,
            1 => Some(Box::new(crate::log::history::HeadTarget::decode(d)?)),
            _ => return Err(invalid()),
        };
        let count = d.array()?;
        if count > PAGE_RECORDS {
            return Err(invalid());
        }
        for _ in 0..count {
            view.sources.push(GenerationSources::read(d)?);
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
        if !self.query.selected()
            || self.positions.len() != self.records.len()
            || self.records.len() != view.floors.len()
        {
            return Err(invalid());
        }
        if view.sources.len() > PAGE_RECORDS
            || view
                .sources
                .windows(2)
                .any(|pair| pair[0].generation >= pair[1].generation)
            || view.sources.iter().any(|s| {
                [&s.own, &s.recipient]
                    .into_iter()
                    .chain(s.package.as_ref())
                    .any(|at| at.author != author)
            })
        {
            return Err(invalid());
        }
        let mut e = Encoder::new();
        e.array(12)
            .bytes(DOMAIN_VIEW)
            .bytes(room)
            .uint(epoch)
            .bytes(&author)
            .bytes(&recipient);
        self.query.put(&mut e);
        view.fields(&mut e);
        e.array(self.records.len());
        let mut source_generations = 0u64;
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
            if let Ok(index) = view
                .sources
                .binary_search_by_key(&h.chain_id, |source| source.generation)
            {
                source_generations |= 1u64 << index;
            }
            e.array(4)
                .uint(*id)
                .bytes(&sha256(wire))
                .uint(h.chain_id)
                .uint(h.iteration);
        }
        if source_generations != (1u64 << view.sources.len()) - 1 {
            return Err(invalid());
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
