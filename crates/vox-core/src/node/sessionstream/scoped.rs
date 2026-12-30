//! Private stream revision 3. Every visible coordinate belongs to one named author;
//! carrier-local storage ordinals and unrelated authors' changes never enter the wire.
//! Original signatures and native receive predicates remain mandatory after decoding.

use super::*;
use crate::node::channel::private_policy::{
    Control, Offer, Position, VerifiedControl, MAX_CONTROL,
};
use crate::transport::framing::read_frame;
use crate::transport::quic::VoxConnection;
use crate::transport::streams::{open_typed, StreamKind};

const VERSION: u64 = 3;
const MAX_OFFER_BYTES: usize = 32 * 1024;
pub(crate) const MAX_ASK: usize = MAX_OFFER_BYTES + PAGE_OVERHEAD;

/// Original public-history locators needed only for records predating `introduced`.
/// Fetch and verify the originals through native sparse admission; these are not proofs.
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

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub(crate) struct Coordinate {
    pub epoch: u64,
    pub generation: u64,
    pub iteration: u64,
}

impl Coordinate {
    pub fn put(self, e: &mut Encoder) {
        e.array(3)
            .uint(self.epoch)
            .uint(self.generation)
            .uint(self.iteration);
    }
    pub fn read(d: &mut Decoder<'_>) -> Result<Self> {
        if d.array()? != 3 {
            return Err(invalid());
        }
        Ok(Self {
            epoch: d.uint()?,
            generation: d.uint()?,
            iteration: d.uint()?,
        })
    }
    pub fn of(record: &Record) -> Self {
        let header = &record.message.header;
        Self {
            epoch: header.epoch,
            generation: header.chain_id,
            iteration: header.iteration,
        }
    }
    pub fn position(self) -> Position {
        Position {
            generation: self.generation,
            iteration: self.iteration,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Selection {
    /// Permission bootstrap, including a recipient's denial; no activity lookup.
    Policy,
    /// The author's existing bounded current-turn selection, not an archive scan.
    Current {
        nonce: [u8; 16],
        resume: Vec<u8>,
        seen: Option<Coordinate>,
    },
    Newest,
    After(Coordinate),
    Before(Coordinate),
    Exact(Vec<Coordinate>),
}

impl Selection {
    fn put(&self, e: &mut Encoder) {
        match self {
            Self::Policy => {
                e.array(1).uint(0);
            }
            Self::Current {
                nonce,
                resume,
                seen,
            } => {
                e.array(4)
                    .uint(1)
                    .bytes(nonce)
                    .bytes(resume)
                    .array(usize::from(seen.is_some()));
                if let Some(at) = seen {
                    at.put(e);
                }
            }
            Self::Newest => {
                e.array(1).uint(2);
            }
            Self::After(at) => {
                e.array(2).uint(3);
                at.put(e);
            }
            Self::Before(at) => {
                e.array(2).uint(4);
                at.put(e);
            }
            Self::Exact(coordinates) => {
                e.array(2).uint(5).array(coordinates.len());
                for at in coordinates {
                    at.put(e);
                }
            }
        }
    }
    fn read(d: &mut Decoder<'_>) -> Result<Self> {
        Ok(match (d.array()?, d.uint()?) {
            (1, 0) => Self::Policy,
            (4, 1) => {
                let nonce = d.bytes()?.try_into().map_err(|_| invalid())?;
                let token = d.bytes()?;
                if token.len() > 128 {
                    return Err(invalid());
                }
                let resume = token.to_vec();
                let seen = match d.array()? {
                    0 => None,
                    1 => Some(Coordinate::read(d)?),
                    _ => return Err(invalid()),
                };
                Self::Current {
                    nonce,
                    resume,
                    seen,
                }
            }
            (1, 2) => Self::Newest,
            (2, 3) => Self::After(Coordinate::read(d)?),
            (2, 4) => Self::Before(Coordinate::read(d)?),
            (2, 5) => {
                let count = d.array()?;
                if count == 0 || count > PAGE_RECORDS {
                    return Err(invalid());
                }
                let mut coordinates = Vec::with_capacity(count);
                for _ in 0..count {
                    coordinates.push(Coordinate::read(d)?);
                }
                if coordinates.windows(2).any(|pair| pair[0] >= pair[1]) {
                    return Err(invalid());
                }
                Self::Exact(coordinates)
            }
            _ => return Err(invalid()),
        })
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Unopenable {
    pub generation: u64,
    pub original: Digest32,
}

pub(crate) struct Ask {
    pub room: Digest32,
    pub epoch: u64,
    pub author: Digest32,
    pub author_membership: u64,
    /// Current original policy revision known by the requester, not an authorization.
    pub policy: u64,
    pub selection: Selection,
    /// A bounded receipt for generations of Deliveries this peer most recently offered,
    /// plus the newest held generation; never an inventory of all historical keys.
    /// Only durably held keys under this same policy/grant may be acknowledged.
    pub held: Vec<u64>,
    /// Exact signed recipient offer; None is an honest lack of a fresh offer.
    pub offer: Option<Vec<u8>>,
    /// The one original delivery the receiver could not open, not a blind replay request.
    pub unopenable: Option<Unopenable>,
    /// Native-only original Delivery generation bound to this request's offer,
    /// so the answer carries the key that the offer just sealed or reused. Never wire.
    pub answer_delivery: Option<u64>,
}

/// One activity-independent private-format probe on the existing Session stream.
/// It proves protocol support only; public membership, never Drive, gates its static reply.
pub(crate) struct Probe {
    pub room: Digest32,
    pub epoch: u64,
}
impl Probe {
    pub fn wire(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.array(3).uint(VERSION).bytes(&self.room).uint(self.epoch);
        e.finish()
    }
    pub fn read(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > PAGE_OVERHEAD {
            return Err(invalid());
        }
        let mut d = Decoder::new(bytes);
        if d.array()? != 3 || d.uint()? != VERSION {
            return Err(invalid());
        }
        let probe = Self {
            room: digest(&mut d)?,
            epoch: d.uint()?,
        };
        d.finish()?;
        if probe.wire() != bytes {
            return Err(invalid());
        }
        Ok(probe)
    }
    pub fn response() -> Vec<u8> {
        let mut e = Encoder::new();
        e.array(2)
            .uint(VERSION)
            .uint(u64::from(cfg!(feature = "authority-candidate")));
        e.finish()
    }
    pub fn read_response(bytes: &[u8]) -> Result<bool> {
        let mut d = Decoder::new(bytes);
        if d.array()? != 2 || d.uint()? != VERSION {
            return Err(invalid());
        }
        let current = match d.uint()? {
            0 => false,
            1 => true,
            _ => return Err(invalid()),
        };
        d.finish()?;
        Ok(current)
    }
}

pub(crate) async fn probe(conn: &VoxConnection, probe: &Probe) -> Result<Option<bool>> {
    let (mut send, mut recv) = open_typed(conn, StreamKind::Session).await?;
    write_frame(&mut send, &probe.wire()).await?;
    send.finish()
        .map_err(|_| Error::Unreachable("private protocol probe closed"))?;
    read_frame(&mut recv, PAGE_OVERHEAD)
        .await?
        .map(|wire| Probe::read_response(&wire))
        .transpose()
}

pub(crate) async fn pull(
    conn: &VoxConnection,
    ask: &Ask,
    store: &crate::node::store::Store,
    authority: Option<super::Authority>,
) -> Result<Vec<u8>> {
    let wire = ask.wire()?;
    let (mut send, mut recv) = open_typed(conn, StreamKind::Session).await?;
    if let Some(authority) = authority {
        authority
            .write(store, &ask.room, write_frame(&mut send, &wire))
            .await?;
    } else {
        // First permission discovery carries no Session state or held generations.
        // Its recipient is the author itself, never a room member or relay.
        if conn.peer_id() != ask.author
            || !matches!(ask.selection, Selection::Policy)
            || ask.policy != 0
            || !ask.held.is_empty()
            || ask.unopenable.is_some()
        {
            return Err(invalid());
        }
        write_frame(&mut send, &wire).await?;
    }
    send.finish()
        .map_err(|_| Error::Unreachable("private exchange ask closed"))?;
    read_frame(&mut recv, MAX_PAGE - 4)
        .await?
        .ok_or(Error::Unreachable("private exchange answer missing"))
}

pub(crate) async fn tell(
    conn: &VoxConnection,
    have: &Have,
    store: &crate::node::store::Store,
    authority: super::Authority,
) -> Result<bool> {
    let (mut send, mut recv) = open_typed(conn, StreamKind::Session).await?;
    authority
        .write(store, &have.room, write_frame(&mut send, &have.wire()?))
        .await?;
    send.finish()
        .map_err(|_| Error::Unreachable("private availability closed"))?;
    match read_frame(&mut recv, PAGE_OVERHEAD).await? {
        None => Ok(false),
        Some(reply) if reply == Push::settled_response() => Ok(true),
        Some(_) => Err(invalid()),
    }
}

fn invalid() -> Error {
    Error::MalformedBundle("author-scoped private exchange")
}
fn read_unopenable(d: &mut Decoder<'_>) -> Result<Option<Unopenable>> {
    match d.array()? {
        0 => Ok(None),
        2 => Ok(Some(Unopenable {
            generation: d.uint()?,
            original: digest(d)?,
        })),
        _ => Err(invalid()),
    }
}
fn put_unopenable(e: &mut Encoder, value: Option<Unopenable>) {
    e.array(if value.is_some() { 2 } else { 0 });
    if let Some(value) = value {
        e.uint(value.generation).bytes(&value.original);
    }
}

impl Ask {
    /// No private observation is sent to an arbitrary room member. A bare policy probe
    /// can go to one, but contains no known revision, key inventory or private offer.
    pub fn may_send_to(
        &self,
        peer: Digest32,
        requester: Digest32,
        policy: Option<&VerifiedControl>,
        mut membership: impl FnMut(&Digest32) -> Option<u64>,
    ) -> bool {
        if peer == self.author {
            return true;
        }
        if self.offer.is_some() || self.unopenable.is_some() {
            return false;
        }
        // Unknown-author discovery goes to the author, never to a carrier on a
        // schedule triggered by private facts. A known holder can ask another holder.
        policy.is_some_and(|policy| {
            policy.room == self.room
                && policy.epoch == self.epoch
                && policy.author == self.author
                && policy.author_membership == self.author_membership
                && policy.current_holder(&peer, &mut membership)
                && policy.current_holder(&requester, &mut membership)
        })
    }

    pub fn wire(&self) -> Result<Vec<u8>> {
        if self.held.len() > PAGE_RECORDS
            || self.held.windows(2).any(|pair| pair[0] >= pair[1])
            || self
                .offer
                .as_ref()
                .is_some_and(|offer| offer.len() > MAX_OFFER_BYTES)
        {
            return Err(invalid());
        }
        let mut e = Encoder::new();
        e.array(10)
            .uint(VERSION)
            .bytes(&self.room)
            .uint(self.epoch)
            .bytes(&self.author)
            .uint(self.author_membership)
            .uint(self.policy);
        self.selection.put(&mut e);
        e.array(self.held.len());
        for generation in &self.held {
            e.uint(*generation);
        }
        e.bytes(self.offer.as_deref().unwrap_or_default());
        put_unopenable(&mut e, self.unopenable);
        let wire = e.finish();
        if wire.len() > MAX_ASK {
            return Err(Error::SizeLimitExceeded("private exchange ask"));
        }
        Ok(wire)
    }

    pub fn read(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_ASK {
            return Err(Error::SizeLimitExceeded("private exchange ask"));
        }
        let mut d = Decoder::new(bytes);
        if d.array()? != 10 || d.uint()? != VERSION {
            return Err(invalid());
        }
        let room = digest(&mut d)?;
        let epoch = d.uint()?;
        let author = digest(&mut d)?;
        let author_membership = d.uint()?;
        let policy = d.uint()?;
        let selection = Selection::read(&mut d)?;
        let count = d.array()?;
        if count > PAGE_RECORDS {
            return Err(invalid());
        }
        let mut held = Vec::with_capacity(count);
        for _ in 0..count {
            held.push(d.uint()?);
        }
        let offer = match d.bytes()? {
            [] => None,
            bytes if bytes.len() <= MAX_OFFER_BYTES => {
                Offer::read(bytes)?;
                Some(bytes.to_vec())
            }
            _ => return Err(invalid()),
        };
        let unopenable = read_unopenable(&mut d)?;
        d.finish()?;
        let ask = Self {
            room,
            epoch,
            author,
            author_membership,
            policy,
            selection,
            held,
            offer,
            unopenable,
            answer_delivery: None,
        };
        if ask.wire()? != bytes {
            return Err(invalid());
        }
        Ok(ask)
    }
}

/// No result is not an assertion that an author has no Sessions. Policy and readiness
/// are independent, and a denied/unknown author has the same empty unavailable answer.
pub(crate) struct Page {
    pub room: Digest32,
    pub epoch: u64,
    pub author: Digest32,
    pub policy: Option<Vec<u8>>,
    pub deliveries: Vec<Vec<u8>>,
    pub records: Vec<Vec<u8>>,
    /// One marker per record: Some requires the exact unchanged legacy verifier;
    /// None is governed by the original private policy at/after `introduced`.
    pub floors: Vec<Option<(u64, u64)>>,
    pub head: Option<Box<crate::log::history::HeadTarget>>,
    pub sources: Vec<GenerationSources>,
    pub next: Vec<u8>,
    pub complete: bool,
    /// Original-author current selection, never a relay's completeness claim.
    pub current_signature: Option<Box<CompositeSignature>>,
}

impl Page {
    fn current_input(&self, ask: &Ask, recipient: Digest32) -> Result<Vec<u8>> {
        if !matches!(ask.selection, Selection::Current { .. })
            || self.room != ask.room
            || self.epoch != ask.epoch
            || self.author != ask.author
        {
            return Err(invalid());
        }
        let mut e = Encoder::new();
        e.array(12)
            .bytes(b"vox/private-current-scoped/v1\0")
            .bytes(&self.room)
            .uint(self.epoch)
            .bytes(&self.author)
            .bytes(&recipient);
        ask.selection.put(&mut e);
        e.bytes(
            &self
                .policy
                .as_ref()
                .map(|wire| sha256(wire))
                .unwrap_or_default(),
        )
        .array(self.records.len());
        for wire in &self.records {
            let record = Record::read(wire)?;
            if record.room != self.room
                || record.message.header.author_id != self.author
                || record.message.header.epoch != self.epoch
            {
                return Err(invalid());
            }
            e.array(2).bytes(&record.hash());
            Coordinate::of(&record).put(&mut e);
        }
        self.legacy_fields(&mut e);
        e.array(2).bytes(&self.next).uint(u64::from(self.complete));
        Ok(e.finish())
    }

    pub fn sign_current(
        &mut self,
        ask: &Ask,
        recipient: Digest32,
        signer: &dyn RootSigner,
    ) -> Result<()> {
        if signer.fingerprint() != self.author {
            return Err(invalid());
        }
        self.current_signature = Some(Box::new(signer.sign(&self.current_input(ask, recipient)?)?));
        Ok(())
    }

    pub fn verify_current(
        &self,
        ask: &Ask,
        recipient: Digest32,
        key: &CompositePublicKey,
    ) -> Result<()> {
        if key.fingerprint() != self.author {
            return Err(invalid());
        }
        key.verify(
            &self.current_input(ask, recipient)?,
            self.current_signature.as_deref().ok_or_else(invalid)?,
        )
    }

    fn legacy_fields(&self, e: &mut Encoder) {
        e.array(self.floors.len());
        for floor in &self.floors {
            e.array(if floor.is_some() { 2 } else { 0 });
            if let Some((iteration, first)) = floor {
                e.uint(*iteration).uint(*first);
            }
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

    /// Exact CBOR size without copying record/control payloads. The small public
    /// head/source metadata uses its native encoder; an unsigned Current builder reserves
    /// the exact signature field which will be filled after native preparation.
    pub fn encoded_len(&self, current: bool) -> usize {
        fn number(value: u64) -> usize {
            match value {
                0..=23 => 1,
                24..=255 => 2,
                256..=65535 => 3,
                65536..=4294967295 => 5,
                _ => 9,
            }
        }
        fn bytes(value: &[u8]) -> usize {
            number(value.len() as u64) + value.len()
        }
        let mut size = 1
            + 1
            + bytes(&self.room)
            + number(self.epoch)
            + bytes(&self.author)
            + bytes(self.policy.as_deref().unwrap_or_default())
            + number(self.deliveries.len() as u64);
        size += self
            .deliveries
            .iter()
            .map(|wire| bytes(wire))
            .sum::<usize>();
        size += number(self.records.len() as u64)
            + self.records.iter().map(|wire| bytes(wire)).sum::<usize>();
        size += number(self.floors.len() as u64);
        for floor in &self.floors {
            size += 1 + floor.map_or(0, |(iteration, first)| number(iteration) + number(first));
        }
        let mut metadata = Encoder::new();
        metadata.array(usize::from(self.head.is_some()));
        if let Some(head) = &self.head {
            head.encode(&mut metadata);
        }
        metadata.array(self.sources.len());
        for source in &self.sources {
            source.put(&mut metadata);
        }
        size += metadata.finish().len() + bytes(&self.next) + 1;
        size + if current || self.current_signature.is_some() {
            number(COMPOSITE_SIG_LEN as u64) + COMPOSITE_SIG_LEN
        } else {
            1
        }
    }

    pub fn wire(&self) -> Result<Vec<u8>> {
        if self.deliveries.len() > PAGE_RECORDS
            || self.records.len() > PAGE_RECORDS
            || self.floors.len() != self.records.len()
            || self.sources.len() > PAGE_RECORDS
            || self.next.len() > 128
            || self
                .policy
                .as_ref()
                .is_some_and(|wire| wire.len() > MAX_CONTROL)
            || self.deliveries.iter().any(|wire| wire.len() > MAX_CONTROL)
            || self.records.iter().any(|wire| wire.len() > MAX_RECORD)
        {
            return Err(invalid());
        }
        let mut e = Encoder::new();
        e.array(13)
            .uint(VERSION)
            .bytes(&self.room)
            .uint(self.epoch)
            .bytes(&self.author)
            .bytes(self.policy.as_deref().unwrap_or_default())
            .array(self.deliveries.len());
        for wire in &self.deliveries {
            e.bytes(wire);
        }
        e.array(self.records.len());
        for wire in &self.records {
            e.bytes(wire);
        }
        self.legacy_fields(&mut e);
        e.bytes(&self.next).uint(u64::from(self.complete)).bytes(
            self.current_signature
                .as_ref()
                .map(|signature| signature.to_bytes())
                .as_ref()
                .map_or(&[][..], |bytes| bytes.as_slice()),
        );
        let wire = e.finish();
        if wire.len() + 4 > MAX_PAGE {
            return Err(Error::SizeLimitExceeded("private exchange page"));
        }
        Ok(wire)
    }

    pub fn read(ask: &Ask, bytes: &[u8]) -> Result<Self> {
        if bytes.len() + 4 > MAX_PAGE {
            return Err(Error::SizeLimitExceeded("private exchange page"));
        }
        let mut d = Decoder::new(bytes);
        if d.array()? != 13 || d.uint()? != VERSION {
            return Err(invalid());
        }
        let room = digest(&mut d)?;
        let epoch = d.uint()?;
        let author = digest(&mut d)?;
        if room != ask.room || epoch != ask.epoch || author != ask.author {
            return Err(invalid());
        }
        let policy = match d.bytes()? {
            [] => None,
            wire if wire.len() <= MAX_CONTROL => {
                let control = Control::read(wire)?;
                if control.room != room || control.epoch != epoch || control.author != author {
                    return Err(invalid());
                }
                Some(wire.to_vec())
            }
            _ => return Err(invalid()),
        };
        let count = d.array()?;
        if count > PAGE_RECORDS {
            return Err(invalid());
        }
        let mut deliveries = Vec::with_capacity(count);
        for _ in 0..count {
            let wire = d.bytes()?;
            let control = Control::read(wire)?;
            if control.room != room
                || control.epoch != epoch
                || control.author != author
                || !matches!(
                    control.body,
                    crate::node::channel::private_policy::Body::Delivery { .. }
                )
            {
                return Err(invalid());
            }
            deliveries.push(wire.to_vec());
        }
        let count = d.array()?;
        if count > PAGE_RECORDS {
            return Err(invalid());
        }
        let mut records = Vec::with_capacity(count);
        for _ in 0..count {
            let wire = d.bytes()?;
            let record = Record::read(wire)?;
            if record.room != room
                || record.message.header.epoch != epoch
                || record.message.header.author_id != author
            {
                return Err(invalid());
            }
            records.push(wire.to_vec());
        }
        let floor_count = d.array()?;
        if floor_count != records.len() {
            return Err(invalid());
        }
        let mut floors = Vec::with_capacity(floor_count);
        for _ in 0..floor_count {
            floors.push(match d.array()? {
                0 => None,
                2 => Some((d.uint()?, d.uint()?)),
                _ => return Err(invalid()),
            });
        }
        let head = match d.array()? {
            0 => None,
            1 => Some(Box::new(crate::log::history::HeadTarget::decode(&mut d)?)),
            _ => return Err(invalid()),
        };
        let source_count = d.array()?;
        if source_count > PAGE_RECORDS {
            return Err(invalid());
        }
        let mut sources = Vec::with_capacity(source_count);
        for _ in 0..source_count {
            sources.push(GenerationSources::read(&mut d)?);
        }
        let token = d.bytes()?;
        if token.len() > 128 {
            return Err(invalid());
        }
        let next = token.to_vec();
        let complete = match d.uint()? {
            0 => false,
            1 => true,
            _ => return Err(invalid()),
        };
        let current_signature = match d.bytes()? {
            [] if !matches!(&ask.selection, Selection::Current { .. }) => None,
            bytes if matches!(&ask.selection, Selection::Current { .. }) => {
                let signature: [u8; COMPOSITE_SIG_LEN] = bytes
                    .try_into()
                    .map_err(|_| Error::InvalidSignatureEncoding)?;
                Some(Box::new(CompositeSignature::from_bytes(&signature)?))
            }
            _ => return Err(invalid()),
        };
        d.finish()?;
        let page = Self {
            room,
            epoch,
            author,
            policy,
            deliveries,
            records,
            floors,
            head,
            sources,
            next,
            complete,
            current_signature,
        };
        if page.wire()? != bytes {
            return Err(invalid());
        }
        page.validate_selection(ask)?;
        Ok(page)
    }

    /// Structural request binding only. The native owner admits policy first, keys
    /// second and records last; no decoded page is itself authorization or receipt.
    fn validate_selection(&self, ask: &Ask) -> Result<()> {
        let mut previous = None;
        let mut seen = std::collections::BTreeSet::new();
        for wire in &self.records {
            let record = Record::read(wire)?;
            let at = Coordinate::of(&record);
            if !seen.insert(at) {
                return Err(invalid());
            }
            let allowed = match &ask.selection {
                Selection::Policy => false,
                Selection::Current { .. } => true,
                Selection::Newest => previous.is_none_or(|previous| at < previous),
                Selection::After(bound) => {
                    at > *bound && previous.is_none_or(|previous| at > previous)
                }
                Selection::Before(bound) => {
                    at < *bound && previous.is_none_or(|previous| at < previous)
                }
                Selection::Exact(wanted) => {
                    wanted.binary_search(&at).is_ok()
                        && previous.is_none_or(|previous| at > previous)
                }
            };
            if !allowed {
                return Err(invalid());
            }
            previous = Some(at);
        }
        if self
            .sources
            .windows(2)
            .any(|pair| pair[0].generation >= pair[1].generation)
            || self.sources.iter().any(|source| {
                [&source.own, &source.recipient]
                    .into_iter()
                    .chain(source.package.as_ref())
                    .any(|reference| reference.author != self.author)
            })
        {
            return Err(invalid());
        }
        if matches!(ask.selection, Selection::Policy)
            && (!self.next.is_empty()
                || self.complete
                || self.head.is_some()
                || !self.sources.is_empty())
        {
            return Err(invalid());
        }
        Ok(())
    }
}

/// An original permission or recipient-sealed control may bootstrap its intended
/// audience before any Have is acted on. A denial never carries an activity hint.
pub(crate) struct Push {
    pub control: Vec<u8>,
    pub have: Option<Have>,
}
impl Push {
    pub fn settled_response() -> Vec<u8> {
        let mut e = Encoder::new();
        e.array(1).uint(VERSION);
        e.finish()
    }

    pub fn wire(&self) -> Result<Vec<u8>> {
        let control = Control::read(&self.control)?;
        if matches!(
            control.body,
            crate::node::channel::private_policy::Body::Denial { .. }
        ) && self.have.is_some()
        {
            return Err(invalid());
        }
        let mut e = Encoder::new();
        e.array(4).uint(VERSION).uint(0).bytes(&self.control).bytes(
            &self
                .have
                .as_ref()
                .map(Have::wire)
                .transpose()?
                .unwrap_or_default(),
        );
        let wire = e.finish();
        if wire.len() > MAX_CONTROL + PAGE_OVERHEAD {
            return Err(invalid());
        }
        Ok(wire)
    }
    pub fn read(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_CONTROL + PAGE_OVERHEAD {
            return Err(invalid());
        }
        let mut d = Decoder::new(bytes);
        if d.array()? != 4 || d.uint()? != VERSION || d.uint()? != 0 {
            return Err(invalid());
        }
        let control = d.bytes()?;
        Control::read(control)?;
        let control = control.to_vec();
        let have = match d.bytes()? {
            [] => None,
            bytes => Some(Have::read(bytes)?),
        };
        d.finish()?;
        let push = Self { control, have };
        if push.wire()? != bytes {
            return Err(invalid());
        }
        Ok(push)
    }
}

pub(crate) async fn push(
    conn: &VoxConnection,
    push: &Push,
    store: &crate::node::store::Store,
    room: &Digest32,
    authority: super::Authority,
) -> Result<()> {
    let (mut send, mut recv) = open_typed(conn, StreamKind::Session).await?;
    authority
        .write(store, room, write_frame(&mut send, &push.wire()?))
        .await?;
    send.finish()
        .map_err(|_| Error::Unreachable("private control push closed"))?;
    if read_frame(&mut recv, PAGE_OVERHEAD).await?.as_deref()
        != Some(Push::settled_response().as_slice())
    {
        return Err(Error::Unreachable("private control push did not settle"));
    }
    Ok(())
}

/// A privately sent availability hint for exactly one author. It is never an assertion of
/// complete history, and it contains no carrier-local cursor, row count or other author.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Have {
    pub room: Digest32,
    pub epoch: u64,
    pub author: Digest32,
    pub author_membership: u64,
    pub policy: u64,
    pub latest: Option<Coordinate>,
}

impl Have {
    pub fn may_send_to(
        &self,
        carrier: Digest32,
        recipient: Digest32,
        policy: &VerifiedControl,
        mut membership: impl FnMut(&Digest32) -> Option<u64>,
    ) -> bool {
        use crate::node::channel::private_policy::Body;
        let Body::State { effective, .. } = &policy.body else {
            return false;
        };
        self.author_membership == policy.author_membership
            && self.policy == policy.revision
            && self.room == policy.room
            && self.epoch == policy.epoch
            && self.author == policy.author
            && policy.current_holder(&carrier, &mut membership)
            && policy.current_holder(&recipient, &mut membership)
            && self
                .latest
                .is_none_or(|at| at.epoch == self.epoch && at.generation <= effective.generation)
    }

    pub fn wire(&self) -> Result<Vec<u8>> {
        if self.policy == 0 || self.latest.is_some_and(|at| at.epoch != self.epoch) {
            return Err(invalid());
        }
        let mut e = Encoder::new();
        e.array(7)
            .uint(VERSION)
            .bytes(&self.room)
            .uint(self.epoch)
            .bytes(&self.author)
            .uint(self.author_membership)
            .uint(self.policy)
            .array(usize::from(self.latest.is_some()));
        if let Some(at) = self.latest {
            at.put(&mut e);
        }
        Ok(e.finish())
    }

    pub fn read(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > PAGE_OVERHEAD {
            return Err(invalid());
        }
        let mut d = Decoder::new(bytes);
        if d.array()? != 7 || d.uint()? != VERSION {
            return Err(invalid());
        }
        let room = digest(&mut d)?;
        let epoch = d.uint()?;
        let author = digest(&mut d)?;
        let author_membership = d.uint()?;
        let policy = d.uint()?;
        let latest = match d.array()? {
            0 => None,
            1 => Some(Coordinate::read(&mut d)?),
            _ => return Err(invalid()),
        };
        d.finish()?;
        let have = Self {
            room,
            epoch,
            author,
            author_membership,
            policy,
            latest,
        };
        if have.wire()? != bytes {
            return Err(invalid());
        }
        Ok(have)
    }
}
