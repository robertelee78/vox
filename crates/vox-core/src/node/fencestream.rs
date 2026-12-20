//! Optional immutable fence-post transfer. No history handshake or entry kind changes.
//! The first exchange is a capability probe; artifacts are requested only after support.

use quinn::{RecvStream, SendStream};

use crate::cbor::{Decoder, Encoder};
use crate::error::{Error, Result};
use crate::hash::Digest32;
use crate::node::fence_post::{Manifest, Subject};
use crate::node::store::Store;
use crate::transport::framing::{read_frame, write_frame};
use crate::transport::quic::VoxConnection;
use crate::transport::streams::{open_typed, StreamKind};

pub(crate) const MAX_FRAME_BYTES: usize = 256 * 1024;
pub(crate) const MAX_ANSWER_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_SUBJECTS: usize = 128;
pub(crate) const MAX_PAGES: usize = 4;
/// Input, decoded page copies and transaction scratch share the existing live reservation.
pub(crate) const ANSWER_ENVELOPE: usize = 4 * MAX_ANSWER_BYTES;
const VERSION: u64 = 1;

pub(crate) struct Ask {
    pub(crate) room: Digest32,
    pub(crate) epoch: u64,
    pub(crate) query: Query,
}

pub(crate) enum Query {
    Probe,
    Announce {
        generation: u64,
    },
    Discover {
        subjects: Vec<Subject>,
    },
    Pages {
        subject: Subject,
        manifest: Digest32,
        first: u32,
    },
}

pub(crate) enum Answer {
    Supported,
    /// Not currently available or not authorized. This is not evidence of absence.
    Unavailable,
    Manifests(Vec<Manifest>),
    Pages {
        manifest: Digest32,
        first: u32,
        pages: Vec<Vec<u8>>,
    },
}

fn invalid(reason: &'static str) -> Error {
    Error::MalformedBundle(reason)
}

fn digest(d: &mut Decoder<'_>) -> Result<Digest32> {
    d.bytes()?
        .try_into()
        .map_err(|_| invalid("fence transfer digest"))
}

fn subjects_ordered(subjects: &[Subject]) -> bool {
    subjects.windows(2).all(|pair| pair[0] < pair[1])
}

impl Ask {
    fn wire(&self) -> Result<Vec<u8>> {
        let mut e = Encoder::new();
        e.array(4).uint(VERSION).bytes(&self.room).uint(self.epoch);
        match &self.query {
            Query::Probe => {
                e.array(1).uint(0);
            }
            Query::Announce { generation } => {
                if *generation == 0 {
                    return Err(invalid("fence transfer generation"));
                }
                e.array(2).uint(3).uint(*generation);
            }
            Query::Discover { subjects } => {
                if subjects.is_empty()
                    || subjects.len() > MAX_SUBJECTS
                    || !subjects_ordered(subjects)
                {
                    return Err(invalid("fence transfer subjects"));
                }
                e.array(2).uint(1).array(subjects.len());
                for subject in subjects {
                    subject.encode(&mut e);
                }
            }
            Query::Pages {
                subject,
                manifest,
                first,
            } => {
                e.array(4).uint(2);
                subject.encode(&mut e);
                e.bytes(manifest).uint(u64::from(*first));
            }
        }
        Ok(e.finish())
    }
}

pub(crate) async fn read_ask(recv: &mut RecvStream) -> Result<Ask> {
    let bytes = read_frame(recv, 16 * 1024)
        .await?
        .ok_or_else(|| invalid("fence transfer request missing"))?;
    let mut d = Decoder::new(&bytes);
    if d.array()? != 4 || d.uint()? != VERSION {
        return Err(invalid("fence transfer protocol"));
    }
    let room = digest(&mut d)?;
    let epoch = d.uint()?;
    let query = match (d.array()?, d.uint()?) {
        (1, 0) => Query::Probe,
        (2, 1) => {
            let count = d.array()?;
            if count == 0 || count > MAX_SUBJECTS {
                return Err(Error::SizeLimitExceeded("fence transfer subjects"));
            }
            let mut subjects = Vec::with_capacity(count);
            for _ in 0..count {
                subjects.push(Subject::decode(&mut d)?);
            }
            if !subjects_ordered(&subjects) {
                return Err(invalid("fence transfer subject order"));
            }
            Query::Discover { subjects }
        }
        (4, 2) => Query::Pages {
            subject: Subject::decode(&mut d)?,
            manifest: digest(&mut d)?,
            first: u32::try_from(d.uint()?).map_err(|_| invalid("fence transfer page index"))?,
        },
        (2, 3) => {
            let generation = d.uint()?;
            if generation == 0 {
                return Err(invalid("fence transfer generation"));
            }
            Query::Announce { generation }
        }
        _ => return Err(invalid("fence transfer purpose")),
    };
    d.finish()?;
    let ask = Ask { room, epoch, query };
    // Canonical spelling is part of the request identity, not a transport hint.
    if ask.wire()? != bytes {
        return Err(invalid("noncanonical fence transfer request"));
    }
    Ok(ask)
}

fn frame(e: Encoder) -> Result<Vec<u8>> {
    let bytes = e.finish();
    if bytes.len() + 4 > MAX_FRAME_BYTES {
        return Err(Error::SizeLimitExceeded("fence transfer frame"));
    }
    Ok(bytes)
}

impl Answer {
    fn frames(self) -> Result<Vec<Vec<u8>>> {
        let mut header = Encoder::new();
        let mut frames = Vec::new();
        match self {
            Self::Supported => {
                header.array(2).uint(VERSION).uint(0);
                frames.push(frame(header)?);
            }
            Self::Unavailable => {
                header.array(2).uint(VERSION).uint(1);
                frames.push(frame(header)?);
            }
            Self::Manifests(manifests) => {
                if manifests.len() > MAX_SUBJECTS
                    || manifests
                        .windows(2)
                        .any(|pair| pair[0].subject >= pair[1].subject)
                {
                    return Err(invalid("fence transfer manifest order"));
                }
                header
                    .array(3)
                    .uint(VERSION)
                    .uint(2)
                    .uint(manifests.len() as u64);
                frames.push(frame(header)?);
                for manifest in manifests {
                    let mut e = Encoder::new();
                    e.array(3).uint(VERSION).uint(4).bytes(&manifest.to_wire());
                    frames.push(frame(e)?);
                }
            }
            Self::Pages {
                manifest,
                first,
                pages,
            } => {
                if pages.is_empty() || pages.len() > MAX_PAGES {
                    return Err(invalid("fence transfer page count"));
                }
                header
                    .array(5)
                    .uint(VERSION)
                    .uint(3)
                    .bytes(&manifest)
                    .uint(u64::from(first))
                    .uint(pages.len() as u64);
                frames.push(frame(header)?);
                for (offset, bytes) in pages.into_iter().enumerate() {
                    if bytes.len() > crate::node::fence_post::PAGE_BYTES {
                        return Err(Error::SizeLimitExceeded("fence transfer page"));
                    }
                    let index = first
                        .checked_add(offset as u32)
                        .ok_or_else(|| invalid("fence transfer page index"))?;
                    let mut e = Encoder::new();
                    e.array(4)
                        .uint(VERSION)
                        .uint(5)
                        .uint(u64::from(index))
                        .bytes(&bytes);
                    frames.push(frame(e)?);
                }
            }
        }
        if frames.iter().map(|bytes| bytes.len() + 4).sum::<usize>() > MAX_ANSWER_BYTES {
            return Err(Error::SizeLimitExceeded("fence transfer answer"));
        }
        Ok(frames)
    }
}

/// Writes no artifact byte after the caller's current membership/service/room fence fails.
/// The check and every physical write poll share the store's existing emission fence.
pub(crate) async fn answer(
    send: &mut SendStream,
    answer: Answer,
    store: &Store,
    mut still: impl FnMut() -> Result<()>,
) -> Result<()> {
    let frames = answer.frames()?;
    for bytes in frames {
        crate::node::sessionstream::write_checked(
            store.emission(),
            &mut still,
            write_frame(send, &bytes),
        )
        .await?;
    }
    crate::node::sessionstream::write_checked(store.emission(), &mut still, async {
        send.finish()
            .map_err(|_| Error::Unreachable("fence transfer answer closed"))
    })
    .await
}

#[derive(Clone, Copy)]
enum Header {
    Supported,
    Unavailable,
    Manifests(usize),
    Pages {
        manifest: Digest32,
        first: u32,
        count: usize,
    },
}

fn header(bytes: &[u8]) -> Result<Header> {
    let mut d = Decoder::new(bytes);
    let arity = d.array()?;
    if d.uint()? != VERSION {
        return Err(invalid("fence transfer answer protocol"));
    }
    let result = match (arity, d.uint()?) {
        (2, 0) => Header::Supported,
        (2, 1) => Header::Unavailable,
        (3, 2) => {
            let count =
                usize::try_from(d.uint()?).map_err(|_| invalid("fence transfer manifest count"))?;
            if count > MAX_SUBJECTS {
                return Err(Error::SizeLimitExceeded("fence transfer manifests"));
            }
            Header::Manifests(count)
        }
        (5, 3) => {
            let manifest = digest(&mut d)?;
            let first =
                u32::try_from(d.uint()?).map_err(|_| invalid("fence transfer page index"))?;
            let count =
                usize::try_from(d.uint()?).map_err(|_| invalid("fence transfer page count"))?;
            if count == 0 || count > MAX_PAGES {
                return Err(Error::SizeLimitExceeded("fence transfer pages"));
            }
            Header::Pages {
                manifest,
                first,
                count,
            }
        }
        _ => return Err(invalid("fence transfer answer purpose")),
    };
    d.finish()?;
    Ok(result)
}

/// Connection-private input, no shared reservation held across a network wait. Decoding and
/// all durable writes happen only after the loop admits its existing live receive credits.
pub(crate) struct Received {
    header: Header,
    frames: Vec<Vec<u8>>,
}

pub(crate) async fn pull(conn: &VoxConnection, ask: &Ask) -> Result<Received> {
    let (mut send, mut recv) = open_typed(conn, StreamKind::Fence).await?;
    write_frame(&mut send, &ask.wire()?).await?;
    send.finish()
        .map_err(|_| Error::Unreachable("fence transfer request closed"))?;
    let bytes = read_frame(&mut recv, MAX_FRAME_BYTES - 4)
        .await?
        .ok_or_else(|| invalid("fence transfer answer missing"))?;
    let header = header(&bytes)?;
    let count = match header {
        Header::Supported | Header::Unavailable => 0,
        Header::Manifests(count) | Header::Pages { count, .. } => count,
    };
    let mut total = bytes.len() + 4;
    let mut frames = Vec::with_capacity(count);
    for _ in 0..count {
        let remaining = MAX_ANSWER_BYTES
            .checked_sub(total + 4)
            .ok_or(Error::SizeLimitExceeded("fence transfer answer"))?;
        let bytes = read_frame(&mut recv, remaining.min(MAX_FRAME_BYTES - 4))
            .await?
            .ok_or_else(|| invalid("fence transfer truncated answer"))?;
        total += bytes.len() + 4;
        frames.push(bytes);
    }
    // No unbounded trailing frame is allocated merely to check the peer's FIN.
    if read_frame(&mut recv, 0).await?.is_some() {
        return Err(invalid("fence transfer trailing answer"));
    }
    Ok(Received { header, frames })
}

impl Received {
    pub(crate) fn decode(self, ask: &Ask) -> Result<Answer> {
        match (self.header, &ask.query) {
            (Header::Unavailable, _) => Ok(Answer::Unavailable),
            (Header::Supported, Query::Probe | Query::Announce { .. }) => Ok(Answer::Supported),
            (Header::Manifests(_), Query::Discover { subjects }) => {
                let mut manifests = Vec::with_capacity(self.frames.len());
                for bytes in self.frames {
                    let mut d = Decoder::new(&bytes);
                    if d.array()? != 3 || d.uint()? != VERSION || d.uint()? != 4 {
                        return Err(invalid("fence transfer manifest frame"));
                    }
                    let manifest = Manifest::from_wire(d.bytes()?)?;
                    d.finish()?;
                    if manifest.room != ask.room
                        || manifest.epoch != ask.epoch
                        || subjects.binary_search(&manifest.subject).is_err()
                    {
                        return Err(invalid("fence transfer manifest binding"));
                    }
                    manifests.push(manifest);
                }
                if manifests
                    .windows(2)
                    .any(|pair| pair[0].subject >= pair[1].subject)
                {
                    return Err(invalid("fence transfer manifest order"));
                }
                Ok(Answer::Manifests(manifests))
            }
            (
                Header::Pages {
                    manifest, first, ..
                },
                Query::Pages {
                    manifest: wanted,
                    first: start,
                    ..
                },
            ) if manifest == *wanted && first == *start => {
                let mut pages = Vec::with_capacity(self.frames.len());
                for (offset, bytes) in self.frames.into_iter().enumerate() {
                    let mut d = Decoder::new(&bytes);
                    if d.array()? != 4
                        || d.uint()? != VERSION
                        || d.uint()? != 5
                        || d.uint()? != u64::from(first) + offset as u64
                    {
                        return Err(invalid("fence transfer page order"));
                    }
                    let page = d.bytes()?;
                    if page.len() > crate::node::fence_post::PAGE_BYTES {
                        return Err(Error::SizeLimitExceeded("fence transfer page"));
                    }
                    pages.push(page.to_vec());
                    d.finish()?;
                }
                Ok(Answer::Pages {
                    manifest,
                    first,
                    pages,
                })
            }
            _ => Err(invalid("fence transfer answer binding")),
        }
    }
}
