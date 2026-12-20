//! Typed streams (ADR-016 §"Connections, reachability and sync"): every logical
//! flow on a [`VoxConnection`] opens its own bi-stream and **types it by its first
//! frame**, so the accepting side can dispatch — `sync`, `join`, `pairwise`,
//! `rendezvous`, `tunnel`, `coord`, `circuit` — without a side channel. The kind frame is a
//! one-element canonical-CBOR array `[kind]`; an unknown kind is refused before
//! any flow-specific bytes are read.

use quinn::{RecvStream, SendStream};

use crate::cbor::{Decoder, Encoder};
use crate::error::{Error, Result};
use crate::transport::framing::{read_frame, write_frame};
use crate::transport::quic::VoxConnection;

/// The logical flow a bi-stream carries, declared by its first frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum StreamKind {
    /// ADR-008 anti-entropy sync (frontier or range mode).
    Sync = 1,
    /// The ADR-005 authenticated join exchange.
    Join = 2,
    /// Pairwise sealed control messages (SKDM delivery, ADR-006).
    Pairwise = 3,
    /// The ADR-012 rendezvous service (`PUT`/`GET` records).
    Rendezvous = 4,
    /// An ADR-013 tunnel.
    Tunnel = 5,
    /// Hole-punch coordination (ADR-012 DCUtR) relayed through an anchor.
    Coord = 6,
    /// A relay circuit (ADR-012 rung 4): QUIC packets carried through a peer.
    Circuit = 7,
    /// **"I am stopping"** (V210-93): the last thing a stopping node says on each connection,
    /// before it closes it. It carries nothing past its kind frame.
    ///
    /// A close alone is one datagram that is never sent again, and quinn (0.11.19 and earlier,
    /// quinn-rs/quinn#2785) does not send it at all while the connection's congestion window or
    /// pacer holds back stream data still queued: the close waits behind that data, the
    /// connection's closing period ends first, and the peer hears nothing. It then counts the node
    /// as up until its probing says otherwise, and reports a clean stop as silence. A stream is
    /// delivered like any data, so this is said while the connection still runs.
    Goodbye = 8,
    /// A stream (and optionally a datagram flow) between two programs on two member
    /// nodes, through the app API (ADR-022 decision 7). 9, not the 8 ADR-022 first gave it:
    /// v0.2.10 took 8 for [`StreamKind::Goodbye`].
    App = 9,
    /// **Does a member hold a claim this node just posted?** (V210-168): the claimant's node asks
    /// every member it can reach, and its client says "you hold it" only when every one folds to
    /// that claim. See `node::agreestream`. Members only. Not 9, which [`StreamKind::App`] takes.
    Agree = 10,
    /// **The identity exchange** (ADR-011 requirement 28): the first client-opened stream of every
    /// connection, carrying `ASK`, `PROVE` and `CLAIM` (`transport::identity`). It is never
    /// dispatched: a stream that opens with this kind after the exchange closes the connection
    /// (requirement 33).
    Identity = 11,
    /// **May a newcomer take a place in the room?** (V030-30, #366): the member answering a join
    /// asks every member it holds a connection to, and admits the joiner only once every one has
    /// promised it a place, so a room never exceeds its member cap. See `node::seatstream`.
    /// Members only.
    Seat = 12,
    /// Drive-authorized Session records outside the public room log (ADR-031 SA-7).
    Session = 13,
    /// Optional signed node-name metadata, independent of room and trust authority (#796).
    Presentation = 15,
    /// Optional immutable current-room evidence, separately negotiated (ADR-059 FP-4).
    #[cfg(feature = "authority-candidate")]
    Fence = 16,
    /// Daemon management only (ADR-035); never admitted by a node or room.
    Computer = 14,
}

/// The largest kind frame we will read: `[kind]` is 2 bytes; anything bigger is
/// not a kind frame.
const MAX_KIND_FRAME: usize = 16;

impl StreamKind {
    /// Resolve a kind from its wire value.
    #[must_use]
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Sync),
            2 => Some(Self::Join),
            3 => Some(Self::Pairwise),
            4 => Some(Self::Rendezvous),
            5 => Some(Self::Tunnel),
            6 => Some(Self::Coord),
            7 => Some(Self::Circuit),
            8 => Some(Self::Goodbye),
            9 => Some(Self::App),
            10 => Some(Self::Agree),
            11 => Some(Self::Identity),
            12 => Some(Self::Seat),
            13 => Some(Self::Session),
            14 => Some(Self::Computer),
            15 => Some(Self::Presentation),
            #[cfg(feature = "authority-candidate")]
            16 => Some(Self::Fence),
            _ => None,
        }
    }

    /// The wire value.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// The canonical kind frame `[kind]`.
    #[must_use]
    pub fn frame(self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.array(1).uint(u64::from(self.as_u8()));
        e.finish()
    }

    /// Parse a kind frame.
    pub fn parse(frame: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(frame);
        if d.array()? != 1 {
            return Err(Error::MalformedBundle("stream kind arity"));
        }
        let v = u8::try_from(d.uint()?).map_err(|_| Error::MalformedBundle("stream kind range"))?;
        d.finish()?;
        Self::from_u8(v).ok_or(Error::MalformedBundle("unknown stream kind"))
    }
}

/// Open a bi-stream on `conn` typed as `kind` (the kind frame is written first).
pub async fn open_typed(
    conn: &VoxConnection,
    kind: StreamKind,
) -> Result<(SendStream, RecvStream)> {
    let (mut send, recv) = conn.open_stream().await?;
    write_frame(&mut send, &kind.frame()).await?;
    Ok((send, recv))
}

/// Accept the next bi-stream on `conn` and read its kind frame. A stream the peer
/// closes before typing it, or types with an unknown kind, is an error.
///
/// A stream of a kind this node does not know is **refused with the same reset as a
/// kind the peer may not open** ([`refuse`]). They used to differ — an unknown kind
/// was dropped, which finishes the stream and stops reading with code 0, where a
/// forbidden one is reset with the coded rejection — so a peer could tell "this node
/// has no such kind" from "you may not open it". The app API relies on the two being
/// identical: an untrusted peer's `App` stream gets this same reset, so it cannot
/// learn whether the node even runs an app (ADR-022 decision 7).
pub async fn accept_typed(conn: &VoxConnection) -> Result<(StreamKind, SendStream, RecvStream)> {
    accept_typed_on(conn.quinn()).await
}

/// [`accept_typed`] on the bare quinn handle, for a caller that must wait for streams
/// **without holding the [`VoxConnection`]** — the node's per-connection stream loop, which
/// would otherwise count as a user of the connection for as long as the connection lives.
pub async fn accept_typed_on(
    conn: &quinn::Connection,
) -> Result<(StreamKind, SendStream, RecvStream)> {
    let (send, recv) = conn
        .accept_bi()
        .await
        .map_err(|_| Error::Unreachable("quic stream: the connection is closed"))?;
    read_kind(send, recv).await
}

/// Read the kind frame of a bi-stream already accepted. Waits at most
/// [`crate::transport::framing::FRAME_PATIENCE`] for it, so a caller that accepts in a loop must
/// run this on a task of its own: a peer that opens a stream and withholds its kind would
/// otherwise hold every stream it opens after it.
pub async fn read_kind(
    mut send: SendStream,
    mut recv: RecvStream,
) -> Result<(StreamKind, SendStream, RecvStream)> {
    let frame = read_frame(&mut recv, MAX_KIND_FRAME)
        .await?
        .ok_or(Error::MalformedBundle("stream closed before kind"))?;
    match StreamKind::parse(&frame) {
        Ok(kind) => Ok((kind, send, recv)),
        Err(e) => {
            refuse(&mut send, &mut recv);
            Err(e)
        }
    }
}

/// Reset both halves of a stream with the coded rejection — the same code an
/// unauthenticated peer's connection is closed with, so probing stream kinds, or
/// whether an app is listening, reveals nothing.
pub fn refuse(send: &mut SendStream, recv: &mut RecvStream) {
    let code = crate::transport::quic::close_code(crate::wire::WireError::AuthenticatorInvalid);
    let _ = send.reset(code);
    let _ = recv.stop(code);
}
