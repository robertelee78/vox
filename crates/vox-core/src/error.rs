//! Crate-wide error type.
//!
//! Foundation milestone (M0) only models the errors the foundation can actually
//! raise. Later milestones extend [`Error`] as they add real failure modes —
//! never speculatively (ADR mantra: no stubs, no "we'll fill it in later").

use crate::cbor::CborError;

/// Result alias used throughout `vox-core`.
pub type Result<T> = core::result::Result<T, Error>;

/// The unified `vox-core` error.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// TLS reported that the peers have no applicable transport protocol in common.
    #[error("incompatible Vox transport protocol")]
    ProtocolMismatch,

    /// The history protocol is an independent forward-only key security requirement.
    #[error("history protocol/security mismatch: this computer requires protocol {local}, the other reported protocol {remote}; no history or keys are exchanged; update to releases supporting the same history protocol")]
    HistoryProtocolMismatch {
        /// This running decoder's history protocol.
        local: u64,
        /// The peer's actually decoded history preamble protocol.
        remote: u64,
    },

    /// Exact history allocation pressure; retained work waits for its existing byte pool.
    #[error("history demand buffer budget is busy")]
    HistoryCapacity(Box<crate::node::history_budget::BytePressure>),

    /// Canonical-CBOR encode/decode failure (includes canonicality violations).
    #[error("cbor: {0}")]
    Cbor(#[from] CborError),

    /// A framed struct carried a 2-byte tag not in the ADR-008 registry.
    #[error("unknown struct tag {0:#06x}")]
    UnknownStructTag(u16),

    /// A framed struct carried a format version this build does not implement.
    #[error("unsupported format version {version} for struct tag {tag:#06x}")]
    UnsupportedVersion {
        /// The struct-type tag whose version was rejected.
        tag: u16,
        /// The unrecognized format version byte.
        version: u8,
    },

    /// A struct from a Vox whose times were in seconds, refused rather than read in the wrong
    /// unit (a board record: it expires anyway, and every node upgrades together).
    #[error(
        "a {what} from an older Vox (format {version}, its times in seconds); this Vox reads \
         format {current}, in milliseconds"
    )]
    OlderFormat {
        /// What it is, for a person.
        what: &'static str,
        /// The format it came in.
        version: u8,
        /// The format this build reads.
        current: u8,
    },

    /// An `algo_id` (u16) was not found in the ADR-003 registry.
    #[error("unknown algorithm id {0:#06x}")]
    UnknownAlgoId(u16),

    /// A ciphersuite id was not found in the ADR-003 registry.
    #[error("unknown ciphersuite id {0:#06x}")]
    UnknownSuite(u16),

    /// A negotiated/observed suite ranked below the channel's policy floor
    /// (ADR-003 floor-gated downgrade rejection — abort, never fall back).
    #[error("ciphersuite {observed:#06x} is below the policy floor {floor:#06x}")]
    SuiteBelowFloor {
        /// The suite that was offered/observed.
        observed: u16,
        /// The minimum suite the channel policy requires.
        floor: u16,
    },

    /// The operating-system CSPRNG was unavailable (ADR-002 identity key
    /// generation). A hard failure — Vox never falls back to a weaker source.
    #[error("operating-system CSPRNG unavailable")]
    Rng,

    /// Public-key bytes did not decode as a valid key for the named algorithm
    /// (ADR-002/003). The `algo` field is the ADR-003 algorithm ID.
    #[error("invalid key encoding for algorithm {algo:#06x}")]
    InvalidKeyEncoding {
        /// The ADR-003 algorithm ID whose key encoding was rejected.
        algo: u16,
    },

    /// Signature bytes did not decode as a structurally valid signature
    /// (ADR-002 composite signature parsing).
    #[error("invalid signature encoding")]
    InvalidSignatureEncoding,

    /// A signature failed verification (ADR-002). For composite signatures this
    /// is returned whenever *either* component half fails, without revealing
    /// which.
    #[error("signature verification failed")]
    SignatureInvalid,

    /// A signing operation failed (ADR-002). Distinct from a verification
    /// failure: this is an error producing a signature, not checking one.
    #[error("signing operation failed")]
    SigningFailed,

    /// A field carried an algorithm ID that is valid in the registry but not the
    /// one this structure requires (ADR-003 type-confusion guard at a boundary).
    #[error("unexpected algorithm {got:#06x}, expected {expected:#06x}")]
    UnexpectedAlgo {
        /// The algorithm ID actually present.
        got: u16,
        /// The algorithm ID the structure requires.
        expected: u16,
    },

    /// A consume-once one-time prekey was requested but the pool is empty
    /// (ADR-002 §2). Callers fall back to the signed last-resort prekey.
    #[error("one-time prekey pool is empty")]
    PrekeyPoolEmpty,

    /// A backup/binding bundle's declared field was inconsistent or out of range
    /// on parse (ADR-002 §Backup, §GPG integration).
    #[error("malformed identity bundle: {0}")]
    MalformedBundle(&'static str),

    /// A message on a node's control socket could not be decoded (#211). Its own variant, never
    /// [`Self::MalformedBundle`]: a bad or unknown IPC frame said "malformed identity bundle", which
    /// points at identity corruption.
    #[error("malformed control-socket message: {0}")]
    MalformedIpc(&'static str),

    /// A client sent the node a request it does not know: most often a client from another vox
    /// version (#211).
    #[error("the node does not know this request (the client may be a different vox version)")]
    UnknownIpcRequest,

    /// A received CPace public share or the derived shared point `K` was the
    /// group identity (ADR-005 CPace `scalar_mult_vfy` MUST-abort). The session
    /// is aborted: the peer either sent a degenerate share or no agreement
    /// exists.
    #[error("cpace identity-element / invalid share")]
    CpaceInvalidShare,

    /// A join message was structurally malformed (bad arity, wrong length field,
    /// missing component). Carries a static reason for diagnosis (ADR-005).
    #[error("malformed join message: {0}")]
    MalformedJoin(&'static str),

    /// An identity proof-of-possession failed (ADR-005 factor 2): either the
    /// composite signature over `sid ‖ transcript_hash` did not verify, or the
    /// presented identity's fingerprint did not match the expected one. The two
    /// are deliberately one error so a probe cannot distinguish "wrong key" from
    /// "wrong identity".
    #[error("join proof-of-possession failed")]
    JoinProofFailed,

    /// An Equihash join proof-of-work was invalid (ADR-005 anti-abuse layer 2):
    /// the solution did not verify for `(channelID, epoch, responder_nonce)`, did
    /// not meet the advertised difficulty, or its parameters were rejected.
    #[error("join proof-of-work invalid")]
    JoinPowInvalid,

    /// A framed structure exceeded a hard size limit before any allocation
    /// proportional to attacker-declared counts/lengths was performed (ADR-008
    /// anti-abuse: a declared length is never trusted ahead of the bytes behind it).
    /// Carries a static label naming the limit that was exceeded.
    #[error("declared size exceeds hard limit: {0}")]
    SizeLimitExceeded(&'static str),

    /// A governance capability token was not in the closed ADR-007 vocabulary.
    /// The evaluator's domain is closed: an unknown capability is a hard
    /// verification failure, never silently ignored (ADR-007 §"Capability
    /// vocabulary").
    #[error("unknown governance capability")]
    UnknownCapability,

    /// A governance struct (genesis record, admin-delegation cert, consent
    /// grant/revocation, admin-delegation revocation, policy update) was
    /// structurally malformed on parse — bad arity, an out-of-domain enum, a
    /// wrong-length digest/key, a field forbidden by its schema, or a genesis
    /// asking for a removed deniable room. Carries a static reason
    /// (ADR-007).
    #[error("malformed governance struct: {0}")]
    MalformedGovernance(&'static str),

    /// The caller-supplied governance causal edges contain a cycle (an entry is
    /// reachable from its own `causal_predecessors`). A real hash-linked log is
    /// acyclic by construction — a link can only name an already-existing entry —
    /// so this is malformed/adversarial input. The deterministic evaluator rejects
    /// it rather than recursing without bound (ADR-007 / ADR-008 anti-abuse:
    /// totality over *any* input, not just well-formed input).
    #[error("governance causal graph contains a cycle")]
    GovernanceCycle,

    /// An at-rest unlock failed: the AEAD over a SEK wrap, an identity-vault
    /// bundle, or a store segment did not authenticate (ADR-010 double-lock).
    /// Returned for a wrong channel passphrase, a wrong identity factor, a
    /// wrong-channel wrap, a tampered ciphertext, or a wrong KDF-profile version —
    /// they are deliberately one error so a probe cannot tell *which* factor was
    /// wrong (the at-rest analogue of [`Error::JoinProofFailed`]).
    #[error("at-rest unlock failed (wrong factor or tampered ciphertext)")]
    AtRestUnlockFailed,

    /// A SEK-backed operation (segment seal/open, re-wrap) was attempted after the
    /// app was **locked** (ADR-010 §"App-lock and memory hygiene"): the SEK was
    /// zeroized and invalidated, so it must be re-derived from both factors
    /// (re-auth) before the store can be touched again. Distinct from
    /// [`Error::AtRestUnlockFailed`] — it is not a wrong/forged factor, it is a
    /// closed door requiring re-authentication.
    #[error("at-rest store is locked; re-authenticate to obtain a fresh SEK")]
    AtRestLocked,

    /// An at-rest artifact (SEK wrap, vault bundle, store segment, content object)
    /// was structurally malformed on parse, or a KDF profile carried out-of-range
    /// Argon2id parameters. Carries a static reason (ADR-010).
    #[error("malformed at-rest artifact: {0}")]
    MalformedAtRest(&'static str),

    /// The Argon2id passphrase factor (`factor_pass`) could not be computed
    /// (ADR-010 §Double-lock). The only realistic cause is an invalid parameter
    /// profile reaching the KDF; surfaced as an error rather than panicking.
    #[error("argon2id key derivation failed")]
    Argon2Failed,

    /// A rendezvous record (member or pre-join), a multiaddr, or an endpoint list
    /// was structurally malformed on parse — bad arity, an unknown multiaddr
    /// discriminant, a wrong-length address/digest/key, a wrong struct tag, or a
    /// value out of range (ADR-012). Carries a static reason.
    #[error("malformed rendezvous artifact: {0}")]
    MalformedRendezvous(&'static str),

    /// A rendezvous record was well-formed and correctly signed but was **rejected
    /// by the reader's authenticated-store policy** (ADR-012): a stale/replayed
    /// `(seq, timestamp)` (older than the current record for that
    /// `(author, channel, epoch)`), a refresh faster than the minimum interval, a
    /// publisher that is not a channel member, an expired TTL, or a record whose
    /// `(channelID, epoch)` does not match the rendezvous key it was published
    /// under. Distinct from [`Error::MalformedRendezvous`] — the bytes are valid,
    /// the *policy* refuses them, so a poisoner cannot inject or replay endpoints.
    #[error("rendezvous record rejected by store policy: {0}")]
    RendezvousRejected(&'static str),

    /// A port-mapping exchange (PCP, RFC 6887, or NAT-PMP, RFC 6886) failed: the
    /// gateway returned a non-success result code, the response was malformed or
    /// for a different request (nonce/opcode/epoch mismatch), or the mapping the
    /// gateway granted did not satisfy the request. Carries a static reason
    /// (ADR-012 reachability ladder). A failure on one rung falls through to the
    /// next rung; it never silently claims a mapping that does not exist.
    #[error("port mapping failed: {0}")]
    PortMappingFailed(&'static str),

    /// A hole-punch coordination exchange (DCUtR-style Connect/Sync, ADR-012)
    /// failed: a malformed or out-of-sequence coordination message, a missing peer
    /// endpoint, or the half-RTT synchronization timer elapsed without a usable
    /// simultaneous-open window. Carries a static reason. Hole-punching is
    /// best-effort by nature (both-symmetric-NAT pairs cannot be punched, ADR-012);
    /// a failure degrades to the relay rung, never to a false success.
    #[error("hole-punch coordination failed: {0}")]
    HolePunchFailed(&'static str),

    /// Every rung of the reachability ladder was exhausted without establishing a
    /// connection to the peer (ADR-012): no direct candidate connected, no
    /// coordinator was reachable for a hole-punch, and no relay closed the residual.
    /// This is the honest documented limit (both peers behind CGNAT/symmetric NAT
    /// with no IPv6 and no reachable coordinator) — surfaced as an error, never a
    /// false success.
    #[error("peer unreachable: {0}")]
    Unreachable(&'static str),

    /// Every rung of the ADR-012 ladder was tried and none landed, carrying **what each
    /// rung reported**.
    ///
    /// [`Self::Unreachable`] cannot say this: the direct rung and each circuit rung fail
    /// for independent reasons, and one `&'static str` can only name one of them. Keeping
    /// whichever rung happened to finish last is worse than useless, because the direct
    /// rung is always the slowest and so always wins that race — the operator is then
    /// told about a timeout while the rung that knew the real answer is discarded
    /// (ADR-018 §8b: whatever knows why must say why).
    #[error("connection not established — {0}")]
    LadderExhausted(String),

    /// A QUIC handshake failed for a reason other than authentication: the peer refused or
    /// closed the connection, never answered, or this node's endpoint is closing.
    ///
    /// Every handshake failure used to be [`Self::SignatureInvalid`], so a peer that was shutting
    /// down, or a dial nobody answered, reached the operator as "signature verification failed" —
    /// an alarm about keys for what is a closed door (V210-81). A failure of authentication itself
    /// still is `SignatureInvalid`.
    #[error("the connection could not be set up: {0}")]
    Handshake(String),

    /// A QUIC handshake failed its **authentication** (a TLS alert), and which end refused, the
    /// alert, and why this end refused when it did (V210-143). Every such failure used to be
    /// [`Self::SignatureInvalid`], which threw the alert and the check away: a host whose dial to
    /// its anchor reached another honest node, through a port that node shared, was told only
    /// "signature verification failed".
    #[error("the connection's authentication failed: {0}")]
    HandshakeAuth(String),

    /// This node could not listen on a local address it was told to use.
    ///
    /// Carried whole rather than as a `&'static str`: "quic endpoint bind" was the only thing
    /// the daemon could say when its `--listen` port was taken, and it reached the person as
    /// `Failed(Internal)` — a bug report for what is an occupied port (PRD-001 R36).
    ///
    /// **It names its real cause** (V210-134): a port another program holds, an address this
    /// machine does not have, or whatever else the operating system said, quoted. "Something
    /// else already holds that port" for an address the machine does not have sent people
    /// looking for a process that did not exist.
    #[error("cannot listen on {addr}: {}{reason}", cause.said())]
    LocalBind {
        /// The address that could not be bound.
        addr: std::net::SocketAddr,
        /// Why, as far as the operating system's error says.
        cause: BindCause,
        /// What the operating system said.
        reason: String,
    },

    /// A tunnel operation was refused (ADR-013, ADR-017 decision 3): the host does not
    /// trust the requesting member, it is no current author of the room, or the service is
    /// dark/unknown. Default-deny, and a denial is indistinguishable from "no such service",
    /// so an unauthorized member cannot even confirm a service exists.
    #[error("tunnel denied: {0}")]
    TunnelDenied(&'static str),

    /// A live tunnel was torn down because the host withdrew the dialer's reach
    /// (ADR-017 M17.11): the identity left the host's trust keyring, or the room's
    /// author set, while bytes were still flowing. Distinct from
    /// [`Error::TunnelDenied`] on purpose — a refusal at dial time must stay
    /// indistinguishable from "no such service", but a peer whose *established*
    /// session is cut already knows it had one, so telling it why leaks nothing and
    /// saves it from retrying against a decision that will not change.
    #[error("tunnel reach withdrawn: {0}")]
    TunnelRevoked(&'static str),

    /// A tunnel was refused because the connection to that member already carries
    /// [`TUNNELS_PER_PEER`](crate::transport::quic::TUNNELS_PER_PEER) tunnels, each holding a
    /// receive window this node agreed to buffer (V210-81). Said where the tunnel was asked
    /// for; the host refuses one past it too, uniformly, as it refuses anything. Carries what
    /// the person is told: how many are open, to which services, and how to free one.
    #[error("{0}")]
    TunnelLimit(String),

    /// A node shares at most one service under a name in a room (V030-25): the name is the
    /// `<service>` part of `<service>.<node>.<room>.vox`, so two under one name would make the
    /// address mean two things. Carries the name and where the existing one lives.
    #[error("{0:?} is already the name of a service you share in this room, at {1}")]
    ServiceNameTaken(String, std::net::SocketAddr),

    /// A running tunnel was closed on purpose (V030-11): by a person (`vox tunnel close`, the
    /// TUI), at its other end, or as stuck. Carries why, in the words `vox status` shows.
    #[error("the tunnel was {0}")]
    TunnelClosed(String),

    /// A room this node joined has not yet synced with another member, so it writes nothing to
    /// it (V210-164): its identity may already have entries there that it does not hold yet.
    #[error("this room has not synced with another member since it was joined")]
    RoomNotSynced,

    /// A member holds entries of this node's own feed in a room that this node does not hold
    /// (ADR-037 R5): its profile is behind its own history, as after joining again or restoring
    /// an older backup. Writing there at a reused sequence would make it an equivocator, so it
    /// writes nothing in that room until it has recovered that history from a member; if its
    /// signed history conflicts, writes there stay frozen.
    #[error("this node's record of its own history in this room is behind what a member holds, as after joining again or restoring an older backup; it writes nothing here until that is resolved")]
    OwnHistoryBehind,

    /// A tunnel control message (service request, stream-setup handshake) or an
    /// SSH-CA certificate was structurally malformed on parse, exceeded a size
    /// bound, or carried an out-of-domain value (ADR-013). Carries a static reason.
    #[error("malformed tunnel artifact: {0}")]
    MalformedTunnel(&'static str),

    /// **Another process already holds this profile.** redb is single-writer, so one
    /// `vox` at a time may open a profile's store — and a running `vox daemon` or `vox
    /// tui` holds it for as long as it runs.
    ///
    /// Distinct from [`Error::Storage`] because the remedy is completely different and
    /// the caller is the only layer that can state it: nothing is wrong with the store,
    /// there is simply a node already running, and the verb should be asked of *that*
    /// node rather than of a second one. Collapsing it into a generic storage failure is
    /// how a person came to be told "store open: Database already open. Cannot acquire
    /// lock." for the ordinary act of running a command while their daemon was up.
    #[error("another vox already has this node open")]
    ProfileBusy,

    /// The node's persistent store (ADR-016) failed an operation: opening or
    /// creating the file, a transaction, or a table access. `op` is a static
    /// description of what was attempted; `detail` carries the engine's message
    /// (never key material — the store only ever holds sealed artifacts).
    #[error("store {op}: {detail}")]
    Storage {
        /// What was being attempted.
        op: &'static str,
        /// The underlying engine/OS message.
        detail: String,
    },

    /// A `vox://` invite link was malformed (ADR-016 §"Invite link"): wrong scheme,
    /// a bad base32 digest, a malformed or over-long anchor list, a duplicate or
    /// unknown query field. A link is untrusted input from a chat message, so
    /// nothing about it is guessed. Carries a static reason.
    // One sentence: what failed, and what to do (ADR-028 E-7). A base32 id that will not parse is
    // this error too (`link::b32_decode`), so it names both.
    #[error("that room link or id will not parse ({0}): check you copied all of it, exactly as it was sent")]
    MalformedLink(&'static str),

    /// An `--anchor` spec, or a line of the anchors file, could not be used: it is not
    /// `<fingerprint>@<host:port>` or `<fingerprint>@<multiaddr>`, its fingerprint is not
    /// base32, its port is not a number, or its host does not resolve.
    ///
    /// Its own variant because it was [`Error::MalformedLink`], which renders as
    /// "malformed room link" — so a person who mistyped `--anchor` was told their
    /// room link was wrong, and they had not given one. The two are different inputs
    /// arriving from different places and a person fixes them in different files.
    #[error("bad anchor: {0}")]
    MalformedAnchor(&'static str),

    /// The anchors file names no anchor that can be used — every line of it was skipped — and
    /// no `--anchor` was given (V210-75). **Said, never a refusal** (V210-107): the file is
    /// named and skipped, and the verb runs anchorless, reaching whoever it can reach directly.
    /// An anchor only bridges hosts that cannot otherwise reach each other (ADR-012), so a verb
    /// that truly needs one fails where it needs it, not here.
    #[error(
        "the anchors file {path} names no usable anchor ({skipped} skipped, each said above); \
         a peer this machine can reach directly needs none"
    )]
    AnchorsFileUnusable {
        /// The anchors file.
        path: String,
        /// How many of its lines were skipped; 1 for a file that cannot be read at all.
        skipped: usize,
    },

    /// The responder refused a join (ADR-016 §"Join over the network"): the coarse
    /// reason it sent on the join stream. Deliberately not a fine-grained taxonomy —
    /// a wrong passphrase already fails locally on the joiner, so the responder has
    /// no reason to confirm a guess. Carries a static reason.
    #[error("join refused: {0}")]
    JoinRefused(&'static str),

    /// The room is at its cap (`MAX_AUTHORS`, as the answering member counts it), so the member that
    /// answered the join could not admit the joiner, and refused it. Before this the refusal was
    /// dropped and the joiner was told it was in: it exited 0, a member of nothing.
    #[error("the room is full: {members} members")]
    RoomFull {
        /// How many members the refusing member holds for the room.
        members: u64,
    },

    /// **The room's last place went to another newcomer** (V030-30, #366): a member asked whether
    /// this joiner may take a place had already promised the last one to another newcomer joining
    /// at the same moment. Nobody was admitted on this joiner's account; it may try again.
    #[error("another newcomer took the room's last place at the same moment")]
    SeatTaken,

    /// A member answered that it does not count the responder a member of the room.
    /// The text names `member` by its whole fingerprint, so a client can use its local name.
    /// `unanswered` distinguishes the seat refusal frames; an unanswered question no longer
    /// produces this error in the responder's seat round (ADR-052 RG-2).
    #[error("{}", seat_not_agreed(.member, *.unanswered))]
    SeatNotAgreed {
        /// The member that did not agree.
        member: crate::hash::Digest32,
        /// It gave no answer in time, rather than an answer of its own.
        unanswered: bool,
    },

    /// The member answering a join accepted the passphrase, and then could not admit the joiner:
    /// it was locked or closing mid-join, its store would not take the write, or it already holds
    /// another key under the joiner's fingerprint (V210-128). Not [`Error::JoinRefused`], which a
    /// joiner reads as a wrong passphrase: this one was checked, and accepted. Sent only when
    /// nothing was saved, so the joiner reads it as a definite refusal.
    #[error("a member accepted the passphrase but could not admit this identity")]
    JoinNotAdmitted,

    /// The member answering a join saved its admission, or may have, and then could not confirm
    /// it: the room was detached or closed after the save, or the node stopped before the save's
    /// answer came. Not [`Error::JoinNotAdmitted`], which the joiner reads as a definite refusal:
    /// the responder sends no refusal for this one, so the joiner keeps the outcome uncertain and
    /// withdraws on its own.
    #[error("the member may have saved the joiner's admission, but could not confirm it")]
    JoinAdmissionUnsettled,

    /// The member was busy and took no step for this joiner: every one of its join slots was held,
    /// so it refused before the exchange began (V210-92), or it was saving the room for longer
    /// than a join's offer waits, after the passphrase was accepted. Says nothing about the joiner.
    #[error("a member is busy answering other joins or saving the room")]
    JoinResponderBusy,

    /// The member that answered said the room has ended (V030-08): it takes nobody in. The
    /// passphrase was never checked.
    #[error("the room has ended")]
    JoinRoomEnded,

    /// The member that answered has left the room (V030-08), so it answers no join for it.
    #[error("the member that answered has left the room")]
    JoinResponderLeft,

    /// This node ended a join it was answering, to give its slot to a joiner from a lighter source
    /// (V210-92): every slot was held and this join's source was the heaviest. Its joiner is told
    /// the member is busy, as at the cap.
    #[error("ended to answer a join from elsewhere: every join slot was held")]
    JoinEndedForNewcomer,

    /// This joiner's proof of work took longer than the responder waits for it, so the responder
    /// had stopped waiting before the solution arrived (V210-87). Both sides derive the wait from
    /// the same signed difficulty, so the joiner can say this rather than a refusal it cannot name.
    #[error(
        "this device took {solved_secs}s to solve the join's proof of work, and a member waits \
         {patience_secs}s for it"
    )]
    JoinSolveTooSlow {
        /// How long this side's grind took, in whole seconds.
        solved_secs: u64,
        /// How long the responder waits for it at the difficulty it demanded, in whole seconds.
        patience_secs: u64,
    },

    /// A peer opened a stream kind its class is not authorized to open (ADR-016
    /// §"Connections": an anchor has no channel authority, a pending joiner may
    /// open only the join stream, an unknown peer only the rendezvous service).
    /// The stream is reset with the same coded rejection an unauthenticated peer
    /// gets, so probing stream kinds reveals nothing. Carries a static reason.
    #[error("stream refused: {0}")]
    StreamRefused(&'static str),

    /// A profile lifecycle state error (ADR-016 §Profile): no identity in the
    /// profile, an identity already present, or an operation that needs the
    /// unlocked identity while the profile is locked. Carries a static reason.
    #[error("node: {0}")]
    Profile(&'static str),

    /// An authenticated computer transport returned its tagged refusal. Its words preserve the
    /// actual cancellation or policy cause; this establishes no pairing-code proof or new trust.
    #[error("computer peer refused the request: {0}")]
    ComputerRefused(String),

    /// Headless startup found the Computer's publication transition held: by a Computer change
    /// or by an ordinary publication still reading it.
    #[error("the computer's publication transition was busy")]
    ComputerTransitionBusy,

    /// An accepted local policy application lost ownership to a newer exact revision or expiry
    /// state. This is follower control flow, not a storage or authorization fault.
    #[error("computer policy changed while its prior application was pending")]
    ComputerPolicySuperseded,

    /// A data root this version does not read: a directory of it outside `nodes/` holds a vault,
    /// an anchor's key or a store, and is not a node (#423). It is refused before anything is
    /// written, and left as it is.
    #[error("{root} is not a Vox data directory this version reads: {why}")]
    DataRootNotRead {
        /// The data root.
        root: String,
        /// What in it is not this version's, and what to do.
        why: String,
    },

    /// A profile/store path could not be resolved or prepared (ADR-016 §Layout):
    /// no home directory, a directory that could not be created with the required
    /// mode, or an I/O failure on the vault file. Carries a static reason plus the
    /// OS message.
    #[error("node path {op}: {detail}")]
    Path {
        /// What was being attempted.
        op: &'static str,
        /// The underlying OS message.
        detail: String,
    },

    /// A node refused an app-API request over its control socket (ADR-022 decision 7),
    /// carrying the node's own reason — `no-listener`, not in the keyring, and so on —
    /// because the program asking has no other way to learn it.
    #[error("{0}")]
    AppRefused(String),

    /// No node could be chosen for a verb (ADR-026 C-3): what there is, and how to name one.
    #[error("{0}")]
    NoNodeChosen(String),

    /// Attaching to a node's control socket failed before any request: the connect, or
    /// the node's greeting. Said in a person's words, because each one needs a different
    /// remedy and they used to share one sentence (#191).
    #[error("{0}")]
    Ipc(IpcHandshake),

    /// A sync session did not complete, carrying the ADR-008 coded reason (#202).
    ///
    /// **Not [`Self::MalformedGovernance`].** Every sync failure used to be wrapped in it, so a
    /// peer's ordinary refusal of a colliding session read "malformed governance struct: sync
    /// failed: transport", which points at data corruption and cannot be told apart from a path
    /// that died.
    #[error("sync failed: {0}")]
    SyncFailed(crate::wire::WireError),

    /// A sync session did not complete because **the peer refused** it, with this coded reason.
    /// Kept apart from [`Self::SyncFailed`] and [`Self::SyncRejected`] so that a report can say
    /// which end stopped the session (#202's follow-up: all three used to read the same).
    #[error("sync failed: the peer refused: {0}")]
    SyncRefused(crate::wire::WireError),

    /// A sync session did not complete because **this node** refused what the peer sent, with
    /// this coded reason: an entry the log would not accept, or a frame out of protocol.
    #[error("sync failed: this node refused what the peer sent: {0}")]
    SyncRejected(crate::wire::WireError),

    /// The peer reset or stopped the stream with a coded reason (an ADR-008 [`WireError`]):
    /// it refused, deliberately, and said why. Distinct from [`Self::Unreachable`], which is a
    /// stream or connection that went away with nothing said.
    ///
    /// [`WireError`]: crate::wire::WireError
    #[error("the peer refused: {0}")]
    PeerRefused(crate::wire::WireError),
}

/// Why a node hung up, for [`IpcHandshake::HungUp`]'s message.
fn hung_up_why(still_running: bool) -> &'static str {
    if still_running {
        "it is still running, so it ended this request itself; its log says why"
    } else {
        "it is no longer running: it stopped, crashed or was stopped while answering. Start it \
         again"
    }
}

/// How an attach to a node's control socket failed ([`Error::Ipc`]).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum IpcHandshake {
    /// A client with a fixed request deadline did not receive the complete answer in time.
    #[error("the request did not finish within {secs} seconds; its outcome is unknown; open a new connection")]
    RequestTimedOut {
        /// The request's total deadline, including every page of its reply.
        secs: u64,
    },
    /// The connect itself failed: nothing is listening on the socket.
    #[error("nothing is listening on the control socket ({reason})")]
    Unreachable {
        /// The OS message.
        reason: String,
    },
    /// Something accepted the connection and closed it without greeting.
    #[error("the node closed the connection before greeting")]
    ClosedBeforeHello,
    /// The node greeted, took a request and closed the connection before replying (V210-101).
    /// Nothing was malformed: the connection ended. Whether the node is still running is asked
    /// with a fresh connection when the reply goes missing, because the two need different
    /// remedies — a node that is gone is started again, one that is still running has a log that
    /// says why it ended the request.
    #[error("the node closed the connection before replying: {}", hung_up_why(*still_running))]
    HungUp {
        /// Whether a fresh connection to the same socket was taken when the reply went missing.
        still_running: bool,
    },
    /// The connection ended under a write (V210-101). A client names it [`Self::HungUp`], once
    /// it has asked whether the node is still running; the node's side says this.
    #[error("the other end closed the control-socket connection")]
    Cut,
    /// The node greeted in another control protocol: the two are different vox versions.
    #[error(
        "the node speaks a different control protocol (this vox is protocol {mine}, the node is \
         protocol {theirs}); update one of them"
    )]
    Protocol {
        /// The protocol this vox speaks.
        mine: u64,
        /// The protocol the node greeted with.
        theirs: u64,
    },
    /// What answered did not greet at all.
    #[error("what answered on the control socket did not greet like a vox node")]
    NotHello,
    /// This process runs as root (uid 0), and a vox daemon admits no control connection from
    /// uid 0, its own user's or any other's (ADR-026 C-1): said before connecting, at once, rather
    /// than as a daemon that never answered.
    #[error(
        "this is running as root (uid 0), and the vox daemon refuses every control connection \
         from root, so nothing run as root can use it. Run vox as an ordinary user: in a \
         container, set a non-root USER (for example `podman run --user 1000 …`)"
    )]
    Root,
    /// The socket, or the process serving it, is not this user's: nothing is sent to it.
    #[error("refusing the control socket: {detail}")]
    NotYours {
        /// What was found instead.
        detail: String,
    },
    /// The node took the connection and then said nothing: it is suspended, or stuck. Waiting
    /// on it was forever (V210-83), since a suspended process's socket still accepts.
    #[error(
        "the node took the connection but did not answer within {secs} s: it may be suspended \
         (Ctrl-Z, SIGSTOP) or stuck. Resume it, or stop it and start it again"
    )]
    Silent {
        /// How long it was given.
        secs: u64,
    },
    /// A request was waiting, and a second connection then got no greeting: the node stopped
    /// answering while it worked on this one (V210-83).
    #[error(
        "the node stopped answering while this request waited: a new connection got no greeting \
         within {secs} s. It may be suspended (Ctrl-Z, SIGSTOP) or stuck. Resume it, or stop it \
         and start it again"
    )]
    StoppedAnswering {
        /// How long the new connection was given.
        secs: u64,
    },
    /// A request was waiting, and the node still greets, but its actor answered no ping: nothing
    /// sent to it will be answered (V210-83).
    #[error(
        "the node greets but has taken no command for {secs} s, so this request will not be \
         answered: it is stuck. Stop it and start it again"
    )]
    Stuck {
        /// How long the ping was given.
        secs: u64,
    },
    /// A daemon refused `Use` while stopping; its greeting identifies the process.
    #[error("the daemon is stopping")]
    DaemonStopping {
        /// The process that refused the opening, not permission to signal it.
        pid: u32,
    },
    /// The daemon answered the connection's `Use` with a refusal (ADR-026 C-2): the node is not
    /// attached for a one-shot verb, there is no such node, a wrong passphrase. Its words say what
    /// to do.
    #[error("{reason}")]
    Refused {
        /// The daemon's refusal, for a person.
        reason: String,
    },
}

/// Why a local address could not be bound, read from the operating system's error (V210-134).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindCause {
    /// Another program already holds it (`EADDRINUSE`).
    InUse,
    /// No interface of this machine has that address (`EADDRNOTAVAIL`).
    NotHere,
    /// Anything else: the operating system's own words say what.
    Other,
}

impl BindCause {
    /// The cause of `e`, a failed bind.
    #[must_use]
    pub fn of(e: &std::io::Error) -> Self {
        match e.kind() {
            std::io::ErrorKind::AddrInUse => Self::InUse,
            std::io::ErrorKind::AddrNotAvailable => Self::NotHere,
            _ => Self::Other,
        }
    }

    /// What a person is told before the operating system's own words.
    #[must_use]
    pub const fn said(self) -> &'static str {
        match self {
            Self::InUse => "another program already holds it — ",
            Self::NotHere => "it is not an address of this machine — ",
            Self::Other => "",
        }
    }
}

/// [`Error::SeatNotAgreed`]'s words.
fn seat_not_agreed(member: &crate::hash::Digest32, unanswered: bool) -> String {
    let who = crate::node::link::b32_encode(member);
    if unanswered {
        format!(
            "member {who} did not answer within {}s, and every member online must agree before the room takes a newcomer",
            crate::node::seatstream::SEAT_ANSWER_WITHIN.as_secs()
        )
    } else {
        format!(
            "member {who} does not yet count the member that answered the join a member of the room"
        )
    }
}
