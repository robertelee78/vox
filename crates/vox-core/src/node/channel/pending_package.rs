//! Selected key delivery, receiver installation and cursor acknowledgement. No live room
//! state or retained history crosses native writer admission.
use super::private_policy::{Body as PrivateBody, Permission, Position, VerifiedControl};
use super::session_projection::private_controls::{self, Slot as PrivateSlot};
use super::*;
use crate::atrest::sek::WeakSek;
use crate::node::prekeys::OneTimeReservation;

type PrivateTrustNonce = Option<[u8; crate::atrest::sek::NONCE_LEN]>;

struct PrivateSource {
    control: VerifiedControl,
    carrier: Digest32,
    authority: PrivateTrustNonce,
    policy: Digest32,
    memberships: BTreeMap<Digest32, u64>,
    permission: Permission,
    retained_receivers: BTreeSet<(Digest32, u64)>,
}

impl PrivateSource {
    fn check(
        &self,
        batch: &crate::node::store::Batch<'_>,
        sek: &Sek,
        room: &Digest32,
        recipient: &Digest32,
    ) -> Result<()> {
        if batch.get_meta_prefix::<{ crate::atrest::sek::NONCE_LEN }>(
            crate::node::trust::TRUST_META_KEY,
        )? != self.authority
        {
            return Err(Error::StreamRefused("private trust incarnation changed"));
        }
        let state = private_controls::read_in(
            batch,
            sek,
            room,
            PrivateSlot::Current {
                author: self.control.author,
                recipient: *recipient,
            },
        )?
        .ok_or(Error::StreamRefused("private Session policy unavailable"))?;
        if state.control.hash() != self.policy
            || !state.control.accepts_delivery(&self.control, recipient)
            || !state
                .control
                .current_holder(&self.carrier, |peer| self.memberships.get(peer).copied())
            || !state
                .control
                .current_holder(recipient, |peer| self.memberships.get(peer).copied())
        {
            return Err(Error::StreamRefused(
                "private Session delivery authority changed",
            ));
        }
        Ok(())
    }

    fn check_receipt(
        &self,
        batch: &crate::node::store::Batch<'_>,
        sek: &Sek,
        room: &Digest32,
        receipt: &private_controls::HeldReceipt,
    ) -> Result<()> {
        let state = private_controls::read_in(
            batch,
            sek,
            room,
            PrivateSlot::Current {
                author: receipt.author(),
                recipient: receipt.recipient(),
            },
        )?
        .ok_or(Error::StreamRefused("private Session policy unavailable"))?;
        if !receipt.covers_delivery(&self.control)
            || !receipt.permitted_by(&state.control, &self.carrier, |peer| {
                self.memberships.get(peer).copied()
            })
            || private_controls::read_held_in(
                batch,
                sek,
                room,
                &receipt.author(),
                &receipt.recipient(),
                receipt.mark().generation,
            )? != Some(*receipt)
        {
            return Err(Error::StreamRefused("private Session held receipt changed"));
        }
        if state.control.permits(
            &self.carrier,
            &receipt.recipient(),
            &receipt.author(),
            receipt.epoch(),
            receipt.mark(),
            |peer| self.memberships.get(peer).copied(),
        ) != Permission::Permitted
        {
            return Err(Error::StreamRefused(
                "private Session held receipt outside current grant",
            ));
        }
        Ok(())
    }
}

/// Existing public-catalog ingress only; never an additional private opening trigger.
struct LegacyPrivateGate {
    author: Digest32,
    epoch: u64,
    mark: Position,
    published: bool,
    memberships: BTreeMap<Digest32, u64>,
}

impl LegacyPrivateGate {
    fn permits(&self, state: Option<&VerifiedControl>, recipient: &Digest32) -> Result<bool> {
        let Some(state) = state else { return Ok(false) };
        if !self.published
            || state.permits(
                recipient,
                recipient,
                &self.author,
                self.epoch,
                self.mark,
                |peer| self.memberships.get(peer).copied(),
            ) == Permission::Refused
        {
            return Err(Error::StreamRefused(
                "public Session package is outside the current private grant",
            ));
        }
        Ok(true)
    }

    fn check(
        &self,
        batch: &crate::node::store::Batch<'_>,
        sek: &Sek,
        room: &Digest32,
        recipient: &Digest32,
    ) -> Result<bool> {
        let state = private_controls::read_in(
            batch,
            sek,
            room,
            PrivateSlot::Current {
                author: self.author,
                recipient: *recipient,
            },
        )?;
        self.permits(state.as_ref().map(|saved| &saved.control), recipient)
    }
}

fn check_legacy_release(
    store: &Store,
    sek: &Sek,
    pending: &Capsule,
    author: Digest32,
    epoch: u64,
    mark: Position,
) -> Result<()> {
    let snapshot = store.snapshot()?;
    let view = governance::View::pinned(&snapshot, sek, &pending.room, pending.root, pending.now)?;
    let restored = !view.validated_member_removals(&author)?.is_empty()
        || !view.validated_member_removals(&pending.me)?.is_empty();
    drop(view);
    drop(snapshot);
    let key = (author, pending.me, epoch, mark.generation);
    let floor = session_projection::floor_index::authorized_floor_progress(
        store,
        sek,
        &pending.room,
        pending.root,
        pending.now,
        &key,
        pending.membership,
        restored,
        true,
    )?
    .decided()?;
    let range = session_projection::floor_index::continuity_progress(
        store,
        sek,
        &pending.room,
        &author,
        &pending.me,
        pending.membership,
    )?
    .decided()?;
    if !floor.is_some_and(|(membership, iteration, _)| {
        membership == pending.membership && mark.iteration >= iteration
    }) || !range
        .is_some_and(|(lo, hi)| lo <= (epoch, mark.generation) && (epoch, mark.generation) <= hi)
    {
        return Err(Error::StreamRefused(
            "private Session legacy release unavailable",
        ));
    }
    Ok(())
}

pub(crate) use super::key_package_queue::{Pending as PendingPackage, Progress};
pub(crate) type SessionSlot = Arc<std::sync::Mutex<Option<crate::pairwise::session::Session>>>;

const EXCLUDED_SESSION_GENERATION: &str =
    "private Session generation is outside current Drive continuity";

#[cfg(feature = "authority-candidate")]
fn terminal_open_error(error: &Error) -> bool {
    matches!(
        error,
        Error::Cbor(_)
            | Error::UnknownStructTag(_)
            | Error::UnsupportedVersion { .. }
            | Error::MalformedBundle(_)
            | Error::InvalidKeyEncoding { .. }
            | Error::InvalidSignatureEncoding
            | Error::SizeLimitExceeded(_)
    )
}

/// `VOX_MUTANT_MP10_KEYS=<boundary>` (ADR-053 MP-10, proofs only): switch one key boundary off
/// at its own line so its act can show it is the only thing in the way. Says so once.
#[cfg(feature = "test-knobs")]
pub(crate) fn key_boundary_off(boundary: &str) -> bool {
    static MODE: std::sync::LazyLock<Option<String>> = std::sync::LazyLock::new(|| {
        let mode = std::env::var("VOX_MUTANT_MP10_KEYS").ok();
        if let Some(mode) = &mode {
            eprintln!("vox: VOX_MUTANT_MP10_KEYS={mode} engaged: that key boundary is off");
        }
        mode
    });
    MODE.as_deref() == Some(boundary)
}

#[cfg(not(feature = "test-knobs"))]
pub(crate) const fn key_boundary_off(_boundary: &str) -> bool {
    false
}

pub(crate) struct OutboundFrame {
    pub(crate) frame: Vec<u8>,
    pub(crate) one_time_prekey: Option<u64>,
    pub(crate) opening: Digest32,
}

pub(crate) enum Work {
    PrivateOpen {
        control: VerifiedControl,
        carrier: Digest32,
        authority: PrivateTrustNonce,
        ring: Arc<tokio::sync::Mutex<crate::node::prekeys::PrekeyRing>>,
        trusted: BTreeSet<Digest32>,
    },
    PrivateInstall {
        control: VerifiedControl,
        carrier: Digest32,
        authority: PrivateTrustNonce,
        skdm: Box<Skdm>,
    },
    #[cfg(feature = "authority-candidate")]
    OpenCurrent {
        body: crate::node::history_stream::pull::CurrentBody,
        ring: Arc<tokio::sync::Mutex<crate::node::prekeys::PrekeyRing>>,
        trusted: BTreeSet<Digest32>,
    },
    #[cfg(feature = "authority-candidate")]
    InstallCurrent {
        source: Box<super::current::CurrentKeySource>,
        skdm: Option<Box<Skdm>>,
    },
    Select {
        trust_digest: Digest32,
        replay: bool,
    },
    Open {
        pending: PendingPackage,
        context: crate::join::session::JoinContext,
        ring: Arc<tokio::sync::Mutex<crate::node::prekeys::PrekeyRing>>,
        trusted: BTreeSet<Digest32>,
    },
    Respond {
        initial: Box<crate::pairwise::InitialMessage>,
        context: crate::join::session::JoinContext,
        ring: Arc<tokio::sync::Mutex<crate::node::prekeys::PrekeyRing>>,
    },
    Initiate {
        bundle: Box<crate::identity::keyagreement::PrekeyBundlePublic>,
        context: crate::join::session::JoinContext,
        ring: Arc<tokio::sync::Mutex<crate::node::prekeys::PrekeyRing>>,
        reservation: Option<OneTimeReservation>,
    },
    SealOutbound {
        ring: Arc<tokio::sync::Mutex<crate::node::prekeys::PrekeyRing>>,
        bundle: Box<crate::identity::keyagreement::PrekeyBundlePublic>,
        context: crate::join::session::JoinContext,
        target: Digest32,
        skdm: Box<Skdm>,
        reservation: Option<OneTimeReservation>,
    },
    FrameOutbound {
        ring: Arc<tokio::sync::Mutex<crate::node::prekeys::PrekeyRing>>,
        bundle: Box<crate::identity::keyagreement::PrekeyBundlePublic>,
        context: crate::join::session::JoinContext,
        skdm: Box<Skdm>,
        reservation: Option<OneTimeReservation>,
    },
    Unseal {
        session: SessionSlot,
        sealed: Vec<u8>,
        key: bool,
    },
    Attempt {
        locator: (Digest32, u64),
        skdm: Option<Box<Skdm>>,
        #[cfg(feature = "authority-candidate")]
        failure: Option<Digest32>,
    },
    Accept {
        skdm: Box<Skdm>,
    },
    Acknowledge(Attempt),
    ResetDelivery {
        target: Digest32,
        history: bool,
    },
}

/// Runtime authority, never an ordinary log locator invented for a current-only body.
enum Origin {
    Private(Box<PrivateSource>),
    Direct,
    Published {
        author: Digest32,
        log_id: u64,
    },
    #[cfg(feature = "authority-candidate")]
    Current(Box<super::current::CurrentKeySource>),
}

impl Origin {
    fn published(&self) -> Option<(Digest32, u64)> {
        match self {
            Self::Published { author, log_id } => Some((*author, *log_id)),
            Self::Direct | Self::Private(_) => None,
            #[cfg(feature = "authority-candidate")]
            Self::Current(_) => None,
        }
    }

    fn is_direct(&self) -> bool {
        matches!(self, Self::Direct)
    }

    #[cfg(feature = "authority-candidate")]
    fn is_current(&self) -> bool {
        matches!(self, Self::Current(_))
    }
}

impl Work {
    pub(crate) fn is_private(&self) -> bool {
        matches!(self, Self::PrivateOpen { .. } | Self::PrivateInstall { .. })
    }

    pub(crate) fn is_current(&self) -> bool {
        #[cfg(feature = "authority-candidate")]
        {
            matches!(self, Self::OpenCurrent { .. } | Self::InstallCurrent { .. })
        }
        #[cfg(not(feature = "authority-candidate"))]
        {
            false
        }
    }
}

pub(crate) struct Attempt {
    origin: Origin,
    pub(crate) accepted: Option<AcceptedSkdm>,
    pub(crate) refusal: Option<Error>,
    pub(crate) author: Option<Digest32>,
    pub(crate) drive: bool,
    pub(crate) fresh: bool,
    pub(crate) package_pending: bool,
    pub(crate) floor_wait: Option<(u64, u64, u64, u64)>,
    floor_baseline: Option<(u64, u64, u64, u64)>,
    floor_resolved: bool,
    /// R1: an ordinary room key this node deleted; it installs nothing.
    tombstoned: bool,
    /// The acknowledgement probe of a node that came back: answered taken only for a release
    /// already tombstoned or covered, installing nothing.
    probe: bool,
}

impl Attempt {
    #[cfg(feature = "authority-candidate")]
    pub(crate) fn current_key_available(&self) -> bool {
        self.origin.is_current()
            && self.accepted.is_some()
            && self.floor_resolved
            && !self.tombstoned
            && !self.probe
    }
}
pub(crate) enum Saved {
    OpenedPrivate {
        control: VerifiedControl,
        carrier: Digest32,
        authority: PrivateTrustNonce,
        skdm: Box<Skdm>,
    },
    /// The original and its native durable receiver passed the current grant checks.
    PrivateHeld,
    PrivateUnopenable {
        generation: u64,
        original: Digest32,
    },
    /// Existing native receiver capability under this exact live grant, not an
    /// acknowledgement or a claim that its original signed SKDM wire is retained.
    #[cfg(feature = "authority-candidate")]
    CurrentAvailable {
        source: Box<super::current::CurrentKeySource>,
    },
    #[cfg(feature = "authority-candidate")]
    OpenedCurrent {
        source: Option<Box<super::current::CurrentKeySource>>,
        skdm: Option<Box<Skdm>>,
    },
    Selected {
        progress: Progress,
        context: crate::join::session::JoinContext,
    },
    Opened {
        locator: (Digest32, u64),
        skdm: Option<Box<Skdm>>,
        #[cfg(feature = "authority-candidate")]
        failure: Option<Digest32>,
    },
    Responded(
        std::result::Result<
            Box<crate::pairwise::session::Session>,
            crate::node::pairwise_stream::KeyRefusal,
        >,
    ),
    Initiated {
        initiated: Option<(
            Box<crate::pairwise::InitialMessage>,
            Box<crate::pairwise::session::Session>,
        )>,
        reservation: Option<OneTimeReservation>,
    },
    SealedOutbound {
        package: Option<crate::node::keypackage::KeyPackage>,
        skdm: Box<Skdm>,
        removal_generation: u64,
        reservation: Option<OneTimeReservation>,
    },
    FramedOutbound {
        frame: Option<OutboundFrame>,
        skdm: Box<Skdm>,
        reservation: Option<OneTimeReservation>,
    },
    Unsealed {
        session: Box<crate::pairwise::session::Session>,
        result: std::result::Result<Option<Box<Skdm>>, crate::node::pairwise_stream::KeyRefusal>,
    },
    Installed(Attempt),
    Attempted(Attempt),
    /// A real native reset attempt; legacy session adoption ignores its storage error only
    /// after both original ledger attempts have finished. Other consumers keep the debt owed.
    DeliveryReset {
        error: Option<Error>,
    },
}

enum Native {
    PrivateOpen {
        source: Box<PrivateSource>,
        available: Option<private_controls::HeldReceipt>,
        context: crate::join::session::JoinContext,
        ring: Arc<tokio::sync::Mutex<crate::node::prekeys::PrekeyRing>>,
    },
    #[cfg(feature = "authority-candidate")]
    OpenCurrent {
        selected: Option<(
            Box<super::current::CurrentKeySource>,
            crate::node::keypackage::KeyPackage,
        )>,
        available: bool,
        context: crate::join::session::JoinContext,
        ring: Arc<tokio::sync::Mutex<crate::node::prekeys::PrekeyRing>>,
        trusted: BTreeSet<Digest32>,
    },
    Select {
        queue: key_package_queue::Queue,
        heads: BTreeMap<Digest32, u64>,
        trust: Digest32,
        context: crate::join::session::JoinContext,
    },
    Open {
        pending: PendingPackage,
        context: crate::join::session::JoinContext,
        ring: Arc<tokio::sync::Mutex<crate::node::prekeys::PrekeyRing>>,
        trusted: BTreeSet<Digest32>,
        eligible: bool,
        #[cfg(feature = "authority-candidate")]
        current: Option<Box<super::current::Grant>>,
        #[cfg(feature = "authority-candidate")]
        recovery: Option<Digest32>,
    },
    Respond {
        initial: Box<crate::pairwise::InitialMessage>,
        context: crate::join::session::JoinContext,
        ring: Arc<tokio::sync::Mutex<crate::node::prekeys::PrekeyRing>>,
    },
    Initiate {
        bundle: Box<crate::identity::keyagreement::PrekeyBundlePublic>,
        context: crate::join::session::JoinContext,
        ring: Arc<tokio::sync::Mutex<crate::node::prekeys::PrekeyRing>>,
        reservation: Option<OneTimeReservation>,
    },
    SealOutbound {
        ring: Arc<tokio::sync::Mutex<crate::node::prekeys::PrekeyRing>>,
        bundle: Box<crate::identity::keyagreement::PrekeyBundlePublic>,
        context: crate::join::session::JoinContext,
        target: Digest32,
        skdm: Box<Skdm>,
        reservation: Option<OneTimeReservation>,
    },
    FrameOutbound {
        ring: Arc<tokio::sync::Mutex<crate::node::prekeys::PrekeyRing>>,
        bundle: Box<crate::identity::keyagreement::PrekeyBundlePublic>,
        context: crate::join::session::JoinContext,
        skdm: Box<Skdm>,
        reservation: Option<OneTimeReservation>,
    },
    Unseal {
        session: SessionSlot,
        sealed: Vec<u8>,
        key: bool,
    },
    Install {
        receipt: Attempt,
        selected: Result<Option<Receiver>>,
        debt: Option<Ledger>,
        #[cfg(feature = "authority-candidate")]
        failure: Option<Digest32>,
    },
    Acknowledge {
        receipt: Attempt,
        queue: Option<key_package_queue::Queue>,
    },
    LedgerReset {
        ledger: Ledger,
    },
}

struct Receiver {
    skdm: Box<Skdm>,
    key: Box<CompositePublicKey>,
    existing: Option<Zeroizing<Vec<u8>>>,
    count: usize,
    normal: Result<receiver_overlay::Stamp>,
    drive_stamp: receiver_overlay::Stamp,
    legacy_private: Option<LegacyPrivateGate>,
    #[cfg(feature = "authority-candidate")]
    current: Option<Box<super::current::Grant>>,
    #[cfg(feature = "authority-candidate")]
    current_after_grant: bool,
    #[cfg(feature = "authority-candidate")]
    current_recovered_drive: bool,
}

enum Delta {
    None,
    #[cfg(feature = "authority-candidate")]
    SessionUnavailable,
    Queue(key_package_queue::Queue),
    Receiver {
        slot: (Digest32, u64),
        chain: Box<ReceiverChain>,
        drive: bool,
        changed: bool,
        debt: Option<Ledger>,
    },
    Ledger(Ledger),
}

/// One member's key debt owed anew (V210-118, the reset rule): `add` joins its set of
/// unacknowledged generations (`SEG_HISTORY`), and its debt revision is renewed when this is
/// installed, even when the set does not change, so no delivery selected before settles it.
/// `snapshot` is the ledger in memory when this was prepared: what is written when the stored
/// one is absent or in the floor format, which is not read. An empty `add` (a member with no
/// entitlement: no debt without one) writes and creates no row.
struct Ledger {
    target: Digest32,
    add: BTreeSet<u64>,
    snapshot: BTreeMap<Digest32, BTreeSet<u64>>,
}

impl Ledger {
    /// Merge `add` into `target`'s stored row, in `batch`; every other stored row is kept.
    fn queue(
        &self,
        batch: &mut crate::node::store::Batch<'_>,
        sek: &Sek,
        room: &Digest32,
    ) -> Result<()> {
        if self.add.is_empty() {
            return Ok(());
        }
        let stored = match batch.get_segment(room, SegmentKind::KeyMaterial, SEG_HISTORY)? {
            Some(sealed) => parse_outstanding(&open_segment(
                sek,
                SegmentKind::KeyMaterial,
                SEG_HISTORY,
                &sealed,
            )?)?,
            None => None,
        };
        let (mut ledger, posted) =
            stored.unwrap_or_else(|| (self.snapshot.clone(), super::Posted::new()));
        ledger
            .entry(self.target)
            .or_insert_with(|| self.snapshot.get(&self.target).cloned().unwrap_or_default())
            .extend(self.add.iter().copied());
        let sealed = seal_segment(
            sek,
            SegmentKind::KeyMaterial,
            SEG_HISTORY,
            &outstanding_bytes(&ledger, &posted),
        )?;
        batch.put_segment(room, SegmentKind::KeyMaterial, SEG_HISTORY, &sealed)
    }

    fn apply(self, channel: &mut ChannelState) {
        channel.renew_history_debt(self.target);
        if self.add.is_empty() {
            return;
        }
        let row = self.snapshot.get(&self.target).cloned().unwrap_or_default();
        channel
            .outstanding
            .entry(self.target)
            .or_insert(row)
            .extend(self.add);
    }
}

pub(crate) struct Prepared {
    pending: Capsule,
    native: Native,
}

struct Capsule {
    owner: Arc<()>,
    room: Digest32,
    epoch: u64,
    me: Digest32,
    root: Digest32,
    membership: u64,
    now: u64,
    sek: WeakSek,
    removal_generation: Option<u64>,
    pin: Option<history::PendingHistoryRead>,
}

pub(crate) struct Completed {
    pending: Capsule,
    delta: Delta,
    committed: bool,
    poison: bool,
    result: Result<Saved>,
}

impl ChannelState {
    #[cfg(feature = "authority-candidate")]
    pub(crate) fn current_packages_changed(
        &mut self,
        store: &Store,
        author: &Digest32,
    ) -> Result<()> {
        let read = self.entries.read(store, &self.sek, &self.channel_id)?;
        let now = crate::time::Ms(self.now_hint);
        let locator = if let Some(grant) = read.current_grant(author, now)? {
            if let Some(seq) = grant.grant.seq.checked_sub(1).filter(|seq| *seq != 0) {
                if let Some(header) = read.history_position_header(author, seq)? {
                    if let Some(entry) = read.history_entry(&header.entry_hash())? {
                        if read.current_body(&entry, now)?.as_ref() == Some(&grant) {
                            read.log_id(&entry.entry_hash())?
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };
        self.key_packages.retry_current(author, locator)?;
        self.receivers_blocked = None;
        self.origins_blocked = None;
        Ok(())
    }

    #[cfg(feature = "authority-candidate")]
    fn current_package(
        &self,
        store: &Store,
        entry: &Entry,
    ) -> Result<Option<Box<super::current::Grant>>> {
        if matches!(
            self.content_eligibility(store, entry)?,
            governance::ContentEligibility::Ineligible
        ) || matches!(
            self.recipient_body_eligibility(store, &self.me(), entry)?,
            governance::ContentEligibility::Ineligible
        ) {
            return Ok(None);
        }
        let read = self.history_read(store)?;
        let now = crate::time::Ms(self.now_hint);
        // This shortcut must not make a complete ordinary verifier wait for
        // optional Session evidence. Its original key admission remains valid.
        if self.ordinary_session_control_ready_in(&read, &entry.skeleton.author_id)? {
            return Ok(None);
        }
        let Some(grant) = read.current_body(entry, now)? else {
            return Ok(None);
        };
        if read.current_session_recovery_blocked(store, entry, now)? {
            return Ok(None);
        }
        // The one-time opening cannot distinguish Drive from chat in
        // advance. An advertised Session must be ready before opening a
        // later package, including one preceding its floor. The initial
        // chat key remains independent of Session readiness.
        if entry.skeleton.seq > grant.grant.seq
            && read.current_session_sources(&grant.sender, now)?.is_some()
            && !read.current_session_evidence(&grant.sender, &grant.recipient, now)?
        {
            return Ok(None);
        }
        Ok(Some(Box::new(grant)))
    }

    pub(crate) fn prepare_pending_package(
        &mut self,
        store: &Arc<Store>,
        owner: Arc<()>,
        work: Work,
    ) -> Result<Prepared> {
        // Delivery reset is debt metadata, not permission or a ratchet write. Its original
        // callers attempt both ledger saves even after a preceding storage failure.
        if self.poisoned.get() && !matches!(&work, Work::ResetDelivery { .. }) {
            return Err(self.save_failure());
        }
        let installs = work.is_private()
            || work.is_current()
            || matches!(
                &work,
                Work::Open { .. }
                    | Work::Attempt { .. }
                    | Work::Accept { .. }
                    | Work::SealOutbound { .. }
                    | Work::FrameOutbound { .. }
            );
        let removal_generation = if installs {
            let generation = self.removal_generation(store)?;
            let me = self.me();
            if self.is_member_removed(store, &me)? {
                return Err(Error::StreamRefused("this node was removed from the room"));
            }
            let target = match &work {
                Work::SealOutbound { target, .. } => Some(*target),
                Work::FrameOutbound { bundle, .. } => {
                    Some(CompositePublicKey::from_bytes(&bundle.root_pub)?.fingerprint())
                }
                _ => None,
            };
            if let Some(target) = target {
                if self.is_member_removed(store, &target)? {
                    return Err(Error::StreamRefused("key recipient is removed"));
                }
                match &work {
                    Work::SealOutbound { skdm, .. } | Work::FrameOutbound { skdm, .. }
                        if skdm.body.channel_id == self.channel_id
                            && !self
                                .validated_member_removals(
                                    store,
                                    &target,
                                    crate::time::Ms(self.now_hint),
                                )?
                                .is_empty() =>
                    {
                        let floor = self
                            .entitled_from(&target)
                            .map_or(self.sender.chain_id(), |(chain, _)| chain);
                        if self.room_removal_rotation_needed(store)? || skdm.body.chain_id < floor {
                            return Err(Error::Profile(governance::REFRESHING));
                        }
                    }
                    _ => {}
                }
            }
            governance::check_removal_generation(store, &self.sek, &self.channel_id, generation)?;
            Some(generation)
        } else {
            None
        };
        let native = match work {
            Work::PrivateOpen {
                control,
                carrier,
                authority,
                ring,
                trusted,
            } => {
                if !trusted.contains(&control.author) {
                    return Err(Error::StreamRefused(
                        "private Session author is not trusted",
                    ));
                }
                let source = self.private_package_source(store, control, carrier, authority)?;
                // Authority coverage precedes both retained-original and receiver shortcuts.
                let PrivateBody::Delivery { mark, .. } = &source.control.body else {
                    return Err(Error::StreamRefused(
                        "private Session control is not a Delivery",
                    ));
                };
                let available = private_controls::read_held(
                    &store.snapshot()?,
                    &self.sek,
                    &self.channel_id,
                    &source.control.author,
                    &self.me(),
                    mark.generation,
                )?
                .filter(|receipt| {
                    receipt.covers_delivery(&source.control)
                        && self
                            .drive
                            .receivers
                            .get(&(receipt.author(), receipt.mark().generation))
                            .is_some_and(|receiver| {
                                receiver.bound_to(
                                    &crate::node::drive::policy_drive_channel(&self.channel_id),
                                    self.epoch,
                                    &receipt.author(),
                                    receipt.mark().generation,
                                ) && receiver.history_iteration() <= mark.iteration
                                    && receiver.history_iteration() <= receipt.mark().iteration
                            })
                });
                Native::PrivateOpen {
                    source: Box::new(source),
                    available,
                    context: self.join_context()?,
                    ring,
                }
            }
            Work::PrivateInstall {
                control,
                carrier,
                authority,
                skdm,
            } => {
                let source = self.private_package_source(store, control, carrier, authority)?;
                self.package_install(store, Origin::Private(Box::new(source)), Some(skdm), None)?
            }
            #[cfg(feature = "authority-candidate")]
            Work::OpenCurrent {
                body,
                ring,
                trusted,
            } => {
                if self.own_history_behind() {
                    return Err(Error::Profile(governance::REFRESHING));
                }
                let entry = body.entry();
                // Current authority can bridge unknown ordinary eligibility, never a known
                // removal/readmission denial, and never spend an untrusted author's prekey.
                let denied = !trusted.contains(&entry.skeleton.author_id)
                    || self.is_member_removed(store, &entry.skeleton.author_id)?
                    || matches!(
                        self.content_eligibility(store, entry)?,
                        governance::ContentEligibility::Ineligible
                    )
                    || matches!(
                        self.recipient_body_eligibility(store, &self.me(), entry)?,
                        governance::ContentEligibility::Ineligible
                    );
                let selected = if denied {
                    None
                } else {
                    self.history_read(store)?
                        .current_initial_package(
                            body,
                            self.me(),
                            crate::time::Ms(self.now_hint.max(super::current::wall().get())),
                        )?
                        .map(super::current::CurrentInitialPackage::into_parts)
                };
                // A deleted generation is never usable. This is terminal fallback, not the
                // ordinary tombstone acknowledgement, and need not spend a prekey to learn it.
                let selected = selected.filter(|(source, _)| {
                    let grant = source.grant();
                    !self
                        .deleted_receivers
                        .covers(&grant.sender, grant.epoch, grant.generation)
                });
                let available = selected
                    .as_ref()
                    .is_some_and(|(source, _)| self.current_receiver_covers(source.grant()));
                if available {
                    self.require_legacy_current(store)?;
                }
                Native::OpenCurrent {
                    selected,
                    available,
                    context: self.join_context()?,
                    ring,
                    trusted,
                }
            }
            #[cfg(feature = "authority-candidate")]
            Work::InstallCurrent { source, skdm } => {
                self.package_install(store, Origin::Current(source), skdm, None)?
            }
            Work::Select {
                trust_digest,
                replay,
            } => {
                // Context is established before the durable selection cursor can advance.
                let context = self.join_context()?;
                let mut queue = self.key_packages.clone();
                if replay {
                    queue.retry_retained();
                }
                Native::Select {
                    queue,
                    heads: self.heads(),
                    trust: trust_digest,
                    context,
                }
            }
            Work::Open {
                pending,
                context,
                ring,
                trusted,
            } => {
                let segment = store
                    .get_segment(&self.channel_id, SegmentKind::LogDb, pending.log_id)?
                    .ok_or(Error::MalformedAtRest("key-package catalog body missing"))?;
                let wire = open_segment(&self.sek, SegmentKind::LogDb, pending.log_id, &segment)?;
                let entry = Entry::from_wire(&wire)?;
                if entry.skeleton.author_id != pending.author {
                    return Err(Error::MalformedAtRest("key-package catalog author differs"));
                }
                // #1171: once this node knows its own removal, a package whose signed causal
                // past lacks its cut is old key material, whichever peer relayed it.
                // A version-1 package was sealed under the policy that released older history:
                // it is never opened, so no prekey is spent on it and nothing installs.
                #[cfg(feature = "authority-candidate")]
                let mut current = None;
                #[cfg(feature = "authority-candidate")]
                let recovery_excluded = self
                    .history_read(store)?
                    .current_session_recovery_excluded(
                        store,
                        &entry,
                        crate::time::Ms(self.now_hint),
                    )?;
                #[cfg(not(feature = "authority-candidate"))]
                let recovery_excluded = false;
                #[cfg(feature = "authority-candidate")]
                let recovery_unsupported = self
                    .history_read(store)?
                    .current_session_recovery_unsupported(&entry, crate::time::Ms(self.now_hint))?;
                #[cfg(not(feature = "authority-candidate"))]
                let recovery_unsupported = false;
                let eligible =
                    if recovery_excluded || recovery_unsupported || !pending.package.opens() {
                        false
                    } else if self.own_history_behind() {
                        // R4: while this node does not know whether it left, the package waits in
                        // the log unopened. Opening spends its one-time prekey, and install would
                        // wait and drop the opened key; install checks again. A Drive key cannot be
                        // told apart before opening, so it waits with the rest.
                        return Err(Error::Profile(governance::REFRESHING));
                    } else if key_boundary_off("package-open") {
                        true
                    } else if self.is_member_removed(store, &pending.author)? {
                        false
                    } else {
                        match self.content_eligibility(store, &entry)? {
                            governance::ContentEligibility::Eligible => {
                                match self.recipient_body_eligibility(store, &self.me(), &entry)? {
                                    governance::ContentEligibility::Eligible => true,
                                    governance::ContentEligibility::Ineligible => false,
                                    governance::ContentEligibility::Refreshing => {
                                        #[cfg(feature = "authority-candidate")]
                                        {
                                            current = self.current_package(store, &entry)?;
                                            if current.is_some() {
                                                true
                                            } else {
                                                return Err(Error::Profile(governance::REFRESHING));
                                            }
                                        }
                                        #[cfg(not(feature = "authority-candidate"))]
                                        return Err(Error::Profile(governance::REFRESHING));
                                    }
                                }
                            }
                            governance::ContentEligibility::Ineligible => false,
                            governance::ContentEligibility::Refreshing => {
                                #[cfg(feature = "authority-candidate")]
                                {
                                    current = self.current_package(store, &entry)?;
                                    if current.is_some() {
                                        true
                                    } else {
                                        return Err(Error::Profile(governance::REFRESHING));
                                    }
                                }
                                #[cfg(not(feature = "authority-candidate"))]
                                return Err(Error::Profile(governance::REFRESHING));
                            }
                        }
                    };
                #[cfg(feature = "authority-candidate")]
                let recovery = if eligible {
                    self.history_read(store)?.current_session_recovery_opening(
                        store,
                        &entry,
                        crate::time::Ms(self.now_hint),
                    )?
                } else {
                    None
                };
                Native::Open {
                    pending,
                    context,
                    ring,
                    trusted,
                    eligible,
                    #[cfg(feature = "authority-candidate")]
                    current,
                    #[cfg(feature = "authority-candidate")]
                    recovery,
                }
            }
            Work::Respond {
                initial,
                context,
                ring,
            } => Native::Respond {
                initial,
                context,
                ring,
            },
            Work::Initiate {
                bundle,
                context,
                ring,
                reservation,
            } => Native::Initiate {
                bundle,
                context,
                ring,
                reservation,
            },
            Work::SealOutbound {
                ring,
                bundle,
                context,
                target,
                skdm,
                reservation,
            } => Native::SealOutbound {
                ring,
                bundle,
                context,
                target,
                skdm,
                reservation,
            },
            Work::FrameOutbound {
                ring,
                bundle,
                context,
                skdm,
                reservation,
            } => Native::FrameOutbound {
                ring,
                bundle,
                context,
                skdm,
                reservation,
            },
            Work::Unseal {
                session,
                sealed,
                key,
            } => Native::Unseal {
                session,
                sealed,
                key,
            },
            Work::Attempt {
                locator,
                skdm,
                #[cfg(feature = "authority-candidate")]
                failure,
            } => {
                #[cfg(not(feature = "authority-candidate"))]
                let failure = None;
                self.package_install(
                    store,
                    Origin::Published {
                        author: locator.0,
                        log_id: locator.1,
                    },
                    skdm,
                    failure,
                )?
            }
            Work::Accept { skdm } => {
                self.package_install(store, Origin::Direct, Some(skdm), None)?
            }
            Work::Acknowledge(receipt) => {
                let queue = receipt
                    .origin
                    .published()
                    .map(|_| self.key_packages.clone());
                Native::Acknowledge { receipt, queue }
            }
            Work::ResetDelivery { target, history } => {
                // A reset owes the member anew (it lost what it held), whatever its set comes
                // to: no delivery selected before settles any of it.
                self.renew_history_debt(target);
                Native::LedgerReset {
                    ledger: self.owed_anew(target, history),
                }
            }
        };
        let pin = self.reserve_pending_write(store, Arc::clone(&owner))?;
        Ok(Prepared {
            pending: Capsule {
                owner,
                room: self.channel_id,
                epoch: self.epoch,
                me: self.me(),
                root: self.genesis.creator_pubkey().fingerprint(),
                membership: self.admission(&self.me()).0,
                now: self.now_hint,
                sek: self.sek.reader(),
                removal_generation,
                pin: Some(pin),
            },
            native,
        })
    }

    /// Scheduling capability only: the existing authenticated receiver can derive the whole
    /// authorized interval in the grant's current generation without changing its live head.
    /// The retained body hash is NOT grant.skdm_ref (which includes a signature we do not
    /// retain); no SKDM identity, new permission, install or source admission is inferred.
    #[cfg(feature = "authority-candidate")]
    fn current_receiver_covers(&self, grant: &super::current::Grant) -> bool {
        if grant.recipient != self.me()
            || grant.epoch != self.epoch
            || grant.floor.0 > grant.generation
            || !self.authors.contains_key(&grant.sender)
            || self
                .deleted_receivers
                .covers(&grant.sender, grant.epoch, grant.generation)
        {
            return false;
        }
        let Some(receiver) = self.receivers.get(&(grant.sender, grant.generation)) else {
            return false;
        };
        let first = if grant.floor.0 == grant.generation {
            u64::from(grant.floor.1)
        } else {
            0
        };
        let released = receiver.history_iteration();
        receiver.bound_to(
            &self.channel_id,
            grant.epoch,
            &grant.sender,
            grant.generation,
        ) && released <= first
            && u64::from(grant.iteration)
                .checked_sub(released)
                .is_some_and(|gap| gap <= crate::pairwise::MAX_SKIP)
    }

    fn private_package_source(
        &self,
        store: &Store,
        control: VerifiedControl,
        carrier: Digest32,
        authority: PrivateTrustNonce,
    ) -> Result<PrivateSource> {
        if self.own_history_behind() {
            return Err(Error::Profile(governance::REFRESHING));
        }
        if control.room != self.channel_id || control.epoch != self.epoch {
            return Err(Error::StreamRefused(
                "private Session membership unavailable",
            ));
        }
        let PrivateBody::Delivery {
            recipient,
            mark,
            package,
            ..
        } = &control.body
        else {
            return Err(Error::StreamRefused(
                "private Session control is not a Delivery",
            ));
        };
        if *recipient != self.me() || package.recipient != self.me() {
            return Err(Error::StreamRefused(
                "private Session delivery is for another recipient",
            ));
        }
        let mut memberships = BTreeMap::new();
        for peer in [control.author, carrier, self.me()] {
            if !self.authors.contains_key(&peer) || self.is_member_removed(store, &peer)? {
                return Err(Error::StreamRefused("private Session member unavailable"));
            }
            memberships.insert(peer, self.admission(&peer).0);
        }
        let state = private_controls::read(
            &store.snapshot()?,
            &self.sek,
            &self.channel_id,
            PrivateSlot::Current {
                author: control.author,
                recipient: self.me(),
            },
        )?
        .ok_or(Error::StreamRefused("private Session policy unavailable"))?;
        let permission = state.control.permits(
            &carrier,
            &self.me(),
            &control.author,
            control.epoch,
            *mark,
            |peer| memberships.get(peer).copied(),
        );
        if permission != Permission::Permitted
            || !state.control.accepts_delivery(&control, &self.me())
        {
            return Err(Error::StreamRefused(
                "private Session delivery is outside current grant",
            ));
        }
        if self
            .drive
            .receivers
            .get(&(control.author, mark.generation))
            .is_some_and(|receiver| {
                !receiver.bound_to(
                    &crate::node::drive::policy_drive_channel(&self.channel_id),
                    control.epoch,
                    &control.author,
                    mark.generation,
                )
            })
        {
            return Err(Error::StreamRefused(
                "private Session receiver slot has a different key domain",
            ));
        }
        let mut retained_receivers: BTreeSet<_> = self.drive.receivers.keys().copied().collect();
        retained_receivers.insert((control.author, mark.generation));
        let source = PrivateSource {
            control,
            carrier,
            authority,
            policy: state.control.hash(),
            memberships,
            permission,
            retained_receivers,
        };
        if store
            .snapshot()?
            .get_meta_prefix::<{ crate::atrest::sek::NONCE_LEN }>(
                crate::node::trust::TRUST_META_KEY,
            )?
            != authority
        {
            return Err(Error::StreamRefused("private trust incarnation changed"));
        }
        Ok(source)
    }

    fn package_install(
        &self,
        store: &Store,
        origin: Origin,
        skdm: Option<Box<Skdm>>,
        _failure: Option<Digest32>,
    ) -> Result<Native> {
        // Only Published participates in catalog/floor debt. Direct alone owns return probes
        // and V210-118 reverse-history debt; Current is neither of those origins.
        let locator = origin.published();
        #[cfg(feature = "authority-candidate")]
        let recovery_excluded = if skdm.is_none() {
            if let Some((author, log)) = locator {
                let sealed = store
                    .get_segment(&self.channel_id, SegmentKind::LogDb, log)?
                    .ok_or(Error::MalformedAtRest("key-package catalog body missing"))?;
                let wire = open_segment(&self.sek, SegmentKind::LogDb, log, &sealed)?;
                let entry = Entry::from_wire(&wire)?;
                entry.skeleton.author_id == author
                    && self
                        .history_read(store)?
                        .current_session_recovery_excluded(
                            store,
                            &entry,
                            crate::time::Ms(self.now_hint),
                        )?
            } else {
                false
            }
        } else {
            false
        };
        #[cfg(not(feature = "authority-candidate"))]
        let recovery_excluded = false;
        let author = skdm.as_ref().map(|skdm| skdm.body.author_id);
        let drive = skdm.as_ref().is_some_and(|skdm| {
            skdm.body.channel_id == drive_channel(&self.channel_id)
                || skdm.body.channel_id
                    == crate::node::drive::policy_drive_channel(&self.channel_id)
        });
        // R1: a room key this node deleted stays deleted, and is not fresh; Drive keys are
        // another namespace.
        let tombstoned = !drive
            && skdm.as_ref().is_some_and(|skdm| {
                self.deleted_receivers
                    .covers(&skdm.body.author_id, self.epoch, skdm.body.chain_id)
            });
        let fresh = !tombstoned
            && skdm.as_ref().is_some_and(|skdm| {
                !self
                    .receivers
                    .contains_key(&(skdm.body.author_id, skdm.body.chain_id))
            });
        let floor_wait = if let Some((author, log_id)) = locator {
            // Selection owns the evidence baseline through Open/Install/Acknowledge.
            // Capturing here would swallow an event that arrived while opening.
            let (revision, generation, membership) =
                self.key_packages.attempt_binding(&author, log_id)?;
            let chain = skdm.as_ref().map_or(u64::MAX, |skdm| skdm.body.chain_id);
            Some((chain, revision, generation, membership))
        } else {
            None
        };
        // **The acknowledgement probe** (ruling-returner, condition 3): a node that came back
        // answers a direct offer as taken only for a release it holds a tombstone for or its
        // existing receiver already covers, installing nothing (`run` decides coverage). The
        // own-history-behind and departure checks stay ahead of it; any other offer is refused.
        let probe = origin.is_direct()
            && !drive
            && !fresh
            && skdm.is_some()
            && !self.own_history_behind()
            && self.key_returned(&self.me());
        #[cfg(feature = "test-knobs")]
        let probe =
            probe && std::env::var("VOX_TEST_FWD_MUTANT").as_deref() != Ok("direct-accepted");
        let selected = (|| {
            let Some(skdm) = skdm else { return Ok(None) };
            #[cfg(feature = "authority-candidate")]
            let mut current = None;
            #[cfg(feature = "authority-candidate")]
            let mut current_after_grant = false;
            #[cfg(feature = "authority-candidate")]
            let mut current_recovered_drive = false;
            if !key_boundary_off("package-open")
                && self.is_member_removed(store, &skdm.body.author_id)?
            {
                return Err(Error::StreamRefused("sender key author is removed"));
            }
            // This node's own membership for room keys (R4). While it does not know whether it
            // left (its own history is behind), it takes no new room key: a package waits in the
            // log. A node that came back takes room keys only from a package bound to its
            // return; a direct offer carries no locator and is refused.
            // `VOX_TEST_FWD_MUTANT=direct-accepted` undoes the rule: a direct offer is taken
            // as if this node had never left.
            #[cfg(feature = "test-knobs")]
            let direct_accepted = origin.is_direct()
                && std::env::var("VOX_TEST_FWD_MUTANT").as_deref() == Ok("direct-accepted");
            #[cfg(not(feature = "test-knobs"))]
            let direct_accepted = false;
            #[cfg(feature = "test-knobs")]
            if direct_accepted && !drive {
                let me = self.me();
                if self.own_history_behind() || self.key_departed(&me) || self.key_returned(&me) {
                    eprintln!(
                        "test-knobs: direct-accepted mutant engaged: a direct room key offer is \
                         taken by a node that left or came back"
                    );
                }
            }
            if !drive && !direct_accepted {
                let me = self.me();
                if self.own_history_behind() {
                    return Err(if origin.is_direct() {
                        Error::StreamRefused("this node does not yet know whether it left the room")
                    } else {
                        Error::Profile(governance::REFRESHING)
                    });
                }
                if origin.is_direct()
                    && (self.key_departed(&me) || self.key_returned(&me))
                    && !probe
                {
                    return Err(Error::StreamRefused(
                        "a node that came back takes room keys only from its return-bound packages",
                    ));
                }
            }
            #[cfg(feature = "authority-candidate")]
            if let Origin::Current(source) = &origin {
                let entry = source.entry();
                let grant = source.grant();
                let read = self.history_read(store)?;
                let now = crate::time::Ms(self.now_hint.max(super::current::wall().get()));
                if read.current_grant(&grant.sender, now)?.as_ref() != Some(grant) {
                    return Err(Error::StreamRefused("current initial key grant changed"));
                }
                if drive
                    || source.reference().author != skdm.body.author_id
                    || source.reference().hash != entry.entry_hash()
                    || self.is_member_removed(store, &grant.sender)?
                    || matches!(
                        self.content_eligibility(store, entry)?,
                        governance::ContentEligibility::Ineligible
                    )
                    || matches!(
                        self.recipient_body_eligibility(store, &self.me(), entry)?,
                        governance::ContentEligibility::Ineligible
                    )
                {
                    return Err(Error::StreamRefused(
                        "current initial key package is not eligible",
                    ));
                }
                current = Some(Box::new(grant.clone()));
            }
            if let Some((author, log)) = locator {
                if author != skdm.body.author_id {
                    return Err(Error::MalformedBundle("key package author differs"));
                }
                let segment = store
                    .get_segment(&self.channel_id, SegmentKind::LogDb, log)?
                    .ok_or(Error::MalformedAtRest("key-package catalog body missing"))?;
                let wire = open_segment(&self.sek, SegmentKind::LogDb, log, &segment)?;
                let entry = Entry::from_wire(&wire)?;
                if entry.skeleton.author_id != author {
                    return Err(Error::StreamRefused("key-package author is not eligible"));
                }
                // MP-10 boundary 3: the author and readmission decisions; the knob removes both.
                if !key_boundary_off("package-open") {
                    match self.content_eligibility(store, &entry)? {
                        governance::ContentEligibility::Eligible => {}
                        governance::ContentEligibility::Ineligible => {
                            return Err(Error::StreamRefused("key-package author is not eligible"));
                        }
                        governance::ContentEligibility::Refreshing => {
                            #[cfg(feature = "authority-candidate")]
                            {
                                current = self.current_package(store, &entry)?;
                                if current.is_none() {
                                    return Err(Error::Profile(governance::REFRESHING));
                                }
                            }
                            #[cfg(not(feature = "authority-candidate"))]
                            return Err(Error::Profile(governance::REFRESHING));
                        }
                    }
                    // #1171: old key material for this once-removed node is never installed.
                    match self.recipient_body_eligibility(store, &self.me(), &entry)? {
                        governance::ContentEligibility::Eligible => {}
                        governance::ContentEligibility::Ineligible => {
                            return Err(Error::StreamRefused(
                                "key package predates this node's readmission",
                            ));
                        }
                        governance::ContentEligibility::Refreshing => {
                            #[cfg(feature = "authority-candidate")]
                            {
                                current = self.current_package(store, &entry)?;
                                if current.is_none() {
                                    return Err(Error::Profile(governance::REFRESHING));
                                }
                            }
                            #[cfg(not(feature = "authority-candidate"))]
                            return Err(Error::Profile(governance::REFRESHING));
                        }
                    }
                }
                #[cfg(feature = "authority-candidate")]
                if let Some(grant) = &current {
                    current_after_grant = entry.skeleton.seq > grant.grant.seq;
                    let read = self.history_read(store)?;
                    if let Some((epoch, generation)) = read
                        .current_session_recovery_target(&entry, crate::time::Ms(self.now_hint))?
                    {
                        if !drive || (skdm.body.epoch, skdm.body.chain_id) != (epoch, generation) {
                            return Err(Error::StreamRefused(
                                "recovered package is not the original Drive generation",
                            ));
                        }
                    }
                    if drive {
                        let read = self.history_read(store)?;
                        let now = crate::time::Ms(self.now_hint);
                        if read.current_session_recovery_blocked(store, &entry, now)? {
                            return Err(Error::Profile(governance::REFRESHING));
                        }
                        current_recovered_drive = read.current_session_recovery_package(
                            &entry,
                            skdm.body.chain_id,
                            self.admission(&self.me()).0,
                            now,
                        )?;
                    }
                }
            }
            #[cfg(feature = "authority-candidate")]
            if let Some(grant) = &current {
                let body = &skdm.body;
                if drive {
                    // A chat grant cannot authorize a Session key. A logged
                    // Drive release needs the author's own signed current
                    // Session floors for this exact recipient and generation.
                    let read = self.history_read(store)?;
                    let generation = read.current_session_generation(
                        &grant.sender,
                        &grant.recipient,
                        crate::time::Ms(self.now_hint),
                    )?;
                    current_recovered_drive &= generation != Some((body.epoch, body.chain_id));
                    let floor = session_projection::floor_index::floor(
                        read.transaction(),
                        &self.sek,
                        &self.channel_id,
                        &(grant.sender, grant.recipient, body.epoch, body.chain_id),
                    )?;
                    // The original Drive release can predate a Read grant
                    // reissued for an unrelated room-key rotation. Only the
                    // exact recovered release has independent historical
                    // floor/continuity proof; today's grant alone does not.
                    if (!current_after_grant && !current_recovered_drive)
                        || grant.recipient != self.me()
                        || body.author_id != grant.sender
                        || body.epoch != grant.epoch
                        || (generation != Some((body.epoch, body.chain_id))
                            && !current_recovered_drive)
                        || !floor.is_some_and(|(m, iteration, _)| {
                            m == self.admission(&self.me()).0 && body.iteration >= iteration
                        })
                    {
                        return Err(Error::StreamRefused(
                            "Drive package differs from current Session floor",
                        ));
                    }
                } else if body.channel_id != self.channel_id
                    || body.epoch != grant.epoch
                    || body.author_id != grant.sender
                    || grant.recipient != self.me()
                    || body.chain_id != grant.generation
                    || body.iteration > u64::from(grant.iteration)
                    || (body.chain_id, body.iteration) < (grant.floor.0, u64::from(grant.floor.1))
                    || (!current_after_grant
                        && crate::governance::membership::skdm_ref(&skdm) != grant.skdm_ref)
                {
                    return Err(Error::StreamRefused(
                        "key package differs from current grant",
                    ));
                }
            }
            let legacy_private = if skdm.body.channel_id == drive_channel(&self.channel_id)
                && !matches!(&origin, Origin::Private(_))
            {
                let author = skdm.body.author_id;
                let mut memberships = BTreeMap::new();
                for peer in [author, self.me()] {
                    if self.authors.contains_key(&peer) && !self.is_member_removed(store, &peer)? {
                        memberships.insert(peer, self.admission(&peer).0);
                    }
                }
                let gate = LegacyPrivateGate {
                    author,
                    epoch: skdm.body.epoch,
                    mark: Position {
                        generation: skdm.body.chain_id,
                        iteration: skdm.body.iteration,
                    },
                    published: origin.published().is_some(),
                    memberships,
                };
                let state = private_controls::read(
                    &store.snapshot()?,
                    &self.sek,
                    &self.channel_id,
                    PrivateSlot::Current {
                        author,
                        recipient: self.me(),
                    },
                )?;
                gate.permits(state.as_ref().map(|saved| &saved.control), &self.me())?;
                Some(gate)
            } else {
                None
            };
            if let Origin::Private(source) = &origin {
                let PrivateBody::Delivery { mark, .. } = &source.control.body else {
                    return Err(Error::StreamRefused(
                        "private Session control is not a Delivery",
                    ));
                };
                if skdm.body.channel_id
                    != crate::node::drive::policy_drive_channel(&self.channel_id)
                    || skdm.body.author_id != source.control.author
                    || skdm.body.epoch != source.control.epoch
                    || skdm.body.chain_id != mark.generation
                    || skdm.body.iteration != mark.iteration
                {
                    return Err(Error::StreamRefused(
                        "private Session SKDM differs from original Delivery",
                    ));
                }
            } else {
                if skdm.body.channel_id
                    == crate::node::drive::policy_drive_channel(&self.channel_id)
                {
                    return Err(Error::StreamRefused(
                        "private Session key requires original Delivery",
                    ));
                }
                self.require_legacy_current(store)?;
            }
            let key = self
                .authors
                .get(&skdm.body.author_id)
                .ok_or(Error::MalformedGovernance("SKDM from an unadmitted author"))?
                .clone();
            let receivers = if drive {
                &self.drive.receivers
            } else {
                &self.receivers
            };
            let existing = receivers
                .get(&(skdm.body.author_id, skdm.body.chain_id))
                .map(ReceiverChain::to_state);
            Ok(Some(Receiver {
                skdm,
                key: Box::new(key),
                existing,
                count: receivers.len(),
                normal: if drive {
                    Ok(self.receiver_persistence.normal())
                } else {
                    self.receiver_persistence.next_normal()
                },
                drive_stamp: self.receiver_persistence.drive(),
                legacy_private,
                #[cfg(feature = "authority-candidate")]
                current,
                #[cfg(feature = "authority-candidate")]
                current_after_grant,
                #[cfg(feature = "authority-candidate")]
                current_recovered_drive,
            }))
        })();
        let selected = match selected {
            Err(error) if governance::refreshing(&error) => return Err(error),
            other => other,
        };
        // A key handed over directly (not read from the log) and new to this node says its
        // author may take this node's keys now (V210-118). That debt is written in the batch
        // that installs the key, before the key is acknowledged, so the periodic rekeys owe it
        // from then on, whatever becomes of the stream or of any attempt to deliver at once.
        let debt = match (&selected, author) {
            (Ok(Some(_)), Some(target)) if fresh && origin.is_direct() => self.owed_again(target),
            _ => None,
        };
        Ok(Native::Install {
            receipt: Attempt {
                origin,
                accepted: None,
                refusal: recovery_excluded
                    .then_some(Error::StreamRefused(EXCLUDED_SESSION_GENERATION)),
                author,
                drive,
                fresh,
                package_pending: self.key_packages.pending(),
                floor_wait,
                floor_baseline: floor_wait,
                floor_resolved: recovery_excluded,
                tombstoned,
                probe,
            },
            selected,
            debt,
            #[cfg(feature = "authority-candidate")]
            failure: _failure,
        })
    }

    /// What `target` is owed again once it may take this node's keys (V210-118), if it holds
    /// an entitlement here (no debt without one; its grant at this moment does not decide):
    /// every generation it is entitled to that is still retained, the live one included. It may
    /// have refused them while its owner did not trust this identity, or dropped them when its
    /// owner stopped trusting it. Sending a generation it already holds is harmless: it keeps
    /// the one it has, and its answer settles it.
    fn owed_again(&self, target: Digest32) -> Option<Ledger> {
        if !self.entitled.contains_key(&target) {
            return None;
        }
        // Always a ledger, even one that adds nothing: its install owes the member anew
        // (`Ledger::apply`), so a delivery selected before it settles none of this debt.
        Some(self.owed_anew(target, true))
    }

    /// `target` owed anew: every generation its entitlement allows (`history`), or the live
    /// one only; nothing for a target with no entitlement.
    fn owed_anew(&self, target: Digest32, history: bool) -> Ledger {
        let add = if !self.entitled.contains_key(&target) {
            BTreeSet::new()
        } else if history {
            self.entitled_generations_of(&target)
        } else {
            BTreeSet::from([self.sender.chain_id()])
        };
        Ledger {
            target,
            add,
            snapshot: self.outstanding.clone(),
        }
    }

    pub(crate) fn finish_pending_package(
        &mut self,
        store: &Store,
        mut completed: Completed,
    ) -> Result<Saved> {
        #[cfg(not(feature = "authority-candidate"))]
        let _ = store;
        if !completed.can_install(self, &completed.pending.owner) {
            return completed.result;
        }
        if completed.committed {
            self.entries.committed();
        }
        if let Ok(Saved::Installed(attempt)) = &completed.result {
            if attempt.floor_resolved
                && matches!(
                    attempt.refusal,
                    Some(Error::StreamRefused(EXCLUDED_SESSION_GENERATION))
                )
            {
                self.set_aside.push(
                    "An older Session generation is unavailable under current Drive access.".into(),
                );
                self.reset_private_pulls();
            }
        }
        match completed.delta {
            #[cfg(feature = "authority-candidate")]
            Delta::SessionUnavailable => {
                self.set_aside.push(
                    "An older Session generation's original key package could not be opened."
                        .into(),
                );
                self.reset_private_pulls();
                self.publish_room_snapshot(store);
            }
            Delta::Queue(queue) => self.key_packages = queue,
            Delta::Receiver {
                slot,
                chain,
                drive,
                changed,
                debt,
            } => {
                if changed {
                    if drive {
                        self.drive.receivers.insert(slot, *chain);
                        self.drive.told_unheld.remove(&slot.0);
                        self.reset_private_pulls();
                    } else {
                        self.receivers.insert(slot, *chain);
                        if let Err(error) = self.receiver_persistence.advance_normal() {
                            completed.result = Err(error);
                        }
                    }
                }
                if let Some(debt) = debt {
                    debt.apply(self);
                }
            }
            Delta::Ledger(ledger) => ledger.apply(self),
            Delta::None => {}
        }
        self.release_pending_text(&completed.pending.owner, false);
        if completed.poison {
            if let Err(error) = &completed.result {
                self.poison(error);
            }
        }
        if let Ok(Saved::DeliveryReset { error: Some(error) }) = &completed.result {
            self.poison(error);
        }
        completed.result
    }
}

impl Prepared {
    pub(crate) fn run(
        self,
        store: &Store,
        signer: &dyn RootSigner,
        now: crate::time::Ms,
    ) -> Completed {
        self.run_guarded(store, signer, now, |_| {
            Err(Error::StreamRefused(
                "private key work requires native publication authority",
            ))
        })
    }

    /// The retained native publication owner supplies its live secret/authority check.
    /// Private ingress never uses the unguarded public-package entry point.
    pub(crate) fn run_guarded(
        self,
        store: &Store,
        signer: &dyn RootSigner,
        now: crate::time::Ms,
        check: impl Fn(&crate::node::store::Batch<'_>) -> Result<()>,
    ) -> Completed {
        let Self { pending, native } = self;
        let private = matches!(&native, Native::PrivateOpen { .. })
            || matches!(&native, Native::Install { receipt, .. }
                if matches!(&receipt.origin, Origin::Private(_)));
        let mut delta = Delta::None;
        let mut committed = false;
        let mut poison = false;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            pending.sek.with(|sek| {
                if let Some(generation) = pending.removal_generation {
                    governance::check_removal_generation(store, sek, &pending.room, generation)?;
                }
                #[cfg(feature = "authority-candidate")]
                let room = pending.room;
                match native {
                    Native::PrivateOpen {
                        source,
                        available,
                        context,
                        ring,
                    } => {
                        let check_private = |batch: &crate::node::store::Batch<'_>| -> Result<()> {
                            check(batch)?;
                            if let Some(generation) = pending.removal_generation {
                                governance::check_removal_generation_in(
                                    batch,
                                    sek,
                                    &pending.room,
                                    generation,
                                )?;
                            }
                            source.check(batch, sek, &pending.room, &pending.me)
                        };
                        {
                            let batch = store.batch()?;
                            check_private(&batch)?;
                        }
                        if let Some(available) = available {
                            let batch = store.batch()?;
                            check_private(&batch)?;
                            source.check_receipt(&batch, sek, &pending.room, &available)?;
                            drop(batch);
                            let mut batch = store.batch()?;
                            batch.ruled();
                            check_private(&batch)?;
                            source.check_receipt(&batch, sek, &pending.room, &available)?;
                            poison = true;
                            if private_controls::retire_own_delivery(
                                &mut batch,
                                sek,
                                &pending.room,
                                &source.control,
                            )? {
                                batch.commit()?;
                                committed = true;
                            }
                            poison = false;
                            return Ok(Saved::PrivateHeld);
                        }
                        {
                            let batch = store.batch()?;
                            check_private(&batch)?;
                            if private_controls::is_rejected_in(
                                &batch,
                                sek,
                                &pending.room,
                                &source.control,
                            )? {
                                return Err(Error::StreamRefused(
                                    "private Session original Delivery was rejected",
                                ));
                            }
                        }
                        let PrivateBody::Delivery { package, mark, .. } = &source.control.body
                        else {
                            return Err(Error::StreamRefused(
                                "private Session control is not a Delivery",
                            ));
                        };
                        let opened = {
                            let mut ring = ring.blocking_lock();
                            {
                                let batch = store.batch()?;
                                check_private(&batch)?;
                            }
                            let result = package.open_private_with_ring(
                                &source.control.author,
                                &mut ring,
                                &context,
                                now.get(),
                            );
                            // Expiry/partial failure owns the same durable obligation as success.
                            if ring.private_needs_save() {
                                poison = true;
                                crate::node::prekeys::save_checked(
                                    store,
                                    signer,
                                    &ring,
                                    &check_private,
                                )?;
                                poison = false;
                            }
                            result
                        };
                        {
                            let batch = store.batch()?;
                            check_private(&batch)?;
                        }
                        match opened {
                            Ok(crate::node::keypackage::PrivateOpening::Opened(skdm)) => {
                                Ok(Saved::OpenedPrivate {
                                    control: source.control,
                                    carrier: source.carrier,
                                    authority: source.authority,
                                    skdm,
                                })
                            }
                            _ => {
                                let mut batch = store.batch()?;
                                batch.ruled();
                                check_private(&batch)?;
                                poison = true;
                                private_controls::queue_rejected(
                                    &mut batch,
                                    sek,
                                    &pending.room,
                                    &source.control,
                                    &source.retained_receivers,
                                )?;
                                batch.commit()?;
                                committed = true;
                                poison = false;
                                Ok(Saved::PrivateUnopenable {
                                    generation: mark.generation,
                                    original: source.control.hash(),
                                })
                            }
                        }
                    }
                    Native::Select {
                        mut queue,
                        heads,
                        trust,
                        context,
                    } => {
                        poison = true;
                        let index = entry_store::EntryIndex::default();
                        let read = index.read(store, sek, &pending.room)?;
                        let progress = queue.next(
                            store,
                            sek,
                            &pending.room,
                            &pending.me,
                            &read,
                            trust,
                            |entry| {
                                Ok(entry.skeleton.channel_id == pending.room
                                    && entry.skeleton.epoch == pending.epoch
                                    && entry.skeleton.seq != 0
                                    && (entry.skeleton.seq
                                        <= heads
                                            .get(&entry.skeleton.author_id)
                                            .copied()
                                            .unwrap_or(0)
                                        || read.history_effect_finished(&entry.entry_hash())?
                                        || {
                                            #[cfg(feature = "authority-candidate")]
                                            {
                                                read.current_body(entry, now)?.is_some()
                                            }
                                            #[cfg(not(feature = "authority-candidate"))]
                                            {
                                                false
                                            }
                                        }))
                            },
                            (pending.root, pending.now, pending.membership),
                        )?;
                        // Abandon one real selection before Open, without acknowledging it.
                        #[cfg(feature = "test-knobs")]
                        let progress = {
                            let mut progress = progress;
                            if progress.package.is_some() {
                                if let Some(arm) =
                                    std::env::var_os("VOX_TEST_ABANDON_KEY_PACKAGE_ONCE")
                                {
                                    if std::fs::remove_file(&arm).is_ok() {
                                        progress.package = None;
                                        let _ = std::fs::write(
                                            std::path::Path::new(&arm).with_extension("selected"),
                                            b"selected package abandoned before Open",
                                        );
                                    }
                                }
                            }
                            progress
                        };
                        delta = Delta::Queue(queue);
                        Ok(Saved::Selected { progress, context })
                    }
                    #[cfg(feature = "authority-candidate")]
                    Native::OpenCurrent {
                        selected,
                        available,
                        context,
                        ring,
                        trusted,
                    } => {
                        let Some((source, package)) = selected else {
                            return Ok(Saved::OpenedCurrent {
                                source: None,
                                skdm: None,
                            });
                        };
                        let grant = source.grant();
                        let index = entry_store::EntryIndex::default();
                        let read = index.read(store, sek, &room)?;
                        let live = crate::time::Ms(now.get().max(super::current::wall().get()));
                        if read.current_grant(&grant.sender, live)?.as_ref() != Some(grant) {
                            return Err(Error::StreamRefused("current initial key grant changed"));
                        }
                        drop(read);
                        if available {
                            return Ok(Saved::CurrentAvailable { source });
                        }
                        poison = true;
                        let (skdm, _) = PackageOpening {
                            package: &package,
                            context: &context,
                            ring: &ring,
                            trusted: &trusted,
                        }
                        .run(store, signer, now.get(), None)?;
                        Ok(Saved::OpenedCurrent {
                            source: Some(source),
                            skdm,
                        })
                    }
                    Native::Open {
                        pending,
                        context,
                        ring,
                        trusted,
                        eligible,
                        #[cfg(feature = "authority-candidate")]
                        current,
                        #[cfg(feature = "authority-candidate")]
                        recovery,
                    } => {
                        #[cfg(feature = "authority-candidate")]
                        if let Some(grant) = current.as_deref() {
                            let index = entry_store::EntryIndex::default();
                            let read = index.read(store, sek, &room)?;
                            if read.current_grant(&pending.author, now)?.as_ref() != Some(grant) {
                                return Err(Error::Profile(governance::REFRESHING));
                            }
                        }
                        poison = true;
                        let locator = (pending.author, pending.log_id);
                        #[cfg(not(feature = "authority-candidate"))]
                        let recovery = None;
                        let (skdm, _failure) = if eligible {
                            PackageOpening {
                                package: &pending.package,
                                context: &context,
                                ring: &ring,
                                trusted: &trusted,
                            }
                            .run(store, signer, now.get(), recovery)?
                        } else {
                            (None, None)
                        };
                        Ok(Saved::Opened {
                            locator,
                            skdm,
                            #[cfg(feature = "authority-candidate")]
                            failure: _failure,
                        })
                    }
                    Native::Respond {
                        initial,
                        context,
                        ring,
                    } => respond(&initial, &context, &ring, store, signer, now.get())
                        .map(|response| Saved::Responded(response.map(Box::new))),
                    Native::Initiate {
                        bundle,
                        context,
                        ring,
                        reservation,
                    } => {
                        let ring = ring.blocking_lock();
                        Ok(Saved::Initiated {
                            initiated: crate::pairwise::session::Session::initiate(
                                ring.identity_dh(),
                                &bundle,
                                &context.channel_id,
                                context.epoch,
                                context.suite_id,
                                context.floor,
                            )
                            .ok()
                            .map(|(initial, session)| (Box::new(initial), Box::new(session))),
                            reservation,
                        })
                    }
                    Native::SealOutbound {
                        ring,
                        bundle,
                        context,
                        target,
                        skdm,
                        reservation,
                    } => {
                        let ring = ring.blocking_lock();
                        Ok(Saved::SealedOutbound {
                            package: crate::node::keypackage::KeyPackage::seal(
                                ring.identity_dh(),
                                &bundle,
                                &context,
                                target,
                                &skdm,
                            )
                            .ok(),
                            skdm,
                            removal_generation: pending
                                .removal_generation
                                .ok_or(Error::Profile("key release authorization missing"))?,
                            reservation,
                        })
                    }
                    Native::FrameOutbound {
                        ring,
                        bundle,
                        context,
                        skdm,
                        reservation,
                    } => {
                        let opened = {
                            let ring = ring.blocking_lock();
                            crate::pairwise::session::Session::initiate(
                                ring.identity_dh(),
                                &bundle,
                                &context.channel_id,
                                context.epoch,
                                context.suite_id,
                                context.floor,
                            )
                            .ok()
                        };
                        let frame = opened.and_then(|(initial, mut session)| {
                            let frame = crate::node::pairwise_stream::rotation_hello_frame(
                                &context.channel_id,
                                &initial,
                                &mut session,
                                &skdm,
                            )
                            .ok()?;
                            drop(session);
                            Some(OutboundFrame {
                                opening: crate::hash::sha256(&frame),
                                frame,
                                one_time_prekey: initial.one_time_prekey_id,
                            })
                        });
                        Ok(Saved::FramedOutbound {
                            frame,
                            skdm,
                            reservation,
                        })
                    }
                    Native::Unseal {
                        session,
                        sealed,
                        key,
                    } => {
                        let mut session = session
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .take()
                            .ok_or(Error::Profile("pairwise session opening owner changed"))?;
                        let result = if key {
                            crate::node::pairwise_stream::open_skdm(
                                &mut session,
                                &sealed,
                                now.get(),
                            )
                            .map(|skdm| Some(Box::new(skdm)))
                            .map_err(|_| crate::node::pairwise_stream::KeyRefusal::CannotOpen)
                        } else {
                            if let Ok(message) =
                                crate::pairwise::message::Message::from_wire(&sealed)
                            {
                                let _ = session.decrypt(&message, now.get());
                            }
                            Ok(None)
                        };
                        Ok(Saved::Unsealed {
                            session: Box::new(session),
                            result,
                        })
                    }
                    Native::Acknowledge { mut receipt, queue } => {
                        if let (Some((author, log_id)), Some(mut queue)) =
                            (receipt.origin.published(), queue)
                        {
                            poison = true;
                            queue.attempted(
                                store,
                                sek,
                                &pending.room,
                                (&author, log_id),
                                receipt.floor_wait,
                                receipt.floor_resolved,
                            )?;
                            receipt.package_pending = queue.pending();
                            delta = Delta::Queue(queue);
                        }
                        Ok(Saved::Attempted(receipt))
                    }
                    Native::Install {
                        mut receipt,
                        selected,
                        debt,
                        #[cfg(feature = "authority-candidate")]
                        failure,
                    } => {
                        let selected = match selected {
                            Ok(selected) => selected,
                            Err(
                                error @ (Error::Storage { .. }
                                | Error::MalformedAtRest(_)
                                | Error::AtRestUnlockFailed
                                | Error::AtRestLocked),
                            ) => {
                                poison = true;
                                return Err(error);
                            }
                            Err(error) => {
                                receipt.floor_wait = receipt.floor_baseline;
                                receipt.refusal = Some(error);
                                return Ok(Saved::Installed(receipt));
                            }
                        };
                        let Some(selected) = selected else {
                            #[cfg(feature = "authority-candidate")]
                            if let (Some(opening), Some((author, log))) =
                                (failure, receipt.origin.published())
                            {
                                let sealed = store
                                    .get_segment(&pending.room, SegmentKind::LogDb, log)?
                                    .ok_or(Error::MalformedAtRest(
                                        "key-package catalog body missing",
                                    ))?;
                                let wire = open_segment(sek, SegmentKind::LogDb, log, &sealed)?;
                                let entry = Entry::from_wire(&wire)?;
                                let index = entry_store::EntryIndex::default();
                                let read = index.read(store, sek, &pending.room)?;
                                if let Some((grant, old, next)) = read
                                    .current_session_recovery_failed(store, &entry, opening, now)?
                                {
                                    drop(read);
                                    let key = super::current::session_recovery_slot(&author);
                                    let mut batch = store.batch()?;
                                    batch.derived();
                                    if let Some(generation) = pending.removal_generation {
                                        governance::check_removal_generation_in(
                                            &batch,
                                            sek,
                                            &pending.room,
                                            generation,
                                        )?;
                                    }
                                    let view = index.in_batch(&batch, sek, &pending.room)?;
                                    if view.current_grant(&author, now)?.as_ref() != Some(&grant)
                                        || view
                                            .fence_record(&key, 256 * 1024)?
                                            .as_deref()
                                            .is_none_or(|bytes| bytes.as_slice() != old.as_slice())
                                    {
                                        return Err(Error::Profile(governance::REFRESHING));
                                    }
                                    drop(view);
                                    let mut write = index.write(&mut batch, sek, &pending.room)?;
                                    write.fence_replace(key, Some(&next))?;
                                    write.seal()?;
                                    batch.touch_history(&pending.room, author, None);
                                    batch.commit()?;
                                    committed = true;
                                    delta = Delta::SessionUnavailable;
                                }
                            }
                            receipt.floor_wait = receipt.floor_baseline;
                            return Ok(Saved::Installed(receipt));
                        };
                        #[cfg(feature = "authority-candidate")]
                        if let Some(grant) = selected.current.as_deref() {
                            let index = entry_store::EntryIndex::default();
                            let read = index.read(store, sek, &pending.room)?;
                            let live = if receipt.origin.is_current() {
                                crate::time::Ms(now.get().max(super::current::wall().get()))
                            } else {
                                now
                            };
                            if read.current_grant(&grant.sender, live)?.as_ref() != Some(grant) {
                                return Err(if receipt.origin.is_current() {
                                    Error::StreamRefused("current initial key grant changed")
                                } else {
                                    Error::Profile(governance::REFRESHING)
                                });
                            }
                        }
                        #[cfg(feature = "authority-candidate")]
                        let mut recovered_floor = None;
                        #[cfg(feature = "authority-candidate")]
                        if receipt.drive && selected.current_recovered_drive {
                            let body = &selected.skdm.body;
                            let key = (body.author_id, pending.me, body.epoch, body.chain_id);
                            let index = entry_store::EntryIndex::default();
                            let read = index.read(store, sek, &pending.room)?;
                            let floor = read
                                .current_session_authorized_floor(&key, pending.membership, now)?
                                .ok_or(Error::Profile(governance::REFRESHING))?;
                            drop(read);
                            let range = session_projection::floor_index::continuity_progress(
                                store,
                                sek,
                                &pending.room,
                                &body.author_id,
                                &pending.me,
                                pending.membership,
                            )?
                            .decided()?;
                            let index = entry_store::EntryIndex::default();
                            let read = index.read(store, sek, &pending.room)?;
                            if !read.current_session_continuity_complete(
                                &body.author_id,
                                &pending.me,
                                body.epoch,
                                body.chain_id,
                                pending.membership,
                                now,
                            )? {
                                return Err(Error::Profile(governance::REFRESHING));
                            }
                            if floor.0 != pending.membership
                                || body.iteration < floor.1
                                || !range.is_some_and(|(lo, hi)| {
                                    lo <= (body.epoch, body.chain_id)
                                        && (body.epoch, body.chain_id) <= hi
                                })
                            {
                                return Err(Error::StreamRefused(
                                    "Drive package lacks complete original generation authority",
                                ));
                            }
                            recovered_floor = Some(floor);
                        }
                        if let Origin::Private(source) = &receipt.origin {
                            let batch = store.batch()?;
                            check(&batch)?;
                            source.check(&batch, sek, &pending.room, &pending.me)?;
                            drop(batch);
                        }
                        let legacy = (|| -> Result<bool> {
                            let Some(gate) = &selected.legacy_private else {
                                return Ok(false);
                            };
                            let batch = store.batch()?;
                            let governed = gate.check(&batch, sek, &pending.room, &pending.me)?;
                            drop(batch);
                            if governed {
                                check_legacy_release(
                                    store,
                                    sek,
                                    &pending,
                                    gate.author,
                                    gate.epoch,
                                    gate.mark,
                                )?;
                            }
                            Ok(governed)
                        })();
                        let legacy_governed = match legacy {
                            Ok(governed) => governed,
                            Err(error)
                                if governance::refreshing(&error)
                                    || ChannelState::authorization_refreshing(&error)
                                    || matches!(
                                        error,
                                        Error::Storage { .. }
                                            | Error::MalformedAtRest(_)
                                            | Error::AtRestLocked
                                            | Error::AtRestUnlockFailed
                                    ) =>
                            {
                                return Err(error)
                            }
                            Err(error) => {
                                // A permanently excluded public original is an attempted
                                // delivery, not a queue-head failure retried forever.
                                receipt.refusal = Some(error);
                                receipt.floor_wait = None;
                                return Ok(Saved::Installed(receipt));
                            }
                        };
                        let mut restored_drive = false;
                        if receipt.drive
                            && selected.skdm.body.iteration
                                >= crate::group::state::ROTATE_AFTER_MESSAGES
                        {
                            receipt.refusal = Some(Error::MalformedBundle(
                                "private drive iteration exceeds rotation bound",
                            ));
                            return Ok(Saved::Installed(receipt));
                        }
                        if receipt.drive {
                            let author = selected.skdm.body.author_id;
                            let snapshot = store.snapshot()?;
                            let view = governance::View::pinned(
                                &snapshot,
                                sek,
                                &pending.room,
                                pending.root,
                                pending.now,
                            )?;
                            let restored = !view.validated_member_removals(&author)?.is_empty()
                                || !view.validated_member_removals(&pending.me)?.is_empty();
                            restored_drive = restored;
                            drop(view);
                            drop(snapshot);
                            if restored
                                && !matches!(&receipt.origin, Origin::Private(source)
                                if source.permission == Permission::Permitted)
                            {
                                let body = &selected.skdm.body;
                                let key = (author, pending.me, body.epoch, body.chain_id);
                                let floor = session_projection::floor_index::authorized_floor_step(
                                    store,
                                    sek,
                                    &pending.room,
                                    pending.root,
                                    pending.now,
                                    &key,
                                    pending.membership,
                                    true,
                                )?
                                .ok_or(Error::StreamRefused(
                                    session_projection::floor_index::REFRESHING,
                                ))?;
                                if floor.is_none_or(|(_, iteration, _)| body.iteration < iteration)
                                {
                                    if receipt.origin.is_direct() {
                                        return Err(Error::StreamRefused(
                                            "drive key lacks restored floor authority",
                                        ));
                                    }
                                    receipt.floor_wait = receipt.floor_baseline;
                                    receipt.refusal = Some(Error::StreamRefused(
                                        "drive key awaits restored floor authority",
                                    ));
                                    return Ok(Saved::Installed(receipt));
                                }
                            }
                        }
                        let binding = if matches!(&receipt.origin, Origin::Private(_)) {
                            crate::node::drive::policy_drive_channel(&pending.room)
                        } else if receipt.drive {
                            drive_channel(&pending.room)
                        } else {
                            pending.room
                        };
                        let mut incoming = match ReceiverChain::from_skdm(
                            &selected.skdm,
                            &selected.key,
                            &binding,
                            pending.epoch,
                        ) {
                            Ok(chain) => chain,
                            Err(error) => {
                                receipt.floor_wait = receipt.floor_baseline;
                                receipt.refusal = Some(error);
                                return Ok(Saved::Installed(receipt));
                            }
                        };
                        // R1: authenticated above, then answered as accepted and unchanged, with
                        // its floor resolved. No receiver, index, backfill or debt is written.
                        if receipt.tombstoned {
                            // Said for a proof (`test-knobs` only): a key package from the log
                            // re-offered a generation this node deleted.
                            #[cfg(feature = "test-knobs")]
                            if receipt.origin.published().is_some() {
                                eprintln!(
                                    "test-knobs: a key package of deleted generation {} was \
                                     answered as taken; nothing installed",
                                    selected.skdm.body.chain_id
                                );
                            }
                            receipt.floor_resolved = true;
                            receipt.accepted = Some(AcceptedSkdm {
                                rendered: 0,
                                changed: false,
                            });
                            return Ok(Saved::Installed(receipt));
                        }
                        let existing = selected
                            .existing
                            .as_deref()
                            .map(|state| ReceiverChain::from_state(state))
                            .transpose()?;
                        if receipt.drive
                            && existing.as_ref().is_some_and(|chain| {
                                !chain.bound_to(
                                    &binding,
                                    pending.epoch,
                                    &selected.skdm.body.author_id,
                                    selected.skdm.body.chain_id,
                                )
                            })
                        {
                            return Err(Error::StreamRefused(
                                "private Session receiver slot has a different key domain",
                            ));
                        }
                        if !receipt.drive
                            && existing
                                .as_ref()
                                .is_some_and(|chain| chain.epoch() != pending.epoch)
                        {
                            receipt.refusal = Some(Error::OwnHistoryBehind);
                            return Ok(Saved::Installed(receipt));
                        }
                        // The acknowledgement probe (ruling-returner, condition 3): the coverage
                        // test alone, never the merge below. Covered: accepted and unchanged, as a
                        // tombstone is; anything else is refused as before the probe.
                        if receipt.probe {
                            let covered = existing.as_ref().is_some_and(|existing| {
                                use subtle::ConstantTimeEq;
                                let (iteration, held) = existing.history_release_binding();
                                if iteration < selected.skdm.body.iteration {
                                    incoming.retain_history_release(existing).is_ok()
                                } else {
                                    iteration == selected.skdm.body.iteration
                                        && bool::from(held.ct_eq(&crate::hash::sha256(
                                            &selected.skdm.body.canonical_body(),
                                        )))
                                }
                            });
                            if covered {
                                receipt.floor_resolved = true;
                                receipt.accepted = Some(AcceptedSkdm {
                                    rendered: 0,
                                    changed: false,
                                });
                            } else {
                                receipt.refusal = Some(Error::StreamRefused(
                                    "a node that came back takes room keys only from its \
                                     return-bound packages",
                                ));
                            }
                            return Ok(Saved::Installed(receipt));
                        }
                        let (mut candidate, changed, covered) = if let Some(mut existing) = existing
                        {
                            use subtle::ConstantTimeEq;
                            let (iteration, held) = existing.history_release_binding();
                            let covered = if iteration < selected.skdm.body.iteration {
                                // Prove the held earlier release derives this exact
                                // offered body, within MAX_SKIP. Only the temporary
                                // incoming chain changes, never the live receiver.
                                incoming.retain_history_release(&existing).is_ok()
                            } else {
                                iteration == selected.skdm.body.iteration
                                    && bool::from(held.ct_eq(&crate::hash::sha256(
                                        &selected.skdm.body.canonical_body(),
                                    )))
                            };
                            if receipt.drive && !restored_drive {
                                // A Drive key already held: the receiver stays as it is.
                                (existing, false, covered)
                            } else {
                                let changed = match existing.retain_history_release(&incoming) {
                                    Ok(changed) => changed,
                                    Err(error) => {
                                        receipt.floor_wait = receipt.floor_baseline;
                                        receipt.refusal = Some(error);
                                        return Ok(Saved::Installed(receipt));
                                    }
                                };
                                (existing, changed, covered || changed)
                            }
                        } else {
                            let limit = if receipt.drive {
                                crate::node::drive::MAX_DRIVE_CHAINS
                            } else {
                                MAX_RECEIVER_CHAINS
                            };
                            if selected.count >= limit {
                                receipt.refusal =
                                    Some(Error::SizeLimitExceeded(if receipt.drive {
                                        "room drive keys"
                                    } else {
                                        "room receiver chains"
                                    }));
                                return Ok(Saved::Installed(receipt));
                            }
                            (incoming, true, true)
                        };
                        if matches!(&receipt.origin, Origin::Private(_)) && !covered {
                            return Err(Error::StreamRefused(
                                "private Session receiver does not cover original release",
                            ));
                        }
                        let snapshot = changed.then(|| store.snapshot()).transpose()?;
                        let mut batch = store.batch()?;
                        if let Some(generation) = pending.removal_generation {
                            governance::check_removal_generation_in(
                                &batch,
                                sek,
                                &pending.room,
                                generation,
                            )?;
                        }
                        #[cfg(feature = "authority-candidate")]
                        if let Some(grant) = selected.current.as_deref() {
                            let index = entry_store::EntryIndex::default();
                            let view = index.in_batch(&batch, sek, &pending.room)?;
                            if receipt.drive {
                                let body = &selected.skdm.body;
                                let key =
                                    (grant.sender, grant.recipient, body.epoch, body.chain_id);
                                let floor = session_projection::floor_index::floor(
                                    entry_store::Transaction::Batch(&batch),
                                    sek,
                                    &pending.room,
                                    &key,
                                )?;
                                if !floor.is_some_and(|(m, iteration, _)| {
                                    m == pending.membership && body.iteration >= iteration
                                }) || (selected.current_recovered_drive
                                    && floor != recovered_floor)
                                {
                                    return Err(Error::Profile(governance::REFRESHING));
                                }
                            }
                            let live = if receipt.origin.is_current() {
                                crate::time::Ms(now.get().max(super::current::wall().get()))
                            } else {
                                now
                            };
                            if view.current_grant(&grant.sender, live)?.as_ref() != Some(grant)
                                || (!(selected.current_after_grant
                                    || receipt.drive && selected.current_recovered_drive)
                                    && crate::governance::membership::skdm_ref(&selected.skdm)
                                        != grant.skdm_ref)
                            {
                                return Err(if receipt.origin.is_current() {
                                    Error::StreamRefused("current initial key grant changed")
                                } else {
                                    Error::Profile(governance::REFRESHING)
                                });
                            }
                        }
                        if let Origin::Private(source) = &receipt.origin {
                            check(&batch)?;
                            source.check(&batch, sek, &pending.room, &pending.me)?;
                        }
                        if let Some(gate) = &selected.legacy_private {
                            if gate.check(&batch, sek, &pending.room, &pending.me)?
                                != legacy_governed
                            {
                                return Err(Error::Profile(governance::REFRESHING));
                            }
                        }
                        poison = true;
                        let slot = (selected.skdm.body.author_id, candidate.chain_id());
                        if changed {
                            let snapshot = snapshot
                                .as_ref()
                                .ok_or(Error::Profile("changed receiver snapshot missing"))?;
                            if !receipt.drive {
                                batch.ruled();
                            }
                            if receipt.drive {
                                let mut drive = match snapshot.get_segment(
                                    &pending.room,
                                    SegmentKind::KeyMaterial,
                                    SEG_DRIVE,
                                )? {
                                    Some(sealed) => DriveState::from_state(&open_segment(
                                        sek,
                                        SegmentKind::KeyMaterial,
                                        SEG_DRIVE,
                                        &sealed,
                                    )?)?,
                                    None => DriveState::default(),
                                };
                                drive.receivers.insert(slot, candidate);
                                let sealed = seal_segment(
                                    sek,
                                    SegmentKind::KeyMaterial,
                                    SEG_DRIVE,
                                    &drive.to_state(),
                                )?;
                                batch.put_segment(
                                    &pending.room,
                                    SegmentKind::KeyMaterial,
                                    SEG_DRIVE,
                                    &sealed,
                                )?;
                                receiver_overlay::wrote_drive(
                                    &mut batch,
                                    sek,
                                    &pending.room,
                                    selected.drive_stamp,
                                )?;
                                candidate = drive
                                    .receivers
                                    .remove(&slot)
                                    .ok_or(Error::Profile("selected drive receiver missing"))?;
                            } else {
                                let segment = snapshot.get_segment(
                                    &pending.room,
                                    SegmentKind::KeyMaterial,
                                    SEG_RECEIVERS,
                                )?;
                                let base = receiver_overlay::digest(segment.as_ref());
                                let mut receivers = match segment {
                                    Some(sealed) => parse_receivers(&open_segment(
                                        sek,
                                        SegmentKind::KeyMaterial,
                                        SEG_RECEIVERS,
                                        &sealed,
                                    )?)?,
                                    None => BTreeMap::new(),
                                };
                                receiver_overlay::merge(
                                    snapshot,
                                    sek,
                                    &pending.room,
                                    &pending.me,
                                    pending.epoch,
                                    base,
                                    &mut receivers,
                                )?;
                                let sealed = seal_segment(
                                    sek,
                                    SegmentKind::KeyMaterial,
                                    SEG_RECEIVERS,
                                    &receivers_bytes_with(&receivers, Some((&slot, &candidate))),
                                )?;
                                receiver_overlay::rewrite(
                                    &mut batch,
                                    sek,
                                    &pending.room,
                                    &sealed,
                                    selected.normal?,
                                )?;
                            }
                            if !matches!(&receipt.origin, Origin::Private(_)) {
                                let index = entry_store::EntryIndex::default();
                                let mut writer = index.write(&mut batch, sek, &pending.room)?;
                                writer.queue_backfill(slot.0, Some(1))?;
                                writer.seal()?;
                            }
                        }
                        // **The one exit for an accepted key**: no other return of this arm
                        // accepts. What the install queued and the debt its acceptance computed
                        // (`owed_again`) commit together, or the key is not accepted.
                        let private_saved = if let Origin::Private(source) = &receipt.origin {
                            batch.ruled();
                            Some(private_controls::queue_held(
                                &mut batch,
                                sek,
                                &pending.room,
                                &source.control,
                                &source.retained_receivers,
                            )?)
                        } else {
                            None
                        };
                        if changed || debt.is_some() || private_saved.is_some() {
                            if let Some(debt) = &debt {
                                debt.queue(&mut batch, sek, &pending.room)?;
                            }
                            batch.commit()?;
                            committed = true;
                            delta = Delta::Receiver {
                                slot,
                                chain: Box::new(candidate),
                                drive: receipt.drive,
                                changed,
                                debt,
                            };
                        }
                        if private_saved.is_some() {
                            return Ok(Saved::PrivateHeld);
                        }
                        receipt.floor_resolved = covered;
                        receipt.accepted = Some(AcceptedSkdm {
                            rendered: 0,
                            changed,
                        });
                        Ok(Saved::Installed(receipt))
                    }
                    Native::LedgerReset { ledger } => {
                        poison = true;
                        let saved = (|| -> Result<()> {
                            let mut batch = store.batch()?;
                            if let Some(generation) = pending.removal_generation {
                                governance::check_removal_generation_in(
                                    &batch,
                                    sek,
                                    &pending.room,
                                    generation,
                                )?;
                            }
                            ledger.queue(&mut batch, sek, &pending.room)?;
                            batch.commit()
                        })();
                        let error = match saved {
                            Ok(()) => {
                                delta = Delta::Ledger(ledger);
                                None
                            }
                            Err(error) => Some(error),
                        };
                        Ok(Saved::DeliveryReset { error })
                    }
                }
            })
        }))
        .unwrap_or_else(|_| {
            poison = true;
            Err(Error::Profile("key package save worker stopped"))
        });
        let result = if private {
            match result {
                Ok(Saved::Installed(_)) => {
                    poison = false;
                    Err(Error::StreamRefused(
                        "private Session sender key unavailable",
                    ))
                }
                Err(
                    error @ (Error::Storage { .. }
                    | Error::MalformedAtRest(_)
                    | Error::AtRestUnlockFailed
                    | Error::AtRestLocked),
                ) => {
                    poison = true;
                    Err(error)
                }
                Err(error) if governance::refreshing(&error) => {
                    poison = false;
                    Err(error)
                }
                Err(error @ Error::StreamRefused(_)) => {
                    poison = false;
                    Err(error)
                }
                Err(Error::Profile("key package save worker stopped")) => {
                    poison = true;
                    Err(Error::Profile("key package save worker stopped"))
                }
                Err(_) => {
                    poison = false;
                    Err(Error::StreamRefused(
                        "private Session sender key unavailable",
                    ))
                }
                saved => saved,
            }
        } else {
            result
        };
        Completed {
            pending,
            delta,
            committed,
            poison,
            result,
        }
    }
}

impl Completed {
    pub(crate) fn can_install(&self, channel: &ChannelState, owner: &Arc<()>) -> bool {
        self.pending.room == channel.channel_id
            && self.pending.epoch == channel.epoch
            && Arc::ptr_eq(owner, &self.pending.owner)
            && channel
                .pending_text
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, owner))
    }
    pub(crate) fn take_history_pin(&mut self) -> Option<history::PendingHistoryRead> {
        self.pending.pin.take()
    }
    pub(crate) fn into_result(self) -> Result<Saved> {
        match self.result? {
            Saved::DeliveryReset { error: Some(error) } => Err(error),
            saved => Ok(saved),
        }
    }
}

/// Both published and current-only originals use the same native one-shot opening.
struct PackageOpening<'a> {
    package: &'a crate::node::keypackage::KeyPackage,
    context: &'a crate::join::session::JoinContext,
    ring: &'a tokio::sync::Mutex<crate::node::prekeys::PrekeyRing>,
    trusted: &'a BTreeSet<Digest32>,
}

impl PackageOpening<'_> {
    fn run(
        self,
        store: &Store,
        signer: &dyn RootSigner,
        now: u64,
        _recovery: Option<Digest32>,
    ) -> Result<(Option<Box<Skdm>>, Option<Digest32>)> {
        #[cfg(feature = "authority-candidate")]
        let mut failure = None;
        #[cfg(not(feature = "authority-candidate"))]
        let failure = None;
        let skdm = match self.package.initial_message() {
            Ok(initial) => match respond(&initial, self.context, self.ring, store, signer, now)? {
                Ok(mut session) => match self.package.open(&mut session, now) {
                    Ok(skdm) => self
                        .trusted
                        .contains(&skdm.body.author_id)
                        .then(|| Box::new(skdm)),
                    Err(_error) => {
                        // Original fixed bytes in a fresh one-shot session: authentication
                        // failure is terminal. Missing prekeys and declined hellos are not.
                        #[cfg(feature = "authority-candidate")]
                        if terminal_open_error(&_error) || matches!(_error, Error::SignatureInvalid)
                        {
                            failure = _recovery;
                        }
                        None
                    }
                },
                Err(_) => None,
            },
            Err(_error) => {
                #[cfg(feature = "authority-candidate")]
                if terminal_open_error(&_error) {
                    failure = _recovery;
                }
                None
            }
        };
        Ok((skdm, failure))
    }
}

fn respond(
    initial: &crate::pairwise::InitialMessage,
    context: &crate::join::session::JoinContext,
    ring: &tokio::sync::Mutex<crate::node::prekeys::PrekeyRing>,
    store: &Store,
    signer: &dyn RootSigner,
    now: u64,
) -> Result<
    std::result::Result<
        crate::pairwise::session::Session,
        crate::node::pairwise_stream::KeyRefusal,
    >,
> {
    use crate::node::pairwise_stream::KeyRefusal;
    use crate::node::prekeys::{self, OneTimeUse};
    let mut reuse = crate::pairwise::OtpReuseTracker::new();
    let mut ring = ring.blocking_lock();
    if let Some(id) = initial.one_time_prekey_id {
        match ring.use_one_time(id, now) {
            OneTimeUse::Fresh => {}
            OneTimeUse::Reused => {
                reuse.observe(id);
            }
            OneTimeUse::Unknown => return Ok(Err(KeyRefusal::UnknownPrekey)),
        }
        prekeys::save(store, signer, &ring)?;
    }
    let Some(signed_prekey) = ring.signed_prekey_for(initial.signed_prekey_id) else {
        return Ok(Err(KeyRefusal::HelloRefused));
    };
    let one_time_prekey = initial
        .one_time_prekey_id
        .and_then(|id| ring.consumed_one_time(id));
    let prekeys = crate::pairwise::ResponderPrekeys {
        identity_dh_key: ring.identity_dh(),
        signed_prekey,
        one_time_prekey,
    };
    Ok(crate::pairwise::session::Session::accept(
        initial,
        &prekeys,
        &context.channel_id,
        context.epoch,
        &mut reuse,
        context.floor,
    )
    .map_err(|_| KeyRefusal::HelloRefused))
}
