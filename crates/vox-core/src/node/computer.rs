//! Daemon-owned computer identity and the signed records of explicit computer trust (ADR-035).
//! This is separate from node identities, rooms, and their passphrases. The account daemon is
//! the sole writer; one atomic file contains its vault and retained management transaction.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use crate::atrest::{Argon2Profile, IdentityVault};
use crate::cbor::{Decoder, Encoder};
use crate::error::{Error, Result};
use crate::hash::{sha256, sha256_concat, Digest32};
use crate::identity::backup::{IdentityBackup, SelfSeed};
use crate::identity::composite::{
    CompositePublicKey, CompositeSignature, RootSigner, SoftwareRootSigner,
};
use crate::identity::rng::random_array;
use crate::node::paths::{
    create_private_dir, write_private_file, write_private_file_checked, Account,
};
use zeroize::Zeroizing;

mod diagnostics;
pub use diagnostics::{
    ComputerNodeStatus, DiagnosticState, NodeDiagnostic, NodeDiagnosticProvider,
};
mod pairing;
mod phone;
mod phone_notice;
pub use phone::{
    ComputerPhone, ComputerPhoneNode, PhoneApproval, PhoneRemovalComputer, PHONE_POLICY,
    PHONE_REMOVAL,
};
pub use phone_notice::{PhoneNotice, PHONE_NOTICE};
mod publication_gate;
mod removal;
pub use pairing::{
    ComputerApplication, ComputerBindingAction, ComputerGroupConflict, ComputerGroupRetirement,
    ComputerIdentity, ComputerNode, ComputerStatus, ExchangeRecord, Management, PairingPreview,
    COMPUTER_PAIR_WITHIN,
};
pub use removal::{RemovalProgress, RemovalRoom};

/// A trust change must either be applied by an attached node or make that node visibly no longer
/// attached within this long (ADR-038 FX-28).
pub const COMPUTER_CHANGE_SHOWN_WITHIN: Duration = Duration::from_secs(5);

/// A reachable enrolled computer must show a trust change within this long, including after a
/// failed path becomes reachable again (ADR-038 FX-28).
pub const COMPUTER_RETURN_SHOWN_WITHIN: Duration = Duration::from_secs(60);
/// Backoff before retrying the `failures`th consecutive failed computer exchange. Proofs use the
/// same exported calculation to stage recovery between a causal deadline and an ordinary retry;
/// they never duplicate a count or delay.
pub fn computer_exchange_backoff(failures: u32) -> Duration {
    Duration::from_secs(2).saturating_mul(1u32 << failures.saturating_sub(1).min(6))
}

/// A confirmed computer with no state to settle is not exchanged before this fallback cadence.
pub const COMPUTER_QUIET_EXCHANGE_AFTER: Duration = Duration::from_secs(60);

/// Test-knob build only: select one deliberately faulty FX-28 behavior. The release binary does
/// not contain the variable or mode names; each mode is run separately so one red cannot satisfy
/// another claim's mutant.
#[cfg(feature = "test-knobs")]
pub(crate) fn fx28_mutant(named: &str) -> bool {
    let engaged = std::env::var("VOX_TEST_FX28_MUTANT").as_deref() == Ok(named);
    if engaged {
        eprintln!("[vox mutant] engaged {named}");
    }
    engaged
}

/// Test apparatus: park one exact Computer-state commit after its replacement snapshot is ready
/// and before any filesystem work. `<arm>\t<engaged>\t<release socket>`; removing `arm` selects
/// one write, `engaged` names the exact remaining source-owned deadline, and one local connection
/// releases it. The derived `finished` marker publishes only after save classification. The release
/// binary contains none of these names or behavior.
#[cfg(feature = "test-knobs")]
fn hold_state_commit_for_proof(deadline: Option<std::time::Instant>) -> Option<std::path::PathBuf> {
    let Ok(spec) = std::env::var("VOX_TEST_HOLD_COMPUTER_STATE_COMMIT") else {
        return None;
    };
    let mut fields = spec.splitn(3, '\t');
    let (Some(arm), Some(engaged), Some(release)) = (fields.next(), fields.next(), fields.next())
    else {
        return None;
    };
    if std::fs::remove_file(arm).is_err() {
        return None;
    }
    let finished = std::path::Path::new(engaged).with_extension("finished");
    let _ = std::fs::remove_file(&finished);
    let _ = std::fs::remove_file(release);
    let Ok(listener) = std::os::unix::net::UnixListener::bind(release) else {
        return None;
    };
    let remaining_ns = deadline
        .map(|deadline| {
            deadline
                .saturating_duration_since(std::time::Instant::now())
                .as_nanos()
        })
        .unwrap_or(0);
    if publish_proof_marker(
        std::path::Path::new(engaged),
        format!("computer state commit held\tremaining_ns={remaining_ns}\n").as_bytes(),
    )
    .is_err()
    {
        return None;
    }
    let _ = listener.accept();
    let _ = std::fs::remove_file(engaged);
    let _ = std::fs::remove_file(release);
    Some(finished)
}

#[cfg(feature = "test-knobs")]
fn finish_state_commit_for_proof(
    marker: Option<&std::path::Path>,
    outcome: &str,
    storage_failed: bool,
) {
    let Some(marker) = marker else {
        return;
    };
    let _ = publish_proof_marker(
        marker,
        format!("computer state commit {outcome}; storage_failed={storage_failed}\n").as_bytes(),
    );
}

/// Publish a populated proof marker in one namespace operation, without replacing an existing
/// marker. Test-knob call sites use this only for causal staging; shipped builds compile every
/// caller out.
#[cfg(feature = "test-knobs")]
pub(crate) fn publish_proof_marker(
    path: &std::path::Path,
    bytes: &[u8],
) -> core::result::Result<(), String> {
    use std::io::Write as _;
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    let sequence = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(format!(".{}.{}.tmp", std::process::id(), sequence));
    let staged = path.with_file_name(name);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&staged)
        .map_err(|e| format!("could not create {}: {e}", staged.display()))?;
    if let Err(error) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let cleanup = std::fs::remove_file(&staged).err();
        return Err(format!(
            "could not populate {}: {error}; cleanup: {cleanup:?}",
            staged.display()
        ));
    }
    drop(file);
    if let Err(error) = rustix::fs::renameat_with(
        rustix::fs::CWD,
        &staged,
        rustix::fs::CWD,
        path,
        rustix::fs::RenameFlags::NOREPLACE,
    ) {
        let cleanup = std::fs::remove_file(&staged).err();
        return Err(format!(
            "could not publish {} without replacement: {error}; cleanup: {cleanup:?}",
            path.display()
        ));
    }
    Ok(())
}

/// Make a hook setup failure causally visible to the shipped-binary journey. If even the fault
/// marker cannot be published, process termination is the journey's independent apparatus signal.
#[cfg(feature = "test-knobs")]
pub(crate) fn publish_proof_fault(path: &std::path::Path, detail: &str) {
    if let Err(error) = publish_proof_marker(path, detail.as_bytes()) {
        eprintln!(
            "APPARATUS: could not publish proof fault {}: {error}",
            path.display()
        );
        std::process::exit(70);
    }
}

/// The exact durable policy projection an attached node must apply.
///
/// Expiry can change without advancing the operator-policy revision, so revision alone is not
/// sufficient ownership for a delayed actor message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ComputerPolicyTarget {
    revision: u64,
    expired: bool,
}

#[derive(Clone, Copy)]
enum ComputerChangeBoundary {
    Deadline(std::time::Instant),
    Current(ComputerChange),
}

impl ComputerPolicyTarget {
    /// Durable operator-policy revision.
    #[must_use]
    pub fn revision(self) -> u64 {
        self.revision
    }

    /// Whether this exact revision is durably expired and therefore revocation-only.
    #[must_use]
    pub fn expired(self) -> bool {
        self.expired
    }
}

/// One exact durable policy target and the absolute ends of the two user-visible contracts its
/// cause began. A remote merge may shorten the local apply deadline, but never restarts the
/// outer return deadline shared by exchange and reconciliation.
#[derive(Clone, Copy, Debug)]
pub struct ComputerChange {
    target: ComputerPolicyTarget,
    apply_deadline: std::time::Instant,
    return_deadline: std::time::Instant,
}

impl ComputerChange {
    /// A local cause gets the apply-or-detach contract from the instant it is observed.
    #[must_use]
    pub fn now(target: ComputerPolicyTarget) -> Self {
        let now = std::time::Instant::now();
        Self {
            target,
            apply_deadline: now + COMPUTER_CHANGE_SHOWN_WITHIN,
            return_deadline: now + COMPUTER_RETURN_SHOWN_WITHIN,
        }
    }

    /// Construct a change with already-owned absolute deadlines. Used when a lagged follower
    /// must carry the current exact revision without granting it a fresh convergence window.
    #[must_use]
    pub fn at(
        target: ComputerPolicyTarget,
        apply_deadline: std::time::Instant,
        return_deadline: std::time::Instant,
    ) -> Self {
        Self {
            target,
            apply_deadline,
            return_deadline,
        }
    }

    /// The durable policy revision carried by this event.
    #[must_use]
    pub fn revision(self) -> u64 {
        self.target.revision
    }

    /// The exact revision and expiry state carried by this event.
    #[must_use]
    pub fn target(self) -> ComputerPolicyTarget {
        self.target
    }

    /// The absolute end of this event's apply-or-detach contract.
    #[must_use]
    pub fn apply_deadline(self) -> std::time::Instant {
        self.apply_deadline
    }

    /// The absolute end of this event's reachable-peer return contract.
    #[must_use]
    pub fn return_deadline(self) -> std::time::Instant {
        self.return_deadline
    }
}

/// The one fixed policy, displayed before either operator approves an enrollment.
pub const POLICY: &str = "Every managed node can read every other managed node. Each computer's selected personal node can drive the non-personal nodes. Earlier individual grants are replaced by this policy; there are no per-node exceptions. Pairing does not join rooms or change repository bindings.";
/// Typed computer-management protocol version, checked before pairing payloads.
pub const PROTOCOL: u64 = 1;
/// One-time invitations last ten minutes.
pub const INVITE_LIFETIME_MS: u64 = 600_000;
const MAX_RECORDS: usize = 4096;
const MAX_STATE: u64 = 64 * 1024 * 1024;
const HISTORY_FULL: &str = "computer control history is full; no authority was discarded";
/// The one copy of these words: a refusal while Computer storage has failed, and a keyring read
/// then ([`crate::node::api::KeyringUnknown::Suspended`]).
pub(crate) const STORAGE_FAILED: &str = "computer policy storage failed; computer trust is suspended until storage is repaired and the daemon restarted";
const COMPUTER_COMMIT_CAUSAL_EXPIRED: &str =
    "the computer change reached its causal convergence deadline before its atomic commit";

fn bad() -> Error {
    Error::Profile("computer management state is malformed; it was left unchanged")
}
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}
/// Computer-state transactions contain synchronous filesystem staging, flush and rename. When
/// invoked by the daemon's multi-thread Tokio runtime, declare that whole blocking region so a
/// slow disk or an earlier serialized writer cannot consume a runtime worker and starve read-only
/// status/network work. Non-runtime and current-thread callers execute it directly.
fn blocking_transaction<T>(transaction: impl FnOnce() -> T) -> T {
    if tokio::runtime::Handle::try_current()
        .is_ok_and(|handle| handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread)
    {
        tokio::task::block_in_place(transaction)
    } else {
        transaction()
    }
}

/// What a synchronous computer writer says when its bounded wait ends. Background callers
/// (the trust follower, the pairing retry) try again on their own; an operator's command does
/// not, and says so.
const WRITER_WAITED: &str = "the computer transaction waited too long for another computer writer or a held publication and was not applied; try again";

fn writer_deadline(deadline: Option<std::time::Instant>) -> std::time::Instant {
    deadline.unwrap_or_else(|| std::time::Instant::now() + COMPUTER_RETURN_SHOWN_WITHIN)
}
fn arity(d: &mut Decoder<'_>, n: usize) -> Result<()> {
    if d.array()? == n {
        Ok(())
    } else {
        Err(bad())
    }
}
fn digest(d: &mut Decoder<'_>) -> Result<Digest32> {
    d.bytes()?.try_into().map_err(|_| bad())
}
fn count(d: &mut Decoder<'_>) -> Result<usize> {
    let n = d.array()?;
    if n <= MAX_RECORDS {
        Ok(n)
    } else {
        Err(bad())
    }
}

/// Canonical signed management record. The domain is supplied by its typed caller, never by a peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signed {
    /// Canonical body bytes.
    pub body: Vec<u8>,
    /// Composite public identity.
    pub public: Vec<u8>,
    /// Composite signature over domain and body.
    pub signature: Vec<u8>,
}
impl Signed {
    /// Sign one canonical body under its application-specific domain.
    pub fn create(domain: &[u8], body: Vec<u8>, signer: &dyn RootSigner) -> Result<Self> {
        let signature = signer.sign(&[domain, &body].concat())?.to_bytes().to_vec();
        Ok(Self {
            body,
            public: signer.public_key().to_bytes().to_vec(),
            signature,
        })
    }
    /// Verify the complete composite signature and the expected management identity.
    pub fn verify(&self, domain: &[u8], expected: &Digest32) -> Result<()> {
        let key =
            CompositePublicKey::from_bytes(self.public.as_slice().try_into().map_err(|_| bad())?)?;
        if key.fingerprint() != *expected {
            return Err(Error::SignatureInvalid);
        }
        key.verify(
            &[domain, &self.body].concat(),
            &CompositeSignature::from_bytes(
                self.signature.as_slice().try_into().map_err(|_| bad())?,
            )?,
        )
    }
    /// Canonical envelope.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.array(3)
            .bytes(&self.body)
            .bytes(&self.public)
            .bytes(&self.signature);
        e.finish()
    }
    /// Read a canonical envelope without interpreting its signed body.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(bytes);
        arity(&mut d, 3)?;
        let s = Self {
            body: d.bytes()?.to_vec(),
            public: d.bytes()?.to_vec(),
            signature: d.bytes()?.to_vec(),
        };
        d.finish()?;
        Ok(s)
    }
}

/// Authenticated presentation of one installation. Names never establish authority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Description {
    /// Management composite public key.
    pub public: Vec<u8>,
    /// Presented computer name.
    pub name: String,
    /// Stable installation discriminator, independent of the physical machine or account name.
    pub installation: Digest32,
}
impl Description {
    /// Identity fingerprint.
    pub fn fingerprint(&self) -> Result<Digest32> {
        CompositePublicKey::fingerprint_of(self.public.as_slice().try_into().map_err(|_| bad())?)
    }
    /// Canonical presentation bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.array(3)
            .bytes(&self.public)
            .text(&self.name)
            .bytes(&self.installation);
        e.finish()
    }
    /// Read a presentation; controls and unbounded display names are rejected.
    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(b);
        arity(&mut d, 3)?;
        let s = Self {
            public: d.bytes()?.to_vec(),
            name: d.text()?.to_owned(),
            installation: digest(&mut d)?,
        };
        d.finish()?;
        s.fingerprint()?;
        if s.name.is_empty() || s.name.len() > 128 || s.name.chars().any(char::is_control) {
            return Err(bad());
        }
        Ok(s)
    }
}

/// The exact initial group intent approved by both operators. Neither founder has a special role.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Enrollment {
    /// Existing incarnation for an ADD; absent only for the initial two-party genesis.
    pub group: Option<Digest32>,
    /// Inviter-authenticated deadline for fresh approvals, Unix milliseconds.
    pub expires: u64,
    /// Random incarnation nonce.
    pub nonce: Digest32,
    /// For an ADD, the established sponsor then the joining installation; otherwise invitation order.
    pub computers: [Description; 2],
    /// For an ADD, the sponsor's active grant then the fresh joining grant.
    pub grants: [Digest32; 2],
    /// Both signatures of the identical canonical body, when approved.
    pub approvals: [Option<Signed>; 2],
}
impl Enrollment {
    /// The fixed policy digest binds its version and permission meaning.
    pub fn policy_digest() -> Digest32 {
        sha256_concat(&[b"vox/computer-policy/v1\0", POLICY.as_bytes()])
    }
    /// Canonical genesis; presentation names are bound but do not identify a member.
    pub fn body(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.array(9)
            .uint(PROTOCOL)
            .bytes(&self.nonce)
            .bytes(&Self::policy_digest())
            .bytes(&self.computers[0].encode())
            .bytes(&self.computers[1].encode())
            .bytes(&self.grants[0])
            .bytes(&self.grants[1])
            .uint(self.expires)
            .bytes(
                self.group
                    .as_ref()
                    .map(|g| g.as_slice())
                    .unwrap_or_default(),
            );
        e.finish()
    }
    /// Immutable pairing operation, distinct from the existing group for an ADD.
    pub fn operation(&self) -> Digest32 {
        sha256_concat(&[b"vox/computer-genesis/v1\0", &self.body()])
    }
    /// The pinned group never changes when another equal member enrolls a computer.
    pub fn incarnation(&self) -> Digest32 {
        self.group.unwrap_or_else(|| self.operation())
    }
    /// Verify every approval present, or require both for an active group.
    pub fn verify(&self, complete: bool) -> Result<()> {
        if self.computers[0].fingerprint()? == self.computers[1].fingerprint()?
            || self.grants[0] == self.grants[1]
        {
            return Err(bad());
        }
        for (i, a) in self.approvals.iter().enumerate() {
            match a {
                Some(a) => {
                    if a.body != self.body() {
                        return Err(bad());
                    }
                    a.verify(
                        b"vox/computer-genesis/v1\0",
                        &self.computers[i].fingerprint()?,
                    )?;
                }
                None if complete => {
                    return Err(Error::Profile(
                        "computer pairing still needs the other operator's approval",
                    ))
                }
                None => {}
            }
        }
        Ok(())
    }
    fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.array(3).bytes(&self.body());
        for a in &self.approvals {
            e.bytes(&a.as_ref().map(Signed::encode).unwrap_or_default());
        }
        e.finish()
    }
    fn decode(b: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(b);
        arity(&mut d, 3)?;
        let mut body = Decoder::new(d.bytes()?);
        arity(&mut body, 9)?;
        if body.uint()? != PROTOCOL {
            return Err(bad());
        }
        let nonce = digest(&mut body)?;
        if digest(&mut body)? != Self::policy_digest() {
            return Err(bad());
        }
        let computers = [
            Description::decode(body.bytes()?)?,
            Description::decode(body.bytes()?)?,
        ];
        let grants = [digest(&mut body)?, digest(&mut body)?];
        let expires = body.uint()?;
        let group = body.bytes()?;
        let group = if group.is_empty() {
            None
        } else {
            Some(group.try_into().map_err(|_| bad())?)
        };
        body.finish()?;
        let mut approvals = [None, None];
        for a in &mut approvals {
            let b = d.bytes()?;
            if !b.is_empty() {
                *a = Some(Signed::decode(b)?);
            }
        }
        d.finish()?;
        let g = Self {
            group,
            expires,
            nonce,
            computers,
            grants,
            approvals,
        };
        g.verify(false)?;
        Ok(g)
    }
}

/// A node's proof of opted-in management, also countersigned by its enrolled computer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    /// Node signature binds both complete identities, group, nonce, and previous binding.
    pub node: Signed,
    /// Manager countersignature of exactly the same body.
    pub computer: Signed,
    /// Presented node name; authenticated in its computer's roster, never an authority.
    pub name: String,
}
impl Binding {
    fn id(&self) -> Digest32 {
        sha256_concat(&[&self.node.encode(), &self.computer.encode()])
    }
    fn approval(&self) -> Result<Option<BindingApproval>> {
        let mut d = Decoder::new(&self.node.body);
        arity(&mut d, 6)?;
        d.uint()?;
        d.bytes()?;
        d.bytes()?;
        d.bytes()?;
        d.bytes()?;
        let bytes = d.bytes()?;
        let result = if bytes.is_empty() {
            None
        } else {
            Some(BindingApproval::decode(bytes)?)
        };
        d.finish()?;
        Ok(result)
    }

    /// Initial binding input, signed inside the already-unlocked node actor.
    pub fn body(
        node: &CompositePublicKey,
        computer: &CompositePublicKey,
        group: &Digest32,
        nonce: &Digest32,
    ) -> Vec<u8> {
        let mut e = Encoder::new();
        e.array(6)
            .uint(PROTOCOL)
            .bytes(&node.to_bytes())
            .bytes(&computer.to_bytes())
            .bytes(group)
            .bytes(nonce)
            .bytes(&[]);
        e.finish()
    }
    /// Verify both identities. An initial binding cannot claim a transfer from another manager.
    pub fn verify(&self, manager: &Digest32, group: &Digest32) -> Result<Digest32> {
        if self.node.body != self.computer.body {
            return Err(bad());
        }
        let mut d = Decoder::new(&self.node.body);
        arity(&mut d, 6)?;
        if d.uint()? != PROTOCOL {
            return Err(bad());
        }
        let key = CompositePublicKey::from_bytes(d.bytes()?.try_into().map_err(|_| bad())?)?;
        let cp = CompositePublicKey::from_bytes(d.bytes()?.try_into().map_err(|_| bad())?)?;
        if cp.fingerprint() != *manager || digest(&mut d)? != *group {
            return Err(bad());
        }
        let _nonce = digest(&mut d)?;
        let previous = d.bytes()?;
        if !previous.is_empty() {
            BindingApproval::decode(previous)?;
        }
        d.finish()?;
        self.node
            .verify(b"vox/computer-binding/v1\0", &key.fingerprint())?;
        self.computer
            .verify(b"vox/computer-binding/v1\0", manager)?;
        if !super::presentation::safe_name(&self.name) {
            return Err(bad());
        }
        Ok(key.fingerprint())
    }
    fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.array(3)
            .bytes(&self.node.encode())
            .bytes(&self.computer.encode())
            .text(&self.name);
        e.finish()
    }
    fn decode(b: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(b);
        arity(&mut d, 3)?;
        let s = Self {
            node: Signed::decode(d.bytes()?)?,
            computer: Signed::decode(d.bytes()?)?,
            name: d.text()?.to_owned(),
        };
        d.finish()?;
        Ok(s)
    }
}

/// A destination operator's exact approved causal transfer/recovery context. The node signs
/// this context only when its ordinary protected vault is successfully unlocked locally.
#[derive(Clone)]
struct BindingApproval {
    kind: u64, // 1: signed source release; 2: explicit recovery after removal/fault.
    previous: Digest32,
    proof: Digest32,
    heads: Vec<Digest32>,
}
impl BindingApproval {
    fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.array(4)
            .uint(self.kind)
            .bytes(&self.previous)
            .bytes(&self.proof)
            .array(self.heads.len());
        for head in &self.heads {
            e.bytes(head);
        }
        e.finish()
    }
    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(bytes);
        arity(&mut d, 4)?;
        let kind = d.uint()?;
        let previous = digest(&mut d)?;
        let proof = digest(&mut d)?;
        let mut heads = Vec::new();
        for _ in 0..count(&mut d)? {
            heads.push(digest(&mut d)?);
        }
        d.finish()?;
        if !matches!(kind, 1 | 2)
            || previous == [0; 32]
            || heads.is_empty()
            || heads.windows(2).any(|w| w[0] >= w[1])
        {
            return Err(bad());
        }
        Ok(Self {
            kind,
            previous,
            proof,
            heads,
        })
    }
}

/// One signed roster, including the saved app selection. Headless installations have none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Control {
    /// Signed canonical roster body, retained verbatim for receipts and replay checking.
    pub signed: Signed,
}
impl Control {
    fn create(
        s: &State,
        bindings: &[Binding],
        personal: Option<Digest32>,
        signer: &dyn RootSigner,
    ) -> Result<Self> {
        let author = signer.fingerprint();
        let previous = s
            .history
            .events()
            .iter()
            .filter(|(_, e)| {
                e.author == author && Some(e.group) == s.group() && e.roster_revision > 0
            })
            .max_by_key(|(_, e)| e.sequence);
        let revision = previous
            .map(|(_, e)| e.roster_revision)
            .unwrap_or(0)
            .checked_add(1)
            .ok_or_else(bad)?;
        let mut body = Encoder::new();
        body.array(4)
            .uint(revision)
            .bytes(&previous.map(|(id, _)| *id).unwrap_or([0; 32]))
            .bytes(personal.as_ref().map(|v| v.as_slice()).unwrap_or_default())
            .array(bindings.len());
        for b in bindings {
            body.bytes(&b.encode());
        }
        Self::sign(s, "roster", body.finish(), signer)
    }
    fn sign(s: &State, kind: &str, body: Vec<u8>, signer: &dyn RootSigner) -> Result<Self> {
        let group = s.group().ok_or_else(bad)?;
        let author = signer.fingerprint();
        let grant = s.grant(&author).ok_or(Error::SignatureInvalid)?;
        let previous = s
            .history
            .events()
            .iter()
            .filter(|(_, e)| e.group == group && e.author == author)
            .map(|(id, e)| (e.sequence, *id))
            .max()
            .unwrap_or((0, [0; 32]));
        let mut heads = s.heads();
        if previous.1 != [0; 32] {
            heads.push(previous.1);
        }
        if heads.is_empty() {
            heads.push(group);
        }
        heads.sort();
        heads.dedup();
        let mut e = Encoder::new();
        e.array(10)
            .uint(PROTOCOL)
            .bytes(&group)
            .bytes(&signer.public_key().to_bytes())
            .bytes(&grant)
            .uint(previous.0.checked_add(1).ok_or_else(bad)?)
            .bytes(&previous.1)
            .array(heads.len());
        for head in heads {
            e.bytes(&head);
        }
        e.text(kind).bytes(&body).bytes(&random_array::<32>()?);
        Ok(Self {
            signed: Signed::create(b"vox/computer-control/v1\0", e.finish(), signer)?,
        })
    }
    fn id(&self) -> Digest32 {
        sha256(&self.signed.encode())
    }
    fn event(&self) -> Result<ControlEvent> {
        let mut d = Decoder::new(&self.signed.body);
        arity(&mut d, 10)?;
        if d.uint()? != PROTOCOL {
            return Err(bad());
        }
        let group = digest(&mut d)?;
        let public = d.bytes()?;
        if public != self.signed.public {
            return Err(Error::SignatureInvalid);
        }
        let author =
            CompositePublicKey::from_bytes(public.try_into().map_err(|_| bad())?)?.fingerprint();
        let grant = digest(&mut d)?;
        let sequence = d.uint()?;
        let previous = digest(&mut d)?;
        let n = count(&mut d)?;
        let mut heads = Vec::with_capacity(n);
        for _ in 0..n {
            heads.push(digest(&mut d)?);
        }
        if heads.is_empty()
            || heads.windows(2).any(|w| w[0] >= w[1])
            || (previous != [0; 32] && !heads.contains(&previous))
            || sequence == 0
        {
            return Err(bad());
        }
        let kind = d.text()?;
        let mut body = Decoder::new(d.bytes()?);
        let (mut personal, mut bindings, mut addition, mut reach) = (None, Vec::new(), None, None);
        let mut removal = None;
        let mut release = None;
        let mut phone = None;
        let (mut roster_revision, mut previous_roster) = (0, [0; 32]);
        match kind {
            "roster" => {
                arity(&mut body, 4)?;
                roster_revision = body.uint()?;
                previous_roster = digest(&mut body)?;
                let p = body.bytes()?;
                personal = if p.is_empty() {
                    None
                } else {
                    Some(p.try_into().map_err(|_| bad())?)
                };
                for _ in 0..count(&mut body)? {
                    bindings.push(Binding::decode(body.bytes()?)?);
                }
                if roster_revision == 0 {
                    return Err(bad());
                }
            }
            "add" => {
                arity(&mut body, 1)?;
                addition = Some(Enrollment::decode(body.bytes()?)?);
            }
            "release" => {
                arity(&mut body, 4)?;
                release = Some(Release {
                    node: digest(&mut body)?,
                    previous: digest(&mut body)?,
                    destination: digest(&mut body)?,
                    nonce: digest(&mut body)?,
                });
            }
            "remove" => {
                arity(&mut body, 3)?;
                let target = digest(&mut body)?;
                let mut grants = Vec::new();
                for _ in 0..count(&mut body)? {
                    grants.push(digest(&mut body)?);
                }
                if grants.is_empty() || grants.windows(2).any(|w| w[0] >= w[1]) {
                    return Err(bad());
                }
                let roster = digest(&mut body)?;
                removal = Some(Removal {
                    target,
                    grants,
                    roster,
                });
            }
            "reach" => {
                arity(&mut body, 1)?;
                reach = Some(Reach::decode(body.bytes()?)?);
            }
            // Remove Phone (ADR-057 IO-17): the phone every member withdraws its approval of.
            "phone" => {
                arity(&mut body, 1)?;
                phone = Some(digest(&mut body)?);
            }
            _ => return Err(bad()),
        }
        body.finish()?;
        let _operation = digest(&mut d)?;
        d.finish()?;
        Ok(ControlEvent {
            group,
            author,
            grant,
            sequence,
            previous,
            heads,
            personal,
            bindings,
            roster_revision,
            previous_roster,
            addition,
            removal,
            release,
            reach,
            phone,
        })
    }
    fn verify(&self, group: &Digest32) -> Result<ControlEvent> {
        let e = self.event()?;
        self.signed
            .verify(b"vox/computer-control/v1\0", &e.author)?;
        if e.group != *group {
            return Err(bad());
        }
        let mut seen = std::collections::BTreeSet::new();
        for b in &e.bindings {
            if !seen.insert(b.verify(&e.author, group)?) {
                return Err(bad());
            }
        }
        if e.personal.is_some_and(|p| !seen.contains(&p)) {
            return Err(bad());
        }
        if let Some(a) = &e.addition {
            a.verify(true)?;
            if a.group != Some(*group)
                || a.computers[0].fingerprint()? != e.author
                || a.grants[0] != e.grant
            {
                return Err(Error::SignatureInvalid);
            }
        }
        Ok(e)
    }
    /// The node roster is effective only after its complete control ancestry is authenticated.
    pub fn read(
        &self,
        manager: &Digest32,
        group: &Digest32,
    ) -> Result<(u64, Option<Digest32>, Vec<Binding>)> {
        let e = self.verify(group)?;
        if e.author != *manager || e.roster_revision == 0 {
            return Err(bad());
        }
        Ok((e.roster_revision, e.personal, e.bindings))
    }
}
#[derive(Clone)]
struct ControlEvent {
    group: Digest32,
    author: Digest32,
    grant: Digest32,
    sequence: u64,
    previous: Digest32,
    heads: Vec<Digest32>,
    personal: Option<Digest32>,
    bindings: Vec<Binding>,
    roster_revision: u64,
    previous_roster: Digest32,
    addition: Option<Enrollment>,
    removal: Option<Removal>,
    release: Option<Release>,
    reach: Option<Reach>,
    phone: Option<Digest32>,
}
#[derive(Clone)]
struct Release {
    node: Digest32,
    previous: Digest32,
    destination: Digest32,
    nonce: Digest32,
}
#[derive(Clone)]
struct Removal {
    target: Digest32,
    grants: Vec<Digest32>,
    roster: Digest32,
}

/// Current authenticated contact facts, carried by the same author chain as membership.
/// The independent token authorizes exact management transport pairs, never room access.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Reach {
    endpoints: crate::nat::multiaddr::EndpointList,
    anchors: crate::nat::bootstrap::BootstrapSet,
    token: Digest32,
}
impl Reach {
    fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::new();
        e.array(3).array(self.endpoints.len());
        for a in self.endpoints.addrs() {
            e.text(&a.to_string());
        }
        e.bytes(&self.anchors.to_bytes()).bytes(&self.token);
        e.finish()
    }
    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(bytes);
        arity(&mut d, 3)?;
        let n = d.array()?;
        if n > 8 {
            return Err(bad());
        }
        let mut endpoints = Vec::new();
        for _ in 0..n {
            endpoints.push(crate::nat::multiaddr::Multiaddr::parse(d.text()?)?);
        }
        let result = Self {
            endpoints: crate::nat::multiaddr::EndpointList::new(endpoints)?,
            anchors: crate::nat::bootstrap::BootstrapSet::from_bytes(d.bytes()?)?,
            token: digest(&mut d)?,
        };
        d.finish()?;
        Ok(result)
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Grant {
    computer: Description,
    sponsor: Option<Digest32>,
    event: Digest32,
}

#[derive(Clone)]
pub(crate) struct Invitation {
    pub id: Digest32,
    pub secret: Zeroizing<[u8; 16]>,
    pub transport: Zeroizing<Digest32>,
    pub expires: u64,
    pub nonce: Digest32,
    pub grants: [Digest32; 2],
    pub cancelled: bool,
    pub target: Option<Digest32>,
}
impl Invitation {
    fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::for_secrets();
        e.array(9)
            .bytes(&self.id)
            .bytes(self.secret.as_ref())
            .bytes(self.transport.as_ref())
            .uint(self.expires)
            .bytes(&self.nonce)
            .bytes(&self.grants[0])
            .bytes(&self.grants[1])
            .uint(u64::from(self.cancelled))
            .bytes(
                self.target
                    .as_ref()
                    .map(|x| x.as_slice())
                    .unwrap_or_default(),
            );
        e.finish()
    }
    fn decode(b: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(b);
        arity(&mut d, 9)?;
        let id = digest(&mut d)?;
        let secret = Zeroizing::new(d.bytes()?.try_into().map_err(|_| bad())?);
        let transport = Zeroizing::new(digest(&mut d)?);
        let expires = d.uint()?;
        let nonce = digest(&mut d)?;
        let grants = [digest(&mut d)?, digest(&mut d)?];
        let cancelled = match d.uint()? {
            0 => false,
            1 => true,
            _ => return Err(bad()),
        };
        let p = d.bytes()?;
        let target = if p.is_empty() {
            None
        } else {
            Some(p.try_into().map_err(|_| bad())?)
        };
        d.finish()?;
        Ok(Self {
            id,
            secret,
            transport,
            expires,
            nonce,
            grants,
            cancelled,
            target,
        })
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct AppliedPolicy {
    pub revision: u64,
    pub interval: Digest32,
    // Creation revisions of covered grants are retained even after withdrawal. The fixed
    // policy consumes previous individual authority rather than concealing a fallback grant.
    pub grants: BTreeMap<Digest32, u64>,
}

#[derive(Clone)]
struct MembershipInterval {
    activation: u64,
    retirement: Option<u64>,
    grants: BTreeSet<Digest32>,
}

#[derive(Clone)]
pub(crate) struct State {
    links: Vec<Zeroizing<String>>,
    group_genesis: Option<Enrollment>,
    members: BTreeMap<Digest32, Grant>,
    reaches: BTreeMap<Digest32, Reach>,
    /// Each phone removed in the group, with the event that removed it (ADR-057 IO-17). Read
    /// from the history on load and on every fold, like `reaches`; never serialized.
    phone_removals: BTreeSet<(Digest32, Digest32)>,
    pub cancelled_links: Vec<Zeroizing<String>>,
    pub cancelled: BTreeMap<Digest32, Enrollment>,
    pub history: History,
    pub quarantined: std::collections::BTreeSet<Digest32>,
    pub pair_link: Option<Zeroizing<String>>,
    pub pending_expires: u64,
    pub receipts: BTreeMap<Digest32, Signed>,
    pub vault: Vec<u8>,
    pub description: Description,
    /// Journal revision of the last effective operator-policy change. Reachability and other
    /// transport records may advance `revision`, but only a later policy cause replaces a missed
    /// policy contract.
    pub policy_revision: u64,
    pub revision: u64,
    pub invitations: Vec<Invitation>,
    pub genesis: Option<Enrollment>,
    pub rosters: BTreeMap<Digest32, Control>,
    /// A pending intent, including approvals already made, survives a crash before both arrive.
    pub pending: Option<Enrollment>,
    /// Exact local policy application revision for each attached node; never a distributed clock.
    pub applied: BTreeMap<Digest32, AppliedPolicy>,
    /// Exact policy-covered grants durably prepared before a node keyring commit. Application
    /// moves these into `applied`; crash recovery includes them in fail-closed revocation.
    prepared: BTreeMap<Digest32, AppliedPolicy>,
    /// Per node of this computer, the revision its binding was last derived at and when
    /// (ADR-038 FX-28): a binding is derived once per revision, across restarts too, and a node
    /// whose record names the current revision is left alone.
    pub derived: BTreeMap<Digest32, DerivedBinding>,
    /// Peers for which this exact local operator-policy revision missed its causal deadline,
    /// and whether a real ordinary exchange later repaired it. Journal delivery positions are
    /// not policy owners. This history is durable across later payload movement and restart.
    pub missed_exchanges: BTreeMap<Digest32, (u64, bool)>,
    /// Pre-candidate received expiry markers, retained only so a state written by an earlier
    /// FX-28 development build can heal on its next authenticated matching-frontier exchange.
    /// A peer's missed deadline is historical status on that peer, never authority here: the
    /// exchange carrying the policy is itself its authenticated repair.
    received_misses: BTreeMap<Digest32, u64>,
    /// Latest local application boundary missed by each managed node. Completion clears the
    /// node's live pending state but not this historical fact; one record per node bounds growth.
    application_misses: BTreeMap<Digest32, u64>,
    /// Oldest unresolved ordinary-delivery watermark for each peer. A policy change records
    /// its policy revision; later preview/receipt/reach payloads may instead own a journal-only
    /// watermark. A complete sent snapshot may clear only covered values. Only an exact policy
    /// watermark can become policy-miss history; journal-only work remains queued on restart.
    pub pending_exchanges: BTreeMap<Digest32, u64>,
    intervals: BTreeMap<Digest32, Vec<MembershipInterval>>,
    retired_nodes: BTreeMap<Digest32, u64>,
    individual: BTreeMap<Digest32, BTreeMap<Digest32, u64>>,
    aliases: BTreeMap<Digest32, BTreeMap<Digest32, String>>,
    selected: Option<Digest32>,
    selected_name: String,
    /// Phones approved on this computer (ADR-057 IO-17). Local to this computer: never
    /// exchanged and no group policy.
    phones: phone::Phones,
    binding_approvals: BTreeMap<Digest32, BindingApproval>,
    retired_groups: BTreeMap<Digest32, Enrollment>,
    /// Local room results: None is done; Some(creator) names missing removal authority.
    removal_done: BTreeMap<(Digest32, Digest32), Option<Digest32>>,
    /// Rooms captured once when a local node not ready during removal next attaches.
    removal_local: BTreeMap<(Digest32, Digest32), Vec<RemovalRoom>>,
    /// CJ-11 obligations and immutable per-room offer cuts, folded with the removal.
    suppression: BTreeMap<Digest32, removal::Suppression>,
    /// The remover's reviewed choice, saved atomically with its signed three-field event.
    removal_choice: BTreeMap<Digest32, removal::RemovalChoice>,
    /// Recomputed on load and local removal-result changes; never serialized.
    removal_pending: bool,
}
impl State {
    /// Advance the durable journal for a management fact which is exchanged but is not yet an
    /// operator-policy fact. The later activation/fold owns `policy_revision`; preview and one-
    /// sided approval still need their own crash-recoverable exchange obligation.
    fn advance_journal(&mut self) -> Result<()> {
        self.revision = self.revision.checked_add(1).ok_or_else(bad)?;
        self.receipts.clear();
        Ok(())
    }

    /// Every identity which can be affected by the current management transaction. A pending
    /// enrollment precedes membership, so `descriptions` alone loses exactly the peer which must
    /// learn a preview or one-sided approval.
    fn exchange_peers(&self) -> Result<BTreeSet<Digest32>> {
        let mut peers: BTreeSet<_> = self.descriptions().into_keys().collect();
        if let Some(pending) = &self.pending {
            for computer in &pending.computers {
                peers.insert(computer.fingerprint()?);
            }
        }
        Ok(peers)
    }

    fn group(&self) -> Option<Digest32> {
        self.genesis
            .as_ref()
            .or(self.group_genesis.as_ref())
            .or(self.pending.as_ref())
            .map(Enrollment::incarnation)
    }
    fn grant(&self, author: &Digest32) -> Option<Digest32> {
        if self.quarantined.contains(author) {
            return None;
        }
        self.members
            .iter()
            .find(|(_, g)| g.computer.fingerprint().ok() == Some(*author))
            .map(|(id, _)| *id)
            .or_else(|| {
                self.pending
                    .as_ref()
                    .filter(|g| self.genesis.is_none() && g.group.is_none())
                    .and_then(|g| {
                        g.computers
                            .iter()
                            .position(|d| d.fingerprint().ok() == Some(*author))
                            .map(|i| g.grants[i])
                    })
            })
    }
    fn was_enrolled(&self, peer: &Digest32) -> bool {
        if self.genesis.as_ref().is_some_and(|g| {
            g.computers
                .iter()
                .any(|c| c.fingerprint().ok() == Some(*peer))
        }) {
            return true;
        }
        self.derive().is_ok_and(|authority| {
            authority.accepted.iter().any(|id| {
                self.history
                    .event(id)
                    .ok()
                    .and_then(|e| e.addition.as_ref())
                    .is_some_and(|a| a.computers[1].fingerprint().ok() == Some(*peer))
            })
        })
    }
    fn descriptions(&self) -> BTreeMap<Digest32, Description> {
        self.members
            .values()
            .filter_map(|g| {
                g.computer
                    .fingerprint()
                    .ok()
                    .map(|id| (id, g.computer.clone()))
            })
            .collect()
    }
    fn accepted_history(&self) -> Result<BTreeSet<Digest32>> {
        let mut accepted = if self.genesis.is_some() {
            self.derive()?.accepted
        } else {
            BTreeSet::new()
        };
        for genesis in self.retired_groups.values() {
            let mut retired = self.clone();
            retired.genesis = Some(genesis.clone());
            retired.group_genesis = None;
            retired.pending = None;
            accepted.extend(retired.derive()?.accepted);
        }
        Ok(accepted)
    }
    fn terminal_bindings(&self) -> Result<Vec<(Digest32, Binding)>> {
        Ok(self.derive()?.terminal)
    }
    fn heads(&self) -> Vec<Digest32> {
        self.history.heads(self.group())
    }
    fn history_complete(&self) -> bool {
        self.derive().map(|v| v.complete).unwrap_or(false)
    }
    fn retain_roster(&mut self, r: Control) -> Result<()> {
        if self.history.contains_key(&r.id()) {
            return Ok(());
        }
        r.verify(&self.group().ok_or_else(bad)?)?;
        if self.history.len() >= MAX_RECORDS {
            return Err(Error::Profile(HISTORY_FULL));
        }
        self.history.insert(r.id(), r);
        let before = self.revision;
        self.fold_history()?;
        if self.revision == before {
            self.revision = self.revision.checked_add(1).ok_or_else(bad)?;
            self.receipts.clear();
        }
        Ok(())
    }
    fn derive(&self) -> Result<Authority> {
        let Some(g) = self
            .genesis
            .as_ref()
            .or(self.group_genesis.as_ref())
            .or(self.pending.as_ref().filter(|g| g.group.is_none()))
        else {
            return Ok(Authority::default());
        };
        // A derivation verifies every signed record, and exchanges and policy reads derive
        // the same unchanged state many times a second (#1203). It is a function of the
        // selected enrollment, the locally closed intents and the exact records alone, and the
        // records keep what was derived from them.
        self.history
            .derived(derive_key(g, &self.cancelled), || self.derive_from(g))
    }
    fn derive_from(&self, g: &Enrollment) -> Result<Authority> {
        let group = g.incarnation();
        let mut events = BTreeMap::new();
        for (id, r) in &self.history {
            if r.event()?.group == group {
                events.insert(*id, r.verify(&group)?);
            }
        }
        let initial: Vec<_> = g
            .grants
            .iter()
            .zip(&g.computers)
            .map(|(id, c)| {
                (
                    *id,
                    Grant {
                        computer: c.clone(),
                        sponsor: None,
                        event: group,
                    },
                )
            })
            .collect();
        let mut accepted = std::collections::BTreeSet::new();
        let mut ancestry: BTreeMap<Digest32, std::collections::BTreeSet<Digest32>> =
            BTreeMap::new();
        let mut grants = initial.clone();
        let mut pending: std::collections::BTreeSet<_> = events.keys().copied().collect();
        loop {
            let before = pending.len();
            for id in pending.clone() {
                let e = &events[&id];
                if e.heads.iter().any(|h| *h != group && !accepted.contains(h)) {
                    continue;
                }
                let chain = if e.sequence == 1 {
                    e.previous == [0; 32]
                } else {
                    events.get(&e.previous).is_some_and(|p| {
                        p.author == e.author && p.sequence.checked_add(1) == Some(e.sequence)
                    })
                };
                if !chain {
                    return Err(bad());
                }
                let mut prefix = std::collections::BTreeSet::new();
                for h in &e.heads {
                    if *h != group {
                        prefix.insert(*h);
                        prefix.extend(ancestry[h].iter().copied());
                    }
                }
                let available: Vec<_> = grants
                    .iter()
                    .filter(|(_, v)| v.event == group || prefix.contains(&v.event))
                    .map(|(k, v)| (*k, v.clone()))
                    .collect();
                let (active, _) = exclude_retired(&events, &ancestry, &prefix, available)?;
                if let Some(release) = &e.release {
                    let prior = prefix
                        .iter()
                        .filter_map(|h| {
                            let record = &events[h];
                            (record.author == e.author && record.roster_revision > 0)
                                .then_some(record)
                        })
                        .max_by_key(|record| record.sequence)
                        .and_then(|record| {
                            record.bindings.iter().find(|b| b.id() == release.previous)
                        });
                    if release.nonce == [0; 32]
                        || release.destination == e.author
                        || !active.iter().any(|(_, g)| {
                            g.computer.fingerprint().ok() == Some(release.destination)
                        })
                        || prior
                            .is_none_or(|b| b.verify(&e.author, &group).ok() != Some(release.node))
                    {
                        return Err(Error::SignatureInvalid);
                    }
                }
                for binding in &e.bindings {
                    verify_binding_context(binding, e, &prefix, &events, &ancestry, &grants)?;
                }
                if !active.iter().any(|(id, a)| {
                    *id == e.grant && a.computer.fingerprint().ok() == Some(e.author)
                }) {
                    return Err(Error::SignatureInvalid);
                }
                if let Some(remove) = &e.removal {
                    let mut observed: Vec<_> = active
                        .iter()
                        .filter_map(|(id, grant)| {
                            (grant.computer.fingerprint().ok() == Some(remove.target))
                                .then_some(*id)
                        })
                        .collect();
                    observed.sort();
                    observed.dedup();
                    let roster = prefix
                        .iter()
                        .filter(|h| {
                            let p = &events[*h];
                            p.author == remove.target && p.roster_revision > 0
                        })
                        .max_by_key(|h| events[*h].sequence)
                        .copied()
                        .unwrap_or([0; 32]);
                    if observed != remove.grants || roster != remove.roster {
                        return Err(Error::SignatureInvalid);
                    }
                }
                if let Some(add) = &e.addition {
                    let target = add.computers[1].fingerprint()?;
                    if active
                        .iter()
                        .any(|(_, a)| a.computer.fingerprint().ok() == Some(target))
                    {
                        return Err(Error::Profile("computer is already enrolled in this group"));
                    }
                    let grant = Grant {
                        computer: add.computers[1].clone(),
                        sponsor: Some(e.grant),
                        event: id,
                    };
                    // Retain grants by ADD event until fork exclusion. Two independently
                    // valid branches can carry the same approved intent/grant: neither branch
                    // may discard the other's transferable fork evidence at insertion.
                    grants.push((add.grants[1], grant));
                }
                if e.roster_revision > 0 {
                    let old = prefix
                        .iter()
                        .filter_map(|h| {
                            let p = &events[h];
                            (p.author == e.author && p.roster_revision > 0).then_some((*h, p))
                        })
                        .max_by_key(|(_, p)| p.sequence);
                    if old
                        .map(|(h, p)| (p.roster_revision + 1, h))
                        .unwrap_or((1, [0; 32]))
                        != (e.roster_revision, e.previous_roster)
                    {
                        return Err(bad());
                    }
                }
                ancestry.insert(id, prefix);
                accepted.insert(id);
                pending.remove(&id);
            }
            if pending.len() == before {
                break;
            }
        }
        let (mut members, mut quarantined) =
            exclude_retired(&events, &ancestry, &accepted, grants)?;
        // Closing an expired local intent cannot withdraw a signature elsewhere. Retain that
        // signed ADD and its ancestry, but its exact grant cannot activate on this installation.
        // A different fresh operation/grant is unaffected by replay of this local close.
        let mut retired: std::collections::BTreeSet<_> = self
            .cancelled
            .values()
            .filter(|intent| intent.group == Some(group))
            .map(|intent| intent.grants[1])
            .collect();
        loop {
            let before = retired.len();
            for (id, grant) in &members {
                if grant
                    .sponsor
                    .is_some_and(|sponsor| retired.contains(&sponsor))
                {
                    retired.insert(*id);
                }
            }
            if retired.len() == before {
                break;
            }
        }
        members.retain(|(id, _)| !retired.contains(id));
        let mut unique = BTreeMap::new();
        for (id, grant) in members {
            if unique.insert(id, grant).is_some() {
                return Err(bad());
            }
        }
        let members = unique;
        let active: std::collections::BTreeSet<_> = members
            .values()
            .filter_map(|g| g.computer.fingerprint().ok())
            .collect();
        let all_grants: EventGrants = initial
            .into_iter()
            .chain(
                events
                    .iter()
                    .filter(|(id, _)| accepted.contains(*id))
                    .filter_map(|(id, e)| {
                        e.addition.as_ref().map(|add| {
                            (
                                add.grants[1],
                                Grant {
                                    computer: add.computers[1].clone(),
                                    sponsor: Some(e.grant),
                                    event: *id,
                                },
                            )
                        })
                    }),
            )
            .collect();
        let positive = |id: &Digest32| -> Result<bool> {
            let remaining: BTreeSet<_> = accepted
                .iter()
                .filter(|other| !ancestry[*other].contains(id))
                .copied()
                .collect();
            Ok(
                exclude_retired(&events, &ancestry, &remaining, all_grants.clone())?
                    .0
                    .iter()
                    .any(|(grant, _)| *grant == events[id].grant),
            )
        };
        let mut rosters = BTreeMap::new();
        let mut reaches = BTreeMap::new();
        for id in &accepted {
            let e = &events[id];
            if !active.contains(&e.author) || !positive(id)? {
                continue;
            }
            if e.roster_revision > 0
                && rosters
                    .get(&e.author)
                    .is_none_or(|old| events[old].sequence < e.sequence)
            {
                rosters.insert(e.author, *id);
            }
            if e.reach.is_some()
                && reaches
                    .get(&e.author)
                    .is_none_or(|old| events[old].sequence < e.sequence)
            {
                reaches.insert(e.author, *id);
            }
        }
        let mut bindings: BTreeMap<Digest32, (Digest32, Digest32, Binding)> = BTreeMap::new();
        let mut successors: BTreeMap<(Digest32, Digest32), BTreeSet<Digest32>> = BTreeMap::new();
        let mut releases: BTreeMap<Digest32, Vec<(Digest32, Release)>> = BTreeMap::new();
        let mut released = BTreeSet::new();
        let mut valid_releases = BTreeSet::new();
        for id in &accepted {
            let event = &events[id];
            if let Some(release) = &event.release {
                if positive(id)? {
                    released.insert(release.previous);
                    valid_releases.insert(*id);
                    releases
                        .entry(release.previous)
                        .or_default()
                        .push((*id, release.clone()));
                }
            }
            if !positive(id)? {
                continue;
            }
            for binding in &event.bindings {
                let node = binding.verify(&event.author, &group)?;
                let approval = binding.approval()?;
                let previous = approval.as_ref().map(|a| a.previous).unwrap_or([0; 32]);
                if let Some(approval) = &approval {
                    if approval.kind == 1 && !positive(&approval.proof)? {
                        quarantined.insert(event.author);
                    }
                }
                successors
                    .entry((node, previous))
                    .or_default()
                    .insert(binding.id());
                bindings.insert(binding.id(), (node, event.author, binding.clone()));
            }
        }
        for children in successors.values().filter(|v| v.len() > 1) {
            for id in children {
                quarantined.insert(bindings[id].1);
            }
        }
        for (previous, values) in &releases {
            if values.len() > 1 {
                if let Some((_, manager, _)) = bindings.get(previous) {
                    quarantined.insert(*manager);
                }
                for (_, release) in values {
                    quarantined.insert(release.destination);
                }
            }
        }
        let mut binding_owners = BTreeMap::new();
        for (id, (node, manager, _)) in &bindings {
            if !released.contains(id)
                && !successors.contains_key(&(*node, *id))
                && !quarantined.contains(manager)
            {
                if let Some(old) = binding_owners.insert(*node, *id) {
                    quarantined.insert(bindings[&old].1);
                    quarantined.insert(*manager);
                }
            }
        }
        // A binding no later binding names as the one it replaces, with its manager.
        let replaced: BTreeSet<_> = successors.keys().map(|(_, previous)| *previous).collect();
        // A phone's removal stands by the rule a roster record does (`positive`): only while its
        // author's grant survives every record not after it. A removal its author made before it
        // was removed stands; one signed on an old membership, concurrent with or after the
        // author's removal, does not.
        let mut phone_removals = BTreeSet::new();
        for id in &accepted {
            if let Some(phone) = events[id].phone {
                if positive(id)? {
                    phone_removals.insert((phone, *id));
                }
            }
        }
        let terminal = bindings
            .iter()
            .filter(|(id, _)| !replaced.contains(*id))
            .map(|(_, (_, manager, binding))| (*manager, binding.clone()))
            .collect();
        Ok(Authority {
            members,
            quarantined,
            rosters: rosters
                .into_iter()
                .map(|(k, id)| (k, self.history[&id].clone()))
                .collect(),
            reaches: reaches
                .into_iter()
                .filter_map(|(k, id)| events[&id].reach.clone().map(|reach| (k, reach)))
                .collect(),
            complete: pending.is_empty(),
            phone_removals,
            accepted,
            binding_owners,
            valid_releases,
            terminal,
        })
    }
    fn fold_history(&mut self) -> Result<()> {
        let next = self.derive()?;
        self.capture_suppression(&next.accepted)?;
        let first_activation = self.genesis.as_ref().is_some_and(|g| {
            g.grants.iter().any(|grant| {
                !self
                    .intervals
                    .values()
                    .flatten()
                    .any(|interval| interval.grants.contains(grant))
            })
        });
        let folded = first_activation
            || self.members != next.members
            || self.rosters != next.rosters
            || self.quarantined != next.quarantined
            || self.phone_removals != next.phone_removals;
        // Pending rosters authenticate pairing, but do not change the active operator policy.
        let policy_changed = self.genesis.is_some() && folded;
        if folded || self.reaches != next.reaches {
            let revision = self.revision.checked_add(1).ok_or_else(bad)?;
            if self.genesis.is_some() {
                let mut active: BTreeMap<Digest32, BTreeSet<Digest32>> = BTreeMap::new();
                for (id, grant) in &next.members {
                    let manager = grant.computer.fingerprint()?;
                    if !next.quarantined.contains(&manager) {
                        active.entry(manager).or_default().insert(*id);
                    }
                }
                // A retirement boundary is local and immutable. Replayed or concurrent negative
                // evidence cannot move it over a later deliberate individual trust decision.
                for (manager, intervals) in &mut self.intervals {
                    if let Some(last) = intervals.last_mut().filter(|i| i.retirement.is_none()) {
                        if let Some(grants) = active.get(manager) {
                            last.grants.extend(grants.iter().copied());
                        } else {
                            last.retirement = Some(revision);
                        }
                    }
                }
                for (manager, grants) in active {
                    let intervals = self.intervals.entry(manager).or_default();
                    if intervals.last().is_none_or(|i| i.retirement.is_some()) {
                        intervals.push(MembershipInterval {
                            activation: revision,
                            retirement: None,
                            grants,
                        });
                    }
                }
                // A removed member may first be learned together with its removal. Retain a
                // retirement boundary even when this installation never activated its grants;
                // later binding evidence then uses this boundary, not the later arrival revision.
                let mut known: BTreeMap<Digest32, BTreeSet<Digest32>> = BTreeMap::new();
                if let Some(g) = self
                    .genesis
                    .as_ref()
                    .or(self.group_genesis.as_ref())
                    .or(self.pending.as_ref())
                {
                    for (grant, description) in g.grants.iter().zip(&g.computers) {
                        known
                            .entry(description.fingerprint()?)
                            .or_default()
                            .insert(*grant);
                    }
                    for (id, e) in self.history.events() {
                        if !next.accepted.contains(id) {
                            continue;
                        }
                        if e.group == g.incarnation() {
                            if let Some(add) = &e.addition {
                                known
                                    .entry(add.computers[1].fingerprint()?)
                                    .or_default()
                                    .insert(add.grants[1]);
                            }
                        }
                    }
                }
                for (manager, grants) in known {
                    self.intervals.entry(manager).or_insert_with(|| {
                        vec![MembershipInterval {
                            activation: revision,
                            retirement: Some(revision),
                            grants,
                        }]
                    });
                }
                let nodes = |rosters: &BTreeMap<Digest32, Control>| -> Result<BTreeSet<Digest32>> {
                    let mut ids = BTreeSet::new();
                    for roster in rosters.values() {
                        let e = roster.event()?;
                        for b in e.bindings {
                            ids.insert(b.verify(&e.author, &e.group)?);
                        }
                    }
                    Ok(ids)
                };
                for node in nodes(&self.rosters)?.difference(&nodes(&next.rosters)?) {
                    self.retired_nodes.insert(*node, revision);
                }
            }
            self.members = next.members;
            self.rosters = next.rosters;
            self.quarantined = next.quarantined;
            self.reaches = next.reaches;
            self.phone_removals = next.phone_removals;
            self.latch_phone_removals();
            self.revision = revision;
            if policy_changed {
                self.policy_revision = revision;
            }
            self.receipts.clear();
        }
        Ok(())
    }

    fn body(&self) -> Vec<u8> {
        let mut e = Encoder::for_secrets();
        e.array(37)
            .bytes(&self.description.encode())
            .uint(self.revision)
            .array(self.invitations.len());
        for i in &self.invitations {
            e.bytes(&i.encode());
        }
        e.bytes(
            &self
                .genesis
                .as_ref()
                .map(Enrollment::encode)
                .unwrap_or_default(),
        )
        .array(self.rosters.len());
        for (id, r) in &self.rosters {
            e.array(2).bytes(id).bytes(&r.signed.encode());
        }
        e.bytes(
            &self
                .pending
                .as_ref()
                .map(Enrollment::encode)
                .unwrap_or_default(),
        )
        .array(self.applied.len());
        for (id, r) in &self.applied {
            e.array(4)
                .bytes(id)
                .uint(r.revision)
                .bytes(&r.interval)
                .array(r.grants.len());
            for (peer, created) in &r.grants {
                e.array(2).bytes(peer).uint(*created);
            }
        }
        e.uint(PROTOCOL)
            .text(
                self.pair_link
                    .as_deref()
                    .map(String::as_str)
                    .unwrap_or_default(),
            )
            .uint(self.pending_expires)
            .array(self.receipts.len());
        for (id, r) in &self.receipts {
            e.array(2).bytes(id).bytes(&r.encode());
        }
        e.array(self.history.len());
        for (id, r) in &self.history {
            e.array(2).bytes(id).bytes(&r.signed.encode());
        }
        e.array(self.quarantined.len());
        for id in &self.quarantined {
            e.bytes(id);
        }
        e.array(self.cancelled.len());
        for (id, g) in &self.cancelled {
            e.array(2).bytes(id).bytes(&g.encode());
        }
        e.array(self.cancelled_links.len());
        for link in &self.cancelled_links {
            e.text(link);
        }
        e.bytes(
            &self
                .group_genesis
                .as_ref()
                .map(Enrollment::encode)
                .unwrap_or_default(),
        )
        .array(self.links.len());
        for link in &self.links {
            e.text(link);
        }
        e.array(self.intervals.len());
        for (manager, intervals) in &self.intervals {
            e.array(2).bytes(manager).array(intervals.len());
            for interval in intervals {
                e.array(3)
                    .uint(interval.activation)
                    .uint(interval.retirement.unwrap_or(0))
                    .array(interval.grants.len());
                for grant in &interval.grants {
                    e.bytes(grant);
                }
            }
        }
        e.array(self.retired_nodes.len());
        for (node, revision) in &self.retired_nodes {
            e.array(2).bytes(node).uint(*revision);
        }
        e.array(self.individual.len());
        for (node, peers) in &self.individual {
            e.array(2).bytes(node).array(peers.len());
            for (peer, revision) in peers {
                e.array(2).bytes(peer).uint(*revision);
            }
        }
        e.array(self.aliases.len());
        for (node, peers) in &self.aliases {
            e.array(2).bytes(node).array(peers.len());
            for (peer, name) in peers {
                e.array(2).bytes(peer).text(name);
            }
        }
        e.bytes(
            self.selected
                .as_ref()
                .map(|v| v.as_slice())
                .unwrap_or_default(),
        )
        .text(&self.selected_name);
        e.array(self.binding_approvals.len());
        for (node, approval) in &self.binding_approvals {
            e.array(2).bytes(node).bytes(&approval.encode());
        }
        e.array(self.retired_groups.len());
        for (group, genesis) in &self.retired_groups {
            e.array(2).bytes(group).bytes(&genesis.encode());
        }
        e.array(self.derived.len());
        for (node, d) in &self.derived {
            e.array(3).bytes(node).uint(d.revision).uint(d.at_ms);
        }
        e.array(self.missed_exchanges.len());
        for (peer, (revision, repaired)) in &self.missed_exchanges {
            e.array(3)
                .bytes(peer)
                .uint(*revision)
                .uint(u64::from(*repaired));
        }
        e.array(self.pending_exchanges.len());
        for (peer, revision) in &self.pending_exchanges {
            e.array(2).bytes(peer).uint(*revision);
        }
        e.uint(self.policy_revision).array(self.prepared.len());
        for (id, prepared) in &self.prepared {
            e.array(4)
                .bytes(id)
                .uint(prepared.revision)
                .bytes(&prepared.interval)
                .array(prepared.grants.len());
            for (peer, created) in &prepared.grants {
                e.array(2).bytes(peer).uint(*created);
            }
        }
        e.array(self.received_misses.len());
        for (peer, revision) in &self.received_misses {
            e.array(2).bytes(peer).uint(*revision);
        }
        e.array(self.application_misses.len());
        for (node, revision) in &self.application_misses {
            e.array(2).bytes(node).uint(*revision);
        }
        e.array(self.removal_done.len());
        for ((event, row), authority) in &self.removal_done {
            e.array(3).bytes(event).bytes(row).bytes(
                authority
                    .as_ref()
                    .map_or(&[][..], |creator| creator.as_slice()),
            );
        }
        e.array(self.removal_local.len());
        for ((event, node), rooms) in &self.removal_local {
            e.array(3).bytes(event).bytes(node);
            removal::put_rooms(&mut e, rooms);
        }
        e.array(self.suppression.len());
        for (event, suppression) in &self.suppression {
            e.array(2).bytes(event);
            suppression.put(&mut e);
        }
        e.array(self.removal_choice.len());
        for (event, choice) in &self.removal_choice {
            e.array(2).bytes(event);
            choice.put(&mut e);
        }
        self.phones.put(&mut e);
        e.finish()
    }
    fn read(vault: Vec<u8>, body: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(body);
        // 32 elements; older current-version states have no distinct operator-policy revision,
        // durable pre-keyring application record, inbound/outbound miss distinction, or local
        // node-application miss history.
        let fields = count(&mut d)?;
        if !(25..=37).contains(&fields) {
            return Err(bad());
        }
        let description = Description::decode(d.bytes()?)?;
        let revision = d.uint()?;
        let n = count(&mut d)?;
        let mut invitations = Vec::with_capacity(n);
        for _ in 0..n {
            invitations.push(Invitation::decode(d.bytes()?)?);
        }
        let b = d.bytes()?;
        let genesis = if b.is_empty() {
            None
        } else {
            let g = Enrollment::decode(b)?;
            g.verify(true)?;
            if g.group.is_some() {
                return Err(bad());
            }
            Some(g)
        };
        let n = count(&mut d)?;
        let mut rosters = BTreeMap::new();
        for _ in 0..n {
            arity(&mut d, 2)?;
            let id = digest(&mut d)?;
            if rosters
                .insert(
                    id,
                    Control {
                        signed: Signed::decode(d.bytes()?)?,
                    },
                )
                .is_some()
            {
                return Err(bad());
            }
        }
        let b = d.bytes()?;
        let pending = if b.is_empty() {
            None
        } else {
            Some(Enrollment::decode(b)?)
        };
        let n = count(&mut d)?;
        let mut applied = BTreeMap::new();
        for _ in 0..n {
            arity(&mut d, 4)?;
            let id = digest(&mut d)?;
            let revision = d.uint()?;
            let interval = digest(&mut d)?;
            let n = count(&mut d)?;
            let mut grants = BTreeMap::new();
            for _ in 0..n {
                arity(&mut d, 2)?;
                let peer = digest(&mut d)?;
                let created = d.uint()?;
                if created == 0 || created > revision || grants.insert(peer, created).is_some() {
                    return Err(bad());
                }
            }
            if applied
                .insert(
                    id,
                    AppliedPolicy {
                        revision,
                        interval,
                        grants,
                    },
                )
                .is_some()
            {
                return Err(bad());
            }
        }
        if d.uint()? != PROTOCOL {
            return Err(bad());
        }
        let link = d.text()?.to_owned();
        let pair_link = (!link.is_empty()).then(|| Zeroizing::new(link));
        let pending_expires = d.uint()?;
        let n = count(&mut d)?;
        let mut receipts = BTreeMap::new();
        for _ in 0..n {
            arity(&mut d, 2)?;
            let id = digest(&mut d)?;
            if receipts.insert(id, Signed::decode(d.bytes()?)?).is_some() {
                return Err(bad());
            }
        }
        let n = count(&mut d)?;
        let mut history = BTreeMap::new();
        for _ in 0..n {
            arity(&mut d, 2)?;
            let id = digest(&mut d)?;
            let r = Control {
                signed: Signed::decode(d.bytes()?)?,
            };
            if r.id() != id || history.insert(id, r).is_some() {
                return Err(bad());
            }
        }
        let n = count(&mut d)?;
        let mut quarantined = std::collections::BTreeSet::new();
        for _ in 0..n {
            if !quarantined.insert(digest(&mut d)?) {
                return Err(bad());
            }
        }
        let n = count(&mut d)?;
        let mut cancelled = BTreeMap::new();
        for _ in 0..n {
            arity(&mut d, 2)?;
            let id = digest(&mut d)?;
            let g = Enrollment::decode(d.bytes()?)?;
            if id != g.operation() || cancelled.insert(id, g).is_some() {
                return Err(bad());
            }
        }
        let n = count(&mut d)?;
        let mut cancelled_links = Vec::with_capacity(n);
        for _ in 0..n {
            cancelled_links.push(Zeroizing::new(d.text()?.to_owned()));
        }
        let bytes = d.bytes()?;
        let group_genesis = if bytes.is_empty() {
            None
        } else {
            let g = Enrollment::decode(bytes)?;
            g.verify(true)?;
            if g.group.is_some() {
                return Err(bad());
            }
            Some(g)
        };
        let mut links = Vec::new();
        for _ in 0..count(&mut d)? {
            links.push(Zeroizing::new(d.text()?.to_owned()));
        }
        let mut intervals = BTreeMap::new();
        for _ in 0..count(&mut d)? {
            arity(&mut d, 2)?;
            let manager = digest(&mut d)?;
            let mut values = Vec::new();
            for _ in 0..count(&mut d)? {
                arity(&mut d, 3)?;
                let activation = d.uint()?;
                let retirement = d.uint()?;
                let mut grants = BTreeSet::new();
                for _ in 0..count(&mut d)? {
                    if !grants.insert(digest(&mut d)?) {
                        return Err(bad());
                    }
                }
                if activation == 0
                    || activation > revision
                    || retirement > revision
                    || (retirement != 0 && retirement < activation)
                    || grants.is_empty()
                    || values.last().is_some_and(|v: &MembershipInterval| {
                        v.retirement.is_none_or(|r| r >= activation)
                    })
                {
                    return Err(bad());
                }
                values.push(MembershipInterval {
                    activation,
                    retirement: (retirement != 0).then_some(retirement),
                    grants,
                });
            }
            if intervals.insert(manager, values).is_some() {
                return Err(bad());
            }
        }
        let mut retired_nodes = BTreeMap::new();
        for _ in 0..count(&mut d)? {
            arity(&mut d, 2)?;
            let node = digest(&mut d)?;
            let at = d.uint()?;
            if at == 0 || at > revision || retired_nodes.insert(node, at).is_some() {
                return Err(bad());
            }
        }
        let mut individual = BTreeMap::new();
        for _ in 0..count(&mut d)? {
            arity(&mut d, 2)?;
            let node = digest(&mut d)?;
            let mut peers = BTreeMap::new();
            for _ in 0..count(&mut d)? {
                arity(&mut d, 2)?;
                let peer = digest(&mut d)?;
                let at = d.uint()?;
                if at == 0 || at > revision || peers.insert(peer, at).is_some() {
                    return Err(bad());
                }
            }
            if individual.insert(node, peers).is_some() {
                return Err(bad());
            }
        }
        let mut aliases = BTreeMap::new();
        for _ in 0..count(&mut d)? {
            arity(&mut d, 2)?;
            let node = digest(&mut d)?;
            let mut peers = BTreeMap::new();
            for _ in 0..count(&mut d)? {
                arity(&mut d, 2)?;
                let peer = digest(&mut d)?;
                let name = d.text()?.to_owned();
                if !super::presentation::safe_name(&name) || peers.insert(peer, name).is_some() {
                    return Err(bad());
                }
            }
            if aliases.insert(node, peers).is_some() {
                return Err(bad());
            }
        }
        let bytes = d.bytes()?;
        let selected = if bytes.is_empty() {
            None
        } else {
            Some(bytes.try_into().map_err(|_| bad())?)
        };
        let selected_name = d.text()?.to_owned();
        if selected.is_some() && !super::presentation::safe_name(&selected_name) {
            return Err(bad());
        }
        let mut binding_approvals = BTreeMap::new();
        for _ in 0..count(&mut d)? {
            arity(&mut d, 2)?;
            let node = digest(&mut d)?;
            let approval = BindingApproval::decode(d.bytes()?)?;
            if binding_approvals.insert(node, approval).is_some() {
                return Err(bad());
            }
        }
        let mut retired_groups = BTreeMap::new();
        for _ in 0..count(&mut d)? {
            arity(&mut d, 2)?;
            let group = digest(&mut d)?;
            let genesis = Enrollment::decode(d.bytes()?)?;
            genesis.verify(true)?;
            if genesis.group.is_some()
                || group != genesis.incarnation()
                || retired_groups.insert(group, genesis).is_some()
            {
                return Err(bad());
            }
        }
        let mut derived = BTreeMap::new();
        if fields >= 26 {
            for _ in 0..count(&mut d)? {
                arity(&mut d, 3)?;
                let node = digest(&mut d)?;
                let at = d.uint()?;
                let at_ms = d.uint()?;
                if at > revision
                    || derived
                        .insert(
                            node,
                            DerivedBinding {
                                revision: at,
                                at_ms,
                            },
                        )
                        .is_some()
                {
                    return Err(bad());
                }
            }
        }
        let mut missed_exchanges = BTreeMap::new();
        if fields >= 27 {
            for _ in 0..count(&mut d)? {
                arity(&mut d, 3)?;
                let peer = digest(&mut d)?;
                let at = d.uint()?;
                let repaired = match d.uint()? {
                    0 => false,
                    1 => true,
                    _ => return Err(bad()),
                };
                if at > revision || missed_exchanges.insert(peer, (at, repaired)).is_some() {
                    return Err(bad());
                }
            }
        }
        let mut pending_exchanges = BTreeMap::new();
        if fields >= 28 {
            for _ in 0..count(&mut d)? {
                arity(&mut d, 2)?;
                let peer = digest(&mut d)?;
                let at = d.uint()?;
                if at > revision || pending_exchanges.insert(peer, at).is_some() {
                    return Err(bad());
                }
            }
        }
        let policy_revision = if fields >= 29 { d.uint()? } else { revision };
        if policy_revision > revision {
            return Err(bad());
        }
        let mut prepared = BTreeMap::new();
        if fields >= 30 {
            for _ in 0..count(&mut d)? {
                arity(&mut d, 4)?;
                let id = digest(&mut d)?;
                let prepared_revision = d.uint()?;
                let interval = digest(&mut d)?;
                let mut grants = BTreeMap::new();
                for _ in 0..count(&mut d)? {
                    arity(&mut d, 2)?;
                    let peer = digest(&mut d)?;
                    let created = d.uint()?;
                    if created == 0
                        || created > prepared_revision
                        || grants.insert(peer, created).is_some()
                    {
                        return Err(bad());
                    }
                }
                if prepared_revision == 0
                    || prepared_revision > revision
                    || prepared
                        .insert(
                            id,
                            AppliedPolicy {
                                revision: prepared_revision,
                                interval,
                                grants,
                            },
                        )
                        .is_some()
                {
                    return Err(bad());
                }
            }
        }
        let mut received_misses = BTreeMap::new();
        if fields >= 31 {
            for _ in 0..count(&mut d)? {
                arity(&mut d, 2)?;
                let peer = digest(&mut d)?;
                let at = d.uint()?;
                if at > revision || received_misses.insert(peer, at).is_some() {
                    return Err(bad());
                }
            }
        }
        let mut application_misses = BTreeMap::new();
        if fields >= 32 {
            for _ in 0..count(&mut d)? {
                arity(&mut d, 2)?;
                let node = digest(&mut d)?;
                let at = d.uint()?;
                if at > revision || application_misses.insert(node, at).is_some() {
                    return Err(bad());
                }
            }
        }
        let mut removal_done = BTreeMap::new();
        if fields >= 33 {
            for _ in 0..count(&mut d)? {
                arity(&mut d, 3)?;
                let key = (digest(&mut d)?, digest(&mut d)?);
                let authority = match d.bytes()? {
                    [] => None,
                    bytes => Some(bytes.try_into().map_err(|_| bad())?),
                };
                if removal_done.insert(key, authority).is_some() {
                    return Err(bad());
                }
            }
        }
        let mut removal_local = BTreeMap::new();
        if fields >= 34 {
            for _ in 0..count(&mut d)? {
                arity(&mut d, 3)?;
                let key = (digest(&mut d)?, digest(&mut d)?);
                if removal_local
                    .insert(key, removal::read_rooms(&mut d)?)
                    .is_some()
                {
                    return Err(bad());
                }
            }
        }
        let mut suppression = BTreeMap::new();
        if fields >= 35 {
            for _ in 0..count(&mut d)? {
                arity(&mut d, 2)?;
                if suppression
                    .insert(digest(&mut d)?, removal::Suppression::read(&mut d)?)
                    .is_some()
                {
                    return Err(bad());
                }
            }
        }
        let mut removal_choice = BTreeMap::new();
        if fields >= 36 {
            for _ in 0..count(&mut d)? {
                arity(&mut d, 2)?;
                if removal_choice
                    .insert(digest(&mut d)?, removal::RemovalChoice::read(&mut d)?)
                    .is_some()
                {
                    return Err(bad());
                }
            }
        }
        let phones = if fields >= 37 {
            phone::Phones::read(&mut d)?
        } else {
            phone::Phones::default()
        };
        d.finish()?;
        let mut s = Self {
            removal_choice,
            removal_pending: false,
            phones,
            suppression,
            removal_done,
            removal_local,
            application_misses,
            received_misses,
            prepared,
            pending_exchanges,
            missed_exchanges,
            derived,
            retired_groups,
            binding_approvals,
            intervals,
            retired_nodes,
            individual,
            aliases,
            selected,
            selected_name,
            links,
            group_genesis,
            members: BTreeMap::new(),
            reaches: BTreeMap::new(),
            phone_removals: BTreeSet::new(),
            cancelled_links,
            cancelled,
            history: History::from(history),
            quarantined,
            pair_link,
            pending_expires,
            receipts,
            vault,
            description,
            policy_revision,
            revision,
            invitations,
            genesis,
            rosters,
            pending,
            applied,
        };
        // Recompute authority from retained signed bytes, checking the saved effective roster.
        for r in s.history.values() {
            let e = r.event()?;
            let group = s
                .group()
                .filter(|g| *g == e.group)
                .or_else(|| s.retired_groups.contains_key(&e.group).then_some(e.group))
                .or_else(|| {
                    s.cancelled
                        .values()
                        .find(|g| g.incarnation() == e.group)
                        .map(Enrollment::incarnation)
                })
                .ok_or_else(bad)?;
            r.verify(&group)?;
        }
        if s.genesis.is_some() || s.group_genesis.is_some() || s.pending.is_some() {
            let derived = s.derive()?;
            if derived.rosters != s.rosters || derived.quarantined != s.quarantined {
                return Err(bad());
            }
            s.members = derived.members;
            s.reaches = derived.reaches;
            s.phone_removals = derived.phone_removals;
        } else if !s.rosters.is_empty() {
            return Err(bad());
        }
        s.accepted_history()?;
        s.refresh_removal_pending()?;
        Ok(s)
    }
}

fn verify_binding_context(
    binding: &Binding,
    event: &ControlEvent,
    prefix: &BTreeSet<Digest32>,
    events: &BTreeMap<Digest32, ControlEvent>,
    ancestry: &BTreeMap<Digest32, BTreeSet<Digest32>>,
    grants: &EventGrants,
) -> Result<()> {
    let Some(approval) = binding.approval()? else {
        return Ok(());
    };
    let prior = prefix
        .iter()
        .flat_map(|id| events[id].bindings.iter().map(move |b| (&events[id], b)))
        .find(|(_, b)| b.id() == approval.previous)
        .ok_or(Error::SignatureInvalid)?;
    let node = binding.verify(&event.author, &event.group)?;
    if prior.1.verify(&prior.0.author, &event.group)? != node || prior.0.author == event.author {
        return Err(Error::SignatureInvalid);
    }
    let mut context = BTreeSet::new();
    for head in &approval.heads {
        if *head == event.group {
            continue;
        }
        if !prefix.contains(head) {
            return Err(Error::SignatureInvalid);
        }
        context.insert(*head);
        context.extend(ancestry[head].iter().copied());
    }
    match approval.kind {
        1 => {
            let release = events
                .get(&approval.proof)
                .filter(|_| context.contains(&approval.proof))
                .and_then(|e| e.release.as_ref())
                .ok_or(Error::SignatureInvalid)?;
            if release.previous != approval.previous
                || release.node != node
                || release.destination != event.author
            {
                return Err(Error::SignatureInvalid);
            }
        }
        2 => {
            let available = grants
                .iter()
                .filter(|(_, g)| g.event == event.group || context.contains(&g.event))
                .cloned()
                .collect();
            let (active, faults) = exclude_retired(events, ancestry, &context, available)?;
            if active
                .iter()
                .any(|(_, g)| g.computer.fingerprint().ok() == Some(prior.0.author))
                && !faults.contains(&prior.0.author)
            {
                return Err(Error::SignatureInvalid);
            }
            if approval.proof != [0; 32] {
                return Err(bad());
            }
        }
        _ => return Err(bad()),
    }
    Ok(())
}

#[derive(Clone, Default)]
struct Authority {
    members: BTreeMap<Digest32, Grant>,
    rosters: BTreeMap<Digest32, Control>,
    reaches: BTreeMap<Digest32, Reach>,
    quarantined: std::collections::BTreeSet<Digest32>,
    phone_removals: BTreeSet<(Digest32, Digest32)>,
    complete: bool,
    accepted: BTreeSet<Digest32>,
    binding_owners: BTreeMap<Digest32, Digest32>,
    valid_releases: BTreeSet<Digest32>,
    /// Each binding no later binding replaces, with its manager.
    terminal: Vec<(Digest32, Binding)>,
}
type EventGrants = Vec<(Digest32, Grant)>;

/// The group's signed records, and what is read from them, kept beside them (ADR-056 D-7).
/// Status, exchanges and policy reads ask the same unchanged history many times a second
/// (#1203), so each record is decoded, the heads folded and each authority derived once per
/// change to the records, not on every call. Clones share what is kept, and a change that adds
/// or removes a record starts it afresh. Adding a record already held changes nothing: its id
/// hashes the whole signed record.
#[derive(Clone, Default)]
pub(crate) struct History {
    records: Arc<BTreeMap<Digest32, Control>>,
    kept: Arc<Kept>,
}

#[derive(Default)]
struct Kept {
    read: std::sync::OnceLock<Read>,
    /// Per record, the node each of its bindings binds, verified when first asked.
    bound: std::sync::OnceLock<BTreeMap<Digest32, Vec<Digest32>>>,
    /// Recent derivations, by the selected enrollment and the locally closed intents they
    /// were derived with; the records are this history's own.
    derived: Mutex<Vec<(Digest32, Authority)>>,
}

struct Read {
    /// Every record, decoded. Each record is verified before it enters a history, so each
    /// decodes; one that did not would be absent here and read as malformed.
    events: BTreeMap<Digest32, ControlEvent>,
    /// Per group, its records which no other record of the group names as a head.
    heads: BTreeMap<Digest32, Vec<Digest32>>,
}
const DERIVED_CAPACITY: usize = 16;

impl std::ops::Deref for History {
    type Target = BTreeMap<Digest32, Control>;
    fn deref(&self) -> &Self::Target {
        &self.records
    }
}
impl<'a> IntoIterator for &'a History {
    type Item = (&'a Digest32, &'a Control);
    type IntoIter = std::collections::btree_map::Iter<'a, Digest32, Control>;
    fn into_iter(self) -> Self::IntoIter {
        self.records.iter()
    }
}
impl IntoIterator for History {
    type Item = (Digest32, Control);
    type IntoIter = std::collections::btree_map::IntoIter<Digest32, Control>;
    fn into_iter(self) -> Self::IntoIter {
        Arc::unwrap_or_clone(self.records).into_iter()
    }
}
impl From<BTreeMap<Digest32, Control>> for History {
    fn from(records: BTreeMap<Digest32, Control>) -> Self {
        Self {
            records: Arc::new(records),
            kept: Arc::default(),
        }
    }
}
impl History {
    fn insert(&mut self, id: Digest32, record: Control) {
        if self.records.get(&id) == Some(&record) {
            return;
        }
        Arc::make_mut(&mut self.records).insert(id, record);
        self.kept = Arc::default();
    }
    /// Keep only the records of `group`.
    fn retain_group(&mut self, group: &Digest32) {
        let events = self.events();
        if events.len() == self.records.len() && events.values().all(|e| e.group == *group) {
            return;
        }
        let records: BTreeMap<_, _> = self
            .records
            .iter()
            .filter(|(id, _)| events.get(*id).is_some_and(|e| e.group == *group))
            .map(|(id, r)| (*id, r.clone()))
            .collect();
        *self = Self::from(records);
    }
    fn read(&self) -> &Read {
        self.kept.read.get_or_init(|| {
            let events: BTreeMap<_, _> = self
                .records
                .iter()
                .filter_map(|(id, r)| r.event().ok().map(|e| (*id, e)))
                .collect();
            let mut heads: BTreeMap<Digest32, BTreeSet<Digest32>> = BTreeMap::new();
            for (id, e) in &events {
                heads.entry(e.group).or_default().insert(*id);
            }
            for e in events.values() {
                if let Some(group) = heads.get_mut(&e.group) {
                    for h in &e.heads {
                        group.remove(h);
                    }
                }
            }
            Read {
                events,
                heads: heads
                    .into_iter()
                    .map(|(group, ids)| (group, ids.into_iter().collect()))
                    .collect(),
            }
        })
    }
    /// Every record, decoded.
    fn events(&self) -> &BTreeMap<Digest32, ControlEvent> {
        &self.read().events
    }
    fn event(&self, id: &Digest32) -> Result<&ControlEvent> {
        self.events().get(id).ok_or_else(bad)
    }
    /// The node each binding of record `id` binds, in the record's order. Every binding was
    /// verified when its record entered; one that does not verify leaves its record absent here
    /// and reads as malformed.
    fn bound(&self, id: &Digest32) -> Result<&[Digest32]> {
        self.kept
            .bound
            .get_or_init(|| {
                self.events()
                    .iter()
                    .filter_map(|(id, e)| {
                        e.bindings
                            .iter()
                            .map(|b| b.verify(&e.author, &e.group).ok())
                            .collect::<Option<Vec<_>>>()
                            .map(|nodes| (*id, nodes))
                    })
                    .collect()
            })
            .get(id)
            .map(Vec::as_slice)
            .ok_or_else(bad)
    }
    fn heads(&self, group: Option<Digest32>) -> Vec<Digest32> {
        group
            .and_then(|group| self.read().heads.get(&group))
            .cloned()
            .unwrap_or_default()
    }
    /// The authority derived from these records under `key`, derived by `derive` only when
    /// these records have not been derived under it.
    fn derived(
        &self,
        key: Digest32,
        derive: impl FnOnce() -> Result<Authority>,
    ) -> Result<Authority> {
        {
            let mut kept = lock(&self.kept.derived);
            if let Some(at) = kept.iter().position(|(k, _)| *k == key) {
                let entry = kept.remove(at);
                let derived = entry.1.clone();
                kept.push(entry);
                return Ok(derived);
            }
        }
        let derived = derive()?;
        let mut kept = lock(&self.kept.derived);
        if kept.len() >= DERIVED_CAPACITY {
            kept.remove(0);
        }
        kept.push((key, derived.clone()));
        Ok(derived)
    }
}

/// What a derivation depends on besides the records: the selected enrollment and the locally
/// closed intents.
fn derive_key(g: &Enrollment, cancelled: &BTreeMap<Digest32, Enrollment>) -> Digest32 {
    let mut e = Encoder::new();
    e.array(2).bytes(&g.encode()).array(cancelled.len());
    for intent in cancelled.values() {
        e.bytes(&intent.encode());
    }
    sha256(&e.finish())
}

/// Records already verified under a group. An exchange resends every record each time.
static VERIFIED: std::sync::Mutex<BTreeSet<(Digest32, Digest32)>> =
    std::sync::Mutex::new(BTreeSet::new());
const VERIFIED_CAPACITY: usize = 4096;

/// Verify a received record once per process: its id hashes the whole signed record.
fn verify_record(record: &Control, id: &Digest32, group: &Digest32) -> Result<()> {
    let verified = || {
        VERIFIED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    };
    if verified().contains(&(*id, *group)) {
        return Ok(());
    }
    record.verify(group)?;
    let mut set = verified();
    if set.len() >= VERIFIED_CAPACITY {
        set.clear();
    }
    set.insert((*id, *group));
    Ok(())
}

/// Fork exclusion follows sponsor edges, preserving additions on the shared safe prefix.
fn exclude_retired(
    events: &BTreeMap<Digest32, ControlEvent>,
    ancestry: &BTreeMap<Digest32, std::collections::BTreeSet<Digest32>>,
    selected: &std::collections::BTreeSet<Digest32>,
    mut grants: EventGrants,
) -> Result<(EventGrants, std::collections::BTreeSet<Digest32>)> {
    let mut forks = BTreeMap::new();
    let mut seqs = BTreeMap::new();
    for id in selected {
        let e = &events[id];
        if let Some(old) = seqs.insert((e.author, e.sequence), *id) {
            let p = &events[&old];
            if p.previous == e.previous {
                forks
                    .entry(e.author)
                    .and_modify(|v: &mut (u64, Digest32)| {
                        if e.sequence < v.0 {
                            *v = (e.sequence, e.previous);
                        }
                    })
                    .or_insert((e.sequence, e.previous));
            }
        }
    }
    let mut denied = std::collections::BTreeSet::new();
    for (author, (_, previous)) in &forks {
        let mut safe = ancestry.get(previous).cloned().unwrap_or_default();
        safe.insert(*previous);
        let mut invalid: std::collections::BTreeSet<_> = grants
            .iter()
            .filter_map(|(id, g)| (g.computer.fingerprint().ok() == Some(*author)).then_some(*id))
            .collect();
        loop {
            let before = invalid.len();
            for (id, g) in &grants {
                if g.sponsor.is_some_and(|s| invalid.contains(&s)) && !safe.contains(&g.event) {
                    invalid.insert(*id);
                }
            }
            if before == invalid.len() {
                break;
            }
        }
        denied.extend(invalid);
    }
    // Each authorized REMOVE is permanent negative evidence. Its causal cutoff preserves
    // independently enrolled descendants from before removal, never concurrent descendants.
    for removal_id in selected {
        let Some(removal) = &events[removal_id].removal else {
            continue;
        };
        let mut invalid: BTreeSet<_> = grants
            .iter()
            .filter_map(|(id, grant)| {
                (grant.computer.fingerprint().ok() == Some(removal.target)
                    && !ancestry
                        .get(&grant.event)
                        .is_some_and(|a| a.contains(removal_id)))
                .then_some(*id)
            })
            .collect();
        loop {
            let before = invalid.len();
            for (id, grant) in &grants {
                if grant.sponsor.is_some_and(|s| invalid.contains(&s))
                    && !ancestry[removal_id].contains(&grant.event)
                {
                    invalid.insert(*id);
                }
            }
            if before == invalid.len() {
                break;
            }
        }
        denied.extend(invalid);
    }
    grants.retain(|(id, _)| !denied.contains(id));
    Ok((grants, forks.into_keys().collect()))
}

/// A complete replacement for the covered part of one node's keyring.
/// `denied` includes retained bindings: a fault cannot reveal an older manual grant.
#[derive(Clone)]
pub struct PolicyPlan {
    /// Exact durable local policy journal revision.
    pub revision: u64,
    /// Effective fixed-policy grants.
    pub grants: Vec<(Digest32, String, crate::node::trust::Capability)>,
    /// Covered grants that must be purged before networking.
    pub denied: Vec<Digest32>,
    /// Phones whose approval here was removed: each grant an approval made is withdrawn in the
    /// same keyring write that applies this plan (ADR-057 IO-17).
    pub phones: Vec<Digest32>,
    /// This revision missed its causal convergence boundary. The plan is revocation-only and
    /// must never be recorded as an ordinary applied policy.
    pub(crate) expired: bool,
}

/// Whether a node-keyring write still belongs to the durable policy observed before that write.
/// The node store and Computer journal cannot share one atomic rename, so the actor must repeat
/// reconciliation when an authenticated policy change wins between them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ApplicationReceipt {
    Current,
    Reconcile,
}

/// Whose authority an in-flight Computer write changes, between staging its replacement and
/// publishing it: every node's, or only these nodes'.
#[derive(Clone)]
enum AuthorityChange {
    Every,
    Nodes(BTreeSet<Digest32>),
}

impl AuthorityChange {
    /// Whether this change is `node`'s. A change to other nodes' application leaves this node's
    /// current policy as it was.
    fn covers(&self, node: &Digest32) -> bool {
        match self {
            Self::Every => true,
            Self::Nodes(nodes) => nodes.contains(node),
        }
    }
}

/// One node's live room gate: the members that node may be reached by.
type Reachers = tokio::sync::watch::Sender<std::collections::BTreeSet<Digest32>>;

/// One persistent management identity and transaction domain, owned by its account daemon.
pub struct Computer {
    path: PathBuf,
    account: Account,
    storage_failed: std::sync::atomic::AtomicBool,
    /// Fail closed across the gap between staging a policy replacement and publishing its new
    /// in-memory snapshot, for exactly the authority that replacement changes. Status reads do
    /// not consult this and therefore never wedge on I/O.
    authority_in_flight: Mutex<Option<AuthorityChange>>,
    own_key_settled: tokio::sync::watch::Sender<()>,
    pub(crate) signer: Arc<dyn RootSigner + Send + Sync>,
    /// Serialize replacement-state transactions without making readers wait for their disk I/O.
    /// `state` is held only to take and publish a snapshot; `changes` keeps two writers from
    /// staging from the same snapshot while either one has released `state` to save it.
    changes: Arc<publication_gate::Gate>,
    /// Irreversible publications are concurrent readers; authority replacement is an exclusive
    /// writer. Neither side retains `state` during physical I/O.
    publications: Arc<publication_gate::Gate>,
    pub(crate) state: Mutex<State>,
    // Existing live room gates, weakly held with their node: a durable change closes the gates
    // of the nodes whose authority it changes (every gate for a change to every node's) before
    // exposing it. Those nodes' actors republish only after their keyring is reconciled.
    reachers: Mutex<Vec<(Digest32, std::sync::Weak<Reachers>)>>,
    /// The policy revision, sent whenever a change moves it: a local change or a merged
    /// exchange alike (ADR-038 FX-28). The daemon reconciles its nodes on this, and on no timer.
    changed: tokio::sync::broadcast::Sender<ComputerChange>,
    /// Every durable journal movement, including application receipts and transport facts which
    /// do not change operator authority. Management exchange follows this edge so it can remain
    /// event-driven without making node reconciliation re-run or polling an applying peer.
    journal_changed: tokio::sync::broadcast::Sender<()>,
    /// Each node's plan at the revision it was derived at: the app's polling and every trust
    /// command answer from it while the revision stands, instead of verifying the history again.
    plans: Mutex<BTreeMap<Digest32, (u64, PolicyPlan)>>,
}

/// Owns physical publication through its actual durable outcome, not through task cancellation.
/// This is deliberately separate from revocable network sends: a database commit cannot reset.
pub(crate) struct ComputerPublication {
    _lease: publication_gate::Reader,
}

/// One authority transition, acquired off actor (or without waiting on actor). Lock order is
/// `changes` -> exclusive `publications` -> short `state`; node-store writers are acquired last.
/// Keeping the writer-order guard here lets binding, preparation, keyring and receipt commits
/// borrow the same transition without recursively acquiring either physical fence.
pub(crate) struct ComputerPublicationTransition {
    changes: publication_gate::Writer,
    _lease: publication_gate::Writer,
}

/// Ordinary trust-command journal ownership. It serializes Computer snapshots without closing
/// physical publication admission; the actor retains it from command admission to completion.
pub(crate) struct ComputerJournalWriter {
    lease: publication_gate::Writer,
}

/// When a node's management binding was last derived, and at which policy revision (ADR-038
/// FX-28): what `vox computer status` shows, so a person can tell a stale binding from a
/// current one. Part of the signed state, so a restart derives nothing again at the same
/// revision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DerivedBinding {
    /// The policy revision the binding was derived at.
    pub revision: u64,
    /// When, Unix milliseconds.
    pub at_ms: u64,
}
impl Computer {
    #[cfg(feature = "test-knobs")]
    fn mark_held_join_writer_for_proof(&self, replacing: bool) -> bool {
        if !replacing {
            return false;
        }
        let Ok(spec) = std::env::var("VOX_TEST_HOLD_ROOM_JOIN_AFTER_BOARD") else {
            return false;
        };
        let Some(engaged) = spec.split('\t').nth(2) else {
            return false;
        };
        let engaged = std::path::Path::new(engaged);
        if !engaged.is_file() {
            return false;
        }
        let _ = std::fs::write(
            engaged.with_extension("writer"),
            b"policy replacement reached publication fence\n",
        );
        fx28_mutant("join-writer-fence")
    }

    pub(crate) fn writer_pending(&self) -> bool {
        self.changes.writer_pending()
    }

    /// Observe writer completion without reserving another writer or blocking the actor.
    pub(crate) async fn wait_writer(&self) {
        drop(self.changes.read().await);
    }

    pub(crate) fn publication_writer_pending(&self) -> bool {
        self.publications.writer_pending()
    }

    pub(crate) async fn wait_publication_writer(&self) {
        drop(self.publications.read().await);
    }

    /// Test-only (ledger 75): while `<VOX_TEST_HOLD_JOIN_REFRESH_FILE>.lease` exists, this
    /// Computer's publication lease is held as a policy transition holds it: taken when a join
    /// admission is requested, released once the file is gone. Each admission requested while the
    /// file exists and a writer holds the lease appends its joiner to `<file>.lease.met`.
    #[cfg(feature = "test-knobs")]
    pub(crate) fn hold_publications_for_join_proof(&self, joiner: &Digest32) {
        let Some(mut held) = std::env::var_os("VOX_TEST_HOLD_JOIN_REFRESH_FILE") else {
            return;
        };
        held.push(".lease");
        let held = std::path::PathBuf::from(held);
        if !held.is_file() {
            return;
        }
        if let Some(lease) = self.publications.try_write() {
            let until = held.clone();
            std::thread::spawn(move || {
                while until.exists() {
                    std::thread::sleep(Duration::from_millis(20));
                }
                drop(lease);
            });
        }
        if self.publications.writer_pending() {
            let mut met = held.into_os_string();
            met.push(".met");
            let line = format!("{}\n", crate::node::link::b32_encode(joiner));
            let _ = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(met)
                .and_then(|mut met| std::io::Write::write_all(&mut met, line.as_bytes()));
        }
    }

    /// A synchronous writer waits at most until the transaction's own deadline, else the
    /// return window (`publication_gate::Gate::blocking_write_until`).
    fn changes_writer(
        &self,
        deadline: Option<std::time::Instant>,
    ) -> Result<publication_gate::Writer> {
        self.changes
            .blocking_write_until(writer_deadline(deadline))
            .ok_or(Error::Profile(WRITER_WAITED))
    }

    fn publications_writer(
        &self,
        deadline: Option<std::time::Instant>,
    ) -> Result<publication_gate::Writer> {
        self.publications
            .blocking_write_until(writer_deadline(deadline))
            .ok_or(Error::Profile(WRITER_WAITED))
    }

    pub(crate) fn try_journal_writer(&self) -> Option<ComputerJournalWriter> {
        Some(ComputerJournalWriter {
            lease: self.changes.try_write()?,
        })
    }

    /// Deferred trust work acquires this before taking room authority transitions.
    pub(crate) async fn journal_writer(&self) -> ComputerJournalWriter {
        ComputerJournalWriter {
            lease: self.changes.write().await,
        }
    }

    /// Actor admission never waits on a physical publication or another Computer writer.
    pub(crate) fn try_publication_transition(&self) -> Option<ComputerPublicationTransition> {
        let changes = self.changes.try_write()?;
        let lease = self.publications.try_write()?;
        Some(ComputerPublicationTransition {
            changes,
            _lease: lease,
        })
    }

    /// Only deferred workers wait here; hold no actor, room, state or node-store writer.
    pub(crate) async fn publication_transition(&self) -> ComputerPublicationTransition {
        let changes = self.changes.write().await;
        let lease = self.publications.write().await;
        ComputerPublicationTransition {
            changes,
            _lease: lease,
        }
    }

    fn require_transition(&self, transition: &ComputerPublicationTransition) {
        assert!(transition.changes.belongs_to(&self.changes));
    }

    /// A retained post waits off actor, before taking any room or node-store writer. Revalidation
    /// follows lease acquisition: a queued revocation always wins over newly admitted old work.
    pub(crate) async fn acquire_publication(
        &self,
        applied: u64,
        expired: bool,
        node: Digest32,
    ) -> Option<ComputerPublication> {
        let lease = self.publications.read().await;
        self.policy_current(applied, expired, node)
            .then_some(ComputerPublication { _lease: lease })
    }

    /// A room-slot owner must not wait behind a writer that is draining an older room reader.
    pub(crate) fn try_acquire_publication(
        &self,
        applied: u64,
        expired: bool,
        node: Digest32,
    ) -> crate::error::Result<Option<ComputerPublication>> {
        let Some(lease) = self.publications.try_read() else {
            return Ok(None);
        };
        if !self.policy_current(applied, expired, node) {
            return Err(Error::ComputerPolicySuperseded);
        }
        Ok(Some(ComputerPublication { _lease: lease }))
    }

    /// Test apparatus for the `stale-removal-window` mutants: the read lease without the policy
    /// currency check, so a governance turn can run while this node's policy is unapplied.
    #[cfg(feature = "test-knobs")]
    pub(crate) fn try_acquire_publication_unchecked_for_proof(
        &self,
    ) -> Option<ComputerPublication> {
        Some(ComputerPublication {
            _lease: self.publications.try_read()?,
        })
    }

    /// Exact durable policy projection current at this instant. Callers carry both fields through
    /// delayed work; expiry can move without a new operator-policy revision.
    pub fn policy_target(&self) -> ComputerPolicyTarget {
        let state = lock(&self.state);
        ComputerPolicyTarget {
            revision: state.policy_revision,
            expired: Self::revision_expired(&state),
        }
    }

    /// Startup rejected by an in-progress authority write must await that writer, not repeatedly
    /// reapply the still-published old target. The existing writer guard covers staging through
    /// publication (or failure); take no view, slot or state lock while waiting for it.
    pub(crate) fn policy_target_after_writer(&self) -> Result<ComputerPolicyTarget> {
        blocking_transaction(|| {
            let _change = self.changes_writer(None)?;
            if self.own_key_authority_blocked() {
                return Err(Error::Profile(
                    "the computer policy writer did not finish publishing its durable result",
                ));
            }
            let state = lock(&self.state);
            if state.genesis.is_some() || !state.intervals.is_empty() {
                self.storage_ready()?;
            }
            Ok(ComputerPolicyTarget {
                revision: state.policy_revision,
                expired: Self::revision_expired(&state),
            })
        })
    }

    pub(crate) fn policy_target_is(&self, target: ComputerPolicyTarget) -> bool {
        let state = lock(&self.state);
        state.policy_revision == target.revision && Self::revision_expired(&state) == target.expired
    }

    /// Journal revision of the last effective operator-policy change. Transport-only journal
    /// movement cannot replace a missed policy contract.
    pub fn policy_revision(&self) -> u64 {
        lock(&self.state).policy_revision
    }

    /// Follow the policy revision: `changed()` resolves when a change moved it, whether the
    /// change was made here or arrived in an exchange (ADR-038 FX-28).
    pub fn changes(&self) -> tokio::sync::broadcast::Receiver<ComputerChange> {
        self.changed.subscribe()
    }

    pub(crate) fn journal_changes(&self) -> tokio::sync::broadcast::Receiver<()> {
        self.journal_changed.subscribe()
    }

    /// Whether `node`'s binding was derived at the current policy revision.
    pub fn binding_current(&self, node: &Digest32) -> bool {
        let s = lock(&self.state);
        !Self::revision_expired(&s)
            && s.derived
                .get(node)
                .is_some_and(|d| d.revision == s.policy_revision)
    }

    /// A failed policy write invalidates current grants even when the durable revision did not
    /// advance. Restart revalidates the retained state and its ability to be saved before attach.
    pub(crate) fn policy_current(&self, applied: u64, expired: bool, node: Digest32) -> bool {
        let s = lock(&self.state);
        !self.authority_blocked_for(&node)
            && ((s.genesis.is_none() && s.intervals.is_empty())
                || (self.storage_ready().is_ok()
                    && s.policy_revision == applied
                    && Self::revision_expired(&s) == expired)
                    && if Self::revision_expired(&s)
                        || s.genesis.is_none()
                        || s.grant(&self.signer.fingerprint()).is_none()
                    {
                        // Expiry revokes the missed revision's managed grants; it does not make the
                        // node unusable forever. A retired local computer follows the same rule. The
                        // actor may publish again only after its exact node keyring is durably settled
                        // with no retained managed grant.
                        Self::application_settled_in(&s, &node, applied)
                    } else {
                        Self::application_settled_in(&s, &node, applied)
                            && s.derived
                                .get(&node)
                                .is_some_and(|derived| derived.revision == s.policy_revision)
                    })
    }

    /// Try one synchronous irreversible publication without waiting for an authority transition.
    /// The read lease prevents revocation through `publish`; `state` is only sampled by the
    /// freshness check and is never retained through room-log, delivery-queue or filesystem I/O.
    /// Closures may read Computer state, but must not start a Computer authority transaction.
    pub(crate) fn publish_with_current_authority<T>(
        &self,
        applied: u64,
        expired: bool,
        node: Digest32,
        publish: impl FnOnce() -> T,
    ) -> Option<T> {
        let _lease = self.publications.try_read()?;
        self.policy_current(applied, expired, node).then(publish)
    }

    pub(crate) fn storage_ready(&self) -> Result<()> {
        if self
            .storage_failed
            .load(std::sync::atomic::Ordering::Acquire)
        {
            Err(Error::Profile(STORAGE_FAILED))
        } else {
            Ok(())
        }
    }

    fn block_own_key_authority(&self, change: AuthorityChange) {
        *lock(&self.authority_in_flight) = Some(change);
    }

    fn unblock_own_key_authority(&self) {
        *lock(&self.authority_in_flight) = None;
        self.own_key_settled.send_replace(());
    }

    /// Whether any Computer write is between staging its replacement and publishing it.
    pub(crate) fn own_key_authority_blocked(&self) -> bool {
        lock(&self.authority_in_flight).is_some()
    }

    /// Whether the in-flight Computer write, if any, changes `node`'s authority. A write that
    /// changes only other nodes' application leaves this node's current policy readable.
    fn authority_blocked_for(&self, node: &Digest32) -> bool {
        lock(&self.authority_in_flight)
            .as_ref()
            .is_some_and(|change| change.covers(node))
    }

    pub(crate) fn own_key_settled(&self) -> tokio::sync::watch::Receiver<()> {
        self.own_key_settled.subscribe()
    }

    /// Close every live room gate, as a change to every node's authority does.
    pub(crate) fn invalidate_reachers(&self) {
        self.invalidate_reachers_of(&AuthorityChange::Every);
    }

    /// Close the live room gates of the nodes `change` is, and only theirs: another node's gate
    /// keeps what its actor published under its own unchanged authority, as
    /// [`Self::authority_blocked_for`] reads it.
    fn invalidate_reachers_of(&self, change: &AuthorityChange) {
        lock(&self.reachers).retain(|(node, weak)| {
            if let Some(gate) = weak.upgrade() {
                if change.covers(node) {
                    crate::node::tunnel::publish_reachers(&gate, Default::default());
                }
                true
            } else {
                false
            }
        });
    }

    /// A storage fault closes new authorization immediately. Already-admitted physical commits
    /// keep their actual outcomes: unlike a network stream, they cannot be reset or made unsent.
    fn storage_failure(&self) {
        self.storage_failed
            .store(true, std::sync::atomic::Ordering::Release);
        self.block_own_key_authority(AuthorityChange::Every);
        self.own_key_settled.send_replace(());
        self.invalidate_reachers();
    }

    /// A computer with no attached nodes still has an authenticated empty roster.
    pub fn ensure_roster(&self) -> Result<()> {
        if self.binding_group().is_none() {
            return Ok(());
        }
        let local = self.signer.fingerprint();
        self.change(|s| {
            if !s.rosters.contains_key(&local) {
                if s.grant(&local).is_none() {
                    return Ok(());
                }
                let r = Control::create(s, &[], None, self.signer.as_ref())?;
                s.retain_roster(r)?;
            }
            Ok(())
        })
    }

    /// The signed group whose local operator has approved management bindings.
    pub fn binding_group(&self) -> Option<Digest32> {
        let s = lock(&self.state);
        let local = self.signer.fingerprint();
        if s.genesis.is_some() {
            // Once an incarnation is established, its retained pairing intent is history, not a
            // second source of binding authority. A removed computer has no binding group and
            // must proceed to revocation-only application; falling through to `pending` made it
            // rediscover the old approved genesis forever.
            return s.grant(&local).and_then(|_| s.group());
        }
        let g = s.pending.as_ref()?;
        if g.group.is_some() {
            return None;
        }
        let at = g
            .computers
            .iter()
            .position(|d| d.fingerprint().ok() == Some(local))?;
        g.approvals[at].as_ref()?;
        Some(g.incarnation())
    }

    /// Bind an already unlocked local node. The signer never crosses the daemon's actor boundary.
    /// This does not unlock or create a node, enroll a computer, or authorize an unapproved group.
    pub fn bind_node(&self, signer: &dyn RootSigner, name: &str) -> Result<()> {
        self.bind_node_guarded(
            signer,
            name,
            ComputerChangeBoundary::Deadline(
                std::time::Instant::now() + COMPUTER_CHANGE_SHOWN_WITHIN,
            ),
            None,
        )
        .map(|_| ())
    }

    /// Bind only while the accepted follower event still owns the exact policy projection.
    /// `false` means policy movement superseded this event; its own broadcast owns the successor.
    pub(crate) fn bind_node_for_change(
        &self,
        signer: &dyn RootSigner,
        name: &str,
        change: ComputerChange,
        transition: &ComputerPublicationTransition,
    ) -> Result<bool> {
        self.bind_node_guarded(
            signer,
            name,
            ComputerChangeBoundary::Current(change),
            Some(transition),
        )
    }

    fn bind_node_guarded(
        &self,
        signer: &dyn RootSigner,
        name: &str,
        boundary: ComputerChangeBoundary,
        transition: Option<&ComputerPublicationTransition>,
    ) -> Result<bool> {
        let local = self.signer.fingerprint();
        let key = signer.fingerprint();
        loop {
            let Some(group) = self.binding_group() else {
                return Ok(true);
            };
            let mut retired = Vec::new();
            let bind = |s: &mut State| {
                // `binding_group` and this transaction take the state lock separately. A remote
                // removal or replacement incarnation can land between them; never use the
                // captured group's grant to sign in the newer state. Retry a replacement group
                // within the original causal boundary, or finish without a binding when this
                // computer retired.
                if s.group() != Some(group) || s.grant(&local).is_none() {
                    return Ok(false);
                }
                // Derived once per revision (ADR-038 FX-28): the history is verified again only
                // when the policy moved, by a change here or by a merged exchange.
                if !Self::revision_expired(s)
                    && s.derived
                        .get(&key)
                        .is_some_and(|derived| derived.revision == s.policy_revision)
                {
                    return Ok(true);
                }
                if s.quarantined.contains(&local) {
                    return Ok(true);
                }
                let (_old_revision, old_personal, mut bindings) = match s.rosters.get(&local) {
                    Some(r) => r.read(&local, &group)?,
                    None => (0, None, Vec::new()),
                };
                let authority = s.derive()?;
                let approval = s.binding_approvals.get(&key).cloned();
                let mut retained = None;
                let mut was_local = false;
                let mut known = false;
                for id in &authority.accepted {
                    let e = s.history.event(id)?;
                    for (binding, node) in e.bindings.iter().zip(s.history.bound(id)?) {
                        if *node != key {
                            continue;
                        }
                        known = true;
                        was_local |= e.author == local;
                        if e.author == local
                            && authority.binding_owners.get(&key) == Some(&binding.id())
                        {
                            retained = Some(binding.clone());
                        }
                    }
                }
                if known && retained.is_none() && approval.is_none() {
                    if was_local {
                        return Ok(true);
                    } // Released: never silently reclaim an old vault.
                    return Err(Error::Profile("this node is bound to another computer; explicitly approve its signed transfer or recovery before unlocking it"));
                }
                if approval.is_some() {
                    bindings.retain(|b| b.verify(&local, &group).ok() != Some(key));
                }
                let mut changed = false;
                #[cfg(feature = "test-knobs")]
                let skip_replacement = fx28_mutant("same-name-node-replacement");
                #[cfg(not(feature = "test-knobs"))]
                let skip_replacement = false;
                if !skip_replacement {
                    let before = bindings.len();
                    bindings.retain(|binding| {
                        if binding.name != name {
                            return true;
                        }
                        let old = binding.verify(&local, &group).ok();
                        let keep = old == Some(key);
                        if !keep {
                            retired.push(old);
                        }
                        keep
                    });
                    changed |= bindings.len() != before;
                }
                if let Some(binding) = bindings
                    .iter_mut()
                    .find(|b| b.verify(&local, &group).ok() == Some(key))
                {
                    if binding.name != name {
                        binding.name = name.to_owned();
                        changed = true;
                    }
                }
                if !bindings
                    .iter()
                    .any(|b| b.verify(&local, &group).ok() == Some(key))
                {
                    // Reuse this node's own signed binding after local roster removal or rename.
                    // A copied fingerprint file or name cannot construct this proof.
                    let body = if let Some(approval) = &approval {
                        let mut body = Encoder::new();
                        body.array(6)
                            .uint(PROTOCOL)
                            .bytes(&signer.public_key().to_bytes())
                            .bytes(&self.signer.public_key().to_bytes())
                            .bytes(&group)
                            .bytes(&random_array::<32>()?)
                            .bytes(&approval.encode());
                        body.finish()
                    } else {
                        Binding::body(
                            &signer.public_key(),
                            &self.signer.public_key(),
                            &group,
                            &random_array()?,
                        )
                    };
                    if approval.is_some() {
                        retained = None;
                    }
                    let mut binding = if let Some(binding) = retained {
                        binding
                    } else {
                        Binding {
                            node: Signed::create(
                                b"vox/computer-binding/v1\0",
                                body.clone(),
                                signer,
                            )?,
                            computer: Signed::create(
                                b"vox/computer-binding/v1\0",
                                body,
                                self.signer.as_ref(),
                            )?,
                            name: name.to_owned(),
                        }
                    };
                    binding.name = name.to_owned();
                    bindings.push(binding);
                    changed = true;
                }
                if s.selected == Some(key) {
                    s.selected_name = name.to_owned();
                }
                let selection = s.selected.filter(|selected| {
                    bindings
                        .iter()
                        .any(|b| b.verify(&local, &group).ok() == Some(*selected))
                });
                changed |= selection != old_personal;
                if changed {
                    bindings.sort_by_key(|b| sha256(&b.node.public));
                    let r = Control::create(s, &bindings, selection, self.signer.as_ref())?;
                    s.retain_roster(r)?;
                    s.binding_approvals.remove(&key);
                }
                // The revision the binding now stands at: the one the roster event just made, or
                // the one it was found current at. Saved with the state, so a restart does not
                // derive it again.
                s.derived.insert(
                    key,
                    DerivedBinding {
                        revision: s.policy_revision,
                        at_ms: pairing::now(),
                    },
                );
                Ok(true)
            };
            let current =
                blocking_transaction(|| self.change_guarded_blocking(boundary, bind, transition))?;
            let Some(current) = current else {
                return Ok(false);
            };
            if current {
                for old in retired.into_iter().flatten() {
                    eprintln!(
                        "vox daemon: computer {} retired node {} ({name}): replaced by a new signer; path {}",
                        crate::node::link::b32_encode(&local),
                        crate::node::link::b32_encode(&old),
                        self.account.nodes_dir().join(name).display()
                    );
                }
                return Ok(true);
            }
        }
    }

    /// Exact policy for an attached node, from verified durable rosters. No roster grants room
    /// membership. The revision is the local operator-policy cause, not a distributed clock.
    pub fn plan(&self, node: Digest32) -> Result<Option<PolicyPlan>> {
        let s = lock(&self.state);
        if s.genesis.is_none() && s.intervals.is_empty() {
            return Ok(None);
        }
        self.storage_ready()?;
        if Self::revision_expired(&s) {
            // An expired operator policy is fail closed. Capability changes and grants from
            // earlier revisions are still computer-managed authority; so are grants prepared
            // durably before a node keyring commit whose applied receipt was interrupted by a
            // crash. Leaving either set effective would preserve the authority whose causal
            // application contract was missed.
            let mut denied = BTreeSet::new();
            if let Some(applied) = s.applied.get(&node) {
                denied.extend(applied.grants.keys().copied());
            }
            let prepared = s.prepared.get(&node);
            if let Some(prepared) = prepared {
                denied.extend(prepared.grants.keys().copied());
            }
            return Ok(Some(PolicyPlan {
                revision: s.policy_revision,
                grants: Vec::new(),
                denied: denied.into_iter().collect(),
                phones: Self::removed_phones_in(&s),
                expired: true,
            }));
        }
        // Derived once per operator-policy revision (ADR-038 FX-28). Reachability journal
        // records do not change trust and cannot make an expired policy current again.
        if let Some((revision, plan)) = lock(&self.plans).get(&node) {
            if *revision == s.policy_revision {
                return Ok(Some(plan.clone()));
            }
        }
        let plan = Self::derive_plan(&s, self.signer.fingerprint(), node)?;
        lock(&self.plans).insert(node, (s.policy_revision, plan.clone()));
        Ok(Some(plan))
    }

    pub(crate) fn current_revision_expired(&self) -> bool {
        let s = lock(&self.state);
        Self::revision_expired(&s)
    }

    fn revision_expired(s: &State) -> bool {
        s.received_misses
            .values()
            .any(|revision| *revision == s.policy_revision)
    }

    /// The plan for `node` from the verified rosters of `s`, derived.
    fn derive_plan(s: &State, local: Digest32, node: Digest32) -> Result<PolicyPlan> {
        let group = s.genesis.as_ref().map(Enrollment::incarnation);
        let mut covered = BTreeMap::new();
        let mut owner = None;
        let authority = s.derive()?;
        let accepted = s.accepted_history()?;
        for (record_id, e) in s.history.events() {
            if !accepted.contains(record_id) {
                continue;
            }
            for id in s.history.bound(record_id)? {
                let id = *id;
                covered
                    .entry(id)
                    .or_insert_with(BTreeSet::new)
                    .insert(e.author);
                if id == node && e.author == local {
                    owner = Some(e.author);
                }
            }
        }
        // A node this computer never bound, on a computer that holds no grant (removed from its
        // group, or retired and in no group), cannot be bound: it gets the revocation-only plan
        // the removed computer's own nodes get, with no grant. Only a computer that is still a
        // member must have bound the node before its plan exists.
        let owner = match owner {
            Some(owner) => owner,
            None if s.grant(&local).is_none() => local,
            None => {
                return Err(Error::Profile(
                    "this managed node has no authenticated binding yet",
                ))
            }
        };
        let mut nodes = BTreeMap::new();
        for (manager, r) in s.rosters.iter().filter(|_| group.is_some()) {
            if s.quarantined.contains(manager) {
                continue;
            }
            let (_, personal, bindings) = r.read(manager, &group.ok_or_else(bad)?)?;
            for b in bindings {
                let id = b.verify(manager, &group.ok_or_else(bad)?)?;
                if authority.binding_owners.get(&id) != Some(&b.id()) {
                    continue;
                }
                if nodes
                    .insert(id, (b.name, personal == Some(id), *manager))
                    .is_some()
                {
                    return Err(bad());
                }
            }
        }
        let own_active = s.grant(&owner).is_some()
            && nodes
                .get(&node)
                .is_some_and(|(_, _, manager)| *manager == owner);
        let own_personal = nodes.get(&node).is_some_and(|(_, personal, _)| *personal);
        let grants: Vec<_> = nodes
            .into_iter()
            .filter(|(id, _)| *id != node && own_active && !s.quarantined.contains(&owner))
            .map(|(id, (name, personal, _))| {
                (
                    id,
                    name,
                    if !own_personal && personal {
                        crate::node::trust::Capability::ReadDrive
                    } else {
                        crate::node::trust::Capability::Read
                    },
                )
            })
            .collect();
        covered.remove(&node);
        for (id, _, _) in &grants {
            covered.remove(id);
        }
        let boundary = |manager: &Digest32| {
            s.intervals
                .get(manager)
                .and_then(|v| v.last())
                .map(|i| i.retirement.unwrap_or(i.activation))
                .unwrap_or(s.revision)
        };
        let denied = covered
            .into_iter()
            .filter_map(|(peer, managers)| {
                let created = s
                    .individual
                    .get(&node)
                    .and_then(|v| v.get(&peer))
                    .copied()
                    .unwrap_or(0);
                let cutoff = managers
                    .iter()
                    .map(&boundary)
                    .chain([
                        boundary(&owner),
                        s.retired_nodes.get(&peer).copied().unwrap_or(0),
                        s.retired_nodes.get(&node).copied().unwrap_or(0),
                    ])
                    .max()
                    .unwrap_or(s.revision);
                (created <= cutoff
                    || s.quarantined.contains(&owner)
                    || managers.iter().any(|m| s.quarantined.contains(m)))
                .then_some(peer)
            })
            .collect();
        Ok(PolicyPlan {
            revision: s.policy_revision,
            grants,
            denied,
            phones: Self::removed_phones_in(s),
            expired: false,
        })
    }

    /// Is this exact local policy revision durably applied to this node's keyring?
    pub fn applied(&self, node: &Digest32, revision: u64) -> bool {
        let state = lock(&self.state);
        !Self::revision_expired(&state) && Self::application_settled_in(&state, node, revision)
    }

    /// Durably remember that this node missed the local observation boundary for the exact
    /// still-current policy. A later completion repairs current state but cannot rewrite history.
    /// `false` means policy movement superseded the observed flight before the miss was recorded.
    pub fn record_application_miss(&self, node: Digest32, change: ComputerChange) -> Result<bool> {
        self.record_application_miss_with_transition(node, change, None)
    }

    pub(crate) fn record_application_miss_with_transition(
        &self,
        node: Digest32,
        change: ComputerChange,
        transition: Option<&ComputerPublicationTransition>,
    ) -> Result<bool> {
        blocking_transaction(|| {
            let _change = if let Some(transition) = transition {
                self.require_transition(transition);
                None
            } else {
                Some(self.changes_writer(None)?)
            };
            self.storage_ready()?;
            let held = lock(&self.state).clone();
            if held.policy_revision != change.target.revision
                || Self::revision_expired(&held) != change.target.expired
            {
                return Ok(false);
            }
            let mut state = held.clone();
            let revision = change.revision();
            state
                .application_misses
                .entry(node)
                .and_modify(|held| *held = (*held).max(revision))
                .or_insert(revision);
            if held.body() != state.body() {
                if let Err(error) = self.save_before(&state, None) {
                    self.storage_failure();
                    return Err(error);
                }
                *lock(&self.state) = state;
            }
            Ok(true)
        })
    }

    /// Record application only after the actor saved the complete keyring under the ordinary
    /// node store protection. A crash before this write repeats reconciliation before networking.
    pub fn mark_applied(&self, node: Digest32, revision: u64, covered: &[Digest32]) -> Result<()> {
        self.mark_applied_until(
            node,
            revision,
            covered,
            std::time::Instant::now() + COMPUTER_CHANGE_SHOWN_WITHIN,
            None,
        )
        .map(|_| ())
    }

    /// Persist the exact revocation set before committing the node's keyring. This is not an
    /// applied receipt: the actor must still save the keyring and finish its live or expired
    /// receipt. If the process ends between those writes, the retained preparation prevents an
    /// old live receipt from certifying an interrupted application or revocation.
    pub(crate) fn prepare_application_for_change(
        &self,
        node: Digest32,
        revision: u64,
        expected_expired: bool,
        covered: &[Digest32],
        change: ComputerChange,
        transition: &ComputerPublicationTransition,
    ) -> Result<bool> {
        self.prepare_application_guarded(
            node,
            revision,
            expected_expired,
            covered,
            ComputerChangeBoundary::Current(change),
            transition,
        )
    }

    fn prepare_application_guarded(
        &self,
        node: Digest32,
        revision: u64,
        expected_expired: bool,
        covered: &[Digest32],
        boundary: ComputerChangeBoundary,
        transition: &ComputerPublicationTransition,
    ) -> Result<bool> {
        blocking_transaction(|| self.change_guarded_blocking(boundary, |state| {
            let current = state.policy_revision;
            let expired = Self::revision_expired(state);
            if current != revision || expired != expected_expired {
                // This plan lost a race with another authenticated policy revision before the
                // node keyring commit. Nothing from it became authority, so keep the caller's
                // original causal deadline and derive the now-current plan instead of making a
                // normal concurrent change fail node startup.
                eprintln!(
                    "vox node: computer keyring plan at policy revision {revision} became stale before preparation (current revision {current}, expired {expired}); deriving the current plan within the original causal boundary"
                );
                return Ok(false);
            }
            let interval = state
                .genesis
                .as_ref()
                .map(Enrollment::incarnation)
                .unwrap_or([0; 32]);
            state.prepared.insert(
                node,
                AppliedPolicy {
                    revision,
                    interval,
                    grants: covered.iter().map(|peer| (*peer, revision)).collect(),
                },
            );
            if expired {
                // Keep the rollback set above before retiring the live applied receipt. This
                // preparation precedes the node-store revocation, so a same-revision repair or
                // a crash on either side of that commit must reapply instead of claiming the
                // revoked keyring still represents the live policy.
                if state
                    .applied
                    .get(&node)
                    .is_none_or(|applied| applied.revision <= revision)
                {
                    state.applied.remove(&node);
                    state.receipts.remove(&self.signer.fingerprint());
                }
            }
            Ok(true)
        }, Some(transition)))
        .map(|prepared| prepared.unwrap_or(false))
    }

    /// Commit one node's complete policy projection only if the prepared plan still names the
    /// current revision and expiry state. The Computer writer guard prevents policy movement
    /// through the node-store commit, while the state lock is released before filesystem I/O so
    /// status remains readable. Callers must open their node transaction inside `commit`, never
    /// hold a node-store writer while acquiring this guard.
    pub(crate) fn commit_application_if_current<T>(
        &self,
        revision: u64,
        expired: bool,
        commit: impl FnOnce() -> Result<T>,
        transition: &ComputerPublicationTransition,
    ) -> Result<Option<T>> {
        blocking_transaction(|| {
            self.require_transition(transition);
            self.storage_ready()?;
            {
                let state = lock(&self.state);
                if state.policy_revision != revision || Self::revision_expired(&state) != expired {
                    return Ok(None);
                }
            }
            commit().map(Some)
        })
    }

    pub(crate) fn mark_applied_until(
        &self,
        node: Digest32,
        revision: u64,
        covered: &[Digest32],
        _deadline: std::time::Instant,
        transition: Option<&ComputerPublicationTransition>,
    ) -> Result<ApplicationReceipt> {
        let mut receipt = ApplicationReceipt::Current;
        // The node-keyring commit is already irreversible. Its receipt or rollback decision is
        // safety recovery, not fresh authorization, and must not be abandoned merely because the
        // initiating convergence deadline ended between the two durable stores.
        blocking_transaction(|| {
            self.change_durable_blocking(
                |s| {
                    if revision > s.policy_revision {
                        return Err(bad());
                    }
                    // The node keyring was prepared while this revision was live, but an authenticated
                    // missed-exchange marker may have expired it during the node-store rename. Preserve
                    // the durable prepared rollback set and make the actor revoke the just-written grant
                    // before it publishes the projection or starts networking. This check deliberately
                    // shares the policy-state transaction with the receipt below.
                    if revision == s.policy_revision && Self::revision_expired(s) {
                        receipt = ApplicationReceipt::Reconcile;
                        return Ok(());
                    }
                    // Another authenticated roster may have arrived during the node store write.
                    // Record the exact revision actually applied; the actor retries before authorizing.
                    if revision != s.policy_revision {
                        receipt = ApplicationReceipt::Reconcile;
                    }

                    let interval = s
                        .genesis
                        .as_ref()
                        .map(Enrollment::incarnation)
                        .unwrap_or([0; 32]);
                    let applied = s.applied.entry(node).or_insert_with(|| AppliedPolicy {
                        revision,
                        interval,
                        grants: BTreeMap::new(),
                    });
                    applied.interval = interval;
                    for peer in covered {
                        applied.grants.entry(*peer).or_insert(revision);
                    }
                    applied.revision = revision;
                    if s.prepared
                        .get(&node)
                        .is_some_and(|prepared| prepared.revision == revision)
                    {
                        s.prepared.remove(&node);
                    }
                    Ok(())
                },
                transition,
            )
        })?;
        Ok(receipt)
    }

    /// Record that all computer-managed grants for an expired revision were removed. The miss
    /// itself remains durable; an old applied receipt can therefore never resurrect them.
    pub(crate) fn mark_expired_until(
        &self,
        node: Digest32,
        revision: u64,
        _deadline: std::time::Instant,
        transition: &ComputerPublicationTransition,
    ) -> Result<ApplicationReceipt> {
        let mut receipt = ApplicationReceipt::Current;
        // As with the applied receipt, the keyring write already happened. Completing or
        // superseding its recovery journal cannot be cut off by the earlier apply deadline.
        blocking_transaction(|| {
            self.change_durable_blocking(
                |state| {
                    if revision > state.policy_revision {
                        return Err(bad());
                    }
                    // The revoked node keyring already committed. Its old live receipt is obsolete
                    // even if the expiry was repaired before this journal write; keeping it would
                    // certify the revoked keyring as live at the same revision, including on restart.
                    // A strictly newer application belongs to another completed projection and stands.
                    if state
                        .applied
                        .get(&node)
                        .is_none_or(|applied| applied.revision <= revision)
                    {
                        state.applied.remove(&node);
                        state.receipts.remove(&self.signer.fingerprint());
                    }
                    // A newer authenticated policy can arrive during the revocation keyring rename.
                    // The stale revocation is safe but is not current: retain its recovery records and
                    // immediately derive the newer policy instead of failing or claiming convergence.
                    if state.policy_revision != revision || !Self::revision_expired(state) {
                        receipt = ApplicationReceipt::Reconcile;
                        return Ok(());
                    }
                    // Only the exact current expiry can discharge its prepared rollback obligation.
                    state.prepared.remove(&node);
                    Ok(())
                },
                Some(transition),
            )
        })?;
        Ok(receipt)
    }

    /// Whether the durable Computer journal proves this exact node projection is complete.
    /// Expiry is complete only after its prepared rollback set is gone and its recorded
    /// computer-managed grants are empty; observing the expiry marker alone is not settlement.
    fn application_settled_in(state: &State, node: &Digest32, revision: u64) -> bool {
        // No computer group has policy to apply. Keep this decision under the same state lock as
        // the grouped checks below, so establishing a group cannot race Ready publication.
        if state.genesis.is_none() && state.intervals.is_empty() {
            return true;
        }
        if state.policy_revision != revision || state.prepared.contains_key(node) {
            return false;
        }
        if Self::revision_expired(state) {
            state
                .applied
                .get(node)
                .is_none_or(|applied| applied.grants.is_empty())
        } else {
            state
                .applied
                .get(node)
                .is_some_and(|applied| applied.revision == revision)
        }
    }

    fn startup_binding_current_in(
        &self,
        state: &State,
        node: &Digest32,
        revision: u64,
        expired: bool,
    ) -> bool {
        state.genesis.is_none()
            || expired
            || state.grant(&self.signer.fingerprint()).is_none()
            || state
                .derived
                .get(node)
                .is_some_and(|binding| binding.revision == revision)
    }

    /// A changed target retries the accepted startup. Missing ownership at that same target is
    /// a real refusal: an old vault must never silently reclaim a released/transferred binding.
    pub(crate) fn require_startup_binding(
        &self,
        node: Digest32,
        target: ComputerPolicyTarget,
    ) -> Result<()> {
        let state = lock(&self.state);
        if state.policy_revision != target.revision
            || Self::revision_expired(&state) != target.expired
        {
            return Err(Error::ComputerPolicySuperseded);
        }
        if !self.startup_binding_current_in(&state, &node, target.revision, target.expired) {
            return Err(Error::Profile(
                "this vault's Computer binding is no longer approved here; a released or transferred vault requires deliberate transfer or recovery before Ready",
            ));
        }
        Ok(())
    }

    /// Publish Ready under a concurrent physical lease after a short exact-state check. A
    /// transition cannot land between this check and Ready; no Computer state guard survives
    /// into the callback. Revoked/unmanaged projections still require completed application.
    pub(crate) fn with_application_settled<T>(
        &self,
        node: &Digest32,
        revision: u64,
        expired: bool,
        publish: impl FnOnce() -> T,
    ) -> Option<T> {
        let _lease = self.publications.try_read()?;
        let state = lock(&self.state);
        let unmanaged = state.genesis.is_none() && state.intervals.is_empty();
        let settled = !self.authority_blocked_for(node)
            && (unmanaged || self.storage_ready().is_ok())
            && Self::revision_expired(&state) == expired
            && Self::application_settled_in(&state, node, revision)
            && self.startup_binding_current_in(&state, node, revision, expired);
        drop(state);
        settled.then(publish)
    }

    /// Test apparatus predicate for identifying the exact successful applied receipt. It exposes
    /// no authority and is compiled out of shipped builds.
    #[cfg(feature = "test-knobs")]
    pub(crate) fn application_recorded_grant(
        &self,
        node: &Digest32,
        revision: u64,
        peer: &Digest32,
    ) -> bool {
        let state = lock(&self.state);
        state.policy_revision == revision
            && !state.prepared.contains_key(node)
            && state.applied.get(node).is_some_and(|applied| {
                applied.revision == revision && applied.grants.contains_key(peer)
            })
    }

    /// The policy replaces a covered individual entry, including stronger drive. Aliases remain
    /// local metadata. Callers use `None` only when this pair is outside computer mode.
    pub fn capability(
        &self,
        node: Digest32,
        peer: &Digest32,
    ) -> Result<Option<crate::node::trust::Capability>> {
        let Some(plan) = self.plan(node)? else {
            return Ok(None);
        };
        if plan.denied.contains(peer) && !self.individual_permitted(node, peer)? {
            return Err(Error::Profile("this computer authority is quarantined"));
        }
        Ok(plan
            .grants
            .into_iter()
            .find(|(id, _, _)| id == peer)
            .map(|(_, _, c)| c))
    }
    /// Save an explicit local selection, identified by an already-unlocked actor's identity.
    pub fn select_personal(&self, node: Option<Digest32>, name: &str) -> Result<()> {
        let local = self.signer.fingerprint();
        self.change(|s| {
            s.selected = node;
            s.selected_name = name.to_owned();
            if let (Some(group), Some(roster)) = (s.group(), s.rosters.get(&local)) {
                if s.grant(&local).is_some() {
                    let (_, old, bindings) = roster.read(&local, &group)?;
                    if node.is_some_and(|n| !bindings.iter().any(|b| b.verify(&local, &group).ok() == Some(n))) {
                        return Err(Error::Profile("make the selected node Ready so its management binding can be authenticated"));
                    }
                    if old != node {
                        let event = Control::create(s, &bindings, node, self.signer.as_ref())?;
                        s.retain_roster(event)?;
                    }
                }
            }
            Ok(())
        })
    }

    /// Whether this computer's node `name` has no folder: only `NotFound` for that exact path,
    /// inside a nodes directory that itself resolves. Any other answer (unreadable, an invalid
    /// name, a nodes directory that is gone or on an unmounted volume) is not absence; it is
    /// logged and kept, so no single fault withdraws every node at once.
    fn local_folder_absent(&self, name: &str) -> bool {
        static NODES_UNRESOLVED_SAID: std::sync::atomic::AtomicBool =
            std::sync::atomic::AtomicBool::new(false);
        let path = match crate::node::paths::NodeName::parse(name) {
            Ok(node) => self.account.node_dir(&node),
            Err(error) => {
                eprintln!(
                    "vox daemon: computer kept node {name}: its name is no folder name: {error}"
                );
                return false;
            }
        };
        match std::fs::symlink_metadata(&path) {
            Ok(_) => false,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let nodes = self.account.nodes_dir();
                match std::fs::metadata(&nodes) {
                    Ok(meta) if meta.is_dir() => {
                        NODES_UNRESOLVED_SAID.store(false, std::sync::atomic::Ordering::Relaxed);
                        true
                    }
                    other => {
                        if !NODES_UNRESOLVED_SAID.swap(true, std::sync::atomic::Ordering::Relaxed) {
                            let why = other
                                .err()
                                .map_or("not a directory".to_owned(), |e| e.to_string());
                            eprintln!(
                                "vox daemon: computer kept every node: the nodes directory does not resolve; path {}: {why}",
                                nodes.display()
                            );
                        }
                        false
                    }
                }
            }
            Err(error) => {
                eprintln!(
                    "vox daemon: computer kept node {name}: its folder could not be checked; path {}: {error}",
                    path.display()
                );
                false
            }
        }
    }

    /// The moments a deleted node folder is looked for beyond the daemon's own policy and
    /// attachment passes (which call [`Self::retire_absent_local_nodes`] directly): a computer
    /// exchange and a local status, node list or trust list request. Deleting a locked node's
    /// folder wakes no pass of its own.
    pub fn reconcile_local_folders(&self) -> Result<()> {
        #[cfg(feature = "test-knobs")]
        if fx28_mutant("deleted-node-folder-check") {
            return Ok(());
        }
        self.retire_absent_local_nodes()
    }

    /// Retire this computer's bindings whose node folder does not exist. Each binding's own path
    /// is tested again inside the roster transaction, so a node made and bound after an earlier
    /// look is never measured by it. Names never create a binding.
    pub fn retire_absent_local_nodes(&self) -> Result<()> {
        let local = self.signer.fingerprint();
        // The first look decides only whether to look again: it decodes the binding names and
        // verifies no signature (ADR-038 FX-28: nothing derived again when nothing changed). The
        // transaction below reads the roster fully verified before it writes anything.
        let names: Vec<String> = {
            let state = lock(&self.state);
            if state.group().is_none() || state.grant(&local).is_none() {
                return Ok(());
            }
            let Some(roster) = state.rosters.get(&local) else {
                return Ok(());
            };
            let bindings = roster.event()?.bindings;
            bindings.into_iter().map(|binding| binding.name).collect()
        };
        if !names.iter().any(|name| self.local_folder_absent(name)) {
            return Ok(());
        }
        let mut retired = Vec::new();
        self.change(|s| {
            let Some(group) = s.group() else {
                return Ok(());
            };
            if s.grant(&local).is_none() {
                return Ok(());
            }
            let Some(roster) = s.rosters.get(&local) else {
                return Ok(());
            };
            let (_, personal, mut bindings) = roster.read(&local, &group)?;
            let was = bindings.len();
            bindings.retain(|binding| {
                let keep = !self.local_folder_absent(&binding.name);
                if !keep {
                    retired.push((binding.name.clone(), binding.verify(&local, &group).ok()));
                }
                keep
            });
            let retained: BTreeSet<_> = bindings
                .iter()
                .filter_map(|binding| binding.verify(&local, &group).ok())
                .collect();
            s.application_misses
                .retain(|node, _| retained.contains(node));
            let selected = personal.filter(|id| {
                bindings
                    .iter()
                    .any(|b| b.verify(&local, &group).ok() == Some(*id))
            });
            if was != bindings.len() {
                let event = Control::create(s, &bindings, selected, self.signer.as_ref())?;
                s.retain_roster(event)?;
            }
            Ok(())
        })?;
        for (name, node) in retired {
            let Some(node) = node else { continue };
            eprintln!(
                "vox daemon: computer {} retired node {} ({name}): folder absent; path {}",
                crate::node::link::b32_encode(&local),
                crate::node::link::b32_encode(&node),
                self.account.nodes_dir().join(&name).display()
            );
        }
        Ok(())
    }

    /// Capture alias metadata before automatic grant consumption or removal.
    pub fn retain_aliases(&self, node: Digest32, aliases: &[(Digest32, String)]) -> Result<()> {
        self.retain_aliases_until(
            node,
            aliases,
            std::time::Instant::now() + COMPUTER_CHANGE_SHOWN_WITHIN,
            None,
        )
    }
    pub(crate) fn retain_aliases_until(
        &self,
        node: Digest32,
        aliases: &[(Digest32, String)],
        deadline: std::time::Instant,
        transition: Option<&ComputerPublicationTransition>,
    ) -> Result<()> {
        self.retain_aliases_guarded(
            node,
            aliases,
            ComputerChangeBoundary::Deadline(deadline),
            transition,
        )
        .map(|retained| {
            debug_assert!(retained, "a deadline boundary cannot be superseded");
        })
    }

    pub(crate) fn retain_aliases_for_change(
        &self,
        node: Digest32,
        aliases: &[(Digest32, String)],
        change: ComputerChange,
        transition: &ComputerPublicationTransition,
    ) -> Result<bool> {
        self.retain_aliases_guarded(
            node,
            aliases,
            ComputerChangeBoundary::Current(change),
            Some(transition),
        )
    }

    fn retain_aliases_guarded(
        &self,
        node: Digest32,
        aliases: &[(Digest32, String)],
        boundary: ComputerChangeBoundary,
        transition: Option<&ComputerPublicationTransition>,
    ) -> Result<bool> {
        blocking_transaction(|| {
            self.change_guarded_blocking(
                boundary,
                |s| {
                    s.aliases
                        .entry(node)
                        .or_default()
                        .extend(aliases.iter().cloned());
                    Ok(())
                },
                transition,
            )
        })
        .map(|retained| retained.is_some())
    }
    /// A local alias survives a revoked permission.
    pub fn alias(&self, node: &Digest32, peer: &Digest32) -> Option<String> {
        lock(&self.state)
            .aliases
            .get(node)
            .and_then(|m| m.get(peer))
            .cloned()
    }
    fn individual_permitted(&self, node: Digest32, peer: &Digest32) -> Result<bool> {
        let s = lock(&self.state);
        self.storage_ready()?;
        let Some(group) = s.group() else {
            return Ok(true);
        };
        let mut managers = BTreeSet::new();
        for (record, e) in s.history.events() {
            if e.group != group {
                continue;
            }
            for id in s.history.bound(record)? {
                if *id == node || id == peer {
                    managers.insert(e.author);
                }
            }
        }
        Ok(!managers.iter().any(|m| s.quarantined.contains(m)))
    }
    /// Explicit trust choices after retirement choose individual mode. Journal each later choice
    /// too, so a replacement review cannot discard a grant changed after review. A failed keyring
    /// write grants nothing; a peer never covered by Computer policy needs no journal entry.
    pub(crate) fn individual_choice(
        &self,
        node: Digest32,
        peer: Digest32,
        writer: &ComputerJournalWriter,
    ) -> Result<()> {
        assert!(writer.lease.belongs_to(&self.changes));
        let Some(plan) = self.plan(node)? else {
            return Ok(());
        };
        if !plan.denied.contains(&peer) {
            let state = lock(&self.state);
            if !state
                .individual
                .get(&node)
                .is_some_and(|peers| peers.contains_key(&peer))
            {
                return Ok(());
            }
        }
        if !self.individual_permitted(node, &peer)? {
            return Err(Error::SignatureInvalid);
        }
        blocking_transaction(|| {
            self.change_durable_under_writer(
                |s| {
                    s.revision = s.revision.checked_add(1).ok_or_else(bad)?;
                    let revision = s.revision;
                    s.individual.entry(node).or_default().insert(peer, revision);
                    Ok(())
                },
                false,
            )
        })?;
        lock(&self.plans).remove(&node);
        Ok(())
    }

    /// Open or atomically create the separate unattended software vault. Corrupt, unsupported,
    /// wrongly owned or symlinked state is refused unchanged. Call outside async runtime workers.
    pub fn open(account: &Account, name: &str) -> Result<Arc<Self>> {
        let dir = account.daemon_dir().join("computer");
        if dir.try_exists().map_err(|_| bad())? {
            secure(&dir, true)?;
        } else {
            create_private_dir(&dir)?;
            secure(&dir, true)?;
        }
        let path = dir.join("state");
        if path.symlink_metadata().is_ok() {
            secure(&path, false)?;
            let bytes = Zeroizing::new(std::fs::read(&path).map_err(|_| bad())?);
            let mut d = Decoder::new(&bytes);
            arity(&mut d, 3)?;
            if d.uint()? != PROTOCOL {
                return Err(bad());
            }
            let vault = d.bytes()?.to_vec();
            let record = Signed::decode(d.bytes()?)?;
            d.finish()?;
            let signer: Arc<dyn RootSigner + Send + Sync> =
                Arc::new(IdentityVault::from_canonical_slice(&vault)?.unlock_signer(b"")?);
            record.verify(b"vox/computer-state/v1\0", &signer.fingerprint())?;
            let state = State::read(vault, &record.body)?;
            if state.description.fingerprint()? != signer.fingerprint() {
                return Err(bad());
            }
            if state.history.len() >= MAX_RECORDS {
                return Err(Error::Profile(HISTORY_FULL));
            }
            let c = Arc::new(Self {
                path,
                account: account.clone(),
                storage_failed: std::sync::atomic::AtomicBool::new(false),
                authority_in_flight: Mutex::new(None),
                own_key_settled: tokio::sync::watch::channel(()).0,
                signer,
                changes: Arc::new(publication_gate::Gate::default()),
                publications: Arc::new(publication_gate::Gate::default()),
                state: Mutex::new(state),
                reachers: Mutex::new(Vec::new()),
                changed: tokio::sync::broadcast::channel(MAX_RECORDS).0,
                journal_changed: tokio::sync::broadcast::channel(MAX_RECORDS).0,
                plans: Mutex::new(BTreeMap::new()),
            });
            // Validate present storage before any endpoint or managed node can resume authority.
            // If a failed prior write could not persist its fault, the retained signed state is
            // still the only durable boundary; we never fabricate the missing transaction.
            c.save(&lock(&c.state))?;
            return Ok(c);
        }
        let root = SoftwareRootSigner::generate()?;
        let fpr =
            crate::identity::openpgp::ed25519_v4_fingerprint(&root.public_key().ed25519_bytes(), 0);
        let backup = IdentityBackup::new(
            &root,
            Zeroizing::new(random_array()?),
            &SelfSeed::generate()?,
            &fpr,
        )?;
        let vault =
            IdentityVault::seal(&backup, b"", Argon2Profile::PRODUCTION)?.to_canonical_vec();
        let description = Description {
            public: root.public_key().to_bytes().to_vec(),
            name: name.to_owned(),
            installation: random_array()?,
        };
        Description::decode(&description.encode())?;
        let state = State {
            removal_choice: BTreeMap::new(),
            removal_pending: false,
            phones: phone::Phones::default(),
            suppression: BTreeMap::new(),
            removal_done: BTreeMap::new(),
            removal_local: BTreeMap::new(),
            intervals: BTreeMap::new(),
            retired_nodes: BTreeMap::new(),
            individual: BTreeMap::new(),
            aliases: BTreeMap::new(),
            selected: None,
            selected_name: String::new(),
            binding_approvals: BTreeMap::new(),
            retired_groups: BTreeMap::new(),
            links: Vec::new(),
            group_genesis: None,
            members: BTreeMap::new(),
            reaches: BTreeMap::new(),
            phone_removals: BTreeSet::new(),
            cancelled_links: Vec::new(),
            cancelled: BTreeMap::new(),
            history: History::default(),
            quarantined: std::collections::BTreeSet::new(),
            pair_link: None,
            pending_expires: 0,
            receipts: BTreeMap::new(),
            vault,
            description,
            policy_revision: 0,
            revision: 0,
            invitations: Vec::new(),
            genesis: None,
            rosters: BTreeMap::new(),
            pending: None,
            applied: BTreeMap::new(),
            prepared: BTreeMap::new(),
            derived: BTreeMap::new(),
            missed_exchanges: BTreeMap::new(),
            received_misses: BTreeMap::new(),
            application_misses: BTreeMap::new(),
            pending_exchanges: BTreeMap::new(),
        };
        let c = Arc::new(Self {
            path,
            account: account.clone(),
            storage_failed: std::sync::atomic::AtomicBool::new(false),
            authority_in_flight: Mutex::new(None),
            own_key_settled: tokio::sync::watch::channel(()).0,
            signer: Arc::new(root),
            changes: Arc::new(publication_gate::Gate::default()),
            publications: Arc::new(publication_gate::Gate::default()),
            state: Mutex::new(state),
            reachers: Mutex::new(Vec::new()),
            changed: tokio::sync::broadcast::channel(MAX_RECORDS).0,
            journal_changed: tokio::sync::broadcast::channel(MAX_RECORDS).0,
            plans: Mutex::new(BTreeMap::new()),
        });
        c.save(&lock(&c.state))?;
        Ok(c)
    }
    fn save(&self, s: &State) -> Result<()> {
        self.save_before(s, None)
    }
    fn save_before(&self, s: &State, deadline: Option<std::time::Instant>) -> Result<()> {
        #[cfg(feature = "test-knobs")]
        let mutant_snapshot = if fx28_mutant("preview-approval-not-durable") {
            let mut snapshot = s.clone();
            // Save every surrounding transaction but never the authenticated preview or
            // approval-bearing enrollment. Even a later background bookkeeping save cannot
            // accidentally make the deliberately ephemeral fields durable before the crash.
            snapshot.pending = None;
            snapshot.pending_expires = 0;
            snapshot.pair_link = None;
            Some(snapshot)
        } else {
            None
        };
        #[cfg(feature = "test-knobs")]
        let s = mutant_snapshot.as_ref().unwrap_or(s);
        secure(self.path.parent().ok_or_else(bad)?, true)?;
        if self.path.symlink_metadata().is_ok() {
            secure(&self.path, false)?;
        }
        let record = Signed::create(b"vox/computer-state/v1\0", s.body(), self.signer.as_ref())?;
        let mut e = Encoder::for_secrets();
        e.array(3)
            .uint(PROTOCOL)
            .bytes(&s.vault)
            .bytes(&record.encode());
        let bytes = Zeroizing::new(e.finish());
        if bytes.len() as u64 > MAX_STATE {
            return Err(Error::Profile(
                "computer management history is full; no state was discarded",
            ));
        }
        if let Some(deadline) = deadline {
            write_private_file_checked(&self.path, &bytes, || {
                if std::time::Instant::now() >= deadline {
                    Err(Error::Profile(COMPUTER_COMMIT_CAUSAL_EXPIRED))
                } else {
                    Ok(())
                }
            })
        } else {
            write_private_file(&self.path, &bytes)
        }
    }
    /// Commit a complete management transaction before publishing it to live authorization.
    pub(crate) fn change<T>(&self, f: impl FnOnce(&mut State) -> Result<T>) -> Result<T> {
        self.change_until(std::time::Instant::now() + COMPUTER_RETURN_SHOWN_WITHIN, f)
    }

    /// Commit a transaction whose causal event already owns `deadline`. A merge and the
    /// attached-node reconciliation it wakes share this one clock.
    pub(crate) fn change_until<T>(
        &self,
        deadline: std::time::Instant,
        f: impl FnOnce(&mut State) -> Result<T>,
    ) -> Result<T> {
        blocking_transaction(|| {
            self.change_guarded_blocking(ComputerChangeBoundary::Deadline(deadline), f, None)
                .and_then(|value| {
                    value.ok_or(Error::Profile(
                        "the deadline-bound computer transaction ended without a committed result",
                    ))
                })
        })
    }

    fn change_guarded_blocking<T>(
        &self,
        boundary: ComputerChangeBoundary,
        f: impl FnOnce(&mut State) -> Result<T>,
        transition: Option<&ComputerPublicationTransition>,
    ) -> Result<Option<T>> {
        // A writer owns the transaction order, but readers own no part of its filesystem work:
        // status and authorization observations remain live while staging or flush is slow.
        let deadline = match boundary {
            ComputerChangeBoundary::Deadline(deadline) => Some(deadline),
            ComputerChangeBoundary::Current(_) => None,
        };
        let _change = if let Some(transition) = transition {
            self.require_transition(transition);
            None
        } else {
            Some(self.changes_writer(deadline)?)
        };
        self.storage_ready()?;
        let held = lock(&self.state).clone();
        match boundary {
            ComputerChangeBoundary::Deadline(deadline) if std::time::Instant::now() >= deadline => {
                return Err(Error::Profile(
                    "the computer change reached its causal convergence deadline before its transaction began",
                ));
            }
            ComputerChangeBoundary::Current(change)
                if held.policy_revision != change.target.revision
                    || Self::revision_expired(&held) != change.target.expired =>
            {
                return Ok(None);
            }
            _ => {}
        }
        let mut next = held.clone();
        let value = match f(&mut next) {
            Ok(value) => value,
            Err(Error::Profile(HISTORY_FULL)) => {
                self.storage_failure();
                return Err(Error::Profile(HISTORY_FULL));
            }
            Err(error) => return Err(error),
        };
        // The obligation is part of the same durable transaction as its exchanged cause. This
        // includes authenticated preview and one-sided approval, before activation makes either
        // one operator policy. A crash after this save therefore recovers the exact unfinished
        // journal cause; it can never manufacture a fresh clock after restart.
        if held.revision != next.revision {
            let local = self.signer.fingerprint();
            let policy_moved = held.policy_revision != next.policy_revision;
            for peer in next
                .exchange_peers()?
                .into_iter()
                .filter(|peer| *peer != local)
            {
                // A transport-only journal movement cannot overwrite an unfinished policy
                // cause: after a crash that would turn a real policy miss into an irrelevant
                // reach revision. A newer operator policy does replace the durable cause (and
                // `mark_retry` independently keeps the earlier absolute deadline in memory).
                match next.pending_exchanges.entry(peer) {
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        entry.insert(if policy_moved {
                            next.policy_revision
                        } else {
                            next.revision
                        });
                    }
                    std::collections::btree_map::Entry::Occupied(mut entry) if policy_moved => {
                        entry.insert(next.policy_revision);
                    }
                    std::collections::btree_map::Entry::Occupied(_) => {}
                }
            }
        }
        if held.body() != next.body() {
            if let ComputerChangeBoundary::Deadline(deadline) = boundary {
                if std::time::Instant::now() >= deadline {
                    return Err(Error::Profile(
                        "the computer change reached its causal convergence deadline before it could be saved",
                    ));
                }
            }
            let authorization_changed = held.policy_revision != next.policy_revision
                || Self::revision_expired(&held) != Self::revision_expired(&next);
            let authority_change = self.publication_authority_change(&held, &next);
            let publication_changed = authority_change.is_some();
            #[cfg(feature = "test-knobs")]
            let skip_publication =
                self.mark_held_join_writer_for_proof(publication_changed && transition.is_none());
            #[cfg(not(feature = "test-knobs"))]
            let skip_publication = false;
            let _publication = if publication_changed && transition.is_none() && !skip_publication {
                Some(self.publications_writer(deadline)?)
            } else {
                None
            };
            #[cfg(feature = "test-knobs")]
            if publication_changed && fx28_mutant("join-policy-not-applied") {
                if let Ok(spec) = std::env::var("VOX_TEST_HOLD_ROOM_JOIN_AFTER_BOARD") {
                    if spec.split('\t').nth(2).is_some_and(|path| {
                        std::path::Path::new(path)
                            .with_extension("writer")
                            .is_file()
                    }) {
                        return Ok(Some(value));
                    }
                }
            }
            if let Some(change) = &authority_change {
                self.block_own_key_authority(change.clone());
            }
            #[cfg(feature = "test-knobs")]
            let mutant_state_guard =
                fx28_mutant("lock-through-computer-write").then(|| lock(&self.state));
            let deadline = match boundary {
                ComputerChangeBoundary::Deadline(deadline) => Some(deadline),
                ComputerChangeBoundary::Current(_) => None,
            };
            #[cfg(feature = "test-knobs")]
            let state_commit_marker = hold_state_commit_for_proof(deadline);
            let saved = self.save_before(&next, deadline);
            #[cfg(feature = "test-knobs")]
            drop(mutant_state_guard);
            if let Err(error) = saved {
                // A refused pre-rename causal check leaves the old named file and in-memory
                // state intact. It is a missed clock, not evidence that durable storage failed.
                #[cfg(feature = "test-knobs")]
                let deadline_is_storage_failure = fx28_mutant("deadline-as-storage-failure");
                #[cfg(not(feature = "test-knobs"))]
                let deadline_is_storage_failure = false;
                if deadline_is_storage_failure
                    || deadline.is_none()
                    || !matches!(&error, Error::Profile(why) if *why == COMPUTER_COMMIT_CAUSAL_EXPIRED)
                {
                    self.storage_failure();
                }
                self.unblock_own_key_authority();
                #[cfg(feature = "test-knobs")]
                finish_state_commit_for_proof(
                    state_commit_marker.as_deref(),
                    &format!("refused: {error}"),
                    self.storage_failed
                        .load(std::sync::atomic::Ordering::Acquire),
                );
                return Err(error);
            }
            let committed_late = deadline.filter(|deadline| std::time::Instant::now() >= *deadline);
            if let Some(change) = &authority_change {
                self.invalidate_reachers_of(change);
            }
            let mut published = lock(&self.state);
            *published = next;
            self.unblock_own_key_authority();
            #[cfg(feature = "test-knobs")]
            finish_state_commit_for_proof(
                state_commit_marker.as_deref(),
                "saved",
                self.storage_failed
                    .load(std::sync::atomic::Ordering::Acquire),
            );
            let _ = self.journal_changed.send(());
            if let Some(deadline) = committed_late {
                self.invalidate_reachers();
                // The atomic rename happened. Publish an already-expired reconciliation event so
                // actors revoke/detach instead of leaving the durable new policy live but unseen.
                if authorization_changed {
                    let now = std::time::Instant::now();
                    let _ = self.changed.send(ComputerChange::at(
                        ComputerPolicyTarget {
                            revision: published.policy_revision,
                            expired: Self::revision_expired(&published),
                        },
                        now,
                        deadline,
                    ));
                }
                return Err(Error::Profile(
                    "the computer change committed at its causal boundary and was published as expired",
                ));
            }
            if authorization_changed {
                // Only operator authority makes nodes re-derive keyrings. Receipt, reach and
                // pairing-journal movement is exchange payload and wakes Management through
                // `journal_changed`; treating it as policy repeatedly reconciled every node.
                // The local apply contract may shorten an outer return deadline, never extend it.
                let _ = self.changed.send(ComputerChange::at(
                    ComputerPolicyTarget {
                        revision: published.policy_revision,
                        expired: Self::revision_expired(&published),
                    },
                    match boundary {
                        ComputerChangeBoundary::Deadline(deadline) => {
                            deadline.min(std::time::Instant::now() + COMPUTER_CHANGE_SHOWN_WITHIN)
                        }
                        ComputerChangeBoundary::Current(change) => change.apply_deadline,
                    },
                    match boundary {
                        ComputerChangeBoundary::Deadline(deadline) => deadline,
                        ComputerChangeBoundary::Current(change) => change.return_deadline,
                    },
                ));
            }
        }
        Ok(Some(value))
    }

    pub(crate) fn missed_exchanges(&self) -> (u64, BTreeMap<Digest32, (u64, bool)>) {
        let state = lock(&self.state);
        (state.policy_revision, state.missed_exchanges.clone())
    }

    /// Record a missed policy owner separately from the ordinary snapshot's journal coverage.
    /// `sent_revision` is the completed snapshot on success, or the owned source position when
    /// expiring a failed/blocked cause; that source position alone proves no delivery. `repaired`
    /// means this real exchange completed, not that an older exchange once repaired the policy.
    /// Without an exact pending/retained policy owner there is only
    /// an operational transport outcome, so no policy history is created.
    pub(crate) fn record_missed_exchange(
        &self,
        peer: Digest32,
        sent_revision: u64,
        policy_revision: u64,
        repaired: bool,
    ) -> Result<Option<u64>> {
        self.change_durable(|state| {
            // A superseded older flight cannot consume or repair the newer operator cause.
            if state.policy_revision != policy_revision {
                return Ok(None);
            }
            let covered_pending = state
                .pending_exchanges
                .get(&peer)
                .copied()
                .filter(|watermark| *watermark <= sent_revision);
            let pending_policy = covered_pending.filter(|owner| *owner == policy_revision);
            let retained_policy = state
                .missed_exchanges
                .get(&peer)
                .map(|(owner, _)| *owner)
                .filter(|owner| *owner == policy_revision);
            // Expiring an actual policy cause consumes its pending consequence. Only actual
            // successful delivery may also consume covered journal-only work. Repaired history
            // alone is never evidence that this attempt sent the later preview/receipt payload.
            if pending_policy.is_some() || (repaired && covered_pending.is_some()) {
                state.pending_exchanges.remove(&peer);
            }
            let Some(owner) = pending_policy.or(retained_policy) else {
                return Ok(None);
            };
            let held = state
                .missed_exchanges
                .entry(peer)
                .or_insert((owner, repaired));
            // A value beyond the current policy can only be the old mixed-axis journal bug.
            // Replace it only with this independently proven current-policy owner; never infer
            // a miss by merely relabeling an unowned journal watermark.
            if owner > held.0 || held.0 > state.policy_revision || (owner == held.0 && repaired) {
                *held = (owner, repaired);
            }
            Ok(Some(owner))
        })
    }

    /// Own the consequence of a causal exchange before opening a socket. This write has no
    /// elapsed product verdict: it either commits, or the exchange is not allowed to start.
    pub(crate) fn record_pending_exchange(
        &self,
        peer: Digest32,
        policy_revision: u64,
    ) -> Result<Option<u64>> {
        self.change_durable(|state| {
            // Operational journal records may land between scheduler selection and this durable
            // reservation. They change the payload revision, not the operator policy or its
            // causal clock, so adopt the current journal position instead of repeatedly cutting
            // a useful flight. A different policy really does supersede this reservation.
            if state.policy_revision != policy_revision {
                return Ok(None);
            }
            let revision = state.revision;
            // Policy obligations are already recorded atomically by their policy change. Never
            // mint one merely because a failed fallback retries at journal == policy. Preserve
            // any existing policy cause; a vacant later journal watermark is payload work only.
            if revision > policy_revision {
                state.pending_exchanges.entry(peer).or_insert(revision);
            }
            Ok(Some(revision))
        })
    }

    /// Clear covered delivery work only after a real complete exchange. Policy miss history
    /// is separate and never erased here; an unsent later journal watermark stays pending.
    pub(crate) fn record_timely_exchange(&self, peer: Digest32, sent_revision: u64) -> Result<()> {
        self.change_durable(|state| {
            // The completed flight may acknowledge only the state it actually sent. A newer
            // obligation which appeared while it was in flight remains pending.
            if state
                .pending_exchanges
                .get(&peer)
                .is_some_and(|watermark| *watermark <= sent_revision)
            {
                state.pending_exchanges.remove(&peer);
            }
            Ok(())
        })
    }

    /// A process exit cannot reset an unresolved operator-policy clock. Its exact policy
    /// watermark becomes a miss; journal-only payload work remains queued for actual delivery
    /// and cannot overwrite policy history with a transport/preview revision.
    pub(crate) fn recover_pending_exchanges(&self) -> Result<()> {
        self.change_durable(|state| {
            for (peer, watermark) in std::mem::take(&mut state.pending_exchanges) {
                if watermark != state.policy_revision {
                    state.pending_exchanges.insert(peer, watermark);
                    continue;
                }
                let held = state
                    .missed_exchanges
                    .entry(peer)
                    .or_insert((watermark, false));
                if watermark > held.0 || held.0 > state.policy_revision {
                    *held = (watermark, false);
                }
            }
            Ok(())
        })
    }

    /// Persistence used by convergence bookkeeping whose truth must survive a crash and which
    /// has no wall-clock success criterion of its own.
    fn change_durable<T>(&self, f: impl FnOnce(&mut State) -> Result<T>) -> Result<T> {
        blocking_transaction(|| self.change_durable_blocking(f, None))
    }

    fn change_durable_blocking<T>(
        &self,
        f: impl FnOnce(&mut State) -> Result<T>,
        transition: Option<&ComputerPublicationTransition>,
    ) -> Result<T> {
        let _change = if let Some(transition) = transition {
            self.require_transition(transition);
            None
        } else {
            Some(self.changes_writer(None)?)
        };
        self.change_durable_under_writer(f, transition.is_some())
    }

    /// The caller owns `changes`; `publication_owned` also proves exclusive physical ownership.
    fn change_durable_under_writer<T>(
        &self,
        f: impl FnOnce(&mut State) -> Result<T>,
        publication_owned: bool,
    ) -> Result<T> {
        self.storage_ready()?;
        let held = lock(&self.state).clone();
        let mut next = held.clone();
        let value = f(&mut next)?;
        if held.body() != next.body() {
            let authorization_changed = held.policy_revision != next.policy_revision
                || Self::revision_expired(&held) != Self::revision_expired(&next);
            let authority_change = self.publication_authority_change(&held, &next);
            let publication_changed = authority_change.is_some();
            #[cfg(feature = "test-knobs")]
            let skip_publication =
                self.mark_held_join_writer_for_proof(publication_changed && !publication_owned);
            #[cfg(not(feature = "test-knobs"))]
            let skip_publication = false;
            let _publication = if publication_changed && !publication_owned && !skip_publication {
                Some(self.publications_writer(None)?)
            } else {
                None
            };
            if let Some(change) = &authority_change {
                self.block_own_key_authority(change.clone());
            }
            if let Err(error) = self.save_before(&next, None) {
                self.storage_failure();
                self.unblock_own_key_authority();
                return Err(error);
            }
            if let Some(change) = &authority_change {
                self.invalidate_reachers_of(change);
            }
            let mut published = lock(&self.state);
            *published = next;
            self.unblock_own_key_authority();
            let _ = self.journal_changed.send(());
            if authorization_changed {
                let now = std::time::Instant::now();
                let _ = self.changed.send(ComputerChange::at(
                    ComputerPolicyTarget {
                        revision: published.policy_revision,
                        expired: Self::revision_expired(&published),
                    },
                    now + COMPUTER_CHANGE_SHOWN_WITHIN,
                    now + COMPUTER_RETURN_SHOWN_WITHIN,
                ));
            }
        }
        Ok(value)
    }

    /// Only changes to physical publication eligibility drain current publications. Pairing
    /// preview, aliases, reach, delivery watermarks and observation history stay independent.
    /// Application preparation/receipts and binding derivation matter even at one policy revision,
    /// but only to their own node: the revision, its expiry, the group and this computer's grant
    /// are every node's authority; an `applied`, `prepared` or `derived` entry is its node's.
    fn publication_authority_change(&self, held: &State, next: &State) -> Option<AuthorityChange> {
        if held.policy_revision != next.policy_revision
            || Self::revision_expired(held) != Self::revision_expired(next)
            || held.genesis.is_some() != next.genesis.is_some()
            || held.intervals.is_empty() != next.intervals.is_empty()
            || ((held.genesis.is_some() || next.genesis.is_some()) && {
                let local = self.signer.fingerprint();
                held.grant(&local) != next.grant(&local)
            })
        {
            return Some(AuthorityChange::Every);
        }
        fn changed<'a, V: PartialEq>(
            held: &'a BTreeMap<Digest32, V>,
            next: &'a BTreeMap<Digest32, V>,
        ) -> impl Iterator<Item = Digest32> + 'a {
            held.keys()
                .chain(next.keys())
                .filter(|node| held.get(*node) != next.get(*node))
                .copied()
        }
        let nodes: BTreeSet<Digest32> = changed(&held.applied, &next.applied)
            .chain(changed(&held.prepared, &next.prepared))
            .chain(changed(&held.derived, &next.derived))
            .collect();
        (!nodes.is_empty()).then_some(AuthorityChange::Nodes(nodes))
    }

    /// Publish into an existing room gate only while its node's durable keyring matches
    /// current policy. Register the same gate for synchronous invalidation on later changes.
    pub(crate) fn publish_reachers(
        &self,
        gate: &crate::node::tunnel::Reachers,
        next: std::collections::BTreeSet<Digest32>,
        applied: u64,
        expired: bool,
        node: Digest32,
    ) {
        let state = lock(&self.state);
        let mut gates = lock(&self.reachers);
        if !gates
            .iter()
            .any(|(_, weak)| weak.ptr_eq(&Arc::downgrade(gate)))
        {
            gates.push((node, Arc::downgrade(gate)));
        }
        crate::node::tunnel::publish_reachers(
            gate,
            if !self.authority_blocked_for(&node)
                && ((state.genesis.is_none() && state.intervals.is_empty())
                    || (self.storage_ready().is_ok()
                        && applied == state.policy_revision
                        && Self::revision_expired(&state) == expired
                        && if Self::revision_expired(&state)
                            || state.genesis.is_none()
                            || state.grant(&self.signer.fingerprint()).is_none()
                        {
                            Self::application_settled_in(&state, &node, applied)
                        } else {
                            Self::application_settled_in(&state, &node, applied)
                                && state.derived.get(&node).is_some_and(|derived| {
                                    derived.revision == state.policy_revision
                                })
                        }))
            {
                next
            } else {
                Default::default()
            },
        );
    }

    /// Persistent authenticated installation presentation.
    pub fn description(&self) -> Description {
        lock(&self.state).description.clone()
    }
    /// Whether computer mode has been explicitly established, never inferred from node trust.
    pub fn grouped(&self) -> bool {
        let s = lock(&self.state);
        s.genesis.is_some() || !s.intervals.is_empty()
    }
    /// Digest of the current signed transaction body, for local diagnostics without its secrets.
    pub fn state_digest(&self) -> Digest32 {
        sha256(&lock(&self.state).body())
    }
}

fn secure(path: &Path, directory: bool) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let m = std::fs::symlink_metadata(path).map_err(|_| bad())?;
    let mode = if directory { 0o700 } else { 0o600 };
    if m.file_type().is_symlink()
        || m.is_dir() != directory
        || (!directory && (!m.is_file() || m.nlink() != 1 || m.len() > MAX_STATE))
        || m.uid() != rustix::process::geteuid().as_raw()
        || m.permissions().mode() & 0o777 != mode
    {
        return Err(Error::Profile(
            "computer management path must be owned by this account, private, and not a symlink",
        ));
    }
    Ok(())
}

impl std::fmt::Debug for Computer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Computer")
            .field("fingerprint", &self.signer.fingerprint())
            .finish_non_exhaustive()
    }
}

/// The existing operator boundary, shared by the app's FFI and the terminal pairing client.
/// A malformed session mark still denotes an agent process. This is not OS-account isolation.
pub fn operator_only() -> Result<()> {
    if [
        "VOX_SESSION",
        "CLAUDE_CODE_SESSION_ID",
        "CODEX_THREAD_ID",
        "OPENCODE_SESSION_ID",
    ]
    .iter()
    .any(|k| std::env::var_os(k).is_some_and(|v| !v.is_empty()))
    {
        return Err(Error::Profile("computer pairing is the person's action: use your own terminal or Vox.app outside the agent session"));
    }
    Ok(())
}
