//! Optional pre-trust node presentation (#796). A nonce binds a signed answer to this lookup;
//! the root key must name the already authenticated connection peer. No room or keyring writes.
use crate::identity::composite::{CompositePublicKey, CompositeSignature, RootSigner};
use crate::transport::{
    framing::{read_frame_within, write_frame},
    quic::VoxConnection,
    streams::{open_typed, StreamKind},
};
use crate::{
    cbor::{Decoder, Encoder},
    error::{Error, Result},
    hash::Digest32,
};
use quinn::{RecvStream, SendStream};
use std::time::Duration;
const PATIENCE: Duration = Duration::from_secs(3);
const MAX_FRAME: usize = 8192;
const DOMAIN: &[u8] = b"vox/node-presentation/v1\0";
const SOFTWARE_DOMAIN: &[u8] = b"vox/peer-software/v1\0";

/// Public application-owned information; absent fields stay unknown for embedders.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ApplicationInfo {
    /// Application release, at most 64 printable ASCII bytes; empty means unknown.
    pub release: Option<String>,
    /// The application's own claim-rules identifier under the same display bounds.
    pub claim_rules: Option<String>,
}

impl ApplicationInfo {
    pub(crate) fn checked(mut self) -> Result<Self> {
        self.release = self.release.filter(|s| !s.is_empty());
        self.claim_rules = self.claim_rules.filter(|s| !s.is_empty());
        if self.release.as_deref().is_some_and(|s| !safe_field(s))
            || self.claim_rules.as_deref().is_some_and(|s| !safe_field(s))
        {
            return Err(Error::MalformedBundle("peer software: application field"));
        }
        Ok(self)
    }
}

/// Authenticated descriptive metadata, never a compatibility or authorization decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerSoftware {
    /// Public metadata actually owned by the embedding application.
    pub application: ApplicationInfo,
    /// The actual history protocol supplied by core, independently enforced on its stream.
    pub history_protocol: u64,
}

/// Structurally disjoint requests preserve the legacy byte-string nonce.
pub enum Ask {
    Name(Digest32),
    Software(Digest32),
}

fn safe_field(value: &str) -> bool {
    value.len() <= 64 && value.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

fn field(e: &mut Encoder, value: Option<&str>) -> Result<()> {
    match value.filter(|s| !s.is_empty()) {
        Some(s) if safe_field(s) => {
            e.text(s);
        }
        Some(_) => return Err(Error::MalformedBundle("peer software: field")),
        None => {
            e.null();
        }
    }
    Ok(())
}

pub(crate) fn read_field(d: &mut Decoder<'_>) -> Result<Option<String>> {
    if d.null() {
        return Ok(None);
    }
    let value = d.text()?;
    if !safe_field(value) {
        return Err(Error::MalformedBundle("peer software: field"));
    }
    Ok((!value.is_empty()).then(|| value.to_owned()))
}

/// Shared informational wording, deliberately separate from health and protocol refusals.
pub fn version_warning(local: Option<&str>, remote: Option<&str>) -> Option<String> {
    match (local, remote) {
        (Some(local), Some(remote)) if !local.is_empty() && !remote.is_empty() && local != remote =>
            Some(format!("this computer reports Vox {local}; that computer reports Vox {remote}; matching releases are recommended")),
        _ => None,
    }
}
/// Presentation-safe names retain the existing local alias bounds, but reject all controls.
pub fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= crate::node::trust::MAX_PETNAME
        && name.trim() == name
        && name.chars().all(|c| c.is_ascii() && !c.is_control())
}
fn body(nonce: &Digest32, fingerprint: &Digest32, name: &str, revision: u64) -> Vec<u8> {
    let mut e = Encoder::new();
    e.array(4)
        .bytes(nonce)
        .bytes(fingerprint)
        .text(name)
        .uint(revision);
    e.finish()
}
fn signing(body: &[u8]) -> Vec<u8> {
    [DOMAIN, body].concat()
}
/// Read a bounded typed question off actor; old requests are unchanged.
pub async fn read_ask(recv: &mut RecvStream) -> Result<Ask> {
    let f = read_frame_within(recv, 64, PATIENCE)
        .await?
        .ok_or(Error::MalformedBundle("presentation: missing nonce"))?;
    let mut d = Decoder::new(&f);
    let software = f.first() == Some(&0x82);
    if software && (d.array()? != 2 || d.uint()? != 1) {
        return Err(Error::MalformedBundle("peer software: request"));
    }
    let nonce = d
        .bytes()?
        .try_into()
        .map_err(|_| Error::MalformedBundle("presentation: nonce"))?;
    d.finish()?;
    Ok(if software {
        Ask::Software(nonce)
    } else {
        Ask::Name(nonce)
    })
}
/// Sign an answer using the normal composite identity policy. Unsupported peers never reach here.
pub fn signed_answer(
    nonce: Digest32,
    name: &str,
    revision: u64,
    signer: &impl RootSigner,
) -> Result<Vec<u8>> {
    if !safe_name(name) {
        return Err(Error::MalformedBundle("presentation: name"));
    }
    let pk = signer.public_key();
    let b = body(&nonce, &pk.fingerprint(), name, revision);
    let sig = signer.sign(&signing(&b))?;
    let mut e = Encoder::new();
    e.array(3)
        .bytes(&b)
        .bytes(&pk.to_bytes())
        .bytes(&sig.to_bytes());
    Ok(e.finish())
}
/// Only public signed bytes leave the actor; no secret survives a node lock.
pub async fn answer(mut send: SendStream, frame: Vec<u8>) {
    let _ = tokio::time::timeout(PATIENCE, write_frame(&mut send, &frame)).await;
    let _ = send.finish();
}
/// Ask on the authenticated connection; any refusal from an older peer means missing metadata.
pub async fn pull(conn: &VoxConnection) -> Result<String> {
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).map_err(|_| Error::MalformedBundle("presentation: randomness"))?;
    let (mut send, mut recv) = open_typed(conn, StreamKind::Presentation).await?;
    let mut e = Encoder::new();
    e.bytes(&nonce);
    write_frame(&mut send, &e.finish()).await?;
    let _ = send.finish();
    let f = read_frame_within(&mut recv, MAX_FRAME, PATIENCE)
        .await?
        .ok_or(Error::MalformedBundle("presentation: missing answer"))?;
    let mut d = Decoder::new(&f);
    if d.array()? != 3 {
        return Err(Error::MalformedBundle("presentation: answer"));
    }
    let b = d.bytes()?;
    let pk = CompositePublicKey::from_bytes(
        d.bytes()?
            .try_into()
            .map_err(|_| Error::MalformedBundle("presentation: key"))?,
    )?;
    let sig = CompositeSignature::from_bytes(
        d.bytes()?
            .try_into()
            .map_err(|_| Error::MalformedBundle("presentation: signature"))?,
    )?;
    d.finish()?;
    if pk.fingerprint() != conn.peer_id() {
        return Err(Error::SignatureInvalid);
    }
    pk.verify(&signing(b), &sig)?;
    let mut d = Decoder::new(b);
    if d.array()? != 4 {
        return Err(Error::MalformedBundle("presentation: body"));
    }
    if d.bytes()? != nonce || d.bytes()? != conn.peer_id() {
        return Err(Error::SignatureInvalid);
    }
    let name = d.text()?.to_owned();
    let _revision = d.uint()?;
    d.finish()?;
    if !safe_name(&name) {
        return Err(Error::MalformedBundle("presentation: name"));
    }
    Ok(name)
}

pub fn signed_software(
    nonce: Digest32,
    application: Option<&ApplicationInfo>,
    signer: &impl RootSigner,
) -> Result<Vec<u8>> {
    let pk = signer.public_key();
    let mut e = Encoder::new();
    e.array(6).uint(1).bytes(&nonce).bytes(&pk.fingerprint());
    field(&mut e, application.and_then(|a| a.release.as_deref()))?;
    e.uint(super::history_stream::PREAMBLE_VERSION);
    field(&mut e, application.and_then(|a| a.claim_rules.as_deref()))?;
    let body = e.finish();
    let signature = signer.sign(&[SOFTWARE_DOMAIN, &body].concat())?;
    let mut e = Encoder::new();
    e.array(3)
        .bytes(&body)
        .bytes(&pk.to_bytes())
        .bytes(&signature.to_bytes());
    Ok(e.finish())
}

pub async fn pull_software(conn: &VoxConnection) -> Result<PeerSoftware> {
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).map_err(|_| Error::MalformedBundle("presentation: randomness"))?;
    let (mut send, mut recv) = open_typed(conn, StreamKind::Presentation).await?;
    let mut e = Encoder::new();
    e.array(2).uint(1).bytes(&nonce);
    write_frame(&mut send, &e.finish()).await?;
    let _ = send.finish();
    let f = read_frame_within(&mut recv, MAX_FRAME, PATIENCE)
        .await?
        .ok_or(Error::MalformedBundle("peer software: missing answer"))?;
    let mut d = Decoder::new(&f);
    if d.array()? != 3 {
        return Err(Error::MalformedBundle("peer software: envelope"));
    }
    let body = d.bytes()?;
    let pk = CompositePublicKey::from_bytes(
        d.bytes()?
            .try_into()
            .map_err(|_| Error::MalformedBundle("peer software: key"))?,
    )?;
    let signature = CompositeSignature::from_bytes(
        d.bytes()?
            .try_into()
            .map_err(|_| Error::MalformedBundle("peer software: signature"))?,
    )?;
    d.finish()?;
    if pk.fingerprint() != conn.peer_id() {
        return Err(Error::SignatureInvalid);
    }
    pk.verify(&[SOFTWARE_DOMAIN, body].concat(), &signature)?;
    let mut d = Decoder::new(body);
    if d.array()? != 6 || d.uint()? != 1 {
        return Err(Error::MalformedBundle("peer software: body"));
    }
    if d.bytes()? != nonce || d.bytes()? != conn.peer_id() {
        return Err(Error::SignatureInvalid);
    }
    let release = read_field(&mut d)?;
    let history_protocol = d.uint()?;
    let claim_rules = read_field(&mut d)?;
    d.finish()?;
    Ok(PeerSoftware {
        application: ApplicationInfo {
            release,
            claim_rules,
        },
        history_protocol,
    })
}
