//! A phone approved on this computer (ADR-057 IO-17, ruling R23): one computer-level trust
//! relationship. The daemon grants the phone read and drive from every Ready agent node, the ones
//! attached now and later. The personal node, the one Vox.app is bound to (`vox computer
//! personal`), grants it nothing, and a node that becomes personal has what the approval granted
//! withdrawn. A phone fingerprint that is a node of this computer or of a paired one is refused
//! at approval and granted nothing more afterwards; on a paired computer's node, computer policy
//! already replaces any individual grant, drive included (ADR-035 CT-4). The approval's record
//! (`vox_core::node::computer::PhoneApproval`) names every grant it made, so a withdrawal never
//! touches one the node's person made.
use super::*;
use vox_core::node::api::NodeView;
use vox_core::node::computer::{ComputerPhoneNode, ComputerStatus};

/// What the phone passes could not do, kept while the daemon runs; one pass at a time.
#[derive(Default)]
pub(super) struct PhoneWork {
    /// `(phone, node)`: why the last grant or withdrawal there failed.
    failed: BTreeMap<(Digest32, Digest32), String>,
    /// The policy revision at which the paired computers' nodes were last read, and those nodes.
    paired: Option<(u64, BTreeSet<String>)>,
}

/// A Ready node of this daemon.
struct Ready {
    name: String,
    node: Digest32,
    handle: NodeHandle,
    view: NodeView,
}

fn refused(why: impl Into<String>) -> DaemonFrame {
    DaemonFrame::ComputerFailed(why.into())
}

impl Router {
    fn ready_nodes(&self) -> Vec<Ready> {
        lock(&self.inner.slots)
            .iter()
            .filter_map(|(name, slot)| {
                let Slot::Attached(a) = slot else {
                    return None;
                };
                let view = a.handle.view();
                if view.locked || view.locking {
                    return None;
                }
                Some(Ready {
                    name: name.as_str().to_owned(),
                    node: view.identity.as_ref()?.fingerprint,
                    handle: a.handle.clone(),
                    view,
                })
            })
            .collect()
    }

    /// Save the approval of `phone` and apply it at once. Refuses, changing nothing, a phone that
    /// is a node of this computer or of a paired one: every agent node would drive it.
    pub(super) async fn approve_phone(&self, phone: &str, name: &str) -> DaemonFrame {
        let management = &self.inner.defaults.computer;
        let phone = match vox_core::node::link::fingerprint_input(phone, "phone fingerprint") {
            Ok(phone) => phone,
            Err(e) => return refused(e.to_string()),
        };
        if self.nodes().iter().any(|n| n.fingerprint == Some(phone)) {
            return refused("that fingerprint is a node of this computer, not a phone");
        }
        let shown = vox_core::node::link::b32_encode(&phone);
        match management.status() {
            Ok(status) if status.nodes.iter().any(|n| n.fingerprint == shown) => {
                return refused("that fingerprint is a node of a paired computer, not a phone");
            }
            Ok(_) => {}
            Err(e) => return refused(e.to_string()),
        }
        let mut work = self.inner.phones.lock().await;
        if let Err(e) = management.computer.approve_phone(phone, name) {
            return refused(e.to_string());
        }
        if let Err(why) = self.reconcile_phones_with(&mut work).await {
            eprintln!("vox daemon: phone approval waits: {why}");
        }
        match management.status() {
            Ok(mut status) => {
                self.describe_phones_with(&mut status, &work).await;
                match serde_json::to_string(&status) {
                    Ok(json) => DaemonFrame::ComputerStatus(json),
                    Err(e) => refused(e.to_string()),
                }
            }
            Err(e) => refused(e.to_string()),
        }
    }

    /// Grant `phone` from `r`. The approval records the grant BEFORE the node's keyring changes
    /// (`recorded` when an earlier pass already did), as keeping the person's read until settled,
    /// then settles it with what the grant's own transaction found. The interleavings with a
    /// crash or a failed save: before the record, nothing; after the record and before the
    /// keyring commit, a record with no grant, which the next pass grants again (or releases, if
    /// the node's person removed or narrowed the phone meanwhile); after the commit and before
    /// the settlement, a grant the record names, which a withdrawal narrows to read rather than
    /// removes, so it never takes away read the person had given. No interleaving leaves a grant
    /// the record does not name.
    async fn grant_phone(
        &self,
        work: &mut PhoneWork,
        phone: Digest32,
        name: &str,
        r: &Ready,
        recorded: bool,
    ) {
        let computer = &self.inner.defaults.computer.computer;
        let intent = if recorded {
            Ok(())
        } else {
            computer.phone_granted(phone, r.node, true)
        };
        let why = if let Err(e) = intent {
            Some(format!(
                "the grant could not be recorded, so it was not made: {e}"
            ))
        } else {
            let (outcome, found) = r.handle.trust_phone(phone, name.to_owned()).await;
            match outcome {
                Outcome::Done | Outcome::TrustedKeyPending => {
                    match computer.phone_grant_settled(phone, r.node, found) {
                        Err(e) => Some(format!("the grant's record could not be settled: {e}")),
                        Ok(()) if found.is_none() => Some(
                            "the node kept its person's choice and did not grant it".to_owned(),
                        ),
                        Ok(()) => None,
                    }
                }
                other => Some(other.to_string()),
            }
        };
        match why {
            None => {
                work.failed.remove(&(phone, r.node));
            }
            Some(why) => {
                eprintln!(
                    "vox daemon: node {} did not grant the approved phone: {why}",
                    r.name
                );
                work.failed.insert((phone, r.node), why);
            }
        }
    }

    async fn withdraw_phone(
        &self,
        work: &mut PhoneWork,
        phone: Digest32,
        had_read: bool,
        r: &Ready,
    ) {
        match r.handle.withdraw_phone(phone, had_read).await {
            Outcome::Done => {
                work.failed.remove(&(phone, r.node));
                if let Err(e) = self
                    .inner
                    .defaults
                    .computer
                    .computer
                    .phone_released(phone, r.node)
                {
                    work.failed
                        .insert((phone, r.node), format!("withdrawn but not recorded: {e}"));
                }
            }
            other => {
                let why = format!("withdrawal failed: {other}");
                eprintln!("vox daemon: node {}: phone approval {why}", r.name);
                work.failed.insert((phone, r.node), why);
            }
        }
    }

    /// Bring every Ready node in line with the approvals: grant where [`may_grant`] allows, and
    /// withdraw what an approval granted from a node that may no longer grant it.
    pub(super) async fn reconcile_phones(&self) -> Result<(), String> {
        let mut work = self.inner.phones.lock().await;
        self.reconcile_phones_with(&mut work).await
    }

    async fn reconcile_phones_with(&self, work: &mut PhoneWork) -> Result<(), String> {
        let computer = &self.inner.defaults.computer.computer;
        let (approvals, personal) = computer.phone_approvals();
        if approvals.is_empty() {
            return Ok(());
        }
        let here: BTreeSet<Digest32> = self.nodes().iter().filter_map(|n| n.fingerprint).collect();
        let paired = if computer.grouped() {
            let revision = computer.policy_revision();
            if work.paired.as_ref().is_none_or(|(at, _)| *at != revision) {
                let status = self
                    .inner
                    .defaults
                    .computer
                    .status()
                    .map_err(|e| e.to_string())?;
                let nodes = status.nodes.into_iter().map(|n| n.fingerprint).collect();
                work.paired = Some((revision, nodes));
            }
            work.paired
                .as_ref()
                .map(|(_, nodes)| nodes.clone())
                .unwrap_or_default()
        } else {
            BTreeSet::new()
        };
        let ready = self.ready_nodes();
        for (phone, approval) in approvals {
            let is_node =
                here.contains(&phone) || paired.contains(&vox_core::node::link::b32_encode(&phone));
            for r in ready.iter().filter(|r| r.node != phone) {
                if let Some(had_read) = approval.granted.get(&r.node) {
                    if personal == Some(r.node) {
                        self.withdraw_phone(work, phone, *had_read, r).await;
                    } else if !r.view.drive.contains(&phone) {
                        // Recorded, not yet granted: a crash or a failed save came between.
                        match r.handle.local_trust_blacklist().await {
                            Ok(Some(removed)) if removed.contains(&phone) => {
                                if let Err(e) = computer.phone_released(phone, r.node) {
                                    work.failed.insert((phone, r.node), e.to_string());
                                }
                            }
                            Ok(Some(_)) => {
                                self.grant_phone(work, phone, &approval.name, r, true).await;
                            }
                            Ok(None) => {}
                            Err(e) => {
                                work.failed.insert((phone, r.node), e.to_string());
                            }
                        }
                    }
                    continue;
                }
                if is_node || personal == Some(r.node) || r.view.drive.contains(&phone) {
                    continue;
                }
                match r.handle.local_trust_blacklist().await {
                    Ok(Some(removed)) if !removed.contains(&phone) => {
                        self.grant_phone(work, phone, &approval.name, r, false)
                            .await;
                    }
                    Ok(_) => {}
                    Err(e) => {
                        work.failed.insert((phone, r.node), e.to_string());
                    }
                }
            }
        }
        match work.failed.values().next() {
            Some(why) => Err(why.clone()),
            None => Ok(()),
        }
    }

    /// Say, for each approved phone, what each node of this computer grants it, or why not yet.
    pub(super) async fn describe_phones(&self, status: &mut ComputerStatus) {
        let work = self.inner.phones.lock().await;
        self.describe_phones_with(status, &work).await;
    }

    async fn describe_phones_with(&self, status: &mut ComputerStatus, work: &PhoneWork) {
        let (approvals, personal) = self.inner.defaults.computer.computer.phone_approvals();
        let ready = self.ready_nodes();
        let nodes = self.nodes();
        for shown in &mut status.phones {
            let Some((phone, approval)) = approvals
                .iter()
                .find(|(p, _)| vox_core::node::link::b32_encode(p) == shown.fingerprint)
            else {
                continue;
            };
            shown.nodes.clear();
            for info in &nodes {
                let Some(node) = info.fingerprint.filter(|n| n != phone) else {
                    continue;
                };
                let granted = approval.granted.contains_key(&node);
                let r = ready.iter().find(|r| r.node == node);
                let (state, why) = if let Some(why) = work.failed.get(&(*phone, node)) {
                    ("failed", Some(why.clone()))
                } else if personal == Some(node) {
                    if granted {
                        (
                            "pending",
                            Some("the personal node: what the approval granted is withdrawn once it is Ready".to_owned()),
                        )
                    } else {
                        (
                            "personal",
                            Some(
                                "the node Vox.app is bound to grants the phone nothing".to_owned(),
                            ),
                        )
                    }
                } else if let Some(r) = r {
                    if r.view.drive.contains(phone) {
                        if granted {
                            ("granted", None)
                        } else {
                            ("granted", Some("its person granted it".to_owned()))
                        }
                    } else if matches!(
                        r.handle.local_trust_blacklist().await,
                        Ok(Some(removed)) if removed.contains(phone)
                    ) {
                        (
                            "declined",
                            Some("its person removed the phone or kept it to read".to_owned()),
                        )
                    } else {
                        ("pending", Some("not applied yet".to_owned()))
                    }
                } else if granted {
                    (
                        "granted",
                        Some("not Ready; it keeps what it granted".to_owned()),
                    )
                } else {
                    (
                        "pending",
                        Some(format!("not Ready: it is applied when the node is made Ready (vox node attach {})", info.name)),
                    )
                };
                shown.nodes.push(ComputerPhoneNode {
                    node: vox_core::node::link::b32_encode(&node),
                    name: info.name.as_str().to_owned(),
                    state: state.to_owned(),
                    why,
                });
            }
        }
    }
}
