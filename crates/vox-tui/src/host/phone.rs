//! A phone approved on this computer (ADR-057 IO-17, ruling R23): one computer-level trust
//! relationship. The daemon grants the phone read and drive from every Ready agent node, the ones
//! attached now and later. The personal node, the one Vox.app is bound to (`vox computer
//! personal`), grants it nothing. A phone fingerprint that is a node of this computer or of a
//! paired one is refused at approval, and if it becomes one later every grant the approval made
//! is withdrawn and none is made again (ADR-038 FX-3); so is a node's grant when it becomes the
//! personal node.
//!
//! Which grants the approval made is written on each node's keyring entry in the grant's own
//! keyring write (`Keyring::phone_origin`): a crash leaves either no grant or a grant that names
//! its approval and the read it found before; a person's own change to the entry clears that in
//! the same write. A withdrawal reads it there and restores exactly that baseline, so it never
//! touches what the node's person made.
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

    fn noted(work: &mut PhoneWork, phone: Digest32, r: &Ready, why: Option<String>) {
        match why {
            None => {
                work.failed.remove(&(phone, r.node));
            }
            Some(why) => {
                eprintln!("vox daemon: node {}: phone approval: {why}", r.name);
                work.failed.insert((phone, r.node), why);
            }
        }
    }

    /// Remove Phone: tell the phone, then retire the approval here and, in a group, on every
    /// paired computer, then withdraw what it granted from every Ready node at once.
    pub(super) async fn remove_phone(&self, phone: &str) -> DaemonFrame {
        let management = &self.inner.defaults.computer;
        let phone = match vox_core::node::link::fingerprint_input(phone, "phone fingerprint") {
            Ok(phone) => phone,
            Err(e) => return refused(e.to_string()),
        };
        let mut work = self.inner.phones.lock().await;
        if let Err(e) = management.computer.check_phone_removal(phone) {
            return refused(e.to_string());
        }
        // Before any node takes its grant back: a node that no longer trusts the phone seals
        // what it posts next with a key the phone does not hold.
        self.tell_phone_removed(phone).await;
        if let Err(e) = management.computer.remove_phone(phone) {
            return refused(e.to_string());
        }
        if let Err(why) = self.reconcile_phones_with(&mut work).await {
            eprintln!("vox daemon: phone removal waits: {why}");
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

    /// Post this computer's signed notice that it removed `phone` (`PhoneNotice`) into every
    /// room the phone shares with a Ready node of this computer that still trusts it, from that
    /// node, addressed to the phone. It names this computer's nodes and those of the computers
    /// paired with it: the nodes the phone may then remove from its own keyring.
    async fn tell_phone_removed(&self, phone: Digest32) {
        let management = &self.inner.defaults.computer;
        let mut nodes: BTreeMap<Digest32, String> = self
            .nodes()
            .into_iter()
            .filter_map(|n| Some((n.fingerprint?, n.name.as_str().to_owned())))
            .collect();
        if management.computer.grouped() {
            if let Ok(status) = management.status() {
                for n in status.nodes {
                    if let Ok(id) = vox_core::node::link::b32_decode(&n.fingerprint, "node") {
                        nodes.entry(id).or_insert(n.name);
                    }
                }
            }
        }
        nodes.remove(&phone);
        let nodes: Vec<_> = nodes.into_iter().collect();
        let text = match management.computer.phone_notice(phone, true, &nodes) {
            Ok(text) => text,
            Err(e) => {
                eprintln!("vox daemon: the phone could not be told of its removal: {e}");
                return;
            }
        };
        let mut told = BTreeSet::new();
        for r in self.ready_nodes() {
            if !r.view.trusted.iter().any(|(fp, _)| *fp == phone) {
                continue;
            }
            for channel in &r.view.open_channels {
                if !channel.members.contains(&phone) || told.contains(&channel.channel_id) {
                    continue;
                }
                let channel_id = channel.channel_id;
                match r
                    .handle
                    .apply(NodeCommand::SendText {
                        channel_id,
                        text: text.clone(),
                    })
                    .await
                {
                    Outcome::Done => {
                        told.insert(channel_id);
                    }
                    other => eprintln!(
                        "vox daemon: node {}: the phone could not be told of its removal: {other}",
                        r.name
                    ),
                }
            }
        }
    }

    /// Bring every Ready node in line with the approvals: grant where the approval applies, and
    /// withdraw what an approval granted from a node that may no longer grant it, or of a phone
    /// that was removed.
    pub(super) async fn reconcile_phones(&self) -> Result<(), String> {
        let mut work = self.inner.phones.lock().await;
        self.reconcile_phones_with(&mut work).await
    }

    async fn reconcile_phones_with(&self, work: &mut PhoneWork) -> Result<(), String> {
        let computer = &self.inner.defaults.computer.computer;
        let (approvals, personal) = computer.phone_approvals();
        let removed = computer.removed_phones();
        if approvals.is_empty() && removed.is_empty() {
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
        for r in self.ready_nodes() {
            for phone in &removed {
                if r.view.trusted.iter().any(|(fp, _)| fp == phone) {
                    let why = match r.handle.withdraw_phone(*phone).await {
                        Outcome::Done => None,
                        other => Some(format!("withdrawal failed: {other}")),
                    };
                    Self::noted(work, *phone, &r, why);
                }
            }
            for (phone, approval) in &approvals {
                if r.node == *phone {
                    continue;
                }
                let is_node = here.contains(phone)
                    || paired.contains(&vox_core::node::link::b32_encode(phone));
                if is_node || personal == Some(r.node) {
                    // The entry itself says whether the approval made it; one its person made
                    // is left as it is.
                    if r.view.trusted.iter().any(|(fp, _)| fp == phone) {
                        let why = match r.handle.withdraw_phone(*phone).await {
                            Outcome::Done => None,
                            other => Some(format!("withdrawal failed: {other}")),
                        };
                        Self::noted(work, *phone, &r, why);
                    }
                    continue;
                }
                if r.view.drive.contains(phone) {
                    continue;
                }
                let why = match r.handle.local_trust_blacklist().await {
                    Ok(Some(removed)) if removed.contains(phone) => None,
                    Ok(Some(_)) => {
                        match r
                            .handle
                            .trust_phone(*phone, approval.name.clone(), approval.generation)
                            .await
                        {
                            Outcome::Done | Outcome::TrustedKeyPending
                                if r.handle.view().drive.contains(phone) =>
                            {
                                None
                            }
                            Outcome::Done | Outcome::TrustedKeyPending => {
                                Some("the node did not grant it".to_owned())
                            }
                            other => Some(other.to_string()),
                        }
                    }
                    Ok(None) => None,
                    Err(e) => Some(e.to_string()),
                };
                Self::noted(work, *phone, &r, why);
            }
        }
        match work.failed.values().next() {
            Some(why) => Err(why.clone()),
            None => Ok(()),
        }
    }

    /// Say, for each approved or removed phone, what each node of this computer grants it, or why
    /// not yet.
    pub(super) async fn describe_phones(&self, status: &mut ComputerStatus) {
        let work = self.inner.phones.lock().await;
        self.describe_phones_with(status, &work).await;
    }

    async fn describe_phones_with(&self, status: &mut ComputerStatus, work: &PhoneWork) {
        let computer = &self.inner.defaults.computer.computer;
        let (approvals, personal) = computer.phone_approvals();
        let removed = computer.removed_phones();
        let revision = computer.policy_revision();
        let ready = self.ready_nodes();
        let nodes = self.nodes();
        for shown in &mut status.phones {
            let Some(phone) = approvals
                .iter()
                .map(|(p, _)| p)
                .chain(&removed)
                .find(|p| vox_core::node::link::b32_encode(p) == shown.fingerprint)
                .copied()
            else {
                continue;
            };
            let phone = &phone;
            shown.nodes.clear();
            for info in &nodes {
                let Some(node) = info.fingerprint.filter(|n| n != phone) else {
                    continue;
                };
                let (state, why) = if let Some(why) = work.failed.get(&(*phone, node)) {
                    ("failed", Some(why.clone()))
                } else if shown.removed {
                    // A grouped node has withdrawn it once it applied this policy revision; a
                    // node out of a group, once the pass made it Ready.
                    if ready.iter().any(|r| r.node == node)
                        && (!computer.grouped() || computer.applied(&node, revision))
                    {
                        ("removed", None)
                    } else {
                        (
                            "pending",
                            Some(format!(
                                "withdrawn when the node is Ready and applies computer trust \
                                 (vox node attach {})",
                                info.name
                            )),
                        )
                    }
                } else if personal == Some(node) {
                    (
                        "personal",
                        Some("the node Vox.app is bound to grants the phone nothing".to_owned()),
                    )
                } else if let Some(r) = ready.iter().find(|r| r.node == node) {
                    if r.view.drive.contains(phone) {
                        ("granted", None)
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
                } else {
                    (
                        "pending",
                        Some(format!(
                            "not Ready: applied when the node is made Ready (vox node attach {})",
                            info.name
                        )),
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
