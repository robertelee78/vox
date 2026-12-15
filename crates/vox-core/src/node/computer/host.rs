//! A computer as hosted by the program that runs its nodes (ADR-057 amendment 3, H-35): the
//! daemon, which runs many nodes, or an app that embeds one node. Starting the computer's
//! management role, the follower that keeps every hosted node's trust current, and the requests
//! that act on hosted nodes live here, so every host runs one copy.
//!
//! What a host supplies: the account and this computer's name ([`ComputerHost::start`]); each
//! node's Ready step, published through [`ComputerHost::publish`] so that a node is Ready only
//! once its startup computer trust is settled, and [`ComputerHost::settle`] between tries; each
//! node once it is not ([`ComputerHost::detached`]); a word when the set of its nodes moved
//! ([`ComputerHost::roster_moved`]); and [`ComputerHost::stop`] when it stops.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::{broadcast, watch};

use super::{
    lock, Computer, ComputerChange, ComputerPolicyTarget, ComputerStatus, Management,
    RemovalProgress, RemovalRoom,
};
use crate::hash::Digest32;
use crate::nat::bootstrap::BootstrapSet;
use crate::node::actor::{NodeHandle, PolicySupersession};
use crate::node::paths::{Account, NodeName};
use crate::node::presence::NetPresence;

/// One computer's management role and the nodes its host runs. Cloning shares it.
#[derive(Clone)]
pub struct ComputerHost {
    inner: Arc<Hosting>,
}

struct Hosting {
    management: Arc<Management>,
    rt: tokio::runtime::Handle,
    /// Every Ready node. The host changes it in the same step that changes its own record of
    /// the node, so a replacement attachment never inherits an earlier one's result.
    nodes: Mutex<BTreeMap<NodeName, Hosted>>,
    /// Marked when the set of the host's nodes moved.
    roster: watch::Sender<()>,
    /// Numbers both attachments and reconciliation passes.
    next: AtomicU64,
    stopping: AtomicBool,
    /// The detach mutant's retained flights: kept, never superseded, as it asks.
    #[cfg(feature = "test-knobs")]
    kept_for_proof: Mutex<Vec<Flight>>,
}

struct Hosted {
    handle: NodeHandle,
    /// Which attachment this is: a result meant for an earlier one changes nothing.
    attachment: u64,
    identity: Option<Digest32>,
    /// Exact policy target and pass currently reconciling this attachment. Dropping it
    /// supersedes the actor future on policy movement, detach, or stop; elapsed time never does.
    flight: Option<Flight>,
    /// Dropped when the node detaches: a request waiting on it stops waiting.
    gone: watch::Sender<bool>,
}

struct Flight {
    target: ComputerPolicyTarget,
    pass: u64,
    superseded: Arc<PolicySupersession>,
}

impl Drop for Flight {
    fn drop(&mut self) {
        self.superseded.retire();
    }
}

impl ComputerHost {
    /// Start this account's computer: [`open`](Self::open) it, then [`manage`](Self::manage)
    /// it. The host's nodes bind to the presence returned. An error is said in the words the
    /// daemon has always used.
    ///
    /// # Errors
    /// As [`open`](Self::open) and [`manage`](Self::manage).
    pub fn start(
        rt: &tokio::runtime::Handle,
        account: &Account,
        name: &str,
        listen: std::net::SocketAddr,
        anchors: BootstrapSet,
        say: impl Fn(&str),
    ) -> Result<(Self, Arc<NetPresence>), String> {
        let (computer, presence) = Self::open(rt, account, name, listen, say)?;
        Ok((Self::manage(rt, computer, &presence, anchors)?, presence))
    }

    /// Open this account's computer without its management role: bind its one presence on
    /// `listen` (on the account's kept port when `listen` asks for any), with the relay limits of
    /// the account's daemon config, and open the computer as `name` (the name is recorded only
    /// when this creates the computer). `say` is given what is said once at start. A node spawned
    /// with the computer and bound to the presence can unlock before the role starts.
    ///
    /// # Errors
    /// The relay limits cannot be read, the presence cannot bind, or the computer cannot open.
    pub fn open(
        rt: &tokio::runtime::Handle,
        account: &Account,
        name: &str,
        listen: std::net::SocketAddr,
        say: impl Fn(&str),
    ) -> Result<(Arc<Computer>, Arc<NetPresence>), String> {
        let limits = crate::node::circuitstream::RelayLimits::read(&account.daemon_config_file())?;
        let presence = {
            let _runtime = rt.enter();
            let (shared, moved) = NetPresence::bind_kept(listen, &account.port_file(), None)
                .map_err(|e| format!("listen on {listen}: {e}"))?;
            if let Some(moved) = moved {
                say(&moved);
            }
            NetPresence::start(shared)
        };
        presence.ledger().set_limits(limits);
        // Said once, at start, where this machine's network changes cannot be heard (ADR-012
        // N-49).
        if let Some(why) = presence.unwatched() {
            say(&format!(
                "{why}; a move to another network is noticed only when a peer is lost"
            ));
        }
        let computer =
            Computer::open(account, name).map_err(|e| format!("computer identity: {e}"))?;
        Ok((computer, presence))
    }

    /// Start the management role of the `computer` [`open`](Self::open) gave, on its
    /// `presence`, and follow its nodes' trust.
    ///
    /// # Errors
    /// The management role could not start.
    pub fn manage(
        rt: &tokio::runtime::Handle,
        computer: Arc<Computer>,
        presence: &Arc<NetPresence>,
        anchors: BootstrapSet,
    ) -> Result<Self, String> {
        let management = {
            let _runtime = rt.enter();
            Management::start(computer, Arc::clone(presence), anchors)
                .map_err(|e| format!("computer management: {e}"))?
        };
        Ok(Self::follow(management, rt.clone()))
    }

    /// The management role: pairing, review, approval, removal, status.
    #[must_use]
    pub fn management(&self) -> &Arc<Management> {
        &self.inner.management
    }

    /// `node` is Ready as `handle`, with `identity`: called in [`publish`](Self::publish).
    fn attached(&self, node: NodeName, handle: NodeHandle, identity: Option<Digest32>) {
        let attachment = self.inner.next.fetch_add(1, Ordering::Relaxed);
        lock(&self.inner.nodes).insert(
            node,
            Hosted {
                handle,
                attachment,
                identity,
                flight: None,
                gone: watch::channel(false).0,
            },
        );
    }

    /// Between two tries of a node's Ready step ([`publish`](Self::publish) gave `None`): the node
    /// reconciles its startup computer trust from `deadline`, the boundary its unlock exposed
    /// with its identity (`NodeHandle::startup_computer_boundary`), and the host tries again.
    ///
    /// # Errors
    /// The node's startup computer trust could not settle, in the words the daemon has always
    /// used: the host is to stop the node.
    pub async fn settle(
        &self,
        handle: &NodeHandle,
        deadline: std::time::Instant,
    ) -> Result<(), String> {
        handle
            .reconcile_computer_startup(deadline)
            .await
            .map_err(|error| format!("its startup computer trust did not settle: {error}"))
    }

    /// Run the host's Ready publication `publish` for `node` only while the node's startup
    /// computer trust is settled for `identity` (`None` when it is not), and attach the node to
    /// this computer in the same step once `publish` succeeded. The host holds whatever fences
    /// its own record of the node around this call.
    pub fn publish<T, E>(
        &self,
        node: &NodeName,
        handle: &NodeHandle,
        identity: Digest32,
        publish: impl FnOnce() -> Result<T, E>,
    ) -> Option<Result<T, E>> {
        handle.with_computer_application_settled(identity, || {
            let published = publish();
            if published.is_ok() {
                self.attached(node.clone(), handle.clone(), Some(identity));
            }
            published
        })
    }

    /// `node` is no longer Ready. Call it in the step that retires the node's attachment, before
    /// any replacement can attach; [`roster_moved`](Self::roster_moved) follows once its folder
    /// is as it is to stay.
    pub fn detached(&self, node: &NodeName) {
        let mut nodes = lock(&self.inner.nodes);
        let Some(mut hosted) = nodes.remove(node) else {
            return;
        };
        // Lifecycle supersession belongs to this transition, not later actor cleanup. Drop the
        // exact owned flight now so its guard cannot keep publishing while the host's detach
        // waits for other work. The same lock fences every pending-result writer and prevents a
        // replacement attachment from acquiring status that this could erase.
        #[cfg(feature = "test-knobs")]
        if hosted.flight.as_ref().is_some_and(|flight| {
            self.inner
                .management
                .keep_detach_reconciliation_for_proof(node.as_str(), flight.target)
                && hosted.handle.computer_current()
        }) {
            lock(&self.inner.kept_for_proof).extend(hosted.flight.take());
            return;
        }
        drop(hosted.flight.take());
        self.inner.management.node_detached(node.as_str());
    }

    /// The set of the host's nodes moved: one attached, or one detached and its folder settled.
    /// A rename's detach is not one: the folder moved at once, and the attach under its new
    /// name renames the node's binding in place.
    pub fn roster_moved(&self) {
        self.inner.roster.send_replace(());
    }

    /// The host is stopping: the follower runs no further pass, and ends now, letting go of
    /// the management role.
    pub fn stop(&self) {
        self.inner.stopping.store(true, Ordering::SeqCst);
        self.inner.roster.send_replace(());
    }

    /// Reconcile the host's nodes with computer trust on change, and on no timer (ADR-038
    /// FX-28): when the policy revision moves (a change made here, or a merged exchange that
    /// moved it), and when a node attaches or detaches. Endpoint movement records transport
    /// reach for the other computers without starting another node-application clock. Measured
    /// before this (2026-10-20, the decider's daemon): a 1 s tick re-derived every node's
    /// binding, an ML-DSA verification of every management event, with nothing changed.
    fn follow(management: Arc<Management>, rt: tokio::runtime::Handle) -> Self {
        let (roster, mut roster_moves) = watch::channel(());
        let host = Self {
            inner: Arc::new(Hosting {
                management: Arc::clone(&management),
                rt: rt.clone(),
                nodes: Mutex::default(),
                roster,
                next: AtomicU64::new(1),
                stopping: AtomicBool::new(false),
                #[cfg(feature = "test-knobs")]
                kept_for_proof: Mutex::default(),
            }),
        };
        let weak = Arc::downgrade(&host.inner);
        let mut policy = management.computer.changes();
        let mut endpoints = management.endpoint_changes();
        rt.spawn(async move {
            // Start is the first cause. Every later pass carries the deadline of the event that
            // caused it; a remote merge does not get a new reconciliation clock.
            let mut change = ComputerChange::now(management.computer.policy_target());
            let mut advertised = endpoints.borrow_and_update().clone();
            loop {
                let Some(inner) = weak.upgrade() else {
                    return;
                };
                if inner.stopping.load(Ordering::Relaxed) {
                    return;
                }
                ComputerHost { inner }.reconcile(change).await;
                change = tokio::select! {
                    moved = policy.recv() => {
                        match moved {
                            Ok(event) => event,
                            Err(broadcast::error::RecvError::Lagged(_)) => {
                                // A missed earlier event may already be at its bound; never
                                // replace it with a later five-second window.
                                let now = std::time::Instant::now();
                                ComputerChange::at(management.computer.policy_target(), now, now)
                            }
                            Err(broadcast::error::RecvError::Closed) => return,
                        }
                    }
                    moved = endpoints.changed() => {
                        if moved.is_err() {
                            return;
                        }
                        let now = endpoints.borrow_and_update().clone();
                        if now == advertised {
                            continue;
                        }
                        advertised = now;
                        if let Err(error) = management.record_reach() {
                            eprintln!("vox daemon: computer reach update pending: {error}");
                        }
                        continue;
                    }
                    roster = roster_moves.changed() => {
                        if roster.is_err() {
                            return;
                        }
                        // Attaching owns a new attachment's startup boundary. Updating the
                        // roster must not renew an older attached node's policy deadline; any
                        // actual roster policy change arrives through `policy` above.
                        change
                    }
                };
            }
        });
        host
    }

    /// One reconciliation pass: the roster follows the nodes on disk, and every attached node
    /// that is behind the policy derives its binding and applies its keyring on a task of its
    /// own. The causal deadline records a public historical miss but never discards
    /// same-current work; exact policy movement or attachment lifecycle supersedes it. Each
    /// successful task records the application receipt. The pass itself waits for none of them,
    /// so a revision arriving meanwhile starts its own pass at once and a stuck node holds
    /// nothing but itself. A current node is not asked; an unfinished or failed one is said in
    /// status and remains attached but non-authoritative. `Computer::policy_current` and
    /// synchronously invalidated reacher gates fail its old projection closed until the
    /// accepted application completes.
    async fn reconcile(&self, change: ComputerChange) {
        let management = Arc::clone(&self.inner.management);
        let revision = change.revision();
        let target = change.target();
        let deadline = change.apply_deadline();
        if management.computer.binding_group().is_none() && !management.computer.grouped() {
            return;
        }
        if let Err(e) = management.computer.ensure_roster() {
            eprintln!("vox daemon: computer roster pending: {e}");
            return;
        }
        if let Err(e) = management.computer.retire_absent_local_nodes() {
            eprintln!("vox daemon: computer roster pending: {e}");
            return;
        }
        let mut pending = Vec::new();
        let mut behind = Vec::new();
        let pass = self.inner.next.fetch_add(1, Ordering::Relaxed);
        let attached: Vec<_> = lock(&self.inner.nodes)
            .iter()
            .map(|(name, hosted)| {
                (
                    name.clone(),
                    hosted.handle.clone(),
                    hosted.attachment,
                    hosted.identity,
                )
            })
            .collect();
        for (_, handle, _, _) in &attached {
            let handle = handle.clone();
            self.inner.rt.spawn(async move {
                if let Err(error) = handle.capture_computer_removals().await {
                    eprintln!("vox daemon: computer room review pending: {error}");
                }
            });
        }
        let mut names: BTreeSet<NodeName> = management
            .computer
            .account
            .nodes_on_disk()
            .into_iter()
            .collect();
        names.extend(attached.iter().map(|(name, ..)| name.clone()));
        for name in names {
            let Some((_, handle, attachment, identity)) =
                attached.iter().find(|(attached, ..)| *attached == name)
            else {
                pending.push(format!(
                    "{name}: make this node Ready to apply computer trust"
                ));
                continue;
            };
            if handle.computer_current() {
                continue;
            }
            let Some(identity) = identity else {
                pending.push(format!(
                    "{name}: the Ready actor has no authenticated identity for computer trust"
                ));
                continue;
            };
            behind.push((name, handle.clone(), *attachment, *identity));
        }
        management.pending_nodes(pending);
        if behind.is_empty() {
            if let Err(e) = management.record_application() {
                eprintln!("vox daemon: computer trust application pending: {e}");
            }
            return;
        }
        let claimed: Vec<_> = {
            let mut nodes = lock(&self.inner.nodes);
            behind
                .into_iter()
                .filter_map(|(name, handle, attachment, identity)| {
                    let hosted = nodes.get_mut(&name)?;
                    if hosted.attachment != attachment {
                        return None;
                    }
                    if hosted
                        .flight
                        .as_ref()
                        .is_some_and(|flight| flight.target == target)
                    {
                        return None;
                    }
                    let superseded = Arc::new(PolicySupersession::default());
                    hosted.flight = Some(Flight {
                        target,
                        pass,
                        superseded: Arc::clone(&superseded),
                    });
                    Some((name, handle, attachment, identity, superseded))
                })
                .collect()
        };
        for (name, handle, attachment, identity, superseded) in claimed {
            let host = self.clone();
            let management = Arc::clone(&management);
            self.inner.rt.spawn(async move {
                let application = handle.reconcile_computer_current(change, Arc::clone(&superseded));
                tokio::pin!(application);
                let outcome = tokio::select! {
                    biased;
                    result = &mut application => result,
                    () = tokio::time::sleep_until(deadline.into()) => {
                        host.mark_late(&name, attachment, identity, change, pass);
                        application.await
                    }
                }
                .map_err(|error| error.to_string());
                match outcome {
                    Ok(()) => {
                        if !host.finish(&name, attachment, target, pass, None) {
                            return;
                        }
                        if let Err(e) = management.record_application() {
                            eprintln!("vox daemon: computer trust application pending: {e}");
                        }
                    }
                    Err(why) => {
                        // The actor can durably settle its exact keyring before later room
                        // maintenance reports a fault. That fault belongs in the log, but must
                        // not leave the already-current Computer application pending forever:
                        // later follower passes deliberately skip a current actor. The finish
                        // fence below still requires this exact target, attachment and pass, so
                        // a node already current only for a newer target cannot complete this
                        // one.
                        let applied = handle.computer_current();
                        if !host.finish(
                            &name,
                            attachment,
                            target,
                            pass,
                            (!applied).then_some(why.as_str()),
                        ) {
                            return;
                        }
                        if applied {
                            eprintln!(
                                "vox daemon: node {name} applied computer trust revision {revision}; its ancillary room reconciliation reported: {why}"
                            );
                            if let Err(e) = management.record_application() {
                                eprintln!("vox daemon: computer trust application pending: {e}");
                            }
                        } else {
                            eprintln!(
                                "vox daemon: node {name} computer trust reconciliation at revision {revision} failed: {why}"
                            );
                        }
                    }
                }
            });
        }
    }

    /// Whether `node` is still `attachment` and still owns exactly this `target` and `pass`.
    fn owns(
        nodes: &BTreeMap<NodeName, Hosted>,
        node: &NodeName,
        attachment: u64,
        target: ComputerPolicyTarget,
        pass: u64,
    ) -> bool {
        nodes.get(node).is_some_and(|hosted| {
            hosted.attachment == attachment
                && hosted
                    .flight
                    .as_ref()
                    .is_some_and(|flight| flight.target == target && flight.pass == pass)
        })
    }

    fn mark_late(
        &self,
        node: &NodeName,
        attachment: u64,
        identity: Digest32,
        change: ComputerChange,
        pass: u64,
    ) {
        if !Self::owns(
            &lock(&self.inner.nodes),
            node,
            attachment,
            change.target(),
            pass,
        ) {
            return;
        }
        let management = &self.inner.management;
        let words = match management
            .computer
            .record_application_miss(identity, change)
        {
            Ok(true) => format!(
                "computer trust revision {} missed its local application boundary; the accepted application is still running",
                change.revision()
            ),
            Ok(false) => return,
            Err(error) => format!("computer trust lateness could not be recorded: {error}"),
        };
        // Keep pass ownership through the synchronous status write. Target-tagging
        // independently keeps a later durable policy from displaying these words.
        let nodes = lock(&self.inner.nodes);
        if Self::owns(&nodes, node, attachment, change.target(), pass) {
            management.node_pending(node.as_str(), change.target(), &words);
        }
    }

    fn finish(
        &self,
        node: &NodeName,
        attachment: u64,
        target: ComputerPolicyTarget,
        pass: u64,
        failure: Option<&str>,
    ) -> bool {
        let mut nodes = lock(&self.inner.nodes);
        let management = &self.inner.management;
        if management.computer.policy_target() != target
            || !Self::owns(&nodes, node, attachment, target, pass)
        {
            return false;
        }
        // Ownership and its status update share this lock. Checking, unlocking and only then
        // updating allowed an earlier pass to overwrite a newer result.
        if let Some(hosted) = nodes.get_mut(node) {
            hosted.flight = None;
        }
        match failure {
            Some(why) => management.node_pending(node.as_str(), target, why),
            None => management.node_applied(node.as_str()),
        }
        true
    }

    /// The rooms a removal of `target` acts on, as every unlocked node sees them, preferring the
    /// row a room's own member can carry out; and the nodes that were checked.
    ///
    /// # Errors
    /// `target` is not a computer fingerprint, or a node could not say its rooms.
    pub async fn review_removal(
        &self,
        target: &str,
    ) -> Result<(Vec<RemovalRoom>, Vec<Digest32>), String> {
        let target = crate::node::link::fingerprint_input(target, "computer fingerprint")
            .map_err(|error| error.to_string())?;
        let targets = self
            .inner
            .management
            .computer
            .nodes_of_computer(target)
            .map_err(|error| error.to_string())?;
        let handles: Vec<_> = lock(&self.inner.nodes)
            .values()
            .filter(|hosted| !hosted.handle.view().locked)
            .map(|hosted| hosted.handle.clone())
            .collect();
        let mut selected = BTreeMap::new();
        let mut checked = Vec::new();
        for handle in handles {
            let (node, rows) = handle.computer_removal_rooms(&targets).await?;
            checked.push(node);
            for row in rows {
                let key = (row.room, row.member);
                match selected.entry(key) {
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        entry.insert(row);
                    }
                    std::collections::btree_map::Entry::Occupied(mut entry) => {
                        if entry.get().command_node != entry.get().local_node
                            && row.command_node == row.local_node
                        {
                            entry.insert(row);
                        }
                    }
                }
            }
        }
        let mut rows: Vec<_> = selected.into_values().collect();
        rows.sort();
        Ok((rows, checked))
    }

    /// Name, in a status's unfinished `removal`, the node that can now carry out each room row
    /// that had none.
    pub async fn name_removal_commands(&self, removal: &mut RemovalProgress) {
        if !removal
            .pending
            .iter()
            .any(|row| row.command_node == [0; 32])
        {
            return;
        }
        let Ok((current, _)) = self.review_removal(&removal.computer).await else {
            return;
        };
        for row in &mut removal.pending {
            if row.command_node != [0; 32] {
                continue;
            }
            if let Some(open) = current.iter().find(|open| {
                open.room == row.room && open.member == row.member && open.command_node != [0; 32]
            }) {
                row.command_node = open.command_node;
            }
        }
    }

    /// Remove `computer`. With no `frontier`, only review: the status, with the rooms the
    /// removal acts on. Otherwise remove it as the person reviewed it, `rooms` being the rooms
    /// they saw, kept or not as `keep_rooms` says.
    ///
    /// # Errors
    /// The review or the removal failed, or the rooms changed since they were reviewed.
    pub async fn remove(
        &self,
        computer: &str,
        frontier: &str,
        keep_rooms: bool,
        rooms: Option<&[RemovalRoom]>,
    ) -> Result<ComputerStatus, String> {
        let (current, checked) = self.review_removal(computer).await?;
        let management = &self.inner.management;
        if frontier.is_empty() {
            let mut status = management.status().map_err(|error| error.to_string())?;
            status.removal_rooms = current;
            return Ok(status);
        }
        if rooms.is_some_and(|review| review != current.as_slice()) {
            return Err("the rooms changed since you reviewed them; review again".into());
        }
        management
            .remove(computer, frontier, keep_rooms, &current, &checked)
            .map_err(|error| error.to_string())
    }

    /// Choose the Ready node `node` as this computer's personal node once it has applied the
    /// current policy, or choose none when `node` is empty.
    ///
    /// # Errors
    /// The node is not Ready, has no identity, stopped or changed meanwhile, or could not apply
    /// the policy, or the selection could not be saved.
    pub async fn select_personal(&self, node: &str) -> Result<ComputerStatus, String> {
        let management = &self.inner.management;
        let selected = if node.is_empty() {
            None
        } else {
            // Retain this exact attachment, not a same-name replacement that may appear while
            // its accepted policy application is still completing.
            let accepted = lock(&self.inner.nodes)
                .iter()
                .find(|(name, _)| name.as_str() == node)
                .map(|(name, hosted)| {
                    (
                        name.clone(),
                        hosted.handle.clone(),
                        hosted.attachment,
                        hosted.identity,
                        hosted.gone.subscribe(),
                    )
                });
            let Some((name, handle, attachment, identity, mut gone)) = accepted else {
                return Err(
                    "make the selected node Ready before choosing it as the personal node".into(),
                );
            };
            let Some(identity) = identity else {
                return Err("the selected node has no authenticated identity".into());
            };
            let superseded = Arc::new(PolicySupersession::default());
            let application = handle.reconcile_computer(Arc::clone(&superseded));
            tokio::pin!(application);
            let result = tokio::select! {
                biased;
                _ = gone.wait_for(|gone| *gone) => {
                    superseded.retire();
                    return Err("the selected node stopped; choose it again when Ready".into());
                },
                result = &mut application => result,
            };
            result.map_err(|error| error.to_string())?;
            let same_attachment = lock(&self.inner.nodes).get(&name).is_some_and(|hosted| {
                hosted.attachment == attachment && hosted.identity == Some(identity)
            });
            if !same_attachment {
                superseded.retire();
                return Err("the selected node changed; choose it again when Ready".into());
            }
            Some(identity)
        };
        management
            .computer
            .select_personal(selected, node)
            .and_then(|()| management.status())
            .map_err(|error| error.to_string())
    }
}
