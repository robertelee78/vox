//! A phone approved on this computer (ADR-057 IO-17, the decider's ruling R23): one computer-level
//! trust relationship between this computer and the phone. The computer's agent nodes, the ones
//! it has and the ones it gets later, grant the phone read and drive; the personal node grants it
//! nothing.
//!
//! Why a record and not the existing per-node grants alone (ADR-052 RG-0): `vox trust add --drive`
//! on each agent node grants the nodes there today, but a node created afterwards would need
//! another approval, which IO-17 rules out. The approval itself must persist so the daemon can
//! grant from every later agent node, and it must say which grants it made, so that the daemon
//! withdraws only those when a node stops being eligible (or the phone is removed, H-16) and never
//! one its person made with `vox trust add`, and its generation orders a stale approval against a
//! fresh one. That is one record per approved phone, replaced in place and bounded by this
//! computer's nodes; no history is kept, so it is no ledger. It is one more field of this
//! computer's existing policy state, applied by the daemon's existing local trust pass; it is not
//! exchanged with paired computers and adds no protocol.
//!
//! Its protection is computer trust's (ADR-035): the login account. The state file is signed by
//! the computer-management key, whose vault has an empty passphrase and is kept in the same file,
//! so any program running under the account can do what the person can.
use super::*;
use serde::{Deserialize, Serialize};

/// What a person is told before approving a phone, in the command's and the app's words alike.
pub const PHONE_POLICY: &str = "Approving a phone lets it read and drive this computer's agent nodes, the ones it has now and the ones it gets later. Drive shows the phone their private Session activity and lets it type into, interrupt and approve those Sessions in the rooms they share. The personal node, the one Vox.app is bound to, grants the phone nothing, and agent nodes still never drive each other. Approving joins no room and copies no passphrase. Like computer trust, this approval is protected by your login account: any program running under it can do what you can.";

/// One approved phone, as this computer keeps it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PhoneApproval {
    /// The name the agent nodes give it in their keyrings.
    pub name: String,
    /// This approval's generation on this computer: a later approval has a larger one.
    pub generation: u64,
    /// The nodes this approval granted, and whether each already held the phone at read before.
    /// A grant its node's person changed since is no longer listed: it is theirs.
    pub granted: BTreeMap<Digest32, bool>,
}

/// Every approval and the last generation given.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Phones {
    generation: u64,
    approved: BTreeMap<Digest32, PhoneApproval>,
}

impl Phones {
    pub(super) fn put(&self, e: &mut Encoder) {
        e.array(2).uint(self.generation).array(self.approved.len());
        for (phone, a) in &self.approved {
            e.array(4)
                .bytes(phone)
                .text(&a.name)
                .uint(a.generation)
                .array(a.granted.len());
            for (node, had_read) in &a.granted {
                e.array(2).bytes(node).uint(u64::from(*had_read));
            }
        }
    }

    pub(super) fn read(d: &mut Decoder<'_>) -> Result<Self> {
        arity(d, 2)?;
        let generation = d.uint()?;
        let mut approved = BTreeMap::new();
        for _ in 0..count(d)? {
            arity(d, 4)?;
            let phone = digest(d)?;
            let name = d.text()?.to_owned();
            let at = d.uint()?;
            let mut granted = BTreeMap::new();
            for _ in 0..count(d)? {
                arity(d, 2)?;
                let node = digest(d)?;
                let had_read = match d.uint()? {
                    0 => false,
                    1 => true,
                    _ => return Err(bad()),
                };
                if granted.insert(node, had_read).is_some() {
                    return Err(bad());
                }
            }
            if !crate::node::presentation::safe_name(&name)
                || at == 0
                || at > generation
                || approved
                    .insert(
                        phone,
                        PhoneApproval {
                            name,
                            generation: at,
                            granted,
                        },
                    )
                    .is_some()
            {
                return Err(bad());
            }
        }
        Ok(Self {
            generation,
            approved,
        })
    }
}

/// One node's part in an approval, as status shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputerPhoneNode {
    /// Full node fingerprint.
    pub node: String,
    /// The node's name on this computer.
    pub name: String,
    /// `granted`, `pending` (not Ready, or not applied yet), `failed`, `declined` (its person
    /// removed the phone or kept it to read) or `personal` (it grants nothing).
    pub state: String,
    /// Why, for anything but a plain grant.
    pub why: Option<String>,
}

/// One approved phone, as status shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputerPhone {
    /// Full node fingerprint of the phone.
    pub fingerprint: String,
    /// The name this computer's agent nodes give it in their keyrings.
    pub name: String,
    /// The approval's generation on this computer.
    pub generation: u64,
    /// Each node of this computer: what it grants the phone, or why not yet.
    #[serde(default)]
    pub nodes: Vec<ComputerPhoneNode>,
}

impl Computer {
    /// Save the person's approval of `phone`. A phone approved already keeps its generation and
    /// the grants it made. Returns the approval's generation.
    ///
    /// # Errors
    /// The name is not a keyring name, or computer storage failed.
    pub fn approve_phone(&self, phone: Digest32, name: &str) -> Result<u64> {
        if !crate::node::presentation::safe_name(name) {
            return Err(Error::Profile(
                "the phone's name must be printable ASCII, without leading or trailing spaces",
            ));
        }
        self.change(|s| {
            if !s.phones.approved.contains_key(&phone) {
                s.phones.generation += 1;
            }
            let next = s.phones.generation;
            let a = s
                .phones
                .approved
                .entry(phone)
                .or_insert_with(|| PhoneApproval {
                    generation: next,
                    ..PhoneApproval::default()
                });
            a.name = name.to_owned();
            Ok(a.generation)
        })
    }

    /// The approvals, and the personal node, which grants them nothing.
    pub fn phone_approvals(&self) -> (Vec<(Digest32, PhoneApproval)>, Option<Digest32>) {
        let s = lock(&self.state);
        (
            s.phones
                .approved
                .iter()
                .map(|(p, a)| (*p, a.clone()))
                .collect(),
            s.selected,
        )
    }

    /// `node` granted `phone` under its approval; `had_read` says it held the phone at read.
    ///
    /// # Errors
    /// Computer storage failed.
    pub fn phone_granted(&self, phone: Digest32, node: Digest32, had_read: bool) -> Result<()> {
        self.change(|s| {
            if let Some(a) = s.phones.approved.get_mut(&phone) {
                a.granted.insert(node, had_read);
            }
            Ok(())
        })
    }

    /// The grant `node` made `phone` was withdrawn, or became its person's.
    ///
    /// # Errors
    /// Computer storage failed.
    pub fn phone_released(&self, phone: Digest32, node: Digest32) -> Result<()> {
        self.change(|s| {
            if let Some(a) = s.phones.approved.get_mut(&phone) {
                a.granted.remove(&node);
            }
            Ok(())
        })
    }

    /// `node`'s person is about to change its keyring entry for `target`: if an approval made
    /// that grant, it is theirs from now on, and no withdrawal touches it. Called BEFORE the
    /// person's keyring save, which does not happen if this fails: a crash between the two leaves
    /// the entry the person was changing as theirs, never the approval's. `writer` is the trust
    /// command's own journal admission, when it holds one; taking another would wait on it.
    ///
    /// # Errors
    /// Computer storage failed.
    pub(crate) fn phone_person_choice(
        &self,
        node: Digest32,
        target: Digest32,
        writer: Option<&ComputerJournalWriter>,
    ) -> Result<()> {
        let ours = lock(&self.state)
            .phones
            .approved
            .get(&target)
            .is_some_and(|a| a.granted.contains_key(&node));
        if !ours {
            return Ok(());
        }
        let release = |s: &mut State| {
            if let Some(a) = s.phones.approved.get_mut(&target) {
                a.granted.remove(&node);
            }
            Ok(())
        };
        match writer {
            Some(writer) => {
                assert!(writer.lease.belongs_to(&self.changes));
                blocking_transaction(|| self.change_durable_under_writer(release, false))
            }
            None => self.change(release),
        }
    }

    /// Settle the record of a grant `node` was asked to make `phone`, which [`Self::phone_granted`]
    /// wrote before asking: with what the grant's own transaction found (`Some(had_read)`), or
    /// with no grant made (`None`: the node kept its person's choice), which takes the record
    /// away. A record its person released meanwhile stays released.
    ///
    /// # Errors
    /// Computer storage failed.
    pub fn phone_grant_settled(
        &self,
        phone: Digest32,
        node: Digest32,
        had_read: Option<bool>,
    ) -> Result<()> {
        self.change(|s| {
            if let Some(a) = s.phones.approved.get_mut(&phone) {
                match had_read {
                    Some(found) => {
                        if let Some(held) = a.granted.get_mut(&node) {
                            *held = found;
                        }
                    }
                    None => {
                        a.granted.remove(&node);
                    }
                }
            }
            Ok(())
        })
    }

    pub(super) fn phones_shown(s: &State) -> Vec<ComputerPhone> {
        s.phones
            .approved
            .iter()
            .map(|(phone, a)| ComputerPhone {
                fingerprint: crate::node::link::b32_encode(phone),
                name: a.name.clone(),
                generation: a.generation,
                nodes: Vec::new(),
            })
            .collect()
    }
}
