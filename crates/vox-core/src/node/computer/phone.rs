//! A phone approved on this computer (ADR-057 IO-17, the decider's ruling R23): one computer-level
//! trust relationship between this computer and the phone. The computer's agent nodes, the ones
//! it has and the ones it gets later, grant the phone read and drive; the personal node grants it
//! nothing.
//!
//! Why a record and not the existing per-node grants alone (ADR-052 RG-0): `vox trust add --drive`
//! on each agent node grants the nodes there today, but a node created afterwards would need
//! another approval, which IO-17 rules out. The approval itself must persist so the daemon can
//! grant from every later agent node; its generation orders a stale approval against a fresh one.
//! It is one more field of this computer's existing policy state: one record per approved phone,
//! replaced in place, no history. It is not exchanged with paired computers and adds no protocol.
//!
//! Which grants an approval made is not kept here but on each node's keyring entry, written in the
//! grant's own keyring transaction (`Keyring::phone_origin`): a record in another store could not
//! be kept in step with the grant through every crash.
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
            e.array(3).bytes(phone).text(&a.name).uint(a.generation);
        }
    }

    pub(super) fn read(d: &mut Decoder<'_>) -> Result<Self> {
        arity(d, 2)?;
        let generation = d.uint()?;
        let mut approved = BTreeMap::new();
        for _ in 0..count(d)? {
            arity(d, 3)?;
            let phone = digest(d)?;
            let name = d.text()?.to_owned();
            let at = d.uint()?;
            if !crate::node::presentation::safe_name(&name)
                || at == 0
                || at > generation
                || approved
                    .insert(
                        phone,
                        PhoneApproval {
                            name,
                            generation: at,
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
    /// Save the person's approval of `phone`. A phone approved already keeps its generation.
    /// Returns the approval's generation.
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
