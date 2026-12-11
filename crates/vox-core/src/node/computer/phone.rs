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
//! replaced in place, no history.
//!
//! Which grants an approval made is not kept here but on each node's keyring entry, written in the
//! grant's own keyring transaction (`Keyring::phone_origin`): a record in another store could not
//! be kept in step with the grant through every crash.
//!
//! **Remove Phone** (IO-17) on any computer of a group withdraws the approval on every computer
//! of it. The approvals stay local; the removal travels as one more kind of record in the group's
//! existing signed history ("phone"), the history that already carries a computer's removal to
//! every member, to one that was off when it returns, and that no restart or stale roster can
//! take back (ADR-035 CT-16 to CT-18). A removal counts only while its author's membership
//! survives every record not after it, the rule roster records follow. When a computer first
//! holds a removal, it keeps it on its own row for that phone, in the same write: on an approval
//! made before it, here or on any member, by an old state or not, and as a removed row for a
//! phone never approved here, so every computer shows it. The row outlives the group, its
//! retirement and its replacement (ADR-043 CJ-11, CJ-12; ADR-052 RG-8). An approval made after
//! a removal names the removals it came after, so only a fresh approval grants again. Each member
//! applies the removal to its nodes in the keyring write that applies its policy revision, so its
//! signed receipt says it was applied, and the person sees which computers have and which have
//! not.
//!
//! Its protection is computer trust's (ADR-035): the login account. The state file is signed by
//! the computer-management key, whose vault has an empty passphrase and is kept in the same file,
//! so any program running under the account can do what the person can.
use super::*;
use serde::{Deserialize, Serialize};

/// What a person is told before approving a phone, in the command's and the app's words alike.
pub const PHONE_POLICY: &str = "Approving a phone lets it read and drive this computer's agent nodes, the ones it has now and the ones it gets later. Drive shows the phone their private Session activity and lets it type into, interrupt and approve those Sessions in the rooms they share. The personal node, the one Vox.app is bound to, grants the phone nothing, and agent nodes still never drive each other. Approving joins no room and copies no passphrase. Like computer trust, this approval is protected by your login account: any program running under it can do what you can.";

/// What a person is told before removing a phone, in the command's and the app's words alike.
pub const PHONE_REMOVAL: &str = "Removing the phone withdraws its approval on this computer and on every computer paired with it: their nodes take back the read and drive the approval gave it, its drive stops, and the Session keys it held are changed. A grant a node's person gave the phone themselves stays. The phone stays in its rooms until it is removed from them, and what it has already read cannot be recalled. A paired computer that is off applies the removal when it is back, and is shown as pending until then. Only a fresh approval gives the phone access again.";

/// One approved phone, as this computer keeps it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PhoneApproval {
    /// The name the agent nodes give it in their keyrings.
    pub name: String,
    /// This approval's generation on this computer: a later approval has a larger one.
    pub generation: u64,
    /// Remove Phone was confirmed here.
    pub removed: bool,
    /// The group's removals of this phone that this approval came after: they do not retire it.
    pub known: BTreeSet<Digest32>,
    /// The group's removals that retired it, kept until the group's own history says one does
    /// not count (its author was removed first, or at the same time).
    pub removed_by: BTreeSet<Digest32>,
}

impl PhoneApproval {
    /// Removed here, or by a removal in the group that still counts or is no longer in view.
    #[must_use]
    pub fn retired(&self) -> bool {
        self.removed || !self.removed_by.is_empty()
    }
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
            e.array(6)
                .bytes(phone)
                .text(&a.name)
                .uint(a.generation)
                .uint(u64::from(a.removed))
                .array(a.known.len());
            for removal in &a.known {
                e.bytes(removal);
            }
            e.array(a.removed_by.len());
            for removal in &a.removed_by {
                e.bytes(removal);
            }
        }
    }

    pub(super) fn read(d: &mut Decoder<'_>) -> Result<Self> {
        arity(d, 2)?;
        let generation = d.uint()?;
        let mut approved = BTreeMap::new();
        for _ in 0..count(d)? {
            arity(d, 6)?;
            let phone = digest(d)?;
            let name = d.text()?.to_owned();
            let at = d.uint()?;
            let removed = match d.uint()? {
                0 => false,
                1 => true,
                _ => return Err(bad()),
            };
            let mut set = || -> Result<BTreeSet<Digest32>> {
                let mut set = BTreeSet::new();
                for _ in 0..count(d)? {
                    if !set.insert(digest(d)?) {
                        return Err(bad());
                    }
                }
                Ok(set)
            };
            let known = set()?;
            let removed_by = set()?;
            let a = PhoneApproval {
                name,
                generation: at,
                removed,
                known,
                removed_by,
            };
            // A removed row for a phone never approved here has no name and no generation.
            let row = a.retired() && a.name.is_empty() && at == 0;
            if !(row || (crate::node::presentation::safe_name(&a.name) && at != 0))
                || at > generation
                || approved.insert(phone, a).is_some()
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
    /// removed the phone or kept it to read) or `personal` (it grants nothing); for a removed
    /// phone `removed`, `pending` or `failed`.
    pub state: String,
    /// Why, for anything but a plain grant or removal.
    pub why: Option<String>,
}

/// One computer of the group, and whether it has applied a phone's removal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhoneRemovalComputer {
    /// Its presented name.
    pub name: String,
    /// Its full management fingerprint.
    pub fingerprint: String,
    /// Its signed receipt covers the removal; otherwise the removal is pending there.
    pub applied: bool,
}

/// One phone approved on this computer, or removed, as status shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputerPhone {
    /// Full node fingerprint of the phone.
    pub fingerprint: String,
    /// The name this computer's agent nodes give it in their keyrings.
    pub name: String,
    /// The approval's generation on this computer.
    pub generation: u64,
    /// Remove Phone withdrew the approval, here or on a paired computer.
    #[serde(default)]
    pub removed: bool,
    /// Each node of this computer: what it grants the phone, or why not yet.
    #[serde(default)]
    pub nodes: Vec<ComputerPhoneNode>,
    /// For a removed phone, each computer of the group: applied or pending.
    #[serde(default)]
    pub computers: Vec<PhoneRemovalComputer>,
}

impl Computer {
    /// Save the person's approval of `phone`. A phone approved already keeps its generation; one
    /// removed gets a fresh approval, which no removal before it retires. Returns the approval's
    /// generation.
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
            let live = s
                .phones
                .approved
                .get(&phone)
                .filter(|a| !a.retired())
                .is_some();
            if !live {
                s.phones.generation += 1;
                let known = s
                    .phone_removals
                    .iter()
                    .filter(|(p, _)| *p == phone)
                    .map(|(_, removal)| *removal)
                    .collect();
                s.phones.approved.insert(
                    phone,
                    PhoneApproval {
                        name: String::new(),
                        generation: s.phones.generation,
                        removed: false,
                        known,
                        removed_by: BTreeSet::new(),
                    },
                );
            }
            let a = s.phones.approved.get_mut(&phone).ok_or_else(bad)?;
            a.name = name.to_owned();
            Ok(a.generation)
        })
    }

    /// In a group the removal is the group's, whatever this computer approved; out of one it is
    /// this computer's approval's. Returns whether it is the group's.
    fn removal_in(s: &State, local: &Digest32, phone: &Digest32) -> Result<bool> {
        let grouped = s.genesis.is_some() && s.grant(local).is_some();
        if !grouped && !s.phones.approved.contains_key(phone) {
            return Err(Error::Profile(
                "that phone is not approved on this computer",
            ));
        }
        Ok(grouped)
    }

    /// Remove Phone: retire the approval of `phone` here, keeping a removed row even where it
    /// was never approved, and, in a group, on every member, by a signed removal in the group's
    /// history.
    ///
    /// # Errors
    /// Out of a group, the phone is not approved on this computer; or computer storage failed.
    pub fn remove_phone(&self, phone: Digest32) -> Result<()> {
        let local = self.signer.fingerprint();
        self.change(|s| {
            let grouped = Self::removal_in(s, &local, &phone)?;
            s.phones.approved.entry(phone).or_default().removed = true;
            if grouped {
                let mut body = Encoder::new();
                body.array(1).bytes(&phone);
                let event = Control::sign(s, "phone", body.finish(), self.signer.as_ref())?;
                s.retain_roster(event)?;
            }
            Ok(())
        })
    }

    pub(super) fn removed_phones_in(s: &State) -> Vec<Digest32> {
        s.phones
            .approved
            .iter()
            .filter(|(_, a)| a.retired())
            .map(|(phone, _)| *phone)
            .collect()
    }

    /// The approvals in force, and the personal node, which grants them nothing.
    pub fn phone_approvals(&self) -> (Vec<(Digest32, PhoneApproval)>, Option<Digest32>) {
        let s = lock(&self.state);
        (
            s.phones
                .approved
                .iter()
                .filter(|(_, a)| !a.retired())
                .map(|(p, a)| (*p, a.clone()))
                .collect(),
            s.selected,
        )
    }

    /// The phones whose approval here was removed: what any approval of theirs granted is
    /// withdrawn.
    pub fn removed_phones(&self) -> Vec<Digest32> {
        Self::removed_phones_in(&lock(&self.state))
    }

    pub(super) fn phones_shown(
        s: &State,
        applications: &[super::ComputerApplication],
    ) -> Vec<ComputerPhone> {
        s.phones
            .approved
            .iter()
            .map(|(phone, a)| {
                let removed = a.retired();
                ComputerPhone {
                    fingerprint: crate::node::link::b32_encode(phone),
                    name: a.name.clone(),
                    generation: a.generation,
                    removed,
                    nodes: Vec::new(),
                    computers: applications
                        .iter()
                        .filter(|_| removed)
                        .map(|application| PhoneRemovalComputer {
                            name: application.computer.name.clone(),
                            fingerprint: application.computer.fingerprint.clone(),
                            applied: application.confirmed,
                        })
                        .collect(),
                }
            })
            .collect()
    }
}

impl State {
    /// Keep every group removal of a phone on this computer's own row for it: on an approval it
    /// retires, and as a removed row for a phone never approved here. Run in the write that
    /// folds the history, after `phone_removals` follows it, with the records that history
    /// accepted.
    ///
    /// The row follows the history while the history holds the removal: one the history accepts
    /// but no longer counts (`positive`: its author's removal came first, or at the same time,
    /// and arrived later) stops retiring the row, and a removed row that nothing retires any
    /// longer is gone. A removal the history does not hold (it came in a group since retired or
    /// replaced) stays on the row: no history in view can say it does not count, so it outlives
    /// that group (ADR-043 CJ-11, CJ-12; ADR-052 RG-8). Only a fresh approval replaces the row.
    pub(super) fn latch_phone_removals(&mut self, accepted: &BTreeSet<Digest32>) {
        let counted: BTreeSet<Digest32> = self.phone_removals.iter().map(|(_, r)| *r).collect();
        for row in self.phones.approved.values_mut() {
            row.removed_by
                .retain(|removal| !accepted.contains(removal) || counted.contains(removal));
        }
        for (phone, removal) in &self.phone_removals {
            let row = self.phones.approved.entry(*phone).or_default();
            if !row.known.contains(removal) {
                row.removed_by.insert(*removal);
            }
        }
        self.phones
            .approved
            .retain(|_, row| row.generation != 0 || row.retired());
    }
}
