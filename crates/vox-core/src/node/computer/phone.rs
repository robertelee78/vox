//! A phone approved on this computer (ADR-057 IO-17): the computer's agent nodes, the ones it has
//! and the ones it gets later, grant it read and drive; the personal node grants it nothing.
//!
//! Why a record and not the existing per-node grants alone (ADR-052 RG-0): `vox trust add --drive`
//! on each agent node grants the nodes there today, but a node created afterwards would need
//! another approval, which IO-17 rules out. The approval itself must persist so the daemon can
//! grant from every later agent node. It is one more field of this computer's existing policy
//! state, applied by the daemon's existing local trust pass; it is not exchanged with paired
//! computers and adds no protocol.
use super::*;
use serde::{Deserialize, Serialize};

/// What a person is told before approving a phone, in the command's and the app's words alike.
pub const PHONE_POLICY: &str = "Approving a phone lets it read and drive this computer's agent nodes, the ones it has now and the ones it gets later. Drive shows the phone their private Session activity and lets it type into, interrupt and approve those Sessions in the rooms they share. The personal node, the one Vox.app is bound to, grants the phone nothing, and agent nodes still never drive each other. Approving joins no room and copies no passphrase.";

/// One approved phone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputerPhone {
    /// Full node fingerprint of the phone.
    pub fingerprint: String,
    /// The name this computer's agent nodes give it in their keyrings.
    pub name: String,
}

impl Computer {
    /// Save the person's approval of `phone`. The caller has refused a node of this computer or
    /// of a paired one: an agent node is never approved as a phone.
    ///
    /// # Errors
    /// The name is not a keyring name, or computer storage failed.
    pub fn approve_phone(&self, phone: Digest32, name: &str) -> Result<()> {
        if !crate::node::presentation::safe_name(name) {
            return Err(Error::Profile(
                "the phone's name must be printable ASCII, without leading or trailing spaces",
            ));
        }
        self.change(|s| {
            s.phones.insert(phone, name.to_owned());
            Ok(())
        })
    }

    /// The approved phones, and the personal node, which grants them nothing.
    pub fn phone_delegation(&self) -> (Vec<(Digest32, String)>, Option<Digest32>) {
        let s = lock(&self.state);
        (
            s.phones.iter().map(|(p, n)| (*p, n.clone())).collect(),
            s.selected,
        )
    }

    pub(super) fn phones_shown(s: &State) -> Vec<ComputerPhone> {
        s.phones
            .iter()
            .map(|(phone, name)| ComputerPhone {
                fingerprint: crate::node::link::b32_encode(phone),
                name: name.clone(),
            })
            .collect()
    }
}
