//! A computer's notice to this phone (ADR-057 IO-17), as the embedded node reads it from a room
//! message: the same verified record `vox room read` shows (`PhoneNotice`), for the app's offer
//! to remove that computer's nodes from the phone's own keyring.
use crate::{Message, VoxNode};
use vox_core::node::computer::PhoneNotice;
use vox_core::node::link::{b32_decode, b32_encode};

/// One node a computer's notice names.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ComputerNoticeNode {
    /// Full node fingerprint.
    pub fingerprint: String,
    /// The name its computer gives it.
    pub name: String,
}

/// A computer's signed notice about a phone, read from a room message whose author it names.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ComputerNotice {
    /// The computer's management fingerprint.
    pub computer: String,
    /// The computer's presented name.
    pub computer_name: String,
    /// The phone it is about.
    pub phone: String,
    /// Whether that phone is this node.
    pub for_this_node: bool,
    /// The computer has removed the phone.
    pub removed: bool,
    /// The nodes of that computer and of the computers paired with it.
    pub nodes: Vec<ComputerNoticeNode>,
    /// What a reader is shown; to the phone it is about, the offer to remove those nodes.
    pub said: String,
}

#[uniffi::export]
impl VoxNode {
    /// The computer notice `message` carries, or `None` when it carries none, or one whose
    /// computer signature or posting node does not hold. This node's keyring is not changed.
    #[must_use]
    pub fn computer_notice(&self, message: Message) -> Option<ComputerNotice> {
        let author = b32_decode(&message.author, "author").ok()?;
        let notice = PhoneNotice::read(&message.text, &author)?;
        let me = self.node.view().identity.map(|i| i.fingerprint);
        Some(ComputerNotice {
            computer: b32_encode(&notice.computer),
            computer_name: notice.computer_name.clone(),
            phone: b32_encode(&notice.phone),
            for_this_node: me == Some(notice.phone),
            removed: notice.removed,
            nodes: notice
                .nodes
                .iter()
                .map(|(node, name)| ComputerNoticeNode {
                    fingerprint: b32_encode(node),
                    name: name.clone(),
                })
                .collect(),
            said: notice.line(me.as_ref()),
        })
    }
}
