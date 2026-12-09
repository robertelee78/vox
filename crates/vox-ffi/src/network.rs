//! The phone's network, as the app hears it (ADR-057 IO-4, H-2).
//!
//! iOS lets an app neither read the routing table nor hear its changes, so the embedded node
//! cannot notice a move between Wi-Fi and cellular by itself, nor that its sockets did not survive
//! a suspension. The app hears both (`NWPathMonitor`, the foreground notification) and tells the
//! node, which then recovers as a daemon does on the operating system's own event (ADR-012 N-51).
//! `swift/VoxNetworkObserver.swift`, shipped beside the bindings, is that wiring: an app starts it
//! once its node has started, and does not call [`VoxNode::network_changed`] itself.

use crate::VoxNode;

#[uniffi::export]
impl VoxNode {
    /// **The device's network path changed, or the app came back to the foreground.** Called by
    /// the shipped `VoxNetworkObserver` from `NWPathMonitor` and on each return to the foreground.
    /// The node then lets go of what it learnt of the old path, publishes its current addresses to
    /// its rooms' boards and anchors, closes each connection that no longer answers and dials its
    /// peers again, directly or through a known anchor, without a restart, a rejoin or new trust.
    /// The listener is told the change ([`crate::EventListener::on_notice`]). Calls within half a
    /// second of each other are one change. On macOS and Linux the node hears the operating
    /// system itself, and this changes nothing.
    pub fn network_changed(&self) {
        vox_core::nat::netwatch::path_changed();
    }
}
