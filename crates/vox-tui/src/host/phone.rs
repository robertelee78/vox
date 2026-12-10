//! A phone approved on this computer (ADR-057 IO-17): the daemon grants it read and drive from
//! every Ready agent node, the ones attached now and the ones attached later. The personal node,
//! the one Vox.app is bound to (`vox computer personal`), grants it nothing.
use super::*;

impl Router {
    /// Save the person's approval of `phone`, then apply it at once. Refuses a node of this
    /// computer or of a paired computer: a phone given drive by every agent node must not be an
    /// agent node itself (ADR-038 FX-3).
    pub(super) async fn approve_phone(&self, phone: &str, name: &str) -> DaemonFrame {
        let management = &self.inner.defaults.computer;
        let phone = match vox_core::node::link::fingerprint_input(phone, "phone fingerprint") {
            Ok(phone) => phone,
            Err(e) => return DaemonFrame::ComputerFailed(e.to_string()),
        };
        if self.nodes().iter().any(|n| n.fingerprint == Some(phone)) {
            return DaemonFrame::ComputerFailed(
                "that fingerprint is a node of this computer, not a phone".into(),
            );
        }
        let shown = vox_core::node::link::b32_encode(&phone);
        let result = management.status().and_then(|status| {
            if status.nodes.iter().any(|n| n.fingerprint == shown) {
                return Err(vox_core::error::Error::Profile(
                    "that fingerprint is a node of a paired computer, not a phone",
                ));
            }
            management.computer.approve_phone(phone, name)?;
            management.status()
        });
        match result {
            Ok(status) => {
                if let Err(why) = self.reconcile_phones().await {
                    eprintln!("vox daemon: phone approval waits: {why}");
                }
                match serde_json::to_string(&status) {
                    Ok(json) => DaemonFrame::ComputerStatus(json),
                    Err(e) => DaemonFrame::ComputerFailed(e.to_string()),
                }
            }
            Err(e) => DaemonFrame::ComputerFailed(e.to_string()),
        }
    }

    /// Every Ready node but the personal one grants each approved phone read and drive. A node
    /// whose person removed the phone, or narrowed it to read, keeps that choice (ADR-031 LT-6).
    /// A node that cannot grant yet does not hold up the others; the first reason is returned.
    pub(super) async fn reconcile_phones(&self) -> Result<(), String> {
        let (phones, personal) = self.inner.defaults.computer.computer.phone_delegation();
        if phones.is_empty() {
            return Ok(());
        }
        let mut first = Ok(());
        for (name, handle) in self.attached_handles() {
            let view = handle.view();
            if view.locked || view.locking {
                continue;
            }
            let Some(node) = view.identity.as_ref().map(|i| i.fingerprint) else {
                continue;
            };
            if personal == Some(node) {
                continue;
            }
            for (phone, phone_name) in &phones {
                if *phone == node || view.drive.contains(phone) {
                    continue;
                }
                let removed = match handle.local_trust_blacklist().await {
                    Ok(Some(removed)) => removed,
                    Ok(None) => continue,
                    Err(e) => {
                        first = first.and(Err(format!("{name}: {e}")));
                        continue;
                    }
                };
                if removed.contains(phone) {
                    continue;
                }
                match handle.trust_phone(*phone, phone_name.clone()).await {
                    Outcome::Done | Outcome::TrustedKeyPending => {}
                    other => {
                        first =
                            first.and(Err(format!("{name} could not trust {phone_name}: {other}")));
                    }
                }
            }
        }
        first
    }
}
