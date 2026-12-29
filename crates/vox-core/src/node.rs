//! The node runtime (ADR-016): the layer that composes the core into a running
//! Vox node.
//!
//! M13 (single-device node) lands it in pieces, each complete and tested:
//! - [`paths`] — the ADR-015/016 XDG profile layout (`0700` dirs, `0600` files).
//! - [`store`] — the redb-backed persistent store whose API accepts only
//!   already-sealed artifacts (ADR-010 segments and SEK wraps), so the store never
//!   sees plaintext or a raw key.
//! - [`profile`] — the identity lifecycle: create a native root and seal it in the
//!   ADR-010 identity vault, open, unlock, lock.
//! - [`content`] — the plaintext envelope a message carries (kind, time, text).
//! - [`channel`] — per-channel state: create, open (double-lock), append, render,
//!   all persisted as sealed segments and re-verified on open.
//! - [`api`] — the node's client-agnostic typed boundary: [`api::NodeView`],
//!   [`api::NodeCommand`], [`api::NodeEvent`], [`api::Outcome`]. Every client (the
//!   Rust TUI, the macOS app over UniFFI) projects its own UI model from these;
//!   the node never depends on a UI.
//! - [`actor`] — the [`actor::Node`] actor and its [`actor::NodeHandle`]: one
//!   task owns every secret and is the single writer; commands go in over an
//!   `mpsc` with a per-command reply, the latest view comes out over a `watch`,
//!   and ordered events over an `mpsc` (ADR-016 §"The `Node`").
//!
//! Nothing in this module is a stub: each submodule is a finished, independently
//! useful unit.

pub mod actor;
pub mod agreestream;
pub mod anchor_inventory;
pub mod api;
pub mod app;
pub mod appipc;
pub mod attention;
pub mod card;
pub mod channel;
pub mod circuitstream;
pub mod computer;
pub mod consent_order;
pub mod content;
pub mod coordstream;
pub mod daemonipc;
pub mod decisions;
pub mod drive;
pub mod drive_input;
pub mod ended_rooms;
#[cfg(feature = "authority-candidate")]
pub(crate) mod fence_post;
#[cfg(feature = "authority-candidate")]
pub(crate) mod fencestream;
pub mod folder;
pub mod headless;
pub mod history_budget;
pub(crate) mod history_demand;
pub(crate) mod history_stream;
pub mod ipc;
pub mod joinslots;
pub mod joinstream;
pub mod keypackage;
pub mod lan_request;
pub mod layout;
pub mod link;
pub mod nameipc;
pub mod nearby;
pub mod net;
pub mod network;
pub mod offers;
pub mod open_rooms;
pub mod pairwise_stream;
pub mod passphrase;
pub mod paths;
pub mod peer_book;
pub mod pending_consent;
pub mod pending_lock;
pub mod ports;
pub mod prekeys;
pub mod presence;
pub(crate) mod presentation;
pub mod preview;
pub mod probe;
pub mod profile;
pub mod public_participant;
pub mod pulls;
pub mod resolver;
pub mod retention;
pub mod room_join;
pub mod room_pause;
pub mod seatstream;
pub mod service_reach;
pub mod session_ingress;
pub mod session_view;
pub mod sessions;
pub(crate) mod sessionstream;
pub mod shares;
pub mod snapshot;
pub mod status;
pub mod store;
pub mod syncstream;
pub mod trust;
pub mod tunnel;
pub mod up;
pub mod work_board;

/// A `test-knobs` mutant switch of the ADR-053 MP-11 proofs: whether `name` is set in this
/// process's environment, said on stderr (with `effect`) the first time it is read set. A `vox`
/// built without `test-knobs` reads none and answers false.
#[must_use]
pub fn mp11_mutant(name: &'static str, effect: &'static str) -> bool {
    #[cfg(feature = "test-knobs")]
    {
        static SAID: std::sync::Mutex<Vec<&'static str>> = std::sync::Mutex::new(Vec::new());
        let on = std::env::var_os(name).is_some();
        if on {
            let mut said = SAID
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !said.contains(&name) {
                said.push(name);
                eprintln!("vox: {name} engaged: {effect}");
            }
        }
        on
    }
    #[cfg(not(feature = "test-knobs"))]
    {
        let _ = (name, effect);
        false
    }
}
