//! Vox Lucis — Rust TUI client library (ADR-015).
//!
//! The terminal-native client over `vox-core`, linked directly as a Rust crate
//! (no FFI). This library crate holds the presentation-agnostic pieces — the typed
//! core↔UI boundary, the navigation state machine and the ratatui view. The `vox`
//! binary (`main.rs`) wires them to a live terminal and the core.
//!
//! ## Secret-handling contract (binding, ADR-015)
//! Only **rendered/redacted view models** cross into UI types here — decrypted text
//! destined for display, never raw keys, SKDMs, passphrases, the SEK, or
//! `self_seed`, which stay inside `vox-core` secret types. The boundary types in
//! [`viewmodel`] carry no secret material by construction.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Tests may use unwrap/expect/panic for assertions; the allow must come AFTER the
// deny so it wins under the test cfg.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

pub(crate) mod account_client;
pub mod agent_hook;
mod agent_onboarding;
pub mod agent_room;
pub mod agent_send;
pub mod agent_setup;
pub mod anchor_cli;
pub mod app;
pub mod app_cli;
pub mod claude_injector;
pub mod cli;
pub mod client;
pub mod codex_app_server;
pub mod codex_mirror;
pub mod codex_trust;
pub mod computer_cli;
pub mod coord;
pub mod daemon;
pub mod daemon_client;
mod daemon_log;
pub mod daemon_proxy;
#[cfg(target_os = "linux")]
pub(crate) mod daemon_service;
pub mod doctor;
pub mod drive;
pub mod host;
pub mod ident;
pub mod images;
pub mod keychain;
pub mod lan_cli;
pub mod live;
pub mod node_tasks;
pub mod notify;
pub mod omp_fence;
pub(crate) mod omp_identity;
pub mod omp_mirror;
pub(crate) mod omp_watch;
pub mod opencode_mirror;
pub mod ping;
pub mod platform;
pub mod room_ask;
pub mod room_cli;
pub mod room_map;
pub mod room_pause;
pub mod session_cli;
pub mod session_drive_ui;
pub mod session_mirror;
pub mod session_sink;
pub mod setup;
pub mod share_cli;
pub mod shell;
pub mod skill_pack;
pub mod state;
pub mod status_cli;
pub mod theme;
pub mod tunnel_cli;
pub mod ui;
pub mod uninstall;
pub mod update;
pub mod viewmodel;
pub mod wake;
