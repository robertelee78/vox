//! Private component work uses the common retained save slot and its exact publication owner.
use super::*;
use crate::node::channel::{pending_control, pending_retention, pending_upgrade};
use crate::node::store::Store;

type Native = pending_upgrade::Saved;
type Result<T, E = crate::error::Error> = std::result::Result<T, E>;

#[allow(clippy::large_enum_variant)] // One bounded admission capture; avoid allocating each retained save command.
pub(super) enum Work {
    Upgrade {
        finish_initial: bool,
    },
    LegacyMigration,
    Import,
    Expiry,
    ScheduleReplay,
    Admit {
        admission: pending_upgrade::MediaAdmission,
        guard: history_demand::CurrentPrivateGuard,
    },
}

pub(super) enum Saved {
    Upgrade(Box<Native>),
    UpgradeComplete,
    UpgradeWaiting(pending_upgrade::UpgradeWait),
    Migration,
    MigrationSkipped,
    ControlImport,
    PrivateExpiry,
    Imported,
    /// A private drive's expiry, with how many records it removed (RG-13 gives space back).
    Expired {
        pruned: usize,
    },
    ExpiryUnavailable,
    Admitted(Option<crate::node::sessionstream::Expiring>),
}

pub(super) enum NativeKind {
    Upgrade,
    Migration,
    Admission,
}

pub(super) enum Boundary {
    Current {
        guard: history_demand::CurrentPrivateGuard,
        before: bool,
        after: bool,
    },
}
impl Boundary {
    fn check(&self, store: &Store, after_work: bool) -> Result<()> {
        match self {
            Self::Current {
                guard,
                before,
                after,
            } if if after_work { *after } else { *before } => guard.check_native(store),
            _ => Ok(()),
        }
    }
}

pub(super) enum Prepared {
    Native {
        pending: Box<pending_upgrade::PendingUpgrade>,
        kind: NativeKind,
        boundary: Option<Boundary>,
    },
    Import(pending_control::PendingImport),
    Expiry(Box<pending_retention::PendingRetention>),
    Ready {
        saved: Saved,
        boundary: Option<Boundary>,
    },
}
#[allow(clippy::large_enum_variant)] // A single retained native completion owns this modest inline import result.
pub(super) enum Completed {
    Native {
        completed: Box<pending_upgrade::CompletedUpgrade>,
        kind: NativeKind,
    },
    Import(pending_control::CompletedImport),
    Expiry(Box<pending_retention::CompletedRetention>),
    Ready(Result<Saved>),
}

impl Work {
    pub(super) fn prepare(
        self,
        channel: &mut ChannelState,
        store: &Arc<Store>,
        owner: Arc<()>,
        now: crate::time::Ms,
    ) -> Result<Option<Prepared>> {
        let ready = |saved| {
            Some(Prepared::Ready {
                saved,
                boundary: None,
            })
        };
        Ok(match self {
            Self::Upgrade { finish_initial } => {
                match channel.prepare_pending_private_upgrade(store, owner, now, finish_initial)? {
                    pending_upgrade::Preparation::Work(pending) => Some(Prepared::Native {
                        pending,
                        kind: NativeKind::Upgrade,
                        boundary: None,
                    }),
                    pending_upgrade::Preparation::ControlImport => ready(Saved::ControlImport),
                    pending_upgrade::Preparation::PrivateExpiry => ready(Saved::PrivateExpiry),
                    pending_upgrade::Preparation::Waiting(reason) => {
                        ready(Saved::UpgradeWaiting(reason))
                    }
                    pending_upgrade::Preparation::Complete => ready(Saved::UpgradeComplete),
                }
            }
            Self::LegacyMigration => {
                match channel.prepare_pending_legacy_migration(store, owner, now)? {
                    Some(pending) => Some(Prepared::Native {
                        pending,
                        kind: NativeKind::Migration,
                        boundary: None,
                    }),
                    None => ready(Saved::MigrationSkipped),
                }
            }
            Self::Import => match channel.prepare_pending_control_import(store, owner)? {
                Some(pending) => Some(Prepared::Import(pending)),
                None => ready(Saved::Imported),
            },
            Self::Expiry => match channel.prepare_pending_retention(
                store,
                owner,
                pending_retention::Step::PrivateExpiry,
                now,
                now,
            )? {
                Some(pending) => Some(Prepared::Expiry(Box::new(pending))),
                None => ready(Saved::ExpiryUnavailable),
            },
            Self::ScheduleReplay => Some(Prepared::Native {
                pending: channel.prepare_pending_private_replay(store, owner, now)?,
                kind: NativeKind::Upgrade,
                boundary: None,
            }),
            Self::Admit { admission, guard } => Some(Prepared::Native {
                pending: channel.prepare_pending_private_admission(store, owner, admission)?,
                kind: NativeKind::Admission,
                boundary: Some(Boundary::Current {
                    guard,
                    before: true,
                    after: true,
                }),
            }),
        })
    }
}

impl Prepared {
    pub(super) fn run(self, store: &Store) -> Completed {
        match self {
            Self::Native {
                pending,
                kind,
                boundary,
            } => {
                let mut completed = match boundary
                    .as_ref()
                    .map(|boundary| boundary.check(store, false))
                    .transpose()
                {
                    Ok(_) => pending.run(store),
                    Err(error) => pending.refused(error),
                };
                if completed.result.is_ok() {
                    if let Some(boundary) = boundary {
                        if let Err(error) = boundary.check(store, true) {
                            completed.result = Err(error);
                        }
                    }
                }
                Completed::Native {
                    completed: Box::new(completed),
                    kind,
                }
            }
            Self::Import(pending) => Completed::Import(pending.run(store)),
            Self::Expiry(pending) => Completed::Expiry(Box::new(pending.save(store))),
            Self::Ready { saved, boundary } => Completed::Ready(match boundary {
                Some(boundary) => boundary
                    .check(store, false)
                    .and_then(|_| boundary.check(store, true))
                    .map(|_| saved),
                None => Ok(saved),
            }),
        }
    }
}

impl Completed {
    #[cfg(feature = "authority-candidate")]
    pub(super) fn current_sources_changed(&self) -> bool {
        matches!(self, Self::Native { completed, .. }
            if completed.result.as_ref().is_ok_and(|saved| saved.current_sources_changed))
    }

    pub(super) fn can_install(&self, channel: &ChannelState, owner: &Arc<()>) -> bool {
        match self {
            Self::Native { completed, .. } => completed.can_install(channel, owner),
            Self::Import(completed) => completed.can_install(channel, owner),
            Self::Expiry(completed) => completed.can_install(channel, owner),
            Self::Ready(_) => true,
        }
    }
    pub(super) fn take_history_pin(
        &mut self,
    ) -> Option<crate::node::channel::history::PendingHistoryRead> {
        match self {
            Self::Native { completed, .. } => completed.take_history_pin(),
            Self::Import(completed) => completed.take_history_pin(),
            Self::Expiry(completed) => completed.take_history_pin(),
            Self::Ready(_) => None,
        }
    }
    pub(super) fn finish(self, channel: &mut ChannelState, store: &Store) -> Result<Saved> {
        match self {
            Self::Native { completed, kind } => {
                let saved = channel.finish_pending_private_upgrade(*completed)?;
                #[cfg(feature = "authority-candidate")]
                if saved.current_sources_changed {
                    channel.publish_room_snapshot(store);
                }
                native_saved(saved, kind)
            }
            Self::Import(completed) => channel
                .finish_pending_control_import(completed)
                .map(|_| Saved::Imported),
            Self::Expiry(completed) => {
                channel
                    .finish_pending_retention(store, *completed)
                    .map(|installed| Saved::Expired {
                        pruned: installed.pruned,
                    })
            }
            Self::Ready(result) => result,
        }
    }
    pub(super) fn into_result(self) -> Result<Saved> {
        match self {
            Self::Native { completed, kind } => native_saved(completed.result?, kind),
            Self::Import(completed) => completed.result.map(|_| Saved::Imported),
            Self::Expiry(completed) => completed.result.map(|installed| Saved::Expired {
                pruned: installed.pruned,
            }),
            Self::Ready(result) => result,
        }
    }
}
fn native_saved(saved: Native, kind: NativeKind) -> Result<Saved> {
    match kind {
        NativeKind::Upgrade => Ok(Saved::Upgrade(Box::new(saved))),
        NativeKind::Migration => Ok(Saved::Migration),
        NativeKind::Admission => saved
            .admitted
            .map(Saved::Admitted)
            .ok_or(Error::Profile("native private admission receipt missing")),
    }
}

mod continuation;
pub(super) use continuation::{Continuation, ParkedPrivateDrive};
