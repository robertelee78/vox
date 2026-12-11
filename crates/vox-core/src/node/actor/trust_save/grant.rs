//! Ordinary/manual and automatic local keyring changes share one admitted native transaction.
use super::*;

pub(crate) enum GrantChange {
    Trust {
        target: Digest32,
        petname: String,
        capability: Option<Capability>,
    },
    Capability {
        target: Digest32,
        capability: Capability,
    },
    Rename {
        target: Digest32,
        petname: String,
    },
    Local {
        target: Digest32,
        name: String,
        capability: Capability,
        /// The phone approval's generation, for a grant to an approved phone: recorded on the
        /// entry in this same write, with the baseline this write found.
        phone: Option<u64>,
    },
    /// The daemon takes back the drive a phone approval added to a read grant its person made:
    /// only while the entry still names that approval as its origin.
    Narrow {
        target: Digest32,
    },
}
impl GrantChange {
    pub(in crate::node::actor) fn target(&self) -> Digest32 {
        match self {
            Self::Trust { target, .. }
            | Self::Capability { target, .. }
            | Self::Rename { target, .. }
            | Self::Local { target, .. }
            | Self::Narrow { target } => *target,
        }
    }
    pub(in crate::node::actor) fn individual_choice(&self) -> bool {
        matches!(self, Self::Trust { .. } | Self::Capability { .. })
    }
}

pub(crate) struct GrantSaved {
    pub(in crate::node::actor) target: Digest32,
    pub(in crate::node::actor) newly: bool,
}

pub(super) fn run(
    change: GrantChange,
    floor: u64,
    store: &Store,
    signer: &VaultRootSigner,
) -> crate::error::Result<PolicySaved> {
    let mut batch = store.batch()?;
    let (mut trust, loaded) = Keyring::load_at(store, signer)?;
    let target = change.target();
    let was = trust.is_trusted(&target);
    let had_drive = trust.has_drive(&target);
    let capability_only = matches!(
        &change,
        GrantChange::Capability { .. } | GrantChange::Narrow { .. }
    );
    match change {
        GrantChange::Trust {
            petname,
            capability,
            ..
        } => {
            let capability = capability
                .or_else(|| trust.capability(&target))
                .unwrap_or_default();
            let narrowed =
                was && capability == Capability::Read && trust.local_removals().contains(&target);
            trust.trust_as(target, &petname, capability)?;
            if narrowed {
                trust.set_capability(&target, Capability::Read);
            }
        }
        GrantChange::Capability { capability, .. } => {
            if !trust.set_capability(&target, capability) {
                return Err(Error::Profile("identity is not trusted"));
            }
        }
        GrantChange::Rename { petname, .. } => {
            let capability = trust
                .capability(&target)
                .ok_or(Error::Profile("identity is not trusted"))?;
            let narrowed = trust.local_removals().contains(&target);
            // A new name keeps what granted the entry.
            let origin = trust.phone_origin(&target);
            trust.trust_as(target, &petname, capability)?;
            if narrowed {
                trust.set_capability(&target, Capability::Read);
            }
            if let Some((generation, had_read)) = origin {
                trust.set_phone_origin(target, generation, had_read);
            }
        }
        GrantChange::Local {
            name,
            capability,
            phone,
            ..
        } => {
            if !trust.local_history_imported() {
                return Err(Error::Profile("local trust history has not been imported"));
            }
            if trust.local_removals().contains(&target)
                || trust
                    .capability(&target)
                    .is_some_and(|held| held >= capability)
            {
                return Ok(PolicySaved {
                    trust,
                    incarnation: loaded,
                    removed: Vec::new(),
                    changed_drive: Vec::new(),
                    grant: None,
                });
            }
            let name = trust.petname(&target).unwrap_or(&name).to_owned();
            trust.trust_as(target, &name, capability)?;
            if let Some(generation) = phone {
                trust.set_phone_origin(target, generation, was);
            }
        }
        GrantChange::Narrow { .. } => {
            if !trust.has_drive(&target) || trust.phone_origin(&target).is_none() {
                return Ok(PolicySaved {
                    trust,
                    incarnation: loaded,
                    removed: Vec::new(),
                    changed_drive: Vec::new(),
                    grant: None,
                });
            }
            trust.set_capability(&target, Capability::Read);
            trust.forget_local_removal(&target);
        }
    }
    // The stamp and keyring cannot be separated by a crash. Read order and locks only AFTER
    // writer admission; room-held deletion completions cannot be lost to an old replacement map.
    if !was {
        ConsentOrder::queue_policy(&mut batch, signer, &[], &[target], floor)?;
    }
    if !capability_only {
        let mut locks = PendingLocks::load(store, signer)?;
        if locks.forget(&target) {
            locks.queue_save(&mut batch, signer)?;
        }
    }
    let incarnation = Some(trust.queue_save(&mut batch, signer)?);
    batch.commit()?;
    let grant = GrantSaved {
        target,
        newly: !was,
    };
    Ok(PolicySaved {
        trust,
        incarnation,
        removed: Vec::new(),
        changed_drive: vec![(target, had_drive)],
        grant: Some(grant),
    })
}
