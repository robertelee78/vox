//! Departure uses the authored control kernel; only its matching owner installs the receipt.
use super::*;

pub(crate) enum Prepared {
    Append(Box<PendingText>, bool),
    Unchanged(Unchanged),
}

pub(crate) struct Unchanged {
    owner: Arc<()>,
    room: Digest32,
    epoch: u64,
    needs_ack: bool,
    pin: Option<history::PendingHistoryRead>,
    /// The room ended before this leave was admitted: no departure is signed.
    ended: bool,
}

pub(crate) enum Saved {
    Installed(Departure),
    /// The room had ended by the time the departure would have been signed: the leave takes
    /// the ended room's path (ADR-049 LE-7), with no departure.
    Ended,
    Detached,
}

pub(crate) struct Departure {
    pub(crate) generation: u64,
    pub(crate) needs_ack: bool,
    pub(crate) epoch: u64,
}

pub(crate) enum Completed {
    Append(Box<CompletedText>, bool),
    Unchanged(Unchanged),
}

impl ChannelState {
    /// The exact shared-publication/capacity owner that can refuse Leave before
    /// any departure is prepared. Other eligibility errors are not busy states.
    pub(crate) fn leave_publication_busy(
        &self,
        store: &Store,
        now: crate::time::Ms,
    ) -> Result<bool> {
        if self.has_left(&self.me()) || self.ended(now.get()).is_some() {
            return self.history_publication_busy(store);
        }
        match self.ensure_local_append_available_mode(store, false, false) {
            Ok(()) => Ok(false),
            Err(Error::Profile("room publication is busy; retry this operation")) => Ok(true),
            Err(error) => Err(error),
        }
    }

    pub(crate) fn prepare_pending_leave(
        &mut self,
        store: &Arc<Store>,
        owner: Arc<()>,
        now: crate::time::Ms,
    ) -> Result<Option<Prepared>> {
        // Capture before authoring Presence(false), which itself leaves fold work.
        // A known removal already excludes us; peers cannot owe its departure an ack.
        let removed = governance::removal_generation(store, &self.channel_id)? != 0
            && self.is_member_removed(store, &self.me())?;
        let needs_ack = !removed && self.members().into_iter().any(|member| member != self.me());
        // A verified newer admission makes the old final Presence(false) a prior leave,
        // not this request's departure. Recovery must finish before signing a new one.
        let left = self.has_left(&self.me());
        // **An End applied before the departure is admitted is never appended over** (ADR-049
        // LE-7): checked here, under the room lock that admits the departure. From the
        // reservation below until the departure is installed, history publication refuses
        // (`post_pending`), so no End can apply in between: an End this copy holds beside
        // its departure arrived after it (ADR-023 RL-8.2's "already left").
        let ended = !left && self.ended(now.get()).is_some();
        if left || ended {
            let pin = self.reserve_pending_write(store, Arc::clone(&owner))?;
            return Ok(Some(Prepared::Unchanged(Unchanged {
                owner,
                room: self.channel_id,
                epoch: self.epoch,
                needs_ack,
                pin: Some(pin),
                ended,
            })));
        }
        self.require_legacy_current(store)?;
        self.ensure_local_append_available_mode(store, false, false)?;
        self.ensure_governance_append_eligible_by(store, &self.me(), false, false)?;
        let sparse = self.uses_sparse_history(store)?;
        let pending = self.prepare_pending_append(
            store,
            self.me(),
            owner,
            now.get(),
            now.get(),
            sparse,
            Vec::new(),
            None,
        )?;
        Ok(Some(Prepared::Append(Box::new(pending), needs_ack)))
    }
}

impl Prepared {
    pub(crate) fn run(self, store: &Store, signer: &dyn RootSigner) -> Completed {
        let (mut pending, needs_ack) = match self {
            Self::Unchanged(unchanged) => return Completed::Unchanged(unchanged),
            Self::Append(pending, needs_ack) => (pending, needs_ack),
        };
        let result = (|| {
            let presence = crate::governance::presence::Presence::build(
                signer,
                &pending.room,
                pending.epoch,
                false,
                pending.sender.chain_id(),
            )?;
            let now = crate::time::Ms(pending.now_millis);
            pending
                .append_control_owned(
                    store,
                    signer,
                    presence.to_wire(),
                    EntryKind::Governance,
                    SignedEntryKind::Governance,
                    now,
                )
                .map(|hash| super::Saved::Governance(Some(hash)))
        })();
        Completed::Append(Box::new(pending.complete_control(result)), needs_ack)
    }
}

impl Completed {
    pub(crate) fn can_install(&self, channel: &ChannelState, owner: &Arc<()>) -> bool {
        match self {
            Self::Append(completed, _) => {
                completed.can_install(channel, owner)
                    && completed.pending.as_ref().is_some_and(|pending| {
                        pending.room == channel.channel_id && pending.epoch == channel.epoch
                    })
            }
            Self::Unchanged(unchanged) => {
                Arc::ptr_eq(&unchanged.owner, owner)
                    && unchanged.room == channel.channel_id
                    && unchanged.epoch == channel.epoch
                    && channel
                        .pending_text
                        .as_ref()
                        .is_some_and(|current| Arc::ptr_eq(current, owner))
            }
        }
    }
    pub(crate) fn take_history_pin(&mut self) -> Option<history::PendingHistoryRead> {
        match self {
            Self::Append(completed, _) => completed.take_history_pin(),
            Self::Unchanged(unchanged) => unchanged.pin.take(),
        }
    }
    pub(crate) fn into_result(self) -> Result<Saved> {
        let result = match self {
            Self::Append(completed, _) => completed.result.map(|_| ()),
            Self::Unchanged(_) => Ok(()),
        };
        result.map(|_| Saved::Detached)
    }
    pub(crate) fn finish(self, channel: &mut ChannelState, store: &Store) -> Result<Saved> {
        let needs_ack = match self {
            Self::Append(completed, needs_ack) => {
                channel.finish_pending_text(store, *completed)?;
                needs_ack
            }
            Self::Unchanged(unchanged) => {
                channel.release_pending_text(&unchanged.owner, false);
                if unchanged.ended {
                    return Ok(Saved::Ended);
                }
                unchanged.needs_ack
            }
        };
        Ok(Saved::Installed(Departure {
            generation: channel
                .generation()
                .load(std::sync::atomic::Ordering::Relaxed),
            needs_ack,
            epoch: channel.epoch,
        }))
    }
}
