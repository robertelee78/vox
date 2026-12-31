//! Compact native views used by the existing private connection loop. These are selected
//! from primary permission/receiver state, never reconstructed from Session transcripts.

use std::collections::BTreeSet;

use super::*;
use crate::group::skdm::Skdm;
use crate::node::channel::{
    session_projection::private_controls::{self, Slot},
    ChannelState,
};
use crate::node::drive::DeliveryIntent;
use crate::node::sessionstream::scoped::{self, Coordinate};
use crate::node::store::Store;

/// Position alone is only a lookup gate. The authenticated record format decides
/// whether the original public verifier remains mandatory.
pub(crate) enum SpentOfferState {
    NotSpent,
    Deliverable(u64),
    Unavailable,
}

pub(crate) fn record_permission(
    permission: Permission,
    record: &crate::node::sessionstream::Record,
) -> Permission {
    match (permission, record.uses_private_policy()) {
        (Permission::Refused, _) | (Permission::LegacyVerifierRequired, true) => {
            Permission::Refused
        }
        (_, false) => Permission::LegacyVerifierRequired,
        (Permission::Permitted, true) => Permission::Permitted,
    }
}

pub(crate) struct State {
    pub control: VerifiedControl,
    pub stamp: PolicyStamp,
}

pub(crate) struct DeliveryOriginals {
    pub controls: Vec<Vec<u8>>,
    pub next: Option<u64>,
    pub cleanup: bool,
}

/// Retire only after the room reserved this exact policy and the writer fenced it.
#[allow(clippy::too_many_arguments)]
pub(in crate::node::channel) fn retire_deliveries(
    store: &Store,
    sek: &crate::atrest::sek::Sek,
    room: Digest32,
    epoch: u64,
    author: Digest32,
    carrier: Digest32,
    after: Option<u64>,
    state: &State,
    check: impl Fn(&crate::node::store::Batch<'_>) -> Result<()>,
) -> Result<DeliveryOriginals> {
    let mut batch = store.batch()?;
    batch.ruled();
    check(&batch)?;
    let current = private_controls::read_in(
        &batch,
        sek,
        &room,
        Slot::Current {
            author,
            recipient: carrier,
        },
    )?
    .ok_or(Error::StreamRefused(
        "private delivery cleanup Current changed",
    ))?;
    if current.stamp != state.stamp || current.control.hash() != state.control.hash() {
        return Err(Error::StreamRefused(
            "private delivery cleanup Current changed",
        ));
    }
    let snapshot = store.snapshot()?;
    let page = private_controls::list_deliveries(&snapshot, sek, &room, &author, after, 32)?;
    let mut empty = BTreeSet::new();
    for saved in &page.deliveries {
        if let Body::Delivery { mark, .. } = &saved.control.body {
            let retired = matches!(&state.control.body, Body::State { effective, .. }
                if mark.generation < effective.generation);
            if retired
                && matches!(
                crate::node::channel::session_projection::private_index::author_generation_empty(
                    &snapshot, sek, &room, &author, epoch, mark.generation,
                )?,
                crate::node::channel::session_projection::private_index::AuthorIndex::Ready(true)
            ) {
                empty.insert(mark.generation);
            }
        }
    }
    drop(snapshot);
    let cleanup = private_controls::relay_retire_old_grants(
        &mut batch,
        sek,
        &room,
        &author,
        carrier,
        &state.control,
        after,
        32,
    )?;
    let mut removed = cleanup.removed;
    let mut next = (!cleanup.complete).then_some(cleanup.next).flatten();
    for generation in &empty {
        let cleanup = private_controls::relay_retire_empty_generation(
            &mut batch,
            sek,
            &room,
            &author,
            *generation,
            after,
            32,
        )?;
        removed += cleanup.removed;
        if !cleanup.complete {
            if let Some(at) = cleanup.next {
                next = Some(next.map_or(at, |old| old.min(at)));
            }
        }
    }
    if !page.complete {
        if let Some(at) = page.next {
            next = Some(next.map_or(at, |old| old.min(at)));
        }
    }
    let controls = page
        .deliveries
        .into_iter()
        .filter(|saved| {
            matches!(&saved.control.body, Body::Delivery { recipient, mark, .. }
            if !empty.contains(&mark.generation)
                && state.control.accepts_delivery(&saved.control, recipient))
        })
        .map(|saved| saved.control.wire())
        .collect();
    if removed != 0 {
        check(&batch)?;
        batch.commit()?;
    }
    Ok(DeliveryOriginals {
        controls,
        next,
        cleanup: false,
    })
}

pub(crate) struct OutgoingPage {
    pub rows: Vec<Outgoing>,
    pub next: Option<Digest32>,
}

pub(crate) struct Outgoing {
    pub author: Digest32,
    pub control: Vec<u8>,
    pub have: Option<scoped::Have>,
    pub stamp: PolicyStamp,
}

impl ChannelState {
    pub(crate) fn scoped_membership(&self, author: Digest32) -> Option<u64> {
        (self.is_member(&author) && !self.has_left(&author)).then(|| self.admission(&author).0)
    }

    pub(crate) fn scoped_policy(&self, store: &Store, author: Digest32) -> Result<Option<State>> {
        self.require_governance_ready(store, crate::time::Ms(self.now_hint))?;
        if self.has_left(&self.me())
            || !self.is_member(&author)
            || self.has_left(&author)
            || self.is_member_removed(store, &author)?
            || self.is_member_removed(store, &self.me())?
        {
            return Ok(None);
        }
        private_controls::read(
            &store.snapshot()?,
            &self.sek,
            &self.channel_id,
            Slot::Current {
                author,
                recipient: self.me(),
            },
        )
        .map(|saved| {
            saved
                .filter(|saved| saved.control.author_membership == self.admission(&author).0)
                .map(|saved| State {
                    control: saved.control,
                    stamp: saved.stamp,
                })
        })
    }

    pub(crate) fn scoped_holders_current(
        &self,
        store: &Store,
        state: &VerifiedControl,
        carrier: Digest32,
        recipient: Digest32,
    ) -> Result<bool> {
        if state.room != self.channel_id || state.epoch != self.epoch {
            return Ok(false);
        }
        for peer in [state.author, carrier, recipient] {
            if !self.is_member(&peer)
                || self.has_left(&peer)
                || self.is_member_removed(store, &peer)?
            {
                return Ok(false);
            }
        }
        let membership = |peer: &Digest32| self.is_member(peer).then(|| self.admission(peer).0);
        Ok(state.current_holder(&carrier, membership)
            && state.current_holder(&recipient, membership))
    }

    pub(crate) fn scoped_intent(
        &self,
        member: Digest32,
        generation: u64,
    ) -> Option<DeliveryIntent> {
        self.drive
            .owed
            .get(&(member, generation))
            .map(|owed| owed.intent)
    }

    /// The live generation's first seal is preferred. A retained old release can only
    /// seal its original, still-unsealed obligation for the same unchanged grant.
    /// Refetch is authorized only after the caller verifies the exact unopenable original.
    pub(crate) fn scoped_live_release(
        &self,
        member: Digest32,
        refetch: bool,
    ) -> Result<Option<(DeliveryIntent, Skdm)>> {
        let Some(live) = self.drive.chain.as_ref().map(|chain| chain.chain_id()) else {
            return Ok(None);
        };
        let selected = if refetch {
            self.drive.owed.get(&(member, live))
        } else if let Some(live_owed) = self
            .drive
            .owed
            .get(&(member, live))
            .filter(|owed| !owed.sealed)
        {
            Some(live_owed)
        } else {
            self.drive
                .owed
                .iter()
                .filter(|((peer, generation), owed)| {
                    *peer == member && *generation != live && !owed.sealed
                })
                .min_by_key(|((_, generation), owed)| (*generation, owed.intent.mark.iteration))
                .map(|(_, owed)| owed)
        };
        let Some(owed) = selected else {
            return Ok(None);
        };
        if owed.sealed && !refetch {
            return Ok(None);
        }
        let Some(wire) = self.drive.releases.get(&owed.intent.mark) else {
            return Ok(None);
        };
        let skdm = Skdm::from_wire(wire)?;
        if skdm.body.channel_id != crate::node::drive::policy_drive_channel(&self.channel_id)
            || skdm.body.epoch != self.epoch
            || skdm.body.author_id != self.me()
            || skdm.body.chain_id != owed.intent.mark.generation
        {
            return Err(Error::StreamRefused(
                "private Session release has a different key domain",
            ));
        }
        Ok(Some((owed.intent, skdm)))
    }

    /// A spent offer can be skipped only when its already sealed original is still
    /// deliverable under the current grant. A missing or retired original stays a
    /// refusal so the receiver replaces the spent assignment.
    pub(crate) fn scoped_spent_offer(
        &self,
        store: &Store,
        offer: &VerifiedOffer,
    ) -> Result<SpentOfferState> {
        let snapshot = store.snapshot()?;
        let Some(spent) =
            private_controls::spent_offer(&snapshot, &self.sek, &self.channel_id, offer)?
        else {
            return Ok(SpentOfferState::NotSpent);
        };
        if spent.original_offer != offer.hash() {
            return Ok(SpentOfferState::Unavailable);
        }
        let Some(generation) = spent.generation else {
            return Ok(SpentOfferState::Unavailable);
        };
        let Some(state) = self.scoped_policy(store, offer.author())? else {
            return Ok(SpentOfferState::Unavailable);
        };
        if !self.scoped_holders_current(store, &state.control, self.me(), offer.recipient())? {
            return Ok(SpentOfferState::Unavailable);
        }
        let Some(saved) = private_controls::read(
            &snapshot,
            &self.sek,
            &self.channel_id,
            Slot::Delivery {
                author: offer.author(),
                recipient: offer.recipient(),
                generation,
            },
        )?
        else {
            return Ok(SpentOfferState::Unavailable);
        };
        if saved.control.hash() != spent.original_delivery {
            return Ok(SpentOfferState::Unavailable);
        }
        Ok(
            if state
                .control
                .accepts_delivery(&saved.control, &offer.recipient())
            {
                SpentOfferState::Deliverable(generation)
            } else {
                SpentOfferState::Unavailable
            },
        )
    }

    pub(crate) fn scoped_holds_drive_generation(&self, author: Digest32, generation: u64) -> bool {
        self.drive.receivers.contains_key(&(author, generation))
    }

    pub(crate) fn scoped_denial_revision(
        &self,
        store: &Store,
        recipient: Digest32,
    ) -> Result<Option<u64>> {
        let denial = private_controls::read(
            &store.snapshot()?,
            &self.sek,
            &self.channel_id,
            Slot::Denial {
                author: self.me(),
                recipient,
            },
        )?;
        Ok(denial
            .filter(|saved| {
                saved.control.author_membership == self.admission(&self.me()).0
                    && saved.control.epoch == self.epoch
                    && matches!(&saved.control.body, Body::Denial { recipient: peer, membership }
                    if *peer == recipient && self.scoped_membership(recipient) == Some(*membership))
            })
            .map(|saved| saved.control.revision))
    }

    #[cfg(feature = "authority-candidate")]
    pub(crate) fn scoped_own_membership(&self) -> u64 {
        self.admission(&self.me()).0
    }

    pub(crate) fn scoped_author_key(&self, author: Digest32) -> Result<CompositePublicKey> {
        if !self.is_member(&author) || self.has_left(&author) {
            return Err(Error::StreamRefused("private author unavailable"));
        }
        self.authors
            .get(&author)
            .cloned()
            .ok_or(Error::StreamRefused("private author unavailable"))
    }

    #[allow(clippy::too_many_arguments)] // The native receipt commit checks each captured membership and authority.
    pub(crate) fn scoped_relay_held(
        &self,
        store: &Store,
        mut batch: crate::node::store::Batch<'_>,
        recipient: Digest32,
        author: Digest32,
        author_membership: u64,
        generations: &[u64],
        trust: Option<[u8; crate::atrest::sek::NONCE_LEN]>,
        removal: u64,
    ) -> Result<()> {
        if generations.is_empty() {
            return Ok(());
        }
        if generations.len() > 32 || generations.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(Error::MalformedBundle("private generation receipt"));
        }
        let state = self
            .scoped_policy(store, author)?
            .ok_or(Error::StreamRefused("private author unavailable"))?;
        if state.control.author_membership != author_membership
            || !self.scoped_holders_current(store, &state.control, self.me(), recipient)?
        {
            return Err(Error::StreamRefused("private author unavailable"));
        }
        batch.ruled();
        crate::node::channel::governance::check_removal_generation_in(
            &batch,
            &self.sek,
            &self.channel_id,
            removal,
        )?;
        if batch.get_meta_prefix::<{ crate::atrest::sek::NONCE_LEN }>(
            crate::node::trust::TRUST_META_KEY,
        )? != trust
            || private_controls::read_in(
                &batch,
                &self.sek,
                &self.channel_id,
                Slot::Current {
                    author,
                    recipient: self.me(),
                },
            )?
            .is_none_or(|current| current.control.hash() != state.control.hash())
        {
            return Err(Error::StreamRefused("private receipt authority changed"));
        }
        let mut changed = false;
        for generation in generations {
            changed |= private_controls::remove(
                &mut batch,
                &self.sek,
                &self.channel_id,
                Slot::Delivery {
                    author,
                    recipient,
                    generation: *generation,
                },
            )?;
        }
        if changed {
            batch.commit()?;
        }
        Ok(())
    }

    pub(crate) fn scoped_join_context(&self) -> Result<crate::join::session::JoinContext> {
        self.join_context()
    }

    /// Acknowledgements name only the last offered generations plus the newest
    /// durable receiver. A receiver alone is not a receipt for an original Delivery.
    pub(crate) fn scoped_held(
        &self,
        store: &Store,
        author: Digest32,
        carrier: Digest32,
        mut generations: Vec<u64>,
    ) -> Result<Vec<u64>> {
        let Some(state) = self.scoped_policy(store, author)? else {
            return Ok(Vec::new());
        };
        if !self.scoped_holders_current(store, &state.control, carrier, self.me())? {
            return Ok(Vec::new());
        }
        if generations.len() > 32 {
            return Err(Error::SizeLimitExceeded("private generation receipts"));
        }
        if let Some((_, generation)) = self
            .drive
            .receivers
            .keys()
            .rev()
            .find(|(owner, _)| *owner == author)
        {
            generations.push(*generation);
        }
        generations.sort_unstable();
        generations.dedup();
        if generations.len() > 32 {
            generations.remove(0);
        }
        let snapshot = store.snapshot()?;
        let mut held = Vec::new();
        for generation in generations {
            let Some(receipt) = private_controls::read_held(
                &snapshot,
                &self.sek,
                &self.channel_id,
                &author,
                &self.me(),
                generation,
            )?
            else {
                continue;
            };
            if self
                .drive
                .receivers
                .get(&(author, generation))
                .is_some_and(|receiver| {
                    receiver.bound_to(
                        &crate::node::drive::policy_drive_channel(&self.channel_id),
                        receipt.epoch(),
                        &author,
                        generation,
                    ) && receiver.history_iteration() <= receipt.mark().iteration
                })
                && state.control.permits(
                    &carrier,
                    &self.me(),
                    &author,
                    receipt.epoch(),
                    receipt.mark(),
                    |peer| self.scoped_membership(*peer),
                ) == Permission::Permitted
                && receipt.permitted_by(&state.control, &carrier, |peer| {
                    self.scoped_membership(*peer)
                })
            {
                held.push(generation);
            }
        }
        Ok(held)
    }

    /// Ordinary scans are read-only; a cleanup hint requires the owned retirement path.
    pub(crate) fn scoped_delivery_originals(
        &self,
        store: &Store,
        author: Digest32,
        recipient: Digest32,
        after: Option<u64>,
    ) -> Result<DeliveryOriginals> {
        let unavailable = || DeliveryOriginals {
            controls: Vec::new(),
            next: None,
            cleanup: false,
        };
        let Some(state) = self.scoped_policy(store, author)? else {
            return Ok(unavailable());
        };
        if !self.scoped_holders_current(store, &state.control, self.me(), recipient)? {
            return Ok(unavailable());
        }
        let snapshot = store.snapshot()?;
        let page = private_controls::list_deliveries(
            &snapshot,
            &self.sek,
            &self.channel_id,
            &author,
            after,
            32,
        )?;
        let mut empty = std::collections::BTreeSet::new();
        for saved in &page.deliveries {
            if let Body::Delivery { mark, .. } = &saved.control.body {
                let retired = matches!(&state.control.body, Body::State { effective, .. }
                    if mark.generation < effective.generation);
                if retired && matches!(crate::node::channel::session_projection::private_index::author_generation_empty(
                    &snapshot, &self.sek, &self.channel_id, &author, self.epoch, mark.generation,
                )?, crate::node::channel::session_projection::private_index::AuthorIndex::Ready(true)) {
                    empty.insert(mark.generation);
                }
            }
        }
        drop(snapshot);
        let cleanup = page.deliveries.iter().any(|saved| {
            !matches!(&saved.control.body, Body::Delivery { recipient, mark, .. }
                if !empty.contains(&mark.generation)
                    && state.control.accepts_delivery(&saved.control, recipient))
        });
        let next = page.next;
        // Every eligible holder may retain these exact recipient-sealed originals.
        // A carrier cannot open another recipient's package or mint an old replacement.
        let controls = page.deliveries.into_iter().filter(|saved| {
            matches!(&saved.control.body, Body::Delivery { recipient: target, mark, .. }
                if !empty.contains(&mark.generation) && state.control.accepts_delivery(&saved.control, target))
        }).map(|saved| saved.control.wire()).collect();
        Ok(DeliveryOriginals {
            controls,
            next,
            cleanup,
        })
    }

    /// Inspect the current scope before the receive path touches a body locator.
    pub(crate) fn scoped_record_permission(
        &self,
        store: &Store,
        author: Digest32,
        carrier: Digest32,
        record: &crate::node::sessionstream::Record,
    ) -> Result<Permission> {
        if record.room != self.channel_id || record.message.header.author_id != author {
            return Err(Error::StreamRefused("private Session record unavailable"));
        }
        let state = self
            .scoped_policy(store, author)?
            .ok_or(Error::StreamRefused("private Session policy unavailable"))?;
        if !self.scoped_holders_current(store, &state.control, carrier, self.me())? {
            return Err(Error::StreamRefused("private Session record unavailable"));
        }
        Ok(record_permission(
            state.control.permits(
                &carrier,
                &self.me(),
                &author,
                record.message.header.epoch,
                Coordinate::of(record).position(),
                |peer| self.scoped_membership(*peer),
            ),
            record,
        ))
    }

    pub(crate) fn scoped_original_delivery(
        &self,
        store: &Store,
        author: Digest32,
        recipient: Digest32,
        generation: u64,
    ) -> Result<Option<VerifiedControl>> {
        private_controls::read(
            &store.snapshot()?,
            &self.sek,
            &self.channel_id,
            Slot::Delivery {
                author,
                recipient,
                generation,
            },
        )
        .map(|saved| saved.map(|saved| saved.control))
    }

    pub(crate) fn scoped_received_have(
        &self,
        store: &Store,
        carrier: Digest32,
        have: &scoped::Have,
    ) -> Result<bool> {
        if have.room != self.channel_id
            || have.epoch != self.epoch
            || self.scoped_membership(have.author) != Some(have.author_membership)
        {
            return Ok(false);
        }
        self.prepare_scoped_probe(store, have.room, have.epoch, &carrier)?;
        let Some(state) = self.scoped_policy(store, have.author)? else {
            return Ok(false);
        };
        Ok(
            self.scoped_holders_current(store, &state.control, carrier, self.me())?
                && have.may_send_to(carrier, self.me(), &state.control, |peer| {
                    self.scoped_membership(*peer)
                }),
        )
    }

    /// A bounded author page, not a Session inventory. The caller continues by public
    /// author id and retains per-connection sent/acknowledged facts in Holdings.
    pub(crate) fn scoped_outgoing(
        &self,
        store: &Store,
        recipient: Digest32,
        own_holders: &BTreeSet<Digest32>,
        after: Option<Digest32>,
        inclusive: bool,
        limit: usize,
    ) -> Result<OutgoingPage> {
        self.prepare_scoped_probe(store, self.channel_id, self.epoch, &recipient)?;
        let snapshot = store.snapshot()?;
        let mut output = Vec::new();
        use std::ops::Bound::{Excluded, Included, Unbounded};
        let limit = limit.clamp(1, 32);
        let start = after.map_or(Unbounded, |author| {
            if inclusive {
                Included(author)
            } else {
                Excluded(author)
            }
        });
        let mut authors = self.authors.range((start, Unbounded)).peekable();
        let mut last = None;
        for (author, _) in authors.by_ref().take(limit) {
            last = Some(*author);
            if *author == self.me() && !own_holders.contains(&recipient) {
                if let Some(denial) = private_controls::read(
                    &snapshot,
                    &self.sek,
                    &self.channel_id,
                    Slot::Denial {
                        author: *author,
                        recipient,
                    },
                )? {
                    if let Body::Denial { membership, .. } = &denial.control.body {
                        if self.admission(&recipient).0 == *membership
                            && denial.control.author_membership == self.admission(author).0
                        {
                            output.push(Outgoing {
                                author: *author,
                                control: denial.control.wire(),
                                have: None,
                                stamp: denial.stamp,
                            });
                        }
                    }
                }
                // A keyring withdrawal may precede the actor's new private State.
                // Never send the previous holder inventory or Have in that window.
                continue;
            }
            let Some(state) = self.scoped_policy(store, *author)? else {
                continue;
            };
            if !self.scoped_holders_current(store, &state.control, self.me(), recipient)? {
                continue;
            }
            #[cfg(feature = "authority-candidate")]
            let latest = if *author == self.me() {
                crate::node::channel::session_projection::current_view::own_tip(
                    &snapshot,
                    &self.sek,
                    &self.channel_id,
                    author,
                )?
                .map(|(_, position)| Coordinate {
                    epoch: self.epoch,
                    generation: position.generation,
                    iteration: position.iteration,
                })
            } else {
                match crate::node::channel::session_projection::private_index::author_latest(
                    &snapshot, &self.sek, &self.channel_id, author,
                )? {
                    crate::node::channel::session_projection::private_index::AuthorIndex::Ready(record) => record.map(|record| Coordinate {
                        epoch: record.position.epoch, generation: record.position.generation,
                        iteration: record.position.iteration,
                    }),
                    crate::node::channel::session_projection::private_index::AuthorIndex::Unready => None,
                }
            };
            #[cfg(not(feature = "authority-candidate"))]
            let latest = match crate::node::channel::session_projection::private_index::author_latest(
                &snapshot, &self.sek, &self.channel_id, author,
            )? {
                crate::node::channel::session_projection::private_index::AuthorIndex::Ready(record) => record.map(|record| Coordinate {
                    epoch: record.position.epoch, generation: record.position.generation,
                    iteration: record.position.iteration,
                }),
                crate::node::channel::session_projection::private_index::AuthorIndex::Unready => None,
            };
            let have = scoped::Have {
                room: self.channel_id,
                epoch: self.epoch,
                author: *author,
                author_membership: state.control.author_membership,
                policy: state.control.revision,
                latest,
            };
            output.push(Outgoing {
                author: *author,
                control: state.control.wire(),
                have: Some(have),
                stamp: state.stamp,
            });
        }
        Ok(OutgoingPage {
            rows: output,
            next: authors.peek().and(last),
        })
    }
}
