//! Connection-local revision-3 private exchange. All authority and durable work belongs
//! to the native owner; this module keeps only bounded scheduling and receipt state.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::error::Result;
use crate::hash::Digest32;
use crate::node::actor::private_exchange;
use crate::node::channel::private_policy::Control;
use crate::node::sessionstream::scoped::{self, Coordinate, Selection, Unopenable};

use super::pull::Connection;

/// Probe independently of public history and of Session activity. Its result says only
/// that this connection supports the format; native authorization still gates every write.
pub(super) async fn probe(c: Arc<Connection>, supported: tokio::sync::watch::Sender<Option<bool>>) {
    let probe = scoped::Probe {
        room: c.room,
        epoch: c.epoch,
    };
    // A joining room may refuse before its governance is ready. Negotiate on
    // a fixed cadence, never on Session activity, for this connection's lifetime.
    let mut cadence = tokio::time::interval(std::time::Duration::from_secs(1));
    cadence.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            () = c.fence.retired() => return,
            _ = cadence.tick() => {}
        }
        if !c
            .cell
            .current()
            .is_some_and(|s| s.epoch() == c.epoch && s.is_member(&c.peer))
        {
            continue;
        }
        let result = tokio::select! {
            () = c.fence.retired() => return,
            result = scoped::probe(&c.conn, &probe) => result,
        };
        match result {
            Ok(Some(current)) => {
                supported.send_replace(Some(current));
                return;
            }
            Ok(None)
            | Err(crate::error::Error::Unreachable(_))
            | Err(crate::error::Error::PeerRefused(crate::wire::WireError::AuthenticatorInvalid)) =>
                {}
            Err(error) => {
                crate::node::status::SyncBook::with(&c.book, c.room, c.peer, |status| {
                    status.note_failure(error.to_string())
                });
                return;
            }
        }
    }
}

/// The same connection owns one private exchange at a time. Its network wait
/// is polled independently of public history; only native work takes the existing
/// room publication owner and byte/job admission.
pub(super) async fn run(c: &Connection, mut support: tokio::sync::watch::Receiver<Option<bool>>) {
    let mut telling = Telling::default();
    let mut asking = Asking::default();
    let mut ticks = c.serving.private_ticks();
    let mut peer_have = c.holdings.open(c.room, c.peer, &c.conn);
    let mut frontier = c.frontier.private_news_watch();
    #[cfg(not(feature = "authority-candidate"))]
    let mut debt_choice = None;
    #[cfg(not(feature = "authority-candidate"))]
    let mut debt_waiting: Vec<DebtWaiting> = Vec::new();
    #[cfg(not(feature = "authority-candidate"))]
    let mut last_debt_retry: Option<std::time::Instant> = None;
    #[cfg(not(feature = "authority-candidate"))]
    let mut debt_scan_tick = None;
    #[cfg(not(feature = "authority-candidate"))]
    let mut debt_dirty = true;
    #[cfg(not(feature = "authority-candidate"))]
    let mut debt_after = None;
    #[cfg(not(feature = "authority-candidate"))]
    let mut debt_faulted = false;
    // Read pins and status refreshes also publish RoomSnapshot. Watching those here
    // makes a completed directory scan wake itself through the actor's next view.
    // Private work has its own tick, capability, receipt and frontier edges.
    #[cfg_attr(feature = "authority-candidate", allow(unused_labels))]
    'connection: loop {
        let capability = *support.borrow_and_update();
        let tick = *ticks.borrow_and_update();
        peer_have.borrow_and_update();
        frontier.borrow_and_update();
        let member = c
            .cell
            .current()
            .is_some_and(|snapshot| snapshot.epoch() == c.epoch && snapshot.is_member(&c.peer));
        let mut more = false;
        if let Some(current_supported) = capability.filter(|_| member) {
            match telling.turn(c, tick).await {
                Ok(pending) => more |= pending,
                Err(error) => {
                    telling.restart();
                    crate::node::status::SyncBook::with(&c.book, c.room, c.peer, |status| {
                        status.note_failure(error.to_string())
                    });
                }
            }
            match asking.turn(c, tick, current_supported).await {
                Ok(pending) => more |= pending,
                Err(error) => {
                    crate::node::status::SyncBook::with(&c.book, c.room, c.peer, |status| {
                        status.note_failure(error.to_string())
                    })
                }
            }
        }
        #[cfg(not(feature = "authority-candidate"))]
        if std::mem::take(&mut asking.debt_registered) {
            debt_dirty = true;
            debt_scan_tick = None;
        }
        #[cfg(not(feature = "authority-candidate"))]
        if !asking.debt_key_news.is_empty() {
            debt_waiting.retain(|waiting| {
                matches!(waiting.state, DebtWait::PeerRefused { .. })
                    || !asking.debt_key_news.iter().any(|(author, generation)| {
                        *author == waiting.debt.author
                            && *generation >= waiting.debt.lower.at().generation
                            && *generation <= waiting.debt.upper.at.generation
                    })
            });
            asking.debt_key_news.clear();
            debt_scan_tick = None;
            debt_dirty = true;
        }
        #[cfg(not(feature = "authority-candidate"))]
        if debt_waiting
            .iter()
            .any(|waiting| waiting.retry_ready(last_debt_retry))
        {
            debt_dirty = true;
        }
        #[cfg(not(feature = "authority-candidate"))]
        if member && capability.is_some() && !debt_faulted {
            if debt_choice.is_none() && debt_dirty && debt_scan_tick != Some(tick) {
                debt_scan_tick = Some(tick);
                match private_exchange::author_debts(&c.serving, c.room, c.epoch, c.peer).await {
                    Ok(Some((revision, mut debts))) => {
                        debt_dirty = false;
                        debt_waiting.retain(|waiting| {
                            debts.iter().any(|debt| {
                                same_debt(waiting.debt, *debt)
                                    || (matches!(waiting.state, DebtWait::CoverageParked)
                                        && blocked_union(waiting.debt, *debt))
                            })
                        });
                        debts.retain(|debt| {
                            !debt_waiting.iter().any(|waiting| match waiting.state {
                                DebtWait::Discover => false,
                                DebtWait::CoverageParked => blocked_union(waiting.debt, *debt),
                                DebtWait::PeerRefused { .. } => {
                                    same_debt(waiting.debt, *debt)
                                        && !waiting.retry_ready(last_debt_retry)
                                }
                            })
                        });
                        debts.sort_unstable_by_key(|debt| (debt.author, debt.upper.at));
                        let selected = debts
                            .iter()
                            .position(|debt| debt_after.is_none_or(|at| debt.author > at))
                            .or_else(|| (!debts.is_empty()).then_some(0));
                        if let Some(index) = selected {
                            let debt = debts[index];
                            debt_after = Some(debt.author);
                            debt_choice = Some((revision, debt));
                        }
                    }
                    Ok(None) => {}
                    Err(error) => {
                        if matches!(
                            &error,
                            crate::error::Error::StreamRefused(
                                crate::node::channel::session_gap::DEBT_CORRUPT
                            )
                        ) {
                            debt_faulted = true;
                        }
                        crate::node::status::SyncBook::with(&c.book, c.room, c.peer, |status| {
                            status.note_failure(error.to_string())
                        });
                    }
                }
            }
            if asking.archive_receipt.is_none()
                && !asking
                    .work
                    .as_ref()
                    .is_some_and(|work| work.receipt || matches!(work.selection, Selection::Policy))
                && c.holdings
                    .scoped_due_receipts(c.room, c.peer, c.conn.serial())
                    .is_empty()
            {
                if let Some((revision, debt)) = debt_choice {
                    let mut ticket = c
                        .budget
                        .enqueue(c.node, crate::node::history_budget::Lane::Archive);
                    let job = loop {
                        let wake = ticket.wake();
                        if c.fence.is_retired() {
                            drop(ticket);
                            return;
                        }
                        let changed = (
                            support.has_changed(),
                            ticks.has_changed(),
                            peer_have.has_changed(),
                            frontier.has_changed(),
                        );
                        if changed.0.is_err()
                            || changed.1.is_err()
                            || changed.2.is_err()
                            || changed.3.is_err()
                        {
                            drop(ticket);
                            return;
                        }
                        if matches!(changed.2, Ok(true)) {
                            debt_dirty = true;
                            debt_scan_tick = None;
                        }
                        if !c.cell.current().is_some_and(|snapshot| {
                            snapshot.epoch() == c.epoch && snapshot.is_member(&c.peer)
                        }) || support.borrow().is_none()
                            || asking.archive_receipt.is_some()
                            || asking.work.as_ref().is_some_and(|work| {
                                work.receipt || matches!(work.selection, Selection::Policy)
                            })
                            || !c
                                .holdings
                                .scoped_due_receipts(c.room, c.peer, c.conn.serial())
                                .is_empty()
                            || matches!(changed.0, Ok(true))
                            || matches!(changed.1, Ok(true))
                            || matches!(changed.2, Ok(true))
                            || matches!(changed.3, Ok(true))
                        {
                            drop(ticket);
                            continue 'connection;
                        }
                        if let Some(job) = ticket.try_admit() {
                            drop(ticket);
                            break Some(job);
                        }
                        if more {
                            drop(ticket);
                            break None;
                        }
                        tokio::select! {
                            biased;
                            () = c.fence.retired() => {
                                drop(ticket);
                                return;
                            }
                            changed = support.changed() => {
                                drop(ticket);
                                if changed.is_err() { return; }
                                continue 'connection;
                            }
                            changed = ticks.changed() => {
                                drop(ticket);
                                if changed.is_err() { return; }
                                continue 'connection;
                            }
                            changed = peer_have.changed() => {
                                drop(ticket);
                                if changed.is_err() { return; }
                                debt_dirty = true;
                                debt_scan_tick = None;
                                continue 'connection;
                            }
                            changed = frontier.changed() => {
                                drop(ticket);
                                if changed.is_err() { return; }
                                continue 'connection;
                            }
                            () = wake => {}
                        }
                    };
                    if let Some(job) = job {
                        debt_choice = None;
                        let waiting = debt_waiting
                            .iter()
                            .position(|waiting| same_debt(waiting.debt, debt))
                            .map(|index| debt_waiting.remove(index));
                        let (discovering, mut offer_retry, mut refresh_offer) = match waiting {
                            Some(DebtWaiting {
                                state: DebtWait::Discover,
                                ..
                            }) => (true, OfferRetry::default(), false),
                            Some(DebtWaiting {
                                state:
                                    DebtWait::PeerRefused {
                                        discovering,
                                        offer_retry,
                                        refresh_offer,
                                        ..
                                    },
                                ..
                            }) => {
                                last_debt_retry = Some(std::time::Instant::now());
                                (discovering, offer_retry, refresh_offer)
                            }
                            _ => (false, OfferRetry::default(), false),
                        };
                        match asking
                            .debt_turn(
                                c,
                                revision,
                                debt,
                                job,
                                discovering,
                                &mut offer_retry,
                                &mut refresh_offer,
                            )
                            .await
                        {
                            Ok(DebtTurn::Progress) => {
                                debt_waiting.retain(|waiting| !same_debt(waiting.debt, debt));
                                debt_scan_tick = None;
                                debt_dirty = true;
                            }
                            Ok(DebtTurn::Discover) => {
                                debt_waiting.retain(|waiting| !same_debt(waiting.debt, debt));
                                debt_waiting.push(DebtWaiting {
                                    debt,
                                    state: DebtWait::Discover,
                                });
                                debt_scan_tick = None;
                                debt_dirty = true;
                            }
                            Ok(DebtTurn::Deferred) => debt_waiting.push(DebtWaiting {
                                debt,
                                state: DebtWait::CoverageParked,
                            }),
                            Ok(DebtTurn::PeerRefused {
                                error,
                                offered_to_author,
                            }) => {
                                refresh_offer = offer_retry.refused(&error, offered_to_author);
                                debt_waiting.push(DebtWaiting {
                                    debt,
                                    state: DebtWait::PeerRefused {
                                        discovering,
                                        offer_retry,
                                        refresh_offer,
                                        refused_at: std::time::Instant::now(),
                                    },
                                });
                                crate::node::status::SyncBook::with(
                                    &c.book,
                                    c.room,
                                    c.peer,
                                    |status| status.note_failure(error.to_string()),
                                );
                                // Other debts remain eligible while this one waits for its retry.
                                debt_scan_tick = None;
                                debt_dirty = true;
                            }
                            Err(crate::error::Error::StreamRefused(
                                "private Session recovery debt changed",
                            )) => {
                                debt_scan_tick = None;
                                debt_dirty = true;
                            }
                            Err(error) => {
                                debt_waiting.push(DebtWaiting {
                                    debt,
                                    state: DebtWait::CoverageParked,
                                });
                                if matches!(
                                    &error,
                                    crate::error::Error::StreamRefused(
                                        crate::node::channel::session_gap::DEBT_CORRUPT
                                    )
                                ) {
                                    debt_faulted = true;
                                }
                                crate::node::status::SyncBook::with(
                                    &c.book,
                                    c.room,
                                    c.peer,
                                    |status| status.note_failure(error.to_string()),
                                );
                            }
                        }
                        more = true;
                    }
                }
            }
        } else {
            debt_choice = None;
        }
        if c.fence.is_retired() {
            return;
        }
        if more {
            tokio::task::yield_now().await;
            continue;
        }
        tokio::select! {
            biased;
            () = c.fence.retired() => return,
            changed = support.changed() => if changed.is_err() { return; },
            changed = ticks.changed() => if changed.is_err() { return; },
            changed = peer_have.changed() => {
                if changed.is_err() { return; }
                #[cfg(not(feature = "authority-candidate"))]
                { debt_dirty = true; debt_scan_tick = None; }
            },
            changed = frontier.changed() => if changed.is_err() { return; },
        }
    }
}

#[derive(Default)]
pub(super) struct Telling {
    after: Option<Digest32>,
    delivery_after: Option<(Digest32, u64)>,
    attempted: BTreeMap<Digest32, (u64, u64, u64)>,
    delivery_tick: Option<u64>,
    delivery_attempted: BTreeSet<Digest32>,
    told: BTreeMap<Digest32, scoped::Have>,
}

impl Telling {
    /// One public-author directory page. A retry sends the original control only;
    /// it never repeats a native write or attaches activity before its policy ACK.
    pub(super) async fn turn(&mut self, c: &Connection, tick: u64) -> Result<bool> {
        if self.delivery_tick != Some(tick) {
            self.delivery_attempted.clear();
            self.delivery_tick = Some(tick);
        }
        let page = private_exchange::outgoing(
            &c.serving,
            c.room,
            c.epoch,
            c.peer,
            self.after,
            self.delivery_after,
        )
        .await?;
        for row in page.rows {
            let control = Control::read(&row.control)?;
            let key = (control.author_membership, control.revision);
            let ack = c
                .holdings
                .scoped_policy_ack(c.room, c.peer, c.conn.serial(), row.author);
            if matches!(
                control.body,
                crate::node::channel::private_policy::Body::Delivery { .. }
            ) {
                if ack
                    .is_some_and(|(membership, revision)| membership == key.0 && revision >= key.1)
                {
                    let original = crate::hash::sha256(&row.control);
                    if self.delivery_attempted.contains(&original) {
                        continue;
                    }
                    // An attempt is neither a policy ACK nor a Held receipt.
                    // Retry on the existing tick, but do not let one refused
                    // delivery prevent this page's remaining authors from running.
                    self.delivery_attempted.insert(original);
                    if let Err(error) = scoped::push(
                        &c.conn,
                        &scoped::Push {
                            control: row.control,
                            have: None,
                        },
                        &c.store,
                        &c.room,
                        row.authority,
                    )
                    .await
                    {
                        crate::node::status::SyncBook::with(&c.book, c.room, c.peer, |status| {
                            status.note_failure(error.to_string())
                        });
                    }
                }
            } else if ack != Some(key) {
                if self.attempted.get(&row.author) != Some(&(key.0, key.1, tick)) {
                    self.attempted.insert(row.author, (key.0, key.1, tick));
                    let push = scoped::Push {
                        control: row.control,
                        have: None,
                    };
                    scoped::push(&c.conn, &push, &c.store, &c.room, row.authority).await?;
                }
            } else if let Some(have) = row.have {
                if self.told.get(&row.author) != Some(&have)
                    && scoped::tell(&c.conn, &have, &c.store, row.authority).await?
                {
                    self.told.insert(row.author, have);
                }
            }
        }
        self.after = page.next;
        self.delivery_after = page.delivery_after;
        Ok(self.after.is_some() || self.delivery_after.is_some())
    }

    pub(super) fn restart(&mut self) {
        self.after = None;
        self.delivery_after = None;
    }
}

struct Work {
    author: Digest32,
    selection: Selection,
    held: Vec<u64>,
    unopenable: Option<Unopenable>,
    receipt: bool,
    refresh_offer: bool,
}

#[derive(Clone, Copy, Default)]
struct OfferRetry {
    refusals: u8,
    refreshed: bool,
}

impl OfferRetry {
    fn refreshed(&mut self) {
        self.refusals = 0;
        self.refreshed = true;
    }

    fn refused(&mut self, error: &crate::error::Error, offered_to_author: bool) -> bool {
        if matches!(
            error,
            crate::error::Error::PeerRefused(crate::wire::WireError::AuthenticatorInvalid)
        ) && offered_to_author
        {
            self.refusals = self.refusals.saturating_add(1).min(2);
            self.refusals >= 2 && !self.refreshed
        } else {
            self.refusals = 0;
            false
        }
    }
}

#[cfg(not(feature = "authority-candidate"))]
struct DebtWaiting {
    debt: crate::node::channel::session_gap::AuthorDebt,
    state: DebtWait,
}

#[cfg(not(feature = "authority-candidate"))]
#[derive(Clone, Copy)]
enum DebtWait {
    Discover,
    CoverageParked,
    PeerRefused {
        discovering: bool,
        offer_retry: OfferRetry,
        refresh_offer: bool,
        refused_at: std::time::Instant,
    },
}

#[cfg(not(feature = "authority-candidate"))]
impl DebtWaiting {
    fn retry_ready(&self, last_retry: Option<std::time::Instant>) -> bool {
        match self.state {
            DebtWait::PeerRefused { refused_at, .. } => {
                const INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);
                refused_at.elapsed() >= INTERVAL
                    && last_retry.is_none_or(|at| at.elapsed() >= INTERVAL)
            }
            _ => false,
        }
    }
}

#[derive(Default)]
pub(super) struct Asking {
    work: Option<Work>,
    continuation: Option<Work>,
    archive_receipt: Option<Work>,
    archive_turn: bool,
    latest: BTreeMap<Digest32, Coordinate>,
    deferred_tick: Option<u64>,
    offer_retries: BTreeMap<Digest32, OfferRetry>,
    retry_fetches: BTreeMap<Digest32, Selection>,
    retry_ready: BTreeMap<Digest32, Selection>,
    #[cfg(not(feature = "authority-candidate"))]
    retry_after: Option<Digest32>,
    #[cfg(not(feature = "authority-candidate"))]
    retry_yield_hint: bool,
    #[cfg(not(feature = "authority-candidate"))]
    debt_key_news: Vec<(Digest32, u64)>,
    #[cfg(not(feature = "authority-candidate"))]
    debt_registered: bool,
}

#[cfg(not(feature = "authority-candidate"))]
enum DebtTurn {
    Progress,
    Discover,
    Deferred,
    PeerRefused {
        error: crate::error::Error,
        offered_to_author: bool,
    },
}

#[cfg(not(feature = "authority-candidate"))]
fn same_debt(
    a: crate::node::channel::session_gap::AuthorDebt,
    b: crate::node::channel::session_gap::AuthorDebt,
) -> bool {
    a.author == b.author
        && a.epoch == b.epoch
        && a.author_membership == b.author_membership
        && a.reader_membership == b.reader_membership
        && a.grant == b.grant
        && a.lower == b.lower
        && a.upper == b.upper
}

#[cfg(not(feature = "authority-candidate"))]
fn blocked_union(
    blocked: crate::node::channel::session_gap::AuthorDebt,
    candidate: crate::node::channel::session_gap::AuthorDebt,
) -> bool {
    blocked.author == candidate.author
        && blocked.epoch == candidate.epoch
        && blocked.author_membership == candidate.author_membership
        && blocked.reader_membership == candidate.reader_membership
        && blocked.grant == candidate.grant
        && candidate.lower.at() <= blocked.lower.at()
        && candidate.upper.at >= blocked.upper.at
}

#[cfg(not(feature = "authority-candidate"))]
fn debt_adjacent(lower: crate::node::channel::session_gap::AuthorLower, upper: Coordinate) -> bool {
    match lower {
        crate::node::channel::session_gap::AuthorLower::Cached { point } => {
            point.at.epoch == upper.epoch
                && point.at.generation == upper.generation
                && point.at.iteration.checked_add(1) == Some(upper.iteration)
        }
        crate::node::channel::session_gap::AuthorLower::GrantFloor { at } => at == upper,
    }
}

impl Asking {
    /// One bounded request. Current selection is made only by the original author;
    /// a relay can provide ordinary author-scoped records but never a Current proof.
    pub(super) async fn turn(
        &mut self,
        c: &Connection,
        tick: u64,
        current_supported: bool,
    ) -> Result<bool> {
        let serial = c.conn.serial();
        if self.archive_turn && self.archive_receipt.is_none() && self.archive(c).await? {
            self.archive_turn = false;
            return Ok(true);
        }
        if self.deferred_tick == Some(tick) {
            if self.archive_receipt.is_none() && self.archive(c).await? {
                self.archive_turn = false;
                return Ok(true);
            }
            return Ok(false);
        }
        if self.work.is_none() {
            if let Some(receipt) = self.archive_receipt.take() {
                self.work = Some(receipt);
            } else if let Some(author) = c
                .holdings
                .scoped_due_receipts(c.room, c.peer, serial)
                .into_iter()
                .next()
            {
                if c.holdings
                    .scoped_take_receipt(c.room, c.peer, serial, author)
                {
                    self.work = Some(Work {
                        author,
                        selection: Selection::Policy,
                        held: Vec::new(),
                        unopenable: None,
                        receipt: true,
                        refresh_offer: false,
                    });
                }
            } else {
                #[cfg(not(feature = "authority-candidate"))]
                let yield_hint = self.retry_yield_hint;
                #[cfg(feature = "authority-candidate")]
                let yield_hint = false;
                let hint = if yield_hint || self.retry_ready.is_empty() {
                    c.holdings
                        .scoped_hints(c.room, c.peer, serial)
                        .into_iter()
                        .next()
                        .and_then(|hint| {
                            c.holdings
                                .scoped_take_hint(c.room, c.peer, serial, hint.author)
                        })
                } else {
                    None
                };
                if let Some(hint) = hint {
                    #[cfg(not(feature = "authority-candidate"))]
                    {
                        self.retry_yield_hint = false;
                    }
                    let selection = if cfg!(feature = "authority-candidate")
                        && current_supported
                        && hint.author == c.peer
                    {
                        Selection::Current {
                            nonce: crate::identity::rng::random_array()?,
                            resume: Vec::new(),
                            seen: self.latest.get(&hint.author).copied(),
                        }
                    } else if let Some(at) = self.latest.get(&hint.author).copied() {
                        Selection::After(at)
                    } else {
                        Selection::Newest
                    };
                    self.work = Some(Work {
                        author: hint.author,
                        selection,
                        held: Vec::new(),
                        unopenable: None,
                        receipt: false,
                        refresh_offer: false,
                    });
                } else {
                    #[cfg(not(feature = "authority-candidate"))]
                    let next = self
                        .retry_after
                        .and_then(|after| {
                            self.retry_ready
                                .range((
                                    std::ops::Bound::Excluded(after),
                                    std::ops::Bound::Unbounded,
                                ))
                                .next()
                                .map(|(author, _)| *author)
                        })
                        .or_else(|| {
                            self.retry_ready
                                .first_key_value()
                                .map(|(author, _)| *author)
                        });
                    #[cfg(feature = "authority-candidate")]
                    let next = self
                        .retry_ready
                        .first_key_value()
                        .map(|(author, _)| *author);
                    if let Some((author, selection)) =
                        next.and_then(|author| self.retry_ready.remove_entry(&author))
                    {
                        #[cfg(not(feature = "authority-candidate"))]
                        {
                            self.retry_after = Some(author);
                            self.retry_yield_hint = true;
                        }
                        self.work = Some(Work {
                            author,
                            selection,
                            held: Vec::new(),
                            unopenable: None,
                            receipt: false,
                            refresh_offer: false,
                        });
                    }
                }
            }
        }
        let Some(mut work) = self.work.take() else {
            if self.archive_receipt.is_none() && self.archive(c).await? {
                self.archive_turn = false;
                return Ok(true);
            }
            return Ok(false);
        };
        self.archive_turn = true;
        let author = work.author;
        let receipt = work.receipt;
        let selection = match &work.selection {
            Selection::Policy => Selection::Policy,
            Selection::Current {
                nonce,
                resume,
                seen,
            } => Selection::Current {
                nonce: *nonce,
                resume: resume.clone(),
                seen: *seen,
            },
            Selection::Newest => Selection::Newest,
            Selection::After(at) => Selection::After(*at),
            Selection::Before(at) => Selection::Before(*at),
            Selection::Exact(at) => Selection::Exact(at.clone()),
        };
        let prepared = match private_exchange::prepare_ask(
            &c.serving,
            c.room,
            c.epoch,
            c.peer,
            author,
            selection,
            work.held.clone(),
            work.unopenable,
            work.refresh_offer,
        )
        .await
        {
            Ok(prepared) => prepared,
            Err(error) => {
                self.work = Some(work);
                self.deferred_tick = Some(tick);
                return Err(error);
            }
        };
        if work.refresh_offer {
            self.offer_retries.entry(author).or_default().refreshed();
            work.refresh_offer = false;
        }
        let wire = match scoped::pull(&c.conn, &prepared.ask, &c.store, prepared.authority).await {
            Ok(wire) => wire,
            Err(error) => {
                let offered_to_author = author == c.peer
                    && prepared.ask.offer.is_some()
                    && prepared.ask.unopenable.is_none();
                if matches!(
                    &error,
                    crate::error::Error::PeerRefused(crate::wire::WireError::AuthenticatorInvalid)
                ) && offered_to_author
                {
                    if self
                        .offer_retries
                        .entry(author)
                        .or_default()
                        .refused(&error, true)
                    {
                        work.refresh_offer = true;
                    }
                } else if let Some(retry) = self.offer_retries.get_mut(&author) {
                    retry.refused(&error, offered_to_author);
                }
                self.work = Some(work);
                self.deferred_tick = Some(tick);
                return Err(error);
            }
        };
        let current_seen = match &prepared.ask.selection {
            Selection::Current { seen, .. } => Some(*seen),
            _ => None,
        };
        let result = match private_exchange::receive_page(
            &c.serving,
            c.peer,
            serial,
            prepared.ask,
            wire,
            #[cfg(not(feature = "authority-candidate"))]
            self.latest.get(&author).copied(),
        )
        .await
        {
            Ok(result) => {
                self.offer_retries.remove(&author);
                result
            }
            Err(error) => {
                if receipt {
                    c.holdings
                        .scoped_policy_receipt_due(c.room, c.peer, serial, author);
                }
                #[cfg(not(feature = "authority-candidate"))]
                let debt_refusal = matches!(
                    &error,
                    crate::error::Error::StreamRefused(
                        "private Session recovery debt is unavailable"
                            | "private Session recovery debt checkpoint is unreadable"
                            | "private Session recovery debt capacity"
                            | "private Session author index preparing"
                    )
                );
                #[cfg(feature = "authority-candidate")]
                let debt_refusal = false;
                if debt_refusal {
                    self.retry_fetches
                        .entry(author)
                        .or_insert_with(|| work.selection.clone());
                    if matches!(
                        &error,
                        crate::error::Error::StreamRefused(
                            "private Session author index preparing"
                        )
                    ) {
                        self.retry_ready.insert(author, work.selection.clone());
                    }
                } else {
                    self.work = Some(work);
                }
                self.deferred_tick = Some(tick);
                return Err(error);
            }
        };
        #[cfg(not(feature = "authority-candidate"))]
        {
            self.debt_registered |= result.debt_registered;
        }

        #[cfg(not(feature = "authority-candidate"))]
        if result.debt_refused {
            crate::node::status::SyncBook::with(&c.book, c.room, c.peer, |status| {
                status.note_failure(
                    "Older private Session recovery was refused by the current Drive grant.".into(),
                )
            });
        }

        if !receipt {
            if result.unavailable {
                self.retry_fetches
                    .entry(author)
                    .or_insert_with(|| work.selection.clone());
            } else if self
                .retry_fetches
                .get(&author)
                .is_some_and(|selection| selection == &work.selection)
            {
                self.retry_fetches.remove(&author);
                self.retry_ready.remove(&author);
            }
        }
        if !result.offered_generations.is_empty() {
            #[cfg(not(feature = "authority-candidate"))]
            self.debt_key_news.extend(
                result
                    .installed_generations
                    .iter()
                    .copied()
                    .map(|generation| (author, generation)),
            );
            if let Some(selection) = self.retry_fetches.get(&author).cloned() {
                self.retry_ready.insert(author, selection);
            }
        }
        if let Some(at) = result.latest {
            self.latest
                .entry(author)
                .and_modify(|old| *old = (*old).max(at))
                .or_insert(at);
        }
        if result.unavailable {
            let reason = if result.missing_keys {
                "Some private Session history remains unread: its Drive key was not received. The original author may still hold it, but an expired or retired key cannot be recovered; this is not complete history."
            } else {
                "Some private Session history remains unread: a relay's original key package was rejected. The original author may still be able to repair it; recovery is not guaranteed."
            };
            crate::node::status::SyncBook::with(&c.book, c.room, c.peer, |status| {
                status.note_failure(reason.into())
            });
        }
        if result.unopenable.is_some() && author != c.peer {
            // Only the original author may receive a key offer or rejection.
            // Native applied no bodies, so leave Latest untouched and let this
            // relay's other authors proceed. The author connection owns refetch.
            self.continuation = None;
            return Err(crate::error::Error::StreamRefused(
                "private Session key repair requires its original author; relay page remains unread",
            ));
        }
        if result.unopenable.is_some() {
            // Native explicitly returned before applying bodies. Repair the key and retry
            // the exact original selection only after the policy receipt completes.
            if !receipt || self.continuation.is_none() {
                self.continuation = Some(work);
            }
        } else if let Some(seen) =
            current_seen.filter(|_| !result.complete && !result.next.is_empty())
        {
            self.continuation = Some(Work {
                author,
                selection: Selection::Current {
                    nonce: crate::identity::rng::random_array()?,
                    resume: result.next,
                    seen,
                },
                held: Vec::new(),
                unopenable: None,
                receipt: false,
                refresh_offer: false,
            });
        } else if let Selection::After(before) = work.selection {
            // A page may contain only explicitly unavailable generations.
            // Its validated scan can continue without inventing cached Latest.
            if let Some(at) = result.scanned.filter(|at| !result.complete && *at > before) {
                self.continuation = Some(Work {
                    author,
                    selection: Selection::After(at),
                    held: Vec::new(),
                    unopenable: None,
                    receipt: false,
                    refresh_offer: false,
                });
            }
        }
        if !result.offered_generations.is_empty() || result.unopenable.is_some() {
            self.work = Some(Work {
                author,
                selection: Selection::Policy,
                held: result.offered_generations,
                unopenable: result.unopenable,
                receipt: true,
                refresh_offer: result.unopenable.is_some(),
            });
        } else {
            self.work = self.continuation.take();
        }
        Ok(true)
    }

    #[cfg(not(feature = "authority-candidate"))]
    #[allow(clippy::too_many_arguments)] // The owned quantum carries its exact debt and retry state.
    async fn debt_turn(
        &mut self,
        c: &Connection,
        revision: u64,
        debt: crate::node::channel::session_gap::AuthorDebt,
        job: crate::node::history_budget::Job,
        discovering: bool,
        offer_retry: &mut OfferRetry,
        refresh_offer: &mut bool,
    ) -> Result<DebtTurn> {
        use crate::node::channel::pending_upgrade::AuthorDebtWork;
        use crate::node::channel::session_gap::AuthorLower;
        let charge = job.reserve_or_pressure(crate::node::sessionstream::PAGE_ENVELOPE)?;
        let (upper_cached, (job, charge)) = private_exchange::author_debt_cached(
            &c.serving,
            c.room,
            c.epoch,
            c.peer,
            debt,
            (job, charge),
        )
        .await?;
        if upper_cached && debt.probe.is_some() {
            drop((job, charge));
            private_exchange::author_debt_change(
                &c.serving,
                c.room,
                c.epoch,
                c.peer,
                AuthorDebtWork::Probe {
                    revision,
                    debt,
                    point: None,
                },
            )
            .await?;
            return Ok(DebtTurn::Progress);
        }
        if upper_cached && debt_adjacent(debt.lower, debt.upper.at) {
            drop((job, charge));
            private_exchange::author_debt_change(
                &c.serving,
                c.room,
                c.epoch,
                c.peer,
                AuthorDebtWork::Advance {
                    revision,
                    debt,
                    upper: None,
                },
            )
            .await?;
            return Ok(DebtTurn::Progress);
        }
        let discovery = !upper_cached && discovering;
        let selection = if discovery {
            Selection::Before(debt.probe.map_or(debt.upper.at, |probe| probe.at))
        } else if upper_cached {
            Selection::Before(debt.upper.at)
        } else {
            Selection::Exact(vec![debt.upper.at])
        };
        let prepared = private_exchange::prepare_ask(
            &c.serving,
            c.room,
            c.epoch,
            c.peer,
            debt.author,
            selection,
            Vec::new(),
            None,
            *refresh_offer,
        )
        .await?;
        if *refresh_offer {
            offer_retry.refreshed();
            *refresh_offer = false;
        }
        let offered_to_author = debt.author == c.peer
            && prepared.ask.offer.is_some()
            && prepared.ask.unopenable.is_none();
        let wire = tokio::select! {
            () = c.fence.retired() => return Ok(DebtTurn::Deferred),
            result = scoped::pull(&c.conn, &prepared.ask, &c.store, prepared.authority) => match result {
                Ok(wire) => wire,
                Err(error @ crate::error::Error::PeerRefused(_)) => {
                    return Ok(DebtTurn::PeerRefused { error, offered_to_author });
                }
                Err(error) => return Err(error),
            },
        };
        let result = private_exchange::receive_author_debt_page(
            &c.serving,
            c.peer,
            c.conn.serial(),
            prepared.ask,
            wire,
            private_exchange::DebtPage { debt, discovery },
            job,
            charge,
        )
        .await?;
        if !result.offered_generations.is_empty() || result.unopenable.is_some() {
            self.debt_key_news.extend(
                result
                    .installed_generations
                    .iter()
                    .copied()
                    .map(|generation| (debt.author, generation)),
            );
            self.archive_receipt = Some(Work {
                author: debt.author,
                selection: Selection::Policy,
                held: result.offered_generations,
                unopenable: result.unopenable,
                receipt: true,
                refresh_offer: result.unopenable.is_some(),
            });
        }
        if discovery {
            if let Some(point) = result
                .debt_observation
                .cached
                .iter()
                .max_by_key(|point| point.at)
                .copied()
            {
                private_exchange::author_debt_change(
                    &c.serving,
                    c.room,
                    c.epoch,
                    c.peer,
                    AuthorDebtWork::Split {
                        revision,
                        debt,
                        at: point,
                    },
                )
                .await?;
                return Ok(DebtTurn::Progress);
            }
            let boundary_reached =
                result
                    .debt_observation
                    .checked
                    .iter()
                    .any(|point| match debt.lower {
                        AuthorLower::Cached { point: expected } => *point == expected,
                        AuthorLower::GrantFloor { at } => point.at == at,
                    });
            if !boundary_reached {
                if let Some(point) = result
                    .debt_observation
                    .checked
                    .iter()
                    .filter(|point| point.at > debt.lower.at())
                    .min_by_key(|point| point.at)
                    .copied()
                {
                    private_exchange::author_debt_change(
                        &c.serving,
                        c.room,
                        c.epoch,
                        c.peer,
                        AuthorDebtWork::Probe {
                            revision,
                            debt,
                            point: Some(point),
                        },
                    )
                    .await?;
                    return Ok(DebtTurn::Discover);
                }
            }
            return Ok(DebtTurn::Deferred);
        } else if !upper_cached {
            if result.debt_observation.cached.contains(&debt.upper) {
                return Ok(DebtTurn::Progress);
            }
            return Ok(DebtTurn::Discover);
        } else {
            let lower = debt.lower.at();
            let crossed = result
                .debt_observation
                .checked
                .iter()
                .any(|point| match debt.lower {
                    AuthorLower::Cached { point: expected } => *point == expected,
                    AuthorLower::GrantFloor { at } => point.at == at,
                });
            let mut cached = result.debt_observation.cached;
            cached.retain(|point| point.at > lower && point.at < debt.upper.at);
            cached.sort_unstable_by_key(|point| point.at);
            let mut checked: Vec<_> = result
                .debt_observation
                .checked
                .into_iter()
                .filter(|point| point.at >= lower && point.at < debt.upper.at)
                .collect();
            checked.sort_unstable_by_key(|point| point.at);
            checked.push(debt.upper);
            let contiguous = checked.windows(2).all(|pair| {
                pair[0].at.epoch == pair[1].at.epoch
                    && pair[0].at.generation == pair[1].at.generation
                    && pair[0].at.iteration.checked_add(1) == Some(pair[1].at.iteration)
            });
            if !result.unavailable && result.unopenable.is_none() && contiguous {
                if crossed {
                    private_exchange::author_debt_change(
                        &c.serving,
                        c.room,
                        c.epoch,
                        c.peer,
                        AuthorDebtWork::Advance {
                            revision,
                            debt,
                            upper: None,
                        },
                    )
                    .await?;
                    return Ok(DebtTurn::Progress);
                }
                if let Some(point) = cached.first().copied() {
                    private_exchange::author_debt_change(
                        &c.serving,
                        c.room,
                        c.epoch,
                        c.peer,
                        AuthorDebtWork::Advance {
                            revision,
                            debt,
                            upper: Some(point),
                        },
                    )
                    .await?;
                    return Ok(DebtTurn::Progress);
                }
            } else if let Some(point) = cached.first().copied() {
                private_exchange::author_debt_change(
                    &c.serving,
                    c.room,
                    c.epoch,
                    c.peer,
                    AuthorDebtWork::Split {
                        revision,
                        debt,
                        at: point,
                    },
                )
                .await?;
                return Ok(DebtTurn::Progress);
            }
        }
        if let Some(point) =
            private_exchange::author_debt_split_point(&c.serving, c.room, c.epoch, c.peer, debt)
                .await?
        {
            private_exchange::author_debt_change(
                &c.serving,
                c.room,
                c.epoch,
                c.peer,
                AuthorDebtWork::Split {
                    revision,
                    debt,
                    at: point,
                },
            )
            .await?;
            return Ok(DebtTurn::Progress);
        }
        crate::node::status::SyncBook::with(&c.book, c.room, c.peer, |status| {
            status.note_failure(
                "Earlier private Session coverage is unknown at a Drive generation boundary or unavailable source.".into(),
            )
        });
        Ok(DebtTurn::Deferred)
    }

    /// One saved page retains its original request capability through network and native
    /// admission. Once handed to the actor, await the owned write without cancellation.
    async fn archive(&mut self, c: &Connection) -> Result<bool> {
        let Some((request, owed)) = c.frontier.private_owed(c.room, c.peer) else {
            return Ok(false);
        };
        let stop = |reason: String| {
            c.frontier.private_stopped(request, &owed.fence, reason);
        };
        if owed.fence.is_retired()
            || owed.binding.room != c.room
            || owed.binding.epoch != c.epoch
            || owed.plan.donor != c.peer
        {
            stop("Private history request authority changed.".into());
            return Ok(true);
        }
        let Some(scope) = owed.plan.scoped.as_ref() else {
            stop("Unsupported private history format; the original request is preserved.".into());
            return Ok(true);
        };
        let author = scope.author;
        let selection = scope.before.map_or(Selection::Newest, Selection::Before);
        let prepared = match private_exchange::prepare_ask(
            &c.serving,
            c.room,
            c.epoch,
            c.peer,
            author,
            selection,
            Vec::new(),
            None,
            false,
        )
        .await
        {
            Ok(prepared) => prepared,
            Err(error) => {
                stop(error.to_string());
                return Ok(true);
            }
        };
        if prepared.ask.author_membership != scope.author_membership
            || owed.fence.is_retired()
            || c.fence.is_retired()
        {
            stop("Private history request authority changed.".into());
            return Ok(true);
        }
        let job = tokio::select! {
            () = c.fence.retired() => return Ok(false),
            () = owed.fence.retired() => return Ok(false),
            job = c.budget.admit_job(c.node, crate::node::history_budget::Lane::Archive) => job,
        };
        let charge = match job.reserve_or_pressure(crate::node::sessionstream::MAX_PAGE) {
            Ok(charge) => charge,
            Err(error) => {
                stop(error.to_string());
                return Ok(true);
            }
        };
        let wire = tokio::select! {
            () = c.fence.retired() => return Ok(false),
            () = owed.fence.retired() => return Ok(false),
            result = scoped::pull(&c.conn, &prepared.ask, &c.store, prepared.authority) => match result {
                Ok(wire) => wire,
                Err(error) => {
                    stop(error.to_string());
                    return Ok(true);
                }
            },
        };
        let (answer, received) = tokio::sync::oneshot::channel();
        (c.private)(super::private::PrivatePage {
            room: c.room,
            instance: Arc::clone(&c.shared),
            peer: c.peer,
            serial: c.conn.serial(),
            ask: prepared.ask,
            wire,
            job,
            charge,
            archive: (request, owed.clone()),
            answer,
        })
        .await;
        let (bounds, plan, receipt) = match received.await {
            Ok(Ok(super::private::Delivered::Archive(bounds, plan, receipt))) => {
                (bounds, plan, receipt)
            }
            Ok(Err(reason)) => {
                stop(reason);
                return Ok(true);
            }
            Err(_) => {
                stop("Private history admission outcome is unknown; the original request is preserved.".into());
                return Ok(true);
            }
        };
        if bounds != owed.bounds {
            stop("Private history page returned different original bounds.".into());
            return Ok(true);
        }
        if receipt.unavailable {
            let reason = if receipt.missing_keys {
                "Private Session history remains unread: its Drive key was not received. The original author may still hold it, but recovery is not guaranteed; the saved page is not complete."
            } else {
                "Private Session history remains unread: the relay holds a previously rejected key package. The original author may still be able to repair it; the saved page is not complete."
            };
            stop(reason.into());
            return Ok(true);
        }
        if receipt.unopenable.is_some() && author != c.peer {
            stop("Private Session key repair requires its original author; the relay page remains unread. Resume after repair or recover from the author.".into());
            return Ok(true);
        }
        c.frontier
            .private_progress(request, &owed.fence, bounds, plan);
        if !receipt.offered_generations.is_empty() || receipt.unopenable.is_some() {
            self.archive_receipt = Some(Work {
                author,
                selection: Selection::Policy,
                held: receipt.offered_generations,
                unopenable: receipt.unopenable,
                receipt: true,
                refresh_offer: receipt.unopenable.is_some(),
            });
        }
        Ok(true)
    }
}
