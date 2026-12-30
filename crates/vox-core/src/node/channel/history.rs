//! Bounded, selected-room reads. PlaintextCache remains the sealed rendering store; the
//! published DAG supplies display order and cache ids supply local arrival order.
//! Rendered bodies, transient late facts, counts and selection indexes are read from
//! the same pinned sealed roots. No body mirror is retained by this query layer.

pub(crate) use super::entry_store::Filter;
use super::*;
use crate::node::api::{
    HistoryCursor, MessagePage, MessageRow, NoticePage, NoticeRevision, NoticeRow, NoticeState,
};

mod read_resource;
use crate::node::retention::Pair;
use read_resource::ReadFacts;
pub(crate) use read_resource::{PendingHistoryRead, ReadResource};

pub(crate) enum Query {
    MemberHellos {
        instance: Option<[u8; 16]>,
        revision: Option<Digest32>,
        before: Option<(u64, Digest32)>,
    },
    ViewPage {
        view: crate::node::api::RoomView,
        instance: Option<[u8; 16]>,
        before: Option<Digest32>,
        limit: usize,
    },
    ViewRows {
        view: crate::node::api::RoomView,
        instance: [u8; 16],
        entries: Vec<Digest32>,
    },
    ViewRevision {
        view: crate::node::api::RoomView,
        instance: [u8; 16],
        entries: Vec<Digest32>,
    },
    Footers {
        instance: [u8; 16],
        entries: Vec<crate::node::api::FooterSelection>,
        limit: usize,
    },
    Governance(crate::node::api::GovernanceQuery),
    DisplayRevision,
    ReadRevision,
    /// The readable messages whose id starts with a base32 prefix, up to
    /// [`crate::node::ipc::PREFIX_MATCHES`] and one past it, answered as [`Reply::Order`]: what a
    /// reply by prefix resolves.
    Prefix {
        prefix: String,
    },
    ArrivalHead,
    Participants {
        through: HistoryCursor,
        after: Option<Digest32>,
    },
    OperationPage {
        author: Digest32,
        op: String,
        through: HistoryCursor,
        after: Option<(u64, Digest32)>,
        revision: Option<u64>,
    },
    NoticeState,
    NoticeExact {
        entry: Digest32,
    },
    NoticePage {
        after: Option<HistoryCursor>,
    },
    CursorPage {
        after: Option<HistoryCursor>,
        selection: Option<Selection>,
        limit: usize,
    },
    LocateUnread,
    UnreadSummary,
    Arrival {
        after: Option<u64>,
        limit: usize,
    },
    ThreadPage {
        root: Digest32,
        before: Option<Digest32>,
        after: Option<Digest32>,
    },
    ThreadSummary {
        root: Digest32,
        after_author: Option<Digest32>,
    },
    Filtered {
        selection: Selection,
        since: Option<Digest32>,
        resume: Option<u64>,
        limit: usize,
    },
    Order {
        after: Option<(u64, Digest32)>,
        revision: Option<u64>,
        limit: usize,
    },
    Agreement {
        entry: Option<Digest32>,
        types: Vec<String>,
        now: u64,
    },
    Read {
        since: Option<Digest32>,
        after: Option<Digest32>,
        limit: usize,
    },
    Older {
        before: Option<Digest32>,
        limit: usize,
    },
    Count {
        since: Option<Digest32>,
    },
    /// The room's position as it stood at a pinned arrival: how many rendered rows had
    /// arrived by `through` (an owed placeholder has no body and no arrival, and is not one),
    /// and the newest of them. Answered as [`Reply::Count`].
    Position {
        through: HistoryCursor,
    },
    Locate {
        entries: Vec<Digest32>,
    },
    Exact {
        entry: Digest32,
        revision: Revision,
    },
}

pub(crate) enum Reply {
    MemberHellos(crate::node::api::MemberHelloPage),
    Footers {
        rows: Vec<crate::node::api::MessageFooter>,
        tags: Vec<Option<String>>,
    },
    Governance(crate::node::api::GovernancePage),
    DisplayRevision(Digest32),
    ArrivalHead(HistoryCursor),
    Participants {
        rows: Vec<MessageRow>,
        next: Option<Digest32>,
        examined: usize,
    },
    OperationPage {
        rows: Vec<MessageRow>,
        next: Option<(u64, Digest32)>,
        revision: u64,
        conflict_at: Option<u64>,
        examined: usize,
    },
    NoticeState(NoticeState),
    NoticeExact(Option<NoticeRow>),
    NoticePage(NoticePage),
    CursorPage(MessagePage),
    ThreadPage {
        rows: Vec<MessageRow>,
        before: Option<Digest32>,
        after: Option<Digest32>,
    },
    ThreadSummary {
        count: u64,
        last: u64,
        authors: Vec<Digest32>,
        next: Option<Digest32>,
    },
    Page {
        rows: Vec<MessageRow>,
        next: Option<u64>,
    },
    Order {
        entries: Vec<(Digest32, u64)>,
        next: Option<(u64, Digest32)>,
        revision: u64,
    },
    Agreement(Option<crate::node::agreestream::Answer>),
    Rows(Vec<MessageRow>),
    Older {
        rows: Vec<MessageRow>,
        older: u64,
        /// The fold was behind the receipt frontier at this read (ADR-037 R3).
        provisional: bool,
    },
    Count {
        n: u64,
        last: Option<Digest32>,
    },
    UnreadSummary(crate::node::api::UnreadSummary),
    Located {
        entries: Vec<Digest32>,
        revision: Revision,
    },
    Exact(MessageRow),
}

impl Reply {
    /// Every row of the answer that may carry a body.
    fn rows(&self) -> Vec<&MessageRow> {
        match self {
            Self::Rows(rows)
            | Self::Older { rows, .. }
            | Self::Page { rows, .. }
            | Self::ThreadPage { rows, .. }
            | Self::OperationPage { rows, .. }
            | Self::Participants { rows, .. } => rows.iter().collect(),
            Self::MemberHellos(page) => page.rows.iter().collect(),
            Self::CursorPage(page) => page.rows.iter().collect(),
            Self::NoticePage(page) => page.rows.iter().map(|row| &row.row).collect(),
            Self::NoticeExact(Some(row)) => vec![&row.row],
            Self::Exact(row) => vec![row],
            Self::Footers { .. }
            | Self::Governance(_)
            | Self::DisplayRevision(_)
            | Self::ArrivalHead(_)
            | Self::NoticeState(_)
            | Self::NoticeExact(None)
            | Self::ThreadSummary { .. }
            | Self::Order { .. }
            | Self::Agreement(_)
            | Self::Count { .. }
            | Self::UnreadSummary(_)
            | Self::Located { .. } => Vec::new(),
        }
    }
}

/// A union or intersection of concrete sealed indexes. A page may finish its work
/// budget without a match; the explicit scan cursor is still returned to the client.
pub(crate) enum Selection {
    Any(Vec<entry_store::Filter>),
    All(Vec<entry_store::Filter>),
}
impl Selection {
    fn filters(&self) -> &[entry_store::Filter] {
        match self {
            Self::Any(v) | Self::All(v) => v,
        }
    }
    fn matches(&self, view: &entry_store::RenderView<'_>, hash: &Digest32) -> Result<bool> {
        if self.filters().is_empty() {
            return Ok(false);
        }
        for filter in self.filters() {
            let found = view.contains(filter, hash)?;
            match self {
                Self::Any(_) if found => return Ok(true),
                Self::All(_) if !found => return Ok(false),
                _ => {}
            }
        }
        Ok(matches!(self, Self::All(_)))
    }
}

/// The next hash in byte order, none past the last.
fn successor_hash(mut hash: Digest32) -> Option<Digest32> {
    for byte in hash.iter_mut().rev() {
        let (next, carry) = byte.overflowing_add(1);
        *byte = next;
        if !carry {
            return Some(hash);
        }
    }
    None
}

/// A short query may be followed by a client wait, but no Store snapshot or room lock is.
/// A read that takes several requests gives each row as it is when that request is answered:
/// any row may change the instant after it is read, in one request or five. A row's display
/// key is fixed when its header is first published, so no admission reverses two rows already
/// given: an arrival only inserts, and a removal only takes rows away. This token therefore
/// refuses such a read only when the open room it reads was replaced (reopened or readmitted).
#[derive(Clone)]
pub(crate) struct Revision {
    incarnation: Arc<std::sync::atomic::AtomicU64>,
    #[cfg(feature = "test-knobs")]
    arrivals: u64,
}

impl Revision {
    fn of(ch: &ReadFacts) -> Self {
        Self {
            incarnation: ch.gen.clone(),
            #[cfg(feature = "test-knobs")]
            arrivals: if crate::node::mp11_mutant(
                "VOX_MUTANT_READ_REFUSES_ARRIVALS",
                "a read spanning requests is refused when a message arrives",
            ) {
                ch.generation
            } else {
                0
            },
        }
    }
    fn current(&self, ch: &ReadFacts) -> bool {
        let now = Self::of(ch);
        #[cfg(feature = "test-knobs")]
        if self.arrivals != now.arrivals {
            return false;
        }
        Arc::ptr_eq(&self.incarnation, &now.incarnation)
    }
}

enum Failure {
    Storage(Error),
    Request(&'static str),
    Expired,
}
impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Storage(error)
    }
}
type Answer<T> = std::result::Result<T, Failure>;
pub(crate) const CHANGED: &str = "the room changed while reading; refresh and retry";
const REMOVING_EXPIRED: &str = "the room is removing expired saved history; retry";

struct View<'a> {
    ch: &'a ReadFacts,
    rendered: entry_store::RenderView<'a>,
    /// The room's fold was not current at read time (ADR-037 R3): the page is said to be
    /// provisional, never refused.
    provisional: bool,
}

impl View<'_> {
    fn saved_answer(&mut self, query: Query, bytes: usize) -> Answer<Reply> {
        // One sweep's complete due set can be excluded exactly from the pinned projection.
        // A projection that is not current still refuses; independent body reads stay usable.
        if matches!(
            &query,
            Query::Count { .. }
                | Query::Position { .. }
                | Query::Older { .. }
                | Query::ViewPage { .. }
                | Query::Agreement { .. }
                | Query::OperationPage { .. }
                | Query::Participants { .. }
                | Query::Order { .. }
                | Query::Prefix { .. }
                | Query::ThreadPage { .. }
                | Query::ThreadSummary { .. }
        ) && (!self.ch.projection_ready
            || self.rendered.retention_pending(
                self.ch.now_hint,
                self.ch.effective_retention(),
                self.ch.effective_step_retention(),
                self.ch.walk_fence(),
            )?)
        {
            return Err(Failure::Request(crate::node::api::HISTORY_REFRESHING));
        }
        self.body_answer(query, bytes)
    }

    fn body_answer(&mut self, query: Query, bytes: usize) -> Answer<Reply> {
        let Query::Read {
            since,
            after,
            limit,
        } = query
        else {
            return self.answer(query, bytes);
        };
        let select = || Query::Read {
            since,
            after,
            limit,
        };
        let answer = self.answer(select(), bytes);
        // The hook's cursor read has no aggregate guard. Only when it actually meets
        // expiry, collect the same bounded snapshot overlay and reselect once.
        if matches!(&answer, Err(Failure::Expired))
            && !self.rendered.retention_pending(
                self.ch.now_hint,
                self.ch.effective_retention(),
                self.ch.effective_step_retention(),
                self.ch.walk_fence(),
            )?
        {
            self.answer(select(), bytes)
        } else {
            answer
        }
    }

    /// A body-less place's `(kind, first sight)`, as `place_age_in` reads it, from this view.
    fn place_age(&self, entry: &Entry) -> Result<(usize, u64, u64)> {
        let hash = entry.entry_hash();
        if let Some(tracked) = self.rendered.retention(&hash)? {
            return Ok((
                usize::from(tracked.steps),
                tracked.first_seen_ms,
                tracked.arrival,
            ));
        }
        let log = self
            .rendered
            .read_index()
            .log_id(&hash)?
            .ok_or(Error::MalformedAtRest("place age locator missing"))?;
        let segment = self
            .rendered
            .snapshot()
            .get_segment(self.ch.channel_id(), SegmentKind::Index, log)?
            .ok_or(Error::MalformedAtRest("place age missing"))?;
        let (first_seen, steps, arrival) = parse_first_seen(&open_segment(
            self.rendered.key(),
            SegmentKind::Index,
            log,
            &segment,
        )?)?;
        Ok((usize::from(steps), first_seen, arrival))
    }

    /// What the bodies `answer` carries may not outlive (ADR-056 D-5): the earliest deadline of
    /// its rows, under the retention generation this read reckons with. None: it carries none.
    fn expiring(
        &self,
        answer: &Reply,
        current: Arc<std::sync::atomic::AtomicU64>,
    ) -> Result<Option<crate::node::sessionstream::Expiring>> {
        let mut until = None;
        for row in answer.rows() {
            if row.owed {
                continue;
            }
            let at = match self.rendered.order().entry(&row.entry_hash)? {
                Some(entry) => self.entry_expiry(&entry)?,
                None => None,
            };
            until = Some(until.unwrap_or(u64::MAX).min(at.unwrap_or(u64::MAX)));
        }
        Ok(until.map(|until| crate::node::sessionstream::Expiring {
            until,
            generation: self.ch.retention_generation(),
            current,
        }))
    }

    fn entry_expiry(&self, entry: &Entry) -> Result<Option<u64>> {
        if entry.payload.as_deref().is_some_and(retained_control) {
            return Ok(None);
        }
        let tracked = self
            .rendered
            .retention(&entry.entry_hash())?
            .ok_or(Error::MalformedAtRest("rendered row retention missing"))?;
        let ttl = if tracked.steps {
            self.ch.effective_step_retention()
        } else {
            self.ch.effective_retention()
        };
        // Made due by a shorter lifetime that a later, longer one replaced: expired already.
        let fence = self.ch.retention_fence()[usize::from(tracked.steps)];
        if let Some(floor) = fence.covering(
            tracked.base(),
            tracked.first_seen_ms,
            tracked.arrival,
            &self.rendered,
        )? {
            return Ok(Some(floor));
        }
        if ttl == 0 {
            return Ok(None);
        }
        Ok(Some(
            tracked.base().saturating_add(ttl.saturating_mul(1_000)),
        ))
    }

    fn require_classification_complete(&self) -> Result<()> {
        ChannelState::saved_classification_complete(&self.rendered, self.ch.channel_id())
    }

    fn legacy_is_session_current(&self, hash: &Digest32) -> Result<bool> {
        if !self.ch.projection_ready {
            return Err(Error::Profile(crate::node::api::HISTORY_REFRESHING));
        }
        let entry = self
            .rendered
            .order()
            .entry(hash)?
            .ok_or(Error::MalformedAtRest(
                "Session classification source missing",
            ))?;
        ChannelState::saved_owed_classification(
            &self.rendered,
            self.ch.channel_id(),
            &entry,
            self.ch
                .verified
                .get(&entry.skeleton.author_id)
                .copied()
                .unwrap_or(0),
        )
    }

    fn unread(&self) -> Result<Vec<Digest32>> {
        let mut out = Vec::new();
        let mut cursor = None;
        for _ in 0..UNREAD_LOOKED {
            let Some((key, _)) = self.rendered.step(None, true, cursor, true)? else {
                break;
            };
            cursor = Some(key);
            if self.rendered.was_read(&key.1, &self.ch.me())? {
                break;
            }
            let author = self
                .rendered
                .order()
                .author_position(&key.1)?
                .ok_or(Error::MalformedAtRest("unread author missing"))?
                .0;
            if author == self.ch.me() || self.rendered.fact(&key.1)?.is_none() {
                continue;
            }
            let tracked = self
                .rendered
                .retention(&key.1)?
                .ok_or(Error::MalformedAtRest("rendered row retention missing"))?;
            let ttl = if tracked.steps {
                self.ch.effective_step_retention()
            } else {
                self.ch.effective_retention()
            };
            if (ttl == 0
                || self.ch.now_hint < tracked.base().saturating_add(ttl.saturating_mul(1_000)))
                && !self.ch.retention_fence()[usize::from(tracked.steps)].covers(
                    tracked.base(),
                    tracked.first_seen_ms,
                    tracked.arrival,
                    &self.rendered,
                )?
            {
                out.push(key.1);
            }
        }
        out.reverse();
        Ok(out)
    }

    fn accepted_cache_answer(&mut self, query: Query, bytes: usize) -> Answer<Reply> {
        use super::legacy_provisional::LEGACY_HISTORY_REQUIRED;
        // Counts, agreement and operation/attention authority require the completed current
        // projection. Cached row selection and its stable cursors remain usable.
        if !matches!(
            &query,
            Query::ViewPage { .. }
                | Query::ViewRows { .. }
                | Query::ViewRevision { .. }
                | Query::DisplayRevision
                | Query::ReadRevision
                | Query::ArrivalHead
                | Query::NoticeState
                | Query::NoticeExact { .. }
                | Query::NoticePage { .. }
                | Query::CursorPage { .. }
                | Query::Arrival { .. }
                | Query::Filtered { .. }
                | Query::Read { .. }
                | Query::Older { .. }
                | Query::Exact { .. }
        ) {
            return Err(Failure::Request(LEGACY_HISTORY_REQUIRED));
        }
        if matches!(&query, Query::ViewPage { .. } | Query::Older { .. })
            && self.rendered.retention_pending(
                self.ch.now_hint,
                self.ch.effective_retention(),
                self.ch.effective_step_retention(),
                self.ch.walk_fence(),
            )?
        {
            return Err(Failure::Request(LEGACY_HISTORY_REQUIRED));
        }
        // The completed current authority and consent projection are held by the open room.
        // This unchanged read must not open even the governance header: acceptance invalidates
        // readiness and the bounded governance turn publishes the next in-memory revision.
        self.ch.require_governance_display(self.ch.now_hint)?;
        let me = self.ch.me();
        let answer = self.body_answer(query, bytes)?;
        let facts = self.ch.consent_facts()?;
        let check = |row: &MessageRow| -> Answer<()> {
            // Owed placeholders are not accepted bodies. Do not expose unpublished
            // projection work or label it as an empty historical message.
            if row.owed {
                return Err(Failure::Request(LEGACY_HISTORY_REQUIRED));
            }
            if row.author != me
                && !self
                    .ch
                    .legacy_cache_trusted
                    .as_ref()
                    .is_some_and(|trusted| trusted.contains(&row.author))
            {
                return Err(Failure::Request(LEGACY_HISTORY_REQUIRED));
            }
            let entry = self
                .rendered
                .order()
                .entry(&row.entry_hash)?
                .ok_or(Error::MalformedAtRest("cached row source missing"))?;
            if row.author != me && !facts.can_read(&me, &row.author) {
                #[cfg(feature = "authority-candidate")]
                let current = self
                    .rendered
                    .read_index()
                    .current_body(&entry, super::current::wall())?
                    .is_some();
                #[cfg(not(feature = "authority-candidate"))]
                let current = false;
                if !current {
                    return Err(Failure::Request(LEGACY_HISTORY_REQUIRED));
                }
            }
            if self
                .entry_expiry(&entry)?
                .is_some_and(|at| self.ch.now_hint >= at)
            {
                return Err(Failure::Request(LEGACY_HISTORY_REQUIRED));
            }
            Ok(())
        };
        match &answer {
            Reply::Rows(rows) | Reply::Older { rows, .. } | Reply::Page { rows, .. } => {
                for row in rows {
                    check(row)?;
                }
            }
            Reply::CursorPage(page) => {
                for row in &page.rows {
                    check(row)?;
                }
            }
            Reply::NoticeExact(Some(row)) => check(&row.row)?,
            Reply::NoticePage(page) => {
                for row in &page.rows {
                    check(&row.row)?;
                }
            }
            Reply::Exact(row) => check(row)?,
            Reply::DisplayRevision(_)
            | Reply::ArrivalHead(_)
            | Reply::NoticeState(_)
            | Reply::NoticeExact(None) => {}
            _ => return Err(Failure::Request(LEGACY_HISTORY_REQUIRED)),
        }
        Ok(answer)
    }

    /// "Not received yet" rows are shown and counted only while the room's governance is
    /// current and every row has been decided under it (`OwedDecided`); otherwise their decision
    /// is open, and a placeholder written before stays out of every page and count.
    fn owed_shown(&self) -> bool {
        owed_rows_shown_undecided() || (self.ch.owed_shown && !self.provisional)
    }
    fn is_owed(&self, hash: &Digest32) -> Result<bool> {
        Ok(self.owed_shown() && self.rendered.is_owed(hash)?)
    }
    /// Whether `hash` is the position of a signed message whose body this node does not hold:
    /// where a "not received yet" row stands, shown or not. A page cursor is a position, not a
    /// claim that its row is shown: a placeholder hidden or refused since a client took it as
    /// its cursor still anchors the next page, which is answered without the rows not shown.
    fn owed_position(&self, hash: &Digest32) -> Result<bool> {
        Ok(self.rendered.order().entry(hash)?.is_some_and(|entry| {
            entry.payload.is_none()
                && entry
                    .skeleton
                    .v2
                    .as_ref()
                    .is_some_and(|v2| v2.kind == crate::log::history::SignedEntryKind::Content)
        }))
    }
    fn owed_before(&self, before: Option<(u64, Digest32)>) -> Result<u64> {
        if !self.owed_shown() {
            return Ok(0);
        }
        self.rendered.owed_before(before)
    }
    fn owed_step(
        &self,
        cursor: Option<(u64, Digest32)>,
        backwards: bool,
    ) -> Result<Option<(u64, Digest32)>> {
        if !self.owed_shown() {
            return Ok(None);
        }
        self.rendered.owed_step(cursor, backwards)
    }

    fn row(&self, hash: &Digest32) -> Result<Option<MessageRow>> {
        let order = self.rendered.order();
        if let Some(row) = self.rendered.row(hash)? {
            let entry = order
                .entry(hash)?
                .ok_or(Error::MalformedAtRest("rendered entry missing"))?;
            if entry.skeleton.author_id != row.author {
                return Err(Error::MalformedAtRest("rendering author differs"));
            }
            if self
                .entry_expiry(&entry)?
                .is_some_and(|at| self.ch.now_hint >= at)
                && !self.rendered.expiry_body_visible()
            {
                return Ok(None);
            }
            return Ok(Some(Self::message(row)));
        }
        if !self.is_owed(hash)? {
            return Ok(None);
        }
        let Some(entry) = order.entry(hash)? else {
            return Ok(None);
        };
        if entry.payload.is_some()
            || !self
                .rendered
                .missing_contains(&entry.skeleton.author_id, entry.skeleton.seq)?
            || owed_window(
                &entry,
                self.ch.now_hint,
                self.ch.lifetimes().at(),
                self.place_age(&entry)?,
                &self.rendered,
            )?
            .is_none()
            || self.legacy_is_session_current(hash)?
        {
            return Ok(None);
        }
        Ok(Some(MessageRow {
            entry_hash: *hash,
            author: entry.skeleton.author_id,
            created_millis: entry.skeleton.claimed_ms,
            text: String::new(),
            arrival: 0,
            late: false,
            owed: true,
        }))
    }
    fn message(row: Rendered) -> MessageRow {
        MessageRow {
            entry_hash: row.entry_hash,
            author: row.author,
            created_millis: row.created_millis,
            text: row.text,
            arrival: row.arrival,
            late: row.late,
            owed: false,
        }
    }
    fn arrival(&self, after: &mut Option<u64>) -> Result<Option<MessageRow>> {
        let next = self
            .rendered
            .step(None, false, after.map(|id| (id, [u8::MAX; 32])), false)?;
        let Some(((id, hash), _)) = next else {
            return Ok(None);
        };
        *after = Some(id);
        self.row(&hash)
    }

    fn display(
        &self,
        cursor: &mut Option<(u64, Digest32)>,
        backwards: bool,
    ) -> Answer<Option<MessageRow>> {
        let rendered = self
            .rendered
            .step(None, true, *cursor, backwards)?
            .map(|(key, _)| key);
        let owed = self.owed_step(*cursor, backwards)?;
        let key = match (rendered, owed) {
            (Some(a), Some(b)) => Some(if backwards { a.max(b) } else { a.min(b) }),
            (a, b) => a.or(b),
        };
        let Some(key) = key else {
            return Ok(None);
        };
        *cursor = Some(key);
        self.row(&key.1)?.ok_or(Failure::Expired).map(Some)
    }

    fn count_before(&self, before: Option<(u64, Digest32)>) -> Result<u64> {
        let rendered = match before {
            Some(mark) => self.rendered.before(mark)?,
            None => self.rendered.count()?,
        };
        let owed = self.owed_before(before)?;
        if owed != 0 {
            self.require_classification_complete()?;
        }
        rendered
            .checked_add(owed)
            .ok_or(Error::MalformedAtRest("visible row count overflow"))
    }

    fn mark(&self, hash: Digest32, arrival: bool, why: &'static str) -> Answer<MessageRow> {
        let row = self.row(&hash)?.ok_or(Failure::Request(why))?;
        if arrival && row.owed {
            return Err(Failure::Request(why));
        }
        Ok(row)
    }

    fn view_instance(&self, instance: [u8; 16]) -> Answer<()> {
        if instance != self.rendered.history_instance() {
            return Err(Failure::Request(
                "the saved room changed; open its current page again",
            ));
        }
        Ok(())
    }

    /// The continuation token of `vox room read --hashes` pages: the saved room and the kind
    /// of key its cursors carry. It moves only when the saved room is replaced.
    fn order_token(&self) -> u64 {
        let token = crate::hash::sha256_concat(&[
            b"vox-room-display-order-v2",
            &self.rendered.history_instance(),
        ]);
        let mut current = [0; 8];
        current.copy_from_slice(&token[..8]);
        u64::from_be_bytes(current)
    }

    fn view_filter(&self, view: &crate::node::api::RoomView) -> Answer<Filter> {
        use crate::node::api::RoomView;
        match view {
            RoomView::General | RoomView::All => {
                if !self.rendered.room_views_ready()? {
                    return Err(Failure::Request(
                        "the room is preparing selected history; retry",
                    ));
                }
                Ok(Filter::General)
            }
            RoomView::Tag(tag) => {
                if !vox_agentcomms::envelope::is_valid_tag(tag) {
                    return Err(Failure::Request("invalid room history tag"));
                }
                Ok(Filter::Tag(tag.clone()))
            }
        }
    }
    fn view_contains(&self, filter: &Filter, hash: &Digest32) -> Result<bool> {
        Ok(self.rendered.contains(filter, hash)?
            || (matches!(filter, Filter::General) && self.is_owed(hash)?))
    }
    fn view_page(
        &self,
        view: &crate::node::api::RoomView,
        instance: Option<[u8; 16]>,
        before: Option<Digest32>,
        limit: usize,
        bytes: usize,
    ) -> Answer<Reply> {
        if instance.is_some_and(|value| value != self.rendered.history_instance()) {
            return Err(Failure::Request(
                "the saved room changed; open its current page again",
            ));
        }
        if before.is_some() && instance.is_none() {
            return Err(Failure::Request(
                "an earlier selected page requires its saved room identity",
            ));
        }
        let filter = self.view_filter(view)?;
        let mut cursor = match before {
            Some(hash) => {
                if self.view_contains(&filter, &hash)? {
                    self.mark(
                        hash,
                        false,
                        "cursor not among this room's selected messages",
                    )?;
                } else if !(matches!(filter, Filter::General) && self.owed_position(&hash)?) {
                    return Err(Failure::Request(
                        "cursor not among this room's selected messages",
                    ));
                }
                self.rendered.order().key(&hash)?
            }
            None => None,
        };
        let mut total = self.rendered.selected_before(&filter, cursor)?;
        if matches!(filter, Filter::General) {
            let owed = self.owed_before(cursor)?;
            if owed != 0 {
                self.require_classification_complete()?;
            }
            total = total
                .checked_add(owed)
                .ok_or(Error::MalformedAtRest("selected history count overflow"))?;
        }
        let mut rows = Vec::new();
        let mut used = 0usize;
        for _ in 0..limit.min(128) {
            let rendered = self
                .rendered
                .step(Some(&filter), true, cursor, true)?
                .map(|(key, _)| key);
            let owed = if matches!(filter, Filter::General) {
                self.owed_step(cursor, true)?
            } else {
                None
            };
            let key = match (rendered, owed) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            };
            let Some(key) = key else {
                break;
            };
            let row = self
                .row(&key.1)?
                .ok_or(Error::MalformedAtRest("selected visible row missing"))?;
            let cost = row
                .text
                .len()
                .saturating_add(crate::node::ipc::ROW_OVERHEAD);
            if !rows.is_empty() && used.saturating_add(cost) > bytes {
                break;
            }
            used = used.saturating_add(cost);
            cursor = Some(key);
            rows.push(row);
        }
        let older = total
            .checked_sub(rows.len() as u64)
            .ok_or(Error::MalformedAtRest(
                "selected history count smaller than page",
            ))?;
        rows.reverse();
        Ok(Reply::Older {
            rows,
            older,
            provisional: self.provisional,
        })
    }

    fn filtered(
        &self,
        selection: Selection,
        since: Option<Digest32>,
        resume: Option<u64>,
        limit: usize,
        bytes: usize,
    ) -> Answer<Reply> {
        let filters = selection.filters();
        if filters.len() > crate::node::ipc::PAGE_ENTRIES {
            return Err(Failure::Request("too many history filters"));
        }
        if filters.is_empty() {
            return Ok(Reply::Page {
                rows: Vec::new(),
                next: None,
            });
        }
        let mut cursor = resume;
        if let Some(hash) = since {
            if !selection.matches(&self.rendered, &hash)? {
                return Err(Failure::Request(
                    "cursor not among this room's selected messages",
                ));
            }
            // As `Query::Read`: a message that came back (MP-11) arrived again, past what
            // arrived while it was away, so its hash no longer says where a reader was.
            if self
                .rendered
                .read_index()
                .retention(&hash)?
                .is_some_and(|tracked| tracked.returned)
                && !crate::node::mp11_mutant(
                    "VOX_MUTANT_MP11_FILTERED_HASH",
                    "a filtered or thread read from a message that came back is answered",
                )
            {
                return Err(Failure::Request(crate::node::ipc::CAME_BACK));
            }
            let arrival = self
                .rendered
                .fact(&hash)?
                .ok_or(Failure::Request(
                    "cursor not among this room's selected messages",
                ))?
                .cache;
            cursor = Some(cursor.map_or(arrival, |c| c.max(arrival)));
        }
        let mut base = 0;
        if matches!(selection, Selection::All(_)) {
            let mut least = u64::MAX;
            for (i, filter) in filters.iter().enumerate() {
                let count = self.rendered.summary(filter)?.0;
                if count < least {
                    base = i;
                    least = count;
                }
            }
        }
        let mut rows = Vec::new();
        let mut used = 0usize;
        for _ in 0..256 {
            if rows.len() >= limit.min(crate::node::ipc::PAGE_ENTRIES)
                || (!rows.is_empty() && used >= bytes)
            {
                return Ok(Reply::Page { rows, next: cursor });
            }
            let after = cursor.map(|c| (c, [u8::MAX; 32]));
            let next = if matches!(selection, Selection::All(_)) {
                self.rendered
                    .step(Some(&filters[base]), false, after, false)?
                    .map(|(k, _)| k)
            } else {
                let mut next = None;
                for filter in filters {
                    if let Some((key, _)) = self.rendered.step(Some(filter), false, after, false)? {
                        next = Some(next.map_or(key, |old: (u64, Digest32)| old.min(key)));
                    }
                }
                next
            };
            let Some((arrival, hash)) = next else {
                return Ok(Reply::Page { rows, next: None });
            };
            if selection.matches(&self.rendered, &hash)? {
                let Some(row) = self.row(&hash)? else {
                    cursor = Some(arrival);
                    continue;
                };
                let cost = row
                    .text
                    .len()
                    .saturating_add(crate::node::ipc::ROW_OVERHEAD);
                if !rows.is_empty() && used.saturating_add(cost) > bytes {
                    return Ok(Reply::Page { rows, next: cursor });
                }
                used = used.saturating_add(cost);
                rows.push(row);
            }
            cursor = Some(arrival);
        }
        Ok(Reply::Page { rows, next: cursor })
    }

    fn head(&self) -> Result<HistoryCursor> {
        Ok(HistoryCursor {
            instance: self.rendered.history_instance(),
            arrival: self
                .rendered
                .step(None, false, None, true)?
                .map_or(0, |(_, fact)| fact.cache),
        })
    }
    fn notice_state(&self) -> Result<NoticeState> {
        Ok(NoticeState {
            head: self.head()?,
            revision: NoticeRevision {
                incarnation: self.ch.gen.clone(),
                facts: [
                    self.ch.display_rewrite,
                    self.ch.effective_retention(),
                    self.ch.effective_step_retention(),
                    self.ch.classification_revision,
                    self.ch.display_removals,
                ],
            },
            now_ms: self.ch.now_hint,
        })
    }
    fn notice_row(&self, row: MessageRow) -> Result<Option<NoticeRow>> {
        if row.owed {
            return Ok(None);
        }
        let entry = self
            .rendered
            .order()
            .entry(&row.entry_hash)?
            .ok_or(Error::MalformedAtRest("notice entry missing"))?;
        let expires = self.entry_expiry(&entry)?;
        Ok(expires
            .is_none_or(|at| self.ch.now_hint < at)
            .then_some(NoticeRow { row, expires }))
    }
    fn cursor_page(
        &self,
        after: Option<HistoryCursor>,
        selection: Option<Selection>,
        limit: usize,
        bytes: usize,
    ) -> Answer<MessagePage> {
        let instance = self.rendered.history_instance();
        let after = after.filter(|c| c.instance == instance).map(|c| c.arrival);
        let answer = match selection {
            Some(selection) => self.filtered(selection, None, after, limit, bytes)?,
            None => self.answer(Query::Arrival { after, limit }, bytes)?,
        };
        let Reply::Page { rows, next } = answer else {
            return Err(Failure::Storage(Error::MalformedAtRest(
                "unexpected arrival page",
            )));
        };
        Ok(MessagePage {
            rows,
            instance,
            next: next.map(|arrival| HistoryCursor { instance, arrival }),
            provisional: self.provisional,
        })
    }

    fn member_hellos(
        &self,
        instance: Option<[u8; 16]>,
        known: Option<Digest32>,
        before: Option<(u64, Digest32)>,
        bytes: usize,
    ) -> Answer<Reply> {
        if let Some(instance) = instance {
            self.view_instance(instance)?;
        }
        if (known.is_some() && instance.is_none()) || (before.is_some() && known.is_none()) {
            return Err(Failure::Request(
                "member metadata continuation lacks its room/revision",
            ));
        }
        // Track the earliest expiry of rows handed to clients, including earlier
        // continuation pages. Pinned roots can outlive these rows; expiry must change
        // the selection token even when no committed index has changed.
        if self
            .ch
            .member_hello_expiry
            .get()
            .is_some_and(|at| self.ch.now_hint >= at)
        {
            self.ch
                .member_hello_epoch
                .set(self.ch.member_hello_epoch.get().wrapping_add(1));
            self.ch.member_hello_expiry.set(None);
        }
        let filter = Filter::Type(vox_agentcomms::envelope::HELLO.into());
        let members = self.ch.members();
        use sha2::{Digest, Sha256};
        let mut stamp = Sha256::new();
        stamp.update(b"vox-member-hello-selection-v1");
        stamp.update(self.ch.channel_id());
        stamp.update(self.ch.me());
        stamp.update(self.rendered.history_instance());
        for value in [
            self.ch.incarnation,
            self.rendered.filter_display_root(&filter)?,
            self.rendered.display_roots()[3],
            self.ch.effective_retention(),
            self.ch.effective_step_retention(),
            self.ch.member_hello_epoch.get(),
        ] {
            stamp.update(value.to_be_bytes());
        }
        stamp.update((members.len() as u64).to_be_bytes());
        for member in members {
            stamp.update(member);
        }
        let revision: Digest32 = stamp.finalize().into();
        let mut page = crate::node::api::MemberHelloPage {
            instance: self.rendered.history_instance(),
            revision,
            unchanged: known == Some(revision) && before.is_none(),
            rows: Vec::new(),
            next: None,
        };
        if page.unchanged {
            return Ok(Reply::MemberHellos(page));
        }
        // A changed selection explicitly restarts at its newest row. Clients replace their
        // small per-current-member map when the returned revision changes.
        let mut cursor = if known == Some(revision) {
            before
        } else {
            None
        };
        if let Some((clock, hash)) = cursor {
            if !self.rendered.contains(&filter, &hash)?
                || self.rendered.order().key(&hash)? != Some((clock, hash))
            {
                return Err(Failure::Request(
                    "member metadata cursor is not in this selection",
                ));
            }
        }
        let mut used = 0usize;
        for _ in 0..256 {
            let Some((key, _)) = self.rendered.step(Some(&filter), true, cursor, true)? else {
                return Ok(Reply::MemberHellos(page));
            };
            let entry = self
                .rendered
                .order()
                .entry(&key.1)?
                .ok_or(Error::MalformedAtRest("member hello entry missing"))?;
            let author = entry.skeleton.author_id;
            if members.binary_search(&author).is_ok() {
                let Some(row) = self.row(&key.1)? else {
                    cursor = Some(key);
                    continue;
                };
                let cost = row
                    .text
                    .len()
                    .saturating_add(crate::node::ipc::ROW_OVERHEAD);
                if !page.rows.is_empty() && used.saturating_add(cost) > bytes {
                    page.next = cursor;
                    return Ok(Reply::MemberHellos(page));
                }
                used = used.saturating_add(cost);
                if let Some(at) = self.entry_expiry(&entry)? {
                    self.ch.member_hello_expiry.set(Some(
                        self.ch
                            .member_hello_expiry
                            .get()
                            .map_or(at, |previous| previous.min(at)),
                    ));
                }
                page.rows.push(row);
            }
            cursor = Some(key);
            if page.rows.len() >= crate::node::ipc::MEMBER_HELLO_ROWS || used >= bytes {
                page.next = cursor;
                return Ok(Reply::MemberHellos(page));
            }
        }
        page.next = cursor;
        Ok(Reply::MemberHellos(page))
    }

    fn answer(&self, query: Query, bytes: usize) -> Answer<Reply> {
        let cursor_error = "cursor not in this room's timeline";
        match query {
            Query::MemberHellos {
                instance,
                revision,
                before,
            } => self.member_hellos(instance, revision, before, bytes),
            Query::ViewPage {
                view,
                instance,
                before,
                limit,
            } => self.view_page(&view, instance, before, limit, bytes),
            Query::ViewRows {
                view,
                instance,
                entries,
            } => {
                self.view_instance(instance)?;
                if entries.len() > crate::node::ipc::MAX_FIND {
                    return Err(Failure::Request("too many message ids"));
                }
                let filter = self.view_filter(&view)?;
                let mut found = BTreeMap::new();
                let mut used = 0usize;
                for hash in entries {
                    if !self.view_contains(&filter, &hash)? {
                        continue;
                    }
                    if let Some(row) = self.row(&hash)? {
                        let key = self
                            .rendered
                            .order()
                            .key(&hash)?
                            .ok_or(Error::MalformedAtRest("selected located row order missing"))?;
                        if found.contains_key(&key) {
                            continue;
                        }
                        used = used.saturating_add(row.text.len() + crate::node::ipc::ROW_OVERHEAD);
                        if !found.is_empty() && used > bytes {
                            return Err(Failure::Request(
                                crate::node::ipc::ROOM_VIEW_CHUNK_TOO_LARGE,
                            ));
                        }
                        found.insert(key, row);
                    }
                }
                // One bounded snapshot, released before IPC writes or waits. An unrelated
                // arrival cannot invalidate the middle of this selected chunk.
                Ok(Reply::Rows(found.into_values().collect()))
            }
            Query::ViewRevision {
                view,
                instance,
                entries,
            } => {
                self.view_instance(instance)?;
                if entries.len() > crate::node::ipc::MAX_ROOM_SELECTION {
                    return Err(Failure::Request("too many held message ids"));
                }
                let filter = self.view_filter(&view)?;
                use sha2::{Digest, Sha256};
                let mut hash = Sha256::new();
                hash.update(b"vox-room-held-selection-v1");
                hash.update(self.ch.channel_id());
                hash.update(instance);
                hash.update(self.ch.incarnation.to_be_bytes());
                hash.update(self.ch.effective_retention().to_be_bytes());
                hash.update(self.ch.effective_step_retention().to_be_bytes());
                // A render epoch is a rewrite, not an ordinary append. No whole-history
                // count, root or arrival generation belongs to this selected-ID fence.
                hash.update(self.rendered.display_roots()[3].to_be_bytes());
                match view {
                    crate::node::api::RoomView::General => hash.update([0]),
                    crate::node::api::RoomView::All => hash.update([1]),
                    crate::node::api::RoomView::Tag(tag) => {
                        hash.update([2]);
                        hash.update((tag.len() as u64).to_be_bytes());
                        hash.update(tag.as_bytes());
                    }
                }
                hash.update((entries.len() as u64).to_be_bytes());
                for entry in entries {
                    hash.update(entry);
                    if !self.view_contains(&filter, &entry)? {
                        hash.update([0]);
                        continue;
                    }
                    let fact = self.rendered.fact(&entry)?;
                    if let Some(fact) = fact {
                        let source = self
                            .rendered
                            .order()
                            .entry(&entry)?
                            .ok_or(Error::MalformedAtRest("held selection entry missing"))?;
                        if self
                            .entry_expiry(&source)?
                            .is_some_and(|at| self.ch.now_hint >= at)
                        {
                            hash.update([0]);
                            continue;
                        }
                        // The immutable entry/cache binding identifies the body without
                        // decrypting every selected body just to fingerprint the window.
                        hash.update([1]);
                        for value in [fact.cache, fact.epoch, fact.shown, fact.created] {
                            hash.update(value.to_be_bytes());
                        }
                    } else if let Some(row) = self.row(&entry)? {
                        // No render fact means only a currently readable owed placeholder
                        // can reach here. row() rechecks missing membership and expiry.
                        hash.update([2]);
                        hash.update(row.author);
                        hash.update(row.created_millis.to_be_bytes());
                    } else {
                        hash.update([0]);
                        continue;
                    }
                    let key = self
                        .rendered
                        .order()
                        .key(&entry)?
                        .ok_or(Error::MalformedAtRest("held selection order missing"))?;
                    if let Some(fact) = fact {
                        // An insertion elsewhere can alter the visible late label while this
                        // entry's own locator/order stays fixed. Hash only the derived bit,
                        // not the unrelated suffix root/count that produced it.
                        let (_, late) = self.rendered.display_timing(key, fact)?;
                        hash.update([u8::from(late)]);
                    }
                    hash.update(key.0.to_be_bytes());
                    hash.update(key.1);
                }
                Ok(Reply::DisplayRevision(hash.finalize().into()))
            }
            // The display token moves with whatever a person could see change, an arrival too:
            // a client caching a summary refreshes on it. The read token a read spanning
            // requests compares moves only when the saved or open room was replaced: no
            // admission reorders rows already read (display keys are fixed at publication).
            query @ (Query::DisplayRevision | Query::ReadRevision) => {
                use sha2::{Digest, Sha256};
                let mut hash = Sha256::new();
                hash.update(b"vox-room-history-revision-v2");
                hash.update(self.ch.channel_id());
                hash.update(self.rendered.history_instance());
                hash.update(self.ch.incarnation.to_be_bytes());
                #[cfg(feature = "test-knobs")]
                hash.update(Revision::of(self.ch).arrivals.to_be_bytes());
                if matches!(query, Query::DisplayRevision) {
                    for fact in [
                        self.ch.generation,
                        self.ch.display_rewrite,
                        self.rendered.count()?,
                        self.ch.body_generation,
                        self.ch.classification_revision,
                        self.ch.effective_retention(),
                        self.ch.effective_step_retention(),
                    ] {
                        hash.update(fact.to_be_bytes());
                    }
                    for root in self.rendered.display_roots() {
                        hash.update(root.to_be_bytes());
                    }
                }
                Ok(Reply::DisplayRevision(hash.finalize().into()))
            }
            // One snapshot answers the whole question, so it is never refused because the room
            // moved. Rendered rows are keyed by their hash: a prefix is one range of that index.
            Query::Prefix { prefix } => {
                // The lowest hash with this prefix: the prefix padded with zero bits ('a').
                if prefix.is_empty() {
                    return Err(Failure::Request("invalid entry prefix"));
                }
                let start = crate::node::link::b32_decode(&format!("{prefix:a<52}"), "prefix")
                    .map_err(|_| Failure::Request("invalid entry prefix"))?;
                let mut entries = Vec::new();
                let mut from = Some(start);
                while let Some(at) = from {
                    let Some(hash) = self.rendered.rendered_from(&at)? else {
                        break;
                    };
                    if !crate::node::link::b32_encode(&hash).starts_with(prefix.as_str()) {
                        break;
                    }
                    // Only what this reader may read now, as a plain read: not an expired row.
                    if self.row(&hash)?.is_some()
                        || crate::node::mp11_mutant(
                            "VOX_MUTANT_PREFIX_MATCHES_UNREADABLE",
                            "a reply prefix matches a message this reader cannot read",
                        )
                    {
                        let (clock, _) = self
                            .rendered
                            .order()
                            .key(&hash)?
                            .ok_or(Error::MalformedAtRest("rendered entry not published"))?;
                        entries.push((hash, clock));
                        if entries.len() > crate::node::ipc::PREFIX_MATCHES
                            || crate::node::mp11_mutant(
                                "VOX_MUTANT_PREFIX_FIRST_MATCH",
                                "a reply prefix resolves to its first match",
                            )
                        {
                            break;
                        }
                    }
                    from = successor_hash(hash);
                }
                entries.sort_by_key(|&(hash, clock)| (clock, hash));
                Ok(Reply::Order {
                    entries,
                    next: None,
                    revision: self.order_token(),
                })
            }
            Query::Governance(_) => Err(Failure::Request(
                "governance requires its checked authority reader",
            )),
            Query::ArrivalHead => Ok(Reply::ArrivalHead(self.head()?)),
            Query::Footers {
                instance,
                entries,
                limit,
            } => {
                if instance != self.rendered.history_instance() {
                    return Err(Failure::Request(
                        "the saved room changed; open its current page again",
                    ));
                }
                if entries.len() > 128
                    || limit == 0
                    || limit > if entries.len() == 1 { 64 } else { 8 }
                {
                    return Err(Failure::Request(
                        "displayed footers exceed one bounded page",
                    ));
                }
                let me = self.ch.me();
                let others: Vec<_> = self
                    .ch
                    .members()
                    .iter()
                    .copied()
                    .filter(|member| *member != me)
                    .collect();
                let mut rows = Vec::new();
                let mut tags = Vec::new();
                for selection in entries {
                    let mut footer = crate::node::api::MessageFooter {
                        entry: selection.entry,
                        present: false,
                        read_by: Vec::new(),
                        read_after: None,
                        held: 0,
                        others: others.len() as u64,
                        pulled_by: Vec::new(),
                        pulled_after: None,
                    };
                    let mut tag = None;
                    if let Some(row) = self
                        .row(&selection.entry)?
                        .filter(|row| !row.owed && row.author == me)
                    {
                        let entry = self
                            .rendered
                            .order()
                            .entry(&selection.entry)?
                            .ok_or(Error::MalformedAtRest("footer entry missing"))?;
                        footer.present = true;
                        (footer.read_by, footer.read_after) = self.rendered.readers_page(
                            &selection.entry,
                            selection.read_after,
                            limit,
                        )?;
                        footer.held = others
                            .iter()
                            .filter(|member| {
                                self.ch
                                    .held
                                    .get(*member)
                                    .is_some_and(|head| *head >= entry.skeleton.seq)
                            })
                            .count() as u64;
                        if let Ok(envelope) = serde_json::from_str::<serde_json::Value>(&row.text) {
                            if envelope.get("type").and_then(serde_json::Value::as_str)
                                == Some(crate::node::shares::FILE)
                            {
                                tag = envelope
                                    .get("data")
                                    .and_then(|data| data.get("tag"))
                                    .and_then(serde_json::Value::as_str)
                                    .filter(|tag| tag.len() <= 512)
                                    .map(str::to_owned);
                            }
                        }
                    }
                    rows.push(footer);
                    tags.push(tag);
                }
                Ok(Reply::Footers { rows, tags })
            }

            Query::Participants { through, after } => {
                self.view_instance(through.instance)?;
                let mut cursor = after;
                let mut rows = Vec::new();
                let mut used = 0usize;
                for examined in 0..16 {
                    let Some((pair, hashes)) =
                        self.rendered.participant_next(cursor, through.arrival)?
                    else {
                        return Ok(Reply::Participants {
                            rows,
                            next: None,
                            examined,
                        });
                    };
                    let mut selected = Vec::with_capacity(3);
                    let mut charge = 0usize;
                    for hash in hashes {
                        let row = self
                            .row(&hash)?
                            .ok_or(Error::MalformedAtRest("public participant row missing"))?;
                        if row.arrival > through.arrival
                            || !vox_agentcomms::envelope::Envelope::parse(&row.text)
                                .is_ok_and(|env| vox_agentcomms::version::counts(&env))
                        {
                            return Err(Failure::Storage(Error::MalformedAtRest(
                                "public participant row binding",
                            )));
                        }
                        charge = charge
                            .saturating_add(row.text.len())
                            .saturating_add(crate::node::ipc::ROW_OVERHEAD);
                        selected.push(row);
                    }
                    if used.saturating_add(charge) > bytes {
                        if rows.is_empty() {
                            return Err(Failure::Request(
                                "public participant witnesses exceed this read's byte capacity",
                            ));
                        }
                        return Ok(Reply::Participants {
                            rows,
                            next: cursor,
                            examined,
                        });
                    }
                    used = used.saturating_add(charge);
                    rows.extend(selected);
                    cursor = Some(pair);
                }
                Ok(Reply::Participants {
                    rows,
                    next: cursor,
                    examined: 16,
                })
            }

            Query::OperationPage {
                author,
                op,
                through,
                after,
                revision,
            } => {
                if through.instance != self.rendered.history_instance() {
                    return Err(Failure::Request(
                        "the saved room changed during operation lookup; retry",
                    ));
                }
                let (current, conflict_at) = self.rendered.operation_state(&author, &op)?;
                let conflict_at = conflict_at.filter(|arrival| *arrival <= through.arrival);
                if revision.is_some_and(|revision| revision != current) {
                    return Err(Failure::Request(
                        "the selected operation changed during lookup; retry",
                    ));
                }
                let mut cursor = after;
                let mut rows = Vec::new();
                let mut used = 0usize;
                let mut examined = 0;
                // Direct created/hash order, with a bounded examined budget even for rows
                // beyond the fixed arrival horizon. No query scans unrelated room history.
                for _ in 0..256 {
                    if rows.len() == crate::node::ipc::PAGE_ENTRIES {
                        return Ok(Reply::OperationPage {
                            rows,
                            next: cursor,
                            revision: current,
                            conflict_at,
                            examined,
                        });
                    }
                    let Some((key, fact)) = self.rendered.operation_next(current, cursor)? else {
                        return Ok(Reply::OperationPage {
                            rows,
                            next: None,
                            revision: current,
                            conflict_at,
                            examined,
                        });
                    };
                    examined += 1;
                    if fact.cache <= through.arrival {
                        let row = self
                            .row(&key.1)?
                            .ok_or(Error::MalformedAtRest("operation row missing"))?;
                        if row.author != author
                            || crate::node::api::structured_kind(&row.text)
                                .and_then(|(_, found)| found)
                                .as_deref()
                                != Some(op.as_str())
                        {
                            return Err(Failure::Storage(Error::MalformedAtRest(
                                "operation row binding",
                            )));
                        }
                        let cost = row
                            .text
                            .len()
                            .saturating_add(crate::node::ipc::ROW_OVERHEAD);
                        if !rows.is_empty() && used.saturating_add(cost) > bytes {
                            return Ok(Reply::OperationPage {
                                rows,
                                next: cursor,
                                revision: current,
                                conflict_at,
                                examined,
                            });
                        }
                        used = used.saturating_add(cost);
                        rows.push(row);
                    }
                    cursor = Some(key);
                }
                Ok(Reply::OperationPage {
                    rows,
                    next: cursor,
                    revision: current,
                    conflict_at,
                    examined,
                })
            }
            Query::NoticeState => Ok(Reply::NoticeState(self.notice_state()?)),
            Query::NoticeExact { entry } => Ok(Reply::NoticeExact(
                self.row(&entry)?
                    .map(|row| self.notice_row(row))
                    .transpose()?
                    .flatten(),
            )),
            Query::CursorPage {
                after,
                selection,
                limit,
            } => Ok(Reply::CursorPage(
                self.cursor_page(after, selection, limit, bytes)?,
            )),
            Query::NoticePage { after } => {
                let page = self.cursor_page(
                    after,
                    Some(Selection::Any(vec![Filter::NoticeCandidates])),
                    crate::node::ipc::PAGE_ENTRIES,
                    bytes,
                )?;
                let mut rows = Vec::with_capacity(page.rows.len());
                for row in page.rows {
                    if let Some(row) = self.notice_row(row)? {
                        rows.push(row);
                    }
                }
                Ok(Reply::NoticePage(NoticePage {
                    rows,
                    next: page.next,
                    state: self.notice_state()?,
                }))
            }
            Query::Arrival { after, limit } => {
                let mut cursor = after;
                let mut rows = Vec::new();
                let mut used = 0usize;
                for _ in 0..crate::node::ipc::PAGE_ENTRIES {
                    if rows.len() >= limit.min(crate::node::ipc::PAGE_ENTRIES)
                        || (!rows.is_empty() && used >= bytes)
                    {
                        break;
                    }
                    let before = cursor;
                    let Some(row) = self.arrival(&mut cursor)? else {
                        if cursor != before {
                            continue;
                        }
                        return Ok(Reply::Page { rows, next: None });
                    };
                    let cost = row
                        .text
                        .len()
                        .saturating_add(crate::node::ipc::ROW_OVERHEAD);
                    if !rows.is_empty() && used.saturating_add(cost) > bytes {
                        return Ok(Reply::Page { rows, next: before });
                    }
                    used = used.saturating_add(cost);
                    rows.push(row);
                }
                Ok(Reply::Page { rows, next: cursor })
            }
            Query::ThreadPage {
                root,
                before,
                after,
            } => {
                if before.is_some() && after.is_some() {
                    return Err(Failure::Request(
                        "choose either earlier or later thread replies",
                    ));
                }
                // In the room's order, by the thread filter's display index: a reply that came
                // back after a removal took it away (MP-11) arrived again but is in its place.
                let display = !crate::node::mp11_mutant(
                    "VOX_MUTANT_MP11_THREAD_ARRIVAL",
                    "a thread page is in arrival order",
                );
                let filter = Filter::Thread(root);
                let anchor = before.or(after);
                let mut cursor = if let Some(hash) = anchor {
                    if !self.rendered.contains(&filter, &hash)? {
                        return Err(Failure::Request(
                            "cursor not among this room's thread replies",
                        ));
                    }
                    let key = if display {
                        self.rendered.order().key(&hash)?
                    } else {
                        self.rendered.fact(&hash)?.map(|fact| (fact.cache, hash))
                    };
                    Some(key.ok_or(Failure::Request(
                        "cursor not among this room's thread replies",
                    ))?)
                } else {
                    None
                };
                let anchor_key = cursor;
                let backwards = before.is_some();
                let mut rows = Vec::new();
                let mut used = 0usize;
                let mut first = None;
                let mut last = None;
                for _ in 0..crate::node::ipc::PAGE_ENTRIES {
                    let Some((key, _)) =
                        self.rendered
                            .step(Some(&filter), display, cursor, backwards)?
                    else {
                        break;
                    };
                    let row = self
                        .row(&key.1)?
                        .ok_or(Error::MalformedAtRest("thread row missing"))?;
                    let cost = row
                        .text
                        .len()
                        .saturating_add(crate::node::ipc::ROW_OVERHEAD);
                    if !rows.is_empty() && used.saturating_add(cost) > bytes {
                        break;
                    }
                    used = used.saturating_add(cost);
                    if first.is_none() {
                        first = Some(key);
                    }
                    last = Some(key);
                    cursor = Some(key);
                    rows.push(row);
                }
                if backwards {
                    rows.reverse();
                    std::mem::swap(&mut first, &mut last);
                }
                let first = first.or(anchor_key);
                let last = last.or(anchor_key);
                let before = match first {
                    Some(key)
                        if self
                            .rendered
                            .step(Some(&filter), display, Some(key), true)?
                            .is_some() =>
                    {
                        Some(key.1)
                    }
                    _ => None,
                };
                let after = match last {
                    Some(key)
                        if self
                            .rendered
                            .step(Some(&filter), display, Some(key), false)?
                            .is_some() =>
                    {
                        Some(key.1)
                    }
                    _ => None,
                };
                Ok(Reply::ThreadPage {
                    rows,
                    before,
                    after,
                })
            }
            Query::ThreadSummary { root, after_author } => {
                let (count, last) = self.rendered.summary(&entry_store::Filter::Thread(root))?;
                let (authors, next) = self.rendered.thread_authors(
                    root,
                    after_author,
                    crate::node::ipc::PAGE_ENTRIES,
                )?;
                Ok(Reply::ThreadSummary {
                    count,
                    last,
                    authors,
                    next,
                })
            }
            Query::Filtered {
                selection,
                since,
                resume,
                limit,
            } => self.filtered(selection, since, resume, limit, bytes),
            Query::Order {
                after,
                revision,
                limit,
            } => {
                // Display keys never move, so an added entry lands where the walk finds it or in
                // the part already listed. Another saved room is another order. The token also
                // names the key kind: a cursor from a Vox whose keys were causal clocks is
                // refused as a changed room, never read as a display key.
                let current = self.order_token();
                #[cfg(feature = "test-knobs")]
                let current = if crate::node::mp11_mutant(
                    "VOX_MUTANT_READ_REFUSES_ARRIVALS",
                    "a read spanning requests is refused when a message arrives",
                ) {
                    self.rendered.directory_revision()
                } else {
                    current
                };
                if revision.is_some_and(|r| r != current) {
                    return Err(Failure::Request(CHANGED));
                }
                let mut cursor = after;
                let mut entries = Vec::new();
                while entries.len() < limit.min(crate::node::ipc::PAGE_ENTRIES) {
                    let Some(key) = self.rendered.order().next(cursor)? else {
                        break;
                    };
                    entries.push((key.1, key.0));
                    cursor = Some(key);
                }
                let next = if entries.len() == limit.min(crate::node::ipc::PAGE_ENTRIES) {
                    cursor
                } else {
                    None
                };
                Ok(Reply::Order {
                    entries,
                    next,
                    revision: current,
                })
            }
            Query::Agreement { entry, types, now } => {
                use crate::node::agreestream::{Answer, MAX_LISTED, STAMP_LEAD_LIMIT_MILLIS};
                if let Some(entry) = entry {
                    let Some(fact) = self.rendered.fact(&entry)? else {
                        return Ok(Reply::Agreement(None));
                    };
                    if fact.created > now.saturating_add(STAMP_LEAD_LIMIT_MILLIS) {
                        return Ok(Reply::Agreement(Some(Answer::ClocksApart)));
                    }
                }
                let filters: Vec<_> = types.into_iter().map(entry_store::Filter::Type).collect();
                if filters.len() > crate::node::ipc::PAGE_ENTRIES {
                    return Err(Failure::Request("too many post types"));
                }
                let mut cursor = None;
                let mut entries = Vec::new();
                loop {
                    let mut next = None;
                    for filter in &filters {
                        if let Some((key, _)) =
                            self.rendered.step(Some(filter), true, cursor, false)?
                        {
                            next = Some(next.map_or(key, |old: (u64, Digest32)| old.min(key)));
                        }
                    }
                    let Some(key) = next else {
                        break;
                    };
                    cursor = Some(key);
                    if entries.len() == MAX_LISTED {
                        return Ok(Reply::Agreement(Some(Answer::TooMany)));
                    }
                    entries.push(key.1);
                }
                Ok(Reply::Agreement(Some(Answer::Holds(entries))))
            }
            Query::Read {
                since,
                after,
                limit,
            } => {
                if since.is_some() && after.is_some() {
                    return Err(Failure::Request(
                        "a read takes a cursor or a page mark, not both",
                    ));
                }
                // A cursor naming a message that came back (MP-11) is refused: it arrived again,
                // and its new arrival is past what arrived while it was away.
                let mut arrival = match since {
                    Some(h) => {
                        let row = self.mark(h, true, cursor_error)?;
                        if self
                            .rendered
                            .read_index()
                            .retention(&h)?
                            .is_some_and(|tracked| tracked.returned)
                            && !crate::node::mp11_mutant(
                                "VOX_MUTANT_MP11_HASH_CURSOR",
                                "a hash cursor naming a message that came back is answered",
                            )
                        {
                            return Err(Failure::Request(crate::node::ipc::CAME_BACK));
                        }
                        Some(row.arrival)
                    }
                    None => None,
                };
                let mut display = match after {
                    Some(h) => {
                        self.mark(h, false, "page mark not in this room's timeline")?;
                        self.rendered.order().key(&h)?
                    }
                    None => None,
                };
                let mut rows = Vec::new();
                let mut used = 0usize;
                while rows.len() < limit && (rows.is_empty() || used < bytes) {
                    let previous_arrival = arrival;
                    let next = if since.is_some() {
                        self.arrival(&mut arrival)?
                    } else {
                        self.display(&mut display, false)?
                    };
                    let Some(row) = next else {
                        if arrival != previous_arrival {
                            return Err(Failure::Expired);
                        }
                        break;
                    };
                    let cost = row
                        .text
                        .len()
                        .saturating_add(crate::node::ipc::ROW_OVERHEAD);
                    if !rows.is_empty() && used.saturating_add(cost) > bytes {
                        break;
                    }
                    used = used.saturating_add(cost);
                    rows.push(row);
                }
                Ok(Reply::Rows(rows))
            }
            Query::Older { before, limit } => {
                let mut cursor = match before {
                    Some(h) => {
                        // A placeholder's position anchors the page shown or not (`owed_position`).
                        if !self.owed_position(&h)? {
                            self.mark(h, false, cursor_error)?;
                        }
                        self.rendered.order().key(&h)?
                    }
                    None => None,
                };
                let total = self.count_before(cursor)?;
                let mut rows = Vec::new();
                let mut used = 0usize;
                while rows.len() < limit && (rows.is_empty() || used < bytes) {
                    let Some(row) = self.display(&mut cursor, true)? else {
                        break;
                    };
                    let cost = row
                        .text
                        .len()
                        .saturating_add(crate::node::ipc::ROW_OVERHEAD);
                    if !rows.is_empty() && used.saturating_add(cost) > bytes {
                        break;
                    }
                    used = used.saturating_add(cost);
                    rows.push(row);
                }
                let older = total
                    .checked_sub(rows.len() as u64)
                    .ok_or(Error::MalformedAtRest("history count smaller than page"))?;
                rows.reverse();
                Ok(Reply::Older {
                    rows,
                    older,
                    provisional: self.provisional,
                })
            }
            Query::Count { since } => {
                let mark = match since {
                    Some(h) => Some(self.mark(h, true, cursor_error)?.arrival),
                    None => None,
                };
                let last = self
                    .rendered
                    .step(None, false, None, true)?
                    .map(|((_, hash), _)| hash);
                let n = match mark {
                    Some(mark) => self.rendered.after_arrival(mark)?,
                    None => self.count_before(None)?,
                };
                Ok(Reply::Count { n, last })
            }
            Query::Position { through } => {
                self.view_instance(through.instance)?;
                let last = self
                    .rendered
                    .step(None, false, Some((through.arrival, [u8::MAX; 32])), true)?
                    .map(|((_, hash), _)| hash);
                let n = self
                    .rendered
                    .count()?
                    .saturating_sub(self.rendered.after_arrival(through.arrival)?);
                Ok(Reply::Count { n, last })
            }
            Query::UnreadSummary => {
                use vox_agentcomms::attention::{unread_level, UnreadLevel};
                let mut summary = crate::node::api::UnreadSummary::default();
                let me = self.ch.me();
                let name = crate::node::link::b32_encode(&me);
                let mut cursor = None;
                let mut examined = 0;
                let mut reached_read = false;
                for _ in 0..UNREAD_LOOKED {
                    let Some((key, _)) = self.rendered.step(None, true, cursor, true)? else {
                        break;
                    };
                    cursor = Some(key);
                    examined += 1;
                    if self.rendered.was_read(&key.1, &me)? {
                        reached_read = true;
                        break;
                    }
                    let Some(row) = self.row(&key.1)? else {
                        continue;
                    };
                    if row.author == me {
                        continue;
                    }
                    match unread_level(&row.text, Some(&name)) {
                        UnreadLevel::ToYou => {
                            summary.addressed += 1;
                            if vox_agentcomms::envelope::Envelope::parse(&row.text)
                                .is_ok_and(|e| e.urgent)
                            {
                                summary.urgent += 1;
                            }
                        }
                        UnreadLevel::New => summary.new += 1,
                        UnreadLevel::Coordination => summary.coordination += 1,
                    }
                    summary.first = Some(row.entry_hash);
                }
                summary.scan_limited = !reached_read
                    && examined == UNREAD_LOOKED
                    && self.rendered.step(None, true, cursor, true)?.is_some();
                Ok(Reply::UnreadSummary(summary))
            }
            Query::LocateUnread => {
                let entries = self.unread()?;
                let mut found = BTreeSet::new();
                for hash in entries {
                    let key = self
                        .rendered
                        .order()
                        .key(&hash)?
                        .ok_or(Error::MalformedAtRest("unread order missing"))?;
                    found.insert(key);
                }
                Ok(Reply::Located {
                    entries: found.into_iter().map(|(_, h)| h).collect(),
                    revision: Revision::of(self.ch),
                })
            }
            Query::Locate { entries } => {
                if entries.len() > crate::node::ipc::MAX_FIND {
                    return Err(Failure::Request("too many message ids"));
                }
                let mut found = BTreeSet::new();
                for hash in entries {
                    if self.row(&hash)?.is_some() {
                        let key = self
                            .rendered
                            .order()
                            .key(&hash)?
                            .ok_or(Error::MalformedAtRest("located row order missing"))?;
                        found.insert(key);
                    }
                }
                Ok(Reply::Located {
                    entries: found.into_iter().map(|(_, h)| h).collect(),
                    revision: Revision::of(self.ch),
                })
            }
            Query::Exact { entry, revision } => {
                if !revision.current(self.ch) {
                    return Err(Failure::Request(CHANGED));
                }
                Ok(Reply::Exact(
                    self.row(&entry)?.ok_or(Failure::Request(CHANGED))?,
                ))
            }
        }
    }
}

impl ChannelState {
    pub(crate) fn history_instance(&self, store: &Store) -> Result<[u8; 16]> {
        Ok(self
            .entries
            .render_view(store, &self.sek, &self.channel_id)?
            .history_instance())
    }
    pub(crate) fn last_arrival(&self, store: &Store) -> Result<Option<u64>> {
        self.entries
            .render_view(store, &self.sek, &self.channel_id)?
            .step(None, false, None, true)
            .map(|row| row.map(|(_, fact)| fact.cache))
    }

    /// Bounded saved selection only. Writer maintenance is owned by the room's sweep turn.
    pub(crate) fn saved_history_query(
        &self,
        store: &Store,
        query: Query,
        max_bytes: usize,
        now_ms: u64,
    ) -> std::result::Result<Reply, String> {
        if !matches!(&query, Query::Governance(_) | Query::Agreement { .. }) {
            if let Some(resource) = &self.history_read {
                return resource
                    .query(query, max_bytes, now_ms)
                    .map(|(answer, _)| answer);
            }
        }
        let result = (|| -> Answer<Reply> {
            let query = match query {
                Query::Governance(query) => {
                    return self
                        .governance_page(store, query)
                        .map(Reply::Governance)
                        .map_err(Failure::Storage)
                }
                query => query,
            };
            let mut facts = ReadFacts::capture(self);
            facts.now_hint = facts.now_hint.max(now_ms);
            let rendered = self
                .entries
                .render_view(store, &self.sek, &self.channel_id)?;
            let cache_only = rendered.legacy_cache_only();
            let mut view = View {
                ch: &facts,
                rendered,
                provisional: !facts.governance_current(now_ms),
            };
            if cache_only {
                view.accepted_cache_answer(query, max_bytes)
            } else {
                view.saved_answer(query, max_bytes)
            }
        })();
        result.map_err(|failure| match failure {
            Failure::Request(why) => why.to_owned(),
            Failure::Storage(error) => error.to_string(),
            Failure::Expired => REMOVING_EXPIRED.to_owned(),
        })
    }
}

/// A bounded refresh cursor, never a copy of rows. Policy/classification changes must
/// settle before exact projection answers; ordinary row changes update their own facts.
#[derive(Clone)]
pub(super) struct State {
    /// Unique for this open room in this process; the public token also binds the actor's
    /// random lifetime. An allocator address alone could be reused after closing the room.
    incarnation: u64,
    pub(super) policy: Option<[u64; 3]>,
    pub(super) pending: bool,
    pub(super) cursor: Option<(Digest32, u64)>,
    pub(super) through: Option<(Digest32, u64)>,
    pub(super) cleanup_cursor: Option<(Digest32, u64)>,
    /// `[messages, Session steps]`: what lengthenings keep expired here (`retention::Fence`).
    /// A longer lifetime sets it, when first projected, from what the shorter one had made due,
    /// so a lengthening never brings back what a read here already left out.
    pub(super) fence: [Fence; 2],
    /// The instant this node stopped (or locked) with `policy` in force, saved as it stopped;
    /// `0`: it did not stop cleanly, or the projection has run since. A lengthening first
    /// projected at the next start fences from here, not from that start.
    pub(super) stopped: u64,
    pub(super) generation: u64,
    /// Receipt sequence at the last policy/stop boundary, independent of wall time.
    pub(super) seen_by: u64,
    pub(super) walk_after: entry_store::RetentionCursor,
    /// Not saved: no stored row of either kind is covered by `fence` (`[public rows, private
    /// Session items]`). Set by a cleanup pass that walked the whole due band and removed what
    /// the fences cover; cleared when the fences change, at every open, and (public) when an
    /// arrival or a returning body is stored with a covered retention fact, whether or not it
    /// could be read (`ChannelState::note_covered`). While set, a due walk takes the lifetimes
    /// only: a read public body that arrives covered is removed on arrival, and a received
    /// private item is checked against the fences and never stored covered.
    pub(super) clean: [bool; 2],
}
impl Default for State {
    fn default() -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        Self {
            incarnation: NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            policy: None,
            pending: false,
            cursor: None,
            through: None,
            cleanup_cursor: None,
            fence: [Fence::default(); 2],
            stopped: 0,
            generation: 0,
            seen_by: 0,
            walk_after: [None; 2],
            clean: [false; 2],
        }
    }
}
impl State {
    /// Constant-size restart metadata; exact new fences live in sealed index pages.
    pub(super) fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut e = crate::cbor::Encoder::new();
        e.array(11).uint(2);
        match self.policy {
            Some(policy) => {
                e.array(3);
                for part in policy {
                    e.uint(part);
                }
            }
            None => {
                e.array(0);
            }
        }
        e.uint(u64::from(self.pending));
        for position in [self.cursor, self.through, self.cleanup_cursor] {
            match position {
                Some((author, seq)) => {
                    e.array(2).bytes(&author).uint(seq);
                }
                None => {
                    e.array(0);
                }
            }
        }
        e.array(2);
        for fence in self.fence {
            fence.write(&mut e)?;
        }
        e.uint(self.stopped)
            .uint(self.generation)
            .uint(self.seen_by);
        e.array(2);
        for cursor in self.walk_after {
            match cursor {
                Some((base, hash)) => {
                    e.array(2).uint(base).bytes(&hash);
                }
                None => {
                    e.array(0);
                }
            }
        }
        Ok(e.finish())
    }
    pub(super) fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut d = crate::cbor::Decoder::new(bytes);
        let arity = d.array()?;
        let version = d.uint()?;
        if !((matches!(arity, 6..=8) && version == 1) || (arity == 11 && version == 2)) {
            return Err(Error::MalformedAtRest("projection restart format"));
        }
        let policy = match d.array()? {
            0 => None,
            3 => Some([d.uint()?, d.uint()?, d.uint()?]),
            _ => return Err(Error::MalformedAtRest("projection restart policy")),
        };
        let pending = match d.uint()? {
            0 => false,
            1 => true,
            _ => return Err(Error::MalformedAtRest("projection restart pending")),
        };
        let mut positions = [None; 3];
        for position in &mut positions {
            *position = match d.array()? {
                0 => None,
                2 => Some((
                    d.bytes()?
                        .try_into()
                        .map_err(|_| Error::MalformedAtRest("projection restart author"))?,
                    d.uint()?,
                )),
                _ => return Err(Error::MalformedAtRest("projection restart position")),
            };
        }
        let fence = match arity {
            11 => {
                if d.array()? != 2 {
                    return Err(Error::MalformedAtRest("projection restart fences"));
                }
                [Fence::read(&mut d)?, Fence::read(&mut d)?]
            }
            6 => [Fence::default(); 2],
            7 => match d.array()? {
                2 => {
                    let mut fence = [Fence::default(); 2];
                    for fence in &mut fence {
                        let floor = d.uint()?;
                        if floor != 0 {
                            *fence = Fence::from_pairs(&[Pair {
                                floor,
                                seen_by: u64::MAX,
                            }])
                            .ok_or(Error::MalformedAtRest("projection restart floor"))?;
                        }
                    }
                    fence
                }
                _ => return Err(Error::MalformedAtRest("projection restart floor")),
            },
            _ => {
                if d.array()? != 2 {
                    return Err(Error::MalformedAtRest("projection restart fences"));
                }
                let mut fence = [Fence::default(); 2];
                for fence in &mut fence {
                    let n = d.array()?;
                    if n > crate::node::retention::FENCE_PAIRS {
                        return Err(Error::MalformedAtRest("projection restart fence"));
                    }
                    let mut pairs = Vec::with_capacity(n);
                    for _ in 0..n {
                        if d.array()? != 2 {
                            return Err(Error::MalformedAtRest("projection restart fence"));
                        }
                        pairs.push(Pair {
                            floor: d.uint()?,
                            seen_by: d.uint()?,
                        });
                    }
                    *fence = Fence::from_pairs(&pairs)
                        .ok_or(Error::MalformedAtRest("projection restart fence"))?;
                }
                fence
            }
        };
        let stopped = if arity >= 8 { d.uint()? } else { 0 };
        let generation = if arity == 11 { d.uint()? } else { 0 };
        let seen_by = if arity == 11 { d.uint()? } else { 0 };
        let mut walk_after = [None; 2];
        if arity == 11 {
            if d.array()? != 2 {
                return Err(Error::MalformedAtRest("retention walk cursors"));
            }
            for cursor in &mut walk_after {
                *cursor = match d.array()? {
                    0 => None,
                    2 => Some((
                        d.uint()?,
                        d.bytes()?
                            .try_into()
                            .map_err(|_| Error::MalformedAtRest("retention walk hash"))?,
                    )),
                    _ => return Err(Error::MalformedAtRest("retention walk cursor")),
                };
            }
        }
        d.finish()?;
        Ok(Self {
            policy,
            pending,
            cursor: positions[0],
            through: positions[1],
            cleanup_cursor: positions[2],
            fence,
            stopped,
            generation,
            seen_by,
            walk_after,
            ..Self::default()
        })
    }
    /// The fences a lengthening from the saved lifetimes to `current` saves: the saved ones and
    /// one pair per kind whose lifetime grew, fenced until this node stopped under the shorter
    /// lifetime, or else until `boundary`: the switch's instant, no earlier than any clock a
    /// reader, an arrival or a cleanup of this room applied the shorter lifetime at
    /// (`ChannelState::switch_lifetimes`).
    pub(super) fn fence_in_force(
        &self,
        current: [u64; 2],
        boundary: u64,
        seen_by: u64,
    ) -> [Fence; 2] {
        let until = if self.stopped != 0
            && !crate::node::retention::edge_mutant(crate::node::retention::EdgeMutant::Stopped)
        {
            self.stopped
        } else {
            boundary
        };
        let seen_by = if self.stopped != 0 {
            self.seen_by
        } else {
            seen_by
        };
        crate::node::retention::lengthened(self.fence, self.policy, current, until, seen_by)
    }
    /// What a restart must find exactly as it was last in force: the lifetimes projected, the
    /// fences and the stop instant. A save that changes it is flushed, never left to ride with a
    /// later commit: after a kill, an older copy fences too little (an earlier stop's instant,
    /// or a longer lifetime than the one this node last hid rows by).
    pub(super) fn retention(&self) -> (Option<[u64; 3]>, [Fence; 2], u64, u64, u64) {
        (
            self.policy,
            self.fence,
            self.stopped,
            self.generation,
            self.seen_by,
        )
    }
}
/// The lifetimes in force and their saved fences, captured with a read's publication. Two are
/// equal when they expire the same rows: the walk bounds work, not what is shown.
#[derive(Clone, Copy)]
pub(crate) struct Lifetimes {
    ttl: [u64; 2],
    fence: [Fence; 2],
    generation: u64,
    /// The fences a due walk of public rows still needs (`State::clean`).
    walk: [Fence; 2],
}
impl Lifetimes {
    /// Both lifetimes and the fences in force: those the saved projection record names.
    pub(crate) fn at(&self) -> Expiry {
        Expiry {
            ttl: self.ttl,
            fence: self.fence,
            generation: self.generation,
        }
    }
    /// The fences a walk for due public rows applies: none once no stored row is covered.
    pub(crate) fn walk(&self) -> [Fence; 2] {
        self.walk
    }
}
impl PartialEq for Lifetimes {
    fn eq(&self, other: &Self) -> bool {
        self.ttl == other.ttl && self.fence == other.fence && self.generation == other.generation
    }
}
impl Eq for Lifetimes {}
impl ChannelState {
    /// Whether this room opened after a clean stop and has not run its first projection turn:
    /// it is not published to readers yet (every start projects before it opens), and a
    /// lengthening waiting since the stop already applies, fenced from the stop instant, to its
    /// cleanup, private expiry and arrivals alike. The switch then saves exactly that.
    pub(super) fn opening_after_stop(&self) -> bool {
        self.projection_state.stopped != 0
            && !crate::node::retention::edge_mutant(crate::node::retention::EdgeMutant::Stopped)
    }
    /// The fences in force in this room: the saved ones, or, opening after a clean stop, those
    /// the waiting lengthening saves (see [`Self::lifetimes_in_force`]).
    pub(super) fn retention_fence(&self) -> [Fence; 2] {
        if self.opening_after_stop() {
            let stopped = self.projection_state.stopped;
            return self.projection_state.fence_in_force(
                self.configured_lifetimes(),
                stopped,
                self.projection_state.seen_by,
            );
        }
        self.projection_state.fence
    }
    /// The fences a due walk of `store` (0 public rows, 1 private Session items) applies.
    fn walk_fence(&self, store: usize) -> [Fence; 2] {
        if self.projection_state.clean[store] {
            [Fence::default(); 2]
        } else {
            self.retention_fence()
        }
    }
    /// Both lifetimes in force and their fences.
    pub(super) fn expiry(&self) -> Expiry {
        Expiry {
            ttl: self.lifetimes_in_force(),
            fence: self.retention_fence(),
            generation: self.projection_state.generation,
        }
    }
    /// [`Self::expiry`] for a walk of `store` for what is due (0 public rows, 1 private Session
    /// items): the fences only while a stored item may still be covered (`State::clean`).
    pub(super) fn walk_expiry(&self, store: usize) -> Expiry {
        Expiry {
            ttl: self.lifetimes_in_force(),
            fence: self.walk_fence(store),
            generation: self.projection_state.generation,
        }
    }
    /// What a read of this room needs to apply expiry at its own time.
    pub(super) fn lifetimes(&self) -> Lifetimes {
        Lifetimes {
            ttl: self.lifetimes_in_force(),
            fence: self.retention_fence(),
            walk: self.walk_fence(0),
            generation: self.projection_state.generation,
        }
    }
    /// A cleanup pass of `store` walked everything due and removed it: no stored item of it is
    /// covered by the fences any more.
    pub(super) fn note_clean(&mut self, store: usize) {
        self.projection_state.clean[store] = true;
    }
    /// A body was stored here whose retention fact the fences cover (one this node could not
    /// read, or one not yet removed on arrival): the next cleanup pass of public rows walks the
    /// fences again, and removes it.
    pub(super) fn note_covered(&mut self) {
        self.projection_state.clean[0] = false;
        self.projection_state.walk_after = [None; 2];
    }
}
impl ChannelState {
    /// The "not received yet" row of a signed (v2) message whose body this node does not hold
    /// (ADR-008 LS-33): its created/expiry pair, or `None` when no row stands for it: the body is
    /// held, the entry is private, or it has expired by this node's own reckoning.
    pub(super) fn signed_owed_visibility(
        &self,
        store: &Store,
        entry: &Entry,
        now: u64,
    ) -> Result<Option<(u64, u64)>> {
        if entry.payload.is_some() || self.private_id(store, &entry.entry_hash())?.is_some() {
            return Ok(None);
        }
        let snapshot = store.snapshot()?;
        let age = self.place_age_in(Transaction::Snapshot(&snapshot), entry)?;
        let read = entry_store::fence_snapshot(&snapshot, &self.sek, &self.channel_id);
        owed_window(entry, now.max(self.now_hint), self.expiry(), age, &read)
    }

    /// The row to write for a body-less signed message as its effect lands: `(created, expires,
    /// removal generation)` when its body is owed to this node and has not expired here; `None`
    /// when it is not for this node, not decidable yet (the retention sweep writes it once it
    /// is), private or expired. The generation lets the save refuse a row a removal overtook.
    pub(super) fn signed_owed_row(
        &self,
        store: &Store,
        entry: &Entry,
        now: u64,
    ) -> Result<Option<(u64, u64, u64)>> {
        if owed_rows_unwritten() {
            return Ok(None);
        }
        let generation = self.removal_generation(store)?;
        let owed = match self.checked_governance(store, now) {
            Ok(view) => self.signed_body_owed_to_me(&view, generation, entry, now)?,
            Err(error) if governance::refreshing(&error) => None,
            Err(error) => return Err(error),
        };
        if owed != Some(true) {
            return Ok(None);
        }
        Ok(self
            .signed_owed_visibility(store, entry, now)?
            .map(|(created, expires)| (created, expires, generation)))
    }

    /// Whether the body of a signed message is owed to this node, by this node's own decision
    /// (ADR-036 H-4: owed "until held, expired or refused as not for this node"): a body this
    /// node would admit as a history source ([`Self::history_source_admissible`], the fence a
    /// refill passes: room, epoch admission, an author not frozen by a fork proof), and that
    /// ordinary rendering would show here ([`Self::body_render_decision`]: the author's
    /// eligibility, this node's own readmission cut, the author's consent to this reader).
    /// `Some(true)`: owed, a row may stand for it. `Some(false)`: not for this node, no row.
    /// `None`: not decidable yet, no row shown until it is. Only ordinary signed Content is
    /// shown; a legacy entry keeps its legacy meaning.
    pub(super) fn signed_body_owed_to_me(
        &self,
        view: &governance::View<'_>,
        generation: u64,
        entry: &Entry,
        now: u64,
    ) -> Result<Option<bool>> {
        let Some(v2) = entry.skeleton.v2.as_ref() else {
            return Ok(Some(true));
        };
        if v2.kind != crate::log::history::SignedEntryKind::Content {
            return Ok(Some(false));
        }
        if owed_rows_unchecked() {
            return Ok(Some(true));
        }
        if !self.history_source_admissible(entry) {
            return Ok(Some(false));
        }
        // No body is held here, so nothing of it is readable here yet.
        self.body_render_decision(view, generation, entry, now, || Ok(false))
    }

    /// Whether this room's "not received yet" rows may be shown now: governance is current and
    /// the owed sweep has decided every row under it ([`OwedDecided`]).
    pub(crate) fn owed_rows_shown(&self) -> bool {
        owed_rows_shown_undecided()
            || (self.governance_display_current(self.now_hint) && self.owed_decided.shown())
    }
}

/// Which governance this room's "not received yet" rows were last decided under, in memory
/// only. A row's decision depends on the room's governance (ADR-036 H-4); while governance is
/// refreshing nothing is decided, and a row written before stays in the index with its missing
/// position. So the rows are shown only once the owed sweep (`pending_retention`,
/// `Step::OwedCleanup`) has passed over every missing position under the governance current
/// now: every governance change that becomes current starts a new turn, and until a whole pass
/// has been decided in that turn, no row is shown or counted.
#[derive(Default)]
pub(super) struct OwedDecided {
    turn: u64,
    pass: Option<u64>,
    settled: Option<u64>,
}
impl OwedDecided {
    /// Governance became current with a change: every row waits for a pass decided under it.
    pub(super) fn governance_changed(&mut self) {
        self.turn = self.turn.wrapping_add(1);
    }
    pub(super) fn turn(&self) -> u64 {
        self.turn
    }
    pub(super) fn shown(&self) -> bool {
        owed_rows_shown_undecided() || self.settled == Some(self.turn)
    }
    /// A whole pass decided every owed row under the current governance turn.
    pub(super) fn settled(&self) -> bool {
        self.settled == Some(self.turn)
    }
    /// One owed-sweep page installed: decided in `turn` (`None`: without a current authority
    /// view), starting a pass when `first`, ending it when `last`.
    pub(super) fn page(&mut self, turn: Option<u64>, first: bool, last: bool) {
        if first {
            self.pass = turn;
        } else if self.pass != turn {
            self.pass = None;
        }
        if last {
            if self.pass == Some(self.turn) {
                self.settled = self.pass;
            }
            self.pass = None;
        }
    }
}

/// A "not received yet" row's created/expiry pair: `None` once the body has expired here, by the
/// lifetime in force or by what a lengthening keeps expired (`Expiry::expired`). `age` is the
/// place's `(kind, first sight)` (`place_age_in`); it ages from the claim, never from later
/// than first sight, as a held body does.
pub(super) fn owed_window(
    entry: &Entry,
    now: u64,
    expiry: Expiry,
    (kind, first_seen, arrival): (usize, u64, u64),
    read: &impl crate::node::retention::FenceRead,
) -> Result<Option<(u64, u64)>> {
    let created = entry.skeleton.claimed_ms;
    let base = created.min(first_seen);
    if expiry.expired(kind, base, first_seen, arrival, now, read)? {
        return Ok(None);
    }
    let ttl = expiry.ttl[kind];
    let expires = if ttl == 0 {
        u64::MAX
    } else {
        base.saturating_add(ttl.saturating_mul(1_000))
    };
    Ok(Some((created, expires)))
}

/// `VOX_TEST_OWED_ROW=unwritten` (ADR-008 LS-33, proofs only): a signed message whose body has
/// not arrived gets no "not received yet" row.
#[cfg(feature = "test-knobs")]
pub(super) fn owed_rows_unwritten() -> bool {
    owed_row_mutant() == Some("unwritten")
}
#[cfg(not(feature = "test-knobs"))]
pub(super) const fn owed_rows_unwritten() -> bool {
    false
}

/// `VOX_TEST_OWED_ROW=unchecked` (ADR-036 H-4, proofs only): a row is written for every
/// body-less signed message, whether or not its body is for this node.
#[cfg(feature = "test-knobs")]
fn owed_rows_unchecked() -> bool {
    owed_row_mutant() == Some("unchecked")
}
#[cfg(not(feature = "test-knobs"))]
const fn owed_rows_unchecked() -> bool {
    false
}

/// `VOX_TEST_OWED_ROW=undecided` (proofs only): "not received yet" rows are shown while their
/// decision is open (governance refreshing, or not yet swept under the current governance), and
/// the owed sweep keeps an undecided row.
#[cfg(feature = "test-knobs")]
pub(super) fn owed_rows_shown_undecided() -> bool {
    owed_row_mutant() == Some("undecided")
}
#[cfg(not(feature = "test-knobs"))]
pub(super) const fn owed_rows_shown_undecided() -> bool {
    false
}

/// `VOX_TEST_OWED_ROW=unmoved` (proofs only): while governance refreshes, a kept publication
/// hides or shows its "not received yet" rows again without moving the room's display revision.
#[cfg(feature = "test-knobs")]
pub(crate) fn owed_display_unmoved() -> bool {
    owed_row_mutant() == Some("unmoved")
}
#[cfg(not(feature = "test-knobs"))]
pub(crate) const fn owed_display_unmoved() -> bool {
    false
}

#[cfg(feature = "test-knobs")]
fn owed_row_mutant() -> Option<&'static str> {
    static MODE: std::sync::LazyLock<Option<&'static str>> = std::sync::LazyLock::new(|| {
        let mode = match std::env::var("VOX_TEST_OWED_ROW").as_deref() {
            Ok("unwritten") => Some("unwritten"),
            Ok("unchecked") => Some("unchecked"),
            Ok("undecided") => Some("undecided"),
            Ok("unmoved") => Some("unmoved"),
            _ => None,
        };
        if let Some(mode) = mode {
            eprintln!("vox: VOX_TEST_OWED_ROW={mode} engaged");
        }
        mode
    });
    *MODE
}
