//! Ephemeral, bounded daemon projection of the room's canonical work protocol (ADR-033 WD).
//! No derived board is persisted. Each requested page reads the existing structured/notice
//! indexes up to one pinned arrival head and invokes the same claim fold used by coordination,
//! so every page of one board folds the same input while the room keeps posting. A changed
//! room (instance, roster, governance, retention) refuses the whole answer. Client
//! continuations carry an existing snapshot token, never a saved fold.

use super::{
    actor::NodeHandle,
    api::{HistoryCursor, MessageRow},
    channel::history::{Filter, Query as HistoryQuery, Reply, Selection},
};
use crate::hash::Digest32;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use vox_agentcomms::{
    claim::{self, Owner, Posted, State},
    envelope::{self, Envelope},
    ops::{self, OpIndex, Verdict},
    version,
};

/// Existing agreement/coordination capacity; over capacity is an explicit refusal, not a board.
const POSTS: usize = super::agreestream::MAX_LISTED;
const BYTES: usize = 64 * 1024 * 1024;
/// One displayed page, including JSON string escaping and metadata.
const PAGE_BYTES: usize = 96 * 1024;
const PAGE_ROWS: usize = 64;
const VERSION: &str = version::CLAIM_RULES;
// Two transient folds across the daemon. Admission refuses rather than accumulating waiters.
static READERS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
const CHANGED: &str = "the room's work board changed while reading";
fn changed(why: &str) -> String {
    format!("{CHANGED} ({why}); refresh and retry")
}
const TYPES: &[&str] = &[
    claim::CLAIM,
    claim::RELEASE,
    claim::HANDOFF,
    claim::RENEW,
    envelope::work::DECLINE,
    envelope::HELLO,
    envelope::BYE,
    envelope::work::FAILED,
    envelope::work::ASK,
    envelope::work::ASSIGN,
    envelope::work::BLOCKED,
    envelope::work::WORKING,
    envelope::work::RESULT,
];
const COORDINATION: &[&str] = &[
    claim::CLAIM,
    claim::RELEASE,
    claim::HANDOFF,
    claim::RENEW,
    envelope::work::DECLINE,
    envelope::HELLO,
    envelope::BYE,
    envelope::work::FAILED,
];

/// Which part of the one daemon fold to project.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Section {
    /// Canonical resource ownership and pending handoffs.
    Claims,
    /// The existing coordination version table.
    Participants,
    /// Canonical operation outcomes, with large conflict lists streamed in fragments.
    Violations,
    /// Current claims and outstanding addressed work, grouped by the responsible member/session.
    Work,
}
/// A page selection. `member` filters Work only; omitted means every responsible member.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Query {
    /// Selected projection.
    pub section: Section,
    /// Responsible signed identity, not a display name.
    pub member: Option<Digest32>,
    /// Continuation from this exact section/selection, or none for a fresh board.
    pub after: Option<Cursor>,
}
/// Stateless continuation. A changed room or elapsed lapse refuses it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Cursor {
    /// Actor/room/roster/governance/policy identity of the fold. New posts do not move it.
    pub revision: Digest32,
    /// Saved history instance whose arrival ids this cursor speaks of.
    pub instance: [u8; 16],
    /// Newest readable arrival folded into this board; later arrivals wait for a fresh board.
    pub arrival: u64,
    /// Readable-row removals (pruning, retention) the saved history had seen; one more means
    /// the pinned range no longer folds the same input.
    pub removals: u64,
    /// Clock at which the canonical fold was evaluated.
    pub now_millis: u64,
    /// First deadline at which this board must be recomputed.
    pub valid_until: u64,
    /// Selected projection, bound into continuation.
    pub section: Section,
    /// Selected responsible member, bound into continuation.
    pub member: Option<Digest32>,
    /// Next logical row (or violation fragment).
    pub offset: usize,
}
/// One outstanding relationship. These are signed room statements, not tracker status.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Work {
    /// Identity responsible for this row (holder, handoff recipient, or addressed recipient).
    pub member: Digest32,
    /// Exact Session, or empty for a node-wide address.
    pub session: String,
    /// `claim`, `handoff`, `ask`, `assign`, or `blocked`.
    pub kind: String,
    /// Source message hash.
    pub entry: Digest32,
    /// Authenticated source author.
    pub author: Digest32,
    /// Source author's claimed Session.
    pub from: String,
    /// Resource named by the source, if any.
    pub resource: String,
    /// Source task/project tags, opaque to Vox.
    pub tags: Vec<String>,
    /// Source `data.work`, opaque plain text, never a tracker link.
    pub work: String,
    /// Source body, or the blocked reason when present.
    pub body: String,
}
/// Typed records from one shared fold. Violation fragments keep worst-case conflict output bounded.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Row {
    /// Existing board ownership semantics, unchanged.
    Claim {
        /// Resource key.
        resource: String,
        /// Canonical state.
        state: State,
    },
    /// Existing version participation semantics, unchanged.
    Participant(version::Participant),
    /// Consecutive UTF-8 JSON fragments of one existing `board/1` violation object.
    Violation {
        /// First fragment of this object.
        first: bool,
        /// Last fragment of this object.
        last: bool,
        /// Literal JSON bytes as text.
        text: String,
    },
    /// Outstanding work for one responsible identity/Session.
    Work(Work),
}
/// One bounded projection page. An absent continuation means this section is complete.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Page {
    /// Token to use for the next section too: set its section and offset to zero.
    pub cursor: Cursor,
    /// Reading node's authenticated identity.
    pub me: Digest32,
    /// Required coordination version.
    pub version: String,
    /// Whether the canonical version table refuses coordination.
    pub refused: bool,
    /// Rendered rows at or below the pinned arrival head this board folds: the prefix folded
    /// (ADR-021 §7.4). A message still owed has no body and no arrival, and is not counted.
    pub entries: u64,
    /// Newest arrival at the pinned head, not greatest send timestamp.
    pub last: Option<Digest32>,
    /// Bounded selected records.
    pub rows: Vec<Row>,
    /// Continue here; do not call a partial page a complete board.
    pub next: Option<Cursor>,
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}
/// The room's identity for one board: who reads, who is a member, and which governance
/// projection decided that. Ordinary arrivals change none of it.
struct Roster {
    me: Digest32,
    members: Vec<Digest32>,
    governance: u64,
}
fn roster(handle: &NodeHandle, room: Digest32) -> Result<Roster, String> {
    handle.inspect_published_view(|view| {
        let me = view
            .identity
            .as_ref()
            .ok_or("the node is locked")?
            .fingerprint;
        let detail = view
            .open_channels
            .iter()
            .find(|r| r.channel_id == room)
            .ok_or("room not open")?;
        Ok(Roster {
            me,
            members: detail.members.clone(),
            governance: detail.governance_revision,
        })
    })
}
/// What one board is read against: the pinned arrival head (saved instance and arrival), the
/// saved history's removal count, and the roster, governance and policy summarized in
/// `revision`. Appends after `through` leave all three alone, and so does a late arrival that
/// only rewrites the display order (the fold sorts by send time, not display position). A
/// changed saved instance, or a row pruned or expired out of the saved history, refuses as
/// "saved history"; a changed retention or classification policy, roster or governance
/// projection as "roster, governance or policy".
struct Snapshot {
    roster: Roster,
    through: HistoryCursor,
    revision: Digest32,
    removals: u64,
    /// Message retention in seconds, 0 forever.
    retention: u64,
}
impl Snapshot {
    /// Why a continuation pinned at (`through`, `revision`, `removals`) no longer reads this room.
    fn refuses(
        &self,
        through: HistoryCursor,
        revision: Digest32,
        removals: u64,
    ) -> Option<&'static str> {
        if self.through.instance != through.instance || self.removals != removals {
            Some("saved history")
        } else if self.revision != revision {
            Some("roster, governance or policy")
        } else {
            None
        }
    }
}
async fn snapshot(handle: &NodeHandle, room: Digest32) -> Result<Snapshot, String> {
    let state = handle.history_reader().notice_state(room).await?;
    let roster = roster(handle, room)?;
    let [_rewrite, retention, step_retention, classification, removals] = state.revision.facts;
    let mut bytes = Vec::with_capacity(128 + roster.members.len() * 32);
    bytes.extend_from_slice(b"vox-work-board-snapshot-v1");
    for fact in [retention, step_retention, classification, roster.governance] {
        bytes.extend_from_slice(&fact.to_be_bytes());
    }
    bytes.extend_from_slice(&roster.me);
    for member in &roster.members {
        bytes.extend_from_slice(member);
    }
    Ok(Snapshot {
        roster,
        through: state.head,
        revision: crate::hash::sha256(&bytes),
        removals,
        retention,
    })
}
/// Read one fresh daemon-folded page. Indexed input is capped before allocation; CPU folding
/// runs outside the node actor and has at most two simultaneous readers across the daemon.
/// A continuation folds the input through the arrival head its first page pinned, so a room
/// that keeps posting still reads as one board; only a changed snapshot refuses it.
///
/// # Errors
/// Current-authority/read refusal, changed selection, busy reader, or explicit finite capacity.
pub async fn page(handle: &NodeHandle, room: Digest32, query: Query) -> Result<Page, String> {
    let permit = READERS
        .try_acquire()
        .map_err(|_| "work board readers are busy; retry")?;
    let Snapshot {
        roster: Roster { me, members, .. },
        through: head,
        revision,
        removals,
        retention,
    } = snapshot(handle, room).await?;
    let clock = now();
    if let Some(c) = &query.after {
        let why =
            if c.instance != head.instance || c.removals != removals || c.arrival > head.arrival {
                Some("saved history")
            } else if c.revision != revision {
                Some("roster, governance or policy")
            } else if c.section != query.section || c.member != query.member {
                Some("selection")
            } else if clock >= c.valid_until
                || c.now_millis > clock
                || c.valid_until > c.now_millis.saturating_add(30_000)
            {
                Some("cursor lapsed")
            } else if c.offset > POSTS * 1024 {
                Some("cursor offset")
            } else {
                None
            };
        if let Some(why) = why {
            return Err(changed(why));
        }
    }
    let at = query.after.as_ref().map_or(clock, |c| c.now_millis);
    let through = HistoryCursor {
        instance: head.instance,
        arrival: query.after.as_ref().map_or(head.arrival, |c| c.arrival),
    };
    let mut input = Input::default();
    let mut participant_after = None;
    loop {
        let Reply::Participants {
            rows,
            next,
            examined,
        } = handle
            .room_history(
                room,
                HistoryQuery::Participants {
                    through,
                    after: participant_after,
                },
            )
            .await?
        else {
            return Err("unexpected public participant input".into());
        };
        input.examine(examined)?;
        for row in rows {
            input.admit(row)?;
        }
        match next {
            Some(next) if participant_after != Some(next) => participant_after = Some(next),
            Some(_) => return Err("public participant input did not advance".into()),
            None => break,
        }
    }
    let mut after = None;
    loop {
        let kinds = if query.section == Section::Work {
            TYPES
        } else {
            COORDINATION
        };
        let mut filters: Vec<_> = kinds.iter().map(|s| Filter::Type((*s).into())).collect();
        if query.section == Section::Work {
            filters.push(Filter::NoticeCandidates);
        }
        let Reply::CursorPage(page) = handle
            .room_history(
                room,
                HistoryQuery::CursorPage {
                    after,
                    selection: Some(Selection::Any(filters)),
                    limit: 64,
                },
            )
            .await?
        else {
            return Err("unexpected work board input".into());
        };
        if page.instance != through.instance {
            return Err(changed("saved history"));
        }
        // Arrival ids only grow: everything past the pinned head belongs to a later board.
        for row in page.rows {
            if row.arrival <= through.arrival {
                input.admit(row)?;
            }
        }
        match page.next {
            Some(next) if next.arrival >= through.arrival => break,
            Some(next) if after != Some(next) => after = Some(next),
            Some(_) => return Err("work board input did not advance".into()),
            None => break,
        }
    }
    if query.section == Section::Work {
        input.expand_operations(handle, room, through).await?;
    }
    // The position names the prefix folded (ADR-021 §7.4), never arrivals past the pinned head.
    let Reply::Count { n: entries, last } = handle
        .room_history(room, HistoryQuery::Position { through })
        .await?
    else {
        return Err("unexpected work board position".into());
    };
    if let Some(why) = snapshot(handle, room)
        .await?
        .refuses(through, revision, removals)
    {
        return Err(changed(why));
    }
    // The permit travels into blocking work: cancellation cannot admit an unbounded queue of folds.
    let pinned = Cursor {
        revision,
        instance: through.instance,
        arrival: through.arrival,
        removals,
        now_millis: at,
        valid_until: 0,
        section: query.section,
        member: query.member,
        offset: 0,
    };
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        project(
            input,
            members,
            me,
            (entries, last),
            pinned,
            retention,
            query,
        )
    })
    .await
    .map_err(|_| "work board reader stopped")??;
    if let Some(why) = snapshot(handle, room)
        .await?
        .refuses(through, revision, removals)
    {
        return Err(changed(why));
    }
    if now() >= result.cursor.valid_until {
        return Err(changed("a claim lapsed"));
    }
    Ok(result)
}

#[derive(Default)]
struct Input {
    posts: Vec<Posted>,
    seen: BTreeSet<Digest32>,
    examined: usize,
    bytes: usize,
    // A conflict already witnessed by the sealed index stays void after a body is pruned.
    void_ops: BTreeSet<(Digest32, String)>,
}
impl Input {
    fn capacity() -> String {
        format!("coordination history exceeds this reader's capacity ({POSTS} examined posts / 64 MiB, including operation expansion); no partial board or ownership verdict was produced. Saved messages remain available through paged room reads")
    }

    fn examine(&mut self, count: usize) -> Result<(), String> {
        let examined = self.examined.saturating_add(count);
        if examined > POSTS {
            return Err(Self::capacity());
        }
        self.examined = examined;
        Ok(())
    }

    fn admit(&mut self, row: MessageRow) -> Result<(), String> {
        let charge = row.text.len().saturating_add(std::mem::size_of::<Posted>());
        self.examine(1)?;
        if self.bytes.saturating_add(charge) > BYTES {
            return Err(Self::capacity());
        }
        // Reads of already selected group members and malformed rows consume work too.
        self.bytes += charge;
        if row.owed || !self.seen.insert(row.entry_hash) {
            return Ok(());
        }
        if let Ok(envelope) = Envelope::parse(&row.text) {
            self.posts.push(Posted {
                entry_hash: row.entry_hash,
                author: row.author,
                created_millis: row.created_millis,
                envelope,
            });
        }
        Ok(())
    }

    async fn expand_operations(
        &mut self,
        handle: &NodeHandle,
        room: Digest32,
        through: HistoryCursor,
    ) -> Result<(), String> {
        let groups: BTreeSet<_> = self
            .posts
            .iter()
            .filter_map(|p| ops::op_of(&p.envelope).map(|op| (p.author, op.to_owned())))
            .collect();
        for (author, op) in groups {
            let mut after = None;
            let mut revision = None;
            loop {
                let Reply::OperationPage {
                    rows,
                    next,
                    revision: current,
                    conflict_at,
                    examined,
                } = handle
                    .room_history(
                        room,
                        HistoryQuery::OperationPage {
                            author,
                            op: op.clone(),
                            through,
                            after,
                            revision,
                        },
                    )
                    .await?
                else {
                    return Err("unexpected work-board operation answer".into());
                };
                revision = Some(current);
                if conflict_at.is_some() {
                    self.void_ops.insert((author, op.clone()));
                }
                // Rows outside the fixed horizon and a row deferred by the byte limit
                // consumed indexed work too. Returned rows are charged by admit below.
                self.examine(examined.saturating_sub(rows.len()))?;
                for row in rows {
                    self.admit(row)?;
                }
                match next {
                    Some(next) if after != Some(next) => after = Some(next),
                    Some(_) => return Err("work-board operation page did not advance".into()),
                    None => break,
                }
            }
        }
        Ok(())
    }
}

/// Canonical effective identity for each readable row. One verdict per operation avoids
/// repeatedly copying a large conflict group. A reply naming a retry refers to its effective
/// request; a void request or void reply has no effect. `None` is explicitly void, not missing.
fn effective_posts(
    posts: &[Posted],
    void_ops: &BTreeSet<(Digest32, String)>,
) -> BTreeMap<Digest32, Option<Digest32>> {
    let mut index = OpIndex::new();
    for p in posts {
        index.insert(p.entry_hash, p.author, p.created_millis, &p.envelope);
    }
    let mut groups = BTreeMap::new();
    posts
        .iter()
        .map(|p| {
            let effective = match ops::op_of(&p.envelope) {
                None => Some(p.entry_hash),
                Some(op) => *groups.entry((p.author, op.to_owned())).or_insert_with(|| {
                    if void_ops.contains(&(p.author, op.to_owned())) {
                        return None;
                    }
                    match index.verdict(p.author, &p.envelope, p.entry_hash) {
                        Some(Verdict::Conflict { .. }) => None,
                        Some(Verdict::Duplicate { of }) => Some(of),
                        Some(Verdict::Effective) | None => Some(p.entry_hash),
                    }
                }),
            };
            (p.entry_hash, effective)
        })
        .collect()
}

struct Output {
    skip: usize,
    seen: usize,
    bytes: usize,
    rows: Vec<Row>,
    more: bool,
}
impl Output {
    fn push(&mut self, row: Row) -> Result<(), String> {
        if self.more {
            return Ok(());
        }
        if self.seen < self.skip {
            self.seen += 1;
            return Ok(());
        }
        let bytes = serde_json::to_vec(&row).map_err(|e| e.to_string())?.len();
        if bytes > PAGE_BYTES {
            return Err("one work-board row exceeds the bounded page capacity".into());
        }
        if self.rows.len() == PAGE_ROWS || self.bytes + bytes > PAGE_BYTES {
            self.more = true;
        } else {
            self.seen += 1;
            self.bytes += bytes;
            self.rows.push(row);
        }
        Ok(())
    }
}
fn work(post: &Posted, member: Digest32, session: String, kind: &str) -> Work {
    let e = &post.envelope;
    Work {
        member,
        session,
        kind: kind.into(),
        entry: post.entry_hash,
        author: post.author,
        from: e.from.clone(),
        resource: e
            .data
            .get("resource")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .into(),
        tags: e.tags.clone(),
        work: e
            .data
            .get(envelope::WORK_KEY)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .into(),
        body: if kind == envelope::work::BLOCKED {
            e.data
                .get("reason")
                .and_then(|v| v.as_str())
                .unwrap_or(&e.body)
                .into()
        } else {
            e.body.clone()
        },
    }
}
fn matched(q: &Query, row: &Work) -> bool {
    q.member.is_none_or(|m| m == row.member)
}
/// `pinned` is the snapshot every page of this board folds against; its `valid_until` is set
/// here from the first claim lapse the fold found and, under a message retention of
/// `retention` seconds (0 forever), the first input row to expire: an expired row leaves the
/// saved history before it is pruned, so the board is not continued past that moment.
fn project(
    input: Input,
    members: Vec<Digest32>,
    me: Digest32,
    position: (u64, Option<Digest32>),
    pinned: Cursor,
    retention: u64,
    query: Query,
) -> Result<Page, String> {
    let at = pinned.now_millis;
    let (entries, last) = position;
    let Input {
        mut posts,
        void_ops,
        ..
    } = input;
    posts.sort_by_key(|p| (p.created_millis, p.entry_hash));
    // Claims retain their canonical operation input. Participation additionally includes
    // indexed latest witnesses for every stamped public type, including custom types.
    let coordination: Vec<_> = posts
        .iter()
        .filter(|p| COORDINATION.contains(&p.envelope.kind.as_str()))
        .cloned()
        .collect();
    let fold = claim::fold(&coordination, VERSION, at);
    let participants = version::public_participants(&posts, &members, VERSION, at, &fold);
    let refused = participants
        .iter()
        .any(|p| p.author != me && p.stamp != version::Stamp::Match);
    let by_hash: BTreeMap<_, _> = posts.iter().map(|p| (p.entry_hash, p)).collect();
    let expiry = (retention != 0)
        .then(|| {
            posts
                .iter()
                .map(|p| {
                    p.created_millis
                        .saturating_add(retention.saturating_mul(1_000))
                })
                .min()
        })
        .flatten();
    let until = fold
        .resources
        .values()
        .filter_map(State::lapses_at)
        .chain(expiry)
        .chain(
            participants
                .iter()
                .map(|p| {
                    p.last_millis
                        .saturating_add(version::PARTICIPATION_HORIZON_MILLIS)
                        .saturating_add(1)
                })
                .filter(|deadline| *deadline > at),
        )
        .chain(std::iter::once(at.saturating_add(30_000)))
        .min()
        .unwrap_or(at.saturating_add(30_000))
        .max(at.saturating_add(1));
    let mut out = Output {
        skip: query.after.as_ref().map_or(0, |c| c.offset),
        seen: 0,
        bytes: 0,
        rows: Vec::new(),
        more: false,
    };
    match query.section {
        Section::Claims => {
            for (resource, state) in &fold.resources {
                out.push(Row::Claim {
                    resource: resource.clone(),
                    state: state.clone(),
                })?;
                if out.more {
                    break;
                }
            }
        }
        Section::Participants => {
            for p in &participants {
                out.push(Row::Participant(p.clone()))?;
                if out.more {
                    break;
                }
            }
        }
        Section::Violations => {
            for (hash, outcome) in &fold.outcomes {
                if matches!(outcome, claim::Outcome::Applied | claim::Outcome::Lost) {
                    continue;
                }
                let p = by_hash.get(hash);
                // Only one violation is encoded at a time; even a maximal conflict is bounded by
                // POSTS, and fragments avoid a giant IPC frame or quadratic retained JSON array.
                let object = serde_json::json!({ "entry_hash": claim::b32(hash),
                "author": p.map(|p| claim::b32(&p.author)), "session": p.map(|p| &p.envelope.from),
                "type": p.map(|p| &p.envelope.kind), "outcome": outcome_json(outcome) })
                .to_string();
                let mut start = 0;
                while start < object.len() {
                    let mut end = (start + 16 * 1024).min(object.len());
                    while !object.is_char_boundary(end) {
                        end -= 1;
                    }
                    out.push(Row::Violation {
                        first: start == 0,
                        last: end == object.len(),
                        text: object[start..end].into(),
                    })?;
                    start = end;
                    if out.more {
                        break;
                    }
                }
                if out.more {
                    break;
                }
            }
        }
        Section::Work => {
            let effective = effective_posts(&posts, &void_ops);
            let takes_effect =
                |p: &&Posted| effective.get(&p.entry_hash) == Some(&Some(p.entry_hash));
            // Reply closure uses the signed responder and exact addressed Session, not a name
            // or a reply from an unrelated room participant. Partial multi-target asks stay open.
            let mut replies: BTreeMap<Digest32, BTreeSet<Owner>> = BTreeMap::new();
            let mut blocked: BTreeMap<(Owner, String), &Posted> = BTreeMap::new();
            for p in posts.iter().filter(takes_effect) {
                let e = &p.envelope;
                if let Some(parent) =
                    e.re.as_ref()
                        .and_then(|s| super::link::b32_decode(s, "reply").ok())
                        .and_then(|parent| effective.get(&parent).copied().flatten())
                {
                    // Exact re identity binds the answer even when the recipient's clock
                    // sorts its reply before the ask. Sender timestamps are not causality.
                    if by_hash.contains_key(&parent) {
                        replies.entry(parent).or_default().insert(Owner {
                            author: p.author,
                            session: e.from.clone(),
                        });
                    }
                }
                let owner = Owner {
                    author: p.author,
                    session: e.from.clone(),
                };
                let key = e
                    .data
                    .get("resource")
                    .or_else(|| e.data.get(envelope::WORK_KEY))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned();
                if let Ok(Some(witness)) = claim::adoption(e) {
                    if let Some(original) = by_hash
                        .get(&witness)
                        .filter(|original| original.envelope.kind == claim::CLAIM)
                        .filter(|_| {
                            fold.outcomes.get(&p.entry_hash) == Some(&claim::Outcome::Applied)
                        })
                    {
                        let prior = Owner {
                            author: original.author,
                            session: original.envelope.from.clone(),
                        };
                        if let Some(blocker) = blocked.remove(&(prior, key.clone())) {
                            blocked.insert((owner.clone(), key.clone()), blocker);
                        }
                    }
                }
                if e.kind == envelope::work::BLOCKED {
                    blocked.insert((owner, key), p);
                } else if [
                    envelope::work::WORKING,
                    envelope::work::RESULT,
                    envelope::work::FAILED,
                    claim::RELEASE,
                ]
                .contains(&e.kind.as_str())
                {
                    blocked.remove(&(owner, key));
                }
            }
            for state in fold.resources.values() {
                let (entry, member, session, kind) = match state {
                    State::Held {
                        owner, acquisition, ..
                    } => (acquisition, owner.author, owner.session.clone(), "claim"),
                    State::Pending {
                        to_fp,
                        to_session,
                        handoff,
                        ..
                    } => (
                        handoff,
                        *to_fp,
                        to_session.clone().unwrap_or_default(),
                        "handoff",
                    ),
                };
                if let Some(p) = by_hash.get(entry) {
                    let row = work(p, member, session, kind);
                    if matched(&query, &row) {
                        out.push(Row::Work(row))?;
                    }
                }
            }
            for p in posts.iter().filter(takes_effect) {
                if ![envelope::work::ASK, envelope::work::ASSIGN]
                    .contains(&p.envelope.kind.as_str())
                {
                    continue;
                }
                let mut targets = BTreeSet::new();
                for target in &p.envelope.to {
                    let (fp, session) = envelope::addressee(target);
                    let Ok(member) = super::link::b32_decode(fp, "addressee") else {
                        continue;
                    };
                    if !targets.insert((member, session)) {
                        continue;
                    }
                    if replies.get(&p.entry_hash).is_some_and(|rs| {
                        rs.iter()
                            .any(|r| r.author == member && session.is_none_or(|s| r.session == s))
                    }) {
                        continue;
                    }
                    let row = work(p, member, session.unwrap_or("").into(), &p.envelope.kind);
                    if matched(&query, &row) {
                        out.push(Row::Work(row))?;
                    }
                }
            }
            for ((owner, _), p) in blocked {
                let row = work(p, owner.author, owner.session, "blocked");
                if matched(&query, &row) {
                    out.push(Row::Work(row))?;
                }
            }
        }
    }
    let cursor = Cursor {
        valid_until: until,
        ..pinned
    };
    let next = out.more.then(|| Cursor {
        offset: out.seen,
        ..cursor.clone()
    });
    Ok(Page {
        cursor,
        me,
        version: VERSION.into(),
        refused,
        entries,
        last,
        rows: out.rows,
        next,
    })
}
fn outcome_json(outcome: &claim::Outcome) -> serde_json::Value {
    use claim::Outcome;
    match outcome {
        Outcome::Applied => "applied".into(),
        Outcome::Lost => "lost".into(),
        Outcome::NoEffect(s) => serde_json::json!({"no_effect":s}),
        Outcome::Invalid(s) => serde_json::json!({"invalid":s}),
        Outcome::OtherVersion(s) => serde_json::json!({"other_version":s.token()}),
        Outcome::Duplicate { of } => serde_json::json!({"duplicate_of":claim::b32(of)}),
        Outcome::Conflict { group } => {
            serde_json::json!({"conflict":group.iter().map(claim::b32).collect::<Vec<_>>()})
        }
    }
}
