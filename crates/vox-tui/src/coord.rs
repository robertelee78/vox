//! ADR-021 — the plumbing every coordinating verb shares: who is speaking, where,
//! with which operation id, under which version, and whether it may.
//!
//! The verbs in [`crate::room_cli`] decide *what* to post. This module decides
//! everything a post must carry to be a valid work-coordination message, and it is
//! one code path so that no verb can forget a part of it:
//!
//! - **the public participant** (`from`) — room-scoped, independently random ownership,
//!   mapped to the actual sending Session only in this author's private profile;
//! - **the operation id** (`data.op`) — supplied by the caller for a real retry, or
//!   minted as a convenience;
//! - **the claim-rules stamp** (`data.claims`) — independent of the package version;
//! - **the version gate** — a worker refuses to coordinate while any participant uses
//!   different claim rules (ADR-052 RG-10).
//!
//! It holds no work state. `data.work` is carried and never interpreted: this is a
//! transport for a tracker's observations, not a tracker (ADR-021 §1).

use vox_agentcomms::claim::{self, Fold, Posted};
use vox_agentcomms::envelope::{
    is_valid_name, shown, Envelope, HELLO, MAX_NAME, SHOWN_NAME, WORK_KEY,
};
use vox_agentcomms::ops::{self, OpIndex, Verdict};
use vox_agentcomms::version::{self, Stamp, VersionTable, CLAIMS_KEY, CLAIM_RULES, VOX_KEY};
use vox_core::hash::Digest32;
use vox_core::node::api::{HistoryCursor, MessageRow};
use vox_core::node::ipc::{Frame, IpcClient, Request};
use vox_core::node::link::b32_encode;

use crate::app::AppError;

/// This binary's package version, for display.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Exit status of a verb refused because a participant runs another version.
pub const EXIT_VERSION: u8 = 3;
/// Exit status of a post whose operation id already names different content.
pub const EXIT_CONFLICT: u8 = 4;
/// Exit status of a claim that not every other member of the room could agree to yet: one could
/// not be reached, did not answer, or does not fold it the same (V210-168).
pub const EXIT_UNAGREED: u8 = 5;

/// The session this process speaks for, or `None` when nothing names one.
///
/// In order: `--session`; `VOX_SESSION`; then what the harness puts in every tool
/// process's environment — Claude Code's `CLAUDE_CODE_SESSION_ID`, Codex's
/// `CODEX_THREAD_ID`, and OpenCode 2.x's own `OPENCODE_SESSION_ID` (its core exports
/// it into every shell the model runs; the Vox plugin adds `VOX_SESSION` the same way).
///
/// These are the *same* values the drain hook receives as the session id, which is
/// what lets it recognise this session's own messages (ADR-021 §7).
///
/// **A session is not an address.** Messages are addressed to nodes (V210-161); the session
/// says which of a node's agent sessions spoke, and owns what it claims (ADR-021 F3).
///
/// **A session that is not one line of at most [`MAX_NAME`] bytes names nothing**
/// (V210-123): the session is the `from` of every post, and other agents' drains, boards
/// and claim answers print it, so a newline in it would start a line of its own in their
/// contexts. [`require_session`] says so rather than treating it as absent.
#[must_use]
pub fn session(flag: Option<&str>) -> Option<String> {
    named_session(flag)
        .map(|(_, s)| s)
        .filter(|s| is_valid_name(s, MAX_NAME))
}

/// What names the session, and where it came from, before it is checked.
fn named_session(flag: Option<&str>) -> Option<(&'static str, String)> {
    let from_env = |k: &'static str| std::env::var(k).ok().map(|v| (k, v));
    flag.map(|f| ("--session", f.to_owned()))
        .or_else(|| from_env("PI_SESSION_ID"))
        .or_else(|| from_env("VOX_SESSION"))
        .or_else(|| from_env("OPENCODE_SESSION_ID"))
        .or_else(|| from_env("CLAUDE_CODE_SESSION_ID"))
        .or_else(|| from_env("CODEX_THREAD_ID"))
        .map(|(k, s)| (k, s.trim().to_owned()))
        .filter(|(_, s)| !s.is_empty())
}

/// The session, when something names a valid one; `None` otherwise. For a verb a person runs as
/// often as an agent (`vox share`), where a session is said when there is one and never required.
#[must_use]
pub fn session_if_named() -> Option<String> {
    named_session(None)
        .map(|(_, s)| s)
        .filter(|s| is_valid_name(s, MAX_NAME))
}

/// Resolve a posting identity without borrowing an inherited harness's Session (RA-3).
/// Native and adapter marks must agree; a registration alone cannot tell which nested
/// harness process is speaking. Producers clear inherited parent IDs; ambiguous marks refuse.
/// An unmarked person's explicit `--session` keeps its existing coordination meaning.
///
/// # Errors
/// Invalid/missing registrations, ambiguous harness marks, or a conflicting supplied Session.
pub(crate) fn posting_session(
    paths: &vox_core::node::paths::Paths,
    flag: Option<&str>,
) -> Result<Option<String>, AppError> {
    let mark = |key: &str| -> Result<Option<String>, AppError> {
        match std::env::var(key) {
            // An explicit empty override removes a parent's native marker without removing
            // the actual VOX_SESSION (the OpenCode plugin's shell hook empties the parent
            // harness's marks the way its 1.x `shell.env` output did).
            Ok(value) if value.is_empty() => Ok(None),
            Ok(value) if !value.trim().is_empty() && is_valid_name(&value, MAX_NAME) => {
                Ok(Some(value))
            }
            Ok(_) | Err(std::env::VarError::NotUnicode(_)) => Err(AppError::Usage(format!(
                "{key} does not name a valid sending session; nothing was posted"
            ))),
            Err(std::env::VarError::NotPresent) => Ok(None),
        }
    };
    let codex = mark("CODEX_THREAD_ID")?;
    let vox = mark("VOX_SESSION")?;
    let claude = mark("CLAUDE_CODE_SESSION_ID")?;
    let opencode = mark("OPENCODE_SESSION_ID")?;
    let omp = mark("PI_SESSION_ID")?;
    let native = codex
        .as_ref()
        .or(claude.as_ref())
        .or(omp.as_ref())
        .or(opencode.as_ref())
        .or(vox.as_ref());
    if [
        codex.as_ref(),
        claude.as_ref(),
        opencode.as_ref(),
        omp.as_ref(),
        vox.as_ref(),
    ]
    .into_iter()
    .flatten()
    .any(|value| Some(value) != native)
    {
        return Err(AppError::Usage(
            "inherited harness session marks disagree; cannot establish the sending session, so nothing was posted. Use this harness's own tool environment without a parent's session marks".into()
        ));
    }
    let inherited = vox.or_else(|| claude.clone());
    let Some(actual) = codex
        .clone()
        .or_else(|| opencode.clone())
        .or_else(|| omp.clone())
        .or(inherited)
    else {
        // These markers identify a harness, not an individual Session. A caller-chosen flag
        // cannot turn them into proof of which of that harness's registrations is speaking.
        if [
            "CLAUDE_CODE_ENTRYPOINT",
            "VOX_OPENCODE_WAKE_SOCKET",
            "VOX_OPENCODE_MIRROR_SOCKET",
            "VOX_HARNESS",
        ]
        .iter()
        .any(|key| std::env::var_os(key).is_some_and(|v| !v.is_empty()))
        {
            return Err(AppError::Usage(
                "this harness did not supply its sending session ID; nothing was posted. Use its registered session's normal tool environment".into()
            ));
        }
        return flag.map(|_| require_session(flag)).transpose();
    };
    let registered = crate::wake::registration(paths, &actual).ok_or_else(|| {
        AppError::Usage(format!(
            "sending session {} is not registered on this node; nothing was posted",
            shown(&actual, SHOWN_NAME)
        ))
    })?;
    if registered.session != actual
        || (codex.is_some() && registered.harness != "codex")
        || (claude.is_some() && registered.harness != "claude")
        || (opencode.is_some() && registered.harness != "opencode")
        || (omp.is_some() && registered.harness != "omp")
    {
        return Err(AppError::Usage(
            "the sending session's registration does not match this harness; nothing was posted"
                .into(),
        ));
    }
    if let Some(supplied) = flag {
        if supplied != actual {
            return Err(AppError::Usage(format!(
                "--session {} conflicts with this harness's sending session {}; nothing was posted",
                shown(supplied, SHOWN_NAME),
                shown(&actual, SHOWN_NAME)
            )));
        }
    }
    Ok(Some(actual))
}

/// Posting variant of `require_session`: the flag may not replace a harness's actual sender.
pub(crate) fn require_posting_session(
    paths: &vox_core::node::paths::Paths,
    flag: Option<&str>,
) -> Result<String, AppError> {
    posting_session(paths, flag)?.ok_or_else(|| AppError::Usage(
        "no sending session: work coordination is owned per session; use the harness's registered tool environment or pass --session in your own terminal".into()
    ))
}

/// Whether the process carries a harness's session mark. A malformed mark is still an agent
/// mark; this is not validation of a displayed session name (ADR-031 LT-8, NC-4).
pub(crate) fn agent_marked() -> bool {
    [
        "VOX_SESSION",
        "CLAUDE_CODE_SESSION_ID",
        "CODEX_THREAD_ID",
        "OPENCODE_SESSION_ID",
        "PI_SESSION_ID",
    ]
    .iter()
    .any(|key| std::env::var_os(key).is_some_and(|value| !value.is_empty()))
}

/// ADR-031 LT-8: an agent-marked process cannot widen trust, regardless of keyring authorization.
pub(crate) fn trust_widening_refusal() -> Option<&'static str> {
    agent_marked().then_some(
        "to grant trust or drive, run this command in your own terminal or in Vox.app \
             outside the agent session.",
    )
}

/// The session, or a refusal that says how to name one.
///
/// # Errors
/// When nothing names a session, or what names it is not one line of at most
/// [`MAX_NAME`] bytes.
pub fn require_session(flag: Option<&str>) -> Result<String, AppError> {
    match named_session(flag) {
        Some((_, s)) if is_valid_name(&s, MAX_NAME) => Ok(s),
        Some((from, s)) => Err(AppError::Usage(format!(
            "the session named by {from} ({}) is refused: a session must be at most \
             {MAX_NAME} bytes on one line, with no control characters or line separators, \
             because other agents' rooms print it",
            shown(&s, SHOWN_NAME)
        ))),
        None => Err(AppError::Usage(
            "no session: work coordination is owned per session, and nothing \
             names this one. Run inside Claude Code or Codex, set VOX_SESSION, or pass \
             --session."
                .into(),
        )),
    }
}

/// A fresh operation id: `op-` and 26 base32 characters of OS randomness.
///
/// A convenience for callers that do not need to recover a lost response. A caller
/// that does must choose its id **before** the first attempt and pass it on every
/// retry, which this cannot do for it.
///
/// # Errors
/// If the OS random source fails.
pub fn new_op() -> Result<String, AppError> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b[..16])
        .map_err(|e| AppError::Usage(format!("no randomness for an operation id: {e}")))?;
    Ok(format!("op-{}", &b32_encode(&b)[..26]))
}

/// Milliseconds since the Unix epoch, by this machine's clock — the clock the fold
/// measures lapses against.
#[must_use]
pub fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Everything a coordinating verb needs to know about a room at one moment.
pub struct Snapshot {
    /// This node's identity.
    pub me: Digest32,
    /// The room's coordination posts ([`COORDINATION`]), and any operation's group read with them.
    pub posted: Vec<Posted>,
    /// Folded claim state under this version.
    pub fold: Fold,
    /// The version table.
    pub table: VersionTable,
    /// Complete bounded newest-per-public-identity projection, including this author.
    pub participants: Vec<version::Participant>,
    /// When it was taken.
    pub now_millis: u64,
}

impl Snapshot {
    /// The operation index over the posts read.
    #[must_use]
    pub fn ops(&self) -> OpIndex {
        let mut idx = OpIndex::new();
        for p in &self.posted {
            idx.insert(p.entry_hash, p.author, p.created_millis, &p.envelope);
        }
        idx
    }

    /// Whether this public identity has announced compatible rules and still participates.
    #[must_use]
    pub fn announced(&self, session: &str) -> bool {
        self.participants
            .iter()
            .any(|p| p.author == self.me && p.session == session && p.stamp == Stamp::Match)
            && self.posted.iter().any(|p| {
                p.author == self.me
                    && p.envelope.from == session
                    && p.envelope.kind == HELLO
                    && version::stamp_of(&p.envelope, CLAIM_RULES) == Stamp::Match
            })
    }
}

async fn ask(client: &mut IpcClient, req: &Request) -> Result<Frame, AppError> {
    match client.request(req).await {
        Ok(Frame::Error { reason }) => Err(AppError::Usage(reason)),
        Ok(f) => Ok(f),
        Err(e) => Err(AppError::Usage(e.to_string())),
    }
}

/// Every row of a room, in the node's local order.
///
/// # Errors
/// If the node cannot answer.
pub async fn read_all(
    client: &mut IpcClient,
    channel_id: Digest32,
    since: Option<Digest32>,
) -> Result<Vec<MessageRow>, AppError> {
    match client
        .read_rows(channel_id, since)
        .await
        .map_err(|e| AppError::Usage(e.to_string()))?
    {
        Frame::Rows { rows } => Ok(rows),
        other => Err(crate::client::unexpected(&other)),
    }
}

/// The `type`s a coordinating verb reads (V210-120): the claim protocol, the version handshake,
/// and work failures, which seed an attempt id. Read from the node's index of structured posts, so
/// a snapshot costs the room's coordination, not its history.
pub const COORDINATION: &[&str] = &[
    claim::CLAIM,
    claim::RELEASE,
    claim::HANDOFF,
    claim::RENEW,
    vox_agentcomms::envelope::work::DECLINE,
    HELLO,
    vox_agentcomms::envelope::BYE,
    vox_agentcomms::envelope::work::FAILED,
];

// Agreement already has a finite coordination capacity. A client must enforce it while
// paging, before building a fold, rather than collecting an unlimited history first.
const COORD_ROWS: usize = vox_core::node::agreestream::MAX_LISTED;
const COORD_BYTES: usize = 64 * 1024 * 1024;

/// A room's structured posts of `types`, and those under any operation id in `ops` (exactly:
/// rows matched by a colliding hash are dropped), oldest first.
///
/// # Errors
/// If the node cannot answer.
pub async fn structured(
    client: &mut IpcClient,
    channel_id: Digest32,
    types: &[&str],
    ops: &[String],
) -> Result<Vec<MessageRow>, AppError> {
    let mut rows: Vec<MessageRow> = Vec::new();
    let mut bytes = 0usize;
    let mut seen = std::collections::HashSet::new();
    if types.len() > vox_core::node::ipc::MAX_FIND || ops.len() > COORD_ROWS {
        return Err(AppError::Usage(
            "too many names for a bounded coordination read".into(),
        ));
    }
    // A plain chat page has no operation groups to look up. Do not
    // reacquire a newer arrival head while the next page is coming in.
    if types.is_empty() && ops.is_empty() {
        return Ok(rows);
    }
    // Each next page follows the last row's arrival as a position, never its hash, which the
    // node refuses once it names a message that came back (ADR-053 MP-11).
    let instance = match ask(client, &Request::ArrivalHead { channel_id }).await? {
        Frame::ArrivalHead { head } => head.instance,
        other => return Err(crate::client::unexpected(&other)),
    };
    // At most `MAX_FIND` names to a request, types and ids together.
    let room = vox_core::node::ipc::MAX_FIND
        .saturating_sub(types.len())
        .max(1);
    for (k, ids) in std::iter::once(&[][..]).chain(ops.chunks(room)).enumerate() {
        let t: &[&str] = if k == 0 { types } else { &[] };
        if t.is_empty() && ids.is_empty() {
            continue;
        }
        let mut resume: Option<HistoryCursor> = None;
        loop {
            let page = match ask(
                client,
                &Request::Structured {
                    channel_id,
                    types: t.iter().map(|t| (*t).to_owned()).collect(),
                    ops: ids.to_vec(),
                    since: None,
                    resume,
                },
            )
            .await?
            {
                Frame::Rows { rows } => rows,
                other => return Err(crate::client::unexpected(&other)),
            };
            let (Some(first), Some(last)) = (page.first(), page.last()) else {
                break;
            };
            if resume.is_some_and(|at| first.arrival <= at.arrival) {
                return Err(AppError::Usage("coordination page did not advance".into()));
            }
            resume = Some(HistoryCursor {
                instance,
                arrival: last.arrival,
            });
            for row in page {
                if seen.contains(&row.entry_hash) {
                    continue;
                }
                let Ok(env) = Envelope::parse(&row.text) else {
                    continue;
                };
                if !t.contains(&env.kind.as_str())
                    && !ops::op_of(&env).is_some_and(|op| ids.iter().any(|id| id == op))
                {
                    continue;
                }
                let charge = row
                    .text
                    .capacity()
                    .saturating_add(std::mem::size_of::<MessageRow>());
                if rows.len() == COORD_ROWS || bytes.saturating_add(charge) > COORD_BYTES {
                    return Err(AppError::Usage(format!(
                        "coordination history exceeds this reader's capacity ({COORD_ROWS} posts / 64 MiB); no partial board or ownership verdict was produced. Saved messages remain available through paged room reads"
                    )));
                }
                bytes += charge;
                seen.insert(row.entry_hash);
                rows.push(row);
            }
        }
    }
    Ok(rows)
}

/// The posts of operation `op`, of any author.
///
/// # Errors
/// If the node cannot answer.
pub async fn op_group(
    client: &mut IpcClient,
    channel_id: Digest32,
    op: &str,
) -> Result<Vec<Posted>, AppError> {
    Ok(posted_of(
        &structured(client, channel_id, &[], &[op.to_owned()]).await?,
    ))
}

/// The chain of messages `re` replies through, parent first, as far as the room holds it and no
/// further than a hop budget can reach: what [`crate::wake::reply_hops`] walks. Fetched a row at a
/// time by entry hash (V210-120), not by reading the room. An owed row is unavailable content,
/// never a plain-text General message from which a reply's thread can be inferred.
///
/// # Errors
/// If the node cannot answer.
pub async fn reply_chain(
    client: &mut IpcClient,
    channel_id: Digest32,
    re: &str,
) -> Result<Vec<MessageRow>, AppError> {
    let mut chain: Vec<MessageRow> = Vec::new();
    let mut next = vox_core::node::link::b32_decode(re.trim(), "re").ok();
    while let Some(hash) = next.take() {
        if chain.len()
            > usize::try_from(vox_agentcomms::envelope::DEFAULT_HOPS).unwrap_or(usize::MAX)
        {
            break;
        }
        let rows = match ask(
            client,
            &Request::Find {
                channel_id,
                entries: vec![hash],
            },
        )
        .await?
        {
            Frame::Rows { rows } => rows,
            other => return Err(crate::client::unexpected(&other)),
        };
        let Some(row) = rows.into_iter().find(|r| r.entry_hash == hash && !r.owed) else {
            break;
        };
        next = Envelope::parse(&row.text)
            .ok()
            .and_then(|e| e.re)
            .and_then(|r| vox_core::node::link::b32_decode(r.trim(), "re").ok())
            .filter(|h| chain.iter().all(|c| c.entry_hash != *h));
        chain.push(row);
    }
    Ok(chain)
}

/// The rows of a room with these entry hashes, those the node holds, fetched [`MAX_FIND`] at a
/// time (V210-120): what a bounded read looks up by hash instead of reading the room.
///
/// [`MAX_FIND`]: vox_core::node::ipc::MAX_FIND
///
/// # Errors
/// If the node cannot answer.
pub async fn find(
    client: &mut IpcClient,
    channel_id: Digest32,
    entries: &[Digest32],
) -> Result<Vec<MessageRow>, AppError> {
    let mut found: Vec<MessageRow> = Vec::new();
    for chunk in entries.chunks(vox_core::node::ipc::MAX_FIND) {
        match ask(
            client,
            &Request::Find {
                channel_id,
                entries: chunk.to_vec(),
            },
        )
        .await?
        {
            Frame::Rows { rows } => found.extend(rows),
            other => return Err(crate::client::unexpected(&other)),
        }
    }
    Ok(found)
}

/// The operation index over `posted`.
#[must_use]
pub fn index_of(posted: &[Posted]) -> OpIndex {
    let mut idx = OpIndex::new();
    for p in posted {
        idx.insert(p.entry_hash, p.author, p.created_millis, &p.envelope);
    }
    idx
}

/// Where a feed by arrival continues: after a message, named by its hash (the arrival it has
/// now), or after a numeric position, printed `@<arrival>:<saved instance>`. A message that
/// comes back after a removal took it away arrives again (ADR-053 MP-11), so its hash can move
/// past what arrived while it was away; a position cannot, and the node refuses a hash cursor
/// naming such a message ([`vox_core::node::ipc::CAME_BACK`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Since {
    /// After this message's arrival.
    Message(Digest32),
    /// After this arrival of this saved room.
    At(HistoryCursor),
}

impl Since {
    /// As `--since` takes it: the message id, or `@<arrival>:<instance>`.
    #[must_use]
    pub fn text(&self) -> String {
        match self {
            Self::Message(hash) => b32_encode(hash),
            Self::At(at) => {
                let instance: String = at.instance.iter().map(|b| format!("{b:02x}")).collect();
                format!("@{}:{instance}", at.arrival)
            }
        }
    }

    /// A position `@<arrival>:<instance>`; `None` for anything else.
    #[must_use]
    pub fn position(text: &str) -> Option<Self> {
        let (arrival, hex) = text.trim().strip_prefix('@')?.split_once(':')?;
        if hex.len() != 32 || !hex.is_ascii() {
            return None;
        }
        let mut instance = [0u8; 16];
        for (i, byte) in instance.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
        }
        Some(Self::At(HistoryCursor {
            instance,
            arrival: arrival.parse().ok()?,
        }))
    }
}

/// What a feed read returned: rows by arrival, in the saved room `instance`, and `start`, the
/// position equal to where it began (a message cursor becomes one, so it can be saved as a
/// position).
pub struct Feed {
    /// The rows, by arrival.
    pub rows: Vec<MessageRow>,
    /// The saved room they were read in.
    pub instance: [u8; 16],
    /// Where the read began, as a position.
    pub start: HistoryCursor,
}

impl Feed {
    /// The position just after `row`, one of [`Self::rows`].
    #[must_use]
    pub fn after(&self, row: &MessageRow) -> HistoryCursor {
        HistoryCursor {
            instance: self.instance,
            arrival: row.arrival,
        }
    }
}

/// Up to `limit` rows after `since` by arrival (all of them when `limit` is 0), paged from the
/// node and no further than asked (V210-120). `Ok(None)` when the node does not hold the cursor:
/// a message not in the room's timeline, or a position of another saved instance of the room.
/// Past the first page it continues by position, never by a hash that can move.
///
/// # Errors
/// If the node cannot answer, or refuses the cursor (a message that came back:
/// [`vox_core::node::ipc::CAME_BACK`]).
pub async fn feed(
    client: &mut IpcClient,
    channel_id: Digest32,
    since: Since,
    limit: usize,
) -> Result<Option<Feed>, AppError> {
    let (instance, start, mut rows) = match since {
        Since::At(at) => (at.instance, at, Vec::new()),
        Since::Message(hash) => {
            let head = match ask(client, &Request::ArrivalHead { channel_id }).await? {
                Frame::ArrivalHead { head } => head,
                other => return Err(crate::client::unexpected(&other)),
            };
            let rows = match client
                .request(&Request::Read {
                    channel_id,
                    since: Some(hash),
                    after: None,
                    limit: u64::try_from(limit).unwrap_or(u64::MAX),
                })
                .await
                .map_err(|e| AppError::Usage(e.to_string()))?
            {
                Frame::Rows { rows } => rows,
                // A refusal from the node's saved view comes prefixed ("node: …"): the words
                // decide, not the prefix.
                Frame::Error { reason }
                    if reason.ends_with("cursor not in this room's timeline") =>
                {
                    return Ok(None)
                }
                Frame::Error { reason } if reason.ends_with(vox_core::node::ipc::CAME_BACK) => {
                    return Err(AppError::Usage(vox_core::node::ipc::CAME_BACK.to_owned()))
                }
                Frame::Error { reason } => return Err(AppError::Usage(reason)),
                other => return Err(crate::client::unexpected(&other)),
            };
            // Nothing visible lies between the message and the first row after it, nor after
            // the head when nothing follows it: either is the message's position.
            let start = HistoryCursor {
                instance: head.instance,
                arrival: rows
                    .first()
                    .map_or(head.arrival, |r| r.arrival.saturating_sub(1)),
            };
            if rows.is_empty() {
                return Ok(Some(Feed {
                    rows,
                    instance: head.instance,
                    start,
                }));
            }
            (head.instance, start, rows)
        }
    };
    if limit > 0 && rows.len() >= limit {
        rows.truncate(limit);
        return Ok(Some(Feed {
            rows,
            instance,
            start,
        }));
    }
    let after = rows.last().map_or(start, |last| HistoryCursor {
        instance,
        arrival: last.arrival,
    });
    let first = rows.is_empty();
    if !arrivals_after(client, channel_id, after, limit, &mut rows).await? {
        if first {
            return Ok(None);
        }
        return Err(AppError::Usage(
            "the saved room changed while reading; read again".into(),
        ));
    }
    Ok(Some(Feed {
        rows,
        instance,
        start,
    }))
}

/// Append to `rows` what arrived after `after`, until `rows` holds `limit` (0: no limit). False,
/// adding nothing more, when the node answers from another saved instance of the room.
async fn arrivals_after(
    client: &mut IpcClient,
    channel_id: Digest32,
    mut after: HistoryCursor,
    limit: usize,
    rows: &mut Vec<MessageRow>,
) -> Result<bool, AppError> {
    loop {
        let (page, instance, next) =
            match ask(client, &Request::ArrivalPage { channel_id, after }).await? {
                Frame::ArrivalPage {
                    rows,
                    instance,
                    next,
                } => (rows, instance, next),
                other => return Err(crate::client::unexpected(&other)),
            };
        // The node answers an old instance from its first row; that is another room's feed.
        if instance != after.instance || next.is_some_and(|n| n.instance != after.instance) {
            return Ok(false);
        }
        let mut last = after.arrival;
        for row in page {
            if row.arrival <= last {
                return Err(AppError::Usage("ipc arrival page did not advance".into()));
            }
            last = row.arrival;
            rows.push(row);
            if limit > 0 && rows.len() >= limit {
                return Ok(true);
            }
        }
        let Some(next) = next else {
            return Ok(true);
        };
        if next.arrival <= after.arrival || next.arrival < last {
            return Err(AppError::Usage(
                "ipc arrival continuation did not advance".into(),
            ));
        }
        after = next;
    }
}

/// Parse rows into envelopes, keeping only those that are envelopes.
#[must_use]
pub fn posted_of(rows: &[MessageRow]) -> Vec<Posted> {
    rows.iter()
        .filter_map(|r| {
            Envelope::parse(&r.text).ok().map(|envelope| Posted {
                entry_hash: r.entry_hash,
                author: r.author,
                created_millis: r.created_millis,
                envelope,
            })
        })
        .collect()
}

/// Take a [`Snapshot`] of a room.
///
/// # Errors
/// If the node cannot answer, or does not say who it is.
pub async fn snapshot(client: &mut IpcClient, channel_id: Digest32) -> Result<Snapshot, AppError> {
    let me = client.me().ok_or_else(|| {
        AppError::Usage("the node did not say who it is; is its identity unlocked?".into())
    })?;
    let rows = structured(client, channel_id, COORDINATION, &[]).await?;
    let roster = match ask(client, &Request::Roster { channel_id }).await? {
        Frame::Members { members } => members,
        other => return Err(crate::client::unexpected(&other)),
    };
    let posted = posted_of(&rows);
    drop(rows);
    let now = now_millis();
    let mut fold = claim::fold(&posted, CLAIM_RULES, now);
    let mut resources = std::collections::BTreeMap::new();
    let mut after = None;
    let mut anchor = None;
    loop {
        let page = crate::room_cli::board_page(
            client,
            channel_id,
            vox_core::node::work_board::Section::Claims,
            after,
        )
        .await?;
        if anchor.is_none() {
            anchor = Some(page.cursor.clone());
        }
        for row in page.rows {
            if let vox_core::node::work_board::Row::Claim { resource, state } = row {
                if resources.len() == COORD_ROWS {
                    return Err(AppError::Usage(
                        "claim table exceeds this reader's capacity".into(),
                    ));
                }
                resources.insert(resource, state);
            }
        }
        match page.next {
            Some(next) => after = Some(next),
            None => break,
        }
    }
    // Canonical resource custody comes from the daemon's pinned board, not a second
    // fixed-type reconstruction. The typed rows retain operation/attempt witnesses.
    fold.resources = resources;
    let mut participants = Vec::new();
    let mut after = anchor.map(|mut cursor| {
        cursor.section = vox_core::node::work_board::Section::Participants;
        cursor.offset = 0;
        cursor
    });
    loop {
        let page = crate::room_cli::board_page(
            client,
            channel_id,
            vox_core::node::work_board::Section::Participants,
            after,
        )
        .await?;
        for row in page.rows {
            if let vox_core::node::work_board::Row::Participant(participant) = row {
                if participants.len() == COORD_ROWS {
                    return Err(AppError::Usage(
                        "public participant table exceeds this reader's capacity".into(),
                    ));
                }
                participants.push(participant);
            }
        }
        match page.next {
            Some(next) => after = Some(next),
            None => break,
        }
    }
    participants.retain(|p| roster.contains(&p.author));
    let table = VersionTable {
        mine: CLAIM_RULES.to_owned(),
        participants: participants
            .iter()
            .filter(|p| p.author != me)
            .cloned()
            .collect(),
    };
    Ok(Snapshot {
        me,
        posted,
        fold,
        table,
        participants,
        now_millis: now,
    })
}

/// Add an explicit old-public-work witness only for the exact local source that owned
/// it. Central post admission independently checks the signed witness before signing.
#[allow(clippy::too_many_arguments)] // Preserve the exact public operation and local custody witness inputs.
pub(crate) async fn prepare_adoption(
    client: &mut IpcClient,
    room: Digest32,
    source: &str,
    handle: &str,
    kind: &str,
    op: &str,
    snap: &Snapshot,
    data: &mut serde_json::Map<String, serde_json::Value>,
) -> Result<(), AppError> {
    if !matches!(
        kind,
        claim::CLAIM
            | claim::RELEASE
            | claim::HANDOFF
            | claim::RENEW
            | vox_agentcomms::envelope::work::DECLINE
    ) {
        return Ok(());
    }
    // Retrying after the owner changed must retain the original field (or its absence).
    if let Some(prior) = op_group(client, room, op)
        .await?
        .into_iter()
        .find(|post| post.author == snap.me && post.envelope.from == handle)
    {
        if let Some(witness) = prior.envelope.data.get("adopt_acquisition") {
            data.insert("adopt_acquisition".into(), witness.clone());
        }
        return Ok(());
    }
    if data.contains_key("adopt_acquisition") {
        return Ok(());
    }
    let resource = data
        .get("resource")
        .or_else(|| data.get("work"))
        .and_then(serde_json::Value::as_str);
    let witness = resource
        .and_then(|resource| snap.fold.resources.get(resource))
        .and_then(|state| match state {
            claim::State::Held {
                owner, acquisition, ..
            } if owner.author == snap.me
                && owner.session == source
                && !vox_core::node::public_participant::is_handle(&owner.session) =>
            {
                Some(*acquisition)
            }
            claim::State::Pending {
                to_fp,
                to_session: Some(target),
                handoff,
                ..
            } if *to_fp == snap.me
                && target == source
                && !vox_core::node::public_participant::is_handle(target)
                && matches!(kind, claim::CLAIM | vox_agentcomms::envelope::work::DECLINE) =>
            {
                Some(*handoff)
            }
            _ => None,
        });
    if let Some(witness) = witness {
        data.insert("adopt_acquisition".into(), claim::b32(&witness).into());
    }
    Ok(())
}

/// Work prose does not enlarge the claim-protocol input. The first continuation of
/// legacy held work adopts it with one ordinary claim, then posts the work separately.
#[allow(clippy::too_many_arguments)] // Existing posting context and immutable snapshot cross one custody boundary.
pub(crate) async fn adopt_before_work(
    paths: &vox_core::node::paths::Paths,
    client: &mut IpcClient,
    room: Digest32,
    source: &str,
    handle: &str,
    kind: &str,
    data: &serde_json::Map<String, serde_json::Value>,
    snap: Snapshot,
) -> Result<Snapshot, AppError> {
    if !matches!(
        kind,
        vox_agentcomms::envelope::work::WORKING
            | vox_agentcomms::envelope::work::RESULT
            | vox_agentcomms::envelope::work::FAILED
    ) {
        return Ok(snap);
    }
    let resource = data
        .get("resource")
        .or_else(|| data.get("work"))
        .and_then(serde_json::Value::as_str);
    let Some((resource, acquisition)) =
        resource.and_then(|resource| match snap.fold.resources.get(resource) {
            Some(claim::State::Held {
                owner, acquisition, ..
            }) if owner.author == snap.me
                && owner.session == source
                && !vox_core::node::public_participant::is_handle(&owner.session) =>
            {
                Some((resource, *acquisition))
            }
            _ => None,
        })
    else {
        return Ok(snap);
    };
    if data
        .get("resource")
        .zip(data.get("work"))
        .is_some_and(|(resource, work)| resource != work)
    {
        return Err(AppError::Usage(
            "adoption resource and work disagree".into(),
        ));
    }
    // Derived only from already-public identity/acquisition, never the private source.
    let digest = vox_core::hash::sha256_concat(&[
        b"public-work-adoption-v1",
        handle.as_bytes(),
        &acquisition,
    ]);
    let op = format!("adopt-{}", b32_encode(&digest));
    let mut adoption = serde_json::Map::new();
    adoption.insert("resource".into(), resource.into());
    adoption.insert("adopt_acquisition".into(), claim::b32(&acquisition).into());
    let posting = post_once(
        paths,
        client,
        room,
        &Draft {
            kind: claim::CLAIM.into(),
            body: format!("continuing ownership of {resource}"),
            data: adoption,
            ..Draft::default()
        },
        handle,
        &op,
        &snap,
    )
    .await?;
    if !matches!(posting.after.fold.resources.get(resource),
        Some(claim::State::Held { owner, acquisition: current, .. })
            if owner.author == snap.me && owner.session == handle && *current == acquisition)
    {
        return Err(AppError::Usage(
            "the legacy acquisition changed; no work continuation was posted".into(),
        ));
    }
    Ok(posting.after)
}

/// The refusal, naming every incompatible worker, its version and the required one.
#[must_use]
pub fn refusal(room: &str, table: &VersionTable) -> AppError {
    let mut msg = format!(
        "work coordination refused in room {}",
        &room[..12.min(room.len())]
    );
    for p in table.mismatched() {
        msg.push_str(&format!(
            "\n  worker {} session {} last announced claim rules {} at {}; required {}",
            crate::ident::name_of(&p.author),
            if p.session.is_empty() {
                "(none)".to_owned()
            } else {
                shown(&p.session, SHOWN_NAME)
            },
            p.stamp.describe(&table.mine),
            crate::room_cli::millis_as_time(p.last_millis),
            table.mine
        ));
    }
    msg.push_str(
        "\n  every worker in a coordinating room must use the same claim rules; update incompatible \
         workers and let them announce on their next turn; an announcement older than a day no \
         longer counts, nor does a worker that left the room",
    );
    AppError::Refused {
        code: EXIT_VERSION,
        message: msg,
    }
}

/// One message to post, before the fields every coordinating post carries are added.
#[derive(Debug, Clone, Default)]
pub struct Draft {
    /// The envelope type.
    pub kind: String,
    /// Addressees: members' whole fingerprints, base32.
    pub to: Vec<String>,
    /// Whether it may interrupt the agents of the nodes addressed.
    pub urgent: bool,
    /// Reply-to entry.
    pub re: Option<String>,
    /// Thread root.
    pub thread: Option<String>,
    /// Remaining hop budget; `None` is the default. A reply's is its parent's less one.
    pub hops: Option<u32>,
    /// Human prose.
    pub body: String,
    /// Payload, without `op` or `vox`.
    pub data: serde_json::Map<String, serde_json::Value>,
    /// What it relates to, as its sender tags it (#636).
    pub tags: Vec<String>,
    /// Whether the node fetches a link card for the body's first URL (ADR-028 F-10).
    pub card: bool,
}

/// How long a post waits to see its own entry in the node's view. The view skips a room while a
/// sync session holds it; a session that stalls is cut off by the 20s per-frame timeout
/// (`SYNC_FRAME_TIMEOUT`), so the bound sits above one such stall rather than at a guess about load.
const READBACK_PATIENCE: std::time::Duration = std::time::Duration::from_secs(30);
/// Between reads while waiting for it.
const READBACK_POLL: std::time::Duration = std::time::Duration::from_millis(50);

/// What a post turned out to be once the log was read back.
pub struct Posting {
    /// The entry that **is** the operation — the canonical first of its group.
    pub entry_hash: Digest32,
    /// The operation id.
    pub op: String,
    /// `posted`, or `already-posted` when an identical entry was found before posting.
    pub status: &'static str,
    /// The room as read back after posting.
    pub after: Snapshot,
}

/// Build the envelope a draft becomes.
fn envelope(draft: &Draft, session: &str, op: &str) -> Envelope {
    let mut env = Envelope::new(&draft.kind, &draft.body);
    env.from = session.to_owned();
    env.to.clone_from(&draft.to);
    env.urgent = draft.urgent;
    env.re.clone_from(&draft.re);
    env.thread.clone_from(&draft.thread);
    env.tags.clone_from(&draft.tags);
    if let Some(h) = draft.hops {
        env.hops = h;
    }
    let mut data = draft.data.clone();
    data.remove("session");
    data.insert(ops::OP_KEY.into(), op.into());
    data.insert(VOX_KEY.into(), VERSION.into());
    data.insert(CLAIMS_KEY.into(), CLAIM_RULES.into());
    env.data = serde_json::Value::Object(data);
    env
}

/// Post a draft as operation `op`, **exactly once in effect**, and read it back.
///
/// 1. If this identity already posted `op`: the same content returns that entry
///    without posting again; different content is refused as a conflict.
/// 2. Otherwise post.
/// 3. Read the group back. If it is now a conflict — two concurrent attempts with
///    different content — that is reported, never success.
///
/// Step 1 only avoids a duplicate entry. What makes a retry *safe* is step 3 and the
/// rule that a conflicted operation has no effect anywhere (ADR-021 §6).
///
/// # Errors
/// A conflict ([`EXIT_CONFLICT`]), or a node that cannot be reached.
pub async fn post_once(
    paths: &vox_core::node::paths::Paths,
    client: &mut IpcClient,
    channel_id: Digest32,
    draft: &Draft,
    session: &str,
    op: &str,
    before: &Snapshot,
) -> Result<Posting, AppError> {
    vox_core::node::public_participant::check_origin(paths, &channel_id, session)
        .map_err(AppError::Usage)?;
    let env = envelope(draft, session, op);
    // Caller-supplied data may also contain recognized origin metadata. Do not sign a
    // malformed envelope that readers would have to exclude from ordinary attention.
    Envelope::parse(&env.to_text())
        .map_err(|e| AppError::Usage(format!("refusing to post it: {e}")))?;
    let mine = ops::semantic(&env);
    // This operation's group, read by its id (V210-120): not every row of the room.
    let group = op_group(client, channel_id, op).await?;
    // A retry of an already signed legacy operation returns its original identity and
    // bytes; it must not republish the private source or create a new effect under pH.
    if let Some(binding) =
        vox_core::node::public_participant::local_source(paths, &channel_id, session)
            .map_err(AppError::Usage)?
    {
        let legacy: Vec<_> = group
            .iter()
            .filter(|post| {
                post.author == before.me
                    && (post.envelope.from == binding.session || post.envelope.from == session)
                    && version::stamp_of(&post.envelope, "1") == Stamp::Match
            })
            .collect();
        if let Some(original) = legacy.first() {
            let mut expected = env.clone();
            expected.from.clone_from(&original.envelope.from);
            if let Some(data) = expected.data.as_object_mut() {
                data.remove("adopt_acquisition");
                data.insert(CLAIMS_KEY.into(), "1".into());
            }
            if group.iter().all(|post| {
                post.author != before.me
                    || ((post.envelope.from == binding.session || post.envelope.from == session)
                        && ops::semantic(&post.envelope) == ops::semantic(&expected))
            }) {
                let entry_hash = match index_of(&group).verdict(
                    original.author,
                    &original.envelope,
                    original.entry_hash,
                ) {
                    Some(Verdict::Duplicate { of }) => of,
                    _ => original.entry_hash,
                };
                return Ok(Posting {
                    entry_hash,
                    op: op.to_owned(),
                    status: "already-posted",
                    after: snapshot(client, channel_id).await?,
                });
            }
        }
    }
    let prior: Vec<&Posted> = group
        .iter()
        .filter(|p| p.author == before.me && ops::op_of(&p.envelope) == Some(op))
        .collect();
    if let Some(p) = prior.first() {
        if prior.iter().all(|q| ops::semantic(&q.envelope) == mine) {
            let idx = index_of(&group);
            let first = match idx.verdict(p.author, &p.envelope, p.entry_hash) {
                Some(Verdict::Duplicate { of }) => of,
                _ => p.entry_hash,
            };
            let after = snapshot(client, channel_id).await?;
            return Ok(Posting {
                entry_hash: first,
                op: op.to_owned(),
                status: "already-posted",
                after,
            });
        }
        return Err(conflict(
            op,
            &prior.iter().map(|p| p.entry_hash).collect::<Vec<_>>(),
        ));
    }

    // **Test-only: a pause between the lookup and the post** (V030-31, #368), read from
    // `VOX_TEST_OP_HOLD_MS` in a build with the `test-knobs` feature; no shipped build reads it
    // (V210-105). A conflicting post can then land after this call's lookup found nothing, every
    // time, which is the race the read-back below exists for.
    #[cfg(feature = "test-knobs")]
    if let Some(ms) = std::env::var("VOX_TEST_OP_HOLD_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
    {
        eprintln!("vox: test-knobs: holding the post of operation {op} {ms} ms after its lookup");
        tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
    }

    let identity = crate::omp_identity::environment_guard(paths)?;
    match ask(
        client,
        &Request::Post {
            channel_id,
            text: env.to_text(),
            card: draft.card,
        },
    )
    .await?
    {
        Frame::Ok => {}
        other => return Err(crate::client::unexpected(&other)),
    }
    drop(identity);

    // **This post's own entry, by content — and waited for.** The node answers `Ok` once the
    // entry is appended, but the view a read is served from skips a room a sync session holds at
    // that moment (`view_of`), so the first read can be one publish behind. Two defects followed
    // from reading it once and matching by op alone: on a busy node a post that succeeded was
    // reported as a failure, and a racing post under the same op found the *other* post's entry,
    // judged that entry alone, and reported success for content it never saw — both racers
    // "succeeded". Matching the content this call sent means the verdict is only ever computed on
    // a log that holds this entry, and so every entry before it.
    let deadline = tokio::time::Instant::now() + READBACK_PATIENCE;
    let is_mine = |me, p: &Posted| {
        p.author == me && ops::op_of(&p.envelope) == Some(op) && ops::semantic(&p.envelope) == mine
    };
    let (group, entry) = loop {
        let group = op_group(client, channel_id, op).await?;
        if let Some(entry) = group.iter().find(|p| is_mine(before.me, p)).cloned() {
            break (group, entry);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(AppError::Usage(format!(
                "posted, but the entry was not in the room's log after {}s — read it back with \
                 `vox room read --json` before retrying with the same --op",
                READBACK_PATIENCE.as_secs()
            )));
        }
        tokio::time::sleep(READBACK_POLL).await;
    };
    let after = snapshot(client, channel_id).await?;
    let idx = index_of(&group);
    match idx.verdict(entry.author, &entry.envelope, entry.entry_hash) {
        Some(Verdict::Conflict { group }) => Err(conflict(op, &group)),
        Some(Verdict::Duplicate { of }) => Ok(Posting {
            entry_hash: of,
            op: op.to_owned(),
            status: "posted",
            after,
        }),
        _ => Ok(Posting {
            entry_hash: entry.entry_hash,
            op: op.to_owned(),
            status: "posted",
            after,
        }),
    }
}

fn conflict(op: &str, group: &[Digest32]) -> AppError {
    let list: Vec<String> = group.iter().map(b32_encode).collect();
    AppError::Refused {
        code: EXIT_CONFLICT,
        message: format!(
            "operation {op} conflicts: this identity has already posted it with different \
             content, so it has NO effect anywhere. Entries: {}. Use a new \
             --op for a different operation.",
            list.join(", ")
        ),
    }
}

/// Take part in work coordination: refresh this session's announcement if superseded,
/// then refuse if another participant's last announced version does not match.
///
/// The announcement comes **first**. A worker that checked before announcing would,
/// after an upgrade of every worker, see only the others' old-version messages and
/// refuse — and so would every other worker, and nobody would ever announce. Posting
/// the stamped `hello` first means the second worker to act sees the first one's new
/// version.
///
/// # Errors
/// [`EXIT_VERSION`] naming every incompatible worker, or a node error.
pub async fn participate(
    paths: &vox_core::node::paths::Paths,
    client: &mut IpcClient,
    channel_id: Digest32,
    room: &str,
    session: &str,
) -> Result<Snapshot, AppError> {
    let mut snap = snapshot(client, channel_id).await?;
    if !snap.announced(session) {
        snap = announce(paths, client, channel_id, session, &snap).await?;
    }
    if snap.table.refused() {
        return Err(refusal(room, &snap.table));
    }
    Ok(snap)
}

/// Post this session's stamped `hello`: the version it runs now, how it can be reached and
/// which machine it runs on. Returns the room as it stands after the post.
///
/// Called only by public actions. Private opening, draining, renaming and ending never
/// introduce, refresh or retire a public participant.
///
/// # Errors
/// A node error.
pub async fn announce(
    paths: &vox_core::node::paths::Paths,
    client: &mut IpcClient,
    channel_id: Digest32,
    session: &str,
    snap: &Snapshot,
) -> Result<Snapshot, AppError> {
    let mut data = serde_json::Map::new();
    // **And which machine it runs on** (ADR-020 §4.9b): filled here, from the machine, never
    // by the model.
    crate::platform::insert(&mut data);
    let hello = Draft {
        kind: HELLO.into(),
        body: format!("public agent participant runs vox {VERSION}"),
        data,
        ..Draft::default()
    };
    let op = new_op()?;
    Ok(
        post_once(paths, client, channel_id, &hello, session, &op, snap)
            .await?
            .after,
    )
}

/// Whether a draft or raw text is a claim-protocol operation, which only the
/// dedicated verbs may post.
#[must_use]
pub fn is_claim_type(kind: &str, data: &serde_json::Value) -> bool {
    let mut env = Envelope::new(kind, "");
    env.data = data.clone();
    claim::is_claim_protocol(&env)
}

/// The work reference a row carries, if any.
#[must_use]
pub fn work_of(env: &Envelope) -> Option<&str> {
    env.data.get(WORK_KEY).and_then(serde_json::Value::as_str)
}
