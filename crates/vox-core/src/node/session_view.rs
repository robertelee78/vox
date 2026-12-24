//! **One Session, read the way a member with drive reads it** (ADR-029 SC-1, CL-1; #540, #545,
//! #554), for `vox room session`, the TUI and the app alike.
//!
//! The words are the TUI's and the app's (tui2's steps and words for #553), so a person reading a
//! Session in a terminal, the TUI or the app reads the same lines. One line per activity: a tool
//! call with what it returned, the reply, the end of each turn, the prompt typed at the terminal
//! or in Vox, approvals and questions with who answered them, files either way. Each line keeps
//! its entry's full input and output for Details, a split entry joined whole.
//!
//! **What a step says is the Session's own text, shown revealed.** A transcript holds whatever an
//! agent or its tools printed, carried unchecked to every member trusted with drive; [`lines`]
//! shows each line (`step_line`) and each Details body (`step_body`) the way a message's text is
//! shown (#331), so an escape sequence, a forged line or a bidi override in a step never reaches
//! a reader's terminal as itself. `vox room session --raw` stays the records as written.

use std::collections::BTreeMap;

use serde_json::Value;
use vox_agentcomms::activity::one_line;
use vox_agentcomms::envelope::reveal_keeping;

use crate::hash::Digest32;
use crate::node::drive::SessionRow;
use crate::node::sessions::SessionRow as Session;

/// One activity as the reader sees it: its line, and what Details shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    /// The entry that gave it its place: the first part's, for a split entry.
    pub id: Digest32,
    /// That entry's send time, milliseconds since the Unix epoch.
    pub at_millis: u64,
    /// The session node's numbering of it.
    pub seq: u64,
    /// The kind it was drawn from.
    pub kind: String,
    /// The one line.
    pub text: String,
    /// The full input and output, labelled, in order.
    pub details: Vec<(String, String)>,
    /// The harness's id for the call or request it is about (`ref`): what `--approve`,
    /// `--reject` and `--answer` name. Empty for an entry about none.
    pub reference: String,
    /// What it waits for from a member with drive: an approval or a question still open and
    /// answerable from Vox, or `None`.
    pub waiting: Option<Waiting>,
    /// A file to or from the session.
    pub file: Option<FileLine>,
    /// An approval or a question the session asked.
    pub request: Option<RequestLine>,
    /// Correlated OMP Drive delivery, when this is an attributed Drive operation.
    pub drive: Option<DriveLine>,
    /// Structured OMP tool or job presentation, distinct from raw disclosure.
    pub presentation: Option<PresentationLine>,
    /// An OMP image offer, fetched only through the Session's authorized service.
    pub media: Option<MediaLine>,
}

/// Readable semantic content for a native tool or job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresentationLine {
    /// Intent or tool name.
    pub heading: String,
    /// Native operation status.
    pub status: String,
    /// Text content; Markdown, code and diffs remain text, not protocol JSON.
    pub body: String,
    /// Typed async-job metadata, when this card represents a job.
    pub job: Option<JobLine>,
}

/// Native async-job identity and timing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobLine {
    /// Native job id.
    pub id: String,
    /// Native job type.
    pub kind: String,
    /// Native start timestamp.
    pub started: Option<u64>,
    /// Native end timestamp, if known.
    pub ended: Option<u64>,
}

/// A bounded image offer; the entry identity is its access-checked handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaLine {
    /// Declared image MIME.
    pub mime: String,
    /// Declared byte count.
    pub size: u64,
    /// Whether a Session-scoped service was offered.
    pub available: bool,
}

/// Delivery evidence for one scoped OMP Drive operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriveLine {
    /// Sender-generated operation identity.
    pub operation: String,
    /// Authenticated operator node.
    pub by: String,
    /// `unconfirmed`, `refused`, `queued`, or `accepted`.
    pub phase: String,
}

impl Line {
    /// The request's `ref` when this line is an approval or a question still waiting for an
    /// answer from a member with drive (not resolved, not expired, answerable from Vox); `None`
    /// otherwise. What the TUI offers approve, reject and answer on, and what counts a Session
    /// under "needs you" (ADR-029 CL-2).
    #[must_use]
    pub fn open(&self) -> Option<&str> {
        self.waiting
            .is_some()
            .then_some(self.reference.as_str())
            .filter(|r| !r.is_empty())
    }
}

/// The refs of the requests in one Session's `rows` (its entries, in order) still waiting for an
/// answer: the same rule [`lines`] words them by.
#[must_use]
pub fn waiting(rows: &[SessionRow]) -> Vec<String> {
    lines(rows, "", &Nameless)
        .iter()
        .filter_map(|l| l.open().map(str::to_owned))
        .collect()
}

/// Names for a reading that shows none.
struct Nameless;

impl Names for Nameless {
    fn alias(&self, _: &Digest32) -> String {
        String::new()
    }
    fn is_me(&self, _: &str) -> bool {
        false
    }
    fn alias_b32(&self, _: &str) -> String {
        String::new()
    }
}

/// What an open request waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Waiting {
    /// Approve or reject.
    Approval,
    /// An answer.
    Question,
}

/// A file to or from a session, as its entry says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileLine {
    /// Its name.
    pub name: String,
    /// Its size in bytes.
    pub size: u64,
    /// Its SHA-256, hex, when the entry gives it.
    pub sha256: String,
    /// Whether the session sent it, rather than received it.
    pub from_session: bool,
}

/// An approval or a question a session asked, and where it stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestLine {
    /// What a driver's approve, reject or answer names.
    pub reference: String,
    /// Owner-minted identity of this exact request, never a reusable harness reference.
    pub occurrence: String,
    /// A question, rather than an approval.
    pub is_question: bool,
    /// A question's parts, each its text and its options' labels, as the session wrote them: what
    /// an answer names (shown, they are `shell::arg`'s or revealed by the client); none for an
    /// approval.
    pub questions: Vec<(String, Vec<String>)>,
    /// `None` while it is open and may be answered from Vox; otherwise what became of it, in the
    /// line's own words ("approved here", "not answerable from Vox: …"), revealed as the line is.
    pub state: Option<String>,
}

/// How the reader names a node: by its alias, or as itself.
pub trait Names {
    /// The node's alias as this reader knows it.
    fn alias(&self, fp: &Digest32) -> String;
    /// Whether `by` (a whole fingerprint in base32) is the reader.
    fn is_me(&self, by: &str) -> bool;
    /// The alias of the node `by` names (a whole fingerprint in base32), or `by` cut short.
    fn alias_b32(&self, by: &str) -> String;
}

/// A line of a Session as a reader is shown it: whole, on one line, every control character, line
/// or paragraph separator, bidi control or hidden character as `⟨U+XXXX⟩` ([`reveal_keeping`], the
/// rule a message's text is shown by, #331).
fn step_line(text: &str) -> String {
    reveal_keeping(text, |_| false)
}

/// A Details body as a reader is shown it: as [`step_line`], keeping only its newlines and tabs,
/// the two a message's body keeps (`vox room read`, the TUI, the app), so a multi-line body is
/// still laid out as its lines.
fn step_body(text: &str) -> String {
    reveal_keeping(text, |c| c == '\n' || c == '\t')
}

/// An entry's author, carrying where its first part is: compared by the author alone, so the
/// parts of a split entry join as one.
#[derive(Clone, Copy, Debug)]
struct At {
    author: Digest32,
    id: Digest32,
    millis: u64,
}

impl PartialEq for At {
    fn eq(&self, other: &Self) -> bool {
        self.author == other.author
    }
}
impl Eq for At {}
impl PartialOrd for At {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for At {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.author.cmp(&other.author)
    }
}

type Body = vox_agentcomms::activity::Entry<At>;

/// `rows`, one Session's entries in this node's order, joined: the parts of a split entry become
/// one entry, whole.
fn joined(rows: &[SessionRow]) -> Vec<Body> {
    vox_agentcomms::activity::join(rows.iter().map(|r| {
        (
            At {
                author: r.author,
                id: r.entry_hash,
                millis: r.created_millis,
            },
            r.body.as_str(),
        )
    }))
}

/// A size as a person reads it.
#[allow(clippy::cast_precision_loss)]
fn size(bytes: u64) -> String {
    match bytes {
        b if b < 1024 => format!("{b} bytes"),
        b if b < 1024 * 1024 => format!("{} KB", b / 1024),
        b => format!("{:.1} MB", b as f64 / (1024.0 * 1024.0)),
    }
}

/// A question's options, numbered: "1. red  2. blue".
fn options(q: &Value) -> String {
    q.get("options")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
        .map(|(i, o)| {
            format!(
                "{}. {}",
                i + 1,
                o.get("label").and_then(Value::as_str).unwrap_or_default()
            )
        })
        .collect::<Vec<_>>()
        .join("  ")
}

/// Answers as one line: "colour: blue; size: large", or the one answer alone.
fn answers_line(a: &Value) -> String {
    let Some(m) = a.as_object() else {
        return String::new();
    };
    if m.len() == 1 {
        return m.values().next().map(value_text).unwrap_or_default();
    }
    m.iter()
        .map(|(q, v)| format!("{q}: {}", value_text(v)))
        .collect::<Vec<_>>()
        .join("; ")
}

fn value_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Array(a) => a.iter().map(value_text).collect::<Vec<_>>().join(", "),
        other => other.to_string(),
    }
}

/// What a request's outcome reads, from the reader's side (DR-4): "approved here", "answered in
/// the terminal: rejected", "answered in Vox by ann: blue", "expired: …".
fn outcome_words(resolved: &Body, names: &dyn Names) -> String {
    if resolved.fields.get("incomplete").and_then(Value::as_bool) == Some(true) {
        return "outcome unavailable: incomplete resolution".to_owned();
    }
    let outcome = resolved.str("outcome");
    let what = match outcome {
        "unobserved" => {
            return format!(
                "not answerable from Vox: {}; answer at the terminal",
                resolved.str("why")
            )
        }
        "allowed" => "approved".to_owned(),
        "denied" => "rejected".to_owned(),
        "answered" => resolved
            .fields
            .get("answers")
            .map(answers_line)
            .unwrap_or_default(),
        "cancelled" => "cancelled".to_owned(),
        _ => return "expired: the session moved on before an answer".to_owned(),
    };
    let by = resolved.str("by");
    if by == "terminal" || by.is_empty() {
        format!("answered in the terminal: {what}")
    } else if names.is_me(by) {
        match outcome {
            "allowed" | "denied" => format!("{what} here"),
            _ => format!("answered here: {what}"),
        }
    } else {
        format!("answered in Vox by {}: {what}", names.alias_b32(by))
    }
}

/// Where a request stands: `None` while it is open and may be answered from Vox.
fn request_state(
    b: &Body,
    at: usize,
    resolved: &BTreeMap<usize, usize>,
    bodies: &[Body],
    names: &dyn Names,
) -> Option<String> {
    if b.fields.get("answerable").and_then(Value::as_bool) == Some(false) {
        return Some(format!("not answerable from Vox: {}", b.str("why")));
    }
    if let Some(&i) = resolved.get(&at) {
        return Some(outcome_words(&bodies[i], names));
    }
    b.str("occurrence")
        .is_empty()
        .then(|| vox_agentcomms::drive::INCOMPATIBLE_DECISION.into())
}

type RequestKey<'a> = (Digest32, &'a str, &'a str, &'a str, &'a str);

fn request_key(body: &Body) -> Option<RequestKey<'_>> {
    let kind = match body.kind() {
        "approval" | "question" => body.kind(),
        "resolved" => body.str("of"),
        _ => return None,
    };
    (matches!(kind, "approval" | "question") && !body.reference().is_empty()).then(|| {
        (
            body.author.author,
            body.str("session"),
            kind,
            body.reference(),
            body.str("occurrence"),
        )
    })
}

fn follows(bodies: &[Body], later: usize, earlier: usize) -> bool {
    match (
        bodies[later].fields.get("seq").and_then(Value::as_u64),
        bodies[earlier].fields.get("seq").and_then(Value::as_u64),
    ) {
        (Some(later), Some(earlier)) if later != 0 && earlier != 0 => later > earlier,
        _ => later > earlier,
    }
}

/// Page companions can contain outcomes for origins outside this page. A producer's
/// occurrence binds those outcomes without requiring the intervening transcript. Old
/// unbound rows use the preceding request in this bounded page, never a later request.
fn request_outcomes(bodies: &[Body]) -> BTreeMap<usize, usize> {
    let mut exact = BTreeMap::new();
    let mut legacy = BTreeMap::new();
    let mut resolved = BTreeMap::new();
    for (i, body) in bodies.iter().enumerate() {
        let Some(key) = request_key(body) else {
            continue;
        };
        if key.4.is_empty() {
            if body.kind() == "resolved" {
                if let Some(&request) = legacy.get(&key) {
                    if follows(bodies, i, request) {
                        resolved.insert(request, i);
                    }
                }
            } else {
                legacy.insert(key, i);
            }
        } else if body.kind() == "resolved"
            && exact.get(&key).is_none_or(|&old| follows(bodies, i, old))
        {
            exact.insert(key, i);
        }
    }
    for (i, body) in bodies.iter().enumerate() {
        if !matches!(body.kind(), "approval" | "question") || body.str("occurrence").is_empty() {
            continue;
        }
        if let Some(outcome) = request_key(body).and_then(|key| exact.get(&key)).copied() {
            if follows(bodies, outcome, i) {
                resolved.insert(i, outcome);
            }
        }
    }
    resolved
}

/// One Session's lines, in order. `label` names the Session, as `vox_agentcomms::session_label`
/// gives it.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn lines(rows: &[SessionRow], label: &str, names: &dyn Names) -> Vec<Line> {
    let bodies = joined(rows);
    // What settles an earlier line: a tool call's result, a request's resolution.
    let mut done: BTreeMap<String, usize> = BTreeMap::new();
    let resolved = request_outcomes(&bodies);
    // A drive's results, by the drive's tag (`of` on the result, `id` on the drive), in order.
    let mut results: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
    let mut driven: std::collections::BTreeSet<(String, String)> =
        std::collections::BTreeSet::new();
    // Calls that asked first: their request's line names them, so an unanswered or refused call
    // is not shown twice.
    let mut asked: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for (i, b) in bodies.iter().enumerate() {
        let scope = if b.fields.get("drive_scope").and_then(Value::as_u64) == Some(1) {
            b.str("by")
        } else {
            ""
        };
        if matches!(b.kind(), "approval" | "question") {
            asked.insert(b.reference().to_owned());
        }
        match b.kind() {
            "tool-done" | "omp-message-update" => {
                done.insert(b.reference().to_owned(), i);
            }
            "drive" if !b.str("id").is_empty() => {
                driven.insert((scope.to_owned(), b.str("id").to_owned()));
            }
            "drive-result" if !b.str("of").is_empty() => {
                results
                    .entry((scope.to_owned(), b.str("of").to_owned()))
                    .or_default()
                    .push(i);
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    for (at, b) in bodies.iter().enumerate() {
        let seq = b.fields.get("seq").and_then(Value::as_u64).unwrap_or(0);
        let prefix = match b.str("agent") {
            "" => String::new(),
            t => format!("[{t}] "),
        };
        let mut details: Vec<(String, String)> = Vec::new();
        let mut file = None;
        let mut request = None;
        let mut drive = None;
        let mut presentation = None;
        let mut media = None;
        let mut waiting = None;
        // A line about the Session itself names it by `label`, already shown safely
        // (`session_label`): it goes in after the rest of the line is revealed, whose escapes
        // would otherwise be escaped a second time.
        let mut about = None;
        let text = match b.kind() {
            "user" => {
                let text = if b.fields.get("omp").and_then(Value::as_bool) == Some(true) {
                    done.get(b.reference())
                        .map_or(b.str("text"), |&i| bodies[i].str("text"))
                } else {
                    b.str("text")
                };
                if b.fields.get("omp").and_then(Value::as_bool) == Some(true) {
                    let current = done.get(b.reference()).map_or(b, |&i| &bodies[i]);
                    presentation = Some(PresentationLine {
                        heading: "User".into(),
                        status: (if current.fields.get("incomplete").and_then(Value::as_bool)
                            == Some(true)
                            || b.fields.get("incomplete").and_then(Value::as_bool) == Some(true)
                        {
                            "incomplete"
                        } else if current.fields.get("complete").and_then(Value::as_bool)
                            == Some(true)
                        {
                            "complete"
                        } else {
                            "streaming"
                        })
                        .into(),
                        body: text.to_owned(),
                        job: None,
                    });
                }
                if presentation.is_none() {
                    details.push(("typed".into(), text.to_owned()));
                }
                format!("typed at the terminal: {}", one_line(text))
            }
            "tool" if asked.contains(b.reference()) && !done.contains_key(b.reference()) => {
                continue
            }
            "tool" if b.fields.get("omp").and_then(Value::as_bool) == Some(true) => {
                let head = b.str("summary");
                if !b.str("input").is_empty() {
                    details.push(("arguments".into(), b.str("input").to_owned()));
                }
                let outcome = done.get(b.reference()).map(|&i| &bodies[i]);
                let incomplete = b.fields.get("incomplete").and_then(Value::as_bool) == Some(true)
                    || outcome.is_some_and(|d| {
                        d.fields.get("incomplete").and_then(Value::as_bool) == Some(true)
                    });
                let status = if incomplete {
                    "incomplete"
                } else {
                    outcome.map_or_else(
                        || {
                            if b.str("status").is_empty() {
                                "running"
                            } else {
                                b.str("status")
                            }
                        },
                        |d| d.str("status"),
                    )
                };
                let body = outcome.map_or("", |d| d.str("output"));
                presentation = Some(PresentationLine {
                    heading: head.to_owned(),
                    status: status.to_owned(),
                    body: body.to_owned(),
                    job: (!b.str("job_id").is_empty()).then(|| JobLine {
                        id: b.str("job_id").to_owned(),
                        kind: b.str("job_type").to_owned(),
                        started: b.fields.get("started").and_then(Value::as_u64),
                        ended: outcome
                            .and_then(|d| d.fields.get("ended").and_then(Value::as_u64))
                            .or_else(|| b.fields.get("ended").and_then(Value::as_u64)),
                    }),
                });
                let suffix = if body.is_empty() {
                    String::new()
                } else {
                    format!(" — {}", one_line(body))
                };
                format!("{head} [{status}]{suffix}")
            }
            "tool" => {
                details.push(("input".into(), b.str("input").to_owned()));
                let head = format!("{}: {}", b.str("tool"), b.str("summary"));
                match done.get(b.reference()).map(|&i| &bodies[i]) {
                    None => format!("{head} …"),
                    Some(d) => {
                        details.push(("output".into(), d.str("output").to_owned()));
                        let ok = d.fields.get("ok").and_then(Value::as_bool) != Some(false);
                        let interrupted =
                            d.fields.get("interrupted").and_then(Value::as_bool) == Some(true);
                        if interrupted {
                            format!("{head} ✗ interrupted")
                        } else if ok {
                            format!("{head} → {}", d.str("summary"))
                        } else {
                            format!("{head} ✗ {}", d.str("summary"))
                        }
                    }
                }
            }
            // Drawn on its call's line.
            "turn-start" | "tool-done" | "omp-message-update" | "resolved" => continue,
            "reply" => {
                let text = if b.fields.get("omp").and_then(Value::as_bool) == Some(true) {
                    done.get(b.reference())
                        .map_or(b.str("text"), |&i| bodies[i].str("text"))
                } else {
                    b.str("text")
                };
                if b.fields.get("omp").and_then(Value::as_bool) == Some(true) {
                    let current = done.get(b.reference()).map_or(b, |&i| &bodies[i]);
                    presentation = Some(PresentationLine {
                        heading: "Assistant".into(),
                        status: (if current.fields.get("incomplete").and_then(Value::as_bool)
                            == Some(true)
                            || b.fields.get("incomplete").and_then(Value::as_bool) == Some(true)
                        {
                            "incomplete"
                        } else if current.fields.get("complete").and_then(Value::as_bool)
                            == Some(true)
                        {
                            "complete"
                        } else {
                            "streaming"
                        })
                        .into(),
                        body: text.to_owned(),
                        job: None,
                    });
                }
                if presentation.is_none() {
                    details.push(("reply".into(), text.to_owned()));
                }
                format!("reply: {}", one_line(text))
            }
            "turn-end" => "— turn ended —".to_owned(),
            "approval" => {
                details.push(("input".into(), b.str("input").to_owned()));
                let head = format!("{}: {}", b.str("tool"), b.str("summary"));
                let state = request_state(b, at, &resolved, &bodies, names);
                request = Some(RequestLine {
                    reference: b.reference().to_owned(),
                    occurrence: b.str("occurrence").to_owned(),
                    is_question: false,
                    questions: Vec::new(),
                    state: state.clone(),
                });
                match state {
                    None => {
                        waiting = Some(Waiting::Approval);
                        format!("{head} — approve or reject?")
                    }
                    Some(s) => format!("{head} — {s}"),
                }
            }
            "question" => {
                let qs: Vec<Value> = b
                    .fields
                    .get("questions")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let mut parts = Vec::new();
                for q in &qs {
                    let text = q
                        .get("text")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    let mut d = text.clone();
                    let mut labels = Vec::new();
                    for o in q
                        .get("options")
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                    {
                        let label = o.get("label").and_then(Value::as_str).unwrap_or_default();
                        labels.push(label.to_owned());
                        d.push_str(&format!(
                            "\n- {label}{}",
                            o.get("description")
                                .and_then(Value::as_str)
                                .map(|s| format!(": {s}"))
                                .unwrap_or_default()
                        ));
                    }
                    details.push(("question".into(), d));
                    parts.push((text, labels));
                }
                let head = qs
                    .iter()
                    .map(|q| {
                        format!(
                            "{} — {}",
                            one_line(q.get("text").and_then(Value::as_str).unwrap_or_default()),
                            options(q)
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(" | ");
                let head = format!("question: {head}");
                let state = request_state(b, at, &resolved, &bodies, names);
                request = Some(RequestLine {
                    reference: b.reference().to_owned(),
                    occurrence: b.str("occurrence").to_owned(),
                    is_question: true,
                    questions: parts,
                    state: state.clone(),
                });
                match state {
                    None => {
                        waiting = Some(Waiting::Question);
                        head
                    }
                    Some(s) => format!("{head} — {s}"),
                }
            }
            "file" => {
                let bytes = b.fields.get("size").and_then(Value::as_u64).unwrap_or(0);
                let what = format!("{} ({})", b.str("name"), size(bytes));
                let to_session = b.str("dir") == "in";
                file = Some(FileLine {
                    name: b.str("name").to_owned(),
                    size: bytes,
                    sha256: b.str("sha256").to_owned(),
                    from_session: !to_session,
                });
                if to_session {
                    // Written by the session's node once the file has landed (#546).
                    let from = match b.str("by") {
                        "" => String::new(),
                        by => format!(" from {}", names.alias_b32(by)),
                    };
                    about = Some("file to");
                    match b.str("path") {
                        "" => format!("{what}{from}"),
                        path => format!("{what}{from}, at {path}"),
                    }
                } else {
                    about = Some("file from");
                    match b.str("note").trim() {
                        "" => what,
                        note => format!("{what} — {}", one_line(note)),
                    }
                }
            }
            "drive" => {
                // The session's node writes what a driver did, naming the driver it admitted on
                // the drive stream: the driver cannot seal under the session's key.
                let by = match b.str("by") {
                    "" => names.alias(&b.author.author),
                    by => names.alias_b32(by),
                };
                match b.str("action") {
                    "text" => {
                        details.push(("typed".into(), b.str("text").to_owned()));
                        let mut line = format!("typed in Vox by {by}: {}", one_line(b.str("text")));
                        if b.fields.get("drive_scope").and_then(Value::as_u64) == Some(1) {
                            let mut phase = "unconfirmed";
                            let key = (b.str("by").to_owned(), b.str("id").to_owned());
                            for &r in results.get(&key).into_iter().flatten() {
                                let r = &bodies[r];
                                match r.str("phase") {
                                    "accepted" => {
                                        phase = "accepted";
                                        details.push((
                                            "response step".into(),
                                            r.str("text").to_owned(),
                                        ));
                                    }
                                    "queued" if phase != "accepted" => phase = "queued",
                                    "refused" if phase == "unconfirmed" => {
                                        phase = "refused";
                                        details.push(("not sent".into(), r.str("why").to_owned()));
                                    }
                                    _ => {}
                                }
                            }
                            line.push_str(match phase {
                                "accepted" => " — native/provider accepted; response step recorded",
                                "queued" => " — bridge queued; native delivery unconfirmed",
                                "refused" => " — refused",
                                _ => " — delivery unconfirmed",
                            });
                            drive = Some(DriveLine {
                                operation: b.str("id").to_owned(),
                                by: b.str("by").to_owned(),
                                phase: phase.to_owned(),
                            });
                        }
                        line
                    }
                    "interrupt" => format!("interrupt sent by {by}"),
                    "stop" => format!("stop sent by {by}"),
                    // As typed, with its arguments (`/rename frogs`): the command alone hid what
                    // was sent. A record written before "text" was kept says its command.
                    "slash" => {
                        let typed = match b.str("text").trim() {
                            "" => format!("/{}", b.str("cmd").trim_start_matches('/')),
                            t => one_line(t),
                        };
                        details.push(("typed".into(), b.str("text").to_owned()));
                        format!("{typed} sent by {by}")
                    }
                    "file" => {
                        if !b.str("note").trim().is_empty() {
                            details.push(("note".into(), b.str("note").to_owned()));
                        }
                        let mut line = format!(
                            "file sent in by {by}: {} ({})",
                            b.str("name"),
                            size(b.fields.get("size").and_then(Value::as_u64).unwrap_or(0))
                        );
                        // What came of it, in order: each result names this drive's tag as `of`.
                        for r in results
                            .get(&(String::new(), b.str("id").to_owned()))
                            .into_iter()
                            .flatten()
                        {
                            let r = &bodies[*r];
                            if r.fields.get("ok").and_then(Value::as_bool) == Some(true) {
                                line.push_str(&format!(" — {}", r.str("said")));
                            } else {
                                line.push_str(&format!(" ✗ {}", r.str("why")));
                            }
                        }
                        line
                    }
                    // An answer shows on its request's line.
                    _ => continue,
                }
            }
            // A line Vox itself says in the Session.
            "notice" => {
                details.push(("notice".into(), b.str("text").to_owned()));
                format!("Vox: {}", one_line(b.str("text")))
            }
            "drive-result" => {
                // A result paired with its drive's tag is drawn on that drive's line.
                let scope = if b.fields.get("drive_scope").and_then(Value::as_u64) == Some(1) {
                    b.str("by")
                } else {
                    ""
                };
                if !b.str("of").is_empty()
                    && driven.contains(&(scope.to_owned(), b.str("of").to_owned()))
                {
                    continue;
                }
                if b.fields.get("ok").and_then(Value::as_bool) == Some(true) {
                    continue;
                }
                about = Some("not delivered to");
                b.str("why").to_owned()
            }
            "omp-reset" => b.str("text").to_owned(),
            "omp-disclosure" => {
                details.push(("details".into(), b.str("text").to_owned()));
                if b.fields.get("incomplete").and_then(Value::as_bool) == Some(true) {
                    "Tool details (incomplete)".to_owned()
                } else {
                    "Tool details".to_owned()
                }
            }
            "omp-media" => {
                let available = !b.str("tag").is_empty();
                media = Some(MediaLine {
                    mime: b.str("mime").to_owned(),
                    size: b.fields.get("size").and_then(Value::as_u64).unwrap_or(0),
                    available,
                });
                if available {
                    format!("Image available ({})", b.str("mime"))
                } else {
                    format!("Image unavailable: {}", b.str("unavailable"))
                }
            }
            _ => "(unknown activity)".to_owned(),
        };
        // A split entry missing parts (`activity::join`) says so on its line, not only at the end
        // of a body the line cuts short; a native presentation says it in its status.
        let incomplete =
            |e: &Body| e.fields.get("incomplete").and_then(Value::as_bool) == Some(true);
        let text = if presentation.is_none()
            && !text.contains(vox_agentcomms::activity::INCOMPLETE)
            && (incomplete(b)
                || (!b.reference().is_empty()
                    && done
                        .get(b.reference())
                        .is_some_and(|&i| incomplete(&bodies[i]))))
        {
            format!("{text} {}", vox_agentcomms::activity::INCOMPLETE)
        } else {
            text
        };
        out.push(Line {
            id: b.author.id,
            at_millis: b.author.millis,
            seq,
            kind: b.kind().to_owned(),
            text: match about {
                None => step_line(&format!("{prefix}{text}")),
                Some(about) => format!(
                    "{}{about} {label}: {}",
                    step_line(&prefix),
                    step_line(&text)
                ),
            },
            details: details
                .into_iter()
                .map(|(part, body)| (part, step_body(&body)))
                .collect(),
            drive,
            presentation: presentation.map(|p| PresentationLine {
                heading: step_line(&p.heading),
                status: step_line(&p.status),
                body: step_body(&p.body),
                job: p.job.map(|j| JobLine {
                    id: step_line(&j.id),
                    kind: step_line(&j.kind),
                    ..j
                }),
            }),
            media,
            reference: b.reference().to_owned(),
            waiting,
            file,
            // Its state is words to show (a member's `why`, an answer); its ref and questions are
            // what an answer names, kept as written.
            request: request.map(|q| RequestLine {
                state: q.state.as_deref().map(step_line),
                ..q
            }),
        });
    }
    out
}

/// A line's Details as the terminal prints them under it: each labelled part, indented. Empty when
/// the line is all there is.
#[must_use]
pub fn details_text(line: &Line) -> String {
    let mut s = String::new();
    for (label, body) in &line.details {
        s.push_str(&format!("    {label}:\n"));
        for l in body.lines() {
            s.push_str("      ");
            s.push_str(l);
            s.push('\n');
        }
    }
    if let Some(body) = line
        .presentation
        .as_ref()
        .map(|p| p.body.as_str())
        .filter(|s| !s.is_empty())
    {
        s.push_str("    content:\n");
        for l in body.lines() {
            s.push_str("      ");
            s.push_str(l);
            s.push('\n');
        }
    }
    s
}

/// `lines` as the terminal prints them; with `details`, each entry's full input and output
/// indented under its line.
///
/// `answer_with` is the command that drives this Session (`vox room session ROOM SESSION`): each
/// request still waiting for an answer is followed by the command that gives it, with its ref.
#[must_use]
pub fn render(lines: &[Line], details: bool, answer_with: &str) -> String {
    let mut s = String::new();
    for l in lines {
        s.push_str(&l.text);
        s.push('\n');
        // **A request waiting for an answer names how to give it** (DR-1.4, DR-1.5): the ref
        // `--approve`, `--reject` and `--answer` take, whole, so a person can copy it. The ref and
        // a question's text are the Session's own: every word is `shell::arg`'s, which writes one
        // holding a character a terminal acts on or a reader cannot see as `printf` octal escapes,
        // so no byte of it is shell syntax, the line holds none of them, and pasted, the command
        // answers that very request. What no paste carries: a ref ending in a newline
        // (`shell::arg` refuses it), and a question whose text starts or ends with white space
        // (`--answer` trims its key) or holds `=` (`--answer` splits its pair at the first one).
        // Such a request is answered where nothing is pasted.
        let pairs = l.request.as_ref().map_or(Some(Vec::new()), |q| {
            q.questions
                .iter()
                .map(|(text, _)| {
                    let pair = format!("{text}=ANSWER");
                    (text.trim() == text && !text.contains('='))
                        .then(|| vox_text::shell::arg(&pair).map(std::borrow::Cow::into_owned))
                        .flatten()
                })
                .collect::<Option<Vec<_>>>()
        });
        let occurrence = l
            .request
            .as_ref()
            .map(|q| q.occurrence.as_str())
            .unwrap_or_default();
        let pasted = vox_text::shell::arg(&l.reference)
            .zip(vox_text::shell::arg(occurrence))
            .zip(pairs);
        match (l.waiting, l.reference.as_str(), pasted) {
            (_, "", _) | (None, _, _) => {}
            (Some(_), _, None) => s.push_str(
                "    waiting: answer it in the Vox app or TUI, or at the session's terminal: a \
                 pasted command cannot carry its ref or a question's text whole\n",
            ),
            (Some(Waiting::Approval), _, Some(((r, occurrence), _))) => s.push_str(&format!(
                "    waiting: {answer_with} --approve {r} {occurrence}, or {answer_with} --reject {r} {occurrence}\n"
            )),
            // A question, too, is answered by a command a person can paste (ADR-029 DR-1.5):
            // the ref whole, then one `QUESTION=ANSWER` pair per question, its text filled in and
            // the answer left to type. The earlier sentence named the flag and no command, and
            // a person reading the Session in a terminal had nothing to copy.
            (Some(Waiting::Question), _, Some(((r, occurrence), pairs))) => {
                let pairs = if pairs.is_empty() {
                    "QUESTION=ANSWER".to_owned()
                } else {
                    pairs.join(" ")
                };
                s.push_str(&format!(
                    "    waiting: {answer_with} --answer {r} {occurrence} {pairs}\n"
                ));
            }
        }
        if details {
            s.push_str(&details_text(l));
        }
    }
    s
}

/// The entries of the Session `id` of `node` among a room's Session entries, in the order they were
/// written: the session node's own, and the drive entries that name the session; each author's
/// send time, and within one moment the session node's own numbering (a split entry's parts share
/// a millisecond).
#[must_use]
pub fn of_session(rows: Vec<SessionRow>, id: &str, node: &Digest32) -> Vec<SessionRow> {
    let field = |r: &SessionRow, k: &str| {
        serde_json::from_str::<Value>(&r.body)
            .ok()
            .and_then(|v| v.get(k).cloned())
    };
    let mut mine: Vec<SessionRow> = rows
        .into_iter()
        .filter(|r| {
            r.session_id == id
                && (r.author == *node
                    || field(r, "kind").as_ref().and_then(Value::as_str) == Some("drive"))
        })
        .collect();
    mine.sort_by_key(|r| {
        (
            r.created_millis,
            field(r, "seq")
                .as_ref()
                .and_then(Value::as_u64)
                .unwrap_or(0),
            r.entry_hash,
        )
    });
    mine
}

/// One Session as this node reads it: which it is, where it stands, and its lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Read {
    /// The harness's session id.
    pub id: String,
    /// The session's node.
    pub node: Digest32,
    /// Its label (ADR-029 SE-3).
    pub label: String,
    /// "open", "ended", or "opening not received yet".
    pub state: &'static str,
    /// Its lines, oldest first; none when this node may not see inside it.
    pub lines: Vec<Line>,
    /// When this node may not see inside it: whose trust it lacks, as a sentence (SC-3).
    pub hidden: Option<String>,
}

/// What a Session's state reads when its opening, a room message, has not reached this node,
/// though entries it can open have (the two travel apart, SC-2).
pub const OPENING_NOT_RECEIVED: &str = "opening not received yet";

/// The Session `typed` names in a room (ADR-029 SC-1, SE-5), read from the room's Sessions and the
/// Session entries this node holds; only `node`'s when it is given. An ended Session stays
/// readable. A Session whose opening has not arrived is read from its entries alone, named by its
/// node and whole id, or 8 characters of it or more, never guessed.
///
/// `label_of` labels a Session as the reader does; `names` names nodes as the reader does.
///
/// # Errors
/// The refusal [`crate::node::sessions::resolve`] gives, when no one Session answers.
pub fn read(
    sessions: &[Session],
    rows: Vec<SessionRow>,
    typed: &str,
    node: Option<&Digest32>,
    label_of: &dyn Fn(&Session) -> String,
    names: &dyn Names,
) -> Result<Read, String> {
    let kind = |r: &SessionRow| {
        serde_json::from_str::<Value>(&r.body)
            .ok()
            .and_then(|v| v.get("kind").and_then(Value::as_str).map(str::to_owned))
            .unwrap_or_default()
    };
    let candidates: Vec<Session> = sessions
        .iter()
        .filter(|s| node.is_none_or(|n| s.node == *n))
        .cloned()
        .collect();
    let (id, node, label, state, can_drive) =
        match crate::node::sessions::resolve(&candidates, typed, true, |s| label_of(s)) {
            Ok(row) => (
                row.id.clone(),
                row.node,
                label_of(row),
                if row.open { "open" } else { "ended" },
                row.can_drive,
            ),
            Err(refused) => {
                let typed = typed.trim();
                let mut found: Vec<(&str, Digest32)> = rows
                    .iter()
                    .filter(|r| kind(r) != "drive")
                    .filter(|r| node.is_none_or(|n| r.author == *n))
                    .filter(|r| {
                        r.session_id == typed
                            || (typed.chars().count() >= 8 && r.session_id.starts_with(typed))
                    })
                    .map(|r| (r.session_id.as_str(), r.author))
                    .collect();
                if found.iter().any(|(id, _)| *id == typed) {
                    found.retain(|(id, _)| *id == typed);
                }
                found.sort_unstable();
                found.dedup();
                let [(id, node)] = found.as_slice() else {
                    return Err(refused);
                };
                let label = vox_agentcomms::envelope::session_label(&names.alias(node), None, id);
                ((*id).to_owned(), *node, label, OPENING_NOT_RECEIVED, true)
            }
        };
    let mine = of_session(rows, &id, &node);
    // A member without drive holds the entries but cannot open them (SC-2, SC-3): it is told whose
    // trust it lacks, never shown an empty Session.
    if !can_drive && mine.iter().all(|r| r.author != node) {
        return Ok(Read {
            hidden: Some(format!(
                "Only members {} trusts with drive see inside this Session.",
                names.alias(&node)
            )),
            id,
            node,
            label,
            state,
            lines: Vec::new(),
        });
    }
    let lines = lines(&mine, &label, names);
    Ok(Read {
        id,
        node,
        label,
        state,
        lines,
        hidden: None,
    })
}

/// How many of a Session's requests are open and may be answered from Vox: what waits on a member
/// with drive (ADR-029 CL-2).
#[must_use]
pub fn pending(read: &Read) -> u32 {
    let open = read
        .lines
        .iter()
        .filter(|l| l.request.as_ref().is_some_and(|r| r.state.is_none()))
        .count();
    u32::try_from(open).unwrap_or(u32::MAX)
}
