//! The agent-comms message envelope (ADR-020 §4).

use serde::{Deserialize, Serialize};

/// The public participant namespace is independent of every private Session identifier.
#[must_use]
pub fn is_public_participant(handle: &str) -> bool {
    handle.len() == 55
        && handle.starts_with("ph-")
        && handle.as_bytes()[3..]
            .iter()
            .all(|c| c.is_ascii_lowercase() || (b'2'..=b'7').contains(c))
}

/// Envelope version this build writes.
pub const VERSION: u64 = 1;

/// Reserved: a public participant explicitly announcing its protocol and platform.
pub const HELLO: &str = "hello";
/// Reserved: an explicit public participant departure, unrelated to private Session end.
pub const BYE: &str = "bye";
/// Reserved: plain text from a human. Text with no envelope at all **is** a `say`.
pub const SAY: &str = "say";
/// Reserved: `vox room ping` asking for public participation and protocol. Answered by
/// that node's daemon, never by a model: no drain shows it and it wakes nobody.
pub const PING: &str = "ping";
/// Reserved: a daemon's public answer to a [`PING`]. Like the ping, never shown to
/// a model and never a wake.
pub const PONG: &str = "pong";

/// Reserved: a node saying one of its harness sessions works in this room (ADR-029 SE-1): the
/// Session's opening. `from` is the harness's own session id; `data.session.harness` names the
/// harness.
pub const SESSION: &str = "session";
/// Reserved: a node saying that session really ended (ADR-029 SE-4); `data.reason` is the
/// harness's own reason.
pub const SESSION_END: &str = "session-end";

/// Whether `kind` is plumbing between nodes ([`PING`], [`PONG`], a Session's opening or end), never
/// meant for a model and never shown in a room's conversation.
#[must_use]
pub fn is_plumbing(kind: &str) -> bool {
    kind == PING || kind == PONG || kind == SESSION || kind == SESSION_END
}

/// How a Session is labelled (ADR-029 SE-3), in the TUI, the app and `vox` alike (CL-1): the
/// viewer's alias for its node, its name when it has one, and the first 8 characters of its id,
/// `codex@device-2 · gso-cap · 3f0c25bf`.
///
/// The name and the id are the Session's node's own text, carried unvalidated, so both are
/// [`session_shown`]: a name holding a newline, an escape sequence or a bidi override is
/// labelled on one line with each such character as `⟨U+XXXX⟩`, never as itself.
#[must_use]
pub fn session_label(node_alias: &str, name: Option<&str>, id: &str) -> String {
    let short = session_shown(&id.chars().take(8).collect::<String>());
    match name.map(str::trim).filter(|n| !n.is_empty()) {
        Some(name) => format!("{node_alias} \u{b7} {} \u{b7} {short}", session_shown(name)),
        None => format!("{node_alias} \u{b7} {short}"),
    }
}

/// Text a Session's node chose (its name, its id) as a reader is shown it: whole, on one line,
/// every character that could break or reorder the line or that a reader cannot see as
/// `⟨U+XXXX⟩` ([`reveal_keeping`], the rule a message's text is shown by, #331).
#[must_use]
pub fn session_shown(text: &str) -> String {
    reveal_keeping(text, |_| false)
}

/// What a Session's opening or end says as a line of the room (ADR-029, CL-1), in the TUI, the app
/// and `vox room read` alike (#406): the session by its name, else its short id, then "opened" or
/// "ended": `gso-cap · 3f0c25bf opened`. None for any other message.
#[must_use]
pub fn session_line(envelope: &Envelope) -> Option<String> {
    if envelope.kind != SESSION && envelope.kind != SESSION_END {
        return None;
    }
    let short: String = envelope.from.chars().take(8).collect();
    let who = envelope
        .at
        .session_name
        .as_deref()
        .map_or(short.clone(), |n| format!("{n} \u{b7} {short}"));
    Some(if envelope.kind == SESSION {
        format!("{who} opened")
    } else {
        format!("{who} ended")
    })
}

/// What a message of `kind` with no text says, in every reader alike (#406):
/// `(status message, no text)`.
#[must_use]
pub fn no_text(kind: &str) -> String {
    format!("({kind} message, no text)")
}

/// A `to` entry split into the node it names and, for one addressed to a single session of that
/// node, the session (ADR-029 TA-1): `<whole fingerprint>/<session id>`.
#[must_use]
pub fn addressee(entry: &str) -> (&str, Option<&str>) {
    match entry.split_once('/') {
        Some((node, session)) => (node, Some(session)),
        None => (entry, None),
    }
}

/// Default hop budget, decremented on every relay and dropped at zero.
///
/// 8, following ruflo's ADR-097, whose own note is the argument: the default
/// "alone closes the recursion-loop class", legitimate chains are typically ≤ 3,
/// and a hard cap is the only loop guard that provably terminates. A flag saying
/// "do not auto-reply" is not enough on its own — Matrix has `m.notice` and
/// agents looped there anyway.
pub const DEFAULT_HOPS: u32 = 8;

/// Longest petname accepted in [`Envelope::to`], matching the keyring's bound.
pub const MAX_NAME: usize = 64;

/// A complete displayed Session name may fill a room text entry (64 KiB). It is not a
/// petname or Session id: imposing `MAX_NAME` would discard legitimate long harness names.
pub const MAX_SESSION_NAME: usize = 64 * 1024;

/// Longest resource name a claim may carry: a work reference's scheme, `:` and
/// [`MAX_WORK_ID`], with room to spare.
pub const MAX_RESOURCE: usize = 160;

/// How many bytes of an author-chosen name [`shown`] prints.
pub const SHOWN_NAME: usize = 64;

/// Whether `c` may not appear in a name printed for somebody reading (V210-123): the rule lives in
/// `vox-text`, which the core shares for what peers say (V210-154).
pub use vox_text::{
    breaks_lines, cut_revealed, escape, hides, reveal, reveal_keeping, ESCAPE_CLOSE, ESCAPE_OPEN,
};

/// One character of each kind [`breaks_lines`] refuses, for a proof to forge a name through
/// each (as `agent_hook::LINE_BREAKS` is for message rows): a sanitiser that stops refusing any
/// one of them turns that proof red.
pub const NAME_BREAKERS: &[char] = &[
    '\n', '\r', '\u{0b}', '\u{0c}', '\u{85}', '\u{1b}', '\0', '\u{2028}', '\u{2029}', '\u{202E}',
    '\u{202A}', '\u{2066}', '\u{2069}', '\u{200F}',
];

/// Whether `s` may name a session, an addressee or a resource: non-empty, at most `max`
/// bytes, and **on one line** — no control character, no line or paragraph separator
/// (V210-123).
///
/// These names are chosen by whoever posts, and they are printed into other agents'
/// contexts: in the drain's notices, `vox room board` and a claim's answer. A newline in
/// one would start a line of its own there, outside Vox's framing, where a model reads it
/// as anyone's words — the operator's included.
#[must_use]
pub fn is_valid_name(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.chars().any(breaks_lines)
}

/// An author-chosen name as it may be printed where a person or a model reads it: on one
/// line, every character that could break it shown as `⟨U+XXXX⟩`, and cut to `max` bytes
/// with `…` (V210-123). [`is_valid_name`] refuses such a name on the way in; this is the
/// second guard, for every printer, so a name that got in some other way still cannot
/// start a line.
pub use vox_text::shown;

/// The data key naming the work item a message is about (ADR-021 §2). Its **shape** is
/// checked ([`is_valid_work`]); its meaning never is — carried, compared byte for byte
/// and filtered by, never interpreted, never looked up in any tracker.
pub const WORK_KEY: &str = "work";

/// Longest id after the scheme in a work reference.
pub const MAX_WORK_ID: usize = 112;

/// Whether `s` is a work reference: `<scheme>:<id>`, the scheme matching
/// `[a-z][a-z0-9-]{0,15}` and the id `[A-Za-z0-9._~/#:-]{1,112}` (ADR-021 §3).
///
/// The id may itself contain `:`, so a tracker whose keys are colon-separated (for
/// example `OWNER/REPO:SOURCE:ITEM`) carries them unchanged; the scheme is everything
/// before the **first** colon.
#[must_use]
pub fn is_valid_work(s: &str) -> bool {
    let Some((scheme, id)) = s.split_once(':') else {
        return false;
    };
    let mut sb = scheme.bytes();
    let scheme_ok = matches!(sb.next(), Some(b'a'..=b'z'))
        && scheme.len() <= 16
        && sb.all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'));
    let id_ok = !id.is_empty()
        && id.len() <= MAX_WORK_ID
        && id.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'/' | b'#' | b':' | b'-')
        });
    scheme_ok && id_ok
}

/// The kinds of tag a message may carry (#636): what it relates to.
pub const TAG_KINDS: &[&str] = &["task", "project", "milestone"];

/// Most tags one message carries.
pub const MAX_TAGS: usize = 8;

/// Longest tag value, after its kind and `:`, in bytes.
pub const MAX_TAG: usize = 128;

/// Whether `s` is a tag (#636): `<kind>:<value>`, the kind one of [`TAG_KINDS`], the value
/// non-empty, at most [`MAX_TAG`] bytes, with nothing around it to trim, and the whole on one
/// line. `task:` takes an issue (`#636`) or a work reference (`gwa:OWNER/REPO:…`), as a sender
/// names it; nothing here looks it up.
#[must_use]
pub fn is_valid_tag(s: &str) -> bool {
    let Some((kind, value)) = s.split_once(':') else {
        return false;
    };
    TAG_KINDS.contains(&kind)
        && value.trim() == value
        && is_valid_name(value, MAX_TAG)
        && !s.chars().any(breaks_lines)
}

/// The tags a sender gives a message (#636): `task:`, `project:` and `milestone:` from what it
/// named, the task the work item when it named none, sorted and each once. A value that would
/// not make a tag ([`is_valid_tag`]) is refused, saying which.
///
/// # Errors
/// The value that is not a tag, and why, in words a person reads.
pub fn tags_of(
    task: Option<&str>,
    project: Option<&str>,
    milestone: Option<&str>,
    work: Option<&str>,
) -> Result<Vec<String>, String> {
    let mut tags = Vec::new();
    for (kind, value) in [
        ("task", task.or(work)),
        ("project", project),
        ("milestone", milestone),
    ] {
        let Some(value) = value else { continue };
        let tag = format!("{kind}:{value}");
        if !is_valid_tag(&tag) {
            return Err(format!(
                "--{kind} {} is refused: a tag's value is 1–{MAX_TAG} bytes on one line, with \
                 nothing to trim around it, because everyone who reads the message is shown it",
                shown(value, SHOWN_NAME)
            ));
        }
        tags.push(tag);
    }
    tags.sort();
    tags.dedup();
    Ok(tags)
}

/// The suggested work vocabulary, shipped as convention rather than enforced.
///
/// Shaped to map onto A2A's `TaskState` so a bridge is mechanical later. Nothing
/// in this crate requires an agent to use these — an unknown type is carried
/// unchanged — but a room whose agents agree on them gets a board view for free.
pub mod work {
    /// Offer a unit of work to someone.
    pub const ASSIGN: &str = "assign";
    /// Take it.
    pub const ACCEPT: &str = "accept";
    /// Refuse it.
    pub const DECLINE: &str = "decline";
    /// In progress.
    pub const WORKING: &str = "working";
    /// Stuck, and why. A Health observation for a tracker — never a Work phase.
    pub const BLOCKED: &str = "blocked";
    /// A progress note. Supersedes the same `(author, from, data.work)`'s previous
    /// `status` in any rendering; it changes no state (ADR-020 §9, ADR-021 §3).
    pub const STATUS: &str = "status";
    /// A candidate exists, and the sender **asserts** it meets the item's criteria.
    /// An assertion, not an acceptance verdict (ADR-021 §3).
    pub const RESULT: &str = "result";
    /// This attempt ended without success. The work item stays retryable.
    pub const FAILED: &str = "failed";
    /// A question put to someone.
    pub const ASK: &str = "ask";
    /// Its answer.
    pub const ANSWER: &str = "answer";
    /// Acknowledgement. A terminal ack MUST NOT beget another.
    pub const ACK: &str = "ack";
    /// The mandatory fallback: addressed, understood as a message, not actionable.
    pub const NOT_UNDERSTOOD: &str = "not-understood";
}

/// Where a session is working. Volatile, so it rides **every** message.
///
/// Host and harness are deliberately absent: they are proven by the signing key
/// (ADR-020 §2, identity is per `(host, harness)`), and repeating them here would
/// create a claim that can contradict a proof. What changes mid-session — and
/// what makes a planning message meaningful under a branch-per-item workflow —
/// is this.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Context {
    /// Repository root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    /// The worktree, which is not the repo when several are checked out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree: Option<String>,
    /// Current branch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// Working directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// The sending session's current name, as its harness gives it (ADR-029 MD-1): the node's
    /// claim, filled by Vox, never by the model. Absent when the harness gives none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_name: Option<String>,
}

/// One agent-comms message, carried as JSON in a log entry's text.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Envelope {
    /// Envelope version.
    pub v: u64,
    /// The sending **session**'s name. The author key is already signed by the
    /// log, so this says *which session* under that identity spoke.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub from: String,
    /// Where that session is working.
    #[serde(default, skip_serializing_if = "is_default_context")]
    pub at: Context,
    /// The nodes addressed, each by its whole fingerprint in base32. **Empty addresses the room.**
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub to: Vec<String>,
    /// The message type. `hello`, `bye` and `say` are reserved; anything else is
    /// an application's own and is carried unchanged.
    #[serde(rename = "type")]
    pub kind: String,
    /// Whether this may interrupt a recipient that is mid-task. Declared by the
    /// sender, never inferred from [`Envelope::kind`].
    #[serde(default, skip_serializing_if = "is_false")]
    pub urgent: bool,
    /// The entry hash of the message this replies to, base32.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub re: Option<String>,
    /// The entry hash of the General message that starts the thread, base32. Distinct from
    /// [`Envelope::re`]: one correlates a reply, the other names the thread.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread: Option<String>,
    /// Remaining hop budget.
    #[serde(default = "default_hops")]
    pub hops: u32,
    /// Markdown, for a human reading the room.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub body: String,
    /// Application payload, opaque here.
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub data: serde_json::Value,
    /// What the message relates to, as its sender tags it (#636, the decider 2026-10-08): its
    /// task, project and milestone ([`is_valid_tag`]), only when it relates to one. Part of the
    /// message, so sealed with it and read by exactly those who read it; a reader filters a room
    /// by them into a thread. An older reader ignores the field.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

fn valid_origin(value: &str, max: usize) -> bool {
    !value.trim().is_empty() && is_valid_name(value, max)
}

fn default_hops() -> u32 {
    DEFAULT_HOPS
}

// `serde`'s `skip_serializing_if` takes `fn(&T) -> bool`, so the reference is the
// signature serde requires, not a choice.
#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_false(b: &bool) -> bool {
    !*b
}

fn is_default_context(c: &Context) -> bool {
    *c == Context::default()
}

/// Why a message could not be read as an envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    /// Valid JSON, but not an envelope this build understands.
    NotAnEnvelope,
    /// An envelope from a newer format version.
    UnsupportedVersion(u64),
    /// A field is present but unusable (an over-long petname, an empty type).
    Malformed(&'static str),
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ParseError::NotAnEnvelope => write!(f, "not an agent-comms envelope"),
            ParseError::UnsupportedVersion(v) => write!(f, "unsupported envelope version {v}"),
            ParseError::Malformed(what) => write!(f, "malformed envelope: {what}"),
        }
    }
}

impl std::error::Error for ParseError {}

impl Envelope {
    /// A plain message of `kind` with `body`.
    #[must_use]
    pub fn new(kind: &str, body: &str) -> Self {
        Self {
            v: VERSION,
            from: String::new(),
            at: Context::default(),
            to: Vec::new(),
            kind: kind.to_owned(),
            urgent: false,
            re: None,
            thread: None,
            hops: DEFAULT_HOPS,
            body: body.to_owned(),
            data: serde_json::Value::Null,
            tags: Vec::new(),
        }
    }

    /// What a human typing into the room produces.
    #[must_use]
    pub fn say(body: &str) -> Self {
        Self::new(SAY, body)
    }

    /// Address this message to `names`.
    #[must_use]
    pub fn addressed_to(mut self, names: &[&str]) -> Self {
        self.to = names.iter().map(|n| (*n).to_owned()).collect();
        self
    }

    /// Mark it as able to interrupt.
    #[must_use]
    pub fn urgent(mut self) -> Self {
        self.urgent = true;
        self
    }

    /// Read a log entry's text as an envelope.
    ///
    /// **Text that is not JSON is a [`SAY`]**, not an error: a human types prose
    /// into the room and it is a message like any other. That is what lets the
    /// operator share a room with agents without learning a format.
    ///
    /// # Errors
    ///
    /// [`ParseError::UnsupportedVersion`] for an envelope from a newer build —
    /// refused rather than guessed at. [`ParseError::NotAnEnvelope`] for JSON that
    /// claims a `type` but cannot be read as one, and [`ParseError::Malformed`]
    /// for a field this crate polices (an empty or over-long type, an addressee
    /// name of unusable length).
    pub fn parse(text: &str) -> Result<Self, ParseError> {
        let trimmed = text.trim_start();
        if !trimmed.starts_with('{') {
            return Ok(Self::say(text));
        }
        let value: serde_json::Value =
            serde_json::from_str(trimmed).map_err(|_| ParseError::NotAnEnvelope)?;
        // A JSON object that is not an envelope is also prose as far as this room
        // is concerned — an agent may legitimately paste JSON into a `say`.
        if value.get("type").is_none() {
            return Ok(Self::say(text));
        }
        if let Some(v) = value.get("v").and_then(serde_json::Value::as_u64) {
            if v > VERSION {
                return Err(ParseError::UnsupportedVersion(v));
            }
        }
        // Presence matters: serde's defaults would otherwise erase an explicit empty/null
        // origin and let malformed session metadata acquire ordinary attention (ADR-020 RA-2).
        for (field, max) in [
            (value.get("from"), MAX_NAME),
            (
                value.get("at").and_then(|at| at.get("session_name")),
                MAX_SESSION_NAME,
            ),
            (
                value
                    .get("data")
                    .and_then(|data| data.get("session"))
                    .and_then(|session| session.get("harness")),
                MAX_NAME,
            ),
        ] {
            if field.is_some_and(|v| !v.as_str().is_some_and(|s| valid_origin(s, max))) {
                return Err(ParseError::Malformed(
                    "session origin must be a nonempty bounded string on one line",
                ));
            }
        }
        let env: Self = serde_json::from_value(value).map_err(|_| ParseError::NotAnEnvelope)?;
        env.validate()?;
        Ok(env)
    }

    /// Check the fields this crate is entitled to police.
    fn validate(&self) -> Result<(), ParseError> {
        // The type is printed into other agents' contexts too (V210-123): a name, like `from`.
        if !is_valid_name(&self.kind, MAX_NAME) {
            return Err(ParseError::Malformed(
                "the type is empty, too long, or not on one line",
            ));
        }
        if self.to.iter().any(|n| {
            let (node, session) = addressee(n);
            !is_valid_name(node, MAX_NAME) || session.is_some_and(|s| !is_valid_name(s, MAX_NAME))
        }) {
            return Err(ParseError::Malformed(
                "an addressee name is empty, too long, or not on one line",
            ));
        }
        // `from` names the posting session, and is printed into other agents' contexts
        // (V210-123). Empty is a message from no session (a person typing), not an error.
        if !self.from.is_empty() && !is_valid_name(&self.from, MAX_NAME) {
            return Err(ParseError::Malformed(
                "`from` is too long or not on one line",
            ));
        }
        if self
            .at
            .session_name
            .as_deref()
            .is_some_and(|name| !valid_origin(name, MAX_SESSION_NAME))
            || self
                .data
                .get("session")
                .and_then(|session| session.get("harness"))
                .is_some_and(|v| !v.as_str().is_some_and(|h| valid_origin(h, MAX_NAME)))
        {
            return Err(ParseError::Malformed(
                "session origin must be a nonempty bounded string on one line",
            ));
        }
        // Tags are printed and filtered by (#636): never empty, made of nothing, or off one line.
        if self.tags.len() > MAX_TAGS || !self.tags.iter().all(|t| is_valid_tag(t)) {
            return Err(ParseError::Malformed(
                "a tag is not task:, project: or milestone: and a value on one line, or there are \
                 more than eight",
            ));
        }
        Ok(())
    }

    /// The ordinary-conversation default, after successful parsing (ADR-020 RA-2).
    /// Recognized session metadata only changes delivery policy, never identity/authority.
    /// Generic tags, work, context, recipients and replies do not change this default.
    /// A parse error must stay an error; callers must not replace it with `Envelope::say`.
    #[must_use]
    pub fn is_ordinary_conversation(&self) -> bool {
        self.v <= VERSION
            && self.validate().is_ok()
            && self.from.is_empty()
            && self.at.session_name.is_none()
            && self
                .data
                .get("session")
                .and_then(|session| session.get("harness"))
                .is_none()
            && !is_plumbing(&self.kind)
            && !matches!(self.kind.as_str(), HELLO | BYE)
            && !crate::claim::is_claim_protocol(self)
    }

    /// Render for a log entry's text.
    ///
    /// A bare [`SAY`] with no addressing, no payload and no thread is written as
    /// **plain text**, so a room stays readable to a human and to `grep`. An
    /// envelope is only spent where it carries something.
    #[must_use]
    pub fn to_text(&self) -> String {
        if self.is_bare_say() {
            return self.body.clone();
        }
        serde_json::to_string(self).unwrap_or_else(|_| self.body.clone())
    }

    fn is_bare_say(&self) -> bool {
        self.kind == SAY
            && self.to.is_empty()
            && !self.urgent
            && self.re.is_none()
            && self.thread.is_none()
            && self.data.is_null()
            && self.tags.is_empty()
            && self.from.is_empty()
            && self.at == Context::default()
            && !self.body.trim_start().starts_with('{')
    }

    /// Whether this message names `me`.
    #[must_use]
    pub fn is_addressed_to(&self, me: &str) -> bool {
        self.to.iter().any(|n| n == me)
    }

    /// Whether this message is for `session` of the node `me` (ADR-029 TA-1, TA-4): it names the
    /// node, which reaches every session of it, or that one session.
    #[must_use]
    pub fn is_addressed_to_session(&self, me: &str, session: &str) -> bool {
        self.to
            .iter()
            .any(|n| n == me || addressee(n) == (me, Some(session)))
    }

    /// Whether this message is for another session of the node `me` and not for `session` (ADR-029
    /// TA-2): that session's siblings count it rather than show it.
    #[must_use]
    pub fn is_for_a_sibling_of(&self, me: &str, session: &str) -> bool {
        !self.is_addressed_to_session(me, session)
            && self
                .to
                .iter()
                .any(|n| addressee(n).0 == me && addressee(n).1.is_some())
    }

    /// Whether this message is to the room rather than to anyone in particular.
    #[must_use]
    pub fn is_broadcast(&self) -> bool {
        self.to.is_empty()
    }

    /// Whether this may interrupt `me` mid-task.
    ///
    /// Addressed **and** urgent — both, deliberately. An urgent broadcast does not
    /// interrupt anybody: if it were allowed to, one agent could stop the whole
    /// room, which is the wall-of-noise failure this design exists to avoid. A ping or a
    /// pong never interrupts, whatever it claims: they are the daemons' business (V030-16).
    #[must_use]
    pub fn may_interrupt(&self, me: &str) -> bool {
        self.urgent && !is_plumbing(&self.kind) && self.is_addressed_to(me)
    }

    /// Whether `me` may answer this without being asked (ADR-020 §9).
    ///
    /// Only when addressed. A broadcast is read, not answered — otherwise every
    /// agent answers every message and the room is unusable with more than two.
    /// `hello`, `bye`, `ping`, `pong`, `ack` and `not-understood` are never auto-answered even
    /// when addressed: a terminal acknowledgement must not beget another, which is
    /// the acknowledgement loop other systems hit.
    #[must_use]
    pub fn may_auto_reply(&self, me: &str) -> bool {
        if !self.is_addressed_to(me) {
            return false;
        }
        !matches!(
            self.kind.as_str(),
            HELLO | BYE | PING | PONG | work::ACK | work::NOT_UNDERSTOOD
        )
    }

    /// This message as relayed one hop further, or `None` once the budget is out.
    ///
    /// `None` means **drop it**, not "send it anyway": the cap is the only loop
    /// guard that provably terminates.
    #[must_use]
    pub fn relayed(&self) -> Option<Self> {
        if self.hops == 0 {
            return None;
        }
        let mut next = self.clone();
        next.hops -= 1;
        Some(next)
    }
}

/// The hop budget `envelope` really has left (ADR-020 §9), `parent` giving the text of the entry
/// a `re` names when the room holds it.
///
/// Its own `hops`, but never more than any message it replies to allows: a parent with `h` hops
/// leaves its reply `h - 1`, a grandparent `h - 2`, and so on up the `re` chain. The chain is read
/// from the log, so a sender that writes a fresh budget into a reply does not reset it; and a
/// chain longer than [`DEFAULT_HOPS`] has none left whatever its members claim. A parent the room
/// does not hold ends the walk. **The one rule** for every client that posts a reply (the CLI,
/// the TUI, the app).
#[must_use]
pub fn hops_left_by(envelope: &Envelope, mut parent: impl FnMut(&str) -> Option<String>) -> u32 {
    let mut left = envelope.hops;
    let mut re = envelope.re.clone();
    let mut depth: u32 = 0;
    while let Some(text) = re.as_deref().and_then(&mut parent) {
        depth += 1;
        if depth > DEFAULT_HOPS {
            return 0;
        }
        let Ok(p) = Envelope::parse(&text) else {
            break;
        };
        left = left.min(p.hops.saturating_sub(depth));
        re = p.re;
    }
    left
}

/// The budget a reply to entry `re` starts with: its parent's less one (see [`hops_left_by`]),
/// or the default when the room does not hold that entry.
#[must_use]
pub fn reply_hops_by(re: &str, parent: impl FnMut(&str) -> Option<String>) -> u32 {
    let mut reply = Envelope::new(SAY, "");
    reply.re = Some(re.to_owned());
    hops_left_by(&reply, parent)
}

/// The thread a reply belongs to (ADR-033 TH-1, TH-3): the parent's thread, or the parent
/// itself when it is a General message, including plain text. `None` means the parent is
/// unavailable: `parent` must supply only readable content, never an owed placeholder. A new
/// reply must not guess that an unavailable parent is a General root. An existing operation
/// keeps its recorded root when retried, even if its parent is no longer readable.
#[must_use]
pub fn reply_thread_by(re: &str, mut parent: impl FnMut(&str) -> Option<String>) -> Option<String> {
    let text = parent(re)?;
    Some(
        Envelope::parse(&text)
            .ok()
            .and_then(|p| p.thread)
            .unwrap_or_else(|| re.to_owned())
            .trim()
            .to_ascii_lowercase(),
    )
}

/// Add the General message's task/project/milestone tags to a reply (ADR-033 TH-5).
/// Tags are opaque text. Explicit tags survive; duplicates do not consume the existing limit.
///
/// # Errors
/// The combined set exceeds the envelope's existing eight-tag limit.
pub fn inherit_thread_tags(tags: &[String], starting: &str) -> Result<Vec<String>, String> {
    let inherited = Envelope::parse(starting)
        .map(|e| e.tags)
        .unwrap_or_default();
    merge_thread_tags(tags, &inherited)
}

/// Combine explicit reply tags with its recorded inherited tags.
///
/// # Errors
/// The combined set exceeds the envelope's existing eight-tag limit.
pub fn merge_thread_tags(tags: &[String], inherited: &[String]) -> Result<Vec<String>, String> {
    let mut merged = tags.to_vec();
    merged.extend_from_slice(inherited);
    merged.sort();
    merged.dedup();
    if merged.len() > MAX_TAGS {
        return Err(format!(
            "reply and starting message together carry more than {MAX_TAGS} tags"
        ));
    }
    Ok(merged)
}
