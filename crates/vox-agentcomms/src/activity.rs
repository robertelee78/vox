//! ADR-029 §2 — **a Session's activity entries**: the one format every harness's mirror writes
//! (from its hooks, its app-server or Vox's plugin) and every client reads (the CLI, the TUI, the
//! app).
//!
//! An entry is a JSON object, sealed inside its Session (ADR-029 SC-2), whose `kind` says what it
//! is: `user`, `tool`, `tool-done`, `reply`, `turn-end`, `approval`, `question`, `resolved`,
//! `drive`, `drive-result`. Every entry carries `v` ([`VERSION`]), `session` (the harness's own
//! session id), `kind`, `ts` and, from the session's node, `seq`; a tool call and its result, and a
//! request and its resolution, share `ref`. A sub-agent's entries carry `agent_id` and `agent`.
//! An unknown kind is shown, never refused.
//!
//! ## Long content (SC-1)
//!
//! An entry is at most the log's text limit once serialized. A longer one is cut, on character
//! boundaries and by its **serialized** size (JSON escaping can double a byte), into parts that
//! share `kind` and `ref` and carry `part: [i, n]`; a reader joins them ([`join`]) into one
//! Details view.

use std::collections::BTreeMap;

use serde_json::{json, Map, Value};

/// The format's version.
pub const VERSION: u64 = 1;

/// The longest one-line summary, in characters, before it is cut with "…".
pub const SUMMARY_CHARS: usize = 160;

/// Room left in each part for `"part":[i,n]` and the separators around it.
const PART_ROOM: usize = 48;

/// `text` as one line: every run of whitespace one space, at most [`SUMMARY_CHARS`] characters,
/// a cut one ending in "…".
#[must_use]
pub fn one_line(text: &str) -> String {
    let folded = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if folded.chars().count() <= SUMMARY_CHARS {
        return folded;
    }
    let mut cut: String = folded.chars().take(SUMMARY_CHARS - 1).collect();
    cut.push('…');
    cut
}

/// How many bytes `c` takes inside a JSON string, as `serde_json` writes it.
fn escaped_len(c: char) -> usize {
    match c {
        '"' | '\\' | '\n' | '\r' | '\t' | '\u{08}' | '\u{0c}' => 2,
        c if (c as u32) < 0x20 => 6,
        c => c.len_utf8(),
    }
}

/// `m` as entries of at most `max` bytes each: one when it fits, else parts that cut the string
/// field `big` and carry `part: [i, n]`.
#[must_use]
pub fn split(mut m: Map<String, Value>, big: &str, max: usize) -> Vec<String> {
    let whole = Value::Object(m.clone()).to_string();
    if whole.len() <= max {
        return vec![whole];
    }
    // A question's native resolution owns an object, not a lossy one-line copy.
    // Only its oversized multipart representation encodes that object as text;
    // join restores the original value after every signed part is present.
    if big == "answers" && m.get("kind").and_then(Value::as_str) == Some("resolved") {
        if let Some(answers) = m.get(big).filter(|value| value.is_object()) {
            let answers = answers.to_string();
            m.insert(big.into(), Value::String(answers));
        }
    }
    let Some(text) = m.get(big).and_then(Value::as_str).map(str::to_owned) else {
        // Nothing to cut: the fields other than `big` are bounded (a summary is one line), so
        // this is an entry no harness event produces. Said, not dropped.
        let mut short = m;
        short.insert(
            "summary".into(),
            json!("(this entry was too large to keep)"),
        );
        return vec![Value::Object(short).to_string()];
    };
    let mut empty = m.clone();
    empty.insert(big.into(), json!(""));
    let budget = max
        .saturating_sub(Value::Object(empty).to_string().len() + PART_ROOM)
        .max(1024);
    let mut chunks: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut used = 0;
    for c in text.chars() {
        let n = escaped_len(c);
        if used + n > budget && !cur.is_empty() {
            chunks.push(std::mem::take(&mut cur));
            used = 0;
        }
        cur.push(c);
        used += n;
    }
    chunks.push(cur);
    let n = chunks.len();
    chunks
        .into_iter()
        .enumerate()
        .map(|(i, chunk)| {
            let mut p = m.clone();
            p.insert(big.into(), json!(chunk));
            p.insert("part".into(), json!([i + 1, n]));
            Value::Object(p).to_string()
        })
        .collect()
}

/// The field a kind's [`split`] cuts.
#[must_use]
pub fn big_field(kind: &str) -> &'static str {
    match kind {
        "tool" | "approval" => "input",
        "tool-done" => "output",
        "resolved" => "answers",
        _ => "text",
    }
}

/// One entry as read back, with the author its log proves.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry<A> {
    /// The node that wrote it, proven by the log.
    pub author: A,
    /// Its fields.
    pub fields: Map<String, Value>,
}

impl<A> Entry<A> {
    /// A string field, or "".
    #[must_use]
    pub fn str(&self, k: &str) -> &str {
        self.fields
            .get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
    }

    /// Its `kind`.
    #[must_use]
    pub fn kind(&self) -> &str {
        self.str("kind")
    }

    /// Its `ref`.
    #[must_use]
    pub fn reference(&self) -> &str {
        self.str("ref")
    }

    /// Its `part: [i, n]`, when it is one part of a split entry.
    #[must_use]
    pub fn part(&self) -> Option<(u64, u64)> {
        let p = self.fields.get("part")?.as_array()?;
        Some((p.first()?.as_u64()?, p.get(1)?.as_u64()?))
    }
}

/// What a split entry missing parts says, at the end of its body and on its line.
pub const INCOMPLETE: &str = "[Incomplete activity: one or more parts are unavailable]";

fn mark_incomplete<A>(entry: &mut Entry<A>) {
    let field = big_field(entry.kind());
    if let Some(Value::String(text)) = entry.fields.get_mut(field) {
        text.push('\n');
        text.push_str(INCOMPLETE);
    }
    entry.fields.insert("incomplete".into(), json!(true));
    entry.fields.insert("complete".into(), json!(false));
    if entry.fields.contains_key("status") {
        entry.fields.insert("status".into(), json!("incomplete"));
    }
}

/// `rows` (author, body), one Session's entries in order, as entries: the parts of a split entry
/// joined by (author, kind, ref, occurrence). A body that is not a JSON object is skipped. A split
/// entry whose parts are not all there, in order, is marked incomplete (`mark_incomplete`),
/// whichever harness wrote it: never shown as if whole, starting mid-way or stopping short.
#[must_use]
pub fn join<'a, A: Ord + Clone + 'a>(
    rows: impl IntoIterator<Item = (A, &'a str)>,
) -> Vec<Entry<A>> {
    type OpenParts<A> = BTreeMap<(A, String, String, String), (usize, u64, u64)>;
    let mut out: Vec<Entry<A>> = Vec::new();
    // An occurrence keeps later observations of a reused request ref separate.
    let mut open: OpenParts<A> = BTreeMap::new();
    for (author, body) in rows {
        let Ok(Value::Object(fields)) = serde_json::from_str::<Value>(body) else {
            continue;
        };
        let mut e = Entry { author, fields };
        let Some((i, n)) = e.part() else {
            out.push(e);
            continue;
        };
        let key = (
            e.author.clone(),
            e.kind().to_owned(),
            e.reference().to_owned(),
            e.str("occurrence").to_owned(),
        );
        let field = big_field(e.kind());
        match open.get(&key).copied() {
            Some((at, next, total)) if i > 1 && (i != next || n != total) => {
                mark_incomplete(&mut out[at]);
                open.remove(&key);
                mark_incomplete(&mut e);
                out.push(e);
            }
            Some((at, _, _)) if i > 1 => {
                let more = e.str(field).to_owned();
                if let Some(Value::String(s)) = out[at].fields.get_mut(field) {
                    s.push_str(&more);
                }
                if i >= n {
                    open.remove(&key);
                } else if let Some(state) = open.get_mut(&key) {
                    state.1 = i.saturating_add(1);
                }
            }
            _ => {
                if let Some((at, _, _)) = open.remove(&key) {
                    mark_incomplete(&mut out[at]);
                }
                if i != 1 || n == 0 || i > n {
                    mark_incomplete(&mut e);
                } else if n > 1 {
                    open.insert(key, (out.len(), 2, n));
                }
                out.push(e);
            }
        }
    }
    for (_, (at, _, _)) in open {
        mark_incomplete(&mut out[at]);
    }
    for entry in &mut out {
        if entry.kind() != "resolved"
            || entry.part().is_none()
            || entry.fields.get("incomplete").and_then(Value::as_bool) == Some(true)
        {
            continue;
        }
        if let Some(Value::String(answers)) = entry.fields.get("answers") {
            match serde_json::from_str::<Value>(answers) {
                Ok(value @ Value::Object(_)) => {
                    entry.fields.insert("answers".into(), value);
                }
                _ => mark_incomplete(entry),
            }
        }
    }
    out
}
