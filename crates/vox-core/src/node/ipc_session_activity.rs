//! Bounded validation before a logical Session reply is emitted. Raw pages keep the
//! original records accessible; this never rewrites or discards a saved part. A split entry
//! missing parts is not refused: the reader shows it marked incomplete (`activity::join`).

use super::{ROW_OVERHEAD, SESSION_READ_BYTES, SESSION_READ_LIMIT, SESSION_READ_ROWS};
use crate::node::drive::SessionRow;

const INVALID: &str = "this Session activity has invalid multipart records; use vox room session ROOM SESSION --raw, then --before ENTRY for older raw pages";

pub(super) struct Preflight {
    logical: bool,
    rows: usize,
    bytes: usize,
}

impl Preflight {
    pub(super) fn new(logical: bool) -> Self {
        Self {
            logical,
            rows: 0,
            bytes: 128,
        }
    }

    pub(super) fn push(&mut self, row: &SessionRow) -> Result<(), &'static str> {
        self.rows = self.rows.checked_add(1).ok_or(SESSION_READ_LIMIT)?;
        self.bytes = self
            .bytes
            .checked_add(row.body.len())
            .and_then(|n| n.checked_add(row.session_id.len()))
            .and_then(|n| n.checked_add(ROW_OVERHEAD))
            .ok_or(SESSION_READ_LIMIT)?;
        if self.rows > SESSION_READ_ROWS || self.bytes > SESSION_READ_BYTES {
            return Err(SESSION_READ_LIMIT);
        }
        if !self.logical {
            return Ok(());
        }
        let body: serde_json::Value = serde_json::from_str(&row.body).map_err(|_| INVALID)?;
        let object = body.as_object().ok_or(INVALID)?;
        // The sealed index uses an explicit ref before falling back to id/of; the renderer
        // uses id/of for drive pairing. Refuse contradictory aliases before emitting any
        // logical rows, rather than letting an unrelated result add a standalone line.
        let canonical = match object.get("kind").and_then(serde_json::Value::as_str) {
            Some("drive") => Some("id"),
            Some("drive-result") => Some("of"),
            _ => None,
        };
        if let (Some(canonical), Some(reference)) = (
            canonical,
            object.get("ref").and_then(serde_json::Value::as_str),
        ) {
            if reference
                != object
                    .get(canonical)
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
            {
                return Err("this Session activity has conflicting drive references; use vox room session ROOM SESSION --raw, then --before ENTRY for older raw pages");
            }
        }
        let Some(part) = object.get("part") else {
            return Ok(());
        };
        let part = part.as_array().filter(|p| p.len() == 2).ok_or(INVALID)?;
        let number = part[0].as_u64().ok_or(INVALID)?;
        let total = part[1].as_u64().ok_or(INVALID)?;
        if number == 0
            || total == 0
            || number > total
            || total > crate::node::session_ingress::MAX_BATCH_ITEMS as u64
        {
            return Err(INVALID);
        }
        let kind = object
            .get("kind")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        if !object
            .get(vox_agentcomms::activity::big_field(kind))
            .is_some_and(serde_json::Value::is_string)
        {
            // join appends only to a string field in the first part. Accepting another
            // shape here would silently discard later bytes while presenting a whole row.
            return Err(INVALID);
        }
        Ok(())
    }

    pub(super) fn finish(self) -> usize {
        self.rows
    }
}
