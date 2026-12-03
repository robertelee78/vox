//! Retention: how long a room's message bodies are kept (ADR-023 decision 2, PRD-001 R6–R10).
//!
//! Two policies meet here, and **the shorter wins**:
//!
//! - **The room's**, which is the ADR-007 policy-update `ttl` — `0` is forever, anything else is
//!   "disappearing after that many seconds" — set by whoever holds the `policy` capability;
//! - **the node's**, local configuration in the node's config directory ([`RetentionConfig`]),
//!   per room or as a default. A node may keep *less* than its room, never more.
//!
//! Pruning drops a content entry's payload body and its plaintext cache row and keeps the signed
//! skeleton, so the feed's hash chain, sync and fork detection keep working (ADR-008/ADR-010). It
//! is **not** a security property: a modified node can keep everything.
//!
//! An entry's age runs from the author's claimed time, **clamped to no later than when this node
//! first saw it**, so a back-dated message can expire early but a future-dated one cannot outlive
//! the policy. An entry this node cannot read has no claimed time it can see, and ages from when it
//! was first seen.

use std::path::Path;

use crate::cbor::{Decoder, Encoder};
use crate::error::{Error, Result};
use crate::hash::Digest32;

/// One hour, one week and one month, in seconds — the durations the product offers by name.
pub const HOUR: u64 = 3_600;
/// One week in seconds.
pub const WEEK: u64 = 7 * 24 * HOUR;
/// One month (thirty days) in seconds.
pub const MONTH: u64 = 30 * 24 * HOUR;

/// Parse a retention as a person types it: `forever` (`0`), `1h`, `1w`, `1m` (a month), or a
/// number of seconds. `None` for anything else, so a typo is refused rather than guessed at.
///
/// `1m` is a **month**, as PRD-001 R7 names the choices (1 hour, 1 week, 1 month); a minute is
/// written as `60`.
#[must_use]
pub fn parse_duration(text: &str) -> Option<u64> {
    let t = text.trim();
    match t {
        "forever" | "never" | "0" => return Some(0),
        _ => {}
    }
    let (digits, unit) = match t.char_indices().find(|(_, c)| !c.is_ascii_digit()) {
        Some((i, _)) => t.split_at(i),
        None => (t, ""),
    };
    let n: u64 = digits.parse().ok()?;
    let scale = match unit {
        "" | "s" => 1,
        "h" => HOUR,
        "d" => 24 * HOUR,
        "w" => WEEK,
        "m" => MONTH,
        _ => return None,
    };
    n.checked_mul(scale)
}

/// A retention as a person reads it: a whole count of the largest unit that divides it evenly,
/// `2 weeks` for `2w` (it said `1209600 seconds`: only one of each unit had a name).
#[must_use]
pub fn describe(secs: u64) -> String {
    if secs == 0 {
        return "forever".into();
    }
    let units = [
        (MONTH, "month"),
        (WEEK, "week"),
        (24 * HOUR, "day"),
        (HOUR, "hour"),
        (60, "minute"),
        (1, "second"),
    ];
    let (size, name) = units
        .into_iter()
        .find(|(size, _)| secs.is_multiple_of(*size))
        .unwrap_or((1, "second"));
    let n = secs / size;
    format!("{n} {name}{}", if n == 1 { "" } else { "s" })
}

/// The shorter of two retentions, where `0` means forever and so never wins.
#[must_use]
pub fn shortest(a: u64, b: u64) -> u64 {
    match (a, b) {
        (0, x) | (x, 0) => x,
        (x, y) => x.min(y),
    }
}

/// The node's own retention (ADR-023 decision 2): the `retention` file in the node's config
/// directory. One setting per line, `#` starts a comment:
///
/// ```text
/// default 1w
/// 4yxukqst 60        # a room, by the prefix of its id as `vox` prints it
/// ```
///
/// A missing file is "no node policy" — the room's governs alone.
///
/// **A node may keep less than its room, never more** (V030-32): a value above the room's is
/// ignored (the shorter wins) and the node says so once. A member writes a room's line with
/// `vox room retention <room> <duration>` ([`RetentionConfig::write_room`]), which refuses a value
/// above the room's.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RetentionConfig {
    /// For every room without a line of its own.
    pub default: u64,
    /// `(room id prefix, retention)`, in file order.
    pub rooms: Vec<(String, u64)>,
}

impl RetentionConfig {
    /// Read the file at `path`. A missing file is the empty policy; a line that does not parse
    /// is an error naming it, because silently keeping *more* than the operator asked for is the
    /// one failure this file must not have.
    pub fn load(path: &Path) -> crate::error::Result<Self> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(_) => return Err(crate::error::Error::Profile("retention file unreadable")),
        };
        Self::parse(&text)
    }

    /// Parse the file's text (see [`RetentionConfig`]).
    pub fn parse(text: &str) -> crate::error::Result<Self> {
        let mut out = Self::default();
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let mut words = line.split_whitespace();
            let (Some(key), Some(value), None) = (words.next(), words.next(), words.next()) else {
                return Err(crate::error::Error::Profile(
                    "retention file: each line is `<default|room> <duration>`",
                ));
            };
            let secs = parse_duration(value).ok_or(crate::error::Error::Profile(
                "retention file: a duration is forever, 1h, 1w, 1m or seconds",
            ))?;
            if key == "default" {
                out.default = secs;
            } else {
                out.rooms.push((key.to_ascii_lowercase(), secs));
            }
        }
        Ok(out)
    }

    /// Set this node's own retention for `channel_id` in the file at `path` (V030-32): a member's
    /// `vox room retention` below the room's value lands here as `Some(secs)`, and one equal to the
    /// room's as `None`, which clears the line so the node follows the room again. Every room line
    /// whose prefix matches the room is removed, and `Some` adds one naming the room's whole id;
    /// every other line, and every comment, is kept as it was. Written to a temporary file and
    /// renamed, so a reader never sees half a file.
    ///
    /// # Errors
    /// The file cannot be read (other than missing) or written.
    pub fn write_room(
        path: &Path,
        channel_id: &Digest32,
        secs: Option<u64>,
    ) -> crate::error::Result<()> {
        let id = crate::node::link::b32_encode(channel_id);
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(_) => return Err(crate::error::Error::Profile("retention file unreadable")),
        };
        let mut out = String::new();
        for line in text.lines() {
            let key = line
                .split('#')
                .next()
                .unwrap_or("")
                .split_whitespace()
                .next();
            let this_room = key
                .is_some_and(|k| k != "default" && id.starts_with(k.to_ascii_lowercase().as_str()));
            if !this_room {
                out.push_str(line);
                out.push('\n');
            }
        }
        if let Some(secs) = secs {
            let value = if secs == 0 {
                "forever".to_owned()
            } else {
                secs.to_string()
            };
            out.push_str(&format!("{id} {value}\n"));
        }
        let tmp = path.with_extension("tmp");
        let written = (|| {
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir)?;
            }
            std::fs::write(&tmp, out.as_bytes())?;
            std::fs::rename(&tmp, path)
        })();
        written.map_err(|_| crate::error::Error::Profile("retention file unwritable"))
    }

    /// This node's retention for `channel_id`: the first room line whose prefix matches its id as
    /// `vox` prints it, else the default. `0` is "no node limit".
    #[must_use]
    pub fn for_room(&self, channel_id: &Digest32) -> u64 {
        let id = crate::node::link::b32_encode(channel_id);
        self.rooms
            .iter()
            .find(|(prefix, _)| id.starts_with(prefix.as_str()))
            .map_or(self.default, |(_, secs)| *secs)
    }
}

/// Where one retained body lives and how old it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Tracked {
    /// The entry's `LogDb` segment id.
    pub log_id: u64,
    /// When this node first saw it, milliseconds since the Unix epoch.
    pub first_seen_ms: u64,
    /// Monotonic local first-receipt sequence; zero is a fact predating sequencing.
    pub arrival: u64,
    /// The author's claimed time in milliseconds, once this node has read it.
    pub claimed_ms: Option<u64>,
    /// Its plaintext cache row, once rendered.
    pub cache_id: Option<u64>,
    /// Encrypted Session activity, including a body this node cannot decrypt.
    pub steps: bool,
    /// The message came back after a removal took it away (ADR-053 MP-11) and arrived again: its
    /// plaintext row has a newer arrival than the one a reader of it was given before. A
    /// continuation that names it by hash is refused, since its place in arrival moved.
    pub returned: bool,
}

impl Tracked {
    /// The instant its age runs from, milliseconds: the claim, clamped to no later than first
    /// sight.
    pub fn base(&self) -> u64 {
        self.claimed_ms
            .map_or(self.first_seen_ms, |c| c.min(self.first_seen_ms))
    }
}

/// One retention rectangle: ages through `floor`, first receipts through `seen_by`.
/// Legacy rectangles use wall first-sight milliseconds; new rectangles use arrival sequences.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Pair {
    pub floor: u64,
    pub seen_by: u64,
}

/// The legacy descriptor's format bound, not a limit on new lengthenings.
pub(crate) const FENCE_PAIRS: usize = 8;

/// Reads an exact sequence frontier from the caller's pinned storage generation.
pub(crate) trait FenceRead {
    fn fence_floor(&self, root: u64, arrival: u64) -> Result<Option<u64>>;
}

/// A committed exact frontier and, during a lengthening, its one uncommitted rectangle.
/// Old wall-time rectangles apply only to legacy sequence-zero facts, never new receipts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Fence {
    pairs: [Pair; FENCE_PAIRS],
    len: u8,
    root: u64,
    indexed_reach: u64,
    pending: Option<Pair>,
}

impl Fence {
    fn pairs(&self) -> &[Pair] {
        &self.pairs[..usize::from(self.len)]
    }
    /// Decode only the old conservative wall-time representation.
    pub fn from_pairs(pairs: &[Pair]) -> Option<Self> {
        if pairs.len() > FENCE_PAIRS
            || pairs.iter().any(|pair| pair.floor == 0)
            || !pairs
                .windows(2)
                .all(|w| w[0].seen_by < w[1].seen_by && w[0].floor > w[1].floor)
        {
            return None;
        }
        let mut fence = Self::default();
        fence.pairs[..pairs.len()].copy_from_slice(pairs);
        fence.len = pairs.len() as u8;
        Some(fence)
    }
    /// A bounded, versioned committed descriptor. Pending writes cannot escape into saved state.
    pub fn write(&self, e: &mut Encoder) -> Result<()> {
        if self.pending.is_some() {
            return Err(Error::MalformedAtRest("uncommitted retention frontier"));
        }
        e.array(4)
            .uint(1)
            .uint(self.root)
            .uint(self.indexed_reach)
            .array(usize::from(self.len));
        for pair in self.pairs() {
            e.array(2).uint(pair.floor).uint(pair.seen_by);
        }
        Ok(())
    }
    pub fn read(d: &mut Decoder<'_>) -> Result<Self> {
        if d.array()? != 4 || d.uint()? != 1 {
            return Err(Error::MalformedAtRest("retention frontier format"));
        }
        let root = d.uint()?;
        let indexed_reach = d.uint()?;
        if root == 0 && indexed_reach != 0 {
            return Err(Error::MalformedAtRest("retention frontier root"));
        }
        let len = d.array()?;
        if len > FENCE_PAIRS {
            return Err(Error::MalformedAtRest("retention legacy fence bound"));
        }
        let mut pairs = [Pair::default(); FENCE_PAIRS];
        for pair in &mut pairs[..len] {
            if d.array()? != 2 {
                return Err(Error::MalformedAtRest("retention legacy pair arity"));
            }
            *pair = Pair {
                floor: d.uint()?,
                seen_by: d.uint()?,
            };
        }
        let mut fence = Self::from_pairs(&pairs[..len])
            .ok_or(Error::MalformedAtRest("retention legacy fence"))?;
        fence.root = root;
        fence.indexed_reach = indexed_reach;
        Ok(fence)
    }
    pub fn covers(
        &self,
        base: u64,
        first_seen_ms: u64,
        arrival: u64,
        read: &impl FenceRead,
    ) -> Result<bool> {
        Ok(self.covering(base, first_seen_ms, arrival, read)?.is_some())
    }
    /// The greatest covered floor, taking the exact union of old and new semantics.
    pub fn covering(
        &self,
        base: u64,
        first_seen_ms: u64,
        arrival: u64,
        read: &impl FenceRead,
    ) -> Result<Option<u64>> {
        let ignore_seen = edge_mutant(EdgeMutant::Seen);
        let legacy = self
            .pairs()
            .iter()
            .filter(|pair| ignore_seen || (arrival == 0 && first_seen_ms <= pair.seen_by))
            .map(|pair| pair.floor)
            .max();
        let pending = self
            .pending
            .filter(|pair| arrival <= pair.seen_by || ignore_seen)
            .map(|pair| pair.floor);
        let indexed = if self.root == 0 {
            None
        } else {
            read.fence_floor(self.root, if ignore_seen { 0 } else { arrival })?
        };
        Ok(legacy
            .max(pending)
            .max(indexed)
            .filter(|floor| base <= *floor))
    }
    pub fn reach(&self) -> Option<u64> {
        self.pairs()
            .iter()
            .map(|pair| pair.floor)
            .max()
            .max((self.root != 0).then_some(self.indexed_reach))
            .max(self.pending.map(|pair| pair.floor))
    }
    pub(crate) fn root(&self) -> u64 {
        self.root
    }
    pub(crate) fn pending(&self) -> Option<Pair> {
        self.pending
    }
    pub(crate) fn committed(mut self, root: u64) -> Self {
        let pending = self
            .pending
            .take()
            .expect("persisting a pending retention fence");
        self.indexed_reach = if self.root == 0 {
            pending.floor
        } else {
            self.indexed_reach.max(pending.floor)
        };
        self.root = root;
        self
    }
}

/// Add the shorter lifetime's exact arrival-bounded rectangle. The previous descriptor must
/// be committed before another lengthening; storage persists this pending interval atomically
/// with the projection state.
pub(crate) fn lengthened(
    fence: [Fence; 2],
    projected: Option<[u64; 3]>,
    current: [u64; 2],
    until_ms: u64,
    seen_by_sequence: u64,
) -> [Fence; 2] {
    let Some(old) = projected else {
        return fence;
    };
    let mut fence = fence;
    for ((fence, was), now) in fence.iter_mut().zip(old).zip(current) {
        if longer(was, now) {
            assert!(
                fence.pending.is_none(),
                "lengthening an uncommitted retention fence"
            );
            let floor = until_ms.saturating_sub(was.saturating_mul(1_000));
            fence.pending = Some(Pair {
                floor: if edge_mutant(EdgeMutant::Merged) {
                    fence.reach().map_or(floor, |reach| reach.max(floor))
                } else {
                    floor
                },
                seen_by: seen_by_sequence,
            });
        }
    }
    fence
}

/// Whether the lifetime `now` keeps longer than `was` (`0` is forever).
pub(crate) fn longer(was: u64, now: u64) -> bool {
    was != 0 && (now == 0 || now > was)
}

/// The lifetimes in force and what lengthenings keep expired, `[messages, Session steps]`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Expiry {
    pub ttl: [u64; 2],
    pub fence: [Fence; 2],
    /// Committed policy/fence revision captured with these lifetimes.
    pub generation: u64,
}

impl Expiry {
    /// Whether a row of `kind` (0 messages and Session records, 1 Session steps) is expired.
    pub fn expired(
        &self,
        kind: usize,
        base: u64,
        first_seen_ms: u64,
        arrival: u64,
        now: u64,
        read: &impl FenceRead,
    ) -> Result<bool> {
        let ttl = self.ttl[kind];
        if ttl != 0 && base <= now.saturating_sub(ttl.saturating_mul(1_000)) {
            return Ok(true);
        }
        if edge_mutant(EdgeMutant::PrivateUnfenced) {
            return Ok(false);
        }
        self.fence[kind].covers(base, first_seen_ms, arrival, read)
    }
}

/// `test-knobs` mutants of the retention fence, one per edge it closes, chosen by
/// `VOX_TEST_RETENTION_EDGE_MUTANT`. Never selectable in a build without the feature.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum EdgeMutant {
    /// A longer lifetime applies to reads and cleanup before its switch saves and publishes it,
    /// with only the saved fences.
    Read,
    /// The fence covers late arrivals too: first sight is ignored.
    Seen,
    /// A node that stopped under the shorter lifetime fences from its restart, not its stop.
    Stopped,
    /// Private Session expiry ignores the fences.
    PrivateUnfenced,
    /// Every lengthening folds into one pair per kind (the largest floor and `seen_by`).
    Merged,
}

pub(crate) fn edge_mutant(which: EdgeMutant) -> bool {
    #[cfg(feature = "test-knobs")]
    {
        let name = match which {
            EdgeMutant::Read => "read",
            EdgeMutant::Seen => "seen",
            EdgeMutant::Stopped => "stopped",
            EdgeMutant::PrivateUnfenced => "private",
            EdgeMutant::Merged => "merged",
        };
        if std::env::var("VOX_TEST_RETENTION_EDGE_MUTANT").is_ok_and(|v| v == name) {
            static SAID: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
            if !SAID.swap(true, std::sync::atomic::Ordering::Relaxed) {
                eprintln!("test-knobs: retention edge mutant engaged: {name}");
            }
            return true;
        }
    }
    #[cfg(not(feature = "test-knobs"))]
    let _ = which;
    false
}
