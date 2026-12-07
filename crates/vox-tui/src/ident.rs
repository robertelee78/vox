//! How a member is named on screen.
//!
//! A member is its fingerprint, and every surface used to show a short prefix of it: 8 hex
//! characters in the TUI (32 bits), 8 base32 in the agent drain (40 bits), 12 base32 in the
//! CLI and the work board (60 bits). A prefix that short can be matched by grinding keys: 2^40
//! attempts is an afternoon, so a member could post under a name that reads as another's (#198).
//!
//! Where the keyring's petnames are at hand (the TUI holds the node's view), a trusted member is
//! shown by the name the operator gave it, and anyone else by [`AUTHOR_CHARS`] of its fingerprint,
//! marked as not in the keyring. Surfaces that speak to a node over its control socket read the
//! same names from it ([`load_names`], V210-162) and show a member by [`name_of`]: the reader's own
//! name for it, or its fingerprint at [`AUTHOR_CHARS`] when it has none.

use std::sync::OnceLock;

use vox_core::hash::Digest32;
use vox_core::node::ipc::{Frame, IpcClient};
use vox_core::node::link::b32_encode;

/// Base32 characters of a fingerprint shown wherever a member is named without a keyring name:
/// 26, i.e. 130 bits, past the reach of anyone grinding keys for a lookalike.
pub const AUTHOR_CHARS: usize = 26;

/// What marks a member that is not in this node's trust keyring, where the keyring is known.
/// Short enough that 26 characters, a space and this fit the TUI's members pane (46 columns):
/// the longer "(not in your keyring)" was cut off there, which the proof caught.
pub const NOT_IN_KEYRING: &str = "(not in keyring)";

/// This node's keyring as naming reads it: its `(fingerprint, name)` rows, or not known now
/// (ledger 58, P2: a revision being applied, failed trust storage, or no answer yet). Not known is
/// never an empty list: a function given it names by fingerprint and never says that a node is
/// outside the keyring, or that a name matches nobody.
#[derive(Clone, Copy, Debug)]
pub enum Keyring<'a> {
    /// The rows the node gave.
    Known(&'a [(Digest32, String)]),
    /// The node's keyring is not known now.
    NotKnown,
}

impl<'a> Keyring<'a> {
    /// From what a client holds: the rows, or `None` while the keyring is not known.
    #[must_use]
    pub fn of(rows: Option<&'a [(Digest32, String)]>) -> Self {
        rows.map_or(Self::NotKnown, Self::Known)
    }

    /// From a snapshot's keyring.
    #[must_use]
    pub fn of_state(state: &'a vox_core::node::snapshot::KeyringState) -> Self {
        Self::of(state.known().map(|keyring| &keyring.trusted[..]))
    }
}

/// What a name lookup says while the keyring is not known: nothing about the name itself.
pub const KEYRING_NOT_KNOWN: &str =
    "who this node trusts is not known yet, so a name cannot be matched to a member now";

/// What a person is told wherever a node is made (ADR-028 K-8), the app's words too.
pub use vox_text::node::NO_BACKUP;

/// A member's fingerprint as shown on screen: its first [`AUTHOR_CHARS`] base32 characters.
#[must_use]
pub fn author_id(fp: &Digest32) -> String {
    b32_encode(fp).chars().take(AUTHOR_CHARS).collect()
}

/// What a person is told about a member this node holds back for equivocating (V210-63):
/// `name` signed two different messages at one position, `seq`, in the room being read. The
/// wording is the decider's (2026-09-28).
#[must_use]
pub fn equivocation_notice(name: &str, seq: u64) -> String {
    format!(
        "{name} signed two different messages at the same place in this room (their message \
         {seq}). Their later messages are held back."
    )
}

/// The TUI's one trust action, as offered beside a node not in the keyring (ADR-028 K-5):
/// `:trust` and the start of its fingerprint, enough to name it.
#[must_use]
pub fn trust_hint(fp: &Digest32) -> String {
    format!(":trust {}", &author_id(fp)[..MIN_PREFIX])
}

/// A fingerprint as a person pasted or typed it, compared as the node writes it: spaces, dashes
/// and case do not count, so `M4OL SURT …` in groups is `m4olsurt…`.
#[must_use]
pub fn typed_fingerprint(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .flat_map(char::to_lowercase)
        .collect()
}

/// How many fingerprint characters follow an alias that another node's alias equals but for case.
pub const CLASH_SUFFIX: usize = vox_text::alias::CLASH_SUFFIX;

/// `fp`'s alias as a person reads it (ADR-028 K-4), by the one rule every client follows
/// ([`vox_text::alias::alias_of`]). `None` when `fp` has no alias.
#[must_use]
pub fn alias_of(trusted: &[(Digest32, String)], fp: &Digest32) -> Option<String> {
    vox_text::alias::alias_of(trusted, fp, b32_encode)
}

/// A member's name against the keyring: its alias ([`alias_of`]), or its fingerprint at
/// [`AUTHOR_CHARS`], followed by [`NOT_IN_KEYRING`] only while the keyring is known.
#[must_use]
pub fn member_name(keyring: Keyring<'_>, fp: &Digest32) -> String {
    match keyring {
        Keyring::Known(trusted) => {
            alias_of(trusted, fp).unwrap_or_else(|| format!("{} {NOT_IN_KEYRING}", author_id(fp)))
        }
        Keyring::NotKnown => author_id(fp),
    }
}

/// This process's copy of the node's names for its members: `(fingerprint, name)`.
static NAMES: OnceLock<Vec<(Digest32, String)>> = OnceLock::new();

/// Display-only authenticated suggestions, never inputs to identity resolution.
static PRESENTED: OnceLock<Vec<(Digest32, String)>> = OnceLock::new();

/// This node's own fingerprint, as the node reported it, for [`name_of`].
static ME: OnceLock<Digest32> = OnceLock::new();

/// How every surface names the reader's own node: as the TUI does, and as a message addressed
/// to it says "to you".
pub const YOU: &str = "you";

/// Read the node's names for its members once, for [`name_of`] (V210-162).
///
/// Best effort: a node that does not answer leaves every member shown by fingerprint, as every
/// surface showed them before.
pub async fn load_names(client: &mut IpcClient) {
    if let Some(me) = client.me() {
        let _ = ME.set(me);
    }
    if NAMES.get().is_some() {
        return;
    }
    if let Ok(Frame::Trusted { entries }) = client.trusted_now("").await {
        let _ = NAMES.set(names_of(entries));
        let _ = PRESENTED.set(client.presented_names().await.unwrap_or_default());
    }
}

/// The keyring's `(fingerprint, name)` pairs, what naming needs of a trust listing whose rows also
/// carry each entry's capability (ADR-028 K-14).
#[must_use]
pub fn names_of(
    entries: Vec<(Digest32, String, vox_core::node::trust::Capability)>,
) -> Vec<(Digest32, String)> {
    entries
        .into_iter()
        .map(|(fp, name, _)| (fp, name))
        .collect()
}

/// This node, as [`load_names`] read it, or `None` before it has.
#[must_use]
pub fn me() -> Option<&'static Digest32> {
    ME.get()
}

/// The names [`load_names`] read, or [`Keyring::NotKnown`] when it read none (the node did not
/// answer, or said its keyring is not known yet): never an empty keyring.
#[must_use]
pub fn names() -> Keyring<'static> {
    Keyring::of(NAMES.get().map(Vec::as_slice))
}

/// A member as the reader knows it (V210-162): [`YOU`] for this node itself, the name this node
/// gave it, on one line, or its fingerprint at [`AUTHOR_CHARS`] when it gave none.
#[must_use]
pub fn name_of(fp: &Digest32) -> String {
    if ME.get() == Some(fp) {
        return YOU.to_owned();
    }
    name_in(
        &display_names(names(), PRESENTED.get().map_or(&[], Vec::as_slice)),
        fp,
    )
}

/// [`member_name`], but [`YOU`] for `me`: how the daemon names an author to its own agents.
#[must_use]
pub fn author_for(keyring: Keyring<'_>, me: Option<&Digest32>, fp: &Digest32) -> String {
    if me == Some(fp) {
        return YOU.to_owned();
    }
    member_name(keyring, fp)
}

/// [`name_of`] against `trusted`.
#[must_use]
pub fn name_in(trusted: &[(Digest32, String)], fp: &Digest32) -> String {
    match alias_of(trusted, fp) {
        Some(n) => vox_agentcomms::envelope::shown(&n, vox_agentcomms::envelope::SHOWN_NAME),
        None => author_id(fp),
    }
}

/// Whether `name` may be this node's name for `target` (V210-162): on one line, and not already
/// its name for another member, since a name is how a person addresses a member. Not checked,
/// and refused, while the keyring is not known.
///
/// # Errors
/// Saying which rule `name` breaks, or that the keyring is not known.
pub fn check_new_name(
    keyring: Keyring<'_>,
    target: &Digest32,
    name: &str,
) -> Result<(), crate::app::AppError> {
    let name = name.trim();
    if !vox_agentcomms::envelope::is_valid_name(name, vox_agentcomms::envelope::MAX_NAME) {
        return Err(crate::app::AppError::Usage(format!(
            "a name must be 1–{} bytes on one line",
            vox_agentcomms::envelope::MAX_NAME
        )));
    }
    let Keyring::Known(trusted) = keyring else {
        return Err(crate::app::AppError::Usage(
            "who this node trusts is not known yet, so a name cannot be checked against it now"
                .into(),
        ));
    };
    match trusted
        .iter()
        .find(|(fp, n)| fp != target && n.trim() == name)
    {
        Some((fp, _)) => Err(crate::app::AppError::Usage(format!(
            "{name:?} is already your name for {}; give this one another",
            author_id(fp)
        ))),
        None => Ok(()),
    }
}

/// The fewest fingerprint characters a member may be named by: fewer is too easily a mistyped
/// name that happens to begin a fingerprint.
pub const MIN_PREFIX: usize = 8;

/// The member of `members` that `word` names (V210-161): the reader's own name for it, or its
/// fingerprint, whole or a unique prefix of at least [`MIN_PREFIX`] characters. A fingerprint
/// names a member without the keyring; only a name needs it, so while the keyring is not known a
/// word that is no member's fingerprint gets [`KEYRING_NOT_KNOWN`], never that nobody has it.
///
/// # Errors
/// A sentence saying why `word` names no one, or more than one, in this room; or
/// [`KEYRING_NOT_KNOWN`].
pub fn resolve_member(
    word: &str,
    members: &[Digest32],
    keyring: Keyring<'_>,
) -> Result<Digest32, String> {
    let w = word.trim();
    if let Keyring::Known(trusted) = keyring {
        let named: Vec<Digest32> = trusted
            .iter()
            .filter(|(_, n)| n.trim() == w)
            .map(|(fp, _)| *fp)
            .collect();
        match named.as_slice() {
            [fp] if members.contains(fp) => return Ok(*fp),
            [_] => return Err(format!("{w:?} is not a member of this room")),
            [] => {}
            many => {
                return Err(format!(
                    "{w:?} is your name for {} members; name one by fingerprint",
                    many.len()
                ))
            }
        }
    }
    let needle = vox_core::node::link::fingerprint_input(w, "fingerprint")
        .map_or_else(|_| w.to_ascii_lowercase(), |fp| b32_encode(&fp));
    let hits: Vec<Digest32> = members
        .iter()
        .copied()
        .filter(|m| needle.len() >= MIN_PREFIX && b32_encode(m).starts_with(&needle))
        .collect();
    match hits.as_slice() {
        [fp] => Ok(*fp),
        [] if matches!(keyring, Keyring::NotKnown) => Err(KEYRING_NOT_KNOWN.to_owned()),
        [] => Err(format!(
            "no member of this room is called {w:?}. Name one by your name for it (`vox trust \
             list`) or by its fingerprint, at least {MIN_PREFIX} characters (`vox room roster`)"
        )),
        many => Err(format!(
            "{w:?} begins {} members' fingerprints; use more characters",
            many.len()
        )),
    }
}

/// Who `text`, typed in the TUI's composer, addresses (ADR-028 K-4): each `@alias` resolved to
/// the whole fingerprint of the room member it names, as `to` carries it. An alias is matched
/// exactly first, then without regard to case; `@alias#abc123` picks among nodes whose aliases
/// differ only by case, by the start of the fingerprint, as their names are shown. Punctuation
/// after the alias (`@ann,`) is not part of it.
///
/// # Errors
/// A sentence saying which `@alias` names no member of the room, or more than one; or
/// [`KEYRING_NOT_KNOWN`] for any `@alias` while the keyring is not known.
pub fn addressed_in(
    text: &str,
    members: &[Digest32],
    keyring: Keyring<'_>,
) -> Result<Vec<String>, String> {
    let mut to: Vec<String> = Vec::new();
    for word in text.split_whitespace() {
        let Some(at) = word.strip_prefix('@') else {
            continue;
        };
        let at = at.trim_end_matches(|c: char| ",.;:!?)".contains(c));
        if at.is_empty() {
            continue;
        }
        let Keyring::Known(trusted) = keyring else {
            return Err(KEYRING_NOT_KNOWN.to_owned());
        };
        let (alias, prefix) = match at.split_once('#') {
            Some((a, p)) => (a, Some(p.to_ascii_lowercase())),
            None => (at, None),
        };
        let fits = |fp: &Digest32| {
            prefix
                .as_ref()
                .is_none_or(|p| b32_encode(fp).starts_with(p))
        };
        let exact: Vec<Digest32> = trusted
            .iter()
            .filter(|(fp, n)| n.trim() == alias && fits(fp))
            .map(|(fp, _)| *fp)
            .collect();
        let named = if exact.len() == 1 {
            exact
        } else {
            trusted
                .iter()
                .filter(|(fp, n)| n.trim().to_lowercase() == alias.to_lowercase() && fits(fp))
                .map(|(fp, _)| *fp)
                .collect()
        };
        let fp = match named.as_slice() {
            [fp] => *fp,
            [] => return Err(format!("no node in your keyring is called @{at}")),
            many => {
                let said: Vec<String> = many
                    .iter()
                    .map(|fp| format!("@{}", alias_of(trusted, fp).unwrap_or_default()))
                    .collect();
                return Err(format!(
                    "@{at} could be {}: write the one you mean",
                    said.join(" or ")
                ));
            }
        };
        if !members.contains(&fp) {
            return Err(format!("@{at} is not a member of this room"));
        }
        let fp = b32_encode(&fp);
        if !to.contains(&fp) {
            to.push(fp);
        }
    }
    Ok(to)
}

/// The node one entry of an envelope's `to` names: a whole fingerprint, written exactly as
/// [`b32_encode`] writes it.
///
/// **Only that form** (V210-161): the wake and `vox room post`'s unread list compare `to` with
/// this node's fingerprint as written, so an address in any other spelling (upper case, padded)
/// would read as "to you" here and wake no one there. Such an entry names no node.
#[must_use]
pub fn recipient(t: &str) -> Option<Digest32> {
    vox_core::node::link::b32_decode(t, "recipient")
        .ok()
        .filter(|fp| b32_encode(fp) == t)
}

/// Who a message is addressed to, as the reader knows them (V210-161): each recipient by
/// [`name_in`], the reader itself as `you`, and one session of a node as the node's name and the
/// session's short id (ADR-029 TA-1, SE-3). A recipient that is not a fingerprint (an older build
/// addressed sessions by name) is shown as written, on one line.
#[must_use]
pub fn recipients(to: &[String], me: Option<&Digest32>, keyring: Keyring<'_>) -> String {
    to.iter()
        .map(|t| {
            let (node, session) = vox_agentcomms::envelope::addressee(t);
            let node = match recipient(node) {
                Some(fp) if Some(&fp) == me => YOU.to_owned(),
                Some(fp) => match keyring {
                    Keyring::Known(trusted) => name_in(trusted, &fp),
                    Keyring::NotKnown => author_id(&fp),
                },
                None => {
                    return vox_agentcomms::envelope::shown(t, vox_agentcomms::envelope::SHOWN_NAME)
                }
            };
            match session {
                Some(s) => format!(
                    "{node}/{}",
                    vox_agentcomms::envelope::shown(
                        &s.chars().take(8).collect::<String>(),
                        vox_agentcomms::envelope::SHOWN_NAME
                    )
                ),
                None => node,
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// **Who reads whom between this node and one other member** (ADR-028 R-5, #481): whether the
/// member is in this node's keyring, and whether its trust in this node has reached it. The three
/// states every client says on joining, with what each person still has to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reading {
    /// Each trusts the other: they read each other.
    BothWays,
    /// This node trusts the member, whose trust in this node has not reached it (yet): neither
    /// reads the other until it does. Whether the member has trusted it is not known here.
    Waiting,
    /// The member is not in this node's keyring; `trusts_you` when it already trusts this node.
    NotInKeyring {
        /// The member's trust in this node has reached it.
        trusts_you: bool,
    },
}

impl Reading {
    /// The state from the keyring (`in_keyring`) and the room's log (`trusts_you`).
    #[must_use]
    pub fn of(in_keyring: bool, trusts_you: bool) -> Self {
        match (in_keyring, trusts_you) {
            (true, true) => Reading::BothWays,
            (true, false) => Reading::Waiting,
            (false, trusts_you) => Reading::NotInKeyring { trusts_you },
        }
    }

    /// The state's glyph (ADR-028 L-4): `⇄`, `→`, or `·`.
    #[must_use]
    pub fn glyph(self) -> &'static str {
        match self {
            Reading::BothWays => "⇄",
            Reading::Waiting => "→",
            Reading::NotInKeyring { .. } => "·",
        }
    }

    /// The state in words, and what is still to do: `name` is how this node names the member,
    /// `fp` and `me` the member's and this node's whole fingerprints, as `vox trust add` takes
    /// them.
    #[must_use]
    pub fn say(self, name: &str, fp: &str, me: &str, node: &str) -> String {
        match self {
            Reading::BothWays => "trusted both ways: you read each other".to_owned(),
            Reading::Waiting => format!(
                "waiting for the other side: you trust {name}; {name}'s trust in you has not \
                 reached this node yet. Ask its operator, on the computer hosting node {fp}, \
                 to accept your fingerprint {me} from that node's trust offers"
            ),
            Reading::NotInKeyring { trusts_you: true } => format!(
                "not in keyring, trusts you: to read each other, you run `{}`",
                vox_text::shell::node_command(&["vox", "trust", "add", fp], node)
            ),
            Reading::NotInKeyring { trusts_you: false } => format!(
                "not in keyring: to read each other, you run `{}`; ask the operator on the \
                 computer hosting node {fp} to accept your fingerprint {me} from that node's trust offers",
                vox_text::shell::node_command(&["vox", "trust", "add", fp], node)
            ),
        }
    }
}

/// Display entries only: remote names always retain fingerprint and, while the keyring is known,
/// trust-state text. These entries must never be used to resolve recipients or decide authority.
pub fn display_names(
    keyring: Keyring<'_>,
    presented: &[(Digest32, String)],
) -> Vec<(Digest32, String)> {
    let Keyring::Known(trusted) = keyring else {
        // Not known: each presented name with its fingerprint, and nothing about the keyring.
        return presented
            .iter()
            .map(|(fp, name)| {
                let shown = alias_of(presented, fp).unwrap_or_else(|| name.clone());
                (*fp, format!("{shown} · {}", author_id(fp)))
            })
            .collect();
    };
    let mut entries = trusted.to_vec();
    entries.extend(
        presented
            .iter()
            .filter(|(fp, _)| !trusted.iter().any(|(t, _)| t == fp))
            .cloned(),
    );
    entries
        .iter()
        .map(|(fp, name)| {
            let shown = alias_of(&entries, fp).unwrap_or_else(|| name.clone());
            if trusted.iter().any(|(t, _)| t == fp) {
                (*fp, shown)
            } else {
                (*fp, format!("{shown} · {} {NOT_IN_KEYRING}", author_id(fp)))
            }
        })
        .collect()
}
