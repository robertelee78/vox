//! ADR-020 §8 — `vox room`: the agent-facing verbs, over an **attached** node.
//!
//! These are one-shot clients of the vox daemon (ADR-026 L-2): they never attach a node, and
//! ask as one that is already attached. That is the point: agent comms puts several agent
//! sessions on one harness node (ADR-020 §2, one identity per `(host, harness)`), so these
//! reach the daemon's socket as that node, already running and already unlocked.
//!
//! Two consequences fall out of that, both intended:
//!
//! - **No passphrase anywhere.** There is nothing to unlock — the node holds the
//!   identity. An agent session never sees a secret, which is what makes it safe
//!   to hand these verbs to model-authored code.
//! - **Rooms come and go here too.** `join` and `create` take the room passphrase on
//!   stdin, never argv, and `leave` takes none.
//!
//! The socket answers a deliberately narrow request set. There is no verb here that
//! creates an identity, unlocks, revokes, or edits the trust keyring — `vox trust` is
//! an operator surface and is not part of this module.

use std::io::Read as _;
use std::io::Write as _;
use std::path::Path;

use vox_core::hash::Digest32;
use vox_core::node::ipc::{Frame, IpcClient, Request};
use vox_core::node::link::{b32_decode, b32_encode, B32_DIGEST_LEN};
use vox_core::node::paths::Paths;

use crate::app::AppError;
use crate::tunnel_cli::{resolve_fingerprint, resolve_prefix};

/// Connect to the daemon as this node, which must be attached already (ADR-026 L-2: a one-shot
/// verb never attaches).
///
/// Each way it fails needs a different remedy, so each gets its own sentence (#191): no daemon
/// running, the node not attached (the daemon's refusal says how to attach it), a socket that is
/// not this user's.
pub(crate) async fn attach(paths: &Paths) -> Result<IpcClient, AppError> {
    let at = crate::client::one_shot(paths)?;
    let mut client = crate::client::open(&at, &paths.account()).await?;
    // Every author this command prints is named as this node names it (V210-162).
    crate::ident::load_names(&mut client).await;
    Ok(client)
}

/// Ask the node for its rooms, including their preparation and reopen failure state.
pub(crate) async fn rooms_of(
    client: &mut IpcClient,
) -> Result<Vec<vox_core::node::ipc::RoomRow>, AppError> {
    match client.rooms().await {
        Ok(Frame::Rooms { rooms }) => Ok(rooms),
        Ok(Frame::Error { reason }) => Err(AppError::Usage(reason)),
        Ok(other) => Err(crate::client::unexpected(&other)),
        Err(e) => Err(AppError::Usage(e.to_string())),
    }
}

/// A held-since time, as a person reads it.
///
/// It was printed as raw epoch seconds — `held by … since 1790105354` — which nobody
/// reads, and which is the one number in the message that is supposed to tell you
/// whether to wait or go and find the holder. Both forms are given: the elapsed time
/// answers that question, and the absolute time survives being pasted into a report.
fn held_since(since_secs: u64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    // A stamp can be later than this clock: another member's clock is ahead, or a post was
    // stamped after one it held (V210-168). Say so rather than "0s ago".
    let span = |n: u64| {
        if n < 60 {
            format!("{n}s")
        } else if n < 3600 {
            format!("{}m", n / 60)
        } else if n < 86_400 {
            format!("{}h{:02}m", n / 3600, (n % 3600) / 60)
        } else {
            format!("{}d", n / 86_400)
        }
    };
    let elapsed = if since_secs > now {
        format!("{} ahead of this clock", span(since_secs - now))
    } else {
        format!("{} ago", span(now - since_secs))
    };
    // A fixed-offset UTC stamp without pulling in a date library: the fields are
    // arithmetic on the epoch, and the only calendar subtlety is leap years.
    let (days, secs) = (since_secs / 86_400, since_secs % 86_400);
    let (mut y, mut d) = (1970_u64, days);
    loop {
        let len = if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 {
            366
        } else {
            365
        };
        if d < len {
            break;
        }
        d -= len;
        y += 1;
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let months = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let mut m = 0;
    while m < 12 && d >= months[m] {
        d -= months[m];
        m += 1;
    }
    format!(
        "{y:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z ({elapsed})",
        m + 1,
        d + 1,
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// Resolve a room's name (ADR-028 R-1), or a prefix of its id, against what the node holds, and
/// insist it is open. A name is matched whole, and only when one room holds it.
///
/// A closed room is reported as closed rather than "unknown": the two are
/// different problems and an operator fixes them differently.
pub(crate) async fn room_of(client: &mut IpcClient, prefix: &str) -> Result<Digest32, AppError> {
    room_of_readiness(client, prefix, true).await
}

/// State-only commands report preparation without waiting for it.
pub(crate) async fn room_of_now(
    client: &mut IpcClient,
    prefix: &str,
) -> Result<Digest32, AppError> {
    room_of_readiness(client, prefix, false).await
}

async fn room_of_readiness(
    client: &mut IpcClient,
    prefix: &str,
    wait_for_preparing: bool,
) -> Result<Digest32, AppError> {
    let mut rooms = rooms_of(client).await?;
    if rooms.is_empty() {
        if let Some(ended) = ended_room_said(client, prefix).await {
            return Err(ended);
        }
        return Err(AppError::Usage(
            "this node holds no rooms yet — join or create one first".into(),
        ));
    }
    // A preparing room has no name here until it opens (its name is sealed in it), so a name
    // that matches nothing yet may be one of them. Wait for it before answering that nothing
    // matches while one is unnamed; a found room has its own separate preparation wait.
    let unnamed_preparing = |rooms: &[vox_core::node::ipc::RoomRow]| {
        rooms
            .iter()
            .filter(|(_, name, open, _, preparing, ..)| name.is_empty() && !open && *preparing)
            .count()
    };
    let matches = |rooms: &[vox_core::node::ipc::RoomRow]| {
        let ids: Vec<Digest32> = rooms.iter().map(|(id, ..)| *id).collect();
        resolve_prefix(prefix, &ids).is_ok()
            || rooms
                .iter()
                .any(|(_, name, ..)| !name.is_empty() && name.eq_ignore_ascii_case(prefix.trim()))
    };
    if wait_for_preparing && unnamed_preparing(&rooms) > 0 && !matches(&rooms) {
        eprintln!("vox: waiting for this node's rooms to finish preparing, to find {prefix:?}");
        let began = std::time::Instant::now();
        while unnamed_preparing(&rooms) > 0
            && !matches(&rooms)
            && began.elapsed() < crate::daemon_client::START_WITHIN
        {
            tokio::time::sleep(crate::daemon_client::NODE_WAIT_POLL).await;
            rooms = rooms_of(client).await?;
        }
    }
    let ids: Vec<Digest32> = rooms.iter().map(|(id, ..)| *id).collect();
    let named: Vec<Digest32> = rooms
        .iter()
        .filter(|(_, name, ..)| !name.is_empty() && name.eq_ignore_ascii_case(prefix.trim()))
        .map(|(id, ..)| *id)
        .collect();
    let id = match named.as_slice() {
        [] => match resolve_prefix(prefix, &ids) {
            Ok(id) => id,
            // Not a typo: a room this node deleted because it ended says so (V030-08, #1206).
            Err(error) => {
                let preparing = unnamed_preparing(&rooms);
                let error = if preparing == 0 {
                    error
                } else {
                    AppError::Usage(format!(
                        "no room named so far matches {:?}; rooms on this node still preparing: {preparing}. A room is named once it is open; try again when `vox room list` names them",
                        prefix.trim()
                    ))
                };
                return Err(ended_room_said(client, prefix).await.unwrap_or(error));
            }
        },
        [one] => *one,
        // Two rooms of one name (ADR-028 R-3): neither is meant more than the other.
        many => {
            return Err(AppError::Usage(format!(
                "{} rooms on this node are called {}; name one by its room ID: {}",
                many.len(),
                prefix.trim(),
                many.iter().map(b32_encode).collect::<Vec<_>>().join(", ")
            )))
        }
    };
    // A closed room's name is sealed in its manifest, so a node that has not opened it does
    // not know it: the name here is empty, and printing it said `room "" is not open` (#208).
    // Named by the id the operator typed a prefix of, and by its name only when there is one.
    let mut row = rooms.into_iter().find(|(r, ..)| *r == id);
    let mut waiting_since = None;
    loop {
        let Some((_, name, open, _, preparing, waiting, open_failure)) = row else {
            return Err(ended_room_said(client, prefix)
                .await
                .unwrap_or_else(|| room_closed(&id, "")));
        };
        if open {
            return Ok(id);
        }
        if let Some(reason) = open_failure {
            return Err(AppError::Usage(
                match client
                    .node_name()
                    .and_then(|node| reopen_advice(&reason, node.as_str()))
                {
                    Some(advice) => format!("{reason}\n  {advice}"),
                    None => reason,
                },
            ));
        }
        if !preparing {
            return Err(room_closed(&id, &name));
        }
        if !wait_for_preparing
            || waiting_since.is_some_and(|began| {
                std::time::Instant::now().duration_since(began)
                    >= crate::daemon_client::START_WITHIN
            })
        {
            return Err(AppError::Usage(match waiting {
                Some((what, since)) => format!(
                    "{}; it waits for {what}, {}",
                    vox_core::node::api::Fault::RoomPreparing.explain(),
                    vox_core::node::status::since_text(since)
                ),
                None => vox_core::node::api::Fault::RoomPreparing.explain().into(),
            }));
        }
        if waiting_since.is_none() {
            waiting_since = Some(std::time::Instant::now());
            let room = room_said(&id, &name);
            match waiting {
                Some((what, since)) => eprintln!(
                    "vox: waiting for {room} to finish preparing; it waits for {what}, {}",
                    vox_core::node::status::since_text(since)
                ),
                None => eprintln!("vox: waiting for {room} to finish preparing"),
            }
        }
        tokio::time::sleep(crate::daemon_client::NODE_WAIT_POLL).await;
        row = rooms_of(client).await?.into_iter().find(|(r, ..)| *r == id);
    }
}

/// What a verb says of a room this node deleted for having ended for everyone (V030-08, #1206),
/// or is leaving, when `prefix` names one — its name whole, or a prefix of its id — rather than
/// `nothing here matches`, which is what a typo says. The node remembers ended rooms for a
/// while ([`vox_core::node::ended_rooms`]); past that, the name is a stranger again. A room
/// being left is hidden until a member has the departure (ADR-023 RL-8.1a).
async fn ended_room_said(client: &mut IpcClient, prefix: &str) -> Option<AppError> {
    let (rooms, leaving) = match client.request(&Request::EndedRooms).await {
        Ok(Frame::EndedRooms { rooms, leaving }) => (rooms, leaving),
        _ => return None,
    };
    let wanted = prefix.trim().to_ascii_lowercase();
    if wanted.is_empty() {
        return None;
    }
    if let Some(room) = leaving.iter().find(|room| {
        room.name
            .as_deref()
            .is_some_and(|name| name.eq_ignore_ascii_case(&wanted))
            || b32_encode(&room.channel_id).starts_with(&wanted)
    }) {
        let which = match room.name.as_deref() {
            Some(name) => format!("room {name:?} ({})", b32_encode(&room.channel_id)),
            None => format!("room {}", b32_encode(&room.channel_id)),
        };
        return Some(AppError::Usage(format!(
            "you left {which}; its members are told as they are reached, and there is nothing \
             to read or post in it"
        )));
    }
    // The newest note wins when a name was reused.
    let room = rooms.iter().rev().find(|room| {
        room.name
            .as_deref()
            .is_some_and(|name| name.eq_ignore_ascii_case(&wanted))
            || b32_encode(&room.channel_id).starts_with(&wanted)
    })?;
    let which = match room.name.as_deref() {
        Some(name) => format!("room {name:?} ({})", b32_encode(&room.channel_id)),
        None => format!("room {}", b32_encode(&room.channel_id)),
    };
    if room.by.is_some() && room.by == client.me() {
        return Some(AppError::Usage(format!(
            "you left {which} at {}; its members were told, and this node deleted it, so there is \
             nothing to read or post",
            held_since(room.ended_ms / 1_000)
        )));
    }
    let by = match room.by {
        Some(by) => format!("by {}", crate::ident::name_of(&by)),
        None => "by the idle end its creator chose".to_owned(),
    };
    Some(AppError::Usage(format!(
        "{which} was ended for everyone {by} at {}; this node passed the end on and deleted it, \
         so there is nothing to read or post",
        held_since(room.ended_ms / 1_000)
    )))
}

/// What a person does about a room that did not reopen on node `node` for `reason`: one
/// sentence, said on a line below the reason wherever that room is shown (`vox room list`, read
/// and post, the agent hook, `vox tui`). The address comes from outside this node, which cannot
/// print the address of a room it does not hold open. None for a room in a format this version
/// cannot open: joining it again is refused too, and the reason already says what to do.
pub(crate) fn reopen_advice(reason: &str, node: &str) -> Option<String> {
    if reason.contains(vox_core::node::channel::UNSUPPORTED_ROOM_FORMAT) {
        return None;
    }
    let join = vox_text::shell::node_command(&["vox", "room", "join"], node);
    Some(format!(
        "To reopen it once the cause above is fixed, run `{join}` with this room's address and \
         passphrase (the `vox://` address you joined with, or another member's `vox room link`, \
         gives the address)."
    ))
}

/// What every verb says of a room the node holds closed, with a daemon or without one
/// (`vox service list`'s one-shot form, V210-149).
pub(crate) fn room_closed(id: &Digest32, name: &str) -> AppError {
    let which = if name.is_empty() {
        format!("room {}", b32_encode(id))
    } else {
        format!("room {name:?} ({})", b32_encode(id))
    };
    AppError::Usage(format!(
        "{which} is closed on this node, so there is nothing to read or post. A daemon \
         reopens every room it held open, so this one was closed in `vox tui` or did not \
         reopen (its log says why). Open it in `vox tui`, or join it again: `vox room join` \
         with its address and passphrase opens a room this node holds closed"
    ))
}

/// Every `vox` verb identifies a room or a member by its **base32** rendering —
/// the same 52 characters that begin an invite link and a `.vox` name — and
/// [`resolve_prefix`] matches prefixes of exactly that. Printing anything else
/// here would produce an id that this CLI cannot resolve from its own output,
/// which is what the first run of the proof test caught.
fn id(d: &Digest32) -> String {
    b32_encode(d)
}

fn short(d: &Digest32) -> String {
    b32_encode(d).chars().take(12).collect()
}

/// `vox room list` — the rooms this node holds.
pub async fn list(paths: &Paths) -> Result<(), AppError> {
    let mut client = attach(paths).await?;
    let rooms = rooms_of(&mut client).await?;
    if rooms.is_empty() {
        println!("no rooms");
        return Ok(());
    }
    // **Two rooms of one name are each shown by their room ID** (ADR-028 R-3): a rename can give
    // a room the name of another this node holds. Said once, under the list.
    let clashing = clashing_names(rooms.iter().map(|(_, name, ..)| name.as_str()));
    for (id, name, open, over, preparing, waiting, open_failure) in &rooms {
        let shown = if clashing.contains(name.as_str()) {
            b32_encode(id)
        } else if name.is_empty() {
            "(unnamed)".to_owned()
        } else {
            name.clone()
        };
        println!(
            "{}  {shown}{}{}",
            short(id),
            match (open_failure, *preparing, waiting) {
                (Some(reason), _, _) => format!("  [closed: {reason}]"),
                (None, true, Some((what, since))) => format!(
                    "  [preparing history: waiting for {what}, {}]",
                    vox_core::node::status::since_text(*since)
                ),
                (None, true, None) => "  [preparing history]".to_owned(),
                (None, false, _) if *open => String::new(),
                _ => "  [closed]".to_owned(),
            },
            if over.is_empty() {
                String::new()
            } else {
                format!("  [{over}]")
            }
        );
        if let Some(reason) = open_failure {
            let node = crate::client::name_of(paths)?;
            if let Some(advice) = reopen_advice(reason, node.as_str()) {
                println!("  {advice}");
            }
        }
    }
    for name in &clashing {
        println!(
            "vox: {} rooms on this node are called {name}, so each is shown by its room ID until \
             one is renamed (`vox room rename`)",
            rooms.iter().filter(|(_, n, ..)| n == name).count()
        );
    }
    Ok(())
}

/// The names more than one of `names` has (ADR-028 R-3), in order.
pub(crate) fn clashing_names<'a>(
    names: impl Iterator<Item = &'a str>,
) -> std::collections::BTreeSet<&'a str> {
    let mut seen = std::collections::BTreeSet::new();
    let mut twice = std::collections::BTreeSet::new();
    for n in names.filter(|n| !n.is_empty()) {
        if !seen.insert(n) {
            twice.insert(n);
        }
    }
    twice
}

/// Read a message body: the argument, or stdin when it is omitted or `-`.
fn body_of(text: Option<&str>) -> Result<String, AppError> {
    match text {
        Some("-") | None => {
            let mut buf = String::new();
            std::io::stdin()
                .read_to_string(&mut buf)
                .map_err(|e| AppError::Usage(format!("reading stdin: {e}")))?;
            Ok(buf)
        }
        Some(t) => Ok(t.to_owned()),
    }
}

/// Append prose or a caller-built envelope, filling session and inherited thread tags.
/// The internal path for verbs that build their own envelope (a file offer), and what
/// `vox room post` does with no structured flag.
pub(crate) async fn post(
    paths: &Paths,
    room: &str,
    text: Option<&str>,
    card: bool,
    session: Option<String>,
) -> Result<(), AppError> {
    let body = body_of(text)?;
    if body.trim().is_empty() {
        return Err(AppError::Usage("refusing to post an empty message".into()));
    }
    let mut client = attach(paths).await?;
    let channel_id = room_of(&mut client, room).await?;
    let body = prepare_post_origin(paths, channel_id, &body, session.as_deref())?;
    let body = prepare_reply(&mut client, channel_id, &body).await?;
    announce_post_origin(paths, &mut client, channel_id, &body).await?;
    let _identity = crate::omp_identity::environment_guard(paths)?;
    match client
        .request(&Request::Post {
            channel_id,
            text: body,
            card,
        })
        .await
    {
        Ok(Frame::Ok) => Ok(()),
        Ok(Frame::Error { reason }) => Err(AppError::Usage(reason)),
        Ok(other) => Err(crate::client::unexpected(&other)),
        Err(e) => Err(AppError::Usage(e.to_string())),
    }
}

/// Stamp the actual sender before either the CLI or TUI appends prose/raw JSON (RA-3).
/// Outside a harness, a person's supplied message retains its origin; an explicit Session
/// still has its existing coordination meaning. A harness cannot post as a different Session
/// or escape its registered room with a caller-built `from`.
pub(crate) fn prepare_post_origin(
    paths: &Paths,
    channel_id: Digest32,
    body: &str,
    supplied: Option<&str>,
) -> Result<String, AppError> {
    let Some(session) = coord::posting_session(paths, supplied)? else {
        return Ok(body.to_owned());
    };
    vox_core::node::sessions::check_working_room(paths, &session, &channel_id)
        .map_err(AppError::Usage)?;
    let mut env =
        Envelope::parse(body).map_err(|e| AppError::Usage(format!("refusing to post it: {e}")))?;
    let handle =
        vox_core::node::public_participant::for_public_action(paths, &channel_id, &session)
            .map_err(AppError::Usage)?;
    if !env.from.is_empty() && env.from != handle {
        return Err(AppError::Usage(format!(
            "message from {} conflicts with the sending session {}; nothing was posted",
            vox_agentcomms::envelope::shown(&env.from, vox_agentcomms::envelope::SHOWN_NAME),
            vox_agentcomms::envelope::shown(&session, vox_agentcomms::envelope::SHOWN_NAME)
        )));
    }
    env.from = handle;
    env.at = Default::default();
    if let Some(data) = env.data.as_object_mut() {
        data.remove("session");
        data.insert(
            vox_agentcomms::version::VOX_KEY.into(),
            coord::VERSION.into(),
        );
        data.insert(
            vox_agentcomms::version::CLAIMS_KEY.into(),
            vox_agentcomms::version::CLAIM_RULES.into(),
        );
    }
    Ok(env.to_text())
}

/// Public participation alone refreshes an announcement; private hooks never do.
pub(crate) async fn announce_post_origin(
    paths: &Paths,
    client: &mut IpcClient,
    room: Digest32,
    text: &str,
) -> Result<(), AppError> {
    let env =
        Envelope::parse(text).map_err(|e| AppError::Usage(format!("refusing to post it: {e}")))?;
    if !env.from.is_empty()
        && !matches!(
            env.kind.as_str(),
            vox_agentcomms::envelope::HELLO | vox_agentcomms::envelope::BYE
        )
    {
        let snap = coord::snapshot(client, room).await?;
        if !snap.announced(&env.from) {
            coord::announce(paths, client, room, &env.from, &snap).await?;
        }
    }
    Ok(())
}

/// The structured half of `vox room post` (ADR-021 §7).
#[derive(Debug, Clone, Default)]
pub struct PostOpts {
    /// The envelope type. Any structured flag makes the post structured; `say` when
    /// none is given.
    pub kind: Option<String>,
    /// The work item this is about, carried in `data.work`; its shape is checked.
    pub work: Option<String>,
    /// The attempt, carried in `data.attempt`; defaults to this session's claim.
    pub attempt: Option<String>,
    /// Addressees: the poster's names for members, or their fingerprints.
    pub to: Vec<String>,
    /// May interrupt the agents of the nodes addressed.
    pub urgent: bool,
    /// Reply-to entry hash.
    pub re: Option<String>,
    /// Thread root entry hash.
    pub thread: Option<String>,
    /// Extra payload, as a JSON object.
    pub data: Option<String>,
    /// Session, operation id, JSON output.
    pub coord: CoordOpts,
    /// Post without fetching a link card for the first URL (ADR-028 F-10).
    pub no_card: bool,
}

impl PostOpts {
    fn is_structured(&self) -> bool {
        self.kind.is_some()
            || self.work.is_some()
            || self.attempt.is_some()
            || !self.to.is_empty()
            || self.urgent
            || self.re.is_some()
            || self.thread.is_some()
            || self.data.is_some()
            || self.coord.op.is_some()
            || self.coord.json
            || self.coord.is_tagged()
    }
}

/// A room's members, as the node holds them.
async fn members_of(
    client: &mut IpcClient,
    channel_id: Digest32,
) -> Result<Vec<Digest32>, AppError> {
    match client.request(&Request::Roster { channel_id }).await {
        Ok(Frame::Members { members }) => Ok(members),
        Ok(Frame::Error { reason }) => Err(AppError::Usage(reason)),
        Ok(other) => Err(crate::client::unexpected(&other)),
        Err(e) => Err(AppError::Usage(e.to_string())),
    }
}

/// `--to`, as the envelope carries it (V210-161): each word resolved by the poster, once, to a
/// member's whole fingerprint, so every reader resolves it to the same node. A word that names
/// no member is refused, saying why.
///
/// `<member>/<participant>` selects an active public identity in this room, by complete
/// opaque handle or an unambiguous prefix. Private Session ids and names are never aliases.
pub(crate) async fn addressees(
    client: &mut IpcClient,
    channel_id: Digest32,
    words: &[String],
) -> Result<Vec<String>, AppError> {
    if words.is_empty() {
        return Ok(Vec::new());
    }
    let members = members_of(client, channel_id).await?;
    let member = |w: &str| crate::ident::resolve_member(w, &members, crate::ident::names());
    let mut to: Vec<String> = Vec::new();
    for w in words {
        let entry = match w
            .rsplit_once('/')
            .and_then(|(m, s)| Some((member(m).ok()?, s)))
        {
            Some((fp, typed)) => {
                let session = public_participant_of(client, channel_id, &fp, typed)
                    .await
                    .map_err(|e| AppError::Usage(format!("refusing --to {w}: {e}")))?;
                format!("{}/{session}", b32_encode(&fp))
            }
            None => {
                b32_encode(&member(w).map_err(|e| AppError::Usage(format!("refusing --to: {e}")))?)
            }
        };
        if !to.contains(&entry) {
            to.push(entry);
        }
    }
    Ok(to)
}

/// One current public participant, from the daemon's bounded canonical participation fold.
async fn public_participant_of(
    client: &mut IpcClient,
    room: Digest32,
    fp: &Digest32,
    typed: &str,
) -> Result<String, String> {
    let snap = coord::snapshot(client, room)
        .await
        .map_err(|e| e.to_string())?;
    let mut handles: std::collections::BTreeSet<String> = snap
        .participants
        .into_iter()
        .filter(|participant| {
            participant.author == *fp
                && vox_core::node::public_participant::is_handle(&participant.session)
        })
        .filter(|participant| {
            participant.session == typed
                || (typed.len() >= 8 && participant.session.starts_with(typed))
        })
        .map(|participant| participant.session)
        .collect();
    let first = handles
        .pop_first()
        .ok_or_else(|| "unknown public participant in this room".to_owned())?;
    if handles.is_empty() {
        Ok(first)
    } else {
        Err("public participant prefix is ambiguous; use its complete handle".into())
    }
}

/// What a structured post did, for its caller to say (`vox room post`, the TUI's composer).
pub(crate) struct PostReport {
    room_key: String,
    session: String,
    posting: coord::Posting,
    is_result: bool,
    reach: Vec<Reach>,
    unread: Vec<(String, String, String, String)>,
    /// What the poster is told besides: an addressee that cannot be interrupted (V210-169).
    pub(crate) notes: Vec<String>,
}

impl PostReport {
    /// What the poster is told of each other node addressed (V030-17) and anything else, one
    /// sentence each.
    pub(crate) fn said(&self) -> Vec<String> {
        self.notes
            .iter()
            .cloned()
            .chain(
                self.reach
                    .iter()
                    .map(|r| format!("to {}: {}", r.name, r.says)),
            )
            .collect()
    }
}

/// Prepare a pasted envelope before it is signed, in both the CLI and the TUI. Prose is
/// unchanged; a reply must name a readable parent and carry that parent's canonical thread.
pub(crate) async fn prepare_reply(
    client: &mut IpcClient,
    cid: Digest32,
    body: &str,
) -> Result<String, AppError> {
    let Ok(mut env) = Envelope::parse(body) else {
        return Ok(body.to_owned());
    };
    if env.re.is_none() && env.thread.is_none() {
        return Ok(body.to_owned());
    }
    let known = match env.re.as_deref() {
        Some(re) => {
            let chain = coord::reply_chain(client, cid, re).await?;
            vox_agentcomms::envelope::reply_thread_by(re, |h| {
                let hash = b32_decode(h.trim(), "re").ok()?;
                chain
                    .iter()
                    .find(|r| r.entry_hash == hash)
                    .map(|r| r.text.clone())
            })
        }
        None => None,
    };
    env.thread = reply_thread(env.re.as_deref(), known, env.thread.as_deref())?;
    env.tags = reply_tags(client, cid, env.thread.as_deref(), &env.tags).await?;
    Ok(env.to_text())
}

/// Resolve a new reply's thread, after a structured operation has had the chance to reuse its
/// recorded root. An explicit thread alone is caller intent; it cannot make an unreadable `re`
/// into a known General message or override the readable parent's canonical root.
pub(crate) fn reply_thread(
    re: Option<&str>,
    known: Option<String>,
    explicit: Option<&str>,
) -> Result<Option<String>, AppError> {
    if let Some(re) = re {
        if known.is_none() {
            return Err(AppError::Usage(format!(
                "cannot reply to {re}: this node cannot read that message; nothing was posted"
            )));
        }
    }
    match (known, explicit) {
        (Some(root), Some(explicit)) if !root.eq_ignore_ascii_case(explicit.trim()) => {
            Err(AppError::Usage(format!(
                "thread {explicit} contradicts the message being replied to: its thread is {root}"
            )))
        }
        (Some(root), _) => Ok(Some(root)),
        (None, explicit) => Ok(explicit.map(str::to_owned)),
    }
}

/// The first operation owns this snapshot, even when the root was not available yet.
const THREAD_TAGS_KEY: &str = "thread_tags";

/// **The one way a structured message is posted** (ADR-020 §9, ADR-028 W-4): `vox room post`
/// with a structured flag, and the TUI's composer with To: or urgent set. It checks the type,
/// the data and the addressees, applies the hop rule and the urgent limits (V210-121), and posts
/// under an operation id exactly once in effect.
///
/// # Errors
/// As `vox room post` refuses.
pub(crate) async fn post_structured(
    paths: &Paths,
    room: &str,
    body: &str,
    opts: &PostOpts,
) -> Result<PostReport, AppError> {
    let body = body.to_owned();
    let kind = opts.kind.clone().unwrap_or_else(|| "say".into());
    if !vox_agentcomms::envelope::is_valid_name(&kind, vox_agentcomms::envelope::MAX_NAME) {
        return Err(AppError::Usage(format!(
            "--type {} is refused: a type must be at most {} bytes on one line, with no control \
             characters, line separators or bidi controls, because other agents' rooms print it",
            vox_agentcomms::envelope::shown(&kind, vox_agentcomms::envelope::SHOWN_NAME),
            vox_agentcomms::envelope::MAX_NAME
        )));
    }
    let mut data = match &opts.data {
        None => serde_json::Map::new(),
        Some(raw) => match serde_json::from_str::<serde_json::Value>(raw) {
            Ok(serde_json::Value::Object(m)) => m,
            _ => return Err(AppError::Usage("--data must be a JSON object".into())),
        },
    };
    for reserved in [
        vox_agentcomms::version::VOX_KEY,
        vox_agentcomms::version::CLAIMS_KEY,
        vox_agentcomms::ops::OP_KEY,
        THREAD_TAGS_KEY,
    ] {
        if data.contains_key(reserved) {
            return Err(AppError::Usage(format!(
                "--data may not set {reserved:?}: this binary sets it (use --op for the \
                 operation id; the version is never the caller's)"
            )));
        }
    }
    if let Some(w) = &opts.work {
        match data.get(vox_agentcomms::envelope::WORK_KEY) {
            Some(d) if d.as_str() != Some(w) => {
                return Err(AppError::Usage(format!(
                    "--work {w:?} and --data's work {d} differ; name the work item once"
                )))
            }
            _ => {}
        }
        data.insert(vox_agentcomms::envelope::WORK_KEY.into(), w.clone().into());
    }
    // **Whichever flag set it.** The work reference is checked where it lands, not
    // where it was typed: `--data '{"work":…}'` is the same message as `--work`, and
    // checking only the flag let a malformed reference, and the version gate below,
    // be skipped by spelling it the other way.
    let work = match data.get(vox_agentcomms::envelope::WORK_KEY) {
        None => None,
        Some(serde_json::Value::String(w)) if vox_agentcomms::envelope::is_valid_work(w) => {
            Some(w.clone())
        }
        Some(bad) => {
            return Err(AppError::Usage(format!(
                "{bad} is not a work reference: use <scheme>:<id>, the scheme \
                 [a-z][a-z0-9-]{{0,15}} and the id 1–{} of [A-Za-z0-9._~/#:-]",
                vox_agentcomms::envelope::MAX_WORK_ID
            )))
        }
    };
    let tags = opts.coord.tags(work.as_deref())?;
    if let Some(a) = &opts.attempt {
        data.insert("attempt".into(), a.clone().into());
    }
    if coord::is_claim_type(&kind, &serde_json::Value::Object(data.clone())) {
        return Err(AppError::Usage(format!(
            "`{kind}` is a claim-protocol operation; use its room subcommand with the room, work key and acting node"
        )));
    }
    if body.trim().is_empty() && data.is_empty() {
        return Err(AppError::Usage("refusing to post an empty message".into()));
    }

    // **A person addresses a message with no session**: a `say` — with `--to`, `--urgent`
    // or `--re` — is posted as the node, its `from` empty, when nothing names a session. Only
    // work coordination is owned per session: another type, a work item or an attempt needs one.
    let coordinates =
        kind != vox_agentcomms::envelope::SAY || work.is_some() || opts.attempt.is_some();
    let session = if coordinates {
        coord::require_posting_session(paths, opts.coord.session.as_deref())?
    } else {
        coord::posting_session(paths, opts.coord.session.as_deref())?.unwrap_or_default()
    };
    let op = match &opts.coord.op {
        Some(op) if vox_agentcomms::ops::is_valid_op(op) => op.clone(),
        Some(op) => {
            return Err(AppError::Usage(format!(
                "--op {op:?} is not an operation id: use 8–64 of [A-Za-z0-9._-]"
            )))
        }
        None => coord::new_op()?,
    };
    let (mut client, cid, room_key) = open_room(paths, room).await?;
    vox_core::node::sessions::check_working_room(paths, &session, &cid).map_err(AppError::Usage)?;
    let source = session;
    let session = vox_core::node::public_participant::for_public_action(paths, &cid, &source)
        .map_err(AppError::Usage)?;
    let to = addressees(&mut client, cid, &opts.to).await?;
    let snap = if work.is_some() {
        coord::participate(paths, &mut client, cid, &room_key, &session).await?
    } else {
        let snap = coord::snapshot(&mut client, cid).await?;
        if !session.is_empty()
            && !matches!(
                kind.as_str(),
                vox_agentcomms::envelope::HELLO | vox_agentcomms::envelope::BYE
            )
            && !snap.announced(&session)
        {
            coord::announce(paths, &mut client, cid, &session, &snap).await?
        } else {
            snap
        }
    };
    let snap = coord::adopt_before_work(
        paths,
        &mut client,
        cid,
        &source,
        &session,
        &kind,
        &data,
        snap,
    )
    .await?;
    coord::prepare_adoption(
        &mut client,
        cid,
        &source,
        &session,
        &kind,
        &op,
        &snap,
        &mut data,
    )
    .await?;
    // **The attempt id, when the caller did not name one** (ADR-021 §2). It is seeded
    // from the log alone — the hash of this session's claim on the work item, or of its
    // own latest `failed` for that item since the claim — so an agent never mints one and
    // a tracker can correlate every post of one attempt. **Seeding starts nothing**: an
    // attempt becomes active only when the holder posts `working` (§3), and that entry is
    // its start evidence; a `failed` seeds the id of a retry that does not exist until the
    // next `working`. A retried `--op` keeps the id its first post carried — the claim may
    // have been renewed, re-taken or failed since, and a different id would make the retry
    // a conflict rather than the same message.
    if let (Some(w), None) = (&work, data.get("attempt")) {
        // A retry's earlier post, read by its operation id (V210-120): the snapshot holds the
        // coordination posts, not every post an operation id may be on.
        let earlier = coord::op_group(&mut client, cid, &op)
            .await?
            .into_iter()
            .find(|p| p.author == snap.me && vox_agentcomms::ops::op_of(&p.envelope) == Some(&op))
            .and_then(|p| p.envelope.data.get("attempt").cloned());
        let seeded = match snap.fold.resources.get(w) {
            Some(State::Held {
                owner, acquisition, ..
            }) if owner.author == snap.me
                && vox_core::node::public_participant::matches_own(
                    &session,
                    &source,
                    &owner.session,
                ) =>
            {
                Some(seeded_attempt_id(&snap, w, &session, &source, *acquisition))
            }
            _ => None,
        };
        if let Some(a) = earlier.or(seeded.map(|h| claim::b32(&h).into())) {
            data.insert("attempt".into(), a);
        }
    }
    // **A retried operation answers what its first post answered** (V210-121). With no `--re`, a
    // post answers the wake open now; by the retry that wake may be settled, or another open, and
    // the retry would then conflict with its own first post instead of returning it. So the
    // parent recorded on that post (or that it had none) is the retry's, before any wake is read.
    let recorded = match (&opts.re, &opts.coord.op) {
        (None, Some(_)) => coord::op_group(&mut client, cid, &op)
            .await?
            .into_iter()
            .find(|p| p.author == snap.me && vox_agentcomms::ops::op_of(&p.envelope) == Some(&op))
            .map(|p| p.envelope.re),
        _ => None,
    };
    let (re, hops_of_reply, known_thread, notes) = answers(
        &mut client,
        cid,
        paths,
        (!source.is_empty() && recorded != Some(None)).then_some(source.as_str()),
        opts.re
            .as_deref()
            .or(recorded.as_ref().and_then(Option::as_deref)),
        opts.urgent,
    )
    .await?;
    // An operation keeps the root its first post used even if a missing parent arrives, or
    // retention removes one, before a retry. Changed --re/--thread still goes through normal
    // refusal and semantic conflict checks; post_once checks every other semantic field.
    let prior = if re.is_some() || opts.thread.is_some() {
        coord::op_group(&mut client, cid, &op)
            .await?
            .into_iter()
            .find(|p| p.author == snap.me && p.envelope.re == re)
    } else {
        None
    };
    let retry = prior.as_ref().filter(|p| {
        opts.thread.as_deref().is_none_or(|explicit| {
            p.envelope
                .thread
                .as_deref()
                .is_some_and(|old| old.eq_ignore_ascii_case(explicit.trim()))
        })
    });
    let thread = if let Some(original) = retry {
        original.envelope.thread.clone()
    } else {
        reply_thread(re.as_deref(), known_thread, opts.thread.as_deref())?
    };
    let tags = if thread.is_some() {
        let inherited: Vec<String> = match retry {
            Some(previous) => serde_json::from_value(
                previous
                    .envelope
                    .data
                    .get(THREAD_TAGS_KEY)
                    .cloned()
                    .unwrap_or_default(),
            )
            .map_err(|_| {
                AppError::Usage("the recorded operation has no inherited tag snapshot".into())
            })?,
            None => reply_tags(&mut client, cid, thread.as_deref(), &[]).await?,
        };
        let merged = vox_agentcomms::envelope::merge_thread_tags(&tags, &inherited)
            .map_err(AppError::Usage)?;
        data.insert(THREAD_TAGS_KEY.into(), serde_json::json!(inherited));
        merged
    } else {
        tags
    };
    let draft = Draft {
        kind,
        to,
        urgent: opts.urgent,
        re: re.clone(),
        thread,
        // **A reply spends a hop** (ADR-020 §9): what it may still travel is its parent's
        // budget less one, so an urgent reply chain ends at zero instead of looping.
        hops: hops_of_reply,
        body: body.trim_end().to_owned(),
        data,
        tags,
        // A link card for the body's first URL, fetched by this node (ADR-028 F-10).
        card: !opts.no_card,
    };
    let is_result = draft.kind == vox_agentcomms::envelope::work::RESULT;
    let posting = coord::post_once(paths, &mut client, cid, &draft, &session, &op, &snap).await?;
    // Public routing does not probe or report private recipient liveness.
    let me = client.me().map(|m| b32_encode(&m)).unwrap_or_default();
    let others: Vec<Digest32> = draft
        .to
        .iter()
        .filter(|fp| **fp != me)
        .filter_map(|fp| crate::ident::recipient(fp))
        .collect();
    let reach = if others.is_empty() {
        Vec::new()
    } else {
        let (outbound, inbound) = match client
            .request(&Request::MemberConsents { channel_id: cid })
            .await
        {
            Ok(Frame::MemberConsents { outbound, inbound }) => (outbound, inbound),
            Ok(Frame::Error { reason }) => return Err(AppError::Usage(reason)),
            Ok(other) => return Err(crate::client::unexpected(&other)),
            Err(e) => return Err(AppError::Usage(e.to_string())),
        };
        // When each last posted as an agent: the room's structured posts, by author.
        use vox_agentcomms::envelope::{work, SAY};
        let kinds = [
            SAY,
            work::ASSIGN,
            work::ACCEPT,
            work::DECLINE,
            work::WORKING,
            work::BLOCKED,
            work::STATUS,
            work::RESULT,
            work::FAILED,
            work::ASK,
            work::ANSWER,
        ];
        let rows = coord::structured(&mut client, cid, &kinds, &[]).await?;
        others
            .iter()
            .map(|fp| {
                let last = rows
                    .iter()
                    .filter(|r| r.author == *fp)
                    .map(|r| r.created_millis)
                    .max();
                reach_of(&posting.after, fp, last, draft.urgent, &outbound, &inbound)
            })
            .collect()
    };
    // **A `result` says what it has not read** (ADR-021 M21.10). A redirect addressed
    // to this session can land after its last drain and before it reports; the result
    // still posts, and the caller is shown every such message so it can follow up.
    let unread = if is_result {
        // What follows this session's drain position, read from there (V210-120); the whole room
        // only if the node no longer holds it, or the cursor (one a build before positions
        // saved) names a message that came back (ADR-053 MP-11).
        let from_cursor = match crate::agent_hook::load_cursor(paths, &room_key, &source) {
            Some(since) => coord::feed(&mut client, cid, since, 0)
                .await
                .ok()
                .flatten()
                .map(|feed| feed.rows),
            None => None,
        };
        let rows = match from_cursor {
            Some(rows) => rows,
            None => match client
                .read_rows(cid, None)
                .await
                .map_err(|e| AppError::Usage(e.to_string()))?
            {
                Frame::Rows { rows } => rows,
                other => return Err(crate::client::unexpected(&other)),
            },
        };
        unread_addressed(&session, &posting, &rows)
            .into_iter()
            .collect()
    } else {
        Vec::new()
    };
    Ok(PostReport {
        room_key,
        session,
        posting,
        is_result,
        reach,
        unread,
        notes,
    })
}

/// `vox room post` — append a message.
///
/// With no structured flag, prose is a `say`, and an agent may paste an envelope;
/// a reply inherits its starting message's tags. **Except a claim-protocol operation**, which is
/// refused: it would lack the session, the operation id and the version stamp that
/// make it valid, and the dedicated verbs exist to set them.
///
/// With any structured flag, the CLI builds the envelope itself: it fills `from` and
/// `at`, stamps the version, and posts under an operation id exactly once in effect.
/// A post carrying `--work` takes part in work coordination, so it passes the version
/// gate first (exit 3). A reused `--op` with different content is refused (exit 4).
///
/// # Errors
/// As above, or if the node cannot be reached.
pub async fn post_cmd(
    paths: &Paths,
    room: &str,
    text: Option<&str>,
    opts: &PostOpts,
) -> Result<(), AppError> {
    let body = body_of(text)?;
    if !opts.is_structured() {
        if body.trim().is_empty() {
            return Err(AppError::Usage("refusing to post an empty message".into()));
        }
        // An envelope every reader would refuse is refused here, before it is posted
        // (V210-123): a type or name not on one line would otherwise sit in the log unread.
        if let Err(e @ vox_agentcomms::envelope::ParseError::Malformed(_)) = Envelope::parse(&body)
        {
            return Err(AppError::Usage(format!("refusing to post it: {e}")));
        }
        if let Ok(env) = Envelope::parse(&body) {
            if env.data.get(THREAD_TAGS_KEY).is_some() {
                return Err(AppError::Usage(format!(
                    "{THREAD_TAGS_KEY:?} is reserved for this binary's inherited tag snapshot"
                )));
            }
            // **A raw envelope addresses members by fingerprint** (V210-161), as `--to` writes
            // them: a name in `to` would read as addressed to nobody on every node.
            if !env.to.is_empty() {
                let (mut client, cid, _) = open_room(paths, room).await?;
                let members = members_of(&mut client, cid).await?;
                let node_of = |t: &str| {
                    crate::ident::recipient(vox_agentcomms::envelope::addressee(t).0)
                        .filter(|fp| members.contains(fp))
                };
                if let Some(bad) = env.to.iter().find(|t| node_of(t).is_none()) {
                    return Err(AppError::Usage(format!(
                        "refusing to post it: `to` names {:?}, which is not a member's whole \
                         fingerprint as `vox room roster` prints it. Use --to, which takes your \
                         name for a member or its fingerprint",
                        vox_agentcomms::envelope::shown(bad, vox_agentcomms::envelope::SHOWN_NAME)
                    )));
                }
                // One session addressed is one of the member's open Sessions here (TA-1, TA-5).
                for t in &env.to {
                    let (Some(fp), (_, Some(id))) =
                        (node_of(t), vox_agentcomms::envelope::addressee(t))
                    else {
                        continue;
                    };
                    match public_participant_of(&mut client, cid, &fp, id).await {
                        Ok(found) if found == id => {}
                        Ok(_) => {
                            return Err(AppError::Usage(format!(
                                "refusing to post it: unknown public participant {}",
                                vox_agentcomms::envelope::shown(
                                    id,
                                    vox_agentcomms::envelope::SHOWN_NAME
                                )
                            )))
                        }
                        Err(e) => return Err(AppError::Usage(format!("refusing to post it: {e}"))),
                    }
                }
            }
            if claim::is_claim_protocol(&env) {
                return Err(AppError::Usage(format!(
                    "refusing a raw `{}`: claim-protocol operations need a session, an \
                     operation id and a version stamp. Use `vox room {}`.",
                    env.kind, env.kind
                )));
            }
            // **A raw envelope cannot start an urgent chain of its own from a woken session**
            // (V210-121): it is posted exactly as given, so it would not answer what woke the
            // session as a structured post does, and two agents answering each other that way
            // woke each other for ever.
            if env.urgent && env.re.is_none() {
                if let Some(session) = coord::posting_session(paths, opts.coord.session.as_deref())?
                {
                    let (mut client, cid, _) = open_room(paths, room).await?;
                    let open = open_wakes(&mut client, cid, paths, &session).await?;
                    if !open.is_empty() {
                        return Err(AppError::Usage(format!(
                            "refusing a raw urgent message with no `re` from session {session}: \
                             it was woken by {} and has not answered. Reply with `--re <entry>`, \
                             or post with the structured flags (`--type`, `--to`, `--urgent`), \
                             which answer the message that woke it when only one is open.",
                            open.join(", ")
                        )));
                    }
                }
            }
        }
        return post(
            paths,
            room,
            Some(&body),
            !opts.no_card,
            opts.coord.session.clone(),
        )
        .await;
    }

    let PostReport {
        room_key,
        session,
        posting,
        is_result,
        reach,
        unread,
        notes,
    } = post_structured(paths, room, &body, opts).await?;
    for line in &notes {
        eprintln!("vox: {line}");
    }
    if opts.coord.json {
        let mut out = serde_json::json!({
            "schema": "vox.room.post/1",
            "room": room_key,
            "entry_hash": claim::b32(&posting.entry_hash),
            "op": posting.op,
            "status": posting.status,
            "session": (!session.is_empty()).then_some(&session),
        });
        if !reach.is_empty() {
            out["reach"] = reach.iter().map(Reach::json).collect();
        }
        if is_result {
            out["unread_addressed"] = serde_json::Value::Array(
                unread
                    .iter()
                    .map(|(h, from, kind, body)| {
                        serde_json::json!({"entry_hash": h, "from": from, "type": kind, "body": body})
                    })
                    .collect(),
            );
        }
        println!("{out}");
    }
    for r in &reach {
        eprintln!("vox: to {}: {}", r.name, r.says);
    }
    if !unread.is_empty() {
        eprintln!(
            "vox: your result is posted, but {} message(s) addressed to you are unread — \
             read them before moving on:",
            unread.len()
        );
        for (h, from, kind, body) in &unread {
            eprintln!("  {} {from} [{kind}] {body}", &h[..12]);
        }
    }
    Ok(())
}

/// What a sender can expect of one other node it addressed (V030-17): whether any of its
/// sessions has announced itself in this room, whether an urgent message can interrupt one, when
/// it last posted as an agent, and trust in each direction. Only what this node can see: it never
/// says a reply is overdue, because it cannot see another node's reads.
struct Reach {
    /// The node, as this node names it.
    name: String,
    /// Public identities, not private Sessions or routes.
    participants: Vec<String>,
    /// The machine each of those hellos says it runs on (ADR-020 §4.9b), its fields as they came.
    platforms: Vec<serde_json::Value>,
    /// When it last posted as an agent (a structured post), ms since the epoch.
    last_posted: Option<u64>,
    /// Whether this identity consents to it reading, and it to this identity.
    you_trust: bool,
    it_trusts: bool,
    /// The line shown.
    says: String,
}

impl Reach {
    fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "name": self.name,
            "announced": !self.participants.is_empty(),
            "participants": self.participants,
            "platforms": self.platforms,
            "last_posted_millis": self.last_posted,
            "you_trust": self.you_trust,
            "it_trusts": self.it_trusts,
            "says": self.says,
        })
    }
}

/// How long ago `then` was, at `now` (both ms), coarsely: `40s`, `12m`, `3h`, `2d`.
fn ago(now: u64, then: u64) -> String {
    let s = now.saturating_sub(then) / 1000;
    match s {
        0..=59 => format!("{s}s"),
        60..=3599 => format!("{}m", s / 60),
        3600..=86_399 => format!("{}h", s / 3600),
        _ => format!("{}d", s / 86_400),
    }
}

/// [`Reach`] for the node `fp`, from `snap`, the room after the post, when it `last_posted`, and
/// this identity's
/// consents in the room in each direction.
fn reach_of(
    snap: &coord::Snapshot,
    fp: &Digest32,
    last_posted: Option<u64>,
    _urgent: bool,
    outbound: &[Digest32],
    inbound: &[Digest32],
) -> Reach {
    let participants: Vec<String> = snap
        .participants
        .iter()
        .filter(|participant| participant.author == *fp)
        .map(|participant| participant.session.clone())
        .collect();
    let in_force = || {
        participants.iter().filter_map(|handle| {
            snap.posted
                .iter()
                .filter(|post| {
                    post.author == *fp
                        && post.envelope.from == *handle
                        && post.envelope.kind == vox_agentcomms::envelope::HELLO
                })
                .max_by_key(|post| (post.created_millis, post.entry_hash))
        })
    };
    // Which machine each says it runs on (ADR-020 §4.9b): the node's own claim, said as one.
    let mut platforms: Vec<serde_json::Value> = Vec::new();
    let mut machines: Vec<String> = Vec::new();
    for h in in_force() {
        let fields = crate::platform::fields(&h.envelope.data);
        if !platforms.contains(&fields) {
            platforms.push(fields);
        }
        if let Some(said) = crate::platform::claim(&h.envelope.data) {
            if !machines.contains(&said) {
                machines.push(said);
            }
        }
    }
    let mut parts = vec![if participants.is_empty() {
        "no current public participant has announced in this room".to_owned()
    } else {
        "public room delivery follows the recipient's local policy".to_owned()
    }];
    if !machines.is_empty() {
        parts.push(format!("it says it runs on {}", machines.join(", ")));
    }
    let (you_trust, it_trusts) = (outbound.contains(fp), inbound.contains(fp));
    parts.push(
        if you_trust {
            "you trust it"
        } else {
            "you have not trusted it, so it cannot read this"
        }
        .to_owned(),
    );
    parts.push(
        if it_trusts {
            "it trusts you"
        } else {
            "your node has not received its trust for you; if its operator has not accepted your fingerprint from that node's trust offers, ask its operator to accept your fingerprint; otherwise check vox status and ask them to check their status and daemon log"
        }
        .to_owned(),
    );
    if let Some(t) = last_posted {
        parts.push(format!("last posted {} ago", ago(snap.now_millis, t)));
    }
    Reach {
        name: crate::ident::name_of(fp),
        participants,
        platforms,
        last_posted,
        you_trust,
        it_trusts,
        says: parts.join("; "),
    }
}

/// Messages addressed to this node that this session's drain has not delivered yet: past its
/// drain cursor, not its own, naming this node in `to` (V210-161). The one just posted is
/// excluded.
fn unread_addressed(
    session: &str,
    posting: &coord::Posting,
    after_cursor: &[vox_core::node::api::MessageRow],
) -> Vec<(String, String, String, String)> {
    let snap = &posting.after;
    let me = b32_encode(&snap.me);
    after_cursor
        .iter()
        .filter(|r| r.entry_hash != posting.entry_hash)
        .filter_map(|r| {
            let env = Envelope::parse(&r.text).ok()?;
            let own = r.author == snap.me && env.from == session;
            (!own && env.is_addressed_to_session(&me, session)).then(|| {
                // Every field is the author's, and this lands on the reporting agent's stderr: each
                // is shown on one line and cut (V210-123). The body's first line ends at any
                // character a reader breaks a line at, not only `\n`.
                use vox_agentcomms::envelope::{breaks_lines, shown, SHOWN_NAME};
                let first = env.body.trim_start();
                let first = first.split(breaks_lines).next().unwrap_or("");
                (
                    claim::b32(&r.entry_hash),
                    crate::ident::name_of(&r.author),
                    shown(&env.kind, SHOWN_NAME),
                    shown(first, 160),
                )
            })
        })
        .collect()
}

/// The entry that seeds the holder's default attempt id on `work`: its claim's
/// acquisition, or its own latest `failed` for `work` after it, in canonical order
/// `(created_millis, entry_hash)`. A `failed` whose operation is void (a conflict, §6)
/// never happened, so it seeds nothing; a retried one is its first entry, not the retry.
fn seeded_attempt_id(
    snap: &coord::Snapshot,
    work: &str,
    session: &str,
    source: &str,
    acquisition: [u8; 32],
) -> [u8; 32] {
    let Some(start) = snap.posted.iter().find(|p| p.entry_hash == acquisition) else {
        return acquisition;
    };
    let ops = snap.ops();
    snap.posted
        .iter()
        .filter(|p| {
            p.author == snap.me
                && vox_core::node::public_participant::matches_own(
                    session,
                    source,
                    &p.envelope.from,
                )
                && p.envelope.kind == vox_agentcomms::envelope::work::FAILED
                && coord::work_of(&p.envelope) == Some(work)
                && (p.created_millis, p.entry_hash) > (start.created_millis, start.entry_hash)
                && !matches!(
                    ops.verdict(p.author, &p.envelope, p.entry_hash),
                    Some(
                        vox_agentcomms::ops::Verdict::Conflict { .. }
                            | vox_agentcomms::ops::Verdict::Duplicate { .. }
                    )
                )
        })
        .max_by_key(|p| (p.created_millis, p.entry_hash))
        .map_or(acquisition, |p| p.entry_hash)
}

/// One row as `vox.room.row/1` NDJSON (ADR-021 §7).
///
/// `op.status` is `ok`, `duplicate` or `conflict` against everything the node holds.
/// Rows are in the node's local order, **which is not the canonical order** — sort by
/// `(created_millis, entry_hash)` for a total order.
fn row_json(
    room_key: &str,
    r: &vox_core::node::api::MessageRow,
    ops: &vox_agentcomms::ops::OpIndex,
    status_override: Option<&str>,
) -> String {
    row_value(room_key, r, ops, status_override).to_string()
}

/// [`row_json`]'s object.
fn row_value(
    room_key: &str,
    r: &vox_core::node::api::MessageRow,
    ops: &vox_agentcomms::ops::OpIndex,
    status_override: Option<&str>,
) -> serde_json::Value {
    let parsed = Envelope::parse(&r.text);
    let (envelope, parse_error) = match &parsed {
        Ok(e) => (
            serde_json::to_value(e).unwrap_or(serde_json::Value::Null),
            None,
        ),
        Err(e) => (serde_json::Value::Null, Some(e.to_string())),
    };
    let op = parsed.as_ref().ok().and_then(|e| {
        let id = vox_agentcomms::ops::op_of(e)?;
        let (status, group) = match ops.verdict(r.author, e, r.entry_hash) {
            Some(vox_agentcomms::ops::Verdict::Conflict { group }) => ("conflict", group),
            Some(vox_agentcomms::ops::Verdict::Duplicate { .. }) => {
                ("duplicate", ops.group_of(r.author, e))
            }
            _ => ("ok", ops.group_of(r.author, e)),
        };
        Some(serde_json::json!({
            "id": id,
            "status": status_override.unwrap_or(status),
            "group": group.iter().map(claim::b32).collect::<Vec<_>>(),
        }))
    });
    serde_json::json!({
        "schema": "vox.room.row/1",
        "room": room_key,
        "entry_hash": claim::b32(&r.entry_hash),
        "author": claim::b32(&r.author),
        "created_millis": r.created_millis,
        "text": r.text,
        "owed": r.owed,
        "envelope": envelope,
        // `envelope.to` as this reader names each addressee (PRD-001 R15): "you" for this node,
        // its keyring name, or the fingerprint where it has none. Never a name another node gave.
        "to_names": parsed.as_ref().ok().map(|e| {
            e.to.iter()
                .map(|t| crate::ident::recipients(std::slice::from_ref(t), crate::ident::me(), crate::ident::names()))
                .collect::<Vec<_>>()
        }).unwrap_or_default(),
        "parse_error": parse_error,
        "op": op,
        // What it relates to, as its sender tagged it (#636): what `--tag` filters by.
        "tags": vox_core::node::api::message_tags(&r.text),
    })
}

/// Describe a known parked history gap and the existing command to request its older page.
pub(crate) async fn older_gap_notice(
    client: &mut IpcClient,
    channel_id: Digest32,
) -> Option<String> {
    let reply = client
        .exchange(&vox_core::node::snapshot::request_body())
        .await
        .ok()?;
    let snap = vox_core::node::snapshot::NodeSnapshot::from_bytes(&reply).ok()??;
    if !snap
        .open
        .iter()
        .any(|room| room.channel_id == channel_id && room.older_messages_not_loaded)
    {
        return None;
    }
    let room = id(&channel_id);
    let before = match client
        .request(&Request::RoomPage {
            channel_id,
            before: None,
            limit: 1,
        })
        .await
        .ok()
    {
        Some(Frame::RoomPage { rows, .. }) => rows.first().map(|row| id(&row.entry_hash)),
        _ => None,
    };
    let node = client.node_name()?;
    let command = match before {
        Some(before) => vox_text::shell::node_command(
            &[
                "vox",
                "room",
                "read",
                &room,
                "--history",
                "older",
                "--before",
                &before,
            ],
            node.as_str(),
        ),
        None => vox_text::shell::node_command(
            &["vox", "room", "read", &room, "--history", "newest"],
            node.as_str(),
        ),
    };
    Some(format!("older messages not loaded; unread messages and asks may be unknown. Request history: {command}"))
}

/// This node's names for its rooms, their members and shares, and its keyring, as its snapshot
/// gives them: what an address is written readable with (ADR-028 S-1a). None when the node does
/// not say, so an address is left canonical.
async fn names_in(client: &mut IpcClient) -> vox_core::node::resolver::VoxResolver {
    let body = vox_core::node::snapshot::request_body();
    let Ok(reply) = client.exchange(&body).await else {
        return vox_core::node::resolver::VoxResolver::new();
    };
    match vox_core::node::snapshot::NodeSnapshot::from_bytes(&reply) {
        Ok(Some(snap)) => vox_core::node::resolver::VoxResolver::of_snapshot(&snap),
        _ => vox_core::node::resolver::VoxResolver::new(),
    }
}

async fn footer_instance(
    client: &mut IpcClient,
    channel_id: Digest32,
) -> Result<[u8; 16], AppError> {
    match client.request(&Request::ArrivalHead { channel_id }).await? {
        Frame::ArrivalHead { head } => Ok(head.instance),
        Frame::Error { reason } => Err(AppError::Usage(reason)),
        other => Err(crate::client::unexpected(&other)),
    }
}
async fn footer_page(
    client: &mut IpcClient,
    channel_id: Digest32,
    instance: [u8; 16],
    entry: Digest32,
    read_after: Option<Digest32>,
    pulled_after: Option<u64>,
) -> Result<vox_core::node::api::MessageFooter, AppError> {
    match client
        .request(&Request::Footers {
            channel_id,
            instance,
            limit: 64,
            entries: vec![vox_core::node::api::FooterSelection {
                entry,
                read_after,
                pulled_after,
            }],
        })
        .await?
    {
        Frame::Footers {
            instance: actual,
            mut rows,
        } if actual == instance && rows.len() == 1 && rows[0].entry == entry => Ok(rows.remove(0)),
        Frame::Error { reason } => Err(AppError::Usage(reason)),
        other => Err(crate::client::unexpected(&other)),
    }
}
/// First footer pages for one displayed chunk. Remote authors cannot have own-message
/// footers and incur neither footer IPC nor temporary files.
async fn footer_first(
    client: &mut IpcClient,
    channel_id: Digest32,
    instance: [u8; 16],
    shown: impl Iterator<Item = (Digest32, Digest32)>,
) -> Result<std::collections::BTreeMap<Digest32, vox_core::node::api::MessageFooter>, AppError> {
    let me = client.me();
    let entries: Vec<_> = shown
        .filter(|(_, author)| Some(*author) == me)
        .map(|(entry, _)| vox_core::node::api::FooterSelection {
            entry,
            read_after: None,
            pulled_after: None,
        })
        .collect();
    if entries.is_empty() {
        return Ok(Default::default());
    }
    match client
        .request(&Request::Footers {
            channel_id,
            instance,
            entries: entries.clone(),
            limit: 8,
        })
        .await?
    {
        Frame::Footers {
            instance: actual,
            rows,
        } if actual == instance
            && rows.len() == entries.len()
            && rows
                .iter()
                .zip(&entries)
                .all(|(row, selected)| row.entry == selected.entry) =>
        {
            Ok(rows.into_iter().map(|row| (row.entry, row)).collect())
        }
        Frame::Error { reason } => Err(AppError::Usage(reason)),
        other => Err(crate::client::unexpected(&other)),
    }
}
fn footer_fields(row: &mut serde_json::Value, page: &vox_core::node::api::MessageFooter) {
    // On how many of the room's other members' nodes this own message is held, by their own
    // word in a sync (ADR-028 R-6, "on N of M members' nodes"): what the TUI's footer shows, so
    // an agent reading `--json` sees the same, and a proof can tell an acknowledged post from
    // one only sent (ADR-038 FX-30).
    if page.present {
        row["held"] = page.held.into();
        row["others"] = page.others.into();
    }
    for (key, members) in [("read_by", &page.read_by), ("pulled_by", &page.pulled_by)] {
        if !members.is_empty() {
            let mut names: Vec<_> = members.iter().map(crate::ident::name_of).collect();
            names.sort();
            row[key] = names.into();
        }
    }
}

/// Stream complete recipient arrays into anonymous per-row files before exposing a JSON line.
/// Neither the CLI nor the daemon retains a share's lifetime recipient set in RAM.
async fn footer_spools(
    client: &mut IpcClient,
    room: Digest32,
    instance: [u8; 16],
    first: vox_core::node::api::MessageFooter,
) -> Result<(std::fs::File, std::fs::File), AppError> {
    use std::io::{Seek, SeekFrom, Write};
    let mut readers = tempfile::tempfile()?;
    let mut pullers = tempfile::tempfile()?;
    readers.write_all(b"[")?;
    pullers.write_all(b"[")?;
    let (mut read_after, mut pulled_after) = (None, None);
    let (mut reads_done, mut pulls_done) = (false, false);
    let (mut first_read, mut first_pull) = (true, true);
    let entry = first.entry;
    let mut page = first;
    loop {
        if !reads_done {
            for member in page.read_by {
                if !first_read {
                    readers.write_all(b",")?;
                }
                first_read = false;
                serde_json::to_writer(&mut readers, &crate::ident::name_of(&member))
                    .map_err(|e| AppError::Usage(e.to_string()))?;
            }
            if page.read_after.is_some() && page.read_after == read_after {
                return Err(AppError::Usage("reader cursor did not advance".into()));
            }
            read_after = page.read_after;
            reads_done = read_after.is_none();
        }
        if !pulls_done {
            for member in page.pulled_by {
                if !first_pull {
                    pullers.write_all(b",")?;
                }
                first_pull = false;
                serde_json::to_writer(&mut pullers, &crate::ident::name_of(&member))
                    .map_err(|e| AppError::Usage(e.to_string()))?;
            }
            if page.pulled_after.is_some() && page.pulled_after == pulled_after {
                return Err(AppError::Usage(
                    "completed-pull cursor did not advance".into(),
                ));
            }
            pulled_after = page.pulled_after;
            pulls_done = pulled_after.is_none();
        }
        if reads_done && pulls_done {
            break;
        }
        page = footer_page(client, room, instance, entry, read_after, pulled_after).await?;
    }
    readers.write_all(b"]")?;
    pullers.write_all(b"]")?;
    readers.seek(SeekFrom::Start(0))?;
    pullers.seek(SeekFrom::Start(0))?;
    Ok((readers, pullers))
}

/// What was done to `room` (its retention set, its name changed), in the room's order, each with
/// the row it follows (ADR-028 R-1, R-7): from the node's view; none when it does not answer.
async fn write_notices_after(
    client: &mut IpcClient,
    room: Digest32,
    room_key: &str,
    entry: Option<Digest32>,
    revision: &mut Option<u64>,
    out: &mut impl std::io::Write,
) -> Result<(), AppError> {
    use vox_core::node::api::{GovernancePage, GovernanceQuery};
    let mut after = None;
    loop {
        match client
            .request(&Request::GovernancePage {
                channel_id: room,
                query: GovernanceQuery::NoticesAfter {
                    entry,
                    after,
                    revision: *revision,
                },
            })
            .await?
        {
            Frame::GovernancePage {
                page:
                    GovernancePage::NoticesAfter {
                        rows,
                        next,
                        revision: current,
                    },
            } => {
                *revision = Some(current);
                for notice in rows {
                    writeln!(out, "{}", notice_value(room_key, &notice)).map_err(AppError::Io)?;
                }
                match next {
                    Some(next) => after = Some(next),
                    None => return Ok(()),
                }
            }
            Frame::Error { reason } => return Err(AppError::Usage(reason)),
            other => return Err(crate::client::unexpected(&other)),
        }
    }
}

/// A notice as `vox room read --json` gives it, among the rows: its own schema, so a program that
/// reads messages skips it; who did it, by this node's names; and its time in milliseconds.
fn notice_value(room_key: &str, n: &vox_core::node::channel::RoomNotice) -> serde_json::Value {
    serde_json::json!({
        "schema": "vox.room.notice/1",
        "room": room_key,
        "entry_hash": claim::b32(&n.entry_hash),
        "author": claim::b32(&n.author),
        "by": crate::ident::name_of(&n.author),
        "created_millis": n.created_millis,
        "notice": n.what,
    })
}

/// `pulled by <names>`, by this node's names, sorted.
fn pulled_by_line(who: &[Digest32]) -> Option<String> {
    let mut names: Vec<String> = who.iter().map(crate::ident::name_of).collect();
    names.sort();
    (!names.is_empty()).then(|| format!("{}{}", crate::ui::PULLED_BY, names.join(", ")))
}

/// One row as `vox room read` and `tail` print it: `<entry-hash> <author> <text>`, the author
/// by this node's name for it, or its fingerprint when it has none (V210-162).
///
/// **No message can forge a row** (PRD-001 R19). A row starts at the beginning of a line,
/// so a message carrying a newline followed by `<hash> <author> …` would otherwise print a
/// second row attributed to someone else — and agents read this output. Every continuation
/// line is therefore indented with `  | `, which no row begins with, and every other
/// control character (a carriage return, an escape sequence) and the Unicode line and
/// paragraph separators are shown escaped rather than passed on. `--json` needs none of this: each row is one JSON-escaped line.
fn plain_row(r: &vox_core::node::api::MessageRow) -> String {
    // A message whose envelope is held and whose body is still asked for (V030-10).
    if r.owed {
        return format!(
            "{} {} {}",
            id(&r.entry_hash),
            // Named as every other row names its author: by the reader's name (V210-162).
            crate::ident::name_of(&r.author),
            vox_core::node::api::NOT_RECEIVED_YET
        );
    }
    let mut text = String::with_capacity(r.text.len());
    // Characters a reader cannot see, and every other that could break or reorder the row (a
    // carriage return, an escape sequence, U+2028, a bidi override), are shown as escapes,
    // `⟨U+XXXX⟩`, the style the drain and the TUI use (#331). A newline is indented, a tab kept.
    // A structured post is read as the drain and the TUI show it, not as its JSON (#406):
    // `--json` keeps the envelope for programs.
    let said = crate::agent_hook::words(&r.text);
    for c in vox_agentcomms::envelope::reveal_keeping(&said, |c| c == '\n' || c == '\t').chars() {
        match c {
            '\n' => text.push_str("\n  | "),
            c => text.push(c),
        }
    }
    // **Who it is addressed to, as this reader names them** (PRD-001 R15): the wire carries
    // fingerprints, so the raw text alone shows a reader only those. Said on a line of its own,
    // after the text, so the `<entry> <author> <text>` columns are unchanged; a line of the text
    // cannot begin like it, since every further line of the text is behind `  | `.
    let to = crate::agent_hook::addressed(&r.text, crate::ident::me(), crate::ident::names());
    let to = if to.is_empty() {
        String::new()
    } else {
        format!("\n  ({to})")
    };
    // **Its tags, on a line of their own** (#636), after whom it is addressed to, each shown on
    // one line as the sender wrote it.
    let tags = vox_core::node::api::message_tags(&r.text);
    let tags = if tags.is_empty() {
        String::new()
    } else {
        format!("\n  tags: {}", shown_tags(&tags))
    };
    format!(
        "{} {} {}{to}{tags}",
        id(&r.entry_hash),
        crate::ident::name_of(&r.author),
        text
    )
}

/// A message's tags as a person reads them (#636): each on one line, cut, separated by spaces.
pub(crate) fn shown_tags(tags: &[String]) -> String {
    tags.iter()
        .map(|t| {
            vox_agentcomms::envelope::shown(
                t,
                vox_agentcomms::envelope::MAX_TAG + "milestone:".len(),
            )
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Test-only: hold a reply by prefix after its prefix is resolved, before it is posted, while
/// this file exists; write a sibling `.reached` marker first. A proof posts another message
/// during that hold. Absent from packaged builds.
#[cfg(feature = "test-knobs")]
async fn hold_reply_after_resolving() -> Result<(), AppError> {
    let Some(hold) = std::env::var_os("VOX_TEST_REPLY_PREFIX_HOLD_FILE").filter(|p| !p.is_empty())
    else {
        return Ok(());
    };
    let hold = std::path::PathBuf::from(hold);
    let reached = hold.with_extension("reached");
    std::fs::write(&reached, b"reached").map_err(|error| {
        AppError::Usage(format!(
            "reply-prefix proof could not mark {}: {error}",
            reached.display()
        ))
    })?;
    while hold.exists() {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    Ok(())
}

/// Test-only: the room's display token, which moves when a message arrives.
#[cfg(feature = "test-knobs")]
async fn display_revision(client: &mut IpcClient, cid: Digest32) -> Result<Digest32, AppError> {
    match client
        .request(&Request::RoomDisplayRevision { channel_id: cid })
        .await?
    {
        Frame::RoomDisplayRevision { revision } => Ok(revision),
        Frame::Error { reason } => Err(AppError::Usage(reason)),
        other => Err(crate::client::unexpected(&other)),
    }
}

/// Resolve a shortened reply selector among the messages this node can read now. Exact hashes
/// keep the direct lookup path; the node resolves a prefix in one request, from one snapshot,
/// and every match is named when it is ambiguous.
async fn reply_entry(
    client: &mut IpcClient,
    cid: Digest32,
    typed: &str,
) -> Result<String, AppError> {
    let prefix = typed.trim().to_ascii_lowercase();
    if prefix.len() == B32_DIGEST_LEN {
        return Ok(prefix);
    }
    if prefix.is_empty()
        || prefix.len() > B32_DIGEST_LEN
        || !prefix
            .bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
    {
        return Err(AppError::Usage(format!(
            "cannot reply to {typed}: expected an entry hash or its unique base32 prefix"
        )));
    }
    #[cfg(feature = "test-knobs")]
    let fenced = if vox_core::node::mp11_mutant(
        "VOX_MUTANT_PREFIX_REFUSES_ARRIVALS",
        "a reply by prefix is refused when a message arrives before it is posted",
    ) {
        Some(display_revision(client, cid).await?)
    } else {
        None
    };
    let found: Vec<String> = match history_waiting(
        client,
        cid,
        &Request::EntryPrefix {
            channel_id: cid,
            prefix,
        },
    )
    .await?
    {
        Frame::Order { entries, .. } => entries.iter().map(|(hash, _)| b32_encode(hash)).collect(),
        Frame::Error { reason } => return Err(AppError::Usage(reason)),
        other => return Err(crate::client::unexpected(&other)),
    };
    match found.as_slice() {
        [] => Err(AppError::Usage(format!(
            "cannot reply to {typed}: no message printed by room read matches that entry prefix; nothing was posted"
        ))),
        [one] => {
            #[cfg(feature = "test-knobs")]
            {
                hold_reply_after_resolving().await?;
                if let Some(before) = fenced {
                    if display_revision(client, cid).await? != before {
                        return Err(AppError::Usage(
                            "cannot resolve reply prefix: the room changed while its entries were read; read the room and retry"
                                .into(),
                        ));
                    }
                }
            }
            Ok(one.clone())
        }
        many => Err(AppError::Usage(format!(
            "cannot reply to {typed}: entry prefix is ambiguous; it matches {}{}; use more characters",
            many[..many.len().min(vox_core::node::ipc::PREFIX_MATCHES)].join(", "),
            if many.len() > vox_core::node::ipc::PREFIX_MATCHES { " and more" } else { "" }
        ))),
    }
}

/// What a post answers, its hop budget, its known thread root and what the poster is told of it,
/// by the rule `vox room post` and `vox share` follow (ADR-020 §9, V210-121): `re` if given, else
/// the one message that woke `session` and that it has not replied to; and that parent's budget
/// less one.
///
/// # Errors
/// An urgent post from a session woken by several messages it has not replied to names none of
/// them, or the node cannot answer. An unavailable parent leaves the root unknown: callers must
/// use `reply_thread` before a new post, after checking for an existing operation retry.
pub(crate) async fn answers(
    client: &mut IpcClient,
    cid: Digest32,
    paths: &Paths,
    session: Option<&str>,
    re: Option<&str>,
    urgent: bool,
) -> Result<(Option<String>, Option<u32>, Option<String>, Vec<String>), AppError> {
    let mut notes = Vec::new();
    // **A woken session's post answers what woke it** (V210-121). With no `--re` it started a
    // chain of its own at a fresh hop budget, and two agents answering each other urgently that
    // way woke each other for ever. When exactly one wake is open, that is the reply; with
    // several, an urgent post must say which.
    let re = match (re, session) {
        (Some(re), _) => Some(reply_entry(client, cid, re).await?),
        (None, None) => None,
        (None, Some(session)) => {
            let open = open_wakes(client, cid, paths, session).await?;
            match &open[..] {
                [] => None,
                [only] => {
                    notes.push(format!(
                        "replying to {} (the message that woke this session); pass --re to \
                         answer another",
                        &only[..12.min(only.len())]
                    ));
                    Some(only.clone())
                }
                several if urgent => {
                    return Err(AppError::Usage(format!(
                        "refusing an urgent message with no --re from session {session}: it was \
                         woken by {} messages it has not answered ({}). Pass --re <entry> to say \
                         which one this answers.",
                        several.len(),
                        several.join(", ")
                    )));
                }
                _ => None,
            }
        }
    };
    // **A reply spends a hop** (ADR-020 §9): what it may still travel is its parent's budget
    // less one. Its parents are fetched by entry hash (V210-120), not by reading the room.
    let (hops_of_reply, thread) = match &re {
        Some(re) => {
            let chain = coord::reply_chain(client, cid, re).await?;
            let thread = vox_agentcomms::envelope::reply_thread_by(re, |h| {
                let hash = vox_core::node::link::b32_decode(h.trim(), "re").ok()?;
                chain
                    .iter()
                    .find(|r| r.entry_hash == hash)
                    .map(|r| r.text.clone())
            });
            (Some(crate::wake::reply_hops(re, &chain)), thread)
        }
        None => (None, None),
    };
    // **The bound, said where it stops a wake** (ADR-020 §9.3): a session's reply with no hops
    // left is offered to nobody.
    if session.is_some() && hops_of_reply == Some(0) {
        notes.push(format!(
            "this reply has no hops left (each reply spends one of its conversation's {}, \
             ADR-020 §9), so Vox tells nobody of it: each addressee reads it at its next turn. If \
             it needs an answer sooner, ask the person you work for.",
            vox_agentcomms::envelope::DEFAULT_HOPS
        ));
    }
    Ok((re, hops_of_reply, thread, notes))
}

/// The messages that woke `session` in room `cid` and that it has not replied to, oldest first
/// (ADR-020 §9.4, V210-121): the sources of the notices its own prompt hook admitted, as the
/// node's attention ledger keeps them, that the room still holds. A session is woken only in the
/// room it works in.
///
/// # Errors
/// The node cannot answer.
async fn open_wakes(
    client: &mut IpcClient,
    cid: Digest32,
    paths: &Paths,
    session: &str,
) -> Result<Vec<String>, AppError> {
    // Only an interactive session registered in this room is ever woken here (the daemon's own
    // selection, `node_tasks`), and only while its Session is open.
    let room = b32_encode(&cid);
    if !crate::wake::registration(paths, session).is_some_and(|registered| {
        registered.interactive && registered.room.as_deref() == Some(room.as_str())
    }) {
        return Ok(Vec::new());
    }
    let owner = client
        .me()
        .ok_or_else(|| AppError::Usage("the node did not say who it is".into()))?;
    let at = crate::client::one_shot(paths)?;
    let woke = match vox_core::node::attention::local(
        &at,
        owner,
        cid,
        None,
        vox_core::node::attention::Operation::Resolve {
            session: session.to_owned(),
        },
    )
    .await
    {
        Ok(vox_core::node::attention::Reply::Resolved { woke, .. }) => woke,
        Err(reason) if reason == "the selected Session is no longer open" => return Ok(Vec::new()),
        Err(reason) => return Err(AppError::Usage(reason)),
        Ok(_) => {
            return Err(AppError::Usage(
                "unexpected attention answer for the posting session".into(),
            ))
        }
    };
    if woke.is_empty() {
        return Ok(Vec::new());
    }
    let held = coord::find(client, cid, &woke).await?;
    Ok(woke
        .iter()
        .filter(|hash| held.iter().any(|row| row.entry_hash == **hash))
        .map(b32_encode)
        .collect())
}

/// Inherit only the canonical starting message's tags, even when a reply answers another reply.
/// A missing root cannot supply tags. This does not infer a root from an unavailable parent.
pub(crate) async fn reply_tags(
    client: &mut IpcClient,
    cid: Digest32,
    thread: Option<&str>,
    tags: &[String],
) -> Result<Vec<String>, AppError> {
    let Some(root) = thread.and_then(|h| b32_decode(h.trim(), "thread").ok()) else {
        return Ok(tags.to_vec());
    };
    let found = coord::find(client, cid, &[root]).await?;
    let Some(starting) = found.iter().find(|r| r.entry_hash == root && !r.owed) else {
        return Ok(tags.to_vec());
    };
    vox_agentcomms::envelope::inherit_thread_tags(tags, &starting.text).map_err(AppError::Usage)
}

/// What `vox room read --tag` filters a room by (#636): the tags every message shown carries,
/// and the member whose messages alone are shown, as typed. No tags, no filter.
#[derive(Debug, Clone, Default)]
pub struct Tagged {
    /// `--tag`, each `task:`, `project:` or `milestone:` and a value.
    pub tags: Vec<String>,
    /// `--from`: your name for a member, or its fingerprint.
    pub from: Option<String>,
}

/// One request of a room's saved history, waiting while the room refreshes it (just after a
/// retention change or a join, one projection turn). A "not yet" is asked again by whoever was
/// told it (ADR-052 RG-4): at the client's cadence, saying once what it waits for, and giving
/// the refusal unchanged at the client's start patience, as a command does for a preparing room.
async fn history_waiting(
    client: &mut IpcClient,
    channel_id: Digest32,
    request: &Request,
) -> Result<Frame, vox_core::error::Error> {
    let mut waiting_since: Option<std::time::Instant> = None;
    loop {
        let frame = client.request(request).await?;
        let refreshing = matches!(&frame, Frame::Error { reason }
            if reason.contains(vox_core::node::api::HISTORY_REFRESHING));
        if !refreshing
            || refresh_wait_off()
            || waiting_since
                .is_some_and(|began| began.elapsed() >= crate::daemon_client::START_WITHIN)
        {
            return Ok(frame);
        }
        if waiting_since.is_none() {
            waiting_since = Some(std::time::Instant::now());
            eprintln!(
                "vox: waiting for room {} to finish refreshing its saved history",
                id(&channel_id)
            );
        }
        tokio::time::sleep(crate::daemon_client::NODE_WAIT_POLL).await;
    }
}

/// `test-knobs` mutant: a read refused while its room refreshes is not waited for.
fn refresh_wait_off() -> bool {
    #[cfg(feature = "test-knobs")]
    if std::env::var_os("VOX_TEST_REFRESH_WAIT_MUTANT").is_some() {
        eprintln!("test-knobs: refresh wait mutant engaged: the refused read is not waited for");
        return true;
    }
    false
}

/// The rows a read shows: those after `since`, at most `limit` (0 for all), or with `tagged`'s
/// tags the room's messages carrying them all, from the node's index (#636). `None` when the
/// cursor is not in the room.
async fn rows_of(
    client: &mut IpcClient,
    channel_id: Digest32,
    since: Option<coord::Since>,
    before: Option<Digest32>,
    limit: usize,
    tagged: &Tagged,
) -> Result<Option<Vec<vox_core::node::api::MessageRow>>, AppError> {
    if tagged.tags.is_empty() {
        let Some(since) = since else {
            let page = Request::RoomPage {
                channel_id,
                before,
                limit: limit as u64,
            };
            return match history_waiting(client, channel_id, &page).await? {
                vox_core::node::ipc::Frame::RoomPage {
                    rows,
                    older,
                    provisional,
                } => {
                    if provisional {
                        // The room's governance fold was behind what this node has received
                        // (ADR-037 R3): a control entry it holds is not folded yet, so this
                        // page may still be re-ordered or withdrawn. Said before the rows.
                        eprintln!(
                            "note: this room is still folding its control entries; this page is provisional"
                        );
                    }
                    if let Some(first) = rows.first().filter(|_| older > 0) {
                        eprintln!(
                            "{older} older messages not shown: {}",
                            vox_text::shell::node_command(
                                &[
                                    "vox",
                                    "room",
                                    "read",
                                    &id(&channel_id),
                                    "--before",
                                    &id(&first.entry_hash)
                                ],
                                client
                                    .node_name()
                                    .ok_or_else(|| AppError::Usage(
                                        "the room reader has no acting node".into()
                                    ))?
                                    .as_str()
                            )
                        );
                    }
                    Ok(Some(rows))
                }
                vox_core::node::ipc::Frame::Error { reason } => Err(AppError::Usage(reason)),
                other => Err(crate::client::unexpected(&other)),
            };
        };
        let limit = if limit == 0 {
            vox_core::node::ipc::SESSION_PAGE_ROWS
        } else {
            limit.min(vox_core::node::ipc::SESSION_PAGE_ROWS)
        };
        let Some(feed) = coord::feed(client, channel_id, since, limit).await? else {
            return Ok(None);
        };
        // The next page continues from a position, the last row's arrival in this saved room:
        // never from its hash, which moves when a message comes back (ADR-053 MP-11).
        if let Some(last) = feed.rows.last().filter(|_| feed.rows.len() == limit) {
            eprintln!(
                "For the next page: {}",
                vox_text::shell::node_command(
                    &[
                        "vox",
                        "room",
                        "read",
                        &id(&channel_id),
                        "--since",
                        &coord::Since::At(feed.after(last)).text()
                    ],
                    client
                        .node_name()
                        .ok_or_else(|| AppError::Usage(
                            "the room reader has no acting node".into()
                        ))?
                        .as_str()
                )
            );
        }
        return Ok(Some(feed.rows));
    }
    if let Some(bad) = tagged
        .tags
        .iter()
        .find(|t| !vox_agentcomms::envelope::is_valid_tag(t))
    {
        return Err(AppError::Usage(format!(
            "--tag {} is not a tag: use task:, project: or milestone: and a value, as \
             `vox room read --json` shows a message's tags",
            vox_agentcomms::envelope::shown(bad, vox_agentcomms::envelope::SHOWN_NAME)
        )));
    }
    if tagged.tags.len() > vox_agentcomms::envelope::MAX_TAGS {
        return Err(AppError::Usage(format!(
            "at most {} --tag: no message carries more",
            vox_agentcomms::envelope::MAX_TAGS
        )));
    }
    let from = match &tagged.from {
        None => None,
        // `you`, as a read names this node's own messages.
        Some(w) if w.trim() == crate::ident::YOU => Some(
            client
                .me()
                .ok_or_else(|| AppError::Usage("the node did not say who it is".into()))?,
        ),
        Some(w) => {
            let members = members_of(client, channel_id).await?;
            Some(
                crate::ident::resolve_member(w, &members, crate::ident::names())
                    .map_err(|e| AppError::Usage(format!("refusing --from: {e}")))?,
            )
        }
    };
    match client
        .read_tagged(channel_id, &tagged.tags, from)
        .await
        .map_err(|e| AppError::Usage(e.to_string()))?
    {
        Frame::Rows { mut rows } => {
            if limit > 0 {
                rows.truncate(limit);
            }
            Ok(Some(rows))
        }
        // A node from before tags does not know the request: said as what to do.
        Frame::Error { reason }
            if reason == vox_core::error::Error::UnknownIpcRequest.to_string() =>
        {
            Err(AppError::Usage(
                "--tag: this node runs a vox from before tags, which cannot read a room by tag; \
                 update it (`vox update`) and restart it"
                    .into(),
            ))
        }
        Frame::Error { reason } => Err(AppError::Usage(format!("--tag: {reason}"))),
        other => Err(crate::client::unexpected(&other)),
    }
}

fn history_id(bytes: &[u8; 16]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn parse_history_id(text: &str) -> Result<[u8; 16], AppError> {
    if text.len() != 32 || !text.is_ascii() {
        return Err(AppError::Usage(
            "History instance/request must contain exactly 32 hex digits.".into(),
        ));
    }
    let mut value = [0u8; 16];
    for (i, byte) in value.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16)
            .map_err(|_| AppError::Usage("History instance/request is not hexadecimal.".into()))?;
    }
    Ok(value)
}

async fn history_exchange(
    client: &mut IpcClient,
    channel_id: Digest32,
    instance: [u8; 16],
    action: vox_core::node::api::HistoryDemandAction,
) -> Result<vox_core::node::api::HistoryDemandStatus, AppError> {
    match client
        .request(&Request::HistoryDemand {
            channel_id,
            instance,
            action,
        })
        .await?
    {
        Frame::HistoryDemand { status }
            if status.room == channel_id && status.instance == instance =>
        {
            Ok(status)
        }
        Frame::Error { reason } => Err(AppError::Usage(reason)),
        other => Err(crate::client::unexpected(&other)),
    }
}

#[allow(clippy::too_many_arguments)] // Existing history command selectors share one dispatch.
async fn request_history(
    client: &mut IpcClient,
    channel_id: Digest32,
    instance: [u8; 16],
    action: &str,
    before: Option<Digest32>,
    saved_request: Option<[u8; 16]>,
    private_peer: Option<Digest32>,
    private_author: Option<Digest32>,
    gap: Option<[u8; 16]>,
) -> Result<vox_core::node::api::HistoryDemandStatus, AppError> {
    use vox_core::node::api::{
        HistoryDemandAction as Action, HistoryDemandPhase as Phase, PrivateHistorySelection,
    };
    let chosen = match action {
        "newest" => Action::Newest,
        "private-recover" => Action::PrivateRecover {
            peer: private_peer.ok_or_else(|| {
                AppError::Usage(
                    "--history private-recover requires --history-peer FINGERPRINT".into(),
                )
            })?,
            selection: match (private_author, before) {
                (Some(author), Some(entry)) => Some(PrivateHistorySelection::Before { author, entry }),
                (None, None) => None,
                _ => return Err(AppError::Usage(
                    "--history private-recover requires --history-author AUTHOR and --before ENTRY together.".into(),
                )),
            },
        },
        "recover-session-gap" => Action::RecoverSessionGap {
            selector: gap.ok_or_else(|| {
                AppError::Usage(
                    "--history recover-session-gap requires --history-gap SELECTOR".into(),
                )
            })?,
        },
        "acknowledge-session-gap" => Action::AcknowledgeSessionGap {
            selector: gap.ok_or_else(|| {
                AppError::Usage(
                    "--history acknowledge-session-gap requires --history-gap SELECTOR".into(),
                )
            })?,
        },
        "older" => Action::Older {
            before: before
                .ok_or_else(|| AppError::Usage("--history older requires --before ENTRY".into()))?,
        },
        "status" => Action::Status,
        "resume" | "cancel" => {
            if let Some(request) = saved_request {
                return history_exchange(
                    client,
                    channel_id,
                    instance,
                    if action == "resume" {
                        Action::Resume { request }
                    } else {
                        Action::Cancel { request }
                    },
                )
                .await;
            }
            let mut current =
                history_exchange(client, channel_id, instance, Action::Status).await?;
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
            while current.phase == Phase::Preparing && tokio::time::Instant::now() < deadline {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                current = history_exchange(client, channel_id, instance, Action::Status).await?;
            }
            let request = current.request.ok_or_else(|| {
                AppError::Usage(format!("No saved request is ready: {}", current.detail))
            })?;
            if action == "resume" {
                Action::Resume { request }
            } else {
                Action::Cancel { request }
            }
        }
        _ => return Err(AppError::Usage("Unknown history action".into())),
    };
    history_exchange(client, channel_id, instance, chosen).await
}

/// `vox room read` — the room's messages, optionally only what follows a cursor.
///
/// Each line is `<entry-hash> <author> <text>`; with `--json`, one
/// `vox.room.row/1` object per line. The entry hash **is** the cursor. With `--notices` too, what
/// was done to the room, as `vox.room.notice/1` objects among them.
///
/// # Errors
/// If the node cannot be reached, the room is unknown, or the cursor is not in it.
#[allow(clippy::too_many_arguments)]
pub async fn read(
    paths: &Paths,
    room: &str,
    since: Option<&str>,
    before: Option<&str>,
    limit: u64,
    json: bool,
    only_late: bool,
    with_notices: bool,
    unread: bool,
    history: Option<&str>,
    history_instance: Option<&str>,
    history_request: Option<&str>,
    history_peer: Option<&str>,
    history_author: Option<&str>,
    history_gap: Option<&str>,
    tagged: &Tagged,
) -> Result<(), AppError> {
    let retained_instance = history_instance.map(parse_history_id).transpose()?;
    let retained_request = history_request.map(parse_history_id).transpose()?;
    let private_peer = history_peer.map(parse_cursor).transpose()?;
    let private_author = history_author.map(parse_cursor).transpose()?;
    let gap = history_gap.map(|text| vox_core::node::api::parse_session_gap_selector(text)
        .ok_or_else(|| AppError::Usage("--history-gap requires the exact lowercase 32-hex-digit selector from the Session notice".into())))
        .transpose()?;
    let gap_action = matches!(
        history,
        Some("recover-session-gap" | "acknowledge-session-gap")
    );
    if gap_action != gap.is_some() {
        return Err(AppError::Usage("Session gap actions require --history-gap SELECTOR; this selector is only for those actions.".into()));
    }
    if (private_peer.is_some() || private_author.is_some()) && history != Some("private-recover") {
        return Err(AppError::Usage(
            "Private history selectors require --history private-recover.".into(),
        ));
    }
    if history == Some("private-recover") {
        if private_peer.is_none() {
            return Err(AppError::Usage(
                "--history private-recover requires --history-peer FINGERPRINT.".into(),
            ));
        }
        if private_author.is_some() != before.is_some() {
            return Err(AppError::Usage(
                "--history private-recover requires --history-author AUTHOR and --before ENTRY together.".into(),
            ));
        }
    }
    if retained_instance.is_some() && !matches!(history, Some("status" | "cancel" | "resume")) {
        return Err(AppError::Usage(
            "A retained instance is only for history status, cancel or resume.".into(),
        ));
    }
    if retained_instance.is_some()
        && matches!(history, Some("cancel" | "resume"))
        && retained_request.is_none()
    {
        return Err(AppError::Usage(
            "A retained instance requires its exact --history-request for cancel or resume.".into(),
        ));
    }
    let (mut client, channel_id, room_key) = if retained_instance.is_some() {
        let cid = parse_cursor(room)?;
        (attach(paths).await?, cid, id(&cid))
    } else {
        open_room(paths, room).await?
    };
    let footer_instance = match retained_instance {
        Some(instance) => instance,
        None => footer_instance(&mut client, channel_id).await?,
    };
    if let Some(notice) = older_gap_notice(&mut client, channel_id).await {
        eprintln!("vox: {notice}");
    }
    let since = match since {
        None => None,
        Some(s) => Some(parse_since(s)?),
    };
    let before = before.map(parse_cursor).transpose()?;
    if let Some(action) = history {
        match request_history(
            &mut client,
            channel_id,
            footer_instance,
            action,
            before,
            retained_request,
            private_peer,
            private_author,
            gap,
        )
        .await
        {
            Ok(state) => {
                if matches!(
                    action,
                    "status"
                        | "cancel"
                        | "resume"
                        | "private-recover"
                        | "recover-session-gap"
                        | "acknowledge-session-gap"
                ) {
                    if json {
                        println!(
                            "{}",
                            serde_json::json!({"schema":"vox.room.history/1", "instance": history_id(&state.instance), "request":state.request.as_ref().map(history_id), "status":state})
                        );
                    } else {
                        println!("history {:?}: {}", state.phase, state.detail);
                        println!("saved instance: {}", history_id(&state.instance));
                        if let Some(request) = &state.request {
                            println!("saved request: {}", history_id(request));
                        }
                    }
                    return Ok(());
                }
                eprintln!("vox: history {:?}: {}", state.phase, state.detail);
            }
            Err(error) => {
                // Failed peer requests leave cached messages intact; explicit recovery still reports failure.
                if matches!(
                    action,
                    "status"
                        | "cancel"
                        | "resume"
                        | "private-recover"
                        | "recover-session-gap"
                        | "acknowledge-session-gap"
                ) {
                    return Err(error);
                }
                eprintln!("vox: history request unavailable: {error}; showing cached messages");
            }
        }
    }
    if !json {
        // No further than `--limit` (V210-120): a limit was applied only after every row past
        // the cursor had been read. `--late` filters, so it reads on and keeps `--limit` of those.
        let take = usize::try_from(limit).unwrap_or(usize::MAX);
        let read = if only_late { 0 } else { take };
        let Some(rows) = (if unread {
            match client.request(&Request::Unread { channel_id }).await? {
                Frame::Rows { rows } => Some(rows),
                Frame::Error { reason } => return Err(AppError::Usage(reason)),
                other => {
                    return Err(AppError::Usage(format!(
                        "the node did not return unread messages: {other:?}"
                    )))
                }
            }
        } else {
            rows_of(&mut client, channel_id, since, before, read, tagged).await?
        }) else {
            return Err(AppError::Usage(format!(
                "cursor {} is not in this room's timeline",
                since.map(|c| c.text()).unwrap_or_default()
            )));
        };
        let held_back = equivocations_in(paths, &channel_id).await;
        let mut out = std::io::stdout().lock();
        // **A member held back for equivocating is said first** (V210-63), named as the rows
        // below name it. `vox status --json` carries the same, in full, for agents.
        for (author, seq) in &held_back {
            let _ = writeln!(
                out,
                "! {}",
                crate::ident::equivocation_notice(&crate::ident::name_of(author), *seq)
            );
        }
        let take = if take == 0 { usize::MAX } else { take };
        // An address in a message, readable in this node's names (ADR-028 S-1a); `--json` keeps
        // the canonical form a program copies (S-1). A Session's opening and end are not the
        // room's conversation (ADR-029 CL-2): `vox room sessions` lists Sessions; `--json` keeps
        // every row for programs.
        let names = names_in(&mut client).await;
        let mut selected = rows
            .iter()
            .filter(|r| r.late || !only_late)
            .filter(|r| !crate::agent_hook::is_session_record(r))
            .take(take);
        loop {
            let chunk: Vec<_> = selected.by_ref().take(128).collect();
            if chunk.is_empty() {
                break;
            }
            let mut footers = footer_first(
                &mut client,
                channel_id,
                footer_instance,
                chunk.iter().map(|row| (row.entry_hash, row.author)),
            )
            .await?;
            for r in chunk {
                let text = plain_row(r);
                let mut selected_names = names.clone();
                for (room, host, selector) in vox_core::node::resolver::canonical_services(&text) {
                    match client
                        .request(&Request::GovernancePage {
                            channel_id: room,
                            query: vox_core::node::api::GovernanceQuery::Service { host, selector },
                        })
                        .await?
                    {
                        Frame::GovernancePage {
                            page:
                                vox_core::node::api::GovernancePage::Service {
                                    share: Some(share), ..
                                },
                        } => selected_names.add_share(room, share.host, &share.name, share.udp),
                        Frame::GovernancePage {
                            page: vox_core::node::api::GovernancePage::Service { share: None, .. },
                        } => {}
                        Frame::Error { reason } => return Err(AppError::Usage(reason)),
                        other => return Err(crate::client::unexpected(&other)),
                    }
                }
                let _ = writeln!(out, "{}", selected_names.readable_in(&text));
                // Under a share this node sent, who has pulled it whole (ADR-028 F-7).
                if let Some(mut page) = footers.remove(&r.entry_hash) {
                    loop {
                        if let Some(line) = pulled_by_line(&page.pulled_by) {
                            let _ = writeln!(out, "  {line}");
                        }
                        let Some(after) = page.pulled_after else {
                            break;
                        };
                        page = footer_page(
                            &mut client,
                            channel_id,
                            footer_instance,
                            r.entry_hash,
                            None,
                            Some(after),
                        )
                        .await?;
                        if page.pulled_after == Some(after) {
                            return Err(AppError::Usage(
                                "completed-pull cursor did not advance".into(),
                            ));
                        }
                    }
                }
            }
        }
        return Ok(());
    }
    // Only the rows asked for, and only the operations they carry (V210-120). An operation's
    // verdict needs its whole group, and an entry after the cursor may repeat, or conflict with,
    // one before it: so each shown row's group is read by its id, from the node's index, rather
    // than the whole room on every call. `--late` filters, so it reads on and keeps `--limit` of
    // those.
    let take = usize::try_from(limit).unwrap_or(usize::MAX);
    let read = if only_late { 0 } else { take };
    let Some(shown) = (if unread {
        match client.request(&Request::Unread { channel_id }).await? {
            Frame::Rows { rows } => Some(rows),
            Frame::Error { reason } => return Err(AppError::Usage(reason)),
            other => {
                return Err(AppError::Usage(format!(
                    "the node did not return unread messages: {other:?}"
                )))
            }
        }
    } else {
        rows_of(&mut client, channel_id, since, before, read, tagged).await?
    }) else {
        return Err(AppError::Usage(format!(
            "cursor {} is not in this room's timeline",
            since.map(|c| c.text()).unwrap_or_default()
        )));
    };
    let take = if take == 0 { usize::MAX } else { take };
    let shown: Vec<_> = shown
        .into_iter()
        .filter(|r| r.late || !only_late)
        .take(take)
        .collect();
    let mut ids: Vec<String> = shown
        .iter()
        .filter_map(|r| Envelope::parse(&r.text).ok())
        .filter_map(|e| vox_agentcomms::ops::op_of(&e).map(str::to_owned))
        .collect();
    ids.sort();
    ids.dedup();
    let group = coord::structured(&mut client, channel_id, &[], &ids).await?;
    let ops = coord::index_of(&coord::posted_of(&group));
    // Asked for (`--notices`), what was done to the room, each right after the row it follows in
    // the room's order (a notice before every row only when reading from the start; one after a
    // row not read here is not this page's).
    let mut notice_revision = None;
    let mut out = std::io::stdout().lock();
    if with_notices && since.is_none() {
        write_notices_after(
            &mut client,
            channel_id,
            &room_key,
            None,
            &mut notice_revision,
            &mut out,
        )
        .await?;
    }
    for chunk in shown.chunks(128) {
        let mut footers = footer_first(
            &mut client,
            channel_id,
            footer_instance,
            chunk.iter().map(|row| (row.entry_hash, row.author)),
        )
        .await?;
        for r in chunk {
            let mut row = row_value(&room_key, r, &ops, None);
            let first = footers.remove(&r.entry_hash);
            if let Some(page) = first.filter(|page| page.present) {
                footer_fields(&mut row, &page);
                if page.read_after.is_none() && page.pulled_after.is_none() {
                    writeln!(out, "{row}")?;
                } else {
                    let (mut readers, mut pullers) =
                        footer_spools(&mut client, channel_id, footer_instance, page).await?;
                    // Complete arrays are disk-spooled first; no IPC call can split this output line.
                    if let Some(object) = row.as_object_mut() {
                        object.remove("read_by");
                        object.remove("pulled_by");
                    }
                    let text = row.to_string();
                    write!(out, "{}", text.strip_suffix('}').unwrap_or(&text))?;
                    if readers.metadata()?.len() > 2 {
                        write!(out, ",\"read_by\":")?;
                        std::io::copy(&mut readers, &mut out)?;
                    }
                    if pullers.metadata()?.len() > 2 {
                        write!(out, ",\"pulled_by\":")?;
                        std::io::copy(&mut pullers, &mut out)?;
                    }
                    writeln!(out, "}}")?;
                }
            } else {
                writeln!(out, "{row}")?;
            }
            if with_notices && !r.owed {
                write_notices_after(
                    &mut client,
                    channel_id,
                    &room_key,
                    Some(r.entry_hash),
                    &mut notice_revision,
                    &mut out,
                )
                .await?;
            }
        }
    }
    Ok(())
}

/// The services of the tunnels open to or from `member`, each with its count (`22 ×2`), from
/// `vox status`. Empty when the node does not say.
async fn tunnels_to(paths: &Paths, member: &Digest32) -> Vec<String> {
    let Ok(at) = crate::client::one_shot(paths) else {
        return Vec::new();
    };
    let Ok(json) = vox_core::node::status::request(&at).await else {
        return Vec::new();
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&json) else {
        return Vec::new();
    };
    let member = vox_core::node::link::b32_encode(member);
    let mut counts: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for t in v
        .get("tunnels")
        .and_then(|t| t.as_array())
        .into_iter()
        .flatten()
        .filter(|t| t.get("peer").and_then(|p| p.as_str()) == Some(member.as_str()))
    {
        let service = t.get("service").and_then(|s| s.as_str()).unwrap_or("?");
        *counts.entry(service.to_owned()).or_default() += 1;
    }
    counts
        .into_iter()
        .map(|(s, n)| if n == 1 { s } else { format!("{s} ×{n}") })
        .collect()
}

/// The members the node holds back for equivocating in `room` (V210-63), from `vox status`.
/// Empty when the node does not say: the rows are still worth printing.
async fn equivocations_in(paths: &Paths, room: &Digest32) -> Vec<(Digest32, u64)> {
    let Ok(at) = crate::client::one_shot(paths) else {
        return Vec::new();
    };
    let Ok(json) = vox_core::node::status::request(&at).await else {
        return Vec::new();
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&json) else {
        return Vec::new();
    };
    let room = vox_core::node::link::b32_encode(room);
    v["equivocations"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|e| e["room"].as_str() == Some(room.as_str()))
        .filter_map(|e| {
            let author =
                vox_core::node::link::b32_decode(e["author"].as_str()?, "equivocating author")
                    .ok()?;
            Some((author, e["position"].as_u64()?))
        })
        .collect()
}

/// `vox room read --hashes` — every entry the node holds for the room, one per line as
/// `<entry-hash> <display-ms>`, in display order. The display time is fixed when this node
/// first publishes the entry's header: its signed time, no later than ten minutes past this
/// node's first sight of it, then lifted to just past any entry it names in `seen` that this
/// node had already published. It is never moved by what arrives afterwards.
///
/// The timeline shows only rows this node can decrypt, so two members' timelines can
/// differ for reasons that have nothing to do with order: one holds a key the other
/// does not yet. This is the sequence underneath both. Members agree on it except where an
/// entry was signed more than ten minutes ahead of when one of them first saw it, or names an
/// entry one of them had already published when it arrived and another had not.
pub async fn order(paths: &Paths, room: &str) -> Result<(), AppError> {
    let mut client = attach(paths).await?;
    let channel_id = room_of(&mut client, room).await?;
    let mut after = None;
    let mut revision = None;
    loop {
        match history_waiting(
            &mut client,
            channel_id,
            &Request::Order {
                channel_id,
                after,
                revision,
            },
        )
        .await
        {
            Ok(Frame::Order {
                entries,
                next,
                revision: current,
            }) => {
                {
                    let mut out = std::io::stdout().lock();
                    for (h, clock) in entries {
                        let _ = writeln!(out, "{} {clock}", id(&h));
                    }
                }
                let Some(next) = next else { return Ok(()) };
                if after.is_some_and(|prior| next <= prior) {
                    return Err(AppError::Usage("room order page did not advance".into()));
                }
                after = Some(next);
                revision = Some(current);
            }
            Ok(Frame::Error { reason }) => return Err(AppError::Usage(reason)),
            Ok(other) => return Err(crate::client::unexpected(&other)),
            Err(e) => return Err(AppError::Usage(e.to_string())),
        }
    }
}

/// `vox room roster` — who is in the room.
///
/// # Errors
/// If the node cannot be reached or the room is unknown.
pub async fn roster(paths: &Paths, room: &str) -> Result<(), AppError> {
    let mut client = attach(paths).await?;
    let channel_id = room_of(&mut client, room).await?;
    match client.request(&Request::Roster { channel_id }).await {
        Ok(Frame::Members { members }) => {
            let presented = client.presented_names().await.unwrap_or_default();
            // A keyring that cannot be read now is not known, never empty: no member is then
            // marked as outside it.
            let trusted = match client.trusted_now("").await {
                Ok(Frame::Trusted { entries }) => Some(crate::ident::names_of(entries)),
                _ => None,
            };
            let shown = crate::ident::display_names(
                crate::ident::Keyring::of(trusted.as_deref()),
                &presented,
            );
            for m in members {
                println!("{}", id(&m));
                if let Some((_, name)) = shown.iter().find(|(fp, _)| *fp == m) {
                    eprintln!("vox: {} {name}", id(&m));
                }
                if let Some((_, name)) = presented.iter().find(|(fp, _)| *fp == m) {
                    eprintln!("vox: {} Name it presents: {name}", id(&m));
                }
            }
            // What is to be said of a member about this node's key (ADR-030 D-5, W-4): that it
            // waits, and why, or that the member runs an older Vox. Said beside the list, on
            // stderr, so the list stays one member a line.
            if let Ok(Frame::KeyWaits { waits }) =
                client.request(&Request::KeyWaits { channel_id }).await
            {
                for (m, said) in waits {
                    eprintln!("vox: {} {said}", id(&m));
                }
            }
            Ok(())
        }
        Ok(Frame::Error { reason }) => Err(AppError::Usage(reason)),
        Ok(other) => Err(crate::client::unexpected(&other)),
        Err(e) => Err(AppError::Usage(e.to_string())),
    }
}

/// `vox room sessions` — the room's Sessions (ADR-029 SE-3, SE-5): open ones first, then the
/// ended ones apart, each labelled as every client labels it
/// ([`vox_agentcomms::envelope::session_label`]): this node's name for the session's node, the
/// session's name and its short id. With `--json`, one object per Session.
///
/// # Errors
/// If the node cannot be reached, or the room is unknown or not open.
pub async fn sessions(paths: &Paths, room: &str, json: bool) -> Result<(), AppError> {
    let mut client = attach(paths).await?;
    let channel_id = room_of(&mut client, room).await?;
    crate::ident::load_names(&mut client).await;
    let mut stamp = vox_core::node::sessions::selection::revision(&mut client, channel_id)
        .await
        .map_err(AppError::Usage)?;
    let label = |s: &vox_core::node::sessions::SessionRow| {
        vox_agentcomms::envelope::session_label(
            &crate::ident::name_of(&s.node),
            s.name.as_deref(),
            &s.id,
        )
    };
    let mut any = false;
    let mut ended_heading = false;
    // What the pages could not answer for (ADR-037 R4): members whose Session control
    // effects are still refreshing on this node, and a fold still behind its inputs. Said
    // after the rows, never left out; an empty listing with either is not "no Sessions".
    let mut refreshing = std::collections::BTreeSet::new();
    let mut provisional = false;
    // Preserve the terminal's open-then-ended grouping with two bounded passes,
    // rather than retaining every completed Session until the open list finishes.
    for pass in 0..if json { 1 } else { 2 } {
        let mut after = None;
        loop {
            // A page torn by the room's Sessions moving under it is asked again
            // (`IpcClient::session_selection`); a move between pages marks the listing below.
            let reply = client
                .session_selection(&Request::SessionsPage { channel_id, after })
                .await
                .map_err(|e| AppError::Usage(e.to_string()))?;
            let (rows, more) = match reply {
                Frame::SessionsPage {
                    sessions,
                    more,
                    refreshing: fetching,
                    provisional: behind,
                    ..
                } => {
                    refreshing.extend(fetching);
                    provisional |= behind;
                    (sessions, more)
                }
                Frame::Error { reason } => return Err(AppError::Usage(reason)),
                other => return Err(crate::client::unexpected(&other)),
            };
            // Sessions that moved between pages (a fold publishing, a member joining) leave
            // the listing as read so far, and the rest is read under the new revision: the
            // answer is given at once and said to be provisional, as a fold still behind is
            // (ADR-037 R4: answer the locally applied data), not refused.
            let now = vox_core::node::sessions::selection::revision(&mut client, channel_id)
                .await
                .map_err(AppError::Usage)?;
            if now != stamp {
                provisional = true;
                stamp = now;
            }
            let next = rows.last().map(|s| s.opening);
            if more && (next.is_none() || next == after) {
                return Err(AppError::Usage("the Session page did not advance".into()));
            }
            for s in rows {
                any = true;
                if json {
                    println!(
                        "{}",
                        serde_json::json!({"node":id(&s.node),"id":s.id,"name":s.name,"harness":s.harness,"label":label(&s),"open":s.open,"opened_millis":s.opened_millis,"ended_millis":s.ended_millis,"can_drive":s.can_drive})
                    );
                } else if pass == 0 && s.open {
                    println!("open   {}", label(&s));
                } else if pass == 1 && !s.open {
                    if !ended_heading {
                        println!("ended:");
                        ended_heading = true;
                    }
                    println!("ended  {}", label(&s));
                }
            }
            if !more {
                break;
            }
            after = next;
        }
    }
    // With `--json` the notes go to stderr, as the pause status does, so the stream stays one
    // object per Session and a script still never reads an omission as absence.
    let mut notes = Vec::new();
    for member in &refreshing {
        notes.push(if cfg!(feature = "authority-candidate") {
            format!(
                "waiting for verified Session access from {}",
                crate::ident::name_of(member)
            )
        } else {
            format!("fetching {}'s Sessions now", crate::ident::name_of(member))
        });
    }
    if provisional {
        notes.push(
            "note: the room's Sessions may be incomplete or may have changed during this read; this listing is provisional."
                .to_owned(),
        );
    }
    if !json && !any && notes.is_empty() {
        println!("(no Sessions in this room)");
    }
    for note in notes {
        if json {
            eprintln!("{note}");
        } else {
            println!("{note}");
        }
    }

    Ok(())
}

/// `vox room tail` — every row after a cursor, then every readable arrival (ADR-021 §7).
/// Capture the saved arrival position before subscribing and immediately catch up after
/// registration. Events only wake that one cursor; late rows, repeated wakes and retention
/// need neither a second delivery route nor a lifetime set of already printed hashes.
///
/// Duplicates across a restart are permitted and gaps are not: the caller persists its last
/// entry hash after processing and resumes with `--since`; when the tail stops, it prints the
/// command that resumes from its own last position (`--since @<arrival>:<instance>`), which a
/// message that comes back after a removal took it away cannot move (ADR-053 MP-11). A removed
/// room instance refuses explicitly rather than applying an old arrival position to a new room.
///
/// With `--json`, rows are `vox.room.row/1`; a newly conflicting operation also re-emits its
/// earlier rows with `conflict`, so the consumer learns of the change from the stream alone.
///
/// # Errors
/// If the node cannot be reached, the room is unknown, or the cursor is not in it.
pub async fn tail(
    paths: &Paths,
    room: &str,
    since: Option<&str>,
    json: bool,
) -> Result<(), AppError> {
    use vox_core::node::api::NodeEvent;

    let (mut lookup, channel_id, room_key) = open_room(paths, room).await?;
    // Where this tail is: the head, the position supplied, then each row delivered. It is what
    // the resume command printed when the tail stops continues from.
    let mut cursor = tail_head(&mut lookup, channel_id).await?;
    if let Some(since) = since {
        // A position is taken as given, in this saved room only. A message id resolves to the
        // position it stands for; the node refuses one naming a message that came back after
        // a removal took it away (ADR-053 MP-11): its arrival moved past what came meanwhile.
        let since = parse_since(since)?;
        let at = match since {
            coord::Since::At(at) => {
                if at.instance != cursor.instance {
                    return Err(AppError::Usage(
                        "that position is from another saved copy of this room (it was removed \
                         and joined again); tail without --since"
                            .into(),
                    ));
                }
                at
            }
            coord::Since::Message(_) => {
                let at = coord::feed(&mut lookup, channel_id, since, 1)
                    .await?
                    .ok_or_else(|| AppError::Usage("cursor not in this room's timeline".into()))?
                    .start;
                if at.instance != cursor.instance {
                    return Err(AppError::Usage(
                        "the saved room changed while locating the cursor; run the command again"
                            .into(),
                    ));
                }
                at
            }
        };
        cursor.arrival = at.arrival;
    }

    // Both connections are held as the same node. The head predates registration, and the
    // first page below closes that gap even when no further event ever arrives.
    let mut stream = attach(paths).await?;
    if lookup.me().is_none() || stream.me() != lookup.me() {
        return Err(AppError::Usage(
            "the attached node changed while starting this tail".into(),
        ));
    }
    stream
        .subscribe()
        .await
        .map_err(|e| AppError::Usage(e.to_string()))?;
    #[cfg(feature = "test-knobs")]
    if let Some(ms) = std::env::var("VOX_TEST_TAIL_HOLD_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
    {
        eprintln!("vox: test-knobs: tail holding {ms} ms between its subscribe and its read");
        tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
    }

    let mut out = std::io::stdout().lock();
    loop {
        loop {
            let (rows, instance, next) = match lookup
                .request(&Request::ArrivalPage {
                    channel_id,
                    after: cursor,
                })
                .await
                .map_err(|e| tail_stopped(paths, room, cursor, json, &e.to_string()))?
            {
                Frame::ArrivalPage {
                    rows,
                    instance,
                    next,
                } => (rows, instance, next),
                Frame::Error { reason } => {
                    return Err(tail_stopped(paths, room, cursor, json, &reason))
                }
                other => return Err(crate::client::unexpected(&other)),
            };
            if instance != cursor.instance {
                return Err(AppError::Usage("the saved room changed; this tail stopped rather than applying its old cursor to the replacement room".into()));
            }
            let mut last = cursor.arrival;
            for row in &rows {
                if row.owed || row.arrival <= last {
                    return Err(AppError::Usage(
                        "the tail's arrival page did not advance consistently".into(),
                    ));
                }
                last = row.arrival;
            }
            if next.is_some_and(|n| {
                n.instance != instance || n.arrival <= cursor.arrival || n.arrival < last
            }) {
                return Err(AppError::Usage(
                    "the tail's arrival continuation did not advance consistently".into(),
                ));
            }
            for row in rows {
                let arrival = row.arrival;
                deliver_tail_row(
                    &mut lookup,
                    channel_id,
                    &room_key,
                    cursor.instance,
                    row,
                    &mut out,
                    json,
                )
                .await
                .map_err(|e| tail_stopped(paths, room, cursor, json, &e.to_string()))?;
                cursor.arrival = arrival;
            }
            if let Some(next) = next {
                cursor = next;
                tokio::task::yield_now().await;
            } else {
                break;
            }
        }
        // The stream carries wakes only: never print its embedded NewEntry a second way.
        loop {
            match stream.next().await {
                Ok(Some(Frame::Event(
                    NodeEvent::NewEntry { channel_id: c, .. }
                    | NodeEvent::Synced { channel_id: c, .. }
                    | NodeEvent::SenderKeyReceived { channel_id: c, .. }
                    | NodeEvent::ChannelOpened { channel_id: c },
                ))) if c == channel_id => break,
                Ok(Some(Frame::Event(NodeEvent::ChannelClosed { channel_id: c })))
                    if c == channel_id =>
                {
                    return Err(tail_stopped(
                        paths,
                        room,
                        cursor,
                        json,
                        "the room closed on this node",
                    ));
                }
                Ok(Some(Frame::Event(NodeEvent::RoomRemoved { channel_id: c })))
                    if c == channel_id =>
                {
                    return Err(AppError::Usage(
                        "the room was removed from this node, so this tail stopped".into(),
                    ));
                }
                Ok(Some(Frame::Lagged { missed })) => {
                    eprintln!("vox: this stream fell behind by {missed} events; resuming its saved arrival cursor");
                    break;
                }
                Ok(Some(_)) => {}
                Ok(None) => {
                    return Err(tail_stopped(paths, room, cursor, json, "the node stopped"))
                }
                Err(e) => return Err(tail_stopped(paths, room, cursor, json, &e.to_string())),
            }
        }
    }
}

async fn tail_head(
    lookup: &mut IpcClient,
    channel_id: Digest32,
) -> Result<vox_core::node::api::HistoryCursor, AppError> {
    match lookup
        .request(&Request::ArrivalHead { channel_id })
        .await
        .map_err(|e| AppError::Usage(e.to_string()))?
    {
        Frame::ArrivalHead { head } => Ok(head),
        Frame::Error { reason } => Err(AppError::Usage(reason)),
        other => Err(crate::client::unexpected(&other)),
    }
}

/// Why the tail stopped, and the command that resumes it from `at`, its last position: the one
/// it was given or started from until a row is delivered, then the last row delivered.
fn tail_stopped(
    paths: &Paths,
    room: &str,
    at: vox_core::node::api::HistoryCursor,
    json: bool,
    reason: &str,
) -> AppError {
    let node = paths
        .profile_dir
        .file_name()
        .unwrap_or_default()
        .to_string_lossy();
    let mut words = vec![
        "vox".to_owned(),
        "room".to_owned(),
        "tail".to_owned(),
        room.to_owned(),
        "--since".to_owned(),
        coord::Since::At(at).text(),
    ];
    if json {
        words.push("--json".to_owned());
    }
    let resume = vox_text::shell::node_command(&words, &node);
    AppError::Usage(format!("{reason}, so this tail stopped\n       restore the node and room, then resume with `{resume}`"))
}

/// Print one arriving row. Operation context is bounded and scoped to that row, then dropped;
/// unchanged event wakes never query that context again.
async fn deliver_tail_row(
    lookup: &mut IpcClient,
    channel_id: Digest32,
    room_key: &str,
    instance: [u8; 16],
    row: vox_core::node::api::MessageRow,
    out: &mut std::io::StdoutLock<'_>,
    json: bool,
) -> Result<(), AppError> {
    if row.owed {
        return Err(AppError::Usage(
            "the tail received an unreadable arrival".into(),
        ));
    }
    if !json {
        // Session lifecycle records remain absent from the plain conversation.
        if !crate::agent_hook::is_session_record(&row) {
            writeln!(out, "{}", plain_row(&row))?;
            out.flush()?;
        }
    } else if let Some(envelope) = Envelope::parse(&row.text)
        .ok()
        .filter(|e| vox_agentcomms::ops::op_of(e).is_some())
    {
        let mut operation =
            TailOperation::load(lookup, channel_id, room_key, instance, &row, &envelope).await?;
        operation.emit(room_key, &row, out)?;
    } else {
        writeln!(
            out,
            "{}",
            row_json(room_key, &row, &vox_agentcomms::ops::OpIndex::new(), None)
        )?;
        out.flush()?;
    }
    Ok(())
}

/// One exact operation's completed disk staging. Only one bounded row page and scalar
/// verdict are resident. The canonical group is read once, then replayed for conflict rows;
/// no network request or normal revision failure can occur inside an output JSON line.
struct TailOperation {
    op: String,
    group: std::fs::File,
    prior: std::fs::File,
    first: Option<Digest32>,
    conflict: bool,
    new_conflict: bool,
}

impl TailOperation {
    async fn load(
        lookup: &mut IpcClient,
        room: Digest32,
        room_key: &str,
        instance: [u8; 16],
        row: &vox_core::node::api::MessageRow,
        envelope: &Envelope,
    ) -> Result<Self, AppError> {
        let through = tail_head(lookup, room).await?;
        if through.instance != instance || through.arrival < row.arrival {
            return Err(AppError::Usage("the saved room changed during tail operation lookup; retry from the last completed row".into()));
        }
        let mut result = Self {
            op: vox_agentcomms::ops::op_of(envelope)
                .unwrap_or_default()
                .to_owned(),
            group: tempfile::tempfile()?,
            prior: tempfile::tempfile()?,
            first: None,
            conflict: false,
            new_conflict: false,
        };
        write!(result.group, "[")?;
        let mut revision = None;
        let mut conflict_at = None;
        let mut after = None;
        let mut found = false;
        let mut comma = false;
        loop {
            let (rows, next, current, conflict) = match history_waiting(
                lookup,
                room,
                &Request::OperationPage {
                    channel_id: room,
                    author: row.author,
                    op: result.op.clone(),
                    through,
                    after,
                    revision,
                },
            )
            .await
            .map_err(|e| AppError::Usage(e.to_string()))?
            {
                Frame::OperationPage {
                    rows,
                    next,
                    revision,
                    conflict_at,
                } => (rows, next, revision, conflict_at),
                Frame::Error { reason } => return Err(AppError::Usage(reason)),
                other => return Err(crate::client::unexpected(&other)),
            };
            if revision.is_some_and(|old| old != current)
                || (revision.is_some() && conflict != conflict_at)
                || conflict.is_some_and(|arrival| arrival > through.arrival)
            {
                return Err(AppError::Usage(
                    "the selected operation changed; retry from the last completed row".into(),
                ));
            }
            revision = Some(current);
            conflict_at = conflict;
            let mut last = after;
            for member in rows {
                let key = (member.created_millis, member.entry_hash);
                if member.owed
                    || member.author != row.author
                    || member.arrival > through.arrival
                    || last.is_some_and(|last| key <= last)
                {
                    return Err(AppError::Usage(
                        "the operation page did not advance consistently".into(),
                    ));
                }
                let env = Envelope::parse(&member.text)
                    .map_err(|_| AppError::Usage("invalid operation row".into()))?;
                if vox_agentcomms::ops::op_of(&env) != Some(result.op.as_str()) {
                    return Err(AppError::Usage(
                        "the operation page changed identity".into(),
                    ));
                }
                last = Some(key);
                result.first.get_or_insert(member.entry_hash);
                found |= member.entry_hash == row.entry_hash;
                if comma {
                    write!(result.group, ",")?;
                }
                write!(result.group, "\"{}\"", b32_encode(&member.entry_hash))?;
                comma = true;
                if conflict == Some(row.arrival) && member.arrival < row.arrival {
                    // Each staged prefix has one bounded message body, never the N-member group.
                    writeln!(result.prior, "{}", tail_row_prefix(room_key, &member)?)?;
                }
            }
            if next.is_some_and(|next| {
                after.is_some_and(|after| next <= after) || last.is_some_and(|last| next < last)
            }) {
                return Err(AppError::Usage(
                    "the operation continuation did not advance consistently".into(),
                ));
            }
            match next {
                Some(next) => after = Some(next),
                None => break,
            }
        }
        if !found {
            return Err(AppError::Usage(
                "the arriving operation is no longer readable; retry from the last completed row"
                    .into(),
            ));
        }
        write!(result.group, "]")?;
        result.group.flush()?;
        result.prior.flush()?;
        result.conflict = conflict_at.is_some();
        result.new_conflict = conflict_at == Some(row.arrival);
        Ok(result)
    }

    fn emit(
        &mut self,
        room_key: &str,
        row: &vox_core::node::api::MessageRow,
        out: &mut std::io::StdoutLock<'_>,
    ) -> Result<(), AppError> {
        use std::io::{BufRead as _, Seek as _};
        if self.new_conflict {
            self.prior.rewind()?;
            let mut reader = std::io::BufReader::new(&mut self.prior);
            let mut prefix = String::new();
            while reader.read_line(&mut prefix)? != 0 {
                // JSON escapes any newlines in the bounded message body. The final group
                // array stays on disk and is never read into this String.
                let prefix_without_newline = prefix.strip_suffix('\n').unwrap_or(&prefix);
                emit_tail_operation(
                    out,
                    prefix_without_newline,
                    &self.op,
                    "conflict",
                    &mut self.group,
                )?;
                prefix.clear();
            }
        }
        let status = if self.conflict {
            "conflict"
        } else if self.first == Some(row.entry_hash) {
            "ok"
        } else {
            "duplicate"
        };
        emit_tail_operation(
            out,
            &tail_row_prefix(room_key, row)?,
            &self.op,
            status,
            &mut self.group,
        )
    }
}

fn tail_row_prefix(
    room_key: &str,
    row: &vox_core::node::api::MessageRow,
) -> Result<String, AppError> {
    let mut value = row_value(room_key, row, &vox_agentcomms::ops::OpIndex::new(), None);
    value
        .as_object_mut()
        .ok_or_else(|| AppError::Usage("invalid tail row object".into()))?
        .remove("op");
    let mut prefix = value.to_string();
    prefix.pop(); // row_value returns one JSON object; the caller supplies its final field.
    Ok(prefix)
}

fn emit_tail_operation(
    out: &mut std::io::StdoutLock<'_>,
    prefix: &str,
    op: &str,
    status: &str,
    group: &mut std::fs::File,
) -> Result<(), AppError> {
    use std::io::Seek as _;
    group.rewind()?;
    write!(
        out,
        "{prefix},\"op\":{{\"id\":{},\"status\":{},\"group\":",
        serde_json::Value::String(op.into()),
        serde_json::Value::String(status.into())
    )?;
    std::io::copy(group, out)?;
    writeln!(out, "}}}}")?;
    out.flush()?;
    Ok(())
}

/// Parse a full entry hash, in the same base32 the first column prints.
///
/// Deliberately **not** prefix-matched, unlike a room id. A cursor is copied from
/// a previous line of output rather than retyped by a person, and a prefix that
/// matched the wrong entry would silently skip or repeat messages — the failure
/// an agent could not detect.
fn parse_cursor(s: &str) -> Result<Digest32, AppError> {
    let t = s.trim();
    if t.len() != B32_DIGEST_LEN {
        return Err(AppError::Usage(format!(
            "--since takes a full {B32_DIGEST_LEN}-character entry hash, as \
             `vox room read` prints it in the first column"
        )));
    }
    b32_decode(t, "entry hash").map_err(|_| {
        AppError::Usage(format!(
            "--since is not an entry hash; it should be the {B32_DIGEST_LEN} \
             characters in the first column of `vox room read`"
        ))
    })
}

/// Parse `--since`: a position `@<arrival>:<instance>`, as the line "For the next page" prints
/// it, or a full entry hash. A position stays where it is; a hash names the arrival its message
/// has now, and the node refuses one that came back after a removal took it away (ADR-053
/// MP-11), since that arrival moved past what came meanwhile.
fn parse_since(s: &str) -> Result<coord::Since, AppError> {
    match coord::Since::position(s) {
        Some(at) => Ok(at),
        None if s.trim().starts_with('@') => Err(AppError::Usage(
            "--since @… is a position: @<arrival>:<32 hex digits>, as \"For the next page\" \
             prints it"
                .into(),
        )),
        None => parse_cursor(s).map(coord::Since::Message),
    }
}

// ---------------------------------------------------------------------------
// Live coordination claims (ADR-020 §5, as corrected by ADR-021 §4–§6)
// ---------------------------------------------------------------------------
//
// Claims are **messages, not locks**. Nothing here reserves anything in the node:
// the state is whatever `claim::fold` computes from the room's log, so two workers
// on one version converge on the same answer without either asking a coordinator.
// Converge, not agree at once: so a claim says "you hold it" only after every other
// member has it and folds it the same (V210-168; exit 5 when one cannot be reached).
//
// What ADR-021 changed, and why each verb now carries so much:
//
// - **the owner is `(author, session)`** — two sessions on one harness are two owners,
//   so every verb needs a session and refuses without one;
// - **every operation is stamped with its claim-rules number** and a worker refuses to
//   coordinate while a participant uses other rules — exit 3, naming it;
// - **every operation carries an operation id**, so a retry is one operation and a
//   conflicting reuse is explicit — exit 4;
// - **a handoff names a fingerprint**, never a petname a reader resolves differently,
//   and leaves the resource *pending* until an eligible session claims it.
//
// None of this is work tracking. `--work` is carried opaquely for a tracker that owns
// the work (ADR-021 §1); nothing here reads it.

use vox_agentcomms::claim::{self, Outcome, Owner, Posted, State};
use vox_agentcomms::envelope::Envelope;

use crate::coord::{self, Draft};

/// Options every coordinating verb shares.
#[derive(Debug, Clone, Default)]
pub struct CoordOpts {
    /// The session to act as, overriding the environment.
    pub session: Option<String>,
    /// The operation id to post under — pass the same one on every retry.
    pub op: Option<String>,
    /// Print one JSON object instead of prose.
    pub json: bool,
    /// The task the message relates to, tagged `task:` (#636).
    pub task: Option<String>,
    /// The project it relates to, tagged `project:`.
    pub project: Option<String>,
    /// The milestone it relates to, tagged `milestone:`.
    pub milestone: Option<String>,
}

impl CoordOpts {
    /// The message's tags (#636): what the sender named, the task the work item when it named
    /// none.
    ///
    /// # Errors
    /// A value that would not make a tag.
    pub(crate) fn tags(&self, work: Option<&str>) -> Result<Vec<String>, AppError> {
        vox_agentcomms::envelope::tags_of(
            self.task.as_deref(),
            self.project.as_deref(),
            self.milestone.as_deref(),
            work,
        )
        .map_err(AppError::Usage)
    }

    fn is_tagged(&self) -> bool {
        self.task.is_some() || self.project.is_some() || self.milestone.is_some()
    }
}

/// Attach to the node and resolve the room: the client, the room's id and its key.
async fn open_room(paths: &Paths, room: &str) -> Result<(IpcClient, Digest32, String), AppError> {
    let mut client = attach(paths).await?;
    let cid = room_of(&mut client, room).await?;
    Ok((client, cid, id(&cid)))
}

/// What one coordinating verb did: the post, what it did in the fold, and who asked.
struct Done {
    posting: coord::Posting,
    outcome: Option<Outcome>,
    session: String,
    source: String,
    room: String,
    /// The room's id.
    cid: Digest32,
    /// The resource's state just before the post, as this node folded it.
    before: Option<State>,
}

/// Run one claim-protocol operation end to end: session, version gate, post exactly
/// once in effect, read back, and what it did.
async fn run_op(
    paths: &Paths,
    room: &str,
    opts: &CoordOpts,
    kind: &str,
    mut data: serde_json::Map<String, serde_json::Value>,
    body: String,
) -> Result<Done, AppError> {
    let session = coord::require_posting_session(paths, opts.session.as_deref())?;
    // Every node folds these names and prints them into its agents' contexts, so a name
    // that would not stay on one line is refused here, before anything is posted, as the
    // fold refuses it there (V210-123).
    use vox_agentcomms::envelope::{is_valid_name, shown, MAX_NAME, MAX_RESOURCE, SHOWN_NAME};
    for (key, max) in [("resource", MAX_RESOURCE), ("to_session", MAX_NAME)] {
        if let Some(v) = data.get(key).and_then(serde_json::Value::as_str) {
            if !is_valid_name(v, max) {
                return Err(AppError::Usage(format!(
                    "the {key} {} is refused: it must be at most {max} bytes on one line, with \
                     no control characters or line separators, because other agents' rooms \
                     print it",
                    shown(v, SHOWN_NAME)
                )));
            }
        }
    }
    let op = match &opts.op {
        Some(op) if vox_agentcomms::ops::is_valid_op(op) => op.clone(),
        Some(op) => {
            return Err(AppError::Usage(format!(
                "--op {op:?} is not an operation id: use 8–64 of [A-Za-z0-9._-]"
            )))
        }
        None => coord::new_op()?,
    };
    let (mut client, cid, room_key) = open_room(paths, room).await?;
    vox_core::node::sessions::check_working_room(paths, &session, &cid).map_err(AppError::Usage)?;
    let source = session;
    let session = vox_core::node::public_participant::for_public_action(paths, &cid, &source)
        .map_err(AppError::Usage)?;
    let snap = coord::participate(paths, &mut client, cid, &room_key, &session).await?;
    coord::prepare_adoption(
        &mut client,
        cid,
        &source,
        &session,
        kind,
        &op,
        &snap,
        &mut data,
    )
    .await?;
    let before = data
        .get("resource")
        .and_then(|v| v.as_str())
        .and_then(|r| snap.fold.resources.get(r))
        .cloned();
    let tags = opts.tags(
        data.get(vox_agentcomms::envelope::WORK_KEY)
            .and_then(serde_json::Value::as_str),
    )?;
    let draft = Draft {
        kind: kind.into(),
        body,
        data,
        tags,
        ..Draft::default()
    };
    let posting = coord::post_once(paths, &mut client, cid, &draft, &session, &op, &snap).await?;
    let outcome = posting
        .after
        .fold
        .outcomes
        .get(&posting.entry_hash)
        .cloned();
    // **A renewal is recorded when it is made** (V210-79), so a holding that lapses before this
    // session's next drain is still reported lost there. By what the operation did, not by
    // what the fold says now: a short ttl can already have run out by the read-back. A claim is
    // recorded by `claim_resource`, once the room's members have answered (V210-168).
    if kind == claim::RENEW && outcome == Some(Outcome::Applied) {
        if let Some(resource) = draft.data.get("resource").and_then(|v| v.as_str()) {
            crate::agent_hook::note_held(paths, &room_key, &source, resource);
        }
    }
    Ok(Done {
        posting,
        outcome,
        session,
        source,
        room: room_key,
        cid,
        before,
    })
}

pub(crate) fn millis_as_time(ms: u64) -> String {
    held_since(ms / 1_000)
}

/// One resource's state as JSON — the shape `board --json` and every verb's `--json`
/// share, so a consumer parses one thing.
fn state_json(resource: &str, s: &State, me: &Owner) -> serde_json::Value {
    match s {
        State::Held {
            owner,
            acquisition,
            since_millis,
            ttl_secs,
            expires_millis,
        } => serde_json::json!({
            "resource": resource,
            "state": "held",
            "owner_fp": claim::b32(&owner.author),
            "owner_session": owner.session,
            "acquisition": claim::b32(acquisition),
            "since_millis": since_millis,
            "ttl_secs": ttl_secs,
            "expires_millis": expires_millis,
            "mine": owner == me,
        }),
        State::Pending {
            from,
            to_fp,
            to_session,
            to_name,
            handoff,
            since_millis,
            deadline_millis,
        } => serde_json::json!({
            "resource": resource,
            "state": "pending",
            "from_fp": claim::b32(&from.author),
            "from_session": from.session,
            "to_fp": claim::b32(to_fp),
            "to_session": to_session,
            "to_name": to_name,
            "handoff": claim::b32(handoff),
            "since_millis": since_millis,
            "deadline_millis": deadline_millis,
            "eligible": s.is_eligible(me),
        }),
    }
}

fn outcome_json(o: Option<&Outcome>) -> serde_json::Value {
    match o {
        None => serde_json::Value::Null,
        Some(Outcome::Applied) => "applied".into(),
        Some(Outcome::Lost) => "lost".into(),
        Some(Outcome::NoEffect(why)) => serde_json::json!({"no_effect": why}),
        Some(Outcome::Invalid(why)) => serde_json::json!({"invalid": why}),
        Some(Outcome::OtherVersion(s)) => serde_json::json!({"other_version": s.token()}),
        Some(Outcome::Duplicate { of }) => serde_json::json!({"duplicate_of": claim::b32(of)}),
        Some(Outcome::Conflict { group }) => {
            serde_json::json!({"conflict": group.iter().map(claim::b32).collect::<Vec<_>>()})
        }
    }
}

/// What a claim-protocol post did, as a sentence: never the outcome's debug form (R36).
fn outcome_words(o: Option<&Outcome>) -> String {
    match o {
        None => "this node has not folded the post yet, so what it did is not known".into(),
        Some(Outcome::Applied) => "it was applied".into(),
        Some(Outcome::Lost) => {
            "another session holds the resource, or it is reserved for someone else".into()
        }
        Some(Outcome::NoEffect(why)) => (*why).to_owned(),
        Some(Outcome::Invalid(why)) => format!("the post was not valid: {why}"),
        Some(Outcome::OtherVersion(s)) => format!(
            "the post is stamped {}, a claim-protocol version this vox does not fold",
            s.token()
        ),
        Some(Outcome::Duplicate { of }) => format!(
            "it repeats post {}, which was already applied",
            claim::b32(of)
        ),
        Some(Outcome::Conflict { group }) => format!(
            "{} posts share its operation id and disagree, so none of them has any effect",
            group.len()
        ),
    }
}

/// Report a coordinating verb: JSON for a program, a sentence for a person, and the
/// exit status that is the machine-readable half of whether it did what was asked.
fn report(
    done: &Done,
    kind: &str,
    resource: &str,
    opts: &CoordOpts,
    ok: bool,
    said: &str,
) -> Result<(), AppError> {
    report_as(done, kind, resource, opts, ok, said, 1, None)
}

/// [`report`] with the exit status a refusal ends with, and anything a verb adds to its JSON.
#[allow(clippy::too_many_arguments)]
fn report_as(
    done: &Done,
    kind: &str,
    resource: &str,
    opts: &CoordOpts,
    ok: bool,
    said: &str,
    code: u8,
    extra: Option<(&str, serde_json::Value)>,
) -> Result<(), AppError> {
    let me = Owner {
        author: done.posting.after.me,
        session: done.session.clone(),
    };
    if opts.json {
        let state = done
            .posting
            .after
            .fold
            .resources
            .get(resource)
            .map(|s| state_json(resource, s, &me));
        let mut out = serde_json::json!({
            "schema": "vox.room.op/1",
            "room": done.room,
            "type": kind,
            "resource": resource,
            "session": done.session,
            "entry_hash": claim::b32(&done.posting.entry_hash),
            "op": done.posting.op,
            "status": done.posting.status,
            "outcome": outcome_json(done.outcome.as_ref()),
            "ok": ok,
            "state": state,
        });
        if let (Some((key, value)), Some(map)) = (extra, out.as_object_mut()) {
            map.insert(key.to_owned(), value);
        }
        println!("{out}");
    } else if ok {
        println!("{said}");
    }
    if ok {
        Ok(())
    } else if opts.json || code != 1 {
        Err(AppError::Refused {
            code,
            message: said.to_owned(),
        })
    } else {
        Err(AppError::Usage(said.to_owned()))
    }
}

/// `<author>/<session>`, the session on one line and cut (V210-123): it is the author's
/// text, and this lands in other agents' contexts.
fn who(o: &Owner) -> String {
    format!(
        "{}/{}",
        crate::ident::name_of(&o.author),
        session_name(&o.session)
    )
}

/// An author-chosen session as this module prints it: one line, about 64 bytes (V210-123).
fn session_name(s: &str) -> String {
    vox_agentcomms::envelope::shown(s, vox_agentcomms::envelope::SHOWN_NAME)
}

/// An author-chosen resource as this module prints it: one line, cut (V210-123).
fn name(s: &str) -> String {
    vox_agentcomms::envelope::shown(s, vox_agentcomms::envelope::MAX_RESOURCE)
}

fn resource_of(resource: Option<&str>, work: Option<&str>) -> Result<String, AppError> {
    match (resource, work) {
        (Some(r), Some(w)) if r != w => Err(AppError::Usage(format!(
            "the resource {r:?} and --work {w:?} differ; a claim on a work item uses the \
             reference as its resource"
        ))),
        (_, Some(w)) if !vox_agentcomms::envelope::is_valid_work(w) => {
            Err(AppError::Usage(format!(
                "--work {w:?} is not a work reference: use <scheme>:<id>, the scheme \
                 [a-z][a-z0-9-]{{0,15}} and the id 1–{} of [A-Za-z0-9._~/#:-]",
                vox_agentcomms::envelope::MAX_WORK_ID
            )))
        }
        (Some(r), _) | (None, Some(r)) if !r.trim().is_empty() => Ok(r.to_owned()),
        _ => Err(AppError::Usage("name a resource, or pass --work".into())),
    }
}

/// `vox room claim` — take a resource, or complete a handoff pending for this session.
///
/// It says "you hold it" only once every other member of the room agrees (V210-168): see
/// `agreement`.
///
/// # Errors
/// Exit 1 if somebody else holds it, 3 on a version refusal, 4 on an op conflict, 5 if not every
/// member could agree.
pub async fn claim_resource(
    paths: &Paths,
    room: &str,
    resource: Option<&str>,
    work: Option<&str>,
    ttl_secs: Option<u64>,
    opts: &CoordOpts,
) -> Result<(), AppError> {
    let resource = resource_of(resource, work)?;
    let mut data = serde_json::Map::new();
    data.insert("resource".into(), resource.clone().into());
    if let Some(w) = work {
        data.insert(vox_agentcomms::envelope::WORK_KEY.into(), w.into());
    }
    if let Some(t) = ttl_secs {
        data.insert("ttl_secs".into(), t.into());
    }
    let mut done = run_op(
        paths,
        room,
        opts,
        claim::CLAIM,
        data,
        format!("claiming {resource}"),
    )
    .await?;
    let me = Owner {
        author: done.posting.after.me,
        session: match done.posting.after.fold.resources.get(&resource) {
            Some(State::Held { owner, .. })
                if owner.author == done.posting.after.me
                    && vox_core::node::public_participant::matches_own(
                        &done.session,
                        &done.source,
                        &owner.session,
                    ) =>
            {
                owner.session.clone()
            }
            _ => done.session.clone(),
        },
    };
    // **Say whether it was won, and only once the room agrees** (V210-168). A claim is a post,
    // and this node folds it as won until a claim that crossed it arrives from another member:
    // two claims made at once were both told "you hold it". So a claim this node folds as won is
    // put to every other member first, and "you hold it" waits for every one of them to fold the
    // same. One that crossed another is put to them too, so the loser is told whose claim the
    // room orders first, which a third member's claim this node has not seen yet may be. The
    // current state is the answer, not this post's own outcome: on a retry the resource may have
    // moved on since the first attempt.
    //
    // Crossed: the holder's claim was not in this node's log when this one was made.
    let before = done.before.clone();
    let crossed = move |acquisition: &[u8; 32]| match &before {
        Some(State::Held { acquisition: a, .. }) => a != acquisition,
        _ => true,
    };
    let mut unagreed: Vec<(Digest32, String)> = Vec::new();
    let ask_the_room = match done.posting.after.fold.resources.get(&resource) {
        Some(State::Held { owner, .. }) if *owner == me => true,
        Some(State::Held { acquisition, .. }) => crossed(acquisition),
        Some(State::Pending { .. }) => false,
        None => true,
    };
    if ask_the_room {
        let (fold, why) = agreement(paths, &done, &me, &resource).await?;
        done.posting.after.fold = fold;
        unagreed = why;
    }
    let (ok, said, code) = match done.posting.after.fold.resources.get(&resource) {
        Some(State::Held { owner, .. }) if *owner == me && unagreed.is_empty() => {
            (true, format!("you hold {resource}"), 1)
        }
        Some(State::Held { owner, .. }) if *owner == me => (
            false,
            format!(
                "{resource} is not agreed yet: {}. Your claim is posted, but it is not sure to be \
                 yours{}.{} Run `vox room board {room}` later to see who holds it, claim it \
                 again to ask again, or release it",
                unagreed_text(&me.author, &unagreed),
                // A member that has not agreed can still post a claim ordered first. A post the
                // claim is stamped before is already made: the note below says what that means.
                if unagreed.iter().any(|(_, w)| !w.starts_with(STAMPED_AHEAD)) {
                    ": a claim by such a member can still be ordered before it, even one made \
                     after it"
                } else {
                    ""
                },
                clocks_note(&unagreed),
            ),
            coord::EXIT_UNAGREED,
        ),
        Some(State::Held {
            owner, acquisition, ..
        }) if crossed(acquisition) => (
            false,
            format!(
                "{resource} went to {}: your claims crossed and the room orders theirs first — \
                 you did not get it{}",
                who(owner),
                if clocks_note(&unagreed).is_empty() {
                    String::new()
                } else {
                    format!(
                        " ({}.{})",
                        unagreed_text(&me.author, &unagreed),
                        clocks_note(&unagreed)
                    )
                }
            ),
            1,
        ),
        Some(State::Held {
            owner,
            since_millis,
            ..
        }) => (
            false,
            format!(
                "{resource} is held by {} since {} — you did not get it",
                who(owner),
                millis_as_time(*since_millis)
            ),
            1,
        ),
        Some(State::Pending {
            to_fp, to_session, ..
        }) => (
            false,
            format!(
                "{resource} is reserved by a handoff for {}{} — you did not get it",
                &crate::ident::name_of(to_fp),
                to_session
                    .as_ref()
                    .map(|s| format!("/{}", session_name(s)))
                    .unwrap_or_default()
            ),
            1,
        ),
        None => (
            false,
            format!(
                "{resource} is not held by anyone, including you — the claim has not \
                 converged yet; run `vox room board {room}` to check"
            ),
            1,
        ),
    };
    // **Recorded once the room has answered** (V210-79, V210-168): a session that holds it, agreed
    // or not yet, is told at its next drain if it stops holding it; one told it lost is not told
    // again that it "lapsed".
    if matches!(
        done.posting.after.fold.resources.get(&resource),
        Some(State::Held { owner, .. }) if *owner == me
    ) {
        crate::agent_hook::note_held(paths, &done.room, &done.source, &resource);
    }
    let unagreed_json: Vec<serde_json::Value> = unagreed
        .iter()
        .map(|(m, why)| serde_json::json!({"member": claim::b32(m), "why": why}))
        .collect();
    report_as(
        &done,
        claim::CLAIM,
        &resource,
        opts,
        ok,
        &said,
        code,
        Some(("unagreed", unagreed_json.into())),
    )
}

/// Why members did not agree to a claim, as one line naming each: `me` is the claimant, named
/// "you".
fn unagreed_text(me: &Digest32, unagreed: &[(Digest32, String)]) -> String {
    let name = |m: &Digest32| {
        if m == me {
            "you".to_owned()
        } else {
            // By the reader's own name for it, as every other author is (V210-162).
            format!("member {}", crate::ident::name_of(m))
        }
    };
    let mut parts: Vec<String> = unagreed
        .iter()
        .filter(|(_, why)| !why.starts_with(STAMPED_AHEAD))
        .map(|(m, why)| format!("{} {why}", name(m)))
        .collect();
    // The authors of posts the claim is stamped before, in one clause: it is one cause.
    let ahead: Vec<String> = unagreed
        .iter()
        .filter(|(_, why)| why.starts_with(STAMPED_AHEAD))
        .map(|(m, _)| name(m))
        .collect();
    if !ahead.is_empty() {
        parts.push(format!(
            "your node holds posts by {} stamped more than {} minutes ahead of your clock, and \
             your claim is stamped before them although it was made after; check the clocks",
            ahead.join(" and "),
            vox_core::node::agreestream::STAMP_LEAD_LIMIT_MILLIS / 60_000
        ));
    }
    parts.join("; ")
}

/// What a claimant must know when clocks are too far apart (V210-168): the room orders claims by
/// the stamps their nodes gave them, so the board can name a holder whose claim was made later.
fn clocks_note(unagreed: &[(Digest32, String)]) -> String {
    let mut note = String::new();
    if unagreed
        .iter()
        .any(|(_, why)| why.starts_with(CLOCKS_APART))
    {
        note.push_str(
            " While the clocks are apart, the board can name a holder whose claim was made later.",
        );
    }
    if unagreed
        .iter()
        .any(|(_, why)| why.starts_with(STAMPED_AHEAD))
    {
        note.push_str(
            " The room orders claims by their stamps, so it can order yours before a claim made \
             earlier, whose maker may have been told they hold it.",
        );
    }
    note
}

/// How a member whose clock is too far from the claimant's is described.
const CLOCKS_APART: &str = "has a clock more than";

/// How the author of a post the claim is stamped before, although made after, is described.
const STAMPED_AHEAD: &str = "made a post stamped more than";

/// The claim-protocol `type`s an agreement compares (V210-168).
const CLAIM_TYPES: &[&str] = &[
    claim::CLAIM,
    claim::RELEASE,
    claim::HANDOFF,
    claim::RENEW,
    vox_agentcomms::envelope::work::DECLINE,
];

/// How many agreement rounds a claim asks for while claim posts keep arriving between the node's
/// answer and this client's read of the same posts.
const AGREE_TRIES: usize = 3;

/// **Does every other member of the room fold this claim as `me`'s?** (V210-168)
///
/// The node asks every member it can reach whether it holds this claim, and which claim posts it
/// holds, pulls what they hold that it does not, and reports each member's set against its own
/// ([`vox_core::node::agreestream`]). Each set is folded here, as this node's own is. Returns
/// this node's fold after that, and, for every member that does not fold to `me`, why.
async fn agreement(
    paths: &Paths,
    done: &Done,
    me: &Owner,
    resource: &str,
) -> Result<(claim::Fold, Vec<(Digest32, String)>), AppError> {
    use vox_core::node::agreestream::Agreement;
    let mut client = attach(paths).await?;
    let types: Vec<String> = CLAIM_TYPES.iter().map(|t| (*t).to_owned()).collect();
    for _ in 0..AGREE_TRIES {
        let report = match client
            .request(&Request::Agree {
                channel_id: done.cid,
                entry: done.posting.entry_hash,
                types: types.clone(),
            })
            .await
        {
            Ok(Frame::Agreement { report }) => report,
            Ok(Frame::Error { reason }) => return Err(AppError::Usage(reason)),
            Ok(other) => return Err(crate::client::unexpected(&other)),
            Err(e) => return Err(AppError::Usage(e.to_string())),
        };
        // The node compared its posts as they were when it answered; these must be the same ones.
        let rows = coord::structured(&mut client, done.cid, CLAIM_TYPES, &[]).await?;
        if rows.len() as u64 != report.mine {
            continue;
        }
        let posted = coord::posted_of(&rows);
        let now = coord::now_millis();
        let own = claim::fold(&posted, vox_agentcomms::version::CLAIM_RULES, now);
        let mut why = Vec::new();
        for (member, stands) in &report.members {
            let reason = match stands {
                Agreement::Holds { unseen, .. } if !unseen.is_empty() => {
                    Some("holds claims this node has not received".to_owned())
                }
                Agreement::Holds { absent, .. } => {
                    let theirs: Vec<Posted> = posted
                        .iter()
                        .filter(|p| !absent.contains(&p.entry_hash))
                        .cloned()
                        .collect();
                    match claim::fold(&theirs, vox_agentcomms::version::CLAIM_RULES, now)
                        .resources
                        .get(resource)
                    {
                        Some(State::Held { owner, .. }) if owner == me => None,
                        Some(State::Held { owner, .. }) => {
                            Some(format!("sees {} holding it", who(owner)))
                        }
                        Some(State::Pending { .. }) => {
                            Some("sees it reserved by a handoff".to_owned())
                        }
                        None => Some("sees nobody holding it".to_owned()),
                    }
                }
                Agreement::NotReceived => Some(
                    "has not received your claim (each of you must trust the other)".to_owned(),
                ),
                Agreement::NotHeld => Some("does not count you a member of this room".to_owned()),
                Agreement::TooDifferent => {
                    Some("holds claims too different from this node's to compare".to_owned())
                }
                Agreement::Unreachable => Some("could not be reached".to_owned()),
                Agreement::Unanswered => Some("did not answer in time".to_owned()),
                Agreement::ClocksApart => Some(format!(
                    "{CLOCKS_APART} {} minutes away from yours, too far apart to order claims by; \
                     set both clocks right",
                    vox_core::node::agreestream::STAMP_LEAD_LIMIT_MILLIS / 60_000
                )),
                Agreement::StampedAhead => Some(format!(
                    "{STAMPED_AHEAD} {} minutes ahead of your clock, and your claim is stamped \
                     before it although it was made after; check both clocks",
                    vox_core::node::agreestream::STAMP_LEAD_LIMIT_MILLIS / 60_000
                )),
            };
            if let Some(r) = reason {
                why.push((*member, r));
            }
        }
        return Ok((own, why));
    }
    Err(AppError::Usage(
        "the room's claims kept changing while its members were asked; run the claim again".into(),
    ))
}

/// `vox room release` — give a resource up. Only the exact holding session's release
/// counts, and releasing means neither done nor failed (ADR-021 §3).
///
/// # Errors
/// Exit 1 if this session did not hold it, 3 on a version refusal, 4 on an op conflict.
pub async fn release_resource(
    paths: &Paths,
    room: &str,
    resource: &str,
    opts: &CoordOpts,
) -> Result<(), AppError> {
    if resource.trim().is_empty() {
        return Err(AppError::Usage("a release needs a resource".into()));
    }
    let mut data = serde_json::Map::new();
    data.insert("resource".into(), resource.into());
    let done = run_op(
        paths,
        room,
        opts,
        claim::RELEASE,
        data,
        format!("releasing {resource}"),
    )
    .await?;
    let (ok, said) = match &done.outcome {
        Some(Outcome::Applied) => (true, format!("released {resource}")),
        Some(Outcome::NoEffect(why)) => (false, format!("{resource} was not released: {why}")),
        other => (
            false,
            format!(
                "{resource} was not released: {}",
                outcome_words(other.as_ref())
            ),
        ),
    };
    report(&done, claim::RELEASE, resource, opts, ok, &said)
}

/// `vox service add`, asked of the node already running this profile (V030-06).
///
/// The one-shot form opens the profile itself, which redb refuses while a daemon holds it: a
/// person with a daemon running had to stop it, add the service, and start it again with every
/// room's passphrase. The daemon already holds the room open, so it is asked instead, and the
/// service is offered at once. It is kept as the one-shot form keeps it: offered until removed,
/// across the daemon's restarts — not withdrawn when this verb's connection closes.
///
/// # Errors
/// If the node cannot be reached, the room is unknown, or the node refuses the offer.
pub async fn service_add(
    paths: &Paths,
    room: &str,
    tag: &str,
    local: std::net::SocketAddr,
) -> Result<(), AppError> {
    let mut client = attach(paths).await?;
    let channel_id = room_of(&mut client, room).await?;
    // Who it is to reach, said before it is done (ADR-028 E-5).
    let which = room_named(&mut client, channel_id).await;
    let reach = trusted_in(&mut client, channel_id).await;
    println!("vox: about to offer {tag:?} at {local} in {which}");
    println!(
        "     the members of it in your keyring are to reach it: {}",
        reach_listed(reach.as_deref(), "none yet")
    );
    match client
        .request(&Request::AddService {
            channel_id,
            service_tag: tag.to_owned(),
            local: local.to_string(),
            persist: true,
        })
        .await
    {
        Ok(Frame::Ok) => {
            // What the one-shot form says (`tunnel_cli::service_add`).
            println!(
                "vox: offering {tag:?} at {local} in room {}",
                crate::tunnel_cli::short_id_of(&channel_id)
            );
            match reach.as_deref() {
                Some([]) => println!(
                    "     it is dark until you trust a member from the room's trust offers — and they join this room"
                ),
                Some(reach) => println!("     {} can reach it now", listed(reach, "")),
                None => println!(
                    "     who can reach it is not known just now: this node's keyring is not known yet (`vox trust list` says why)"
                ),
            }
            Ok(())
        }
        // The node's reason, as `vox service add` without a daemon gives it.
        Ok(Frame::Error { reason }) => {
            Err(AppError::Usage(format!("cannot offer {tag:?}: {reason}")))
        }
        Ok(other) => Err(crate::client::unexpected(&other)),
        Err(e) => Err(AppError::Usage(e.to_string())),
    }
}

/// `vox service remove`, asked of the node already running this profile.
///
/// The one-shot form opens the profile itself, which redb refuses while a daemon holds it
/// — and a running host is exactly when removing a service matters, because that is when
/// it is carrying sessions the removal must cut (PRD-001 R22). The request is the one
/// daemon makes when a share ends; it only ever narrows what is exposed.
///
/// # Errors
/// If the node cannot be reached, the room is unknown, or the service was not offered.
pub async fn service_remove(paths: &Paths, room: &str, tag: &str) -> Result<(), AppError> {
    let mut client = attach(paths).await?;
    let channel_id = room_of(&mut client, room).await?;
    // What it is to cut, said before it is done (ADR-028 E-5).
    let which = room_named(&mut client, channel_id).await;
    let sessions = live_tunnels(paths, |_, service, inbound| inbound && service == tag).await;
    let said: Vec<String> = sessions.iter().map(|(_, t)| t.clone()).collect();
    println!("vox: about to stop offering {tag:?} in {which}");
    println!(
        "     its live sessions are to be cut: {}",
        listed(&said, "none is open")
    );
    match client
        .request(&Request::RemoveService {
            channel_id,
            service_tag: tag.to_owned(),
        })
        .await
    {
        Ok(Frame::Ok) => {
            let (cut, open) = cut_since(paths, sessions).await;
            println!(
                "vox: no longer offering {tag:?}; live sessions cut: {}",
                listed(&cut, "none was open")
            );
            if !open.is_empty() {
                println!(
                    "     still open: {} — `vox tunnel close` ends one",
                    listed(&open, "")
                );
            }
            Ok(())
        }
        // The node's reason, as `vox service remove` without a daemon gives it (V210-83).
        Ok(Frame::Error { reason }) => {
            Err(AppError::Usage(format!("cannot remove {tag:?}: {reason}")))
        }
        Ok(other) => Err(crate::client::unexpected(&other)),
        Err(e) => Err(AppError::Usage(e.to_string())),
    }
}

/// `vox service list`, asked of the node already running this profile (V030-24).
///
/// `add` and `remove` go to the daemon (V030-06), but `list` opened the profile itself, which
/// redb refuses while the daemon holds it: a person who had just added a service could not list
/// it. It prints what the one-shot form prints (`tunnel_cli::service_list`).
///
/// # Errors
/// If the node cannot be reached, the room is unknown, or the node cannot say.
pub async fn service_list(paths: &Paths, room: &str, json: bool) -> Result<(), AppError> {
    let mut client = attach(paths).await?;
    let channel_id = room_of(&mut client, room).await?;
    let proxy = match crate::client::one_shot(paths) {
        Ok(at) => vox_core::node::nameipc::proxy(&at)
            .await
            .map_err(|e| e.to_string()),
        Err(e) => Err(e.to_string()),
    };
    let mut printer = crate::tunnel_cli::ServiceListPrinter::new(
        channel_id,
        proxy,
        json,
        crate::client::name_of(paths)?.to_string(),
    );
    let mut after = None;
    let mut revision = None;
    loop {
        match client
            .request(&Request::Services {
                channel_id,
                after,
                revision,
            })
            .await?
        {
            Frame::Services {
                room,
                services,
                shared,
                next,
                revision: current,
            } => {
                printer.page(&room, &services, &shared);
                revision = Some(current);
                match next {
                    Some(next) => after = Some(next),
                    None => {
                        printer.finish();
                        return Ok(());
                    }
                }
            }
            Frame::Error { reason } => {
                return Err(AppError::Usage(format!(
                    "cannot list that room's services: {reason}"
                )))
            }
            other => return Err(crate::client::unexpected(&other)),
        }
    }
}

/// `vox room handoff` — relinquish a resource and reserve it for another harness,
/// named by fingerprint (a unique prefix of a room member's), and optionally one exact
/// session of it.
///
/// # Errors
/// Exit 1 if this session does not hold it, 3 on a version refusal, 4 on a conflict.
#[allow(clippy::too_many_arguments)]
pub async fn handoff_resource(
    paths: &Paths,
    room: &str,
    resource: &str,
    to: &str,
    to_session: Option<&str>,
    ttl_secs: Option<u64>,
    opts: &CoordOpts,
) -> Result<(), AppError> {
    if resource.trim().is_empty() {
        return Err(AppError::Usage("a handoff needs a resource".into()));
    }
    // Resolve the recipient **here, once, by the sender**, to a full fingerprint. A
    // petname is local to whoever typed it, so a handoff that named one would resolve
    // to different owners on different nodes (ADR-021 F2).
    let to_fp = {
        let (mut client, cid, _) = open_room(paths, room).await?;
        let members = members_of(&mut client, cid).await?;
        crate::ident::resolve_member(to, &members, crate::ident::names())
            .map_err(|e| AppError::Usage(format!("refusing --to: {e}")))?
    };
    let ttl = ttl_secs.unwrap_or(claim::DEFAULT_HANDOFF_TTL_SECS);
    if ttl == 0 {
        return Err(AppError::Usage(
            "--ttl 0 would make a handoff that is over before it begins".into(),
        ));
    }
    let mut data = serde_json::Map::new();
    data.insert("resource".into(), resource.into());
    data.insert("to_fp".into(), claim::b32(&to_fp).into());
    // The fingerprint, not the word typed: a name is the poster's own and means nothing elsewhere.
    data.insert("to".into(), claim::b32(&to_fp).into());
    data.insert("ttl_secs".into(), ttl.into());
    if let Some(s) = to_session.filter(|s| !s.is_empty()) {
        let (mut client, cid, _) = open_room(paths, room).await?;
        let handle = public_participant_of(&mut client, cid, &to_fp, s)
            .await
            .map_err(AppError::Usage)?;
        data.insert("to_session".into(), handle.into());
    }
    let done = run_op(
        paths,
        room,
        opts,
        claim::HANDOFF,
        data,
        format!("handing {resource} to {}", crate::ident::name_of(&to_fp)),
    )
    .await?;
    let (ok, said) = match (&done.outcome, done.posting.after.fold.resources.get(resource)) {
        (Some(Outcome::Applied), Some(State::Pending { deadline_millis, .. })) => (
            true,
            format!(
                "{resource} is reserved for {}{} until {}; it completes when that session claims it",
                &crate::ident::name_of(&to_fp),
                to_session.map(|s| format!("/{}", session_name(s))).unwrap_or_default(),
                millis_as_time(*deadline_millis)
            ),
        ),
        (Some(Outcome::Applied), _) => (true, format!("{resource} was handed off and has since moved on")),
        (Some(Outcome::NoEffect(why)), _) => (false, format!("{resource} was not handed off: {why}")),
        (other, _) => (
            false,
            format!("{resource} was not handed off: {}", outcome_words(other.as_ref())),
        ),
    };
    report(&done, claim::HANDOFF, resource, opts, ok, &said)
}

/// `vox room decline` — refuse a handoff pending for this session. The resource is
/// **freed**, not returned to the sender.
///
/// # Errors
/// Exit 1 if no handoff is pending for this session, 3 or 4 as the other verbs.
pub async fn decline_resource(
    paths: &Paths,
    room: &str,
    resource: &str,
    opts: &CoordOpts,
) -> Result<(), AppError> {
    let mut data = serde_json::Map::new();
    data.insert("resource".into(), resource.into());
    let done = run_op(
        paths,
        room,
        opts,
        vox_agentcomms::envelope::work::DECLINE,
        data,
        format!("declining the handoff of {resource}"),
    )
    .await?;
    let (ok, said) = match &done.outcome {
        Some(Outcome::Applied) => (true, format!("declined {resource}; it is free")),
        Some(Outcome::NoEffect(why)) => (false, format!("{resource} was not declined: {why}")),
        other => (
            false,
            format!(
                "{resource} was not declined: {}",
                outcome_words(other.as_ref())
            ),
        ),
    };
    report(
        &done,
        vox_agentcomms::envelope::work::DECLINE,
        resource,
        opts,
        ok,
        &said,
    )
}

/// `vox room renew` — extend this session's current holding of a resource.
///
/// The renewal names the acquisition it extends, read from the board at the moment of
/// asking, so a renewal that arrives late cannot revive an expired holding or extend
/// a later one (ADR-021 §4).
///
/// # Errors
/// Exit 1 if this session does not hold it, 3 or 4 as the other verbs.
pub async fn renew_resource(
    paths: &Paths,
    room: &str,
    resource: &str,
    opts: &CoordOpts,
) -> Result<(), AppError> {
    let session = coord::require_posting_session(paths, opts.session.as_deref())?;
    let acquisition = {
        let (mut client, cid, _) = open_room(paths, room).await?;
        let snap = coord::snapshot(&mut client, cid).await?;
        let handle = vox_core::node::public_participant::existing(paths, &cid, &session)
            .map_err(AppError::Usage)?
            .unwrap_or_default();
        let me = Owner {
            author: snap.me,
            session: handle,
        };
        match snap.fold.resources.get(resource) {
            Some(State::Held {
                owner, acquisition, ..
            }) if owner.author == me.author
                && vox_core::node::public_participant::matches_own(
                    &me.session,
                    &session,
                    &owner.session,
                ) =>
            {
                *acquisition
            }
            _ => {
                return Err(AppError::Usage(format!(
                    "this session ({session}) does not hold {resource}, so there is \
                     nothing to renew"
                )))
            }
        }
    };
    let mut data = serde_json::Map::new();
    data.insert("resource".into(), resource.into());
    data.insert("acquisition".into(), claim::b32(&acquisition).into());
    let done = run_op(
        paths,
        room,
        opts,
        claim::RENEW,
        data,
        format!("renewing {resource}"),
    )
    .await?;
    let (ok, said) = match (
        &done.outcome,
        done.posting.after.fold.resources.get(resource),
    ) {
        (
            Some(Outcome::Applied),
            Some(State::Held {
                expires_millis: Some(e),
                ..
            }),
        ) => (
            true,
            format!("renewed {resource} until {}", millis_as_time(*e)),
        ),
        (Some(Outcome::NoEffect(why)), _) => (false, format!("{resource} was not renewed: {why}")),
        (other, _) => (
            false,
            format!(
                "{resource} was not renewed: {}",
                outcome_words(other.as_ref())
            ),
        ),
    };
    report(&done, claim::RENEW, resource, opts, ok, &said)
}

/// `vox room board` — what is held or pending, by whom, until when; whether
/// coordination is allowed at all; and every operation that had no effect and why.
///
/// A pure function of the log under this version, so every worker on it computes the
/// same board.
///
/// # Errors
/// If the node cannot be reached or the room is unknown.
pub async fn board(
    paths: &Paths,
    room: &str,
    json: bool,
    session: Option<&str>,
) -> Result<(), AppError> {
    use vox_core::node::work_board::{Row, Section};
    let (mut client, cid, room_key) = open_room(paths, room).await?;
    let source = coord::session(session).unwrap_or_default();
    let session = vox_core::node::public_participant::existing(paths, &cid, &source)
        .map_err(AppError::Usage)?
        .unwrap_or_default();
    let first = board_page(&mut client, cid, Section::Claims, None).await?;
    let me = Owner {
        author: first.me,
        session: session.clone(),
    };
    let anchor = first.cursor.clone();
    let mut out = std::io::stdout().lock();
    if json {
        let mut header = serde_json::json!({
            "schema": "vox.room.board/1", "room": room_key,
            "me": {"author": claim::b32(&me.author), "session": session},
            "version": first.version,
            "coordination": if first.refused { "refused" } else { "ok" },
            "position": {"entries": first.entries, "last": first.last.as_ref().map(claim::b32)},
            "now_millis": first.cursor.now_millis,
        })
        .to_string();
        header.pop();
        write!(out, "{header}")?;
    }
    let mut first_page = Some(first);
    for (section, field) in [
        (Section::Claims, "resources"),
        (Section::Participants, "participants"),
        (Section::Violations, "violations"),
        (Section::Work, "work"),
    ] {
        if !json && section == Section::Violations {
            continue;
        }
        if json {
            write!(out, ",\"{field}\":[")?;
        }
        let mut cursor = anchor.clone();
        cursor.section = section;
        let mut page = match first_page.take() {
            Some(page) => page,
            None => board_page(&mut client, cid, section, Some(cursor)).await?,
        };
        let mut count = 0usize;
        loop {
            for row in page.rows {
                match row {
                    Row::Claim { resource, state } => {
                        if json {
                            if count != 0 {
                                write!(out, ",")?;
                            }
                            write!(out, "{}", state_json(&resource, &state, &me))?;
                        } else {
                            let line = match &state {
                                State::Held {
                                    owner,
                                    expires_millis,
                                    ..
                                } => {
                                    let mine = if *owner == me { " (you)" } else { "" };
                                    let expiry = expires_millis
                                        .map(|e| {
                                            format!(
                                                " expires in {}s",
                                                e.saturating_sub(anchor.now_millis).div_ceil(1_000)
                                            )
                                        })
                                        .unwrap_or_default();
                                    format!("{}\t{}{mine}{expiry}", name(&resource), who(owner))
                                }
                                State::Pending {
                                    from,
                                    to_fp,
                                    to_session,
                                    deadline_millis,
                                    ..
                                } => format!(
                                    "{}\tpending handoff from {} to {}{}{} (lapses in {}s)",
                                    name(&resource),
                                    who(from),
                                    crate::ident::name_of(to_fp),
                                    to_session
                                        .as_ref()
                                        .map(|s| format!("/{}", session_name(s)))
                                        .unwrap_or_default(),
                                    if state.is_eligible(&me) {
                                        " — you may claim or decline it"
                                    } else {
                                        ""
                                    },
                                    deadline_millis
                                        .saturating_sub(anchor.now_millis)
                                        .div_ceil(1_000)
                                ),
                            };
                            writeln!(out, "{line}")?;
                        }
                        count += 1;
                    }
                    Row::Participant(p) => {
                        if json {
                            if count != 0 {
                                write!(out, ",")?;
                            }
                            write!(
                                out,
                                "{}",
                                serde_json::json!({"author": claim::b32(&p.author), "session": p.session,
                                "stamp": p.stamp.token(), "version": p.stamp.carried(&page.version),
                                "last_millis": p.last_millis, "entry_hash": claim::b32(&p.entry_hash)})
                            )?;
                        } else if p.stamp != vox_agentcomms::version::Stamp::Match {
                            writeln!(out, "work coordination refused: worker {} session {} last announced claim rules {} at {}; required {}",
                                crate::ident::name_of(&p.author), session_name(&p.session), p.stamp.describe(&page.version), millis_as_time(p.last_millis), page.version)?;
                        }
                        count += 1;
                    }
                    Row::Violation { first, text, .. } => {
                        if json {
                            if first {
                                if count != 0 {
                                    write!(out, ",")?;
                                }
                                count += 1;
                            }
                            write!(out, "{text}")?;
                        }
                    }
                    Row::Work(work) => {
                        if json {
                            if count != 0 {
                                write!(out, ",")?;
                            }
                            write!(
                                out,
                                "{}",
                                serde_json::json!({"member": claim::b32(&work.member), "session": work.session,
                                "type": work.kind, "entry_hash": claim::b32(&work.entry), "author": claim::b32(&work.author),
                                "from": work.from, "resource": work.resource, "tags": work.tags, "work": work.work, "body": work.body})
                            )?;
                        } else if !["claim", "handoff"].contains(&work.kind.as_str()) {
                            writeln!(
                                out,
                                "{}\t{}{}: {} {} {}",
                                work.kind,
                                crate::ident::name_of(&work.member),
                                if work.session.is_empty() {
                                    String::new()
                                } else {
                                    format!("/{}", session_name(&work.session))
                                },
                                vox_agentcomms::envelope::shown(&work.body, 512),
                                name(&work.work),
                                work.tags
                                    .iter()
                                    .map(|t| name(t))
                                    .collect::<Vec<_>>()
                                    .join(" ")
                            )?;
                        }
                        count += 1;
                    }
                }
            }
            let Some(next) = page.next else {
                break;
            };
            page = board_page(&mut client, cid, section, Some(next)).await?;
        }
        if json {
            write!(out, "]")?;
        } else if section == Section::Claims && count == 0 {
            writeln!(out, "nothing is claimed")?;
        }
    }
    if json {
        writeln!(out, "}}")?;
    }
    Ok(())
}

pub(crate) async fn board_page(
    client: &mut vox_core::node::ipc::IpcClient,
    room: vox_core::hash::Digest32,
    section: vox_core::node::work_board::Section,
    after: Option<vox_core::node::work_board::Cursor>,
) -> Result<vox_core::node::work_board::Page, AppError> {
    use vox_core::node::{
        ipc::{Frame, Request},
        work_board::Query,
    };
    let query = serde_json::to_string(&Query {
        section,
        member: None,
        after,
    })
    .map_err(|e| AppError::Usage(e.to_string()))?;
    match client
        .request(&Request::WorkBoard {
            channel_id: room,
            query,
        })
        .await
        .map_err(|e| AppError::Usage(e.to_string()))?
    {
        Frame::WorkBoard { page } => serde_json::from_str(&page)
            .map_err(|e| AppError::Usage(format!("invalid daemon work board: {e}"))),
        other => Err(crate::client::unexpected(&other)),
    }
}

// ---------------------------------------------------------------------------
// File exchange (ADR-020 §11, M19.8)
// ---------------------------------------------------------------------------
//
// **The bytes never enter the log.** They ride a room-bound service — the same
// ADR-013/017 machinery `vox serve` uses — and what goes on the log is a signed
// announcement naming the file, its size and its **SHA-256**. That is the decider's
// own idiom, `nc -l` one side and `cat file | nc` the other, with the address
// become a `.vox` name: no routable address, no firewall hole, no VPN, and the
// bytes end-to-end encrypted because the overlay already is.
//
// Two properties follow, and both are deliberate:
//
//   - the **announcement is durable** — it is a log entry, so an agent asleep when
//     the file was offered still sees it on waking;
//   - the **bytes are live** — the sender must still be serving, so a late
//     collector may find the offer gone. A refusal explains that the offer may be gone,
//     access may have ended, or the service may not have answered; it invents no known cause.
//
// **Nobody is granted anything.** Reach is gated on the offering node's current trust
// keyring plus room authorship. A readable announcement proves past access, not current
// trust: it remains readable after the sharer withdraws trust (ADR-055).
//
// The hash earns its place for a reason unrelated to secrecy: `cat | nc` **truncates
// silently**. The connection drops, the receiver gets a partial file, and `nc` exits
// 0. Verifying against a hash the sender signed turns that into a loud failure.

/// The envelope type an offer is announced with.
pub(crate) const FILE: &str = vox_core::node::shares::FILE;

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// An offer read off the room's log.
struct Offer {
    /// The announcement's entry.
    entry: Digest32,
    /// When it was announced, milliseconds.
    created_ms: u64,
    author: Digest32,
    name: String,
    size: u64,
    sha256: String,
    tag: String,
    /// Served over HTTP, as `vox share` serves; an announcement without it is answered with the
    /// raw bytes.
    http: bool,
    /// How many files a folder lists (ADR-028 F-8); `None` for a file. Its list is fetched from
    /// the sharer, and taken only if its SHA-256 is `sha256`.
    files: Option<u64>,
}

/// `vox room get` — collect an offered file and verify it.
///
/// **Where it lands is the receiver's decision, never the sender's** (PRD-001 R18, D4). The
/// offer's `name` is text another member wrote, and it used to become the path as written:
/// `../../.ssh/authorized_keys` or `/etc/…` was honoured, `File::create` truncated whatever was
/// there before a single byte was verified, and a mismatch then *deleted* it. Now:
///
/// - the file goes into the node's files directory for the room, `<data root>/nodes/<node>/files/
///   <room>/` (ADR-028 F-4), or `--dir` when the person names another, under the sender's name
///   reduced to a bare file name ([`safe_file_name`]); `--out` names an exact path instead.
///   Nothing is written outside the node's files directory unless the person asked for it here;
/// - **nothing that exists is ever overwritten**: a taken name gets a ` (1)`, ` (2)` … suffix,
///   and an `--out` that exists is refused;
/// - the bytes go to a hidden `.part` file beside it, and only a transfer whose SHA-256 and size
///   match the announcement is linked into place; anything else removes the `.part` and nothing
///   else.
///
/// # Errors
/// If the node cannot be reached, the room is unknown, no matching offer exists, the
/// destination is unusable, the transfer cannot be established, stalls, sends more than was
/// announced, or **does not match the announced hash** — in every one of which nothing is left
/// behind and nothing that was there before is touched.
pub async fn get_file(
    paths: &Paths,
    room: &str,
    selector: &str,
    dir: Option<&std::path::Path>,
    out: Option<&std::path::Path>,
) -> Result<(), AppError> {
    let mut client = attach(paths).await?;
    let channel_id = room_of(&mut client, room).await?;
    let rows = match client.read_structured(channel_id, &[FILE], &[]).await {
        Ok(Frame::Rows { rows }) => rows,
        Ok(Frame::Error { reason }) => return Err(AppError::Usage(reason)),
        Ok(other) => return Err(crate::client::unexpected(&other)),
        Err(e) => return Err(AppError::Usage(e.to_string())),
    };

    // Newest first: re-offering a file supersedes. But **an offer that has ended does not
    // hide one that is still served** (V210-84): each offer has a tag of its own, so the newest
    // match may be one whose share has stopped while an older offer of the same file
    // still runs. So the older offers are tried in turn — but only those of **the same file
    // from the same member** as the newest match: same author, same SHA-256. A fallback to
    // anything else would hand over a different file that only shares a name.
    let mut offers: Vec<Offer> = Vec::new();
    // Older matches outside that group — a different file, or the same file from another
    // member. Never collected in its place; if the get fails, the live ones are named in the
    // error by their exact tag, which selects exactly that offer.
    let mut others: Vec<Offer> = Vec::new();
    for r in rows.iter().rev() {
        let Ok(env) = Envelope::parse(&r.text) else {
            continue;
        };
        if env.kind != FILE {
            continue;
        }
        let d = &env.data;
        let field = |k: &str| d.get(k).and_then(|v| v.as_str()).map(str::to_owned);
        let (Some(name), Some(sha256), Some(tag), Some(size)) = (
            field("name"),
            field("sha256"),
            field("tag"),
            d.get("size").and_then(serde_json::Value::as_u64),
        ) else {
            continue;
        };
        let http = d
            .get("http")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let matches = name == selector || sha256.starts_with(selector) || tag == selector;
        if !matches || offers.iter().any(|o| o.author == r.author && o.tag == tag) {
            continue;
        }
        // A folder says how many files its list holds (ADR-028 F-8); the list is fetched, and
        // checked against the announced SHA-256, before any file is.
        let files = match d.get("files") {
            None => None,
            Some(v) => Some(v.as_u64().ok_or_else(|| {
                AppError::Usage(format!(
                    "{name}'s announcement does not say how many files it holds"
                ))
            })?),
        };
        let offer = Offer {
            entry: r.entry_hash,
            created_ms: r.created_millis.min(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
            ),
            author: r.author,
            name,
            size,
            sha256,
            tag,
            http,
            files,
        };
        match offers.first() {
            Some(newest) if newest.author != offer.author || newest.sha256 != offer.sha256 => {
                if others.len() < MAX_OFFERS_TRIED {
                    others.push(offer);
                }
                continue;
            }
            _ => offers.push(offer),
        }
        // Each try that is not served costs a dial; this many is past any real case of one
        // file offered again while an older offer of it still runs.
        if offers.len() == MAX_OFFERS_TRIED {
            break;
        }
    }
    // **A file a Session sent out** (ADR-029 DR-1.8, #546): announced inside the Session, so only
    // a member that can open it finds it, by its name, SHA-256, tag or entry.
    // Newest first, through the daemon's index of files out, never the Sessions' whole history
    // (ADR-034 FR-4, FR-5).
    let mut before = None;
    'pages: while offers.is_empty() {
        let which = vox_core::node::drive::SessionFilter::FilesOut;
        let (rows, older) = match client.session_page(channel_id, which, before).await {
            Ok(Frame::SessionPageWithGap { rows, older, .. }) => (rows, older),
            Ok(Frame::Error { reason }) => return Err(AppError::Usage(reason)),
            Ok(other) => return Err(crate::client::unexpected(&other)),
            Err(error) => {
                return Err(AppError::Usage(format!(
                    "could not search the Session's files: {error}"
                )))
            }
        };
        before = rows.first().map(|r| r.entry_hash).filter(|_| older > 0);
        {
            let me = client.me();
            for r in rows.iter().rev().filter(|r| Some(r.author) != me) {
                let Ok(v) = serde_json::from_str::<serde_json::Value>(&r.body) else {
                    continue;
                };
                if v["kind"] != "file" || v["dir"] != "out" {
                    continue;
                }
                let field = |k: &str| v.get(k).and_then(|x| x.as_str()).map(str::to_owned);
                let (Some(name), Some(sha256), Some(tag), Some(size)) = (
                    field("name"),
                    field("sha256"),
                    field("tag"),
                    v.get("size").and_then(serde_json::Value::as_u64),
                ) else {
                    continue;
                };
                let entry = vox_core::node::link::b32_encode(&r.entry_hash);
                let matches = name == selector
                    || sha256.starts_with(selector)
                    || tag == selector
                    || (selector.len() >= 8 && entry.starts_with(selector));
                if !matches {
                    continue;
                }
                offers.push(Offer {
                    entry: r.entry_hash,
                    created_ms: r.created_millis.min(
                        std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX)),
                    ),
                    author: r.author,
                    name,
                    size,
                    sha256,
                    tag,
                    http: v
                        .get("http")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false),
                    files: v.get("files").and_then(serde_json::Value::as_u64),
                });
                break 'pages;
            }
        }
        if before.is_none() {
            break;
        }
    }
    if offers.is_empty() {
        return Err(AppError::Usage(format!(
            "no offer in this room matches {selector:?} — `{}` shows what was announced",
            vox_text::shell::node_command(
                &["vox", "room", "read", &id(&channel_id)],
                crate::client::name_of(paths)?.as_str()
            )
        )));
    }

    let mut first_error = None;
    let tried = offers.len();
    for (i, offer) in offers.iter().enumerate() {
        let result = collect_offer(&mut client, paths, channel_id, offer, dir, out).await;
        match result {
            Ok(()) => return Ok(()),
            Err(e) => {
                if i + 1 < tried {
                    eprintln!(
                        "vox: the offer {} of {} was not collected ({e}); trying an older offer \
                         of it",
                        offer.tag, offer.name
                    );
                }
                first_error.get_or_insert(e);
            }
        }
    }
    let Some(e) = first_error else {
        return Err(AppError::Usage(format!(
            "no offer matching {selector:?} was tried"
        )));
    };
    // The other matches that are still served, newest first, one per member and file: a
    // suggestion that names an ended offer, or that a selector would redirect to the ended
    // newest match, is a command that fails.
    let newest = &offers[0];
    let mut live: Vec<&Offer> = Vec::new();
    for o in &others {
        if live
            .iter()
            .any(|l| l.author == o.author && l.sha256 == o.sha256)
        {
            continue;
        }
        if offer_is_live(&mut client, channel_id, o).await {
            live.push(o);
        }
    }
    if tried == 1 && live.is_empty() {
        return Err(e);
    }
    let mut said = if tried > 1 {
        format!(
            "{e} (and {} older offer{} of it could not be collected either)",
            tried - 1,
            if tried > 2 { "s" } else { "" }
        )
    } else {
        e.to_string()
    };
    // Say what else answers to the selector and is served, and how to ask for exactly it,
    // rather than silently collecting it instead.
    for o in live {
        use std::fmt::Write as _;
        let short = &o.sha256[..o.sha256.len().min(16)];
        let who = crate::ident::name_of(&o.author);
        if o.sha256 == newest.sha256 {
            let _ = write!(
                said,
                "\n       the same file is also offered by {who}: `{}`",
                vox_text::shell::node_command(
                    &["vox", "room", "get", room, &o.tag],
                    crate::client::name_of(paths)?.as_str()
                )
            );
        } else {
            let _ = write!(
                said,
                "\n       a different file also matches {selector:?}: {} ({} bytes, sha256 \
                 {short}, offered by {who}) — collect exactly it with `vox room get {room} {}`",
                o.name, o.size, o.tag
            );
        }
    }
    Err(AppError::Usage(said))
}

/// Whether `offer` is still served: forwarded to, it sends its first byte. An ended offer is
/// refused by its host and the connection closes without one. An empty file sends nothing
/// either way, so one is taken as served when the connection is accepted and ends cleanly.
async fn offer_is_live(client: &mut IpcClient, channel_id: Digest32, offer: &Offer) -> bool {
    use tokio::io::AsyncReadExt as _;
    const PROBE: std::time::Duration = std::time::Duration::from_secs(10);
    let Ok(Frame::Bound { local }) = client
        .request(&Request::Forward {
            channel_id,
            host: offer.author,
            service_tag: offer.tag.clone(),
            local: "127.0.0.1:0".into(),
        })
        .await
    else {
        return false;
    };
    let answered = async {
        let mut sock = tokio::net::TcpStream::connect(&local).await.ok()?;
        // A `vox share` offer is HTTP: it answers once asked, as `receive` asks.
        if offer.http {
            use tokio::io::AsyncWriteExt as _;
            let req = format!(
                "GET /{} HTTP/1.1\r\nHost: vox\r\nConnection: close\r\n\r\n",
                offer.name
            );
            sock.write_all(req.as_bytes()).await.ok()?;
        }
        let mut byte = [0u8; 1];
        sock.read(&mut byte).await.ok()
    };
    let live = match tokio::time::timeout(PROBE, answered).await {
        Ok(Some(n)) => n > 0 || offer.size == 0,
        _ => false,
    };
    let _ = client.request(&Request::StopForward { local }).await;
    live
}

/// The most matching offers `vox room get` tries, newest first (V210-84).
const MAX_OFFERS_TRIED: usize = 16;

/// Collect one offer: choose where it lands, forward to it, transfer, verify.
async fn collect_offer(
    client: &mut IpcClient,
    paths: &Paths,
    channel_id: Digest32,
    offer: &Offer,
    dir: Option<&std::path::Path>,
    out: Option<&std::path::Path>,
) -> Result<(), AppError> {
    let managed = out.is_none() && dir.is_none();
    if let Some(count) = offer.files {
        if out.is_some() {
            return Err(AppError::Usage(format!(
                "{} is a folder, and --out names one file: use --dir",
                offer.name
            )));
        }
        return collect_folder(client, paths, channel_id, offer, count, dir).await;
    }
    let dest = match out {
        Some(exact) => {
            if exact.symlink_metadata().is_ok() {
                return Err(AppError::Usage(format!(
                    "{} already exists; `vox room get` never overwrites a file — choose \
                     another --out, or leave it out to use the download directory",
                    exact.display()
                )));
            }
            Destination::Exact(exact.to_owned())
        }
        None => {
            let dir = match dir {
                Some(d) => {
                    std::fs::create_dir_all(d).map_err(|e| {
                        AppError::Usage(format!("cannot use {} for the file: {e}", d.display()))
                    })?;
                    d.to_owned()
                }
                None => {
                    paths
                        .verify_profile()
                        .map_err(|e| AppError::Usage(e.to_string()))?;
                    let d = vox_core::node::pulls::room_dir(paths, &channel_id);
                    vox_core::node::paths::create_private_dir(&d).map_err(|e| {
                        AppError::Usage(format!("cannot use {} for the file: {e}", d.display()))
                    })?;
                    d
                }
            };
            Destination::Into(dir, safe_file_name(&offer.name))
        }
    };

    // **A pull never fills the disk** (ADR-028 F-3): one that would leave less than the reserve
    // free is refused before anything is dialled.
    if let Some(why) = vox_core::node::pulls::short_of_space(&dest.dir(), offer.size) {
        return Err(AppError::Usage(format!(
            "refusing to pull {} ({}): {why}",
            safe_file_name(&offer.name),
            vox_core::node::pulls::bytes(offer.size)
        )));
    }

    let (bound, mut events) = open_forward(client, paths, channel_id, offer).await?;
    let mut started = false;
    let mut diagnose = false;
    let result = collect(&bound, &dest, offer, managed.then_some(paths))
        .await
        .map_err(|(e, got)| {
            started = got > 0;
            diagnose = e.can_diagnose();
            AppError::Usage(e.into_reason())
        })
        .and_then(|placed| {
            // **A copy in the node's files directory ends with its message** (ADR-028 F-5): it is
            // recorded so the daemon deletes it then. One the person put elsewhere is theirs.
            if managed {
                vox_core::node::pulls::record(
                    paths,
                    &vox_core::node::pulls::Pulled {
                        room: channel_id,
                        entry: offer.entry,
                        path: placed,
                        created_ms: offer.created_ms,
                        folder: None,
                        files: Vec::new(),
                    },
                )
                .map_err(|e| {
                    AppError::Usage(format!("the file landed, but cannot be recorded: {e}"))
                })?;
            }
            Ok(())
        });
    let _ = client
        .request(&Request::StopForward {
            local: bound.clone(),
        })
        .await;
    match result {
        // Only transport failures can be explained by the node's tunnel events.
        Err(e) if diagnose => match events.as_mut() {
            Some(ev) => Err(why_not_collected(client, ev, channel_id, offer, started)
                .await
                .unwrap_or(e)),
            None => Err(e),
        },
        other => other,
    }
}

/// Open a forward to `offer`'s service, after following the node's events so that why a transfer
/// fails can be said (ADR-020 11.8). Returns the forward's local address and that event stream.
async fn open_forward(
    client: &mut IpcClient,
    paths: &Paths,
    channel_id: Digest32,
    offer: &Offer,
) -> Result<(String, Option<IpcClient>), AppError> {
    // **Why a transfer failed is the node's to say** (ADR-020 11.8): followed from before the
    // forward opens, so its refusal is not missed.
    let events = match crate::client::one_shot(paths) {
        Ok(at) => crate::client::events(&at, &paths.account()).await.ok(),
        Err(_) => None,
    };
    let bound = match client
        .request(&Request::Forward {
            channel_id,
            host: offer.author,
            service_tag: offer.tag.clone(),
            local: "127.0.0.1:0".into(),
        })
        .await
    {
        Ok(Frame::Bound { local }) => local,
        // The sender was reached and is serving; this member's connection to it is full. Which
        // tunnels hold it is said too, from the node's own list (`vox status`).
        Ok(Frame::Error { reason })
            if reason == vox_core::node::api::Fault::TunnelLimit.explain() =>
        {
            let open = tunnels_to(paths, &offer.author).await;
            return Err(AppError::Usage(format!(
                "cannot collect the offer: {reason}{}",
                if open.is_empty() {
                    String::new()
                } else {
                    format!("\n       open to it now: {}", open.join(", "))
                }
            )));
        }
        Ok(Frame::Error { reason }) => {
            return Err(AppError::Usage(format!(
                "cannot reach the offer: {reason} — the sender may have stopped serving it, or \
                 may not have trusted this identity"
            )));
        }
        Ok(other) => return Err(crate::client::unexpected(&other)),
        Err(e) => return Err(AppError::Usage(e.to_string())),
    };
    Ok((bound, events))
}

/// `vox room get` of a folder (ADR-028 F-8): into the node's files directory for the room, where
/// an earlier get or pull of the same folder from the same member went, or into `--dir`. Only what
/// is not already there as listed is fetched; a file the person changed there is kept.
async fn collect_folder(
    client: &mut IpcClient,
    paths: &Paths,
    channel_id: Digest32,
    offer: &Offer,
    count: u64,
    dir: Option<&std::path::Path>,
) -> Result<(), AppError> {
    let managed = dir.is_none();
    let base = match dir {
        Some(d) => {
            std::fs::create_dir_all(d).map_err(|e| {
                AppError::Usage(format!("cannot use {} for the folder: {e}", d.display()))
            })?;
            d.to_owned()
        }
        None => {
            paths
                .verify_profile()
                .map_err(|e| AppError::Usage(e.to_string()))?;
            let d = vox_core::node::pulls::room_dir(paths, &channel_id);
            vox_core::node::paths::create_private_dir(&d).map_err(|e| {
                AppError::Usage(format!("cannot use {} for the folder: {e}", d.display()))
            })?;
            d
        }
    };
    let target = if managed {
        vox_core::node::pulls::folder_dir(paths, &base, &channel_id, &offer.author, &offer.name)
    } else {
        base.join(safe_file_name(&offer.name))
    };
    if let Some(why) = vox_core::node::pulls::short_of_space(&base, offer.size) {
        return Err(AppError::Usage(format!(
            "refusing to pull {}/ ({}): {why}",
            safe_file_name(&offer.name),
            vox_core::node::pulls::bytes(offer.size)
        )));
    }
    if managed {
        paths
            .verify_profile()
            .map_err(|e| AppError::Usage(e.to_string()))?;
    }
    std::fs::create_dir_all(&target).map_err(|e| {
        AppError::Usage(format!(
            "cannot use {} for the folder: {e}",
            target.display()
        ))
    })?;
    let (bound, mut events) = open_forward(client, paths, channel_id, offer).await?;
    let at: std::net::SocketAddr = bound
        .parse()
        .map_err(|e| AppError::Usage(format!("the forward's address {bound}: {e}")))?;
    let listed =
        vox_core::node::folder::fetch_list(at, &offer.sha256.to_ascii_lowercase(), count).await;
    let shown = safe_file_name(&offer.name);
    let mut pull = vox_core::node::pulls::Pulled {
        room: channel_id,
        entry: offer.entry,
        path: target.clone(),
        created_ms: offer.created_ms,
        folder: Some((offer.author, shown.clone())),
        files: Vec::new(),
    };
    let pulled = match listed {
        Ok(list) => {
            let prior = if managed {
                vox_core::node::pulls::folder_prior(paths, &target, &list)
            } else {
                std::collections::BTreeMap::new()
            };
            // **A get cut short is resumed in the same place** (F-8): recorded before it starts,
            // in the node's files directory; one the person put elsewhere is theirs.
            pull.files = list
                .iter()
                .map(|f| (f.path.clone(), f.sha256.clone()))
                .collect();
            let begun = if managed {
                vox_core::node::pulls::begin(paths, &pull)
            } else {
                Ok(())
            };
            match begun {
                Ok(()) if managed => {
                    vox_core::node::folder::pull_profile(at, &target, &list, &prior, paths).await
                }
                Ok(()) => vox_core::node::folder::pull(at, &target, &list, &prior).await,
                Err(e) => Err((e.into(), vox_core::node::folder::Pulled::default())),
            }
        }
        Err(e) => Err((
            e.at(&format!("refusing to pull {}/", offer.name)),
            vox_core::node::folder::Pulled::default(),
        )),
    };
    let _ = client
        .request(&Request::StopForward {
            local: bound.clone(),
        })
        .await;
    let done = match pulled {
        Ok(done) => done,
        Err((e, done)) => {
            let reason = if e.can_diagnose() {
                match events.as_mut() {
                    Some(ev) => {
                        why_not_collected(client, ev, channel_id, offer, !done.fetched.is_empty())
                            .await
                            .map_or_else(|| e.into_reason(), |e| e.to_string())
                    }
                    None => e.into_reason(),
                }
            } else {
                e.into_reason()
            };
            return Err(AppError::Usage(format!(
                "{reason}; {} fetched before it stopped, and a get of it again keeps them",
                done.fetched.len()
            )));
        }
    };
    for path in &done.kept {
        println!("vox: {shown}/{path} was changed here; not replaced");
    }
    if managed {
        pull.files = done.placed.clone();
        vox_core::node::pulls::finish(paths, &pull).map_err(|e| {
            AppError::Usage(format!("the folder landed, but cannot be recorded: {e}"))
        })?;
    }
    println!(
        "vox: {}/ ({} files: {} fetched, {} already here) matches its announced SHA-256s",
        target.display(),
        count,
        done.fetched.len(),
        done.here
    );
    Ok(())
}

/// Adapt the shared refusal reader to IPC and supply the current signed-withdrawal projection.
async fn why_not_collected(
    client: &mut IpcClient,
    events: &mut IpcClient,
    channel_id: Digest32,
    offer: &Offer,
    started: bool,
) -> Option<AppError> {
    let refusal =
        vox_core::node::pulls::collection_refusal(&offer.tag, events, |events| async move {
            loop {
                match events.next().await {
                    Ok(Some(Frame::Event(event))) => return Some((event, events)),
                    Ok(Some(_)) => continue,
                    _ => return None,
                }
            }
        })
        .await?;
    let trust_withdrawn = if refusal.needs_signed_evidence() {
        // Absence of consent is not a withdrawal: only the existing signed-withdrawal
        // projection establishes it. Failure to obtain that evidence leaves the reason unknown.
        match client
            .exchange(&vox_core::node::snapshot::request_body())
            .await
        {
            Ok(reply) => vox_core::node::snapshot::NodeSnapshot::from_bytes(&reply)
                .ok()
                .flatten()
                .filter(|snap| snap.me == client.me())
                .and_then(|snap| snap.open.into_iter().find(|r| r.channel_id == channel_id))
                .is_some_and(|room| room.withdrawn.contains(&offer.author)),
            Err(_) => false,
        }
    } else {
        false
    };
    Some(AppError::Usage(refusal.explain(
        &offer.name,
        &crate::ident::name_of(&offer.author),
        started,
        trust_withdrawn,
    )))
}

/// Where a collected file is to land.
enum Destination {
    /// Into this directory, under this (already safe) name or the first free variant of it.
    Into(std::path::PathBuf, String),
    /// Exactly here, and only if nothing is.
    Exact(std::path::PathBuf),
}

impl Destination {
    /// The directory the `.part` file goes in: beside the destination, so the final step is
    /// a link on one filesystem and never a copy.
    fn dir(&self) -> std::path::PathBuf {
        match self {
            Destination::Into(dir, _) => dir.clone(),
            Destination::Exact(p) => p
                .parent()
                .filter(|d| !d.as_os_str().is_empty())
                .map_or_else(|| std::path::PathBuf::from("."), Path::to_owned),
        }
    }

    /// A name for the `.part` file.
    fn stem(&self) -> String {
        match self {
            Destination::Into(_, name) => name.clone(),
            Destination::Exact(p) => p.file_name().map_or_else(
                || "download".to_owned(),
                |n| n.to_string_lossy().into_owned(),
            ),
        }
    }
}

pub use vox_core::node::pulls::safe_file_name;
use vox_core::node::pulls::{numbered, CollectionFailure};

/// How long one read of the transfer may wait before the transfer is abandoned. A sender
/// that has gone quiet must not hold the collector for ever.
const READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Stream the offered bytes to a `.part` file beside `dest`, verify them, and only then link
/// them into place under a name nothing else holds.
async fn collect(
    bound: &str,
    dest: &Destination,
    offer: &Offer,
    paths: Option<&Paths>,
) -> Result<std::path::PathBuf, (CollectionFailure, u64)> {
    if let Some(paths) = paths {
        paths
            .verify_profile()
            .map_err(|e| (e.to_string().into(), 0))?;
    }
    let dir = dest.dir();
    // `create_new`, so the temporary file is never somebody else's either.
    let (part, file) = (0..1000)
        .find_map(|n| {
            let p = dir.join(format!(".{}.{}-{n}.part", dest.stem(), std::process::id()));
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&p)
                .ok()
                .map(|f| (p, f))
        })
        .ok_or_else(|| {
            (
                CollectionFailure::from(format!(
                    "cannot create a temporary file in {}",
                    dir.display()
                )),
                0,
            )
        })?;
    let result = receive(bound, file, &dir, offer).await;
    if let Some(paths) = paths {
        paths
            .verify_profile()
            .map_err(|e| (e.to_string().into(), 0))?;
    }
    let total = match result {
        Ok(total) => total,
        Err(e) => {
            // Retain progress separately from the failure's eligibility for tunnel diagnosis.
            let got = std::fs::metadata(&part).map_or(0, |m| m.len());
            // **Only the `.part` is removed.** It is the one file this collector created;
            // whatever was in the directory before is not its to delete.
            let _ = std::fs::remove_file(&part);
            return Err((e, got));
        }
    };
    let placed = place(&part, dest);
    let _ = std::fs::remove_file(&part);
    let placed = placed.map_err(|e| (e.to_string().into(), 0))?;
    println!(
        "vox: {} ({total} bytes) matches its announced SHA-256",
        placed.display()
    );
    Ok(placed)
}

/// Link a verified `.part` into place without replacing anything.
///
/// A hard link fails if the name is taken, which makes "is it free" and "take it" one step
/// — a rename would silently replace whatever appeared in between.
fn place(part: &Path, dest: &Destination) -> Result<std::path::PathBuf, AppError> {
    match dest {
        Destination::Exact(p) => std::fs::hard_link(part, p)
            .map(|()| p.clone())
            .map_err(|e| {
                AppError::Usage(format!(
                    "cannot put the file at {}: {e}; nothing was overwritten",
                    p.display()
                ))
            }),
        Destination::Into(dir, name) => {
            for n in 0..1000 {
                let candidate = dir.join(numbered(name, n));
                match std::fs::hard_link(part, &candidate) {
                    Ok(()) => return Ok(candidate),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => {
                        return Err(AppError::Usage(format!(
                            "cannot put the file at {}: {e}",
                            candidate.display()
                        )))
                    }
                }
            }
            Err(AppError::Usage(format!(
                "every name from {name} to {} is taken in {}",
                numbered(name, 999),
                dir.display()
            )))
        }
    }
}

/// Read the transfer into `file`, refusing more bytes than were announced, a stall, and any
/// result whose SHA-256 is not the announced one. Returns the byte count.
async fn receive(
    bound: &str,
    mut file: std::fs::File,
    dir: &std::path::Path,
    offer: &Offer,
) -> Result<u64, CollectionFailure> {
    // **A pull never fills the disk** (ADR-028 F-3): it stops below the reserve.
    let mut since = 0u64;
    use sha2::{Digest as _, Sha256};
    use tokio::io::AsyncReadExt as _;

    let mut sock = tokio::time::timeout(READ_TIMEOUT, tokio::net::TcpStream::connect(bound))
        .await
        .map_err(|_| CollectionFailure::transport("the forward did not answer"))?
        .map_err(|e| CollectionFailure::transport(format!("connecting to the forward: {e}")))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total: u64 = 0;
    if offer.http {
        use tokio::io::AsyncWriteExt as _;
        let req = format!(
            "GET /{} HTTP/1.1\r\nHost: vox\r\nConnection: close\r\n\r\n",
            offer.name
        );
        sock.write_all(req.as_bytes())
            .await
            .map_err(|e| CollectionFailure::transport(format!("asking for the file: {e}")))?;
        // Skip the response head; whatever follows it is the body.
        let mut head = Vec::new();
        let body_start = loop {
            let n = tokio::time::timeout(READ_TIMEOUT, sock.read(&mut buf))
                .await
                .map_err(|_| CollectionFailure::transport("the sharer did not answer"))?
                .map_err(|e| CollectionFailure::transport(format!("reading the reply: {e}")))?;
            if n == 0 {
                return Err(if head.is_empty() {
                    CollectionFailure::transport("the sharer closed before answering")
                } else {
                    "the sharer closed before answering".into()
                });
            }
            head.extend_from_slice(&buf[..n]);
            if let Some(i) = head.windows(4).position(|w| w == b"\r\n\r\n") {
                break i + 4;
            }
            if head.len() > 16 * 1024 {
                return Err("the sharer's reply is not HTTP".into());
            }
        };
        if !head.starts_with(b"HTTP/1.1 200") && !head.starts_with(b"HTTP/1.0 200") {
            return Err("the sharer refused the request".into());
        }
        let rest = &head[body_start..];
        hasher.update(rest);
        std::io::Write::write_all(&mut file, rest)
            .map_err(|e| format!("writing the download: {e}"))?;
        total += rest.len() as u64;
    }
    loop {
        let n = tokio::time::timeout(READ_TIMEOUT, sock.read(&mut buf))
            .await
            .map_err(|_| {
                CollectionFailure::transport(format!(
                    "the transfer stalled for {}s after {total} of {} bytes; nothing was kept",
                    READ_TIMEOUT.as_secs(),
                    offer.size
                ))
            })?
            .map_err(|e| CollectionFailure::transport(format!("reading the transfer: {e}")))?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > offer.size {
            return Err(format!(
                "the sender sent more than the {} bytes it announced; nothing was kept",
                offer.size
            )
            .into());
        }
        vox_core::node::pulls::still_room(dir, &mut since, n as u64)
            .map_err(|e| format!("{e}; nothing was kept"))?;
        hasher.update(&buf[..n]);
        std::io::Write::write_all(&mut file, &buf[..n])
            .map_err(|e| format!("writing the download: {e}"))?;
    }
    file.sync_all()
        .map_err(|e| format!("flushing the download: {e}"))?;
    drop(file);

    let got = hex(&hasher.finalize());
    if got != offer.sha256 || total != offer.size {
        // **Nothing is kept.** `cat | nc` truncating silently is the classic way this idiom
        // bites; a file that looks complete and is not would reproduce exactly that failure
        // with extra steps. The caller removes the `.part`, which is all there is.
        return Err(format!(
            "the transfer does not match what was announced — expected sha256 {} over {} bytes, \
             got {got} over {total}. Nothing was kept.",
            offer.sha256, offer.size
        )
        .into());
    }
    Ok(total)
}

/// A room passphrase from `--passphrase-file` (`-` reads stdin), stripping exactly one trailing
/// newline; else asked for at the terminal, twice when `confirm`.
///
/// Never an argument: argv is visible to anything that can run `ps`. **Never stdin unasked**
/// (V210-165): this read stdin to its end whenever there was no `--passphrase-file`, and an
/// agent's harness leaves stdin open and writes nothing, so the command waited for ever, saying
/// nothing. Without a terminal and without the flag it fails at once, saying how to give it.
fn room_passphrase(
    file: Option<&std::path::Path>,
    what: &str,
    confirm: bool,
) -> Result<String, AppError> {
    let Some(path) = file else {
        if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
            return Err(AppError::Usage(format!(
                "this needs {what}, and there is no terminal to ask at.\n\
                 \x20      {}",
                crate::tunnel_cli::GIVE_ROOM_PASSPHRASE
            )));
        }
        let first = crate::tunnel_cli::prompt_passphrase("room passphrase")?;
        if confirm && crate::tunnel_cli::prompt_passphrase("again")? != first {
            return Err(AppError::Usage(
                "the two passphrases differ; nothing was done".into(),
            ));
        }
        return Ok(crate::tunnel_cli::encouraged(first, "room"));
    };
    let buf = crate::tunnel_cli::passphrase_file_text(path)?;
    let p = buf
        .strip_suffix('\n')
        .unwrap_or(&buf)
        .strip_suffix('\r')
        .unwrap_or_else(|| buf.strip_suffix('\n').unwrap_or(&buf));
    // **An empty file or stdin gives an empty passphrase on purpose** (V030-36, decider
    // 2026-10-02: "technically optional"). It said "expected … and it is empty" and stopped. No
    // `--passphrase-file` at all is still not one: that asks, or fails without a terminal.
    Ok(crate::tunnel_cli::encouraged(p, "room").to_owned())
}

fn require_operator_binding() -> Result<(), AppError> {
    let harness_marked = [
        "CLAUDE_CODE_ENTRYPOINT",
        "VOX_OPENCODE_WAKE_SOCKET",
        "VOX_OPENCODE_MIRROR_SOCKET",
        "VOX_HARNESS",
    ]
    .iter()
    .any(|key| std::env::var_os(key).is_some_and(|value| !value.is_empty()));
    if crate::coord::agent_marked() || harness_marked {
        return Err(AppError::Usage(
            "repository replacement is an operator action; run --bind in your own terminal or use Vox.app, outside the agent session".into(),
        ));
    }
    Ok(())
}

async fn repo_decision(paths: &Paths, dir: &std::path::Path) -> Result<String, AppError> {
    use vox_core::node::daemonipc::{DaemonFrame, DaemonRequest};
    let mut daemon = crate::account_client::AccountClient::open(&paths.account(), None).await?;
    match daemon
        .request(DaemonRequest::RoomDecisionExplicit {
            dir: dir.to_string_lossy().into_owned(),
        })
        .await?
    {
        DaemonFrame::RoomDecision {
            token,
            target,
            source,
            room,
        } => {
            let resolved = if room.is_empty() { "unbound" } else { &room };
            let source = if source.is_empty() { "none" } else { &source };
            println!("vox: binding selected directory {target}; current decision {resolved}, source {source}. Future sessions use the new binding; existing sessions do not move. Every node of this data root can read the room map, including the saved passphrase.");
            Ok(token)
        }
        DaemonFrame::RoomAnswer { said, .. } => Err(AppError::Usage(said.join("\n"))),
        _ => Err(AppError::Usage(
            "the daemon did not provide a repository decision; nothing was bound".into(),
        )),
    }
}

async fn cancel_repo_decision(paths: &Paths, token: Option<&str>) {
    use vox_core::node::daemonipc::DaemonRequest;
    let Some(token) = token else { return };
    if let Ok(mut daemon) = crate::account_client::AccountClient::open(&paths.account(), None).await
    {
        let _ = daemon
            .request(DaemonRequest::RoomDecisionCancel {
                token: token.to_owned(),
            })
            .await;
    }
}

async fn save_repo_binding(
    paths: &Paths,
    token: &str,
    link: &str,
    passphrase: &str,
) -> Result<(), AppError> {
    use vox_core::node::daemonipc::{DaemonFrame, DaemonRequest};
    let node = paths
        .profile_dir
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            AppError::Usage("cannot identify the node; repository was not bound".into())
        })?;
    let mut daemon = crate::account_client::AccountClient::open(&paths.account(), None).await?;
    match daemon
        .request(DaemonRequest::RoomReplace {
            token: token.to_owned(),
            link: link.to_owned(),
            passphrase: zeroize::Zeroizing::new(passphrase.to_owned()),
            node: node.to_owned(),
        })
        .await?
    {
        DaemonFrame::RoomAnswer { done, said } => {
            for line in &said {
                println!("vox: {line}");
            }
            if done {
                Ok(())
            } else {
                Err(AppError::Usage(
                    "repository update was not confirmed; see the result above".into(),
                ))
            }
        }
        _ => Err(AppError::Usage(
            "the daemon did not confirm the repository decision; its outcome is unknown".into(),
        )),
    }
}

/// `vox room join` — join a room over a running node (ADR-020 §12).
///
/// This is what makes agent comms reachable on a host with no terminal. `vox
/// daemon` lets a node *hold* rooms unattended; until this existed, the only way
/// to get a room onto that node was the TUI, so an agent on a remote machine could
/// run a daemon and never have anything to put in it.
///
/// # Errors
/// If the node cannot be reached, or the join is refused — and the refusal is
/// reported as the node gave it, because `Unreachable` and a wrong passphrase need
/// completely different responses from whoever holds the link.
pub async fn join(
    paths: &Paths,
    link: &str,
    passphrase_file: Option<&std::path::Path>,
    bind: Option<&std::path::Path>,
) -> Result<(), AppError> {
    // An address that will not parse is refused before anything is asked, with what is wrong.
    crate::tunnel_cli::readable(link)?;
    // `--bind DIR` (ADR-029 RB-6): a directory that exists, and a room map that can be read,
    // checked before anything is asked. What the map held for it is replaced, and said.
    let data_root = paths.account().data_root;
    if bind.is_some() {
        require_operator_binding()?;
    }
    let bind = match bind {
        Some(dir) => {
            let dir = std::fs::canonicalize(dir).map_err(|e| {
                AppError::Usage(format!(
                    "--bind {}: not a directory here: {e}",
                    dir.display()
                ))
            })?;
            if !dir.is_dir() {
                return Err(AppError::Usage(format!(
                    "--bind {}: not a directory",
                    dir.display()
                )));
            }
            crate::room_map::read(&data_root)?;
            Some(dir)
        }
        None => None,
    };
    let decision = match bind.as_ref() {
        Some(dir) => Some(repo_decision(paths, dir).await?),
        None => None,
    };
    let result = async {
    let mut client = attach(paths).await?;
    // A room this node holds open, and has not left, is not joined again: its address is taken
    // as where the room's host is now, and the host is dialled there (V210-167). No passphrase is read for it: none
    // is used.
    let held = match vox_core::node::link::InviteLink::parse(link) {
        Ok(parsed) => rooms_of(&mut client)
            .await?
            .into_iter()
            // A room this identity left is not listed at all (ADR-023 RL-8.1a): it is joined
            // again, with its passphrase, from scratch (V030-08).
            .find(|(id, _, open, ..)| *id == parsed.channel_id && *open)
            .map(|(id, name, ..)| {
                if name.is_empty() {
                    b32_encode(&id)
                } else {
                    name
                }
            }),
        Err(_) => None,
    };
    if let (Some(name), Some(token)) = (held.as_ref(), decision.as_deref()) {
        let passphrase = zeroize::Zeroizing::new(room_passphrase(
            passphrase_file,
            "the room's passphrase",
            false,
        )?);
        save_repo_binding(paths, token, link, &passphrase)
        .await?;
        println!("vox: checked the passphrase for held room {name}; its membership is unchanged");
        return Ok(());
    }
    if let Some(name) = held {
        return match client
            .request(&Request::Join {
                link: link.to_owned(),
                passphrase: zeroize::Zeroizing::new(String::new()),
            })
            .await
        {
            Ok(Frame::Ok) => {
                println!(
                    "vox: this node already holds {name}; a member answered at the address \
                     given, so it is kept as where the room's host is now"
                );
                Ok(())
            }
            Ok(Frame::Error { reason }) if reason.starts_with("Failed(Unreachable)") => {
                Err(AppError::Usage(format!(
                    "this node already holds {name}, and nobody answered at the address given; \
                     nothing was changed{}",
                    crate::tunnel_cli::join_detail(&reason)
                )))
            }
            Ok(Frame::Error { reason }) => Err(AppError::Usage(format!(
                "this node already holds {name}; nothing was changed{}",
                crate::tunnel_cli::join_detail(&reason)
            ))),
            Ok(other) => Err(crate::client::unexpected(&other)),
            Err(e) => Err(AppError::Usage(e.to_string())),
        };
    }
    let passphrase = room_passphrase(passphrase_file, "the room's passphrase", false)?;
    // Kept for the room map when binding, wiped either way.
    let passphrase_kept = zeroize::Zeroizing::new(if bind.is_some() {
        passphrase.clone()
    } else {
        String::new()
    });
    match client
        .request(&Request::Join {
            link: link.to_owned(),
            passphrase: zeroize::Zeroizing::new(passphrase),
        })
        .await
    {
        Ok(answer @ (Frame::Ok | Frame::JoinedRecovering)) => {
            // The room's own name, as a member told it (ADR-028 R-1): the joiner names nothing.
            let joined = match vox_core::node::link::InviteLink::parse(link) {
                Ok(parsed) => rooms_of(&mut client)
                    .await?
                    .into_iter()
                    .find(|(id, ..)| *id == parsed.channel_id)
                    .map(|(id, name, ..)| {
                        vox_core::node::resolver::room_shown(Some(name.as_str()), &id)
                    }),
                Err(_) => None,
            };
            println!("vox: joined {}", joined.as_deref().unwrap_or("the room"));
            // The join's patience passed while this node's own history was still being
            // recovered: it is a member again and reads, and says when it can post.
            if answer == Frame::JoinedRecovering {
                println!("     {}", vox_core::node::api::Outcome::RECOVERING);
            }
            if let Some(token) = decision.as_deref() {
                save_repo_binding(paths, token, link, &passphrase_kept).await?;
            }
            // Computer approval is separate from this room's membership and consent.
            // Offer its authenticated local action without attributing any member's state to it.
            use vox_core::node::daemonipc::{DaemonFrame, DaemonRequest};
            if let Ok(mut daemon) = crate::account_client::AccountClient::open(&paths.account(), None).await {
                if let Ok(DaemonFrame::ComputerStatus(json)) =
                    daemon.request(DaemonRequest::ComputerStatus).await
                {
                    if let Ok(status) =
                        serde_json::from_str::<vox_core::node::computer::ComputerStatus>(&json)
                    {
                        if let Some(p) = status.pairing.filter(|p| !p.approved_here) {
                            let now_ms = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map_or(0, |d| d.as_millis() as u64);
                            if p.expires_ms > now_ms {
                                println!(
                                    "     Separate computer approval is pending here for {} ({}). \
                                     Review it with `vox computer status`, then approve here with {} \
                                     or use My Computers in Vox. This does not itself join a room.",
                                    p.peer.name,
                                    p.peer.fingerprint,
                                    vox_text::shell::command(&["vox", "computer", "approve", &p.operation_id])
                                );
                            }
                        }
                    }
                }
            }
            println!(
                "     room reading needs membership, effective trust and reciprocal room consent:"
            );
            if let Ok(parsed) = vox_core::node::link::InviteLink::parse(link) {
                who_reads_whom(
                    &mut client,
                    parsed.channel_id,
                    crate::client::name_of(paths)?.as_str(),
                )
                .await;
            }
            Ok(())
        }
        // The daemon sends the outcome's name; turn it into the same guidance `vox connect`
        // gives, so a wrong passphrase is not reported as `Failed(Refused)`.
        Ok(Frame::Error { reason }) => Err(AppError::Usage(
            match crate::tunnel_cli::fault_named(&reason) {
                // The room WAS joined again; only its own history cannot be recovered.
                Some(fault @ vox_core::node::api::Fault::RejoinedOwnHistoryFrozen) => {
                    fault.to_string()
                }
                Some(fault) => format!(
                    "cannot join: {}{}",
                    crate::tunnel_cli::join_advice_after(Some(fault), &reason),
                    crate::tunnel_cli::join_detail(&reason)
                ),
                None => format!("cannot join: {reason}"),
            },
        )),
        Ok(other) => Err(crate::client::unexpected(&other)),
        Err(e) => Err(AppError::Usage(e.to_string())),
    }
    }.await;
    if result.is_err() {
        cancel_repo_decision(paths, decision.as_deref()).await;
    }
    result
}

/// How long a join waits for the trust of members this node trusts to reach it before saying who
/// reads whom ([`who_reads_whom`]); what has not reached it by then is said to be on its way.
const CONSENT_SETTLES: std::time::Duration = std::time::Duration::from_secs(1);

/// **Who reads whom, member by member, right after a join** (ADR-028 R-5, #481): each other
/// member, by this node's name for it, trusted both ways, waiting for the other side, or not in
/// keyring, with what is still to do ([`crate::ident::Reading`]). Best effort: a node that does not
/// say leaves the join's own lines standing.
async fn who_reads_whom(client: &mut IpcClient, channel_id: Digest32, node: &str) {
    let Ok(Frame::Members { members }) = client.request(&Request::Roster { channel_id }).await
    else {
        return;
    };
    let keyring = match client.trusted_now("").await {
        Ok(Frame::Trusted { entries }) => crate::ident::names_of(entries),
        _ => return,
    };
    let me = client.me();
    // A member that trusts this node consents to it on the room's log, which reaches this node
    // just after the join returns (measured: about 0.2 s). Read again for a moment while one this
    // node trusts has not; after that, what is missing is said as not having reached this node.
    let deadline = std::time::Instant::now() + CONSENT_SETTLES;
    let inbound = loop {
        let Ok(Frame::MemberConsents { inbound, .. }) = client
            .request(&Request::MemberConsents { channel_id })
            .await
        else {
            return;
        };
        let waiting = members.iter().any(|m| {
            Some(*m) != me && keyring.iter().any(|(fp, _)| fp == m) && !inbound.contains(m)
        });
        if !waiting || std::time::Instant::now() >= deadline {
            break inbound;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    };
    let me_fp = me.map(|m| b32_encode(&m)).unwrap_or_default();
    let others: Vec<Digest32> = members.into_iter().filter(|m| Some(*m) != me).collect();
    if others.is_empty() {
        println!("     no other member yet");
        return;
    }
    println!("     who reads whom:");
    for m in others {
        let reading =
            crate::ident::Reading::of(keyring.iter().any(|(fp, _)| *fp == m), inbound.contains(&m));
        let name = crate::ident::name_in(&keyring, &m);
        let advice = match reading {
            crate::ident::Reading::Waiting => format!(
                "you trust {name}; its room consent has not reached this node yet. \
                 Check its membership and effective trust on the computer hosting node {}; \
                 an individual grant is not needed if trust is already effective",
                b32_encode(&m)
            ),
            crate::ident::Reading::NotInKeyring { trusts_you: false } => format!(
                "not in this node's keyring; its room consent has not reached this node. \
                 To trust it here, run {}; check its membership and effective trust separately",
                vox_text::shell::node_command(&["vox", "trust", "add", &b32_encode(&m)], node)
            ),
            _ => reading.say(&name, &b32_encode(&m), &me_fp, node),
        };
        println!("     {} {name} — {advice}", reading.glyph());
    }
}

/// `vox room create` — create a room over a running node.
///
/// # Errors
/// If the node cannot be reached or the create is refused.
pub async fn create(
    paths: &Paths,
    name: &str,
    passphrase_file: Option<&std::path::Path>,
    idle_end: Option<&str>,
    bind: Option<&std::path::Path>,
    anchor_inputs: &[String],
    find_anchor: bool,
) -> Result<(), AppError> {
    // Every member sees the room under this name, and it is the room part of every service
    // address in it: one DNS label (ADR-028 R-1, R-2). Said before a passphrase is asked for.
    let name = vox_core::governance::name::room_name(name)
        .map_err(|why| AppError::Usage(format!("cannot create the room: {why}")))?;
    let data_root = paths.account().data_root;
    if bind.is_some() {
        require_operator_binding()?;
    }
    let bind = match bind {
        Some(dir) => {
            let dir = std::fs::canonicalize(dir).map_err(|e| {
                AppError::Usage(format!(
                    "--bind {}: not a directory here: {e}",
                    dir.display()
                ))
            })?;
            if !dir.is_dir() {
                return Err(AppError::Usage(format!(
                    "--bind {}: not a directory",
                    dir.display()
                )));
            }
            crate::room_map::read(&data_root)?;
            Some(dir)
        }
        None => None,
    };
    let decision = match bind.as_ref() {
        Some(dir) => Some(repo_decision(paths, dir).await?),
        None => None,
    };
    let result = async {
    // Checked before anything is made: a typo must not leave a room with no idle end behind.
    let idle_secs = match idle_end {
        None => None,
        Some(text) => match vox_core::node::retention::parse_duration(text) {
            Some(s) if s > 0 => Some(s),
            _ => {
                return Err(AppError::Usage(format!(
                    "{text:?} is not an idle end: use 1h, 1w, 1m (a month), or a number of seconds"
                )))
            }
        },
    };
    let mut client = attach(paths).await?;
    // A node holds one room of a name (ADR-028 R-3): said with the room that holds it, before a
    // passphrase is asked for.
    if let Some((id, ..)) = rooms_of(&mut client)
        .await?
        .into_iter()
        .find(|(_, held, ..)| *held == name)
    {
        return Err(AppError::Usage(format!(
            "cannot create the room: the room {} on this node is already called {name}, and a \
             node holds one room of a name\n       give that room another name with vox room \
             rename, its id {} and the new name, or name this one otherwise",
            short(&id),
            short(&id)
        )));
    }
    let anchors = chosen_anchors(paths, anchor_inputs, find_anchor).await?;
    show_link_preview(&mut client, &anchors).await?;
    let passphrase = room_passphrase(passphrase_file, "a passphrase for the new room", true)?;
    let kept = zeroize::Zeroizing::new(if bind.is_some() {
        passphrase.clone()
    } else {
        String::new()
    });
    let before: Vec<Digest32> = match idle_secs {
        Some(_) => rooms_of(&mut client)
            .await?
            .into_iter()
            .map(|(id, ..)| id)
            .collect(),
        None => Vec::new(),
    };
    match client
        .request(&Request::Create {
            name: name.clone(),
            passphrase: zeroize::Zeroizing::new(passphrase),
            anchors,
        })
        .await
    {
        Ok(Frame::Ok) => {
            println!("vox: created {name}");
            if let Some(token) = decision.as_deref() {
                let made = rooms_of(&mut client)
                    .await?
                    .into_iter()
                    .find(|(_, held, open, over, ..)| held == &name && *open && over.is_empty())
                    .map(|(id, ..)| id)
                    .ok_or_else(|| {
                        AppError::Usage(
                            "the room was created, but is no longer open; the repo was not bound"
                                .into(),
                        )
                    })?;
                let link = match client.request(&Request::Invite { channel_id: made }).await {
                    Ok(Frame::Link { url, .. }) => url,
                    Ok(Frame::Error { reason }) => return Err(AppError::Usage(format!("the room was created, but its link was not made and the repo was not bound: {reason}"))),
                    Ok(other) => return Err(crate::client::unexpected(&other)),
                    Err(e) => return Err(AppError::Usage(e.to_string())),
                };
                save_repo_binding(paths, token, &link, &kept).await?;
            }
            if let Some(idle_secs) = idle_secs {
                let made = rooms_of(&mut client)
                    .await?
                    .into_iter()
                    .map(|(id, ..)| id)
                    .find(|id| !before.contains(id))
                    .ok_or_else(|| {
                        AppError::Usage(
                            "the room was created, but this node does not list it, so its idle end was not set"
                                .into(),
                        )
                    })?;
                match client
                    .request(&Request::IdleEnd {
                        channel_id: made,
                        idle_secs,
                    })
                    .await
                {
                    Ok(Frame::Ok) => println!(
                        "     it ends by itself after {} with nothing said in it",
                        vox_core::node::retention::describe(idle_secs)
                    ),
                    Ok(Frame::Error { reason }) => {
                        return Err(AppError::Usage(format!(
                            "the room was created, but its idle end was not set: {reason}"
                        )))
                    }
                    Ok(other) => return Err(crate::client::unexpected(&other)),
                    Err(e) => return Err(AppError::Usage(e.to_string())),
                }
            }
            println!(
                "     `{}` shows its id; that id is what agents pass as --room",
                vox_text::shell::node_command(
                    &["vox", "room", "list"],
                    crate::client::name_of(paths)?.as_str()
                )
            );
            Ok(())
        }
        Ok(Frame::Error { reason }) => Err(AppError::Usage(format!("cannot create: {reason}"))),
        Ok(other) => Err(crate::client::unexpected(&other)),
        Err(e) => Err(AppError::Usage(e.to_string())),
    }
    }.await;
    if result.is_err() {
        cancel_repo_decision(paths, decision.as_deref()).await;
    }
    result
}

/// Show the exact capped link routes, separately from the complete signed room configuration.
async fn show_link_preview(
    client: &mut IpcClient,
    anchors: &vox_core::nat::bootstrap::BootstrapSet,
) -> Result<(), AppError> {
    match client
        .request(&Request::LinkPreview {
            anchors: anchors.clone(),
        })
        .await?
    {
        Frame::LinkPreview {
            node,
            routes,
            omitted,
        } => {
            if routes.iter().all(|r| r.id == node) {
                println!("vox: the room link will carry no anchors");
            }
            for route in routes {
                let kind = if route.id == node {
                    "direct route"
                } else {
                    "anchor"
                };
                for address in route.endpoints.addrs() {
                    println!("vox: link {kind} {} at {address}", b32_encode(&route.id));
                }
            }
            if omitted > 0 {
                println!(
                    "vox: {omitted} more room anchor(s) stay configured but do not fit in the link"
                );
            }
            Ok(())
        }
        Frame::Error { reason } => Err(AppError::Usage(format!(
            "cannot preview the room link: {reason}"
        ))),
        other => Err(crate::client::unexpected(&other)),
    }
}

/// Resolve only inputs the person supplied, and search only on their explicit request.
async fn chosen_anchors(
    paths: &Paths,
    inputs: &[String],
    find: bool,
) -> Result<vox_core::nat::bootstrap::BootstrapSet, AppError> {
    use vox_core::nat::bootstrap::{BootstrapSet, MAX_BOOTSTRAP_NODES};
    use vox_core::node::daemonipc::{DaemonFrame, DaemonRequest};
    if inputs.len() > MAX_BOOTSTRAP_NODES {
        return Err(AppError::Usage(
            "at most 64 room anchors can be supplied".into(),
        ));
    }
    let mut set = BootstrapSet::new();
    // Creating without an anchor never waits on discovery or anchor reachability.
    if inputs.is_empty() && !find {
        return Ok(set);
    }
    for input in inputs {
        // A daemon request is a connection's opening, followed by one reply and close.
        let mut daemon = crate::account_client::AccountClient::open(&paths.account(), None).await?;
        let anchors = match daemon
            .request(DaemonRequest::AnchorResolve {
                input: input.clone(),
            })
            .await?
        {
            DaemonFrame::AnchorsFound(anchors) => anchors,
            DaemonFrame::AnchorFailed(why) => return Err(AppError::Usage(why)),
            DaemonFrame::Refused(why) => return Err(AppError::Usage(why.to_string())),
            _ => {
                return Err(AppError::Usage(
                    "the daemon did not resolve the anchor".into(),
                ))
            }
        };
        if anchors.len() != 1 {
            let choices = anchors
                .nodes()
                .iter()
                .flat_map(vox_core::node::link::anchor_specs)
                .collect::<Vec<_>>()
                .join(", ");
            return Err(AppError::Usage(format!(
                "more than one anchor was verified; choose one with --anchor fingerprint@address: {choices}"
            )));
        }
        for anchor in anchors {
            set.add_routes(anchor)?;
        }
    }
    if find {
        let mut daemon = crate::account_client::AccountClient::open(&paths.account(), None).await?;
        match daemon.request(DaemonRequest::AnchorSearch).await? {
            DaemonFrame::AnchorsFound(found) => {
                if found.is_empty() {
                    println!("vox: no anchor answered the local network search.");
                }
                for anchor in found.nodes() {
                    set.add(anchor.clone())?;
                }
            }
            DaemonFrame::AnchorFailed(why) => {
                // An optional search failing must not strand ordinary local room creation.
                eprintln!("vox: {why}; continuing with the anchors already supplied.");
            }
            DaemonFrame::Refused(why) => return Err(AppError::Usage(why.to_string())),
            _ => {
                return Err(AppError::Usage(
                    "the daemon did not answer the anchor search".into(),
                ))
            }
        }
    }
    for anchor in set.nodes() {
        for address in anchor.endpoints.addrs() {
            println!("vox: room anchor {} at {address}", short(&anchor.id));
        }
    }
    Ok(set)
}

/// Change a room's anchors through its ordinary governance writer.
///
/// # Errors
/// Invalid anchor input, an unavailable room, or the room's NotAdmin refusal.
pub async fn anchors(
    paths: &Paths,
    room: &str,
    change: &crate::cli::RoomAnchorChange,
) -> Result<(), AppError> {
    let (add, remove) = match change {
        crate::cli::RoomAnchorChange::Add {
            anchors,
            find_anchor,
        } => (chosen_anchors(paths, anchors, *find_anchor).await?, None),
        crate::cli::RoomAnchorChange::Remove { fingerprint } => (
            vox_core::nat::bootstrap::BootstrapSet::new(),
            Some(vox_core::node::link::fingerprint_input(
                fingerprint,
                "anchor fingerprint",
            )?),
        ),
    };
    let mut client = attach(paths).await?;
    let channel_id = room_of(&mut client, room).await?;
    match client
        .request(&Request::ChangeRoomAnchors {
            channel_id,
            add,
            remove,
        })
        .await
    {
        Ok(Frame::Ok) => {
            println!(
                "vox: changed the anchors of {} for every member",
                short(&channel_id)
            );
            Ok(())
        }
        Ok(Frame::Error { reason }) => Err(AppError::Usage(format!(
            "cannot change the room's anchors: {reason}"
        ))),
        Ok(other) => Err(crate::client::unexpected(&other)),
        Err(error) => Err(AppError::Usage(error.to_string())),
    }
}

/// Apply exact room-member governance on the attached node.
pub async fn member_governance(
    paths: &Paths,
    room: &str,
    fingerprint: &str,
    readmit: bool,
) -> Result<(), AppError> {
    let member = crate::tunnel_cli::parse_fingerprint(fingerprint)?;
    let mut client = attach(paths).await?;
    let channel_id = room_of(&mut client, room).await?;
    let action = if readmit { "readmit" } else { "remove" };
    eprintln!(
        "vox: {action} member {} in room {}",
        claim::b32(&member),
        claim::b32(&channel_id)
    );
    eprintln!(
        "     Other rooms and global trust are unchanged; past disclosures cannot be recalled."
    );
    eprintln!("     A same-name replacement has a different fingerprint and is not this node.");
    if readmit {
        eprintln!("     Readmission does not restore history; access still requires ordinary admission and trust checks.");
    } else {
        eprintln!("     Already readable history remains.");
    }
    let request = if readmit {
        Request::ReadmitRoomMember { channel_id, member }
    } else {
        Request::RemoveRoomMember { channel_id, member }
    };
    match client.request(&request).await {
        Ok(Frame::Appended { entry }) => {
            println!(
                "vox: {action} applied locally for {} in room {}",
                claim::b32(&member),
                claim::b32(&channel_id)
            );
            println!(
                "     signed entry {}; propagation to other nodes is unknown",
                claim::b32(&entry)
            );
            if readmit {
                println!("     Readmission does not restore history; ordinary authorization and trust checks still apply.");
            }
            Ok(())
        }
        Ok(Frame::Error { reason }) => {
            Err(AppError::Usage(format!("cannot {action} member: {reason}")))
        }
        Ok(other) => Err(crate::client::unexpected(&other)),
        Err(e) => Err(AppError::Usage(e.to_string())),
    }
}

/// `vox room rename` — give a room a new name, for every member (ADR-028 R-1).
///
/// # Errors
/// A name that is not one DNS label, an unreachable node, an unknown room, or a caller who is
/// not the room's creator or an admin. No passphrase is asked for (ADR-028 K-11).
pub async fn rename(paths: &Paths, room: &str, name: &str) -> Result<(), AppError> {
    let name = vox_core::governance::name::room_name(name)
        .map_err(|why| AppError::Usage(format!("cannot rename the room: {why}")))?;
    let mut client = attach(paths).await?;
    let channel_id = room_of(&mut client, room).await?;
    match client
        .request(&Request::RenameRoom {
            channel_id,
            name: name.clone(),
        })
        .await
    {
        Ok(Frame::Appended { entry }) => {
            println!("vox: renamed {} to {name}", short(&channel_id));
            println!("     every member sees the new name as this reaches them");
            println!("     entry {}", claim::b32(&entry));
            Ok(())
        }
        // The node's own words (`Fault::explain`) say why: not an admin, or not a name.
        Ok(Frame::Error { reason }) => {
            Err(AppError::Usage(format!("cannot rename the room: {reason}")))
        }
        Ok(other) => Err(crate::client::unexpected(&other)),
        Err(e) => Err(AppError::Usage(e.to_string())),
    }
}

/// `vox room retention` — set how long the room keeps messages (ADR-023 decision 2).
///
/// # Errors
/// An unparseable duration, an unreachable node, an unknown room, or a caller who is not the
/// room's admin. No passphrase is asked for (ADR-028 K-11).
pub async fn retention(
    paths: &Paths,
    room: &str,
    duration: &str,
    steps: bool,
) -> Result<(), AppError> {
    let kind = if steps { "Session steps" } else { "messages" };
    let ttl = vox_core::node::retention::parse_duration(duration).ok_or_else(|| {
        AppError::Usage(format!(
            "{duration:?} is not a retention: use 1h, 7d, 1w, 1m (a month), a number of seconds, \
             or forever"
        ))
    })?;
    let mut client = attach(paths).await?;
    let channel_id = room_of(&mut client, room).await?;
    // What it is to do, said before it is done (ADR-028 E-5).
    let which = room_named(&mut client, channel_id).await;
    println!(
        "vox: about to set how long {which} keeps {kind}: {}",
        match ttl {
            0 => "forever".to_owned(),
            t => vox_core::node::retention::describe(t),
        }
    );
    if ttl > 0 {
        println!(
            "     older {kind} are to be removed: on every member's node if you created the \
             room or are its admin, on this node alone otherwise"
        );
    }
    if steps {
        println!("     Session steps expire sooner when this node's message retention is shorter; room-message retention is unchanged");
    }
    match client
        .request(&if steps {
            Request::SetStepRetention {
                channel_id,
                seconds: ttl,
            }
        } else {
            Request::SetRetention { channel_id, ttl }
        })
        .await
    {
        Ok(Frame::Ok) => {
            println!(
                "vox: {} keeps {kind} {}",
                which,
                match ttl {
                    0 => "forever".to_owned(),
                    t => format!("for {}", vox_core::node::retention::describe(t)),
                }
            );
            if ttl > 0 {
                println!("     older {kind} are removed now, on every member as this reaches them");
                println!(
                    "     a modified node can keep everything: this is not a security property"
                );
            }
            Ok(())
        }
        // A member who is not the room's creator or an admin set only their own node's (V030-32).
        Ok(Frame::OwnRetention { own, room }) => {
            let say = |t: u64| match t {
                0 => "forever".to_owned(),
                t => format!("for {}", vox_core::node::retention::describe(t)),
            };
            if own == room {
                println!(
                    "vox: you follow the room's retention for {} again: this node keeps its \
                     {kind} {}",
                    which,
                    say(own)
                );
            } else {
                println!(
                    "vox: set your own retention for {}: this node keeps its {kind} {}",
                    which,
                    say(own)
                );
            }
            println!(
                "     the room's is {}, and only its creator or an admin changes that; nothing \
                 changed for anyone else",
                match room {
                    0 => "forever".to_owned(),
                    t => vox_core::node::retention::describe(t),
                }
            );
            Ok(())
        }
        // The node's own words (`Fault::explain`) say why — including a member asking to keep
        // the room's messages longer than the room does, which has its own fault.
        Ok(Frame::Error { reason }) => Err(AppError::Usage(format!(
            "cannot set {kind} retention: {reason}"
        ))),
        Ok(other) => Err(crate::client::unexpected(&other)),
        Err(e) => Err(AppError::Usage(e.to_string())),
    }
}

/// `vox room invite` — print a room's address for someone else to join with.
///
/// The address is rendezvous information, not a credential: it names the room and
/// where to look, it carries no passphrase, and since M17.6 joining with it grants
/// nothing. Send the passphrase by a different channel, and decide separately who
/// may read you.
///
/// # Errors
/// If the node cannot be reached, the room is unknown, or no link is minted.
pub async fn link(paths: &Paths, room: &str) -> Result<(), AppError> {
    let mut client = attach(paths).await?;
    let channel_id = room_of(&mut client, room).await?;
    match client.request(&Request::Invite { channel_id }).await {
        Ok(Frame::Link { url, note }) => {
            println!("{url}");
            if !note.is_empty() {
                eprintln!("vox: {note}");
            }
            eprintln!("vox: send the passphrase another way than this address (in person, a call, a different app)");
            eprintln!(
                "     joining grants nothing — choose who reads you from this room's trust offers"
            );
            Ok(())
        }
        Ok(Frame::Error { reason }) => Err(AppError::Usage(reason)),
        Ok(other) => Err(crate::client::unexpected(&other)),
        Err(e) => Err(AppError::Usage(e.to_string())),
    }
}

// ---------------------------------------------------------------- the trust keyring

/// Send a keyring change, giving the identity passphrase only when the node says it needs it
/// (V210-159): within 30 minutes of one typed for a keyring change none is needed (ADR-028 K-12).
/// **It is typed, at a terminal, and taken from nothing else** (ADR-028 K-13): not
/// `VOX_IDENTITY_PASSPHRASE`, not a file, not the Keychain. With no terminal the change is refused,
/// with the command to run in one.
async fn keyring_change(
    client: &mut IpcClient,
    request: impl Fn(zeroize::Zeroizing<String>) -> Request,
) -> Result<Frame, AppError> {
    let reply = client
        .request(&request(zeroize::Zeroizing::new(String::new())))
        .await
        .map_err(|e| AppError::Usage(e.to_string()))?;
    let needed = vox_core::node::api::Fault::PassphraseNeeded.explain();
    match reply {
        Frame::Error { reason } if reason == needed => {
            if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
                return Err(AppError::Usage(format!(
                    "{}\n       {}",
                    reason.lines().next().unwrap_or_default(),
                    typed_only(
                        client
                            .node_name()
                            .ok_or_else(|| AppError::Usage(
                                "the acting node is unknown; select its node before changing trust"
                                    .into()
                            ))?
                            .as_str()
                    )
                )));
            }
            if std::env::var_os("VOX_IDENTITY_PASSPHRASE").is_some() {
                eprintln!(
                    "vox: VOX_IDENTITY_PASSPHRASE is not read for a keyring change; type the \
                     passphrase"
                );
            }
            eprintln!("vox: {}", reason.lines().next().unwrap_or_default());
            let passphrase = crate::tunnel_cli::ask_identity_passphrase()?;
            client
                .request(&request(zeroize::Zeroizing::new(passphrase)))
                .await
                .map_err(|e| AppError::Usage(e.to_string()))
        }
        other => Ok(other),
    }
}

/// What a keyring change that needs the passphrase says with no terminal to type it at: the
/// command, to run in a terminal (ADR-028 K-13).
pub(crate) fn typed_only(node: &str) -> String {
    let command: Vec<String> = std::iter::once("vox".to_owned())
        .chain(std::env::args().skip(1))
        .collect();
    format!(
        "it is typed at a terminal, and taken from nothing else (not VOX_IDENTITY_PASSPHRASE, not \
         a file). Run it in a terminal: {}",
        // Each argument as one shell word: a name like "Ben's Mac & co" pastes whole.
        if command
            .iter()
            .any(|word| word == "--node" || word.starts_with("--node="))
        {
            vox_text::shell::command(&command)
        } else {
            vox_text::shell::node_command(&command, node)
        }
    )
}

// ------------------------------------------------- what a change of access touches (ADR-028 E-5)

/// `items` as a person reads a list: "a", "a and b", "a, b and c"; `none` when there are none.
pub(crate) fn listed(items: &[String], none: &str) -> String {
    match items {
        [] => none.to_owned(),
        [one] => one.clone(),
        [init @ .., last] => format!("{} and {last}", init.join(", ")),
    }
}

/// Who a service or a file shared in a room reaches ([`trusted_in`]), as a person reads it:
/// `none` for a known keyring that holds no member of it, and "not known just now" while the
/// keyring is not known.
pub(crate) fn reach_listed(reach: Option<&[String]>, none: &str) -> String {
    match reach {
        Some(items) => listed(items, none),
        None => "not known just now: this node's keyring is not known yet (`vox trust list` says \
                 why)"
            .to_owned(),
    }
}

/// A room as a person names it: its name, or its short id when it has none.
fn room_said(id: &Digest32, name: &str) -> String {
    if name.is_empty() {
        format!("room {}", short(id))
    } else {
        format!("{name:?}")
    }
}

/// The rooms where a saved keyring change is still being applied, as `vox status` says them.
async fn trust_applying(paths: &Paths) -> Result<Vec<String>, String> {
    let at = crate::client::one_shot(paths).map_err(|e| e.to_string())?;
    let report = vox_core::node::status::request(&at)
        .await
        .map_err(|e| e.to_string())?;
    let report: serde_json::Value = serde_json::from_str(&report).map_err(|e| e.to_string())?;
    Ok(report["rooms"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|room| room["trust_applying"] == true)
        .filter_map(|room| {
            let id = b32_decode(room["id"].as_str()?, "room").ok()?;
            Some(room_said(&id, room["name"].as_str().unwrap_or_default()))
        })
        .collect())
}

/// The rooms this node holds open that `member` is in, as `(id, name)`. A closed room's members
/// are not known until it opens, so it is not named.
async fn rooms_with(client: &mut IpcClient, member: &Digest32) -> Vec<(Digest32, String)> {
    let mut out = Vec::new();
    for (id, name, open, ..) in rooms_of(client).await.unwrap_or_default() {
        if open
            && members_of(client, id)
                .await
                .is_ok_and(|m| m.contains(member))
        {
            out.push((id, name));
        }
    }
    out
}

/// `channel_id` as a person names it, from this node's room list.
pub(crate) async fn room_named(client: &mut IpcClient, channel_id: Digest32) -> String {
    let name = rooms_of(client)
        .await
        .unwrap_or_default()
        .into_iter()
        .find(|(id, ..)| *id == channel_id)
        .map(|(_, name, ..)| name)
        .unwrap_or_default();
    room_said(&channel_id, &name)
}

/// The members of `channel_id` in this node's keyring, by name: who a service or a file shared
/// there reaches. `None` while the keyring is not known ([`crate::ident::names`]).
pub(crate) async fn trusted_in(
    client: &mut IpcClient,
    channel_id: Digest32,
) -> Option<Vec<String>> {
    let crate::ident::Keyring::Known(names) = crate::ident::names() else {
        return None;
    };
    Some(
        members_of(client, channel_id)
            .await
            .unwrap_or_default()
            .iter()
            .filter(|m| names.iter().any(|(t, _)| t == *m))
            .map(|m| crate::ident::member_name(crate::ident::Keyring::Known(names), m))
            .collect(),
    )
}

/// The services this node offers in `channel_id`, by tag, as `vox service list` names them.
async fn offered_in(client: &mut IpcClient, channel_id: Digest32) -> Vec<String> {
    match client
        .request(&Request::Services {
            channel_id,
            after: None,
            revision: None,
        })
        .await
    {
        Ok(Frame::Services { services, .. }) => {
            // A shared file's service is named by its hash and nonce (`shares.rs`), which no
            // person reads; a room that keeps messages forever keeps every share alive, and a
            // leave prompt listed 64 of them raw. Say how many; name the services a person named.
            let mut named = Vec::new();
            let mut files = 0usize;
            for (tag, _) in services {
                if is_share_tag(&tag) {
                    files += 1;
                } else {
                    named.push(tag);
                }
            }
            match files {
                0 => {}
                1 => named.push("1 shared file".to_owned()),
                n => named.push(format!("{n} shared files")),
            }
            named
        }
        _ => Vec::new(),
    }
}

/// Whether `tag` is a shared file's service tag, exactly as `shares.rs` forms it:
/// `file-<16 lowercase hex of the SHA-256>-<16 lowercase hex of an 8-byte nonce>`. A service a
/// person named `file-…` is not one.
fn is_share_tag(tag: &str) -> bool {
    let Some((sha, nonce)) = tag
        .strip_prefix("file-")
        .and_then(|rest| rest.split_once('-'))
    else {
        return false;
    };
    let hex16 = |s: &str| {
        s.len() == 16
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    hex16(sha) && hex16(nonce)
}

/// The services this node offers in each of `rooms`: "22 in "team"".
async fn offered_across(client: &mut IpcClient, rooms: &[(Digest32, String)]) -> Vec<String> {
    let mut out = Vec::new();
    for (id, name) in rooms {
        for tag in offered_in(client, *id).await {
            out.push(format!("{tag} in {}", room_said(id, name)));
        }
    }
    out
}

/// The live tunnels `vox status` lists that `keep` selects, by number, each as a person reads it:
/// "tunnel 3: bob reaching your 22", "tunnel 4: you reaching bob's 8080". Empty when the node does
/// not say.
async fn live_tunnels(
    paths: &Paths,
    keep: impl Fn(&Digest32, &str, bool) -> bool,
) -> Vec<(u64, String)> {
    let Ok(at) = crate::client::one_shot(paths) else {
        return Vec::new();
    };
    let Ok(json) = vox_core::node::status::request(&at).await else {
        return Vec::new();
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(&json) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for t in v
        .get("tunnels")
        .and_then(|t| t.as_array())
        .into_iter()
        .flatten()
    {
        let (Some(id), Some(peer), Some(service), Some(dir)) = (
            t.get("id").and_then(serde_json::Value::as_u64),
            t.get("peer")
                .and_then(|p| p.as_str())
                .and_then(|p| vox_core::node::link::b32_decode(p, "tunnel peer").ok()),
            t.get("service").and_then(|s| s.as_str()),
            t.get("direction").and_then(|d| d.as_str()),
        ) else {
            continue;
        };
        let inbound = dir == "in";
        if !keep(&peer, service, inbound) {
            continue;
        }
        let who = crate::ident::member_name(crate::ident::names(), &peer);
        out.push((
            id,
            if inbound {
                format!("tunnel {id}: {who} reaching your {service}")
            } else {
                format!("tunnel {id}: you reaching {who}'s {service}")
            },
        ));
    }
    out
}

/// How long [`cut_since`] waits for the sessions a change cuts to end.
const CUT_WITHIN: std::time::Duration = std::time::Duration::from_secs(3);

/// Of `before`, the tunnels no longer live, and those still live: what a change cut, and what it
/// left open.
/// A serving task ends its session once it sees the change, a moment after the node answers: so
/// what is still live is read again for up to [`CUT_WITHIN`] before it is called still open.
async fn cut_since(paths: &Paths, before: Vec<(u64, String)>) -> (Vec<String>, Vec<String>) {
    let deadline = tokio::time::Instant::now() + CUT_WITHIN;
    let now = loop {
        let now: std::collections::BTreeSet<u64> = live_tunnels(paths, |_, _, _| true)
            .await
            .into_iter()
            .map(|(id, _)| id)
            .collect();
        if before.iter().all(|(id, _)| !now.contains(id)) || tokio::time::Instant::now() >= deadline
        {
            break now;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    };
    let (open, cut): (Vec<_>, Vec<_>) = before.into_iter().partition(|(id, _)| now.contains(id));
    (
        cut.into_iter().map(|(_, t)| t).collect(),
        open.into_iter().map(|(_, t)| t).collect(),
    )
}

/// `vox trust add`, asked of the running node instead of a second one.
pub async fn trust_add(
    paths: &Paths,
    target: Digest32,
    petname: &str,
    drive: bool,
) -> Result<(), AppError> {
    let mut client = attach(paths).await?;
    // The name is checked against the keyring, so this waits while the node applies a computer
    // trust revision rather than refusing for it (ADR-056 D-6); still not known, it refuses.
    let keyring = match client.trusted("").await {
        Ok(Frame::Trusted { entries }) => Some(crate::ident::names_of(entries)),
        _ => None,
    };
    crate::ident::check_new_name(
        crate::ident::Keyring::of(keyring.as_deref()),
        &target,
        petname,
    )?;
    // What it is to cover, said before it is done (ADR-028 E-5).
    let rooms = rooms_with(&mut client, &target).await;
    let room_names: Vec<String> = rooms.iter().map(|(id, n)| room_said(id, n)).collect();
    let services = offered_across(&mut client, &rooms).await;
    println!(
        "vox: about to trust {} as {petname:?}",
        crate::ident::author_id(&target)
    );
    if room_names.is_empty() {
        println!("     you share no open room with it yet; it is to read what you write in any you share later");
    } else {
        println!(
            "     it is to read what you write in {}, and in any room you share with it later",
            listed(&room_names, "")
        );
    }
    println!(
        "     and to reach {}",
        listed(
            &services,
            "your services in a room you share, once you offer one"
        )
    );
    // Drive is part of what yes changes, so it is said with the rest, before the passphrase.
    if drive {
        println!(
            "     and to drive this node's Sessions: type into them, interrupt, approve and answer"
        );
    }
    match keyring_change(&mut client, |identity_passphrase| Request::Trust {
        target,
        petname: petname.to_owned(),
        identity_passphrase,
        drive,
    })
    .await
    {
        Ok(answer @ (Frame::Ok | Frame::TrustedKeyPending)) => {
            println!(
                "vox: trusting {} as {petname:?}: {}",
                crate::ident::author_id(&target),
                if drive {
                    vox_core::node::trust::Capability::ReadDrive
                } else {
                    vox_core::node::trust::Capability::Read
                }
                .words()
            );
            // The trust is saved and nothing is left to do: a note on the same stream, never an
            // error, and the command exits 0.
            if answer == Frame::TrustedKeyPending {
                println!("vox: {}", vox_core::node::api::Outcome::KEY_PENDING);
            }
            println!(
                "     it may now read what you write in {} — now and later",
                listed(&room_names, "every room you share")
            );
            println!("     and you read what it writes, once it trusts you too");
            println!(
                "     and reach {}",
                listed(
                    &services,
                    "every service you bind to a room you are both in"
                )
            );
            println!(
                "     `{}` undoes it and changes the lock everywhere",
                vox_text::shell::node_command(
                    &["vox", "trust", "remove", &id(&target)],
                    crate::client::name_of(paths)?.as_str()
                )
            );
            if drive {
                println!(
                    "Next: from node {petname:?}, vox room sessions with the id of a room you share \
                     lists this node's Sessions there, and vox room session drives one"
                );
            } else {
                println!(
                    "Next: send {petname:?} this node's fingerprint (`{}`), so it trusts you \
                     too and you read what it writes",
                    vox_text::shell::node_command(
                        &["vox", "id"],
                        crate::client::name_of(paths)?.as_str()
                    )
                );
            }
            Ok(())
        }
        Ok(Frame::Error { reason }) => Err(AppError::Usage(reason)),
        Ok(other) => Err(crate::client::unexpected(&other)),
        Err(e) => Err(e),
    }
}

/// `vox trust rename`, asked of the running node: only an identity already trusted. A keyring
/// change, so the identity passphrase is asked for only when the node says it is needed
/// (V210-159), as `vox trust add` and `remove` do.
pub async fn trust_rename(paths: &Paths, fingerprint: &str, name: &str) -> Result<(), AppError> {
    let mut client = attach(paths).await?;
    // A read, so no passphrase (V210-165).
    let entries = match client.trusted("").await {
        Ok(Frame::Trusted { entries }) => crate::ident::names_of(entries),
        Ok(Frame::Error { reason }) => return Err(AppError::Usage(reason)),
        Ok(other) => return Err(crate::client::unexpected(&other)),
        Err(e) => return Err(AppError::Usage(e.to_string())),
    };
    let ids: Vec<Digest32> = entries.iter().map(|(id, _)| *id).collect();
    let target = resolve_fingerprint(fingerprint, &ids).map_err(|_| {
        AppError::Usage(format!(
            "no trusted identity matches {fingerprint:?}, so there is nothing to rename — \
             `vox trust add` it first"
        ))
    })?;
    crate::ident::check_new_name(crate::ident::Keyring::Known(&entries), &target, name)?;
    match keyring_change(&mut client, |identity_passphrase| Request::Rename {
        target,
        petname: name.to_owned(),
        identity_passphrase,
    })
    .await
    {
        Ok(Frame::Ok) => {
            println!(
                "vox: {} is now {name:?} — its services are reachable as \
                 <service>.{}.<room>.vox",
                short(&target),
                vox_core::node::resolver::label_of(name)
            );
            Ok(())
        }
        Ok(Frame::Error { reason }) => Err(AppError::Usage(reason)),
        Ok(other) => Err(crate::client::unexpected(&other)),
        Err(e) => Err(e),
    }
}

/// `vox trust drive` and `vox trust read`, asked of the running node (ADR-028 K-14): only an
/// identity already trusted. A keyring change, so the identity passphrase is asked for only when
/// the node says it is needed.
pub async fn trust_capability(
    paths: &Paths,
    fingerprint: &str,
    drive: bool,
) -> Result<(), AppError> {
    let mut client = attach(paths).await?;
    // A read, so no passphrase (V210-165).
    let entries = match client.trusted("").await {
        Ok(Frame::Trusted { entries }) => entries,
        Ok(Frame::Error { reason }) => return Err(AppError::Usage(reason)),
        Ok(other) => return Err(crate::client::unexpected(&other)),
        Err(e) => return Err(AppError::Usage(e.to_string())),
    };
    let ids: Vec<Digest32> = entries.iter().map(|(id, _, _)| *id).collect();
    let target = resolve_fingerprint(fingerprint, &ids).map_err(|_| {
        AppError::Usage(format!(
            "no trusted identity matches {fingerprint:?}, so it has nothing to change — \
             `vox trust add` it first"
        ))
    })?;
    let capability = if drive {
        vox_core::node::trust::Capability::ReadDrive
    } else {
        vox_core::node::trust::Capability::Read
    };
    match keyring_change(&mut client, |identity_passphrase| Request::SetCapability {
        target,
        drive,
        identity_passphrase,
    })
    .await
    {
        Ok(Frame::Ok) => {
            println!(
                "vox: {} now has {}",
                crate::ident::author_id(&target),
                capability.words()
            );
            Ok(())
        }
        Ok(Frame::Error { reason }) => Err(AppError::Usage(reason)),
        Ok(other) => Err(crate::client::unexpected(&other)),
        Err(e) => Err(e),
    }
}

/// `vox trust remove`, asked of the running node.
pub async fn trust_remove(paths: &Paths, target: Digest32) -> Result<(), AppError> {
    let mut client = attach(paths).await?;
    // **Not in the keyring: refused first**, in vox-core's sentence (ADR-028 E-7), with nothing said
    // of what it was to lose: there is nothing to remove. A read, so no passphrase (V210-165).
    let entries = match client.trusted("").await {
        Ok(Frame::Trusted { entries }) => entries,
        Ok(Frame::Error { reason }) => return Err(AppError::Usage(reason)),
        Ok(other) => return Err(crate::client::unexpected(&other)),
        Err(e) => return Err(AppError::Usage(e.to_string())),
    };
    if !entries.iter().any(|(id, _, _)| *id == target) {
        return Err(AppError::Usage(
            vox_core::node::api::Fault::NotConsented
                .explain()
                .to_owned(),
        ));
    }
    // What it is to stop, said before it is done (ADR-028 E-5).
    let rooms = rooms_with(&mut client, &target).await;
    let room_names: Vec<String> = rooms.iter().map(|(id, n)| room_said(id, n)).collect();
    let services = offered_across(&mut client, &rooms).await;
    // Only its sessions into this node's services are cut: those are this keyring's to grant.
    // This node's own sessions into its services are its keyring's, and are left alone.
    let sessions = live_tunnels(paths, |peer, _, inbound| *peer == target && inbound).await;
    let ours: Vec<String> = live_tunnels(paths, |peer, _, inbound| *peer == target && !inbound)
        .await
        .into_iter()
        .map(|(_, t)| t)
        .collect();
    println!(
        "vox: about to remove {} from your keyring",
        crate::ident::author_id(&target)
    );
    println!(
        "     it is to read nothing you write from now on in {}; what it already read stays read",
        listed(&room_names, "any room")
    );
    // What it is to lose, never what it is to keep: once removed it reaches none of them.
    if services.is_empty() {
        println!("     and to reach none of your services (you offer none in a room you share)");
    } else {
        println!(
            "     and to reach none of your services from now on: it loses {}",
            listed(&services, "")
        );
    }
    let said: Vec<String> = sessions.iter().map(|(_, t)| t.clone()).collect();
    println!(
        "     its live sessions into your services are to be cut: {}",
        listed(&said, "none is open")
    );
    match keyring_change(&mut client, |identity_passphrase| Request::Untrust {
        target,
        identity_passphrase,
    })
    .await
    {
        Ok(Frame::Ok) => {
            println!(
                "vox: removed {} from your keyring",
                crate::ident::author_id(&target)
            );
            println!("     your sender key is rotated and everyone still trusted is re-keyed");
            // A room whose attempt was refused is retried by the node: saved, not failed.
            match trust_applying(paths).await {
                Ok(rooms) if rooms.is_empty() => {}
                Ok(rooms) => println!(
                    "     saved, and still being applied in {}: your posts there wait for it; `vox status` says when it is done",
                    listed(&rooms, "")
                ),
                Err(e) => println!(
                    "     whether every room has applied it is for `vox status` to say: {e}"
                ),
            }
            let (cut, open) = cut_since(paths, sessions).await;
            println!("     cut: {}", listed(&cut, "none was open"));
            if !open.is_empty() {
                println!(
                    "     still open: {} — `vox tunnel close` ends one",
                    listed(&open, "")
                );
            }
            if ours.is_empty() {
                println!("     your sessions into its services are untouched");
            } else {
                println!(
                    "     your sessions into its services are untouched: {}",
                    listed(&ours, "")
                );
            }
            Ok(())
        }
        Ok(Frame::Error { reason }) => Err(AppError::Usage(reason)),
        Ok(other) => Err(crate::client::unexpected(&other)),
        Err(e) => Err(e),
    }
}

/// The members offered to this node's keyring (ADR-028 K-15 – K-18), as the node has them.
pub(crate) async fn offers_of(
    client: &mut IpcClient,
) -> Result<Vec<vox_core::node::api::Offer>, AppError> {
    match client.request(&Request::Offers).await {
        Ok(Frame::Offers { offers }) => Ok(offers),
        Ok(Frame::Error { reason }) => Err(AppError::Usage(reason)),
        Ok(other) => Err(crate::client::unexpected(&other)),
        Err(e) => Err(AppError::Usage(e.to_string())),
    }
}

/// `vox trust offers`: each node offered to the keyring, its fingerprint grouped with its art
/// (K-1), why it is offered, which of the nodes in the keyring trust it (K-7), and how to accept
/// or dismiss it. A read: no passphrase.
pub async fn trust_offers(paths: &Paths) -> Result<(), AppError> {
    let node = paths
        .profile_dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut client = attach(paths).await?;
    let offers = offers_of(&mut client).await?;
    let presented = client.presented_names().await.unwrap_or_default();
    if offers.is_empty() {
        println!(
            "no offers: every node you share a room with is in your keyring, or was dismissed"
        );
        return Ok(());
    }
    for (i, o) in offers.iter().enumerate() {
        if i > 0 {
            println!();
        }
        let fp = b32_encode(&o.member);
        for row in vox_text::fingerprint::card(&fp) {
            println!("{row}");
        }
        // Word for word what the TUI and the app say of it (ADR-028 CL-1).
        let in_rooms: Vec<String> = o.rooms.iter().map(|r| format!("{:?}", r.name)).collect();
        if let Some((_, name)) = presented.iter().find(|(fp, _)| *fp == o.member) {
            println!("  Name it presents: {name} · {fp} (not in keyring)");
        }
        println!("  {}", o.said);
        println!("  in {}", listed(&in_rooms, ""));
        // Whole commands, each pasted as it stands: `vox trust add` asks there for a name and the
        // passphrase. A placeholder (`<name>`, `[--drive]`) is refused by zsh before vox runs.
        let read = ["vox", "trust", "add", fp.as_str(), "--node", node.as_str()];
        let mut drive = read.to_vec();
        drive.push("--drive");
        println!("  accept (read): {}", vox_text::shell::command(&read));
        println!(
            "  accept (read + drive): {}",
            vox_text::shell::command(&drive)
        );
        println!(
            "  dismiss: {}",
            vox_text::shell::command(&[
                "vox",
                "trust",
                "dismiss",
                &short(&o.member),
                "--node",
                node.as_str()
            ])
        );
    }
    Ok(())
}

/// `vox trust dismiss`: dismiss an offer on this node alone (K-18). The node offered is not told.
pub async fn trust_dismiss(paths: &Paths, fingerprint: &str) -> Result<(), AppError> {
    let mut client = attach(paths).await?;
    let offers = offers_of(&mut client).await?;
    let ids: Vec<Digest32> = offers.iter().map(|o| o.member).collect();
    let offers_command = vox_text::shell::node_command(
        &["vox", "trust", "offers"],
        crate::client::name_of(paths)?.as_str(),
    );
    let member = resolve_fingerprint(fingerprint, &ids).map_err(|_| {
        AppError::Usage(format!(
            "no offer matches {fingerprint:?}; `{}` lists them",
            offers_command
        ))
    })?;
    println!(
        "vox: about to dismiss the offer of {}: on this node alone; it is not told, and stays out \
         of your keyring",
        crate::ident::author_id(&member)
    );
    match client.request(&Request::DismissOffer { member }).await {
        Ok(Frame::Ok) => {
            println!(
                "vox: dismissed the offer of {}; if it leaves and joins again, it is offered again",
                crate::ident::author_id(&member)
            );
            Ok(())
        }
        Ok(Frame::Error { reason }) => Err(AppError::Usage(reason)),
        Ok(other) => Err(crate::client::unexpected(&other)),
        Err(e) => Err(AppError::Usage(e.to_string())),
    }
}

/// `vox trust list`, asked of the running node: a read, so no passphrase (V210-165). It shows
/// the keyring as it is now: while a trust revision is being applied, it says so (ledger 58, P2).
pub async fn trust_list(paths: &Paths) -> Result<(), AppError> {
    let mut client = attach(paths).await?;
    match client.trusted_now("").await {
        Ok(Frame::Trusted { entries }) => {
            if entries.is_empty() {
                println!("no trusted identities");
                println!("     nobody can read what you write until you trust them; choose members from this room's trust offers");
                return Ok(());
            }
            // What each entry grants, read or read + drive (ADR-028 K-14).
            let names: Vec<_> = entries
                .iter()
                .map(|(id, name, _)| (*id, name.clone()))
                .collect();
            for (id, petname, capability) in entries {
                let petname = crate::ident::alias_of(&names, &id).unwrap_or(petname);
                println!(
                    "{}  {petname}  {}",
                    vox_core::node::link::b32_encode(&id),
                    capability.words()
                );
            }
            Ok(())
        }
        Ok(Frame::Error { reason }) => Err(AppError::Usage(reason)),
        Ok(other) => Err(crate::client::unexpected(&other)),
        Err(e) => Err(AppError::Usage(e.to_string())),
    }
}

/// `vox id`: this node's fingerprint, from the daemon when the node is attached, else from its
/// files; a node with no identity has one made first (ADR-026 C-5).
///
/// Printing your own fingerprint is the most ordinary thing a person does — it is what they send
/// to somebody who will type it into `vox trust add` — and it needs no secret and changes nothing,
/// so it starts no daemon and attaches nothing.
///
/// # Errors
/// The node's files cannot be read, or a new identity's passphrase cannot be had. An explicit
/// fingerprint selector requires its pinned live connection and never uses those fallbacks.
pub fn print_identity(
    paths: &Paths,
    flag: Option<String>,
    file: Option<std::path::PathBuf>,
    with_name: bool,
) -> Result<(), AppError> {
    let fingerprint = if paths.expected_identity.is_some() {
        // A fingerprint selector names an attached identity, not a disk profile. Never turn
        // a failed pin (or a detached/replaced node) into a disk read or identity creation.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let at = crate::client::one_shot(paths)?;
        rt.block_on(async {
            crate::client::open(&at, &paths.account())
                .await?
                .me()
                .ok_or_else(|| {
                    AppError::Usage("the selected attached node supplied no fingerprint".into())
                })
        })?
    } else if vox_core::node::profile::Profile::exists(paths) {
        let attached = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .ok()
            .and_then(|rt| {
                rt.block_on(async {
                    let at = crate::client::one_shot(paths).ok()?;
                    IpcClient::open_at(&at).await.ok()?.me()
                })
            });
        match attached {
            Some(me) => me,
            // Not attached: the node's files say it, in the clear (a fingerprint is public).
            None => vox_core::node::profile::Profile::open(paths.clone())?.fingerprint(),
        }
    } else {
        // **A node with no identity has one made here** (ADR-026 C-5), with a passphrase asked
        // twice at a terminal or given, never by a daemon.
        let passphrase = zeroize::Zeroizing::new(crate::tunnel_cli::identity_passphrase_for(
            paths, flag, file,
        )?);
        let made = crate::client::create_identity(paths, &passphrase)?;
        // On stderr: stdout is the fingerprint alone, for a pipe.
        eprintln!("vox: {}", crate::ident::NO_BACKUP);
        made
    };
    // The whole fingerprint, alone on the line, so it pipes and pastes without editing.
    if with_name {
        let name = paths
            .profile_dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("default");
        println!(
            "{name} <{}>",
            vox_core::node::link::b32_encode(&fingerprint)
        );
    } else {
        println!("{}", vox_core::node::link::b32_encode(&fingerprint));
    }
    Ok(())
}

/// `vox room leave` — leave a room (V210-164; the decider, 2026-10-03: "leave deletes it";
/// 2026-11-11: "a node should be able to leave a room whenever it wants").
///
/// The node writes its departure into the room and answers once it is durable: the room is
/// gone from this node's list from then on, and so are the read cursors agent sessions kept
/// for it here (the node deletes those with the room). The other members are told as they are
/// reached — the node holds the room hidden for that, named only by `vox status` as leaving —
/// and stop listing this identity in the room's roster. Joining again later is an ordinary
/// join.
/// An already ended room is deleted locally; no new departure or withdrawal is queued.
///
/// # Errors
/// If the node cannot be reached, or the room is unknown or closed.
pub async fn leave(paths: &Paths, room: &str) -> Result<(), AppError> {
    let mut client = attach(paths).await?;
    let channel_id = match room_of(&mut client, room).await {
        Ok(id) => id,
        Err(error) => match b32_decode(room, "room") {
            // A room this version cannot open cannot be left either (a leave is signed in the
            // room): its reason is the answer, not an attempt to cancel a pending admission.
            Ok(_)
                if error
                    .to_string()
                    .contains(vox_core::node::channel::UNSUPPORTED_ROOM_FORMAT) =>
            {
                return Err(error)
            }
            Ok(id) => id,
            Err(_) => return Err(error),
        },
    };
    let (name, ended) = rooms_of(&mut client)
        .await?
        .into_iter()
        .find(|(id, ..)| *id == channel_id)
        .map(|(_, name, _, over, ..)| (name, !over.is_empty()))
        .unwrap_or_default();
    let which = if name.is_empty() {
        format!("room {}", b32_encode(&channel_id))
    } else {
        format!("room {name:?} ({})", b32_encode(&channel_id))
    };
    // What it is to do, said before it is done (ADR-028 E-5).
    let services = offered_in(&mut client, channel_id).await;
    if ended {
        println!("vox: about to delete this node's copy of {which}, which has already ended");
    } else {
        println!(
            "vox: about to leave {which}, or cancel its retained pending admission: this node will \
             delete the local room, tell its members as they are reached and queue its own member \
             withdrawal"
        );
    }
    if !services.is_empty() {
        println!(
            "     your services offered there go with it: {}",
            listed(&services, "")
        );
    }
    match client.request(&Request::Leave { channel_id }).await {
        Ok(Frame::Ok) => {
            if ended {
                // An end is final, so what the preflight read still holds.
                println!(
                    "vox: left {which}; it had already ended, and this node's copy is deleted"
                );
            } else {
                println!("vox: left {which}; any required membership notices are queued for peers");
            }
            if !services.is_empty() {
                println!(
                    "     your services there are no longer offered: {}",
                    listed(&services, "")
                );
            }
            Ok(())
        }
        Ok(Frame::Error { reason }) => {
            Err(AppError::Usage(format!("{which} was not left: {reason}")))
        }
        Ok(other) => Err(crate::client::unexpected(&other)),
        Err(e) => Err(AppError::Usage(e.to_string())),
    }
}

/// `vox room end` — end a room for everyone; its creator only (V030-08).
///
/// # Errors
/// An unreachable node, an unknown or closed room, an ended room, or a caller who did not
/// create it.
pub async fn end(paths: &Paths, room: &str) -> Result<(), AppError> {
    let mut client = attach(paths).await?;
    let channel_id = room_of(&mut client, room).await?;
    // What it is to do, said before it is done (ADR-028 E-5).
    let which = room_named(&mut client, channel_id).await;
    let services = offered_in(&mut client, channel_id).await;
    println!(
        "vox: about to end {which} for everyone: every member's node is to take no new message in \
         it and delete it"
    );
    if !services.is_empty() {
        println!(
            "     your services offered there go with it: {}",
            listed(&services, "")
        );
    }
    match client.request(&Request::End { channel_id }).await {
        Ok(Frame::Ok) => {
            println!("vox: ended {} for everyone", short(&channel_id));
            println!(
                "     every member's node takes no new message in it once it has this, passes the end \
                 on, and deletes the room"
            );
            if !services.is_empty() {
                println!(
                    "     your services there are no longer offered: {}",
                    listed(&services, "")
                );
            }
            Ok(())
        }
        Ok(Frame::Error { reason }) => Err(AppError::Usage(format!("cannot end: {reason}"))),
        Ok(other) => Err(crate::client::unexpected(&other)),
        Err(e) => Err(AppError::Usage(e.to_string())),
    }
}

#[cfg(feature = "authority-candidate")]
fn read_evidence_file(path: &Path) -> Result<Vec<u8>, AppError> {
    read_bounded_evidence(path, vox_core::node::api::AUTHORITY_ARTIFACT_MAX)
}

#[cfg(feature = "authority-candidate")]
fn read_bounded_evidence(path: &Path, limit: usize) -> Result<Vec<u8>, AppError> {
    let file = std::fs::File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > limit as u64 {
        return Err(AppError::Usage(format!(
            "expected a regular evidence file of at most {limit} bytes"
        )));
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() > limit {
        return Err(AppError::Usage(format!(
            "evidence file is empty or exceeds {limit} bytes"
        )));
    }
    Ok(bytes)
}

#[cfg(feature = "authority-candidate")]
fn export_evidence(path: &Path, bytes: &[u8]) -> Result<(), AppError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut out = tempfile::NamedTempFile::new_in(parent)?;
    out.write_all(bytes)?;
    out.persist_noclobber(path).map_err(|e| e.error)?;
    println!("Exported {} bytes to {}", bytes.len(), path.display());
    Ok(())
}

#[cfg(feature = "authority-candidate")]
pub(crate) async fn sender(paths: &Paths, args: &crate::cli::EvidenceArgs) -> Result<(), AppError> {
    use vox_core::governance::sender_statement::MAX_SEALED_SENDER_BYTES;
    use vox_core::node::api::{GovernancePage, GovernanceQuery};
    let peer = b32_decode(&args.fingerprint, "full member fingerprint")?;
    let export = args.action == "export";
    let artifact = if export {
        None
    } else {
        Some(read_bounded_evidence(&args.file, MAX_SEALED_SENDER_BYTES)?)
    };
    let mut client = attach(paths).await?;
    let channel_id = room_of(&mut client, &args.room).await?;
    match client
        .request(&Request::GovernancePage {
            channel_id,
            query: GovernanceQuery::Sender { peer, artifact },
        })
        .await?
    {
        Frame::GovernancePage {
            page: GovernancePage::Sender { artifact, summary },
        } => {
            match (export, artifact) {
                (true, Some(bytes)) => export_evidence(&args.file, &bytes)?,
                (false, None) => {}
                _ => {
                    return Err(AppError::Usage(
                        "unexpected sender evidence response".into(),
                    ))
                }
            }
            println!("{summary}");
            Ok(())
        }
        Frame::Error { reason } => Err(AppError::Usage(reason)),
        other => Err(crate::client::unexpected(&other)),
    }
}

#[cfg(feature = "authority-candidate")]
pub(crate) async fn authority(
    paths: &Paths,
    command: &crate::cli::AuthorityArgs,
) -> Result<(), AppError> {
    use vox_core::node::api::{GovernancePage, GovernanceQuery};
    let args = &command.evidence;
    let export = args.action == "export";
    if !export && command.base.is_some() {
        return Err(AppError::Usage(
            "--base is for delegated export only".into(),
        ));
    }
    if export && command.prior.is_some() {
        return Err(AppError::Usage("--prior is for verification only".into()));
    }
    let target = b32_decode(&args.fingerprint, "full member fingerprint")?;
    let artifact = if export {
        None
    } else {
        Some(read_evidence_file(&args.file)?)
    };
    let base = command
        .base
        .as_deref()
        .map(read_evidence_file)
        .transpose()?;
    let prior = command
        .prior
        .as_deref()
        .map(read_evidence_file)
        .transpose()?;
    if let (Some(current), Some(previous)) = (&artifact, &prior) {
        if current.len() + previous.len() > vox_core::node::api::AUTHORITY_ARTIFACT_MAX {
            return Err(AppError::Usage(
                "combined authority files exceed 16 MiB".into(),
            ));
        }
    }
    let mut client = attach(paths).await?;
    let channel_id = room_of(&mut client, &args.room).await?;
    let page = client
        .request(&Request::GovernancePage {
            channel_id,
            query: GovernanceQuery::Authority {
                target,
                artifact,
                base,
                prior,
            },
        })
        .await?;
    let (file, portable, equivalence) = match page {
        Frame::GovernancePage {
            page:
                GovernancePage::Authority {
                    artifact,
                    portable,
                    equivalence,
                },
        } => (artifact, portable, equivalence),
        Frame::Error { reason } => return Err(AppError::Usage(reason)),
        other => return Err(crate::client::unexpected(&other)),
    };
    println!("Portable: {portable}");
    println!("Local source equivalence: {equivalence}");
    let established = |s: &str| s.split([':', ' ']).next() == Some("Established");
    if !established(&portable) || !established(&equivalence) {
        return Err(AppError::Usage(
            "room authority not established; nothing adopted".into(),
        ));
    }
    if export {
        let bytes = file.ok_or_else(|| AppError::Usage("no signed evidence returned".into()))?;
        export_evidence(&args.file, &bytes)?;
    }
    Ok(())
}

/// `vox room admin add|remove|list` — a room's admins (V030-08).
///
/// # Errors
/// An unknown action, an unreachable node, an unknown or closed room, an unknown member, a
/// caller who did not create the room, or a member who is not an admin (`remove`).
pub async fn admin(
    paths: &Paths,
    action: &str,
    room: &str,
    member: Option<&str>,
) -> Result<(), AppError> {
    let mut client = attach(paths).await?;
    let channel_id = room_of(&mut client, room).await?;
    if action == "list" {
        use vox_core::node::api::{GovernancePage, GovernanceQuery};
        let mut after = None;
        let mut revision = None;
        loop {
            match client
                .request(&Request::GovernancePage {
                    channel_id,
                    query: GovernanceQuery::Admins { after, revision },
                })
                .await?
            {
                Frame::GovernancePage {
                    page:
                        GovernancePage::Admins {
                            creator,
                            members,
                            next,
                            revision: current,
                        },
                } => {
                    if revision.is_none() {
                        println!("{}  (creator)", id(&creator));
                    }
                    for member in members {
                        println!("{}", id(&member));
                    }
                    revision = Some(current);
                    match next {
                        Some(next) => after = Some(next),
                        None => return Ok(()),
                    }
                }
                Frame::Error { reason } => return Err(AppError::Usage(reason)),
                other => return Err(crate::client::unexpected(&other)),
            }
        }
    }
    let add = match action {
        "add" => true,
        "remove" => false,
        other => {
            return Err(AppError::Usage(format!(
                "{other:?} is not an admin action: use add, remove or list"
            )))
        }
    };
    let Some(member) = member else {
        return Err(AppError::Usage(format!(
            "the room admin {action} action needs the member's fingerprint (`{}` lists them)",
            vox_text::shell::node_command(
                &["vox", "room", "roster", &id(&channel_id)],
                crate::client::name_of(paths)?.as_str()
            )
        )));
    };
    let members = match client.request(&Request::Roster { channel_id }).await {
        Ok(Frame::Members { members }) => members,
        Ok(Frame::Error { reason }) => return Err(AppError::Usage(reason)),
        Ok(other) => return Err(crate::client::unexpected(&other)),
        Err(e) => return Err(AppError::Usage(e.to_string())),
    };
    let member = resolve_fingerprint(member, &members)?;
    match client
        .request(&Request::SetAdmin {
            channel_id,
            member,
            admin: add,
        })
        .await
    {
        Ok(Frame::Ok) => {
            println!(
                "vox: {} is {} admin of {}",
                short(&member),
                if add { "now an" } else { "no longer an" },
                short(&channel_id)
            );
            Ok(())
        }
        Ok(Frame::Error { reason }) => Err(AppError::Usage(format!(
            "cannot {action} the admin: {reason}"
        ))),
        Ok(other) => Err(crate::client::unexpected(&other)),
        Err(e) => Err(AppError::Usage(e.to_string())),
    }
}

/// A known authenticated default. Reading it never changes grants or local aliases.
pub async fn presented_name(paths: &Paths, target: Digest32) -> Result<Option<String>, AppError> {
    let mut c = attach(paths).await?;
    match c.request(&Request::Presentation { target }).await {
        Ok(Frame::Presented { entries }) => Ok(entries
            .into_iter()
            .find(|(fp, _)| *fp == target)
            .map(|(_, n)| n)),
        _ => Ok(None),
    }
}
