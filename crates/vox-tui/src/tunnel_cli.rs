//! The verbs that hold a session (ADR-013, ADR-017, ADR-026 L-7): `vox serve`, `vox connect`,
//! `vox up` and `vox forward`, and the passphrase and advice helpers every verb shares.
//!
//! None of them hosts a node (ADR-026 S-3): each holds its node on the daemon over one connection
//! (`crate::client::hold`), asks the daemon to do the work, prints what the node says, and ends
//! when it is stopped, or non-zero when the daemon or the node goes from under it.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use vox_core::hash::Digest32;
use vox_core::node::actor::NodeHandle;
use vox_core::node::api::{Fault, NodeCommand, NodeEvent, Outcome};
use vox_core::node::ipc::{Frame, IpcClient, Request};
use vox_core::node::link::{b32_decode, b32_encode};
use vox_core::node::paths::Paths;
use vox_core::node::resolver::{ServiceRoom, ShareState};

use crate::app::AppError;

/// Groups in a generated room passphrase — 100 bits (ADR-017 decision 4).
const PASSPHRASE_GROUPS: usize = vox_core::node::passphrase::DEFAULT_GROUPS;

/// How the verbs identify a room or a member: the full base32 rendering, or any
/// unique prefix of it (what a person can reasonably retype from a screen).
pub fn resolve_prefix(prefix: &str, among: &[Digest32]) -> Result<Digest32, AppError> {
    let needle = prefix.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return Err(AppError::Usage("an empty id matches nothing".into()));
    }
    let matches: Vec<Digest32> = among
        .iter()
        .copied()
        .filter(|d| b32_encode(d).starts_with(&needle))
        .collect();
    match matches.as_slice() {
        [one] => Ok(*one),
        [] => Err(AppError::Usage(format!("nothing here matches {needle:?}"))),
        many => Err(AppError::Usage(format!(
            "{needle:?} matches {} things; use more characters",
            many.len()
        ))),
    }
}

/// A whole bare/grouped fingerprint or the existing unique prefix syntax.
/// Room IDs and other non-fingerprint selectors continue through [`resolve_prefix`].
///
/// # Errors
/// The same missing or ambiguous identity diagnostic as [`resolve_prefix`].
pub fn resolve_fingerprint(input: &str, among: &[Digest32]) -> Result<Digest32, AppError> {
    match vox_core::node::link::fingerprint_input(input, "fingerprint") {
        Ok(fp) => resolve_prefix(&b32_encode(&fp), among),
        Err(_) => resolve_prefix(input, among),
    }
}

/// The text of a passphrase file, or of stdin when the path is `-`: the explicit way to pipe a
/// passphrase in. Wiped on drop, so only the copy a caller takes outlives the read.
pub fn passphrase_file_text(
    path: &std::path::Path,
) -> Result<zeroize::Zeroizing<String>, AppError> {
    use std::io::Read as _;
    let mut text = zeroize::Zeroizing::new(String::new());
    if path == std::path::Path::new("-") {
        std::io::stdin()
            .read_to_string(&mut text)
            .map_err(|e| AppError::Usage(format!("reading stdin: {e}")))?;
    } else {
        std::fs::File::open(path)
            .and_then(|mut f| f.read_to_string(&mut text))
            .map_err(|e| AppError::Usage(format!("reading {}: {e}", path.display())))?;
    }
    Ok(text)
}

/// How to give the identity passphrase without a terminal, for every message that needs one.
pub const GIVE_IDENTITY_PASSPHRASE: &str =
    "Use --identity-passphrase-file <path> (`-` reads stdin), or VOX_IDENTITY_PASSPHRASE.";

/// The identity passphrase the command line gave, without asking anyone: `--identity-passphrase-
/// file`, else `VOX_IDENTITY_PASSPHRASE`. `None` when neither did.
pub fn identity_passphrase_given(
    given: Option<String>,
    file: Option<std::path::PathBuf>,
) -> Result<Option<String>, AppError> {
    // **A passphrase on a command line is disclosed to the whole machine.** `ps` and
    // `/proc/<pid>/cmdline` are world-readable while a process runs, so `--identity-
    // passphrase secret` hands the identity to every other process on the box, including
    // ones running as other users on a default configuration. It is refused rather than
    // removed so that anything scripted against it says what to do instead of failing to
    // parse, which is the failure nobody can diagnose.
    if given.is_some() {
        return Err(AppError::Usage(
            "--identity-passphrase is refused: a command line is world-readable while the \
             process runs (`ps`, /proc/<pid>/cmdline), so the passphrase would be \
             disclosed to every process on this machine, and kept in the shell's history.\n\
             \x20      Use --identity-passphrase-file <path>, or VOX_IDENTITY_PASSPHRASE, \
             or omit it and be prompted."
                .into(),
        ));
    }
    // The file's first line, as given: a new identity refuses an empty one (ADR-028 K-11).
    if let Some(path) = file {
        let text = passphrase_file_text(&path)?;
        let first = text.lines().next().unwrap_or_default();
        return Ok(Some(first.to_owned()));
    }
    // Read the variable here rather than through clap's `env`, because clap merges a flag
    // and its variable into one value and the whole point is to tell them apart.
    if let Ok(p) = std::env::var("VOX_IDENTITY_PASSPHRASE") {
        return Ok(Some(p));
    }
    Ok(None)
}

/// Ask at the terminal for the identity passphrase of a profile that has one, or, with no
/// terminal, fail at once saying how to give it (V210-165). Stdin that is not a terminal is never
/// read for it unasked: an agent's harness leaves stdin open and writes nothing, and a read there
/// waited for ever, saying nothing.
pub fn ask_identity_passphrase() -> Result<String, AppError> {
    if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        return Err(AppError::Usage(format!(
            "this needs the identity passphrase, and there is no terminal to ask at.\n\
             \x20      {GIVE_IDENTITY_PASSPHRASE}"
        )));
    }
    prompt_passphrase("identity passphrase")
}

/// Collect the identity passphrase, asking for confirmation when the profile has no
/// identity yet and this will therefore *create* one.
///
/// The confirmation is not politeness. A profile's identity is unlocked by this
/// passphrase and by nothing else (ADR-010's double lock), so a typo on first use does
/// not produce a warning later — it produces an identity nobody can ever open.
pub fn identity_passphrase_for(
    paths: &Paths,
    given: Option<String>,
    file: Option<std::path::PathBuf>,
) -> Result<String, AppError> {
    if vox_core::node::profile::Profile::exists(paths) {
        return match identity_passphrase_given(given, file)? {
            Some(p) => Ok(p),
            None => ask_identity_passphrase(),
        };
    }
    let made = new_identity_passphrase(
        given,
        file,
        "Make one at a terminal with `vox id`, or give its new passphrase in a file named by \
         --identity-passphrase-file (`-` reads stdin) or in VOX_IDENTITY_PASSPHRASE.",
    );
    // **A refusal leaves no node behind**: resolving the paths made the node's directory, and
    // "nothing was created" must be true on disk. Only an empty directory is removed.
    if made.is_err() {
        let _ = std::fs::remove_dir(&paths.profile_dir);
    }
    made
}

/// The passphrase for an identity about to be made: given, or asked twice at the terminal. An
/// empty one is taken (ADR-005 J-2, V030-36), and what it means is said once. It touches no file,
/// so a refusal leaves nothing behind. `how` says how
/// to give it when there is no terminal to ask at, in the words of the verb that asks.
///
/// # Errors
/// Two that differ, no terminal to ask at, or a file that cannot be read.
pub fn new_identity_passphrase(
    given: Option<String>,
    file: Option<std::path::PathBuf>,
    how: &str,
) -> Result<String, AppError> {
    if let Some(p) = identity_passphrase_given(given, file)? {
        return Ok(said_if_empty(p));
    }
    // **Without a terminal there is nobody to ask twice.**
    if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        return Err(AppError::Usage(format!(
            "this node has no identity yet, and there is no terminal to ask at.\n\
             \x20      {how}"
        )));
    }
    println!("vox: this node has no identity yet; creating one.");
    let first = prompt_passphrase("new identity passphrase (Enter alone for none)")?;
    let again = prompt_passphrase("again")?;
    if first != again {
        return Err(AppError::Usage(
            "the two passphrases differ; nothing was created".into(),
        ));
    }
    Ok(said_if_empty(first))
}

/// A new identity's passphrase, whichever way it was given: **an empty one is taken** (ADR-005
/// J-2, V030-36, the decider 2026-10-09: "passphrases are optional"), after saying once, on
/// stderr, what it means.
fn said_if_empty(passphrase: String) -> String {
    if passphrase.is_empty() {
        eprintln!("vox: {}", vox_text::node::NO_PASSPHRASE);
    }
    passphrase
}

/// What a CLI verb says on stderr when creating or unlocking the identity waits for another vox
/// holding the profile (V210-100). It names no particular remedy beyond the one that is true
/// wherever that vox runs: under a shell's job control `fg` resumes a stopped one, but a daemon
/// under tmux or a service manager is resumed its own way.
/// It names the cause in the words a refusal uses (`Fault::ProfileBusy`, V210-114), so a person
/// sees one phrase for one cause.
pub const WAITING_FOR_PROFILE: &str = "vox: waiting: another vox holds this node open, and only \
     one at a time may write it\n       this goes on as soon as that one is done; if that vox is \
     stopped (e.g. with Ctrl-Z), resume it";

/// Say [`WAITING_FOR_PROFILE`] on stderr: what a verb's node calls if opening the profile waits
/// for another vox holding it.
pub fn say_waiting() {
    eprintln!("{WAITING_FOR_PROFILE}");
}

/// Apply `cmd` (creating or unlocking the identity), and if the node says it is waiting for
/// another vox holding the profile, say so on stderr — once, while it waits.
/// Which kind of socket a failed bind was for, so it can be asked again (V210-134).
#[derive(Clone, Copy)]
pub(crate) enum Socket {
    /// The node's QUIC port (`--listen`).
    Udp,
    /// A local TCP port: `vox up --bind`, a forward's local port.
    Tcp,
}

/// What the operating system says now when `addr` is bound as `socket`, quoted after a failed
/// bind so the person reads its own words (V210-134): the node's [`Fault`] names the cause
/// but cannot carry the text. `None` if the address binds now (it was freed in between).
pub(crate) fn bind_said(addr: SocketAddr, socket: Socket) -> Option<String> {
    let err = match socket {
        Socket::Udp => std::net::UdpSocket::bind(addr).err(),
        Socket::Tcp => std::net::TcpListener::bind(addr).err(),
    }?;
    Some(err.to_string())
}

/// The message for a failed bind of `addr`: what `fault` names, and the operating system's own
/// words (V210-134). `None` if `fault` is not a failed bind.
pub(crate) fn bind_failure(addr: SocketAddr, socket: Socket, fault: Fault) -> Option<String> {
    if !fault.is_bind() {
        return None;
    }
    let what = match (fault, socket) {
        (Fault::AddressInUse, Socket::Udp) => {
            "something else already holds that UDP port".to_owned()
        }
        (Fault::AddressInUse, Socket::Tcp) => {
            "that port is already in use: another program holds it".to_owned()
        }
        (Fault::AddressNotHere, _) => format!("{} is not an address of this machine", addr.ip()),
        _ => "it could not be listened on".to_owned(),
    };
    let said = bind_said(addr, socket)
        .map(|os| format!(" (the system says: {os})"))
        .unwrap_or_default();
    let remedy = match fault {
        Fault::AddressInUse => format!(
            "\n       Pick another, or stop whatever holds it (`lsof -i :{}` names it).",
            addr.port()
        ),
        Fault::AddressNotHere => "\n       Use an address this machine has (`ifconfig` lists \
                                  them), or 127.0.0.1."
            .to_owned(),
        _ => String::new(),
    };
    Some(format!("{what}{said}{remedy}"))
}

/// The message for a local TCP address the daemon could not bind for this verb (`vox up --bind`,
/// a forward's local port): asked of the operating system here, which shares the daemon's view of
/// this machine's ports, so the person reads why (V210-134). `None` if it binds now.
fn tcp_bind_failure(addr: SocketAddr) -> Option<String> {
    let fault = match std::net::TcpListener::bind(addr).err()?.kind() {
        std::io::ErrorKind::AddrInUse => Fault::AddressInUse,
        std::io::ErrorKind::AddrNotAvailable => Fault::AddressNotHere,
        _ => return None,
    };
    bind_failure(addr, Socket::Tcp, fault)
}

/// The environment variable [`answer_first`] reads. **Test-only.**
#[cfg(feature = "test-knobs")]
pub const TEST_ANSWER_FIRST_ENV: &str = "VOX_TEST_ANSWER_FIRST";

/// Whether [`apply_saying_waits`] takes the node's answer **before reading anything it said**
/// (`VOX_TEST_ANSWER_FIRST=1`, test-knobs only): the interleaving in which a waiting select took
/// the answer first, which the select falls into only some of the time. A proof sets it so the
/// case is staged every run, not one run in ten (#412). Without test-knobs, never.
fn answer_first() -> bool {
    #[cfg(feature = "test-knobs")]
    if std::env::var(TEST_ANSWER_FIRST_ENV).as_deref() == Ok("1") {
        return true;
    }
    false
}

pub async fn apply_saying_waits(node: &NodeHandle, cmd: NodeCommand) -> Outcome {
    let mut events = node.subscribe();
    let apply = node.apply(cmd);
    tokio::pin!(apply);
    let mut said = false;
    let mut open = true;
    let say = |ev: Option<vox_core::node::actor::EventStreamItem>, said: &mut bool| match ev {
        Some(vox_core::node::actor::EventStreamItem::Event(NodeEvent::WaitingForProfile)) => {
            if !*said {
                eprintln!("{WAITING_FOR_PROFILE}");
                *said = true;
            }
            true
        }
        // Said while the verb waits: the node picks its port as it unlocks (V210-167), and says
        // why a room it held does not reopen (#412).
        Some(vox_core::node::actor::EventStreamItem::Event(NodeEvent::NodeNote { note })) => {
            eprintln!("vox: {note}");
            true
        }
        Some(_) => true,
        // The actor is gone; the apply answers for itself.
        None => false,
    };
    let out = if answer_first() {
        // Staged: everything the node says before it answers is still on the stream.
        (&mut apply).await
    } else {
        loop {
            tokio::select! {
                out = &mut apply => break out,
                ev = events.next(), if open => open = say(ev, &mut said),
            }
        }
    };
    // **What the node said before it answered is said too.** Its notes go out before its answer
    // (an unlock answers once its rooms' reopening is over, and a room that would not reopen is
    // said before that), and a select that took the answer first left them unread: the daemon's
    // log then never said why the room stayed closed (#412's proof, red about one run in ten;
    // `VOX_TEST_ANSWER_FIRST` stages it every run).
    while open {
        match events.try_next() {
            Some(ev) => open = say(Some(ev), &mut said),
            None => break,
        }
    }
    out
}

/// A `vox serve` spec, `<name>=<port>[/tcp|/udp]`: the port, and the service's tag — its name,
/// or `udp/<name>` for a UDP service (ADR-022 decision 6).
///
/// # Errors
/// A bare port, with how to name it (V030-25: "a share must be named"), or a name or port that
/// is not one.
pub fn named_spec(spec: &str) -> Result<(u16, String), AppError> {
    let Some((name, port_spec)) = spec.split_once('=') else {
        return Err(AppError::Usage(format!(
            "{spec:?} has no name: every shared service is named, and reached as \
             <name>.<node>.<room>.vox\n       put its name before its port, as `vox serve ssh=22` \
             names port 22 ssh"
        )));
    };
    let label = vox_core::tunnel::udp::service_label(port_spec).ok_or_else(|| {
        AppError::Usage(format!(
            "{port_spec:?} is not a port: use <name>=<port>, <name>=<port>/tcp or <name>=<port>/udp"
        ))
    })?;
    let port = label
        .trim_start_matches("udp/")
        .parse()
        .map_err(|_| AppError::Usage(format!("{port_spec:?} is not a port")))?;
    let name = vox_core::node::resolver::label_of(name);
    if name.is_empty() || name.len() > vox_core::governance::share::MAX_SERVICE_NAME {
        return Err(AppError::Usage(format!(
            "{spec:?}: a service's name is letters, digits and `-`, at most 63 of them"
        )));
    }
    let tag = if vox_core::tunnel::udp::is_udp(&label) {
        format!("udp/{name}")
    } else {
        name
    };
    Ok((port, tag))
}

// The commands and the needs of a shared service (ADR-028 S-3) are said from one place for the
// CLI, the TUI and the app (`vox_core::node::service_reach`).
pub use vox_core::node::service_reach::{
    browser_hint as service_browser_hint, commands as service_commands, needs as service_needs,
    tick as service_tick,
};

/// What `vox service list` prints, from the daemon: the services shared in the room by every
/// member, each with its readable address and its canonical one beneath it (V030-25, ADR-028
/// S-1, S-3), who shared it, the commands to reach it and what those need; then what this node
/// itself offers there and where. With `json`, the same as one JSON object, every address in it
/// canonical.
pub struct ServiceListPrinter {
    node: String,
    channel_id: Digest32,
    proxy: Result<SocketAddr, String>,
    json: bool,
    started: bool,
    any: bool,
    ssh: bool,
    room: String,
}
impl ServiceListPrinter {
    pub fn new(
        channel_id: Digest32,
        proxy: Result<SocketAddr, String>,
        json: bool,
        node: String,
    ) -> Self {
        Self {
            node,
            channel_id,
            proxy,
            json,
            started: false,
            any: false,
            ssh: false,
            room: String::new(),
        }
    }
    pub fn page(
        &mut self,
        room: &str,
        services: &[(String, String)],
        shared: &[vox_core::node::ipc::SharedService],
    ) {
        if !self.started {
            self.started = true;
            self.room = room.to_owned();
            if self.json {
                let offered: Vec<_> = services
                    .iter()
                    .map(|(tag, local)| serde_json::json!({"tag":tag,"local":local}))
                    .collect();
                print!(
                    "{{\"room\":{},\"room_id\":{},\"offered\":{},\"ssh_config\":{},\"shared\":[",
                    serde_json::json!(room),
                    serde_json::json!(b32_encode(&self.channel_id)),
                    serde_json::json!(offered),
                    serde_json::json!(self
                        .proxy
                        .as_ref()
                        .ok()
                        .map(|at| vox_core::node::up::ssh_config_hint(*at)))
                );
            } else {
                println!(
                    "vox: services offered in {room} ({})",
                    short(&self.channel_id)
                );
                if services.is_empty() {
                    println!("  none");
                }
                for (tag, address) in services {
                    println!("  {tag}  →  {address}");
                }
            }
        }
        for s in shared {
            if self.json {
                if self.any {
                    print!(",");
                }
                let row = serde_json::json!({
                    "address":s.canonical,"readable":s.address,"by":s.by,"kind":s.kind,"udp":s.udp,
                    "commands":service_commands(s, &self.node).into_iter().map(|(what,command)|serde_json::json!({"what":what,"command":command})).collect::<Vec<_>>(),
                    "needs":service_needs(s,Some(&self.proxy)).into_iter().map(|(need,holds,otherwise)|serde_json::json!({"need":need,"holds":holds,"otherwise":otherwise})).collect::<Vec<_>>(),
                    "browser_hint":service_browser_hint(s,Some(&self.proxy)),
                });
                print!("{row}");
            } else {
                if !self.any {
                    println!("vox: shared in {} ({})", self.room, short(&self.channel_id));
                }
                let udp = if s.udp && s.kind != "udp" { "/udp" } else { "" };
                println!("  {}  by {}  {}{udp}", s.address, s.by, s.kind);
                println!("    {}", s.canonical);
                for (what, command) in service_commands(s, &self.node) {
                    println!("      {what:<8}{command}");
                }
                for (need, holds, otherwise) in service_needs(s, Some(&self.proxy)) {
                    println!("      {}", service_tick(&need, holds, &otherwise));
                }
                if let Some(hint) = service_browser_hint(s, Some(&self.proxy)) {
                    println!("      {hint}");
                }
            }
            self.any = true;
            self.ssh |= s.kind == "ssh";
        }
    }
    pub fn finish(self) {
        if self.json {
            println!("]}}");
            return;
        }
        if !self.any {
            println!(
                "vox: nothing is shared in {} ({})",
                self.room,
                short(&self.channel_id)
            );
        }
        if self.ssh {
            match self.proxy {
                Ok(at) => {
                    println!("  for ssh by address, add this to ~/.ssh/config once:");
                    for line in vox_core::node::up::ssh_config_hint(at).lines() {
                        println!("    {line}");
                    }
                }
                Err(why) => {
                    println!("  ssh by address needs the .vox proxy, which is not running: {why}")
                }
            }
        }
    }
}

/// The refusal for an address whose share the room's log does not carry, or `None` when it does
/// (V030-25, PRD-001 R23: said at once, on this side).
fn share_refusal(name: &str, room: &ServiceRoom, node: &str) -> Option<AppError> {
    // A canonical address names its share by fingerprint, which the sharer resolves itself: this
    // node's copy of the log may simply be behind (ADR-028 S-1), so the host is asked.
    if room.by_unknown_fingerprint() {
        return None;
    }
    match room.share {
        ShareState::Stated => None,
        ShareState::Absent => Some(AppError::Usage(format!(
            "{name}: {} shares no service called `{}` in that room \
             (`{}` shows what is shared there)",
            crate::ident::author_id(&room.host),
            vox_core::node::channel::service_name(&room.service),
            vox_text::shell::node_command(
                &["vox", "service", "list", &b32_encode(&room.channel_id)],
                node
            )
        ))),
        ShareState::NotYetKnown => Some(AppError::Usage(format!(
            "{name}: that room has not synced with its members since this node joined it, so what \
             is shared there is not known here yet\n       try again once a member is reachable"
        ))),
    }
}

/// How long a forward waits, in a room this node has not yet synced, for the share an address
/// names to arrive on the room's log: see [`forward_named`]. The same patience a forward has for
/// reaching its host: the first sync is with the room's members, so it can take as long as
/// reaching one (a relayed path took 18 s).
const SHARE_PATIENCE: Duration = vox_core::node::up::HOST_PATIENCE;

/// The test-only variable that shortens [`SHARE_PATIENCE`], in milliseconds (see
/// [`share_patience`]).
#[cfg(feature = "test-knobs")]
const TEST_SHARE_PATIENCE_ENV: &str = "VOX_TEST_SHARE_PATIENCE_MS";

/// [`SHARE_PATIENCE`], or **shorter**, read from `VOX_TEST_SHARE_PATIENCE_MS` in a build with the
/// `test-knobs` feature. **Test-only: for proofs; no shipped build reads it** (V210-105): a proof
/// that a room never synced is refused, not guessed, need not wait the whole patience out. It
/// only ever shortens it; unset, empty or unparsable is the real patience.
fn share_patience() -> Duration {
    #[cfg(feature = "test-knobs")]
    if let Some(ms) = std::env::var(TEST_SHARE_PATIENCE_ENV)
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
    {
        return Duration::from_millis(ms).min(SHARE_PATIENCE);
    }
    SHARE_PATIENCE
}

/// What a one-shot verb is waiting for, and since when: what it says when it is stopped before it
/// finishes (V210-85).
///
/// A `vox connect` stopped by Ctrl-C, a SIGTERM or a hangup died on the signal's default action and
/// printed nothing, so a person — or a proof reading its stderr — got a non-zero exit with no reason
/// at all, after however long it had been joining. A SIGKILL cannot be answered; these can.
pub struct Waiting {
    started: Instant,
    /// What the verb could not finish without.
    outcome: &'static str,
    now: std::sync::Mutex<(String, Instant)>,
    /// A server's verb (`vox serve`): being stopped is how it ends, so a stop is a clean exit, not
    /// an error (V210-108).
    serves: bool,
    /// A held client verb (`vox up`, `vox forward`, `vox lan up`): it runs until stopped too, but
    /// it is a client, so a stop says `stopped by <SIGNAL>` and exits 128 + the signal's number
    /// (V210-108).
    held: bool,
}

impl Waiting {
    /// Start the clock. `outcome` is what did not happen if the verb is stopped: `the room was not
    /// joined`.
    #[must_use]
    pub fn new(outcome: &'static str) -> std::sync::Arc<Self> {
        let now = Instant::now();
        std::sync::Arc::new(Self {
            started: now,
            outcome,
            now: std::sync::Mutex::new((String::from("the verb to start"), now)),
            serves: false,
            held: false,
        })
    }

    /// [`Waiting::new`] for a held client verb (`vox up`, `vox forward`, `vox lan up`): see
    /// [`Waiting::held`].
    #[must_use]
    pub fn client() -> std::sync::Arc<Self> {
        let now = Instant::now();
        std::sync::Arc::new(Self {
            started: now,
            outcome: "it was running",
            now: std::sync::Mutex::new((String::from("the verb to start"), now)),
            serves: false,
            held: true,
        })
    }

    /// Whether this is a held client verb, whose stop is `stopped by <SIGNAL>`, 128 + n.
    #[must_use]
    pub fn held(&self) -> bool {
        self.held
    }

    /// [`Waiting::new`] for a server's verb, which runs until it is stopped: a stop is its normal
    /// end and exits 0, as a service manager expects of a service it stopped (V210-108).
    #[must_use]
    pub fn server() -> std::sync::Arc<Self> {
        let now = Instant::now();
        std::sync::Arc::new(Self {
            started: now,
            outcome: "it was serving",
            now: std::sync::Mutex::new((String::from("the verb to start"), now)),
            serves: true,
            held: false,
        })
    }

    /// Whether a stop is this verb's normal end (see [`Waiting::server`]).
    #[must_use]
    pub fn serves(&self) -> bool {
        self.serves
    }

    /// The verb now waits for `what`.
    pub fn on(&self, what: impl Into<String>) {
        if let Ok(mut now) = self.now.lock() {
            *now = (what.into(), Instant::now());
        }
    }

    /// The error a verb stopped by `signal` ends with: how long it ran, what did not happen, and
    /// what it had been waiting for, for how long. Exits 128 + the signal's number, as a shell
    /// reports a process the signal killed.
    #[must_use]
    pub fn stopped_by(&self, signal: crate::app::StopSignal) -> AppError {
        let (what, since) = self
            .now
            .lock()
            .map(|n| (n.0.clone(), n.1))
            .unwrap_or_else(|_| (String::from("something it cannot name"), self.started));
        AppError::Refused {
            code: signal.exit_code(),
            message: format!(
                "stopped by {} after {:.1}s — {}\n       it had waited {:.1}s for {what}",
                signal.name(),
                self.started.elapsed().as_secs_f64(),
                self.outcome,
                since.elapsed().as_secs_f64(),
            ),
        }
    }
}

/// Print an event that tells the person why something is not working, and say nothing otherwise.
///
/// **Every one-shot verb waits for exactly one event and discarded the rest.** `forward`, `invite`,
/// `connect` and `up` each sat in a `match node.next_event()` with a `Some(ref other) => say_if_it_explains_a_failure(other),` arm, so a node
/// that was reporting precisely what had gone wrong was talking into a loop that threw it away. The
/// verb then failed with a bare `Fault` and the reason — which the node had gone to some trouble to
/// produce — reached nobody. That is the same silent-failure shape as dropping an `Err`, one layer
/// further out, and it is why `vox forward` through an anchor could be driven to failure on demand
/// and still say nothing about which rung refused it.
pub(crate) fn say_if_it_explains_a_failure(ev: &NodeEvent) {
    say_failure_for_node(ev, None);
}

/// A daemon event retains the node it belongs to in the shared log.
pub(crate) fn say_failure_for_node(ev: &NodeEvent, node: Option<&str>) {
    let prefix = node.map_or_else(|| "vox".to_owned(), |name| format!("vox: node {name}"));
    match ev {
        NodeEvent::ChannelOpened { channel_id } => {
            if let Some(node) = node {
                println!(
                    "vox daemon: holding room {} open (node {node})",
                    vox_core::node::link::b32_encode(channel_id)
                );
            }
        }
        NodeEvent::PeerUnreachable { peer, why } => {
            eprintln!(
                "{prefix}: could not reach {} — {why}",
                crate::ident::author_id(peer)
            );
        }
        NodeEvent::JoinFailed { reason } => {
            eprintln!("{prefix}: a join did not complete — {reason}");
        }
        NodeEvent::AddressWithheld { reason, .. } => {
            eprintln!("{prefix}: the address was not handed out — {reason}");
        }
        NodeEvent::AddressNote { note, .. } => {
            eprintln!("{prefix}: {note}");
        }
        NodeEvent::RoomNotRemembered { channel_id, why } => {
            eprintln!(
                "{prefix}: room {} is open, but will not reopen by itself after a restart — {why}",
                short(channel_id)
            );
        }
        NodeEvent::JoinSteps { joined, steps } => {
            eprintln!(
                "{prefix}: join {} — {steps}",
                if *joined { "got in" } else { "did not get in" }
            );
        }
        NodeEvent::PublishRefused {
            channel_id,
            what,
            why,
        } => {
            eprintln!(
                "{prefix}: a board would not take {what} for room {} — {why}",
                short(channel_id)
            );
        }
        NodeEvent::KeyNotTaken {
            channel_id,
            peer,
            why,
        } => {
            eprintln!(
                "{prefix}: {} did not take our key for room {} — {why}; it is sent again",
                crate::ident::author_id(peer),
                short(channel_id)
            );
        }
        NodeEvent::StillRelayed { peer, reason } => {
            eprintln!(
                "{prefix}: still relayed to {} — {reason}",
                crate::ident::author_id(peer)
            );
        }
        NodeEvent::ProxyRefused { reason } => {
            eprintln!("{prefix}: tunnel refused or cut — {reason}");
        }
        NodeEvent::TunnelClosed { reason } => {
            eprintln!("{prefix}: tunnel closed — {reason}");
        }
        NodeEvent::ReachWithdrawn { channel_id, port } => {
            eprintln!(
                "{prefix}: the host withdrew access to port {port} in room {} — that session was cut",
                short(channel_id)
            );
        }
        NodeEvent::SyncFailed {
            channel_id,
            peer,
            reason,
        } => {
            eprintln!(
                "{prefix}: sync of room {} with {} did not complete — {reason}",
                short(channel_id),
                crate::ident::author_id(peer)
            );
        }
        NodeEvent::Stalled { what, millis } => {
            eprintln!("{prefix}: busy {millis}ms — {what} — nobody could be answered");
        }
        NodeEvent::PublishCured { channel_id, what } => {
            eprintln!(
                "{prefix}: {what} for room {} was taken on a republish, after the board refused it as stale",
                short(channel_id)
            );
        }
        NodeEvent::ConnectionNote { peer, note } => {
            eprintln!(
                "{prefix}: connection to {} — {note}",
                crate::ident::author_id(peer)
            );
        }
        NodeEvent::NodeNote { note } => eprintln!("{prefix}: {note}"),
        NodeEvent::NetworkChanged { summary } => eprintln!("{prefix}: {summary}"),
        NodeEvent::RetentionAboveRoom {
            channel_id,
            node,
            room,
        } => say_retention_with_prefix(channel_id, *node, *room, &prefix),
        _ => {}
    }
}

fn say_retention_with_prefix(channel_id: &Digest32, node: u64, room: u64, prefix: &str) {
    eprintln!(
        "{prefix}: warning: this node's retention file asks to keep room {} for {}, longer than the \
         room keeps it ({}); a member may keep less than the room, never more, so the room's {} \
         is in force",
        short(channel_id),
        vox_core::node::retention::describe(node),
        vox_core::node::retention::describe(room),
        vox_core::node::retention::describe(room)
    );
}

/// [`join_advice`], told what the join said about itself: `said` is its reason and its steps.
///
/// **A member reached and then silent is not a member never reached** (V210-85). A join exchange
/// that ran out of time ends as `Unreachable`, the fault of a member nobody could reach, and its
/// advice — "no member it knows could be reached … ask a member to come online" — sent a person to
/// bring online a member that had been online and reached, and then stopped answering. A join that
/// got as far as the exchange says so in its steps (`<member>: exchange …`).
///
/// **A board that failed is named for what it was** (V210-107). `BoardUnreachable`'s one sentence
/// said "the anchor could not be reached" when the board that failed was the room's host, and its
/// replacement named "the room's host nor any anchor" whatever was tried. The node names each board
/// it tried as the room's host or an anchor (`Joiner::boards_tried`), so the advice follows it: a
/// host that did not answer is the host, an anchor is named only when one was tried, and a board
/// that answered and then closed is not called unreachable.
pub(crate) fn join_advice_after(fault: Option<Fault>, said: &str) -> &'static str {
    if said.contains("admission was accepted and retained") {
        return "the room accepted this node, but local completion is pending\n       retry the same join with the room passphrase to resume the retained admission";
    }
    if said.contains("remote admission may have occurred") {
        return "remote admission may have occurred, but its acceptance could not be verified and saved\n       this node queued its own withdrawal; retry with a fresh authenticated join";
    }
    let reached = said.contains(": exchange: ") || said.contains(": exchange (incl. solve) ");
    match fault {
        Some(Fault::Unreachable)
            if reached && said.contains(": exchange: the peer refused: ") =>
        {
            "a member was reached and explicitly refused the join stream\n       this is not a timeout or a verdict on your passphrase\n       `said:` below contains the member's refusal"
        }
        Some(Fault::Unreachable)
            if reached && said.contains(vox_core::node::actor::MEMBER_CLOSED) =>
        {
            "a member was reached, then closed the connection during the join exchange\n       your passphrase was never checked — this is not a verdict on it\n       run the join again; `said:` below names why the member closed it"
        }
        Some(Fault::Unreachable) if reached => {
            "a member was reached, but did not answer the join exchange in time\n       your passphrase was never checked — this is not a verdict on it\n       the member may have gone offline part-way, or be too busy to answer; try again while it is online"
        }
        Some(Fault::BoardUnreachable) => board_unreachable_advice(said),
        other => join_advice(other),
    }
}

/// `BoardUnreachable`'s advice, naming the board that failed from what the node said about it.
/// With nothing said (the reason was lost), [`join_advice`]'s, which names neither.
fn board_unreachable_advice(said: &str) -> &'static str {
    let host = said.contains("the room's host ");
    let anchor = said.contains("anchor ");
    if said.contains("then its connection closed before the room was fetched") {
        return if host {
            "the room's host answered, then its connection closed before the room was read, so no member was asked\n       your passphrase was never checked — this is not a verdict on it\n       run the join again; if it repeats, the host is going offline or losing its connection"
        } else {
            "the anchor answered, then its connection closed before the room was read, so no member was asked\n       your passphrase was never checked — this is not a verdict on it\n       run the join again; if it repeats, the anchor is going offline or losing its connection"
        };
    }
    if said.contains("names only this node") {
        return "the address names only this node itself, so there was no board to ask\n       check it is the address you were sent, not one this node made";
    }
    if !said.contains("no answer from ") {
        return join_advice(Some(Fault::BoardUnreachable));
    }
    match (host, anchor) {
        (true, false) => {
            "the room's host did not answer, so no member was asked\n       your passphrase was never checked — this is not a verdict on it\n       check that the host is running and that this machine can reach its address"
        }
        (false, true) => {
            "no anchor tried for the room answered, and the address does not name the room's host, so no member was asked\n       your passphrase was never checked — this is not a verdict on it\n       check that the anchor is running (`vox node`) and that this machine can reach it, or ask the host for an address that names the host itself"
        }
        _ => {
            "neither the room's host nor any anchor tried for it answered, so no member was asked\n       your passphrase was never checked — this is not a verdict on it\n       check that the host is running and that this machine can reach its address; an anchor matters only when the host cannot be reached directly"
        }
    }
}

/// **An address that will not parse is refused here, with what is wrong with it**, before any
/// node or board is asked: the node can only answer "will not parse", which sent a person to
/// check they had copied all of an address that was whole (a member marked with `m=` that the
/// address gives no `a=`/`b=` for, 2026-10-07). Shared by `vox room join` and `vox connect`.
///
/// # Errors
/// The parse's own reason.
pub(crate) fn readable(link: &str) -> Result<(), AppError> {
    vox_core::node::link::InviteLink::parse(link)
        .map(|_| ())
        .map_err(|e| AppError::Usage(format!("cannot join: {e}")))
}

/// What to tell a person whose join failed, chosen by the fault the node reported.
///
/// Shared by `vox connect` (which holds its node on the daemon while it joins) and `vox room
/// join` (which asks as a node already attached). The second printed the bare `Outcome` — `cannot join:
/// Failed(Refused)` — for a wrong passphrase, until the real-binary proof that replaced
/// `node_m14_gate` typed a wrong passphrase and read what came back. One function, so the two
/// verbs cannot drift apart again.
pub(crate) fn join_advice(fault: Option<Fault>) -> &'static str {
    match fault {
        Some(Fault::WrongPassphrase) => {
            "the room passphrase is wrong\n       the address is not in question — this is the passphrase alone"
        }
        Some(Fault::RoomNameTaken) => Fault::RoomNameTaken.explain(),
        Some(Fault::BadLink) => {
            "that address will not parse, or names a room this node cannot use\n       this one IS the address — check you copied all of it"
        }
        // **Do not claim the address is fine here.** A board with nothing for the room cannot tell
        // "its host has not published it yet" from "that room does not exist": an invite link
        // carries no checksum, so a room id with one mistyped character still parses, reaches the
        // board, and finds nothing. The first version of this advice said "the address is fine",
        // the same false confidence `Unreachable` below refuses about the passphrase. Name both
        // causes and what settles each.
        Some(Fault::RoomNotOnBoard) => {
            "either its host has not published the room there yet (the host must be online; then run this again)\n       or the room part of the address is wrong: check it against the address you were sent"
        }
        // **Do not claim the passphrase is fine here.** Nobody answered, so nobody
        // checked it — a wrong passphrase against an offline room reaches exactly this
        // branch. The first version of this fix said "NOT the address or the
        // passphrase", which is the same false confidence as the sentence it replaced,
        // pointed the other way. Say what was and was not established.
        //
        // **And say which side was unreachable (#192).** One sentence covered both, and it said
        // "every member the board knows is offline" when the board itself had never answered: a
        // claim about members, made with no word from the board about any of them.
        //
        // **And do not blame an anchor (V210-107).** The boards a join tries are the link's
        // entries — the room's host itself among them — and any anchors; a link from a host with
        // no anchor names only the host. This said "the anchor could not be reached" and sent the
        // person to check `vox node`, which they may never have needed. When the node said which
        // boards it tried, [`join_advice_after`] names the one that failed; this is for a join
        // whose reason was lost, so it names neither.
        Some(Fault::BoardUnreachable) => {
            "no board the join tried could be read — the room's host, or an anchor if one was tried — so no member was asked\n       your passphrase was never checked — this is not a verdict on it\n       check that the host is running and that this machine can reach its address"
        }
        Some(Fault::Unreachable) => {
            "the room's board answered, but no member it names could be reached\n       your passphrase was never checked — this is not a verdict on it\n       ask a member to come online"
        }
        Some(Fault::SolveTooSlow) => Fault::SolveTooSlow.explain(),
        Some(Fault::MembersBusy) => Fault::MembersBusy.explain(),
        Some(Fault::RoomFull) => Fault::RoomFull.explain(),
        Some(Fault::NotAdmittedAfterJoin) => Fault::NotAdmittedAfterJoin.explain(),
        // A generic refusal includes remote save failures. It establishes neither a bad
        // passphrase nor a trust decision.
        Some(Fault::Refused) => {
            "a member answered but did not accept the join; no specific cause was received\n       check the room passphrase you typed as one possible cause\n       ask that member to check its disk, vox status and daemon log, then retry\n       this refusal does not establish a passphrase or trust cause"
        }
        Some(Fault::NotNetworked) => {
            "this node is not networked, or its identity is locked\n       nothing about the room is in question"
        }
        // **Locked is not "no identity"** (V210-94). A join a lock cut short, or one asked of a
        // locked node, has an identity to join as; it was told to run `vox id`, which would make
        // a second one.
        Some(Fault::Locked) => {
            "this node's identity is locked: a lock stopped the join, or it was locked already\n       unlock it (open `vox tui`, or start `vox daemon`), then run the join again"
        }
        Some(Fault::NoIdentity) => {
            "this node has no identity yet, so there is nobody to join as\n       run `vox id` to make one"
        }
        // Joining a room this node already holds used to say `Failed(IdentityExists)`.
        Some(Fault::AlreadyMember) => Fault::AlreadyMember.explain(),
        // Every other fault says what it is. They all fell to "the node did not say why" here,
        // a claim that was false whenever the node had named one (V210-83).
        Some(other) => other.explain(),
        None => "the node did not say why, which is itself worth reporting",
    }
}

/// The fault named in a daemon's reply to a join (`"Failed(Refused)"`), for the verbs that reach
/// the node over its control socket, where only the outcome's name crosses the wire. The name is
/// the reply's first line; a failed join's steps follow it (see [`join_detail`]).
///
/// **Every fault, not the ones a join was expected to meet** (V210-83). It knew ten, and a join
/// that failed for any other — the store, the node shutting down, a bug — printed the enum's name
/// to the person: `cannot join: Failed(Storage)`.
///
/// **And every fault added since** (V210-114): its own table here knew the 28 of V210-83, and
/// `ProfileBusy`, `IdentityFileUnwritable` and `NotAdmitted`, added after it, fell out of it. The
/// names now come from [`Fault::from_name`], made from the one list that `Fault::name` must cover.
pub(crate) fn fault_named(reason: &str) -> Option<Fault> {
    let first = reason.lines().next().unwrap_or_default();
    let name = first.trim().strip_prefix("Failed(")?.strip_suffix(')')?;
    Fault::from_name(name)
}

/// What a daemon's reply to a failed join says after the fault's name: its `steps: …` and
/// `said: …` lines, each indented under the advice as the house style indents a second line.
/// Empty when the reply carried none.
///
/// **A member is named as this person names it** (V030-30, #366): the node names a member that did
/// not agree to a newcomer by its whole fingerprint, and each such fingerprint is shown as this
/// node's name for it, or its short fingerprint where it has none ([`crate::ident::name_of`]).
pub(crate) fn join_detail(reason: &str) -> String {
    reason
        .lines()
        .skip(1)
        .filter(|l| !l.trim().is_empty())
        .map(|l| format!("\n       {}", named_members(l.trim())))
        .collect()
}

/// `line` with each whole fingerprint in it replaced by [`crate::ident::name_of`] of it.
fn named_members(line: &str) -> String {
    line.split(' ')
        .map(|word| {
            let core = word.trim_end_matches([',', '.', ';', ':', ')']);
            match b32_decode(core, "") {
                Ok(fp) => format!("{}{}", crate::ident::name_of(&fp), &word[core.len()..]),
                Err(_) => word.to_owned(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// [`short`], reachable from the other CLI modules that report a peer.
pub(crate) fn short_id_of(d: &Digest32) -> String {
    short(d)
}

/// The first 12 characters of a fingerprint, as `vox` shows ids on screen.
fn short(d: &Digest32) -> String {
    b32_encode(d).chars().take(12).collect()
}

/// Read a passphrase from the terminal without echoing it (ADR-015: a passphrase is
/// never shown, never in a flag, never in the shell's history).
///
/// **Only from a terminal** (V210-165). It fell back to a line of stdin when stdin was not one,
/// and an agent's harness leaves stdin open and writes nothing: the read waited for ever, saying
/// nothing. Without a terminal this fails at once; a script names its source instead, a file or
/// `-` for stdin.
pub fn prompt_passphrase(what: &str) -> Result<String, AppError> {
    use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
    use crossterm::terminal::{disable_raw_mode, enable_raw_mode};
    use std::io::{IsTerminal, Write};

    if !std::io::stdin().is_terminal() {
        return Err(AppError::Usage(format!(
            "this needs the {what}, and there is no terminal to ask at"
        )));
    }
    print!("{what}: ");
    std::io::stdout().flush().map_err(AppError::Io)?;
    enable_raw_mode().map_err(AppError::Io)?;
    let mut out = String::new();
    let result = loop {
        match event::read() {
            Ok(Event::Key(k)) if k.kind != KeyEventKind::Release => match k.code {
                KeyCode::Enter => break Ok(()),
                KeyCode::Backspace => {
                    out.pop();
                }
                // Ctrl-C at a passphrase prompt means "no", not "empty passphrase".
                KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                    break Err(AppError::Usage("cancelled".into()))
                }
                KeyCode::Char(c) => out.push(c),
                _ => {}
            },
            Ok(Event::Paste(text)) => out.push_str(&text),
            Ok(_) => {}
            Err(e) => break Err(AppError::Io(e)),
        }
    };
    disable_raw_mode().map_err(AppError::Io)?;
    println!();
    result.map(|()| out)
}

/// The room passphrase: from `--passphrase-file` (`-` for stdin), else asked for at the terminal;
/// with no terminal, it fails at once saying how to give it (V210-165).
///
/// **Never from argv or the environment** (V210-72). A command line is readable by every
/// process on the machine while it runs (`ps`, `/proc/<pid>/cmdline`), and an environment
/// by whatever runs as the user and everything the process starts. Both are refused with
/// the replacement named, rather than ignored, so a script using them is told why and does
/// not go on to wait at a prompt.
pub fn room_passphrase_for(
    given: Option<&String>,
    file: Option<&std::path::Path>,
) -> Result<String, AppError> {
    if given.is_some() {
        return Err(AppError::Usage(
            "--passphrase is refused: a command line is world-readable while the process \
             runs (`ps`, /proc/<pid>/cmdline), so the room passphrase would be disclosed to \
             every process on this machine, and kept in the shell's history.\n\
             \x20      Use --passphrase-file <path>, or omit it and be prompted."
                .into(),
        ));
    }
    if std::env::var_os("VOX_ROOM_PASSPHRASE").is_some() {
        return Err(AppError::Usage(
            "VOX_ROOM_PASSPHRASE is refused: an environment is readable by whatever runs as \
             you and is inherited by every process this one starts. Unset it.\n\
             \x20      Use --passphrase-file <path>, or omit it and be prompted."
                .into(),
        ));
    }
    // An empty file gives an empty passphrase on purpose (V030-36); no source at all still asks.
    if let Some(path) = file {
        let text = passphrase_file_text(path)?;
        let first = text.lines().next().unwrap_or_default();
        return Ok(encouraged(first.to_owned(), "room"));
    }
    if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        return Err(AppError::Usage(format!(
            "this needs the room passphrase, and there is no terminal to ask at.\n\
             \x20      {GIVE_ROOM_PASSPHRASE}"
        )));
    }
    Ok(encouraged(prompt_passphrase("room passphrase")?, "room"))
}

/// Refuse the room passphrase sources that disclose it (V210-72): `--passphrase` and
/// `VOX_ROOM_PASSPHRASE`, for a verb that takes one only from a file or not at all. Said before
/// anything else, so a person relying on either learns it was never read.
///
/// # Errors
/// Either is given.
pub fn refuse_disclosed_room_passphrase(given: Option<&String>) -> Result<(), AppError> {
    if given.is_some() || std::env::var_os("VOX_ROOM_PASSPHRASE").is_some() {
        // The same words as every verb that reads one.
        room_passphrase_for(given, None)?;
    }
    Ok(())
}

/// `passphrase`, after one line on stderr encouraging one when it is empty (V030-36).
///
/// **An empty room passphrase is accepted, not refused** (decider 2026-10-02: "passphrase is a
/// good idea, but is technically optional"); an identity passphrase never is (ADR-028 K-11).
/// `what` is `room`.
pub fn encouraged<S: AsRef<str>>(passphrase: S, what: &str) -> S {
    if passphrase.as_ref().is_empty() {
        eprintln!("vox: no {what} passphrase; going on without one. A passphrase is encouraged.");
    }
    passphrase
}

/// How to give a room passphrase without a terminal.
pub const GIVE_ROOM_PASSPHRASE: &str = "Use --passphrase-file <path> (`-` reads stdin).";

/// A full base32 fingerprint, for a caller with no node to resolve a prefix against.
///
/// The socket path deliberately refuses prefixes rather than guessing: resolving one needs
/// the node's view of who it knows, and trusting the wrong key is exactly the mistake this
/// model exists to prevent. The error says what to paste.
///
/// # Errors
/// [`AppError::Usage`] if the text is not a whole fingerprint.
pub fn parse_fingerprint(fingerprint: &str) -> Result<Digest32, AppError> {
    vox_core::node::link::fingerprint_input(fingerprint, "trust fingerprint").map_err(|_| {
        AppError::Usage(format!(
            "{fingerprint:?} is not a whole fingerprint. Paste the 52-character one that \
             `vox id` prints on their machine: a prefix could name the wrong identity, and \
             trusting the wrong one is the mistake this is here to prevent."
        ))
    })
}

// ---- the verbs that hold a session, as clients of the daemon (ADR-026 L-7, S-3) ---------------

/// A held verb's reply to one request: `Ok` or the node's reason.
fn ok_or(reply: vox_core::error::Result<Frame>, doing: &str) -> Result<(), AppError> {
    match reply {
        Ok(Frame::Ok) => Ok(()),
        Ok(Frame::Error { reason }) => Err(AppError::Usage(format!("{doing}: {reason}"))),
        Ok(Frame::NodeDetached { node }) => Err(AppError::Usage(format!(
            "{doing}: the connection to node {node} ended while this operation waited"
        ))),
        Ok(other) => Err(AppError::Usage(format!(
            "{doing}: {}",
            crate::client::unexpected(&other)
        ))),
        Err(e) => Err(AppError::Usage(format!("{doing}: {e}"))),
    }
}

/// Every room the node holds, by id.
async fn room_ids(client: &mut IpcClient) -> Result<Vec<Digest32>, AppError> {
    match client.rooms().await {
        Ok(Frame::Rooms { rooms }) => Ok(rooms.into_iter().map(|r| r.0).collect()),
        Ok(Frame::Error { reason }) => Err(AppError::Usage(reason)),
        Ok(other) => Err(crate::client::unexpected(&other)),
        Err(e) => Err(AppError::Usage(e.to_string())),
    }
}

/// Follow a held verb's node until the daemon closes the holding connection or the node
/// detaches, saying on the way what explains a failure, and what `each` prints (L-7).
async fn follow(
    held: &mut crate::client::Held,
    mut events: IpcClient,
    mut each: impl FnMut(&NodeEvent),
) -> AppError {
    let closed = crate::client::hold_until_closed(&mut held.client);
    tokio::pin!(closed);
    loop {
        tokio::select! {
            why = &mut closed => return why,
            ev = events.next() => match ev {
                Ok(Some(Frame::Event(ev))) => {
                    each(&ev);
                    say_if_it_explains_a_failure(&ev);
                }
                Ok(Some(_)) => {}
                // The subscription ends with the node; the holding connection says why.
                Ok(None) | Err(_) => return (&mut closed).await,
            },
        }
    }
}

/// `vox serve <name>=<port>[/udp] …` — create a room, share the named services in it, and serve
/// until stopped (ADR-017 decisions 3 and 4; ADR-022 decision 6 for `/udp`; V030-25), as a client
/// of the daemon holding this node (ADR-026 L-7).
///
/// **Every share is named**: the name is the `<service>` of `<service>.<node>.<room>.vox`, the
/// only way it is reached. A bare port is refused, saying how to name it. The first spec creates
/// the room; any further ones are added to it (`vox serve dns=53 dns-udp=53/udp`). `--at`
/// applies to every spec.
///
/// Prints three things and says plainly that two of them must travel separately: the
/// address is a rendezvous, and the passphrase is what turns it into access (ADR-005).
///
/// # Errors
/// A spec that is not one, the node not held, or the room or its address not made. Once serving,
/// it ends only with the daemon or the node's detach, which is an error (L-7); a stop signal ends
/// it in its runner.
pub async fn serve(
    paths: &Paths,
    args: &crate::client::NodeArgs,
    pass: crate::client::Pass,
    name: &str,
    specs: &[String],
    at: Option<SocketAddr>,
    waiting: &Waiting,
) -> Result<(), AppError> {
    // Parsed before anything is created: a typo must not leave a half-made room.
    let name = vox_core::governance::name::room_name(name)
        .map_err(|why| AppError::Usage(format!("cannot create the room: {why}")))?;
    let mut services: Vec<(u16, String)> = Vec::with_capacity(specs.len());
    for spec in specs {
        let (port, label) = named_spec(spec)?;
        let name = vox_core::node::channel::service_name(&label);
        if services
            .iter()
            .any(|(_, l)| vox_core::node::channel::service_name(l) == name)
        {
            return Err(AppError::Usage(format!(
                "{name:?} is named twice: each service shared in a room needs its own name"
            )));
        }
        services.push((port, label));
    }
    // **One step** (ADR-028 S-4): no service named, the person picks one of those listening here.
    let picked = services.is_empty();
    let mut at = at;
    if picked {
        let (port, tag, endpoint) = pick_service().await?;
        services.push((port, tag));
        at = Some(endpoint);
    }
    let mut held = crate::client::hold(paths, args, pass, true, Some(waiting)).await?;
    crate::ident::load_names(&mut held.client).await;
    // Said before anything is shared (S-4): a service any network here already reaches, or one
    // a member should think twice about holding.
    let warnings = exposure_warnings(&services, at).await;
    if picked {
        let me = held.me.as_ref().map(b32_encode).unwrap_or_default();
        // `None` while the keyring cannot be read (the node may be applying a new computer trust
        // revision): never said as nobody.
        let trusted = match held.client.trusted_now("").await {
            Ok(Frame::Trusted { entries }) => Some(crate::ident::names_of(entries)),
            _ => None,
        };
        let (_, label) = &services[0];
        println!();
        println!(
            "members will reach it as {}.{me}.<the new room>.vox",
            vox_core::node::channel::service_name(label)
        );
        match trusted {
            None => println!(
                "who can reach it: not known just now: this node's keyring could not be read \
                 (`vox trust list` shows it)"
            ),
            Some(trusted) if trusted.is_empty() => {
                println!("who can reach it: nobody yet: you trust no node (`vox trust add`)");
            }
            Some(trusted) => {
                let names: Vec<String> = trusted
                    .iter()
                    .map(|(fp, _)| crate::ident::name_in(&trusted, fp))
                    .collect();
                println!(
                    "who can reach it: each node you trust, once it joins the room: {}",
                    names.join(", ")
                );
            }
        }
        println!("who cannot: anyone else who joins with the room link and passphrase");
        for w in &warnings {
            println!("warning: {w}");
        }
        let answer = ask("share it? [y/N]").await?;
        if !matches!(answer.trim(), "y" | "Y" | "yes") {
            return Err(AppError::Usage("not shared".into()));
        }
    } else {
        for w in &warnings {
            eprintln!("vox: warning: {w}");
        }
    }
    // Taken before the room is made, so who reaches it from the first moment is said.
    let events = crate::client::events(&held.at, &paths.account()).await?;
    waiting.on("the room to be created");
    // **No anchor, no refusal** (V210-96, C1): a host on a LAN or on this machine is found
    // directly by a guest there, and an anchor bridges only hosts that cannot otherwise find each
    // other. Whether the address would lead anywhere is the node's to say when it mints it.
    let passphrase = vox_core::node::passphrase::generate(PASSPHRASE_GROUPS)?;
    let before = room_ids(&mut held.client).await?;
    ok_or(
        held.client
            .request(&Request::Create {
                name: name.clone(),
                anchors: vox_core::nat::bootstrap::BootstrapSet::new(),
                passphrase: zeroize::Zeroizing::new(passphrase.as_str().to_owned()),
            })
            .await,
        "cannot create the room",
    )?;
    let channel_id = room_ids(&mut held.client)
        .await?
        .into_iter()
        .find(|id| !before.contains(id))
        .ok_or_else(|| AppError::Usage("the room was not created".into()))?;
    for (port, label) in &services {
        let local = at.unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], *port)));
        ok_or(
            held.client
                .request(&Request::AddService {
                    channel_id,
                    service_tag: label.clone(),
                    local: local.to_string(),
                    persist: true,
                })
                .await,
            &format!("cannot serve {label}"),
        )?;
    }
    // Answered once the room is on a board the address names (V210-96): printed before, a guest
    // who joined at once was told the board had nothing for the room.
    waiting.on("the room's address");
    let url = match held.client.request(&Request::Invite { channel_id }).await {
        Ok(Frame::Link { url, note }) => {
            if !note.is_empty() {
                eprintln!("vox: {note}");
            }
            url
        }
        Ok(Frame::Error { reason }) => {
            return Err(AppError::Usage(format!("cannot mint an address: {reason}")))
        }
        Ok(other) => return Err(crate::client::unexpected(&other)),
        Err(e) => return Err(AppError::Usage(e.to_string())),
    };
    waiting.on("the vox daemon to stop");

    println!("room       {}", b32_encode(&channel_id));
    println!("address    {url}");
    println!("passphrase {}", passphrase.as_str());
    println!(
        "           ^ send this another way than the address (in person, a call, a different app)"
    );
    println!();
    // The canonical address (ADR-028 S-1): what any member can use as printed, on any machine.
    let me = held.me.unwrap_or_default();
    // What each was detected to be (ADR-028 S-2), as the room's log says it.
    for (port, label) in &services {
        let endpoint = at.unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], *port)));
        let name = vox_core::node::channel::service_name(label);
        let udp = vox_core::tunnel::udp::is_udp(label);
        let address = vox_core::node::resolver::canonical_address(&channel_id, &me, name);
        let said = match held
            .client
            .request(&Request::GovernancePage {
                channel_id,
                query: vox_core::node::api::GovernanceQuery::Service {
                    host: me,
                    selector: name.to_owned(),
                },
            })
            .await
        {
            Ok(Frame::GovernancePage {
                page: vox_core::node::api::GovernancePage::Service { share: Some(s), .. },
            }) => {
                let proto = if udp && s.kind.as_str() != "udp" {
                    "/udp"
                } else {
                    ""
                };
                format!(" ({}{proto})", s.kind.as_str())
            }
            _ => String::new(),
        };
        // Its name for reading, and the canonical address to copy (ADR-028 S-1).
        println!("sharing {endpoint} as {name} — {address}{said}");
    }
    // **Who can reach it, by name, and who in the room cannot** (ADR-017 4.2): the reach rule is
    // the host's keyring — a member reaches the service once this node trusts it — so each list
    // is said, not just the rule, and said again whenever it changes.
    println!();
    println!("who can reach it: a member of this room you have trusted (`vox trust add`)");
    println!("  a joiner with the address and the passphrase reaches NOTHING until then");
    let mut aux = crate::client::open(&held.at, &paths.account()).await?;
    let mut said = audience(&mut aux, channel_id, held.me.as_ref()).await;
    print!("{said}");
    println!("Ctrl-C to stop");

    // Until stopped: report who reaches the service. The service itself cannot say — every Vox
    // client arrives at it from loopback.
    let mut events = events;
    let closed = crate::client::hold_until_closed(&mut held.client);
    tokio::pin!(closed);
    loop {
        tokio::select! {
            why = &mut closed => return Err(why),
            ev = events.next() => match ev {
                Ok(Some(Frame::Event(ev))) => {
                    let changed = match &ev {
                        NodeEvent::TunnelServed { client, service_tag, .. } => {
                            println!(
                                "vox: {} reached {service_tag:?}",
                                crate::ident::author_id(client)
                            );
                            false
                        }
                        NodeEvent::PeerJoined { channel_id: c, peer } if *c == channel_id => {
                            println!("vox: {} joined", crate::ident::author_id(peer));
                            true
                        }
                        NodeEvent::Consented { channel_id: c, .. }
                        | NodeEvent::Revoked { channel_id: c, .. } => *c == channel_id,
                        _ => false,
                    };
                    say_if_it_explains_a_failure(&ev);
                    if changed {
                        let now = audience(&mut aux, channel_id, held.me.as_ref()).await;
                        if now != said {
                            print!("{now}");
                            said = now;
                        }
                    }
                }
                Ok(Some(_)) => {}
                // The subscription ends with the node; the holding connection says why.
                Ok(None) | Err(_) => return Err((&mut closed).await),
            },
        }
    }
}

/// Ask the person at stdin, and the line they answered, trimmed; refused at the end of the input.
async fn ask(question: &str) -> Result<String, AppError> {
    use std::io::Write;
    print!("{question} ");
    std::io::stdout().flush().map_err(AppError::Io)?;
    let line = tokio::task::spawn_blocking(|| {
        let mut line = String::new();
        std::io::stdin()
            .read_line(&mut line)
            .map(|n| (n > 0).then_some(line))
    })
    .await
    .map_err(|e| AppError::Usage(format!("cannot read the answer: {e}")))?
    .map_err(AppError::Io)?;
    // Typed at a terminal, the answer's Enter ended the line; read from a pipe, nothing did.
    if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        println!();
    }
    line.map(|l| l.trim().to_owned())
        .ok_or_else(|| AppError::Usage("no answer: nothing shared".into()))
}

// One wording for what listens here and what sharing it says, shared with the TUI and the app
// (ADR-028 S-4): `vox_core::node::probe`.
pub(crate) use vox_core::node::probe::{
    exposure_warnings, listing_line, suggested_name, tag_of, MAY_BE_MISSING,
};

/// `vox serve` with no service named (ADR-028 S-4): list what listens on this machine, with
/// its program's name, have the person pick one, suggest a name for it, and return
/// `(port, tag, endpoint)`.
async fn pick_service() -> Result<(u16, String, SocketAddr), AppError> {
    let found = tokio::task::spawn_blocking(vox_core::node::probe::listening)
        .await
        .unwrap_or_default();
    if found.is_empty() {
        return Err(AppError::Usage(
            "nothing listening on this machine can be seen from here: name the service and its \
             port, as `vox serve ssh=22` names port 22 ssh"
                .into(),
        ));
    }
    println!("vox: services listening on this machine");
    for (i, l) in found.iter().enumerate() {
        println!("  {:>2}  {}", i + 1, listing_line(l));
    }
    // Unprivileged, `lsof` sees only this user's sockets and `ss` hides another user's program:
    // a service missing here may still be listening.
    println!("  {MAY_BE_MISSING}; name one with its port, as `vox serve ssh=22` names port 22 ssh");
    let answer = ask("share which? (its number, or its port)").await?;
    let chosen = answer
        .parse::<usize>()
        .ok()
        .and_then(|n| n.checked_sub(1))
        .and_then(|i| found.get(i))
        .or_else(|| {
            let port: u16 = answer.parse().ok()?;
            found.iter().find(|l| l.port == port)
        })
        .ok_or_else(|| {
            AppError::Usage(format!(
                "{answer:?} is neither a number from the list nor a port listed"
            ))
        })?;
    let endpoint = chosen.endpoint();
    let suggested = suggested_name(chosen).await;
    let given = ask(&format!("name it [{suggested}]")).await?;
    let name = if given.is_empty() {
        suggested
    } else {
        vox_core::node::resolver::label_of(&given)
    };
    if name.is_empty() || name.len() > vox_core::governance::share::MAX_SERVICE_NAME {
        return Err(AppError::Usage(format!(
            "{given:?}: a service's name is letters, digits and `-`, at most 63 of them"
        )));
    }
    Ok((chosen.port, tag_of(name, chosen.udp), endpoint))
}

/// Who in `channel_id` can reach this node's services and who cannot (ADR-017 4.2), by name:
/// each other member this node trusts, by the name it gave them, and each it does not, by
/// fingerprint — the one thing a person needs to `vox trust add` them. Two lines.
async fn audience(
    client: &mut vox_core::node::ipc::IpcClient,
    channel_id: Digest32,
    me: Option<&Digest32>,
) -> String {
    let members = match client.request(&Request::Roster { channel_id }).await {
        Ok(Frame::Members { members }) => members,
        _ => return "  (who is in the room could not be read just now)\n".to_owned(),
    };
    let trusted = match client.trusted_now("").await {
        Ok(Frame::Trusted { entries }) => crate::ident::names_of(entries),
        _ => return "  (who can reach it could not be read just now)\n".to_owned(),
    };
    let (mut can, mut cannot) = (Vec::new(), Vec::new());
    for m in members.iter().filter(|m| Some(*m) != me) {
        if trusted.iter().any(|(fp, _)| fp == m) {
            can.push(crate::ident::name_in(&trusted, m));
        } else {
            cannot.push(b32_encode(m));
        }
    }
    let list = |v: &[String]| v.join(", ");
    format!(
        "  can reach it now: {}\n  in the room and cannot (not trusted): {}\n",
        if can.is_empty() {
            "nobody yet".to_owned()
        } else {
            list(&can)
        },
        if cannot.is_empty() {
            "nobody".to_owned()
        } else {
            list(&cannot)
        }
    )
}

/// `vox connect <address>` — join the room an address names, and print the name its services
/// answer on (ADR-017 decision 4), as a client of the daemon holding this node while it joins.
///
/// One-shot: joining is a durable act recorded in the node, so there is nothing to keep running.
/// What makes the printed name resolve is `vox up` (decision 5).
///
/// # Errors
/// The node not held, or the join's failure with what refused it.
#[allow(clippy::too_many_arguments)]
pub async fn connect(
    paths: &Paths,
    args: &crate::client::NodeArgs,
    pass: crate::client::Pass,
    url: &str,
    room_passphrase: &str,
    waiting: &Waiting,
) -> Result<(), AppError> {
    let mut held = crate::client::hold(paths, args, pass, true, Some(waiting)).await?;
    // Taken before the join, so its first step is not raised before anyone listens.
    let mut steps = crate::client::events(&held.at, &paths.account()).await?;
    waiting.on("the node to take the join");
    let request = Request::Join {
        link: url.to_owned(),
        // Canonicalization is the node's, at its one boundary — see `actor::room_passphrase`.
        passphrase: zeroize::Zeroizing::new(room_passphrase.to_owned()),
    };
    let join = held.client.request(&request);
    tokio::pin!(join);
    // A join that waits — for a host to publish its room at its boards (V210-143) — says what it
    // waits for, once, rather than sitting silent for up to half a minute.
    let mut said_waiting = std::collections::HashSet::new();
    let mut following = true;
    let mut said_steps = false;
    let reply = loop {
        tokio::select! {
            reply = &mut join => break reply,
            ev = steps.next(), if following => match ev {
                Ok(Some(Frame::Event(NodeEvent::JoinStep { step }))) => {
                    if step.starts_with("waiting:") && said_waiting.insert(step.clone()) {
                        eprintln!("vox: {step}");
                    }
                    waiting.on(step);
                }
                // Its steps, said once it got in or did not (#192), and what explains a wait.
                Ok(Some(Frame::Event(ev))) => {
                    say_if_it_explains_a_failure(&ev);
                    said_steps |= matches!(ev, NodeEvent::JoinSteps { .. });
                }
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => following = false,
            },
        }
    };
    // **What the join did, said** (#192): the node raises its steps before it answers, so they
    // are in the subscription already; said as `join got in — <steps>` or `join did not get in —
    // <steps>`, with anything else that explains a wait. **Whether it got in or not** (#406): a
    // failed join returned on its answer, and its steps, still on their way in the subscription,
    // were never said.
    if following && !said_steps {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        while let Ok(Ok(Some(frame))) = tokio::time::timeout_at(deadline, steps.next()).await {
            if let Frame::Event(ev) = frame {
                say_if_it_explains_a_failure(&ev);
                if matches!(ev, NodeEvent::JoinSteps { .. }) {
                    break;
                }
            }
        }
    }
    let recovering = matches!(reply, Ok(Frame::JoinedRecovering));
    match reply {
        Ok(Frame::Ok | Frame::JoinedRecovering) => {}
        // The node sends the outcome's name, with its steps and what each responder said; turn
        // it into the guidance a person can act on (V29-12, #192).
        Ok(Frame::Error { reason }) => {
            return Err(AppError::Usage(match fault_named(&reason) {
                Some(fault) => format!(
                    "cannot join: {}{}",
                    join_advice_after(Some(fault), &reason),
                    join_detail(&reason)
                ),
                None => format!("cannot join: {reason}"),
            }))
        }
        Ok(Frame::NodeDetached { node }) => {
            return Err(AppError::Usage(format!(
                "the connection to node {node} ended during the join"
            )))
        }
        Ok(other) => return Err(crate::client::unexpected(&other)),
        Err(e) => return Err(AppError::Usage(e.to_string())),
    }
    let channel_id = vox_core::node::link::InviteLink::parse(url)
        .map_err(|e| AppError::Usage(format!("joined, but the address no longer reads: {e}")))?
        .channel_id;
    println!(
        "joined. `{}` shows what is shared here",
        vox_text::shell::node_command(
            &["vox", "service", "list", &b32_encode(&channel_id)],
            crate::client::name_of(paths)?.as_str()
        )
    );
    println!("        use the commands beside each service to reach it through the daemon's proxy");
    if recovering {
        println!("        {}", vox_core::node::api::Outcome::RECOVERING);
    }
    Ok(())
}

/// `vox up [<room>] [--watch]` — say where this machine's `.vox` proxy is, and how to use it.
///
/// The proxy is the daemon's (ADR-028 S-5): it runs while any node is attached, on
/// `127.0.0.1:1080` unless the daemon was told otherwise, and carries every room the attached
/// nodes hold. So `vox up` starts nothing. It attaches this node if it is not attached, and leaves
/// it attached, because the proxy runs only while a node is. It opens the named room with its
/// passphrase, if it is closed. It asks the daemon where the proxy is, prints that with the
/// `ProxyCommand` block, and exits. With `--watch` it stays in the foreground and prints what the
/// proxy refuses or cuts (PRD-001 R23, R36) until stopped; the proxy runs on without it.
///
/// Prints the `ProxyCommand` block rather than writing it: `~/.ssh/config` is the user's file,
/// and a tool that edits it unasked is a tool that will one day edit it wrongly.
///
/// # Errors
/// The node not attached, the room not opened, or the proxy not running, with the daemon's
/// reason. Watching ends only with the daemon or the node's detach, which is an error (L-7).
pub async fn up(
    paths: &Paths,
    args: &crate::client::NodeArgs,
    pass: crate::client::Pass,
    room: Option<(&str, Option<&str>)>,
    watch: bool,
    waiting: &Waiting,
) -> Result<(), AppError> {
    crate::client::attach_to_stay(paths, args, pass.clone(), Some(waiting)).await?;
    let mut held = crate::client::hold(paths, args, pass, false, Some(waiting)).await?;
    if let Some((prefix, room_passphrase)) = room {
        open_named_room(&mut held.client, prefix, room_passphrase).await?;
    }
    waiting.on("the vox daemon to say where its proxy is");
    let bound = vox_core::node::nameipc::proxy(&held.at)
        .await
        .map_err(|e| match e {
            vox_core::error::Error::AppRefused(reason) => {
                AppError::Usage(format!("the .vox proxy is not running: {reason}"))
            }
            other => crate::client::said(&held.at, other),
        })?;
    println!(
        "vox up on {bound} — the vox daemon's proxy, carrying every room its Ready nodes hold"
    );
    println!();
    println!("add this to ~/.ssh/config, once, for every room there will ever be:");
    println!();
    for line in vox_core::node::up::ssh_config_hint(bound).lines() {
        println!("    {line}");
    }
    println!();
    println!(
        "then:  ssh to a service by its .vox address (vox service list and a room's id shows each one)"
    );
    println!("other tools:  ALL_PROXY=socks5h://{bound}");
    if !watch {
        println!("it runs while a node is Ready; `vox up --watch` shows what it refuses or cuts");
        return Ok(());
    }
    println!("watching what the proxy refuses or cuts; Ctrl-C stops watching, not the proxy");
    waiting.on("the vox daemon to stop");
    // **What the node says about its reaches is said here** (PRD-001 R23, R36): the proxy's
    // refusals and cut tunnels are this node's events, beside a path that stays relayed, a peer
    // that cannot be reached, or a refusal's reason.
    let mut events = crate::client::events(&held.at, &paths.account()).await.ok();
    let closed = crate::client::hold_until_closed(&mut held.client);
    tokio::pin!(closed);
    loop {
        let event = async {
            match events.as_mut() {
                Some(e) => e.next().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            why = &mut closed => return Err(why),
            ev = event => match ev {
                Ok(Some(Frame::Event(ev))) => say_if_it_explains_a_failure(&ev),
                Ok(Some(_)) => {}
                // The subscription ends with the node; the holding connection says why.
                Ok(None) | Err(_) => events = None,
            },
        }
    }
}

/// Open the room `prefix` names among the node's rooms with its passphrase, if it is closed.
pub(crate) async fn open_named_room(
    client: &mut IpcClient,
    prefix: &str,
    room_passphrase: Option<&str>,
) -> Result<Digest32, AppError> {
    let rooms = match client.rooms().await {
        Ok(Frame::Rooms { rooms }) => rooms,
        Ok(Frame::Error { reason }) => return Err(AppError::Usage(reason)),
        Ok(other) => return Err(crate::client::unexpected(&other)),
        Err(e) => return Err(AppError::Usage(e.to_string())),
    };
    if rooms.is_empty() {
        return Err(AppError::Usage("this node holds no rooms".into()));
    }
    let by_name: Vec<Digest32> = rooms
        .iter()
        .filter(|r| r.1 == prefix)
        .map(|r| r.0)
        .collect();
    let channel_id = match by_name.as_slice() {
        [one] => *one,
        _ => resolve_prefix(prefix, &rooms.iter().map(|r| r.0).collect::<Vec<_>>())?,
    };
    if rooms.iter().any(|r| r.0 == channel_id && r.4) {
        // A room still preparing is waited for, as every room verb waits for it.
        return crate::room_cli::room_of(client, &vox_core::node::link::b32_encode(&channel_id))
            .await;
    }
    let open = rooms.iter().any(|r| r.0 == channel_id && r.2);
    if open {
        return Ok(channel_id);
    }
    let Some(room_passphrase) = room_passphrase else {
        return Err(AppError::Usage(format!(
            "room {} is closed; give its passphrase to open it. {GIVE_ROOM_PASSPHRASE}",
            short(&channel_id)
        )));
    };
    ok_or(
        client
            .request(&Request::OpenRoom {
                channel_id,
                passphrase: zeroize::Zeroizing::new(room_passphrase.to_owned()),
            })
            .await,
        "cannot open that room",
    )?;
    Ok(channel_id)
}

/// `vox forward <service>.<node>.<room>.vox [<local>]`: resolved and carried by the daemon for
/// this node, until stopped (V030-25, ADR-026 L-7).
///
/// # Errors
/// The node not held, the name leading nowhere, or the forward not bound. Once forwarding, it ends
/// only with the daemon or the node's detach, which is an error.
pub async fn forward_named(
    paths: &Paths,
    args: &crate::client::NodeArgs,
    pass: crate::client::Pass,
    name: &str,
    local: &str,
    waiting: &Waiting,
) -> Result<(), AppError> {
    let mut held = crate::client::hold(paths, args, pass, false, Some(waiting)).await?;
    waiting.on("the name to resolve");
    let resolve = || async {
        vox_core::node::nameipc::resolve(&held.at, name)
            .await
            .map_err(|e| AppError::Usage(format!("{name}: {e}")))
    };
    let mut reopen_deadline = None;
    let mut room = loop {
        match resolve().await {
            Ok(room) => break room,
            Err(error) => {
                // A Ready node can still be reopening its remembered rooms. A canonical room
                // ID needs only its own preparation; a readable room name cannot be known
                // until the remembered rooms have opened.
                let labels: Vec<_> = name.trim().trim_end_matches('.').split('.').collect();
                let room_id = match labels.as_slice() {
                    [service, node, room, suffix]
                        if !service.is_empty()
                            && !node.is_empty()
                            && suffix.eq_ignore_ascii_case("vox") =>
                    {
                        vox_core::node::link::b32_decode(&room.to_ascii_lowercase(), "vox room")
                            .ok()
                    }
                    _ => return Err(error),
                };
                let rooms = match held.client.rooms().await {
                    Ok(Frame::Rooms { rooms }) => rooms,
                    Ok(Frame::Error { reason }) => return Err(AppError::Usage(reason)),
                    Ok(other) => return Err(crate::client::unexpected(&other)),
                    Err(e) => return Err(AppError::Usage(e.to_string())),
                };
                let Some(pending) = rooms
                    .iter()
                    .find(|r| r.4 && room_id.is_none_or(|id| r.0 == id))
                else {
                    return Err(error);
                };
                let why = pending
                    .5
                    .as_ref()
                    .map_or("its saved state to prepare", |(what, _)| what.as_str());
                let deadline = *reopen_deadline.get_or_insert_with(|| {
                    waiting.on("the room to reopen");
                    if room_id.is_none() {
                        eprintln!(
                            "vox: {name}: waiting up to {}s for a preparing room that could \
                             have this name; its name is unavailable until it opens; it waits for {why}",
                            share_patience().as_secs()
                        );
                    } else {
                        eprintln!(
                            "vox: {name}: waiting up to {}s for this room to reopen; it waits for {why}",
                            share_patience().as_secs()
                        );
                    }
                    Instant::now() + share_patience()
                });
                if Instant::now() >= deadline {
                    let scope = if room_id.is_none() {
                        "a room that could have this name: "
                    } else {
                        ""
                    };
                    return Err(AppError::Usage(format!(
                        "{name}: {scope}{}; it waits for {why}",
                        vox_core::node::api::Fault::RoomPreparing.explain()
                    )));
                }
                tokio::time::sleep(
                    Duration::from_millis(100)
                        .min(deadline.saturating_duration_since(Instant::now())),
                )
                .await;
            }
        }
    };
    // **Which share the name names is the room's log's to say** (V030-25): its transport — a UDP
    // share is asked for as `udp/<name>` (ADR-022 decision 6) — and whether there is one at all.
    // A room this node joined and has not yet synced may not hold the statement yet; it arrives
    // with the first sync, so only that case waits. A synced room whose log carries no such
    // share is refused at once, with the reason (PRD-001 R23). A canonical address's share
    // fingerprint does not wait: the host resolves it whatever this node's copy holds.
    let share_deadline = Instant::now() + share_patience();
    let waits = |room: &ServiceRoom| {
        room.share == ShareState::NotYetKnown && !room.by_unknown_fingerprint()
    };
    // **A wait is said** (V210-100): up to SHARE_PATIENCE with nothing on the screen looked hung.
    if waits(&room) {
        waiting.on("the room's first sync, for what is shared there");
        eprintln!(
            "vox: {name}: waiting for this room's first sync with a member, to know what is shared \
             there (up to {}s)",
            share_patience().as_secs()
        );
    }
    while waits(&room) && Instant::now() < share_deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
        room = resolve().await?;
    }
    if let Some(refused) = share_refusal(name, &room, crate::client::name_of(paths)?.as_str()) {
        return Err(refused);
    }
    let ServiceRoom {
        channel_id,
        host,
        service,
        ..
    } = room;
    // A bare port means loopback; `127.0.0.1:0` picks one.
    let local = match local.parse::<u16>() {
        Ok(port) => format!("127.0.0.1:{port}"),
        Err(_) => local.to_owned(),
    };
    let local_addr: Option<SocketAddr> = local.parse().ok();
    let events = crate::client::events(&held.at, &paths.account()).await?;
    waiting.on("the forward to bind");
    let first_attempt = Instant::now();
    let bound = match held
        .client
        .request(&Request::Forward {
            channel_id,
            host,
            service_tag: service.clone(),
            local,
        })
        .await
    {
        Ok(Frame::Bound { local }) => local,
        Ok(Frame::Error { reason }) => {
            return Err(AppError::Usage(
                match local_addr.and_then(|a| tcp_bind_failure(a).map(|why| (a, why))) {
                    Some((a, why)) => format!("cannot forward to {a}: {why}"),
                    None => format!("{name}: {reason}"),
                },
            ));
        }
        Ok(other) => return Err(crate::client::unexpected(&other)),
        Err(e) => return Err(AppError::Usage(e.to_string())),
    };
    // The daemon binds the forward only once it has reached the host (#215), so this is how long
    // reaching it took: said as it always was, with the host and the one request it took.
    eprintln!(
        "vox: reached {} in {} ms (1 attempt)",
        short(&host),
        first_attempt.elapsed().as_millis()
    );
    // **A name, never a raw fingerprint** (ADR-028 S-1a): a canonical address names its service
    // by fingerprint, and the host resolved it, but the person reads the share's name. It is on
    // the room's log, which a node that was behind reads within moments of reaching the host:
    // the forward is said at once, and the name when it arrives.
    let unnamed = vox_core::node::link::b32_decode(&service, "vox service").is_ok();
    let shown = if unnamed {
        "the service that address names (its name is not on this node's copy of the room yet)"
    } else {
        service.as_str()
    };
    println!(
        "vox: forwarding {bound} to {shown} on {name} ({})",
        short(&host)
    );
    println!("Ctrl-C to stop");
    if unnamed {
        let (at, name) = (held.at.clone(), name.to_owned());
        tokio::spawn(async move {
            let named_by = Instant::now() + SHARE_PATIENCE;
            while Instant::now() < named_by {
                tokio::time::sleep(Duration::from_millis(250)).await;
                if let Ok(r) = vox_core::node::nameipc::resolve(&at, &name).await {
                    if r.share == ShareState::Stated {
                        println!("vox: {bound} forwards to {}", r.service);
                        return;
                    }
                }
            }
        });
    }
    waiting.on("the vox daemon to stop");
    // Keep reading events while forwarding, so a connection the host refused or cut says why here
    // (PRD-001 R23); the application only ever sees its socket reset.
    Err(follow(&mut held, events, |_| {}).await)
}
