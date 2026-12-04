//! Daemon availability observation and OMP lifetime ownership.
use crate::omp_fence::{FenceError, Owner};
use crate::omp_identity::{account_identity, Bootstrap, NativePin};
use crate::wake::AttentionRoute;
use std::io::{BufRead, Read, Write};
use std::sync::{
    atomic::{AtomicU32, Ordering},
    Arc,
};
use std::time::Duration;
use tokio::sync::mpsc;
use vox_core::node::daemonipc::{
    DaemonClient, DaemonEvent, DaemonFrame, DaemonRequest, DetachCause, NodeState,
};
use vox_core::node::paths::{Account, NodeName};

const DEADLINE: Duration = Duration::from_secs(2);
#[cfg(feature = "test-knobs")]
fn ready_interval() -> u64 {
    std::env::var("VOX_TEST_WATCH_READY_INTERVAL_SECS")
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|seconds| (1..=30).contains(seconds))
        .unwrap_or(30)
}
const MAX_LINE: u64 = 65536;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Command {
    id: String,
    op: String,
    generation: Option<String>,
    session: Option<String>,
    endpoint: Option<String>,
    token: Option<String>,
    route: Option<String>,
    pin: Option<NativePin>,
    binding: Option<Bootstrap>,
    tool: Option<String>,
}

fn output(value: serde_json::Value) -> bool {
    let mut stdout = std::io::stdout().lock();
    serde_json::to_writer(&mut stdout, &value).is_ok()
        && stdout.write_all(b"\n").is_ok()
        && stdout.flush().is_ok()
}
fn ack(id: &str, result: Result<(), &str>) -> bool {
    match result {
        Ok(()) => output(serde_json::json!({"type":"ack","id":id,"ok":true})),
        Err(reason) => output(serde_json::json!({"type":"ack","id":id,"ok":false,"reason":reason})),
    }
}
fn input() -> mpsc::Receiver<Option<Vec<u8>>> {
    let (tx, rx) = mpsc::channel(1);
    std::thread::spawn(move || {
        let stdin = std::io::stdin();
        let mut input = stdin.lock();
        loop {
            let mut line = Vec::new();
            let n = std::io::Read::by_ref(&mut input)
                .take(MAX_LINE + 1)
                .read_until(b'\n', &mut line);
            match n {
                Ok(0) | Err(_) => std::process::exit(0),
                Ok(_) if line.len() as u64 > MAX_LINE || !line.ends_with(b"\n") => {
                    std::process::exit(1)
                }
                Ok(_) => {
                    if tx.blocking_send(Some(line)).is_err() {
                        break;
                    }
                }
            }
        }
    });
    rx
}
fn fingerprint(account: &Account, node: &NodeName) -> Option<vox_core::hash::Digest32> {
    account.node_paths_as_they_are(node).shown_fingerprint()
}
fn pin(
    owner: &Owner,
    account: &Account,
    node: &NodeName,
) -> Result<Option<vox_core::hash::Digest32>, FenceError> {
    let Some(fp) = fingerprint(account, node) else {
        return Ok(None);
    };
    owner.pin(&vox_core::node::link::b32_encode(&fp))?;
    Ok(Some(fp))
}
async fn selected(
    client: &mut crate::account_client::AccountClient,
    node: &NodeName,
    fingerprint: &vox_core::hash::Digest32,
    stopping_pid: &AtomicU32,
) -> Result<bool, ProbeError> {
    if stopping_pid.load(Ordering::Relaxed) != client.pid {
        stopping_pid.store(0, Ordering::Relaxed);
    }
    let entry = client.attached.iter().find(|entry| entry.name == *node);
    if entry.is_some_and(|entry| {
        entry.state == NodeState::Attached && entry.fingerprint.as_ref() == Some(fingerprint)
    }) {
        return Ok(true);
    }
    if stopping_pid.load(Ordering::Relaxed) == client.pid {
        return Err(ProbeError::Stopping);
    }
    if entry.is_some() {
        return Ok(false);
    }
    // Hello lists only attached nodes. Ask this daemon whether ours is starting or stopping.
    match tokio::time::timeout(DEADLINE, client.request(DaemonRequest::Nodes)).await {
        Ok(Ok(DaemonFrame::Nodes(nodes))) => {
            let entry = nodes.iter().find(|entry| entry.name == *node);
            if entry.is_some_and(|entry| {
                matches!(entry.state, NodeState::Attaching | NodeState::Detaching)
            }) {
                return Err(ProbeError::Attaching);
            }
            Ok(entry.is_some_and(|entry| {
                entry.state == NodeState::Attached
                    && entry.fingerprint.as_ref() == Some(fingerprint)
            }))
        }
        _ => Err(ProbeError::Unavailable),
    }
}
#[derive(Clone, Copy)]
enum ProbeError {
    Unavailable,
    Mismatch,
    Attaching,
    Stopping,
}
async fn open(account: &Account) -> Result<crate::account_client::AccountClient, ProbeError> {
    // The control protocol, not the release number, decides compatibility.
    let greeting = tokio::time::timeout(DEADLINE, DaemonClient::observe(&account.socket())).await;
    match greeting {
        Ok(Ok(g)) if g.protocol != vox_core::node::ipc::PROTOCOL_VERSION => {
            return Err(ProbeError::Mismatch)
        }
        Ok(Ok(_)) => (),
        Ok(Err(vox_core::error::Error::Ipc(vox_core::error::IpcHandshake::Protocol {
            ..
        }))) => return Err(ProbeError::Mismatch),
        _ => return Err(ProbeError::Unavailable),
    }
    match tokio::time::timeout(
        DEADLINE,
        crate::account_client::AccountClient::open(account, None),
    )
    .await
    {
        Ok(Ok(client)) => Ok(client),
        Ok(Err(vox_core::error::Error::Ipc(vox_core::error::IpcHandshake::Protocol {
            ..
        }))) => Err(ProbeError::Mismatch),
        _ => Err(ProbeError::Unavailable),
    }
}
struct Subscription {
    pid: u32,
    events: mpsc::Receiver<()>,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Subscription {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn snapshot(
    account: &Account,
    node: &NodeName,
    fp: &vox_core::hash::Digest32,
    subscription: &mut Option<Subscription>,
    stopping_pid: &Arc<AtomicU32>,
    probe_pid: &mut Option<u32>,
) -> Result<bool, ProbeError> {
    let mut initial = open(account).await?;
    *probe_pid = Some(initial.pid);
    if !selected(&mut initial, node, fp, stopping_pid).await? {
        *subscription = None;
        return Ok(false);
    }
    drop(initial);
    if subscription.is_none() {
        let mut sub = open(account).await?;
        let pid = sub.pid;
        match tokio::time::timeout(DEADLINE, sub.request(DaemonRequest::Subscribe)).await {
            Ok(Ok(DaemonFrame::Ok)) => {
                let (tx, events) = mpsc::channel(1);
                let stopping_pid = Arc::clone(stopping_pid);
                let task = tokio::spawn(async move {
                    while let Ok(Some(DaemonFrame::Event(event))) = sub.next().await {
                        if matches!(
                            event,
                            DaemonEvent::Detached {
                                cause: DetachCause::DaemonStopping,
                                ..
                            }
                        ) {
                            stopping_pid.store(pid, Ordering::Relaxed);
                        }
                        let _ = tx.try_send(());
                    }
                });
                *subscription = Some(Subscription { pid, events, task });
            }
            _ => return Err(ProbeError::Unavailable),
        }
    }
    // Subscribe was acknowledged first. Recheck whenever an event arrived during the hello.
    let until = tokio::time::Instant::now() + DEADLINE;
    loop {
        if tokio::time::Instant::now() >= until {
            return Err(ProbeError::Unavailable);
        }
        let mut fresh = open(account).await?;
        *probe_pid = Some(fresh.pid);
        if subscription.as_ref().is_none_or(|sub| sub.pid != fresh.pid) {
            return Err(ProbeError::Unavailable);
        }
        let ready = selected(&mut fresh, node, fp, stopping_pid).await?;
        drop(fresh);
        let Some(sub) = subscription.as_mut() else {
            return Err(ProbeError::Unavailable);
        };
        match sub.events.try_recv() {
            Err(mpsc::error::TryRecvError::Empty) => {
                if !ready {
                    *subscription = None;
                }
                return Ok(ready);
            }
            Ok(()) => continue,
            Err(mpsc::error::TryRecvError::Disconnected) => return Err(ProbeError::Unavailable),
        }
    }
}
fn decode_route(command: &Command) -> Option<AttentionRoute> {
    let hex = command.route.as_deref()?;
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut route = [0; 32];
    for (i, byte) in route.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(AttentionRoute {
        endpoint: command.endpoint.clone()?,
        token: command.token.clone()?,
        route,
    })
}
fn reason(e: FenceError) -> &'static str {
    match e {
        FenceError::Busy => "busy",
        FenceError::Invalid => "invalid",
    }
}

pub(crate) async fn run(
    account: Account,
    node: NodeName,
    successor: bool,
    instance: Option<String>,
) -> u8 {
    let mut input = input();
    let owner = loop {
        match Owner::acquire(&account, instance.as_deref()) {
            Ok(owner) => break owner,
            Err(FenceError::Busy) if instance.is_some() => tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(250)) => (),
                _ = input.recv() => return 1,
            },
            Err(_) => return 1,
        }
    };
    let Ok((account_id, config_id)) = account_identity(&account) else {
        return 1;
    };
    if !output(
        serde_json::json!({"type":"owner","instance":owner.instance_id,"account":account_id,"config":config_id}),
    ) {
        return 1;
    }
    let mut mismatch_consumed = successor;
    let mut saw_mismatch = successor;
    let mut compatible = false;
    let mut observed = false;
    let mut last_command = 0u64;
    let mut subscription: Option<Subscription> = None;
    // The stopping daemon can still answer after removing our node. Keep its pid
    // across subscription teardown; a replacement may genuinely have a locked node.
    // An OS-reused pid could name a later daemon; this is not a durable process identity.
    let stopping_pid = Arc::new(AtomicU32::new(0));
    let mut pinned = None;
    let mut delay = 0u64;
    let mut backoff = 1u64;
    let mut snapshot_id: Option<String> = None;
    loop {
        let timer = tokio::time::sleep(Duration::from_secs(delay));
        tokio::pin!(timer);
        tokio::select! {
            item = input.recv(), if observed => {
                let Some(Some(line)) = item else { return 0; };
                let Ok(command) = serde_json::from_slice::<Command>(&line) else { return 1; };
                if command.id.is_empty() || command.id.len() > 128 { return 1; }
                let Ok(sequence) = command.id.parse::<u64>() else { return 1; };
                if sequence <= last_command { if !ack(&command.id, Err("invalid")) { return 1; } continue; }
                last_command = sequence;
                match command.op.as_str() {
                    "revoke" => if !ack(&command.id, owner.revoke().map_err(reason)) { return 1; },
                    "retire-bootstrap" => if !ack(&command.id, owner.retire_bootstrap().map_err(reason)) { return 1; },
                    "identity" => {
                        match owner.inspect(&account, node.as_str()) {
                            Ok(fp) => if !output(serde_json::json!({"type":"ack","id":command.id,"ok":true,"fingerprint":fp})) { return 1; },
                            Err(error) => if !ack(&command.id, Err(reason(error))) { return 1; },
                        }
                    }
                    "bootstrap" => {
                        let result = command.binding.as_ref().ok_or("invalid")
                            .and_then(|binding| owner.bootstrap(&account, node.as_str(), binding).map_err(reason));
                        if !ack(&command.id, result) { return 1; }
                    }
                    "verify" => {
                        let result = match (command.session.as_deref(), command.pin.as_ref()) {
                            (Some(session), Some(pin)) => owner.verify(&account, node.as_str(), session, pin).map_err(reason),
                            _ => Err("invalid"),
                        };
                        if !ack(&command.id, result) { return 1; }
                    }
                    "tool" => {
                        let result = match (command.generation.as_deref(), command.session.as_deref(), decode_route(&command), command.tool.as_deref()) {
                            (Some(generation), Some(session), Some(route), Some(tool)) =>
                                owner.authorize_tool(&account, node.as_str(), generation, session, &route, tool).map_err(reason),
                            _ => Err("invalid"),
                        };
                        if !ack(&command.id, result) { return 1; }
                    }
                    "retire-tool" => {
                        let result = match (command.generation.as_deref(), command.tool.as_deref()) {
                            (Some(generation), Some(tool)) => owner.retire_tool(generation, tool).map_err(reason),
                            _ => Err("invalid"),
                        };
                        if !ack(&command.id, result) { return 1; }
                    }
                    "install" => {
                        let pin_result = pin(&owner, &account, &node);
                        if pinned.is_none() { pinned = pin_result.as_ref().ok().copied().flatten(); }
                        let result = match (pin_result, pinned, command.generation.clone(), command.session.clone(), decode_route(&command), command.pin.clone()) {
                            (Ok(Some(current)), Some(fp), Some(generation), Some(session), Some(route), Some(native)) if current == fp => {
                                owner.install(&account, generation, vox_core::node::link::b32_encode(&fp), node.as_str().to_owned(), session, route, native).map_err(reason)
                            },
                            (Ok(None), _, _, _, _, _) => Err("busy"),
                            (Err(error), _, _, _, _, _) => Err(reason(error)),
                            _ => Err("invalid"),
                        };
                        if !ack(&command.id, result) { return 1; }
                    }
                    "snapshot" => {
                        if snapshot_id.is_some() { if !ack(&command.id, Err("busy")) { return 1; } }
                        else { snapshot_id = Some(command.id); delay = 0; }
                    }
                    _ => if !ack(&command.id, Err("invalid")) { return 1; },
                }
            }
            event = async { match subscription.as_mut() { Some(sub) => sub.events.recv().await, None => std::future::pending().await } } => {
                match event { Some(()) => delay = 0, None => { subscription = None; delay = backoff; backoff = (backoff * 2).min(30); if !output(serde_json::json!({"type":"unavailable","reason":"reconnecting"})) { return 1; } } }
            }
            _ = &mut timer => {
                // The saved pin survives helper succession. Never replace it with a rebuilt node.
                let pin_result = match pinned {
                    Some(fp) => match fingerprint(&account, &node) {
                        Some(now) if now != fp => Err(FenceError::Invalid),
                        now => Ok(now),
                    },
                    None => pin(&owner, &account, &node),
                };
                if matches!(pin_result, Err(FenceError::Invalid)) {
                    if owner.set_compatible(false).is_err() || owner.revoke().is_err() {
                        delay = 1;
                        continue;
                    }
                    output(serde_json::json!({"type":"unavailable","reason":"identity-changed",
                        "expected": pinned.map(|fp| vox_core::node::link::b32_encode(&fp)),
                        "current": fingerprint(&account, &node).map(|fp| vox_core::node::link::b32_encode(&fp))}));
                    return 77;
                }
                if pinned.is_none() { pinned = pin_result.ok().flatten(); }
                let mut probe_pid = None;
                let result = match pinned {
                    Some(fp) if pin_result == Ok(Some(fp)) => snapshot(&account, &node, &fp, &mut subscription, &stopping_pid, &mut probe_pid).await,
                    _ => { subscription = None; match open(&account).await { Err(e) => Err(e), Ok(_) => Ok(false) } }
                };
                if !matches!(result, Err(ProbeError::Mismatch)) && !compatible {
                    match owner.set_compatible(true) {
                        Ok(()) => compatible = true,
                        Err(FenceError::Busy) => {
                            subscription = None;
                            if let Some(id) = snapshot_id.take() { if !ack(&id, Err("unavailable")) { return 1; } }
                            if !output(serde_json::json!({"type":"unavailable","reason":"unavailable"})) { return 1; }
                            delay = backoff; backoff = (backoff * 2).min(30);
                            continue;
                        }
                        Err(FenceError::Invalid) => return 1,
                    }
                }
                observed = true;
                if result.is_ok() {
                    mismatch_consumed = false;
                    if saw_mismatch {
                        saw_mismatch = false;
                        if !output(serde_json::json!({"type":"matched"})) { return 1; }
                    }
                }
                match result {
                    Ok(true) => {

                        if let Some(id) = snapshot_id.take() { if !ack(&id, Ok(())) { return 1; } }
                        if !output(serde_json::json!({"type":"ready"})) { return 1; }
                        backoff = 1;
                        #[cfg(not(feature = "test-knobs"))]
                        { delay = 30; }
                        #[cfg(feature = "test-knobs")]
                        { delay = ready_interval(); }
                    }
                    other => {
                        subscription = None;
                        let mismatch = matches!(other, Err(ProbeError::Mismatch));
                        if mismatch && compatible {
                            if owner.set_compatible(false).is_err() { return 1; }
                            compatible = false;
                        }
                        if mismatch { saw_mismatch = true; }
                        if let Some(id) = snapshot_id.take() { if !ack(&id, Err("unavailable")) { return 1; } }
                        let reason = match other {
                            Ok(false) => "node-not-ready",
                            Err(ProbeError::Mismatch) => "mismatch",
                            Err(ProbeError::Attaching | ProbeError::Stopping) => "reconnecting",
                            _ => "unavailable",
                        };
                        if !output(serde_json::json!({"type":"unavailable","reason":reason,"pid":probe_pid})) { return 1; }
                        if mismatch && !mismatch_consumed { return 76; }
                        delay = backoff; backoff = (backoff * 2).min(30);
                    }
                }
            }
        }
    }
}
