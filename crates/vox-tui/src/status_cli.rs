//! `vox status` (PRD-001 R35) — what the running node is doing, and what needs looking
//! at, in one command.
//!
//! It attaches to the node's control socket like `vox room`, asks for the report, and
//! prints it: for a person by default, as the node's own JSON with `--json`. The JSON is
//! the contract; the human form is a rendering of it, so the two cannot disagree.
//!
//! The report ends with ADR-025 S0b's sync counters: one line per `(room, peer)`.

use serde_json::Value;
use vox_core::node::paths::Paths;

use crate::app::AppError;

/// `vox status`.
pub async fn status(paths: &Paths, json: bool) -> Result<(), AppError> {
    use vox_core::node::daemonipc::{DaemonFrame, DaemonRequest, NodeStatus};
    let at = crate::client::one_shot(paths)?;
    let account = paths.account();
    #[cfg(target_os = "macos")]
    let began = std::time::Instant::now();
    let opened = crate::account_client::AccountClient::open(&account, None).await;
    #[cfg(target_os = "macos")]
    let opened = match opened {
        Err(error)
            if crate::client::wait_for_managed(
                &account,
                &account.socket(),
                &error,
                true,
                began,
            )
            .await? =>
        {
            crate::account_client::AccountClient::open(&account, None).await
        }
        other => other,
    };
    let mut daemon = opened.map_err(|e| crate::client::said(&at, e))?;
    let nodes = match daemon.request(DaemonRequest::Nodes).await? {
        DaemonFrame::Nodes(nodes) => nodes,
        DaemonFrame::Refused(r) => return Err(AppError::Usage(r.to_string())),
        other => return Err(crate::client::unexpected_daemon(&other)),
    };
    let name = crate::client::name_of(paths)?;
    let stores = store_inventory(paths, &nodes);
    if let Some(info) = nodes
        .iter()
        .find(|n| n.name == name && n.status != Some(NodeStatus::Ready))
    {
        let mut value = serde_json::json!({
            "node": name.as_str(), "status": info.status.map(|s| s.as_str()),
            "identity": info.fingerprint.map(|f| vox_core::node::link::b32_encode(&f)),
        });
        value["stores"] = stores;
        held_by_node(&mut value, name.as_str());
        vox_core::node::status::set_anchor_inventory(
            &mut value,
            vox_core::node::status::request_anchors(&at).await,
        );
        if json {
            println!("{value}");
        } else {
            println!("node {name}  {}", info.status.map_or("…", |s| s.as_str()));
            if info.status == Some(NodeStatus::Locked) {
                println!(
                    "Unlock with {}",
                    vox_text::shell::command(&["vox", "node", "unlock", name.as_str()])
                );
            }
            print!("{}", render_anchors(&value));
            print!("{}", render_stores(&value));
        }
        return Ok(());
    }
    let report = vox_core::node::status::request(&at)
        .await
        .map_err(|e| crate::client::said(&at, e))?;
    let mut v: Value = serde_json::from_str(&report)
        .map_err(|e| AppError::Usage(format!("the node's report did not parse: {e}")))?;
    v["stores"] = stores;
    held_by_node(&mut v, name.as_str());
    if json {
        println!("{v}");
        return Ok(());
    }
    validate_governance_status(&v)?;
    print!("{}", render(&v)?);
    Ok(())
}

/// Apparent store-file bytes and user-available filesystem bytes, without opening any store.
/// Keep failures separate: unavailable metadata is not a zero-byte store or an empty disk.
fn store_inventory(paths: &Paths, nodes: &[vox_core::node::daemonipc::NodeInfo]) -> Value {
    let account = paths.account();
    Value::Array(
        nodes
            .iter()
            .map(|node| {
                let path = account
                    .node_dir(&node.name)
                    .join(vox_core::node::paths::STORE_FILE);
                let (file_bytes, file_error) = match std::fs::metadata(&path) {
                    Ok(metadata) if metadata.is_file() => (Some(metadata.len()), None),
                    Ok(_) => (None, Some("not a regular store file".to_owned())),
                    Err(error) => (None, Some(error.to_string())),
                };
                let (free_bytes, free_error) = match vox_core::node::pulls::free_space(&path) {
                    Ok(bytes) => (Some(bytes), None),
                    Err(error) => (None, Some(error)),
                };
                serde_json::json!({
                    "node": node.name.as_str(), "path": path.display().to_string(),
                    "file_bytes": file_bytes, "file_error": file_error,
                    "free_bytes": free_bytes, "free_error": free_error,
                })
            })
            .collect(),
    )
}

/// What the node's own store holds, and whether it is giving space back, from its report
/// (RG-13): only the node that answered can measure its store; another node's says it. The
/// node measures without waiting for a write: while one holds the store it says what it last
/// measured, or that it has not measured yet.
fn held_by_node(v: &mut Value, node: &str) {
    let report = v
        .as_object_mut()
        .and_then(|report| report.remove("store"))
        .unwrap_or_default();
    let Some(stores) = v["stores"].as_array_mut() else {
        return;
    };
    for store in stores {
        if store["node"] != node {
            store["held_error"] = "said by that node's own vox status".into();
        } else if let Some(held) = report["held_bytes"].as_u64() {
            store["held_bytes"] = held.into();
            store["held_now"] = report["held_now"].clone();
            store["giving_back"] = report["giving_back"].clone();
            store["waiting_for_reads"] = report["waiting_for_reads"].clone();
        } else if report["giving_back"].is_boolean() {
            store["held_error"] = "not measured yet: a write holds the store".into();
            store["held_now"] = false.into();
            store["giving_back"] = report["giving_back"].clone();
            store["waiting_for_reads"] = report["waiting_for_reads"].clone();
        } else {
            store["held_error"] = report["held_error"]
                .as_str()
                .unwrap_or("measured once the node is Ready")
                .into();
        }
    }
}

fn render_stores(v: &Value) -> String {
    use std::fmt::Write as _;
    let Some(stores) = v["stores"].as_array() else {
        return String::new();
    };
    let mut out = String::new();
    for store in stores {
        let _ = write!(
            out,
            "store {} ({}): file ",
            s(store, "node"),
            s(store, "path")
        );
        if let Some(bytes) = store["file_bytes"].as_u64() {
            let _ = write!(out, "{bytes} bytes");
        } else {
            let _ = write!(out, "unavailable ({})", s(store, "file_error"));
        }
        out.push_str("; holds ");
        if let Some(bytes) = store["held_bytes"].as_u64() {
            if store["held_now"] == false {
                let _ = write!(
                    out,
                    "{bytes} bytes when last measured (a write holds the store now)"
                );
            } else {
                let _ = write!(out, "{bytes} bytes");
            }
        } else {
            let _ = write!(out, "unavailable ({})", s(store, "held_error"));
        }
        if store["giving_back"] == true {
            out.push_str("; giving back disk space");
        } else if store["waiting_for_reads"] == true {
            out.push_str("; giving back disk space when reads end");
        }
        out.push_str("; free disk: ");
        if let Some(bytes) = store["free_bytes"].as_u64() {
            let _ = writeln!(out, "{bytes} bytes");
        } else {
            let _ = writeln!(out, "unavailable ({})", s(store, "free_error"));
        }
    }
    out
}

/// The human renderer must not silently turn a missing or wrong-typed governance answer into
/// revision zero or an idle backfill. JSON and human status are the same shipped contract.
fn validate_governance_status(v: &Value) -> Result<(), AppError> {
    if v.get("governance_pending")
        .and_then(Value::as_bool)
        .is_none()
    {
        return Err(AppError::Usage(
            "the node's report has no boolean governance_pending".into(),
        ));
    }
    let rooms = v
        .get("rooms")
        .and_then(Value::as_array)
        .ok_or_else(|| AppError::Usage("the node's report has no rooms array".into()))?;
    for (index, room) in rooms.iter().enumerate() {
        if room
            .get("governance_revision")
            .and_then(Value::as_u64)
            .is_none()
        {
            return Err(AppError::Usage(format!(
                "the node's report room {index} has no numeric governance_revision"
            )));
        }
        for (member_index, member) in room["members"].as_array().into_iter().flatten().enumerate() {
            if member
                .get("key_delivery_pending")
                .and_then(Value::as_bool)
                .is_none()
            {
                return Err(AppError::Usage(format!(
                    "the node's report room {index} member {member_index} has no boolean \
                     key_delivery_pending"
                )));
            }
        }
        if room
            .get("render_backfill_pending")
            .and_then(Value::as_bool)
            .is_none()
        {
            return Err(AppError::Usage(format!(
                "the node's report room {index} has no boolean render_backfill_pending"
            )));
        }
    }
    Ok(())
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

fn short(id: &str) -> String {
    id.chars().take(12).collect()
}

fn ago(now_ms: u64, v: &Value) -> String {
    match v.as_u64() {
        Some(t_ms) => format!("{}s ago", now_ms.saturating_sub(t_ms) / 1_000),
        None => "never".into(),
    }
}

/// Shared anchor wording, including when the selected node is Locked or in transition.
fn render_anchors(v: &Value) -> String {
    use std::fmt::Write as _;
    let mut o = String::new();
    if let Some(error) = v["anchor_inventory_error"].as_str() {
        let _ = writeln!(o, "anchor inventory unavailable: {error}");
    }
    for a in v["anchors"].as_array().into_iter().flatten() {
        let sources = a["sources"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|source| {
                if source["kind"] == "added-by-hand" {
                    "added by hand".to_owned()
                } else {
                    format!(
                        "from room {}{}",
                        source["name"].as_str().unwrap_or(""),
                        if source["stale"] == true {
                            " (last known)"
                        } else {
                            ""
                        }
                    )
                }
            })
            .collect::<Vec<_>>()
            .join("; ");
        let addresses = a["addresses"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        let reach = s(a, "reach_text");
        let _ = writeln!(
            o,
            "anchor {}  {addresses}  {sources}  {reach}",
            short(s(a, "fingerprint"))
        );
    }
    o
}

/// The report for a person.
fn render(v: &Value) -> Result<String, AppError> {
    use std::fmt::Write as _;
    let now = v.get("now_ms").and_then(Value::as_u64).unwrap_or(0);
    let mut o = String::new();
    let _ = writeln!(
        o,
        "node {}  Ready  {}",
        short(s(v, "identity")),
        if v.get("networked").and_then(Value::as_bool) == Some(true) {
            "on the network"
        } else {
            "NOT on the network"
        }
    );
    // The node's fingerprint whole, grouped, with its art beside it (ADR-028 K-1, L-9).
    for line in vox_text::fingerprint::card(s(v, "identity")) {
        let _ = writeln!(o, "  {line}");
    }
    if let Some(path) = v.get("log_path").and_then(Value::as_str) {
        let _ = writeln!(o, "daemon log: {path}");
    }
    o.push_str(&render_stores(v));
    if let Some(ms) = v["uptime_ms"].as_u64() {
        let _ = writeln!(o, "node uptime at this reading: {} s", ms / 1000);
    }
    let _ = writeln!(
        o,
        "governance work: {}",
        if v.get("governance_pending").and_then(Value::as_bool) == Some(true) {
            "pending"
        } else {
            "idle"
        }
    );
    let empty = Vec::new();
    let arr = |k: &str| v.get(k).and_then(Value::as_array).unwrap_or(&empty);
    o.push_str(&render_anchors(v));
    // Stored entries a room set aside when it opened (V210-74), before the room details.
    for r in arr("set_aside") {
        for e in r.get("entries").and_then(Value::as_array).unwrap_or(&empty) {
            let _ = writeln!(
                o,
                "room {}, when it opened: {}",
                short(s(r, "room")),
                e.as_str().unwrap_or("?")
            );
        }
    }
    let _ = writeln!(
        o,
        "{}",
        crate::ui::keyring_label(v.get("keyring_open_secs").and_then(Value::as_u64))
    );
    for peer in arr("peer_software") {
        let release = peer["application_release"].as_str().unwrap_or("unknown");
        let _ = writeln!(o, "peer {}: Vox {release}", short(s(peer, "peer")));
    }
    for warning in arr("version_warnings") {
        let _ = writeln!(
            o,
            "warning (informational), peer {}: {}",
            short(s(warning, "peer")),
            s(warning, "message")
        );
    }
    let unhealthy = arr("unhealthy");
    if unhealthy.is_empty() {
        if v["anchor_inventory_error"].as_str().is_none() {
            let _ = writeln!(o, "healthy: nothing needs attention");
        }
    } else {
        let _ = writeln!(o, "UNHEALTHY:");
        for u in unhealthy {
            let _ = writeln!(o, "  ! {}", s(u, "message"));
        }
    }
    for r in arr("recovered") {
        let _ = writeln!(o, "{}", s(r, "message"));
    }
    // What this node refused most recently, from its decision record (ADR-028 D-3).
    let refusals = arr("refusals");
    if !refusals.is_empty() {
        let _ = writeln!(o, "\nrecent refusals");
        for e in refusals {
            let who = match e.get("alias").and_then(Value::as_str) {
                Some(alias) => format!("{alias} ({})", short(s(e, "by"))),
                None => short(s(e, "by")),
            };
            let _ = writeln!(
                o,
                "  {}  refused {who} {}: {}",
                ago(now, &e["at_ms"]),
                s(e, "asked"),
                s(e, "why")
            );
        }
    }
    let _ = writeln!(o, "\nrooms");
    for (index, r) in arr("rooms").iter().enumerate() {
        let governance_revision = r["governance_revision"].as_u64().ok_or_else(|| {
            AppError::Usage(format!(
                "the node's report room {index} has no numeric governance_revision"
            ))
        })?;
        let render_backfill_pending = r["render_backfill_pending"].as_bool().ok_or_else(|| {
            AppError::Usage(format!(
                "the node's report room {index} has no boolean render_backfill_pending"
            ))
        })?;
        let _ = write!(
            o,
            "  {} {}  {}  epoch {}  last sync {}  rows {}  log entries {}  sender keys held {}, received {}; governance revision {}, render backfill {}",
            short(s(r, "id")),
            s(r, "name"),
            if r["not_receiving"] == true { "not receiving" } else { "no stalled receipt alarm" },
            r.get("epoch").and_then(Value::as_u64).unwrap_or(0),
            ago(now, &r["last_sync_ms"]),
            r.get("entries").and_then(Value::as_u64).unwrap_or(0),
            r.get("log_entries").and_then(Value::as_u64).unwrap_or(0),
            r.get("key_generations")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            r.get("received_key_generations")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            governance_revision,
            if render_backfill_pending {
                "pending"
            } else {
                "idle"
            }
        );
        for member in r["members"].as_array().into_iter().flatten() {
            let _ = write!(
                o,
                "; {} latest shown message at feed entry ",
                short(s(member, "id"))
            );
            if let Some(through) = member["holds_through"].as_u64() {
                let _ = write!(o, "{through}");
            } else {
                o.push_str("none shown");
            }
        }
        let _ = writeln!(o, " (latest shown; earlier gaps may remain)");
        if r["older_messages_not_loaded"] == true {
            let _ = writeln!(
                o,
                "    older messages not loaded; unread messages and asks may be unknown"
            );
        }
        let _ = writeln!(
            o,
            "    messages: {}; Session steps: {}",
            vox_core::node::retention::describe(
                r.get("retention").and_then(Value::as_u64).unwrap_or(0)
            ),
            vox_core::node::retention::describe(
                r.get("step_retention").and_then(Value::as_u64).unwrap_or(0)
            )
        );
        if let Some(progress) = r["room_evidence"].as_str() {
            let _ = writeln!(o, "    room evidence: {progress}");
        }
        if r["key_packages_waiting_on_authority"] == true {
            let _ = writeln!(
                o,
                "    key packages waiting for room governance to be applied here"
            );
        } else if r["key_packages_pending"] == true {
            let _ = writeln!(o, "    local key package processing pending");
        }
        for wait in r["history_waits"].as_array().into_iter().flatten() {
            let _ = write!(
                o,
                "    history wait (example) on {}: {} {}",
                short(s(wait, "author")),
                s(wait, "kind"),
                wait["first"]
            );
            if wait["first"] != wait["last"] {
                let _ = write!(o, "–{}", wait["last"]);
            }
            o.push('\n');
        }
        if r["trust_applying"] == true {
            let _ = writeln!(
                o,
                "    a saved keyring change is still being applied here: your posts here wait for it"
            );
        }
        // A fork is a member caught signing two different entries at one position: loud,
        // because everything that member posts here is refused from then on.
        for f in r.get("frozen").and_then(Value::as_array).unwrap_or(&empty) {
            let _ = writeln!(
                o,
                "    ! {} is frozen here: it signed two different entries at one position",
                short(f.as_str().unwrap_or("?"))
            );
        }
        if let Some(n) = r
            .get("refused_below_checkpoint")
            .and_then(Value::as_u64)
            .filter(|n| *n > 0)
        {
            let _ = writeln!(
                o,
                "    refused {n} entries at or below their author's checkpoint"
            );
        }
        for m in r.get("members").and_then(Value::as_array).unwrap_or(&empty) {
            let flag = |k: &str| m.get(k).and_then(Value::as_bool) == Some(true);
            let _ = writeln!(
                o,
                "    {}{}{}  {}  last seen {}  last sync {}  latest shown message at feed entry {}",
                short(s(m, "id")),
                if flag("me") { " (this node)" } else { "" },
                if flag("trusted") { " trusted" } else { "" },
                if flag("me") {
                    ""
                } else if flag("connected") {
                    "connected"
                } else if flag("daemon_answered") {
                    "daemon answered; node unavailable (it may not be attached)"
                } else {
                    "not connected"
                },
                ago(now, &m["last_seen_ms"]),
                ago(now, &m["last_sync_ms"]),
                m["holds_through"]
                    .as_u64()
                    .map_or_else(|| "none shown".to_owned(), |seq| seq.to_string()),
            );
            if !flag("me") && m.get("inbound_consent").is_some() {
                let consent = match m["inbound_consent"].as_bool() {
                    Some(true) => "observed",
                    Some(false) => "not observed",
                    None => "unavailable",
                };
                let _ = writeln!(o, "      room consent: {consent}");
                if let Some(progress) = m.get("read_progress").and_then(Value::as_str) {
                    for line in progress.lines() {
                        let _ = writeln!(o, "      {line}");
                    }
                }
            }
            if let Some(said) = m.get("key_waits").and_then(Value::as_str) {
                let _ = writeln!(o, "      {said}");
            }
            if let Some(said) = m.get("not_shown").and_then(Value::as_str) {
                let _ = writeln!(o, "      {said}");
            }
            if let Some(through) = m.get("held_through").and_then(Value::as_u64) {
                let _ = writeln!(
                    o,
                    "      last authenticated receipt of this node's feed through {through}"
                );
            }
            if let Some(through) = m.get("advertised_through").and_then(Value::as_u64) {
                let _ = writeln!(o, "      member advertised feed through {through}; this is not a received message");
            }
            if flag("key_delivery_pending") {
                let _ = writeln!(
                    o,
                    "      has not yet confirmed one or more of your sender keys here; a key it \
                     takes from the room counts once it confirms over a direct connection"
                );
            }
        }
    }
    // A room this identity left, held only to deliver the departure (ADR-023 RL-8.1a): one
    // line, and nothing else of it.
    for r in arr("leaving") {
        let room = match s(r, "name") {
            "" => short(s(r, "id")),
            name => name.to_owned(),
        };
        let _ = writeln!(
            o,
            "  leaving {room}: no member has been told yet; told when one is reached"
        );
    }
    let _ = writeln!(o, "  always-on member: {}", s(v, "always_on_member"));
    let _ = writeln!(o, "\npeers");
    for p in arr("peers") {
        let path = match (s(p, "path"), p.get("relay").and_then(Value::as_str)) {
            ("relayed", Some(r)) => format!("relayed via {}", short(r)),
            (path, _) => path.to_owned(),
        };
        let _ = writeln!(
            o,
            "  {}  {}  rtt {} ms  key exchange {}",
            short(s(p, "id")),
            path,
            p.get("rtt_ms").and_then(Value::as_u64).unwrap_or(0),
            s(p, "tls_group")
        );
    }
    let _ = writeln!(
        o,
        "  relaying {} circuit(s) for others",
        v.get("relaying").and_then(Value::as_u64).unwrap_or(0)
    );
    // The machine's gateways, as its routing table names them (ADR-012 N-53).
    let _ = writeln!(o, "\ngateway");
    for family in ["ipv4", "ipv6"] {
        let g = &v["gateway"][family];
        let hop = &g["next_hop"];
        let said = if hop.is_null() {
            "no default route".to_owned()
        } else {
            match hop.get("interface").and_then(Value::as_str) {
                Some(i) => format!("next hop {} via {i}", s(hop, "address")),
                None => format!("next hop {}", s(hop, "address")),
            }
        };
        let _ = writeln!(o, "  {family}  {said}");
        // Who was asked for a mapping, and who answered on which rung (N-54).
        let asked: Vec<&str> = g["asked"]
            .as_array()
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let answer = &g["answered"];
        let line = if asked.is_empty() {
            "no gateway asked".to_owned()
        } else if answer.is_null() {
            format!("asked {}: none answered", asked.join(", "))
        } else {
            format!(
                "asked {}: {} answered at {}",
                asked.join(", "),
                s(answer, "rung"),
                s(answer, "address")
            )
        };
        let _ = writeln!(o, "        {line}");
    }
    // **One listing of tunnels** (V210-81): each live tunnel once, from the node's one list,
    // whichever way it was opened. A forward is listed apart: it is a door, not a tunnel.
    let _ = writeln!(o, "\ntunnels");
    // Every live tunnel, with how long since it last moved a byte (V210-81).
    tunnels(v, &mut o);
    for t in arr("forwards") {
        let _ = writeln!(
            o,
            "  forward {} to {}'s {} (room {})",
            s(t, "local"),
            short(s(t, "host")),
            s(t, "service"),
            short(s(t, "room"))
        );
    }
    // **Each UDP flow, with its own counts** (ADR-022 6.9, V030-34): what it put on its tunnel,
    // what it delivered from the far side, and what a full local socket or queue dropped.
    let _ = writeln!(o, "\nudp flows");
    let flows = arr("udp_flows");
    if flows.is_empty() {
        let _ = writeln!(o, "  none");
    }
    for f in flows {
        let n = |k: &str| f.get(k).and_then(Value::as_u64).unwrap_or(0);
        let _ = writeln!(
            o,
            "  {} with {}: to {} from {} dropped {}, idle {} ms",
            s(f, "service"),
            short(s(f, "peer")),
            n("to"),
            n("from"),
            n("dropped"),
            n("idle_ms")
        );
    }
    let d = &v["datagrams"];
    let a = &v["app"];
    let n = |x: &Value, k: &str| x.get(k).and_then(Value::as_u64).unwrap_or(0);
    let _ = writeln!(
        o,
        "\ndatagrams  sent {}  delivered {}  fragmented {}  dropped: unknown flow {}, inbox full {}, malformed {}, unsendable {}",
        n(d, "sent"),
        n(d, "delivered"),
        n(d, "fragmented"),
        n(d, "unknown_flow"),
        n(d, "inbox_full"),
        n(d, "malformed"),
        n(d, "send_dropped")
    );
    let _ = writeln!(
        o,
        "app streams  in {}  accepted {}  opened {}  refused: not in keyring {}, busy {}, no listener {}, unaccepted {}, locally {}  withdrawn {}",
        n(a, "inbound"),
        n(a, "accepted"),
        n(a, "opened"),
        n(a, "refused_untrusted"),
        n(a, "refused_busy"),
        n(a, "refused_no_listener"),
        n(a, "refused_unaccepted"),
        n(a, "refused_locally"),
        n(a, "withdrawn")
    );
    let _ = writeln!(o, "\nsync, per room and peer");
    let sync = arr("sync");
    if sync.is_empty() {
        let _ = writeln!(o, "  no sync sessions yet");
    }
    for r in sync {
        let _ = write!(
            o,
            "  room {} peer {}: completed {} empty {} partial {} failed {}",
            short(s(r, "room")),
            short(s(r, "peer")),
            n(r, "completed"),
            n(r, "empty"),
            n(r, "partial"),
            n(r, "failed"),
        );
        // Why each completed round ran (ADR-038 FX-15, #996): a round with no need a person
        // can read here is the defect, not the load.
        if let Some(why) = r.get("reasons").filter(|w| w.is_object()) {
            let _ = write!(
                o,
                "; why: hint {} announce {} page {} served {}",
                n(why, "hint"),
                n(why, "announce"),
                n(why, "page"),
                n(why, "served"),
            );
        }
        // A failure is named only while it is the peer's latest outcome: once a round with the
        // peer has ended without error since, `--json` keeps it as `last_failure`, history only.
        let stands = r.get("last_failure_stands").and_then(Value::as_bool) != Some(false);
        if let Some(f) = r
            .get("last_failure")
            .and_then(Value::as_str)
            .filter(|_| stands)
        {
            let _ = write!(o, "; last failure: {f}");
        }
        // A session that runs on: which end opened it, the step it is at and for how long
        // (V210-110).
        let running: Vec<String> = r
            .get("running")
            .and_then(serde_json::Value::as_array)
            .into_iter()
            .flatten()
            .map(|x| {
                let t = |k: &str| x.get(k).and_then(|v| v.as_str()).unwrap_or("?").to_owned();
                let ms = |k: &str| x.get(k).and_then(serde_json::Value::as_u64).unwrap_or(0);
                format!(
                    "{} {} for {:.1}s (started {:.1}s ago)",
                    t("dir"),
                    t("step"),
                    ms("for_ms") as f64 / 1000.0,
                    ms("age_ms") as f64 / 1000.0
                )
            })
            .collect();
        if !running.is_empty() {
            let _ = write!(o, "; running: {}", running.join(", "));
        }
        o.push('\n');
    }
    Ok(o)
}

/// One line per live tunnel (V210-81): who, which service, which way, how long it has been open
/// and how long since it last moved a byte — so a stale one, holding a member's connection, is
/// seen. Said before the sync rows.
fn tunnels(v: &serde_json::Value, out: &mut String) {
    use std::fmt::Write as _;
    let now_ms = vox_core::transport::quic::unix_now_ms();
    let ago = |t_ms: u64| {
        let s = now_ms.saturating_sub(t_ms) / 1_000;
        if s < 120 {
            format!("{s}s")
        } else if s < 7200 {
            format!("{}m", s / 60)
        } else {
            format!("{}h", s / 3600)
        }
    };
    for t in v
        .get("tunnels")
        .and_then(|t| t.as_array())
        .into_iter()
        .flatten()
    {
        let s = |k: &str| t.get(k).and_then(|x| x.as_str()).unwrap_or("?").to_owned();
        let n = |k: &str| t.get(k).and_then(serde_json::Value::as_u64).unwrap_or(0);
        let peer: String = s("peer").chars().take(12).collect();
        let way = if s("direction") == "out" {
            format!("to {peer}")
        } else {
            format!("from {peer}")
        };
        let _ = writeln!(
            out,
            "tunnel {} {way} for {}: open {}, last moved {} ago",
            n("id"),
            s("service"),
            ago(n("opened_ms")),
            ago(n("last_moved_ms"))
        );
    }
    // Ended for a reason a person should see (V030-11): closed here, there, or as stuck.
    for t in v
        .get("closed_tunnels")
        .and_then(|t| t.as_array())
        .into_iter()
        .flatten()
    {
        let s = |k: &str| t.get(k).and_then(|x| x.as_str()).unwrap_or("?").to_owned();
        let n = |k: &str| t.get(k).and_then(serde_json::Value::as_u64).unwrap_or(0);
        let peer: String = s("peer").chars().take(12).collect();
        let way = if s("direction") == "out" {
            format!("to {peer}")
        } else {
            format!("from {peer}")
        };
        let _ = writeln!(
            out,
            "tunnel {} {way} for {} was {} {} ago",
            n("id"),
            s("service"),
            s("why"),
            ago(n("closed_ms"))
        );
    }
}

/// `vox decisions`: the complete retained record, carried by the same paged reader as the app.
pub async fn decisions(paths: &Paths, json: bool) -> Result<(), AppError> {
    use vox_core::node::ipc::{Frame, IpcClient, Request};
    let at = crate::client::one_shot(paths)?;
    let mut client = IpcClient::open_at(&at)
        .await
        .map_err(|e| crate::client::said(&at, e))?;
    let reply = client
        .request(&Request::Decisions { limit: 0 })
        .await
        .map_err(|e| crate::client::said(&at, e))?;
    let Frame::Decisions { events } = reply else {
        return Err(AppError::Usage(format!(
            "the node did not return its decisions: {reply:?}"
        )));
    };
    if events.is_empty() && !json {
        println!("No decisions in the retained record.");
    }
    for event in events {
        if json {
            println!(
                "{}",
                serde_json::json!({"at_ms":event.at_ms,"asked":event.asked,
                "by":event.by,"alias":event.alias,"decided":event.decided,
                "why":event.why,"room":event.room})
            );
        } else {
            let who = event.alias.as_deref().unwrap_or(&event.by);
            println!(
                "{}  {}  {}: {} — {}",
                event.at_ms, event.decided, who, event.asked, event.why
            );
        }
    }
    Ok(())
}
