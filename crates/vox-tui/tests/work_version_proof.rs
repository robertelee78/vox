//! ADR-052 RG-10: coordination uses claim rules, not package versions.
//!
//! The shipped binary refuses incompatible participants by name without posting work,
//! keeps conversation usable, and recovers on participation, after bye, and on a
//! reader's next explicit public action. Private hooks never refresh participation.
//! Explicit other rules are ignored in the
//! board; the exact v0.4.30 package-only claim remains held.

#![cfg(unix)]

#[path = "support/room.rs"]
mod support;
#[path = "../../vox-core/tests/support/watchdog.rs"]
mod watchdog;

use support::{resource, until, Out, Worker};

/// The stock daemon signs only own public handles. Protocol-stamp fixtures use an
/// identity introduced by a real public action, not a private SID origin bypass.
async fn post_raw(worker: &Worker, cid: [u8; 32], text: &str) {
    let mut envelope: serde_json::Value =
        serde_json::from_str(text).expect("APPARATUS: version fixture is not JSON");
    if let Some(source) = envelope["from"]
        .as_str()
        .filter(|source| !source.starts_with("ph-"))
        .map(str::to_owned)
    {
        envelope["from"] = support::introduce_public_participant(
            worker,
            &vox_core::node::link::b32_encode(&cid),
            &source,
        )
        .into();
    }
    support::post_raw(worker, cid, &envelope.to_string()).await;
}

const RULES: &str = vox_agentcomms::version::CLAIM_RULES;

fn another_rules_number() -> String {
    (RULES
        .parse::<u32>()
        .expect("APPARATUS: decimal claim rules")
        + 1)
    .to_string()
}

/// How a refusal names a worker's last announcement, without claiming which binary is running.
/// Matched as a phrase, never as the bare stamp: every
/// refusal also names the required rules, so matching a bare number cannot prove which
/// participant stamp caused the refusal.
fn announced(stamp: &str, is_version: bool) -> String {
    if is_version {
        format!("last announced claim rules {stamp}")
    } else {
        format!("last announced claim rules {stamp:?}")
    }
}

fn refused_naming(o: &Out, who: &Worker, what: &str) {
    assert_eq!(
        o.code,
        Some(3),
        "PRODUCT: a claim-rules refusal must exit 3: {o:?}"
    );
    // The reader names the worker by its own name for it, the one `vox trust
    // add --name` gave (V210-162), not by a fingerprint prefix.
    for needle in [
        &format!("worker {} session", who.name),
        what,
        " at ",
        &format!("required {RULES}"),
    ] {
        assert!(
            o.stderr.contains(needle),
            "PRODUCT: the refusal must name {needle:?}: {}",
            o.stderr
        );
    }
}

fn participant_is(o: &Out, who: &Worker, session: &str, version: &str) -> bool {
    if !o.ok {
        return false;
    }
    let room = o.json()["room"].as_str().unwrap_or_default().to_owned();
    let session = support::own_public_participant(who, &room, session);
    o.ok && o.json()["participants"].as_array().is_some_and(|ps| {
        ps.iter()
            .any(|p| p["author"] == who.b32() && p["session"] == session && p["version"] == version)
    })
}

fn claims_by(w: &Worker, reader: &Worker, r: &str) -> usize {
    let o = reader.vox(None, &["room", "read", r, "--json"]);
    assert!(o.ok, "PRODUCT: `vox room read --json` failed: {o:?}");
    o.ndjson()
        .iter()
        .filter(|x| x["author"] == w.b32() && x["envelope"]["type"] == "claim")
        .count()
}

#[test]
#[ignore = "on-demand proof with two networked nodes and production Argon2id; run in release"]
fn claims_use_their_rules_and_keep_the_v0430_package_stamp() {
    watchdog::arm();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("APPARATUS: cannot build the runtime: {e}"));
    let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("APPARATUS: tempdir: {e}"));
    let room = rt.block_on(support::room(tmp.path(), &["alice", "bob"]));
    let (alice, bob) = (&room.workers[0], &room.workers[1]);
    let r = room.id.as_str();

    // A harness's sending session must be registered before it can post (RA-3).
    // Stage through the same public hook used by the harness, with no real wake endpoint.
    // Registration is a precondition here; this journey measures claim-rules recovery.
    for (worker, session) in [(alice, "a1"), (bob, "b1")] {
        let hook = worker.vox(
            None,
            &[
                "agent",
                "hook",
                "--node",
                "default",
                "--room",
                r,
                "--format",
                "text",
                "--session",
                session,
            ],
        );
        let doctor = worker.vox(None, &["agent", "doctor", "--node", "default", "--json"]);
        let report: serde_json::Value = serde_json::from_str(&doctor.stdout).unwrap_or_else(|_| {
            panic!("APPARATUS: session staging report unavailable: {doctor:?}")
        });
        assert!(
            hook.ok && report["checks"].as_array().is_some_and(|checks| checks
                .iter()
                .any(|check| check["check"] == format!("session {session}"))),
            "APPARATUS: sending session {session} was not registered; hook={hook:?}; doctor={doctor:?}"
        );
    }

    // ---- (1) unknown: explicit incompatible public protocol evidence ----
    let old_claim = serde_json::json!({
        "v": 1, "type": "claim", "from": "b-old", "body": "claiming old-work",
        "data": { "resource": "old-work", "claims": "banana" }
    })
    .to_string();
    rt.block_on(post_raw(bob, room.cid, &old_claim));
    let seen = until(
        alice,
        None,
        "the unstamped claim to reach alice",
        &["room", "read", r, "--json"],
        |o: &Out| {
            o.ok && o.ndjson().iter().any(|x| {
                x["envelope"]["type"] == "claim" && x["envelope"]["data"]["claims"] == "banana"
            })
        },
    );
    let unstamped = seen
        .ndjson()
        .iter()
        .filter(|x| {
            x["author"] == bob.b32()
                && x["envelope"]["type"] == "claim"
                && x["envelope"]["data"]["claims"] == "banana"
        })
        .count();
    eprintln!("[receipt] unstamped claims from bob that reached alice: {unstamped}");
    assert_eq!(
        unstamped, 1,
        "PRODUCT: exactly bob's unstamped claim must reach alice, and `vox room read --json` \
         shows {unstamped}"
    );
    eprintln!(
        "[receipt] alice's own claims before her first: {}",
        claims_by(alice, alice, r)
    );
    assert_eq!(
        claims_by(alice, alice, r),
        0,
        "PRODUCT: alice has never claimed, and `vox room read --json` shows a claim by her"
    );
    let o = alice.vox(Some("a1"), &["room", "claim", r, "new-work"]);
    refused_naming(&o, bob, &announced("banana", false));
    assert_eq!(
        claims_by(alice, alice, r),
        0,
        "PRODUCT: a refused claim must never be posted"
    );

    // ---- (3) post --work, board --json and the drain hook all refuse ----
    let o = alice.vox_in(
        Some("a1"),
        &[
            "room",
            "post",
            r,
            "--type",
            "working",
            "--work",
            "gh:IOMachines/repo-to-cve#1237",
            "-",
        ],
        Some("starting"),
    );
    refused_naming(&o, bob, &announced("banana", false));
    let b = alice
        .vox(Some("a1"), &["room", "board", r, "--json"])
        .json();
    assert_eq!(
        b["coordination"], "refused",
        "PRODUCT: board --json must say refused: {b}"
    );
    let p = b["participants"]
        .as_array()
        .and_then(|ps| ps.iter().find(|p| p["author"] == bob.b32()))
        .unwrap_or_else(|| panic!("PRODUCT: board --json has no participants row for bob: {b}"));
    assert_eq!(
        p["stamp"], "unknown",
        "PRODUCT: board --json must preserve the author's unknown protocol: {b}"
    );
    let hook = alice.vox(
        Some("a1"),
        &[
            "agent",
            "hook",
            "--node",
            "default",
            "--room",
            r,
            "--format",
            "text",
            "--session",
            "a1",
        ],
    );
    assert!(
        hook.stdout.contains("work coordination refused")
            && hook
                .stdout
                .contains(&format!("worker {} session", bob.name)),
        "PRODUCT: the drain hook must say it plainly: {hook:?}"
    );

    // ---- (4) conversation survives ----
    let o = alice.vox(
        Some("a1"),
        &["room", "post", r, "who is still on the old vox?"],
    );
    assert!(
        o.ok,
        "PRODUCT: plain conversation was refused while coordination is: {o:?}"
    );
    // **And structured conversation**: a reply addressed to a member, urgent, is still
    // conversation — only `--work` takes part in coordination. A refusal that reached
    // every structured post stayed green while this checked only the plain form.
    let re = alice
        .vox(None, &["room", "read", r, "--json"])
        .ndjson()
        .last()
        .and_then(|x| x["entry_hash"].as_str().map(str::to_owned))
        .expect("APPARATUS: alice's own read shows no row to reply to");
    let o = alice.vox(
        Some("a1"),
        &[
            "room",
            "post",
            r,
            "--type",
            "say",
            "--to",
            "bob",
            "--urgent",
            "--re",
            &re,
            "please upgrade your vox",
        ],
    );
    assert!(
        o.ok,
        "PRODUCT: a structured non-work post (`--type say --to --urgent --re`) was refused \
         while coordination is: {o:?}"
    );

    // ---- (2) unknown, then different ----
    let other = another_rules_number();
    for (stamp, named) in [
        ("banana".to_owned(), announced("banana", false)),
        (other.clone(), announced(&other, true)),
    ] {
        let hello = serde_json::json!({
            "v": 1, "type": "hello", "from": "b-foreign", "body": "a foreign worker",
            "data": { "claims": &stamp, "op": format!("op-foreign-{}", stamp.replace('.', "-")) }
        })
        .to_string();
        rt.block_on(post_raw(bob, room.cid, &hello));
        let o = until(
            alice,
            Some("a1"),
            "alice to see the foreign stamp",
            &["room", "claim", r, "new-work"],
            |o: &Out| o.code == Some(3) && o.stderr.contains(&named),
        );
        refused_naming(&o, bob, &named);
    }

    // ---- (5) recovery: the stale worker runs the current binary ----
    let o = bob.vox(Some("b1"), &["room", "claim", r, "bob-work"]);
    assert!(
        o.ok && o.stdout.contains("you hold bob-work"),
        "PRODUCT: a current worker among current workers coordinates: {o:?}"
    );
    let o = until(
        alice,
        Some("a1"),
        "coordination to resume for alice",
        &["room", "claim", r, "new-work"],
        |o: &Out| o.ok,
    );
    assert!(
        o.stdout.contains("you hold new-work"),
        "PRODUCT: alice's claim after recovery must hold new-work: {o:?}"
    );
    let b = alice
        .vox(Some("a1"), &["room", "board", r, "--json"])
        .json();
    assert_eq!(
        b["coordination"], "ok",
        "PRODUCT: board --json must say ok once everyone is current: {b}"
    );

    // An existing session must refresh both its own and its author's latest stamp.
    // Alice's a1 is stale even though a-second most recently announced the current claim rules;
    // bob's b1 is current, but another session of his node most recently announced an old one.
    for (worker, reader, session, stamp) in [
        (alice, bob, "a1", other.as_str()),
        (alice, bob, "a-second", RULES),
        (bob, alice, "b-previous", other.as_str()),
    ] {
        let hello = serde_json::json!({
            "v": 1, "type": "hello", "from": session, "body": "a later announcement",
            "data": { "claims": stamp, "op": format!("op-later-{session}") }
        })
        .to_string();
        rt.block_on(post_raw(worker, room.cid, &hello));
        until(
            reader,
            None,
            "the peer board to show the superseding announcement",
            &["room", "board", r, "--json"],
            |o| participant_is(o, worker, session, stamp),
        );
    }
    let working = [
        "room",
        "post",
        r,
        "--type",
        "working",
        "--work",
        "gh:IOMachines/repo-to-cve#1237",
        "resuming work after an upgrade",
    ];
    let o = alice.vox(Some("a1"), &working);
    refused_naming(&o, bob, &announced(&other, true));
    // Even a refused verb announces its caller, without changing another worker's stamp.
    until(
        bob,
        None,
        "alice's existing a1 session to announce itself before refusal",
        &["room", "board", r, "--json"],
        |o| participant_is(o, alice, "a1", RULES),
    );
    let o = bob.vox(Some("b1"), &working);
    assert!(o.ok, "PRODUCT: bob's resumed work post was refused: {o:?}");
    // A working post does not count as a claim-rules announcement. Using a claim here would
    // conceal a missing hello, since the claim itself carries the current claim rules.
    until(
        alice,
        None,
        "bob's existing b1 session to replace his later foreign announcement",
        &["room", "board", r, "--json"],
        |o| participant_is(o, bob, "b1", RULES),
    );
    let o = alice.vox(Some("a1"), &["room", "claim", r, "resumed-work"]);
    assert!(
        o.ok && o.stdout.contains("you hold resumed-work"),
        "PRODUCT: current sessions must coordinate after refreshing their announcements: {o:?}"
    );

    // A bye supersedes a current hello too. Reusing b1 must make it visible again.
    let bye = serde_json::json!({
        "v": 1, "type": "bye", "from": "b1", "body": "leaving work"
    })
    .to_string();
    rt.block_on(post_raw(bob, room.cid, &bye));
    until(
        alice,
        None,
        "bob's bye to remove him from the participants",
        &["room", "board", r, "--json"],
        |o| {
            o.ok && o.json()["participants"].as_array().is_some_and(|ps| {
                ps.iter().all(|p| {
                    p["author"] != bob.b32()
                        || p["session"] != support::own_public_participant(bob, r, "b1")
                })
            })
        },
    );
    let o = bob.vox(Some("b1"), &working);
    assert!(o.ok, "PRODUCT: bob's return after bye was refused: {o:?}");
    until(
        alice,
        None,
        "bob's returning b1 session to announce itself after bye",
        &["room", "board", r, "--json"],
        |o| participant_is(o, bob, "b1", RULES),
    );

    // ---- (6) private reading never refreshes public protocol evidence ----
    let reader_public = support::introduce_public_participant(bob, r, "b-reader");
    let stale = serde_json::json!({
        "v": 1, "type": "hello", "from": reader_public, "body": "old public protocol",
        "data": { "claims": other.as_str(), "op": "op-reader-old" }
    })
    .to_string();
    rt.block_on(post_raw(bob, room.cid, &stale));
    until(
        alice,
        None,
        "the old public protocol",
        &["room", "board", r, "--json"],
        |o| participant_is(o, bob, "b-reader", &other),
    );
    let before_read = bob.vox(None, &["room", "board", r, "--json"]).json()["position"].clone();
    let hook = bob.vox(
        Some("b-reader"),
        &[
            "agent",
            "hook",
            "--node",
            "default",
            "--room",
            r,
            "--format",
            "text",
            "--session",
            "b-reader",
        ],
    );
    assert!(hook.ok, "PRODUCT: private reader hook failed: {hook:?}");
    let after_read = bob.vox(None, &["room", "board", r, "--json"]);
    assert!(
        after_read.ok
            && after_read.json()["position"] == before_read
            && participant_is(&after_read, bob, "b-reader", &other),
        "PRODUCT: a private hook published or refreshed public participation: {after_read:?}"
    );
    let silent = bob.vox(
        Some("b-silent"),
        &[
            "agent",
            "hook",
            "--node",
            "default",
            "--room",
            r,
            "--format",
            "text",
            "--session",
            "b-silent",
        ],
    );
    assert!(silent.ok, "PRODUCT: silent private hook failed: {silent:?}");
    let refused = alice.vox(Some("a1"), &["room", "claim", r, "reader-work"]);
    refused_naming(&refused, bob, &announced(&other, true));
    bob.vox(
        Some("b-reader"),
        &["room", "post", r, "public protocol recovery"],
    )
    .expect_ok("explicit public action heals the author's protocol evidence");
    until(
        alice,
        None,
        "public recovery",
        &["room", "board", r, "--json"],
        |o| participant_is(o, bob, "b-reader", RULES),
    );
    let recovered = alice.vox(Some("a1"), &["room", "claim", r, "reader-work"]);
    assert!(
        recovered.ok,
        "PRODUCT: explicit public protocol recovery did not permit coordination: {recovered:?}"
    );

    // Explicit claim rules win; the exact v0.4.30 package-only claim is retained.
    for (item, operation, stamp) in [
        (
            "other-rules-work",
            "claim-other-rules",
            Some(other.as_str()),
        ),
        ("legacy-work", "claim-legacy-0430", None),
    ] {
        // An explicit rules stamp takes precedence over the old package-only stamp.
        let mut data = serde_json::json!({"resource": item, "op": operation, "vox": "0.4.30"});
        if let Some(stamp) = stamp {
            data["claims"] = stamp.into();
        }
        let envelope = serde_json::json!({
            "v": 1, "type": "claim", "from": "legacy-session", "body": item, "data": data
        });
        rt.block_on(post_raw(bob, room.cid, &envelope.to_string()));
        let received = until(
            alice,
            None,
            "the signed claim to reach the reader",
            &["room", "read", &room.id, "--json"],
            |out: &Out| {
                out.ok
                    && out
                        .ndjson()
                        .iter()
                        .any(|row| row["envelope"]["data"]["op"] == operation)
            },
        );
        println!("reader received {operation}: {}", received.stdout);
    }

    let board = alice.vox(None, &["room", "board", &room.id, "--json"]);
    println!("claim-rules board: {board:?}");
    assert!(
        board.ok,
        "PRODUCT: the claim-rules board was refused: {board:?}"
    );
    let board = board.json();
    assert!(
        resource(&board, "other-rules-work").is_none()
            && board["violations"].as_array().is_some_and(|rows| rows
                .iter()
                .any(|row| row["outcome"]["other_version"] == "mismatched")),
        "PRODUCT: a claim under other claim rules must change nothing: {board}"
    );
    assert!(
        resource(&board, "legacy-work").is_some_and(|row| row["state"] == "held"
            && row["owner_session"] == support::own_public_participant(bob, r, "legacy-session")),
        "PRODUCT: the v0.4.30 package-stamped claim must remain held: {board}"
    );
}

#[test]
#[ignore = "on-demand proof with two networked nodes and production Argon2id; run in release"]
fn legacy_claim_retry_survives_package_stamp_change() {
    watchdog::arm();
    let prior = std::env::var("VOX_PRIOR_BINARY")
        .expect("APPARATUS: this upgrade journey requires VOX_PRIOR_BINARY naming the real prior rules-1 vox executable");
    assert_ne!(
        prior,
        support::VOX,
        "APPARATUS: prior writer must not be the candidate binary"
    );
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("APPARATUS: cannot build runtime");
    let tmp = support::diagnostic_tempdir();
    let mut room = rt.block_on(support::room_as(tmp.path(), &["alice", "bob"], &prior));
    let r = room.id.clone();
    let command = |worker: &Worker, source: &str, args: &[&str]| {
        let mut args = args.to_vec();
        args.extend(["--session", source]);
        worker.vox_env(None, &[("PI_SESSION_ID", "")], &args, None)
    };
    let mut originals = std::collections::BTreeMap::new();
    for resource in [
        "legacy-retry",
        "legacy-renew",
        "legacy-release",
        "legacy-work",
    ] {
        let op = format!("{resource}-original");
        let claim = command(
            &room.workers[0],
            "a1",
            &[
                "room", "claim", &r, resource, "--ttl", "600", "--op", &op, "--json",
            ],
        );
        claim.expect_ok("the prior binary authors a real legacy holding");
        originals.insert(resource.to_owned(), claim.json());
    }
    command(
        &room.workers[1],
        "b1",
        &["room", "claim", &r, "legacy-reserved", "--ttl", "600"],
    )
    .expect_ok("prior writer claims the handoff resource");
    command(
        &room.workers[1],
        "b1",
        &[
            "room",
            "handoff",
            &r,
            "legacy-reserved",
            "--to",
            &room.workers[0].b32(),
            "--to-session",
            "a1",
            "--ttl",
            "600",
        ],
    )
    .expect_ok("prior writer reserves work to the actual old source");
    let old_board = room.workers[0]
        .vox(None, &["room", "board", &r, "--json"])
        .json();
    let before = room.workers[0].vox(None, &["room", "read", &r, "--json"]);
    before.expect_ok("retain actual signed prior public entries");
    let old_rows = before.ndjson();
    assert!(
        old_rows.iter().any(|row| row["envelope"]["type"] == "claim"
            && row["envelope"]["from"] == "a1"
            && row["envelope"]["data"]["claims"] == "1"),
        "APPARATUS: the prior binary did not author a real SID-owned rules-1 claim: {before:?}"
    );
    let old_hashes: std::collections::BTreeSet<_> = old_rows
        .iter()
        .filter_map(|row| row["entry_hash"].as_str().map(str::to_owned))
        .collect();
    room.upgrade(support::VOX);
    let (alice, bob) = (&room.workers[0], &room.workers[1]);
    // A public action establishes the peer's current protocol; no private hook heals it.
    support::introduce_public_participant(bob, &r, "b1");
    let alice_public = support::introduce_public_participant(alice, &r, "a1");

    let retry = command(
        alice,
        "a1",
        &[
            "room",
            "claim",
            &r,
            "legacy-retry",
            "--ttl",
            "600",
            "--op",
            "legacy-retry-original",
            "--json",
        ],
    );
    retry.expect_ok("retry the actual prior operation without republishing its source");
    assert!(
        retry.json()["status"] == "already-posted"
            && retry.json()["entry_hash"] == originals["legacy-retry"]["entry_hash"],
        "PRODUCT: legacy retry changed its original operation identity: {retry:?}"
    );

    command(
        alice,
        "a1",
        &["room", "renew", &r, "legacy-renew", "--json"],
    )
    .expect_ok("renew adopts the actual prior holding");
    command(
        alice,
        "a1",
        &["room", "release", &r, "legacy-release", "--json"],
    )
    .expect_ok("release relinquishes the actual prior holding");
    command(
        alice,
        "a1",
        &[
            "room",
            "post",
            &r,
            "continuing prior work",
            "--type",
            "working",
            "--work",
            "legacy-work",
            "--json",
        ],
    )
    .expect_ok("work continuation adopts without changing the lease");
    command(
        alice,
        "a1",
        &["room", "claim", &r, "legacy-reserved", "--json"],
    )
    .expect_ok("the old exact handoff target continues under its handle");
    let board = until(
        bob,
        None,
        "the peer folds real legacy custody adoption",
        &["room", "board", &r, "--json"],
        |out| {
            out.ok
                && ["legacy-renew", "legacy-work", "legacy-reserved"]
                    .iter()
                    .all(|item| {
                        resource(&out.json(), item)
                            .is_some_and(|state| state["owner_session"] == alice_public)
                    })
                && resource(&out.json(), "legacy-release").is_none()
        },
    );
    let new_board = board.json();
    for item in ["legacy-renew", "legacy-work"] {
        let old = resource(&old_board, item).expect("APPARATUS: old holding missing");
        let new = resource(&new_board, item).expect("PRODUCT: adopted holding missing");
        for field in ["acquisition", "since_millis", "ttl_secs"] {
            assert_eq!(
                new[field], old[field],
                "PRODUCT: adoption changed {item}'s {field}"
            );
        }
        if item == "legacy-work" {
            assert_eq!(
                new["expires_millis"], old["expires_millis"],
                "PRODUCT: identity-only adoption extended or shortened the original lease"
            );
        }
    }
    let after = alice.vox(None, &["room", "read", &r, "--json"]);
    after.expect_ok("inspect the actual post-upgrade public stream");
    let rows = after.ndjson();
    assert_eq!(
        rows.iter()
            .filter(|row| row["envelope"]["data"]["op"] == "legacy-retry-original")
            .count(),
        1,
        "PRODUCT: retry appended another legacy operation: {after:?}"
    );
    assert!(
        rows.iter()
            .filter(|row| row["entry_hash"]
                .as_str()
                .is_some_and(|hash| !old_hashes.contains(hash)))
            .all(|row| row["envelope"]["from"] != "a1"
                && row["envelope"]["from"] != "b1"
                && row["envelope"]["data"].get("session").is_none()),
        "PRODUCT: a new public entry republished a private source after upgrade: {after:?}"
    );

    // A handle-owned acquisition is not eligible for the legacy cutover again.
    let held = resource(&new_board, "legacy-work").expect("PRODUCT: adopted work absent");
    let forged = serde_json::json!({
        "v":1, "type":"claim", "from":alice_public, "body":"invalid second adoption",
        "data":{"claims":RULES,"op":"reject-second-adoption","resource":"legacy-work",
            "adopt_acquisition":held["acquisition"]}
    });
    let mut client = rt
        .block_on(support::attach::paths_client(&alice.paths))
        .expect("APPARATUS: cannot connect the candidate's local IPC");
    let refused = rt.block_on(client.request(&vox_core::node::ipc::Request::Post {
        channel_id: room.cid,
        text: forged.to_string(),
        card: false,
    }));
    assert!(matches!(refused, Ok(vox_core::node::ipc::Frame::Ok)),
        "PRODUCT: the original locally owned witness could not reach canonical validation: {refused:?}");
    let rejected = alice.vox(None, &["room", "board", &r, "--json"]);
    rejected.expect_ok("read the canonical rejection of a second adoption");
    assert!(
        rejected.json()["violations"].as_array().is_some_and(|violations| violations.iter()
            .any(|violation| violation["type"] == "claim"
                && violation["outcome"]["invalid"].as_str().is_some_and(|reason| reason.contains("legacy acquisition"))))
            && resource(&rejected.json(), "legacy-work")
                .is_some_and(|state| state["owner_session"] == alice_public
                    && state["acquisition"] == held["acquisition"]
                    && state["expires_millis"] == held["expires_millis"]),
        "PRODUCT: a handle-owned acquisition was adopted again or lost its original lease: {rejected:?}"
    );
}
