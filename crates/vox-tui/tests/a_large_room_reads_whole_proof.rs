//! **Large rooms, Sessions and collections reach the CLI and the app whole**, through the shipped
//! binary. Each act below says what it drives.
//!
//! **Every red names its side** (V210-106). `PRODUCT:` quotes what a `vox` command did: a row
//! missing, shown twice, out of order or cut short is the product's. `APPARATUS:` is this harness
//! failing to run a process or a runtime.

#![cfg(unix)]

#[path = "support/room.rs"]
mod support;
#[path = "../../vox-core/tests/support/watchdog.rs"]
mod watchdog;

#[path = "support/optional_proof.rs"]
mod optional_proof;
#[cfg(feature = "optional-proofs")]
#[path = "support/pty_driver.rs"]
mod pty_driver;
optional_proof::not_run!(
    every_large_collection_reaches_the_cli_and_app,
    a_six_thousand_entry_room_opens_in_the_tui_in_order,
    a_seventy_member_room_opens_with_every_read_mark_and_trust,
    a_hundred_thousand_entry_session_opens_in_one_second_with_bounded_memory
);

#[cfg(feature = "optional-proofs")]
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[cfg(feature = "optional-proofs")]
use support::{until, Out, VOX};
use vox_core::node::ipc::{Frame, IpcClient, NodeSocket, Request};

/// The largest text a post may carry (`vox_core::node::content::MAX_TEXT_LEN`). A plain
/// `vox room post` stores its body as the row's text, so this row is exactly that size.
#[cfg(feature = "optional-proofs")]
const MAX_TEXT: usize = 64 * 1024;

/// The harness session id of alice's agent.
const SESSION: &str = "5b1d0c6e-7a2f-4e3b-8c9d-large-room-session";

/// A transport delay on the app's held connection must not leave its controls waiting for ever.
/// The daemon stays responsive to other connections: this specifically exercises the FFI's
/// total bound, beyond the core's daemon-liveness probe. The next request must open a new
/// connection, and the node must stay Ready (ADR-034 WT-1, WT-2, WT-5; #698).
#[test]
#[ignore = "real daemon and the app's 60-second request deadline; run in release on demand"]
fn an_app_request_times_out_and_reconnects_without_losing_its_node() {
    delayed_app_reply(AppReplyFault::ForegroundTimeout);
}

/// The listener shares the app's held connection: its request must release that mutex at the
/// same bound, so a subsequent button action can reconnect (ADR-034 WT-1/WT-2).
#[test]
#[ignore = "real daemon and the app listener's 60-second request deadline; run in release on demand"]
fn an_app_listener_times_out_and_releases_its_connection() {
    delayed_app_reply(AppReplyFault::BackgroundTimeout);
}

#[derive(Clone, Copy)]
enum AppReplyFault {
    ForegroundTimeout,
    BackgroundTimeout,
    Oversize,
    Unparseable,
    RequestState,
}

#[test]
#[ignore = "real daemons and the app client; CI runs in release"]
fn an_app_drops_unreadable_replies_and_the_daemon_refuses_an_oversize_history() {
    delayed_app_reply(AppReplyFault::Oversize);
    delayed_app_reply(AppReplyFault::Unparseable);
}

#[test]
#[ignore = "real daemon and an older Session page; CI runs in release"]
fn an_older_request_page_shows_its_later_resolution() {
    delayed_app_reply(AppReplyFault::RequestState);
}

/// A Session page carries visible activities whole, including results written much later and
/// a reply split across more than one real frame. Mutants: select raw records instead of
/// activity origins (empty newest page), or omit indexed pieces/outcomes (incomplete Details).
#[test]
#[ignore = "real daemon, completed tools and a multipart reply; CI runs in release"]
fn session_pages_show_complete_activities_after_late_results() {
    watchdog::arm();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("APPARATUS: runtime");
    let tmp = tempfile::tempdir().expect("APPARATUS: scratch profile");
    let room = rt.block_on(support::room(tmp.path(), &["alice", "bob"]));
    let alice = &room.workers[0];
    let node = alice.paths.account().nodes_on_disk()[0].clone();
    rt.block_on(async {
        let mut c = IpcClient::open_at(&NodeSocket::one_shot(
            alice.paths.account().socket(),
            node.clone(),
        ))
        .await
        .expect("PRODUCT: the running daemon did not answer");
        for kind in ["tool", "tool-done"] {
            for n in 0..220 {
                let body = serde_json::json!({"kind":kind,"ref":format!("tool-{n:03}"),
                    "tool":"Read","summary":format!("tool-{n:03}"),"input":format!("input-{n:03}"),
                    "output":format!("output-{n:03}"),"ok":true})
                .to_string();
                assert!(
                    matches!(
                        c.request(&Request::AppendSession {
                            channel_id: room.cid,
                            session_id: SESSION.to_owned(),
                            body
                        })
                        .await,
                        Ok(Frame::Appended { .. })
                    ),
                    "PRODUCT: the daemon refused {kind} {n}"
                );
            }
        }
    });
    let newest = alice.vox(
        None,
        &["room", "session", &room.id, SESSION, "--json", "--details"],
    );
    let shown = newest.ndjson();
    // One read shows the whole current turn (ADR-029 DR-1.1, 358505f2b): it follows older pages
    // until the turn's prompt or the Session's start. These 220 tools have no prompt, so the
    // read is every one of them, in order, each once, and none hidden behind its completion.
    let refs: Vec<&str> = shown.iter().filter_map(|v| v["ref"].as_str()).collect();
    let every: Vec<String> = (0..220).map(|n| format!("tool-{n:03}")).collect();
    assert!(newest.ok && shown.len() == every.len() && refs == every,
        "PRODUCT: the Session read lost its visible activities behind completion records: {newest:?}");
    for row in &shown {
        let reference = row["ref"]
            .as_str()
            .expect("PRODUCT: a tool line lost its reference");
        assert!(
            row["details"]
                .to_string()
                .contains(&reference.replace("tool-", "output-")),
            "PRODUCT: the CLI tool details lost its later result: {row}"
        );
    }
    let whole = (0..7)
        .map(|n| {
            format!(
                "PART-{n}:{}",
                char::from(b'a' + n).to_string().repeat(40 * 1024)
            )
        })
        .collect::<Vec<_>>();
    rt.block_on(async {
        let mut c = IpcClient::open_at(&NodeSocket::one_shot(
            alice.paths.account().socket(),
            node.clone(),
        ))
        .await
        .expect("PRODUCT: the running daemon did not answer");
        for (n, text) in whole.iter().enumerate() {
            let body =
                serde_json::json!({"kind":"reply","ref":"whole-reply","part":[n+1,7],"text":text})
                    .to_string();
            assert!(
                matches!(
                    c.request(&Request::AppendSession {
                        channel_id: room.cid,
                        session_id: SESSION.to_owned(),
                        body
                    })
                    .await,
                    Ok(Frame::Appended { .. })
                ),
                "PRODUCT: the daemon refused a multipart reply"
            );
        }
    });
    let client = rt
        .block_on(vox_ffi::VoxClient::open(
            alice.data.to_string_lossy().into_owned(),
        ))
        .expect("PRODUCT: the app could not open its daemon");
    let pass = vox_ffi::Passphrase::new(support::ID_PASS.as_bytes().to_vec())
        .expect("APPARATUS: passphrase");
    rt.block_on(client.attach(node.as_str().to_owned(), Some(pass)))
        .expect("PRODUCT: the app could not attach");
    let mut page = rt
        .block_on(client.session_read(room.id.clone(), alice.b32(), SESSION.to_owned()))
        .expect("PRODUCT: the app could not open the multipart activity");
    assert!(page.entries.len() == 1 && page.entries[0].details.contains(&whole.concat()),
        "PRODUCT: the app split or cut the newest activity's complete Details ({} entries, {} detail bytes)",
        page.entries.len(),page.entries.first().map_or(0,|e|e.details.len()));
    assert_eq!(
        page.older, 220,
        "PRODUCT: the app's older count included hidden records or split parts"
    );
    let mut tools = std::collections::BTreeSet::new();
    while let Some(before) = page.before {
        page = rt
            .block_on(client.session_read_older(
                room.id.clone(),
                alice.b32(),
                SESSION.to_owned(),
                before,
            ))
            .expect("PRODUCT: the app could not read the older activities");
        assert!(
            !page.entries.is_empty(),
            "PRODUCT: an older Session page was empty"
        );
        for entry in &page.entries {
            let reference = entry
                .line
                .split_whitespace()
                .nth(1)
                .expect("PRODUCT: a tool line lost its name");
            assert!(
                entry
                    .details
                    .contains(&reference.replace("tool-", "input-"))
                    && entry
                        .details
                        .contains(&reference.replace("tool-", "output-")),
                "PRODUCT: the app's tool Details lost input or later output: {}",
                entry.line
            );
            assert!(
                tools.insert(reference.to_owned()),
                "PRODUCT: the app showed {reference} twice"
            );
        }
    }
    assert_eq!(tools.len(), 220, "PRODUCT: the app lost older activities");
    rt.block_on(client.close());
    eprintln!("[proof] newest CLI page showed completed tools; app Details joined 7 parts across the real frame bound and all 220 older tools retained their later results");
}

/// A complete Sessions list can cross many frames; one Session name can itself cross a frame.
/// The large name comes from the real hook's transcript, through daemon registration and retained
/// room metadata, then is read through both shipped clients. Mutants: unpage Sessions, or cut a
/// metadata field to one record (red PRODUCT on the complete-list/name assertion).
#[test]
#[ignore = "real daemon, 2000 Sessions and a hook with a 300 KiB name; CI runs in release"]
fn a_large_sessions_list_and_a_hook_name_arrive_whole() {
    watchdog::arm();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("APPARATUS: runtime");
    let tmp = tempfile::tempdir().expect("APPARATUS: scratch profile");
    let room = rt.block_on(support::room(tmp.path(), &["alice", "bob"]));
    let alice = &room.workers[0];
    let node = alice.paths.account().nodes_on_disk()[0].clone();
    rt.block_on(async {
        let mut c = IpcClient::open_at(&NodeSocket::one_shot(
            alice.paths.account().socket(),
            node.clone(),
        ))
        .await
        .expect("PRODUCT: the running daemon did not answer");
        for n in 0..2000 {
            let text = serde_json::json!({"v":1,"type":"session","from":format!("session-{n:04}"),
                "body":"","at":{"session_name":format!("Session {n:04} {}","n".repeat(200))},
                "data":{"session":{"harness":"proof harness"}}})
            .to_string();
            assert!(
                matches!(
                    c.request(&Request::Post {
                        channel_id: room.cid,
                        text,
                        card: false
                    })
                    .await,
                    Ok(Frame::Ok)
                ),
                "PRODUCT: the daemon refused Session {n}"
            );
        }
        // A peer can send another opening between the parts of a large one. The list must
        // keep both at their opening positions, regardless of which metadata finishes first.
        let first = serde_json::json!({"v":1,"type":"session","from":"interleaved-a",
            "at":{"session_name":"whole interleaved name"},"data":{"session":{"harness":"proof"}}})
        .to_string();
        let hash = vox_core::node::link::b32_encode(&vox_core::hash::sha256(first.as_bytes()));
        let middle = first.len() / 2;
        let part = |n, text: &str| {
            serde_json::json!({"v":1,"type":"session","body":text,
            "part":[n,2],"data":{"session_parts":hash}})
            .to_string()
        };
        let other = serde_json::json!({"v":1,"type":"session","from":"interleaved-b",
            "data":{"session":{"harness":"proof"}}})
        .to_string();
        for text in [part(1, &first[..middle]), other, part(2, &first[middle..])] {
            assert!(
                matches!(
                    c.request(&Request::Post {
                        channel_id: room.cid,
                        text,
                        card: false
                    })
                    .await,
                    Ok(Frame::Ok)
                ),
                "PRODUCT: the daemon refused interleaved Session metadata"
            );
        }
    });
    let name = format!("LONG-NAME-{}", "n".repeat(300 * 1024));
    let transcript = tmp.path().join("large-name.jsonl");
    // A Claude Code transcript is JSON lines, each ended by a newline; the title reader takes a
    // line only once it is ended (a line without one may still be being written).
    std::fs::write(
        &transcript,
        format!(
            "{}\n",
            serde_json::json!({"type":"custom-title","customTitle":name})
        ),
    )
    .expect("APPARATUS: transcript title");
    let payload = serde_json::json!({"session_id":SESSION,"hook_event_name":"UserPromptSubmit",
        "cwd":"/tmp","transcript_path":transcript,"prompt":"go"})
    .to_string();
    let hooked = alice.vox_env(
        None,
        &[("CLAUDE_CODE_ENTRYPOINT", "cli")],
        &["agent", "hook", "--node", node.as_str(), "--room", &room.id],
        Some(&payload),
    );
    assert!(
        hooked.ok && hooked.stderr.trim().is_empty(),
        "PRODUCT: the hook could not register its 300 KiB Session name: {hooked:?}"
    );
    // A listing answers at once from the Sessions this node has folded and says when that fold
    // is still behind the room (ADR-037 R4: "MUST answer the locally applied data"); the hook's
    // own Session opens in the background after its registration. So the first answer, right
    // after the hook, is either the whole list or says it is provisional; the whole list is then
    // read once the node has folded every Session: 2003 rows that no longer say provisional (a
    // provisional listing may hold a row whose name has not been folded yet).
    let first = alice.vox(None, &["room", "sessions", &room.id, "--json"]);
    assert!(
        first.ok
            && (first.ndjson().len() == 2003
                || first.stderr.contains("this listing is provisional")),
        "PRODUCT: the CLI listed {} of 2003 Sessions without saying the list is provisional: {}",
        first.ndjson().len(),
        first.stderr
    );
    let cli = support::until(
        alice,
        None,
        "the CLI to list all 2003 Sessions, no longer provisional",
        &["room", "sessions", &room.id, "--json"],
        |out| {
            !out.ok
                || (out.ndjson().len() == 2003
                    && !out.stderr.contains("this listing is provisional"))
        },
    );
    let sessions = cli.ndjson();
    assert!(
        cli.ok && sessions.len() == 2003,
        "PRODUCT: the CLI listed {} of 2003 Sessions: {}",
        sessions.len(),
        cli.stderr
    );
    let wanted: std::collections::BTreeSet<String> = (0..2000)
        .map(|n| format!("session-{n:04}"))
        .chain(
            ["interleaved-a", "interleaved-b", SESSION]
                .into_iter()
                .map(str::to_owned),
        )
        .collect();
    let ids: std::collections::BTreeSet<String> = sessions
        .iter()
        .filter_map(|s| s["id"].as_str().map(str::to_owned))
        .collect();
    assert_eq!(ids, wanted, "PRODUCT: the CLI duplicated or lost a Session");
    let order: Vec<_> = sessions.iter().filter_map(|s| s["id"].as_str()).collect();
    assert_eq!(
        &order[2000..],
        &["interleaved-a", "interleaved-b", SESSION],
        "PRODUCT: the CLI ordered fragmented metadata by completion instead of opening"
    );
    assert!(
        sessions
            .iter()
            .any(|s| s["id"] == SESSION && s["name"] == name),
        "PRODUCT: the CLI cut or omitted the hook's 300 KiB name"
    );
    let client = rt
        .block_on(vox_ffi::VoxClient::open(
            alice.data.to_string_lossy().into_owned(),
        ))
        .expect("PRODUCT: the app could not open its daemon");
    let pass = vox_ffi::Passphrase::new(support::ID_PASS.as_bytes().to_vec())
        .expect("APPARATUS: passphrase");
    rt.block_on(client.attach(node.as_str().to_owned(), Some(pass)))
        .expect("PRODUCT: the app could not attach");
    // Follow the public metadata continuation; the apparatus retains the rows only
    // for the existing whole-history identity/order assertions below.
    let listed = rt.block_on(async {
        let mut listed = Vec::new();
        let mut after = None;
        loop {
            let page = client
                .sessions_page(room.id.clone(), after)
                .await
                .expect("PRODUCT: the app could not list the Sessions");
            listed.extend(page.sessions);
            let Some(next) = page.next else { break };
            after = Some(next);
        }
        listed
    });
    assert_eq!(
        listed.len(),
        2003,
        "PRODUCT: the app did not receive all Sessions"
    );
    let app_ids: std::collections::BTreeSet<_> =
        listed.iter().map(|s| s.session_id.clone()).collect();
    assert_eq!(
        app_ids, wanted,
        "PRODUCT: the app duplicated or lost a Session"
    );
    let order: Vec<_> = listed.iter().map(|s| s.session_id.as_str()).collect();
    assert_eq!(
        &order[2000..],
        &["interleaved-a", "interleaved-b", SESSION],
        "PRODUCT: the app ordered fragmented metadata by completion instead of opening"
    );
    assert!(
        listed
            .iter()
            .any(|s| s.session_id == SESSION && s.name.as_deref() == Some(name.as_str())),
        "PRODUCT: the app cut or omitted the hook's 300 KiB name"
    );
    assert!(
        rt.block_on(
            client.create_room(
                "after-large-sessions".into(),
                vox_ffi::Passphrase::new(b"room passphrase".to_vec())
                    .expect("APPARATUS: room passphrase")
            )
        )
        .is_ok(),
        "PRODUCT: the app's next call failed after listing Sessions"
    );
    let posted = alice.vox(
        Some(SESSION),
        &["room", "post", &room.id, "message after large name"],
    );
    assert!(
        posted.ok,
        "PRODUCT: repeating the large Session name made an ordinary message fail: {posted:?}"
    );
    rt.block_on(client.close());
    eprintln!("[proof] CLI and app listed all 2003 Sessions; the real hook's {}-byte name arrived whole and subsequent room creation/post succeeded",name.len());
}

fn delayed_app_reply(fault: AppReplyFault) {
    let background = matches!(fault, AppReplyFault::BackgroundTimeout);
    let timeout = matches!(
        fault,
        AppReplyFault::ForegroundTimeout | AppReplyFault::BackgroundTimeout
    );
    use std::io::{Read as _, Write as _};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;

    watchdog::arm();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("APPARATUS: runtime");
    let tmp = tempfile::tempdir().expect("APPARATUS: scratch profile");
    // The shared journey proves readability by exchanging rows, so it needs two members.
    let room = rt.block_on(support::room(tmp.path(), &["alice", "bob"]));
    let alice = &room.workers[0];
    let node = alice.paths.account().nodes_on_disk()[0].clone();
    if matches!(fault, AppReplyFault::Oversize | AppReplyFault::RequestState) {
        let before = rt.block_on(async {
            let mut c = IpcClient::open_at(&NodeSocket::one_shot(alice.paths.account().socket(),node.clone())).await
                .expect("PRODUCT: the running daemon did not answer");
            let approval=serde_json::json!({"kind":"approval","ref":"older-request","tool":"Read","summary":"old request","answerable":true}).to_string();
            assert!(matches!(c.request(&Request::AppendSession{channel_id:room.cid,session_id:SESSION.to_owned(),body:approval}).await,Ok(Frame::Appended{..})),
                "PRODUCT: the older approval could not be recorded");
            let mut first=None;
            for n in 0..400 {
                let body=serde_json::json!({"kind":"reply","seq":n,"text":"x".repeat(1024)}).to_string();
                match c.request(&Request::AppendSession { channel_id:room.cid,session_id:SESSION.to_owned(),body }).await {
                    Ok(Frame::Appended { entry }) => { first.get_or_insert(entry); },
                    other => panic!("PRODUCT: the daemon refused a Session entry: {other:?}"),
                }
            }
            let resolved=serde_json::json!({"kind":"resolved","ref":"older-request","of":"approval","outcome":"allowed","by":"terminal"}).to_string();
            assert!(matches!(c.request(&Request::AppendSession{channel_id:room.cid,session_id:SESSION.to_owned(),body:resolved}).await,Ok(Frame::Appended{..})),
                "PRODUCT: the older approval could not be resolved");
            let answer=c.request(&Request::SessionEntries {channel_id:room.cid}).await;
            assert!(matches!(&answer,Ok(Frame::Error{reason}) if reason.contains("Session entries require SessionPage")),
                "PRODUCT: a legacy whole-history reply did not name the oversized request: {answer:?}");
            assert!(matches!(c.request(&Request::Ping).await,Ok(Frame::Ok)),
                "PRODUCT: the same connection failed after the oversized history was refused");
            vox_core::node::link::b32_encode(&first.expect("APPARATUS: first reply"))
        });
        if matches!(fault, AppReplyFault::RequestState) {
            let read = alice.vox(
                None,
                &[
                    "room", "session", &room.id, SESSION, "--before", &before, "--json",
                ],
            );
            assert!(
                read.ok
                    && read.ndjson().iter().any(|v| v["ref"] == "older-request"
                        && v["waiting"] == false
                        && v["line"].as_str().is_some_and(
                            |line| line.contains("answered in the terminal: approved")
                        )),
                "PRODUCT: an older Session page showed its resolved request as open: {read:?}"
            );
            return;
        }
    }
    // Only the app's connection is delayed. The independent CLI observations must
    // still reach the real daemon at its own account socket.
    let upstream = alice.paths.account().socket();
    let app_data = tmp.path().join("app");
    let socket = support::attach::account_socket(&app_data);
    std::fs::create_dir_all(socket.parent().expect("APPARATUS: app socket directory"))
        .expect("APPARATUS: create app transport directory");
    let listener = UnixListener::bind(&socket).expect("APPARATUS: bind delayed transport");
    let armed = Arc::new(AtomicBool::new(false));
    let delayed = Arc::new(AtomicBool::new(false));
    let release = Arc::new(AtomicBool::new(false));
    let connections = Arc::new(AtomicUsize::new(0));
    let proxy_connections = Arc::clone(&connections);
    // Let the one held reply go on panic too; no paused worker or daemon survives this proof.
    struct Release(Arc<AtomicBool>);
    impl Drop for Release {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    let _release = Release(Arc::clone(&release));
    let (arm_proxy, delayed_proxy, release_proxy) = (
        Arc::clone(&armed),
        Arc::clone(&delayed),
        Arc::clone(&release),
    );
    std::thread::spawn(move || {
        for accepted in listener.incoming() {
            let Ok(mut down) = accepted else { break };
            let connection = proxy_connections.fetch_add(1, Ordering::SeqCst) + 1;
            let Ok(mut up) = UnixStream::connect(&upstream) else {
                break;
            };
            let Ok(mut down_read) = down.try_clone() else {
                break;
            };
            let Ok(mut up_write) = up.try_clone() else {
                break;
            };
            std::thread::spawn(move || {
                let _ = std::io::copy(&mut down_read, &mut up_write);
                let _ = up_write.shutdown(std::net::Shutdown::Write);
            });
            let (armed, delayed, release) = (
                Arc::clone(&arm_proxy),
                Arc::clone(&delayed_proxy),
                Arc::clone(&release_proxy),
            );
            std::thread::spawn(move || {
                let mut bytes = [0; 8192];
                while let Ok(n) = up.read(&mut bytes) {
                    if n == 0 {
                        break;
                    }
                    // The first connection holds the daemon; the second holds the app's node.
                    // A subscribed event stream must keep delivering while its lookup is delayed.
                    if (!background || connection == 2) && armed.swap(false, Ordering::SeqCst) {
                        delayed.store(true, Ordering::SeqCst);
                        if !timeout {
                            let body = if matches!(fault, AppReplyFault::Oversize) {
                                vec![0; vox_core::node::ipc::MAX_FRAME + 1]
                            } else {
                                vec![0xff]
                            };
                            down.write_all(&(body.len() as u32).to_be_bytes())
                                .expect("APPARATUS: write bad reply header");
                            down.write_all(&body)
                                .expect("APPARATUS: write bad reply body");
                            break;
                        }
                        while !release.load(Ordering::SeqCst) {
                            std::thread::sleep(Duration::from_millis(20));
                        }
                    }
                    if down.write_all(&bytes[..n]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    let client = rt
        .block_on(vox_ffi::VoxClient::open(
            app_data.to_string_lossy().into_owned(),
        ))
        .expect("PRODUCT: the app could not connect to the running daemon");
    let pass = vox_ffi::Passphrase::new(support::ID_PASS.as_bytes().to_vec())
        .expect("APPARATUS: passphrase");
    rt.block_on(client.attach(node.as_str().to_owned(), Some(pass)))
        .expect("PRODUCT: the app could not attach its node");
    let (ended, from_listener) = std::sync::mpsc::channel();
    struct Listener(std::sync::mpsc::Sender<String>);
    #[async_trait::async_trait]
    impl vox_ffi::ClientListener for Listener {
        async fn on_message(&self, _: String, _: Vec<u8>, _: vox_ffi::RoomMessage) -> bool {
            true
        }
        async fn on_notice(&self, _: String) -> bool {
            true
        }
        async fn on_ended(&self, said: String) {
            let _ = self.0.send(said);
        }
        async fn on_detached(&self) {
            let _ = self
                .0
                .send("the daemon reported the node detached".to_owned());
        }
        async fn on_sessions(&self, _: String) -> bool {
            true
        }
    }
    if background {
        assert_eq!(
            connections.load(Ordering::SeqCst),
            2,
            "APPARATUS: held connection was not the second connection"
        );
        rt.block_on(client.subscribe(Arc::new(Listener(ended))))
            .expect("PRODUCT: the app could not subscribe");
    }
    armed.store(true, Ordering::SeqCst);
    let began = Instant::now();
    let reason = if background {
        let posted = alice.vox(
            None,
            &["room", "post", &room.id, "an app listener receives this"],
        );
        assert!(
            posted.ok,
            "PRODUCT: the post for the app listener failed: {posted:?}"
        );
        from_listener.recv_timeout(Duration::from_secs(65)).expect(
            "PRODUCT: the app listener kept its shared connection beyond its 60-second bound",
        )
    } else {
        let answer = rt.block_on(async {
            tokio::time::timeout(
                Duration::from_secs(65),
                client.sessions_page(room.id.clone(), None),
            )
            .await
        });
        let answer =
            answer.expect("PRODUCT: the app's request still waits after its 60-second bound");
        answer
            .expect_err("PRODUCT: the app answered before the delayed reply arrived")
            .to_string()
    };
    assert!(
        delayed.load(Ordering::SeqCst),
        "APPARATUS: no app reply was delayed"
    );
    assert!(
        !timeout || reason.contains("60 seconds"),
        "PRODUCT: the app's deadline said: {reason}"
    );
    release.store(true, Ordering::SeqCst);
    let next = rt.block_on(client.sessions_page(room.id.clone(), None));
    assert!(
        next.is_ok(),
        "PRODUCT: the app's next request could not reconnect: {next:?}"
    );
    let state = alice.vox(None, &["status", "--json"]);
    assert!(
        state.ok,
        "PRODUCT: the node was not Ready after the app reconnected: {state:?}"
    );
    let nodes = alice.vox(None, &["node", "list"]);
    assert!(
        nodes.ok
            && nodes
                .stdout
                .lines()
                .any(|l| l.contains(node.as_str()) && l.contains("Ready") && !l.contains("Locked")),
        "PRODUCT: the app's node did not stay Ready: {nodes:?}"
    );
    rt.block_on(client.close());
    eprintln!("[proof] delayed app reply ended in {reason} after {:?}; the next call succeeded and the node stayed Ready", began.elapsed());
}

/// ADR-034 FR-6: a separate app-client process measures its own RSS, without counting the
/// staging apparatus. This optional proof blocks nothing and is never a release gate.
#[cfg(feature = "optional-proofs")]
#[test]
#[ignore = "OPTIONAL: 100000 signed Session entries; run only on demand"]
fn a_hundred_thousand_entry_session_opens_in_one_second_with_bounded_memory() {
    watchdog::arm();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("APPARATUS: runtime");
    let rss = |pid: u32| -> u64 {
        let out = Command::new("ps")
            .args(["-o", "rss=", "-p", &pid.to_string()])
            .output()
            .expect("APPARATUS: cannot measure resident memory with ps");
        assert!(
            out.status.success(),
            "APPARATUS: ps could not read process {pid}"
        );
        String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse::<u64>()
            .expect("APPARATUS: ps did not print resident KiB")
    };
    if let Ok(data) = std::env::var("VOX_PROOF_SCALE_CLIENT_DATA") {
        let room = std::env::var("VOX_PROOF_SCALE_ROOM").expect("APPARATUS: room");
        let node = std::env::var("VOX_PROOF_SCALE_NODE").expect("APPARATUS: node");
        let fingerprint =
            std::env::var("VOX_PROOF_SCALE_FINGERPRINT").expect("APPARATUS: fingerprint");
        let daemon = std::env::var("VOX_PROOF_SCALE_DAEMON")
            .expect("APPARATUS: daemon pid")
            .parse()
            .unwrap();
        let client = rt
            .block_on(vox_ffi::VoxClient::open(data))
            .expect("PRODUCT: app could not connect");
        let pass = vox_ffi::Passphrase::new(support::ID_PASS.as_bytes().to_vec()).unwrap();
        rt.block_on(client.attach(node, Some(pass)))
            .expect("PRODUCT: app could not attach");
        let began = Instant::now();
        let mut page = rt
            .block_on(client.session_read(room.clone(), fingerprint.clone(), SESSION.to_owned()))
            .expect("PRODUCT: the 100000-entry Session did not open");
        assert!(
            began.elapsed() < Duration::from_secs(1),
            "PRODUCT: the newest Session page took {:?}",
            began.elapsed()
        );
        assert!(
            page.entries
                .last()
                .is_some_and(|e| e.line.contains("SCALE-099999")),
            "PRODUCT: the Session did not open at its newest entry"
        );
        let mut shown = std::collections::VecDeque::new();
        let mut pages = 0;
        loop {
            let before = page.before.clone();
            shown.push_back(page);
            // A four-page viewport: each newly requested page replaces the farthest one.
            if shown.len() > 4 {
                shown.pop_front();
            }
            pages += 1;
            for (who, pid) in [("daemon", daemon), ("app client", std::process::id())] {
                let resident = rss(pid);
                assert!(
                    resident < 50 * 1024,
                    "PRODUCT: {who} used {resident} KiB resident at page {pages}, bound 50 MiB"
                );
            }
            let Some(before) = before else { break };
            let began = Instant::now();
            page = rt
                .block_on(client.session_read_older(
                    room.clone(),
                    fingerprint.clone(),
                    SESSION.to_owned(),
                    before,
                ))
                .expect("PRODUCT: an older Session page did not arrive");
            assert!(
                began.elapsed() < Duration::from_secs(1),
                "PRODUCT: older page {} took {:?}",
                pages + 1,
                began.elapsed()
            );
        }
        assert!(
            pages >= 500,
            "PRODUCT: the client loaded more than one bounded page at a time"
        );
        rt.block_on(client.close());
        eprintln!("[proof] 100000 entries: {pages} pages each under one second; daemon and app client each under 50 MiB resident");
        return;
    }
    let tmp = tempfile::tempdir().expect("APPARATUS: scratch profiles");
    let room = rt.block_on(support::room(tmp.path(), &["alice", "bob"]));
    let alice = &room.workers[0];
    let node = alice.paths.account().nodes_on_disk()[0].clone();
    rt.block_on(async {
        let mut c = IpcClient::open_at(&NodeSocket::one_shot(
            alice.paths.account().socket(),
            node.clone(),
        ))
        .await
        .expect("PRODUCT: the running daemon did not answer");
        for seq in 0..100000 {
            let body =
                serde_json::json!({"kind":"reply","seq":seq,"text":format!("SCALE-{seq:06}")})
                    .to_string();
            assert!(
                matches!(
                    c.request(&Request::AppendSession {
                        channel_id: room.cid,
                        session_id: SESSION.to_owned(),
                        body
                    })
                    .await,
                    Ok(Frame::Appended { .. })
                ),
                "PRODUCT: entry {seq} could not be recorded"
            );
        }
    });
    let mut command = Command::new(std::env::current_exe().expect("APPARATUS: proof executable"));
    command
        .args([
            "--ignored",
            "--exact",
            "a_hundred_thousand_entry_session_opens_in_one_second_with_bounded_memory",
            "--nocapture",
        ])
        .env("VOX_PROOF_SCALE_CLIENT_DATA", &alice.data)
        .env("VOX_PROOF_SCALE_ROOM", &room.id)
        .env("VOX_PROOF_SCALE_NODE", node.as_str())
        .env("VOX_PROOF_SCALE_FINGERPRINT", alice.b32())
        .env(
            "VOX_PROOF_SCALE_DAEMON",
            alice
                .daemon_pid()
                .expect("APPARATUS: daemon pid")
                .to_string(),
        )
        .env("VOX_DATA_DIR", &alice.data)
        .env("VOX_CONFIG_DIR", &alice.cfg);
    support::strip_harness_env(&mut command);
    let output = command
        .output()
        .expect("APPARATUS: start app-client process");
    if !output.status.success() {
        let report = format!(
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        if report.contains("PRODUCT:") || report.contains("APPARATUS:") {
            panic!("{report}");
        }
        panic!("APPARATUS: app-client proof process ended without a verdict: {report}");
    }
    eprintln!("{}", String::from_utf8_lossy(&output.stderr));
}

/// The collection verbs and the app client deliver every row, beyond one transport frame.
/// Mutants: return each collection unpaged, or truncate that collection to 200 rows. Each
/// variant must fail its own every-row assertion below; a later successful call is also checked.
#[cfg(feature = "optional-proofs")]
#[test]
#[ignore = "OPTIONAL: 64 MiB of unread messages and 1000 real service/decision operations"]
fn every_large_collection_reaches_the_cli_and_app() {
    watchdog::arm();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("APPARATUS: runtime");
    let tmp = tempfile::tempdir().expect("APPARATUS: scratch profiles");
    let room = rt.block_on(support::room(tmp.path(), &["alice", "bob"]));
    let (alice, bob) = (&room.workers[0], &room.workers[1]);
    let tags: Vec<String> = (0..1000)
        .map(|n| format!("paging-{n:04}-{}", "s".repeat(40)))
        .collect();
    let bodies: Vec<String> = (0..1000)
        .map(|n| {
            let head = format!("UNREAD-PAGE-{n:04} ");
            format!("{head}{}", "u".repeat(MAX_TEXT - head.len()))
        })
        .collect();
    let (app_alice, app_bob) = rt.block_on(async {
        let a = collection_app(alice).await;
        let b = collection_app(bob).await;
        (a, b)
    });
    rt.block_on(async {
        let mut client = collection_socket(alice).await;
        for (n, text) in bodies.iter().enumerate() {
            let reply = client
                .request(&Request::Post {
                    channel_id: room.cid,
                    text: text.clone(),
                    card: false,
                })
                .await;
            assert!(
                matches!(reply, Ok(Frame::Appended { .. })),
                "PRODUCT: posting unread row {n}: {reply:?}"
            );
        }
    });
    until(
        bob,
        None,
        "the last unread row arrives",
        &["room", "read", &room.id, "--json"],
        |out| out.ok && out.stdout.contains("UNREAD-PAGE-0999"),
    );
    let cli = bob.vox(None, &["room", "read", &room.id, "--unread", "--json"]);
    assert!(cli.ok, "PRODUCT: CLI unread collection failed: {cli:?}");
    let rows = cli.ndjson();
    let texts: Vec<_> = rows
        .iter()
        .filter_map(|r| r["text"].as_str())
        .filter(|t| t.starts_with("UNREAD-PAGE-"))
        .collect();
    assert!(
        texts == bodies.iter().map(String::as_str).collect::<Vec<_>>(),
        "PRODUCT: CLI unread lost, duplicated, reordered or cut a 64 KiB row ({} matching rows)",
        texts.len()
    );
    let app_rows = rt
        .block_on(app_bob.unread(room.id.clone()))
        .expect("PRODUCT: app unread failed");
    let texts: Vec<_> = app_rows
        .iter()
        .map(|r| r.text.as_str())
        .filter(|t| t.starts_with("UNREAD-PAGE-"))
        .collect();
    assert!(
        texts == bodies.iter().map(String::as_str).collect::<Vec<_>>(),
        "PRODUCT: app unread lost, duplicated, reordered or cut a 64 KiB row ({} matching rows)",
        texts.len()
    );
    bob.vox(None, &["status", "--json"])
        .expect_ok("CLI works after unread pages");
    rt.block_on(app_bob.rooms())
        .expect("PRODUCT: app next call failed after unread pages");
    eprintln!("[proof] CLI and app read all1000 unread64KiB rows");

    // A real endpoint supplies its SSH greeting immediately, so each service is detected by
    // the shipped daemon without slow probe timeouts or a service-kind test knob.
    rt.block_on(async {
        use tokio::io::AsyncWriteExt as _;
        let endpoint = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("APPARATUS: service listener");
        let local = endpoint
            .local_addr()
            .expect("APPARATUS: endpoint address")
            .to_string();
        let greet = tokio::spawn(async move {
            while let Ok((mut socket, _)) = endpoint.accept().await {
                let _ = socket.write_all(b"SSH-2.0-vox-proof\r\n").await;
            }
        });
        let mut client = collection_socket(alice).await;
        for tag in &tags {
            let reply = client
                .request(&Request::AddService {
                    channel_id: room.cid,
                    service_tag: tag.clone(),
                    local: local.clone(),
                    persist: true,
                })
                .await;
            assert!(
                matches!(reply, Ok(Frame::Ok)),
                "PRODUCT: share {tag}: {reply:?}"
            );
        }
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            let listed = collection_services(&app_bob, &room.id).await;
            if listed.len() >= tags.len() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "PRODUCT: only{} of1000 services reached the app",
                listed.len()
            );
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        let cli = bob.vox(None, &["service", "list", &room.id, "--json"]);
        assert!(cli.ok, "PRODUCT: CLI services failed: {cli:?}");
        let v = cli.json();
        let shared = v["shared"]
            .as_array()
            .expect("PRODUCT: CLI did not list shared services");
        for tag in &tags {
            assert_eq!(
                shared
                    .iter()
                    .filter(|s| s["readable"]
                        .as_str()
                        .is_some_and(|a| a.starts_with(&format!("{tag}."))))
                    .count(),
                1,
                "PRODUCT: CLI lost or repeated service {tag}"
            );
        }
        let shared = collection_services(&app_bob, &room.id).await;
        for tag in &tags {
            assert_eq!(
                shared
                    .iter()
                    .filter(|s| s.address.starts_with(&format!("{tag}.")))
                    .count(),
                1,
                "PRODUCT: app lost or repeated service {tag}"
            );
        }
        app_bob
            .rooms()
            .await
            .expect("PRODUCT: app next call failed after service pages");
        bob.vox(None, &["status", "--json"])
            .expect_ok("CLI works after service pages");
        eprintln!("[proof] CLI and app read all1000 services");
        // Stopping each real service writes one genuine decision event in the shipped node.
        for tag in &tags {
            let reply = client
                .request(&Request::RemoveService {
                    channel_id: room.cid,
                    service_tag: tag.clone(),
                })
                .await;
            assert!(
                matches!(reply, Ok(Frame::Ok)),
                "PRODUCT: stop shared service {tag}: {reply:?}"
            );
        }
        greet.abort();
    });
    let cli = alice.vox(None, &["decisions", "--json"]);
    assert!(cli.ok, "PRODUCT: CLI decisions failed: {cli:?}");
    let events = cli.ndjson();
    let app_events = rt
        .block_on(app_alice.decisions())
        .expect("PRODUCT: app decision collection failed");
    for tag in &tags {
        let needle = format!("stopped sharing {tag} in room");
        assert_eq!(
            events
                .iter()
                .filter(|e| e["why"].as_str().is_some_and(|w| w.contains(&needle)))
                .count(),
            1,
            "PRODUCT: CLI lost or repeated decision for {tag}"
        );
        assert_eq!(
            app_events
                .iter()
                .filter(|e| e.why.contains(&needle))
                .count(),
            1,
            "PRODUCT: app lost or repeated decision for {tag}"
        );
    }
    assert!(
        events
            .windows(2)
            .all(|w| w[0]["at_ms"].as_u64() >= w[1]["at_ms"].as_u64()),
        "PRODUCT: CLI decision record is not newest first"
    );
    assert!(
        app_events
            .windows(2)
            .all(|w| w[0].at_millis >= w[1].at_millis),
        "PRODUCT: app decision record is not newest first"
    );
    alice
        .vox(None, &["status", "--json"])
        .expect_ok("CLI works after decision pages");
    rt.block_on(app_alice.rooms())
        .expect("PRODUCT: app next call failed after decision pages");
    eprintln!("[proof] CLI and app read all1000 decisions; following calls work");
}

#[cfg(feature = "optional-proofs")]
async fn collection_socket(worker: &support::Worker) -> IpcClient {
    let node = worker.paths.account().nodes_on_disk()[0].clone();
    IpcClient::open_at(&NodeSocket::one_shot(worker.paths.account().socket(), node))
        .await
        .expect("PRODUCT: the running node did not answer its client")
}

#[cfg(feature = "optional-proofs")]
async fn collection_app(worker: &support::Worker) -> std::sync::Arc<vox_ffi::VoxClient> {
    let client = vox_ffi::VoxClient::open(worker.data.to_string_lossy().into_owned())
        .await
        .expect("PRODUCT: app could not open its daemon");
    let node = worker.paths.account().nodes_on_disk()[0].clone();
    let pass = vox_ffi::Passphrase::new(support::ID_PASS.as_bytes().to_vec())
        .expect("APPARATUS: passphrase");
    client
        .attach(node.as_str().to_owned(), Some(pass))
        .await
        .expect("PRODUCT: app could not attach");
    client
}

/// The TUI opens a room past one frame of Order and exposes every row in sequence.
/// Mutant: write Order with write_frame instead of write_reply; the PRODUCT assertion on
/// opening/reading every timeline row must fail, not a frame-length counter in the apparatus.
#[cfg(feature = "optional-proofs")]
#[test]
#[ignore = "OPTIONAL: real 6000-entry room and its terminal timeline"]
fn a_six_thousand_entry_room_opens_in_the_tui_in_order() {
    watchdog::arm();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("APPARATUS: runtime");
    let tmp = tempfile::tempdir().expect("APPARATUS: scratch profiles");
    let room = rt.block_on(support::room(tmp.path(), &["alice"]));
    let alice = &room.workers[0];
    rt.block_on(async {
        let mut client = collection_socket(alice).await;
        for n in 0..6000 {
            let reply = client
                .request(&Request::Post {
                    channel_id: room.cid,
                    text: format!("ORDER-PAGE-{n:04}"),
                    card: false,
                })
                .await;
            assert!(
                matches!(reply, Ok(Frame::Appended { .. })),
                "PRODUCT: post Order row {n}: {reply:?}"
            );
        }
    });
    let node = alice.paths.account().nodes_on_disk()[0].clone();
    let out = pty_driver::run(
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/pty/tui_long_room.py"),
        &[
            VOX,
            "PAGED-ORDER",
            alice.data.to_str().unwrap(),
            alice.cfg.to_str().unwrap(),
            "mission",
            "0",
            support::ID_PASS,
            support::ROOM_PASS,
            "order",
            node.as_str(),
        ],
    );
    assert!(
        out.has_verdict("PAGED-ORDER"),
        "APPARATUS: Order driver gave no verdict: {}",
        out.stderr
    );
    assert!(
        !out.stdout.contains("APPARATUS") && !out.stdout.contains("HUNG at"),
        "APPARATUS: Order driver could not finish: {}",
        out.stdout
    );
    assert!(
        out.code == Some(0) && out.stdout.contains("PAGED-ORDER PASS"),
        "PRODUCT: the real TUI did not show every Order row: {}",
        out.stdout
    );
}

/// Seventy real members fill the snapshot's quadratic read/trust lists. Their app client and
/// terminal must still show every member's read marks and trust. Mutant: send snapshot bytes
/// with write_frame rather than write_reply; the user-facing room/read/trust assertions fail.
#[cfg(feature = "optional-proofs")]
#[test]
#[ignore = "OPTIONAL: 70 shipped nodes, their full trust graph, read marks and terminal"]
fn a_seventy_member_room_opens_with_every_read_mark_and_trust() {
    watchdog::arm();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("APPARATUS: runtime");
    let tmp = tempfile::tempdir().expect("APPARATUS: scratch profiles");
    let data = tmp.path().join("data");
    let cfg = tmp.path().join("cfg");
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            support::reap_daemon(&self.0);
        }
    }
    let _cleanup = Cleanup(data.clone());
    let account =
        vox_core::node::paths::Account::of(Some(&data), Some(&cfg)).expect("APPARATUS: account");
    let names: Vec<String> = (0..70).map(|n| format!("member-{n:02}")).collect();
    let mut fingerprints = Vec::new();
    for name in &names {
        many_vox(&data, &cfg, name, &["node", "create", name], None)
            .expect_ok("create one of70 members");
        many_vox(
            &data,
            &cfg,
            name,
            &["node", "attach", name, "--listen", "127.0.0.1:0"],
            None,
        )
        .expect_ok("attach one of70 members");
        let id = many_vox(&data, &cfg, name, &["id"], None);
        id.expect_ok("read member fingerprint");
        fingerprints.push(
            vox_core::node::link::b32_decode(id.stdout.trim(), "member fingerprint")
                .expect("PRODUCT: member fingerprint was malformed"),
        );
    }
    many_vox(
        &data,
        &cfg,
        &names[0],
        &[
            "room",
            "create",
            "--name",
            "paging-members",
            "--passphrase-file",
            "-",
        ],
        Some(support::ROOM_PASS),
    )
    .expect_ok("create70-member room");
    let listed = many_vox(&data, &cfg, &names[0], &["room", "list"], None);
    listed.expect_ok("list70-member room");
    let room = listed
        .stdout
        .split_whitespace()
        .next()
        .expect("PRODUCT: created room not listed")
        .to_owned();
    let linked = many_vox(&data, &cfg, &names[0], &["room", "link", &room], None);
    linked.expect_ok("link70-member room");
    let link = linked.stdout.trim();
    for name in &names[1..] {
        many_vox(
            &data,
            &cfg,
            name,
            &["room", "join", link, "--passphrase-file", "-"],
            Some(support::ROOM_PASS),
        )
        .expect_ok("join one of70 members");
    }
    rt.block_on(async {
        let mut clients = Vec::new();
        for name in &names {
            clients.push(IpcClient::open_at(&NodeSocket::one_shot(account.socket(),
                vox_core::node::paths::NodeName::parse(name).expect("APPARATUS: node name"))).await
                .expect("PRODUCT: attached member did not answer"));
        }
        for (i,client) in clients.iter_mut().enumerate() {
            for (j,target) in fingerprints.iter().enumerate().filter(|(j,_)|*j!=i) {
                let reply = client.request(&Request::Trust { target:*target,petname:names[j].clone(),
                    identity_passphrase:zeroize::Zeroizing::new(String::new()),drive:false }).await;
                assert!(matches!(reply,Ok(Frame::Ok | Frame::TrustedKeyPending)), "PRODUCT: {} could not trust{}: {reply:?}",names[i],names[j]);
            }
        }
        let rooms = clients[0].rooms().await.expect("PRODUCT: creator's room list failed");
        let Frame::Rooms { rooms } = rooms else { panic!("PRODUCT: creator did not return rooms"); };
        let cid = rooms.first().expect("PRODUCT: creator lost its room").0;
        let room_id = vox_core::node::link::b32_encode(&cid);
        let mut posted = Vec::new();
        for n in 0..70 {
            let reply = clients[0].request(&Request::Post { channel_id:cid,text:format!("READ-MARK-{n:02}"),card:false }).await;
            let Ok(Frame::Appended { entry }) = reply else { panic!("PRODUCT: post read-mark row{n}: {reply:?}"); };
            posted.push(entry);
        }
        for (i,client) in clients.iter_mut().enumerate().skip(1) {
            let deadline = Instant::now()+Duration::from_secs(180);
            loop {
                let reply = client.request(&Request::RoomPage { channel_id:cid,before:None,limit:0 }).await;
                if matches!(&reply,Ok(Frame::RoomPage { rows,.. }) if rows.iter().any(|r|r.text=="READ-MARK-69")) { break; }
                assert!(Instant::now()<deadline,"PRODUCT: member{} never read the last row: {reply:?}",names[i]);
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            let reply = client.request(&Request::MarkRead { channel_id:cid,entries:posted.clone() }).await;
            assert!(matches!(reply,Ok(Frame::Ok)), "PRODUCT: member{} could not mark rows read: {reply:?}",names[i]);
        }
        let app = vox_ffi::VoxClient::open(data.to_string_lossy().into_owned()).await.expect("PRODUCT: app could not open70-member daemon");
        app.attach(names[0].clone(),Some(vox_ffi::Passphrase::new(Vec::new()).expect("APPARATUS: empty passphrase")))
            .await.expect("PRODUCT: app could not attach creator");
        let wanted: std::collections::BTreeSet<_> = names[1..].iter().cloned().collect();
        let deadline = Instant::now()+Duration::from_secs(180);
        loop {
            let marks = app.read_by(room_id.clone()).await.expect("PRODUCT: app could not open70-member room read marks");
            let complete = posted.iter().all(|id|marks.iter().any(|m|m.id==vox_core::node::link::b32_encode(id)
                && m.names.iter().cloned().collect::<std::collections::BTreeSet<_>>()==wanted));
            if complete { break; }
            assert!(Instant::now()<deadline,"PRODUCT: app lost one of70 rows'69 read marks ({} rows answered)",marks.len());
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        let roster = app.roster(room_id.clone()).await.expect("PRODUCT: app roster failed");
        assert_eq!(roster.len(),70,"PRODUCT: app lost a member in the70-member room");
        for (j,member) in fingerprints.iter().enumerate() {
            let said = app.join_said(room_id.clone(),vox_core::node::link::b32_encode(member)).await
                .expect("PRODUCT: app could not read who trusts a member");
            for (k,name) in names.iter().enumerate().skip(1).filter(|(k,_)|*k!=j) {
                assert!(said.contains(name),"PRODUCT: app lost member{k}'s trust of member{j}: {said}");
            }
        }
        app.rooms().await.expect("PRODUCT: app next call failed after large member snapshot");
        eprintln!("[proof] app showed70 members, every read mark and full trusted-by lists");
    });
    let out = pty_driver::run(
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/pty/tui_long_room.py"),
        &[
            VOX,
            "PAGED-MEMBERS",
            data.to_str().unwrap(),
            cfg.to_str().unwrap(),
            "paging-members",
            "0",
            "",
            support::ROOM_PASS,
            "members",
            &names[0],
        ],
    );
    assert!(
        out.has_verdict("PAGED-MEMBERS"),
        "APPARATUS: member driver gave no verdict: {}",
        out.stderr
    );
    assert!(
        !out.stdout.contains("APPARATUS") && !out.stdout.contains("HUNG at"),
        "APPARATUS: member driver did not finish: {}",
        out.stdout
    );
    assert!(
        out.code == Some(0) && out.stdout.contains("PAGED-MEMBERS PASS"),
        "PRODUCT: TUI70-member view failed: {}",
        out.stdout
    );
}

#[cfg(feature = "optional-proofs")]
fn many_vox(
    data: &std::path::Path,
    cfg: &std::path::Path,
    node: &str,
    args: &[&str],
    input: Option<&str>,
) -> Out {
    use std::io::Write as _;
    let mut command = Command::new(VOX);
    support::strip_harness_env(&mut command);
    command
        .args(args)
        .env("VOX_DATA_DIR", data)
        .env("VOX_CONFIG_DIR", cfg)
        .env("VOX_NODE", node)
        .env("VOX_IDENTITY_PASSPHRASE", "")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().expect("APPARATUS: start vox");
    if let Some(input) = input {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .expect("APPARATUS: write input");
    }
    drop(child.stdin.take());
    let out = child.wait_with_output().expect("APPARATUS: wait for vox");
    Out {
        ok: out.status.success(),
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        argv: format!("vox {} --node {node}", args.join(" ")),
    }
}

// Product-facing app pages: the proof may retain the returned rows to assert completeness.
#[cfg(feature = "optional-proofs")]
async fn collection_services(app: &vox_ffi::VoxClient, room: &str) -> Vec<vox_ffi::SharedService> {
    let mut rows = Vec::new();
    let mut after = None;
    let mut revision = None;
    loop {
        let page = app
            .services_page(room.to_owned(), after, revision)
            .await
            .expect("PRODUCT: app service page failed");
        rows.extend(page.shared);
        revision = Some(page.revision);
        match page.next {
            Some(next) => after = Some(next),
            None => return rows,
        }
    }
}
