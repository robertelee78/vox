//! ADR-057 H-19 (#1636) — **in the app a person sees the Sessions waiting on them, reads a
//! transcript, and approves, rejects, answers, prompts (a prompt beginning with "/" sent as typed)
//! and interrupts** (IO-1, IO-19; screens S4, S17 and S18 of `docs/design/ios-app-screens.md`):
//! one leg of the iPhone app's journey, driven through the app's screen, against the scratch
//! `vox daemon` of the chat leg (`chat.rs`), whose node runs the Sessions. The journey calls it
//! after H-8's leg (`asks.rs`), with the app on Rooms, where it leaves it; the leg opens the chat
//! leg's room, whose node the phone's node trusts as "studio".
//!
//! Staging, as H-17's and H-18's embedded journey stages it: the daemon's person gives the phone's
//! node drive (`vox trust drive`, as typed at a terminal) before any Session opens; Session A runs
//! through the daemon's real `vox agent hook` with Claude Code's own hook JSON (a prompt, a Bash
//! call with its output, more replies than one transcript page holds, then calls that ask
//! permission and are left waiting); Session B is a stand-in Claude Code in a pane of a scratch
//! tmux server (`support/claude_pane_standin.py`, the desktop drive proofs' apparatus). ADR-057
//! Amendment 2 (a) item 5 sets the boundary: approve, reject and answer through the real hook; a
//! typed prompt and an interrupt through the stand-in.
//!
//! What must hold, each a claim with its own assertion:
//!
//! 1. **The waiting Session is listed, marked as waiting on the person** (S17): its tab in the
//!    room's tab row reads "! studio · waiting on you", and the room's row in Rooms says "a Session
//!    needs you" with the `@!` mark.
//! 2. **The transcript shows the staged prompt and replies and pages back to the first step**
//!    (S18): Earlier entries, as often as offered, reaches the Session's opening with the turn's
//!    prompt and its first reply shown.
//! 3. **Approve reaches the hook**: the waiting `PermissionRequest` hook gives Claude Code `allow`,
//!    and the app says the session's node took it.
//! 4. **Reject reaches it** with the reason typed: the hook gives `deny` with that reason.
//! 5. **Answer delivers the typed answer**: a question answered in the person's own words, which
//!    the hook gives as the question's answer.
//! 6. **A typed prompt reaches the stand-in exactly as typed**, one beginning with "/" too: its
//!    pane is given that line alone, and the app says it was taken.
//! 7. **Interrupt reaches the stand-in**: its pane is given Esc alone.
//! 8. **A Session that ended refuses a prompt in the product's words**: after the stand-in's
//!    Session ends, a prompt sent from its screen is said refused, in the node's words, and the
//!    pane is given nothing.
//! 9. **An ended Session is read from Ended, read only**: once the tab row no longer lists Session
//!    B open, the same read offers Ended, and Session B opened from it shows its transcript and no
//!    prompt field.
//! 10. **A tool step's Details shows its whole output** (S18): the Bash call's step, at the
//!     Session's opening, folds to one line that says the output's first line ("Bash: ls →
//!     a.txt"); its own Details, opened, shows the output's second line, b.txt, too. The step is
//!     found by its folded line and its Details by that step's identifier: the turn's prompt has
//!     Details as well.
//! 11. **A request older than the newest page keeps its controls**: an approval left waiting, then
//!     more steps than a page holds after it; paged back to with Earlier entries, its card shows
//!     Approve, and Approve reaches the hook (`allow`), the app saying it was taken. The card and
//!     its buttons are one render: a card with no Approve is the app's.
//! 12. **The Ended menu stays in reach beside many tabs**: with five open Sessions' tabs, wider
//!     together than the screen, Ended (pinned beside the tab row with Open Sessions) is within
//!     the window, not scrolled past it. Read once the fifth tab is shown: tabs and menu are laid
//!     out in one render.
//! 13. **A pending recovery of older Session history can be cancelled, and a late poll does not
//!     undo it**: run after claim 3's Approve has reached its hook, at the Session's opening
//!     (Earlier entries back to it), with the author's daemon stopped (SIGSTOP, continued
//!     however the leg ends), Recover older Session history from author shows a status saying
//!     preparing, then pending, with Cancel saved activity recovery shown and enabled once it
//!     says pending (a preparing status has no saved request yet); Cancel says
//!     cancelled. The author then goes on and gives the Session a new prompt through its real
//!     hook; once the app shows that prompt (Latest entries, as a person taps it), the status
//!     still says cancelled and neither Resume nor Cancel is offered. One user outcome: a Cancel
//!     that is live while the recovery is pending, and a cancelled status that remains after the
//!     author returns and a new prompt arrives. Not a claim that every late-poll ordering was
//!     staged (the stopped author holds the network request, not the local status read), nor that
//!     the request was bound to the Session's first entry.
//!     Not measured when the stopped author's request never reaches pending (the
//!     staging, quoted): CANNOT MEASURE.
//! 14. **A middle Session the phone missed is recovered from the newest Current one**: run last,
//!     after every request above was answered (none is left waiting). The phone holds the
//!     author's Session A (open, its tab shown) and Session B (ended, in Ended). The phone is
//!     locked, so its node stops and the daemon shows it gone; the author, through the real hook,
//!     then opens and ends Session C and opens Session D (its Current one); the phone is
//!     unlocked and the daemon shows it connected again. Staging qualifies, as apparatus and
//!     never as the verdict: the author's own `vox room sessions` lists C ended and D open and
//!     its raw C holds the original prompt; the phone shows D's tab and D's prompt and A's tab,
//!     and its Ended lists B (held) and not C: a C the phone already lists is APPARATUS (the
//!     input is unsuitable), not a pass. Then, on D's screen, a person taps Recover older Session
//!     history from author (the app asks the author for what precedes D's first entry, naming
//!     that entry, not the author's oldest record the phone holds); the status is followed to
//!     complete (More, Paused and Unavailable are resumed once as a person does). One user
//!     outcome: Session C, never listed before, is listed in Ended and, opened from it, shows
//!     the author's exact original entry (the one tiny unsplit user entry its own raw read
//!     prints: entry hash, author, Session, body, qualified as apparatus; the app's row
//!     `entry-line-<hash>` and the prompt it reads; the app shows no author or time on the row)
//!     with no prompt field. Page Complete is not publication, and E's
//!     arrival is not either: after Complete the author opens and ends one more Session, E (new
//!     private Session activity), and C's absence is judged only from two Ended reads
//!     running that each list E and show no catching-up or refusal sentence under the tab row
//!     (the app's rendering of the node's `provisional`, which covers an unpublished fold, one
//!     behind the public revision or `private_generation`, dirty metadata and a running upgrade).
//!     A list that lacks E, or says it is catching up, is only waited on (CANNOT MEASURE at the
//!     bound). Gap: the sentence is one flag for the open and ended pages and refusals, read
//!     around the menu, not in one render with its items. The author's grants, the room and the
//!     clock are untouched.
//!
//! Attribution: the app ending, a refusal or a wrong value on its screen is PRODUCT. Session A's tab
//! not shown in staging is CANNOT MEASURE, and its message quotes what a person could read then:
//! the tab row's sentence (the node's refusal or catching-up words), the room screen's notes and
//! every label on the screen, and the daemon's own `vox room sessions --json`; then the daemon's
//! `vox status --json` row for the phone (connected, and what the daemon's key to it waits on), and
//! whether the phone still hears the room (a daemon post made then is shown) and a room screen
//! opened afresh shows the tab. All of it is read or done after the wait ended, so nothing is read
//! during it that the app's own reads do not. A wait the app
//! does not end within [`TIMEOUT`] with the app running is CANNOT MEASURE (ADR-018 §6), except
//! where the app's own screen shows the node held what was waited for (claim 1's tab, when the
//! request's own card is on the screen). A drive answered "retry when observation catches up" is
//! tapped again, as a person would, and still so at the bound is CANNOT MEASURE; an outcome the app
//! says is not known is CANNOT MEASURE. What a pane was given is read once a line typed into it
//! after the drive, as apparatus, has arrived (its input is read in order), with no clock. The
//! transcript may need the rounds H-17's proof takes (a Session step appended, and the app shown it,
//! before it looks again: IO-26), at most as many as recovering every line takes; a round's step
//! the app never shows is CANNOT MEASURE.
//!
//! NOT OBSERVED: a live Claude Code or OMP taking the answer and going on (an optional proof, ADR-018
//! §10 item 2); the tool results written into Session A's transcript after each answer are
//! apparatus that let the session's node settle the request. Not claims here, with no observation
//! free of a clock or staging without a knob: the screens clearing what they show when the node
//! stops (covered while it is), More open Sessions and history pages past the first (more
//! Sessions than a page holds) and the row scrolling back to the start of a page asked for, a
//! refused Session read said in the node's words, and Session catching-up words (the staging
//! cannot make the node refuse or catch up on demand); they rest on review and one-off runs of
//! the real app, reported with the story.
//!
//! Mutants, each run once, each red PRODUCT on its claim's assertion: (1) the tab leaves out the
//! waiting mark; (2) Earlier entries keeps none of the page it read; (3) Approve sends a rejection;
//! (4) Reject drops its reason; (5) the typed answer is not sent, the first option instead;
//! (6) a prompt beginning with "/" is sent without it; (7) Interrupt sends nothing but a prompt;
//! (8) a refusal is said as taken; (9) Ended lists no Session; (10) Details opened shows nothing;
//! (11) a request's controls only while the newest page is followed; (12) the menus back among
//! the scrolling tabs; (13) Cancel not superseding the old status poll (`historyObservation` kept
//! by Cancel), or Cancel disabled while polling (not yet run); (14) the app's Recover omitting
//! both Before and author in its `roomHistoryDemand` call (peer kept), so the node takes the
//! old default, the author's oldest record: the page completes before A and C is not listed in
//! Ended (not yet run).

use std::io::Write as _;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use super::chat::{full_id, Joined};
use super::{decision, hook_done, hook_event, hook_of, PhoneApp, Proc, StandIn, Tmux, TIMEOUT};

/// The turn's prompt, as the hook is given it.
const PROMPT: &str = "Write the beta notes, then tag it.";
/// More replies than one transcript page holds (128 entries).
const REPLIES: usize = 140;
/// Session A, through the real hook.
const SESSION: &str = "a17e5e55-0000-4aaa-8bbb-5e55fe55a17e";
/// Session B, of the stand-in.
const TYPED_INTO: &str = "b0b0b0b0-0000-4aaa-8bbb-5e55fe55b0b0";
/// Claim 14's Session C: the author's, opened and ended while the phone's node is stopped.
const MIDDLE: &str = "ca7e0001-0000-4aaa-8bbb-5e55fe55ca7e";
/// Session C's prompt, as the hook is given it.
const MIDDLE_PROMPT: &str = "Draft the middle migration plan.";
/// Claim 14's Session D: the author's Current one, opened after C ended, still while stopped.
const CURRENT: &str = "ca7e0002-0000-4aaa-8bbb-5e55fe55ca7e";
/// Session D's prompt.
const CURRENT_PROMPT: &str = "Review the newest migration plan.";
/// Claim 14's Session E: opened and ended by the author after the recovery's page completed.
const BARRIER: &str = "ca7e0003-0000-4aaa-8bbb-5e55fe55ca7e";
/// Session E's prompt.
const BARRIER_PROMPT: &str = "Close out the migration.";
/// The person's name for the daemon's node (the chat leg's).
const ALIAS: &str = "studio";
/// The author's new prompt, after the recovery was cancelled (claim 13's causal barrier).
const FRESH: &str = "Now write the release notes.";
/// More Sessions of the daemon's node, opened for claim 12's tabs.
const MORE: [&str; 4] = [
    "c0de0001-0000-4aaa-8bbb-5e55fe55c0de",
    "c0de0002-0000-4aaa-8bbb-5e55fe55c0de",
    "c0de0003-0000-4aaa-8bbb-5e55fe55c0de",
    "c0de0004-0000-4aaa-8bbb-5e55fe55c0de",
];

/// A process stopped with SIGSTOP, continued when this drops: however the leg ends, the author's
/// daemon is never left stopped.
struct Frozen(u32);

impl Frozen {
    fn stop(pid: u32) -> Self {
        let sent = std::process::Command::new("kill")
            .args(["-STOP", &pid.to_string()])
            .status()
            .expect("APPARATUS: could not run kill");
        assert!(sent.success(), "APPARATUS: kill -STOP {pid} failed: {sent}");
        Self(pid)
    }
}

impl Drop for Frozen {
    fn drop(&mut self) {
        let _ = std::process::Command::new("kill")
            .args(["-CONT", &self.0.to_string()])
            .status();
    }
}

/// The phase a history status label (`"pending: detail"`) opens with.
fn phase_of(label: &str) -> &str {
    label.split(':').next().unwrap_or_default()
}

/// `text` shown on the Session's newest page, as a person reads it: Latest entries is tapped when
/// it is offered (an older page is held). Not shown within [`TIMEOUT`] is CANNOT MEASURE.
fn until_on_newest(app: &mut PhoneApp, text: &str, step: &str) {
    let until = Instant::now() + TIMEOUT;
    loop {
        if app.ask(serde_json::json!({ "do": "labeled", "text": text, "within": 0 }))["ok"] == true
        {
            return;
        }
        if app.ask(serde_json::json!({ "do": "find", "id": "session-latest", "within": 0 }))["ok"]
            == true
        {
            app.tap("session-latest", &format!("{step} Latest entries"));
        }
        assert!(
            Instant::now() < until,
            "CANNOT MEASURE ({step}): the app never showed {text:?} within {}s",
            TIMEOUT.as_secs()
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// The leg. `app` shows Rooms, and is left there; `joined` is the chat leg's room; `phone_fp` is
/// the phone's node; `dir` holds the stand-in's files and the scratch tmux server's socket.
pub fn a_person_steers_a_session_from_the_phone(
    app: &mut PhoneApp,
    joined: &Joined,
    phone_fp: &str,
    dir: &Path,
) {
    use vox_core::node::ipc::{Frame, IpcClient, NodeSocket, Request};
    let d = &joined.daemon;
    let room = joined.room.as_str();
    let full = full_id(d, room);
    let tab_a = format!("session-tab-{}", &SESSION[..8]);
    let tab_b = format!("session-tab-{}", &TYPED_INTO[..8]);
    app.tap(&format!("room-{full}"), "the chat leg's room");
    app.see("composer-field", "the chat leg's room");

    // The daemon's person gives the phone drive before any Session opens.
    d.run(&["trust", "drive", phone_fp], "");

    // Session A opens through the real hook: the prompt, then a Bash call with its output.
    let work = dir.join("sessions-work");
    std::fs::create_dir_all(&work).expect("APPARATUS: the session's working directory");
    std::fs::write(work.join(format!("{SESSION}.jsonl")), "").expect("APPARATUS: its transcript");
    let hook = |event: &str, extra: serde_json::Value| {
        hook_done(d, "default", room, &work, SESSION, event, extra)
    };
    hook("UserPromptSubmit", serde_json::json!({ "prompt": PROMPT }));
    let ls = serde_json::json!({ "command": "ls", "description": "List the files" });
    hook(
        "PreToolUse",
        serde_json::json!({ "tool_name": "Bash", "tool_input": ls, "tool_use_id": "toolu_L" }),
    );
    hook(
        "PostToolUse",
        serde_json::json!({
            "tool_name": "Bash", "tool_input": ls, "tool_use_id": "toolu_L",
            "tool_response": { "stdout": "a.txt\nb.txt\n", "stderr": "", "interrupted": false },
        }),
    );
    // The phone holds the Session's key before the rest is written: its tab shows, and its
    // transcript shows the prompt. Not shown, the give-up quotes what was there to read.
    let shown = app.ask(serde_json::json!({ "do": "find", "id": tab_a,
        "within": TIMEOUT.as_secs_f64() }));
    if shown["ok"] != true {
        assert!(
            shown["state"] != 1,
            "PRODUCT (staging: Session A's tab): the app ended while the proof waited for it"
        );
        panic!(
            "CANNOT MEASURE (staging: Session A's tab): the app, running, did not show Session \
             A's tab within {}s. {}",
            TIMEOUT.as_secs(),
            what_was_said(app, d, "default", room, &full, phone_fp, &tab_a)
        );
    }
    app.tap(&tab_a, "staging: Session A's tab");
    let held = app.ask(serde_json::json!({ "do": "labeled", "text": PROMPT,
        "within": TIMEOUT.as_secs_f64() }));
    assert!(
        held["ok"] == true,
        "CANNOT MEASURE (staging not achieved): the phone never showed Session A's prompt, so it \
         did not hold the Session's key before the rest was written; its screen: {}",
        held["screen"]
    );

    // The rest of the turn: replies, as the harnesses' activity format writes them through the
    // daemon's control socket (apparatus, as H-17's proof stages them).
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("APPARATUS: a runtime");
    let channel_id =
        vox_core::node::link::b32_decode(&full, "room").expect("APPARATUS: the room id");
    let paths = vox_core::node::paths::Paths::resolve("default", Some(&d.data), Some(&d.cfg))
        .expect("APPARATUS: the daemon's paths");
    let seq = std::cell::Cell::new(1000);
    let append = |text: &str| {
        seq.set(seq.get() + 1);
        let body = serde_json::json!({
            "v": 1, "session": SESSION, "kind": "reply", "seq": seq.get(), "text": text,
        });
        let mut socket = rt
            .block_on(IpcClient::open_at(&NodeSocket::one_shot(
                paths.account().socket(),
                vox_core::node::paths::NodeName::parse("default").unwrap(),
            )))
            .unwrap_or_else(|e| panic!("APPARATUS: the daemon's node socket: {e}"));
        match rt.block_on(socket.request(&Request::AppendSession {
            channel_id,
            session_id: SESSION.to_owned(),
            body: body.to_string(),
        })) {
            Ok(Frame::Appended { .. }) => {}
            other => {
                panic!("PRODUCT (staging): the daemon's node refused a Session step: {other:?}")
            }
        }
    };
    for n in 1..=REPLIES {
        append(&format!("reply {n} of {REPLIES}"));
    }

    // A request the Session waits on: the call starts, the hook asks and is left waiting, and the
    // daemon's own CLI shows it waiting.
    let request = |id: &str, tool: &str, input: &serde_json::Value| -> Proc {
        hook_done(
            d,
            "default",
            room,
            &work,
            SESSION,
            "PreToolUse",
            serde_json::json!({ "tool_name": tool, "tool_input": input, "tool_use_id": id }),
        );
        let waiting = Proc::new(hook_of(
            d,
            "default",
            room,
            &work,
            SESSION,
            "PermissionRequest",
            serde_json::json!({ "tool_name": tool, "tool_input": input, "permission_suggestions": [] }),
        ));
        let until = Instant::now() + TIMEOUT;
        loop {
            let out = d
                .command(&["room", "session", room, SESSION, "--json"])
                .stdin(Stdio::null())
                .output()
                .expect("APPARATUS: could not run vox room session");
            let said = String::from_utf8_lossy(&out.stderr).into_owned();
            if out.status.success() {
                if String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
                    .any(|l| l["ref"] == id && l["waiting"] == true)
                {
                    return waiting;
                }
            } else {
                // The one refusal the CLI asks to be read again: the Session changed under it.
                assert!(
                    said.contains("refresh the page"),
                    "PRODUCT (staging): `vox room session` failed ({}): {said}",
                    out.status
                );
            }
            assert!(
                Instant::now() < until,
                "CANNOT MEASURE: the daemon's `vox room session` had not shown {id} waiting \
                 within {TIMEOUT:?}; it last said {said:?}"
            );
            std::thread::sleep(Duration::from_millis(250));
        }
    };
    // The harness takes each answer as Claude Code does: its transcript records the call's result
    // (apparatus, as the desktop drive proofs write it).
    let took = |id: &str, content: &str, is_error: bool| {
        let line = serde_json::json!({ "type": "user", "sessionId": SESSION,
            "message": { "role": "user", "content": [ { "type": "tool_result",
            "tool_use_id": id, "content": content, "is_error": is_error } ] } });
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(work.join(format!("{SESSION}.jsonl")))
            .expect("APPARATUS: the session's transcript");
        writeln!(f, "{line}").expect("APPARATUS: the session's transcript");
    };
    let touch = serde_json::json!({ "command": "touch e1", "description": "Make e1" });
    let asking = request("toolu_T", "Bash", &touch);

    // (1) The waiting Session in the tab row, marked; then the room's row in Rooms.
    let tab = until_shown(app, &tab_a, "waiting on you");
    if !tab.contains("waiting on you") {
        let card = app.ask(
            serde_json::json!({ "do": "find", "id": "request-approve-toolu_T",
            "within": 0 }),
        );
        assert!(
            card["ok"] != true,
            "PRODUCT (1): the phone shows Session A's approval waiting on the person, and its tab \
             reads {tab:?}, not marked waiting on you"
        );
        panic!(
            "CANNOT MEASURE (1): Session A's tab did not come to say it waits on you within {}s, \
             and the phone does not show the request; the tab reads {tab:?}",
            TIMEOUT.as_secs()
        );
    }
    assert!(
        tab == format!("! {ALIAS} · waiting on you"),
        "PRODUCT (1): Session A's tab, waiting on the person, reads {tab:?}"
    );
    // Back to the room, then to Rooms, each step done before the next (a tap while the stack is
    // still moving is not a person's).
    app.act("back");
    app.see("composer-field", "(1) back in the room");
    app.act("back");
    settled(app, "composer-field", "(1) back in Rooms");
    let preview = until_shown(app, &format!("room-preview-{full}"), "a Session needs you");
    let mark = app.ask(
        serde_json::json!({ "do": "find", "id": format!("room-mark-{full}"),
        "within": 0 }),
    );
    // The row's words and its mark are drawn from one read of the room's waiting count: words
    // that say a Session needs you with no `@!` beside them are the app's; words that never come
    // are an elapsed wait on that count's read, not a verdict.
    assert!(
        preview.contains("a Session needs you"),
        "CANNOT MEASURE (1): the room's row did not come to say a Session needs you within {}s; \
         it says {preview:?}",
        TIMEOUT.as_secs()
    );
    assert!(
        mark["label"] == "@!",
        "PRODUCT (1): the room's row in Rooms says {preview:?} with the mark {}, not @!",
        mark["label"]
    );
    eprintln!(
        "(1) Session A's tab: {tab:?}; the room's row: {preview:?}, {}",
        mark["label"]
    );
    app.tap(&format!("room-{full}"), "(1) the room again");
    app.see("composer-field", "(1) the room again");
    app.tap(&tab_a, "(1) Session A again");

    // (2) Earlier entries back to the Session's opening, with rounds while the phone has not
    // recovered every line (IO-26), each a step appended that the phone shows before it looks again.
    let budget = {
        use vox_core::node::channel::PRIVATE_PAGE_RECORDS;
        let n = REPLIES + 8;
        2 * (n + 2).div_ceil(PRIVATE_PAGE_RECORDS) + n + 2
    };
    let mut round = 0;
    loop {
        let reached = pages_back(app, REPLIES + 8);
        let shows = |app: &mut PhoneApp, text: &str| {
            app.ask(serde_json::json!({ "do": "labeled", "text": text, "within": 0 }))["ok"] == true
        };
        let prompt = shows(app, PROMPT);
        let first = shows(app, &format!("reply 1 of {REPLIES}"));
        if reached == "session-beginning" && prompt && first {
            eprintln!("(2) Earlier entries reached the Session's opening, its prompt and first reply shown");
            details(app);
            break;
        }
        // The phone showed the prompt before the replies were written (the staging), so its node
        // holds it: an opening said with the prompt not shown needs no round to be the app's.
        assert!(
            reached != "session-beginning" || (prompt && round < budget),
            "PRODUCT (2): after {round} rounds the app says Session A opened here, and its prompt \
             (shown: {prompt}) or its first reply (shown: {first}) is not shown"
        );
        assert!(
            round < budget,
            "PRODUCT (2): after {round} rounds the transcript still does not reach the Session's \
             opening: the app shows {reached}"
        );
        round += 1;
        let marker = format!("round {round}");
        append(&marker);
        // Shown on the newest page: Latest entries is offered once it holds the step, while an
        // older page is held.
        let until = Instant::now() + TIMEOUT;
        loop {
            let at =
                |app: &mut PhoneApp, request: serde_json::Value| app.ask(request)["ok"] == true;
            if at(
                app,
                serde_json::json!({ "do": "labeled", "text": marker, "within": 0 }),
            ) {
                break;
            }
            if at(
                app,
                serde_json::json!({ "do": "find", "id": "session-latest", "within": 0 }),
            ) {
                app.tap("session-latest", "(2) Latest entries, for a round");
            }
            assert!(
                Instant::now() < until,
                "CANNOT MEASURE (2): the app never showed {marker:?}, the Session step it was to \
                 show before looking again"
            );
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    // Back to the newest page, where the requests are.
    let latest = app.ask(serde_json::json!({ "do": "find", "id": "session-latest", "within": 0 }));
    if latest["ok"] == true {
        app.tap("session-latest", "(3) Latest entries");
    }

    // (3) Approve.
    let approved = answer(app, "toolu_T", "approve", None);
    let given = decision(asking);
    eprintln!("(3) Approve: the app said {approved:?}; the hook gave {given}");
    assert!(
        approved.0 == "taken" && given["behavior"] == "allow",
        "PRODUCT (3): the phone's Approve must reach Claude Code through its waiting hook and say \
         it was taken: the app said {approved:?}; the hook gave {given}"
    );
    took("toolu_T", "", false);

    // (13) Recover older Session history from the author, left pending while the author's daemon
    // is stopped, then cancelled; the author goes on, and a new prompt of its own, shown, is the
    // barrier after which a late poll would have shown itself. After (3), so the author's new
    // prompt is not given while its request still waits: back at the Session's opening by
    // Earlier entries (the pages already held).
    {
        const OUTCOME: &str = "session-history-outcome";
        let reached = pages_back(app, REPLIES + 8);
        assert!(
            reached == "session-beginning",
            "CANNOT MEASURE (13) (staging: back at the Session's opening): Earlier entries came \
             to {reached}, not session-beginning"
        );
        let frozen = Frozen::stop(joined.process.0.lock().unwrap().id());
        app.tap(
            "session-history-recover",
            "(13) Recover older Session history",
        );
        // Preparing has no saved request yet, so no Cancel is owed; Cancel is owed once the
        // status says pending. A status that goes on to anything else, or never reaches pending,
        // is staging not achieved.
        let until = Instant::now() + TIMEOUT;
        let held = loop {
            let label = app.see(OUTCOME, "(13) the recovery's status");
            if phase_of(&label) == "pending" {
                break label;
            }
            if phase_of(&label) != "preparing" || Instant::now() >= until {
                panic!(
                    "CANNOT MEASURE (13) (staging: the stopped author's request is not left \
                     pending): the status reads {label:?}; the app's failure line: {}",
                    app.ask(
                        serde_json::json!({ "do": "find", "id": "session-history-failure",
                        "within": 0 })
                    )["label"]
                );
            }
            std::thread::sleep(Duration::from_millis(250));
        };
        let cancel = app.ask(
            serde_json::json!({ "do": "find", "id": "session-history-cancel",
            "within": 0 }),
        );
        if cancel["ok"] != true || cancel["enabled"] != true {
            let now = app.see(OUTCOME, "(13) the recovery's status again");
            assert!(
                phase_of(&now) != "pending",
                "PRODUCT (13): while the recovery is {now:?}, Cancel saved activity recovery is \
                 {}: {cancel}",
                if cancel["ok"] == true {
                    "shown but disabled"
                } else {
                    "not shown"
                }
            );
            panic!(
                "CANNOT MEASURE (13): the recovery's status went from {held:?} to {now:?} before \
                 Cancel was read; Cancel read {cancel}"
            );
        }
        app.tap(
            "session-history-cancel",
            "(13) Cancel saved activity recovery",
        );
        let said = until_shown(app, OUTCOME, "cancelled");
        if !said.starts_with("cancelled:") {
            assert!(
                ["preparing", "pending"].contains(&phase_of(&said)),
                "PRODUCT (13): Cancel on a {held:?} recovery says {said:?}, not cancelled"
            );
            panic!(
                "CANNOT MEASURE (13): the app, running, still said {said:?} {}s after Cancel \
                 was tapped",
                TIMEOUT.as_secs()
            );
        }
        eprintln!("(13) Cancel on {held:?}: the app said {said:?}");
        // The author goes on; its own new prompt, shown on the Session's newest page, is what the
        // phone's earlier poll had to be heard before.
        drop(frozen);
        hook("UserPromptSubmit", serde_json::json!({ "prompt": FRESH }));
        until_on_newest(app, FRESH, "(13) the author's new prompt");
        let status = app.ask(serde_json::json!({ "do": "find", "id": OUTCOME, "within": 0 }));
        let gone = |app: &mut PhoneApp, id: &str| {
            app.ask(serde_json::json!({ "do": "find", "id": id, "within": 0 }))["ok"] != true
        };
        let (no_resume, no_cancel, no_failure) = (
            gone(app, "session-history-resume"),
            gone(app, "session-history-cancel"),
            gone(app, "session-history-failure"),
        );
        eprintln!(
            "(13) with the author's new prompt shown: status {}; Resume offered: {}; Cancel \
             offered: {}; failure shown: {}",
            status["label"], !no_resume, !no_cancel, !no_failure
        );
        assert!(
            status["ok"] == true
                && status["label"]
                    .as_str()
                    .is_some_and(|l| l.starts_with("cancelled:"))
                && no_resume
                && no_cancel
                && no_failure,
            "PRODUCT (13): after Cancel, and the author's new prompt shown, the recovery's status \
             must still say cancelled with no Resume, Cancel or failure offered: it says {} \
             (Resume gone: {no_resume}, Cancel gone: {no_cancel}, no failure: {no_failure})",
            status["label"]
        );
        // On the newest page again, where the next request is.
        let latest =
            app.ask(serde_json::json!({ "do": "find", "id": "session-latest", "within": 0 }));
        if latest["ok"] == true {
            app.tap("session-latest", "(13) Latest entries");
        }
    }

    // (4) Reject, with the reason typed.
    let waiting = request(
        "toolu_R",
        "Bash",
        &serde_json::json!({ "command": "touch e2" }),
    );
    let rejected = answer(app, "toolu_R", "reject", Some("not now"));
    let given = decision(waiting);
    eprintln!("(4) Reject: the app said {rejected:?}; the hook gave {given}");
    assert!(
        rejected.0 == "taken"
            && given["behavior"] == "deny"
            && given["message"]
                .as_str()
                .is_some_and(|m| m.contains("not now")),
        "PRODUCT (4): the phone's Reject must reach Claude Code with its reason and say it was \
         taken: the app said {rejected:?}; the hook gave {given}"
    );
    took(
        "toolu_R",
        given["message"].as_str().unwrap_or_default(),
        true,
    );

    // (5) Answer a question in the person's own words.
    let question = serde_json::json!({ "questions": [ { "question": "Which colour?",
        "header": "Colour", "multiSelect": false, "options": [
        { "label": "Red", "description": "red" }, { "label": "Blue", "description": "blue" } ] } ] });
    let waiting = request("toolu_Q", "AskUserQuestion", &question);
    let answered = answer(app, "toolu_Q", "answer", Some("teal please"));
    let given = decision(waiting);
    eprintln!("(5) Answer: the app said {answered:?}; the hook gave {given}");
    assert!(
        answered.0 == "taken"
            && given["behavior"] == "allow"
            && given["updatedInput"]["answers"]["Which colour?"] == "teal please",
        "PRODUCT (5): the phone's typed answer must reach Claude Code as the question's answer \
         and say it was taken: the app said {answered:?}; the hook gave {given}"
    );
    took(
        "toolu_Q",
        "User has answered your questions: \"Which colour?\"=\"teal please\".",
        false,
    );

    // (11) A request older than the newest page: left waiting, then more steps than a page holds.
    let waiting = request(
        "toolu_O",
        "Bash",
        &serde_json::json!({ "command": "touch older" }),
    );
    for n in 1..=REPLIES {
        append(&format!("after the request {n} of {REPLIES}"));
    }
    let last = format!("after the request {REPLIES} of {REPLIES}");
    let newest = app.ask(serde_json::json!({ "do": "labeled", "text": last,
        "within": TIMEOUT.as_secs_f64() }));
    assert!(
        newest["ok"] == true,
        "CANNOT MEASURE (11): the app never showed {last:?}, the newest step, on the Session's \
         newest page; its screen: {}",
        newest["screen"]
    );
    let card = "request-toolu_O";
    let mut asked = 0;
    loop {
        let (seen, _) = app.first(&[card, "session-earlier"], "(11) the older request");
        if seen == card {
            break;
        }
        assert!(
            asked < 4,
            "CANNOT MEASURE (11): Earlier entries, read {asked} times, never reached the request \
             left waiting before {REPLIES} steps"
        );
        app.tap("session-earlier", "(11) Earlier entries");
        asked += 1;
    }
    let approve = app.ask(
        serde_json::json!({ "do": "find", "id": "request-approve-toolu_O",
        "within": 0 }),
    );
    assert!(
        approve["ok"] == true,
        "PRODUCT (11): the request left waiting, shown on an older page, offers no Approve"
    );
    let approved = answer(app, "toolu_O", "approve", None);
    let given = decision(waiting);
    eprintln!(
        "(11) the request older than the newest page: Approve shown; the app said {approved:?}; \
         the hook gave {given}"
    );
    assert!(
        approved.0 == "taken" && given["behavior"] == "allow",
        "PRODUCT (11): Approve on a request older than the newest page must reach Claude Code and \
         say it was taken: the app said {approved:?}; the hook gave {given}"
    );
    took("toolu_O", "", false);

    // Session B: a stand-in Claude Code in a pane of a scratch tmux server.
    let t = Tmux::new(dir, d);
    let pane = t.run(&["new-window", "-P", "-F", "#{pane_id}", "/bin/sh"]);
    let standin = StandIn::start(dir.join("standin"), &t, &pane, room);
    // The daemon knows the stand-in as a harness by its executable, read from the kernel.
    let exe = libproc::proc_pid::pidpath(standin.pid())
        .expect("APPARATUS: the kernel did not give the stand-in's executable");
    std::fs::write(d.cfg.join("harnesses"), format!("{exe}\n"))
        .expect("APPARATUS: the daemon's harnesses file");
    standin.hook(&hook_event(
        TYPED_INTO,
        "UserPromptSubmit",
        &work,
        serde_json::json!({ "prompt": "hello", "prompt_id": "p" }),
    ));
    app.tap(&tab_b, "(6) Session B's tab");

    // (6) A prompt, and one that begins with "/", each typed as it is.
    for (n, text) in ["from the phone", "/status"].into_iter().enumerate() {
        app.type_in("session-prompt", text, "(6) the prompt");
        app.tap("session-send", "(6) Send");
        let said = outcome(app, "session-said", "(6)");
        let given = standin.given(&t, &pane);
        eprintln!("(6.{n}) {text:?}: the app said {said:?}; the session was given {given:?}");
        assert!(
            said.0 == "taken" && given == [serde_json::json!({ "typed": text })],
            "PRODUCT (6): the prompt {text:?} from the phone must reach the session as typed, \
             alone, and the app say it was taken: the app said {said:?}; the session was given \
             {given:?}"
        );
    }

    // (7) Interrupt.
    app.tap("session-interrupt", "(7) Interrupt");
    let said = outcome(app, "session-interrupt-said", "(7)");
    let given = standin.given(&t, &pane);
    eprintln!("(7) Interrupt: the app said {said:?}; the session was given {given:?}");
    assert!(
        said.0 == "taken" && given == [serde_json::json!({ "key": "Escape" })],
        "PRODUCT (7): the phone's Interrupt must reach the session as Esc alone and say it was \
         taken: the app said {said:?}; the session was given {given:?}"
    );

    // (8) The Session ends; a prompt sent from its screen then is refused, and nothing reaches it.
    standin.hook(&hook_event(
        TYPED_INTO,
        "SessionEnd",
        &work,
        serde_json::json!({ "reason": "exit" }),
    ));
    app.type_in("session-prompt", "after the end", "(8) the prompt");
    app.tap("session-send", "(8) Send");
    let said = outcome(app, "session-said", "(8)");
    let given = standin.given(&t, &pane);
    eprintln!(
        "(8) a prompt to the ended Session: the app said {said:?}; the session was given {given:?}"
    );
    assert!(
        said.0 != "not known",
        "CANNOT MEASURE (8): the app says the prompt's outcome is not known: {said:?}"
    );
    assert!(
        said.0 == "refused" && !said.1.is_empty() && given.is_empty(),
        "PRODUCT (8): a prompt to a Session that ended must be said refused, in the node's words, \
         and nothing reach it: the app said {said:?}; the session was given {given:?}"
    );

    // More open Sessions of the daemon's node, for claim 12's tabs.
    for id in MORE {
        std::fs::write(work.join(format!("{id}.jsonl")), "").expect("APPARATUS: a transcript");
        hook_done(
            d,
            "default",
            room,
            &work,
            id,
            "UserPromptSubmit",
            serde_json::json!({ "prompt": "one more" }),
        );
    }

    // (9) The ended Session in Ended, read only: once the tab row, read again, no longer lists it
    // open, the same read lists it among the ended, and opened from there it shows its transcript
    // with no prompt field.
    app.tap("session-general", "(9) General");
    app.see("composer-field", "(9) the room");
    settled(app, &tab_b, "(9) Session B's tab leaving the open ones");
    app.see(
        &format!("session-tab-{}", &MORE[3][..8]),
        "(12) the fifth open Session's tab",
    );
    let menu = app.ask(serde_json::json!({ "do": "find", "id": "sessions-ended", "within": 0 }));
    assert!(
        menu["ok"] == true,
        "PRODUCT (9): the tab row no longer lists Session B open, and offers no Ended menu"
    );
    // (12) Ended beside five tabs wider together than the screen: within the window.
    let (x, width, window) = (
        menu["frame"][0].as_f64().unwrap_or(f64::NAN),
        menu["frame"][2].as_f64().unwrap_or(f64::NAN),
        menu["window"][0].as_f64().unwrap_or(f64::NAN),
    );
    eprintln!("(12) Ended, beside five open Sessions' tabs: x {x}, width {width}, window {window}");
    assert!(
        x >= 0.0 && x + width <= window,
        "PRODUCT (12): the Ended menu, beside five open Sessions' tabs, is at x {x} with width \
         {width}, outside the window's {window} points"
    );
    app.tap("sessions-ended", "(9) Ended");
    let item = format!("session-ended-{}", &TYPED_INTO[..8]);
    let label = format!("{ALIAS} · {}", &TYPED_INTO[..8]);
    let (found, _) = app.first(&[item.as_str(), label.as_str()], "(9) Session B in Ended");
    app.tap(&found, "(9) Session B from Ended");
    app.see("session-coverage", "(9) Session B read");
    let prompt = app.ask(serde_json::json!({ "do": "labeled", "text": "hello", "within": 0 }));
    let field = app.ask(serde_json::json!({ "do": "find", "id": "session-prompt", "within": 0 }));
    eprintln!(
        "(9) Session B from Ended: its prompt shown {}, a prompt field {}",
        prompt["ok"], field["ok"]
    );
    assert!(
        prompt["ok"] == true && field["ok"] != true,
        "PRODUCT (9): the ended Session B, opened from Ended, must show its transcript (its prompt \
         \"hello\" shown: {}) and no prompt field (shown: {})",
        prompt["ok"],
        field["ok"]
    );
    // Back to Rooms, where claim 14's leg starts.
    app.act("back");
    app.see("composer-field", "back in the room");
    app.act("back");
    settled(app, "composer-field", "back in Rooms");

    // (14) A middle Session missed while the phone's node was stopped, recovered from the
    // newest Current one. Every request above was answered; it ends on Rooms, where H-33's leg
    // starts.
    recovers_a_missed_middle_session(app, d, room, &full, phone_fp, &joined.daemon_fp, &work);
}

/// What the Ended menu listed in one read: every element on the screen while it was open, as
/// (identifier, label), and whether the tab row's sentence (catching up, or a refusal) was shown.
struct EndedRead {
    shown: Vec<(String, String)>,
    said: bool,
}

impl EndedRead {
    /// Whether the menu lists the Session whose id begins `short`: its item, by identifier or, if
    /// the menu gives its items none, by the label of an element with no identifier. An open
    /// Session's tab is no item: it has an identifier of its own.
    fn lists(&self, short: &str) -> bool {
        let item = format!("session-ended-{short}");
        let words = format!("{ALIAS} · {short}");
        self.shown
            .iter()
            .any(|(id, label)| *id == item || (id.is_empty() && *label == words))
    }

    /// Every Ended item read, for a message.
    fn items(&self) -> Vec<&str> {
        let words = format!("{ALIAS} · ");
        self.shown
            .iter()
            .filter(|(id, label)| {
                id.starts_with("session-ended-") || (id.is_empty() && label.starts_with(&words))
            })
            .map(|(id, label)| {
                if id.is_empty() {
                    label.as_str()
                } else {
                    id.as_str()
                }
            })
            .collect()
    }
}

/// Open Ended, read what the screen then shows, and choose Session B (held, ended before the
/// phone stopped), which closes the menu with Session B on the screen. Ended not shown, or B not
/// listed in it, within [`TIMEOUT`] is CANNOT MEASURE: B is what says the list was read after the
/// phone's node opened again.
fn ended_now(app: &mut PhoneApp, step: &str) -> EndedRead {
    // The tab row's sentence (`SessionTabs.catching`: the node's `provisional`, or members still
    // refreshing, for the page) is read before the menu opens, with the menu's own read, and after
    // it closes; any of the three counts. The page the Ended menu lists and the sentence come
    // from one `read()` of the app, so reads around it that agree are one page's.
    let said_before = app
        .ask(serde_json::json!({ "do": "find", "id": "session-tabs-said", "within": 0 }))["ok"]
        == true;
    app.tap("sessions-ended", step);
    let b = &TYPED_INTO[..8];
    let item = format!("session-ended-{b}");
    let words = format!("{ALIAS} · {b}");
    let (anchor, _) = app.first(&[item.as_str(), words.as_str()], step);
    let labels = app.ask(serde_json::json!({ "do": "labels" }));
    assert!(
        labels["ok"] == true,
        "CANNOT MEASURE ({step}): the driver could not read the screen's labels with Ended open: \
         {labels}"
    );
    let shown: Vec<(String, String)> = labels["shown"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|e| {
            (
                e["id"].as_str().unwrap_or_default().to_owned(),
                e["label"].as_str().unwrap_or_default().to_owned(),
            )
        })
        .collect();
    app.tap(&anchor, step);
    let said = said_before
        || shown.iter().any(|(id, _)| id == "session-tabs-said")
        || app.ask(serde_json::json!({ "do": "find", "id": "session-tabs-said", "within": 0 }))
            ["ok"]
            == true;
    EndedRead { shown, said }
}

/// Open Ended and choose the Session whose id begins `short`.
fn open_from_ended(app: &mut PhoneApp, short: &str, step: &str) {
    app.tap("sessions-ended", step);
    let item = format!("session-ended-{short}");
    let words = format!("{ALIAS} · {short}");
    let (found, _) = app.first(&[item.as_str(), words.as_str()], step);
    app.tap(&found, step);
}

/// The author's own `vox room sessions --json` lists `session` with `open` as given. Not within
/// [`TIMEOUT`] is APPARATUS: the staging by the real hook was not achieved.
fn author_lists(d: &super::Daemon, room: &str, session: &str, open: bool) {
    let until = Instant::now() + TIMEOUT;
    loop {
        let said = match bounded(
            d,
            &["room", "sessions", room, "--json", "--node", "default"],
        ) {
            Ok((status, out, err)) => {
                if status.success()
                    && out
                        .lines()
                        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
                        .any(|row| row["id"] == session && row["open"] == open)
                {
                    return;
                }
                format!("({status}) {} {}", out.trim(), err.trim())
            }
            Err(e) => e,
        };
        assert!(
            Instant::now() < until,
            "APPARATUS (14) (staging): the author's `vox room sessions` never listed {session} \
             with open={open} within {}s; it last said {said}",
            TIMEOUT.as_secs()
        );
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// One original entry as the author's own `vox room session --raw --json` prints it.
struct Original {
    entry: String,
    author: String,
    created_millis: u64,
    session: String,
    body: serde_json::Value,
}

/// The author's own raw read of `session`: one tiny, unsplit original, with exactly one user entry
/// whose parsed body is `{"kind":"user","text":prompt}` by `author`, nothing older left unshown.
/// Its entry hash, author, time, Session and body are what the app is then held to. Anything else,
/// within [`TIMEOUT`] or at once when the read is whole and wrong, is APPARATUS.
fn author_original(
    d: &super::Daemon,
    room: &str,
    session: &str,
    prompt: &str,
    author: &str,
) -> Original {
    let until = Instant::now() + TIMEOUT;
    loop {
        let said = match bounded(
            d,
            &[
                "room", "session", room, session, "--raw", "--json", "--node", "default",
            ],
        ) {
            Ok((status, out, err)) if status.success() => {
                let rows: Vec<serde_json::Value> = out
                    .lines()
                    .filter(|l| !l.trim().is_empty())
                    .map(|l| {
                        serde_json::from_str(l).unwrap_or_else(|e| {
                            panic!("APPARATUS (14): a raw row of {session} is no JSON ({e}): {l}")
                        })
                    })
                    .collect();
                let hidden = err
                    .lines()
                    .find(|l| l.contains("older raw records not shown"))
                    .and_then(|l| l.split_whitespace().next()?.parse::<u64>().ok())
                    .unwrap_or(0);
                let users: Vec<(&serde_json::Value, serde_json::Value)> = rows
                    .iter()
                    .filter_map(|r| {
                        let body: serde_json::Value =
                            serde_json::from_str(r["body"].as_str()?).ok()?;
                        (body["kind"] == "user").then_some((r, body))
                    })
                    .collect();
                if !rows.is_empty() {
                    assert!(
                        hidden == 0 && rows.len() <= 16 && users.len() == 1,
                        "APPARATUS (14) (staging): the author's raw {session} is not one tiny                          original with a single user entry ({} rows, {hidden} older not shown,                          {} user entries): {out}",
                        rows.len(),
                        users.len()
                    );
                    let (row, body) = &users[0];
                    let text = body["text"].as_str().unwrap_or_default();
                    let whole = row["entry"].as_str().is_some_and(|e| e.len() == 52)
                        && row["author"] == author
                        && row["session"] == session
                        && row["created_millis"].is_u64()
                        && text == prompt
                        && row["body"].as_str().is_some_and(|b| b.len() < 1024);
                    assert!(
                        whole,
                        "APPARATUS (14) (staging): the author's one raw user entry of {session}                          is not the original {prompt:?} by {author}, whole and tiny: {row}"
                    );
                    return Original {
                        entry: row["entry"].as_str().unwrap_or_default().to_owned(),
                        author: row["author"].as_str().unwrap_or_default().to_owned(),
                        created_millis: row["created_millis"].as_u64().unwrap_or_default(),
                        session: row["session"].as_str().unwrap_or_default().to_owned(),
                        body: body.clone(),
                    };
                }
                format!("({status}) no rows yet {}", err.trim())
            }
            Ok((status, out, err)) => format!("({status}) {} {}", out.trim(), err.trim()),
            Err(e) => e,
        };
        assert!(
            Instant::now() < until,
            "APPARATUS (14) (staging): the author's raw read of {session} never held its \
             original entry within {}s; it last said {said}",
            TIMEOUT.as_secs()
        );
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// (14) The leg's last claim; see the module's. `app` shows Rooms, and is left there.
fn recovers_a_missed_middle_session(
    app: &mut PhoneApp,
    d: &super::Daemon,
    room: &str,
    full: &str,
    phone_fp: &str,
    author_fp: &str,
    work: &Path,
) {
    const OUTCOME: &str = "session-history-outcome";
    let (middle, current, barrier) = (&MIDDLE[..8], &CURRENT[..8], &BARRIER[..8]);
    let tab_a = format!("session-tab-{}", &SESSION[..8]);
    let tab_current = format!("session-tab-{current}");
    let tab_barrier = format!("session-tab-{barrier}");
    let hook = |session: &str, event: &str, extra: serde_json::Value| {
        hook_done(d, "default", room, work, session, event, extra)
    };
    for id in [MIDDLE, CURRENT, BARRIER] {
        std::fs::write(work.join(format!("{id}.jsonl")), "").expect("APPARATUS: a transcript");
    }

    // The phone's node stops, as it does when the phone locks (H-24's lock leg); the daemon
    // shows it gone before the author does anything.
    app.act("lock");
    d.until_connected(phone_fp, false, "(14) the phone locked");
    // The author's real hook: C opens and ends, then D, its Current Session, opens.
    hook(
        MIDDLE,
        "UserPromptSubmit",
        serde_json::json!({ "prompt": MIDDLE_PROMPT }),
    );
    hook(
        MIDDLE,
        "SessionEnd",
        serde_json::json!({ "reason": "prompt_input_exit" }),
    );
    hook(
        CURRENT,
        "UserPromptSubmit",
        serde_json::json!({ "prompt": CURRENT_PROMPT }),
    );
    // Apparatus only: the author's own CLI says C ended with its original prompt, D open.
    author_lists(d, room, MIDDLE, false);
    let original = author_original(d, room, MIDDLE, MIDDLE_PROMPT, author_fp);
    author_lists(d, room, CURRENT, true);
    app.act("unlock");
    let row = format!("room-{full}");
    let (back, said) = app.first(
        &[row.as_str(), "unlock-passphrase"],
        "(14) after the unlock",
    );
    assert!(
        back == row,
        "CANNOT MEASURE (14) (staging): unlocked, the app did not show Rooms with the room's row; \
         it shows {back} ({said:?})"
    );
    d.until_connected(phone_fp, true, "(14) the phone unlocked");

    // D's tab, then D's prompt, are what the phone holds of the author's Current Session.
    app.tap(&row, "(14) the room");
    app.see("composer-field", "(14) the room");
    let shown = app.ask(serde_json::json!({ "do": "find", "id": tab_current,
        "within": TIMEOUT.as_secs_f64() }));
    if shown["ok"] != true {
        assert!(
            shown["state"] != 1,
            "PRODUCT (14) (staging: Session D's tab): the app ended while the proof waited for it"
        );
        panic!(
            "CANNOT MEASURE (14) (staging: Session D's tab): the app, running, did not show \
             Session D's tab within {}s. {}",
            TIMEOUT.as_secs(),
            what_was_said(app, d, "default", room, full, phone_fp, &tab_current)
        );
    }
    app.tap(&tab_current, "(14) Session D's tab");
    let held = app.ask(serde_json::json!({ "do": "labeled", "text": CURRENT_PROMPT,
        "within": TIMEOUT.as_secs_f64() }));
    assert!(
        held["ok"] == true,
        "CANNOT MEASURE (14) (staging): the phone never showed Session D's prompt; its screen: {}",
        held["screen"]
    );
    // The held prefix, as the app shows it: Session A's tab, and Session B in Ended; and the
    // missed one not there. A C the phone already lists is an unsuitable input, not a pass.
    app.see(&tab_a, "(14) Session A's tab, held");
    // C's absence counts only from the node's settled listing: two Ended reads running that show
    // no catching-up or refusal sentence (`provisional` false), with B held and D's tab and
    // prompt readable. A C listed in any read, settled or not, is an unsuitable input.
    let until = Instant::now() + TIMEOUT;
    let mut settled_reads = 0;
    let before = loop {
        let read = ended_now(app, "(14) Ended before the recovery");
        assert!(
            !read.lists(middle),
            "APPARATUS (14) (staging: Session C unknown to the phone): the phone's Ended already \
             lists Session C before Recover older Session history was tapped, so the input is \
             unsuitable (C arrived by itself); it lists {:?} (sentence shown: {})",
            read.items(),
            read.said
        );
        app.see(&tab_current, "(14) Session D's tab, current");
        settled_reads = if read.said { 0 } else { settled_reads + 1 };
        if settled_reads == 2 {
            break read;
        }
        assert!(
            Instant::now() < until,
            "CANNOT MEASURE (14) (staging): the phone's Ended did not come to two settled reads \
             without a catching-up or refusal sentence within {}s, so Session C's absence is not \
             established; it lists {:?} (sentence shown: {})",
            TIMEOUT.as_secs(),
            read.items(),
            read.said
        );
        std::thread::sleep(Duration::from_secs(1));
    };
    eprintln!(
        "(14) before the recovery the phone's settled Ended lists {:?}: Session B, held, and not Session C",
        before.items()
    );

    // On D's screen: Recover older Session history from the author.
    app.tap(&tab_current, "(14) Session D's tab again");
    let held = app.ask(serde_json::json!({ "do": "labeled", "text": CURRENT_PROMPT,
        "within": TIMEOUT.as_secs_f64() }));
    assert!(
        held["ok"] == true,
        "CANNOT MEASURE (14) (staging): Session D's prompt was not shown again; its screen: {}",
        held["screen"]
    );
    let recover = app.ask(
        serde_json::json!({ "do": "find", "id": "session-history-recover",
        "within": TIMEOUT.as_secs_f64() }),
    );
    assert!(
        recover["ok"] == true,
        "CANNOT MEASURE (14) (staging): Session D, its prompt shown, offers no Recover older \
         Session history from author; note: {}; catching up: {}; its screen: {}",
        app.ask(serde_json::json!({ "do": "find", "id": "session-note", "within": 0 }))["label"],
        app.ask(serde_json::json!({ "do": "find", "id": "session-catching-up", "within": 0 }))
            ["ok"],
        recover["screen"]
    );
    app.tap(
        "session-history-recover",
        "(14) Recover older Session history from the author",
    );
    let mut last = String::new();
    let mut tapped_on = String::new();
    let (mut more, mut paused, mut progressed) = (0, false, false);
    let mut until = Instant::now() + TIMEOUT;
    let complete = loop {
        let label = app.see(OUTCOME, "(14) the recovery's status");
        if label != last {
            last.clone_from(&label);
            until = Instant::now() + TIMEOUT;
        }
        let phase = phase_of(&label).to_owned();
        match phase.as_str() {
            "complete" => break label,
            "preparing" | "pending" => progressed |= !tapped_on.is_empty(),
            "more" | "paused" | "unavailable" if label != tapped_on => {
                if phase == "more" {
                    more += 1;
                    assert!(
                        more <= 16,
                        "CANNOT MEASURE (14): sixteen Resumes of More and the page is still not \
                         complete: {label:?}"
                    );
                } else {
                    assert!(
                        !paused,
                        "PRODUCT (14): the recovery from the author, whose daemon is running and \
                         connected, says {label:?} again after a person's Resume"
                    );
                    paused = true;
                }
                tapped_on.clone_from(&label);
                progressed = false;
                app.tap(
                    "session-history-resume",
                    "(14) Resume saved activity recovery",
                );
            }
            // The Resume's effect is awaited; a recovery that ran again after it and says
            // paused or unavailable once more is the product's word, not silence.
            "more" | "paused" | "unavailable" => {
                if progressed && phase == "more" {
                    tapped_on.clear();
                }
                assert!(
                    !(progressed && phase != "more" && paused),
                    "PRODUCT (14): the recovery from the author says {label:?} after Resume"
                );
            }
            _ => panic!(
                "CANNOT MEASURE (14): the recovery's status says {label:?}, which the leg does not \
                 follow"
            ),
        }
        assert!(
            Instant::now() < until,
            "CANNOT MEASURE (14): the recovery's status stayed {label:?} for {}s with the app \
             and the author running",
            TIMEOUT.as_secs()
        );
        std::thread::sleep(Duration::from_millis(250));
    };
    eprintln!("(14) the recovery from the author: {complete:?}");

    // Page Complete is not publication. Source basis: the scoped page's records are queued as
    // original `SegmentKind::PrivateSession` writes and `private_index::put` in ONE batch, then
    // committed (`pending_upgrade.rs` 2326-2347; the contract, `private_index.rs` 1263-1265), and
    // `private_index.rs` 1347 bumps `private_generation` for candidate metadata in that batch;
    // Complete follows the archive's Delivered (`scoped_private.rs` 589-625), after admitted rows
    // but not after the projection. What says the node's Session listing is settled is
    // `provisional` (`session_projection/query.rs` `session_query_view`): true while the fold has
    // not published, its published revision is not (public revision, `private_generation`),
    // metadata is dirty, or a Session upgrade runs; the app shows it as the tab row's
    // catching-up sentence (`SessionTabs.catching`). E is new PRIVATE Session activity the author
    // opens and ends after Complete: a listing that lists E and is not provisional is a
    // published fold of every input generation up to E, so the recovered records, stored before
    // Complete, are in it. Only then is C's absence read, twice running, both lists coherent (E
    // listed, no sentence before, with or after the menu opened).
    hook(
        BARRIER,
        "UserPromptSubmit",
        serde_json::json!({ "prompt": BARRIER_PROMPT }),
    );
    app.see(&tab_barrier, "(14) Session E's tab");
    hook(
        BARRIER,
        "SessionEnd",
        serde_json::json!({ "reason": "prompt_input_exit" }),
    );
    settled(app, &tab_barrier, "(14) Session E leaving the open ones");
    let until = Instant::now() + TIMEOUT;
    let mut settled_without = 0;
    let read = loop {
        let read = ended_now(app, "(14) Ended after the recovery");
        if read.lists(middle) {
            break read;
        }
        // A settled list without C, read again and the same: two reads, no clock between them.
        settled_without = if read.lists(barrier) && !read.said {
            settled_without + 1
        } else {
            0
        };
        if settled_without == 2 {
            panic!(
                "PRODUCT (14): after Recover older Session history from the author said \
                 {complete:?}, the phone's Ended lists Session E, which ended after it, and not \
                 Session C, which the phone had missed and the author holds; it lists {:?} and \
                 the tab row says nothing of catching up or a refusal",
                read.items()
            );
        }
        assert!(
            Instant::now() < until,
            "CANNOT MEASURE (14): Ended did not list Session E (ended after the recovery) \
             without a catching-up or refusal sentence within {}s; it lists {:?} (sentence \
             shown: {})",
            TIMEOUT.as_secs(),
            read.items(),
            read.said
        );
        std::thread::sleep(Duration::from_secs(1));
    };
    eprintln!(
        "(14) after the recovery the phone's Ended lists {:?}: Session C is there",
        read.items()
    );

    // C, from Ended: the exact original entry the author keeps (its row is `entry-line-` and the
    // entry hash, which `FfiSessionEntry.id` is, `SessionScreen`'s `EntryRow`), its words the
    // typed prompt as the line says it, and no prompt field (it ended). The app shows neither the
    // entry's author nor its time on the row: the author is the node the phone names `ALIAS`,
    // whose item the Session was opened from, and the hash, which the author's signed original
    // determines, is what ties the row to its author, time, Session and body.
    open_from_ended(app, middle, "(14) Session C from Ended");
    app.see("session-coverage", "(14) Session C read");
    let row = format!("entry-line-{}", original.entry);
    let prompt = app.ask(serde_json::json!({ "do": "find", "id": row,
        "within": TIMEOUT.as_secs_f64() }));
    if prompt["ok"] != true {
        let waiting = |id: &str, app: &mut PhoneApp| {
            app.ask(serde_json::json!({ "do": "find", "id": id, "within": 0 }))["ok"] == true
        };
        assert!(
            waiting("session-catching-up", app) || waiting("session-note", app),
            "PRODUCT (14): Session C, recovered and opened from Ended, does not show the \
             author's original entry {} ({MIDDLE_PROMPT:?}, created {} ms, by {}, Session {}); \
             its screen: {}",
            original.entry,
            original.created_millis,
            original.author,
            original.session,
            prompt["screen"]
        );
        panic!(
            "CANNOT MEASURE (14): Session C's transcript did not show the entry {} within {}s \
             and the app says it is catching up or notes why; its screen: {}",
            original.entry,
            TIMEOUT.as_secs(),
            prompt["screen"]
        );
    }
    let line = prompt["label"].as_str().unwrap_or_default();
    assert!(
        line.contains(&format!(
            "typed at the terminal: {}",
            original.body["text"].as_str().unwrap_or_default()
        )),
        "PRODUCT (14): the row of the author's original entry {} reads {line:?}, not its body \
         {}",
        original.entry,
        original.body
    );
    let field = app.ask(serde_json::json!({ "do": "find", "id": "session-prompt", "within": 0 }));
    eprintln!(
        "(14) Session C from Ended shows its original prompt; a prompt field: {}",
        field["ok"]
    );
    assert!(
        field["ok"] != true,
        "PRODUCT (14): the ended Session C, recovered and opened from Ended, offers a prompt field"
    );
    // Back to Rooms, where H-33's leg starts.
    app.act("back");
    app.see("composer-field", "(14) back in the room");
    app.act("back");
    settled(app, "composer-field", "(14) back in Rooms");
}

/// What a person could read when a Session's tab did not show: the tab row's sentence (the node's
/// refusal or catching-up words), the room screen's notes and every label on the screen; and the
/// daemon's node `node`'s own `vox room sessions --json` for the room. Then what tells the node's
/// side from the screen's: that node's `vox status --json` row for the phone (connected;
/// `key_waits`, what its key to it waits on; `key_delivery_pending`), whether the phone shows a
/// post that node makes then (the room still syncing), and whether the room screen, opened afresh
/// from Rooms, shows the tab `tab_a` (its reads begun anew). Read and done after the wait ended.
pub(super) fn what_was_said(
    app: &mut PhoneApp,
    d: &super::Daemon,
    node: &str,
    room: &str,
    full: &str,
    phone_fp: &str,
    tab_a: &str,
) -> String {
    // Every reply here is evidence for the give-up's own verdict: a driver failure or an alert
    // is recorded as text (`PhoneApp::probe`), never a verdict of its own.
    let ok = |r: &Result<serde_json::Value, String>| r.as_ref().is_ok_and(|a| a["ok"] == true);
    let text = |r: &Result<serde_json::Value, String>| match r {
        Ok(a) if a["alerts"].as_array().is_some_and(|all| !all.is_empty()) => {
            format!(
                "{} (an alert on the screen: {})",
                a["ok"] == true,
                a["alerts"]
            )
        }
        Ok(a) => format!("{}", a["ok"] == true),
        Err(e) => format!("no answer: {e}"),
    };
    let mut said = Vec::new();
    for id in ["session-tabs-said", "room-failure", "room-preparing"] {
        match app.probe(serde_json::json!({ "do": "find", "id": id, "within": 0 })) {
            Ok(found) if found["ok"] == true => said.push(format!("{id}: {}", found["label"])),
            Ok(_) => {}
            Err(e) => said.push(format!("{id}: no answer: {e}")),
        }
    }
    let folding = app.probe(serde_json::json!({ "do": "labeled",
        "text": "Still folding the room's control entries", "within": 0 }));
    match &folding {
        Ok(found) if found["ok"] == true => {
            said.push(format!("the room's note: {}", found["label"]));
        }
        Ok(_) => {}
        Err(e) => said.push(format!("the room's note: no answer: {e}")),
    }
    let shown = match app.probe(serde_json::json!({ "do": "labels" })) {
        Ok(labels) => labels["shown"].as_array().map_or_else(
            || labels.to_string(),
            |all| {
                all.iter()
                    .map(|e| format!("{}={}", e["id"].as_str().unwrap_or(""), e["label"]))
                    .collect::<Vec<_>>()
                    .join(" | ")
            },
        ),
        Err(e) => format!("no answer: {e}"),
    };
    let listed = match bounded(d, &["room", "sessions", room, "--json", "--node", node]) {
        Ok((status, out, err)) => format!("({status}): {} {}", out.trim(), err.trim()),
        Err(e) => e,
    };
    let phone_row = match bounded(d, &["status", "--json", "--node", node]) {
        Ok((status, out, err)) => serde_json::from_str::<serde_json::Value>(&out)
            .ok()
            .and_then(|s| {
                s["rooms"]
                    .as_array()?
                    .iter()
                    .filter_map(|r| r["members"].as_array())
                    .flatten()
                    .find(|m| m["id"].as_str() == Some(phone_fp))
                    .cloned()
            })
            .map_or_else(
                || format!("no row for the phone ({status}): {}", err.trim()),
                |m| m.to_string(),
            ),
        Err(e) => e,
    };
    const MARK: &str = "MARK after the give-up";
    let heard = match bounded(d, &["room", "post", room, MARK, "--node", node]) {
        Ok((status, _, _)) if status.success() => {
            let found =
                app.probe(serde_json::json!({ "do": "labeled", "text": MARK, "within": 30 }));
            format!("shown within 30 s: {}", text(&found))
        }
        Ok((status, _, err)) => format!("not posted ({status}): {}", err.trim()),
        Err(e) => format!("not posted: {e}"),
    };
    let back = app.probe(serde_json::json!({ "do": "back", "within": 5 }));
    let reopened = app.probe(
        serde_json::json!({ "do": "tap", "id": format!("room-{full}"),
        "within": 30 }),
    );
    let fresh = if ok(&reopened) {
        let found = app.probe(serde_json::json!({ "do": "find", "id": tab_a, "within": 30 }));
        format!("shows the tab within 30 s: {}", text(&found))
    } else {
        format!(
            "not reached (back: {}; the room's row in Rooms tapped: {})",
            text(&back),
            text(&reopened)
        )
    };
    format!(
        "The app said: {}. The daemon's `vox room sessions --json` {listed}. The daemon's \
         `vox status --json` row for the phone: {phone_row}. A daemon post made after the wait \
         ({MARK:?}), on the phone: {heard}. The room screen, opened afresh from Rooms, {fresh}. \
         Every label on the screen at the give-up: {shown}",
        if said.is_empty() {
            "no tab-row sentence, no room note".to_owned()
        } else {
            said.join("; ")
        }
    )
}

/// How long one of the give-up's own `vox` calls may take.
const GIVE_UP_CALL: Duration = Duration::from_secs(30);

/// `vox args` on the daemon's profile, for a give-up's evidence: its exit status, stdout and
/// stderr; or, not finished within [`GIVE_UP_CALL`] or not started, that as text (the call
/// killed and reaped), never a panic of its own.
fn bounded(
    d: &super::Daemon,
    args: &[&str],
) -> Result<(std::process::ExitStatus, String, String), String> {
    use std::io::Read as _;
    let shown = format!("`vox {}`", args.join(" "));
    let mut child = d
        .command(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{shown} not started: {e}"))?;
    // Each pipe read on its own thread, collected with the same deadline: a process the call
    // left holding a pipe open cannot hold the give-up.
    let drain = |pipe: Option<Box<dyn std::io::Read + Send>>| {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut text = String::new();
            if let Some(mut pipe) = pipe {
                let _ = pipe.read_to_string(&mut text);
            }
            let _ = tx.send(text);
        });
        rx
    };
    let out = drain(
        child
            .stdout
            .take()
            .map(|p| Box::new(p) as Box<dyn std::io::Read + Send>),
    );
    let err = drain(
        child
            .stderr
            .take()
            .map(|p| Box::new(p) as Box<dyn std::io::Read + Send>),
    );
    let until = Instant::now() + GIVE_UP_CALL;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < until => std::thread::sleep(Duration::from_millis(100)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "{shown} timed out after {} s",
                    GIVE_UP_CALL.as_secs()
                ));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{shown} could not be waited for: {e}"));
            }
        }
    };
    let rest = |rx: std::sync::mpsc::Receiver<String>| {
        rx.recv_timeout(until.saturating_duration_since(Instant::now()))
            .unwrap_or_else(|_| "(its output not closed within the bound)".to_owned())
    };
    Ok((status, rest(out), rest(err)))
}

/// (10) The Bash step's Details, on the page that holds the Session's opening. Its button saying
/// "Hide details" is the render that opened it: the same render shows the Details, or does not.
fn details(app: &mut PhoneApp) {
    let line = app.ask(serde_json::json!({ "do": "labeled", "text": "Bash: ls", "within": 0 }));
    let entry = line["id"]
        .as_str()
        .and_then(|id| id.strip_prefix("entry-line-"))
        .map(str::to_owned);
    let Some(entry) = entry else {
        panic!(
            "PRODUCT (10): the page with the Session's opening shows no folded line for its Bash \
             step: {line}"
        );
    };
    let toggle = format!("entry-details-{entry}");
    app.tap(&toggle, "(10) the Bash step's Details");
    let said = until_shown(app, &toggle, "Hide details");
    assert!(
        said == "Hide details",
        "CANNOT MEASURE (10): the Bash step's Details, tapped, never said Hide details: {said:?}"
    );
    let shown = app.ask(
        serde_json::json!({ "do": "find", "id": format!("entry-details-text-{entry}"),
        "within": 0 }),
    );
    let text = shown["label"].as_str().unwrap_or_default();
    eprintln!(
        "(10) the Bash step's Details, opened, shows {text:?} (folded: {})",
        line["label"]
    );
    assert!(
        shown["ok"] == true && text.contains("a.txt") && text.contains("b.txt"),
        "PRODUCT (10): the Bash step's Details, opened, must show its whole output, a.txt and \
         b.txt: it shows {text:?} (shown: {})",
        shown["ok"]
    );
}

/// The label of the element `id` once it holds `text`, else what it says at the bound (the
/// caller attributes). The element not shown at all is CANNOT MEASURE.
fn until_shown(app: &mut PhoneApp, id: &str, text: &str) -> String {
    let until = Instant::now() + TIMEOUT;
    loop {
        let label = app.see(id, &format!("{id} to say {text:?}"));
        if label.contains(text) || Instant::now() >= until {
            return label;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// The screen holding `id` has left the stack: the element is gone. Not gone within [`TIMEOUT`],
/// with the app running, is CANNOT MEASURE.
fn settled(app: &mut PhoneApp, id: &str, step: &str) {
    let gone =
        app.ask(serde_json::json!({ "do": "gone", "id": id, "within": TIMEOUT.as_secs_f64() }));
    assert!(
        gone["ok"] == true,
        "CANNOT MEASURE ({step}): {id} was still on the screen after {}s; its screen: {}",
        TIMEOUT.as_secs(),
        gone["screen"]
    );
}

/// Earlier entries, as often as offered, up to `most` reads: which of the transcript's top it
/// came to, the Session's opening (`session-beginning`) or a page the app says is catching up or
/// noted (anything else it shows there).
fn pages_back(app: &mut PhoneApp, most: usize) -> String {
    for _ in 0..=most {
        let (seen, _) = app.first(
            &[
                "session-earlier",
                "session-beginning",
                "session-catching-up",
                "session-note",
            ],
            "(2) the transcript's top",
        );
        if seen != "session-earlier" {
            return seen;
        }
        app.tap("session-earlier", "(2) Earlier entries");
    }
    panic!(
        "PRODUCT (2): Earlier entries was offered {} times and never reached the Session's opening",
        most + 1
    );
}

/// What the app said of a drive under the element `id`: whether it was taken, refused or not
/// known (its accessibility value), and its words.
fn outcome(app: &mut PhoneApp, id: &str, step: &str) -> (String, String) {
    let answer = app.on(serde_json::json!({ "do": "find", "id": id }), step);
    (
        answer["value"].as_str().unwrap_or_default().to_owned(),
        answer["label"].as_str().unwrap_or_default().to_owned(),
    )
}

/// Answer the request `reference` on the screen, as a person does: Approve; Reject with `words`
/// typed as the reason; or `words` typed as the answer and sent. A refusal saying the session's
/// node has not yet read the request ("retry when observation catches up") is tapped again; still
/// so at the bound, or an outcome not known, is CANNOT MEASURE. What the app said.
pub(super) fn answer(
    app: &mut PhoneApp,
    reference: &str,
    act: &str,
    words: Option<&str>,
) -> (String, String) {
    let step = format!("({act}) {reference}");
    match (act, words) {
        ("reject", Some(why)) => app.type_in(&format!("request-why-{reference}"), why, &step),
        ("answer", Some(text)) => {
            app.type_in(&format!("request-answer-{reference}-1"), text, &step)
        }
        _ => {}
    }
    let button = match act {
        "approve" => format!("request-approve-{reference}"),
        "reject" => format!("request-reject-{reference}"),
        _ => format!("request-send-{reference}"),
    };
    let until = Instant::now() + TIMEOUT;
    loop {
        app.tap(&button, &step);
        let said = outcome(app, &format!("request-said-{reference}"), &step);
        assert!(
            said.0 != "not known",
            "CANNOT MEASURE ({act}): the app says the outcome is not known: {said:?}"
        );
        if !said.1.contains("retry when observation catches up") {
            return said;
        }
        assert!(
            Instant::now() < until,
            "CANNOT MEASURE ({act}): the session's node was still reading the request's transcript \
             after {TIMEOUT:?}: {said:?}"
        );
        std::thread::sleep(Duration::from_millis(250));
    }
}
