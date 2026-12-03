#!/usr/bin/env python3
"""Real-binary RG-4 registration, startup and hook journeys."""
import fcntl
import json
import os
from pathlib import Path
import socket
import signal
import subprocess
import sys
import tempfile
import time

VOX, CASE = sys.argv[1:3]
ROOT = Path(tempfile.mkdtemp(prefix="vrg4-", dir="/tmp"))
DATA, CFG, WORK = ROOT / "d", ROOT / "c", ROOT / "work"
for d in (DATA, CFG, WORK, ROOT / "home"):
    d.mkdir()
ENV = {k: os.environ[k] for k in ("PATH", "TMPDIR") if k in os.environ}
ENV.update(VOX_DATA_DIR=str(DATA), VOX_CONFIG_DIR=str(CFG), HOME=str(ROOT / "home"),
           VOX_PROXY="127.0.0.1:0", VOX_LISTEN="127.0.0.1:0",
           VOX_TEST_KEYCHAIN=str(ROOT / "keychain"))
if sys.platform == "darwin":
    made = subprocess.run(["/usr/bin/security", "create-keychain", "-p", "", str(ROOT / "keychain")],
                          capture_output=True, text=True)
    assert made.returncode == 0, "APPARATUS: scratch Keychain: " + made.stderr
PASS = ROOT / "pass"
PASS.write_text("\n")
children = []
paused = set()
print("[RG4] scratch", ROOT, flush=True)

def run(args, text="", extra=None, check=True):
    env = dict(ENV, **(extra or {}))
    p = subprocess.run([VOX, *args], input=text, text=True, capture_output=True,
                       cwd=WORK, env=env)
    print("[command]", json.dumps(args), "exit", p.returncode, "\n" + p.stdout + p.stderr, flush=True)
    if check:
        assert p.returncode == 0, f"PRODUCT: command refused: {args}: {p.stdout}{p.stderr}"
    return p

def wait(pred, what):
    end = time.monotonic() + 90
    while not pred():
        assert time.monotonic() < end, f"APPARATUS: staging not reached: {what}; scratch {ROOT}"
        time.sleep(0.02)

def pid():
    try:
        return int((DATA / ".daemon/lock").read_text().strip())
    except (OSError, ValueError):
        return None

def start(extra=None):
    err = open(ROOT / f"daemon-{len(children)}.log", "w")
    p = subprocess.Popen([VOX, "daemon"],
                         env=dict(ENV, **(extra or {})), stdin=subprocess.DEVNULL,
                         stdout=err, stderr=err)
    children.append(p)
    wait(lambda: (DATA / ".daemon/vox.sock").exists(), "daemon socket")

def create(name):
    run(["node", "create", name, "--passphrase-file", str(PASS)])

def room(name="agent"):
    run(["room", "create", "--node", name, "--name", "retry", "--passphrase-file", "-"], "room passphrase\n")
    return run(["room", "list", "--node", name]).stdout.split()[0]

def hook_command(session, cwd=WORK, room_id=None):
    env = dict(ENV, CLAUDE_CODE_ENTRYPOINT="cli")
    if room_id:
        env["VOX_ROOM"] = room_id
    event = json.dumps(dict(session_id=session, hook_event_name="UserPromptSubmit",
                            cwd=str(cwd), prompt="continue", transcript_path=str(ROOT / "transcript")))
    p = subprocess.Popen([VOX, "agent", "hook", "--node", "agent"], cwd=cwd, env=env,
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         text=True)
    p.stdin.write(event)
    p.stdin.close()
    p.stdin = None
    children.append(p)
    return p

def sessions(r):
    return run(["room", "sessions", r, "--node", "agent", "--json"], check=False).stdout

def session_rows(r):
    return [json.loads(line) for line in sessions(r).splitlines() if line.startswith("{")]

def open_sessions(r):
    return {row["id"] for row in session_rows(r) if row.get("open") is True}

def release(base, phase):
    with socket.socket(socket.AF_UNIX) as s:
        s.connect(str(base.with_suffix(f".{phase}.release")))

def registrations():
    errors = []
    transcript = ROOT / "transcript"
    transcript.write_text("")
    r = room()
    for i in range(9):
        seeded = hook_command(f"rg4-nine-{i}", room_id=r)
        print("[initial registration]", seeded.communicate(), flush=True)
    run(["daemon", "--restart"])
    wait(lambda: "Ready" in run(["node", "list"], check=False).stdout, "restarted agent Ready")
    # The kernel's real registration lock, not a sleep or a fake busy response.
    directory = next(DATA.glob("**/sessions"))
    lock_path = directory.with_suffix(".lock")
    with open(lock_path, "a+") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        hooks = [hook_command(f"rg4-nine-{i}", room_id=r) for i in range(9)]
        def reached():
            if any(p.poll() is not None for p in hooks):
                return True
            result = subprocess.run(["lsof", "-p", str(pid()), "-Fn"], capture_output=True, text=True)
            return str(lock_path) in result.stdout
        wait(reached, "a registration opens the held lock")
        fcntl.flock(held, fcntl.LOCK_UN)
    outputs = [p.communicate() for p in hooks]
    for p, (out, err) in zip(hooks, outputs):
        print("[registration]", p.returncode, out, err, flush=True)
    if any("session registration is busy" in out + err or "LockBusy" in out + err
           for out, err in outputs):
        errors.append("nine restarted Sessions were refused by the held registration lock")
    if not errors:
        wait(lambda: {f"rg4-nine-{i}" for i in range(9)} <= open_sessions(r),
             "all nine restarted Sessions appear in the room")

    run(["room", "create", "--node", "agent", "--name", "retry-two", "--passphrase-file", "-"],
        "room passphrase\n")
    second = next(line.split()[0] for line in run(["room", "list", "--node", "agent"]).stdout.splitlines()
                  if "retry-two" in line)
    mode = directory.stat().st_mode & 0o777
    directory.chmod(0o500)
    try:
        try:
            probe = directory / "permission-probe"
            probe.write_text("must not write")
        except PermissionError:
            pass
        else:
            probe.unlink()
            raise AssertionError("APPARATUS: read-only registration directory did not refuse a real write")
        moved = run(["agent", "room", second, "--node", "agent", "--session", "rg4-nine-1"], check=False)
        if moved.returncode == 0:
            errors.append("a room move was acknowledged while its registration could not be saved: " + moved.stdout)
        with transcript.open("a") as stream:
            stream.write(json.dumps({"type": "custom-title", "customTitle": "rg4-unsaved-name",
                                     "sessionId": "rg4-nine-0"}) + "\n")
        def rename_attempted():
            log = (DATA / ".daemon/log").read_text()
            if (ROOT / "daemon-0.log").exists():
                log += (ROOT / "daemon-0.log").read_text()
            return "Session name was not changed" in log or "rg4-unsaved-name" in sessions(r)
        wait(rename_attempted, "native rename reached the refused registration save")
        if "rg4-unsaved-name" in sessions(r):
            errors.append("the room published a renamed Session even though its registration save was refused")
    finally:
        directory.chmod(mode)

    with transcript.open("a") as stream:
        stream.write(json.dumps({"type": "custom-title", "customTitle": "rg4-saved-name",
                                 "sessionId": "rg4-nine-0"}) + "\n")
    wait(lambda: "rg4-saved-name" in sessions(r), "rename succeeds after storage is writable")
    run(["agent", "room", second, "--node", "agent", "--session", "rg4-nine-1"])
    wait(lambda: "rg4-nine-1" in sessions(second), "the same Session moves after storage is writable")
    assert not errors, "PRODUCT: " + "; ".join(errors)
    print("VERDICT GREEN: nine restarted Sessions waited; refused rename/move saves were not acknowledged; both worked after repair",
          flush=True)

def startup():
    r = room()
    run(["room", "create", "--node", "agent", "--name", "gate-only", "--passphrase-file", "-"],
        "room passphrase\n")
    gate_room = next(line.split()[0] for line in run(["room", "list", "--node", "agent"]).stdout.splitlines()
                     if "gate-only" in line)
    protected = ROOT / "sibling.pass"
    protected.write_text("identity passphrase\n")
    run(["node", "create", "sibling", "--passphrase-file", str(protected)])
    run(["node", "unlock", "sibling", "--passphrase-file", str(protected)])
    room("sibling")
    run(["node", "lock", "sibling"])
    base = ROOT / "startup"
    for phase in ("policy", "rooms"):
        base.with_suffix(f".{phase}.arm").write_text("hold")
    p = subprocess.Popen([VOX, "node", "unlock", "sibling", "--passphrase-file", str(protected)],
                         env=ENV, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    children.append(p)
    wait(lambda: base.with_suffix(".policy.selected").exists(), "sibling owns policy gate")
    opening_session = "rg4-policy-session"
    opening_hook = hook_command(opening_session, room_id=r)
    wait(lambda: (DATA / "nodes/agent/sessions" / f"{opening_session}.json").is_file(),
         "the shipped hook retains its pending Session registration")
    # Record what the shipped product answers at both boundaries, not a read-count timer.
    run(["status", "--node", "agent", "--json"])
    # A post that meets the held policy installation is kept, not refused (465f2345e): start it
    # now and judge it only after the release, by its answer and by what the room shows.
    held_post = subprocess.Popen([VOX, "room", "post", gate_room, "--node", "agent", "rg4-policy-held"],
                                 cwd=WORK, env=ENV, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    children.append(held_post)
    assert opening_session not in open_sessions(r), "PRODUCT: Session opening bypassed the held policy installation"
    assert held_post.poll() is None, "PRODUCT: a post made while the policy installation was held was answered before it, not kept: " \
        + " ".join(held_post.communicate())
    assert "rg4-policy-held" not in run(["room", "read", gate_room, "--node", "agent"], check=False).stdout, \
        "PRODUCT: a post was accepted while the policy installation was held"
    release(base, "policy")
    wait(lambda: base.with_suffix(".rooms.selected").exists(), "sibling has installed policy")
    starting = run(["node", "list"])
    assert any(line.split()[:2] == ["sibling", "Attaching"] for line in starting.stdout.splitlines()), \
        "APPARATUS: sibling startup completed before the room-startup hold"
    run(["status", "--node", "sibling", "--json"], check=False)
    gate_answer = run(["room", "post", gate_room, "--node", "agent", "rg4-policy-installed"], check=False)
    release(base, "rooms")
    attach_out, attach_err = p.communicate()
    print("[sibling attach]", p.returncode, attach_out, attach_err, flush=True)
    assert p.returncode == 0, f"PRODUCT: sibling failed to attach: {attach_out}{attach_err}"
    hook_out, hook_err = opening_hook.communicate()
    assert opening_hook.returncode == 0, f"PRODUCT: the pending hook failed: {hook_out}{hook_err}"
    wait(lambda: opening_session in open_sessions(r), "the original registered Session opens with no new hook")
    assert gate_answer.returncode == 0, "PRODUCT: policy is installed but the sibling's room operation was refused: " + gate_answer.stdout + gate_answer.stderr
    held_out, held_err = held_post.communicate()
    print("[held post]", held_post.returncode, held_out, held_err, flush=True)
    assert held_post.returncode == 0, "PRODUCT: the post kept across the policy installation was refused: " + held_out + held_err
    assert "rg4-policy-held" in run(["room", "read", gate_room, "--node", "agent"]).stdout, \
        "PRODUCT: the post kept across the policy installation was accepted but the room does not show it"
    print("VERDICT GREEN: installed policy no longer gates the sibling's room operation; the post kept across it is accepted and shown; the original Session opens without another hook", flush=True)

def riders():
    repo, linked = ROOT / "repository", ROOT / "linked"
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "worktree", "add", "--orphan", "-b", "linked", str(linked)], check=True)
    h = hook_command("rg4-linked-offer", cwd=linked)
    out, err = h.communicate()
    print("[linked worktree offer]", out, err, flush=True)
    errors = []
    if f"this repo ({repo.resolve()})" not in out:
        errors.append(f"linked-worktree offer must name repository {repo.resolve()}, not {linked.resolve()}: {out}{err}")
    # Bind this registered start explicitly to an operator decision, then try to shadow it.
    (DATA / "rooms").write_text(f"repo {repo}\n    room none\n")
    (DATA / "rooms").chmod(0o600)
    refused = run(["agent", "room", "--node", "agent", "--session", "rg4-linked-offer", "--none"], check=False)
    if not (refused.returncode != 0 and "operator" in refused.stderr.lower() and "own terminal" in refused.stderr):
        errors.append(f"--none refusal must name who may change the map: {refused.stdout}{refused.stderr}")
    assert not errors, "PRODUCT: " + "; ".join(errors)
    print("VERDICT GREEN: linked-worktree offer names repository; refusal names operator authority", flush=True)

try:
    startup_env = {"VOX_TEST_HOLD_IDENTITY_STARTUP": str(ROOT / "startup")} if CASE == "startup" else None
    start(startup_env)
    create("agent")
    wait(lambda: "Ready" in run(["node", "list"], check=False).stdout, "agent Ready")
    # Seed the directory with a real saved registration before taking its lock.
    if CASE == "registration":
        h = hook_command("rg4-seed")
        print(h.communicate(), flush=True)
        registrations()
    elif CASE == "startup":
        startup()
    elif CASE == "riders":
        riders()
    else:
        raise AssertionError("APPARATUS: unknown journey " + CASE)
finally:
    for p in paused:
        os.kill(p, signal.SIGCONT)
    current = pid()
    if current:
        try:
            os.kill(current, signal.SIGTERM)
        except ProcessLookupError:
            pass
    for child in reversed(children):
        if child.poll() is None:
            child.kill()
        child.wait()
    print("[RG4] retained scratch", ROOT, flush=True)
