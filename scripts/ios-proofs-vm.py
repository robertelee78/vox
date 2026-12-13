#!/usr/bin/env python3
"""Run one iPhone-simulator journey in a headless Tart macOS guest (ADR-018 §9, §10.10).

The simulator takes its data-protection keys from its Mac's keybag, so on a locked host the
journeys cannot measure. In the guest the keybag and the screen are the guest's, unlocked and
never locked. Boot, SSH, source transfer and results follow scripts/app-proofs-vm.py; setup is in
docs/release/app-proof-vm.md.

    scripts/ios-proofs-vm.py <journey>                     # this checkout, at its HEAD
    scripts/ios-proofs-vm.py --worktree DIR <journey>      # another worktree, at its HEAD
    scripts/ios-proofs-vm.py --ref origin/integrate/v0.5.0 <journey>
    scripts/ios-proofs-vm.py --mutant edit.sh <journey>    # apply, run once, restore
    scripts/ios-proofs-vm.py --features vox-tui/test-knobs <journey>
    scripts/ios-proofs-vm.py --who                         # who holds the guest

The journey runs as `cargo test -p vox-tui --release --test ffi_swift_proof <journey> -- --ignored
--exact --nocapture --test-threads=1` in the guest, with only the guest account's own environment.
Its whole output and exit status come back unchanged to `target/ios-vm-results/<time>-<commit>-<vm>/`
in the worktree (`test.log`, `test.status`). The runner's own failures say `APPARATUS:` and exit 2.
"""
import argparse
import datetime
import fcntl
import json
import os
from pathlib import Path
import shlex
import shutil
import signal
import subprocess
import re
import sys
import time

GUEST_DIR = "vox-ios-proofs"


def run(argv, **kwargs):
    return subprocess.run(argv, check=True, **kwargs)


def started(pid):
    """The process's start time as `ps` says it, or None when no such process exists."""
    out = subprocess.run(["ps", "-p", str(pid), "-o", "lstart="], capture_output=True, text=True)
    return out.stdout.strip() or None


def holder_text(state):
    """What the last runner to take the guest wrote about itself; information only."""
    try:
        return (state / "holder.json").read_text().strip()
    except OSError:
        return "(no holder record)"


def take_lock(state, record):
    """Hold run.lock with flock for the run's lifetime: the kernel lets go when the process ends,
    so a dead runner never leaves a lock that someone must judge stale and delete."""
    fd = os.open(state / "run.lock", os.O_RDWR | os.O_CREAT, 0o600)
    for _ in range(20):
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            break
        except BlockingIOError:
            time.sleep(0.1)  # A `--who` holds it shared for an instant.
    else:
        os.close(fd)
        raise RuntimeError(f"the guest is busy: {holder_text(state)}")
    (state / "holder.json").write_text(json.dumps(
        {**record, "pid": os.getpid(), "started": started(os.getpid())}, indent=2) + "\n")
    return fd


def boot(tart, vm, state):
    """Start the guest as scripts/app-proofs-vm.py does, or reuse one this runner started."""
    inventory = json.loads(run([tart, "list", "--source", "local", "--format", "json"],
                               capture_output=True, text=True).stdout)
    machine = next((row for row in inventory if vm in (row.get("Name"), row.get("name"))), None)
    if machine is None:
        raise RuntimeError(f"VM {vm!r} is missing; see docs/release/app-proof-vm.md")
    if str(machine.get("State", machine.get("state", ""))).lower() != "running":
        # Its CPUs and memory are the guest's own (`tart set`): two guests share this Mac.
        run([tart, "set", vm, "--display", "1512x982"])
        with (state / "vm.log").open("wb") as log:
            proc = subprocess.Popen([tart, "run", vm, "--no-graphics", "--no-clipboard",
                                     "--no-audio", "--no-usb-accessories", "--vnc-experimental"],
                                    stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        (state / "vm.pid").write_text(str(proc.pid))
    else:
        pid = (state / "vm.pid").read_text().strip() if (state / "vm.pid").exists() else ""
        command = subprocess.run(["ps", "-p", pid or "0", "-o", "command="],
                                 capture_output=True, text=True).stdout
        if not all(flag in command for flag in ("--no-graphics", "--no-clipboard", "--no-audio",
                                                "--no-usb-accessories")):
            raise RuntimeError("VM already running outside this runner; stop it before the isolated run")
    for _ in range(120):
        lookup = subprocess.run([tart, "ip", vm], capture_output=True, text=True)
        if lookup.returncode == 0 and lookup.stdout.strip():
            return lookup.stdout.strip()
        time.sleep(1)
    raise RuntimeError(f"guest did not obtain an address; inspect {state / 'vm.log'}")


def connect(vm, user, ip, state):
    """The runner's own key and pinned host key; the public image password only bootstraps it."""
    key = state / "id_ed25519"
    if not key.exists():
        run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)])
    known = state / "known_hosts"
    if not known.exists():
        for _ in range(60):
            scan = subprocess.run(["ssh-keyscan", "-T", "2", "-t", "ed25519", ip],
                                  capture_output=True, text=True)
            lines = [line for line in scan.stdout.splitlines() if " ssh-ed25519 " in line]
            if lines:
                known.write_text("".join(vm + " " + line.split(" ", 1)[1] + "\n" for line in lines))
                break
            time.sleep(1)
        else:
            raise RuntimeError("guest SSH did not start")
    options = ["-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={known}",
               "-o", f"HostKeyAlias={vm}", "-o", "ConnectTimeout=10", "-i", str(key)]
    destination = user + "@" + ip
    ssh = ["ssh", *options, "-o", "BatchMode=yes", destination]
    for _ in range(60):
        if subprocess.run([*ssh, "true"], stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL).returncode == 0:
            return ssh, options, destination
        if subprocess.run(["nc", "-z", "-G", "2", ip, "22"], capture_output=True).returncode == 0:
            break
        time.sleep(2)
    public = key.with_suffix(".pub").read_text().strip()
    command = "umask 077; mkdir -p ~/.ssh; printf '%s\\n' " + shlex.quote(public) + " >> ~/.ssh/authorized_keys"
    driver = state / "bootstrap.exp"
    driver.write_text('''set timeout 30
spawn -noecho {*}$argv
expect {
    -nocase -re "password:" {send -- "$env(VOX_VM_BOOTSTRAP_PASSWORD)\\r"; exp_continue}
    eof {catch wait result; exit [lindex $result 3]}
    timeout {exit 2}
}
''')
    env = dict(os.environ, VOX_VM_BOOTSTRAP_PASSWORD=os.environ.get("VOX_PROOF_VM_PASSWORD", "admin"))
    run(["expect", str(driver), "ssh", *options, "-o", "BatchMode=no", destination, command], env=env)
    return ssh, options, destination


def main(args):
    tart = os.environ.get("VOX_TART", "tart")
    vm = os.environ.get("VOX_IOS_PROOF_VM", "vox-ios-proofs")
    user = os.environ.get("VOX_PROOF_VM_USER", "admin")
    state = Path(os.environ.get("VOX_IOS_PROOF_VM_STATE",
                                str(Path.home() / "Library/Caches/vox-ios-proofs"))) / vm
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    if args.who:
        fd = os.open(state / "run.lock", os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            busy = False
        except BlockingIOError:
            busy = True
        finally:
            os.close(fd)
        print(f"ios-proofs: {vm} is held by a live runner:\n{holder_text(state)}" if busy
              else f"ios-proofs: {vm} is free")
        return 0
    if not args.journey:
        raise RuntimeError("name the journey to run")
    if not shutil.which(tart):
        raise RuntimeError("Tart is missing; see docs/release/app-proof-vm.md")
    worktree = Path(run(["git", "rev-parse", "--show-toplevel"], cwd=args.worktree,
                        capture_output=True, text=True).stdout.strip())
    if args.ref == "HEAD":
        if run(["git", "status", "--porcelain", "--untracked-files=no"], cwd=worktree,
               capture_output=True, text=True).stdout.strip():
            raise RuntimeError("commit the source first: the guest proves that exact commit")
        bundled = "HEAD"
    else:
        bundled = run(["git", "rev-parse", "--symbolic-full-name", args.ref], cwd=worktree,
                      capture_output=True, text=True).stdout.strip()
        if not bundled:
            raise RuntimeError(f"{args.ref!r} is not a ref name; name a branch or tag, or check it out")
    sha = run(["git", "rev-parse", args.ref + "^{commit}"], cwd=worktree,
              capture_output=True, text=True).stdout.strip()
    mutant = Path(args.mutant).resolve() if args.mutant else None
    if mutant is not None and not mutant.is_file():
        raise RuntimeError(f"mutant script missing: {mutant}")
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out = worktree / "target/ios-vm-results" / (stamp + "-" + sha[:9] + "-" + vm)
    record = {"holder": os.environ.get("VOX_IOS_PROOF_HOLDER", os.environ.get("USER", "?")),
              "worktree": str(worktree), "commit": sha, "journey": args.journey,
              "mutant": str(mutant) if mutant else None, "results": str(out),
              "since": stamp}
    lock = take_lock(state, record)
    try:
        return execute(args, tart, vm, user, state, worktree, bundled, sha, mutant, stamp, out)
    finally:
        (state / "holder.json").unlink(missing_ok=True)
        os.close(lock)


def host_locked():
    """Whether this Mac's screen is locked; the guest's journey does not depend on it."""
    root = subprocess.run(["ioreg", "-n", "Root", "-d1"], capture_output=True, text=True).stdout
    return "yes" if '"CGSSessionScreenIsLocked"=Yes' in root else "no"


def execute(args, tart, vm, user, state, worktree, bundled, sha, mutant, stamp, out):
    try:
        out.mkdir(parents=True)
    except FileExistsError:
        raise RuntimeError(f"APPARATUS: the results directory {out} already exists; not overwriting it")
    began = time.monotonic()
    ip = boot(tart, vm, state)
    ssh, options, destination = connect(vm, user, ip, state)
    home = run([*ssh, "printf '%s' \"$HOME\""], capture_output=True, text=True).stdout
    guest = home + "/" + GUEST_DIR
    incoming = guest + "/incoming/" + stamp
    run([*ssh, "mkdir -p " + shlex.quote(incoming)])
    bundle = out / "source.bundle"
    run(["git", "bundle", "create", "-q", str(bundle), bundled], cwd=worktree)
    sent = [str(bundle), str(Path(__file__).resolve())] + ([str(mutant)] if mutant else [])
    run(["scp", "-q", *options, *sent, destination + ":" + incoming + "/"])
    bundle.unlink()
    if mutant:
        shutil.copy(mutant, out / "mutant.sh")
    (out / "source.json").write_text(json.dumps(
        {"commit": sha, "ref": args.ref, "worktree": str(worktree), "vm": vm,
         "journey": args.journey, "test": args.test, "features": args.features,
         "mutant": str(mutant) if mutant else None}, indent=2) + "\n")
    def note(text, stream=sys.stdout):
        print("ios-proofs: " + text, file=stream, flush=True)
        with (out / "runner.log").open("a") as log:
            log.write(text + "\n")

    note(f"guest {vm} ({ip}), source {sha}, journey {args.journey}"
         + (f", mutant {mutant}" if mutant else "") + f"; host screen locked: {host_locked()}")
    remote = ["/usr/bin/python3", incoming + "/ios-proofs-vm.py", "--guest-run", guest, stamp, bundled,
              sha, args.test, args.journey, args.features or "-", mutant.name if mutant else "-"]
    result = 2
    proc = None
    try:
        with (out / "guest.log").open("wb") as log:
            proc = subprocess.Popen([*ssh, " ".join(shlex.quote(a) for a in remote)],
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            for line in proc.stdout:
                log.write(line)
                log.flush()
                sys.stdout.buffer.write(line)
                sys.stdout.buffer.flush()
            result = proc.wait()
    except KeyboardInterrupt:
        subprocess.run([*ssh, "test ! -f " + shlex.quote(guest + "/run.pid")
                        + " || kill -TERM \"$(head -1 " + shlex.quote(guest + "/run.pid") + ")\""])
        if proc is not None:
            try:
                proc.wait(timeout=60)
            except subprocess.TimeoutExpired:
                print("ios-proofs: APPARATUS: the guest did not acknowledge cancellation; the next "
                      "run stops what is left", file=sys.stderr)
        result = 130
    finally:
        copied = subprocess.run(["scp", "-q", "-r", *options,
                                 destination + ":" + guest + "/results/" + stamp + "/.", str(out)])
        if copied.returncode:
            print("ios-proofs: APPARATUS: the guest's results could not be copied", file=sys.stderr)
            result = 2
        else:
            subprocess.run([*ssh, "rm -rf " + shlex.quote(guest + "/results/" + stamp)
                            + " " + shlex.quote(incoming)])
    status = out / "test.status"
    took = f"{time.monotonic() - began:.0f} s on the host's clock"
    if result == 255:
        note("APPARATUS: the SSH connection to the guest failed", sys.stderr)
        result = 2
    if status.exists() and result == int(status.read_text()):
        note(f"the journey exited {status.read_text().strip()} ({took}); host screen locked: "
             f"{host_locked()}; results: {out}; the guest stays up (tart stop {vm})")
    else:
        note(f"APPARATUS: no verdict on the journey ({took}); results: {out}", sys.stderr)
    return result


# One run's build and simulator write at most this much: a cold build of the release, macOS and
# simulator slices (about 5 GB), the app's build (under 1 GB), the simulator device and the
# journey's scratch (about 1.5 GB), with room to spare. The guest refuses a run that would not
# leave the product's pull reserve (`RESERVE`, read from the commit) after it.
RUN_ROOM = 12_000_000_000


def gigabytes(n):
    return f"{n / 1e9:.1f} GB"


def leftovers(guest, stamp, env, say):
    """Remove what earlier runs left behind; every run makes its own anew.

    A run whose host runner died can still be here when the next run arrives; the next run's
    transfer lands before it stops this one. Only transfers older than this run's own (stamps are
    UTC times) are ever removed. The rest is safe to remove: a newer run waits for this process to
    have exited before it builds, uses the temporary root or makes a simulator."""
    for old in (guest / "incoming").iterdir():
        if old.name < stamp:
            shutil.rmtree(old, ignore_errors=True)
    # A run's xcodebuild logs (`Vox-<hash>`, a new hash every run, 0.2 to 0.5 GB each).
    for old in (Path(env["HOME"]) / "Library/Developer/Xcode/DerivedData").glob("Vox-*"):
        shutil.rmtree(old, ignore_errors=True)
    # The journeys' temporary root is the runner's own (`TMPDIR`): a killed journey's scratch.
    shutil.rmtree(env["TMPDIR"], ignore_errors=True)
    Path(env["TMPDIR"]).mkdir()
    listed = json.loads(subprocess.run(["xcrun", "simctl", "list", "devices", "-j"], env=env,
                                       capture_output=True, text=True).stdout or "{}")
    for devices in listed.get("devices", {}).values():
        for device in devices:
            if device.get("name", "").startswith("vox-phone-proof-"):
                say(f"deleting abandoned simulator {device['name']}")
                subprocess.run(["xcrun", "simctl", "shutdown", device["udid"]], env=env,
                               capture_output=True)
                subprocess.run(["xcrun", "simctl", "delete", device["udid"]], env=env,
                               capture_output=True)


def guest_run(guest, stamp, bundled, sha, test, journey, features, mutant):
    """Inside the guest: check out the commit, apply a mutant, run the journey, restore."""
    guest = Path(guest)
    incoming = guest / "incoming" / stamp
    results = guest / "results" / stamp
    results.mkdir(parents=True)
    source = guest / "source"
    model = run(["/usr/sbin/sysctl", "-n", "hw.model"], capture_output=True, text=True).stdout
    if not model.startswith("VirtualMac"):
        raise RuntimeError("guest mode requires a macOS virtual machine")

    def say(text):
        print(f"ios-proofs(guest): {text}", flush=True)

    # The host lock says no other runner lives, so a run still here was abandoned by a dead one.
    # It is the same process only if its start time matches too: a PID can be reused.
    pidfile = guest / "run.pid"
    if pidfile.exists():
        old, when = (pidfile.read_text().split("\n", 1) + [""])[:2]
        if when.strip() and started(old) == when.strip():
            say(f"stopping the abandoned run {old} and its journey; waiting for it to exit")
            os.kill(int(old), signal.SIGTERM)
            # It ends its journey (up to 30 s), then cleans up after itself, as any run does.
            for _ in range(180):
                if started(old) != when.strip():
                    break
                time.sleep(1)
            else:
                raise RuntimeError(f"APPARATUS: the abandoned guest run {old} did not exit within "
                                   "180 s of being stopped; not starting over it")
            say(f"the abandoned run {old} has exited")
    pidfile.write_text(f"{os.getpid()}\n{started(os.getpid())}\n")
    home = os.environ["HOME"]
    env = {"HOME": home, "USER": os.environ.get("USER", ""), "LOGNAME": os.environ.get("LOGNAME", ""),
           "SHELL": "/bin/zsh", "LANG": "en_US.UTF-8", "TERM": "dumb",
           "TMPDIR": str(guest / "tmp"),
           "PATH": f"{home}/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
           "RUSTC_WRAPPER": "", "CARGO_PROFILE_RELEASE_STRIP": "none"}
    Path(env["TMPDIR"]).mkdir(exist_ok=True)

    def step(*argv, cwd=source):
        done = subprocess.run(argv, cwd=cwd, env=env, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True)
        print(done.stdout, end="", flush=True)
        if done.returncode:
            raise RuntimeError(f"`{' '.join(argv)}` exited {done.returncode}")
        return done.stdout

    child = None

    def cancel(_signum, _frame):
        raise KeyboardInterrupt

    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, cancel)
    try:
        if subprocess.run(["xcodebuild", "-version"], env=env, capture_output=True).returncode:
            raise RuntimeError("Xcode is missing in the guest (`xcodebuild -version` failed)")
        step("sw_vers", cwd=guest)
        step("xcodebuild", "-version", cwd=guest)
        step("xcrun", "simctl", "list", "runtimes", "iOS", cwd=guest)
        leftovers(guest, stamp, env, say)
        if not source.exists():
            step("git", "init", "-q", str(source), cwd=guest)
        step("git", "fetch", "-q", "--no-tags", str(incoming / "source.bundle"), bundled)
        step("git", "checkout", "-q", "--force", "--detach", sha)
        step("git", "clean", "-q", "-ffdx", "-e", "/target")
        if not Path(home, ".cargo/bin/rustup").exists():
            step("curl", "--proto", "=https", "--tlsv1.2", "-fsSL", "https://sh.rustup.rs",
                 "-o", str(guest / "rustup-init.sh"), cwd=guest)
            step("sh", str(guest / "rustup-init.sh"), "-y", "--profile", "minimal",
                 "--default-toolchain", "none", cwd=guest)
        step("rustup", "toolchain", "install")
        step("rustup", "target", "add", "aarch64-apple-ios", "aarch64-apple-ios-sim")
        step("rustc", "--version")
        found = re.search(r"pub const RESERVE: u64 = ([\d_]+);", (
            source / "crates/vox-core/src/node/pulls.rs").read_text())
        if not found:
            raise RuntimeError("APPARATUS: cannot read the product's pull reserve (RESERVE in "
                               "crates/vox-core/src/node/pulls.rs)")
        floor = int(found.group(1).replace("_", "")) + RUN_ROOM
        free = shutil.disk_usage(home).free
        if free < floor + RUN_ROOM:
            # Debug artefacts gain new hashes run after run (about 0.5 GB each); all rebuildable.
            shutil.rmtree(source / "target/debug", ignore_errors=True)
            pruned, free = free, shutil.disk_usage(home).free
            say(f"{gigabytes(pruned)} free: removed target/debug; now {gigabytes(free)} free")
        if free < floor:
            raise RuntimeError(f"APPARATUS: guest has {gigabytes(free)} free; needs at least "
                               f"{gigabytes(floor)} (the product's pull reserve plus "
                               f"{gigabytes(RUN_ROOM)} for one run)")
        say(f"guest disk: {gigabytes(free)} free (floor {gigabytes(floor)})")
        if mutant != "-":
            step("bash", str(incoming / mutant))
            diff = step("git", "diff")
            (results / "mutant.diff").write_text(diff)
            if not diff.strip():
                raise RuntimeError("the mutant script changed nothing")
            say("mutant applied (mutant.diff)")
        locked = subprocess.run(["ioreg", "-n", "Root", "-d1"], capture_output=True, text=True).stdout
        say("guest screen locked: " + ("yes" if '"CGSSessionScreenIsLocked"=Yes' in locked else "no"))
        command = ["cargo", "test", "-p", "vox-tui", "--release"] \
            + (["--features", features] if features != "-" else []) \
            + ["--test", test, journey, "--", "--ignored", "--exact", "--nocapture",
               "--test-threads=1"]
        say("running: " + " ".join(shlex.quote(a) for a in command))
        began = time.monotonic()
        echo = True
        with (results / "test.log").open("wb") as log:
            child = subprocess.Popen(command, cwd=source, env=env, stdin=subprocess.DEVNULL,
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                     start_new_session=True)
            for line in child.stdout:
                log.write(line)
                log.flush()
                if echo:
                    try:
                        sys.stdout.buffer.write(line)
                        sys.stdout.buffer.flush()
                    except OSError:
                        echo = False  # The host went away; the run still ends and keeps its log.
            status = child.wait()
        (results / "test.status").write_text(f"{status}\n")
        say(f"cargo test exited {status} after {time.monotonic() - began:.0f} s (build and journey)")
        # `--ignored --exact` with a misspelled or non-ignored name runs nothing and exits 0;
        # a build that fails runs nothing either. Neither is a verdict on the journey.
        text = (results / "test.log").read_text(errors="replace")
        counts = re.findall(r"(?m)^test result: \w+\. (\d+) passed; (\d+) failed; (\d+) ignored", text)
        ran = sum(int(p) + int(f) for p, f, _ in counts)
        named = re.search(r"(?m)^test " + re.escape(journey) + r" \.\.\. ", text)
        if ran != 1 or not named:
            raise RuntimeError(f"APPARATUS: journey {journey} selected {ran} tests"
                               + ("" if counts else " (no test result: see test.log)"))
        return status
    except KeyboardInterrupt:
        if child is not None and child.poll() is None:
            os.killpg(child.pid, signal.SIGTERM)
            try:
                child.wait(timeout=30)
            except subprocess.TimeoutExpired:
                os.killpg(child.pid, signal.SIGKILL)
        say("cancelled")
        return 130
    finally:
        # The PID record outlives the restore: a replacement run must find this one until then.
        try:
            if mutant != "-" and source.exists():
                restored = subprocess.run(["git", "checkout", "-q", "--force", sha], cwd=source, env=env)
                if restored.returncode == 0:
                    restored = subprocess.run(["git", "clean", "-q", "-ffd"], cwd=source, env=env)
                check = subprocess.run(["git", "status", "--porcelain"], cwd=source, env=env,
                                       capture_output=True, text=True)
                if restored.returncode or check.returncode or check.stdout.strip():
                    raise RuntimeError("APPARATUS: the mutant was not undone (checkout exit "
                                       f"{restored.returncode}, status exit {check.returncode}):\n"
                                       + check.stdout)
                say("mutant undone: the checkout is the commit again")
        finally:
            leftovers(guest, stamp, env, say)
            pidfile.unlink(missing_ok=True)


def cancel_host(_signum, _frame):
    raise KeyboardInterrupt


if __name__ == "__main__":
    try:
        if len(sys.argv) > 1 and sys.argv[1] == "--guest-run":
            sys.exit(guest_run(*sys.argv[2:10]))
        parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
        parser.add_argument("journey", nargs="?")
        parser.add_argument("--worktree", default=str(Path(__file__).resolve().parent.parent))
        parser.add_argument("--ref", default="HEAD")
        parser.add_argument("--test", default="ffi_swift_proof")
        parser.add_argument("--features")
        parser.add_argument("--mutant", help="a shell script run in the guest checkout before the build")
        parser.add_argument("--who", action="store_true", help="say who holds the guest")
        signal.signal(signal.SIGTERM, cancel_host)
        sys.exit(main(parser.parse_args()))
    except (RuntimeError, subprocess.CalledProcessError, OSError) as error:
        # A failure while restoring a mutant can follow another; say both.
        for failure in ([error.__context__] if isinstance(error.__context__, RuntimeError) else []) + [error]:
            message = str(failure)
            print(f"ios-proofs: {message if message.startswith(('PRODUCT:', 'APPARATUS:')) else 'APPARATUS: ' + message}",
                  file=sys.stderr)
        sys.exit(2)
