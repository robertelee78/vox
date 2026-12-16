#!/bin/sh
# The local release gate: run on a real Mac, on the commit to be tagged, before `git tag`.
#
#   GH_TOKEN=$(gh auth token --user robertelee78) scripts/release-gate.sh
#
# A tag is not cut unless this exits 0. It runs what CI's build-test runs, on real Mac hardware:
# fmt, clippy -D warnings, the debug suite, rustdoc -D warnings, and the release `--ignored`
# suite, with no gap accepted. And it checks **the CI run on this commit** passed, with every job
# inside two-thirds of its `timeout-minutes` (V210-14, #187). release.yml publishes only a commit
# whose CI passed on main (#186), or the explicit v0.4.44/v0.4.45 hotfix branch (ADR-058 HF-2/HF-4); this
# refuses earlier, and says which job is near its limit.
#
# **The optional proofs do not run here** (decider, 2026-10-01: "Fully optional"): the live-model
# proofs, the PRD-001 timing proofs (R40, R41, R42) and the heavy ones block nothing, here or in
# CI. They run only with vox-tui's `optional-proofs` feature, which this does not enable: in their
# place the suite runs stand-ins that print `OPTIONAL PROOF NOT RUN` and pass. They are kept ready
# for troubleshooting, and docs/release/optional-proofs.md says how to run each.
#
# Prior-release compatibility and upgrade proofs are out of v0.4.5 scope (ADR-026 F-3,
# decider 2026-10-12). Current-version product, data-integrity and security proofs remain.
#
# Needs: macOS; `pyte` importable, or VOX_PYTE_PATH set (the TUI proof); `gh`; GH_TOKEN for the
# repository's account; the Tart guest `vox-ios-proofs` (the iPhone app's journey,
# docs/release/app-proof-vm.md). Builds are polite (nice, 4 jobs) because other work shares the
# machine.
set -u

fail=0
note() { printf '%s\n' "release-gate: $*"; }
bad() { note "RED: $*"; fail=1; }

[ "$(uname -s)" = Darwin ] || { note "run this on a real Mac (the macOS gate); this is $(uname -s)"; exit 2; }
command -v gh >/dev/null 2>&1 || { note "gh is not on PATH: the CI run cannot be checked"; exit 2; }
[ -n "${GH_TOKEN:-}" ] || { note "set GH_TOKEN for the repository's account"; exit 2; }
if [ -z "${VOX_PYTE_PATH:-}" ] && ! python3 -c 'import pyte' >/dev/null 2>&1; then
  note "pyte is not importable and VOX_PYTE_PATH is unset: the TUI proof cannot run"; exit 2
fi
[ -z "$(git status --porcelain)" ] || { note "the tree is not clean; gate the commit you will tag"; exit 2; }

head=$(git rev-parse HEAD)
note "gating $head"

# Nothing excused, and no live session leaks into the proofs (the harness strips these too).
unset VOX_PROOF_ALLOW_UNPROVEN VOX_PERF_ONLY VOX_PERF_MIN_RATIO
unset CLAUDE_CODE_MESSAGING_SOCKET CLAUDE_CODE_MESSAGING_TOKEN OPENCODE_SERVER_URL VOX_HARNESS
# A harness's own session mark makes a command answer the trust-widening refusal instead of the
# attach hint, which reds proofs that run the shipped CLI as a person (ADR-031 LT-8).
unset PI_SESSION_ID CODEX_THREAD_ID VOX_SESSION CLAUDE_CODE_SESSION_ID OPENCODE_SESSION_ID

polite() { nice -n 10 env CARGO_BUILD_JOBS=4 "$@"; }

step() {
  name=$1; shift
  note "$name ..."
  if "$@"; then note "$name: ok"; else bad "$name"; fi
}

# Measure Complete protection first, while the operator's Mac is unlocked.
# The Tart guest reports class C even immediately after a successful class A set.
step "phone lock and unlock (unlocked Mac)" \
  polite cargo test --release --workspace --features vox-tui/test-knobs --test ffi_swift_proof \
  a_phone_node_stops_on_lock_and_opens_again_on_unlock -- --ignored --exact --nocapture
step "fmt" cargo fmt --all --check
step "clippy" polite cargo clippy --all-targets -- -D warnings
# The proofs build with the test-only knobs (V210-105); no shipped build has them.
step "clippy (test knobs)" polite cargo clippy --all-targets --features vox-tui/test-knobs -- -D warnings
step "debug suite" polite cargo test --workspace --no-fail-fast --features vox-tui/test-knobs
step "rustdoc" env RUSTDOCFLAGS="-D warnings" nice -n 10 cargo doc --workspace --no-deps
# ADR-025 P9 and P10 run against the mutant sender, built from this commit (as CI builds it).
if VOX_MUTANT_SENDER=$(polite scripts/build-mutant-sender.sh); then
  export VOX_MUTANT_SENDER
  note "mutant sender: $VOX_MUTANT_SENDER"
else
  bad "building the mutant sender"
fi
# The lock proof ran above; the two app journeys run in the unlocked guest below.
step "release suite (every blocking proof; each optional one says NOT RUN)" \
  polite cargo test --release --workspace --no-fail-fast --features vox-tui/test-knobs -- --ignored \
  --skip a_phone_node_stops_on_lock_and_opens_again_on_unlock \
  --skip the_iphone_app_creates_a_room_and_uses_its_menu \
  --skip the_iphone_app_makes_reopens_and_erases_the_phones_node
step "iPhone Room menu (the Tart guest)" \
  python3 scripts/ios-proofs-vm.py --features vox-tui/test-knobs the_iphone_app_creates_a_room_and_uses_its_menu
# ADR-057 IO-8, H-24: final v0.5.0's blocking journey drives the iPhone app's own screens against
# real scratch daemons built from this commit, in the guest `vox-ios-proofs`
# (docs/release/app-proof-vm.md). Never in CI.
step "the iPhone app's journey (the Tart guest)" \
  python3 scripts/ios-proofs-vm.py the_iphone_app_makes_reopens_and_erases_the_phones_node

# ---- the CI run on this commit: passed, and every job well inside its limit ----
note "CI on $head ..."
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1)
python3 - "$head" "v$version" <<'PY' || fail=1
import json, re, subprocess, sys
from datetime import datetime
head, tag = sys.argv[1:3]
repo = "robertelee78/vox"
branch = {"v0.4.44": "hotfix/v0.4.44", "v0.4.45": "hotfix/v0.4.45"}.get(tag, "main")
def gh(*a):
    return json.loads(subprocess.check_output(["gh", *a], text=True))
runs = gh("api", f"repos/{repo}/actions/workflows/ci.yml/runs", "--method", "GET",
          "-f", f"head_sha={head}", "-f", "event=push", "-f", f"branch={branch}",
          "-f", "per_page=1")["workflow_runs"]
runs = [r for r in runs if r["event"] == "push" and r["head_branch"] == branch
        and r["head_sha"] == head and r["repository"]["full_name"] == repo
        and r["head_repository"]["full_name"] == repo]
if not runs:
    print(f"release-gate: RED: no qualifying CI push run on {branch} in {repo} for {head}")
    sys.exit(1)
run = runs[0]
if run["status"] != "completed" or run["conclusion"] != "success":
    print(f"release-gate: RED: CI run {run['id']} is {run['status']}/{run['conclusion']}")
    sys.exit(1)
# timeout-minutes per job, by the job's display name prefix, from ci.yml itself.
limits, name = {}, None
for line in open(".github/workflows/ci.yml"):
    m = re.match(r"\s{4}name:\s*(.+)", line)
    if m:
        name = m.group(1).strip()
    m = re.match(r"\s{4}timeout-minutes:\s*(\d+)", line)
    if m and name:
        limits[name.split("(")[0].strip()] = int(m.group(1))
jobs = gh("run", "view", str(run["id"]), "--repo", repo, "--json", "jobs")["jobs"]
ok = True
for j in jobs:
    t = lambda s: datetime.fromisoformat(s.replace("Z", "+00:00"))
    took = (t(j["completedAt"]) - t(j["startedAt"])).total_seconds() / 60
    limit = next((v for k, v in limits.items() if j["name"].startswith(k)), None)
    if limit is None:
        print(f"release-gate: RED: no timeout-minutes found for CI job {j['name']!r}")
        ok = False
        continue
    share = took / limit
    flag = "ok" if share <= 2 / 3 else "RED: over two-thirds of its limit"
    print(f"release-gate: CI {j['name']}: {took:.1f} of {limit} min ({share:.0%}) {flag}")
    ok = ok and share <= 2 / 3
sys.exit(0 if ok else 1)
PY

if [ "$fail" -eq 0 ]; then
  note "GREEN: $head may be tagged"
  exit 0
fi
note "not green: do not tag $head"
exit 1
