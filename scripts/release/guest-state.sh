#!/usr/bin/env bash
# One guest state, then stop and release it for the other proof owners.
set -euo pipefail
apparatus=$(cd "$(dirname "$0")" && pwd)
cd "${VOX_JOURNEY_SOURCE:?exact integrated proof source required}"
state=${1:?absolute evidence directory}
name=${2:?asset label}
journey=${3:?install|update|busy|controlled-update|readiness}
dist=${4:?absolute asset directory}
expected=${5:-}
candidate=${6:-}
slot=/opt/vox-evidence/v0431/exec/with-build-slot.sh
if [[ $journey == readiness ]]; then
  mkdir /tmp/vox-guest.lock 2>/dev/null || { echo 'APPARATUS: guest lock held; readiness did not start'; exit 2; }
else
  until mkdir /tmp/vox-guest.lock 2>/dev/null; do sleep 20; done
fi
printf 'rg15 %s\n' "$$" >/tmp/vox-guest.lock/owner
restore=0
# Prints the guest's settings as "CPU=<processors> Memory=<MiB> State=<state>".
guest_settings() {
  tart get vox-app-proofs --format json |
    python3 -c 'import json,sys; r=json.load(sys.stdin); print("CPU=%s Memory=%s State=%s" % (r["CPU"], r["Memory"], r["State"]))'
}
# Busy only: sets the stopped guest back to exactly the settings read before; non-zero unless they are back and recorded.
restore_settings() {
  local now ok=0
  now=$(guest_settings) || now=unreadable
  if [[ $now != *" State=stopped" ]]; then
    echo "APPARATUS: guest not stopped (now $now); settings not restored; once stopped, set by hand: tart set vox-app-proofs --cpu $before_cpu --memory $before_memory; keeping its ownership lock" >&2
    return 1
  fi
  tart set vox-app-proofs --cpu "$before_cpu" --memory "$before_memory" || true
  after=$(guest_settings) || after=unreadable
  printf 'after: %s\n' "$after" >>"$state/guest-settings.txt" ||
    { echo "APPARATUS: after line not written to $state/guest-settings.txt; keeping its ownership lock" >&2; ok=1; }
  if [[ $after != "CPU=$before_cpu Memory=$before_memory State=stopped" ]]; then
    echo "APPARATUS: guest settings not restored: before CPU=$before_cpu Memory=$before_memory, now $after; keeping its ownership lock" >&2
    return 1
  fi
  echo "GUEST SETTINGS RESTORED: $after"
  return "$ok"
}
cleanup() {
  rc=$?
  # Once the busy settings may have changed, nothing interrupts the stop and the restore.
  [[ $restore == 0 ]] || trap '' INT TERM HUP
  if [[ -f $state/started-here ]]; then
    if ! VOX_SLOT_PRIORITY=${VOX_SLOT_PRIORITY:-3} "$slot" rg15 -- python3 "$apparatus/guest.py" stop --state "$state"; then
      echo 'APPARATUS: guest stop unconfirmed; keeping its ownership lock' >&2
      if [[ $restore == 1 ]]; then
        echo "APPARATUS: guest may still be running at CPU=$busy_cpu Memory=$busy_memory; once stopped, set by hand: tart set vox-app-proofs --cpu $before_cpu --memory $before_memory" >&2
        printf 'after: not restored, guest stop unconfirmed\n' >>"$state/guest-settings.txt" || true
      fi
      exit 2
    fi
  fi
  [[ $restore == 0 ]] || restore_settings || exit 2
  rm /tmp/vox-guest.lock/owner
  rmdir /tmp/vox-guest.lock
  exit "$rc"
}
trap cleanup EXIT
start=(python3 "$apparatus/guest.py" start --state "$state" --dist "$dist" --name "$name")
[[ $journey != readiness ]] || start+=(--readiness-only)
[[ -z $candidate ]] || start+=(--candidate-name "$name-current" --candidate-dist "$candidate")
if [[ $journey == busy ]]; then
  # Busy room only; install and update run at the guest's own settings. The guest hosts every
  # daemon of the room and the harness: with 8 processors and Tart's default disk mode the journey
  # is red on capacity, with these settings it is green (release/journeys/spike-main/report-2.md).
  # sync=none weakens only the guest image's durability against a host crash, which this journey
  # does not claim.
  busy_cpu=16 busy_memory=32768 root_disk_opts=sync=none
  host_cpu=$(sysctl -n hw.ncpu) && host_memory=$(sysctl -n hw.memsize) ||
    { echo 'APPARATUS: host size unreadable; guest unchanged' >&2; exit 2; }
  if (( host_cpu < 18 || host_memory < 64 * 1024 ** 3 )); then
    echo "APPARATUS: host has $host_cpu processors and $((host_memory / 1024 ** 3)) GiB; the busy guest settings need at least 18 and 64 GiB; guest unchanged" >&2
    exit 2
  fi
  before=$(guest_settings) || { echo 'APPARATUS: tart get vox-app-proofs unreadable; guest unchanged' >&2; exit 2; }
  [[ $before =~ ^CPU=([0-9]+)\ Memory=([0-9]+)\ State=stopped$ ]] ||
    { echo "APPARATUS: guest not stopped or settings unreadable ($before); guest unchanged" >&2; exit 2; }
  before_cpu=${BASH_REMATCH[1]} before_memory=${BASH_REMATCH[2]}
  mkdir -p "$state"
  printf 'before: %s\n' "$before" >"$state/guest-settings.txt"
  # A signal while the settings change is held until they are applied and read back, then ends the run.
  pending=
  trap 'pending=129' HUP
  trap 'pending=130' INT
  trap 'pending=143' TERM
  restore=1
  (trap '' INT TERM HUP; exec tart set vox-app-proofs --cpu "$busy_cpu" --memory "$busy_memory") ||
    { echo 'APPARATUS: tart set for the busy guest settings failed' >&2; exit 2; }
  used=$(guest_settings) || used=unreadable
  [[ $used == "CPU=$busy_cpu Memory=$busy_memory State=stopped" ]] ||
    { echo "APPARATUS: busy guest settings not applied (now $used)" >&2; exit 2; }
  printf 'run: %s root-disk-opts=%s\n' "$used" "$root_disk_opts" >>"$state/guest-settings.txt"
  trap - HUP INT TERM
  [[ -z $pending ]] || exit "$pending"
  start+=(--root-disk-opts "$root_disk_opts")
fi
VOX_SLOT_PRIORITY=${VOX_SLOT_PRIORITY:-3} "$slot" rg15 -- "${start[@]}"
[[ $journey != readiness ]] || exit 0
if [[ ! -f $state/built ]]; then
  VOX_SLOT_PRIORITY=${VOX_SLOT_PRIORITY:-3} "$slot" rg15 -- python3 "$apparatus/guest.py" build --state "$state"
  touch "$state/built"
fi
args=(python3 "$apparatus/guest.py" run --state "$state" --name "$name" --journey "$journey")
[[ -z $expected ]] || args+=(--expected-version "$expected")
[[ -z $candidate ]] || args+=(--candidate-name "$name-current")
if [[ $journey == busy ]]; then
  VOX_SLOT_PRIORITY=${VOX_SLOT_PRIORITY:-3} VOX_SLOT_EXCLUSIVE=2 "$slot" rg15 -- "${args[@]}"
else
  VOX_SLOT_PRIORITY=${VOX_SLOT_PRIORITY:-3} "$slot" rg15 -- "${args[@]}"
fi
# Successful states must stop and release the guest before returning.
exit 0
