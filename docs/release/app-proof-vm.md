# App proofs in a macOS guest

`scripts/app-proofs.sh` runs in a headless macOS guest on this Apple Silicon Mac by
default. It remains an optional developer tool; it runs in no CI workflow.
The guest owns the screen, keyboard focus and pasteboard used by XCTest. Tart uses
Virtualization.framework. The runner disables its host window, clipboard sharing,
audio and USB accessories. No administrator command is needed.

Install [Tart](https://github.com/openai/tart/blob/main/docs/quick-start.md), then
clone an image with Xcode already installed:

```sh
brew install openai/tools/tart
tart clone ghcr.io/cirruslabs/macos-tahoe-xcode:latest vox-app-proofs
scripts/app-proofs.sh FirstRunProof
```

The official release archive is an alternative to Homebrew. Keep `tart.app` intact
and set `VOX_TART` to its `Contents/MacOS/tart` executable. The VM image is large:
check its reported download size and available disk space before cloning.

Commit the source first. The runner bundles that exact commit, transfers it to the
guest over SSH, installs the repository's Rust toolchain in the guest account, and
builds the app there. It uses its own SSH key and known-hosts file under
`~/Library/Caches/vox-app-proofs/vox-app-proofs`, without changing the person's SSH
configuration. Cirrus images have the public bootstrap account `admin` with password
`admin`; `VOX_PROOF_VM_USER` and `VOX_PROOF_VM_PASSWORD` select another guest account.
`VOX_PROOF_VM` selects another already-cloned VM. Only a VM started by this runner
with its isolation flags may be reused.

For a fresh guest account, the runner records `no` for Vox's default first-run
answer if none exists. It preserves an existing answer and never starts Vox on
that default profile. This lets the proof's safety guard recognize the first-run
question as belonging to its separate scratch config.

The preflight checks developer mode in the guest. If macOS requests UI automation
approval, or Vox needs notification permission, approve it **inside the guest**.
The guest's VNC endpoint is recorded in its `vm.log` under the cache directory.
Use a VNC client confined to the guest for interactive UI evaluation; do not open
Tart's host window or turn on clipboard sharing. Notification cases need permission
and Focus off in the guest, just as on a physical Mac.

Results come back to `target/app-proof-results/<time>-<commit>/`, including the
guest log, source identity, and `AppProofs.xcresult` with XCTest's screenshots and
attachments. A red still copies its results. The guest remains running for a UI
evaluation; stop it with `tart stop vox-app-proofs` when finished. A concurrent run
is refused by the cache's `run.lock`; inspect a stopped runner before removing a
stale lock. In the guest, a run removes a guest `run.lock` whose supervisor is gone (a guest
stopped right after a run can keep one) and earlier runs' `source-*` checkouts; under twice
14 GB plus the product's pull reserve free it removes the rebuildable `build-cache/debug`, and
under 14 GB plus the reserve it refuses with `APPARATUS`.

```sh
scripts/app-proofs.sh                         # suite, with its stated optional omissions
scripts/app-proofs.sh FirstRunProof           # all FirstRunProof cases
scripts/app-proofs.sh FirstRunProof/testANewPersonMakesTheirNodeAndARoomInTheApp
VOX_PROOF_FROM=6 scripts/app-proofs.sh FirstRunProof
```

Selected Sessions journey steps run alone with `VOX_PROOF_STEP`. `private-history` proves, in the app,
that Cancel is offered and enabled beside a stopped author's pending recovery request, shows
cancelled, and still shows cancelled after the author resumes and sends a fresh prompt (the user
outcome; late-poll orderings are not controlled). It builds the ADR-059
authority candidate into the embedded node and every `vox` of the run, in target directories
of their own; an unset `XCFRAMEWORK_FEATURES` builds what ships, and the guest runner passes it
on from the host:

```sh
XCFRAMEWORK_FEATURES=authority-candidate VOX_PROOF_STEP=private-history \
    scripts/app-proofs.sh FirstRunProof/testSessionsAreDrivenWhereTheyAreShown
```

Use `VOX_PROOF_STEP=private-history-before` with the same command for bounded author recovery:
the reader holds older Sessions, misses an ended Session, then receives a newer current Session.
Recovering from that newer Session must expose the missed Session's original prompt. This does
not establish complete older-history coverage.

For a deliberate physical-host run, name it explicitly:

```sh
scripts/app-proofs.sh --host FirstRunProof
```

It prints the screen/focus/clipboard notice before reading the pasteboard. This
mode takes the physical desktop. `VOX_PROOF_VM_GUEST=1` is internal to the runner
and is refused on a physical Mac. Every Vox process in either mode still uses the
existing suite's scratch data and config directories.

The suite builds its own isolated proof app. `VOX_PROOF_APP` naming an installed
release is refused; it is not a way to prove an installed app.

The iPhone-simulator journeys in `crates/vox-tui/tests/ffi_swift_proof.rs` cannot measure on a
locked Mac: the simulator takes its data-protection keys from its Mac's keybag.
`scripts/ios-proofs-vm.py` runs one of them in the guest `vox-ios-proofs`, a clone of
`vox-app-proofs` with Xcode 27.2 and the iOS 27.2 simulator runtime, whose own screen lock, screen
saver and sleep are off, and which has tmux (`brew install tmux`) for the Session stand-in the
phone's Session leg types into (`support/claude_pane_standin.py`). It boots, reaches and feeds the
guest as above, from the committed tree of the worktree it is given, and keeps the guest's build between runs. The journey's output and
exit status come back unchanged to `target/ios-vm-results/<time>-<commit>-<guest>/` (`test.log`,
`test.status`); the runner's own failures say `APPARATUS`. `--mutant` runs a script that makes
one edit in the guest's checkout, runs the journey once and restores the checkout. One run holds
the guest at a time, by a lock its process holds and that ends with it; `--who` names the holder.
A journey name that selects no test, a build that runs none, and a mutant not undone are
`APPARATUS`. A second guest, `vox-ios-proofs-2`, a clone of the first, runs another journey at
the same time: `VOX_IOS_PROOF_VM=vox-ios-proofs-2` selects it, with its own lock, state
directory, SSH key and address. Each has 8 CPUs and 32 GB (`tart set`; the runner keeps a
guest's own size). macOS runs two macOS guests at a time, so `vox-app-proofs` stays stopped
while both run. Before and after each run the runner removes what runs leave in a guest (their
xcodebuild logs, simulators, scratch and old transfers); it removes the rebuildable debug build
when space runs short, and refuses with `APPARATUS` a run that would leave less than the
product's pull reserve (`RESERVE` in `crates/vox-core/src/node/pulls.rs`) plus 12 GB for the run.

```sh
scripts/ios-proofs-vm.py the_iphone_app_makes_reopens_and_erases_the_phones_node
scripts/ios-proofs-vm.py --worktree ../other --mutant edit.sh the_iphone_app_makes_reopens_and_erases_the_phones_node
scripts/ios-proofs-vm.py --who
```

The iPhone app's journey, `the_iphone_app_makes_reopens_and_erases_the_phones_node`, blocks the
release (ADR-057 IO-8; final v0.5.0's claims, H-24): `scripts/release-gate.sh` skips it in its
release suite and runs it once through this runner, in `vox-ios-proofs`, on the commit it gates.
It runs in no CI workflow. The standalone Room menu journey runs in the same guest.
Start the gate on an unlocked Mac and keep it unlocked through the first step, phone lock/unlock.
Only the host simulator demonstrated Complete file protection; the guest reported class C
immediately after setting class A. All three journeys must pass.
