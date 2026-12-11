# User manual evidence map

Updated: 2026-10-15 for the v0.4.5 source/documentation pass. Prior walkthrough records below
remain historical evidence at their stated revisions. Scope: ADR-027 M27.1 / work item #421. This is maintainer evidence, not a chapter in the public navigation manifest. Source
inspection is not an execution test.

## v0.4.13 target-version updater ownership candidate (#1090)

The operator corrected M-29b's architecture: the installed binary is to download and verify
the target updater, then transfer control before installed-state or app/daemon changes.
Post-install plugin delegation is removed, not extended.

Source `36d9f9c8b38062336ad2b9f98458e0fed5072dba` was compiled as actual bootstrap-capable
0.4.12 and target 0.4.13 fixtures. The 0.4.12 fixture is not the untouched published 0.4.12:
that older binary does not call the new pre-publication entrypoint. In a fresh scratch macOS
guest, a temporary target `update-apply` process held the installation lock while the app
still reported 0.4.12. It then installed 0.4.13, restarted the daemon, restored the node Ready,
relaunched the exact app with its original data/config/HOME despite a different updater
profile, and preserved the exact saved room message.

A real immutable older-backup directory produced a truthful cleanup refusal after handoff.
After that obstruction was removed, a frozen pre-fix binary left retained work pending when
the next updater asset returned 404; corrected code repaired it without repeating completed
handoff, while still returning failure for the unavailable upgrade. Clean upgrade, local
rollback and closed-app version changes passed. The unrelated running app kept its exact
launch identity. A separate owned standalone install checked without upgrading, then installed
the target and restored Ready with exactly one engine-asset download.

The first runtime attempt exposed a real creation-mode defect: tempfile directories defaulted
to 0755 under umask 0022, but the target required 0700. Creation now explicitly requests 0700;
the consumer's strict guard was not weakened. Source review alone missed that defect.

Reviewed-plan execution then rebuilt product source `d2b4fa87d4b5daf5c2972a809c4c50f931b382b6`;
`0352e21aba96a4b13f92f2413b93a6f4b828c45e` adds the independently approved ADR/plan.
A fresh native 0.4.12 → 0.4.13 journey again observed `update-apply` before publication,
then the replacement app, its exact original profile, Ready node and saved message.
A separate normal-feature rollback exposed a swallowed daemon-readiness failure: the old
wrapper returned zero; the rebuilt command returned nonzero and no successful next-step message.
That after-fixture retained the same version, so it is restart-failure evidence, not a
version-changing rollback claim.

Actual x86-64 Linux binaries passed check without mutation, update, rollback, Ready service
and saved-message retention. An installation under a real non-UTF-8 pathname updated at its
exact byte path. The first container lacked a reaping init; its defunct old daemon caused a
shutdown-bound refusal. Repeating under `--init` corrected that apparatus fault. Cross-build
and Linux-target Clippy used native-arm Rust after the emulated x86 compiler itself crashed.

These are source-bound controlled ad-hoc/loopback observations, not public Developer ID or
notarization acceptance. Mac receipts are under
`/private/tmp/vox1007-practical-42qu344_/v0413-reviewed-plan-*` and
`v0413-standalone-restart-false-success-*`; Linux logs are under
`/Users/robert.lee/vox-owner-linux-20261031-7oam1dbj/`. No unit tests or CI gates were added.

## v0.4.12 updater correction candidate (#1090)

The [full updater RCA](updater-rca-2026-10-30.md) separates the unknown original OS refusal
from the reproduced publication/handoff defect and incorrect backup-unregister reporting.
The earlier v0.4.11 acceptance was withdrawn after the operator's installed update failed.

Updater logic through `9c86b03ffccfa906f6e61ffed28144a883ca5737` was compiled at the real
v0.4.12 workspace version and exercised in a fresh macOS 27.2 guest with SIP and
authenticated root enabled. Native update and rollback preserved the exact saved message
and app profile. Real daemon-start and app-launch refusals exercised both independent
component checkpoints; offline repair completed only failed work. A required missing
daemon had to become Ready before repair could succeed; an optional absent daemon stayed
absent despite unrelated incomplete node facts.

The existing post-exchange abort knob staged a real interrupted publication. Recovery
made the new daemon Ready before reporting the remaining older-bundle cleanup refusal;
removing only that obstruction allowed offline cleanup without another handoff or swap.
An unreadable scratch journal was refused without deleting data. A closed app stayed
closed and the other running installation retained its exact launch identity.

Normal current-version updates with retained backups produced no false LaunchServices
failure. A genuinely stale raw backup registration was present before the product ran
and absent afterward; the product did not restore the disabled plist to unregister it.

These are source-bound real-binary observations with controlled ad-hoc app signatures and
the existing loopback/test-knobs apparatus where required, not a notarized corrective-
artifact claim. The RCA records staging errors separately rather than counting them as
product failures or passes. Receipts are under
`/private/tmp/vox1007-practical-42qu344_/v0412-*`; no real host profile or platform security
setting was changed. Public signed-artifact delivery evidence belongs to the release and
its work-item record.


## v0.4.11 Oh My Pi native integration candidate (#1091)

Real unmodified OMP v18.14.0 ran with the installed Vox native extension, an authenticated
model and scratch Vox data/config and OMP profile directories. Ordinary room context and
addressed urgent messages reached the actual conversation, idle and across a real skill-read
tool round, under Read-only authority without tmux or terminal message injection. Private input
was refused after Drive withdrawal; an explicit Drive grant enabled private text and file
delivery while ordinary room attention was paused. The fresh private token survived the skill
tool call, and the attached file was read only from its Vox-verified delivered path after native
resume. A new conversation reported no inherited private Drive input. An inactive target was
refused rather than creating or reopening a conversation.

Fresh private input after native resume exposed duplicate-opening selection: the exact native
Session ID was counted twice. The shared resolver now uses the existing newest-opening lookup,
as addressed room messages already did. With a rebuilt normal release CLI, the previously
refused fresh token reached the resumed OMP conversation, and the authorized peer read its
actual private activity and reply through the same exact ID.

The review corrections were also exercised in real native surfaces: clearing a queued private
request in OMP plan mode no longer blocked the next private request; Read-only room context
still arrived afterward. Moving the live conversation to another room through `vox agent room`
put subsequent native tool/reply activity in that destination. App-assisted setup displayed and
wired the requested custom OMP profile, reported Ready and remembered, and left the unrelated
default profile unwired. A real native soft compaction reduced the conversation from 10K to
2.8K; the next prompt recalled the exact earlier private deployment fact without tools or
file reads. Its scratch OMP retained-tail setting was 1,024 tokens; the initial default-tail
attempt had refused as too small and is not counted as compaction evidence.

The persisted native process was also killed abruptly and resumed without restarting Vox's
daemon; fresh private input reached that resumed conversation with its earlier registration
retained. A separate cancellation journey observed a native turn start, successful Vox
interrupt and native turn end before queuing private input. The native TUI confirmed its
context reset without starting another turn; the next private request succeeded and its fresh
token appeared in the native reply without the cancelled token. This caught and corrected a
discard-frame envelope defect. It is one genuine pending cancellation, not a saturation proof.

Receipts and native surfaces are under `/private/tmp/vox1007-practical-42qu344_/v0411-1091-*`
and `/private/tmp/vox1091-native-48863r3r/`. Earlier product failures in generated-extension
refresh and multi-tool context retention were corrected and exercised with fresh native
Sessions; initial file-read refusal was an operator-prompt restriction, not lost delivery.
These are local candidate observations, not a published release or proof of model understanding,
all providers, crash durability, revocation during an in-flight file pull or every native
navigation/cancellation interleaving. OMP source was not changed. No new CI gate was added.

## v0.4.11 one-command app update candidate (#1090)

The actual released v0.4.10 SwiftUI app and its published-source updater were exercised in the
isolated macOS guest against a real compiled 9.4.10 app/helper fixture. Only the existing
`test-knobs` loopback release apparatus and controlled ad-hoc signatures were used; this is not
a Developer ID or notarization claim. One `vox update` replaced the running app, restarted its
daemon and relaunched the new app without a manual restart. A following `vox update --rollback`
restored v0.4.10 and another app process. Both transitions preserved the original app profile,
Ready node and exact saved room message despite different updater HOME/XDG/data/config paths.
The other scratch Vox installation retained its running process throughout. After the target
app was quit normally, another update left it closed.

The existing different-version daemon journey also passed with a private scratch Keychain and
matching controlled signing lineage: the remembered protected node became Ready, unremembered
nodes received an unlock instruction, the named held service ended, version-mismatch callers
refused without mutating the node, and uninstall stopped the other local version. Earlier
AppKit nil-URL and launch-date precision defects were corrected; signing/Keychain and native
observer staging failures were retained separately rather than counted as product results.

Local receipts are under `/private/tmp/vox1007-practical-42qu344_/v0411-1090-*` and
`/private/tmp/vox1090-gui-cutover-pg4tjp41/`. These are candidate observations, not release
publication, the optional signed-identifier proof, or an exhaustive failed-quit/launch matrix.

## v0.4.11 room-reopen failure candidate (#629)

The candidate retains the daemon's automatic-reopen refusal in closed room summaries and
snapshots, carries it through IPC and FFI, and presents that same reason instead of a
passphrase prompt or an empty member-loading timeline. Accepted close/leave, preparation,
successful reopening and identity lock clear the retained failure at their existing lifecycle
boundaries. This is failure reporting, not a prior-format conversion or a data reset.

The existing shipped-binary `a_room_that_does_not_reopen_says_why` journey passed once in the
release profile with `optional-proofs,test-knobs`. Its assertions require the original reason in
the log, room listing and refused read. A separate source mutant removed the closed summary's
reason; the same journey failed on its own `PRODUCT: the closed room listing lost the daemon's
reopen failure` assertion, not on staging. The obsolete `[closed]` wording assertion was deleted.

The actual SwiftUI app was exercised in the isolated `vox-app-proofs` macOS guest with a
normal-feature release CLI and scratch data/config/HOME. A genuine room produced by released
v0.4.4 refused reopening. Selecting it displayed the complete unsupported-format sentence,
without a composer, passphrase prompt or member-loading timeline. A healthy room beside it
posted and displayed its exact original message, member and composer; switching back restored
the refusal and removed the composer. The TUI likewise reported the refusal and navigated to
the healthy room. Original producer data was preserved and accepted posts were not replayed.

Receipts, actual accessibility surfaces and screenshots are retained under
`/private/tmp/vox629-reopen-real-g8vyu2jt/`; source reviews and the bounded native smoke record
are under `/private/tmp/vox1007-practical-42qu344_/v0411-629-native-smoke.md`.
The frozen normal CLI's pre-guest-signing SHA-256 is
`7ac900d0c6be99d5250b00429d4ab15158e3f2b281b7ad02e35c87f562f00fd1`.
These are local candidate observations, not a merge or notarized-release claim. The old
producer also lacked current anchor-observation inventory; that separate status diagnostic was
retained, not called a room-fix result. An unsupported `room close` command was refused before
changing anything; no close/reopen recovery is inferred from it.


## v0.4.10 catch-up integration (#996)

The standalone integration removes an online-consent preflight that queried the signed-prekey
wait state before the real frame selected its bundle. The frame remains the sole selection and
reservation point; its actual wait still produces the existing key-wait diagnostic. Trust,
current room authority, role-complete settlement and one-time-prekey ownership checks remain.

The accepted evidence retains its original binaries and scopes:

- `/Users/robert.lee/vox-coord/fx996-acceptance-result-20261029.json` binds the complete criterion
  map, normal role/private-header/restart observations and the inventory-credit PRODUCT inverse.
- The ordinary `4a0405f7` overlap receipt at
  `/Users/robert.lee/vox-coord/fx996-overlap-4a040-20261029-overlap/receipt.json` records both exact
  opposite-reader live messages and eleven newly readable requested originals inside the same
  positive-debt request. Seven saved intervals end Complete/0 without matching retained owners.
- Named-round totals alone are not proof that pages manufacture no extra live round. The
  accepted interpretation also inspects exact page-only dispatch and completion obligations.
- The original composed #986 restart journey remains bound to its original `9ec3ed699` binary;
  it is not a new-main restart run.

Independent source bridges found no required dependency on #1007's different semantic-cache
implementation. The current integration retains its own authenticated consent projection and
the separately reviewed #934 coherent-read and public-History audience repairs. This is
criterion-level evidence reuse, not whole-program equivalence or transferred performance.

On 2026-10-30, the ordinary integration CLI, SHA-256
`32db8bc577b6de1445e19b6f4109f9c0739ff6dc7dc77468e011c03a70413a4d`, was run with separate fresh
scratch data/config roots. Both members read three exact pre-join messages and both new live
messages with their original hashes, exact bodies and `owed:false`. Both reported Ready and
current peer receipt positions. Explicit refresh instructions and asynchronous settlement were
followed; accepted posts were not replayed. The bounded smoke receipt is
`/private/tmp/vox996-main-smoke-517a2d5f/operator-result.json`. It does not repeat or relabel the
complete role, inverse, requested-history-overlap or restart journeys.

## v0.4.10 protected trust-removal contention (#1007)

A focused three-room scratch journey reproduced the retained proof's trust-removal refusal:
after the protected node restarted, typed removal of an offline member returned exit 1 and
the shipped "an internal error" message. Temporary diagnosis captured
`StreamRefused("a room change is pending")`. The sole producer was the native policy room
reservation's `try_lock`, before the keyring transaction; the removed member still appeared
in the shipped trust list. This was transient room-mutex contention, not failed authority.

Untrust now uses the same blocking room-mutex acquisition already used by decision-bearing
grants in the existing off-actor preparation worker. It retains no room mutex while waiting
for another room or while committing the global policy transaction. Append eligibility,
original publication/secret ownership, exact instance checks, cancellation and partial-reservation
cleanup remain. No fault mapping, retry, timeout or queue was added.

The normal-feature corrected CLI, SHA-256
`0792bcdb0cc88b1c8f29b4baa4fa9ddd1d75910a596f3fc3e11682c359c24180`, was run against the
same stopped scratch profiles without deleting or recreating their data. Typed removal returned
exit 0, the member disappeared from the actual keyring, and the remaining trusted member read
the exact post-removal sender-generation message in each of the three rooms. Both nodes reported
Ready without preparing or unhealthy rooms. The focused receipt is
`/private/tmp/vox1007-focused-native-vjdn4pex/fixed-operator-result.json`; the original terminal
and native-cause log remain alongside it. The terminal driver's exit is recorded separately
from the actual typed command's exit. Temporary diagnostics were removed before this normal
build. This focused repair smoke is not whole-#1007 acceptance or a replacement for the
retained-history and semantic-query evidence.

## v0.4.10 integrated semantic-governance smoke (#1007)

The normal-feature release CLI built from integration candidate
`0d4f152c640aa8188e7a0694369f0d9c86ac6aa6`, SHA-256
`fc41be8a42fcf97e1a49b9c71feb3ba57e9beef36eae11766c567f35c7a61fac`, ran against two
fresh scratch profiles with separate data/config directories and no proof knobs. Actual trust,
room creation and direct joining succeeded. Each node read both accepted messages with their
exact hashes, envelope bodies and `owed:false`; accepted posts were not replayed.

A same-name authenticated rename remained absent from the notices page by its exact action
hash, while the preceding exact message remained readable. The creator then granted the other
member administrator authority, observed that fingerprint in the shipped administrator list,
removed it, and observed its absence.

The spike's initial plain-text and single-row assumptions were corrected against retained JSON:
`text` carries the serialized envelope, and `--notices` can include earlier notices alongside a
message page. Those were apparatus mistakes, not product failures. The receipt is
`/private/tmp/vox1007-final-normal-3jai5a5j/normal-operator-result.json`. Frontends and the actual
auto-started scratch owners were stopped; profiles and output were preserved.

This is focused normal operator use, not a whole retained-history, restart, late-reset or
authority-expiry acceptance result. The later paging-refresh parser correction changes only
the proof; it does not rebind this binary receipt to another source.

Source review subsequently found that replacing the completed semantic cache could destroy
unbounded authority, share and fingerprint maps on the actor while holding the room mutex.
Displaced maps, discarded partial builds and final immutable consent roots now transfer their
destruction to native work, including cancellation and runtime-shutdown paths. This ownership
repair does not change the revision, deadline, serial or readiness fences. The normal smoke
above predates this repair; it is not runtime evidence for the changed destruction path.

The retained journey also exposed a missing source-rotation wake: a text append could commit a
Presence and retire its semantic cache, while the actor still considered that room's governance
settled. Matching native text completion now carries the actual committed governance-change
bit through the existing deferred-governance path. Ordinary text does not invalidate the cache;
stale attachments cannot wake a replacement room, and a later append failure cannot discard a
governance change that already committed. The stalled journey remains unaccepted until rerun.

The next run exposed a retained-slot cycle. A deferred recipient-body request waited for a
key-slot release, but its port-wide admission also blocked a different runnable hint. That
hint occupied the ready position needed by the deferred slot owner. Read-only native capture
identified the exact request owners and key-slot notification; both shared byte counters were
zero. Admissions now retain each record's independent token and dependency, and continuation
selection excludes only that exact blocked record. Sibling refusals cannot replace its waiter.

A normal-feature binary with SHA-256
`ffb0f28c305296d461a90e6d979794994e196b1b446aeffa7e6a2ab37bd9391d`
was run against the preserved stalled scratch profiles after an explicit restart. All three
rooms drained, Alice's shipped trust answers became mutual, and a newly accepted message was
readable at Bob under its exact hash and body with `owed: false`. The first read preceded
asynchronous delivery; the accepted post was not replayed. All three scratch daemons stopped
and no profile handles remained. This is focused normal-binary recovery evidence, not an
uninterrupted-connection claim or acceptance of the full retained-row journey and its controls.

The fresh full journey then reported a post-999 refresh refusal. One normal-binary diagnostic
with observers armed before posting reproduced a refusal at action 935. Native capture showed
the server-selected publication revision was 938 while the current resource revision was 939;
the physical directory-consistency guard did not fire. This was a fresh request, not an explicit
caller continuation. Binding it to NodeView's older mirrored revision caused the refusal.

Fresh reads now select one publication under the existing reader mutex on the bounded worker.
Explicit caller cursors/revisions, physical directory binding, SEK, lock/resource lifetime and
the originally selected Computer policy/identity checks remain unchanged. No retry was added.
A normal-feature binary with SHA-256
`d4989dacce7d0c795310ec7372d9ce162bbddc1c5b9d12c33cd9b0ad01b3d22b`
ran on that preserved failed scratch profile after restart: 1,000 new posts succeeded and the
exact final row was readable under its returned hash and body with `owed: false`. No accepted
action was replayed; the daemon stopped and no profile handles remained. The earlier full-run
failure remains a failure; this focused smoke is not a full journey or negative-control verdict.

The uncapped quiet-transition run subsequently reached mutual trust and current governance but
reported a missing final rotation message. Its final status held 89 log entries; the fresh post
was not among the control transitions whose arrival had been staged. A normal-binary restart
on a clone of the retained recipient profile, with no source peer started, returned a complete
`room read --hashes` successfully without that exact expected hash. The original failure data
was not changed. This establishes missing input evidence at the caller, not a render defect or
a passing full journey. Fresh message canaries must establish their first exact readable
hash/body with `owed: false` while the source is available, before the separate source-off
restart assertions. The original held-input continuation assertion remains unchanged.

## v0.4.10 Public/Background concurrency evidence boundary (#1047)

### Current operator criterion and completed original-message correlation

The operator removed the paired sole-port timing control, then clarified that Vox must work
correctly against the baseline: reasonable speed is desirable, but correctness comes first.
The borrowed ten-second slow-link assertion below remains a historical measurement, not a new
product latency guarantee. This changes neither authorization nor resource/lifetime obligations.
Decision: https://github.com/robertelee78/vox/issues/1047#issuecomment-6533146464.

The ordinary release candidate, SHA-256
`7ba570f41f447c6f9118fb0a8959778eeabb1a9e2a497c13fc8c57b0e0f528bd`, pipelines its existing
HELLO/WANT/optional HAVE writes before reading the fixed peer HELLO. It still validates the
peer's mode before consuming responses, reserves the unread HELLO envelope, and acknowledges
role/catalog announcements only after their exact successful exchange. Opus and Fable accepted
that source change; this review does not establish runtime acceptance by itself.

The completed native trace maps original Public hash
`fjkjs4icb4ew7gfuyujwu2slzxty5ieaf22y4aojvhxovd65m35q` to head
`df41f22352eee018cc8832dede2882c70472f09033ec7c7f5d518eca31ff3126`, sequence 10.
Its authenticated head receipt occurred 1,043.695 ms after the original Private WANT and
1,881.225 ms before the conservative requester persistence/final-ACK terminal. The later exact
Entry mapping identifies the original message; it does not move either timestamp or extend the
Private interval. The original exact body was readable later without reposting; the measured
10.124718542 s deadline miss is unchanged. One subsequently submitted original authorized
Session prompt/reply was readable at source and on the first metadata-ready remote body query.
Raw records: `/private/tmp/vox1047-pipeline-normal-_n0e73rk/`, including
`original-mapping-followthrough.json` and `first-remote-authorized-session.json`.

A separate fresh two-room operator run delivered exact older originals, continuing Public posts
and authorized private Session bodies while an explicit Older selection progressed, with actual
Archive → Private KeyBody → Archive wire service and a persisted 6,829-byte Private ACK.
It did not establish simultaneous exact eligibility at both Archive completions. Its stricter
fairness-measurement verdict remains NORESULT, not a starvation finding or an alternation proof.
Records: `/private/tmp/vox1047-final-fair-sharing-b163m88c/`. Another ordinary scene recovered
the same original Public/private bodies after idle lock/unlock; active-service cancellation and
lock retirement were not observed. Its later post-downgrade Session refresh refusals identified
a separate metadata/authority bug. Records: `/private/tmp/vox1047-lifecycle-p10rc23l/`.
Both scenes stopped their actual owned processes and released their scratch profile handles.

The listing selected current-member metadata after Drive withdrawal, but fetching its
name/harness/path still required Drive; an unconditional private-summary read then failed too.
The repair captures `can_drive` with the row's projection revision, materializes retained
current-member metadata, and omits private summaries for metadata-only rows. SessionsPage keeps
one positional summary slot per row: an empty array means no authorized summary, not zero
private activity. Both encoders, the decoder, TUI and Rust/macOS FFI consumers are migrated.
Private Summary/Lookup/Exact/activity checks remain unchanged; old decoders are not supported
by this wire cutover. Independent source review accepted the complete correction.

Ordinary release SHA-256
`5542da5b1c57c63bad5b5875a89dc636ae56e50b5c0d348e4277d96445e986fe` passed the failed
listing on complete copies of the stopped original profiles, without replaying grants, hooks
or posts. Carol's first actual listing returned the retained Session with `can_drive:false`;
its body query returned the metadata-only privacy notice, not private activity. The original
Public marker remained readable. Alice still listed and read her exact original private
prompt/reply with Drive. The actual TUI displayed the room and read-only member, and refused
the selected private Session without a refresh loop; it exited normally. The native macOS app
was not launched. Strict workspace/all-target Clippy and the ordinary release build passed.
Receipts: `/private/tmp/vox1047-downgrade-fixed-3wmkde6h/`. An initial throwaway assertion
incorrectly expected nonzero exit for the CLI's successful metadata-only privacy notice; this
apparatus expectation was corrected from the existing output, without repeating the command.

The older measurements and acceptance wording below retain their original revision and scope;
none is retrospectively promoted to a concurrency, timing, fairness or lifecycle pass.

The independently reviewed design fixes two physical positions, Public and Background, within
the unchanged two-per-identity and `2 × active-or-retiring identities` daemon pool. Background
arbitrates addressed recipient-key work and Archive at successful existing quantum boundaries.
Design approval does not establish the required real-wire result.

The retained preimplementation normal-feature 9ec CLI was SHA-256
`0f0d7c0db1b9fdac0c3ef7e8a76f8080229c79cd4222fa32022012854972cd66`.
An ordinary warm-publisher reference on the existing lossless R41 userspace WAN model
(150 ms provider-to-requester one-way delay) read the original Public hash in 8.316707125 s:
`/private/tmp/vox1047-warm-calibrated-normal-23b0tngg/normal-reference-result.json`.
The same-model preimplementation sole-port arm identified a genuine addressed KeyBody WANT,
6829-byte response and persisted ACK, but its original Public read also passed, in 6.358413 s:
`/private/tmp/vox1047-warm-provider-baseline-wh2stn55/provider-overlap.jsonl`.
That arm is not a discriminating inverse. Near-blackhole and disconnected calibration arms
remain retained rejected apparatus, not evidence that a responsive public reference passed.

The independently source-reviewed 4a040 concurrency candidate, including the accepted provider
publication and public-Archive retry corrections, built with normal features and debug information.
Its SHA-256 is `f7cd74fdd7cf77d64be59a54f40e1720d114ca315b6a1bc0778a2fc10b9750a8`;
binary/dSYM UUID is `9A83DFD1-716C-3399-B171-6C9BAE9DC69A`. One actual scratch warm-publisher,
key-complete reference on the unchanged calibrated link and same connection `1a505709` read the
original Public hash `lhst4ewahcdnwzyexyyf3nqtymmds72wkktyaxhewzta6ag3vdcq` in 8.961846042 s.
The exact original row and both Ready/cleanup brackets are retained in
`/private/tmp/vox1047-candidate-reference-9jey9bh2/normal-reference-result.json`.
Both owned daemons and the link exited cleanly. This is a normal reference only, not concurrent
KeyBody progress or a discriminating inverse. The rejected percent-encoded IPv6 route attempt
remains in its log; the corrected ordinary route admitted the existing room without replaying data.

The final exercised normal-feature candidate, after removing exactly three Private-only Public
raises, is SHA-256 `8dd7b12d42c27925dd4f2b4d6a6b3dbb504ce38a9560824b14af7a912ee76338`,
binary/dSYM UUID `5D3BFFB1-0D7E-349D-8249-19CCB0526CC1`. The independently accepted source bridge
retains the key-complete reference above; it does not relabel that reference as a private-debt run.
The first actual pending-key arm is retained at
`/private/tmp/vox1047-candidate-active-wire-xp4h4c2d/`: its consumer stopped at +3.66 s on the
product's explicit CHANGED refresh instruction, so it has no original 10 s result. One authorized
late read of the same accepted Public hash succeeded, without recovering the original deadline.
The original legitimate Session was read once with all three original rows, including its exact
prompt/reply. Both owned daemons, native observers and relay exited 0 with empty final ledgers.

The one authorized apparatus-corrected arm, with the same binary, unchanged 25/150 ms R41 link,
original post/read clock and ordinary explicit-refresh handling, is retained at
`/private/tmp/vox1047-candidate-corrected-wire-mxq1k_ry/`. Its addressed KeyBody request
`01e0454d9a6c6e243f0ee44369f1b874` genuinely crossed the wire on Private token 54: 6829 bytes
were persisted and ACKed on the exact original driver/provider futures. Private lasted 407.990 ms;
117 ms remained when the original Public post was accepted. Conservatively counted debugger
stop plus capture work on both nodes was 11.901083 ms (2.917%). The first provider admission of
a newer Carol head was 417.053 ms after Private ended, not inside that interval. The original
Public hash `6eudnpsqucc6y36g2wlvu3cvzzaszypeuqzfs36z7heekvd5vueq` was not read by 10.104355583 s.
This remains NORESULT for the required causal bracket, not an attributed scheduling regression.
The raw packet also preserves two correlation limitations: encoded Inventory uses wire tag 6
(native enum 0), and Carol's own feed advanced 5 to 7, not the assumed 6. Neither limitation
changes the independently reviewed late-admission chronology. No further run or sole-port
inverse was performed; original outcomes and all setup-failure records remain preserved.
Both final ledgers were empty and all owned daemons, observers and relay exited 0.

After that frozen receipt boundary, source review found a missing terminal Background-capacity
wake for an eligible sibling. The source-only repair reuses `port_eligible` and touches the room
without raising Public credit; `Review1047ServiceIsolation` accepted that exact branch at 0.95.
It has not been rebuilt or exercised. The frozen candidate and its earlier source export remain
separate from this repair and the lead-owned exact-flow byte-admission integration.

The original acceptance interval was the exact Private physical outbound token plus wire
request. The requester queues its final persisted ACK and FIN and returns `ControlPending`
without awaiting provider DONE; later reuse of the logical request, a local continuation or a
delayed DONE cannot extend that wire interval. That physical-ownership rule remains unchanged.
The then-current proof additionally required the original-hash/body read in ten seconds and a
same-setup sole-port inverse failing that bound. The later operator ruling above supersedes those
timing/control requirements, not exact delivery, legitimate original private readability or
ownership. Simultaneous charged owners alone never establish productive concurrency. The
separate cold/Dave and first-Session observations retain their original commands and profiles.

The composed candidate next exposed delayed seat handling during the hosted journey.
The revised candidate fences seat decisions against their own actor-admitted roster save
and background room reservation, then rechecks the reservation under the decision lock.
Deferred decisions retain their original event and channel permit; fresh receipt requires
every parked event to retain credit. Two independent source reviews accepted those
authority and admission boundaries. This is not a native attribution of the earlier delay.

Strict workspace/all-target Clippy and an ordinary-feature release build passed for the
revised source. The normal binary's SHA-256 is
`d00f8ff993dea03bf6e987bdd4b5e1121093c0b701f82a30455af26b35e254ba`.
Its fresh two-member journey read both exact warm Public messages, then the original
authorized offline Session prompt and reply; the remote read did not disclose the pre-grant
prompt. Its first causal arm read the original Public hash/body in 9.431272583 s, but the
6829-byte Private response ended after 0.228208 s: no causal overlap acceptance follows.
The separately recorded 32 kbit/s generic return-link calibration lengthened that response
to 5.719011 s, but missed the original Public read bound at 10.186836458 s and still supplied
no accepted original-head receipt inside the Private interval. Neither arm qualifies an
inverse. Original profiles, metadata and source-bound receipts remain under
`/private/tmp/vox1047-seat-normal-final/` and their referenced scratch case directories.

The hosted journey reached member reads after admitting its joins and posts, then reported
the explicit `room changed while reading; refresh and retry` instruction. Its convergence
caller is to follow the existing `room_rows` convention: discard that refused observation,
keep the reader incomplete, and refresh; every other refusal remains a PRODUCT failure.
The old-candidate run was subsequently stopped after its shipped status exposed the same
self-sealing saved-read errors in the cleanup ledger. Its profiles were retained; it is not
a full hosted pass.

The separate fresh cold-recipient run exposed a saved-read publication mismatch that Session
queries classified as a storage failure, poisoning the room and preventing later refreshes.
The correction preserves the exact directory-revision guard but makes its refusal
non-poisoning, and refreshes the read publication before open-room detail selection.
Strict workspace/all-target Clippy and an ordinary-feature release build passed. Binary
`f36111dd3aa9d91524b19b7715982a68b0991a97c62a8b4a2daec6a4c144e9f9`
read both exact fresh Public messages, kept the pre-grant prompt private, and showed a new
authorized Session's exact original prompt and reply locally and remotely. The first remote
query preceded Session metadata and returned `no Session`; only the later, metadata-ready
body operation succeeded. Both doctors' drain checks passed and both owned daemons stopped
with no open profile handles. Receipts: `/private/tmp/vox1047-active-wire-d1mw1skh/`.
This is focused saved-read smoke, not causal concurrency, inverse or full-release acceptance.

Final lifetime review found a parked Private continuation blocking construction on another
Private port. The correction moves that whole nonrunning owner into the existing bounded
deferred queue before matching-port promotion; no ownership, admission or numerical limit
changes. The applied correction passed independent source review and strict Clippy/build.
Normal binary `9c50cb849a631bb0b415d5aa0b9a6335b7ad9e2ac83a6bb4d48f889bbf5c6731`
then recovered copies of the failed hosted profiles: all 16 original identities read every
other member's exact original message in both rooms, 480/480 consumer observations, with no
reposts or data reset. All 16 final statuses were Ready without preparation, unhealthy or
cleanup errors. Both original and copied profiles were preserved; all owned daemons and
foreground clients stopped with no open copy-profile handles.
`/private/tmp/vox1047-hosted-normal-recovery-8naevljl/consumer-matrix.json` records this
separate ordinary-binary restart recovery, not a relabeling of the stopped optional proof.
Its separate three-donor journey read Bob's original private prompt/reply, but Alice's
metadata-ready Session remained empty. Native records show both exact Private owners and
KeyBody receipts, not the exact corrected rotation seam or full two-donor delivery.
That unresolved result remains under `/private/tmp/vox1047-three-donor-port-fairness-verdict.md`.


The corrected journey next reached the forced expiry setup but did not engage its marker.
Read-only shipped authority pages on both scratch peers already excluded the expired
administrator, with both nodes Ready and governance idle. The native sample located the
operator at the unengaged marker wait. Its only arming call was on legacy sync completion;
sparse accepted-governance publication did not arm it. The run was stopped as APPARATUS
NO RESULT, not a product expiry failure or a full pass. All original profiles were preserved,
and no profile handles remained. The existing test-only marker must also arm at the two
actual sparse published-governance boundaries; ordinary content and deadline wakes cannot
arm it. No normal-product path, consumer assertion, knob or timing is changed.

The next full run reported an explicit no-change refusal while staging the administrator
grant immediately after Alice reopened: a preceding room change was still being applied.
That run remains unaccepted. This setup must follow only that exact wait instruction, using
the existing rename-staging pacing. An accepted grant is never replayed, and every other
refusal still fails its assertion. This does not change the expiry claim or its deadline.

The next run reached the final revocation-descendant check and remained structurally
waiting: Alice held the exact new hash, while Bob did not and still reported mutual trust.
Read-only inspection of that original process found a stable catalog-announcement token
bound to connection serial 0 after the current primary became serial 1. Its exact ACK was
correctly refused; repeated Inventory announcements displaced the missing-head work.
The candidate correction is to rebind existing role/catalog state on primary adoption and
on the close event that promotes a surviving connection, using the manager's current
primary. ACK, authorization and physical-tail fences are unchanged. Both independent
source reviews accepted the complete correction. A normal-feature explicit-restart
recovery on copies of the retained profiles restored Bob's current revocation answer and
the exact retained descendant without revealing its body; it is not an uninterrupted
connection or full-journey result. The original stalled run and profiles remain retained.
The diagnostic TempDir-retention line was removed before the next full journey.

Exact candidate `376088bf5dd4342151b699e5869da0faefa7713d` subsequently passed the complete
release-profile retained-history journey once (395.23 s), strict workspace/all-target Clippy
and the normal release build. Its ordinary-feature binary, SHA-256
`73cebb8e90e658c60e367064073cce744a7a4e7be0537bf3c589e3780e4f3dba`, also restored the copied
stalled profiles: Bob reported revoked consent, retained the exact descendant hash and did not
show its body. Both scratch owners stopped cleanly with no remaining profile handles.
Independent complete exact-head authority and consumer source reviews accepted that source.

The isolated continuation mutant failed on exact original retained rows after source-offline
restart; the same-name mutant failed on the additional visible notice. The behind-cursor-only
expiry mutant survived, and removing settlement invalidation produced a nonterminal maintenance
observation, not a valid consumer red. Neither is credited. The expiry journey is to stage its
final roster assertion on the next published semantic meaning, rather than waiting for the
expected roster answer or a transient refreshing response. Its semantic control is to omit
effective-grant filtering when rebuilding the cached administrator roster.

## v0.4.10 provider-cursor publication diagnosis (#934)

On 2026-10-30, an ordinary-feature release CLI at
`c778fb2525689c0b2dcaa67e620a2845f89ae894`, with debug information only, reproduced an
internal saved-read inconsistency during a fresh two-node room join and normal read-trust
setup. Its SHA-256 was
`a474193a852f0d23fbfc1947b14f196707f51156f41b05dfc86b78f0af68860e`.
Both native daemons were observed from before entry, with separate scratch data/config
directories. The source-bound debugger read fields and registers only; no product feature,
deadline, authority check or guard was changed.

The first Carol failure was not inferred from a generic refresh instruction. The actual
provider-cursor writer sealed directory 12, physically committed Store transaction 19, then
released its saved-view pin while the published directory remained 11. The next native
`with_snapshot` comparison observed rendered 12 versus published 11 and no remaining pin.
An Alice saved-history query independently observed rendered 33 versus published 31 while
the client's requested publication revision 17 still equalled the saved revision 17.
The raw producer, commit, pin, publication and consumer records, source/UUID/disassembly
bindings and clean native exit receipts are retained under
`/private/tmp/vox1047-active-wire-v87icea5/`. The earlier uninstrumented read-refresh result
and rejected debugger launch-queue attempt remain separate, not overwritten.

The `commit_provider_cursor` path is unchanged in clean
`4a0405f7dd85feb2d897106e910cbe8ce8c6da25`; it is distinct from that composition's existing
history `write_owned`/retirement publication repair. Its correction republishes the saved
read under the same room lock after owned completion and pending release, before dropping
the original MVCC pin. It reuses `PendingHistoryRead::retain_saved_read` if republication
fails and preserves the original native commit error ahead of any publication error.
The authorization CAS, owner, epoch and room-instance checks are unchanged. No generic
`CHANGED`/`Profile` exemption, retry or old-index repair is introduced.

After independent source/evidence review, a normal-feature release from clean 4a040 plus
this narrow cursor correction built successfully. Its SHA-256 was
`a7c4a879199073effe2eba6b0078e5b15215f1c7e880f3814f3cc13499f44e1a`.
One fresh normal operator passed join/read-trust setup and exact original public messages
in both directions. Four explicit read-refresh instructions were preserved and followed
without replaying accepted posts or trust changes. The same online-opened Session accepted
the original offline-drive prompt/reply hooks. Its first explicit selector still refused
with “the room's Sessions changed while selecting; try again”; following that instruction
on the same read returned the exact typed prompt, reply and turn-end rows. Both daemons
exited 0, and the binary remained unchanged. The complete result is retained at
`/private/tmp/vox1047-active-wire-7m1luh8k/provider-publication-fixed-result.json`.
This is a bounded provider-publication result, not a correction of the first-Session refusal
or proof of private delivery to an offline peer.

The diagnosis establishes the producer of the recorded c778 inconsistency, not the cause
of the earlier 9ec Dave/first-Session observations. It does not establish whole #934
acceptance or requested-history other-room/control overlap.

## v0.4.10 public archive retry audience (#934)

The remaining history/other-room composition used the same normal cursor-fixed binary and
immutable stopped 388-row fixture. Its first attempt delivered four exact primary/quiet-room
messages and both Ready controls, but the same selected request was already Complete/0 at
the closing observation; that attempt remains unmeasured. A separately reviewed apparatus
correction reused stable operation IDs and real arrival-cursor reads, not a delayed worker,
larger backlog or timing threshold. Its exact request
`491092e91a8c3692e1d1cb75fec1e956`, instance
`2a92f8675992bd06500e20185694f698`, remained Pending/64 while both quiet-room deliveries,
both Ready controls and two new requested original old rows were observed. Neither primary
receiver witness was established before the final status became Paused/64 with
`node: history retry activation changed`. The final raw status must not be confused with the
receipt's retained last successful Pending observation. Evidence and original outputs are
retained at `/private/tmp/v934history-providerfixed-cursor-20261030-overlap/`; cleanup,
unchanged binary and unchanged original profiles were recorded. This is partial evidence,
not whole #934 acceptance or a requirement that one quantum remain uninterrupted.

Source tracing identifies a preparation/retry contradiction: explicit public history creates
an activation with zero audience, then passes it unchanged to `Flow::archive`. The resumed
body guard instead expected the node's fingerprint unless automatic own recovery was set.
Public Resume retains the same request, bounds, body offset, cursor and remaining selection;
renewing its activation cannot correct that different expected audience. The correction
expects the established zero audience only for History purpose in public archive or own
recovery. Live/Control dependencies remain node-bound even inside an archive flow. Explicit
private recovery remains on its separate donor-bound `PrivateDispatch` path; legacy refusal
is unchanged.

The guard still independently compares the flow's room, instance, epoch and authorization
generation, and retains `active.matches(state)`, task request equality, cancellation, serial,
nonterminal-progress and exact body checks. It does not substitute the activation's entire
binding for the expected binding, suppress the refusal, renew authority or introduce a retry.
The retained status identifies the actual refusal path, but no native capture of its compared
activation values was taken; the audience contradiction is source-backed.

After applied-patch authority review, a normal-feature release containing the cursor and
audience corrections built successfully, SHA-256
`b4853e0a3a64684d87a994e0cb8abb0cef5d8306a57a6fb5c3a4edbf8d11d42a`.
One continuation restored the existing stopped scratch profiles and the same request/instance,
now More/62. Full paged reads before Resume found both primary receiver messages already
delivered; they are explicitly excluded from communication-during-history acceptance.
One shipped Resume with the exact retained request/instance returned 0. The same selection
became Pending/62, then Complete/0; 62 additional exact requested original rows became readable.
No Newest/Older, new posts, quiet/control replay or trust changes were issued. Both daemons
exited 0 and the binary remained unchanged. Complete baselines, command/status observations
and results are retained under
`/private/tmp/v934history-providerfixed-cursor-20261030-overlap/explicit-resume-continuation/`.
This establishes corrected same-selection Resume progress, not communication-during-history
credit for those already-delivered primary messages.

One fresh remaining-criterion composition then used that same corrected normal binary and
the unchanged stopped fixture. Its reviewed apparatus drained each real arrival cursor to
EOF before Older and advanced it after every bounded observation; it did not repeat a fixed
first-128-row window. Request `ac54b17602e978fbf74a0ac991d719d3`, with the same saved instance,
was Pending/64 while both exact quiet-room deliveries, both Ready controls and 59 new exact
requested original rows were observed. Its final raw status was Complete/0, with no retry
activation refusal. All four posts were accepted, but none of the retained primary-room
receiver NDJSON outputs contained either exact primary witness. Accepted posts are not
receiver delivery evidence. The controller's stronger four-delivery predicate therefore
remains unmeasured; its raw APPARATUS result is not relabelled, and missing receiver evidence
is not a proven product delivery failure or timing violation. Outputs and exact
hash/author/operation/body audit are retained under
`/private/tmp/v934history-audiencefixed-arrival-20261030-overlap/`; cleanup, unchanged binary
and unchanged original profiles were recorded.

Independent full-composition review against the actual current #934 contract accepts the
scoped technical criteria. L-11 asks for fresh message exchange during requested history
work; it does not require primary and quiet-room delivery in one uninterrupted quantum.
The final normal run directly supplies exact two-way fresh quiet-room exchange, other-room
usability and Ready controls while 59 requested originals become readable. The already
accepted normal-4a040 #996 result separately supplies exact primary-room opposite-reader
delivery in both directions and 11 requested originals inside one Pending/62 request:
`/Users/robert.lee/vox-coord/fx996-acceptance-result-20261029.json`.
The reviewed source bridge from 4a040 changes only provider-cursor saved-read publication
and the History/archive expected audience; ordinary Public Live/Control delivery policy is
unchanged. That passing primary-room evidence is reused as L-11 explicitly permits, not
claimed as a witness from the final controller attempt.

Normal multi-kept restart, original identity/trust/room/message/repository/Session truth,
the compact-selector reader reduction and the ADR scope amendment remain separately bound
to `/private/tmp/fx934-final-candidate-handoff.json` and its accepted source/binary reviews.
The retained #1023/#1024 outcomes are reused within their original boundaries, not rerun.
This is a composed technical acceptance judgment, not one binary's complete re-execution,
an assertion that every historical receipt passed, or a GitHub integration/release claim.
## v0.4.5 documentation continuation

The current chapters describe the exact `v0.4.5` tag,
[`c97c1a7e183d1443beb1c3738d75097c543c2a7c`](https://github.com/robertelee78/vox/tree/c97c1a7e183d1443beb1c3738d75097c543c2a7c).
The manual's manifest records `v0.4.5`; chapter paths and existing heading fragments stay stable.
The attempt is [manual-v045-onboarding-20261015](https://github.com/robertelee78/vox/issues/421#issuecomment-6201826027).
This is a post-release documentation continuation, outside the executable release milestone.
It does not change the tag, product logic or the acceptance claims of the release.

No product journey was rerun for this prose update. The source map below checks commands,
prerequisites, UI labels, current permissions and delivery limits against the tag. Existing
accepted real-use observations supply the execution evidence; source inspection does not claim
another run, an arbitrary model's relevance, every possible race, or prior-release migration.
The earlier walkthrough tables are not automatically promoted to v0.4.5 evidence.

| Current chapter / behavior | Source at c97c1a7e | Retained evidence boundary |
|---|---|---|
| Install/update; no v0.4.5 prior-release compatibility promise | `install.sh`, `crates/vox-tui/src/update.rs`, ADR-026 F-3 scope | Published installer/release records remain the install authority; no install or upgrade rerun for prose |
| First room, known-node commands, actual links/fingerprints, quoted values and leading-hyphen Sessions | `crates/vox-tui/src/cli.rs`, `room_cli.rs`, `room_map.rs`, `client.rs` | [#744 cumulative ACCEPT](https://github.com/robertelee78/vox/issues/744#issuecomment-6196965178): commands-as-pasted observations and their discriminating inverses; retained first-room receipts, not a new NAT claim |
| Direct access and room-owned anchors versus daemon inventory | `cli.rs` (`CreateRoomArgs`, `RoomAnchorsArgs`), `anchor_cli.rs`, `room_cli.rs`; `crates/vox-core/src/node/link.rs` | Existing direct/anchor user journeys; source confirms no mandatory anchor for directly reachable members |
| Computer identity versus node keyring, preview and two-sided approval | `crates/vox-tui/src/computer_cli.rs`, `host/computer.rs`; `crates/vox-core/src/node/computer/`; `apps/macos/Vox/ComputerTrust.swift` | Existing computer-policy acceptance plus #744 actual native pairing Copy in zsh/Bash; no new enrollment |
| Development (v0.5.0): approving a phone, `vox computer phone` and Approve Phone… (ADR-057 IO-17, #1631) | `crates/vox-tui/src/computer_cli.rs` (`phone`), `host/phone.rs`; `crates/vox-core/src/node/computer/phone.rs`; `apps/macos/Vox/ComputerTrust.swift` | `nodes_of_one_daemon_proof::a_phone_approved_on_a_computer_drives_its_agent_nodes_now_and_later` (shipped `vox`, two scratch accounts); the app's button is not yet exercised in an app journey |
| Development (v0.5.0): removing a phone, `vox computer phone --remove` and Remove Phone… (ADR-057 IO-17, #1633) | `crates/vox-tui/src/computer_cli.rs` (`phone`), `host/phone.rs`; `crates/vox-core/src/node/computer/phone.rs`, `computer.rs` (the "phone" control record), `phone_notice.rs` (the notice the phone reads), `actor/trust_save.rs` (the policy write); `crates/vox-ffi/src/notice.rs`; `apps/macos/Vox/ComputerTrust.swift` | `nodes_of_one_daemon_proof::a_removed_phone_loses_its_approval_on_every_paired_computer` (shipped `vox`, three scratch accounts); the app's button is not yet exercised in an app journey |
| Complete Claude/Codex/OpenCode setup and repository binding | `crates/vox-tui/src/setup.rs`, `agent_hook.rs`, `room_map.rs`, `host.rs`; `assets/opencode-plugin.js`, `assets/opencode-tui-plugin.js` | Accepted actual-client and hook observations in #812; a generated snippet, doctor or ping is not a context receipt |
| Ordinary audience, origin, exact live receiver, readable notice and safe busy/permission behavior | `crates/vox-agentcomms/src/envelope.rs`; `crates/vox-tui/src/coord.rs`, `agent_hook.rs`, `node_tasks.rs`, `wake.rs` | [#812 cumulative ACCEPT](https://github.com/robertelee78/vox/issues/812#issuecomment-6201618001), including actual Claude 2.1.300 and OpenCode 1.19; Codex is next-normal-turn only |
| Private attention states, correlated reply, Unknown and Read withdrawal | `crates/vox-core/src/node/attention.rs`, `attention/ledger.rs`, `attention/transport.rs`; `crates/vox-tui/src/session_cli.rs`; `apps/macos/Vox/Sessions.swift` | #812 CLI/hook/TUI and native pairs; actual input/step Answering is OpenCode evidence, not inferred Claude Answering |
| Room pause/resume and saved-state versus interrupt outcome | `crates/vox-core/src/node/room_pause.rs`; `crates/vox-tui/src/room_pause.rs`, `host/room_pause.rs`, `agent_hook.rs`; `apps/macos/Vox/RoomPause.swift` | [#757 cumulative ACCEPT](https://github.com/robertelee78/vox/issues/757#issuecomment-6190020966) and #758–#759 accepted package, plus #812 pause/backlog/restart/Unknown observations; no unrelated-room or direct-input replay |
| General roots, tags, threads, selected Session pages and expiry | `crates/vox-core/src/node/channel/entry_store/render_facts.rs`, `session_view.rs`; `crates/vox-ffi/src/client.rs`; `apps/macos/Vox/NodeModel.swift`, `Sessions.swift`, `MainWindow.swift` | [#872 cumulative ACCEPT](https://github.com/robertelee78/vox/issues/872#issuecomment-6191538393) plus #754/#763/#764/#768 retained UI/PTY/public-CLI observations and original-assertion inverses |
| Room marks, composer and quiet private join caption | `apps/macos/Vox/Composer.swift`, `SessionDrive.swift`, `MainWindow.swift`; `crates/vox-ffi/src/client.rs` (`join_said`) | #760/#761/#637/#736 native acceptance; quiet join used a delivered notification control, not permission setup alone |
| Members, trust directions, creator/admin and current work | `apps/macos/Vox/MainWindow.swift` (`Inspector`), `NodeModel.swift`; daemon board/claim fold | #765/#769 acceptance; derived room work is not a persisted project tracker |
| Service Copy, browser proxy and Quit | `crates/vox-tui/src/tunnel_cli.rs`, `service` command output; `apps/macos/Vox/MainWindow.swift`, `VoxApp.swift` | #744 actual Copy/browser observations and shared command inverse; #683 public menu/Quit pair; no per-button rerun |

The compiled help/stderr changes in this documentation candidate only correct the integration
explanation: a saved repository room rather than every room, complete OpenCode setup rather
than the printed server asset alone, and the dedicated native hook's fail-closed policy.
Those corrected strings are **not** in the immutable v0.4.5 binary. The manual explicitly calls
out the stale wording there; generated hook/plugin payloads and dispatch behavior are unchanged.

Validation for this continuation is source review, Markdown links/manifest consistency, skill
frontmatter and Rust formatting of the help-only edit. Website rendering and publication remain
the website owner's existing workflow, consuming all chapters from one resolved commit.


## v0.4.10 current-version startup candidate (#934)

This earlier candidate record retains its original observation boundary; the later composed
technical acceptance and source bridge are recorded above.

This is scoped candidate evidence for [#934](https://github.com/robertelee78/vox/issues/934),
not a published-release or prior-release migration claim. ADR-026 F-3/F-4 reuse the approved
`d76ed0e1a` compatibility amendment; L-9–L-11 distinguish supported interrupted work from an
absent or unsupported sealed bootstrap. Current-version data/security integrity and unchanged
unsupported-format refusal remain requirements.

The candidate is based on `9ec3ed6993201a55cae3df0894e8ce06eca4c7fe`, with the compact-selector
consolidation in `actor::detail_of` and `ChannelState::display_publication`. It reads display and
receipt stamps, last arrival and history instance from one short-lived sealed snapshot instead
of reopening that directory separately for each selector. No snapshot or new cache survives
the call. Incarnation, display/read roots, body/order/Session revisions, retention and expiry
inputs remain; current trust, governance, Session and committed-history authority checks still
run through their existing paths. This is not arbitrary old-index reconstruction.

The normal-feature binary SHA-256 is
`d921c2ae6226974a78140542772c12ee550a621f6bc1c5eca3cd957e92cf9f81`.
Its build/source-overlay binding is `/private/tmp/fx934-candidate-build.json`. The exercised
shipped-CLI journey is `/private/tmp/v934-1kvjmo6f/receipt.json`: two file-kept identities share
one daemon, a separate loopback peer communicates with both, and a normal daemon restart
receives no new passphrase input. All six original message hashes/authors/plaintexts remain
readable; fingerprints and read-trust records agree across restart. The owner's supported
Session keeps its owner, opening time, open state and drive access; the read-only peer's
Session discovery remains empty. A repository-bound hook resolves the second kept node's
room after restart. Exact new messages are read in both directions for both kept nodes,
including Bob's post read by restarted Alice (#986), followed by working-room exchange with
quiet-room reads and daemon node listings. Supported refresh retries are recorded; this is
not a claim that every command succeeded on its first attempt.

The source-equivalent baseline functional receipt is
`/private/tmp/v934-s4s584b1/receipt.json`. A separate stopped-fixture diagnostic replay retained
append-only reader callbacks under `/private/tmp/v934diag-4eb369hj/`; the candidate retained
them under `/private/tmp/v934-1kvjmo6f/`. Each directory's
`publication-readers-retained-summary.json` binds its raw journal. In the unchanged quiet room,
the baseline recorded 307 display, 307 read-summary, 307 arrival and 306 history-instance
reader calls (the interval ended during its final publication); the candidate recorded 368
combined-selector calls and no separate compact-selector calls. The measured selector shape
is four sealed-index reader openings becoming one, not a comparison of totals across unequal
intervals. The other three stable-detail reader paths remain. These are instrumented calls,
not physical disk misses, CPU, latency, throughput or a universal bound on changed-state work.
The first observer summary was reset on teardown and is not measurement evidence; the
retained replay journals supersede that apparatus failure. Debuggers were explicitly
terminated after interactive detach was unresponsive; no graceful debugger exit is claimed.
The product assertions subsequently completed and all owned product daemons exited cleanly.

Independent source, ADR/security and retained-evidence reviews accepted these scoped claims.
The exercised trust/Session boundary is not a new proof of every revocation, Drive or retention
scenario. Unaffected #1023 native-save and #1024 own-feed recovery acceptance is reused, not
rerun or widened; local restart evidence does not discharge ADR-036 peer authentication.

Active requested-history isolation is not accepted by these observations. A separate normal
candidate composition, `/private/tmp/v934history-parallel-20261029-overlap/receipt.json`, began
with the exact selected request Pending with 64 items owed. Four concurrently launched real
CLI posts were read exactly in both directions across the history room and another ready
room, and both daemon controls returned Ready. The same request was already Complete with
zero remaining work at the final bracket, so the run is APPARATUS/UNMEASURED for delivery
**while** history remained active, not whole-#934 acceptance. The stopped 388-message fixture
and all raw outcomes are retained; no pacing, deadline tuning or artificial product hold was
used to manufacture overlap. Earlier stale-frontier and trailing-whitespace expectation
faults are retained with their source-backed apparatus adjudications, not treated as product
corrections or inverse-control evidence. This remaining acceptance obligation is not waived.
## Baselines

| Label | Exact source revision | Use |
|---|---|---|
| v0.4.5 | `c97c1a7e183d1443beb1c3738d75097c543c2a7c` (tag) | Current chapters, source-reviewed command/UI contracts and the retained evidence above |
| v0.4.3 | `c942c4564` (the v0.4.3 tag, on main) | Task chapters from v0.4.3, the v0.4.3 command check |
| v0.4.0 | `5c564791` (`v040/version-bump`, on integrate `a0787063`) | Task chapters from v0.4.0 (#516), the v0.4.0 command check; each row names the integrate commit it was checked at |
| v0.3.1 | `bf6dfcdbee65e82a4683400baa94dd62fc8532d6` (built on macOS and on Linux) | Task chapters from v0.3.1 (#425), the v0.3.1 command check |
| v0.3.0 | `82523cebc870a29e0947b0cb7c20b4563d233966` (built); manual merged at `c24a260dee708a340df5544f80a4518823e261a8`; review fixes at `c142ddd3293bfd1273cfd5737a673bcceb93dfc9` and `vox room link` at `d01c2c767c9ae295d1ed9aabdf66b73838c8f266` (each built, rechecked) | Task chapters, troubleshooting, the v0.3.0 command check |
| Released v0.2.10 | `8d95a381f14d6bbb45f714d75f64e57d2f5dbf96` | History only: the earlier edition and the profile-to-node move check; the manual no longer describes it |
| `rearch/v030` | `2d8385d4f90891c96843f32d6d002bc1b69aac1e` | Superseded label: an ancestor of the v0.3.0 baseline, which ships it |
| Manual branch base | `412303a3` plus accepted ADR-027 | Canonical prose; website resolves moving main once per build |

`integrate/v0.3.0` is the v0.3.0 release candidate and contains `rearch/v030`
(`git merge-base --is-ancestor 2d8385d4 82523ceb` succeeds). The earlier entry that called it an
older, divergent prototype described `06271b79`, before `rearch/v030` was merged in, and is
withdrawn. Between `82523ceb` and `c24a260d` the only change outside `docs/` is the top-level
`README.md`, so the binary built at `82523ceb` is the one `c24a260d` ships.

The website's resolved manual commit is separate from these implementation-evidence refs.
The manual follows `main`; immutable source citations explain which behavior was reviewed.

## Source map

This historical table records repository-relative paths at the v0.3.0 baseline. Recheck them before changing a claim; a
later parser or implementation may invalidate both an example and its troubleshooting advice.

| Chapter / claim | Evidence |
|---|---|
| install: target, record, digest, signature, destination, `update --check`/`--rollback` | `install.sh`; `crates/vox-tui/src/update.rs`; `vox update --help` |
| install: profiles move to `nodes/<name>/`; pre-v0.3.0 rooms refused | `crates/vox-core/src/node/layout.rs`; `crates/vox-tui/src/client.rs:81`; `crates/vox-core/src/node/api.rs:1196` |
| nodes, daemon, selection order, attach/detach | `docs/adr/ADR-026-daemon-and-nodes.md` (C-3, L-2, L-3, S-2); `crates/vox-tui/src/client.rs:319`; `crates/vox-core/src/node/daemonipc.rs:324`; `crates/vox-tui/src/daemon.rs:596` |
| first-room / rooms: create, room link, join, roster, post, read | `crates/vox-tui/src/cli.rs` (`RoomCmd`); `crates/vox-tui/src/room_cli.rs` |
| rooms: read row format, `  \| ` continuation, hidden characters | `crates/vox-tui/src/room_cli.rs` (`plain_row`, `row_json`); `crates/vox-text/src/lib.rs` |
| rooms: retention, admin, end, idle end, leave | `crates/vox-tui/src/cli.rs` (`Retention`, `Admin`, `End`, `--idle-end`); `docs/adr/ADR-023-room-lifecycle.md` RL-2, RL-8; `crates/vox-core/src/node/api.rs:1131`, `:1178`, `:1184` |
| keyring: scope, rename, history, 30-minute window | `crates/vox-tui/src/cli.rs` (`TrustCmd`); `crates/vox-core/src/node/actor.rs:1967` (`KEYRING_WINDOW_SECS = 30 * 60`); `crates/vox-tui/src/ui.rs` (`trust_label`) |
| TUI commands | `crates/vox-tui/src/state.rs:716-780` (`parse_command`), `:323` (`t`), `crates/vox-tui/src/ui.rs` (hint bar) |
| services: named shares, addresses, `up`, `forward`, `tunnel close`, `lan up` | `crates/vox-tui/src/cli.rs`; `crates/vox-tui/src/tunnel_cli.rs`; `crates/vox-tui/src/lan_cli.rs:220`; `docs/adr/ADR-017-room-bound-services.md` §12 |
| services: anchor commands | `vox node --help`, `vox node create --help` (`--headless`): help only, not run |
| services / troubleshooting: no network-change detection in v0.3.0 | `docs/adr/ADR-012-nat-traversal-and-reachability.md` status and N-49–N-58 (v0.3.1) |
| files: send, share, get, verified staging, no resume | `crates/vox-tui/src/room_cli.rs`; `crates/vox-tui/src/share_cli.rs` |
| agents: `--node` required, plugin output, hook registration and implicit attach | `crates/vox-tui/src/cli.rs` (`AgentHookArgs`, `AgentPluginArgs`); `crates/vox-tui/src/agent_hook.rs:1137-1180` |
| agents: wakes per client, doctor, ping | `crates/vox-tui/src/wake.rs`; `crates/vox-tui/src/doctor.rs`; `crates/vox-tui/src/ping.rs` |
| agents: claim exit codes | `vox room claim --help`; `vox room post --help` (`--op`, exit 4) |
| troubleshooting / services: network change noticed and said (v0.3.1) | `crates/vox-core/src/nat/netwatch.rs` (`summary`); `crates/vox-core/src/node/status.rs` (`network_changed`); `crates/vox-core/src/node/net.rs` (probe after a change); ADR-012 N-49–N-58 |
| reference: `gateway` in status, mapping renewal and deletion at stop (v0.3.1) | `crates/vox-tui/src/status_cli.rs` (gateway); `crates/vox-core/src/nat/portmap.rs` (method names); `crates/vox-core/src/node/presence.rs` (deletion at stop) |
| install: containers, root refusal, receive buffer (v0.3.1) | `crates/vox-core/src/error.rs` (`Root`); `crates/vox-core/src/transport/quic.rs` (`UDP_SOCKET_BUFFER`, `mtu_ceiling_for`, the buffer line) |
| reference: paths, data root layout, passphrase input, daemon passphrase-file lines | `crates/vox-core/src/node/paths.rs`; ADR-026 F-1; `crates/vox-tui/src/app.rs:870-1020` |
| concepts: post-quantum recovery after a compromise, and its limits (v0.4.3) | See [ADR-030 post-quantum recovery](#adr-030-post-quantum-recovery-v043) below |

## ADR-030 post-quantum recovery (v0.4.3)

The paragraph in `concepts.md` ("If a node's memory or disk is stolen, …") and the README's
"Post-quantum recovery after a compromise" bullet, added for #661. Both describe what landed on
`integrate/v0.4.3`:

- implementation: `v043/adr030-final` at `d059f5fa3fe1cc720d9a9401b09d766ce755fc26`, merged at
  `75de4aa31`;
- the claims text: `v043/adr030-claims` at `9d2b5c94a7efde2566c44756f00681b43ca840aa`, merged at
  `64a34af08`.

| Claim | Source (at `d059f5fa3`) | Proof |
|---|---|---|
| Every key handed to a member travels in a fresh handshake of its own (D-1–D-4) | `crates/vox-core/src/node/actor.rs` (`delivery_frame`, `deliver_rekeys_for`, `release_key_to`); `crates/vox-core/src/node/pairwise_stream.rs` (`RotationHello`) | `revocation_rotates_the_key_proof` (T-1 (a)–(c), (e)) |
| A robbed node's next key is safe again (S-1) | `crates/vox-core/src/pairwise/pqxdh.rs` (`initiate`: fresh ML-KEM encapsulation); ADR-030 S-1 | T-1 (b): the frozen pre-rotation session cannot open the key; the PQ argument is the #660 analysis (issue comments, not committed) |
| Keys to a robbed node are safe again within seven days; unused one-time prekeys retire, with a one-hour grace (S-2, P-1) | `crates/vox-core/src/node/prekeys.rs` (`PrekeyRing::maintain`, `use_one_time`) | `the_prekey_ring_is_kept_up_while_the_node_runs_proof` stage 1 |
| A stale prekey, or one dated more than ten minutes ahead, is refused with its reason (P-2) | `crates/vox-core/src/node/prekeys.rs` (`delivery_bundle`, `PREKEY_FUTURE_TOLERANCE_MS`, `BundleWait::why`) | T-1 (d) |
| Each key waits for a fresh one-time prekey, up to 30 s while its member is online, then uses the signed prekey (P-3, S-5) | `crates/vox-core/src/node/prekeys.rs` (`SpentOneTime`); `crates/vox-core/src/node/actor.rs` (`maintain_prekeys` republish; `ONE_TIME_WAIT_MS`, the 30 s bound) | T-1 (three rooms, three one-time prekeys); the republish path end to end: `a_claude_session_is_mirrored_and_answered_from_either_side_proof` (`drive_given_on_an_idle_session_is_held_at_once_and_taken_back_at_once`, arm (2)) |
| A restored profile's one-time prekeys retire within seven days (S-5) | as P-1 | as P-1 |
| A profile from v0.4.2 opens, its prekey ring upgraded (ring version 3) | `crates/vox-core/src/node/prekeys.rs` (`PrekeyRing::decode`, `load_or_create`) | `a_data_root_of_an_earlier_release_is_refused_proof` (`a_data_root_of_the_previous_release_opens_with_nothing_lost`) |

The ADR-030 T-1 and prekey-ring proofs ran once on `8488899eb`, in release with `test-knobs`,
each with its mutants red; `d059f5fa3` adds only a test-support lookup of the profile's node. The
upgrade proof ran from the published v0.4.2 on `90a6686cd` (#652), which the merge contains. No
command check of these claims was run for the manual: they are cryptographic properties, not
commands a reader types.

## v0.4.3 command check

Checked on 2026-10-10 against `c942c45649398cb99fdc85f4e2a982fde367b781`, the v0.4.3 tag, with a
release `vox` built there (`cargo build --release -p vox-tui --bin vox`, no features; `vox 0.4.3`).
Every process had a scratch `VOX_DATA_DIR`, `VOX_CONFIG_DIR` and `HOME` and an otherwise empty
environment (`env -i`), and none used `sudo`. Nodes were made with no identity passphrase, so
nothing was stored in a Keychain. Two data roots on one Mac (robertgpt, ann) and a third (spare);
same-host, so no NAT or anchor path was exercised.

**Every command in a `sh` block is whole, parses and is valid zsh.** Each block was given to
`zsh -f -n -c` (syntax only) and searched for a placeholder (`<…>`, `ROOM_ID`, `FULL_FINGERPRINT`,
`ROOM_LINK`, `[--…`); each `vox …` line in one was run as `vox <its words> --help`. Result: 128
commands, 0 refused, no syntax error, no placeholder; after the rewrite for a first-time reader
(no version labels or release history; a single-path tutorial; 33,564 words to 19,510), 105
commands, 0 refused. Mutant: `vox room roster family` in rooms.md
changed to `vox room rooster family` was caught: `REJECTED rooms.md: vox room rooster family`,
`error: unrecognized subcommand 'rooster'`. The inline `` `vox …` `` spans were checked the same
way: 223, the 3 refused each an output quote or an option named alone (`vox setup: Claude Code is
connected…`, `vox daemon: deleted the port mapping…`, `vox room post --to`); after the rewrite,
182, the 1 refused a shell redirect (`vox room link family > link.txt`). The check is a
spike, run and reported here, not committed.

| Manual claim | Where and how | Observed |
|---|---|---|
| `node create` at a terminal attaches and remembers; by a script only makes | `vox node create robertgpt --passphrase-file EMPTY`, stdin not a terminal; `crates/vox-tui/src/client.rs` (`node_create`) | the no-passphrase sentence, `vox: created node robertgpt`, the fingerprint, the no-backup line, `vox: node robertgpt is not attached; attach it: vox node attach robertgpt`; the terminal branch is source-read |
| An empty identity passphrase is allowed (reverses the v0.4.1 row above) | the same | `vox: no identity passphrase: this node's identity key is kept on this machine unencrypted, …; a passphrase is encouraged`, exit 0 |
| first-room steps 3 to 6 by the room's name | `room create --name family`, `room link family`, `room join 'LINK'` on ann, `trust offers` and `trust add` (on a pty) both ways, `room post family …` and `room read family` both ways | `vox: joined family` with the who-reads-whom lines quoted in first-room.md; the offer's `accept (read)`, `accept (read + drive)` and `dismiss` lines with `--node`; `Your name for …:`; each side read the other's message |
| A link without quotes | `zsh -f -c` with an unquoted link; `vox room join` with a link cut at its first `&` | `zsh:1: no matches found: vox://…?a=…`; `vox: cannot join: that room link or id will not parse (anchor has no address): check you copied all of it, exactly as it was sent`, exit 1 |
| The example room link parses | the link in first-room.md (documentation address 203.0.113.7), joined from spare | `cannot join: the room's host did not answer, so no member was asked` after 30 s: parsed, as expected unreachable |
| `trust drive`, `read`, `remove`, `add --drive` | on robertgpt for ann, on a pty | `now has read + drive`; `now has read`; the remove lines quoted in keyring.md, then `vox trust offers` listed no offer of ann (#678); `add --drive` said `and to drive this node's Sessions: type into them, interrupt, approve and answer` |
| `node detach` forgets the keep | `vox node detach spare` with `spare	none` in `.daemon/attach` | the line gone, `vox node list` without `(kept)`; `crates/vox-tui/src/host.rs` (`forget_keep`) |
| A service by room name, its list and a forward | a banner-only TCP server on 127.0.0.1:2022 shared as `ssh` in `family`; `service list family` on ann; `vox forward ssh.robertgpt.family.vox 127.0.0.1:2223` | the canonical address, commands and ticks quoted in services.md (the proxy tick read `missing`: port 1080 was taken on this Mac); `vox: forwarding 127.0.0.1:2223 to ssh on ssh.robertgpt.family.vox (ek46r5zf3r7m)`, and the banner through it |
| Shares print whole commands | `vox share family ./report.txt -m 'the report'`; a file `q3 report.txt` | the lines quoted in files.md; `vox room get family 'q3 report.txt'` |
| The anchors file | `config/anchors` holding a bad line, then `vox node attach spare`; `crates/vox-core/src/node/paths.rs` (`ANCHORS_FILE`, `config_path`), `crates/vox-core/src/node/link.rs` (`merge_anchors_file`), `crates/vox-tui/src/node_tasks.rs` (`ANCHOR_REFRESH` 30 s), `crates/vox-tui/src/app.rs` (`write_anchors_file`), `crates/vox-core/src/node/actor.rs` (a link's anchors kept for its room) | `… anchors line 2 is skipped: bad anchor: expected <fingerprint>@<host:port>, or @ followed by a multiaddr`, then `names no usable anchor (1 skipped, each said above); a peer this machine can reach directly needs none; carrying on with no anchor`; the anchor itself was not run |
| The room map: subfolders and worktrees; Vox asks the person | `crates/vox-tui/src/room_map.rs` (`resolve`, `note`), `crates/vox-tui/src/room_ask.rs`, `apps/macos/Vox/RoomAsk.swift`, `Notify.swift` | source-read; proved by the merged room-ask proofs, not run again here |
| The app (app.md): flat room list, offers in their room, Attach… and Forget Passphrase, the drive command with Copy, the repo banner | read against `apps/macos/Vox` at `c942c4564`: `MainWindow.swift` (`Sidebar`, `RoomRow`, `OfferBanner`, `OnThisMachine`), `Offers.swift`, `RootView.swift` (`PassphraseForm`), `Timeline.swift`, `Notify.swift` | not driven here: the app's own walkthrough proves the app, as merged |

## v0.4.1 command check

Checked on 2026-10-09 against `integrate/v0.4.1` at `ecf5add86`, the command check again at
`5c2bb70e9` (G4 and tail merged), and the final pass at `88f971269` (every v0.4.1 item but the
app's files work, #597), with a release `vox` built there
(`cargo build --release -p vox-tui --bin vox`, no features; it still says `vox 0.4.0` until the
bump). Every process had a scratch `VOX_DATA_DIR`, `VOX_CONFIG_DIR` and `HOME`, and none used
`sudo`.

**Every command the manual and the README show parses.** Each `vox …` line in a `sh` block, and
each inline `` `vox …` `` span that is a command, not an output quote, was run as `vox <its words>
--help`. clap refuses an unknown subcommand or option with exit 2 even with `--help`, which does
nothing else. A word the manual writes as a placeholder was given a value of its shape: `<…>`
became `X`, `:PORT` became `:1080`, `NUMBER` became `1`. A choice written `add|remove` was checked
as each choice, and an option named alone (`--to`) was checked with a value. Result: 329 commands,
0 refused at `ecf5add86`; 330, 0 refused, at `5c2bb70e9` with this branch's pages; 362, 0
refused, at `88f971269` with the final pages. Mutants: `vox uninstall` in install.md changed to
`vox uninstall --keep-nodes` was caught: `REJECTED install.md:149: vox uninstall --keep-nodes`,
`error: unexpected argument '--keep-nodes' found`; at `88f971269`, `vox node signout robertgpt`
in keyring.md changed to `vox node signoff robertgpt` was caught: `REJECTED keyring.md:17: vox
node signoff robertgpt`, `error: unrecognized subcommand 'signoff'`, 1 of 362 refused, exit 1. The check is a spike, run and reported here, not committed.

| Manual claim | Where and how | Observed |
|---|---|---|
| `vox uninstall --dry-run` changes nothing (#588) | a standalone install staged in a scratch `HOME` (the release `vox` and a `.vox-standalone.json` marker in `~/.local/bin`), one node `docs` | `vox uninstall --dry-run: nothing is changed. It would:`, `remove …/.vox-standalone.json`, `remove …/vox`, and a `keep …` line for the data root and the config directory; exit 0 (the keep lines' words change on v041/uninstall-words, below) |
| `vox uninstall` removes the install and keeps the nodes | the same | `vox uninstall: removed …/.vox-standalone.json`, `… removed …/vox`, `… kept: …`; `~/.local/bin` empty after, `nodes/` still in the data root |
| `--purge` asks at a terminal only | the same, stdin not a terminal | `vox: vox uninstall --purge removes every node, and asks you to type each node's name first; there is no terminal to ask at, so nothing was changed`, exit 1 |
| A `vox` not put there by the installer is refused | the release binary run where it was built | `vox: …/target/release/vox was not installed by vox's installer (no .vox-standalone.json beside it), so vox uninstall will not remove it or anything it may have set up; remove it the way it was put there`, exit 1 |
| `.daemon/format` (#580) | `vox node create docs`, `vox node attach docs`, then the file | `format 1` / `written-by vox 0.4.0` (the manual's example shows 0.4.1, the version this release writes) |
| A data root of a release before v0.3.0 is refused | a root holding `default/vault.cbor`; `vox node list` | `… is not a Vox data directory this version reads: …/default is not a node (a node lives under …/nodes). Use another data directory (--data-dir or VOX_DATA_DIR), or move this one aside; nothing in it was changed`, exit 1 |
| Your nodes come through an update (#580) | `a_data_root_of_the_previous_release_opens_with_nothing_lost`, release, at `ff42ad0e7` | v0.4.0 → this build: fingerprint, keyring, room and rows the same and in order, times inside the staging window, the share listed, a new post delivered |
| What the identity exchange protects (#581) | `the_identity_exchange_holds_against_an_attacker_proof`, release, at `ade22271e` | 14 of 14, each claim with its mutant; concepts.md says it in a person's words |
| Readiness ticks under a service (G4) | `service_rehearsal_proof`, release, at `ae116069` (merged `5c2bb70e9`) | the trusted guest: `✓ proxy configured`, `✓ node attached`, `✓ HOST trusts you`, `✓ HOST online`; the untrusted joiner: ``missing: HOST trusts you — HOST must trust this node: there, `vox trust add` the fingerprint `vox id` prints here``, then `✓` once the host trusts it; the host stopped: `missing: HOST online — HOST is not reachable now; it is reached when it comes back`; the proxy port taken: `missing: proxy configured — the .vox proxy is not running: …` |
| `vox room tail` leaves Session records out | `read_render_proof`'s tail journey as merged (`1cb13670b`) | plain tail printed neither of a renamed Session's two records; `--json` gave both, then the message after them |
| `vox node signout` (#642) | `vox node create e1 --passphrase-file F`, `vox node attach e1 --keep --passphrase-file F`, `vox node list`, `vox node signout e1`, `vox node list`, at `88f971269` | `vox: node e1 attached (kept)`; `e1 attached   FINGERPRINT (kept)`; ``vox: node e1 signed out: detached, no longer kept, its Keychain passphrase forgotten; its rooms and messages stay here, and `vox node attach e1` uses it again``; `e1 detached   FINGERPRINT` (a detached node's fingerprint shown); `.daemon/attach` empty |
| An empty identity passphrase is refused | `vox node create e1 --passphrase-file EMPTY`, at `88f971269` | `vox node: every node has an identity passphrase, and an empty one is refused; nothing was created`, exit 1; `vox node list` then says `no node yet` and the name is free. At `88f971269` the refusal left an empty `nodes/e1/` directory, and `vox node --help` said of `create` that an empty one "is allowed"; both are to be fixed by v041/cli-fixes (`0425c8b6`), which refuses before any directory is made and says "an empty one is refused, and nothing is created" in the help, proved in `every_node_has_a_passphrase_and_a_room_may_have_none_proof` claim 1 |
| The app (app.md) | read against `apps/macos/Vox` at `88f971269`: each quoted sentence, label and key found in the Swift source or in the vox-core/vox-ffi words it shows | not driven here: the app's own walkthrough (`scripts/app-proofs.sh`) proves the app, as merged |
| The agent skill pack, room binding (#586, #587) | as merged with their own proofs (`skill_cli_proof`, `agent_hook_proof`); agents.md and sessions.md came with those merges | the commands parse (above); not run again here |

## v0.4.0 command check

For #516 the chapters are being written as v0.4.0 stories merge. They were checked on 2026-10-05
against `integrate/v0.4.0` as it stood, in three steps: `0e27808d` (the keyring window, service
kinds, the room cap), `6e79b45d` (files, the daemon's proxy, one-step serve, no backup) and
`00914d2a` (canonical addresses, the share an agent is given). Each vox binary was `cargo build
--release --bin vox` with no features, and still says `vox 0.3.1`. Lines that need a test-only
knob (a room cap lowered to 3, a member that never answers) or a terminal (the TUI) come from the
merged proofs. Those were run in release with `--features test-knobs`, at the commit each row
names. A row's quote is replaced where a later step changed the output.
Every process had scratch `VOX_DATA_DIR` and `VOX_CONFIG_DIR`, and every process was stopped by its
recorded PID or `vox node detach`. No `sudo` was used. The rows were not all run again at the
version bump: each row names the commit it was checked at, and the later passes below say what
changed since. The bump (`5c564791`) changes only the version in `Cargo.toml` and `Cargo.lock`.

| Manual claim | Where and how | Observed |
|---|---|---|
| `vox status` shows the keyring window (#478) | macOS, a node attached with an empty passphrase file, then `vox status` | second line `keyring open 30m` |
| The window, closing | the release binary: a node attached at 17:05:29, then `vox status` at 17:34:32 and 17:36:32 | `keyring open 1m`, then `keyring asks for the passphrase` |
| The window, closed (knob) | `a_keyring_change_needs_a_recent_passphrase_proof` (test-knobs: a 1-minute window) | `vox status, open: Some("keyring open 1m"); past the window: Some("keyring asks for the passphrase")` |
| The TUI status bar shows it | `the_tui_says_what_attaching_its_node_said_proof` (pty, pyte) | the status bar: `sync: idle — no peer connected · node default · attached: default · keyring open 30m` |
| `vox serve` prints each share's kind (#489) | `vox serve ssh=P1 web=P2 plain=P3 --name svc` (an SSH-banner stand-in, an HTTP stand-in, a TCP echo), at `0e27808d` | `sharing 127.0.0.1:P1 as ssh.FINGERPRINT.ROOM_ID.vox (ssh)`, `… web… (http)`, `… plain… (tcp)`; at `00914d2a` the line names the share and its canonical address (next rows) |
| `https` and `dns/udp` | `vox serve site=P4 names=P5/udp` (a TLS server with a throwaway self-signed certificate; a UDP responder answering any query with its id and the QR bit) | `… site… (https)`, `… names… (dns/udp)`; `service list`: `names.FINGERPRINT.svc.vox  by you  dns/udp`, `site.FINGERPRINT.svc.vox  by you  https` |
| A plain UDP service | `vox serve media=P7/udp` (a UDP echo) | `… media… (udp)`; `service list`: `media.FINGERPRINT.svc.vox  by you  udp` |
| The kind never comes from the name | `vox serve ssh=P6` (a TCP echo) | `… ssh.FINGERPRINT.ROOM_ID.vox (tcp)` |
| `service list` shows the kind, on host and guest | A: `vox service list ROOM_ID`; B after `vox connect` and trust both ways | A: `ssh.FINGERPRINT.svc.vox  by you  ssh` with `services offered` `ssh  →  127.0.0.1:P1`; B: `ssh.robertgpt.svc.vox  by robertgpt  ssh`, `web.robertgpt.svc.vox  by robertgpt  http`, `plain.robertgpt.svc.vox  by robertgpt  tcp` |
| `service add` is detected too | `vox service add ROOM_ID pages 127.0.0.1:P2` | `vox: offering "pages" at 127.0.0.1:P2 in room ROOM_ID` / `it is dark until you vox trust add someone — and they join this room`; then `pages.FINGERPRINT.svc.vox  by you  http` in `service list` |
| Refusals at the cap (#366) | `a_join_to_a_full_room_is_refused_proof`, cap 3 | `vox: cannot join: the room is full, so you were not admitted` / `your passphrase was accepted; the room takes no more members`; `vox: cannot join: another newcomer took the room's last place at the same moment, so you were not admitted` / `your passphrase was accepted; try again`; `vox: cannot join: a member of the room did not agree to take you in, so you were not admitted` with `said: …: exchange: member bob did not answer within 5s, and every member online must agree before the room takes a newcomer` |
| `vox serve` names the share and its canonical address (#487) | `vox serve web=P --name family`, at `00914d2a` | `sharing 127.0.0.1:P as web — SERVICE_ID.FINGERPRINT.ROOM_ID.vox (http)` |
| `service list` shows both addresses | A, then B after `vox connect` and trust both ways | A: `web.FINGERPRINT.family.vox  by you  http` with the canonical address on the next line; B: `web.robertgpt.family.vox  by robertgpt  http`, and the same canonical address |
| Both forms reach the service | B: `curl --socks5-hostname PROXY` to the readable and to the canonical address | both returned the HTTP stand-in's `hello` |
| An unknown readable part is refused | B: `vox forward web.nobody.family.vox 127.0.0.1:0` | `vox: web.nobody.family.vox: no node you trust is called nobody — only trusted nodes have names here (vox trust add <fingerprint> --name nobody)` (exit 1) |
| The proxy runs in the daemon (#492) | B: `vox up`, with the daemon given `VOX_PROXY=127.0.0.1:0` (every agent on this box shares port 1080) | `vox up on 127.0.0.1:PORT — the vox daemon's proxy, carrying every room its attached nodes hold`, the `Host *.vox` block, `ALL_PROXY=socks5h://127.0.0.1:PORT`, `it runs while a node is attached; vox up --watch shows what it refuses or cuts`; exit 0 |
| A taken proxy port is said | a proof's guest `vox up` while another daemon held 1080 | `the .vox proxy is not running: the .vox proxy could not listen on 127.0.0.1:1080: Address already in use (os error 48). Free the port, or set --proxy or VOX_PROXY to another` |
| No backup (#477) | `vox node create robertgpt --passphrase-file EMPTY`, at `6e79b45d` | stderr: `vox: there is no backup of a node: if this machine is lost, so is this node; make a new one, and ask everyone who trusts this one to untrust it and trust the new one` |
| A share is one message, served by the daemon (#493, #494) | A: `vox share ROOM_ID ./report.txt -m "the report"`, three nodes A, B, C, each trusting A and A trusting both | the five `vox: sharing report.txt (22 bytes) as file-…` lines as quoted; exit 0 at once; B `room read`: `… robertGPT file offered: report.txt (22 bytes): the report` |
| Pulled by itself, into files/ROOM_ID (#495) | B and C after A's share | 1.0 s later `B/nodes/ann/files/FULL_ROOM_ID/report.txt` and the same on C |
| Addressed to another member | A: `vox share ROOM_ID ./notes.txt --to carol` | `for carol` in the share's lines; C pulled it, B did not; B `room read`: `file offered: notes.txt (15 bytes)` then `(to d5ruqwtsknsv4wlybmjzn5dq2o)` (B has not named carol) |
| Pull by hand, default place and a taken name | B: `vox room get ROOM_ID notes.txt`, twice; then with `--dir` | `vox: DATA_ROOT/nodes/ann/files/FULL_ROOM_ID/notes.txt (15 bytes) matches its announced SHA-256`; the second `notes (1).txt`; `--dir`: `…/incoming/notes.txt (15 bytes) matches its announced SHA-256` |
| A folder | A: `vox share ROOM_ID ./photos` | `vox: sharing photos.tar (2560 bytes) as file-…` |
| List and stop | A: `vox share list`, `vox share stop ROOM_ID report.txt`; C: `vox room get … report.txt` | `file-…  photos.tar (2560 bytes)  fetched 0 time(s)` …; `vox: no longer sharing report.txt (file-ff174003a0a82197-58af8b08440c4061; fetched 2 time(s))`; C: `vox: the offer of report.txt is gone: robertGPT no longer serves it. …` (exit 1) |
| One-step serve (#491) | `vox serve --name svc`, typed: the stand-in's port, Enter, `n`; then the port, `web`, `y` | the list header, the stand-in's row `python3.13           127.0.0.1:P  tcp` (the machine's other listeners are not recorded), the note about other users' services, `name it [http]`, `members will reach it as web.FINGERPRINT.<the new room>.vox`, `who can reach it: nobody yet: you trust no node (vox trust add)`, `who cannot: anyone else who joins with the room link and passphrase`, `share it? [y/N]`; `n` → `vox: not shared` (exit 1); `y` → the room and `sharing … (http)`. With trusted nodes (check of `6e79b45d`): `who can reach it: each node you trust, once it joins the room: carol, ann` |
| Warnings before sharing | `vox serve pages=P` (a stand-in on 0.0.0.0); `vox serve db=5432` | `vox: warning: pages (python3.13           0.0.0.0:P  tcp  (every interface)) listens on every interface of this machine, so its networks reach it without Vox; sharing it does not change that`; `vox: warning: db is on port 5432, PostgreSQL's: every node you trust in the room can reach it` |
| An agent is given the note and the path (#497) | A: `vox share ROOM_ID ./notes.txt --to ann -m "read this before the call"`; B: `vox agent hook --node ann --room ROOM_ID --format text --session ann-agent`, at `00914d2a` | `[hfnbgudh from robertGPT to you] file offered: notes.txt (9 bytes): read this before the call` / `  ↳ pulled to DATA_ROOT/nodes/ann/files/FULL_ROOM_ID/notes.txt` |
| The decision record (#506) | at `2de3cfae`: B joins A's room with a wrong passphrase, then the right one; A `trust add` then `trust remove` B; A shares a file and `share stop`s it; then A's `nodes/robertgpt/decisions/` | directory `0700`, one file `2026-10-06.jsonl` (the UTC day; local time was 2026-10-05) `0600`, four lines: `refused` `to join a room` `answering kdbctelrwq73: join proof-of-possession failed`; `trusted` (alias `ann`); `untrusted` with `this node's person removed them from the keyring: they read nothing new from it and reach none of its services`; `stopped` `to stop sharing a service` naming the share's tag, not its file name. The 14-day pruning and the hourly folding are from source (`KEEP_DAYS`, `record_folded` in `crates/vox-core/src/node/decisions.rs`) |
| Trust glyphs, the card and the keyring view (#509, #472) | `the_tui_shows_the_room_truthfully_proof` and `tui_member_names_proof` on #509's branch rebased on `7a1761b5` (the TUI code merged at `bc43024f`) | `look`: `⇄ alice` and `→ dave` bold in text.primary, `· <carol's fingerprint>` plain in text.secondary; `consent`: `in keyring · reads you`, `not in keyring · you don't read each other`; `depths`: `<> alice`, `-> dave`, `. ` under `NO_COLOR` and `LC_ALL=C`; the card under the selected Alice (five art rows beside `m4ol surt bsra fsq2 djll`…); `k` → `Keyring (Esc: back)` listing alice and erin with their cards |
| The sidebar (#511, #484) | the truth proof's `regions` and `unreach` claims, same run | `node default · attached`, `needs you (1)`, `▶ m (to you 1 · 3 new)  [● online]`, `nodes on this machine`, `default  attached`, `spare  detached`; later `[○ offline]` |
| Each change of access says its effect before and after (#471) | at `a14f4d14`, two data roots: `trust add`, `service add`, `service remove`, `share`, `share stop`, `room retention`, `room leave` (B), `trust remove`, `room end` | the `vox: about to …` line and its follow-on lines before each result, as quoted in keyring.md, rooms.md, services.md and files.md; e.g. `vox: about to leave room "family" (ROOM_ID): its other members are to see that you left, and this node is to delete it with everything it holds of it`; `vox: about to end "family" for everyone: every member's node is to take no new message in it and delete it`. The untrust lines with a live session and an offered service are from RP-10 (`tunnel_honesty_proof`) at the #471 merge: `and to reach none of your services from now on: it loses 59905 in "service"`, `cut: tunnel 1: the guest reaching your 59905`, `your sessions into its services are untouched: tunnel 0: you reaching the guest's notes`. The TUI's `:leave` and `:end` confirmations are from `a_room_can_be_left_and_ended_proof` |
| Pulled by (#498) | A shares; B pulls by itself; A `vox room read` | `… you file offered: report.txt (8 bytes)` then `  pulled by ann` |
| `vox connect`'s last line, `vox up --watch`'s refusal (help-words) | at `fc4cfc42` (merged as `5bb3208d`) | `reach a service as <service>.<node>.<room>.vox through the daemon's proxy, running while a node is attached (vox up says where)`; `a CONNECT to a bare address: the .vox proxy carries .vox names only` |
| @alias and lookalike aliases (#474) | `an_addressee_is_shown_by_the_readers_own_name_proof` at the #474 branch rebased on `056d2102` | members pane `→ Alice#lhk6xo` / `⇄ alice#6tvrsb`; timeline `alice#6tvrsb to Alice#lhk6xo: …`; bob's `@alice …` carried alice's whole fingerprint in `to` |
| Replies, the join line (#485, #476) | the truth proof at #475's branch on `a14f4d14` | `quote`: the row above Bob's reply `┆ alice: q-mid the lexer first`; `jump`: Enter moved the selection from `▶ you: q-answer on it` to `▶ alice: q-mid the lexer first`; `newcomer`: `<frank> (not in keyring) joined. No one you trust trusts it yet.`, then `… joined. alice trusts it.` |
| Who reads whom after a join (#481); recent refusals (#507) | at `ea2f1e6f`, three roots: B joins, C joins with a wrong passphrase, A `vox status` | B: `who reads whom:` / `· y2vem5l7ay2tsmkw7xcnkk3aw2 — not in keyring: to read each other, you run vox trust add … --name NAME; if they have not trusted you, they run vox trust add …`; A: `recent refusals` / `4s ago  refused 34rtzgeq333h to join a room: answering 34rtzgeq333h: join proof-of-possession failed`, and the node's card at the top |
| Per-kind commands (#490) | B: `vox service list` for A's `ssh` | the `ssh`, `forward`, `then` and four `needs … : yes` lines and the `~/.ssh/config` block as quoted (the proxy's port was `VOX_PROXY`'s free one; the manual shows 1080) |
| Folders (#499) | A shares `docs/` (5 files), changes one, shares again; B | `sharing docs/ (5 files, 3500 bytes)`, `… (of its file list)`; B's files dir held `docs/f0.txt`…`f4.txt`; after the second share only `docs/f2.txt` changed on B; `vox room get ROOM docs --dir …` → `…/docs/ (5 files: 5 fetched, 0 already here) matches its announced SHA-256s`. Resuming a cut-off pull is from #499's own proof and source, not run here |
| Image preview (#500) | A shares a 64×48 PNG; B `vox room read --json` | `data.image` with `blurhash`, `width`, `height`, `thumb` (base64 JPEG) |
| Link cards (#501) | A posts a loopback URL, then `https://example.com/`; B reads | loopback: no card, the local server counted 0 requests; example.com: `data.card` `{"title":"Example Domain","url":"https://example.com/"}`, and `vox room read` showed `↳ link: Example Domain` |
| One node per TUI (#470), trust words (#473), retention in the TUI (#483), the Shared pane (#490), `:serve` (#491), inline images (#502), the trust prompt (#475) | `the_tui_shows_the_room_truthfully_proof` at `ea2f1e6f`, 32 of 32 | `onenode`: `this window acts only as node default; to act as spare, open vox tui --node spare`; `consent`: `trusted both ways`, `waiting for the other side`, `not in keyring: trust to read each other`; `retention`: header `Timeline · ⏱ 1 week`, `alice set the room's retention to 1 week: messages older than 1 week are removed from now on`; `copies`: OSC 52 carried `ssh $USER@<canonical>`; `serve`: the preview as quoted; `inline`: drawn only once pulled and verified; `trust`: as quoted in keyring.md |
| Every node has a passphrase (#522), at `21b851ad` | `vox node create alice` at a terminal (a pty), Enter alone twice; then twice a passphrase; `vox node create bob --passphrase-file PATH` | `vox node: every node has an identity passphrase, and an empty one is refused; nothing was created` (exit 1); then `vox: created node alice`, the fingerprint and `there is no backup of a node: …` |
| Attaching opens no keyring window (#523), at `21b851ad` | `vox node attach alice` (pty, the passphrase typed), then `vox status --node alice` | `vox: node alice attached`; status second line `keyring asks for the passphrase` |
| A keyring change is typed only (#524), at `21b851ad` | `vox trust add FP --name bob --node alice` with no terminal; the same with `VOX_IDENTITY_PASSPHRASE` set; with `--identity-passphrase-file PATH` | first two: `vox: changing who you trust needs your identity passphrase: it was not entered for a keyring change in the last 30 minutes` / `it is typed at a terminal, and taken from nothing else (not VOX_IDENTITY_PASSPHRASE, not a file). Run it in a terminal: vox trust add FP --name bob --node alice`, exit 1; third: `vox: --identity-passphrase-file is refused: a keyring change's passphrase is typed at a terminal, never read from a file (ADR-028 K-13)` |
| The typed change opens the window, at `21b851ad` | the same `vox trust add` at a pty, the passphrase typed at `identity passphrase:`; then `vox status` | `vox: trusting FP as "bob": read` and its four lines; status `keyring open 30m` |
| In a shared room, at `21b851ad` | robertgpt creates `family`, ann joins (one daemon, two nodes); robertgpt `vox trust add ANN --name ann` at a pty; `vox trust remove ANN` | `about to trust … as "ann"` / `it is to read what you write in "family", and in any room you share with it later` / …, then `trusting … as "ann": read` / `it may now read what you write in "family" — now and later` / … / `` `vox trust remove` undoes it and changes the lock everywhere ``; remove: `it is to read nothing you write from now on in "family"; what it already read stays read`, `cut: none was open`, `your sessions into its services are untouched` |
| Read or read + drive (#525), at `21b851ad` | `vox trust list`; `vox trust drive FP`; `vox trust list`; `vox trust read FP`; `vox trust add --help` | `FP  bob  read`; `vox: FP26 now has read + drive`; `FP  bob  read + drive`; `vox: FP26 now has read`; `--drive  Grant read + drive: it may also drive this node's Sessions` |
| Rename and remove, at `21b851ad` | `vox trust rename FP builder`; `vox trust remove FP`; `vox trust list` | `vox: FP12 is now "builder" — its services are reachable as <service>.builder.<room>.vox`; `no longer trusting …`, `your sender key is rotated and everyone still trusted is re-keyed`; `no trusted identities` |
| A hook never attaches its node (#524), at `21b851ad` | `vox agent hook --node bob --format text` with bob detached | `Vox could not read your rooms this turn: node bob is not attached, and a hook never attaches it. Ask the operator to run, in a terminal outside this session: vox node attach bob`; `vox node list`: `bob detached` |
| The member pane's capability line (#525) | a TUI screen (`tui_close_room.py`) from `a_member_removed_while_its_room_was_closed_proof` in release, test-knobs, on integrate `1186a577` plus `b7187621` (#560's key-history fix, which does not touch the TUI) | the Members pane: `⇄ alice`, then `trusted both ways`, then `read` |
| `vox setup` (#552 and its follow-ups) | `an_agents_wiring_acts_only_as_its_node_proof::setup_makes_a_node_for_each_installed_harness` and `setup_keeps_codex_app_server_running`, release, at `21b851ad` | the listing, the per-harness `… is to get a node of its own …` block, `Create claude-mac and wire Claude Code to it? [Y/n]`, `created node`, `installed the hook/skill`, `no node for you`, the card and `alias claude-mac · harness Claude Code · host mac · macOS 27.2 · vox 0.3.1`, and `next, run vox agent trust codex: Codex runs a hook only once it is trusted`. Paths in the manual are written as `~/…`; the proof's were under its scratch HOME |
| The room map and `vox agent room` (#550, #551) | `agent_hook_proof::a_session_works_in_the_room_its_start_directory_is_mapped_to`, at `21b851ad` | `Vox: this session works in no room: no entry in the room map is the directory it started in. vox agent room <room> sets one.`; `vox: about to set the room session 22222222 of node default works in: room qilvehgxilrf, where its Session is to open` / `vox: session 22222222 now works in room qilvehgxilrf`; the save offer and its warning; the move: `… now works in room eluecghv5j6o; its Session in room qilvehgxilrf ended`. The map's exact match and the 0600 refusal are from `room_map.rs` |
| `vox room sessions`, a Session sealed to drive, `vox agent send`, `--file` (#543, #546, #538) | `a_session_is_sealed_to_drive_proof`, at `21b851ad` | `--json` rows with `label` `alice · 3f0c25bf` and `can_drive` true for bob, false for carol; carol: `Only members alice trusts with drive see inside this Session.`; `vox agent send`'s two lines as quoted; bob's `--file`: `alice · 3f0c25bf: accepted, pulling 90000 bytes`; carol's: `vox: not delivered to alice · 3f0c25bf: default does not trust you with drive; it trusts you to read only, or not at all`. The plain `open   LABEL` / `ended:` listing is from `room_cli.rs` |
| Reading a Session; answering from either side (#540, #545) | `a_claude_session_is_mirrored_and_answered_from_either_side_proof` (a stand-in speaking Claude Code's hook JSON), at `21b851ad` | the Session's seven lines as quoted; Details of a 220000-byte output whole; `--approve`: `handed to the session; it decides`; a second answer after the terminal's: `already answered at the terminal`; the tmux deliveries and the refusals quoted (pane no longer running, no Session named) |
| Driving Codex and OpenCode (#541, #542, #544) | `a_codex_and_an_opencode_session_are_mirrored_and_driven_proof` (an app-server stand-in, and the shipped OpenCode plugin under node), at `21b851ad` | `--say`: `typed; it starts the session's next turn`; `/clear` refused (the refusal then still named an ADR, removed on `v040/no-adr-in-help`); a read-only member refused; OpenCode `--interrupt`: `the running turn was stopped` |
| A live Claude Code session followed, approved and interrupted | the optional live proof's recorded run, `scratchpad/harness-runs/live-claude-2.log` (harness's lane, sandboxed) | `--approve …: handed to the session; it decides` with Claude Code's own prompt on its screen too; `--interrupt: delivered to its terminal` |
| Sessions in the TUI (#553) | `the_tui_shows_the_room_truthfully_proof` at `21b851ad`, 43 of 43 | `sessions`: `▸ General`, `All`, `● alice · 3f0c25bf`, `Ended (1)`; `approve`: `! alice · 3f0c25bf · waiting on you`, `family (waiting 1)`, `a` → `handed to the session; it decides`; `steer`: say, slash, `:interrupt`, `:stop` each `delivered to its terminal`; `share`: `accepted, pulling 44 bytes`; without drive: no composer |
| Addressing one session (#547, #548) | source (`room_cli.rs` `addressees`) and `an_urgent_message_wakes_each_harness_within_seconds_proof` as merged; not run for this check | `--to MEMBER/SESSION` carried as `<fingerprint>/<session id>`; an ended session refused, nothing posted |
| Readable addresses part by part (#488) | at `21b851ad`, three roots: A shares `web`, B trusts A as robertGPT, C has no name for A; each `vox service list`; A posts its canonical address, B reads | A: `web.g5xawb52urpd.family.vox  by you  tcp`; B: `web.robertgpt.family.vox  by robertgpt  tcp`; C: `web.g5xawb52urpd.family.vox  by g5xawb52urpd…(whole)  tcp`; B's `vox room read`: `robertGPT open web.robertgpt.family.vox please`. The whole fingerprint for an ambiguous part is from `a_service_is_reached_only_by_its_address_proof` (15) and `resolver.rs`, not run here |
| Smaller fixes at `21b851ad`: the post limit, a daemon taking over, `vox tui` ending with its terminal, `connect`'s stdin | the post limit's words from `room_cli`/`node` source and the large-room proof's arm as merged (`d1e1d6ab`); the takeover from `the_daemon_and_its_nodes_proof` as merged (`007b0100`); the TUI from the truth proof at `21b851ad`, `gone`: `its pty closed: exited within 5 s, status 0`, `signals`: `SIGHUP: exit 0`, `SIGTERM: exit 0`; `connect --help` read from the release binary | as quoted; the post-limit sentence and the takeover were not run for this check |
| Read by, where, notifications (#482, #486, #504, #505) | `the_tui_shows_the_room_truthfully_proof`, run on #509's branch rebased on `7a1761b5` | `readby`: under Bob's post, `on 3 of 3 members' nodes`, then `read by alice` after her agent drained it; `where`: `only on this machine`, then `on 1 of 3 members' nodes`; `notify`: one notification `Vox: m` / `new messages from alice` for three messages; `shown`: `vox room read --json` gives the drawn message `read_by` `['bob']` |
| A split room passes its cap and says so | the same proof's split case, cap 3 | `the split healed: both list all 4, one past the cap of 3, and it is said`. A daemon's log carried `past its cap of 3, now 4 members: another member admitted it`; the manual gives the 1,024 cap's numbers (`MAX_AUTHORS` in `crates/vox-core/src/node/channel.rs`) |

From source, not run: expiry deleting pulled copies and ending the serving (`crates/vox-core/src/node/pulls.rs`, #496); an automatic pull's retries (`RETRY_MIN`, `RETRY_MAX`); the agent's "not pulled yet" line (`crates/vox-tui/src/agent_hook.rs`); `notify-command` in a node's `config/config` and the OSC 9 or bell route (`crates/vox-tui/src/notify.rs`); the cap of 1,024 (`MAX_AUTHORS`); the program-name fallback (`lsof` on
macOS, `ss` on Linux, `kind_of_command` in `crates/vox-core/src/node/probe.rs`); up to three probe
connections to a TCP service (`probe_tcp`). The split case was red once in this check: bob refused
y as full because x, whose daemon was still running, had reached bob directly. That run's red was
reported to the lead as staging rather than product, and a second run was green.
| A Session keeps what its session did while its room was joining | `agent_hook_proof::a_session_works_in_the_room_its_start_directory_is_mapped_to`, release, `--ignored`, at `48b1c743` (2026-10-07) | passed in 70.9 s: the first prompt, typed before the node was a member, is read in the Session once the room opens; the dropped-entries sentence is quoted from `host.rs` (b2f4bd42), not run (it needs over 4 MiB held) |
| `--to member/session` on `vox share` | `vox share --help` at `48b1c743` (f60207c0) | `Or address one session of a member as <member>/<session>, the session named as vox room sessions names it` … `For example: --to bob/gso-cap` |
| Pass at integrate `a51335ff` (2026-10-07) | release `vox` at `a51335ff`, scratch root; source of the merges since `f5e687b7` | `vox room retention`: `vox: "family" keeps messages for 1 week` (the room by its name); `--notices` help names no design document; the decision record is sealed (`74152319`): `nodes/NAME/decisions/YYYY-MM-DD.sealed`, read through the node, so reference.md no longer shows a JSON line or a `grep`; the TUI's Session header `LABEL — name and id as ALIAS says` (`4fd4efbc`); `:answer` splits on `;` (`9dc92a5e`) |
| Install targets (ADR-014 M-26a) and the app install | `install.sh`, `crates/vox-tui/src/update.rs` and `update/restart.rs` at `a51335ff`; not run (an install or update replaces the real `/Applications/Vox.app` and restarts the account's daemon) | targets x86_64 Linux and `aarch64-apple-darwin` on macOS 13+; `this Mac is not supported: Vox needs a Mac with Apple Silicon and macOS 13 or later, and this is an Intel Mac. Nothing was downloaded or installed.`; `/Applications`, else `~/Applications`; `~/.local/bin/vox` linked into `Vox.app/Contents/Helpers/vox` |
| Contrast and the selected sidebar row | integrate `57b26629` (#450 merged, `9dd5939a`): `vox-tokens.json` (`selection` `#1767b5`, hc `#1b70c6`; `text.muted` `#8a857f`), `Theme.swift` (card outlines in text.muted, a selection's leading bar), `MainWindow.swift`; app2's raw Display P3 read of the selected row, `3165af` and with Increase Contrast `376ec0`, the P3 encodings of the two token values | text.primary on the fill 4.89:1, under Increase Contrast 5.02:1; text 4.5:1 or more on every background (text.muted on bg.overlay 4.60:1); outlines 4.6:1 or more |
| A key that waits for a prekey bundle | integrate `06570302` (`32867fac` merged): `actor.rs` (the release path's note, `your key for it in room {short id} waits: {why}`, said once per member and room until the key goes, with the two reasons quoted), printed by the daemon's node tasks (`node_tasks.rs` → `tunnel_cli::say_if_it_explains_a_failure`) as `vox: connection to {member} — {note}`; its proof, `an_admission_reaches_every_member_and_never_outlives_a_leave` step 5; not run here | the example's fingerprint and room id are placeholders in that format; the draft's `vox node:` prefix was `vox node`'s own (`app.rs`), not the daemon's, and is corrected |
| Focus Timeline ⌃⌘T; Escape and Space close a preview | source at integrate `7e94afe6` (`v040/app-keyboard-fix` `b8518d0c` merged): `Commands.swift` (`[.command, .control]`, "t"), `MainWindow.swift` (the timeline's key view: ↑/↓, Return and Enter, Space, Escape, Tab and ⇧Tab; the preview's key monitor closes it on bare Escape, or Space outside editable text, and a preview the keyboard opened gives the keyboard back); not run | as the manual says |
| A renamed session's Session takes its new name (#569) | integrate `34299149` (`c6b218c3`, `2ca13c66` merged): `agent_hook.rs` (Claude Code's `custom-title` line, read at each hook event), `codex_mirror.rs` (`thread/name/updated`), `opencode_mirror.rs` and the plugin (`session.updated`, and the session read when a follow begins); the merged journeys' rename arms; not run here | as the manual says |
| A node's machine, shown as its claim (#568) | integrate `e06d4ff8` (`87c5c58d`, `91d213ea`, `301fddcf`, `b39040d9` merged): `room_cli.rs` (`it says it runs on …` in the `--to` report once a hello of that node is in force, `platforms` in its `--json`), `platform.rs` (`OS VERSION (ARCH)`, each field trimmed and shown escaped), `ui.rs` (the member card's `says it runs on …`), `MainWindow.swift` (the inspector's); the merged proofs (`remote_interrupt_proof`, the TUI card arm, the app walkthrough's inspector step); not run here | as the manual says; `macOS 26.2 (aarch64)` is that format |

### The app chapter (`v040/app-stack` 6e909d10, then integrate fa559fd8, f5e687b7 and a0787063)

[The Vox app on a Mac](manual/app.md) was written on 2026-10-07 against app2's candidate
`v040/app-stack` at `6e909d10`, before it merged. No Vox.app was launched and no login item was
registered: its words come from the app's Swift source at that commit and from
`scripts/app-screenshots.sh`, which renders the app's own views offscreen from a demo data root it
makes (scratch `VOX_DATA_DIR` and `VOX_CONFIG_DIR`, its daemon stopped by PID). The renders show
the look; they are not product proof. The two checkers on #437 ran the daemon side of attach and
quit with the release `vox`. Sessions in the app (#554) and the Finder Share menu and Services item
(#449, `v040/share-extension`) are not in this candidate, and the chapter says so.

| Manual claim | Where and how | Observed |
|---|---|---|
| The timeline title | screenshot render, room `family` with `vox room retention … 1w` | `Timeline · ⏱ 1 week` |
| What was done to the room, among the messages | same render | `you named the room family`; `you set the room's retention to 1 week: messages older than 1 week are removed from now on` |
| Sidebar groups, nodes on this Mac, status bar | same render | `node ann, attached`; `NEEDS YOU (0)`, `ACTIVE (0)`, `QUIET (1)`; `ann attached` …; `node ann  3 peers  keyring open 30m` |
| File cards, link card, members | same render | `shopping-list.txt  41 bytes · sha256 435e42cc…` with `Quick Look` and `Show in Finder`; the image's preview; `Leek and potato soup` / `Forty minutes, one pot, serves six.`; `⇄ builder`, `⇄ ben` |
| The keyring view | render `keyring.png` | `ADD A NODE`, `Fingerprint (paste or type)`, `Alias`, `Trust`; rows `⇄ builder` with art, grouped fingerprint, `Rename…`, `Compare…`, `Remove…` |
| The decision record | render `decision-record.png` | `refused  to join a room · qvpip3tkrhoo (not in keyring)` / `answering qvpip3tkrhoo: join proof-of-possession failed`; `trusted  to trust a member · ben`; filters `every node`, `every room`; `kept 14 days and never sent anywhere` |
| A wrong passphrase is the daemon's sentence | the demo build's `vox`, scratch root: `vox node attach mac --passphrase-file BAD` | `vox node: that passphrase does not open node mac's identity` (exit 1); the app shows the sentence without `vox node: ` (`AppModel.sentence`) |
| Quit lets go; a holder keeps it | checkers appG and appK on #437, release `vox`: a holding client, then SIGTERM | `default attached … (held)`, then `default detached` |
| First run, Keep Running, Keychain, menu bar, notifications, keys, services view, accessibility | source at 6e909d10: `RootView.swift`, `AppModel.swift`, `Daemon.swift`, `MenuBar.swift`, `Notify.swift`, `Commands.swift`, `Services.swift`, `Keyring.swift`, `Theme.swift`; `crates/vox-tui/src/keychain.rs` | quoted strings as in the source; not run |
| Install, update and the daemon restart | source at `fa559fd8`: `install.sh`, `crates/vox-tui/src/update/bundle.rs`, `update/restart.rs` (#451–#453); not run, since an install or update replaces the real `/Applications/Vox.app` and restarts the account's daemon | quoted strings as in the source |
| Share menu and Services item | source at `fa559fd8`: `apps/macos/ShareExtension/ShareViewController.swift`, `Bundle/Vox-Info.plist` (#449) | `Share to a Vox room`, `To (none: the whole room)`, `Open Vox to attach node NAME first.`, `Shared NAME (SHA-256 …)`; Services item `Share to Vox Room` |
| `vox room read --json --notices` | release `vox` at `fa559fd8`, one scratch node: a post, then `vox room retention … 1w`; `--json`, `--json --notices`, `--notices` alone | `--json`: one `vox.room.row/1`; with `--notices`: `named the room family`, the row, then `set the room's retention to 1 week: …`, each `vox.room.notice/1` with `"by":"you"` and `created_millis`; alone: `error: the following required arguments were not provided: --json` (exit 2) |
| The link card and To: are drawn as written (fixed after the renders) | source at `fa559fd8` (`f05125f3`): `.caption()` replaces `.eyebrow()`, `To:` `.fixedSize()` | not rendered again |
| Sessions in the app | source at `f5e687b7` (`dac8a703`): `Sessions.swift`, `SessionDrive.swift`, `Timeline.swift`; not run (no Vox.app is launched for the manual) | `SESSIONS`, `General`, `All`, `! LABEL · waiting on you`, `Ended (N)`; `Timeline — LABEL · open · ⏱ …`; `Only members NODE trusts with drive see inside this Session.`; `Composer — to LABEL`, `Interrupt`, `Stop`, `Approve`, `Reject`, `Send answers`; `no answer from LABEL: it may or may not have been delivered` |
| Read or read + drive, trust offers, #450 accessibility in the app | source at `a0787063`: `Keyring.swift` (`5590a9a4`), `Offers.swift` (`0f291849`), `Theme.swift`, `MainWindow.swift`, `Commands.swift`, `AppModel.swift` (#450); not run | `Grants`, `read`, `read + drive`, `Change…`, `Give drive`, `Read only`, the two `With drive …` / `With read only …` sentences; `offer: … joined`, `Trust offer`, `In: …`, `Dismiss`; View > Bigger, Smaller, Actual Size (scales 0.85 to 2); View > Focus Timeline ⇧⌘T (to become ⌃⌘T with `5751fc26`), ↑/↓, Space, Return; a Session's title without retention |

### Trust offers (integrate `a76cf768`, `v040/trust-offers` 860974c0; agent offers `a30bdc4b`)

Written on 2026-10-07 against `v040/agent-offers` `dfbbf9ae` before the offers merged, and checked
again on 2026-10-08 against integrate `a76cf768`, which merged `v040/trust-offers` as `860974c0`:
`cargo build --release --bin vox` with no features, one daemon in a scratch data root with nodes
`ann` and `ben` (both with an identity passphrase), room `family`, every process stopped by PID.
Every line below read the same at `a76cf768`, fingerprints aside; the TUI's words in `ui.rs` and
`state.rs` are unchanged from `dfbbf9ae`. The offer in an agent's turn (#528) merged later, in
integrate `a30bdc4b`, and was checked at `a0787063`.

| Manual claim | Where and how | Observed |
|---|---|---|
| A newcomer is offered | `ben` joins `ann`'s room; `vox trust offers --node ann` | the card, then `xgfmgktt6c64dkgehy7nvxg3if (not in keyring) joined. No one you trust trusts it yet.`, `in "family"`, `accept: vox trust add … --name <name> [--drive]   dismiss: vox trust dismiss xgfmgktt6c64` |
| The one who was there first is not | `vox trust offers --node ben` | `no offers: every node you share a room with is in your keyring, or was dismissed` |
| Dismiss | `vox trust dismiss --node ann xgfmgk`; a prefix matching no offer | `vox: about to dismiss the offer of xgfmgktt6c64dkgehy7nvxg3if: on this node alone; …`, `vox: dismissed the offer of …; if it leaves and joins again, it is offered again`; `vox: no offer matches "zzzzzz"; vox trust offers lists them` (exit 1) |
| Leave and join again: offered again | `vox room leave` and `vox room join` as `ben` | `ann`'s offers list `ben` again, `joined` |
| Accept, and the offer back | `vox trust add --node ann FP --name ben`, the passphrase typed at a terminal; then `vox trust offers --node ben` | `vox: trusting xgfmgktt6c64dkgehy7nvxg3if as "ben": read`; `ann`'s offers empty; `ben`'s: `2o5a45ggy2i5ndadhow4xl776d (not in keyring) trusts you. No one you trust trusts it yet.` |
| An agent's node is offered in its turn | `agent_hook_proof::an_offer_for_the_agents_node_is_shown_in_its_turn_and_only_the_operator_accepts_it`, release, `--ignored`, at `a0787063` (2026-10-08) | passed in 19.7 s; turn 1 carried `Vox offers your node these nodes to trust (…)`, `rx5lhbmp3sck7aa6gycqx66zcx (not in keyring) joined. No one you trust trusts it yet.` and `accept: vox trust add … --name <name> [--drive] --node default` |
| The TUI's offer rows, card and accept prompt | `the_tui_shows_the_room_truthfully_proof`, release, `--features vox-tui/test-knobs`, `--ignored`, at `dfbbf9ae` (a first run built without `test-knobs` stopped as APPARATUS, precondition unmet) | passed in 455.6 s; sidebar `needs you (2)`, `offer: kt3y l5vl… joined`, `offer: zvfn 6q7d… trusts you`; claims `offer`, `reoffer`, `offerback` and `accept` ok, the accept asking a name and read or read + drive and no fingerprint to compare |

## v0.3.1 command check

Run on 2026-10-05 for #425 with `vox 0.3.1` built at `bf6dfcdb` (`cargo build --release --bin
vox`, no features): on macOS, and on Linux (built on io.loveathome.us, x86_64, and run there and on
a second Linux host). Every process had scratch `VOX_DATA_DIR` and `VOX_CONFIG_DIR`; no personal
state was opened; no `sudo`. Addresses below are scratch or placeholders.

| Manual claim | Where and how | Observed |
|---|---|---|
| The first room, room link, trust, receipt both ways, a service by address, end (unchanged commands still hold) | macOS, two data roots | `vox: node robertgpt attached`; `no rooms`; `vox: created family`; `room link` → the `vox://…` link and `send the passphrase another way than this address (in person, a call, a different app)`; `vox: joined family`; the trust sentences as quoted; B read `… robertGPT hello from robertGPT`, A read `… ann hello back from ann`; `web.robertgpt.family.vox  by robertgpt`; `forwarding 127.0.0.1:18098 to web on web.robertgpt.family.vox`, curl returned the page; `ended … for everyone`, B `no rooms` |
| `vox status` gateway section | macOS, behind a home router | `gateway` / `ipv4  next hop 192.168.1.1 via en0` / `asked 192.168.1.1:5351, 192.0.0.9:5351: PCP answered at 192.168.1.1:5351` / `ipv6  no default route` / `no gateway asked`; `--json`: `"gateway":{"ipv4":{"next_hop":{…},"asked":[…],"answered":{"address":"192.168.1.1:5351","rung":"PCP","external":"PUBLIC_IP:53277","lifetime":7200},"renewal":false},"ipv6":{…}}` and `"network_changed":null` |
| Mappings deleted when the daemon stops | macOS: `vox node detach` of the only node, so the background daemon stopped | daemon log: `vox daemon: deleted the port mapping UDP 53277 at 192.168.1.1:5351 (PCP)` / `vox daemon: stopped` |
| A network change is noticed and said | Linux, inside `unshare --user --net --map-current-user --keep-caps` (no sudo): a dummy link with 10.9.0.1 and a default route, a node attached, then a second dummy link with 10.9.1.7 and the default route moved to it | within 6 s the daemon log said `vox: the network changed: addresses came: 10.9.1.7; went: 10.9.0.1; IPv4 default route 10.9.0.254 → 10.9.1.254; this node now advertises /ip4/10.9.1.7/udp/55525, /ip4/127.0.0.1/udp/55525, and republished 0 room(s) to its board and its anchors`; `vox status --json` → `"network_changed":{"at":1791211286,"change":"the network changed: addresses came: 10.9.1.7; went: 10.9.0.1; IPv4 default route 10.9.0.254 → 10.9.1.254"}`. The redial of connected peers and the probe line (`… did not answer a probe after the network changed; closed, and dialled again`) are from source (`node/net.rs`), not exercised: the namespace had no peer |
| A client run as root is told at once | Linux, `unshare --user --map-root-user` (uid 0 in the namespace) | `vox room list` → `vox: this is running as root (uid 0), and the vox daemon refuses every control connection from root, so nothing run as root can use it. Run vox as an ordinary user: in a container, set a non-root USER (for example `podman run --user 1000 …`). Socket: …` (exit 1) |
| `vox daemon` will not start as root | same | `vox: vox daemon will not run as root (uid 0): it admits no control connection from root, so a daemon run as root could serve nobody. Run vox as an ordinary user: …` (exit 1) |
| The short-buffer line | Linux host with `net.core.rmem_max = 212992` | daemon log: `vox: UDP receive buffer 416 KiB: path-MTU ceiling 1452 bytes, not 8192 — the OS granted a smaller receive buffer than 8192-byte datagrams need (on Linux, raise net.core.rmem_max to at least 4 MiB)` |
| No line with a 4 MiB limit | macOS (default); a Linux host with `net.core.rmem_max = 4194304` | no `UDP receive buffer` line in the daemon log on macOS |
| Podman on macOS | `podman machine ssh podman-machine-default 'sysctl net.core.rmem_max'`; a container's `/proc/sys/net/core/rmem_max` | `net.core.rmem_max = 4194304`; `4194304`. Whether this is that VM's default or was set on it was not determined |

Not exercised: a real switch of Wi-Fi networks (the change was staged in a network namespace);
the throughput cost of a small buffer, which is the decider's measurement for R41a (#218), not
this check; `sysctl -w` and `/etc/sysctl.d` themselves (they need root on the host, and the
manual's checks never use sudo). All processes were stopped (`vox node detach`, or by recorded
PID) and none remained on any host.

## v0.3.0 command check

Run on 2026-10-04 with the `vox 0.3.0` binary built at the v0.3.0 baseline (`cargo build
--release --bin vox`, no features). Every process had its own scratch `VOX_DATA_DIR` and
`VOX_CONFIG_DIR`. Two data roots, A and B, stood for two people on one macOS host, each with
its own background daemon. No personal, family or agent state was opened. Fingerprints, entry
hashes and room IDs below are from those scratch nodes; local paths, LAN and public addresses
are replaced by placeholders.

| Manual claim | Command | Observed |
|---|---|---|
| `--profile` is gone | `vox id --profile family` | `error: unexpected argument '--profile' found` (exit 2) |
| A node is made, then attached | `vox node create robertgpt --passphrase-file EMPTY` | `vox: no identity passphrase; going on without one. A passphrase is encouraged.` / `vox: created node robertgpt` / the 52-character fingerprint |
| | `vox node list` | `robertgpt detached` |
| | `vox room list` (before attach) | `vox: no vox daemon is running for this data root, so node robertgpt is not attached.` / `Start one:  vox daemon      (or vox node attach robertgpt)` (exit 1) |
| | `vox room list` (empty data root) | `vox: there is no node in DATA_ROOT yet; make one: vox node create <name>` (exit 1) |
| | `vox node attach robertgpt --passphrase-file EMPTY` | `vox: node robertgpt attached`; then `vox node list` → `robertgpt attached   FINGERPRINT`, `vox room list` → `no rooms` |
| `vox id` prints the fingerprint | `vox id` | the fingerprint alone on one line |
| Create | `vox room create --name family --passphrase-file ROOM_PASS` | `vox: created family` / `` `vox room list` shows its id; that id is what agents pass as --room `` ; list → `bmbkjywlgzar  family` |
| The room link goes to stdout (rechecked at `d01c2c76`) | `vox room link y5mdh6dvqnle` | stdout: `vox://y5mdh6dvqnle…?a=…&b=…&r=…`; stderr: how the link names this host, `send the passphrase another way than this address (in person, a call, a different app)`, `joining grants nothing — use vox trust add to decide who reads you`; B joined with it: `vox: joined family` |
| `vox room invite` is gone (`d01c2c76`) | `vox room invite y5mdh6dvqnle` | `error: unrecognized subcommand 'invite'` (exit 2) |
| Join | `vox room join 'ROOM_LINK' --name family --passphrase-file ROOM_PASS` (B) | `vox: joined family` / `you read a member once you trust it and it trusts you: vox trust add`; roster lists both fingerprints |
| Trust scope is stated | `vox trust add FINGERPRINT --name ann` | `trusting eldco374… as "ann"` / `it may now read what you write in every room you share — now and later` / `and you read what it writes, once it trusts you too` / `and reach every service you bind to a room you are both in` |
| Receipt both ways | A posts `hello from robertGPT`; B `room read`; B posts; A `room read` | B: `wezorchin… robertGPT hello from robertGPT`; A: `wezorchin… you hello from robertGPT` and `ea6ldny… ann hello back from ann` |
| `--to` reports reach | `vox room post ROOM --to ann "…"` | `vox: to ann: none of its sessions has announced itself in this room; you trust it; it trusts you` |
| Structured posts read as words (rechecked at `c142ddd3`) | B `room read` after `--to`, `--re`, a file offer and a ping | `j3w3hlj6… robertGPT can you check the file?` then `  (to you)`; `yrunj6g7… you yes, it arrived`; `2ug6v2n4… robertGPT file offered: report.txt (18 bytes)`; `z6baqjlu… you ping: which agent sessions does this node hold, and can each be reached?` then `  (to robertGPT)`; `srioj3qf… robertGPT pong: 0 agent sessions on this node` |
| Hidden characters, one escape style (rechecked at `c142ddd3`) | post `bidi U+202E evil U+202C and zero U+200B width`, a newline, `second line` | `bidi ⟨U+202E⟩evil⟨U+202C⟩ and zero⟨U+200B⟩width`, then `  \| second line` and a `  \| ` line for the trailing newline |
| `--since` takes a full hash | `vox room read ROOM --since wezorchin` | `vox: --since takes a full 52-character entry hash, as vox room read prints it in the first column` (exit 1) |
| Ping | `vox room ping ROOM robertGPT --wait 5` (B) | `robertGPT's node answered: it holds no agent session` |
| Share into an existing room | `vox service add ROOM web 127.0.0.1:18080` | `vox: offering "web" at 127.0.0.1:18080 in room bmbkjywlgzar` / `it is dark until you vox trust add someone — and they join this room` |
| Addresses are the viewer's | `vox service list ROOM` on A, then on B | A: `web.FINGERPRINT.family.vox  by you` and `web  →  127.0.0.1:18080`; B: `web.robertgpt.family.vox  by robertgpt` (B's alias `robertGPT`, lower-cased) |
| Forward by address | `vox forward web.robertgpt.family.vox 127.0.0.1:18081` (B) | `vox: forwarding 127.0.0.1:18081 to web on web.robertgpt.family.vox (3nx7faqhb5hd)`; `curl http://127.0.0.1:18081/` returned the test page |
| `vox up` carries every room | `vox up --bind 127.0.0.1:18082` (B) | `vox up on 127.0.0.1:18082 — carrying every room this node holds`, the `Host *.vox` block with `ProxyCommand nc -X 5 -x 127.0.0.1:18082 %h %p` and the socat alternative, `ALL_PROXY=socks5h://127.0.0.1:18082`; `curl --socks5-hostname` to `web.robertgpt.family.vox` and to `web.robertGPT.family.vox` both returned the page |
| Status lists tunnels and paths | `vox status` (B) | member `trusted  connected`, peer `direct  rtt 0 ms`, `tunnels` → `forward 127.0.0.1:18081 to 3nx7faqhb5hd's web (room bmbkjywlgzar)` |
| Rename | `vox trust rename eldco374 annie` | `vox: eldco374g7wc is now "annie" — its services are reachable as <service>.annie.<room>.vox` |
| Remove cuts reach | `vox trust remove FINGERPRINT` (A), then curl through B's forward | `no longer trusting …` / `your sender key is rotated and everyone still trusted is re-keyed`; curl failed; the forward printed `tunnel refused or cut — the host refused "web" — it has not trusted this identity (vox trust add), or offers nothing there, or its service did not answer` |
| Retention always asks for the identity passphrase | `vox room retention ROOM 1w` with no terminal | `this needs the identity passphrase, and there is no terminal to ask at.` (exit 1) |
| Creator sets retention | `vox room retention ROOM 1w --identity-passphrase-file EMPTY` (A) | `bmbkjywlgzar keeps messages for 1 week` / `older messages are removed now, on every member as this reaches them` / `a modified node can keep everything: this is not a security property` |
| Admins | `vox room admin list/add/remove` | `… (creator)`; `eldco374g7wc is now an admin of bmbkjywlgzar`; B (admin) `retention … forever` → `keeps messages forever`; `… is no longer an admin` |
| A non-admin keeps less | `vox room retention ROOM 1h …` (B, not admin) | `set your own retention for bmbkjywlgzar: this node keeps its messages for 1 hour` / `the room's is forever, and only its creator or an admin changes that; nothing changed for anyone else` |
| End is refused to a non-admin | `vox room end ROOM` (B) | `cannot end: only the room's creator, or an admin it delegated, may do that — and this identity is neither` (exit 1) |
| End deletes everywhere | `vox room end ROOM` (A) | `ended bmbkjywlgzar for everyone`; B's `room list` → `no rooms` |
| Leave | `vox room leave 743wt` (B) | `left room "svc" (…)` / `its other members see that you left; this node no longer holds it` |
| Send and get | `vox room send ROOM ./report.txt` (A); `vox room get ROOM report.txt --dir ./incoming` twice; `--out` onto an existing file (B) | `offering report.txt (18 bytes) as file-4c694ad7…`, `collect it with: vox room get bmbkjywlgzar report.txt`; `./incoming/report.txt (18 bytes) verified`; `./incoming/report (1).txt (18 bytes) verified`; `./incoming/report.txt already exists; vox room get never overwrites a file …` (exit 1) |
| Share a folder | `vox share ROOM ./shared --count 1` (A); `vox room get ROOM shared.tar --dir ./incoming` (B) | `sharing shared.tar (4096 bytes)` with a curl line through `vox up`; `./incoming/shared.tar (4096 bytes) verified`; the share then printed `no longer sharing shared.tar (fetched 1 time(s))` and exited |
| A stopped offer is said to be gone (rechecked at `c142ddd3`) | `vox share ROOM ./report.txt --count 1`, one get, then the same get again (B) | first: `./incoming/report.txt (18 bytes) verified`; again: `vox: the offer of report.txt is gone: robertGPT no longer serves it. The announcement stays in the room, but the file is served only while robertGPT shares it; ask them to share it again` (exit 1); the unreachable-sender wording `the offer of … cannot be collected now` is from source (`room_cli.rs`), not run |
| Named shares only | `vox serve 18080` | `"18080" has no name: every shared service is named, and reached as <name>.<node>.<room>.vox` / `name it as <name>=<port>, e.g. vox serve ssh=22` (exit 1) |
| `serve` and `connect` | `vox serve web2=18080 --name svc` (A); `vox connect 'ROOM_LINK' --passphrase-file PASS --name svc` (B) | room, address, `passphrase …-…-…` with `^ send this another way than the address (in person, a call, a different app)` (rechecked at `d01c2c76`), `sharing 127.0.0.1:18080 as web2.FINGERPRINT.ROOM_ID.vox`, `who can reach it: a member of this room you have trusted (vox trust add)`, `can reach it now: nobody yet`, `in the room and cannot (not trusted): nobody`, and after B joined `can reach it now: ann` (audience lines rechecked at `c142ddd3`); B: `joined. vox service list 743wt6obkyej shows what is shared here`; `curl --socks5-hostname` to `web2.robertgpt.svc.vox` returned the page |
| `lan up` needs the helper | `vox lan up ROOM` | `no LAN helper is answering on /var/run/vox-lan.sock. … start it in another terminal with sudo vox lan helper` (exit 1); the helper was not run (no sudo) |
| `tunnel close` | `vox tunnel close --id 999` | `no live tunnel matches that — vox status lists them, with their numbers` (exit 1) |
| Agents need `--node` | `vox agent plugin claude`; `vox agent hook` | both `error: the following required arguments were not provided: --node <NODE>` (exit 2) |
| Plugin output | `vox agent plugin claude --node claude-mbp`; `codex`; `opencode` | Claude: hooks `vox agent hook --node claude-mbp` for SessionEnd, Stop, UserPromptSubmit and `"env": {"VOX_NODE": "claude-mbp"}`; Codex: `"async": false` and `pass --node claude-mbp to every vox the agent runs`; OpenCode: `const VOX_NODE = "claude-mbp"` |
| Doctor | `vox agent doctor`; `vox agent doctor --node claude-mbp --room ROOM` | `ok/warn` lines for node, room, each harness, drain, sessions, trust and versions; unattached node → `fail  node: node claude-mbp is not attached; attach it first: vox node attach claude-mbp`, `vox: 1 check failed` (exit 1) |
| Profiles become nodes | v0.2.10: `vox id --profile family --identity-passphrase-file PASS`; v0.3.0: `vox node list`, `vox id` | `vox: moved DATA_ROOT/family to DATA_ROOT/nodes/family (from v0.3.0 each node lives under nodes/)` / `family detached`; `vox id` printed the same fingerprint v0.2.10 printed |

The forward, the proxy, the shares and the test web server were stopped by their recorded
PIDs; both nodes were then detached with `vox node detach`, and each background daemon exited
by itself; no `vox` process remained.

Limits: two data roots on one host, so no NAT traversal, relaying, anchor or second machine;
no live agent harness (hooks were generated and the doctor run, but no session received a
message); `vox lan up` stopped at the missing helper; the closed-room recovery in the TUI, the
daemon passphrase-file room lines, the restart remedy after a network change and the 30-minute
keyring window were reviewed in source, not exercised; `NODE.ROOM.vox` reaching nothing rests on
ADR-017 §12 and its proof, not on this check.

## Product findings recorded during the check

The first check, at `82523ceb`, found seven product issues. All are fixed at `c142ddd3`
(`f68741b0`, `38cc358b`, #406), rechecked there with a release build in scratch roots, and the
manual now quotes the fixed output:

- `vox room read` printed structured posts as the raw JSON envelope; it now prints their words
  (`file offered: …`, `ping: …`, `pong: …`), with `(to …)` lines as before.
- Hidden characters were escaped in two styles; now every one is `⟨U+XXXX⟩`.
- A fetch from a stopped offer reported a connection reset; it now says
  `the offer of FILE is gone: NAME no longer serves it` (ADR-020 11.8).
- Help and messages said "profile"; at `c142ddd3` no `--help` page of the 64 contains "profile",
  `vox up` help no longer shows the two-part `ssh nas.family.vox`, and `vox id` with no node says
  `this node has no identity yet, and there is no terminal to ask at.`
- The TUI join prompt's first field is now `room link (vox://…)` (`state.rs`).
- `vox status` now says `always-on member: not recorded: Vox does not track which member stays
  online; each member's last_seen says when it was last heard from`.
- `vox serve` now names who can reach the service and who in the room cannot (ADR-017 4.2).

At `d01c2c76` `vox room invite` became `vox room link` (no alias; `:link` in the TUI, `state.rs`),
and the passphrase advice became `another way than this address (in person, a call, a different
app)`. None of the 64 `--help` pages at `d01c2c76` contains `invite`, `channel` or `consent`.
During the `c142ddd3` recheck, `vox serve`'s output also printed once,
after B joined, `sync of room … did not complete — sync failed: the peer refused: epoch mismatch`;
B's join and the audience line both succeeded, and it was not investigated further.

The v0.4.1 check (`ecf5add86`) found these in `vox uninstall`'s output and reported them. The first
three are fixed on `v041/uninstall-words` (`c36e7af3`, proved by install_sh_proof's
`uninstall.says_once_what_each_kept_directory_holds`), the fourth on `v041/words`; the manual
quotes none of the old lines:

- The kept line says "kept: … is kept", twice over.
- It runs the no-backup sentence into `` `vox uninstall --purge` removes it. `` with no full stop
  between them.
- It says the config directory "holds your nodes, their keys and their rooms", which only the
  data root does.
- The no-backup sentence it quotes still says "untrust", where the decider's word is Remove
  (#628, `crates/vox-tui/src/ident.rs`).

## Retired heading fragments

Decider ruling, 2026-10-04: the manual describes v0.3.0 as it is, with nothing that looks back at
earlier releases. The "Coming from v0.2.10" chapter (slug `development`, route
`/docs/manual/development/`), the install chapter's upgrade section and the troubleshooting entry
for rooms made before v0.3.0 were removed. ADR-027 D1 requires that a published slug or heading
fragment be preserved, or given a compatible route/anchor or an explicit redirect, never left as a
silently broken link. If the website has published any of the following, each needs an explicit
redirect there; plain Markdown cannot carry a compatibility anchor without raw HTML, which D4 forbids:

- the page `/docs/manual/development/` and its fragments: redirect to `/docs/manual/`;
- `install.md#upgrading-from-v0210`: redirect to `/docs/manual/install/`;
- `troubleshooting.md#no-node-is-running-for-this-profile`: now `#the-node-is-not-attached`;
- `troubleshooting.md#another-vox-process-is-using-this-profile`: now `#a-daemon-is-already-running`;
- `troubleshooting.md#the-room-was-made-before-v030`: removed; redirect to `/docs/manual/troubleshooting/`;
- from the earlier v0.3.0 rewrite: `agents.md#give-the-agent-its-own-profile-and-room`,
  `first-room.md#2-each-person-keeps-a-daemon-running`, `first-room.md#3-one-person-creates-and-invites`,
  `keyring.md#names-and-versions`, `reference.md#select-the-same-profile`.

## Earlier verification (v0.2.10)

The independent verifier `manual_practice_research` checked the v0.2.10 edition with the
published v0.2.10 executable in two disposable roots on 2026-10-04: identity before the daemon,
an empty room list, create, room link, join, trust, receipt both ways, a wrong room passphrase's
refusal, and closed-room recovery in the TUI. That record applies to v0.2.10 only; the
[reader proof](research/manual-reader-proof-2026-10-04.md) holds it.

## Drift that the manual deliberately avoids

- Generated/shipped prose can overgeneralize urgent wakes; the actual implementation
  explicitly never interrupts Codex. The manual uses client-specific delivery.
- Older design discussions describe auto-held attachments, inline thumbnails, new service
  helpers and UI flows. The manual does not present those proposals as released behavior.
- The first command on a v0.2.10 data root moves its profiles. "Doctor is read-only" does not
  imply that common first-use path resolution never changes files.
- The v0.3.0 edition marked network-change detection as later work; current chapters describe
  the implementation landed since v0.3.1. Historical evidence is kept at its original version.

Maintain this map together with [manual authoring instructions](manual-authoring.md).
