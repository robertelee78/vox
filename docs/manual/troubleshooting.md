# Troubleshooting by symptom

Applies to Vox v0.4.22.

Find the message or behaviour you see, then follow its steps. Each entry says what the symptom
means, what to check, how to fix it, and how to confirm the fix.

## Before changing anything

Keep the complete error, including the line before it. Note which machine and node produced it.
Then gather:

```sh
command -v vox
vox --version
vox node list
```

Then read `vox room list` and `vox status` with the affected node's actual name in `--node`.
The node list identifies it; do not let another Ready node decide the diagnostic context.
A daemon started in the background writes to `.daemon/log` in the data root ([local state](reference.md#local-state)).

Do not delete a node, remove a lock file, trust an unknown node or turn off a check as a first
step. Each of these destroys the evidence that tells causes apart. If an entry's fix does not
work, see [Get help safely](getting-help.md).

## Vox is not found or shows the wrong version

**Meaning:** the shell found no `vox`, or found another one first. Your rooms and nodes are not
affected.

**Fix:** run `command -v vox` and compare the path with where you installed Vox. Open a new
terminal so the shell reads the setup block the installer added. Do not install as root to fix
your `PATH`.

**Confirm:** `command -v vox` and `vox --version` name the `vox` you meant.

## The node is Locked or its daemon is unavailable

**Symptoms:**

- `no vox daemon is running for this data root, so node robertgpt cannot be used until it starts.`
- `node robertgpt is Locked; unlock it first: vox node unlock robertgpt`
- `no vox daemon answers at …; to start one, open Vox (or run `vox daemon` in a terminal)`
- `there is no node in … yet; make one with vox node create and a name for it`

**Meaning:** the command needs a Ready node and found none. The node and its rooms are still
on disk.

**Check:** `vox node list` shows each node as **Ready** or **Locked**. Compare `--node`,
`VOX_NODE` and `VOX_DATA_DIR` with the terminal or agent that should hold the node. An agent's
hook never asks for its passphrase. You unlock a protected node in your own terminal; a
passphrase-free node becomes Ready automatically.

**Fix:** run `vox node unlock robertgpt`. Do not make a new node to get past the message: a new
node is a new identity, with no rooms and no trust.

**Confirm:** `vox room list --node robertgpt` shows this node's rooms, or `no rooms`.

## Opening a node times out or remembered nodes stay Attaching

**Symptoms:** the app remains on `Unlocking node …`, then reports that the request did not
finish within 60 seconds and its outcome is unknown. Other remembered nodes may remain
`Attaching` while some are Ready.

**Meaning:** the daemon has not confirmed the operation. This is not evidence of an incorrect
passphrase. Room publication and Computer-policy work can share an ordering dependency;
`Attaching` alone does not identify which operation is holding it.

**Fix:** keep the full error and daemon log. `Try Again` reconnects to reconcile the existing
operation; it is not a request to enter the passphrase again or recreate the identity. A genuine
credential refusal is shown separately. Do not erase the profile or change trust to bypass a stall.

**Confirm:** the same node becomes Ready, the app opens it without another credential prompt,
and an authorized peer reads a fresh post. A successful reconnect alone does not prove room delivery.

## A Ready node is not remembered

Ready describes the currently unlocked identity, not saved restart credentials. Opening a Ready
node, or waiting for its in-flight unlock, uses that attachment without storing a new passphrase.
A node that was not remembered stays unremembered and may need Unlock again after a daemon restart.

On a Mac, a CLI unlock can leave a node Ready but not remembered when the login Keychain is
unavailable. The app can open that Ready node. Unlocking a Locked protected node in the app still
requires a usable login Keychain to remember its credentials; preserve the exact storage error
rather than resetting the identity or changing trust.

## A keyring change asks for the passphrase, or is refused

**Symptoms:**

- `vox: changing who you trust needs your identity passphrase: it was not entered for a keyring change in the last 30 minutes`
- the same, then `it is typed at a terminal, and taken from nothing else (not VOX_IDENTITY_PASSPHRASE, not a file). Run it in a terminal: …`
- `vox: --identity-passphrase-file is refused: a keyring change's passphrase is typed at a terminal, never read from a file`

**Meaning:** a change to the keyring needs the identity passphrase, typed at a terminal, unless
one was typed for a keyring change in the last 30 minutes. Nothing changed.

**Fix:** run the command the message names in your own terminal, outside any agent's session, and
type the passphrase.

**Confirm:** `vox trust list` shows the change, and `vox status` says `keyring open 30m`.

## A daemon is already running

**Symptom:** `a daemon is already running for …`

**Meaning:** each data root has one daemon, and every command, the terminal interface and the
agents are its clients. A second `vox daemon` for the same data root stops with this message.

**Fix:** use the running daemon. To stop a daemon you started in a terminal, press Ctrl-C there.
That stops every node it holds. Never delete the lock or the database.

## A pasted command is cut off or refused by the shell

**Symptoms:** zsh says `zsh: no matches found: vox://…`. Or, in bash, `vox room join` says
`that room link or id will not parse (anchor has no address): check you copied all of it, exactly
as it was sent`, and the shell reports a job it started in the background.

**Meaning:** the room link was typed without single quotes. zsh reads its `?` as a file pattern,
and bash ends the command at its first `&`. Nothing was joined, and the link is fine.

**Fix:** construct `vox room join` with the entire actual link and the intended node in `--node`,
following the [shell-quoting rule](reference.md#commands-you-can-paste). Commands Vox prints for
you to paste are already quoted: copy the whole line.

**Confirm:** Vox asks for the room passphrase, then says `vox: joined` and the room's name.

## The room is closed

**Symptom:** `is closed on this node, so there is nothing to read or post`

**Meaning:** the node holds the room but has not opened it, for example after `:close` in the
terminal interface.

**Fix:** open the terminal interface with `vox`, select the room, press Enter, and give its
passphrase. Do not leave and join again.

**Confirm:** `vox room read` works for that room. On a running daemon the reopened room receives
members' messages again without a restart.

## The node is Ready but saved rooms do not reopen

**Symptoms:** a saved room stays unavailable after startup, or the app says `Room not open`.
The room list and daemon log may give a more specific preparation refusal.

**Meaning:** Ready describes the unlocked identity, not the availability of every saved room.
In v0.4.20, interrupted key-package preparation could leave a room closed with
`key-package attempt unacknowledged`, and the app could omit that underlying reason.
This is not, by itself, evidence that retained messages were deleted.

**Fix:** install v0.4.22 or later and restart Vox with the same profile. Interrupted package
selection retries from its unchanged durable position; authentication and acknowledgement
checks still apply. Do not delete the room, leave and rejoin, reset the node or regrant trust
to bypass this failure. A remaining refusal is shown with its actual cause; keep that reason
and the daemon log when [getting help](getting-help.md).

**Confirm:** the affected room shows its retained messages and accepts a new post. Other rooms
remain usable while one room is Preparing or refused.

## Status reports an unavailable anchor inventory

**Symptoms:** `vox status --node <name>` reports the selected node's state alongside an anchor
inventory error. Before v0.4.22, another node's incomplete inventory could instead make this
command fail with misleading daemon-nonresponse wording.

**Meaning:** the selected node answered, but the daemon cannot provide a complete machine-wide
anchor list. This does not make the selected identity Locked or prove that the machine has no
anchors.

**Fix:** use v0.4.22 or later to retain the node's status and the actual inventory refusal.
Keep that refusal and the daemon log when [getting help](getting-help.md). Do not reset an
identity or delete a room merely to make status run.

**Confirm:** human status and `--json` retain the selected node's Ready or Locked state. An
unavailable JSON inventory is `anchors: null` with `anchor_inventory_error`, not an empty array.
`vox anchor list` still refuses until the underlying inventory problem is resolved.

## I cannot join a room

Keep the whole `cannot join` message. Confirm the full link with its sender, and ask whether a
member is online. The link and the passphrase do different jobs. Do not change both at once.

### A member answered and refused the join

**Meaning:** a member was reached and refused. The usual cause is a wrong room passphrase.

**Fix:** confirm the passphrase with the sender by another way, and watch for spaces and typing
mistakes. If it is right, ask the room's creator whether you have the right room.

**Confirm:** the join says `vox: joined`, and the room appears in `vox room list`.

### The room is full or has ended

**Symptoms:** after `vox: cannot join:`, one of:

- `the room is full, so you were not admitted`
- `another newcomer took the room's last place at the same moment, so you were not admitted`
- `a member of the room did not agree to take you in, so you were not admitted`, with a `said:`
  line naming the member
- `that room has ended — a member or its board said so — so it takes nobody in`

**Meaning:** in the first three, your passphrase was accepted. A room holds up to 1,024 members.
The member you join through admits you; it asks the members it is connected to whether a place
is free, and a member that does not answer does not refuse you. The second message means two
newcomers went for the last place at once; when more than two members answered, it can happen
that neither was admitted. The third means a member named in the `said:` line does not yet
count the member that answered you as a member of the room. An ended room takes no one, and
your passphrase was never checked.

**Fix:** after the second or third, join again. For a full or ended room, ask the creator for a
new room.

### No board or no member answered

**Symptom:** the message says the room's host did not answer, or no member was reached, and `your
passphrase was never checked`.

**Meaning:** the join reached no one who could check the passphrase. It says nothing about the
passphrase.

**Fix:** make sure a member is online and reachable from your network. If both machines are behind
NAT and cannot reach each other, you need an anchor
([when an anchor is needed](services.md#when-an-anchor-is-needed)). If a machine just changed
network, see [after a network change](#peers-cannot-find-me-after-a-network-change).

### The address is bad or the room is absent from the board

**Meaning:** the link is incomplete or mistyped, or the member who shares the room has not
published it yet.

**Fix:** copy the whole link again from its sender, inside single quotes.

## We joined but cannot read each other

**Meaning:** joining is not trust. Each of you reads the other only once each trusts the other.
The terminal interface shows `[locked — not shared with you]` for a message you cannot read.

**Check:** both of you run `vox trust list` and `vox room roster family`, and compare whole
fingerprints, not names. Then run `vox status`: each member's line says whether it is `trusted`
and `connected`, and when it last synced. A `history protocol/security requirements differ`
failure means the computers cannot meet the same history and forward-only key security
requirements; no history or keys are exchanged with that computer.

Different software releases alone are not a refusal. When both releases are observed, status
and member details show an informational warning naming them and recommend matching releases.
An older compatible peer may have unknown software metadata and still exchange normally.

**Fix:** if a trust decision is missing, make it on the right side. For a protocol/security
refusal, update to releases supporting the same history protocol. Matching releases are
recommended, but a software warning alone does not block exchange. If trust is right, get both
nodes online and let them sync. Do not remove and add trust again.

**Confirm:** post a new message and see it on the other node, then the other way round.

## A room question says governance is refreshing

**Symptom:** a room, administrator, trust or service question says `room governance is
refreshing`, or a read says `the room changed while reading; refresh and retry`.

**Meaning:** a changed room decision is being applied, or the read's selected view changed.
Vox must not answer an authorization question using superseded grants or an expired
administrator certificate. Unchanged questions use the completed in-memory room facts;
after restart those facts are rebuilt from the sealed index. `vox room board` says `the
room's work board changed while reading` only when the room's membership, governance,
retention or saved instance changed between its pages; every page of one board folds the
same snapshot, so other members posting while you read does not interrupt it.

**Fix:** refresh the question as instructed. Do not remove and re-add trust or erase the
profile to clear it. Once the changed decision is current, `vox room admin list <room>`,
`vox room roster <room>` and `vox service list <room>` show it without a restart.

## A post is waiting for disk, or the room cannot save

**Meaning:** a post succeeds only after its own data is durably saved. A slow disk can also
hold other writes using the same profile's store. It does not make already-saved messages,
status, or Session attention selection wait for that flush.

**Check:** run `vox status --node <name>` and `vox room read <room> --node <name>`.
The pending post is not a successful post yet. A definitive save failure names the room and
the storage error instead of reporting that the message was posted.

**Fix:** resolve the underlying storage problem. Vox recovers the room automatically when
writes succeed again; do not erase the profile or its store to clear the error. Already-saved
history remains available while the room recovers.

An agent's Session registered before the failure keeps working while its room cannot save. Its
new activity is held in the daemon's memory, up to 4 MiB or 4,096 entries a Session, and the
daemon log names the storage error: `vox daemon: <node>: session <id>: some activity is held only
in memory, not saved: <error>`, and, if the turn's registration could not be rewritten, `this
turn's registration was not saved, the earlier one stands: <error>`. A daemon restart can lose
what is held. If the hold fills, its oldest entries are dropped: the log says `lost N held
entries, from … through …; its bounded hold filled while <error>`, and once saving works again
the Session shows `N entries of this session were lost while held only in memory`. A new
Session, and an Oh My Pi Session, is refused while its registration cannot be saved.

**Confirm:** the room can save a new post again, and `vox room read` shows that post together
with its previously saved messages.

## vox status or the daemon log says it is giving back disk space

The store file follows what it holds while the daemon runs. New pages are taken from the
lowest free space, the file grows by a quarter rather than doubling, and an ordinary save
trims the end of the file once a quarter of the file there is free. When retention removes
expired messages or expired private Session steps, and once after a node becomes Ready, the
daemon checks whether the file is larger than 1.25 times what it holds by at least 64 MiB.
If it is, the daemon moves the highest pages down and trims the file. `vox status` shows each
store as `store NODE (PATH): file F bytes; holds H bytes; free disk: D bytes`, and adds
`giving back disk space` while a pass runs (`--json`: `held_bytes`, `held_now`, `giving_back`).
`vox status` never waits for a write: while one holds the store it says `holds H bytes when
last measured (a write holds the store now)` (`held_now: false`), or that the store has not
measured yet. The daemon log says `giving back disk space` with the file and held bytes, and
then `store file is now ... bytes` with the number of steps, the time the pass took, the
longest time writes waited and the most bytes one step moved. Reading never waits. Posts and
other writes wait for one step of the pass at a time. One step moves at most 16 MiB of pages,
unless the first page it moves, with the pages that lead to it, is larger (a single value over
16 MiB makes such a page). Choosing which pages to move reads every page of the store's tables
at each step, so that part of a step grows with the store: on a store grown to 2.8 GB it took
about 0.23 s of each step. In five runs on stores grown to 2.8 and 2.9 GB, one step held writes
for at most 1.7 s (in a pass that took the file from about 2.24 to 2.23 GB) and the longest wait
of one post was 1.6 s (while the running node gave back the space of the first expiry, the file
going from 2.8 to 1.9 GB). Larger stores with this capped implementation have not been measured.
Startup no longer compacts before Ready.

If a read that began before a step can still see the pages the pass moved, the pass stops
there and `vox status` says `giving back disk space when reads end` (`--json`:
`waiting_for_reads`). When such a read ends, the pass goes on by itself.

If the pass fails, the daemon log names the node and the storage error
(`store compaction skipped: ...; continuing`). The node stays Ready and its rooms stay
open. Do not delete or reset the store.

## A restored node writes nothing until its own history is recovered

**Symptom:** `this node's record of its own history in this room is behind what a member holds`.

**Meaning:** a member holds signed entries from this node that its restored profile does not.
Writing from the older position would reuse its own history. Vox refuses writes in this room
until it verifies the missing prefix and recovers the content and sender state needed to resume
safely. Held messages and incoming peer messages remain readable during recovery.

**Check:** run `vox status --node <name>` for the affected node. A connected member's held
position is not a promise that it still has every missing body.

**Fix:** keep a trusted room member that retains the missing entries online and reachable.
Recovery runs automatically, including gaps older than the live window, and resumes after restart.
It needs the entries only: no key is asked for over the network, and your node opens its own
recovered messages with the keys it still holds. Do not remove trust, leave and rejoin, erase the
profile, or run another copy of the same node to bypass the refusal. Missing data cannot be
recreated if no member retains it.

**Confirm:** the daemon says `this node recovered its own history; it can write here again`, or,
after joining a room again, `this node is back in this room: it reads what is written from now on
and can write here again`. `vox room read` shows the recovered messages this node still holds keys
for as its own, and another member reads its next new post.

If an older-history request says `The oldest posts held here of N member(s) cannot be read with
the keys this node retains. Coming back to a room does not restore earlier keys.`, no key this
node holds opens those posts now. For posts written before this node was trusted or before it
came back, and for posts under a key it has deleted, that is final: no member is asked for them.
A key a member still owes this node, for posts written while it was offline, can still arrive;
those posts are shown when it does.

If `vox room join` says `this room was not joined: a member holds signed history of this node in
it that this node cannot reconcile with its own record`, the join added nothing to this node, so
`vox status` shows no line for that room and there is nothing to wait for. Use the copy of this
node that wrote that history instead of this one, if you still have it; otherwise join with a new
node (`vox node create <name>`), which the members trust separately.

## A message says not received yet

**Symptom:** `(not received yet)` in a room.

**Meaning:** your node has the message's signed envelope, and its text is still to come from a
member. It does not mean missing trust or a bad signature.

**Fix:** get the members who hold the message online. A member busy saving room history can
delay delivery; keep it online while its save finishes. If no member holds the message, it
cannot be recovered: there is no server.

**Check:** `vox status` shows each member's `last sync` and, while it stands, its last failure.
A connection's loop fetches bodies and records no unavailable response: a member that lacks a
body corrects what it told this node and is not asked for it again on that connection.

**Confirm:** the message's text replaces the placeholder.

## The service is unreachable

**Meaning:** being in the room, the offer being listed, the proxy running, and the service
answering are separate facts.

**Check:**

- the service runs on the sharer's machine;
- the sharer trusts your fingerprint;
- `vox service list family` lists the service, with **your** address for it, and each line `✓`;
- your node is Ready, so the proxy runs (`vox up`), or your `vox forward` still runs;
- your tool uses that proxy or forward.

Use the address your own `vox service list` prints, or the canonical one: another member's
readable address uses their names.

**Fix:** fix what the check names. `tunnel refused or cut — the host refused "ssh" — it has not
trusted this identity, or offers nothing there, or its service did not answer` names three causes.
Check each with the sharer. If the service itself refuses your login, look at the service, not at
Vox, and keep SSH's host-key check on.

**Confirm:** the service answers through Vox and its own login works.

## Peers cannot find me after a network change

When the machine's addresses or default route change, the daemon notices within seconds. It asks
the router for port mappings again, publishes the node's new addresses, and dials its peers and
anchors again. Its log says so in one line:

```text
vox: the network changed: addresses came: 10.9.1.7; went: 10.9.0.1; IPv4 default route 10.9.0.254 → 10.9.1.254; this node now advertises /ip4/10.9.1.7/udp/55525, /ip4/127.0.0.1/udp/55525, and republished 0 room(s) to its board and its anchors
```

**Check:** if a peer still cannot reach you after a minute:

- `vox status --json`: is `network_changed` the change you expect? `null` means the daemon saw no
  change of routable address or default route.
- `vox status`, under `gateway`: did a router grant a mapping? Behind NAT with no mapping, a peer
  also behind NAT reaches you only through an anchor.
- `vox status` on both sides: is the peer `connected`, and `direct` or relayed?
- A VPN, a firewall or a captive portal can block UDP.

After an ordinary daemon restart, a failed first connection does not require another restart
or a replacement post. Vox retains the room's pending recovery and tries the member again,
using current room addresses before previously authenticated peer addresses. Keep the entitled
member online and provide a reachable network path; retained work cannot make a blocked path
reachable. Do not regrant trust, leave and rejoin, or reset the profile to force recovery.

**Fix:** sign in to the captive portal, allow UDP, or give both sides an anchor they can reach.

**Confirm:** the peer shows `connected`, and a new message arrives.

## The file is unavailable or fails verification

**Meaning:** a share's message can outlive its serving. A pull can also fail for missing trust. A
hash mismatch means the bytes received are not the ones announced.

**Check:**

- `withdrew trust in this node`: your node has received the sharer's signed trust withdrawal.
  Reading the old announcement does not grant access.
- `refused to serve it to this node`: the refusal does not establish whether the share ended,
  your node lost access, or the service did not answer.
- `the offer of report.txt cannot be collected now`, with a reason: the sharer cannot be reached.
- `already exists; vox room get never overwrites a file`: pick another `--out` path.
- A share your node did not pull by itself is addressed to someone else, or comes from a node not
  in your keyring ([where a shared file lands](files.md#where-a-shared-file-lands)).

**Fix:** ask the sharer whether the file is still available to you. If they stopped sharing it,
they can share it again; if they withdrew trust, resharing alone does not restore access.
Never open a `.part` file.

**Confirm:** Vox names the saved file and says it `matches its announced SHA-256`.

## The agent does not respond

**Meaning:** no answer can mean no running session, the wrong node, a missing hook, missing
trust, or a message that arrives at the next turn.

**Check:** for an agent whose node is `claude-mac`, in the room `family`:

```sh
vox agent doctor --node claude-mac --room family
vox room read family --node claude-mac
```

Run them on the agent's machine. From `robertgpt`, `vox room ping family claude-mac --node robertgpt`
asks the agent's daemon which sessions it holds. If the agent's node cannot read the question, fix trust or
connectivity first. A session in a repository with no room works in none
([the room a session works in](sessions.md#the-room-a-session-works-in)).

**Fix:** follow the doctor's `fix:` lines. Reload the harness after a settings change. OpenCode
needs both its server and current TUI client integrations; a server alone cannot admit attention
to a closed client. Claude needs the complete generated native-attention hook configuration.
Codex reads messages at its next normal turn, even urgent ones; do not try to wake it through a
second harness or synthetic turn. Check whether this receiver's room is paused before reposting.

With Drive, select the actual open Session and inspect `vox room session --attention`, keeping
the node/room/Session from its complete read command. A next-turn or paused reason is queued,
not delivered. Unknown acceptance is not permission to retry a notice. Delivered means context
was released; Answering needs an observed turn, and Answered needs a correlated room answer.
A source removed by retention cannot be recovered by repeating the wake.

**Confirm:** the actual harness shows the attributed question, and its correlated reply appears
in the room. Model relevance and a reply are not guaranteed by delivery.

## A claim is uncertain or coordination is refused

**Meaning:** exit 5 means the claim is posted but not every member agrees yet. Exit 3 means the
members run different versions of Vox. Exit 1 means another session holds the item.

**Check:** read the reason Vox prints, and `vox room board family --node claude-mac` for this agent.

**Fix:** restore the named member's connectivity, align versions, or coordinate with the holder.
To retry the same operation, keep its `--op` ID.

**Confirm:** a claim exits 0, or you leave the work to its holder.
