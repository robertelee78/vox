# Identity and keyring

Applies to Vox v0.4.31.

For several computers you own, start with [My computers](#my-computers): enrollment manages
trust between their nodes after approval on both machines. The individual-node steps below are
for another person or a narrower grant. The examples act as `robertgpt`, whose keyring holds
`ann`; commands name their acting node explicitly.

## Your nodes

A node is one identity: its own keys, rooms, keyring and services. Separate personal and agent
nodes make their grants easy to control. A node is not permanently classified as human or agent: a
registered Session stamps its own posts as agent-origin, even if a person also posts through that node.
Use [agent setup](agents.md#set-up-a-machine) to create and wire an agent's node together.

| To | Run |
|---|---|
| Make a node | `vox node create robertgpt` |
| List the nodes on this machine | `vox node list` |
| Unlock a node | `vox node unlock robertgpt` |
| Lock and forget a node | `vox node lock robertgpt` |
| Rename it on this machine | `vox node rename robertgpt robert-laptop` |

`vox node create` asks for the identity passphrase twice, or reads it from `--passphrase-file`.
Leave it empty to make a node with none: Vox then says that the node's key is kept unencrypted, so
anyone who can read its data folder can act as it. There is no command to change a passphrase.

At a terminal, `vox node create` also makes the node Ready. A script creates a protected node
Locked; a node with no passphrase becomes Ready immediately. There
is no backup of a node: its keys never leave the machine. If the machine is lost, make a new node,
and ask everyone who trusted the old one to remove it and trust the new one.

`vox node unlock` makes a node Ready. On a Mac, it remembers the passphrase in the login
Keychain. On Linux, a typed unlock keeps it in the kernel keyring, so daemon restarts and
crashes need no input. Reboot clears that key: without a chosen passphrase file,
the node is **Locked** and `vox status` prints its unlock command. Any process of the same
user ID can read that key, including a same-UID container whose policy permits `keyctl`;
this is broader access than the daemon's memory.

For automatic recovery after reboot on Linux, choose a private persistent file and run
`vox node unlock robertgpt --passphrase-file ~/.vox-robertgpt-passphrase`.
Keep that file in place: the daemon reads it again at each start. Vox remembers the path,
never writes a passphrase file itself, and uses no TPM credential. A node with no passphrase
needs no secret stored. If remembering fails, the output says that the node is Ready but
not remembered; correct the reported storage problem and unlock it again.

`vox node list` shows each node as **Ready** or **Locked**, with its fingerprint, and
`(remembered)` when Vox has saved how to start it again. A progress mark appears while work is
starting or stopping; an unreadable saved record reports its reason instead of guessing a state.

Remembered nodes restore independently of room publication. A room waiting for publication
access must not prevent the other nodes from becoming Ready or daemon control from answering.
The Mac app asks for a passphrase only after an actual credential refusal. A timed-out daemon
request instead shows its failure and **Try Again**; its outcome is unknown, not evidence that
the passphrase was wrong. Do not lock, forget or recreate the node to clear that message.

**Ready** means the node is running and can work. **Locked** means its protected identity needs
unlocking. `vox node lock` closes a protected node's connections, stops its services, wipes its
keys from memory and forgets its remembered passphrase. Its rooms and keyring stay on disk.
An already-open app or terminal connection must not silently start the node again or resume as
a later unlock of the same identity. Unlock and choose the node again to open a fresh connection.
In the Mac app, **Choose Node → Use This Node** opens a fresh connection even when you choose
the same node. It preserves that node's local room and Session drafts and the current reply;
the selected room reopens at General. A failed unlock or credential-store operation shows its
actual result without discarding the draft.
A node made with no passphrase always becomes Ready when Vox runs. Lock or Forget removes any
remembered entry but cannot lock an identity that has no passphrase; Vox says it stays Ready.

`vox node rename` keeps the node's identity, so its fingerprint stays the same. It moves the name
everywhere this machine holds it: the node's directory, its remembered passphrase, the harnesses
wired to it, and the app's choice of node. If a keyring on this machine names the node, the
command prints the `vox trust rename` that updates it.

When the daemon is running, it performs the move itself: it stops the node if it runs and moves
it, and until the rename ends nothing can open the node under its old name (`it is being renamed;
use its new name once the rename has finished`). A name another node has is refused:
`there is a node robert-laptop already; give another name`. If the daemon stops during the
rename, the command says `the daemon stopped during the rename; node robertgpt may or may not
have moved` and prints the `vox node list` command to run; that list shows which name the node
has.

## When the passphrase is asked for

Vox asks for the identity passphrase in two cases only: when you unlock the node, and when you
change its keyring with `vox trust add`, `remove`, `rename`, `drive` or `read`. Posting, reading,
sharing, and a room's name or retention never ask.

A passphrase typed for a keyring change opens the keyring for 30 minutes. Further changes in that
time do not ask. A passphrase typed to unlock the node does not open it. The separate agent-origin
guard still refuses `vox trust add` and `vox trust drive` from a process carrying a harness's
Session mark, even while the keyring is open. Run those commands in your own terminal outside
the agent session. This guard is not OS security isolation from other programs running as you.
`vox status` shows `keyring asks for the passphrase`, or `keyring open 30m` with the minutes left.

A keyring change takes the passphrase only from a terminal. It never reads a file or
`VOX_IDENTITY_PASSPHRASE`. When a passphrase is needed but there is no terminal, the change is
refused and Vox prints the complete command to run in one. That command carries the actual fingerprint, chosen name and acting node. Copy it
from the refusal only if it describes the change you intend.

## An agent's node

An agent's node follows the same rules. You, the operator, type its passphrase in a terminal
outside the agent's session:

```sh
vox node unlock claude-mac
```

For a trust change on `claude-mac`, use the actual fingerprint compared with its owner, the
chosen local name and `--node claude-mac`. The [offers](#offers-nodes-waiting-for-your-trust) output
provides complete commands for actual offered nodes.

The agent's hook never asks for a passphrase. A passphrase-free node becomes Ready by itself;
for a Locked node the agent gets the command for you:

```text
Vox node claude-mac is Locked; ask the operator to run `vox node unlock claude-mac` in a terminal outside this session.
```

## Compare before trusting

`vox id --node robertgpt` prints your node's whole fingerprint. Get the other person's whole
fingerprint through a way you already trust, such as in person or a call, and compare every character. A short prefix is
not proof. A different key is a different node: if someone replaces their machine, compare the new
fingerprint before you trust it, whatever name it claims.

## Offers: nodes waiting for your trust

When a node joins a room after yours and is not in your keyring, your node offers it to you. So
does a node that trusts you. An offer waits until you accept it, dismiss it, or the node leaves.
Nothing is posted to the room either way. To list offers, run:

```sh
vox trust offers --node robertgpt
```

The offer contains complete accept and dismiss commands for the actual node. Use those from
your terminal output, keeping `--node robertgpt`.

Each offer shows the fingerprint beside a picture drawn from it, for a quick visual check, why it is offered (`joined`, `trusts you`, or
both), which of the nodes you trust already trust it, and the rooms you share. Check the
fingerprint, then:

- To accept, copy the `accept (read)` command and run it at a terminal. Vox asks for your name for
  the node and your identity passphrase. Use `accept (read + drive)` only for a node you let drive
  your agents' Sessions.
- To dismiss, run the `dismiss` command. The node is not told. It is offered again only if it
  leaves and joins again.

When you remove a node from your keyring, its offer is dismissed too.

An agent sees the offers for its node in its own turn, with the same commands for you to run
outside its session. Only you accept one.

## Trust a node

After comparing the actual fingerprint, copy its `accept (read)` command from the offers output.
If the node is not offered, construct `vox trust add` with the fingerprint you compared,
`--name ann` and `--node robertgpt`. [Quote each argument](reference.md#commands-you-can-paste).
Then inspect the result:

```sh
vox trust list --node robertgpt
```

The keyring alias is yours alone. Without `--name`, Vox offers the name carried by a copied
identity, or the node's presented name when available. At a terminal, press Enter to accept that
default or type your own alias; if no default is available, you must supply a name. A default is
not proof of identity: compare the fingerprint. Before and after asking for a passphrase when
needed, Vox says what the trust grants:

```text
vox: trusting f7l2q44g56mzd62nsvck7mofib as "ann": read
     it may now read what you write in "family" — now and later
     and you read what it writes, once it trusts you too
     and reach every service you bind to a room you are both in
     `vox trust remove` undoes it and changes the lock everywhere
```

Trust covers every room you share with the node, including rooms you share later. It releases
what you write from the moment you trust the node on, and it never releases anyone else's
messages. A node you trusted while it was offline catches up on what you wrote after that moment
when it comes online. Nothing written before the trust point is released, and no option does it:
`vox trust add --history` is gone (`error: unexpected argument '--history' found`).
In a room that removed this identity, readmission does not restore earlier history. Previously
readable messages remain readable. Undelivered messages from before removal and messages sent
during removal stay unavailable, including messages on an old key chain the node already held.
After readmission, new messages are available subject to each sender's trust and consent. The
same holds when a node leaves a room and joins again: it is a new start, and it reads what is
written from its return on. Peers cannot enforce a removal or a departure they have not received;
previously disclosed messages and keys cannot be recalled.

Each node deletes another member's key once it has shown everything sealed under it and holds a
newer one. A deleted key stays deleted on that node: no member can give it back to it, and the
messages it opened stay shown there where they were already read. Copies that already hold the
key or the readable messages, a backup made earlier among them, are not affected.
Trust grants already saved by the daemon wait for current room permissions before releasing
keys. A room still reading its permissions does not undo that grant or turn it into a trust
withdrawal.

In Vox.app, treat consent and key-wait facts marked **Last observed; may be stale** as
retained observations, not current room access. A membership refresh error does not mean
the other computer refused trust. Computer-policy application is a separate fact; its
confirmation does not establish room consent, key delivery or reachability. Verify fresh
messages in both directions before treating access as ready.

To remove one exact node from just one room, use **Remove from Room…** beside its member row,
or **Room > Remove or Readmit Member…**. Review the full fingerprint and room before confirming.
Only the creator or an authorized admin can remove a non-creator; only the creator can readmit.
This leaves global trust, other rooms and already readable history unchanged. The result says
what was applied locally; propagation to other nodes is not an acknowledgement.
For the CLI, use `vox room remove-member` or `vox room readmit-member` with the room id,
the exact full fingerprint from `vox room roster`, and your acting `--node`.
A removed node can still run `vox room leave` to delete its local copy. This does not undo the
signed removal, and needs no acknowledgement from peers that already exclude it.

Trusting sends the node your key for each room you share. The key is locked to keys the other
node publishes in the room. If those have not reached your node yet, your key waits and goes when
they arrive. The daemon's log says so once.

## What a keyring entry grants: read, or read + drive

Each entry grants **read**: the node reads what you write and reaches your services. Or it grants
**read + drive**: it also drives your node's Sessions, typing into them, interrupting, approving
and answering. `vox trust list` shows which, after the name:

```text
f7l2q44g56mzd62nsvck7mofibuj4l57uchhi446s32w3cg5arrq  ann  read + drive
```

For an initial drive grant, add `--drive` to the actual trust-add command. For an existing
entry, use `vox trust drive` with its full fingerprint from your keyring and `--node robertgpt`.
To withdraw drive, use `vox trust read` with that same fingerprint and acting node.

`vox trust add --drive` grants read + drive from the start. `vox trust drive` adds drive to a node
you trust. `vox trust read` takes drive back: the current private Session view and attention query
are withdrawn. This cannot erase content someone already read or copied; previously visible
text is not evidence of continuing permission.

On an individual computer, an explicit `vox trust read` also prevents its automatic local trust
rule from giving that node Drive again; `vox trust drive` restores it. In enrolled computer mode,
the computer policy has no per-node exceptions: change the personal selection or stop trusting
the computer before choosing a different individual grant.

## Rename a node in your keyring

Use `vox trust rename` with ann's actual fingerprint from `vox trust list --node robertgpt`,
the new name `annie`, and `--node robertgpt`. Quote the actual arguments when constructing it.

Vox prints the new name and the addresses its services now have, such as
`<service>.annie.<room>.vox`. Renaming grants and removes nothing. To change a name, rename. Do
not remove and add again, because removing rotates keys.

## Remove a node from your keyring

Removing a node withdraws its reading and its service access in every room you share. It keeps
what it already read.

Use `vox trust remove` with the intended node's actual fingerprint from your keyring and
`--node robertgpt`. Afterwards, `vox trust list --node robertgpt` shows the remaining grants.

Before it acts, Vox says what the node is to lose and which of its live sessions into your
services it is to cut. Afterwards it reports:

```text
vox: removed f7l2q44g56mzd62nsvck7mofib from your keyring
     your sender key is rotated and everyone still trusted is re-keyed
     cut: none was open
     your sessions into its services are untouched
```

## My computers

A **computer identity** belongs to the daemon and manages its enrolled nodes. It is distinct from
each node's identity and fingerprint. Pair your own computers when you want the managed-node policy
below. To trust someone else, or grant access to only one node, use the individual keyring flow
in this chapter instead. Merely sharing a LAN, OS account name or machine name establishes no trust.

Install Vox on both computers first. Enrollment needs no existing node, node selector or identity
passphrase; the computer commands start the daemon when needed. Run them in your own terminal,
not through an agent. Ready managed nodes apply the policy; Locked nodes need unlocking before
they can apply it.

Computer trust is protected by your login account on each computer, and by nothing more: any
program running under that login can pair a computer or change computer trust just as you can,
whether or not it uses the app or these commands. Vox accepts that boundary. If you do not want a
program to be able to do this, run it under another login or in a container, and do not give it
your login's Vox data folder or Vox's control socket: a program that can reach either can do this
anyway.

Computer trust is an operator choice shared by the enrolled daemons. Either computer may create
the pairing code: in Vox.app use Add Computer, or run `vox computer pair` on one computer and
`vox computer pair` with that code on the other. If one is already enrolled and the other is individual, the
individual joins that existing group whichever computer made the pairing code. Two individual
computers create a new group. If both already belong to the same group, pairing synchronizes
their existing membership instead of creating another enrollment. Begin on either computer:

```sh
vox computer status
vox computer pair
```

Send the pairing code to the other computer through your trusted channel. Paste the complete
terminal command printed by `vox computer pair`, or paste the code into Add Computer. Both sides show the
authenticated peer, fixed policy and exact operation, and whether it creates a new group or joins
the identified existing group. Check the entire group identifier when joining an existing group.
Authentication of the code and peer permits this review; it does not grant permission or approve
enrollment. Explicitly approve the same operation on each computer. Each surface names which
computer must act next; approval on one side never substitutes for the other. `--preview`
shows the proposal without approving it. Until computer trust is established, reviewing a code
preserves individual node trust, including choices made after retiring an old group. Pairing grants
no room membership; join the same room and verify a message both ways.

If the daemon restarts after the authenticated pairing code is claimed but before the proposal
is recorded, the same computer can authenticate again; another computer cannot take over that
claim. A recorded proposal and its approvals survive restart as the same operation. A changed
operation or group needs a fresh review and both approvals; an approval is not transferred.
Cancel an unused pairing code or unapproved proposal on the computer where it is pending. Closing
a window alone leaves it pending. A cancellation cannot withdraw an approval already signed
and retained elsewhere; an incomplete signed attempt may need to expire before it can be closed.
If Vox reports that the other computer's pairing software needs updating, update it and start a
fresh pairing. A connection failure alone does not establish that an update is needed.

If an authenticated computer is already in a different established group, Vox explains the
conflict instead of calling it a bad signature. On the computer to move, review the affected
identities and grants and explicitly choose local replacement. Declining changes no trust.
To keep the existing group, close the review on this computer using the button or the complete
`vox computer cancel` command shown there. That local closure prevents reuse of that proposal
here; it does not cancel or withdraw a signature on the computer that made the pairing code.
This preserves identities, local data and signed history; unreachable computers may retain
old access and data. On the computer that made the pairing code, close its old proposal and
create a fresh pairing code; if it already signed, wait until the incomplete attempt expires
before closing.
Closing locally cannot withdraw a signature already retained elsewhere. Both computers must
approve the fresh operation.

In the app's confirmation sheet, review every affected identity in the scrollable list.
**Copy Selected Identity** copies the complete selected name and fingerprint; selecting a row
does not narrow which grants the confirmation affects. Escape or **Cancel** leaves authority
unchanged. Replacement requires the separate explicit destructive action.

If trust changes while a replacement review is open, Vox refuses the stale confirmation.
This includes a later Read/Drive choice for a previously restored, covered node, even when the
group frontier is unchanged. Review again rather than confirming the older affected grants.
The app keeps that refusal below the **My Computers** heading, above the scrollable details;
review the current state before trying again. A refusal is not a completed replacement.

Every managed node can read the other managed nodes. A computer's selected personal node can
drive nonpersonal nodes; personal nodes cannot drive each other. The daemon saves the app's
selection, including when the app is closed. Once `robertgpt` is a Ready local node, a headless
computer can select it too:

```sh
vox computer personal robertgpt
vox computer status
```

To clear that selection instead, run this separate reset command:

```sh
vox computer personal --clear
```

The roster follows node creation, rename and removal. Fingerprints establish identity; names
only label it. Local aliases survive presented-name changes. Status shows configured direct
group Read and personal-to-nonpersonal Drive separately from application receipts and observed
connectivity. Receipts do not prove that a computer is currently online, nor do they establish
room membership, consent or Session access. Use `vox computer status --details` for complete
identities, revisions, counters and optional node-management actions.

There is no command to delete just one local node. If you lock a node and delete its folder by
hand, this computer withdraws the node from its roster the next time it checks: when its computer
policy changes, when one of its nodes unlocks or locks, when it exchanges with another computer,
or when `vox computer status`, `vox node list`, `vox status` or `vox trust list` asks its daemon.
Only a folder that does not exist counts: a locked node, or a folder that cannot be read, keeps
its trust, and the withdrawal is written to the daemon's log with the folder it checked. Other
computers remove that fingerprint from their trust lists after they receive and apply the new
roster. If this computer is off, nothing reaches them until it runs again. If a different node is
made under the same folder name before the deletion is noticed, the old fingerprint stays trusted
until the new node is unlocked; its unlock then replaces the old one. Renaming a locked node moves
its folder, so the other computers stop trusting it until it is unlocked under its new name.

If a computer-policy update meets room history that is still being saved, the daemon retains
the accepted update until that exact publication settles instead of discarding it as a temporary
busy error. Trust-dependent actions can report that computer policy is refreshing in the meantime.
The same update then continues without another approval or manual node grants; already saved
history remains available. Storage failures and changed authority remain errors, not successful
policy application.

While a node applies a new computer trust revision, it relies on no keyring entry until the
revision is applied to it. A new revision holds every node of this computer until each has applied
it; saving one node's own application of a revision holds only that node. For a node held so,
`vox trust list` and commands that check its keyring first say `this node is applying a new
computer trust revision, so who it trusts is not known yet` instead of listing nobody; run the
command again. The terminal app and the Mac app keep showing the keyring they last had.

If the trust storage of a paired computer has failed, its nodes rely on no keyring entry until the
storage is repaired and the daemon restarted. The same commands then say `computer policy storage
failed; computer trust is suspended until storage is repaired and the daemon restarted`, and the
terminal app shows that line once and draws the keyring as not known.

To remove a computer, review its full fingerprint and nodes in `vox computer status --details`,
then use the exact displayed frontier:

Construct `vox computer remove` with the intended computer's full fingerprint from that
status, and its current frontier in `--confirm`. Both values come from the actual status;
neither is a reusable example.

Removing a computer withdraws trust in its nodes, including individual grants made before
pairing. Remaining computers apply the removal when they receive it; pending does not mean
confirmed. This cannot erase messages or files already received. Restarting or replaying an old
roster cannot undo the removal, and the same computer cannot be enrolled into that group again.

To put two former group members A and B together again after A removes B, retire the old group
locally on B with `vox computer retire`. On A, use `vox computer remove` with A's own full
fingerprint from `vox computer status --details` and `--keep-rooms`, then run
`vox computer retire` there too. Without `--keep-rooms`, a removal evicts the removed nodes from
rooms where this computer's node is an admin, and names the other rooms for their creator or an
admin. When a computer removes itself, the removed nodes are its own. Review and confirm each
removal and retirement. Have B make a fresh pairing code with `vox computer pair`; use it with
`vox computer pair` on A and approve the reviewed pairing on both computers. This creates a new
group, not a restoration of the old one.

Only this two-computer route has been run end to end. For a group of three or more, the same
rules apply. First decide which computers will move to the new group. Only those computers
leave: each moving computer is removed from the old group, with `--keep-rooms`, and retires it
locally. Each one joins the new group by a fresh pairing code from `vox computer pair` and approval on both
computers. Computers not moving can keep the old group: they need not remove themselves or
retire, but they no longer share computer-policy Read and Drive with the computers that left.
Reuniting ALL the former members with the removed computer requires moving them ALL to a new
group.

Retirement preserves computer and node identities, local data and signed history, and removes
covered grants before new pairing. It neither erases data nor claims revocation on unreachable
computers. New computer pairing does not join rooms or restore room membership or consent. If
you only want to trust one of the removed computer's nodes again without replacing the computer
group, make a deliberate new individual grant with `vox trust add`; that does not re-enroll its
computer.

While a received removal is being applied, a room read can say `computer policy is refreshing;
retry`. Check `vox computer status` for the pending application; do not repeat the removal,
regrant trust or restart the daemon to make that application finish. Read-only governance
preparation resumes the existing application without replaying committed withdrawals.
Brief room reads do not fail that application: its existing preparation waits for the room,
without requiring another approval or a daemon restart.

Copying a node folder does not transfer management. For an intentional move, the existing
manager releases the exact node to one enrolled destination, then the destination approves:

On the existing manager, use `vox computer binding release` with the actual node fingerprint,
the destination computer's fingerprint in `--destination` and the reviewed current frontier in
`--confirm`. On the destination, read its updated `vox computer status`, then use
`vox computer binding transfer` with the same node fingerprint and that destination's current
frontier in `--confirm`.

The node's protected vault must be available and unlocked on the destination to sign its new
binding. No command guesses ownership from a name or copied fingerprint. If the previous
manager is lost, remove it first, then explicitly approve recovery on the destination with
`vox computer binding recover` with the actual node fingerprint and the current destination
frontier in `--confirm`. Recovery retains the old binding and removal evidence. If a node key was compromised, use a new node identity instead.

### A phone (development build for v0.5.0)

This section describes the development build for Vox v0.5.0, not v0.4.31. A phone running Vox
is its own node. Approving it on a computer lets it read and drive that computer's agent nodes,
the ones it has now and the ones it gets later. Drive shows the phone their private Session
activity and lets it type into, interrupt and approve those Sessions in the rooms they share.
The personal node, the one Vox.app is bound to, grants the phone nothing, and agent nodes still
never drive each other. Approving joins no room and copies no passphrase.

Run this in your own terminal with the fingerprint the phone shows, or use **Approve Phone…**
under **Phones** in Vox.app's **My Computers**:

```sh
vox computer phone <phone-fingerprint> --name my-phone
```

Vox shows what approving gives the phone and asks you to confirm. Every agent node of this
computer then grants the phone read and drive, including nodes made or made Ready later; the
personal node grants it nothing. Approving a phone is computer trust, protected the same way: any
program running under your login can approve a phone just as you can, and so give it drive over
your agent nodes' private Session activity. If you do not want a program to be able to do this,
run it under another login or in a container that cannot reach your login's Vox data folder or
Vox's control socket.

`vox computer status` lists each approved phone with every node's state: `granted`, `pending`
(the node is not Ready yet), `failed` with the reason, `declined` (that node's person removed the
phone or kept it to read, which stands) or `personal`. If you bind Vox.app to another node, that
node withdraws what the approval gave the phone and keeps any read you gave it yourself.

To take the phone's access back, for example when it is lost, remove it on any of your paired
computers, or use **Remove Phone…** beside it in Vox.app:

```sh
vox computer phone <phone-fingerprint> --remove
```

Vox shows what removing does and asks you to confirm. The approval is withdrawn on this computer
and on every computer paired with it: their nodes take back the read and drive the approval gave
the phone, its drive of their Sessions stops, and the Session keys it held are changed. A grant a
node's person gave the phone themselves stays, as does read they gave it before the approval. A
paired computer that is off applies the removal when it is back; `vox computer status` and
**My Computers** show each computer as `removal applied` or `removal pending` until then, on
every computer of the group, including one that never approved the phone. Each computer keeps
the removal once it has it: a restart does not bring the approval back, nor does a computer
returning with the approval it saved before the removal, nor a computer later leaving or
replacing its group. Only a fresh approval on a computer gives the phone access there again. A
copied or restored Vox data folder is outside this, as it is for computer trust.

Removing the phone does not remove it from your rooms; do that separately. What the phone has
already read cannot be recalled. On the phone, your own keyring is left as it is. Before its nodes
take their grants back, the computer tells the phone, in a room they share, that it removed it:
`vox room read` on the phone shows which computer, signed by that computer, and its nodes and
those of the computers paired with it, which you can then remove from the phone's keyring with
`vox trust remove`.

## Trust from the TUI

In the terminal interface, the members pane shows trust in glyphs and words:

- `⇄ alice`, bold, `trusted both ways`;
- `→ dave`, bold, `waiting for the other side`: you trust it, it does not trust you yet;
- `·` and the start of a fingerprint, `not in keyring: trust to read each other`.

Under a node in your keyring, a line says `read` or `read + drive`. Select a member to see its card:
the whole fingerprint in groups beside its picture.

To trust a member, press `t` on it, or type `:trust` and the start of its fingerprint. The TUI asks
for the fingerprint as they gave it to you (spaces, dashes and case do not count), your name for
them, and your identity passphrase. If the fingerprint you paste is not this node's, nothing is
added and the TUI shows both.

Offers come first under **needs you** on the room list. Select one: Enter trusts it (`r` or Enter
for read, `d` for read + drive), and `x` dismisses it. `k` on the room list shows your keyring.
