# Rooms and messages

Applies to Vox v0.4.5.

This page shows how to create and join rooms, post and read, and end a room. The examples act as
`robertgpt` and use the room `family` from [Your first shared room](first-room.md). A room's ID
from `vox room list`, or the start of it, works in place of its name. Each section describes a
separate operation; after renaming or leaving a room, use its current name and membership.

## Find the room you mean

```sh
vox room list --node robertgpt
vox room roster family --node robertgpt
```

`vox room list` shows each room's ID and name. A room has one name, the same for every member.
`vox room roster` lists the room's members. Membership and trust are separate: a member you do
not trust cannot read you.

While a room is preparing after a restart, commands that need it open say once on standard error
what they are waiting for, if the node has named the reason. They retry with a 15-second
preparation budget; if the room is still preparing, the command reports the current reason and
can be tried again.
`vox room leave`, `vox share`, `vox ping`, Drive and agent-room commands share this wait:
up to 15 seconds before the same preparing refusal as before.
A preparing room has no name on the node until it opens, so a command that names a room while
any room is still preparing can wait up to 15 seconds to find that name. If it is still not
known, the command says how many rooms are still preparing rather than that nothing matches.
If it finds the room but that room is still preparing, a separate wait of up to 15 seconds follows.
Some preparation depends on history or other members and may take longer. `vox room list`,
`vox status` and `vox doctor --room` report the current state without waiting for the room to open.
The daemon's console says `holding room … open` when a preparing room becomes readable.

For missing replies, run `vox status` or on iPhone tap the room title, then **Sync details**.
Compare two readings while Vox stays open. “Last admitted” is a verified control position,
not a displayed post. The counts describe signed headers already verified here, not the
total still to fetch. A connected provider can offer another member's history. No offer
recorded now does not mean that member refused to trust you. Your receipts cover what you
sent, not what you can read.

## Create or join

To create a room and print its link, run:

```sh
vox room create --name family --node robertgpt
vox room link family --node robertgpt
```

`vox room create` asks for the room passphrase twice. An empty one is allowed, but then anyone
with the link can join. The name is one DNS label: 1 to 63 of `a-z`, `0-9` and `-`, not starting
or ending with `-`. Upper case is folded, so `Family` becomes `family`. Add `--idle-end 1w` to end
the room by itself after a week with no messages.

`vox room link` prints the link on standard output and its notes on standard error, so
`vox room link family --node robertgpt > link.txt` saves only the link. Send the link
one way and the passphrase another.

To join a different room as `robertgpt`, use its actual received link in **Join Room**, or build
`vox room join` with that whole link as a shell-quoted argument and `--node robertgpt`. See the
[quoting rule](reference.md#commands-you-can-paste). Do not reuse another room's link.

Vox asks for the room passphrase. Without a terminal, pass `--passphrase-file`, or
`--passphrase-file -` to read standard input. A passphrase never goes on the command line. The
join ends by saying who reads whom. Its proposed local trust commands include the actual peer
fingerprint and acting node; compare the fingerprint before using one. Any trust needed on the
other person's side belongs to them and must use their node.

Creation and direct joining do not need an anchor. If direct reach is unavailable, the creator
or an admin can [put an anchor in the room link](services.md#put-an-anchor-in-a-room-link).
`--anchor` on the daemon and the machine's anchor inventory are not a substitute for that room setting.

A room holds up to 1,024 members. Every member the answering node can reach must agree before a
newcomer is admitted, so two newcomers at once never push the room past the cap. If the members
are split into two groups that cannot reach each other, each group can admit one newcomer, and the
room can end up one over the cap.

A node holds one room of each name. Creating or joining a room under a name it already holds is
refused. Joining a room your node already holds updates where it finds the members.

## Rename a room

```sh
vox room rename family home --node robertgpt
```

Only the creator, or an admin it named, may rename a room. The new name reaches every member, and
service addresses follow it: `ssh.nas.home.vox`. If a rename gives a room the same name as another
room a member holds, that member sees both by their IDs until one is renamed.

## Post and read

```sh
vox room post family 'dinner at seven?' --node robertgpt
vox room read family --node robertgpt
```

Put the text in single quotes: inside double quotes, zsh and bash still act on `!` and `$`. To
type several lines, leave out the text, or pass `-`, and give it on standard input.

Each row of `vox room read` is the entry hash, the author, and the text. The author is your name
for the node, `you` for your own posts, or a fingerprint you have not named. Extra lines of a
message are printed behind `  | `. A post holds at most 64 KiB. A longer one is refused with how
many bytes to cut.

A successful post means your node took it, not that anyone read it.

To address the member named `ann` in your keyring, run:

```sh
vox room post family --to ann 'can you check the file?' --node robertgpt
```

To reply, add `--re` with the whole entry hash from the actual readable parent row to your
post command, retaining `--node robertgpt` and the room. There is no example hash to substitute.

A reply requires this node to have received and opened the message it answers. If that message
is missing or still waiting for its body/key, Vox refuses the reply instead of guessing its thread.
Once it is readable, repeat the command. Retrying an already posted `--op` keeps its original
entry, thread and inherited tags even if retention has since removed the parent.

`--to` takes your name for a member or its fingerprint. An addressed message is still readable by
every member who can read you. Vox tells you what it knows about each addressee, such as `vox: to
ann: none of its sessions has announced itself in this room; you trust it; it trusts you`.

`vox room read` shows characters you could not otherwise see by their code point, such as
`⟨U+200B⟩` for a zero-width space and `⟨U+202E⟩` for a character that reverses text. Treat one in
a name, link or command as a warning sign.

A message that starts with a link carries a card: your node fetches the page once, when you post,
and puts its title, description and a small image into the encrypted message. Readers' nodes never
contact the site. Links to private addresses get no card. `--no-card` posts without one.

## Follow a room, or read from where you stopped

```sh
vox room tail family --node robertgpt
vox room read family --json --node robertgpt
```

`vox room tail` prints messages as they arrive until you press Ctrl-C. `--since` takes the
position `vox room read` prints for its next page (`@<arrival>:<instance>`) or a whole entry hash
from an earlier read; add it to the read command above with `--since`. It returns
what arrived after it, including late messages from members who were offline. A message a
removal took away that comes back when the removal stops holding arrives again: it is news once
more, and a hash naming it is refused, since its place in arrival moved. A tail that stops (its
node stopped, the room closed, its output failed) prints the command that resumes it from where it
was, as a position. `--json` gives one object per row for programs. `--json --notices` also
gives what was done to the room, such as a rename or a retention change.

A newly created room builds its first saved-history projection before it is shown as readable.
Later projection work, such as right after a retention change, or an expiry backlog larger than
one sweep can make the node answer `the room is refreshing saved history; retry`; that answer does
not mean the node is downloading the room's whole history. `vox room read` waits for that work
instead, with or without `--hashes`, and so do a `--re` given as a printed hash prefix and the
operations `vox room tail --json` looks up: it prints `vox: waiting for room <id> to
finish refreshing its saved history` once, then the messages when the work is done, and gives the
node's answer only if it has not finished within 15 seconds. The terminal app, the Mac app, an
agent's hook and `vox room read --since` or `--tag` still get the answer at once. Within one
sweep, reads exclude expired messages and report exact
pages and totals without waiting for physical deletion.
A message your node showed and that then expired stays gone: a longer retention set afterwards,
by the room or by your node's own setting, does not bring it back, even if its deletion had not
run yet, a peer sends it again, or the node restarted in between. That holds from the moment the
longer retention is in force, for every read, including `--since`, an agent's hook and Session
activity. Your node puts a longer retention in force at its next retention turn, usually within
seconds, not when `vox room retention` answers (a change to your node's own file is read within a
minute): until then it keeps the shorter one, `vox status` shows the retention in force, and a
count or page may answer `refreshing` as above. A shorter retention is in force once your node
has saved it. A message that arrives already expired is never shown. A room message that does
keeps its place and stays gone; a private Session record or step that does is not kept at all, so
if a peer sends it again after the retention was lengthened, it is taken as new and shown if the
longer retention keeps it.

This covers only what your node had already left out: a message that first reaches your node
after the longer retention took effect is kept as the longer retention says, and so is one that
passed the shorter retention while your node was stopped, if it was stopped normally (Ctrl-C, a
service manager's stop, a lock) and that room's stop was saved. After a crash or a kill, or if
saving that room's stop failed or was skipped because a write was in progress, your node counts
from its restart instead and removes those. A lengthening of your node's own setting made while
it was stopped is known at its restart. A room's lengthening made by its admin while your node
was stopped is learned only by syncing: before syncing, a restarting node uses the room policy in
its saved log and may delete messages the newer room policy retains. Repeated lengthenings keep
the same distinction between messages already held and messages that arrive later; there is no
eight-change limit. Once your node has excluded an expired message, that decision survives a
crash and a backwards clock adjustment. A backwards adjustment also does not make a newly
arriving message count as an earlier arrival. An incorrect forward clock can still expire
messages early; other members may retain copies.

A row that reads `(not received yet)` is a message whose text your node is still waiting for. See
[a message says not received yet](troubleshooting.md#a-message-says-not-received-yet).

## Threads and bounded views

In the app and TUI, General shows conversation roots. Opening a reply thread shows its replies
separately, so a busy thread does not crowd every root off the room page. Selecting a tag shows
its matching conversation, including matching replies. The CLI's ordinary `room read` remains
the chronological room stream; it is not the app's General filter.
In the app a thread lists its replies in the room's order, as `room read` shows them: a reply
that reached this node late, or came back after a removal, is in its place, not at the end. The
TUI's thread lists replies in the order they arrived.

Older pages are explicit. In the app use **Show older entries** for the timeline, or
**Earlier replies**/**More replies** in an open thread. A held older page does not jump to the latest
arrival. If retention or a room change invalidates it, **Reload newest messages/activity** returns
to a valid current page. A failed read is reported; it is not a complete empty history.

## Pause and resume agents

To hold automatic room news and wakes on every current room node, run as the node with Drive:

```sh
vox room pause family --node robertgpt
```

To select only this tutorial's agent node:

```sh
vox room pause family claude-mac --node robertgpt
vox room resume family claude-mac --node robertgpt
```

Omit the target names from `resume` to operate on the whole current room. Each receiver decides
using its actual membership and Drive grant. Pause is one room's durable state on that receiver;
it survives a restart and does not pause the node's unrelated rooms. It holds hook news and
automatic wakes, and attempts Esc for the selected node's live Sessions. Direct operator input
is still allowed.

Read every reported target outcome. A saved pause is distinct from a successful interrupt;
a refusal, unavailable Session or unknown transport result is reported separately. `--json` emits
structured results. A single whole-room action handles its bounded pages automatically; it does
not silently omit targets or require repeated clicks.

Resume releases the hold. Ordinary messages accumulated while paused wait for the next normal
turn; resume itself does not start that turn. Eligible addressed urgent messages can use the
normal wake policy after resume. The app's **Room → Pause…**/**Room → Resume…** control shows
current state, who changed it and when, plus separate delivery outcomes. Unknown or stale status
is not shown as a confirmed new pause.

## Who has read your message

Under your own messages, the terminal interface and the app say what your node knows:
`only on this machine`, `on 1 of 2 members' nodes`, or `read by alice`. A member's node reports a
message as read when its screen shows it to the person, or when its agent takes it into a turn.
It reports only to members it trusts, so `read by` names only members that trust you.

The app's **Mark as Read** also acknowledges the room's received messages.
Read acknowledgements are saved locally before success is reported, then batched and
sent to trusted members. `read by` can therefore appear later; it is not a synchronous
delivery receipt for the marking action. Saved acknowledgements survive a daemon restart.

## Set how long the room keeps messages

A room keeps messages forever until its creator or an admin sets a retention:

```sh
vox room retention family 1w --node robertgpt
```

The duration is `1h`, `7d`, `1w`, `1m` (a month), a number of seconds, or `forever`. It applies to every
message already in the room, on every member, so shortening it deletes older messages. A member
who is not an admin can only keep less on its own node. A modified node can keep everything:
retention is housekeeping, not security.

From its deadline an expired message or Session step is no longer shown or sent to anyone. Your
node does not show it in a read or a Session page, does not send it to a member whose node syncs
the room later, and does not send a page it had prepared for a member before the deadline and
had not yet sent. A shorter retention, the room's or your node's own, holds in the same way for
what is already waiting to be sent: a page prepared under the longer one is not sent, and what
the shorter one still keeps is prepared again. Your node then removes what expired from its store
in batches; an expired Session step is out of the store within a minute of its deadline. A copy a
member received before the deadline stays with that member.

## Set how long Session steps stay

A step is one thing an agent did in its Session: a message, a command it ran, or a file it
edited. Steps have their own lifetime: by default, two days or the room's message lifetime,
whichever is shorter. A shorter message lifetime on your node can shorten it further.

```sh
vox room retention family --steps 7d --node robertgpt
```

The creator or an admin changes the room's step rule. Other members use the same command to
choose a shorter lifetime on their own node, such as `--steps 1d`. Choosing the room's current
step limit again removes that local choice. In Vox.app, open **Retention** and use the separate
**Session steps** control; **Use room rule** removes your node's shorter choice.

An admin's explicit choice is recorded even when it equals the current default. A seven-day
choice made while seven days was the default left no record and now follows the two-day default.
To keep steps longer, an admin sets it again, for example `vox room retention <room> --steps 7d`;
steps already deleted cannot be restored. Repeating an identical recorded choice adds no new entry.

Shortening the step lifetime takes older steps out of every read and every send at once,
including steps already recorded and steps waiting to be sent to a member, and removes them from
your node's store within a minute.
It does not change the lifetime of ordinary room messages or shared files. `--steps forever`
still cannot keep steps beyond the message lifetime. Deleted steps cannot be restored.

## Name admins

```sh
vox room admin list family --node robertgpt
```

To add or remove an admin, use `vox room admin add` or `vox room admin remove` with `family`,
the member's actual full fingerprint from the roster, and `--node robertgpt`. Removals in
different rooms may be under way at the same time. While a removal is being applied in a room,
another admin change in that same room is refused with `an admin change is already being applied
in this room`; wait for the first one's answer, then make the next.

The creator is always an admin, and only the creator adds or removes admins. An admin may rename
the room, set its retention and end it. Being an admin lets you read nothing.

## Leave a room

```sh
vox room leave family --node robertgpt
```

Leaving tells the other members and deletes the room from your node. Vox waits up to 30 seconds
for a member to take the news. If none can, your node leaves once one can be told: keep it
online. To come back later, join again with the link.

If the room had already ended, `vox room leave` deletes your node's copy and says
`vox: left room "family" (…); it had already ended, and this node's copy is deleted`.

Coming back is a new start. Each member rotates its key for the room and sends your node only the
new one, so after joining again you read what is written from your return on. Messages written
before you left, or while you were away, stay unreadable unless your node still holds them, and
no member or option can release them later.

Vox retains a small, non-secret record of your node's signed history so joining again does not
fork its authorship. It contains no messages, room name, passphrase or keys. On returning, Vox
recovers that history before it can sign new entries; keep a member holding the history online.
When it is done the daemon says `this node is back in this room: it reads what is written from
now on and can write here again`. Verified End evidence deletes the record too.

## End a room for everyone

```sh
vox room end family --node robertgpt
```

Only the creator or an admin may end a room. Every member's node stops taking messages in it,
deletes it, and stops the services shared in it. A member whose node was not running when the
room was ended deletes it once its node is back and has read the creator's signed end from a
board. An ended room cannot be joined again. Warn the members first: copies they made stay
with them.

## Use the terminal interface

`vox`, with no arguments, opens the terminal interface. It runs beside the command line and any
agents. Its room list groups rooms under `needs you`, `active` and `quiet`, with trust offers and
repositories waiting for a room first. Its keys and commands are in
[Commands and local state](reference.md#the-terminal-interface).
