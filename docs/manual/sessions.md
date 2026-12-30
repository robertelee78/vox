# Sessions

Applies to the v0.5.4 implementation candidate; this is not a release announcement.

This page shows how to put an agent's sessions in the right room, follow what a session does,
and drive it. To drive a session, the agent's node must trust your node with **read + drive**
([Identity and keyring](keyring.md#what-a-keyring-entry-grants-read-or-read--drive)).
The examples use the existing room `family`, operator node `robertgpt`, and agent node `claude-mac`
from the earlier chapters; actual Session IDs and waiting references come from your own output.

## What a Session is

A **Session** is one harness session, such as one Claude Code, Codex, OpenCode or Oh My Pi session a
person opened, as it appears in its room. Vox makes one when the interactive session's integration first
runs. A headless run, such as `claude -p` or `codex exec`, gets none. A Session ends when the
harness session ends. Its steps have a separate lifetime from the room conversation.

A Session records what its session does: what was typed, each tool call with a one-line summary
of its result, the replies, the end of each turn, approvals and questions with who answered them,
and files sent either way. None of it appears in the room's conversation.

A step is one thing an agent did in its Session: a message, a command it ran, or a file it
edited. By default, steps stay for two days or the room's message lifetime, whichever is
shorter. A shorter message lifetime on your node can shorten it further. Keeping ordinary room
messages forever therefore does not keep Session steps forever.

Set the step lifetime separately with `vox room retention family --steps 7d --node robertgpt`,
or the **Session steps** control in Vox.app's **Retention** sheet. An admin sets the room rule; other members may
choose a shorter lifetime for their own node. **Use room rule** removes that local choice.
Shortening it takes older steps out of every read and every send at once, removes them from your
node's store within a minute, and leaves ordinary messages and shared files under their own
retention. See [Session step retention](rooms.md#set-how-long-session-steps-stay).

The session's node decides who sees inside:

- A member it trusts with **read + drive** reads the Session and can drive it.
- Read-only membership does not expose a selectable private Session or its attention state.
  General may show ordinary room membership/join information, not the private activity.
- When Drive is taken back, the app retires the selected private surface and returns to General;
  CLI private queries refuse. Revocation cannot erase content someone already copied.

A Session's label is your name for its node, the session's own name if it has one, and the first
eight characters of its ID: `claude-mac · 3f0c25bf`, or `codex-mac · gso-cap · 01a113e7`. The name and
ID are the node's claim. When the session is renamed in its harness, its Session takes the new
name: Claude Code's at its next prompt or turn end, Codex's and OpenCode's at once, and OMP's at its next native activity event.

## The room a session works in

Each data root has one **room map**, the file `rooms` in the data root
([local state](reference.md#local-state)). It says which room a
session works in, by the directory it started in:

```text
repo /opt/vox
    room       vox://…
    passphrase the room's passphrase
```

A session works in the room of the deepest directory the map names at or above its start
directory. So a session started in `/opt/vox/crates` works in `/opt/vox`'s room, unless
`/opt/vox/crates` has a block of its own. A session in a git worktree of `/opt/vox` works in
`/opt/vox`'s room too, unless a block names the worktree. If the node is not in that room yet, it
joins. What the session does meanwhile is kept, up to 4 MiB, and added to its Session once the
room opens. The session stays in that room until it ends or you explicitly move it as described below.

The map holds room passphrases. It must be readable by your account only, or Vox refuses to use
it. Every node in the data root uses it, so each of them can use every passphrase in it.

### Bind a repository from your terminal

For an existing `family` room, with `robertgpt` and the setup-created `claude-mac` Ready on this
computer, open your own terminal in the actual repository directory and run:

```sh
room_link=$(vox room link family --node robertgpt)
vox room join "$room_link" --bind "$PWD" --node claude-mac
```

The first command captures your real link; the second quotes it and binds your current directory
while joining as the agent node. Type the room passphrase in this terminal. This saves a room
passphrase in the private room map, available to nodes in this data root. It does not grant trust.
For a remote room, use its actual received link in the same join flow.

If the repository needs a **new** room instead, while in that directory:

```sh
vox room create --name work --bind "$PWD" --node claude-mac
```

Use a different valid name if this node already holds `work`. Start the harness in this directory,
run its `vox agent status --harness claude` check, and confirm the actual bound room and Session
in `vox room sessions` before sending a question. Substitute the actual setup-created harness/node
when using Codex or OpenCode; do not bind another Session's repository by guessing.

### When a repository has no room

When a session starts in a directory the map does not name, it works in no room, and Vox asks you
which room the repository works in, once per directory:

- in the Vox app, a banner across the window, such as `Claude Code in /opt/vox has no room`, and
  a notification, `Which room is this repo in?`;
- in the terminal interface, under `needs you`;
- in `vox agent status`, as `Vox needs you: Claude Code in /opt/vox has no room. …`;
- in the session, where the agent tells you once.

Answer in one of three ways:

- **In the app:** choose **Choose a room…**, pick one of your node's rooms or paste a room link,
  and type the room's passphrase. Vox saves the directory in the room map and puts every session
  waiting there in that room.
- **In the session:** paste the room's actual link. The agent never asks for the passphrase. It
  constructs a complete join command with that link, its actual `--node` and this repository's
  absolute `--bind` path, quoting each raw argument. Run the complete command in your own terminal.
  It asks for the passphrase, joins the agent's node and saves the directory in the room map.
  If the map held something for the directory, it is replaced and the command says what. Status
  or the next hook turn puts the waiting session in that bound room.
  If you want a new room, the notice also supplies a complete create command with a suggested
  name, the actual node and the repository's binding; you can run it in your terminal.
- **To say no:** choose **Not This Repo** in the app and review the repository scope before
  confirming. This also works after a saved room's join fails. Vox records `room none`, so later
  sessions in that repository or its worktrees are not asked again. An agent's
  `vox agent room --none` can record an undecided directory, but cannot replace or shadow an
  existing decision.

A directory bound to a room its node is not in is asked about too. In the app, **Join It** joins
with the link and passphrase the map holds.

### Change a saved repository decision

In Vox.app, open **Settings → Rebind Repository**, choose the exact directory and review its
current decision. This does not require a pending room question. Choose a room or provide its
actual link and passphrase; a wrong passphrase leaves the previous decision unchanged.

In your own terminal, `vox room join … --bind …` replaces that exact directory's decision.
An inherited parent decision and sibling repositories stay unchanged. Changing a repository
decision affects future sessions, not sessions already running; existing explicit subdirectory
overrides remain effective. The replacement discards that block's old link and passphrase.
If another writer changed the inspected decision, Vox refuses the stale confirmation rather
than overwriting it; inspect again before retrying.

## Move a session to another room

From inside the session, the agent names a room its node holds:

```sh
vox agent room family --node claude-mac
```

```text
vox: about to set the room session 3f0c25bf of node claude-mac works in: room gkpeyuly4m4e, where its Session is to open
vox: session 3f0c25bf now works in room gkpeyuly4m4e
```

A session works in one room at a time. Moving it ends its Session in the old room. For a session
that had no room, Vox offers to save its start directory in the room map, and asks for the room's
passphrase at a terminal. From inside the agent's session, which has no terminal, it prints the
command for you to run instead.

## List and read Sessions

```sh
vox room sessions family --node robertgpt
```

Choose the intended Session from that actual output. Construct `vox room session` with `family`,
its returned ID or name, and `--node robertgpt`; add `--details` to inspect full input and output.
There is no fixed Session ID to reuse from this manual.

`vox room sessions` lists the retained `open` and `ended` Sessions visible to the acting node.
With `--json`, each returned row has `can_drive`. A read-only viewer may get no row at all; absence
from that list does not prove the harness is stopped. Use the owner's view for an owner-side check.

A resumed OMP conversation keeps its native Session ID but has a new Vox opening. The retained
listing may include its earlier ended opening. ID/name lookup selects the newest opening for
that node and ID; an ended earlier opening does not make the resumed conversation ambiguous.
Different matching Sessions are still refused rather than guessed.
Unrelated Session activity does not invalidate an otherwise unchanged selection. A change to the
matching Sessions or their authority can still make a selection refuse; choose again from the
current room listing rather than sending to a different Session.

`vox room session` takes a Session's ID (at least eight characters) or its name, and prints one
line per thing the session did:

```text
claude-mac · 3f0c25bf · open
typed at the terminal: List big.txt, then make e1.
Bash: cat big.txt → line-00001 the quick brown fox jumps over the lazy dog
Bash: touch e1 → (no output)
Bash: touch e1 — answered in the terminal: approved
reply: Done: big.txt is listed and e1 is made.
— turn ended —
```

The command returns one bounded page, newest by default, and prints how to request an older page.
Keep its exact `--before` entry, node, room and Session together. `--details` adds the selected
entries' whole joined input and output. `--raw` exposes unjoined records for inspection; it is
still paged. `--json` prints one object per line, and continuation guidance remains on stderr.
An empty current page or a retained page is not the whole history. A removed or expired cursor
requires a fresh newest read; do not silently treat it as a complete empty Session.

### Recover older Session history

A room coverage notice is separate from this Session's local older-page count. Unknown coverage,
following a donor boundary, or examining a saved interval under current Drive permission does not
establish complete older history. Reading a page never starts network recovery or acknowledges a gap.

To request a bounded earlier interval for one author, use an actual private activity entry already
held by your node as the boundary:

```sh
vox room read ROOM --node NODE --history private-recover --history-peer DONOR --history-author AUTHOR --before ENTRY
```

`AUTHOR` is the full author fingerprint, `DONOR` is a currently authorized holder, and `ENTRY` is
the full held private entry hash from that author. `--history-author` and `--before` are a pair;
omitting both retains the default recovery before the oldest held activity. The boundary does not
grant access or change your current Drive permission. For another node's Session in the Mac and
iPhone screens, once local earlier pages are exhausted, **Recover older Session history from author**
uses the first held activity as its boundary and asks the Session's original author. It fetches only
when pressed. The screen action selects only this boundary; use the CLI to choose a different held entry.
Read its outcome; a saved operation can be resumed or cancelled separately. This recovery does not
complete or acknowledge the room's unresolved older-history gap.

Older activity can remain unread because its Drive key was not received or was retired. Recovery
reports that limit; it does not mean all older history arrived. Independently readable generations
and new activity can continue. Read the saved outcome before resuming or acknowledging a gap.

The sender keeps bounded pending key-delivery state. If capacity eviction loses retained delivery
material, its daemon log names the affected member and generation. That is a loss report, not a
receipt or evidence that the member received the history.

Private Session exchange needs compatible versions on the author and its Drive holders.
Incompatible private peers refuse the exchange rather than sending private activity through the
shared room feed. An older binary cannot read the new private Drive-state format. Keep using the
upgraded profile; do not return to an older binary or reset trust to work around that refusal.

After an upgrade, an old donor-wide gap can say **Older Session history not fully recovered**.
**Recover eligible older Session history** requests bounded history from currently eligible authors
under your current Drive permission. It does not recover across a denied interval, change a grant
floor, or prove that the original donor-wide interval is complete. The original gap stays visibly
unresolved, including after eligible records arrive, until you explicitly acknowledge it.

`vox room session` prints runnable recovery and acknowledgement commands with that notice's exact
saved room, acting node and `--history-gap` selector. Use the printed recovery command first:

```sh
vox room read ROOM --node NODE --history recover-session-gap --history-gap SELECTOR
```

Read the returned outcome and the Session again. A saved or blocked recovery may need an explicit
resume or retry; no outcome automatically acknowledges the old gap. If you choose to end that
remaining recovery obligation, the separate command is:

```sh
vox room read ROOM --node NODE --history acknowledge-session-gap --history-gap SELECTOR
```

Use only the actual `ROOM`, `NODE` and opaque `SELECTOR` from your notice, not donor offsets.
Acknowledgement retains the gap's audit. It does not fetch, erase or reset records, create receipts,
settle key obligations, or establish complete history or current access. In the terminal interface,
select a Session and use `:recover-session-gap` or, separately, `:acknowledge-session-gap`; each uses
the saved selector shown by that Session's room notice.

### When Session activity is catching up

Your node keeps an index of each room's Session activity. When that index is behind, for example
right after an update, while an existing room's Session history is brought over into the
current release's form in the background, Vox shows what is indexed so far and says so:

- `vox room session` prints, before its page,
  `note: this Session's activity is catching up; it shows what is indexed so far.`
- `vox room sessions` ends with `note: the room's Sessions may be incomplete or may have changed
  during this read; this listing is provisional.`
- With `--json` (or `--raw`), those notes go to stderr, so the output stays one object per line.
- The terminal interface shows the same note when it reads such a Session, and its room list
  says `waiting N, catching up` for the approvals and questions waiting on you there, `N` being
  what is counted so far (it can be 0).
- Vox.app's Session timeline says `This Session's activity is catching up; it shows what is
  indexed so far.`, and the room's row says `waiting N, catching up` in its spoken label and in
  the tooltip of its **@!** mark.

Such a page or count is not yet complete: a step or a request missing from it is not proof that
it is gone, and nothing is lost. Read again later for the rest. Agents keep working meanwhile.
Showing is not deciding: driving a Session is still checked against its current state, and a
waiting request still takes one answer, whatever a catching-up page showed.

OMP activity shows native tool intent, progress, outcomes and background work rather than a
protocol envelope. In Vox.app, **Load image** fetches an available Session image on demand;
it is not an arbitrary remote URL fetch. Images are checked before display, and an unavailable
or unverifiable image is reported rather than shown as verified. New activity can arrive while
an image loads; changing the Session or losing Drive withdraws its private image.

Images remain bound to the Session record and membership under which they were offered.
Removing someone else or rotating sender keys does not make a never-removed member newly
admitted. Readmission does not authorize fetching private images offered before that member's
removal. An image can also become unavailable when its owner stops the Session or restarts;
retaining its announcement does not retain a live image service.

## Drive a session

Each input reaches exactly the session named, or is refused with the reason. The harness's own
terminal keeps working beside it.

Use the complete read command for the actual Session selected above, retaining its room, ID
and `--node robertgpt`. Add one of the input flags below. Text, file paths and waiting request
references must come from your intended action and that Session's actual output; quote them
with the [shell-quoting rule](reference.md#commands-you-can-paste).

- `--say` types the text as the operator and submits it. `--slash` sends a slash command.
  `--interrupt` is Esc. `--stop` is Ctrl-C.
- `--approve REF OCCURRENCE` approves only the exact request you read.
  `--reject REF OCCURRENCE [WHY]` rejects it; `--answer REF OCCURRENCE QUESTION=ANSWER`
  answers it (one pair per question). Copy the complete command shown under the request;
  JSON output exposes `ref` and `occurrence` separately. A reference alone is not sufficient.
  A stale request or a reference reused for another question is refused, never retargeted.
  Whichever answer the harness takes first, from its terminal or from Vox, wins.
  Upgrade the owning computer first, then deciding clients together. Incompatible versions
  refuse these three actions: update both sides or answer at the origin.
  If an acknowledgement is lost, Vox checks that occurrence without sending the decision
  again. If consumption cannot be established, inspect the origin before deciding again.
- `--file` takes an existing file path; `--note` adds your message. The file lands in the
  Session's node's files directory.

How Vox reaches each harness:

- **Claude Code:** through the tmux pane it runs in, so Claude Code must run inside tmux.
- **Codex:** through Codex's app-server, which `vox setup` keeps running. `--say` starts the
  session's next turn.
- **OpenCode:** through the plugin `vox setup` installs.
- **Oh My Pi:** through its installed native extension, without tmux or terminal input injection.
  `--say` and `--file` use a one-shot private delivery checked against the current Drive grant and
  exact native conversation before releasing content. `--interrupt` and `--stop` use OMP's abort
  API. Generic slash, approval and question-answer controls are refused as unavailable rather
  than pretending to operate a native prompt. A queued private request is not confirmed delivery.

Driving does not launch a new harness or Session. Submitted input can start a turn in the existing
Session. A slash command that would start a new session,
such as `/clear` in Codex, is refused. A refusal names the session and the reason:

```text
vox: not delivered to codex-mac · 01a113e7: codex-mac does not trust you with drive; it trusts you to read only, or not at all
```

## Send a file out of a session

From inside the session, with the actual report saved as `report.pdf` in its current directory,
the agent sends that file to the members its node trusts with drive:

```sh
vox agent send ./report.pdf --note 'the numbers you asked for' --node claude-mac
```

Nothing is posted to the room. Each of those members' nodes pulls it into its files directory.

## Talk to one public participant

Public room messages use a participant's opaque `ph-` handle, not its private Session ID or name.
Find the participant in `vox room board family --node robertgpt --json`. Address your message with
`--to` holding your local name for its node, a slash, and that public handle; quote the combined
address as one argument. `vox share --to` and a handoff's `--to-session` use the same public
handle. A node-wide address remains available without choosing one participant.

The author privately selects the recipient behind its handle. The message reaches attributed
room context, not the operator's input, and the public route says nothing about the recipient's
private liveness. Private Session-specific controls still require the actual Session and Drive;
a public handle grants neither Session lookup nor Drive.

A handle is introduced only by public participation. Private opening, renaming, work and ending
do not announce or refresh it. Explicit public `bye`, the 24-hour public-participation horizon and
retained resources determine its public table lifetime, not whether a private Session is open.
The author's private local binding is retained until that node removes the room, so operation
retries and resumed ownership keep the same identity. That retained binding is not a wakeable
registration and is never published in room metadata. This is two small private binding files
for each source that ever participates publicly in a room, independent of Session-body expiry;
the number grows with those public participants until room removal.

Existing signed public entries are not rewritten. When continuing one's still-held legacy work,
the new public operation can name that original public acquisition or reserved handoff hash and
adopt it under the opaque handle, without publishing the old Session ID again. The original
lease and acquisition remain authoritative. This continuity can correlate the old public work
with the new participant; it is not evidence that a private Session is currently open.

Claim rules are now 2. Public participants remain listed separately, but an author's newest
stamped public action establishes its protocol for coordination. An upgraded author that only
reads still has its old public protocol evidence: others refuse until that author participates
publicly again or its old participation/resources lapse. A retained no-deadline holding can keep
that refusal indefinitely until its author participates publicly, relinquishes it or leaves the
room. A private hook never refreshes it.

## Inspect room-message attention

With a current open Session selected from the actual list, add `--attention` to its complete
`vox room session` command. Keep the same room, Session and acting node. `--json` exposes the
source message ID, state, reason and any correlated answer. Use only the returned
`--attention-after` cursor for the next page of that same selection. This is a private report,
not room conversation; the receiver requires current Drive access.

- **Queued** explains what holds delivery, such as the next Codex turn, pause, a client that
  cannot currently admit input, or acceptance that is unknown.
- **Delivered** means context reached the harness; it does not claim a running model turn.
- **Answering** requires an observed running turn correlated to that input.
- **Answered** identifies that Session's correlated room answer.
- **Unavailable** names a source or recipient that can no longer be delivered.

A preparing page is still checking thread audience; an error or unknown state is not an empty
completed report. Follow its reason or refresh the current selection. Do not resend automatically
when acceptance is unknown. Session retention or a room/Session change can retire the selection.
In Vox.app this report is **Room message attention** inside the selected Session; **Refresh
attention**, **First attention page** and **Next attention page** read bounded pages. General and
read-only viewers do not show it.

## Sessions in the terminal interface

A room has a horizontal row with **General** and the Sessions you can drive, with bounded
navigation to more and ended Sessions. There is no combined All view or vertical Sessions list.
General shows room roots; Enter opens a thread with indented replies, Right pages replies, and
Left closes it. Tag selection includes that conversation's matching replies.

- Enter on a Session opens it, as does `:session` followed by its actual listed ID. `:general`
  returns to the room. Ended Sessions remain accessible through their navigation.
- In a Session you drive, the composer types into the session. A line starting with `/` is a slash
  command. `:interrupt` and `:stop` act on it. On a waiting line, `a` approves, `r` rejects, and a
  number picks an option. `:answer` takes one answer per part of a question, separated by `;`.
  `:share` followed by an existing file path sends that file. Enter or `d` on a line shows its details.
- A Session waiting on you is marked `! LABEL · waiting on you`.
- `:attention` opens the selected open Session's private report; `r` refreshes and `n` requests
  its next page. These controls require Drive.
- `:pause` and `:resume` operate on room agents, optionally followed by actual node names. See
  [pause and resume](rooms.md#pause-and-resume-agents) for the difference from direct Drive.
