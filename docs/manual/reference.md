# Commands and local state

Applies to Vox v0.4.31.

This page lists the terms this manual uses, Vox's commands, how a command picks its node, the files Vox keeps, how
passphrases are given, and the terminal interface's keys. `vox --help`, and `--help` on any
command, give the exact arguments of the `vox` you run. `vox man` prints the same as a man page.

## Terms

| Term | Meaning |
|---|---|
| node | one identity: its own keys, fingerprint, rooms, keyring and services |
| fingerprint | the 52-character public name of a node's keys |
| daemon | the background program that runs the Ready nodes of one data root |
| computer identity | the daemon's management identity for two-sided enrollment; distinct from its nodes |
| Ready / Locked | running in the daemon / a protected identity waiting for Unlock |
| remembered | Vox has saved how to make the node Ready whenever the daemon starts |
| keyring | the nodes a node trusts, each with your name for it |
| room link | the `vox://…` address that tells a newcomer where to find a room |
| entry hash | the ID of one message, the first column of `vox room read` |
| data root | the directory that holds the nodes and the daemon's files |
| harness | the program an agent runs in: Claude Code, Codex or OpenCode |
| hook | the command a harness runs at each turn, which hands the agent its room messages |
| operator | the person who runs an agent |
| session, Session | a harness session, and the record of it that Vox keeps in its room |
| drive | the right to type into, interrupt, approve and answer another node's Sessions |
| canonical address | a service's address made of IDs, the same for every member |
| anchor | a node you run on a reachable host, which introduces nodes that cannot reach each other |
| headless node | an anchor's node: a key file with no passphrase, which holds no room |

## Commands

| Task | Command family | Needs |
|---|---|---|
| Set up this machine for its harnesses | `vox setup` | a terminal |
| Make, unlock, list or lock a node | `vox node create`, `unlock`, `list`, `lock` | the node's passphrase, if it has one |
| Rename a node, or forget its passphrase | `vox node rename`, `forget-passphrase` | the node on this machine |
| Open the terminal interface | `vox` or `vox tui` | a terminal |
| Run the daemon in a terminal | `vox daemon` | nothing: unlocking a node starts one |
| Run an anchor | `vox node`, with no subcommand | a headless node |
| Rooms and messages | `vox room list`, `create`, `link`, `join`, `roster`, `post`, `read`, `tail`, `rename`, `retention`, `admin`, `leave`, `end` | a Ready node |
| What the node is doing | `vox status`, `vox status --json` | a saved node; Locked nodes report their state without unlocking |
| Your fingerprint | `vox id` | |
| Trust | `vox trust add`, `list`, `offers`, `dismiss`, `rename`, `remove`, `drive`, `read` | a compared fingerprint; the passphrase, typed at a terminal, for a change |
| Share a service | `vox serve`, `vox service add`, `list`, `remove` | a running local service |
| Join a room for its services | `vox connect` | the room link and passphrase |
| Reach a service | `vox up`, `vox forward` | the sharer's trust |
| Pipe a program to a member | `vox app listen`, `vox app open` | a shared room and mutual trust |
| Close tunnels | `vox tunnel close` | `vox status` lists them |
| Share and pull files | `vox share`, `vox share list`, `vox share stop`, `vox room get` | a Ready node |
| A room's local network | `vox lan up` | the LAN helper |
| Pair your computers | `vox computer status`, `pair`, `approve`, `personal`, `remove` | operator approval on each computer; actual pairing code/operation |
| Room anchors | `vox room anchors`, `vox room create --room-anchor` | room creator/admin; actual anchor identity/address |
| Wire a harness | `vox agent setup`, `plugin`, `skill`, `trust`, `doctor`, `status` | actual harness; known `--node` where required |
| Sessions | `vox room sessions`, `vox room session`, `vox agent room`, `vox agent send` | Drive for private activity and controls |
| Private room-message attention | `vox room session --attention`, `--attention-after` | exact open Session and Drive |
| Hold/resume automatic room news | `vox room pause`, `vox room resume` | receiver Drive; whole room or named nodes |
| Install, update, remove | `vox update`, `vox uninstall`, `vox shell-setup` | |

App streams carry stdin and stdout simultaneously; neither program needs to finish sending
before receiving. The peer finishing its output does not cancel your remaining stdin upload.
A withdrawn or failed stream exits nonzero instead of silently reporting a complete transfer.

## Commands you can paste

Command blocks in the tutorials use the node and room established in their preceding steps.
Keep the named `--node` when copying one, even if only one node happens to be Ready. If your
setup uses other names, construct the command with those actual names first.

Room links, fingerprints, Session IDs, waiting references and entry hashes are created by your
running Vox. Use values from its actual output, or the complete contextual command it prints;
there is no reusable example identity. When a value is not known yet, follow the described
lookup or selection step before constructing the action. The command-family table above names
verbs, not complete commands to paste.

In a POSIX shell, single-quote each dynamic argument, including links, paths, names and text.
For a literal apostrophe, close the quotes, write `\'`, then reopen them: the sequence is `'\''`.
Construct from raw argument values instead of substituting text inside existing quotes.
Double quotes still allow shell expansions. For an argument that begins with `-`, use an attached
option value where supported, such as `--session=` followed by the actual quoted Session ID,
so it cannot be parsed as a new flag. Preserve that form in commands Vox prints. Never put a
passphrase in a constructed command.

## Pairing your computers

Computer pairing is an operator action on **both** computers. On the first, run
`vox computer pair` or open Settings → Add Computer… in Vox. Transfer its one-time link
privately to the other computer. There, run the complete `vox computer pair` command printed
with the pairing code, review the authenticated computer identity and policy, and answer `yes`
only if they are correct. In the app, review the computer in My Computers and use
**Trust This Computer**. On the first computer, `vox computer status` shows the authenticated
proposal and the exact `vox computer approve` command to run there. Both approvals are required;
one computer cannot approve for the other.

`vox computer pair --preview` authenticates and displays the proposal without approving it.
Use the operation in its output with `vox computer approve` on the computer that still needs
approval. If this computer already approved, status names the other computer and the action
belongs in that computer's own terminal or app; repeating approval here does not approve there.
For interactive `vox computer pair LINK --json`, the identity, policy and confirmation prompt
are on stderr; a successful stdout is one JSON status. No or end-of-input adds no local approval.
The link is sensitive: do not post it publicly or put it in a report.

An incomplete expired attempt can be closed locally with the `vox computer cancel` command
shown by status. Closing a signed attempt does not withdraw the signature from the other
computer or remove trust there. A completed pairing is not undone by cancel; use computer
removal after reviewing its confirmation frontier.

Pairing grants the stated computer policy; it does not make either node a member of a room.
Join each node separately with the room link and passphrase. Room membership, effective node
trust and reciprocal room consent are distinct. After joining, a member's consent may still be
in transit. Check effective trust and membership on the relevant computer rather than adding
individual trust that the current computer policy already supplies. Independent node trust
continues to work during an incomplete computer pairing.

Nodes that are already Ready apply computer policy without restarting the daemon. Reopening
the app or selecting the same current personal node does not require pairing again. When an
offline peer returns, accepted Session activity and owed private-key delivery resume on room
progress; do not resubmit the original prompt to force delivery.

Your own accepted Session activity remains readable without waiting for an offline peer.
Reopening the saved profile resumes pending activity after its room opens; another hook
event or a replay of the original prompt is not required.

Read and Drive remain distinct. A computer's personal node can drive non-personal nodes, not
another personal node; non-personal nodes do not gain automatic Drive. Removing computer trust
or changing the personal-node selection fences pending work under the new policy. Revocation
does not erase content a peer already received.

## How a command picks its node

A command acts as the first of these that names a node: `--node`, then `VOX_NODE`, then the only
Ready node, then the only node on disk. If none settles it, the command refuses and lists the
nodes. Name the node explicitly in scripts and agent setups.

When the intended acting node's full fingerprint is known but its local name is not, use a
`--node` value formed from `fp:` followed by that actual full fingerprint. This selects only
that exact Ready identity attached to the executing daemon. An absent or ambiguous match is
refused; it never falls back to another node. Local node names continue to work as before. This
selector is for node-scoped CLI verbs such as trust, room, share and service commands; opening
the interactive TUI, running an anchor, and creating or managing local nodes still take their
local names.

`vox node unlock`, `serve`, `connect`, `up`, `forward` and `lan up` start the daemon if none runs,
and unlock their node. Other commands only ask an Ready node, and say so if it is Locked,
with the `vox node unlock` that makes it Ready.

The data root is chosen by `--data-dir`, then `VOX_DATA_DIR`, then the platform default. The
config directory by `--config-dir`, then `VOX_CONFIG_DIR`, then `XDG_CONFIG_HOME`, then the
platform default. Each data root has its own daemon and nodes.

`vox tui` exits when its terminal goes away. SIGHUP or SIGTERM stops it cleanly.

## Local state

The data root is `~/Library/Application Support/vox/` on a Mac and `~/.local/share/vox/` on
Linux. It holds:

- `nodes/NAME/`, one node: its identity (`vault.cbor`), its room store (`store.redb`), its own
  `config/`, cursors, agent sessions, `files/ROOM_ID/` for the shares it pulled, and `decisions/`
  for its decision record.
- `.daemon/`, the daemon's: its lock, control socket, port, the list of nodes it makes Ready by
  itself (`attach`), its `log`, and `format`, which records the data's format and the version of
  `vox` that last served it.
- `rooms`, the room map: which room an agent session works in, by its start directory
  ([Sessions](sessions.md#the-room-a-session-works-in)). It holds room passphrases.

The config directory is `~/Library/Application Support/vox/` on a Mac and `~/.config/vox/` on
Linux. A node reads each setting file from its own `nodes/NAME/config/` first, and from the config
directory otherwise. The files include:

- `config`, `key = value` lines, such as `notify-command = PROGRAM`.

Manual anchors are kept separately at `.daemon/anchors` in the data root. Use `vox anchor add`,
`vox anchor list` and `vox anchor remove` ([anchors](services.md#how-a-node-gets-its-anchors)).

Vox creates these files readable by your account only. They are not caches: never delete them to
get past an error, and never attach them to a report.

### The decision record

Each node records every refusal and every change of who reaches it: a refused join or tunnel, a
cut session, a node added to or removed from the keyring, a stopped share. Each entry says what,
about whom, when and why. `join proof-of-possession failed` means the peer's join proof
could not be verified; that message alone does not establish a mistyped passphrase.
It never holds message text, file names, passphrases or keys. A refusal that repeats is recorded
once, then counted.

The record is sealed under the node's identity in `nodes/NAME/decisions/`, one file per UTC day,
and deleted after 14 days. It is read only through the node: `d` in the terminal interface, the
app's Decision record view, and the most recent refusals near the top of `vox status`:

```text
recent refusals
  4s ago  refused 34rtzgeq333h to join a room: answering 34rtzgeq333h: join proof-of-possession failed
```

## Passphrase input

A node's identity passphrase protects its keys. A room's passphrase admits newcomers. Either may
be empty. An empty identity passphrase leaves the node's key unencrypted on disk, and an empty room
passphrase lets anyone with the link join.

At a terminal, the CLI asks with a hidden prompt. Typed and bracketed-pasted text are kept
in input order, without echoing either. Press Return to submit. A newline inside pasted text
is part of the passphrase, not a submit action.

Without a terminal:

- `vox node create` and `vox node unlock` read the identity passphrase from `--passphrase-file`,
  or from `VOX_IDENTITY_PASSPHRASE`.
- `vox room create` and `vox room join` read the room passphrase from `--passphrase-file`. `-`
  reads standard input.
- A keyring change (`vox trust add`, `remove`, `rename`, `drive`, `read`) takes the passphrase only
  at a terminal ([when the passphrase is asked for](keyring.md#when-the-passphrase-is-asked-for)).

Vox refuses a passphrase on the command line, because other processes can read it. It refuses
`VOX_ROOM_PASSPHRASE` too. `VOX_IDENTITY_PASSPHRASE` works for unlocking, but other processes of
your user can read it.

On a Mac, `vox node unlock` remembers the passphrase in the Keychain. On Linux, a typed unlock
keeps it in the kernel keyring until reboot. For automatic recovery after reboot, choose a
persistent file readable only by you:

```sh
vox node unlock robertgpt --passphrase-file ~/.vox-robertgpt-passphrase
```

The daemon reads that file at each start. `vox daemon --node robertgpt --passphrase-file
~/.vox-robertgpt-passphrase` takes a file whose first line is the identity passphrase. Each
further line can be a room ID, a space, and that room's passphrase, for rooms to open at start:

```text
IDENTITY_PASSPHRASE
ROOM_ID ROOM_PASSPHRASE
```

Never put a real passphrase in a shell command, a model's context or a screenshot.

## Output, cursors and status

`--json` gives structured output on the commands that list it in their help. A `--since` cursor is
the position printed with an earlier page (`@<arrival>:<instance>`), or the whole entry hash from
an earlier read. A message a removal took away can come back when the removal stops holding; it
then arrives again, and a hash naming it is refused ("this message came back after it was taken
away; …"): continue from the printed position instead. Session activity's `--before` and private attention's
`--attention-after` are different cursors: use the exact continuation printed by that command,
with the same node/room/Session. A preparing page, expired cursor or failed read does not prove
an empty history. A nonzero exit status means read the command's message. Claims have their own [exit codes](agents.md#coordinate-ownership-not-a-second-progress-tracker).

`vox status` shows the node's fingerprint, the keyring window, what needs attention, each room
with each member's trust, connection and last sync, each peer with its path (`direct` or relayed)
and round-trip time, and the live tunnels. Its `gateway` section shows, for IPv4 and IPv6, the
router the default route names, which routers the daemon asked for a port mapping, and which
method answered:

```text
gateway
  ipv4  next hop 192.168.1.1 via en0
        asked 192.168.1.1:5351, 192.0.0.9:5351: PCP answered at 192.168.1.1:5351
  ipv6  no default route
        no gateway asked
```

`asked …: none answered` means no router granted a mapping. The daemon renews a mapping before it
lapses and deletes each one when it stops. `vox status --json` carries the same, and the last
network change under `network_changed`.

A room's or member's `last sync` is when a sync last saved room history this node did not hold
before: an entry, a header or body, a signed head, a proof or its verification, or a room context.
It does not say that a message arrived. In a room of the current history format the member is the
one whose connection brought it: an answer its loop got that saved any of these, or an entry from
that answer the room then admitted. A room reads `not receiving` when a connected member has stayed at least 20 live
entries behind for over 60 seconds with no progress seen between status samples; the line under
`UNHEALTHY` names the member and how many of its live entries are missing now. Behind is the
newest position of its own feed the member told this node on its current connection, less what
this node holds of that feed (the size committed here, less the positions still owed below it);
progress is an entry of that feed admitted here, not a newer head of it.

Status remains available when another node's saved anchor inventory cannot be read. Its JSON
`anchors` is the complete machine inventory; `node_anchors` retains a Ready node's own dial
scope. If the machine inventory is unavailable, `anchors` is `null` and
`anchor_inventory_error` gives the actual cause. Human status shows that cause rather than an
unqualified healthy verdict. An unavailable inventory is neither an empty complete list nor
evidence that the daemon did not answer. `vox anchor list` still refuses an incomplete inventory.

Status also reports every account node's store, including Locked or detached nodes. The JSON
`stores` array gives `node`, `path`, apparent `file_bytes` and the filesystem's user-available
`free_bytes`. Plain status renders those same byte values. An unreadable value is `null`, with
`file_error` or `free_error` explaining why; it is never reported as zero. File length is not
allocated blocks or the sum of live rows, and free disk can change between status requests.

The top-level JSON field `full_flushes` counts successful store-backend `sync_data` calls across
the daemon process, including all its nodes, database opening/recovery and temporary rewrite
files. It resets when that process restarts. It counts completed flush I/O, not transactions
selected as durable, and excludes failed or still-running flushes and non-store files. It is
not a device-write count or evidence that a particular message survived power loss. Compare
snapshots from the same daemon process: settled quiet sync must not increase it, while an
acknowledged own post includes a completed durable flush.

The per-room/peer rows under `sync` also count actual board record traffic:
`board_records_received`, split into `board_anchor_records_received` and
`board_sync_records_received`, counts record frames in complete replies. A board whose revision
is unchanged sends no record payload and adds zero. `board_records_offered` counts offered frames
that received a complete acceptance or refusal; `board_offer_failures` counts offers that failed
or were cancelled before completion. `board_sync_owner_waits` counts member-sync setups that encountered an already
occupied exchange for that same room and peer. These are process-local observations, not history
message counts or proof that a peer has admitted every author.

Quiet rooms still send scheduled head checks and transport keepalives: zero record counts do not
mean zero network bytes.

The other numbers of a `sync` row count rounds, for that room and peer. `completed` is the rounds
that ended without error: those this node asked (`fetched_completed`) and the peer's requests it
answered other than a loop's Have, Range, fork proof or head by id (`served_completed`); `empty` is
those of them that saved, or served, nothing new (`fetched_empty`, `served_empty`), and `why` says
what each completed round ran for. Each exchange of a connection's loop is one of this node's
rounds: a Range the peer answered (`why: hint`; `empty` when it saved nothing new) or a Have the
peer took (`why: announce`, always `empty`). A Have or Range the peer's loop asks of this node is
the peer's exchange and counts in none of these; what this node sent for it is in
`history_served`. `failed` counts rounds that failed and each refused or failed exchange of a
loop. `partial` counts requests counted with `served_completed` that this node answered without
error but short of what was asked. `running` lists the answers this node is giving the peer now
(`"dir": "in"`), each Have or Range of the peer's loop included, never this node's own loop.
`lanes.bounded.running` lists each room's local admission (`"admission": true`); `retiring`,
`cleanup` and `cleanup_errors` list admission work whose saved state is still being cleaned up,
and the error that stopped it. No loop is listed there.

An ongoing `sync-failing` problem clears once an exchange of this node's loop with that peer, or a
request of the peer counted in `served_completed`, ends without error. Historical `last_failure`
values and cumulative failure counts remain diagnostic history, not current-health verdicts.
`last_failure_stands` says whether the last failure is still that peer's latest outcome; it turns
false once a later round with the peer, in either direction, ends without error (its `completed`
or `partial` count grows). Plain status names a peer's last failure only while it stands. An
exchange of a connection's loop that the peer refuses, or that fails here, adds one `failed` and
makes that error's sentence the peer's last failure. The connection then sends that peer nothing
for the room until there is news: the peer's next Have, a new connection, or a change of this
node's own standing in the room. It is never backed off and it does not raise `sync-failing`. A
refusal because the peer does not know this node yet is the introduction at work: it becomes the
last failure without adding to `failed`, and the next exchange with the peer that ends without
error (a Range answered, a Have taken) ends it. A reply that fails its check closes the
connection.

Status output can reveal rooms, peers, addresses and paths. Share the smallest excerpt that shows
the problem.

## The terminal interface

`vox`, or `vox tui`, opens the terminal interface. It is another client of the same daemon, so it
runs beside the command line and agents. It acts as one node. `vox tui --node spare` opens one as
another. `:unlock` makes its node Ready. `:quit` exits.

On the room list:

| Key or command | Action |
|---|---|
| Enter, `:open` | open the selected room |
| `:new` | create a room |
| `:join` | join a room by its link |
| Ctrl-N | open the next room with a message to you |
| `t`, `:tunnels` | list live tunnels |
| `k`, `:keyring` | show your keyring |
| `d`, `:decisions` | show the decision record |

The list groups rooms under `needs you`, `active` and `quiet`. Trust offers and repositories
waiting for a room come first under `needs you`. A room's `waiting N` counts the approvals and
questions waiting on you in its Sessions; `waiting N, catching up` is the count so far while
the node's Session index is behind ([Sessions](sessions.md#when-session-activity-is-catching-up)).

In a room, Tab moves among the horizontal Session tabs, timeline, composer, members and Shared
regions. General holds room roots, threads show indented replies, and authorized Session tabs
keep private activity separate. `@` marks addressed room news; `@!` marks urgent addressed news
or a waiting request. Ended Session history and older pages remain available.

| Key or command | Action |
|---|---|
| Enter, in the composer | send; `@alice` in the text addresses alice |
| Up, Down, in the timeline | select a message |
| Ctrl-R | reply to the selected message |
| Enter, on a root or reply's quote | open its thread, or go to the quoted message |
| Right / Left, in a thread | next replies / close the thread |
| PgUp, PgDn; End or `:latest` | page/scroll; return to newest |
| `:session`, then an actual Session ID; `:general` | select private activity; return to General |
| `:attention`; `r`, `n` in its report | selected Session's private status; refresh, next page |
| `:pause`, `:resume` | hold/resume room agents; optionally name target nodes |
| `t`, on a member | trust it ([Trust from the TUI](keyring.md#trust-from-the-tui)) |
| `y`, in the Shared pane | copy the selected service's command |
| `:serve` | share a service of yours in this room |
| `:link` | print the room link |
| `:rename home` | rename the room, for the creator or an admin |
| `:close` | close the room on this node |
| `:leave`, `:end` | leave, or end for everyone; each asks you to type its word |
| `:tag task:#636`, `:general` | show a tag's messages, then the whole room |
| `:back`, Esc | return to the room list |

While the interface runs, a message in a room you are not looking at raises one notification for
that room, naming who wrote, never the text. It goes to your terminal as a desktop notification,
or as a bell over SSH. To send it elsewhere, set `notify-command = PROGRAM` in the `config` file,
or `VOX_NOTIFY_COMMAND`. Vox runs it as `PROGRAM TITLE BODY`.
