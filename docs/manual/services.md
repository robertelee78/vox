# Reach a shared service

Applies to Vox v0.4.5.

This page shows how to share a service on your machine, such as SSH, with the members of a room
you trust, and how they reach it. robertgpt shares, and ann reaches it and names robertgpt
`robertgpt`. Vox does not start the service or replace its own login: SSH still asks for its
account and keys.

## How a service is named

A member reaches a shared service by its address. It has two:

- The **readable address**, `ssh.robertgpt.family.vox`: the service's name, the member's own name
  for the sharing node, the room's name, and `.vox`. Case does not count, so ann's name `robertGPT`
gives `robertgpt` in the address. Your keyring names other nodes, not your own,
  so in the address of your own service, and of a node you have not named, the node part is the
  first twelve characters of the fingerprint. Two members may therefore
  see different readable addresses for one service.
- The **canonical address**, made of the service ID, the node's fingerprint and the room ID. It is
  the same for every member, so it is the one to copy and send.

`vox service list` shows both addresses, complete commands for the service's kind, and what
reaching it needs: the proxy, a Ready node, the sharer's trust and an online sharer. Copy from
your actual service list. The addresses contain your real identities; this manual supplies no
reusable canonical address. Each command that uses Vox names the acting node.

The printed SSH commands use SSH's default user and configuration for that destination. To use
a different remote account, add `-l` followed by the actual account name to the copied SSH
command, quoting that name as one shell argument. A missing prerequisite is named with what to do;
for example, an offline sharer is reached when it comes back. A canonical address inside a
message is shown in its readable form.

## Share a service in a room you have

The service must already run. For SSH on a Mac, turn on Remote Login in System Settings, General,
Sharing. Share it at `127.0.0.1:22`, whichever interfaces SSH listens on. On robertgpt, run:

```sh
vox service add family ssh 127.0.0.1:22 --node robertgpt
vox service list family --node robertgpt
```

Vox prints `offering "ssh" at 127.0.0.1:22 in room gkpeyuly4m4e`, then who can reach it now,
such as `ann can reach it now`. Only members your node trusts reach it. With nobody you trust in
the room yet, it says `it is dark until you vox trust add someone — and they join this room`:
nobody reaches it yet.

Vox adds no protection to what is already open: a service that listens on every network interface
stays reachable on your network without Vox.

To stop sharing, run:

```sh
vox service remove family ssh --node robertgpt
```

It withdraws the offer and cuts the live connections to it. Leaving or ending the room, or
removing a member from your keyring, also cuts that member's reach.

## Share a service in a new room

```sh
vox serve ssh=22 --node robertgpt
```

`vox serve` creates a room, shares `127.0.0.1:22` in it as `ssh`, and keeps sharing until you
press Ctrl-C. It prints the room's ID, its link, a generated room passphrase, and the service's
canonical address. Send the link and the passphrase separately, and protect this output: it holds
the passphrase. As members join, it says who can reach the service: only members you trust.

Name several services at once, such as `vox serve ssh=22 dns=53/udp --node robertgpt`. `--at` names an address
other than `127.0.0.1`, and `--name` names the room (`service` by default). Before it creates the
room, `vox serve` warns about a service that listens on every interface, or on a port such as
PostgreSQL's.

With no service named, `vox serve` lists what listens on this machine and asks which to share. It
suggests a name, shows the address members will use and who can reach it, and asks
`share it? [y/N]`. Anything but `y` shares nothing. Run as yourself, the list may miss another
user's services. Name such a service as `ssh=22`.

On ann's machine, construct `vox connect` with the actual link the sharer sent, quoted as one
argument, and `--node ann`. The default room from `serve` is named `service`; after joining it,
list its offers with `vox service list service --node ann`. If the sharer used `--name`, use the
actual resulting room name instead.

Then you trust each other as in [Identity and keyring](keyring.md). The sharer must trust the
other person's fingerprint before they reach anything.

## What kind of service it is

When a service is shared, Vox connects to it to find out what it is, and records the kind:

| Kind | How Vox recognizes it |
|---|---|
| `ssh` | it greets a connection with an SSH banner |
| `https` | it answers a TLS handshake |
| `http` | it answers an HTTP request |
| `dns/udp` | a UDP service that answers a DNS query |
| `tcp`, `udp` | anything else |

That is up to three short TCP connections, or one UDP query, which may show in the service's log.
For a local service that none of these identifies, Vox also asks the system which program listens
on the port. The kind never comes from the port number or the name you gave.

## Reach it through the local proxy

While a node is Ready, the daemon runs a SOCKS5 proxy on `127.0.0.1:1080` that resolves `.vox`
addresses. Nothing else needs starting. On ann's machine, run this to see where the proxy listens;
it starts nothing:

```sh
vox up --node ann
```

It prints the proxy's address and a block to add to `~/.ssh/config` once:

```text
Host *.vox
    ProxyCommand nc -X 5 -x 127.0.0.1:1080 %h %p
    # or, without nc:
    #   ProxyCommand socat - SOCKS5:127.0.0.1:1080:%h:%p
```

`vox up <room>` opens that room if it is closed; a room still preparing its saved history, as one
does when the node has just started again, is waited for, up to 15 seconds, as every room command
waits for it. Copy the block your `vox up` printed: it names the port the proxy really uses. `nc -X` is the
OpenBSD netcat that macOS and most Linux systems ship. With another netcat, use the `socat` line. Then
connect with your account on the sharer's machine, here `robert`:

```sh
ssh robert@ssh.robertgpt.family.vox
```

Other tools use `ALL_PROXY=socks5h://127.0.0.1:1080`, or
`curl --socks5-hostname 127.0.0.1:1080 http://web.robertgpt.family.vox/`. To move the proxy, start
the daemon with `vox daemon --proxy 127.0.0.1:1081`, or set `VOX_PROXY`. It listens on loopback
only. `vox up --watch` prints what the proxy refuses or cuts.

Keep SSH's host-key check on: it is SSH's own identity check.

### Open a web service in your browser

For HTTP and HTTPS services, the copied **open** command uses your default browser (`open` on
macOS, `xdg-open` on Linux). A canonical `.vox` URL needs that browser to use Vox's local SOCKS5
proxy and send DNS through it. **.vox proxy running at…** reports the listener only: Vox cannot
inspect your browser's configuration. Setting `ALL_PROXY` in a terminal does not configure a GUI
browser.

Firefox supports this setup:

1. Open Firefox **Settings**, search for **proxy**, and open **Connection Settings** using
   **Settings…** or **Configure proxy**, depending on your version.
2. Select **Manual proxy configuration**. Fill **SOCKS Host** and **Port** from the actual address
   printed by `vox up`; choose **SOCKS v5** and enable **Proxy DNS when using SOCKS v5**. Keep
   `.vox` out of **No Proxy For**, then save. Mozilla documents the
   [connection settings](https://support.mozilla.org/en-US/kb/connection-settings-firefox) and
   the [SOCKS5 and proxy-DNS options](https://firefox-admin-docs.mozilla.org/reference/policies/proxy/).
3. Make Firefox your default browser so the copied **open** command launches it. Copy that
   command from the actual service in Vox and run it unchanged.

To avoid browser proxy setup, use the service's copied **forward** command, leave it running,
then run its **then** command to open the local port. This path does not need the `.vox` proxy.

## Reach it through a local port

For a tool that cannot use a proxy, forward a local port to the address:

```sh
vox forward ssh.robertgpt.family.vox 127.0.0.1:2222 --node ann
```

It prints `vox: forwarding 127.0.0.1:2222 to ssh on ssh.robertgpt.family.vox (ek46r5zf3r7m)` and
runs until Ctrl-C. Point the tool at the local port: `ssh -p 2222 robert@127.0.0.1`. Keep the
forward on loopback unless you mean others on your network to use it.

If this starts the node after `vox connect`, the forward says when it must wait for the saved
room to reopen. It waits at most five minutes, then says why the room is still preparing.
A room ID the profile does not hold is refused at once. A readable room name cannot be checked
against a preparing room until it opens, so it may wait for that room before being refused.

`vox status --node ann` lists live tunnels with their actual numbers and peers. To close one,
use `vox tunnel close` with its number in `--id` and `--node ann`. To close all tunnels to one
member, use that member's actual fingerprint after `close`; add the actual service name to
restrict it to that service. Keep the acting node explicit in each command.

## Put a room on one local network

`vox lan up family --node ann` puts this machine on a network interface on which the room's trusted members
form one subnet, so local discovery, such as media servers and game lobbies, works across Vox.
Creating an interface needs root, which only a separate helper has. On Linux, run
`sudo vox lan helper` in another terminal, then `vox lan up family --node ann` as yourself. On a Mac, turn on
the room's **FAMILY LAN** switch in the app and allow the helper in System Settings
([the app](app.md#members-and-trust)).

## When an anchor is needed

Nodes that can reach each other directly, including over the same LAN, need no anchor. When both
are behind NAT and cannot reach each other, run an anchor on an always-on host that both can
reach:

In one terminal, leave the daemon running on a port the other hosts can reach, here 4433:

```sh
vox daemon --no-node --listen 0.0.0.0:4433
```

In another terminal on the same machine, create the anchor and check its fingerprint:

```sh
vox node create anchor --headless
vox node list
```

`--headless` makes a node with no passphrase and no rooms, which only an anchor uses. The
anchor becomes Ready in the running daemon and is remembered when the daemon restarts.
Combine the fingerprint `vox node list` shows with the host name or address and port other
hosts reach, as `FINGERPRINT@HOST:4433`. This layout writes no anchors file for local nodes.
On another machine, open **Settings › Network**, or construct `vox anchor add` with that actual
fingerprint-and-address value. To discover an anchor by host and port instead,
pass its actual reachable hostname and port to `vox anchor add`; the endpoint must answer so Vox
can verify it. Inspect the result with:

```sh
vox anchor list
vox anchor list --json
```

To remove a configured anchor, use `vox anchor remove` with its actual fingerprint from that list.
These commands manage the machine's anchor inventory, so they do not select a node.

A fingerprint supplied explicitly can be added while the anchor is offline. Host-and-port lookup
must reach the endpoint and verify its answer before adding it. If that endpoint serves several
anchors, Vox asks you to select one with `FINGERPRINT@ADDRESS`.

An anchor is a host you run, not an account somewhere. It holds no room key and cannot read the
room's contents. If a member refused your passphrase, the member was already reached.

### Keep a room available while a member is away

On the anchor machine, make a separate ordinary node to hold the room. This node can read the
rooms it joins; the anchor still cannot. Prepare an identity passphrase file readable only by
your account, with the passphrase on its first line. For a file named
`~/.vox-holder-passphrase`, run in another terminal while the daemon is running:

```sh
chmod 600 ~/.vox-holder-passphrase
vox node create holder --passphrase-file ~/.vox-holder-passphrase
vox daemon --node holder --keep --passphrase-file ~/.vox-holder-passphrase --listen 0.0.0.0:4433
```

The `--keep` command makes the holder Ready and remembers it using the passphrase file.

The last command stays in the foreground. Its listen address matches the first daemon's so that
if it takes over, the anchor stays on the same port. In a third terminal, check both nodes:

```sh
vox node list
```

The list shows both nodes Ready. The daemon reads that file again to make the holder Ready after
a restart, so keep it available and protected. If the file was unavailable when the daemon
started, restoring it alone does not unlock the holder. After restoring it, make the holder Ready
again by running this in another terminal, or restart the daemon:

```sh
vox daemon --node holder --keep --passphrase-file ~/.vox-holder-passphrase --listen 0.0.0.0:4433
```

The anchor itself needs no passphrase.

Give the holder each room's link and passphrase separately. Construct `vox room join` with the
actual link and `--node holder`, then enter the room passphrase at the prompt. Exchange Read
trust with the other members as in [Identity and keyring](keyring.md). A member can read an
author's messages from when that author trusted it, or from the member's return if it left and
joined again. No member gives it messages from before that point. A member that was offline,
but did not leave, can receive messages posted meanwhile from `holder`, subject to trust and
retention. Without an available member holding them, messages wait until members overlap.

### Put an anchor in a room link

For the tutorial room `family`, its creator or an admin acts as `robertgpt`. Use the actual
anchor fingerprint and reachable address to construct `vox room anchors family --node robertgpt add`,
followed by the quoted `FINGERPRINT@HOST:PORT` value. This changes the room's signed anchor set and its
links; it does not grant the anchor Read or Drive. To discover a reachable LAN anchor explicitly:

```sh
vox room anchors family --node robertgpt add --find-anchor
vox room link family --node robertgpt
```

Check the command's result and the room inspector's anchor list, then give the newcomer the new
link and the passphrase separately. When creating a new room instead, add `--room-anchor` with
the actual anchor specification to `vox room create`; repeat it for multiple anchors.
`--find-anchor` asks for LAN discovery, and finding none still permits direct room creation.

To withdraw a room anchor, construct `vox room anchors family --node robertgpt remove` with its full fingerprint. Removing the last anchor makes the room direct-only. Do this only when
that is the intended reachability change. Machine-level `vox anchor add` is a different operation:
it does not distribute that anchor in the room's link.

### How a node gets its anchors

- **Added by hand:** one list for the machine's data root, used by every Ready node. Settings
  and `vox anchor add|remove` update it immediately. Host names are resolved again every 30 seconds.
  The daemon keeps it at `.daemon/anchors` in the data root. `--anchor FINGERPRINT@ADDRESS`
  and `VOX_ANCHORS` supply manual inputs for the daemon's life.
- **From room NAME:** that room's creator or admin sets its anchors. A room link carries only
  those anchors. Adding one by hand never puts it into any room's link. Removing its manual
  source leaves independent room sources in the list.

`vox anchor list`, `vox status` and Settings show the fingerprint, addresses, sources and real
reach observations. `vox status --json` includes the same machine records. A configured anchor
that no running node has tried says **not observed**; configuration alone never counts as reached.
The room's inspector shows its own anchors. A closed room or Locked node leaves **last known**
provenance visible, without turning that inventory into dialing authority.

When your machine changes network, such as from home Wi-Fi to a phone hotspot, the daemon notices
within seconds, publishes its new addresses and dials its peers and anchors again. See
[after a network change](troubleshooting.md#peers-cannot-find-me-after-a-network-change).

The `anchors` array in `vox status --json` is the same machine inventory. The
`node_anchors` diagnostics describe only the selected node's configured anchors and current
reach, so a room source on another local node is not mistaken for this node's dialing scope.
