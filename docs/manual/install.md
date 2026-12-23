# Install and update

Applies to Vox v0.4.31.

Vox runs on Linux on x86_64, and on Macs with Apple Silicon and macOS 13 or later. On a Mac it
comes as `Vox.app`, with `vox` inside it.

On Linux, Vox needs glibc 2.28 or newer: Ubuntu 20.04, Debian 10, RHEL 8,
and everything newer. On an older system the installer says so and installs nothing; where it
can tell before downloading, it downloads nothing.

## Install Vox

Run this as your own user, not as root:

```sh
curl -fsSL https://voxlucis.us/install.sh | sh
```

The installer downloads the release from GitHub Releases and checks its size and SHA-256 against
the release record before it installs anything.

- On Linux, it installs `vox` into `~/.local/bin`.
- On a Mac, it installs `Vox.app` into `/Applications`, or `~/Applications` when it cannot write
  there. It first checks that the app carries Vox's Developer ID signature and passed Apple's
  notarization. `~/.local/bin/vox` is a link to the `vox` inside the app, so the app, the daemon
  and the command line are one binary.

On a Mac without Apple Silicon, or before macOS 13, the installer stops before it downloads
anything. It refuses to replace a `Vox.app` it did not install. Never bypass a failed integrity
or signature check.

On Linux it runs the candidate from its partial name before replacing anything, with a
20-second bound where GNU timeout is available. A refused candidate leaves the installed
command and its retained previous unchanged and shows the loader's words and the reason.
Update and rollback also refuse a binary that does not run on this machine before replacing
the working command.

After a cut-short Linux install, run the installer again. A successful rerun removes the old
fixed-name partial and partials whose installer process has ended, without touching a running
installer's candidate. If a leftover cannot be removed, it names that file and asks you to remove
it when the directory is writable.

The installer also runs `vox shell-setup`, which adds a marked block to your zsh, bash or fish
startup file for `PATH` and tab completion. Open a new terminal afterwards.

To read the script before you run it, download it to a new file, read it, then run that file:

```sh
curl -fL https://voxlucis.us/install.sh -o vox-install-review.sh
less vox-install-review.sh
sh vox-install-review.sh
```

To install somewhere else, set `VOX_INSTALL_DIR` to a directory your user can write. To skip the
shell setup, set `VOX_NO_SHELL_SETUP=1`.

## Check the installed command

```sh
command -v vox
vox --version
```

`command -v` names the `vox` your shell runs. If several are installed, make sure it is the one
you meant before you look for any other cause.

## Update Vox

```sh
vox update --check
vox update
```

`vox update --check` reports whether a newer release exists and changes nothing. When a newer
release is available, `vox update` downloads and verifies that release's updater, then gives it
control before changing the installation or stopping the app or daemon. That new updater owns
installation, recovery and the final result in the same invocation; a second command is not
needed to acquire its logic. It keeps the binary it replaces and refreshes the shell setup and
agent skill pack. On a Mac it replaces the whole `Vox.app`, and the new app must carry the same
Developer ID. A `vox` you built from source is not replaced.

This bootstrap starts with v0.4.13. An older installed release still uses the update code it
already carries for its first upgrade; installing new code cannot change that older running
process retroactively.

The update restarts the daemon onto the new version, so update when it is safe to interrupt your
rooms and services. Every node stops as the daemon stops. The new daemon makes each remembered
node Ready again. If a previously Ready node is left Locked, Vox prints an **ACTION REQUIRED ON
THIS COMPUTER** block with its exact unlock command, such as `vox node unlock -- robertgpt`.
The standalone updater and rollback print that block after their final installation messages.
Run the command on the computer named by the block to resume that node's rooms and connections;
nodes that were already Locked are not listed as a new interruption. Unlocking does not promise
that a passphrase will be remembered for another restart. A daemon started in a terminal ends;
its replacement runs detached on the same configured address and anchors.

An installed version is not the same as a completed handoff. If the daemon is still preparing or
its current state cannot be confirmed, Vox reports that and retains the repair record instead of
claiming the update completed. Run `vox update` for local repair once the obstruction is resolved;
a later matching, healthy daemon can complete that repair even if the original replacement has
since exited. Do not delete the repair record to dismiss the message.

On Linux, a typed unlock keeps the secret only in the kernel keyring, so daemon restarts and
crashes do not ask again. A reboot clears that keyring: the node is Locked and
`vox status` names its unlock command. To recover without typing after a reboot, choose your
own persistent passphrase file and run `vox node unlock NAME --passphrase-file /path/to/file`.
Vox remembers that path, never writes a passphrase file itself, and uses no TPM credential.

On a Mac, update and rollback quit and relaunch the app from the installation being changed if
it was running. They preserve that app's profile even when the updater uses different data,
config or home directories. An app that was closed stays closed; another Vox installation is
not restarted. An app that has not quit ten seconds after being asked is stopped, and the
update goes on and says so (`Vox.app did not quit on request; it was stopped`): the app keeps
no state of its own, and its daemon is restarted right after. Only an app that cannot be
stopped, or a failed relaunch, is reported as a failure, not success. The app's own "Update
Vox" button runs the same `vox update`, detached from the app, and the reopened app shows what
it said. An open `vox tui` still runs its original version until you restart that terminal
client.

An update can install the new app before a later cleanup operation is refused. Vox reports
what is installed, which handoff failed, and the affected operation and path; it retains the
unfinished transition for local repair. After resolving that specific obstruction, run
`vox update` to finish the retained work. If a newer updater is available, it owns both repair
and the upgrade in that invocation. Starting with v0.4.24, an authenticated, completed app
installation with an unfinished daemon handoff does not require the old daemon to become Ready
before a strictly newer release can be installed. The newer installation must still make the
originally required remembered nodes Ready before reporting success; the pending handoff is not
discarded. Same-version repair and explicit rollback retain their completion checks.
Repairable local work can still finish when the newer updater's download fails, but the
unavailable upgrade is reported as a failure, not success.
Do not repeat `vox update --rollback` to repair an already-installed rollback: doing so could
reverse it. Do not delete retained bundles or the transition journal to dismiss an error.

Vox v0.4.5 does not promise migration from previous releases or mixed-version operation. Read
the release notes before updating an earlier installation. A stored format the new binary cannot
read is refused; keep the data and report that exact refusal. Do not delete a profile, reset its
format marker or recreate an identity as an update workaround. Current-version restart and
retention behavior are separate from a prior-release migration guarantee.

Agents that coordinate work must run the same version of Vox. Update them together.

## Go back to the previous binary

```sh
vox update --rollback
```

An ordinary rollback refuses unproven compatibility before swapping binaries or changing saved
data. Vox can still finish a rollback that was already committed before an interruption. An
unfinished daemon handoff also refuses a new rollback; run `vox update` to repair the current
installation first. Do not open the retained older binary directly on the current data.

Vox v0.5.4 is to upgrade local data to store format 3. Binaries that support only formats 1 and
2 will refuse an upgraded profile. Keep a pre-update backup if you need to run that older Vox
again; otherwise keep using a version that supports format 3.

## Run Vox in a container

Vox runs in a container such as Podman or Docker under two conditions.

**Run it as an ordinary user.** The daemon refuses every control connection from root, so
nothing run as root can use it. Set a non-root `USER` in the image, or start the container with
`--user 1000`. Point `VOX_DATA_DIR` and `VOX_CONFIG_DIR` at directories that user can write, on a
volume if the node must outlive the container.

**On a Linux host, raise `net.core.rmem_max` to at least 4 MiB.** Vox asks for a 4 MiB UDP
receive buffer, and Linux caps it at `net.core.rmem_max`, about 208 KiB on a stock host. A
container cannot raise that cap, and with the small buffer a busy host can cut Vox's throughput
to about a tenth of the link. When the buffer is short, the daemon's log says so once:

```text
vox: UDP receive buffer 416 KiB: path-MTU ceiling 1452 bytes, not 8192 — the OS granted a smaller receive buffer than 8192-byte datagrams need (on Linux, raise net.core.rmem_max to at least 4 MiB)
```

As root on the host, not in the container, run:

```sh
sysctl -w net.core.rmem_max=4194304
```

That lasts until the host restarts. To keep it, put the line `net.core.rmem_max = 4194304` in a
file such as `/etc/sysctl.d/90-vox.conf` and run `sysctl --system`. On a Mac, Podman runs
containers in a Linux virtual machine: check its value with
`podman machine ssh sysctl net.core.rmem_max`.

On a short host, the Linux installer writes that one file when run as root, runs
`sysctl --system`, and reports success only after reading the kernel's value back. Otherwise
it prints the two commands to run as root and continues installing. A container cannot change
the host's cap; run those commands in the Linux host's own namespace.

## Remove Vox

```sh
vox uninstall --dry-run
vox uninstall
```

`vox uninstall --dry-run` lists what it would do and changes nothing. `vox uninstall` stops the
daemon and quits the app, then removes:

- on a Mac, Vox's login item and LAN helper;
- the Keychain items stored for your nodes;
- the agent hooks, plugin and skill pack installed for Claude Code, Codex and OpenCode;
- the shell completions and the lines `vox shell-setup` added to startup files;
- `Vox.app` or the `vox` binary, with its update record and the kept previous copy.

It names and keeps any file you changed or Vox did not write. It refuses a `vox` the installer did
not put there.

Your nodes stay: the data and config directories are kept, and `vox uninstall` names them. There
is no backup of a node. To remove the nodes too, run:

```sh
vox uninstall --purge
```

It asks you to type each node's name first, at a terminal. A node removed this way cannot be
recovered by anyone.

To remove only the shell setup and keep Vox:

```sh
vox shell-setup --remove
```
