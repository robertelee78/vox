# The physical iPhone run (ADR-057 H-22, SP-3)

This is the one checklist for the physical iPhone run, story H-22 (#1639). It holds ADR-057 SP-3
(as amended by amendment 4) and every check that an earlier story's review left to a real phone:
how the app behaves on a device (the camera, lock and unlock, cellular, the local-network
permission, the app switcher's picture) is not yet established by any run. The table at the end
says where each check came from.

It is a spike, not a gate: the decider does it once, with his iPhone in hand, and reports what he
saw. Nothing here is committed to CI or to the release gate (ADR-018). A step that could not be
done is written down as **not done**, with why; it is never written down as passed. A step that
shows something wrong is written down with the words seen, and is a defect to file.

Plan on 45 minutes, plus about 5 minutes of setup on the Mac (section 2). Sections 3 to 5 need the
Mac next to the phone; section 6 needs the phone off the Mac's Wi-Fi; section 9 is done last,
because it removes the phone from the Mac's group.

## 1. Which app is installed, and how

The app is to be installed by one of two routes. Write down which.

- **A development build, before the upload.** The app is to be built from this Mac with the
  iPhone connected by cable (the iPhone in Developer Mode; in Xcode, open `apps/ios/Vox.xcodeproj`,
  choose the iPhone, then Run). This finds faults before anything goes to Apple. Memory can be
  read from Xcode only on this route.
- **The TestFlight build, after the upload.** The app is to be installed from the public
  TestFlight link once the one upload is made (`docs/release/ios-testflight.md`). H-25's check
  needs this route: the TestFlight install, and one real agent prompt approved from it (step 4.2).

Write down:

| | |
|---|---|
| Route (development build / TestFlight) | |
| Source commit, and TestFlight build number if any | |
| iPhone model and iOS version (27 or later) | |
| Mac app and `vox` version on the Mac | |
| Date and who ran it | |

## 2. What to have ready

- **The phone:** Vox not installed yet, or deleted and installed again, so that iOS has never asked
  it for the camera or the local network. Face ID or a passcode set. Wi-Fi and cellular both
  working. Incoming calls set to show as a banner (in Settings, under Phone, Incoming Calls), for
  step 5.4.
- **The Mac:** the Mac app and `vox` from the same commit as the phone's app, on the same Wi-Fi as
  the phone. One room on the Mac (here called *home*), with its passphrase at hand, whose anchors
  include your public anchor: the Mac's Room menu › Anchors… lists it. An agent node on the Mac
  (here called *agent*) with a real Claude Code or OMP session in home, running inside tmux
  (typing into it needs tmux); the phone gets drive over it by pairing (step 3.3). One of its
  Sessions with a long transcript.
- **A room for paging:** a room called *paging* on the agent node, with its passphrase at hand.
  Its Sessions are opened in step 3.7, after the phone has joined it: the phone reads a Session's
  steps only from the later of its join and its drive (ADR-029 SC-2a).
- **QR codes to scan:** home's room link, paging's room link and one web address, each put through
  any QR generator (on the Mac, `vox room link <room>` gives a link), shown on the Mac's screen or
  printed.
- **A second device with a camera and any QR reader** (another phone or tablet), to read the
  phone's own QR codes.
- **Files:** a photo in Photos, a document of a few megabytes in the Files app, and one very large
  photo (a panorama).
- **For step 6.3 (if you can):** an IPv6-only Wi-Fi network with DNS64 and NAT64 (a Mac can share
  its connection as one with Internet Sharing, as Apple's "Supporting IPv6-only networks" page
  describes), and a Vox node on a machine that has an IPv4 address only and is not on that Wi-Fi
  (for example a node beside your public anchor, if its server has no IPv6).
- **A stopwatch** (the Clock app on the second device is fine).

## 3. First launch and pairing, on Wi-Fi next to the Mac

**3.1 Install and open.** Install by the route in section 1 and open Vox.
- Look for: the app installs and opens. No notification permission is asked for, now or at any
  later step; at the end of the run, Settings › Notifications does not list Vox.
- Write down: installed and opened ☐ yes ☐ no · notification request ☐ never ☐ at step ___

**3.2 Make the phone's node.**
- Look for: the name is pre-filled "iphone". Node Ready says to pair this phone with a computer,
  not to approve it by fingerprint.
- Write down: Node Ready's words: ________

**3.3 Pair with the Mac by scanning its code (H-37).** On the Mac, open My Computers and click
**Create Pairing Code**. On the phone, open You › My Computers, then Add Computer, and tap
**Scan** beside the pairing code field. iOS asks for the camera now, for the first time; allow it.
First point the camera at home's room-link QR code, then at the Mac's screen.
- Look for: the camera's reason reads "Vox uses the camera only to read a QR code: a room link, a
  fingerprint or a computer's pairing code. Nothing is recorded or sent." At the room link: "This
  QR code is not a pairing code." and the scanner stays open. On the Mac: the QR code above its
  text, and "On your iPhone, open Add Computer and scan this QR code. On another Mac, open Add
  Computer and paste the pairing code." At the Mac's code: the scanner closes, the field holds
  the code, and the review shows the Mac's computer by name, fingerprint and installation, with
  the policy. Tap Trust This Computer; on the Mac, Approve. Both then show the other as paired.
- Write down: room-link words ________ · distance ___ cm and angle at which the Mac's code scanned
  · seconds from pointing to the review ___. On the Mac, Copy Pairing Code before approving, then
  in Terminal `pbpaste | wc -c`: ___ bytes. The QR code's side on the Mac's screen: ___ cm
  measured. Error correction level: ☐ M (codes up to 2,331 bytes) ☐ L (above that).

**3.4 Join home by scanning its link (H-33).** In Rooms, + › Join Room…, tap **Scan** and point
it at the web-address QR code. Then point it at home's room-link QR code.
- Look for: at the web address, "This QR code is not a room link." and the scanner stays open. At
  the room link, the scanner closes, the link field holds the link exactly, the passphrase field
  is still empty, and nothing is joined until **Join** is tapped with the passphrase typed.
- Write down: words for the web address ________ · joined ☐ yes ☐ no

**3.5 The local-network question (amendment 4).** Watch, from first launch through the join and
the first post to home, for iOS asking whether Vox may find and connect to devices on the local
network. Post one message in home now.
- Look for: if iOS asks, its reason must read, word for word, "Vox connects directly to your other
  computers and to room members on this network." A question here is expected and is not a
  failure of the run; ADR-057 SP-3 once expected none.
- Write down: asked ☐ yes ☐ no · when (first launch / join / first post / other) ___ · its words
  ________ · you answered ☐ Allow ☐ Don't Allow

**3.6 Join paging.** Join paging from its link (scan or paste) with its passphrase.
- Write down: joined ☐ yes ☐ no

**3.7 Open more than one page of Sessions in paging.** A page holds 64 Sessions
(`SESSIONS_PAGE_ROWS`). Now that the phone has paired (3.3) and joined paging (3.6), open 66
Sessions in it through the real hook, on the Mac, in a plain Terminal window (not inside tmux or
Claude Code). This is how the simulator observation of 2026-12-12 opened them (H-19, the table at
the end).

```sh
mkdir -p ~/vox-paging && cd ~/vox-paging
for n in $(seq 1 66); do
  id=$(printf 'c0de%04x-0000-4aaa-8bbb-%012x' "$n" "$n")
  : > "$id.jsonl"
  printf '{"session_id":"%s","transcript_path":"%s/%s.jsonl","cwd":"%s","permission_mode":"default","hook_event_name":"UserPromptSubmit","prompt":"page prompt %d"}' \
    "$id" "$PWD" "$id" "$PWD" "$n" \
    | env -u TMUX -u VOX_SESSION -u VOX_NODE CLAUDE_CODE_ENTRYPOINT=cli \
      vox agent hook --node agent --room paging
done
```

- Write down: the loop ended without an error ☐ yes ☐ no

## 4. In use, on Wi-Fi

**4.1 More than one page of Sessions (H-19).** In paging, open the Open Sessions menu beside the
tabs and tap **More open Sessions**; open one of the tabs that page brings in.
- Look for: the next page brings in tabs that were not there before; the Session opened shows its
  prompt, "page prompt" and its number. Each of these Sessions was opened after the phone joined
  paging and got drive, so its prompt is one the phone may read.
- Write down: next page ☐ came in · Session opened with its prompt ☐ yes ☐ no

**4.2 Approve a real agent prompt (H-19, H-25).** In home, open agent's Session tab. Ask the agent
(at the Mac) to run a harmless command, so that it asks for approval. Approve it from the phone.
- Look for: on the Mac, the agent goes on with the approved step.
- Write down: approved from the phone and the agent went on ☐ yes ☐ no

**4.3 Answer a real agent question (H-19).** Ask the agent to ask you, with its question tool, to
choose between two named options. On the phone, pick one and tap Answer.
- Look for: the question shows its options on the phone; on the Mac, the agent goes on with the
  option you picked.
- Write down: answered from the phone and the agent used it ☐ yes ☐ no

**4.4 Type a prompt.** From the phone, type a short prompt into the same Session and send it.
- Look for: the words arrive in the agent's terminal and it answers.
- Write down: arrived ☐ yes ☐ no · words seen if not ________

**4.5 A long transcript.** Open the Session with a long transcript and scroll back through older
steps.
- Look for: older steps load as you scroll; the view does not jump back while you read. If a
  Session screen ever says it is catching up, write its words.
- Write down: pages back ☐ yes ☐ no · jumped back ☐ no ☐ yes · catching-up words ________

**4.6 Files and photos (H-29).**
1. In home, attach the photo from Photos and send it; attach the document from Files and send it.
2. On the Mac, share a file into home. Before tapping Download on the phone, take the Mac off the
   network: turn its Wi-Fi off and unplug any cable. Then tap Download on the phone.
3. Bring the Mac back on the network.
4. Open the downloaded file with Quick Look, then use Save a Copy….
5. Share the very large photo.
- Look for: both of the phone's files arrive on the Mac. While the Mac is off the network the
  card says "Waiting for <the Mac's node> to come online."; when it is back, the download
  finishes. Quick Look shows the Mac's file. The very large photo is shown, or said to be
  unreadable, never a crash.
- Write down: Photos ☐ sent · Files ☐ sent · waiting words ________ · download finished ☐ ·
  Quick Look ☐ opened · Save a Copy ☐ worked · very large photo ________

**4.7 Compare a fingerprint by scanning (H-33).** In a room with a member the phone does not yet
trust, open Trust…, then Compare…, then **Scan**, and scan that member's fingerprint QR code
(`vox id` for that node, put through any QR generator). Then open Compare… again and scan another
node's fingerprint QR.
- Look for: "✓ Matches …, all 13 groups." for the right one; for the other, "Group n does not
  match: … This is not the node you were given: do not trust it." Cancel leaves the member
  untrusted.
- Write down: match words ☐ seen · mismatch words ☐ seen · ☐ could not stage

**4.8 The phone's own QR code, light and dark (H-33).** Set the phone to light appearance and open
You; scan its fingerprint QR code with the second device. Set the phone to dark appearance
(Control Center or Settings › Display & Brightness) and scan it again.
- Look for: both read the bare fingerprint, the same characters You shows in groups. Dark
  appearance draws the code as #0c0d0f on #f0ece4, which no run has read before.
- Write down: light ☐ read · dark ☐ read

**4.9 The Room menu (H-31).** H-31 has not merged; this step is to be done once it has. Create a
room with no anchor; use Share…; show the room's QR code and read it with the second device. Then
open New Room again, type a name and a passphrase, and lock the phone; unlock.
- Look for: the room is made with no anchor. Share… offers the link. The second device reads the
  room's link from the QR code. After the unlock, the typed name and passphrase are gone from New
  Room.
- Write down: ☐ not merged yet · no-anchor room ☐ made · Share ☐ worked · QR read as the link ☐
  · name and passphrase cleared on lock ☐ yes ☐ no

## 5. Lock, the app switcher, and privacy

Two different things cover or stop the camera, and both are right:

- **Vox not the active app** (Control Center pulled down, the app switcher, a lock, a call that
  takes the whole screen): the whole app is covered and the camera stops.
- **Vox still active, but the camera taken** (a call shown as a banner, another app using the
  camera): the scanner says the camera stopped, with a field to paste into.

**5.1 A sheet with the keyboard up, in the app switcher (H-15).** Open a sheet with a text field
(Join Room…) and start typing a word so the predictive bar shows suggestions. Swipe up into the
app switcher.
- Look for: Vox's card shows only the cover: no sheet, no keyboard, no suggestions, no typed text.
  Return to Vox.
- Write down: card showed only the cover ☐ yes ☐ no (if no, what showed: ________)

**5.2 An open menu in the app switcher (H-19).** Open a Session and its menu, then open the app
switcher.
- Look for: the card shows the cover, not the menu or the transcript.
- Write down: ☐ cover only ☐ other: ________

**5.3 The scanner while Vox is not active (H-33, IO-13).** Open a scanner (Join Room… › Scan)
with the camera running. (a) Pull down Control Center; return. (b) Open the app switcher; look at
Vox's card; return. (c) Point the camera at home's room-link QR code and, while the code is in the
frame, lock the phone. While it is locked, cover the QR code or take it away, so that the camera
cannot see it after the unlock. Then unlock.
- Look for: (a) the whole scanner is covered at once and the green camera dot goes out; on return
  the picture comes back. (b) the card shows no camera picture and no typed text. (c) no picture
  until Vox has opened again. A code that was in the frame at the lock is dropped, not delivered
  after the unlock: the link field is unchanged, unless the scanner had already closed with the
  link before the lock (then it was read before the lock, which is right). With the code out of
  view after the unlock, a field that fills then is not a fresh scan.
- Write down: (a) ☐ (b) ☐ (c) field after unlock ☐ unchanged ☐ filled, scanner had closed
  before the lock ☐ filled, scanner was still open at the lock and the code out of view (a
  defect)

**5.4 The camera taken, then turned off and on (H-33).** With the scanner open, have someone call
the phone; with the call showing as a banner, leave it ringing a moment, then decline it. Then turn
Vox off in Settings › Privacy & Security › Camera, return to Vox and open a scanner; tap **Open
Settings**, turn the camera back on, and return to Vox.
- Look for: if the call takes the camera, the scanner says "The camera stopped: a call or another
  app is using it. Paste or type instead; scanning starts again when the camera is free.", and
  the picture comes back after the call. A ringing banner does not always take the camera: if the
  live picture goes on while the banner shows, the interruption was not staged; that is not a
  defect. (If the call takes the whole screen, Vox is no longer active and is covered: that is
  5.3's case, not a fault.) With the camera off, "The camera is off for Vox. Paste or type
  instead, or turn the camera on in Settings." and a field that takes a pasted link. After
  turning it on, the same scanner shows the picture without being closed and opened again.
- Write down: call words ☐ seen ☐ picture went on, not staged ☐ covered instead · camera-off
  words ☐ seen · back without reopening ☐ yes ☐ no

**5.5 Cancel during a scan (H-33).** Open a scanner and point it at home's room-link QR code,
tapping **Cancel** as the code comes into the frame; repeat a few times.
- Look for: each time, either the scanner closes with the link field unchanged (Cancel landed
  first), or it closes with the link filled because the code was read before your tap (a scan
  that completed, which is right). A fault is only this: the scanner closed on Cancel with an
  empty field, and the field filled afterwards.
- Write down: ☐ Cancel left the field unchanged · ☐ read before Cancel · ☐ filled after Cancel (a
  defect)

**5.6 A picker and the share sheet at a lock (H-29).** In home, start attaching from Photos and,
with the photo picker open, lock the phone; unlock. Then open a downloaded file's Share, and with
the share sheet open, lock the phone; unlock.
- Look for: after each unlock the picker or share sheet is gone and nothing was sent or shared.
- Write down: picker gone, nothing sent ☐ · share sheet gone ☐

**5.7 Lock and unlock (IO-13).** With a Session open and a draft typed but not sent, and a file open
in Quick Look, lock the phone. On the Mac, run `vox status` and look under **peers** for the
phone's node (its short fingerprint). Post in home from the Mac. Unlock the phone.
- Look for: while locked, the lock screen shows nothing from Vox (it has no alerts), and the Mac's
  `vox status` no longer lists the phone's node under peers. Unlocking the phone is enough: no
  second Face ID or passcode for Vox. You return to the screen you were on; Quick Look and the
  draft are gone; the Mac's post shows; `vox status` lists the phone's node again.
- Write down: phone gone from peers while locked ☐ yes ☐ no · second prompt ☐ none ☐ asked · same
  screen ☐ yes ☐ no · Quick Look closed ☐ · draft gone ☐ · seconds from unlock to the post shown
  ___

**5.8 The local network refused, then allowed (amendment 4).** If iOS asked in step 3.5, make sure
Vox is off in Settings › Privacy & Security › Local Network (it is already, if you answered Don't
Allow). Turn cellular off and post in home.
- Look for: what the app says when it cannot reach the Mac on the LAN, in words a person can act
  on. A socket error ("Operation not permitted", "No route to host", an error number) is a defect
  to file with the words seen. Turn cellular back on: whether the post reaches the Mac another way
  (through the public anchor). Then turn Local Network back on for Vox, cellular off, post again:
  it arrives.
- Write down: ☐ iOS never asked, step not done · words when refused ________ · arrived another way
  ☐ yes ☐ no · arrived when allowed ☐ yes ☐ no

## 6. Off the Mac's Wi-Fi (SP-3)

The app shows no network path. On the Mac, `vox status` under **peers** shows each peer's path as
"direct" or "relayed via <relay>"; it does not show addresses, or whether a path is IPv4 or IPv6.
So these steps record that a message crossed, and the Mac's path line where the Mac is the other
end.

The phone never asks a router for a port mapping: on iOS the node advertises its routable
addresses and requests no mapping (`crates/vox-core/src/node/presence.rs`, the
`#[cfg(target_os = "ios")]` branch). So every step here runs with no port mapping on the phone's
side, and the case H-2's review left open, a mapping the router refuses, cannot arise on the
phone.

**6.1 Cellular through the public anchor.** Before: home's anchors include your public anchor
(section 2). Turn the phone's Wi-Fi off. Post in home from the phone; post from the Mac. On the Mac,
run `vox status`.
- Look for: each message arrives at the other. Under peers, the phone's node and its path. "relayed
  via" your anchor's short fingerprint means the anchor carried the messages; "direct" means the
  two reached each other directly (the anchor may have introduced them; nothing shows whether it
  did).
- Write down: phone → Mac ☐ · Mac → phone ☐ · seconds each ___ · the phone's peers line ________

**6.2 Moving between networks.** With Vox open, turn Wi-Fi on (cellular to Wi-Fi) and post each
way; turn Wi-Fi off again (Wi-Fi to cellular) and post each way.
- Look for: a new message arrives each way after each move, with the same identity, trust and
  room, without restarting Vox or joining again.
- Write down: after cellular → Wi-Fi ☐ both ways · after Wi-Fi → cellular ☐ both ways

**6.3 IPv6-only Wi-Fi with DNS64 and NAT64.** Before:
1. The phone on the IPv6-only Wi-Fi with cellular off. On the phone, Settings › Wi-Fi › (i) beside
   that network shows IPv6 addresses and no IPv4 address.
2. The other end is the IPv4-only machine from section 2. On it (Linux), `ip -6 addr show scope
   global` prints nothing: it has no IPv6 address but link-local. If your public anchor is given
   by a name, it has no IPv6 address: on the Mac, `dig +short AAAA <the anchor's name>` prints
   nothing (an A-only name).
3. On that machine, make a fresh room (`vox room create`) whose anchors are your public anchor,
   and give the phone its link. No other member of that room is on the phone's Wi-Fi.

Join it from the phone and post; post from that machine.
- Look for: the join succeeds and each message arrives at the other.
- What this shows: the phone had no IPv4 address and the other end and the anchor no IPv6 one, so
  the messages crossed through DNS64 and NAT64, by whichever path. Native IPv6 could not have
  carried them.
- Write down: no IPv4 on the phone ☐ confirmed · no IPv6 at the other end ☐ confirmed · joined ☐
  · both ways ☐ · ☐ could not stage, because ________

## 7. Look and text size (H-32, H-15, H-19, H-31)

**7.1 Four appearances.** Look at Rooms, a room, a Session and My Computers in each of four states:
light; dark; then turn on Settings › Accessibility › Display & Text Size › Increase Contrast and
look again in light and in dark. Turn Increase Contrast off.
- Look for: text readable everywhere; nothing drawn in the wrong appearance.
- Write down: light ☐ dark ☐ light with Increase Contrast ☐ dark with Increase Contrast ☐ ·
  anything hard to read ________

**7.2 The largest text size.** Settings › Accessibility › Display & Text Size › Larger Text: turn
on Larger Accessibility Sizes, then drag to the largest size. Look at a room (the delivery sentence
under the newest message, the composer), a Session and My Computers. Put the size back.
- Look for: every screen scales and nothing is cut off or overlaps.
- Write down: anything cut off ________

## 8. What it costs (SP-3)

**8.1 Size.** Settings › General › iPhone Storage › Vox: app size ___ MB, documents and data ___ MB.

**8.2 Memory** (development-build route only). Xcode's Debug navigator shows a memory gauge: the
app's memory footprint. Footprint, highest seen during the run: ___ MB; footprint with Vox open
and idle: ___ MB. Resident size (RSS), which SP-3 names, is **not measured**: no tool in this
checklist reports it for an app installed on the phone.

**8.3 Catch-up after unlock.** Lock the phone with Vox open on home; post from the Mac; unlock.
From unlocking to the message shown: ___ s. This is the time to catch up once Vox is open again.

**8.4 A large Session turn.** Ask the agent for something that prints a very long tool output. From
the turn ending on the Mac to it shown on the phone: ___ s; the whole turn shows ☐ yes ☐ no.

**8.5 Battery and heat.** Settings › Battery, Vox's share over the last hour: ___ %. Did the phone
get warm? ________

## 9. Last: the phone removed from the Mac's group (H-19, H-15)

This removes the phone from the Mac's group, so it comes last.

**9.1 A Session the phone may no longer read.** On the phone, open agent's Session in home and
leave it open. On the Mac, in Terminal, find the phone's computer in `vox computer status
--details`, then run `vox computer remove <its fingerprint> --keep-rooms`, read the review and
answer y. (Use the command: the Mac app's removal offers no keep choice and would also evict the
phone's node from home.)
- Look for: on the phone, the open Session either goes away (the phone no longer has its tab) or
  says in words that it cannot be read; it never shows a raw error. You › My Computers says the
  phone was removed from its group and offers Retire Group Locally.
- Write down: the Session ☐ went away ☐ said ________ · removed words ________

**9.2 Retire.** Tap Retire Group Locally and confirm.
- Look for: My Computers then shows the phone in no group.
- Write down: ☐ in no group

## 10. Only if you can (H-4)

**10.1 A restored phone is a new node.** If the phone is restored from a backup at some point, open
Vox afterwards.
- Look for: Vox has no node and asks to make one; the old node did not come back from the backup.
- Write down: ☐ not done · new node asked for ☐ yes ☐ no

## 11. Record on the issue

Post one comment on #1639 with:

- the table from section 1;
- each step's line as written down above, with "not done, because ___" where a step was not done;
- the words seen at 3.5 and 5.8 (the local-network question and the refused case), quoted;
- the pairing code's bytes, QR size and error correction level from 3.3;
- the peers lines from section 6;
- the numbers from section 8;
- every defect found, each with the words or picture seen, and its filed issue number.

Afterwards, the paging room and `~/vox-paging` on the Mac can be deleted.

## Where each check came from

| Check | Step | Source |
|---|---|---|
| Device signing, lock, cellular; no push or notification request | 3.1, 5.7, 6.1 | H-20 (#1637) candidate report, "Not observed"; ReviewH6 (no notification request) |
| Node Ready says to pair | 3.2 | H-15 (#1632) candidate report, "Onboarding words" |
| The Mac's pairing QR scanned; bytes, size, error correction; a room link refused | 3.3 | H-37 (#1696) candidate report; ReviewH37-1/-2 ("Pending H-22") |
| Camera permission, scanning a room link and a fingerprint | 3.3, 3.4, 4.7 | H-33 (#1658) candidate reports; ReviewH33-1/-3 ("required in H-22") |
| Local-network question, refused and allowed | 3.5, 5.8 | ADR-057 amendment 4; H-22's acceptance; ReviewH3, ReviewH3c (#1620) |
| More than one page of Sessions | 3.7, 4.1 | H-19 (#1636) candidate round 2, observation (i), run `20261212T123239Z` (66 Sessions through the real hook); ReviewH19-1; ADR-029 SC-2a (read from the later of join and drive) |
| A real agent prompt approved, a question answered, typing, a long transcript, catching-up words | 4.2–4.5 | H-19 (#1636) candidate reports and ReviewH19-1/-2 ("a live harness taking an answer"); H-25's validation (#1642); typing NOT OBSERVED in the spike of ADR-057 amendment 3 (a) |
| Photos, Files, waiting words with the sharer offline, Quick Look, Save a Copy, a very large photo | 4.6 | H-29 (#1654) candidate report and ReviewH29-1/-3 |
| The phone's QR code read in dark appearance | 4.8 | H-33 (#1658) condition; `found-defects.md`, note for H-22 |
| No-anchor room, Share…, the room's QR code read | 4.9 | ReviewH31-1 (#1656), "NOT OBSERVED"; ReviewH30 (no-anchor variant) |
| A sheet with the predictive keyboard in the app switcher | 5.1 | ReviewH15-1, ACCEPT (#1632): "H-22 must report the sheet-plus-predictive-keyboard switcher result before final delivery" |
| An open Session menu in the app switcher | 5.2 | ReviewH19-2 (#1636) |
| The scanner covered while not active; a code at the lock dropped; the camera taken; camera off and on; Cancel during a scan | 5.3–5.5 | ReviewH33-1 (#1658); H-33 candidate 2; `apps/ios/Vox/Common/Scanner.swift` (a run's queued code is dropped when the run ends) |
| The picker and share sheet closed at a lock | 5.6 | ReviewH29-1 (#1654), "Lock-time dismissal of ShareLink, picker completion races" |
| Unlock alone reopens; same screen; the phone leaves the Mac's peers while locked | 5.7 | ADR-057 IO-13, IO-25 ruling 7; ReviewH6; H4Lock (`vox status` no longer shows the phone while locked) |
| Cellular through the anchor, network moves, DNS64/NAT64; no port mapping on iOS | 6.1–6.3 | ADR-057 SP-3; H2Network (#1619) and ReviewH2b ("physical-iPhone H-22 measurements"); `presence.rs` iOS branch |
| Four appearances, the largest text size | 7.1, 7.2 | H-32 (#1657) "NOT OBSERVED"; H-15, H-19, H-31 reports; ReviewH9-2 (large text) |
| Size, memory, catch-up time, a large Session turn, battery and heat | 8 | ADR-057 SP-3 |
| A refused Session after removal; Retire | 9.1, 9.2 | H-19 (#1636) "a refused read's sentence on screen"; H-15 (#1632) |
| A restored phone is a new node | 10.1 | H4Lock-2, ReviewH4b ("H-22's explicit device-validation boundary") |

Not in the steps:

- **The protection of the phone's files** (unreadable while the phone is locked): a person cannot
  see it. It rests on source review (ReviewH28, ReviewH29-3, ReviewH4b).
- **Nothing syncing while the phone is locked:** a post seen after unlock cannot show it. It rests
  on the simulator journey (H-4) and source review; step 5.7 records what can be seen.
- **The pairing code's presentation going at expiry** (10 minutes, on the Mac and the phone): it
  needs the sheet left open in place for 10 minutes, which this run does not do. It was reviewed
  in H-37 (ReviewH37-1 finding 1, ReviewH37-2) and is not a device-only behaviour.
