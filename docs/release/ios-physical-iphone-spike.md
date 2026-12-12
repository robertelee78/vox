# The physical iPhone run (ADR-057 H-22, SP-3)

This is the one checklist for the physical iPhone run, story H-22 (#1639). It holds ADR-057 SP-3
(as amended by amendment 4) and every check that an earlier story's review left to a real phone,
because the simulator has no camera, no lock screen, no cellular, no local-network permission and
no app switcher a test can drive. The table at the end says where each check came from.

It is a spike, not a gate: the decider does it once, with his iPhone in hand, and reports what he
saw. Nothing here is committed to CI or to the release gate (ADR-018). A step that could not be
done is written down as **not done**, with why; it is never written down as passed. A step that
shows something wrong is written down with the words seen, and is a defect to file.

Plan on 30 to 45 minutes. Sections 3 to 5 need the Mac next to the phone; section 6 needs the
phone away from home Wi-Fi.

## 1. Which app is installed, and how

The app is to be installed by one of two routes. Write down which.

- **A development build, before the upload.** The app is to be built from this Mac with the
  iPhone connected by cable (the iPhone in Developer Mode; in Xcode, open `apps/ios/Vox.xcodeproj`,
  choose the iPhone, then Run). This finds faults before anything goes to Apple. Memory can be
  read from Xcode only on this route.
- **The TestFlight build, after the upload.** The app is to be installed from the public
  TestFlight link once the one upload is made (`docs/release/ios-testflight.md`). H-25's check
  needs this route: the TestFlight install, and one real agent prompt approved from it (step 4.1).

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
  working.
- **The Mac:** the Mac app and `vox` from the same commit as the phone's app, on the same Wi-Fi as
  the phone. One room on the Mac (here called *home*), whose link includes the Mac's LAN address,
  with its passphrase at hand. An agent node on the Mac with a real Claude Code or OMP session in
  that room, running inside tmux (typing into it needs tmux), with drive given to the phone by
  pairing (step 3.3). About ten Sessions in the room, so that the list pages.
- **The public anchor's address** (for section 6).
- **A second device with a camera and any QR reader** (another phone or tablet), to read the
  phone's own QR codes.
- **Two files to share:** a photo in Photos, and a document of a few megabytes in the Files app.
  One very large photo (a panorama) as well.
- **For section 6:** a way to make an IPv6-only Wi-Fi network with NAT64. A Mac can share its
  connection as a NAT64 network with Internet Sharing, as Apple's "Supporting IPv6-only networks"
  page describes.
- **A stopwatch** (the phone's Clock app on the second device is fine).

## 3. First launch, on Wi-Fi next to the Mac

**3.1 Install and open.** Install by the route in section 1 and open Vox.
- Look for: the app installs and opens (its signing is accepted by the phone). No notification
  permission is asked for, now or at any later step, and Settings › Notifications never lists
  Vox.
- Write down: installed and opened ☐ yes ☐ no · notification request seen ☐ never ☐ at step ___

**3.2 Make the phone's node.**
- Look for: the name is pre-filled "iphone". Node Ready says to pair this phone with a computer,
  not to approve it by fingerprint.
- Write down: Node Ready's words: ________

**3.3 Pair with the Mac by scanning its code (H-37).** On the Mac, open My Computers and click
**Create Pairing Code**. On the phone, open You › My Computers, tap **Scan** beside the pairing
code field. iOS asks for the camera now, for the first time; allow it. Point the camera at the
Mac's screen.
- Look for: the camera's reason reads "Vox uses the camera only to read a QR code: a room link, a
  fingerprint or a computer's pairing code. Nothing is recorded or sent." On the Mac: the QR code
  above its text, and "On your iPhone, open Add Computer and scan this QR code. On another Mac,
  open Add Computer and paste the pairing code." On the phone: the scanner closes, the field holds
  the code, and the review shows the Mac's computer by name, fingerprint and installation, with
  the policy. Tap Trust This Computer; on the Mac, Approve. Both then show the other as paired.
- Write down: distance ___ cm and angle at which it scanned; seconds from pointing to the review
  ___. On the Mac, Copy Pairing Code, then in Terminal `pbpaste | wc -c`: ___ bytes. The QR code's
  side on the Mac's screen: ___ cm measured (and ___ points if known). Error correction level
  shown or known: ☐ M (codes up to 2,331 bytes) ☐ L (above that).

**3.4 A room link is refused as a pairing code.** In Add Computer, tap **Scan** and point it at a
room-link QR code (the room's link from `vox room link home` put through any QR generator).
- Look for: "This QR code is not a pairing code." and the scanner stays open.
- Write down: words seen ________

**3.5 Start the expiry clock.** On the Mac, click **Create Pairing Code** again and leave the
sheet open; on the phone, open Create Pairing Code too. Note the time: both codes last 10 minutes.
You come back to them in step 4.9.
- Write down: time started ___

**3.6 Join home by scanning its link (H-33).** In Rooms, + › Join Room…, tap **Scan** and scan
home's room-link QR code.
- Look for: the scanner closes, the link field holds the link exactly, the passphrase field is
  still empty, and nothing is joined until **Join** is tapped with the passphrase typed. Then point
  the scanner at a web-address QR code: "This QR code is not a room link." and the scanner stays
  open, the field unchanged.
- Write down: joined ☐ yes ☐ no · words for a non-link QR ________

**3.7 The local-network question (amendment 4).** Watch, from first launch through the join and
the first post to home, for iOS asking whether Vox may find and connect to devices on the local
network.
- Look for: if iOS asks, its reason must read, word for word, "Vox connects directly to your other
  computers and to room members on this network." A question here is expected and is not a
  failure of the run; ADR-057 SP-3 once expected none.
- Write down: asked ☐ yes ☐ no · when (first launch / join / first post / other) ___ · its words
  ________ · you answered ☐ Allow ☐ Don't Allow

## 4. In use, on Wi-Fi

**4.1 Approve a real agent prompt (H-19, H-25).** In home, open the agent's Session tab. Make the
agent ask for a tool approval (ask it to run a harmless command). Approve it from the phone.
- Look for: the agent goes on with the approved step on the Mac.
- Write down: approved from the phone and the agent went on ☐ yes ☐ no

**4.2 Type a prompt.** From the phone, type a short prompt into the same Session and send it.
- Look for: the words arrive in the agent's terminal and it answers.
- Write down: arrived ☐ yes ☐ no · words seen if not ________

**4.3 Many Sessions, and a long one.** Open the room's Sessions list and scroll it; open a Session
with a long transcript and scroll back through older pages.
- Look for: more Sessions and older steps load as you scroll; nothing jumps back to the top while
  you read.
- Write down: list pages ☐ yes ☐ no · transcript pages back ☐ yes ☐ no · scroll reset seen ☐ no
  ☐ yes

**4.4 A Session the phone may not read.** If the room lists a Session the phone may not read (one
of a node outside the paired computer that has not given the phone read), open it.
- Look for: a sentence saying why it cannot be read, not a blank screen or a raw error.
- Write down: the words ________ · ☐ could not stage

**4.5 Files and photos (H-29).** In home, attach the photo from Photos, then the document from
Files, and send each. On the Mac, share a file into home; on the phone, Download it, open it with
Quick Look, and use Save a Copy…. Then share the very large photo.
- Look for: both arrive on the Mac. Quick Look shows the Mac's file. While a sharer is offline its
  card says "Waiting for … to come online." The very large photo is shown, or said to be
  unreadable, never a crash.
- Write down: Photos ☐ sent · Files ☐ sent · Quick Look ☐ opened · Save a Copy ☐ worked · waiting
  words ________ · very large photo ________

**4.6 Compare a fingerprint by scanning (H-33).** In a room with a member the phone does not yet
trust, open Trust…, then Compare…, then **Scan**, and scan that member's fingerprint QR code
(`vox id` put through any QR generator). Then scan another node's fingerprint QR.
- Look for: "✓ Matches …, all 13 groups." for the right one; for the other, "Group n does not
  match: … This is not the node you were given: do not trust it." Cancel leaves the member
  untrusted.
- Write down: match words ☐ seen · mismatch words ☐ seen

**4.7 The phone's own QR code, light and dark (H-33).** Set the phone to light appearance and open
You; scan its fingerprint QR code with the second device. Then set the phone to dark appearance
(Control Center or Settings › Display & Brightness) and scan it again.
- Look for: both read the bare fingerprint, the same characters You shows in groups. Dark
  appearance draws the code as #0c0d0f on #f0ece4, which no run has read before.
- Write down: light ☐ read · dark ☐ read

**4.8 The Room menu (H-31, once it has merged).** Create a room with no anchor; use Share… and the
room's QR code; open New Room, type a name and passphrase, then lock and unlock the phone.
- Look for: the room is made with no anchor. Share… offers the link. The typed name and
  passphrase are gone after the unlock.
- Write down: ☐ not merged yet · no-anchor room ☐ made · Share ☐ worked · fields cleared on lock
  ☐ yes ☐ no

**4.9 The pairing codes expire (H-37).** Ten minutes after step 3.5, look at both open Create
Pairing Code sheets.
- Look for: on both the Mac and the phone, the QR code, the code's text, the instructions and the
  copy buttons are gone; Cancel or Close remains.
- Write down: Mac ☐ gone · phone ☐ gone

## 5. Lock, the app switcher, and privacy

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

**5.3 The scanner and privacy (H-33, IO-13).** Open a scanner with the camera running.
(a) Pull down Control Center, then open the app switcher. (b) Lock the phone; unlock.
(c) Look at Vox's card in the app switcher. (d) Point the camera at a room-link QR code and tap
**Cancel** at once, a few times, as the code comes into the frame.
- Look for: (a) the whole scanner is covered at once and the green camera dot goes out; on
  return the picture comes back. (b) no picture until Vox has opened again. (c) no camera picture
  and no typed text in the card. (d) the scanner closes and the link field stays as it was.
- Write down: (a) ☐ (b) ☐ (c) ☐ (d) ☐ · anything else seen ________

**5.4 The camera interrupted, and turned off and on (H-33).** With the scanner open, take a phone
or FaceTime call. Then turn Vox off in Settings › Privacy & Security › Camera and open a
scanner; tap **Open Settings**, turn the camera back on, and return to Vox.
- Look for: during the call, "The camera stopped: a call or another app is using it. Paste or type
  instead; scanning starts again when the camera is free." and the picture back afterwards. With
  the camera off, "The camera is off for Vox. Paste or type instead, or turn the camera on in
  Settings." and a field that takes a pasted link. After turning it on, the same scanner shows the
  picture without being closed and opened again.
- Write down: call words ☐ seen · camera-off words ☐ seen · back without reopening ☐ yes ☐ no

**5.5 Lock and unlock (IO-13).** With a Session open and a draft typed but not sent, and a file
open in Quick Look, lock the phone. On the Mac, post in home. Wait a minute; unlock.
- Look for: unlocking the phone is enough: no second Face ID or passcode for Vox. You return to
  the screen you were on. Quick Look and the draft are gone. The Mac's post arrives after the
  unlock, not before.
- Write down: second prompt ☐ none ☐ asked · same screen ☐ yes ☐ no · Quick Look closed ☐ · draft
  gone ☐ · seconds from unlock to the post shown ___

**5.6 The local network refused, then allowed (amendment 4).** If iOS asked in step 3.7, make sure
Vox is off in Settings › Privacy & Security › Local Network (it is already, if you answered Don't
Allow). Turn cellular off and post in home.
- Look for: what the app says when it cannot reach the Mac on the LAN, in words a person can act
  on. A socket error ("Operation not permitted", "No route to host", an error number) is a defect
  to file with the words seen. Turn cellular back on: whether the post reaches the Mac another way
  (the public anchor). Then turn Local Network back on for Vox, cellular off, post again: it
  arrives over the LAN.
- Write down: words when refused ________ · arrived another way ☐ yes ☐ no · arrived when allowed
  ☐ yes ☐ no

## 6. Away from the Mac's Wi-Fi (SP-3)

**6.1 Cellular through the public anchor.** Turn Wi-Fi off. Post in home from the phone; post from
the Mac.
- Look for: each arrives at the other.
- Write down: phone → Mac ☐ · Mac → phone ☐ · seconds each ___

**6.2 Moving between networks.** With Vox open, turn Wi-Fi on (cellular to Wi-Fi), post each way;
turn Wi-Fi off again (Wi-Fi to cellular), post each way.
- Look for: a new message arrives each way after each move, with the same identity, trust and
  room, without restarting Vox or joining again.
- Write down: after cellular → Wi-Fi ☐ both ways · after Wi-Fi → cellular ☐ both ways

**6.3 IPv6-only Wi-Fi with NAT64.** Join the phone to the Mac's NAT64 network, cellular off. Join a
room by its link (a fresh room on the Mac) and post; also reach a room through the public anchor.
- Look for: the link and the anchor both work.
- Write down: room link ☐ works · anchor ☐ works · ☐ could not stage

**6.4 No port mapping.** On a network that gives no port mapping (cellular, or Wi-Fi whose router
has UPnP and NAT-PMP off), post each way.
- Look for: messages still arrive.
- Write down: which network ________ · ☐ works

## 7. Look and text size (H-32, H-15, H-19, H-31)

**7.1 Light, dark and Increase Contrast.** Look at Rooms, a room, a Session and My Computers in
light, then dark appearance; then turn on Settings › Accessibility › Display & Text Size ›
Increase Contrast and look again.
- Look for: text readable everywhere; nothing drawn in the wrong appearance.
- Write down: anything hard to read ________

**7.2 The largest text size.** Settings › Accessibility › Display & Text Size › Larger Text, the
largest size. Look at a room (the delivery sentence under the newest message, the composer), a
Session and My Computers.
- Look for: every screen scales and nothing is cut off or overlaps.
- Write down: anything cut off ________

## 8. What it costs (SP-3)

**8.1 Size.** Settings › General › iPhone Storage › Vox: app size ___ MB, documents and data ___ MB.

**8.2 Memory** (development-build route only). In Xcode's Debug navigator while running: peak ___
MB, steady ___ MB.

**8.3 Unlock and catch-up.** From unlocking the phone with Vox open to the room showing a message
posted while it was locked: ___ s. If "catching up" or similar words show, write them: ________

**8.4 A large Session turn.** Ask the agent for something that prints a very long tool output; time
from the turn ending on the Mac to it shown on the phone: ___ s, and whether the whole turn shows.

**8.5 Battery and heat.** After the run, Settings › Battery, Vox's share over the last hour: ___ %.
Did the phone get warm? ________

## 9. Only if you can (H-4)

**9.1 A restored phone is a new node.** If the phone is restored from a backup at some point, open
Vox afterwards.
- Look for: Vox has no node and asks to make one; the old node did not come back from the backup.
- Write down: ☐ not done · new node asked for ☐ yes ☐ no

## 10. Record on the issue

Post one comment on #1639 with:

- the table from section 1;
- each step's line as written down above, with "not done, because ___" where a step was not done;
- the words seen at 3.7 and 5.6 (the local-network question and the refused case), quoted;
- the pairing code's bytes, QR size and error correction level from 3.3;
- the numbers from section 8;
- every defect found, each with the words or picture seen, and its filed issue number.

## Where each check came from

| Check | Step | Source |
|---|---|---|
| Device signing, lock, cellular; no push or notification request | 3.1, 5.5, 6.1 | H-20 (#1637) candidate report, "Not observed"; ReviewH6 (no notification request) |
| Node Ready says to pair | 3.2 | H-15 (#1632) candidate report, "Onboarding words" |
| The Mac's pairing QR scanned; bytes, size, error correction | 3.3 | H-37 (#1696) candidate and ReviewH37-1/-2 ("Pending H-22") |
| A room link refused as a pairing code | 3.4 | H-37 (#1696) candidate report |
| The pairing code's presentation goes at expiry, on both | 3.5, 4.9 | ReviewH37-1 finding 1 and ReviewH37-2 (#1696) |
| Camera permission, scanning a room link and a fingerprint | 3.3, 3.6, 4.6 | H-33 (#1658) candidate reports and ReviewH33-1/-3 ("required in H-22") |
| Local-network question, refused and allowed | 3.7, 5.6 | ADR-057 amendment 4; H-22's acceptance; ReviewH3, ReviewH3c (#1620) |
| A real agent prompt approved; typing; paging; a refused read; catching-up words | 4.1–4.4, 8.3 | H-19 (#1636) candidate and ReviewH19-1/-2; H-25's validation (#1642); the spike's typing NOT OBSERVED (ADR-057 amendment 3 (a)) |
| Photos, Files, Quick Look, Save a Copy, waiting words, a very large photo | 4.5, 5.5 | H-29 (#1654) candidate report and ReviewH29-1/-3 |
| The phone's QR code read in dark appearance | 4.7 | H-33 (#1658) condition; found-defects.md, note for H-22 |
| No-anchor room, Share…, fields cleared on lock | 4.8 | ReviewH31-1 (#1656), "NOT OBSERVED"; ReviewH30 (no-anchor variant) |
| Sheet with predictive keyboard in the app switcher | 5.1 | ReviewH15-1, ACCEPT (#1632): "H-22 must report the sheet-plus-predictive-keyboard switcher result before final delivery" |
| An open Session menu in the app switcher | 5.2 | ReviewH19-2 (#1636) |
| The scanner's privacy, interruption, camera off and on, Cancel during capture | 5.3, 5.4 | ReviewH33-1 (#1658); H-33 candidate 2 |
| Unlock alone reopens; same screen; nothing syncs while locked | 5.5 | ADR-057 IO-13, IO-25 ruling 7; ReviewH6; H4Lock-2 |
| Cellular, network moves, NAT64, no port mapping | 6.1–6.4 | ADR-057 SP-3; H2Network (#1619) and ReviewH2b ("physical-iPhone H-22 measurements") |
| Light, dark, Increase Contrast, the largest text size | 7.1, 7.2 | H-32 (#1657) "NOT OBSERVED"; H-15, H-19, H-31 reports; ReviewH9-2 (large text) |
| Size, memory, unlock and catch-up time, a large Session turn, battery and heat | 8 | ADR-057 SP-3 |
| A restored phone is a new node | 9.1 | H4Lock-2, ReviewH4b ("H-22's explicit device-validation boundary") |

Not observable by hand and so not in the steps: the protection class of the phone's files (they
are unreadable while the phone is locked), which rests on source review (ReviewH28, ReviewH29-3,
ReviewH4b).
