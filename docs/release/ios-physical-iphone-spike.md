# The physical iPhone spike (ADR-057 H-22, SP-3)

SP-3 is run once, by the decider, on a physical iPhone with iOS 27 or later, with the release
candidate's app installed. It is a spike, not a gate: it is run and its results are reported, and
nothing here is committed to CI or to the release gate (ADR-018). ADR-057's SP-3 and H-22 say what
the spike as a whole observes (cellular through the public anchor, network moves, lock and unlock,
NAT64, no local-network prompt, a Mac's pairing code scanned (H-37), size, memory and battery).
This file holds, story by story, what a story that the simulator cannot show asks the spike to do
and observe. Record what was seen, with the build and the iPhone's model and iOS version; a step
that could not be done is reported as not done, never as passed.

## H-33: QR codes on the phone (IO-23, IO-13)

The simulator gives the app no camera, so the journey proves the fingerprint's QR code (read from
the screen's pixels) and the scanner's results only through the scanner's paste-or-type field,
which feeds the same `read` as the camera (`crates/vox-tui/tests/phone_app/qr.rs`). The camera,
its permission and the cover over its preview rest on this spike.

Before: the app freshly installed (so iOS has never asked it for the camera), the phone's node
made, a computer with `vox` running and one of its rooms, and a second phone or the Mac app with
a QR code to scan.

1. **First scan asks for the camera.** In Rooms, + › Join Room…, tap **Scan**. Observe: iOS's
   camera dialog appears now, not before, with the reason "Vox uses the camera only to read a QR
   code: a room link, a fingerprint or a computer's pairing code. Nothing is recorded or sent."
   Allow it. Observe: the camera's picture with a frame, the title "Scan a room link" and "Hold
   the QR code inside the frame."
2. **A room link scanned fills the link field only.** Show the room's link as a QR code (the
   computer: `vox room link <room>` put through any QR generator; or another phone's room-link
   QR when one exists). Scan it. Observe: the scanner closes, the link field holds the room's
   link exactly, the passphrase field is still empty, and nothing is joined until **Join** is
   tapped with the passphrase typed. Join; observe the room opens.
3. **A QR code that is not a room link is said.** Tap **Scan** again and point it at any other QR
   code (a web address). Observe: "This QR code is not a room link." and the scanner stays open;
   the link field is unchanged. Cancel.
4. **The phone's fingerprint QR scans.** On a second device, scan the QR code on this phone's You
   screen (S10) with any QR reader. Observe: it reads the bare fingerprint, the same characters
   as You shows in groups and Copy Fingerprint copies.
5. **Compare by scan.** In a room with an offer (a member not yet trusted), open Trust…, then
   Compare…, then **Scan**, and scan that member's fingerprint QR (its You screen, or `vox id`
   put through a QR generator). Observe: "✓ Matches …, all 13 groups." Scan another node's
   fingerprint QR. Observe: "Group n does not match: … This is not the node you were given: do
   not trust it." Observe that nothing was trusted: Cancel leaves the offer in the room.
6. **The camera stops and its picture goes when Vox is not active (IO-13).** With the scanner
   open and the camera running: (a) pull down Control Center or open the app switcher; observe
   the whole scanner is covered by the window's privacy cover (H-15) at once, the keyboard gone,
   and the camera-in-use indicator (the green dot) goes out. Return; observe the picture comes
   back. (b) Lock the phone with the scanner open; unlock; observe no picture until the node has
   opened again, then the camera runs again. (c) In the app switcher, observe the snapshot shows
   no camera picture and no typed text.
7. **Camera off for Vox, then turned on.** In Settings › Privacy & Security › Camera, turn Vox
   off. Open a scanner. Observe: "The camera is off for Vox. Paste or type instead, or turn the
   camera on in Settings.", **Open Settings** opens Vox's page in Settings, and the field below
   takes a pasted room link with **Paste** or a typed one with **Use**, filling the link field
   as a scan does. Then open a scanner again, tap **Open Settings**, turn the camera on, and
   return to Vox (the app switcher or the back link): observe the same scanner now shows the
   camera's picture and scans, without being closed and opened again.
8. **A capture interrupted, and its recovery.** With the scanner open and the camera running,
   (a) take a phone call (or a FaceTime call) and (b) separately, open a camera-using app over
   Vox in Split View or Slide Over where the iPhone allows, or pull down Control Center and use
   its camera or code scanner control. Observe while interrupted: "The camera stopped: a call or
   another app is using it. Paste or type instead; scanning starts again when the camera is
   free." with the field to paste or type. End the call or close the other use; observe the
   picture returns and a room link then scans.
9. **Cancel during capture.** With the camera running, point it at a room-link QR code and tap
   **Cancel** at once (repeat a few times, cancelling as the code comes into the frame). Observe:
   the scanner closes and the link field stays as it was: a code read just before Cancel never
   fills it. Likewise, lock the phone while a code is in the frame; on unlock, the field is
   unchanged unless the scanner had closed with the code before the lock.
10. **Real codes' size.** Record the distance and angle at which a room-link QR code shown on a
    Mac's screen and one on a second phone's screen scan, and how long a scan takes from
    pointing to the field filled.

## H-37: a Mac's pairing code scanned (IO-17, IO-23)

The Mac app's journey reads the Create Pairing Code sheet's QR code from the screen's pixels and
finds the code the sheet shows (`apps/macos/VoxAppProofs/FirstRunProof.swift`), and the phone's
journey gives a pairing code to Add Computer's scanner through its paste-or-type field
(`crates/vox-tui/tests/phone_app/computers.rs`). A camera reading the Mac's screen rests on this
spike.

Before: the Mac app running, its daemon on a network the phone can reach, and the phone's node
made, the phone in no computer group.

1. **The Mac's pairing QR code scans.** On the Mac, open My Computers and click **Create Pairing
   Code**. Observe: the code as a QR code above its text, and "On your iPhone, open Add Computer
   and scan this QR code. On another Mac, open Add Computer and paste the pairing code." On the
   phone, open You › My Computers, tap **Scan** beside the pairing code field, and point the
   camera at the Mac's screen. Observe: the scanner closes, the field holds the code, and the
   review shows the Mac's computer by its name, fingerprint and installation, with the policy;
   Trust This Computer and the Mac's Approve then pair them as a pasted code does. Record the
   distance and angle at which it scans, and how long from pointing to the review. Record also
   the code's length in bytes (Copy Pairing Code, then `pbpaste | wc -c` on the Mac), the QR
   code's size on the Mac's screen (its side in points, and in centimetres as measured), and the
   error correction level it was drawn at: M for a code of up to 2,331 bytes, L above that.
2. **Something else is said.** Tap **Scan** again and point it at a room-link QR code. Observe:
   "This QR code is not a pairing code." and the scanner stays open.

## Lock and privacy: the cover over a sheet (S3; H-15)

1. With a sheet open and the predictive keyboard up, open the app switcher: the app's card shows
   the cover, no keyboard.

## Local network: the permission and a refused LAN peer (IO-4; SP-3)

The node dials a room member or a computer at its LAN address when a room link or the member
gives one, and iOS may ask for local-network permission when an app first sends to an address on
the local network (Apple TN3179). SP-3 is to observe whether it asks; the simulator cannot show
it. The app carries the reason "Vox connects directly to your other computers and to room
members on this network." (`NSLocalNetworkUsageDescription`, `apps/ios/Vox.xcodeproj`).

Before: the app freshly installed (so iOS has never asked it), the phone and a computer running
`vox` on the same Wi-Fi, and a room on that computer whose link names its LAN address.

1. **Whether iOS asks, and with what words.** Make the node, then join the room from its link.
   Record whether a local-network dialog appears, and when: on first launch, on join, or the first
   time the computer's LAN address is dialled. If it appears, record its words; the reason must be
   the one above, word for word. ADR-057 SP-3 expected no prompt: a prompt is recorded as seen,
   with the step it came at, not as a failure of the spike.
2. **Refused.** If it asked, tap Don't Allow (or later turn Vox off in Settings › Privacy &
   Security › Local Network) and, with cellular off, post in the room. Record what the app says
   when the computer cannot be reached on the LAN, word for word, and whether the post reaches the
   computer another way (the public anchor) once cellular is back on. If what it says is a socket
   error (an errno, "Operation not permitted", "No route to host") rather than words a person can
   act on, that is a defect: file it with the words seen.
3. **Allowed.** Turn Local Network back on for Vox, post again with cellular off, and observe the
   post arrives over the LAN.
