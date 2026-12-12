# The iPhone app on TestFlight (ADR-057 H-21, H-25)

The iPhone app reaches testers through a public TestFlight link, after Apple's beta review
(ADR-057 IO-7). This file is the decider's, in order: what he must have, the one command, what
App Store Connect then asks, and what goes on the issue. H-21 is the chat beta (rooms, reading,
posting, asks and answers: IO-19); H-25 is final v0.5.0 by the same path. Nothing here has been
run against an Apple account yet: signing, upload, the export-compliance answer and Apple's
review are his.

**The stop rule (H-21).** If Apple's review asks for a change to Vox's privacy or trust model
(push, a server, an account, a way around trust), work stops and the decider decides; no
fallback is chosen without him (IO-7).

## 1. What the decider must have

1. **Apple Developer Program membership**, as Account Holder or Admin.
2. **The App ID and the app record.** In Certificates, Identifiers & Profiles, an explicit App ID
   for the bundle identifier **`us.vox.app`** (the project's release identifier, the Mac app's
   too: `apps/ios/Vox.xcodeproj`, `VOX_APP_ID`), with no capability added: the app uses no push,
   no background mode, no App Group and no iCloud. Then in App Store Connect, Apps, +, New App:
   platform iOS, bundle ID `us.vox.app`, any SKU, and a name (the store name must be unique on
   the App Store; the home-screen name stays "Vox" whatever it is).
3. **An App Store Connect team API key** with Admin access (Users and Access, Integrations, Team
   Keys). Automatic signing makes the App ID's profile and the signing certificate through it,
   and Apple names Account Holder or Admin as the role that manages cloud-managed certificates
   ([Cloud-managed certificates](https://developer.apple.com/help/account/certificates/cloud-managed-certificates/),
   [App Store Connect API](https://developer.apple.com/help/app-store-connect/get-started/app-store-connect-api/));
   a key with less access has not been tried.
   Download the `.p8` once and keep it outside the repository, readable by him only
   (`chmod 600`). Note its Key ID and the Issuer ID shown above the keys.
4. **The app's icon**: one 1024 × 1024 px PNG with no alpha channel, saved as
   `apps/ios/Vox/Assets.xcassets/AppIcon.appiconset/AppIcon.png` and committed. The slot is wired
   (`ASSETCATALOG_COMPILER_APPICON_NAME = AppIcon`); without the file the signed modes refuse to
   start, because App Store Connect refuses a build without its icon.
5. **This Mac**: Xcode 27 (the iOS 27 SDK), and the Rust targets
   `rustup target add aarch64-apple-ios aarch64-apple-darwin`.

## 2. The one command

From a full clone (not shallow) with a clean tree, at the commit to ship:

```sh
VOX_APPLE_TEAM_ID=ABCDE12345 \
VOX_ASC_KEY_ID=KEYID12345 \
VOX_ASC_ISSUER_ID=00000000-0000-0000-0000-000000000000 \
VOX_ASC_KEY_PATH="$HOME/.appstoreconnect/private_keys/AuthKey_KEYID12345.p8" \
scripts/ios-testflight.sh --upload
```

`scripts/ios-testflight.sh` builds the node's device slice, archives the `Vox` scheme (Release,
generic iOS), checks the archived app is `us.vox.app` at the version and build it printed with no
background mode and no push entitlement, exports it for App Store Connect with automatic signing,
and uploads it. Without `--upload` it stops after the signed `.ipa`; with `--unsigned` it stops
after an unsigned archive and needs no account. Its outputs are under `target/ios-testflight/`;
Xcode keeps the certificate and profile it makes where it keeps its own.

It prints, first, what goes on the issue:

```text
ios-testflight: source commit <40 hex>
ios-testflight: version <workspace version>, build <N>
```

- **Version** is the workspace version in `Cargo.toml`, as for `vox` and the Mac app.
- **Build** is `git rev-list --count HEAD`, the number of commits in the shipped commit's history.
  App Store Connect wants each build of a version numbered higher than the one before; a commit's
  count exceeds that of every commit it descends from, so a later release commit always numbers
  higher, and the same commit always gets the same number, so uploading one commit twice is
  refused rather than shipped under a second number. Xcode is told not to renumber it
  (`manageAppVersionAndBuildNumber` false).

**Which commit.** H-21's acceptance names "the commit H-20 proved" (`4e98f1151`). That commit has
no icon slot, no privacy manifest and no icon; the build must come from a later commit that
has them. Those differences are packaging only (an asset catalog entry, `PrivacyInfo.xcprivacy`,
one build setting, this script); whether that commit needs H-20's journey run again is the
decider's call (section 7, item 7).

## 3. What App Store Connect asks, and the answers

After the upload App Store Connect processes the build (an email says when). In the TestFlight
tab the build then shows **Missing Compliance** until the export-compliance question is
answered, because the app's Info.plist carries no `ITSAppUsesNonExemptEncryption` key yet: the
upload itself is not blocked by it
([Provide export compliance information for beta builds](https://developer.apple.com/help/app-store-connect/test-a-beta-version/provide-export-compliance-information-for-beta-builds/)).

### 3a. Export compliance: the decision

The answer is the decider's; it is not chosen here. What is bundled, and what Apple asks:

**The cryptography in the app.** All of it is in the Rust node linked into the app
(`VoxFFI.xcframework`, `crates/vox-core`, `Cargo.toml` `[workspace.dependencies]`), and none of it
is Apple's except the Keychain and file Data Protection, which the app uses to hold the
remembered passphrase and to protect its files (`crates/vox-ffi/swift/VoxNodeProfile.swift`).

| What | Algorithms | Implemented by (bundled) |
|---|---|---|
| Transport between nodes: QUIC with TLS 1.3, key exchange pinned to the hybrid group X25519MLKEM768 | TLS 1.3 (RFC 8446), QUIC (RFC 9000), X25519 + ML-KEM-768, AES-GCM / ChaCha20-Poly1305 TLS suites | `quinn` 0.11, `rustls` 0.23 with the `aws-lc-rs` provider (AWS-LC, C and assembly), `rustls-post-quantum`; self-signed certificates by `rcgen`, read by `x509-parser` |
| HTTPS client for link cards (`vox_core::node::card`), linked in but not reached from the phone: its posts send `NodeCommand::SendText`, which fetches no card | TLS 1.2/1.3 with Mozilla's root list (`webpki-roots`) | `reqwest` 0.12 with `rustls`, the `ring` provider (C and assembly) |
| Identity and signatures | Ed25519 (RFC 8032) + ML-DSA-65 (FIPS 204), composite | `ed25519-dalek`, `ml-dsa` (RustCrypto, Rust) |
| Pairwise channel: PQXDH and the Double Ratchet (Signal's published specifications) | X25519 (RFC 7748), ML-KEM-768 (FIPS 203), HKDF-SHA-256 (RFC 5869), HMAC-SHA-256 (RFC 2104), AES-256-GCM (NIST SP 800-38D) | `x25519-dalek`, `ml-kem`, `hkdf`, `hmac`, `aes-gcm` (Rust) |
| Rooms: Sender Keys (Signal's construction) | HMAC-SHA-256 chain, AES-256-GCM, Ed25519 + ML-DSA signatures | as above |
| Joining a room with its passphrase | CPace over Ristretto255 with SHA-512 (an IRTF CFRG draft), Equihash (200,9) proof of work over BLAKE2b | `curve25519-dalek`, `sha2`, `equihash`, `blake2b_simd` (Rust) |
| Storage at rest | Argon2id (RFC 9106), AES-256-GCM | `argon2`, `aes-gcm` (Rust) |
| Hashes and identifiers | SHA-256, SHA-512 (FIPS 180-4), SHA-1 only as the OpenPGP v4 key identifier | `sha2`, `sha1` (Rust) |

The source is public under the MIT licence (github.com/robertelee78/vox).

**What App Store Connect asks.** Whether the app uses encryption, whether it is limited to
Apple's operating system, whether it implements standard algorithms not provided by the
operating system, or proprietary ones, and where it is distributed. Apple's table of what each
answer requires
([Export compliance documentation for encryption](https://developer.apple.com/help/app-store-connect/reference/app-information/export-compliance-documentation-for-encryption/)):

- **Encryption limited to that within Apple's operating system:** no documentation. This does
  not describe the table above.
- **An industry-standard algorithm not provided within Apple's operating system:** upload a
  French encryption declaration, which Apple requires only when the app is distributed on the App
  Store in France. France's controls are ANSSI's
  ([Overview of export compliance](https://developer.apple.com/help/app-store-connect/manage-app-information/overview-of-export-compliance/)).
- **Proprietary algorithms not accepted by international standards bodies:** upload a US CCATS
  (a BIS classification) and the French declaration. Apple's definition of non-standard is
  cryptography "not adopted or approved by a duly recognized international standards body ...
  and haven't otherwise been published" (same page). Which side CPace (a CFRG draft), the
  X25519MLKEM768 group (an IETF draft) and Signal's published PQXDH, Double Ratchet and Sender
  Keys fall on is part of his answer.

Apple also says that an app using exempt forms of encryption "might alternatively be required to
submit a year-end self-classification report to the U.S. government"
([Complying with Encryption Export Regulations](https://developer.apple.com/documentation/security/complying-with-encryption-export-regulations)).
What BIS says about the routes Apple points to:

- **Mass market, self-classified (5D992.c under License Exception ENC 740.17(b)(1))**, with an
  annual self-classification report (CSV, Supplement No. 8 to Part 742) to
  `crypt-supp8@bis.doc.gov` and `enc@nsa.gov` by 1 February for the year's exports
  ([Annual self-classification](https://www.bis.gov/learn-support/encryption-controls/annual-self-classification),
  [Mass market](https://www.bis.gov/learn-support/encryption-controls/mass-market)).
- **Publicly available**: mass-market object code made publicly available (a free app) after that
  classification, or publicly available encryption source code and the object code built from it
  after the notification in 15 CFR 742.15(b), are not subject to the EAR; incorporating open
  source does not by itself make an item publicly available
  ([Encryption items not subject to the EAR](https://www.bis.gov/learn-support/encryption-controls/encryption-items-not-subject-to-ear),
  [15 CFR 742.15](https://www.ecfr.gov/current/title-15/section-742.15)).

**What each answer does to the build.** Once he has answered and any document is approved, the
answer is to go into the app's Info.plist so App Store Connect stops asking for each build:
`INFOPLIST_KEY_ITSAppUsesNonExemptEncryption = NO` (no documentation needed) or `YES` with
`INFOPLIST_KEY_ITSEncryptionExportComplianceCode` set to the code Apple gives after approving the
documents, in the `Vox` target's build settings
([ITSAppUsesNonExemptEncryption](https://developer.apple.com/documentation/bundleresources/information-property-list/itsappusesnonexemptencryption)).
Until then the key stays out and App Store Connect asks for each build.

### 3b. Test Information (TestFlight tab, Additional, Test Information)

Drafts for him to approve or change; each states only what the build does.

**Beta App Description**

> Vox is private chat between people and their agents, with no account and no server of ours.
> This phone holds its own Vox node: its keys and its rooms stay on the phone. Join a room with
> its link and passphrase, read it, post, and answer the questions (asks) people and agents put
> to you. A member reads you only after you trust each other.
>
> This first beta is chat only. It has no notifications: the app uses no Apple push and no
> background refresh, sends no device token to anyone, and catches up when you open it.
> Messages reach a closed phone only through a room member that stays on, or when you are both
> open together. To talk to someone you need a room another Vox node made: a computer running
> `vox`, the Mac app, or another tester's.
>
> Requires an iPhone on iOS 27 or later.

**Feedback Email**: his choice.

**What to Test** (per build)

> Join a room from its link and passphrase. Read and post. Answer an ask. Lock the phone, unlock
> it, and see the app catch up. Tell us anything that is unclear, slow or wrong.

### 3c. Beta App Review Information

Sign-in required: **No**. Vox has no account and no sign-in.

This build cannot make a room (New Room is H-31's, after the chat beta), so a reviewer needs a
room to join. The decider is to keep one open for the review on a node of his that stays
reachable from the internet (through his public anchor), and to put its link and passphrase in
the notes. A reviewer reads only members that trust the reviewer's node, so during the review he
is to trust the reviewer's node from his (`vox trust offers`, then `vox trust add`) and post an
ask for the reviewer to answer.

**Review Notes** (draft; the bracketed parts are his)

> Vox has no account, no sign-in and no server operated by us. Each phone runs its own Vox node.
>
> 1. Open Vox and tap Make Node. Type any name; the identity passphrase is optional.
> 2. Tap + (top right), Join Room…, and paste this room link: [ROOM LINK]. Type this room
>    passphrase: [PASSPHRASE]. Tap Join.
> 3. You are now a member of the room "[ROOM NAME]", but members read each other only after they
>    trust each other: that is Vox's privacy model. Our node in the room, "[NODE NAME]", trusts
>    your phone's node [WHEN: e.g. within N hours during H, time zone]; a Trust offer then
>    appears at the top of the room. Tap Trust… to let it read you.
> 4. Post a message. Our node then posts a question (an ask) addressed to you; answer it from its
>    card.
>
> The app has no notifications, no push and no background refresh: it catches up when opened.
> The camera is used only to scan a room link or fingerprint QR code and is optional; you can
> paste the link instead. Contact: [NAME, PHONE, EMAIL].

### 3d. Privacy

The App Privacy answers ("Manage app privacy") are **Data Not Collected**. Apple's definition:
"'Collect' refers to transmitting data off the device in a way that allows you and/or your
third-party partners to access it for a period longer than what is necessary to service the
transmitted request in real time"
([App privacy details](https://developer.apple.com/app-store/app-privacy-details/)). The evidence:

- The app has no analytics, crash reporter or other third-party SDK (no such dependency in
  `Cargo.lock`, `apps/ios` or `apps/shared`), no push and no background mode (the archive check
  above and the phone journey's claim 1, `crates/vox-tui/tests/ffi_swift_proof.rs`).
- The node connects only to the peers of rooms the person joins and to anchors the person
  configures; no host is built in (no address or host name in `crates/vox-core/src`,
  `crates/vox-ffi/src`, `apps/ios` or `apps/shared` other than documentation links). What it
  sends them is end-to-end encrypted for the room's members.
- This holds for his own anchor only if it keeps no record of the phones it relays beyond
  relaying; he is to confirm that before answering.

TestFlight itself sends Apple crash reports and feedback that testers choose to send; that is
Apple's, not the app's.

The same statement (no data collected; no Apple push, no background refresh, no device token
sent to anyone: IO-7, IO-10, IO-11) is to be on the page he gives as the Privacy Policy URL, if
App Store Connect asks for one.

**The privacy manifest** (`apps/ios/Vox/PrivacyInfo.xcprivacy`, in the app bundle): tracking no,
no tracking domain, no collected data type, and the required-reason APIs the app's executable
imports, each with Apple's reason
([Describing use of required reason API](https://developer.apple.com/documentation/bundleresources/describing-use-of-required-reason-api)).
The node is a static library linked into the executable, so the app's one manifest covers it.

| Category | Imported, and from where | Reason |
|---|---|---|
| File timestamp | `stat`, `fstat`, `fstatat`, `lstat`: the node's own files in the app's container (Rust `std::fs` metadata, the store) | C617.1: files inside the app container |
| Disk space | `statvfs`: `vox_core::node::pulls::free_space`; a pull refuses, and says so, when it would leave less than its reserve | E174.1: enough space to write, with behaviour the person sees |

Not imported, so not declared: `mach_absolute_time` and `systemUptime` (Rust's `Instant` uses
`clock_gettime`, which is not on Apple's list), `NSUserDefaults` (`apps/shared/Theme.swift`'s
text size is not used by the phone and is stripped), the active-keyboard APIs, and the
`getattrlist`/`statfs` families. A build that adds one (light and dark kept in `@AppStorage` is
`NSUserDefaults`, CA92.1; files picked by the person, H-29, need 3B52.1 on file timestamps) must
add it here. To look again, on the archive the script made:

```sh
nm -u target/ios-testflight/<build>/Vox.xcarchive/Products/Applications/Vox.app/Vox |
  grep -E '^_(f?stat(at|fs|vfs)?|lstat|statv?fs|f?getattrlist(at|bulk)?|mach_absolute_time)$|NSUserDefaults|systemUptime|activeInputModes'
```

## 4. External testers and the public link

In the TestFlight tab: an internal group first (Apple requires one), then an external group, add
the build to it with What to Test, and Submit Review. When the review passes, Create Public Link
in that group, choose Filter by Criteria, and add iPhone with "Newer than or equal to" iOS 27, so
the link admits only iPhones on iOS 27 or later; the app is iPhone only
(`TARGETED_DEVICE_FAMILY = 1`, deployment target 27.0), so no iPad can install it
([Invite external testers](https://developer.apple.com/help/app-store-connect/test-a-beta-version/invite-external-testers/)).

## 5. What goes on the issue

- The source commit and the build number the script printed, and the version.
- The export-compliance answer filed, and any document uploaded and Apple's response.
- Apple's beta review outcome, with its words if it asked for anything.
- The install: the public link installed on a physical iPhone (its model and iOS version), and a
  room joined from it.

Signing material (the `.p8`, its IDs, certificates) goes nowhere in the repository, an issue or a
log.

## 6. For H-25 (final v0.5.0)

The same command at the commit H-24's journey proved. By then the workspace version is to be
0.5.0, so the build is a new version in App Store Connect and asks for export compliance again
unless the Info.plist key is in. The privacy manifest is to gain 3B52.1 if the files feature
reads a picked file's metadata, and the privacy answers must still say no push, no background
refresh and no device token. The IPA stays out of the desktop release assets
(`scripts/check-release-assets.sh`); the v0.5.0 GitHub release is to name the TestFlight build.

## 7. Decider items

Each is his to answer before or at the upload; nothing here chooses for him.

1. **Apple account.** The team (its Team ID) and a team API key with Admin access, given to the
   command at run time (section 2). Nothing of them is stored in the repository.
2. **Bundle identifier.** The project ships as `us.vox.app`, the Mac app's identifier (set when
   the iPhone target was made, H-6). Keep it: the App Store Connect record is bound to
   `us.vox.app`, and a Mac App Store build, if there were ever one, would join that record. Or
   give the phone its own (`VOX_APP_ID` in `apps/ios/Vox.xcodeproj` and the script's check): the
   two apps stay separate records. A record's bundle identifier cannot change after its first
   build.
3. **The store name.** It must be unique on the App Store; the home-screen name stays "Vox".
4. **The icon.** No approved iPhone icon exists. The approved mark's macOS icon
   (`apps/macos/Vox/Assets.xcassets/AppIcon.appiconset`, from `scripts/brand-icon.sh`) is drawn on
   macOS's grid: an 824 px plate with transparent corners, so it has an alpha channel and App Store
   Connect refuses it as it is. Options: (a) an iPhone variant made by `scripts/brand-icon.sh` from
   the same mark, bg.base to the edges and no outline, which is new artwork for him to approve;
   (b) the macOS 1024 px image flattened onto bg.base, which leaves the plate's thin outline
   visible inside iOS's rounded mask; (c) artwork he supplies.
5. **Export compliance** (section 3a): his answer, and any document it needs.
6. **The version testers see.** The script takes the workspace version, as `vox` and the Mac app
   do: built today the chat beta is 0.4.43, and H-25's build is 0.5.0. Or the chat beta says
   0.5.0, which means the version comes from somewhere other than the workspace for this build.
7. **Which commit is uploaded.** H-21 says "the commit H-20 proved" (`4e98f1151`), which lacks
   the icon slot, the privacy manifest and the icon itself. Either the upload commit, which differs
   from it in packaging only, is accepted as proved by H-20, or H-20's journey is run once more
   on the upload commit.
8. **Review access** (section 3c): a room on a node of his that stays reachable during the review,
   its link and passphrase in the notes, and someone to trust the reviewer's node and post an ask.
   The review notes, the Beta App Description, What to Test, the feedback email and the contact
   are his to approve.
9. **Privacy.** A page for the Privacy Policy URL if App Store Connect asks for one, and his word
   that his anchor keeps no record of the phones it relays, before answering Data Not Collected.
10. **The empty Rooms screen.** It says "Make a room and share its link, or join one with the link
    and passphrase someone sent you." (`apps/ios/Vox/Rooms/Rooms.swift`, the design's words), but
    the chat beta has no New Room (H-31): testers and the reviewer can only join. Ship the words
    as they are, or change them for the chat beta.
